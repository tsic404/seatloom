use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::process;
use std::time::Duration;

use libseatloom::channel::{recv_packet, send_packet, BindRejectReason};
use libseatloom::{ChannelError, HostInputChannel, HostLaunchContext, ProcessInstance};
use nix::sys::socket::{
    sendmsg, setsockopt, socketpair, sockopt, AddressFamily, MsgFlags, SockFlag, SockType,
};
use nix::unistd::getuid;
use seatloom_protocol::cr2::{
    encode_u128, BindPacket, ChannelPacket, KeyEventPacket, Ref, BIND_ACK_ACCEPTED,
    BIND_ACK_REJECTED, CHANNEL_VERSION, KIND_DOMAIN, KIND_HOST_GENERATION, KIND_HOST_INSTANCE,
    KIND_INPUT_ROUTE_GENERATION, KIND_KEYMAP_VERSION, KIND_LOGIN, KIND_RESERVED_SET_GENERATION,
    KIND_SEAT, MAX_CHANNEL_PACKET, OPERATION_BIND, OPERATION_KEY_EVENT,
    REJECT_REASON_INVALID_ARGUMENT, REJECT_REASON_UNAUTHENTICATED,
};

fn me() -> ProcessInstance {
    ProcessInstance::capture(process::id(), getuid().as_raw()).expect("process identity")
}

fn context() -> HostLaunchContext {
    HostLaunchContext {
        system: me(),
        channel_id: encode_u128(0xc1),
        login: Ref::opaque(KIND_LOGIN, 1, 1),
        domain: Ref::opaque(KIND_DOMAIN, 1, 1),
        host_instance: Ref::opaque(KIND_HOST_INSTANCE, 1, 1),
        host_generation: Ref::opaque(KIND_HOST_GENERATION, 1, 1),
        seat: Ref::opaque(KIND_SEAT, 1, 1),
        input_route_generation: Ref::opaque(KIND_INPUT_ROUTE_GENERATION, 1, 1),
        keymap_version: Ref::opaque(KIND_KEYMAP_VERSION, 1, 1),
        reserved_set_generation: Ref::opaque(KIND_RESERVED_SET_GENERATION, 1, 1),
    }
}

fn bind_for(ctx: &HostLaunchContext) -> BindPacket {
    BindPacket {
        version: CHANNEL_VERSION,
        operation: OPERATION_BIND.to_string(),
        channel_id: ctx.channel_id.clone(),
        login: ctx.login.clone(),
        domain: ctx.domain.clone(),
        host_instance: ctx.host_instance.clone(),
        host_generation: ctx.host_generation.clone(),
        seat: ctx.seat.clone(),
        input_route_generation: ctx.input_route_generation.clone(),
        keymap_version: ctx.keymap_version.clone(),
        reserved_set_generation: ctx.reserved_set_generation.clone(),
        first_sequence: 1,
    }
}

fn event_for(ctx: &HostLaunchContext, sequence: u64) -> KeyEventPacket {
    KeyEventPacket {
        version: CHANNEL_VERSION,
        operation: OPERATION_KEY_EVENT.to_string(),
        channel_id: ctx.channel_id.clone(),
        seat: ctx.seat.clone(),
        input_route_generation: ctx.input_route_generation.clone(),
        keymap_version: ctx.keymap_version.clone(),
        reserved_set_generation: ctx.reserved_set_generation.clone(),
        sequence,
        keycode: 30,
        state: "pressed".to_string(),
        time_monotonic_ns: 1234,
    }
}

fn raw_pair() -> (OwnedFd, OwnedFd) {
    let (system, host) = socketpair(
        AddressFamily::Unix,
        SockType::SeqPacket,
        None,
        SockFlag::SOCK_CLOEXEC,
    )
    .expect("socketpair");
    setsockopt(&system, sockopt::PassCred, &true).expect("SO_PASSCRED");
    (system, host)
}

fn bind_ack(system: &OwnedFd, expected_system: ProcessInstance) -> (String, Option<String>) {
    let packet = recv_packet(system.as_raw_fd(), &expected_system).expect("bind_ack packet");
    let ChannelPacket::BindAck(ack) = packet else {
        panic!("expected bind_ack");
    };
    assert_eq!(ack.version, CHANNEL_VERSION);
    (ack.result, ack.reason)
}

fn established() -> (OwnedFd, HostInputChannel, HostLaunchContext) {
    let (system, host) = raw_pair();
    let ctx = context();
    send_packet(system.as_raw_fd(), &ChannelPacket::Bind(bind_for(&ctx)))
        .expect("system sends bind");
    let channel = HostInputChannel::accept(host, &ctx).expect("host accepts bind");
    let system_id = ctx.system;
    let (result, reason) = bind_ack(&system, system_id);
    assert_eq!(result, BIND_ACK_ACCEPTED);
    assert!(reason.is_none());
    assert_eq!(channel.channel_id(), ctx.channel_id);
    assert_eq!(channel.next_sequence(), 1);
    (system, channel, ctx)
}

fn send_raw(fd: i32, bytes: &[u8]) -> io::Result<()> {
    let iov = [io::IoSlice::new(bytes)];
    match sendmsg::<()>(fd, &iov, &[], MsgFlags::MSG_NOSIGNAL, None) {
        Ok(_) => Ok(()),
        Err(errno) => Err(io::Error::from_raw_os_error(errno as i32)),
    }
}

#[test]
fn accepts_matching_bind_and_delivers_consecutive_sequences() {
    let (system, mut channel, ctx) = established();
    for sequence in 1..=3 {
        send_packet(
            system.as_raw_fd(),
            &ChannelPacket::KeyEvent(event_for(&ctx, sequence)),
        )
        .expect("send key event");
        let event = channel.next_event().expect("event delivered");
        assert_eq!(event.sequence, sequence);
        assert_eq!(event.keycode, 30);
        assert_eq!(channel.next_sequence(), sequence + 1);
    }
    assert!(channel
        .next_event_timeout(Duration::from_millis(20))
        .unwrap()
        .is_none());
}

#[test]
fn duplicate_sequence_closes_channel() {
    let (system, mut channel, ctx) = established();
    send_packet(
        system.as_raw_fd(),
        &ChannelPacket::KeyEvent(event_for(&ctx, 1)),
    )
    .expect("send first");
    assert!(channel.next_event().is_ok());
    send_packet(
        system.as_raw_fd(),
        &ChannelPacket::KeyEvent(event_for(&ctx, 1)),
    )
    .expect("send duplicate");
    let err = channel.next_event().expect_err("duplicate must fail");
    assert!(
        matches!(
            err,
            ChannelError::Sequence {
                expected: 2,
                got: 1
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
}

#[test]
fn gap_in_sequence_closes_channel_before_dispatch() {
    let (system, mut channel, ctx) = established();
    send_packet(
        system.as_raw_fd(),
        &ChannelPacket::KeyEvent(event_for(&ctx, 1)),
    )
    .expect("send first");
    assert!(channel.next_event().is_ok());
    send_packet(
        system.as_raw_fd(),
        &ChannelPacket::KeyEvent(event_for(&ctx, 3)),
    )
    .expect("send gap");
    let err = channel.next_event().expect_err("gap must fail");
    assert!(
        matches!(
            err,
            ChannelError::Sequence {
                expected: 2,
                got: 3
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
}

#[test]
fn first_sequence_other_than_one_closes_channel() {
    let (system, mut channel, ctx) = established();
    send_packet(
        system.as_raw_fd(),
        &ChannelPacket::KeyEvent(event_for(&ctx, 2)),
    )
    .expect("send out of order");
    let err = channel.next_event().expect_err("sequence must start at 1");
    assert!(
        matches!(
            err,
            ChannelError::Sequence {
                expected: 1,
                got: 2
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
}

#[test]
fn out_of_order_sequence_closes_channel() {
    let (system, mut channel, ctx) = established();
    for sequence in [1, 2] {
        send_packet(
            system.as_raw_fd(),
            &ChannelPacket::KeyEvent(event_for(&ctx, sequence)),
        )
        .expect("send in order");
        assert!(channel.next_event().is_ok());
    }
    send_packet(
        system.as_raw_fd(),
        &ChannelPacket::KeyEvent(event_for(&ctx, 1)),
    )
    .expect("send reordered old event");
    let err = channel.next_event().expect_err("out-of-order must fail");
    assert!(
        matches!(
            err,
            ChannelError::Sequence {
                expected: 3,
                got: 1
            }
        ),
        "unexpected error: {err:?}"
    );
    assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
}

#[test]
fn wrong_channel_id_closes_channel() {
    let (system, mut channel, ctx) = established();
    let mut event = event_for(&ctx, 1);
    event.channel_id = encode_u128(0xdead);
    send_packet(system.as_raw_fd(), &ChannelPacket::KeyEvent(event)).expect("send");
    assert!(matches!(
        channel.next_event(),
        Err(ChannelError::BindingMismatch("channel_id"))
    ));
    assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
}

#[test]
fn binding_generation_mismatch_closes_channel() {
    for (field, expected) in [
        ("seat", "seat"),
        ("route", "input_route_generation"),
        ("keymap", "keymap_version"),
        ("reserved", "reserved_set_generation"),
    ] {
        let (system, mut channel, ctx) = established();
        let mut event = event_for(&ctx, 1);
        match field {
            "seat" => event.seat = Ref::opaque(KIND_SEAT, 1, 2),
            "route" => {
                event.input_route_generation = Ref::opaque(KIND_INPUT_ROUTE_GENERATION, 1, 2)
            }
            "keymap" => event.keymap_version = Ref::opaque(KIND_KEYMAP_VERSION, 1, 2),
            _ => event.reserved_set_generation = Ref::opaque(KIND_RESERVED_SET_GENERATION, 1, 2),
        }
        send_packet(system.as_raw_fd(), &ChannelPacket::KeyEvent(event)).expect("send");
        let err = channel.next_event().expect_err("mismatch must fail");
        assert!(
            matches!(err, ChannelError::BindingMismatch(actual) if actual == expected),
            "{field}: unexpected error {err:?}"
        );
        assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
    }
}

#[test]
fn malformed_and_oversized_packets_close_channel() {
    let duplicate_keys = br#"{"version":1,"version":1,"operation":"key_event"}"#;
    let unknown_field = br#"{"version":1,"operation":"key_event","extra":1}"#;
    let wrong_type = br#"{"version":"1","operation":"key_event"}"#;
    let trailing = br#"{"version":1,"operation":"key_event"} {}"#;
    let truncated = br#"{"version":1,"operation":"key_e"#;
    let oversized = vec![b' '; MAX_CHANNEL_PACKET + 1];
    let cases: Vec<(&str, &[u8])> = vec![
        ("duplicate keys", duplicate_keys),
        ("unknown field", unknown_field),
        ("wrong type", wrong_type),
        ("trailing data", trailing),
        ("truncated json", truncated),
        ("oversized", &oversized),
    ];
    for (label, bytes) in cases {
        let (system, mut channel, _ctx) = established();
        send_raw(system.as_raw_fd(), bytes).expect("send malformed packet");
        let err = channel
            .next_event()
            .expect_err("malformed packet must fail");
        assert!(
            matches!(err, ChannelError::Codec(_)),
            "{label}: unexpected error {err:?}"
        );
        assert!(matches!(channel.next_event(), Err(ChannelError::Closed)));
    }
}

#[test]
fn bind_mismatches_reply_rejected_with_c_r2_l_reason() {
    type BindCase = (&'static str, BindRejectReason, fn(&mut BindPacket));
    let cases: Vec<BindCase> = vec![
        ("channel_id", BindRejectReason::InvalidArgument, |bind| {
            bind.channel_id = encode_u128(0xbeef)
        }),
        (
            "first_sequence",
            BindRejectReason::InvalidArgument,
            |bind| bind.first_sequence = 2,
        ),
        ("login", BindRejectReason::NotAvailable, |bind| {
            bind.login = Ref::opaque(KIND_LOGIN, 1, 2)
        }),
        ("seat", BindRejectReason::NotAvailable, |bind| {
            bind.seat = Ref::opaque(KIND_SEAT, 1, 2)
        }),
        (
            "host_generation",
            BindRejectReason::StaleGeneration,
            |bind| bind.host_generation = Ref::opaque(KIND_HOST_GENERATION, 1, 2),
        ),
        (
            "route_generation",
            BindRejectReason::StaleGeneration,
            |bind| bind.input_route_generation = Ref::opaque(KIND_INPUT_ROUTE_GENERATION, 1, 2),
        ),
    ];
    for (label, reason, mutate) in cases {
        let (system, host) = raw_pair();
        let ctx = context();
        let mut bind = bind_for(&ctx);
        mutate(&mut bind);
        send_packet(system.as_raw_fd(), &ChannelPacket::Bind(bind)).expect("send bind");
        assert!(
            HostInputChannel::accept(host, &ctx).is_err(),
            "{label}: mismatched bind must be rejected"
        );
        let (result, reject_reason) = bind_ack(&system, ctx.system);
        assert_eq!(result, BIND_ACK_REJECTED, "{label}");
        assert_eq!(reject_reason.as_deref(), Some(reason.as_str()), "{label}");
        assert!(matches!(
            recv_packet(system.as_raw_fd(), &ctx.system),
            Err(ChannelError::Closed)
        ));
    }
}

#[test]
fn non_bind_first_packet_is_rejected_and_closes() {
    let (system, host) = raw_pair();
    let ctx = context();
    send_packet(
        system.as_raw_fd(),
        &ChannelPacket::KeyEvent(event_for(&ctx, 1)),
    )
    .expect("send key_event first");
    let err = match HostInputChannel::accept(host, &ctx) {
        Ok(_) => panic!("first packet must be bind"),
        Err(err) => err,
    };
    assert!(matches!(err, ChannelError::UnexpectedPacket));
    let (result, reason) = bind_ack(&system, ctx.system);
    assert_eq!(result, BIND_ACK_REJECTED);
    assert_eq!(reason.as_deref(), Some(REJECT_REASON_INVALID_ARGUMENT));
}

#[test]
fn peer_identity_mismatch_sends_unauthenticated_and_closes() {
    let (system, host) = raw_pair();
    let mut ctx = context();
    let real = me();
    ctx.system = ProcessInstance {
        uid: real.uid.wrapping_add(1),
        ..real
    };
    let err = match HostInputChannel::accept(host, &ctx) {
        Ok(_) => panic!("foreign peer must fail"),
        Err(err) => err,
    };
    assert!(matches!(err, ChannelError::Unauthenticated));
    let (result, reason) = bind_ack(&system, real);
    assert_eq!(result, BIND_ACK_REJECTED);
    assert_eq!(reason.as_deref(), Some(REJECT_REASON_UNAUTHENTICATED));
    assert!(matches!(
        recv_packet(system.as_raw_fd(), &real),
        Err(ChannelError::Closed)
    ));
}
