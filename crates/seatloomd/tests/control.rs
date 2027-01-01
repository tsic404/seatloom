use std::io::BufRead;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::process::{self, Command, Stdio};

use nix::sys::signal::{kill, Signal};
use nix::unistd::{getgid, getuid, Pid};
use seatloom_core::{Inbound, IssueRequest, OutputConfig, PeerIdentity, SeatConfig};
use seatloom_protocol::{ActivateProducer, Hello, Message, VersionRange};
use seatloom_sdk::{Client, ConnectOptions, EventKind, SdkError};
use seatloomd::account_history::ClearHistoryResult;
use seatloomd::control::{read_response, write_request, ControlRequest, ControlResponse};
use seatloomd::proc::{process_start_time, process_uid, verify_process_instance};
use seatloomd::{start, DaemonConfig, DaemonHandle};
use tempfile::TempDir;

struct Fixture {
    _dir: TempDir,
    handle: DaemonHandle,
}

fn fixture(authority_uid: u32) -> Fixture {
    let dir = tempfile::tempdir().expect("temp dir");
    let seat = SeatConfig {
        seat_id: 1,
        outputs: vec![OutputConfig::standard("primary", 320, 240)],
    };
    let handle = start(DaemonConfig {
        producer_socket: dir.path().join("producer.sock"),
        control_socket: dir.path().join("control.sock"),
        seat,
        authority_uid,
        trusted_supervisor: None,
    })
    .expect("daemon starts");
    Fixture { _dir: dir, handle }
}

fn control_call(stream: &mut UnixStream, request: ControlRequest) -> ControlResponse {
    write_request(stream, &request).expect("write request");
    read_response(stream)
        .expect("read response")
        .expect("response")
}

fn grant_and_issue(fixture: &Fixture) -> Vec<u8> {
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::GrantLogin {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid: getuid().as_raw(),
            authorized_outputs: None,
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let pid = process::id();
    let response = control_call(
        &mut stream,
        ControlRequest::IssueCredential {
            login_instance: 1,
            login_generation: 1,
            process_pid: pid,
            process_start_time: process_start_time(pid).expect("start time"),
            role: 1,
            purpose: 1,
            domain: 1,
            seat: 1,
        },
    );
    match response {
        ControlResponse::Ok { credential } => credential.expect("credential"),
        ControlResponse::Err { error } => panic!("issue failed: {error}"),
        other => panic!("unexpected response: {other:?}"),
    }
}

#[test]
fn control_issues_credentials_and_revokes() {
    let fixture = fixture(getuid().as_raw());
    let credential = grant_and_issue(&fixture);
    assert!(!credential.is_empty());
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::RevokeDomain {
            domain: 1,
            reason: "unavailable".to_string(),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
}

#[test]
fn control_rejects_untrusted_uid() {
    let fixture = fixture(getuid().as_raw().wrapping_add(1));
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::GrantLogin {
            login_instance: 1,
            login_generation: 1,
            domain: 1,
            seat: 1,
            uid: getuid().as_raw(),
            authorized_outputs: None,
        },
    );
    match response {
        ControlResponse::Err { error } => assert_eq!(error, "unauthorized"),
        other => panic!("expected unauthorized, got {other:?}"),
    }
}

#[test]
fn control_clear_account_history_echoes_only_the_target_and_rejects_untrusted_uid() {
    let trusted = fixture(getuid().as_raw());
    let mut stream = UnixStream::connect(trusted.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::ClearAccountHistory {
            request_ref: "clear-req-1".to_string(),
            logical_seat_ref: "seat-ref-1".to_string(),
            binding_generation: 7,
            authorization_context: None,
        },
    );
    match response {
        ControlResponse::ClearAccountHistory {
            result,
            request_ref,
            logical_seat_ref,
            binding_generation,
        } => {
            assert_eq!(result, ClearHistoryResult::Unavailable);
            assert_eq!(request_ref, "clear-req-1");
            assert_eq!(logical_seat_ref, "seat-ref-1");
            assert_eq!(binding_generation, 7);
        }
        other => panic!("expected a clear reply, got {other:?}"),
    }

    let denied = fixture(getuid().as_raw().wrapping_add(1));
    let mut stream = UnixStream::connect(denied.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::ClearAccountHistory {
            request_ref: "clear-req-1".to_string(),
            logical_seat_ref: "seat-ref-1".to_string(),
            binding_generation: 7,
            authorization_context: None,
        },
    );
    match response {
        ControlResponse::Err { error } => assert_eq!(error, "unauthorized"),
        other => panic!("expected unauthorized, got {other:?}"),
    }
}

#[test]
fn producer_endpoint_is_connectable_from_user_sessions_while_control_stays_private() {
    let fixture = fixture(getuid().as_raw());
    let producer_mode = std::fs::metadata(fixture.handle.producer_path())
        .expect("producer socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        producer_mode, 0o666,
        "the user-domain producer connects itself, so the endpoint must be reachable from its UID"
    );
    let control_mode = std::fs::metadata(fixture.handle.control_path())
        .expect("control socket metadata")
        .permissions()
        .mode()
        & 0o777;
    assert_eq!(
        control_mode, 0o600,
        "the control endpoint stays closed to user sessions"
    );
    let connection = seatloom_sdk::transport::SeqPacket::connect(fixture.handle.producer_path())
        .expect("a local peer connects to the producer endpoint before authorization");
    drop(connection);
}

#[test]
fn control_revoke_reaches_the_producer() {
    let fixture = fixture(getuid().as_raw());
    let credential = grant_and_issue(&fixture);
    let client = Client::connect(ConnectOptions::new(
        fixture.handle.producer_path(),
        credential,
    ))
    .expect("producer connects");
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    let response = control_call(
        &mut stream,
        ControlRequest::RevokeDomain {
            domain: 1,
            reason: "unavailable".to_string(),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let mut found = false;
    for _ in 0..20 {
        match client.next_event(Some(std::time::Duration::from_millis(200))) {
            Ok(event) if matches!(event.kind, EventKind::Revoked { .. }) => {
                assert_eq!(event.request_id, 0);
                found = true;
                break;
            }
            Ok(_) => continue,
            Err(SdkError::Timeout) => continue,
            Err(err) => panic!("unexpected error: {err}"),
        }
    }
    assert!(found, "revoked event missing");
}

#[test]
fn proc_identity_is_bound_to_start_time_and_uid() {
    let pid = process::id();
    let start = process_start_time(pid).expect("start time");
    assert_eq!(process_uid(pid), Some(getuid().as_raw()));
    assert!(verify_process_instance(pid, start, getuid().as_raw()));
    assert!(!verify_process_instance(pid, start + 1, getuid().as_raw()));
    assert!(!verify_process_instance(pid, start, getuid().as_raw() + 1));
}

#[test]
fn control_drives_trusted_ui_lifecycle_quarantine_and_trace() {
    let fixture = fixture(getuid().as_raw());
    let mut stream = UnixStream::connect(fixture.handle.control_path()).expect("control connect");

    // Trusted UI layers are created by the system control plane.
    let response = control_call(
        &mut stream,
        ControlRequest::TrustedLayerShow {
            output_id: 1,
            kind: "safety_base".to_string(),
            visible_order: 1,
            opaque: true,
            covers_output: true,
        },
    );
    let layer_id = match response {
        ControlResponse::Layer { layer_id } => layer_id,
        other => panic!("expected layer, got {other:?}"),
    };
    assert!(layer_id > 0);

    let response = control_call(&mut stream, ControlRequest::SeatStatus);
    match response {
        ControlResponse::Seat {
            state,
            input_sealed,
            trace_events,
            ..
        } => {
            assert!(!state.is_empty());
            assert!(input_sealed);
            assert!(trace_events >= 1);
        }
        other => panic!("expected seat status, got {other:?}"),
    }

    // Quarantine isolates the current generation; only a newer generation
    // clears it.
    let response = control_call(
        &mut stream,
        ControlRequest::QuarantineOutput {
            output_id: 1,
            reason: "trusted_coverage_unproven".to_string(),
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let response = control_call(&mut stream, ControlRequest::SeatStatus);
    match response {
        ControlResponse::Seat {
            quarantined_outputs,
            ..
        } => assert_eq!(quarantined_outputs, vec![1]),
        other => panic!("expected seat status, got {other:?}"),
    }
    let response = control_call(
        &mut stream,
        ControlRequest::ReprobeOutput {
            output_id: 1,
            generation: 2,
        },
    );
    assert!(matches!(response, ControlResponse::Ok { .. }));
    let response = control_call(&mut stream, ControlRequest::SeatStatus);
    match response {
        ControlResponse::Seat {
            quarantined_outputs,
            ..
        } => assert!(quarantined_outputs.is_empty()),
        other => panic!("expected seat status, got {other:?}"),
    }

    // Sealed ordinary input is dropped and never replayed.
    let response = control_call(
        &mut stream,
        ControlRequest::InputRoute {
            device_id: 10,
            device_generation: 1,
            seat_id: 1,
            seat_generation: 1,
            route_generation: 0,
            authorization_generation: 1,
            trust: "ordinary".to_string(),
            kind: "keyboard".to_string(),
            challenge_id: None,
            challenge_generation: None,
        },
    );
    match response {
        ControlResponse::Route { routed, .. } => assert!(!routed),
        other => panic!("expected route, got {other:?}"),
    }

    // VT handoff is not part of this narrowed production entry and must
    // report unavailable without changing the Seat state.
    let response = control_call(
        &mut stream,
        ControlRequest::SeatVtYield {
            trusted_coverage_proven: true,
            stop_scan_proven: true,
        },
    );
    assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));
    let response = control_call(
        &mut stream,
        ControlRequest::SeatVtResume {
            device_reprobed: true,
            new_device_generation: 3,
            target: "greeter".to_string(),
        },
    );
    assert!(matches!(response, ControlResponse::Err { error } if error == "unavailable"));

    let response = control_call(&mut stream, ControlRequest::TraceDump);
    match response {
        ControlResponse::Trace { json } => {
            assert!(json.contains("event_schema_version"));
            assert!(!json.contains("credential"));
            assert!(!json.contains("/dev/"));
        }
        other => panic!("expected trace, got {other:?}"),
    }
}

#[test]
fn credential_bound_to_a_real_child_process_activates_that_peer() {
    let fixture = fixture(getuid().as_raw());
    let mut control = UnixStream::connect(fixture.handle.control_path()).expect("control connect");
    assert!(matches!(
        control_call(
            &mut control,
            ControlRequest::GrantLogin {
                login_instance: 1,
                login_generation: 1,
                domain: 1,
                seat: 1,
                uid: getuid().as_raw(),
                authorized_outputs: None,
            },
        ),
        ControlResponse::Ok { .. }
    ));

    let mut shell = Command::new("/bin/sh")
        .arg("-c")
        .arg("sleep 30 & echo $!; wait")
        .stdout(Stdio::piped())
        .spawn()
        .expect("spawn session agent");
    let mut output = std::io::BufReader::new(shell.stdout.take().expect("shell stdout"));
    let mut line = String::new();
    output.read_line(&mut line).expect("read child pid");
    let child_pid: u32 = line.trim().parse().expect("child pid");
    let child_start = process_start_time(child_pid).expect("child start time");
    let uid = getuid().as_raw();
    let gid = getgid().as_raw();
    assert_eq!(process_uid(child_pid), Some(uid));

    let engine = fixture.handle.engine();
    let peer = PeerIdentity {
        pid: child_pid,
        uid,
        gid,
        start_time: Some(child_start),
    };
    let first = engine.lock().expect("engine").open_connection(peer);
    let hello = Message::Hello(Hello {
        versions: vec![VersionRange {
            major: 1,
            minor_min: 0,
            minor_max: 2,
        }],
        required: vec!["buffer.v1".to_string()],
        optional: Vec::new(),
    });
    {
        let mut engine = engine.lock().expect("engine");
        let welcome = engine.handle(
            first,
            Inbound {
                message: hello.clone(),
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(welcome.out[0].message, Message::Welcome(_)));
    }
    let wrong = engine
        .lock()
        .expect("engine")
        .issue_credential(IssueRequest {
            login_instance: 1,
            login_generation: 1,
            process_pid: process::id(),
            process_start_time: process_start_time(process::id()).expect("test start"),
            role: 1,
            purpose: 1,
            domain: 1,
            seat: 1,
        })
        .expect("credential for the wrong process");
    let rejected = engine.lock().expect("engine").handle(
        first,
        Inbound {
            message: Message::ActivateProducer(ActivateProducer { credential: wrong }),
            request_id: 2,
            generation: 0,
            fds: Vec::new(),
        },
    );
    assert!(rejected.close, "a mismatched peer must be refused");
    assert!(matches!(rejected.out[0].message, Message::Error(_)));

    let second = engine.lock().expect("engine").open_connection(peer);
    {
        let mut engine = engine.lock().expect("engine");
        let welcome = engine.handle(
            second,
            Inbound {
                message: hello,
                request_id: 1,
                generation: 0,
                fds: Vec::new(),
            },
        );
        assert!(matches!(welcome.out[0].message, Message::Welcome(_)));
    }
    let credential = engine
        .lock()
        .expect("engine")
        .issue_credential(IssueRequest {
            login_instance: 1,
            login_generation: 1,
            process_pid: child_pid,
            process_start_time: child_start,
            role: 1,
            purpose: 1,
            domain: 1,
            seat: 1,
        })
        .expect("credential for the child");
    let accepted = engine.lock().expect("engine").handle(
        second,
        Inbound {
            message: Message::ActivateProducer(ActivateProducer { credential }),
            request_id: 2,
            generation: 0,
            fds: Vec::new(),
        },
    );
    assert!(!accepted.close, "the child peer must activate");
    assert!(matches!(
        accepted.out[0].message,
        Message::ProducerActive(_)
    ));

    let _ = kill(Pid::from_raw(child_pid as i32), Signal::SIGKILL);
    let _ = shell.kill();
    let _ = shell.wait();
}
