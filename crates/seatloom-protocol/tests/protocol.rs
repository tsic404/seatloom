use std::path::Path;

use seatloom_protocol::fixtures::{run_dir, CaseOutcome};
use seatloom_protocol::*;

fn conformance_dir() -> std::path::PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../conformance")
}

#[test]
fn conformance_fixtures_pass() {
    let outcomes = run_dir(&conformance_dir()).expect("fixtures load");
    assert!(!outcomes.is_empty());
    let failures: Vec<String> = outcomes
        .iter()
        .filter_map(|(name, outcome)| match outcome {
            CaseOutcome::Pass => None,
            CaseOutcome::Fail(reason) => Some(format!("{name}: {reason}")),
        })
        .collect();
    assert!(failures.is_empty(), "fixture failures: {failures:#?}");
}

#[test]
fn header_roundtrip_and_record_checks() {
    let header = Header::new(Kind::Hello, 9, 0, 3, 0);
    let encoded = header.encode();
    let decoded = Header::decode(&encoded).expect("header decodes");
    assert_eq!(decoded, header);
    let mut record = encoded.to_vec();
    record.extend_from_slice(&[1, 2, 3]);
    let (parsed, payload) = parse_record(&record, 0).expect("record parses");
    assert_eq!(parsed, header);
    assert_eq!(payload, &[1, 2, 3]);

    assert_eq!(
        parse_record(&record, 1).unwrap_err(),
        WireError::FdCountMismatch
    );
    assert_eq!(
        parse_record(&record[..record.len() - 1], 0).unwrap_err(),
        WireError::Truncated
    );
    record.push(4);
    assert_eq!(
        parse_record(&record, 0).unwrap_err(),
        WireError::TrailingBytes
    );
}

#[test]
fn hello_negotiation_picks_highest_shared_minor() {
    let hello = Hello {
        versions: vec![
            VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            },
            VersionRange {
                major: 2,
                minor_min: 0,
                minor_max: 9,
            },
        ],
        required: vec!["buffer.v1".to_string()],
        optional: vec!["scene.v1".to_string()],
    };
    assert_eq!(hello.best_minor(1, 1), Some(1));
    assert_eq!(hello.best_minor(1, 3), None);
    assert_eq!(hello.best_minor(2, 0), Some(0));

    let decoded = Hello::decode(&hello.encode().expect("hello encodes")).expect("hello decodes");
    assert_eq!(decoded, hello);

    let invalid = Hello {
        versions: vec![VersionRange {
            major: 1,
            minor_min: 3,
            minor_max: 2,
        }],
        required: Vec::new(),
        optional: Vec::new(),
    };
    assert_eq!(
        invalid.encode().unwrap_err(),
        WireError::InvalidVersionRange
    );
}

fn sample_output() -> OutputView {
    OutputView {
        alias: "primary".to_string(),
        output_id: 4,
        output_generation: 2,
        width: 1920,
        height: 1080,
        logical: Rect {
            x: 0,
            y: 0,
            width: 1920,
            height: 1080,
        },
        scale_num: 1,
        scale_den: 1,
        transform: 0,
        color_formats: vec!["rgb".to_string()],
        color_spaces: vec!["srgb".to_string()],
        transfer_functions: vec!["srgb".to_string()],
        refresh_min_mhz: 48_000,
        refresh_max_mhz: 144_000,
        layout_generation: 3,
        effects: vec![EffectRef {
            id: "blur".to_string(),
            version: 1,
        }],
    }
}

fn samples() -> Vec<Message> {
    vec![
        Message::Hello(Hello {
            versions: vec![VersionRange {
                major: 1,
                minor_min: 0,
                minor_max: 2,
            }],
            required: vec!["buffer.v1".to_string()],
            optional: Vec::new(),
        }),
        Message::Welcome(Welcome {
            version_major: 1,
            version_minor: 0,
            capabilities: vec!["buffer.v1".to_string()],
            capability_generation: 1,
        }),
        Message::Unsupported(Unsupported {
            reason: Reason::Unsupported,
            detail: Some("no common version".to_string()),
        }),
        Message::ActivateProducer(ActivateProducer {
            credential: vec![1, 2, 3],
        }),
        Message::ProducerActive(ProducerActive {
            producer_id: 7,
            domain_id: 8,
            seat_id: 9,
            connection_generation: 1,
            authorization_generation: 2,
        }),
        Message::GetOutputs,
        Message::Outputs(Outputs {
            output_revision: 5,
            outputs: vec![sample_output()],
        }),
        Message::GetCapabilities(GetCapabilities {
            output_id: 4,
            output_generation: 2,
        }),
        Message::Capabilities(Capabilities {
            output_id: 4,
            output_generation: 2,
            capability_generation: 3,
            formats: vec![Format {
                fourcc: 0x3432_5258,
                modifier: 0,
            }],
            sync_types: vec![1],
            modes: vec!["buffer".to_string()],
            budget: 1024,
            effects: vec![EffectRef {
                id: "blur".to_string(),
                version: 1,
            }],
            capabilities: vec!["buffer.v1".to_string(), "input.v1".to_string()],
            negotiated_generation: 2,
        }),
        Message::Close,
        Message::CloseAck,
        Message::RegisterBuffer(BufferDescriptor {
            width: 1920,
            height: 1080,
            fourcc: 0x3432_5258,
            modifier: 0,
            planes: vec![PlaneDesc {
                fd_slot: 0,
                offset: 0,
                stride: 7680,
            }],
            sync_type: 1,
        }),
        Message::BufferRegistered(BufferRegistered {
            buffer_id: 11,
            buffer_generation: 1,
        }),
        Message::ReleaseBuffer(ReleaseBuffer {
            buffer_id: 11,
            buffer_generation: 1,
        }),
        Message::BufferRetired(BufferRetired {
            event_id: 3,
            buffer_id: 11,
            buffer_generation: 1,
            request_complete: false,
        }),
        Message::BufferDestroyed(BufferDestroyed {
            event_id: 4,
            buffer_id: 11,
            buffer_generation: 1,
            request_complete: true,
        }),
        Message::SubmitBuffer(SubmitBuffer {
            frame_id: 1,
            output_id: 4,
            output_generation: 2,
            capability_generation: 3,
            buffer_id: 11,
            buffer_generation: 1,
            content_revision: 1,
            damage: vec![Rect {
                x: 0,
                y: 0,
                width: 1920,
                height: 1080,
            }],
            desired_present_time_ns: Some(1234),
            acquire_fence_slot: 0,
            color_space: Some("srgb".to_string()),
            transfer_function: Some("srgb".to_string()),
            transform: Some(0),
            host_generation: Some([7u8; 16]),
            launch_id: Some([9u8; 16]),
            window: Some(77),
            view: Some(88),
            host_hit_revision: Some(5),
        }),
        Message::Accepted(Accepted {
            event_id: 5,
            frame_id: 1,
            snapshot_id: 2,
            request_complete: false,
        }),
        Message::Presented(Presented {
            event_id: 6,
            frame_id: 1,
            snapshot_id: 2,
            output_id: 4,
            output_generation: 2,
            output_frame_id: 100,
            monotonic_time_ns: 999,
            request_complete: false,
        }),
        Message::Discarded(Discarded {
            event_id: 7,
            frame_id: 1,
            snapshot_id: 2,
            reason: DiscardReason::Revoked,
            request_complete: false,
        }),
        Message::BufferReusable(BufferReusable {
            event_id: 8,
            frame_id: 1,
            snapshot_id: 2,
            buffer_id: 11,
            buffer_generation: 1,
            ticket_id: 3,
            reason: ReuseReason::AllReadersReleased,
            request_complete: true,
        }),
        Message::OutputsChanged(OutputsChanged {
            event_id: 9,
            output_revision: 6,
            authorization_generation: 3,
        }),
        Message::CapabilitiesChanged(CapabilitiesChanged {
            event_id: 10,
            output_id: 4,
            output_generation: 2,
            capability_generation: 4,
            capabilities: vec!["buffer.v1".to_string()],
            negotiated_generation: 3,
        }),
        Message::Revoked(Revoked {
            event_id: 11,
            domain_id: 8,
            authorization_generation: 4,
            barrier_id: 5,
            reason: Reason::Unavailable,
        }),
        Message::InputEvent(InputEvent {
            event_id: 12,
            device_id: 77,
            kind: InputEventKind::Touch,
            code: 0,
            pressed: false,
            x: 160,
            y: 120,
            contact_id: 5,
            phase: TouchPhase::Up,
        }),
        Message::Error(ProtocolError {
            reason: Reason::Busy,
            detail: Some("connection busy".to_string()),
            request_complete: false,
        }),
    ]
}

#[test]
fn every_message_kind_roundtrips() {
    for message in samples() {
        let payload = message.encode_payload().expect("message encodes");
        let decoded = Message::decode_payload(message.kind(), &payload).expect("message decodes");
        assert_eq!(decoded, message, "kind {}", message.kind().name());
        let record = encode_record(&message, 42, 1, 0).expect("record encodes");
        let (header, _) = parse_record(&record, 0).expect("record parses");
        assert_eq!(header.kind, message.kind());
        assert_eq!(header.request_id, 42);
        assert_eq!(header.generation, 1);
    }
}

#[test]
fn unknown_optional_tlv_is_ignored_and_required_is_rejected() {
    let optional = [
        0x09u8, 0x00, 0x03, 0x00, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    let mut payload = Message::Accepted(Accepted {
        event_id: 1,
        frame_id: 2,
        snapshot_id: 3,
        request_complete: false,
    })
    .encode_payload()
    .unwrap();
    payload.extend_from_slice(&optional);
    let decoded = Message::decode_payload(Kind::Accepted, &payload).expect("optional ignored");
    assert_eq!(
        decoded,
        Message::Accepted(Accepted {
            event_id: 1,
            frame_id: 2,
            snapshot_id: 3,
            request_complete: false,
        })
    );

    let required = [
        0x0bu8, 0x00, 0x03, 0x01, 0x04, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00,
    ];
    payload.extend_from_slice(&required);
    assert_eq!(
        Message::decode_payload(Kind::Accepted, &payload).unwrap_err(),
        WireError::UnknownRequiredTag(11)
    );
}

#[test]
fn error_codes_are_stable() {
    for (name, code) in [
        ("invalid", 1),
        ("unsupported", 2),
        ("unavailable", 3),
        ("not_ready", 4),
        ("resync_required", 5),
        ("backpressure", 6),
        ("budget_exceeded", 7),
        ("fence_timeout", 8),
        ("device_lost", 9),
        ("conflict", 10),
        ("busy", 11),
        ("compile_failed", 12),
    ] {
        assert_eq!(Reason::from_name(name).expect("known reason").code(), code);
        assert_eq!(Reason::from_code(code).expect("known code").name(), name);
    }
    assert_eq!(Kind::from_code(25), Ok(Kind::Error));
    assert_eq!(Kind::from_name("presented"), Some(Kind::Presented));
    assert!(Kind::from_name("bogus").is_none());
}

/// Both supported wire versions must keep querying each other. The new
/// `capabilities`/`negotiated_generation` fields are optional TLVs, so a 1.0
/// decoder ignores them and a 1.0 encoder's payload decodes with empty/zero
/// values.
#[test]
fn capabilities_queries_are_bidirectional_between_supported_versions() {
    let current = Message::Capabilities(Capabilities {
        output_id: 4,
        output_generation: 2,
        capability_generation: 3,
        formats: vec![Format {
            fourcc: 0x3432_5258,
            modifier: 0,
        }],
        sync_types: vec![1],
        modes: vec!["buffer".to_string()],
        budget: 1024,
        effects: Vec::new(),
        capabilities: vec!["buffer.v1".to_string()],
        negotiated_generation: 2,
    });
    let payload = current.encode_payload().expect("encode");

    // A 1.0 decoder knows tags 1..8 only; optional tags must not make it fail.
    let legacy = TlvReader::parse_known(&payload, &[1, 2, 3, 4, 5, 6, 7, 8])
        .expect("a 1.0 decoder ignores optional tags");
    assert_eq!(legacy.u64(1).expect("output id"), 4);
    assert_eq!(legacy.u32(2).expect("output generation"), 2);
    assert_eq!(legacy.u32(3).expect("capability generation"), 3);
    assert_eq!(legacy.u64(7).expect("budget"), 1024);

    // A 1.0 encoder omits the new tags; the current decoder accepts it.
    let mut writer = TlvWriter::new();
    writer.u64(1, 4);
    writer.u32(2, 2);
    writer.u32(3, 3);
    writer.list(4, Vec::new());
    writer.list(5, Vec::new());
    writer.list(6, Vec::new());
    writer.u64(7, 1024);
    writer.list(8, Vec::new());
    let legacy = Message::decode_payload(Kind::Capabilities, &writer.finish())
        .expect("a 1.0 payload decodes");
    match legacy {
        Message::Capabilities(caps) => {
            assert!(caps.capabilities.is_empty());
            assert_eq!(caps.negotiated_generation, 0);
        }
        other => panic!("expected capabilities, got {other:?}"),
    }

    let changed = Message::CapabilitiesChanged(CapabilitiesChanged {
        event_id: 9,
        output_id: 4,
        output_generation: 2,
        capability_generation: 3,
        capabilities: vec!["buffer.v1".to_string()],
        negotiated_generation: 2,
    });
    let payload = changed.encode_payload().expect("encode");
    let legacy = TlvReader::parse_known(&payload, &[1, 2, 3, 4])
        .expect("a 1.0 decoder ignores optional tags");
    assert_eq!(legacy.u64(1).expect("event id"), 9);
    assert_eq!(legacy.u32(4).expect("capability generation"), 3);

    let mut writer = TlvWriter::new();
    writer.u64(1, 9);
    writer.u64(2, 4);
    writer.u32(3, 2);
    writer.u32(4, 3);
    match Message::decode_payload(Kind::CapabilitiesChanged, &writer.finish())
        .expect("a 1.0 payload decodes")
    {
        Message::CapabilitiesChanged(changed) => {
            assert!(changed.capabilities.is_empty());
            assert_eq!(changed.negotiated_generation, 0);
        }
        other => panic!("expected capabilities_changed, got {other:?}"),
    }
}
