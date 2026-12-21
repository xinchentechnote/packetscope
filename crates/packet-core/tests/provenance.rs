//! P5.3 T10：从原报文逐字节重建字段，反查并验证协议实例隔离。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use packet_core::{AnalysisEngine, Session};
use packet_fixtures::{
    streams::CHAT_FRAME, tcp_over_ipv4_over_ethernet, udp_over_ipv4_over_ethernet,
};
use packet_model::{
    CapturedPacket, DecodedMessage, LinkType, MessageDetail, MessageId, PacketId, SourceSpan,
    Timestamp,
};

const CHAT: &str = include_str!("../../../protocols/examples/chat.psl");

fn packet(id: u64, data: Vec<u8>) -> CapturedPacket {
    CapturedPacket {
        id: PacketId(id),
        timestamp: Timestamp::from_unix_micros(id),
        interface_id: 0,
        link_type: LinkType::Ethernet,
        captured_len: data.len() as u32,
        original_len: data.len() as u32,
        data: data.into(),
    }
}

fn tcp(port: u16, offset: u32, payload: &[u8]) -> Vec<u8> {
    tcp_over_ipv4_over_ethernet(
        [10, 0, 0, 1].into(),
        [10, 0, 0, 2].into(),
        port,
        8080,
        101 + offset,
        0,
        0x18,
        payload,
    )
}

fn analyze(frames: Vec<Vec<u8>>) -> AnalysisEngine {
    let mut engine = AnalysisEngine::new_default();
    engine.load_protocol(CHAT, "test").unwrap();
    for (i, data) in frames.into_iter().enumerate() {
        engine
            .ingest_packet(&packet(1 + i as u64 * 2, data))
            .unwrap();
    }
    engine.finish().unwrap();
    engine
}

fn rebuild(session: &Session, spans: impl IntoIterator<Item = SourceSpan>) -> Vec<u8> {
    let mut bytes = Vec::new();
    for s in spans {
        let pkt = session.packet(s.packet_id).unwrap();
        bytes.extend_from_slice(
            &pkt.data[s.packet_offset as usize..(s.packet_offset + s.length) as usize],
        );
    }
    bytes
}

fn verify(session: &Session, msg: &DecodedMessage) {
    assert_eq!(
        rebuild(session, msg.source_spans.iter().copied()),
        msg.bytes
    );
    let MessageDetail::Parsed(tree) = &msg.detail else {
        panic!("missing fields")
    };
    for f in &tree.fields {
        assert_eq!(rebuild(session, msg.field_sources(f)), f.raw);
        for s in msg.field_sources(f) {
            for i in 0..s.length {
                let (hit, offset) = session
                    .locate_packet_byte(s.packet_id, s.packet_offset + i)
                    .unwrap();
                assert_eq!(hit.id, msg.id);
                assert_eq!(
                    msg.stream_offset + u64::from(offset),
                    s.stream_offset + u64::from(i)
                );
                assert!(hit.fields_at(offset).contains(&f));
            }
        }
    }
    assert_eq!(msg.sources_for_range(u32::MAX, 2).count(), 0);
    assert_eq!(msg.sources_for_range(msg.frame_len, 1).count(), 0);
}

#[test]
fn interleaved_flows_cross_packet_field_and_multiple_frames() {
    let mut engine = analyze(vec![
        tcp(9001, 0, &CHAT_FRAME[..11]),
        tcp(9002, 0, CHAT_FRAME),
        tcp(9001, 11, &[&CHAT_FRAME[11..], CHAT_FRAME].concat()),
    ]);
    for i in 1..=3 {
        engine.parse_message_detail(MessageId(i)).unwrap();
    }
    let s = engine.session();
    assert_eq!(s.message_count(), 3);
    let split = s.message(MessageId(2)).unwrap();
    assert_eq!(split.source_packets.first, PacketId(1));
    assert_eq!(split.source_packets.last, PacketId(3));
    assert_eq!(
        split.sources_for_range(10, 2).collect::<Vec<_>>(),
        [
            SourceSpan {
                packet_id: PacketId(1),
                packet_offset: 64,
                stream_offset: 10,
                length: 1
            },
            SourceSpan {
                packet_id: PacketId(3),
                packet_offset: 54,
                stream_offset: 11,
                length: 1
            },
        ]
    );
    assert_eq!(
        s.messages_for_packet(PacketId(2))
            .map(|m| m.id.0)
            .collect::<Vec<_>>(),
        [1]
    );
    assert_eq!(
        s.messages_for_packet(PacketId(3))
            .map(|m| m.id.0)
            .collect::<Vec<_>>(),
        [2, 3]
    );
    assert_eq!(
        s.locate_packet_byte(PacketId(3), 55).unwrap().0.id,
        MessageId(3)
    );
    assert!(s.locate_packet_byte(PacketId(3), 53).is_none());
    assert!(s.locate_packet_byte(PacketId(3), 67).is_none());
    for msg in s.messages() {
        verify(s, msg);
    }
}

#[test]
fn retransmitted_prefix_and_pending_overlap_do_not_steal_bytes() {
    let mut engine = analyze(vec![
        tcp(9001, 0, &CHAT_FRAME[..4]),
        tcp(9001, 7, &CHAT_FRAME[7..9]),
        tcp(9001, 2, &CHAT_FRAME[2..]),
        tcp(9001, 0, CHAT_FRAME),
    ]);
    engine.parse_message_detail(MessageId(1)).unwrap();
    let s = engine.session();
    let msg = s.message(MessageId(1)).unwrap();
    assert_eq!(
        msg.source_spans
            .iter()
            .map(|p| (p.packet_id.0, p.packet_offset, p.length))
            .collect::<Vec<_>>(),
        [(1, 54, 4), (3, 56, 3), (2, 54, 2), (3, 61, 3)]
    );
    assert_eq!(s.messages_for_packet(PacketId(3)).count(), 1);
    assert_eq!(s.messages_for_packet(PacketId(4)).count(), 0);
    assert!(s.locate_packet_byte(PacketId(3), 59).is_none());
    verify(s, msg);
}

#[test]
fn gap_resume_advances_the_packet_coordinate_too() {
    let mut engine = analyze(vec![
        tcp(9001, 0, &CHAT_FRAME[..6]),
        tcp(9001, 9, &[&CHAT_FRAME[9..], CHAT_FRAME].concat()),
    ]);
    engine.parse_message_detail(MessageId(1)).unwrap();
    let s = engine.session();
    let msg = s.message(MessageId(1)).unwrap();
    assert_eq!(msg.stream_offset, 12);
    assert_eq!(msg.source_spans[0].packet_offset, 57);
    assert!(s.locate_packet_byte(PacketId(2), 56).is_none());
    verify(s, msg);
}

#[test]
fn vlan_and_link_padding_do_not_change_application_bytes() {
    let mut data = tcp(9001, 0, CHAT_FRAME);
    data.splice(12..12, [0x81, 0x00, 0, 1]);
    data.extend_from_slice(CHAT_FRAME);
    let mut engine = analyze(vec![data]);
    assert_eq!(engine.session().message_count(), 1);
    engine.parse_message_detail(MessageId(1)).unwrap();
    let s = engine.session();
    let msg = s.message(MessageId(1)).unwrap();
    assert_eq!(msg.source_spans[0].packet_offset, 58);
    verify(s, msg);
}

#[test]
fn udp_respects_declared_length_and_uses_datagram_coordinates() {
    let mut engine = AnalysisEngine::new_default();
    engine
        .load_protocol(
            "protocol U v1.0.0 { transport udp; framing per_datagram; message M {u8 x;} }",
            "udp",
        )
        .unwrap();
    let mut data =
        udp_over_ipv4_over_ethernet([10, 0, 0, 1].into(), [10, 0, 0, 2].into(), 1, 2, b"xy");
    data[38..40].copy_from_slice(&9u16.to_be_bytes());
    engine.ingest_packet(&packet(4, data)).unwrap();
    engine.finish().unwrap();
    engine.parse_message_detail(MessageId(1)).unwrap();
    let s = engine.session();
    let msg = s.message(MessageId(1)).unwrap();
    assert_eq!(&msg.bytes[..], b"x");
    assert_eq!(
        msg.source_spans[0],
        SourceSpan {
            packet_id: PacketId(1),
            packet_offset: 42,
            stream_offset: 0,
            length: 1
        }
    );
    verify(s, msg);
}

#[test]
fn replay_same_name_schema_keeps_old_lazy_details_and_source_ids() {
    let mut first = analyze(vec![
        tcp(9001, 0, &CHAT_FRAME[..8]),
        tcp(9001, 8, &CHAT_FRAME[8..]),
    ]);
    let changed = CHAT
        .replace("json_body", "new_body")
        .replace("v0.1.0", "v2.0.0");
    assert!(first.reanalyze_protocol("invalid", "bad").is_err());
    let mut second = first.reanalyze_protocol(&changed, "updated").unwrap();
    assert!(
        first
            .set_protocol(second.registry().get("CHAT").unwrap())
            .is_err()
    );
    assert!(
        first
            .load_protocol(&CHAT.replace("CHAT", "OTHER"), "other")
            .is_err()
    );
    assert!(first.registry().get("OTHER").is_err());
    assert!(matches!(
        first.session().messages()[0].detail,
        MessageDetail::NotParsed
    ));
    *first.registry_mut() = packet_parser::ProtocolRegistry::new();
    for (engine, version, body) in [
        (&mut second, "v2.0.0", "new_body"),
        (&mut first, "v0.1.0", "json_body"),
    ] {
        engine.parse_message_detail(MessageId(1)).unwrap();
        let s = engine.session();
        assert_eq!(s.source_packet_id(PacketId(2)), Some(PacketId(3)));
        let msg = s.message(MessageId(1)).unwrap();
        assert_eq!(msg.protocol_version.as_deref(), Some(version));
        assert_eq!(msg.fields_at(10)[0].name, body);
        verify(s, msg);
    }
}

#[test]
fn global_budget_charges_sources_and_evicts_oldest_buffered_flow() {
    use packet_model::{CloseReason, FlowId, TcpFlowState};
    let mut probe = AnalysisEngine::new_default();
    probe.load_protocol(CHAT, "test").unwrap();
    probe
        .ingest_packet(&packet(1, tcp(9001, 0, &CHAT_FRAME[..6])))
        .unwrap();
    let usage = probe.resource_usage();
    assert_eq!(usage.framing.payload, 6);
    assert!(usage.framing.metadata > 0 && usage.index_bytes > 0);
    let mut engine = AnalysisEngine::new(
        packet_core::Config {
            max_buffered_bytes: usage.buffered_bytes(),
            ..Default::default()
        },
        Default::default(),
    );
    engine.load_protocol(CHAT, "test").unwrap();
    for (id, port, data) in [
        (1, 9000, CHAT_FRAME),
        (2, 9001, &CHAT_FRAME[..6]),
        (3, 9002, &CHAT_FRAME[..6]),
    ] {
        engine
            .ingest_packet(&packet(id, tcp(port, 0, data)))
            .unwrap();
        assert!(engine.resource_usage().buffered_bytes() <= usage.buffered_bytes());
    }
    assert_eq!(engine.resource_usage().active_flows, 2);
    assert_eq!(
        engine.session().finished_flow(FlowId(2)).unwrap().state,
        TcpFlowState::Closed(CloseReason::BufferLimit)
    );
    let summary = engine.summary();
    assert!(summary.has_errors());
    assert_eq!(summary.stream_issues[0].code, "buffer_budget");
    assert_eq!(summary.stream_issues[0].flow_id, 2);
    assert_eq!(summary.stream_issues[1].stream_offset, Some(0));
    assert_eq!(summary.stream_issues[1].end_offset, Some(6));
    engine
        .ingest_packet(&packet(4, tcp(9002, 6, &CHAT_FRAME[6..])))
        .unwrap();
    assert_eq!(engine.resource_usage().buffered_bytes(), 0);
    assert_eq!(engine.session().message_count(), 2);
    engine.finish().unwrap();
    assert_eq!(engine.resource_usage().index_bytes, 0);
}

#[test]
fn out_of_order_budget_and_diagnostic_caps_never_hide_failure() {
    for limit in [0, 1, 10] {
        let mut engine = AnalysisEngine::new(
            packet_core::Config {
                max_buffered_bytes: 1,
                max_stream_issues: limit,
                ..Default::default()
            },
            Default::default(),
        );
        engine
            .ingest_packet(&packet(1, tcp(9001, 0, b"a")))
            .unwrap();
        engine
            .ingest_packet(&packet(2, tcp(9001, 4, b"x")))
            .unwrap();
        let summary = engine.summary();
        assert!(summary.has_errors());
        assert_eq!(summary.stream_issues.len(), limit.min(2));
        assert_eq!(
            summary.omitted_stream_issues + summary.stream_issues.len(),
            2
        );
        if limit > 1 {
            let gap = &summary.stream_issues[1];
            assert_eq!(
                (gap.code, gap.stream_offset, gap.end_offset),
                ("gap", Some(1), Some(4))
            );
        }
        assert_eq!(engine.resource_usage().active_flows, 0);
        assert_eq!(engine.resource_usage().buffered_bytes(), 0);
        engine.reset_session();
        assert!(!engine.summary().has_errors());
    }
}

#[test]
fn observer_reads_session_after_events_without_copying_packet_bodies() {
    use packet_core::SessionEvent;
    let mut engine = AnalysisEngine::new_default();
    engine.load_protocol(CHAT, "test").unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    engine.observe(move |session, event| {
        let ready = match event {
            SessionEvent::PacketArrived { id } => {
                session.packet(id).is_some() && session.decoded(id).is_some()
            }
            SessionEvent::MessageDecoded { id } => session.message(id).is_some(),
            SessionEvent::FlowClosed { id, .. } => session.finished_flow(id).is_some(),
            _ => false,
        };
        assert!(ready);
        tx.send(event).unwrap();
    });
    engine
        .ingest_packet(&packet(1, tcp(9001, 0, CHAT_FRAME)))
        .unwrap();
    engine.finish().unwrap();
    engine.finish().unwrap();
    assert!(matches!(
        &rx.try_iter().collect::<Vec<_>>()[..],
        [
            SessionEvent::PacketArrived { .. },
            SessionEvent::MessageDecoded { .. },
            SessionEvent::FlowClosed { .. }
        ]
    ));
}

#[test]
fn streaming_eof_writes_one_flow_at_a_time_after_packets_expire() {
    use packet_capture::MockSource;
    let mut src = MockSource::new(LinkType::Ethernet);
    // A known frame boundary after the hole allows delivery only at EOF.
    let tail = [&CHAT_FRAME[9..], CHAT_FRAME].concat();
    for (id, port, offset, data) in [
        (1, 9001, 0, &CHAT_FRAME[..6]),
        (2, 9002, 0, &CHAT_FRAME[..6]),
        (3, 9002, 9, &tail[..]),
        (4, 9001, 9, &tail[..]),
    ] {
        src.push(packet(id, tcp(port, offset, data)));
    }
    let mut engine = AnalysisEngine::new_default();
    engine.load_protocol(CHAT, "test").unwrap();
    let mut seen = Vec::new();
    engine
        .run_offline_streaming(Box::new(src), |batch| {
            for m in batch.session().messages() {
                assert!(batch.session().packets().is_empty());
                assert_eq!(batch.session().messages().len(), 1);
                seen.push((
                    m.id.0,
                    m.flow_id.unwrap().0,
                    m.timestamp,
                    m.source_spans[0].packet_id,
                ));
            }
            Ok::<_, packet_core::CoreError>(())
        })
        .unwrap();
    assert_eq!(
        seen,
        [
            (1, 1, Timestamp::from_unix_micros(4), PacketId(4)),
            (2, 2, Timestamp::from_unix_micros(3), PacketId(3))
        ]
    );
    assert_eq!(engine.summary().messages, 2);
    assert!(engine.session().messages().is_empty());
    assert_eq!(engine.resource_usage().buffered_bytes(), 0);
}

#[test]
fn latest_arrival_not_highest_timestamp_selects_frame_time() {
    let mut engine = AnalysisEngine::new_default();
    engine.load_protocol(CHAT, "test").unwrap();
    for (id, off, bytes) in [
        (90, 0, &CHAT_FRAME[..4]),
        (80, 9, &CHAT_FRAME[9..]),
        (70, 4, &CHAT_FRAME[4..9]),
    ] {
        engine
            .ingest_packet(&packet(id, tcp(9001, off, bytes)))
            .unwrap();
    }
    let m = engine.session().message(MessageId(1)).unwrap();
    assert_eq!(m.source_packets.last, PacketId(3));
    assert_eq!(m.timestamp, Timestamp::from_unix_micros(70));
    assert_eq!(m.source_spans.last().unwrap().packet_id, PacketId(2));
}
