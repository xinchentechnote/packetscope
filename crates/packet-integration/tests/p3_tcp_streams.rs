//! P3 集成测试：合成 pcap → pipeline（FlowEngine + 重组）→ Session 流数据。
//!
//! 覆盖 roadmap P3 验收场景：多 TCP Flow、双向、segment 拆分、乱序、
//! 重传、不完整捕获（洞）、midstream。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use packet_capture::{CaptureSource, open_offline};
use packet_core::{AnalysisEngine, Config};
use packet_fixtures::{PcapFileWriter, tcp_over_ipv4_over_ethernet};
use packet_model::{Direction, LinkType, Timestamp};

/// 写帧到临时 pcap 并打开（P2 的 open_classic 泛化版）。
fn open(frames: &[(u64, Vec<u8>)]) -> Box<dyn CaptureSource> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("packetscope-p3-{}-{seq}.pcap", std::process::id()));
    let mut f = std::fs::File::create(&path).unwrap();
    let mut w = PcapFileWriter::new(&mut f, LinkType::Ethernet, 262_144).unwrap();
    for (ts, frame) in frames {
        w.add_packet(&Timestamp::from_unix_micros(*ts), frame)
            .unwrap();
    }
    open_offline(&path).unwrap()
}

/// 分析帧列表（返回引擎，session 借用其内部数据）。
fn analyze(frames: &[(u64, Vec<u8>)]) -> AnalysisEngine {
    let mut engine = AnalysisEngine::new(Config::default(), packet_parser::ProtocolRegistry::new());
    engine.run_offline(open(frames)).unwrap();
    engine
}

const C: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 1);
const S: std::net::Ipv4Addr = std::net::Ipv4Addr::new(10, 0, 0, 2);

#[test]
fn split_message_across_segments_reassembles() {
    // 一个 12 字节消息拆成 3 段（5+4+3）
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    let s1 = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"AAAAA");
    let s2 = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1006, 0, 0x18, b"BBBB");
    let s3 = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1010, 0, 0x18, b"CCC");

    let engine = analyze(&[(1, syn), (2, s1), (3, s2), (4, s3)]);
    let session = engine.session();
    let flow = session.finished_flows().next().expect("flow");
    let chunks = session.stream_chunks(flow.id, Direction::ClientToServer);
    let joined: Vec<u8> = chunks
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    assert_eq!(&joined, b"AAAAABBBBCCC", "跨段消息必须按序拼回");
    assert_eq!(flow.streams[0].delivered_bytes, 12);
    assert_eq!(
        flow.streams[0].integrity,
        packet_model::StreamIntegrity::Complete
    );
}

#[test]
fn out_of_order_segments_reorder_correctly() {
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    // 乱序发送：第二段先到，第一段后到
    let second = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1006, 0, 0x18, b"WORLD");
    let first = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"HELLO");

    let engine = analyze(&[(1, syn), (2, second), (3, first)]);
    let session = engine.session();
    let flow = session.finished_flows().next().expect("flow");
    let chunks = session.stream_chunks(flow.id, Direction::ClientToServer);
    let joined: Vec<u8> = chunks
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    assert_eq!(&joined, b"HELLOWORLD", "乱序段必须按序列号重排");
    assert_eq!(flow.streams[0].stats.out_of_order, 1, "乱序段计数");
}

#[test]
fn one_byte_overlap_keeps_first_arrival_and_offset() {
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    let second = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1005, 0, 0x18, b"WORLD");
    let first = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"HELLO");
    let engine = analyze(&[(1, syn), (2, second), (3, first)]);
    let session = engine.session();
    let flow = session.finished_flows().next().unwrap();
    assert_eq!(
        flow.anomalies,
        [packet_model::FlowAnomaly::OverlapMismatch {
            direction: Direction::ClientToServer,
            stream_offset: 4,
        }]
    );
    let chunks = session.stream_chunks(flow.id, Direction::ClientToServer);
    let bytes: Vec<_> = chunks
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    assert_eq!(bytes, b"HELLWORLD");
}

#[test]
fn retransmission_does_not_duplicate_bytes() {
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    let data = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"data");
    // 完全重传同一 segment（不同 capture 帧）
    let retrans = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"data");

    let engine = analyze(&[(1, syn), (2, data), (3, retrans)]);
    let session = engine.session();
    let flow = session.finished_flows().next().expect("flow");
    let chunks = session.stream_chunks(flow.id, Direction::ClientToServer);
    let joined: Vec<u8> = chunks
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    assert_eq!(&joined, b"data", "重传不得产生重复字节");
    assert_eq!(flow.streams[0].stats.retransmits, 1, "重传计数");
}

#[test]
fn missing_capture_yields_missing_ranges() {
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    let a = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"AA");
    // 丢弃 1003..1010 的帧（洞 7 字节）
    let b = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1010, 0, 0x18, b"BB");

    let engine = analyze(&[(1, syn), (2, a), (3, b)]);
    let session = engine.session();
    let flow = session.finished_flows().next().expect("flow");
    match &flow.streams[0].integrity {
        packet_model::StreamIntegrity::Missing { ranges } => {
            assert_eq!(
                ranges.as_slice(),
                [packet_model::GapRange { start: 2, len: 7 }],
                "洞 [2,9)（offset 域）"
            );
        }
        other => panic!("expected Missing, got {other:?}"),
    }
    // 洞后数据仍交付（EOF 清算）
    let chunks = session.stream_chunks(flow.id, Direction::ClientToServer);
    let offsets: Vec<u64> = chunks.iter().map(|c| c.stream_offset).collect();
    assert!(offsets.contains(&9), "洞后段 offset=9");
}

#[test]
fn multiple_concurrent_flows_are_independent() {
    // Flow A: 9001→8080；Flow B: 9002→8080（不同源端口）
    let syn_a = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    let syn_b = tcp_over_ipv4_over_ethernet(C, S, 9002, 8080, 2000, 0, 0x02, b"");
    let data_a = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"flow-A");
    let data_b = tcp_over_ipv4_over_ethernet(C, S, 9002, 8080, 2001, 0, 0x18, b"flow-B");

    let engine = analyze(&[(1, syn_a), (2, syn_b), (3, data_a), (4, data_b)]);
    let session = engine.session();
    assert_eq!(session.finished_flows().count(), 2, "两个独立流");

    let mut joined = std::collections::BTreeMap::new();
    for flow in session.finished_flows() {
        let chunks = session.stream_chunks(flow.id, Direction::ClientToServer);
        let bytes: Vec<u8> = chunks
            .iter()
            .flat_map(|c| c.bytes.iter().copied())
            .collect();
        joined.insert(flow.id, String::from_utf8(bytes).unwrap_or_default());
    }
    let payloads: Vec<&String> = joined.values().collect();
    assert!(payloads.contains(&&"flow-A".to_string()));
    assert!(payloads.contains(&&"flow-B".to_string()));
}

#[test]
fn bidirectional_data_is_tracked_per_direction() {
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    let req = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"ping");
    let resp = tcp_over_ipv4_over_ethernet(S, C, 8080, 9001, 5000, 0, 0x18, b"pong");

    let engine = analyze(&[(1, syn), (2, req), (3, resp)]);
    let session = engine.session();
    let flow = session.finished_flows().next().expect("flow");
    let c2s: Vec<u8> = session
        .stream_chunks(flow.id, Direction::ClientToServer)
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    let s2c: Vec<u8> = session
        .stream_chunks(flow.id, Direction::ServerToClient)
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    assert_eq!(&c2s, b"ping");
    assert_eq!(&s2c, b"pong");
    // 方向锚定：客户端先发起
    assert_eq!(
        flow.initiator,
        packet_model::IpEndpoint::new(std::net::IpAddr::V4(C), 9001)
    );
}

#[test]
fn wraparound_sequence_survives_pipeline() {
    // seq 从 0xFFFF_FFF0 起（回绕窗口）
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 0xFFFF_FFF0, 0, 0x02, b"");
    let d1 = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 0xFFFF_FFF1, 0, 0x18, b"BEFORE");
    let d2 = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 0x0000_0002, 0, 0x18, b"AFTER");

    let engine = analyze(&[(1, syn), (2, d1), (3, d2)]);
    let session = engine.session();
    let flow = session.finished_flows().next().expect("flow");
    let chunks = session.stream_chunks(flow.id, Direction::ClientToServer);
    let joined: Vec<u8> = chunks
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    assert_eq!(&joined, b"BEFOREAFTER", "序列号回绕必须正确衔接");
}

#[test]
fn fin_stream_reports_complete_integrity() {
    let syn = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1000, 0, 0x02, b"");
    let data = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1001, 0, 0x18, b"bye");
    let fin = tcp_over_ipv4_over_ethernet(C, S, 9001, 8080, 1004, 0, 0x11, b""); // FIN+ACK

    let engine = analyze(&[(1, syn), (2, data), (3, fin)]);
    let session = engine.session();
    let flow = session.finished_flows().next().expect("flow");
    assert_eq!(
        flow.streams[0].integrity,
        packet_model::StreamIntegrity::Complete
    );
}

#[test]
fn first_arrival_wins_in_both_directions() {
    use packet_fixtures::streams;
    for (frames, direction, isn, overlaps) in [
        (
            streams::overlapping_fill(),
            Direction::ClientToServer,
            100,
            1,
        ),
        (
            streams::server_out_of_order(),
            Direction::ServerToClient,
            300,
            0,
        ),
    ] {
        let engine = analyze(&frames);
        let session = engine.session();
        let flow = session.finished_flows().next().unwrap();
        let stream = flow.stream(direction);
        assert_eq!(stream.isn, Some(isn));
        assert_eq!(stream.stats.overlaps, overlaps);
        assert_eq!(stream.stats.retransmits, 0);
        assert_eq!(stream.delivered_bytes, 6);
        let chunks = session.stream_chunks(flow.id, direction);
        assert_eq!(chunks.len(), 2);
        assert_eq!(&chunks[0].bytes[..], b"abc");
        assert_eq!(&chunks[1].bytes[..], b"DEF");
        assert_eq!(
            chunks[0].packets.first.0,
            3 + u64::from(direction == Direction::ServerToClient)
        );
        assert_eq!(chunks[1].packets.first.0, chunks[0].packets.first.0 - 1);
    }
}

#[test]
fn active_flow_survives_until_eof() {
    let engine = analyze(&packet_fixtures::streams::active_connection());
    let session = engine.session();
    assert_eq!(session.finished_flows().count(), 1);
    let flow = session.finished_flows().next().unwrap();
    assert_eq!(
        flow.state,
        packet_model::TcpFlowState::Closed(packet_model::CloseReason::CaptureEnd)
    );
    let bytes: Vec<_> = session
        .stream_chunks(flow.id, Direction::ClientToServer)
        .iter()
        .flat_map(|c| c.bytes.iter().copied())
        .collect();
    assert_eq!(&bytes, b"abc");
}
