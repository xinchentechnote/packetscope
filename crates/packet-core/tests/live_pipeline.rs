//! LiveRun 编排测试（MockSource 走 live 路径——端到端含协议解析）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use packet_capture::{CaptureError, CapturePoll, CaptureSource, CaptureStats};
use packet_core::live::{LiveOptions, run_live_with_options};
use packet_model::{CloseReason, Direction, FlowId, MessageId, StreamIntegrity, TcpFlowState};
use std::sync::mpsc;
use std::time::Duration;

use bytes::Bytes;
use packet_capture::MockSource;
use packet_core::live::run_live;
use packet_core::{AnalysisEngine, Config};
use packet_fixtures::tcp_over_ipv4_over_ethernet;
use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp};

const CHAT: &str = include_str!("../../../protocols/examples/chat.psl");

/// 构造 N 条 CHAT 消息的 TCP 流帧。
fn chat_frames(n: usize) -> Vec<CapturedPacket> {
    let client = "10.0.0.1".parse().unwrap();
    let server = "10.0.0.2".parse().unwrap();
    let mut out = Vec::new();
    let mut seq_c = 1000u32;
    // SYN
    out.push(CapturedPacket {
        id: PacketId(1),
        timestamp: Timestamp::from_unix_micros(1),
        interface_id: 0,
        link_type: LinkType::Ethernet,
        captured_len: 0,
        original_len: 0,
        data: Bytes::from(tcp_over_ipv4_over_ethernet(
            client, server, 9001, 8080, seq_c, 0, 0x02, b"",
        )),
    });
    seq_c += 1;
    for i in 0..n {
        let body = format!(r#"{{"seq":{i}}}"#);
        let mut msg = Vec::new();
        let inner_len = 2 + 4 + body.len();
        msg.extend_from_slice(&((4 + inner_len) as u32).to_le_bytes());
        msg.extend_from_slice(&1u16.to_le_bytes());
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(body.as_bytes());
        out.push(CapturedPacket {
            id: PacketId(out.len() as u64 + 1),
            timestamp: Timestamp::from_unix_micros(10 + i as u64),
            interface_id: 0,
            link_type: LinkType::Ethernet,
            captured_len: 0,
            original_len: 0,
            data: Bytes::from(tcp_over_ipv4_over_ethernet(
                client, server, 9001, 8080, seq_c, 0, 0x18, &msg,
            )),
        });
        seq_c += msg.len() as u32;
    }
    for pkt in &mut out {
        pkt.captured_len = pkt.data.len() as u32;
        pkt.original_len = pkt.captured_len;
    }
    out
}

#[test]
fn live_run_processes_packets_and_messages() {
    let packets = chat_frames(5);
    let mut src = MockSource::new(LinkType::Ethernet);
    for p in packets {
        src.push(p);
    }

    let stop = Arc::new(AtomicBool::new(false));
    let mut engine = AnalysisEngine::new(Config::default(), packet_parser::ProtocolRegistry::new());
    engine.load_protocol(CHAT, "test").unwrap();

    // MockSource 消费完自然 EOF → 关闭发送端后排空队列
    let run = run_live(Box::new(src), engine, stop.clone(), None).expect("run_live");
    let engine = run.join().expect("join");

    assert_eq!(engine.session().packet_count(), 6, "SYN + 5 消息帧");
    assert_eq!(engine.session().message_count(), 5, "5 条 CHAT 消息");
    let stats = engine.final_capture_stats().expect("final stats");
    assert_eq!(
        stats.received, 0,
        "MockSource 的 stats 为零值（真实源走 libpcap）"
    );
}

#[test]
fn live_run_stop_flag_terminates() {
    let src = MockSource::new(LinkType::Ethernet);
    let stop = Arc::new(AtomicBool::new(false));
    stop.store(true, Ordering::Relaxed);
    let engine = AnalysisEngine::new_default();
    let run = run_live(Box::new(src), engine, stop, None).expect("run_live");
    let engine = run.join().expect("join");
    assert_eq!(engine.session().packet_count(), 0);
}

#[test]
fn live_run_writes_pcap_sink() {
    let packets = chat_frames(3);
    let mut src = MockSource::new(LinkType::Ethernet);
    for p in packets {
        src.push(p);
    }
    let sink = std::env::temp_dir().join(format!(
        "packetscope-p5-sink-{}-{}.pcap",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .subsec_nanos()
    ));
    let stop = Arc::new(AtomicBool::new(false));
    let engine = AnalysisEngine::new_default();
    let run = run_live(Box::new(src), engine, stop, Some(&sink)).expect("run_live");
    let engine = run.join().expect("join");
    assert_eq!(engine.session().packet_count(), 4);

    // 落盘文件可被 open_offline 读回（经典 pcap 语义闭环）
    let mut reader = packet_capture::open_offline(&sink).expect("read back");
    let mut count = 0;
    while reader.next_packet().unwrap().is_some() {
        count += 1;
    }
    assert_eq!(count, 4, "落盘文件应含全部 4 帧");
    drop(reader);
    std::fs::remove_file(sink).unwrap();
}

fn source(packets: Vec<CapturedPacket>) -> Box<dyn CaptureSource> {
    let mut src = MockSource::new(LinkType::Ethernet);
    for pkt in packets {
        src.push(pkt);
    }
    Box::new(src)
}

fn chat_engine() -> AnalysisEngine {
    let mut engine = AnalysisEngine::new_default();
    engine.load_protocol(CHAT, "fixture").unwrap();
    engine
}

fn joined(
    run: packet_core::live::LiveRun,
) -> Result<(AnalysisEngine, packet_core::live::LiveReport), packet_core::CoreError> {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || tx.send(run.join_with_report()).ok());
    rx.recv_timeout(Duration::from_secs(5))
        .expect("live stop timed out")
}

#[test]
fn limit_and_truncation_round_trip() {
    for n in [1, 10] {
        let mut packets = chat_frames(20);
        packets[0].original_len += 13;
        let path = std::env::temp_dir().join(format!("ps52-{}-{n}.pcap", std::process::id()));
        let run = run_live_with_options(
            source(packets),
            chat_engine(),
            Arc::new(AtomicBool::new(false)),
            Some(&path),
            LiveOptions {
                max_packets: Some(n),
                duration: Some(Duration::from_secs(2)),
                ..Default::default()
            },
        )
        .unwrap();
        let (_, report) = joined(run).unwrap();
        assert_eq!(
            (report.delivered, report.processed, report.queue_dropped),
            (n, n, 0)
        );
        let mut reader = packet_capture::open_offline(&path).unwrap();
        let pkt = reader.next_packet().unwrap().unwrap();
        assert_eq!(pkt.original_len, pkt.captured_len + 13);
        for _ in 1..n {
            assert!(reader.next_packet().unwrap().is_some());
        }
        assert!(reader.next_packet().unwrap().is_none());
        drop(reader);
        std::fs::remove_file(path).unwrap();
    }
}

enum PollSource {
    Idle,
    Fail,
    Panic,
}
impl CaptureSource for PollSource {
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        unreachable!()
    }
    fn poll_packet(&mut self) -> Result<CapturePoll, CaptureError> {
        match self {
            Self::Idle => {
                std::thread::sleep(Duration::from_millis(1));
                Ok(CapturePoll::Idle)
            }
            Self::Fail => Err(CaptureError::Io("read error".into())),
            Self::Panic => panic!("injected panic"),
        }
    }
    fn link_type(&self) -> LinkType {
        LinkType::Ethernet
    }
    fn stats(&self) -> Result<CaptureStats, CaptureError> {
        Err(CaptureError::Libpcap("unavailable".into()))
    }
}

#[test]
fn idle_limits_manual_stop_and_source_failures_terminate() {
    for manual in [true, false] {
        let run = run_live_with_options(
            Box::new(PollSource::Idle),
            chat_engine(),
            Arc::new(AtomicBool::new(false)),
            None,
            LiveOptions {
                duration: (!manual).then_some(Duration::from_millis(25)),
                max_packets: Some(1),
                ..Default::default()
            },
        )
        .unwrap();
        if manual {
            run.stop();
        }
        let (_, report) = joined(run).unwrap();
        assert_eq!(report.delivered, 0);
        assert!(report.stats.is_none());
    }
    for (src, reason) in [
        (PollSource::Fail, "read error"),
        (PollSource::Panic, "panic"),
    ] {
        let run = run_live(
            Box::new(src),
            chat_engine(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
        let err = joined(run).err().unwrap().to_string();
        assert!(err.contains(reason), "{err}");
    }
}

#[test]
fn offline_live_and_reset_preserve_messages_and_terminal_state() {
    let mut input = chat_frames(4);
    input.remove(3);
    let mut offline = chat_engine();
    let (mut live, report) = joined(
        run_live(
            source(input.clone()),
            chat_engine(),
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap(),
    )
    .unwrap();
    assert!(!report.has_loss());
    offline.run_offline(source(input)).unwrap();
    assert_eq!(live.session().packet_count(), 4);
    assert_eq!(live.session().message_count(), 2);
    for engine in [&mut offline, &mut live] {
        engine.finish().unwrap();
        for n in 1..=engine.session().message_count() {
            engine.parse_message_detail(MessageId(n as u64)).unwrap();
        }
    }
    assert_eq!(
        serde_json::to_value(offline.summary()).unwrap(),
        serde_json::to_value(live.summary()).unwrap()
    );
    for dir in [Direction::ClientToServer, Direction::ServerToClient] {
        assert_eq!(
            offline.session().stream_chunks(FlowId(1), dir),
            live.session().stream_chunks(FlowId(1), dir)
        );
    }
    assert_eq!(
        offline.session().finished_flow(FlowId(1)),
        live.session().finished_flow(FlowId(1))
    );
    for (a, b) in offline
        .session()
        .messages()
        .iter()
        .zip(live.session().messages())
    {
        assert_eq!(
            (&a.bytes, a.direction, a.stream_offset, &a.detail),
            (&b.bytes, b.direction, b.stream_offset, &b.detail)
        );
    }
    for _ in 0..2 {
        live.reset_session();
        assert!(live.final_capture_stats().is_none());
        live.run_offline(source(chat_frames(1))).unwrap();
        assert!(!live.summary().has_errors());
        assert_eq!(
            live.session().message(MessageId(1)).unwrap().flow_id,
            Some(FlowId(1))
        );
    }
    live.reset_session();
    live.load_protocol(
        "protocol U v1.0.0 { transport udp; framing per_datagram; message M {u8 x;} }",
        "udp",
    )
    .unwrap();
    let mut udp = chat_frames(0).pop().unwrap();
    udp.data = packet_fixtures::udp_over_ipv4_over_ethernet(
        [10, 0, 0, 1].into(),
        [10, 0, 0, 2].into(),
        111,
        222,
        b"x",
    )
    .into();
    udp.captured_len = udp.data.len() as u32;
    udp.original_len = udp.captured_len;
    live.run_offline(source(vec![udp])).unwrap();
    assert_eq!(live.session().message(MessageId(1)).unwrap().flow_id, None);
    live.reset_session();
    live.set_protocol(live.registry().get("CHAT").unwrap());
    live.run_offline(source(chat_frames(1))).unwrap();
    assert_eq!(
        live.session().message(MessageId(1)).unwrap().protocol,
        "CHAT"
    );
}

#[test]
fn configured_gap_timeout_survives_eof_and_flow_eviction() {
    let mut engine = AnalysisEngine::new(
        Config {
            max_flows: 1,
            reassembly_gap_timeout_ms: 5,
            flow_idle_timeout_ms: 100,
            ..Default::default()
        },
        Default::default(),
    );
    let mut data = chat_frames(3);
    for i in [0, 2] {
        engine.ingest_at(&data[i], Some(Duration::ZERO)).unwrap();
    }
    let id = FlowId(1);
    engine.advance_live_time(Duration::from_millis(4)).unwrap();
    assert!(!engine.session().has_stream_data(id));
    engine.advance_live_time(Duration::from_millis(5)).unwrap();
    assert!(engine.session().has_stream_data(id));
    assert_eq!(engine.summary().stream_issues[0].code, "gap");
    engine
        .ingest_at(&data[3], Some(Duration::from_millis(6)))
        .unwrap();
    let other = &mut data[0];
    other.data = tcp_over_ipv4_over_ethernet(
        [10, 0, 0, 3].into(),
        [10, 0, 0, 4].into(),
        111,
        222,
        42,
        0,
        2,
        b"",
    )
    .into();
    engine
        .ingest_at(other, Some(Duration::from_millis(7)))
        .unwrap();
    let old = engine.session().finished_flow(id).unwrap();
    assert_eq!(old.state, TcpFlowState::Closed(CloseReason::Evicted));
    assert!(matches!(
        old.stream(Direction::ClientToServer).integrity,
        StreamIntegrity::Missing { .. }
    ));
    assert!(
        engine
            .summary()
            .stream_issues
            .iter()
            .any(|i| i.code == "flow_evicted")
    );
    engine
        .advance_live_time(Duration::from_millis(107))
        .unwrap();
    assert_eq!(
        engine.session().finished_flow(FlowId(2)).unwrap().state,
        TcpFlowState::Closed(CloseReason::IdleTimeout)
    );
    engine.config_mut().reassembly_pending_limit_bytes = 1;
    engine.reset_session();
    let mut packets = chat_frames(2);
    packets.remove(1);
    engine.run_offline(source(packets)).unwrap();
    assert_eq!(
        engine
            .session()
            .finished_flow(id)
            .unwrap()
            .stream(Direction::ClientToServer)
            .integrity,
        StreamIntegrity::Overflowed
    );
    assert_eq!(engine.summary().stream_issues[0].code, "overflow");
}

#[test]
fn filling_a_hole_gives_the_next_hole_its_own_deadline() {
    let mut engine = AnalysisEngine::new(
        Config {
            reassembly_gap_timeout_ms: 10,
            ..Default::default()
        },
        Default::default(),
    );
    let packets = chat_frames(4);
    for (index, t) in [(0, 0), (2, 0), (4, 1), (1, 9)] {
        engine
            .ingest_at(&packets[index], Some(Duration::from_millis(t)))
            .unwrap();
    }
    engine.advance_live_time(Duration::from_millis(10)).unwrap();
    assert!(
        engine.summary().stream_issues.is_empty(),
        "第二个洞不应继承第一个洞的截止时间"
    );
    engine.advance_live_time(Duration::from_millis(19)).unwrap();
    assert_eq!(engine.summary().stream_issues.len(), 1);
    assert_eq!(engine.summary().stream_issues[0].code, "gap");
    engine.finish().unwrap();
    assert_eq!(engine.summary().stream_issues.len(), 1);
}

#[test]
fn idle_expiry_precedes_capacity_eviction() {
    let mut engine = AnalysisEngine::new(
        Config {
            max_flows: 1,
            flow_idle_timeout_ms: 1,
            ..Default::default()
        },
        Default::default(),
    );
    let mut syn = chat_frames(0).pop().unwrap();
    engine.ingest_packet(&syn).unwrap();
    syn.data = tcp_over_ipv4_over_ethernet(
        [10, 0, 0, 3].into(),
        [10, 0, 0, 4].into(),
        456,
        123,
        42,
        0,
        2,
        b"",
    )
    .into();
    syn.timestamp = Timestamp::from_unix_micros(1001);
    engine.ingest_packet(&syn).unwrap();
    engine.finish().unwrap();
    assert_eq!(
        engine.session().finished_flow(FlowId(1)).unwrap().state,
        TcpFlowState::Closed(CloseReason::IdleTimeout)
    );
    assert!(!engine.summary().has_errors());
}
