//! LiveRun 编排测试（MockSource 走 live 路径——端到端含协议解析）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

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

    // MockSource 消费完自然 EOF → 编排按统一退出路径发 Done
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
    while let Ok(Some(_)) = reader.next_packet() {
        count += 1;
    }
    assert_eq!(count, 4, "落盘文件应含全部 4 帧");
}
