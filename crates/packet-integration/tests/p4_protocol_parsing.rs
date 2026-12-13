//! P4 集成测试：PSL 协议驱动的端到端解析（roadmap P4 验收）。
//!
//! 场景：CHAT 协议（psl-spec 示例）—— 消息 1 完整一帧、消息 2 跨两个
//! TCP segment（重组 → framing → DSL 解析全链路），字段树 offset/len
//! 全断言（「替代 tshark+Lua」核心闭环）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;
use std::sync::Arc;

use packet_capture::{CaptureSource, open_offline};
use packet_core::{AnalysisEngine, Config};
use packet_fixtures::PcapFileWriter;
use packet_model::{LinkType, MessageId, Timestamp};

/// Python 脚本生成的同构 pcap（Rust 版构造，供回归与 CI）。
fn build_chat_pcap() -> Vec<u8> {
    use packet_fixtures::ipv4_packet;

    let tcp = |sp: u16, dp: u16, seq: u32, flags: u8, payload: &[u8]| {
        let mut seg = Vec::new();
        seg.extend_from_slice(&sp.to_be_bytes());
        seg.extend_from_slice(&dp.to_be_bytes());
        seg.extend_from_slice(&seq.to_be_bytes());
        seg.extend_from_slice(&0u32.to_be_bytes()); // ack
        seg.push(0x50);
        seg.push(flags);
        seg.extend_from_slice(&8192u16.to_be_bytes());
        seg.extend_from_slice(&[0, 0, 0, 0]);
        seg.extend_from_slice(payload);
        seg
    };
    let frame = |src: Ipv4Addr, dst: Ipv4Addr, tcp_payload: &[u8]| {
        let ip = ipv4_packet(
            src,
            dst,
            6,
            tcp_payload,
            packet_fixtures::Ipv4Options::default(),
        );
        let mut f = vec![0x02, 0, 0, 0, 0, 2];
        f.extend_from_slice(&[0x02, 0, 0, 0, 0, 1]);
        f.extend_from_slice(&[0x08, 0x00]);
        f.extend_from_slice(&ip);
        f
    };
    let chat_msg = |t: u16, body: &[u8]| {
        let mut m = Vec::new();
        m.extend_from_slice(&((4 + 2 + 4 + body.len()) as u32).to_le_bytes());
        m.extend_from_slice(&t.to_le_bytes());
        m.extend_from_slice(&(body.len() as u32).to_le_bytes());
        m.extend_from_slice(body);
        m
    };

    const C: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const S: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    let m1 = chat_msg(1, b"{\"hello\":1}");
    let m2 = chat_msg(1, b"{\"hello\":2}");

    let frames = [
        frame(C, S, &tcp(9001, 8080, 1000, 0x02, b"")), // SYN
        frame(S, C, &tcp(8080, 9001, 5000, 0x12, b"")), // SYN-ACK
        frame(C, S, &tcp(9001, 8080, 1001, 0x18, &m1)), // 消息 1 完整
        frame(C, S, &tcp(9001, 8080, 1022, 0x18, &m2[..6])), // 消息 2 前段
        frame(C, S, &tcp(9001, 8080, 1028, 0x18, &m2[6..])), // 消息 2 后段
    ];

    let mut out = vec![];
    let mut w = PcapFileWriter::new(&mut out, LinkType::Ethernet, 262_144).unwrap();
    for (i, f) in frames.iter().enumerate() {
        w.add_packet(&Timestamp::from_unix_micros(i as u64 + 1), f)
            .unwrap();
    }
    w.finish().unwrap();
    out
}

fn open_bytes(bytes: &[u8]) -> Box<dyn CaptureSource> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let seq = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("packetscope-p4-{seq}.pcap"));
    std::fs::write(&path, bytes).unwrap();
    open_offline(&path).unwrap()
}

const CHAT: &str = include_str!("../../../protocols/examples/chat.psl");

#[test]
fn chat_protocol_end_to_end_with_split_message() {
    let mut engine = AnalysisEngine::new(Config::default(), packet_parser::ProtocolRegistry::new());
    engine.load_protocol(CHAT, "test").expect("load chat.psl");
    engine.run_offline(open_bytes(&build_chat_pcap())).unwrap();

    // 两条消息（消息 2 跨两段）
    assert_eq!(
        engine.session().message_count(),
        2,
        "framing 应框出两条消息"
    );

    // 全量解析详情
    engine.parse_message_detail(MessageId(1)).unwrap();
    engine.parse_message_detail(MessageId(2)).unwrap();
    let session = engine.session();

    for no in [1u64, 2] {
        let m = session.message(MessageId(no)).expect("message");
        assert_eq!(m.protocol.as_str(), "CHAT");
        assert_eq!(m.type_name.as_deref(), Some("SimpleMessage"));
        assert_eq!(m.status, packet_model::ParseStatus::Ok);
        assert_eq!(m.frame_len, 21, "帧长 = 4+2+4+11");

        let packet_model::MessageDetail::Parsed(tree) = &m.detail else {
            panic!("msg {no} 必须有字段树");
        };
        // 字段树断言（offset 精确到字节）
        let expected: [(&str, u32, u32, Option<packet_model::FieldValue>); 3] = [
            ("msg_type", 4, 2, Some(packet_model::FieldValue::U16(1))),
            (
                "json_body_len",
                6,
                4,
                Some(packet_model::FieldValue::U32(11)),
            ),
            (
                "json_body",
                10,
                11,
                Some(packet_model::FieldValue::Str(if no == 1 {
                    "{\"hello\":1}".to_string()
                } else {
                    "{\"hello\":2}".to_string()
                })),
            ),
        ];
        for (i, (name, off, len, value)) in expected.iter().enumerate() {
            let f = &tree.fields[i];
            assert_eq!(f.name, *name, "msg {no} field[{i}] 名称");
            assert_eq!(f.offset, *off, "msg {no} {name} offset");
            assert_eq!(f.length, *len, "msg {no} {name} length");
            if let Some(v) = value {
                assert_eq!(&f.value, v, "msg {no} {name} 值");
            }
            // P4 验收不变式：offset+len ⊆ 帧边界
            assert!(
                u64::from(f.offset) + u64::from(f.length) <= u64::from(m.frame_len),
                "msg {no} {name} 越界"
            );
        }
    }

    // 消息 2 的 json_body 值（跨段重组正确性）
    let m = session.message(MessageId(2)).unwrap();
    if let packet_model::MessageDetail::Parsed(tree) = &m.detail {
        let body = tree
            .fields
            .iter()
            .find(|f| f.name == "json_body")
            .expect("json_body");
        assert_eq!(
            body.value,
            packet_model::FieldValue::Str("{\"hello\":2}".into())
        );
    }
    let _ = Arc::new(());
}
