//! P2 集成测试：fixtures 合成 pcap → open_offline → 逐包 decode →
//! 端到端断言（字节级可控，覆盖 roadmap P2 验收项）。

// 集成测试 crate 本身即测试代码：允许 unwrap/expect
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;

use packet_capture::{CaptureSource, open_offline};
use packet_decode::{IpProto, TcpFlags, decode};
use packet_fixtures::{build_pcap_bytes, tcp_over_ipv4_over_ethernet, udp_over_ipv4_over_ethernet};
use packet_model::{LinkType, PacketId};

/// 全局唯一文件计数（cargo test 并行跑测试，临时文件名不得碰撞）。
static TMP_SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// 把帧列表写成临时 pcap 并用统一入口打开。
fn open_classic(frames: &[(u64, Vec<u8>)]) -> Box<dyn CaptureSource> {
    let refs: Vec<(u64, &[u8])> = frames.iter().map(|(t, f)| (*t, f.as_slice())).collect();
    let bytes = build_pcap_bytes(LinkType::Ethernet, &refs).unwrap();
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!("packetscope-p2-{}-{seq}.pcap", std::process::id()));
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(&bytes).unwrap();
    open_offline(&path).unwrap()
}

#[test]
fn end_to_end_multi_protocol_pcap() {
    let tcp_syn = tcp_over_ipv4_over_ethernet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        9001,
        8080,
        1000,
        0,
        0x02, // SYN
        b"",
    );
    let tcp_data = tcp_over_ipv4_over_ethernet(
        "10.0.0.1".parse().unwrap(),
        "10.0.0.2".parse().unwrap(),
        9001,
        8080,
        1001,
        1,
        0x18, // PSH+ACK
        b"GET /",
    );
    let udp_dns = udp_over_ipv4_over_ethernet(
        "10.0.0.3".parse().unwrap(),
        "10.0.0.4".parse().unwrap(),
        5353,
        53,
        b"query",
    );

    let mut src = open_classic(&[(1, tcp_syn), (2, tcp_data), (3, udp_dns)]);

    // P1：SYN
    let p1 = src.next_packet().unwrap().unwrap();
    assert_eq!(p1.id, PacketId(1));
    let d1 = decode(p1.link_type, &p1);
    assert!(d1.link.is_some());
    assert_eq!(d1.ip.as_ref().unwrap().protocol, IpProto::Tcp);
    match &d1.transport {
        Some(packet_decode::TransportLayer::Tcp(t)) => {
            assert_eq!(t.flags, TcpFlags::from_bits(0x02));
            assert_eq!(t.seq, 1000);
            assert!(t.payload.is_empty());
        }
        other => panic!("expected tcp, got {other:?}"),
    }
    assert!(d1.issues.is_empty());

    // P2：带 payload 的数据段
    let p2 = src.next_packet().unwrap().unwrap();
    let d2 = decode(p2.link_type, &p2);
    match &d2.transport {
        Some(packet_decode::TransportLayer::Tcp(t)) => assert_eq!(&t.payload[..], b"GET /"),
        other => panic!("expected tcp, got {other:?}"),
    }

    // P3：UDP
    let p3 = src.next_packet().unwrap().unwrap();
    let d3 = decode(p3.link_type, &p3);
    match &d3.transport {
        Some(packet_decode::TransportLayer::Udp(u)) => {
            assert_eq!((u.src_port, u.dst_port), (5353, 53));
            assert_eq!(&u.payload[..], b"query");
        }
        other => panic!("expected udp, got {other:?}"),
    }
    assert!(d3.issues.is_empty());

    assert!(src.next_packet().unwrap().is_none());
    assert_eq!(src.stats().unwrap().received, 3);
}

#[test]
fn end_to_end_pcapng_same_semantics() {
    // pcapng 路径与经典 pcap 解码语义一致（手写字节构造，见 pcapng.rs 测试）
    // 这里走 open_offline 的 pcapng 分派：直接构造文件字节
    let frame = tcp_over_ipv4_over_ethernet(
        "192.168.1.10".parse().unwrap(),
        "192.168.1.20".parse().unwrap(),
        1234,
        80,
        42,
        0,
        0x10,
        b"pcapng",
    );
    let bytes = build_pcapng(&frame, 1_700_000_000_000_000); // µs
    let seq = TMP_SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let mut path = std::env::temp_dir();
    path.push(format!(
        "packetscope-p2-{}-ng-{seq}.pcapng",
        std::process::id()
    ));
    let mut f = std::fs::File::create(&path).unwrap();
    f.write_all(&bytes).unwrap();

    let mut src = open_offline(&path).unwrap();
    let p = src.next_packet().unwrap().unwrap();
    let d = decode(p.link_type, &p);
    match &d.transport {
        Some(packet_decode::TransportLayer::Tcp(t)) => assert_eq!(&t.payload[..], b"pcapng"),
        other => panic!("expected tcp, got {other:?}"),
    }
}

/// 手写最小 pcapng（SHB + IDB + EPB）—— 与 packet-capture 测试同构。
fn build_pcapng(frame: &[u8], ts_micros: u64) -> Vec<u8> {
    let mut out = Vec::new();
    let mut shb = vec![0x4D, 0x3C, 0x2B, 0x1A]; // BOM（小端节）
    shb.extend_from_slice(&1u16.to_le_bytes());
    shb.extend_from_slice(&2u16.to_le_bytes());
    shb.extend_from_slice(&(-1i64).to_le_bytes());
    push_block(&mut out, 0x0A0D_0D0A, &shb, false);

    let mut idb = [1u16.to_le_bytes(), 0u16.to_le_bytes()].concat();
    idb.extend_from_slice(&65535u32.to_le_bytes());
    push_block(&mut out, 1, &idb, false);

    let mut body = Vec::new();
    body.extend_from_slice(&0u32.to_le_bytes());
    body.extend_from_slice(&((ts_micros >> 32) as u32).to_le_bytes());
    body.extend_from_slice(&((ts_micros & 0xFFFF_FFFF) as u32).to_le_bytes());
    body.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    body.extend_from_slice(&(frame.len() as u32).to_le_bytes());
    body.extend_from_slice(frame);
    push_block(&mut out, 6, &body, true);
    out
}

fn push_block(out: &mut Vec<u8>, btype: u32, body: &[u8], pad: bool) {
    out.extend_from_slice(&btype.to_le_bytes());
    let total = 12 + body.len() + if pad { (4 - body.len() % 4) % 4 } else { 0 };
    out.extend_from_slice(&(total as u32).to_le_bytes());
    out.extend_from_slice(body);
    if pad {
        out.extend(std::iter::repeat_n(0u8, (4 - body.len() % 4) % 4));
    }
    out.extend_from_slice(&(total as u32).to_le_bytes());
}

#[test]
fn malformed_packets_never_break_the_stream() {
    // 合法与畸形帧交错：畸形帧产出 issues，但不影响后续帧解析（流不中断）
    let good = tcp_over_ipv4_over_ethernet(
        "1.1.1.1".parse().unwrap(),
        "2.2.2.2".parse().unwrap(),
        1,
        2,
        0,
        0,
        0x10,
        b"ok",
    );
    let frames = vec![
        (1u64, good.clone()),
        (2, vec![0xDE, 0xAD, 0xBE, 0xEF]), // 垃圾（< 14 字节以太网头）
        (3, good),
    ];
    let mut src = open_classic(&frames);

    let p1 = src.next_packet().unwrap().unwrap();
    assert!(decode(p1.link_type, &p1).transport.is_some());

    let p2 = src.next_packet().unwrap().unwrap();
    let d2 = decode(p2.link_type, &p2);
    assert!(d2.transport.is_none());
    assert!(!d2.issues.is_empty());

    let p3 = src.next_packet().unwrap().unwrap();
    let d3 = decode(p3.link_type, &p3);
    assert!(d3.transport.is_some(), "畸形帧之后正常帧必须继续解析");

    assert!(src.next_packet().unwrap().is_none());
}

#[test]
fn vlan_frames_survive_the_whole_pipeline() {
    // VLAN 帧穿过 pcap 文件 → 解码，VLAN TCI 在 EthernetLayer 可见
    let udp = packet_fixtures::udp_datagram(53, 53, b"v");
    let ip = packet_fixtures::ipv4_packet(
        "10.9.9.1".parse().unwrap(),
        "10.9.9.2".parse().unwrap(),
        17,
        &udp,
        packet_fixtures::Ipv4Options::default(),
    );
    let mut frame = Vec::new();
    frame.extend_from_slice(&[0x11; 6]);
    frame.extend_from_slice(&[0x22; 6]);
    frame.extend_from_slice(&0x8100u16.to_be_bytes());
    frame.extend_from_slice(&0x0064u16.to_be_bytes()); // VLAN 100
    frame.extend_from_slice(&0x0800u16.to_be_bytes());
    frame.extend_from_slice(&ip);

    let mut src = open_classic(&[(1, frame)]);
    let p = src.next_packet().unwrap().unwrap();
    let d = decode(p.link_type, &p);
    let link = d.link.expect("ethernet");
    assert_eq!(link.vlans, vec![100]);
    assert!(d.transport.is_some());
}
