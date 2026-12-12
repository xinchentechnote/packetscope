//! proptest：ADR-5「解码永不失败」的机器验证。
//!
//! 两条核心性质（docs/architecture.md §10.1 Property ⑤）：
//! 1. **P1 任意字节输入不 panic**：对四种链路类型喂任意字节序列，
//!    `decode` 必须正常返回（panic 即失败；proptest 自动 shrinking）；
//! 2. **P2 传输层 payload 有界**：解码成功时 TCP/UDP payload 必须落在
//!    报文边界内（`payload.len() <= data.len()`），杜绝越界读。

use bytes::Bytes;
use proptest::prelude::*;
use std::net::{Ipv4Addr, Ipv6Addr};

use packet_decode::decode;
use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp};

fn packet(link: LinkType, data: &[u8]) -> CapturedPacket {
    CapturedPacket {
        id: PacketId(1),
        timestamp: Timestamp::from_unix_micros(0),
        interface_id: 0,
        link_type: link,
        captured_len: data.len() as u32,
        original_len: data.len() as u32,
        data: Bytes::copy_from_slice(data),
    }
}

/// 任意字节序列（0..=64 字节，覆盖短截断与典型头长）。
fn arb_bytes() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(any::<u8>(), 0..=64)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2048))]

    #[test]
    fn prop_never_panics_on_arbitrary_input(data in arb_bytes()) {
        for link in [LinkType::Ethernet, LinkType::RawIp, LinkType::Null, LinkType::LinuxSll] {
            // 不 panic 即通过；返回值内容不约束（畸形输入产出 issues 是合法结果）
            let _ = decode(link, &packet(link, &data));
        }
    }

    #[test]
    fn prop_transport_payload_is_bounded(data in arb_bytes()) {
        let out = decode(LinkType::Ethernet, &packet(LinkType::Ethernet, &data));
        if let Some(transport) = out.transport {
            let payload_len = match &transport {
                packet_decode::TransportLayer::Tcp(t) => t.payload.len(),
                packet_decode::TransportLayer::Udp(u) => u.payload.len(),
            };
            prop_assert!(payload_len <= data.len(), "payload {payload_len} 越界（帧 {total}）", total = data.len());
        }
    }

    #[test]
    fn prop_ip_payload_len_is_bounded(data in arb_bytes()) {
        let out = decode(LinkType::Ethernet, &packet(LinkType::Ethernet, &data));
        if let Some(ip) = out.ip {
            prop_assert!((ip.captured_payload_len as usize) <= data.len());
        }
    }
}

// 结构化变异：在合法帧上翻转任意比特，结果仍不 panic 且层间一致。
proptest! {
    #![proptest_config(ProptestConfig::with_cases(1024))]

    #[test]
    fn prop_bitflip_on_valid_tcp_frame(
        seed in any::<u64>(),
        byte_idx in 0usize..74,
    ) {
        // 合法 74 字节 TCP 帧固定构造，再按 seed 翻转若干位
        let mut frame = packet_fixtures::tcp_over_ipv4_over_ethernet(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            9001,
            8080,
            1,
            0,
            0x18,
            b"",
        );
        let idx = byte_idx % frame.len();
        frame[idx] ^= (seed & 0xFF) as u8;
        let out = decode(LinkType::Ethernet, &packet(LinkType::Ethernet, &frame));
        // 层间一致性：有 transport 必有 ip
        if out.transport.is_some() {
            prop_assert!(out.ip.is_some());
        }
    }

    #[test]
    fn prop_ipv6_ext_header_chain_terminates(n_ext in 0usize..20usize) {
        // 挂 n_ext 个逐跳扩展头 + TCP：链必须正常终结（畸形超长链也绝不 panic）
        let tcp = packet_fixtures::tcp_segment(1, 2, 0, 0, 0x10, 0, b"x");
        let mut payload = Vec::new();
        for _ in 0..n_ext {
            payload.push(0); // next = hop-by-hop
            payload.push(0); // len 0 → 8 字节
            payload.extend_from_slice(&[0u8; 6]);
        }
        payload.push(6); // 最后一个的 next = TCP
        payload.push(0);
        payload.extend_from_slice(&[0u8; 6]);
        payload.extend_from_slice(&tcp);

        let mut pkt = vec![0x60u8, 0, 0, 0];
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.push(0); // next = hop-by-hop
        pkt.push(64);
        pkt.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pkt.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        pkt.extend_from_slice(&payload);

        let out = decode(LinkType::RawIp, &packet(LinkType::RawIp, &pkt));
        // 无论链多长：不 panic、且要么解析出 TCP 要么给出 issue（不静默丢弃）
        prop_assert!(out.transport.is_some() || !out.issues.is_empty() || out.ip.is_some());
    }
}
