//! 非 Ethernet 链路类型：RawIp / Null(BSD loopback) / Linux SLL。
//!
//! 这些链路没有以太网帧头（`DecodedLayers.link` 为 `None`），直接
//! 进入网络层解析。

use bytes::Bytes;

use packet_model::{CapturedPacket, LinkType};

use crate::layers::{DecodeIssue, DecodedLayers};
use crate::{decode_ipv4, decode_ipv6};

/// 解码非以太网链路的报文：按链路类型剥离链路头后进入 IP 层。
pub fn decode_after_link(link: LinkType, pkt: &CapturedPacket) -> DecodedLayers {
    let data = pkt.data.clone();
    match link {
        LinkType::RawIp => ip_from_offset(data, 0),
        LinkType::Null => decode_null(data),
        LinkType::LinuxSll => decode_linux_sll(data),
        // Ethernet / 未知由上层入口处理，不会到这里
        other => {
            let mut out = DecodedLayers::default();
            out.issues.push(DecodeIssue::Unsupported {
                reason: smol_str::format_smolstr!("linktype {}", other.to_raw()),
            });
            out
        }
    }
}

/// BSD loopback（DLT_NULL）：4 字节伪头部 = AF 族号。
/// 按小端解读（现代 BSD/macOS 写入方；Linux 环 loopback 同样小端）。
fn decode_null(data: Bytes) -> DecodedLayers {
    if data.len() < 4 {
        let mut out = DecodedLayers::default();
        out.issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("Null"),
        });
        return out;
    }
    let af = u32::from_le_bytes([data[0], data[1], data[2], data[3]]);
    match af {
        2 => ip_from_offset(data, 4),            // AF_INET（BSD/macOS/Linux）
        10 | 28 | 30 => ip_from_offset(data, 4), // AF_INET6（Linux 10 / 旧 BSD 28 / macOS 30）
        other => {
            let mut out = DecodedLayers::default();
            out.issues.push(DecodeIssue::Unsupported {
                reason: smol_str::format_smolstr!("loopback AF {other}"),
            });
            out
        }
    }
}

/// Linux cooked capture（DLT_LINUX_SLL）：16 字节头，末 2 字节为 ethertype（大端）。
fn decode_linux_sll(data: Bytes) -> DecodedLayers {
    if data.len() < 16 {
        let mut out = DecodedLayers::default();
        out.issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("Linux SLL"),
        });
        return out;
    }
    let ethertype = u16::from_be_bytes([data[14], data[15]]);
    match ethertype {
        0x0800 => decode_ipv4(data.slice(16..)),
        0x86DD => decode_ipv6(data.slice(16..)),
        other => {
            let mut out = DecodedLayers::default();
            out.issues.push(DecodeIssue::Unsupported {
                reason: smol_str::format_smolstr!("SLL ethertype 0x{other:04X}"),
            });
            out
        }
    }
}

/// 从给定偏移起按 IP 版本分派。
fn ip_from_offset(data: Bytes, offset: usize) -> DecodedLayers {
    if data.len() <= offset {
        let mut out = DecodedLayers::default();
        out.issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("IP"),
        });
        return out;
    }
    match data[offset] >> 4 {
        4 => decode_ipv4(data.slice(offset..)),
        6 => decode_ipv6(data.slice(offset..)),
        v => {
            let mut out = DecodedLayers::default();
            out.issues.push(DecodeIssue::Unsupported {
                reason: smol_str::format_smolstr!("IP version {v}"),
            });
            out
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_model::{PacketId, Timestamp};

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

    #[test]
    fn raw_ip_v4_and_v6_dispatch() {
        let ip = packet_fixtures::ipv4_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            6,
            &[],
            packet_fixtures::Ipv4Options::default(),
        );
        let out = decode_after_link(LinkType::RawIp, &packet(LinkType::RawIp, &ip));
        assert!(out.link.is_none());
        assert!(out.ip.is_some());

        // IPv6 版本号分派
        let mut v6 = vec![0x60u8, 0, 0, 0, 0, 0, 59, 64];
        v6.extend_from_slice(&[0u8; 32]); // 地址 32 字节即可满足版本探测
        let out = decode_after_link(LinkType::RawIp, &packet(LinkType::RawIp, &v6));
        assert!(out.ip.is_some());
    }

    #[test]
    fn null_loopback_af_inet_v4() {
        let ip = packet_fixtures::ipv4_packet(
            "127.0.0.1".parse().unwrap(),
            "127.0.0.2".parse().unwrap(),
            17,
            &[],
            packet_fixtures::Ipv4Options::default(),
        );
        let mut buf = Vec::new();
        buf.extend_from_slice(&2u32.to_le_bytes()); // AF_INET
        buf.extend_from_slice(&ip);
        let out = decode_after_link(LinkType::Null, &packet(LinkType::Null, &buf));
        assert!(out.ip.is_some());
        assert!(out.link.is_none());
    }

    #[test]
    fn null_loopback_af_inet6_linux_and_macos_variants() {
        for af in [10u32, 30] {
            let mut buf = Vec::new();
            buf.extend_from_slice(&af.to_le_bytes());
            let mut v6 = vec![0x60u8, 0, 0, 0, 0, 0, 59, 64];
            v6.extend_from_slice(&[0u8; 32]);
            buf.extend_from_slice(&v6);
            let out = decode_after_link(LinkType::Null, &packet(LinkType::Null, &buf));
            assert!(out.ip.is_some(), "AF {af} 应解析为 IPv6");
        }
    }

    #[test]
    fn null_loopback_unknown_af_is_unsupported() {
        let buf = 999u32.to_le_bytes();
        let out = decode_after_link(LinkType::Null, &packet(LinkType::Null, &buf));
        assert!(out.ip.is_none());
        assert!(matches!(
            out.issues.first(),
            Some(DecodeIssue::Unsupported { .. })
        ));
    }

    #[test]
    fn linux_sll_carries_ethertype() {
        let ip = packet_fixtures::ipv4_packet(
            "10.1.1.1".parse().unwrap(),
            "10.1.1.2".parse().unwrap(),
            6,
            &[],
            packet_fixtures::Ipv4Options::default(),
        );
        let mut buf = vec![0u8; 16];
        buf[14] = 0x08;
        buf[15] = 0x00; // ethertype IPv4
        buf.extend_from_slice(&ip);
        let out = decode_after_link(LinkType::LinuxSll, &packet(LinkType::LinuxSll, &buf));
        assert!(out.ip.is_some());
    }

    #[test]
    fn truncated_link_headers_report_cleanly() {
        let out = decode_after_link(LinkType::Null, &packet(LinkType::Null, &[1, 2]));
        assert!(matches!(
            out.issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
        let out = decode_after_link(LinkType::LinuxSll, &packet(LinkType::LinuxSll, &[0u8; 10]));
        assert!(matches!(
            out.issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
    }
}
