//! 以太网帧解码（含 802.1Q / 802.1ad VLAN 标签穿越）。
//!
//! 全链 [`bytes::Bytes`] 传递：payload 切片 O(1) 共享报文内存（零拷贝）。

use packet_model::CapturedPacket;

use crate::layers::{DecodeIssue, DecodedLayers, EthernetLayer};
use crate::{decode_ipv4, decode_ipv6};

/// Ethertype 下限：>= 该值的字段是 ethertype；否则是 802.3 长度字段。
const ETHERTYPE_MIN: u16 = 1536;
const ETHERTYPE_IPV4: u16 = 0x0800;
const ETHERTYPE_IPV6: u16 = 0x86DD;
const ETHERTYPE_VLAN: u16 = 0x8100;
const ETHERTYPE_QINQ: u16 = 0x88A8;
/// VLAN 标签穿越上限（防御畸形帧的无限标签）。
const MAX_VLAN_TAGS: usize = 4;

/// 解码以太网帧：14 字节头 + 可选 VLAN 标签 → 网络层。
pub fn decode_ethernet(pkt: &CapturedPacket) -> DecodedLayers {
    let data = pkt.data.clone();
    let mut out = DecodedLayers::default();

    if data.len() < 14 {
        out.issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("Ethernet"),
        });
        return out;
    }

    let mut dst = [0u8; 6];
    dst.copy_from_slice(&data[0..6]);
    let mut src = [0u8; 6];
    src.copy_from_slice(&data[6..12]);
    let mut ethertype = u16::from_be_bytes([data[12], data[13]]);
    let mut offset = 14usize;
    let mut vlans = Vec::new();

    // 穿过 VLAN 标签（0x8100 / 0x88A8 Q-in-Q），上限防御
    while ethertype == ETHERTYPE_VLAN || ethertype == ETHERTYPE_QINQ {
        if vlans.len() >= MAX_VLAN_TAGS || data.len() < offset + 4 {
            out.issues.push(DecodeIssue::Truncated {
                layer: smol_str::SmolStr::from("VLAN"),
            });
            out.link = Some(EthernetLayer {
                dst,
                src,
                ethertype,
                vlans,
            });
            return out;
        }
        vlans.push(u16::from_be_bytes([data[offset], data[offset + 1]]));
        ethertype = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
        offset += 4;
    }

    out.link = Some(EthernetLayer {
        dst,
        src,
        ethertype,
        vlans,
    });

    if ethertype < ETHERTYPE_MIN {
        // 802.3 长度字段（LLC/SNAP）—— 信息性不支持
        out.issues.push(DecodeIssue::Unsupported {
            reason: smol_str::SmolStr::from("802.3 LLC/SNAP"),
        });
        return out;
    }

    let payload = data.slice(offset.min(data.len())..);
    match ethertype {
        ETHERTYPE_IPV4 => merge(out, decode_ipv4(payload)),
        ETHERTYPE_IPV6 => merge(out, decode_ipv6(payload)),
        other => {
            out.issues.push(DecodeIssue::Unsupported {
                reason: smol_str::format_smolstr!("ethertype 0x{other:04X}"),
            });
            out
        }
    }
}

/// 把下层解码结果合并进已含链路层的 [`DecodedLayers`]。
pub(crate) fn merge(mut out: DecodedLayers, inner: DecodedLayers) -> DecodedLayers {
    out.ip = inner.ip;
    out.transport = inner.transport;
    out.issues.extend(inner.issues);
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packet_model::{PacketId, Timestamp};
    use std::net::IpAddr;

    fn packet(data: &[u8]) -> CapturedPacket {
        CapturedPacket {
            id: PacketId(1),
            timestamp: Timestamp::from_unix_micros(0),
            interface_id: 0,
            link_type: packet_model::LinkType::Ethernet,
            captured_len: data.len() as u32,
            original_len: data.len() as u32,
            data: Bytes::copy_from_slice(data),
        }
    }

    #[test]
    fn vlan_tag_is_traversed_and_recorded() {
        let udp = packet_fixtures::udp_datagram(53, 53, b"");
        let inner = packet_fixtures::ipv4_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            17,
            &udp,
            packet_fixtures::Ipv4Options::default(),
        );
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xFF; 6]); // dst
        frame.extend_from_slice(&[0x02; 6]); // src
        frame.extend_from_slice(&0x8100u16.to_be_bytes()); // VLAN
        frame.extend_from_slice(&0x0064u16.to_be_bytes()); // TCI = 100
        frame.extend_from_slice(&0x0800u16.to_be_bytes()); // real ethertype
        frame.extend_from_slice(&inner);

        let decoded = decode_ethernet(&packet(&frame));
        let link = decoded.link.expect("ethernet layer");
        assert_eq!(link.ethertype, 0x0800);
        assert_eq!(link.vlans, vec![100]);
        assert!(decoded.ip.is_some());
        assert!(decoded.issues.is_empty());
    }

    #[test]
    fn qinq_two_tags_traverse() {
        let udp = packet_fixtures::udp_datagram(53, 53, b"");
        let inner = packet_fixtures::ipv4_packet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            17,
            &udp,
            packet_fixtures::Ipv4Options::default(),
        );
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xFF; 6]);
        frame.extend_from_slice(&[0x02; 6]);
        frame.extend_from_slice(&0x88A8u16.to_be_bytes()); // Q-in-Q
        frame.extend_from_slice(&0x0001u16.to_be_bytes());
        frame.extend_from_slice(&0x8100u16.to_be_bytes());
        frame.extend_from_slice(&0x0064u16.to_be_bytes());
        frame.extend_from_slice(&0x0800u16.to_be_bytes());
        frame.extend_from_slice(&inner);

        let decoded = decode_ethernet(&packet(&frame));
        let link = decoded.link.expect("ethernet layer");
        assert_eq!(link.ethertype, 0x0800);
        assert_eq!(link.vlans, vec![1, 100]);
        assert!(decoded.ip.is_some());
    }

    #[test]
    fn arp_is_informational_unsupported() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xFF; 6]);
        frame.extend_from_slice(&[0x02; 6]);
        frame.extend_from_slice(&0x0806u16.to_be_bytes()); // ARP
        frame.extend_from_slice(&[0u8; 28]);

        let decoded = decode_ethernet(&packet(&frame));
        assert_eq!(decoded.link.expect("link").ethertype, 0x0806);
        assert!(decoded.ip.is_none());
        assert!(
            decoded
                .issues
                .iter()
                .any(|i| matches!(i, DecodeIssue::Unsupported { .. }))
        );
    }

    #[test]
    fn truncated_header_reports_and_stops() {
        let decoded = decode_ethernet(&packet(&[0u8; 10]));
        assert!(decoded.link.is_none());
        assert!(
            decoded
                .issues
                .iter()
                .any(|i| matches!(i, DecodeIssue::Truncated { .. }))
        );
    }

    #[test]
    fn ethertype_802_3_is_unsupported() {
        let mut frame = Vec::new();
        frame.extend_from_slice(&[0xFF; 6]);
        frame.extend_from_slice(&[0x02; 6]);
        frame.extend_from_slice(&46u16.to_be_bytes()); // 长度字段 < 1536
        frame.extend_from_slice(&[0xAA; 46]);
        let decoded = decode_ethernet(&packet(&frame));
        assert!(decoded.ip.is_none());
        assert!(
            decoded
                .issues
                .iter()
                .any(|i| matches!(i, DecodeIssue::Unsupported { .. }))
        );
    }

    #[test]
    fn tcp_over_ipv4_full_stack_with_zero_copy_payload() {
        let frame = packet_fixtures::tcp_over_ipv4_over_ethernet(
            "192.168.1.1".parse().unwrap(),
            "192.168.1.2".parse().unwrap(),
            9001,
            8080,
            42,
            0,
            0x10, // ACK
            b"hello",
        );
        let decoded = decode_ethernet(&packet(&frame));
        let ip_layer = decoded.ip.expect("ip");
        assert_eq!(ip_layer.src, IpAddr::from([192, 168, 1, 1]));
        match decoded.transport.expect("transport") {
            crate::layers::TransportLayer::Tcp(t) => {
                assert_eq!(t.src_port, 9001);
                assert_eq!(&t.payload[..], b"hello");
            }
            _ => unreachable!(),
        }
        assert!(decoded.issues.is_empty());
    }
}
