//! IPv6 解码：固定头 + 扩展头链（逐跳 / 路由 / 目的选项 / 分片）。

use std::net::{IpAddr, Ipv6Addr};

use bytes::Bytes;

use crate::layers::{DecodeIssue, DecodedLayers, IpLayer, IpProto};

/// IPv6 扩展头号。
const NH_HOPBYHOP: u8 = 0;
const NH_ROUTING: u8 = 43;
const NH_FRAGMENT: u8 = 44;
const NH_DESTOPTS: u8 = 60;
const NH_NO_NEXT: u8 = 59;
/// 扩展头链上限（防御畸形报文的循环链）。
const MAX_EXT_HEADERS: usize = 16;

/// 解码 IPv6 数据报（`data` 为 IPv6 头起点）。
pub fn decode_ipv6(data: Bytes) -> DecodedLayers {
    let mut out = DecodedLayers::default();

    if data.len() < 40 {
        out.issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("IPv6"),
        });
        return out;
    }
    if data[0] >> 4 != 6 {
        out.issues.push(DecodeIssue::Unsupported {
            reason: smol_str::format_smolstr!("IP version {}（期望 6）", data[0] >> 4),
        });
        return out;
    }

    let payload_length = u16::from_be_bytes([data[4], data[5]]);
    let mut next_header = data[6];
    let hop_limit = data[7];
    let mut src = [0u8; 16];
    src.copy_from_slice(&data[8..24]);
    let mut dst = [0u8; 16];
    dst.copy_from_slice(&data[24..40]);
    let src = IpAddr::V6(Ipv6Addr::from(src));
    let dst = IpAddr::V6(Ipv6Addr::from(dst));

    let mut offset = 40usize;
    let mut fragment_offset: u16 = 0;

    // 扩展头链
    for _ in 0..MAX_EXT_HEADERS {
        match next_header {
            NH_HOPBYHOP | NH_ROUTING | NH_DESTOPTS => {
                if data.len() < offset + 2 {
                    out.issues.push(DecodeIssue::Truncated {
                        layer: smol_str::SmolStr::from("IPv6"),
                    });
                    break;
                }
                next_header = data[offset];
                let hdr_len = (usize::from(data[offset + 1]) + 1) * 8;
                offset += hdr_len;
                if data.len() < offset {
                    out.issues.push(DecodeIssue::Truncated {
                        layer: smol_str::SmolStr::from("IPv6"),
                    });
                    // 仍产出 IP 层（核心字段完整）
                    out.ip = Some(make_ip_layer(
                        src,
                        dst,
                        IpProto::from_number(next_header),
                        0,
                        hop_limit,
                        fragment_offset,
                    ));
                    return out;
                }
            }
            NH_FRAGMENT => {
                if data.len() < offset + 8 {
                    out.issues.push(DecodeIssue::Truncated {
                        layer: smol_str::SmolStr::from("IPv6"),
                    });
                    break;
                }
                next_header = data[offset];
                let frag_field = u16::from_be_bytes([data[offset + 2], data[offset + 3]]);
                let more = frag_field & 0x0001 != 0;
                fragment_offset = frag_field >> 3;
                offset += 8;
                if more || fragment_offset != 0 {
                    // 真分片：无法继续下钻（信息性）
                    out.issues.push(DecodeIssue::Unsupported {
                        reason: smol_str::format_smolstr!(
                            "IPv6 fragment（MF={more}, offset={}）",
                            fragment_offset * 8
                        ),
                    });
                    out.ip = Some(make_ip_layer(
                        src,
                        dst,
                        IpProto::from_number(next_header),
                        0,
                        hop_limit,
                        fragment_offset,
                    ));
                    return out;
                }
                // 偏移 0 且无 MF：原子分片头，继续走链
            }
            _ => break, // 终结扩展头链：next_header 即上层协议
        }
    }

    // 逻辑 payload 与捕获长度取小（snaplen 截断常态）。
    // RFC 8200：payload_length 含扩展头 —— 终点 = 40 + payload_length。
    let logical_end = (40 + usize::from(payload_length)).min(data.len());
    let captured_payload_len = logical_end.saturating_sub(offset);

    out.ip = Some(make_ip_layer(
        src,
        dst,
        IpProto::from_number(next_header),
        captured_payload_len as u16,
        hop_limit,
        fragment_offset,
    ));

    if next_header == NH_NO_NEXT {
        return out; // No Next Header：正常终结，无传输层
    }

    let payload = data.slice(offset.min(data.len())..logical_end.max(offset));
    dispatch_transport_bytes(out, next_header, payload)
}

/// IPv4 的分派辅助以 `&[u8]` 语义存在；IPv6 路径持有 `Bytes` 以保持零拷贝。
fn dispatch_transport_bytes(
    mut out: DecodedLayers,
    proto_num: u8,
    payload: Bytes,
) -> DecodedLayers {
    match IpProto::from_number(proto_num) {
        IpProto::Tcp => {
            if let Some(tcp) = crate::tcp::decode_tcp(&payload, &mut out.issues) {
                out.transport = Some(crate::layers::TransportLayer::Tcp(tcp));
            }
        }
        IpProto::Udp => {
            if let Some(udp) = crate::udp::decode_udp(&payload, &mut out.issues) {
                out.transport = Some(crate::layers::TransportLayer::Udp(udp));
            }
        }
        _ => {}
    }
    out
}

fn make_ip_layer(
    src: IpAddr,
    dst: IpAddr,
    protocol: IpProto,
    captured_payload_len: u16,
    ttl: u8,
    fragment_offset: u16,
) -> IpLayer {
    IpLayer {
        src,
        dst,
        protocol,
        captured_payload_len,
        ttl,
        ident: None,
        fragment_offset,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 手工构造 IPv6 头 + 可选扩展头 + payload。
    fn ipv6_packet(src: Ipv6Addr, dst: Ipv6Addr, next_header: u8, payload: &[u8]) -> Bytes {
        let mut pkt = Vec::with_capacity(40 + payload.len());
        pkt.push(0x60); // version 6, traffic class 0
        pkt.push(0);
        pkt.push(0);
        pkt.push(0); // flow label
        pkt.extend_from_slice(&(payload.len() as u16).to_be_bytes());
        pkt.push(next_header);
        pkt.push(64); // hop limit
        pkt.extend_from_slice(&src.octets());
        pkt.extend_from_slice(&dst.octets());
        pkt.extend_from_slice(payload);
        Bytes::from(pkt)
    }

    fn v6(s: &str) -> Ipv6Addr {
        s.parse().unwrap()
    }

    #[test]
    fn plain_tcp_over_ipv6_decodes() {
        let tcp = packet_fixtures::tcp_segment(443, 50000, 1, 1, 0x10, 100, b"v6");
        let pkt = ipv6_packet(v6("::1"), v6("2001:db8::1"), 6, &tcp);
        let out = decode_ipv6(pkt);
        let ip = out.ip.expect("ip");
        assert_eq!(ip.src.to_string(), "::1");
        assert_eq!(ip.dst.to_string(), "2001:db8::1");
        assert_eq!(ip.ttl, 64);
        assert_eq!(ip.ident, None);
        assert!(matches!(
            out.transport,
            Some(crate::layers::TransportLayer::Tcp(_))
        ));
        assert!(out.issues.is_empty());
    }

    #[test]
    fn ext_headers_are_skipped_correctly() {
        // TCP 前面挂 2 个扩展头（hop-by-hop 8 字节、routing 16 字节）
        let tcp = packet_fixtures::tcp_segment(1, 2, 0, 0, 0x10, 0, b"e");
        let mut payload = Vec::new();
        payload.push(43); // hop-by-hop 的 next = routing
        payload.push(0); // len = 0 → 8 字节
        payload.extend_from_slice(&[0u8; 6]);
        payload.push(6); // routing 的 next = TCP
        payload.push(1); // len = 1 → 16 字节
        payload.extend_from_slice(&[0u8; 14]);
        payload.extend_from_slice(&tcp);

        let pkt = ipv6_packet(v6("::1"), v6("::2"), NH_HOPBYHOP, &payload);
        let out = decode_ipv6(pkt);
        assert!(out.ip.is_some());
        match out.transport.expect("transport") {
            crate::layers::TransportLayer::Tcp(t) => assert_eq!(&t.payload[..], b"e"),
            _ => unreachable!(),
        }
        assert!(out.issues.is_empty());
    }

    #[test]
    fn atomic_fragment_header_passes() {
        // 分片头但 offset=0 且无 MF（原子分片）→ 继续解析
        let udp = packet_fixtures::udp_datagram(1, 2, b"u");
        let mut payload = vec![
            17, // frag 的 next = UDP
            0,  // reserved
            0,  // frag offset 高 8 位
            0,  // frag offset 低 5 位 | M=0（原子分片）
        ];
        payload.extend_from_slice(&[0u8; 4]); // identification
        payload.extend_from_slice(&udp);

        let pkt = ipv6_packet(v6("::1"), v6("::2"), NH_FRAGMENT, &payload);
        let out = decode_ipv6(pkt);
        assert!(matches!(
            out.transport,
            Some(crate::layers::TransportLayer::Udp(_))
        ));
        assert!(out.issues.is_empty());
    }

    #[test]
    fn real_fragment_stops_at_ip_layer() {
        let mut payload = vec![
            6,    // next = TCP
            0,    // reserved
            0,    // frag offset 高 8 位
            0x01, // M=1 → 真分片
        ];
        payload.extend_from_slice(&[9u8; 4]); // identification

        let pkt = ipv6_packet(v6("::1"), v6("::2"), NH_FRAGMENT, &payload);
        let out = decode_ipv6(pkt);
        assert!(out.ip.is_some());
        assert!(out.transport.is_none());
        assert!(
            out.issues
                .iter()
                .any(|i| matches!(i, DecodeIssue::Unsupported { .. }))
        );
    }

    #[test]
    fn truncated_header_is_reported() {
        let out = decode_ipv6(Bytes::from_static(&[0x60, 0, 0, 0]));
        assert!(out.ip.is_none());
        assert!(matches!(
            out.issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
    }

    #[test]
    fn wrong_version_rejected() {
        let mut pkt = vec![0u8; 40];
        pkt[0] = 0x40; // version 4
        let out = decode_ipv6(Bytes::from(pkt));
        assert!(out.ip.is_none());
    }

    #[test]
    fn no_next_header_is_clean_termination() {
        let pkt = ipv6_packet(v6("::1"), v6("::2"), NH_NO_NEXT, &[]);
        let out = decode_ipv6(pkt);
        assert!(out.ip.is_some());
        assert!(out.transport.is_none());
        assert!(out.issues.is_empty());
    }
}
