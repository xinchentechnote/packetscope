//! IPv4 解码：头部解析、校验和验证、分片检测。

use std::net::{IpAddr, Ipv4Addr};

use bytes::Bytes;

use crate::layers::{DecodeIssue, DecodedLayers, IpLayer, IpProto, TransportLayer};
use crate::{tcp::decode_tcp, udp::decode_udp};

/// 解码 IPv4 数据报（`data` 为 IP 头起点，Bytes 零拷贝传递）。
pub fn decode_ipv4(data: Bytes) -> DecodedLayers {
    let mut out = DecodedLayers::default();

    // 最小 IPv4 头 20 字节
    if data.len() < 20 {
        out.issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("IPv4"),
        });
        return out;
    }

    let version = data[0] >> 4;
    if version != 4 {
        out.issues.push(DecodeIssue::Unsupported {
            reason: smol_str::format_smolstr!("IP version {version}（期望 4）"),
        });
        return out;
    }
    let ihl = usize::from(data[0] & 0x0F) * 4;
    if ihl < 20 {
        out.issues.push(DecodeIssue::Unsupported {
            reason: smol_str::format_smolstr!("IPv4 IHL {}（< 5）", data[0] & 0x0F),
        });
        return out;
    }
    if data.len() < ihl {
        out.issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("IPv4"),
        });
        return out;
    }

    let total_length = u16::from_be_bytes([data[2], data[3]]);
    if usize::from(total_length) < ihl {
        out.issues.push(DecodeIssue::Unsupported {
            reason: smol_str::format_smolstr!("IPv4 total_length {total_length} < IHL"),
        });
        return out;
    }

    let flags_frag = u16::from_be_bytes([data[6], data[7]]);
    let more_fragments = flags_frag & 0x2000 != 0;
    let fragment_offset = flags_frag & 0x1FFF;

    let ttl = data[8];
    let proto_num = data[9];
    let src = IpAddr::V4(Ipv4Addr::new(data[12], data[13], data[14], data[15]));
    let dst = IpAddr::V4(Ipv4Addr::new(data[16], data[17], data[18], data[19]));

    // 头部校验和（RFC 1071）：含校验和字段在内应折叠为 0xFFFF
    if !ipv4_header_checksum_ok(&data[..ihl]) {
        out.issues.push(DecodeIssue::BadChecksum {
            layer: smol_str::SmolStr::from("IPv4"),
        });
    }

    // 逻辑 payload：total_length - ihl 与实际捕获取小（snaplen 截断是常态）
    let logical_payload = usize::from(total_length) - ihl;
    let captured_payload_len = logical_payload.min(data.len() - ihl);

    out.ip = Some(IpLayer {
        src,
        dst,
        protocol: IpProto::from_number(proto_num),
        captured_payload_len: captured_payload_len as u16,
        ttl,
        ident: Some(u16::from_be_bytes([data[4], data[5]])),
        fragment_offset,
    });

    // 分片：MF 置位或偏移非零 → 无法继续下钻（信息性，不视为失败）
    if more_fragments || fragment_offset != 0 {
        out.issues.push(DecodeIssue::Unsupported {
            reason: smol_str::format_smolstr!(
                "IPv4 fragment（MF={more_fragments}, offset={}）",
                fragment_offset * 8
            ),
        });
        return out;
    }

    // 链路层填充或帧尾数据不属于传输层，不能进入 TCP 重组。
    dispatch_transport(out, proto_num, data.slice(ihl..ihl + captured_payload_len))
}

/// 传输层分派（TCP / UDP；ICMP 等解析到协议号即止）。
pub(crate) fn dispatch_transport(
    mut out: DecodedLayers,
    proto_num: u8,
    payload: Bytes,
) -> DecodedLayers {
    match IpProto::from_number(proto_num) {
        IpProto::Tcp => {
            if let Some(tcp) = decode_tcp(&payload, &mut out.issues) {
                out.transport = Some(TransportLayer::Tcp(tcp));
            }
        }
        IpProto::Udp => {
            if let Some(udp) = decode_udp(&payload, &mut out.issues) {
                out.transport = Some(TransportLayer::Udp(udp));
            }
        }
        // ICMP 等在 P2 解析到协议号即止（`ip` 层已完整）
        _ => {}
    }
    out
}

/// 校验 IPv4 头部校验和：16 位字反码和（含校验和字段自身）应折叠为 0xFFFF。
fn ipv4_header_checksum_ok(header: &[u8]) -> bool {
    let mut sum: u32 = 0;
    for chunk in header.as_chunks::<2>().0 {
        sum = sum.wrapping_add(u32::from(u16::from_be_bytes(*chunk)));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    sum == 0xFFFF
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_fixtures::{IPPROTO_TCP, IPPROTO_UDP, Ipv4Options, ipv4_packet};

    #[test]
    fn wellformed_tcp_packet_decodes_fully() {
        let tcp = packet_fixtures::tcp_segment(1234, 80, 100, 200, 0x10, 8, b"data");
        let pkt = ipv4_packet(
            "1.2.3.4".parse().unwrap(),
            "5.6.7.8".parse().unwrap(),
            IPPROTO_TCP,
            &tcp,
            Ipv4Options {
                ttl: 63,
                identification: 0xAB,
                ..Default::default()
            },
        );
        let out = decode_ipv4(Bytes::from(pkt));
        let ip = out.ip.expect("ip layer");
        assert_eq!(ip.src.to_string(), "1.2.3.4");
        assert_eq!(ip.dst.to_string(), "5.6.7.8");
        assert_eq!(ip.ttl, 63);
        assert_eq!(ip.ident, Some(0xAB));
        assert_eq!(ip.fragment_offset, 0);
        assert_eq!(ip.protocol, IpProto::Tcp);
        assert!(out.issues.is_empty());
        match out.transport.expect("transport") {
            TransportLayer::Tcp(t) => {
                assert_eq!(t.seq, 100);
                assert_eq!(&t.payload[..], b"data");
            }
            _ => unreachable!(),
        }
    }

    #[test]
    fn bad_checksum_is_reported_but_ip_still_decoded() {
        let tcp = packet_fixtures::tcp_segment(1, 2, 0, 0, 0x02, 0, b"");
        let pkt = ipv4_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            IPPROTO_TCP,
            &tcp,
            Ipv4Options {
                checksum_override: Some(0xBEEF),
                ..Default::default()
            },
        );
        let out = decode_ipv4(Bytes::from(pkt));
        assert!(out.ip.is_some(), "坏校验和仍应产出 IP 层");
        assert!(
            out.issues
                .iter()
                .any(|i| matches!(i, DecodeIssue::BadChecksum { .. }))
        );
    }

    #[test]
    fn fragments_stop_at_ip_layer() {
        let pkt = ipv4_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            IPPROTO_TCP,
            &[],
            Ipv4Options {
                more_fragments: true,
                fragment_offset: 2,
                ..Default::default()
            },
        );
        let out = decode_ipv4(Bytes::from(pkt));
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
        let out = decode_ipv4(Bytes::from_static(&[0x45, 0, 0, 10]));
        assert!(out.ip.is_none());
        assert!(matches!(
            out.issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
    }

    #[test]
    fn wrong_version_and_short_ihl_are_rejected() {
        let v6 = decode_ipv4(Bytes::from_static(&[
            0x60, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));
        assert!(v6.ip.is_none());
        let short_ihl = decode_ipv4(Bytes::from_static(&[
            0x43, 0, 0, 0, 0, 0, 0, 0, 0, 6, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ]));
        assert!(short_ihl.ip.is_none());
        assert!(
            short_ihl
                .issues
                .iter()
                .all(|i| matches!(i, DecodeIssue::Unsupported { .. }))
        );
    }

    #[test]
    fn snaplen_truncation_yields_shorter_captured_payload() {
        // UDP 数据报 8+10=18 字节；IP 头声明 total_length = 50（撒谎/对端真实值）
        // 实际只捕获 20(IP) + 10(UDP 前 10 字节) → UDP payload 被截到 2 字节
        let udp = packet_fixtures::udp_datagram(53, 53, &[0u8; 10]);
        let pkt = ipv4_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            IPPROTO_UDP,
            &udp,
            Ipv4Options {
                total_length_override: Some(50),
                ..Default::default()
            },
        );
        let pkt = pkt[..30].to_vec(); // 砍到 20 头 + 10 payload
        let out = decode_ipv4(Bytes::from(pkt));
        let ip = out.ip.expect("ip");
        assert_eq!(ip.captured_payload_len, 10);
        // UDP 头凑得齐 → 层可解析；payload 截断记 Truncated
        match out.transport.expect("udp layer") {
            TransportLayer::Udp(u) => assert_eq!(u.payload.len(), 2),
            _ => unreachable!(),
        }
        assert!(
            out.issues
                .iter()
                .any(|i| matches!(i, DecodeIssue::Truncated { .. }))
        );
    }

    #[test]
    fn udp_dispatch_works() {
        let udp = packet_fixtures::udp_datagram(53, 53, b"qq");
        let pkt = ipv4_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            IPPROTO_UDP,
            &udp,
            Ipv4Options::default(),
        );
        let out = decode_ipv4(Bytes::from(pkt));
        assert!(matches!(out.transport, Some(TransportLayer::Udp(_))));
        assert!(out.issues.is_empty());
    }

    #[test]
    fn checksum_helper_matches_fixture() {
        let pkt = ipv4_packet(
            "9.9.9.9".parse().unwrap(),
            "8.8.8.8".parse().unwrap(),
            6,
            &[],
            Ipv4Options::default(),
        );
        assert!(ipv4_header_checksum_ok(&pkt[..20]));
        let mut bad = pkt;
        bad[10] ^= 0xFF; // 破坏校验和字段
        assert!(!ipv4_header_checksum_ok(&bad[..20]));
    }

    #[test]
    fn icmp_stops_at_ip_layer_without_issues() {
        let pkt = ipv4_packet(
            "1.1.1.1".parse().unwrap(),
            "2.2.2.2".parse().unwrap(),
            1, // ICMP
            &[8, 0, 0, 0],
            Ipv4Options::default(),
        );
        let out = decode_ipv4(Bytes::from(pkt));
        assert!(out.ip.is_some());
        assert_eq!(out.ip.expect("ip").protocol, IpProto::Icmp);
        assert!(out.transport.is_none());
        assert!(out.issues.is_empty(), "ICMP 不下钻是正常语义，不是问题");
    }
}
