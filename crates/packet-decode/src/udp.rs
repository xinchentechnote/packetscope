//! UDP 头解码。

use bytes::Bytes;

use crate::layers::{DecodeIssue, UdpLayer};

/// 解码 UDP 数据报。头部不足 8 字节 → `None` + Truncated；
/// length 字段异常（< 8）→ `None` + Unsupported；
/// length 声明超过捕获长度（snaplen 截断）→ 照常解码并记录 Truncated。
pub fn decode_udp(data: &Bytes, issues: &mut Vec<DecodeIssue>) -> Option<UdpLayer> {
    if data.len() < 8 {
        issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("UDP"),
        });
        return None;
    }

    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let length = u16::from_be_bytes([data[4], data[5]]);

    if length < 8 {
        issues.push(DecodeIssue::Unsupported {
            reason: smol_str::format_smolstr!("UDP length {length} < 8"),
        });
        return None;
    }

    // UDP 声明长度超过捕获（snaplen 截断）→ 按捕获截断 payload，记 issue
    let declared_payload = usize::from(length) - 8;
    if declared_payload > data.len() - 8 {
        issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("UDP"),
        });
    }

    Some(UdpLayer {
        src_port,
        dst_port,
        length,
        payload: data.slice(8..usize::from(length).min(data.len())),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_datagram_decodes() {
        let dg = Bytes::from(packet_fixtures::udp_datagram(53, 5353, b"query"));
        let mut issues = Vec::new();
        let udp = decode_udp(&dg, &mut issues).expect("udp");
        assert_eq!(udp.src_port, 53);
        assert_eq!(udp.dst_port, 5353);
        assert_eq!(udp.length, 8 + 5);
        assert_eq!(&udp.payload[..], b"query");
        assert!(issues.is_empty());
    }

    #[test]
    fn short_header_is_truncated() {
        let mut issues = Vec::new();
        assert!(decode_udp(&Bytes::from_static(&[1, 2, 3]), &mut issues).is_none());
        assert!(matches!(
            issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
    }

    #[test]
    fn bad_length_is_unsupported() {
        let mut dg = packet_fixtures::udp_datagram(1, 2, b"ab");
        dg[4] = 0; // length = 3
        dg[5] = 3;
        let mut issues = Vec::new();
        assert!(decode_udp(&Bytes::from(dg), &mut issues).is_none());
        assert!(matches!(
            issues.first(),
            Some(DecodeIssue::Unsupported { .. })
        ));
    }

    #[test]
    fn snaplen_truncation_decodes_with_issue() {
        // 声明 8+100，实际捕获 8+10
        let mut dg = packet_fixtures::udp_datagram(1, 2, &[0u8; 10]);
        dg[4] = (108u16 >> 8) as u8;
        dg[5] = 108;
        let mut issues = Vec::new();
        let udp = decode_udp(&Bytes::from(dg), &mut issues).expect("udp");
        assert_eq!(udp.length, 108);
        assert_eq!(udp.payload.len(), 10);
        assert!(matches!(
            issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
    }
}
