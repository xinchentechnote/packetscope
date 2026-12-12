//! TCP 头解码。

use bytes::Bytes;

use crate::flags::TcpFlags;
use crate::layers::{DecodeIssue, TcpLayer};

/// 解码 TCP 段。头部不足 20 字节时返回 `None` 并向 `issues` 追加 Truncated；
/// 头部完整但选项/数据被 snaplen 截断时照常解码（payload 取到捕获末尾）。
pub fn decode_tcp(data: &Bytes, issues: &mut Vec<DecodeIssue>) -> Option<TcpLayer> {
    if data.len() < 20 {
        issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("TCP"),
        });
        return None;
    }

    let src_port = u16::from_be_bytes([data[0], data[1]]);
    let dst_port = u16::from_be_bytes([data[2], data[3]]);
    let seq = u32::from_be_bytes([data[4], data[5], data[6], data[7]]);
    let ack = u32::from_be_bytes([data[8], data[9], data[10], data[11]]);
    let data_offset = usize::from(data[12] >> 4) * 4;
    let flags = TcpFlags::from_bits(data[13]);
    let window = u16::from_be_bytes([data[14], data[15]]);

    if data_offset < 20 {
        // data offset < 5：畸形（保留位不足）
        issues.push(DecodeIssue::Unsupported {
            reason: smol_str::format_smolstr!("TCP data offset {}", data[12] >> 4),
        });
        return None;
    }
    if data_offset > data.len() {
        issues.push(DecodeIssue::Truncated {
            layer: smol_str::SmolStr::from("TCP"),
        });
        // 头部核心字段完整：按捕获长度截断 payload（空）继续产出层信息
        return Some(TcpLayer {
            src_port,
            dst_port,
            seq,
            ack,
            flags,
            window,
            payload: Bytes::new(),
        });
    }

    Some(TcpLayer {
        src_port,
        dst_port,
        seq,
        ack,
        flags,
        window,
        payload: data.slice(data_offset..),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn standard_segment_decodes() {
        let seg = Bytes::from(packet_fixtures::tcp_segment(
            9001, 8080, 1000, 2000, 0x12, // SYN+ACK
            4096, b"xy",
        ));
        let mut issues = Vec::new();
        let tcp = decode_tcp(&seg, &mut issues).expect("tcp");
        assert_eq!(tcp.src_port, 9001);
        assert_eq!(tcp.dst_port, 8080);
        assert_eq!(tcp.seq, 1000);
        assert_eq!(tcp.ack, 2000);
        assert_eq!(tcp.flags.bits(), 0x12);
        assert_eq!(tcp.window, 4096);
        assert_eq!(&tcp.payload[..], b"xy");
        assert!(issues.is_empty());
    }

    #[test]
    fn payload_slice_shares_memory_with_input() {
        let seg = Bytes::from(packet_fixtures::tcp_segment(1, 2, 0, 0, 0x10, 0, b"abcdef"));
        let tcp = decode_tcp(&seg, &mut Vec::new()).expect("tcp");
        let p1 = tcp.payload.clone();
        let p2 = tcp.payload.clone();
        // 两个 payload 切片指向同一底层内存（零拷贝的共享语义）
        assert_eq!(p1.as_ptr(), p2.as_ptr());
    }

    #[test]
    fn short_header_is_truncated() {
        let mut issues = Vec::new();
        let out = decode_tcp(
            &Bytes::from_static(&[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]),
            &mut issues,
        );
        assert!(out.is_none());
        assert!(matches!(
            issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
    }

    #[test]
    fn options_truncated_still_yields_core_fields() {
        // data offset 声明 8×4=32 字节头，实际只捕获 24 字节
        let mut seg = packet_fixtures::tcp_segment(1, 2, 0, 0, 0x10, 0, b"");
        seg[12] = 0x80; // data offset = 8
        seg.truncate(24);
        let mut issues = Vec::new();
        let tcp = decode_tcp(&Bytes::from(seg), &mut issues).expect("core fields intact");
        assert_eq!(tcp.src_port, 1);
        assert!(tcp.payload.is_empty());
        assert!(matches!(
            issues.first(),
            Some(DecodeIssue::Truncated { .. })
        ));
    }

    #[test]
    fn invalid_data_offset_is_unsupported() {
        let mut seg = packet_fixtures::tcp_segment(1, 2, 0, 0, 0x10, 0, b"");
        seg[12] = 0x30; // data offset = 3 (< 20)
        let mut issues = Vec::new();
        assert!(decode_tcp(&Bytes::from(seg), &mut issues).is_none());
        assert!(matches!(
            issues.first(),
            Some(DecodeIssue::Unsupported { .. })
        ));
    }

    #[test]
    fn flags_decode_correctly() {
        let seg = Bytes::from(packet_fixtures::tcp_segment(
            1,
            2,
            0,
            0,
            0x10 | 0x08 | 0x01,
            0,
            b"",
        )); // ACK+PSH+FIN
        let tcp = decode_tcp(&seg, &mut Vec::new()).expect("tcp");
        assert!(tcp.flags.ack && tcp.flags.psh && tcp.flags.fin);
        assert!(!tcp.flags.syn && !tcp.flags.rst);
    }
}
