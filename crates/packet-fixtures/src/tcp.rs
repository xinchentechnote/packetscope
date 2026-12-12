//! TCP / UDP 段构造器与「Eth+IPv4+TCP」复合构造器（合成 fixture 用）。

use std::net::Ipv4Addr;

use crate::eth::ethernet_frame;
use crate::ipv4::{IPPROTO_TCP, IPPROTO_UDP, Ipv4Options, ipv4_packet};

/// TCP 头部标志位的既有常量（与 packet-decode 的 TcpFlags 数值一致）。
pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;
pub const TCP_FLAG_PSH: u8 = 0x08;
pub const TCP_FLAG_ACK: u8 = 0x10;

/// 构造一个 TCP 段（20 字节头，无选项 + payload）。
pub fn tcp_segment(
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    window: u16,
    payload: &[u8],
) -> Vec<u8> {
    let mut seg = Vec::with_capacity(20 + payload.len());
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&dst_port.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push(0x50); // data offset = 5 (20 字节)，保留 0
    seg.push(flags);
    seg.extend_from_slice(&window.to_be_bytes());
    seg.extend_from_slice(&[0, 0]); // checksum（合成 fixture 不校验）
    seg.extend_from_slice(&[0, 0]); // urgent pointer
    debug_assert_eq!(seg.len(), 20);
    seg.extend_from_slice(payload);
    seg
}

/// 构造一个 UDP 数据报（8 字节头 + payload，length 字段按实际填写）。
pub fn udp_datagram(src_port: u16, dst_port: u16, payload: &[u8]) -> Vec<u8> {
    let len = 8u16 + u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let mut dg = Vec::with_capacity(8 + payload.len());
    dg.extend_from_slice(&src_port.to_be_bytes());
    dg.extend_from_slice(&dst_port.to_be_bytes());
    dg.extend_from_slice(&len.to_be_bytes());
    dg.extend_from_slice(&[0, 0]); // checksum
    dg.extend_from_slice(payload);
    dg
}

/// 复合构造：TCP over IPv4 over Ethernet（一次到位的常用形态）。
///
/// 参数即 TCP 头字段全集；作为测试数据构造器不拆参数对象。
#[allow(clippy::too_many_arguments)]
pub fn tcp_over_ipv4_over_ethernet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    let tcp = tcp_segment(src_port, dst_port, seq, ack, flags, 8192, payload);
    let ip = ipv4_packet(src, dst, IPPROTO_TCP, &tcp, Ipv4Options::default());
    ethernet_frame(
        crate::MAC_FIXTURE,
        crate::MAC_BROADCAST,
        crate::ETHERTYPE_IPV4,
        &ip,
    )
}

/// 复合构造：UDP over IPv4 over Ethernet。
pub fn udp_over_ipv4_over_ethernet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp = udp_datagram(src_port, dst_port, payload);
    let ip = ipv4_packet(src, dst, IPPROTO_UDP, &udp, Ipv4Options::default());
    ethernet_frame(
        crate::MAC_FIXTURE,
        crate::MAC_BROADCAST,
        crate::ETHERTYPE_IPV4,
        &ip,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tcp_header_layout() {
        let seg = tcp_segment(
            9001,
            8080,
            1000,
            2000,
            TCP_FLAG_SYN | TCP_FLAG_ACK,
            4096,
            b"hi",
        );
        assert_eq!(seg.len(), 22);
        assert_eq!(&seg[0..2], &9001u16.to_be_bytes());
        assert_eq!(&seg[2..4], &8080u16.to_be_bytes());
        assert_eq!(&seg[4..8], &1000u32.to_be_bytes());
        assert_eq!(&seg[8..12], &2000u32.to_be_bytes());
        assert_eq!(seg[12], 0x50);
        assert_eq!(seg[13], 0x12); // SYN+ACK
        assert_eq!(&seg[14..16], &4096u16.to_be_bytes());
        assert_eq!(&seg[20..], b"hi");
    }

    #[test]
    fn udp_header_layout() {
        let dg = udp_datagram(53, 53, b"abcd");
        assert_eq!(dg.len(), 12);
        assert_eq!(&dg[0..2], &53u16.to_be_bytes());
        assert_eq!(&dg[4..6], &12u16.to_be_bytes());
        assert_eq!(&dg[8..], b"abcd");
    }

    #[test]
    fn composite_frame_sizes() {
        let f = tcp_over_ipv4_over_ethernet(
            Ipv4Addr::new(10, 0, 0, 1),
            Ipv4Addr::new(10, 0, 0, 2),
            1,
            2,
            3,
            4,
            TCP_FLAG_SYN,
            b"",
        );
        assert_eq!(f.len(), 14 + 20 + 20);
        // ethertype IPv4
        assert_eq!(&f[12..14], &[0x08, 0x00]);
        // IPv4 头内 total_length = 40
        assert_eq!(&f[16..18], &40u16.to_be_bytes());
        // TCP 目的端口
        let tcp_off = 14 + 20;
        assert_eq!(&f[tcp_off + 2..tcp_off + 4], &2u16.to_be_bytes());
    }
}
