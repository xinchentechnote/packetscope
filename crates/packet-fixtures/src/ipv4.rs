//! IPv4 数据报构造器（合成 fixture 用）。
//!
//! 生成带**正确头部校验和**的 IPv4 报文；`checksum_override` 可强制坏校验和
//! （解码器的 `BadChecksum` 测试用）。

use std::net::Ipv4Addr;

/// IPv4 协议号：TCP。
pub const IPPROTO_TCP: u8 = 6;
/// IPv4 协议号：UDP。
pub const IPPROTO_UDP: u8 = 17;

/// IPv4 头部选项（构造参数）。
#[derive(Debug, Clone, Copy, Default)]
pub struct Ipv4Options {
    /// 服务类型（TOS / DSCP）。
    pub tos: u8,
    /// 标识。
    pub identification: u16,
    /// DF 置位。
    pub dont_fragment: bool,
    /// MF 置位（制造分片场景）。
    pub more_fragments: bool,
    /// 分片偏移（8 字节单位）。
    pub fragment_offset: u16,
    /// 生存时间。
    pub ttl: u8,
    /// 强制校验和字段为给定值（`None` = 计算正确校验和）。
    pub checksum_override: Option<u16>,
    /// 强制 total_length 字段为给定值（`None` = 按实际计算）。
    pub total_length_override: Option<u16>,
}

/// 构造一条 IPv4 数据报（20 字节头 + payload，无选项）。
pub fn ipv4_packet(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    proto: u8,
    payload: &[u8],
    opts: Ipv4Options,
) -> Vec<u8> {
    let total_len = 20u16 + u16::try_from(payload.len()).unwrap_or(u16::MAX);
    let total_len = opts.total_length_override.unwrap_or(total_len);

    let mut pkt = Vec::with_capacity(20 + payload.len());
    pkt.push(0x45); // version 4, IHL 5 (20 字节)
    pkt.push(opts.tos);
    pkt.extend_from_slice(&total_len.to_be_bytes());
    pkt.extend_from_slice(&opts.identification.to_be_bytes());
    let flags_frag = (u16::from(opts.dont_fragment) << 14)
        | (u16::from(opts.more_fragments) << 13)
        | (opts.fragment_offset & 0x1FFF);
    pkt.extend_from_slice(&flags_frag.to_be_bytes());
    pkt.push(opts.ttl);
    pkt.push(proto);
    pkt.extend_from_slice(&[0, 0]); // checksum 占位
    pkt.extend_from_slice(&src.octets());
    pkt.extend_from_slice(&dst.octets());
    debug_assert_eq!(pkt.len(), 20);
    pkt.extend_from_slice(payload);

    let checksum = opts
        .checksum_override
        .unwrap_or_else(|| ipv4_checksum(&pkt[..20]));
    pkt[10..12].copy_from_slice(&checksum.to_be_bytes());
    pkt
}

/// 计算标准 IPv4 头部校验和（RFC 1071：16 位字反码和的反码）。
pub fn ipv4_checksum(header: &[u8]) -> u16 {
    debug_assert!(header.len() >= 20 && header.len().is_multiple_of(2));
    let mut sum: u32 = 0;
    for chunk in header.as_chunks::<2>().0 {
        sum = sum.wrapping_add(u16::from_be_bytes(*chunk) as u32);
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn checksum_of_zero_header_is_ffff() {
        // 全零头部的反码和为 0，取反 = 0xFFFF
        assert_eq!(ipv4_checksum(&[0u8; 20]), 0xFFFF);
    }

    #[test]
    fn checksum_over_valid_header_self_validates() {
        let dst = Ipv4Addr::new(10, 0, 0, 2);
        let pkt = ipv4_packet(
            Ipv4Addr::new(10, 0, 0, 1),
            dst,
            IPPROTO_TCP,
            &[1, 2, 3],
            Ipv4Options::default(),
        );
        let header = &pkt[..20];
        // 校验和字段以 0 参与计算的头部，其校验和应等于写入的值
        let mut zeroed = header.to_vec();
        zeroed[10..12].copy_from_slice(&[0, 0]);
        assert_eq!(
            ipv4_checksum(&zeroed),
            u16::from_be_bytes([header[10], header[11]])
        );
        // 且整头（含校验和）的校验和为 0（校验和自验证性质）
        assert_eq!(ipv4_checksum(header), 0);
    }

    #[test]
    fn header_layout_and_overrides() {
        let pkt = ipv4_packet(
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(5, 6, 7, 8),
            IPPROTO_UDP,
            &[0xAA; 8],
            Ipv4Options {
                tos: 1,
                identification: 0xBEEF,
                dont_fragment: true,
                ttl: 64,
                ..Default::default()
            },
        );
        assert_eq!(pkt.len(), 28);
        assert_eq!(pkt[0], 0x45);
        assert_eq!(pkt[1], 1);
        assert_eq!(&pkt[2..4], &28u16.to_be_bytes());
        assert_eq!(&pkt[4..6], &0xBEEFu16.to_be_bytes());
        assert_eq!(&pkt[6..8], &[0x40, 0x00]); // DF 置位
        assert_eq!(pkt[8], 64);
        assert_eq!(pkt[9], IPPROTO_UDP);
        assert_eq!(&pkt[12..16], &[1, 2, 3, 4]);
        assert_eq!(&pkt[16..20], &[5, 6, 7, 8]);

        // 强制坏校验和
        let bad = ipv4_packet(
            Ipv4Addr::new(1, 2, 3, 4),
            Ipv4Addr::new(5, 6, 7, 8),
            IPPROTO_UDP,
            &[],
            Ipv4Options {
                checksum_override: Some(0x1234),
                ..Default::default()
            },
        );
        assert_eq!(&bad[10..12], &0x1234u16.to_be_bytes());
    }

    #[test]
    fn fragment_flags_are_encoded() {
        let pkt = ipv4_packet(
            Ipv4Addr::new(1, 1, 1, 1),
            Ipv4Addr::new(2, 2, 2, 2),
            IPPROTO_TCP,
            &[],
            Ipv4Options {
                more_fragments: true,
                fragment_offset: 3,
                ..Default::default()
            },
        );
        // MF(0x2000) | offset 3
        assert_eq!(u16::from_be_bytes([pkt[6], pkt[7]]), 0x2003);
    }
}
