//! 以太网帧构造器（合成 fixture 用）。
//!
//! pcap 文件不校验 FCS，且 Phase 2 解码器对「无 FCS」的截断帧照常解码，
//! 因此合成帧不需要填充真实校验和。

/// IPv4 ethertype。
pub const ETHERTYPE_IPV4: u16 = 0x0800;
/// IPv6 ethertype。
pub const ETHERTYPE_IPV6: u16 = 0x86DD;

/// 广播 MAC。
pub const MAC_BROADCAST: [u8; 6] = [0xFF; 6];

/// 伪造端 MAC（本地管理位 + 递增单播地址，避免与真实 OUI 混淆）。
pub const MAC_FIXTURE: [u8; 6] = [0x02, 0x00, 0x00, 0x00, 0x00, 0x01];

/// 构造一条以太网帧（14 字节头 + payload）。
pub fn ethernet_frame(dst: [u8; 6], src: [u8; 6], ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(14 + payload.len());
    frame.extend_from_slice(&dst);
    frame.extend_from_slice(&src);
    frame.extend_from_slice(&ethertype.to_be_bytes()); // ethertype 恒为大端
    frame.extend_from_slice(payload);
    frame
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_layout_matches_ethernet_header() {
        let payload = [0x11, 0x22];
        let frame = ethernet_frame(MAC_BROADCAST, MAC_FIXTURE, ETHERTYPE_IPV4, &payload);
        assert_eq!(frame.len(), 16);
        assert_eq!(&frame[0..6], &MAC_BROADCAST);
        assert_eq!(&frame[6..12], &MAC_FIXTURE);
        assert_eq!(&frame[12..14], &[0x08, 0x00]); // 大端 ethertype
        assert_eq!(&frame[14..], &payload);
    }

    #[test]
    fn ipv6_ethertype_is_big_endian_too() {
        let frame = ethernet_frame(MAC_BROADCAST, MAC_FIXTURE, ETHERTYPE_IPV6, &[]);
        assert_eq!(&frame[12..14], &[0x86, 0xDD]);
    }
}
