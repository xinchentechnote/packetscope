//! 经典 pcap 文件写入器（手写字节，跨平台、确定性）。
//!
//! 文件格式（libpcap savefile，`tcpdump -w` 兼容）：
//!
//! ```text
//! 全局头 24 字节（小端）:
//!   magic = 0xa1b2c3d4   // 写入磁盘为 d4 c3 b2 a1（读取端据此判端序）
//!   version_major = 2, version_minor = 4
//!   thiszone = 0, sigfigs = 0
//!   snaplen, network(linktype)
//! 每包记录:
//!   ts_sec(u32), ts_usec(u32, 微秒), incl_len(u32), orig_len(u32), data
//! ```

use std::io::{self, Write};

use packet_model::{LinkType, Timestamp};

/// pcap 全局头的 magic（微秒精度变体）。
const PCAP_MAGIC: u32 = 0xa1b2_c3d4;
/// 经典 pcap 版本号 2.4。
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;

/// 流式 pcap 写入器。
pub struct PcapFileWriter<W: Write> {
    inner: W,
}

impl<W: Write> PcapFileWriter<W> {
    /// 写入全局头并打开一个写入会话。
    pub fn new(mut inner: W, link_type: LinkType, snaplen: u32) -> io::Result<Self> {
        let mut header = [0u8; 24];
        header[0..4].copy_from_slice(&PCAP_MAGIC.to_le_bytes());
        header[4..6].copy_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
        header[6..8].copy_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
        // thiszone(8..12) 与 sigfigs(12..16) 保持 0
        header[16..20].copy_from_slice(&snaplen.to_le_bytes());
        header[20..24].copy_from_slice(&link_type.to_raw().to_le_bytes());
        inner.write_all(&header)?;
        Ok(Self { inner })
    }

    /// 追加一条报文记录。
    pub fn add_packet(&mut self, ts: &Timestamp, data: &[u8]) -> io::Result<()> {
        let nanos = ts.as_nanos();
        let sec = (nanos / 1_000_000_000).min(u32::MAX as u64) as u32;
        let usec = ((nanos % 1_000_000_000) / 1_000) as u32;
        let incl_len = u32::try_from(data.len()).unwrap_or(u32::MAX);
        let mut rec = [0u8; 16];
        rec[0..4].copy_from_slice(&sec.to_le_bytes());
        rec[4..8].copy_from_slice(&usec.to_le_bytes());
        rec[8..12].copy_from_slice(&incl_len.to_le_bytes());
        rec[12..16].copy_from_slice(&incl_len.to_le_bytes());
        self.inner.write_all(&rec)?;
        self.inner.write_all(data)
    }

    /// 结束写入并落盘。
    pub fn finish(mut self) -> io::Result<W> {
        self.inner.flush()?;
        Ok(self.inner)
    }
}

/// 一次性把若干报文合成完整的 pcap 字节序列（内存版，测试最常用）。
///
/// `packets` 的元素为 `(微秒时间戳, 报文字节)`。
pub fn build_pcap_bytes(link_type: LinkType, packets: &[(u64, &[u8])]) -> io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::new();
    let mut w = PcapFileWriter::new(&mut buf, link_type, 262_144)?;
    for (ts_micros, data) in packets {
        w.add_packet(&Timestamp::from_unix_micros(*ts_micros), data)?;
    }
    w.finish()?;
    Ok(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn global_header_is_byte_exact() {
        let bytes = build_pcap_bytes(LinkType::Ethernet, &[]).unwrap();
        assert_eq!(bytes.len(), 24);
        // magic 小端：d4 c3 b2 a1
        assert_eq!(&bytes[0..4], &[0xd4, 0xc3, 0xb2, 0xa1]);
        // 版本 2.4
        assert_eq!(&bytes[4..6], &[0x02, 0x00]);
        assert_eq!(&bytes[6..8], &[0x04, 0x00]);
        // snaplen
        assert_eq!(&bytes[16..20], &262_144u32.to_le_bytes());
        // linktype = 1 (EN10MB)
        assert_eq!(&bytes[20..24], &1u32.to_le_bytes());
    }

    #[test]
    fn packet_records_carry_timestamps_and_lengths() {
        let payload: &[u8] = &[0xAA, 0xBB, 0xCC];
        let bytes = build_pcap_bytes(LinkType::Ethernet, &[(1_500_000, payload)]).unwrap();
        assert_eq!(bytes.len(), 24 + 16 + 3);
        let rec = &bytes[24..40];
        assert_eq!(&rec[0..4], &1u32.to_le_bytes()); // ts_sec
        assert_eq!(&rec[4..8], &500_000u32.to_le_bytes()); // ts_usec
        assert_eq!(&rec[8..12], &3u32.to_le_bytes()); // incl_len
        assert_eq!(&rec[12..16], &3u32.to_le_bytes()); // orig_len
        assert_eq!(&bytes[40..], payload);
    }

    #[test]
    fn raw_ip_linktype_is_preserved() {
        let bytes = build_pcap_bytes(LinkType::RawIp, &[]).unwrap();
        assert_eq!(&bytes[20..24], &101u32.to_le_bytes());
    }
}
