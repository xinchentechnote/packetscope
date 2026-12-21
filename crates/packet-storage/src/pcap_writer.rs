//! 经典 pcap 文件写入器（实时抓包落盘 + 手工保存；无 libpcap 依赖）。
//!
//! 与 `packet-fixtures::pcap` 同构（手写字节，跨平台确定性），面向
//! 运行时落盘语义（create/append，测试断言在 fixtures 侧）。

use std::io::{BufWriter, Write};

use packet_model::{CapturedPacket, LinkType, Timestamp};

/// 全局头 24 字节（LE、µs 精度）+ 逐包记录。
pub struct PcapWriter<W: Write> {
    inner: BufWriter<W>,
    snaplen: u32,
}

impl PcapWriter<std::fs::File> {
    /// 创建文件并写入全局头。
    pub fn create(path: &std::path::Path, link_type: LinkType) -> Result<Self, std::io::Error> {
        Self::new(std::fs::File::create(path)?, link_type, 262_144)
    }
}

impl<W: Write> PcapWriter<W> {
    pub fn new(writer: W, link_type: LinkType, snaplen: u32) -> std::io::Result<Self> {
        let mut w = Self {
            inner: BufWriter::with_capacity(256 * 1024, writer),
            snaplen,
        };
        w.write_header(link_type, snaplen)?;
        Ok(w)
    }

    fn write_header(&mut self, link_type: LinkType, snaplen: u32) -> std::io::Result<()> {
        let mut header = [0u8; 24];
        header[0..4].copy_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
        header[4..6].copy_from_slice(&2u16.to_le_bytes());
        header[6..8].copy_from_slice(&4u16.to_le_bytes());
        header[16..20].copy_from_slice(&snaplen.to_le_bytes());
        header[20..24].copy_from_slice(&link_type.to_raw().to_le_bytes());
        self.inner.write_all(&header)
    }

    /// 追加一条报文记录。
    pub fn append(&mut self, ts: &Timestamp, data: &[u8]) -> std::io::Result<()> {
        self.record(ts, data, data.len() as u32)
    }

    pub fn append_packet(&mut self, pkt: &CapturedPacket) -> std::io::Result<()> {
        if pkt.captured_len as usize != pkt.data.len() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "caplen 与实际数据长度不符",
            ));
        }
        self.record(&pkt.timestamp, &pkt.data, pkt.original_len)
    }

    fn record(&mut self, ts: &Timestamp, data: &[u8], original: u32) -> std::io::Result<()> {
        if data.len() > self.snaplen as usize || data.len() > original as usize {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "caplen 超过原长或 snaplen",
            ));
        }
        let nanos = ts.as_nanos();
        let sec = (nanos / 1_000_000_000).min(u32::MAX as u64) as u32;
        let usec = ((nanos % 1_000_000_000) / 1_000) as u32;
        let len = data.len() as u32;
        let mut rec = [0u8; 16];
        rec[0..4].copy_from_slice(&sec.to_le_bytes());
        rec[4..8].copy_from_slice(&usec.to_le_bytes());
        rec[8..12].copy_from_slice(&len.to_le_bytes());
        rec[12..16].copy_from_slice(&original.to_le_bytes());
        self.inner.write_all(&rec)?;
        self.inner.write_all(data)
    }

    /// 刷新缓冲（不关闭——周期调用保证崩溃时数据尽量完整）。
    pub fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}
