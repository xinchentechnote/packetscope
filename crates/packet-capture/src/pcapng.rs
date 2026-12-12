//! PCAPNG 读取（基于 `pcap-file` 3.0，纯 Rust）。
//!
//! 兼容范围（P2 明确边界）：
//! - 支持：SHB（节头）/ IDB（接口描述）/ **EPB**（增强包块 —— 现代
//!   tcpdump / Wireshark 写 pcapng 的标准块）；if_tsresol 选项按
//!   `pcap-file` 的换算（默认 µs）；多接口（EPB 的 interface_id 路由到
//!   对应 IDB 的链路类型）；未知 / 自定义 / 统计块跳过。
//! - 不支持：SPB（Simple Packet，无时间戳的旧式块）、PB（legacy Packet
//!   Block，块类型 2）、IRIG / 其他奇异块 —— 遇到时跳过而非报错。
//! - 每节（SHB）独立：多节文件按节推进，接口表随节重置（pcap-file 语义）。

use std::io::Read;

use bytes::Bytes;

use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp};

use crate::error::CaptureError;
use crate::source::{CaptureSource, CaptureStats};

/// pcapng 文件源。
pub struct PcapngFileSource<R: Read> {
    reader: pcap_file::pcapng::PcapNgReader<R>,
    next_id: u64,
    stats: CaptureStats,
}

impl PcapngFileSource<BufReaderWrap<std::fs::File>> {
    /// 从文件路径打开 pcapng。
    pub fn from_path(path: &std::path::Path) -> Result<Self, CaptureError> {
        let file = std::fs::File::open(path).map_err(|e| CaptureError::Io(e.to_string()))?;
        Self::new(file)
    }
}

/// pcap-file reader 的输入适配层（BufReader + Read 实现）。
pub struct BufReaderWrap<R: Read>(std::io::BufReader<R>);

impl<R: Read> std::io::Read for BufReaderWrap<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.0.read(buf)
    }
}

impl<R: Read> PcapngFileSource<BufReaderWrap<R>> {
    /// 从任意 reader 打开 pcapng。
    pub fn new(inner: R) -> Result<Self, CaptureError> {
        Self::from_seek_reader(BufReaderWrap(std::io::BufReader::with_capacity(
            256 * 1024,
            inner,
        )))
    }
}

impl<R: Read> PcapngFileSource<BufReaderWrap<R>> {
    fn from_seek_reader(reader: BufReaderWrap<R>) -> Result<Self, CaptureError> {
        let reader = pcap_file::pcapng::PcapNgReader::new(reader)
            .map_err(|e| CaptureError::InvalidFileFormat(format!("pcapng 打开失败: {e}")))?;
        Ok(Self {
            reader,
            next_id: 1,
            stats: CaptureStats::default(),
        })
    }

    fn read_next(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        loop {
            let Some(block_result) = self.reader.next_block() else {
                return Ok(None); // EOF
            };
            let (block, _state) = block_result
                .map_err(|e| CaptureError::InvalidFileFormat(format!("pcapng 块解析失败: {e}")))?;

            use pcap_file::pcapng::blocks::block_common::Block;
            match block {
                Block::EnhancedPacket(epb) => {
                    // 先结束 reader 的借用（Block 借用其内部缓冲），
                    // 再查询接口表，避免借用冲突。
                    let epb = epb.into_owned();
                    let idb = self.reader.packet_interface(&epb).ok_or_else(|| {
                        CaptureError::InvalidFileFormat(format!(
                            "EPB 引用了不存在的接口 id {}（文件中接口数不足）",
                            epb.interface_id
                        ))
                    })?;
                    let link_raw = u32::from(idb.linktype);
                    let captured_len = epb.data.len() as u32;
                    let timestamp = Timestamp::from_unix_nanos(
                        u64::try_from(epb.timestamp.as_nanos()).unwrap_or(u64::MAX),
                    );
                    let id = PacketId(self.next_id);
                    self.next_id += 1;
                    self.stats.received += 1;
                    return Ok(Some(CapturedPacket {
                        id,
                        timestamp,
                        interface_id: epb.interface_id,
                        link_type: LinkType::from_raw(link_raw),
                        captured_len,
                        original_len: epb.original_len,
                        data: Bytes::from(epb.data.into_owned()),
                    }));
                }
                // SPB / legacy PB / 统计 / 名称解析 / 自定义 / 未知块：
                // 跳过（P2 兼容范围之外，但不视为错误 —— pcapng 允许读者忽略未知块）。
                Block::SectionHeader(_)
                | Block::InterfaceDescription(_)
                | Block::Packet(_)
                | Block::SimplePacket(_)
                | Block::NameResolution(_)
                | Block::InterfaceStatistics(_)
                | Block::SystemdJournalExport(_)
                | Block::CustomCopiable(_)
                | Block::CustomNonCopiable(_)
                | Block::Unknown(_) => continue,
            }
        }
    }
}

impl<R: Read + Send> CaptureSource for PcapngFileSource<BufReaderWrap<R>> {
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        self.read_next()
    }

    fn link_type(&self) -> LinkType {
        // 首个接口的链路类型。pcapng 的接口表随读取建立：首个 EPB 之前
        // 必有 IDB（规范要求），因此"未知"只出现在尚未读到任何块时。
        self.reader
            .interfaces()
            .first()
            .map(|idb| LinkType::from_raw(u32::from(idb.linktype)))
            .unwrap_or(LinkType::Unknown(0))
    }

    fn stats(&self) -> Result<CaptureStats, CaptureError> {
        Ok(self.stats)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    /// 手写最小 pcapng 字节（SHB + IDB + N×EPB，小端）—— 完全自控，
    /// 不依赖 pcap-file 的 writer（它是被测路径，不能既当写又当读）。
    /// 块级构造拆分为 push_shb/push_idb/push_epb，字段完整性由它们保证，
    /// 测试只负责块顺序。
    fn build_pcapng_bytes(frames: &[(u64, &[u8])], link_raw: u32) -> Vec<u8> {
        let mut out = Vec::new();
        push_shb(&mut out);
        push_idb(&mut out, link_raw);
        for (ts_micros, data) in frames {
            push_epb(&mut out, *ts_micros, data);
        }
        out
    }

    fn push_shb(out: &mut Vec<u8>) {
        let mut body = Vec::new();
        body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes()); // BOM（磁盘 4D 3C 2B 1A → 小端节）
        body.extend_from_slice(&1u16.to_le_bytes()); // major
        body.extend_from_slice(&2u16.to_le_bytes()); // minor
        body.extend_from_slice(&(-1i64).to_le_bytes()); // section len = -1
        push_block(out, 0x0A0D_0D0A, &body, false);
    }

    fn push_idb(out: &mut Vec<u8>, link_raw: u32) {
        let mut body = Vec::new();
        body.extend_from_slice(&(link_raw as u16).to_le_bytes());
        body.extend_from_slice(&0u16.to_le_bytes()); // reserved
        body.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        push_block(out, 1, &body, false);
    }

    /// EPB：interface_id 0，µs 时间戳（IDB 无 tsresol → 默认 µs）。
    fn push_epb(out: &mut Vec<u8>, ts_micros: u64, data: &[u8]) {
        let mut body = Vec::new();
        body.extend_from_slice(&0u32.to_le_bytes()); // interface_id
        body.extend_from_slice(&((ts_micros >> 32) as u32).to_le_bytes()); // ts_high
        body.extend_from_slice(&((ts_micros & 0xFFFF_FFFF) as u32).to_le_bytes()); // ts_low
        body.extend_from_slice(&(data.len() as u32).to_le_bytes()); // caplen
        body.extend_from_slice(&(data.len() as u32).to_le_bytes()); // origlen
        body.extend_from_slice(data);
        push_block(out, 6, &body, true); // EPB 体需 4 字节对齐
    }

    /// 块 = type u32 + total_len u32 + body(+pad到4) + total_len u32。
    fn push_block(out: &mut Vec<u8>, btype: u32, body: &[u8], pad_body: bool) {
        out.extend_from_slice(&btype.to_le_bytes());
        let total = 12 + body.len() + if pad_body { pad_len(body.len()) } else { 0 };
        out.extend_from_slice(&(total as u32).to_le_bytes());
        out.extend_from_slice(body);
        if pad_body {
            let pad = pad_len(body.len());
            out.extend(std::iter::repeat_n(0u8, pad));
        }
        out.extend_from_slice(&(total as u32).to_le_bytes());
    }

    fn pad_len(len: usize) -> usize {
        (4 - (len % 4)) % 4
    }

    #[test]
    fn epb_roundtrip_with_handwritten_bytes() {
        // 该测试同时仲裁 pcap-file 的时间戳语义：我们按「µs 刻度」写入
        // ts_high/ts_low（IDB 无 tsresol 选项 → 默认 µs），若 pcap-file
        // 返回的 Duration 不是 since-epoch 的纳秒值，断言会失败。
        let frames = [
            (1_500_000u64, b"alpha".as_slice()),
            (2_000_000u64, b"beta".as_slice()),
        ];
        let bytes = build_pcapng_bytes(&frames, 1);

        let mut src = PcapngFileSource::new(Cursor::new(bytes)).unwrap();

        let p1 = src.next_packet().unwrap().unwrap();
        assert_eq!(src.link_type(), LinkType::Ethernet);
        assert_eq!(p1.id, PacketId(1));
        assert_eq!(
            p1.timestamp.as_nanos(),
            1_500_000_000,
            "EPB 时间戳应为 µs→ns"
        );
        assert_eq!(&p1.data[..], b"alpha");
        assert_eq!(p1.interface_id, 0);

        let p2 = src.next_packet().unwrap().unwrap();
        assert_eq!(p2.timestamp.as_nanos(), 2_000_000_000);
        assert!(src.next_packet().unwrap().is_none());
        assert_eq!(src.stats().unwrap().received, 2);
    }

    #[test]
    fn raw_ip_linktype_routes_through_datalink() {
        let bytes = build_pcapng_bytes(&[(5, b"xy")], 101); // RAW IP
        let mut src = PcapngFileSource::new(Cursor::new(bytes)).unwrap();
        let p = src.next_packet().unwrap().unwrap();
        // 接口表在读取 IDB 后建立
        assert_eq!(src.link_type(), LinkType::RawIp);
        assert_eq!(p.link_type, LinkType::RawIp);
    }

    #[test]
    fn unknown_blocks_are_skipped_not_errors() {
        // SHB + IDB + 未知块（夹在中间）+ EPB：未知块必须被跳过而不是报错
        let mut bytes = Vec::new();
        push_shb(&mut bytes);
        push_idb(&mut bytes, 1);
        let mut unk = Vec::new();
        unk.extend_from_slice(&0x0BAD_BEE5u32.to_le_bytes());
        unk.extend_from_slice(&16u32.to_le_bytes());
        unk.extend_from_slice(&[1, 2, 3, 4]);
        unk.extend_from_slice(&16u32.to_le_bytes());
        bytes.extend_from_slice(&unk);
        push_epb(&mut bytes, 7, b"payload");

        let mut src = PcapngFileSource::new(Cursor::new(bytes)).unwrap();
        let p = src.next_packet().unwrap().unwrap();
        assert_eq!(&p.data[..], b"payload");
        assert!(src.next_packet().unwrap().is_none());
    }

    #[test]
    fn epb_with_missing_interface_is_an_error() {
        // 无 IDB 的文件直接放 EPB（interface_id=0 引用不存在的接口）
        let mut bytes = Vec::new();
        push_shb(&mut bytes);
        push_epb(&mut bytes, 0, &[0xAA, 0xBB]);

        let mut src = PcapngFileSource::new(Cursor::new(bytes)).unwrap();
        // pcap-file 在 EPB 内容校验阶段即拒绝无效 interface_id
        //（先于我们的 packet_interface 防御检查，两者语义等价）
        assert!(src.next_packet().is_err());
    }
}
