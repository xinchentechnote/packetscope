//! 经典 pcap 文件读取（自研，无 libpcap 依赖）。
//!
//! 实现选择（偏离架构文档 V1.0 §13「libpcap primary」，决策记录于
//! `docs/architecture.md` §13 / roadmap P2）：
//! - 离线路径全纯 Rust：**Windows 无 Npcap SDK 也能完整跑 `analyze` 与全部
//!   离线测试**（live 抓包仍走 libpcap）；
//! - 时间戳精度（µs/ns 魔数）与字节序完全自控，测试可与 fixtures 的
//!   writer 做字节级 round-trip；
//! - reader 接受任意 [`Read`]，测试用 `Cursor` 无需临时文件。
//!
//! 文件格式见 `packet-fixtures/src/pcap.rs` 的 writer 注释。

use std::io::{self, BufReader, Read};

use bytes::Bytes;

use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp, TimestampResolution};

use crate::error::CaptureError;
use crate::source::{CaptureSource, CaptureStats};

// 魔数判定表 —— 以「磁盘字节序列」为唯一真值，`magic` 为该序列的
// 小端解读值（避免双重字节序思考）：
//   磁盘 d4 c3 b2 a1 → LE 读出 0xA1B2C3D4 → 小端文件, µs 精度
//   磁盘 4d 3c b2 a1 → LE 读出 0xA1B23C4D → 小端文件, ns 精度
//   磁盘 a1 b2 c3 d4 → LE 读出 0xD4C3B2A1 → 大端文件, µs 精度
//   磁盘 a1 b2 3c 4d → LE 读出 0x4D3CB2A1 → 大端文件, ns 精度
const MAGIC_MICROS_FILE_LE: u32 = 0xA1B2_C3D4;
const MAGIC_NANOS_FILE_LE: u32 = 0xA1B2_3C4D;
const MAGIC_MICROS_FILE_BE: u32 = 0xD4C3_B2A1;
const MAGIC_NANOS_FILE_BE: u32 = 0x4D3C_B2A1;
/// 单条记录的 caplen 上限卫兵：同时防「snaplen 字段谎报」与「文件声明巨大 caplen」。
/// 64 MiB 足以容纳任何合法以太网帧（含 64KB 巨帧）与常见 link 层封装。
const MAX_RECORD_LEN: u32 = 64 * 1024 * 1024;

/// 经典 pcap 文件源。
pub struct PcapFileSource<R: Read> {
    reader: BufReader<R>,
    link_type: LinkType,
    resolution: TimestampResolution,
    big_endian: bool,
    snaplen: u32,
    next_id: u64,
    stats: CaptureStats,
}

impl PcapFileSource<BufReader<std::fs::File>> {
    /// 从文件路径打开经典 pcap。
    pub fn from_path(path: &std::path::Path) -> Result<Self, CaptureError> {
        let file = std::fs::File::open(path).map_err(|e| CaptureError::Io(e.to_string()))?;
        Self::new(BufReader::new(file))
    }
}

impl<R: Read> PcapFileSource<R> {
    /// 从任意 reader 打开（全局头 24 字节立即解析校验）。
    pub fn new(reader: R) -> Result<Self, CaptureError> {
        let mut reader = BufReader::with_capacity(256 * 1024, reader);
        let mut header = [0u8; 24];
        read_exact_or_eof(&mut reader, &mut header)
            .map_err(|e| CaptureError::InvalidFileFormat(format!("全局头读取失败: {e}")))?;

        let magic = u32::from_le_bytes([header[0], header[1], header[2], header[3]]);
        let (big_endian, resolution) = match magic {
            MAGIC_MICROS_FILE_LE => (false, TimestampResolution::Micros),
            MAGIC_NANOS_FILE_LE => (false, TimestampResolution::Nanos),
            MAGIC_MICROS_FILE_BE => (true, TimestampResolution::Micros),
            MAGIC_NANOS_FILE_BE => (true, TimestampResolution::Nanos),
            other => {
                return Err(CaptureError::InvalidFileFormat(format!(
                    "无法识别的 pcap 魔数 0x{other:08X}（若是 pcapng，魔数应为 0x0A0D0D0A）"
                )));
            }
        };
        let read_u32 = |b: &[u8]| {
            if big_endian {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        };

        let snaplen = read_u32(&header[16..20]);
        let link_raw = read_u32(&header[20..24]);
        Ok(Self {
            reader,
            link_type: LinkType::from_raw(link_raw),
            resolution,
            big_endian,
            snaplen: snaplen.min(MAX_RECORD_LEN),
            next_id: 1,
            stats: CaptureStats::default(),
        })
    }

    /// 文件声明的时间戳精度。
    pub fn timestamp_resolution(&self) -> TimestampResolution {
        self.resolution
    }

    /// 文件全局头里的链路类型。
    pub fn link_type(&self) -> LinkType {
        self.link_type
    }

    /// 全局头声明的 snaplen（已按卫兵钳制）。
    pub fn snaplen(&self) -> u32 {
        self.snaplen
    }

    fn read_next(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        // 记录头 16 字节；读到 0 字节 = 正常 EOF。
        let mut rec = [0u8; 16];
        match read_exact_or_eof(&mut self.reader, &mut rec) {
            Ok(true) => {}
            Ok(false) => return Ok(None), // EOF
            Err(e) => {
                return Err(CaptureError::InvalidFileFormat(format!(
                    "记录 #{n} 头部读取失败: {e}",
                    n = self.next_id
                )));
            }
        }

        let read_u32 = |b: &[u8]| {
            if self.big_endian {
                u32::from_be_bytes([b[0], b[1], b[2], b[3]])
            } else {
                u32::from_le_bytes([b[0], b[1], b[2], b[3]])
            }
        };
        let ts_sec = read_u32(&rec[0..4]);
        let ts_frac = read_u32(&rec[4..8]);
        let incl_len = read_u32(&rec[8..12]);
        let orig_len = read_u32(&rec[12..16]);

        // 卫兵：畸形（甚至恶意）的 caplen 不允许拖垮内存。
        let limit = self.snaplen.min(MAX_RECORD_LEN);
        if incl_len > limit {
            return Err(CaptureError::InvalidFileFormat(format!(
                "记录 #{n} 的 caplen {incl_len} 超过上限 {limit}",
                n = self.next_id
            )));
        }

        let mut data = vec![0u8; incl_len as usize];
        if let Err(e) = self.reader.read_exact(&mut data) {
            return Err(CaptureError::InvalidFileFormat(format!(
                "记录 #{n} 数据读取失败（声明 {incl_len} 字节）: {e}",
                n = self.next_id
            )));
        }

        let id = PacketId(self.next_id);
        self.next_id += 1;
        self.stats.received += 1;
        Ok(Some(CapturedPacket {
            id,
            timestamp: Timestamp::from_unix_parts(
                u64::from(ts_sec),
                u64::from(ts_frac),
                self.resolution,
            ),
            interface_id: 0,
            link_type: self.link_type,
            captured_len: incl_len,
            original_len: orig_len.max(incl_len),
            data: Bytes::from(data),
        }))
    }
}

impl<R: Read + Send> CaptureSource for PcapFileSource<R> {
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        self.read_next()
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn snaplen(&self) -> u32 {
        self.snaplen
    }

    fn stats(&self) -> Result<CaptureStats, CaptureError> {
        Ok(self.stats)
    }
}

/// 读满 buf；Ok(false) = 干净 EOF（0 字节），Err = 中途截断或 IO 错误。
fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> io::Result<bool> {
    debug_assert!(!buf.is_empty());
    let mut filled = 0;
    while filled < buf.len() {
        let n = reader.read(&mut buf[filled..])?;
        if n == 0 {
            return if filled == 0 {
                Ok(false)
            } else {
                Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "file truncated mid-record",
                ))
            };
        }
        filled += n;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn tcp_fixture(ts_micros: u64, payload: &[u8]) -> (u64, Vec<u8>) {
        let frame = packet_fixtures::tcp_over_ipv4_over_ethernet(
            "10.0.0.1".parse().unwrap(),
            "10.0.0.2".parse().unwrap(),
            9001,
            8080,
            1,
            0,
            packet_fixtures::tcp::TCP_FLAG_SYN,
            payload,
        );
        (ts_micros, frame)
    }

    #[test]
    fn roundtrip_with_fixture_writer() {
        let frames = [
            tcp_fixture(1_500_000, b"hello"),
            tcp_fixture(2_000_000, b""),
        ];
        let packets: Vec<(u64, &[u8])> = frames.iter().map(|(t, f)| (*t, f.as_slice())).collect();
        let bytes = packet_fixtures::build_pcap_bytes(LinkType::Ethernet, &packets).unwrap();

        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        assert_eq!(src.link_type(), LinkType::Ethernet);
        assert_eq!(src.timestamp_resolution(), TimestampResolution::Micros);

        let p1 = src.next_packet().unwrap().unwrap();
        assert_eq!(p1.id, PacketId(1));
        assert_eq!(p1.timestamp.as_nanos(), 1_500_000_000);
        assert_eq!(p1.captured_len as usize, p1.data.len());
        assert!(!p1.is_truncated());
        assert_eq!(p1.data, frames[0].1.as_slice());

        let p2 = src.next_packet().unwrap().unwrap();
        assert_eq!(p2.id, PacketId(2));
        assert!(src.next_packet().unwrap().is_none());
        assert_eq!(src.stats().unwrap().received, 2);
    }

    #[test]
    fn empty_file_with_valid_header_reaches_eof_cleanly() {
        let bytes = packet_fixtures::build_pcap_bytes(LinkType::RawIp, &[]).unwrap();
        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        assert!(src.next_packet().unwrap().is_none());
    }

    #[test]
    fn truncated_record_data_is_an_error() {
        // 写一条记录，但把数据砍掉一半
        let frames = [tcp_fixture(0, &[0u8; 100])];
        let packets: Vec<(u64, &[u8])> = frames.iter().map(|(t, f)| (*t, f.as_slice())).collect();
        let mut bytes = packet_fixtures::build_pcap_bytes(LinkType::Ethernet, &packets).unwrap();
        bytes.truncate(bytes.len() - 50);
        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        let err = src.next_packet().unwrap_err();
        assert!(err.to_string().contains("读取失败"));
    }

    #[test]
    fn truncated_record_header_is_an_error() {
        let mut bytes = packet_fixtures::build_pcap_bytes(LinkType::Ethernet, &[]).unwrap();
        bytes.extend_from_slice(&[0, 0, 0, 0, 0, 0, 0, 0]); // 半条记录头
        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        assert!(src.next_packet().is_err());
    }

    #[test]
    fn bad_magic_is_rejected() {
        let mut bad = vec![1u8, 2, 3, 4];
        bad.extend(std::iter::repeat_n(0u8, 20));
        let err = match PcapFileSource::new(Cursor::new(bad)) {
            Err(e) => e,
            Ok(_) => unreachable!("bad magic must be rejected"),
        };
        assert!(err.to_string().contains("魔数"));
    }

    #[test]
    fn pcapng_magic_is_rejected_with_hint() {
        // pcapng SHB 开头是 0A 0D 0D 0A（小端）—— 提示用户路径正确但格式不同
        let mut bytes = vec![0x0A, 0x0D, 0x0D, 0x0A];
        bytes.extend_from_slice(&[0u8; 20]);
        let err = match PcapFileSource::new(Cursor::new(bytes)) {
            Err(e) => e,
            Ok(_) => unreachable!("pcapng magic must be rejected by classic reader"),
        };
        assert!(err.to_string().contains("pcapng"));
    }

    #[test]
    fn oversize_caplen_is_rejected() {
        // 手工构造：合法全局头 + 声明 caplen = u32::MAX 的记录头
        let base = packet_fixtures::build_pcap_bytes(LinkType::Ethernet, &[]).unwrap();
        let mut bytes = base;
        bytes.extend_from_slice(&0u32.to_le_bytes()); // ts_sec
        bytes.extend_from_slice(&0u32.to_le_bytes()); // ts_frac
        bytes.extend_from_slice(&u32::MAX.to_le_bytes()); // incl_len
        bytes.extend_from_slice(&0u32.to_le_bytes()); // orig_len
        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        let err = src.next_packet().unwrap_err();
        assert!(err.to_string().contains("caplen"));
    }

    #[test]
    fn big_endian_files_are_supported() {
        // 大端魔数 + 大端字段
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0xA1, 0xB2, 0xC3, 0xD4]); // 大端 µs 文件的磁盘魔数
        bytes.extend_from_slice(&2u16.to_be_bytes());
        bytes.extend_from_slice(&4u16.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&0u32.to_be_bytes());
        bytes.extend_from_slice(&65535u32.to_be_bytes());
        bytes.extend_from_slice(&101u32.to_be_bytes()); // RawIp
        // 记录
        bytes.extend_from_slice(&123u32.to_be_bytes());
        bytes.extend_from_slice(&456_000u32.to_be_bytes());
        bytes.extend_from_slice(&4u32.to_be_bytes());
        bytes.extend_from_slice(&4u32.to_be_bytes());
        bytes.extend_from_slice(&[0xDE, 0xAD, 0xBE, 0xEF]);

        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        assert_eq!(src.link_type(), LinkType::RawIp);
        let p = src.next_packet().unwrap().unwrap();
        assert_eq!(p.timestamp.as_nanos(), 123_456_000_000);
        assert_eq!(&p.data[..], &[0xDE, 0xAD, 0xBE, 0xEF]);
    }

    #[test]
    fn nanosecond_magic_picks_nanos_resolution() {
        let mut bytes = Vec::new();
        bytes.extend_from_slice(&[0x4D, 0x3C, 0xB2, 0xA1]); // ns 小端文件的磁盘魔数
        bytes.extend_from_slice(&2u16.to_le_bytes());
        bytes.extend_from_slice(&4u16.to_le_bytes());
        bytes.extend_from_slice(&[0u8; 8]);
        bytes.extend_from_slice(&65535u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&1u32.to_le_bytes());
        bytes.extend_from_slice(&999_999_999u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&[1, 2, 3, 4]);

        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        assert_eq!(src.timestamp_resolution(), TimestampResolution::Nanos);
        let p = src.next_packet().unwrap().unwrap();
        assert_eq!(p.timestamp.as_nanos(), 1_999_999_999);
    }

    #[test]
    fn truncated_packet_keeps_original_len() {
        // orig_len > incl_len（snaplen 截断）
        let base = packet_fixtures::build_pcap_bytes(LinkType::Ethernet, &[]).unwrap();
        let mut bytes = base;
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&0u32.to_le_bytes());
        bytes.extend_from_slice(&4u32.to_le_bytes());
        bytes.extend_from_slice(&1500u32.to_le_bytes());
        bytes.extend_from_slice(&[9, 9, 9, 9]);
        let mut src = PcapFileSource::new(Cursor::new(bytes)).unwrap();
        let p = src.next_packet().unwrap().unwrap();
        assert!(p.is_truncated());
        assert_eq!(p.captured_len, 4);
        assert_eq!(p.original_len, 1500);
    }
}
