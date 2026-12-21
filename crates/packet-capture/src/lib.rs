#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-capture
//!
//! 抓包层：libpcap 封装 + 报文源抽象。
//!
//! - [`CaptureSource`] 是所有报文源的统一抽象（离线文件 / 实时网卡 / 测试 Mock），
//!   pipeline 只面向该 trait，因此 capture 与 analysis 完全解耦；
//! - 离线读取（P2）：经典 pcap 自研 reader（[`PcapFileSource`]，任意 `Read`，
//!   µs/ns 精度与大端文件全支持）+ pcapng（[`PcapngFileSource`]，基于纯 Rust 的
//!   pcap-file）。入口统一为 [`open_offline`] —— 魔数自动嗅探分派。
//!   **离线路径零 libpcap 依赖**：Windows 无 Npcap SDK 也能完整运行
//!   `analyze` 与全部离线测试；
//! - `libpcap` feature（默认开启）链接系统 libpcap 提供网卡枚举与实时抓包能力
//!   （实时抓包 P5 接入）；关闭后仅保留 Mock 与离线源
//!   （用于无 Npcap SDK 的 Windows CI）。

mod config;
mod error;
mod iface;
#[cfg(feature = "libpcap")]
mod live;
mod mock;
mod offline;
mod pcapng;
mod source;

pub use config::CaptureConfig;
pub use error::CaptureError;
pub use iface::{InterfaceInfo, list_interfaces};
#[cfg(feature = "libpcap")]
pub use live::LiveCaptureSource;
pub use mock::MockSource;
pub use offline::PcapFileSource;
pub use pcapng::{BufReaderWrap, PcapngFileSource};
pub use source::{CapturePoll, CaptureSource, CaptureStats};

use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

/// 打开离线抓包文件：按魔数自动识别经典 pcap（µs/ns、大端/小端）与 pcapng。
///
/// 分派依据文件前 4 字节：
/// - `d4 c3 b2 a1` / `a1 b2 c3 d4` → 经典 pcap（µs 精度，小端/大端文件）
/// - `4d 3c b2 a1` / `a1 b2 3c 4d` → 经典 pcap（ns 精度）
/// - `0a 0d 0d 0a` → pcapng
/// - 其余 → [`CaptureError::InvalidFileFormat`]
pub fn open_offline(path: &Path) -> Result<Box<dyn CaptureSource>, CaptureError> {
    let file =
        File::open(path).map_err(|e| CaptureError::Io(format!("{}: {e}", path.display())))?;
    let mut magic = [0u8; 4];
    BufReader::with_capacity(4, &file)
        .read_exact(&mut magic)
        .map_err(|e| CaptureError::Io(format!("{}: {e}", path.display())))?;

    let classic = matches!(
        magic,
        [0xD4, 0xC3, 0xB2, 0xA1]
            | [0x4D, 0x3C, 0xB2, 0xA1]
            | [0xA1, 0xB2, 0xC3, 0xD4]
            | [0xA1, 0xB2, 0x3C, 0x4D]
    );
    if classic {
        // PcapFileSource::from_path 重新打开文件（探测读取与源读取的
        // 文件指针互不干扰）
        Ok(Box::new(PcapFileSource::from_path(path)?))
    } else if magic == [0x0A, 0x0D, 0x0D, 0x0A] {
        Ok(Box::new(PcapngFileSource::from_path(path)?))
    } else {
        Err(CaptureError::InvalidFileFormat(format!(
            "{}: 无法识别的文件魔数 {magic:02X?}（支持经典 pcap 与 pcapng）",
            path.display()
        )))
    }
}

#[cfg(all(test, feature = "libpcap"))]
mod offline_dispatch_tests {
    use super::*;
    use packet_model::LinkType;
    use std::io::Write;

    fn write_temp(content: &[u8], suffix: &str) -> std::path::PathBuf {
        let mut path = std::env::temp_dir();
        path.push(format!("packetscope-test-{}{suffix}", std::process::id()));
        let mut f = File::create(&path).unwrap();
        f.write_all(content).unwrap();
        path
    }

    #[test]
    fn dispatcher_routes_by_magic_and_rejects_garbage() {
        // 经典 pcap → 读到包
        let frames = [(
            10u64,
            packet_fixtures::udp_over_ipv4_over_ethernet(
                "10.1.1.1".parse().unwrap(),
                "10.1.1.2".parse().unwrap(),
                53,
                53,
                b"x",
            ),
        )];
        let packets: Vec<(u64, &[u8])> = frames.iter().map(|(t, f)| (*t, f.as_slice())).collect();
        let bytes = packet_fixtures::build_pcap_bytes(LinkType::Ethernet, &packets).unwrap();
        let path = write_temp(&bytes, ".pcap");
        let mut src = open_offline(&path).unwrap();
        assert!(src.next_packet().unwrap().is_some());

        // 垃圾字节 → 明确报错
        let garbage = write_temp(b"this is not a pcap file at all...", ".bin");
        let err = match open_offline(&garbage) {
            Err(e) => e,
            Ok(_) => unreachable!("garbage must be rejected"),
        };
        assert!(err.to_string().contains("魔数"));

        // 空文件 → Io 错误
        let empty = write_temp(b"", ".pcap");
        assert!(matches!(open_offline(&empty), Err(CaptureError::Io(_))));
    }
}
