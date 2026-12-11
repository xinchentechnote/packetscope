//! 数据链路类型（对应 pcap 文件的 linktype / DLT 字段）。
//!
//! 仅收录第一阶段支持的类型，未识别的值原样保留 DLT 编号。

use std::fmt;

/// pcap 数据链路类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LinkType {
    /// BSD 回环设备（DLT_NULL = 0）。
    Null,
    /// 以太网（DLT_EN10MB = 1）。
    Ethernet,
    /// 原始 IP（DLT_RAW = 101，Linux `any` 等场景）。
    RawIp,
    /// Linux cooked capture（DLT_LINUX_SLL = 113）。
    LinuxSll,
    /// 未识别的 DLT，保留原始编号。
    Unknown(u32),
}

impl LinkType {
    /// 由 pcap 原始 linktype 值构造。
    pub const fn from_raw(raw: u32) -> Self {
        match raw {
            0 => Self::Null,
            1 => Self::Ethernet,
            101 => Self::RawIp,
            113 => Self::LinuxSll,
            other => Self::Unknown(other),
        }
    }

    /// 还原为 pcap 原始 linktype 值。
    pub const fn to_raw(self) -> u32 {
        match self {
            Self::Null => 0,
            Self::Ethernet => 1,
            Self::RawIp => 101,
            Self::LinuxSll => 113,
            Self::Unknown(other) => other,
        }
    }

    /// 是否以以太网帧头开始（Phase 2 解码器入口判断用）。
    pub const fn is_ethernet(self) -> bool {
        matches!(self, Self::Ethernet)
    }
}

impl fmt::Display for LinkType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Null => f.write_str("NULL/loopback"),
            Self::Ethernet => f.write_str("Ethernet"),
            Self::RawIp => f.write_str("Raw IP"),
            Self::LinuxSll => f.write_str("Linux SLL"),
            Self::Unknown(raw) => write!(f, "Unknown DLT-{raw}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raw_roundtrip() {
        assert_eq!(LinkType::from_raw(1), LinkType::Ethernet);
        assert_eq!(LinkType::from_raw(101), LinkType::RawIp);
        assert_eq!(LinkType::from_raw(113), LinkType::LinuxSll);
        assert_eq!(LinkType::from_raw(0), LinkType::Null);
        assert_eq!(LinkType::from_raw(271), LinkType::Unknown(271));
        assert_eq!(LinkType::Unknown(271).to_raw(), 271);
        assert_eq!(LinkType::Ethernet.to_raw(), 1);
    }

    #[test]
    fn ethernet_predicate() {
        assert!(LinkType::Ethernet.is_ethernet());
        assert!(!LinkType::RawIp.is_ethernet());
        assert_eq!(LinkType::Ethernet.to_string(), "Ethernet");
    }
}
