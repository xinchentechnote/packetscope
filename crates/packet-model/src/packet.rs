//! 捕获报文与报文区间。

use std::fmt;

use bytes::Bytes;

use crate::ids::PacketId;
use crate::link::LinkType;
use crate::time::Timestamp;

/// 一条捕获到的原始报文。
///
/// 不变式：`captured_len == data.len()`；
/// snaplen 截断时 `captured_len < original_len`（见 [`CapturedPacket::is_truncated`]）。
#[derive(Debug, Clone)]
pub struct CapturedPacket {
    pub id: PacketId,
    pub timestamp: Timestamp,
    pub interface_id: u32,
    pub link_type: LinkType,
    pub captured_len: u32,
    pub original_len: u32,
    /// 原始字节。`Bytes` 为 Arc-backed，跨层共享时 slice 不复制。
    pub data: Bytes,
}

impl CapturedPacket {
    /// 报文是否因 snaplen 被截断。
    pub const fn is_truncated(&self) -> bool {
        self.captured_len < self.original_len
    }
}

/// 贡献某条重组消息的报文区间（闭区间，`first <= last`）。
///
/// 用于「消息 → 报文列表」的反向跳转。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct PacketSpan {
    pub first: PacketId,
    pub last: PacketId,
}

impl PacketSpan {
    /// 单报文区间。
    pub const fn single(id: PacketId) -> Self {
        Self {
            first: id,
            last: id,
        }
    }

    /// 是否包含某个报文。
    pub const fn contains(&self, id: PacketId) -> bool {
        self.first.0 <= id.0 && id.0 <= self.last.0
    }
}

impl fmt::Display for PacketSpan {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.first == self.last {
            write!(f, "{}", self.first)
        } else {
            write!(f, "{}-{}", self.first, self.last.0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packet(id: u64, original_len: u32) -> CapturedPacket {
        CapturedPacket {
            id: PacketId(id),
            timestamp: Timestamp::from_unix_micros(id * 100),
            interface_id: 0,
            link_type: LinkType::Ethernet,
            captured_len: 60,
            original_len,
            data: Bytes::from_static(&[0u8; 60]),
        }
    }

    #[test]
    fn truncation_flag() {
        assert!(!packet(1, 60).is_truncated());
        assert!(packet(2, 1514).is_truncated());
    }

    #[test]
    fn span_display_and_contains() {
        let single = PacketSpan::single(PacketId(5));
        assert_eq!(single.to_string(), "pkt#5");
        assert!(single.contains(PacketId(5)));
        assert!(!single.contains(PacketId(6)));

        let span = PacketSpan {
            first: PacketId(3),
            last: PacketId(7),
        };
        assert_eq!(span.to_string(), "pkt#3-7");
        assert!(span.contains(PacketId(5)));
        assert!(!span.contains(PacketId(2)));
        assert!(!span.contains(PacketId(8)));
    }
}
