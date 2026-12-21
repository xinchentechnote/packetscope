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
    /// 让乱序缓冲和分帧器自行保留时间戳，历史报文淘汰后仍可确定消息时间。
    pub fn origin_of(&self, bytes: &Bytes) -> Option<PacketOrigin> {
        Some(PacketOrigin {
            offset: self.offset_of(bytes)?,
            timestamp: self.timestamp,
        })
    }

    /// 计算共享原报文内存的非空切片偏移。不能用长度倒推，链路层可能有填充。
    pub fn offset_of(&self, bytes: &Bytes) -> Option<u32> {
        if bytes.is_empty() {
            return None;
        }
        let offset = bytes
            .as_ptr()
            .addr()
            .checked_sub(self.data.as_ptr().addr())?;
        if offset.checked_add(bytes.len())? > self.data.len() {
            return None;
        }
        u32::try_from(offset).ok()
    }

    /// 报文是否因 snaplen 被截断。
    pub const fn is_truncated(&self) -> bool {
        self.captured_len < self.original_len
    }
}

/// 当前缓冲中的有效载荷和来源记录字节。按逻辑内容计量，不含分配器与容器预留空间。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BufferUsage {
    pub payload: usize,
    pub metadata: usize,
}

impl BufferUsage {
    pub fn total(self) -> usize {
        self.payload.saturating_add(self.metadata)
    }

    pub fn replace(&mut self, old: Self, new: Self) {
        self.payload = self.payload - old.payload + new.payload;
        self.metadata = self.metadata - old.metadata + new.metadata;
    }
}

/// 分帧前随原始切片传递的元数据，裁剪时仅更新偏移。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketOrigin {
    pub offset: u32,
    pub timestamp: Timestamp,
}

impl PacketOrigin {
    pub fn advance(self, n: u32) -> Option<Self> {
        Some(Self {
            offset: self.offset.checked_add(n)?,
            ..self
        })
    }
}

/// 一段连续的原报文字节。TCP 使用单方向流坐标，UDP 使用数据报载荷坐标。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SourceSpan {
    /// 会话包号，可经 Session 映射为采集源序号。
    pub packet_id: PacketId,
    /// 从原始捕获报文首字节起算，包含链路层头部。
    pub packet_offset: u32,
    pub stream_offset: u64,
    pub length: u32,
}

impl SourceSpan {
    /// 按半开流区间裁剪，原报文坐标同步推进。
    pub fn intersect(self, range: std::ops::Range<u64>) -> Option<Self> {
        let start = self.stream_offset.max(range.start);
        let end = self
            .stream_offset
            .checked_add(u64::from(self.length))?
            .min(range.end);
        if start >= end {
            return None;
        }
        Some(Self {
            packet_offset: self
                .packet_offset
                .checked_add(u32::try_from(start - self.stream_offset).ok()?)?,
            stream_offset: start,
            length: u32::try_from(end - start).ok()?,
            ..self
        })
    }
}

/// 贡献某条重组消息的报文区间（闭区间，`first <= last`）。
///
/// 仅作粗定位，区间内可能包含其他流的报文。精确定位用 `SourceSpan`。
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
