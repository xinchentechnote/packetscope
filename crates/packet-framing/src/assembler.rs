//! 流装配基座：按序聚合重组流数据 + 报文区间跟踪（六种 Framer 共用）。
//!
//! 职责：接收 `on_data(chunk, span)`，维护 (流偏移 → 字节) 缓冲与
//! (流偏移 → PacketSpan) 区间表；产出帧时提供 `emit`（切帧 + 区间合并）。
//! Framer 的消息边界识别与卫生（max_len 卫兵 / 重同步）在各实现中。

use bytes::{Bytes, BytesMut};

use crate::framer::{FramedMessage, source_span};
use packet_model::{PacketId, PacketSpan, SourceSpan};
use std::collections::VecDeque;

struct BufferedSpan {
    end: u64,
    packets: PacketSpan,
    source: Option<SourceSpan>,
    timestamp: Option<packet_model::Timestamp>,
}

/// 流装配器。
pub struct StreamAssembler {
    /// 待装配字节（从 `next_offset` 起）。
    pending: BytesMut,
    /// `pending` 起始的流偏移。
    next_offset: u64,
    /// 仅保留仍有未消费字节的来源。头部片段可能已部分切帧或跳过。
    spans: VecDeque<BufferedSpan>,
    discarded: usize,
    /// 单帧 hard cap（超限即报错重同步的依据由 Framer 决定）。
    pub max_frame_len: u32,
}

impl StreamAssembler {
    pub fn new(max_frame_len: u32) -> Self {
        Self {
            pending: BytesMut::new(),
            next_offset: 0,
            spans: VecDeque::new(),
            discarded: 0,
            max_frame_len,
        }
    }

    /// 装配缓冲的起始流偏移。
    pub fn base_offset(&self) -> u64 {
        self.next_offset
    }

    /// 装配缓冲当前字节数。
    pub fn buffered_len(&self) -> usize {
        self.pending.len()
    }

    pub(crate) fn buffer_usage(&self) -> packet_model::BufferUsage {
        packet_model::BufferUsage {
            payload: self.pending.len(),
            metadata: self.spans.len() * std::mem::size_of::<BufferedSpan>(),
        }
    }

    /// 装配缓冲的只读视图。
    pub fn buffered(&self) -> &[u8] {
        &self.pending
    }

    /// 追加一段流数据（`span` 为其贡献报文区间）。
    ///
    /// 追加超限（> max_frame_len 的 2 倍，无帧可出时的无界增长防御）
    /// 返回 false —— Framer 据此报错重同步。
    pub fn push(&mut self, at: u64, data: &[u8], span: PacketSpan) -> bool {
        self.push_at(at, data, span, None)
    }

    pub fn push_at(
        &mut self,
        at: u64,
        data: &[u8],
        span: PacketSpan,
        origin: Option<packet_model::PacketOrigin>,
    ) -> bool {
        let cap = (self.max_frame_len as usize)
            .saturating_mul(2)
            .max(1024 * 1024);
        if self.next_offset.checked_add(self.pending.len() as u64) != Some(at)
            || at.checked_add(data.len() as u64).is_none()
            || self.pending.len().saturating_add(data.len()) > cap
        {
            self.discarded += self.pending.len() + data.len();
            self.reset_at(at.saturating_add(data.len() as u64));
            return false;
        }
        if data.is_empty() {
            return true;
        }
        self.spans.push_back(BufferedSpan {
            end: at + data.len() as u64,
            packets: span,
            source: source_span(span, origin.map(|p| p.offset), at, data.len()),
            timestamp: origin.map(|p| p.timestamp),
        });
        self.pending.extend_from_slice(data);
        true
    }

    pub(crate) fn incomplete(&self, expected: Option<usize>) -> Option<crate::IncompleteFrame> {
        (!self.pending.is_empty()).then_some(crate::IncompleteFrame {
            stream_offset: self.next_offset,
            received: self.pending.len(),
            expected,
        })
    }

    pub(crate) fn discard(&mut self, n: usize) {
        self.discarded += n.min(self.pending.len());
        self.drop_front(n);
    }

    pub(crate) fn take_discarded(&mut self) -> usize {
        std::mem::take(&mut self.discarded)
    }

    /// 切出前 `len` 字节为一帧（区间合并 + 缓冲推进）。
    /// 返回 `(帧字节, 帧起始流偏移, PacketSpan)`。
    pub fn emit(&mut self, len: usize) -> (Bytes, u64, PacketSpan) {
        let frame = self.emit_frame(len);
        (frame.bytes, frame.stream_offset, frame.packets)
    }

    /// 按实际消费范围裁剪来源。一个包可以跨帧，空帧只保留分隔符所在包的粗定位。
    pub fn emit_frame(&mut self, len: usize) -> FramedMessage {
        let start = self.next_offset;
        let bytes = self.pending.split_to(len).freeze();
        let end = start + len as u64;
        let mut packets = self
            .spans
            .front()
            .map(|s| s.packets)
            .unwrap_or(PacketSpan::single(PacketId(0)));
        let mut timestamp = None;
        let mut sources = Vec::new();
        while let Some(span) = self.spans.front() {
            packets.first = packets.first.min(span.packets.first);
            if span.packets.last >= packets.last {
                timestamp = span.timestamp;
                packets.last = span.packets.last;
            }
            if let Some(source) = span.source.and_then(|s| s.intersect(start..end)) {
                sources.push(source);
            }
            if span.end > end {
                break;
            }
            let done = span.end == end;
            self.spans.pop_front();
            if done {
                break;
            }
        }
        self.next_offset = end;
        FramedMessage {
            bytes,
            stream_offset: start,
            packets,
            timestamp,
            source_spans: sources.into(),
        }
    }

    /// 重同步：丢弃全部缓冲（Framer 决定丢弃多少字节的更高层语义）。
    pub fn reset(&mut self) {
        self.reset_at(self.next_offset + self.pending.len() as u64);
    }

    pub fn reset_at(&mut self, at: u64) {
        self.pending.clear();
        self.spans.clear();
        self.next_offset = at;
    }

    /// 从缓冲头部丢弃 `n` 字节（重同步跳过）。
    pub fn drop_front(&mut self, n: usize) {
        let take = n.min(self.pending.len());
        let _ = self.pending.split_to(take);
        self.next_offset += take as u64;
        while self
            .spans
            .front()
            .is_some_and(|s| s.end <= self.next_offset)
        {
            self.spans.pop_front();
        }
    }
}
