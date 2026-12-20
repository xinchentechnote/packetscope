//! 流装配基座：按序聚合重组流数据 + 报文区间跟踪（六种 Framer 共用）。
//!
//! 职责：接收 `on_data(chunk, span)`，维护 (流偏移 → 字节) 缓冲与
//! (流偏移 → PacketSpan) 区间表；产出帧时提供 `emit`（切帧 + 区间合并）。
//! Framer 的消息边界识别与卫生（max_len 卫兵 / 重同步）在各实现中。

use bytes::{Bytes, BytesMut};

use packet_model::{PacketId, PacketSpan};

/// 流装配器。
pub struct StreamAssembler {
    /// 待装配字节（从 `next_offset` 起）。
    pending: BytesMut,
    /// `pending` 起始的流偏移。
    next_offset: u64,
    /// 贡献报文区间表：`(起始流偏移, 结束流偏移(不含), PacketSpan)`，按序。
    spans: Vec<(u64, u64, PacketSpan)>,
    /// 已消费到的流偏移（spans 清理游标）。
    consumed_offset: u64,
    discarded: usize,
    /// 单帧 hard cap（超限即报错重同步的依据由 Framer 决定）。
    pub max_frame_len: u32,
}

impl StreamAssembler {
    pub fn new(max_frame_len: u32) -> Self {
        Self {
            pending: BytesMut::new(),
            next_offset: 0,
            spans: Vec::new(),
            consumed_offset: 0,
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

    /// 装配缓冲的只读视图。
    pub fn buffered(&self) -> &[u8] {
        &self.pending
    }

    /// 追加一段流数据（`span` 为其贡献报文区间）。
    ///
    /// 追加超限（> max_frame_len 的 2 倍，无帧可出时的无界增长防御）
    /// 返回 false —— Framer 据此报错重同步。
    pub fn push(&mut self, at: u64, data: &[u8], span: PacketSpan) -> bool {
        let cap = (self.max_frame_len as usize)
            .saturating_mul(2)
            .max(1024 * 1024);
        if self.next_offset.checked_add(self.pending.len() as u64) != Some(at)
            || self.pending.len().saturating_add(data.len()) > cap
        {
            self.discarded += self.pending.len() + data.len();
            self.reset_at(at.saturating_add(data.len() as u64));
            return false;
        }
        self.spans.push((at, at + data.len() as u64, span));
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
        let start = self.next_offset;
        let end = start + len as u64;
        let bytes = self.pending.split_to(len).freeze();
        self.next_offset = end;
        // 合并区间：与 [start, end) 相交的 spans
        let mut span: Option<PacketSpan> = None;
        let mut i = 0usize;
        while i < self.spans.len() {
            let (s, e, ps) = self.spans[i];
            if e <= self.consumed_offset.max(start) {
                // 完全在已消费区之前的陈旧记录
                self.spans.remove(i);
                continue;
            }
            if s < end {
                span = Some(match span {
                    Some(acc) => PacketSpan {
                        first: acc.first.min(ps.first),
                        last: acc.last.max(ps.last),
                    },
                    None => ps,
                });
                if e <= end {
                    self.spans.remove(i);
                    continue;
                }
            }
            i += 1;
        }
        self.consumed_offset = end;
        // 区间缺失兜底（push 总是带 span；防御分支）
        let span = span.unwrap_or(PacketSpan::single(PacketId(0)));
        (bytes, start, span)
    }

    /// 重同步：丢弃全部缓冲（Framer 决定丢弃多少字节的更高层语义）。
    pub fn reset(&mut self) {
        self.reset_at(self.next_offset + self.pending.len() as u64);
    }

    pub fn reset_at(&mut self, at: u64) {
        self.pending.clear();
        self.spans.clear();
        self.next_offset = at;
        self.consumed_offset = at;
    }

    /// 从缓冲头部丢弃 `n` 字节（重同步跳过）。
    pub fn drop_front(&mut self, n: usize) {
        let take = n.min(self.pending.len());
        let _ = self.pending.split_to(take);
        self.next_offset += take as u64;
        let expired = self
            .spans
            .partition_point(|(_, end, _)| *end <= self.next_offset);
        self.spans.drain(..expired);
    }
}
