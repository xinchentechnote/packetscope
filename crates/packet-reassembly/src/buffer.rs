//! 每方向一个的重组缓冲区（P3 全量实现）。
//!
//! 算法（docs/architecture.md §6.1，ADR-6 strict 交付）：
//! - 序列号数学：wrapping 差值按 `i32` 解释（[`crate::seq_delta`]）；
//! - 以 64 位流偏移排序，只在接收和交付时换算 TCP 序列号；
//! - 先裁掉已交付前缀，再减去与 pending 重叠的区间，连续部分立即交付；
//! - 无重叠的顺序段直接交付，无需插入 pending；
//! - 严格交付：洞之后的数据滞留 pending，直到填洞 / FIN / RST /
//!   EOF 清算（清算时放弃洞、按序交付、标记 Missing）；
//! - pending 上限：超限删除流偏移最小的段 → `BufferOverflow`；
//! - OverlapMismatch：新段与 pending 重叠区字节不一致（first-wins，
//!   冲突以事件暴露）。对**已交付区**的重叠不回读比对（避免保留已交付
//!   缓冲），仅计数 —— 限制声明见 docs/tcp-reassembly.md。

use bytes::Bytes;

use packet_model::{CloseReason, GapRange, PacketId, PacketSpan, StreamIntegrity, Timestamp};

use crate::config::ReassemblyConfig;
use crate::events::{ReassemblyEvent, SegmentFlagKind};
use crate::seq::seq_delta;

/// 单条乱序缓存段（字节已裁剪为未交付部分）。
#[derive(Debug)]
struct PendingSegment {
    bytes: Bytes,
    pkt: PacketId,
    origin: Option<packet_model::PacketOrigin>,
}

impl PendingSegment {
    fn len(&self) -> usize {
        self.bytes.len()
    }
}

/// 单方向 TCP 流重组缓冲区。
pub struct TcpStreamBuffer {
    cfg: ReassemblyConfig,
    /// 初始序列号（见到 SYN 才有；midpoint 捕获为 `None`）。
    isn: Option<u32>,
    /// 流偏移锚点：ISN+1 或首个数据段 seq。
    anchor_seq: Option<u32>,
    /// 下一待交付的完整流偏移，包含清算时跳过的洞。
    next_offset: u64,
    /// FIN 字节的序列号（FIN 占一个序号）。
    fin_seq: Option<u32>,
    /// 未决缺失区间（流偏移域，有序不相交）。
    gaps: Vec<GapRange>,
    abandoned: Vec<GapRange>,
    overflowed: bool,
    /// 乱序缓存：`stream_offset → segment`。
    pending: std::collections::BTreeMap<u64, PendingSegment>,
    pending_bytes: usize,
    closed: Option<CloseReason>,
    integrity: StreamIntegrity,
    stats: packet_model::StreamStats,
}

impl TcpStreamBuffer {
    pub fn new(cfg: ReassemblyConfig) -> Self {
        Self {
            cfg,
            isn: None,
            anchor_seq: None,
            next_offset: 0,
            fin_seq: None,
            gaps: Vec::new(),
            abandoned: Vec::new(),
            overflowed: false,
            pending: std::collections::BTreeMap::new(),
            pending_bytes: 0,
            closed: None,
            integrity: StreamIntegrity::Unknown,
            stats: packet_model::StreamStats::default(),
        }
    }

    // ── 只读视图（FlowEngine / 测试）────────────────────────────────
    pub fn config(&self) -> &ReassemblyConfig {
        &self.cfg
    }

    pub fn isn(&self) -> Option<u32> {
        self.isn
    }

    pub fn anchor_seq(&self) -> Option<u32> {
        self.anchor_seq
    }

    pub fn next_seq(&self) -> Option<u32> {
        self.anchor_seq
            .map(|a| a.wrapping_add(self.next_offset as u32))
    }

    pub fn delivered_bytes(&self) -> u64 {
        self.stats.delivered_bytes
    }

    pub fn fin_seq(&self) -> Option<u32> {
        self.fin_seq
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    pub fn buffer_usage(&self) -> packet_model::BufferUsage {
        packet_model::BufferUsage {
            payload: self.pending_bytes,
            metadata: self.pending.len() * std::mem::size_of::<(u64, PendingSegment)>()
                + (self.gaps.len() + self.abandoned.len()) * std::mem::size_of::<GapRange>(),
        }
    }

    pub fn gaps(&self) -> &[GapRange] {
        if self.closed.is_some() {
            &self.abandoned
        } else {
            &self.gaps
        }
    }

    pub fn close_reason(&self) -> Option<CloseReason> {
        self.closed
    }

    pub fn integrity(&self) -> &StreamIntegrity {
        &self.integrity
    }

    pub fn stats(&self) -> &packet_model::StreamStats {
        &self.stats
    }

    // ── 事件入口 ────────────────────────────────────────────────────

    /// 见到 SYN：记录 ISN，SYN 占用一个序列号。
    /// 同四元组复用场景由 `packet-flow` 开新流，这里以首次观察为准。
    pub fn on_syn(&mut self, seq: u32) -> Option<ReassemblyEvent> {
        if self.anchor_seq.is_none() {
            self.isn = Some(seq);
            self.anchor_seq = Some(seq.wrapping_add(1));
        }
        None
    }

    /// 见到带 payload 的数据段。
    pub fn on_segment(
        &mut self,
        seq: u32,
        payload: Bytes,
        pkt: PacketId,
        _ts: Timestamp,
    ) -> Vec<ReassemblyEvent> {
        self.on_segment_at(seq, payload, pkt, None)
    }

    /// 携带原报文偏移的输入。等待补洞期间无需持有历史报文索引。
    pub fn on_segment_at(
        &mut self,
        seq: u32,
        payload: Bytes,
        pkt: PacketId,
        mut origin: Option<packet_model::PacketOrigin>,
    ) -> Vec<ReassemblyEvent> {
        if payload.is_empty() || self.closed.is_some() {
            // 纯 ACK / 关闭后的迟到段：不进状态机
            return Vec::new();
        }
        // 中途捕获时，首个数据段即为偏移 0。
        self.anchor_seq.get_or_insert(seq);
        let next = self.next_seq().unwrap_or(seq);
        let delta = seq_delta(seq, next);
        let mut events = Vec::new();
        let payload = if delta < 0 {
            let overlap = delta.unsigned_abs() as usize;
            if overlap >= payload.len() {
                self.stats.retransmits += 1;
                events.push(ReassemblyEvent::SegmentFlag {
                    kind: SegmentFlagKind::Retransmit,
                    pkt,
                    stream_offset: self.next_offset.saturating_sub(overlap as u64),
                });
                return events;
            }
            self.stats.overlaps += 1;
            origin = origin.and_then(|at| at.advance(overlap as u32));
            payload.slice(overlap..)
        } else {
            payload
        };

        if delta > 0 {
            self.stats.out_of_order += 1;
            self.clip_and_insert(
                self.next_offset + delta as u64,
                payload,
                pkt,
                origin,
                &mut events,
            );
            self.enforce_pending_limit(&mut events);
        } else {
            let end = self.next_offset + payload.len() as u64;
            if self
                .pending
                .first_key_value()
                .is_none_or(|(&start, _)| start >= end)
            {
                self.deliver(payload, pkt, origin, &mut events);
            } else {
                // 填洞段也可能覆盖一个或多个先到的乱序段。
                self.clip_and_insert(self.next_offset, payload, pkt, origin, &mut events);
            }
            while let Some(seg) = self.pending.remove(&self.next_offset) {
                self.pending_bytes -= seg.len();
                self.deliver(seg.bytes, seg.pkt, seg.origin, &mut events);
            }
            self.try_finish(&mut events);
        }
        self.refresh_gap(&mut events);
        events
    }

    /// 见到 FIN（`fin_seq` = FIN 字节序列号 = 段 seq + payload 长度）。
    pub fn on_fin(&mut self, fin_seq: u32) -> Vec<ReassemblyEvent> {
        if self.fin_seq.is_some() || self.closed.is_some() {
            return Vec::new();
        }
        self.fin_seq = Some(fin_seq);
        let mut events = Vec::new();
        self.try_finish(&mut events);
        events
    }

    fn try_finish(&mut self, events: &mut Vec<ReassemblyEvent>) {
        if self.fin_seq.is_some() && self.next_seq() == self.fin_seq && self.pending.is_empty() {
            self.gaps.clear();
            self.close(CloseReason::Fin, events);
        }
    }

    pub fn on_rst(&mut self) -> Vec<ReassemblyEvent> {
        self.settle(CloseReason::Rst)
    }

    /// EOF 或流超时。若此前已收到 FIN，保留该关闭原因。
    pub fn on_idle_timeout(&mut self) -> Vec<ReassemblyEvent> {
        self.settle(if self.fin_seq.is_some() {
            CloseReason::Fin
        } else {
            CloseReason::CaptureEnd
        })
    }

    fn deliver(
        &mut self,
        bytes: Bytes,
        pkt: PacketId,
        origin: Option<packet_model::PacketOrigin>,
        events: &mut Vec<ReassemblyEvent>,
    ) {
        let stream_offset = self.next_offset;
        let start_seq = self.next_seq().unwrap_or_default();
        self.next_offset += bytes.len() as u64;
        self.stats.delivered_bytes += bytes.len() as u64;
        self.stats.segments += 1;
        events.push(ReassemblyEvent::Data {
            start_seq,
            stream_offset,
            bytes,
            packets: PacketSpan::single(pkt),
            origin,
        });
    }

    /// 仅跟踪阻塞交付的第一个洞。新段可能缩小它或完全填上它。
    fn refresh_gap(&mut self, events: &mut Vec<ReassemblyEvent>) {
        let Some((&start, _)) = self.pending.first_key_value() else {
            self.gaps.clear();
            return;
        };
        let gap = GapRange {
            start: self.next_offset,
            len: start - self.next_offset,
        };
        if self
            .gaps
            .first()
            .is_none_or(|prev| prev.end() <= self.next_offset)
        {
            self.gaps.clear();
            self.stats.gap_events += 1;
            events.push(ReassemblyEvent::GapOpened {
                from: gap.start,
                to: gap.end(),
            });
            self.gaps.push(gap);
        } else {
            self.gaps[0] = gap;
        }
    }

    fn skip_to(&mut self, offset: u64, events: &mut Vec<ReassemblyEvent>) {
        if offset > self.next_offset {
            self.abandoned.push(GapRange {
                start: self.next_offset,
                len: offset - self.next_offset,
            });
            events.push(ReassemblyEvent::GapAbandoned {
                from: self.next_offset,
                to: offset,
            });
            self.next_offset = offset;
        }
    }

    /// 只放弃阻塞队首的洞，新出现的洞独立计时，已放弃区间保留在终态中。
    pub fn on_gap_timeout(&mut self) -> Vec<ReassemblyEvent> {
        let mut events = Vec::new();
        if let Some((&offset, _)) = self.pending.first_key_value() {
            self.gaps.clear();
            self.skip_to(offset, &mut events);
            while let Some(seg) = self.pending.remove(&self.next_offset) {
                self.pending_bytes -= seg.len();
                self.deliver(seg.bytes, seg.pkt, seg.origin, &mut events);
            }
            self.try_finish(&mut events);
            self.refresh_gap(&mut events);
        }
        events
    }

    /// 按最终区间清算，缺口事件总在对应的洞后数据之前。
    fn settle(&mut self, reason: CloseReason) -> Vec<ReassemblyEvent> {
        let mut events = Vec::new();
        if self.closed.is_some() {
            return events;
        }
        self.gaps.clear();
        for (offset, seg) in std::mem::take(&mut self.pending) {
            self.skip_to(offset, &mut events);
            self.deliver(seg.bytes, seg.pkt, seg.origin, &mut events);
        }
        self.pending_bytes = 0;
        // 即使缺口后没有缓存数据，FIN 也能证明流尾存在缺失。
        if let (Some(fin), Some(next)) = (self.fin_seq, self.next_seq()) {
            let delta = seq_delta(fin, next);
            if delta > 0 {
                self.skip_to(self.next_offset + delta as u64, &mut events);
            }
        }
        self.close(reason, &mut events);
        events
    }

    fn close(&mut self, reason: CloseReason, events: &mut Vec<ReassemblyEvent>) {
        self.closed = Some(reason);
        self.integrity = if self.overflowed {
            StreamIntegrity::Overflowed
        } else if self.abandoned.is_empty() {
            StreamIntegrity::Complete
        } else {
            StreamIntegrity::Missing {
                ranges: self.abandoned.clone(),
            }
        };
        events.push(ReassemblyEvent::StreamClosed {
            reason,
            integrity: self.integrity.clone(),
        });
    }

    /// pending 中的区间互不重叠。只需检查一个前驱及起点落在新段内的区间。
    fn clip_and_insert(
        &mut self,
        start: u64,
        payload: Bytes,
        pkt: PacketId,
        origin: Option<packet_model::PacketOrigin>,
        events: &mut Vec<ReassemblyEvent>,
    ) {
        let end = start + payload.len() as u64;
        let mut cursor = start;
        let mut uncovered = Vec::new();
        let mut mismatch = None;
        let prev = self.pending.range(..start).next_back();
        for (&lo, seg) in prev.into_iter().chain(self.pending.range(start..end)) {
            let hi = lo + seg.len() as u64;
            if hi <= start {
                continue;
            }
            if cursor < lo {
                uncovered.push(cursor..lo);
            }
            let from = lo.max(start);
            let to = hi.min(end);
            if mismatch.is_none() {
                let incoming = &payload[(from - start) as usize..(to - start) as usize];
                let original = &seg.bytes[(from - lo) as usize..(to - lo) as usize];
                mismatch = incoming
                    .iter()
                    .zip(original)
                    .position(|(a, b)| a != b)
                    .map(|i| from + i as u64);
            }
            cursor = to;
        }
        if let Some(stream_offset) = mismatch {
            self.stats.overlaps += 1;
            events.push(ReassemblyEvent::SegmentFlag {
                kind: SegmentFlagKind::OverlapMismatch,
                pkt,
                stream_offset,
            });
        }
        // 常见的无重叠乱序段只有末尾这一段，无需给 uncovered 分配内存。
        let tail = (cursor < end).then_some(cursor..end);
        for range in uncovered.into_iter().chain(tail) {
            let bytes = payload.slice((range.start - start) as usize..(range.end - start) as usize);
            let origin = origin.and_then(|at| at.advance(u32::try_from(range.start - start).ok()?));
            self.pending_bytes += bytes.len();
            self.pending
                .insert(range.start, PendingSegment { bytes, pkt, origin });
        }
    }

    fn enforce_pending_limit(&mut self, events: &mut Vec<ReassemblyEvent>) {
        while self.pending_bytes > self.cfg.pending_limit_bytes {
            let Some((stream_offset, seg)) = self.pending.pop_first() else {
                break;
            };
            self.pending_bytes -= seg.len();
            self.overflowed = true;
            events.push(ReassemblyEvent::BufferOverflow {
                stream_offset,
                dropped_bytes: seg.len() as u64,
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stream_offset_survives_a_full_sequence_cycle() {
        let mut b = TcpStreamBuffer::new(ReassemblyConfig::default());
        b.on_syn(100);
        b.next_offset = (1 << 32) - 1;
        b.on_segment(
            101,
            Bytes::from_static(b"bc"),
            PacketId(1),
            Timestamp::UNIX_EPOCH,
        );
        let events = b.on_segment(
            100,
            Bytes::from_static(b"a"),
            PacketId(2),
            Timestamp::UNIX_EPOCH,
        );
        assert!(matches!(
            &events[..],
            [
                ReassemblyEvent::Data {
                    stream_offset: 4_294_967_295,
                    start_seq: 100,
                    ..
                },
                ReassemblyEvent::Data {
                    stream_offset: 4_294_967_296,
                    start_seq: 101,
                    ..
                }
            ]
        ));
        assert_eq!(b.next_seq(), Some(103));
    }
}
