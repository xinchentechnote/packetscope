//! 每方向一个的重组缓冲区（P3 全量实现）。
//!
//! 算法（docs/architecture.md §6.1，ADR-6 strict 交付）：
//! - 序列号数学：wrapping 差值按 `i32` 解释（[`crate::seq_delta`]）；
//! - **流偏移语义**：`stream_offset = seq - anchor_seq`（anchor = ISN+1，
//!   midpoint 捕获为首个数据段 seq）——完整流偏移，gap 不扭曲后续偏移；
//!   Missing 区间同域（洞 = offset 域上的一段无数据区间）；
//! - delta==0：顺序交付，随后循环 drain pending 中紧邻段；
//! - delta>0：与 pending 重叠裁剪（可分裂插入），首个洞记 `GapOpened`；
//! - delta<0：完全重复 → Retransmit；部分重叠 → 以 `next_seq` 为起点
//!   归一化为伪新段走统一裁剪路径，随即 drain；
//! - 严格交付：洞之后的数据滞留 pending，直到填洞 / FIN / RST /
//!   EOF 清算（清算时放弃洞、按序交付、标记 Missing）；
//! - pending 上限：超限删除最旧段 → `BufferOverflow`；
//! - OverlapMismatch：新段与 pending 重叠区字节不一致（first-wins，
//!   冲突以事件暴露）。对**已交付区**的重叠不回读比对（避免保留已交付
//!   缓冲），仅计数 —— 限制声明见 docs/tcp-reassembly.md。

use bytes::Bytes;

use packet_model::{CloseReason, PacketId, PacketSpan, StreamIntegrity, Timestamp};

use packet_model::GapRange;

use crate::config::ReassemblyConfig;
use crate::events::{ReassemblyEvent, SegmentFlagKind};
use crate::seq::seq_delta;

/// 单条乱序缓存段（字节已裁剪为未交付部分）。
#[derive(Debug)]
struct PendingSegment {
    bytes: Bytes,
    first_pkt: PacketId,
    last_pkt: PacketId,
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
    /// 流偏移锚点：ISN+1 或首个数据段 seq。`stream_offset = seq - anchor`。
    anchor_seq: Option<u32>,
    /// 期待的下一个序列号。
    next_seq: Option<u32>,
    /// 已连续交付的字节数（不含洞）。
    delivered_bytes: u64,
    /// FIN 字节的序列号（FIN 占一个序号）。
    fin_seq: Option<u32>,
    /// 未决缺失区间（流偏移域，有序不相交）。
    gaps: Vec<GapRange>,
    /// 是否出现过未被填补的洞（终态 Missing 判定依据）。
    had_unresolved_gaps: bool,
    /// 乱序缓存：`start_seq → segment`。
    pending: std::collections::BTreeMap<u32, PendingSegment>,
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
            next_seq: None,
            delivered_bytes: 0,
            fin_seq: None,
            gaps: Vec::new(),
            had_unresolved_gaps: false,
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
        self.next_seq
    }

    pub fn delivered_bytes(&self) -> u64 {
        self.delivered_bytes
    }

    pub fn fin_seq(&self) -> Option<u32> {
        self.fin_seq
    }

    pub fn pending_bytes(&self) -> usize {
        self.pending_bytes
    }

    pub fn gaps(&self) -> &[GapRange] {
        &self.gaps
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

    /// seq → 流偏移（wrapping；未锚定返回 `None`）。
    fn offset_of(&self, seq: u32) -> Option<u64> {
        self.anchor_seq.map(|a| seq.wrapping_sub(a) as u64)
    }

    // ── 事件入口 ────────────────────────────────────────────────────

    /// 见到 SYN：记录 ISN，SYN 占用一个序列号。
    /// 同四元组复用场景由 `packet-flow` 开新流，这里以首次观察为准。
    pub fn on_syn(&mut self, seq: u32) -> Option<ReassemblyEvent> {
        if self.isn.is_none() {
            self.isn = Some(seq);
            self.anchor_seq = Some(seq.wrapping_add(1));
            self.next_seq = Some(seq.wrapping_add(1));
        }
        None
    }

    /// 见到带 payload 的数据段。
    pub fn on_segment(
        &mut self,
        seq: u32,
        payload: Bytes,
        pkt: PacketId,
        ts: Timestamp,
    ) -> Vec<ReassemblyEvent> {
        let _ = ts;
        if payload.is_empty() || self.closed.is_some() {
            // 纯 ACK / 关闭后的迟到段：不进状态机
            return Vec::new();
        }
        if self.next_seq.is_none() {
            // midpoint 捕获：以首个数据段为锚点（无 ISN，流首缺失不可探测）
            self.anchor_seq = Some(seq);
            self.next_seq = Some(seq);
        }

        let Some(next_seq) = self.next_seq else {
            return Vec::new(); // 不可达（上方已锚定）；防御分支
        };
        let mut events = Vec::new();
        let delta = seq_delta(seq, next_seq);
        match delta.cmp(&0) {
            std::cmp::Ordering::Equal => {
                // 顺序数据：先推进 next_seq，交付，再 drain 紧邻 pending
                self.next_seq = Some(seq.wrapping_add(payload.len() as u32));
                self.deliver(seq, payload, pkt, pkt, &mut events);
                self.advance_next_and_drain(&mut events);
            }
            std::cmp::Ordering::Greater => {
                // 首个洞：GapOpened（流偏移域）
                if self.gaps.is_empty() && self.pending.is_empty() {
                    let next = next_seq;
                    let from = self.offset_of(next).unwrap_or(0);
                    let hole = delta as u64;
                    let gap = GapRange {
                        start: from,
                        len: hole,
                    };
                    self.gaps.push(gap);
                    events.push(ReassemblyEvent::GapOpened {
                        from: gap.start,
                        to: gap.end(),
                    });
                }
                self.stats.out_of_order += 1;
                self.clip_and_insert(seq, payload, pkt, pkt, &mut events);
                self.enforce_pending_limit(&mut events);
            }
            std::cmp::Ordering::Less => {
                let next = next_seq;
                let overlap = next.wrapping_sub(seq);
                let len = payload.len() as u32;
                if overlap >= len {
                    self.stats.retransmits += 1;
                    events.push(ReassemblyEvent::SegmentFlag {
                        kind: SegmentFlagKind::Retransmit,
                        pkt,
                    });
                } else {
                    // 部分重叠：新部分归一化为从 next_seq 起的伪新段
                    self.stats.overlaps += 1;
                    let new_part = payload.slice(overlap as usize..);
                    self.clip_and_insert(next, new_part, pkt, pkt, &mut events);
                    self.advance_next_and_drain(&mut events);
                }
            }
        }
        events
    }

    /// 见到 FIN（`fin_seq` = FIN 字节序列号 = 段 seq + payload 长度）。
    pub fn on_fin(&mut self, fin_seq: u32) -> Vec<ReassemblyEvent> {
        if self.fin_seq.is_some() || self.closed.is_some() {
            return Vec::new();
        }
        self.fin_seq = Some(fin_seq);
        if let Some(next) = self.next_seq
            && next == fin_seq
            && self.pending.is_empty()
        {
            let integrity = StreamIntegrity::Complete;
            self.closed = Some(CloseReason::Fin);
            self.integrity = integrity.clone();
            return vec![ReassemblyEvent::StreamClosed {
                reason: CloseReason::Fin,
                integrity,
            }];
        }
        Vec::new() // 数据未齐：等填洞 / EOF 清算
    }

    /// 见到 RST：先按超时清算（RST 前收到的乱序数据仍交付展示），再关闭。
    pub fn on_rst(&mut self) -> Vec<ReassemblyEvent> {
        if self.closed.is_some() {
            return Vec::new();
        }
        let mut events = self.abandon_gaps();
        // 交付全部 pending（跳洞）
        self.drain_all_with_holes(&mut events);
        let integrity = self.current_integrity();
        self.closed = Some(CloseReason::Rst);
        self.integrity = integrity.clone();
        events.push(ReassemblyEvent::StreamClosed {
            reason: CloseReason::Rst,
            integrity,
        });
        events
    }

    /// gap 超时 / 捕获结束清算：放弃洞、按序交付 pending、关闭。
    pub fn on_idle_timeout(&mut self) -> Vec<ReassemblyEvent> {
        if self.closed.is_some() {
            return Vec::new();
        }
        let mut events = self.abandon_gaps();
        self.drain_all_with_holes(&mut events);
        let integrity = self.current_integrity();
        let reason = if self.fin_seq.is_some() {
            CloseReason::Fin
        } else {
            CloseReason::CaptureEnd
        };
        self.closed = Some(reason);
        self.integrity = integrity.clone();
        events.push(ReassemblyEvent::StreamClosed { reason, integrity });
        events
    }

    // ── 内部 ────────────────────────────────────────────────────────

    /// 交付一段连续数据（`Data` 事件 + 统计）。
    fn deliver(
        &mut self,
        seq: u32,
        bytes: Bytes,
        first_pkt: PacketId,
        last_pkt: PacketId,
        events: &mut Vec<ReassemblyEvent>,
    ) {
        let stream_offset = self.offset_of(seq).unwrap_or(0);
        self.stats.delivered_bytes += bytes.len() as u64;
        self.delivered_bytes += bytes.len() as u64;
        self.stats.segments += 1;
        events.push(ReassemblyEvent::Data {
            start_seq: seq,
            stream_offset,
            bytes,
            packets: PacketSpan {
                first: first_pkt,
                last: last_pkt,
            },
        });
    }

    /// 推进 next_seq 并循环交付紧邻 pending 段；FIN 数据齐时关闭。
    fn advance_next_and_drain(&mut self, events: &mut Vec<ReassemblyEvent>) {
        let mut next = match self.next_seq {
            Some(n) => n,
            None => return,
        };
        while let Some(seg) = self.pending.remove(&next) {
            self.pending_bytes -= seg.len();
            let seq = next;
            next = seq.wrapping_add(seg.len() as u32);
            self.deliver(seq, seg.bytes, seg.first_pkt, seg.last_pkt, events);
        }
        self.next_seq = Some(next);
        // 洞被填满后 gaps 应清空（严格模式下 pending 全部紧邻交付）
        self.gaps.clear();
        if let Some(fin) = self.fin_seq
            && next == fin
            && self.pending.is_empty()
        {
            let integrity = StreamIntegrity::Complete;
            self.closed = Some(CloseReason::Fin);
            self.integrity = integrity.clone();
            events.push(ReassemblyEvent::StreamClosed {
                reason: CloseReason::Fin,
                integrity,
            });
        }
    }

    /// 清算时按序交付全部 pending（洞之间跳过：洞计入 Missing，
    /// offset 域连续 —— 完整流偏移语义）。
    fn drain_all_with_holes(&mut self, events: &mut Vec<ReassemblyEvent>) {
        let drain: Vec<(u32, PendingSegment)> =
            std::mem::take(&mut self.pending).into_iter().collect();
        self.pending_bytes = 0;
        // 把未决 gaps 计入终态 Missing 区间（offset 域）
        let mut missing = self.gaps.clone();
        for (seq, seg) in drain {
            // seq 之前的洞（next_seq → seq）若不在 gaps 里（如 pending
            // 内部的小洞），补一条
            if let Some(next) = self.next_seq {
                let hole = seq_delta(seq, next);
                if hole > 0 {
                    let from = self.offset_of(next).unwrap_or(0);
                    let g = GapRange {
                        start: from,
                        len: hole as u64,
                    };
                    if !missing.contains(&g) {
                        missing.push(g);
                    }
                }
            }
            let seg_len = seg.len() as u32;
            let PendingSegment {
                bytes,
                first_pkt,
                last_pkt,
            } = seg;
            self.deliver(seq, bytes, first_pkt, last_pkt, events);
            self.next_seq = Some(seq.wrapping_add(seg_len));
        }
        missing.sort_by_key(|g| g.start);
        self.gaps = missing;
        self.had_unresolved_gaps = !self.gaps.is_empty();
    }

    /// 终态完整性。
    fn current_integrity(&self) -> StreamIntegrity {
        if self.had_unresolved_gaps {
            StreamIntegrity::Missing {
                ranges: self.gaps.clone(),
            }
        } else {
            StreamIntegrity::Complete
        }
    }

    /// 新段与 pending 重叠裁剪（first-wins），插入全部新区间。
    /// 新区间可能分裂（新段跨越 pending 既有段）。
    fn clip_and_insert(
        &mut self,
        seq: u32,
        payload: Bytes,
        first_pkt: PacketId,
        last_pkt: PacketId,
        events: &mut Vec<ReassemblyEvent>,
    ) {
        let seg_end = seq.wrapping_add(payload.len() as u32);
        // 收集与 [seq, seg_end) 重叠的 pending 段起点
        let overlap_starts: Vec<u32> = {
            let mut v = Vec::new();
            // 起点 <= seg_end 的段里，找 end > seq 的
            for (s, seg) in self.pending.range(..seg_end) {
                let s_end = s.wrapping_add(seg.len() as u32);
                if seq_delta(s_end, seq) > 0 {
                    v.push(*s);
                }
            }
            v
        };
        for start in &overlap_starts {
            let seg = &self.pending[start];
            let s_end = start.wrapping_add(seg.len() as u32);
            // 重叠区字节比对（first-wins：pending 不变）
            let ov_lo = if seq_delta(*start, seq) > 0 {
                *start
            } else {
                seq
            };
            let ov_hi = if seq_delta(s_end, seg_end) > 0 {
                seg_end
            } else {
                s_end
            };
            let new_off = seq_delta(ov_lo, seq) as usize;
            let pend_off = seq_delta(ov_lo, *start) as usize;
            let cmp_len = seq_delta(ov_hi, ov_lo) as usize;
            let new_slice = &payload[new_off..new_off + cmp_len];
            let pend_slice = &self.pending[start].bytes[pend_off..pend_off + cmp_len];
            if new_slice != pend_slice {
                self.stats.overlaps += 1;
                events.push(ReassemblyEvent::SegmentFlag {
                    kind: SegmentFlagKind::OverlapMismatch,
                    pkt: first_pkt,
                });
            }
        }
        // 新数据区间 = [seq, seg_end) 减去重叠 pending 并集（可分裂）
        let mut ranges: Vec<(u32, u32)> = vec![(seq, seg_end)];
        for start in &overlap_starts {
            let seg = &self.pending[start];
            let s_end = start.wrapping_add(seg.len() as u32);
            ranges = subtract_ranges(ranges, (*start, s_end));
        }
        for (lo, hi) in ranges {
            let off = seq_delta(lo, seq) as usize;
            let len = seq_delta(hi, lo) as usize;
            if len == 0 {
                continue;
            }
            self.pending_bytes += len;
            self.pending.insert(
                lo,
                PendingSegment {
                    bytes: payload.slice(off..off + len),
                    first_pkt,
                    last_pkt,
                },
            );
        }
    }

    /// pending 上限卫兵：超限删除最旧段。
    fn enforce_pending_limit(&mut self, events: &mut Vec<ReassemblyEvent>) {
        while self.pending_bytes > self.cfg.pending_limit_bytes {
            let Some(min_key) = self.pending.keys().next().copied() else {
                break;
            };
            let Some(seg) = self.pending.remove(&min_key) else {
                break;
            };
            self.pending_bytes -= seg.len();
            events.push(ReassemblyEvent::BufferOverflow {
                dropped_bytes: seg.len() as u64,
            });
        }
    }

    /// 放弃全部未决 gap（清算前置步骤）。
    fn abandon_gaps(&mut self) -> Vec<ReassemblyEvent> {
        self.gaps
            .drain(..)
            .map(|g| ReassemblyEvent::GapAbandoned {
                from: g.start,
                to: g.end(),
            })
            .collect()
    }
}

/// 区间减法：`a` 中去掉与 `b` 重叠的部分（内部各自不相交）。
fn subtract_ranges(a: Vec<(u32, u32)>, b: (u32, u32)) -> Vec<(u32, u32)> {
    let mut out = Vec::with_capacity(a.len() + 1);
    for (lo, hi) in a {
        if seq_delta(hi, b.0) <= 0 || seq_delta(lo, b.1) >= 0 {
            out.push((lo, hi));
            continue;
        }
        if seq_delta(lo, b.0) < 0 {
            out.push((lo, b.0));
        }
        if seq_delta(hi, b.1) > 0 {
            out.push((b.1, hi));
        }
    }
    out
}
