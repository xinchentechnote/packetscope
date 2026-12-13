//! FlowEngine：流生命周期编排（FlowTable + 每流双方向重组缓冲）。
//!
//! 职责（docs/architecture.md §3.3 / §6.1）：
//! - 四元组查表 / 建流；SYN 复用检测（同 key 活跃流遇新 SYN → 旧流
//!   `Closed{Reuse}`，新流接替）；
//! - 方向判定（`TcpFlow::direction_of`，锚定首个观察端点）；
//! - 把 TCP 层事件（SYN/数据/FIN/RST）喂给对应方向的
//!   [`TcpStreamBuffer`]，输出 [`FlowEvent`]；
//! - 空闲驱逐：按 last_seen 索引，包时间推进时 O(k log n) 摊销清扫；
//! - EOF 清算（离线分析结束）。
//!
//! 状态同步：流关闭时把 buffer 终态（isn/delivered/stats/integrity）
//! 写回 [`TcpFlow`] 快照随 `FlowEvent::Closed` 上交。

use std::collections::BTreeSet;

use bytes::Bytes;

use packet_model::{
    CapturedPacket, CloseReason, Direction, FlowId, FlowKey, IpEndpoint, TcpFlow, Timestamp,
};
use packet_reassembly::{ReassemblyConfig, ReassemblyEvent, SegmentFlagKind, TcpStreamBuffer};

use crate::table::{FlowError, FlowTable};

/// 流引擎输出事件。
#[derive(Debug, Clone)]
pub enum FlowEvent {
    /// 流数据交付（重组产物，流偏移域）。
    StreamData {
        flow_id: FlowId,
        direction: Direction,
        start_seq: u32,
        stream_offset: u64,
        bytes: Bytes,
        first_pkt: packet_model::PacketId,
        last_pkt: packet_model::PacketId,
    },
    /// 单段级标志（重传/乱序/重叠冲突），附流偏移。
    SegmentFlag {
        flow_id: FlowId,
        direction: Direction,
        kind: SegmentFlagKind,
        pkt: packet_model::PacketId,
        stream_offset: u64,
    },
    /// 流关闭（终态快照一并上交；快照含双向 integrity 与统计）。
    Closed { flow: Box<TcpFlow> },
    /// 流级异常。
    Anomaly {
        flow_id: FlowId,
        anomaly: packet_model::FlowAnomaly,
    },
}

/// 每流的双方向缓冲。
struct FlowBuffers {
    buffers: [TcpStreamBuffer; 2],
}

/// 流引擎。
pub struct FlowEngine {
    table: FlowTable,
    buffers: rustc_hash::FxHashMap<FlowId, FlowBuffers>,
    /// 空闲清扫索引：`(last_seen 微秒, flow_id)`。
    idle_index: BTreeSet<(u64, FlowId)>,
    reassembly_cfg: ReassemblyConfig,
    /// flow 空闲关闭阈值。
    idle_timeout: std::time::Duration,
}

impl Default for FlowEngine {
    fn default() -> Self {
        Self::new(
            ReassemblyConfig::default(),
            std::time::Duration::from_secs(300),
        )
    }
}

impl FlowEngine {
    pub fn new(reassembly_cfg: ReassemblyConfig, idle_timeout: std::time::Duration) -> Self {
        Self {
            table: FlowTable::new(100_000),
            buffers: rustc_hash::FxHashMap::default(),
            idle_index: BTreeSet::new(),
            reassembly_cfg,
            idle_timeout,
        }
    }

    /// 活跃流表。
    pub fn table(&self) -> &FlowTable {
        &self.table
    }

    /// 处理一个 TCP 包（`tcp` 来自 decode 的 TCP 层）。
    pub fn on_tcp_packet(
        &mut self,
        pkt: &CapturedPacket,
        tcp: &packet_decode::TcpLayer,
        src: IpEndpoint,
        dst: IpEndpoint,
    ) -> Vec<FlowEvent> {
        let mut events = Vec::new();
        self.expire_idle(pkt.timestamp, &mut events);

        // SYN（无 ACK）+ 同 key 活跃流 → 复用：关闭旧流，新流接替
        if tcp.flags.is_syn() {
            let key = FlowKey::new(src, dst);
            if let Some(existing) = self.table.get(&key) {
                let existing_id = existing.id;
                let closed = self.close_flow(existing_id, CloseReason::Reuse, &mut events);
                let _ = closed;
            }
        }

        let key = FlowKey::new(src, dst);
        eprintln!(
            "DBG flow on_tcp_packet flags={:02X} payload_len={}",
            tcp.flags.bits(),
            tcp.payload.len()
        );
        let flow = match self.table.get_or_create(&key, &src, pkt.timestamp) {
            Ok(f) => f,
            Err(FlowError::TableFull { .. }) => {
                // 容量压力：静默丢弃该包的重组（事件面在 P6 增强）
                return events;
            }
        };
        let flow_id = flow.id;
        let Some(direction) = flow.direction_of(&src) else {
            return events; // src 不在 key 中（不可达；防御）
        };

        // 首次见到的流：建 buffer，记 SYN→Handshaking
        if !self.buffers.contains_key(&flow_id) {
            self.buffers.insert(
                flow_id,
                FlowBuffers {
                    buffers: [
                        TcpStreamBuffer::new(self.reassembly_cfg.clone()),
                        TcpStreamBuffer::new(self.reassembly_cfg.clone()),
                    ],
                },
            );
            flow.state = packet_model::TcpFlowState::Handshaking;
        }

        // SYN 处理：记录 ISN（anchor = ISN+1）；TFO 数据注记
        if tcp.flags.is_syn() {
            let buffer_events = self.with_buffer(flow_id, direction, |buf| {
                buf.on_syn(tcp.seq);
                Vec::new()
            });
            let _ = buffer_events;
            if !tcp.payload.is_empty() {
                events.push(FlowEvent::Anomaly {
                    flow_id,
                    anomaly: packet_model::FlowAnomaly::SynWithData { direction },
                });
                // 数据不进流（限制声明 §3）
            }
        }

        // 数据段
        eprintln!(
            "DBG flow has_buffer={} payload_len={}",
            self.buffers.contains_key(&flow_id),
            tcp.payload.len()
        );
        if !tcp.payload.is_empty() {
            let buffer_events = self.with_buffer(flow_id, direction, |buf| {
                buf.on_segment(tcp.seq, tcp.payload.clone(), pkt.id, pkt.timestamp)
            });
            push_reassembly_events(&mut events, flow_id, direction, buffer_events);
            // 有数据即 Established（或 Midstream：无 SYN 锚定）
            let Some(flow) = self.table.get_mut(&key) else {
                return events;
            };
            if flow.state == packet_model::TcpFlowState::Handshaking
                || flow.state == packet_model::TcpFlowState::Midstream
            {
                if flow.streams[direction.as_index()].delivered_bytes == 0
                    && self.buffers[&flow_id].buffers[direction.as_index()]
                        .isn()
                        .is_none()
                {
                    flow.state = packet_model::TcpFlowState::Midstream;
                } else {
                    flow.state = packet_model::TcpFlowState::Established;
                }
            }
        }

        // FIN
        if tcp.flags.fin {
            let fin_seq = tcp
                .seq
                .wrapping_add(tcp.payload.len() as u32)
                .wrapping_add(1);
            let buffer_events = self.with_buffer(flow_id, direction, |buf| {
                buf.on_fin(fin_seq.wrapping_sub(1))
            });
            push_reassembly_events(&mut events, flow_id, direction, buffer_events);
            if let Some(flow) = self.table.get_mut(&key)
                && flow.state != packet_model::TcpFlowState::Closed(CloseReason::Rst)
            {
                flow.state = packet_model::TcpFlowState::FinWait;
            }
        }

        // RST
        if tcp.flags.rst {
            let closed = self.close_flow(flow_id, CloseReason::Rst, &mut events);
            let _ = closed;
            return events;
        }

        // last_seen 更新 + 空闲索引
        let Some(flow) = self.table.get_mut(&key) else {
            return events;
        };
        flow.last_seen = pkt.timestamp;
        self.idle_index.insert((pkt.timestamp.as_nanos(), flow_id));
        events
    }

    /// 捕获结束：清算全部活跃流。
    pub fn on_capture_end(&mut self) -> Vec<FlowEvent> {
        let mut events = Vec::new();
        let ids: Vec<FlowId> = self.buffers.keys().copied().collect();
        for id in ids {
            self.close_flow(id, CloseReason::CaptureEnd, &mut events);
        }
        events
    }

    /// 空闲清扫：包时间推进后关闭超时流。
    fn expire_idle(&mut self, now: Timestamp, events: &mut Vec<FlowEvent>) {
        let now_nanos: u64 = now.as_nanos();
        let timeout_nanos: u64 = u64::try_from(self.idle_timeout.as_nanos()).unwrap_or(u64::MAX);
        while let Some(&(last, id)) = self.idle_index.iter().next() {
            if now_nanos.saturating_sub(last) < timeout_nanos {
                break;
            }
            self.idle_index.remove(&(last, id));
            if self.buffers.contains_key(&id) {
                self.close_flow(id, CloseReason::IdleTimeout, events);
            }
        }
    }

    /// 关闭流：清算双向 buffer → 同步终态到 TcpFlow → 移除索引 → 事件。
    fn close_flow(&mut self, id: FlowId, reason: CloseReason, events: &mut Vec<FlowEvent>) -> bool {
        let Some(mut buffers) = self.buffers.remove(&id) else {
            return false;
        };
        // 先清 idle 索引（任意 last_seen 都可能存在）
        let keys: Vec<(u64, FlowId)> = self
            .idle_index
            .iter()
            .filter(|(_, fid)| *fid == id)
            .copied()
            .collect();
        for k in keys {
            self.idle_index.remove(&k);
        }

        // 清算（若尚未关闭）
        for dir in [Direction::ClientToServer, Direction::ServerToClient] {
            let evs = buffers.buffers[dir.as_index()].on_idle_timeout();
            push_reassembly_events(events, id, dir, evs);
        }

        // 终态同步
        let key = self.table.get_by_id(id).map(|f| f.key);
        let Some(key) = key else { return false };
        if let Some(flow) = self.table.get_mut(&key) {
            for dir in [Direction::ClientToServer, Direction::ServerToClient] {
                let buf = &buffers.buffers[dir.as_index()];
                let stream = flow.stream_mut(dir);
                stream.isn = buf.isn();
                stream.delivered_bytes = buf.delivered_bytes();
                stream.stats = *buf.stats();
                stream.integrity = buf.integrity().clone();
            }
            flow.state = packet_model::TcpFlowState::Closed(reason);
            let snapshot = flow.clone();
            events.push(FlowEvent::Closed {
                flow: Box::new(snapshot),
            });
        }
        self.table.remove(&key);
        true
    }

    /// 对指定流方向执行 buffer 操作。
    fn with_buffer<F>(&mut self, id: FlowId, dir: Direction, f: F) -> Vec<ReassemblyEvent>
    where
        F: FnOnce(&mut TcpStreamBuffer) -> Vec<ReassemblyEvent>,
    {
        match self.buffers.get_mut(&id) {
            Some(fb) => f(&mut fb.buffers[dir.as_index()]),
            None => Vec::new(),
        }
    }
}

/// 把重组事件转换为流事件（含流偏移）。
fn push_reassembly_events(
    out: &mut Vec<FlowEvent>,
    flow_id: FlowId,
    direction: Direction,
    events: Vec<ReassemblyEvent>,
) {
    for e in events {
        match e {
            ReassemblyEvent::Data {
                start_seq,
                stream_offset,
                bytes,
                packets,
            } => out.push(FlowEvent::StreamData {
                flow_id,
                direction,
                start_seq,
                stream_offset,
                bytes,
                first_pkt: packets.first,
                last_pkt: packets.last,
            }),
            ReassemblyEvent::SegmentFlag { kind, pkt } => {
                out.push(FlowEvent::SegmentFlag {
                    flow_id,
                    direction,
                    kind,
                    pkt,
                    stream_offset: 0, // 段级标志的精确偏移由 pkt 反查；P6 GUI 增强
                });
            }
            ReassemblyEvent::GapOpened { .. } | ReassemblyEvent::GapAbandoned { .. } => {
                // gap 信息由 Closed 快照的 integrity 表达；中间事件 P6 消费
            }
            ReassemblyEvent::BufferOverflow { .. } => {
                // 快照 integrity 变为 Overflowed（buffer 内部已记）
            }
            ReassemblyEvent::StreamClosed { .. } => {
                // 关闭由 close_flow 统一处理（快照事件）
            }
        }
    }
}
