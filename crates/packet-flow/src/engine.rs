//! FlowEngine：流生命周期编排（FlowTable + 每流双方向重组缓冲）。
//!
//! 职责（docs/architecture.md §3.3 / §6.1）：
//! - 四元组查表 / 建流；SYN 复用检测（同向同 ISN 重传保留原流，新 SYN → 旧流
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
    /// 已确认丢失的区间。必须在缺口后的 StreamData 之前到达。
    Gap {
        flow_id: FlowId,
        direction: Direction,
        from: u64,
        to: u64,
    },
    Overflow {
        flow_id: FlowId,
        direction: Direction,
        stream_offset: u64,
        dropped_bytes: u64,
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
    /// 空闲清扫索引：`(last_seen 纳秒, flow_id)`。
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

        let key = FlowKey::new(src, dst);
        // 相同发起端与 ISN 的握手重传保留原流；SYN+ACK 不触发复用。
        if tcp.flags.is_syn()
            && let Some(existing) = self.table.get(&key)
        {
            let repeated = existing.initiator == src
                && existing.stream(Direction::ClientToServer).isn == Some(tcp.seq);
            if !repeated {
                self.close_flow(existing.id, CloseReason::Reuse, &mut events);
            }
        }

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

        let buffers = self.buffers.entry(flow_id).or_insert_with(|| {
            flow.state = packet_model::TcpFlowState::Handshaking;
            FlowBuffers {
                buffers: std::array::from_fn(|_| TcpStreamBuffer::new(self.reassembly_cfg.clone())),
            }
        });
        let buf = &mut buffers.buffers[direction.as_index()];

        // 双向分别以 SYN 或 SYN+ACK 建立锚点。TFO 数据按限制 L3 跳过。
        if tcp.flags.syn {
            buf.on_syn(tcp.seq);
            flow.stream_mut(direction).isn = buf.isn();
            if !tcp.payload.is_empty() {
                let anomaly = packet_model::FlowAnomaly::SynWithData { direction };
                flow.push_anomaly(anomaly.clone());
                events.push(FlowEvent::Anomaly { flow_id, anomaly });
            }
        } else if !tcp.payload.is_empty() {
            let buffer_events = buf.on_segment(tcp.seq, tcp.payload.clone(), pkt.id, pkt.timestamp);
            for event in &buffer_events {
                if let ReassemblyEvent::SegmentFlag {
                    kind: SegmentFlagKind::OverlapMismatch,
                    stream_offset,
                    ..
                } = event
                {
                    flow.push_anomaly(packet_model::FlowAnomaly::OverlapMismatch {
                        direction,
                        stream_offset: *stream_offset,
                    });
                }
            }
            push_reassembly_events(&mut events, flow_id, direction, buffer_events);
            if matches!(
                flow.state,
                packet_model::TcpFlowState::Handshaking | packet_model::TcpFlowState::Midstream
            ) {
                flow.state = if buf.isn().is_none() {
                    packet_model::TcpFlowState::Midstream
                } else {
                    packet_model::TcpFlowState::Established
                };
            }
        }

        if tcp.flags.fin {
            let fin_seq = tcp
                .seq
                .wrapping_add(tcp.payload.len() as u32)
                .wrapping_add(u32::from(tcp.flags.syn));
            push_reassembly_events(&mut events, flow_id, direction, buf.on_fin(fin_seq));
            flow.state = packet_model::TcpFlowState::FinWait;
        }

        // 每条流只保留最新一项，较早时间戳的迟到包不能缩短空闲期限。
        self.idle_index
            .remove(&(flow.last_seen.as_nanos(), flow_id));
        flow.last_seen = flow.last_seen.max(pkt.timestamp);
        if tcp.flags.rst {
            self.close_flow(flow_id, CloseReason::Rst, &mut events);
        } else {
            self.idle_index.insert((flow.last_seen.as_nanos(), flow_id));
        }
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
        let Some(key) = self.table.get_by_id(id).map(|f| f.key) else {
            return false;
        };
        let Some(mut flow) = self.table.remove(&key) else {
            return false;
        };
        self.idle_index.remove(&(flow.last_seen.as_nanos(), id));

        for dir in [Direction::ClientToServer, Direction::ServerToClient] {
            let buf = &mut buffers.buffers[dir.as_index()];
            let evs = if reason == CloseReason::Rst {
                buf.on_rst()
            } else {
                buf.on_idle_timeout()
            };
            push_reassembly_events(events, id, dir, evs);
            let stream = flow.stream_mut(dir);
            stream.isn = buf.isn();
            stream.delivered_bytes = buf.delivered_bytes();
            stream.stats = *buf.stats();
            stream.integrity = buf.integrity().clone();
        }
        flow.state = packet_model::TcpFlowState::Closed(reason);
        events.push(FlowEvent::Closed {
            flow: Box::new(flow),
        });
        true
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
            ReassemblyEvent::SegmentFlag {
                kind,
                pkt,
                stream_offset,
            } => {
                out.push(FlowEvent::SegmentFlag {
                    flow_id,
                    direction,
                    kind,
                    pkt,
                    stream_offset,
                });
            }
            // 未确认的缺口仍可能被补齐，严格模式只转发最终缺口。
            ReassemblyEvent::GapOpened { .. } => {}
            ReassemblyEvent::GapAbandoned { from, to } => out.push(FlowEvent::Gap {
                flow_id,
                direction,
                from,
                to,
            }),
            ReassemblyEvent::BufferOverflow {
                stream_offset,
                dropped_bytes,
            } => out.push(FlowEvent::Overflow {
                flow_id,
                direction,
                stream_offset,
                dropped_bytes,
            }),
            ReassemblyEvent::StreamClosed { .. } => {
                // 关闭由 close_flow 统一处理（快照事件）
            }
        }
    }
}
