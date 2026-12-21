//! Session：一次分析运行的数据容器（报文 / 流 / 消息）。
//!
//! GUI 通过事件通知获知变更、通过 `&Session` 访问数据 —— 事件是
//! 「失效信号」，数据在 Session 中，避免在事件里复制大对象。

use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;

use bytes::Bytes;

use packet_decode::DecodedLayers;
use packet_model::{
    CapturedPacket, DecodedMessage, Direction, FlowId, PacketId, TcpFlow, Timestamp,
};

/// 重组流的一个连续 chunk（P3 交付粒度；消息边界 P4 叠加）。
#[derive(Debug, Clone, PartialEq)]
pub struct StreamChunk {
    /// 流偏移（seq − anchor）。
    pub stream_offset: u64,
    /// 连续字节。
    pub bytes: Bytes,
    /// 贡献报文区间。
    pub packets: packet_model::PacketSpan,
    /// 连续块首字节在原报文中的偏移。
    pub packet_offset: u32,
}

/// 完整保存、生成一批后写出，或分别保留最后 N 个报文、消息与关闭流。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Retention {
    #[default]
    Full,
    Streaming,
    Window(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LookupError {
    #[error("记录已从历史窗口移除")]
    Evicted,
    #[error("记录不存在")]
    NotFound,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HistoryCounts {
    pub packets: usize,
    pub messages: usize,
    pub flows: usize,
}

#[derive(Default)]
pub(crate) struct MessageCounts {
    pub partial: usize,
    pub failed: usize,
    pub pending: usize,
}

impl MessageCounts {
    fn counter(&mut self, status: packet_model::ParseStatus) -> Option<&mut usize> {
        use packet_model::ParseStatus::*;
        match status {
            Partial => Some(&mut self.partial),
            Failed => Some(&mut self.failed),
            Pending => Some(&mut self.pending),
            Ok => None,
        }
    }
}

/// 会话内 ID 连续分配。淘汰只发生在队首，不修改累计总数。
fn index(id: u64, total: usize, kept: usize) -> Result<usize, LookupError> {
    let pos = usize::try_from(id)
        .ok()
        .and_then(|i| i.checked_sub(1))
        .filter(|&i| i < total)
        .ok_or(LookupError::NotFound)?;
    pos.checked_sub(total - kept).ok_or(LookupError::Evicted)
}

/// 分析会话。
pub struct Session {
    /// 整个会话共用生成摘要时的编译实例，不按名称重新查找。
    pub(crate) analyzer: Option<Arc<dyn packet_parser::ProtocolAnalyzer>>,
    pub(crate) retention: Retention,
    totals: HistoryCounts,
    issues: (usize, usize, usize),
    pub(crate) counts: MessageCounts,
    flow_order: VecDeque<FlowId>,
    packets: VecDeque<Arc<CapturedPacket>>,
    /// 连续会话 ID 到采集序号（落盘记录号）的映射。
    source_ids: VecDeque<PacketId>,
    /// 与当前保留的报文一一对应。
    decoded: VecDeque<Arc<DecodedLayers>>,
    /// 重组流数据：flow_id → [C→S chunks, S→C chunks]（按 offset 升序追加）。
    stream_chunks: rustc_hash::FxHashMap<FlowId, [Vec<StreamChunk>; 2]>,

    /// 按会话流 ID 排序的查询索引。
    flows: BTreeMap<FlowId, TcpFlow>,
    messages: VecDeque<Arc<DecodedMessage>>,
    first_timestamp: Option<Timestamp>,
    last_timestamp: Option<Timestamp>,
}

impl Default for Session {
    fn default() -> Self {
        Self::new()
    }
}

impl Session {
    pub fn new() -> Self {
        Self {
            analyzer: None,
            retention: Retention::Full,
            totals: Default::default(),
            issues: (0, 0, 0),
            counts: Default::default(),
            flow_order: VecDeque::new(),
            packets: VecDeque::new(),
            source_ids: VecDeque::new(),
            decoded: VecDeque::new(),
            stream_chunks: rustc_hash::FxHashMap::default(),

            flows: BTreeMap::new(),
            messages: VecDeque::new(),
            first_timestamp: None,
            last_timestamp: None,
        }
    }

    /// 保存引擎已解码的报文。累计统计与历史保留量独立。
    pub(crate) fn record_packet(
        &mut self,
        pkt: Arc<CapturedPacket>,
        source: PacketId,
        decoded: Arc<DecodedLayers>,
    ) {
        self.totals.packets += 1;
        self.first_timestamp.get_or_insert(pkt.timestamp);
        self.last_timestamp = Some(pkt.timestamp);
        for issue in &decoded.issues {
            match issue {
                packet_decode::DecodeIssue::Truncated { .. } => self.issues.0 += 1,
                packet_decode::DecodeIssue::BadChecksum { .. } => self.issues.1 += 1,
                packet_decode::DecodeIssue::Unsupported { .. } => self.issues.2 += 1,
            }
        }
        self.packets.push_back(pkt);
        self.source_ids.push_back(source);
        self.decoded.push_back(decoded);
        if let Retention::Window(n) = self.retention
            && self.packets.len() > n
        {
            self.packets.pop_front();
            self.source_ids.pop_front();
            self.decoded.pop_front();
        }
    }

    pub fn history_evictions(&self) -> HistoryCounts {
        if !matches!(self.retention, Retention::Window(_)) {
            return HistoryCounts::default();
        }
        HistoryCounts {
            packets: self.totals.packets - self.packets.len(),
            messages: self.totals.messages - self.messages.len(),
            flows: self.totals.flows - self.flows.len(),
        }
    }

    pub(crate) fn release_batch(&mut self) {
        debug_assert_eq!(self.retention, Retention::Streaming);
        self.packets.clear();
        self.decoded.clear();
        self.source_ids.clear();
        self.messages.clear();
    }

    fn packet_index(&self, id: PacketId) -> Result<usize, LookupError> {
        index(id.0, self.totals.packets, self.packets.len())
    }

    pub fn source_packet_id(&self, id: PacketId) -> Option<PacketId> {
        self.source_ids.get(self.packet_index(id).ok()?).copied()
    }

    pub fn lookup_packet(&self, id: PacketId) -> Result<&Arc<CapturedPacket>, LookupError> {
        self.packets
            .get(self.packet_index(id)?)
            .ok_or(LookupError::NotFound)
    }

    pub fn packet(&self, id: PacketId) -> Option<&Arc<CapturedPacket>> {
        self.lookup_packet(id).ok()
    }

    pub fn decoded(&self, id: PacketId) -> Option<&Arc<DecodedLayers>> {
        self.decoded.get(self.packet_index(id).ok()?)
    }

    pub fn decoded_all(&self) -> &VecDeque<Arc<DecodedLayers>> {
        &self.decoded
    }

    pub fn issue_stats(&self) -> (usize, usize, usize) {
        self.issues
    }

    /// 当前保留的报文。packet_count 返回本次运行的累计报文数。
    pub fn packets(&self) -> &VecDeque<Arc<CapturedPacket>> {
        &self.packets
    }

    pub fn packet_count(&self) -> usize {
        self.totals.packets
    }

    /// 追加一个重组 chunk（pipeline 在 FlowEvent::StreamData 时调用）。
    pub fn push_stream_chunk(&mut self, flow_id: FlowId, direction: Direction, chunk: StreamChunk) {
        if self.retention != Retention::Full {
            return;
        }
        self.stream_chunks
            .entry(flow_id)
            .or_insert_with(|| [Vec::new(), Vec::new()])[direction.as_index()]
        .push(chunk);
    }

    /// 按方向取某流的 chunk 列表（按到达序，offset 单调）。
    pub fn stream_chunks(&self, flow_id: FlowId, direction: Direction) -> &[StreamChunk] {
        self.stream_chunks
            .get(&flow_id)
            .map(|dirs| dirs[direction.as_index()].as_slice())
            .unwrap_or(&[])
    }

    /// 流是否已有重组数据。
    pub fn has_stream_data(&self, flow_id: FlowId) -> bool {
        self.stream_chunks.contains_key(&flow_id)
    }

    /// 合并另一会话的流表（pipeline 在 FlowClosed 时同步快照）。
    pub fn adopt_flow(&mut self, flow: TcpFlow) {
        if self.retention == Retention::Streaming {
            self.totals.flows += 1;
            return;
        }
        let id = flow.id;
        if self.flows.insert(id, flow).is_none() {
            self.totals.flows += 1;
            if let Retention::Window(n) = self.retention {
                self.flow_order.push_back(id);
                if self.flow_order.len() > n
                    && let Some(old) = self.flow_order.pop_front()
                {
                    self.flows.remove(&old);
                }
            }
        }
    }

    /// 记录关闭流的终态快照。
    pub fn finish_flow(&mut self, flow: TcpFlow) {
        self.adopt_flow(flow);
    }

    /// 已关闭流（按 ID 排序）。
    pub fn finished_flows(&self) -> impl Iterator<Item = &TcpFlow> {
        self.flows
            .values()
            .filter(|flow| matches!(flow.state, packet_model::TcpFlowState::Closed(_)))
    }

    /// 按 ID 取已关闭流。
    pub fn finished_flow(&self, id: FlowId) -> Option<&TcpFlow> {
        self.flow(id)
            .filter(|flow| matches!(flow.state, packet_model::TcpFlowState::Closed(_)))
    }

    /// 按 ID 取流。
    pub fn flow(&self, id: FlowId) -> Option<&TcpFlow> {
        self.flows.get(&id)
    }

    /// 全部流（按 ID 排序）。
    pub fn flows(&self) -> impl Iterator<Item = &TcpFlow> {
        self.flows.values()
    }

    /// 流数。
    pub fn flow_count(&self) -> usize {
        self.totals.flows
    }

    /// 按真实贡献查询。同一包被重组裁成多个片段时，每条消息只返回一次。
    pub fn messages_for_packet(&self, id: PacketId) -> impl Iterator<Item = &DecodedMessage> {
        self.messages.iter().map(Arc::as_ref).filter(move |m| {
            m.source_packets.contains(id) && m.source_spans.iter().any(|s| s.packet_id == id)
        })
    }

    /// 原始包内偏移 → 消息与消息内偏移。可继续用 DecodedMessage::fields_at 查询字段。
    pub fn locate_packet_byte(&self, id: PacketId, offset: u32) -> Option<(&DecodedMessage, u32)> {
        self.messages_for_packet(id)
            .find_map(|m| Some((m, m.message_offset(id, offset)?)))
    }

    /// 追加一条解析出的消息（Phase 4 起由 pipeline 产出）。
    pub fn push_message(&mut self, msg: Arc<DecodedMessage>) {
        self.totals.messages += 1;
        if let Some(n) = self.counts.counter(msg.status) {
            *n += 1;
        }
        self.messages.push_back(msg);
        if let Retention::Window(n) = self.retention
            && self.messages.len() > n
        {
            self.messages.pop_front();
        }
    }

    /// 当前保留的消息。message_count 返回本次运行的累计消息数。
    pub fn messages(&self) -> &VecDeque<Arc<DecodedMessage>> {
        &self.messages
    }

    pub fn message_count(&self) -> usize {
        self.totals.messages
    }

    pub fn lookup_message(
        &self,
        id: packet_model::MessageId,
    ) -> Result<&Arc<DecodedMessage>, LookupError> {
        let i = index(id.0, self.totals.messages, self.messages.len())?;
        self.messages
            .get(i)
            .filter(|m| m.id == id)
            .ok_or(LookupError::NotFound)
    }

    pub fn message(&self, id: packet_model::MessageId) -> Option<&Arc<DecodedMessage>> {
        self.lookup_message(id).ok()
    }

    /// 详情缓存写回，摘要状态同步更新。历史淘汰不会抹掉已计入的异常。
    pub fn replace_message(&mut self, msg: Arc<DecodedMessage>) {
        if let Ok(i) = index(msg.id.0, self.totals.messages, self.messages.len())
            && let Some(prev) = self.messages.get_mut(i).filter(|m| m.id == msg.id)
        {
            if let Some(n) = self.counts.counter(prev.status) {
                *n -= 1;
            }
            if let Some(n) = self.counts.counter(msg.status) {
                *n += 1;
            }
            *prev = msg;
        }
    }

    /// 首包时间。
    pub fn first_timestamp(&self) -> Option<Timestamp> {
        self.first_timestamp
    }

    /// 尾包时间。
    pub fn last_timestamp(&self) -> Option<Timestamp> {
        self.last_timestamp
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packet_model::{LinkType, PacketSpan};

    fn packet(id: u64, ts: u64) -> Arc<CapturedPacket> {
        Arc::new(CapturedPacket {
            id: PacketId(id),
            timestamp: Timestamp::from_unix_micros(ts),
            interface_id: 0,
            link_type: LinkType::Ethernet,
            captured_len: 4,
            original_len: 4,
            data: Bytes::from_static(&[0x00, 0x01, 0x02, 0x03]),
        })
    }

    #[test]
    fn packets_are_indexable_and_timestamped() {
        let mut s = Session::new();
        assert_eq!(s.packet_count(), 0);
        assert!(s.first_timestamp().is_none());

        for pkt in [packet(1, 100), packet(2, 300)] {
            let layers = Arc::new(packet_decode::decode(pkt.link_type, &pkt));
            s.record_packet(pkt.clone(), pkt.id, layers);
        }
        assert_eq!(s.packet_count(), 2);
        assert_eq!(s.packet(PacketId(1)).map(|p| p.id), Some(PacketId(1)));
        assert!(s.packet(PacketId(3)).is_none()); // 越界
        // 解码结果与报文平行产出（垃圾 4 字节帧 → Truncated issue）
        assert_eq!(s.decoded_all().len(), 2);
        assert!(!s.decoded(PacketId(1)).expect("decoded").issues.is_empty());
        assert_eq!(
            s.first_timestamp().map(|t| t.as_nanos()),
            Some(Timestamp::from_unix_micros(100).as_nanos())
        );
        assert_eq!(
            s.last_timestamp().map(|t| t.as_nanos()),
            Some(Timestamp::from_unix_micros(300).as_nanos())
        );
    }

    #[test]
    fn flows_are_adopted_in_id_order() {
        use packet_model::{FlowKey, IpEndpoint};
        use std::net::{IpAddr, Ipv4Addr};

        let ep = |a: u8, p: u16| IpEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 1, 0, a)), p);
        let key = FlowKey::new(ep(1, 1000), ep(2, 80));
        let mut flow = TcpFlow::new(FlowId(1), key, ep(1, 1000), Timestamp::from_unix_micros(0));
        flow.state = packet_model::TcpFlowState::Closed(packet_model::CloseReason::Rst);
        let mut s = Session::new();
        s.adopt_flow(flow);
        assert_eq!(s.flow_count(), 1);
        assert_eq!(s.flow(FlowId(1)).map(|f| f.id), Some(FlowId(1)));
        let ids: Vec<FlowId> = s.flows().map(|f| f.id).collect();
        assert_eq!(ids, vec![FlowId(1)]);
    }

    #[test]
    fn packets_span_helpers_stay_usable() {
        let span = PacketSpan::single(PacketId(2));
        assert!(span.contains(PacketId(2)));
    }
}
