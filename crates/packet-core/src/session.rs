//! Session：一次分析运行的数据容器（报文 / 流 / 消息）。
//!
//! GUI 通过事件通知获知变更、通过 `&Session` 访问数据 —— 事件是
//! 「失效信号」，数据在 Session 中，避免在事件里复制大对象。

use std::collections::BTreeMap;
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
}

/// 分析会话。
pub struct Session {
    packets: Vec<Arc<CapturedPacket>>,
    /// 连续会话 ID 到采集序号（落盘记录号）的映射。
    source_ids: Vec<PacketId>,
    /// 与 `packets` 平行的解码结果（`decoded[id-1]` 对应 `packets[id-1]`）。
    decoded: Vec<Arc<DecodedLayers>>,
    /// 重组流数据：flow_id → [C→S chunks, S→C chunks]（按 offset 升序追加）。
    stream_chunks: rustc_hash::FxHashMap<FlowId, [Vec<StreamChunk>; 2]>,
    /// 已关闭流的终态快照（Follow Stream / Flows 列表数据源）。
    finished_flows: BTreeMap<FlowId, TcpFlow>,
    /// 按会话流 ID 排序的查询索引。
    flows: BTreeMap<FlowId, TcpFlow>,
    messages: Vec<Arc<DecodedMessage>>,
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
            packets: Vec::new(),
            source_ids: Vec::new(),
            decoded: Vec::new(),
            stream_chunks: rustc_hash::FxHashMap::default(),
            finished_flows: BTreeMap::new(),
            flows: BTreeMap::new(),
            messages: Vec::new(),
            first_timestamp: None,
            last_timestamp: None,
        }
    }

    /// 以入库顺序分配会话 ID。队列拥塞会使源序号不连续。
    pub fn push_packet(&mut self, mut pkt: Arc<CapturedPacket>) -> PacketId {
        self.source_ids.push(pkt.id);
        let id = PacketId(self.packets.len() as u64 + 1);
        if pkt.id != id {
            Arc::make_mut(&mut pkt).id = id;
        }
        if self.first_timestamp.is_none() {
            self.first_timestamp = Some(pkt.timestamp);
        }
        self.last_timestamp = Some(pkt.timestamp);
        let decoded = Arc::new(packet_decode::decode(pkt.link_type, &pkt));
        self.packets.push(pkt);
        self.decoded.push(decoded);
        id
    }

    pub fn source_packet_id(&self, id: PacketId) -> Option<PacketId> {
        self.source_ids
            .get(usize::try_from(id.0.checked_sub(1)?).ok()?)
            .copied()
    }

    /// 按序号取报文（O(1)）。
    pub fn packet(&self, id: PacketId) -> Option<&Arc<CapturedPacket>> {
        let idx = id.0.checked_sub(1)? as usize;
        self.packets.get(idx).filter(|p| p.id == id)
    }

    /// 按序号取解码结果（O(1)；`decode` 在 `push_packet` 时同步完成）。
    pub fn decoded(&self, id: PacketId) -> Option<&Arc<DecodedLayers>> {
        let idx = id.0.checked_sub(1)? as usize;
        self.decoded.get(idx).filter(|_| self.packet(id).is_some())
    }

    /// 全部解码结果（与 `packets` 等长）。
    pub fn decoded_all(&self) -> &[Arc<DecodedLayers>] {
        &self.decoded
    }

    /// 解析失败统计：`(truncated, bad_checksum, informational)`。
    pub fn issue_stats(&self) -> (usize, usize, usize) {
        let (mut t, mut c, mut u) = (0, 0, 0);
        for d in &self.decoded {
            for issue in &d.issues {
                match issue {
                    packet_decode::DecodeIssue::Truncated { .. } => t += 1,
                    packet_decode::DecodeIssue::BadChecksum { .. } => c += 1,
                    packet_decode::DecodeIssue::Unsupported { .. } => u += 1,
                }
            }
        }
        (t, c, u)
    }

    /// 全部报文（GUI 虚拟化列表的数据源）。
    pub fn packets(&self) -> &[Arc<CapturedPacket>] {
        &self.packets
    }

    /// 报文数。
    pub fn packet_count(&self) -> usize {
        self.packets.len()
    }

    /// 追加一个重组 chunk（pipeline 在 FlowEvent::StreamData 时调用）。
    pub fn push_stream_chunk(&mut self, flow_id: FlowId, direction: Direction, chunk: StreamChunk) {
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
        self.flows.insert(flow.id, flow);
    }

    /// 记录关闭流的终态快照。
    pub fn finish_flow(&mut self, flow: TcpFlow) {
        self.finished_flows.insert(flow.id, flow);
    }

    /// 已关闭流（按 ID 排序）。
    pub fn finished_flows(&self) -> impl Iterator<Item = &TcpFlow> {
        self.finished_flows.values()
    }

    /// 按 ID 取已关闭流。
    pub fn finished_flow(&self, id: FlowId) -> Option<&TcpFlow> {
        self.finished_flows.get(&id)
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
        self.flows.len()
    }

    /// 追加一条解析出的消息（Phase 4 起由 pipeline 产出）。
    pub fn push_message(&mut self, msg: Arc<DecodedMessage>) {
        self.messages.push(msg);
    }

    /// 全部消息。
    pub fn messages(&self) -> &[Arc<DecodedMessage>] {
        &self.messages
    }

    /// 消息数。
    pub fn message_count(&self) -> usize {
        self.messages.len()
    }

    /// 按序号取消息（O(1)，ID 从 1 连续）。
    pub fn message(&self, id: packet_model::MessageId) -> Option<&Arc<DecodedMessage>> {
        let idx = id.0.checked_sub(1)? as usize;
        self.messages.get(idx).filter(|m| m.id == id)
    }

    /// 替换一条消息（详情缓存写回；整 Arc 替换避免共享可变）。
    pub fn replace_message(&mut self, msg: Arc<DecodedMessage>) {
        let idx = msg
            .id
            .0
            .checked_sub(1)
            .and_then(|v| usize::try_from(v).ok());
        if let Some(idx) = idx
            && self.messages.get(idx).is_some_and(|m| m.id == msg.id)
        {
            self.messages[idx] = msg;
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

        s.push_packet(packet(1, 100));
        s.push_packet(packet(2, 300));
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
