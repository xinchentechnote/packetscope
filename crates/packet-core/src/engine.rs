//! 分析引擎：pipeline 编排（Phase 2 起接入完整链路）。

use std::collections::BTreeMap;
use std::sync::Arc;

use packet_decode::TransportLayer;

use crate::config::Config;
use crate::error::CoreError;
use crate::session::{Session, StreamChunk};
use crate::{RunSummary, StreamIssue};
use packet_capture::CaptureSource;
use packet_flow::{FlowEngine, FlowEvent};
use packet_framing::{GapSpan, MessageFramer, ResyncAction};
use packet_model::{Direction, FlowId, IpEndpoint, MessageId};

use packet_parser::{ProtocolAnalyzer, ProtocolRegistry};
use smol_str::SmolStr;

struct StreamDecoder {
    framer: Box<dyn MessageFramer>,
    // None 表示没有可验证的后续边界，原始 chunk 仍入库。
    resume: Option<u64>,
}

/// 分析引擎。
///
/// CLI 与 GUI 的唯一入口：UI 面向本引擎 + [`Session`]，
/// 不接触 decode / reassembly / framing / parser 的内部结构。
pub struct AnalysisEngine {
    config: Config,
    registry: ProtocolRegistry,
    session: Session,
    flow_engine: FlowEngine,
    /// 当前生效的协议（`--protocol` 或端口自动绑定）。
    analyzer: Option<Arc<dyn ProtocolAnalyzer>>,
    /// 每 (flow, 方向) 一个 Framer（协议切换时重建）。
    framers: BTreeMap<(u64, usize), StreamDecoder>,
    issues: Vec<StreamIssue>,
    matched: usize,
    /// 消息 ID 分配器（Session.messages 与之一一对应）。
    next_message_id: u64,
    /// UDP per_datagram framer（无流语义，单一实例）。
    udp_framer: Option<Box<dyn MessageFramer>>,
    /// 设备统计终值。回收采集线程时写入，不可用时保留 None。
    final_capture_stats: Option<packet_capture::CaptureStats>,
}

impl AnalysisEngine {
    /// 默认配置 + 空注册表的便捷构造（CLI / 测试）。
    pub fn new_default() -> Self {
        Self::new(Config::default(), ProtocolRegistry::new())
    }

    pub fn new(config: Config, registry: ProtocolRegistry) -> Self {
        Self {
            flow_engine: config.flow_engine(),
            config,
            registry,
            session: Session::new(),
            analyzer: None,
            framers: BTreeMap::new(),
            issues: Vec::new(),
            matched: 0,
            next_message_id: 1,
            final_capture_stats: None,
            udp_framer: None,
        }
    }

    /// 设置生效协议（`--protocol`）：加载 PSL → 校验 → 编译。
    /// 协议切换会清空 Framer 缓存（新消息用新边界规则）。
    pub fn set_protocol(&mut self, analyzer: Arc<dyn ProtocolAnalyzer>) {
        self.framers.clear();
        self.udp_framer = None;
        self.matched = 0;
        self.analyzer = Some(analyzer);
    }

    /// 是否已设置生效协议。
    pub fn has_protocol(&self) -> bool {
        self.analyzer.is_some()
    }

    /// 加载并注册 PSL Schema（validate 通过才注册）。
    pub fn load_protocol(&mut self, source: &str, origin: &str) -> Result<String, CoreError> {
        let schema = packet_dsl::parse_validated(source)?;
        let name = schema.name.to_string();
        let analyzer = Arc::new(packet_parser::SchemaAnalyzer::new(Arc::new(schema)));
        analyzer.build_framer()?;
        self.registry
            .register(analyzer.clone(), origin)
            .map_err(|e| CoreError::Config(e.to_string()))?;
        self.set_protocol(analyzer);
        Ok(name)
    }

    /// 当前配置。
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 流表及重组器配置在下一次 reset_session 时生效。
    pub fn config_mut(&mut self) -> &mut Config {
        &mut self.config
    }

    /// 协议注册表。
    pub fn registry(&self) -> &ProtocolRegistry {
        &self.registry
    }

    /// 协议注册表（可变；Schema 切换入口）。
    pub fn registry_mut(&mut self) -> &mut ProtocolRegistry {
        &mut self.registry
    }

    /// 数据会话（报文 / 流 / 消息）。
    pub fn session(&self) -> &Session {
        &self.session
    }

    /// capture 统计终值（live 结束时写入）。
    pub fn set_final_capture_stats(&mut self, stats: packet_capture::CaptureStats) {
        self.final_capture_stats = Some(stats);
    }

    /// capture 统计终值。
    pub fn final_capture_stats(&self) -> Option<packet_capture::CaptureStats> {
        self.final_capture_stats
    }

    /// 数据会话（可变；测试与导入用）。
    pub fn session_mut(&mut self) -> &mut Session {
        &mut self.session
    }

    /// FramedMessage → DecodedMessage（dispatch 摘要 + 惰性详情）。
    fn push_decoded_message(
        &mut self,
        analyzer: &dyn ProtocolAnalyzer,
        stream: Option<(FlowId, Direction)>,
        msg: packet_framing::FramedMessage,
    ) {
        let summary = analyzer.dispatch_summary(&msg);
        let id = MessageId(self.next_message_id);
        self.next_message_id += 1;
        let (type_name, message_type) = (summary.type_name.clone(), summary.message_type);
        let status = summary.status;
        self.session
            .push_message(Arc::new(packet_model::DecodedMessage {
                id,
                flow_id: stream.map(|s| s.0),
                direction: stream.map(|s| s.1),
                timestamp: self
                    .session
                    .packet(msg.packets.last)
                    .map(|p| p.timestamp)
                    .unwrap_or(packet_model::Timestamp::UNIX_EPOCH),
                protocol: SmolStr::from(analyzer.name()),
                protocol_version: Some(SmolStr::from(analyzer.version().to_string().as_str())),
                message_type,
                type_name,
                status,
                frame_len: msg.bytes.len() as u32,
                stream_offset: msg.stream_offset,
                source_packets: msg.packets,
                bytes: msg.bytes,
                summary: summary.info,
                detail: packet_model::MessageDetail::NotParsed,
            }));
    }

    /// 按需解析消息详情（`decode` / GUI 选中时调用），结果缓存回 Session。
    pub fn parse_message_detail(&mut self, id: packet_model::MessageId) -> Result<(), CoreError> {
        let Some(analyzer) = self.analyzer.clone() else {
            return Err(CoreError::NotImplemented {
                phase: "设置 --protocol 后才有消息解析",
            });
        };
        let msg = self
            .session
            .message(id)
            .cloned()
            .ok_or_else(|| CoreError::Config(format!("消息 {id} 不存在")))?;
        if !matches!(msg.detail, packet_model::MessageDetail::NotParsed) {
            return Ok(());
        }
        let framed = packet_framing::FramedMessage {
            bytes: msg.bytes.clone(),
            stream_offset: msg.stream_offset,
            packets: msg.source_packets,
        };
        let detail = match analyzer.parse_detail(&framed) {
            Ok(tree) => packet_model::MessageDetail::Parsed(tree),
            Err(f) => packet_model::MessageDetail::Failed(f),
        };
        let status = match &detail {
            packet_model::MessageDetail::Parsed(tree)
                if crate::outcome::has_field_errors(&tree.fields) =>
            {
                packet_model::ParseStatus::Partial
            }
            packet_model::MessageDetail::Parsed(_) => packet_model::ParseStatus::Ok,
            packet_model::MessageDetail::Failed(_) => packet_model::ParseStatus::Failed,
            packet_model::MessageDetail::NotParsed => packet_model::ParseStatus::Pending,
        };
        let mut new_msg = (*msg).clone();
        new_msg.detail = detail;
        new_msg.status = status;
        self.session.replace_message(Arc::new(new_msg));
        Ok(())
    }

    /// 重置会话（重新分析 / 关闭文件）。
    pub fn reset_session(&mut self) {
        self.session = Session::new();
        self.flow_engine = self.config.flow_engine();
        self.framers.clear();
        self.udp_framer = None;
        self.issues.clear();
        self.matched = 0;
        self.next_message_id = 1;
        self.final_capture_stats = None;
    }

    pub fn summary(&self) -> RunSummary<'_> {
        RunSummary::new(
            &self.session,
            &self.issues,
            self.analyzer.as_ref().map(|a| a.transport()),
            self.matched,
        )
    }

    /// 离线分析：把报文源消费到 EOF。
    ///
    /// P2：收集报文 + 逐包 L2-L4 解码；P3：TCP 包驱动 FlowEngine
    /// （流生命周期 + 双向重组），数据进 `Session`；
    /// P4 起：framing → parser 逐段接入。
    pub fn run_offline(&mut self, mut source: Box<dyn CaptureSource>) -> Result<(), CoreError> {
        while let Some(pkt) = source.next_packet()? {
            self.ingest_packet(&pkt)?;
        }
        self.finish()
    }

    pub fn finish(&mut self) -> Result<(), CoreError> {
        let events = self.flow_engine.on_capture_end();
        self.handle_flow_events(events)
    }

    /// 单包入库 + pipeline（decode → flow/framer）；live/offline 共用路径。
    /// TCP 走流表 + 双向重组；UDP 走 per_datagram 直通 framer（无流语义）。
    pub fn ingest_packet(&mut self, pkt: &packet_model::CapturedPacket) -> Result<(), CoreError> {
        self.ingest_at(pkt, None)
    }

    pub fn advance_live_time(&mut self, now: std::time::Duration) -> Result<(), CoreError> {
        let events = self.flow_engine.advance_live_time(now);
        self.handle_flow_events(events)
    }

    pub fn ingest_at(
        &mut self,
        pkt: &packet_model::CapturedPacket,
        live_at: Option<std::time::Duration>,
    ) -> Result<(), CoreError> {
        if let Some(now) = live_at {
            self.advance_live_time(now)?;
        }
        let id = self.session.push_packet(Arc::new(pkt.clone()));
        let layers = self
            .session
            .decoded(id)
            .cloned()
            .ok_or(CoreError::MissingPacket(id))?;
        match (&layers.transport, &layers.ip) {
            (Some(TransportLayer::Tcp(tcp)), Some(ip)) => {
                if self
                    .analyzer
                    .as_ref()
                    .is_some_and(|a| a.transport() == packet_dsl::Transport::Tcp)
                {
                    self.matched += 1;
                }
                let src = IpEndpoint::new(ip.src, tcp.src_port);
                let dst = IpEndpoint::new(ip.dst, tcp.dst_port);
                {
                    let pkt_ref = self
                        .session
                        .packet(id)
                        .ok_or(CoreError::MissingPacket(id))?;
                    let events = self
                        .flow_engine
                        .on_tcp_packet_at(pkt_ref, tcp, src, dst, live_at);
                    self.handle_flow_events(events)?;
                }
            }
            (Some(TransportLayer::Udp(udp)), Some(_ip)) => {
                // UDP：per_datagram 协议一报文一消息（无流语义；
                // framer 无状态，单一实例复用）
                if let Some(analyzer) = self.analyzer.clone()
                    && analyzer.transport() == packet_dsl::Transport::Udp
                {
                    self.matched += 1;
                    if self.udp_framer.is_none() {
                        self.udp_framer = Some(analyzer.build_framer()?);
                    }
                    let mut messages = Vec::new();
                    if let Some(f) = self.udp_framer.as_mut() {
                        f.on_data(
                            &udp.payload,
                            0,
                            packet_model::PacketSpan::single(id),
                            &mut messages,
                        );
                    }
                    for m in messages {
                        self.push_decoded_message(analyzer.as_ref(), None, m);
                    }
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn tcp_analyzer(&self) -> Option<Arc<dyn ProtocolAnalyzer>> {
        self.analyzer
            .as_ref()
            .filter(|a| a.transport() == packet_dsl::Transport::Tcp)
            .cloned()
    }

    /// FlowEngine 事件 → Session 数据。
    fn handle_flow_events(&mut self, events: Vec<FlowEvent>) -> Result<(), CoreError> {
        for event in events {
            match event {
                FlowEvent::StreamData {
                    flow_id,
                    direction,
                    stream_offset,
                    bytes,
                    first_pkt,
                    last_pkt,
                    ..
                } => {
                    let chunk = StreamChunk {
                        stream_offset,
                        bytes: bytes.clone(),
                        packets: packet_model::PacketSpan {
                            first: first_pkt,
                            last: last_pkt,
                        },
                    };
                    let packets = chunk.packets;
                    self.session.push_stream_chunk(flow_id, direction, chunk);
                    let Some(analyzer) = self.tcp_analyzer() else {
                        continue;
                    };
                    let state = decoder(&mut self.framers, flow_id, direction, analyzer.as_ref())?;
                    let end = stream_offset + bytes.len() as u64;
                    let start = state.resume.unwrap_or(end).clamp(stream_offset, end);
                    if start > stream_offset {
                        self.issues.push(
                            StreamIssue::new(
                                flow_id,
                                direction,
                                stream_offset,
                                "unparsed",
                                format!("无完整帧边界 [{stream_offset},{start})"),
                            )
                            .through(start),
                        );
                    }
                    if start == end {
                        continue;
                    }
                    let mut messages = Vec::new();
                    state.framer.on_data(
                        &bytes.slice((start - stream_offset) as usize..),
                        start,
                        packets,
                        &mut messages,
                    );
                    let discarded = state.framer.take_discarded();
                    if discarded > 0 {
                        self.issues.push(StreamIssue::new(
                            flow_id,
                            direction,
                            start,
                            "framing_discard",
                            format!("discarded={discarded}"),
                        ));
                    }
                    for m in messages {
                        self.push_decoded_message(analyzer.as_ref(), Some((flow_id, direction)), m);
                    }
                }
                FlowEvent::Gap {
                    flow_id,
                    direction,
                    from,
                    to,
                } => {
                    let mut gap = StreamIssue::new(
                        flow_id,
                        direction,
                        from,
                        "gap",
                        format!("missing=[{from},{to})"),
                    )
                    .through(to);
                    if let Some(analyzer) = self.tcp_analyzer() {
                        let state =
                            decoder(&mut self.framers, flow_id, direction, analyzer.as_ref())?;
                        if state.resume.is_some_and(|at| at < to) {
                            if let Some(tail) = state.framer.incomplete() {
                                self.issues
                                    .push(StreamIssue::tail(flow_id, direction, tail));
                            }
                            state.resume = match state.framer.on_gap(GapSpan { from, to }, true) {
                                ResyncAction::SkipTo { at } => {
                                    gap.resume_at = Some(at);
                                    gap.reason.push_str(&format!(" resume_at={at}"));
                                    Some(at)
                                }
                                ResyncAction::ResyncScan { .. } => Some(to),
                                ResyncAction::Wait | ResyncAction::Stop => None,
                            };
                        }
                    }
                    self.issues.push(gap);
                }
                FlowEvent::Overflow {
                    flow_id,
                    direction,
                    stream_offset,
                    dropped_bytes,
                } => {
                    self.issues.push(
                        StreamIssue::new(
                            flow_id,
                            direction,
                            stream_offset,
                            "overflow",
                            format!("dropped_bytes={dropped_bytes}"),
                        )
                        .through(stream_offset + dropped_bytes),
                    );
                }
                FlowEvent::SegmentFlag {
                    flow_id,
                    direction,
                    kind: packet_flow::SegmentFlagKind::OverlapMismatch,
                    pkt,
                    stream_offset,
                } => {
                    let mut issue = StreamIssue::new(
                        flow_id,
                        direction,
                        stream_offset,
                        "overlap_mismatch",
                        format!("packet={}", pkt.0),
                    );
                    issue.packet_id = Some(pkt.0);
                    self.issues.push(issue);
                }
                FlowEvent::Closed { flow } => {
                    let flow = *flow;
                    if flow.state
                        == packet_model::TcpFlowState::Closed(packet_model::CloseReason::Evicted)
                    {
                        self.issues.push(StreamIssue::eviction(flow.id));
                    }
                    for direction in [Direction::ClientToServer, Direction::ServerToClient] {
                        if let Some(mut state) =
                            self.framers.remove(&(flow.id.0, direction.as_index()))
                            && let Some(tail) = state.framer.finish()
                        {
                            self.issues
                                .push(StreamIssue::tail(flow.id, direction, tail));
                        }
                    }
                    self.session.adopt_flow(flow.clone());
                    self.session.finish_flow(flow);
                }
                FlowEvent::SegmentFlag { .. } | FlowEvent::Anomaly { .. } => {
                    // 其他段级标记保留在流快照和计数中。
                }
            }
        }
        Ok(())
    }
}

fn decoder<'a>(
    framers: &'a mut BTreeMap<(u64, usize), StreamDecoder>,
    flow: FlowId,
    direction: Direction,
    analyzer: &dyn ProtocolAnalyzer,
) -> Result<&'a mut StreamDecoder, CoreError> {
    use std::collections::btree_map::Entry;
    Ok(match framers.entry((flow.0, direction.as_index())) {
        Entry::Occupied(e) => e.into_mut(),
        Entry::Vacant(e) => e.insert(StreamDecoder {
            framer: analyzer.build_framer()?,
            resume: Some(0),
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packet_capture::MockSource;
    use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp};

    fn packet(id: u64) -> CapturedPacket {
        CapturedPacket {
            id: PacketId(id),
            timestamp: Timestamp::from_unix_micros(id * 1_000),
            interface_id: 0,
            link_type: LinkType::Ethernet,
            captured_len: 4,
            original_len: 4,
            data: Bytes::from_static(&[0xDE, 0xAD, 0xBE, 0xEF]),
        }
    }

    #[test]
    fn offline_run_collects_packets_into_session() {
        let mut src = MockSource::new(LinkType::Ethernet);
        src.push(packet(1));
        src.push(packet(2));
        src.push(packet(3));

        let mut engine = AnalysisEngine::new(Config::default(), ProtocolRegistry::new());
        engine.run_offline(Box::new(src)).unwrap();

        assert_eq!(engine.session().packet_count(), 3);
        assert_eq!(
            engine.session().packet(PacketId(3)).map(|p| p.id),
            Some(PacketId(3))
        );
        assert!(engine.session().first_timestamp().is_some());
    }

    #[test]
    fn empty_source_is_not_an_error() {
        let mut engine = AnalysisEngine::new(Config::default(), ProtocolRegistry::new());
        engine
            .run_offline(Box::new(MockSource::new(LinkType::RawIp)))
            .unwrap();
        assert_eq!(engine.session().packet_count(), 0);
    }

    #[test]
    fn offline_run_reassembles_tcp_streams() {
        // 合成 pcap：TCP 握手 + 双向数据 → pipeline 产出流数据 + 终态快照
        use packet_capture::MockSource;
        use packet_fixtures::{tcp_over_ipv4_over_ethernet, udp_over_ipv4_over_ethernet};
        use packet_model::StreamIntegrity;

        let client = "10.0.0.1".parse().unwrap();
        let server = "10.0.0.2".parse().unwrap();
        let syn = tcp_over_ipv4_over_ethernet(client, server, 9001, 8080, 1000, 0, 0x02, b"");
        let syn_ack =
            tcp_over_ipv4_over_ethernet(server, client, 8080, 9001, 5000, 1001, 0x12, b"");
        let req =
            tcp_over_ipv4_over_ethernet(client, server, 9001, 8080, 1001, 5001, 0x18, b"GET /");
        let resp =
            tcp_over_ipv4_over_ethernet(server, client, 8080, 9001, 5001, 1006, 0x18, b"200 OK");
        let udp = udp_over_ipv4_over_ethernet(client, server, 9001, 8080, b"dgram");

        let mut src = MockSource::new(LinkType::Ethernet);
        for (i, f) in [syn, syn_ack, req, resp, udp].into_iter().enumerate() {
            src.push(CapturedPacket {
                id: PacketId(i as u64 + 1),
                timestamp: Timestamp::from_unix_micros(i as u64),
                interface_id: 0,
                link_type: LinkType::Ethernet,
                captured_len: f.len() as u32,
                original_len: f.len() as u32,
                data: Bytes::from(f),
            });
        }

        let mut engine = AnalysisEngine::new_default();
        engine.run_offline(Box::new(src)).unwrap();
        let session = engine.session();
        assert_eq!(session.packet_count(), 5);
        // 一个 TCP 流
        let flow = session.finished_flows().next().expect("flow finished");
        assert_eq!(flow.streams[0].delivered_bytes, 5, "C→S: GET /");
        assert_eq!(flow.streams[1].delivered_bytes, 6, "S→C: 200 OK");
        assert_eq!(flow.streams[0].integrity, StreamIntegrity::Complete);
        // chunk 数据可读
        let chunks = session.stream_chunks(flow.id, packet_model::Direction::ClientToServer);
        assert!(!chunks.is_empty());
        let joined: Vec<u8> = chunks
            .iter()
            .flat_map(|c| c.bytes.iter().copied())
            .collect();
        assert_eq!(&joined, b"GET /");
        // UDP 不产生流
        assert!(session.finished_flows().count() == 1);
    }

    #[test]
    fn protocol_pipeline_produces_messages() {
        use packet_capture::MockSource;
        use packet_fixtures::tcp_over_ipv4_over_ethernet;

        const CHAT: &str = include_str!("../../../protocols/examples/chat.psl");
        let client = "10.0.0.1".parse().unwrap();
        let server = "10.0.0.2".parse().unwrap();

        // CHAT 帧：u32 总长(LE) + u16 msg_type + u32 json_len + json
        let body = b"{\"x\":1}";
        let mut msg = Vec::new();
        msg.extend_from_slice(&((4 + 2 + 4 + body.len()) as u32).to_le_bytes());
        msg.extend_from_slice(&1u16.to_le_bytes());
        msg.extend_from_slice(&(body.len() as u32).to_le_bytes());
        msg.extend_from_slice(body);

        let syn = tcp_over_ipv4_over_ethernet(client, server, 9001, 8080, 1000, 0, 0x02, b"");
        let data = tcp_over_ipv4_over_ethernet(client, server, 9001, 8080, 1001, 0, 0x18, &msg);

        let mut src = MockSource::new(LinkType::Ethernet);
        for (i, f) in [syn, data].into_iter().enumerate() {
            src.push(CapturedPacket {
                id: PacketId(i as u64 + 1),
                timestamp: Timestamp::from_unix_micros(i as u64),
                interface_id: 0,
                link_type: LinkType::Ethernet,
                captured_len: f.len() as u32,
                original_len: f.len() as u32,
                data: Bytes::from(f),
            });
        }

        let mut engine = AnalysisEngine::new_default();
        let name = engine.load_protocol(CHAT, "test").unwrap();
        assert_eq!(name, "CHAT");
        engine.run_offline(Box::new(src)).unwrap();

        assert_eq!(
            engine.session().message_count(),
            1,
            "framer 应产出 1 条消息"
        );
        {
            let m = engine
                .session()
                .message(packet_model::MessageId(1))
                .expect("msg");
            assert_eq!(m.type_name.as_deref(), Some("SimpleMessage"));
            assert_eq!(m.protocol.as_str(), "CHAT");
            assert_eq!(m.frame_len, msg.len() as u32);
        }
        assert_eq!(engine.summary().pending, 1);
        assert!(engine.framers.is_empty());
        engine.finish().unwrap();
        engine.parse_message_detail(MessageId(1)).unwrap();
        assert_eq!(engine.summary().pending, 0);
        assert!(!engine.summary().has_errors());
        // 重复获取详情复用解析结果。
        engine
            .parse_message_detail(packet_model::MessageId(1))
            .unwrap();
        let session = engine.session();
        let m = session.message(packet_model::MessageId(1)).expect("msg");
        assert_eq!(m.status, packet_model::ParseStatus::Ok);
        if let packet_model::MessageDetail::Parsed(tree) = &m.detail {
            assert!(
                tree.fields.iter().any(|f| f.name == "json_body"),
                "字段树含 json_body"
            );
        } else {
            panic!("expected parsed detail");
        }
    }
}
