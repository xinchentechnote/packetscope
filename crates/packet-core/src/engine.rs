//! 分析引擎：pipeline 编排（Phase 2 起接入完整链路）。

use std::sync::Arc;

use packet_decode::TransportLayer;

use crate::config::Config;
use crate::error::CoreError;
use crate::session::{Session, StreamChunk};
use packet_capture::CaptureSource;
use packet_flow::{FlowEngine, FlowEvent};
use packet_model::IpEndpoint;
use packet_parser::ProtocolRegistry;

/// 分析引擎。
///
/// CLI 与 GUI 的唯一入口：UI 面向本引擎 + [`Session`]，
/// 不接触 decode / reassembly / framing / parser 的内部结构。
pub struct AnalysisEngine {
    config: Config,
    registry: ProtocolRegistry,
    session: Session,
    flow_engine: FlowEngine,
}

impl AnalysisEngine {
    /// 默认配置 + 空注册表的便捷构造（CLI / 测试）。
    pub fn new_default() -> Self {
        Self::new(Config::default(), ProtocolRegistry::new())
    }

    pub fn new(config: Config, registry: ProtocolRegistry) -> Self {
        Self {
            config,
            registry,
            session: Session::new(),
            flow_engine: FlowEngine::default(),
        }
    }

    /// 当前配置。
    pub fn config(&self) -> &Config {
        &self.config
    }

    /// 配置可变引用（GUI 设置面板）。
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

    /// 数据会话（可变；测试与导入用）。
    pub fn session_mut(&mut self) -> &mut Session {
        &mut self.session
    }

    /// 重置会话（重新分析 / 关闭文件）。
    pub fn reset_session(&mut self) {
        self.session = Session::new();
    }

    /// 离线分析：把报文源消费到 EOF。
    ///
    /// P2：收集报文 + 逐包 L2-L4 解码；P3：TCP 包驱动 FlowEngine
    /// （流生命周期 + 双向重组），数据进 `Session`；
    /// P4 起：framing → parser 逐段接入。
    pub fn run_offline(&mut self, mut source: Box<dyn CaptureSource>) -> Result<(), CoreError> {
        while let Some(pkt) = source.next_packet()? {
            let id = pkt.id;
            let link_type = pkt.link_type;
            self.session.push_packet(Arc::new(pkt));
            let layers = self.session.decoded(id).cloned().unwrap_or_default();
            if let Some(TransportLayer::Tcp(tcp)) = &layers.transport
                && let Some(ip) = &layers.ip
            {
                let src = IpEndpoint::new(ip.src, tcp.src_port);
                let dst = IpEndpoint::new(ip.dst, tcp.dst_port);
                // push_packet 后 pkt 已入库；用会话内共享引用驱动引擎
                if let Some(pkt_ref) = self.session.packet(id) {
                    let events = self.flow_engine.on_tcp_packet(pkt_ref, tcp, src, dst);
                    self.handle_flow_events(events);
                }
            }
            let _ = link_type;
        }
        let events = self.flow_engine.on_capture_end();
        self.handle_flow_events(events);
        Ok(())
    }

    /// FlowEngine 事件 → Session 数据。
    fn handle_flow_events(&mut self, events: Vec<FlowEvent>) {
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
                    self.session.push_stream_chunk(
                        flow_id,
                        direction,
                        StreamChunk {
                            stream_offset,
                            bytes,
                            packets: packet_model::PacketSpan {
                                first: first_pkt,
                                last: last_pkt,
                            },
                        },
                    );
                }
                FlowEvent::Closed { flow } => {
                    let flow = *flow;
                    self.session.adopt_flow(flow.clone());
                    self.session.finish_flow(flow);
                }
                FlowEvent::SegmentFlag { .. } | FlowEvent::Anomaly { .. } => {
                    // P6 GUI 消费段级标注；快照统计已随 Closed 事件入 Session
                }
            }
        }
    }

    /// 实时抓包（三线程模型 + bounded channel，docs/architecture.md §9.1）。
    pub fn start_live(&mut self, _source: Box<dyn CaptureSource>) -> Result<(), CoreError> {
        Err(CoreError::NotImplemented {
            phase: "Phase 5（实时抓包）",
        })
    }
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
    fn live_capture_stub_is_honest() {
        let mut engine = AnalysisEngine::new(Config::default(), ProtocolRegistry::new());
        let err = engine
            .start_live(Box::new(MockSource::new(LinkType::Ethernet)))
            .unwrap_err();
        assert!(err.to_string().contains("Phase 5"));
    }
}
