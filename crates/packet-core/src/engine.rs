//! 分析引擎：pipeline 编排（Phase 2 起接入完整链路）。

use std::sync::Arc;

use crate::config::Config;
use crate::error::CoreError;
use crate::session::Session;
use packet_capture::CaptureSource;
use packet_parser::ProtocolRegistry;

/// 分析引擎。
///
/// CLI 与 GUI 的唯一入口：UI 面向本引擎 + [`Session`]，
/// 不接触 decode / reassembly / framing / parser 的内部结构。
pub struct AnalysisEngine {
    config: Config,
    registry: ProtocolRegistry,
    session: Session,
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
    /// P2：收集报文 + 逐包 L2-L4 解码（`Session::push_packet` 内完成）；
    /// P3 起：flow → reassembly → framing → parser 逐段接入。
    pub fn run_offline(&mut self, mut source: Box<dyn CaptureSource>) -> Result<(), CoreError> {
        while let Some(pkt) = source.next_packet()? {
            self.session.push_packet(Arc::new(pkt));
        }
        Ok(())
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
    fn live_capture_stub_is_honest() {
        let mut engine = AnalysisEngine::new(Config::default(), ProtocolRegistry::new());
        let err = engine
            .start_live(Box::new(MockSource::new(LinkType::Ethernet)))
            .unwrap_err();
        assert!(err.to_string().contains("Phase 5"));
    }
}
