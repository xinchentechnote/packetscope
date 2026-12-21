//! 内核错误：聚合下游 crate 的错误并补充内核级错误。

/// packet-core 错误。
#[derive(Debug, thiserror::Error)]
pub enum CoreError {
    /// capture 层错误。
    #[error(transparent)]
    Capture(#[from] packet_capture::CaptureError),

    /// framing 层错误。
    #[error(transparent)]
    Framing(#[from] packet_framing::FramingError),

    /// DSL 层错误。
    #[error(transparent)]
    Dsl(#[from] packet_dsl::DslError),

    /// storage 层错误。
    #[error(transparent)]
    Storage(#[from] packet_storage::StorageError),

    /// 功能尚未到达对应阶段（诚实的桩，不冒充实现）。
    #[error("该功能将在 {phase} 提供")]
    NotImplemented { phase: &'static str },

    #[error("实时采集失败: {0}")]
    Live(String),
    #[error("会话缺少报文或解码结果 {0}")]
    MissingPacket(packet_model::PacketId),
    #[error("无法定位报文 {0} 中的载荷字节")]
    MissingSourceOffset(packet_model::PacketId),

    /// 配置错误。
    #[error("配置错误: {0}")]
    Config(String),
}
