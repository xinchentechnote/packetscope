//! 重组器配置。

use std::time::Duration;

/// 交付策略。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeliveryMode {
    /// gap 之后的数据滞留 pending，直到补洞 / FIN / RST / gap 超时。
    /// 无洞时消息边界绝对正确（默认）。
    Strict,
    /// 快速重同步：gap 直接跳过并交付后续数据（牺牲边界正确性换取实时性）。
    ResyncFast,
}

/// 重组器配置。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReassemblyConfig {
    /// gap 放弃等待的超时（live 场景）；离线分析在 EOF 时统一清算。
    pub gap_timeout: Duration,
    /// 单方向乱序缓冲上限（字节），超限触发 `BufferOverflow` 并丢弃。
    pub pending_limit_bytes: usize,
    /// 交付策略。
    pub mode: DeliveryMode,
}

impl Default for ReassemblyConfig {
    fn default() -> Self {
        Self {
            gap_timeout: Duration::from_secs(5),
            pending_limit_bytes: 4 * 1024 * 1024,
            mode: DeliveryMode::Strict,
        }
    }
}
