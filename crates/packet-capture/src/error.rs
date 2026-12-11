//! 抓包错误类型。

/// capture 层错误。
#[derive(Debug, Clone, thiserror::Error)]
pub enum CaptureError {
    /// libpcap 返回错误。
    #[error("libpcap 错误: {0}")]
    Libpcap(String),
    /// 当前构建未启用 libpcap 支持。
    #[error("当前构建未启用 libpcap 支持（Windows 需安装 Npcap SDK 后启用 default feature）")]
    LibpcapUnavailable,
    /// 指定网卡不存在。
    #[error("网卡不存在: {0}")]
    InterfaceNotFound(String),
    /// BPF 过滤表达式非法。
    #[error("BPF 过滤表达式非法: {0}")]
    InvalidFilter(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn errors_render_messages() {
        let e = CaptureError::InterfaceNotFound("en9".into());
        assert!(e.to_string().contains("en9"));
        let e = CaptureError::LibpcapUnavailable;
        assert!(e.to_string().contains("Npcap"));
    }
}
