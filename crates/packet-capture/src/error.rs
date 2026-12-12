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
    /// 抓包文件格式非法 / 无法识别（含文件中途损坏）。
    #[error("文件格式错误: {0}")]
    InvalidFileFormat(String),
    /// 读取文件失败。
    #[error("读取失败: {0}")]
    Io(String),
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
        let e = CaptureError::InvalidFileFormat("bad magic".into());
        assert!(e.to_string().contains("bad magic"));
        let e = CaptureError::Io("eof".into());
        assert!(e.to_string().contains("eof"));
    }
}
