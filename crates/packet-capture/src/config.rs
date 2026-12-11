//! 抓包配置。

use std::time::Duration;

/// 抓包参数（CLI / GUI 采集面板共用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CaptureConfig {
    /// 网卡名；`None` 表示由调用方选择。
    pub interface: Option<String>,
    /// BPF 抓包过滤表达式（内核态丢弃，不可逆 —— 与显示过滤严格区分）。
    pub filter: Option<String>,
    /// 每包最大捕获字节数。
    pub snaplen: u32,
    /// 混杂模式。
    pub promiscuous: bool,
    /// libpcap 缓冲区大小（字节）；`None` 使用 libpcap 默认值。
    pub buffer_size: Option<u32>,
    /// 立即模式（尽量关闭缓冲，低延迟采集）。
    pub immediate_mode: bool,
    /// 读超时：`next_packet` 在该时长内无包时返回（供 live 循环检查停止信号）。
    pub read_timeout: Duration,
}

impl Default for CaptureConfig {
    fn default() -> Self {
        Self {
            interface: None,
            filter: None,
            snaplen: 65_535,
            promiscuous: true,
            buffer_size: None,
            immediate_mode: false,
            read_timeout: Duration::from_millis(1_000),
        }
    }
}
