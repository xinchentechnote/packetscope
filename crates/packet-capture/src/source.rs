//! 报文源抽象：capture 与 analysis 解耦的边界。

use packet_model::{CapturedPacket, LinkType};

use crate::error::CaptureError;

/// 抓包统计（对应 libpcap `pcap_stat`）。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CaptureStats {
    /// libpcap 收到的报文数。
    pub received: u64,
    /// 内核丢弃数（缓冲不足）。
    pub dropped: u64,
    /// 网卡侧丢弃数（若驱动支持）。
    pub dropped_by_interface: u64,
}

/// 一次有界轮询。空闲和永久结束有不同的停止语义。
pub enum CapturePoll {
    Packet(CapturedPacket),
    Idle,
    End,
}

/// 所有报文源的统一抽象。
///
/// 采用同步 pull 模型（ADR-1，见 docs/architecture.md §9.1）：
/// libpcap 是阻塞 C API，pipeline 线性消费，无需异步运行时。
///
/// 实现方：
/// - 离线文件（Phase 2）
/// - 实时网卡（Phase 5）
/// - [`crate::MockSource`]（测试）
pub trait CaptureSource: Send {
    /// 取下一条报文；`Ok(None)` 表示流结束（EOF）。
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError>;

    /// 实时源短时无数据时返回 Idle，让调度器及时检查停止条件。
    fn poll_packet(&mut self) -> Result<CapturePoll, CaptureError> {
        Ok(match self.next_packet()? {
            Some(pkt) => CapturePoll::Packet(pkt),
            None => CapturePoll::End,
        })
    }

    fn snaplen(&self) -> u32 {
        262_144
    }

    /// 退出前刷新设备统计。设备不支持统计时由调用方保留未知值。
    fn final_stats(&mut self) -> Result<CaptureStats, CaptureError> {
        self.stats()
    }

    /// 数据链路类型（决定 Phase 2 解码器入口）。
    fn link_type(&self) -> LinkType;

    /// 抓包统计（离线源返回零值）。
    fn stats(&self) -> Result<CaptureStats, CaptureError>;
}
