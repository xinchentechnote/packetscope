//! 每方向一个的重组缓冲区。
//!
//! Phase 1：锁定接口形状 + ISN/next_seq 记账（真实逻辑），乱序 / 重传 /
//! 重叠 / gap 的完整状态机在 Phase 3 实现（届时配齐 property 测试与
//! fuzz，见 docs/architecture.md §10）。

use bytes::Bytes;

use packet_model::{CloseReason, PacketId, Timestamp};

use crate::config::ReassemblyConfig;
use crate::events::ReassemblyEvent;

/// 单方向 TCP 流重组缓冲区。
pub struct TcpStreamBuffer {
    cfg: ReassemblyConfig,
    isn: Option<u32>,
    /// 期待的下一个序列号；`None` 表示尚未见到任何序列号基准。
    next_seq: Option<u32>,
    delivered_bytes: u64,
    closed: Option<CloseReason>,
}

impl TcpStreamBuffer {
    pub fn new(cfg: ReassemblyConfig) -> Self {
        Self {
            cfg,
            isn: None,
            next_seq: None,
            delivered_bytes: 0,
            closed: None,
        }
    }

    /// 配置。
    pub fn config(&self) -> &ReassemblyConfig {
        &self.cfg
    }

    /// 初始序列号（见到 SYN 才有；midpoint 捕获为 `None`）。
    pub fn isn(&self) -> Option<u32> {
        self.isn
    }

    /// 期待的下一个序列号。
    pub fn next_seq(&self) -> Option<u32> {
        self.next_seq
    }

    /// 已连续交付的字节数。
    pub fn delivered_bytes(&self) -> u64 {
        self.delivered_bytes
    }

    /// 关闭原因（若已关闭）。
    pub fn close_reason(&self) -> Option<CloseReason> {
        self.closed
    }

    /// 见到 SYN：记录 ISN，SYN 占用一个序列号。
    ///
    /// 已有 ISN 时（同四元组复用场景）由 `packet-flow` 负责开新流，
    /// 这里以首次观察为准。
    pub fn on_syn(&mut self, seq: u32) -> Option<ReassemblyEvent> {
        if self.isn.is_none() {
            self.isn = Some(seq);
            self.next_seq = Some(seq.wrapping_add(1));
        }
        None
    }

    /// 见到带 payload 的数据段。
    ///
    /// Phase 1 骨架：不交付、不报错；Phase 3 实现
    /// wrapping 差值分派 + 乱序 BTreeMap + 重叠裁剪（docs/architecture.md §6.1）。
    pub fn on_segment(
        &mut self,
        seq: u32,
        _payload: Bytes,
        _pkt: PacketId,
        _ts: Timestamp,
    ) -> Vec<ReassemblyEvent> {
        if self.next_seq.is_none() {
            // midpoint 捕获：以首个数据段为锚点（无 ISN 基准，
            // 流首缺失不可探测 —— 限制声明见 §6.3）
            self.next_seq = Some(seq);
        }
        Vec::new()
    }

    /// 见到 FIN。Phase 3 将实现「FIN 序列号 == next_seq 才判定完整关闭」。
    pub fn on_fin(&mut self, seq: u32) -> Vec<ReassemblyEvent> {
        let _ = seq;
        Vec::new()
    }

    /// 见到 RST：立即关闭（丢弃乱序缓冲）。
    pub fn on_rst(&mut self) -> Vec<ReassemblyEvent> {
        Vec::new()
    }

    /// 空闲超时 / 捕获结束时的清算钩子。Phase 3 实现 gap 放弃逻辑。
    pub fn on_idle_timeout(&mut self) -> Vec<ReassemblyEvent> {
        Vec::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn syn_records_isn_and_next_seq() {
        let mut buf = TcpStreamBuffer::new(ReassemblyConfig::default());
        assert_eq!(buf.isn(), None);
        assert_eq!(buf.on_syn(1000), None);
        assert_eq!(buf.isn(), Some(1000));
        assert_eq!(buf.next_seq(), Some(1001)); // SYN 消耗一个序列号

        // 重复 SYN 不改写首次基准
        buf.on_syn(9999);
        assert_eq!(buf.isn(), Some(1000));
    }

    #[test]
    fn syn_at_sequence_wraparound_is_handled() {
        let mut buf = TcpStreamBuffer::new(ReassemblyConfig::default());
        buf.on_syn(u32::MAX);
        assert_eq!(buf.next_seq(), Some(0)); // 0xFFFFFFFF + 1 → 0（回绕）
    }

    #[test]
    fn first_midstream_segment_anchors_next_seq() {
        let mut buf = TcpStreamBuffer::new(ReassemblyConfig::default());
        assert!(
            buf.on_segment(
                5000,
                Bytes::from_static(&[1, 2, 3]),
                PacketId(1),
                Timestamp::from_unix_micros(0)
            )
            .is_empty()
        );
        assert_eq!(buf.isn(), None); // midpoint：无 ISN
        assert_eq!(buf.next_seq(), Some(5000));
    }

    #[test]
    fn defaults_match_architecture_budget() {
        let cfg = ReassemblyConfig::default();
        assert_eq!(cfg.gap_timeout, Duration::from_secs(5));
        assert_eq!(cfg.pending_limit_bytes, 4 * 1024 * 1024);
        assert_eq!(cfg.mode, crate::DeliveryMode::Strict);
        assert_eq!(TcpStreamBuffer::new(cfg).delivered_bytes(), 0);
    }
}
