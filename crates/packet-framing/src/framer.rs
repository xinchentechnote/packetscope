//! Framer trait 与消息 / 同步原语。

use bytes::Bytes;

use packet_model::PacketSpan;

/// 从重组流数据中框定出的完整业务消息。
#[derive(Debug, Clone, PartialEq)]
pub struct FramedMessage {
    /// 完整消息字节。跨 segment 的消息在 framing 阶段做一次性必要拷贝；
    /// 单 segment 内的消息为 `Bytes` 零拷贝切片。
    pub bytes: Bytes,
    /// 消息起点在该方向重组流中的字节偏移。
    pub stream_offset: u64,
    /// 贡献报文区间。
    pub packets: PacketSpan,
}

/// 重组流中的缺失区间（字节偏移，`from < to`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct GapSpan {
    pub from: u64,
    pub to: u64,
}

/// 重组层报告 gap 时，framer 的同步策略答复。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncAction {
    /// 继续等待（strict 模式：gap 可能被重传补上）。
    Wait,
    /// 无法证明下一帧的起点，停止该方向的解析。
    Stop,
    /// 跳到指定流偏移（放弃缺口，从下一个已知边界继续）。
    SkipTo { at: u64 },
    /// 最多向前扫描 N 字节寻找下一个合法帧边界。
    ResyncScan { max_bytes: u64 },
}

/// 未能收齐的帧。前缀不足或等待分隔符时总长度未知。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct IncompleteFrame {
    pub stream_offset: u64,
    pub received: usize,
    pub expected: Option<usize>,
}

/// 消息框定器：消费重组流数据，产出 [`FramedMessage`]。
///
/// 实现约束：
/// - 任何输入不得 panic / 不得越界（fuzz 保证）；
/// - 声称帧长超过 `FramingSpec` 上限时必须自行报错放弃，不允许无限制缓冲；
/// - `on_gap` 在 strict/abandoned 两种语义下做出正确的同步决策。
pub trait MessageFramer: Send {
    /// 推入一段连续流数据（`at` 为流偏移，`span` 为贡献报文区间），
    /// 完整消息追加到 `out`。
    fn on_data(&mut self, data: &Bytes, at: u64, span: PacketSpan, out: &mut Vec<FramedMessage>);

    /// 结束时取出残帧并清空缓存。调用两次不能重复报告。
    fn finish(&mut self) -> Option<IncompleteFrame> {
        None
    }

    /// 取出自上次调用以来，拒绝输入或重新同步时跳过的字节数。
    fn take_discarded(&mut self) -> usize {
        0
    }

    /// 查询当前残帧，供缺口处理在清空缓冲前保存诊断。
    fn incomplete(&self) -> Option<IncompleteFrame> {
        None
    }

    /// 重组层报告缺失区间时的同步决策。
    fn on_gap(&mut self, gap: GapSpan, abandoned: bool) -> ResyncAction;
}
