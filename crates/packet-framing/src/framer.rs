//! Framer trait 与消息 / 同步原语。

use bytes::Bytes;

use packet_model::{PacketSpan, SourceSpan};
use std::sync::Arc;

/// 未提供包内偏移或输入已经是多个包的聚合时，不能推断精确来源。
pub(crate) fn source_span(
    packets: PacketSpan,
    offset: Option<u32>,
    at: u64,
    len: usize,
) -> Option<SourceSpan> {
    if packets.first != packets.last || len == 0 {
        return None;
    }
    let packet_offset = offset?;
    let length = u32::try_from(len).ok()?;
    packet_offset.checked_add(length)?;
    Some(SourceSpan {
        packet_id: packets.first,
        packet_offset,
        stream_offset: at,
        length,
    })
}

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
    /// 取最后到达的贡献包的时间，不能按时间戳大小推断包序。
    pub timestamp: Option<packet_model::Timestamp>,
    /// 帧中实际保留的原始片段，按流偏移排序。
    pub source_spans: Arc<[SourceSpan]>,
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
    fn on_data(&mut self, data: &Bytes, at: u64, span: PacketSpan, out: &mut Vec<FramedMessage>) {
        self.on_data_at(data, at, span, None, out);
    }

    /// 传入单包切片在原始报文中的起始偏移，用于反向定位。
    fn on_data_at(
        &mut self,
        data: &Bytes,
        at: u64,
        span: PacketSpan,
        origin: Option<packet_model::PacketOrigin>,
        out: &mut Vec<FramedMessage>,
    );

    /// 内建流式分帧器返回等待后续输入的有效字节和来源元数据。
    fn buffer_usage(&self) -> packet_model::BufferUsage {
        packet_model::BufferUsage::default()
    }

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
