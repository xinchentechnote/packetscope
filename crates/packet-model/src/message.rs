//! 业务消息模型：Framing 产物与解析结果。

use bytes::Bytes;
use smol_str::SmolStr;

use crate::field::DecodedField;
use crate::ids::{FlowId, MessageId};
use crate::net::Direction;
use crate::packet::PacketSpan;
use crate::time::Timestamp;

/// 解析状态（列表列「Parse Status」直接消费，必须便宜）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseStatus {
    /// 尚未解析（惰性策略下，未被选中的消息停留在该状态）。
    Pending,
    /// 解析成功。
    Ok,
    /// 部分成功：存在字段级错误（截断/校验不匹配等），但拿到了字段树。
    Partial,
    /// 解析失败（无字段树）。
    Failed,
}

impl std::fmt::Display for ParseStatus {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Pending => "pending",
            Self::Ok => "success",
            Self::Partial => "partial",
            Self::Failed => "failed",
        };
        f.write_str(s)
    }
}

/// 解析失败的阶段定位。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ParseStage {
    /// Framing 阶段（消息边界识别）。
    Framing,
    /// Dispatch 阶段（消息类型分派）。
    Dispatch,
    /// 字段解析阶段。
    Field,
    /// 校验和阶段。
    Checksum,
}

impl std::fmt::Display for ParseStage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Framing => "framing",
            Self::Dispatch => "dispatch",
            Self::Field => "field",
            Self::Checksum => "checksum",
        };
        f.write_str(s)
    }
}

/// 一条业务消息解析失败的详情。携带字节偏移供 GUI 跳转 Hex 视图。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParseFailure {
    /// 失败阶段。
    pub stage: ParseStage,
    /// 相对消息起点的字节偏移。
    pub offset: u32,
    /// 人可读的失败原因。
    pub message: SmolStr,
    /// 关联字节范围 `(start, end)`（不含 end），可缺省。
    pub span: Option<(u32, u32)>,
    /// 是否已尽力恢复（例如跳过坏字段继续解析兄弟字段）。
    pub recovered: bool,
}

impl ParseFailure {
    pub fn new(stage: ParseStage, offset: u32, message: impl Into<SmolStr>) -> Self {
        Self {
            stage,
            offset,
            message: message.into(),
            span: None,
            recovered: false,
        }
    }
}

/// 字段树：消息的完整解析结果（惰性解析 + 缓存，见 docs/architecture.md §7.4）。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct FieldTree {
    /// 顶层字段（嵌套结构通过 [`DecodedField::children`] 表达）。
    pub fields: Vec<DecodedField>,
}

/// Dispatch 阶段产出的轻量摘要：Packet List 只需要这些便宜信息，
/// 完整字段树按需解析。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchSummary {
    /// 消息类型名（如 `OrderRequest`）。
    pub type_name: Option<SmolStr>,
    /// 消息类型编号的原始值（分派字段值）。
    pub message_type: Option<u64>,
    /// 列表 Info 列文本。
    pub info: SmolStr,
    /// 分派阶段即能得出的解析状态。
    pub status: ParseStatus,
}

impl DispatchSummary {
    /// Phase 4 之前的占位摘要。
    pub fn pending() -> Self {
        Self {
            type_name: None,
            message_type: None,
            info: SmolStr::from(""),
            status: ParseStatus::Pending,
        }
    }
}

/// 消息详情：惰性解析的三态。
#[derive(Debug, Clone, PartialEq)]
pub enum MessageDetail {
    /// 尚未解析。
    NotParsed,
    /// 已解析，持有字段树。
    Parsed(FieldTree),
    /// 解析失败。
    Failed(ParseFailure),
}

/// 一条从 TCP 字节流（或 UDP 数据报）框定出的完整业务消息。
#[derive(Debug, Clone)]
pub struct DecodedMessage {
    pub id: MessageId,
    /// 所属 TCP 流；UDP 报文为 `None`。
    pub flow_id: Option<FlowId>,
    /// 流方向；UDP 报文为 `None`。
    pub direction: Option<Direction>,
    /// 完成该消息的最后一个 segment 的到达时间。
    pub timestamp: Timestamp,
    /// 协议名（Schema 名）。
    pub protocol: SmolStr,
    /// 协议版本（Schema 声明）。
    pub protocol_version: Option<SmolStr>,
    /// 分派字段原始值。
    pub message_type: Option<u64>,
    /// 分派出的消息类型名。
    pub type_name: Option<SmolStr>,
    /// 解析状态。
    pub status: ParseStatus,
    /// 消息完整长度。
    pub frame_len: u32,
    /// 在该方向重组流中的字节偏移 —— TCP Stream View 定位消息的坐标。
    pub stream_offset: u64,
    /// 贡献报文区间 —— 反向跳转 Packet List 的坐标。
    pub source_packets: PacketSpan,
    /// 消息完整字节（跨 segment 的消息在 framing 阶段做一次性必要拷贝）。
    pub bytes: Bytes,
    /// 列表级摘要文本（Info 列）。
    pub summary: SmolStr,
    /// 惰性解析的消息详情。
    pub detail: MessageDetail,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_status_and_stage_display() {
        assert_eq!(ParseStatus::Ok.to_string(), "success");
        assert_eq!(ParseStatus::Failed.to_string(), "failed");
        assert_eq!(ParseStage::Field.to_string(), "field");
    }

    #[test]
    fn pending_summary_is_neutral() {
        let s = DispatchSummary::pending();
        assert_eq!(s.status, ParseStatus::Pending);
        assert!(s.type_name.is_none());
        assert!(s.info.is_empty());
    }

    #[test]
    fn failure_carries_offset_for_hex_jump() {
        let f = ParseFailure::new(ParseStage::Checksum, 33, "crc mismatch");
        assert_eq!(f.offset, 33);
        assert_eq!(f.stage, ParseStage::Checksum);
        assert!(!f.recovered);
        assert!(f.span.is_none());
    }
}
