//! 解析结果导出。

use packet_model::DecodedMessage;

/// 导出格式。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExportFormat {
    /// 人读文本表。
    Text,
    /// JSON Lines（每行一个对象，可被 jq / pandas 直接消费）。
    Json,
    /// CSV（字段拼平路径为列）。
    Csv,
}

impl std::fmt::Display for ExportFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Text => "text",
            Self::Json => "json",
            Self::Csv => "csv",
        };
        f.write_str(s)
    }
}

/// 存储层错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StorageError {
    /// JSON 序列化失败。
    #[error("JSON 序列化失败: {0}")]
    Json(String),
    /// 该格式将在后续阶段提供。
    #[error("{0} 格式将在后续阶段提供")]
    FormatNotReady(String),
}

/// 把一条业务消息导出为 JSON 行（列表级字段；字段树的完整序列化在 Phase 4）。
pub fn message_to_json_line(msg: &DecodedMessage) -> Result<String, StorageError> {
    let obj = serde_json::json!({
        "id": msg.id.0,
        "flow_id": msg.flow_id.map(|f| f.0),
        "direction": msg.direction.map(|d| d.label()),
        "timestamp": msg.timestamp.to_string(),
        "protocol": msg.protocol.as_str(),
        "protocol_version": msg.protocol_version.as_deref(),
        "message_type": msg.message_type,
        "type_name": msg.type_name.as_deref(),
        "status": msg.status.to_string(),
        "frame_len": msg.frame_len,
        "stream_offset": msg.stream_offset,
        "source_spans": crate::json::Sources(&msg.source_spans),
        "source_packets": {
            "first": msg.source_packets.first.0,
            "last": msg.source_packets.last.0,
        },
        "summary": msg.summary.as_str(),
    });
    serde_json::to_string(&obj).map_err(|e| StorageError::Json(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packet_model::{
        DecodedMessage, DispatchSummary, FlowId, MessageDetail, MessageId, PacketSpan, ParseStatus,
        Timestamp,
    };
    use smol_str::SmolStr;

    fn message() -> DecodedMessage {
        DecodedMessage {
            id: MessageId(9),
            flow_id: Some(FlowId(2)),
            direction: Some(packet_model::Direction::ClientToServer),
            timestamp: Timestamp::from_unix_micros(1_700_000_000_123_456),
            protocol: SmolStr::from("SSE_ORDER"),
            protocol_version: Some(SmolStr::from("v1.2.0")),
            message_type: Some(0x1001),
            type_name: Some(SmolStr::from("OrderRequest")),
            status: ParseStatus::Ok,
            frame_len: 64,
            stream_offset: 128,
            source_spans: Default::default(),
            source_packets: PacketSpan {
                first: packet_model::PacketId(3),
                last: packet_model::PacketId(5),
            },
            bytes: Bytes::from_static(&[0u8; 64]),
            summary: SmolStr::from("OrderRequest 600000 Buy 12.34"),
            detail: MessageDetail::NotParsed,
        }
    }

    #[test]
    fn json_line_is_flat_and_lossless_at_list_level() {
        let line = message_to_json_line(&message()).unwrap();
        let v: serde_json::Value = serde_json::from_str(&line).unwrap();
        assert_eq!(v["id"], 9);
        assert_eq!(v["flow_id"], 2);
        assert_eq!(v["type_name"], "OrderRequest");
        assert_eq!(v["status"], "success");
        assert_eq!(v["frame_len"], 64);
        assert_eq!(v["source_packets"]["first"], 3);
        assert_eq!(v["direction"], "C\u{2192}S");
        assert!(v["timestamp"].as_str().unwrap().starts_with("2023"));
    }

    #[test]
    fn udp_messages_have_null_flow() {
        let mut msg = message();
        msg.flow_id = None;
        msg.direction = None;
        let v: serde_json::Value =
            serde_json::from_str(&message_to_json_line(&msg).unwrap()).unwrap();
        assert!(v["flow_id"].is_null());
        assert!(v["direction"].is_null());
    }

    #[test]
    fn export_format_display() {
        assert_eq!(ExportFormat::Json.to_string(), "json");
    }

    #[test]
    fn pending_summary_is_empty_but_valid_json() {
        let mut msg = message();
        msg.type_name = None;
        msg.message_type = None;
        msg.status = ParseStatus::Pending;
        let s = DispatchSummary::pending();
        assert_eq!(s.status, ParseStatus::Pending);
        let v: serde_json::Value =
            serde_json::from_str(&message_to_json_line(&msg).unwrap()).unwrap();
        assert!(v["type_name"].is_null());
    }
}
