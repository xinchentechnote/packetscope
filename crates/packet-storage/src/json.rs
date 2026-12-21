//! 从只读消息直接写出 JSON Lines，字段树和来源列表均按引用遍历。
//! 保持各级键顺序与旧版 serde_json::Value 的有序映射一致。

use std::io::Write;

use packet_model::{
    DecodedField, DecodedMessage, FieldStatus, FieldValue, MessageDetail, SourceSpan,
};
use serde::ser::{Serialize, SerializeMap, Serializer};

pub(crate) struct Sources<'a>(pub &'a [SourceSpan]);

impl Serialize for Sources<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        #[derive(serde::Serialize)]
        struct Source {
            length: u32,
            packet_id: u64,
            packet_offset: u32,
            stream_offset: u64,
        }
        s.collect_seq(self.0.iter().map(|span| Source {
            length: span.length,
            packet_id: span.packet_id.0,
            packet_offset: span.packet_offset,
            stream_offset: span.stream_offset,
        }))
    }
}

struct Fields<'a>(&'a [DecodedField]);

impl Serialize for Fields<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.0.iter().map(Field))
    }
}

struct Field<'a>(&'a DecodedField);

impl Serialize for Field<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let f = self.0;
        let mut obj = s.serialize_map(None)?;
        if !f.children.is_empty() {
            obj.serialize_entry("children", &Fields(&f.children))?;
        }
        obj.serialize_entry("length", &f.length)?;
        let status = match &f.status {
            FieldStatus::Ok => "ok",
            FieldStatus::Truncated => "truncated",
            FieldStatus::Invalid(reason) => {
                obj.serialize_entry("message", reason.as_str())?;
                "invalid"
            }
            FieldStatus::ChecksumMismatch => "checksum-mismatch",
        };
        obj.serialize_entry("name", f.name.as_str())?;
        obj.serialize_entry("offset", &f.offset)?;
        obj.serialize_entry("path", &f.qualified_path())?;
        obj.serialize_entry("status", status)?;
        obj.serialize_entry("value", &Value(&f.value))?;
        obj.end()
    }
}

struct Value<'a>(&'a FieldValue);

impl Serialize for Value<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            FieldValue::U8(v) => s.serialize_u8(*v),
            FieldValue::U16(v) => s.serialize_u16(*v),
            FieldValue::U32(v) => s.serialize_u32(*v),
            FieldValue::U64(v) => s.serialize_u64(*v),
            FieldValue::I8(v) => s.serialize_i8(*v),
            FieldValue::I16(v) => s.serialize_i16(*v),
            FieldValue::I32(v) => s.serialize_i32(*v),
            FieldValue::I64(v) => s.serialize_i64(*v),
            FieldValue::F32(v) => s.serialize_f64(f64::from(*v)),
            FieldValue::F64(v) => s.serialize_f64(*v),
            FieldValue::Str(v) => s.serialize_str(v),
            FieldValue::Bool(v) => s.serialize_bool(*v),
            FieldValue::Enum {
                type_name, variant, ..
            } => s.collect_str(&format_args!("{type_name}::{variant}")),
            FieldValue::Raw(_) | FieldValue::Null => s.serialize_none(),
        }
    }
}

struct Row<'a>(&'a DecodedMessage);

impl Serialize for Row<'_> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let m = self.0;
        let mut obj = s.serialize_map(None)?;
        obj.serialize_entry("direction", &m.direction.map(|d| d.label()))?;
        match &m.detail {
            MessageDetail::Parsed(tree) => obj.serialize_entry("fields", &Fields(&tree.fields))?,
            MessageDetail::Failed(e) => obj.serialize_entry(
                "error",
                &serde_json::json!({
                    "stage": e.stage.to_string(),
                    "offset": e.offset,
                    "message": e.message.as_str(),
                    "recovered": e.recovered,
                    "span": e.span,
                }),
            )?,
            MessageDetail::NotParsed => {}
        }
        obj.serialize_entry("flow_id", &m.flow_id.map(|f| f.0))?;
        obj.serialize_entry("frame_len", &m.frame_len)?;
        obj.serialize_entry("message_type", &m.message_type)?;
        obj.serialize_entry("no", &m.id.0)?;
        obj.serialize_entry("protocol", m.protocol.as_str())?;
        obj.serialize_entry("protocol_version", &m.protocol_version.as_deref())?;
        obj.serialize_entry(
            "source_packets",
            &[m.source_packets.first.0, m.source_packets.last.0],
        )?;
        obj.serialize_entry("source_spans", &Sources(&m.source_spans))?;
        obj.serialize_entry("status", &m.status.to_string())?;
        obj.serialize_entry("stream_offset", &m.stream_offset)?;
        obj.serialize_entry("timestamp", &m.timestamp.to_string())?;
        obj.serialize_entry("type_name", &m.type_name.as_deref())?;
        obj.end()
    }
}

/// 输出一行完整的分析结果。由调用方负责缓冲和刷新。
pub fn write_analysis_json(mut out: impl Write, msg: &DecodedMessage) -> std::io::Result<()> {
    serde_json::to_writer(&mut out, &Row(msg))?;
    out.write_all(b"\n")
}
