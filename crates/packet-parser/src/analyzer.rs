//! Schema 驱动的协议分析器（运行时，P4 全量实现）。
//!
//! [`SchemaAnalyzer`] 组装：Schema 编译（FieldProgram 缓存）→ dispatch 摘要
//! （便宜路径）→ 惰性字段解析 → Framer 工厂。CLI 与 GUI 共用本类型；
//! UI 不实现任何解析逻辑（docs/architecture.md §3）。

use std::collections::BTreeMap;
use std::sync::Arc;

use packet_dsl::{ProtocolSchema, SchemaVersion, Transport};
use packet_framing::{FramedMessage, FramingError, MessageFramer, build_framer};
use packet_model::{DispatchSummary, Endian, FieldTree, ParseFailure, ParseStatus};
use smol_str::SmolStr;

use crate::interpreter::run;
use crate::program::{DispatchInfo, FieldProgram, ProgramCompiler};

/// 协议分析器运行时（CLI 与 GUI 共用；UI 不实现任何解析逻辑）。
///
/// 实现方：[`SchemaAnalyzer`]（PSL Schema 驱动）；
/// 未来：fin-protoc 导入产物 / 测试用固定解析器。
pub trait ProtocolAnalyzer: Send + Sync {
    /// 协议名（唯一）。
    fn name(&self) -> &str;

    /// Schema 版本。
    fn version(&self) -> &SchemaVersion;

    /// 传输层。
    fn transport(&self) -> Transport;

    /// 为一条（方向的）流建造 Framer。
    fn build_framer(&self) -> Result<Box<dyn MessageFramer>, FramingError>;

    /// 列表级摘要：只读分派字段，产出 Packet List 所需的便宜信息。
    fn dispatch_summary(&self, msg: &FramedMessage) -> DispatchSummary;

    /// 完整字段树解析（惰性：仅在选中 / 导出 / 过滤需要时调用）。
    fn parse_detail(&self, msg: &FramedMessage) -> Result<FieldTree, ParseFailure>;
}

/// 由编译好的 [`ProtocolSchema`] 驱动的分析器。
pub struct SchemaAnalyzer {
    schema: Arc<ProtocolSchema>,
    header_program: FieldProgram,
    variant_programs: BTreeMap<String, FieldProgram>,
    dispatch_info: Option<DispatchInfo>,
    /// framing 前缀保留字节数（length_prefix 的 offset+width；其他 framing 为 0）。
    /// 帧布局 = [前缀][header][变体] —— 前缀不属于 header（psl-spec §4）。
    prefix_len: u32,
}

impl SchemaAnalyzer {
    pub fn new(schema: Arc<ProtocolSchema>) -> Self {
        let mut compiler = ProgramCompiler::new(&schema);
        let mut programs = compiler.compile_all();
        let header_program = programs
            .remove("<header>")
            .unwrap_or(FieldProgram { insts: Vec::new() });
        let dispatch_info = DispatchInfo::from_schema(&schema);
        // 前缀保留字节：length_prefix framing 的 offset + width
        let prefix_len = match &schema.framing {
            packet_framing::FramingSpec::LengthPrefix {
                offset, len_bytes, ..
            } => *offset + u32::from(len_bytes.bytes()),
            _ => 0,
        };
        Self {
            variant_programs: programs,
            schema,
            header_program,
            dispatch_info,
            prefix_len,
        }
    }

    /// 只读访问编译产物。
    pub fn schema(&self) -> &ProtocolSchema {
        &self.schema
    }
}

impl crate::analyzer::ProtocolAnalyzer for SchemaAnalyzer {
    fn name(&self) -> &str {
        self.schema.name.as_str()
    }

    fn version(&self) -> &SchemaVersion {
        &self.schema.version
    }

    fn transport(&self) -> Transport {
        self.schema.transport
    }

    fn build_framer(&self) -> Result<Box<dyn MessageFramer>, FramingError> {
        // HeaderCalc 特判：字段求值需要 header 静态布局（schema.root 提供），
        // 通用工厂拿不到 schema —— 在此按静态宽度累积构造布局表。
        if let packet_framing::FramingSpec::HeaderCalc {
            header_len,
            expr,
            max_len,
        } = &self.schema.framing
        {
            let mut offset = 0u32;
            let mut fields = Vec::new();
            for f in &self.schema.root.fields {
                if let Some((ft, endian)) = packet_dsl::validate::integer_field(&self.schema, f) {
                    fields.push((
                        f.name.to_string(),
                        offset,
                        ft.width(),
                        endian == Endian::Big,
                    ));
                }
                offset = packet_dsl::validate::static_field_len(&self.schema, f)
                    .and_then(|width| offset.checked_add(width))
                    .ok_or_else(|| {
                        FramingError::Unsupported(format!("header.{} 缺少静态布局", f.name))
                    })?;
            }
            return Ok(Box::new(packet_framing::HeaderCalcFramer::new(
                *header_len,
                expr.clone(),
                *max_len,
                fields,
            )));
        }
        build_framer(&self.schema.framing)
    }

    fn dispatch_summary(&self, msg: &FramedMessage) -> DispatchSummary {
        let Some(info) = &self.dispatch_info else {
            // 无 dispatch：单形态协议
            let name = self.schema.variants.keys().next().cloned();
            return DispatchSummary {
                type_name: name.map(SmolStr::from),
                message_type: None,
                info: SmolStr::from(""),
                status: ParseStatus::Pending,
            };
        };
        let start = self.prefix_len as usize + info.offset as usize;
        let width = usize::from(info.base.width());
        if msg.bytes.len() < start + width {
            return DispatchSummary {
                type_name: None,
                message_type: None,
                info: SmolStr::from("头部截断"),
                status: ParseStatus::Failed,
            };
        }
        let raw = &msg.bytes[start..start + width];
        let value = read_u64(info.base, raw, info.endian);
        let target = self
            .schema
            .dispatch_target(value)
            .map(SmolStr::from)
            .unwrap_or_else(|| {
                if self
                    .schema
                    .dispatch
                    .as_ref()
                    .is_some_and(|d| d.default.is_some())
                {
                    SmolStr::from(
                        self.schema
                            .dispatch
                            .as_ref()
                            .and_then(|d| d.default.clone())
                            .unwrap_or_default()
                            .as_str(),
                    )
                } else {
                    SmolStr::from("Unknown")
                }
            });
        DispatchSummary {
            type_name: Some(target.clone()),
            message_type: Some(value),
            info: SmolStr::from(target.as_str()),
            status: ParseStatus::Pending,
        }
    }

    fn parse_detail(&self, msg: &FramedMessage) -> Result<FieldTree, ParseFailure> {
        let enums = &self.schema.enums;
        // header（含 dispatch 字段；起点 = 前缀保留字节之后）
        let (header_tree, end, scalars) = run(
            &self.header_program,
            &msg.bytes,
            self.prefix_len,
            &BTreeMap::new(),
            enums,
        )?;
        // 变体（从 header 之后）
        let type_name = self
            .dispatch_summary(msg)
            .type_name
            .unwrap_or_else(|| SmolStr::from("Unknown"));
        let variant_program = self.variant_programs.get(type_name.as_str()).or_else(|| {
            // default raw：仅 header + 原始 payload 字段
            self.schema
                .dispatch
                .as_ref()
                .and_then(|d| d.default.as_ref())
                .and_then(|t| self.variant_programs.get(t.as_str()))
        });
        let mut fields = header_tree.fields;
        if let Some(vp) = variant_program {
            let (vtree, _end, _scalars) = run(vp, &msg.bytes, end, &scalars, enums)?;
            fields.extend(vtree.fields);
        } else if type_name == "Unknown" {
            // D5 内建 raw：payload 整体作为原始字段
            let payload_len = msg.bytes.len().saturating_sub(end as usize);
            fields.push(packet_model::DecodedField {
                name: SmolStr::from("payload"),
                path: vec![SmolStr::from("payload")],
                value: packet_model::FieldValue::Raw(msg.bytes.slice(end as usize..)),
                offset: end,
                length: payload_len as u32,
                endian: None,
                status: packet_model::FieldStatus::Ok,
                raw: msg.bytes.slice(end as usize..),
                display: packet_model::DisplayHint::Hex,
                children: Vec::new(),
            });
        }
        Ok(FieldTree { fields })
    }
}

fn read_u64(base: packet_dsl::ScalarType, raw: &[u8], endian: Endian) -> u64 {
    use packet_dsl::ScalarType;
    match base {
        ScalarType::U8 | ScalarType::I8 | ScalarType::Char => u64::from(raw[0]),
        ScalarType::U16 | ScalarType::I16 => match endian {
            Endian::Big => u64::from(u16::from_be_bytes([raw[0], raw[1]])),
            Endian::Little => u64::from(u16::from_le_bytes([raw[0], raw[1]])),
        },
        ScalarType::U32 | ScalarType::I32 => match endian {
            Endian::Big => u64::from(u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]])),
            Endian::Little => u64::from(u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]])),
        },
        ScalarType::U64 | ScalarType::I64 => match endian {
            Endian::Big => u64::from_be_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
            Endian::Little => u64::from_le_bytes([
                raw[0], raw[1], raw[2], raw[3], raw[4], raw[5], raw[6], raw[7],
            ]),
        },
        _ => 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packet_dsl::parse;
    use packet_model::{PacketId, PacketSpan};

    const CHAT: &str = include_str!("../../../protocols/examples/chat.psl");

    fn chat_analyzer() -> SchemaAnalyzer {
        let schema = Arc::new(parse(CHAT).expect("chat.psl"));
        SchemaAnalyzer::new(schema)
    }

    /// 合成一条 CHAT 消息：u32 总长(=12) + u16 msg_type(=1) + u32 json_len(=4) + "abcd"
    fn chat_frame() -> Bytes {
        let mut b = Vec::new();
        b.extend_from_slice(&12u32.to_le_bytes());
        b.extend_from_slice(&1u16.to_le_bytes());
        b.extend_from_slice(&4u32.to_le_bytes());
        b.extend_from_slice(b"abcd");
        Bytes::from(b)
    }

    fn framed(bytes: Bytes) -> FramedMessage {
        FramedMessage {
            bytes,
            stream_offset: 0,
            packets: PacketSpan::single(PacketId(1)),
            timestamp: None,
            source_spans: Default::default(),
        }
    }

    #[test]
    fn dispatch_summary_resolves_type() {
        let a = chat_analyzer();
        let s = a.dispatch_summary(&framed(chat_frame()));
        assert_eq!(s.type_name.as_deref(), Some("SimpleMessage"));
        assert_eq!(s.message_type, Some(1));
    }

    #[test]
    fn parse_detail_produces_offset_annotated_tree() {
        let a = chat_analyzer();
        let tree = a.parse_detail(&framed(chat_frame())).expect("parse");
        // header: msg_type @4 len2
        let msg_type = &tree.fields[0];
        assert_eq!(msg_type.name, "msg_type");
        assert_eq!(msg_type.offset, 4);
        assert_eq!(msg_type.length, 2);
        assert_eq!(msg_type.value, packet_model::FieldValue::U16(1));
        // 合成前缀字段 json_body_len @6 len4（规格 D3）
        let prefix = &tree.fields[1];
        assert_eq!(prefix.name, "json_body_len");
        assert_eq!(prefix.offset, 6);
        assert_eq!(prefix.length, 4);
        assert_eq!(prefix.value, packet_model::FieldValue::U32(4));
        // json_body @10 len4
        let body = &tree.fields[2];
        assert_eq!(body.name, "json_body");
        assert_eq!(body.offset, 10);
        assert_eq!(body.length, 4);
        assert_eq!(body.value, packet_model::FieldValue::Str("abcd".into()));
        // 全部字段落在帧内（offset+len ⊆ frame_len —— 属性测试守卫）
        for f in &tree.fields {
            assert!(
                u64::from(f.offset) + u64::from(f.length) <= u64::from(chat_frame().len() as u32)
            );
        }
    }

    #[test]
    fn truncated_frame_yields_parse_failure_with_offset() {
        let a = chat_analyzer();
        let bytes = Bytes::from(vec![12, 0, 0, 0, 1, 0]); // 头部截断
        let err = a.parse_detail(&framed(bytes)).expect_err("must fail");
        assert_eq!(err.stage, packet_model::ParseStage::Field);
        assert_eq!(err.offset, 6);
        assert!(!err.recovered);
    }

    #[test]
    fn dotted_references_do_not_leak_between_structs_or_shadow_the_header() {
        let src="protocol T v1.0.0 { transport tcp; framing fixed { len 6; }
            header { u8 n; } struct Size {u8 n;}
            message M { Size first; Size second; string txt : len(first.n), when(second.n == 3); string end : len(n); }
        }";
        let analyzer = SchemaAnalyzer::new(Arc::new(packet_dsl::parse_validated(src).unwrap()));
        let tree = analyzer
            .parse_detail(&framed(Bytes::from_static(b"\x01\x02\x03abc")))
            .unwrap();
        assert_eq!(tree.fields[3].value.as_str(), Some("ab"));
        assert_eq!(tree.fields[4].value.as_str(), Some("c"));
    }

    #[test]
    fn absent_conditional_length_is_a_field_failure() {
        let src = "protocol T v1.0.0 { transport tcp; framing fixed { len 1; }
            message M { u8 flag; u8 n : when(flag == 1); string txt : len(n); }
        }";
        let analyzer = SchemaAnalyzer::new(Arc::new(packet_dsl::parse_validated(src).unwrap()));
        let err = analyzer
            .parse_detail(&framed(Bytes::from_static(b"\0")))
            .unwrap_err();
        assert_eq!(err.offset, 1);
        assert!(err.message.contains("txt"));
    }

    #[test]
    fn dispatch_handles_wide_static_offsets_and_local_endian() {
        let src = "protocol T v1.0.0 { transport tcp; endian big; framing fixed { len 302; }
            header { skip 300; u16 kind : endian(little); }
            dispatch kind { 258 => Data; } message Data {}
        }";
        let analyzer = SchemaAnalyzer::new(Arc::new(packet_dsl::parse_validated(src).unwrap()));
        let mut bytes = vec![0; 300];
        bytes.extend_from_slice(&[2, 1]);
        let summary = analyzer.dispatch_summary(&framed(bytes.into()));
        assert_eq!(summary.message_type, Some(258));
        assert_eq!(summary.type_name.as_deref(), Some("Data"));
    }

    #[test]
    fn checksum_storage_width_is_independent_of_algorithm() {
        let src = "protocol T v1.0.0 { transport tcp; endian big; framing fixed { len 7; }
            message M { u16 data; checksum u8 parity : xor; checksum u32 sum : add; }
        }";
        let analyzer = SchemaAnalyzer::new(Arc::new(packet_dsl::parse_validated(src).unwrap()));
        let tree = analyzer
            .parse_detail(&framed(Bytes::from_static(&[255, 1, 254, 0, 0, 1, 254])))
            .unwrap();
        assert_eq!(tree.fields[1].length, 1);
        assert_eq!(tree.fields[2].offset, 3);
        assert_eq!(tree.fields[2].length, 4);
        assert!(
            tree.fields
                .iter()
                .all(|f| f.status == packet_model::FieldStatus::Ok)
        );
    }

    #[test]
    fn invalid_checksum_range_retains_diagnostic() {
        let src = "protocol T v1.0.0 { transport tcp; framing fixed { len 2; }
            message M { checksum u16 sum : add, over(5); }
        }";
        let analyzer = SchemaAnalyzer::new(Arc::new(packet_dsl::parse_validated(src).unwrap()));
        let tree = analyzer
            .parse_detail(&framed(Bytes::from_static(b"\0\0")))
            .unwrap();
        assert!(matches!(
            tree.fields[0].status,
            packet_model::FieldStatus::Invalid(_)
        ));
    }

    #[test]
    fn framer_builds_from_framing_spec() {
        let a = chat_analyzer();
        assert!(a.build_framer().is_ok());
    }
}
