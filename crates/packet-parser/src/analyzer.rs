//! Schema 驱动的协议分析器（运行时）。

use std::sync::Arc;

use packet_dsl::{ProtocolSchema, SchemaVersion, Transport};
use packet_framing::{FramedMessage, FramingError, MessageFramer};
use packet_model::{DispatchSummary, FieldTree, ParseFailure, ParseStage};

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
///
/// Phase 4 将在此持有预编译的 `FieldProgram`；Phase 1 为接口骨架。
pub struct SchemaAnalyzer {
    schema: Arc<ProtocolSchema>,
}

impl SchemaAnalyzer {
    pub fn new(schema: Arc<ProtocolSchema>) -> Self {
        Self { schema }
    }

    /// 只读访问编译产物。
    pub fn schema(&self) -> &ProtocolSchema {
        &self.schema
    }
}

impl ProtocolAnalyzer for SchemaAnalyzer {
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
        Err(FramingError::NotYetImplemented)
    }

    fn dispatch_summary(&self, _msg: &FramedMessage) -> DispatchSummary {
        DispatchSummary::pending()
    }

    fn parse_detail(&self, _msg: &FramedMessage) -> Result<FieldTree, ParseFailure> {
        Err(ParseFailure::new(
            ParseStage::Field,
            0,
            "字段解析引擎将在 Phase 4 交付",
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packet_dsl::{
        DispatchDef, DispatchEntry, FieldDef, FieldKind, ProtocolSchema, ScalarType, SchemaVersion,
        StructDef, Transport,
    };
    use packet_framing::{FramingSpec, LenWidth};
    use packet_model::{Endian, PacketSpan, ParseStatus};
    use smol_str::SmolStr;
    use std::collections::BTreeMap;

    fn schema() -> Arc<ProtocolSchema> {
        Arc::new(ProtocolSchema {
            name: SmolStr::from("CHAT"),
            version: SchemaVersion {
                major: 0,
                minor: 1,
                patch: 0,
            },
            transport: Transport::Tcp,
            framing: FramingSpec::length_prefix(0, LenWidth::U32, Endian::Little, true),
            port_hints: vec![],
            default_endian: Endian::Little,
            root: StructDef {
                name: "Chat".into(),
                fields: vec![FieldDef {
                    name: SmolStr::from("msg_type"),
                    kind: FieldKind::Scalar {
                        ft: ScalarType::U16,
                        endian: None,
                    },
                    display: packet_model::DisplayHint::Auto,
                    constraint: None,
                    when: None,
                    doc: None,
                }],
            },
            dispatch: Some(DispatchDef {
                field: SmolStr::from("msg_type"),
                default: None,
                entries: vec![DispatchEntry {
                    values: vec![1],
                    target: "SimpleMessage".into(),
                }],
            }),
            variants: BTreeMap::new(),
            enums: BTreeMap::new(),
            structs: BTreeMap::new(),
        })
    }

    fn framed() -> FramedMessage {
        FramedMessage {
            bytes: Bytes::from_static(&[0, 0, 0, 6, 1, 0, 9, 9]),
            stream_offset: 0,
            packets: PacketSpan::single(packet_model::PacketId(1)),
        }
    }

    #[test]
    fn analyzer_exposes_schema_metadata() {
        let a = SchemaAnalyzer::new(schema());
        assert_eq!(a.name(), "CHAT");
        assert_eq!(a.transport(), Transport::Tcp);
        assert_eq!(a.schema().dispatch_target(1), Some("SimpleMessage"));
    }

    #[test]
    fn phase1_stubs_are_explicit_and_non_panicking() {
        let a = SchemaAnalyzer::new(schema());
        // Phase 4 前的桩：明确的错误/待定状态，而不是错误数据
        assert!(matches!(
            a.build_framer(),
            Err(FramingError::NotYetImplemented)
        ));
        assert_eq!(a.dispatch_summary(&framed()).status, ParseStatus::Pending);
        let err = a.parse_detail(&framed()).expect_err("stub must fail");
        assert_eq!(err.stage, ParseStage::Field);
        assert!(err.message.as_str().contains("Phase 4"));
    }
}
