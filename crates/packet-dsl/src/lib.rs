#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-dsl
//!
//! PSL（PacketScope Schema Language）的语言层：词法 / 语法 / 校验 / IR。
//!
//! 与运行时严格解耦（docs/architecture.md §2.2、§7）：
//! - 本 crate 只产出 [`schema::ProtocolSchema`]（编译产物）；
//! - 解释执行在 `packet-parser`（消费 IR）；
//! - PSL 字段声明风格刻意贴近 PacketDSL（fin-protoc），降低迁移成本；
//!   Phase 6 另行提供 `.dsl` 导入器。
//!
//! 语法规格冻结于 `docs/psl-spec.md` V1.0（P4 实现基线）。

pub mod lexer;
pub mod parser;
pub mod schema;
pub mod validate;

pub use lexer::RESERVED;
pub use parser::{parse, parse_validated};
pub use schema::{
    BitFieldDef, ChecksumAlgo, CondExpr, CondOp, ConstraintExpr, Coverage, DispatchDef,
    DispatchEntry, DslError, EnumDef, EnumVariant, FieldDef, FieldKind, IntExpr, LenPrefixWidth,
    LenSource, PadSpec, ProtocolSchema, ScalarType, SchemaVersion, StructDef, Transport,
};
pub use validate::validate;
