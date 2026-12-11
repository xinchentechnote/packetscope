#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-dsl
//!
//! PSL（PacketScope Schema Language）的语言层：词法 / 语法 / 校验 / IR。
//!
//! 与运行时严格解耦（docs/architecture.md §2.2、§7）：
//! - 本 crate 只产出 [`schema::ProtocolSchema`]（编译产物）；
//! - 解释执行在 `packet-parser`（消费 IR）；
//! - PSL 字段声明风格刻意贴近 PacketDSL（fin-protoc），降低迁移成本；
//!   Phase 7 另行提供 `.dsl` 导入器。
//!
//! 状态：Phase 1 交付 IR 类型与错误模型；词法分析器 / 递归下降解析器 /
//! 校验器在 Phase 4 交付。

pub mod schema;

pub use schema::{
    ChecksumAlgo, ConstraintExpr, Coverage, DispatchDef, DispatchEntry, DslError, EnumDef,
    EnumVariant, FieldDef, FieldKind, LenSource, PadSpec, ProtocolSchema, ScalarType,
    SchemaVersion, StructDef, Transport,
};
