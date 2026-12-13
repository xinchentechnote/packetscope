#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-parser
//!
//! Schema 运行时引擎：消费 [`packet_dsl::ProtocolSchema`]，执行两阶段解析的
//! 第二阶段（docs/architecture.md §7.3）——
//!
//! 1. `dispatch_summary`：读分派字段，产出便宜的列表级摘要（[`DispatchSummary`]）；
//! 2. `parse_detail`：按变体解析完整字段树（字段偏移 / 嵌套 / 校验 / 约束）。
//!
//! 性能形态（ADR-3）：Schema 在注册时**预编译为扁平指令序列**（Phase 4 的
//! `FieldProgram`），解释器按指令顺序执行，避免逐消息遍历 IR 树。
//!
//! 状态：Phase 1 提供 trait / 注册表 / SchemaAnalyzer 骨架；指令编译与执行在
//! Phase 4 交付。

pub mod analyzer;
pub mod interpreter;
pub mod program;
pub mod registry;

pub use analyzer::{ProtocolAnalyzer, SchemaAnalyzer};
pub use interpreter::run;
pub use program::{FieldProgram, ProgramCompiler};
pub use registry::{ProtocolRegistry, RegistryError};

/// 解析器错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ParserError {
    #[error("{0}")]
    Other(String),
}
