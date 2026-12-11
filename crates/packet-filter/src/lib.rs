#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-filter
//!
//! 过滤模块 —— 四类过滤严格分离（docs/architecture.md §8）：
//!
//! | 类别 | 执行位置 | 说明 |
//! | --- | --- | --- |
//! | BPF Capture Filter | libpcap 内核 | 抓包前丢弃，不可逆；本 crate 不实现，仅在 capture 配置中原样传递 |
//! | Display Filter | pipeline 后置 | 包级显示过滤（ip.src / tcp.port / length / parse.status …） |
//! | TCP Stream Filter | message 域 | flow.id / direction / stream.gap |
//! | DSL Field Filter | 解析结果域 | msg_type / field.Body.Price |
//!
//! 后三者共享本 crate 的 AST 与求值器，但字段命名空间互不重叠。
//!
//! 状态：Phase 1 交付 AST / 字面量 / 求值骨架与布尔组合的完整语义；
//! Pratt 解析器与真实字段接入在 Phase 4/6 交付（设计见 §8）。

pub mod ast;
pub mod eval;
pub mod parse;

pub use ast::{CmpOp, FieldRef, FilterAst, Literal};
pub use eval::{FilterExecutable, FilterRow, eval};
pub use parse::{FilterError, parse_filter};
