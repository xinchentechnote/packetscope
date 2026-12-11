#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-flow
//!
//! TCP 流表：规范化四元组 → [`TcpFlow`] 的管理。
//!
//! 职责边界（docs/architecture.md §3.3）：
//! - 本 crate 只做「流的生命周期管理」（查找 / 创建 / 关闭 / 驱逐）；
//! - 字节流的正确性由 `packet-reassembly`（纯算法）负责；
//! - Phase 1 交付 FlowTable 的建表与查找；SYN/FIN/RST 状态机、
//!   超时驱逐与端口复用在 Phase 3 接入。

pub mod table;

pub use table::{FlowError, FlowTable};
