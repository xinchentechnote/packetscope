#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-flow
//!
//! TCP 流表与生命周期编排。
//!
//! 职责边界（docs/architecture.md §3.3）：
//! - [`FlowTable`]：四元组 → 流的映射与生命周期（P1）；
//! - [`FlowEngine`]（P3）：编排层 —— 每流双方向 `TcpStreamBuffer` 的持有者，
//!   SYN 复用 / FIN / RST / 空闲驱逐 / EOF 清算，输出 [`FlowEvent`]；
//! - 字节流的正确性由 `packet-reassembly`（纯算法 crate）负责。

pub mod engine;
pub mod table;

pub use engine::{FlowEngine, FlowEvent};
pub use packet_reassembly::{ReassemblyConfig, SegmentFlagKind};
pub use table::{FlowError, FlowTable};
