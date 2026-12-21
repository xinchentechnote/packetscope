#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-core
//!
//! 分析内核：把 capture → decode → flow → reassembly → framing → parser
//! 编排成统一引擎。CLI 与 GUI 共用本 crate，**UI 不含任何协议知识**
//! （docs/architecture.md §3、§9）。
//!
//! 离线与实时路径共用分析引擎。实时采集在生产者线程写盘，消费者负责分析。

pub mod config;
pub mod engine;
pub mod error;
pub mod events;
pub mod live;
pub mod session;
pub mod telemetry;

pub use config::{Config, Theme};
pub use engine::{AnalysisEngine, ResourceUsage};
pub use error::CoreError;
pub use events::{CaptureEndReason, SessionEvent};
pub use session::{HistoryCounts, LookupError, Session};

pub mod export;
mod outcome;
pub use outcome::{RunSummary, StreamIssue};
