#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-core
//!
//! 分析内核：把 capture → decode → flow → reassembly → framing → parser
//! 编排成统一引擎。CLI 与 GUI 共用本 crate，**UI 不含任何协议知识**
//! （docs/architecture.md §3、§9）。
//!
//! 状态：Phase 1 交付 Session（数据容器）、事件、引擎骨架（离线源收集）、
//! 配置与日志初始化；decode 之后的完整 pipeline 在 Phase 2 起逐段接入，
//! 实时抓包通道（三线程 + bounded channel）在 Phase 5 接入。

pub mod config;
pub mod engine;
pub mod error;
pub mod events;
pub mod live;
pub mod session;
pub mod telemetry;

pub use config::{Config, Theme};
pub use engine::AnalysisEngine;
pub use error::CoreError;
pub use events::{CaptureEndReason, SessionEvent};
pub use session::Session;

pub mod export;
mod outcome;
pub use outcome::{RunSummary, StreamIssue};
