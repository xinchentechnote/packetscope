#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-reassembly
//!
//! TCP 流重组器（每方向一个 [`TcpStreamBuffer`]）。
//!
//! 纯算法 crate：只依赖 `packet-model` 的数据类型，不依赖 `packet-flow`，
//! 输入 segment / 事件输出 [`ReassemblyEvent`]，因此可以独立进行
//! property-based 测试与 fuzz。
//!
//! 交付策略（ADR-6，docs/architecture.md §6.1）：
//! - **strict**：gap 之后的数据滞留乱序缓冲，直到补洞 / FIN / RST / gap 超时；
//!   保证无洞时消息边界绝对正确；
//! - gap 超时后放弃（`GapAbandoned`），后续 pending 数据按序交付，
//!   流完整性标记为 [`StreamIntegrity::Missing`]。
//!
//! 状态：Phase 1 提供序列号数学（[`seq_delta`]，已完整测试）、配置与事件类型、
//! 缓冲区骨架；乱序/重传/重叠的完整状态机在 Phase 3 交付
//! （见 docs/architecture.md §6 与 docs/tcp-reassembly.md 计划）。

pub mod buffer;
pub mod config;
pub mod events;
pub mod seq;

pub use buffer::TcpStreamBuffer;
pub use config::{DeliveryMode, ReassemblyConfig};
pub use events::{ReassemblyEvent, SegmentFlagKind};
pub use packet_model::GapRange;
pub use seq::seq_delta;
