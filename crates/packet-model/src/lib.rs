#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-model
//!
//! PacketScope 的共享数据模型：所有 crate 之间流转的统一词汇表。
//!
//! 设计约束（见 `docs/architecture.md` §4）：
//! - 本 crate 不依赖任何工作区成员，只依赖 `bytes` / `smol_str`；
//! - 报文与字段的原始字节统一使用 [`bytes::Bytes`]（Arc-backed、slice 零拷贝），
//!   保证 GUI 展示、解析与导出共享同一份内存；
//! - 每个解析出的字段都携带字节偏移与长度，这是「Protocol Tree ↔ Hex Dump
//!   双向联动」的基础；
//! - 解析状态显式建模（[`ParseStatus`] / [`FieldStatus`]），错误是数据而不是异常。

pub mod field;
pub mod flow;
pub mod ids;
pub mod link;
pub mod message;
pub mod net;
pub mod packet;
pub mod time;

pub use field::{DecodedField, DisplayHint, Endian, FieldStatus, FieldValue};
pub use flow::{
    CloseReason, FlowAnomaly, GapRange, StreamIntegrity, StreamStats, TcpFlow, TcpFlowState,
    TcpStream,
};
pub use ids::{FlowId, MessageId, PacketId};
pub use link::LinkType;
pub use message::{
    DecodedMessage, DispatchSummary, FieldTree, MessageDetail, ParseFailure, ParseStage,
    ParseStatus,
};
pub use net::{Direction, FlowKey, IpEndpoint};
pub use packet::{BufferUsage, CapturedPacket, PacketOrigin, PacketSpan, SourceSpan};
pub use time::{CivilTime, Timestamp, TimestampResolution};
