#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-decode
//!
//! L2-L4 解码：Ethernet / IPv4 / IPv6 / TCP / UDP。
//!
//! 设计原则（ADR-5）：**解码永不失败** —— 畸形或恶意输入产出「部分层 +
//! issues 清单」，绝不丢弃报文、绝不 panic。完整字段截断、校验和错误
//! 都以 [`DecodeIssue`] 数据形态上浮，供 GUI 与 CLI 展示。
//!
//! 状态：Phase 1 提供结果类型；`decode()` 入口与各层实现在 Phase 2 交付。

pub mod flags;
pub mod layers;

pub use flags::TcpFlags;
pub use layers::{
    DecodeIssue, DecodedLayers, IpLayer, IpProto, TcpLayer, TransportLayer, UdpLayer,
};
