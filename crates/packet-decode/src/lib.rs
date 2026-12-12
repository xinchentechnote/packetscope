#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-decode
//!
//! L2-L4 解码：Ethernet / IPv4 / IPv6 / TCP / UDP，以及 RawIp / BSD loopback /
//! Linux SLL 链路类型。
//!
//! 设计原则（ADR-5）：**解码永不失败** —— 畸形或恶意输入产出「部分层 +
//! issues 清单」，绝不丢弃报文、绝不 panic（proptest 全覆盖保证）。
//! 头部截断、校验和错误、ARP / IP 分片等无法下钻的内容都以
//! [`DecodeIssue`] 数据形态上浮，供 GUI 与 CLI 展示。
//!
//! 零拷贝：全链以 [`bytes::Bytes`] 传递，payload 切片 O(1) 共享报文内存。
//!
//! Issue 分类语义（analyze 退出码判定依据）：
//! - `Truncated` / `BadChecksum` = 解析失败信号；
//! - `Unsupported` = 信息性（正常但不在下钻范围内的流量）。

pub mod decode;
pub mod ethernet;
pub mod flags;
pub mod ipv4;
pub mod ipv6;
pub mod layers;
pub mod link;
pub mod tcp;
pub mod udp;

pub use decode::decode;
pub use ethernet::decode_ethernet;
pub use flags::TcpFlags;
pub use ipv4::decode_ipv4;
pub use ipv6::decode_ipv6;
pub use layers::{
    DecodeIssue, DecodedLayers, EthernetLayer, IpLayer, IpProto, TcpLayer, TransportLayer, UdpLayer,
};
pub use link::decode_after_link;
