#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-capture
//!
//! 抓包层：libpcap 封装 + 报文源抽象。
//!
//! - [`CaptureSource`] 是所有报文源的统一抽象（离线文件 / 实时网卡 / 测试 Mock），
//!   pipeline 只面向该 trait，因此 capture 与 analysis 完全解耦；
//! - `libpcap` feature（默认开启）链接系统 libpcap 提供网卡枚举与抓包能力；
//!   关闭后仅保留 [`MockSource`]（用于无 Npcap SDK 的 Windows CI 与单元测试）；
//! - 离线读取（PCAP / PCAPNG）与实时抓包在 Phase 2 / Phase 5 分别接入。

mod config;
mod error;
mod iface;
mod mock;
mod source;

pub use config::CaptureConfig;
pub use error::CaptureError;
pub use iface::{InterfaceInfo, list_interfaces};
pub use mock::MockSource;
pub use source::{CaptureSource, CaptureStats};
