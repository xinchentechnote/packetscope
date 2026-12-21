#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-storage
//!
//! 结果落地：JSON / CSV 导出、PCAP 保存（Phase 5 的 savefile）、
//! Session 序列化。
//!
//! V1 刻意不引入数据库（ADR-8）：内存 Session + pcap 文件已覆盖需求。
//!
//! 状态：Phase 1 交付消息级 JSON 行导出；CSV、libpcap savefile、
//! 字段树完整序列化分别在 Phase 2/5 交付。

pub mod export;
mod json;
pub use json::write_analysis_json;
pub mod pcap_writer;

pub use export::{ExportFormat, StorageError, message_to_json_line};
pub use pcap_writer::PcapWriter;
