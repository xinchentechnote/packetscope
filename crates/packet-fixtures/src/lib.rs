#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-fixtures
//!
//! 测试地基：**程序化合成** PCAP 与网络帧（dev-only crate，仅测试与
//! 集成环境依赖本 crate）。
//!
//! 为什么不使用真实抓包：合成 fixture 可完全控制 TCP 场景（乱序 / 重传 /
//! 重叠 / 丢段 / 回绕 / 复用 / midpoint），既保证测试可复现，又无隐私风险。
//!
//! 实现选择：pcap writer **手写字节**而非走 libpcap savefile ——
//! 确定性输出可做字节级断言，且无 libpcap 依赖（Windows CI 也能跑）。
//! 实时抓包落盘用 libpcap savefile（Phase 5，packet-storage）。
//!
//! 状态：Phase 1 交付经典 pcap 文件写入器与以太网帧构造器；
//! IPv4 / TCP 报文构造器随 Phase 2 解码测试一起交付。

pub mod eth;
pub mod pcap;

pub use eth::{ETHERTYPE_IPV4, MAC_BROADCAST, ethernet_frame};
pub use pcap::{PcapFileWriter, build_pcap_bytes};
