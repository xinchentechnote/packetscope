//! 实时抓包源（libpcap Active 捕获，P5）。
//!
//! 设计（docs/architecture.md §9.1，ADR-1 同步模型）：
//! - **非阻塞轮询**：`setnonblock` + `next_packet()`；无包返回
//!   `Error::TimeoutExpired`（pcap crate 2.5 语义）→ 短睡眠继续，
//!   `stop` 信号在该循环内被检查（读超时方案的超时行为跨平台不确定，
//!   非阻塞轮询行为完全确定）；
//! - BPF 过滤在 Active 句柄上应用（`pcap_compile` 失败 → `InvalidFilter`）；
//! - [`LiveCaptureSource::savefile`] 打开落盘句柄（libpcap Savefile，
//!   经典 pcap 格式）；
//! - 统计 = libpcap `Stat`（received/dropped/if_dropped）+ 自维护计数。
//!
//! Windows 需 Npcap（`libpcap` feature 门控；无 SDK 构建时本模块不存在）。

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use bytes::Bytes;

use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp};

use crate::config::CaptureConfig;
use crate::error::CaptureError;
use crate::source::{CapturePoll, CaptureSource, CaptureStats};

/// 实时抓包源。
pub struct LiveCaptureSource {
    cap: pcap::Capture<pcap::Active>,
    stop: Arc<AtomicBool>,
    link_type: LinkType,
    next_id: u64,
    snaplen: u32,
    /// 累计统计（libpcap 语义：received/dropped 均为累计值）。
    stats: CaptureStats,
    /// 轮询间隔（非阻塞无包时的睡眠）。
    poll_interval: Duration,
}

impl LiveCaptureSource {
    /// 打开实时抓包。
    ///
    /// `interface` 为网卡名（`list_interfaces` 的输出）；BPF 过滤表达式
    /// 非法时返回 [`CaptureError::InvalidFilter`]；`stop` 为外部停止信号
    /// （Ctrl-C 设置）。
    pub fn open(cfg: &CaptureConfig, stop: Arc<AtomicBool>) -> Result<Self, CaptureError> {
        let name = cfg.interface.clone().ok_or_else(|| {
            CaptureError::InterfaceNotFound("未指定网卡（用 `packetscope interfaces` 查看）".into())
        })?;

        if !(1..=262_144).contains(&cfg.snaplen)
            || cfg
                .buffer_size
                .is_some_and(|n| n == 0 || n > i32::MAX as u32)
        {
            return Err(CaptureError::Libpcap(
                "snaplen 应在 1..=262144，buffer_size 应为正 i32".into(),
            ));
        }
        // 设备解析（名字匹配）
        let devices = pcap::Device::list().map_err(|e| CaptureError::Libpcap(e.to_string()))?;
        let device = devices
            .into_iter()
            .find(|d| d.name == name)
            .ok_or_else(|| CaptureError::InterfaceNotFound(name.clone()))?;

        // Inactive 配置链 → Active
        let mut inactive = pcap::Capture::from_device(device)
            .map_err(|e| CaptureError::Libpcap(e.to_string()))?
            .snaplen(cfg.snaplen as i32)
            .promisc(cfg.promiscuous)
            .timeout(cfg.read_timeout.as_millis().min(i32::MAX as u128) as i32);
        if let Some(buf) = cfg.buffer_size {
            inactive = inactive.buffer_size(buf as i32);
        }
        if cfg.immediate_mode {
            inactive = inactive.immediate_mode(true);
        }
        let mut cap = inactive
            .open()
            .map_err(|e| CaptureError::Libpcap(e.to_string()))?;

        // BPF（编译失败 = 表达式非法）
        if let Some(filter) = &cfg.filter {
            cap.filter(filter, true)
                .map_err(|e| CaptureError::InvalidFilter(format!("{filter}: {e}")))?;
        }

        // 非阻塞：轮询循环内检查 stop（行为跨平台确定）
        cap = cap
            .setnonblock()
            .map_err(|e| CaptureError::Libpcap(e.to_string()))?;

        // Linktype 是 (pub i32) 新类型（DLT 值）
        let link_type = LinkType::from_raw(cap.get_datalink().0 as u32);

        Ok(Self {
            cap,
            stop,
            link_type,
            next_id: 1,
            snaplen: cfg.snaplen,
            stats: CaptureStats::default(),
            poll_interval: Duration::from_millis(2),
        })
    }

    /// 打开落盘句柄（经典 pcap；与抓包同一 BPF 语义——已过滤的数据流）。
    pub fn savefile(&mut self, path: &std::path::Path) -> Result<pcap::Savefile, CaptureError> {
        self.cap
            .savefile(path)
            .map_err(|e| CaptureError::Io(format!("savefile {}: {e}", path.display())))
    }

    /// 外部停止信号（Ctrl-C 调用方设置同一 Arc）。
    pub fn stop_handle(&self) -> Arc<AtomicBool> {
        self.stop.clone()
    }
}

impl CaptureSource for LiveCaptureSource {
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        loop {
            match self.poll_packet()? {
                CapturePoll::Packet(pkt) => return Ok(Some(pkt)),
                CapturePoll::Idle => continue,
                CapturePoll::End => return Ok(None),
            }
        }
    }

    fn snaplen(&self) -> u32 {
        self.snaplen
    }

    fn final_stats(&mut self) -> Result<CaptureStats, CaptureError> {
        let stats = self
            .cap
            .stats()
            .map_err(|e| CaptureError::Libpcap(e.to_string()))?;
        self.stats.dropped = u64::from(stats.dropped);
        self.stats.dropped_by_interface = u64::from(stats.if_dropped);
        Ok(self.stats)
    }

    fn poll_packet(&mut self) -> Result<CapturePoll, CaptureError> {
        if self.stop.load(Ordering::Relaxed) {
            return Ok(CapturePoll::End);
        }
        match self.cap.next_packet() {
            Ok(pkt) => {
                let id = PacketId(self.next_id);
                self.next_id += 1;
                self.stats.received += 1;
                let ts = Timestamp::from_unix_parts(
                    pkt.header.ts.tv_sec.max(0) as u64,
                    u64::try_from(pkt.header.ts.tv_usec).unwrap_or(0),
                    packet_model::TimestampResolution::Micros,
                );
                Ok(CapturePoll::Packet(CapturedPacket {
                    id,
                    timestamp: ts,
                    interface_id: 0,
                    link_type: self.link_type,
                    captured_len: pkt.header.caplen,
                    original_len: pkt.header.len,
                    data: Bytes::copy_from_slice(pkt.data),
                }))
            }
            Err(pcap::Error::TimeoutExpired) => {
                std::thread::sleep(self.poll_interval);
                Ok(CapturePoll::Idle)
            }
            Err(pcap::Error::NoMorePackets) => Ok(CapturePoll::End),
            Err(e) => Err(CaptureError::Libpcap(e.to_string())),
        }
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn stats(&self) -> Result<CaptureStats, CaptureError> {
        Ok(self.stats)
    }
}
