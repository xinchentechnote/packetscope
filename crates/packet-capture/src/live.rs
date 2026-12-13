//! 实时抓包源（libpcap Active 捕获，P5）。
//!
//! 设计（docs/architecture.md §9.1，ADR-1 同步模型）：
//! - **非阻塞轮询**：`setnonblock` + `next_packet()`；无包返回
//!   `Error::NoMorePackets`（pcap crate 2.5 语义）→ 短睡眠继续，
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
use crate::source::{CaptureSource, CaptureStats};

/// 实时抓包源。
pub struct LiveCaptureSource {
    cap: pcap::Capture<pcap::Active>,
    stop: Arc<AtomicBool>,
    link_type: LinkType,
    next_id: u64,
    /// 上次快照的 libpcap 累计计数。
    last_libpcap: (u64, u64, u64),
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
            last_libpcap: (0, 0, 0),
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

    /// 刷新 libpcap 累计统计。
    fn refresh_stats(&mut self) {
        if let Ok(s) = self.cap.stats() {
            self.last_libpcap = (
                u64::from(s.received),
                u64::from(s.dropped),
                u64::from(s.if_dropped),
            );
            // received 以本源交付计数为准（BPF 过滤后 libpcap received
            // 含被过滤包；分析侧语义 = 实际处理的包数）
            self.stats.received = self.next_id - 1;
            self.stats.dropped = self.last_libpcap.1;
            self.stats.dropped_by_interface = self.last_libpcap.2;
        }
    }
}

impl CaptureSource for LiveCaptureSource {
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        // stop 检查：非阻塞轮询 + 短睡眠（读超时方案行为跨平台不确定）
        loop {
            if self.stop.load(Ordering::Relaxed) {
                self.refresh_stats();
                return Ok(None); // EOF 语义：capture 循环退出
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
                    return Ok(Some(CapturedPacket {
                        id,
                        timestamp: ts,
                        interface_id: 0,
                        link_type: self.link_type,
                        captured_len: pkt.header.caplen,
                        original_len: pkt.header.len,
                        data: Bytes::copy_from_slice(pkt.data),
                    }));
                }
                Err(pcap::Error::NoMorePackets) => {
                    // 非阻塞模式无包：睡一个轮询间隔继续
                    std::thread::sleep(self.poll_interval);
                }
                Err(e) => {
                    // 真错误：记录当前统计并继续轮询（瞬时错误不终止
                    // capture；stop 信号是唯一退出路径）
                    self.refresh_stats();
                    let _ = e;
                    std::thread::sleep(self.poll_interval);
                }
            }
        }
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn stats(&self) -> Result<CaptureStats, CaptureError> {
        Ok(self.stats)
    }
}
