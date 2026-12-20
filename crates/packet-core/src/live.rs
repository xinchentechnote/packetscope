//! 实时抓包编排（P5）：capture 线程 + analysis 线程 + bounded channel。
//!
//! 线程模型（docs/architecture.md §9.1 的 P5 落地形态）：
//! - **capture 线程**：`CaptureSource::next_packet` 循环 → bounded channel
//!   `try_send`（满 = 丢帧计数，背压不阻塞采集）；落盘在同线程（顺序小 IO
//!   不阻塞主路径，拿到的是原始字节，零转换）；
//! - **analysis 线程**：消费 channel → `ingest_packet`（decode → flow →
//!   framer → Session）；处理循环内每秒更新原子进度计数器；
//! - **主线程**（CLI）：等待 stop（Ctrl-C）→ join analysis 取回 Session。
//!
//! 与架构差异记录：架构画了三线程（capture/analysis/sink），P5 落地两线程
//! —— 落盘内嵌 capture 线程避免第三个线程的关闭顺序复杂度（ADR-1）；
//! GUI 多消费者事件通道（SessionEvent）在 P7 引入。
//!
//! 退出顺序：stop → capture 源返回 None → capture 线程发 `Done(统计)` 并
//! 关闭 channel → analysis drain 到 Done 退出 → join 取回引擎。

use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::JoinHandle;

use packet_capture::{CaptureSource, CaptureStats};

use crate::engine::AnalysisEngine;
use crate::error::CoreError;

/// 采集通道容量（背压阈值：满即丢帧计数，不阻塞采集）。
const CHANNEL_CAPACITY: usize = 8192;

/// 实时进度快照（原子计数器，主线程每秒读取）。
#[derive(Debug, Default)]
pub struct LiveCounters {
    /// analysis 已处理报文数。
    pub processed: AtomicU64,
    /// 队列满导致的丢帧数。
    pub queue_dropped: AtomicU64,
    /// 消息数（若已设协议）。
    pub messages: AtomicU64,
    /// 流数（已关闭）。
    pub flows_closed: AtomicU64,
}

/// 实时运行句柄。
pub struct LiveRun {
    handle: Option<JoinHandle<Result<AnalysisEngine, CoreError>>>,
    stop: Arc<AtomicBool>,
    /// 进度计数器（主线程读取）。
    counters: Arc<LiveCounters>,
}

impl LiveRun {
    /// 请求停止（Ctrl-C 设置同一 flag）。
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    /// 进度计数器（主线程周期打印）。
    pub fn counters(&self) -> &LiveCounters {
        &self.counters
    }

    /// 等待 analysis 结束，取回引擎（Session 含全部数据与流）。
    pub fn join(mut self) -> Result<AnalysisEngine, CoreError> {
        if let Some(h) = self.handle.take() {
            h.join()
                .unwrap_or_else(|_| Err(CoreError::Config("analysis 线程 panic".into())))
        } else {
            Err(CoreError::Config("LiveRun 已被 join 过".into()))
        }
    }
}

/// 采集通道载荷。
enum ChannelItem {
    Packet(Box<packet_model::CapturedPacket>),
    /// capture 结束（`stop` 或源错误）时的最终统计。
    Done(Box<CaptureStats>),
}

/// 启动实时编排：spawn capture 线程，spawn analysis 线程，返回句柄。
///
/// `source` 由调用方构造（LiveCaptureSource / Mock）；`sink_path` 非
/// `None` 时 capture 线程写经典 pcap。
pub fn run_live(
    mut source: Box<dyn CaptureSource>,
    mut engine: AnalysisEngine,
    stop: Arc<AtomicBool>,
    sink_path: Option<&std::path::Path>,
) -> Result<LiveRun, CoreError> {
    let link_type = source.link_type();
    let sink_writer = sink_path
        .map(|p| packet_storage::PcapWriter::create(p, link_type))
        .transpose()
        .map_err(|e| CoreError::Config(e.to_string()))?;

    let (tx, rx) = mpsc::sync_channel::<ChannelItem>(CHANNEL_CAPACITY);
    let counters = Arc::new(LiveCounters::default());
    let queue_dropped = Arc::new(AtomicU64::new(0));
    let queue_dropped_capture = queue_dropped.clone();

    // ── capture 线程 ────────────────────────────────────────────────
    let stop_capture = stop.clone();
    let _capture_handle = std::thread::Builder::new()
        .name("packetscope-capture".into())
        .spawn(move || {
            let mut writer = sink_writer;
            let final_stats;
            loop {
                if stop_capture.load(Ordering::Relaxed) {
                    final_stats = source.stats().unwrap_or_default();
                    break;
                }
                match source.next_packet() {
                    Ok(Some(pkt)) => {
                        if let Some(w) = writer.as_mut() {
                            let _ = w.append(&pkt.timestamp, &pkt.data);
                        }
                        if tx.try_send(ChannelItem::Packet(Box::new(pkt))).is_err() {
                            queue_dropped_capture.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                    Ok(None) => {
                        // stop 触发的 EOF
                        final_stats = source.stats().unwrap_or_default();
                        break;
                    }
                    Err(_) => {
                        // 源错误：终止（CLI 报告；stop 仍可触发正常路径）
                        final_stats = source.stats().unwrap_or_default();
                        break;
                    }
                }
            }
            // 结束标记（最终统计）；通道满时丢弃——analysis 的 drain 循环
            // 会在 stop 后再等一小段拿 Done
            let _ = tx.send(ChannelItem::Done(Box::new(final_stats)));
        })
        .map_err(|e| CoreError::Config(format!("capture 线程创建失败: {e}")))?;

    // ── analysis 线程 ───────────────────────────────────────────────
    let counters_analysis = counters.clone();
    let stop_analysis = stop.clone();
    let analysis_handle = std::thread::Builder::new()
        .name("packetscope-analysis".into())
        .spawn(move || {
            loop {
                match rx.recv() {
                    Ok(ChannelItem::Packet(pkt)) => {
                        if let Err(e) = engine.ingest_packet(&pkt) {
                            stop_analysis.store(true, Ordering::Relaxed);
                            return Err(e);
                        }
                        counters_analysis
                            .processed
                            .store(engine.session().packet_count() as u64, Ordering::Relaxed);
                        counters_analysis
                            .messages
                            .store(engine.session().message_count() as u64, Ordering::Relaxed);
                        counters_analysis.flows_closed.store(
                            engine.session().finished_flows().count() as u64,
                            Ordering::Relaxed,
                        );
                    }
                    Ok(ChannelItem::Done(stats)) => {
                        engine.set_final_capture_stats(*stats);
                        break;
                    }
                    Err(_) => break, // capture 线程退出且通道关闭
                }
            }
            engine.finish()?;
            let _ = queue_dropped;
            Ok(engine)
        })
        .map_err(|e| CoreError::Config(format!("analysis 线程创建失败: {e}")))?;

    Ok(LiveRun {
        handle: Some(analysis_handle),
        stop,
        counters,
    })
}

impl LiveCounters {
    /// 读取队列丢帧数。
    pub fn queue_dropped(&self, shared: &Arc<AtomicU64>) -> u64 {
        shared.load(Ordering::Relaxed)
    }
}
