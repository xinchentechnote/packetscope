//! 实时采集先落盘，再尝试入队。发送端关闭后分析线程排空，两个线程均由 LiveRun 回收。
use packet_capture::{CapturePoll, CaptureSource, CaptureStats};
use packet_model::CapturedPacket;
use packet_storage::PcapWriter;
use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::{AnalysisEngine, CoreError};

#[derive(Debug, Clone, Copy)]
pub struct LiveOptions {
    pub queue_capacity: usize,
    pub max_packets: Option<u64>,
    pub duration: Option<Duration>,
}

impl Default for LiveOptions {
    fn default() -> Self {
        Self {
            queue_capacity: 8192,
            max_packets: None,
            duration: None,
        }
    }
}

#[derive(Debug, Default)]
pub struct LiveCounters {
    pub delivered: AtomicU64,
    pub processed: AtomicU64,
    pub queue_dropped: AtomicU64,
    pub messages: AtomicU64,
    pub flows_closed: AtomicU64,
    pub active_flows: AtomicU64,
    pub buffered_bytes: AtomicU64,
}

#[derive(Debug, Clone, Copy)]
pub struct LiveReport {
    pub delivered: u64,
    pub processed: u64,
    pub queue_dropped: u64,
    pub stats: Option<CaptureStats>,
}

impl LiveReport {
    pub fn has_loss(&self) -> bool {
        self.queue_dropped != 0
            || self
                .stats
                .is_some_and(|s| s.dropped != 0 || s.dropped_by_interface != 0)
    }
}

pub struct LiveRun {
    capture: JoinHandle<Result<Option<CaptureStats>, CoreError>>,
    analysis: JoinHandle<Result<AnalysisEngine, CoreError>>,
    stop: Arc<AtomicBool>,
    counters: Arc<LiveCounters>,
}

impl LiveRun {
    pub fn stop(&self) {
        self.stop.store(true, Relaxed);
    }
    pub fn counters(&self) -> &LiveCounters {
        &self.counters
    }
    pub fn is_finished(&self) -> bool {
        self.capture.is_finished() || self.analysis.is_finished()
    }

    pub fn join(self) -> Result<AnalysisEngine, CoreError> {
        self.join_with_report().map(|(engine, _)| engine)
    }

    pub fn join_with_report(self) -> Result<(AnalysisEngine, LiveReport), CoreError> {
        let capture = self
            .capture
            .join()
            .unwrap_or_else(|_| Err(CoreError::Live("采集线程 panic".into())));
        let analysis = self
            .analysis
            .join()
            .unwrap_or_else(|_| Err(CoreError::Live("分析线程 panic".into())));
        let delivered = self.counters.delivered.load(Relaxed);
        let processed = self.counters.processed.load(Relaxed);
        let queue_dropped = self.counters.queue_dropped.load(Relaxed);
        let (stats, mut engine) = match (capture, analysis) {
            (Ok(stats), Ok(engine)) if processed + queue_dropped == delivered => (stats, engine),
            (capture, analysis) => {
                let mut causes = Vec::new();
                if let Err(e) = capture {
                    causes.push(e.to_string());
                }
                if let Err(e) = analysis {
                    causes.push(e.to_string());
                }
                if causes.is_empty() {
                    causes.push("采集和分析计数不一致".into());
                }
                let unprocessed = delivered.saturating_sub(processed + queue_dropped);
                return Err(CoreError::Live(format!(
                    "{} (delivered={delivered} processed={processed} qdrop={queue_dropped} unprocessed={unprocessed})",
                    causes.join(" / ")
                )));
            }
        };
        if let Some(stats) = stats {
            engine.set_final_capture_stats(stats);
        }
        Ok((
            engine,
            LiveReport {
                delivered,
                processed,
                queue_dropped,
                stats,
            },
        ))
    }
}

struct Arrival {
    at: Duration,
    packet: CapturedPacket,
}

/// 消费者出错或 panic 也必须通知仍在轮询的生产者。
struct StopOnExit(Arc<AtomicBool>);
impl Drop for StopOnExit {
    fn drop(&mut self) {
        self.0.store(true, Relaxed);
    }
}

pub fn run_live(
    source: Box<dyn CaptureSource>,
    engine: AnalysisEngine,
    stop: Arc<AtomicBool>,
    sink: Option<&std::path::Path>,
) -> Result<LiveRun, CoreError> {
    run_live_with_options(source, engine, stop, sink, LiveOptions::default())
}

pub fn run_live_with_options(
    source: Box<dyn CaptureSource>,
    engine: AnalysisEngine,
    stop: Arc<AtomicBool>,
    sink: Option<&std::path::Path>,
    options: LiveOptions,
) -> Result<LiveRun, CoreError> {
    let writer = sink
        .map(|path| {
            std::fs::File::create(path)
                .and_then(|f| PcapWriter::new(f, source.link_type(), source.snaplen()))
                .map_err(|e| CoreError::Live(format!("创建 {} 失败: {e}", path.display())))
        })
        .transpose()?;
    start(source, engine, stop, writer, options)
}

fn start<W: Write + Send + 'static>(
    source: Box<dyn CaptureSource>,
    engine: AnalysisEngine,
    stop: Arc<AtomicBool>,
    writer: Option<PcapWriter<W>>,
    options: LiveOptions,
) -> Result<LiveRun, CoreError> {
    let (tx, rx) = mpsc::sync_channel(options.queue_capacity);
    let counters = Arc::new(LiveCounters::default());
    let clock = Instant::now();
    let progress = counters.clone();
    let stop_on_exit = StopOnExit(stop.clone());
    let analysis = thread::Builder::new()
        .name("packetscope-analysis".into())
        .spawn(move || {
            let _guard = stop_on_exit;
            consume(rx, engine, &progress, clock)
        })
        .map_err(|e| CoreError::Live(format!("启动分析线程: {e}")))?;
    let progress = counters.clone();
    let cancelled = stop.clone();
    let capture = match thread::Builder::new()
        .name("packetscope-capture".into())
        .spawn(move || produce(source, tx, writer, &cancelled, &progress, options, clock))
    {
        Ok(handle) => handle,
        Err(e) => {
            let _ = analysis.join();
            return Err(CoreError::Live(format!("启动采集线程: {e}")));
        }
    };
    Ok(LiveRun {
        capture,
        analysis,
        stop,
        counters,
    })
}

fn produce<W: Write>(
    mut source: Box<dyn CaptureSource>,
    tx: mpsc::SyncSender<Arrival>,
    mut writer: Option<PcapWriter<W>>,
    stop: &AtomicBool,
    counters: &LiveCounters,
    options: LiveOptions,
    clock: Instant,
) -> Result<Option<CaptureStats>, CoreError> {
    let mut errors = Vec::new();
    while !stop.load(Relaxed)
        && options
            .max_packets
            .is_none_or(|max| counters.delivered.load(Relaxed) < max)
        && options.duration.is_none_or(|limit| clock.elapsed() < limit)
    {
        let packet = match source.poll_packet() {
            Ok(CapturePoll::Packet(pkt)) => pkt,
            Ok(CapturePoll::Idle) => continue,
            Ok(CapturePoll::End) => break,
            Err(e) => {
                errors.push(e.to_string());
                break;
            }
        };
        let at = clock.elapsed();
        counters.delivered.fetch_add(1, Relaxed);
        if let Some(w) = writer.as_mut()
            && let Err(e) = w.append_packet(&packet)
        {
            errors.push(format!("写入 pcap: {e}"));
            break;
        }
        match tx.try_send(Arrival { at, packet }) {
            Ok(()) => {}
            Err(mpsc::TrySendError::Full(_)) => {
                counters.queue_dropped.fetch_add(1, Relaxed);
            }
            Err(mpsc::TrySendError::Disconnected(_)) => {
                errors.push("分析队列已断开".into());
                break;
            }
        }
    }
    drop(tx);
    let stats = source.final_stats().ok();
    if let Some(mut w) = writer
        && let Err(e) = w.flush()
    {
        errors.push(format!("刷新 pcap: {e}"));
    }
    if errors.is_empty() {
        Ok(stats)
    } else {
        Err(CoreError::Live(errors.join(" / ")))
    }
}

fn consume(
    rx: mpsc::Receiver<Arrival>,
    mut engine: AnalysisEngine,
    counters: &LiveCounters,
    clock: Instant,
) -> Result<AnalysisEngine, CoreError> {
    let update = |engine: &AnalysisEngine| {
        let usage = engine.resource_usage();
        counters
            .active_flows
            .store(usage.active_flows as u64, Relaxed);
        counters
            .buffered_bytes
            .store(usage.buffered_bytes() as u64, Relaxed);
        counters
            .messages
            .store(engine.session().message_count() as u64, Relaxed);
        counters
            .flows_closed
            .store(engine.session().flow_count() as u64, Relaxed);
    };
    loop {
        match rx.recv_timeout(Duration::from_millis(20)) {
            Ok(arrival) => {
                engine.ingest_at(&arrival.packet, Some(arrival.at))?;
                counters.processed.fetch_add(1, Relaxed);
            }
            Err(mpsc::RecvTimeoutError::Timeout) => engine.advance_live_time(clock.elapsed())?,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
        update(&engine);
    }
    engine.finish()?;
    // 末尾清算也可能产出消息。返回引擎前关闭通道，让输出线程排空退出。
    engine.set_message_sender(None);
    update(&engine);
    Ok(engine)
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_capture::{CaptureError, MockSource};
    use packet_model::{LinkType, MessageId, PacketId, Timestamp};
    use std::collections::VecDeque;
    use std::io;

    fn packet(id: u64, data: Vec<u8>) -> CapturedPacket {
        CapturedPacket {
            id: PacketId(id),
            timestamp: Timestamp::from_unix_micros(id),
            interface_id: 0,
            link_type: LinkType::Ethernet,
            captured_len: data.len() as u32,
            original_len: data.len() as u32,
            data: data.into(),
        }
    }

    struct Gated {
        packets: VecDeque<CapturedPacket>,
        full: mpsc::Sender<()>,
        resume: mpsc::Receiver<()>,
    }

    impl CaptureSource for Gated {
        fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
            if self.packets.len() == 1 {
                self.full.send(()).unwrap();
                self.resume.recv_timeout(Duration::from_secs(3)).unwrap();
            }
            Ok(self.packets.pop_front())
        }
        fn link_type(&self) -> LinkType {
            LinkType::Ethernet
        }
        fn stats(&self) -> Result<CaptureStats, CaptureError> {
            Err(CaptureError::Libpcap("unsupported".into()))
        }
    }

    #[test]
    fn full_queue_drops_exactly_one_then_next_connection_decodes() {
        let (full, wait) = mpsc::channel();
        let (resume, gate) = mpsc::channel();
        let src = Gated {
            packets: VecDeque::from([
                packet(1, vec![1]),
                packet(2, vec![2]),
                packet(3, packet_fixtures::streams::chat().pop().unwrap().1),
            ]),
            full,
            resume: gate,
        };
        let (tx, rx) = mpsc::sync_channel(1);
        let progress = Arc::new(LiveCounters::default());
        let counters = progress.clone();
        let start = Instant::now();
        let worker = thread::spawn(move || {
            let mut output = Vec::new();
            let writer = PcapWriter::new(&mut output, LinkType::Ethernet, 256).unwrap();
            let stats = produce(
                Box::new(src),
                tx,
                Some(writer),
                &AtomicBool::new(false),
                &counters,
                LiveOptions::default(),
                start,
            )
            .unwrap();
            assert!(stats.is_none());
            output
        });
        wait.recv_timeout(Duration::from_secs(3)).unwrap();
        assert_eq!(progress.queue_dropped.load(Relaxed), 1);
        let mut engine = AnalysisEngine::new_default();
        engine
            .load_protocol(include_str!("../../../protocols/examples/chat.psl"), "test")
            .unwrap();
        // 生产者在第二个包入队失败后暂停。取走第一个包才允许投递第三个。
        let first = rx.recv_timeout(Duration::from_secs(3)).unwrap();
        engine.ingest_at(&first.packet, Some(first.at)).unwrap();
        progress.processed.fetch_add(1, Relaxed);
        resume.send(()).unwrap();
        let mut engine = consume(rx, engine, &progress, start).unwrap();
        engine.parse_message_detail(MessageId(1)).unwrap();
        let bytes = worker.join().unwrap();
        let mut file = packet_capture::PcapFileSource::new(bytes.as_slice()).unwrap();
        assert_eq!(file.snaplen(), 256);
        for i in 1..=3 {
            assert_eq!(file.next_packet().unwrap().unwrap().id, PacketId(i));
        }
        assert!(file.next_packet().unwrap().is_none());
        assert_eq!(progress.delivered.load(Relaxed), 3);
        assert_eq!(progress.processed.load(Relaxed), 2);
        let session = engine.session();
        assert_eq!(session.source_packet_id(PacketId(2)), Some(PacketId(3)));
        assert!(session.decoded(PacketId(2)).is_some());
        assert_eq!(
            session.message(MessageId(1)).unwrap().source_packets.first,
            PacketId(2)
        );
        assert_eq!(
            session.message(MessageId(1)).unwrap().status,
            packet_model::ParseStatus::Ok
        );
    }

    struct BrokenSink {
        fail_write: bool,
    }
    impl Write for BrokenSink {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_write {
                Err(io::Error::other("disk full"))
            } else {
                Ok(buf.len().min(3))
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Err(io::Error::other("flush failed"))
        }
    }

    #[test]
    fn sink_errors_survive_shutdown() {
        for (fail_write, reason) in [(true, "disk full"), (false, "flush failed")] {
            let mut source = MockSource::new(LinkType::Ethernet);
            source.push(packet(1, vec![0; 262144]));
            let writer =
                PcapWriter::new(BrokenSink { fail_write }, LinkType::Ethernet, 262144).unwrap();
            let run = start(
                Box::new(source),
                AnalysisEngine::new_default(),
                Arc::new(AtomicBool::new(false)),
                Some(writer),
                LiveOptions::default(),
            )
            .unwrap();
            let err = run.join().err().unwrap().to_string();
            assert!(err.contains(reason), "{err}");
            assert!(err.contains(if fail_write {
                "unprocessed=1"
            } else {
                "unprocessed=0"
            }));
        }
    }

    #[test]
    fn disconnected_queue_is_not_congestion() {
        let mut source = MockSource::new(LinkType::Ethernet);
        source.push(packet(1, vec![0]));
        let (tx, rx) = mpsc::sync_channel(1);
        drop(rx);
        let counters = LiveCounters::default();
        let result = produce::<Vec<u8>>(
            Box::new(source),
            tx,
            None,
            &AtomicBool::new(false),
            &counters,
            LiveOptions::default(),
            Instant::now(),
        );
        assert!(result.unwrap_err().to_string().contains("断开"));
        assert_eq!(counters.queue_dropped.load(Relaxed), 0);
    }
}
