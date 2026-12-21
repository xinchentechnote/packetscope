//! 分阶段计时，仅用于 scripts/check-streaming.py 生成的完整、单方向 CHAT 数据。
//! 先收集重组结果，再单独分帧、解字段。不要将它当作实际 CLI 的端到端耗时。
use packet_core::AnalysisEngine;
use packet_model::{Direction, PacketOrigin};
use packet_parser::{ProtocolAnalyzer, SchemaAnalyzer};
use std::{error::Error, hint::black_box, path::Path, sync::Arc, time::Instant};

fn main() -> Result<(), Box<dyn Error>> {
    let input = std::env::args_os().nth(1).ok_or("missing pcap")?;
    let mut source = packet_capture::open_offline(Path::new(&input))?;
    let mut engine = AnalysisEngine::new_default();
    let analyzer = SchemaAnalyzer::new(Arc::new(packet_dsl::parse_validated(include_str!(
        "../../../protocols/examples/chat.psl"
    ))?));

    let start = Instant::now();
    while let Some(pkt) = source.next_packet()? {
        engine.ingest_packet(&pkt)?;
    }
    let ingest = start.elapsed();
    let start = Instant::now();
    engine.finish()?;
    let eof = start.elapsed();
    if engine.summary().has_errors() {
        return Err("expected complete synthetic capture".into());
    }

    let session = engine.session();
    let mut frames = Vec::new();
    let start = Instant::now();
    for flow in session.finished_flows() {
        let mut framer = analyzer.build_framer()?;
        for chunk in session.stream_chunks(flow.id, Direction::ClientToServer) {
            let pkt = session
                .packet(chunk.packets.first)
                .ok_or("missing packet")?;
            framer.on_data_at(
                &chunk.bytes,
                chunk.stream_offset,
                chunk.packets,
                Some(PacketOrigin {
                    offset: chunk.packet_offset,
                    timestamp: pkt.timestamp,
                }),
                &mut frames,
            );
        }
        if framer.finish().is_some() || framer.take_discarded() > 0 {
            return Err("unexpected framing loss".into());
        }
    }
    let framing = start.elapsed();
    let start = Instant::now();
    for frame in &frames {
        black_box(analyzer.dispatch_summary(frame));
        black_box(
            analyzer
                .parse_detail(frame)
                .map_err(|_| "invalid CHAT message")?,
        );
    }
    let parsing = start.elapsed();
    println!(
        "{},{},{},{},{}",
        frames.len(),
        ingest.as_micros(),
        framing.as_micros(),
        parsing.as_micros(),
        eof.as_micros()
    );
    Ok(())
}
