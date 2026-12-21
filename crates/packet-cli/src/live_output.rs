//! 实时消息输出。单个消费者按分析顺序写出，PCAP 仍由采集线程独立保存。
use crate::args::CaptureFormat;
use anyhow::{Context, Result, bail};
use packet_core::AnalysisEngine;
use packet_model::{DecodedMessage, MessageDetail};
use std::fs::File;
use std::io::{self, Write};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};

const QUEUE_CAPACITY: usize = 256;

/// 参数已由 output_target 规范化。已存在的文件还需排除硬链接别名。
pub fn check_paths(paths: &[&Path]) -> Result<()> {
    for (index, path) in paths.iter().enumerate() {
        for other in &paths[..index] {
            if path == other
                || (path.try_exists()?
                    && other.try_exists()?
                    && same_file::is_same_file(path, other)?)
            {
                bail!(
                    "PSL、PCAP 和 JSONL 必须使用不同文件，冲突路径为 {}",
                    path.display()
                );
            }
        }
    }
    Ok(())
}

pub fn start(
    engine: &mut AnalysisEngine,
    stop: Arc<AtomicBool>,
    format: Option<CaptureFormat>,
    show_fields: bool,
    jsonl: Option<&Path>,
) -> Result<Option<JoinHandle<Result<()>>>> {
    let format = format.or(show_fields.then_some(CaptureFormat::Text));
    if format.is_none() && jsonl.is_none() {
        return Ok(None);
    }
    let file = jsonl
        .map(|path| {
            File::create(path).with_context(|| format!("创建 JSONL 文件 {}", path.display()))
        })
        .transpose()?;
    let (tx, rx) = mpsc::sync_channel(QUEUE_CAPACITY);
    let worker = thread::Builder::new()
        .name("packetscope-output".into())
        .spawn(move || {
            let result = write_messages(rx, format, show_fields, io::stdout(), file);
            if result.is_err() {
                // 即使没有后续消息，采集也能感知输出失败。
                stop.store(true, Ordering::Relaxed);
            }
            result
        })
        .context("启动实时消息输出线程")?;
    engine.set_message_sender(Some(tx));
    Ok(Some(worker))
}

fn write_messages(
    rx: mpsc::Receiver<Arc<DecodedMessage>>,
    format: Option<CaptureFormat>,
    show_fields: bool,
    mut stdout: impl Write,
    mut jsonl: Option<impl Write>,
) -> Result<()> {
    let mut buf = Vec::new();
    for msg in rx {
        buf.clear();
        if jsonl.is_some() || format == Some(CaptureFormat::Json) {
            packet_core::export::write_analysis_json(&mut buf, &msg)?;
            if let Some(file) = &mut jsonl {
                file.write_all(&buf)
                    .and_then(|()| file.flush())
                    .context("实时写入 JSONL 失败")?;
            }
        }
        if let Some(format) = format {
            if format == CaptureFormat::Text {
                buf.clear();
                write_text(&mut buf, &msg, show_fields)?;
            }
            stdout
                .write_all(&buf)
                .and_then(|()| stdout.flush())
                .context("写入标准输出失败")?;
        }
    }
    Ok(())
}

fn write_text(out: &mut dyn Write, msg: &DecodedMessage, show_fields: bool) -> Result<()> {
    write!(
        out,
        "#{} {} {} {} {} {}",
        msg.id.0,
        msg.timestamp,
        msg.protocol,
        msg.protocol_version.as_deref().unwrap_or("-"),
        msg.direction.map_or("-", |d| d.label()),
        msg.type_name.as_deref().unwrap_or("-")
    )?;
    if let Some(code) = msg.message_type {
        write!(out, " ({code})")?;
    }
    write!(out, " {} B [{}]", msg.frame_len, msg.status)?;
    if let Some(flow) = msg.flow_id {
        write!(out, " flow={}", flow.0)?;
    }
    write!(out, " packet={}", msg.source_packets.first.0)?;
    if msg.source_packets.first != msg.source_packets.last {
        write!(out, "..{}", msg.source_packets.last.0)?;
    }
    writeln!(out)?;
    match &msg.detail {
        MessageDetail::Parsed(tree) if show_fields => {
            crate::commands::write_fields(out, &tree.fields, 1)?
        }
        MessageDetail::Failed(e) => {
            writeln!(out, "  [{}] offset={} {}", e.stage, e.offset, e.message)?
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_capture::MockSource;
    use packet_fixtures::streams::{CHAT_FRAME, client_segments};
    use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp};

    fn messages() -> mpsc::Receiver<Arc<DecodedMessage>> {
        let mut engine = AnalysisEngine::new_default();
        engine
            .load_protocol(include_str!("../../../protocols/examples/chat.psl"), "test")
            .unwrap();
        engine.set_history_limit(0).unwrap();
        let (tx, rx) = mpsc::sync_channel(4);
        engine.set_message_sender(Some(tx));
        let mut source = MockSource::new(LinkType::Ethernet);
        // One split frame, one whole frame and one malformed body in the same segment.
        let tail = [&CHAT_FRAME[4..], CHAT_FRAME, b"\x06\0\0\0\x01\0"].concat();
        for (n, data) in client_segments(&[(0, &CHAT_FRAME[..4]), (4, &tail)]) {
            source.push(CapturedPacket {
                id: PacketId(n + 1),
                timestamp: Timestamp::from_unix_micros(n),
                interface_id: 0,
                link_type: LinkType::Ethernet,
                captured_len: data.len() as u32,
                original_len: data.len() as u32,
                data: data.into(),
            });
        }
        let run = packet_core::live::run_live(
            Box::new(source),
            engine,
            Arc::new(AtomicBool::new(false)),
            None,
        )
        .unwrap();
        let engine = run.join().unwrap();
        assert_eq!(engine.session().message_count(), 3);
        assert!(engine.session().messages().is_empty());
        rx
    }

    #[test]
    fn zero_history_still_outputs_every_message_and_diagnostic() {
        let (mut text, mut jsonl) = (Vec::new(), Vec::new());
        write_messages(
            messages(),
            Some(CaptureFormat::Text),
            true,
            &mut text,
            Some(&mut jsonl),
        )
        .unwrap();
        let text = String::from_utf8(text).unwrap();
        assert_eq!(text.matches("SimpleMessage (1)").count(), 3);
        assert_eq!(text.matches("json_body: \"{}\" @10+2").count(), 2);
        assert!(text.contains("[field] offset=6"));
        let rows: Vec<serde_json::Value> = String::from_utf8(jsonl)
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str(line).unwrap())
            .collect();
        assert_eq!(rows.len(), 3);
        assert_eq!(rows[0]["source_spans"].as_array().unwrap().len(), 2);
        assert_eq!(rows[1]["no"], 2);
        assert_eq!(rows[2]["status"], "failed");
        assert_eq!(rows[2]["error"]["offset"], 6);
    }

    #[test]
    fn jsonl_is_independent_of_stdout_format() {
        let mut reference = Vec::new();
        write_messages(
            messages(),
            Some(CaptureFormat::Json),
            false,
            &mut reference,
            None::<File>,
        )
        .unwrap();
        assert!(!reference.is_empty());
        for format in [None, Some(CaptureFormat::Json), Some(CaptureFormat::Text)] {
            let (mut stdout, mut file) = (Vec::new(), Vec::new());
            write_messages(messages(), format, false, &mut stdout, Some(&mut file)).unwrap();
            assert_eq!(file, reference);
            match format {
                None => assert!(stdout.is_empty()),
                Some(CaptureFormat::Json) => assert_eq!(stdout, reference),
                Some(CaptureFormat::Text) => {
                    assert!(!String::from_utf8(stdout).unwrap().contains("json_body:"))
                }
            }
        }
    }

    #[test]
    fn jsonl_flush_failure_is_reported() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
                Ok(bytes.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Err(io::Error::other("flush failed"))
            }
        }
        let err = write_messages(messages(), None, false, io::sink(), Some(Broken)).unwrap_err();
        assert!(format!("{err:#}").contains("flush failed"));
    }

    #[test]
    fn reject_overlapping_files_before_capture() {
        let dir = tempfile::tempdir().unwrap();
        let schema = dir.path().join("protocol.psl");
        let json = dir.path().join("messages.jsonl");
        let pcap = dir.path().join("wire.pcap");
        std::fs::write(&schema, "schema").unwrap();
        check_paths(&[&schema, &json, &pcap]).unwrap();
        assert!(check_paths(&[&schema, &json, &json]).is_err());
        std::fs::hard_link(&schema, &json).unwrap();
        assert!(check_paths(&[&schema, &pcap, &json]).is_err());
    }
}
