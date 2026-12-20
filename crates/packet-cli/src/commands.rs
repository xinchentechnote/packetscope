//! 命令分发。
//!
//! 退出码契约（自动化友好，docs/architecture.md §11）：
//! - `0` 正常完成且无解析失败；
//! - `2` 完成但存在解析失败（truncated / bad checksum）；
//! - 非零（anyhow 报告）= 系统错误（文件缺失、格式非法等）——由 main 统一映射 `1`。
//!
//! P1 起即可用的命令：`interfaces`；P2 新增：`analyze` / `decode`；
//! 其余命令以明确的阶段提示失败 —— 桩就是桩，不产出伪装数据。

use anyhow::{Context, Result, bail};
use std::{
    io::{BufWriter, Write},
    path::{Path, PathBuf},
};

use crate::args::{Cli, Command};

/// 退出码：解析失败（truncated / checksum）。
pub const EXIT_PARSE_FAILURES: u8 = 2;

/// 运行命令；返回建议退出码。
pub fn run(cli: Cli) -> Result<u8> {
    match cli.command {
        Command::Interfaces => {
            list_interfaces()?;
            Ok(0)
        }
        Command::Analyze(args) => analyze(args),
        Command::Decode(args) => decode(args),
        Command::Capture(args) => capture(args),
        Command::Stream(args) => stream(args),
        Command::Validate(args) => validate_schema(&args.schema),
        Command::Protocols(args) => protocols(args),
        Command::Replay(_) => bail!("`replay` 将在 Phase 6 提供：按捕获时序回放与速度控制"),
    }
}

#[cfg(not(feature = "libpcap"))]
fn capture(_args: crate::args::CaptureArgs) -> Result<u8> {
    bail!("当前构建未启用 libpcap（Windows 需安装 Npcap SDK 后以 default feature 构建）");
}

#[cfg(feature = "libpcap")]
fn capture(args: crate::args::CaptureArgs) -> Result<u8> {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Instant;

    let iface = args.interface.clone().ok_or_else(|| {
        anyhow::anyhow!("必须指定网卡（-i en0 或 `packetscope interfaces` 查看）")
    })?;

    // 协议（可选）
    let mut engine = packet_core::AnalysisEngine::new_default();
    if let Some(protocol) = &args.protocol {
        let path = locate_schema(protocol)?;
        load_schema(&mut engine, &path)?;
    }

    // Ctrl-C → stop 信号
    let stop = Arc::new(AtomicBool::new(false));
    {
        let stop = stop.clone();
        ctrlc::set_handler(move || {
            stop.store(true, Ordering::Relaxed);
        })
        .map_err(|e| anyhow::anyhow!("Ctrl-C 处理器安装失败: {e}"))?;
    }

    let cfg = packet_capture::CaptureConfig {
        interface: Some(iface.clone()),
        filter: args.filter.clone(),
        snaplen: args.snaplen.unwrap_or(65_535),
        promiscuous: true,
        buffer_size: args.buffer_size,
        immediate_mode: true,
        read_timeout: std::time::Duration::from_secs(1),
    };
    let source = packet_capture::LiveCaptureSource::open(&cfg, stop.clone())
        .map_err(|e| anyhow::anyhow!("{e}"))?;
    eprintln!(
        "抓包 {} (filter: {}) —— Ctrl-C 停止",
        iface,
        args.filter.as_deref().unwrap_or("无 BPF")
    );

    // 落盘
    let sink = args.output.clone();

    // duration 到达即设 stop（max-packets 由结束统计判断）
    if let Some(d) = args.duration {
        let stop_limits = stop.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            loop {
                if stop_limits.load(Ordering::Relaxed) {
                    break;
                }
                if start.elapsed().as_secs() >= d {
                    stop_limits.store(true, Ordering::Relaxed);
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(200));
            }
        });
    }

    let run = packet_core::live::run_live(Box::new(source), engine, stop.clone(), sink.as_deref())?;

    // 主线程：周期打印进度（每秒），stop 后 join
    let counters = run.counters();
    let started = Instant::now();
    loop {
        if stop.load(Ordering::Relaxed) {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(500));
        if started.elapsed().as_secs() >= 1 {
            eprintln!(
                "[{:>4}s] packets={} flows={} messages={} qdrop={}",
                started.elapsed().as_secs(),
                counters.processed.load(Ordering::Relaxed),
                counters.flows_closed.load(Ordering::Relaxed),
                counters.messages.load(Ordering::Relaxed),
                counters.queue_dropped.load(Ordering::Relaxed),
            );
        }
    }

    let engine = run.join()?;
    let stats = engine.final_capture_stats();
    let session = engine.session();
    eprintln!();
    eprintln!("=== 抓包结束 ===");
    eprintln!(
        "处理 {} 包 / {} 流 / {} 消息；libpcap 丢包 {}（内核）+ {}（网卡）",
        session.packet_count(),
        session.finished_flows().count(),
        session.message_count(),
        stats.map(|s| s.dropped).unwrap_or(0),
        stats.map(|s| s.dropped_by_interface).unwrap_or(0),
    );
    if let Some(out) = &sink {
        eprintln!("已保存 {}", out.display());
    }
    Ok(0)
}

fn stream(args: crate::args::StreamArgs) -> Result<u8> {
    use packet_core::session::StreamChunk;
    use packet_model::{Direction, StreamIntegrity};

    let mut engine = packet_core::AnalysisEngine::new_default();
    let source = packet_capture::open_offline(&args.input)?;
    engine.run_offline(source)?;
    let session = engine.session();

    let flow_id = packet_model::FlowId(args.flow_id);
    let Some(flow) = session
        .finished_flow(flow_id)
        .or_else(|| session.flow(flow_id))
    else {
        let total = session.finished_flows().count() + session.flows().count();
        bail!(
            "流 {} 不存在（该文件共 {} 条流；用 `analyze` 查看 Flow 列）",
            args.flow_id,
            total
        );
    };

    let directions: &[Direction] = match args.direction {
        Some(crate::args::StreamDirection::Client) => &[Direction::ClientToServer],
        Some(crate::args::StreamDirection::Server) => &[Direction::ServerToClient],
        None => &[Direction::ClientToServer, Direction::ServerToClient],
    };

    match args.format {
        crate::args::StreamFormat::Json => {
            for dir in directions {
                let chunks = session.stream_chunks(flow_id, *dir);
                for c in chunks {
                    println!(
                        "{{\"flow\":{},\"dir\":\"{}\",\"offset\":{},\"len\":{},\"packets\":\"{}\"}}",
                        flow_id.0,
                        dir.label(),
                        c.stream_offset,
                        c.bytes.len(),
                        c.packets
                    );
                }
            }
        }
        crate::args::StreamFormat::Raw | crate::args::StreamFormat::Ascii => {
            for dir in directions {
                let chunks = session.stream_chunks(flow_id, *dir);
                if chunks.is_empty() && args.direction.is_none() {
                    continue;
                }
                println!(
                    "===== {} ({} bytes) =====",
                    dir.label(),
                    chunks.iter().map(|c| c.bytes.len()).sum::<usize>()
                );
                for StreamChunk { bytes, .. } in chunks {
                    if matches!(args.format, crate::args::StreamFormat::Raw) {
                        use std::io::Write;
                        std::io::stdout().write_all(bytes)?;
                    } else {
                        for b in bytes.iter() {
                            let ch = if (0x20..0x7F).contains(b) {
                                *b as char
                            } else {
                                '.'
                            };
                            print!("{ch}");
                        }
                        println!();
                    }
                }
                println!();
            }
        }
        crate::args::StreamFormat::Annotated => {
            println!(
                "Flow {} : {}  state={:?}  initiator={}",
                flow_id, flow.key, flow.state, flow.initiator
            );
            for anomaly in &flow.anomalies {
                println!("  [{anomaly}]");
            }
            for dir in directions {
                let stream = &flow.streams[dir.as_index()];
                let chunks = session.stream_chunks(flow_id, *dir);
                println!(
                    "  -- {} isn={:?} delivered={} retrans={} ooo={} overlap={} integrity={:?}",
                    dir.label(),
                    stream.isn,
                    stream.delivered_bytes,
                    stream.stats.retransmits,
                    stream.stats.out_of_order,
                    stream.stats.overlaps,
                    stream.integrity
                );
                if let StreamIntegrity::Missing { ranges } = &stream.integrity {
                    for g in ranges {
                        println!("     [gap offset={} len={}]", g.start, g.len);
                    }
                }
                for c in chunks {
                    println!(
                        "     @{} ({} bytes, pkt {})",
                        c.stream_offset,
                        c.bytes.len(),
                        c.packets
                    );
                }
            }
        }
    }
    Ok(0)
}

fn list_interfaces() -> Result<()> {
    let interfaces = packet_capture::list_interfaces()?;
    print!("{}", crate::format::format_interfaces(&interfaces));
    Ok(())
}

fn validate_schema(path: &std::path::Path) -> Result<u8> {
    let src = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("读取 {}: {e}", path.display()))?;
    match packet_dsl::parse_validated(&src) {
        Ok(schema) => {
            println!(
                "{} {} ({} framing, {} messages, {} structs, {} enums)",
                schema.name,
                schema.version,
                schema.transport,
                schema.variants.len(),
                schema.structs.len(),
                schema.enums.len()
            );
            println!("校验通过 ✓");
            Ok(0)
        }
        Err(e) => {
            eprintln!("{e}");
            Ok(EXIT_PARSE_FAILURES)
        }
    }
}

fn protocols(args: crate::args::ProtocolsArgs) -> Result<u8> {
    // 搜索路径：--paths 参数 + 默认 ./protocols
    let mut paths = args.paths.clone();
    if paths.is_empty() {
        paths.push(std::path::PathBuf::from("./protocols"));
    }
    let mut found = 0usize;
    for dir in &paths {
        let Ok(entries) = std::fs::read_dir(dir) else {
            continue;
        };
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().is_some_and(|e| e == "psl") {
                let src = match std::fs::read_to_string(&p) {
                    Ok(s) => s,
                    Err(_) => continue,
                };
                match packet_dsl::parse(&src) {
                    Ok(schema) => {
                        let valid = packet_dsl::validate(&schema).is_ok();
                        println!(
                            "{:<16} {:<8} {} {}",
                            schema.name,
                            schema.version,
                            if valid { "✓" } else { "✗ invalid" },
                            p.display()
                        );
                        found += 1;
                    }
                    Err(e) => println!("{:<16} {:<8} 解析失败: {e} {}", "-", "-", p.display()),
                }
            }
        }
    }
    println!();
    println!("共 {found} 个协议");
    Ok(0)
}

fn load_schema(engine: &mut packet_core::AnalysisEngine, path: &Path) -> Result<()> {
    let src = std::fs::read_to_string(path).with_context(|| format!("读取 {}", path.display()))?;
    let name = engine.load_protocol(&src, &path.display().to_string())?;
    eprintln!("协议 {name} 已加载（{}）", path.display());
    Ok(())
}

fn analyze(args: crate::args::AnalyzeArgs) -> Result<u8> {
    if args.display_filter.is_some() {
        bail!("--display-filter 的完整语法将在 Phase 6 提供（当前唯一可用值为省略该参数）");
    }
    if args.stream_id.is_some() {
        bail!("--stream-id 将在后续阶段提供（TCP 流分析已由 stream 命令覆盖）");
    }

    let mut engine = packet_core::AnalysisEngine::new_default();
    let input = args.input.canonicalize()?;
    let output = args.output.as_deref().map(output_target).transpose()?;
    let stats = args.summary.as_deref().map(output_target).transpose()?;
    if output.as_ref() == Some(&input)
        || stats.as_ref() == Some(&input)
        || (stats.is_some() && stats == output)
    {
        bail!("输入、输出和摘要文件必须使用不同路径");
    }
    if let Some(protocol) = &args.protocol {
        let path = locate_schema(protocol)?;
        let schema = path.canonicalize()?;
        if output.as_ref() == Some(&schema) || stats.as_ref() == Some(&schema) {
            bail!("不能用输出或摘要覆盖协议文件");
        }
        load_schema(&mut engine, &path)?;
    }
    let source = packet_capture::open_offline(&args.input)?;
    engine.run_offline(source)?;
    if engine.has_protocol() {
        for i in 1..=engine.session().message_count() {
            engine.parse_message_detail(packet_model::MessageId(i as u64))?;
        }
    }
    let summary = engine.summary();
    // 两个文件先全部写入并刷新，再逐个原子替换。stdout 不可回滚。
    let results = write_output(output.as_deref(), |out| {
        write_analysis(out, &engine, args.format)
    })?;
    if let Some(path) = stats {
        let file = write_temp(&path, |out| {
            serde_json::to_writer_pretty(&mut *out, &summary)?;
            writeln!(out)?;
            Ok(())
        })?;
        file.persist(&path)?;
    }
    if let (Some(file), Some(path)) = (results, output) {
        file.persist(path)?;
    }
    for issue in summary.stream_issues {
        eprintln!(
            "[{}] flow={} dir={} stream_offset={} {}",
            issue.code, issue.flow_id, issue.direction, issue.stream_offset, issue.reason
        );
    }
    if let Some(t) = &summary.unmatched_transport {
        eprintln!("未匹配传输层 {t}");
    }
    eprintln!(
        "packets={} messages={} partial={} failed={} pending={} truncated={} bad_checksum={} skipped_transport={} stream_issues={}",
        summary.packets,
        summary.messages,
        summary.partial,
        summary.failed,
        summary.pending,
        summary.truncated,
        summary.bad_checksum,
        summary.skipped_transport,
        summary.stream_issues.len()
    );
    Ok(if summary.has_errors() {
        EXIT_PARSE_FAILURES
    } else {
        0
    })
}

fn output_target(path: &Path) -> Result<PathBuf> {
    match std::fs::symlink_metadata(path) {
        Ok(meta) if !meta.is_file() => bail!("输出目标必须是普通文件 {}", path.display()),
        Ok(_) => Ok(path.canonicalize()?),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            let parent = path
                .parent()
                .filter(|p| !p.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            Ok(parent
                .canonicalize()?
                .join(path.file_name().context("缺少输出文件名")?))
        }
        Err(e) => Err(e.into()),
    }
}

fn write_temp(
    path: &Path,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<tempfile::NamedTempFile> {
    let mut file = tempfile::NamedTempFile::new_in(path.parent().context("输出目录无效")?)?;
    let mut out = BufWriter::new(file.as_file_mut());
    write(&mut out)?;
    out.flush()?;
    drop(out);
    Ok(file)
}

fn write_output(
    path: Option<&Path>,
    write: impl FnOnce(&mut dyn Write) -> Result<()>,
) -> Result<Option<tempfile::NamedTempFile>> {
    if let Some(path) = path {
        return write_temp(path, write).map(Some);
    }
    let mut out = BufWriter::new(std::io::stdout().lock());
    write(&mut out)?;
    out.flush()?;
    Ok(None)
}

fn write_analysis(
    out: &mut dyn Write,
    engine: &packet_core::AnalysisEngine,
    format: crate::args::ListFormat,
) -> Result<()> {
    use crate::args::ListFormat;
    use packet_core::export::{format_summary, packet_json_value, packet_row};
    use packet_model::MessageDetail;
    let session = engine.session();
    match (format, engine.has_protocol()) {
        (ListFormat::Csv, _) => bail!("CSV 导出将在 Phase 6 提供（当前支持 --format text / json）"),
        (ListFormat::Text, true) => {
            writeln!(
                out,
                "{:<4} {:<28} {:<6} {:<14} {:<8} {:<8} INFO",
                "NO", "TIME", "PROTO", "TYPE", "LEN", "STATUS"
            )?;
            for m in session.messages() {
                writeln!(
                    out,
                    "{:<4} {:<28} {:<6} {:<14} {:<8} {:<8} {}",
                    m.id.0,
                    m.timestamp.to_string(),
                    m.protocol,
                    m.type_name.as_deref().unwrap_or("-"),
                    m.frame_len,
                    m.status.to_string(),
                    m.summary
                )?;
                match &m.detail {
                    MessageDetail::Parsed(tree) => write_fields(out, &tree.fields, 1)?,
                    MessageDetail::Failed(e) => {
                        writeln!(out, "  [{}] offset={} {}", e.stage, e.offset, e.message)?
                    }
                    MessageDetail::NotParsed => {}
                }
            }
        }
        (ListFormat::Json, true) => {
            for m in session.messages() {
                let mut obj = serde_json::json!({
                    "no": m.id.0,
                    "flow_id": m.flow_id.map(|f| f.0),
                    "direction": m.direction.map(|d| d.label()),
                    "source_packets": [m.source_packets.first.0, m.source_packets.last.0],
                    "timestamp": m.timestamp.to_string(),
                    "protocol": m.protocol.as_str(),
                    "message_type": m.message_type,
                    "type_name": m.type_name.as_deref(),
                    "status": m.status.to_string(),
                    "frame_len": m.frame_len,
                    "stream_offset": m.stream_offset,
                });
                match &m.detail {
                    MessageDetail::Parsed(tree) => obj["fields"] = fields_to_json(&tree.fields),
                    MessageDetail::Failed(e) => {
                        obj["error"] = serde_json::json!({
                            "stage": e.stage.to_string(),
                            "offset": e.offset,
                            "message": e.message.as_str(),
                            "recovered": e.recovered,
                            "span": e.span,
                        })
                    }
                    MessageDetail::NotParsed => {}
                }
                writeln!(out, "{obj}")?;
            }
        }
        (ListFormat::Text, false) => {
            let rows: Vec<_> = session
                .packets()
                .iter()
                .enumerate()
                .map(|(i, p)| packet_row(i as u64 + 1, p, &session.decoded_all()[i]))
                .collect();
            write!(out, "{}", crate::format::format_packet_table(&rows))?;
        }
        (ListFormat::Json, false) => {
            for (i, p) in session.packets().iter().enumerate() {
                writeln!(
                    out,
                    "{}",
                    packet_json_value(i as u64 + 1, p, &session.decoded_all()[i])
                )?;
            }
        }
    }
    if format == ListFormat::Text {
        write!(out, "{}", format_summary(session))?;
        let summary = engine.summary();
        writeln!(
            out,
            "消息总数 {}，部分解析 {}，解析失败 {}，流异常 {}，跳过报文 {}",
            summary.messages,
            summary.partial,
            summary.failed,
            summary.stream_issues.len(),
            summary.skipped_transport
        )?;
    }
    Ok(())
}

/// 按 CLI 值定位 Schema 文件：先直接路径，再 protocols/ 与 ./ 下按名查找。
fn locate_schema(protocol: &str) -> anyhow::Result<std::path::PathBuf> {
    let direct = std::path::PathBuf::from(protocol);
    if direct.exists() {
        return Ok(direct);
    }
    for dir in ["./protocols", "./protocols/examples", "./"] {
        let candidate = std::path::PathBuf::from(dir).join(format!("{protocol}.psl"));
        if candidate.exists() {
            return Ok(candidate);
        }
        // 大写名文件（SSE_ORDER.psl）
        let candidate = std::path::PathBuf::from(dir).join(format!("{protocol}.psl"));
        let _ = candidate;
    }
    // 目录递归按名查找（protocol NAME 与文件名不必一致）
    for dir in ["./protocols", "./"] {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let p = entry.path();
                if p.extension().is_some_and(|e| e == "psl")
                    && let Ok(src) = std::fs::read_to_string(&p)
                    && let Ok(schema) = packet_dsl::parse(&src)
                    && schema.name.eq_ignore_ascii_case(protocol)
                {
                    return Ok(p);
                }
            }
        }
    }
    Err(anyhow::anyhow!(
        "Schema '{protocol}' 未找到（按名查找 ./protocols/ 下 .psl，或直接给文件路径）"
    ))
}

/// 字段树 → JSON（analyze --format json）。
fn fields_to_json(fields: &[packet_model::DecodedField]) -> serde_json::Value {
    serde_json::Value::Array(
        fields
            .iter()
            .map(|f| {
                let mut obj = serde_json::json!({
                    "name": f.name.as_str(),
                    "path": f.qualified_path(),
                    "offset": f.offset,
                    "length": f.length,
                    "status": match &f.status {
                        packet_model::FieldStatus::Ok => "ok",
                        packet_model::FieldStatus::Truncated => "truncated",
                        packet_model::FieldStatus::Invalid(_) => "invalid",
                        packet_model::FieldStatus::ChecksumMismatch => "checksum-mismatch",
                    },
                });
                if let packet_model::FieldStatus::Invalid(m) = &f.status {
                    obj["message"] = serde_json::json!(m.as_str());
                }
                obj["value"] = match &f.value {
                    packet_model::FieldValue::U8(v) => serde_json::json!(v),
                    packet_model::FieldValue::U16(v) => serde_json::json!(v),
                    packet_model::FieldValue::U32(v) => serde_json::json!(v),
                    packet_model::FieldValue::U64(v) => serde_json::json!(v),
                    packet_model::FieldValue::I8(v) => serde_json::json!(v),
                    packet_model::FieldValue::I16(v) => serde_json::json!(v),
                    packet_model::FieldValue::I32(v) => serde_json::json!(v),
                    packet_model::FieldValue::I64(v) => serde_json::json!(v),
                    packet_model::FieldValue::F32(v) => serde_json::json!(v),
                    packet_model::FieldValue::F64(v) => serde_json::json!(v),
                    packet_model::FieldValue::Str(s) => serde_json::json!(s),
                    packet_model::FieldValue::Bool(b) => serde_json::json!(b),
                    packet_model::FieldValue::Enum {
                        type_name, variant, ..
                    } => {
                        serde_json::json!(format!("{type_name}::{}", variant.as_str()))
                    }
                    packet_model::FieldValue::Raw(_) | packet_model::FieldValue::Null => {
                        serde_json::json!(null)
                    }
                };
                if !f.children.is_empty() {
                    obj["children"] = fields_to_json(&f.children);
                }
                obj
            })
            .collect(),
    )
}

/// 缩进打印字段树（analyze --format text 的消息详情）。
fn write_fields(
    out: &mut dyn Write,
    fields: &[packet_model::DecodedField],
    depth: usize,
) -> Result<()> {
    let indent = "  ".repeat(depth);
    for f in fields {
        let value = match &f.value {
            packet_model::FieldValue::U8(v) => format!("{v}"),
            packet_model::FieldValue::U16(v) => format!("{v} (0x{v:04X})"),
            packet_model::FieldValue::U32(v) => format!("{v} (0x{v:08X})"),
            packet_model::FieldValue::U64(v) => format!("{v} (0x{v:016X})"),
            packet_model::FieldValue::I8(v) => format!("{v}"),
            packet_model::FieldValue::I16(v) => format!("{v}"),
            packet_model::FieldValue::I32(v) => format!("{v}"),
            packet_model::FieldValue::I64(v) => format!("{v}"),
            packet_model::FieldValue::F32(v) => format!("{v}"),
            packet_model::FieldValue::F64(v) => format!("{v}"),
            packet_model::FieldValue::Str(s) => format!("\"{s}\""),
            packet_model::FieldValue::Enum {
                type_name,
                variant,
                raw,
            } => {
                format!("{type_name}::{variant} (raw={raw:?})")
            }
            packet_model::FieldValue::Bool(b) => format!("{b}"),
            packet_model::FieldValue::Raw(r) => format!("<{} bytes raw>", r.len()),
            packet_model::FieldValue::Null => "-".into(),
        };
        let status = match &f.status {
            packet_model::FieldStatus::Ok => String::new(),
            packet_model::FieldStatus::Truncated => " [truncated]".into(),
            packet_model::FieldStatus::Invalid(m) => format!(" [invalid: {}]", m.as_str()),
            packet_model::FieldStatus::ChecksumMismatch => " [checksum-mismatch]".into(),
        };
        writeln!(
            out,
            "{indent}{name}: {value} @{offset}+{length}{status}",
            name = f.name,
            offset = f.offset,
            length = f.length
        )?;
        if !f.children.is_empty() {
            // 递归打印子树
            write_fields(out, &f.children, depth + 1)?;
        }
    }
    Ok(())
}

fn decode(args: crate::args::DecodeArgs) -> Result<u8> {
    use packet_core::export::{format_packet_detail, packet_to_json};

    if args.protocol.is_some() {
        bail!("--protocol 将在 Phase 4 提供（DSL 协议解析）");
    }

    let mut engine = packet_core::AnalysisEngine::new_default();
    let source = packet_capture::open_offline(&args.input)?;
    engine.run_offline(source)?;
    let session = engine.session();

    let id = packet_model::PacketId(args.packet_id);
    let Some(pkt) = session.packet(id) else {
        bail!(
            "报文 {id} 不存在（该文件共 {} 条报文，ID 从 1 开始）",
            session.packet_count()
        );
    };
    let layers = match session.decoded(id) {
        Some(l) => l,
        None => bail!("报文 {id} 缺少解码结果（内部一致性错误）"),
    };

    match args.format {
        crate::args::ListFormat::Text => {
            print!("{}", format_packet_detail(args.packet_id, pkt, layers));
        }
        crate::args::ListFormat::Json => {
            println!("{}", packet_to_json(args.packet_id, pkt, layers)?);
        }
        crate::args::ListFormat::Csv => {
            bail!("CSV 导出将在 Phase 6 提供（当前支持 --format text / json）");
        }
    }
    Ok(0)
}
