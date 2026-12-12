//! 命令分发。
//!
//! 退出码契约（自动化友好，docs/architecture.md §11）：
//! - `0` 正常完成且无解析失败；
//! - `2` 完成但存在解析失败（truncated / bad checksum）；
//! - 非零（anyhow 报告）= 系统错误（文件缺失、格式非法等）——由 main 统一映射 `1`。
//!
//! P1 起即可用的命令：`interfaces`；P2 新增：`analyze` / `decode`；
//! 其余命令以明确的阶段提示失败 —— 桩就是桩，不产出伪装数据。

use anyhow::{Result, bail};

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
        Command::Capture(_) => {
            bail!("`capture` 将在 Phase 5 提供：实时抓包 / BPF 过滤 / 落盘 / 统计 / 暂停恢复")
        }
        Command::Stream(_) => {
            bail!("`stream` 将在 Phase 3 提供：TCP 重组 / Follow Stream / 双向数据导出")
        }
        Command::Validate(_) => {
            bail!("`validate` 将在 Phase 4 提供：PSL Schema 词法/语法/语义校验")
        }
        Command::Protocols(_) => bail!("`protocols` 将在 Phase 4 提供：已注册协议与 Schema 清单"),
        Command::Replay(_) => bail!("`replay` 将在 Phase 6 提供：按捕获时序回放与速度控制"),
    }
}

fn list_interfaces() -> Result<()> {
    let interfaces = packet_capture::list_interfaces()?;
    print!("{}", crate::format::format_interfaces(&interfaces));
    Ok(())
}

fn analyze(args: crate::args::AnalyzeArgs) -> Result<u8> {
    use packet_core::export::{format_summary, packet_json_value, packet_row};

    if !args.display_filter.is_none() {
        bail!("--display-filter 的完整语法将在 Phase 4 提供（当前唯一可用值为省略该参数）");
    }
    if args.stream_id.is_some() {
        bail!("--stream-id 将在 Phase 3 提供（TCP 流分析）");
    }
    if args.protocol.is_some() {
        bail!("--protocol 将在 Phase 4 提供（DSL 协议解析）");
    }

    let mut engine = packet_core::AnalysisEngine::new_default();
    let source = packet_capture::open_offline(&args.input)?;
    engine.run_offline(source)?;
    let session = engine.session();

    match args.format {
        crate::args::ListFormat::Text => {
            let rows: Vec<_> = (0..session.packet_count())
                .map(|i| {
                    let pkt = &session.packets()[i];
                    packet_row(i as u64 + 1, pkt, &session.decoded_all()[i])
                })
                .collect();
            print!("{}", crate::format::format_packet_table(&rows));
            print!("{}", format_summary(session));
        }
        crate::args::ListFormat::Json => {
            for (i, pkt) in session.packets().iter().enumerate() {
                let line = packet_json_value(i as u64 + 1, pkt, &session.decoded_all()[i]);
                println!("{line}");
            }
        }
        crate::args::ListFormat::Csv => {
            bail!("CSV 导出将在 Phase 6 提供（当前支持 --format text / json）");
        }
    }

    let (truncated, cksum, _) = session.issue_stats();
    Ok(if truncated + cksum > 0 {
        EXIT_PARSE_FAILURES
    } else {
        0
    })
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
