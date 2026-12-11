//! 命令分发。
//!
//! Phase 1：`interfaces` 真实可用；其余命令以**明确的阶段提示**失败 ——
//! 桩就是桩，不产出伪装数据。

use anyhow::{Result, bail};

use crate::args::{Cli, Command};

pub fn run(cli: Cli) -> Result<()> {
    match cli.command {
        Command::Interfaces => list_interfaces(),
        Command::Capture(_) => {
            bail!("`capture` 将在 Phase 5 提供：实时抓包 / BPF 过滤 / 落盘 / 统计 / 暂停恢复")
        }
        Command::Analyze(_) => {
            bail!("`analyze` 将在 Phase 2 提供：PCAP 离线读取 / L2-L4 解码 / 结构化输出")
        }
        Command::Stream(_) => {
            bail!("`stream` 将在 Phase 3 提供：TCP 重组 / Follow Stream / 双向数据导出")
        }
        Command::Decode(_) => bail!("`decode` 将在 Phase 2 提供：单报文分层解析与 Hex"),
        Command::Validate(_) => {
            bail!("`validate` 将在 Phase 4 提供：PSL Schema 词法/语法/语义校验")
        }
        Command::Protocols(_) => bail!("`protocols` 将在 Phase 4 提供：已注册协议与 Schema 清单"),
        Command::Replay(_) => bail!("`replay` 将在 Phase 7 提供：按捕获时序回放与速度控制"),
    }
}

fn list_interfaces() -> Result<()> {
    let interfaces = packet_capture::list_interfaces()?;
    print!("{}", crate::format::format_interfaces(&interfaces));
    Ok(())
}
