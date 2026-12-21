//! clap 参数定义（与 docs/architecture.md §11 的命令表一一对应）。

use clap::{Args, Parser, Subcommand, ValueEnum};
use std::path::PathBuf;

/// 基于 Rust + PCAP + DSL 的可视化网络协议分析器。
#[derive(Debug, Parser)]
#[command(
    name = "packetscope",
    version,
    about = "可视化网络协议分析器：抓包 / TCP 流重组 / DSL 协议解析",
    long_about = None
)]
pub struct Cli {
    /// 使用指定的 TOML 配置文件
    #[arg(long, global = true)]
    pub config: Option<PathBuf>,
    /// 追加递归搜索的协议目录，可多次指定
    #[arg(long, global = true)]
    pub paths: Vec<PathBuf>,
    #[command(subcommand)]
    pub command: Command,
}

#[derive(Debug, Subcommand)]
pub enum Command {
    /// 列出可用网卡
    Interfaces,
    /// 实时抓包（libpcap；Ctrl-C 停止；落盘/协议解析可选）
    Capture(CaptureArgs),
    /// 分析 PCAP/PCAPNG 文件（离线；--protocol 启用 DSL 解析）
    Analyze(AnalyzeArgs),
    /// 查看指定 TCP 流 / Follow Stream（双向重组数据）
    Stream(StreamArgs),
    /// 深度解析单条报文（分层 + Hex）
    Decode(DecodeArgs),
    /// 校验协议 Schema（词法/语法/语义）
    Validate(ValidateArgs),
    /// 列出已注册协议（扫描 .psl 文件）
    Protocols,
    /// 按捕获时序回放（Phase 6 提供）
    Replay(ReplayArgs),
}

#[derive(Debug, Args)]
pub struct CaptureArgs {
    /// 网卡名（可用 `interfaces` 查看）
    #[arg(short, long)]
    pub interface: Option<String>,

    /// BPF 抓包过滤表达式（抓包前过滤，不可逆；与显示过滤不同）
    #[arg(short, long)]
    pub filter: Option<String>,

    /// 输出 pcap 文件
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// 实时解析使用的 PSL 文件路径或协议名
    #[arg(short, long, visible_alias = "psl")]
    pub protocol: Option<String>,

    /// 逐条输出到 stdout（默认只在 stderr 显示统计）
    #[arg(long, value_enum, requires = "protocol")]
    pub format: Option<CaptureFormat>,

    /// 展开文本消息的字段树，省略 --format 时启用 text
    #[arg(long, requires = "protocol")]
    pub show_fields: bool,

    /// 实时写出完整协议消息，每行一个 JSON 对象（覆盖目标文件）
    #[arg(long, requires = "protocol", value_name = "FILE")]
    pub jsonl: Option<PathBuf>,

    /// BPF 过滤后采集源交付的最大包数，含排队时丢弃的包
    #[arg(long)]
    pub max_packets: Option<u64>,

    /// 最大抓包时长（秒）
    #[arg(long)]
    pub duration: Option<u64>,

    /// libpcap 内核缓冲区大小（字节）
    #[arg(long)]
    pub buffer_size: Option<u32>,

    /// 分别保留最近 N 个报文、消息和已关闭流，0 仅保留统计
    #[arg(long, default_value_t = 1024)]
    pub history_limit: usize,

    /// 每包最大捕获字节数（snaplen）
    #[arg(long)]
    pub snaplen: Option<u32>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum CaptureFormat {
    Text,
    Json,
}

#[derive(Debug, Args)]
pub struct AnalyzeArgs {
    /// 输入 PCAP/PCAPNG 文件
    #[arg(short, long)]
    pub input: PathBuf,

    /// 协议 Schema 名（如 SSE_ORDER）
    #[arg(short, long)]
    pub protocol: Option<String>,

    /// 显示过滤表达式（尚未开放）
    #[arg(long)]
    pub display_filter: Option<String>,

    /// 输出格式
    #[arg(long, value_enum, default_value = "text")]
    pub format: ListFormat,

    /// 输出文件（缺省打印到 stdout）
    #[arg(short, long)]
    pub output: Option<PathBuf>,

    /// JSON 分析时保留完整会话，读完后一次输出（默认逐包写出）
    #[arg(long)]
    pub retain_all: bool,

    /// 将运行统计和流诊断写入单独的 JSON 文件
    #[arg(long)]
    pub summary: Option<PathBuf>,

    /// 仅分析指定 TCP 流（尚未开放，请使用 stream）
    #[arg(long)]
    pub stream_id: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ListFormat {
    Text,
    Json,
    /// 尚未开放
    Csv,
}

#[derive(Debug, Args)]
pub struct StreamArgs {
    /// 输入文件
    #[arg(short, long)]
    pub input: PathBuf,

    /// 流 ID
    #[arg(long)]
    pub flow_id: u64,

    /// 流方向过滤
    #[arg(short, long, value_enum)]
    pub direction: Option<StreamDirection>,

    /// 输出格式
    #[arg(long, value_enum, default_value = "annotated")]
    pub format: StreamFormat,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StreamDirection {
    /// 仅客户端方向
    Client,
    /// 仅服务端方向
    Server,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StreamFormat {
    Raw,
    Ascii,
    Annotated,
    Json,
}

#[derive(Debug, Args)]
pub struct DecodeArgs {
    /// 输入文件
    #[arg(short, long)]
    pub input: PathBuf,

    /// 报文 ID
    #[arg(long)]
    pub packet_id: u64,

    /// 单包协议解析尚未开放，请使用 analyze -p
    #[arg(short, long)]
    pub protocol: Option<String>,

    /// 输出格式
    #[arg(long, value_enum, default_value = "text")]
    pub format: ListFormat,
}

#[derive(Debug, Args)]
pub struct ValidateArgs {
    /// PSL Schema 文件路径
    #[arg(long)]
    pub schema: PathBuf,
}

#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// 输入文件
    #[arg(short, long)]
    pub input: PathBuf,

    /// 回放速度：realtime / N（如 2x）/ step
    #[arg(long, default_value = "realtime")]
    pub speed: String,

    /// 回放时间窗口（秒）
    #[arg(long)]
    pub window: Option<u64>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn interfaces_takes_no_arguments() {
        let cli = Cli::try_parse_from(["packetscope", "interfaces"]).expect("valid invocation");
        assert!(matches!(cli.command, Command::Interfaces));
    }

    #[test]
    fn capture_flags_parse() {
        let cli = Cli::try_parse_from([
            "packetscope",
            "capture",
            "-i",
            "en0",
            "-f",
            "tcp port 9001",
            "--snaplen",
            "2048",
            "--max-packets",
            "100",
        ])
        .expect("valid invocation");
        match cli.command {
            Command::Capture(a) => {
                assert_eq!(a.interface.as_deref(), Some("en0"));
                assert_eq!(a.filter.as_deref(), Some("tcp port 9001"));
                assert_eq!(a.snaplen, Some(2048));
                assert_eq!(a.max_packets, Some(100));
                assert!(a.output.is_none());
            }
            other => unreachable!("unexpected command: {other:?}"),
        }
    }

    #[test]
    fn capture_message_output_requires_a_protocol() {
        let cli = Cli::try_parse_from([
            "packetscope",
            "capture",
            "-i",
            "lo0",
            "-f",
            "tcp port 9002",
            "--psl",
            "./protocols/exchanges/sse_bin.psl",
            "--format",
            "text",
            "--show-fields",
            "--jsonl",
            "messages.jsonl",
            "-o",
            "sse.pcap",
        ])
        .unwrap();
        let Command::Capture(args) = cli.command else {
            unreachable!()
        };
        assert_eq!(
            args.protocol.as_deref(),
            Some("./protocols/exchanges/sse_bin.psl")
        );
        assert_eq!(args.format, Some(CaptureFormat::Text));
        assert!(args.show_fields);
        assert_eq!(args.jsonl, Some(PathBuf::from("messages.jsonl")));
        assert_eq!(args.output, Some(PathBuf::from("sse.pcap")));
        for flag in [
            vec!["--format", "json"],
            vec!["--jsonl", "out"],
            vec!["--show-fields"],
        ] {
            assert!(
                Cli::try_parse_from(["packetscope", "capture"].into_iter().chain(flag)).is_err()
            );
        }
    }

    #[test]
    fn analyze_has_format_default_text() {
        let cli = Cli::try_parse_from(["packetscope", "analyze", "--input", "a.pcap"])
            .expect("valid invocation");
        match cli.command {
            Command::Analyze(a) => {
                assert_eq!(a.input, PathBuf::from("a.pcap"));
                assert_eq!(a.format, ListFormat::Text);
            }
            other => unreachable!("unexpected command: {other:?}"),
        }
        let cli = Cli::try_parse_from([
            "packetscope",
            "analyze",
            "--input",
            "a.pcap",
            "--format",
            "json",
        ])
        .expect("valid invocation");
        assert!(matches!(
            cli.command,
            Command::Analyze(AnalyzeArgs {
                format: ListFormat::Json,
                ..
            })
        ));
    }

    #[test]
    fn unknown_commands_reject() {
        assert!(Cli::try_parse_from(["packetscope", "no-such-cmd"]).is_err());
    }
}
