# PacketScope

**用一份 PSL 描述自定义二进制协议，从抓包文件或实时 TCP 流中读出业务消息。**

[![CI](https://github.com/xinchentechnote/packetscope/actions/workflows/ci.yml/badge.svg)](https://github.com/xinchentechnote/packetscope/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/xinchentechnote/packetscope)](https://github.com/xinchentechnote/packetscope/releases/latest)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

PacketScope 是面向协议开发和网关联调的命令行工具。它先重组 TCP 字节流，再按 PSL 定义切分消息、解析字段并检查校验和。你可以在终端查看委托号和证券代码，也可以把结果写成 JSON Lines，交给测试脚本逐条比对。

下面是沪市模拟委托的实时输出节选。订单号 `PS00001234` 从消息起点偏移 28 字节，占 10 字节。

```text
#4 2026-12-21T14:42:52.149690Z SSE_BIN v0.57.0 C→S NewOrderSingle (58) 145 B [success] flow=1 packet=11
  ...
  ClOrdID: "PS00001234" @28+10
  SecurityID: "680000" @38+12
```

[下载发行包](https://github.com/xinchentechnote/packetscope/releases/latest) · [快速开始](#快速开始) · [编写协议](#编写协议) · [实时抓包](#实时抓包) · [沪深联调](#沪深联调) · [CLI 参考](docs/cli.md)

## 快速开始

从 [GitHub Releases](https://github.com/xinchentechnote/packetscope/releases) 下载 **v0.2.0 或更新版本**的压缩包，解压后进入包含 `packetscope` 和 `protocols` 的目录。以下示例使用随包提供的合成数据，无需抓包权限、交易网关或 Rust 环境。

| 平台 | 选择的压缩包后缀 | 抓包支持 |
| --- | --- | --- |
| macOS | Apple 芯片选 `aarch64-apple-darwin`，Intel 选 `x86_64-apple-darwin` | 离线分析、实时采集 |
| Linux | `x86_64-unknown-linux-gnu` 或 `aarch64-unknown-linux-gnu` | 需要系统安装 libpcap |
| Windows | `x86_64-pc-windows-msvc` | 预编译包仅支持离线分析，PowerShell 中用 `.\packetscope.exe` |

```bash
./packetscope analyze -i protocols/examples/chat.pcap -p CHAT
```

你会看到两条 `SimpleMessage`，状态均为 `success`，正文分别是 `{"id":1}` 和 `{"id":2}`。打开 [chat.pcap](protocols/examples/chat.pcap) 可以看到，两个 TCP 包的边界与消息边界并不重合。

```text
TCP 包 1    [ 消息 1 的前 16 字节 ]
TCP 包 2    [ 末 2 字节 ][ 消息 2 的全部 18 字节 ]
```

用同一份样例检查原始包、重组后的字节流和消息字段。

```bash
./packetscope decode -i protocols/examples/chat.pcap --packet-id 2
./packetscope stream -i protocols/examples/chat.pcap --flow-id 1 --format annotated
./packetscope analyze -i protocols/examples/chat.pcap -p CHAT \
  --format json -o messages.jsonl --summary summary.json
```

`messages.jsonl` 每行一条业务消息，包含字段值、偏移和来源包。第一条消息的 `source_spans` 指向包 1 和包 2。`summary.json` 单独记录统计和流异常。省略 `-p` 时，`analyze` 按网络包输出，也可读取 PCAPNG。

## 编写协议

PSL（PacketScope Schema Language）用文本描述消息边界、类型和字段。下面是 [chat.psl](protocols/examples/chat.psl) 的精简版。修改后可以直接加载，无需重新编译 PacketScope。

```text
protocol CHAT v0.1.0 {
    transport tcp;
    endian little;

    framing length_prefix {
        field total_length at 0 : u32;
        includes_header true;
    }

    header { u16 msg_type; }
    dispatch msg_type { 1 => SimpleMessage; }
    message SimpleMessage {
        string json_body : len(u32);
    }
}
```

帧头的 4 字节小端整数给出整条消息的长度。接着读取 2 字节的 `msg_type`。当值为 1 时，再读取 4 字节的字符串长度和对应的正文。因此 `json_body` 从偏移 10 开始。

```bash
./packetscope protocols
./packetscope validate --schema protocols/examples/chat.psl
./packetscope analyze -i protocols/examples/chat.pcap -p protocols/examples/chat.psl
```

`-p` 接受协议名或文件路径。协议重名时直接指定文件。定长帧、分隔符、按头部计算长度、UDP 数据报、条件字段和校验和的写法见 [PSL 语法](docs/psl-spec.md) 与 [示例协议](protocols/examples)。

## 实时抓包

先运行 `./packetscope interfaces` 确认网卡并确保有采集权限。以下命令监听 macOS 回环接口的 TCP 9002 端口，Linux 通常使用 `lo`。等抓包就绪后启动对应端口的沪市模拟收发程序，按 Ctrl-C 停止。**同名输出文件会被覆盖。**

```bash
./packetscope capture \
  -i lo0 \
  -f "tcp port 9002" \
  --psl ./protocols/exchanges/sse_bin.psl \
  --format text --show-fields \
  --jsonl messages.jsonl \
  -o sse.pcap
```

| 想做什么 | 使用方式 |
| --- | --- |
| 实时查看字段 | `--format text --show-fields` 展开每条消息的字段树 |
| 让脚本消费结果 | `--jsonl messages.jsonl` 每解析一条消息就写一行 JSON，采集时可用 `tail -f messages.jsonl` 查看 |
| 保留原始网络包 | `-o sse.pcap` 保存 PCAP，之后可用 `./packetscope analyze -i sse.pcap -p SSE_BIN` 重新解析 |

`capture --psl` 与 `capture -p` 等价。仅指定协议时默认显示统计。脚本应检查退出码，`0` 表示正常完成，`2` 表示存在丢包或解析异常等问题，`1` 表示参数、输入输出或运行失败。详见 [CLI 参考](docs/cli.md)。

## 沪深联调

随包提供的两份协议已用 gt-auto 在本机回环验证登录、平台状态、心跳、委托和确认。深市委托与确认限 `ApplID=010`。验证范围不包含真实交易所接入、行情、撤单、成交回报或生产容量。

| 市场 | 协议定义 | 流程与模拟器配置 | 手动运行端口 |
| --- | --- | --- | --- |
| 沪市 | [SSE_BIN v0.57.0](protocols/exchanges/sse_bin.psl) | [CSV](tests/gt-auto/sse/sse_test_case.csv) · [TOML](tests/gt-auto/sse/gw-auto-sse.toml) | 9002 |
| 深市 | [SZSE_BIN v1.29.0](protocols/exchanges/szse_bin.psl) | [CSV](tests/gt-auto/szse/szse_test_case.csv) · [TOML](tests/gt-auto/szse/gw-auto-szse.toml) | 9003 |

**从源码运行完整联调**需要 macOS 或 Linux、Rust、libpcap、Python 3.9+、Go 1.25.5、IPv6 回环抓包权限，以及与 PacketScope 同级的 gt-auto 源码目录。已有抓包文件时，直接使用 `analyze` 即可。

```bash
./scripts/run-exchanges.command
```

脚本自动选择临时端口，先启动抓包，再用 gt-auto 发包，最后比对实时结果和离线解析结果。追加 `--market sse` 或 `--market szse` 可单独运行一个市场，`--gt-auto <目录>` 可指定源码位置。详见[联调步骤与验收标准](docs/exchange-capture.md)。

## 从源码构建

使用 Rust stable（完整工作区要求 1.95+）。默认构建依赖 libpcap，Debian 和 Ubuntu 可安装 `libpcap-dev`。Windows 实时采集需要 [Npcap](https://npcap.com/) 和 SDK。

```bash
git clone https://github.com/xinchentechnote/packetscope.git
cd packetscope
cargo build --locked --release -p packet-cli
./target/release/packetscope analyze -i protocols/examples/chat.pcap -p CHAT
```

只做离线分析可在构建命令末尾加 `--no-default-features`。在仓库根目录运行上面的示例时，将 `./packetscope` 换成 `./target/release/packetscope`。

## 项目文档

- [CLI 参考、TOML 配置与开发检查](docs/cli.md) · [性能记录](docs/performance.md)
- [架构设计](docs/architecture.md) · [TCP 流重组与限制](docs/tcp-reassembly.md) · [PSL 语法](docs/psl-spec.md)
- [更新日志](CHANGELOG.md) · [路线图](docs/roadmap.md) · [问题反馈](https://github.com/xinchentechnote/packetscope/issues)

当前交付命令行工具，桌面 GUI 和按原始时序回放仍在规划中。项目采用 [MIT 许可证](LICENSE)。
