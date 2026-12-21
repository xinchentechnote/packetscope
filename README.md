# PacketScope

**基于 Rust + PCAP + TCP 流重组 + DSL 的可视化网络协议分析器**

[![CI](https://github.com/xinchentechnote/packetscope/actions/workflows/ci.yml/badge.svg)](./.github/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

PacketScope 面向**自定义二进制协议**的解析与调试，目标是替代金融/网络协议开发中
「Wireshark + Lua 插件 + tcpdump」的组合：

- **TCP 是字节流** —— 业务报文从重组后的双向流中框定（Framing），而非逐包解析；
- **协议定义不硬编码** —— PSL（PacketScope Schema Language）描述协议结构，
  运行时引擎解释执行，字段声明风格贴近 [fin-protoc](https://github.com/xinchentechnote/fin-protoc)
  的 PacketDSL，便于迁移既有 `.dsl` 资产；
- **字段 ↔ 字节双向联动** —— 每个解析字段携带偏移与长度：点字段高亮 Hex，点字节反查字段；
- **CLI 与 GUI 共用一个分析内核** —— UI 不含任何协议知识；
- **解析失败是数据不是异常** —— 错误带字节偏移与上下文，用于调试协议本身。

架构设计全文见 [docs/architecture.md](docs/architecture.md)。

## 当前状态

CLI 已支持离线分析、实时抓包、TCP 流重组和 PSL 协议解析。JSON 分析支持逐包写出，消息中的字段可以定位到原报文字节。跨平台验证进度见 [Roadmap](docs/roadmap.md)。

> **V1.1 修订：GUI 后置** —— GUI 从各阶段剥离，集中到 P7 基于冻结的分析内核
> 一次交付；P2-P6 走 CLI 路线完整交付分析能力（理由见 roadmap.md）。

| Phase | 内容 | 状态 |
| --- | --- | --- |
| P0 | 架构设计 | ✅ |
| P1 | 项目骨架 | ✅ |
| P2 | PCAP 离线分析（CLI：L2-L4 解码 / analyze / decode） | ✅ |
| P3 | TCP Flow 与流重组（CLI：stream） | ✅ |
| P4 | DSL Framing 与字段解析引擎（CLI：validate / protocols / analyze --protocol） | ✅ |
| P5 | 实时抓包（CLI：capture，Ctrl-C/落盘/实时解析） | ✅ |
| P5.1 | 可信离线分析（流缺口、消息诊断、PSL 校验、结果文件） | ✅ |
| P5.2 | 实时可靠性、协议发现及发布包验收 | ✅ macOS、Linux 本地通过，Windows 仅交叉检查 |
| P5.3 | 字段来源追溯、流式输出和缓冲上限 | ✅ 本地验收通过 |
| P6 | 协议分析平台（PacketDSL 导入 / 导出 / 回归 / 插件 / replay） | ⬜ |
| P7 | GUI 完整桌面端（基于冻结内核一次交付） | ⬜ |

## 快速开始

完整工作区使用 Rust Stable 1.95 或更新版本。默认构建需要 libpcap，Linux 需安装开发包。Windows 实时采集需要 [Npcap](https://npcap.com/) 和 SDK。只做离线分析可执行 `cargo build --locked -p packet-cli --no-default-features`。

```bash
# 列出网卡（Phase 1 即可用）
cargo run -p packet-cli -- interfaces

# 离线分析（Phase 2）：报文表 / JSON 行 / 汇总统计（退出码 2 = 有解析失败）
cargo run -p packet-cli -- analyze --input capture.pcap
cargo run -p packet-cli -- analyze --input capture.pcapng --format json

# 协议分析，结果和诊断分别写入文件
cargo run -p packet-cli -- analyze -i capture.pcap -p protocols/examples/chat.psl \
  --format json -o messages.jsonl --summary summary.json

# 单包深解析（Phase 2）：层树 + 三栏 Hex
cargo run -p packet-cli -- decode --input capture.pcap --packet-id 3

# 实时采集，收到 100 包、经过 30 秒或按 Ctrl-C 即停止
cargo run -p packet-cli -- capture -i lo0 -f "tcp port 9001" -o live.pcap -p CHAT --max-packets 100 --duration 30

# TCP 流重组（P3）：双向数据 + 缺失/重传注记
cargo run -p packet-cli -- stream --input live.pcap --flow-id 1 --format annotated

# 递归列出协议，校验单个文件
cargo run -p packet-cli -- protocols
cargo run -p packet-cli -- validate --schema protocols/examples/glse/md.psl

cargo run -p packet-cli -- --help
```

### 离线分析结果

`analyze --format json` 每行输出一条 JSON 记录。指定 `-p` 时按消息输出，省略时按报文输出。诊断和运行统计写入 stderr。默认逐包写出，首条记录立即刷新，读到文件末尾后按流 ID 清算。使用 `-o` 时会先写临时文件，成功后替换目标。写到 stdout 的数据无法撤回，脚本仍应检查退出码与 `--summary`。需要完整内存模式进行对照时加 `--retain-all`，文本分析与 `stream` 命令始终保留完整会话。

**追溯字段来源**　协议消息包含 `protocol_version` 和按流偏移排列的 `source_spans`。原有 `source_packets` 仅表示最小、最大会话包号，中间可能夹有其他连接。以下两段共同贡献一条消息的 12 字节。

```json
[
  {"packet_id": 1, "packet_offset": 54, "stream_offset": 0, "length": 11},
  {"packet_id": 3, "packet_offset": 54, "stream_offset": 11, "length": 1}
]
```

若该消息从流偏移 0 开始，正文字段的消息内偏移为 10、长度为 2，则应读取包 1 中偏移 64 处和包 3 中偏移 54 处的各一个字节。包号从 1 开始，字节偏移从 0 开始，包内偏移包含链路层头部。UDP 的流偏移从当前数据报载荷起点计算。

| 退出码 | 脚本应如何处理 |
| --- | --- |
| 0 | 分析完成，未发现影响结果的异常。仅有握手时可为零消息 |
| 2 | 分析完成，结果可供排查。检查截断、校验失败、重叠冲突、流缺口、残帧、消息解析错误或传输层完全不匹配。单独执行 `validate` 时表示 PSL 无效 |
| 1 | 参数、输入、输出或协议加载失败，包括缺少自定义分帧插件。检查 stderr |

**脚本兼容性**　过去可能返回 0 的业务校验错误和残帧现在返回 2。字段树可用时消息为 `partial`，无法完成解析时为 `failed`。缺口前后的独立消息仍可为 `success`，应同时检查整个进程的退出码。

### 实时采集和配置

在 macOS 回环接口抓取沪市模拟流量时，可在同一次采集中查看实时字段、保存解析结果和保留原始报文。在工程根目录运行以下命令，等显示抓包启动信息后再运行使用固定端口 9002 的 gt-auto 沪市用例。按 Ctrl-C 停止。

```bash
target/release/packetscope capture \
  -i lo0 -f "tcp port 9002" \
  --psl ./protocols/exchanges/sse_bin.psl \
  --format text --show-fields \
  --jsonl messages.jsonl -o sse.pcap
```

| 参数 | 输出行为 |
| --- | --- |
| `--psl` | 与 `-p`、`--protocol` 等价，接受 PSL 路径或协议名。下面三个消息输出选项均需指定协议 |
| `--format text` | 每条消息显示时间、协议版本、方向、类型、长度、状态和来源包范围。改用 `--format json` 则向 stdout 逐行输出完整 JSON |
| `--show-fields` | 在文本摘要下展开字段树，`@16+4` 表示从帧起点偏移 16 字节、长度为 4 字节。单独使用时默认启用文本输出 |
| `--jsonl FILE` | 每解析出一条业务消息立即写入一行 JSON，包括完整字段树或失败原因。可以独立使用，也可以和终端显示同时使用 |
| `-o FILE` | 保存原始网络包，供以后重放。一个业务消息可能跨多个 TCP 包，一个包也可能包含多条消息 |

仅指定协议时仍只显示运行统计。统计和诊断写入 stderr。JSONL 文件可在采集过程中用 `tail -f messages.jsonl` 查看，格式与离线 `analyze -p ... --format json` 一致。PCAP 与 JSONL 都会覆盖同名文件，请使用不同路径。实时输出独立于历史窗口，`--history-limit 0` 也可以逐条写出。

`capture` 按 BPF 过滤后采集源交付的包数执行 `--max-packets`。正常停止时应满足 `delivered = processed + qdrop`。文件在入队前写入，成功刷新后可回读 `delivered` 包。队列满时跳过当前包的实时分析，已保存的包仍可离线分析。`kernel_drop`、`interface_drop` 单独报告，无法获取设备统计时显示 `unknown`。

`capture --history-limit N` 分别保留最近 N 个报文、N 条消息和 N 条已关闭流，默认各 1024 条。设为 0 时只保留累计结果和运行所需状态。历史窗口淘汰与队列丢包分别报告，淘汰不影响 pcap 落盘，也不会清除已计入汇总的错误。长期留存请使用 `-o`。

发现丢包或解析异常退出 2，采集、写入、刷新或线程失败退出 1。实时文件直接写入目标，运行中断时可能只保留部分记录。回环或校验和卸载环境可能出现 IPv4 头校验异常，请结合抓包位置排查。

`protocols` 和 `-p` 递归搜索工作目录下的 `protocols` 和可执行文件旁的 `protocols`。可重复添加 `--paths <目录>`。优先匹配协议声明名，再匹配不含扩展名的文件名，忽略 ASCII 大小写。重名时用显式文件路径选定。自定义分帧插件需在执行前可用。

用 `--config <文件>` 加载 TOML，缺省配置如下。相对路径从工作目录解析，`schema_paths` 替换默认搜索列表，可执行文件旁的协议目录始终参与发现。

```toml
schema_paths = ["./protocols"]
max_flows = 100000
max_buffered_bytes = 268435456
max_stream_issues = 10000
flow_idle_timeout_ms = 300000
reassembly_pending_limit_bytes = 4194304
reassembly_gap_timeout_ms = 5000
```

`max_buffered_bytes` 是活跃 TCP 连接共享的逻辑缓冲预算，默认 256 MiB，覆盖乱序和分帧数据及相关元数据。超出预算时提前清算最久未活动且还占用缓冲的流，报告 `buffer_budget` 并返回 2。历史记录、活跃流索引、分配器和当前处理批次另占内存。诊断明细默认保留前 10000 条，省略量写入 `omitted_stream_issues`。性能数据与复现命令见[性能记录](docs/performance.md)。

## 开发

```bash
cargo fmt --all                # 格式（CI 强制）
cargo check --workspace        # 编译检查
cargo test --locked --workspace
cargo test --locked --workspace --no-default-features
cargo clippy --workspace --all-targets -- -D warnings   # Lint（CI 强制）
```

如有本机回环采集权限，可在 macOS 或 Linux 运行以下检查。打包脚本需要 Python 3.9 或更高版本，发布流程使用 3.12。脚本会从空目录调用解压后的二进制进行自检。

```bash
cargo build --locked --release -p packet-cli
python3 scripts/check-live.py target/release/packetscope
python3 scripts/package.py target/release/packetscope packetscope-local --out target/dist
```

### 沪深 Binary 抓包验证

[SSE_BIN v0.57.0](protocols/exchanges/sse_bin.psl) 和 [SZSE_BIN v1.29.0](protocols/exchanges/szse_bin.psl) 覆盖登录、平台状态、心跳、委托和确认。深市委托与确认限 `ApplID=010`。每个市场的 CSV 流程、报文数据和 TOML 配置都在本工程维护。脚本使用相邻的 gt-auto 仓库在本机回环发包，步骤与边界见[测试方案和 DSL 设计](docs/exchange-capture.md)。

| 市场 | 流程 CSV | gt-auto 配置 | 直接运行地址 |
| --- | --- | --- | --- |
| 沪市 | [sse_test_case.csv](tests/gt-auto/sse/sse_test_case.csv) | [gw-auto-sse.toml](tests/gt-auto/sse/gw-auto-sse.toml) | `[::1]:9002` |
| 深市 | [szse_test_case.csv](tests/gt-auto/szse/szse_test_case.csv) | [gw-auto-szse.toml](tests/gt-auto/szse/gw-auto-szse.toml) | `[::1]:9003` |

在 macOS 访达中双击 [run-exchanges.command](scripts/run-exchanges.command)，或从工程根目录执行以下命令。脚本自动构建 PacketScope 与 gt-auto，依次验证两市。每次先启动回环抓包，等抓包就绪后再发包，完成后自动停止抓包、分析并打印结果目录。仅替换 TOML 运行副本中的端口。

```bash
./scripts/run-exchanges.command
```

终端在抓包期间逐条显示 PSL 解码结果。脚本确认 `messages.jsonl` 已收到预期消息后停止采集，再用 PCAP 回放核对并生成 `messages.txt`。追加 `--market sse` 或 `--market szse` 可单独运行一个市场。gt-auto 放在其他位置时用 `--gt-auto <源码目录>` 指定。

### Workspace 结构

| crate | 职责 |
| --- | --- |
| `packet-model` | 共享数据模型（Packet / Flow / Message / Field），零工作区依赖 |
| `packet-capture` | libpcap 封装 + `CaptureSource` 抽象（`libpcap` feature 门控）|
| `packet-decode` | Ethernet / IPv4 / IPv6 / TCP / UDP 解码（Phase 2 完整实现）|
| `packet-reassembly` | TCP 流重组（纯算法，wrapping 序列号数学已实现并测试）|
| `packet-flow` | 流表与生命周期管理 |
| `packet-framing` | 消息边界识别（六种框定方式，Phase 4 实现）|
| `packet-dsl` | PSL 语言层：IR / 校验（Phase 4 提供解析器）|
| `packet-parser` | Schema 运行时引擎 + 协议注册表 |
| `packet-filter` | 四类过滤（Capture / Display / Stream / Field）|
| `packet-storage` | JSON 导出、经典 PCAP 落盘，CSV 待实现 |
| `packet-core` | pipeline 编排、Session、配置、日志 |
| `packet-fixtures` | 测试地基：程序化合成 pcap（dev-only）|
| `packet-cli` | `packetscope` 命令行（clap）|
| `packet-gui` | `packetscope-gui` 桌面应用（egui/eframe）|

### 平台说明

- **macOS / Linux**：开箱即用（系统 libpcap）。
- **Windows**：实时抓包需 Npcap；无 Npcap SDK 的环境（如 CI）以
  `--no-default-features` 构建，保留 pcap、pcapng 和模拟源，关闭网卡枚举与实时采集。

## 许可证

[MIT](./LICENSE)
