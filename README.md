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

**Phase 1（项目骨架）已完成** —— workspace、14 个 crate、核心数据模型与
trait 接口、CLI/GUI 骨架、CI。阶段计划见架构文档 §16，权威进度表见
[docs/roadmap.md](docs/roadmap.md)。

> **V1.1 修订：GUI 后置** —— GUI 从各阶段剥离，集中到 P7 基于冻结的分析内核
> 一次交付；P2-P6 走 CLI 路线完整交付分析能力（理由见 roadmap.md）。

| Phase | 内容 | 状态 |
| --- | --- | --- |
| P0 | 架构设计 | ✅ |
| P1 | 项目骨架（本仓库当前状态） | ✅ |
| P2 | PCAP 离线分析（CLI：L2-L4 解码 / analyze / decode） | ✅ |
| P3 | TCP Flow 与流重组（CLI：stream） | ✅ |
| P4 | DSL Framing 与字段解析引擎（CLI：validate / protocols / analyze --protocol） | ✅ |
| P5 | 实时抓包（CLI：capture，Ctrl-C/落盘/实时解析） | ✅ |
| P5.1 | 可信离线分析（流缺口、消息诊断、PSL 校验、结果文件） | ✅ |
| P6 | 协议分析平台（PacketDSL 导入 / 导出 / 回归 / 插件 / replay） | ⬜ |
| P7 | GUI 完整桌面端（基于冻结内核一次交付） | ⬜ |

## 快速开始

依赖：Rust Stable（≥1.85）；macOS/Linux 需 libpcap（系统自带或包管理器安装）；
Windows 实时抓包需 [Npcap](https://npcap.com/)（含 SDK 才能以默认 feature 构建）。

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

# 实时抓包（P5）：Ctrl-C 停止，落盘 + 实时协议解析
cargo run -p packet-cli -- capture -i lo0 -f "tcp port 9001" -o live.pcap -p chat

# TCP 流重组（P3）：双向数据 + 缺失/重传注记
cargo run -p packet-cli -- stream --input live.pcap --flow-id 1 --format annotated

# 其余命令（validate/protocols）
cargo run -p packet-cli -- --help
```

### 离线分析结果

`analyze --format json` 每行输出一条 JSON 记录。指定 `-p` 时按消息输出，省略时按报文输出。诊断和运行统计写入 stderr。使用 `-o` 时 stdout 不重复输出结果，`--summary` 可单独保存包含流异常的 JSON 汇总。

| 退出码 | 脚本应如何处理 |
| --- | --- |
| 0 | 分析完成，未发现影响结果的异常。仅有握手时可为零消息 |
| 2 | 分析完成，结果可供排查。检查截断、校验失败、重叠冲突、流缺口、残帧、消息解析错误或传输层完全不匹配。单独执行 `validate` 时表示 PSL 无效 |
| 1 | 参数、输入、输出或协议加载失败，包括缺少自定义分帧插件。检查 stderr |

**脚本兼容性**　过去可能返回 0 的业务校验错误和残帧现在返回 2。字段树可用时消息为 `partial`，无法完成解析时为 `failed`。缺口前后的独立消息仍可为 `success`，应同时检查整个进程的退出码。

## 开发

```bash
cargo fmt --all                # 格式（CI 强制）
cargo check --workspace        # 编译检查
cargo test --workspace         # 单元测试
cargo clippy --workspace --all-targets -- -D warnings   # Lint（CI 强制）
```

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
| `packet-storage` | JSON/CSV 导出、PCAP 落盘 |
| `packet-core` | pipeline 编排、Session、配置、日志 |
| `packet-fixtures` | 测试地基：程序化合成 pcap（dev-only）|
| `packet-cli` | `packetscope` 命令行（clap）|
| `packet-gui` | `packetscope-gui` 桌面应用（egui/eframe）|

### 平台说明

- **macOS / Linux**：开箱即用（系统 libpcap）。
- **Windows**：实时抓包需 Npcap；无 Npcap SDK 的环境（如 CI）以
  `--no-default-features` 构建 —— `packet-capture` 自动退化为
  MockSource-only，其余 crate 全部正常工作。

## 许可证

[MIT](./LICENSE)
