# Changelog

本文件记录用户可见的变更；语义化版本，`Unreleased` 段落随阶段推进维护。

## [Unreleased]

## [v0.2.0] — 2026-12-21

PacketScope 现在能在抓包过程中显示业务字段，并将每条消息写入 JSON Lines。发行包附带合成的 TCP 拆包、粘包样例。在解压目录运行以下命令，可看到两条解析成功的 `SimpleMessage`。

```bash
./packetscope analyze -i protocols/examples/chat.pcap -p CHAT
```

### 实时解析与沪深联调

- `capture --psl` 接受协议文件路径或协议名。用 `--format text --show-fields` 查看字段，`--jsonl` 逐条写入消息，`-o` 保存原始 PCAP。两个输出文件均会覆盖同名目标。
- 新增 SSE_BIN v0.57.0 和 SZSE_BIN v1.29.0，已在 gt-auto 回环模拟中验证登录、平台状态、心跳、委托和确认。深市委托与确认仅覆盖 `ApplID=010`。详见[验证范围与用例](https://github.com/xinchentechnote/packetscope/blob/v0.2.0/docs/exchange-capture.md)。
- 发布包包含可直接运行的离线样例、PSL、使用文档和模拟用例。macOS 和 Linux 支持实时采集，Windows 预编译包仅提供离线功能。完整联调脚本在源码仓库中。

### 字段追溯与资源控制

- `analyze --format json` 默认边读边写。使用 `--retain-all` 可先保留完整会话。文件输出保持临时写入与原子替换，stdout 可能在输入报错前已写出一部分记录。
- 协议消息新增 `protocol_version` 和 `source_spans`。按流偏移记录实际贡献的原始报文区间，排除交错连接、重传裁剪和分隔符。修复 IPv4 和 UDP 声明长度以外的数据被当作载荷的问题。
- `capture` 的历史窗口默认各保留 1024 个报文、消息和已关闭流，可用 `--history-limit` 调整。新增 `max_buffered_bytes` 和 `max_stream_issues`，达到诊断明细上限后继续统计省略数量。
- Rust 调用方可用 `reanalyze_protocol` 在独立会话重跑。非空会话切换协议将返回错误。报文解码移到引擎，消息和报文集合访问器返回当前保留的双端队列，累计数通过各自的计数方法读取。

### 离线与实时分析

- 修复重叠填洞、服务端乱序和活跃连接被提前关闭的问题。流缺口和残帧可在 `analyze --summary` 查看，`-o` 支持文本与 JSON Lines。
- 修正 PSL 引用作用域、位组解析和错误定位。`protocols` 与 `-p` 递归发现随包分发的协议。重名时需使用显式路径。
- 实时队列拥塞时，后续报文仍可解析。`--max-packets` 按采集源交付数停止。最终统计分列队列、内核及网卡丢包，pcap 保留原始长度和捕获长度。
- `--config` 可设置活跃流容量、空闲超时、单方向乱序缓存上限和实时缺口超时。
- 脚本需处理退出码变化。丢包、业务校验失败和残帧等数据异常返回 2。读取、写入、刷新、参数或运行时插件错误返回 1。无效 PSL 的 `validate` 返回 2。

## [v0.1.0] — 2026-12-14

基于 Rust + PCAP + TCP 流重组 + DSL 的可视化网络协议分析器首个功能版本。
目标：替代「Wireshark + Lua 插件 + tcpdump」在自定义二进制协议调试场景中的组合。

### 离线分析（P2）

- 经典 pcap 自研 reader（µs/ns 魔数、大端/小端、caplen 卫兵，无 libpcap 依赖）+ pcapng（pcap-file，EPB/多接口/if_tsresol）
- L2–L4 解码：Ethernet（含 802.1Q/Q-in-Q VLAN 穿越）、IPv4（校验和/分片检测）、IPv6（扩展头链/原子分片）、TCP、UDP，及 RawIp/BSD loopback/Linux SLL 链路
- 解码永不失败（ADR-5）：畸形输入产出「部分层 + issues」，proptest + fuzz 背书
- **decode 吞吐实测 21.6M pps / 21.9 GB/s**（Apple M4 Pro，criterion）

### TCP 流重组（P3）

- 全量重组状态机：wrapping 序列号数学、乱序 BTreeMap 缓冲、first-wins 重叠裁剪、strict 交付、gap 清算、FIN/RST、pending 上限卫兵
- FlowEngine：SYN 复用检测、空闲驱逐、EOF 清算、终态快照
- proptest 三性质（分片不变性 / 重传不重复 / 偏移有界不重叠）512×3 cases
- 顺序流重组 **1.39 GB/s**（目标 800 MB/s）
- 限制清单 L1–L10 见 `docs/tcp-reassembly.md`

### DSL 协议解析（P4）

- PSL（PacketScope Schema Language）全链路：lexer → 递归下降 parser → 语义校验器（语法规格冻结于 `docs/psl-spec.md` V1.0）
- 六种消息框定：length_prefix（含 includes_header=false）、fixed、delimiter、header_calc（LenExpr）、custom、per_datagram
- FieldProgram 解释器：字段级 offset/length 注记（Hex 联动）、合成前缀字段、when 条件、bits（msb/lsb）、checksum（CRC16/CRC32/XOR/Add）、repeat（三种计数来源）、内联对象提升、枚举
- dispatch 摘要（便宜路径）+ 惰性字段树
- **GLSE 全覆盖协议族**：五份示例 Schema 逐项覆盖全部语法，端到端字段树断言 + checksum 独立实现交叉验证

### 实时抓包（P5）

- libpcap 实时捕获（非阻塞轮询 + stop 信号，BPF 编译校验）
- capture/analysis 两线程 + bounded channel 丢帧背压（ADR-1）
- Ctrl-C 优雅停止、`--duration`/`--max-packets` 自动停止、实时进度统计
- 抓包落盘（经典 pcap，Windows CI 亦可验证写入路径）
- `-p` 实时协议解析（与离线共用 pipeline）

### CLI 命令

```
packetscope interfaces                       # 列出网卡
packetscope analyze --input f.pcap --protocol chat [--format json]
packetscope decode   --input f.pcap --packet-id 3
packetscope stream   --input f.pcap --flow-id 1 [--format annotated]
packetscope capture  -i en0 -f "tcp port 9001" -o live.pcap -p chat
packetscope validate --schema proto.psl
packetscope protocols
```

### 平台说明

- macOS / Linux：全功能（实时抓包需 root 或能力授权）
- Windows：离线分析与协议解析全功能可用（无 Npcap 依赖）；实时抓包需安装 Npcap 后从源码构建
- 附件包内含 `packetscope` CLI、示例协议目录（protocols/）、README 与 LICENSE
- `packetscope-gui` 当前为骨架窗口（P7 交付完整桌面端），随源码构建

### 质量指标

- 223 测试（单元 / 集成 / proptest / fuzz-ready）、fmt 零警告、clippy `-D warnings` 双 feature 配置
- 三平台 CI（macOS / Ubuntu / Windows）
- 基准数据与测试环境见 `docs/performance.md`；架构全文见 `docs/architecture.md`
EOF
echo "changelog written"
