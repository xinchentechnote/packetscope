# PacketScope Roadmap

> 本文是阶段的**权威进度表**；[architecture.md](architecture.md) §16 保留摘要。
> 阶段调整在此记录修订历史，每个 Phase 完成时更新状态与交付证据。

## 修订历史

| 版本 | 日期 | 变更 |
| --- | --- | --- |
| V1.0 | 2026-12-11 | 初版阶段计划（架构文档 §16 原表） |
| V1.1 | 2026-12-12 | **GUI 后置**：GUI 交付项从 P2/P3 剥离；原 P6「GUI 完善」与 P7「平台化」对调为 **P6 = 协议分析平台、P7 = GUI**；`replay` 随自动化回归归入 P6 |

## V1.1 决策：GUI 后置

1. **架构一致性**：核心主张「UI 不含任何协议知识」——GUI 是分析内核之上的纯视图层。
   内核（`Session` / `SessionEvent` / `DecodedMessage` 契约面）先在 P2-P6 的 CLI 路线上
   打磨稳定，GUI 在 P7 **一次开发到位**，避免每个阶段跟随内核演进而返工 GUI。
2. **价值排序**：「替代 tshark + Lua」的核心场景（自动化、CI 管道、协议回归测试）以
   CLI 为主；GUI 是面向人工调试的增益层，后置不阻塞核心价值闭环。
3. **接口稳定**：P1 已交付可编译的 GUI 骨架窗口；P2-P6 每阶段的内核数据模型即
   GUI 的契约面，P7 直接消费冻结后的接口。

## 当前状态

- ✅ **P0 架构设计** —— `docs/architecture.md` V1.0/V1.1
- ✅ **P1 项目骨架** —— commit `1b1f0bd` + `197f9bf` + `a48a9d9`（V1.1 路线）+
  `6c39a0c`（PSL 规格）；CI 三平台绿
- ✅ **P2 离线分析**（commit `4ecd7b6`）—— 离线读取/解码/CLI/基线 21.6M pps
- ✅ **P3 TCP 流** —— 重组器全量 + FlowEngine + `stream` 命令（限制清单 L1-L10）
- ✅ **P5 实时抓包**（commit 本次）—— LiveCaptureSource（非阻塞轮询 +
  stop 信号 + BPF 校验 + Savefile 落盘）；LiveRun 编排（capture/analysis
  两线程 + bounded 8192 channel 丢帧背压 + ingest_packet 共用路径）；
  CLI `capture`（Ctrl-C / duration / max-packets / 统计打印 / -o 落盘 /
  -p 实时协议解析）；**实测冒烟**（macOS lo0：真实 TCP 交互 → 双向流重组
  C→S 60B / S→C 19B Complete、丢包 0、落盘读回闭环）
- ✅ **P4 DSL 解析** —— PSL 全链路（lexer/parser/validate，
  chat.psl + sse_order.psl 全文验收）；六种 Framer（length_prefix 含 LE/BE
  与畸形重同步）；FieldProgram 编译/解释器（合成字段 D3 / when / bits /
  checksum / enum / repeat / 内联提升 TypeRef）；dispatch summary；
  pipeline 全链接入（流数据 → framing → dispatch → 惰性字段树）；
  CLI `validate` / `protocols` / `analyze --protocol` 实测可用；
  **端到端闭环：跨 segment 拆分的消息经重组+framing+DSL 解析完整还原**；
  fuzz targets ×4（dsl_parse / field_program / decode / offline_reader）；
  interpreter 基线 808ns/消息（29B）
- ✅ **P5.1 离线分析、P5.2 实时可靠性本地验收通过**。P5.3 字段来源追溯、流式输出和缓冲上限本地验收通过。见[从需求到实现的优化计划](optimization-plan.md)。
- ⬜ P6 协议分析平台、P7 GUI 待启动

## 阶段详情

### P2 离线分析（CLI）✅（2026-12-12）

**目标**：`packetscope analyze` / `decode` 对 PCAP/PCAPNG 文件产出真实分析结果。

| 项 | 内容 |
| --- | --- |
| 交付物 | **实现偏离记录**：离线读取改为自研经典 pcap reader（`PcapFileSource`，任意 `Read`，µs/ns/大端全支持）—— libpcap offline 需要目标平台装 Npcap SDK，自研路径让 Windows 无 SDK 也能完整跑离线分析与全部离线测试（live 抓包仍走 libpcap）；pcapng 经 pcap-file 3.0（EPB，多接口，未知块跳过）；`open_offline` 魔数嗅探分派。decode：Eth+VLAN(Q-in-Q)/IPv4(校验和+分片)/IPv6(扩展头链+原子分片)/TCP/UDP + Null/SLL 链路；CLI `analyze`（Text 表/JSON 行 + 汇总统计 + 退出码 0/2）/ `decode`（层树 + 三栏 Hex + JSON）；criterion bench ×4；fuzz targets ×2（decode / offline_reader）|
| 验收 | 合成 fixture 端到端断言全绿（pcap+pcapng）；proptest「任意输入不 panic / payload 有界」2048+1024 cases；**实测 decode 21.6M pps / 21.9 GB/s**（目标 1M pps，21 倍余量，见 performance.md）；退出码语义实测 |
| 涉及 crate | packet-capture / packet-decode / packet-cli / packet-fixtures / packet-storage |

### P3 TCP 流（CLI）✅（2026-12-12）

**目标**：正确重组 TCP 字节流并以 `stream` 命令输出双向数据。

| 项 | 内容 |
| --- | --- |
| 交付物 | `TcpStreamBuffer` 全量状态机（wrapping 序列号数学 + 乱序 BTreeMap + first-wins 重叠裁剪 + strict 交付 + gap 清算 + FIN/RST + pending 上限卫兵）；`FlowEngine`（SYN 复用 / 空闲驱逐 / EOF 清算，终态快照同步）；pipeline 接入（Session 流数据 + finished_flows）；`stream` 命令（raw/ascii/annotated/json）；**关键语义决策**：stream_offset = seq − anchor（完整流偏移，洞不扭曲）；`docs/tcp-reassembly.md`（限制清单 L1-L10 + 测试矩阵 + 配置表） |
| 验收 | 状态机 15 分支测试绿；proptest ①②③ 512×3 cases 绿；生命周期 6 场景绿；端到端 8 场景绿；重组 bench 基线（顺序 1.39 GB/s 达标、乱序 0.49 GB/s 如实记录为 Backlog 观察项）；`stream` 冒烟实测（含 SYN 复用场景的真实输出验证） |
| 涉及 crate | packet-reassembly / packet-flow / packet-core / packet-cli |

### P4 DSL Framing 与解析（CLI）✅（2026-12-13）

**目标**：PSL Schema 驱动的两阶段解析全链路。

> **语法设计已提前完成**：`docs/psl-spec.md` V1.0 已冻结（词法 / EBNF /
> 语义细则 / 校验清单 / 决策记录 D1-D10），IR（packet-dsl）已补齐对应表达力
> （bits / zstring / 枚举引用 / when / dispatch 兜底 / 表达式）。
> P4 的任务是实现：lexer / parser / validator / 运行时 —— 规格不再演进。

| 项 | 内容 |
| --- | --- |
| 交付物 | PSL lexer + LL(1) 递归下降 parser + 校验器（§8 七组规则，示例协议全文验收）；六种 Framer（`StreamAssembler` 装配基座 + max_len 卫兵 + 畸形前缀逐字节重同步）；FieldProgram 编译（IR → 扁平指令序列）+ 解释器（offset 注记字段树 / 合成前缀字段 D3 / when 条件 / bits / checksum / TypeRef）；dispatch summary（编译期静态偏移）；`analyze --protocol` / `validate` / `protocols`；fuzz targets ×4；interpreter bench |
| 验收 | 端到端集成测试：CHAT 协议 × 跨 segment 拆分消息 → 字段树 offset/len/值全断言（`offset+len ⊆ frame`）；错误 DSL / 残缺数据不 panic（fuzz + proptest）；interpreter 808ns/消息；**实测 analyze --protocol 输出完整字段树（含跨段消息）**
| **GLSE 全覆盖协议族**（2026-12-13）—— 虚构交易所五协议（md=UDP per_datagram / trader=length_prefix includes_header=false / fixbridge=delimiter / admin=header_calc+字计 / hb=fixed），**psl-spec V1.0 全语法矩阵逐项覆盖**（6 framing、11 标量、bits 双向位序、4 算法 checksum、repeat 三种计数、内联提升、when 双向与点分引用、区间/多值 dispatch、default raw）；合成 pcap → 字段树 offset/len/值全断言 + checksum 独立实现交叉验证；**过程中修复 7 个真 bug**（msb/lsb 位游标语义、repeat children 收集、when Jump 双加、header→变体 scalars 传递、assembler drop_front 偏移、header_calc 双加 header_len、F32/F64 宽度定义） |
| 涉及 crate | packet-dsl / packet-framing / packet-parser / packet-filter / packet-cli |

### P5 实时抓包（CLI）✅（2026-12-13）

**目标**：`packetscope capture` 实时采集 + 实时解析 + 落盘。

| 项 | 内容 |
| --- | --- |
| 交付物 | `LiveCaptureSource`（非阻塞轮询 + `Arc<AtomicBool>` stop 信号——读超时方案的超时行为跨平台不确定，非阻塞行为完全确定；BPF `pcap_compile` 失败即 `InvalidFilter`；Savefile 落盘）；`LiveRun` 编排（capture/analysis 两线程 + bounded 8192 channel 丢帧背压；落盘内嵌 capture 线程——与架构三线程图的差异已记录为 ADR-1 简化）；`ingest_packet` 抽出（live/offline 共用 pipeline 路径）；CLI `capture`（Ctrl-C handler / --duration / --max-packets / 每秒进度 / 结束统计） |
| 验收 | live_pipeline 3 测试（MockSource 走 live 路径含协议解析 / stop 终止 / 落盘读回闭环）；**真实冒烟**（macOS lo0 19002 端口：nc 式交互 → 11 包双向重组 C→S 60B S→C 19B Complete、libpcap 丢包 0、--duration 8s 自动停止、落盘文件 `stream` 命令验证）；Windows 离线回归（CI no-default-features） |

### P5.1 可信离线分析 ✅（2026-12-20）

**2026-12-20 首批回归（T01 部分、T02）**。以 `cd1a08a` 为基线，C01 正常 CHAT 解析保持通过，C02 重叠填洞、C03 服务端乱序、C04 活跃长连接由失败转为通过。CLI、端到端测试和逐字节属性测试分别验证偏移、来源包、冲突位置及内容。详见 [TCP 重组设计](tcp-reassembly.md)。

```sh
cargo test --locked -p packet-cli --test offline
cargo test --locked -p packet-reassembly -p packet-flow
cargo test --locked -p packet-integration --test p3_tcp_streams
```

**第二批回归（T01 其余场景、T03–T05）**。原始评审脚本 C01–C13 已全部通过。[CLI 测试](../crates/packet-cli/tests/offline.rs) 使用仓库内生成的 pcap，并增加已知边界恢复、混合传输、纯握手、重叠冲突和文件保护检查。

| 范围 | 行为 | 回归证据 |
| --- | --- | --- |
| C05–C06 消息状态 | 解析失败保留阶段和消息内偏移，字段错误保留字段树并汇总为 `partial` | [分析引擎](../crates/packet-core/src/engine.rs)、[行情位字段与 UDP](../crates/packet-integration/tests/p5_glse_full_coverage.rs) |
| C07–C08 分帧 | 缺口前后数据分开处理。边界无法确认时保留原始数据并标明未解析范围。结束时报告残帧 | [分帧测试](../crates/packet-framing/tests/framers_test.rs) |
| C09–C12 协议 | 传输层双向匹配、插件预检、按声明顺序校验字段路径，拒绝递归结构 | [PSL 校验](../crates/packet-dsl/tests/parser_acceptance.rs)、[解释器测试](../crates/packet-parser/src/analyzer.rs) |
| C13 文件 | `analyze -o` 支持文本与 JSON Lines，`--summary` 单独写入 JSON。保护输入和协议文件 | [命令实现](../crates/packet-cli/src/commands.rs) |

本地提交 `232bb0e`。默认配置通过 260 项测试，关闭默认 feature 通过 258 项。两套配置均通过 Clippy，格式及差异检查通过。

### P5.2 实时可靠性与发布包本地验收 ✅（2026-12-21）

| 任务 | 验收结果 | 可复查的实现和测试 |
| --- | --- | --- |
| T06 · L01 | 采集源序号与会话 ID 分离。强制丢一个包后，新连接仍能解析。正常停止时交付数等于处理数加队列丢包数 | [实时管线及拥塞测试](../crates/packet-core/src/live.rs) |
| T07 · L02–L03 | 数量、时长和 Ctrl-C 均可停止，退出时排空队列。读取、写入和刷新错误传至调用方。截断包回读保留原长和捕获长度 | [实时集成测试](../crates/packet-core/tests/live_pipeline.rs)、[pcap 写入器](../crates/packet-storage/src/pcap_writer.rs) |
| T08 · L04–L06 | 离线与实时共用收尾逻辑。重复收尾不重复发消息，重置后 ID 从 1 开始。验证空闲清理、容量驱逐、单方向溢出和缺口超时 | [分析引擎](../crates/packet-core/src/engine.rs)、[流引擎](../crates/packet-flow/src/engine.rs) |
| T09 · L07 | 协议列表与按名加载共用递归搜索。两个 ARM64 归档解压后均可从空目录列出 CHAT 和 GLSE_MD，校验全部示例协议并解出 Heartbeat | [协议发现](../crates/packet-cli/src/protocols.rs)、[打包自检](../scripts/package.py) |

- macOS ARM64 工作区默认配置通过 272 项测试，关闭默认 feature 通过 270 项。两种配置均通过 Clippy，C01–C13 全部通过。Linux ARM64 容器内通过核心、CLI、流和重组模块共 87 项测试。
- 两次 50,000 包压力测试中，开启调试断言时处理 21,010 包、队列丢弃 28,990 包，关闭断言时分别为 16,197 和 33,803。两次均无已处理却无法查询的包。具体分配受线程调度影响。
- [回环实抓](../scripts/check-live.py)使用 release 二进制和本机 IPv6 UDP。macOS 的 `lo0` 与断开外部网络的 Debian ARM64 容器的 `lo` 均交付、处理、回读各 10 包，队列丢包为 0。空闲超时和 Ctrl-C 均正常退出，回读各 0 包。另测 macOS IPv4 回环时，10 包均报告头校验异常并返回 2。
- Windows x86_64 MSVC 仅完成 CLI 和内核关闭默认 feature 的交叉编译检查，包含测试代码。未在 Windows 本机运行，未触发远端 CI 或发布。

### P5.3 可追溯、可控的内核 ✅（2026-12-21）

| 任务 | 已验证行为 | 可复查的实现和测试 |
| --- | --- | --- |
| T10 字段来源与协议版本 | 包 1、3 组成的帧不误选另一连接的包 2。跨包字段、多帧、重传、乱序填洞、缺口恢复及 UDP 均可回读原始字节。新会话重跑同名新版本协议后，旧消息仍按原实例延迟解析 | [双向定位](../crates/packet-core/tests/provenance.rs)、[逐字节属性测试](../crates/packet-reassembly/tests/reassembly_props.rs) |
| T11 分离计算与存储 | 引擎独立解码。JSON 默认逐包写出，EOF 按流 ID 清算。九组输入与完整模式的输出、诊断、摘要及退出码一致。读入失败保护已有文件。窗口淘汰不复用 ID，不抹除错误和统计 | [CLI 对照](../crates/packet-cli/tests/offline.rs)、[实时窗口](../crates/packet-core/tests/live_pipeline.rs) |
| T12 全局预算与优化 | 限制乱序、分帧、来源及相关元数据，窗口历史单独控制。小预算触发提前清算，诊断达到上限仍保留省略数及异常退出码。去除逐字段临时字节复制、JSON 中间对象树和重复流快照 | [资源计量](../crates/packet-core/src/engine.rs)、[直接写出](../crates/packet-storage/src/json.rs)、[性能记录](performance.md) |

- 工作区默认配置 291 项、关闭默认 feature 289 项测试通过，两种配置均通过 Clippy。C01–C13 回归通过。Linux 与 Windows x86_64 仅交叉检查关闭默认 feature 的 CLI、内核、测试和样例代码。
- macOS ARM64 release 实测，10 万到 100 万条 CHAT 的流式峰值 RSS 中位数从 4.52 MiB 增至 4.89 MiB。100 万条吞吐约 50.4 万条/秒。单连接、短连接、重叠乱序和单包多帧均已记录三轮样本。
- macOS IPv6 回环长测 30 分钟，共处理 36,002 包并解析 1,800,001 条消息，后 5 分钟与第 6–10 分钟 RSS 中位数之比为 1.0220。最终构建独立复测 10 分钟，解析 600,001 条消息。两次队列、内核和网卡丢包均为 0。另用 UDP 实抓验证 10 包停止、回读、空闲超时和 Ctrl-C。
- 只读观察样例验证包入库、消息摘要和流关闭通知及会话查询。历史已释放时，重新分析需打开原始文件。尚未冻结 P7 的 GUI 接口。

### P6 协议分析平台 ⬜

**目标**：从分析器升级为协议开发平台（fin-protoc 生态互通）。

| 项 | 内容 |
| --- | --- |
| 交付物 | PacketDSL `.dsl` importer（按 `PacketDsl.g4` 锁定版本）；JSON/CSV 全字段导出；报文对比 diff；解析结果回归基线；`replay` 命令；`CustomFramer` 插件接口 Alpha |
| 验收 | 导入 `szse_bin_v1.29.dsl` 解析其合成 fixture；报文 diff 可定位到字段级；插件示例可编译运行 |

### P7 GUI ⬜

**目标**：基于冻结内核的完整桌面端（一次交付，见 architecture.md §12）。

| 项 | 内容 |
| --- | --- |
| 交付物 | Packet List（虚拟化）/ Protocol Tree / Hex Dump（字段↔字节双向联动）/ TCP Stream View / 过滤与搜索 / Schema 热切换 / 实时抓包控制（暂停-恢复）/ 深浅主题 |
| 验收 | §12 交互清单逐项验收记录；100 万包文件滚动帧预算达标（附测量方法） |

## Backlog（V1 后按 Benchmark 证据决定）

字段名 intern / Slab-Arena / 多线程分片解析 / SIMD hex 渲染 / PCAPNG 写入 /
fin-protoc IR 直接共享 / Wireshark Lua 生成器 / 请求响应关联 / 延迟统计 —— 详见
architecture.md §9.3 与 §13。
