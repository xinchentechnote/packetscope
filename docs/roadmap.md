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
- ✅ **P2 离线分析** —— 自研经典 pcap reader（纯 Rust，无 libpcap 依赖）+
  pcapng（pcap-file）；Eth/VLAN/IPv4/IPv6/扩展头/TCP/UDP/Null/SLL 解码；
  `analyze`/`decode` 实测可用；decode 基线 **21.6M pps**（performance.md）；
  154 测试 + proptest + fuzz targets
- ⬜ P3 起待启动

## 阶段详情

### P2 离线分析（CLI）✅（2026-12-12）

**目标**：`packetscope analyze` / `decode` 对 PCAP/PCAPNG 文件产出真实分析结果。

| 项 | 内容 |
| --- | --- |
| 交付物 | **实现偏离记录**：离线读取改为自研经典 pcap reader（`PcapFileSource`，任意 `Read`，µs/ns/大端全支持）—— libpcap offline 需要目标平台装 Npcap SDK，自研路径让 Windows 无 SDK 也能完整跑离线分析与全部离线测试（live 抓包仍走 libpcap）；pcapng 经 pcap-file 3.0（EPB，多接口，未知块跳过）；`open_offline` 魔数嗅探分派。decode：Eth+VLAN(Q-in-Q)/IPv4(校验和+分片)/IPv6(扩展头链+原子分片)/TCP/UDP + Null/SLL 链路；CLI `analyze`（Text 表/JSON 行 + 汇总统计 + 退出码 0/2）/ `decode`（层树 + 三栏 Hex + JSON）；criterion bench ×4；fuzz targets ×2（decode / offline_reader）|
| 验收 | 合成 fixture 端到端断言全绿（pcap+pcapng）；proptest「任意输入不 panic / payload 有界」2048+1024 cases；**实测 decode 21.6M pps / 21.9 GB/s**（目标 1M pps，21 倍余量，见 performance.md）；退出码语义实测 |
| 涉及 crate | packet-capture / packet-decode / packet-cli / packet-fixtures / packet-storage |

### P3 TCP 流（CLI）⬜

**目标**：正确重组 TCP 字节流并以 `stream` 命令输出双向数据。

| 项 | 内容 |
| --- | --- |
| 交付物 | `TcpStreamBuffer` 全量状态机（乱序/重传/重叠/gap/回绕/FIN/RST）；`FlowTable` 生命周期（超时/复用/驱逐）；`stream` 命令（raw/ascii/annotated/json）；`docs/tcp-reassembly.md` 限制清单对照表 |
| 验收 | §10.2 全部合成场景绿；property ①②③（分片不变性/重传不重复/偏移有界）绿 |
| 涉及 crate | packet-reassembly / packet-flow / packet-core / packet-cli |

### P4 DSL Framing 与解析（CLI）⬜

**目标**：PSL Schema 驱动的两阶段解析全链路。

> **语法设计已提前完成**：`docs/psl-spec.md` V1.0 已冻结（词法 / EBNF /
> 语义细则 / 校验清单 / 决策记录 D1-D10），IR（packet-dsl）已补齐对应表达力
> （bits / zstring / 枚举引用 / when / dispatch 兜底 / 表达式）。
> P4 的任务是实现：lexer / parser / validator / 运行时 —— 规格不再演进。

| 项 | 内容 |
| --- | --- |
| 交付物 | PSL lexer/递归下降 parser/校验器（按 psl-spec.md 实现，`packet-dsl`）；六种 Framer 实现（`packet-framing`）；FieldProgram 解释器 + dispatch（`packet-parser`）；`validate` / `protocols` 命令；示例协议（chat / sse_order 已就绪，`validate` 的第一批用例）；dsl/framer fuzz |
| 验收 | 示例 pcap → 字段树与偏移断言（数据层：`offset+len ⊆ frame`）；interpreter bench；错误 DSL / 残缺数据不 panic |
| 涉及 crate | packet-dsl / packet-framing / packet-parser / packet-filter / packet-cli |

### P5 实时抓包（CLI）⬜

**目标**：`packetscope capture` 实时采集 + 实时解析 + 落盘。

| 项 | 内容 |
| --- | --- |
| 交付物 | live capture 源 + BPF 编译校验；三线程模型（capture/analysis/sink）+ bounded channel 背压；libpcap savefile 落盘；统计输出；Ctrl-C 优雅停止 |
| 验收 | macOS/Linux 实测冒烟清单（丢包统计、暂停恢复语义、停止落盘完整）；Windows 离线回归绿 |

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
