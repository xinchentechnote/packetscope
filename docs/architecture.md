# PacketScope：基于 Rust + PCAP + DSL 的可视化网络协议分析器 架构设计 V1.0

| 项目 | 说明 |
| --- | --- |
| 文档版本 | V1.0（Phase 0 交付物，待评审） |
| 日期 | 2026-12-11 |
| 工具链基线 | Rust Stable 1.92.0 / cargo 1.92.0（macOS arm64 开发环境，CI 覆盖 macOS/Linux/Windows） |
| 状态 | 评审通过后进入 Phase 1（项目骨架） |

---

## 1. 项目定位与设计原则

PacketScope 是一个**面向自定义二进制协议的解析与调试平台**，目标是替代「Wireshark + Lua 插件 + tcpdump」这一在金融协议开发中的常用组合（fin-proto-rs 的 note.md 记录的正是这种工作流：`tshark -X lua_script:xxx.lua -i any -f "tcp port 8080" -V`）。

**核心主张：**

1. TCP 是字节流。业务报文必须从**重组后的双向流**中框出（Framing），而不是逐包解析。Lua 插件在 Wireshark 中做不到这一点的根本原因是 `tcp_dissector_table` + `desegment` 机制对自定义长度语义支持乏力。
2. 协议字段解析不硬编码，由 **Schema 驱动的运行时解释引擎**完成，Schema 与引擎解耦。
3. 字段↔字节**双向定位**（点字段高亮 Hex、点 Hex 反查字段）是一等公民能力，数据模型从第一天就为此设计。
4. CLI 与 GUI 共享同一个分析内核（pipeline），UI 不含任何协议知识。
5. 解析失败是**数据**不是异常：错误要带上字节偏移、上下文、可展示的链路，用于调试协议本身。

**非目标（V1 不做）：**

- 不做通用协议的全量支持（HTTP/DNS 等展示由 L2-L4 解码 + 自定义 Schema 覆盖）。
- 不做报文编辑/重放、请求响应关联（架构预留，Phase 7 之后）。
- 不承诺达到 Wireshark 的全部功能面；聚焦「自定义二进制协议调试」。
- 第一版不做极致优化（无锁、SIMD、JIT），先做**正确、可测、可分析**，用 Benchmark 驱动后续优化。

**设计原则（按优先级）：** 正确性 > 可测试性 > 可读性/模块边界 > 性能 > 功能数量。

---

## 2. 现有体系调研结论与复用决策

### 2.1 fin-protoc / PacketDSL 现状（实测调研，2026-12）

调研对象（均为 xinchentechnote 生态）：

- [fin-protoc](https://github.com/xinchentechnote/fin-protoc)：Go + ANTLR4 实现的协议编译器，将 PacketDSL 定义编译为 Java/Rust/Lua(Wireshark)/Go/Python/C++/Zig/C 八种语言的编解码代码。
- [fin-proto-rs](https://github.com/xinchentechnote/fin-proto-rs)：Rust 编解码框架（`BinaryCodec` trait + `binary-codec` crate），含 SSE/SZSE/BJSE/Risk 协议实现。

**PacketDSL 能力清单**（来自 `grammar/PacketDsl.g4` 与实际 `.dsl` 文件）：

| 能力 | 语法 | 状态 |
| --- | --- | --- |
| 基础类型 | `uint8..uint64 / int8..int64 / float32/64 / char[n] / zchar[n] / string / char[]` | ✅ 已实现 |
| 字节序 | `options { LittleEndian = false; }`（协议级全局） | ✅ |
| 变长字符串 | `options { StringPreFixLenType = u32; }` + `string` 字段 | ✅ |
| repeat 数组 | `repeat string ExtraInfo` | ✅ |
| 嵌套对象 | `SubOrder { ... }` 内联对象 | ✅ |
| 消息分派 | `match MsgType as Body { 1 : Logon, ... }`（含列表值） | ✅ |
| 长度字段 | `@lengthOf(x)` | ✅ |
| 校验和 | `@calculatedFrom("...")` | ✅（CRC16/CRC32/SSE_BIN/SZSE_BIN 在运行时 crate） |
| 填充 | `@leftPad / @rightPad('0')` | ✅ |
| 共享类型 | `MetaData X { ... }` + 字段引用 | ✅ |
| 位字段 bit field | — | ❌ roadmap 未完成 |
| `@tag`（FIX/STEP 标签协议） | — | ❌ roadmap 未完成 |

**关键结论（决定 PacketScope 的差异化设计）：**

1. **PacketDSL 是「编译期代码生成」语言**：语义落在生成的 codec 代码里（`BinaryCodec::decode` 返回结构体），解析产物没有字节偏移信息，无法支撑「字段↔Hex 双向定位」。
2. **PacketDSL 没有 Framing/传输层语义**：Lua 生成器硬编码 `tcp_table:add(8080, ...)`，无 `desegment_tcp` 逻辑，隐含假设「一个 TCP Segment 恰好一个报文」。这正是 PacketScope 的核心价值区。
3. **无协议版本、端口绑定、枚举、展示格式（如 N13(4) 价格缩放）、校验规则、GUI 注记**等分析器必需的元数据。
4. fin-protoc 的字段类型模型**成熟且经过生产验证**（SSE/SZSE 等真实协议），值得继承。

### 2.2 复用决策（按最新指示：PacketDSL 作为参考，不强制完全遵循）

| 决策 | 选择 | 理由与替代方案 |
| --- | --- | --- |
| Schema 语言 | **自研 PacketScope Schema Language（PSL）**，字段声明风格刻意与 PacketDSL 相近（降低迁移成本） | 替代方案 ① 直接复用 PacketDSL 语法：缺 framing/版本/展示/约束，且需在 Rust 里重写 ANTLR 语义，成本 ≈ 自研，但被旧语法锁死；② Kaitai Struct：生态成熟但 `.ksy` 的 YAML 风格对交易所协议可读性差、framing 同样缺失；③ YAML/TOML 声明协议：嵌套对象/数组/属性在 YAML 中表达繁琐，协议工程师习惯块状 DSL。 |
| `.dsl` 兼容 | **提供 PacketDSL Importer**（Phase 7），`.dsl → PSL IR` 的字段映射近乎 1:1 | 保住既有资产（szse_bin_v1.29.dsl 等可直接导入），不做语法级兼容承诺，避免被 fin-protoc 演进绑架。Importer 按 `PacketDsl.g4` 语法锁定版本。 |
| 运行时编解码 | **不复用** fin-proto-rs 的 `BinaryCodec`（它是 encode 优先、面向业务系统） | PacketScope 只需要 decode + 偏移信息，且要求 schema 驱动（运行时加载，非代码生成）。但 checksum 算法表（CRC16/CRC32/SSE_BIN/SZSE_BIN）作为**算法参照实现**，语义对齐。 |
| GUI 插件互操作 | Phase 7 可做 **PSL → Lua 生成器**（对齐 fin-protoc 的 lua_wsp_generator，但补上 desegment） | 反向增强生态，非 V1 范围。 |

> 结论一句话：**PacketScope 不与 fin-protoc 竞争「编解码代码生成」，而是补齐它完全没有的「运行时分析」层**——抓包、TCP 重组、Framing、字段级偏移回溯、可视化调试。两者通过 `.dsl` 导入与未来 IR 共享互通。

---

## 3. 总体架构

### 3.1 分层视图

```mermaid
flowchart TB
    subgraph Sources["采集层（可替换）"]
        PCAP_LIVE["libpcap 实时抓包"]
        PCAP_FILE["PCAP/PCAPNG 离线文件"]
        MOCK["Mock/回放源（测试）"]
    end

    subgraph Pipeline["分析内核 packet-core（同一引擎，CLI/GUI 共用）"]
        CAPTURE["CaptureSource<br/>(packet-capture)"]
        DECODE["L2-L4 解码<br/>(packet-decode: Eth/IPv4/IPv6/TCP/UDP)"]
        FLOW["流表 FlowTable<br/>(packet-flow: 四元组/生命周期)"]
        REASM["TCP 重组器<br/>(packet-reassembly: seq/乱序/重传/洞)"]
        FRAME["消息框定 Framer<br/>(packet-framing: 长度前缀/定界符/...)"]
        PARSER["Schema 解释引擎<br/>(packet-parser: 字段树/偏移/校验)"]
        FILTER["显示过滤器<br/>(packet-filter: AST)"]
    end

    subgraph Frontends["前端"]
        CLI["packet-cli (clap)"]
        GUI["packet-gui (egui)"]
        EXPORT["packet-storage<br/>(PCAP 写入/JSON/CSV 导出)"]
    end

    PCAP_LIVE --> CAPTURE
    PCAP_FILE --> CAPTURE
    MOCK --> CAPTURE
    CAPTURE --> DECODE --> FLOW --> REASM --> FRAME --> PARSER
    FILTER -.作用于 Packet/Message 列表.-> CLI
    FILTER -.-> GUI
    Pipeline -->|SessionEvent 流| CLI
    Pipeline -->|SessionEvent 流| GUI
    Pipeline --> EXPORT

    subgraph Schema["协议定义层（与引擎解耦）"]
        PSL["PSL Schema 文件<br/>(packet-dsl: 词法/语法/校验/IR)"]
        IMPORT["PacketDSL importer<br/>(Phase 7)"]
        IMPORT --> PSL
    end
    PSL -->|"编译为运行时 Schema"| PARSER
    PSL -->|"FramingSpec"| FRAME
```

### 3.2 Workspace 与 crate 划分

13 个成员（10 个 lib + 3 个 bin），对应需求清单做了两处调整：`packet-export` 并入 `packet-storage`（同为「结果落地」职责）；新增 `packet-parser`（需求明确要求「DSL Schema 与 Parser Runtime 解耦」，故语言处理 `packet-dsl` 与运行时引擎 `packet-parser` 必须分家）。

```mermaid
flowchart LR
    MODEL["packet-model<br/>(纯数据模型,无重依赖)"]
    DECODE["packet-decode"] --> MODEL
    CAP["packet-capture"] --> MODEL
    REASM["packet-reassembly"] --> MODEL
    FLOW["packet-flow"] --> REASM
    FRAME["packet-framing"] --> MODEL
    DSL["packet-dsl"] --> MODEL
    PARSER["packet-parser"] --> DSL & FRAME
    FILTER["packet-filter"] --> DECODE
    STORE["packet-storage"] --> MODEL & CAP
    CORE["packet-core<br/>(pipeline 编排)"] --> CAP & DECODE & FLOW & FRAME & PARSER & FILTER & STORE
    FIXTURE["packet-fixtures<br/>(dev-only)"] --> STORE
    CLI["packet-cli (bin)"] --> CORE
    GUI["packet-gui (bin)"] --> CORE
    FIXTURE --> MODEL
```

**依赖规则（强制，由层级检查保证）：**

1. `packet-model` 不依赖任何工作区 crate（一切的汇点，只依赖 `bytes/thiserror/smol_str`）。
2. 依赖图是 DAG，禁止环；UI（cli/gui）只允许依赖 `packet-core + packet-model + packet-filter + packet-dsl + packet-storage`，不触碰内部引擎。
3. `packet-reassembly` 不依赖 `packet-flow`（纯算法 crate，输入输出均为事件，可独立 property/fuzz 测试）；`packet-flow` 组合使用它。

### 3.3 crate 职责一览

| crate | 职责 | 关键理由 |
| --- | --- | --- |
| `packet-model` | `CapturedPacket / TcpFlow / TcpStream / DecodedMessage / DecodedField / FieldValue / FlowKey / 错误类型 / 时间类型` | 共享词汇表；`Bytes` 跨层共享避免拷贝 |
| `packet-capture` | libpcap 封装：网卡枚举、live capture、offline 读取（PCAP/PCAPNG）、savefile 写入、BPF filter、统计；定义 `CaptureSource` trait | 隔离 C API；Mock 实现用于测试 |
| `packet-decode` | Ethernet/IPv4/IPv6/TCP/UDP 解码；`decode() 永不失败`（产出部分结果 + 问题清单） | Fuzz 安全性的根基 |
| `packet-reassembly` | 每方向 `TcpStreamBuffer`：seq 数学、乱序、重传、洞、溢出；事件输出 | 最难正确的算法，独立 crate 便于 property test |
| `packet-flow` | `FlowTable`（规范化四元组 → flow）、SYN/FIN/RST 状态机、超时/复用/驱逐、元数据统计 | 会话管理，与重组算法分离 |
| `packet-framing` | `MessageFramer` trait + 6 种内建框定器 + 同步丢失恢复策略 | 「流→报文」阶段独立于「报文→字段」 |
| `packet-dsl` | PSL：手写 lexer + 递归下降 parser → AST → 校验 → `SchemaIR`；含 `.dsl` importer（Phase 7） | 语言层与运行时解耦；无 ANTLR/构建期代码生成依赖 |
| `packet-parser` | Schema 运行时：Framer 工厂、字段解释器（IR → 字段指令程序 → 执行）、协议注册表、`ProtocolAnalyzer` trait | 运行时引擎；编译产物可在进程内缓存 |
| `packet-filter` | 四类过滤（见 §8）；Pratt parser → AST → 校验 → 执行 | 独立可测 |
| `packet-storage` | PCAP savefile 写入、JSON/CSV 导出、Session 序列化 | 落地职责集中 |
| `packet-core` | Pipeline 编排：把 capture→decode→flow→reassembly→framing→parser 串成引擎；`Session`/`SessionEvent`；背压与停止控制 | CLI/GUI 共用内核 |
| `packet-fixtures` | dev-only：合成 PCAP 生成器（可控 TCP 场景）+ 可执行 bin 产出 fixture 文件 | 测试地基，见 §10.2 |
| `packet-cli` / `packet-gui` | 前端（见 §9 / §10.5） | — |

---

## 4. 核心数据模型（packet-model）

> 全部为真实代码形态（签名在 Phase 1 落地时允许微调，结构不变）。设计要点：**数据共享用 `Bytes`（Arc-backed，`slice()` 零拷贝）**；**偏移是字段的一等属性**；**解析状态显式建模**。

```rust
/// 抓到的原始报文。data 用 Bytes：GUI/解析/导出各持 slice，不复制。
pub struct CapturedPacket {
    pub id: PacketId,            // u64 会话内递增
    pub timestamp: Timestamp,   // 秒+纳秒+来源精度（见下）
    pub interface_id: u32,
    pub link_type: LinkType,     // EN10MB / RAW / LINUX_SLL / NULL / ...
    pub captured_len: u32,
    pub original_len: u32,       // snaplen 截断时 captured_len < original_len
    pub data: Bytes,
}

pub struct Timestamp { pub nanos: u128, pub resolution: TimestampResolution } // µs/ns/未知

/// TCP 流键：端点对规范化（双向归一），initiator 方向单独记录。
pub struct FlowKey { pub a: IpEndpoint, pub b: IpEndpoint } // + 端口排序规则
pub struct IpEndpoint { pub ip: IpAddr, pub port: u16 }

pub struct TcpFlow {
    pub id: FlowId,                 // u64 递增
    pub key: FlowKey,
    pub initiator: Direction,       // 首见/首个 SYN 的方向
    pub state: TcpFlowState,        // SynSent/SynAck/Established/FinWait/Closed{Fin,Rst,Timeout,Reuse}/Midpoint
    pub streams: [TcpStream; 2],    // [C2S, S2C] 两个独立序列空间
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    pub anomalies: Vec<FlowAnomaly>, // 稀疏记录
}

pub struct TcpStream {                 // 每方向
    pub direction: Direction,
    pub isn: Option<u32>,              // 见 SYN 才有；midpoint 捕获为 None
    pub delivered_bytes: u64,           // 已连续交付字节数 = 后续报文的 stream_offset 基准
    pub stats: StreamStats,            // retransmit/out_of_order/overlap/dup/gap 计数
    pub integrity: StreamIntegrity,   // Complete / Missing{ranges} / Overflowed
}

/// 一条完整业务报文（Framing 产物）
pub struct DecodedMessage {
    pub id: MessageId,
    pub flow_id: Option<FlowId>,        // UDP 报文无 flow
    pub direction: Option<Direction>,
    pub timestamp: Timestamp,          // 完成该报文的最后一个 segment 的到达时间
    pub protocol: SmolStr,
    pub protocol_version: Option<SmolStr>,
    pub message_type: Option<u64>,      // 分派字段的原始值
    pub type_name: Option<SmolStr>,    // 如 "OrderRequest"
    pub frame_len: u32,
    pub stream_offset: u64,            // 在该方向重组流中的字节偏移 → GUI Stream View 定位
    pub source_packets: PacketSpan,    // (first, last) 贡献报文 ID → 反跳 Packet List
    pub bytes: Bytes,                  // 报文完整字节
    pub summary: MessageSummary,       // 列表级摘要（分派阶段产出，便宜）
    pub detail: MessageDetail,         // 字段树（惰性解析 + 缓存，见 §7.4）
}

pub enum MessageDetail { NotParsed, Parsed(FieldTree), Failed(ParseFailure) }

pub struct DecodedField {
    pub path: Vec<SmolStr>,           // ["header","msg_type"] / ["Body","NewOrder","Price"]
    pub value: FieldValue,
    pub offset: u32,                  // 相对报文起点 —— Hex 联动的根据
    pub length: u32,
    pub endian: Option<Endian>,
    pub status: FieldStatus,           // Ok / Truncated / Invalid(msg) / ChecksumMismatch
    pub raw: Bytes,                    // bytes.slice(offset..offset+len)，零拷贝
    pub display: DisplayHint,          // 十六进制/十进制/价格缩放 N13(4)/字符串/位含义表
    pub children: Vec<DecodedField>,   // 嵌套对象/数组元素
}

pub enum FieldValue {
    U8(u8), U16(u16), U32(u32), U64(u64),
    I8(i8), I16(i16), I32(i32), I64(i64), F32(f32), F64(f64),
    Str(String), Raw(Bytes), Bool(bool),
    Enum { type_name: SmolStr, variant: SmolStr, raw: Box<FieldValue> },
    Array(Vec<DecodedField>),          // repeat 展开（也可放 children，二选一在 Phase 4 定）
    Null,                              // optional/缺失字段
}
```

**模型层的关键取舍：**

- **`detail` 惰性解析**：列表页只需要 `message_type/parse_status`（Framing+分派阶段产出，成本约为全解析的 1/10）。完整字段树按选中/导出/过滤需求解析并 LRU 缓存。这是「大文件不卡」的第一道防线。
- **`stream_offset` 与 `source_packets`** 是 GUI 三个视图（Packet List / Stream View / Hex）互相跳转的坐标系统。
- `DecodedField.path` 用 `SmolStr` 剪枝内存（百万级字段时 `String` 是显著开销；进一步 intern 化列入性能 backlog）。

---

## 5. 核心 Trait 与接口

```rust
// ── packet-capture ─────────────────────────────────────────────
/// 所有报文源的抽象。同步 pull 模型（理由见 §9.1 ADR-1）。
pub trait CaptureSource: Send {
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError>; // None = EOF
    fn link_type(&self) -> LinkType;
    fn stats(&self) -> Result<CaptureStats, CaptureError>;   // received/dropped(iface)/dropped(kernel)
}
// 实现：LiveCaptureSource(libpcap), OfflineSource(.pcap/.pcapng), MockSource(测试)

pub struct CaptureConfig {
    pub interface: Option<String>, pub filter: Option<String>, /* BPF，libpcap 编译校验 */
    pub snaplen: u32, pub promiscuous: bool, pub buffer_size: u32, pub immediate_mode: bool,
    pub timeout: Duration,
}

// ── packet-decode ─────────────────────────────────────────────
/// 解码永不 panic、永不整体失败：产出部分层 + issues。
pub fn decode(link: LinkType, pkt: &CapturedPacket) -> DecodedLayers;
pub struct DecodedLayers {
    pub ip: Option<IpLayer>,            // IPv4{src,dst,proto,ttl..} | IPv6{..}
    pub transport: Option<TransportLayer>, // Tcp{src,dst,seq,ack,flags,payload:Bytes} | Udp{..}
    pub issues: Vec<DecodeIssue>,       // TruncatedField/InvalidChecksum/UnsupportedProto
}

// ── packet-reassembly ─────────────────────────────────────────
/// 纯算法，每方向一个实例。输入 segment，输出事件。
pub struct TcpStreamBuffer { /* 见 §6 */ }
impl TcpStreamBuffer {
    pub fn new(cfg: ReassemblyConfig) -> Self;
    pub fn on_syn(&mut self, seq: u32) -> Option<ReassemblyEvent>;
    pub fn on_segment(&mut self, seq: u32, payload: Bytes, pkt: PacketId,
                      ts: Timestamp) -> Vec<ReassemblyEvent>;
    pub fn on_fin(&mut self, seq: u32) -> Vec<ReassemblyEvent>;
    pub fn on_rst(&mut self) -> Vec<ReassemblyEvent>;
    pub fn on_idle_timeout(&mut self) -> Vec<ReassemblyEvent>;   // 由 flow 层调用
}

pub enum ReassemblyEvent {
    Data { start_seq: u32, bytes: Bytes, stream_offset: u64,
           packets: PacketSpan },                                   // 连续段交付
    SegmentFlag { kind: SegmentFlagKind, pkt: PacketId },            // Retransmit/OutOfOrder/OverlapMismatch/ZeroLen...
    GapOpened { from: u32, to: u32 }, GapAbandoned { from: u32, to: u32 },
    BufferOverflow { dropped_bytes: u64 },
    StreamClosed { reason: CloseReason, integrity: StreamIntegrity },
}

// ── packet-framing ─────────────────────────────────────────────
pub trait MessageFramer: Send {
    /// push 流数据；`at` 为 stream_offset；完整报文追加到 out。
    fn on_data(&mut self, data: &Bytes, at: u64, out: &mut Vec<FramedMessage>);
    /// 重组层报告洞/放弃时的同步策略。
    fn on_gap(&mut self, gap: GapSpan, abandoned: bool) -> ResyncAction; // SkipTo{at}/Wait/ResyncScan{max}
}
pub struct FramedMessage { pub bytes: Bytes, pub stream_offset: u64, pub packets: PacketSpan }

// ── packet-dsl → SchemaIR（编译产物）─────────────────────────────
pub struct ProtocolSchema {
    pub name: String, pub version: (u8,u8,u8),
    pub transport: Transport,             // Tcp | Udp
    pub framing: FramingSpec,             // 见 §7.2
    pub port_hints: Vec<u16>,
    pub root: StructDef,                   // 公共 header
    pub dispatch: Option<DispatchDef>,    // 字段 → 变体映射（值/值列表/区间）
    pub variants: HashMap<String, StructDef>,
    pub enums: HashMap<String, EnumDef>,
}
pub struct StructDef { pub name: String, pub fields: Vec<FieldDef> }
pub struct FieldDef {
    pub name: SmolStr,
    pub kind: FieldKind,   // Scalar{ft, endian} | FixStr{len, pad} | VarStr{len_field, len_type} |
                           // Repeat{count_source, elem:Box<FieldKind>} | Nested{ref} | Dispatch | Checksum{algo, coverage} | Skip{n} | Pad{n}
    pub display: DisplayHint,
    pub constraint: Option<ConstraintExpr>,   // 范围/枚举校验，产生 FieldStatus::Invalid
}

// ── packet-parser（运行时）─────────────────────────────────────
/// 注册表：名字 → schema → analyzer 工厂。GUI「切换 Schema 重新解析」= 换工厂重跑 pipeline。
pub trait ProtocolAnalyzer: Send + Sync {
    fn name(&self) -> &str;
    fn build_framer(&self) -> Box<dyn MessageFramer>;
    /// 惰性：先分派拿 summary，再 full parse。
    fn dispatch_summary(&self, msg: &FramedMessage) -> MessageSummary;
    fn parse_detail(&self, msg: &FramedMessage) -> Result<FieldTree, ParseFailure>;
}
pub struct SchemaAnalyzer { schema: Arc<ProtocolSchema>, program: FieldProgram } // IR 预编译为指令序列

// ── packet-filter ──────────────────────────────────────────────
pub fn parse_filter(src: &str) -> Result<FilterAst, FilterError>;   // 带位置信息
pub trait FilterExecutable { fn matches_packet(&self, p: &FilterRow) -> bool; }
pub struct FilterRow<'a> { pub layers: &'a DecodedLayers, pub message: Option<&'a DecodedMessage> }

// ── packet-core（编排）─────────────────────────────────────────
pub struct AnalysisEngine { /* 组装上述组件 */ }
impl AnalysisEngine {
    pub fn run_offline(&mut self, src: Box<dyn CaptureSource>) -> Result<Session, ...>; // 流式，逐包处理
    pub fn start_live(&mut self, src: Box<dyn CaptureSource>, sink: mpsc::Sender<SessionEvent>) -> ...;
    pub fn snapshot(&self) -> SessionSnapshot;   // GUI 拉取（Arc 句柄，浅拷贝）
}
```

---

## 6. TCP Reassembly 设计（packet-reassembly）

### 6.1 算法（明确边界内的正确实现）

**序列号数学**：所有比较用 `u32` wrapping 差值按 `i32` 解释：`delta = seq.wrapping_sub(next_seq) as i32`。`delta == 0` 顺序到达；`delta > 0` 前方（乱序/洞后）；`delta < 0` 已过（重传/重叠）。在窗口 < 2³¹ 字节的前提下这是标准做法（RFC 1323 同源），序列号回绕被自动处理。

**每方向状态机**：

```text
push_segment(seq, payload):
  payload.len == 0            → 纯 ACK/保活：仅更新 last_seen / 记 ZeroLen 事件（SYN/FIN 例外走 on_syn/on_fin）
  next_seq == None            → midpoint 捕获：以首个数据段 seq 为锚点（isn=None），
                                记 FlowAnomaly::MidpointCapture，交付数据（无法探测流首缺失，见限制 §6.3）
  delta == 0                  → 顺序数据：交付 payload；随后 drain pending 中 next_seq 紧邻的段；
                                若 fin_seq == next_seq → StreamClosed{Fin, Complete}
  delta > 0                   → 与 pending 区间做重叠裁剪：
                                - 全部为已交付内容的重传 → SegmentFlag::Retransmit
                                - 含新字节 → 存入 pending(BTreeMap)，SegmentFlag::OutOfOrder；
                                  若首次出现洞 → GapOpened{from:next_seq,to:seq}
  delta < 0                   → seq+len <= next_seq：完全重复 → Retransmit
                                seq+len > next_seq：部分重叠 → 裁剪后按 delta==0 处理；
                                若重叠区字节与已交付不一致 → SegmentFlag::OverlapMismatch（first-wins，已交付字节不变更）
```

**交付策略（重要决策）**：默认 **strict**——洞之后的数据滞留 `pending`，直到填洞、FIN、RST 或 **gap 超时**（默认 live 5s / offline 由 EOF 触发清算）。超时产生 `GapAbandoned`，此后把后续 pending 数据按序交付并标记 `StreamIntegrity::Missing{ranges}`。这样既保证「无洞时消息边界绝对正确」，又避免 live 场景永久卡死。`ReassemblyConfig { gap_timeout, mode: Strict|ResyncFast }` 可切换。

**内存与上限**：`pending` 字节数超过 per-stream 上限（默认 4 MiB）→ `BufferOverflow` + 丢弃该流最旧乱序段并记洞；Flow 表超过 max_flows（默认 100k）→ 按空闲驱逐并 `FlowClosed{Evicted}`。所有上限可配置且事件可见。

**Flow 生命周期（packet-flow）**：规范化四元组（`FlowKey`）查 `FxHashMap`，O(1)。SYN 到达时若同 key 存在未关闭 flow → 旧 flow `Closed{Reuse}`（端口复用）；FIN 双向齐/RST/空闲超时（默认 300s，live 可调）/驱逐 → 关闭并对两个 stream 做 EOF 清算（FIN 时未填补的洞 → `Missing`）。双向流各自独立序列空间，互不推断。

### 6.2 数据与报文关联

`ReassemblyEvent::Data` 携带：起始 seq（可换算 `stream_offset` = 已交付字节累计）、`Bytes`（重组区连续切片）、贡献 `PacketSpan`。Framer 将其框成 `FramedMessage{bytes, stream_offset, packets}`，后续 GUI 可从消息跳回报文、跳到流内偏移。

### 6.3 与完整 TCP 协议栈的差距声明（诚实边界）

1. **不做**：SACK 记账、窗口/流量控制语义、拥塞事件推断、零窗口探测识别、PAWS 时间戳防回绕（仅用 wrapping 差值，窗口 <2GiB 安全）、TCP 分段重组中的 urgent pointer。
2. **midpoint 捕获**：无法得知首段之前丢失的数据（无 ISN 基准），仅记录 `MidpointCapture` 异常。
3. **巨大窗口 + 高速回绕**场景（>2GiB 单向未交付窗口）理论歧义：实际抓包环境不出现，配置上限兜底。
4. **first-wins 重叠**：与 Wireshark 默认一致；重叠且字节不同的歧义以事件暴露而非静默。
5. SYN/SYN-ACK 的 payload（TCP Fast Open）**不**进入流数据（记事件）——第一阶段明确不支持 TFO 数据。

以上限制会写入 `docs/tcp-reassembly.md` 并随 Phase 3 测试集逐条对照验证。

---

## 7. 协议 Schema（PSL）与解析引擎

### 7.1 PSL 语法（V1.0 规格已冻结，完整规格见 [psl-spec.md](psl-spec.md)）

> 本节保留设计草案形态；**词法 / EBNF / 逐条语义 / 校验清单 / 决策记录
> D1-D10 已冻结于 `docs/psl-spec.md` V1.0**（2026-12-12，P4 实现基线）。
> 旗舰示例 `protocols/examples/sse_order.psl` 覆盖全部主要构造。

```text
// protocols/examples/sse_order.psl —— 与需求示例对应
protocol SSE_ORDER v1.2 {
    transport tcp;
    bind 9001, 9002;                        // 端口提示（自动绑定，可覆盖）
    endian big;                             // 协议默认字节序，字段级可覆盖

    framing length_prefix {
        field total_length at 0 : u32;       // 前缀位置/类型显式声明
        includes_header true;                // total_length 含 4 字节前缀自身
    }

    header {
        u16 msg_type;
        u16 version;
        u32 sequence;
    }

    dispatch msg_type {
        0x1001 => OrderRequest;
        0x1002 => CancelRequest;
        0x2001, 0x2002 => Responses;        // 多值共映射
    }

    message OrderRequest {
        char[8]  security_code  `证券代码`;
        Side     side;                       // 引用 enum
        i64      price      : scale(4);     // N13(4) 展示缩放
        u32      qty         : range(1, 1000000);
        string   note         : len(u8);     // 变长字符串，u8 长度前缀（局部覆盖 StringPreFixLen）
        repeat PriceLevel levels : count(u8) {  // 数组：计数字段在前
            i32 px; u32 qty;
        }
    }

    enum Side : char {
        'B' => Buy, 'S' => Sell;
    }
}
```

其余框定语法：

```text
framing fixed          { len 256; }
framing delimiter      { pattern "\r\n" | 0x1E; keep false; }
framing header_calc    { header_len 32; total = body_len * 2 + 32; }  // 头字段算术表达式
framing custom         { impl "my-framer-v1"; }                        // 注册的 Rust 实现（插件位）
framing per_datagram;                                              // UDP：一报文一消息
```

**与 PacketDSL 的映射**（importer 的实现依据）：

| PacketDSL | PSL 对应 |
| --- | --- |
| `uint16 MsgType` / `u16` 等基础类型 | `u16 msg_type`（同义类型别名全收） |
| `` `注释` `` 字符串字面量 | `` `注释` `` |
| `options { LittleEndian = ...; }` | `endian little/big;` |
| `options { StringPreFixLenType = u32; }` | 字段级 `string x : len(u32)` + 协议级 default_len_prefix |
| `match MsgType as Body { 1 : Logon }` | `dispatch msg_type { 1 => Logon }` + `message` |
| `repeat string ExtraInfo` | `repeat string extra : count_from(<prefix>)`（PacketDSL 语义：u16/u32 前缀计数） |
| `SubOrder { ... }` 内联对象 | `struct SubOrder {...}` + 字段引用（提升为具名结构） |
| `MetaData X {}` + 引用 | `struct X {}` + 引用 |
| `@lengthOf(f)` | 表达式 `len(f)`（用于定长校验/数组长度） |
| `@calculatedFrom("crc32(...)")` | `checksum crc32 { cover(start..end); }` |
| `@leftPad/@rightPad` | `char[n] x : pad_left('0') / pad_right` |
| `zchar[n]`（PacketDSL 未实现） | 不映射（ importer 报「不支持」） |

### 7.2 FramingSpec（IR 形态）

```rust
pub enum FramingSpec {
    Fixed { len: u32 },
    LengthPrefix { offset: u32, len_bytes: u8, endian: Endian, includes_header: bool,
                   scale: u64, min_len: u32, max_len: u32 },   // max_len 防御畸形长度
    Delimiter { pattern: Bytes, keep: bool, max_len: u32 },
    HeaderCalc { header_len: u32, expr: LenExpr },              // LenExpr: 头字段引用的受限算术
    Custom { impl_id: SmolStr },                                // 注册表查找 Rust 实现
    PerDatagram,
}
```

Framer 的公共防御逻辑：`max_len` 硬上限（默认 16 MiB）杜绝「长度字段声称 4GiB」式的内存攻击；状态机损坏时进入 `ResyncScan`（最多扫描 N 字节找下一合法边界或放弃该流解析并报告）。

### 7.3 解析引擎两阶段（独立设计、独立测试）

```mermaid
flowchart LR
    subgraph S1["阶段一 Framing（packet-framing）"]
        A[Data 事件] --> B[Framer 状态机] --> C[FramedMessage]
    end
    subgraph S2["阶段二 Parsing（packet-parser）"]
        C --> D[dispatch: 读分派字段] --> E["按 variant 取 FieldProgram 执行"]
        E --> F[FieldTree + 偏移 + 校验]
    end
```

- **Schema → FieldProgram**：校验通过的 IR 预编译为扁平指令序列（`ReadScalar/Skip/FixStr/VarStr/Repeat{end_ip}/DispatchJump/Checksum{algo,range}/AssertLen`），解释器按 pc 顺序执行，避免每条消息遍历 IR 树的指针追逐。这是 Schema 驱动下**不用代码生成也能达到的性能形态**（目标见 §9.3）。
- **错误模型**：`ParseFailure { stage, offset: u32, span: Option<Range>, chain: Vec<ParseErrorCause>, recovered: bool }`。字段级错误不中断整条消息：`FieldStatus::Invalid/Truncated` 继续解析后续兄弟字段（尽力而为，GUI 才能展示「哪里开始坏了」）。
- **校验**：checksum 覆盖范围按字节区间声明；constraint 违规是 `FieldStatus`，不是解析失败。内建算法 crc16/crc32/xor/add，自定义算法经注册表（为 SSE_BIN/SZSE_BIN 等预留，参照 fin-proto-rs 的 check_sum 实现语义）。
- **Schema 管理**：加载路径 = `$XDG_CONFIG_HOME/packetscope/protocols/` + `./protocols/`；`packetscope validate` 静态校验（名称唯一性、lengthOf/dispatch 目标存在、类型收敛、framing 可满足性）；schema 含 semver，引擎校验 `protocol_version` 字段与 schema 版本的兼容策略（equal/≥）。**热切换**：GUI 换 Schema → 引擎用新 analyzer 工厂重跑 Session（离线文件可全量重跑；live 只对新报文生效并提示）。

---

## 8. 过滤系统（packet-filter）——四类严格分离

| 过滤类别 | 执行位置 | 语法/实现 | 语义 |
| --- | --- | --- | --- |
| **BPF Capture Filter** | libpcap 内核/BPF | 原样字符串，`pcap` crate 编译校验 | 抓包前，丢数据不可逆 |
| **Display Filter（包级）** | pipeline 后置 | `ip.src == 10.0.0.1 && tcp.port == 9001`、`length > 100`、`parse.status == success` | 决定 Packet List 显示 |
| **Stream Filter** | message 域 | `flow.id == 3`、`direction == S2C`、`stream.gap exists` | Follow Stream 视图内过滤 |
| **Field Filter** | 解析结果域 | `msg_type == 0x1001`、`field.Body.OrderRequest.price > 12.34`、`field.SecurityCode == "600000"` | 作用于 DecodedField 树 |

实现：手写 lexer + **Pratt parser** → AST（带 Span）→ 语义校验（字段名存在于当前 schema / 类型收敛）→ 直接解释执行（v1；编译成闭包留作优化）。值域复用 `FieldValue`。四类过滤不共享执行入口，只共享 lexer/parser 基础设施。

---

## 9. 线程模型、数据流与性能

### 9.1 线程模型

**离线分析（CLI `analyze`）**：单线程顺序 pipeline（`for pkt in src { … }`）。理由：libpcap offline 读取是顺序 I/O，解析是纯 CPU，单线程已达 I/O 上界；多线程引带来的 reorder 复杂度远超收益。`--threads`（分片并行解析大文件）列为 Phase 7 优化项。

**实时抓包（CLI `capture` / GUI）**：三线程 + 界定 channel：

```mermaid
flowchart LR
    T1["capture 线程<br/>pcap_next() 阻塞循环"] -->|"bounded(8192)<br/>drop-oldest + 计数"| Q1[queue]
    Q1 --> T2["analysis 线程<br/>decode→flow→reasm→frame→parse→Session"]
    T2 -->|"bounded(16384)"| Q2[queue]
    Q2 --> T3["sink 线程：pcap 落盘（savefile）"]
    T2 -->|"SessionEvent（Arc 共享，浅拷贝）"| UI["UI 线程（GUI）每帧 drain 预算 10k 条"]
```

- 背压策略：**UI 慢不拖慢抓包**——analysis 线程只把轻量事件（`Arc<DecodedMessage>` 句柄等）推给 UI，UI 每帧有 drain 预算，超预算数据滞留队列下一帧继续（GUI 列表用「追加条目」而非全量重绘）。
- 暂停 = UI 停止 drain（capture/analysis 继续跑，数据进文件与 Session）；恢复 = 继续 drain。与 Wireshark 语义一致。
- **不用 Tokio**（ADR-1）：libpcap 是阻塞 C API；pipeline 是线性 push；pcap crate 的 `capture-stream` feature 会拖入 tokio。线程 + `crossbeam-channel`（bounded）足够且更易测试。异步留给未来插件网络 IO，不进内核。

### 9.2 数据流（离线全链路）

`CaptureSource → CapturedPacket(Bytes) → decode（零拷贝视图，产出 DecodedLayers）→ FlowTable 查找/更新 → TcpStreamBuffer（payload `Bytes::slice`）→ ReassemblyEvent::Data → MessageFramer → FramedMessage → dispatch_summary（进 Session.message 列表）→ [按需] parse_detail + LRU 缓存 → Filter 求值 → 展示/导出`。全链路对报文字节**只在 framing 组帧时发生一次必要拷贝**（跨 segment 的消息物理上必须连续），其余均为 `Bytes` slice 共享。

### 9.3 性能预算与 Benchmark 计划

> 以下数字是**设计目标（target）**，不是实测结果。实测数据自 Phase 2 起在 `docs/performance.md` 发布，附测试环境（CPU/OS/rustc/编译 profile）与 criterion 输出，绝不虚构。

| 指标 | 目标 | 手段 |
| --- | --- | --- |
| L2-L4 decode 吞吐 | ≥ 1M pps（单线程，M 系列基准机） | 零拷贝视图 + 无分配 fast path |
| TCP 重组吞吐 | ≥ 800 MB/s（顺序流） | 顺序路径 O(1)，无 BTreeMap 操作 |
| Framing | ≥ 500 MB/s | 状态机简单循环 + max_len 卫兵 |
| Schema 解析 | ≥ 300 MB/s（示例协议） | FieldProgram 指令序列 |
| Flow 查找 | ≥ 5M lookups/s | FxHashMap + 紧凑 FlowKey |
| GUI 100 万包列表 | 滚动/跳转 < 16ms/帧 | 虚拟化 + 惰性 detail + Arc 快照 |
| 内存 | 10 万活跃 flow × 平均 < 100KB | per-flow 上限 + 空闲驱逐 |

`benches/`：decode、reassembly（合成顺序/乱序/重传流）、framing、parser（FieldProgram）、flow_lookup、filter_eval、fixture 大文件全管线。后续 backlog（按 Benchmark 证据决定）：字段名 intern、Slab/Arena、多线程分片解析、SIMD hex 渲染。

---

## 10. 测试策略（贯穿所有阶段）

### 10.1 分层

| 层 | 范围（与需求 §10 对齐） |
| --- | --- |
| Unit | 各 decode 层；seq wrapping 数学；重组（乱序/重传/重叠/洞/回绕/FIN/RST）；framer 六种；DSL lexer/parser/校验；FieldProgram 执行；filter AST；**字段偏移映射（offset+len ⊆ frame 边界）** |
| Integration | fixture PCAP 全管线：多 flow 双向、segment 拆分/乱序/重传/缺失、多协议 schema 切换、CLI JSON 输出 golden、GUI core 数据更新（对 `SessionEvent` 断言，不测像素） |
| Property (proptest) | ① 任意分片方式重组 == 原始字节流；② 分片方式不改变消息解析结果；③ 有效重传不产生重复交付；④ 任意 schema+数据解析的每个字段 offset/len 落在帧内；⑤ 任意输入（含损坏 DSL/数据）不 panic、不越界 |
| Fuzz (cargo-fuzz) | `decode_fuzz`、`reassembly_fuzz`、`framer_fuzz`、`dsl_parse_fuzz`、`filter_parse_fuzz`；长度上限防 OOM；CI nightly 定时跑短轮 |

### 10.2 fixture 体系（packet-fixtures，dev-only）

**不依赖互联网抓包**：用 `packet-storage` 的 savefile 写入器**程序化合成** PCAP——完全控制 TCP 场景：单流多消息、跨 segment 拆分、预设乱序、重传、重叠（含同/异字节）、丢段洞、FIN/RST、seq 从 0xFFFF_FFF0 附近起始的回绕、同四元组复用、midpoint 起点。生成器既是集成测试输入源，也输出 `.pcap` 供手工/GUI 冒烟（`cargo run -p packet-fixtures`）。合成文件入库 `tests/pcap/`，保证测试可复现、无隐私风险。

### 10.3 CI（GitHub Actions）

矩阵：`macos-14 / ubuntu-24.04 / windows-2022`；步骤：fmt → clippy(-D warnings) → test → doc → benches(deny regression 由 benchmark 评审人工判断，不做硬门槛)。Windows 抓包测试仅离线部分（Npcap 非预装，live 测试标注 `#[cfg]`/手动 tag）。

---

## 11. CLI 设计（packet-cli，clap 4.6 derive）

| 命令 | 关键参数 | 说明 |
| --- | --- | --- |
| `packetscope interfaces` | — | 网卡列表（名称/描述/地址），JSON 可输出 |
| `packetscope capture` | `-i/--interface, -f/--filter(BPF), -o/--output, -p/--protocol, --max-packets, --duration, --buffer-size, --snaplen, --format(text/json)` | 实时抓包+实时解析+落盘；Ctrl-C 优雅停止并输出统计 |
| `packetscope analyze` | `--input, --protocol, --display-filter, --format(text/json/csv), --output, --stream-id, --stats` | 离线分析；JSON 行式输出（每报文一行，含字段树），exit code：0 正常 / 2 解析有失败 / 3 系统错误 |
| `packetscope stream` | `--input, --flow-id, --direction, --format(raw/ascii/annotated/json)` | Follow TCP Stream：raw 双向字节+方向标注+缺失/重传注记 |
| `packetscope decode` | `--input, --packet-id, --protocol, --format(text/json)` | 单包/单消息深解析（含字段树+偏移） |
| `packetscope validate` | `--schema` | PSL 静态校验，错误带行列/offset |
| `packetscope protocols` | `--paths` | 已注册协议/Schema 列表（名称/版本/端口/来源） |
| `packetscope replay` | `--input, --speed(realtime/Nx/step), --window` | 按捕获时序回放（驱动 pipeline 复用；GUI 可视化选项在 P7） |

CLI 输出全部结构化（JSON/CSV 可 `jq`/pandas 消费）；错误统计与失败详情（`--stats`）满足自动化断言。

## 12. GUI 设计（packet-gui，egui/eframe 0.38）

> **交付阶段：P7**（V1.1 修订：GUI 后置，见 §16.1）。P1 已交付可编译的骨架窗口；
> 本节描述 P7 基于冻结内核的验收目标形态，设计本身不变。

### 12.1 布局与交互

```text
┌──────────────────────────────────────────────────────────────────┐
│ 工具栏: [打开文件][开始抓包▼网卡][停止] [Schema▼] [过滤输入框] [搜索] [主题]│
├──────────────────────────────────────────────────────────────────┤
│ Packet List（虚拟化）  No|时间|源|目的|协议|长度|Flow|MsgType|状态|Info │
├───────────────────────────────────┬──────────────────────────────┤
│ Protocol Tree                     │ Hex Dump                     │
│ (字段树+偏移+长度+状态)            │ (offset|hex|ascii+字段高亮)   │
├───────────────────────────────────┴──────────────────────────────┤
│ Tabs: [Follow TCP Stream] [Flows 列表] [统计]                    │
└──────────────────────────────────────────────────────────────────┘
```

三个视图联动闭环：**点包** → 树+Hex 刷新；**点字段** → Hex 高亮 `[offset, offset+len)`；**点 Hex 字节** → 反查包含该字节的最深字段并选中；**点 Flow/Stream 视图消息** → 按 `stream_offset/source_packets` 跳回 Packet List 定位。Stream View：双向分色、消息边界分隔线、缺失段 `⛔gap` 标记、重传行标、时间线（消息完成时刻）。

### 12.2 数据同步（GUI 不做协议逻辑）

- UI 线程每帧从 event queue drain（预算 10k）；`SessionSnapshot` 全部是 `Arc` 句柄，无深拷贝。
- 列表虚拟化：egui immediate-mode 天然支持窗口渲染，仅绘制可见行；`DecodedMessage.detail` 惰性 + LRU。
- 实时模式：`request_repaint` 节流（新数据或 100ms）；暂停按钮 = 停止 drain；深浅主题 = egui 内建 `Visuals::light/dark` 切换。
- 解析错误定位：树节点标红 + 点击跳 Hex 对应 offset（`ParseFailure.offset`）。

## 13. 存储与导出（packet-storage）

- **写入**：经典 PCAP savefile（libpcap 原生支持；PCAPNG **写入** Phase 7 评估 `pcapng` crate 或最小自研 writer——libpcap savefile API 不产 pcapng，此为已知限制，明示）。
- **读取**：经 libpcap ≥1.1 的 offline 路径读 PCAP + PCAPNG（基本块集）；`pcap-file` 3.0（MIT）作为纯 Rust 兜底处理 libpcap 不认的变体。
- **导出**：JSON 行式（全字段树）/ CSV（可选拼平字段路径）/ 过滤后的 PCAP 子集。Session 状态序列化（JSON）用于回放与回归对比。
- V1 明确**不引入数据库**：内存 Session + pcap 文件足够，避免过度设计；大文件性能靠流式 + 虚拟化。

## 14. 技术选型清单（已核实：版本/许可证/平台）

| 用途 | crate @ 版本（2026-12 实测 crates.io） | License | 备注 |
| --- | --- | --- | --- |
| 抓包 | `pcap` 2.5.0（libpcap） | MIT OR Apache-2.0 | feature 仅 `capture-stream`(tokio，**不用**)/`lending-iter`；live/offline/savefile 默认可用；Win 依赖 Npcap |
| 离线兜底 | `pcap-file` 3.0.0 | MIT | 纯 Rust pcap/pcapng 读取 |
| CLI | `clap` 4.6.10（derive） | MIT OR Apache-2.0 | — |
| GUI | `eframe/egui` 0.38.0 | MIT OR Apache-2.0 | 立即模式，虚拟化友好 |
| 缓冲共享 | `bytes` 1.12.2 | MIT | Arc-backed slice |
| 错误 | `thiserror` 2.0.21（lib）/`anyhow` 1.0.105（bin） | MIT OR Apache-2.0 | — |
| 日志 | `tracing` 0.1.44 + `tracing-subscriber` 0.3.23 | MIT | EnvFilter |
| 序列化 | `serde` 1.0.230 + serde_json | MIT OR Apache-2.0 | 配置/导出 |
| 通道 | `crossbeam-channel` 0.5.17 | MIT OR Apache-2.0 | bounded + select |
| 哈希表 | `rustc-hash` 2.1.4 | MIT OR Apache-2.0 | FxHashMap 内部表 |
| 字符串 | `smol_str` 0.3.7 | MIT OR Apache-2.0 | 字段名/协议名 |
| CSV | `csv` 1.4.0 | MIT/Unlicense | 导出 |
| 校验算法 | `crc` 3.4.0 | MIT OR Apache-2.0 | crc16/32 参数化（SSE_BIN/SZSE_BIN 参照 fin-proto-rs 语义自证测试） |
| Bench | `criterion` 0.8.2 | Apache-2.0/MIT | §9.3 清单 |
| 属性测试 | `proptest` 1.12.0 | MIT OR Apache-2.0 | §10.1 |
| Fuzz | `cargo-fuzz` | MIT/Apache | 5 个 target |

**自研清单**（无现成可用或语义不符）：TCP 重组器、Framing 六式、PSL 全套（lexer/parser/校验/IR/解释器）、Display Filter、pipeline 编排、GUI。**DSL parser 技术选择**：手写 lexer + 递归下降（语法规模小、Span 错误信息最优、零构建期依赖；备选 `winnow` 1.0 若 Phase 4 实现中递归下降膨胀则切换，接口不变——parser 是内部实现细节）。

## 15. 关键决策记录（ADR 摘要）

| # | 决策 | 备选与否决理由 |
| --- | --- | --- |
| ADR-1 | **同步线程 + channel，不用 Tokio** | libpcap 阻塞 C API、pipeline 线性；tokio 引入复杂度无收益（pcap `capture-stream` 即为反面教材） |
| ADR-2 | **自研 PSL，PacketDSL 仅参考 + importer** | §2.2；用户已确认不强制完全遵循 |
| ADR-3 | **Schema 解释执行（FieldProgram），非代码生成** | 分析器要动态加载/热切换、字段偏移回溯；codegen 是 fin-protoc 的领地，二者互补 |
| ADR-4 | **`Bytes` 而非 `Arc<[u8]>`/`Vec` 报文载体** | 跨层 slice 共享 + 已被 fin-proto-rs 验证的生态 |
| ADR-5 | **decode 永不失败** | 恶意/畸形流量下 analyzer 必须活着并展示问题；Result 模式会诱导「丢包式」处理 |
| ADR-6 | **重组 strict + gap 超时** | 保证无洞时消息边界绝对正确；纯 resync 会污染消息边界（Lua 方案的老毛病） |
| ADR-7 | **GUI 惰性字段树 + LRU** | 列表只需分派摘要；全量解析百万消息在 GUI 是反模式 |
| ADR-8 | **V1 不引入 SQLite/数据库** | 需求未要求；内存+pcap 足够；避免过度设计 |

## 16. 阶段计划与验收标准

> **V1.1 修订（2026-12-12）**：GUI 后置 —— 从 P2/P3 剥离 GUI 交付项，
> 原「P6 GUI 完善」与「P7 平台化」对调：**P6 = 协议分析平台，P7 = GUI**。
> 决策记录见 §16.1；权威进度表见 `docs/roadmap.md`。

### 16.1 GUI 后置决策记录

1. 架构主张「UI 不含任何协议知识」（§1/§3）：GUI 是分析内核之上的纯视图层。
   内核（`Session` / `SessionEvent` / `DecodedMessage` 契约面）先在 P2-P6 的
   CLI 路线上打磨稳定，P7 一次开发到位，避免每个阶段跟随内核演进而返工 GUI。
2. 「替代 tshark + Lua」的核心价值场景（自动化、CI 管道、协议回归）以 CLI 为主，
   GUI 是面向人工调试的增益层，后置不阻塞核心闭环。
3. P1 已交付可编译的 GUI 骨架窗口；各阶段产出的内核数据模型即 GUI 的契约面，
   P7 直接消费，接口不漂移。

### 16.2 阶段计划

| Phase | 交付 | 验收标准（可执行判定） | 状态 |
| --- | --- | --- | --- |
| **P1 骨架** | workspace + 14 crate + 数据模型 + trait + CLI/GUI 骨架 + CI | `check/test/clippy/fmt` 全绿；CI 三平台绿；`interfaces` 实测可用 | ✅ |
| **P2 离线分析（CLI）** | PCAP/PCAPNG 读取 + L2-L4 解码 + `analyze`/`decode`（Text/JSON） | fixture pcap 解码断言全绿；decode fuzz 无 crash；decode bench 基线 | ⬜ |
| **P3 TCP 流（CLI）** | FlowTable + 重组器全量实现 + `stream` 命令 | §10.2 合成场景全绿；property ①②③ 绿；重组限制清单逐条对照 | ⬜ |
| **P4 DSL（CLI）** | PSL 全链路 + `validate`/`protocols` + 示例协议 | 示例 pcap → 字段树/偏移断言（数据层）；dsl/framer fuzz；interpreter bench | ⬜ |
| **P5 实时抓包（CLI）** | `capture` 全功能：BPF / 落盘 / 统计 / 优雅停止 | macOS/Linux 实测冒烟清单；Windows 离线回归绿 | ⬜ |
| **P6 协议分析平台** | PacketDSL importer + 导出/对比/回归 + 插件接口 Alpha + `replay` | 导入 szse_bin_v1.29.dsl 解析其 fixture；报文 diff；`CustomFramer` 示例可运行 | ⬜ |
| **P7 GUI** | 完整桌面端：三视图 + Stream View + 过滤/搜索 + Schema 热切换 + 实时抓包控制 + 主题 | §12 交互清单逐项验收；100 万包滚动帧预算达标（附测量方法） | ⬜ |

**MVP（第一阶段最小可运行版本）= P1+P2（纯 CLI）**：
`packetscope analyze xxx.pcap` 输出报文表与 JSON；`packetscope decode --packet-id N`
输出分层解析 + Hex。P4 完成即达成「替代 tshark+Lua」的等价闭环（CLI/自动化视角）；
P7 在冻结内核之上补齐图形界面。

## 17. 风险清单

| 风险 | 等级 | 缓解 |
| --- | --- | --- |
| TCP 重组边界情况正确性（回绕/重叠/复用） | 高 | §6.3 限制声明 + property/fuzz + 合成 fixture 全覆盖；不声称「协议栈级」正确 |
| pcapng 写入缺失（libpcap 只写经典 pcap） | 中 | V1 明示只写经典 pcap；P7 评估独立 writer |
| Windows/Npcap 环境差异 | 中 | capture 特性门控 + CI 只测离线；live Windows 手动清单 |
| PSL 范围蔓延（长出一门大语言） | 中 | **已冻结 `docs/psl-spec.md` V1.0**；新特性必须先过「能否用现有 6 framing + 指令集表达」评审并走规格修订 |
| GUI 大数据量卡顿 | 中 | 惰性 detail + 虚拟化自 P2 起就是设计约束；P6 前置 10 万包压测 |
| Schema 解释性能不达标 | 低 | FieldProgram 已是低开销形态；不达标再评估 per-schema 闭包编译（接口已隔离） |
| fin-protoc `.dsl` 语法演进导致 importer 漂移 | 低 | importer 按 grammar 文件锁定；仅 P7 交付 |
| 内存被畸形流量放大（长度字段谎报） | 高 | max_len 卫兵 + per-flow/global 预算 + fuzz 显式断言 |
| 单人长期维护性 | 低 | crate 边界=文档化职责；每阶段小结+docs 同步 |

## 18. 项目目录

```text
packetscope/
├── Cargo.toml                     # workspace（resolver = "2"）
├── README.md  LICENSE  rustfmt.toml  clippy.toml
├── .github/workflows/ci.yml
├── docs/                          # architecture.md(本文) requirements.md tcp-reassembly.md
│                                  # dsl-integration.md gui-design.md performance.md testing.md roadmap.md
├── crates/
│   ├── packet-model/
│   ├── packet-capture/
│   ├── packet-decode/
│   ├── packet-reassembly/
│   ├── packet-flow/
│   ├── packet-framing/
│   ├── packet-dsl/
│   ├── packet-parser/
│   ├── packet-filter/
│   ├── packet-storage/
│   ├── packet-core/
│   ├── packet-fixtures/           # dev-only
│   ├── packet-cli/  packet-gui/   # bins
├── protocols/
│   ├── examples/                  # chat.psl tcp-demo.psl sse_order.psl
│   ├── sse/  szse/  fix/  ctp/    # P7 真实协议（含导入产物）
├── tests/                         # 跨 crate 集成测试 + fixtures 断言
│   ├── pcap/  tcp/  framing/  protocol/
├── benches/                       # criterion（§9.3 清单）
├── fuzz/                          # cargo-fuzz targets
└── scripts/
```

---

## 19. Phase 0 结论

本设计给出：模块划分与依赖 DAG、真实 Rust 接口、TCP 重组状态机（含限制声明）、PSL 语法草案与 PacketDSL 映射、两阶段解析引擎、四层过滤、线程/背压模型、性能目标与 Benchmark 计划、四层测试策略与合成 fixture 方案、ADR、逐阶段验收标准、风险清单与 MVP。

**等待评审确认后进入 Phase 1（项目骨架）。**
