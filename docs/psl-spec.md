# PSL（PacketScope Schema Language）语法规格 V1.0

| 项 | 说明 |
| --- | --- |
| 状态 | **规格冻结基线**（P4 实现以此为准；实现期发现的勘误按修订记录追加） |
| 定位 | 运行时可解释的**分析器 Schema**（区别于 PacketDSL 的编译期代码生成定位） |
| 参考 | PacketDSL（fin-protoc `grammar/PacketDsl.g4`）字段声明风格；映射表见 §9 |
| 实现 | P4：手写 lexer + LL(2) 递归下降 parser → 校验 → `packet_dsl::ProtocolSchema` IR |

## 1. 设计原则

1. **分析器优先**：语法必须能表达「字段偏移可回传 GUI」「解析失败可定位」——
   每个字节可归属（内联前缀产生合成字段，见 D3）、未知消息有内建 raw 行为（D5）。
2. **语言刻意小**：一个表达式子语言（§7）复用于 framing 计算 / 长度来源 / 条件字段，
   不引入函数定义、不含减法除法（长度域非负）。
3. **与 PacketDSL 低摩擦**：类型名、反引号文档、match→dispatch 语义一一对应；
   `.dsl` 资产经 importer（P6）机械转换可加载，**语法不与 PacketDSL 逐字兼容**
   （决策 D1：终止符用 `;`）。
4. **一个文件一个协议**：无 include/import；组合通过命名 struct 引用完成。

## 2. 词法

| 类别 | 形式 | 示例 |
| --- | --- | --- |
| 标识符 | `[a-zA-Z_][a-zA-Z0-9_]*`，非保留字 | `msg_type`、`OrderRequest` |
| 十进制 | `[0-9]+` | `9001` |
| 十六进制 | `0x[0-9a-fA-F]+` | `0x1001` |
| 字符字面量 | `'X'`（含 `'\n' '\r' '\t' '\\'\'''`） | `'B'` |
| 字符串 | `"..."`，转义 `\xNN \n \r \t \\ \"`（用于分帧、算法名和字符串约束） | `"\x1E"` |
| 字段文档 | `` `任意文本（可含中文）` ``，尾随于字段 | `` `证券代码` `` |
| 行注释 | `// ...` 到行尾 | — |
| 运算符 | `== != > >= < <= && \|\| + * .. => =` | — |
| 标点 | `( ) { } [ ] : ; , .` | — |

**保留字**：`protocol v transport tcp udp bind endian big little framing length_prefix
fixed delimiter header_calc custom per_datagram field at includes_header min_len max_len
pattern keep len total impl header dispatch default raw message struct enum repeat count
when remaining over checksum crc16 crc32 xor add pad skip bits bit char string zstring
u8 u16 u32 u64 i8 i16 i32 i64 f32 f64 true false scale range pad_left pad_right hex
ascii endian msb_first lsb_first`。字段名不得使用保留字（如校验和字段命名 `crc` 而非 `checksum`）。

## 3. 语法（EBNF）

```ebnf
protocol_def  ::= "protocol" IDENT version "{" protocol_item* "}" ;
version       ::= "v" DEC "." DEC "." DEC ;
protocol_item ::= transport_decl | bind_decl | endian_decl | framing_decl
                | header_decl | dispatch_decl | message_decl | struct_decl | enum_decl ;

transport_decl ::= "transport" ( "tcp" | "udp" ) ";" ;
bind_decl      ::= "bind" DEC ( "," DEC )* ";" ;
endian_decl    ::= "endian" ( "big" | "little" ) ";" ;

/* ── Framing：六式 ─────────────────────────────────────── */
framing_decl  ::= "framing" ( framing_params | "per_datagram" ";" ) ;
framing_params::= "{" framing_param* "}" ;
framing_param ::= lp_param | fx_param | dl_param | hc_param | cs_param ;
lp_param      ::= "field" IDENT "at" DEC ":" int_type ";"      (* 长度前缀：具名字段 *)
               | "includes_header" BOOL ";"                    (* 前缀值是否含前缀自身 *)
               | "min_len" DEC ";" | "max_len" DEC ";" ;
fx_param      ::= "len" DEC ";" ;
dl_param      ::= "pattern" ( STRING | HEX ) ";" | "keep" BOOL ";" | "max_len" DEC ";" ;
hc_param      ::= "header_len" DEC ";" | "total" "=" int_expr ";" | "max_len" DEC ";" ;
cs_param      ::= "impl" STRING ";" ;

/* ── 结构块 ───────────────────────────────────────────── */
header_decl   ::= "header" "{" field_def* "}" ;
message_decl  ::= "message" IDENT "{" field_def* "}" ;
struct_decl   ::= "struct" IDENT "{" field_def* "}" ;          (* 共享结构 ≈ PacketDSL MetaData *)
enum_decl      ::= "enum" IDENT ":" int_type "{" enum_variant* "}" ;
enum_variant  ::= value "=>" IDENT ";" ;

dispatch_decl ::= "dispatch" IDENT "{" dispatch_entry* "}" ;
dispatch_entry::= value_list "=>" IDENT ";" | "default" "=>" ( IDENT | "raw" ) ";" ;
value_list    ::= value ( "," value )* ;
value         ::= ( DEC | HEX | CHAR ) [ ".." ( DEC | HEX | CHAR ) ] ;   (* .. 为闭区间 *)

/* ── 字段（按首 token 分派，LL(2)）────────────────────── */
field_def     ::= scalar_field | fixed_string_field | enum_or_struct_ref | string_field | zstr_field
                | bits_field | checksum_field | pad_field | skip_field
                | repeat_field | inline_object ;

/* doc（反引号）紧贴字段名，先于属性 —— 与 PacketDSL 习惯一致 */
scalar_field     ::= int_type IDENT doc? attrs? ";" ;
fixed_string_field ::= "char" "[" DEC "]" IDENT doc? attrs? ";" ;
enum_or_struct_ref::= IDENT IDENT attrs? doc? ";" ;            (* 类型名在前：Side side; *)
inline_object    ::= IDENT IDENT? attrs? doc? "{" field_def* "}" ;  (* 内联对象，块结尾无分号 *)
string_field     ::= "string" IDENT attrs? doc? ";" ;           (* 长度来源必须由 len(...) 给出 *)
zstr_field       ::= "zstring" IDENT attrs? doc? ";" ;          (* NUL 结尾 *)
bits_field       ::= "bits" int_type IDENT attrs? doc? "{" bit_field* "}" ;
bit_field        ::= "bit" "[" DEC "]" IDENT attrs? doc? ";" ;
checksum_field   ::= "checksum" int_type IDENT ":" cksum_algo attrs? doc? ";" ;
cksum_algo       ::= "crc16" | "crc32" | "xor" | "add" | STRING ;   (* STRING=注册的自定义算法 *)
pad_field        ::= "pad" DEC ( IDENT )? attrs? doc? ";" ;     (* 显示为填充 *)
skip_field       ::= "skip" DEC ( IDENT )? attrs? doc? ";" ;     (* 显示为跳过 *)
repeat_field     ::= "repeat" repeat_elem IDENT attrs? doc? ( "{" field_def* "}" | ";" ) ;
repeat_elem      ::= int_type | "char" "[" DEC "]" | "string" | "zstring" | IDENT ;

/* repeat 的块形式 = 内联定义元素结构；引用具名 struct 时无块 */

/* ── 属性与表达式 ─────────────────────────────────────── */
/* 属性列表跟在 doc 之后（checksum 字段的 algo 占用冒号位，doc 尾随） */
attrs     ::= ":" attr ( "," attr )* ;
attr      ::= IDENT [ "(" args ")" ] ;
/* 标准属性：len(*) count(*) scale(N) range(lo,hi) equals(STRING) pad_left(c) pad_right(c)
            hex ascii endian(big|little) max(N) when(cond) over(N)
            msb_first lsb_first */

int_expr  ::= mul ( "+" mul )* ;
mul       ::= primary ( "*" primary )* ;
primary   ::= DEC | HEX | field_ref | "remaining" | "(" int_expr ")" ;
field_ref ::= IDENT ( "." IDENT )* ;           (* 可下钻 bits/嵌套：flags.priority *)

cond_expr ::= or_e ;
or_e      ::= and_e ( "||" and_e )* ;
and_e     ::= cmp_e ( "&&" cmp_e )* ;
cmp_e     ::= int_expr cmp_op int_expr ;       (* 不允许裸整数当布尔 *)
cmp_op    ::= "==" | "!=" | ">" | ">=" | "<" | "<=" ;
```

## 4. Framing 六式语义

| 式 | 语法 | 语义 |
| --- | --- | --- |
| 长度前缀 | `framing length_prefix { field total_length at 0 : u32; includes_header true; }` | 前缀是**具名字段**（进字段树）；`includes_header true` = 前缀值含前缀自身；`min_len/max_len` 为卫兵（缺省 max 16 MiB） |
| 定长 | `framing fixed { len 256; }` | 每帧固定 N 字节 |
| 分隔符 | `framing delimiter { pattern "\x1E"; keep false; }` | 尾部定界；`keep true` 时分隔符留在消息内 |
| 头部计算 | `framing header_calc { header_len 32; total = body_len * 2 + 32; }` | `total` 为 int_expr，字段引用解析到 header 内**静态布局**字段（header 必须全定长、无 when） |
| 自定义 | `framing custom { impl "my-framer-v1"; }` | 注册表查找 Rust 实现（P6 插件接口） |
| 数据报 | `framing per_datagram;` | UDP：一报文一消息 |

## 5. 字段语义细则

### 5.1 长度来源 `len(...)`

| 写法 | 语义 |
| --- | --- |
| `len(u8/u16/u32/u64)` | 内联前缀：前缀本身产生**合成字段** `<字段名>_len`（宽度=参数，字节序=协议默认） |
| `len(字段名)` | 引用先声明的兄弟字段（PacketDSL `@lengthOf` 的反向） |
| `len(64)` | 常量长度（等价 `char[64]`，用于对齐场景） |

### 5.2 数组 `repeat ... : count(...)`

`count` 的参数与 `len` 同构（前缀宽度 / 兄弟字段 / 常量）。内联前缀产生合成字段
`<数组名>_count`。`repeat T name : count(k) { ... }` 的块 = 内联定义元素结构 T。

### 5.3 条件 / 可选字段 `when(...)`

**唯一机制**（无独立 `optional` 关键字，D4）：

```text
string ext_data : len(u16), when(version >= 2) `扩展数据`;
string trailer  : len(u8),  when(remaining >= 1) `尾部可选串`;
```

`remaining` 为内建伪字段（当前帧剩余字节数）。条件为假时该字段不存在于字段树
（`FieldValue::Null` 不生成——字段直接缺席，树与字节一一对应）。

### 5.4 位组 `bits`

```text
bits u8 flags {
    bit[1] compressed;
    bit[3] priority;
    bit[4] reserved;
}
```

容器类型限 `u8/u16/u32/u64`；内部宽度之和**必须等于容器宽度**（校验期检查）。
默认 **msb_first**（网络字节序读取方向）；硬件寄存器风格用 `: lsb_first` 翻转。
位字段在树中为 `bits` 组的子字段，偏移指向**位内偏移**（GUI 按位高亮）。

### 5.5 校验和 `checksum`

```text
checksum u16 crc : crc16;                       // 覆盖 [0, 本字段偏移)
checksum u32 crc : crc32, over(12);             // 覆盖 [12, 本字段偏移)
checksum u32 Checksum : "SSE_BIN";              // 帧末的四字节字段
checksum u32 Checksum : "SZSE_BIN";             // 与 SSE_BIN 使用同一算法
```

声明的整数类型决定存储宽度。引号中的 `SSE_BIN` 与 `SZSE_BIN` 忽略 ASCII 大小写，要求大端 u32、完整前缀覆盖和帧末位置。头与体的字节和取低 8 位，与整个 u32 比较。`add` 保留低 16 位。未注册的算法名会导致校验失败。

解析时计算并比对，不匹配 → `FieldStatus::ChecksumMismatch`（不中断解析）。

### 5.6 枚举 / 结构引用

```text
enum Side : char { 'B' => Buy; 'S' => Sell; }
message M { Side side; SessionInfo session; }    // 枚举/结构引用同形：类型名在前
```

### 5.7 展示与约束属性

| 属性 | 作用域 | 语义 |
| --- | --- | --- |
| `scale(N)` | 整数标量 | 定点展示 N 位小数（N13(4) 价格） |
| `range(lo, hi)` | 标量 | 越界 → `FieldStatus::Invalid`（不中断） |
| `hex` / `ascii` | 标量/字符串 | DisplayHint 覆盖 |
| `equals("010")` | `char[n]` | 剥离声明的填充后精确匹配字符串。失配标记为 Invalid，保留字段值 |
| `pad_left(c)` / `pad_right(c)` | `char[n]` | 填充声明（解码时剥离，GUI 显示原始+剥离值） |
| `endian(big\|little)` | 整数标量 | 覆盖协议默认字节序 |
| `max(N)` | `zstring` | 无 NUL 时的扫描上限卫兵（防 fuzz 内存放大） |

## 6. Dispatch 语义

- 分派字段必须位于 `header`，且为整数标量。
- 值支持十进制/十六进制/字符字面量、逗号列表、`..` 闭区间（`0x100..0x1FF => X`）。
- **未知类型的内建行为是 raw**（D5）：仅解析 header，payload 整体作为
  `FieldValue::Raw` 字段，`type_name = "Unknown"` —— 分析器永不因协议演进丢消息。
- `default => raw;` 显式声明同一行为；`default => SomeVariant;` 覆盖为具名兜底。
- V1 为**单字段分派**；多键分派（msg_type + version）列入 Backlog，
  过渡方案：变体命名后缀（`NewOrder_v1` / `NewOrder_v2`）。

## 7. 表达式语言（唯一定义，三处复用）

适用：framing `total = ...`、`len()/count()` 的字段引用、`when(...)`。
限定：只有 `+ *`（无减除）、比较六种、`&& || !`（无位运算）、括号。
`len`、`count` 与 `when` 先查找所在结构内已经声明的字段，再查找公共头部。不能引用其他消息的局部字段。结构和位组可按字段名逐层访问（`flags.priority`、`body.levels_len`），最终值必须是整数、整数枚举或位字段。运行时若长度或计数来源因条件不成立而缺席，消息解析失败并报告偏移。`header_calc` 的长度表达式引用头部的顶层整数字段，声明的 `header_len` 必须与静态布局长度一致。
**不允许**裸整数作布尔条件；`remaining` 只在 `when` 中可用。

## 8. 校验规则（`packetscope validate` 的静态检查清单）

1. 命名唯一性：协议内 message/struct/enum 顶层唯一；块内字段名唯一。
2. 引用可解析：enum/struct 引用存在；dispatch 字段 ∈ header；dispatch 目标存在；
   `default` 目标存在或 `raw`；len/count/when/range 表达式中的字段先声明且为整数。
3. bits 宽度和 == 容器宽度；`repeat` count 源为整数；scale 仅整数标量；range lo ≤ hi。
4. framing 卫兵：`max_len` ≤ 16 MiB 且 `max_len ≥ min_len`（「帧长 ≥ offset+width 才能读前缀」由 Framer 运行时保证）；
   `header_calc` 要求 header 静态布局（全定长、无 when、无变长字符串）。
5. 递归禁止：struct 直接/间接自引用（深度遍历检测）。
6. 枚举值不重复；`zstring` 必须带 `max(...)`；字段名非保留字。
7. 端口绑定 `bind` 与 `transport` 一致性（udp/tcp 无强约束，仅提示层）。

## 9. PacketDSL → PSL 映射（importer 实现依据，P6）

| PacketDSL | PSL | 备注 |
| --- | --- | --- |
| `root packet X { 头字段..., match ... }` | `header { 头字段 }` + `dispatch` + `message` | 头部非 match 字段 → header |
| `packet X { ... }`（非 root） | `message X { ... }` | — |
| `MetaData X {}` + 字段引用 | `struct X {}` + 引用 | — |
| `match F as Body { 1 : A, [2,3] : B }` | `dispatch F { 1 => A; 2, 3 => B; }` | 值语义一致 |
| `u16 X` / `uInt16` 等类型别名 | `u16 x` | 全收 |
| `` X `doc` `` | `x ... \`doc\`` | 反引号保留 |
| `options { LittleEndian = true }` | `endian little;` | — |
| `options { StringPreFixLenType = u32 }` | 每个 `string` 字段落为 `: len(u32)` | importer 展开 |
| `options { RepeatPreFixSizeType = u32 }` | `repeat ... : count(u32)` | 前缀落为合成字段 |
| `@lengthOf(X)`（标注在长度字段上） | `string X : len(该字段名)` | 信息移到消费者侧 |
| `@calculatedFrom("crc32(...)")` | `checksum u32 crc : crc32;` | 算法名映射注册表 |
| `@leftPad('0') / @rightPad(' ')` | `: pad_left('0') / pad_right(' ')` | — |
| 内联对象 `SubOrder { ... }` | 内联对象（自动提升 struct） | — |
| `repeat string ExtraInfo` | `repeat string extra_info : count(前缀)` | — |
| `char[n]` / `zchar[n]` | `char[n]` / **不导入**（PacketDSL 亦未实现）；PSL 用 `zstring : max(n)` | — |
| `string` / `char[]` | `string : len(按 options)` | — |
| `@tag`、FIX/STEP | 不导入（PacketDSL roadmap 未完成项） | Backlog |

## 10. 决策记录（欢迎推翻，改这里即可）

| # | 决策 | 理由 | 被否决的替代 |
| --- | --- | --- | --- |
| D1 | 语句以 `;` 终止 | 语句清晰；importer 机械改写成本一次性 | 逐字兼容 PacketDSL 的 `,`（受历史语法锁定） |
| D2 | 保留反引号字段文档 | 与 PacketDSL/fin-protoc 生态习惯一致 | `///` 文档注释（两套注释机制冗余） |
| D3 | 内联前缀产生合成字段（`<f>_len` / `<a>_count`） | GUI「每个字节可归属」原则；过滤/高亮可命中前缀 | 匿名字节（树不完整） |
| D4 | `when(...)` 是条件/可选的唯一机制 + `remaining` | 一种语义一处实现；「装得下就算数」在 fuzz 下歧义 | 独立 `optional` 关键字（语义重复） |
| D5 | 未知消息内建 raw | 分析器健壮性：协议演进/脏数据不丢消息 | 未知即报错丢弃 |
| D6 | bits 默认 msb_first | 网络协议按大端位序读 | lsb_first 默认（硬件寄存器习惯，用属性切换即可） |
| D7 | 表达式仅 `+ *` 与比较/逻辑 | 长度域非负；语言表面积最小化 | 图灵完备表达式（校验/安全负担） |
| D8 | 协议级字节序 + 字段级覆盖 | 罕见混合字节序协议可表达 | 仅协议级（表达力不足） |
| D9 | `char[]`/`string` 统一映射前缀串 | 对齐 PacketDSL options 语义 | `char[]` 语义改为「余量串」（歧义） |
| D10 | `header_calc` 要求静态 header 布局 | 总长表达式须可离线求值 | 运行时布局推导（复杂度不成比例） |

## 11. 完整示例

见 [protocols/examples/sse_order.psl](../protocols/examples/sse_order.psl)
（长前缀 + bits + enum + scale/range + repeat 计数字段 + zstring + checksum + raw 兜底）
与 [protocols/examples/chat.psl](../protocols/examples/chat.psl)（最小协议）。
本文件中的所有片段同样是可解析目标形态。

## 12. V1 明确不收录（Backlog）

多键分派（msg_type+version）；`over(...)` 动态起点（V1 常量）；@tag/FIX-STEP 标签协议；
DSL 驱动的测试数据生成；PSL→Lua/代码生成；协议继承/组合；多文件 include。
