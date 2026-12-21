//! Schema IR：PSL 编译的产物，也是 `packet-parser` 运行时的输入。
//!
//! 设计原则（docs/architecture.md §7.1/§7.2）：
//! - IR 只描述「结构」，不含解析流程；运行时将其预编译为扁平指令序列；
//! - 语义校验（字段引用存在性、dispatch 目标存在性、长度收敛）在编译期完成，
//!   运行时不再处理「Schema 本身错了」这类问题 —— 那是 `packetscope validate` 的职责。

use std::collections::BTreeMap;

use packet_framing::FramingSpec;
use packet_model::{DisplayHint, Endian};
use smol_str::SmolStr;

/// Schema 语义版本（semver，`v{major}.{minor}.{patch}`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion {
    pub major: u8,
    pub minor: u8,
    pub patch: u8,
}

impl std::fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "v{}.{}.{}", self.major, self.minor, self.patch)
    }
}

/// 传输层绑定。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Udp,
}

impl std::fmt::Display for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tcp => "TCP",
            Self::Udp => "UDP",
        })
    }
}

/// 一个协议的完整 Schema（编译产物）。
#[derive(Debug, Clone, PartialEq)]
pub struct ProtocolSchema {
    /// 协议名（如 `SSE_ORDER`），全局唯一。
    pub name: SmolStr,
    pub version: SchemaVersion,
    pub transport: Transport,
    /// 消息框定规格（交给 packet-framing 建造 Framer）。
    pub framing: FramingSpec,
    /// 端口提示：自动把协议绑定到这些端口（可被用户覆盖）。
    pub port_hints: Vec<u16>,
    /// 协议级默认字节序（字段级可覆盖）。
    pub default_endian: Endian,
    /// 公共头部结构（dispatch 字段必须位于其中）。
    pub root: StructDef,
    /// 消息类型分派表（可选：单形态协议不需要）。
    pub dispatch: Option<DispatchDef>,
    /// 各消息变体（`packet`）。
    pub variants: BTreeMap<String, StructDef>,
    /// 共享枚举（`enum`）。
    pub enums: BTreeMap<String, EnumDef>,
    /// 共享结构（`struct`，MetaData / 内联对象提升后的形态）。
    pub structs: BTreeMap<String, StructDef>,
}

impl ProtocolSchema {
    /// 按名称取消息变体。
    pub fn variant(&self, name: &str) -> Option<&StructDef> {
        self.variants.get(name)
    }

    /// 按分派字段原始值查目标消息变体名（列表级摘要的便宜路径）。
    pub fn dispatch_target(&self, value: u64) -> Option<&str> {
        self.dispatch.as_ref().and_then(|d| {
            d.entries
                .iter()
                .find(|e| e.values.contains(&value))
                .map(|e| e.target.as_str())
        })
    }

    /// 分派字段名（若有）。
    pub fn dispatch_field(&self) -> Option<&SmolStr> {
        self.dispatch.as_ref().map(|d| &d.field)
    }
}

/// 结构定义（消息变体 / 公共头部 / 共享 struct）。
#[derive(Debug, Clone, PartialEq)]
pub struct StructDef {
    pub name: String,
    pub fields: Vec<FieldDef>,
}

/// 字段定义。
#[derive(Debug, Clone, PartialEq)]
pub struct FieldDef {
    pub name: SmolStr,
    pub kind: FieldKind,
    pub display: DisplayHint,
    pub constraint: Option<ConstraintExpr>,
    /// 存在条件 `when(...)`（PSL 规格 §5.3）：为假时字段缺席，
    /// 不产生 `FieldValue::Null` 节点（字段树与字节一一对应）。
    pub when: Option<CondExpr>,
    /// 文档注释（原样进 GUI tooltip）。
    pub doc: Option<SmolStr>,
}

/// 字段类型。
#[derive(Debug, Clone, PartialEq)]
pub enum FieldKind {
    /// 标量。
    Scalar {
        ft: ScalarType,
        endian: Option<Endian>,
    },
    /// 类型引用（`Side side;` / `SessionInfo info;`）：enum 或 struct，
    /// 由校验器/解释器按注册表判定指向。
    TypeRef {
        type_name: String,
        endian: Option<Endian>,
    },
    /// 定长字符串（`char[n]`），可声明填充。
    FixStr {
        len: u32,
        pad: Option<PadSpec>,
        expected: Option<String>,
    },
    /// 变长字符串（`string : len(...)`），长度来源由 `len` 声明。
    VarStr { len: LenSource },
    /// NUL 结尾字符串（`zstring : max(n)`）；`max_len` 为无 NUL 时的扫描卫兵。
    ZStr { max_len: u32 },
    /// 位组（`bits u8 flags { bit[1] a; ... }`）：容器 + 位字段序列。
    Bits {
        container: ScalarType,
        /// 默认 msb_first（网络字节序读取方向）；硬件风格用 `lsb_first` 翻转。
        lsb_first: bool,
        fields: Vec<BitFieldDef>,
    },
    /// 数组 / 重复组。
    Repeat {
        elem: Box<FieldDef>,
        count: LenSource,
    },
    /// 引用共享结构（MetaData / struct）。
    Nested { struct_name: String },
    /// 校验和字段（coverage 声明覆盖区间，Phase 4 计算并比对）。
    Checksum {
        storage: ScalarType,
        algo: ChecksumAlgo,
        coverage: Coverage,
    },
    /// 跳过 N 字节。
    Skip { len: u32 },
    /// 填充 N 字节。
    Pad { len: u32 },
}

/// 位组内的位字段（PSL 规格 §5.4）。宽度之和必须等于容器宽度（校验期检查）。
#[derive(Debug, Clone, PartialEq)]
pub struct BitFieldDef {
    pub name: SmolStr,
    /// 位宽（1..=64）。
    pub width: u8,
    pub display: DisplayHint,
}

/// 标量类型（与 PacketDSL 类型集合对齐）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ScalarType {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
    /// 单字节字符。
    Char,
}

impl ScalarType {
    /// 字节宽度（`Char` 为 1）。
    pub const fn width(self) -> u8 {
        match self {
            Self::U8 | Self::I8 | Self::Char => 1,
            Self::U16 | Self::I16 => 2,
            Self::F32 | Self::U32 | Self::I32 => 4,
            Self::F64 | Self::U64 | Self::I64 => 8,
        }
    }
}

/// 定长字符串填充方向与填充字符（对应 PacketDSL `@leftPad/@rightPad`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PadSpec {
    Left(char),
    Right(char),
}

/// 长度 / 个数的来源。
#[derive(Debug, Clone, PartialEq)]
pub enum LenSource {
    /// 常量。
    Const(u32),
    /// 引用同结构中的兄弟字段（`@lengthOf` 的反向）。
    Field(String),
    /// 长度前缀字段（宽度和字节序显式声明）。
    Prefix {
        width: LenPrefixWidth,
        endian: Endian,
    },
}

/// 长度前缀宽度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LenPrefixWidth {
    U8,
    U16,
    U32,
    U64,
}

/// 整数表达式（PSL 规格 §7）：framing `total`、`len()/count()` 引用、`when` 条件共用。
/// 刻意只有加法与标量乘法 —— 长度域非负（决策 D7）。
#[derive(Debug, Clone, PartialEq)]
pub enum IntExpr {
    Const(u64),
    /// 字段引用，可为点分路径（`flags.priority`、`body.levels_len`）。
    Field(SmolStr),
    /// 内建伪字段：当前帧剩余字节数（仅 `when` 中可用）。
    Remaining,
    Add(Box<Self>, Box<Self>),
    Mul(Box<Self>, u64),
}

/// 条件表达式：比较 + 布尔组合；不允许裸整数当布尔。
#[derive(Debug, Clone, PartialEq)]
pub enum CondExpr {
    Cmp {
        lhs: IntExpr,
        op: CondOp,
        rhs: IntExpr,
    },
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    Not(Box<Self>),
}

/// 条件比较运算符。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum CondOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

impl std::fmt::Display for CondOp {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Eq => "==",
            Self::Ne => "!=",
            Self::Gt => ">",
            Self::Ge => ">=",
            Self::Lt => "<",
            Self::Le => "<=",
        };
        f.write_str(s)
    }
}

/// 消息类型分派表。
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchDef {
    /// 分派字段名（必须位于 root 头部）。
    pub field: SmolStr,
    /// 值集合 → 目标消息变体名。
    pub entries: Vec<DispatchEntry>,
    /// 未命中时的目标。`None` = 内建 raw 行为（仅解析头部，payload 整体
    /// 作为原始字段，`type_name = "Unknown"` —— 分析器永不因协议演进丢消息，
    /// PSL 规格 §6/D5）；`Some(name)` = 具名兜底变体。
    pub default: Option<String>,
}

/// 分派表条目（一条映射多个值，对应 PacketDSL 的 `match ... { [1,2,3] : X }`）。
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchEntry {
    pub values: Vec<u64>,
    pub target: String,
}

/// 共享枚举。
#[derive(Debug, Clone, PartialEq)]
pub struct EnumDef {
    /// 底层标量类型。
    pub base: ScalarType,
    pub variants: Vec<EnumVariant>,
}

/// 枚举变体。
#[derive(Debug, Clone, PartialEq)]
pub struct EnumVariant {
    pub value: u64,
    pub name: String,
}

/// 字段值约束（违规产生 `FieldStatus::Invalid`，不中断解析）。
#[derive(Debug, Clone, PartialEq)]
pub enum ConstraintExpr {
    Range { lo: u64, hi: u64 },
    OneOf(Vec<u64>),
}

/// 校验和算法。交易协议使用 fin-proto 中的算法名。
#[derive(Debug, Clone, PartialEq)]
pub enum ChecksumAlgo {
    Crc16,
    Crc32,
    Xor,
    Add,
    /// 字节累加模 256（SSE_BIN / SZSE_BIN）。
    ExchangeSum8,
    Custom(String),
}

/// 校验和覆盖范围（相对消息起点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Coverage {
    /// 整条消息（不含校验和字段自身）。
    All,
    /// 从指定偏移到消息结尾（不含校验和字段自身）。
    From(u32),
    /// 显式区间 `(start, end)`。
    Between { start: u32, end: u32 },
}

/// DSL 语言层错误（词法 / 语法 / 校验）。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum DslError {
    /// 语法错误，携带行列位置。
    #[error("语法错误 {line}:{col}: {message}")]
    Parse {
        line: u32,
        col: u32,
        message: String,
    },
    /// 语义校验失败（引用不存在、dispatch 目标缺失、长度不收敛等）。
    #[error("校验失败: {message}")]
    Validation { message: String },
    /// 读取失败。
    #[error("读取失败: {0}")]
    Io(String),
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_framing::{FramingSpec, LenWidth};
    use packet_model::Endian;

    /// 手工构造一个与 fin-protoc `sample_binary.dsl` 对应的最小 IR，
    /// 验证 IR 的查询语义。Phase 4 起由 PSL 解析器自动产出。
    fn sample_schema() -> ProtocolSchema {
        let root = StructDef {
            name: "SampleBinary".into(),
            fields: vec![
                FieldDef {
                    name: SmolStr::from("msg_type"),
                    kind: FieldKind::Scalar {
                        ft: ScalarType::U16,
                        endian: Some(Endian::Little),
                    },
                    display: DisplayHint::Auto,
                    constraint: None,
                    when: None,
                    doc: Some(SmolStr::from("消息类型")),
                },
                FieldDef {
                    name: SmolStr::from("body_length"),
                    kind: FieldKind::Scalar {
                        ft: ScalarType::U16,
                        endian: Some(Endian::Little),
                    },
                    display: DisplayHint::Auto,
                    constraint: None,
                    when: None,
                    doc: None,
                },
            ],
        };
        let dispatch = DispatchDef {
            field: SmolStr::from("msg_type"),
            default: None,
            entries: vec![
                DispatchEntry {
                    values: vec![4],
                    target: "RiskControlRequest".into(),
                },
                DispatchEntry {
                    values: vec![5],
                    target: "RiskControlResponse".into(),
                },
            ],
        };
        ProtocolSchema {
            name: SmolStr::from("SAMPLE_BINARY"),
            version: SchemaVersion {
                major: 0,
                minor: 1,
                patch: 0,
            },
            transport: Transport::Tcp,
            framing: FramingSpec::length_prefix(0, LenWidth::U32, Endian::Little, true),
            port_hints: vec![9001],
            default_endian: Endian::Little,
            root,
            dispatch: Some(dispatch),
            variants: BTreeMap::from([
                (
                    "RiskControlRequest".to_string(),
                    StructDef {
                        name: "RiskControlRequest".into(),
                        fields: vec![FieldDef {
                            name: SmolStr::from("unique_order_id"),
                            kind: FieldKind::VarStr {
                                len: LenSource::Prefix {
                                    width: LenPrefixWidth::U16,
                                    endian: Endian::Little,
                                },
                            },
                            display: DisplayHint::Auto,
                            constraint: None,
                            when: None,
                            doc: Some(SmolStr::from("唯一订单号")),
                        }],
                    },
                ),
                (
                    "RiskControlResponse".to_string(),
                    StructDef {
                        name: "RiskControlResponse".into(),
                        fields: vec![],
                    },
                ),
            ]),
            enums: BTreeMap::new(),
            structs: BTreeMap::new(),
        }
    }

    #[test]
    fn dispatch_lookup_matches_packetdsl_semantics() {
        let s = sample_schema();
        assert_eq!(s.dispatch_target(4), Some("RiskControlRequest"));
        assert_eq!(s.dispatch_target(5), Some("RiskControlResponse"));
        assert_eq!(s.dispatch_target(99), None);
        assert_eq!(s.dispatch_field().map(|f| f.as_str()), Some("msg_type"));
    }

    #[test]
    fn variant_and_metadata_lookup() {
        let s = sample_schema();
        let v = s.variant("RiskControlRequest").expect("variant exists");
        assert_eq!(v.name, "RiskControlRequest");
        assert!(s.variant("NoSuchOne").is_none());
    }

    #[test]
    fn scalar_widths_and_version_display() {
        assert_eq!(ScalarType::U16.width(), 2);
        assert_eq!(ScalarType::U64.width(), 8);
        assert_eq!(ScalarType::Char.width(), 1);
        let v = SchemaVersion {
            major: 1,
            minor: 2,
            patch: 0,
        };
        assert_eq!(v.to_string(), "v1.2.0");
        assert_eq!(Transport::Tcp.to_string(), "TCP");
    }

    /// 规格表达力验证：PSL 旗舰示例（sse_order.psl）的每个构造都能落进 IR ——
    /// bits 位组、枚举引用、zstring 卫兵、when 条件、dispatch 兜底、
    /// repeat 计数字段来源。这是「规格可落地、非伪代码」的直接证据。
    #[test]
    fn flagship_constructs_are_representable() {
        // bits u8 flags { bit[1] compressed; bit[3] priority; bit[4] reserved; }
        let flags = FieldKind::Bits {
            container: ScalarType::U8,
            lsb_first: false,
            fields: vec![
                BitFieldDef {
                    name: SmolStr::from("compressed"),
                    width: 1,
                    display: DisplayHint::Auto,
                },
                BitFieldDef {
                    name: SmolStr::from("priority"),
                    width: 3,
                    display: DisplayHint::Auto,
                },
                BitFieldDef {
                    name: SmolStr::from("reserved"),
                    width: 4,
                    display: DisplayHint::Auto,
                },
            ],
        };
        match &flags {
            FieldKind::Bits {
                container, fields, ..
            } => {
                assert_eq!(container.width(), 1);
                let sum: u16 = fields.iter().map(|f| u16::from(f.width)).sum();
                assert_eq!(sum, 8, "位宽之和必须等于容器宽度（校验期检查的不变式）");
            }
            _ => unreachable!("flags must be a Bits field"),
        }

        // Side side; —— 枚举引用字段
        let side = FieldKind::TypeRef {
            type_name: "Side".into(),
            endian: None,
        };
        assert!(matches!(side, FieldKind::TypeRef { .. }));

        // zstring trader_memo : max(64);
        let memo = FieldKind::ZStr { max_len: 64 };
        assert!(matches!(memo, FieldKind::ZStr { max_len: 64 }));

        // when(version >= 2) —— 条件表达式
        let when = CondExpr::Cmp {
            lhs: IntExpr::Field(SmolStr::from("version")),
            op: CondOp::Ge,
            rhs: IntExpr::Const(2),
        };
        assert_eq!(
            when,
            CondExpr::Cmp {
                lhs: IntExpr::Field(SmolStr::from("version")),
                op: CondOp::Ge,
                rhs: IntExpr::Const(2),
            }
        );

        // dispatch default => raw; —— None 语义
        let dispatch = DispatchDef {
            field: SmolStr::from("msg_type"),
            default: None,
            entries: vec![],
        };
        assert!(dispatch.default.is_none(), "None = 内建 raw 兜底行为");

        // repeat ... : count(levels_len) —— 兄弟字段计数
        let count = LenSource::Field("levels_len".into());
        assert!(matches!(count, LenSource::Field(_)));

        // framing total 表达式：body_len * 2 + 16
        let total = IntExpr::Add(
            Box::new(IntExpr::Mul(
                Box::new(IntExpr::Field(SmolStr::from("body_len"))),
                2,
            )),
            Box::new(IntExpr::Const(16)),
        );
        assert!(matches!(total, IntExpr::Add(_, _)));
    }

    #[test]
    fn error_positions_render() {
        let e = DslError::Parse {
            line: 12,
            col: 3,
            message: "expected ';'".into(),
        };
        assert!(e.to_string().contains("12:3"));
    }
}
