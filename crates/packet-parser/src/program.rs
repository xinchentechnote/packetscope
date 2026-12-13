//! FieldProgram：Schema IR → 扁平指令序列（docs/architecture.md §7.3，ADR-3）。
//!
//! 编译期把嵌套 IR 拍平为线性指令流（含跳转地址回填），解释器按 pc
//! 顺序执行 —— 避免「每消息遍历 IR 树」的指针追逐。
//! 结构引用（TypeRef/Nested）编译期内联展开。

use std::collections::BTreeMap;

use packet_dsl::{
    ChecksumAlgo, CondExpr, ConstraintExpr, Coverage, DispatchDef, FieldKind, LenPrefixWidth,
    LenSource, PadSpec, ProtocolSchema, ScalarType, StructDef,
};
use packet_model::{DisplayHint, Endian};

use crate::interpreter::InterpreterError;

/// 长度/计数来源的运行时形态。
#[derive(Debug, Clone, PartialEq)]
pub enum LengthSpec {
    Const(u32),
    /// 兄弟字段值（解释器查已解析标量表）。
    Field(String),
    /// 内联前缀（宽度 + 协议默认字节序）。
    Prefix {
        width: u8,
        endian: Endian,
    },
}

/// 校验和算法的运行时形态。
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum ChecksumKind {
    Crc16,
    Crc32,
    Xor,
    Add,
}

/// 单条指令。
#[derive(Debug, Clone, PartialEq)]
pub enum Inst {
    /// 读整数/浮点标量。
    Scalar {
        name: String,
        ft: ScalarType,
        endian: Endian,
        display: DisplayHint,
        constraint: Option<ConstraintExpr>,
    },
    /// 读枚举（查 enums 表映射变体名）。
    Enum {
        name: String,
        enum_name: String,
        base: ScalarType,
        endian: Endian,
    },
    /// 定长字符串（pad 剥离）。
    FixStr {
        name: String,
        len: u32,
        pad: Option<PadSpec>,
        display: DisplayHint,
    },
    /// 变长字符串：内联前缀时先产出 `<name>_len` 合成字段（D3）。
    VarStr {
        name: String,
        len: LengthSpec,
        display: DisplayHint,
    },
    /// NUL 结尾字符串（max 卫兵）。
    ZStr {
        name: String,
        max_len: u32,
    },
    /// 位组：容器读入后按位展开子字段。
    Bits {
        name: String,
        container: ScalarType,
        lsb_first: bool,
        /// (子字段名, 位宽, display)
        fields: Vec<(String, u8, DisplayHint)>,
    },
    /// 校验和：覆盖区计算并比对。
    Checksum {
        name: String,
        algo: ChecksumKind,
        coverage: Coverage,
        width: u8,
        endian: Endian,
    },
    Pad {
        len: u32,
    },
    Skip {
        len: u32,
    },
    /// repeat 开始：`end_ip` 为匹配的 RepeatEnd 地址；
    /// 元素指令区间 = [ip+1, end_ip)。`elem_name` 为元素字段名。
    RepeatOpen {
        name: String,
        count: LengthSpec,
        end_ip: usize,
        elem_name: String,
    },
    RepeatEnd,
    /// when 条件：求值失败/为假 → 跳到 `else_ip`。
    Cond {
        cond: CondExpr,
        else_ip: usize,
    },
    /// 无条件跳转（Cond 的 else 落点）。
    Jump {
        target: usize,
    },
    /// 嵌套 struct 内联展开（编译期展开为顺序指令，运行时无 Call——
    /// 保留该指令用于 children 分组边界）。
    GroupOpen {
        name: String,
    },
    GroupClose,
}

/// 编译产物：一个可执行单元（header 或某 message 变体）。
#[derive(Debug, Clone, PartialEq)]
pub struct FieldProgram {
    pub insts: Vec<Inst>,
}

/// 编译上下文（含协议级默认）。
pub struct ProgramCompiler<'a> {
    schema: &'a ProtocolSchema,
    default_endian: Endian,
    /// 内联 struct 编译防环（编译期栈）。
    compiling: Vec<String>,
}

impl<'a> ProgramCompiler<'a> {
    pub fn new(schema: &'a ProtocolSchema) -> Self {
        Self {
            schema,
            default_endian: schema.default_endian,
            compiling: Vec::new(),
        }
    }

    /// 编译 header（dispatch 前的公共部分）。
    pub fn compile_header(&mut self) -> FieldProgram {
        let mut insts = Vec::new();
        let fields = self.schema.root.fields.clone();
        self.emit_fields(&fields, &mut insts);
        FieldProgram { insts }
    }

    /// 编译某个 message 变体。
    pub fn compile_variant(&mut self, name: &str) -> Option<FieldProgram> {
        let v = self.schema.variants.get(name)?;
        let mut insts = Vec::new();
        let fields = v.fields.clone();
        self.emit_fields(&fields, &mut insts);
        Some(FieldProgram { insts })
    }

    /// 全量预编译（header + 全部变体），供 analyzer 缓存。
    pub fn compile_all(&mut self) -> BTreeMap<String, FieldProgram> {
        let mut out = BTreeMap::new();
        out.insert("<header>".into(), self.compile_header());
        let names: Vec<String> = self.schema.variants.keys().cloned().collect();
        for name in names {
            if let Some(p) = self.compile_variant(&name) {
                out.insert(name, p);
            }
        }
        out
    }

    fn emit_fields(&mut self, fields: &[packet_dsl::FieldDef], out: &mut Vec<Inst>) {
        for f in fields {
            self.emit_field(f, out);
        }
    }

    fn emit_field(&mut self, f: &packet_dsl::FieldDef, out: &mut Vec<Inst>) {
        // when 条件：先发 Cond（else_ip 回填）
        let cond_ip = out.len();
        if let Some(cond) = &f.when {
            out.push(Inst::Cond {
                cond: cond.clone(),
                else_ip: 0,
            });
        }
        match &f.kind {
            FieldKind::Scalar { ft, endian } => out.push(Inst::Scalar {
                name: f.name.to_string(),
                ft: *ft,
                endian: endian.unwrap_or(self.default_endian),
                display: f.display,
                constraint: f.constraint.clone(),
            }),
            FieldKind::TypeRef { type_name, endian } => {
                // enum 或 struct：编译期判定并展开
                if let Some(e) = self.schema.enums.get(type_name) {
                    out.push(Inst::Enum {
                        name: f.name.to_string(),
                        enum_name: type_name.clone(),
                        base: e.base,
                        endian: endian.unwrap_or(self.default_endian),
                    });
                } else if let Some(s) = self.schema.structs.get(type_name) {
                    let fname = f.name.to_string();
                    self.emit_struct_inline(s, &fname, out);
                }
            }
            FieldKind::Nested { struct_name } => {
                if let Some(s) = self.schema.structs.get(struct_name) {
                    let fname = f.name.to_string();
                    self.emit_struct_inline(s, &fname, out);
                }
            }
            FieldKind::FixStr { len, pad } => out.push(Inst::FixStr {
                name: f.name.to_string(),
                len: *len,
                pad: *pad,
                display: f.display,
            }),
            FieldKind::VarStr { len } => out.push(Inst::VarStr {
                name: f.name.to_string(),
                len: len_spec_of(len, self.default_endian),
                display: f.display,
            }),
            FieldKind::ZStr { max_len } => out.push(Inst::ZStr {
                name: f.name.to_string(),
                max_len: *max_len,
            }),
            FieldKind::Bits {
                container,
                lsb_first,
                fields: bits,
            } => out.push(Inst::Bits {
                name: f.name.to_string(),
                container: *container,
                lsb_first: *lsb_first,
                fields: bits
                    .iter()
                    .map(|b| (b.name.to_string(), b.width, b.display))
                    .collect(),
            }),
            FieldKind::Checksum { algo, coverage } => {
                // 宽度按根类型推断（checksum 声明里的 int type 在 parser 丢弃，
                // IR 重建为 u16/u32 依据算法）；P4 以 u16 默认 + crc32 u32
                let width = match algo {
                    ChecksumAlgo::Crc32 => 4,
                    _ => 2,
                };
                out.push(Inst::Checksum {
                    name: f.name.to_string(),
                    algo: checksum_kind(algo),
                    coverage: *coverage,
                    width,
                    endian: self.default_endian,
                });
            }
            FieldKind::Pad { len } => out.push(Inst::Pad { len: *len }),
            FieldKind::Skip { len } => out.push(Inst::Skip { len: *len }),
            FieldKind::Repeat { elem, count } => {
                let open_ip = out.len();
                out.push(Inst::RepeatOpen {
                    name: f.name.to_string(),
                    count: len_spec_of(count, self.default_endian),
                    end_ip: 0,
                    elem_name: elem.name.to_string(),
                });
                self.emit_field(elem, out);
                out.push(Inst::RepeatEnd);
                // 回填 end_ip = RepeatEnd 的 ip（先取长度再借可变引用）
                let end_ip = out.len() - 1;
                if let Some(Inst::RepeatOpen { end_ip: slot, .. }) = out.get_mut(open_ip) {
                    *slot = end_ip;
                }
            }
        }
        if f.when.is_some() {
            // 条件为假 → 跳过整个字段（含 repeat 块）
            let else_ip = out.len();
            if let Some(Inst::Cond { else_ip: slot, .. }) = out.get_mut(cond_ip) {
                *slot = else_ip;
            }
            out.push(Inst::Jump { target: usize::MAX }); // 占位：无操作（跳转由 Cond 完成）
        }
    }

    /// struct 内联展开（含防环：编译栈）。
    fn emit_struct_inline(&mut self, s: &StructDef, _field_name: &str, out: &mut Vec<Inst>) {
        if self.compiling.iter().any(|n| n == &s.name) {
            return; // 环：校验器已拒绝；编译期防御
        }
        out.push(Inst::GroupOpen {
            name: s.name.clone(),
        });
        self.compiling.push(s.name.clone());
        let fields = s.fields.clone();
        self.emit_fields(&fields, out);
        self.compiling.pop();
        out.push(Inst::GroupClose);
    }
}

/// dispatch 分派字段的静态信息（summary 用）。
#[derive(Debug, Clone, PartialEq)]
pub struct DispatchInfo {
    pub field: String,
    pub offset: u32,
    pub base: ScalarType,
    pub endian: Endian,
}

impl DispatchInfo {
    /// 从 schema 解析（header 静态布局，validate 已保证可定位）。
    pub fn from_schema(schema: &ProtocolSchema) -> Option<Self> {
        let d: &DispatchDef = schema.dispatch.as_ref()?;
        let mut offset = 0u32;
        for f in &schema.root.fields {
            if f.name == d.field {
                let base = match &f.kind {
                    FieldKind::Scalar { ft, .. } => *ft,
                    _ => return None,
                };
                return Some(Self {
                    field: d.field.to_string(),
                    offset,
                    base,
                    endian: schema.default_endian,
                });
            }
            let w = static_width(&f.kind)?;
            offset += u32::from(w);
        }
        None
    }
}

/// 字段静态宽度（header 定长布局内）。
fn static_width(kind: &FieldKind) -> Option<u8> {
    match kind {
        FieldKind::Scalar { ft, .. } => Some(ft.width()),
        FieldKind::TypeRef { .. } | FieldKind::Nested { .. } => {
            None // 由调用方展开；P4 限制：dispatch 前不挂 struct（规格 §10 D10）
        }
        FieldKind::FixStr { len, .. } => u8::try_from(*len).ok(),
        FieldKind::ZStr { .. } | FieldKind::VarStr { .. } | FieldKind::Repeat { .. } => None,
        FieldKind::Bits { container, .. } => Some(container.width()),
        FieldKind::Checksum { .. } => None,
        FieldKind::Pad { len } | FieldKind::Skip { len } => u8::try_from(*len).ok(),
    }
}

/// `len(...)` 前缀形态：parser 期字节序是占位，编译期注入协议默认字节序。
fn len_spec_of(src: &LenSource, default_endian: Endian) -> LengthSpec {
    match src {
        LenSource::Const(n) => LengthSpec::Const(*n),
        LenSource::Field(name) => LengthSpec::Field(name.clone()),
        LenSource::Prefix { width, .. } => LengthSpec::Prefix {
            width: prefix_width(*width),
            endian: default_endian,
        },
    }
}

fn prefix_width(w: LenPrefixWidth) -> u8 {
    match w {
        LenPrefixWidth::U8 => 1,
        LenPrefixWidth::U16 => 2,
        LenPrefixWidth::U32 => 4,
        LenPrefixWidth::U64 => 8,
    }
}

fn checksum_kind(a: &ChecksumAlgo) -> ChecksumKind {
    match a {
        ChecksumAlgo::Crc16 => ChecksumKind::Crc16,
        ChecksumAlgo::Crc32 => ChecksumKind::Crc32,
        ChecksumAlgo::Xor => ChecksumKind::Xor,
        ChecksumAlgo::Add => ChecksumKind::Add,
        ChecksumAlgo::Custom(_) => ChecksumKind::Xor, // 自定义算法注册表 P6；占位
    }
}

impl From<InterpreterError> for packet_model::ParseFailure {
    fn from(e: InterpreterError) -> Self {
        match e {
            InterpreterError::Truncated { offset, .. } => packet_model::ParseFailure::new(
                packet_model::ParseStage::Field,
                offset,
                format!("数据不足（offset {offset}）"),
            ),
            InterpreterError::Internal(m) => {
                packet_model::ParseFailure::new(packet_model::ParseStage::Field, 0, m)
            }
        }
    }
}
