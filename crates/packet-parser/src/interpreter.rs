//! FieldProgram 解释器：按指令序列执行解析，产出字段树（P4 核心）。
//!
//! 契约（docs/architecture.md §7.3）：
//! - 每个字段携带 offset/length（Hex 联动的依据）；字段级错误不中断
//!   （`FieldStatus::Truncated/Invalid/ChecksumMismatch`），尽力而为；
//! - 内联前缀产生合成字段 `<name>_len` / `<name>_count`（规格 D3）；
//! - 条件字段为假时直接缺席（字段树与字节一一对应）；
//! - repeat 元素为重复字段的 children（按序，`name[i]` 路径）。
//!
//! 结构：单 `Ctx` 贯穿（offset / 标量表 / 路径栈共享），repeat 用
//! `run_range` 迭代子序列（无递归、无独立栈）。

use std::collections::BTreeMap;

use bytes::Bytes;
use smol_str::SmolStr;

use packet_dsl::{CondExpr, CondOp, ConstraintExpr, Coverage, IntExpr, PadSpec};
use packet_model::{
    DecodedField, DisplayHint, Endian, FieldStatus, FieldTree, FieldValue, ParseFailure, ParseStage,
};

use crate::program::{ChecksumKind, FieldProgram, Inst, LengthSpec};

/// 解释器错误。
#[derive(Debug, Clone, PartialEq, thiserror::Error)]
pub enum InterpreterError {
    #[error("数据不足（offset {offset}，需要 {needed} 字节）")]
    Truncated { offset: u32, needed: usize },
    #[error("内部错误: {0}")]
    Internal(String),
}

/// 解释一个完整程序（`start_offset` 为起始字节偏移；返回 `(树, 终止偏移)`）。
pub fn run(
    program: &FieldProgram,
    frame: &Bytes,
    start_offset: u32,
    inherited_scalars: &BTreeMap<String, u64>,
    schema_enums: &BTreeMap<String, packet_dsl::EnumDef>,
) -> Result<(FieldTree, u32, BTreeMap<String, u64>), ParseFailure> {
    let mut ctx = Ctx {
        frame,
        offset: start_offset,
        scalars: BTreeMap::new(),
        header: inherited_scalars,
        scopes: Vec::new(),
        steps: 0,
        fields: Vec::new(),
        path: Vec::new(),
        error: None,
    };
    run_range(
        &program.insts,
        &mut ctx,
        0,
        program.insts.len(),
        schema_enums,
    )?;
    let end = ctx.offset;
    let scalars = std::mem::take(&mut ctx.scalars);
    finish(ctx).map(|t| (t, end, scalars))
}

/// 解释指令区间 `[from, to)`。
fn run_range(
    insts: &[Inst],
    ctx: &mut Ctx,
    from: usize,
    to: usize,
    schema_enums: &BTreeMap<String, packet_dsl::EnumDef>,
) -> Result<(), ParseFailure> {
    let mut ip = from;

    while ip < to {
        ctx.steps += 1;
        if ctx.steps > 200_000 {
            return Err(ParseFailure::new(
                ParseStage::Field,
                ctx.offset,
                "指令步数超限（防御异常 Schema）",
            ));
        }
        match &insts[ip] {
            Inst::Scalar {
                name,
                ft,
                endian,
                display,
                constraint,
            } => {
                let w = usize::from(ft.width());
                let Some(raw) = take(ctx, w) else {
                    record_truncated(ctx, name, ctx.offset, w);
                    return Err(truncated_failure(ctx));
                };
                let value = read_scalar_value(*ft, raw, *endian);
                let status = check_constraint(constraint, &value);
                if status == FieldStatus::Ok
                    && let Some(v) = value.as_u64()
                {
                    ctx.scalars.insert(name.clone(), v);
                }
                let (off, path) = (ctx.offset, ctx.path_of(name));
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value,
                    offset: off,
                    length: w as u32,
                    endian: Some(*endian),
                    status,
                    raw: frame_slice(ctx.frame, off, w),
                    display: *display,
                    children: Vec::new(),
                });
                ctx.offset += w as u32;
            }
            Inst::Enum {
                name,
                enum_name,
                base,
                endian,
            } => {
                let w = usize::from(base.width());
                let Some(raw) = take(ctx, w) else {
                    record_truncated(ctx, name, ctx.offset, w);
                    return Err(truncated_failure(ctx));
                };
                let raw_value = read_scalar_value(*base, raw, *endian);
                let variant = schema_enums
                    .get(enum_name)
                    .and_then(|e| {
                        e.variants
                            .iter()
                            .find(|v| Some(v.value) == raw_value.as_u64())
                    })
                    .map(|v| SmolStr::from(v.name.as_str()))
                    .unwrap_or_else(|| SmolStr::from("Unknown"));
                let (off, path) = (ctx.offset, ctx.path_of(name));
                if let Some(v) = raw_value.as_u64() {
                    ctx.scalars.insert(name.clone(), v);
                }
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value: FieldValue::Enum {
                        type_name: SmolStr::from(enum_name.as_str()),
                        variant,
                        raw: Box::new(raw_value),
                    },
                    offset: off,
                    length: w as u32,
                    endian: Some(*endian),
                    status: FieldStatus::Ok,
                    raw: frame_slice(ctx.frame, off, w),
                    display: DisplayHint::Auto,
                    children: Vec::new(),
                });
                ctx.offset += w as u32;
            }
            Inst::FixStr {
                name,
                len,
                pad,
                expected,
                display,
            } => {
                let l = *len as usize;
                let Some(raw) = take(ctx, l) else {
                    record_truncated(ctx, name, ctx.offset, l);
                    return Err(truncated_failure(ctx));
                };
                let text = strip_pad(raw, *pad);
                let status = match expected {
                    Some(s) if *s != text => {
                        FieldStatus::Invalid(format!("期望字符串 {s:?}").into())
                    }
                    _ => FieldStatus::Ok,
                };
                let value = FieldValue::Str(text);
                let (off, path) = (ctx.offset, ctx.path_of(name));
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value,
                    offset: off,
                    length: l as u32,
                    endian: None,
                    status,
                    raw: frame_slice(ctx.frame, off, l),
                    display: *display,
                    children: Vec::new(),
                });
                ctx.offset += l as u32;
            }
            Inst::VarStr { name, len, display } => {
                let str_len = match len {
                    LengthSpec::Const(n) => Some(*n as usize),
                    LengthSpec::Field(s) => ctx.scalar(s).and_then(|v| usize::try_from(v).ok()),
                    LengthSpec::Prefix { width, endian } => {
                        let w = *width as usize;
                        let Some(prefix_raw) = take(ctx, w) else {
                            record_truncated(ctx, &format!("{name}_len"), ctx.offset, w);
                            return Err(truncated_failure(ctx));
                        };
                        let v = read_scalar_value(width_to_ft(*width), prefix_raw, *endian);
                        let n = v.as_u64().unwrap_or(0) as usize;
                        // 合成字段 <name>_len（规格 D3）
                        let (off, path) = (ctx.offset, ctx.path_of(&format!("{name}_len")));
                        ctx.fields.push(DecodedField {
                            name: SmolStr::from(format!("{name}_len").as_str()),
                            path,
                            value: v,
                            offset: off,
                            length: w as u32,
                            endian: Some(*endian),
                            status: FieldStatus::Ok,
                            raw: frame_slice(ctx.frame, off, w),
                            display: DisplayHint::Auto,
                            children: Vec::new(),
                        });
                        ctx.offset += w as u32;
                        Some(n)
                    }
                };
                let Some(str_len) = str_len else {
                    return Err(ParseFailure::new(
                        ParseStage::Field,
                        ctx.offset,
                        format!("{name} 长度来源不可用"),
                    ));
                };
                let Some(raw) = take(ctx, str_len) else {
                    record_truncated(ctx, name, ctx.offset, str_len);
                    return Err(truncated_failure(ctx));
                };
                let value = String::from_utf8_lossy(raw).into_owned();
                let (off, path) = (ctx.offset, ctx.path_of(name));
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value: FieldValue::Str(value),
                    offset: off,
                    length: str_len as u32,
                    endian: None,
                    status: FieldStatus::Ok,
                    raw: frame_slice(ctx.frame, off, str_len),
                    display: *display,
                    children: Vec::new(),
                });
                ctx.offset += str_len as u32;
            }
            Inst::ZStr { name, max_len } => {
                let remaining = ctx.frame.len().saturating_sub(ctx.offset as usize);
                let scan = remaining.min(*max_len as usize);
                let raw_all = &ctx.frame[ctx.offset as usize..ctx.offset as usize + scan];
                let nul = raw_all.iter().position(|b| *b == 0);
                let l = nul.unwrap_or(scan);
                let value = String::from_utf8_lossy(&raw_all[..l]).to_string();
                let (off, path) = (ctx.offset, ctx.path_of(name));
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value: FieldValue::Str(value),
                    offset: off,
                    length: l as u32,
                    endian: None,
                    status: if nul.is_none() && scan == *max_len as usize && remaining > scan {
                        FieldStatus::Truncated
                    } else {
                        FieldStatus::Ok
                    },
                    raw: frame_slice(ctx.frame, off, l),
                    display: DisplayHint::Auto,
                    children: Vec::new(),
                });
                ctx.offset += (l + usize::from(nul.is_some())) as u32;
            }
            Inst::Bits {
                name,
                container,
                lsb_first,
                fields: bits,
            } => {
                let w = usize::from(container.width());
                let Some(raw) = take(ctx, w) else {
                    record_truncated(ctx, name, ctx.offset, w);
                    return Err(truncated_failure(ctx));
                };
                let container_value = read_scalar_value(*container, raw, Endian::Big);
                let container_u64 = container_value.as_u64().unwrap_or(0);
                let mut children = Vec::new();
                let mut bit_cursor = if *lsb_first { 0u32 } else { w as u32 * 8 };
                for (bname, bwidth, bdisplay) in bits {
                    let bw = u32::from(*bwidth);
                    // msb_first：从容器最高位向低分配（游标 = 当前区间 hi）；
                    // lsb_first：从最低位向高分配（游标 = 当前区间 lo）
                    let (lo, hi) = if *lsb_first {
                        (bit_cursor, bit_cursor + bw)
                    } else {
                        (bit_cursor - bw, bit_cursor)
                    };
                    let mask = if bw >= 64 { u64::MAX } else { (1u64 << bw) - 1 };
                    let bv = (container_u64 >> lo) & mask;
                    let bpath = ctx.path_of(&format!("{name}.{bname}"));
                    children.push(DecodedField {
                        name: SmolStr::from(bname.as_str()),
                        path: bpath,
                        value: FieldValue::U64(bv),
                        offset: ctx.offset,
                        length: w as u32,
                        endian: None,
                        status: FieldStatus::Ok,
                        raw: frame_slice(ctx.frame, ctx.offset, w),
                        display: *bdisplay,
                        children: Vec::new(),
                    });
                    ctx.scalars.insert(format!("{name}.{bname}"), bv);
                    bit_cursor = if *lsb_first { hi } else { lo };
                }
                let (off, path) = (ctx.offset, ctx.path_of(name));
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value: container_value,
                    offset: off,
                    length: w as u32,
                    endian: Some(Endian::Big),
                    status: FieldStatus::Ok,
                    raw: frame_slice(ctx.frame, off, w),
                    display: DisplayHint::Hex,
                    children,
                });
                ctx.offset += w as u32;
            }
            Inst::Checksum {
                name,
                algo,
                coverage,
                width,
                endian,
            } => {
                let w = usize::from(*width);
                let Some(raw) = take(ctx, w) else {
                    record_truncated(ctx, name, ctx.offset, w);
                    return Err(truncated_failure(ctx));
                };
                let expected = read_scalar_value(width_to_ft(*width), raw, *endian);
                let (start, end) = match coverage {
                    Coverage::All => (0, ctx.offset),
                    Coverage::From(s) => (*s, ctx.offset),
                    Coverage::Between { start, end } => (*start, *end),
                };
                let status = match ctx.frame.get(start as usize..end as usize) {
                    Some(bytes) if end <= ctx.offset => match compute_checksum(*algo, bytes) {
                        None => FieldStatus::Invalid("未注册校验和算法".into()),
                        Some(sum) if expected.as_u64() != Some(sum) => {
                            FieldStatus::ChecksumMismatch
                        }
                        Some(_)
                            if *algo == ChecksumKind::ExchangeSum8
                                && ctx.offset as usize + w != ctx.frame.len() =>
                        {
                            FieldStatus::Invalid("交易协议校验字段后存在多余字节".into())
                        }
                        Some(_) => FieldStatus::Ok,
                    },
                    _ => FieldStatus::Invalid(
                        format!("校验区间 [{start},{end}) 超出字段前的数据范围").into(),
                    ),
                };
                let (off, path) = (ctx.offset, ctx.path_of(name));
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value: expected,
                    offset: off,
                    length: w as u32,
                    endian: Some(*endian),
                    status,
                    raw: frame_slice(ctx.frame, off, w),
                    display: DisplayHint::Hex,
                    children: Vec::new(),
                });
                ctx.offset += w as u32;
            }
            Inst::Pad { len } | Inst::Skip { len } => {
                let l = *len as usize;
                if ctx.offset as usize + l > ctx.frame.len() {
                    record_truncated(ctx, "pad", ctx.offset, l);
                    return Err(truncated_failure(ctx));
                }
                ctx.offset += l as u32;
            }
            Inst::RepeatOpen {
                name,
                count,
                end_ip,
                elem_name,
            } => {
                let n = match count {
                    LengthSpec::Const(c) => Some(*c as u64),
                    LengthSpec::Field(s) => ctx.scalar(s),
                    LengthSpec::Prefix { width, endian } => {
                        let w = *width as usize;
                        let Some(prefix_raw) = take(ctx, w) else {
                            record_truncated(ctx, &format!("{name}_count"), ctx.offset, w);
                            return Err(truncated_failure(ctx));
                        };
                        let v = read_scalar_value(width_to_ft(*width), prefix_raw, *endian);
                        let count = v.as_u64().unwrap_or(0);
                        let (off, path) = (ctx.offset, ctx.path_of(&format!("{name}_count")));
                        ctx.fields.push(DecodedField {
                            name: SmolStr::from(format!("{name}_count").as_str()),
                            path,
                            value: v,
                            offset: off,
                            length: w as u32,
                            endian: Some(*endian),
                            status: FieldStatus::Ok,
                            raw: frame_slice(ctx.frame, off, w),
                            display: DisplayHint::Auto,
                            children: Vec::new(),
                        });
                        ctx.offset += w as u32;
                        Some(count)
                    }
                };
                let Some(n) = n else {
                    return Err(ParseFailure::new(
                        ParseStage::Field,
                        ctx.offset,
                        format!("{name} 计数来源不可用"),
                    ));
                };
                // 元素字段追加到共享 ctx.fields；循环后 drain 为 children
                let fields_start = ctx.fields.len();
                for i in 0..n {
                    ctx.path.push(format!("{name}[{i}]"));
                    let parent = std::mem::take(&mut ctx.scalars);
                    let before = ctx.offset;
                    run_range(insts, ctx, ip + 1, *end_ip, schema_enums)?;
                    ctx.path.pop();
                    ctx.scalars = parent;
                    if ctx.offset == before && i + 1 < n {
                        return Err(ParseFailure::new(
                            ParseStage::Field,
                            before,
                            format!("{name} 重复元素未消费字节"),
                        ));
                    }
                }
                let children: Vec<DecodedField> = ctx.fields.drain(fields_start..).collect();
                let (off, path) = (
                    children.first().map(|c| c.offset).unwrap_or(ctx.offset),
                    ctx.path_of(name),
                );
                ctx.fields.push(DecodedField {
                    name: SmolStr::from(name.as_str()),
                    path,
                    value: FieldValue::Null,
                    offset: off,
                    length: 0,
                    endian: None,
                    status: FieldStatus::Ok,
                    raw: Bytes::new(),
                    display: DisplayHint::Auto,
                    children,
                });
                let _ = elem_name;
                ip = *end_ip;
                continue;
            }
            Inst::RepeatEnd => {
                // 由 RepeatOpen 跳转处理；直接到达（无 Open 包裹）跳过
            }
            Inst::Cond { cond, else_ip } => {
                if !eval_cond(cond, ctx) {
                    ip = *else_ip;
                    continue;
                }
            }
            Inst::Jump { target } => {
                ip = *target;
                continue;
            }
            Inst::GroupOpen { name, field_name } => {
                ctx.scopes.push(GroupScope {
                    field: field_name.clone(),
                    name: name.clone(),
                    start: ctx.fields.len(),
                    offset: ctx.offset,
                    parent: std::mem::take(&mut ctx.scalars),
                });
                ctx.path.push(field_name.clone());
            }
            Inst::GroupClose => {
                if let Some(GroupScope {
                    field,
                    name: gname,
                    start,
                    offset,
                    mut parent,
                }) = ctx.scopes.pop()
                {
                    for (key, value) in std::mem::take(&mut ctx.scalars) {
                        parent.insert(format!("{field}.{key}"), value);
                    }
                    ctx.scalars = parent;
                    let children: Vec<DecodedField> = ctx.fields.drain(start..).collect();
                    ctx.path.pop();
                    if !children.is_empty() {
                        let length = ctx.offset - offset;
                        ctx.fields.push(DecodedField {
                            name: SmolStr::from(gname.as_str()),
                            path: ctx.path_of(&field),
                            value: FieldValue::Null,
                            offset,
                            length,
                            endian: None,
                            status: FieldStatus::Ok,
                            raw: frame_slice(ctx.frame, offset, length as usize),
                            display: DisplayHint::Auto,
                            children,
                        });
                    }
                }
            }
        }
        ip += 1;
    }
    Ok(())
}

struct GroupScope {
    field: String,
    name: String,
    start: usize,
    offset: u32,
    parent: BTreeMap<String, u64>,
}

struct Ctx<'a> {
    frame: &'a Bytes,
    offset: u32,
    scalars: BTreeMap<String, u64>,
    header: &'a BTreeMap<String, u64>,
    scopes: Vec<GroupScope>,
    steps: usize,
    fields: Vec<DecodedField>,
    path: Vec<String>,
    error: Option<(u32, String)>,
}

impl Ctx<'_> {
    fn scalar(&self, name: &str) -> Option<u64> {
        self.scalars
            .get(name)
            .or_else(|| self.header.get(name))
            .copied()
    }

    fn path_of(&self, leaf: &str) -> Vec<SmolStr> {
        let mut p: Vec<SmolStr> = self
            .path
            .iter()
            .map(|s| SmolStr::from(s.as_str()))
            .collect();
        p.push(SmolStr::from(leaf));
        p
    }
}

fn take<'a>(ctx: &Ctx<'a>, n: usize) -> Option<&'a [u8]> {
    let start = ctx.offset as usize;
    ctx.frame.get(start..start.checked_add(n)?)
}

fn frame_slice(frame: &Bytes, offset: u32, len: usize) -> Bytes {
    frame.slice(offset as usize..(offset as usize + len).min(frame.len()))
}

fn record_truncated(ctx: &mut Ctx, name: &str, offset: u32, needed: usize) {
    if ctx.error.is_none() {
        ctx.error = Some((
            offset,
            format!("字段 {name} 数据不足（需要 {needed} 字节）"),
        ));
    }
}

fn truncated_failure(ctx: &Ctx) -> ParseFailure {
    let (offset, msg) = ctx.error.clone().unwrap_or((ctx.offset, "数据不足".into()));
    ParseFailure::new(ParseStage::Field, offset, msg)
}

fn finish(ctx: Ctx) -> Result<FieldTree, ParseFailure> {
    if let Some((offset, msg)) = ctx.error {
        return Err(ParseFailure::new(ParseStage::Field, offset, msg));
    }
    Ok(FieldTree { fields: ctx.fields })
}

fn read_scalar_value(ft: packet_dsl::ScalarType, raw: &[u8], endian: Endian) -> FieldValue {
    match ft {
        packet_dsl::ScalarType::U8 => FieldValue::U8(raw[0]),
        packet_dsl::ScalarType::I8 => FieldValue::I8(raw[0] as i8),
        packet_dsl::ScalarType::U16 => {
            let a = [raw[0], raw[1]];
            FieldValue::U16(match endian {
                Endian::Big => u16::from_be_bytes(a),
                Endian::Little => u16::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::I16 => {
            let a = [raw[0], raw[1]];
            FieldValue::I16(match endian {
                Endian::Big => i16::from_be_bytes(a),
                Endian::Little => i16::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::U32 => {
            let a = [raw[0], raw[1], raw[2], raw[3]];
            FieldValue::U32(match endian {
                Endian::Big => u32::from_be_bytes(a),
                Endian::Little => u32::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::I32 => {
            let a = [raw[0], raw[1], raw[2], raw[3]];
            FieldValue::I32(match endian {
                Endian::Big => i32::from_be_bytes(a),
                Endian::Little => i32::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::U64 => {
            let mut a = [0u8; 8];
            a.copy_from_slice(raw);
            FieldValue::U64(match endian {
                Endian::Big => u64::from_be_bytes(a),
                Endian::Little => u64::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::I64 => {
            let mut a = [0u8; 8];
            a.copy_from_slice(raw);
            FieldValue::I64(match endian {
                Endian::Big => i64::from_be_bytes(a),
                Endian::Little => i64::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::F32 => {
            let a = [raw[0], raw[1], raw[2], raw[3]];
            FieldValue::F32(match endian {
                Endian::Big => f32::from_be_bytes(a),
                Endian::Little => f32::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::F64 => {
            let mut a = [0u8; 8];
            a.copy_from_slice(raw);
            FieldValue::F64(match endian {
                Endian::Big => f64::from_be_bytes(a),
                Endian::Little => f64::from_le_bytes(a),
            })
        }
        packet_dsl::ScalarType::Char => FieldValue::U8(raw[0]),
    }
}

fn width_to_ft(w: u8) -> packet_dsl::ScalarType {
    match w {
        1 => packet_dsl::ScalarType::U8,
        2 => packet_dsl::ScalarType::U16,
        4 => packet_dsl::ScalarType::U32,
        _ => packet_dsl::ScalarType::U64,
    }
}

fn strip_pad(raw: &[u8], pad: Option<PadSpec>) -> String {
    let s = String::from_utf8_lossy(raw);
    match pad {
        Some(PadSpec::Right(ch)) => s.trim_end_matches(ch).to_string(),
        Some(PadSpec::Left(ch)) => s.trim_start_matches(ch).to_string(),
        None => s.to_string(),
    }
}

fn check_constraint(c: &Option<ConstraintExpr>, value: &FieldValue) -> FieldStatus {
    let Some(c) = c else {
        return FieldStatus::Ok;
    };
    let Some(v) = value.as_u64() else {
        return FieldStatus::Ok;
    };
    match c {
        ConstraintExpr::Range { lo, hi } => {
            if v >= *lo && v <= *hi {
                FieldStatus::Ok
            } else {
                FieldStatus::Invalid(SmolStr::from(format!("值 {v} 超出范围 [{lo}, {hi}]")))
            }
        }
        ConstraintExpr::OneOf(list) => {
            if list.contains(&v) {
                FieldStatus::Ok
            } else {
                FieldStatus::Invalid(SmolStr::from(format!("值 {v} 不在枚举集合")))
            }
        }
    }
}

/// 条件求值（when）。
fn eval_cond(cond: &CondExpr, ctx: &Ctx) -> bool {
    match cond {
        CondExpr::Cmp { lhs, op, rhs } => {
            let (Some(l), Some(r)) = (eval_int(lhs, ctx), eval_int(rhs, ctx)) else {
                return false;
            };
            match op {
                CondOp::Eq => l == r,
                CondOp::Ne => l != r,
                CondOp::Gt => l > r,
                CondOp::Ge => l >= r,
                CondOp::Lt => l < r,
                CondOp::Le => l <= r,
            }
        }
        CondExpr::And(a, b) => eval_cond(a, ctx) && eval_cond(b, ctx),
        CondExpr::Or(a, b) => eval_cond(a, ctx) || eval_cond(b, ctx),
        CondExpr::Not(a) => !eval_cond(a, ctx),
    }
}

fn eval_int(e: &IntExpr, ctx: &Ctx) -> Option<u64> {
    match e {
        IntExpr::Const(n) => Some(*n),
        IntExpr::Field(name) => ctx.scalar(name),
        IntExpr::Remaining => {
            Some(u64::try_from(ctx.frame.len().saturating_sub(ctx.offset as usize)).unwrap_or(0))
        }
        IntExpr::Add(a, b) => Some(eval_int(a, ctx)?.saturating_add(eval_int(b, ctx)?)),
        IntExpr::Mul(a, k) => Some(eval_int(a, ctx)?.saturating_mul(*k)),
    }
}

/// 校验和计算。
fn compute_checksum(kind: ChecksumKind, data: &[u8]) -> Option<u64> {
    Some(match kind {
        ChecksumKind::ExchangeSum8 => u64::from(data.iter().copied().fold(0u8, u8::wrapping_add)),
        ChecksumKind::Unsupported => return None,
        ChecksumKind::Xor => data.iter().fold(0u8, |acc, b| acc ^ b) as u64,
        ChecksumKind::Add => {
            data.iter()
                .fold(0u64, |acc, b| acc.wrapping_add(u64::from(*b)))
                & 0xFFFF
        }
        ChecksumKind::Crc16 => crc16_reflect(data),
        ChecksumKind::Crc32 => crc32(data) as u64,
    })
}

/// CRC-16/IBM（反射，poly 0xA001，init 0）。
fn crc16_reflect(data: &[u8]) -> u64 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xA001;
            } else {
                crc >>= 1;
            }
        }
    }
    u64::from(crc)
}

/// CRC-32（ISO-HDLC，反射）。
fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            if crc & 1 != 0 {
                crc = (crc >> 1) ^ 0xEDB8_8320;
            } else {
                crc >>= 1;
            }
        }
    }
    !crc
}
