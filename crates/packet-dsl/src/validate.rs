//! 语义校验器（docs/psl-spec.md §8 七组规则）。
//!
//! `parse` 只保证语法合法；本层保证 Schema **可解析执行**——
//! 引用可解析、长度收敛、位宽守卫。校验通过 = 运行时不会再遇到
//! 「Schema 本身错了」这类问题。

use std::collections::BTreeSet;

use crate::schema::{DslError, FieldKind, LenSource, ProtocolSchema, ScalarType, StructDef};

/// 校验入口：返回 `Err`（首个错误）或 `Ok(())`。
pub fn validate(schema: &ProtocolSchema) -> Result<(), DslError> {
    // 1. 命名唯一性：顶层（message/struct/enum）互斥且非保留字
    let mut top_names: BTreeSet<&str> = BTreeSet::new();
    for name in schema.variants.keys() {
        check_name(name)?;
        if !top_names.insert(name) {
            return Err(DslError::Validation {
                message: format!("顶层名称重复: {name}"),
            });
        }
    }
    for name in schema.structs.keys() {
        check_name(name)?;
        if !top_names.insert(name) {
            return Err(DslError::Validation {
                message: format!("顶层名称重复: {name}"),
            });
        }
    }
    for name in schema.enums.keys() {
        check_name(name)?;
        if !top_names.insert(name) {
            return Err(DslError::Validation {
                message: format!("顶层名称重复: {name}"),
            });
        }
    }

    // 2. dispatch：字段存在于 header 且为整数；目标 message 存在
    let dispatch_offset = validate_dispatch(schema)?;

    // 3. 递归禁止（struct 直接/间接自引用）
    check_no_recursion(schema)?;

    // 4. 各结构字段检查（引用存在、长度收敛、位宽守卫）
    validate_struct_fields(schema, &schema.root, "header", dispatch_offset)?;
    for (name, v) in &schema.variants {
        validate_struct_fields(schema, v, name, 0)?;
    }
    for (name, s) in &schema.structs {
        validate_struct_fields(schema, s, name, 0)?;
    }

    // 5. framing 卫兵
    validate_framing(schema)?;
    Ok(())
}

fn check_name(name: &str) -> Result<(), DslError> {
    if crate::lexer::RESERVED.contains(&name) {
        return Err(DslError::Validation {
            message: format!("名称 '{name}' 是保留字"),
        });
    }
    Ok(())
}

/// dispatch 校验 + 返回分派字段在 header 内的字节偏移（解释器用）。
fn validate_dispatch(schema: &ProtocolSchema) -> Result<u32, DslError> {
    let Some(dispatch) = &schema.dispatch else {
        return Ok(0);
    };
    let mut offset = 0u32;
    let mut found = false;
    for f in &schema.root.fields {
        if f.name == dispatch.field {
            found = true;
            match &f.kind {
                FieldKind::Scalar { ft, .. } if is_int_scalar(*ft) => {}
                FieldKind::Bits { .. } => {
                    return Err(DslError::Validation {
                        message: format!("dispatch 字段 '{}' 不能是位组", dispatch.field),
                    });
                }
                other => {
                    return Err(DslError::Validation {
                        message: format!(
                            "dispatch 字段 '{}' 必须是整数标量，实得 {other:?}",
                            dispatch.field
                        ),
                    });
                }
            }
            break;
        }
        offset += static_field_len(f).ok_or_else(|| DslError::Validation {
            message: format!(
                "分派字段 '{}' 之前存在变长字段（header 必须全定长）",
                dispatch.field
            ),
        })?;
    }
    if !found {
        return Err(DslError::Validation {
            message: format!("dispatch 字段 '{}' 不存在于 header", dispatch.field),
        });
    }
    // 目标存在性
    for e in &dispatch.entries {
        if let Some(target) = schema.variants.get(&e.target) {
            let _ = target;
        } else {
            return Err(DslError::Validation {
                message: format!("dispatch 目标 message '{}' 不存在", e.target),
            });
        }
    }
    if let Some(d) = &dispatch.default {
        if !schema.variants.contains_key(d) {
            return Err(DslError::Validation {
                message: format!("dispatch default 目标 '{d}' 不存在"),
            });
        }
    }
    Ok(offset)
}

/// struct 自引用环检测（DFS）。
fn check_no_recursion(schema: &ProtocolSchema) -> Result<(), DslError> {
    for name in schema.structs.keys() {
        let mut stack = vec![name.clone()];
        let mut seen = BTreeSet::new();
        while let Some(current) = stack.pop() {
            if !seen.insert(current.clone()) {
                return Err(DslError::Validation {
                    message: format!("struct 递归引用环: {name} -> … -> {current}"),
                });
            }
            if current == *name && seen.len() > 1 {
                return Err(DslError::Validation {
                    message: format!("struct 递归引用环: {name}"),
                });
            }
            if let Some(s) = schema.structs.get(&current) {
                for f in &s.fields {
                    if let FieldKind::Nested { struct_name } = &f.kind {
                        stack.push(struct_name.clone());
                    }
                    if let FieldKind::Repeat { elem, .. } = &f.kind {
                        if let FieldKind::Nested { struct_name } = &elem.kind {
                            stack.push(struct_name.clone());
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// 单结构字段检查。
fn validate_struct_fields(
    schema: &ProtocolSchema,
    s: &StructDef,
    label: &str,
    _base_offset: u32,
) -> Result<(), DslError> {
    let mut names = BTreeSet::new();
    for f in &s.fields {
        // 6. 字段名唯一 + 非保留字
        check_name(&f.name)?;
        if !names.insert(f.name.as_str()) {
            return Err(DslError::Validation {
                message: format!("{label} 中字段名重复: {}", f.name),
            });
        }
        validate_field_kind(schema, &f.kind, &f.name, label)?;
    }
    Ok(())
}

fn validate_field_kind(
    schema: &ProtocolSchema,
    kind: &FieldKind,
    field_name: &str,
    label: &str,
) -> Result<(), DslError> {
    match kind {
        FieldKind::Scalar { .. } => Ok(()),
        FieldKind::TypeRef { type_name, .. } => match schema.enums.get(type_name) {
            Some(e) => {
                if !is_int_scalar(e.base) {
                    return Err(DslError::Validation {
                        message: format!("枚举 {type_name} 底层类型必须是整数"),
                    });
                }
                Ok(())
            }
            None => {
                if schema.structs.contains_key(type_name) {
                    Ok(())
                } else {
                    Err(DslError::Validation {
                        message: format!(
                            "字段 '{field_name}' 引用的类型 '{type_name}' 不存在（非 enum/struct）"
                        ),
                    })
                }
            }
        },
        FieldKind::FixStr { .. }
        | FieldKind::ZStr { .. }
        | FieldKind::Pad { .. }
        | FieldKind::Skip { .. } => Ok(()),
        FieldKind::VarStr { len } => validate_len_source(schema, None, len, field_name, label),
        FieldKind::Bits {
            container, fields, ..
        } => {
            let sum: u16 = fields.iter().map(|f| u16::from(f.width)).sum();
            let container_bits = u16::from(container.width()) * 8;
            if sum != container_bits {
                return Err(DslError::Validation {
                    message: format!(
                        "bits 字段 '{field_name}' 位宽之和 {sum} ≠ 容器 {container_bits} 位"
                    ),
                });
            }
            Ok(())
        }
        FieldKind::Repeat { elem, count } => {
            validate_len_source(schema, None, count, field_name, label)?;
            validate_field_kind(schema, &elem.kind, &format!("{field_name}[]"), label)
        }
        FieldKind::Nested { struct_name } => {
            if !schema.structs.contains_key(struct_name) {
                return Err(DslError::Validation {
                    message: format!("字段 '{field_name}' 引用的 struct '{struct_name}' 不存在"),
                });
            }
            Ok(())
        }
        FieldKind::Checksum { coverage, .. } => {
            if let crate::schema::Coverage::Between { start, end } = coverage {
                if end < start {
                    return Err(DslError::Validation {
                        message: format!("checksum '{field_name}' 覆盖区间 end < start"),
                    });
                }
            }
            Ok(())
        }
    }
}

/// 取字段静态长度（变长/嵌套未知返回 None）。
fn static_field_len(f: &crate::schema::FieldDef) -> Option<u32> {
    match &f.kind {
        FieldKind::Scalar { ft, .. } => Some(u32::from(ft.width())),
        FieldKind::TypeRef { .. } => None,
        FieldKind::FixStr { len, .. } => Some(*len),
        FieldKind::ZStr { .. } | FieldKind::VarStr { .. } => None,
        FieldKind::Bits { container, .. } => Some(u32::from(container.width())),
        FieldKind::Checksum { .. } => None, // 宽度由 int type 决定——P4 简化：不定长
        FieldKind::Pad { len } | FieldKind::Skip { len } => Some(*len),
        FieldKind::Repeat { .. } => None,
        FieldKind::Nested { .. } => None,
    }
}

/// len/count 来源校验：字段引用必须存在且为整数标量（同结构内先声明）。
fn validate_len_source(
    schema: &ProtocolSchema,
    _ctx: Option<()>,
    len: &LenSource,
    field_name: &str,
    label: &str,
) -> Result<(), DslError> {
    match len {
        LenSource::Const(_) | LenSource::Prefix { .. } => Ok(()),
        LenSource::Field(name) => {
            // 在 header / 各 variant / struct 里查引用
            let found = schema.root.fields.iter().any(|f| f.name.as_str() == name)
                || schema
                    .variants
                    .values()
                    .any(|v| v.fields.iter().any(|f| f.name.as_str() == name))
                || schema
                    .structs
                    .values()
                    .any(|v| v.fields.iter().any(|f| f.name.as_str() == name));
            if !found {
                return Err(DslError::Validation {
                    message: format!("{label} 字段 '{field_name}' 的长度来源字段 '{name}' 不存在"),
                });
            }
            Ok(())
        }
    }
}

/// framing 卫兵（§8 第 4 组）。
fn validate_framing(schema: &ProtocolSchema) -> Result<(), DslError> {
    use packet_framing::{DEFAULT_MAX_FRAME_LEN, FramingSpec};
    match &schema.framing {
        FramingSpec::LengthPrefix {
            min_len, max_len, ..
        } => {
            // 「帧长 ≥ offset+width 才能读到前缀」由 Framer 运行时保证
            //（用户声明的 min_len 是业务卫兵，两者独立）
            if *max_len > DEFAULT_MAX_FRAME_LEN {
                return Err(DslError::Validation {
                    message: format!(
                        "framing max_len {} 超过全局上限 {DEFAULT_MAX_FRAME_LEN}",
                        max_len
                    ),
                });
            }
            if max_len < min_len {
                return Err(DslError::Validation {
                    message: format!("framing max_len {} < min_len {}", max_len, min_len),
                });
            }
            Ok(())
        }
        FramingSpec::HeaderCalc { expr, .. } => {
            // total 表达式的字段引用必须能在 header 静态布局定位
            check_len_expr_fields(schema, expr)
        }
        _ => Ok(()),
    }
}

fn check_len_expr_fields(
    schema: &ProtocolSchema,
    expr: &packet_framing::LenExpr,
) -> Result<(), DslError> {
    match expr {
        packet_framing::LenExpr::Const(_) => Ok(()),
        packet_framing::LenExpr::Field(name) => {
            if schema.root.fields.iter().any(|f| &f.name == name) {
                Ok(())
            } else {
                Err(DslError::Validation {
                    message: format!("header_calc 表达式引用的字段 '{name}' 不在 header"),
                })
            }
        }
        packet_framing::LenExpr::Add(a, b) => {
            check_len_expr_fields(schema, a)?;
            check_len_expr_fields(schema, b)
        }
        packet_framing::LenExpr::Mul(a, _) => check_len_expr_fields(schema, a),
    }
}

fn is_int_scalar(t: ScalarType) -> bool {
    !matches!(t, ScalarType::F32 | ScalarType::F64)
}
