//! 语义校验器（docs/psl-spec.md §8 七组规则）。
//!
//! `parse` 只保证语法合法；本层保证 Schema **可解析执行**——
//! 引用可解析、长度收敛、位宽守卫。校验通过 = 运行时不会再遇到
//! 「Schema 本身错了」这类问题。

use crate::schema::{
    ChecksumAlgo, CondExpr, Coverage, DslError, FieldDef, FieldKind, IntExpr, LenSource,
    ProtocolSchema, ScalarType, StructDef, Transport,
};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type Locations = BTreeMap<(String, usize), (u32, u32)>;

/// 校验入口：返回 `Err`（首个错误）或 `Ok(())`。
pub fn validate(schema: &ProtocolSchema) -> Result<(), DslError> {
    validate_with_locations(schema, &Locations::new())
}

pub(crate) fn validate_with_locations(
    schema: &ProtocolSchema,
    locations: &Locations,
) -> Result<(), DslError> {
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
    validate_dispatch(schema)?;

    // 3. 递归禁止（struct 直接/间接自引用）
    check_no_recursion(schema)?;

    // 4. 各结构字段检查（引用存在、长度收敛、位宽守卫）
    validate_struct_fields(schema, &schema.root, "header", locations)?;
    for (name, v) in &schema.variants {
        validate_struct_fields(schema, v, name, locations)?;
    }
    for (name, s) in &schema.structs {
        validate_struct_fields(schema, s, name, locations)?;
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

/// 校验分派字段之前的布局能否静态定位。
fn validate_dispatch(schema: &ProtocolSchema) -> Result<(), DslError> {
    let Some(dispatch) = &schema.dispatch else {
        return Ok(());
    };
    let mut offset = 0u32;
    let mut found = false;
    for f in &schema.root.fields {
        if f.name == dispatch.field {
            if f.when.is_some() {
                return invalid(format!("dispatch 字段 {} 必须无条件存在", f.name));
            }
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
        offset = offset
            .checked_add(
                static_field_len(schema, f).ok_or_else(|| DslError::Validation {
                    message: format!(
                        "分派字段 '{}' 之前存在变长字段（header 必须全定长）",
                        dispatch.field
                    ),
                })?,
            )
            .ok_or_else(|| DslError::Validation {
                message: "header 偏移溢出".into(),
            })?;
    }
    if !found {
        return Err(DslError::Validation {
            message: format!("dispatch 字段 '{}' 不存在于 header", dispatch.field),
        });
    }
    // 目标存在性
    for e in &dispatch.entries {
        if !schema.variants.contains_key(&e.target) {
            return Err(DslError::Validation {
                message: format!("dispatch 目标 message '{}' 不存在", e.target),
            });
        }
    }
    if let Some(d) = &dispatch.default
        && !schema.variants.contains_key(d)
    {
        return Err(DslError::Validation {
            message: format!("dispatch default 目标 '{d}' 不存在"),
        });
    }
    Ok(())
}

fn invalid<T>(message: String) -> Result<T, DslError> {
    Err(DslError::Validation { message })
}

fn child_struct<'a>(schema: &'a ProtocolSchema, kind: &FieldKind) -> Option<&'a StructDef> {
    match kind {
        FieldKind::Nested { struct_name: name }
        | FieldKind::TypeRef {
            type_name: name, ..
        } => schema.structs.get(name),
        _ => None,
    }
}

/// 只有当前 DFS 路径上的重入才是环，已完成的子结构可以多次引用。
fn check_no_recursion(schema: &ProtocolSchema) -> Result<(), DslError> {
    let mut active = BTreeSet::new();
    let mut done = BTreeSet::new();
    for root in schema.structs.values() {
        let mut stack = vec![(root, false)];
        while let Some((s, leaving)) = stack.pop() {
            if leaving {
                active.remove(&s.name);
                done.insert(&s.name);
                continue;
            }
            if done.contains(&s.name) {
                continue;
            }
            if !active.insert(&s.name) {
                return invalid(format!(
                    "struct 递归引用环: {} -> … -> {}",
                    root.name, s.name
                ));
            }
            stack.push((s, true));
            for f in &s.fields {
                let mut kind = &f.kind;
                while let FieldKind::Repeat { elem, .. } = kind {
                    kind = &elem.kind;
                }
                if let Some(child) = child_struct(schema, kind) {
                    stack.push((child, false));
                }
            }
        }
    }
    Ok(())
}

fn validate_struct_fields(
    schema: &ProtocolSchema,
    s: &StructDef,
    label: &str,
    locations: &Locations,
) -> Result<(), DslError> {
    let mut names = BTreeSet::new();
    for (index, f) in s.fields.iter().enumerate() {
        let check = |reference: &str| {
            let mut parts = reference.split('.').peekable();
            let first = parts.next().unwrap_or_default();
            let mut field = s.fields[..index]
                .iter()
                .find(|v| v.name == first)
                .or_else(|| {
                    if label == "header" {
                        None
                    } else {
                        schema.root.fields.iter().find(|v| v.name == first)
                    }
                });
            while let Some(part) = parts.next() {
                let Some(parent) = field else { break };
                if let FieldKind::Bits { fields, .. } = &parent.kind {
                    if parts.peek().is_none() && fields.iter().any(|b| b.name == part) {
                        return Ok(());
                    }
                    field = None;
                    break;
                }
                field = child_struct(schema, &parent.kind)
                    .and_then(|child| child.fields.iter().find(|v| v.name == part));
            }
            if field.is_some_and(|v| integer_field(schema, v).is_some()) {
                Ok(())
            } else {
                invalid(format!(
                    "引用 '{reference}' 必须指向已声明的整数、枚举或位字段"
                ))
            }
        };
        let result = (|| {
            check_name(&f.name)?;
            if !names.insert(f.name.as_str()) {
                return invalid(format!("字段名重复: {}", f.name));
            }
            if let Some(cond) = &f.when {
                check_condition(cond, &check)?;
            }
            validate_field_kind(schema, &f.kind, &f.name, &check)
        })();
        if let Err(DslError::Validation { message }) = &result {
            let location = locations
                .get(&(label.to_owned(), index))
                .map(|(line, col)| format!("{line}:{col} "))
                .unwrap_or_default();
            return invalid(format!("{location}{label}.{} {message}", f.name));
        }
        result?;
    }
    Ok(())
}

type CheckRef<'a> = dyn Fn(&str) -> Result<(), DslError> + 'a;

fn check_condition(cond: &CondExpr, check: &CheckRef<'_>) -> Result<(), DslError> {
    fn int(expr: &IntExpr, check: &CheckRef<'_>) -> Result<(), DslError> {
        match expr {
            IntExpr::Const(_) | IntExpr::Remaining => Ok(()),
            IntExpr::Field(name) => check(name),
            IntExpr::Add(a, b) => {
                int(a, check)?;
                int(b, check)
            }
            IntExpr::Mul(a, _) => int(a, check),
        }
    }
    match cond {
        CondExpr::Cmp { lhs, rhs, .. } => {
            int(lhs, check)?;
            int(rhs, check)
        }
        CondExpr::And(a, b) | CondExpr::Or(a, b) => {
            check_condition(a, check)?;
            check_condition(b, check)
        }
        CondExpr::Not(a) => check_condition(a, check),
    }
}

fn validate_field_kind(
    schema: &ProtocolSchema,
    kind: &FieldKind,
    field_name: &str,
    check: &CheckRef<'_>,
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
        FieldKind::VarStr { len } => validate_len_source(len, check),
        FieldKind::Bits {
            container, fields, ..
        } => {
            if !is_int_scalar(*container) {
                return invalid(format!("位组 {field_name} 需要整数容器"));
            }
            let mut names = BTreeSet::new();
            if fields
                .iter()
                .any(|b| b.width == 0 || !names.insert(&b.name))
            {
                return invalid(format!("位字段 {field_name} 位宽为零或名称重复"));
            }
            let sum: usize = fields.iter().map(|f| usize::from(f.width)).sum();
            let container_bits = usize::from(container.width()) * 8;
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
            validate_len_source(count, check)?;
            validate_field_kind(schema, &elem.kind, &format!("{field_name}[]"), check)
        }
        FieldKind::Nested { struct_name } => {
            if !schema.structs.contains_key(struct_name) {
                return Err(DslError::Validation {
                    message: format!("字段 '{field_name}' 引用的 struct '{struct_name}' 不存在"),
                });
            }
            Ok(())
        }
        FieldKind::Checksum {
            storage,
            algo,
            coverage,
        } => {
            if *algo == ChecksumAlgo::ExchangeSum8
                && (*storage != ScalarType::U32
                    || *coverage != Coverage::All
                    || schema.default_endian != packet_model::Endian::Big)
            {
                return invalid(format!(
                    "checksum '{field_name}' 交易协议要求大端 u32 并覆盖整个头部和消息体"
                ));
            }
            if let ChecksumAlgo::Custom(name) = algo {
                return invalid(format!("checksum '{field_name}' 未注册算法 {name}"));
            }
            if let Coverage::Between { start, end } = coverage
                && end < start
            {
                return Err(DslError::Validation {
                    message: format!("checksum '{field_name}' 覆盖区间 end < start"),
                });
            }
            Ok(())
        }
    }
}

/// 取字段静态长度（变长/嵌套未知返回 None）。
pub fn static_field_len(schema: &ProtocolSchema, f: &FieldDef) -> Option<u32> {
    if f.when.is_some() {
        return None;
    }
    match &f.kind {
        FieldKind::Scalar { ft, .. } => Some(u32::from(ft.width())),
        FieldKind::TypeRef { type_name, .. } => {
            Some(u32::from(schema.enums.get(type_name)?.base.width()))
        }
        FieldKind::FixStr { len, .. } => Some(*len),
        FieldKind::ZStr { .. } | FieldKind::VarStr { .. } => None,
        FieldKind::Bits { container, .. } => Some(u32::from(container.width())),
        FieldKind::Checksum { storage, .. } => Some(u32::from(storage.width())),
        FieldKind::Pad { len } | FieldKind::Skip { len } => Some(*len),
        FieldKind::Repeat { .. } => None,
        FieldKind::Nested { .. } => None,
    }
}

/// 供引用校验和静态头部取值共用。
pub fn integer_field(
    schema: &ProtocolSchema,
    f: &FieldDef,
) -> Option<(ScalarType, packet_model::Endian)> {
    let (ft, endian) = match &f.kind {
        FieldKind::Scalar { ft, endian } => (*ft, *endian),
        FieldKind::TypeRef { type_name, endian } => (schema.enums.get(type_name)?.base, *endian),
        _ => return None,
    };
    is_int_scalar(ft).then_some((ft, endian.unwrap_or(schema.default_endian)))
}

fn validate_len_source(len: &LenSource, check: &CheckRef<'_>) -> Result<(), DslError> {
    if let LenSource::Field(name) = len {
        check(name)?;
    }
    Ok(())
}

fn validate_framing(schema: &ProtocolSchema) -> Result<(), DslError> {
    use packet_framing::{DEFAULT_MAX_FRAME_LEN, FramingSpec};
    if let Some(max) = schema.framing.max_frame_len()
        && (max == 0 || max > DEFAULT_MAX_FRAME_LEN)
    {
        return invalid(format!(
            "framing max_len {max} 必须在 1..={DEFAULT_MAX_FRAME_LEN}"
        ));
    }
    if (schema.transport == Transport::Udp) != matches!(schema.framing, FramingSpec::PerDatagram) {
        return invalid("UDP 需要 per_datagram，TCP 需要流式 framing".into());
    }
    match &schema.framing {
        FramingSpec::LengthPrefix {
            offset,
            len_bytes,
            min_len,
            max_len,
            ..
        } if max_len < min_len
            || offset
                .checked_add(u32::from(len_bytes.bytes()))
                .is_none_or(|n| n > *max_len) =>
        {
            invalid("framing max_len 小于最小帧长或前缀末端".into())
        }
        FramingSpec::Delimiter {
            pattern, max_len, ..
        } if pattern.is_empty() || pattern.len() > *max_len as usize => {
            invalid("delimiter 长度须在 1..=max_len".into())
        }
        FramingSpec::HeaderCalc {
            header_len,
            expr,
            max_len,
        } => {
            let size = schema
                .root
                .fields
                .iter()
                .try_fold(0u32, |off, f| off.checked_add(static_field_len(schema, f)?));
            if *header_len == 0 || header_len > max_len || size != Some(*header_len) {
                return invalid(format!(
                    "header_calc 需要定长 header，布局与 header_len {header_len} 不符"
                ));
            }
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
            if schema
                .root
                .fields
                .iter()
                .any(|f| &f.name == name && integer_field(schema, f).is_some())
            {
                Ok(())
            } else {
                Err(DslError::Validation {
                    message: format!("header_calc 表达式引用的字段 '{name}' 不是 header 整数字段"),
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
