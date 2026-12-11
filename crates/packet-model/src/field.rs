//! 字段模型：解析出的每个字段都携带偏移、长度与原始字节引用。

use bytes::Bytes;
use smol_str::SmolStr;

/// 字节序。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Endian {
    Big,
    Little,
}

impl std::fmt::Display for Endian {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Big => "big-endian",
            Self::Little => "little-endian",
        })
    }
}

/// 字段值（与 Schema 字段类型对应）。
///
/// 刻意区分「字段值」与 [`DecodedField::raw`] 的原始字节：
/// 值是解释结果，raw 是字节区间本身 —— Hex 联动以 raw 的 offset/length 为准。
#[derive(Debug, Clone, PartialEq)]
pub enum FieldValue {
    U8(u8),
    U16(u16),
    U32(u32),
    U64(u64),
    I8(i8),
    I16(i16),
    I32(i32),
    I64(i64),
    F32(f32),
    F64(f64),
    Str(String),
    Raw(Bytes),
    Bool(bool),
    /// 枚举值：携带枚举类型名、变体名与原始值。
    Enum {
        type_name: SmolStr,
        variant: SmolStr,
        raw: Box<FieldValue>,
    },
    /// optional / 缺失字段。
    Null,
}

impl FieldValue {
    /// 数值字段的 `u64` 视图（过滤表达式比较用；负数返回 `None`）。
    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Self::U8(v) => Some(u64::from(*v)),
            Self::U16(v) => Some(u64::from(*v)),
            Self::U32(v) => Some(u64::from(*v)),
            Self::U64(v) => Some(*v),
            Self::I8(v) => u8::try_from(*v).ok().map(u64::from),
            Self::I16(v) => u16::try_from(*v).ok().map(u64::from),
            Self::I32(v) => u32::try_from(*v).ok().map(u64::from),
            Self::I64(v) => u64::try_from(*v).ok(),
            Self::Enum { raw, .. } => raw.as_u64(),
            _ => None,
        }
    }

    /// 字符串视图（过滤表达式与 Info 列用）。
    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::Str(s) => Some(s.as_str()),
            _ => None,
        }
    }

    /// 类型名（GUI 展示用，如 `u16` / `string` / `enum Side`）。
    pub fn type_name(&self) -> &str {
        match self {
            Self::U8(_) => "u8",
            Self::U16(_) => "u16",
            Self::U32(_) => "u32",
            Self::U64(_) => "u64",
            Self::I8(_) => "i8",
            Self::I16(_) => "i16",
            Self::I32(_) => "i32",
            Self::I64(_) => "i64",
            Self::F32(_) => "f32",
            Self::F64(_) => "f64",
            Self::Str(_) => "string",
            Self::Raw(_) => "raw",
            Self::Bool(_) => "bool",
            Self::Enum { .. } => "enum",
            Self::Null => "null",
        }
    }
}

/// 字段级解析状态（不中断整体解析，尽力而为）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FieldStatus {
    /// 正常。
    Ok,
    /// 数据不足，字段被截断。
    Truncated,
    /// 字段值违反 Schema 约束（range/enum 校验等）。
    Invalid(SmolStr),
    /// 校验和不匹配。
    ChecksumMismatch,
}

/// 字段展示格式提示（GUI 按此渲染值）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayHint {
    /// 按类型默认格式。
    Auto,
    /// 十六进制。
    Hex,
    /// ASCII。
    Ascii,
    /// 定点小数（价格等），如 `Scaled { decimals: 4 }` 表示 N13(4)。
    Scaled { decimals: u8 },
}

/// 解析出的字段（字段树节点）。
///
/// `offset` / `length` 相对消息起点，是 Hex 高亮与反向定位的依据；
/// `raw` 为消息字节在 `[offset, offset+length)` 上的零拷贝切片。
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedField {
    /// 叶子名（如 `msg_type`）。
    pub name: SmolStr,
    /// 完整点分路径（含叶子名），如 `["Body", "NewOrder", "Price"]`。
    pub path: Vec<SmolStr>,
    pub value: FieldValue,
    pub offset: u32,
    pub length: u32,
    pub endian: Option<Endian>,
    pub status: FieldStatus,
    pub raw: Bytes,
    pub display: DisplayHint,
    /// 嵌套对象 / 数组元素的子字段。
    pub children: Vec<DecodedField>,
}

impl DecodedField {
    /// 偏移+长度是否落在帧的有效范围内（属性测试的守卫条件之一）。
    pub fn is_in_bounds(&self, frame_len: u32) -> bool {
        u64::from(self.offset) + u64::from(self.length) <= u64::from(frame_len)
    }

    /// 点分路径（`field.Body.NewOrder.Price`），过滤表达式与搜索用。
    pub fn qualified_path(&self) -> String {
        self.path
            .iter()
            .map(|s| s.as_str())
            .collect::<Vec<_>>()
            .join(".")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf(name: &str, offset: u32, length: u32) -> DecodedField {
        DecodedField {
            name: SmolStr::from(name),
            path: vec![SmolStr::from("Body"), SmolStr::from(name)],
            value: FieldValue::U16(0x1001),
            offset,
            length,
            endian: Some(Endian::Big),
            status: FieldStatus::Ok,
            raw: Bytes::from_static(&[0x10, 0x01]),
            display: DisplayHint::Auto,
            children: Vec::new(),
        }
    }

    #[test]
    fn bounds_check_rejects_overflowing_fields() {
        let f = leaf("msg_type", 10, 2);
        assert!(f.is_in_bounds(12));
        assert!(!f.is_in_bounds(11));
        // u32 加法不回绕：u32::MAX 附近仍安全
        let edge = DecodedField {
            offset: u32::MAX - 1,
            length: 4,
            ..leaf("x", 0, 0)
        };
        assert!(!edge.is_in_bounds(u32::MAX));
    }

    #[test]
    fn qualified_path_joins_dots() {
        assert_eq!(leaf("Price", 4, 8).qualified_path(), "Body.Price");
    }

    #[test]
    fn numeric_view_of_values() {
        assert_eq!(FieldValue::U16(0x1001).as_u64(), Some(0x1001));
        assert_eq!(FieldValue::I16(-1).as_u64(), None);
        assert_eq!(FieldValue::I16(1).as_u64(), Some(1));
        assert_eq!(FieldValue::Str("600000".into()).as_u64(), None);
        assert_eq!(FieldValue::Str("600000".into()).as_str(), Some("600000"));
        assert_eq!(FieldValue::U8(1).type_name(), "u8");
    }
}
