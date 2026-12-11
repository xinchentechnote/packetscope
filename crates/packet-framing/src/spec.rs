//! Framing 规格（Schema 编译产物 → Framer 工厂的输入）。

use bytes::Bytes;
use packet_model::Endian;
use smol_str::SmolStr;

/// 帧长硬上限（所有 framer 的公共防御：杜绝「长度字段谎报 4GiB」式的内存攻击）。
pub const DEFAULT_MAX_FRAME_LEN: u32 = 16 * 1024 * 1024;

/// 框定方式声明。
#[derive(Debug, Clone, PartialEq)]
pub enum FramingSpec {
    /// 1. 固定长度报文。
    Fixed { len: u32 },
    /// 2. 长度前缀报文（含「根据消息头字段计算完整长度」的典型形态）。
    LengthPrefix {
        /// 前缀在帧内的字节偏移。
        offset: u32,
        /// 前缀宽度。
        len_bytes: LenWidth,
        /// 前缀字节序（缺省用协议级字节序）。
        endian: Endian,
        /// 前缀值是否含前缀自身及头部。
        includes_header: bool,
        /// 合法最小帧长（短于此判为坏帧，进入重同步）。
        min_len: u32,
        /// 最大帧长卫兵。
        max_len: u32,
    },
    /// 3. 分隔符报文（尾部定界，如 `\r\n` / SOH）。
    Delimiter {
        pattern: Bytes,
        /// 分隔符是否保留在消息内。
        keep: bool,
        max_len: u32,
    },
    /// 4. 固定头部 + 表达式计算总长（`total = header + f(k1)*k2 ...`）。
    HeaderCalc {
        header_len: u32,
        expr: LenExpr,
        max_len: u32,
    },
    /// 5. 自定义 Framing（Rust 实现注册表 ID，插件位）。
    Custom { impl_id: SmolStr },
    /// 6. UDP：每个数据报即一条消息。
    PerDatagram,
}

impl FramingSpec {
    /// 便捷构造：长度前缀（含默认 max/min 卫兵）。
    pub fn length_prefix(
        offset: u32,
        len_bytes: LenWidth,
        endian: Endian,
        includes_header: bool,
    ) -> Self {
        Self::LengthPrefix {
            offset,
            len_bytes,
            endian,
            includes_header,
            min_len: 1,
            max_len: DEFAULT_MAX_FRAME_LEN,
        }
    }

    /// 该规格的最大帧长（`None` 表示定界方式本身受限，如 PerDatagram）。
    pub fn max_frame_len(&self) -> Option<u32> {
        match self {
            Self::Fixed { len } => Some(*len),
            Self::LengthPrefix { max_len, .. } => Some(*max_len),
            Self::Delimiter { max_len, .. } => Some(*max_len),
            Self::HeaderCalc { max_len, .. } => Some(*max_len),
            Self::Custom { .. } => None,
            Self::PerDatagram => None,
        }
    }
}

/// 前缀宽度。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum LenWidth {
    U8,
    U16,
    U32,
    U64,
}

impl LenWidth {
    /// 字节宽度。
    pub const fn bytes(self) -> u8 {
        match self {
            Self::U8 => 1,
            Self::U16 => 2,
            Self::U32 => 4,
            Self::U64 => 8,
        }
    }
}

/// 头部长度表达式（`HeaderCalc` 用）：
/// 受限算术 —— 字段引用 / 常量 / 加法 / 标量乘法，不开放任意运算。
#[derive(Debug, Clone, PartialEq)]
pub enum LenExpr {
    /// 常量字节数。
    Const(u64),
    /// 头部内字段引用（按 header 里的偏移与宽度声明解释，Phase 4 求值）。
    Field(SmolStr),
    /// 相加。
    Add(Box<Self>, Box<Self>),
    /// 相乘（标量）。
    Mul(Box<Self>, u64),
}

/// framing 层错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FramingError {
    /// Framer 实现尚未提供（Phase 4 交付）。
    #[error("framing 引擎将在 Phase 4 交付")]
    NotYetImplemented,
    /// 不支持的框定方式 / 未注册的自定义实现。
    #[error("不支持的框定方式: {0}")]
    Unsupported(String),
    /// 帧长超过上限（防御畸形长度字段）。
    #[error("帧长 {len} 超过上限 {limit}")]
    FrameTooLarge { len: u64, limit: u32 },
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_model::Endian;

    #[test]
    fn length_prefix_helper_applies_default_guards() {
        let spec = FramingSpec::length_prefix(0, LenWidth::U32, Endian::Big, true);
        assert_eq!(spec.max_frame_len(), Some(DEFAULT_MAX_FRAME_LEN));
        match spec {
            FramingSpec::LengthPrefix {
                includes_header, ..
            } => assert!(includes_header),
            _ => unreachable!("length_prefix helper must build LengthPrefix"),
        }
    }

    #[test]
    fn len_width_matches_bytes() {
        assert_eq!(LenWidth::U8.bytes(), 1);
        assert_eq!(LenWidth::U16.bytes(), 2);
        assert_eq!(LenWidth::U32.bytes(), 4);
        assert_eq!(LenWidth::U64.bytes(), 8);
    }

    #[test]
    fn max_len_guards_are_attached_to_streaming_specs() {
        let d = FramingSpec::Delimiter {
            pattern: Bytes::from_static(b"\r\n"),
            keep: false,
            max_len: 1024,
        };
        assert_eq!(d.max_frame_len(), Some(1024));
        assert_eq!(FramingSpec::PerDatagram.max_frame_len(), None);
    }

    #[test]
    fn error_messages_carry_limits() {
        let e = FramingError::FrameTooLarge {
            len: 5_000,
            limit: 1024,
        };
        assert!(e.to_string().contains("5000"));
    }
}
