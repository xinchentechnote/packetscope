#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

//! # packet-framing
//!
//! TCP Stream Framing：从重组后的连续字节流中识别完整业务报文。
//!
//! 这是两阶段解析的**第一阶段**（docs/architecture.md §7.3），
//! 与第二阶段（字段解析，`packet-parser`）严格分离：
//! framing 只回答「消息边界在哪」，不解释消息内容。
//!
//! 内建六种框定方式（[`FramingSpec`]）：定长 / 长度前缀 / 分隔符 /
//! 头部表达式计算 / 自定义实现（插件位）/ 每数据报一消息（UDP）。
//! P4 全量实现（`framers` 模块 + [`StreamAssembler`] 装配基座），
//! 卫兵与重同步语义见 docs/psl-spec.md §4。

pub mod assembler;
pub mod framer;
pub mod framers;
pub mod spec;

pub use assembler::StreamAssembler;
pub use framer::{FramedMessage, GapSpan, IncompleteFrame, MessageFramer, ResyncAction};
pub use framers::{
    DelimiterFramer, FixedFramer, HeaderCalcFramer, LengthPrefixFramer, PerDatagramFramer,
    build_framer,
};
pub use spec::{DEFAULT_MAX_FRAME_LEN, FramingError, FramingSpec, LenExpr, LenWidth};
