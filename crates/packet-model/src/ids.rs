//! 会话内单调递增的实体 ID。
//!
//! 约定：ID 由报文源（capture 层）分配，从 1 开始；
//! `Session` 侧以 `id - 1` 作为存储下标，因此各源必须保证不跳号。

use std::fmt;

/// 捕获报文 ID。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PacketId(pub u64);

/// TCP 流 ID。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowId(pub u64);

/// 重组出的业务消息 ID。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct MessageId(pub u64);

impl fmt::Display for PacketId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "pkt#{}", self.0)
    }
}

impl fmt::Display for FlowId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "flow#{}", self.0)
    }
}

impl fmt::Display for MessageId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "msg#{}", self.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_ordered_and_displayable() {
        assert!(PacketId(2) > PacketId(1));
        assert_eq!(FlowId(7).to_string(), "flow#7");
        assert_eq!(MessageId(3).to_string(), "msg#3");
        assert_eq!(PacketId(1).to_string(), "pkt#1");
    }
}
