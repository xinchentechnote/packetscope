//! 会话内单调递增的实体 ID。
//!
//! 采集源为每次交付分配序号。Session 在入库时独立分配连续 ID，
//! 并保留原始序号，用于定位分析队列发生丢包时的文件记录。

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
