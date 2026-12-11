//! 显示过滤 AST。

use std::net::IpAddr;

/// 过滤表达式 AST（布尔组合 + 字段比较）。
#[derive(Debug, Clone, PartialEq)]
pub enum FilterAst {
    True,
    False,
    Not(Box<Self>),
    And(Box<Self>, Box<Self>),
    Or(Box<Self>, Box<Self>),
    /// 字段比较（左值永远是字段引用，右值为字面量 —— 与 Wireshark 一致）。
    Cmp {
        field: FieldRef,
        op: CmpOp,
        value: Literal,
    },
}

/// 可过滤的维度（字段命名空间，避免包级与消息级语义混杂）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum FieldRef {
    // ── 包级（Display Filter）──
    IpSrc,
    IpDst,
    SrcPort,
    DstPort,
    /// 任意一侧端口匹配（tcp.port 语义）。
    AnyPort,
    PacketLength,
    // ── 流 / 消息级（Stream Filter）──
    FlowId,
    Direction,
    Protocol,
    MsgType,
    ParseStatus,
    /// 解析后的字段（点分路径，如 `field.Body.NewOrder.Price`）。
    Field(String),
}

/// 比较运算符。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CmpOp {
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
}

impl std::fmt::Display for CmpOp {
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

/// 字面量值域。
#[derive(Debug, Clone, PartialEq)]
pub enum Literal {
    Ip(IpAddr),
    Num(u64),
    Str(String),
    Bool(bool),
}
