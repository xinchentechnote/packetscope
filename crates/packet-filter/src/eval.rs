//! 求值器：AST × [`FilterRow`] → bool。
//!
//! 类型规则（保守，跨类型比较恒为 `false` 而非报错 —— 过滤是展示语义）：
//! - `Ip` 仅与 `Ip` 比较（Eq/Ne）；
//! - 数值仅与数值比较（整数与消息字段统一升 `u64`）；
//! - `Str` 仅 Eq/Ne；`Bool` 仅 Eq/Ne。

use packet_decode::DecodedLayers;
use packet_model::DecodedMessage;

use crate::ast::{CmpOp, FieldRef, FilterAst, Literal};

/// 求值上下文：包级解码结果 + 可选的关联消息。
pub struct FilterRow<'a> {
    pub layers: &'a DecodedLayers,
    pub message: Option<&'a DecodedMessage>,
}

impl FilterRow<'_> {
    /// 按字段引用取当前值。
    ///
    /// Phase 1 恒返回 `None`（真实字段接入在 Phase 4/6：包级字段从
    /// `layers` 取，消息级从 `message` 取）。
    pub fn lookup(&self, field: &FieldRef) -> Option<Literal> {
        let _ = (field, self.message);
        None
    }
}

/// 求值入口。
pub fn eval(ast: &FilterAst, row: &FilterRow) -> bool {
    match ast {
        FilterAst::True => true,
        FilterAst::False => false,
        FilterAst::Not(inner) => !eval(inner, row),
        FilterAst::And(l, r) => eval(l, row) && eval(r, row),
        FilterAst::Or(l, r) => eval(l, row) || eval(r, row),
        FilterAst::Cmp { field, op, value } => row
            .lookup(field)
            .is_some_and(|actual| literal_cmp(&actual, *op, value)),
    }
}

/// 可执行过滤的统一接口（未来供编译型过滤复用）。
pub trait FilterExecutable {
    /// 对一行上下文求值。
    fn matches(&self, row: &FilterRow) -> bool;
}

impl FilterExecutable for FilterAst {
    fn matches(&self, row: &FilterRow) -> bool {
        eval(self, row)
    }
}

/// 字面量级类型安全比较。
fn literal_cmp(actual: &Literal, op: CmpOp, expected: &Literal) -> bool {
    match (actual, expected) {
        (Literal::Ip(a), Literal::Ip(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            _ => false,
        },
        (Literal::Num(a), Literal::Num(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            CmpOp::Gt => a > b,
            CmpOp::Ge => a >= b,
            CmpOp::Lt => a < b,
            CmpOp::Le => a <= b,
        },
        (Literal::Str(a), Literal::Str(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            _ => false,
        },
        (Literal::Bool(a), Literal::Bool(b)) => match op {
            CmpOp::Eq => a == b,
            CmpOp::Ne => a != b,
            _ => false,
        },
        // 跨类型比较：保守 false
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_decode::DecodedLayers;

    #[test]
    fn boolean_algebra_evaluates() {
        let layers = DecodedLayers::default();
        let r = FilterRow {
            layers: &layers,
            message: None,
        };
        assert!(eval(&FilterAst::True, &r));
        assert!(!eval(&FilterAst::False, &r));
        assert!(eval(&FilterAst::Not(Box::new(FilterAst::False)), &r));
        assert!(eval(
            &FilterAst::And(Box::new(FilterAst::True), Box::new(FilterAst::True)),
            &r
        ));
        assert!(!eval(
            &FilterAst::And(Box::new(FilterAst::True), Box::new(FilterAst::False)),
            &r
        ));
        assert!(eval(
            &FilterAst::Or(Box::new(FilterAst::False), Box::new(FilterAst::True)),
            &r
        ));
    }

    #[test]
    fn unimplemented_fields_never_match_but_do_not_panic() {
        let layers = DecodedLayers::default();
        let r = FilterRow {
            layers: &layers,
            message: None,
        };
        let ast = FilterAst::Cmp {
            field: FieldRef::AnyPort,
            op: CmpOp::Eq,
            value: Literal::Num(9001),
        };
        assert!(!eval(&ast, &r));
    }

    #[test]
    fn literal_comparison_type_rules() {
        use std::net::{IpAddr, Ipv4Addr};
        let ip = || Literal::Ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        assert!(literal_cmp(&ip(), CmpOp::Eq, &ip()));
        assert!(!literal_cmp(&ip(), CmpOp::Gt, &ip())); // IP 只有等值语义
        assert!(literal_cmp(&Literal::Num(5), CmpOp::Ge, &Literal::Num(5)));
        assert!(!literal_cmp(
            &Literal::Num(5),
            CmpOp::Eq,
            &Literal::Str("5".into())
        ));
        assert!(!literal_cmp(&Literal::Num(5), CmpOp::Lt, &Literal::Num(3)));
        assert_eq!(CmpOp::Le.to_string(), "<=");
    }
}
