//! 过滤表达式解析入口。
//!
//! Phase 1 只接受 `true` / `false` 字面量（保证 AST/求值可独立测试）；
//! 完整 Pratt 解析器（运算符优先级、括号、类型校验）在 Phase 4 交付。

use crate::ast::FilterAst;

/// 解析错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FilterError {
    /// 完整语法尚未提供。
    #[error("过滤表达式 `{expr}` 暂不支持：完整语法将在 Phase 4 交付")]
    NotImplemented { expr: String },
}

/// 解析过滤表达式。
pub fn parse_filter(src: &str) -> Result<FilterAst, FilterError> {
    match src.trim() {
        "true" => Ok(FilterAst::True),
        "false" => Ok(FilterAst::False),
        other => Err(FilterError::NotImplemented {
            expr: other.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn boolean_literals_parse() {
        assert!(matches!(parse_filter("true"), Ok(FilterAst::True)));
        assert!(matches!(parse_filter(" false "), Ok(FilterAst::False)));
    }

    #[test]
    fn everything_else_is_rejected_with_context() {
        let err = parse_filter("tcp.port == 9001").unwrap_err();
        assert!(matches!(err, FilterError::NotImplemented { .. }));
        assert!(err.to_string().contains("tcp.port == 9001"));
        assert!(err.to_string().contains("Phase 4"));
    }
}
