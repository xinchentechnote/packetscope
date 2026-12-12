//! PSL 词法分析器（docs/psl-spec.md §2）。
//!
//! 输出带行列位置的 token 流；错误以 [`crate::DslError::Parse`] 上报。
//! 设计点：
//! - 数字/十六进制/标识符按首字符分派，零回溯；
//! - `=>` 与 `=`、`..` 与 `.`、`==` 与 `=` 等按最长匹配；
//! - 反引号 doc（`` `文本` ``，可跨行，trim 后保留）与行注释 `//`。

use smol_str::SmolStr;

use crate::DslError;

/// 词法 token。
#[derive(Debug, Clone, PartialEq)]
pub enum Tok {
    /// 标识符或保留字（解析器按内容区分）。
    Ident(SmolStr),
    /// 十进制或十六进制整数。
    Num(u64),
    /// 字符字面量 `'X'`（含转义）。
    Char(char),
    /// 字符串字面量 `"..."`（转义已解）。
    Str(String),
    /// 反引号字段文档（trim 后）。
    Doc(SmolStr),
    // ── 标点与运算符 ──
    LBrace,
    RBrace,
    LParen,
    RParen,
    LBracket,
    RBracket,
    Colon,
    Semicolon,
    Comma,
    Dot,
    DotDot,
    /// `=>`
    Arrow,
    Assign,
    Plus,
    Star,
    Not,
    Eq,
    Ne,
    Gt,
    Ge,
    Lt,
    Le,
    AndAnd,
    OrOr,
    /// 文件结束。
    Eof,
}

impl Tok {
    /// 是否为指定内容的标识符。
    pub fn is_ident(&self, name: &str) -> bool {
        matches!(self, Tok::Ident(s) if s.as_str() == name)
    }
}

/// token + 起始位置（1-based 行列）。
#[derive(Debug, Clone, PartialEq)]
pub struct SpannedTok {
    pub tok: Tok,
    pub line: u32,
    pub col: u32,
}

/// 保留字（docs/psl-spec.md §2）。字段名不得使用。
pub const RESERVED: &[&str] = &[
    "protocol",
    "v",
    "transport",
    "tcp",
    "udp",
    "bind",
    "endian",
    "big",
    "little",
    "framing",
    "length_prefix",
    "fixed",
    "delimiter",
    "header_calc",
    "custom",
    "per_datagram",
    "field",
    "at",
    "includes_header",
    "min_len",
    "max_len",
    "pattern",
    "keep",
    "len",
    "total",
    "impl",
    "header",
    "dispatch",
    "default",
    "raw",
    "message",
    "struct",
    "enum",
    "repeat",
    "count",
    "when",
    "remaining",
    "over",
    "checksum",
    "crc16",
    "crc32",
    "xor",
    "add",
    "pad",
    "skip",
    "bits",
    "bit",
    "char",
    "string",
    "zstring",
    "u8",
    "u16",
    "u32",
    "u64",
    "i8",
    "i16",
    "i32",
    "i64",
    "f32",
    "f64",
    "true",
    "false",
    "scale",
    "range",
    "pad_left",
    "pad_right",
    "hex",
    "ascii",
    "endian",
    "msb_first",
    "lsb_first",
];

/// 词法分析：源码 → token 流（尾部附加 Eof）。
pub fn lex(src: &str) -> Result<Vec<SpannedTok>, DslError> {
    let chars: Vec<char> = src.chars().collect();
    let mut out: Vec<SpannedTok> = Vec::new();
    let mut i = 0usize;
    let (mut line, mut col) = (1u32, 1u32);

    while i < chars.len() {
        let c = chars[i];
        let (tok_line, tok_col) = (line, col);
        macro_rules! bump {
            () => {{
                if chars[i] == '\n' {
                    line += 1;
                    col = 1;
                } else {
                    col += 1;
                }
                i += 1;
            }};
        }
        // 单字符 token：push + bump（宏先定义 bump 后使用）
        macro_rules! simple {
            ($tok:expr) => {{
                out.push(SpannedTok {
                    tok: $tok,
                    line: tok_line,
                    col: tok_col,
                });
                bump!();
            }};
        }

        match c {
            ' ' | '\t' | '\r' | '\n' => bump!(),
            '/' if i + 1 < chars.len() && chars[i + 1] == '/' => {
                while i < chars.len() && chars[i] != '\n' {
                    bump!();
                }
            }
            '{' => simple!(Tok::LBrace),
            '}' => simple!(Tok::RBrace),
            '(' => simple!(Tok::LParen),
            ')' => simple!(Tok::RParen),
            '[' => simple!(Tok::LBracket),
            ']' => simple!(Tok::RBracket),
            ':' => simple!(Tok::Colon),
            ';' => simple!(Tok::Semicolon),
            ',' => simple!(Tok::Comma),
            '+' => simple!(Tok::Plus),
            '*' => simple!(Tok::Star),
            '!' => {
                bump!();
                if i < chars.len() && chars[i] == '=' {
                    out.push(SpannedTok {
                        tok: Tok::Ne,
                        line: tok_line,
                        col: tok_col,
                    });
                    bump!();
                } else {
                    out.push(SpannedTok {
                        tok: Tok::Not,
                        line: tok_line,
                        col: tok_col,
                    });
                }
            }
            '=' => {
                bump!();
                let tok = if i < chars.len() && chars[i] == '=' {
                    bump!();
                    Tok::Eq
                } else if i < chars.len() && chars[i] == '>' {
                    bump!();
                    Tok::Arrow
                } else {
                    Tok::Assign
                };
                out.push(SpannedTok {
                    tok,
                    line: tok_line,
                    col: tok_col,
                });
            }
            '>' => {
                bump!();
                let tok = if i < chars.len() && chars[i] == '=' {
                    bump!();
                    Tok::Ge
                } else {
                    Tok::Gt
                };
                out.push(SpannedTok {
                    tok,
                    line: tok_line,
                    col: tok_col,
                });
            }
            '<' => {
                bump!();
                let tok = if i < chars.len() && chars[i] == '=' {
                    bump!();
                    Tok::Le
                } else {
                    Tok::Lt
                };
                out.push(SpannedTok {
                    tok,
                    line: tok_line,
                    col: tok_col,
                });
            }
            '&' => {
                bump!();
                if i < chars.len() && chars[i] == '&' {
                    out.push(SpannedTok {
                        tok: Tok::AndAnd,
                        line: tok_line,
                        col: tok_col,
                    });
                    bump!();
                } else {
                    return Err(DslError::Parse {
                        line: tok_line,
                        col: tok_col,
                        message: "单个 '&'（合法形式是 '&&'）".into(),
                    });
                }
            }
            '|' => {
                bump!();
                if i < chars.len() && chars[i] == '|' {
                    out.push(SpannedTok {
                        tok: Tok::OrOr,
                        line: tok_line,
                        col: tok_col,
                    });
                    bump!();
                } else {
                    return Err(DslError::Parse {
                        line: tok_line,
                        col: tok_col,
                        message: "单个 '|'（合法形式是 '||'）".into(),
                    });
                }
            }
            '.' => {
                bump!();
                let tok = if i < chars.len() && chars[i] == '.' {
                    bump!();
                    Tok::DotDot
                } else {
                    Tok::Dot
                };
                out.push(SpannedTok {
                    tok,
                    line: tok_line,
                    col: tok_col,
                });
            }
            '`' => {
                bump!();
                let mut doc = String::new();
                let mut closed = false;
                while i < chars.len() {
                    if chars[i] == '`' {
                        bump!();
                        closed = true;
                        break;
                    }
                    doc.push(chars[i]);
                    bump!();
                }
                if !closed {
                    return Err(DslError::Parse {
                        line: tok_line,
                        col: tok_col,
                        message: "反引号文档未闭合".into(),
                    });
                }
                out.push(SpannedTok {
                    tok: Tok::Doc(SmolStr::new(doc.trim().to_string())),
                    line: tok_line,
                    col: tok_col,
                });
            }
            '"' => {
                bump!();
                let mut s = String::new();
                let mut closed = false;
                while i < chars.len() {
                    let ch = chars[i];
                    if ch == '"' {
                        bump!();
                        closed = true;
                        break;
                    }
                    if ch == '\\' {
                        bump!();
                        let Some(&esc) = chars.get(i) else {
                            break;
                        };
                        match esc {
                            'n' => s.push('\n'),
                            'r' => s.push('\r'),
                            't' => s.push('\t'),
                            '\\' => s.push('\\'),
                            '"' => s.push('"'),
                            'x' => {
                                let hex: String =
                                    chars.get(i + 1..i + 3).unwrap_or(&[]).iter().collect();
                                let Some(v) = u8::from_str_radix(&hex, 16).ok() else {
                                    return Err(DslError::Parse {
                                        line: tok_line,
                                        col: tok_col,
                                        message: "\\xNN 转义非法".into(),
                                    });
                                };
                                s.push(v as char);
                                bump!();
                                bump!();
                            }
                            other => s.push(other),
                        }
                        bump!();
                    } else {
                        s.push(ch);
                        bump!();
                    }
                }
                if !closed {
                    return Err(DslError::Parse {
                        line: tok_line,
                        col: tok_col,
                        message: "字符串未闭合".into(),
                    });
                }
                out.push(SpannedTok {
                    tok: Tok::Str(s),
                    line: tok_line,
                    col: tok_col,
                });
            }
            '\'' => {
                bump!();
                let ch = if i < chars.len() && chars[i] == '\\' {
                    bump!();
                    let esc = chars.get(i).copied().unwrap_or('\0');
                    let decoded = match esc {
                        'n' => '\n',
                        'r' => '\r',
                        't' => '\t',
                        '\\' => '\\',
                        '\'' => '\'',
                        other => other,
                    };
                    bump!();
                    decoded
                } else {
                    let ch = chars.get(i).copied().unwrap_or('\0');
                    bump!();
                    ch
                };
                if i >= chars.len() || chars[i] != '\'' {
                    return Err(DslError::Parse {
                        line: tok_line,
                        col: tok_col,
                        message: "字符字面量未闭合（期望 '）".into(),
                    });
                }
                bump!();
                out.push(SpannedTok {
                    tok: Tok::Char(ch),
                    line: tok_line,
                    col: tok_col,
                });
            }
            '0'..='9' => {
                let mut num = String::new();
                if c == '0' && i + 1 < chars.len() && (chars[i + 1] == 'x' || chars[i + 1] == 'X') {
                    bump!();
                    bump!();
                    let mut any = false;
                    while i < chars.len() && chars[i].is_ascii_hexdigit() {
                        num.push(chars[i]);
                        bump!();
                        any = true;
                    }
                    if !any {
                        return Err(DslError::Parse {
                            line: tok_line,
                            col: tok_col,
                            message: "0x 后缺少十六进制位".into(),
                        });
                    }
                    let value = u64::from_str_radix(&num, 16).map_err(|_| DslError::Parse {
                        line: tok_line,
                        col: tok_col,
                        message: format!("十六进制解析失败: 0x{num}"),
                    })?;
                    out.push(SpannedTok {
                        tok: Tok::Num(value),
                        line: tok_line,
                        col: tok_col,
                    });
                } else {
                    while i < chars.len() && chars[i].is_ascii_digit() {
                        num.push(chars[i]);
                        bump!();
                    }
                    let value = u64::from_str_radix(&num, 10).map_err(|_| DslError::Parse {
                        line: tok_line,
                        col: tok_col,
                        message: format!("整数解析失败: {num}"),
                    })?;
                    out.push(SpannedTok {
                        tok: Tok::Num(value),
                        line: tok_line,
                        col: tok_col,
                    });
                }
            }
            c if c.is_ascii_alphabetic() || c == '_' => {
                let mut ident = String::new();
                while i < chars.len() && (chars[i].is_ascii_alphanumeric() || chars[i] == '_') {
                    ident.push(chars[i]);
                    bump!();
                }
                out.push(SpannedTok {
                    tok: Tok::Ident(SmolStr::new(ident)),
                    line: tok_line,
                    col: tok_col,
                });
            }
            other => {
                return Err(DslError::Parse {
                    line: tok_line,
                    col: tok_col,
                    message: format!("非法字符 {other:?}"),
                });
            }
        }
    }

    out.push(SpannedTok {
        tok: Tok::Eof,
        line,
        col,
    });
    Ok(out)
}
