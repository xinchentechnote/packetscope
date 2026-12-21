//! PSL 递归下降解析器（docs/psl-spec.md §3 EBNF）。
//!
//! 直接产出 [`crate::schema::ProtocolSchema`] IR。语义校验（引用存在性等）
//! 不在本层 —— 见 [`crate::validate`]。
//!
//! 内联对象（`Name [name] { fields }` 与 repeat 块形式）按规格 §9
//! **自动提升为具名 struct**（`<Name>Item`），字段以 `Nested` 引用挂接，
//! 解释器无需特殊路径。

use std::collections::BTreeMap;

use smol_str::SmolStr;

use packet_framing::{FramingSpec, LenWidth};
use packet_model::{DisplayHint, Endian};

use crate::lexer::{SpannedTok, Tok};
use crate::schema::{
    BitFieldDef, ChecksumAlgo, CondExpr, CondOp, ConstraintExpr, Coverage, DispatchDef,
    DispatchEntry, DslError, EnumDef, EnumVariant, FieldDef, FieldKind, IntExpr, LenPrefixWidth,
    LenSource, PadSpec, ProtocolSchema, ScalarType, SchemaVersion, StructDef, Transport,
};

/// 解析入口：PSL 源码 → Schema IR。
pub fn parse(src: &str) -> Result<ProtocolSchema, DslError> {
    parse_impl(src, false)
}

/// 同时完成语义校验，错误位置指向字段声明。
pub fn parse_validated(src: &str) -> Result<ProtocolSchema, DslError> {
    parse_impl(src, true)
}

fn parse_impl(src: &str, validate: bool) -> Result<ProtocolSchema, DslError> {
    let toks = crate::lexer::lex(src)?;
    let mut p = Parser {
        toks,
        pos: 0,
        inline_structs: Vec::new(),
        locations: validate.then(Default::default),
    };
    let schema = p.parse_protocol()?;
    if let Some(locations) = p.locations {
        crate::validate::validate_with_locations(&schema, &locations)?;
    }
    Ok(schema)
}

/// 解析器状态。
struct Parser {
    locations: Option<crate::validate::Locations>,
    toks: Vec<SpannedTok>,
    pos: usize,
    /// 内联对象提升的 struct 缓冲（parse_protocol 收尾合入 schema.structs）。
    inline_structs: Vec<StructDef>,
}

impl Parser {
    fn peek(&self) -> &Tok {
        &self.toks[self.pos.min(self.toks.len() - 1)].tok
    }

    fn peek2(&self) -> &Tok {
        &self.toks[(self.pos + 1).min(self.toks.len() - 1)].tok
    }

    fn here(&self) -> (u32, u32) {
        let t = &self.toks[self.pos.min(self.toks.len() - 1)];
        (t.line, t.col)
    }

    fn advance(&mut self) -> SpannedTok {
        let t = self.toks[self.pos.min(self.toks.len() - 1)].clone();
        if self.pos < self.toks.len() - 1 {
            self.pos += 1;
        }
        t
    }

    fn eat(&mut self, tok: &Tok) -> bool {
        if self.peek() == tok {
            self.advance();
            true
        } else {
            false
        }
    }

    fn eat_kw(&mut self, kw: &str) -> bool {
        if self.peek().is_ident(kw) {
            self.advance();
            true
        } else {
            false
        }
    }

    fn expect(&mut self, tok: &Tok, what: &str) -> Result<SpannedTok, DslError> {
        if self.peek() == tok {
            Ok(self.advance())
        } else {
            let (line, col) = self.here();
            Err(DslError::Parse {
                line,
                col,
                message: format!("期望 {what}，实得 {:?}", self.peek()),
            })
        }
    }

    fn expect_ident(&mut self) -> Result<(String, u32, u32), DslError> {
        let (line, col) = self.here();
        if matches!(self.peek(), Tok::Ident(_)) {
            let t = self.advance();
            match t.tok {
                Tok::Ident(s) => Ok((s.to_string(), line, col)),
                _ => unreachable!(),
            }
        } else {
            Err(DslError::Parse {
                line,
                col,
                message: format!("期望标识符，实得 {:?}", self.peek()),
            })
        }
    }

    fn expect_num(&mut self) -> Result<u64, DslError> {
        let (line, col) = self.here();
        if matches!(self.peek(), Tok::Num(_)) {
            let t = self.advance();
            match t.tok {
                Tok::Num(v) => Ok(v),
                _ => unreachable!(),
            }
        } else {
            Err(DslError::Parse {
                line,
                col,
                message: format!("期望整数，实得 {:?}", self.peek()),
            })
        }
    }

    fn err<T>(&self, message: impl Into<String>) -> Result<T, DslError> {
        let (line, col) = self.here();
        Err(DslError::Parse {
            line,
            col,
            message: message.into(),
        })
    }

    // ── protocol ────────────────────────────────────────────────────

    fn parse_protocol(&mut self) -> Result<ProtocolSchema, DslError> {
        if !self.eat_kw("protocol") {
            return self.err("PSL 文件必须以 'protocol NAME vM.m.p {' 开始");
        }
        let (name, _, _) = self.expect_ident()?;
        // 版本号形如 v1.2.0（连写）或 v 1.2.0（分词）—— 两种都接受
        let major = if let Tok::Ident(s) = self.peek().clone()
            && s.starts_with('v')
            && s.len() > 1
            && s[1..].bytes().all(|b| b.is_ascii_digit())
        {
            self.advance();
            s[1..].parse::<u8>().unwrap_or(0) // 数字已校验，防御性兜底
        } else if self.eat_kw("v") {
            self.expect_num()? as u8
        } else {
            return self.err("期望版本号（如 v1.2.0）");
        };
        self.expect(&Tok::Dot, "'.'")?;
        let minor = self.expect_num()? as u8;
        self.expect(&Tok::Dot, "'.'")?;
        let patch = self.expect_num()? as u8;
        self.expect(&Tok::LBrace, "'{'")?;

        let mut schema = ProtocolSchema {
            name: SmolStr::new(name),
            version: SchemaVersion {
                major,
                minor,
                patch,
            },
            transport: Transport::Tcp,
            framing: FramingSpec::PerDatagram,
            port_hints: Vec::new(),
            default_endian: Endian::Big,
            root: StructDef {
                name: String::new(),
                fields: Vec::new(),
            },
            dispatch: None,
            variants: BTreeMap::new(),
            enums: BTreeMap::new(),
            structs: BTreeMap::new(),
        };

        let mut saw_dispatch = false;
        let mut header_fields: Option<Vec<FieldDef>> = None;

        while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
            let (line, col) = self.here();
            match self.peek().clone() {
                Tok::Ident(ref kw) if kw == "transport" => {
                    self.advance();
                    let t = self.advance();
                    schema.transport = match t.tok {
                        Tok::Ident(ref s) if s == "tcp" => Transport::Tcp,
                        Tok::Ident(ref s) if s == "udp" => Transport::Udp,
                        other => {
                            return Err(DslError::Parse {
                                line,
                                col,
                                message: format!("transport 只支持 tcp/udp，实得 {other:?}"),
                            });
                        }
                    };
                    self.expect(&Tok::Semicolon, "';'")?;
                }
                Tok::Ident(ref kw) if kw == "bind" => {
                    self.advance();
                    loop {
                        schema.port_hints.push(self.expect_num()? as u16);
                        if !self.eat(&Tok::Comma) {
                            break;
                        }
                    }
                    self.expect(&Tok::Semicolon, "';'")?;
                }
                Tok::Ident(ref kw) if kw == "endian" => {
                    self.advance();
                    let t = self.advance();
                    schema.default_endian = match t.tok {
                        Tok::Ident(ref s) if s == "big" => Endian::Big,
                        Tok::Ident(ref s) if s == "little" => Endian::Little,
                        other => {
                            return Err(DslError::Parse {
                                line,
                                col,
                                message: format!("endian 只支持 big/little，实得 {other:?}"),
                            });
                        }
                    };
                    self.expect(&Tok::Semicolon, "';'")?;
                }
                Tok::Ident(ref kw) if kw == "framing" => {
                    self.advance();
                    let (mut spec, explicit_endian) = self.parse_framing()?;
                    // 未显式声明的 length_prefix 字节序 → 协议默认 endian
                    if let (packet_framing::FramingSpec::LengthPrefix { endian, .. }, None) =
                        (&mut spec, explicit_endian)
                    {
                        *endian = schema.default_endian;
                    }
                    schema.framing = spec;
                }
                Tok::Ident(ref kw) if kw == "header" => {
                    self.advance();
                    self.expect(&Tok::LBrace, "'{'")?;
                    let fields = self.parse_fields_until_rbrace("header")?;
                    header_fields = Some(fields);
                }
                Tok::Ident(ref kw) if kw == "dispatch" => {
                    self.advance();
                    schema.dispatch = Some(self.parse_dispatch()?);
                    saw_dispatch = true;
                }
                Tok::Ident(ref kw) if kw == "message" => {
                    self.advance();
                    let (mname, _, _) = self.expect_ident()?;
                    self.expect(&Tok::LBrace, "'{'")?;
                    let fields = self.parse_fields_until_rbrace(&mname)?;
                    if schema.variants.contains_key(&mname) {
                        return Err(DslError::Validation {
                            message: format!("message 重复定义: {mname}"),
                        });
                    }
                    let def = StructDef {
                        name: mname.clone(),
                        fields,
                    };
                    schema.variants.insert(mname, def);
                }
                Tok::Ident(ref kw) if kw == "struct" => {
                    self.advance();
                    let (sname, _, _) = self.expect_ident()?;
                    self.expect(&Tok::LBrace, "'{'")?;
                    let fields = self.parse_fields_until_rbrace(&sname)?;
                    if schema.structs.contains_key(&sname) {
                        return Err(DslError::Validation {
                            message: format!("struct 重复定义: {sname}"),
                        });
                    }
                    let def = StructDef {
                        name: sname.clone(),
                        fields,
                    };
                    schema.structs.insert(sname, def);
                }
                Tok::Ident(ref kw) if kw == "enum" => {
                    self.advance();
                    let (ename, _, _) = self.expect_ident()?;
                    self.expect(&Tok::Colon, "':'")?;
                    let base = self.parse_int_type()?;
                    self.expect(&Tok::LBrace, "'{'")?;
                    let variants = self.parse_enum_variants()?;
                    schema.enums.insert(ename, EnumDef { base, variants });
                }
                other => {
                    return Err(DslError::Parse {
                        line,
                        col,
                        message: format!(
                            "protocol 顶层不支持的项 {other:?}（合法：transport/bind/endian/framing/header/dispatch/message/struct/enum）"
                        ),
                    });
                }
            }
        }
        self.expect(&Tok::RBrace, "'}'")?;
        self.expect(&Tok::Eof, "文件结束")?;

        if saw_dispatch && header_fields.is_none() {
            return Err(DslError::Validation {
                message: "dispatch 需要 header 块（分派字段必须位于公共头部）".into(),
            });
        }
        // 内联提升的 struct 合入（冲突由校验器报告）
        for s in std::mem::take(&mut self.inline_structs) {
            schema.structs.insert(s.name.clone(), s);
        }
        schema.root = StructDef {
            name: format!("{}Header", schema.name),
            fields: header_fields.unwrap_or_default(),
        };
        Ok(schema)
    }

    fn parse_enum_variants(&mut self) -> Result<Vec<EnumVariant>, DslError> {
        let mut out = Vec::new();
        while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
            let (line, col) = self.here();
            let value = match self.advance().tok {
                Tok::Num(v) => v,
                Tok::Char(c) => c as u64,
                other => {
                    return Err(DslError::Parse {
                        line,
                        col,
                        message: format!("枚举值只能是整数/字符，实得 {other:?}"),
                    });
                }
            };
            self.expect(&Tok::Arrow, "'=>'")?;
            let (vname, _, _) = self.expect_ident()?;
            self.expect(&Tok::Semicolon, "';'")?;
            out.push(EnumVariant { value, name: vname });
        }
        self.expect(&Tok::RBrace, "'}'")?;
        Ok(out)
    }

    fn parse_dispatch(&mut self) -> Result<DispatchDef, DslError> {
        let (field, _, _) = self.expect_ident()?;
        self.expect(&Tok::LBrace, "'{'")?;
        let mut entries = Vec::new();
        let mut default = None;
        while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
            if self.peek().is_ident("default") {
                self.advance();
                self.expect(&Tok::Arrow, "'=>'")?;
                if self.peek().is_ident("raw") {
                    self.advance();
                    default = None;
                } else {
                    let (t, _, _) = self.expect_ident()?;
                    default = Some(t);
                }
                self.expect(&Tok::Semicolon, "';'")?;
                continue;
            }
            let mut values = Vec::new();
            loop {
                let (line, col) = self.here();
                let v = match self.advance().tok {
                    Tok::Num(n) => n,
                    Tok::Char(c) => c as u64,
                    other => {
                        return Err(DslError::Parse {
                            line,
                            col,
                            message: format!("dispatch 值只能是整数/字符，实得 {other:?}"),
                        });
                    }
                };
                if self.eat(&Tok::DotDot) {
                    let hi = match self.advance().tok {
                        Tok::Num(n) => n,
                        Tok::Char(c) => c as u64,
                        other => {
                            return self.err(format!("区间上限非法: {other:?}"));
                        }
                    };
                    if hi < v {
                        return Err(DslError::Parse {
                            line,
                            col,
                            message: format!("dispatch 区间 {v}..{hi} 上界小于下界"),
                        });
                    }
                    for x in v..=hi {
                        values.push(x);
                    }
                } else {
                    values.push(v);
                }
                if !self.eat(&Tok::Comma) {
                    break;
                }
            }
            self.expect(&Tok::Arrow, "'=>'")?;
            let (target, _, _) = self.expect_ident()?;
            self.expect(&Tok::Semicolon, "';'")?;
            entries.push(DispatchEntry { values, target });
        }
        self.expect(&Tok::RBrace, "'}'")?;
        let _ = self.eat(&Tok::Semicolon);
        Ok(DispatchDef {
            field: SmolStr::new(field),
            entries,
            default,
        })
    }

    fn parse_framing(&mut self) -> Result<(FramingSpec, Option<Endian>), DslError> {
        let (line, col) = self.here();
        let kind = self.advance();
        match kind.tok {
            Tok::Ident(ref s) if s == "per_datagram" => {
                self.expect(&Tok::Semicolon, "';'")?;
                Ok((FramingSpec::PerDatagram, None))
            }
            Tok::Ident(ref s) if s == "length_prefix" => {
                self.expect(&Tok::LBrace, "'{'")?;
                let mut offset = 0u32;
                let mut width = LenWidth::U32;
                let mut endian: Option<Endian> = None;
                let mut includes_header = false;
                let mut min_len = 1u32;
                let mut max_len = packet_framing::DEFAULT_MAX_FRAME_LEN;
                while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                    let (l2, c2) = self.here();
                    if self.eat_kw("field") {
                        let _name = self.expect_ident()?;
                        if !self.eat_kw("at") {
                            return Err(DslError::Parse {
                                line: l2,
                                col: c2,
                                message: "length_prefix field 需要 'at <偏移>'".into(),
                            });
                        }
                        offset = self.expect_num()? as u32;
                        self.expect(&Tok::Colon, "':'")?;
                        width = match self.parse_int_type()? {
                            ScalarType::U8 => LenWidth::U8,
                            ScalarType::U16 => LenWidth::U16,
                            ScalarType::U32 => LenWidth::U32,
                            ScalarType::U64 => LenWidth::U64,
                            other => {
                                return Err(DslError::Parse {
                                    line: l2,
                                    col: c2,
                                    message: format!(
                                        "长度前缀类型须为 u8/u16/u32/u64，实得 {other:?}"
                                    ),
                                });
                            }
                        };
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("includes_header") {
                        includes_header = self.parse_bool()?;
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("min_len") {
                        min_len = self.expect_num()? as u32;
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("max_len") {
                        max_len = self.expect_num()? as u32;
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("endian") {
                        endian = Some(self.parse_endian()?);
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else {
                        let other = self.peek().clone();
                        return Err(DslError::Parse {
                            line: l2,
                            col: c2,
                            message: format!("length_prefix 不支持的项 {other:?}"),
                        });
                    }
                }
                self.expect(&Tok::RBrace, "'}'")?;
                let _ = self.eat(&Tok::Semicolon); // 分号可选（规格 §3）
                let _ = (line, col);
                Ok((
                    FramingSpec::LengthPrefix {
                        offset,
                        len_bytes: width,
                        endian: endian.unwrap_or(Endian::Big),
                        includes_header,
                        min_len,
                        max_len,
                    },
                    endian,
                ))
            }
            Tok::Ident(ref s) if s == "fixed" => {
                self.expect(&Tok::LBrace, "'{'")?;
                if !self.eat_kw("len") {
                    return self.err("fixed framing 需要 'len N;'");
                }
                let len = self.expect_num()? as u32;
                self.expect(&Tok::Semicolon, "';'")?;
                self.expect(&Tok::RBrace, "'}'")?;
                let _ = self.eat(&Tok::Semicolon);
                Ok((FramingSpec::Fixed { len }, None))
            }
            Tok::Ident(ref s) if s == "delimiter" => {
                self.expect(&Tok::LBrace, "'{'")?;
                let mut pattern = bytes::Bytes::new();
                let mut keep = false;
                let mut max_len = packet_framing::DEFAULT_MAX_FRAME_LEN;
                while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                    if self.eat_kw("pattern") {
                        let (l3, c3) = self.here();
                        match self.advance().tok {
                            Tok::Str(s) => pattern = bytes::Bytes::from(s.into_bytes()),
                            Tok::Char(c) => pattern = bytes::Bytes::from(vec![c as u8]),
                            other => {
                                return Err(DslError::Parse {
                                    line: l3,
                                    col: c3,
                                    message: format!("pattern 只能是字符串/字符，实得 {other:?}"),
                                });
                            }
                        }
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("keep") {
                        keep = self.parse_bool()?;
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("max_len") {
                        max_len = self.expect_num()? as u32;
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else {
                        let other = self.peek().clone();
                        return self.err(format!("delimiter 不支持的项 {other:?}"));
                    }
                }
                self.expect(&Tok::RBrace, "'}'")?;
                let _ = self.eat(&Tok::Semicolon);
                Ok((
                    FramingSpec::Delimiter {
                        pattern,
                        keep,
                        max_len,
                    },
                    None,
                ))
            }
            Tok::Ident(ref s) if s == "header_calc" => {
                self.expect(&Tok::LBrace, "'{'")?;
                let mut header_len = 0u32;
                let mut expr: Option<IntExpr> = None;
                let mut max_len = packet_framing::DEFAULT_MAX_FRAME_LEN;
                while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                    if self.eat_kw("header_len") {
                        header_len = self.expect_num()? as u32;
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("total") {
                        self.expect(&Tok::Assign, "'='")?;
                        expr = Some(self.parse_len_expr()?);
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else if self.eat_kw("max_len") {
                        max_len = self.expect_num()? as u32;
                        self.expect(&Tok::Semicolon, "';'")?;
                    } else {
                        let other = self.peek().clone();
                        return self.err(format!("header_calc 不支持的项 {other:?}"));
                    }
                }
                self.expect(&Tok::RBrace, "'}'")?;
                let _ = self.eat(&Tok::Semicolon);
                let Some(body) = expr else {
                    return self.err("header_calc 需要 'total = <表达式>;'");
                };
                // 用户表达式即完整帧长（psl-spec §4：total = body_len * 4 + 12），
                // 不再隐式叠加 header_len
                Ok((
                    FramingSpec::HeaderCalc {
                        header_len,
                        expr: int_expr_to_len_expr(body)?,
                        max_len,
                    },
                    None,
                ))
            }
            Tok::Ident(ref s) if s == "custom" => {
                self.expect(&Tok::LBrace, "'{'")?;
                if !self.eat_kw("impl") {
                    return self.err("custom framing 需要 'impl \"id\";'");
                }
                let (l4, c4) = self.here();
                let id = match self.advance().tok {
                    Tok::Str(s) => SmolStr::new(s),
                    other => {
                        return Err(DslError::Parse {
                            line: l4,
                            col: c4,
                            message: format!("impl 需要字符串，实得 {other:?}"),
                        });
                    }
                };
                self.expect(&Tok::Semicolon, "';'")?;
                self.expect(&Tok::RBrace, "'}'")?;
                let _ = self.eat(&Tok::Semicolon);
                Ok((FramingSpec::Custom { impl_id: id }, None))
            }
            other => Err(DslError::Parse {
                line,
                col,
                message: format!(
                    "framing 类型非法: {other:?}（合法：length_prefix/fixed/delimiter/header_calc/custom/per_datagram）"
                ),
            }),
        }
    }

    fn parse_bool(&mut self) -> Result<bool, DslError> {
        let (line, col) = self.here();
        match self.advance().tok {
            Tok::Ident(ref s) if s == "true" => Ok(true),
            Tok::Ident(ref s) if s == "false" => Ok(false),
            other => Err(DslError::Parse {
                line,
                col,
                message: format!("期望 true/false，实得 {other:?}"),
            }),
        }
    }

    fn parse_endian(&mut self) -> Result<Endian, DslError> {
        let (line, col) = self.here();
        match self.advance().tok {
            Tok::Ident(ref s) if s == "big" => Ok(Endian::Big),
            Tok::Ident(ref s) if s == "little" => Ok(Endian::Little),
            other => Err(DslError::Parse {
                line,
                col,
                message: format!("期望 big/little，实得 {other:?}"),
            }),
        }
    }

    // ── 字段块 ──────────────────────────────────────────────────────

    fn parse_fields_until_rbrace(&mut self, label: &str) -> Result<Vec<FieldDef>, DslError> {
        let mut out = Vec::new();
        while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
            let pos = self.here();
            let field = self.parse_field()?;
            if let Some(locations) = &mut self.locations {
                locations.insert((label.to_owned(), out.len()), pos);
            }
            out.push(field);
        }
        self.expect(&Tok::RBrace, "'}'")?;
        Ok(out)
    }

    /// 解析单个字段（按首 token 分派，psl-spec §3 field_def）。
    fn parse_field(&mut self) -> Result<FieldDef, DslError> {
        let (line, col) = self.here();
        match self.peek().clone() {
            Tok::Ident(ref kw) if kw == "bits" => {
                self.advance();
                let container = self.parse_int_type()?;
                let (name, _, _) = self.expect_ident()?;
                let doc = self.take_doc()?;
                let attrs = self.parse_attrs()?;
                self.expect(&Tok::LBrace, "'{'")?;
                let mut fields = Vec::new();
                while !matches!(self.peek(), Tok::RBrace | Tok::Eof) {
                    if !self.eat_kw("bit") {
                        return self.err("bits 块内只允许 'bit[N] name;'");
                    }
                    self.expect(&Tok::LBracket, "'['")?;
                    let width = self.expect_num()? as u8;
                    self.expect(&Tok::RBracket, "']'")?;
                    let (bname, _, _) = self.expect_ident()?;
                    let _doc = self.take_doc()?;
                    let attrs = self.parse_attrs()?;
                    self.expect(&Tok::Semicolon, "';'")?;
                    fields.push(BitFieldDef {
                        name: SmolStr::new(bname),
                        width,
                        display: attrs.display,
                    });
                    let _ = doc;
                }
                self.expect(&Tok::RBrace, "'}'")?;
                let _ = (line, col);
                Ok(FieldDef {
                    name: SmolStr::new(name),
                    kind: FieldKind::Bits {
                        container,
                        lsb_first: attrs.lsb_first,
                        fields,
                    },
                    display: attrs.display,
                    constraint: attrs.constraint,
                    when: attrs.when,
                    doc,
                })
            }
            Tok::Ident(ref kw) if kw == "checksum" => {
                self.advance();
                let storage = self.parse_int_type()?;
                let (name, _, _) = self.expect_ident()?;
                self.expect(&Tok::Colon, "':'")?;
                let (algo, coverage) = self.parse_checksum_spec()?;
                let attrs = self.parse_attrs()?;
                let doc = self.take_doc()?;
                self.expect(&Tok::Semicolon, "';'")?;
                Ok(FieldDef {
                    name: SmolStr::new(name),
                    kind: FieldKind::Checksum {
                        storage,
                        algo,
                        coverage,
                    },
                    display: attrs.display,
                    constraint: None,
                    when: attrs.when,
                    doc,
                })
            }
            Tok::Ident(ref kw) if kw == "pad" || kw == "skip" => {
                let is_pad = kw == "pad";
                self.advance();
                let len = self.expect_num()? as u32;
                let mut name = SmolStr::new(if is_pad { "padding" } else { "skipped" });
                if matches!(self.peek(), Tok::Ident(_)) {
                    let (n, _, _) = self.expect_ident()?;
                    name = SmolStr::new(n);
                }
                let attrs = self.parse_attrs()?;
                let doc = self.take_doc()?;
                self.expect(&Tok::Semicolon, "';'")?;
                Ok(FieldDef {
                    name,
                    kind: if is_pad {
                        FieldKind::Pad { len }
                    } else {
                        FieldKind::Skip { len }
                    },
                    display: attrs.display,
                    constraint: None,
                    when: attrs.when,
                    doc,
                })
            }
            Tok::Ident(ref kw) if kw == "repeat" => {
                self.advance();
                let elem_kind = self.parse_repeat_elem()?;
                let (name, _, _) = self.expect_ident()?;
                let _doc = self.take_doc()?;
                let attrs = self.parse_attrs()?;
                let count = attrs.count.clone().ok_or_else(|| DslError::Validation {
                    message: format!("repeat 字段 {name} 缺少 count(...) 属性"),
                })?;
                // 块形式判断须在解析前记录（块结束后 peek 已是下一字段）
                let has_block = matches!(self.peek(), Tok::LBrace);
                let elem_kind = if has_block {
                    self.advance();
                    let fields = self.parse_fields_until_rbrace(&format!("{name}Item"))?;
                    let struct_name = format!("{name}Item");
                    self.inline_structs.push(StructDef {
                        name: struct_name.clone(),
                        fields,
                    });
                    FieldKind::Nested { struct_name }
                } else {
                    elem_kind
                };
                // 非块形式（标量/引用元素）以 ';' 结尾；块形式由 '}' 收口
                if !has_block {
                    self.expect(&Tok::Semicolon, "';'")?;
                }
                Ok(FieldDef {
                    name: SmolStr::new(name.clone()),
                    kind: FieldKind::Repeat {
                        elem: Box::new(FieldDef {
                            name: SmolStr::new(name),
                            kind: elem_kind,
                            display: attrs.display,
                            constraint: None,
                            when: None,
                            doc: None,
                        }),
                        count,
                    },
                    display: attrs.display,
                    constraint: None,
                    when: attrs.when,
                    doc: None,
                })
            }
            Tok::Ident(ref kw) if kw == "string" || kw == "zstring" => {
                let is_z = kw == "zstring";
                self.advance();
                let (name, _, _) = self.expect_ident()?;
                let doc = self.take_doc()?;
                let attrs = self.parse_attrs()?;
                self.expect(&Tok::Semicolon, "';'")?;
                let kind = if is_z {
                    FieldKind::ZStr {
                        max_len: attrs.zstr_max.ok_or_else(|| DslError::Validation {
                            message: format!("zstring 字段 {name} 缺少 max(N) 属性"),
                        })?,
                    }
                } else {
                    FieldKind::VarStr {
                        len: attrs
                            .len_source
                            .clone()
                            .ok_or_else(|| DslError::Validation {
                                message: format!("string 字段 {name} 缺少 len(...) 属性"),
                            })?,
                    }
                };
                Ok(FieldDef {
                    name: SmolStr::new(name),
                    kind,
                    display: attrs.display,
                    constraint: attrs.constraint,
                    when: attrs.when,
                    doc,
                })
            }
            // char 后跟 '[' 是 char[n] 字符串；否则是 1 字节标量
            Tok::Ident(ref tname)
                if is_int_type(tname)
                    && !(tname == "char" && matches!(self.peek2(), Tok::LBracket)) =>
            {
                let ft = self.parse_int_type()?;
                let (name, _, _) = self.expect_ident()?;
                let doc = self.take_doc()?;
                let attrs = self.parse_attrs()?;
                self.expect(&Tok::Semicolon, "';'")?;
                Ok(FieldDef {
                    name: SmolStr::new(name),
                    kind: FieldKind::Scalar {
                        ft,
                        endian: attrs.endian,
                    },
                    display: attrs.display,
                    constraint: attrs.constraint,
                    when: attrs.when,
                    doc,
                })
            }
            Tok::Ident(ref tname) if tname == "char" => {
                self.advance();
                self.expect(&Tok::LBracket, "'['")?;
                let n = self.expect_num()? as u32;
                self.expect(&Tok::RBracket, "']'")?;
                let (name, _, _) = self.expect_ident()?;
                let doc = self.take_doc()?;
                let attrs = self.parse_attrs_with_fixed_len(Some(n))?;
                self.expect(&Tok::Semicolon, "';'")?;
                Ok(FieldDef {
                    name: SmolStr::new(name),
                    kind: FieldKind::FixStr {
                        len: n,
                        pad: attrs.pad_spec,
                        expected: attrs.expected,
                    },
                    display: attrs.display,
                    constraint: attrs.constraint,
                    when: attrs.when,
                    doc,
                })
            }
            Tok::Ident(ref tname) if !is_reserved(tname) => {
                // 引用（enum/struct）或内联对象
                self.advance();
                let (name, _, _) = self.expect_ident()?;
                let doc = self.take_doc()?;
                let attrs = self.parse_attrs()?;
                if matches!(self.peek(), Tok::LBrace) {
                    // 内联对象：自动提升 struct
                    self.advance();
                    let fields = self.parse_fields_until_rbrace(&format!("{name}Inline"))?;
                    let struct_name = format!("{name}Inline");
                    self.inline_structs.push(StructDef {
                        name: struct_name.clone(),
                        fields,
                    });
                    return Ok(FieldDef {
                        name: SmolStr::new(name),
                        kind: FieldKind::Nested { struct_name },
                        display: attrs.display,
                        constraint: attrs.constraint,
                        when: attrs.when,
                        doc,
                    });
                }
                self.expect(&Tok::Semicolon, "';'")?;
                // 类型引用：enum 或 struct —— 校验器按注册表判定
                Ok(FieldDef {
                    name: SmolStr::new(name),
                    kind: FieldKind::TypeRef {
                        type_name: tname.to_string(),
                        endian: attrs.endian,
                    },
                    display: attrs.display,
                    constraint: attrs.constraint,
                    when: attrs.when,
                    doc,
                })
            }
            other => Err(DslError::Parse {
                line,
                col,
                message: format!("字段定义非法，实得 {other:?}"),
            }),
        }
    }

    fn take_doc(&mut self) -> Result<Option<SmolStr>, DslError> {
        if matches!(self.peek(), Tok::Doc(_)) {
            let t = self.advance();
            match t.tok {
                Tok::Doc(d) => Ok(Some(d)),
                _ => unreachable!(),
            }
        } else {
            Ok(None)
        }
    }

    fn parse_int_type(&mut self) -> Result<ScalarType, DslError> {
        let (line, col) = self.here();
        let t = self.advance();
        match t.tok {
            Tok::Ident(ref s) if is_int_type(s) => Ok(int_type_of(s)),
            other => Err(DslError::Parse {
                line,
                col,
                message: format!("期望整数类型，实得 {other:?}"),
            }),
        }
    }

    fn parse_checksum_spec(&mut self) -> Result<(ChecksumAlgo, Coverage), DslError> {
        let (line, col) = self.here();
        let t = self.advance();
        let algo = match t.tok {
            Tok::Ident(ref s) if s == "crc16" => ChecksumAlgo::Crc16,
            Tok::Ident(ref s) if s == "crc32" => ChecksumAlgo::Crc32,
            Tok::Ident(ref s) if s == "xor" => ChecksumAlgo::Xor,
            Tok::Ident(ref s) if s == "add" => ChecksumAlgo::Add,
            Tok::Str(s)
                if s.eq_ignore_ascii_case("SSE_BIN") || s.eq_ignore_ascii_case("SZSE_BIN") =>
            {
                ChecksumAlgo::ExchangeSum8
            }
            Tok::Str(s) => ChecksumAlgo::Custom(s),
            other => {
                return Err(DslError::Parse {
                    line,
                    col,
                    message: format!("校验和算法非法: {other:?}"),
                });
            }
        };
        let mut coverage = Coverage::All;
        if self.eat(&Tok::Comma) {
            if self.eat_kw("over") {
                self.expect(&Tok::LParen, "'('")?;
                coverage = Coverage::From(self.expect_num()? as u32);
                self.expect(&Tok::RParen, "')'")?;
            } else {
                return self.err("checksum 仅支持 over(N) 属性");
            }
        }
        Ok((algo, coverage))
    }

    fn parse_repeat_elem(&mut self) -> Result<FieldKind, DslError> {
        let (line, col) = self.here();
        let t = self.advance();
        match t.tok {
            Tok::Ident(ref s) if is_int_type(s) => Ok(FieldKind::Scalar {
                ft: int_type_of(s),
                endian: None,
            }),
            Tok::Ident(ref s) if s == "char" => {
                self.expect(&Tok::LBracket, "'['")?;
                let n = self.expect_num()? as u32;
                self.expect(&Tok::RBracket, "']'")?;
                Ok(FieldKind::FixStr {
                    len: n,
                    pad: None,
                    expected: None,
                })
            }
            Tok::Ident(ref s) if s == "string" => Ok(FieldKind::VarStr {
                len: LenSource::Prefix {
                    width: LenPrefixWidth::U16,
                    endian: Endian::Big,
                },
            }),
            Tok::Ident(ref s) if s == "zstring" => Ok(FieldKind::ZStr { max_len: 256 }),
            Tok::Ident(s) => Ok(FieldKind::Nested {
                struct_name: s.to_string(),
            }),
            other => Err(DslError::Parse {
                line,
                col,
                message: format!("repeat 元素类型非法: {other:?}"),
            }),
        }
    }

    // ── 属性 ────────────────────────────────────────────────────────

    fn parse_attrs(&mut self) -> Result<FieldAttrs, DslError> {
        self.parse_attrs_with_fixed_len(None)
    }

    fn parse_attrs_with_fixed_len(
        &mut self,
        fixed_len: Option<u32>,
    ) -> Result<FieldAttrs, DslError> {
        let mut out = FieldAttrs::default();
        if !self.eat(&Tok::Colon) {
            return Ok(out);
        }
        loop {
            let (line, col) = self.here();
            let (attr, _, _) = self.expect_ident()?;
            match attr.as_str() {
                "len" => {
                    self.expect(&Tok::LParen, "'('")?;
                    out.len_source = Some(self.parse_len_source()?);
                    self.expect(&Tok::RParen, "')'")?;
                }
                "count" => {
                    self.expect(&Tok::LParen, "'('")?;
                    out.count = Some(self.parse_len_source()?);
                    self.expect(&Tok::RParen, "')'")?;
                }
                "scale" => {
                    self.expect(&Tok::LParen, "'('")?;
                    let n = self.expect_num()? as u8;
                    self.expect(&Tok::RParen, "')'")?;
                    out.display = DisplayHint::Scaled { decimals: n };
                }
                "range" => {
                    self.expect(&Tok::LParen, "'('")?;
                    let lo = self.expect_num()?;
                    self.expect(&Tok::Comma, "','")?;
                    let hi = self.expect_num()?;
                    self.expect(&Tok::RParen, "')'")?;
                    if lo > hi {
                        return Err(DslError::Parse {
                            line,
                            col,
                            message: format!("range 上界 {hi} 小于下界 {lo}"),
                        });
                    }
                    out.constraint = Some(ConstraintExpr::Range { lo, hi });
                }
                "equals" => {
                    let Some(len) = fixed_len else {
                        return self.err("equals 仅适用于 char[n]");
                    };
                    self.expect(&Tok::LParen, "'('")?;
                    let Tok::Str(expected) = self.advance().tok else {
                        return self.err("equals 需要字符串字面量");
                    };
                    self.expect(&Tok::RParen, "')'")?;
                    if expected.len() > len as usize || out.expected.is_some() {
                        return self.err("equals 字符串超出字段长度或重复声明");
                    }
                    out.expected = Some(expected);
                }
                "pad_left" | "pad_right" => {
                    let is_left = attr == "pad_left";
                    self.expect(&Tok::LParen, "'('")?;
                    let (l5, c5) = self.here();
                    let ch = match self.advance().tok {
                        Tok::Char(c) => c,
                        other => {
                            return Err(DslError::Parse {
                                line: l5,
                                col: c5,
                                message: format!("pad 字符必须是字符字面量，实得 {other:?}"),
                            });
                        }
                    };
                    self.expect(&Tok::RParen, "')'")?;
                    out.pad_spec = Some(if is_left {
                        PadSpec::Left(ch)
                    } else {
                        PadSpec::Right(ch)
                    });
                }
                "hex" => out.display = DisplayHint::Hex,
                "ascii" => out.display = DisplayHint::Ascii,
                "endian" => {
                    self.expect(&Tok::LParen, "'('")?;
                    out.endian = Some(self.parse_endian()?);
                    self.expect(&Tok::RParen, "')'")?;
                }
                "max" => {
                    self.expect(&Tok::LParen, "'('")?;
                    out.zstr_max = Some(self.expect_num()? as u32);
                    self.expect(&Tok::RParen, "')'")?;
                }
                "when" => {
                    self.expect(&Tok::LParen, "'('")?;
                    out.when = Some(self.parse_cond()?);
                    self.expect(&Tok::RParen, "')'")?;
                }
                "msb_first" => out.lsb_first = false,
                "lsb_first" => out.lsb_first = true,
                other => {
                    return Err(DslError::Parse {
                        line,
                        col,
                        message: format!(
                            "未知属性 '{other}'（合法：len/count/scale/range/equals/pad_left/pad_right/hex/ascii/endian/max/when/msb_first/lsb_first）"
                        ),
                    });
                }
            }
            if !self.eat(&Tok::Comma) {
                break;
            }
        }
        Ok(out)
    }

    fn parse_len_source(&mut self) -> Result<LenSource, DslError> {
        let (line, col) = self.here();
        match self.advance().tok {
            Tok::Num(n) => u32::try_from(n)
                .map(LenSource::Const)
                .map_err(|_| DslError::Parse {
                    line,
                    col,
                    message: "长度常量超出 u32 范围".into(),
                }),
            Tok::Ident(ref s) if matches!(s.as_str(), "u8" | "u16" | "u32" | "u64") => {
                Ok(LenSource::Prefix {
                    width: int_type_of(s).into_prefix(),
                    endian: Endian::Big, // 占位：解释期按协议默认字节序执行
                })
            }
            Tok::Ident(s) => {
                let mut path = s.to_string();
                while self.eat(&Tok::Dot) {
                    path.push('.');
                    path.push_str(&self.expect_ident()?.0);
                }
                Ok(LenSource::Field(path))
            }
            other => Err(DslError::Parse {
                line,
                col,
                message: format!("长度来源非法: {other:?}（合法：整数/前缀类型/兄弟字段名）"),
            }),
        }
    }

    // ── 条件与表达式 ────────────────────────────────────────────────

    fn parse_cond(&mut self) -> Result<CondExpr, DslError> {
        self.parse_cond_or()
    }

    fn parse_cond_or(&mut self) -> Result<CondExpr, DslError> {
        let mut lhs = self.parse_cond_and()?;
        while self.eat(&Tok::OrOr) {
            let rhs = self.parse_cond_and()?;
            lhs = CondExpr::Or(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cond_and(&mut self) -> Result<CondExpr, DslError> {
        let mut lhs = self.parse_cond_cmp()?;
        while self.eat(&Tok::AndAnd) {
            let rhs = self.parse_cond_cmp()?;
            lhs = CondExpr::And(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_cond_cmp(&mut self) -> Result<CondExpr, DslError> {
        if self.eat(&Tok::Not) {
            let inner = self.parse_cond_cmp()?;
            return Ok(CondExpr::Not(Box::new(inner)));
        }
        let lhs = self.parse_len_expr()?;
        let (line, col) = self.here();
        let op = match self.advance().tok {
            Tok::Eq => CondOp::Eq,
            Tok::Ne => CondOp::Ne,
            Tok::Gt => CondOp::Gt,
            Tok::Ge => CondOp::Ge,
            Tok::Lt => CondOp::Lt,
            Tok::Le => CondOp::Le,
            other => {
                return Err(DslError::Parse {
                    line,
                    col,
                    message: format!("条件表达式需要比较运算符，实得 {other:?}"),
                });
            }
        };
        let rhs = self.parse_len_expr()?;
        Ok(CondExpr::Cmp { lhs, op, rhs })
    }

    fn parse_len_expr(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_mul_expr()?;
        while self.eat(&Tok::Plus) {
            let rhs = self.parse_mul_expr()?;
            lhs = IntExpr::Add(Box::new(lhs), Box::new(rhs));
        }
        Ok(lhs)
    }

    fn parse_mul_expr(&mut self) -> Result<IntExpr, DslError> {
        let mut lhs = self.parse_primary_expr()?;
        while self.eat(&Tok::Star) {
            let (line, col) = self.here();
            let rhs = self.parse_primary_expr()?;
            match rhs {
                IntExpr::Const(k) => lhs = IntExpr::Mul(Box::new(lhs), k),
                other => {
                    return Err(DslError::Parse {
                        line,
                        col,
                        message: format!("乘法右侧必须是常量（规格 D7），实得 {other:?}"),
                    });
                }
            }
        }
        Ok(lhs)
    }

    fn parse_primary_expr(&mut self) -> Result<IntExpr, DslError> {
        let (line, col) = self.here();
        if self.eat(&Tok::LParen) {
            let inner = self.parse_len_expr()?;
            self.expect(&Tok::RParen, "')'")?;
            return Ok(inner);
        }
        if self.peek().is_ident("remaining") {
            self.advance();
            return Ok(IntExpr::Remaining);
        }
        match self.advance().tok {
            Tok::Num(n) => Ok(IntExpr::Const(n)),
            Tok::Char(c) => Ok(IntExpr::Const(c as u64)), // 枚举 char 比较（'C' 等）
            Tok::Ident(s) => {
                // 点分路径（规格 §7 field_ref：flags.priority 等 bits 子字段）
                let mut path = s.to_string();
                while self.peek() == &Tok::Dot {
                    self.advance();
                    let (seg, _, _) = self.expect_ident()?;
                    path.push('.');
                    path.push_str(&seg);
                }
                Ok(IntExpr::Field(SmolStr::from(path)))
            }
            other => Err(DslError::Parse {
                line,
                col,
                message: format!("表达式主项非法: {other:?}"),
            }),
        }
    }
}

/// 字段属性解析的中间产物。
struct FieldAttrs {
    len_source: Option<LenSource>,
    count: Option<LenSource>,
    display: DisplayHint,
    constraint: Option<ConstraintExpr>,
    pad_spec: Option<PadSpec>,
    expected: Option<String>,
    endian: Option<Endian>,
    zstr_max: Option<u32>,
    when: Option<CondExpr>,
    lsb_first: bool,
}

impl Default for FieldAttrs {
    fn default() -> Self {
        Self {
            len_source: None,
            count: None,
            display: DisplayHint::Auto,
            constraint: None,
            pad_spec: None,
            expected: None,
            endian: None,
            zstr_max: None,
            when: None,
            lsb_first: false,
        }
    }
}

/// `IntExpr` → `packet_framing::LenExpr`（framing 层的求值表达式）。
fn int_expr_to_len_expr(e: IntExpr) -> Result<packet_framing::LenExpr, DslError> {
    use packet_framing::LenExpr;
    Ok(match e {
        IntExpr::Const(n) => LenExpr::Const(n),
        IntExpr::Field(name) => LenExpr::Field(name),
        IntExpr::Remaining => {
            return Err(DslError::Validation {
                message: "header_calc 不允许引用 remaining".into(),
            });
        }
        IntExpr::Add(a, b) => LenExpr::Add(
            Box::new(int_expr_to_len_expr(*a)?),
            Box::new(int_expr_to_len_expr(*b)?),
        ),
        IntExpr::Mul(a, k) => LenExpr::Mul(Box::new(int_expr_to_len_expr(*a)?), k),
    })
}

/// 是否为整数类型名。
fn is_int_type(s: &str) -> bool {
    matches!(
        s,
        "u8" | "u16" | "u32" | "u64" | "i8" | "i16" | "i32" | "i64" | "f32" | "f64" | "char"
    )
}

fn int_type_of(s: &str) -> ScalarType {
    match s {
        "u8" => ScalarType::U8,
        "u16" => ScalarType::U16,
        "u32" => ScalarType::U32,
        "u64" => ScalarType::U64,
        "i8" => ScalarType::I8,
        "i16" => ScalarType::I16,
        "i32" => ScalarType::I32,
        "i64" => ScalarType::I64,
        "f32" => ScalarType::F32,
        "f64" => ScalarType::F64,
        "char" => ScalarType::Char,
        _ => unreachable!("is_int_type 已过滤"),
    }
}

/// 字段上下文中保留的标识符（不可作为类型引用入口）。
fn is_reserved(s: &str) -> bool {
    crate::lexer::RESERVED.contains(&s)
}

impl ScalarType {
    /// 转长度前缀宽度（非 u8/u16/u32/u64 的类型由校验器拒绝）。
    pub fn into_prefix(self) -> LenPrefixWidth {
        match self {
            Self::U8 => LenPrefixWidth::U8,
            Self::U16 => LenPrefixWidth::U16,
            Self::U32 => LenPrefixWidth::U32,
            Self::U64 => LenPrefixWidth::U64,
            _ => LenPrefixWidth::U16,
        }
    }
}
