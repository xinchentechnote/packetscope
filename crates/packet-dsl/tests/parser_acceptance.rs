//! parser 验收：仓库示例协议全文解析（psl-spec 冻结语法的真实用例）。
//!
//! chat.psl / sse_order.psl 用 `include_str!` 内嵌——示例文件与解析器
//! 同步演进（改坏语法立即测试失败）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use packet_dsl::{ChecksumAlgo, FieldKind, ScalarType, parse, validate};
use packet_framing::FramingSpec;
use packet_model::DisplayHint;

const CHAT: &str = include_str!("../../../protocols/examples/chat.psl");
const SSE_ORDER: &str = include_str!("../../../protocols/examples/sse_order.psl");

#[test]
fn chat_psl_parses_fully() {
    let schema = parse(CHAT).expect("chat.psl 解析失败");
    assert_eq!(schema.name, "CHAT");
    assert_eq!(schema.version.to_string(), "v0.1.0");
    assert_eq!(schema.port_hints, vec![8080]);
    assert!(matches!(
        schema.framing,
        FramingSpec::LengthPrefix {
            includes_header: true,
            ..
        }
    ));
    assert_eq!(schema.root.fields.len(), 1, "header: msg_type");
    assert_eq!(schema.dispatch.as_ref().expect("dispatch").entries.len(), 1);
    assert!(schema.variants.contains_key("SimpleMessage"));
    let m = &schema.variants["SimpleMessage"];
    assert!(matches!(m.fields[0].kind, FieldKind::VarStr { .. }));
}

#[test]
fn sse_order_psl_parses_fully() {
    let schema = parse(SSE_ORDER).expect("sse_order.psl 解析失败");
    assert_eq!(schema.name, "SSE_ORDER");
    assert_eq!(schema.version.to_string(), "v1.2.0");
    assert_eq!(schema.port_hints, vec![9001, 9002]);

    match &schema.framing {
        FramingSpec::LengthPrefix {
            offset,
            len_bytes,
            includes_header,
            max_len,
            ..
        } => {
            assert_eq!(offset, &0);
            assert_eq!(len_bytes, &packet_framing::LenWidth::U32);
            assert!(includes_header);
            assert_eq!(max_len, &1_048_576);
        }
        other => panic!("expected length_prefix, got {other:?}"),
    }

    // header：3 标量 + bits 组
    assert_eq!(schema.root.fields.len(), 4);
    assert!(matches!(schema.root.fields[3].kind, FieldKind::Bits { .. }));

    let d = schema.dispatch.as_ref().expect("dispatch");
    assert_eq!(d.entries.len(), 3);
    assert!(d.default.is_none(), "default => raw 解析为 None");

    let side = schema.enums.get("Side").expect("enum Side");
    assert_eq!(side.base, ScalarType::Char);
    assert_eq!(side.variants.len(), 2);

    let si = schema.structs.get("SessionInfo").expect("struct");
    assert!(matches!(
        si.fields[0].kind,
        FieldKind::FixStr { len: 20, .. }
    ));

    let ord = schema.variant("OrderRequest").expect("variant");
    assert!(matches!(
        ord.fields[0].kind,
        FieldKind::TypeRef { ref type_name, .. } if type_name == "SessionInfo"
    ));
    assert!(matches!(
        ord.fields[3].kind,
        FieldKind::Scalar {
            ft: ScalarType::I64,
            ..
        }
    ));
    assert_eq!(
        ord.fields[3].display,
        DisplayHint::Scaled { decimals: 4 },
        "price : scale(4)"
    );
    // u8 levels_len（显式计数字段）
    assert!(matches!(
        ord.fields[5].kind,
        FieldKind::Scalar {
            ft: ScalarType::U8,
            ..
        }
    ));
    let rep = &ord.fields[6];
    assert!(matches!(rep.kind, FieldKind::Repeat { .. }));
    assert!(
        schema.structs.contains_key("levelsItem"),
        "repeat 块内联提升"
    );
    assert!(matches!(ord.fields[7].kind, FieldKind::VarStr { .. }));
    assert!(matches!(
        ord.fields[8].kind,
        FieldKind::ZStr { max_len: 64 }
    ));
    assert!(matches!(
        ord.fields[9].kind,
        FieldKind::Checksum {
            algo: ChecksumAlgo::Crc16,
            ..
        }
    ));

    let rep = schema.variant("ExecutionReport").expect("variant");
    assert!(rep.fields[5].when.is_some(), "text 字段带 when 条件");
}

#[test]
fn example_protocols_pass_validation() {
    for (name, src) in [("chat", CHAT), ("sse_order", SSE_ORDER)] {
        let schema = parse(src).expect(name);
        validate(&schema).unwrap_or_else(|e| panic!("{name} 校验失败: {e}"));
    }
}

#[test]
fn validation_rejects_bad_references() {
    // dispatch 目标不存在
    let src = r#"
protocol T v0.1.0 {
    transport tcp;
    framing fixed { len 64; }
    header { u16 msg_type; }
    dispatch msg_type {
        1 => NoSuchMessage;
    }
    message M { u8 x; }
}
"#;
    let schema = parse(src).unwrap();
    let err = validate(&schema).unwrap_err();
    assert!(err.to_string().contains("NoSuchMessage"));
}

#[test]
fn validation_rejects_bits_width_mismatch() {
    let src = r#"
protocol T v0.1.0 {
    transport tcp;
    framing per_datagram;
    message M {
        bits u8 flags {
            bit[3] a;
            bit[3] b;
        }
    }
}
"#;
    let schema = parse(src).unwrap();
    let err = validate(&schema).unwrap_err();
    assert!(err.to_string().contains("位宽之和 6"), "实得: {err}");
}

#[test]
fn validation_rejects_missing_len_field() {
    let src = r#"
protocol T v0.1.0 {
    transport tcp;
    framing per_datagram;
    message M {
        string s : len(no_such_field);
    }
}
"#;
    let schema = parse(src).unwrap();
    let err = validate(&schema).unwrap_err();
    assert!(err.to_string().contains("no_such_field"));
}

#[test]
fn syntax_errors_are_positioned() {
    let err = parse("protocol X v1.0.0 {").unwrap_err();
    assert!(err.to_string().contains("期望"));
    let err = parse("protocol X v1.0.0 { nonsense; }").unwrap_err();
    assert!(err.to_string().contains("顶层"));
}

#[test]
fn attribute_errors_are_positioned() {
    let src = r#"
protocol T v0.1.0 {
    transport tcp;
    framing per_datagram;
    message M {
        u8 a : bogus(1);
    }
}
"#;
    let err = parse(src).unwrap_err();
    assert!(err.to_string().contains("bogus"), "错误指明未知属性名");
}

#[test]
fn references_are_scoped_and_integer_typed() {
    for (fields, reference) in [
        ("string x : len(size);", "size"),
        ("f32 rate; repeat u8 xs : count(rate);", "rate"),
        (
            "u8 flag; u8 x : when(flag == 0 || missing == 2);",
            "missing",
        ),
        (
            "bits u8 flags { bit[8] value; } u8 x : when(flags.missing == 0);",
            "flags.missing",
        ),
        ("repeat u8 xs : count(n); u8 n;", "n"),
    ] {
        let src = format!(
            "protocol T v1.0.0 {{ transport tcp; framing fixed {{ len 16; }} struct Other {{u8 size;}} message M {{\n{fields}\n}} }}"
        );
        let error = packet_dsl::parse_validated(&src).unwrap_err().to_string();
        assert!(
            error.contains("2:") && error.contains("M.") && error.contains(reference),
            "{error}"
        );
    }
}

#[test]
fn struct_graph_accepts_shared_nodes_and_rejects_recursion() {
    for (defs, ok) in [
        ("struct A { u8 n; } struct B { A first; A second; }", true),
        ("struct A { B next; } struct B { A prev; }", false),
        ("struct B { repeat B items : count(2); }", false),
    ] {
        let src = format!(
            "protocol T v1.0.0 {{ transport tcp; framing fixed {{ len 8; }} {defs} message M {{ B obj; }} }}"
        );
        let result = packet_dsl::parse_validated(&src);
        if ok {
            result.unwrap();
        } else {
            assert!(result.unwrap_err().to_string().contains("递归"));
        }
    }
}

#[test]
fn header_calc_rejects_dynamic_or_inconsistent_layout() {
    for fields in [
        "u8 n;",
        "u8 n; u8 ext : when(n == 1);",
        "u8 n; string s : len(n);",
        "f32 n;",
    ] {
        let src = format!(
            "protocol T v1.0.0 {{ transport tcp; framing header_calc {{header_len 2; total = n + 2;}} header {{ {fields} }} message M {{ u8 x; }} }}"
        );
        assert!(packet_dsl::parse_validated(&src).is_err());
    }
}

#[test]
fn exchange_algorithm_and_fixed_string_constraints_are_checked() {
    for declaration in [
        r#"checksum u32 sum : "SZSE_BNI";"#,
        r#"checksum u16 sum : "SSE_BIN";"#,
        r#"checksum u32 sum : "SZSE_BIN", over(8);"#,
        r#"u32 n : equals("010");"#,
        r#"char[2] id : equals("010");"#,
    ] {
        let src = format!(
            "protocol T v1.0.0 {{ transport tcp; endian big; framing fixed {{ len 8; }} message M {{ {declaration} }} }}"
        );
        assert!(packet_dsl::parse_validated(&src).is_err(), "{declaration}");
    }
}
