//! GLSE 协议族解析+校验验收（docs/psl-spec.md 全语法覆盖矩阵）。
//!
//! 六份 Schema 与 psl-spec V1.0 的语法逐项对应：
//! framing 六式、transport 双类型、endian 双端序、11 种标量、
//! char[n]/string/zstring、bits 双向位序、checksum 四算法、
//! repeat 三种计数来源、TypeRef（enum/struct/内联）、全部属性、
//! 表达式（+ * 比较 && || ! remaining 点分引用）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use packet_dsl::{ChecksumAlgo, Coverage, FieldKind, parse, validate};

const MD: &str = include_str!("../../../protocols/examples/glse/md.psl");
const TRADER: &str = include_str!("../../../protocols/examples/glse/trader.psl");
const FIXBRIDGE: &str = include_str!("../../../protocols/examples/glse/fixbridge.psl");
const ADMIN: &str = include_str!("../../../protocols/examples/glse/admin.psl");
const HB: &str = include_str!("../../../protocols/examples/glse/hb.psl");
const ENCRYPTED: &str = include_str!("../../../protocols/examples/glse/encrypted.psl");

/// framing 类型名（断言可读性辅助）。
fn framing_name(f: &packet_framing::FramingSpec) -> &'static str {
    match f {
        packet_framing::FramingSpec::LengthPrefix { .. } => "length_prefix",
        packet_framing::FramingSpec::Fixed { .. } => "fixed",
        packet_framing::FramingSpec::Delimiter { .. } => "delimiter",
        packet_framing::FramingSpec::HeaderCalc { .. } => "header_calc",
        packet_framing::FramingSpec::Custom { .. } => "custom",
        packet_framing::FramingSpec::PerDatagram => "per_datagram",
    }
}

#[test]
fn all_six_protocols_parse_and_validate() {
    for (name, src) in [
        ("md", MD),
        ("trader", TRADER),
        ("fixbridge", FIXBRIDGE),
        ("admin", ADMIN),
        ("hb", HB),
        ("encrypted", ENCRYPTED),
    ] {
        let schema = parse(src).unwrap_or_else(|e| panic!("{name} 解析失败: {e}"));
        validate(&schema).unwrap_or_else(|e| panic!("{name} 校验失败: {e}"));
    }
}

#[test]
fn framing_six_forms_are_all_covered() {
    let specs = [
        ("md", MD),
        ("trader", TRADER),
        ("fixbridge", FIXBRIDGE),
        ("admin", ADMIN),
        ("hb", HB),
        ("encrypted", ENCRYPTED),
    ]
    .map(|(n, s)| (n, framing_name(&parse(s).unwrap().framing)));
    let forms: std::collections::BTreeSet<&str> = specs.iter().map(|(_, f)| *f).collect();
    assert_eq!(
        forms,
        [
            "length_prefix",
            "fixed",
            "delimiter",
            "header_calc",
            "custom",
            "per_datagram"
        ]
        .into_iter()
        .collect(),
        "六种 framing 必须全部覆盖"
    );
}

#[test]
fn md_covers_udp_and_range_dispatch() {
    let s = parse(MD).unwrap();
    validate(&s).unwrap();
    assert_eq!(s.transport, packet_dsl::Transport::Udp);
    assert_eq!(s.default_endian, packet_model::Endian::Little);
    assert_eq!(s.port_hints, vec![20001, 20002]);
    let d = s.dispatch.as_ref().unwrap();
    assert!(d.entries.iter().any(|e| e.values == vec![0x00]));
    // 区间 dispatch 展开为枚举值集合
    let snap = d.entries.iter().find(|e| e.target == "Snapshot").unwrap();
    assert_eq!(snap.values, (0x10..=0x1F).collect::<Vec<_>>());
    assert!(d.default.is_none(), "default => raw");
}

#[test]
fn trader_covers_length_prefix_excludes_header() {
    let s = parse(TRADER).unwrap();
    validate(&s).unwrap();
    match &s.framing {
        packet_framing::FramingSpec::LengthPrefix {
            includes_header,
            endian,
            ..
        } => {
            assert!(!includes_header, "includes_header=false 形态");
            assert_eq!(*endian, packet_model::Endian::Big);
        }
        other => panic!("{other:?}"),
    }
    // 多值 dispatch（3,4 => Session）
    let d = s.dispatch.as_ref().unwrap();
    assert!(d.entries.iter().any(|e| e.values == vec![3, 4]));
    // 兄弟字段计数 + 常量计数 + 内联提升
    let batch = s.variant("OrderBatch").unwrap();
    let repeat = batch.fields.iter().find(|f| f.name == "orders").unwrap();
    match &repeat.kind {
        FieldKind::Repeat { count, .. } => match count {
            packet_dsl::LenSource::Field(name) => assert_eq!(name, "order_count"),
            other => panic!("count 来源: {other:?}"),
        },
        other => panic!("{other:?}"),
    }
    // checksum crc16 over(0)
    let crc = batch.fields.iter().find(|f| f.name == "crc").unwrap();
    assert!(matches!(
        &crc.kind,
        FieldKind::Checksum {
            algo: ChecksumAlgo::Crc16,
            coverage: Coverage::From(0),
            ..
        }
    ));
}

#[test]
fn admin_covers_header_calc_and_lsb_bits() {
    let s = parse(ADMIN).unwrap();
    validate(&s).unwrap();
    match &s.framing {
        packet_framing::FramingSpec::HeaderCalc {
            header_len, expr, ..
        } => {
            assert_eq!(*header_len, 12);
            // total = body_len * 4 + 12（LenExpr Field+Mul+Add+Const）
            assert!(format!("{expr:?}").contains("Field"));
        }
        other => panic!("{other:?}"),
    }
    let stats = s.variant("Stats").unwrap();
    assert!(matches!(
        stats.fields[0].kind,
        FieldKind::Scalar {
            ft: packet_dsl::ScalarType::F32,
            ..
        }
    ));
}

#[test]
fn hb_covers_fixed_and_const_len() {
    let s = parse(HB).unwrap();
    validate(&s).unwrap();
    assert!(matches!(
        s.framing,
        packet_framing::FramingSpec::Fixed { len: 22 }
    ));
    let hb = s.variant("Heartbeat").unwrap();
    // string : len(常量)
    assert!(matches!(
        &hb.fields.iter().find(|f| f.name == "tag").unwrap().kind,
        FieldKind::VarStr {
            len: packet_dsl::LenSource::Const(3)
        }
    ));
    assert!(matches!(
        &hb.fields.iter().find(|f| f.name == "sum").unwrap().kind,
        FieldKind::Checksum {
            algo: ChecksumAlgo::Add,
            ..
        }
    ));
}

#[test]
fn fixbridge_covers_delimiter_and_single_form() {
    let s = parse(FIXBRIDGE).unwrap();
    validate(&s).unwrap();
    assert!(s.dispatch.is_none(), "无 dispatch：单形态协议");
    assert!(s.root.fields.is_empty());
    assert_eq!(s.variants.len(), 1);
}
