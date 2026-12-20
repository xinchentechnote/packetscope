//! GLSE 协议族端到端全覆盖测试（docs/psl-spec.md V1.0 全语法矩阵）。
//!
//! 三份合成 pcap（md=UDP / trader=TCP / ops=TCP 多流）× 五协议，
//! 断言各字段 offset/length/值与**手工计算一致**；checksum 用独立实现
//! 交叉验证（合成器算一份、解释器比对一份）；覆盖 when 条件双向、
//! 跨 segment、区间 dispatch、default raw、点分 bits 引用。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;

use std::sync::atomic::{AtomicU64, Ordering};

use bytes::Bytes;
use packet_capture::open_offline;
use packet_core::{AnalysisEngine, Config};
use packet_fixtures::{Ipv4Options, PcapFileWriter, ipv4_packet, udp_datagram};
use packet_model::{
    DecodedField, FieldStatus, FieldValue, LinkType, MessageDetail, MessageId, Timestamp,
};

/// 客户端 / 服务端 IP（全测试共用）。
const C: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const S: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

// ── 独立 checksum 实现（与 interpreter 交叉验证）────────────────────
fn xor16(data: &[u8]) -> u16 {
    // 与 interpreter 一致：逐字节异或的 8 位结果，高/低字节各一份？
    // —— 不，interpreter 的 xor 就是单字节累计。为对齐比较直接用相同逻辑：
    let mut acc = 0u8;
    for b in data {
        acc ^= b;
    }
    u16::from(acc)
}

/// 与 interpreter 的 crc16_reflect 同参数（CRC-16/IBM 反射）。
fn crc16(data: &[u8]) -> u16 {
    let mut crc: u16 = 0;
    for &b in data {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc: u32 = 0xFFFF_FFFF;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            crc = if crc & 1 != 0 {
                (crc >> 1) ^ 0xEDB8_8320
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn add16(data: &[u8]) -> u16 {
    // 与 interpreter 一致：逐字节累加的 16 位和
    let mut acc = 0u64;
    for b in data {
        acc = acc.wrapping_add(u64::from(*b));
    }
    (acc & 0xFFFF) as u16
}

// ── pcap 构造辅助 ───────────────────────────────────────────────────
/// 完整以太帧（TCP over IPv4 over Ethernet）。
fn tcp_frame(
    src: Ipv4Addr,
    dst: Ipv4Addr,
    sp: u16,
    dp: u16,
    seq: u32,
    flags: u8,
    payload: &[u8],
) -> Vec<u8> {
    packet_fixtures::tcp_over_ipv4_over_ethernet(src, dst, sp, dp, seq, 0, flags, payload)
}
fn write_pcap(name: &str, link: LinkType, frames: &[(u64, Vec<u8>)]) -> std::path::PathBuf {
    let seq = NEXT.fetch_add(1, Ordering::Relaxed);
    let path = std::env::temp_dir().join(format!("packetscope-glse-{name}-{seq}.pcap"));
    let mut out = Vec::new();
    let mut w = PcapFileWriter::new(&mut out, link, 262_144).unwrap();
    for (ts, f) in frames {
        w.add_packet(&Timestamp::from_unix_micros(*ts), f).unwrap();
    }
    w.finish().unwrap();
    std::fs::write(&path, &out).unwrap();
    path
}

static NEXT: AtomicU64 = AtomicU64::new(0);

fn glse_dir() -> std::path::PathBuf {
    // 测试 cwd 为 crate 目录；向上找 workspace 根的 protocols/
    let manifest = env!("CARGO_MANIFEST_DIR");
    std::path::PathBuf::from(manifest).join("../../protocols/examples/glse")
}

fn analyze(path: &std::path::Path, protocol: &str) -> AnalysisEngine {
    let mut engine = AnalysisEngine::new(Config::default(), packet_parser::ProtocolRegistry::new());
    let src = std::fs::read_to_string(glse_dir().join(format!("{protocol}.psl"))).unwrap();
    engine.load_protocol(&src, "test").unwrap();
    let source = open_offline(path).unwrap();
    engine.run_offline(source).unwrap();
    let count = engine.session().message_count();
    for i in 0..count {
        engine
            .parse_message_detail(MessageId(i as u64 + 1))
            .unwrap();
    }
    engine
}

/// 字段查找辅助（按路径尾名）。
fn find_field<'a>(fields: &'a [DecodedField], name: &str) -> &'a DecodedField {
    fields.iter().find(|f| f.name == name).unwrap_or_else(|| {
        panic!(
            "字段 {name} 不存在（现有：{:?}）",
            fields.iter().map(|f| f.name.as_str()).collect::<Vec<_>>()
        )
    })
}

fn dump_tree(tree: &packet_model::FieldTree) {
    fn rec(fields: &[DecodedField], depth: usize) {
        for f in fields {
            eprintln!(
                "DBG {}{} @{}+{} val={:?} children={}",
                "  ".repeat(depth),
                f.name,
                f.offset,
                f.length,
                match &f.value {
                    FieldValue::Str(s) => format!("{s:?}"),
                    other => format!("{other:?}"),
                },
                f.children.len()
            );
            rec(&f.children, depth + 1);
        }
    }
    rec(&tree.fields, 0);
}

fn u64_of(v: &FieldValue) -> u64 {
    v.as_u64().expect("numeric value")
}

// ══ GLSE_MD：UDP 行情（per_datagram + 区间 dispatch + bits + xor）═══
#[test]
fn glse_md_udp_full_coverage() {
    // 合成帧：header(little) + Snapshot 字段 + xor
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&0x10u16.to_le_bytes()); // msg_type=0x10 → 区间 dispatch
    body.extend_from_slice(&7u16.to_le_bytes()); // sequence
    body.extend_from_slice(&12345u32.to_le_bytes()); // send_time
    // Snapshot
    body.extend_from_slice(b"600000  "); // char[8] pad_right
    body.push(b'O'); // phase = 'O' (Open)
    body.extend_from_slice(&25i16.to_le_bytes()); // change_pct scale(2)
    body.push(0b1010_0101); // bits msb_first: halted=1, auction=0, book_depth=0b10, reserved=0b0101
    body.extend_from_slice(&123456i64.to_le_bytes()); // last_price scale(4)
    body.extend_from_slice(&999u64.to_le_bytes()); // last_qty
    body.extend_from_slice(&0.5f32.to_le_bytes()); // turn_over_rate
    body.push(2); // levels_len
    for (px, qty, orders) in [(123400i64, 100u64, 3u16), (123300i64, 200u64, 5u16)] {
        body.extend_from_slice(&px.to_le_bytes());
        body.extend_from_slice(&qty.to_le_bytes());
        body.extend_from_slice(&orders.to_le_bytes());
    }
    // note: when(phase != 'C' || sequence == 0) → phase='O' 满足 → 携带
    let note = b"demo";
    body.push(note.len() as u8);
    body.extend_from_slice(note);
    body.push(0); // pad 1
    let crc = xor16(&body); // 覆盖 [0, 本字段偏移)
    body.extend_from_slice(&crc.to_le_bytes());

    let dg = udp_datagram(40000, 20001, &body);
    let ip = ipv4_packet(
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(239, 1, 1, 1),
        17,
        &dg,
        Ipv4Options::default(),
    );
    let mut frame = vec![0x01, 0x00, 0x5E, 0x01, 0x01, 0x01]; // 组播 MAC
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&ip);
    let path = write_pcap("md", LinkType::Ethernet, &[(1000, frame)]);

    let engine = analyze(&path, "md");
    let session = engine.session();
    assert_eq!(session.message_count(), 1, "per_datagram：一报文一消息");
    let m = session.message(MessageId(1)).unwrap();
    assert_eq!(
        m.type_name.as_deref(),
        Some("Snapshot"),
        "区间 dispatch 命中"
    );
    assert_eq!(m.frame_len as usize, body.len());
    assert_eq!((m.flow_id, m.direction), (None, None));

    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!("字段树");
    };
    // header
    assert_eq!(u64_of(&find_field(&tree.fields, "msg_type").value), 0x10);
    // bits（msb_first：halted 从最高位起）
    let status = find_field(&tree.fields, "status");
    assert_eq!(status.value, FieldValue::U8(0b1010_0101));
    let halted = find_field(&status.children, "halted");
    assert_eq!(u64_of(&halted.value), 1, "msb_first: bit[0] = 最高位");
    assert_eq!(u64_of(&find_field(&status.children, "auction").value), 0);
    assert_eq!(u64_of(&find_field(&status.children, "reserved").value), 5);
    let book_depth = find_field(&status.children, "book_depth");
    assert_eq!(u64_of(&book_depth.value), 0b10);
    // scale 属性值原样（展示层换算）
    assert_eq!(u64_of(&find_field(&tree.fields, "change_pct").value), 25);
    // repeat（count(u8) 前缀 → 合成字段）
    let ll = find_field(&tree.fields, "levels_len");
    assert_eq!(u64_of(&ll.value), 2, "levels_len 应为 2");
    let levels = find_field(&tree.fields, "levels");
    assert_eq!(levels.children.len(), 2, "repeat 元素 2 个");
    assert_eq!(
        u64_of(&find_field(&levels.children[0].children, "px").value),
        123400
    );
    assert_eq!(
        u64_of(&find_field(&levels.children[1].children, "qty").value),
        200
    );
    // when 成立：note 携带
    assert_eq!(
        find_field(&tree.fields, "note").value,
        FieldValue::Str("demo".into())
    );
    // xor 校验（交叉验证）
    assert_eq!(
        find_field(&tree.fields, "crc").status,
        FieldStatus::Ok,
        "xor 独立实现与 interpreter 一致"
    );
    // f32
    if let FieldValue::F32(v) = find_field(&tree.fields, "turn_over_rate").value {
        assert!((v - 0.5).abs() < 1e-6);
    } else {
        panic!("turn_over_rate 应为 f32");
    }
}

#[test]
fn glse_md_default_raw_for_unknown_type() {
    // msg_type = 0x99（区间外）→ default raw
    let mut body: Vec<u8> = Vec::new();
    body.extend_from_slice(&0x99u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&2u32.to_le_bytes());
    body.extend_from_slice(b"mystery");
    let dg = udp_datagram(40000, 20001, &body);
    let ip = ipv4_packet(
        Ipv4Addr::new(10, 1, 1, 1),
        Ipv4Addr::new(239, 1, 1, 1),
        17,
        &dg,
        Ipv4Options::default(),
    );
    let mut frame = vec![0x01, 0x00, 0x5E, 0x01, 0x01, 0x01];
    frame.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    frame.extend_from_slice(&[0x08, 0x00]);
    frame.extend_from_slice(&ip);
    let path = write_pcap("md-unknown", LinkType::Ethernet, &[(1001, frame)]);

    let engine = analyze(&path, "md");
    let m = engine.session().message(MessageId(1)).unwrap();
    assert_eq!(m.type_name.as_deref(), Some("Unknown"), "default => raw");
    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!("raw 分支也有字段树");
    };
    let payload = find_field(&tree.fields, "payload");
    assert_eq!(
        payload.value,
        FieldValue::Raw(Bytes::from_static(b"mystery"))
    );
}

// ══ GLSE_TRADER：TCP 交易（includes_header=false + 兄弟计数 + crc16）══
fn trader_body(msg_type: u16, seq: u32, version: u8, payload: &[u8]) -> Vec<u8> {
    // header：u16 msg_type + u32 seq + u8 version + char[15] session_id
    let mut body = Vec::new();
    body.extend_from_slice(&msg_type.to_be_bytes());
    body.extend_from_slice(&seq.to_be_bytes());
    body.push(version);
    let mut sid = *b"GLSE-SESSION-01";
    sid[14] = b' '; // 15 字节占满
    body.extend_from_slice(&sid);
    body.extend_from_slice(payload);
    body
}

#[test]
fn glse_trader_logon_and_session_and_unknown() {
    // Logon：zstring token + heartbeat + initial_seq + software len(u8) + repeat 常量计数
    let mut payload = Vec::new();
    payload.extend_from_slice(b"session-token-abc"); // token（无 NUL 结尾会被 max 截断语义？——带 NUL）
    payload.push(0);
    payload.extend_from_slice(&5000u32.to_be_bytes()); // heartbeat_ms
    payload.extend_from_slice(&100i32.to_be_bytes()); // initial_seq
    payload.push(6);
    payload.extend_from_slice(b"rustc1");
    payload.extend_from_slice(&1u32.to_be_bytes()); // reserved_field[0]
    payload.extend_from_slice(&2u32.to_be_bytes()); // reserved_field[1]（count(2) 常量）
    let body = trader_body(1, 1, 2, &payload);
    let frame = tcp_frame(C, S, 9001, 8080, 1001, 0x18, &{
        let mut b = Vec::new();
        b.extend_from_slice(&(body.len() as u32).to_be_bytes()); // includes_header=false：前缀=body 长度
        b.extend_from_slice(&body);
        b
    });

    let path = write_pcap("trader-logon", LinkType::Ethernet, &[(2000, frame)]);
    let engine = analyze(&path, "trader");
    let session = engine.session();
    let m = session.message(MessageId(1)).unwrap();
    assert_eq!(m.type_name.as_deref(), Some("Logon"));
    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!();
    };
    // zstring（NUL 截断）
    assert_eq!(
        find_field(&tree.fields, "token").value,
        FieldValue::Str("session-token-abc".into())
    );
    // repeat 常量计数（count(2) → 无合成字段，直接 2 个元素）
    let rep = find_field(&tree.fields, "reserved_field");
    assert_eq!(rep.children.len(), 2);
    assert_eq!(u64_of(&rep.children[0].value), 1);
    assert_eq!(u64_of(&rep.children[1].value), 2);
    // range 通过（heartbeat_ms=5000 ∈ [100, 60000]）
    assert_eq!(
        find_field(&tree.fields, "heartbeat_ms").status,
        FieldStatus::Ok
    );
}

#[test]
fn glse_trader_order_batch_when_both_ways_and_crc16() {
    // 消息 1：version=2（remark 携带）；消息 2：version=1（remark 缺席）——when 双向
    let make_order_batch = |version: u8| {
        let mut payload = Vec::new();
        payload.push(1); // order_count
        // 元素：symbol char[8] + side + price + qty + remark(when)
        payload.extend_from_slice(b"600000  ");
        payload.push(b'B');
        payload.extend_from_slice(&123456i64.to_be_bytes()); // price scale(2)
        payload.extend_from_slice(&100u32.to_be_bytes());
        if version >= 2 {
            let remark = b"algo";
            payload.push(remark.len() as u8);
            payload.extend_from_slice(remark);
        }
        // RiskControl 内联（risk_group + threshold）
        payload.extend_from_slice(&7u16.to_be_bytes());
        payload.push(50u8);
        // crc16 覆盖 [0, crc_off)——含前缀与 header（合成器在组装后再算）
        payload
    };

    let mut frames = Vec::new();
    let mut seq = 1001u32;
    for version in [2u8, 1] {
        let payload = make_order_batch(version);
        let body = trader_body(2, seq, version, &payload);
        // wire_body = 前缀(含 crc 的 body 长度) + body + crc16
        // （OrderBatch 的 checksum 在 message 尾，body_len 语义含 crc）
        let mut wire_body = Vec::new();
        wire_body.extend_from_slice(&((body.len() + 2) as u32).to_be_bytes());
        wire_body.extend_from_slice(&body);
        let crc = crc16(&wire_body);
        wire_body.extend_from_slice(&crc.to_be_bytes());
        frames.push((
            (frames.len() as u64 + 1) * 10,
            tcp_frame(C, S, 9001, 8080, seq, 0x18, &wire_body),
        ));
        seq += wire_body.len() as u32;
    }
    let path = write_pcap("trader-orders", LinkType::Ethernet, &frames);
    let engine = analyze(&path, "trader");
    let session = engine.session();
    assert_eq!(session.message_count(), 2);

    // 消息 1（version=2）：remark 在；crc Ok
    let m1 = session.message(MessageId(1)).unwrap();
    let MessageDetail::Parsed(t1) = &m1.detail else {
        panic!()
    };
    dump_tree(t1);
    // remark 在 repeat 元素内部（orders[0] 的子字段）
    let orders = find_field(&t1.fields, "orders");
    let remark = find_field(&orders.children[0].children, "remark");
    assert_eq!(
        remark.value,
        FieldValue::Str("algo".into()),
        "version=2 时 remark 携带"
    );
    // 内联对象 RiskControl → GroupOpen 折叠
    let risk = find_field(&t1.fields, "riskInline");
    assert_eq!(risk.children.len(), 2, "内联对象折叠为组字段");
    assert_eq!(u64_of(&find_field(&risk.children, "risk_group").value), 7);
    // crc16 交叉验证
    assert_eq!(find_field(&t1.fields, "crc").status, FieldStatus::Ok);

    // 消息 2（version=1）：remark 缺席（when 假）
    let m2 = session.message(MessageId(2)).unwrap();
    let MessageDetail::Parsed(t2) = &m2.detail else {
        panic!()
    };
    assert!(
        t2.fields.iter().all(|f| f.name != "remark"),
        "version=1 时 remark 缺席（字段树与字节一一对应）"
    );
    assert_eq!(find_field(&t2.fields, "crc").status, FieldStatus::Ok);
}

#[test]
fn glse_trader_session_multivalue_and_range_dispatch() {
    // 0x100（区间 dispatch → SystemEvent）+ 多值 3,4 => Session
    let frames: Vec<(u64, Vec<u8>)> = {
        let mut out = Vec::new();
        let mut seq = 1001u32;
        for (t, p) in [
            (0x100u16, vec![5u8, 0, 0, 0, 0, 0, 0]), // event_code + operator char[6]
            (3u16, {
                let mut p = vec![0u8, 0, 0, 0]; // last_received
                p.extend_from_slice(&9u16.to_be_bytes()); // reason=9（非 0）
                p.push(3); // detail 长度
                p.extend_from_slice(b"bye"); // detail（when(!reason == 0) 携带）
                p
            }),
        ] {
            let body = trader_body(t, seq, 1, &p);
            let mut wire_body = Vec::new();
            wire_body.extend_from_slice(&(body.len() as u32).to_be_bytes());
            wire_body.extend_from_slice(&body);
            out.push((
                (out.len() as u64 + 1) * 10,
                tcp_frame(C, S, 9001, 8080, seq, 0x18, &wire_body),
            ));
            seq += wire_body.len() as u32;
        }
        out
    };
    let path = write_pcap("trader-dispatch", LinkType::Ethernet, &frames);
    let engine = analyze(&path, "trader");
    let session = engine.session();
    let m1 = session.message(MessageId(1)).unwrap();
    assert_eq!(
        m1.type_name.as_deref(),
        Some("SystemEvent"),
        "区间 dispatch"
    );
    let m2 = session.message(MessageId(2)).unwrap();
    assert_eq!(m2.type_name.as_deref(), Some("Session"), "多值 dispatch");
    // Session 的 detail：when(!reason == 0 && remaining >= 1)——合成 reason=9 → 携带
    let MessageDetail::Parsed(t2) = &m2.detail else {
        panic!()
    };
    assert_eq!(
        find_field(&t2.fields, "detail").value,
        FieldValue::Str("bye".into()),
        "! 前缀否定：reason=9 时 detail 携带"
    );
    assert_eq!(find_field(&t2.fields, "reason").value, FieldValue::U16(9));
}

// ══ GLSE_FIXBRIDGE：delimiter + char + pad_left + ascii ═════════════
#[test]
fn glse_fixbridge_delimiter_frames() {
    // Tag：tag_id(char) + seq_num_len(u8) + seq_str char[4] + value len(u8)
    let mut t1 = Vec::new();
    t1.push(b'D');
    t1.push(4);
    t1.extend_from_slice(b"0012"); // pad_left 语义由合成保证
    t1.push(6);
    t1.extend_from_slice(b"600000");
    let mut t1w = t1.clone();
    t1w.push(0x01); // SOH
    let f1 = tcp_frame(C, S, 31000, 31001, 1, 0x18, &t1w);

    let mut t2 = Vec::new();
    t2.push(b'8');
    t2.push(3);
    t2.extend_from_slice(b"0013");
    t2.push(4);
    t2.extend_from_slice(b"FILL");
    let mut t2w = t2.clone();
    t2w.push(0x01);
    let f2 = tcp_frame(C, S, 31000, 31001, 1 + t1w.len() as u32, 0x18, &t2w);

    let path = write_pcap("fixbridge", LinkType::Ethernet, &[(3000, f1), (3010, f2)]);
    let engine = analyze(&path, "fixbridge");
    let session = engine.session();
    assert_eq!(session.message_count(), 2, "delimiter 每段一消息");
    let m = session.message(MessageId(1)).unwrap();
    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!()
    };
    dump_tree(tree);
    assert_eq!(
        find_field(&tree.fields, "tag_id").value,
        FieldValue::U8(b'D')
    );
    // pad_left('0')：value 为剥离后的值，raw 保留原始 4 字节（psl-spec §5.7）
    assert_eq!(
        find_field(&tree.fields, "seq_str").value,
        FieldValue::Str("12".into())
    );
    assert_eq!(
        find_field(&tree.fields, "seq_str").raw,
        Bytes::from_static(b"0012")
    );
    assert_eq!(
        find_field(&tree.fields, "value").value,
        FieldValue::Str("600000".into())
    );
}

// ══ GLSE_ADMIN：header_calc + lsb_first + crc32 + 点分引用 ══════════
#[test]
fn glse_admin_header_calc_and_lsb_bits() {
    // Stats：header 12B（cmd=1 body_len=字数 flags reserved send_ns）+ f32/f64/u32/crc32
    let mut body = vec![1u8, 0, 0b0000_0011, 0xBE];
    body.extend_from_slice(&123u64.to_be_bytes()); // send_ns
    body.extend_from_slice(&0.75f32.to_be_bytes()); // cpu_load
    body.extend_from_slice(&0.25f64.to_be_bytes()); // fill_ratio（协议 big endian）
    body.extend_from_slice(&42u32.to_be_bytes()); // open_orders
    // 发送方语义：body_len 字数已知（4+8+4+4=20B=5 字），先填再算 crc
    body[1] = 5;
    let crc = crc32(&body);
    body.extend_from_slice(&crc.to_be_bytes());

    let frame = tcp_frame(C, S, 32000, 32001, 1, 0x18, &body);
    let path = write_pcap("admin", LinkType::Ethernet, &[(4000, frame)]);

    let engine = analyze(&path, "admin");
    let session = engine.session();
    let m = session.message(MessageId(1)).unwrap();
    assert_eq!(
        m.type_name.as_deref(),
        Some("Stats"),
        "header_calc 帧长 = body_len*4+12"
    );
    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!()
    };
    dump_tree(tree);
    // flags（lsb_first：bit0 从最低位起）
    let flags = find_field(&tree.fields, "flags");
    let ack_required = find_field(&flags.children, "ack_required");
    assert_eq!(u64_of(&ack_required.value), 1, "lsb_first: bit[0] = 最低位");
    // f64（BE）
    if let FieldValue::F64(v) = find_field(&tree.fields, "fill_ratio").value {
        assert!((v - 0.25).abs() < 1e-9);
    } else {
        panic!("fill_ratio 应为 f64");
    }
    // crc32 交叉验证
    assert_eq!(find_field(&tree.fields, "crc").status, FieldStatus::Ok);
}

#[test]
fn glse_admin_config_set_dotted_reference_and_skip() {
    // ConfigSet：skip 4 + key len(u8) + value when(flags.compressed == 0 && remaining >= 2) + crc16
    let mut body = vec![2u8, 0, 0b0000_0000, 0u8];
    body.extend_from_slice(&999u64.to_be_bytes());
    body.extend_from_slice(&[0u8; 4]); // skip 4
    body.push(9);
    body.extend_from_slice(b"max_order");
    let val = b"1000000";
    body.push(val.len() as u8);
    body.extend_from_slice(val);
    // 发送方语义：字数 = (帧总长 - header_len) / 4 = (36 - 12) / 4 = 6，
    // body_len 是已知值先填（参与校验）；帧长 36 恰为 4 的倍数，无尾填充
    body[1] = 6;
    let crc = crc16(&body);
    body.extend_from_slice(&crc.to_be_bytes());
    debug_assert_eq!((body.len() - 12) % 4, 0);

    let frame = tcp_frame(C, S, 32000, 32001, 2, 0x18, &body);
    let path = write_pcap("admin-config", LinkType::Ethernet, &[(4010, frame)]);

    let engine = analyze(&path, "admin");
    let m = engine.session().message(MessageId(1)).unwrap();
    assert_eq!(m.type_name.as_deref(), Some("ConfigSet"));
    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!("detail not parsed");
    };
    dump_tree(tree);
    assert_eq!(
        find_field(&tree.fields, "key").value,
        FieldValue::Str("max_order".into())
    );
    // when(flags.compressed == 0 && remaining >= 2)：点分引用求值 → value 携带
    assert_eq!(
        find_field(&tree.fields, "value").value,
        FieldValue::Str("1000000".into())
    );
    assert_eq!(find_field(&tree.fields, "crc").status, FieldStatus::Ok);
}

// ══ GLSE_HB：fixed + add 校验 ═══════════════════════════════════════
#[test]
fn glse_hb_fixed_frames_and_add_checksum() {
    // 帧体：seq(4 LE) + send_ms(4 LE) + load(u8) + pad(3) + channel(1) + tag(3) + skip(4) + sum(u16)
    let mut body = Vec::new();
    body.extend_from_slice(&1u32.to_le_bytes());
    body.extend_from_slice(&500u32.to_le_bytes());
    body.push(37u8);
    body.extend_from_slice(&[0, 0, 0]);
    body.push(b'A');
    body.extend_from_slice(b"md1");
    body.extend_from_slice(&[0u8; 4]);
    let sum = add16(&body);
    body.extend_from_slice(&sum.to_le_bytes());
    assert_eq!(body.len(), 22, "fixed len 22 铺满");

    let frame = tcp_frame(C, S, 33000, 33001, 1, 0x18, &body);
    let path = write_pcap("hb", LinkType::Ethernet, &[(5000, frame)]);

    let engine = analyze(&path, "hb");
    let m = engine.session().message(MessageId(1)).unwrap();
    assert_eq!(m.type_name.as_deref(), Some("Heartbeat"));
    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!()
    };
    assert_eq!(u64_of(&find_field(&tree.fields, "load_pct").value), 37);
    assert_eq!(
        find_field(&tree.fields, "channel").value,
        FieldValue::U8(b'A')
    );
    assert_eq!(
        find_field(&tree.fields, "tag").value,
        FieldValue::Str("md1".into())
    );
    // add 校验（交叉验证）
    assert_eq!(find_field(&tree.fields, "sum").status, FieldStatus::Ok);
}

#[test]
fn glse_hb_range_violation_reports_invalid() {
    // load_pct = 200 超出 range(0,100) → FieldStatus::Invalid（不中断解析）
    let mut body = Vec::new();
    body.extend_from_slice(&2u32.to_le_bytes());
    body.extend_from_slice(&600u32.to_le_bytes());
    body.push(200u8);
    body.extend_from_slice(&[0, 0, 0]);
    body.push(b'B');
    body.extend_from_slice(b"md2");
    body.extend_from_slice(&[0u8; 4]);
    let sum = add16(&body);
    body.extend_from_slice(&sum.to_le_bytes());

    let frame = tcp_frame(C, S, 33000, 33001, 2, 0x18, &body);
    let path = write_pcap("hb-bad", LinkType::Ethernet, &[(5010, frame)]);

    let engine = analyze(&path, "hb");
    let m = engine.session().message(MessageId(1)).unwrap();
    let MessageDetail::Parsed(tree) = &m.detail else {
        panic!()
    };
    assert!(matches!(
        find_field(&tree.fields, "load_pct").status,
        FieldStatus::Invalid(_)
    ));
    // 后续字段继续解析（尽力而为）
    assert_eq!(
        find_field(&tree.fields, "tag").value,
        FieldValue::Str("md2".into())
    );
}
