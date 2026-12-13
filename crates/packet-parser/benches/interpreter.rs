//! interpreter 基准（criterion）：chat.psl 编译产物对帧的完整解析。

#![allow(clippy::unwrap_used, clippy::expect_used)]
//!
//! 数字发布到 docs/performance.md（附环境与复现命令）。

use std::collections::BTreeMap;
use std::hint::black_box;
use std::sync::Arc;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use packet_dsl::parse;

/// 构造一条 CHAT 帧：u32 总长 + u16 msg_type + u32 json_len + json。
fn chat_frame(json: &[u8]) -> Bytes {
    let mut b = Vec::new();
    b.extend_from_slice(&((4 + 2 + 4 + json.len()) as u32).to_le_bytes());
    b.extend_from_slice(&1u16.to_le_bytes());
    b.extend_from_slice(&(json.len() as u32).to_le_bytes());
    b.extend_from_slice(json);
    Bytes::from(b)
}

fn bench_interpreter(c: &mut Criterion) {
    const CHAT: &str = include_str!("../../../protocols/examples/chat.psl");
    let schema = Arc::new(parse(CHAT).expect("chat.psl"));
    let mut compiler = packet_parser::ProgramCompiler::new(&schema);
    let mut programs = compiler.compile_all();
    let header = programs.remove("<header>").expect("header program");
    let variant = programs.remove("SimpleMessage").expect("variant program");
    let enums = schema.enums.clone();

    let frame = chat_frame(br#"{"order":"600000","px":12.34}"#);
    let frame_len = frame.len();

    let mut group = c.benchmark_group("interpreter");
    group.throughput(Throughput::Bytes(frame_len as u64));

    group.bench_function("chat_header", |b| {
        b.iter(|| {
            packet_parser::run(
                black_box(&header),
                black_box(&frame),
                0,
                &BTreeMap::new(),
                &enums,
            )
        })
    });

    group.bench_function("chat_header_plus_variant", |b| {
        b.iter(|| {
            let (_tree, end, scalars) = packet_parser::run(
                black_box(&header),
                black_box(&frame),
                0,
                &BTreeMap::new(),
                &enums,
            )?;
            packet_parser::run(
                black_box(&variant),
                black_box(&frame),
                end,
                &scalars,
                &enums,
            )
        })
    });

    group.finish();
}

criterion_group!(benches, bench_interpreter);
criterion_main!(benches);
