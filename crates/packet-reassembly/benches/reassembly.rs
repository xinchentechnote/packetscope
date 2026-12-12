//! reassembly 基准（criterion）：
//! - `in_order`：顺序流（最高吞吐路径，O(1) fast path）
//! - `out_of_order`：乱序流（BTreeMap 插入 + drain）
//! - `retransmit`：完全重传流（负 delta 判定）
//!
//! 数字发布到 docs/performance.md（附环境与复现命令）。

use std::hint::black_box;

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use packet_model::{PacketId, Timestamp};
use packet_reassembly::{ReassemblyConfig, TcpStreamBuffer};

const TS: Timestamp = Timestamp::UNIX_EPOCH;

/// N 字节 payload、M 个段的顺序流。
fn run_in_order(b: &mut TcpStreamBuffer, segments: &[(u32, Vec<u8>)]) {
    b.on_syn(0);
    let mut pkt = PacketId(1);
    for (seq, payload) in segments {
        b.on_segment(
            seq.wrapping_add(1),
            Bytes::copy_from_slice(payload),
            pkt,
            TS,
        );
        pkt.0 += 1;
    }
}

fn bench_reassembly(c: &mut Criterion) {
    let payload: Vec<u8> = vec![0x41; 64];
    let n = 200;
    let segments: Vec<(u32, Vec<u8>)> = (0..n).map(|i| (i * 64, payload.clone())).collect();
    let total = n * 64;

    let mut group = c.benchmark_group("reassembly");
    group.throughput(Throughput::Bytes(total as u64));

    group.bench_function("in_order_200x64B", |b| {
        b.iter_batched(
            || TcpStreamBuffer::new(ReassemblyConfig::default()),
            |mut buf| run_in_order(black_box(&mut buf), black_box(&segments)),
            criterion::BatchSize::SmallInput,
        )
    });

    // 乱序：偶数段先到，奇数段后到（两轮填洞）
    group.bench_function("out_of_order_200x64B", |b| {
        b.iter_batched(
            || TcpStreamBuffer::new(ReassemblyConfig::default()),
            |mut buf| {
                buf.on_syn(0);
                let mut pkt = PacketId(1);
                for (seq, p) in segments.iter().skip(1).step_by(2) {
                    buf.on_segment(seq.wrapping_add(1), Bytes::copy_from_slice(p), pkt, TS);
                    pkt.0 += 1;
                }
                for (seq, p) in segments.iter().step_by(2) {
                    buf.on_segment(seq.wrapping_add(1), Bytes::copy_from_slice(p), pkt, TS);
                    pkt.0 += 1;
                }
                buf.on_idle_timeout();
            },
            criterion::BatchSize::SmallInput,
        )
    });

    // 重传：每个段重传一次
    group.bench_function("retransmit_200x64B", |b| {
        b.iter_batched(
            || TcpStreamBuffer::new(ReassemblyConfig::default()),
            |mut buf| {
                buf.on_syn(0);
                let mut pkt = PacketId(1);
                for (seq, p) in &segments {
                    let seg = Bytes::copy_from_slice(p);
                    buf.on_segment(seq.wrapping_add(1), seg.clone(), pkt, TS);
                    pkt.0 += 1;
                    buf.on_segment(seq.wrapping_add(1), seg, pkt, TS);
                    pkt.0 += 1;
                }
            },
            criterion::BatchSize::SmallInput,
        )
    });

    group.finish();
}

criterion_group!(benches, bench_reassembly);
criterion_main!(benches);
