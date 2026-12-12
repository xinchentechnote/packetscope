//! proptest：重组器三性质（docs/architecture.md §10.1 Property ①②③）。
//!
//! - **P1 分片不变性**：同一字节流按任意方式分片发送（顺序或乱序），
//!   重组结果必须还原原始字节流；
//! - **P2 重传不重复**：任意有效重传不产生重复交付（交付总量不变）；
//! - **P3 偏移有界**：所有 Data 事件的 stream_offset/长度都落在流范围内。

use std::collections::BTreeMap;

use bytes::Bytes;
use proptest::prelude::*;

use packet_model::{PacketId, Timestamp};
use packet_reassembly::{ReassemblyConfig, ReassemblyEvent, TcpStreamBuffer};

const TS: Timestamp = Timestamp::UNIX_EPOCH;

/// 流 + 其随机分片（同一数据源）：`((流, 分片), 洗牌种子)`。
fn arb_stream_with_fragments() -> impl Strategy<Value = (Vec<u8>, Vec<(u32, Bytes)>, u64)> {
    proptest::collection::vec(any::<u8>(), 0..=256).prop_flat_map(|stream| {
        let len = stream.len() as u32;
        let stream2 = stream.clone();
        let cuts_strategy = if len == 0 {
            Just(Vec::<u32>::new()).boxed()
        } else {
            proptest::collection::vec(1..=len, 0..=16).boxed()
        };
        (
            Just(stream),
            cuts_strategy.prop_map(move |mut cuts| {
                cuts.sort();
                cuts.dedup();
                let mut bounds = vec![0u32];
                bounds.extend(cuts.iter().copied());
                bounds.push(len);
                bounds.dedup();
                bounds
                    .windows(2)
                    .filter(|w| w[1] > w[0])
                    .map(|w| {
                        (
                            w[0],
                            Bytes::copy_from_slice(&stream2[w[0] as usize..w[1] as usize]),
                        )
                    })
                    .collect::<Vec<_>>()
            }),
            any::<u64>(),
        )
    })
}

/// 收集 Data 事件 → (offset → bytes) 有序映射。
fn delivered(events: &[ReassemblyEvent]) -> BTreeMap<u64, Vec<u8>> {
    let mut out = BTreeMap::new();
    for e in events {
        if let ReassemblyEvent::Data {
            stream_offset,
            bytes,
            ..
        } = e
        {
            out.insert(*stream_offset, bytes.to_vec());
        }
    }
    out
}

/// 驱动重组：SYN → 逐段（可选乱序/重传）→ EOF 清算。
fn run(
    fragments: &[(u32, Bytes)],
    shuffle_seed: u64,
    retransmit: Option<usize>,
) -> (BTreeMap<u64, Vec<u8>>, Vec<ReassemblyEvent>) {
    let mut b = TcpStreamBuffer::new(ReassemblyConfig::default());
    b.on_syn(0); // anchor = 1：offset = seq - 1
    let mut order: Vec<usize> = (0..fragments.len()).collect();
    // 确定性洗牌（无外部 rand）
    let n = order.len();
    for i in (1..n).rev() {
        let j = (shuffle_seed >> (i % 32)) as usize % (i + 1);
        order.swap(i, j);
    }
    let mut all = Vec::new();
    let mut pkt = PacketId(1);
    for idx in &order {
        let (seq, bytes) = &fragments[*idx];
        all.extend(b.on_segment(seq.wrapping_add(1), bytes.clone(), pkt, TS));
        pkt.0 += 1;
    }
    if let Some(i) = retransmit
        && let Some((seq, bytes)) = fragments.get(i)
    {
        all.extend(b.on_segment(seq.wrapping_add(1), bytes.clone(), pkt, TS));
    }
    all.extend(b.on_idle_timeout());
    (delivered(&all), all)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// P1：任意分片（顺序或乱序）还原原始流。
    #[test]
    fn prop_fragmentation_restores_stream(
        (stream, fragments, seed) in arb_stream_with_fragments(),
    ) {
        let (data, _) = run(&fragments, seed, None);
        let mut joined = Vec::new();
        for chunk in data.values() {
            joined.extend_from_slice(chunk);
        }
        prop_assert_eq!(joined, stream, "分片重组必须还原原始字节流（EOF 清算兜底残洞）");
    }

    /// P2：重传任意片段不改变交付结果（无重复）。
    #[test]
    fn prop_retransmission_does_not_duplicate(
        (stream, fragments, seed) in arb_stream_with_fragments(),
        idx in any::<usize>(),
    ) {
        let without = run(&fragments, seed, None).0;
        let ri = idx % fragments.len().max(1);
        let with = run(&fragments, seed, Some(ri)).0;
        prop_assert_eq!(without, with, "有效重传不得改变重组结果");
        let _ = stream;
    }

    /// P3：交付区间有界且互不重叠。
    #[test]
    fn prop_delivered_ranges_are_bounded_and_disjoint(
        (stream, fragments, seed) in arb_stream_with_fragments(),
    ) {
        let (data, _) = run(&fragments, seed, None);
        let keys: Vec<u64> = data.keys().copied().collect();
        for w in keys.windows(2) {
            let gap = w[1] - w[0];
            let prev_len = data[&w[0]].len() as u64;
            prop_assert!(
                gap >= prev_len,
                "交付区间重叠：offset {} 间隔 {} < 前段长 {}",
                w[0],
                gap,
                prev_len
            );
        }
        let total: usize = data.values().map(|v| v.len()).sum();
        prop_assert!(total <= stream.len(), "交付总量 {} 超过流长 {}", total, stream.len());
    }
}
