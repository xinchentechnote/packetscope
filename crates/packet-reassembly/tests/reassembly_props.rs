//! proptest：重组器四性质（docs/tcp-reassembly.md §4）。
//!
//! - **P1 分片不变性**：同一字节流按任意方式分片发送（顺序或乱序），
//!   重组结果必须还原原始字节流；
//! - **P2 重传不重复**：任意有效重传不产生重复交付（交付总量不变）；
//! - **P3 偏移有界**：所有 Data 事件的 stream_offset/长度都落在流范围内；
//! - **P4 重叠与冲突**：逐字节对照首次到达的值、来源包与交付次序。

use std::collections::BTreeMap;

use bytes::Bytes;
use proptest::prelude::*;

use packet_model::{PacketId, Timestamp};
use packet_reassembly::{ReassemblyConfig, ReassemblyEvent, SegmentFlagKind, TcpStreamBuffer};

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
        let (_, events) = run(&fragments, seed, None);
        let mut end = 0;
        for event in events {
            if let ReassemblyEvent::Data { stream_offset, bytes, .. } = event {
                prop_assert_eq!(stream_offset, end);
                end += bytes.len() as u64;
            }
        }
        prop_assert_eq!(end, stream.len() as u64);
    }

    /// 不预先切分流，独立生成每个段，允许任意交叠、空洞和跨零点乱序。
    #[test]
    fn prop_first_arrival_per_byte(
        anchor in prop_oneof![any::<u32>(), (u32::MAX - 64)..=u32::MAX],
        segments in proptest::collection::vec(
            (0usize..64, proptest::collection::vec(any::<u8>(), 1..24)), 1..32
        ),
        fill in any::<bool>(),
    ) {
        let mut b = TcpStreamBuffer::new(ReassemblyConfig::default());
        b.on_syn(anchor.wrapping_sub(1));
        let mut expected = BTreeMap::new();
        let mut events = Vec::new();
        let mut next = 0usize;
        // 一半样本最后填满所有洞，其余保留缺口至 EOF。
        let tail = fill.then(|| (0, vec![0u8; 88]));
        for (i, (start, data)) in segments.into_iter().chain(tail).enumerate() {
            let pkt = PacketId(i as u64 + 1);
            let mut mismatch = None;
            for (offset, &value) in (start..).zip(&data) {
                let (original, _, _) = *expected.entry(offset).or_insert((value, pkt, Some(54 + offset - start)));
                if offset >= next && original != value {
                    mismatch.get_or_insert(offset as u64);
                }
            }
            let batch = b.on_segment_at(anchor.wrapping_add(start as u32), Bytes::from(data), pkt, Some(packet_model::PacketOrigin { offset:54, timestamp:TS }));
            let actual_mismatch = batch.iter().find_map(|e| match e {
                ReassemblyEvent::SegmentFlag { kind: SegmentFlagKind::OverlapMismatch, stream_offset, .. } => Some(*stream_offset),
                _ => None,
            });
            prop_assert_eq!(actual_mismatch, mismatch);
            events.extend(batch);
            while expected.contains_key(&next) { next += 1; }
            prop_assert_eq!(b.delivered_bytes(), next as u64);
            prop_assert_eq!(b.pending_bytes(), expected.len() - next);
        }
        events.extend(b.on_idle_timeout());
        let mut reference = expected.into_iter();
        for event in events {
            if let ReassemblyEvent::Data {stream_offset, bytes, packets, start_seq, origin} = event {
                prop_assert_eq!(start_seq, anchor.wrapping_add(stream_offset as u32));
                for (i, &value) in bytes.iter().enumerate() {
                    prop_assert_eq!(reference.next(), Some((stream_offset as usize + i, (value, packets.first, origin.map(|p| p.offset as usize + i)))));
                }
            }
        }
        prop_assert_eq!(reference.next(), None);
        prop_assert_eq!(b.pending_bytes(), 0);
    }
}
