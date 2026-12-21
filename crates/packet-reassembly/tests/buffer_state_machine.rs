//! TcpStreamBuffer 状态机全分支测试（docs/architecture.md §6.1 每条路径）。

use bytes::Bytes;

use packet_model::{CloseReason, PacketId, StreamIntegrity, Timestamp};
use packet_reassembly::{
    DeliveryMode, GapRange, ReassemblyConfig, ReassemblyEvent, SegmentFlagKind, TcpStreamBuffer,
    seq_delta,
};

fn cfg() -> ReassemblyConfig {
    ReassemblyConfig::default()
}

fn buf() -> TcpStreamBuffer {
    TcpStreamBuffer::new(cfg())
}

/// 驱动一批段并汇总事件（Data 段拼成 `(offset, bytes)` 列表）。
fn data_of(events: &[ReassemblyEvent]) -> Vec<(u64, Vec<u8>)> {
    events
        .iter()
        .filter_map(|e| match e {
            ReassemblyEvent::Data {
                stream_offset,
                bytes,
                ..
            } => Some((*stream_offset, bytes.to_vec())),
            _ => None,
        })
        .collect()
}

const PKT: PacketId = PacketId(1);
const TS: Timestamp = Timestamp::UNIX_EPOCH;

#[test]
fn in_order_stream_delivers_contiguously() {
    let mut b = buf();
    b.on_syn(1000);
    let e1 = b.on_segment(1001, Bytes::from_static(b"hello"), PKT, TS);
    let e2 = b.on_segment(1006, Bytes::from_static(b" world"), PacketId(2), TS);
    let mut all = data_of(&e1);
    all.extend(data_of(&e2));
    assert_eq!(all, vec![(0, b"hello".to_vec()), (5, b" world".to_vec())]);
    assert_eq!(b.delivered_bytes(), 11);
    assert_eq!(b.next_seq(), Some(1012));
    assert_eq!(b.integrity(), &StreamIntegrity::Unknown);
}

#[test]
fn syn_consumes_one_sequence_number() {
    let mut b = buf();
    b.on_syn(0xFFFF_FFFF);
    assert_eq!(b.next_seq(), Some(0)); // 回绕
    let e = b.on_segment(0, Bytes::from_static(b"wrap"), PKT, TS);
    assert_eq!(data_of(&e), vec![(0, b"wrap".to_vec())]);
    // offset = seq - anchor = 0 - 0（回绕语义）
    assert_eq!(b.anchor_seq(), Some(0));
}

#[test]
fn retransmission_of_delivered_data_is_flagged_not_duplicated() {
    let mut b = buf();
    b.on_syn(1000);
    b.on_segment(1001, Bytes::from_static(b"abcdef"), PKT, TS);
    // 完全重传
    let e = b.on_segment(1001, Bytes::from_static(b"abcdef"), PacketId(2), TS);
    assert!(matches!(
        e.first(),
        Some(ReassemblyEvent::SegmentFlag {
            kind: SegmentFlagKind::Retransmit,
            ..
        })
    ));
    assert!(data_of(&e).is_empty(), "重传不得产生重复交付");
    assert_eq!(b.delivered_bytes(), 6);
    // 部分重叠重传：前 3 字节已交付，后 3 字节新数据
    let e2 = b.on_segment(1004, Bytes::from_static(b"defghi"), PacketId(3), TS);
    assert_eq!(data_of(&e2), vec![(6, b"ghi".to_vec())]);
    assert_eq!(b.delivered_bytes(), 9);
}

#[test]
fn out_of_order_segments_gap_then_fill() {
    let mut b = buf();
    b.on_syn(1000);
    // 先到 1006（洞 [1,6)）
    let e1 = b.on_segment(1006, Bytes::from_static(b"world"), PacketId(2), TS);
    assert!(data_of(&e1).is_empty(), "洞未填：strict 交付不产出数据");
    assert!(matches!(
        e1.first(),
        Some(ReassemblyEvent::GapOpened { from: 0, to: 5 })
    ));
    // 补洞 1001
    let e2 = b.on_segment(1001, Bytes::from_static(b"hello"), PacketId(3), TS);
    let data = data_of(&e2);
    assert_eq!(
        data,
        vec![(0, b"hello".to_vec()), (5, b"world".to_vec())],
        "填洞后按序交付两段"
    );
    assert_eq!(b.delivered_bytes(), 10);
    assert!(b.gaps().is_empty(), "洞已填补");
}

#[test]
fn multiple_gaps_are_all_tracked() {
    let mut b = buf();
    b.on_syn(0);
    // 第一轮洞-填补
    b.on_segment(1, Bytes::from_static(b"AAAAA"), PKT, TS);
    let e = b.on_segment(11, Bytes::from_static(b"BBBBBB"), PacketId(2), TS);
    assert!(matches!(
        e.first(),
        Some(ReassemblyEvent::GapOpened { from: 5, to: 10 })
    ));
    let e = b.on_segment(6, Bytes::from_static(b"CCCCC"), PacketId(3), TS);
    assert_eq!(
        data_of(&e),
        vec![(5, b"CCCCC".to_vec()), (10, b"BBBBBB".to_vec())]
    );
    // 第二轮：洞 [16,21) 与嵌套 [16,17)
    let e = b.on_segment(22, Bytes::from_static(b"D"), PacketId(4), TS);
    assert!(data_of(&e).is_empty());
    assert!(matches!(
        e.first(),
        Some(ReassemblyEvent::GapOpened { from: 16, to: 21 })
    ));
    let e = b.on_segment(18, Bytes::from_static(b"EEEE"), PacketId(5), TS);
    assert!(data_of(&e).is_empty());
    // 填最前洞 [16,17)：三段连锁交付 F→E→D
    let e = b.on_segment(17, Bytes::from_static(b"F"), PacketId(6), TS);
    assert_eq!(
        data_of(&e),
        vec![
            (16, b"F".to_vec()),
            (17, b"EEEE".to_vec()),
            (21, b"D".to_vec())
        ]
    );
    assert!(b.gaps().is_empty());
}

#[test]
fn eof_settlement_delivers_pending_and_marks_missing() {
    let mut b = buf();
    b.on_syn(1000);
    b.on_segment(1001, Bytes::from_static(b"aa"), PKT, TS);
    // 洞 [2, 7)（1003..1008）
    b.on_segment(1008, Bytes::from_static(b"bb"), PacketId(2), TS);
    // 洞后还有一段
    b.on_segment(1010, Bytes::from_static(b"cc"), PacketId(3), TS);
    let events = b.on_idle_timeout(); // EOF 清算
    let data = data_of(&events);
    // 洞放弃：pending 按序交付，offset 域不扭曲
    assert_eq!(data, vec![(7, b"bb".to_vec()), (9, b"cc".to_vec())]);
    // GapAbandoned 事件（offset 域）
    assert!(
        events
            .iter()
            .any(|e| matches!(e, ReassemblyEvent::GapAbandoned { from: 2, to: 7 }))
    );
    // 终态：Closed{CaptureEnd} + Missing{[3,8)}
    assert_eq!(b.close_reason(), Some(CloseReason::CaptureEnd));
    match b.integrity() {
        StreamIntegrity::Missing { ranges } => {
            assert_eq!(ranges.as_slice(), [GapRange { start: 2, len: 5 }]);
        }
        other => panic!("expected missing, got {other:?}"),
    }
}

#[test]
fn fin_close_with_complete_data() {
    let mut b = buf();
    b.on_syn(1000);
    b.on_segment(1001, Bytes::from_static(b"xy"), PKT, TS);
    // FIN 字节 = 1004（段 seq 1003 + 1 字节 payload）
    let e = b.on_segment(1003, Bytes::from_static(b"z"), PacketId(2), TS);
    assert_eq!(data_of(&e), vec![(2, b"z".to_vec())]);
    let e = b.on_fin(1004);
    assert!(matches!(
        e.first(),
        Some(ReassemblyEvent::StreamClosed {
            reason: CloseReason::Fin,
            integrity: StreamIntegrity::Complete,
        })
    ));
    assert_eq!(b.close_reason(), Some(CloseReason::Fin));
}

#[test]
fn fin_with_pending_gap_waits_then_settles_on_eof() {
    let mut b = buf();
    b.on_syn(1000);
    b.on_segment(1005, Bytes::from_static(b"tail"), PacketId(2), TS);
    // FIN 字节 = 1009；洞 [1, 4) 未填 → 不关闭
    let e = b.on_fin(1009);
    assert!(e.is_empty());
    assert!(b.close_reason().is_none());
    // EOF 清算：交付 tail、Missing{[1,5)}、关闭原因 Fin
    let events = b.on_idle_timeout();
    assert_eq!(data_of(&events), vec![(4, b"tail".to_vec())]);
    assert_eq!(b.close_reason(), Some(CloseReason::Fin));
    match b.integrity() {
        StreamIntegrity::Missing { ranges } => {
            assert_eq!(ranges.as_slice(), [GapRange { start: 0, len: 4 }]);
        }
        other => panic!("expected missing, got {other:?}"),
    }
}

#[test]
fn rst_delivers_pending_then_closes() {
    let mut b = buf();
    b.on_syn(1000);
    b.on_segment(1003, Bytes::from_static(b"rstdata"), PacketId(2), TS);
    let e = b.on_rst();
    assert_eq!(data_of(&e), vec![(2, b"rstdata".to_vec())]);
    assert_eq!(b.close_reason(), Some(CloseReason::Rst));
    assert!(matches!(
        e.last(),
        Some(ReassemblyEvent::StreamClosed {
            reason: CloseReason::Rst,
            ..
        })
    ));
    // RST 后迟到段被忽略
    let e = b.on_segment(1010, Bytes::from_static(b"late"), PacketId(3), TS);
    assert!(e.is_empty());
}

#[test]
fn midstream_capture_anchors_on_first_segment() {
    let mut b = buf();
    assert_eq!(b.isn(), None);
    let e = b.on_segment(5000, Bytes::from_static(b"mid"), PKT, TS);
    assert_eq!(data_of(&e), vec![(0, b"mid".to_vec())]);
    assert_eq!(b.anchor_seq(), Some(5000));
    assert_eq!(b.isn(), None);
    // 后续段按锚点偏移
    let e = b.on_segment(5003, Bytes::from_static(b"stream"), PacketId(2), TS);
    assert_eq!(data_of(&e), vec![(3, b"stream".to_vec())]);
}

#[test]
fn overlap_with_different_bytes_is_first_wins() {
    let mut b = buf();
    b.on_syn(1000);
    b.on_segment(1005, Bytes::from_static(b"XXXXX"), PacketId(2), TS); // 洞 [1,4)
    // 重叠段：[1003, 1009) 与 pending [1005,1010) 重叠 [1005,1009)
    // 重叠区字节 "ABCD" vs "XXXX" → 冲突事件；新数据 [1003,1005) = "AB"
    let e = b.on_segment(1003, Bytes::from_static(b"ABCDX"), PacketId(3), TS);
    assert!(e.iter().any(|ev| matches!(
        ev,
        ReassemblyEvent::SegmentFlag {
            kind: SegmentFlagKind::OverlapMismatch,
            ..
        }
    )));
    // 填洞 [1,5)：交付 "AB"（1003..1005）然后 pending 里的 XXXXX
    let e = b.on_segment(1001, Bytes::from_static(b"??"), PacketId(4), TS);
    let data = data_of(&e);
    assert_eq!(
        data,
        vec![
            (0, b"??".to_vec()),
            (2, b"AB".to_vec()),
            (4, b"XXXXX".to_vec())
        ],
        "first-wins：重叠区保持先到字节"
    );
}

#[test]
fn pending_limit_drops_oldest_and_reports_overflow() {
    let cfg = ReassemblyConfig {
        pending_limit_bytes: 10,
        ..ReassemblyConfig::default()
    };
    let mut b = TcpStreamBuffer::new(cfg);
    b.on_syn(0);
    b.on_segment(2, Bytes::from_static(b"aaaaa"), PKT, TS); // 5 字节 pending（洞 [1,2)）
    let e = b.on_segment(20, Bytes::from_static(b"bbbbbb"), PacketId(2), TS); // 6 字节 → 11 超 10
    assert!(e.iter().any(|ev| matches!(
        ev,
        ReassemblyEvent::BufferOverflow {
            dropped_bytes: 5,
            ..
        }
    )));
    assert!(b.pending_bytes() <= 10);
    // 最旧段被丢弃：填 [1,2) 后只交付 xx（offset = 1 - anchor(1) = 0）
    let e = b.on_segment(1, Bytes::from_static(b"xx"), PacketId(3), TS);
    let data = data_of(&e);
    assert_eq!(data, vec![(0, b"xx".to_vec())]);
    b.on_idle_timeout();
    assert_eq!(b.integrity(), &StreamIntegrity::Overflowed);
}

#[test]
fn pure_ack_segments_are_ignored() {
    let mut b = buf();
    b.on_syn(1000);
    let e = b.on_segment(1001, Bytes::new(), PKT, TS);
    assert!(e.is_empty());
    assert_eq!(b.next_seq(), Some(1001));
}

#[test]
fn resync_fast_mode_is_configured_but_strict_is_default() {
    assert_eq!(ReassemblyConfig::default().mode, DeliveryMode::Strict);
    // ResyncFast 的行为差异在 P4 framing 阶段消费（配置面已就绪）
    let cfg = ReassemblyConfig {
        mode: DeliveryMode::ResyncFast,
        ..ReassemblyConfig::default()
    };
    let b = TcpStreamBuffer::new(cfg);
    assert_eq!(b.config().mode, DeliveryMode::ResyncFast);
}

#[test]
fn seq_math_helpers() {
    // seq_delta 在大偏移下的行为（窗口 < 2^31 前提）
    assert_eq!(seq_delta(1000, 1000), 0);
    assert!(seq_delta(2_000_000_000u32, 0) > 0);
}

#[test]
fn filling_segment_preserves_pending_bytes_and_reports_conflict() {
    let mut b = buf();
    b.on_syn(100);
    b.on_segment(104, Bytes::from_static(b"DEF"), PacketId(2), TS);
    let events = b.on_segment(101, Bytes::from_static(b"abcXY"), PacketId(3), TS);
    assert_eq!(
        data_of(&events),
        [(0, b"abc".to_vec()), (3, b"DEF".to_vec())]
    );
    assert!(events.contains(&ReassemblyEvent::SegmentFlag {
        kind: SegmentFlagKind::OverlapMismatch,
        pkt: PacketId(3),
        stream_offset: 3
    }));
    assert_eq!(b.pending_bytes(), 0);
    assert_eq!(b.next_seq(), Some(107));
    assert!(data_of(&b.on_idle_timeout()).is_empty());
}

#[test]
fn eof_drains_pending_across_sequence_wrap_in_stream_order() {
    let mut b = buf();
    b.on_syn(u32::MAX - 5);
    b.on_segment(1, Bytes::from_static(b"gh"), PacketId(2), TS);
    b.on_segment(u32::MAX - 2, Bytes::from_static(b"cde"), PacketId(3), TS);
    let events = b.on_idle_timeout();
    assert_eq!(
        data_of(&events),
        [(2, b"cde".to_vec()), (6, b"gh".to_vec())]
    );
    assert_eq!(
        b.gaps(),
        [GapRange { start: 0, len: 2 }, GapRange { start: 5, len: 1 }]
    );
}

#[test]
fn fin_reveals_missing_tail_without_pending() {
    let mut b = buf();
    b.on_syn(100);
    b.on_segment(101, Bytes::from_static(b"abc"), PKT, TS);
    b.on_fin(107);
    let events = b.on_idle_timeout();
    assert!(events.contains(&ReassemblyEvent::GapAbandoned { from: 3, to: 6 }));
    assert_eq!(
        b.integrity(),
        &StreamIntegrity::Missing {
            ranges: vec![GapRange { start: 3, len: 3 }],
        }
    );
    assert_eq!(b.delivered_bytes(), 3);
    assert!(b.on_idle_timeout().is_empty());
}

#[test]
fn timed_out_ranges_survive_late_retransmission_and_close() {
    let mut b = buf();
    b.on_syn(100);
    b.on_segment(104, Bytes::from_static(b"d"), PKT, TS);
    b.on_segment(107, Bytes::from_static(b"g"), PKT, TS);
    let first = b.on_gap_timeout();
    assert_eq!(first[0], ReassemblyEvent::GapAbandoned { from: 0, to: 3 });
    assert_eq!(data_of(&first), [(3, b"d".to_vec())]);
    assert!(data_of(&b.on_segment(101, Bytes::from_static(b"abc"), PKT, TS)).is_empty());
    assert_eq!(data_of(&b.on_gap_timeout()), [(6, b"g".to_vec())]);
    b.on_fin(108);
    assert_eq!(
        b.integrity(),
        &StreamIntegrity::Missing {
            ranges: vec![GapRange { start: 0, len: 3 }, GapRange { start: 4, len: 2 }]
        }
    );
    assert!(b.on_gap_timeout().is_empty());
    assert!(b.on_idle_timeout().is_empty());
}
