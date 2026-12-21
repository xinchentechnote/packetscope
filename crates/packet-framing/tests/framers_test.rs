//! 六种 Framer 测试（含跨 segment 拆分、畸形长度重同步、proptest）。

#![allow(clippy::unwrap_used, clippy::expect_used)]

use bytes::Bytes;
use proptest::prelude::*;

use packet_framing::{
    DelimiterFramer, FixedFramer, GapSpan, HeaderCalcFramer, LengthPrefixFramer, MessageFramer,
    ResyncAction,
};
use packet_model::{Endian, PacketId, PacketSpan};

const SPAN: PacketSpan = PacketSpan::single(PacketId(1));

/// 推送一系列（偏移, 数据）并收集消息。
fn feed(f: &mut dyn MessageFramer, chunks: &[(u64, &[u8])]) -> Vec<packet_framing::FramedMessage> {
    let mut out = Vec::new();
    for (at, data) in chunks {
        f.on_data(&Bytes::copy_from_slice(data), *at, SPAN, &mut out);
    }
    out
}

#[test]
fn length_prefix_single_and_split_frames() {
    let mut f =
        LengthPrefixFramer::new(0, packet_framing::LenWidth::U32, Endian::Big, true, 1, 1024);
    let frame1 = [0u8, 0, 0, 8, 0xDE, 0xAD, 0xBE, 0xEF];
    let frame2 = [0u8, 0, 0, 6, 0x11, 0x22];

    let msgs = feed(&mut f, &[(0, &frame1), (8, &frame2)]);
    assert_eq!(msgs.len(), 2);
    assert_eq!(&msgs[0].bytes[..], &frame1[..]);
    assert_eq!(msgs[0].stream_offset, 0);
    assert_eq!(&msgs[1].bytes[..], &frame2[..]);
    assert_eq!(msgs[1].stream_offset, 8);
}

#[test]
fn length_prefix_byte_drip_feeding() {
    let mut f =
        LengthPrefixFramer::new(0, packet_framing::LenWidth::U32, Endian::Big, true, 1, 1024);
    let frame = [0u8, 0, 0, 8, 1, 2, 3, 4];
    let mut out = Vec::new();
    for (i, b) in frame.iter().enumerate() {
        f.on_data(&Bytes::copy_from_slice(&[*b]), i as u64, SPAN, &mut out);
    }
    assert_eq!(out.len(), 1);
    assert_eq!(&out[0].bytes[..], &frame[..]);
}

#[test]
fn length_prefix_little_endian_chat_shape() {
    // chat.psl：endian little + u32 前缀（includes_header）——P4 端到端形态
    let mut f = LengthPrefixFramer::new(
        0,
        packet_framing::LenWidth::U32,
        Endian::Little,
        true,
        1,
        1024,
    );
    let mut frame = Vec::new();
    frame.extend_from_slice(&17u32.to_le_bytes());
    frame.extend_from_slice(&[1u8; 13]);
    let msgs = feed(&mut f, &[(0, &frame)]);
    assert_eq!(msgs.len(), 1, "LE 前缀帧必须识别");
    assert_eq!(&msgs[0].bytes[..], &frame[..]);
}

#[test]
fn malformed_length_resyncs_byte_by_byte() {
    let mut f = LengthPrefixFramer::new(0, packet_framing::LenWidth::U32, Endian::Big, true, 1, 64);
    let garbage = [0xFF, 0xFF, 0xFF, 0xFF];
    let good = [0u8, 0, 0, 8, 0xAA, 0xBB, 0xCC, 0xDD];
    let mut out = Vec::new();
    f.on_data(&Bytes::copy_from_slice(&garbage), 0, SPAN, &mut out);
    f.on_data(&Bytes::copy_from_slice(&good), 4, SPAN, &mut out);
    assert_eq!(out.len(), 1);
    assert_eq!(&out[0].bytes[..], &good[..]);
}

#[test]
fn fixed_framer_and_residue() {
    let mut f = FixedFramer::new(4);
    let data = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10];
    let msgs = feed(&mut f, &[(0, &data)]);
    assert_eq!(msgs.len(), 2, "8 字节出两帧");
    assert_eq!(f.buffered_len(), 2, "余料 2 字节留在缓冲");
    let tail = [11, 12];
    let msgs = feed(&mut f, &[(10, &tail)]);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].stream_offset, 8);
}

#[test]
fn delimiter_framer_keep_semantics() {
    let mut f = DelimiterFramer::new(Bytes::from_static(b"\r\n"), false, 1024);
    let msgs = feed(&mut f, &[(0, b"line1\r\nline2\r\n")]);
    assert_eq!(msgs.len(), 2);
    assert_eq!(&msgs[0].bytes[..], b"line1");
    assert_eq!(&msgs[1].bytes[..], b"line2");

    let mut f = DelimiterFramer::new(Bytes::from_static(b"\r\n"), true, 1024);
    let msgs = feed(&mut f, &[(0, b"a\r\nb")]);
    assert_eq!(msgs.len(), 1);
    assert_eq!(&msgs[0].bytes[..], b"a\r\n");
}

#[test]
fn header_calc_framer_evaluates_expression() {
    let mut f = HeaderCalcFramer::new(
        8,
        packet_framing::LenExpr::Add(
            Box::new(packet_framing::LenExpr::Mul(
                Box::new(packet_framing::LenExpr::Field("body_len".into())),
                2,
            )),
            Box::new(packet_framing::LenExpr::Const(8)),
        ),
        1024,
        vec![("body_len".into(), 0, 2, true)],
    );
    let mut frame = vec![0, 3, 0xFF, 0xFF, 0, 0, 0, 0];
    frame.extend_from_slice(&[0u8; 6]);
    let msgs = feed(&mut f, &[(0, &frame)]);
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].bytes.len(), 14);
}

#[test]
fn gap_abandoned_resets_buffer() {
    let mut f =
        LengthPrefixFramer::new(0, packet_framing::LenWidth::U32, Endian::Big, true, 1, 1024);
    let _ = feed(&mut f, &[(0, &[0u8, 0, 0, 100])]);
    let action = f.on_gap(GapSpan { from: 0, to: 50 }, true);
    assert!(matches!(action, ResyncAction::SkipTo { .. }));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// P4 性质：帧 offset 单调、不重叠、帧数有界。
    #[test]
    fn prop_frames_are_ordered_and_bounded(
        prefix_vals in proptest::collection::vec(4u64..32, 1..8),
    ) {
        let mut f = LengthPrefixFramer::new(0, packet_framing::LenWidth::U32, Endian::Big, true, 1, 256);
        let mut stream = Vec::new();
        for v in &prefix_vals {
            stream.extend_from_slice(&v.to_be_bytes());
            stream.extend(std::iter::repeat_n(0x42u8, (v - 4) as usize));
        }
        let mut out = Vec::new();
        f.on_data(&Bytes::copy_from_slice(&stream), 0, SPAN, &mut out);

        let mut last_end = 0u64;
        for m in &out {
            prop_assert!(m.stream_offset >= last_end, "帧 offset 必须单调");
            last_end = m.stream_offset + m.bytes.len() as u64;
        }
        prop_assert!(out.len() <= prefix_vals.len());
    }
}

#[test]
fn incomplete_and_finish_report_tail_once() {
    let mut f = LengthPrefixFramer::new(0, packet_framing::LenWidth::U16, Endian::Big, true, 2, 32);
    assert!(feed(&mut f, &[(0, b"\0")]).is_empty());
    assert_eq!(f.incomplete().unwrap().expected, None);
    let msgs = feed(&mut f, &[(1, b"\x03a\0\x06b")]);
    assert_eq!(msgs.len(), 1);
    let tail = f.finish().unwrap();
    assert_eq!(
        (tail.stream_offset, tail.expected, tail.received),
        (3, Some(6), 3)
    );
    assert!(f.finish().is_none());
}

#[test]
fn gap_resumes_only_at_proven_frame_boundaries() {
    let mut f = FixedFramer::new(4);
    feed(&mut f, &[(0, b"ab")]);
    let gap = GapSpan { from: 2, to: 6 };
    assert_eq!(f.on_gap(gap, false), ResyncAction::Wait);
    assert_eq!(f.incomplete().unwrap().received, 2);
    assert_eq!(f.on_gap(gap, true), ResyncAction::SkipTo { at: 8 });
    let frames = feed(&mut f, &[(8, b"next")]);
    assert_eq!(
        (frames[0].stream_offset, &frames[0].bytes[..]),
        (8, &b"next"[..])
    );

    let mut h = HeaderCalcFramer::new(
        2,
        packet_framing::LenExpr::Field("n".into()),
        64,
        vec![("n".into(), 0, 2, true)],
    );
    feed(&mut h, &[(0, b"\0\x08")]);
    assert_eq!(h.on_gap(gap, true), ResyncAction::SkipTo { at: 8 });
    assert_eq!(feed(&mut h, &[(8, b"\0\x03x")])[0].stream_offset, 8);
    assert_eq!(
        h.on_gap(GapSpan { from: 11, to: 14 }, true),
        ResyncAction::Stop
    );
}

#[test]
fn delimiter_skips_partial_suffix_even_when_separator_is_split() {
    let mut f = DelimiterFramer::new(Bytes::from_static(b"\r\n"), false, 32);
    feed(&mut f, &[(0, b"a")]);
    f.on_gap(GapSpan { from: 1, to: 4 }, true);
    let frames = feed(&mut f, &[(4, b"suffix\r"), (11, b"\nnext\r\n")]);
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].stream_offset, 12);
    assert_eq!(&frames[0].bytes[..], b"next");
    assert_eq!(f.take_discarded(), 8);
    assert_eq!(f.take_discarded(), 0);
}

#[test]
fn malformed_prefix_and_non_contiguous_push_are_reported() {
    let mut f = LengthPrefixFramer::new(0, packet_framing::LenWidth::U8, Endian::Big, true, 2, 32);
    assert_eq!(feed(&mut f, &[(0, b"\0\x02x")])[0].stream_offset, 1);
    assert_eq!(f.take_discarded(), 1);
    assert!(feed(&mut f, &[(8, b"\x02x")]).is_empty());
    assert_eq!(f.take_discarded(), 2);
}

#[test]
fn split_delimiters_and_empty_frames_do_not_claim_separator_bytes() {
    let mut f = DelimiterFramer::new(Bytes::from_static(b"\r\n"), false, 1024);
    let mut out = Vec::new();
    f.on_data_at(
        &Bytes::from_static(b"one\r"),
        0,
        SPAN,
        Some(packet_model::PacketOrigin {
            offset: 54,
            timestamp: packet_model::Timestamp::UNIX_EPOCH,
        }),
        &mut out,
    );
    f.on_data_at(
        &Bytes::from_static(b"\n\r\ntwo\r\n"),
        4,
        PacketSpan::single(PacketId(5)),
        Some(packet_model::PacketOrigin {
            offset: 58,
            timestamp: packet_model::Timestamp::UNIX_EPOCH,
        }),
        &mut out,
    );
    assert_eq!(out.len(), 3);
    assert_eq!(out[0].source_spans.len(), 1);
    assert_eq!(out[0].source_spans[0].length, 3);
    assert_eq!(out[0].packets, SPAN);
    assert!(out[1].bytes.is_empty());
    assert!(out[1].source_spans.is_empty());
    assert_eq!(out[1].packets.first, PacketId(5));
    assert_eq!(
        out[2].source_spans[0],
        packet_model::SourceSpan {
            packet_id: PacketId(5),
            packet_offset: 61,
            stream_offset: 7,
            length: 3,
        }
    );
}
