//! 重组器输出事件。
//!
//! `Data` 事件携带连续字节区间与贡献报文区间 —— framing 阶段据此框出
//! 完整业务消息，并保持「消息 ↔ 报文」的双向可追溯。

use bytes::Bytes;

use packet_model::{CloseReason, PacketId, PacketSpan, StreamIntegrity};

/// 重组事件。
#[derive(Debug, Clone, PartialEq)]
pub enum ReassemblyEvent {
    /// 连续数据交付。`stream_offset` 为区间起点在该方向重组流中的字节偏移；
    /// `packets` 是贡献报文区间（消息 → 报文列表跳转的依据）。
    Data {
        /// 区间起始序列号（含）。
        start_seq: u32,
        /// 连续字节（跨乱序补洞后拼接）。
        bytes: Bytes,
        /// 该方向重组流中的字节偏移。
        stream_offset: u64,
        /// 贡献报文区间。
        packets: PacketSpan,
        /// 裁剪后第一个字节的原报文偏移。仅传入裸载荷时未知。
        origin: Option<packet_model::PacketOrigin>,
    },
    /// 单段级标志（重传 / 乱序 / 重叠不一致等，均不改变交付数据）。
    SegmentFlag {
        kind: SegmentFlagKind,
        pkt: PacketId,
        /// 首个冲突字节或重传段起点在流内的偏移。
        stream_offset: u64,
    },
    /// 打开 gap：流偏移区间 [from, to) 数据缺失。
    GapOpened { from: u64, to: u64 },
    /// gap 等待超时被放弃，后续 pending 数据将按序交付。
    GapAbandoned { from: u64, to: u64 },
    /// 乱序缓冲超过 `pending_limit_bytes`，丢弃了数据。
    BufferOverflow {
        stream_offset: u64,
        dropped_bytes: u64,
    },
    /// 单方向流关闭（FIN / RST / 超时等）。
    StreamClosed {
        reason: CloseReason,
        integrity: StreamIntegrity,
    },
}

/// 单段级标志种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SegmentFlagKind {
    /// 完全重复 / 已交付内容的重传。
    Retransmit,
    /// 乱序到达（gap 后补入 pending）。
    OutOfOrder,
    /// 重叠段与乱序缓存数据字节不一致（first-wins，冲突以事件暴露）。
    OverlapMismatch,
    /// 零长度 segment（纯 ACK 等）。
    ZeroLength,
    /// SYN 段携带数据（TCP Fast Open），第一阶段不并入流数据。
    SynWithData,
}
