//! 引擎与 UI 之间的事件（Phase 5 实时通道的事件负载）。
//!
//! 事件是**轻量通知**（ID + 少量标量），数据本体在 `Session` 中：
//! UI 收到事件后按需读取，避免「把整包塞进事件」造成的复制与队列膨胀
//! （docs/architecture.md §9.1 的背压设计基础）。

use packet_capture::CaptureStats;
use packet_model::{CloseReason, FlowId, LinkType, MessageId, PacketId};

/// 会话事件。
#[derive(Debug, Clone, PartialEq)]
pub enum SessionEvent {
    /// 抓包开始。
    CaptureStarted { link_type: LinkType },
    /// 新报文入库。
    PacketArrived { id: PacketId },
    /// 新流建立。
    FlowOpened { id: FlowId },
    /// 流关闭（含原因：FIN / RST / 超时 / 复用 / 驱逐）。
    FlowClosed { id: FlowId, reason: CloseReason },
    /// 新消息完成解析。
    MessageDecoded { id: MessageId },
    /// 周期性抓包统计。
    Stats(CaptureStats),
    /// 抓包结束。
    CaptureEnded { reason: CaptureEndReason },
    /// 引擎内部错误（展示层呈现，不中断引擎）。
    EngineError(String),
}

/// 抓包结束原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CaptureEndReason {
    /// 离线文件 EOF / 达到 max-packets / duration。
    Eof,
    /// 用户停止。
    Stopped,
    /// 出错终止。
    Error,
}
