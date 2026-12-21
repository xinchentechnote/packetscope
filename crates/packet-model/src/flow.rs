//! TCP 流模型：Flow / Stream 的状态、统计与完整性。

use crate::ids::FlowId;
use crate::net::{Direction, FlowKey, IpEndpoint};
use crate::time::Timestamp;

/// TCP 连接生命周期状态（Phase 3 的重组状态机将驱动状态迁移）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpFlowState {
    /// 见到 SYN，握手尚未完成。
    Handshaking,
    /// 双向均见过数据（或完成握手）。
    Established,
    /// 见到 FIN，等待另一方向关闭。
    FinWait,
    /// 无 SYN 直接见到数据（抓包从连接中途开始）。
    Midstream,
    /// 已关闭。
    Closed(CloseReason),
}

/// 流关闭原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// 双向 FIN 完成。
    Fin,
    /// 收到 RST。
    Rst,
    /// 空闲超时（live 场景）。
    IdleTimeout,
    /// 流表容量压力下被驱逐。
    Evicted,
    /// 乱序与分帧共享的缓冲预算耗尽。
    BufferLimit,
    /// 同四元组出现新 SYN，旧流被复用替代。
    Reuse,
    /// 离线文件读取到 EOF 的统一清算。
    CaptureEnd,
}

impl std::fmt::Display for CloseReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let s = match self {
            Self::Fin => "FIN",
            Self::Rst => "RST",
            Self::IdleTimeout => "idle-timeout",
            Self::Evicted => "evicted",
            Self::BufferLimit => "buffer-limit",
            Self::Reuse => "port-reuse",
            Self::CaptureEnd => "capture-end",
        };
        f.write_str(s)
    }
}

/// 单方向流的重组统计。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct StreamStats {
    /// 观察到的带数据 segment 数。
    pub segments: u64,
    /// 交付给上层（framing）的字节数。
    pub delivered_bytes: u64,
    /// 完全重复的重传段数。
    pub retransmits: u64,
    /// 乱序到达（gap 后补齐或超时放弃）的段数。
    pub out_of_order: u64,
    /// 与已交付数据发生重叠的段数。
    pub overlaps: u64,
    /// 打开过的 gap 数。
    pub gap_events: u64,
}

/// 重组流中缺失区间的表示（字节偏移基于该方向的重组流起点）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct GapRange {
    /// 起始偏移。
    pub start: u64,
    /// 长度（字节数）。
    pub len: u64,
}

impl GapRange {
    /// 结束偏移（不含），饱和计算。
    pub const fn end(&self) -> u64 {
        self.start.saturating_add(self.len)
    }
}

/// 单方向流的数据完整性结论。
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum StreamIntegrity {
    /// 尚未得出结论（流刚开始，或 midpoint 捕获无 ISN 基准）。
    #[default]
    Unknown,
    /// 完整：无 gap，或 FIN 时所有数据齐备。
    Complete,
    /// 存在未补齐的缺失区间。
    Missing { ranges: Vec<GapRange> },
    /// 乱序缓冲超过上限，已丢弃数据。
    Overflowed,
}

/// 流级异常（稀疏记录，GUI 在 Flow 详情中展示）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FlowAnomaly {
    /// 抓包从连接中途开始，无 ISN 基准。
    MidpointCapture { direction: Direction },
    /// 重叠段与乱序缓存数据字节不一致（first-wins，冲突以事件暴露）。
    OverlapMismatch {
        direction: Direction,
        stream_offset: u64,
    },
    /// SYN 段携带数据（TCP Fast Open），第一阶段不并入流数据。
    SynWithData { direction: Direction },
}

impl std::fmt::Display for FlowAnomaly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MidpointCapture { direction } => {
                write!(f, "midpoint capture ({direction})")
            }
            Self::OverlapMismatch {
                direction,
                stream_offset,
            } => write!(f, "overlap mismatch at {stream_offset} ({direction})"),
            Self::SynWithData { direction } => write!(f, "SYN with data ({direction})"),
        }
    }
}

/// 单方向重组流。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpStream {
    /// 流方向（`streams[0]` = ClientToServer，`streams[1]` = ServerToClient）。
    pub direction: Direction,
    /// 初始序列号（ISN）。仅当见到 SYN 才有值；midpoint 捕获为 `None`。
    pub isn: Option<u32>,
    /// 已交付的字节数，不包含缺口，不能用作流偏移。
    pub delivered_bytes: u64,
    /// 重组统计。
    pub stats: StreamStats,
    /// 数据完整性结论。
    pub integrity: StreamIntegrity,
}

impl TcpStream {
    pub fn new(direction: Direction) -> Self {
        Self {
            direction,
            isn: None,
            delivered_bytes: 0,
            stats: StreamStats::default(),
            integrity: StreamIntegrity::Unknown,
        }
    }
}

/// 一条 TCP 连接（双向）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpFlow {
    pub id: FlowId,
    /// 规范化四元组键。
    pub key: FlowKey,
    /// 首个被观察到的端点（"客户端"）。方向语义以此为锚。
    pub initiator: IpEndpoint,
    /// 连接状态。
    pub state: TcpFlowState,
    /// 双向流：`streams[Direction::as_index()]`。
    pub streams: [TcpStream; 2],
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
    /// 异常记录（稀疏）。
    pub anomalies: Vec<FlowAnomaly>,
}

impl TcpFlow {
    pub fn new(id: FlowId, key: FlowKey, initiator: IpEndpoint, ts: Timestamp) -> Self {
        Self {
            id,
            key,
            initiator,
            state: TcpFlowState::Midstream,
            streams: [
                TcpStream::new(Direction::ClientToServer),
                TcpStream::new(Direction::ServerToClient),
            ],
            first_seen: ts,
            last_seen: ts,
            anomalies: Vec::new(),
        }
    }

    /// 由观察到的源端点判断方向：发起端点一侧为 C→S。
    ///
    /// 返回 `None` 表示该端点不属于本流。
    pub fn direction_of(&self, src: &IpEndpoint) -> Option<Direction> {
        if src == &self.initiator {
            Some(Direction::ClientToServer)
        } else if self.key.contains(*src) {
            Some(Direction::ServerToClient)
        } else {
            None
        }
    }

    /// 按方向取流。
    pub fn stream(&self, direction: Direction) -> &TcpStream {
        &self.streams[direction.as_index()]
    }

    /// 按方向可变取流。
    pub fn stream_mut(&mut self, direction: Direction) -> &mut TcpStream {
        &mut self.streams[direction.as_index()]
    }

    /// 追加一条异常记录。
    pub fn push_anomaly(&mut self, anomaly: FlowAnomaly) {
        self.anomalies.push(anomaly);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn ep(a: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddr::V4(Ipv4Addr::new(192, 168, 0, a)), port)
    }

    #[test]
    fn direction_resolution_anchors_on_initiator() {
        let client = ep(1, 9999);
        let server = ep(2, 8080);
        let key = FlowKey::new(client, server);
        let mut flow = TcpFlow::new(FlowId(1), key, client, Timestamp::from_unix_micros(100));

        assert_eq!(flow.direction_of(&client), Some(Direction::ClientToServer));
        assert_eq!(flow.direction_of(&server), Some(Direction::ServerToClient));
        assert_eq!(flow.direction_of(&ep(3, 8080)), None);

        // 反转 initiator 后方向语义随之翻转（服务端先发数据即被视为发起者）
        flow.initiator = server;
        assert_eq!(flow.direction_of(&server), Some(Direction::ClientToServer));
    }

    #[test]
    fn streams_are_indexed_by_direction() {
        let client = ep(1, 9999);
        let server = ep(2, 8080);
        let mut flow = TcpFlow::new(
            FlowId(7),
            FlowKey::new(client, server),
            client,
            Timestamp::from_unix_micros(0),
        );
        assert_eq!(
            flow.stream(Direction::ClientToServer).direction,
            Direction::ClientToServer
        );
        flow.stream_mut(Direction::ServerToClient).delivered_bytes = 42;
        assert_eq!(flow.streams[1].delivered_bytes, 42);
    }

    #[test]
    fn anomaly_display_and_gap_range() {
        let a = FlowAnomaly::OverlapMismatch {
            direction: Direction::ClientToServer,
            stream_offset: 128,
        };
        assert!(a.to_string().contains("128"));
        let gap = GapRange { start: 10, len: 5 };
        assert_eq!(gap.end(), 15);
        let big = GapRange {
            start: u64::MAX,
            len: 10,
        };
        assert_eq!(big.end(), u64::MAX); // 饱和而不 panic
    }
}
