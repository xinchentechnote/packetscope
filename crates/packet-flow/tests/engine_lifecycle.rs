//! FlowEngine 生命周期测试（SYN 复用 / FIN / RST / 空闲驱逐 / EOF 清算）。

// 测试 crate 本身即测试代码：允许 unwrap/expect
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use bytes::Bytes;

use packet_flow::{FlowEngine, FlowEvent};
use packet_model::{CapturedPacket, CloseReason, LinkType, PacketId, StreamIntegrity, Timestamp};
use packet_reassembly::ReassemblyConfig;

const TS: Timestamp = Timestamp::UNIX_EPOCH;

/// 构造最小 CapturedPacket + TCP 层信息（绕过 decode，直接喂引擎）。
struct TcpInput {
    src: IpEndpoint2,
    dst: IpEndpoint2,
    seq: u32,
    flags: u8,
    payload: &'static [u8],
}

type IpEndpoint2 = (u32, u16);

fn ep(octets: (u32, u16)) -> packet_model::IpEndpoint {
    packet_model::IpEndpoint::new(IpAddr::V4(Ipv4Addr::from(octets.0)), octets.1)
}

const F_SYN: u8 = 0x02;
const F_ACK: u8 = 0x10;
const F_FIN: u8 = 0x01;
const F_RST: u8 = 0x04;

fn feed(engine: &mut FlowEngine, input: &TcpInput, ts: Timestamp) -> Vec<FlowEvent> {
    let pkt = CapturedPacket {
        id: PacketId(input.seq as u64 % 1000 + 1),
        timestamp: ts,
        interface_id: 0,
        link_type: LinkType::Ethernet,
        captured_len: 20 + input.payload.len() as u32,
        original_len: 20 + input.payload.len() as u32,
        data: Bytes::from_static(b""),
    };
    let tcp = packet_decode::TcpLayer {
        src_port: input.src.1,
        dst_port: input.dst.1,
        seq: input.seq,
        ack: 0,
        flags: packet_decode::TcpFlags::from_bits(input.flags),
        window: 8192,
        payload: Bytes::from_static(input.payload),
    };
    engine.on_tcp_packet(&pkt, &tcp, ep(input.src), ep(input.dst))
}

fn client() -> IpEndpoint2 {
    (0x0A00_0001, 9001) // 10.0.0.1:9001
}

fn server() -> IpEndpoint2 {
    (0x0A00_0002, 8080) // 10.0.0.2:8080
}

fn engine() -> FlowEngine {
    FlowEngine::new(ReassemblyConfig::default(), Duration::from_secs(300))
}

#[test]
fn handshake_data_close_full_lifecycle() {
    let mut e = engine();
    // SYN
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1000,
            flags: F_SYN,
            payload: b"",
        },
        TS,
    );
    assert_eq!(e.table().len(), 1);

    // 数据 C→S
    let events = feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1001,
            flags: F_ACK,
            payload: b"GET /",
        },
        TS,
    );
    assert!(events.iter().any(|ev| matches!(
        ev,
        FlowEvent::StreamData {
            direction: packet_model::Direction::ClientToServer,
            stream_offset: 0,
            ..
        }
    )));

    // 数据 S→C（方向判定锚定 client）
    let events = feed(
        &mut e,
        &TcpInput {
            src: server(),
            dst: client(),
            seq: 2000,
            flags: F_ACK,
            payload: b"200 OK",
        },
        TS,
    );
    assert!(events.iter().any(|ev| matches!(
        ev,
        FlowEvent::StreamData {
            direction: packet_model::Direction::ServerToClient,
            stream_offset: 0,
            ..
        }
    )));

    // FIN ×2 → 双向流各自关闭；EOF 清算关闭流
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1006,
            flags: F_FIN | F_ACK,
            payload: b"",
        },
        TS,
    );
    feed(
        &mut e,
        &TcpInput {
            src: server(),
            dst: client(),
            seq: 2006,
            flags: F_FIN | F_ACK,
            payload: b"",
        },
        TS,
    );
    let events = e.on_capture_end();
    let closed = events.iter().find_map(|ev| match ev {
        FlowEvent::Closed { flow } => Some(flow),
        _ => None,
    });
    let flow = closed.expect("flow closed at EOF");
    assert_eq!(
        flow.state,
        packet_model::TcpFlowState::Closed(CloseReason::CaptureEnd)
    );
    // 双向完整性
    assert_eq!(
        flow.streams[0].integrity,
        StreamIntegrity::Complete,
        "C→S：FIN 后数据齐"
    );
}

#[test]
fn syn_reuse_closes_old_flow() {
    let mut e = engine();
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1000,
            flags: F_SYN,
            payload: b"",
        },
        TS,
    );
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1001,
            flags: F_ACK,
            payload: b"a",
        },
        TS,
    );
    assert_eq!(e.table().len(), 1);
    let old_id = e.table().iter_by_id().next().expect("flow").id;

    // 同四元组新 SYN：旧流 Reuse 关闭，新流接替
    let events = feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 5000,
            flags: F_SYN,
            payload: b"",
        },
        TS,
    );
    let closed = events.iter().find_map(|ev| match ev {
        FlowEvent::Closed { flow } => Some(flow.clone()),
        _ => None,
    });
    let old = closed.expect("old flow closed on reuse");
    assert_eq!(old.id, old_id);
    assert_eq!(
        old.state,
        packet_model::TcpFlowState::Closed(CloseReason::Reuse)
    );
    // 活跃表仍是 1 个流（新流）
    assert_eq!(e.table().len(), 1);
    let new_id = e.table().iter_by_id().next().expect("new flow").id;
    assert_ne!(new_id, old_id);
}

#[test]
fn rst_closes_flow_immediately() {
    let mut e = engine();
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1000,
            flags: F_SYN,
            payload: b"",
        },
        TS,
    );
    let events = feed(
        &mut e,
        &TcpInput {
            src: server(),
            dst: client(),
            seq: 1,
            flags: F_RST | F_ACK,
            payload: b"",
        },
        TS,
    );
    let closed = events.iter().find_map(|ev| match ev {
        FlowEvent::Closed { flow } => Some(flow),
        _ => None,
    });
    let flow = closed.expect("closed by RST");
    assert_eq!(
        flow.state,
        packet_model::TcpFlowState::Closed(CloseReason::Rst)
    );
    assert_eq!(e.table().len(), 0, "RST 后活跃表清空");
}

#[test]
fn idle_timeout_evicts_stale_flows() {
    let mut e = FlowEngine::new(ReassemblyConfig::default(), Duration::from_secs(10));
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1000,
            flags: F_SYN,
            payload: b"",
        },
        TS,
    );
    assert_eq!(e.table().len(), 1);
    // 11 秒后的包触发清扫
    let later = Timestamp::from_unix_secs(11);
    let events = feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 2000,
            flags: F_SYN,
            payload: b"",
        },
        later,
    );
    // 旧流 IdleTimeout 关闭（同 SYN 也会 Reuse，但 idle 先触发）
    let closed = events.iter().find_map(|ev| match ev {
        FlowEvent::Closed { flow } => Some(flow.clone()),
        _ => None,
    });
    assert!(closed.is_some(), "旧流必须被空闲驱逐");
}

#[test]
fn midstream_flow_detected_without_syn() {
    let mut e = engine();
    // 无 SYN 直接收到数据
    let events = feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 7777,
            flags: F_ACK,
            payload: b"mid",
        },
        TS,
    );
    assert!(events.iter().any(|ev| matches!(
        ev,
        FlowEvent::StreamData {
            stream_offset: 0,
            ..
        }
    )));
    let flow = e.table().iter_by_id().next().expect("flow");
    assert_eq!(flow.state, packet_model::TcpFlowState::Midstream);
    // 锚定首段 seq：offset = seq - 7777
    let events = feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 7780,
            flags: F_ACK,
            payload: b"more",
        },
        TS,
    );
    assert!(events.iter().any(|ev| matches!(
        ev,
        FlowEvent::StreamData {
            stream_offset: 3,
            ..
        }
    )));
}

#[test]
fn eof_settles_unfinished_streams_with_missing_integrity() {
    let mut e = engine();
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1000,
            flags: F_SYN,
            payload: b"",
        },
        TS,
    );
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1001,
            flags: F_ACK,
            payload: b"aa",
        },
        TS,
    );
    // 洞：seq 1005（offset 4，洞 [3,4)）
    feed(
        &mut e,
        &TcpInput {
            src: client(),
            dst: server(),
            seq: 1005,
            flags: F_ACK,
            payload: b"b",
        },
        TS,
    );
    let events = e.on_capture_end();
    let flow = events
        .iter()
        .find_map(|ev| match ev {
            FlowEvent::Closed { flow } => Some(flow),
            _ => None,
        })
        .expect("closed at EOF");
    match &flow.streams[0].integrity {
        StreamIntegrity::Missing { ranges } => {
            assert_eq!(ranges.len(), 1, "洞 [3,4) 记为 Missing");
        }
        other => panic!("expected missing, got {other:?}"),
    }
}

#[test]
fn repeated_syn_preserves_flow_until_actual_idle_deadline() {
    let mut e = engine();
    let syn = TcpInput {
        src: client(),
        dst: server(),
        seq: 100,
        flags: F_SYN,
        payload: b"",
    };
    feed(&mut e, &syn, TS);
    let id = e.table().iter_by_id().next().unwrap().id;
    assert!(feed(&mut e, &syn, Timestamp::from_unix_secs(2)).is_empty());
    let ack = TcpInput {
        seq: 101,
        flags: F_ACK,
        ..syn
    };
    for t in [200, 199, 499] {
        let events = feed(&mut e, &ack, Timestamp::from_unix_secs(t));
        assert!(events.is_empty());
        assert_eq!(e.table().iter_by_id().next().unwrap().id, id);
    }
    let events = feed(&mut e, &ack, Timestamp::from_unix_secs(799));
    assert!(events.iter().any(|event| matches!(event, FlowEvent::Closed {flow}
        if flow.id == id && flow.state == packet_model::TcpFlowState::Closed(CloseReason::IdleTimeout))));
}
