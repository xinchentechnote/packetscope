//! 小型 TCP 回归场景。时间戳单位与 PcapFileWriter 的测试输入一致（微秒）。

use crate::tcp_over_ipv4_over_ethernet;
use std::net::Ipv4Addr;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const SERVER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);

fn client(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    tcp_over_ipv4_over_ethernet(CLIENT, SERVER, 9001, 8080, seq, 0, flags, payload)
}

fn server(seq: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    tcp_over_ipv4_over_ethernet(SERVER, CLIENT, 8080, 9001, seq, 101, flags, payload)
}

pub const CHAT_FRAME: &[u8] = b"\x0c\0\0\0\x01\0\x02\0\0\0{}";

pub fn chat() -> Vec<(u64, Vec<u8>)> {
    client_segments(&[(0, CHAT_FRAME)])
}

/// 先到的 DEF 必须优先于填洞段中的 XY。
pub fn overlapping_fill() -> Vec<(u64, Vec<u8>)> {
    vec![
        (0, client(100, 0x02, b"")),
        (1, client(104, 0x18, b"DEF")),
        (2, client(101, 0x18, b"abcXY")),
    ]
}

pub fn server_out_of_order() -> Vec<(u64, Vec<u8>)> {
    vec![
        (0, client(100, 0x02, b"")),
        (1, server(300, 0x12, b"")),
        (2, server(304, 0x18, b"DEF")),
        (3, server(301, 0x18, b"abc")),
    ]
}

pub fn active_connection() -> Vec<(u64, Vec<u8>)> {
    vec![
        (0, client(100, 0x02, b"")),
        (200_000_000, client(101, 0x18, b"ab")),
        (301_000_000, client(103, 0x18, b"c")),
    ]
}

/// 将若干带流偏移的客户端 TCP 段封装成测试输入，允许段之间有缺口。
pub fn client_segments(segments: &[(u32, &[u8])]) -> Vec<(u64, Vec<u8>)> {
    let mut packets = vec![(0, client(100, 0x02, b""))];
    for (i, (offset, data)) in segments.iter().enumerate() {
        packets.push((i as u64 + 1, client(101 + offset, 0x18, data)));
    }
    packets
}
