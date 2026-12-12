//! decode 基准（criterion）：
//! - `eth-ipv4-tcp-small`：74 字节 TCP 空载握手包（高频小包形态）
//! - `eth-ipv4-tcp-1k`：约 1KB payload 的数据段（吞吐形态）
//! - `eth-ipv4-udp`：UDP 数据报
//! - `eth-ipv6-tcp`：IPv6 路径
//!
//! 数字发布到 docs/performance.md（附环境与复现命令），仅记录实测，不设断言门槛。

use std::hint::black_box;
use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use criterion::{Criterion, Throughput, criterion_group, criterion_main};
use packet_decode::decode;
use packet_model::{CapturedPacket, LinkType, PacketId, Timestamp};

fn packet_of(link: LinkType, data: Vec<u8>) -> CapturedPacket {
    CapturedPacket {
        id: PacketId(1),
        timestamp: Timestamp::from_unix_micros(0),
        interface_id: 0,
        link_type: link,
        captured_len: data.len() as u32,
        original_len: data.len() as u32,
        data: Bytes::from(data),
    }
}

/// 手工组装一个 IPv6 + TCP 帧（bench 数据源）。
fn ipv6_tcp_frame(src: Ipv6Addr, dst: Ipv6Addr, payload: &[u8]) -> Vec<u8> {
    let tcp = packet_fixtures::tcp_segment(443, 50000, 1, 1, 0x18, 100, payload);
    let mut ip = Vec::with_capacity(40 + tcp.len());
    ip.push(0x60); // version 6
    ip.extend_from_slice(&[0, 0]); // traffic class / flow label
    ip.extend_from_slice(&(tcp.len() as u16).to_be_bytes());
    ip.push(6); // next header = TCP
    ip.push(64); // hop limit
    ip.extend_from_slice(&src.octets());
    ip.extend_from_slice(&dst.octets());
    ip.extend_from_slice(&tcp);
    packet_fixtures::ethernet_frame([0, 0, 0, 0, 0, 1], [0, 0, 0, 0, 0, 2], 0x86DD, &ip)
}

fn bench_decode(c: &mut Criterion) {
    let v4 = |a: u8| Ipv4Addr::new(10, 0, 0, a);

    let tcp_small =
        packet_fixtures::tcp_over_ipv4_over_ethernet(v4(1), v4(2), 9001, 8080, 1, 0, 0x02, b"");
    let payload_1k = vec![0x42u8; 1000];
    let tcp_1k = packet_fixtures::tcp_over_ipv4_over_ethernet(
        v4(1),
        v4(2),
        9001,
        8080,
        1,
        1,
        0x18,
        &payload_1k,
    );
    let udp_pkt = packet_fixtures::udp_over_ipv4_over_ethernet(v4(1), v4(2), 53, 53, b"dig");
    let v6_pkt = ipv6_tcp_frame(
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2),
        b"payload",
    );

    let cases: Vec<(&str, usize, CapturedPacket)> = vec![
        (
            "eth-ipv4-tcp-small",
            tcp_small.len(),
            packet_of(LinkType::Ethernet, tcp_small),
        ),
        (
            "eth-ipv4-tcp-1k",
            tcp_1k.len(),
            packet_of(LinkType::Ethernet, tcp_1k),
        ),
        (
            "eth-ipv4-udp",
            udp_pkt.len(),
            packet_of(LinkType::Ethernet, udp_pkt),
        ),
        (
            "eth-ipv6-tcp",
            v6_pkt.len(),
            packet_of(LinkType::Ethernet, v6_pkt),
        ),
    ];

    let mut group = c.benchmark_group("decode");
    for (name, len, pkt) in cases {
        group.throughput(Throughput::Bytes(len as u64));
        group.bench_function(name, |b| {
            b.iter(|| decode(black_box(pkt.link_type), black_box(&pkt)))
        });
    }
    group.finish();
}

criterion_group!(benches, bench_decode);
criterion_main!(benches);
