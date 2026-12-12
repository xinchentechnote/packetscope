#![no_main]

//! Fuzz 目标：decode 全链路。
//! 断言：任意字节序列（任意链路类型）不 panic、不越界（ADR-5 / §10 fuzz 要求）。

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    for link in [
        packet_model::LinkType::Ethernet,
        packet_model::LinkType::RawIp,
        packet_model::LinkType::Null,
        packet_model::LinkType::LinuxSll,
    ] {
        let pkt = packet_model::CapturedPacket {
            id: packet_model::PacketId(1),
            timestamp: packet_model::Timestamp::from_unix_micros(0),
            interface_id: 0,
            link_type: link,
            captured_len: data.len() as u32,
            original_len: data.len() as u32,
            data: bytes::Bytes::copy_from_slice(data),
        };
        let _ = packet_decode::decode(link, &pkt);
    }
});
