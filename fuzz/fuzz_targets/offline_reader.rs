#![no_main]

//! Fuzz 目标：离线文件读取器（经典 pcap + pcapng 分派）。
//! 断言：畸形文件报错而非 panic；不会无限制分配（readers 内置卫兵）。

use libfuzzer_sys::fuzz_target;
use packet_capture::CaptureSource;
use std::io::Cursor;

fuzz_target!(|data: &[u8]| {
    // 经典 pcap reader 直接吞任意字节
    if let Ok(mut src) = packet_capture::PcapFileSource::new(Cursor::new(data.to_vec())) {
        // 消费到 EOF / 错误（限制迭代防无限流）
        for _ in 0..10_000 {
            match src.next_packet() {
                Ok(Some(_)) => continue,
                _ => break,
            }
        }
    }
    // pcapng reader：仅当字节流以 pcapng 魔数开头（构造函数自身校验）
    if data.len() >= 4 && data[0..4] == [0x0A, 0x0D, 0x0D, 0x0A] {
        if let Ok(mut src) = packet_capture::PcapngFileSource::new(Cursor::new(data.to_vec())) {
            for _ in 0..10_000 {
                match src.next_packet() {
                    Ok(Some(_)) => continue,
                    _ => break,
                }
            }
        }
    }
});
