//! 解码入口：按链路类型分派到各层解析器（ADR-5：永不失败，永不 panic）。

use crate::ethernet::decode_ethernet;
use crate::link::decode_after_link;

use packet_model::{CapturedPacket, LinkType};

use crate::layers::DecodedLayers;

/// 解码一条报文的 L2-L4 层。
///
/// 永不返回 `Err`、永不 panic：畸形或恶意输入产出「可达的层 + issues」。
/// 各解码器都只做有界读取，字段切片一律经由 [`bytes::Bytes::slice`]（共享内存）。
pub fn decode(link: LinkType, pkt: &CapturedPacket) -> DecodedLayers {
    match link {
        LinkType::Ethernet => decode_ethernet(pkt),
        // 无以太网帧头的链路类型：直接进入网络层解析
        LinkType::RawIp | LinkType::Null | LinkType::LinuxSll => decode_after_link(link, pkt),
        LinkType::Unknown(raw) => {
            let mut out = DecodedLayers::default();
            out.issues.push(crate::layers::DecodeIssue::Unsupported {
                reason: smol_str::format_smolstr!("linktype {raw}"),
            });
            out
        }
    }
}
