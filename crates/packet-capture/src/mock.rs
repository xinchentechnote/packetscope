//! 测试用内存报文源：预置报文队列，顺序消费直到 EOF。

use std::collections::VecDeque;

use packet_model::{CapturedPacket, LinkType};

use crate::error::CaptureError;
use crate::source::{CaptureSource, CaptureStats};

/// 内存报文源（测试与 pipeline 骨架冒烟）。
#[derive(Debug)]
pub struct MockSource {
    queue: VecDeque<CapturedPacket>,
    link_type: LinkType,
}

impl MockSource {
    pub fn new(link_type: LinkType) -> Self {
        Self {
            queue: VecDeque::new(),
            link_type,
        }
    }

    /// 追加一条报文（消费顺序与追加顺序一致）。
    pub fn push(&mut self, pkt: CapturedPacket) {
        self.queue.push_back(pkt);
    }
}

impl CaptureSource for MockSource {
    fn next_packet(&mut self) -> Result<Option<CapturedPacket>, CaptureError> {
        Ok(self.queue.pop_front())
    }

    fn link_type(&self) -> LinkType {
        self.link_type
    }

    fn stats(&self) -> Result<CaptureStats, CaptureError> {
        Ok(CaptureStats::default())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;
    use packet_model::{PacketId, Timestamp};

    fn packet(id: u64) -> CapturedPacket {
        CapturedPacket {
            id: PacketId(id),
            timestamp: Timestamp::from_unix_micros(id),
            interface_id: 0,
            link_type: LinkType::Ethernet,
            captured_len: 4,
            original_len: 4,
            data: Bytes::from_static(&[0xAA; 4]),
        }
    }

    #[test]
    fn drains_in_order_then_eof() {
        let mut src = MockSource::new(LinkType::Ethernet);
        src.push(packet(1));
        src.push(packet(2));
        assert_eq!(
            src.next_packet().expect("read").expect("pkt").id,
            PacketId(1)
        );
        assert_eq!(
            src.next_packet().expect("read").expect("pkt").id,
            PacketId(2)
        );
        assert!(src.next_packet().expect("read").is_none());
        assert!(src.next_packet().expect("read").is_none()); // EOF 稳定
        assert_eq!(src.link_type(), LinkType::Ethernet);
        assert_eq!(src.stats().expect("stats").received, 0);
    }
}
