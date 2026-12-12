//! L2-L4 解码结果类型。

use std::net::IpAddr;

use bytes::Bytes;
use smol_str::SmolStr;

use crate::flags::TcpFlags;

/// 一条报文的解码结果：可达的层 + 问题清单。
///
/// 各层相互独立：IPv4 头部完整但 TCP 头部截断时，`ip` 有值、
/// `transport` 为 `None` 且 `issues` 记录截断原因。
#[derive(Debug, Clone, Default, PartialEq)]
pub struct DecodedLayers {
    /// 链路层（仅 Ethernet 封装时有值）。
    pub link: Option<EthernetLayer>,
    /// 网络层（IPv4 / IPv6）。
    pub ip: Option<IpLayer>,
    /// 传输层（TCP / UDP）。
    pub transport: Option<TransportLayer>,
    /// 解码过程中发现的问题（截断 / 不支持 / 校验和错误）。
    pub issues: Vec<DecodeIssue>,
}

/// 以太网帧头信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EthernetLayer {
    pub dst: [u8; 6],
    pub src: [u8; 6],
    /// 最终 ethertype（穿过 VLAN 标签后的上层协议类型）。
    pub ethertype: u16,
    /// 途经的 VLAN TCI 列表（802.1Q / Q-in-Q，按出现顺序）。
    pub vlans: Vec<u16>,
}

/// 网络层信息（IPv4 与 IPv6 统一表示；具体版本由地址类型自证）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpLayer {
    pub src: IpAddr,
    pub dst: IpAddr,
    /// 上层协议号。
    pub protocol: IpProto,
    /// 头部之后被捕获到的字节数（截断时短于真实值）。
    pub captured_payload_len: u16,
    /// TTL（IPv6 为 hop limit）。
    pub ttl: u8,
    /// IPv4 标识字段（IPv6 为 `None`）。
    pub ident: Option<u16>,
    /// 分片偏移（8 字节单位；IPv4 由 flags/frag 字段得出，IPv6 扩展头同）。
    pub fragment_offset: u16,
}

/// IP 协议号。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum IpProto {
    Tcp,
    Udp,
    Icmp,
    /// 未识别的协议号，保留原始值。
    Other(u8),
}

impl IpProto {
    /// 由 IP 头部 protocol 字段构造。
    pub const fn from_number(num: u8) -> Self {
        match num {
            6 => Self::Tcp,
            17 => Self::Udp,
            1 => Self::Icmp,
            other => Self::Other(other),
        }
    }

    /// 还原协议号。
    pub const fn to_number(self) -> u8 {
        match self {
            Self::Tcp => 6,
            Self::Udp => 17,
            Self::Icmp => 1,
            Self::Other(n) => n,
        }
    }
}

impl std::fmt::Display for IpProto {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Tcp => f.write_str("TCP"),
            Self::Udp => f.write_str("UDP"),
            Self::Icmp => f.write_str("ICMP"),
            Self::Other(n) => write!(f, "IP proto {n}"),
        }
    }
}

/// 传输层。
#[derive(Debug, Clone, PartialEq)]
pub enum TransportLayer {
    Tcp(TcpLayer),
    Udp(UdpLayer),
}

impl TransportLayer {
    /// 端口对 `(源, 目的)`。
    pub fn ports(&self) -> (u16, u16) {
        match self {
            Self::Tcp(t) => (t.src_port, t.dst_port),
            Self::Udp(u) => (u.src_port, u.dst_port),
        }
    }
}

/// TCP 头部语义信息（Phase 3 重组的输入）。
#[derive(Debug, Clone, PartialEq)]
pub struct TcpLayer {
    pub src_port: u16,
    pub dst_port: u16,
    pub seq: u32,
    pub ack: u32,
    pub flags: TcpFlags,
    pub window: u16,
    /// 已捕获的 payload（`Bytes` 切片，与原报文共享内存）。
    pub payload: Bytes,
}

/// UDP 头部信息。
#[derive(Debug, Clone, PartialEq)]
pub struct UdpLayer {
    pub src_port: u16,
    pub dst_port: u16,
    /// UDP 头部声明的长度（含 8 字节 UDP 头）。
    pub length: u16,
    pub payload: Bytes,
}

/// 解码问题（是数据，不是错误）。
///
/// 分类语义（analyze 退出码据此判定）：
/// - [`DecodeIssue::Truncated`] / [`DecodeIssue::BadChecksum`] = 解析失败信号；
/// - [`DecodeIssue::Unsupported`] = 信息性（ARP、IP 分片等正常但无法继续
///   下钻的流量），不是失败。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecodeIssue {
    /// 层头部长于捕获数据，该层及以下未解码。
    Truncated { layer: SmolStr },
    /// 不支持或无法继续解释的内容（如 ARP、非 IPv4/IPv6 ethertype、IP 分片）。
    Unsupported { reason: SmolStr },
    /// 校验和不匹配（IPv4 头部校验和等）。
    BadChecksum { layer: SmolStr },
}

impl std::fmt::Display for DecodeIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Truncated { layer } => write!(f, "{layer} 头部被截断"),
            Self::Unsupported { reason } => write!(f, "不支持: {reason}"),
            Self::BadChecksum { layer } => write!(f, "{layer} 校验和不匹配"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_proto_roundtrip() {
        assert_eq!(IpProto::from_number(6), IpProto::Tcp);
        assert_eq!(IpProto::from_number(17), IpProto::Udp);
        assert_eq!(IpProto::from_number(41), IpProto::Other(41));
        assert_eq!(IpProto::Tcp.to_number(), 6);
        assert_eq!(IpProto::from_number(6).to_string(), "TCP");
    }

    #[test]
    fn empty_layers_is_neutral() {
        let d = DecodedLayers::default();
        assert!(d.link.is_none());
        assert!(d.ip.is_none());
        assert!(d.transport.is_none());
        assert!(d.issues.is_empty());
        let issue = DecodeIssue::Truncated {
            layer: SmolStr::from("TCP"),
        };
        assert!(issue.to_string().contains("TCP"));
    }

    #[test]
    fn transport_ports_are_uniform() {
        let tcp = TransportLayer::Tcp(TcpLayer {
            src_port: 1,
            dst_port: 2,
            seq: 0,
            ack: 0,
            flags: TcpFlags::default(),
            window: 0,
            payload: Bytes::new(),
        });
        assert_eq!(tcp.ports(), (1, 2));
        let udp = TransportLayer::Udp(UdpLayer {
            src_port: 3,
            dst_port: 4,
            length: 8,
            payload: Bytes::new(),
        });
        assert_eq!(udp.ports(), (3, 4));
    }
}
