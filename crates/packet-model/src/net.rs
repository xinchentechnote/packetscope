//! 网络端点与 TCP 流标识。

use std::fmt;
use std::net::IpAddr;

/// TCP 流方向：以「首个被观察到的一端」为客户端，
/// 与 Wireshark 的会话着色约定一致；真正的客户端/服务端角色由协议层判断。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Direction {
    /// 客户端 → 服务端（即发起方向）。
    ClientToServer,
    /// 服务端 → 客户端。
    ServerToClient,
}

impl Direction {
    /// 反向。
    pub const fn reverse(self) -> Self {
        match self {
            Self::ClientToServer => Self::ServerToClient,
            Self::ServerToClient => Self::ClientToServer,
        }
    }

    /// 作为 `[TcpFlow::streams]` 数组下标。
    pub const fn as_index(self) -> usize {
        self as usize
    }

    /// GUI 用的短标签。
    pub const fn label(self) -> &'static str {
        match self {
            Self::ClientToServer => "C\u{2192}S",
            Self::ServerToClient => "S\u{2192}C",
        }
    }
}

impl fmt::Display for Direction {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.label())
    }
}

/// IP + 端口。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct IpEndpoint {
    pub ip: IpAddr,
    pub port: u16,
}

impl IpEndpoint {
    pub const fn new(ip: IpAddr, port: u16) -> Self {
        Self { ip, port }
    }
}

impl fmt::Display for IpEndpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.ip {
            IpAddr::V4(_) => write!(f, "{}:{}", self.ip, self.port),
            IpAddr::V6(_) => write!(f, "[{}]:{}", self.ip, self.port),
        }
    }
}

/// 规范化的四元组流键：端点按字典序排序存放，使同一连接的两个方向指向同一键。
///
/// 连接双方真实角色（谁先发起）由 [`crate::TcpFlow`] 上的 `initiator` 单独记录，
/// 不依赖键的顺序。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct FlowKey {
    /// 字典序较小的端点。
    pub a: IpEndpoint,
    /// 字典序较大的端点。
    pub b: IpEndpoint,
}

impl FlowKey {
    /// 由一次观察到的 (源, 目的) 构造规范化流键。
    ///
    /// 非 const：端点排序依赖 `IpAddr` 的非 const `PartialOrd`。
    pub fn new(src: IpEndpoint, dst: IpEndpoint) -> Self {
        if src <= dst {
            Self { a: src, b: dst }
        } else {
            Self { a: dst, b: src }
        }
    }

    /// 两个端点。
    pub const fn endpoints(self) -> (IpEndpoint, IpEndpoint) {
        (self.a, self.b)
    }

    /// 端点是否属于本流。
    pub fn contains(self, ep: IpEndpoint) -> bool {
        self.a == ep || self.b == ep
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} \u{2194} {}", self.a, self.b)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    fn ep_v4(a: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddr::V4(Ipv4Addr::new(10, 0, 0, a)), port)
    }

    #[test]
    fn flow_key_normalizes_both_directions() {
        let client = ep_v4(1, 9001);
        let server = ep_v4(2, 8080);
        assert_eq!(FlowKey::new(client, server), FlowKey::new(server, client));
        // 排序后 a 为字典序较小者
        assert_eq!(FlowKey::new(server, client).a, client);
    }

    #[test]
    fn flow_key_contains_and_displays() {
        let client = ep_v4(1, 9001);
        let server = ep_v4(2, 8080);
        let key = FlowKey::new(client, server);
        assert!(key.contains(server));
        assert!(!key.contains(ep_v4(3, 1234)));
        assert_eq!(key.to_string(), "10.0.0.1:9001 \u{2194} 10.0.0.2:8080");
    }

    #[test]
    fn ipv6_endpoints_render_brackets() {
        let ep = IpEndpoint::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 8080);
        assert_eq!(ep.to_string(), "[::1]:8080");
    }

    #[test]
    fn direction_helpers() {
        assert_eq!(
            Direction::ClientToServer.reverse(),
            Direction::ServerToClient
        );
        assert_eq!(Direction::ClientToServer.as_index(), 0);
        assert_eq!(Direction::ServerToClient.as_index(), 1);
        assert_eq!(Direction::ClientToServer.to_string(), "C\u{2192}S");
    }
}
