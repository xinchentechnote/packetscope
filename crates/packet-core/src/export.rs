//! 分析结果导出：Packet List 文本表 / 单包深解析 + Hex / JSON Lines。
//!
//! CLI 与 GUI 共用的展示层逻辑（GUI 复用单元格文本生成，保证两边一致）。

use packet_decode::{DecodeIssue, DecodedLayers, IpLayer, TransportLayer};
use packet_model::CapturedPacket;
pub use packet_storage::write_analysis_json;

/// 一行 Packet List 的单元格文本（与 GUI 列一一对应）。
pub struct PacketRow {
    pub no: u64,
    pub time: String,
    pub source: String,
    pub destination: String,
    pub protocol: String,
    pub length: usize,
    pub info: String,
    pub issues: String,
}

/// 由解码结果生成一行列表单元格。
pub fn packet_row(no: u64, pkt: &CapturedPacket, layers: &DecodedLayers) -> PacketRow {
    let (source, destination, protocol, info) = match (&layers.ip, &layers.transport) {
        (Some(ip), Some(TransportLayer::Tcp(t))) => (
            format_endpoint(&ip.src, t.src_port),
            format_endpoint(&ip.dst, t.dst_port),
            "TCP".to_string(),
            tcp_info(t),
        ),
        (Some(ip), Some(TransportLayer::Udp(u))) => (
            format_endpoint(&ip.src, u.src_port),
            format_endpoint(&ip.dst, u.dst_port),
            "UDP".to_string(),
            udp_info(u),
        ),
        (Some(ip), None) => (
            ip.src.to_string(),
            ip.dst.to_string(),
            ip.protocol.to_string(),
            layers
                .issues
                .first()
                .map(|i| i.to_string())
                .unwrap_or_default(),
        ),
        (None, _) => (
            mac_text(layers.link.as_ref().map(|l| l.src)),
            mac_text(layers.link.as_ref().map(|l| l.dst)),
            match layers.link {
                Some(ref l) => format!("Eth 0x{:04X}", l.ethertype),
                None => String::from("-"),
            },
            layers
                .issues
                .first()
                .map(|i| i.to_string())
                .unwrap_or_default(),
        ),
    };
    PacketRow {
        no,
        time: pkt.timestamp.to_string(),
        source,
        destination,
        protocol,
        length: pkt.data.len(),
        info,
        issues: issues_text(layers),
    }
}

fn format_endpoint(ip: &std::net::IpAddr, port: u16) -> String {
    match ip {
        std::net::IpAddr::V4(_) => format!("{ip}:{port}"),
        std::net::IpAddr::V6(_) => format!("[{ip}]:{port}"),
    }
}

fn mac_text(mac: Option<[u8; 6]>) -> String {
    match mac {
        Some(m) => format!(
            "{:02X}:{:02X}:{:02X}:{:02X}:{:02X}:{:02X}",
            m[0], m[1], m[2], m[3], m[4], m[5]
        ),
        None => String::from("-"),
    }
}

fn tcp_info(t: &packet_decode::TcpLayer) -> String {
    let mut s = format!("{} seq={} win={}", t.flags, t.seq, t.window);
    if !t.payload.is_empty() {
        s.push_str(&format!(" len={}", t.payload.len()));
    }
    s
}

fn udp_info(u: &packet_decode::UdpLayer) -> String {
    format!("len={} payload={}", u.length, u.payload.len())
}

/// Issue 列文本（计数式；空帧无 issue 显示 `-`）。
pub fn issues_text(layers: &DecodedLayers) -> String {
    if layers.issues.is_empty() {
        return String::from("-");
    }
    let (mut t, mut c, mut u) = (0usize, 0usize, 0usize);
    for i in &layers.issues {
        match i {
            DecodeIssue::Truncated { .. } => t += 1,
            DecodeIssue::BadChecksum { .. } => c += 1,
            DecodeIssue::Unsupported { .. } => u += 1,
        }
    }
    let mut parts = Vec::new();
    if t > 0 {
        parts.push(format!("trunc×{t}"));
    }
    if c > 0 {
        parts.push(format!("cksum×{c}"));
    }
    if u > 0 {
        parts.push(format!("info×{u}"));
    }
    parts.join(",")
}

/// 单包深解析：按层打印字段树（decode 命令的 text 输出）。
pub fn format_packet_detail(no: u64, pkt: &CapturedPacket, layers: &DecodedLayers) -> String {
    let mut s = String::new();
    s.push_str(&format!(
        "Frame {no}: {} bytes, captured {}\n",
        pkt.data.len(),
        pkt.timestamp
    ));
    if pkt.is_truncated() {
        s.push_str(&format!(
            "  [snaplen 截断: captured {} / original {}]\n",
            pkt.captured_len, pkt.original_len
        ));
    }
    if let Some(link) = &layers.link {
        s.push_str(&format!(
            "Ethernet: {} → {} ethertype 0x{:04X}\n",
            mac_text(Some(link.src)),
            mac_text(Some(link.dst)),
            link.ethertype
        ));
        for (i, vlan) in link.vlans.iter().enumerate() {
            s.push_str(&format!("  VLAN[{}]: tci={vlan}\n", i + 1));
        }
    }
    if let Some(ip) = &layers.ip {
        match ip {
            IpLayer {
                src: std::net::IpAddr::V4(_),
                ..
            } => {
                s.push_str(&format!(
                    "IPv4: {} → {} proto {} ttl {} id {:?} frag_off {}\n",
                    ip.src, ip.dst, ip.protocol, ip.ttl, ip.ident, ip.fragment_offset
                ));
            }
            _ => {
                s.push_str(&format!(
                    "IPv6: {} → {} nxt {} hop {} frag_off {}\n",
                    ip.src, ip.dst, ip.protocol, ip.ttl, ip.fragment_offset
                ));
            }
        }
        s.push_str(&format!(
            "  payload(captured): {} bytes\n",
            ip.captured_payload_len
        ));
    }
    match &layers.transport {
        Some(TransportLayer::Tcp(t)) => {
            s.push_str(&format!(
                "TCP: {} → {} seq={} ack={} flags={} win={}\n",
                t.src_port, t.dst_port, t.seq, t.ack, t.flags, t.window
            ));
            s.push_str(&format!("  payload: {} bytes\n", t.payload.len()));
        }
        Some(TransportLayer::Udp(u)) => {
            s.push_str(&format!(
                "UDP: {} → {} len={} payload={}\n",
                u.src_port,
                u.dst_port,
                u.length,
                u.payload.len()
            ));
        }
        None => {}
    }
    for issue in &layers.issues {
        s.push_str(&format!("  [issue] {issue}\n"));
    }
    s.push('\n');
    s.push_str(&hex_dump(&pkt.data, 0));
    s
}

/// 经典三栏 hex dump：偏移 / 十六进制 / ASCII。
pub fn hex_dump(data: &[u8], base_offset: usize) -> String {
    let mut s = String::new();
    for (row, chunk) in data.chunks(16).enumerate() {
        let offset = base_offset + row * 16;
        s.push_str(&format!("{offset:08X}  "));
        for i in 0..16 {
            if i == 8 {
                s.push(' ');
            }
            match chunk.get(i) {
                Some(b) => s.push_str(&format!("{b:02X} ")),
                None => s.push_str("   "),
            }
        }
        s.push_str(" |");
        for b in chunk {
            s.push(if (0x20..0x7F).contains(b) {
                *b as char
            } else {
                '.'
            });
        }
        s.push_str("|\n");
    }
    s
}

/// 单包解码结果的 JSON（decode --format json）。
pub fn packet_to_json(
    no: u64,
    pkt: &CapturedPacket,
    layers: &DecodedLayers,
) -> serde_json::Result<String> {
    serde_json::to_string(&packet_json_value(no, pkt, layers))
}

/// JSON 值构造（analyze --format json 每行复用）。
pub fn packet_json_value(
    no: u64,
    pkt: &CapturedPacket,
    layers: &DecodedLayers,
) -> serde_json::Value {
    let mut obj = serde_json::json!({
        "no": no,
        "timestamp": pkt.timestamp.to_string(),
        "frame_length": pkt.data.len(),
        "captured_length": pkt.captured_len,
        "original_length": pkt.original_len,
    });
    if let Some(link) = &layers.link {
        obj["ethernet"] = serde_json::json!({
            "src": mac_text(Some(link.src)),
            "dst": mac_text(Some(link.dst)),
            "ethertype": format!("0x{:04X}", link.ethertype),
            "vlans": link.vlans,
        });
    }
    if let Some(ip) = &layers.ip {
        obj["ip"] = serde_json::json!({
            "src": ip.src.to_string(),
            "dst": ip.dst.to_string(),
            "protocol": ip.protocol.to_string(),
            "ttl": ip.ttl,
            "ident": ip.ident,
            "fragment_offset": ip.fragment_offset,
            "captured_payload_len": ip.captured_payload_len,
        });
    }
    match &layers.transport {
        Some(TransportLayer::Tcp(t)) => {
            obj["tcp"] = serde_json::json!({
                "src_port": t.src_port,
                "dst_port": t.dst_port,
                "seq": t.seq,
                "ack": t.ack,
                "flags": t.flags.to_string(),
                "window": t.window,
                "payload_len": t.payload.len(),
            });
        }
        Some(TransportLayer::Udp(u)) => {
            obj["udp"] = serde_json::json!({
                "src_port": u.src_port,
                "dst_port": u.dst_port,
                "length": u.length,
                "payload_len": u.payload.len(),
            });
        }
        None => {}
    }
    if !layers.issues.is_empty() {
        obj["issues"] = serde_json::json!(
            layers
                .issues
                .iter()
                .map(|i| i.to_string())
                .collect::<Vec<_>>()
        );
    }
    obj
}

/// analyze 汇总统计的文本（表尾）。
pub fn format_summary(session: &crate::session::Session) -> String {
    let (truncated, cksum, informational) = session.issue_stats();
    let mut proto_counts: std::collections::BTreeMap<String, usize> =
        std::collections::BTreeMap::new();
    for layers in session.decoded_all() {
        let key: String = match &layers.transport {
            Some(TransportLayer::Tcp(_)) => String::from("TCP"),
            Some(TransportLayer::Udp(_)) => String::from("UDP"),
            None => match (&layers.ip, &layers.link) {
                (Some(ip), _) => ip.protocol.to_string(),
                (None, Some(_)) => String::from("Ethernet"),
                (None, None) => String::from("Undecoded"),
            },
        };
        *proto_counts.entry(key.to_string()).or_default() += 1;
    }
    let mut s = String::new();
    s.push_str("\n=== 分析汇总 ===\n");
    s.push_str(&format!("报文总数: {}\n", session.packet_count()));
    for (proto, count) in &proto_counts {
        s.push_str(&format!("{proto}: {count}\n"));
    }
    s.push_str(&format!(
        "L2–L4 解析失败: truncated={truncated} checksum={cksum}；信息性: {informational}\n"
    ));
    s
}
