//! 终端输出格式化（纯函数，便于单测；GUI 复用同源逻辑保证展示一致）。

use packet_capture::InterfaceInfo;
use packet_core::export::PacketRow;

/// 网卡列表 → 对齐表格。
pub fn format_interfaces(list: &[InterfaceInfo]) -> String {
    let mut out = String::new();
    if list.is_empty() {
        out.push_str("未发现网卡（macOS/Linux 需 libpcap，Windows 需安装 Npcap）\n");
        return out;
    }

    let name_width = list.iter().map(|i| i.name.len()).max().unwrap_or(0).max(4);
    let rows: Vec<(&InterfaceInfo, String)> = list
        .iter()
        .map(|i| {
            (
                i,
                i.addresses
                    .iter()
                    .map(|a| a.to_string())
                    .collect::<Vec<_>>()
                    .join(", "),
            )
        })
        .collect();
    let addr_width = rows.iter().map(|(_, a)| a.len()).max().unwrap_or(0).max(9);

    out.push_str(&format!(
        "{:<nw$}  {:<aw$}  DESCRIPTION\n",
        "NAME",
        "ADDRESSES",
        nw = name_width,
        aw = addr_width
    ));
    out.push_str(&format!("{}\n", "-".repeat(name_width + addr_width + 15)));
    for (i, addrs) in &rows {
        let addr_col = if addrs.is_empty() {
            "-"
        } else {
            addrs.as_str()
        };
        out.push_str(&format!(
            "{:<nw$}  {:<aw$}  {}\n",
            i.name,
            addr_col,
            i.description.as_deref().unwrap_or("-"),
            nw = name_width,
            aw = addr_width
        ));
    }
    out
}

/// Packet List → 对齐文本表（analyze 命令的 text 输出）。
pub fn format_packet_table(rows: &[PacketRow]) -> String {
    let mut out = String::new();
    if rows.is_empty() {
        out.push_str("（0 条报文）\n");
        return out;
    }
    let no_w = 4.max(
        rows.iter()
            .map(|r| r.no.to_string().len())
            .max()
            .unwrap_or(0),
    );
    let src_w = 4.max(rows.iter().map(|r| r.source.len()).max().unwrap_or(0));
    let dst_w = 4.max(rows.iter().map(|r| r.destination.len()).max().unwrap_or(0));
    let proto_w = 4.max(rows.iter().map(|r| r.protocol.len()).max().unwrap_or(0));
    let len_w = 4.max(
        rows.iter()
            .map(|r| r.length.to_string().len())
            .max()
            .unwrap_or(0),
    );
    let iss_w = rows.iter().map(|r| r.issues.len()).max().unwrap_or(0);

    out.push_str(&format!(
        "{:>nw$}  {:<sw$}  {:<dw$}  {:<pw$}  {:>lw$}  ISSUES  INFO\n",
        "NO",
        "SOURCE",
        "DESTINATION",
        "PROTO",
        "LEN",
        nw = no_w,
        sw = src_w,
        dw = dst_w,
        pw = proto_w,
        lw = len_w
    ));
    for r in rows {
        out.push_str(&format!(
            "{:>nw$}  {:<sw$}  {:<dw$}  {:<pw$}  {:>lw$}  {:<iw$}  {}\n",
            r.no,
            r.source,
            r.destination,
            r.protocol,
            r.length,
            r.issues,
            r.info,
            nw = no_w,
            sw = src_w,
            dw = dst_w,
            pw = proto_w,
            lw = len_w,
            iw = iss_w
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use std::net::{IpAddr, Ipv4Addr};

    fn iface(name: &str, desc: Option<&str>, addrs: Vec<IpAddr>) -> InterfaceInfo {
        InterfaceInfo {
            name: name.to_string(),
            description: desc.map(str::to_string),
            addresses: addrs,
        }
    }

    #[test]
    fn empty_list_prints_install_hint() {
        let s = format_interfaces(&[]);
        assert!(s.contains("Npcap"));
    }

    #[test]
    fn table_aligns_and_includes_all_devices() {
        let list = vec![
            iface(
                "lo0",
                None,
                vec![
                    IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
                    IpAddr::V6("::1".parse().unwrap()),
                ],
            ),
            iface(
                "en0",
                Some("Wi-Fi"),
                vec![IpAddr::V4(Ipv4Addr::new(192, 168, 1, 10))],
            ),
        ];
        let s = format_interfaces(&list);
        assert!(s.contains("NAME"));
        assert!(s.contains("lo0"));
        assert!(s.contains("en0"));
        assert!(s.contains("192.168.1.10"));
        assert!(s.contains("Wi-Fi"));
        assert!(s.lines().all(|l| !l.is_empty()));
    }

    #[test]
    fn packet_table_renders_header_and_rows() {
        let rows = vec![PacketRow {
            no: 1,
            time: "2023-01-01T00:00:00Z".into(),
            source: "10.0.0.1:9001".into(),
            destination: "10.0.0.2:8080".into(),
            protocol: "TCP".into(),
            length: 54,
            info: ".S...... seq=0".into(),
            issues: "-".into(),
        }];
        let s = format_packet_table(&rows);
        assert!(s.contains("NO"));
        assert!(s.contains("10.0.0.1:9001"));
        assert!(s.contains(".S......"));
        // 空列表
        assert!(format_packet_table(&[]).contains("0 条"));
    }
}
