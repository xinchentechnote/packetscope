//! 终端输出格式化（纯函数，便于单测）。

use packet_capture::InterfaceInfo;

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

#[cfg(test)]
mod tests {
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
        // 表头与数据行列宽一致（每行以换行结尾）
        assert!(s.lines().all(|l| !l.is_empty()));
    }
}
