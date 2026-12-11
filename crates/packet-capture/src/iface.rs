//! 网卡枚举。

use std::net::IpAddr;

use crate::error::CaptureError;

/// 网卡信息（跨平台统一表示）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InterfaceInfo {
    /// 系统网卡名（如 `en0` / `eth0`）。
    pub name: String,
    /// 人可读描述（部分平台缺失）。
    pub description: Option<String>,
    /// 关联地址。
    pub addresses: Vec<IpAddr>,
}

/// 列出系统网卡。
#[cfg(feature = "libpcap")]
pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, CaptureError> {
    let devices = pcap::Device::list().map_err(|e| CaptureError::Libpcap(e.to_string()))?;
    Ok(devices
        .into_iter()
        .map(|d| InterfaceInfo {
            name: d.name,
            description: d.desc,
            addresses: d.addresses.iter().map(|a| a.addr).collect(),
        })
        .collect())
}

/// 列出系统网卡（libpcap 支持未编译时的桩）。
#[cfg(not(feature = "libpcap"))]
pub fn list_interfaces() -> Result<Vec<InterfaceInfo>, CaptureError> {
    Err(CaptureError::LibpcapUnavailable)
}

#[cfg(all(test, feature = "libpcap"))]
mod tests {
    use super::*;

    #[test]
    fn host_has_at_least_one_interface() {
        let list = list_interfaces().expect("device list");
        assert!(!list.is_empty());
        // 网卡名非空
        assert!(list.iter().all(|i| !i.name.is_empty()));
    }
}
