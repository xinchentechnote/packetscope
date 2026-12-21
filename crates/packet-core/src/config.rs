//! 应用配置（TOML 文件 + 代码默认值）。
//!
//! 缺失字段一律回落默认值，保证旧配置文件在新版本下继续可用。

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

/// GUI 主题。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Theme {
    Dark,
    Light,
}

/// 全局配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Config {
    /// GUI 主题。
    pub theme: Theme,
    /// 协议 Schema 搜索路径。
    pub schema_paths: Vec<PathBuf>,
    /// TCP 重组 gap 放弃超时（毫秒）。
    pub reassembly_gap_timeout_ms: u64,
    /// 单方向乱序缓冲上限（字节）。
    pub reassembly_pending_limit_bytes: usize,
    /// TCP 连接空闲关闭时间（毫秒）。
    pub flow_idle_timeout_ms: u64,
    /// 全部活跃 TCP 连接共享的乱序、分帧与来源元数据预算。
    pub max_buffered_bytes: usize,
    /// 最多保留的流诊断条数，超出后仍累计数量并标记运行异常。
    pub max_stream_issues: usize,
    /// 流表容量上限。
    pub max_flows: usize,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            theme: Theme::Dark,
            schema_paths: vec![PathBuf::from("./protocols")],
            reassembly_gap_timeout_ms: 5_000,
            reassembly_pending_limit_bytes: 4 * 1024 * 1024,
            max_flows: 100_000,
            max_buffered_bytes: 256 * 1024 * 1024,
            max_stream_issues: 10_000,
            flow_idle_timeout_ms: 300_000,
        }
    }
}

impl Config {
    pub(crate) fn flow_engine(&self) -> packet_flow::FlowEngine {
        use std::time::Duration;
        packet_flow::FlowEngine::with_capacity(
            packet_flow::ReassemblyConfig {
                gap_timeout: Duration::from_millis(self.reassembly_gap_timeout_ms),
                pending_limit_bytes: self.reassembly_pending_limit_bytes,
                ..Default::default()
            },
            Duration::from_millis(self.flow_idle_timeout_ms),
            self.max_flows,
        )
    }

    /// 从 TOML 文本加载。
    pub fn parse_toml(text: &str) -> Result<Self, toml::de::Error> {
        toml::from_str(text)
    }

    /// 序列化为 TOML 文本。
    pub fn to_toml_string(&self) -> Result<String, toml::ser::Error> {
        toml::to_string_pretty(self)
    }

    /// 用户级默认配置路径（`~/.config/packetscope/config.toml` 或
    /// `%APPDATA%\packetscope\config.toml`）。无法确定时返回 `None`。
    pub fn default_path() -> Option<PathBuf> {
        if cfg!(windows) {
            std::env::var_os("APPDATA").map(|p| PathBuf::from(p).join("packetscope"))
        } else {
            std::env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
                .map(|base| base.join("packetscope"))
        }
        .map(|dir| dir.join("config.toml"))
    }

    /// 从指定文件加载；文件不存在返回 `None`（交由调用方决定是否落默认配置）。
    pub fn load(path: &Path) -> Result<Option<Self>, toml::de::Error> {
        match std::fs::read_to_string(path) {
            Ok(text) => Self::parse_toml(&text).map(Some),
            Err(_) => Ok(None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn defaults_roundtrip_through_toml() {
        let cfg = Config::default();
        let text = cfg.to_toml_string().unwrap();
        let back = Config::parse_toml(&text).unwrap();
        assert_eq!(cfg, back);
    }

    #[test]
    fn partial_files_fall_back_to_defaults() {
        let text = r#"
theme = "light"
"#;
        let cfg = Config::parse_toml(text).unwrap();
        assert_eq!(cfg.theme, Theme::Light);
        assert_eq!(cfg.max_flows, Config::default().max_flows);
        assert_eq!(cfg.schema_paths, vec![PathBuf::from("./protocols")]);
    }

    #[test]
    fn invalid_theme_is_rejected_not_silently_coerced() {
        let text = r#"theme = "solarized""#;
        assert!(Config::parse_toml(text).is_err());
    }
}
