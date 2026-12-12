//! 协议注册表：协议名 → 分析器工厂。
//!
//! GUI 的「切换 Schema 重新解析」= 换一个注册表条目重跑 pipeline，
//! UI 本身不接触任何解析逻辑。

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::analyzer::ProtocolAnalyzer;

/// 注册表错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RegistryError {
    /// 同名协议重复注册。
    #[error("协议 {name} 已注册（来自 {existing}）；重名协议必须先卸载")]
    AlreadyRegistered { name: String, existing: String },
    /// 查询的协议不存在。
    #[error("协议 {0} 未注册（用 `packetscope protocols` 查看已注册协议）")]
    NotFound(String),
}

/// 协议注册表（确定性顺序：按名称排序）。
#[derive(Default)]
pub struct ProtocolRegistry {
    analyzers: BTreeMap<String, Arc<dyn ProtocolAnalyzer>>,
    /// 注册来源（CLI 参数 / 内建 / 配置路径），用于重复注册时的错误信息。
    origins: BTreeMap<String, String>,
}

impl ProtocolRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// 注册分析器；重名将报错（不允许静默覆盖 —— 防止 Schema 冲突引发的静默错解析）。
    pub fn register(
        &mut self,
        analyzer: Arc<dyn ProtocolAnalyzer>,
        origin: &str,
    ) -> Result<(), RegistryError> {
        let name = analyzer.name().to_string();
        if let Some(existing_origin) = self.origins.get(&name) {
            return Err(RegistryError::AlreadyRegistered {
                name,
                existing: existing_origin.clone(),
            });
        }
        self.analyzers.insert(name.clone(), analyzer);
        self.origins.insert(name, origin.to_string());
        Ok(())
    }

    /// 按名称查找。
    pub fn get(&self, name: &str) -> Result<Arc<dyn ProtocolAnalyzer>, RegistryError> {
        self.analyzers
            .get(name)
            .cloned()
            .ok_or_else(|| RegistryError::NotFound(name.to_string()))
    }

    /// 已注册协议名（按名称排序）。
    pub fn names(&self) -> Vec<&str> {
        self.analyzers.keys().map(|s| s.as_str()).collect()
    }

    /// 注册来源（协议管理界面用）。
    pub fn origin_of(&self, name: &str) -> Option<&str> {
        self.origins.get(name).map(|s| s.as_str())
    }

    /// 注册数量。
    pub fn len(&self) -> usize {
        self.analyzers.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.analyzers.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analyzer::SchemaAnalyzer;
    use packet_dsl::{
        FieldDef, FieldKind, ProtocolSchema, ScalarType, SchemaVersion, StructDef, Transport,
    };
    use packet_framing::{FramingSpec, LenWidth};
    use packet_model::{DisplayHint, Endian};
    use smol_str::SmolStr;
    use std::collections::BTreeMap;

    fn analyzer(name: &str) -> Arc<dyn ProtocolAnalyzer> {
        Arc::new(SchemaAnalyzer::new(Arc::new(ProtocolSchema {
            name: SmolStr::from(name),
            version: SchemaVersion {
                major: 0,
                minor: 1,
                patch: 0,
            },
            transport: Transport::Tcp,
            framing: FramingSpec::length_prefix(0, LenWidth::U32, Endian::Big, true),
            port_hints: vec![],
            default_endian: Endian::Big,
            root: StructDef {
                name: name.into(),
                fields: vec![FieldDef {
                    name: SmolStr::from("msg_type"),
                    kind: FieldKind::Scalar {
                        ft: ScalarType::U16,
                        endian: None,
                    },
                    display: DisplayHint::Auto,
                    constraint: None,
                    when: None,
                    doc: None,
                }],
            },
            dispatch: None,
            variants: BTreeMap::new(),
            enums: BTreeMap::new(),
            structs: BTreeMap::new(),
        })))
    }

    #[test]
    fn register_lookup_and_sorted_names() {
        let mut reg = ProtocolRegistry::new();
        assert!(reg.is_empty());
        reg.register(analyzer("SSE_ORDER"), "protocols/sse")
            .unwrap();
        reg.register(analyzer("CHAT"), "protocols/examples")
            .unwrap();

        let names = reg.names();
        assert_eq!(names, vec!["CHAT", "SSE_ORDER"]);
        assert_eq!(reg.len(), 2);
        assert_eq!(reg.origin_of("CHAT"), Some("protocols/examples"));
        assert!(reg.get("CHAT").is_ok());
    }

    #[test]
    fn duplicate_registration_is_rejected_with_origin() {
        let mut reg = ProtocolRegistry::new();
        reg.register(analyzer("CHAT"), "a").unwrap();
        let err = reg.register(analyzer("CHAT"), "b").unwrap_err();
        match err {
            RegistryError::AlreadyRegistered { name, existing } => {
                assert_eq!(name, "CHAT");
                assert_eq!(existing, "a");
            }
            other => unreachable!("unexpected error: {other:?}"),
        }
        assert_eq!(reg.len(), 1, "重复注册不得覆盖已有条目");
    }

    #[test]
    fn missing_protocol_error_is_actionable() {
        let reg = ProtocolRegistry::new();
        let err = match reg.get("NOPE") {
            Err(e) => e,
            Ok(_) => unreachable!("registry is empty"),
        };
        assert!(err.to_string().contains("NOPE"));
        assert!(matches!(err, RegistryError::NotFound(_)));
    }
}
