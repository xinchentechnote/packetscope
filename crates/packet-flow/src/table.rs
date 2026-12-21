//! 流表：`FlowKey` → `TcpFlow` 的映射与生命周期。

use std::collections::BTreeMap;

use packet_model::{FlowId, FlowKey, IpEndpoint, TcpFlow, Timestamp};
use rustc_hash::FxHashMap;

/// 流表操作错误。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum FlowError {
    /// 流表容量已满。FlowEngine 创建新流前会先按空闲时间驱逐。
    #[error("流表已满（max {max}），拒绝新建流")]
    TableFull { max: usize },
}

/// TCP 流表。
///
/// - 主索引 `FxHashMap<FlowKey, TcpFlow>`：每包 O(1) 查找；
/// - `by_id` 有序索引：GUI 按 ID 顺序遍历 / 定位流。
pub struct FlowTable {
    flows: FxHashMap<FlowKey, TcpFlow>,
    by_id: BTreeMap<FlowId, FlowKey>,
    next_id: u64,
    max_flows: usize,
}

impl Default for FlowTable {
    fn default() -> Self {
        Self::new(100_000)
    }
}

impl FlowTable {
    /// 以容量上限建表。
    pub fn new(max_flows: usize) -> Self {
        Self {
            flows: FxHashMap::default(),
            by_id: BTreeMap::new(),
            next_id: 1,
            max_flows: max_flows.max(1),
        }
    }

    /// 容量上限。
    pub fn max_flows(&self) -> usize {
        self.max_flows
    }

    /// 当前流数量。
    pub fn len(&self) -> usize {
        self.flows.len()
    }

    /// 是否为空。
    pub fn is_empty(&self) -> bool {
        self.flows.is_empty()
    }

    /// 查找或创建流。
    ///
    /// `initiator` 为本次观察到的源端点；新建流时作为方向锚点记录
    /// （同一连接后续调用应保证传入相同端点 —— 由 Phase 3 状态机保证）。
    pub fn get_or_create(
        &mut self,
        key: &FlowKey,
        initiator: &IpEndpoint,
        ts: Timestamp,
    ) -> Result<&mut TcpFlow, FlowError> {
        if !self.flows.contains_key(key) && self.flows.len() >= self.max_flows {
            return Err(FlowError::TableFull {
                max: self.max_flows,
            });
        }
        let next_id = &mut self.next_id;
        Ok(self.flows.entry(*key).or_insert_with(|| {
            let id = FlowId(*next_id);
            *next_id += 1;
            self.by_id.insert(id, *key);
            TcpFlow::new(id, *key, *initiator, ts)
        }))
    }

    /// 按四元组键查找。
    pub fn get(&self, key: &FlowKey) -> Option<&TcpFlow> {
        self.flows.get(key)
    }

    /// 按四元组键可变查找（状态机推进用）。
    pub fn get_mut(&mut self, key: &FlowKey) -> Option<&mut TcpFlow> {
        self.flows.get_mut(key)
    }

    /// 按 ID 查找（GUI 列表定位用）。
    pub fn get_by_id(&self, id: FlowId) -> Option<&TcpFlow> {
        self.by_id.get(&id).and_then(|key| self.flows.get(key))
    }

    /// 按 ID 顺序遍历所有流。
    pub fn iter_by_id(&self) -> impl Iterator<Item = &TcpFlow> {
        self.by_id.values().filter_map(|key| self.flows.get(key))
    }

    /// 移除流（关闭 / 复用 / 驱逐后由 FlowEngine 调用）。
    /// 返回被移除的流（若有）。
    pub fn remove(&mut self, key: &FlowKey) -> Option<TcpFlow> {
        let flow = self.flows.remove(key)?;
        self.by_id.remove(&flow.id);
        Some(flow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use packet_model::Direction;
    use std::net::{IpAddr, Ipv4Addr};

    fn ep(a: u8, port: u16) -> IpEndpoint {
        IpEndpoint::new(IpAddr::V4(Ipv4Addr::new(172, 16, 0, a)), port)
    }

    #[test]
    fn both_directions_share_one_flow() {
        let client = ep(1, 5000);
        let server = ep(2, 8080);
        let k1 = FlowKey::new(client, server);
        let k2 = FlowKey::new(server, client);
        assert_eq!(k1, k2);

        let mut table = FlowTable::new(10);
        let ts = Timestamp::from_unix_micros(1);
        let id1 = table.get_or_create(&k1, &client, ts).unwrap().id;
        assert_eq!(id1, FlowId(1));
        let id2 = table.get_or_create(&k2, &server, ts).unwrap().id;
        assert_eq!(id1, id2, "同一连接两个方向必须命中同一流");
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn distinct_flows_get_increasing_ids_and_are_iterable() {
        let a = FlowKey::new(ep(1, 1000), ep(9, 80));
        let b = FlowKey::new(ep(2, 1000), ep(9, 80));
        let mut table = FlowTable::new(10);
        let ts = Timestamp::from_unix_micros(0);

        let id_a = table.get_or_create(&a, &ep(1, 1000), ts).unwrap().id;
        let id_b = table.get_or_create(&b, &ep(2, 1000), ts).unwrap().id;
        assert!(id_b.0 > id_a.0);

        let ids: Vec<FlowId> = table.iter_by_id().map(|f| f.id).collect();
        assert_eq!(ids, vec![id_a, id_b]);
        assert_eq!(table.get_by_id(id_b).map(|f| f.key), Some(b));
        assert!(table.get_by_id(FlowId(999)).is_none());
    }

    #[test]
    fn direction_resolution_uses_initiator_anchor() {
        let client = ep(1, 5000);
        let server = ep(2, 8080);
        let key = FlowKey::new(client, server);
        let mut table = FlowTable::new(10);
        let flow = table
            .get_or_create(&key, &client, Timestamp::from_unix_micros(0))
            .unwrap();
        assert_eq!(flow.direction_of(&client), Some(Direction::ClientToServer));
        assert_eq!(flow.direction_of(&server), Some(Direction::ServerToClient));
    }

    #[test]
    fn table_full_returns_error_instead_of_unbounded_growth() {
        let key = FlowKey::new(ep(1, 1), ep(2, 2));
        let mut table = FlowTable::new(1);
        let ts = Timestamp::from_unix_micros(0);
        assert!(table.get_or_create(&key, &ep(1, 1), ts).is_ok());
        let other = FlowKey::new(ep(3, 1), ep(4, 2));
        let err = table.get_or_create(&other, &ep(3, 1), ts).unwrap_err();
        assert_eq!(err, FlowError::TableFull { max: 1 });
    }
}
