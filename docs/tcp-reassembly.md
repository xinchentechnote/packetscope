# TCP 重组设计文档

> 本文是 `packet-reassembly` + `packet-flow` 的算法规格与**限制声明**。
> 架构总纲见 [architecture.md](architecture.md) §6；P3 实测性能见 [performance.md](performance.md)。

## 1. 语义定义

| 项 | 定义 |
| --- | --- |
| anchor_seq | 流偏移锚点 = ISN+1（见过 SYN）或首个数据段 seq（midstream 捕获） |
| stream_offset | 64 位逻辑偏移，按交付字节和已跳过缺口推进。线上序列号为 `anchor_seq + stream_offset` 的低 32 位 |
| 交付（Data 事件） | 字节进入重组流，offset 单调递增、互不重叠（proptest 保证） |
| 洞（Gap） | `[next_offset, 某段流偏移)` 之间的缺失字节（offset 域记录） |
| first-wins | 重叠区保留先到的字节，冲突以 `OverlapMismatch` 事件暴露 |
| PacketOrigin | 零拷贝载荷相对捕获报文的偏移和时间戳。裁掉前缀或拆分补洞段时同步修正包内偏移 |
| SourceSpan | 分帧后实际保留的来源片段，按单方向流坐标排序。重传、被裁掉的重叠区及丢弃的分隔符均不贡献字节 |

## 2. 算法（ADR-6 strict 交付）

```text
on_segment(seq, payload):
  payload 空            → 忽略（纯 ACK）
  已关闭                → 忽略（迟到段）
  无锚点                → 锚定 seq（midstream）
  delta = seq_delta(seq, next_seq)
  delta == 0            → 先减去 pending 覆盖区间，再按序交付。无重叠时直接交付
  delta > 0             → 首洞记 GapOpened；与 pending 重叠裁剪（可分裂插入）；
                          pending 超限则删流偏移最小的段（BufferOverflow）
  delta < 0             → 完全重复 → Retransmit；
                          部分重叠 → 以 next_seq 起归一化为伪新段走裁剪路径，随即 drain
on_fin(fin_seq)         → next_seq == fin_seq 且无 pending → 关闭（Complete）；
                          否则等待（数据未齐）
on_gap_timeout()        → 放弃当前阻塞洞，交付连续段，保留已放弃区间并为下一洞单独计时
on_rst()                → 放弃洞 + 按序交付 pending + 关闭（Overflowed 优先于 Missing/Complete）
on_idle_timeout()       → 同 RST 清算（离线 EOF / live 超时共用），关闭原因按 FIN 有无区分
```

重组器用 `u64` 流偏移作为 pending 的键。每个新段只需检查一个前驱及起点落在本段内的缓存段，保留先到字节的包号。若与缓存内容冲突，每个新段报告首个不同字节的位置。例：先收到偏移 3 的 `DEF`，再收到偏移 0 的 `abcXY`，交付 `abcDEF`，冲突位于偏移 3。流快照中的 `Complete` 只说明没有已知缺口，冲突另见 `anomalies` 和 `stream --format annotated`。

## 3. 与完整 TCP 协议栈的差距（限制声明）

以下限制是**设计边界**而非缺陷；每条标注当前状态与影响。

| # | 限制 | 状态 | 影响 |
| --- | --- | --- | --- |
| L1 | 不解析 SACK 选项（SACK 块信息不用于加速洞判定） | P3 固有 | 仅影响统计精细度，不影响重组正确性 |
| L2 | 已交付区**回读比对不执行**（保留已交付缓冲成本高）；`delta<0` 部分重叠直接裁剪交付新部分 | P3 固有 | 与已交付内容冲突的重叠以 overlaps 计数表达，字节级冲突不告警 |
| L3 | SYN 携带数据（TCP Fast Open）不并入流 | P3 固有 | TFO 数据显示为洞（Missing）+ SynWithData 异常 |
| L4 | PAWS 时间戳防回绕未实现；依赖 wrapping 差值 + 窗口 < 2³¹ 前提 | P3 固有 | 极端场景（>2 GiB 未确认窗口）存在序列号歧义，实抓环境不可达 |
| L5 | 序列号歧义窗口恰好在 ±2³¹ 边界的段按负差值处理 | P3 固有 | 同 L4 |
| L6 | 同发起端同 ISN 的裸 SYN 视为重传，其他新裸 SYN 触发复用。SYN+ACK 只为发送方建立锚点 | P3 简化 | 同 key 快速重开连接的旧流尾部迟到段会落到新流（严格模式判为乱序/洞） |
| L7 | 离线按 TCP 包时间戳清扫，实时按单调时间驱动空闲及缺口超时 | P5.2 已实现 | 实时队列空闲时每 20 ms 检查一次，实际触发受线程调度影响 |
| L8 | 零窗口探测、拥塞事件、urgent pointer 不解析 | P3 固有 | 不影响重组 |
| L9 | buffer 上限触发后丢弃流偏移最小的乱序段 | P3 已实现 | 上限场景洞扩大（BufferOverflow 事件 + Overflowed integrity） |
| L10 | `stream_offset` 在洞清算后与「已交付字节数」不再相等（洞占位） | P3 设计 | 下游（framing/GUI）必须使用 offset 而非字节数对齐流内位置 |

## 4. 测试矩阵

| 场景 | 测试 | 位置 |
| --- | --- | --- |
| 顺序流 / 回绕 | `syn_consumes_one_sequence_number`、`syn_at_sequence_wraparound_is_handled` | `buffer.rs` 单测 |
| 乱序 + 填洞 | `out_of_order_segments_gap_then_fill` | 同上 |
| 多洞（嵌套） | `multiple_gaps_are_all_tracked` | 同上 |
| 完全重传 / 部分重叠 | `retransmission_of_delivered_data_is_flagged_not_duplicated` | 同上 |
| 重叠字节冲突 | `overlap_with_different_bytes_is_first_wins` | 同上 |
| EOF 清算（洞放弃 + 按序交付） | `eof_settlement_delivers_pending_and_marks_missing` | 同上 |
| FIN 齐备 / FIN 带洞 | `fin_close_with_complete_data`、`fin_with_pending_gap_waits_then_settles_on_eof` | 同上 |
| RST 清算 | `rst_delivers_pending_then_closes` | 同上 |
| midpoint 捕获 | `midstream_capture_anchors_on_first_segment` | 同上 |
| pending 上限 | `pending_limit_drops_oldest_and_reports_overflow` | 同上 |
| 纯 ACK | `pure_ack_segments_are_ignored` | 同上 |
| P1 分片不变性（顺序+乱序） | `prop_fragmentation_restores_stream`（512 cases） | `reassembly_props.rs` |
| P2 重传不重复 | `prop_retransmission_does_not_duplicate` | 同上 |
| P3 偏移有界/不重叠 | `prop_delivered_ranges_are_bounded_and_disjoint` | 同上 |
| 重叠、填洞、跨零点、来源包逐字节核对 | `prop_first_arrival_per_byte`（512 cases） | reassembly_props.rs |
| 超过 4 GiB 的逻辑游标 | `stream_offset_survives_a_full_sequence_cycle` | buffer.rs |
| C01–C04 CLI 黑盒 | `cargo test -p packet-cli --test offline` | packet-cli |
| 复用 / 重复 SYN / RST / 空闲驱逐 / midstream | `engine_lifecycle.rs`（7 场景） | packet-flow |
| 端到端（拆分/乱序/重传/洞/多流/双向/回绕/FIN） | `p3_tcp_streams.rs`（11 场景） | packet-integration |

## 5. 配置

| 参数 | 默认 | 说明 |
| --- | --- | --- |
| `reassembly_gap_timeout_ms` | 5000 | 实时按方向等待补洞，离线在流关闭或 EOF 时清算 |
| `reassembly_pending_limit_bytes` | 4194304 | 单方向乱序缓冲上限，溢出后终态为 `Overflowed` |
| `flow_idle_timeout_ms` | 300000 | 离线按 TCP 包时间戳、实时按单调时钟判断空闲 |
| `max_buffered_bytes` | 268435456 | 全局乱序、分帧及来源元数据预算。超出时提前清算占用缓冲的最久未活动流 |
| `max_stream_issues` | 10000 | 诊断明细条数，省略量单列并保留异常退出码 |
| `max_flows` | 100000 | 流表已满时先清理超时流，仍满则驱逐最久未活动的流并报告 `flow_evicted` |
