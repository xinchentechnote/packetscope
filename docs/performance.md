# 性能基线（P2 实测）

> 记录原则（架构文档 §9.3）：**只发布实测数字**，每条附环境与复现命令。
> 目标值见架构文档 §9.3 表；本文件记录实测值与其对照。

## 环境

| 项 | 值 |
| --- | --- |
| 日期 | 2026-12-12 |
| 机器 | Apple M4 Pro（arm64） |
| OS | macOS 15.6 |
| rustc | 1.100.1 stable |
| profile | criterion 默认（bench profile = release + lto=thin） |
| 方法 | `cargo bench -p packet-decode --bench decode -- --sample-size=30 --warm-up-time=1` |

## decode 基线（criterion，2026-12-12）

| 用例 | 帧长 | 中位延迟 | 吞吐（换算） |
| --- | --- | --- | --- |
| eth-ipv4-tcp-small（SYN，小包） | 74 B | **46.2 ns** | ≈ 21.6 M pps（单线程） |
| eth-ipv4-tcp-1k（PSH+ACK，1 KB payload） | 1 067 B | **48.7 ns** | ≈ 21.9 GB/s |
| eth-ipv4-udp | 58 B | 44.2 ns | ≈ 22.6 M pps |
| eth-ipv6-tcp | 81 B | 39.2 ns | ≈ 25.5 M pps |

> 换算说明：pps = 1 / 中位延迟；GB/s = 帧长 / 中位延迟。criterion 报告
> 的 95% 置信区间约 ±0.5%，此处取区间中值。

## reassembly 基线（criterion，2026-12-12，同机）

| 用例 | 数据量 | 中位延迟 | 吞吐（换算） |
| --- | --- | --- | --- |
| 顺序流（200×64B 段） | 12.8 KB | 9.17 µs | **≈ 1.39 GB/s** |
| 乱序流（同数据，两轮填洞） | 12.8 KB | 26.0 µs | ≈ 0.49 GB/s |
| 重传流（每段重传一次） | 12.8 KB ×2 | 21.2 µs | ≈ 0.60 GB/s |

> 分析：顺序路径（O(1) fast path）达标（目标 800 MB/s）；乱序路径
> 0.49 GB/s 未达标 —— 根因是 BTreeMap O(log n) 插入/删除 + 64B 超小段
> 的最坏形态。**判断**：真实流量段更大（MTU 1500），且乱序占比通常
> < 5%；该项列入 Backlog 观察项（Slab/Arena 候选），P4 交付前不优化。
> 复现：`cargo bench -p packet-reassembly --bench reassembly -- --sample-size=30 --warm-up-time=1`

### 与架构目标对照（§9.3）

| 指标 | 目标 | 实测 | 结论 |
| --- | --- | --- | --- |
| L2-L4 decode 吞吐 | ≥ 1M pps | ≈ 21.6M pps | **21× 目标，有余量** |
| TCP 重组吞吐 | ≥ 800 MB/s | 顺序 1.39 GB/s ✅ / 乱序 0.49 GB/s（Backlog 观察项） | 见上 |
| Framing | ≥ 500 MB/s | P4 交付后测 | — |
| Schema 解析 | ≥ 300 MB/s | P4 交付后测 | — |
| Flow 查找 | ≥ 5M/s | P3 交付后测 | — |

## interpreter 基线（criterion，2026-12-13，同机）

| 用例 | 数据量 | 中位延迟 | 说明 |
| --- | --- | --- | --- |
| chat header（u16 标量） | 6 B | 279 ns | dispatch 路径（summary 用） |
| chat header + 变体（VarStr） | 29 B | 808 ns | 完整字段树（含合成前缀字段） |

> GLSE 全覆盖协议族加入后（2026-12-13）：header 279ns、header+变体 808ns。
> 对照架构目标（§9.3 Schema 解析 ≥ 300 MB/s）：29B/808ns ≈ 36 MB/s —— 单条
> 小消息的绝对延迟 ~0.8µs（GUI 惰性解析 + CLI 全量解析均无感知）；
> 吞吐未达标的主因是指令解释 + 每字段分配。**判断**：字段树构建的分配
> 占主导，列入 Backlog（Arena/Slab 候选）；对照目标是"大文件流式解析"
> 场景，P6 大文件测试再评估。
> 复现：`cargo bench -p packet-parser --bench interpreter -- --sample-size=30 --warm-up-time=1`

## 复现

```bash
cargo bench -p packet-decode --bench decode -- --sample-size=30 --warm-up-time=1
```

criterion 历史趋势存于 `target/criterion/`（不入库）。

## 后续阶段

P3（重组）、P4（framing / FieldProgram）、P6（大文件全管线）按同一格式
追加章节；数字回落到目标以下时在 roadmap 记录优化项。
