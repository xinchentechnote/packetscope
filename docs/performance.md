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

### 与架构目标对照（§9.3）

| 指标 | 目标 | 实测 | 结论 |
| --- | --- | --- | --- |
| L2-L4 decode 吞吐 | ≥ 1M pps | ≈ 21.6M pps | **21× 目标，有余量** |
| TCP 重组吞吐 | ≥ 800 MB/s | P3 交付后测 | — |
| Framing | ≥ 500 MB/s | P4 交付后测 | — |
| Schema 解析 | ≥ 300 MB/s | P4 交付后测 | — |
| Flow 查找 | ≥ 5M/s | P3 交付后测 | — |

## 复现

```bash
cargo bench -p packet-decode --bench decode -- --sample-size=30 --warm-up-time=1
```

criterion 历史趋势存于 `target/criterion/`（不入库）。

## 后续阶段

P3（重组）、P4（framing / FieldProgram）、P6（大文件全管线）按同一格式
追加章节；数字回落到目标以下时在 roadmap 记录优化项。
