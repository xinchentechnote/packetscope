# PacketScope 性能记录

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

## P5.3 离线分析与实时窗口（2026-12-21）

Apple M4 Pro，macOS 15.6，rustc 1.100.1，release 构建。输入为单向 IPv4 TCP 合成流，每条 CHAT 消息 12 字节。每组先预热，再独立运行三次取中位数。测量 RSS 和吞吐时将 JSON Lines 重定向到空设备，使用 `wait4` 取子进程峰值 RSS。首条延迟用另一组进程测量，从启动至管道收到首行，包含进程启动及 PSL 加载。测试期间机器上另有低速回环采集，数字用于同机比较。

### 单连接顺序输入

| 模式 | 消息数 | 峰值 RSS（MiB） | 消息/秒 | 首条输出（ms） |
| --- | ---: | ---: | ---: | ---: |
| P5.2 发布构建 | 10,000 | 24.23 | 272,050 | 12.47 |
| P5.2 发布构建 | 100,000 | 207.44 | 301,576 | 99.19 |
| P5.3 完整会话 | 10,000 | 24.72 | 379,632 | 12.61 |
| P5.3 完整会话 | 100,000 | 205.03 | 418,080 | 98.05 |
| P5.3 默认流式 | 10,000 | 4.39 | 413,362 | 3.21 |
| P5.3 默认流式 | 100,000 | 4.52 | 501,273 | 3.24 |
| P5.3 默认流式 | 1,000,000 | 4.89 | 504,361 | 3.51 |

流式模式从 10 万条增加到 100 万条时，峰值 RSS 中位数增加 0.37 MiB，低于计划的 32 MiB 增量上限。100 万条输入的首行在 3.51 ms 时到达。文件输出使用临时文件，成功后才替换目标，管道首条延迟不能用来估计最终文件何时可见。

### 每组 10 万条的吞吐与分阶段计时

| 输入 | P5.2 消息/秒 | 流式首版消息/秒 | 本次消息/秒 | 摄入 µs | 分帧 µs | 分派和字段解析 µs | EOF µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 单连接顺序 | 301,576 | 277,124 | 504,361 | 26,085 | 7,023 | 42,020 | 4 |
| 每条消息后 RST | 224,282 | 239,144 | 377,076 | 92,786 | 26,700 | 42,051 | 0 |
| 乱序并重叠填洞 | 238,094 | 197,553 | 340,402 | 95,657 | 12,894 | 42,112 | 4 |
| 每包 50 条消息 | 337,894 | 316,055 | 605,068 | 656 | 3,769 | 43,099 | 1 |

- P5.2 取本地 ARM64 归档，对应 `acef181`。流式首版已增加逐字节来源信息，仍先构造 JSON 对象树。本次直接从消息、字段和来源写出 JSON，并借用帧切片读取标量和字符串。四组合成负载各 1000 条及原评审的 8 个 pcap 在优化前后逐字节比较 stdout、stderr 和退出码，均一致。
- 乱序场景依次发送一帧的 `[0,5)`、`[8,12)`、`[4,10)`。短连接场景按源端口轮换，每条消息后发出 RST，不包含三次握手。以上是合成测试，吞吐不代表任意协议或真实链路上限。
- 分阶段数据来自[独立计时样例](../crates/packet-core/examples/profile_pipeline.rs)，先在完整模式读取、解码和重组，再对保留的片段单独执行分帧、分派和字段解析，不含 JSON 写出。EOF 列仅计流清算。短连接都已由 RST 关闭，0 µs 表示耗时不足 1 µs。分阶段结果不与 CLI 用时相加。

### 复现方法

在仓库根目录运行，Python 3.9 以上，支持 macOS 和 Linux。

```bash
cargo build --locked --release -p packet-cli --bin packetscope
cargo build --locked --release -p packet-core --example profile_pipeline
python3 scripts/check-streaming.py target/release/packetscope
python3 scripts/check-streaming.py target/release/packetscope --retain-all --sizes 10000 100000
for workload in ordered short overlap batched; do
  python3 scripts/check-streaming.py target/release/packetscope --workload "$workload" --sizes 10000 100000
  python3 scripts/check-streaming.py target/release/examples/profile_pipeline --stages --workload "$workload" --sizes 100000
done
```

<details>
<summary>原始样本及中位数</summary>

每行依次为模式与负载、消息数、轮次、峰值 RSS（MiB）、吞吐（消息/秒）、首条输出（ms）。`p53before` 表示优化 JSON 与字段读取前的流式首版，`current-full` 为完整会话，其他 `current` 行为默认流式模式。

```text
p52-batched,10000,1,18.33,308705,9.45
p52-batched,10000,2,18.06,317209,9.09
p52-batched,10000,3,18.06,312862,9.21
p52-batched,10000,median,18.06,312862,9.21
p52-batched,100000,1,147.17,341182,69.75
p52-batched,100000,2,144.14,337894,69.26
p52-batched,100000,3,144.03,335151,69.42
p52-batched,100000,median,144.14,337894,69.42
p52-ordered,10000,1,24.69,283383,12.47
p52-ordered,10000,2,24.20,265239,12.06
p52-ordered,10000,3,24.23,272050,13.27
p52-ordered,10000,median,24.23,272050,12.47
p52-ordered,100000,1,207.44,305533,98.12
p52-ordered,100000,2,209.00,301576,100.74
p52-ordered,100000,3,207.16,298911,99.19
p52-ordered,100000,median,207.44,301576,99.19
p52-overlap,10000,1,33.38,231150,18.50
p52-overlap,10000,2,33.30,230541,18.96
p52-overlap,10000,3,33.30,228790,19.13
p52-overlap,10000,median,33.30,230541,18.96
p52-overlap,100000,1,296.72,238094,179.06
p52-overlap,100000,2,295.95,236187,172.84
p52-overlap,100000,3,321.44,240864,169.35
p52-overlap,100000,median,296.72,238094,172.84
p52-short,10000,1,43.67,223776,19.95
p52-short,10000,2,43.38,218165,19.12
p52-short,10000,3,43.28,217531,19.37
p52-short,10000,median,43.38,218165,19.37
p52-short,100000,1,403.17,221981,174.12
p52-short,100000,2,407.47,224282,177.43
p52-short,100000,3,402.28,227779,177.10
p52-short,100000,median,403.17,224282,177.10
p53before-batched,10000,1,4.34,290954,2.67
p53before-batched,10000,2,5.02,296032,2.98
p53before-batched,10000,3,4.39,293826,3.09
p53before-batched,10000,median,4.39,293826,2.98
p53before-batched,100000,1,4.67,312302,3.01
p53before-batched,100000,2,5.64,318231,3.48
p53before-batched,100000,3,4.89,316055,3.50
p53before-batched,100000,median,4.89,316055,3.48
p53before-ordered,10000,1,4.95,259525,3.38
p53before-ordered,10000,2,4.59,255425,2.53
p53before-ordered,10000,3,4.41,248281,2.96
p53before-ordered,10000,median,4.59,255425,2.96
p53before-ordered,100000,1,5.22,275077,3.60
p53before-ordered,100000,2,4.83,278773,3.53
p53before-ordered,100000,3,4.69,277124,3.24
p53before-ordered,100000,median,4.83,277124,3.53
p53before-overlap,10000,1,4.41,188141,2.65
p53before-overlap,10000,2,4.41,177310,2.75
p53before-overlap,10000,3,4.41,180042,2.93
p53before-overlap,10000,median,4.41,180042,2.75
p53before-overlap,100000,1,4.83,198737,3.47
p53before-overlap,100000,2,4.73,197553,3.71
p53before-overlap,100000,3,4.73,197343,3.41
p53before-overlap,100000,median,4.73,197553,3.47
p53before-short,10000,1,4.41,213534,2.93
p53before-short,10000,2,4.56,223934,2.89
p53before-short,10000,3,4.56,222141,2.66
p53before-short,10000,median,4.56,222141,2.89
p53before-short,100000,1,5.22,236492,3.40
p53before-short,100000,2,5.08,239144,3.44
p53before-short,100000,3,4.92,239153,3.32
p53before-short,100000,median,5.08,239144,3.40
current-batched,10000,1,4.52,503318,2.79
current-batched,10000,2,4.33,499105,3.33
current-batched,10000,3,4.33,503696,2.78
current-batched,10000,median,4.33,503318,2.79
current-batched,100000,1,4.67,605068,3.76
current-batched,100000,2,4.44,599746,3.16
current-batched,100000,3,4.44,605930,3.03
current-batched,100000,median,4.44,605068,3.16
current-full,10000,1,24.75,390064,12.88
current-full,10000,2,24.72,372583,12.46
current-full,10000,3,24.72,379632,12.61
current-full,10000,median,24.72,379632,12.61
current-full,100000,1,211.44,417946,99.51
current-full,100000,2,205.00,421429,97.84
current-full,100000,3,205.03,418080,98.05
current-full,100000,median,205.03,418080,98.05
current-ordered,10000,1,4.39,423541,3.69
current-ordered,10000,2,4.39,413326,3.09
current-ordered,10000,3,4.56,413362,3.21
current-ordered,10000,median,4.39,413362,3.21
current-ordered,100000,1,4.56,501285,3.18
current-ordered,100000,2,4.52,501273,3.24
current-ordered,100000,3,4.39,500645,3.51
current-ordered,100000,median,4.52,501273,3.24
current-ordered,1000000,1,4.89,511508,3.71
current-ordered,1000000,2,4.66,503256,3.51
current-ordered,1000000,3,5.16,504361,3.44
current-ordered,1000000,median,4.89,504361,3.51
current-overlap,10000,1,4.39,300375,2.82
current-overlap,10000,2,4.39,298104,2.63
current-overlap,10000,3,4.39,313847,2.63
current-overlap,10000,median,4.39,300375,2.63
current-overlap,100000,1,4.50,339958,3.48
current-overlap,100000,2,4.61,340402,3.67
current-overlap,100000,3,4.52,340810,3.50
current-overlap,100000,median,4.52,340402,3.50
current-short,10000,1,4.44,337710,2.75
current-short,10000,2,4.55,339122,3.66
current-short,10000,3,4.39,341056,2.83
current-short,10000,median,4.44,339122,2.83
current-short,100000,1,4.70,377624,3.58
current-short,100000,2,4.55,377076,3.44
current-short,100000,3,4.55,373162,3.49
current-short,100000,median,4.55,377076,3.49
```

分阶段行依次为负载、消息数、轮次、摄入、分帧、分派与字段解析、EOF，各项以微秒计。

```text
stages-batched,100000,1,661,3752,41867,1
stages-batched,100000,2,623,3771,43232,1
stages-batched,100000,3,656,3769,43099,1
stages-batched,100000,median,656,3769,43099,1
stages-ordered,100000,1,26164,7217,42020,4
stages-ordered,100000,2,26085,7023,41263,3
stages-ordered,100000,3,25526,6880,42025,8
stages-ordered,100000,median,26085,7023,42020,4
stages-overlap,100000,1,95657,12894,42112,3
stages-overlap,100000,2,93921,12531,40802,4
stages-overlap,100000,3,96845,13195,43268,9
stages-overlap,100000,median,95657,12894,42112,4
stages-short,100000,1,92786,27006,40726,0
stages-short,100000,2,94149,26498,42051,0
stages-short,100000,3,92397,26700,43097,0
stages-short,100000,median,92786,26700,42051,0
```

</details>

### 实时窗口验证

[回环脚本](../scripts/check-window.py) 在本机 `::1` 建立 TCP 连接，使用地址和端口过滤，只采集测试进程的单向数据。每秒发送 20 批，每批包含 50 条 CHAT 消息，首尾各发送额外半帧，跨包保留 6 字节。默认持续 1800 秒，历史窗口为 1024。每分钟记录进程 RSS、活跃流、缓冲字节、处理数和队列丢包数，最后核对消息总数、窗口淘汰及停止时的计数。

```bash
python3 scripts/check-window.py target/release/packetscope
```

### 长测结果

30 分钟验证使用本阶段已接入窗口和缓冲预算的 release 构建。启动长测后优化了字段切片、JSON 写出、流清算和元数据计量，并将 CLI 默认窗口设为 1024。更新后的 release 构建另跑 10 分钟，两次均显式指定 `--limit 1024`。这两次运行有部分时间重叠，使用不同的本地端口和独立过滤器。

| 构建 | 时长 | 交付与处理包数 | 解析消息数 | 进程 RSS 中位数 | 队列、内核、网卡丢包 |
| --- | ---: | ---: | ---: | --- | --- |
| 窗口与预算初版 | 30 分钟 | 36,002 | 1,800,001 | 第 6–10 分钟 16,736 KiB，最后 5 分钟 17,104 KiB | 均为 0 |
| 最终构建复测 | 10 分钟 | 12,002 | 600,001 | 第 6–10 分钟 14,336 KiB | 均为 0 |

长测后段与基准时段的 RSS 中位数比为 1.0220，低于计划上限 1.10。各采样点均有一条活跃流，缓冲占用 78 字节。两次运行均无消息解析错误，历史窗口的报文和消息淘汰数分别等于对应累计数减 1024。该结果覆盖固定速率和单条回环连接，不能据此外推高并发或持续畸形流量下的 RSS 上限。

<details>
<summary>两次运行的每分钟样本和最终计数</summary>

```text
seconds,rss_KiB,active_flows,buffered_bytes,processed,qdrop
60,12288,1,78,1201,0
120,15920,1,78,2381,0
180,16144,1,78,3601,0
240,16336,1,78,4781,0
300,16336,1,78,6001,0
360,16432,1,78,7201,0
420,16608,1,78,8401,0
480,16736,1,78,9601,0
540,16736,1,78,10801,0
600,16832,1,78,12001,0
660,16864,1,78,13201,0
720,16864,1,78,14401,0
780,16864,1,78,15601,0
840,16896,1,78,16801,0
900,16976,1,78,18001,0
960,17008,1,78,19181,0
1020,17008,1,78,20401,0
1080,17008,1,78,21601,0
1140,17008,1,78,22781,0
1200,17008,1,78,24001,0
1260,17072,1,78,25201,0
1320,17072,1,78,26401,0
1380,17072,1,78,27582,0
1440,17072,1,78,28801,0
1500,17088,1,78,30001,0
1560,17104,1,78,31201,0
1620,17104,1,78,32401,0
1680,17104,1,78,33601,0
1740,17104,1,78,34801,0
1800,17104,1,78,36001,0
抓包结束 delivered=36002 processed=36002 qdrop=0 kernel_drop=0 interface_drop=0 flows=1 messages=1800001
历史窗口淘汰 packets=34978 messages=1798977 flows=0
packets=36002 messages=1800001 partial=0 failed=0 pending=0 truncated=0 bad_checksum=0 skipped_transport=0 stream_issues=0
RSS ratio 1.0220

seconds,rss_KiB,active_flows,buffered_bytes,processed,qdrop
60,13664,1,78,1201,0
120,14000,1,78,2401,0
180,14064,1,78,3601,0
240,14112,1,78,4801,0
300,14224,1,78,6000,0
360,14320,1,78,7201,0
420,14320,1,78,8401,0
480,14336,1,78,9601,0
540,14352,1,78,10801,0
600,14352,1,78,12001,0
抓包结束 delivered=12002 processed=12002 qdrop=0 kernel_drop=0 interface_drop=0 flows=1 messages=600001
历史窗口淘汰 packets=10978 messages=598977 flows=0
packets=12002 messages=600001 partial=0 failed=0 pending=0 truncated=0 bad_checksum=0 skipped_transport=0 stream_issues=0
```

</details>
