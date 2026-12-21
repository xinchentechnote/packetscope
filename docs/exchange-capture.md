# 沪深 Binary 交易协议抓包验证方案

## 1. 验收目标与边界

证明由 gt-auto 实际发出的沪深 TCP 字节流经过 PacketScope 实时采集、落盘、重组和 PSL 解码后，可以还原登录、平台开放、心跳、委托与确认，并追溯到原始包。首轮只验证模拟器互通和报文解析。真实网关、交易所接入、行情、撤单、成交回报、其他业务扩展和容量压测另行验收。

固定参考版本为 gt-auto `c307fbe` 的 go.mod（sse-bin-go v0.57.0、szse-bin-go v1.29.0、runtime-bin-go v0.1.0），以及 fin-proto `c02778a` 的 `sse/binary/sse_bin_v0.57.pdsl` 和 `szse/binary/szse_bin_v1.29.pdsl`。升级时先复核头、类型表、扩展、字段和校验算法，再重新抓包。PSL 随 PacketScope 分发，解析时无需 Go 或外部仓库。

## 2. 环境、数据与步骤

1. 从相邻 gt-auto 仓库构建默认 CLI，使用独立临时配置。每个市场单独运行 OMS 客户端和 TGW 模拟服务端，均限定在 IPv6 回环 `::1` 的同一个临时 TCP 端口。仅使用合成账户和空口令。禁用外部网关、真实凭据和通配地址。
2. 分别验证两个 PSL。先在 lo0（Linux 为 lo）启动 capture，BPF 限定 TCP、源和目的地址均为 ::1、端口为当次端口。指定协议并等抓包就绪，再启动用例。保留握手以判断方向。单次执行设超时，失败也应回收进程。
3. 沿用 gt-auto 样例的委托、接收比对、确认、接收比对四步，在前面追加登录、接收自动应答、心跳、接收心跳。TGW 自动消费登录，禁止再等一次登录入队。报文数据按消息类型存为 CSV。沪市样例中的委托与确认编号不一致，本用例统一同一订单的 ClOrdID、证券、价格和数量。用不同的非零价格和数量捕获字段错位，保留深市证券代码前导零。
4. 确认五条消息在停止前已写入实时 JSONL。停止采集后对每份 pcap 独立执行 analyze，逐字节比较实时与离线 JSONL。以 gt-auto 的输入和接收报告作业务基准，以 pcap 原始字节作边界与校验和基准。包数受 TCP 分段影响，不用包数代替消息数。

| 顺序 | 方向 | 沪市类型及帧长（字节） | 深市类型及帧长（字节） | 主要断言 |
| --- | --- | --- | --- | --- |
| 1 | OMS → TGW | 40 Logon / 102 | 1 Logon / 104 | 双方代码、心跳间隔、版本 |
| 2 | TGW → OMS | 209 PlatformState / 24 | 6 PlatformStateInfo / 16 | 平台分别为 0、1，状态均为 2 |
| 3 | OMS → TGW | 33 Heartbeat / 20 | 3 Heartbeat / 12 | 空消息体，仍有校验尾 |
| 4 | OMS → TGW | 58 NewOrderSingle / 145 | 100101 NewOrder / 121 | 委托号、证券、方向、价格、数量 |
| 5 | TGW → OMS | 32 Confirm / 233 | 200102 ExecutionConfirm / 211 | 同一订单、回报序号、状态、剩余数量 |

## 3. 通过条件和失败定位

- 每个市场一个通过的 gt-auto 用例，四个 Receive 的验证记录全部通过。成功 Send 不计入报告步数。实时采集无队列丢包，离线恰好一个双向流、五条成功消息，类型、方向和顺序符合上表。禁止用 raw 兜底计作已支持。
- 每条已知消息的头部长度、字段值、末尾四字节校验和及来源区间必须一致。按 source_spans 从 pcap 取回的字节应恰好覆盖整帧，独立按字节累加复核。解析失败、部分解析、截断、未完成重组、流异常和传输层异常均应为零。
- 离线回归覆盖拆头、拆体、粘帧、未知类型后恢复、尾部损坏、非法长度和截断。坏校验应保留字段树并标注 checksum-mismatch，缺失尾部不能报成功，超限长度不能触发大块分配。无需在网络上注入损坏报文。
- 失败先查 gt-auto 步骤及模拟器连接，再比对采集计数、BPF 和原始 pcap，最后对照偏移、字节序、扩展分支与校验。将本次用例快照、报告、抓包日志、pcap、消息与汇总保存在本地构建目录供复核，禁止提交敏感抓包。

## 4. 抓包 DSL 设计

新建独立的 `SSE_BIN v0.57.0` 和 `SZSE_BIN v1.29.0`，保留教学示例 SSE_ORDER。用协议名或文件路径显式选择，避免模拟端口与已有示例冲突。两者均用 TCP、大端和 header_calc，单帧上限策略为 1 MiB。

| 项目 | SSE_BIN | SZSE_BIN |
| --- | --- | --- |
| 公共头（从 0 起） | MsgType u32 @0，MsgSeqNum u64 @4，MsgBodyLen u32 @12 | MsgType u32 @0，BodyLength u32 @4 |
| 总长 | MsgBodyLen + 16 + 4 | BodyLength + 8 + 4 |
| 类型分派 | 按 MsgType 选择表中五种结构 | 按 MsgType 选择表中五种结构，业务限 ApplID 为字符串 010 |
| 未知类型 | 保留头及 raw 剩余字节 | 同左，其他 ApplID 不能认定为通过 |

沿用 PDSL 字段名、顺序、整数符号和宽度。定长串按字节读取并剥离右侧空格，价格与数量保留原始整数。深市 010 的两个扩展共享 20 字节布局（StopPx、MinQty、MaxPriceLevels、TimeInForce、CashMargin）。登录口令区只跳过，pcap 本身仍含原始字节。

对每个已知变体显式声明四字节大端校验尾。按固定版本运行库，覆盖从 MsgType 到消息体末字节，累加后模 256，结果以整段 u32 比较。现有 add 取低 16 位，两份 PSL 使用与 PDSL 同名的校验算法，编译时保留声明的存储宽度。应用校验的字段状态与网络层 bad_checksum 独立检查。

[沪市 PSL](../protocols/exchanges/sse_bin.psl) 和[深市 PSL](../protocols/exchanges/szse_bin.psl) 可直接加载。深市以 `char[3] ApplID : equals("010");` 约束扩展。如收到同一 MsgType 搭配其他 ApplID，字段会标为无效或解析失败，此时扩展值不可作为业务依据。解析器遇到未知 MsgType 时保留原始数据，不校验该变体的应用校验尾。

## 5. 本地复现

| 市场 | 流程 CSV | 模拟器 TOML | 直接运行地址 |
| --- | --- | --- | --- |
| 沪市 | [sse_test_case.csv](../tests/gt-auto/sse/sse_test_case.csv) | [gw-auto-sse.toml](../tests/gt-auto/sse/gw-auto-sse.toml) | `[::1]:9002` |
| 深市 | [szse_test_case.csv](../tests/gt-auto/szse/szse_test_case.csv) | [gw-auto-szse.toml](../tests/gt-auto/szse/gw-auto-szse.toml) | `[::1]:9003` |

每个市场一份流程 CSV、五份报文数据 CSV。流程里的 `test_data` 是同目录数据文件名（不含扩展名），`step_id` 对应数据行的 `StepId`。心跳没有消息体，数据文件只需要 `StepId` 列。修改业务数据时同步更新配对的 Send 和 Receive 行，保持委托与确认的订单标识一致。脚本从用例读取字段期望值，独立核对消息类型、方向和帧长。

### 一键抓包与发包

需要 macOS 或 Linux、IPv6 回环抓包权限、libpcap、Python 3.9+、项目的 Rust 工具链和 gt-auto 所需的 Go 1.25.5。macOS 可在访达中双击 [run-exchanges.command](../scripts/run-exchanges.command)。也可在 PacketScope 根目录选择下面一条命令执行。

```bash
./scripts/run-exchanges.command                 # 依次运行沪市、深市
./scripts/run-exchanges.command --market sse    # 仅沪市
./scripts/run-exchanges.command --market szse   # 仅深市
```

脚本自动构建 PacketScope 与 gt-auto，默认从相邻的 gt-auto 仓库读取源码。可追加 `--gt-auto <源码目录>`，也可传入已有的 PacketScope 可执行文件路径跳过 Rust 构建。每个市场先启用抓包过滤器并创建 pcap，再启动 gt-auto。抓包未就绪时不会发包。运行中可用 Ctrl-C 中断。

[验证脚本](../scripts/check-exchanges.py) 打印本次运行的独立目录 `target/exchanges-*`。每个市场子目录中保留实际使用的 CSV 原样副本和 `config.toml`。脚本只把 TOML 副本中两个回环地址的端口换为同一临时端口，工程内的配置不变。`capture.log` 和 `gt-auto.log` 记录两端日志，`report.json` 为收发报告，`wire.pcap` 为原始抓包，`messages.jsonl` 为实时输出，`replay.jsonl` 和 `summary.json` 为离线回放结果。所选市场全部通过时脚本返回 0。

#### 查看解码结果

脚本以 `capture --psl … --format text --show-fields --jsonl …` 启动采集。每完成一条消息的分帧与解析，终端就显示摘要和字段树，JSONL 文件同时增加一行。抓包结束后，脚本从实时 JSONL 生成便于阅读的 `messages.txt`，并核对离线回放结果。每条消息列出方向、类型及编号、帧长、解析状态、协议版本、UTC 时间、来源包编号和字段值。终端用缩进展示嵌套字段，`messages.txt` 使用完整路径，例如 `ApplExtend.StopPx`。价格和数量保留线上整数值，证券代码保留前导零。

若字段校验失败，脚本先显示可用的解析结果，再返回失败。例如 `messages.txt` 中的 `ApplID="010" [invalid @8]` 表示从帧起点算起偏移 8 字节的字段未满足约束。完整字段偏移、长度及原始包区间可在 `messages.jsonl` 中查看。

### 单独运行 gt-auto

在工程根目录使用下列命令。需先构建 gt-auto，并保证对应端口空闲。

```bash
mkdir -p target
for market in sse szse; do
    dir="tests/gt-auto/$market"
    ~/workspace/gt-auto/bin/gt-auto --config "$dir/gw-auto-$market.toml" \
        --casePath "$dir/${market}_test_case.csv" --report "target/$market-report.json"
done
```

gt-auto 以字符串读取 CSV。编辑时将 `ApplID`、`SecurityID` 和 `TransactTime` 按文本导入，保留 `010`、`000001` 的前导零和 `20250102101530123` 的全部 17 位数字。两市预期委托号均为 `PS00001234`，沪深证券分别为 `680000` 和 `000001`，价格与数量原值分别为 123456 和 78900。深市模拟器默认生成全零及空格填充的扩展，非零扩展值由离线测试覆盖。

无抓包权限时可运行以下合成流回归。它独立验证分帧与异常处理，无法代替真实采集。

```bash
cargo test --locked -p packet-cli --no-default-features --test offline
```

## 6. 首轮验收记录

2026-12-21，macOS ARM64，lo0，PacketScope release 构建，gt-auto 默认 Go 构建。两市各运行一个独立用例。以下记录仅适用于第 5 节的固定输入。包数是观测值，复跑以消息及字段为准。

| 协议 | gt-auto 接收验证 | TCP 包 | 实时 / 离线消息 | 按表中顺序复算的校验值（十进制） |
| --- | --- | --- | --- | --- |
| SSE_BIN | 4/4 | 20 | 5 / 5 | 167、216、33、75、33 |
| SZSE_BIN | 4/4 | 20 | 5 / 5 | 82、13、3、218、130 |

两条连接的队列、内核与网卡丢包计数均为 0。所有已发字段、方向、类型、长度和校验尾比对通过，未发现截断、部分解析、解析失败或流异常。回环采集中每条消息碰巧都在单个包内，拆包和粘包由离线合成流验证。
