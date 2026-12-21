# PacketScope CLI 参考

[快速开始](../README.md) · [PSL 语法](psl-spec.md) · [TCP 重组](tcp-reassembly.md)

## 离线分析与退出码

`analyze --format json` 每行输出一条 JSON 记录。指定 `-p` 时按消息输出，省略时按报文输出。诊断和运行统计写入 stderr。默认逐包写出，首条记录立即刷新，读到文件末尾后按流 ID 清算。使用 `-o` 时会先写临时文件，成功后替换目标。写到 stdout 的数据无法撤回，脚本仍应检查退出码与 `--summary`。需要完整内存模式进行对照时加 `--retain-all`，文本分析与 `stream` 命令始终保留完整会话。

**追溯字段来源**　协议消息包含 `protocol_version` 和按流偏移排列的 `source_spans`。原有 `source_packets` 仅表示最小、最大会话包号，中间可能夹有其他连接。在随包提供的 [chat.pcap](../protocols/examples/chat.pcap) 中，第一条消息长 18 字节，分别来自两个包。

```json
[
  {"packet_id": 1, "packet_offset": 54, "stream_offset": 0, "length": 16},
  {"packet_id": 2, "packet_offset": 54, "stream_offset": 16, "length": 2}
]
```

第一条消息从流偏移 0 开始，`json_body` 在消息内的偏移为 10、长度为 8。前 6 字节来自包 1 的偏移 64，后 2 字节来自包 2 的偏移 54。包号从 1 开始，字节偏移从 0 开始，包内偏移包含链路层头部。UDP 的流偏移从当前数据报载荷起点计算。

| 退出码 | 脚本应如何处理 |
| --- | --- |
| 0 | 分析完成，未发现影响结果的异常。仅有握手时可为零消息 |
| 2 | 分析完成，结果可供排查。检查截断、校验失败、重叠冲突、流缺口、残帧、消息解析错误或传输层完全不匹配。单独执行 `validate` 时表示 PSL 无效 |
| 1 | 参数、输入、输出或协议加载失败，包括缺少自定义分帧插件。检查 stderr |

**脚本兼容性**　过去可能返回 0 的业务校验错误和残帧现在返回 2。字段树可用时消息为 `partial`，无法完成解析时为 `failed`。缺口前后的独立消息仍可为 `success`，应同时检查整个进程的退出码。

## 实时采集与输出

使用 `packetscope capture --help` 查看全部参数。指定 `--duration 30` 采集 30 秒，或用 `--max-packets 100` 限制包数。也可按 Ctrl-C 停止。

| 参数 | 输出行为 |
| --- | --- |
| `--psl` | 与 `-p`、`--protocol` 等价，接受 PSL 路径或协议名。下面三个消息输出选项均需指定协议 |
| `--format text` | 每条消息显示时间、协议版本、方向、类型、长度、状态和来源包范围。改用 `--format json` 则向 stdout 逐行输出完整 JSON |
| `--show-fields` | 在文本摘要下展开字段树，`@16+4` 表示从帧起点偏移 16 字节、长度为 4 字节。单独使用时默认启用文本输出 |
| `--jsonl FILE` | 每解析出一条业务消息立即写入一行 JSON，包括完整字段树或失败原因。可以独立使用，也可以和终端显示同时使用 |
| `-o FILE` | 保存原始网络包，供离线分析。一个业务消息可能跨多个 TCP 包，一个包也可能包含多条消息 |

仅指定协议时仍只显示运行统计。统计和诊断写入 stderr。JSONL 文件可在采集过程中用 `tail -f messages.jsonl` 查看，格式与离线 `analyze -p ... --format json` 一致。PCAP 与 JSONL 都会覆盖同名文件，请使用不同路径。实时输出独立于历史窗口，`--history-limit 0` 也可以逐条写出。

`capture` 按 BPF 过滤后采集源交付的包数执行 `--max-packets`。正常停止时应满足 `delivered = processed + qdrop`。文件在入队前写入，成功刷新后可回读 `delivered` 包。队列满时跳过当前包的实时分析，已保存的包仍可离线分析。`kernel_drop`、`interface_drop` 单独报告，无法获取设备统计时显示 `unknown`。

`capture --history-limit N` 分别保留最近 N 个报文、N 条消息和 N 条已关闭流，默认各 1024 条。设为 0 时只保留累计结果和运行所需状态。历史窗口淘汰与队列丢包分别报告，淘汰不影响 pcap 落盘，也不会清除已计入汇总的错误。长期留存请使用 `-o`。

发现丢包或解析异常退出 2，采集、写入、刷新或线程失败退出 1。实时文件直接写入目标，运行中断时可能只保留部分记录。回环或校验和卸载环境可能出现 IPv4 头校验异常，请结合抓包位置排查。

## 协议发现与 TOML 配置

`protocols` 和 `-p` 递归搜索工作目录下的 `protocols` 和可执行文件旁的 `protocols`。可重复添加 `--paths <目录>`。优先匹配协议声明名，再匹配不含扩展名的文件名，忽略 ASCII 大小写。重名时用显式文件路径选定。自定义分帧插件需在执行前可用。

用 `--config <文件>` 加载 TOML，缺省配置如下。相对路径从工作目录解析，`schema_paths` 替换默认搜索列表，可执行文件旁的协议目录始终参与发现。

```toml
schema_paths = ["./protocols"]
max_flows = 100000
max_buffered_bytes = 268435456
max_stream_issues = 10000
flow_idle_timeout_ms = 300000
reassembly_pending_limit_bytes = 4194304
reassembly_gap_timeout_ms = 5000
```

`max_buffered_bytes` 是活跃 TCP 连接共享的逻辑缓冲预算，默认 256 MiB，覆盖乱序和分帧数据及相关元数据。超出预算时提前清算最久未活动且还占用缓冲的流，报告 `buffer_budget` 并返回 2。历史记录、活跃流索引、分配器和当前处理批次另占内存。诊断明细默认保留前 10000 条，省略量写入 `omitted_stream_issues`。性能数据与复现命令见[性能记录](performance.md)。

## 开发与打包

```bash
cargo fmt --all --check
cargo check --locked --workspace
cargo test --locked --workspace
cargo test --locked --workspace --no-default-features
cargo clippy --locked --workspace --all-targets -- -D warnings
```

如有本机回环采集权限，可在 macOS 或 Linux 运行以下检查。打包脚本需要 Python 3.9 或更高版本，发布流程使用 3.12。脚本会从空目录调用解压后的二进制进行自检。

```bash
cargo build --locked --release -p packet-cli
python3 scripts/check-live.py target/release/packetscope
python3 scripts/package.py target/release/packetscope packetscope-local --out target/dist
```
