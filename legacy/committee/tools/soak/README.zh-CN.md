# 三域研究网运行记录

本工具只读三个节点的公开 `GET /v1/status`，按 UTC 每分钟各取一次，连续记录 30 天。适用于 [B08 试点](../../docs/roadmap/ACCEPTANCE.zh-CN.md)的状态观察。程序不会创建网络、提交交易、挖矿或接触钱包。即使 43,200 个时段都收到三份有效响应，报告仍将 `b08_qualified` 和 `independent_verification` 设为 `false`。

## 建立试点和续跑

使用 Python 3.12、OpenSSL 3.5 以上版本及 `tools/v5/requirements.txt` 中的依赖。在专用目录按端口号保存已独立核对的节点证书（如 `4101.pem`，权限 0600）。建库时绑定指纹，采样时要求 TLS 1.3、ML-DSA-65 和 X25519MLKEM768。在仓库根目录执行。预先准备经过核对的本机 `rld` 可执行文件、公开研究币种描述文件，以及三个不同研究域的节点。各节点通过本机三个独立的 IPv4 回环端口访问。异机节点由运营人员预先建立受信任的本地转发。工具不发现地址、不跟随重定向。每次请求的套接字超时为 5 秒，响应上限为 64 KiB。

从试点清单取得 `CURRENCY_ID`、`DOMAIN_A`、`DOMAIN_B`、`DOMAIN_C`，分别设置为非零的 64 位小写十六进制标识。填写真实端口，示例使用 4101、4102、4103。先核对 `rld profile` 和 `rld currency inspect --input var/research/currency.json` 的输出。不要从待测状态接口自动抄录期望值。

```sh
mkdir -p var/soak
python3 -B tools/soak/soak.py init --tls-dir var/soak/certs --db var/soak/trial.sqlite \
  --rld ./target/release/rld --descriptor var/research/currency.json \
  --currency "$CURRENCY_ID" \
  --domain "$DOMAIN_A=4101" --domain "$DOMAIN_B=4102" --domain "$DOMAIN_C=4103"
python3 -B tools/soak/soak.py run --tls-dir var/soak/certs --db var/soak/trial.sqlite --once
python3 -B tools/soak/soak.py report --db var/soak/trial.sqlite
python3 -B tools/soak/soak.py run --tls-dir var/soak/certs --db var/soak/trial.sqlite
```

- `init` 调用指定的可信本地 CLI，核对币种 ID、`research` 用途、V5 的 4,096,000,000 RLD 上限、零初始分配和证明配置，保存协议、程序源码摘要和三个域与端口的对应关系。试点从建库时刻开始。禁止覆盖已有库。更换版本、币种或端口时请另建试点并保留旧库。
- `run --once` 只尝试当前分钟。先看报告中的 `three_valid_statuses_in_slot`、`failures`、`warnings` 和 `stores`，再长期运行。命令正常退出仅说明本次采样程序执行完毕。节点离线或数据不符会写入失败记录。
- `run` 在前台持续运行。每个库使用一个常驻进程。按 Ctrl+C 停止，重启时再次执行同一条 `run`，无需再次初始化。每分钟先持久化时段号，再逐域持久化结果。已占用时段不会重试或覆盖。中断时未写完的域计入 `interrupted_or_pending`。超过 30 天后停止，遗漏的时段保持空缺。单次运行频繁重启会失去相邻速率统计。
- `report` 以只读方式在一致的 SQLite 快照上分析，无需 CLI 或网络。可在另一终端查看。按可信 UTC 时间比较已结束的整分钟，另计已开始取样的当前分钟。未采集的未来分钟不计缺测。`as_of_utc_ms` 是报告时刻，晚些时候查看会计入停采后的缺测，最多计至第 30 天。
- 使用专用本地目录，保留数据库和操作记录。以三域、每域 43,200 条合成响应离线测试，数据库约 545 MB。实际占用随字段长度和文件系统变化。归档时正常停止取样并使用 SQLite 备份或一致的文件副本。不要上传私有运维资料。工具保存公开标识、数字和错误类别，丢弃服务端的自由文本。

## 阅读报告

| 字段 | 判读 |
|---|---|
| `missing_slot_ranges_inclusive` | 未预约取样的分钟范围，首尾均含，从 0 开始。第 i 个时段起点为 `start_utc_ms + 60000 × i`。 |
| `collector_sessions`、`clock_events` | 有采样的进程会话数和时钟异常次数。同会话内比较 UTC 与单调钟，时间倒退或差值超过 2 秒时留痕停采。核对授时并修正后再续跑。进程之间无法用单调钟验证时间。 |
| `valid_statuses`、`failures`、`warnings` | 有效仅表示结构、协议、币种、域和源码摘要符合预期。失败分列超时、HTTP 错误、错域、解析失败、迟到等。节点自报错误、历史长度差异、高度回退与同高度不同检查点单独列为警告，需复核原始节点日志。 |
| `height_per_second` | 同一进程内相邻有效时段的高度增量之和除以单调钟经过的秒数。跳过空缺、时钟异常、回退和同高度换头。无可用区间时为 `null`。高度不变的有效区间计入分母。 |
| `status_poll_ms` | 有效状态请求耗时的 P50、P95、P99，包含本地转发和解析耗时。采用最近秩，超时另列。 |
| `queued_peak`、`unresolved_controllers_peak`、`receipt_sequence_gap_peak` | 分别为本地待处理队列、未决控制器数量和高度减去最近执行回执序号的峰值。缺失回执单列 `no_receipt`，不推算缺失期间的差值。 |
| `stores` | 逐存储列出已记账字节、文件数、缓存字节、对象数峰值及占相应非零限额的最高比例。资源不可观测时仅累计 `unavailable`。这些数字无法衡量整机磁盘、CPU 或内存消耗。 |

逐次记录可以按 `rounds.slot` 和 `samples.slot` 关联查看。对外报告前需查阅 `clock_events`，核对运营方独立保存的故障、节点重启与时钟记录。三个端口的状态由节点自报，无法据此确认机器独立性、实际运行时长、检查点的有效性或支付终局。数据库为本地测量记录，不提供防篡改保证。

B08 仍需按负载档位独立留存交易请求、拒绝、确认、可再支付时刻、证明耗时、中继字节、跨域积压、恢复和成本证据。相应指标在本报告中保持 `null`。跨窗口续传、独立中继、新接收端及真实兑付须另行验证。

## 离线自测

```sh
python3 -B -m unittest discover -s tools/soak
```

测试使用合成状态、替代时钟和模拟 HTTP 连接，不发起网络访问。测试结果只覆盖采样和报告程序。
