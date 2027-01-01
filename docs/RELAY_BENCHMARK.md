# Rldcoin 中继流量与完整归档测量

用一份已签名的区块历史和同一个 `rld` 程序，在本机测量逐笔提交、批量提交、空库同步各传输多少字节。另测完整节点占用的磁盘空间，并分别从单个完整节点和独立备份恢复账本。脚本输出原始计数和汇总值。

## 运行

在仓库根目录执行。需要 Rust 工具链、Python 3、回环网络和临时磁盘空间。可用 `--binary` 指定待测程序的路径。

```sh
cargo build --release --locked --bin rld --example relay_history
D=$(mktemp -d)
target/release/examples/relay_history "$D/pay.jsonl" 4 32 4
target/release/examples/relay_history "$D/reuse.jsonl" 128 16 0

for n in 2 4; do
  python3 -B tools/relay_benchmark.py --history "$D/pay.jsonl" \
    --peers "$n" --runs 3 > "$D/network-$n.json"
done

for sample in pay reuse; do
  python3 -B tools/relay_benchmark.py --history "$D/$sample.jsonl" \
    --storage-only > "$D/storage-$sample.json"
done

echo "$D"
```

[样本生成器](../examples/relay_history.rs)接收输出文件名、支付区块数、每块支付笔数和其中使用 SLH-DSA-SHA2-192s 的笔数，其余支付使用 ML-DSA-65。它用候选网络参数挖矿并验证区块。第一块提供奖励，第二块向付款人分配余额，此后每名付款人每块支付一次。文件只含公开区块和验证所需的头部。密钥在生成时临时创建，重新生成会改变签名和链头。

- `pay.jsonl` 共 6 块。4 个支付块包含 112 笔 ML-DSA-65 和 16 笔 SLH-DSA-SHA2-192s 支付。
- `reuse.jsonl` 共 130 块。16 名付款人连续使用同一组公钥，完成 2,048 笔 ML-DSA-65 支付。

每份报告的 `binary_sha256` 标识程序，`history` 记录样本规模、链头和状态根。保留 JSONL 文件即可重复使用完全相同的支付和区块。

## 网络计量

[测量脚本](../tools/relay_benchmark.py)支持 2 至 4 个全互联节点。每个节点仅公布自身的计量代理地址。代理按连接的两个方向累计读取的 TCP 负载，每字节计一次，包含 TLS 握手、节点发现、清单、支付、区块、响应和重连。统计不含直接查询节点状态的探针、离线准备、进程退出、协议栈报头和重传。

每轮使用三组独立的临时目录。

1. 逐笔提交和批量提交都从高度 2 启动，连接后默认空闲 3 秒，可用 `--idle` 调整。逐笔模式每笔执行一次提交，批量模式每个支付块执行一次提交。每轮交替先后次序。
2. 等待所有接收节点收到该块的全部待处理交易，再留出 1.1 秒供清单更新。发布节点在原端口重启并载入包含下一块的快照，接收节点持续运行。每块核对链头、状态根、已连接节点及交易池是否清空。
3. 冷同步单独启动一个完整节点，其余节点从空库同步。所有节点必须得到样本指定的链头与状态根。

`runs` 按轮保存各链路的计数。下表内的 `mode` 取 `single` 或 `batch`。汇总项均以字节为单位，给出总和、每轮最小值和最大值。

| 汇总字段 | 范围 |
| --- | --- |
| `summary.mode.submit` | 客户端提交及回执 |
| `summary.mode.p2p` | 热态节点间通信，含空闲窗口 |
| `summary.mode.hot` | 提交与热态节点间通信之和 |
| `summary.cold` | 一次从零同步的所有链路 |
| `summary.mode.hot_plus_cold` | 每轮热态加同轮冷同步，逐笔和批量共用该轮的冷同步数据 |

本机字节计数受连接时序、节点数、交易重叠和缓存命中率影响。公网速率、长时延链路上的表现和其他系统的传输开销都需要单独测量。

## 存储与恢复

脚本向空库导入完整历史，停机测量 `ledger.redb` 文件长度、文件系统实际分配空间和数据目录的文件长度之和。通过 `prune --keep` 触发整理，保留值大于历史高度且至少为 32。脚本确认删除的区块体为零并执行 `audit`。整理前后结果分别见 `storage.before_compact` 和 `storage.after_compact`。没有 `st_blocks` 的文件系统上，`allocated_bytes` 为 `null`。

脚本先从唯一完整节点的数据库恢复到空目录，再生成独立备份并从备份恢复到另一个空目录。两次恢复均明确传入样本链头，复核区块数并重新执行 `audit`。网络标识、高度、链头、状态根、裁剪高度或待处理交易数只要有一项不符，测量即失败。报告中 `storage.replayed_and_audited_blocks` 列出两次恢复的块数，`backup_bytes` 和 `backup_sha256` 给出独立备份的长度和摘要。

这两种样本都只有一条分支。分段公钥复用、完整签名保留和局部纠错见[归档规范](../spec/ARCHIVE.md)。分叉、故障注入和损坏拒绝另见[归档测试](../tests/archive_storage.rs)。
