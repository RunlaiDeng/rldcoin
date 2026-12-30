# RLD V5 离线验证与证明成本

> 以下为切换前的实验记录。当前版本见 [V5 默认构建](../../docs/operations/NATIVE_V5.zh-CN.md)。V4 复现实验在独立归档环境中运行。

后续的单槽位联合证明、四人全量排序和同机成本测试已单独记录在 [V5 联合证明与成本复验](V5-NEXT.zh-CN.md)。本页保留上一阶段基线。

本次实验只改动 V5 工具和隔离构建流程。实验时的 V4 账本使用 RISC Zero 和 Ed25519。验证分支没有获得发布资格。下面的样本都没有发行资产，任何样本或演示命令都不能用来确认真实收款。

## 四项验收

| 项目 | 已有的验证 | 仍需完成 |
| --- | --- | --- |
| 公钥库存与准入 | 接收端从规范 CBOR 重建全部 65,536 项密钥池，按配置重算每个 SHA-256 根，核对位置表，独立检查所有身份、池内及跨池承诺的唯一性。排序子证明覆盖 131,073 和 524,292 项。 | 仅给出配置根和短证明时仍无法重建可信声明。库存绑定、配置和完整准入条件目前由宿主计算。 |
| 转账、发行与共识 | 独立验证 2、4、16 步金额子证明。实际签名交易记录经过宿主重放，33 步样本跨越两次归档。四步算术样本包含发行上限边界。 | 本地金额电路只处理规定的单一保障范围和连续输出。签名、法定人数证书、工作量、槽位占用、完整状态根和创世验证仍需原始数据。 |
| 跨域结算 | 签名检查点模式验证释放与撤销。独立历史模式限制源域和目的域的步骤，核对付款、预留和最终决定。单元测试覆盖撤销退款、目的域精确入账、重复和冲突。 | 资金测试使用合成的铸币后起点。完整历史入口会拒绝这个起点。还缺从有效工作量和真实创世开始的端到端成功样本，以及覆盖同一历史的递归压缩证明。 |
| 抗量子 | 隔离宿主使用 ML-DSA-65、TLS 1.3 和 X25519MLKEM768。源码和依赖锁检查覆盖四个实验配置。自研业务电路、证明工具与独立验证程序复用 qp-plonky2 2.0.0 和配套验证库。 | 默认账本、历史迁移、全部依赖与递归证明参数尚未完成全系统安全验收。 |

### 可独立复核的数据

[验证记录](evidence/v5-offline.json)包含运行链接、构建标识、样本摘要、网络测试、断联投递和各阶段资源消耗。[逐项排序实验](RLD-ORDER.zh-CN.md)记录较早的对照结果。[金额电路](transitions/README.zh-CN.md)、[检查点审核](settle/README.md)、[源域终态](controller_replay/README.md)和[目的域入账](IMPORT-REPLAY.zh-CN.md)分别说明输入、信任边界和限制。

| 公开测试样本 | 1 个验证者 | 4 个验证者 |
| --- | ---: | ---: |
| 身份加密钥承诺总数 | 131,073 | 524,292 |
| 从原始数据重建的根 | 2 | 8 |
| 原始库存字节 | 4,457,362 | 17,827,252 |
| 排序位置表字节 | 294,915 | 1,310,730 |
| 排序证明字节 | 134,936 | 134,936 |
| 含清单、签名和帧头的首次传输字节 | 4,902,573 | 19,303,238 |
| 64 KiB 分帧数量 | 75 | 295 |
| 重启后补齐帧数 | 38 | 148 |
| 成功确认次数 | 1 | 1 |

接收端预先持有可信的货币、源域、配置、目的域、任务编号、签名委员会以及检查点。传输委员会与付款授权分开。四人中的三人用 ML-DSA-65 对传输清单签名。即使传输签名齐全，接收端仍独立校验内容。断联、缺帧和重传都不会触发退款。测试在本地模拟，未测量真实星际链路。远端状态只有在消息抵达并通过当地验证后才能确认。这里的持久化确认只用于投递去重，账本上的防重复兑付由协议另行负责。

### 接收端已持有完整库存

[预置库存模式](resident_order.py)要求接收方提前取得并独立固定库存摘要。每次收件都重新读取本地库存，重算全部根并检查排序，独立构建验证参数与声明。签名任务同时绑定该库存摘要和配置。接收端不能用缓存的“通过”标志代替本次验证。缺失与错配测试均未产生确认，恢复正确库存后只确认一次。

四人样本的传输量从 19,303,238 字节降至 145,400 字节，节省 99.25%。单人样本节省 97.03%。两者均为 3 帧，数字含清单和 3 份签名，不计重复帧。比较仅覆盖此次传输，未计提前分发库存的开销。该方法不降低生成相同排序证明的工作量。

## 成本口径

四人排序测试将 524,288 项拆为 8 个 65,536 项的子树，最后将有序流尾部的 4 项一起纳入根。8 个分片共消耗 11,058.64 CPU 秒，7 次逐对合并共消耗 271.29 CPU 秒，合计 11,329.93 CPU 秒。各任务同时运行，不能把这些数字当作用户等待时间。该计时从已有有序清单开始，不含库存准备、跨域历史或完整域组装。

在另一台共享 Linux 主机上，固定 4 个 Rayon 线程、同一二进制文件和完全相同的 8 个分片，交替运行三对测试。每轮需合并 7 次，三轮逐对合并累计使用 572.38 CPU 秒，三轮批量合并累计使用 185.32 CPU 秒，这个环节降低 67.62%。计时包含子证明解码、验证及父电路生成，最终独立复验另计。6 份结果均与原固定声明匹配。该比例不能外推到分片生成或完整证明。

比较完整证明成本时，固定安全条件、交易语义、硬件与计费口径。可分别在 1 人和 4 人库存上交替跑三组冷启动对照，计入准备、生成、递归压缩、独立验证与组装。仅比较双方都成功的样本，超时另记。完整重放与短证明的成本不可直接比较。[现有对照工具](cost_gate.py)仅适用于旧证明后端的准入测量。

## 本地复验

以下命令在仓库根目录执行。使用受信任的源码版本、仓库锁定的 Rust 工具链以及支持 ML-DSA 的 Python 环境。安装和构建只需在可联网阶段完成。复验已保存的三个样本无需联网、RISC Zero、原始库存或私钥，结果只针对样本声明。

```bash
set -euo pipefail
umask 077
d=$(mktemp -d)
v=tools/v5
export RAYON_NUM_THREADS=4 CARGO_PROFILE_RELEASE_LTO=false
python3 -m venv "$d/venv"
py="$d/venv/bin/python3"
"$py" -m pip install -r "$v/requirements.txt"
"$py" -I -B "$v/transitions/install.py" --circuits "$d/flows"
(cd "$d/flows" && cargo +1.98.0 build --release --locked --workspace)
export RLD_FLOW_DIR="$d/flows/target/release"
export RLD_ORDER_CHECK="$RLD_FLOW_DIR/rld-check"
"$py" -I -B "$v/check_vectors.py" "$RLD_FLOW_DIR"
"$py" -I -B "$v/test_flow_policy.py" -v
"$py" -I -B "$v/test_dispatch.py" -v
"$py" -B -m unittest discover -s "$v/courier" -v
```

复验原始库存和传输时，下面的命令将从公开测试种子重建库存。程序会先核对事先固定的配置和见证摘要，再进行乱序分帧、重启恢复、签名与独立验证。位置表的索引从零开始，按每个验证者的身份、原生池、控制器池依次编号。低位优先连续打包，单人使用 18 位，四人使用 20 位，末尾未用位必须为零。

```bash
"$py" -I -B "$v/native/stage.py" "$d/host"
"$py" -I -B "$v/profile_check.py" "$d/host" replay
mkdir -p "$d/host/crates/protocol/examples"
cp "$v/adapter/admission_stream.rs" "$v/binding/positions.rs" "$d/host/crates/protocol/examples/"
(cd "$d/host" && cargo +1.98.0 build --release --locked -p rld-protocol --example positions --example admission_stream)
for n in 1 4; do
  "$py" -I -B "$v/roster_delivery.py" --validators "$n" \
    --host "$d/host/target/release/examples" --bin-dir "$RLD_FLOW_DIR"
done
```

已经独立持有相同库存时，可以复验预置库存传输。

```bash
host="$d/host/target/release/examples"
"$host/admission_stream" fixture 4 "$d/roster4"
"$py" -I -B "$v/resident_order.py" --validators 4 --inventory "$d/roster4/admission.cbor" \
  --bin-dir "$RLD_FLOW_DIR" --admission-stream "$host/admission_stream"
```

签名历史的金额复验使用 [flow_policy.py](flow_policy.py)。验证者须在本地确认货币、域、配置和检查点，并用独立构建的 `flow_export` 重放历史。生产方只能提供待核验的数据。任何不支持的历史都会报错。实验中的控制器与导入配置使用不同源码绑定，不能把这些测试凭证拼接成同一条货币历史。

对已独立取得的受信任参数和本地签名历史，使用以下命令。库存、证书和历史分段须来自相同的研究配置。参数必须由接收端配置，不允许用发送方提供的文本直接覆盖。

```bash
"$py" -I -B "$v/flow_policy.py" --bin-dir "$RLD_FLOW_DIR" --exporter "$exporter" \
  --inventory "$inventory" --certificate "$certificate" --proof "$seal" \
  --currency "$currency_id" --domain "$home_id" --configuration "$config_id" \
  --tip "$checkpoint_id" --count 16
```

批量合并可使用 `rld-aggregate batch 65536 FINAL_KEYS OUT PART0 PART1 PART2 PART3 PART4 PART5 PART6 PART7`。输入按绝对位置排列，`FINAL_KEYS` 是有序流最后 128 字节。所有子证明逐个核验，任一证明上下文、索引或长度不符都会报错。每层复用父电路。对照工具 [measure_join.py](measure_join.py) 使用同一组 8 个分片、固定声明和验证密钥复验根，输入目录依次包含 `proof-0` 到 `proof-7`。
