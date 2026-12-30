# Linux 隔离测试网

目标是在同一个临时研究域验证一笔原生 Mint、两次连续付款和两套独立账本的回放结果。测试网资产没有货币价值。每次执行只记录已完成的步骤。

v4 从零发行开始，4,096 根各有 1,000,000 个槽，每次认证 Mint 发放 1 RLD，等于 10²⁴ 个原子单位。发行上限为 4,096,000,000 RLD。使用新建的测试目录和同一提交的程序。旧版描述符和已生成的测试准入材料不可复用。

研究网可选两种独立的验证方式。默认流程生成 RISC Zero 压缩证明。显式选择 `--full-replay` 时，各方在本机重新核验全部公钥库存和账本。两种方式使用不同的币种 ID，不能互换准入材料、钱包、账本或验收结论。全量重放仅适用于 `research`，不产生主网要求的压缩证明。

## 构建与核验

在 Linux x86_64 上使用仓库根目录和 Python 3.11 以上版本。网络阶段还需要支持 TLS 1.3 的 OpenSSL。参阅 [构建说明](../../README.md)。仅运行全量重放时，构建 CLI 和结算程序即可。

```bash
cargo build --release --locked -p rld
cargo build --release --locked -p rld --example settlement
BIN="$(mktemp -d)"
install -m 700 target/release/rld target/release/examples/settlement "$BIN/"
```

如需运行默认压缩证明流程，还应构建并安装同一提交的证明器。

```bash
cargo build --release --locked -p rld-prover
install -m 700 target/release/rld-prover "$BIN/"
```

也可以从同一提交成功的 Build and verify 运行中下载 `rld-linux-x86_64-<提交号>`。先通过独立可信的构建记录核对提交号及外层下载文件的 SHA-256。解压 ZIP 与内层 tar.gz 后，把 BIN 设为解包目录，运行以下检查。

```bash
test "$(cat "$BIN/revision.txt")" = "$(git rev-parse HEAD)"
(cd "$BIN" && sha256sum --check --strict SHA256SUMS)
cmp "$BIN/EXECUTABLE_PROFILE.json" spec/EXECUTABLE_PROFILE.json
```

两种来源都需要检查宿主、程序绑定和工具版本。压缩证明流程另外运行 `"$BIN/rld" profile --prover "$BIN/rld-prover"`。下列测试运行本地工具、一次性身份、库存校验、全量重放创世、编码和回环 TLS 检查，不执行挖矿或生成压缩证明。

```bash
"$BIN/rld" profile
"$BIN/rld" wallet remote-draft --help
"$BIN/rld" mine --help | grep -- --stop-after-submit
RLD_TEST_BIN_DIR="$BIN" python3 -B -m unittest discover -s tools/research-vm
```

## 准入与创世

在受控的单用户测试机执行。仅使用临时身份。工作目录与 Git 仓库分离，权限为 0700。为了重启测试，测试口令与加密密钥放在同一个工作目录。请勿上传该目录、日志、密码或密钥。不要把此保管方式用于有价值的网络。

下面以四名验证人为例。每名验证人生成两套各 65,536 个公钥的完整库存。单验证人模式可用 `--validators 1` 单独测量准入，连续付款工具要求四名。每次新建域都要指定新的 WORK。重试证明时复用原目录和输入。先准备以下变量，再任选一种验证方式。

```bash
umask 077
LAB="$(mktemp -d)"
WORK="$LAB/domain"
SCRATCH="$(mktemp -d)"
VM=tools/research-vm
```

### 方式一 · 本机全量重放

```bash
python3 -I -B "$VM/genesis.py" prepare --work "$WORK" --bin-dir "$BIN" --validators 4 --full-replay
python3 -I -B "$VM/genesis.py" prove --work "$WORK" --bin-dir "$BIN" --scratch-parent "$SCRATCH"
python3 -I -B "$VM/genesis.py" init --work "$WORK" --bin-dir "$BIN"
```

仅 `prepare` 接受 `--full-replay`。脚本在 `manifest.json` 写入 `full_replay=true`，在 `profile.json` 和币种描述符中选用 `rld-research-full-replay-1`。程序镜像、源码清单摘要和验证参数仍按原宿主绑定核对。后续阶段直接读取已选模式，错误时停止，不切换模式。

此模式面向短期测试。单个研究域最多重放 64 个高度，只支持本地 Mint 和本地转账。每批编码上限为 8,192 字节，完整库存见证不得超过 20 MiB。跨域支付和验证人交接需要另行验收。

`prove` 运行 `rld domain replay-admission`，完整检查每份库存、公钥及其根，随后用 `rld domain assemble` 复核签名和创世材料。成功标记为 `FULL_INVENTORY_VERIFIED`。此模式的 `receipt.cbor` 仅保存与库存绑定的承诺，独立校验仍需完整的 `admission.cbor`。脚本为每次调用设置 `RLD_PUBLIC_INVENTORY`，指向该文件的绝对路径。如需单独执行 CLI，仅对此次调用设置该变量。全量重放不运行 `probe.py`，也不接受证明器分段参数。

### 方式二 · RISC Zero 压缩证明

```bash
python3 -I -B "$VM/genesis.py" prepare --work "$WORK" --bin-dir "$BIN" --validators 4
```

在有足够空间的本地磁盘上单独建立 SCRATCH。先测量空 Mint 索引的最小证明，再运行真实准入。示例中的限制用于保护测试机，应按可用资源配置。程序按采样估算进程组常驻内存和临时目录实际占用，可能短时超过阈值。它无法测量所有系统开销。后续节点内的证明任务有独立预算。使用主机提供的资源隔离限制整个试验的最大开销。

```bash
limits=(--work "$WORK" --bin-dir "$BIN" --scratch-parent "$SCRATCH"
        --timeout 3600 --max-rss-mib 6000 --max-temp-mib 10000 --progress-seconds 15)
python3 -I -B "$VM/probe.py" "${limits[@]}"
python3 -I -B "$VM/genesis.py" prove "${limits[@]}"
python3 -I -B "$VM/genesis.py" init --work "$WORK" --bin-dir "$BIN"
```

### 先测量完整库存

在压缩证明模式的 `prepare` 后，可以独立运行以下命令。直接测量使用原始见证和同一个原生程序。宿主另行执行准入校验，两侧输出逐字节一致才会报告成功。

```bash
python3 -I -B "$VM/genesis.py" measure --work "$WORK" --bin-dir "$BIN" --scratch-parent "$SCRATCH" \
  --segment-po2 19 --timeout 3600 --max-rss-mib 6000 --max-temp-mib 10000 --progress-seconds 30
```

`cycles-*.json` 中的 `user_cycles` 是程序执行周期，`padded_cycles` 是各段按实际大小补齐后的周期之和。分段统计和每段大小可用于比较相同输入规模与相同分段上限下的证明负担。测量阶段不保存分段轨迹，不生成回执，不能作为创世输入。实际证明要重新执行程序，生成各段的证明并压缩。成功时 `proof_stats` 记录证明器报告的周期和段数。旧版回执不适用于 3.2.0，切换程序后需重新准备研究域。

### 核对结果

| 标记 | 已完成的验证 |
| --- | --- |
| `ADMISSION_EXECUTED_ONLY` | 完整库存的程序执行与宿主一致，尚未生成证明。 |
| `EMPTY_MINT_INDEX_VERIFIED` | 空索引的原生程序、证明和公开执行结果通过验证。该回执随即销毁，不能用于创世。 |
| `FULL_INVENTORY_VERIFIED` | 研究网全量重放完成库存和组装校验，保留完整见证以及承诺。 |
| `ADMISSION_VERIFIED` | 完整库存通过准入证明。证明器核对程序与执行结果，原生 CLI 重新组装并验证创世材料。 |
| `INITIALIZED` | 验证人和观察节点各自初始化，创世头一致，高度、初始发行和队列皆为零。 |

在支持 `--segment-po2` 的构建中，`probe.py` 和 `genesis.py prove` 可选用 18、19 或 20，控制证明库每个分段的计算规模。省略时使用原始默认设置。使用前用 `"$BIN/rld-prover" native --help` 确认该选项存在。先以同一输入尝试 `--segment-po2 19`，实际比较内存、磁盘和总耗时。更小的分段可能需要更多临时文件，`peak_bincode_files` 仅表示采样时看到的文件数量。该选项不改变共识、镜像、证明类型或回执核验。参见 [RISC Zero 3.0 本地证明说明](https://dev.risczero.com/api/3.0/generating-proofs/local-proving)。

出现错误时停止后续步骤。核对 `proof-*.json` 或 `probe-*.json` 中的状态、峰值与终止原因。失败后保留输入，下一次生成证明从头开始。请勿使用空回执、开发证明或改动参数来完成验收。

## 挖矿、到账、转账与结算

运行前检查本机时钟、磁盘余量和端口。监督程序在前台运行，为验证人和观察节点使用独立进程、账本、传输身份和临时证书。四名验证人在同一主机上，无法证明独立运营。下列示例在同一终端后台启动监督程序。等它输出 READY 后再继续。默认 TLS 端口从 18443 起，两个只读采集端口为 18081 和 18082，全部绑定 127.0.0.1。

```bash
python3 -I -B "$VM/network.py" run --bin-dir "$BIN" --work "$WORK" --scratch-parent "$SCRATCH" --proof-timeout 3600 &
supervisor=$!
# Wait for READY
python3 -I -B "$VM/network.py" status --work "$WORK"
python3 -I -B "$VM/payments.py" --bin-dir "$BIN" --work "$WORK" --threads 1 --mine-seconds 300 --wait-seconds 600
```

网络服务的 `--scratch-parent` 可选，默认使用工作目录。指定时须提供私有的 0700 目录，临时文件与账本分开存放。全量重放节点使用内置验证器，`READY` 输出包含 `full_replay=true`。

矿工 A 在自己的观察节点上显式启动 CPU 工作线程。`--threads` 可选 1 至 64，默认 1，每个线程至少需要 64 MiB 工作内存。`--mine-seconds` 可选 1 至 86,400 秒，`--wait-seconds` 为每次等待确认的预算，可选 1 至 604,800 秒。找到结果后只发起一次提交。节点验证本地状态及签名，通过固定证书的 HTTPS 将原始 Mint 转交给当前提议人。阶段计时结束时可能尚未找到解。HTTP 成功、排队或同步到同一高度都不能确认余额。

| 高度 | 付款要求 |
| --- | --- |
| 1 | A 收到 1 RLD。 |
| 2 | A 花费该输出，支付 B 0.6 RLD，核对找零及三项费用。 |
| 3 | B 花费刚收到的输出，支付 C 0.4 RLD，再次核对找零及费用。 |

每一步都需要提议人和观察节点的当前执行回执、两个节点上三个钱包的完整已验证输出和精确的原子单位余额。余额必须匹配当前检查点和初始锚。付款草稿绑定研究域、确切高度和检查点，工具在本机核对收款人和费用后才签名。最后由 [结算验证器](../settlement/README.zh-CN.md) 从两端重放。只有输出 `VERIFIED_RESEARCH_REPLAY` 且退出码为 0 才算此项通过。

矿工报告首个提交 ID 后，脚本为这一次提交预留 15 秒等候应答。固定证书的节点明确报告状态查询容量暂满时，脚本会在原有等待时限内重查 `/v1/status`。这不会重发交易。其他 HTTP 错误、证书不符或账本标识变化仍会中止本次核验。

退出码 2 表示尚未完成。已记录 Mint 后，省略 `--mine-seconds` 可继续等待并接续付款。若尚未提交且需要再试，确认两端均无待处理工作，再明确给出新的试算时长。中断后不能确定提交结果时，保留现场。仅在已核实原始 ID 时用 `--recover-mint` 继续追踪。付款重试需显式使用 `--resubmit-payment` 和已核实的原 ID，只重发同一份落盘签名。不要为同一输入再造一笔支付。

```bash
python3 -I -B "$VM/payments.py" --bin-dir "$BIN" --work "$WORK" --wait-seconds 600
# Stop when idle, preserving the local ledgers and latest heads
python3 -I -B "$VM/network.py" stop --work "$WORK"
wait "$supervisor"
```

观察节点同步已提交的区块与当时的最新执行回执。保留原观察节点，逐高度等回执，避免丢失历史采集材料。若中断发生在写盘期间，按[节点恢复流程](../../docs/OPERATIONS.md)先核对最新头。网络重启后旧的 TLS 证书和端点文件失效。

## 独立的 CPU 功能检查

```bash
python3 -I -B tools/research-vm/cpu_trial.py --bin-dir "$BIN" --seconds 6 --run-cpu
```

该命令使用一次性钱包、合成工作页和真实 CLI 的原生 CPU 工作线程，拒绝所有提交。它只测量尝试速率和停止行为。无论速度如何，都无法据此确认测试网出块、奖励或转账。

主网上线仍需完成[网络和运营验收](../../docs/operations/EARTH_V4.zh-CN.md)，测试状态与测试身份均不迁移。
