# V5 Linux 隔离实验网

根目录的实验网只接受 `research` 和 `rld-v5-ml-dsa-65-segmented-replay-1`。每个节点独立读取完整的公开库存并执行分段账本重放。准入回执需要配套的库存才能验证。测试身份、资产与账本只用于本地实验，不能迁移到货币网络。

## 构建和自检

在 Linux 仓库根目录执行。使用仓库锁定的 Rust 工具链、CPython 3.11 以上版本和 OpenSSL 3.5 以上版本。网络检查需要 CPython 支持 TLS 消息回调，系统的 `openssl` 命令也需要支持 ML-DSA-65。Python 依赖见[版本清单](../v5/requirements.txt)。

```bash
umask 077
LAB="$(mktemp -d)"
WORK="$LAB/domain"
BIN="$LAB/bin"
VM=tools/research-vm
mkdir -m 700 "$BIN"
python3 -m venv "$LAB/env"
PY="$LAB/env/bin/python"
"$PY" -m pip install --only-binary=:all: -r tools/v5/requirements.txt
cargo build --release --locked -p rld --bin rld --example settlement --example verify_ledger
RELEASE="${CARGO_TARGET_DIR:-target}/release"
install -m 700 "$RELEASE/rld" "$RELEASE/examples/settlement" "$RELEASE/examples/verify_ledger" "$BIN/"
"$BIN/rld" profile
RLD_TEST_BIN_DIR="$BIN" "$PY" -B -m unittest discover -s "$VM"
```

自检使用一次性身份和本机回环连接，不启动挖矿。支付复验使用 `settlement`，单独运行创世和网络同步只需要 `rld`。测试口令与临时密钥保存在同一私有目录中，便于重启。不要上传工作目录、日志、密钥或口令。

## 准入与创世

每个新建域都需要仓库外尚不存在的工作目录。每名验证人生成两组各 65,536 个公钥。选择 `--validators 1` 可运行单验证人和一个观察节点，四验证人模式还可用于下文的付款实验。

```bash
"$PY" -I -B "$VM/genesis.py" prepare --full-replay --validators 4 --work "$WORK" --bin-dir "$BIN"
"$PY" -I -B "$VM/genesis.py" prove --work "$WORK" --bin-dir "$BIN"
"$PY" -I -B "$VM/genesis.py" init --work "$WORK" --bin-dir "$BIN"
```

| 命令 | 成功状态 | 核验内容 |
| --- | --- | --- |
| `prepare` | `WITNESS_PREPARED` | 核对宿主、库存和研究域，生成签名及输入清单。必须显式提供 `--full-replay`。 |
| `prove` | `FULL_INVENTORY_VERIFIED` | 本机执行 `rld domain replay-admission`，再通过 `rld domain assemble` 独立复核签名和创世材料。 |
| `init` | `INITIALIZED` | 初始化验证人和观察节点，核对创世头一致且高度、初始发行及队列都为零。 |

保留 `admission.cbor` 及其绑定的 `receipt.cbor`。脚本会为子进程设置 `RLD_PUBLIC_INVENTORY`，固定到工作目录的 `admission.cbor`。若输入、签名方案、源码摘要或运行配置不匹配，脚本会停止。旧版工作目录和回执不适用。

`prove` 支持 `--timeout`、`--max-rss-mib`、`--max-temp-mib`、`--max-address-mib` 和 `--progress-seconds`。RSS 和临时目录占用按采样估算。失败时查看工作目录中的 `proof-*.json`，核对本次重放进度与终止原因。未发布回执前可使用原始输入重试。

## 启动与停机

```bash
"$PY" -I -B "$VM/network.py" run --bin-dir "$BIN" --work "$WORK" &
supervisor=$!
# 等到终端输出 READY 后再查询
"$PY" -I -B "$VM/network.py" status --work "$WORK"
```

监督程序为各节点创建独立进程、账本、传输身份和临时证书。所有节点绑定 `127.0.0.1`，端口从 `--base-port` 指定的值开始，默认 18443。观察节点与验证节点同步后发布 `endpoints.json`。重启后需使用新一轮端点与证书。

状态查询和证据采集都直连原生 HTTPS，检查 TLS 1.3、X25519MLKEM768、ML-DSA-65 和固定证书摘要。旧参数 `--read-port` 只兼容既有的启动命令，不启动额外的明文监听。多个进程位于同一主机，不能证明节点由不同运营方独立管理。

只检查同步时，执行以下命令即可结束。如需运行下文的付款实验，请先保持网络运行。

```bash
"$PY" -I -B "$VM/network.py" stop --work "$WORK"
wait "$supervisor"
```

## 可选的四验证人付款实验

本实验需要显式设定 CPU 试算时间，只能在本地手动运行。每个认证 Mint 发放 1 个研究单位，等于 10²⁴ 个原子单位。

```bash
"$PY" -I -B "$VM/payments.py" --bin-dir "$BIN" --work "$WORK" --threads 1 --mine-seconds 300 --wait-seconds 600
```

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
"$PY" -I -B "$VM/payments.py" --bin-dir "$BIN" --work "$WORK" --wait-seconds 600
# 空闲时停止并保留本地账本和最新头
"$PY" -I -B "$VM/network.py" stop --work "$WORK"
wait "$supervisor"
```

## 分享公开证据和离线复验

将成功运行 `payments.py` 时输出的完整 `VERIFIED_RESEARCH_REPLAY` JSON 保存在私有目录的 `$LAB/result.json` 中。保持报告所指的采集目录原位。先在实验目录外保留一份付款计划的摘要，核对计划中的三位参与者、三笔操作、两笔本金及费用。下例使用与实验相同版本的 `settlement`。导出会在新建的临时目录中再次运行原生验证器，核对成功后才创建 ZIP。

```sh
sha256sum "$WORK/payments/plan.json"
ARCHIVE="$LAB/payment-evidence.zip"
"$PY" -I -B "$VM/payment_evidence.py" --verifier "$BIN/settlement" \
    --archive "$ARCHIVE" export --work "$WORK" --payment-result "$LAB/result.json"
```

只分享生成的证据包。它包含公开的准入库存、付款计划、验证人和观察者各自的创世、三个区块、每步到账和支出证据，以及核验所需的状态字段。包内的公钥标识和交易内容对接收者可见。密钥、钱包、口令、服务端证书、连接信息和运行日志留在本机。不要发送整个实验目录。

接收方通过可信的独立渠道取得原始计划摘要 `PLAN_SHA256` 和对应源码版本。在该版本编译 `cargo build --locked --release -p rld --example settlement`，将 `VERIFIER` 设为所构建的可执行文件。下载的 ZIP 只作为数据传入，跳过手动解压。复验无需联网、钱包、节点或重新搜索 nonce。

```sh
"$PY" -I -B tools/research-vm/payment_evidence.py --verifier "$VERIFIER" \
    --archive "$ARCHIVE" verify --plan-sha256 "$PLAN_SHA256"
```

退出码为零且两端的三个检查点相符才表示重放通过。原生账本验证通过后，Python 还会逐端核对第一笔操作 ID、矿工公钥、ML-DSA-65 签名、Argon2id 摘要及目标。报告的 `mint` 字段保留公开 nonce 和工作量参数。报告中的 `expected_spendable_atomic` 按已验证的付款计划和三项费用推算，A 获得两笔工作者分成。导出时，程序会把它与原始付款实验两端实际核验的 `balances_atomic` 逐项比对。另列的服务费和锁定归档费合计只计算一次。证据包无法证明节点由不同机构运营，也不包含主网资格或独立安全审计结论。

## 连续换届与离线复核

从已完成 `init`、尚未轮换的独立域开始。先停止 `network.py`，确认所有节点处于相同的已认证高度且无待处理操作。每次演练在新目录中运行。脚本为每届生成全新的钱包和签名库存，重启本机进程，等待所有节点的检查点一致，再用观察者导出的证书从创世重放。两轮交接可以验证首批接任者有能力批准下一轮。

```bash
"$PY" -I -B "$VM/rotate.py" --bin-dir "$BIN" --work "$WORK" --rounds 2 > "$LAB/rotation.json"
"$PY" -I -B "$VM/replay_check.py" --verifier "$BIN/verify_ledger" --work "$WORK" \
  --genesis "$GENESIS" --checkpoint "$CHECKPOINT"
```

`GENESIS` 和 `CHECKPOINT` 使用独立留存的创世 ID 和目标检查点 ID。初始记录包含创世 ID，报告内也附有两者以便比对。运行离线检查时只在临时目录里移走公开库存或历史片段，核对程序拒绝缺件并能在恢复后重新验证。原工作目录保持不变。四人域可继续做[进程恢复与压力演练](../soak/RECOVERY.zh-CN.md)。常规网络重启从 `rotation.json` 选择本机密钥别名，最终权限由节点重放结果和签名库绑定决定。

演练脚本要求新旧人数相同，使用本机测试口令。多运营方应各自保管密钥和签署，操作顺序见[换届说明](../../docs/operations/EPOCHS.zh-CN.md)。
