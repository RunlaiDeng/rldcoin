# Rldcoin 抗量子签名与证明成本实测

> 以下为切换前的实验记录。当前版本见 [V5 默认构建](../../../docs/operations/NATIVE_V5.zh-CN.md)。V4 复现实验在独立归档环境中运行。

归档的 V4 构建保留原有签名、流通规则和 RISC Zero 程序。V5 提供三种独立研究配置，分别为短程重放、分段重放和 RISC Zero 压缩证明候选。每种配置只接受新建的零余额研究账本。不能把重放记录交给压缩证明验证器，也不能跨配置共用钱包。没有启动货币主网。详见[集成验证与成本对照](../INTEGRATION.zh-CN.md)。

## 先看成本

| 工作 | 本次观测 | 适用范围 |
| --- | --- | --- |
| V4 空发行索引首次生成压缩证明 | 183.63 秒，回执载荷 223,674 字节，峰值约 2.30 GiB | 新调度会直接跳过这项可选任务。显式请求仍可生成 |
| V4 共享回执读取与独立验证 | 4 轮各 5 次，合并中位数 0.804 秒。各轮中位数 0.568、0.769、1.331、0.912 秒 | 同一公开输入，已具备真实回执。计时不含节点调度、构造见证和发布 |
| V4 两个空白工作目录复用同一回执 | 1.428 秒、0.789 秒，新增证明任务为零 | 同一进程中依次运行，含配置检查、写入见证、复验和回执落盘，不含共识 |
| V5 四人密钥准备 | 串行 170.22 秒，并行 64.12 秒 | 包含钱包生成、库存和准入材料准备。共两次独立运行，使用不同临时密钥，用户态 CPU 时间从 163.97 增至 221.73 秒 |
| V5 库存复核 | 并行准备后，独立复核 524,288 个承诺用时 0.856 秒 | 输入 17,827,242 字节。130 字节的索引要求验证者保留库存原文 |
| Python 公开库存工具，四个成员的 Merkle 路径 | 6 组中位数从 6,640.51 毫秒降至 2.91 毫秒 | 单独的离线工具。首次库存检查 5.54 秒，建索引另需 0.82 秒和约 32 MiB，6 组结果逐字节相同 |

[真实 V4 样本与逐次计时](../evidence/empty-index.json) · [公开路径对照](../evidence/paths.json) · [V5 节点记录](../evidence/pq-runtime.json)

在共享 Linux 主机上，首次生成使用 release 证明器，复验使用 debug 测试程序，后两轮同时运行了研究节点。新任务仍要支付首次证明的计算成本。以上样本无法推出每笔交易的费用或完整区块的加速比例。全量重放和零知识压缩证明的计算、带宽与信任条件不同，不能用两者的用时计算证明降幅。

## 归档 V4 节点

- 空索引或内容未变时不再安排额外的 MintIndex 证明。已有积压时按已提交高度合并，每批以 64 条新记录为预算。首个增量区块已超预算时保留整块。单条新记录也可立即调度，无需等满一批。
- 同一运营者在同一主机上可以把多个证明进程的 `RLD_SHARED_RECEIPTS` 指向一个专用、绝对路径、权限为 0700 的本地目录。默认关闭。每个节点继续使用独立的证明工作目录。不要与其他用户、钱包目录或不支持文件锁的网络文件系统共用。
- 共享目录仅保存回执和任务指纹，不写入见证、私钥或签名材料。256 个槽位按指纹分配，冲突时核对完整标识，锁冲突时重试。指纹绑定源代码摘要、货币、证明配置、任务类型、输入摘要、程序和预期公开输出。使用方独立验收后才发布。格式或验证出错的候选将被拒绝，节点重新求证。目录不可用或权限错误会令任务重试。
- 正常的原生证明、控制器证明和发行索引验证都保留。没有放宽工作量要求、共识门槛或货币上限。

用相同用户在每个节点的启动环境里指定同一路径即可启用共享。

```bash
export RLD_SHARED_RECEIPTS="$HOME/.local/state/rld/verified-receipts"
install -d -m 700 "$RLD_SHARED_RECEIPTS"
```

### 复测空索引

在仓库根目录运行，先按仓库构建说明取得与 V4 程序配置匹配的 `rld` 和 `rld-prover`。以下命令会执行一次真实 CPU 证明。证明产生的字节可能不同，验收依据为原程序和公开输出。

```bash
set -eu
umask 077
export RLD_PUBLIC_MINT_SAMPLE="$(mktemp -d)"
s="$RLD_PUBLIC_MINT_SAMPLE"
python3 -c 'import json; print(json.dumps(json.load(open("tools/v5/evidence/empty-index.json"))["public_input"]))' > "$s/request.json"
rld encode --kind native-input --input "$s/request.json" --output "$s/witness.cbor"
unset RISC0_DEV_MODE
RISC0_PROVER=local RAYON_NUM_THREADS=5 rld-prover native \
  --input "$s/witness.cbor" --output "$s/receipt.cbor" --segment-po2 18
export RLD_SHARED_RECEIPTS="$s/shared"
mkdir -m 700 "$RLD_SHARED_RECEIPTS"
export RLD_SAMPLE_PROVER="$(command -v rld-prover)"
cargo test --locked -p rld-node --lib recheck_public_mint_receipt -- --ignored --nocapture
```

## 运行 V5

在 Linux 上使用仓库锁定的 Rust 工具链、Python 3.12 和同时支持 ML-DSA-65 证书和 X25519MLKEM768 的 OpenSSL 3.5 或更高版本。自动检查在临时目录生成测试密钥并启动回环网络，结束时关闭进程、清理临时账本。它不挖矿、不转账。已有匹配的二进制时可加 `--bin-dir /absolute/path/to/bin` 跳过编译。

```bash
python3 -m pip install --only-binary=:all: -r tools/v5/requirements.txt
python3 -I -B tools/v5/runtime/smoke.py --validators 4
```

要保留独立的测试构建并运行协议测试，可用下面的命令。构建器先校验基线文件和两份依赖锁。源代码或依赖发生不兼容变化时会停止，须复核后更新构建器。

```bash
set -eu
base="$(mktemp -d)"
python3 -I -B tools/v5/runtime/stage.py "$base/replay"
(
  cd "$base/replay"
  cargo build --release --locked -p rld --bin rld --example settlement
  cargo test --release --locked -p rld-protocol --lib pq::tests
  cargo test --release --locked -p rld --bin rld builder::tests::v5_
)
python3 -I -B tools/v5/runtime/smoke.py --bin-dir "$base/replay/target/release"
```

### 早期同机通信检查

以下为旧短程运行数据。新版分段网络的受控重启和新鲜签名公告见[分段运行记录](../evidence/v5-segmented.json)。

四名验证人与一个观察者在高度 0 返回同一检查点。首次状态采样时，三个节点记录过向同一个副本发起连接失败。该字段保留上一次错误。另一次独立启动中，[通信复验](check_contact.py)逐个检查了五个节点的 ML-DSA-65 握手消息签名和全部十二个有向验证人身份绑定。此项检查不证明五个节点具有独立运营方，也不代替对非空区块的共识验收。

在四验证人环境从零余额启动六线程 CPU 工作量测试，保留原始难度，300 秒内没有收到首笔发行的确认，测试停在高度 0。未提交后续付款。合成余额的两笔转账不能代替从实际发行到转账结算的全流程验收。

### 验证边界

- V5 的钱包、发行授权、域准入、验证人投票和节点消息使用 `libcrux-ml-dsa 0.0.13`。签名封装为 2 字节版本和套件、1,952 字节公钥及 3,309 字节签名。承诺绑定算法和完整公钥，签名上下文固定，禁用 Ed25519 回退。准入检查每个身份及两个池的承诺非零、全局唯一、根一致。未使用的承诺并不能证明持有私钥，使用时必须提交匹配的公钥和有效签名。
- Rust 节点和 CLI 要求 TLS 1.3、X25519MLKEM768、证书链、主机名和固定证书摘要。V5 回环证书和 TLS 身份认证均要求 ML-DSA-65，明确拒绝仅支持 RSA 签名或传统密钥交换的对端。只读采集辅助服务仅在本机回环地址运行。这些测试只覆盖指定的通信与授权流程。历史账本及整个证明系统仍须独立审查。
- 每个本地转账的同一所有者策略只验证一次，按策略排序，拒绝缺失、重复和多余授权。重放进程仅保留最近一条已验证历史。完整货币、创世和全部既有步骤逐项一致时才复用先前状态，每次重新读取并核对库存，进程重启后从头验证。
- 回环重放工具支持 1 或 4 名验证人。短程配置最多 16 个高度。启用 `--long-run` 后每段 16 个高度，总上限 65,536，每批最多 24 KiB，每段最多 1 MiB。只允许本地发行与本地转账。跨域控制器的测试覆盖签名和法定票数，未接通跨域结算。只有独立压缩证明配置使用经双重编译复核的真实程序标识。
- 两笔连续转账测试使用合成的发行后状态，并实际运行构造器、签名和状态转换。另有原生与控制器的三票通过、两票拒绝测试。生产切换仍需完成两个证明程序的端到端实证、历史迁移、长期证书管理、全流程成本测量和独立审查。详见[主网上线条件](../../../docs/roadmap/PQ_MAINNET_GATES.zh-CN.md)。
