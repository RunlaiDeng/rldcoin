# V5 排序与支付的联合递归验证

`RLD-V5-BRIDGE-1` 把一份全规模公钥承诺排序证明和一份连续支付金额证明组合成一个可独立复核的递归根。该根只证明两个子关系和它们的共同标识。完整账本核验仍由本地程序重放原始数据。它没有转账、发行、结算或退款权限。

## 联合约束

1. 父电路根据验证者人数和支付步数从本地代码重新构建两个子验证密钥，将其作为常量。验证 `RLD-V5-ORDER-2` 及 `RLD-V5-FLOW-1` 两个子证明，限定起始位置为 0，库存规模为 131,073 或 524,292 条，支付长度为 2、4、8 或 16 步。
2. 电路重新打开最后一个支付检查点的边界摘要，核对付款货币、域、配置、检查点、状态、金额和发行量等边界字段。子证明已逐步约束边界连续性。
3. 父电路按 V5 准入日志的规范 CBOR 编码拼接货币、域和配置，将 154 字节输入按标准 SHA-256 填充为三个分块，执行全部轮次并约束结果等于排序证明的八个上下文字。使用完全相同的标识，才能把两个子关系合并。
4. 公共声明由固定标签和 69 个大端 u64 组成。前 24 项为排序声明，后 13 项为金额声明，最后 32 项为货币、域、配置和最终检查点的 32 位字。接收端使用本地可信参数和独立导出的声明逐项检查。

**仍需原始数据。** 这里的 SHA-256 绑定只编码准入日志中的配置标识。原始密钥池、SHA-256 库存 Merkle 根及逐项归属关系由宿主核对。工作量、交易签名、法定人数、完整状态转移、签名创世和历史分段也须重放。现有电路不提供全系统抗量子安全认证或完整证明降本结论。

## 构建和电路测试

在仓库根目录执行。工作目录必须位于仓库外。验证工具单独链接验证库。不要信任随证明传来的验证密钥和声明。

```bash
set -euo pipefail
umask 077
d=$(mktemp -d)
v=tools/v5
export RAYON_NUM_THREADS=4 CARGO_PROFILE_RELEASE_LTO=false
python3 -I -B "$v/bridge/install.py" "$d/joint"
(cd "$d/joint" && cargo +1.98.0 build --release --locked --workspace)
bin="$d/joint/target/release"
python3 -I -B "$v/bridge/test_policy.py" -v
for validators in 1 4; do
  python3 -I -B "$v/bridge/smoke.py" "$bin" "$d/demo-$validators" --validators "$validators"
  (cd "$d/demo-$validators" && "$bin/rld-bridge-check" vk claim proof)
done
```

电路测试复用仓库内经过验证的全规模排序证明，重新生成与该库存描述符相同的四步合成算术证明。测试另外输入一份可单独验证的异域 16 步金额证明，要求父电路拒绝合并。四步合成算术记录没有真实签名历史，不可用作付款凭证。

## 在真实签名历史上出证和复验

本命令只接受同一隔离重放配置的库存和检查点。审核者先独立取得货币、域、配置、最终检查点、验证者人数和支付步数。输入 `inventory` 为规范 CBOR 原始准入库存，`certificate` 为完整的最终签名检查点。若需要读取先前分段，`archive` 应只包含该历史所需的 `SHA256.cbor` 文件。首次分段可省略 `--archive`。每个文件按摘要检查后复制至一次性私有目录。库存、证书和归档只在同一份快照上重放。

```bash
python3 -I -B "$v/native/stage.py" "$d/host"
python3 -I -B "$v/profile_check.py" "$d/host" replay
python3 -I -B "$v/transitions/install.py" "$d/host"
python3 -I -B "$v/transitions/install_export.py" "$d/host"
cp "$v/adapter/admission_stream.rs" "$d/host/crates/protocol/examples/"
(cd "$d/host" && cargo +1.98.0 build --release --locked -p rld-protocol --example flow_export --example admission_stream)
local_args=(--host "$d/host/target/release/examples" --bin-dir "$bin"
  --currency "$currency_id" --domain "$home_id" --configuration "$configuration_id"
  --tip "$checkpoint_id" --steps "$steps" --validators "$validator_count"
  --inventory "$inventory" --certificate "$certificate" --archive "$archive")
python3 -I -B "$v/bridge/history.py" prove "${local_args[@]}" --out "$d/root.proof"
python3 -I -B "$v/bridge/history.py" verify "${local_args[@]}" --proof "$d/root.proof"
```

`prove` 默认从本地完整检查后导出的库存流和金额轨迹生成子证明。可显式传入匹配这一历史的 `--order-proof` 和 `--flow-proof`，父电路和本地声明仍会核验。复用子证明时的耗时不得计作冷启动完整证明成本。

`verify` 只接收一份联合证明。它从原始库存与签名历史重新导出两份子声明，根据本地代码重新编译父密钥，检查已固定的子密钥摘要，并调用独立验证器。可额外使用 `--root-key-sha256` 固定审核者独立生成的父密钥摘要。任何检查失败都会中止，不会转用另一套证明或接受合成初始状态。

目前仓库没有可公开复验的、具备有效铸币工作量和完整签名创世的正向付款历史，因此完整入口的正向验证仍待补齐。
