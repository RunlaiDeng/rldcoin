# V5 单一保障范围内的连续支付证明

`RLD-V5-FLOW-1` 是研究用金额子证明。账本仍须完整验证公钥库存、创世记录、工作量、支付授权、每个检查点的法定票数和状态执行。该子证明不授予记账或跨域兑付权限。

## 证明范围

每个叶子对应一个检查点和一项操作。支付只消费一笔单一 cover 的输入，产生收款输出、可选找零和服务、工作作者、归档三项费用。下一步必须消费上一步的第一个输出。链首还允许一次 Mint。电路执行以下检查。

- 每笔金额按大端 4 个 32 位字拆分。逐字处理支付进位、费用下限比较和高位溢出。输入加发行量必须等于收款额、找零及三笔费用之和。
- Mint 限制根编号小于 4,096 和槽编号小于 1,000,000。每次发行恰好 10²⁴ 个原子，禁止额外输入、找零和费用。本地累计发行量必须等于整数次奖励，总量不超过 4,096,000,000 次奖励。工作有效性和槽位是否已占用由宿主检查。
- 父电路固定两份子证明的验证参数，验证两份证明，检查长度和边界摘要一致。边界涵盖货币、域、配置、cover、费用下限、序号、检查点、状态根、输出标识、金额及本地累计发行量。根摘要还承诺每步的全部字段。
- 第三方验证器使用本地构建的验证参数和独立计算的预期声明。证明文件大小上限为 1 MiB。不得将提供方随证明附带的声明或验证参数直接当作信任来源。

电路使用仓库锁定的 qp-plonky2 及其验证库 2.0.0。ML-DSA-65 签名、SHA-256 标识和状态根由宿主执行检查。此处没有全系统抗量子安全、零知识性或完整证明降本 80% 的结论。

## 复验

在仓库根目录执行。临时目录中保留测试产物，源仓库和已绑定的账本文件不变。

```bash
set -euo pipefail
umask 077
d=$(mktemp -d)
src=tools/v5/transitions
export RAYON_NUM_THREADS=4
python3 -I -B "$src/install.py" --circuits "$d/flows"
(cd "$d/flows" && cargo build --release --locked --workspace &&
  cargo test --release --locked -p rld-inventory --lib flow::tests -- --test-threads=1)
bin="$d/flows/target/release"
python3 -I -B "$src/smoke.py" "$bin" "$d/arithmetic"
python3 -I -B tools/v5/native/stage.py "$d/host"
python3 -I -B "$src/install.py" "$d/host"
python3 -I -B "$src/install_export.py" "$d/host"
(cd "$d/host" &&
  cargo build --release --locked -p rld-protocol --example flow_export &&
  RLD_V5_FLOW_OUT="$d/payments.trace" cargo test --release --locked -p rld --bin rld builder::tests::v5_flow_export &&
  cargo test --release --locked -p rld --bin rld builder::tests::v5_segmented_payments_replay_across_two_boundaries)
python3 -I -B "$src/smoke.py" "$bin" "$d/payments" --native "$d/payments.trace"
```

四步算术样本使用模拟的最后一次 Mint 和三笔支付。两步支付样本从合成的 100 原子输入出发，使用真实 ML-DSA-65 授权。33 步样本使用相同性质的合成起点，包含真实的逐步签名、提交投票及规范 CBOR 分段记录。测试覆盖跨分段提取最后 16 步、错误的预期标识、损坏的签名、归档缺失及篡改。完整账本验证必须拒绝这个合成创世记录。仓库未提供含有效挖矿结果的 V5 实际历史，该路径仍需实链样本验证。

## 从已认证历史计算第三方声明

继续使用上面的环境。单独从本地可信配置和已确定的检查点取得四个标识，使用规范 CBOR 的 `Certified` 和 `NativeInput::Admission` 文件。库存文件旁应有 `v5-segments` 目录，存放按摘要命名的历史分段。选择最后 2、4、8 或 16 步，允许跨分段。

```bash
n=2
RLD_PUBLIC_INVENTORY="$inventory" "$d/host/target/release/examples/flow_export" \
  "$cert" "$currency" "$home" "$config" "$tip" "$n" "$d/expected.trace"
"$bin/rld-flow" key "$n" "$d/key"
"$bin/rld-flow" claim "$d/expected.trace" "$d/expected.claim"
"$bin/rld-flow" prove "$d/expected.trace" "$d/seal"
"$bin/rld-flow-check" "$d/key" "$d/expected.claim" "$d/seal"
```

`flow_export` 在导出前强制执行原生验证，并从创世重建状态，再次检查归档摘要、签名和每一步执行结果。它不会读取发送方提供的初始状态。此过程需要完整历史，成本应单独计入。`claim` 只计算承诺，不验证输入来源。`prove` 可以由另一进程执行。最终的 `rld-flow-check` 仅需验证参数、声明和根证明。

## 线格式

追踪文件以 ASCII 标签 `RLD-V5-FLOW-1` 开头，随后为 2 的整数次幂条 564 字节记录，从 2 条起。序号范围为 1 至 65,536。下表各字段按顺序连接，整数均为无符号大端。每个叶子用固定长度记录组成摘要输入。

| 每步字段 | 顺序 |
| --- | --- |
| 11 个 32 字节标识 | 货币、域、配置、cover、前一检查点、当前检查点、执行前状态根、执行后状态根、输入、收款输出、批次 |
| 5 个 u32 | 检查点序号、Mint 标志、根编号、槽编号、执行前累计奖励次数 |
| 12 个 u128 | 执行前累计发行量、执行后累计发行量、输入金额、收款额、找零、三项费用、三项最低费用、本次发行量 |

费用顺序始终为服务、工作作者、归档。Mint 的输入标识、输入金额、找零和三项费用为零。支付的根编号、槽编号和本次发行量为零。预期声明使用相同的 ASCII 标签，随后是 13 个大端 u64，依次为步数及各含 4 个域元素的起点、终点、全链摘要。
