# V5 控制器历史核验实验

这是单独构建的只读研究验证器，采用独立的 `rld-v5-ml-dsa-65-controller-replay-1` 配置。它只接受完整规范 CBOR 历史、独立提供的两个域的公开密钥库存，以及验证人事先确认的货币、源检查点、控制器 ID 和预期结果。只运行下面的验证程序不会更新账本或接收资产。

## 验证范围

每个检查点只允许一条操作。源域从签名创世开始，第 1 步执行真实 Mint，第 2 和第 3 步各锁定一份服务资金。目的域从自己的签名创世开始，第 1 步通过 `CreateFamily` 验证同一个源域第 3 步检查点的两份服务成员证明。源域第 4 步通过 `PreparePayment` 验证这份目的域预留，锁定付款并创建控制器。预留中的资金检查点须与付款的直接前序检查点相同。

可选的源域第 5 步只接受一种结果。

- `ObserveExport` 重新执行完整控制器见证，验证释放材料和最终法定人数签名，在源域记录释放决定。目的域入账不在本实验范围内。
- `RedeemCancel` 验证创建检查点、委托、终态、最终法定人数签名和撤销授权，按签名条款计算退回金额和费用，并记录已兑付状态。网络延迟不会自动触发撤销。

每一次嵌套验证都从签名创世重新开始，只允许引用上述顺序中更早的步骤。执行时不持有上一段历史的缓存锁。没有快照入口、合成余额入口、短证明回退或旧配置兼容路径。原有大小限制仍然生效，大于限制的导出会被拒绝。

## 构建与测试

在仓库根目录运行以下命令，临时目录应位于仓库之外。

```sh
set -eu
tmp=$(mktemp -d)
python3 -I -B tools/v5/controller_replay/stage.py "$tmp/lab"
cd "$tmp/lab"
export RUST_MIN_STACK=16777216
export RLD_PUBLIC_INVENTORY="$tmp/test-source.cbor"
export RLD_DESTINATION_INVENTORY="$tmp/test-destination.cbor"
cargo test --release --locked -p rld-protocol --lib controller_replay
cargo build --release --locked -p rld-protocol --example verify_controller_history
```

测试使用公开种子为实际使用的密钥生成 ML-DSA-65 签名，未使用的库存位置是合成承诺。两个域均执行原协议的签名创世和完整库存检查。测试从合成的铸币后输入出发，分别验证服务资金锁定、预留和创建的内部状态变化、撤销退款及终态互斥。测试还要求公开核验路径拒绝缺少真实 Mint 的历史。它没有挖矿，也没有产出一份通过完整历史验证的跨域付款样本。

## 第三方核验

使用审查后本地构建的程序。将两个库存路径换成独立取得的公开库存，并事先确认三个标识和预期结果。不要用付款方随包附带的值作为信任依据。最后两个文件分别为 `Currency` 和 `Certified` 的规范 CBOR 编码。`expected` 可以取 `prepare`、`release` 或 `cancel`。

```sh
export RLD_PUBLIC_INVENTORY="$source_inventory"
export RLD_DESTINATION_INVENTORY="$destination_inventory"
target/release/examples/verify_controller_history \
  "$currency_id" "$checkpoint_id" "$controller_id" "$expected" \
  "$currency_cbor" "$certified_cbor"
```

成功只表示指定研究配置中的源域历史及所需的目的域预留已经核验。本实验没有生成递归压缩证明，也未计量完整证明的成本。
