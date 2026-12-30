# V5 目的域入账历史核验

本实验在控制器历史核验器之上增加目的域的第二步 `Command::Import`，采用独立研究配置 `rld-v5-ml-dsa-65-import-replay-1`。它从两份签名创世和公开库存出发，只读核验给定历史。运行示例不会发送交易、更新本地节点或改变余额。

## 对应关系与验证顺序

1. 源域第 1 至 3 步（S1 至 S3）执行一次真实 Mint 和两次服务资金锁定。目的域第 1 步（D1）从同一个 S3 验证两份资金证明，创建接收预留。
2. 源域第 4 步（S4）核验 D1，创建并锁定付款。源域第 5 步（S5）必须为 `ObserveExport`。撤销终态不能用于入账。
3. 目的域第 2 步（D2）只允许一条入账操作。S4 引用的预留必须与 D2 的直接前序 D1 相同，控制器、付款条款、接收域、材料和委托密钥必须逐项对应。验证器重放完整的 S5 历史，并再次执行控制器释放见证和最终法定人数签名核验，然后执行原协议的目的域入账逻辑。

导入包内已包含 S4 历史，因此只额外携带 S5 的操作随机数、签名检查点头和法定人数证书。打包时重建的 S5 和释放见证必须与原始内容完全一致。重建后仍需验证整段历史。所有嵌套依赖只引用更早的步骤，未引入循环依赖。该格式用于去除重复数据，没有生成递归压缩证明。

## 构建与测试

在仓库根目录运行，使用仓库以外的临时目录。

```sh
set -eu
tmp=$(mktemp -d)
python3 -I -B tools/v5/import_replay/stage.py "$tmp/lab"
cd "$tmp/lab"
export RLD_PUBLIC_INVENTORY="$tmp/test-source.cbor"
export RLD_DESTINATION_INVENTORY="$tmp/test-destination.cbor"
export RUST_MIN_STACK=16777216
cargo test --release --locked -p rld-protocol --lib import_replay -- --test-threads=1
cargo build --release --locked -p rld-protocol --example verify_import_history
```

测试在合成输入上单独检查目的域状态变化，收款人为 86 原子，目的域服务费为 1 原子，重复提交不会产生新输出。冲突决定、已用凭据、错误域、错误预留、改变的材料或源域末步都会被拒绝。公开核验路径必须拒绝缺少真实 Mint 的历史。测试没有挖矿，也没有生成真实的全链路付款样本。

## 打包与独立复验

使用自己核实的公开库存、货币 ID、控制器 ID 和检查点 ID。输入文件采用协议规范 CBOR 编码。打包命令将 `Release` 写到标准输出，供独立的目的域节点构建 `Command::Import`。核验命令需要已经签名的 D2 完整历史。它不代表节点执行或提交入账。

```sh
export RLD_PUBLIC_INVENTORY="$source_inventory"
export RLD_DESTINATION_INVENTORY="$destination_inventory"
a=target/release/examples/verify_import_history
"$a" package "$currency_id" "$s5" "$controller_id" \
  "$currency_cbor" "$source_certified_cbor" > "$tmp/import.cbor"
"$a" verify "$currency_id" "$s5" "$d1" "$d2" "$controller_id" \
  "$currency_cbor" "$destination_certified_cbor"
```
