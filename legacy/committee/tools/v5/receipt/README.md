# 同一笔跨域付款的双账本复核

完整正向样本与复验命令见 [双域结算实测](../V5-SETTLEMENT.zh-CN.md)。这里的单元测试继续覆盖无效历史的拒绝行为。

`verify_pair` 读取两份分别取得的签名历史。源域提交第 5 个检查点的完整导出历史，目的域提交第 2 个检查点的完整入账历史。两个域使用原有 `rld-v5-ml-dsa-65-import-replay-1` 研究配置。核验工具只加入 Cargo 示例目录，保留原有 36 个源码绑定。

## 复核内容

1. 按本地策略核对货币、源域和目的域创世、验证者配置、源域导出、目的域预留、入账检查点与付款条款。每个检查点均须接续前序且具有有效的 ML-DSA-65 提交签名。
2. 目的域创建预留的两份服务资金证明须与源域前 3 个签名步骤相符。源域第 4 步引用的预留须与目的域第 1 步相符。最终导入引用的创建历史须与源域前 4 步相符。核验会比较完整签名及其排列，使用不同签名子集的另一份证书也会被拒绝。
3. 从源域历史重新生成导入载荷，与目的域执行的载荷逐项比对。通过原有的两个域验证入口后，从签名创世再次执行交易，核对每步的输入与输出状态根。
4. 仅接受这条固定路径中的一次实际铸币。核对工作量对应的铸币记录、槽位、作者与奖励，核对控制器释放、目的域唯一入账、对应凭据关闭且源域没有退款。逐笔确认收款和服务费输出属于约定接收人，金额、保障范围与票据一致。
5. 复核源域未花费余额、服务锁定余额、目的域净入账三者之和等于源域实际发行量。已释放的历史托管记录不重复计入余额。目的域本地发行量须为零。

工具不写账本，不授权付款，不使用缓存结论或简短证明代替历史。它需要完整的公开库存和两个域的完整历史。重复执行用于独立复核，成本不能作为压缩证明成本。

## 构建与测试

在仓库根目录运行，临时目录不得位于仓库内。测试会在新的临时目录写入两套公开的测试库存。

```bash
set -euo pipefail
umask 077
tmp=$(mktemp -d)
python3 -I -B tools/v5/receipt/stage.py "$tmp/lab"
cd "$tmp/lab"
export RUST_MIN_STACK=16777216
export RLD_PUBLIC_INVENTORY="$tmp/test-source"
export RLD_DESTINATION_INVENTORY="$tmp/test-destination"
cargo +1.98.0 test --release --locked -p rld-protocol --example verify_pair -- --test-threads=1
cargo +1.98.0 build --release --locked -p rld-protocol --example verify_pair
```

测试使用两套真实签名的研究创世和仅用于测试的密钥。测试历史的提交签名有效，但第一步缺少有效铸币。核验器必须拒绝这份历史。测试还覆盖错误签名、错误交易、前序错配、缺失步骤、截取的历史、错误配置和重复字节。该单元测试不生成有效发行记录。

## 复核命令

```bash
export RLD_PUBLIC_INVENTORY="$source_inventory"
export RLD_DESTINATION_INVENTORY="$destination_inventory"
target/release/examples/verify_pair "$local_policy" "$currency_cbor" "$s5_cbor" "$d2_cbor"
```

政策文件由核验者从可信配置与已确认的交易条款独立取得。禁止直接信任传输方提供的政策。下表为本地 JSON 的所有必填字段，其余输入采用规范 CBOR。

| 字段 | 取值 |
| --- | --- |
| `currency`、`destination` | 货币与目的域标识。源域取货币配置中的引导域。 |
| `source_configuration`、`destination_configuration` | 两个域的配置标识 |
| `source_genesis`、`destination_genesis` | 各域的 `genesis_id` |
| `s5`、`d1`、`d2` | 源域最终导出、目的域预留和目的域入账检查点标识 |
| `controller`、`ticket_digest` | 控制器标识与 `Ticket::digest(currency)` |
| `recipient_atoms`、`destination_fee_atoms` | 以原子单位表示的十进制字符串 |

所有标识采用 32 字节十六进制字符串。任一条件不满足，程序以非零状态退出。只有完整验证通过后才输出只读核验结果。
