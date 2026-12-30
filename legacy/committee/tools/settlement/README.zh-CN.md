# V5 同域挖矿到账和两笔付款的双端复核

目标是在无价值隔离域复核三个连续的已提交检查点。A 获得一次 Mint 奖励，再用这一笔输出向 B 付款。B 必须花掉第一笔的同一输出向 C 付款。验证器仅接受 `research`，不创建钱包或发起交易。没有真实准入回执、有效工作、共识证书以及各高度的执行回执时，不能取得成功报告。

本地研究域每次通过认证的 Mint 产生 1 RLD，等于 10²⁴ 个原子单位。测试脚本默认从 A 向 B 转 0.6 RLD，再由 B 向 C 转 0.4 RLD。每笔另付三项费用并核对剩余输出。金额均按原子单位的十进制整数串写入计划。

## 采集前的隔离试验

1. 按[隔离实验网说明](../research-vm/README.zh-CN.md)创建全新的四验证人研究域，使用完整公开库存和单独的观察节点。保留货币 ID、域 ID 和高度 0 的创世检查点。全程使用当前启动会话中的固定证书 HTTPS 端点。
2. 使用实验网的 `payments.py` 完成一次公开工作。保留 A 的原始提交 ID。高度 1 的执行回执就绪后，脚本用 `rld wallet remote-balance` 核对奖励的所有人、金额、接收范围和输出 ID。三个高度各执行一个操作。
3. 脚本通过 `rld wallet remote-draft` 构造同域付款，使用 `rld wallet sign` 和 `rld node submit` 依次处理 A→B 和 B→C。每次都等当前执行回执可用，核对收款输出后再进入下一步。两笔均使用原始 Mint 的工作者分成、同一组费用和同一接收范围。
4. 测试期间在采集目录之外自行保留 `plan.json`。用签名者和接收者的已核实记录填写下列字段。每个 ID 都是 64 位小写十六进制字符串，金额按原子单位使用十进制正整数字符串。不要填写私钥、钱包文件、密码、域名、主网配置或付款人的个人资料。

| 字段 | 内容 |
| --- | --- |
| `currency`、`domain`、`genesis` | 三个独立保留的 ID |
| `parties` | 按 A、B、C 顺序排列的单签公钥标识数组 |
| `operations` | 按 Mint、A→B、B→C 顺序排列的操作 ID 数组 |
| `outputs` | 按奖励、首笔收款、第二笔收款顺序排列的主输出 ID 数组，各自在操作内的下标为 0 |
| `payments` | 两笔本金数组，首笔必须足够支付第二笔及其全部费用 |
| `fees` | 每笔的服务费、历史工作者分成、锁定归档费数组，按此顺序填写 |

## 采集和验证

`payments.py` 在高度 3 自动执行采集和复验。若要独立复测，请保持实验网运行，从仓库根目录使用实验网说明中的 `PY` 和 `WORK`。采集程序从私有工作目录读取当前的 `endpoints.json`，核对研究网络、源码摘要、创世 ID、端点和证书摘要。验证器需要与签名创世绑定的完整库存 `admission.cbor`，会重新计算库存根并从头核验签名历史。

```sh
PLAN="$WORK/payments/plan.json"
OUT="$WORK/payments/independent-capture"
"$PY" -I -B tools/settlement/capture.py --work "$WORK" --plan "$PLAN" --output "$OUT"
RLD_PUBLIC_INVENTORY="$WORK/admission.cbor" cargo run --locked --release -p rld --example settlement -- --plan "$PLAN" --capture "$OUT"
```

采集程序仅向验证人和观察节点的原生回环 HTTPS 接口发送 GET。每次读取都会核对 TLS 1.3、X25519MLKEM768、ML-DSA-65 和证书固定值。它保存创世材料、三个区块和三份到账、两份已消费输出缺席证明，并记录端点报告的日志头。任何缺失或超限会中止采集。已存在的目录不会被覆盖。保留失败目录，在新的目录重新采集。`COLLECTED` 仅说明采集流程结束。

Rust 验证器检查保留计划与采集副本逐字节一致，逐端建立临时、无签名者的观察节点。原生节点检查准入、工作、提交投票和账本转换。验证器核对执行回执、输出成员证明和缺席证明、付款人找零、三种费用、一次性发行以及两端相同的三个检查点。每个区块都会重送一次，再关闭节点并从磁盘重新打开。只有完整通过后才输出 JSON。重复保管同一份日志、两个接口声称不同的日志头，均不能证明独立运营。程序不验证实体运营者独立性，也不测量吞吐量、断网恢复或主网资格。

## 离线回归

```sh
"$PY" -B -m unittest discover -s tools/settlement -v
cargo test --locked -p rld --example settlement
```

Python 回归使用内存应答和本地回环 HTTPS 模拟服务，Rust 常规测试使用合成起始余额。真实隔离域的两端材料和现场证据需另行保管，不能将回归结果登记成主网放行。
