# V5 跨域控制器的离线核验

此实验只读。接收方可在离线环境中核验释放或撤销凭证。核验不依赖网络往返和本地时间。传输延迟本身不能触发撤销。结果无权改变账本余额，也不能用于兑付或退款。

## 信任边界

调用方须从独立核实的本地历史取得可信策略，其中包含货币、源域、目的域、源配置、已最终确认的源检查点、控制器 ID 和预期决定。禁止把发送方附带的策略作为信任来源。示例密钥种子公开，示例策略和检查点只供测试。

- `audit` 接受源回执为空的检查点核验包。它核对可信策略、源检查点的最终法定人数证书、控制器（`controllers`）和委托记录（`coupon_uses`）的两条 Merkle 路径、委托密钥、终态及控制器的最终法定人数证书。释放还须匹配承诺的材料和保障范围，撤销须通过撤销策略的签名核验。
- `history` 要求单独的包类型和非空源回执，继续执行原协议的源历史验证。验证失败会直接报错。当前分段重放只支持铸币和本地转账，不能验证完整的控制器创建历史，因此以下示例应被 `history` 拒绝。
- `statement` 是可供去重的观察摘要。凭证重复到达时可重复核验。实际兑付还需要目的域的持久防重放状态和独立的账本准入规则。
- 每份投票签名携带 2 字节标头、1,952 字节公钥和 3,309 字节 ML-DSA-65 签名。释放容量测试按全体投票和最大视图编号计算。这里没有递归压缩，也没有测量完整证明降本比例。

## 复现实验

在仓库根目录运行。新目录必须位于仓库外。构建过程为此实验单独绑定源码及研究货币配置。

```sh
set -eu
tmp=$(mktemp -d)
python3 -I -B tools/v5/native/stage.py "$tmp/lab" --settlement
cd "$tmp/lab"
cargo test --release --locked -p rld-protocol --example controller_audit
cargo build --release --locked -p rld-protocol --example controller_audit
a=target/release/examples/controller_audit
"$a" fixture "$tmp/demo"
for action in release cancel
do
    "$a" audit "$tmp/demo/$action.policy" "$tmp/demo/$action.cbor"
    if "$a" history "$tmp/demo/$action.policy" "$tmp/demo/$action.cbor"
    then
        exit 1
    fi
done
```

示例构造独立的释放和撤销场景，各由四个验证者中的三个使用 ML-DSA-65 签名。示例中的源状态根和密钥路径是合成数据，没有对应的真实资金或源账本历史。成功的 `audit` 输出会标明 `ledger_authority=false` 和 `source_replayed=false`。
