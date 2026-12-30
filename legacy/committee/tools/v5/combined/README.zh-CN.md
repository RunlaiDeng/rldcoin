# 2,048 项分片与支付的联合根

`RLD-V5-BRIDGE-2048-1` 使用独立的父电路标签和两个固定的 2,048 项分片验证密钥。排序子证明的预期声明沿用原有 `ORDER-2` 的 512 项分块布局。只有证明的实现与密钥发生变化，接收端可以继续用同一份原始库存计算预期声明。金额子电路保持 `FLOW-1`，父电路仍校验两个子证明，并对最后一个支付检查点中的货币、域及配置执行规范准入日志的 SHA-256 约束。验证失败时直接报错，不会转用 512 项分片密钥。

## 复验

从仓库根目录构建。下面的 `optimized_seal` 是同一份四验证者公开库存产生的 2,048 项分片排序证明路径。程序还会独立重建两份子密钥和父密钥，核对旧版排序证明不能混用、异域流水不能合并，并检查异常声明及证明的拒绝行为。

```bash
set -euo pipefail
umask 077
d=$(mktemp -d)
export RAYON_NUM_THREADS=4 CARGO_PROFILE_RELEASE_LTO=false
python3 -I -B tools/v5/combined/stage.py "$d/combined"
python3 -I -B tools/v5/combined/test_combined.py -v
(cd "$d/combined" && cargo +1.98.0 build --release --locked --workspace)
bin="$d/combined/target/release"
python3 -I -B tools/v5/combined/smoke.py "$bin" "$d/demo" --validators 4 --order-proof "$optimized_seal"
(cd "$d/demo" && "$bin/rld-combined-check" vk claim proof)
```

`smoke.py` 只做电路实验，支付记录是与库存描述符一致的四步合成算术轨迹。联合证明不验证完整账本历史。

## 账本重放

按[联合根的签名历史说明](../bridge/README.zh-CN.md)准备同一重放配置的宿主工具、原始准入库存、签名检查点和分段归档。将其中的 `bridge/history.py` 换成 `combined/verify.py`，将 `--bin-dir` 指向本页的构建产物。命令行参数保持一致。默认冷启动出证只调用 `rld-shards prove 2048 0` 来生成排序子证明。预先提供的子证明也需要通过联合验证，不能把重用的耗时计为完整出证成本。每次验收都重放原始签名历史。此路径只读，不提供记账权限或全系统抗量子认证。
