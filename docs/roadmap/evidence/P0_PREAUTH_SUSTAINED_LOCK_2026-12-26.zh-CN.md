# 预授权夹具：持续写锁下的暂停与恢复

基线 `b1aecf2b5760f29482e41493092bd5f35a6db927`。此独立验收在原有 [SQLite 并发及冷重开夹具](P0_PREAUTH_DURABILITY_2026-12-22.zh-CN.md) 之上测试一项不同边界：写锁持续存在，直至独立兑付进程等到 SQLite 的既定锁等待超时，而不是两个健康写事务之间的短暂等待。原执行器不改。

## 复跑

在仓库根目录使用 Python 标准库，无需联网：

```sh
python3 -B tools/interstellar-research/preauthorization_durable_fixture.py
python3 -B tools/interstellar-research/preauthorization_busy_boundary.py
python3 -B -OO tools/interstellar-research/preauthorization_busy_boundary.py
```

Python 3.12.16 / SQLite 3.55.0 实测：原有 7/7；新增用例普通模式 1/1（6.742 秒）、`-OO` 1/1（6.865 秒）。耗时不是支付时延指标。

1. 持锁连接保持 `BEGIN IMMEDIATE` 不提交。独立状态进程仍读到原已提交快照；独立兑付进程实际等待后返回技术暂停（退出码 4），随后快照仍完全一致。
2. 释放锁后重新兑付，100 个合成 RLD 的本金余 40，商户余额 60；独立费用储备由 4 降为 3 个合成原子，已收费用 1。另一订单保持开放。
3. 再通过独立进程提交同一订单，返回已支付，快照逐项不变。

仅使用同机临时数据库、测试工人进程与合成金额，没有密钥、真实资金或网络。不验证掉电、旧快照恢复、物理磁盘满、鉴权、验证节点、跨域兑付、AI 代理或任何正式 C03/C04/C06、A01 或主网门槛。
