# 本地 PQ 授权多输入：实际预算问题、修复与复验

2026-12-22。单进程、无价值 RLD 研究状态机，以及隔离 RISC Zero guest **execute-only**。不构成证明、外部付款、A01、A02 或生产主网结果。

## 冻结复现

上一 [已验证 guest](GUEST-EXECUTION.zh-CN.md) 的 SHA-256 `23d619ff34c9959247ce75d0b02c76a728ae25163946706ed47a4676b1d4163a` 可在 15M cycles 内处理原两笔测试。但一个完整 2-of-3 owner 将自己四张独立 UTXO 各 100 单位一起支付时，宿主按相同原验证规则接受；guest 以同一两个签名输入运行后触发 `Session limit exceeded: 15000000 >= 15000000`，无 journal。输入 `81705b4576fd1babd01598a89be6690e0c092455a8211300230f57ada506422e`、宿主预期 journal `b430023e7863fb82d81f2ca1cd3624f55bd3f2d1e546bfdf1885159ad5eb7cd0`。旧路径按每个输入重复验证相同完整授权；前置签名组预算并没有反映这部分重复工作。

## 最小修复

新增研究准备参数 `--dedup-owner-verification`。仅在临时复制的单笔 `LocalTransfer` 实际输入关系中，以**完整 Owner 等值**（含阈值及有序 key 列表）缓存已全部成功的校验；不以调用者声明的签名、key 或 owner ID 替代。缓存只在一个操作的输入验证范围内存在，操作、货币、域、配置、状态根、前驱、序号规则均不改变，没有跨操作或跨角色复用。首次遇到每种所有者仍执行完整 ML-DSA-65 签名和提交检查，任何失败不入缓存；重复输入、额外或缺失的授权、授权签名总量和顺序、各 UTXO 的覆盖关系、费用、所有权和守恒仍在原位置检查。默认不选择该参数仍可复现旧研究 guest；生产宿主/guest 锁、共识、白皮书与正式代码未动。

## 结果

宿主原 6 项加 2 项新状态转换断言，实际 **8/8**，所有已冻结和新夹具的输入、宿主 journal SHA-256 与修改前逐件相同。官方 `r0vm 3.0.6` 运行新客体，在**原 15M cycles**限额下实际 **12/12** 输出逐件与宿主预期字节相同；包括原六项回归，以及：

| 新用例 | 实际用户 cycles | 结果 |
|---|---:|---|
| 同一 2-of-3 账户的四个输入 | 10,791,457 | 全部四个旧 UTXO 被消耗，支付 397，原三笔费用合计 3；journal 匹配 |
| 两个不相同的 1-of-1 账户 | 10,704,001 | 各自授权，journal 匹配 |
| 重复输入 | 518,612 | 明确拒绝 |
| 缺少第二所有者 | 434,489 | 明确拒绝 |
| 把第一所有者的签名放进第二所有者授权 | 5,493,896 | 明确拒绝 |
| 沿用同一组签名却修改操作 | 5,453,494 | 明确拒绝 |

所有负例按相同明确拒绝标记完成，不用崩溃或超时顶替。这里没有得到旧四输入运行的总 cycles，旧结果只确定超过或达到 15M 上限。也没有测遍所有组合或实际业务流量，不能泛称全链性能已经达标。

新客体 ELF SHA-256 `ff005e6ae06024a0e3d94b5b071445a66a0b3f8ae306010b625d07a7ac0f0bd1`。经锁定 SDK 和官方 CLI 双入口重算，同一新研究 Image ID 为 `c9debcdfe8f129463748c4af6ac2eb3d4a8e0f3afcfbaa6d23c741bc58ed5b1a`；组合程序 SHA-256 `8985d96692eaa7f7bd1f81f4ce62589c725c47d29e5583b3dfa44652d426fd1d`。它不替代已经固定的旧研究证明计划 Image ID（也不替代生产镜像）。两次旧版真实 succinct 在共享内存保留线上停止且无收据；本轮**没有**重试真实证明。完整数据：[逐例证据](owner-verification-results.json) · [脱敏原始输出](owner-verification-transcript.log)。

用 `prepare.py --lock-profile guest --accelerate-sha256 --dedup-owner-verification --destination TEMP_GUEST` 构建本次可选研究副本；生成新夹具可在宿主临时副本以 `RLD_PQ_MULTIPLICITY_OUTPUT=夹具目录 cargo test --locked -p rld-protocol --lib pq_transfer::tests::multiplicity` 运行。固定官方工具、现有研究锁及验收上限不变。
