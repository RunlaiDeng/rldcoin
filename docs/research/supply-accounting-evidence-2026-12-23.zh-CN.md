# RLD 发行供给规则与跨域模型证据：只读核查（2026-12-23）

基线 [main 1802c999006a538c942e128f78a65510277daf9a](https://github.com/RunlaiDeng/rldcoin/commit/1802c999006a538c942e128f78a65510277daf9a)。本页只核对公开源码、已执行测试记录和精确整数算术，不运行交易、签名、证明、挖矿或节点，不改变冻结规则、主网或正式验收状态。未发现白皮书与以下常量存在冲突；也没有建立实际全球发行守恒或经济可行性。

## 1. 白皮书版本与发行上限

当前 [白皮书](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/spec/WHITEPAPER.md#L36-L88) 的原始 Git blob 为 `c638015f5993a38c46053c974b56a93341bcf647`；对同一已核对 blob 的文件测得 83,163 B、SHA-256 `30ad8bfeca1a5da98ebd92f5f1acda56348f6d9686508d3da6180c873d4487e8`，匹配 Rust [PAPER_SHA256](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/lib.rs#L9-L18) 和 [2026-10-20 已授权修订记录](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/spec/WHITEPAPER_RELEASE_2026-10-20_PREFIX.json)。10-19 版本是明确记录的前版，不是当前白皮书摘要不一致。没有在此核查官网部署。

以最小原子单位直接相乘，不使用浮点近似：

```text
1 RLD = 1000000000000000000000000 原子
4096 × 1000000 = 4096000000 个唯一槽位
每槽固定奖励 = 5126953125000000000000 原子 = 0.005126953125 RLD
4096000000 × 5126953125000000000000
  = 21000000000000000000000000000000 原子
  = 21000000 RLD
```

源码 [Genesis](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/state.rs#L247-L320) 初始化价值输出为空，minted/retired 均为零，仅 bootstrap 域得到初始槽位；[Mint](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/state.rs#L890-L943) 检查本域活动 frontier、同一根/槽是否已经消费以及工作授权，发放固定奖励并前移 cursor；[Amount::add](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/codec.rs#L95-L112) 明确限制原子整数和上限。[槽位划转](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/state.rs#L1634-L1681)、[安装](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/state.rs#L1911-L1946)、[退休](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/state.rs#L1463-L1480) 不通过上述 Mint 发放新奖励。槽位划转、退休或资金失联不能视为发行授权。

发行由验证通过的槽位完成推进，而非时间、区块高度或固定日程。[work.rs](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/work.rs#L37-L65) 的固定 Argon2id 工作阈值，在均匀输出假设下每次 Mint 尝试成功概率为 1/65,536；此算式不能确定真实发行速度、耗尽日期、设备收益或算力公平。未运行工作或测量经济参数。

## 2. 不将 Mint 事实缓存当作真实全网发行统计

本域 `mints` 表不只记录本域自己发行的事件。[add_fees / remember_mint](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/state.rs#L792-L828) 可以保存引用既往 Mint 的费率受益人事实；[跨域导入](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/state.rs#L2001-L2011) 也可以保存此类事实，而这些缓存路径没有增加本域 minted 累计值。因此：

- 不能将单个或所有域的 `mints` 表长度乘以每槽奖励当作全网实际新发行量，也不能把事实缓存当作正在进行的挖矿。
- 正式全网核账应在同一币种身份及一致因果边界上使用真实、独立核实的原生 Mint 事件，按全局根/槽去重，同时核查仍活动、托管、在途、已消费和退休部分。这是未来验收的统计口径，不是本次已完成的实时核账。
- 发行上限的精确算式与本域拒绝重复槽位是不同层面的证据，不能替代多域真实槽位迁移和独立认证。此区别**不是协议漏洞声明**。

## 3. 已执行模型及其范围

[B07 源码](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/tools/interstellar-research/partition_accounting_model.rs#L229-L265) 每个场景只有 24 个合成金额 lot，其中 23 个可操作 lot 总值 **253 RLD + 1 原子**；其余 **20,999,747 RLD − 1 原子** 从头到尾是未动用额度储备。模型将整个合成 lot 在额度与发行两本账之间转移，甚至有一原子 lot 的模拟发行（见 [固定轨迹检查](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/tools/interstellar-research/partition_accounting_model.rs#L782-L799)）。这与真实固定 Mint 奖励不同，是有意安排的整数守恒边界，而非真实工作/发行槽位模拟。

[12-22 实跑日志](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/docs/roadmap/evidence/P0_VOYAGE_REVIEW_REVISION_2026-12-22.log) 记有固定种子 12 场景、180,636 步、19,629 次明确再投递、161 次合成 issuance 应用；保留旧复核重放红测失败和随后分区/B07+E04 3 项全通、钱包读模型 7 项全通的记录。这是实际离线模型执行而非仅有源码，但不是 4.096 十亿真实槽位、真实矿工、网络或端到端支付测试。

另有已执行的 [代理周期模型 12/12](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/docs/roadmap/evidence/P0_AGENT_PERIOD_REPLAY_2026-12-22.zh-CN.md)、[预授权 SQLite 两进程/重开夹具 7/7](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/docs/roadmap/evidence/P0_PREAUTH_DURABILITY_2026-12-22.zh-CN.md)、[发行玩具夹具 4/4](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/docs/roadmap/evidence/PQ_AND_MINING_OFFLINE_2026-12-22.zh-CN.md)。这些相互独立的模型/夹具及其回归不合并为同一真实支付或发行流程，重跑不增加独立正式验收数量。原 B07 实机对照、真实 A03/A09、C06 的可再支付性能、主网及独立经济审核仍未取得通过证据。

本报告只新增精确静态核算及证据口径说明。没有重新执行上述测试，也不改变 A01 不合格、原 40 项验收以及现有发布和部署状态。
