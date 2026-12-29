# Rldcoin V5 准入成本基准

## 证据范围

[升级前主分支 045a4993](https://github.com/RunlaiDeng/rldcoin/blob/045a499373ceaf45a0d65bb5bf21623a657cd76f/spec/EXECUTABLE_PROFILE.json) 仍属 V4。以下两组均为研究配置。每次准备单验证人、两池各 65,536 个 Ed25519 公钥的完整准入见证。程序和币种描述符绑定，跨版本重新准备一次性域。同一硬件、相同规模和准入要求，两份见证的摘要不同，不能将差异单独归因于 SDK。

| 研究组 | 复现依据 |
| --- | --- |
| 3.0.6 | [60d0d078 Linux 程序](https://github.com/RunlaiDeng/rldcoin/actions/runs/52476257265) 搭配 [2c5a3fc7 计量程序](https://github.com/RunlaiDeng/rldcoin/actions/runs/52600274117)。两者的完整程序绑定相同。 |
| 3.2.0 | [68adc953 锁定配置](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/spec/EXECUTABLE_PROFILE.json) 与 [Linux 构建](https://github.com/RunlaiDeng/rldcoin/actions/runs/52602220693)。[另一次复现](https://github.com/RunlaiDeng/rldcoin/actions/runs/52602220699) 的 Linux 两次独立构建结果一致，macOS 任务取消，跨平台验收未完成。 |

[9420bf99](https://github.com/RunlaiDeng/rldcoin/actions/runs/52601287143/job/162767566338) 测量了程序镜像及验证参数。该任务执行期间 Cargo 更新了两个锁文件，[提交中的配置](https://github.com/RunlaiDeng/rldcoin/blob/9420bf9999a7bef16f6301b6c59379e5a55810ce/spec/EXECUTABLE_PROFILE.json) 仍指向 3.0.6。68adc953 固定了更新后的锁和镜像。构建时长不能计入准入耗时。

## 实机执行

在共享 Linux x86_64 环境中，CPU 型号为 AMD EPYC 9V74，进程可见 9 个逻辑 CPU，系统内存 10,206,448 KiB。两份 Linux 安装包皆已核验 Actions 归档摘要、提交号、内部文件摘要，以及 CLI 与证明程序的完整配置。3.2.0 安装包 SHA-256 为 `a3eefba411c677aa81a23875a564a7cc1d16ae7ff1d16b5374797e0a9a628308`。

两轮各用 4,457,352 字节的完整准入文件，设置分段上限 2¹⁹、超时 300 秒、进程组 RSS 4,096 MiB、临时文件 1,536 MiB。每轮只尝试一次。3.0.6 用 SDK 默认线程配置，3.2.0 指定 9 个 Rayon 线程。两轮有部分重叠，允许其他主机计算同时运行。数据仅用于确认执行状态，不据此计算加速比。

| 版本 | 300 秒内完成准入程序执行 | 进程组 RSS 观测 | 压缩回执 |
| --- | --- | --- | --- |
| 3.0.6 | 否，守卫在 300.099 秒记录超时 | 约每 0.2 秒采样，最高 100,688 KiB | 未请求 |
| 3.2.0 | 否，计量工具返回 TIMEOUT | 14 次进度样本中最高 126,644 KiB，最后一次在 281.10 秒 | 未请求 |

两轮均未返回完整周期数或可供比对的执行日志。本次 3.2.0 试验在单验证人 300 秒预算内连执行阶段也未完成，完整求证和压缩的总成本仍待测。两组内存数值仅覆盖执行阶段，采样间隔不同，不能用于验证求证峰值目标。见[脱敏观测记录](baseline-observations.json)。当时使用的[计量工具](https://github.com/RunlaiDeng/rldcoin/blob/f4ed2ac1320c6670a648c50f4ce032bed2bef0c9/tools/v5/meter.py)在失败时只保留进度输出，后续版本还会在清理前打印中断时的统计。

## 实际求证尝试

对 3.2.0 的同一份单验证人见证，另用原生 `genesis.py prove` 请求完整准入回执。指定 5 个可用逻辑 CPU、2¹⁹ 分段、5,000 MiB 进程组 RSS 及 3,072 MiB 临时文件预算。运行在 300.217 秒触发超时，未生成合格回执，未初始化。约 0.2 秒间隔的采样记录到 9,500 个临时 bincode 文件，临时空间峰值 583,499,776 字节。文件数不等于已证明分段数，终止之前的资源观测也不代表完整求证的资源峰值。见[本次求证记录](admission-attempt.json)。

在这台共享主机上，现行未分片版本未达到单人 300 秒目标。接下来应同时测量小型空索引、固定大小的分片程序和真实全池汇总，分别记录准入检查、轨迹存储、求证、压缩和独立验证。配套的 ML-DSA-65 库存实验尚未编译为 guest。

## 如何验收

[准入见证上限](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/crates/prover/src/main.rs#L71-L78) 为 1 GiB，按序列化文件计。四名验证人的 ML-DSA-65 裸公钥总量 976 MiB，余量仅 48 MiB。按实际编码测量见证、验证人身份、描述符、分片及合并证据的大小。分片后必须继续覆盖[全部身份与两类库存的联合唯一性](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/crates/protocol/src/proof.rs#L344-L380)。

[执行计量](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/crates/prover/src/main.rs#L198-L256) 丢弃轨迹。只有完整求证、压缩、核对镜像与公开执行结果，再经独立 CLI 组装验证，才算 `ADMISSION_VERIFIED`。正式对测在固定程序与验证规则下复用同一输入，保持硬件、线程、分段、预算和重复轮数相同，在单验证人和四验证人场景中分别报告冷启动和复用结果。失败与超时单列，不把未完成的运行当作耗时样本。

旧版 3.0.6 的[单笔合成 ML-DSA 付款](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/tools/pq-mainnet-research/integration/guest-execution-results.json) 执行了 10,636,273 用户周期，共 12 段。[另一轮同笔求证](https://github.com/RunlaiDeng/rldcoin/blob/aeb1e98577d341a2851c68148559a923e9ee2821/tools/pq-mainnet-research/integration/SUCCINCT-PO2-18-EVIDENCE.zh-CN.md) 在 2¹⁸ 分段下执行阶段耗时 542.48 毫秒，却在 780.7 秒触发超时，未得到回执。这笔付款和完整准入是两个不同工作负载。
