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

## 空 Mint 索引的真实压缩回执

使用同一个研究域，单独执行 [probe.py](../../research-vm/probe.py)，在 5 个逻辑 CPU 上以 2¹⁸ 分段、240 秒、5,000 MiB 进程组 RSS 和 3,072 MiB 临时文件预算运行一次。证明器核对程序镜像和预期公开输出，探针核对回执大小及编码长度。结果为 [EMPTY_MINT_INDEX_VERIFIED](empty-mint-index.json)。临时回执随后清除，存档保留摘要与测量结果。

| 输入 | 分段 | 用户周期 / 总周期 | 耗时 | 回执净字节 | 采样峰值 RSS |
| --- | ---: | ---: | ---: | ---: | ---: |
| 442 字节 | 1 | 62,553 / 262,144 | 202.496 秒 | 223,674 | 2,414,424 KiB |

这个用例证明锁定的 3.2.0 程序在该主机上能完成一份小型压缩证明。空索引不包含准入公钥，也不涉及真实发行或支付。禁止将它除以期望交易数作摊销推算，或乘以临时文件数推算整池总成本。

## 四验证人本机准入复核

使用提交 `68adc953891734c720fc123720c914e65a96e4f3` 的 Linux x86_64 二进制包，逐项核对随包的 SHA256SUMS 和仓库中的执行配置。通过 `tools/research-vm/genesis.py` 的 `prepare --validators 4 --full-replay`、`prove`、`init`，在独立临时目录先后建立两个独立的无价值研究域。

| 阶段 | 实际结果 |
| --- | --- |
| WITNESS_PREPARED | 524,288 个 Ed25519 库存公钥，见证 17,827,243 字节 |
| FULL_INVENTORY_VERIFIED | 原生准入重放子进程两次耗时 6.058 秒与 5.107 秒，对应采样峰值 RSS 为 55,392 与 59,600 KiB。两次承诺载荷均为 131 字节 |
| INITIALIZED | 四验证人配置，验证节点与观察节点初始链头一致，高度 0，初始发行 0 RLD |

这里的耗时只计入原生准入重放子进程。复核仍需完整库存，131 字节是库存承诺。此路径没有运行 RISC Zero 压缩证明，也没有使用 ML-DSA-65，因此不能用于判定 V5 的证明时间、证明体积或成本降幅。

首次启动在外部等待 64 秒后停止。第二次保留原生启动时限，监督脚本约 100 秒后报告 `READY`，4 个验证节点和 1 个观察节点在本机回环网络上同步。随后运行 `payments.py --threads 2 --mine-seconds 120 --wait-seconds 120`。第 60 秒报告最近一轮 7.59 次尝试/秒。120 秒搜索预算结束时没有收到 Mint 确认，测试报告 `PENDING`，没有提交交易或完成后续两笔付款。该结果不能用来估算本地转账的确认延迟。监督脚本返回 `STOPPED`，临时数据已清理。

## 自动化验证

[V5 GitHub Actions](https://github.com/RunlaiDeng/rldcoin/actions/runs/52608357681/job/162791846332) 在代码提交 `88cdae7c` 上运行 30 项单元测试，其中跟随真实发布程序运行的调度器测试跳过。随后另行生成四名验证人的所有测试公钥，检查 128 片、缓存恢复与破坏检测、两种投票和 16 层路径，任务通过。本机提供已核对的 Linux 二进制程序后，全部 30 项测试通过，无跳过。本机另运行了 72 项研究域测试、54 项经济测试、8 项结算测试和 2 项构建暂存测试。

## 如何验收

[准入见证上限](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/crates/prover/src/main.rs#L71-L78) 为 1 GiB，按序列化文件计。四名验证人的 ML-DSA-65 裸公钥总量 976 MiB，余量仅 48 MiB。按实际编码测量见证、验证人身份、描述符、分片及合并证据的大小。分片后必须继续覆盖[全部身份与两类库存的联合唯一性](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/crates/protocol/src/proof.rs#L344-L380)。

[执行计量](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/crates/prover/src/main.rs#L198-L256) 丢弃轨迹。只有完整求证、压缩、核对镜像与公开执行结果，再经独立 CLI 组装验证，才算 `ADMISSION_VERIFIED`。正式对测在固定程序与验证规则下复用同一输入，保持硬件、线程、分段、预算和重复轮数相同，在单验证人和四验证人场景中分别报告冷启动和复用结果。失败与超时单列，不把未完成的运行当作耗时样本。

旧版 3.0.6 的[单笔合成 ML-DSA 付款](https://github.com/RunlaiDeng/rldcoin/blob/68adc953891734c720fc123720c914e65a96e4f3/tools/pq-mainnet-research/integration/guest-execution-results.json) 执行了 10,636,273 用户周期，共 12 段。[另一轮同笔求证](https://github.com/RunlaiDeng/rldcoin/blob/aeb1e98577d341a2851c68148559a923e9ee2821/tools/pq-mainnet-research/integration/SUCCINCT-PO2-18-EVIDENCE.zh-CN.md) 在 2¹⁸ 分段下执行阶段耗时 542.48 毫秒，却在 780.7 秒触发超时，未得到回执。这笔付款和完整准入是两个不同工作负载。
