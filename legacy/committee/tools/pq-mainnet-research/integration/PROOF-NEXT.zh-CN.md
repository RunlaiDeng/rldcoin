# 下一门：研究用途的真实 succinct 收据；不代替正式 A01

2026-12-22，在 [execute-only 6/6](GUEST-EXECUTION.zh-CN.md) 的实际优化客体上，使用锁定 SDK 和独立的官方 `r0vm 3.0.6 --id` 两个入口计算了相同研究 Image ID。它们使用相同上游算法，并非两方独立构建。**截至本记录没有生成、压缩或验证任何证明。**

| 隔离工件 | 值 |
| --- | --- |
| 经实测 user ELF SHA-256 | `23d619ff34c9959247ce75d0b02c76a728ae25163946706ed47a4676b1d4163a` |
| 上游 V1COMPAT kernel ELF SHA-256 | `7ffd942e4e8babd771094f549ad080cfea8ecb2c05c986e275c011f41979d921` |
| 锁定 SDK 封装的 ProgramBinary SHA-256 | `9276e6e38f7a4ca3e55167c2d0933607df39a8489d16a024b8e100f7b375944a` |
| SDK 与官方 CLI 一致的研究 Image ID | `5b5674e1f3460698c2a8ae42bdaebf0e3076a78097e1fb6fed2f4a0998fd2014` |

可用 [research-image-id 工具](guest-parity/src/bin/research-image-id.rs) 从上述 user ELF 和 SDK 的官方 kernel 重新派生，再让 `r0vm --elf PROGRAM --id` 比对。这只标识研究程序，未将 ID 提升为项目正式 native/controller 信任根。

## 隔离证明的最小下一步

1. 先核对上表、锁文件、已验证官方执行器、固定正例输入和对应宿主 journal。继续禁用开发模式、云证明服务、真实网络和真实资金；保持原 1,500 万 guest cycles 上限。使用官方 SDK 的本地进程 `ExternalProver` 及 `ProverOpts::succinct()`，而不是把本轮 execute-only 日志当收据。
2. 先只生成第一笔的真实 succinct 收据；记录成功或失败、实际镜像、收据 SHA-256 与字节数、固定验证参数摘要、完整本地证明时间与可观察资源。若固定旧版本的本地递归/CPU 运行依赖或资源不足，保留具体报错，最低前置是同版官方工具或能承载这笔固定研究证明的独立 CPU 环境；禁止用 fake/dev/composite 替代此 gate。
3. 独立进程按项目已存在的[验证规则](../../../crates/protocol/src/proof.rs)的等价测试约束：收据长度上限、严格反序列化不允许尾部字节、必须是固定参数的真正 `Succinct`、精确 journal、随后 `receipt.verify(research_image_id)`。用固定错误 Image ID、journal 不符及错误收据类别分别确认拒绝。仅当无改动正例与负例的收据实证均齐，才看复用该方法证明第二笔并复核首款／再花状态根串接。这不会建立 PQ 共识或多节点最终性。
4. 原 [A01 正式差异取证](../../../docs/roadmap/evidence/A01_PROVENANCE_AND_REPRODUCTION.zh-CN.md) 是独立门槛。现在有的是上述**新**研究程序工件，不是原始匹配的发布工件。解除旧镜像差异归因的最小前置仍是从原发布/构建归档拿到此前匹配的 native/controller 原始组合程序（或等价的 user/kernel ELF 与真正发出的 release 二进制及执行时 `profile`），并在另一独立环境对固定源码与原锁重建/比较。当前新程序不能改写旧锁，单机官方工具复跑不能证明旧 A01。

实测更新：[已发起两次真实本地 succinct 求证，因共享内存保留均安全停机，尚无收据](SUCCINCT-ATTEMPT.zh-CN.md)。此前客体 execute-only 6/6 仍有效。
