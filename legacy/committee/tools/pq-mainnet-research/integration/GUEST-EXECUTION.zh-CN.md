# 隔离 RISC Zero 客体实测：本地 PQ 转账、再花与明确拒绝

2026-12-22。在 `686499188e4f68d1e654c7420300dfc406f17f7c` 的隔离候选上，Linux x86_64 clean checkout 实际编译 `riscv32im-risc0-zkvm-elf`，用官方 `r0vm 3.0.6` **仅执行**，不产生证明、收据、真实网络交易或正式镜像认可。链接：[机器可读记录](guest-execution-results.json)｜[脱敏原始输出](guest-execution-transcript.txt)。

## 复现、修复、复验

- **原始 1,500 万 guest cycles 上限：5/6。** 两签名首笔实际触顶，未得到 journal；再花与四种负例在上限内均逐字节对应宿主。独立 2,500 万上限的**诊断**只量成本，不计为原来通过：两签名首笔为 **16,541,464 cycles / 18 段**，且成功样本的 journal 与宿主相同。原失败有原始日志。
- **修复仅在隔离 guest。** `prepare.py --accelerate-sha256` 将 guest 的 `Id::digest` 接到官方 [RISC Zero 3.0.6 全量 FIPS SHA-256 `Impl::hash_bytes`](https://docs.rs/risc0-zkvm/3.0.6/risc0_zkvm/sha/trait.Sha256.html#tymethod.hash_bytes)。没有使用裸压缩、缩短摘要或改写算法。宿主保留原 `sha2` 调用；签名算法、阈值、编码、状态验证、预期输入／journal、1,500 万上限全部不变。
- **同一严格上限实际 6/6。** 两个有效 journal 分别与宿主逐字节完全相同；第二笔消费第一笔收款形成的同一 UTXO，第二笔的旧状态根是首笔的新状态根。这是两次独立的模拟执行输入，不是经节点广播、共识和最终确认的真实支付。四个负例均正常结束并返回同一明确拒绝标记，不把超时、崩溃或缺输出当拒绝。

| 固定输入 | 未优化 cycles | 优化后 cycles | 原 1,500 万上限下优化后 |
| --- | ---: | ---: | --- |
| 两签名首款 | 16,541,464（诊断） | 10,636,273 | 逐字节匹配，约减少 35.7% |
| 同一收款 UTXO 再花 | 11,630,856 | 6,203,874 | 逐字节匹配，约减少 46.7% |
| 错套件 | 3,710,029 | 966,657 | 明确拒绝 |
| 错签名 | 3,911,280 | 1,037,231 | 明确拒绝 |
| 门限不足 | 3,174,368 | 861,477 | 明确拒绝 |
| 错前驱 | 8,285,612 | 5,411,563 | 明确拒绝 |

只测上述六个输入的 guest 用户 cycles，不是节点吞吐、确认耗时、签名上界、内存峰值或证明时长。客体二进制使用同一内核方式执行；未审计高输入／高阈值上界，不能将 1,500 万视为已证生产全负载 SLA。

## 工件、版本与复跑

- 宿主 Rust 1.98.0 / Cargo 1.98.0。官方 guest Rust 1.88.0-dev `de85b1d3d`，官方 RISC Zero `r0vm 3.0.6`，Libcrux ML-DSA `0.0.13`。官方发布资产哈希及 [恢复出处](GUEST-CHECKPOINT.zh-CN.md) 均核对；没有下发正式安装包。
- 原客体 ELF（2,724,780 字节）SHA-256：`d2f302641044c561e0dfeb6e777a3bc15fecfc82f501e7c24f7d224d31c0390e`。优化客体 ELF（2,719,632 字节）SHA-256：`23d619ff34c9959247ce75d0b02c76a728ae25163946706ed47a4676b1d4163a`。首笔 journal：`53d5c7712eb166c3507101e8291925a46cbb4bf80528930cf7c89b27f5eb4623`；第二笔：`b7b1ea5e5529a65318e9e4323ec7bf70ae0d40e0937a7030025775fbac3db237`；四个负例统一拒绝 journal：`19336ec76731f0430ce47b3f934b1979843b655e0a7d37cc0e9ee60ad4aa5d76`。一份 2,032,301 字节的独立 ZIP 含两枚客体、公共夹具／实际 journals 与日志，SHA-256 `d51928cabc380e89cdafec3667a283a4831be98d3449e3c35d265c3bcff00197`；不在 Git 发布二进制或正式工具链。
- [客体研究锁](Cargo.guest-research.lock) 和[比较器研究锁](guest-parity/Cargo.lock) 与停电前的两个摘要逐字节匹配。本轮发布这两个独立锁以免下次重新解析；**生产宿主和客体锁原封不动**。
- 原版用 `prepare.py --lock-profile guest --destination TEMP_BASELINE`；优化版本另选空目录，额外加 `--accelerate-sha256`。官方工具经全包 SHA-256 确认后，使用 `build_guest.py --worktree TEMP --guest-rustc /path/to/verified/bin/rustc`。实跑参数为 `--release --locked --target riscv32im-risc0-zkvm-elf --features fixture-guest --bin pq-local-fixture-guest`，使用上游用户 ELF flags：`passes=lower-atomic`、`-Ttext=0x00200800`、`--fatal-warnings`、`panic=abort`、`getrandom_backend="custom"`。可在客户端独立目录 `cargo build --locked`。冻结用户 ELF 配官方 V1COMPAT kernel；以适配器 `PINNED_R0VM GUEST_ELF REQUEST_CBOR EXPECTED_JOURNAL [ACTUAL_JOURNAL]` 执行。保持 runner 默认 15,000,000 限制，未经审核不用诊断上限做回归。

未做 A01 正式制品比较、证明生成、验证正式收据、正式钱包／验证人／控制器迁移、真实多节点 A02 或主网。后续需先用独立环境按固定候选生成并验证真实测试收据（使用新研究专属程序 ID，禁用开发模式，验证未篡改 journal）；原 A01 仍只接受原固定发布描述的真实现有工件和独立重建，不以这里的 ELF 代替。
