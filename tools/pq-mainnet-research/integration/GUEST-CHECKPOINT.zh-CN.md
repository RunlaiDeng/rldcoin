# 研究 guest 接入断点（2026-12-22）

宿主 6/6 再次通过，已用同一转账代码输出第一笔和收到后再花的第二笔两个确定性公开夹具，以及四个明确不接受的例子。现有 `9104756` 的候选与生产文件隔离，本断点没有声明客体通过。

## 已实测到哪里

1. [官方 guest Rust r0.1.88.0](https://github.com/risc0/rust/releases/expanded_assets/r0.1.88.0)（Linux x86_64 资产 267767333）和 [官方 RISC Zero v3.0.6](https://github.com/risc0/risc0/releases/expanded_assets/v3.0.6)（Linux x86_64 资产 480891654）均完整下载并按发布页 SHA-256 核对。工具实际自报 `rustc 1.88.0-dev (de85b1d3d 2025-06-26)` 与 `risc0-r0vm 3.0.6`。
2. 基于原 guest 锁另建研究锁；实际 guest 依赖树保留 `ruint 1.17.2`，不使用宿主的 `ruint 1.20.1`；锁到的 `risc0-zkvm` 仍是 3.0.6。原来的研究 guest 锁摘要为 `a719f0845556a6f66c13cdc1a6cc1e71c9e049e02a1aa1845bdaf5d6afb07ab7`。另一个只带 SDK client、不开 proof 构建功能的适配器也已锁定编译；当时独立适配器锁的 SHA-256 为 `6fb2a205b98ce52af6f89852b8c1b971eda08c30c704e0b4bbc90f1ce0920c9c`。
3. 正式 RISC-V guest 目标的 release 编译确实启动，包含 Libcrux 和 RISC Zero 依赖。原 A01 构建没有被重跑。工作区运行中掉线，`rustc` 对目标中间目录报错；重新连接后 Git checkout、下载和全部构建目录均已消失。**没有实际生成可核验的 guest ELF，没有运行 guest，不能拿宿主输出当作 guest journal。** 两份独立新生成的临时锁未能保留其原文件；源、固定基线及预期摘要保留在本目录／本文，下轮需重新生成并比对。

可依据之前已过的宿主测试复现以下人工夹具 SHA-256：

- `request.cbor`: `85fcb0d3afc3e301fc6ec74c498bce85b5fcece419159ea68d2bf888aae2a987`
- `expected-journal.cbor`: `53d5c7712eb166c3507101e8291925a46cbb4bf80528930cf7c89b27f5eb4623`
- `respend.cbor`: `37afc784c2867eff929c7675b6903f026f71a3637485f3c5b5f4d618b48bd601`
- `expected-respend-journal.cbor`: `b7b1ea5e5529a65318e9e4323ec7bf70ae0d40e0937a7030025775fbac3db237`
- `wrong-suite.cbor`: `278399a8d3023e1153c90b4daf4225e4ef6d2b55b10fc885bf6d33be5cfd48cb`
- `bad-signature.cbor`: `5b704599595d7bd5bb2de133f49c2ebd2f4a52e21405bfd9e2c35743424249d8`
- `threshold.cbor`: `3a769a2db0d1358b78768b78a259597864fbefcb70d04fc82706c14320e0eeab`
- `wrong-predecessor.cbor`: `d40c572e315d261005586a58d2a5a2d66415db684dd2ddd14e84ad8761a2022c`
- `expected-reject.bin`: `19336ec76731f0430ce47b3f934b1979843b655e0a7d37cc0e9ee60ad4aa5d76`

## 下一次机械复跑

- 先校验两个官方资产：`222651797ba58f0bafd959191a48d23b35b3266d9e082fc49fb4d84733064fce`（Rust guest）和 `615d961bfb81d318db5071d7548389c850e324ac7f421c075176daf26082a60a`（RISC Zero 包）。全包匹配才解压；使用官方 RISC Zero 包里的 `r0vm`，不用普通宿主 Rust 模拟 guest。
- Host 按 [README](README.zh-CN.md) 生成六个输入和对应预期。将 `prepare.py --lock-profile guest --destination` 指到新的隔离目录；在该目录以宿主 Cargo `cargo tree -p rld-protocol --features fixture-guest --target riscv32im-risc0-zkvm-elf -i ruint` 派生客体研究锁，坚持原 guest 的 `ruint 1.17.2`，复查加包／替代版本和锁哈希。若摘要改变，不默认认可，先复查可验证来源和依赖差异。以后仅 `--locked` 读取新研究锁；不要改生产锁。
- 以 `build_guest.py --worktree ISOLATED --guest-rustc ABSOLUTE_CHECKSUM_VERIFIED_RUSTC` 编译实际 guest user ELF。另把 `guest-parity/` 复制到独立临时目录；以原宿主 `Cargo.lock` 作版本种子，加 SDK client 后在临时目录解析；核对上面适配器摘要再用 `cargo build --locked`。适配器仅调用 execute；是 SDK 子进程在 127.0.0.1 上的短时 IPC，不启动 RLD 节点、跨域网络、云证明或任何有价交易。
- 使用 `rld-guest-parity PINNED_R0VM USER_ELF INPUT_CBOR EXPECTED_JOURNAL` 逐个跑两个有效状态、四个拒绝。预期两笔逐字节与宿主一致，负例必须以明确拒绝标记结束，不能把执行崩溃算拒绝。记录 guest ELF 摘要、原始 exit code、cycles、段数、journal 摘要和 host parity。资源上限压测、证明、A01、真实多节点 A02 和主网仍是不同门槛。

更新：实际补完、修复并通过严格上限的 [RISC Zero guest 6/6](GUEST-EXECUTION.zh-CN.md)；本页中的未运行/掉线说明是此前断点，不是最后状态。
