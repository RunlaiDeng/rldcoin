# 隔离研究 succinct 首笔求证：2^18 资源与时限记录

2026-12-26，受控本地 CPU 测试，**没有生成收据，没有运行独立收据验证**。这是 [之前两次 2^19/默认分段内存止损](SUCCINCT-ATTEMPT.zh-CN.md) 后的一项新试验。它不同于原 A01 历史发布工件的验收。

## 固定输入与工具

- 只使用此前已经通过 execute-only 的旧研究 guest，未重新登记 Image ID。原 2,032,301 字节 ZIP 和优化 user ELF 分别匹配 [此前公开记载的摘要](GUEST-EXECUTION.zh-CN.md)：`d51928cabc380e89cdafec3667a283a4831be98d3449e3c35d265c3bcff00197` 和 `23d619ff34c9959247ce75d0b02c76a728ae25163946706ed47a4676b1d4163a`。另一个同锁重建的 ELF `e993ded9b5e130dc4af879b8a20f969aeafc70d7650729af60dc19fd15c717f3` 与固定旧研究制品不同，预检拒绝且未送去求证；此差异未归因。
- 公开首笔 `request.cbor` 和期望 journal 分别匹配 `85fcb0d3afc3e301fc6ec74c498bce85b5fcece419159ea68d2bf888aae2a987` 与 `53d5c7712eb166c3507101e8291925a46cbb4bf80528930cf7c89b27f5eb4623`，也与 ZIP 内原始文件逐字节相同。
- V1COMPAT kernel 及封装的组合程序均匹配 [事先固定的 SHA-256](PROOF-NEXT.zh-CN.md)，SDK 与 [官方 r0vm 3.0.6](https://github.com/risc0/risc0/releases/expanded_assets/v3.0.6) CLI 各自给出固定研究 Image ID `5b5674e1f3460698c2a8ae42bdaebf0e3076a78097e1fb6fed2f4a0998fd2014`。官方压缩包 SHA-256 `615d961bfb81d318db5071d7548389c850e324ac7f421c075176daf26082a60a` 已核对；锁定宿主 Rust 1.98.0，[研究适配器锁](guest-parity/Cargo.lock)摘要 `05c89de3714a151cd78d446ea85691e28c68b8d6d23bed29bc4c4990d194e2df`。
- [SDK 支持更小分段以降低内存](https://docs.rs/risc0-zkvm/latest/risc0_zkvm/struct.ExecutorEnvBuilder.html#method.segment_limit_po2)，原适配器已允许 18。保持原 1,500 万 guest 总周期限制、开发模式禁止、真实本地 `ProverOpts::succinct()`、单线程、780 秒守卫、1,843,200 KiB 系统内存保留及 5,242,880 KiB 进程组 RSS 上限。未调用远程 proving、正式节点或有价交易，未用快照、伪造收据或其他收据种类代替。

## 实际结果

```text
BOUNDED_LOCAL_RUN utc=2026-12-26T08:39:48.071356+00:00 wall_seconds=780 rss_limit_kib=5242880 mem_reserve_kib=1843200 rayon_threads=1 segment_limit_po2=18
SUCCINCT_PROVE_START image=5b5674e1f3460698c2a8ae42bdaebf0e3076a78097e1fb6fed2f4a0998fd2014 session_cycle_limit=15000000 dev_mode=false segment_limit_po2=Some(18)
2026-12-26T08:39:56.556918Z INFO risc0_zkvm::host::server::exec::executor: execution time: 542.479481ms
BOUNDED_LOCAL_RESULT stop=wall_limit return_code=-15 peak_group_rss_kib=2431032 max_observed_group_members=2 min_available_kib=3125636 elapsed_s=780.7
```

967 个全进程组样本（原 TSV SHA-256 `a352a7bb0288a45fa4aa16ddcb0f063205f1a2dff15452d811c22965b345f301`）摘要：

| 已经过秒 | 进程组 RSS (KiB) | 进程组成员 | MemAvailable (KiB) |
|---:|---:|---:|---:|
| 0.0 | 340 | 1 | 7,850,272 |
| 60.4 | 1,657,524 | 2 | 4,626,480 |
| 180.7 | 2,269,076 | 2 | 3,300,944 |
| 300.2 | 2,263,768 | 2 | 6,174,832 |
| 600.2 | 2,254,744 | 2 | 6,189,860 |
| 780.7 | 1,695,180 | 2 | 6,744,180 |

峰值 RSS 约 2.32 GiB，最低 MemAvailable 约 2.98 GiB；未触碰既有内存保护线。780.7 秒的 SIGTERM 来自墙钟保护，不是证明验证失败。收据文件不存在，无法判断是否已经进入最终压缩阶段，也不能把观测峰值或已运行时间视为所需资源的上界。

## 复现与继续条件

恢复经核对的 ZIP、附带的固定首款夹具、官方工具，依 [研究 Image ID 工具](guest-parity/src/bin/research-image-id.rs) 机械封装并比对 SHA 和 Image ID，按 [原守卫](watch-proof-po2-19.py) 保持限制、把目录和运行参数从 19 改为 18（原适配器已经接受该参数）：

```sh
research-succinct prove VERIFIED_R0VM PROGRAM_BIN request.cbor expected-journal.cbor receipt.bin 18
research-succinct verify receipt.bin expected-journal.cbor
```

需要更长预算的专用本地 CPU 窗口或更快的兼容专用机，继续保留同一镜像、输入、journal、真实收据类别和内存保护；若有真实收据才运行第二行并记录正负对照。不对本次未覆盖的资源阶段做假定。不替代正式 A01 原构建工件及独立重建、不验证 A02、正式资金链上结算或生产启用。生产源码、锁、`main` 和官网未变。
