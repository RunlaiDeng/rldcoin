# A01 Linux release 独立复现：编译通过，锁定一致性未通过

核实时间：2026-12-20 01:02 UTC。固定 clean checkout `7a63a391b3b142d581657e1d2f905609a2008813`，未改变 Git 工作树、宿主/客体锁文件、`spec/EXECUTABLE_PROFILE.json`、源码或任何验证配置。这里只构建和查询配置，没有运行试验节点、生成密钥/证明、接入资金、执行支付或部署。

## 构建与可核依赖

- Debian GNU/Linux 13.7 x86_64，Linux 6.18.64，Rust 1.98.0 `88d9e12ae178fab0fb5cc050a94da85685d449ea` / LLVM 22.1.8，Cargo 1.98.0 `797e8a9bc`，C/C++ GCC 14.2.0，GNU ld 2.44。Kitware CMake 3.31.6 的官方 x86_64 发行资产实测 SHA-256 对照通过（`5a1133ff103c71eb5120e2cc3de922733e7d8a26a98ae716397e8676adb367bf`）；[RISC Zero 官方客体归档](https://github.com/risc0/rust/releases/expanded_assets/r0.1.88.0) 实测对照通过（`222651797ba58f0bafd959191a48d23b35b3266d9e082fc49fb4d84733064fce`），实际运行客体 rustc `1.88.0-dev (de85b1d3d)` / LLVM 20.1.5。SDK `risc0-zkvm 3.0.6` 来自仓库锁。
- 采用仓库常规 `cargo build --release --workspace --locked`，`CARGO_BUILD_JOBS=2`，隔离的 HOME、Cargo 缓存、临时目录及 `target-release/`。固定三个 SHA-256：宿主 `Cargo.lock` `ca0537810764cf03c067b103402ca94f42262c9e95d13b95a8bcff38e9b162ee`，客体 `methods/guest/Cargo.lock` `9c4942dd1f2398e495a85b7246f21784172e2d78043613047627bf9ca1d982c8`，`spec/EXECUTABLE_PROFILE.json` `ecb5203df68518bec3048b46aef34986a50c40acfb8c3aec91c1ad903914f4fa`。
- **首次尝试失败，编译退出 101：**正式 `risc0-circuit-recursion 4.0.5` 发布者 S3 下载三次返回 HTTP 400，未得到可核归档。保持原日志，不将 HTTP 错误记为媒体内容错误或 profile 结果。
- **同配置续跑成功，编译退出 0：**首次 Cargo 及其余作业全部退出后，使用供应商[同一归档的官方 Git LFS 指针](https://github.com/risc0/risc0/blob/8c215e2f4ccdd935f0517bf05d90f1ae032840a9/risc0/circuit/recursion/src/recursion_zkr.zip) 对照下载文件。字节数 `59,768,781`、SHA-256 `744b999f0a35b3c86753311c7efb2a0054be21727095cf105af6ee7d3f4d8849` 均与供应商指针及锁定 crate 的期望相符。只通过 crate 正常支持的 `RECURSION_SRC_PATH` 指向这个已校验的本地文件，复用同一工作树、缓存、命令；构建输出目录内实际副本再次核对相同 SHA-256。Cargo 输出 `Finished release profile [optimized] target(s) in 5m 51s`（续跑时间，不含首次失败/下载/配置）。

## 对实际新产物查询并比对

实际运行 `target-release/release/rld profile` 和 `target-release/release/rld-prover profile`。宿主报告的 `source_digest` 为 `59d9f434ac9a3aec35932742dd0c79096e52c811e00b517bf963fd14b79e596c`，匹配固定文件。宿主报告的五项也均匹配。下表是实际证明器对锁定值：

| 字段 | 锁定值 | 实际 `rld-prover profile` | 结论 |
| --- | --- | --- | --- |
| `native_image` | `19d1c0f2ac0ed06c0d50906dd1c6f616b003f971397c2849df31888d3f6741aa` | `e20310a833c570adf4812433e31c29a05d7628da24c7838639284755a4dca932` | 不一致 |
| `controller_image` | `2a8d75f7bcbf29359122f8785e5372ac0000f7b25368d90615756418c9577b8b` | `8fd5d5a987476256fc18af2b9ec28f8c98041a5e15379287f7e0ca0496e538e1` | 不一致 |
| `control_root` | `a54dc85ac99f851c92d7c96d7318af41dbe7c0194edfcc37eb4d422a998c1f56` | 同值 | 一致 |
| `verifier_parameters` | `ece5e9b8ae2cd6ea6b1827b464ff0348f9a7f4decd269c0087fdfd75098da013` | 同值 | 一致 |
| `backend` | `risc0-zkvm-3.0.6-succinct` | 同值 | 一致 |

**判断：编译退出 0；显式逐项比较退出 3（未通过）。正常 release 也出现前次 dev 所涉及的两类不一致；没有据此判定根因。A01 未通过，macOS 仍独立未复现，A02 和支付仍未执行。** 最小下一步是在可用 Mac 上按仓库同 SHA、同锁定依赖干净构建并独立核对，或取得历史匹配的 release 原始构建日志和制品，对照公开的已知摘要；不要用宿主预期输出来替代实际证明器，不改基线。

## 证据指纹与归档

| 对象 | 大小或 SHA-256 |
| --- | --- |
| 新 `rld` | `26,762,472` 字节；`715a0ab7cddae2cdedd00c45b80f42a4159fff4d1da76062c86263453e84a001` |
| 新 `rld-prover` | `107,063,408` 字节；`1c0498ecab5072d79fdef9563ff4aaa2b1e79dc6e1dc42d98539b53e70599521` |
| 新 `release-rld-profile.json` | `6a5cdfc1f8bd059643a3b21e7181fad5990f228483bd06e5097669ac0980f9e1` |
| 新 `release-rld-prover-profile.json` | `2b2ff3caeff8925b06dcfca5d136d94c3d14d5c42bbcb8a31c935d7a3a855f0e` |
| `release-profile-comparison.json` | `f31bfbbe62a3355e31c70a3d3f573a35744ed9595647746ba4bd56f73f6fe488` |
| 首次实质错误 `release-build-first.log` | `dbf183b509e8838c834ac2547ed38f6b35ef9849d1bc33dcb0a32d27ad778cad` |
| 续跑 `release-build.log` | `6ab0dbc86d2054c7403500da7f23f0550059ac6cd1ef4592125bde83e1544333` |

原始记录由执行时留存。所有本轮执行已结束。只证实本机运行记录，不是公开发行、新配置或主网资格。
