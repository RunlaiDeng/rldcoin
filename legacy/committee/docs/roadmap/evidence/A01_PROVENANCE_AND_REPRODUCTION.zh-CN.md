# A01 可复现性：证据差异与独立复跑清单

2026-12-22 只读溯源，不重跑原 Linux 条件、不改锁、不生成凭据或启动网络。这里的准备面向原 A01 研究口径 `7a63a391b3b142d581657e1d2f905609a2008813`，主线生产文件不动。

> 本页仅适用于[历史 v1 配置](../../../spec/history/EXECUTABLE_PROFILE_2026-10-20.json)和原 A01 复核条件。后续的 [v2 双机复现](PROVER_REPRODUCIBILITY_V2.zh-CN.md)使用新源码和新镜像，原 A01 仍需对应的历史构建证据。

## 可以确定的事实

1. [主线原始编译记录](../../builds/2026-10-20-controller-access-execution.json)称发布时宿主与实际 rld-prover profile 匹配，保存两件宿主可执行文件的 SHA-256 和字节数；未见可取得的原始二进制、内层工具参数、原生／控制器组合程序及用户／内核 ELF 指纹。记录同时明示独立跨平台未建立、付款与证明没运行。
2. [12 月 20 日 Linux 复现](P0_A01_LINUX_RELEASE_2026-12-20.zh-CN.md)已有实际 release 编译成功、供应商依赖摘要相符、host 预期与锁相同，但实际 prover 两个镜像均不匹配。相同的控制根和验证参数不能替代两个程序镜像；还不能确定原因。当前公开 [Actions 39432427940](https://github.com/RunlaiDeng/rldcoin/actions/runs/39432427940) 和[工作流](https://github.com/RunlaiDeng/rldcoin/blob/7a63a391b3b142d581657e1d2f905609a2008813/.github/workflows/build.yml)只含 fmt/check/build，没有对实际 rld 和 rld-prover 作 profile 比较，不能补上实测。
3. [项目 methods/build.rs](https://github.com/RunlaiDeng/rldcoin/blob/7a63a391b3b142d581657e1d2f905609a2008813/methods/build.rs)用本机 `embed_methods()`。精确上游 [risc0-build v3.0.6 lines 353–444](https://github.com/risc0/risc0/blob/v3.0.6/risc0/build/src/lib.rs#L353-L444) 说明：启动内层 Cargo 会移除 `CARGO*`、`RUSTUP_TOOLCHAIN` 等，本机 `rzup` 默认版本确定 guest rustc；内层仅在非空 `RISC0_BUILD_LOCKED` 时加 `--locked`。外层命令自带 `--locked` **不证明** guest 进程使用此参数。它是已证实的构建流程可复现性缺口，并不是库破损或两个镜像差异的根因；现有记录没有证实内层改变了依赖，也不预言加这个参数可修复。
4. 上游 [risc0-build v3.0.6 lines 134–188](https://github.com/risc0/risc0/blob/v3.0.6/risc0/build/src/lib.rs#L134-L188) 对每个 user ELF 取 [默认或显式 kernel](https://github.com/risc0/risc0/blob/v3.0.6/risc0/build/src/config.rs#L97-L111)，封装 `ProgramBinary`，镜像计算可走 `r0vm --id`（失败时使用所链接库）并生成 [include_bytes!/ID 常量](https://github.com/risc0/risc0/blob/v3.0.6/risc0/build/src/lib.rs#L200-L222)。[risc0-binfmt](https://github.com/risc0/risc0/blob/v3.0.6/risc0/binfmt/src/elf.rs#L384-L397) 使用加载后的用户与内核图像，不是宿主二进制 SHA 或只看非加载 debug section。项目 [rld-prover 实际输出](https://github.com/RunlaiDeng/rldcoin/blob/7a63a391b3b142d581657e1d2f905609a2008813/crates/prover/src/main.rs#L90-L101)读取这两个生成常量。要分别记录用户 ELF、内核 ELF、实际嵌入的组合程序、工具选择和镜像值。
5. 原 Mac 这次仍离线；未核实可用的原始匹配制品。当前 Linux 云环境仅有只读源和 readelf，未检查到 Docker/原 x86_64/原 Mac 工件。官方 [RISC Zero deterministic builds](https://dev.risczero.com/terminology#deterministic-builds) 的容器方法可作为另选环境；需固定匹配版本/镜像摘要并显式记录，不得把新容器输出当旧锁允许值。暂无已执行的第二独立环境。

## 优先取现有原件，不盲目重跑

请求从受控原构建存储只读导出：匹配 Oct20 记录哈希的两个 release 可执行文件，两个组合程序 `*.bin`、各 user/kernel ELF 与分段布局，原始生成的 `methods.rs` 页及其使用的制品摘要，原构建输出和工具/档案来源，实际 `rld profile`、`rld-prover profile` JSON。分别标注哪份是原样、哪份是降敏文本。只保存可公开哈希和降敏日志路径，不外传私钥、钱包、凭据、节点状态或密码。Linux 原件如可恢复则同样获取，先用 `sha256sum`/macOS `shasum -a 256` 与旧记录对照；不可用直接标缺失。

两个组合程序先以同一已验来源的 v3.0.6 image ID 计算路径对照；保存 `r0vm --version`、可执行文件摘要和实际使用 r0vm 或 fallback。若组合程序相同但两个工具计算结论不同，先独立核工具路径；若程序已异，对比两平台对应 user/kernel ELF 及 `readelf -lW` 等载入段资料，再限定单个输入变化（原 C++/Rust 环境、路径或默认内核等），只保留有实证的差异。不要把 ELF 哈希不同自动等同镜像差异，不仅凭路径/时间戳猜根因。

## 两个独立干净环境的受控步骤（待执行）

1. 遵守 A01 既定固定提交（精确 SHA），两个不同平台和独立运行/复核者分别隔离 HOME/Cargo/target，不复用旧构建目录。固定主机 Rust/Cargo 1.98.0 和官方 guest 1.88.0 archive，哈希核对所有工具、编译器/linker 以及相同的宿主锁、guest 锁和 `spec/EXECUTABLE_PROFILE.json`。代码树与锁必须在前/后均未变化，记录明确的缓存、编译器定位和是否存在构建 flags，清除测试用 skip/debug/替换环境；只保存公用来源和摘要。
2. 初步执行位置清单（**不在本轮运行**）：在经过审核的固定 SHA 工作区，宿主/guest 工具就绪后执行 `RISC0_BUILD_LOCKED=1 cargo build --release --workspace --locked`；macOS 如需维持该仓库的工具支持，保留已规定的 `RISC0_BUILD_LOCKED=1 ./tools/build-macos.sh` 正常入口。使用无私人数据的窄范围命令行记录确认实际 guest 命令含 `--locked`，不是只凭设变量。按平台支持方式建立日志，不能观察就标缺失。不要运行 pin 脚本修改预期值，不使用伪造镜像或绕过实际比较。
3. 对刚生成的真实二进制分别执行 `rld profile` 和 `rld-prover profile`，导出日志和两组实际 JSON；按生成文件和日志则找出真正包含的程序，保留两个组合程序及 SHA。比较原生/控制器等全部字段与冻结值。宿主可执行文件跨平台字节不同不是问题，镜像/验证 profile 的不一致必拒绝。 
4. 生成每侧工件观测摘要：`format`、`source_commit`、`profile_file_sha256`、`source_digest`、`host_lock_sha256`、`guest_lock_sha256`、`tested_originals`、`worktree_clean_pre_and_post`、`guest_locked_flag_observed`、`build_scope`（独立工作编号）、`platform`（平台及架构描述）、`operator`（匿名编号）、`rustc_version_vv_sha256`、`cargo_version_vv_sha256`、`guest_toolchain_archive_sha256`、`guest_rustc_version_vv_sha256`、`guest_rustc_args_log_sha256`、`rld_sha256`、`rld_prover_sha256`、`native_embedded_program_sha256`、`controller_embedded_program_sha256`、`full_release_log_sha256`、`actual_host_profile`（五字段）、`actual_prover_profile`（五字段）。详情与日志签名、归档和复核链不得用模糊占位补齐。机器可比较：
   `python3 -B tools/pq-mainnet-research/a01/check_a01_pair.py --published-profile PATH --first FIRST.json --second SECOND.json`。
5. 比较器只证明**提供的摘要**符合固定格式及一致性，不验证摘要来源、两机是否独立、实际运行、已经符合 A01，更不批准主网。结果必须补独立见证/输出、直接执行和审定；任何不一致保留失败，不能更新期待镜像来掩盖。后继 PQ profile 若以后获明确采用，另选受审版本从零做等价门禁，不用本脚本的古值假装是新方案。

## 2026-12-22 补充：guest 归档与平台必须一致

[已复现并修复](A01_ARCHIVE_BINDING_2026-12-22.zh-CN.md)：旧辅助脚本只检查归档摘要形式，没要求它与报告平台绑定。对这次审核过的官方 Rust guest `r0.1.88.0`，观测 `platform` 统一使用 `x86_64-unknown-linux-gnu` 或 `aarch64-apple-darwin`，各自匹配该平台的官方归档 SHA-256。未经核实的平台不能只更改标签绕过。可用 `--first-guest-archive` 与 `--second-guest-archive` 逐个提供手头原归档，脚本只流式重算，不下载、不解包、不执行；未提供的归档不算实测。没有改变 A01 的证明材料、正式构建或通过条件。
