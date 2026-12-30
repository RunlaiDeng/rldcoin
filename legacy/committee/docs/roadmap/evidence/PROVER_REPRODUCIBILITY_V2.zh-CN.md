# Rldcoin 新版证明器复现记录

本轮将主机源码与实际运行的证明器分开核验。目标是从新修订的同一份源码，在两个独立 Linux x86_64 环境中复现相同的原生程序、控制器程序和镜像 ID。宿主可执行文件随平台、系统库和编译模式变化，验收比较的是送进 zkVM 的程序字节和完整的五项执行配置。

## 历史版本边界

- 2026-10-20 的 [v1 文件](../../../spec/history/EXECUTABLE_PROFILE_2026-10-20.json) 原样归档，SHA-256 为 `ecb5203df68518bec3048b46aef34986a50c40acfb8c3aec91c1ad903914f4fa`。历史源摘要、两个旧镜像、原始二进制缺口及之前的不一致仍见[原始排查记录](HOST_RELIABILITY_2026-12-26.zh-CN.md)。历史 A01 比较器保持原条件。
- 本轮有 17 处原始 Clippy 警告涉及绑定的协议源码。调整枚举内存布局、金额运算接口和计数树参数后，原版本的源码摘要已经不适用。新版本使用独立的 [v2 绑定](../../../spec/EXECUTABLE_PROFILE.json)。检查器默认只读，生成新候选时要求另一个干净构建的结果。禁止自动迁移旧描述符和状态。
- 没有更改货币上限、初始发行规则、证明后端、控制根、验证器参数、Guest 依赖锁或 SDK 版本。工作区锁只调整 `rld-methods` 的直接依赖，它们均已存在于原锁。没有建立新创世状态、转移资产或部署网络。

## 拆分构建与核对

1. 宿主 Cargo 1.98.0 的二进制和官方 Guest Rust 1.88.0 的完整工具链分别用 SHA-256 核验。构建脚本从 Guest 锁列出的 173 个校验过的压缩包重新解包，完整清单摘要覆盖 37 项输入，包含两份锁、构建脚本和协议源码。
2. 每次独占同一个固定的真实目录。只复制指定源码和归档，隔离 HOME、临时目录、Cargo 缓存和输出，使用相同的编译参数，在子进程中实际执行 `--locked --offline --release`。复用的物理路径不会复用上一次构建的文件。编译成功后导出命令、参数以及两份 ELF 的摘要。
3. 用锁定的 `risc0-binfmt 3.0.5` 和 `risc0-zkos-v1compat 2.2.3` 组合并计算两个程序镜像。不让 PATH 中额外的 r0vm 决定 ID。内核文件 SHA-256 为 `7ffd942e4e8babd771094f549ad080cfea8ecb2c05c986e275c011f41979d921`。
4. [独立构建作业](https://github.com/RunlaiDeng/rldcoin/actions/runs/52024292271) 在 GitHub 的 Linux 运行器上完成。该[测量分支](https://github.com/RunlaiDeng/rldcoin/commit/d73bc9d746df983a863f5ea1a37becefa88760f7)只编译相同的绑定输入，独立计算镜像，不读取新配置作为预期值。下载的制品归档 17940974534 共 3,474,393 字节，SHA-256 为 `f9c6e3c80d6da610a9110f4df92379be910a0fc7143fd60ea97145a33d269727`。GitHub 对该临时制品设置了保留期。
5. 本地在空目录重建同一份源码。用 `cmp` 逐字节比较两台机器的 `native.elf`、`controller.elf`、`native.bin`、`controller.bin`、`methods.rs`、`binding.json`、`build.json`，七项全部相同。第一轮试编后还调整过仅主机使用的导入和编译参数，早期结果没有计入本表。
6. 本地使用调试版和 Release 版证明器分别运行 `profile`，输出逐字节一致。用 Release 版的 `binding` 和 GitHub 的独立构建重新生成一份候选配置，文件与仓库的 v2 配置逐字节一致。
7. [合入前的 GitHub Release 作业](https://github.com/RunlaiDeng/rldcoin/actions/runs/52025097154/job/160858178516)在新运行器上执行 `cargo build --release --locked --offline --workspace`，实际运行 `rld profile --prover`，五项均相符。随后从空目录再次编译、比较、导入并测试两个程序，作业通过。下载的[第二次构建归档](https://github.com/RunlaiDeng/rldcoin/actions/runs/52025097154/artifacts/17942930951)共 1,721,347 字节，SHA-256 为 `875c095f452d40bd0c98a28448bb077f970f9e68ddc1969b5866bfb25a1aacc1`。归档只含两个 ELF 和 `build.json`，这三份文件与步骤 4、5 的对应文件逐字节一致。该归档的保留期是 30 天。

## 新版本实测值

| 文件 | 字节数 | 两台机器得到的 SHA-256 |
| --- | ---: | --- |
| native.elf | 3441832 | `94f81b3f3f9e29395ae3d4723165af4193552a0d32ddb42f976465b2ae63d5c1` |
| controller.elf | 1239092 | `727a2aa257a003d5c14ddde461db186a5f644c8bee54c7df2a15ca1e5c7eb78f` |
| native.bin | 3474256 | `acf925133001aeb660b076545ed91be7a766d69cdbe19647fa16a4fd266ba8c2` |
| controller.bin | 1271516 | `012b1ceb581f5f11e026dd967d6998ad498871217f590090bbe96158689c0242` |
| methods.rs | 441 | `7683fe63db1771dc78ed1fbcd4f08cd021575048d725b5cdb6941bed3fb5ceb9` |
| binding.json | 4969 | `9ec23eb7dd9ecbf19b8ea33a0c880bb6a88f522d26b44e657bf27ab5e290e30b` |
| build.json | 1168 | `c60dea8b535e24fdbb005f82211dcd646dae6720d3e862a310e591b506babf15` |

镜像 ID 由程序装载后的状态计算，和上表的文件哈希含义不同。

| 核验对象 | 结果 |
| --- | --- |
| 37 项输入的有序组合摘要 | `8320651bef560481f98f7abf06759b5d06c6d735ceb0bd0d11aafed50639d291` |
| v2 配置文件 SHA-256 | `4569c92d5033984611526bd527895d7487ef8514401fc42083c198a34ede56b8` |
| native_image | `7a91f59b140cbd1fa70b8fded95a04ad5f0fbda7b2730b391106e666e1510b7d` |
| controller_image | `b483107eaef488c8cc2b35d106c1731f0591b9166e3a38091497195e42c54dbf` |
| backend、control_root、verifier_parameters | 与历史配置三项一致 |

## 回归结果

[测试提交](https://github.com/RunlaiDeng/rldcoin/commit/3117f9f0e80b01181e708c4728ed75a5ec6032da)以 [dcb5056](https://github.com/RunlaiDeng/rldcoin/commit/dcb5056fed1af0dd5f702535bead5f1d33bd888d) 为父提交，包含上一轮恢复、存储、支付等修复。本轮另外统一了节点接收控制器终态的路径。回放同步区块也会更新索引，重复记录只登记一次，冲突记录不能替换先前结论。

| 检查 | 通过数量 | 范围 |
| --- | ---: | --- |
| 主机 Rust 测试 | 77 | CLI、钱包、矿工、节点、协议兼容性 |
| 证明器测试 | 3 | 重算嵌入程序的 ID 和摘要、嵌套回执解析、裸文件名输出 |
| 离线模型 | 55 | Rust 模型、付款证据、SQLite 预授权、合成发行 |
| 历史 A01 比较器自测 | 8 | 校验器正反例，仅测试工具逻辑 |
| 挖矿演示 | 5 | 离线界面状态与金额显示 |
| 独立支付研究副本 | 8 | 原有测试付款与预期账务输出字节摘要均未改变 |
| 合计 | 156 | 同一套件在不同机器、优化模式和重复轮次只计一次 |

另有 7 项拒绝检查，覆盖缺第二份构建、覆盖活动配置、跳过编译、开发模式、改动导入 ELF、改动对照 ELF、缺少内层锁参数。所有情况均失败退出，活动配置保持原样。

原有 17 处协议、17 处节点及 5 处 CLI 的 Clippy 警告已处理。全工作区执行 `cargo clippy --locked --workspace --all-targets --no-deps -- -D warnings` 通过。Guest 单独编译时发现的 3 处未使用导入已按目标平台区分。没有加入告警豁免。

GitHub 的[主机作业](https://github.com/RunlaiDeng/rldcoin/actions/runs/52025097154/job/160858178423)和上述 Release 作业分别通过，共覆盖 148 项。其余 8 项支付研究副本测试和 7 项拒绝检查在本地单独运行。后续提交到 main 和创建拉取请求都会执行两个作业。任何配置不符、第二次重建不一致、导入失败或项目 Clippy 警告都会让工作流失败。

## 使用边界

- Rust 源码调用方需要调整 `Amount::try_add`、`Amount::try_sub`、`merkle::branch_hash` 的计数参数、`Vault::sign_vote` 的引擎参数和相关枚举的 `Box` 字段。新增兼容测试核对了 15 个枚举变体的 CBOR 与 JSON 表示，以及 Merkle 分支和金额边界。
- 复现范围为 Linux x86_64 上的新版 Guest 与证明配置。导入 Linux 产物可以复核已经构建的字节，不能充当另一平台的独立编译。未复现 10 月历史二进制，未验证 macOS 原生构建、宿主二进制逐字节一致、实际生成付款证明或主网运行。
- [构建说明](../../../README.md#build-and-verify)列出复跑命令。[预合入工作流](https://github.com/RunlaiDeng/rldcoin/actions/runs/52025097154)提供独立的主机测试与构建日志。
