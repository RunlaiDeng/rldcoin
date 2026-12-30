# P0：A01 Linux 构建记录（未通过一致性验收）

干净检出 `7a63a391b3b142d581657e1d2f905609a2008813`，Linux x86_64，Rust 1.98.0、RISC Zero guest Rust 1.88.0-dev（官方发行资产完整性已核对）、CMake 3.31.6。节点格式检查、锁定依赖下的节点检查与构建通过。首轮全工作区构建遇到供应商依赖下载错误；改用同一供应商的官方镜像内容并核对其预期摘要后，`cargo +1.98.0 build --workspace --locked -j2` 通过。未关闭完整性检查或修改仓库锁定值。

实际运行所编译的 `rld profile` 和 `rld-prover profile`。节点报告与仓库规格的五项配置全部一致。实际证明器的 backend、control_root、verifier_parameters 一致；controller_image、native_image 不一致。Linux 编译成功，但 A01 一致性验收未通过。macOS 未复现；未执行端到端证明、付款或主网验证。
