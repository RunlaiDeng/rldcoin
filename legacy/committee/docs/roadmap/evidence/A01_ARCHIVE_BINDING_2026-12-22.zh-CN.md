# A01 证据复验：禁止归档与报告平台错配

2026-12-22，基线 `4c77c2aacde81eb1145983fb604001e9246ad4e7`。这是审计辅助脚本的记录与原归档一致性修复，不是对生产 native/controller Committed Image 的修改，不代表 A01 已通过。

## 实际复现

旧 [A01 检查器](../../../tools/pq-mainnet-research/a01/check_a01_pair.py) 把 guest 工具链归档摘要与其他普通摘要同样只检查 64 位、非零字符串格式。用**实测的官方 Linux 包 SHA-256**构造标记为测试的两份报告：Linux 报告写对，macOS 报告误登记了同一个 Linux 归档摘要。旧脚本仍进入 `RECORDED_FIELDS_MATCH_ONLY`。原脚本的 `a01_passed_by_this_script:false` 一直有效；遇到这种资料错配不能说两次正式构建一致。

## 修复及实测

- 固定 [RISC Zero 官方 Rust guest r0.1.88.0 归档](https://github.com/risc0/rust/releases/expanded_assets/r0.1.88.0)，按上游二进制平台三元组分开检查。这不是规定两平台必须使用同一字节的工具；恰恰相反，Linux x86_64 和 macOS arm64 的官方包不同。未在本表审核的平台明确拒绝。
- 仅在调用者提供已获授权的本地归档路径时重算原始文件的实际大小和 SHA-256。脚本流式读取、无网络、无解压、无执行。不提交文件时保留“只比较字段”：输出只列本次真正读取并重算的归档。单文件自检输出 `GUEST_ARCHIVE_BYTES_MATCH_ONLY`，不是构建、prover 或 A01 通过。
- 实际离线回归 **8/8**（含原 Linux 两程序镜像不符仍拒绝、已发布 profile 锁保持不变、重复记录仍拒绝；新增报告平台/摘要错配、未审平台、原件字节与可选文件的验证）。同一错配报告现在明确报 `second:guest_toolchain_archive_platform_mismatch`。
- 实际重新读取本地官方 Linux 包 **490,849,318 bytes**，SHA-256 `222651797ba58f0bafd959191a48d23b35b3266d9e082fc49fb4d84733064fce`。把同一原档错作为 macOS 原档做工具自检时拒绝。两份测试报告加真实 Linux 原档跑完整 CLI，结果只计 `first` 为读取并核验过；没有 macOS 原档，所以不记实际 Mac 原档通过。

[脱敏原始验收输出](A01_ARCHIVE_BINDING_2026-12-22.log)。已知发布 profile 文件 SHA-256 仍是 `ecb5203df68518bec3048b46aef34986a50c40acfb8c3aec91c1ad903914f4fa`。本轮未重跑 release build、proving、A02 或主网，未修改生产代码或正式锁；仍需原发布 native/controller 组合程序与独立真实重建。共享机未再重跑真实 proof。
