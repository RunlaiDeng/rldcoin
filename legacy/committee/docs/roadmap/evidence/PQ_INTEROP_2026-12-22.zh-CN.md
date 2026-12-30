# 2026-12-22：跨实现 PQ 互通与可复现性检查证据

隔离候选基线 `4899c23faa4c7276d0fa92652f5c225afa069c76`。主线、官网、白皮书、生产锁与实际货币网络均原样；未生成真实密钥、节点证明、付款、主网或钱包安装发布。

## 独立验签与确定性编码

- Rust 1.98.0、Libcrux ML-DSA 0.0.13 portable、minicbor 0.25.1；`cargo test --release --locked --offline` **11/11**，本轮额外加入有明确作用域的公开可重复固定夹具导出测试。
- 独立主动路径是 Python 3.12.16 [cbor2 6.3.0](https://pypi.org/project/cbor2/6.3.0/) 和系统 [OpenSSL 3.5.10 ML-DSA default provider](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/)。固定 cbor2 CPython 3.12 Linux glibc x86_64 wheel 的 SHA-256 对照 PyPI 实测为 `4f160b662059cc30ced4436fca332f4c27d0259698a5bde8373c9c6f829aabdf`；没有装入系统 Python。OpenSSL 使用公开公钥的标准 EVP API；没有实现/修改密码算法，不宣称 FIPS 模块认证或全部标准验收。
- `verify_interop.py` **4/4**：独立 CBOR 实现重建策略 ID、规范句与封包，精确匹配 Rust 的不同公开夹具签名者 3 票，OpenSSL 均通过；夹具封包 SHA-256 `9f67c95ae7010714e7adaa3e7e4e1d054e39b3df58b3ba100d501a6403eba06f`。OpenSSL 独立验同一组 NIST ACVP 15 例（3 接受、12 拒绝，与 Rust 及公开期望一致）；错上下文/消息/公钥/签名、CBOR 非最短/重复/逆序/错套件/错长/尾随/截断拒绝。不是两套完整客户端互联、不运行 RLD 账本、没有真实钱包签名、共识、guest 或最终性。
- 标准与原始样例：[NIST FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)、[NIST ACVP 固定公开样例](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204)、[RFC 8949 确定性编码](https://www.rfc-editor.org/rfc/rfc8949.html#section-4.2)。

## A01 与离线客户端验证边界

- [A01 溯源和待做独立复现清单](A01_PROVENANCE_AND_REPRODUCTION.zh-CN.md)仅读源码、编译收据及公开 CI。新增只读比较器 `check_a01_pair.py --self-test` 使用明确构造的双侧摘要 **4/4**；模型中原 Linux native/controller 镜像确会拒绝，重复平台、改期待值和无内层锁参数也拒绝。没运行新的 release 复现或现有真实文件对账；不能确定根因、不算 A01 通过。
- 未改前轮 HTML。已试真实受管渲染：本地文件协议策略拒绝；临时仅回环监听的独立 HTTP 预览，浏览器报告连接拒绝。已关停监听，无外部曝光。已有 Node 测试（按钮 DOM 桩、状态语义和 CSP）；实际浏览器可操作性及逐平台安装未验。不要将工具的访问失败算作页面功能失败，也不要宣称正式挖矿。
