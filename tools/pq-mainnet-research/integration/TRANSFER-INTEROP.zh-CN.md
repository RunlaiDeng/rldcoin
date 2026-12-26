# 两笔 ML-DSA-65 研究转账的独立验证器互操作

基线 `b1aecf2b5760f29482e41493092bd5f35a6db927`。已有 [严格授权信封互操作](../../../docs/roadmap/evidence/PQ_INTEROP_2026-12-22.zh-CN.md) 使用另一套专用上下文和消息格式。本次只检验实际隔离转账状态机生成的第一笔及收款后再花的第二笔，不把授权信封的结果当转账结果。

- 锁定 Rust 1.98.0、Libcrux 0.0.13，通过既有 `prepare.py` 建立隔离副本；宿主研究测试 **8/8**。四份正向用的公开 CBOR 原始字节与 [既有固定哈希](GUEST-CHECKPOINT.zh-CN.md) 完全一致。
- 用固定 cbor2 6.3.0 逐份解码并按 canonical CBOR 独立重编码；逐个核对两个请求的货币、配置、批次、输入所有者、公钥承诺，以及首笔输出 ID 和状态根到第二笔的衔接。这里使用固定宿主 journal 中的旧状态根进行消息重构，没有在 Python 实现新状态机或重算完整状态树。
- 分别从两份真实请求重建签名消息，在 Linux x86_64 上用 [OpenSSL 3.5](https://docs.openssl.org/3.5/man7/EVP_SIGNATURE-ML-DSA/) 的 3.5.10 default provider 交叉验证。第一笔两份签名、第二笔一份签名共 **3/3** 成功；逐份分别改用另一研究授权上下文、另一笔付款消息、错误前驱或另一所有者公钥，**12/12** 不匹配均拒绝。正常 Python 3.12.16 与 `-OO` 结果相同。把 provider 调用错误计作失败，而不计作预期拒绝。
- 仅适用于现有固定的公开人工夹具。没有产生、导出或接触真实密钥，不运行节点、guest/prover 或资金转移；不证明共识迁移、真实网络、链上结算、主网、A01/A02、证明收据或 [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) 合规认证。FIPS 203 的密钥封装和 FIPS 205 的另一类签名不是本轮验收范围。

| 研究步骤 | 合成金额 | 独立重构消息 SHA-256 |
|---|---:|---|
| 首笔 | 97 | `387d829edda50c5e8579b7574d6e8a933d0eeb9cbb8b13954e206e7f694be670` |
| 再花 | 94 | `2cd1e1646c4a390faf0cc0f447380d74bb6fa607f7481ca688b23f9f0d4c4eef` |

## 复跑

从仓库根目录运行。需 Rust 1.98、可用的锁定依赖缓存、OpenSSL 3.5.x 头文件及 libcrypto、Python 3.12。预取依赖和 [现有固定 wheel](../interop/requirements-linux-cp312.txt) 后可以离线完成。仅使用公开测试夹具，勿把任何真实材料传给测试。

```sh
base=$PWD/tools/pq-mainnet-research
work=$(mktemp -d)
mkdir "$work/fixtures"
python3 -B "$base/integration/prepare.py" --destination "$work/host"
(cd "$work/host" &&
  RLD_PQ_FIXTURE_OUTPUT="$work/fixtures" cargo test --release --locked --offline \
    -p rld-protocol --lib pq_transfer::tests)
python3 -m pip install --no-index --no-deps --find-links "$WHEEL_CACHE" \
  --require-hashes -r "$base/interop/requirements-linux-cp312.txt" --target "$work/python"
cc -O2 -std=c11 -Wall -Wextra -Werror "$base/interop/openssl_verify.c" \
  -o "$work/openssl_verify" $(pkg-config --cflags --libs openssl)
PYTHONPATH="$work/python" python3 -B "$base/integration/verify_transfer_interop.py" \
  "$work/openssl_verify" "$work/fixtures"
```
