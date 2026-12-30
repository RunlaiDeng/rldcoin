# Rldcoin：抗量子本地转账状态机接入（隔离研发）

2026-12-22。基线为 [候选 e20b2b6](https://github.com/RunlaiDeng/rldcoin/commit/e20b2b6bcef9cb1e7462fd7e96a7cb0e8b72b6ce)；成果只放研究目录。**没有连接节点、提交真实交易、修改货币共识、产生具有价值的代币、生成可用于主网的证明或通过 A02。**

## 实际接入

- `prepare.py` 校验基线的两份锁和关键宿主源文件摘要，把原 `rld-protocol` 复制到新临时目录。只往副本接入真实的 `State::execute_batch → apply → LocalTransfer → input_parts`，而非重写转账规则。测试创设状态由人工生成，绝非从正式创世或有效验证人收据导入。
- 指定的无价值货币配置、域、创世锚点及非零前驱才允许通过。仅允许单笔 `LocalTransfer`，应用单独研究关系标签、钥匙承诺标签和签名上下文；不能用于原生或控制器正式信任根，也没有其它命令的 fallback。向旧节点导入这些组合不在许可范围。
- 合法输入由已存在的 UTXO 所有者指向签名阈值及公钥承诺；固定 `version=1, suite=1, 1952 字节公钥 + 3309 字节签名` 由 Libcrux ML-DSA-65 portable 功能验证。原协议 canonical CBOR 继续用于操作、批和夹具封装；账户不用声称自己拥有的公钥覆盖实际承诺。签名绑定货币、域、创世锚点、配置、旧状态根、前驱、下一批序号、操作 ID 和所有者策略。最大 4 个输入、8 个签名、192 KiB 夹具；该限制只适用于研究配置。
- 原覆盖约束、服务费／工作作者费用／归档费、金额守恒、接受后的 UTXO 状态转移继续运行。重播研究夹具明确拒绝（正式代码的同字节幂等语义未改）。研究夹具的验证人配置不变，**尚未**迁移验证人、域控制器、创世、账户迁移、证明系统或真实网络。

## 本轮实测

主机 Linux x86_64，Rust/Cargo 1.98.0，Libcrux 0.0.13、RISC Zero 3.0.6，指定隔离锁 `--locked` 本机离线运行 **6/6 通过**：

1. 第一笔成功移除 100 单位无价值输入，收款得到 97；第二笔精确消费该收款 UTXO，再输出 94。每笔余下的 3 均进入原费用机制；minted/retired 不变。
2. 用真实 canonical CBOR 走与研究 guest 源码共用的 `execute_fixture` 调用入口，在宿主得到与直接执行相同的状态根；拒绝尾随数据和超限载荷。
3. 拒绝旧 Ed25519 长度、未知套件、门槛不足、重复签名、公钥承诺不匹配。
4. 拒绝修改域、错域签署、改变前驱、改变状态／序号、篡改操作、重复事务和重新编号后重花旧输出。
5. 正确授权也不能增发输入外金额或略过原归档费用。
6. 拒绝非无价值测试配置、批含两笔和签名预算超限。

公开确定性夹具摘要（从测试按需重新生成，不需要钱包或密钥文件）：

- `request.cbor`：13,252 字节，SHA-256 `85fcb0d3afc3e301fc6ec74c498bce85b5fcece419159ea68d2bf888aae2a987`
- `expected-journal.cbor`：257 字节，SHA-256 `53d5c7712eb166c3507101e8291925a46cbb4bf80528930cf7c89b27f5eb4623`

首次空锁解析返回 `version 3.0.6 is yanked`，正常复制既有工作区锁到临时目录后，Cargo 保留其版本／摘要，额外解析 PQ 依赖，仅形成独立的 `Cargo.research.lock`。没有更改生产锁。主线 guest 锁与宿主锁天然不同（例：`ruint` 1.17.2 vs 1.20.1），应独立保留 guest 基线，不把宿主锁强塞过去。

已有研究 guest 程序调用同一入口，但普通宿主工具链尝试 `riscv32im-risc0-zkvm-elf` 时缺 `core`/目标 sysroot，未在该环境中编译、执行 guest 或产出证明；正式 guest 可用后仍需以同一输入比对完整 journal，并验证资源上限。不用旧 A01 profile 接纳该研究入口，也不改正式镜像锁、不部署。跨节点 A02 仍需单独通过真实无价值网络付款及收款后再花。

## 复现宿主测试

```sh
out=$(mktemp -d)
python3 tools/pq-mainnet-research/integration/prepare.py --destination "$out/isolated"
mkdir "$out/artifacts"
cd "$out/isolated"
RLD_PQ_FIXTURE_OUTPUT="$out/artifacts" cargo test --locked -p rld-protocol --lib pq_transfer::tests
sha256sum "$out/artifacts/"*.cbor
```

Cargo 在新机器上可能先需补齐锁定依赖；有缓存时可加 `--offline`。只需本地执行测试，不联网上链。客体源码位于 `pq_guest.rs`，不要用宿主 shim 运行来伪证 zkVM。


更新：见 [研究 guest 验证断点](GUEST-CHECKPOINT.zh-CN.md)；两种上游工具已验证且真实 guest 目标编译已尝试，但云机清空前未有客体结果。

更新：实际补完、修复并通过严格上限的 [RISC Zero guest 6/6](GUEST-EXECUTION.zh-CN.md)；本页中的未运行/掉线说明是此前断点，不是最后状态。
