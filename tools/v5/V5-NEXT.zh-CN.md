# V5 联合证明、排序成本与断联投递

> 以下为切换前的实验记录。当前版本见 [V5 默认构建](../../docs/operations/NATIVE_V5.zh-CN.md)。V4 复现实验在独立归档环境中运行。

后续已从有效工作量和签名创世跑通固定双域结算，并生成两域金额与八个签名密钥位置的联合证明。见 [V5 双域结算复验](V5-SETTLEMENT.zh-CN.md)。下文保留本阶段原始测量。

**验证分支实验，暂不发布。** 这次生成了可独立复验的联合证明。输入是四名验证者的公开测试库存、四步合成支付算术轨迹和一个控制器密钥槽位。测试证明不能用于收款、铸币、退款或结算。实验时的 V4 配置使用 RISC Zero 和 Ed25519。

## 这份证明覆盖什么

| 层次 | 已直接验证 | 接收端仍然需要 |
| --- | --- | --- |
| [排序](shards/shards.rs) | 524,292 个条目的非零、范围、严格递增、分片位置和原有分块承诺。每个新叶电路合并四个 512 项块，按原有布局哈希。 | 从可信来源取得完整原始库存，核对配置和所有密钥池后独立构造预期排序声明。 |
| [金额及准入日志](combined/README.zh-CN.md) | 递归验证排序和金额子证明。对最后的支付边界重算 154 字节规范 CBOR 准入日志的 SHA-256，校验货币、域、配置以及排序上下文。 | 完整账本仍须验证签名创世、工作量、法定人数、交易授权及状态转移。 |
| [密钥成员关系](membership/merkle.rs) | 按原生池或控制器池、验证者、初始轮次和槽位生成叶子，约束规范 CBOR 编码和 16 层 SHA-256 计算。测试覆盖槽位 23、24 和 65,535。 | 独立固定预期的验证者、池根、密钥承诺和配置。单个成员证明无法代替全部库存的准入。 |
| [顶层联合证明](link/link.rs) | 验证前两类递归结果与成员证明之间的联系。逐字核对描述符和日志，按同一个密钥的排序位置重新打开 512 项块、所有上层哈希及尾部条目，直至排序根。 | 不会据此认定该密钥签署了某笔交易。目的域收款和支付授权另行核验。 |
| [双账本复核](receipt/README.md) | 比对源域五步与目的域两步历史、预留、签名证书、实际发行量、服务费和入账。已测试签名创世及拒绝缺少有效铸币历史的合成样本。 | 尚缺从有效工作量、实际铸币到目的域成功入账的完整签名正向样本。 |

自研部分包括上述业务电路、递归组合、出证程序和独立验证入口。实验依赖锁定的 qp-plonky2 及其验证库。实验构建无需 RISC Zero。隔离程序使用 ML-DSA-65 的结果不能替代对默认账本、历史兼容、证明参数、密码库和整个系统的抗量子评审。

## 成本与资源

| 试验 | 旧实现 CPU 秒 | 新实现 CPU 秒 | 观察到的降幅 |
| --- | ---: | ---: | ---: |
| 同机 8,196 项，三次出证与聚合合计 | 516.03 | 234.80 | 54.50% |
| 同机同样本，加上生成验证密钥、构造声明和独立验证 | 551.06 | 276.79 | 49.77% |
| 四人 524,292 项，分片与聚合合计 | 11,329.93 | 6,464.85 | 42.94% |

两组基线均为上一版自研排序电路。未用 RISC Zero 完整证明作为分母。第一、二行来自同一组三对交错测试，均使用四线程，从四人有序流每隔 64 个位置取一项，再加末尾四项。单个进程的峰值常驻内存从 428.5 MiB 增至 735.4 MiB，排序证明从 134,936 字节增至 148,468 字节。新版的 CPU 节省伴随更高的内存消耗。

第三行使用两次独立的 CI 运行，机器不同，只作为规模参考。新版 8 个分片各有 65,536 项，合计 6,273.61 CPU 秒。批量聚合并处理最后四项用了 191.24 CPU 秒。独立验证已通过，两种实现的公开声明逐字节相同，旧版和新版验证密钥不能混用。计算从已排好序的流开始，未计入原始库存生成、网络、独立验证或完整账本执行。多台机器的墙钟时间没有相加。

比较完整证明成本时，在同一机器、同样输入、相同验证语义和安全要求下，从原始数据冷启动，覆盖准入、合法交易、签名与共识、递归、封装及第三方验证。复用旧证明、预排序或只看传输字节都无法反映完整开销。[现有对照工具](cost_gate.py)仅测量准入。

## 单一密钥样本与传输

选择第 4 名验证者的控制器池，槽位 65,535，排序位置 171,782，槽位和位置从零开始。将排序位置换成相邻行，保留两份有效子证明时，出证失败。独立验证器另外拒绝了 17 个变更后的声明、截断或替换证明。接收端重新生成的验证密钥和声明与出证端逐字节一致。[独立 CI 重新出证](https://github.com/RunlaiDeng/rldcoin/actions/runs/52678623316)与[归档样本复验](https://github.com/RunlaiDeng/rldcoin/actions/runs/52678756018)均已通过。两次生成的证明长度一致，证明文件的 SHA-256 不同。这里验证的是同一声明和验证密钥下的有效性，没有实现证明字节完全一致。

另对单人和四人库存的全部 10 个密钥池分别检查 0、23、24、255、256 和 65,535 号槽位，Rust 导出的 60 条路径与独立 Python 实现逐字节一致。这 60 次是原始路径核对，其中 3 条另外生成了成员证明。

| 传输对象 | 字节 |
| --- | ---: |
| 排序、金额、单个成员三个独立证明 | 148,468 + 134,848 + 148,740 = 432,056 |
| [联合证明](evidence/link-524292) | 149,300 |
| 加上三人 ML-DSA-65 传输签名、清单和三个帧头 | 159,764 |

相比直接发送三份子证明，证明本体缩小 65.44%。单独发送一条原始成员路径只需 712 字节。递归成员证明的用途是将原有哈希规则纳入联合电路，单独传输它会增加开销。

[断联模拟](deliver_link.py)假定接收端预置验证密钥、可信声明和任务路由。先投递最后一帧，重启中继和接收端，再逆序补传两帧。首次每跳字节数不含重传、请求、底层网络和可信材料的分发。重复帧不会重复确认。即使四名传输成员都签名，损坏的证明仍会被拒绝。实验只确认本地投递一次，未模拟真实航程，也未进行跨域兑付。没有消息抵达时不会自动做出付款或退款决定。

## 复验

从仓库根目录运行。需要 Python 环境已装好 [依赖](requirements.txt) 和 Rust 1.98.0。所有构建都在临时目录完成。以下命令先核对已保存的样本，再从原始公开测试库存重新构造本地输入和验证密钥。

```bash
set -euo pipefail
umask 077
d=$(mktemp -d)
v=tools/v5
export RAYON_NUM_THREADS=4 CARGO_PROFILE_RELEASE_LTO=false RUST_MIN_STACK=16777216
python3 -I -B "$v/link/stage.py" "$d/link"
(cd "$d/link" && cargo +1.98.0 build --locked --release --workspace)
bin="$d/link/target/release"
python3 -I -B "$v/check_next.py" "$bin"

python3 -I -B "$v/native/stage.py" "$d/host"
python3 -I -B "$v/transitions/install.py" "$d/host"
python3 -I -B "$v/transitions/install_export.py" "$d/host"
cp "$v/membership/export.rs" "$d/host/crates/protocol/examples/inventory_path.rs"
cp "$v/adapter/admission_stream.rs" "$d/host/crates/protocol/examples/"
(cd "$d/host" && cargo +1.98.0 build --locked --release -p rld-protocol --example admission_stream --example inventory_path --example flow_export)
host="$d/host/target/release/examples"
"$host/admission_stream" fixture 4 "$d/public"
inv="$d/public/admission.cbor"
python3 -I -B "$v/link/reproduce.py" "$bin" "$host" "$inv" --proof "$v/evidence/link-524292/proof"
python3 -I -B "$v/link/test_history.py" "$bin" "$host" "$inv"
```

下列命令使用已经验证的子证明重新生成顶层证明、测试错误排序位置，并单独重跑三对 CPU 测量。它们没有执行完整支付出证。

```bash
python3 -I -B "$v/link/reproduce.py" "$bin" "$host" "$inv" --out "$d/fresh"
read -r cur dom cfg < "$d/public/pins"
"$host/admission_stream" export "$inv" "$cur" "$dom" "$cfg" "$d/ids"
python3 -I -B "$v/compare_leaves.py" "$bin" "$d/ids" "$d/trials.json"
```

[签名历史入口](link/history.py)必须接收独立固定的标识、密钥位置、验证密钥摘要、签名证书和所需归档。它会拒绝此处使用的合成支付轨迹。若要重新生成底层证明，参见[四人分片流程](../../.github/workflows/v5-fused-roster.yml)、[成员证明流程](../../.github/workflows/v5-membership.yml)和[联合金额测试](combined/smoke.py)。

[本轮实测记录及运行链接](evidence/v5-next.json) · [逐次 CPU、墙钟和内存数据](evidence/v5-fused-pairs.json) · [上阶段基线](V5-STATUS.zh-CN.md)
