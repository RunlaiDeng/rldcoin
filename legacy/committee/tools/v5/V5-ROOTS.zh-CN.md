# V5 双域账本证明与成本

**仍处于隔离验证阶段。** 证明和投递回执均无铸币、转账或退款权限。所有交易使用研究网络和公开测试种子，未接入真实钱包或变更主网。

## 证明边界

| 递归层 | 已由电路检查 | 仍由接收方检查 |
| --- | --- | --- |
| [金额与投票位置](evidence/paired/joint.json) | 两域金额算术和八条 16 层密钥路径 | 从本地库存核对根与配置，验证每份签名和证书 |
| [双域检查点](evidence/paired/ledger.json) | 前一层、七个规范编码的 SHA-256 检查点、域内前驱及状态根连续性、预留与导出引用、托管释放和金额衔接 | 创世、批次内容、授权、工作量和状态机执行 |
| [经济状态](evidence/paired/economic.json) | 前两层、源域 S5 和目标域 D2 的输出、服务及计数器，含 D2 空服务集合。检查叶子、计数、分叉方向、前缀、集合根及顶层状态根 | 其余状态集合及中间步骤的完整执行，确认所有者和收款条件合法 |
| [七个经济状态](evidence/paired/states.json) | 递归核验前一层并加入源域 S1 至 S4、目标域 D1 的三个经济集合，七个状态根全部匹配 | 签名、工作量、准入、共识和操作执行仍需完整历史 |

验证密钥固定了研究路由、委员会配置、金额和树形。输出标识、所有者、保障范围、兄弟节点和签名状态根取自实际数据。这个电路不能处理任意交易流。源域可花费余额为 10²⁴ − 98，服务锁定 11，目的域收款 86、手续费 1，目的域新增发行 0。

[独立复算](evidence/paired/maps.json)在七个状态中检查了 11 个输出、9 条服务记录、7 组计数器和 4 个空集合。空集合也必须提供顶层见证。[字节约束测试](evidence/paired/layout.json)覆盖 59 个不同哈希节点及填充位置，拒绝了 270 个变动。这是宿主侧的一致性测试，独立验证器另行验证证明。

[两域终态证明](evidence/paired/economic.proof)为 165,740 字节，接收端独立重放并拒绝了 53 组错误输入。[单独重建验证密钥和复验](https://github.com/RunlaiDeng/rldcoin/actions/runs/52692830120)已通过。接收方还需要 92,624 字节的历史包、可信策略、公开库存和验证程序。自研部分包括业务约束、递归组合和验证入口，底层使用锁定版本的 qp-plonky2 及其验证库。

[七状态证明](evidence/paired/states.proof)在上一层的基础上对其余五个检查点增加 114 个哈希节点，复用没有变化的服务记录。证明仍是 165,740 字节。接收端无需另取前面各层证明，但仍需两域历史、库存和本地策略。该证明的独立检查拒绝 85 个错误输入。[中间状态布局检查](evidence/paired/intermediate.json)另行拒绝 545 组变动。两类测试分别验证证明和宿主侧的字节关系。

[新增五状态的计时](evidence/paired/states-cost.json)以已生成的两域终态证明为输入。单独生成和内部检查用时 1,421.33 秒，消耗 5,368.76 CPU 秒，峰值内存 1,598,340 KiB。这是[另一台运行器上的增量计时](https://github.com/RunlaiDeng/rldcoin/actions/runs/52693059347)，不能把它与此前数据相加作为单机端到端实测。

## 成本实测

[同机对照](evidence/paired/membership-cost.json)比较了八条签名密钥路径。批量方案共享完全一致的子路径和有序子证明对，缓存限于一次生成中的同一电路。保留每次逻辑验证。八份证明分别交给原有检查器，轮换声明后全部被拒绝。

| 指标 | 八次独立生成 | 一次批量生成 |
| --- | ---: | ---: |
| 实际生成的子证明数 | 264 | 138 |
| 本地验证次数 | 264 | 264 |
| CPU 秒 | 3,666.87 | 1,834.83 |
| 墙钟秒 | 1,000.76 | 489.88 |
| 峰值驻留内存 KiB | 1,283,460 | 1,293,176 |

[单轮测试](https://github.com/RunlaiDeng/rldcoin/actions/runs/52687649695)先运行批量方案，再串行运行原方案。CPU 降低 49.96%，耗时缩短 51.05%，峰值内存上升 0.76%。用[计时工具](batched_paths/time_report.py)读取同次运行的 batch-timing 和 batch-kit 可复算。

[另一次独立运行](https://github.com/RunlaiDeng/rldcoin/actions/runs/52689975547)从签名历史开始，重新生成金额、八条路径、联合、检查点和两域终态证明，再由独立进程复核。[逐阶段计时](evidence/paired/pipeline.json)合计 3,989.00 CPU 秒、1,140.88 秒墙钟时间，约 19 分钟。终态约束与路径生成分别消耗 1,915.79 和 1,491.24 CPU 秒，合占 85.41%。包含各阶段重放和错误输入测试，未计编译、库存准备或最初生成签名历史的时间。机器与上一组对照不同。

此前 95.92% 的降幅只对应签名历史生成与重放。完整账本证明的成本只作性能观察，不设发布门槛。比较不同实现时，使用相同的执行与验证要求、硬件、输入和计费口径。

## 委员会与断联投递

[1+4 结算](evidence/committee/one-four.json)沿用原源域创世样本。目标域采用四人中三人签名。两套程序生成的库存、策略和历史逐字节一致。[三段投递](evidence/committee/exchange-tls.json)使用 37 次独立会话。[交接与重试](evidence/committee/secure.json)另用 16 次会话。换届提案要求离任与接任委员会各自有三票。旧证书和重新取得投递签名的错误放行记录均被拒绝，重复投递没有新增确认。

[4+4 结算](evidence/committee/four-four.json)使用单独绑定的研究配置。两域分别有四名验证者，各需三票。旧格式只计算必需签名就有 1,152,597 字节，超过 1 MiB 收据上限。新格式只传一次重复的控制器数据，附带规范编码承诺，验证时重新构造并执行完整控制器。没有提高收据上限或降低工作量难度。

在[固定公开工作量样本](evidence/committee/four-vector.json)上从两个空余额创世开始，源域导出文件为 938,155 字节，目的域最终文件为 809,105 字节。两套程序分别生成并验证，核对了完整签名历史、接收人 86、手续费 1 和目的域新增发行 0。三段投递分别使用 9、12、22 次双向认证连接，换届与恢复另使用 22 次，只产生一次本地签收。报告内 committee 字段只记录投票和容量预检。独立重放结果见 receipt 字段及[接收端报告](evidence/committee/four-receiver.json)。

此配置的[压缩历史包](evidence/committee/four-transcript.bin)为 206,352 字节。4+4 依赖完整重放。前面的七状态递归证明只覆盖 1+1 样本，二者不可互换。[复验工作流](../../.github/workflows/v5-single-copy.yml)从固定工作量样本重建消息并分别验证。

传输测试采用本机 AF_UNIX 套接字、TLS 1.3、双向 ML-DSA-65 证书及握手签名、X25519MLKEM768 混合密钥交换。每次连接核对双方证书摘要和协商结果，禁用会话复用。仅限 Linux、支持 TLS 消息回调的 CPython 和 OpenSSL 3.5 或以上版本。本地 SQLite 数据库只承担收件去重，防整库回退还需在独立介质保存最新检查点。

## 独立复验

在可信的验证分支检出目录运行以下命令。需 Linux、Rust 1.98.0、C/C++ 工具链及 Python 3.11 或以上版本。脚本使用临时目录，从本地策略和已验证的历史重建公开声明与验证密钥。

~~~bash
bash tools/v5/state_openings/reproduce.sh
~~~

[重新生成各层证明](../../.github/workflows/v5-economic-pipeline.yml)包含构建与计时命令。[账户见证复验](../../.github/workflows/v5-account-export.yml)与[跨域投递复验](../../.github/workflows/v5-cross-domain-tests.yml)覆盖历史、双向认证、换届、断线及错误输入。请从独立可信来源取得策略、库存和验证程序。研究库存含测试承诺，不具备生产密钥保密性。

### 单独复核 4+4 历史包

从仓库根目录运行，使用本地构建的程序和固定研究库存。只需检验这份公开样本，无需自行寻找新的工作量输入。

~~~bash
set -euo pipefail
d=$(mktemp -d)
v=tools/v5
e="$v/evidence/committee"
python3 -I -B "$v/compact_export/stage.py" "$d/host"
(cd "$d/host" && cargo +1.98.0 build --locked --release -p rld-protocol --example settlement_trial --example verify_pair)
bin="$d/host/target/release/examples"
export RLD_PUBLIC_INVENTORY="$d/src" RLD_DESTINATION_INVENTORY="$d/dst"
"$bin/settlement_trial" inventories
python3 -I -B "$v/compact_export/receive.py" "$bin/verify_pair" "$e/four-policy.json" "$d/src" "$d/dst" "$e/four-transcript.bin" > "$d/report.json"
cmp "$d/report.json" "$e/four-receiver.json"
~~~

## 当前实现与发布差距

[根工作区、客户端及分发包](../../docs/operations/NATIVE_V5.zh-CN.md)已移除 RISC Zero，旧版只用于隔离复现。新研究域使用 ML-DSA-65、固定证书和混合密钥交换。既有余额及历史没有自动导入。证明成本仅作测量。


1. 将创世、准入、全部签名和法定人数、工作量、槽位占用、状态转移与跨域冲突处理纳入通用压缩证明，消除完整历史重放依赖。
2. 独立评审全系统的密码实现、证明参数及密钥恢复流程，核验历史兼容与隔离策略。
3. 在独立运营的多节点间验证多笔并发、长期分区、跨域冲突、恢复及灾难演练。当前实验未接入星际链路。
