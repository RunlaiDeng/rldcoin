# Rldcoin V5 研发与复测

[V5 隔离运行环境与 V4 降本实测](runtime/README.zh-CN.md)包含 Rust 钱包、验证人签名、混合密钥交换、独立复验和节点共享回执。[默认构建](../../docs/operations/NATIVE_V5.zh-CN.md)已切换至 ML-DSA-65，只接受新建的 V5 研究账本，未启动主网。下文的公开库存与签名工具独立于 Rust 运行环境。

[集成验证与成本对照](INTEGRATION.zh-CN.md)汇总分段运行、压缩证明候选、[分片递归](zk/README.zh-CN.md)和[冷启动成本对照](cost_gate.zh-CN.md)的复测条件。

[不依赖 RISC Zero 的研究构建](RLD-ORDER.zh-CN.md)包含 ML‑DSA‑65 分段重放节点，以及独立的公钥承诺排序证明生成器、聚合器和验证器。排序证明可离线复验，不能单独授权真实账本的准入、转账或结算。

## 可复核的结果

| 验证人数 | 池公钥数 | 整体加载 | 4 进程分片 | 复用全部分片 | 采样峰值 RSS，整体 → 分片 |
| --- | ---: | ---: | ---: | ---: | ---: |
| [1](evidence/host-1.json) | 131,072 | 5.31 秒 | 1.70 秒 | 0.76 秒 | 285 → 129 MiB |
| [4](evidence/host-4.json) | 524,288 | 17.97 秒 | 13.24 秒 | 5.23 秒 | 1,051 → 129 MiB |

表内为同一组公开 ML-DSA-65 测试密钥的 **Python 宿主机库存检查**。整体加载基线读取整份原始公钥，直接构造每池 65,536 叶的树，最后全局排序。分片版以 4 个本地进程并行解析和建树，再逐级归并。两者以及复用检查返回的验证人名单和两池根逐字节相同。四人样本中，分片使进程组采样峰值 RSS 降低约 87.7%。该值只反映内存，不能据此计算证明费用、交易吞吐或主网确认时间。

测试使用共享 Linux x86_64 虚拟机，AMD EPYC 9V74，绑定 4 个逻辑 CPU，20 毫秒采样一次并加总进程组 RSS，共享页可能重复计数。每种模式分别启动新进程，一次观测，按表中顺序执行，不清系统页缓存，其他计算可能重叠。首次分片包括写入缓存。公开夹具生成、签名、共识和 zkVM 执行不在表内。原型要求每个公钥可被库解析并精确回编码，未证明提交方持有相应私钥。

[独立签名记录](evidence/signatures.json)覆盖 1,000 条不同的所有者语句、100 组原生提交及 100 组控制器提交。每组提交使用四名成员中的三份签名，合计验证 1,600 份签名。签名走 [FIPS 204](https://csrc.nist.gov/pubs/fips/204/final) 的 ML-DSA-65 库接口。另以本机 OpenSSL 命令行核验正确和错误上下文。这里没有执行 1,000 笔资产转账。

[真实证明器与准入测量](evidence/prover.zh-CN.md)单列完整执行、证明生成以及研究用重放。对照成本只有在相同硬件、见证、验证要求及重复次数下，两组均得到完整压缩证明并通过独立组装验证时才有意义。

## 库存与投票

- 每个角色保留 65,536 个键位，固定为 16 片，每片恰好 4,096 个 1,952 字节公钥，即 7,995,392 字节。身份公钥单独检查。名单人数为 1 到 127 的 3f+1，外部调用者提供完整的受信任名单。缺片、错误长度、重复身份及跨片、跨池、跨验证人的重复键均拒绝。
- [库存检查](inventory.py)将算法、货币、域、验证人、角色、对应纪元和绝对位置绑定到叶子。先做 12 层分片树，再做 4 层上层树。用于查重的键标识沿用 [Rust 研究实现](../pq-mainnet-research/src/strict_auth.rs) 的编码，不包含角色、验证人和位置，这使跨角色复用同一公钥也会被发现。算法假定 SHA-256 标识具有相应的抗碰撞性质。
- 汇总采用一名验证人内部的有序归并及跨验证人的第二次归并。身份公钥参与归并。逐一核对总数、严格递增性和临时文件摘要。每名验证人临时有序文件的有效载荷约 4 MiB。默认限制每次新增文件内容共 1 GiB，含本次缓存写入的保守估计。文件系统开销及既有缓存需另外计算。
- 初次验证忽略所有缓存。后续调用须传入**本地先前完整验证保存的承诺**。命中时仍读原始数据，检查上下文、片号和原始摘要，重新进行全局归并，并核对覆盖片根和有序标识的总承诺。缺失项单独重算。修改内容时拒绝。承诺与缓存不得由同一个不受信任的工作者提供。此处没有可移植的分片证明，不能替代远端验证。
- [签名](auth.py)固定算法、版本和用途，验证阈值、签名顺序和预期语句。[委员会验证](committee.py)从外部可信配置和高度计算原生索引，控制器使用原创建时的配置及池索引。测试覆盖最后一个键位和跨片边界。签名有效仍须由执行层检查状态、前驱、重复消费以及控制器终局。该实验使用独立的定长编码，不能作为 V4 CBOR 输入。

## 换届与兼容性

[交接签名实验](handoff.py)将旧、新委员会的签名分开，承诺同一份创世、检查点、状态、在途义务、发行索引和已发行槽位数。版本记录单独绑定程序、验证器、通信和证据格式。只允许本地预先批准的版本转换，版本不变时要求配置完全相同。边界材料、委员会和授权转换表必须来自验证方的独立视图。脚本只校验交接签名，不提供状态重放或共识终局，不会激活新算法。前后双方在本实验中均使用 ML-DSA-65。

## 本地复测

Linux，Python 3.12，使用独立虚拟环境。下列路径只装入公开测试数据。四人原始公钥约占 976 MiB。夹具种子公开，绝不可用于真实资产。生成在独立目录中，程序不会覆盖已有目录。

```bash
LAB=$(mktemp -d)
python3 -m venv "$LAB/venv"
source "$LAB/venv/bin/activate"
python3 -m pip install --only-binary=:all: -r tools/v5/requirements.txt
python3 -B -m unittest discover -s tools/v5
python3 -B tools/v5/fixture.py "$LAB/pools" --validators 4 --workers 4
python3 -B tools/v5/bench.py "$LAB/pools" --validators 1 --workers 4
python3 -B tools/v5/bench.py "$LAB/pools" --validators 4 --workers 4
python3 -B tools/v5/fixture_check.py "$LAB/pools" --workers 4
python3 -B tools/v5/signature_bench.py
```

若需复现表格中的 CPU 亲和性，给两条 bench 命令加上 `taskset -c 4-7`，或选择本机实际可用的四个逻辑 CPU。`fixture_check.py` 另做四人全量复核，删除一片缓存后重算该片，校验 127 片复用，修改某片根并要求拒绝，再分别对原生第 4,096 号和控制器第 65,535 号位置签名及验证。位置从零开始。

## 归档 V4 证明测量

按[V4 归档说明](../../legacy/v4/README.md)核对旧版程序，BIN 指向可信的 Linux 发布目录。3.0.6 旧域保留原始二进制、参数和历史证据，在隔离环境中读取。3.2.0 新建测试域，禁止把旧收据当作新收据。下列命令需要独立的私有工作目录，保留在 Git 之外。证明步骤可能耗时很长。

```bash
umask 077
BIN="$PWD/legacy/v4/target/release"
LAB=$(mktemp -d)
python3 -I -B legacy/v4/tools/pin-executable-profile.py --prover "$BIN/rld-prover"
RLD_V4_TEST_BIN_DIR="$BIN" python3 -B -m unittest discover -s tools/v5
python3 -I -B legacy/v4/tools/research-vm/genesis.py prepare --work "$LAB/domain" --bin-dir "$BIN" --validators 1
opts=(--work "$LAB/domain" --bin-dir "$BIN" --threads 4 --segment-po2 19 --progress-seconds 20)
python3 -I -B tools/v5/meter.py measure "${opts[@]}" > "$LAB/execution.json"
python3 -I -B tools/v5/meter.py prove "${opts[@]}" --repeat 3 > "$LAB/base.json"
```

`meter.py` 只复制允许的公开输入，工作副本和临时回执在退出时清理。失败时将终止状态和资源计数写入标准错误，退出码非零，不发布回执。独立的 `rld domain assemble` 重验通过后才记录完整准入。仅比较同一验证配置内的证明实现。在同一目录更换已核验且兼容的证明器后，重复最后一条命令并加 `--baseline "$LAB/base.json"`，将输出写入新文件。比较值为证明子进程墙钟时间的中位数，保留独立组装、CPU、内存和临时空间观测。兼容性变化或执行模式冲突时停止。程序不对任意外来报告背书。测试口令和私钥保存在原始准备目录，禁止分享该目录。

## 本机 CPU 调度器

[worker.py](worker.py) 实现节点已有的 `proof_executable` 接口。它只允许锁定的 3.2.0 二进制与完整的程序绑定。本机多节点可共用槽位。原生历史、Mint 索引和普通执行使用通用槽位。控制器先取专用槽位，再尝试通用槽位。忙碌超过 30 秒交还节点重试。文件锁随证明进程退出释放。节点仍逐一检查证明程序和公开执行结果，独立决定是否发布。此工具不联网，不读取矿工钱包，不增加发行，也不支付任何证明奖励。

在受信任的 Linux 研究机上，先用上面的命令核对 BIN。以下示例分配两个槽位，每个限制 4,096 MiB 虚拟地址空间，启动前检查至少 2,048 MiB 可用临时空间。根据机器可用量配置。可用空间检查无法替代磁盘配额，进程地址限制也不同于整机 RSS。保留现有节点超时和工作区预算。

```bash
export RLD_V5_WORKER_HOME="$(mktemp -d)"
install -m 700 "$BIN/rld-prover" "$RLD_V5_WORKER_HOME/rld-prover"
sha=$(sha256sum "$RLD_V5_WORKER_HOME/rld-prover" | cut -d' ' -f1)
printf '{"slots":2,"controller_slots":1,"threads":2,"address_mib":4096,"free_mib":2048,"segment_po2":19,"binary_sha256":"%s"}\n' "$sha" > "$RLD_V5_WORKER_HOME/worker.json"
"$BIN/rld" profile --prover "$PWD/tools/v5/worker.py"
```

仅在独立测试节点中把 `proof_executable` 指向该脚本的绝对路径，并确保节点进程继承上述工作目录设置。工作者不能替换节点验证逻辑。现有实验监督脚本默认清除自定义环境变量且使用原生程序。配额、目录与程序应由同一运营方维护，停机后再调整。此阶段未启用远程接单或 GPU。

[架构与验收矩阵](../../docs/roadmap/RLD_V5.zh-CN.md)列出正式协议的交接要求和后续工作。
