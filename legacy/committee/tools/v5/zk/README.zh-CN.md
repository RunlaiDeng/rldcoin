# RLD-Prover V5 分片与递归实验

本实验验证公开的 ML-DSA-65 测试公钥库存。当前账本仍使用 V4 的程序、签名、共识和发行规则。实验没有连接钱包、控制器或出块服务。下文中的“验证”只针对指定范围、名单或收据。仅凭库存证明不能授权资产，也不能证明验证人持有私钥。

## 结果与边界

| 测量范围 | 结果 | 验收范围 |
| --- | --- | --- |
| 两个独立公钥，各自证明后递归汇总 | 两个工作者各用两线程，含预检和复核共 398.95 秒。最终回执 223,688 字节 | [真实压缩回执](evidence/pair.receipt)对应原生位置 0、1。只有范围验证通过 |
| 4,096 键的单个分片 | 同一公开输出下，加入受检排序索引后，虚拟机用户周期从 34,399,226 降至 27,875,376，分段数从 200 降至 170 | 只计执行。填充周期减少 15%，未测完整求证费用 |
| 单验证人 32 个带索引分片 | [全部执行记录](evidence/all-shards.jsonl)共 5,440 段，1,426,063,360 个填充周期，运行 59.61 秒 | 两个池和最终名单只在宿主机复算，未生成完整准入证明 |
| 单验证人 32 片输入准备 | 在同一台共享机器上，原串行版一次用时 5.47 秒，调整后四进程一次用时 2.09 秒。两份计划所有文件逐字节相同 | 仅生成文件。合计 CPU 时间分别为 5.46 和 6.46 秒，等待时间缩短与总计算成本分开报告 |

[证明和执行记录](evidence/recursive-range.json)来自 [真实递归实验](https://github.com/RunlaiDeng/rldcoin/actions/runs/52611621450)和[全量分片执行](https://github.com/RunlaiDeng/rldcoin/actions/runs/52612589640)。两次使用相同程序和验证配置。第三方可以从保留的材料复验两键范围。最后一行及下述恢复演练另见[本地复测](evidence/recovery.json)。当前没有完整一人或四人的压缩准入回执。运行全量求证时还需承担逐片求证、递归汇总、全局查重和最终验证的成本。

## 任务与信任边界

每名验证人保留原生共识和跨域控制器各 65,536 个键位。每池 16 片，每片 4,096 个公钥。每个叶子承诺货币、域、验证人、池、对应纪元和绝对位置。跨池查重使用不含这些位置字段的公钥标识。身份公钥另外参与全局去重。程序按以下顺序验证。

1. 分片任务逐个读取定长公钥，计算有序位置树和按标识排序的清单。位置树保留原始键位。清单必须严格递增。Python 还使用 ML-DSA 库解析与回编码。虚拟机只处理 1,952 字节的固定编码。
2. 合并任务重建每一个连续子范围的公开输出，包括各自的树根和排序清单摘要。虚拟机通过 `env::verify` 请求核验同一镜像的子收据，再逐项归并。合并时检查总数与严格递增，避免跨分片重复。
3. 名单任务要求按身份排列的 1、4 或 7 名验证人，每人恰好两份覆盖 0 至 65,535 的完整池收据。所有池清单连同身份标识一起归并。只验证各个分片、各个池或各个验证人，均不足以推出全局唯一性。

范围和名单使用不同的输出标签。接收端先从本地可信配置独立选择程序及验证参数，再用 `plan.roster_journal(image, context, inventory.roster)` 重建名单预期值。完整验证必须要求 `ROSTER_VERIFIED`，拒绝 `RANGE_VERIFIED`。不能把工作节点附带的预期值或可执行文件当成验收依据。程序本身重新计算嵌入镜像的标识，仅接受指定参数的 RISC Zero 压缩收据，逐字节比对公开输出，再验证无未解决依赖的证明。

### 输入格式

整数使用大端。公共头部依次为 32 字节程序镜像、32 字节货币、32 字节域和两个 8 字节纪元。范围由 32 字节身份、1 字节角色、4 字节起始位置和 4 字节数量组成。角色 0 代表原生共识，1 代表跨域控制器。范围必须按数量对齐，数量必须为 2 的幂。外层另有一个由 SDK 写入的 u32 载荷长度。

| 首字节 | 公共头部之后的内容 |
| --- | --- |
| 1 | 范围和按原位置排列的公钥，最多 4,096 个 |
| 4 | 同上，追加每键 2 字节的分片内排序索引 |
| 2 | 范围、1 字节子任务数和依次排列的子树根与各自有序标识清单，子任务数取 2、4、8、16 |
| 3 | 1 字节验证人数和每人身份公钥、原生池根与有序清单、控制器池根与有序清单 |

排序索引来自不受信任的工作者。程序仍自行计算每个键的标识。给定 n 个索引，所有索引都小于 n，按索引读取的 n 个标识必须严格递增。因此重复索引、漏项、越界、重复公钥和乱序都会失败。两种模式的公开输出完全相同。单个 4,096 键分片的原始公钥为 7,995,392 字节，普通输入为 7,995,546 字节，带排序索引为 8,003,738 字节。七人名单合并输入约 28 MiB，程序不会在一个任务里载入所有原始池。

## 复测

在 [Linux 工作流](../../../.github/workflows/v5-inventory.yml)中，手动选择 `recursive` 可重新生成微型递归证明，选择 `all-shards` 可执行一名验证人的 32 个带索引分片。后者保留逐任务数据并由 [count.py](count.py) 检查完整性和分类。两条路径都会验证仓库中的归档收据。按工作流安装 Python 3.12、固定 Rust、客体工具链和带摘要校验的 r0vm。使用本地的可信工具链。Linux x86_64 上从仓库根目录运行以下命令。所有随机目录和测试资料都应留在仓库外。

```bash
set -euo pipefail
umask 077
LAB=$(mktemp -d)
python3 -m venv "$LAB/venv"
source "$LAB/venv/bin/activate"
python3 -m pip install --only-binary=:all: -r tools/v5/requirements.txt
cargo fetch --locked
cargo fetch --locked --manifest-path methods/guest/Cargo.toml
python3 -I -B tools/check-recursion.py
python3 -B tools/v5/zk/stage.py "$LAB/build"
(cd "$LAB/build" && cargo build --locked --offline -p rld-prover --example v5)
(cd "$LAB/build" && cargo test --locked --offline -p rld-protocol --lib v5_inventory::)
V5="$LAB/build/target/debug/examples/v5"
IMAGE=$("$V5" profile | python3 -c 'import json,sys;print(json.load(sys.stdin)["image"])')
python3 -I -B tools/v5/zk/recheck.py --runner "$V5"
```

构建阶段必须设置 `RLD_GUEST_TOOLCHAIN`。保持 `RLD_GUEST_ELF_DIR`、`RISC0_DEV_MODE` 和 `RISC0_SKIP_BUILD` 未设置。脚本只改动一次性副本，把实验程序放入副本的 native 位置。副本仅供构建 v5 示例，不能作为节点安装源，也不能用它改写现行协议配置。复核归档收据无需运行证明节点。新的执行或求证还要将 `RLD_V5_R0VM` 设为经校验的 r0vm 绝对路径。

```bash
for mode in tiny shard indexed; do
  python3 -B tools/v5/zk/plan.py --mode "$mode" --image "$IMAGE" --out "$LAB/$mode"
  "$V5" measure "$LAB/$mode"
done
cmp "$LAB/shard/shard.journal" "$LAB/indexed/shard.journal"
python3 -B tools/v5/fixture.py "$LAB/pools" --validators 4
RLD_V5_FIXTURE="$LAB/pools" python3 -B -m unittest discover -s tools/v5/zk -v
python3 -B tools/v5/zk/plan.py --image "$IMAGE" --mode full-indexed \
  --pools "$LAB/pools" --validators 4 --out "$LAB/full"
"$V5" host "$LAB/full"
```

公钥夹具种子公开，禁止用于真实资产。四人夹具与完整计划合计约 2 GiB。使用 `full` 可生成虚拟机自行排序的对照。命令 `host` 在本机逐项重算计划，输出 `HOST_ONLY`。命令 `measure` 只在虚拟机执行无子依赖任务，标记为 `EXECUTED_ONLY`，父任务保留 `HOST_ONLY`。两者均无可交付证明。

### 调整工作粒度

默认的 4,096 键任务适合可持续运行的机器。如果一个任务超出工作者的资源或时间预算，使用 `--leaf-keys` 将它拆成 256、512、1,024 或 2,048 键的等长任务，再按原位置递归合并。每个原始分片的公开输出和最终名单保持不变。小任务便于重试，也会增加递归层和回执数量。准备输入的 `--workers` 和实际求证的 `--workers` 彼此独立。

```bash
python3 -B tools/v5/zk/plan.py --image "$IMAGE" --mode full-indexed \
  --pools "$LAB/pools" --validators 4 --out "$LAB/split" --workers 4 --leaf-keys 1024
cmp "$LAB/full/roster.journal" "$LAB/split/roster.journal"
"$V5" host "$LAB/split" > "$LAB/host-only.jsonl"
```

四人情况下，原有 128 个分片拆成 512 个叶子任务，加上 128 个分片合并、8 个池和 1 个名单，共 649 个任务。若另行执行 `measure`，请将它输出的文件交给 `count.py RESULTS --validators 4 --leaf-keys 1024`，确保 137 个仅由宿主机计算的父任务不计入已执行分片。购置或租用计算资源前需先测量单任务完整求证成本。

### 并行求证、恢复和异机交接

```bash
python3 -I -B tools/v5/zk/schedule.py --runner "$V5" --engine "$RLD_V5_R0VM" \
  --workers 2 --threads 2 --timeout 600 --plan "$LAB/tiny" --receipts "$LAB/receipts"
"$V5" verify "$LAB/tiny" "$LAB/receipts"
"$V5" verify-root "$LAB/tiny/pair.journal" "$LAB/receipts/pair.receipt"
```

调度器会预检整棵任务树，只调度子任务已成功的父任务。每条记录中的 `PROVED` 表示新证明，`VERIFIED` 表示重验已有收据。整项成功需等最后的全计划复验退出码为零。超时或失败时终止仍在运行的任务进程组。重启可重复同一命令。写入采用临时文件、同步和不覆盖的原子发布。已存在但错误的收据会中止流程。可以用下述批量恢复方式保留已经验收的工作。数量、线程和墙钟限制不能替代内存、磁盘与进程组配额。

以下例子把已完成的子收据和父任务输入单独打包。工作方使用自己可信的执行环境，只返回生成的收据。示例使用本机不同目录模拟文件交接，不提供公网传输或自动付款。

```bash
python3 -I -B tools/v5/zk/exchange.py pack --plan "$LAB/tiny" \
  --receipts "$LAB/receipts" --name pair --out "$LAB/package"
"$V5" job "$LAB/package/plan" "$LAB/package/receipts" pair
python3 -I -B tools/v5/zk/exchange.py collect --runner "$V5" --plan "$LAB/tiny" \
  --receipts "$LAB/received" --name pair --candidate "$LAB/package/receipts/pair.receipt"
```

收集器把候选文件复制到私有目录，验证这份副本后原子发布相同字节。交接只传公开测试数据。任务清单披露任务名称和依赖。每个任务包包含该任务的输入、预期输出和直接子任务的输出及收据，不携带其他分片的原始输入。

同一运营方的多个调度进程可共享同一个本地计划和回执目录。调度器尝试逐个获取 Linux 文件锁，遇到正在求证的任务先运行其他已就绪任务。调度器意外退出时，仍在运行的任务进程继续持锁，所有拥有者退出后操作系统释放锁。残留的锁文件不代表任务成功。后续进程必须重新验证已有回执。该机制依赖支持同主机文件锁的本地文件系统，跨机交接使用独立目录。

### 从多个工作者的结果恢复

将各工作者返回的候选回执分别放在本地目录，文件名为计划中的任务名加 `.receipt`。传入可信计划和本地验证器。恢复命令不改源目录，输出目录必须不存在。脚本按来源次序在私有目录内逐份复验。对错位或失效的候选，尝试下一份副本。

```bash
python3 -I -B tools/v5/zk/recover.py --runner "$V5" --plan "$LAB/tiny" \
  --source "$LAB/receipts" --source "$LAB/package/receipts" \
  --out "$LAB/recovered" --workers 2
```

所有任务均通过独立复验且最终整套验证成功才输出 `PLAN_VERIFIED` 并返回 0。收到部分有效结果时输出 `PARTIAL`、缺失的任务名及被拒来源下标，返回 2。可把恢复目录传给调度器，继续求证缺失的任务。其他错误返回非零并停止。计划完整与账本授权是分开的检查，即使收到齐全的范围回执也不能当作名单准入。

复测使用真实的三份回执。第一组只含一份正确的叶子回执，还把同一份回执错放到了另一叶的位置。恢复器拒绝错位回执后只留下正确的一份。随后从另一个目录取得正确的第二个叶子和递归父回执，三项全部通过独立复核，调度器再次运行时没有新求证。

## 按设备调度

在 Linux 上运行 `schedule.py` 时，可为每个工作进程指定一个完整的 NVIDIA GPU UUID，通过 `--cuda-device`、`--cuda-engine-sha256` 和 `--min-free-vram-mib` 指定设备、经独立核验的 CUDA 版 r0vm 摘要和最低可用显存。每个实例只能用一个工作槽，多个实例可以共享同一回执目录与计划。进程启动前用 `/usr/bin/nvidia-smi` 复核设备与显存，在同一回执目录内排他锁定设备。工作者只接收被选中的 UUID。已有设备限制时，只接受明确列入允许列表的 UUID。

默认 CPU 版 r0vm 不能作为 GPU 执行证据。设备选择、锁、显存门槛和错误路径已用模拟设备测试。尚未在 NVIDIA 硬件上验证 GPU 利用率、证明时间或成本。每个工作者返回的回执仍须由独立验证器验收。
