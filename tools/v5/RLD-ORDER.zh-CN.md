# V5 公钥承诺排序证明

> 以下为切换前的实验记录。当前版本见 [V5 默认构建](../../docs/operations/NATIVE_V5.zh-CN.md)。V4 复现实验在独立归档环境中运行。

本实验不改变现行货币、主网开关、挖矿难度或账本验收规则。独立程序可以证明一组已承诺的 256 位标识非零、严格递增且无重复。它们无法仅凭 V5 配置根证明这些标识涵盖原始库存。账本继续要求规范 CBOR、SHA‑256 库存树和完整授权校验。任何排序证明都不能单独作为准入、支付或跨域结算凭证。

| 组件 | 它实际检查的内容 |
| --- | --- |
| [输入适配器](adapter/admission_stream.rs) | 本地重算货币、域及配置绑定，执行完整准入见证检查，重算原始库存树，排序并导出身份与两个签名池内的所有承诺 |
| [生成器](recursive/src/generate.rs) | 在电路内检查每个 512 项分片的取值范围、非零和严格顺序，输出带位置和上下文的证明 |
| [递归聚合器](recursive/src/aggregate.rs) | 在父电路中使用固定的子验证参数验证两份证明，要求上下文相同、位置相邻、长度相等且边界严格递增 |
| [独立验证器](recursive/check/src/main.rs) | 用本地信任的验证参数和完整预期声明校验根证明。该程序只依赖验证库及错误处理库，无需运行生成器或读取子证明 |
| [验证参数准备](order_policy.py) | 从受信任的描述符、原始公开库存及本地编译的程序重建预期声明，并校验验证参数的固定 SHA‑256 |
| [无虚拟机的重放构建](native/stage.py) | 单独构建 ML‑DSA‑65 研究节点，移除 RISC Zero 客户端、guest、外部证明进程和 Dalek 依赖。旧压缩回执直接被拒绝。重放需要完整公开数据和历史 |

三个程序的业务电路、验证策略、文件格式与递归组合由 RLD 实现。底层 PLONK、FRI、域运算和散列使用 [qp-plonky2 2.0.0](https://github.com/Quantus-Network/qp-plonky2) 及其验证库。独立验证指不同进程和独立来源的验证输入。两个进程共享底层密码学实现。这里不承诺零知识、完整系统抗量子安全或生产可用性。

## 复验已保存的公开样本

在仓库根目录运行。使用仓库固定的 Rust 1.98.0、Python 3.12 和隔离的 Python 环境。测试密钥来自公开种子，不能接收资产。授权验证方应使用自己审查并构建的二进制。请勿直接信任证明提供方打包的验证参数或声明。

```bash
set -euo pipefail
umask 077
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
python3 -m venv "$scratch/venv"
py="$scratch/venv/bin/python"
"$py" -m pip install --only-binary=:all: -r tools/v5/requirements.txt
export RAYON_NUM_THREADS=4
lab="$PWD/tools/v5/recursive"
bin="$lab/target/release"
vector="$PWD/tools/v5/evidence/order-8196"
(cd "$lab" && cargo build --release --locked --workspace)
(cd "$vector" && sha256sum -c SHA256SUMS)
"$py" -I -B "$lab/sample.py" "$scratch/ids" 1024
"$bin/rld-inventory" key 8196 "$scratch/vk"
"$bin/rld-inventory" claim "$scratch/ids" "$scratch/claim"
cmp "$scratch/vk" "$vector/vk"
cmp "$scratch/claim" "$vector/claim"
rm "$scratch/ids"
"$bin/rld-check" "$scratch/vk" "$scratch/claim" "$vector/proof"
```

该样本从 4 个公开测试身份和每人两个池各 1,024 个测试公钥导出 8,196 个承诺。测试上下文固定，和真实准入证书分离。原始输入为 262,304 字节，根证明为 134,936 字节，验证参数为 931 字节，声明为 206 字节。证明长度与所耗 CPU 时间分别度量。较小输入的证明可能比输入更大。

## 验证输入和分工

`RLD-V5-ORDER-2` 的输入是 32 字节上下文后跟大端字节序的标识，每个标识恰好 32 字节。正式测试库存使用规范准入 journal 的 SHA‑256 作为上下文。每个标识在电路中拆成一个 32 位和四个 56 位整数，逐个检查范围，按从低到高的借位比较完整数值。上下文拆成八个 32 位整数。公开声明以类型标签开头，随后依次编码上下文、起始位置、长度、首尾标识和四个摘要元素，共 24 个大端 64 位整数。每个叶子和父节点的散列都包含节点类型、上下文、起始位置与长度。

单人和四人的总长度分别为 131,073 和 524,292。主要部分包含 256 或 1,024 个分片，最后的 1 或 4 项与前面的边界一起在根电路中验证。排序后尾部的元素可以属于任意池，身份标识也参与全局去重。

- 整体运行可用 `rld-inventory prove STREAM PROOF`。每层复用一次编译的电路。
- 分片运行可用 `rld-inventory leaf START SHARD PROOF`。SHARD 只含本次上下文和 512 个标识，START 是以标识为单位的绝对下标。
- 独立聚合可用 `rld-aggregate CHILD_COUNT LEFT RIGHT OUT [FINAL_KEYS]`。普通层不传最后一项，只有根层可追加最后 1 或 4 个标识的原始字节。外层先校验子证明，电路内部也会验证两份子证明。
- 根验证使用 `rld-check TRUSTED_KEY TRUSTED_CLAIM PROOF`。验证器将公开字段与本地预期逐项比对，要求从零开始，拒绝截断、尾部附加字节、超限证明和不一致的声明。
- `rld-inventory claim` 只计算声明，不检查输入的来源或顺序。不能把证明方提交的列表或声明自行当作可信输入。对于相同测试描述符，独立校验方可复用已验证的参数和预期声明。

## 用完整测试库存重建声明

下面的命令接续上面的环境。首次准备需要原始见证，并在宿主机执行完整检查，不能计入轻量验证的优势。对公开样本以外的库存，三个预期 ID 必须从独立信任的配置取得。只有可重复的本地测试样本才可直接读取 fixture 写出的 pins。

```bash
"$py" -I -B tools/v5/native/stage.py "$scratch/host"
mkdir -p "$scratch/host/crates/protocol/examples"
cp tools/v5/adapter/admission_stream.rs "$scratch/host/crates/protocol/examples/"
(cd "$scratch/host" && cargo build --release --locked -p rld-protocol --example admission_stream)
a="$scratch/host/target/release/examples/admission_stream"
for n in 1 4; do
  d="$scratch/roster$n"
  "$a" fixture "$n" "$d"
  read -r currency domain config < "$d/pins"
  "$a" export "$d/admission.cbor" "$currency" "$domain" "$config" "$d/ids.bin"
  "$py" -I -B tools/v5/adapter/check.py "$a" "$d" "$n"
  "$py" -I -B tools/v5/order_policy.py --bin-dir "$bin" --admission-stream "$a" \
    --witness "$d/admission.cbor" --validators "$n" --currency "$currency" \
    --domain "$domain" --configuration "$config" --out "$d/trusted"
done
```

以下为单人库存的完整排序证明。大规模运行需要显著 CPU 时间。四人实验可将目录换成 `roster4`。

```bash
d="$scratch/roster1"
"$bin/rld-inventory" prove "$d/ids.bin" "$d/proof"
"$bin/rld-check" "$d/trusted/vk" "$d/trusted/claim" "$d/proof"
```

## 单人完整库存的排序证明

[固定公开样本](evidence/order-131073)包含 1 个身份标识、65,536 个原生池承诺和 65,536 个控制器池承诺。生成器对 256 个分片分别出证，聚合器执行 255 次双子证明合并，共 8 层递归。原始库存见证为 4,457,362 字节，排序后的输入为 4,194,368 字节。最终的 134,936 字节证明只覆盖排序关系，无法取代原始准入见证。

[完整计时记录](evidence/v5-order-131073.json)来自[独立运行](https://github.com/RunlaiDeng/rldcoin/actions/runs/52629066946)，使用 4 个 Rayon 线程。生成验证参数用了 6.477 秒，准备预期声明用了 0.101 秒，生成及递归聚合用了 685.895 秒，消耗 2,584.926 CPU 秒。移除库存与输入后，验证进程一次运行用了 0.005 秒。该组计时不含测试密钥生成、库存树校验、排序或域组装。

还在另一台机器上从公开夹具重建了单人和四人的验证参数、完整库存及声明。单人声明和参数逐字节一致，独立验证程序接受单人证明，使用四人参数和声明时拒绝。[四人最终递归证明](evidence/order-524292)已通过独立复验。8 个子树各包含 65,536 项，根还检查最后 4 项。完整 524,292 项对应的排序证明为 134,936 字节。接收端另需核验 17,827,252 字节原始库存。[最新验收记录](V5-STATUS.zh-CN.md)给出断联恢复、重算 8 个密钥池根、金额子证明和控制器重放结果。

按上文生成本地可信参数后，可以跳过耗时的再次出证，直接复验仓库内的单人证明。四人样本可相应替换为 `order-524292` 和 `roster4`。

```bash
saved="$PWD/tools/v5/evidence/order-131073"
(cd "$saved" && sha256sum -c SHA256SUMS)
cmp "$scratch/roster1/trusted/vk" "$saved/vk"
cmp "$scratch/roster1/trusted/claim" "$saved/claim"
"$bin/rld-check" "$scratch/roster1/trusted/vk" "$scratch/roster1/trusted/claim" "$saved/proof"
```

## 实测与复现

[三对成本记录](evidence/v5-order-cost.json)使用同一台共享 Linux 主机，固定 6 个 Rayon 线程，每次启动独立进程。第 1、3 对先测首版，第 2 对先测新版。输入是同一份 4,100 项公开测试列表，含 4 个身份和 8 个各取 512 项的池。两版都在输入已排序后开始计时，都需要重新编译验证参数、准备预期声明、证明、聚合和独立复验。六次均通过。不同轮次会受主机负载影响。

| 指标 | 8 个 32 位整数，首版 | 1 个 32 位和 4 个 56 位整数，新版 |
| --- | ---: | ---: |
| 三轮 CPU 时间合计 | 1,398.14 秒 | 744.62 秒 |
| 其中生成与递归 CPU 时间 | 1,251.95 秒 | 669.19 秒 |
| 三轮墙钟时间合计 | 304.73 秒 | 158.55 秒 |
| 峰值子进程内存中位数 | 809,536 KiB | 450,996 KiB |
| 独立复验墙钟时间中位数 | 19.14 毫秒 | 18.13 毫秒 |
| 证明字节数 | 148,516 | 134,936 |

累计 CPU 时间下降 46.74%。这里的两个比较对象都是独立排序电路。它不涵盖准备原始库存、验证准入规则和组装域的总成本。两版最后的声明及验证参数不兼容。复测时分别从 [首版](https://github.com/RunlaiDeng/rldcoin/commit/307eb6ca081f368a4f680bfcfd338493b6cb0ade) 和 [新版](https://github.com/RunlaiDeng/rldcoin/commit/9bbb1635427b85b2b978d3f0e9b3e922ecc3ff37) 编译两个版本，再用本分支的 `sample.py` 生成每池 512 项的输入，以 `measure.py BIN_DIR INPUT --threads 6` 逐次运行。顺序、程序摘要、每次子进程资源统计和输出摘要保留在记录中。

[无虚拟机节点记录](evidence/v5-native-host.json)来自两套独立的零余额研究网络。单人和四人配置分别同步 2 个和 5 个节点，核对准入签名、节点公告和 TLS 握手。两套网络都停在高度 0。公开测试库存的绑定和错配拒绝测试另行使用确定性测试数据。测试准备不会创建真实资产。

在上述隔离环境中，可以运行以下命令复验分段重放。要求 Linux、OpenSSL 3.5 以上和支持 ML-DSA 的 Python 依赖。请把临时账本目录放在 Git 之外。

```bash
(cd "$scratch/host" && cargo build --release --locked -p rld --bin rld)
for n in 1 4; do
  "$py" -I -B tools/v5/runtime/smoke.py --native --validators "$n" --bin-dir "$scratch/host/target/release"
done
```

## 验收边界

两个独立来源生成相同的验证参数和声明，有助于检验实现的一致性。宿主机仍需核验配置并重算库存树。宿主可以自行排序，也可以线性核验完整位置表，因此这条路径尚不能从既有配置根直接给出完整的准入压缩证明。下一步需要把库存与原始位置间的一一对应、规范树根及描述符的验证纳入所证明的关系。原生状态转换、支付授权、工作量、共识投票、控制器终局与历史交接仍需单独的等价证明和独立审查。

比较完整证明成本时，以同一工作负载下成功完成的测量为基线。每组需要包含见证准备、证明、递归、压缩、独立复验与域组装，并核对两个后端所证明的语义和输入规模。现有[同镜像对照工具](cost_gate.zh-CN.md)仅适用于旧后端。排序子证明、执行周期、全量重放、重复利用已有证明以及超时数据均不作为跨后端降本依据。
