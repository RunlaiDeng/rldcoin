# 首次完整准入证明的 CPU 成本对照

[验收程序](cost_gate.py)用于核验单人、四人两种规模下，候选证明器的首次完整准入 CPU 成本能否分别降低至少 80%。当前适用于本仓库锁定的 RISC Zero 3.2.0 压缩证明配置和研究域准入接口。每位验证人有两个各 65,536 键的池。结果仅覆盖该程序绑定下的准入，不推算支付、全链或其他密码套件的成本。

## 运行

在同一台 Linux CPU 主机上使用经核验的本地原生程序。基线目录包含 `rld` 和 `rld-prover`，另一目录提供不同构建的 `rld-prover`。两者须使用相同的程序绑定及原生命令输出格式。示例的每 CPU 小时 0.05 美元是演示费率，执行前按实际计费口径调整。工作区留在仓库外。

```bash
umask 077
LAB=$(mktemp -d)
BASE=/opt/rld/baseline
NEXT=/opt/rld/candidate
python3 -I -B tools/v5/cost_gate.py \
  --bin-dir "$BASE" --candidate-prover "$NEXT/rld-prover" \
  --usd-per-cpu-hour 0.05 --scratch-parent "$LAB" \
  --threads 4 --segment-po2 19 --repeat 3 --timeout 3600 \
  --max-rss-mib 6000 --max-temp-mib 10000 --progress-seconds 30 \
  > "$LAB/comparison.json"
```

每次证明预算以秒计，按可用资源设置。完整基准默认需要 12 次成功的首次证明，可能需要很长时间。可先用下列短任务检查失败处理。它会生成完整单人见证并运行同一构建两次。预期进程因预算不足报超时，退出码为 1，报告中 `target_verified` 为假。

```bash
python3 -I -B tools/v5/cost_gate.py \
  --bin-dir "$BASE" --candidate-prover "$BASE/rld-prover" \
  --usd-per-cpu-hour 0.05 --threads 4 --segment-po2 19 \
  --validators 1 --repeat 1 --timeout 1
python3 -B -m unittest discover -s tools/v5 -p 'test_cost_gate*.py' -v
```

## 同一 V5 程序内的准入顺序对照

从已完成独立编译复核、含 V5 压缩证明配置的构建树根目录执行。此命令沿用同一份 `rld`、`rld-prover`、guest 和验证参数。启动前检查 `rld-prover admission-modes` 返回的 JSON 恰为 `{"modes":["reference","packed"],"profile":"RLD-V5-SUCCINCT-ADMISSION-1"}`，拒绝重复键、附加字段、错误顺序和非零退出码。若另给 `--candidate-prover`，必须指向同一文件。

```bash
umask 077
LAB=$(mktemp -d)
python3 -I -B tools/v5/cost_gate.py \
  --bin-dir "$PWD/target/release" --v5-admission-order \
  --usd-per-cpu-hour 0.05 --scratch-parent "$LAB" \
  --threads 4 --segment-po2 19 --repeat 3 --timeout 3600 \
  --max-rss-mib 6000 --max-temp-mib 10000 --progress-seconds 30 \
  > "$LAB/v5-admission-order.json"
```

必须显式传入 `--v5-admission-order`。基线进程使用 `RLD_V5_ADMISSION_ORDER=reference`，候选进程使用 `RLD_V5_ADMISSION_ORDER=packed`。启动器不沿用父进程中的该变量。两边从同一份规范见证开始，打包及排序产生的 CPU 用量包含在候选进程中。两个阶段均需真实生成压缩证明并独立复验。普通的双构建对照保持原验收标准。

## 读数和限制

- 每对试验先生成新的随机研究域、两池、签名和完整见证。双方使用逐字节相同的公开输入。每轮交替执行顺序，独立启动进程并新建 HOME、临时目录和输出文件。测试密钥随工作区清除。系统页缓存保留。测试不接收外来成绩、既有见证、收据或节点缓存。
- 两方沿用同一台机器、CPU 亲和性、线程、分段、资源预算、CLI、程序镜像和验证参数。每边运行原生求证、压缩、证明器自验和独立的 `rld domain assemble`。核对证明统计、回执文件及复验字节。执行计量、重放、局部范围、空索引或缓存命中均不能作为成功样本。工具要求可信、未使用外部缓存或远程计算的 CPU 版程序，不提供恶意二进制隔离或远程执行证明。
- `preparation` 是该对共用的一次实测预处理。计算各自单独运行的成本时，两边均按全额计入。每边的 `inclusive` 已含公开材料暂存、配置检查、完整求证、压缩和独立复验，无需另加 `independent_assembly`。CPU 时间包含本进程与已回收子进程的用户态及内核态时间。墙钟单列。构建安装、外部基准自检、GPU、电力、存储和网络费用未计入。
- 分别汇总每个规模所有轮次的 CPU 纳秒，乘以每 CPU 小时单价并除以 3,600,000,000,000，得到 `modeled_usd`。该值为同费率估算。两种规模均满足候选 CPU 总量乘 5 小于等于基线总量，才通过。判定使用整数，不对临界值取整。单规模、少于三轮或同一二进制的同模式自对照均不能通过。
- 首对失败后停止后续配对，保留已有观测和失败状态。超时或资源中断不会被当作一次完成耗时。只有 `PASSED` 返回 0。配置、机器或文件变化可能直接报错停止。报告本身无法替代重新执行。
- 跨程序配置需先独立复核数据编码、验证人和公钥唯一性覆盖、授权规则、公开输出与验证参数的等价性。若新配置改变了货币或域绑定，需另行设计配对输入并校验两方各自的程序和验证器。当前工具拒绝直接混比。
