# 公开预演网运行和 30 天观测

以下命令只用于无货币价值的 `mainnet-rehearsal-2`。它使用[拟议主网规则](../spec/V2.md)，有独立的网络 ID 和账本。本文不指定创世时间，也不启用货币网络。代码提交、构建成功、本机多进程联测和模拟时间测试都不能证明公网已启动或运行满 30 天。测试币没有货币价值，余额不带入主网。引导地址仅用于发现其他参与者，节点按自己的完整验证结果选择累计工作量最大的链。

## 启动前准备

建议在不同地区、不同运营商的至少三台独立主机运行常驻全节点，至少两位参与者自愿挖矿。另用一台具备独立网络出口的 Linux 主机观测。每台主机需要获得运营方授权，具备持续供电、校时、磁盘空间和符合主机提供方政策的运行条件。节点应可通过公网 IPv4 和 TCP 9736 访问。观测机只需出站访问。安装器不会修改防火墙、创建云资源、上传钱包或代替运营方发布地址。

脚本适用于使用 systemd 的 Linux 主机及 Python 3.10+ 标准库，包括 sqlite3。每台主机从已核对的同一提交构建，或使用同一发布版本的离线包。无需购买或开通云服务。请先核对来源与发布记录，尤其是在使用管理员权限安装本机服务前。

使用源码时，在仓库根目录执行：

```sh
cargo build --release --locked --bin rld
BIN=./target/release/rld
```

使用已核对的 Linux 离线包时，在解压目录执行：

```sh
python3 -IB tools/verify_release.py .
sha256sum -c SHA256SUMS
chmod +x ./rld
BIN=./rld
```

## 先核对本轮预演参数

由各参与者事先约定本次预演的 Unix 起始秒数 `START`，从独立渠道交换和复算 `REHEARSAL_ID`。同一时间的正式网络 ID 不可用于预演。所有主机使用相同的参数。请勿各自用本机当前时间生成。以下命令使用 Bash，在相应根目录执行。重新登录后须重新设置变量。

```sh
python3 -IB tools/soak.py candidate --start "${START:?}"
"${BIN:?}" --mainnet-candidate "$START" network
```

比较两份 JSON，确认 `domain=mainnet-rehearsal-2`、`monetary=false`、`candidate=true`、`development=false`、`testnet=false`、创世铭文、起始时间和发行上限一致。这里的 `testnet` 字段只识别`open-testnet-1` 公开测试网。将各方核对过的 64 位十六进制 `network` 值设为 `REHEARSAL_ID`。下列检查会复算完整参数并逐项比较客户端输出，核对调难窗口 8、初始难度 4、延迟阈值 60 秒、增量状态根和高度 3 可用的第二种签名等。服务安装器和观测器的两个固定参数必须一起放在子命令前。

```sh
PINS=(--mainnet-candidate "${START:?}" --network "${REHEARSAL_ID:?}")
python3 -IB tools/soak.py "${PINS[@]}" check-network --binary "${BIN:?}"
python3 -B tools/soak_test.py
python3 -IB deploy/install_testnet.py "${PINS[@]}" --binary "${BIN:?}" --show-unit node --bootstrap
```

桌面端可用 `python3 clients/open_node.py "${PINS[@]}"`，解压包中改用 `python3 open_node.py "${PINS[@]}"`。控制台会复核客户端的网络参数，显示“预演网”，默认仅监听本机，挖矿需主动开启。

挖矿仅需要公开收款地址。在个人设备上运行 `"$BIN" --mainnet-candidate "$START" wallet --wallet rehearsal-test.wallet`，独立备份钱包和口令。不要把钱包、口令或私钥传给节点或监控器。

省略两个参数时工具仅接受公开测试网络 `open-testnet-1`，客户端对应 `--testnet`。公开测试网的观测时间不计入预演网的 30 天观测期。不得让两个节点同时占用同一主机的 TCP 9736 端口。请使用独立主机或先停用旧服务并保留数据。

## 在独立主机上建立网络

以下 `A`、`B`、`C` 均为本轮实际授权的公网 IPv4 地址加 `:9736`。请先在相关主机设置对应变量。不要把示例当作已发布的引导点。下面的 `PAY_B` 和 `PAY_C` 是每位参与者自己的 64 位十六进制公开收款地址。

第一台主机 A 先启动验证服务，等待入站连接。它没有任何特殊协议权限。

```sh
sudo python3 -IB deploy/install_testnet.py --mainnet-candidate "${START:?}" --network "${REHEARSAL_ID:?}" --binary "${BIN:?}" node --bootstrap
```

第二台主机 B 连接 A，并在同步后挖矿。

```sh
sudo python3 -IB deploy/install_testnet.py --mainnet-candidate "${START:?}" --network "${REHEARSAL_ID:?}" --binary "${BIN:?}" node --seed "${A:?}" --mine-to "${PAY_B:?}"
```

第三台主机 C 使用两个入口。只验证时省略 `--mine-to` 及其地址。至少保留两台未裁剪的全量历史节点。

```sh
sudo python3 -IB deploy/install_testnet.py --mainnet-candidate "${START:?}" --network "${REHEARSAL_ID:?}" --binary "${BIN:?}" node --seed "${A:?}" --seed "${B:?}" --mine-to "${PAY_C:?}"
```

普通参与者可额外指定 `--prune-keep 8640`，保留至少 8,640 个近期高度的区块正文，按目标出块间隔约为一天。此参数会删除旧正文，启用前请备份或确认有可达的全量节点。裁剪后的节点不能为新节点提供从创世开始的完整同步，也不能直接执行全历史复核和导出。去掉该选项不会找回原正文。重新完整验证需要另建空目录，从完整节点或独立保留的完整档案重新同步。

服务以独立的系统动态用户运行。每次启动节点前会在该用户下运行 `check-network`，核对通过才启动。程序位于 `/usr/local/lib/rld-v2-${START}-node/`，账本位于 `/var/lib/rld-v2-${START}-node/ledger/`。安装器默认拒绝覆盖既有服务。核对替换内容后，可在角色名前传入 `--replace` 更新程序与服务并重启，账本目录保留。此选项要求数据库格式一致，不能用于账本迁移。切换至 `rld-pow/3` 时，先停机并另存原目录，再使用空目录或完整独立备份恢复，同步更新所有节点与监测程序。A 在收到其他节点的连接后可以同样显式配置 B、C 为引导点。建议记录每台机器的构建来源、所有者、地区和运行参数，检查系统时钟及可用空间。

```sh
systemctl status rld-v2-${START}-node
journalctl -u rld-v2-${START}-node -n 20
"${BIN:?}" --mainnet-candidate "${START:?}" status --peer 127.0.0.1:9736
```

从独立观察主机分别执行下列命令，确认可达、网络 ID 相同、链头正常推进、发行额和状态根一致。出块传播期间可在数秒后复核。

```sh
for addr in "${A:?}" "${B:?}" "${C:?}"; do
  "${BIN:?}" --mainnet-candidate "${START:?}" status --peer "$addr"
done
```

经过运营方同意，只发布已实际核验的公开节点地址及网络 ID。一般参与者可从独立渠道获取多个地址，并运行：

```sh
"${BIN:?}" --mainnet-candidate "${START:?}" node --seed "${A:?}" --seed "${B:?}"
```

## 初始节点退出演练

在源码目录运行 `python3 -B tools/mainnet_trial.py`，使用四个本机节点检查预演网的两种签名、分支重组、引导节点退出、冷同步和单份归档恢复。这些临时账本和本机样本不计入公网观测。

以下公开测试网演练仍用于回归验证节点缓存和联系人发现。

在源码目录执行 `python3 -B tools/autonomy_trial.py`。程序使用本机回环地址、临时目录和完整测试网工作量参数，结束后清理测试数据。分离签名时，加上 `--binary 无钱包节点路径 --signer 标准客户端路径`。

A 是唯一初始入口。B、C 通过 A 彼此发现，把地址写入各自缓存。所有进程停止后，A 永久退出演练。B、C 在原地址上仅凭缓存重启，签名机提交一笔转账，C 收到转播后重启挖矿。空白节点 D 仅通过 B 从创世同步，并提交一笔使用刚收到余额的付款。B 重启挖矿后，三方核对余额、手续费、序号及发行总额，D 再离线完整重放。

这项实验验证已连通的参与者能继续运行。新节点仍需通过其他参与者获取至少一个可达地址。若全网联系人缓存失效，运营者要重新交换地址。公网独立性还需在不同运营方、不同地区的真实机器上核对。

## 独立观察并保存证据

在独立观察主机运行。观察器只访问明确配置的节点，要求 3 至 8 个不同公网 IPv4 地址。地址数量不能证明运营方独立性。独立运营者还可以在其他网络部署第二套观察器，相互核对。

```sh
sudo python3 -IB deploy/install_testnet.py --mainnet-candidate "${START:?}" --network "${REHEARSAL_ID:?}" --binary "${BIN:?}" monitor --peer "${A:?}" --peer "${B:?}" --peer "${C:?}"
journalctl -u rld-v2-${START}-monitor -n 20
sudo /usr/bin/python3 -IB /usr/local/lib/rld-v2-${START}-monitor/soak.py \
  --mainnet-candidate "${START:?}" --network "${REHEARSAL_ID:?}" --db /var/lib/rld-v2-${START}-monitor/samples.db report
```

- 观察器每轮并行执行 `--mainnet-candidate "$START" status`，单次超时 12 秒，轮次间等待 60 秒。全部配置的地址中须有过半返回一致的非创世链头、高度、状态根、累计工作量和发行量。失联的地址仍计入分母。整段连续观测中，至少三个端点各自须有过与多数一致的样本。检查发行额为整枚且不超过区块数、已开放名额和总上限。起始时间之前不累计有效样本。预演网的累计工作量下界为区块高度，上界按初始难度 4、每 8 块最多翻倍和难度上限计算，允许首块随延迟降至 2 或 1。
- 从第一条有效样本开始，按 UTC 和单调时钟较短的经过时间计时。任一轮失去多数一致、观测机重启、相邻样本间隔超过 120 秒、时钟回退、两钟相邻差超过 5 秒或累计差超过 60 秒、累计工作量下降、相邻两轮同一链头却报告不同账本摘要或超过 10 分钟未观测到工作量增长均重新计时。短暂重启监控进程仅在同一系统启动周期内、满足以上间隔限制时保留进度。
- SQLite 保存最近 48,000 轮响应摘要，含各端点缺失标记、构建指纹、启动标识和时间。网络 ID、预演起始时间、程序、观察器、独立复算脚本或地址集合改变时拒绝复用同一证据库。先停观察服务，将原库完整保留在独立目录，再用新库开始另一轮。读取报告会按样本顺序重新计算，绝不把最后一次采样之后的空白时间计入。
- 检查 `last_sample.observed_utc_ms`、`streak_seconds`、`matching`、`reason` 和 `completed_30_days`。`retained_metrics` 按地址统计获得有效响应和与多数一致的轮次，并记录相邻观测最大时间差和各类计时状态次数。连续满足以上条件至少 2,592,000 秒后观察进程正常退出，节点仍运行。保留报告和数据库副本，并按节点复核断联、调难、资源消耗、跨地区恢复和转账记录。使用 `sudo systemctl disable --now rld-v2-${START}-monitor` 可停止并取消观察器自启。节点服务名为 `rld-v2-${START}-node`。
- 这是采样得到的网络可用性记录。单个节点中断不必然意味着整体中断。采样间的每秒状态、远端回复的真实性和观察者自身诚实性均需额外证据。远程状态无法给予共识权限，不能替代本地完整验证、独立安全审计或上线决策。

## 离线核对观测记录

保留原始 `samples.db`、观察器、同级 `verify_release.py`、本轮 `START` 与 `REHEARSAL_ID`、对应可执行文件和来源记录。观察服务正常退出后，在观察机运行下列命令。也可在独立核验机使用同一份观察器、客户端和数据库副本，调整文件路径。

```sh
MON=/usr/local/lib/rld-v2-${START}-monitor
sudo /usr/bin/python3 -IB "$MON/soak.py" --mainnet-candidate "${START:?}" --network "${REHEARSAL_ID:?}" --db /var/lib/rld-v2-${START}-monitor/samples.db \
  verify --binary "$MON/rld"
```

`verify` 只读取数据库并比对文件指纹，不执行提供的客户端。未达观测时长、末次样本时间晚于本机当前时间、采样断号或文件指纹不符时，会以非零状态退出。需要查看未完成的进度时使用 `report`。

`retained_metrics.observations_sha256` 覆盖配置和按序保留的样本。各方可通过独立渠道对照同一份样本的摘要。摘要不能证明数据的来源、真实性或不同 IP 背后有不同运营者。请保留独立运营日志，另行核对完整节点的账本重放结果。
