# 公开测试网运行和 30 天观测

本页是部署手册。代码提交、构建成功、本机多进程联测和模拟时间测试都不能证明公网已启动或运行满 30 天。测试币没有货币价值，余额不带入主网。引导地址仅用于发现其他参与者，节点按自己的完整验证结果选择累计工作量最大的链。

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

以下命令在相应根目录执行，重新登录后需再次设置 `BIN`。包内校验文件只能检查文件是否一致，不能单独证明来源。将 `--binary` 放在服务角色名前。

```sh
"${BIN:?}" --testnet network
python3 -B tools/soak_test.py
python3 -IB deploy/install_testnet.py --binary "${BIN:?}" --show-unit node --bootstrap
```

核对 `domain=open-testnet-1`、`development=false`、`monetary=false`、发行上限 40.96 亿 RLD。网络 ID 为
`17de0fa7768f711175ee0476ba89dd90f68ea5176bb972bcf79666f62a50abc0`。
挖矿仅需要公开收款地址。在个人设备上运行 `rld --testnet wallet --wallet test.wallet`，独立备份钱包和口令。不要把钱包、口令或私钥传给节点或监控器。

## 在独立主机上建立网络

以下 `A`、`B`、`C` 均为本轮实际授权的公网 IPv4 地址加 `:9736`。请先在相关主机设置对应变量。不要把示例当作已发布的引导点。下面的 `PAY_B` 和 `PAY_C` 是每位参与者自己的 64 位十六进制公开收款地址。

第一台主机 A 先启动验证服务，等待入站连接。它没有任何特殊协议权限。

```sh
sudo python3 -IB deploy/install_testnet.py --binary "${BIN:?}" node --bootstrap
```

第二台主机 B 连接 A，并在同步后挖矿。

```sh
sudo python3 -IB deploy/install_testnet.py --binary "${BIN:?}" node --seed "${A:?}" --mine-to "${PAY_B:?}"
```

第三台主机 C 使用两个入口。只验证时省略 `--mine-to` 及其地址。至少保留两台未裁剪的全量历史节点。

```sh
sudo python3 -IB deploy/install_testnet.py --binary "${BIN:?}" node --seed "${A:?}" --seed "${B:?}" --mine-to "${PAY_C:?}"
```

普通参与者可额外指定 `--prune-keep 8640`，保留至少 8,640 个近期高度的区块正文，按目标出块间隔约为一天。此参数会删除旧正文，启用前请备份或确认有可达的全量节点。裁剪后的节点不能为新节点提供从创世开始的完整同步，也不能直接执行全历史复核和导出。去掉该选项不会找回原正文。重新完整验证需要另建空目录，从完整节点或独立保留的完整档案重新同步。

服务启动时以独立的系统动态用户运行。程序位于 `/usr/local/lib/rld-testnet-node/`，账本位于 `/var/lib/rld-testnet-node/ledger/`。安装器默认拒绝覆盖既有服务。核对替换内容后，可在角色名前传入 `--replace` 更新程序与服务并重启，账本目录保留。A 在收到其他节点的连接后可以同样显式配置 B、C 为引导点。建议记录每台机器的构建来源、所有者、地区和运行参数，检查系统时钟及可用空间。

```sh
systemctl status rld-testnet-node
journalctl -u rld-testnet-node -n 20
"${BIN:?}" --testnet status --peer 127.0.0.1:9736
```

从独立观察主机分别执行下列命令，确认可达、网络 ID 相同、链头正常推进、发行额和状态根一致。出块传播期间可在数秒后复核。

```sh
for addr in "${A:?}" "${B:?}" "${C:?}"; do
  "${BIN:?}" --testnet status --peer "$addr"
done
```

经过运营方同意，只发布已实际核验的公开节点地址及网络 ID。一般参与者可从独立渠道获取多个地址，并运行：

```sh
"${BIN:?}" --testnet node --seed "${A:?}" --seed "${B:?}"
```

## 独立观察并保存证据

在独立观察主机运行。观察器只访问明确配置的节点，要求 3 至 8 个不同公网 IPv4 地址。地址数量不能证明运营方独立性。独立运营者还可以在其他网络部署第二套观察器，相互核对。

```sh
sudo python3 -IB deploy/install_testnet.py --binary "${BIN:?}" monitor --peer "${A:?}" --peer "${B:?}" --peer "${C:?}"
journalctl -u rld-testnet-monitor -n 20
sudo /usr/bin/python3 -IB /usr/local/lib/rld-testnet-monitor/soak.py \
  --db /var/lib/rld-testnet-monitor/samples.db report
```

- 观察器每轮并行执行 `--testnet status`，单次超时 12 秒，轮次间等待 60 秒。全部配置的地址中须有过半返回一致的非创世链头、高度、状态根、累计工作量和发行量。失联的地址仍计入分母。
- 从第一条有效样本开始，按 UTC 和单调时钟较短的经过时间计时。任一轮失去多数一致、观测机重启、相邻样本间隔超过 120 秒、时钟回退、两钟相邻差超过 5 秒或累计差超过 60 秒、累计工作量下降或超过 10 分钟未观测到工作量增长均重新计时。短暂重启监控进程仅在同一系统启动周期内、满足以上间隔限制时保留进度。
- SQLite 保存最近 48,000 轮响应摘要，含各端点缺失标记、构建指纹、启动标识和时间。程序、观察器或地址集合改变时拒绝复用同一证据库。先停观察服务，将原库完整保留在独立目录，再用新库开始另一轮。读取报告会按样本顺序重新计算，绝不把最后一次采样之后的空白时间计入。
- 检查 `last_sample.observed_utc_ms`、`streak_seconds`、`matching`、`reason` 和 `completed_30_days`。`retained_metrics` 按地址统计获得有效响应和与多数一致的轮次，并记录相邻观测最大时间差和各类计时状态次数。连续满足 2,592,000 秒后观察进程正常退出，节点仍运行。保留报告和数据库副本，并按节点复核断联、调难、资源消耗、跨地区恢复和转账记录。使用 `sudo systemctl disable --now rld-testnet-monitor` 可停止并取消观察器自启。节点服务名为 `rld-testnet-node`。
- 这是采样得到的网络可用性记录。单个节点中断不必然意味着整体中断。采样间的每秒状态、远端回复的真实性和观察者自身诚实性均需额外证据。远程状态无法给予共识权限，不能替代本地完整验证、独立安全审计或上线决策。
