# Rldcoin V5 桌面研究客户端

**主网尚未启动。** 桌面包仅支持离线预览或新建的 V5 研究域，所有研究单位均无货币价值。构建器拒绝货币网络、旧版账本以及缺少创世或公开库存的研究配置。客户端不会自动转换资产或密钥。

## 普通用户

1. 打开经过核验的客户端。窗口右上角显示离线预览或 V5 研究版。此时没有联网，也没有开始挖矿。创世核验未通过时，钱包与挖矿按钮保持禁用。
2. 第一次使用时设置独立的长密码，确认后选择 **创建钱包**。按 **备份说明**，停止挖矿后分别保存加密钱包 `miner.wallet` 和匹配的最新 `latest.head`，密码单独保管。不要把密码或文件发给运营者。已有本机钱包可在左侧列表切换，**新建钱包** 不会覆盖旧钱包。跨网络、跨币种不能共用钱包。
3. 选择线程数并输入钱包密码，点击 **开始挖矿**。默认一个 CPU 线程，每个线程至少需 64 MiB 内存，另有进程开销。增加线程会提高发热与耗电。界面显示实际尝试速率、任务等待、节点离线重试和入队状态。没有收益承诺。
4. **停止挖矿**、关闭窗口或退出都会停止工作。再次启动需要重新输入密码并主动点击。软件不设置开机自启，不接受远程控制。
5. **核对余额** 可单独查询已认证的域内快照。钱包尚未识别时需密码。收到任务入队或回执未知的通知后，挖矿期间自动核对最近 64 笔未确认提交。仅当已验证的状态包含这笔挖矿操作产生的第一个未花费输出，地址、域与 1 RLD 金额均匹配，才标记最近已核实的奖励。已花费、隔离、会话重启后无法关联的奖励可能不在该提示中。余额单独以认证快照为准，连接失败时不显示估算余额。已请求的查询可能在停止后才返回。

4,096 个根各有 1,000,000 个唯一槽。初始分配为零，每次认证 Mint 发放 1 RLD，总量上限为 4,096,000,000 RLD。入队和收到节点回执均不会增加可用余额。单次查询无法保证取得全网最新检查点。

## 钱包与账本

钱包保存在本机应用数据目录下的 `Rldcoin/v5/research/<currency-id>/`。Windows 仅支持本机固定磁盘上的 LOCALAPPDATA，macOS 使用 Application Support，Linux 使用 XDG 数据目录。附加钱包分别保存在 `wallet-xxxxxxxx` 子目录。客户端不会搜索、导入或修复旧钱包。密码只通过子进程标准输入传递。应用会清空输入框和可修改的缓冲区，Python 和 Tk 产生的临时字符串可能仍会保留。

桌面显示的地址由 64 个十六进制字符组成，代表原生程序生成的 ML-DSA-65 公钥承诺。挖矿输出使用 `RLD-PAYMENT-CTRL-5`、当前货币标识、操作标识和输出序号 0 计算。程序只接受锚定到本域创世的验证结果，拒绝会话内回退或冲突的检查点。关闭客户端会清空待核对记录，再次打开后可重新查询余额。

V5 使用分段重放，每段 16 个高度，验证者换届后高度可超过 65,536。桌面包只携带创世和公开库存，不同步历史分段和换届库存。若原生程序缺少验证所需的先前历史或换届库存，客户端无法确认余额，不会回退到其他验证方式。

## 构建与测试

使用受信任的源码、锁定的 Rust 工具链、Python 3.13 和 Tk。在仓库根目录执行以下命令。Linux 无显示器时可在窗口测试和打包命令前加 `xvfb-run -a`。Windows 使用 `target/release/rld.exe`。

```sh
python -m pip install pyinstaller==6.16.0 -r tools/v5/requirements.txt
python -B -m unittest discover -v -s desktop
cargo build --release --locked -p rld
python -B desktop/test_cli_wallet.py target/release/rld
python -B desktop/build_desktop.py
```

原生测试在临时目录创建并重新打开研究钱包，检查 HTTPS 配置，拒绝明文连接和缺失证书或指纹的参数。测试占用一个不监听的本地端口，检查退出和父进程关闭时的停止行为，不提供挖矿任务。[桌面构建流程](../.github/workflows/desktop.yml)默认只打包离线预览，钱包和挖矿入口均禁用。打包工具会从归档重新提取程序并运行自检。

## 准备独立研究包

只使用经核对的 V5 公开资料。请勿打包节点目录、私钥或口令。`$PROFILE` 应指向尚不存在的目录。构建工具会核对本地 CLI 与仓库锁定的程序配置、签名算法和源码摘要，验证研究域自签名 ML-DSA-65 证书，并调用 `mine-check` 离线检查签名创世、准入库存、初始锚和零分配。

```sh
python -B desktop/prepare_profile.py \
  --network research --cli "$BIN/rld" \
  --currency "$PUBLIC/currency.json" --genesis "$PUBLIC/genesis.json" \
  --inventory "$PUBLIC/admission.cbor" \
  --expected-currency "$CURRENCY_ID" --expected-domain "$DOMAIN_ID" \
  --expected-genesis "$GENESIS_ID" --node "$HTTPS_NODE" \
  --tls-certificate "$PUBLIC/node.pem" --tls-pin "$TLS_PIN" \
  --output "$PROFILE"
```

清单 `research.json` 使用 `rld-earth-research-v5` 格式，并固定研究域、货币、创世、初始锚、HTTPS 地址、证书指纹、源码及各公开文件的摘要。其余文件只能是 `currency.json`、`genesis.json`、`admission.cbor` 和 `node.pem`。请从独立可信来源核对清单与程序，再运行打包命令。

```sh
python -B desktop/build_desktop.py --cli "$BIN/rld" --research-dir "$PROFILE"
```

程序将这五份文件与 CLI 一起封装，忽略外部 `RLD_PUBLIC_INVENTORY`。Rust 客户端在连接时验证主机名、证书链、叶证书 SHA-256 指纹及 ML-DSA-65 身份，只协商 TLS 1.3 和 X25519MLKEM768 混合密钥交换。打包结果尚未签名。文件哈希只能校验完整性，不能证明发布者身份或系统已完成独立审查。

Linux 上的[隔离演练](../tools/research-vm/README.zh-CN.md)完成三笔操作后，可在停止观察节点前运行以下只读复核。它临时打包并复原研究配置，对照三个已认证余额与检查点，不打开钱包或提交交易。

```sh
python3 -I -B desktop/check_rehearsal.py --work "$WORK" --bin-dir "$BIN"
```
