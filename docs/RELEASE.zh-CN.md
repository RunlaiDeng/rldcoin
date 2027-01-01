# 主网发布与离线核对

本手册不指定创世时间。主网、预演网、研究网和测试网拥有独立账本，余额不能跨网迁移。默认构建关闭主网。打包只运行参数查询，不启动节点、不挖矿、不发布文件。

## 1. 提议与复算

主网和独立预演网都在高度 0 保存以下创世铭文。

```text
铸造于地球
愿有一天，地球二字不再多余
```

核对两份 JSON 中的 `genesis_message`。原文采用 UTF-8 编码，两行之间只有一个 LF，末尾没有换行，共 55 字节。铭文参与[创世网络 ID 计算](../spec/V2.md#genesis-inscription)。写入铭文之前的预演账本和发布参数使用旧 ID。再次预演请使用新目录并重新计算参数。

发布前先确定一致的源码提交和拟议的 Unix 起始秒数 `START`。从仓库根目录执行下列命令，分别用 Rust 和只依赖 Python 标准库的程序计算参数。构建需要当前工具链和已缓存的锁定依赖。

```sh
cargo fetch --locked
cargo build --locked --offline --release --bin rld
target/release/rld mainnet-plan --start "${START:?}"
python3 -B tools/mainnet_release.py plan --start "$START"
```

两份 JSON 的所有字段应相同。公开起始时间、完整的 64 个十六进制字符组成的网络 ID、空状态根、经济参数和源码提交。任何人均可复算。修改起始时间会改变网络 ID。参数提议带有 `plan_only=true` 和 `monetary=false`，不能据此开启已有的测试客户端。独立预演使用 `--mainnet-candidate`，其 ID 与同一时间的主网不同。

## 2. 分平台构建

在每个目标平台的同一源码提交上，使用已复核的 `START` 与 `NETWORK`。这些是公开参数。默认输出到新目录 `target/mainnet-kit`，可加 `--dest` 选择其他空闲路径。已有目标不会被覆盖。

```sh
python3 -B tools/mainnet_release.py build --start "${START:?}" --network "${NETWORK:?}"
python3 -IB tools/verify_release.py target/mainnet-kit --start "$START" --network "$NETWORK"
```

构建工具先独立复算网络 ID，再将起始时间与 ID 一起传给独立目录中的 Cargo 发布构建。它分别核对成品的 `mainnet-plan` 和 `--mainnet network` 输出，收集文件并生成 `SHA256SUMS`。不同平台的二进制和清单摘要可以不同，`mainnet.json` 的内容必须相同。正式包不含测试网部署程序、节点清单或钱包数据。常规 `tools/package.py` 仅打包研究版本。

## 3. 使用前独立核对

分发者应另行公布每个平台的清单 SHA-256、下载包 SHA-256、创世参数和源码版本。使用者应从独立可信渠道取得发布信息和校验程序。仅计算包内哈希无法确定文件来自谁。以下命令在解压目录外执行，`KIT` 指向全新解压的目录，`MANIFEST` 是单独取得的清单摘要。

```sh
python3 -IB "${VERIFIER:?}" "${KIT:?}" --start "${START:?}" --network "${NETWORK:?}" --manifest-sha256 "${MANIFEST:?}"
```

校验过程只读取文件。它检查文件清单、逐文件摘要、创世编码和网络参数。离线复算不证明二进制的行为正确，可自行从指定提交构建并交叉核对。正式包缺少任一公开参数时，校验程序会拒绝该包。校验成功后再进入解压目录，Linux 和 macOS 必要时执行 `chmod +x rld`，Windows 使用 `rld.exe`。

## 4. 运行已核对的版本

使用主网时每条命令都要显式选择 `--mainnet`。桌面端还会比对独立取得的网络 ID、同目录的 `mainnet.json` 和客户端的内置参数。主网窗口锁定网络，默认仅监听本机，不自动挖矿。桌面端需要 Python 3.10 以上和 Tk。下列两种启动方式任选其一，`PEER` 使用可达的同网节点地址。

```sh
./rld --mainnet network
python3 open_node.py --mainnet --network "${NETWORK:?}" --seed "${PEER:?}"
```

```sh
./rld --mainnet node --data "${LEDGER:?}" --listen 127.0.0.1:9736 --seed "${PEER:?}"
```

首批验证节点可以先监听并互相告知地址。对外服务时显式选择可达监听地址。在线挖矿还需要有效的引导联系和完成初始同步，在创世前不会产生奖励。节点默认保存完整历史。要支持单个归档节点恢复，请保持关闭裁剪，定期备份至独立介质。钱包和密码分别保管，不放在账本或发布包中。用 `./rld --mainnet wallet --wallet owner.wallet` 创建新钱包，只把公开地址提供给挖矿节点。转账需核对网络、金额、手续费和序号，离线签名并独立确认最终入账情况，链重组可能影响余额。

## 5. 首次接入、备份与恢复

- 新建钱包默认使用 ML-DSA-65。创建 SLH-DSA 钱包时加上 `--suite slh-dsa-sha2-192s`，从高度 3 起才可使用该签名支出。见[签名与迁移](../spec/SPENDING.md)。
- 只验证时不需要钱包。挖矿节点在上述 `node` 命令末尾加上 `--mine-to "$OWNER"`，其中 `OWNER` 是自行核对的公开地址。节点间同步方式与磁盘格式见[同步与存储](HISTORY.zh-CN.md)。
- 备份前停止归档节点。将 `BACKUP` 指向独立介质上的新文件，`FRESH` 指向尚未存在的目录。用第一条命令取得链头并另存为 `TIP`，同时记下 `state_root`。以下命令均需同一版本的网络参数。

```sh
./rld --mainnet audit --data "${LEDGER:?}"
./rld --mainnet backup --data "$LEDGER" --out "${BACKUP:?}"
./rld --mainnet recover --source "$BACKUP" --data "${FRESH:?}" --expected-tip "${TIP:?}"
./rld --mainnet audit --data "$FRESH"
```

在恢复前后核对链头、状态根和发行量。若只剩一个完整数据库，可将备份路径改为已停机的数据库目录。没有另存的链头时可用 `--use-stored-tip` 代替 `--expected-tip "$TIP"`，此时只能核对本机收到的历史。见[归档与纠错](../spec/ARCHIVE.md)和[拟议主网共识规则](../spec/V2.md)。
