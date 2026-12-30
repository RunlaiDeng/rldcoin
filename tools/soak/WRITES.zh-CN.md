# 三块支付复验后的双路并发写入

[实验程序](write_trial.py)只处理一台 Linux 主机上的四个验证节点和一个观察节点，每次执行会使用两只本地研究钱包签署并提交付款。只在一次性、无价值的隔离实验域运行。

## 运行条件

按[隔离实验网说明](../research-vm/README.zh-CN.md)完成一次有效 Mint 及两笔付款，封存公开证据包。保持同一个实验域运行，五个节点必须在高度 3 同步且没有排队操作。保持相同的源码、签名创世、库存、程序及未换届的四人委员会。三个钱包中 A 持有首次付款的找零，C 持有第二笔收款。每项手续费固定为一个原子单位。

脚本只接受当前工作目录中 `endpoints.json` 绑定的五个本机 HTTPS 端口。运行前先在临时目录完整重放公开证据，并核对计划、检查点、程序摘要与两个节点返回的全部钱包输出。证据包须放在 `WORK` 之外。确认上述条件后，从仓库根目录运行。

```bash
"$PY" -I -B tools/soak/write_trial.py --work "$WORK" --bin-dir "$BIN" \
  --archive "$ARCHIVE" --rounds 14 --wait-seconds 180 > "$LAB/writes.json"
```

## 验收与中断

每轮 A 和 C 使用各自独立的输出向 B 支付 0.001 RLD。双方在同一个已认证检查点上起草、核对并签署操作。两份操作的 ID 和摘要先写入本地文件，再同时向提议节点分别发出一次提交。下一轮只使用各自新产生的找零。A 另收两份工作者分成。

每轮等待五个节点的高度、检查点和最新执行回执一致，再从提议节点和观察节点分别核对三只钱包的可用余额、每笔找零和到账输出、手续费及历史支出。每对付款可以进入一个或两个区块。限定 14 至 20 轮，至少 28 笔写入。以高度 3 开始，终点必须超过高度 16，验证钱包读取跨段历史。报告中的耗时包含本地起草、签名、排队、共识等待和双端余额验证，不能据此推算主网吞吐量。

出现异常时停止提交。不要重新开始实验或删除标记，保留 `$WORK/write-trial` 下每轮的 `intent.json` 和 `confirmed.json` 供核对。缺少确认时可能已有一笔或两笔上链。不要发送签名文件或私有工作目录。脚本不会重启节点、重新挖矿、迁移资金或重发交易。

投票包可能早于其提案正文到达。节点尚未安装正文时会记录 `proposal body not installed`，服务把未处理的数据包保留到下一次处理。最近一次诊断可能在成功同步后仍显示。轮次记录的 `early_vote_status` 给出等待期间首次看到这一诊断的节点和当时高度，重复轮次的相同诊断可能来自同一次事件。脚本继续等候正常执行回执，仍须五节点同步、队列清空和两端所有钱包输出一致。其他节点错误、状态索引错误或超时均中止。

### 已提交的付款在重启后获得确认

先以原有的所有持久化存储重启实验网。等待五个节点执行到相同高度并且队列为空，从独立保存的记录核对最新检查点。只有最后一对付款已经入账，才可对同一个实验显式指定 `--resume-at-checkpoint "$CHECKPOINT"` 并沿用原始参数。程序复算提交文件的摘要和所有预期输出，检查两端余额与五份执行回执，只为尚未开始的后续轮次签名。它不会为已提交的轮次重发任何一笔。只有一笔入账、签名文件缺失、检查点不明或发生计划外操作时必须先停止排查。

中断时未能计时的轮次记录为 `seconds: null` 并标记 `confirmed_after_restart`。报告中的 `last_session_seconds` 只覆盖最后一次连续运行的新增轮次，不计入重启和先前轮次。

## 换届后的全节点余额复核

完成所有轮次后，在保持原始目录和证据包不变的前提下停止监督进程。按下列步骤执行两次换届。每次都在同一个账本上新增一个交接块。运行[中断恢复](RECOVERY.zh-CN.md)时使用实际的最后高度和 epoch 2。

```bash
"$PY" -I -B tools/research-vm/rotate.py --work "$WORK" --bin-dir "$BIN" --rounds 2 > "$LAB/funded-rotation.json"
height=$("$PY" -c 'import json,sys; print(json.load(open(sys.argv[1]))["height"])' "$LAB/funded-rotation.json")
"$PY" -I -B tools/soak/recovery_trial.py --work "$WORK" --bin-dir "$BIN" \
  --height "$height" --epoch 2 --workers 16 --rounds 500 > "$LAB/funded-recovery.json"
```

用原始 WORK 重启实验网络，等到监督进程报告 READY。执行[只读复查](recheck_writes.py)。工具重新验证初始三块证据，再根据逐轮记录重建三个钱包的所有预期输出，并与五个节点当前的已验证余额逐项比对。它不请求挖矿或付款。

```bash
"$PY" -I -B tools/soak/recheck_writes.py --work "$WORK" --bin-dir "$BIN" \
  --archive "$ARCHIVE" > "$LAB/funded-wallets.json"
```
