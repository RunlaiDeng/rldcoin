# 离线投递接收端

每条跨域票据使用一个由接收方持有的 SQLite 数据库。接收方从可信配置载入初始 `Dispatch` 和 32 字节应用摘要。首次用 `Receiver(path, dispatch, application, create=True)` 建库，重启时省略 `create`。已存在的库不会被初始化覆盖。可以在重启时传入 `checkpoint=最新检查点`。

投递签名复用 V5 的 ML-DSA-65 授权格式和原有清单验证。应用摘要须覆盖本地核准的验证器、协议版本、策略和输入约束。联合测试还固定了两个公开库存、货币和 D2 历史。接收方仅从本地配置选择验证器。

1. 利用 `receiver.admit(manifest, certificate)` 认证清单。`receiver.inbox.missing(audit=True)` 列出缺失或损坏的帧。`receiver.inbox.receive(frame)` 接收任意顺序的帧。重复的有效帧不会新增记录。
2. 换届时，离任与接任委员会分别对同一提案调用 `state.endorse(successor, private_key, incoming=False/True)`。各委员会独立签名，汇集者只需要公钥与投票。用 `state.certificate(successor, outgoing_votes, incoming_votes)` 打包，再调用 `receiver.rotate(certificate)`。双方各需四名成员中的至少三人。每份投票绑定密码版本、方向、上一状态、路由、票据、检查点、下一届公钥和连续届号。离线期间积累的证书须按顺序验证。等待时间不会授予权限。
3. 收齐后，`receiver.inbox.consume(verify)` 调用接收方配置的只读验证函数。函数应独立验证两域签名历史和金额，成功时返回 `Verified(route, digest(payload))`，失败时抛出异常。进程中断后验证可能重试。确认标记、帧清理与本地回执在同一个事务内提交。关闭的票据无法再次签收或换届。

在数据库外保存最新的 `receiver.checkpoint` 可识别与该点不一致的恢复副本。若 SQLite 文件和外部检查点一起被回退，单机无法从这些副本判断最新状态。多个彼此独立的库也不会自动共享去重记录。本地确认不修改余额，不提供资金授权。

## 离线测试

在项目根目录使用具备 ML-DSA 支持的 Python 环境。以下命令使用现有公开研究数据和事先可信的本地程序，不联网。

~~~sh
python3 -I -B tools/v5/continuity/test_receiver.py -v
python3 -I -B tools/v5/continuity/test_pair.py ../legkit/candidate/verify_pair ../pairrun
~~~

进程中断测试在支持 `fork` 的平台上执行。第二个命令需要接收方提供公开库存 `src` 和 `dst`，以及 `result/` 下的 `policy.json`、`currency.cbor`、`s5.cbor` 和 `d2.cbor`。测试同时验证完整数据和重新获得投递签名的篡改数据。测试密钥只用于本次临时投递。
