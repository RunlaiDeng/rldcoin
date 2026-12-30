# V5 离线证明投递

地球、转发站和目的地可以分时上线。发送方拆分公开证明，转发站只需持有部分分片即可转发。目的地把已接收的分片写入 SQLite，恢复连接时只请求缺失的编号。传输不使用本地时间推断终局，也不会因长时间断联而解冻或自动退款。

## 信任边界

接收方必须从本地已认证的配置或授权记录取得货币、源域、目的域、票据标识和清单摘要。收到的清单和分片都按不可信数据处理。请为每个节点使用独立、持久、私有的目录，并在重启后重用原数据库、清单和本地授权记录。数据库按货币与票据标识保留确认记录，删除或回滚数据库会丢失本地去重能力。

`consume` 只接收本机提供的验证回调。回调应依据独立验证参数和业务凭证确认准确路由及载荷摘要，成功后返回 `Verified`。不得从传入文件直接反序列化验证结果。回调在本地事务中运行，应无外部副作用，进程中断后可能重试。确认只标记本节点已接收并验证该包，跨节点的支付终局、防双花与入账必须由目的域账本另行判定。

## 接口

```python
from tools.v5.courier.courier import Route, Inbox, split

route = Route(currency, source, destination, ticket)
manifest, frames = split(route, proof_bytes)
relay = Inbox(relay_db, route, trusted_digest, manifest)
receiver = Inbox(destination_db, route, trusted_digest, manifest)
for frame in frames:
    relay.receive(frame)
for index in reversed(receiver.missing()):
    receiver.receive(relay.forward(index))
first_ack = receiver.consume(local_verify)
```

`trusted_digest` 是独立取得的清单 SHA‑256，四个路由标识均为非零 32 字节值。分片可重复或乱序到达。相同票据的不同清单会被拒绝。可用 `missing(audit=True)` 在断电后找出缺损分片并请求重发。完成确认后删除分片内容，保留票据与清单摘要。

## 格式与复验

全部整数使用无符号 32 位大端序。清单由 ASCII 标签 `RLD-V5-COURIER-1`、货币、源域、目的域、票据、载荷长度、载荷 SHA‑256 和按编号排列的每片 SHA‑256 拼接。每帧是清单 SHA‑256、从零开始的分片编号和原始分片。载荷为 1 字节到 32 MiB，分片为 64 KiB，最后一片按实际长度发送。

在仓库根目录运行以下命令。Python 部分只用标准库。

```bash
(cd tools/v5/recursive && cargo build --release --locked -p rld-check)
RLD_ORDER_CHECK="$PWD/tools/v5/recursive/target/release/rld-check" \
  python3 -B -m unittest discover -s tools/v5/courier -v
```

[公开样本](../evidence/order-131073)是公钥承诺排序证明，测试路由由固定标签派生，仅用于传输层验证。测试使用 276 字节清单和三个分片帧，按 2、0、0、1 的顺序传输。独立的 `rld-check` 复验成功后才记录本地确认。即使替换载荷后重新制作一致的清单和帧，错误证明仍会被本地验证器拒绝。样本没有携带真实的支付授权。

按[跨域控制器说明](../settle/README.md)构建 `controller_audit` 后，回到仓库根目录，保留同一终端的 `tmp` 变量运行以下测试。

```bash
python3 -I -B tools/v5/courier/settlement_delivery.py "$tmp/lab/target/release/examples/controller_audit"
```

测试分别投递带签名的释放和撤销样本。接收端将控制器 ID 用作票据标识，按本地策略调用独立核验程序，再复算观察摘要。更换预期决定、替换或篡改载荷均无法确认。接收端重启后同一票据只能确认一次。测试使用公开密钥种子和模拟检查点，未重放完整源历史，也不产生入账或退款授权。
