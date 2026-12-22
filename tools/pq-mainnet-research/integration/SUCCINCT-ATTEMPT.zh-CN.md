# 真实 succinct 收据：独立候选运行与资源止损记录

2026-12-22 两次请求均已结束。此页是**实际运行与阻塞记录，不是证明通过**。固定 [已验研究 Image ID 与工件](PROOF-NEXT.zh-CN.md)；原 guest 1,500 万总执行 cycles、官方 r0vm 3.0.6、首笔固定二进制和 public journal 均不变。预检重新核对了官方 r0vm 发布包、组合程序、输入和宿主 journal 四项 SHA-256，开发模式关闭，未调用远程 proving 或正式 RLD 节点。

| 轮次 | 官方 SDK 配置 | 观察结果 |
| --- | --- | --- |
| 19:11 UTC | 默认分段、两线程、本地真实 succinct | 证明请求内的 guest 执行返回；真实证明没有完成。在 83.9 秒触发共享内存保留（最后全局 MemAvailable 1,819,180 KiB，预设下限 1,843,200 KiB），守卫 SIGTERM，没有收据文件。这不是 proof 校验错误。最初仅依赖进程 leader 的采样漏算子进程，**不能**用其 RSS 估计证明工作峰值。 |
| 19:13 UTC | 2^19 分段、单线程、本地真实 succinct | 证明请求内的 guest 执行返回；原 guest 总限额保持 15M。294.8 秒时，共享 MemAvailable 处于 1,829,784 KiB，低于 1,843,200 KiB 保留线，守卫 SIGTERM。实际进程组采样峰值 4,480,988 KiB（约 4.27 GiB，观察到两个成员）。**无收据，独立验证未运行**。不是证据不一致、guest 超限或证明验证错误。 |

[默认分段原始输出](proof-default-reserve-stop.log)、[较小分段原始输出](proof-po2-19-reserve-stop.log)及[较小分段资源采样](proof-po2-19-resource.tsv)只保留可公开的时间、研究 image、资源状态，未记录钱包、真实交易或密钥。隔离适配器 [research-succinct.rs](guest-parity/src/bin/research-succinct.rs) 已使用 [独立锁](guest-parity/Cargo.lock)编译，Cargo 的唯一新增直接依赖是此前已锁版本的 `bincode 1.3.3`，生产锁不改。它仅允许固定研究 image 和真正 `Succinct` 收据，固定参数、宿主 journal、规模限额、拒绝尾部与独立 SDK 校验；最终验证需要实际收据，不能以代码存在视作通过。

## 可继续复验命令

按 [guest 执行证据](GUEST-EXECUTION.zh-CN.md)恢复官方 `r0vm` 和已验 guest 的组合程序、`request.cbor`、`expected-journal.cbor`，并与已记录哈希比较。以独立研究目录构建 `cargo build --locked --bin research-succinct`。在批准的本机资源范围内运行 [watch-proof-po2-19.py](watch-proof-po2-19.py)（目录形状与脚本中列出的工件相符），或使用同样的守卫封装以下命令。不要使用 dev/fake/composite 代替真实 succinct，也不要把运行时分段调整误当作改变原 guest 累积上限。

```sh
research-succinct prove VERIFIED_R0VM PROGRAM_BIN request.cbor expected-journal.cbor receipt.bin 19
research-succinct verify receipt.bin expected-journal.cbor
```

第二行在独立进程执行，成功前没有任何 proof gate 通过。恰当的原版 A01 仍需原发布的 native/controller 工件与独立复现；该任务与此隔离研究收据毫无互相替代关系。

## 继续条件

共享云机仍在线，但连接清单没有另一台可用执行环境（桌面离线）。两次触发同一总机内存保护已足够确认当前受控条件中的阻塞；不降低保护线或在同一共享机盲目重复。最小必要前置是一个有足够**持续可用内存**的专用本地 CPU 执行环境，能给真实 r0vm proving 工作持有至少本轮已观察到的约 4.27 GiB 进程驻留，并保留系统余量和后续 succinct 压缩空间。该数值是被中断前已观察到的下界，**不是**完成证明的内存需求保证。下一次仍从相同固定研究程序和首笔 public journal 开始，保持开发模式关、同类型 proof、同一 15M guest 限制；正式 A01、钱包／验证人迁移、A02 或主网均没有因此通过。
