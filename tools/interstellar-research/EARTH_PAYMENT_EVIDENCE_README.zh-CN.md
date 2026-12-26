# 地球同域：两笔付款证据核对包（只读、研究用）

此检查器只读取本地输入的合成记录或已脱敏的研究观察摘要，用于核对彼此是否一致。不连接节点，不生成、签名或提交交易，不生成或核验密码学凭证，不是链上钱包或生产运行时的一部分。单机脚本通过不改变 A01 的实际不匹配，不授权启动研究环境或主网。

## 复跑

将 `earth_two_payment_evidence.py` 放入本地，使用 Python 3.9+（标准库，无安装依赖）。建议放在 `tools/interstellar-research/`，不要加入 Rust 工作区。脚本只从标准输入读 UTF-8 JSON（最大 64 KiB），不写证据文件。`--synthetic-example` 仅打印观察样例，不是任何 CLI 的交易请求。

```sh
python3 tools/interstellar-research/earth_two_payment_evidence.py --self-test
python3 tools/interstellar-research/earth_two_payment_evidence.py --synthetic-example |
  python3 tools/interstellar-research/earth_two_payment_evidence.py
python3 tools/interstellar-research/earth_two_payment_evidence.py < sanitized-observations.json
```

| 退出码 | 报告 | 含义 |
| --- | --- | --- |
| 0 | `STRUCTURE_CONSISTENT_ONLY` | 放入检查器的声明按结构、关联和原子账务彼此一致。输出始终标记 `protocol_verified_by_this_checker:false` 与 `a01_or_mainnet_acceptance:false`。 |
| 2 | `INCOMPLETE_EVIDENCE` | 缺字段、仅入队、状态未知或尚未做独立观察。保留原记录，补验前不能记成成功。 |
| 3 | `INCONSISTENT_EVIDENCE` | 域、ID、金额、读回检查点或其他已记录字段相矛盾，或输入不在支持范围。先核对原始材料，不修改证据迎合检查。 |

编号中的 `unknown`、`unverified` 和 `null` 表示缺证，即使每份记录都沿用同一占位符也返回 2。货币、域、操作、检查点、来源、输出和钱包主人这七类实体之间不得共用编号，跨类别复用返回 3。引用同一实体时仍须沿用原编号。

## 正式观察如何记

只在 A01 和相应研究环境前置通过后，才由独立操作者在隔离研究域用正常入口观察。用已核对的 `rld node status` 带出域/高度/检查点，提交响应只显示 `queued:true, settled:false`；`rld wallet balance` 需正常独占已复放 store，`rld wallet remote-balance` 要求正好匹配该状态的正常执行凭据。两次余额相加、服务成功返回、中继或最新高度不能替代下面的逐笔记录。

1. 选择同一研究货币、同一地球域、三个测试角色，每笔只用一个输入，给一个收款人并有正额找零和独立列出的费用项。第 2 笔必须只使用第 1 笔付给收款人新产生的**同一输出 ID**，金额相同而 ID 不同不能通过。两笔写独立操作 ID、入队回执、实际定案操作 ID/高度/检查点及独立来源编号。原子金额用十进制字符串，不用 RLD 小数或浮点；检查每笔 `输入 = 付款 + 费用各项合计 + 找零`，找零归原付款人。
2. 分别记录第 1 笔之前、刚定案、第 2 笔定案三份检查点读取。每份都标记原始输入、第 1 笔新输出、商户新输出和两笔找零；尚不存在的必须有明确的 `not_present` 观察。原收入输出第 1 笔之后应可花，第 2 笔之后确切已花；商户新输出须为可花，不只是某个钱包有余额。总体 `spendable_atomic` 或 `outputs` 中出现某 ID 不足以认定它可花；也不得将钱包缺失记录单独当作已花证据。
3. 用受控冷重开形成第四份独立读取，必须与第 2 笔对齐相同域、货币、高度、检查点及全部相关输出观察，两笔入队回执、两笔定案观察以及四份检查点读回必须使用八个各不相同的来源编号；同一记录不能换个用途重复计入。这里不执行重启：`cold_reopen_read` 和 `reported_independently_checked` 只是录入人报告独立观察已做的标签，脚本不验其来源、真伪或认证。因此，实际观察痕迹应由人另行保留并交叉审核；未知填写 `unverified` 或 `null`，不要填成确认。
4. 研究记录仅用 `network:"research"`、`scope:"sanitized_research_observations"`。货币、域、操作、检查点、来源、输出与钱包主人使用同一套稳定且互不混淆的脱敏编号；不能跨读取改号。只传这些编号和验证摘要，不要传签名、凭据原文、完整钱包、私钥或真实资金信息。保持单一选定检查点而不是一边出块一边比较余额；若状态移动了，重新归档匹配的独立读取，不能假报相同。

**适用范围：**这是一个特意单一的同域复核例程，不覆盖多输入、零找零、跨域、实际钱包运行/真实重启、凭据验证、费用收款人到账、实机性能、安全审计或主网放行；不能替代 A08 所要求的 B 导入前置。结构一致不等于真实支付通过。实际环境还未就绪时只跑内置合成测试。

## 实测记录

在云端 Python **3.12.16** 上实际运行相同源码：9 个单元测试通过；合成完整样例实际通过 CLI 管道返回 0；CLI 将仅入队的条目判为缺证并返回 2，将等额但不同输入 ID 判为矛盾并返回 3。没有调用节点、证明器或任何付款入口。

2026-12-26 同一 CLI 的回归：穷举八个来源编号的 28 种两两复用，旧版错误放行其中 20 种；修复后全部返回 3。内置测试 10 项通过，完整合成样例仍返回 0；未新增实际付款或 A01 证据。

操作设计依据：[固定仓库节点/钱包操作说明](https://github.com/RunlaiDeng/rldcoin/blob/d0f1128d5f160a6f910f536aba7bdad4a5d45ed9/docs/OPERATIONS.md#payments-and-resources) · [状态与提交的应用层接口](https://github.com/RunlaiDeng/rldcoin/blob/d0f1128d5f160a6f910f536aba7bdad4a5d45ed9/crates/node/src/service.rs#L298)。
