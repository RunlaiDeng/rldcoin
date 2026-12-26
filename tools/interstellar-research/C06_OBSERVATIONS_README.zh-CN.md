# C06 离线观察表核算

**研究工具，不是 C06 验收结果。** C06 的实机动作以 [验收清单](../../docs/roadmap/ACCEPTANCE.zh-CN.md) 为准。此程序不采集或生成实机证据，不连接节点，不发申请，不检查密钥、签名或链上状态，不碰余额。现有 `earth_two_payment_evidence.py` 核对同域两笔相继支付；本表单独核算 C06 的固定千笔样本，两者不可互代。

## 输入

标准输入是一份最多 1 MiB 的 UTF-8 JSON。所有标识和来源引用均为脱敏短别名，不放证件、密钥、链接、原始交易材料或私人流水。字段不允许重复、缺省或添加。时间戳是**同一个观察器的单调整数纳秒**，不可减去另一进程或机器的单调钟，也不能直接用壁钟。金额是无前导零的十进制原子单位字符串；1 RLD = 10²⁴ 原子单位。

- 根对象：`schema` 固定 `rld-c06-observations-v1`；`source_kind` 为 `synthetic` 或 `reported_measurement`，二者都不能获证据认证。用 `run_ref`、`clock_ref`、`applications_ref`、`credits_ref`、`balance_ref`、`rtt_ref` 对应原始记录。另填 `observed_until_ns`、`initial_principal_atoms`、`final_principal_atoms`、`fees_atoms`（另备费用），以及以下数组。
- `validator_ids`：四个不同验证进程别名。 `rtt_pairs`：六个不同无序进程对，每行 `a`、`b`、`samples`（正整数）及该进程对的观测最大值 `max_ns`。最大值边界含 50 ms。程序不会鉴定样本来源、覆盖窗口或运行中的拓扑。
- `applications`：保留所有有效申请，不用成功子集替代。每行 `id`、`scheduled_ns`、`complete_arrival_ns`、`requested_atoms`、`status`、`incident_codes`；状态为 `spendable`、`confirmed_only`、`rejected`、`timeout`、`error` 或 `unfinished`。`incident_codes` 单独列本申请遇到过的拒绝、超时或异常（`rejected`、`timeout`、`error`），包括最终成功的申请；没有则给空数组。源端计划槽必须相隔 1 秒才满足计划口径；工具另报实际完整抵达相对计划的最大滞后，不将计划日期视为实际负载证据。
- `credits`：从结算观察单独导入**全部**入账，每行 `id`（独立入账事件，不是传输重试号）、`application_id`、`confirmed_ns`、`spendable_ns`、`credited_atoms`。尚无可再花证据时 `spendable_ns` 填 `null`。同一个事件别名被重复导出属于导入错误；同一申请关联不同入账事件计为重复，且不计入及时数。确认不等于可再花，也不能用 RPC 接收、暂存或签名时间代替。

## 判读与执行

```sh
python3 -B tools/interstellar-research/c06_observations.py < sanitized-observations.json
python3 -B tools/interstellar-research/test_c06_observations.py
python3 -B -OO tools/interstellar-research/test_c06_observations.py
```

`spendable_within_5s` 使用「完整申请到达 → 独立观察到可再次支付」的差值，正好 5 秒算及时，从固定 1,000 笔中检查是否达 950；没有观察、拒绝、超时和异常不能被剔除。单独列出输入不足、窗口不足和逾时记录，并区分最终状态和曾有事故的申请数。结清本金核对初始 100 RLD、每笔入账 0.05 RLD、最终 50 RLD、所有入账金额与剩余本金守恒，费用另列。工具只比较报告的数据，不认证实机支配权、费用来源、报告或其提交时间。即使 `recorded_arithmetic_matches` 为 true，`provenance_verified` 与 `c06_accepted` 始终为 false，包括声称来自实机的文件。退出码 0 仅表示可读且结构一致；2 表示导入不一致，不表示性能成绩。

测试为合成时间/金额，覆盖 950/949、5 秒和 5 秒加 1 ns、确认未可花、失败保留、缺行、重复入账、RTT、计划和实际账差。没有执行正式 C06，未放行 A01/A02/M05/C02–C05 或主网。
