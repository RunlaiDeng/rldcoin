# 治理交接与长期运营预算

这套工具用于研究域的年度预算审查和治理交接。运营方可以在原生换届签署前独立复算资金、核对提案，在换届后核对同一份账本的前后记录。工具只读公开账本材料和独立的业务审核材料。它不接触钱包私钥，不发币、不付钱，也没有权限替换验证者。

## 先复算预算

在仓库根目录使用 Python 3.11 以上版本，安装仓库已固定的依赖。

```sh
python3 -m pip install --only-binary=:all: -r tools/v5/requirements.txt
python3 -I -B -m unittest discover -s tools/continuity
python3 -B tools/continuity/continuity.py budget tools/continuity/example.json --details
```

[示例](example.json)将已发行且未退役的存量设为 1 RLD。每笔交易支付 0.0001 RLD 服务费、0.00001 RLD 归档锁款和 0.00001 RLD 历史工作者分成。假设服务方书面承诺贡献服务费的 80%，按 50%、30%、20% 分别用于验证、归档运维、软件维护。三项月成本为 0.004、0.0024、0.0016 RLD。期初分别备足三个月费用，共 0.024 RLD。

| 模拟月交易量 | 每月可用收入 | 12 个月内首次短缺 | 全年未覆盖需求 |
| ---: | ---: | ---: | ---: |
| 100 笔 | 0.008 RLD | 无 | 0 |
| 50 笔 | 0.004 RLD | 第 7 月 | 0.024 RLD |
| 0 笔 | 0 | 第 4 月 | 0.072 RLD |

只需更改 `scenario.phases[0].transactions` 即可复算。以上为假设，未经运营商报价，不代表真实交易量、币价或默认网络费率。用实际成本和服务方签署的条款替换输入。命令成功返回 0，输入错误返回 1，预测出现缺口返回 2。未覆盖需求会单列，后期收入不能抹去此前的服务中断。

### 资金来源和边界

- 预算全部用整数原子单位，1 RLD 为 10²⁴。预算引擎的金额为 JSON 整数，原生 FeePolicy 的三个金额为十进制字符串。使用任意精度整数处理工具，避免转成浮点数。
- `available_supply` 是已发行减退役的保守上界，`existing_locked` 是这批资金中已有的不可用金额。独立模拟缺省使用终身上限和零锁定，交接审核强制填写两者。期初资金须已到位，零初始分配仍然有效。单期先筹足全部费用，不计算同一期内的货币再流通。
- `pledged_bps` 只作用于服务费。按期合计后先向下取整，再按三个账户的 `shares_bps` 分配并分别向下取整，尾数留在服务方。历史工作者分成仍属于被引用的 Mint 所有者。归档锁款只累计，实际履约结清需另行举证，不能当作可用收入。详见[原生分配规则](../../crates/protocol/src/state.rs)。
- 三户分别核算，不能自动挪用、增发补亏或替持有人扣款。`funding` 只填与服务费不重复的自愿资金，预测须有可核验的独立承诺，月末按实际到账复算。每一阶段的 `costs` 为首月成本，之后归档每月加 `archive_growth`，切换阶段重设基数。经济模型按最低费估算，未假定每笔自愿加费。
- `minimum_recurring_transactions` 给出不动用期初储备的单月交易量下限，`minimum_transactions` 允许使用本月期初余额，`null` 表示当前约束下不可达。1000 年测试共 12000 个月，固定交易量与成本，只检验整数核算和累计锁定。它不能保证未来收入。

### 预算批准和运营责任

每次批准覆盖 12 个月。每个账户都须计入正的月成本，正常情景逐月足额且年末储备不低于年初。另算一条前三个月交易和外部资助均为零的路径，全年仍需支付全部成本。压力情景允许消耗储备。若新预算不达标，公布缺口，先落实自愿预付资金、削减可延后支出或重提费率。不得解除既有托管义务、跳过验证或动用他人余额。

每月由运营方公布各账户期初、实收、已付、期末和欠缺，复核方核对付款回执、归档抽样恢复结果、服务合同及同一检查点下的可支出余额。实际付款仍由原生持有人独立授权。收入不足时暂停扩张并披露履约风险。旧任未结合同和未支付需求须写入新一年度的成本材料，不能在换届时清零。使用[已有成本和对账工具](../../docs/operations/ECONOMICS.zh-CN.md)另行检查外部成本、汇率、授权与结清凭证。

## 治理交接流程

运营组和独立复核组各四个席位。离任、接任两侧的两组都要分别取得至少三票。每组每次至少引入一位新控制方，不同角色不得共享席位或治理公钥。创始人没有保留席位、否决权或恢复密钥。服务收款、归档权利、归档托管分别使用互不重叠的原生多数授权策略，每组 3 至 16 把钥匙，至少容许一人缺席。核验实际控制方、利益冲突和钥匙保管独立性仍由人负责。

任意参与者可公开提案摘要。公示满七天后方可预检，发布满三十天失效。反对意见、处理记录与接任方恢复演练结果进入交接凭证。更改任何字段或凭证都要重新公示和签署。若无法得到法定票数，停止认可本次交接，保留现有记录。运营人员应在密钥余量足以覆盖公示、复核和重试时提前准备。

治理代次与原生签名池轮换分开。年度授权可跨多次普通密钥轮换。变更治理名单或年度资金安排时，在指定的原生换届上核对当前配置和继任者。普通密钥轮换仍须执行[原生换届程序](../../docs/operations/EPOCHS.zh-CN.md)。该工具只核对所选交接前后相邻的两份记录，更早的连续性由各自从可信创世重放的节点核实。

### 准备材料

将以下文件放在私有工作目录。首届由各方独立核对创世、名单、章程和初始检查点，再分别留存首届文件的摘要。不得从提交者提供的材料中自行推导并接受信任来源。

| 文件 | 内容 |
| --- | --- |
| `current.json` | `format` 为 `rld-councils-v1`，另含 `currency`、`domain`、`genesis`、`checkpoint`、`epoch`、`generation`、`mandate` 和 `councils`。初代 generation 为 0，mandate 为建制章程摘要，后续为前次批准的提案摘要。 |
| `proposal.json` | `format` 为 `rld-continuity-v1`，`parent` 为信任的 current 摘要，`published_at` 为 UTC Unix 整秒，`target_epoch` 为换届后的 epoch，`configuration` 为换届前配置 ID，另有 `successors`、`validators`、`fee_policy`、`shares_bps`、`budget` 和 `evidence`。 |
| `evidence/` | 四个无扩展名文件。分别为成本与压力假设 `costs`、服务费分配约定与收款授权 `mandate`、储备与外部资金证明 `funds`、继任名单与交接记录 `succession`。将每份原始文件的 SHA-256 填入提案的同名 evidence 字段。单件最多 16 MiB。 |
| `votes.json` | 最外层为 `outgoing` 和 `incoming`，各含 `operators` 和 `reviewers`，组内用控制方代号映射到独立签名的小写十六进制。 |
| `before.json` 和 `after.json` | 本地运行 `verify_ledger` 的完整原生输出，分别保留交接前和交接块本身的报告。另保存后者的证书 `tip.cbor`。 |

`councils` 和 `successors` 各有 `operators`、`reviewers` 两项，每项把四个小写控制方代号映射到 1952 字节 ML-DSA-65 原始公钥的小写十六进制。治理密钥与资金、节点密钥分开。独立签名端对 `observe` 输出的对应 statement 原样签名，使用 ML-DSA-65、空上下文、ASCII 字节、不带换行。工具仅验证 3309 字节签名。签署者应自行从公示材料重算 statement。

`validators` 为四个有序且唯一的原生身份 ID。`fee_policy` 来自已复核的原生费率文件，含三个 Owner 和三项最低费，合计须大于 3 个原子单位且不超过 0.001 RLD。最低费总和限制只约束此次治理候选。使用现有研究链早期费率的历史记录仍然有效。`shares_bps` 对应示例的 policy.shares_bps，`budget` 对应完整 scenario。完整可执行的合成输入和命令调用见[流程测试](test_governance.py)。

### 核对和归档

在仓库根目录执行。下列路径指向操作员的独立材料，输出文件必须是新文件。HEAD_ID、NOTICE_ID、RECEIPT_ID 和两个检查点必须分别从本地留存记录或独立渠道取得。

```bash
tool=tools/continuity/continuity.py
python3 -B "$tool" fingerprint current.json
base=(--current current.json --head "$HEAD_ID" --proposal proposal.json --evidence evidence)
python3 -B "$tool" observe "${base[@]}" --out notice.json
```

留存 notice_id，独立签署并汇总 votes.json。公示期间持续执行正常交易。等公示结束，再用一致的已复核费率和下一届公开库存运行 `rld handoff draft --fee-policy fees.json`，其他参数见原生帮助。接着对照相同高度的本地重放输出。

```bash
inputs=("${base[@]}" --notice notice.json --notice-id "$NOTICE_ID" --votes votes.json
        --draft draft.json --before before.json --checkpoint "$BEFORE_CHECKPOINT")
python3 -B "$tool" check "${inputs[@]}" --out receipt.json
```

预检摘要绑定公示记录、草案、前状态和全部投票。保留 receipt_id，原生换届仍须两届验证者审批、提交、确认。若提交前账本前移，重新生成原生草案并复核。仅在本地完全重放成功后执行最后一步。

```bash
python3 -B "$tool" confirm "${inputs[@]}" --receipt receipt.json --receipt-id "$RECEIPT_ID" \
  --after after.json --confirmed-checkpoint "$AFTER_CHECKPOINT" --tip tip.cbor --out next.json
```

确认时重算原预检，并比对紧邻的前驱、旧状态根、新状态根、配置、发行和退役数量。各方独立比对 next_head 并归档所有输入、签名、费用账和历史。下一次以 next.json 为 current。离线工具不会改写任何人的信任记录。同一前任若出现竞争提案，只能认可经独立核对的原生最终交接。遇到争议暂停更新，保存分歧证据。

### 边界与扩展

公示时间依赖各审核方独立保存的观察时间与时钟。文件摘要不能证明发票真实、资金可支出或控制方彼此独立。不能用对方附带的 JSON 报告代替原生重放。该流程是可选的链下审查，当前节点不会强制执行预算或分账。年度到期须另行复审，原生验证者不能依赖本工具代管资金。

预算、治理和原生编码分别放在 [economy.py](economy.py)、[governance.py](governance.py)、[native.py](native.py)。离线记录用固定格式和排序后的紧凑 JSON，原生标识沿用链上的 CBOR。遇到未知字段或规则版本时停止审核。将来可增加独立的格式读取器和新旧版本一致性测试。当前未启用跨域结算、算法切换或新账本规则。
