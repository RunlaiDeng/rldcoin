# P0 首轮离线模型复现：2026-12-19 UTC

- 路线图基线：`7a63a391b3b142d581657e1d2f905609a2008813`。
- 环境：干净 Debian GNU/Linux 13 x86_64，官方 Rust 1.98.0（`88d9e12ae`），Rust 2024、`-D warnings`。
- 证据类型：单机串行、内存状态、合成订单和消息的**离线模型**。不运行实际 AI、不调用网络、不使用签名和真实资金；未修改原协议、证明、发行配置或节点运行时。
- 实际命令与用例映射：[复跑说明](../../../tools/interstellar-research/README.zh-CN.md)。
- 结果：9 通过、0 失败、0 忽略。D01–D04、E01–E03 仅对照到模型层；额外核对原子单位边界和跨期预留。没有做实机研究网、长期失联或真实链路实验。

```text
exact_atomic_units_and_boundaries                              ok
d01_fixed_terms_and_independent_vendor_scope                    ok
d02_budget_is_not_cash_and_reserving_is_idempotent               ok
d03_receivables_and_duplicate_settlement                        ok
d04_separate_grant_and_cumulative_limit_block_order_splitting    ok
a_pending_order_survives_a_period_boundary_without_double_charge ok
e01_ship_spends_locally_and_duplicating_views_does_not_fund_it    ok
e02_incomplete_no_spend_duplicate_delivery_and_unknown_origin   ok
e03_prepaid_local_stay_and_remaining_balances                    ok
```

例：经营款 `100 → 70（另保留 20，另预留 20）→ 82（实收 12）→ 62（结清预留）→ 59（经单独授权再投入 3）`。旅程款在三个域与运输中仍只计一次，目的地付旅店后旅客各域余额 `20 / 30 / 38`，另有旅店 `12`，合计 `100`。没有回执时，发起域保留“结果未知”。

A01 独立记录。截至此批，Linux `cargo fmt --all -- --check` 与 `cargo check -p rld --locked` 已通过；这些只是宿主检查。macOS 复现、真实 guest/prover 程序标识比对、A02 其后真实证明支付均未验收。五秒指标不适用于本模型，也未测量。
