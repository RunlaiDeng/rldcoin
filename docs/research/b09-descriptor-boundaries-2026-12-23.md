# B09 prerequisite: actual host descriptor and configuration predicates (2026-12-23)

**Partial engineering evidence only. B09, A01 and mainnet remain unqualified.** The original [B09 acceptance](https://github.com/RunlaiDeng/rldcoin/blob/7a63a391b3b142d581657e1d2f905609a2008813/docs/roadmap/ACCEPTANCE.zh-CN.md) requires a combined deterministic one-way 4.24-year delay, simulated handoff, parallel versions, and no two redemptions of the same old ticket. Existing B07 and other application accounting fixtures do not verify that combination. This test does not model a payment or synthesize a proof of one. It instead tests the current actual library's non-financial, no-signature descriptor and coverage predicates relevant to an eventual B09 compatibility setup.

- Immutable source: [main 1802c999006a538c942e128f78a65510277daf9a](https://github.com/RunlaiDeng/rldcoin/commit/1802c999006a538c942e128f78a65510277daf9a).
- Research-only [test](https://github.com/RunlaiDeng/rldcoin/blob/ec3198d0929dfbb7dbed394a5bbc5939bd24e5cd/tools/interstellar-research/b09_descriptor_boundaries.rs) and [workflow](https://github.com/RunlaiDeng/rldcoin/blob/ec3198d0929dfbb7dbed394a5bbc5939bd24e5cd/.github/workflows/b09-descriptor-research.yml), commit ec3198d0929dfbb7dbed394a5bbc5939bd24e5cd; exactly two files added to a separate research branch. Standard hosted Ubuntu x86_64, Rust 1.98.0 (88d9e12ae 2026-08-18), locked packages prepared before test. Baseline archived into a fresh temporary directory; the test copied in as an integration test only. The workflow checks the original source commit and exact changed path set. It does not start a node/validator, run a state genesis, make or verify a signature or receipt, sign money, execute guests or build a prover.
- [Actual run 51431439824, job 158925128226](https://github.com/RunlaiDeng/rldcoin/actions/runs/51431439824/job/158925128226), 20:31:18–20:32:14 UTC, success. `cargo +1.98.0 test --locked --offline -p rld-protocol --test b09_descriptor_boundaries -- --nocapture`; **5 passed, 0 failed, 0 ignored**. Host test build 30.47 s. No payment throughput or timing inferred. No uploaded release or binary artifacts.
- Before/after SHA-256 equality of both locks and frozen profile required by the actual workflow:

| Input | SHA-256 |
|---|---|
| Root lock | `ca0537810764cf03c067b103402ca94f42262c9e95d13b95a8bcff38e9b162ee` |
| Guest lock | `9c4942dd1f2398e495a85b7246f21784172e2d78043613047627bf9ca1d982c8` |
| Frozen profile JSON | `ecb5203df68518bec3048b46aef34986a50c40acfb8c3aec91c1ad903914f4fa` |
| Research test | `578875c345e83b9f1d3dd94d67c85daa69ab8ff6eba75ebd64a4b50863fe9792` |

## Verified test boundaries

| Library path and test | Actual check and result |
|---|---|
| `Currency::id` / `Currency::validate` | Six distinct shape-valid IDs: baseline, altered network-purpose string, and four individual proof-profile field variations. Seven invalid variants (unknown purpose, encoding, backend, and four zero proof fields) rejected. No descriptor approved for real use by these calls. |
| `Configuration::id`, `Configuration::accepts`, `Cover::id` | Altered epoch, pool epoch and sequence change the configuration identity. Same declared family/anchor/signature/succession/custody coverage can match; this is NOT a verified handoff. Cross-currency cover IDs differ. |
| `Configuration::accepts` | Incompatible family, anchor, custody, signature profile, succession: five calls reject as expected. |
| `Configuration::validate` | Two hypothetical profiles were structurally advertised in a cover and matched the corresponding coverage predicate. Actual executable configuration validation still rejected the unsupported signature and succession profiles. |

The tests call the actual [model implementation](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/protocol/src/model.rs) with deterministic in-memory descriptors. A public RFC 8032 verification key is used only as a structural configuration input. No real or generated private key is present. The frozen profile is only read; hypothetical changes exist solely in cloned in-memory descriptors.

**Interpretation:** actual `Currency::validate` permits syntactically valid, nonzero changed proof fields; it is not a trusted-executable-profile gate. `Configuration::accepts` is a narrower coverage predicate; its success cannot override unsupported executable-profile rejection in `Configuration::validate` or substitute for a currency-scoped cover identifier and authenticated state. Distinct identity and structural rejection alone do not establish compatibility or payment exclusion. The actual [runtime](https://github.com/RunlaiDeng/rldcoin/blob/1802c999006a538c942e128f78a65510277daf9a/crates/node/src/runtime.rs#L158-L165) also checks the currency proof profile against its own source-bound executable prior to initialization; that separate gate was not executed by this experiment. The future B09 scenario still needs actual compatible/incompatible research versions, valid accepted succession and durable old-ticket tracking. No proof/transaction/old ticket was created, no ledger was loaded or changed, and no cross-version redemption was tested.

No change to main, release, consensus, frozen data, genesis, wallet, funds or deployment. Retain the failed A01 observations and original 40 acceptance criteria; do not count this as a passed item or a mainnet milestone.
