# Rldcoin

**A peer-to-peer currency for interstellar payments.**

**面向星际支付的点对点货币。**

**One currency, one ledger.** Rldcoin defines the rules for issuing,
transferring and verifying RLD. Human communications networks carry its
messages. If links reach other stars, a sender could use an ordinary RLD
address and a recipient could verify the same payment on the same ledger.
Today, anyone can run a node, mine test RLD and verify transfers within one network.

**一种货币，一本账本。** Rldcoin 负责发行、转账和验证，通信网络负责传递消息。
随着人类文明走向星际，我们希望身处不同星球的人也能用普通 RLD 地址收付款，
在同一本账本上独立核验交易。目前任何人都可以运行节点、挖矿和验证同一网络内的转账。
星际支付仍是长期目标。
主网尚未上线，测试余额没有货币价值，也不能兑换为主网资产。

**Testing only.** No monetary mainnet or test balance conversion. The public
testnet profile is available. A multi-host launch and 30-day public observation
are pending. There is no administrator key, validator roster, special treasury,
registration service or trusted source of consensus updates.

[Website](https://rldcoin.com/) · [White paper](https://rldcoin.com/whitepaper) ·
[节点手册](docs/OPERATIONS.zh-CN.md) · [部署与观测](docs/TESTNET.zh-CN.md) ·
[测试与内部复核](docs/READINESS.zh-CN.md) · [Protocol](spec/OPEN_POW.md)

## Frozen protocol rules

[Candidate rules](spec/V2.md) · [主网发布工具](docs/RELEASE.zh-CN.md) ·
[同步与存储](docs/HISTORY.zh-CN.md) · [Spending keys](spec/SPENDING.md)

The core protocol is frozen at the consensus behavior of `e78f2b08`. Run
`python3 -B tools/check_freeze.py` in the source tree to check the core
source digests and both genesis fixtures. The normal CI rehearsal runs the
same check. No start time or live network ID has been chosen.

The rehearsal uses the proposed mainnet rules with a separate
network ID. It starts at difficulty 4, adjusts every eight blocks and
adapts to gaps in production. It uses incremental account commitments,
compact history pages and both ML-DSA-65 and SLH-DSA-SHA2-192s spending keys
from height 3. ML-DSA-65 alone authorizes spending at the first two heights.
Existing test and research networks keep their rules. Back up data before
updating. Older binaries cannot read newly written account, fork or shared-key
rows directly. To roll back, restore a portable backup to a fresh directory.

New peers negotiate binary payments, exact inventory updates and reuse of
pending payments and public keys. A legacy peer automatically selects the
original TLS application protocol. For several signed payments, repeat
`--input` with `submit` to share a handshake. See the
[transport rules](spec/OPEN_POW.md#negotiated-relay) and
[带宽与存储实测](https://github.com/RunlaiDeng/rldcoin/blob/main/docs/RELAY_BENCHMARK.md).

The normal download stays non-monetary. A separate, explicitly pinned
release can be built once a start time and independently checked network ID
are agreed. No date, monetary binaries, operator, privileged key or initial
allocation is supplied here. Test fixtures must stay private to the test.
Run `python3 -B tools/mainnet_trial.py` from a built source checkout to
exercise mining, transfers, a fork, independent cold sync and recovery on
loopback. This starts no public service.

## Eight design goals · 八项设计目标

| # | [Design goals](https://rldcoin.com/#goals) | 设计目标 |
| --- | --- | --- |
| 1 | Make the rules as simple as possible to understand, implement and verify. | 极致的简单性。 |
| 2 | Maximize decentralization so anyone can participate without permission. | 极致的去中心化。 |
| 3 | Minimize the cost of running a full node on ordinary hardware. | 极低的节点运行成本。 |
| 4 | Preserve enough history to rebuild the ledger from one surviving complete archive. | 极强的数据生存能力，即使只剩一个完整归档节点也能恢复账本。 |
| 5 | Keep the economic model stable over the long term. | 长期稳定的经济模型。 |
| 6 | Resist quantum attacks and allow cryptographic algorithms to evolve. | 抗量子及密码算法演进能力。 |
| 7 | Keep the network running even if the founders stop maintaining it. | 无需创始人持续维护也能自主运行。 |
| 8 | Let anyone build new payment systems on RLD. | 允许未来任何人基于 RLD 创造新的支付系统。 |

## What belongs in the base

The base protocol acts as a digital mine and mint. Miners propose blocks
through open proof of work. Each full node checks how much RLD a block may
issue, verifies signed transfers and calculates balances. No operator has a
mint key. Fees move existing units to the miner.

The base also defines fork selection and supports ledger recovery.
For a given network all builds use the same rules, addresses and genesis identifier.
The included wallet is an optional local signer. Wallets and relays can
adapt to new communications links outside the frozen core. A delivery receipt
cannot change a balance. A distant node can verify the history it has received
but may still be missing a branch with more work. Payments seen during an
interruption can disappear from the selected history when contact resumes.

| Build | Command | Scope |
| --- | --- | --- |
| Public rules | `cargo build --locked --release --lib --no-default-features` | Mining, issuance, verification and read-only branch replay |
| Offline archive | Add `--features storage` to the library build | Database, full replay, repair, backup and recovery |
| Local signer | Add `--features wallet` to the library build | Encrypted spending keys without a database or peer service |
| Wallet-free node | `cargo build --locked --release --no-default-features --features node --bin rld` | Mining, validation, networking, signed transfer relay and recovery |
| Standard client | `cargo build --locked --release --bin rld` | Full node and optional local wallet commands |

Both CLI builds produce `rld`. Use separate target directories to keep both.
For the [external verification interface](spec/OPEN_POW.md#independent-applications),
use `rld::branch::verify` or the CLI's `verify-branch` command.

## Local validation

- [Key upgrade rehearsal](spec/OPEN_POW.md#spending-key-upgrade-rehearsal).
  Run `rld --rotation network` to inspect an isolated network that adds
  ML-DSA-87 at height 3. Never use its new addresses on another network.
  Existing profiles continue to use ML-DSA-65 exclusively.
- [百万账户实测](docs/RESOURCES.zh-CN.md) · [万年发行与矿工收入情景](docs/ECONOMY.zh-CN.md)
  · [初始节点退出演练](docs/TESTNET.zh-CN.md#本地预演与初始节点退出).
  The trials run on one machine. They do not establish public uptime,
  real-world mining profitability or interstellar settlement.

## Public rehearsal

For a shared non-monetary trial, agree on a common Unix start and verify the
rehearsal ID independently. The [deployment guide](docs/TESTNET.zh-CN.md)
covers the node, monitor, desktop and offline evidence checks. The
`--testnet` flag still selects the original testnet. Its observations do not
count toward the public rehearsal.

```sh
python3 -IB tools/soak.py candidate --start "${START:?agreed rehearsal start}"
python3 -IB tools/soak.py --mainnet-candidate "$START" --network "${REHEARSAL_ID:?agreed rehearsal ID}" check-network --binary target/release/rld
python3 clients/open_node.py --mainnet-candidate "$START" --network "$REHEARSAL_ID"
```

## Join V1 or run locally

Use Rust 1.98.0, a native C/C++ toolchain and CMake. From the repository root:

```sh
cargo build --release --locked --bin rld
target/release/rld --testnet network
python3 clients/open_node.py --testnet
```

In a verified package, use the extracted binary and `python3 open_node.py --testnet`
(Python 3.10+ with Tk). A validator needs neither a balance nor a wallet.
The desktop storage checkbox opts in to keeping the latest 86,400 heights of
block bodies. Leave it unchecked on archive nodes.

New bodies are compact and have local error correction. On a stopped full
archive, use `repack` to migrate legacy rows or persist repairs, `backup` to
save all branches on separate media, and `recover` to rebuild an independent
ledger offline. See [single-node recovery](spec/ARCHIVE.md) for commands,
tested failure boundaries and the versioned byte layout.

Supply a reachable peer to join an existing chain. There are no invented defaults
or mandatory operators. Without an initial contact a new node works in isolation.
Addresses can be obtained from different people. Repeat `--seed host:port` or
`--seed-file local.json`. Only direct contacts or verified gossip establish
connections. Operators have no authority over transaction validity.

```sh
target/release/rld --testnet node --data var/public --seed "${PEER:?supply a peer IP or DNS name and port}"
```

For a local rehearsal, start a node and then a second one in another terminal:

```sh
target/release/rld --testnet node --data var/a --listen 127.0.0.1:9736
target/release/rld --testnet node --data var/b --listen 127.0.0.1:9737 --seed 127.0.0.1:9736
```

To mine test coins, create an encrypted wallet with the standard client using
`rld --testnet wallet --wallet test.wallet` and add `--mine-to PUBLIC_ADDRESS`
to the node command. Keep encrypted wallet backups separate from the ledger.
The mining service never needs the spending key. Confirmations are probabilistic.

## What is verified

- Zero allocation, 4,096,000,000 RLD lifetime limit, 10²⁴ atoms per RLD.
  One issuance slot opens per second. Each accepted block can use at most
  one for 1 RLD. All fees go to the miner, including after subsidy exhaustion.
- ML-DSA-65 authorizes payments. Peer sessions use TLS 1.3, X25519MLKEM768 and
  ephemeral ML-DSA-65 peer keys. Spending keys are separate.
- The testnet accepts up to 64 payments and 800 KiB per block. Existing
  `open-research` and development IDs keep 32 and 400 KiB. Omitting the
  network option selects the original research profile.
- All received blocks are verified locally. Atomic disk snapshots accelerate
  restart. Use `inspect` for stopped-node state and `audit` for independent
  full replay on an unpruned store. Old open-PoW journals migrate on first
  open. Back up the directory first and never alternate client versions.
- Same-network archives support delayed delivery. A node rejects archives
  from other networks. No monetary mainnet starts automatically.

## Reproduce

```sh
cargo fmt --all -- --check
cargo clippy --locked --release --all-targets --no-deps -- -D warnings
cargo test --locked --release --all-targets
cargo test --locked --release --no-default-features --all-targets
cargo build --locked --release --bin rld
python3 -B tools/check_freeze.py
python3 -B tools/base_trial.py
python3 -B -m unittest discover -s clients
python3 -B tools/soak_test.py
python3 -B tools/network_trial.py
python3 -B tools/stability_trial.py
python3 -B tools/recovery_trial.py
python3 -B tools/package.py
python3 -IB tools/verify_release.py target/distribute
```

The following optional local tests exercise production-cost work or longer
synthetic histories. They use temporary storage and never dial external peers.

```sh
python3 -B tools/window_trial.py
python3 -B tools/autonomy_trial.py
python3 -B tools/rotation_trial.py
python3 -B tools/mainnet_trial.py
cargo run --locked --release --example slh_capacity
cargo run --locked --release --example accounts_trial -- 1000000
cargo run --locked --release --example economy
cargo run --release --locked --example payment_capacity
cargo run --release --locked --example storage_trial -- 50000
```

## History

The [retired prototypes](https://github.com/RunlaiDeng/rldcoin/tree/f8e60b538fe9649606f20c223d80c446cd384aaf/legacy)
remain in Git history and the repository. Git source archives, the Cargo
package, root build and node distribution exclude them. Never use those balances, keys or storage
as input to a live node. Original open PoW source at
[e9510af1](https://github.com/RunlaiDeng/rldcoin/tree/e9510af1ce155a34cb9f7ba550cf5bd3bd2a76f8).
