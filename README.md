# Rldcoin

**Rldcoin is a digital mine and mint.** Miners propose blocks through open
proof of work. Every full node independently checks how many new units a
block may issue, who can transfer existing units, and whether the balances
add up. No operator has a mint key.

**Rldcoin 定位为数字世界的矿山和制币工厂。** 矿工提供工作量，每个全节点独立核对
发行、转账和余额。零售支付、数字现金、星际结算和 AI 代理由独立程序开发。

**Testing only.** No monetary mainnet or test balance conversion. The public
testnet profile is available. A multi-host launch and 30-day public observation
are pending. There is no administrator key, validator roster, special treasury,
registration service or trusted source of consensus updates.

[节点手册](docs/OPERATIONS.zh-CN.md) · [部署与观测](docs/TESTNET.zh-CN.md) ·
[测试与内部复核](docs/READINESS.zh-CN.md) · [Protocol](spec/OPEN_POW.md)

## What belongs in the base

The base implements mining, bounded issuance, signed account transfers,
fork selection and recoverable history. Fees move existing units to the
miner. Every build uses the same rules, addresses and genesis identifiers.
The included wallet is an optional local signer. Retail payments, offline
cash, interstellar settlement and automated agents belong in separate
applications. No application may credit an account by submitting a receipt.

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

## Join or run locally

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
- Same-network archives support delayed delivery. Cross-domain settlement,
  automatic monetary launch and balances migrating across networks are disabled.

## Reproduce

```sh
cargo fmt --all -- --check
cargo clippy --locked --release --all-targets --no-deps -- -D warnings
cargo test --locked --release --all-targets
cargo test --locked --release --no-default-features --all-targets
cargo build --locked --release --bin rld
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
cargo run --release --locked --example payment_capacity
cargo run --release --locked --example storage_trial -- 50000
```

## History

The [retired prototypes](https://github.com/RunlaiDeng/rldcoin/tree/f8e60b538fe9649606f20c223d80c446cd384aaf/legacy)
remain in Git history and the repository. Git source archives, the Cargo
package, root build and node distribution exclude them. Never use those balances, keys or storage
as input to a live node. Original open PoW source at
[e9510af1](https://github.com/RunlaiDeng/rldcoin/tree/e9510af1ce155a34cb9f7ba550cf5bd3bd2a76f8).
