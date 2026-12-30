# Rldcoin

**Open proof-of-work research network. No monetary mainnet.** Anyone can run a
full node, independently replay the ledger and mine to an address they choose.
There is no validator roster, administrator key, registration service, mandatory
treasury or authority that signs upgrades. Research balances have no real value.

[中文运行手册](docs/OPERATIONS.zh-CN.md) · [Consensus and transport](spec/OPEN_POW.md) · [Process trial](tools/network_trial.py)

## Start a node

Build with Rust 1.98.0 and a native C/C++ toolchain with CMake. From a checkout:

```sh
cargo build --locked --release --bin rld
target/release/rld network
target/release/rld wallet --wallet my.wallet
target/release/rld node --data var/a --listen 127.0.0.1:9736
```

To mine, append `--mine-to <public-address>` to the node command. The node never
needs a spending key or wallet password. Keep encrypted wallet backups outside
the chain directory. The first address is created locally, without registration.

In another terminal start a second independent node and check its view:

```sh
target/release/rld node --data var/b --listen 127.0.0.1:9737 --seed 127.0.0.1:9736
```

For remote peers, listen on a reachable interface and supply one or more
reachable `--seed host:port` endpoints obtained independently. There are no
built-in operators or hosted seed services. A fresh node without any contact
will operate in isolation. Peers exchange validated contact hints and verify
all work and payments locally. Confirmations can be reorganized.

The optional Chinese desktop console runs with Python 3.10+ and Tk via
`python3 clients/open_node.py`. In a packaged build run `python3 open_node.py`
next to the extracted executable. On Unix set the extracted binary executable
with `chmod +x rld`. See OPERATIONS.zh-CN.md for payments and recovery.

## Economics and interoperability

- Zero initial allocation. The lifetime limit is **4,096,000,000 RLD**,
  with 10²⁴ atomic units per RLD. One slot opens per second. Each block can
  consume at most one available slot for 1 RLD. Unused slots remain available.
- The miner of the accepted block receives all included fees. Mining and
  transfers remain possible after the last issuance. Ordinary nodes volunteer.
- ML-DSA-65 authorizes spending. TLS 1.3 uses X25519MLKEM768 and proof of
  possession of ephemeral ML-DSA-65 peer keys. Peer identity confers no authority.
- Same-network offline histories support delayed delivery. Transfers between
  separate domains, bridges, compact ledger proofs and real funds are disabled.

## Verification

```sh
cargo fmt --all -- --check
cargo clippy --locked --all-targets --no-deps -- -D warnings
cargo test --locked --all-targets
python3 -B -m unittest discover -s clients
python3 -B tools/network_trial.py
python3 -B tools/network_trial.py --full-cost
```

The first trial uses an isolated development network for multi-page reorgs.
The second mines on the default research parameters with disposable local
processes and no external peers. Both use real wallets, signatures and TLS.

## History

The previous signed-committee network, measurements, desktop application,
deployment descriptors and workflows are preserved under
[legacy/committee](legacy/committee/README.md) for historical replay. Its
[white paper](legacy/committee/spec/WHITEPAPER.md) describes the old system.
That tree is outside the root build, CI and distribution. The new genesis,
account rules, wallet format and keys are distinct. Never point a new node at
legacy storage or import legacy balances. The exact previous checkout is
[15980d78](https://github.com/RunlaiDeng/rldcoin/tree/15980d7862a90c589871ec314fb952e1ccc505f5).
