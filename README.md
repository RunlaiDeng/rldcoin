# Rldcoin

**Native research build. No monetary network is enabled.** Start with the
[mission and migration boundaries](docs/operations/NATIVE_V5.zh-CN.md),
[Linux lab](tools/research-vm/README.zh-CN.md), [desktop client](desktop/README.md)
or [independent evidence capture](tools/settlement/README.zh-CN.md).

The default Rust workspace contains the protocol, node and CLI. It implements
ML-DSA-65 wallet, admission, consensus and contact signatures. Peer connections
require TLS 1.3, X25519MLKEM768 and a pinned ML-DSA-65 certificate. The
[executable profile](spec/EXECUTABLE_PROFILE.json) binds these sources and the
locked dependency graph to a segmented full-replay verifier.

Use a fresh research domain and fresh keys. Every verifier needs the public
inventory and the preceding history segments. V4 wallets, receipts, checkpoints
and balances are incompatible. Retain old data separately. Never overwrite a
V4 data directory. The [V4 snapshot](legacy/v4/README.md) supports reproduction
of historical experiments. Its guest toolchain, external prover and receipts
are excluded from the native workspace and distribution.

## Protocol and supply

The [Rldcoin white paper](spec/WHITEPAPER.md) describes the native ledger and
its recorded trials. [Read online](https://rldcoin.com/whitepaper) or
[download the PDF](https://rldcoin.com/documents/rldcoin-whitepaper.pdf).
The [30 December 2026 publication record](spec/WHITEPAPER_RELEASE_2026-12-30.json)
binds the source, PDF and figures. The Markdown SHA-256 is
`8cc388b20aeccd38be98d0828aa8421759064bfee8229054e5d7531df9a72b8f`.

The executable's `PAPER_SHA256` still identifies the
[October paper](spec/history/WHITEPAPER_2026-10-20_PREFIX.md) and its
[original record](spec/WHITEPAPER_RELEASE_2026-10-20_PREFIX.json).
This preserves the source identity of the measured build.

RLD is the only native payment and fee currency. The lifetime issuance budget is
**4,096,000,000 RLD**, with **10^24 atomic units per RLD** and **zero initial allocation**.
Each of 4,096 roots controls 1,000,000 unique slots. A certified Mint consumes
one slot for **1 RLD**. One new slot opens each second across the entire
network until all slots are open. An unused slot has no spendable balance.
See the [supply simulations](tools/economics/ISSUANCE.zh-CN.md).
Mining and placement use public Argon2id work. A relay acknowledgment, coupon,
proof, configuration signature or solved hash does not itself issue money.

## Succession and operating budgets

The [governance and funding guide](tools/continuity/README.zh-CN.md) covers
an optional offline review of native handoffs. Run
`python3 -B tools/continuity/continuity.py budget tools/continuity/example.json`
after installing the Python requirements below. This model separates pledged
service income from locked reserves and prior work-author payouts. Its example
costs and council thresholds are research assumptions. Approval alone has no
ledger effect. Confirmation needs independent native replay reports.

## Build and verify

Use Rust 1.98.0, Python 3.11 or later, CMake and a C/C++ toolchain.
Run these commands from the checkout root.

```sh
python3 -I -B tools/pin-executable-profile.py
cargo fetch --locked
cargo build --locked --offline --release --workspace --bins --examples
./target/release/rld profile
cargo fmt --all -- --check
cargo clippy --locked --offline --workspace --all-targets --no-deps -- -D warnings
cargo test --locked --offline --workspace --all-targets
```

The [build workflow](.github/workflows/build.yml) checks all target dependencies
and packages the native CLI, settlement checker, offline ledger verifier, binding and checksums.
After reviewing intentional source changes, use
`python3 -I -B tools/pin-executable-profile.py --write` to generate a new
research binding. Rebuild all participants and start a separate research domain.

For the loopback checks, use Linux with OpenSSL 3.5 or later in both CPython
and the openssl executable. Run in a private virtual environment.

```sh
python3 -m pip install --only-binary=:all: -r tools/v5/requirements.txt
python3 -I -B tools/v5/runtime/smoke.py --workspace --bin-dir target/release --validators 1
python3 -I -B tools/v5/runtime/smoke.py --workspace --bin-dir target/release --validators 4
```

The tests create disposable zero-allocation domains. They verify admission,
signed contacts, certificate pins and TLS negotiation at height zero.
[Local rehearsals](tools/research-vm/README.zh-CN.md) also cover validator
handoff and full-history verification. See the [epoch boundary test](crates/protocol/tests/epoch_replay.rs)
and the [recovery trial](tools/soak/RECOVERY.zh-CN.md) for their precise scope. The [rehearsal records](docs/roadmap/evidence/v5-epochs/README.md)
include per-epoch checkpoints and the limits of the tests.

## Scope

- The bootstrap roster has one or four validators. Each segment carries up to
  16 steps. Each committee has 65,536 signing positions. A handoff must use
  the final position or an earlier one. Each new committee needs new keys and
  its own verified inventory. The absolute ledger height continues across epochs.
  [Operators must prepare the handoff](docs/operations/EPOCHS.zh-CN.md)
  before exhausting the old signing pool.
- The [replay rules](crates/protocol/src/replay.rs) admit handoffs, Mint, local payments
  with local cover and a limited set of service operations. The CLI also contains
  research commands that cannot be committed to this profile.
- The [cross-domain proof experiments](tools/v5/V5-ROOTS.zh-CN.md) run separately.
  General succinct ledger proofs, operational cross-domain settlement and
  independent assessment of the complete system remain open. Cost reports
  contain measurements without a required savings percentage.

For prior implementation and operations details, see the
[archived documentation](https://github.com/RunlaiDeng/rldcoin/tree/3779c60591cddd43b7dc668c424b91fef799d741/docs).
