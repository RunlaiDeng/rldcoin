# Rldcoin

**Earth v4 research candidate.** No monetary genesis or mining service is live.
This revision changes the denomination, issuance budget and monetary fee limits. Read the
[release schedule and fee amendment](docs/operations/EARTH_V4.zh-CN.md),
[desktop research client](desktop/README.md), [operating budgets](docs/operations/ECONOMICS.zh-CN.md),
[settlement evidence workflow](tools/settlement/README.zh-CN.md) and
[isolated Linux rehearsal](tools/research-vm/README.zh-CN.md) together.

**Proof costs and V5 research.** The default V4 node skips empty Mint index work,
coalesces outstanding index updates and can reuse independently verified receipts
on the same host. V4 still uses Ed25519. The [isolated V5 runtime](tools/v5/runtime/README.zh-CN.md)
uses ML-DSA-65 and hybrid TLS key exchange on a fresh, zero-allocation research ledger.
It uses bounded replay and has no authority over V4 funds. See the [measurements and tools](tools/v5/README.zh-CN.md).
The 3.2.0 proof profile requires a fresh research domain.
Keep the matching earlier release for 3.0.6 evidence.

The current native guest uses contiguous input, accelerated SHA-256 and a
single inventory uniqueness check. Rebuild the prover and check the pinned
image before running a new ceremony. Monetary networks require succinct
RISC Zero receipts. A separate, opt-in research profile runs the complete
public inventory and signed local history on each verifier. A successful
full replay does not qualify the monetary prover for launch.

A clean Rust implementation of **Rldcoin: Interstellar Peer-to-Peer Payments**.
The canonical mechanism paper is [spec/WHITEPAPER.md](spec/WHITEPAPER.md), bound by
[its publication receipt](spec/WHITEPAPER_RELEASE_2026-10-20_PREFIX.json). The paper's SHA-256 is
`30ad8bfeca1a5da98ebd92f5f1acda56348f6d9686508d3da6180c873d4487e8`.

RLD is the only native payment and fee currency. The lifetime issuance budget is
**4,096,000,000 RLD**, with **10^24 atomic units per RLD** and **zero initial allocation**.
Each of 4,096 roots controls 1,000,000 unique slots. A certified Mint consumes
one slot for **1 RLD**. One new slot opens each second across the entire
network until all slots are open. An unused slot has no spendable balance.
See the [supply simulations](tools/economics/ISSUANCE.zh-CN.md).
Mining and placement use public Argon2id work. A relay acknowledgment, coupon,
proof, configuration signature or solved hash does not itself issue money.

This repository was rebuilt from an empty worktree. The former implementation
and private state were moved to the owner's macOS Trash. Existing remote Git
history is preserved; no legacy ledger or key migration is supported.

## Build and verify

The [v2 report](docs/roadmap/evidence/PROVER_REPRODUCIBILITY_V2.zh-CN.md) covers the earlier Linux builds. For v4, use the [current program binding](spec/EXECUTABLE_PROFILE.json) and the [two-host verification workflow](.github/workflows/measure.yml). The macOS check imports the canonical Linux guests.

Build the canonical guest programs on Linux x86_64. The Rust host uses
1.98.0, the RISC Zero SDK uses 3.2.0, and the guest compiler is the verified
Linux Rust 1.88.0 distribution. Install Git, Python 3.11+, CMake, a C++ toolchain
and the guest compiler. The [workflow](.github/workflows/build.yml) downloads
the official archive, checks its exact size and SHA-256 and sets
`RLD_GUEST_TOOLCHAIN` to the extracted directory containing `bin/rustc`.
The default is `~/.risc0/toolchains/v1.88.0-rust-x86_64-unknown-linux-gnu`.

```sh
cargo fetch --locked
cargo fetch --locked --manifest-path methods/guest/Cargo.toml
python3 -I -B tools/check-recursion.py
cargo build --release --workspace --locked
./target/release/rld profile --prover "$PWD/target/release/rld-prover"
python3 -I tools/pin-executable-profile.py
```

The two locked workspaces have different dependency graphs. The guest
compiler runs with a private, fresh work directory at a fixed physical path,
a clean environment and an offline Cargo cache populated only from verified
archives and exact Git trees. The 4.2.0 recursion packages include their own
programs. The guest pins RISC Zero's curve25519-dalek and crypto-bigint
precompiles by commit, while the host retains its independent implementation.
It needs about 2 GiB of space on an executable `/tmp` filesystem.
Concurrent builds serialize at this step. Existing work directories are
never reused. The locked SDK library packs the guest and compatibility
kernel and computes each image ID directly from the combined bytes.

To compare another clean pair, run the following on Linux. For independent
host evidence, repeat on another machine using the same source revision.

```sh
second=$(mktemp -d)
python3 -I methods/guest_build.py "$second"
python3 -I tools/pin-executable-profile.py --second "$second"
./target/release/rld-prover binding
```

A secondary host can assemble the published programs by setting
`RLD_GUEST_ELF_DIR` to the absolute directory containing both verified
`native.elf` and `controller.elf` files from the matching build. This path
checks source inventory, file bytes, kernel, combined programs and computed
images against the active binding. On macOS install Xcode and Metal, then
run `./tools/build-macos.sh` with that directory set. The helper selects
Metal 3.1 for the pinned vendor kernels. Importing these ELFs does not count
as an independent guest compilation.

### Versioned program binding

The active [v4 candidate](spec/EXECUTABLE_PROFILE.json) has a new source and program binding.
The [prior v4 profile](spec/history/EXECUTABLE_PROFILE_2026-12-29-replay.json)
and [cost comparison](spec/history/EXECUTABLE_PROFILE_2026-12-29-meter.json) used
3.0.6. They are historical benchmarks only. The upstream
[3.2.0 release](https://github.com/risc0/risc0/releases/tag/v3.2.0) requires
fresh receipts. The verifier accepts only the new pinned succinct profile for monetary domains.
The [v3 record](spec/history/EXECUTABLE_PROFILE_2026-12-28-v3.json) preserves the former denomination.
The [December 26 v2 record](spec/history/EXECUTABLE_PROFILE_2026-12-26.json) belongs to the previous revision.
The [October 2026 profile](spec/history/EXECUTABLE_PROFILE_2026-10-20.json)
is preserved byte for byte for historical checks. Old currency descriptors,
wallet contexts and stores must remain with their matching historical release.
The CLI and node refuse incompatible program profiles. No currency descriptor,
ledger migration or network launch is authorized by a successful build.

`rld-prover profile` reports the actual IDs and verifier parameters. The
`binding` subcommand adds the source inventory and measured artifact hashes.
The host rejects a stale inventory. Both CLI compatibility checks and CI fail
on any profile mismatch. Receipts still undergo full verification.

For an explicitly approved future source revision, build `rld-prover` alone
with `cargo build --release --locked -p rld-prover` on Linux without an import.
Rebuild the two guests in a separate clean environment. Use
`python3 -I tools/pin-executable-profile.py --second DIR --candidate NEW_FILE`
to produce a separate review file. The tool never updates the active profile.
Review the source and both builds, preserve the old binding, and rerun the
full host/prover comparison and tests before accepting any new version.

## Source-built CLI (offline inspection only)

With Rust 1.98.0 and host build dependencies, the CLI can be built separately
for local help and version inspection, without building a guest or prover:

```sh
cargo build -p rld --locked
./target/debug/rld --version
./target/debug/rld --help
./target/debug/rld mine --help
```

These commands do not require a wallet or connect to a node. With an independently
authenticated descriptor and intended endpoint, `rld mine-check --help`
shows how to check miner configuration offline before opening a wallet. It
checks local input consistency, not the remote node or release qualification.

A source build, a successful compile and a package version are not released,
qualified mining products. The desktop build workflow produces unsigned offline research packages.
There is no released mainnet installer. Qualification requires independent
release signatures, installation trials and real settlement evidence.

## Offline regression tests

With Rust 1.98.0 and Python 3.9 or later, run the following in the checkout.
The host tests use temporary local files, empty test wallets and loopback
servers. The separate accounting models use synthetic observations and amounts.

```sh
cargo test --locked --no-fail-fast -- --test-threads=2
bash tools/test-offline-models.sh
```

The compile workflow also checks the build provenance comparator and offline
mining demo. To reproduce these two steps, use Python 3.10+ and Node.js 22+.

```sh
python3 -B tools/pq-mainnet-research/a01/check_a01_pair.py --self-test
node --test tools/pq-mainnet-research/client/mining-demo.test.mjs
```

These checks exercise neither real transfers nor mainnet launch. Run
`cargo test --locked -p rld-prover` with the guest toolchain or a verified import.
See the [Linux build comparison and regression results](docs/roadmap/evidence/HOST_RELIABILITY_2026-12-26.zh-CN.md).

## Components

- `crates/protocol`: canonical CBOR, monetary types, counted prefix-map proofs,
  exact issuance work, native transitions, independent terminal controllers,
  authentication, succession and recursive verification relations.
- `crates/node`: durable replay, encrypted local signing custody, PBFT,
  signed and pinned-TLS contact carriage, bounded fragments, offline bundles,
  public signed-operation API, disk-resident verified native-history and execution-receipt indexes, independently
  scheduled bounded proving lanes (including recursive Mint index correspondence), disk state material and certified historical
  membership/absence queries. Native state uses shared immutable value and
  commitment paths. Controllers, conflict records, Mint facts, acceptance covers, historical fee policies, receiving families, service contracts, coupon uses, the UTXO map, operation map and five permanent decision/birth/funding maps execute
  through private disk adapters; indexed guest inputs authenticate UTXO, operation-log and five permanent-map accesses,
  plus controller/conflict, service/coupon replacement and family/acceptance/fee accesses, with Mint event/slot reads and appends when the exact correspondence certificate is available;
  other state collections still require complete execution material.
- `crates/cli`: wallet signatures and balances, ordinary CPU mining, placement
  work, payment/service/family drafts, evidence extraction, operator tools,
  cancellation and disconnected carriage.
- `methods`: actual RISC Zero native and controller guest programs.
- `crates/prover`: local proof generation and final independent verification
  before releasing the receipt.

See [operator instructions](docs/OPERATIONS.md),
[implementation boundaries](docs/IMPLEMENTATION.md) and the
[initial build record](docs/BUILD.json). Later source-bound compile receipts
live in `docs/builds/`; they do not retroactively qualify earlier source.

## Current boundary

This is an experimental implementation, not a launched monetary network. No
network keys or genesis were generated during this rebuild. No old balances or
keys are imported. Compilation is not runtime verification or a security audit.
Sustained capacity, complete large-history storage, independent key
custody, physical stellar links and mainnet operation remain unqualified.
