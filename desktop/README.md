# Rldcoin desktop research client

The Chinese desktop UI controls the native Rust CLI. It has no browser wallet,
remote control, startup mining, updater or automatic mining on reconnect after a
user stop. It only accepts a packaged **research** profile. An offline candidate
has its wallet, mining and balance controls disabled. A public monetary launch,
signed installers, network availability and real payouts are not established.

The v4 package requires 4,096 roots with 1,000,000 slots each, zero initial
allocation, 10²⁴ atoms per RLD and 1 RLD per certified Mint. The maximum
is 4,096,000,000 RLD. Redeploy with a fresh v4 research descriptor and
wallet. Earlier research currencies and balances are separate.

## User flow with a reviewed research package

1. Check the package provenance with its issuer. Start the app. It verifies its
   embedded CLI and public files, then runs an offline `mine-check`. No node
   connection, wallet creation or mining starts during these checks.
2. Set and confirm a dedicated local password. Select **创建钱包**. Record the
   separately retained encrypted `miner.wallet` and matching `latest.head` at
   the location shown under **备份说明**. Keep the password separate. Do not
   send wallet files or passwords to the operator. A partial wallet stops setup.
3. Select the CPU worker count. The default is one. Each worker needs at least
   64 MiB plus process overhead. Enter the password and select **开始挖矿**.
   The app checks the selected resources, verifies the local identity and starts
   the CLI. The work rate is the CLI's measured attempts per second for a
   completed round and resets to zero when waiting or stopped. CPU work
   consumes power and can heat a device. No income is promised.
4. **停止挖矿** closes the lifetime pipe. Closing the window also stops the
   process. Starting again requires a new explicit action and password.
5. **核对余额** requests a certified snapshot via `wallet remote-balance`.
   A locked session first needs the local password to identify its public key.
   The display shows the exact spendable amount for the configured domain,
   its ID prefix and verified height. It refuses other domains, even for the
   same currency. A snapshot is a completed read, not a persistent connection. Queued
   submissions never add money. A successful query does not identify which
   submission settled or prove the checkpoint is the newest one. Errors show
   an unknown balance. A backwards height or a conflicting amount at the same
   height is rejected within the current session.

Wallet storage is scoped to the currency ID inside `Rldcoin/research/` under
the current user's local app data on Windows, Application Support on macOS or
XDG data on Linux. Windows requires a fixed local volume for LOCALAPPDATA.
Use an account with a private home directory. The app
does not import, export, migrate or repair keys. It passes passwords through
the child's standard input, suppresses raw logs, clears entries and overwrites
its mutable input buffers. Python and Tk cannot guarantee erasure of transient
string copies. The frozen application needs a private, executable temporary
directory for the bundled CLI. The desktop client has no authority to set a
network's genesis, issue a slot or alter settlement rules.

## Build and checks

Run from the repository root. Use Python 3.13 with Tk, the Rust toolchain in
`rust-toolchain.toml`, and the matching source-bound executable profile.
For Chinese text on Linux use a system font such as Noto Sans CJK SC.
The first command uses only isolated fixtures. On headless Linux, use
`xvfb-run -a` for the native window and package checks.

```sh
python -B -m unittest discover -v -s desktop
cargo build --release --locked -p rld
python -B desktop/test_cli_wallet.py target/release/rld
python -m pip install pyinstaller==6.16.0
python -B desktop/build_desktop.py
```

Use `target/release/rld.exe` for the standalone wallet test on Windows. It
creates a temporary test wallet, reopens it, drafts a temporary research
descriptor, checks it offline and rejects incorrect input. The test also starts
the waiting CLI against a temporary loopback HTTP server that only returns 503.
No work is supplied. It verifies frontend stop, password non-echo, direct EOF
and an abrupt parent exit before removing the temporary directory. Run
`python -B desktop/app.py` to see the locked development preview.

The [desktop workflow](../.github/workflows/desktop.yml) targets Linux,
Windows and macOS. Each job builds the native CLI, runs the adapter, GUI
and disposable-wallet tests, then checks that the packaged executable can
open Tk and call the bundled CLI's help. It uploads an offline ZIP and
checksum under the workflow run only. Neither artifact authenticates its
publisher. Distribution signing, notarization, independent installation
and production acceptance remain separate.

## Packaging a research profile

Only a maintainer preparing a reviewed test campaign supplies a profile at
build time. Obtain the public inputs through an independently authenticated
channel and review the intended network, issuance start, bootstrap identity,
program binding, domain ID, node address and certificate. Use a dedicated folder outside
the repository with exactly three public files.

| Name | Content |
| --- | --- |
| `currency.json` | The CLI-compatible currency descriptor with `network` set to `research`. |
| `node.pem` | The intended HTTPS node's public certificate. |
| `research.json` | A JSON object containing `node` (HTTPS origin), `currency` (currency ID), `domain` (expected domain ID), and `tls_pin` (DER certificate SHA-256). Both IDs and the pin use 64 lowercase hexadecimal digits. |

```sh
python -B desktop/build_desktop.py --research-dir /path/to/reviewed-public-profile
```

The build runs `mine-check` before packaging and again from the packaged
self-check. Both `mine-check` and `mine` receive the configured
`--expected-domain`. A balance query checks the authenticated domain
reported by `wallet remote-balance`. Files are bound to the application at build time. A sibling CLI,
a user-supplied environment variable or a pasted URL cannot select the node.
The local digest checks require a trusted outer package and do not replace an
independently verified publisher signature. Changing the research profile
requires a newly reviewed build. No mainnet fallback exists.

For end-to-end acceptance, separately verify a real research node's task,
queue response, certified inclusion for the wallet, balance after restart,
payment and subsequent spend on each target OS. Record failure, unavailable
proof and stop behavior. The offline tests and packaged self-check provide
no evidence of live rewards.
