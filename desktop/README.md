# Rldcoin v4 desktop CPU miner

**主网尚未启动。** CI 提供的离线包只能预览界面。正式主网包需要已签署并通过原生核验的创世、独立核验的发行清单和固定 HTTPS 节点。软件不内置虚构的主网地址，不会把研究网络当作主网。下载前请通过独立渠道核对发行签名、网络标识和安装包摘要。

## 普通用户

1. 打开经过核验的客户端。窗口右上角分别显示离线预览、无货币价值的测试版或通过本地创世核验的主网包。此时没有联网，也没有开始挖矿。创世核验未通过时，钱包与挖矿按钮保持禁用。
2. 第一次使用时设置独立的长密码，确认后选择 **创建钱包**。按 **备份说明**，停止挖矿后分别保存加密钱包 `miner.wallet` 和匹配的最新 `latest.head`，密码单独保管。不要把密码或文件发给运营者。已有本机钱包可在左侧列表切换，**新建钱包** 不会覆盖旧钱包。跨网络、跨币种不能共用钱包。
3. 选择线程数并输入钱包密码，点击 **开始挖矿**。默认一个 CPU 线程，每个线程至少需 64 MiB 内存，另有进程开销。增加线程会提高发热与耗电。界面显示实际尝试速率、任务等待、节点离线重试和入队状态。没有收益承诺。
4. **停止挖矿**、关闭窗口或退出都会停止工作。再次启动需要重新输入密码并主动点击。软件不设置开机自启，不接受远程控制。
5. **核对余额** 可单独查询已认证的域内快照。钱包尚未识别时需密码。收到任务入队或回执未知的通知后，挖矿期间自动核对最近 64 笔未确认提交。仅当已验证的状态包含这笔挖矿操作产生的第一个未花费输出，地址、域与 1 RLD 金额均匹配，才标记最近已核实的奖励。已花费、隔离、会话重启后无法关联的奖励可能不在该提示中。余额单独以认证快照为准，连接失败时不显示估算余额。已请求的查询可能在停止后才返回。

4,096 个根各有 1,000,000 个唯一槽。初始分配为零，每次认证 Mint 发放 1 RLD，总量上限为 4,096,000,000 RLD。入队和收到节点回执均不会增加可用余额。单次查询无法保证取得全网最新检查点。

Wallets are scoped to `Rldcoin/<network>/<currency-id>/` under local app data
on Windows, Application Support on macOS, or XDG data on Linux. The default
wallet keeps the existing research path. Additional wallets have separate
`wallet-xxxxxxxx` subdirectories. Windows requires a local fixed volume for
LOCALAPPDATA. Use a private account and a private, executable temporary directory.
The app does not import, migrate, export or repair keys. Partial wallet files
stop setup. Passwords travel only through the child's standard input. The app
clears entries and overwrites mutable buffers. Python and Tk cannot guarantee
erasure of transient strings.

## Build and checks

Run from the repository root with Python 3.13, Tk and the pinned Rust toolchain.
For Linux, install a Chinese font such as Noto Sans CJK SC. Use `xvfb-run -a`
for native window and packaging tests on headless Linux.

```sh
python -B -m unittest discover -v -s desktop
cargo build --release --locked -p rld
python -B desktop/test_cli_wallet.py target/release/rld
python -m pip install pyinstaller==6.16.0
python -B desktop/build_desktop.py
```

Use `target/release/rld.exe` for the Windows wallet test. The test creates a
disposable research wallet, checks the descriptor offline and verifies the
stop path, EOF, parent exit and handling of a loopback node returning HTTP 503.
It supplies no work. The [desktop workflow](../.github/workflows/desktop.yml)
produces **offline** candidates only. It opens each recovered package and
checks Tk and the native CLI. No CI package contains a live network profile.
The adapter tests use fixtures and do not establish a real reward.

## Prepare an authenticated Earth profile

Obtain the public files, expected IDs, source digest and TLS certificate pin
from the independently reviewed launch record. The release operator does this
once. End users do not paste endpoints, grant credentials or run build commands.
Do not point these commands at a node's private working directory. Use only
the listed public files. `--output` must identify a new directory.

```sh
python -B desktop/prepare_profile.py \
  --network monetary --cli "$BIN/rld" \
  --currency "$PUBLIC/currency.json" --genesis "$PUBLIC/genesis.json" \
  --expected-currency "$CURRENCY_ID" --expected-domain "$DOMAIN_ID" \
  --expected-genesis "$GENESIS_ID" --node "$HTTPS_NODE" \
  --tls-certificate "$PUBLIC/node.pem" --tls-pin "$TLS_PIN" \
  --output "$PROFILE"
```

For research use `--network research`. Only the separate full-replay research
profile also requires `--inventory "$PUBLIC/admission.cbor"`. This must be
the canonical public inventory witness, with no private keys. Its digest is
sealed and the CLI rechecks the inventory. Inherited `RLD_PUBLIC_INVENTORY`
settings cannot select that file. Monetary packages reject this backend and
the inventory sidecar.

Review the generated profile independently before signing the release record.
The tool outputs an unsigned digest for comparison. Do not trust that digest
on its own. The profile folder contains exactly these public inputs.

| File | Contents |
| --- | --- |
| `currency.json` | CLI currency descriptor, with the v4 denomination and intended network. |
| `genesis.json` | The approved signed Earth genesis with its admission evidence. |
| `node.pem` | Public TLS certificate chain in PEM, leaf first. Never include private keys. |
| `mainnet.json` or `research.json` | Manifest described below. |
| `admission.cbor` | Full-replay research only. |

The manifest format is `rld-earth-mainnet-v4` or `rld-earth-research-v4`.
It contains `format`, `node` (HTTPS origin), `tls_pin` (SHA-256 of the leaf DER),
`currency`, `domain` (the bootstrap domain), `genesis` (genesis checkpoint
ID), `initial_anchor`, `source_digest`, `currency_sha256`, `genesis_sha256` and
only for full replay `inventory_sha256`. IDs and hashes are 64 lowercase hex
digits. Legacy three-file research profiles with the original four manifest
keys `node`, `currency`, `domain`, `tls_pin` remain research-only and carry no
genesis check.

## Package an independently reviewed profile

For a monetary build supply the SHA-256 of the exact `mainnet.json` bytes from
the authenticated release record. A changed or missing pin stops the build.
Do not take both the digest and profile from a single unauthenticated download.

```sh
python -B desktop/build_desktop.py --cli "$BIN/rld" \
  --mainnet-dir "$PROFILE" --mainnet-manifest-sha256 "$REVIEWED_MANIFEST_SHA256"
```

For a research candidate use `--research-dir "$PROFILE"` alone with the matching
CLI. Profile and CLI bytes are sealed together. Package checks cannot replace
publisher authentication. The built archive is **unsigned**. Sign and verify
the OS distributions and publish the authenticated hashes through the official
release process before distributing to users.

`mine-check` locally verifies the host, domain, monetary rules, signed genesis,
admission evidence, initial anchor and zero allocation on pinned builds.
`mine` repeats the check before opening the wallet. It checks the expected
domain and initial anchor on every work page, even after validator handoff.
TLS uses the reviewed certificate and pin. Work advertisements cannot certify
a payment. The CLI verifies native state and the checkpoint receipt before
reporting a remote balance. The desktop rejects a different origin, a rollback
or conflicting checkpoints within the same wallet session. It keeps no
persistent transaction history. A package update requires a newly authenticated
build. No automatic updates or network fallback are provided.

Before public release, run the [isolated rehearsal](../tools/research-vm/README.zh-CN.md),
then check mining, payout, spending and restart on each intended platform.
On Linux, after `payments.py` succeeds and before stopping the local nodes,
run the desktop readback using the same rehearsal workspace and executables.

```sh
python3 -I -B desktop/check_rehearsal.py --work "$WORK" --bin-dir "$BIN"
```

This packages the public research profile and executable in a temporary
directory, unpacks them and verifies the three final balances and checkpoint
through the desktop adapter against the live observer. It never reads
wallets, submits work or sends a payment. It does not exercise the GUI.
A passing offline self-check has no authority to start a monetary network.

If the desktop closes while a reward is pending, reopen the same wallet and
use **核对余额**. A new session can verify its spendable outputs but does not
restore the previous queue counter. Keep the original operation ID when
reconciling a research run. An unavailable status page cannot establish
whether a previous transaction settled.
