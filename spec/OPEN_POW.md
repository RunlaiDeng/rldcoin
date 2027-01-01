# Rldcoin open proof of work, ruleset 1

This file specifies V1. For the new rehearsal and proposed mainnet, apply
the [candidate rules](V2.md), including the distinct genesis, work schedule,
Merkle commitment, second spending family and compact transport. V1 tests
and research ledgers retain their existing rules.

This research ruleset has no membership list, signing committee, privileged
transaction, hard-coded seed, trusted checkpoint, governance treasury or
remote administrative method. A full node never needs a wallet. An operator
chooses software locally. Changes to the validity rules require an explicit
protocol decision by node operators and may split the network. Git repository
permissions do not grant a right to issue coins or select a branch.

## State and block validity

The initial state is empty. The public network ID doubles as the genesis
parent ID. [The genesis encoding](../src/pow.rs) hashes a protocol domain
separator, network name, test-mode flag, start, Argon2 costs, time and resource
parameters, issuance budget and atom scale. It has no dependency on a binary
digest, package manager, public key or machine identity. Both the research and test domains use Unix second 1798588800 as
their slot origin. This parameter does not establish that a public service
ran from that date. A separately named development domain using
reduced costs can never satisfy the public network ID, even with the same name
and start. There is no mode that creates monetary balances at genesis.

Identifiers are SHA-256 digests represented as 64 lowercase hex characters.
Fixed-width integers in commitments are big-endian. Text uses a u64 byte
length followed by the bytes. The block digest covers the protocol tag,
network, parent, height, Unix seconds, required difficulty, miner, state root,
ordered payment count and IDs, and a u64 nonce. On open-research and legacy dev domains the limits are 32 payments
and 400 KiB of normalized compact JSON per block. Open-testnet-1, the rehearsal
and the mainnet plan bind 64 payments and 800 KiB in their genesis IDs.
Unknown fields are rejected. The wire JSON is not used for signing. Account
commitments include issued atoms, sorted addresses, balances and spend nonces.
The entire post-state must sum exactly to issuance.

Each node checks the direct parent, height, network, threshold, timestamp,
proof, payments in order, miner payout and resulting state root. A timestamp
cannot precede its parent or exceed the validating node's local Unix clock by
more than 30 seconds. The future bound is a local admission condition. Time
must be reasonably synchronized. There is no wall-clock reading inside a
historical monetary transition.

## Mining and fork choice

The block digest bytes are the input to standard Argon2id v19 with 65,536 KiB,
three iterations, one lane, a 32-byte result and the fixed domain salt
`RLD-OPEN-POW-WORK-V1`. The most significant 64 bits must be at most
floor((2⁶⁴ − 1) / d). Difficulty d is a power of two from 1 to 2⁴⁸. The
public starting value is 64. The isolated development preset uses 64 KiB,
one iteration and starting difficulty 4.

The branch-local window has 32 blocks. Every 32nd block sets the next target
from the last minus first timestamp of that window, covering 31 intervals.
The reference span is 310 seconds. Below 232 seconds the next difficulty
doubles. Above 465 seconds it halves. Otherwise it stays constant. Both
directions clamp at the bounds. No external work or speed report is trusted.

An accepted block adds exactly d to a checked u128 work sum. Choose the
valid tip with greatest work. A tie uses the smaller tip ID. A node can
therefore adopt a shorter chain. Never pool the balances or issuance of
competing branches. A reorganization undoes the losing changes, applies the
winning changes and rechecks detached payments and their dependents before
old pool entries. The local pool holds at most 1024 payments. Excess payments
may be resubmitted from retained copies. Confirmation is probabilistic.

## Payments and issuance

A payment binds its own network, signer, recipient, amount, fee and nonce.
The address commits to the full ML-DSA-65 verification key. The exact
[message](../src/payment.rs) and [signing context](../src/wallet.rs) are
distinct from transport identity. Amounts use checked u128 arithmetic and
canonical decimal strings in JSON. A transfer requires a distinct recipient,
positive amount, fee of at least one atom, sufficient funds and the next
consecutive u64 spend nonce. The first nonce is 1. An earlier payment in the
same block may fund a later one. The miner payout is credited last.

One RLD is 10²⁴ atoms. Lifetime issuance is at most 4,096,000,000 RLD. At block
time t the number of slots open is zero before start, otherwise the smaller
of 4,096,000,000 and t − start + 1. Each block consumes the next slot for one
RLD if available. There is no choice of slot, catch-up batch or duplicate
claim. Unused slots remain open. A block receives zero subsidy if no new slot
is available. Fees are transferred entirely to its miner, including after the
cap. They are never counted as new issuance. There is no guarantee of future
fee income, archive funding or mining profitability.

## Peer protocol, durability and delayed delivery

Peers exchange length-prefixed public messages over TLS 1.3 with ALPN
`rld-pow/2` or `rld-pow/1`, X25519MLKEM768 key exchange and ephemeral ML-DSA-65 raw public
keys on both ends. This proves possession of the session's keys, not a
long-term identity or reputation. Network data is verified independently.
A seed can introduce peers but cannot name a valid tip. Sync uses block
locators, fork cursors, bounded pages and a pending payment inventory.
Connection limits are local resource controls and impose no global node cap.

Up to 32 explicit contacts can be resolved from multiple DNS names
and local network-bound lists. Testnet and rehearsal clients wait for a
successful exchange with a known, locally verified tip when starting a miner
with bootstrap contacts. A peer cannot authorize a new state. Up to four
expanded non-empty blocks fit one page, with up to 64 blocks during empty
catch-up. The previous eight-block research format remains interoperable.

### Negotiated relay

The preferred ALPN is `rld-pow/2`. If either endpoint offers only
`rld-pow/1`, use the original Sync, Push and Status formats, including
the original compact history on V2 networks. Never retry failed authentication
as plaintext. The transport version is independent of network identity.
Every command begins with a length-prefixed JSON request containing the
network ID. Only the new ALPN enables Relay and Submit. All lengths below
are four-byte big-endian payload lengths. All binary integers are unsigned
and big-endian. Every ID uses its full 32 bytes.

**Relay.** Supply the listening port. Each round exchanges the dialer's
inventory, listener's inventory, dialer's page and listener's page, in order.
The listener can request another round with `keep`. Each connection lasts
at most 24 rounds within the original socket deadline. Up to four of eight
incoming workers can reserve multi-round sessions. Two simultaneous dials
may coalesce the same ordered pending batch for the same endpoint and TLS
public key for 300 ms. No suppression affects historical blocks.

| Inventory frame, in order | Size |
| --- | ---: |
| Mode, 1 for snapshot or 0 for difference | 1 |
| Locator count | 1 |
| Pending pagination offset and removal count | 2 each |
| Active tip, separate from the fork cursor | 32 |
| Ordered locator, up to 74 IDs | 32 per ID |
| Removed IDs then added IDs, or all IDs in snapshot mode | 32 per ID |

The first round requires a snapshot and a nonempty locator. A zero locator
count reuses the previous locator on that connection in that direction.
A snapshot has no removals. Reject unknown removals, duplicate entries and
inventories over 1,024 IDs. On disconnect discard both baselines. Wait to
send pending payments to a peer reporting an unknown tip until the local
node knows that block. Never select a branch from that hint.

A page starts with a framed JSON header (`tip`, `hints`, `offset`, `blocks`
as a count, and `keep`), then one framed pending batch and one frame per
block. A pending batch contains a single zero byte if empty. Otherwise,
encode 1–32 original payments using the existing [compact codec](ARCHIVE.md)
with the agreed network and all other header fields zero. This container
is never inserted as a block. Reject any other header values.

For a block, the low seven bits of its first byte give the number of
references to advertised payments. Each entry contains a one-byte original
position in increasing order and one full ID. Include all other transactions
in a compact block with the original header. If the high bit is set, insert
a nonzero one-byte key reference count after the payment references, then
pairs of a four-byte offset in the reconstructed compact body and a two-byte
key index. Omit those raw keys from the compact body that follows. The
zero-based page dictionary contains distinct inline ML-DSA keys in order of
first appearance in earlier blocks of this page. Never share keys between
pages or derive this dictionary from pool entries. Check the reconstructed
key locations and IDs. An evicted payment invalidates the page. The next
connection advertises a fresh inventory so the sender can include missing
payments in full. Enforce both encoded and expanded block and page limits.
Run the original work, signature and state checks on the reconstructed data.

**Submit.** Supply a count of 1–64 and transfer framed pending batches in
order, filling each with 32 payments before starting the next. Decode the
entire request, then apply the ordinary submission checks one payment at a
time. Stop on the first error. Return a framed JSON count of acknowledgments,
including valid repeats. After flushing a multi-payment submission, the
client can wait through the remaining portion of the original 12-second
connection budget for the single reply. Incoming workers and single-payment
requests keep the standard three-second idle timeout. A later failure does not roll back prior submissions.
A legacy peer receives a separate Push request per payment. No acknowledgment
provides block confirmation.

### Local durability

A local redb transaction updates the body, fork record, best-height index,
account changes, pending pool and tip together. The persistent fork records
contain the parent and reversible account deltas. The 16 MiB database cache
is separate from the current account state, pending payments and PoW memory.
The ordered account map shares unchanged leaves across snapshots. Checking a
state root still visits all accounts. CPU cost grows with active state.

A normal restart loads only locally committed state. It checks network and
genesis, the active tip, account commitment and amount conservation, pending
signatures and the last block against the restored parent. This assumes local
storage integrity, without importing a peer-supplied database. Full audit
replays the selected chain and all forks and compares the results with the
stored snapshot. [Single-node recovery](ARCHIVE.md) describes the compact
body format, local repair and independent replay from one complete database
or portable backup. If all local copies are incomplete, resync from peers.

Pruning is a local, explicit option. It discards signed block bodies while
retaining all heights, chainwork and reversible changes. A heavier fork can
still replace the selected chain below the watermark. A pruned node may need
other peers to resubmit a detached payment. It cannot serve the deleted prefix,
export a full history or audit from genesis. Rebuild from an archive to recover
those capabilities. Disk usage for indexes and undo data continues to grow.

A versioned `rld-open-pow-branch-v1` archive carries the network ID, height,
tip and one block per line. A disconnected receiver can independently replay
it and compare the tip with a separately transported record. The ordinary
fork rule still applies. The envelope is a transport extension point.
Other domains cannot import its spending rights, and receipt of a file is
never authority to issue, refund or unlock money. Cross-domain settlement
and instant interstellar delivery are not implemented.

## Independent applications

Rldcoin is the monetary base. The only source of new units is the block
subsidy. Normal same-network transfers require ML-DSA-65 authorization.
The wallet feature adds local signing, with no effect on block validity.
The storage and node features add local persistence and live communication.
Neither a wallet nor a relay can assign balances or override fork choice.

A verifier may depend on `rld` with `default-features = false`. Feed an
exported JSON Lines branch through a bounded reader. For example, a caller
can pass a buffered file delivered long after it was produced.

```rust
use rld::{branch, now, pow::Network};
use std::{fs::File, io::BufReader};

fn check(path: &std::path::Path, expected_tip: &str) -> anyhow::Result<u128> {
    let input = BufReader::new(File::open(path)?);
    let (tip, _) = branch::verify(input, &Network::testnet(), expected_tip, now())?;
    Ok(tip.issued)
}
```

Use an independently obtained tip and the intended network. V1 requires
an LF-terminated header with fields `format` (`rld-open-pow-branch-v1`),
`network`, `height`, `tip`, then one LF-terminated block per height from
1 through the declared height, followed by EOF. The header limit is 1024
bytes and the block limit is network-specific, excluding LF. Verification
replays work, signatures, issuance and state roots. The reader only returns
a result after checking the end of the stream. Memory grows with the account
set, with one bounded record buffer. It opens no peer session or database.

The command `verify-branch --input FILE --expected-tip ID [--address ADDRESS]`
uses the same verifier. On success it emits a JSON object with the format,
network, height, tip, state root, cumulative work, issued atoms, next difficulty,
account count and probabilistic finality. An address adds its balance in atoms
and last spend nonce. Issuance, balances and cumulative work are decimal strings.
Errors produce no successful report. Treat reports as local observations.

An independently verified branch can be out of date or lose to another
branch. Applications must handle reorganizations. A relay can carry
ordinary signed transactions and blocks over a delayed link. Its delivery
receipt proves neither inclusion in the selected history nor finality.
Nodes apply the same verification and fork rules regardless of how the
records arrive. Any change to monetary validity requires a separately
reviewed ruleset, new compatibility vectors and voluntary adoption. This
boundary permits future transport and application work without reserving
an administrator key.

## Spending key upgrade rehearsal

Only `--rotation` selects the non-monetary domain `open-rotation-1`.
The genesis commitment appends ASCII `/ADD-MLDSA87-TAG02` and big-endian
u64 3 immediately after the V1 rules string. Start, work and supply match
the research profile. The limit is 25 transfers and 409,600 bytes per block.
Network ID is `a6e719ee457249043be025b8d5f57bfb23c1f5bfd6eb233f72ab9bc19e67f426`.
The offline package verifier independently derives this ID and state root.

| Candidate height | Accepted spend signatures |
| --- | --- |
| 1 and 2 | ML-DSA-65 |
| 3 and later | ML-DSA-65 and ML-DSA-87 |

Original addresses, signed messages and key encodings remain unchanged.
For ML-DSA-87, `public_key` is the hex tag `02` followed by the 2,592-byte
raw verification key in lowercase hex. The 4,627-byte signature is lowercase
hex. Derive the address with the ASCII prefix `RLD-POW-MLDSA87-ADDRESS-V1`
and the raw key. Use the existing signed terms with signature context
`RLD-POW-MLDSA87-PAYMENT-V1`. Encrypted wallets authenticate the alternate
header `RLD-POW-MLDSA87-WALLET-V1`. This changes no TLS key.

Use `Network::verify_payment_at` with the intended candidate height.
Block acceptance uses the candidate branch height. Pending admission and
rebuild use the next height of the selected branch. A valid signature
alone cannot establish inclusion, ownership of funds or finality.
Old spenders remain valid after activation. The owner can transfer to a
fresh key with an ordinary signed transaction. A receipt or a file cannot
convert balances across networks. Addresses alone do not identify the
recipient's suite. Confirm the network and wallet support before paying.

Both suites use the same ML-DSA family. This tests a parameter upgrade,
not a change of cryptographic family. A new scheme needs a reviewed
implementation, a distinct tag, address and signing contexts, size limits,
consensus activation rules, and vectors for historical replay. There is no
remote activation key, automatic selection or mandatory wallet replacement.

## Public profiles and upgrade procedure

The testnet genesis parent is
`17de0fa7768f711175ee0476ba89dd90f68ea5176bb972bcf79666f62a50abc0`.
Its empty state root is
`8c373c0285551673e76bff66e6e7ba9d4c3d18a88e8b0b37789e1fa3a08a0565`.
The Python package verifier reconstructs both values independently of Rust.
The research, test, rehearsal and planned monetary domains are distinct.
A future monetary release must publish the proposed Unix start and the
matching independently reproducible network ID before launch. A read-only
`mainnet-plan --start UNIX_SECONDS` produces these parameters for discussion.
A rehearsal uses `--mainnet-candidate UNIX_SECONDS` on its own isolated network.
No schedule is selected here. The test distribution refuses activation.
Production builds require both public compile-time values RLD_MAINNET_START
and RLD_MAINNET_ID to agree. They confer no signing or upgrade authority.
A new ruleset needs published vectors and voluntary client adoption. There
is no automatic transition of research balances.

## Evidence and scope

[Tests](../src/pow/tests.rs) cover schedule boundaries, fee-only operation on
a synthetic capped prefix, commitments, work and profile separation.
[Stability tests](../tests/stability.rs) cover eight development difficulty
windows and signed blocks. Process trials use disposable peers on one host.
[Observation](../tools/soak.py) requires independent public endpoints and
elapsed time. No local trial establishes geography, public uptime, future
miner economics or the feasibility of millennia of unattended operation.
