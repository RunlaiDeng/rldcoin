# Rldcoin open proof of work, ruleset 1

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
digest, package manager, public key or machine identity. The public domain
starts at Unix second 1798588800. A separately named development domain using
reduced costs can never satisfy the public network ID, even with the same name
and start. There is no mode that creates monetary balances at genesis.

Identifiers are SHA-256 digests represented as 64 lowercase hex characters.
Fixed-width integers in commitments are big-endian. Text uses a u64 byte
length followed by the bytes. The block digest covers the protocol tag,
network, parent, height, Unix seconds, required difficulty, miner, state root,
ordered payment count and IDs, and a u64 nonce. The block has at most 32
payments and the normalized compact JSON representation is at most 400 KiB.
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
`rld-pow/1`, X25519MLKEM768 key exchange and ephemeral ML-DSA-65 raw public
keys on both ends. This proves possession of the session's keys, not a
long-term identity or reputation. Network data is verified independently.
A seed can introduce peers but cannot name a valid tip. Sync uses block
locators, fork cursors, bounded pages and a pending payment inventory.
Connection limits are local resource controls and impose no global node cap.

The journal is append-only with an atomically published local head. Cold
start checks its committed prefix and revalidates all recorded transitions.
It does not trust a peer's state snapshot. Full accounts and block history
are memory-resident and are not pruned. Replaying unbounded history and
large numbers of branches remains a scaling constraint.

A versioned `rld-open-pow-branch-v1` archive carries the network ID, height,
tip and one block per line. A disconnected receiver can independently replay
it and compare the tip with a separately transported record. The ordinary
fork rule still applies. The envelope is a transport extension point.
Other domains cannot import its spending rights, and receipt of a file is
never authority to issue, refund or unlock money. Cross-domain settlement
and instant interstellar delivery are not implemented.

## Evidence and scope

[Tests](../src/pow/tests.rs) cover release boundaries, fee-only operation on
a synthetic capped prefix, time rules, commitments and work. The process
trial launches disposable nodes on one host. It does not test a geographically
distributed network, long disconnections at scale, an independent implementation
or public economic sustainability. This code is a research implementation.
