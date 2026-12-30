# Rldcoin: Interstellar Peer-to-Peer Payments

Runlai Deng

dengrunlai@gmail.com · rldcoin.com

30 December 2026

**Abstract.** A ship may lose contact with Earth for months and still need to pay its suppliers every day. Rldcoin assigns each spendable output to one local ledger. Owners sign payments, an admitted committee orders them, and a verifier can reconstruct the resulting balances from public records. A single issuance schedule limits the lifetime budget to 4,096,000,000 RLD. A signed handoff changes the validators while preserving the ledger’s history.

We trace one unit from its creation through 30 payments, two committee changes and a restart. The experiment used four validators and one observer on a single Linux host. At height 20, the three wallets, service outputs and archive reserves accounted for every atomic unit. The paper describes the records needed to repeat that check, the interruptions observed during the run and the additional conditions a payment between distant ledgers would require.

**Publication scope.** The software accepts isolated research domains. No mainnet has launched. Test balances have no monetary value. Cross-domain settlement remains experimental.

## 1. A payment system for separated worlds

A crew member buys a replacement seal from the ship’s workshop. The technician needs to spend the proceeds on parts before the next contact with Earth. If every payment needs an answer from Earth, a local shortage of spare parts can turn into a shortage of usable money even when everyone aboard can communicate.

### A local decision

Rldcoin calls a group of participants that share one authoritative ledger a **domain**. A domain may serve a ship, a settlement or a laboratory. Each spendable output has a home domain. There, its owner can authorize a payment and the validators can agree on its place in the history. A local observer can check the result without contacting another domain.

Isolation is bearable only when the community already has usable funds, enough validators, the required records and the resources to continue operating. Carrying an Earth wallet aboard the ship does not move the spending rights recorded on Earth. A partition inside the ship can still stop progress if too few validators can reach one another.

### A different problem at the destination

Now suppose the workshop orders a part from Earth. A payment to the supplier must change which ledger recognizes the funds. The ship has to give up the right to spend them again. Earth must verify that surrender before the supplier can spend the payment. A relay that keeps a copy of the message cannot make either decision.

The protocol therefore separates local payments from transfers between domains. The native ledger implements the local path. Separate experiments examine what a destination could verify about a distant source. Section 11 describes the additional state and communication those transfers would need.

### What this paper describes

The implementation examined here is the Rust protocol, node and command-line workspace in [source revision 01d3da4](https://github.com/RunlaiDeng/rldcoin/tree/01d3da4ed868b327ae468978a5e3dbf23baeb3d5). The measured runs used the executable built from revision a792cbf. The later revision publishes the measurements and supporting tools while retaining the same executable source digest. Section 12 identifies the material needed to compare a new run with those records.

## 2. The ledger and its participants

A verifier starts by identifying the currency and the ledger. A currency description fixes the initial domain, issuance parameters, validator identities, encoding rules, work profile, resource limits and verification method. The implementation derives a currency identifier from the encoded description. Independent laboratory runs may share the name RLD while having different identifiers. Their balances must stay separate.

### The starting record

The signed genesis record establishes the initial configuration and a history with no spendable allocation. The bootstrap domain receives issuance rights over empty slots. It creates no initial founder, investor, service, treasury or validator balance. A verifier checks the genesis identity and the public inventory that describes the admitted signing keys.

| Participant | Decision or record |
| --- | --- |
| Owner | Authorizes the exact inputs, recipients, change and fees. |
| Work author | Submits signed work for a particular eligible slot. |
| Validator | Checks a proposed batch and votes under the active configuration. |
| Observer | Replays the committed history and checks outputs without voting. |
| Service provider | Receives a fee or holds resources under specific service terms. |

One person can perform several roles in a laboratory. Five processes run by one operator still represent a single operational environment. The distinction matters when interpreting a quorum or a recovery result.

### What changes at a checkpoint

A batch moves the ledger from one committed state to the next. The state includes unspent outputs, issuance rights, certified Mint events, service commitments, fee policies, validator configuration and records of applied operations. The checkpoint ties the transition to the previous checkpoint and to a commitment to the resulting state.

A wallet balance is a sum over the outputs the owner can use at a particular checkpoint. Another node can reproduce that sum. To compare two reports, first match the currency, genesis, height and checkpoint. An older, valid answer can still be out of date.

The [currency and ownership definitions](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/protocol/src/model.rs) and [state transitions](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/protocol/src/state.rs) specify the fields checked at execution.

## 3. A finite issuance schedule

RLD is the only native unit for payments and fees. The ledger counts amounts as integers. One RLD contains 10²⁴ atomic units. The issuance budget has 4,096 groups called roots, each containing 1,000,000 unique slots. One certified Mint consumes one slot and issues 1 RLD. This gives a lifetime budget of **4,096,000,000 RLD**.

### One clock across all roots

Let r be the root index from 0 to 4,095 and j the slot index within that root from 0 to 999,999. If the configured start time is T, the slot opens at the following UTC second.

```text
open(r, j) = T + 4,096 × j + r
```

![Figure 1. A single schedule interleaves the roots. Opening a slot makes it eligible for work. Only a certified Mint creates a balance.](https://rldcoin.com/diagrams/slot-schedule.svg)

The integer offset divided by 4,096 gives j as the quotient and r as the remainder. Every second in the schedule therefore has exactly one slot. The last opens 4,095,999,999 seconds after the start. Moving to a new committee leaves the clock and the slot coordinates unchanged.

### Open capacity and actual issuance

During the first 365 days, counting the start and excluding the anniversary, at most 31,536,000 slots open. A slot can remain unused after it opens. Several previously opened slots may be consumed in a later second. The schedule bounds cumulative issuance without promising a particular rate of successful mining.

An unused right has no spendable value on the ledger. A lost key or retired balance cannot reopen a consumed slot. The [issuance model](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/tools/economics/ISSUANCE.zh-CN.md) gives additional time horizons and simulation assumptions.

## 4. From public work to a certified Mint

Each grant identifies the domain authorized to exercise a range of slots. A cursor records the next slot in an active range. The accompanying anchor ties a work submission to that position. Work prepared against an earlier cursor cannot move the cursor a second time.

### What the worker signs

A candidate names the grant, slot, home domain, current anchor, payout policy, acceptance policy, nonce, time and challenge. The signature must match the single key that owns the proposed reward. Validators check the domain, grant and anchor, confirm that the slot has opened, and reject an already consumed coordinate.

The [work implementation](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/protocol/src/work.rs) uses Argon2id, version 19, with 65,536 KiB of memory, three passes, one lane and a 32-byte result. It derives the input and salt from the encoded work in separate contexts. Validators read the result as a big-endian integer. At weight 1 the first two bytes must be zero. At higher weights the implementation divides the original threshold by the effective weight, rounding down.

### How the domain adjusts work

A domain starts at weight 1. After 128 accepted Mint events, it compares the observed time window with a target of 256 seconds. It clamps elapsed time to the interval from 128 to 512 seconds, scales the weight by the target divided by that interval, rounds to the nearest integer and bounds the result between 1 and 256. The window also advances its challenge.

For each full hour of inactivity the effective weight halves with integer rounding down, to a minimum of 1. The adjustment stops after eight shifts. Neither adjustment changes the number of slots or the amount issued per slot.

### When a wallet can count the reward

The transition checks the payout and applicable policy, records the Mint, advances the cursor and anchor, and creates one output. A wallet can count the reward after confirming that output in a certified state. A solved work item, an HTTP response and a queued submission each precede that check. Mining confers no vote in payment consensus.

## 5. Spending, change and fees

An output identifies its owner, home domain and one or more amount components. Each component names an acceptance policy, called a cover, that describes the authorities and rules associated with it. In the local payment path, execution preserves the amount under each cover. Equal numbers in two different policy categories cannot silently substitute for each other.

### The owner’s instruction

An owner policy specifies a threshold and up to 16 distinct, ordered key identifiers. A payment supplies the required authorization for each distinct input owner. The ledger checks that every named input exists, belongs to the domain, is usable and occurs only once. It checks authorization before removing the spent outputs and installing their replacements.

A local payment can name up to 64 inputs. Ordinary outputs and fee entries together cannot exceed 64, including at most 32 fee entries. An ordinary batch can carry at most 64 operations and must fit within 24 KiB. Signatures count toward that byte limit. For each cover, the allocation must balance exactly.

```text
inputs = recipient outputs + change + fee allocations
```

### Three uses of a fee

| Allocation | Required destination |
| --- | --- |
| Service fee | An output for the service owner named in the fee policy. |
| Work-author share | An output for the recorded owner of a verified prior Mint. |
| Archive reserve | A locked service record with specified custodians, capacity and horizon. |

The policy sets a positive minimum for each category. The measured payment plan used one atomic unit in each. The separate rule for a monetary policy would require the three minima to total more than three atoms and at most 0.001 RLD. The current software only admits research domains. Work-author income from fees comes from existing balances and leaves cumulative issuance unchanged.

### Duplicate handling and other operations

The ledger retains an applied operation identifier and the digest of its bytes. Repeating the same operation can acknowledge the previous result without spending again. A different encoding under a retained identifier fails the check. The [native execution rules](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/protocol/src/replay.rs) also admit local service funding, renewal, payment and retirement. They exclude changes of cover during a local transfer and claims on a remote ledger.

## 6. Agreement and validator succession

The local consensus engine uses Practical Byzantine Fault Tolerance (PBFT) with proposal, preparation and commit phases. The active committee contains either one validator or four. A single-validator experiment needs its one vote. A four-validator committee assumes at most one faulty member and requires three distinct votes for a quorum. An observer checks the result and contributes no vote.

### What the votes bind

A vote identifies the configuration, domain, sequence, view, phase and statement. The engine tracks the proposed body and any prepared decision across view changes. A timeout can request a new view. It cannot commit a payment. Safety depends on the admitted fault bound and on validators preserving the state that constrains their next vote. A one-validator setup offers no tolerance of a dishonest validator.

### One history across committees

A committee has 65,536 native signing positions. Operators must arrange succession while the outgoing committee can still act. The final position is reserved for handoff. The two committees can agree to an earlier change.

![Figure 2. An example at the first committee’s last position. The old committee commits the handoff. The new committee signs the following height.](https://rldcoin.com/diagrams/committee-handoff.svg)

The handoff binds the preceding configuration, current state root and next configuration. The verifier checks approval from a quorum of each committee and the new public inventory. The old committee commits the handoff in a separate batch of at most 36 KiB. The successor starts with fresh keys at the next height. Only the position in the new key pool resets.

If a successor is unavailable when ordinary positions run out, the ledger waits. Installing public keys alone cannot transfer authority. See the [consensus engine](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/protocol/src/consensus.rs) and [handoff procedure](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/docs/operations/EPOCHS.zh-CN.md).

## 7. Verifying the complete ledger

A recipient can ask a node for a certificate at a particular height. The certificate identifies a checkpoint and carries the current segment of history. Earlier segments are separate public objects linked by digest. A segment contains up to 16 consecutive steps. A handoff can occur anywhere within a segment.

### Material for an offline check

| Public material | Purpose |
| --- | --- |
| Currency description | Establish the parameters and the expected program binding. |
| Initial inventory | Reconstruct the original committee’s public commitments. |
| Successor inventories | Check the signing authority introduced at each handoff. |
| Prior segments | Supply every earlier step referenced by the current segment. |
| Target certificate | Supply the signed genesis, current segment and target record. |

The verifier also needs independently retained identifiers for the currency, genesis and target checkpoint. Identifiers obtained solely from the party supplying the files can establish internal consistency while leaving the intended history uncertain.

### Replay in order

The [offline verifier](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/cli/examples/verify_ledger.rs) follows predecessor digests back to the beginning and then executes the batches in increasing height order. At each step it checks the active committee’s votes, the predecessor, transaction authorization, applicable work, input spending, fees and the resulting state commitment. A handoff becomes effective for the next step.

At height 20 the last segment contains steps 17 through 20. An offline verifier also needs the archived first 16 steps and the public inventories for the two changes of committee. A missing segment leaves the balance unconfirmed even when the last certificate is available.

### Cost of the method

The verifier can start without an external prover or a trusted copy of the node database. It still needs the complete public history. Replay time grows with the work in that history, and verification retains active state plus references to earlier segments. The segment size limits a piece of the transcript. It does not bound the cost of checking the entire ledger.

## 8. Identity, transport and custody

A payment crosses three distinct trust boundaries. An owner authorizes a particular operation, validators certify its place in the ledger, and a peer connection carries the records. A valid signature at one boundary cannot supply the decision required at another.

### Signatures and key inventories

The implementation uses ML-DSA-65 for wallet authorization, admission, consensus votes and signed contact messages. A key identifier commits to its public key in 32 bytes. The signature representation includes the full public key. The verifier checks the expected identifier, purpose and signed bytes. The [signature implementation](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/protocol/src/pq.rs) specifies the encoding and checks.

Admission rebuilds the public key commitments for the configuration and checks the inventory. Retaining those public records is necessary for future replay. Private signing material stays with its custodian. A public inventory alone gives no assurance that the next operator will remain available or retain the corresponding private keys.

### Peer connections

The [node service](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/node/src/service.rs) requires TLS 1.3, hybrid X25519MLKEM768 key exchange and a pinned ML-DSA-65 server certificate. Peers also check application messages. Transport authentication identifies a connection endpoint. The receiving node must still verify the ledger records it receives.

### What owners must preserve

The [desktop client](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/desktop/README.md) defaults to an offline preview. A research configuration requires a fresh domain, new keys and a matching initial record. An encrypted wallet and its latest matching head belong together. Operators also need the public history and successor inventories to verify balances after a restart. Earlier incompatible wallet files and checkpoints remain separate.

Post-quantum signatures and hybrid key exchange describe concrete components. They confer no guarantee about implementation correctness, device compromise or indefinite key custody. The public records can expose relationships between payments. The protocol makes no claim of transaction anonymity.

## 9. Accounting for a single issued unit

In a fresh research domain, a miner A used four CPU threads to find valid Argon2id work. A certified Mint at height 1 created a single 1 RLD output. At height 2, A spent it to pay B 0.6 RLD. At height 3, B spent the output received from A to pay C 0.4 RLD. Both payments identified A as the prior work author.

### Three checkpoints

Write U for 10²⁴ atomic units. Each payment allocated one atom to the service provider, one to the work author and one to the archive reserve. The work-author share flows back into A’s spendable balance. This detail explains why A has only one atom less than 0.4 RLD after the first two payments.

| Height | A | B | C | Service and reserve |
| --- | ---: | ---: | ---: | ---: |
| 1 | U | 0 | 0 | 0 |
| 2 | 0.4U − 2 | 0.6U | 0 | 2 |
| 3 | 0.4U − 1 | 0.2U − 3 | 0.4U | 4 |

The two endpoints supplied the blocks, output records and evidence of spent inputs. The settlement program replayed both histories. A separate Python check recomputed the initial work and checked the first signature. The offline verifier reconstructed one issuance event from genesis through height 3.

### Thirty payments and two handoffs

A and C each paid B 0.001 RLD per round for another 14 rounds. Some batches recorded both payments together. The 28 new payments brought the ledger to height 18. Handoffs at heights 19 and 20 changed the committee twice. After recovery, all five processes reported the following spendable amounts in atomic units.

| Wallet | Spendable outputs | Atomic units |
| --- | ---: | ---: |
| A | 31 | 385999999999999999999985 |
| B | 29 | 227999999999999999999997 |
| C | 1 | 385999999999999999999958 |

The wallets hold U − 60 atoms. Thirty service outputs hold 30 more, and 30 atoms remain in archive reserves. The 30 work-author shares are already in A’s balance. Counting them again would overstate issuance. All 91 outputs and the separate reserves reconcile to one RLD.

## 10. What the trials measured

Four validators and an observer ran as separate processes on a single Linux host. The tests used local connections and retained storage. The operators interrupted a validator, interrupted the observer and restarted all five processes. Each run checked the recovered checkpoint against an independently retained target.

### Read pressure and restart

| Ledger state | Requests | Verified | Busy | Full restart |
| --- | ---: | ---: | ---: | ---: |
| Height 2, no issuance | 9,000 | 8,925 | 75 | 4.898 s |
| Height 3, two payments | 3,600 | 3,585 | 15 | 2.936 s |
| Height 20, two handoffs after payments | 9,000 | 8,683 | 317 | 7.238 s |

Of 21,600 status reads, 21,193 returned verified results and 407 received HTTP 503 before admission. The timed runs did not retry the busy requests. Restart time measures the interval from restarting all processes until the five reported the expected checkpoint. These are local reads on stationary ledgers. They do not measure payment throughput.

### Two interruptions during writes

The [paired payment run](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/tools/soak/WRITES.zh-CN.md) stopped in rounds 3 and 7. The first alert lacked a recorded cause. In the second, a replica reported a vote before it had installed the proposal body. The queued operations committed after restart without resubmission. The second diagnostic remained visible in later rounds, which may reflect a retained message. The test harness retained it while waiting for execution receipts and wallet checks. Recovery rounds lack complete timings, so the run cannot establish sustained transactions per second.

### What handoff tests establish

In a [separate trial](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/tools/soak/QUORUM.zh-CN.md), the fourth validator went offline after approvals were prepared. The other three and the observer confirmed the handoff in 7.171 seconds. The returning process caught up in 1.667 seconds.

A single-validator run completed 17 consecutive handoffs. A [boundary test](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/crates/protocol/tests/epoch_replay.rs) started from a constructed state at height 65,535 and exercised the next two heights with signatures. It did not produce 65,537 consecutive blocks from genesis.

## 11. Payments between distant ledgers

The workshop on the ship and its supplier on Earth face a coordination problem. The ship can authorize a payment during a gap in contact. The supplier cannot know about that new authorization until information reaches Earth. A design for long delays must say who can spend the funds at every stage, including when a message never arrives.

### A proposed transfer

**Before departure.** The receiving domain could reserve finite capacity for an identified source, recipient policy and range of amounts. A payer could select the actual inputs later. If the parties have no compatible arrangement, they still need a setup exchange.

**At the source.** The payer would lock the selected funds. A controller could certify either a cancellation before release or a single release for delivery. A cancellation would permit the source to restore the locked principal once. A release must remove that option.

**In transit.** A station could keep the authenticated package until a carrier becomes available. A carrier can acknowledge custody. That message says nothing about whether the destination has accepted the payment.

**At the destination.** The receiving ledger would check the original terms, execution history, authorizations and proof of surrender. It could accept the funds once or issue a permanent rejection. After release, a refund at the source would require the rejection to travel back. Silence cannot distinguish a lost request from a lost acknowledgment of success.

### What has been tested

The [experimental tools](https://github.com/RunlaiDeng/rldcoin/tree/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/tools) include a fixed two-domain example with one validator per side. A recursive proof covers selected relationships among seven states. The receiver still checks the histories, inventories, signatures, work and execution. A different experiment with four validators per side relies on full replay. The two experiments have different verification requirements.

The native ledger does not admit these transfers. It cannot treat a delivery receipt or an experimental proof as authority to create, move or refund funds. Operational use would require a general verification method, durable custody through outages, independently operated domains and evidence from actual communication routes.

## 12. Reproducing and interpreting the results

### Identify the program and records

The [reviewed source](https://github.com/RunlaiDeng/rldcoin/tree/01d3da4ed868b327ae468978a5e3dbf23baeb3d5) includes the measurement reports. The [measured build](https://github.com/RunlaiDeng/rldcoin/tree/a792cbf6094b4c629df56ed8e09244d0ec43688a) and the reviewed revision share the [executable profile](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/spec/EXECUTABLE_PROFILE.json). Its source digest covers the files in the manifest and the locked dependency graph. Test scripts and packaging instructions outside that list must be identified separately.

```text
68eb70d91d1af70ff92144d8418d689ef15d9fe4ab5d414b88f75e688fb73d74
```

Use the [build instructions](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/README.md) to check the manifest against the selected source. Create a new domain with the [isolated laboratory procedure](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/tools/research-vm/README.zh-CN.md). Keep independently verified identifiers and the payment plan separate from the records being checked.

### Follow the evidence

The [settlement procedure](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/tools/settlement/README.zh-CN.md) describes the two endpoint captures. In the [published experiment records](https://github.com/RunlaiDeng/rldcoin/tree/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/docs/roadmap/evidence), compare verified-payments.json with mint-tip.json for the first three heights. Use writes.json and queue-recovery.json to check the additional transfers and interruptions. Compare funded-epochs.json, funded-cold.json and funded-wallets.json at the same final checkpoint. The [recovery procedure](https://github.com/RunlaiDeng/rldcoin/blob/01d3da4ed868b327ae468978a5e3dbf23baeb3d5/tools/soak/RECOVERY.zh-CN.md) explains which reads counted as busy.

Recomputing the account totals requires only the published numbers. Full replay additionally requires the original public inventories, referenced segments and certificates. A fresh run produces new identities and need not reproduce the same checkpoint identifier or timings. Keep wallet secrets and signing stores out of all shared evidence.

### Remaining work

The recorded experiments show that a verifier can follow a locally mined unit through repeated spending, changes of authority and restart. The offline verifier shares the Rust protocol implementation with the nodes. A fresh process is useful for checking recovery, but it is still subject to any common implementation error.

Long-running trials across independently operated machines, recovery after permanent data loss, general compact proofs and independent security assessment remain open. A future monetary network would require a separate launch decision, fresh keys and a signed genesis with zero initial issuance. No research balance or signing authority carries over.
