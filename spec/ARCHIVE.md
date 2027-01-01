# Single-node recovery format, version 1

An unpruned node stores every accepted block including side branches. A
surviving node needs no other peer to replay that local history. Recovery
cannot establish that a disconnected node saw the latest block elsewhere.
An intact, older copy recovers only its own history. Wallet secrets, pending
transactions, peer lists and unreceived data are outside this format.

## Deployment

Stop the process. Keep a separate copy before upgrading. Old JSON bodies
and the new format can coexist. Every new body is protected immediately.
Run `repack` on a stopped unpruned ledger to upgrade existing rows and
persist any local corrections. First it verifies the complete fork tree.
It scans at most 256 blocks and their fork records per transaction,
ending a batch when the combined input reaches 4 MiB. Re-run after
interruption. Do not downgrade a migrated database. Redb can reserve
sparse space beyond actual page allocation.

```sh
rld --testnet repack --data var/test
rld --testnet backup --data var/test --out history.rlda
rld --testnet recover --source history.rlda --data var/new --expected-tip "$TIP"
rld --testnet audit --data var/new
```

For direct recovery, replace `history.rlda` in the recover command with the
stopped source directory. Supply a previously recorded tip ID. When only
the archive itself survives, replace `--expected-tip "$TIP"` with the
explicit option `--use-stored-tip`. This checks consistency with the copy
and reports `independent_tip_supplied=false`. Verify freshness separately.
Neither mode gives a stored tip special authority over cumulative work.

Backup and recovery publish a new file using a same-directory hard link.
Use a filesystem supporting hard links, a new destination and an existing
parent directory. Reserve space for a second database during recovery.
A crash may leave a hidden partial file. Never activate it. Repeat with a
fresh path. The JSON report counts all blocks read, legacy JSON bodies and
frames that needed correction as `archive.blocks`, `legacy` and `corrected`.
The `packed_forks` count includes JSON and RLDFK001 records converted to
RLDFK002. The `packed_accounts` count measures JSON account snapshots
converted to compact binary in resumable batches of up to 1,024 rows.
These derived rows retain all reversible account changes and use a
row-specific checksum. See the [record layout](../docs/HISTORY.zh-CN.md).
New records can coexist with the original JSON rows. Downgrading requires
a pre-upgrade copy, or a portable backup on a compatible network.

Recovery from the database requires a cleanly readable redb catalog,
metadata and complete body table. The count in `meta-1/archive_body_count_v1`
is updated in the same transaction as each unpruned block. Old stores use
the fork count minus genesis until upgraded. Recovery rebuilds account
state, best heights and fork transitions by full validation. It clears any
payments detached during replay. If the database cannot open, use a portable
backup stored on separate media. Refresh it after new data arrives. Losing
the entire disk with no other copy is outside the repair model.

## Byte specification

Integers are unsigned big-endian. Magic values are eight ASCII bytes.
Network, address and hash fields encode the 32 bytes behind their lowercase
hex representation. No native structs, host endianness or external dictionaries
are used. A future decoder can dispatch on the magic and network ID. Reject
unknown formats and mismatched networks. Consensus IDs and the existing
same-network JSONL delivery protocol are unchanged.

### Compact block RLDCP001

| Field in order | Bytes |
|---|---:|
| Magic | 8 |
| Network, parent | 32 each |
| Height, timestamp, difficulty | 8 each |
| Miner, state root | 32 each |
| PoW nonce | 8 |
| Payment count | 1 |
| Ordered payment records | variable |

Each payment is a one-byte public key index, optional original 1,952-byte
ML-DSA-65 verification key, recipient (32), amount (16), fee (16), spend
nonce (8) and original signature (3,309). Each block starts with an empty
dictionary. An index equal to the current length adds the next distinct
key. A smaller one reuses it. Larger indices and duplicate definitions are
invalid. Reconstruct the sender with the current wallet address algorithm.
The payment network is the block network. Empty payload length is 169 bytes.
At most 64 payments fit this codec. Per-network limits still apply.

### Tagged compact block RLDCP002

Use this layout for any block with a tagged key, including ML-DSA-87 in
the [upgrade rehearsal](OPEN_POW.md#spending-key-upgrade-rehearsal) or
[SLH-DSA-SHA2-192s](SPENDING.md) under the proposed rules. RLDCP001 remains canonical for
empty blocks and blocks with only ML-DSA-65 payments.
The header layout is identical except for the magic. For each *new*
dictionary index a single byte precedes the raw key. Value 1 selects the
original 1,952-byte key and 3,309-byte signature. Value 2 selects a
2,592-byte key and 4,627-byte signature. Value 3 selects a 48-byte key
and 16,224-byte signature. Repeated indices carry no suite or key.
Prepend hex `02` or `03` to the raw key hex for suites 2 and 3 respectively.
Reject unknown tags and redundant tagged bodies. The network and candidate
height determine which signatures are valid.
The outer parity and portable backup formats are unchanged.

### Local protection RLDXOR01

Each database body is magic, payload length L (u32), compact payload,
then a digest and XOR parity page for each stripe. Compute

- S = ceil(L / (32 × 8192)) stripes.
- P = min(L, max(16, ceil(L / (32 × S)))) bytes per logical page.

Number pages from zero. Page j belongs to stripe j modulo S. In increasing
stripe order store SHA-256 of magic, L (u32), stripe index (u32) and its
unpadded pages in order, then P parity bytes. XOR the pages in each stripe
with zero padding on the final short page. The decoder tries up to 32
candidate page positions and requires the original digest. A parity-only
error can be regenerated. These pages are logical slices within one block,
independent of disk sector and redb page sizes.

One damaged data page per stripe is recoverable with intact framing, digest
and parity. Wider corruption, missing rows or damaged framing can fail.
Never skip a failed record. Reading corrects in memory. Repack writes back
verified corrections. Ordinary restart checks the snapshot and last block.
Run a full audit or repack periodically to check all history.

### Portable file RLDBAK01

The 80-byte header contains magic, network, selected tip ID and block count
(u64, excludes genesis). Each record is a u32 byte length followed by a
protected frame. Sort strictly by ascending (height, block ID) across all
branches. Append SHA-256 of the header followed by all raw block IDs in
that order. The footer tolerates correction of damaged payload bytes.
Reject truncation, extra data, missing parents, invalid work, signatures or
state transitions, and a different independently selected tip. Checksums
do not authenticate the source. The expected tip binds the selected branch.
It does not commit to the set of other branches.

Fixed vectors are in `src/chain/compact.rs` and `src/chain/ecc.rs`.
Run `cargo test --release --locked --test archive_storage` for migration,
fork preservation, damage, replay and non-overwrite tests.
