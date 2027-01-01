# Single-node recovery format, version 1

An unpruned node stores every accepted block including side branches. A
surviving node needs no other peer to replay that local history. Recovery
cannot establish that a disconnected node saw the latest block elsewhere.
An intact, older copy recovers only its own history. Wallet secrets, pending
transactions, peer lists and unreceived data are outside this format.

## Deployment

Stop the process. Keep a separate copy before upgrading. Old JSON bodies,
standalone protected bodies and local key references can coexist. Every
new body is protected immediately. Run `repack` on a stopped unpruned
ledger to convert eligible rows and persist any local corrections. First it
verifies the complete fork tree. It scans at most 256 blocks and their
fork records per transaction, ending a batch when the combined input
reaches 4 MiB. Re-run after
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
blocks that needed correction as `archive.blocks`, `legacy` and `corrected`.
A corrected shared key can cause multiple blocks read before repair to
count as corrected. Conversion of intact protected rows changes neither
the legacy nor the correction count.
The `packed_forks` count includes JSON and RLDFK001 records converted to
RLDFK002. The `packed_accounts` count measures JSON account snapshots
converted to compact binary in resumable batches of up to 1,024 rows.
These derived rows retain all reversible account changes and use a
row-specific checksum. See the [record layout](../docs/HISTORY.zh-CN.md).
New records can coexist with the original JSON rows. Downgrading requires
a pre-upgrade copy, or a portable backup on a compatible network.
The first transaction writing references moves the unchanged network ID
from `meta-1/network` to `meta-1/network-ref-1`. Older binaries require
the former key and reject the migrated database with `missing network`
even if the latest block has no references. Opening redb for writing can
update its internal allocation metadata on close. Compare portable backup
bytes and audited state when checking for history changes. For rollback,
export a portable backup with the current binary and restore it with the
older binary in a fresh directory.

Recovery from the database requires a cleanly readable redb catalog,
metadata, complete body table and all referenced key rows in the same
`ledger.redb`. The count in `meta-1/archive_body_count_v1`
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

### Local public key references RLDREF01

Only the local database uses this payload. Within each compact block,
consider the first definition of each distinct ML-DSA key. When the
corresponding payment nonce exceeds one, replace that raw key with a
reference. Keep suite tags, block-local key indices and all signatures.
First-spend keys and the small SLH-DSA keys stay inline. Blocks with no
references retain the standalone format.

The body payload contains, in order,

- Magic `RLDREF01` and a one-byte count from 1 through 64.
- One descriptor per removed key in ascending offset order. Each is the
  zero-based byte offset (u32) of the raw key in the **original** compact
  block followed by the 32-byte sender address.
- The original compact block with only the referenced raw keys removed.

In the same redb transaction, store one independently protected raw public
key per `(segment, sender)` in `segment-keys-v1`. The segment is
`floor((height - 1) / 1024)` as a u64. The sender is the binary address.
All branches in a segment can reuse this row. No key depends on an earlier
block, the selected branch or an external file. Pruning removes the keys of
a segment only once all block heights in it have been pruned.

Read the body and its key rows from one snapshot. Reject missing or
uncorrectable keys, overlaps, out-of-range offsets and expansion beyond
819,200 bytes. Reinsert each raw key at the indicated position. Decode the
standalone compact block and require the descriptors to match its key
positions, key sizes and rederived addresses. Check the block ID and height.
Full replay verifies each original signature and all state transitions.

An ML-DSA-65 reference replaces 1,952 bytes with 36 bytes, plus a nine-byte
header per referencing block. Actual savings depend on repeats, protection
and database allocation. A key used just once in a segment can cost extra
space. Losing a key beyond the repair limit affects every referring block
in that segment. Keep a separate portable backup to cover this failure.

### Local protection RLDXOR01

Each protected frame is magic, payload length L (u32), payload,
then a digest and XOR parity page for each stripe. The payload can be a
standalone compact block, a local reference body or a raw key. Compute

- S = ceil(L / (32 × 8192)) stripes.
- P = min(L, max(16, ceil(L / (32 × S)))) bytes per logical page.

Number pages from zero. Page j belongs to stripe j modulo S. In increasing
stripe order store SHA-256 of magic, L (u32), stripe index (u32) and its
unpadded pages in order, then P parity bytes. XOR the pages in each stripe
with zero padding on the final short page. The decoder tries up to 32
candidate page positions and requires the original digest. A parity-only
error can be regenerated. These pages are logical slices within one frame,
independent of disk sector and redb page sizes.

One damaged data page per stripe is recoverable with intact framing, digest
and parity. Wider corruption, missing rows or damaged framing can fail.
Never skip a failed record. Reading corrects in memory. Repack writes back
verified corrections. Ordinary restart checks the snapshot and last block.
Run a full audit or repack periodically to check all history.

### Portable file RLDBAK01

The 80-byte header contains magic, network, selected tip ID and block count
(u64, excludes genesis). Each record is a u32 byte length followed by a
protected standalone compact frame (`RLDCP001` or `RLDCP002`). Export
resolves all local key references, so a compatible older node can still
restore the file. Sort strictly by ascending (height, block ID) across all
branches. Append SHA-256 of the header followed by all raw block IDs in
that order. The footer tolerates correction of damaged payload bytes.
Reject truncation, extra data, missing parents, invalid work, signatures or
state transitions, and a different independently selected tip. Checksums
do not authenticate the source. The expected tip binds the selected branch.
It does not commit to the set of other branches.

Fixed vectors are in `src/chain/compact.rs` and `src/chain/ecc.rs`.
Run `cargo test --release --locked --test archive_storage` for migration,
fork preservation, damage, replay and non-overwrite tests.
