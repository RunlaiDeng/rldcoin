# Spending keys and migration

A ledger under the proposed rules accepts ML-DSA-65 payments from the first block. At height 3 it
also accepts [SLH-DSA-SHA2-192s](https://csrc.nist.gov/pubs/fips/205/final),
a stateless hash-based signature implemented by the pinned `fips205` crate.
The existing research, test, development and ML-DSA-87 rehearsal networks
keep their own rules. A new ledger starts empty.

| Spending key | Candidate height 1–2 | Candidate height 3 and later | Public key field | Raw signature bytes |
| --- | --- | --- | --- | ---: |
| ML-DSA-65 | Allowed | Allowed | 1,952 bytes as lowercase hex | 3,309 |
| SLH-DSA-SHA2-192s | Rejected | Allowed | `03` then 48 bytes as lowercase hex | 16,224 |

## How to move funds

Create a fresh key in the intended network. For an isolated rehearsal use
the same Unix start as the other rehearsal participants.

```sh
rld --mainnet-candidate "$START" wallet --wallet new.wallet --suite slh-dsa-sha2-192s
rld --mainnet-candidate "$START" address --wallet new.wallet
```

Back up the encrypted wallet separately and check that reopening it returns
the same address. Transfer funds to that address with a normal payment
signed by the original key. The sender pays the usual fee. Keep both wallets
until you have checked the selected chain after confirmation and any reorg.
The new key can authorize a debit only from activation onward. Addresses
do not reveal the key type, so confirm the recipient's network and wallet
support before transferring. Never reuse rehearsal keys for real funds.

Key replacement is voluntary. Existing ML-DSA-65 signatures remain valid.
There is no automatic balance conversion, remote activation or modification
of transport identities. Signatures are larger and take more time to create.
The same 800 KiB byte budget allows fewer payments per block when using SLH.

## Encoding and verification

The address is the lowercase hex SHA-256 digest of the ASCII domain
`RLD-POW-SLHDSA-SHA2-192S-ADDRESS-V1` followed by the raw public key.
The unchanged V1 payment message binds the network, both addresses,
amount, fee and nonce. Use pure SLH-DSA with the ASCII context
`RLD-POW-SLHDSA-SHA2-192S-PAYMENT-V1`. The wallet requests hedged signing
with fresh OS randomness. Encode the signature as lowercase hex. The compact
archive uses tag byte 3 when introducing this key.

The encrypted wallet header starts with `RLD-POW-SLH192S-WALLET-V1`,
followed by a 32-byte salt and 24-byte nonce. Argon2id v19 with 65,536 KiB,
three passes and one lane derives a 32-byte key. XChaCha20-Poly1305
authenticates the header, encrypts the 72 bytes of independent OS randomness
in SK.seed, SK.prf, PK.seed order, and appends a 16-byte tag. The old wallet
headers and payloads are unchanged.

An application checks the candidate branch height with
`Network::verify_payment_at`. A payment signature alone cannot establish
network admission, a balance or inclusion. Nodes repeat the height check
on block acceptance, pending admission and reorganization.

Run the key generation test against NIST ACVP SLH-DSA keyGen sample group 5,
case 41, and verify encrypted reopen and authorization boundaries with

```sh
cargo test --locked --release --no-default-features --features wallet --lib wallet::tests::slh_
```

Run `cargo run --locked --release --example slh_capacity` for an isolated
two-node exercise. It signs and relays 27 payments with both families. A
mixed block at height 3 includes 24 SLH-DSA spends and one ML-DSA-65 spend.
The next SLH-DSA spend exceeds the remaining byte budget, stays pending,
and enters block 4. Both nodes restart and replay their own ledgers. This
exercise uses full work parameters and synthetic block timestamps.
