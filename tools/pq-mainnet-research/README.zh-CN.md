# Public-vector and issuance fixtures (research only)

- `Cargo.toml` is a standalone, unpublished workspace; production RLD and its workspace, protocol encoding, proof programs, image IDs, website and monetary rules are unchanged.
- The Rust tests use the portable ML-DSA-65 verifier of fixed [Libcrux 0.0.13](https://docs.rs/libcrux-ml-dsa/0.0.13/libcrux_ml_dsa/). This pre-1.0 crate is an experimental candidate here, not approved for production or claimed FIPS 140 validated. No signing API is called; all keys in the fixture are NIST sample **public** keys.
- The exact [NIST ACVP source](https://github.com/usnistgov/ACVP-Server/tree/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204) is pinned. The extraction script refuses files with a different SHA-256. Only group 3 (external pure mode, ML-DSA-65, cases 31–45) is selected. This is a public functional sample, not a security or full ACVP evaluation.

From this directory, with the repository's Rust 1.98 toolchain and Python 3:

```sh
mkdir -p vectors
base=https://raw.githubusercontent.com/usnistgov/ACVP-Server/3adf0837732eab0f801b387692b2db2166687208/gen-val/json-files/ML-DSA-sigVer-FIPS204
curl -fsSL "$base/prompt.json" -o vectors/prompt.json
curl -fsSL "$base/expectedResults.json" -o vectors/expectedResults.json
python3 -B extract_vectors.py vectors > acvp-ml-dsa65-pure.tsv
cargo fetch --locked
cargo test --release --locked --offline -- --nocapture
python3 -B issuance_fixture.py --self-test
python3 -B issuance_fixture.py
```

After fetching the public samples and pinned dependencies, all probe/model steps run offline. Do not feed private or production wallet material into this directory. No input creates keys, attempts Argon2 work, calls an RPC, runs consensus, sends transactions, credits real RLD or changes issuance. The Python fixture uses hypothetical participant rates, a synthetic stale schedule and one contiguous issuance-root fixture. It is not a ledger or economics forecast.

See [evidence](../../docs/roadmap/evidence/PQ_AND_MINING_OFFLINE_2026-12-22.zh-CN.md) and the linked launch gates.

## Versioned strict authorization and offline onboarding

The independent `src/strict_auth.rs` hosts one purpose-scoped CBOR/PQ wire *test prototype* and accepts only a trusted expected statement plus a registry of locally approved public keys. It is neither the RLD wire format nor a signer, wallet, node or verifier product. Test-only signing uses deliberate, public deterministic fixture seeds; never use them for any live purpose.

Download and open `client/mining-demo.html` to walk through a simulated reward. The page does no networking, mining, payment, key generation or persistence. Tests check its CSP and browser-button logic using a DOM stub: `node --test client/mining-demo.test.mjs`. A real system install and screen check are unverified.

[Versioned format and UX evidence](../../docs/roadmap/evidence/PQ_AUTH_AND_MINING_UI_2026-12-22.zh-CN.md).
