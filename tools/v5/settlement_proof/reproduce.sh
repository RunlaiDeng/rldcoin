#!/usr/bin/env bash
# Run from the repository root. This creates only temporary research files.
set -euo pipefail
umask 077
v="$PWD/tools/v5"
e="$v/evidence/paired"
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=4 CARGO_PROFILE_RELEASE_LTO=false
py=(python3 -I -B)
(cd "$e" && sha256sum -c SHA256SUMS)

"${py[@]}" "$v/settlement_trial/optimized.py" "$d/host"
"${py[@]}" "$v/settlement_proof/export.py" "$d/extra"
ex=crates/protocol/examples
cp "$d/extra/$ex/settlement_signers.rs" "$d/host/$ex/"
cp "$d/extra/$ex/joint/public_paths.rs" "$d/host/$ex/joint/"
(cd "$d/host" && cargo +1.98.0 build --locked --release -p rld-protocol \
  --example settlement_signers --example settlement_trial --example verify_pair \
  --example session_settlement_trial --example session_verify_pair)
host="$d/host/target/release/examples"
mkdir "$d/reference" "$d/candidate"
for exe in settlement_trial verify_pair; do
  cp "$host/$exe" "$d/reference/"
  cp "$host/session_$exe" "$d/candidate/$exe"
done

"${py[@]}" "$v/settlement_proof/stage.py" "$d/circuits"
cp "$v/dual_balance/rld-balance.rs" "$d/circuits/src/bin/"
cp "$v/dual_balance/rld-balance-check.rs" "$d/circuits/check/src/bin/"
(cd "$d/circuits" && cargo +1.98.0 build --release --locked --workspace \
  --bin rld-path --bin rld-balance --bin rld-balance-check \
  --bin rld-settlement --bin rld-settlement-check)
bin="$d/circuits/target/release"

# Recreate only the locally pinned test inventories. No balance or receipt
# supplied by a prover is trusted.
export RLD_PUBLIC_INVENTORY="$d/src" RLD_DESTINATION_INVENTORY="$d/dst"
"$host/settlement_trial" inventories
inputs=("$e/policy.json" "$d/src" "$d/dst" "$e/transcript.bin")
"${py[@]}" "$v/dual_balance/audit.py" "$bin" "$host/verify_pair" "${inputs[@]}" "$e/balance.proof"
"${py[@]}" "$v/settlement_proof/verify.py" "$bin" "$host/settlement_signers" "${inputs[@]}" "$e/settlement.proof" > "$d/recheck.json"
cmp "$e/joint.json" "$d/recheck.json"
cat "$d/recheck.json"
"${py[@]}" "$v/settlement_trial/acceptance.py" "$d" "$e/vector.json" --expected "$e"

# Optional, regenerating all eight membership proofs is CPU intensive.
if [[ "${1:-}" = "--prove" ]]; then
  "${py[@]}" "$v/dual_balance/audit.py" "$bin" "$host/verify_pair" "${inputs[@]}" "$d/amount" --create
  "${py[@]}" "$v/settlement_proof/verify.py" "$bin" "$host/settlement_signers" "${inputs[@]}" "$d/joint" \
    --create --balance "$d/amount" --path-tool "$bin/rld-path"
fi
