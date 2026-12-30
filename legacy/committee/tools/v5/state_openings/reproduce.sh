#!/usr/bin/env bash
# Verify locally pinned economic proofs from the root of the research branch.
set -euo pipefail
umask 077
test "$#" -eq 0 || { echo "usage: bash tools/v5/state_openings/reproduce.sh" >&2; exit 2; }
v=tools/v5
e="$v/evidence/paired"
d=$(mktemp -d)
trap 'rm -rf -- "$d"' EXIT
export RUST_MIN_STACK=33554432 RAYON_NUM_THREADS=4 CARGO_PROFILE_RELEASE_LTO=false
unset CARGO_TARGET_DIR
(cd "$e" && sha256sum -c SHA256SUMS)
python3 -I -B "$v/state_openings/export.py" "$d/host"
python3 -I -B "$v/ledger_trace/stage.py" "$d/headers"
python3 -I -B "$v/state_openings/stage.py" "$d/economic"
(cd "$d/host" && cargo +1.98.0 build --release --locked -p rld-protocol \
    --example settlement_signers --example ledger_export --example state_export)
export RLD_PUBLIC_INVENTORY="$d/src" RLD_DESTINATION_INVENTORY="$d/dst"
host="$d/host/target/release/examples"
"$host/settlement_signers" fixture-paths "$d/openings"
cmp "$d/openings" "$e/paths.bin"
pins=("$e/policy.json" "$d/src" "$d/dst" "$e/transcript.bin")
(cd "$d/headers" && cargo +1.98.0 build --release --locked --workspace \
    --bin rld-ledger --bin rld-ledger-check)
python3 -I -B "$v/ledger_trace/verify_ledger.py" "$d/headers/target/release" \
    "$host/ledger_export" "${pins[@]}" "$e/ledger.proof" > "$d/ledger.json"
cmp "$d/ledger.json" "$e/ledger.json"
(cd "$d/economic" && cargo +1.98.0 build --release --locked --workspace \
    --bin rld-economic --bin rld-economic-check)
python3 -I -B "$v/state_openings/verify.py" "$d/economic/target/release" \
    "$host/state_export" "${pins[@]}" "$e/economic.proof" > "$d/verification.json"
cmp "$d/verification.json" "$e/economic.json"
cat "$d/verification.json"
python3 -I -B "$v/seven_states/stage.py" "$d/states"
(cd "$d/states" && cargo +1.98.0 build --release --locked --workspace \
    --bin rld-states --bin rld-states-check)
python3 -I -B "$v/seven_states/verify_states.py" "$d/states/target/release" \
    "$host/state_export" "${pins[@]}" "$e/states.proof" > "$d/states.json"
cmp "$d/states.json" "$e/states.json"
cat "$d/states.json"
