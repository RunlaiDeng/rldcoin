#!/usr/bin/env bash
# Synthetic accounting fixtures only. Keep binaries and SQLite state out of Git.
set -euo pipefail
cd "$(dirname "$0")/.."
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
for model in offline_model partition_accounting_model preauthorization_model voyage_wallet_view; do
    rustc --edition=2024 -D warnings --test "tools/interstellar-research/$model.rs" -o "$work/$model"
    "$work/$model"
done
for mode in -B -BO; do
    python3 "$mode" tools/interstellar-research/earth_two_payment_evidence.py --self-test
    python3 "$mode" tools/interstellar-research/preauthorization_durable_fixture.py
done
python3 -B tools/pq-mainnet-research/issuance_fixture.py --self-test
