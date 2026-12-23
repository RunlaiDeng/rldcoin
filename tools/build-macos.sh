#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$project_dir/tools/macos-toolchain:$PATH"
# risc0-build 3.0.6 launches a separate Cargo for the guest programs.
# Outer --locked alone does not lock that invocation.
export RISC0_BUILD_LOCKED=1
cd "$project_dir"
if [ "$#" -eq 0 ]; then
    set -- build --release --workspace --locked
fi
exec cargo "$@"
