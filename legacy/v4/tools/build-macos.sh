#!/bin/sh
set -eu
project_dir=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
export PATH="$project_dir/tools/macos-toolchain:$PATH"
# Reuse only the canonical Linux guest ELFs. The methods crate checks them
# against the binding, adds the pinned kernel and recomputes the image IDs.
cd "$project_dir"
if [ "$#" -eq 0 ]; then
    : "${RLD_GUEST_ELF_DIR:?Set RLD_GUEST_ELF_DIR to the verified guest artifact directory. See README.md}"
    set -- build --release --workspace --locked
fi
exec cargo "$@"
