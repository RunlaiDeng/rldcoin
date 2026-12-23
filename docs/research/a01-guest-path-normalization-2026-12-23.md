# A01 research: normalizing guest build paths (2026-12-23)

**Scope:** offline reproducibility of the two RISC Zero user ELF build artifacts. This is not an A01 pass, an image-ID comparison against the historical freeze, a proof run, or a mainnet decision. No frozen file or production source was edited.

The source snapshot was commit `e7e8d5e53628893b16f125a24e80a1b1d05fecc4`. Each source copy had 204 matching files. The 173 registry archives matched the guest lockfile checksums. All builds used Cargo 1.98.0 (binary SHA-256 `ff3022fcbd13b08434ea7afde9a0ef9d5b3f5c17b5fc7a40031be3ee000a6a24`) and the exact same RISC Zero guest rustc 1.88.0-dev (binary SHA-256 `895b46e3d37c2265aa6069dd0976918b7dbc55279fbcb397f12e790f56ea959c`), consistent with the archived Linux diagnostic. Compiler and target were not independently replicated on macOS.

## Pair 1: common virtual prefixes, distinct real checkout roots

Use the regular locked offline guest release build, retaining the SDK's flags. Map each checkout, Cargo home and target directory to the same virtual names:

```text
--remap-path-prefix=<checkout>=/rld-src
--remap-path-prefix=<cargo-home>=/rld-cargo
--remap-path-prefix=<target>=/rld-target
```

The target was empty before each build at the same actual path, and the verified cache path was common to both. The source trees and the cache contents were validated; the checked-in files stayed unchanged. Builds succeeded in 1m 52s and 2m 24s.

| Role | Checkout A user ELF SHA-256 | Checkout B user ELF SHA-256 |
|---|---|---|
| Native | `53258578c78104ec7b7e715a9bcb56f4e47c989b38b8794e72657809cb815645` | `bb309d789338c6cefce7637fb83b380537168f6ba212b683d9c77bcc357e63e8` |
| Controller | `f8fe66e0120793786454e3aa70fd8d86b9d92f5ec00bc3e5926a5ee6ccb5d992` | `c31812fb8ab7721f6a30eba9a239e867f8630a2238b1e81d04af7e63c7544179` |

The physical workspace prefix was not found in either output. The `/rld-src/` and `/rld-cargo/` strings were present in PT_LOAD (native 31 and 37 occurrences; controller 11 and 29). The four load-segment layouts and entry points matched per role, but loadable **bytes did not**. The executable load segment differed by 932,594 of 2,640,688 bytes for native, and 69,461 of 801,784 for controller. This experiment does not isolate whether the compiler metadata, Cargo's path handling, or another path-dependent build input accounts for the remaining changes. **Changing strings with rustc prefix remapping alone is insufficient.**

## Pair 2: one fixed real checkout path, separate clean builds

Copy each separately verified source tree into the same physical checkout directory for its build. Use the same absolute compiler, Cargo, cache, and target locations, as well as the same encoded flags. After each build, save the original output and move both the source and complete target out of the canonical location before copying the next freshly verified snapshot in.

The guest invocation used `cargo build --target riscv32im-risc0-zkvm-elf --locked --offline --manifest-path <checkout>/methods/guest/Cargo.toml --target-dir <target> --release`. Base guest flags were `-C passes=lower-atomic -C link-arg=-Ttext=0x00200800 -C link-arg=--fatal-warnings -C panic=abort --cfg getrandom_backend="custom"`, followed by the three remaps above, passed as individual entries of `CARGO_ENCODED_RUSTFLAGS`. Use the already verified compiler and offline cache; this report does not install a toolchain or change the SDK wrapper.

Both builds actually completed (2m 33s and 2m 54s). Independent full-file comparison and extracted ELF program-header and segment checks matched:

| Role | Size in bytes (each) | Identical A/B user ELF SHA-256 |
|---|---:|---|
| Native | 3,447,600 | `6f123212eb4ee41dfc5987a9b00e78e9e028b05e6c365620cf31f5dc5c9fc237` |
| Controller | 1,239,324 | `9345a01a5717641068406490a04389ecb8864b2aba7eb1a22960035653ee0d23` |

The result demonstrates repeatable user ELFs on one Linux host at a fixed physical build root, with the pinned compiler, lock and directory policy above. It is not evidence that any other host/kernel/architecture can reproduce the same bytes. Neither guest binary was executed; no combined program, image ID, receipt, proving run or deployment was generated from these experimental outputs.

## What remains open

- The [Linux observation](https://github.com/RunlaiDeng/rldcoin/actions/runs/51412904843) compared actual programs with the existing freeze and failed on both image IDs; the historical matching binaries are still unavailable.
- The [macOS observation](https://github.com/RunlaiDeng/rldcoin/actions/runs/51414055962) never got a runner; no Mac compiler or guest outcome can be inferred.
- A future verification can independently reproduce the fixed-root guest procedure on another host and record the release provenance. Do not replace frozen image identifiers, promote this research branch, or interpret these two matches as a paid transaction or A01 qualification.
