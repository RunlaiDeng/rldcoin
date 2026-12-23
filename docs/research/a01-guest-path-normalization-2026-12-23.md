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

## Two independent Linux hosts at a shared physical root — verified 20:21 UTC

In a subsequent experiment, the canonical real directory was `/workspace/rldcoin-a01-cross-host-v1` on two separate hosts: local Debian 13 x86_64 (Linux 6.18.64) and the standard GitHub-hosted Ubuntu 26.4 x86_64 (Linux 7.0.0-1024-azure). The compiler, Cargo, checkout, cache, fresh extraction and target directories were staged identically; the only difference of interest was the host environment. The checkout was still the exact source commit above. Both recorded the same command flags and root, and these three complete input manifest checksums:

| Manifest | SHA-256 on both |
|---|---|
| All 204 source files | `429739bfb78201965f70de129558818bd3c54801e5b183726011810e5f8558e8` |
| All 173 locked registry archives | `b933f4e4b207a83f48ceb68208c036cb76824c4af74de696d54adfbd1cd3227b` |
| All regular files of the official guest toolchain | `97a2ef4bf94e693d21213267a172b1e77fdae4b034024243315985f7be8f1eaf` |

The guest toolchain archive is the official `r0.1.88.0` Linux release (490,849,318 bytes; SHA-256 `222651797ba58f0bafd959191a48d23b35b3266d9e082fc49fb4d84733064fce`). The local build took 1m 28s, the hosted build 52s by recorded start/end. Both constrained the compiler to the same fixed actual root, remapped the displayed source/cache/target paths, and ran only the locked offline guest release build.

The [independent runner workflow](https://github.com/RunlaiDeng/rldcoin/blob/55e2013e64024b35df9ea0be80071622e87c39e8/.github/workflows/a01-fixed-root-cross-host.yml) ran once on the research branch. [Run 51429268021](https://github.com/RunlaiDeng/rldcoin/actions/runs/51429268021) passed staging, checksum verification, compilation, and its upload. [Artifact 17702113436](https://github.com/RunlaiDeng/rldcoin/actions/runs/51429268021/artifacts/17702113436) is 1,762,831 bytes, ZIP SHA-256 `acba3b9594c2e9e530a28f27a521e61a87cd478dcdac8ffe0eabc3d579bdb244`; expiry 2027-01-22. The ZIP was downloaded and hashed against GitHub's digest, every one of the nine manifest entries independently verified, and the original two ELFs compared directly against retained local originals. Results:

| Role | Bytes in each original | SHA-256 (same across the two hosts) |
|---|---:|---|
| Native | 3,447,444 | `33f708ea0917dd459625d86d193a6cb2a8b3b8f85d29a329f7c0b6e9a570c7ef` |
| Controller | 1,239,236 | `607dba53e7ecabf5c9083f2084b458731bcea090e3d53e31fa6743c31a32538a` |

The **complete files, byte for byte**, and independently parsed ELF entry points, all four PT_LOAD layouts and payloads matched for each role. The cross-host comparison receipt SHA-256 is `947fef0de566731a4a0d8f01d10c7dd0abd1c4fd9d0c1e5283dc28a70c5eea1d`. This is positive same-architecture, two-host Linux user-ELF reproducibility evidence for a new, explicitly constrained build procedure. It does **not** establish that the old frozen image IDs match, that a Mac builds identically, that the combined programs or production proving pipeline match, or that any actual transaction has been executed. No frozen value, production code, genesis, proof configuration or deployment was changed, and the branch is not for release.

