"""Stage the reviewed ML-DSA dependency graph in a disposable host copy."""
from collections import Counter
from hashlib import sha256
from pathlib import Path
import tomllib


REPO = Path(__file__).resolve().parents[3]
PQ_LOCK = REPO / "tools/pq-mainnet-research/Cargo.lock"
MANIFEST = Path("crates/protocol/Cargo.toml")
DEPENDENCY = ('libcrux-ml-dsa = { version = "=0.0.13", default-features = false, '
              'features = ["mldsa65"] }')

# Keep existing host versions, including proc-macro dependencies. Cargo
# requires qualified edges for package names with more than one version.
# These pins are specific to the two source locks checked below.
HOST_EDGES = {
    "bitflags": "bitflags 2.13.2",
    "getrandom": "getrandom 0.4.3",
    "num-bigint": "num-bigint 0.4.8",
    "rand": "rand 0.10.3",
    "syn 3.0.10": "syn 3.0.9",
}


def _read(path: Path, expected: str) -> str:
    raw = path.read_bytes()
    if sha256(raw).hexdigest() != expected:
        raise ValueError(f"review V5 dependency pins before staging changed {path.name}")
    return raw.decode("utf-8")


def _merge(host: str, research: str) -> str:
    header, *blocks = host.rstrip().split("\n\n")
    packages = tomllib.loads(host)["package"]
    entries = [(p["name"], block) for p, block in zip(packages, blocks, strict=True)]
    existing = {p["name"] for p in packages}
    for pkg, block in zip(tomllib.loads(research)["package"],
                          research.rstrip().split("\n\n")[1:], strict=True):
        if pkg["name"] in existing or "source" not in pkg:
            continue
        for old, new in HOST_EDGES.items():
            block = block.replace(f' "{old}",', f' "{new}",')
        entries.append((pkg["name"], block))

    # Keep Cargo's existing version order for repeated package names.
    entries.sort(key=lambda item: item[0])
    for i, (name, block) in enumerate(entries):
        if name == "rld-protocol":
            entries[i] = name, block.replace(' "minicbor",', ' "libcrux-ml-dsa",\n "minicbor",')
    merged = "\n\n".join([header, *(block for _, block in entries)]) + "\n"
    graph = tomllib.loads(merged)["package"]
    counts = Counter(p["name"] for p in graph)
    labels = {p["name"] if counts[p["name"]] == 1 else f'{p["name"]} {p["version"]}'
              for p in graph}
    if len(labels) != len(graph) or any(dep not in labels for p in graph
                                        for dep in p.get("dependencies", [])):
        raise ValueError("ambiguous or missing locked dependency")
    return merged


def apply(root: Path) -> None:
    """Add ML-DSA only to a fresh host copy. Build the copy with cargo --locked."""
    root = root.resolve(strict=True)
    lock, manifest = root / "Cargo.lock", root / MANIFEST
    if root.is_relative_to(REPO) or any(
        path.resolve(strict=True) != path or path.stat().st_nlink != 1
        for path in (lock, manifest)
    ):
        raise ValueError("expected independent files outside the checkout")
    host = _read(lock, "d80554baca40719bd1e43f54964127005eaf2e3712716efd0beaaef3b6644122")
    research = _read(PQ_LOCK, "626d72da507ae0dc2a7ac2010e4544371581495e2f91d0ee72cb7aa04f802df3")
    source = _read(manifest, "d5c0d4c8c685d885f2c92ecbd01ec95f32a633b0e2b5e071fabff33bd6716875")
    merged = _merge(host, research)
    manifest.write_text(source.replace("[dependencies]\n", f"[dependencies]\n{DEPENDENCY}\n"),
                        encoding="utf-8", newline="\n")
    lock.write_text(merged, encoding="utf-8", newline="\n")
