"""Export an isolated Linux replay workspace outside the checkout, optionally as a tarball."""
import argparse
import gzip
from hashlib import sha256
import json
from pathlib import Path
import shutil
import sys
import tarfile
import tempfile

HERE = Path(__file__).resolve().parent
V5 = HERE.parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(V5))
import build
from native import stage
from profile_check import check


def prepare(out):
    staged = out.with_name("staged")
    stage.stage(staged)
    check(staged, "replay")
    out.mkdir(mode=0o700)
    for name in sorted(build.STAGED_FILES):
        source = staged / name
        if not source.is_file() or source.resolve() != source:
            raise ValueError(f"missing or invalid staged file: {name}")
        dest = out / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, dest)
    (out / "SOURCE_PATHS.txt").write_text(build.MANIFEST)
    for name in build.CHECKS:
        dest = out / "tools/v5" / name
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(V5 / name, dest)
    # The staged network's endpoint creates ML-DSA certificates. Keep the
    # original RSA-only fixture local to the negative handshake test.
    tls = out / "tools/v5/runtime/check_tls.py"
    original = (stage.ROOT / "tools/research-vm/network.py").read_text()
    fixture = original[original.index("def endpoint("):original.index("def get(")]
    stage.replace(tls, "endpoint as rsa_endpoint, ", "")
    stage.replace(tls, "import certs\n", "import certs\nimport hashlib\n\n\n"
                  + fixture.replace("def endpoint(", "def rsa_endpoint(").rstrip() + "\n")
    # Preserve the network test itself, removing only the checkout's staging,
    # compilation and CLI. The exported build driver supplies the verified tree.
    smoke = out / "tools/v5/runtime/smoke.py"
    stage.section(smoke, "import stage\n", '    vm = source / "tools/research-vm"',
                  "\n\ndef run(root, source, binaries, validators, digest, backend):\n")
    stage.section(smoke, "    if binaries is None:", '    binary = binaries / "rld"', "")
    body, sep, _ = smoke.read_text().partition('if __name__ == "__main__":')
    if not sep:
        raise ValueError("review smoke test interface")
    smoke.write_text(body.rstrip() + "\n")
    shutil.copyfile(HERE / "build.py", out / "build.py")
    return build.validate(out)


def pack(root, output):
    with output.open("xb") as raw, gzip.GzipFile(filename="", mode="wb", fileobj=raw, mtime=0) as gz:
        with tarfile.open(fileobj=gz, mode="w|") as tar:
            for path in sorted(root.rglob("*")):
                if path.is_file():
                    entry = tarfile.TarInfo("rld-v5-candidate/" + path.relative_to(root).as_posix())
                    entry.size = path.stat().st_size
                    with path.open("rb") as data:
                        tar.addfile(entry, data)
    return sha256(output.read_bytes()).hexdigest()


def export(out, archive=None):
    out = out.resolve()
    if out.is_relative_to(stage.ROOT) or out.exists():
        raise ValueError("use a new directory outside the checkout")
    if archive:
        archive = archive.resolve()
        if archive.is_relative_to(stage.ROOT) or archive.is_relative_to(out) or archive.exists():
            raise ValueError("use a new archive path outside the checkout and the export")
    with tempfile.TemporaryDirectory(dir=out.parent) as temp:
        root = Path(temp) / "candidate"
        report = prepare(root)
        if archive:
            report["archive_sha256"] = pack(root, archive)
        root.rename(out)
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path)
    parser.add_argument("--archive", type=Path)
    args = parser.parse_args()
    print(json.dumps(export(args.directory, args.archive), indent=2))
