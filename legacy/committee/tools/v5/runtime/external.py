"""Opt in a disposable V5 succinct tree to the pinned Linux r0vm client.

Run external.py STAGED_TREE after succinct.py. Install the CPU engine separately
with external.py --archive OFFICIAL.tgz --install STAGED_TREE/target/debug/r0vm.
The default staging path, guest inputs, receipts and verifier remain unchanged.
"""
import argparse
from hashlib import sha256
import io
from pathlib import Path
import tarfile
import tempfile

REPO = Path(__file__).resolve().parents[3]
URL = ("https://github.com/risc0/risc0/releases/download/v3.2.0/"
       "cargo-risczero-x86_64-unknown-linux-gnu.tgz")
ARCHIVE_BYTES = 53396192
ARCHIVE_SHA256 = "76a7b1459ebbf5ec664f8ab4d7b8d69735eaa993ec0fa444156e581aec03dbfc"
R0VM_SHA256 = "5cbe854677218af734a28f47df71daf43bf552c124a296300ef724ddb726fe6a"

ENGINE = r'''
// Use only the verified local Linux CPU client. No remote or development fallback.
fn engine() -> Result<ExternalProver> {
    ensure!(cfg!(all(target_os = "linux", target_arch = "x86_64")), "Linux x86_64 required");
    let path = match std::env::var_os("RLD_V5_R0VM") {
        Some(value) => PathBuf::from(value),
        None => std::env::current_exe()?.with_file_name("r0vm"),
    };
    ensure!(path.is_absolute() && path.symlink_metadata()?.is_file(), "expected absolute r0vm file");
    let mut bytes = Vec::new();
    fs::File::open(&path)?.take((256 << 20) + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() <= 256 << 20 && Id::digest(&bytes).to_string() == "@DIGEST@",
            "r0vm 3.2.0 SHA-256 mismatch");
    Ok(ExternalProver::new("v5-pinned-linux-cpu", path))
}
'''.replace("@DIGEST@", R0VM_SHA256)


def apply(out, replace):
    out = out.resolve(strict=True)
    manifest = out / "crates/prover/Cargo.toml"
    main = out / "crates/prover/src/main.rs"
    if (out.is_relative_to(REPO) or any(p.resolve(strict=True) != p or p.stat().st_nlink != 1
                                      for p in (manifest, main))
            or "RLD-V5-SUCCINCT-ADMISSION-1" not in main.read_text()):
        raise ValueError("expected an independent V5 succinct staging tree")
    # Keep the entire pinned lock graph, but do not compile the local C++ prover.
    replace(manifest, '["client", "prove", "disable-dev-mode"]',
            '["client", "disable-dev-mode"]')
    with manifest.open("a") as stream:
        stream.write('\n[features]\nlab-local = ["risc0-zkvm/prove"]\n')
    replace(main, "Receipt, default_prover, sha::Digest",
            "Receipt, Executor, ExternalProver, Prover, sha::Digest")
    replace(main, "risc0_zkvm::local_executor().execute(", "engine()?.execute(")
    replace(main, "default_prover().prove_with_opts(", "engine()?.prove_with_opts(")
    replace(main, "fn main() -> Result<()> {", ENGINE + """
fn main() -> Result<()> {
    ensure!(std::env::var_os("RISC0_DEV_MODE").is_none(), "development mode forbidden");""")


def install(archive, destination):
    """Check the entire archive before parsing. Publish only the pinned executable."""
    with archive.open("rb") as stream:
        data = stream.read(ARCHIVE_BYTES + 1)
    if len(data) != ARCHIVE_BYTES or sha256(data).hexdigest() != ARCHIVE_SHA256:
        raise ValueError("unexpected official archive size or SHA-256")
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as bundle:
        entries = [e for e in bundle if Path(e.name).name == "r0vm" and (e.isfile() or e.islnk())]
        if len(entries) != 1:
            raise ValueError("expected one Linux CPU engine")
        with bundle.extractfile(entries[0]) as stream:
            engine = stream.read((256 << 20) + 1)
    if len(engine) > 256 << 20 or sha256(engine).hexdigest() != R0VM_SHA256:
        raise ValueError("unexpected r0vm executable SHA-256")
    destination.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(dir=destination.parent) as tmp:
        item = Path(tmp) / "r0vm"
        item.write_bytes(engine)
        item.chmod(0o500)
        destination.hardlink_to(item)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, epilog=URL)
    parser.add_argument("out", type=Path, nargs="?")
    parser.add_argument("--archive", type=Path)
    parser.add_argument("--install", type=Path)
    args = parser.parse_args()
    if args.out and not (args.archive or args.install):
        import sys
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from stage import replace
        apply(args.out, replace)
    elif args.archive and args.install and not args.out:
        install(args.archive, args.install)
    else:
        parser.error("use STAGED_TREE or --archive FILE --install DESTINATION")
