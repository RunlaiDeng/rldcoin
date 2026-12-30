"""Install the optional flow experiment into fresh temporary source trees only."""
from pathlib import Path
import argparse
import shutil

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def copy(source, path):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("xb") as dst:
        dst.write(source.read_bytes())


def install_circuits(out):
    if out.exists() or out.is_relative_to(ROOT):
        raise ValueError("use an empty target outside the repository")
    shutil.copytree(HERE.parent / "recursive", out,
                    ignore=shutil.ignore_patterns("target", "__pycache__", ".git"))
    copy(ROOT / "rust-toolchain.toml", out / "rust-toolchain.toml")
    copy(HERE / "flow.rs", out / "src/flow.rs")
    copy(HERE / "rld-flow.rs", out / "src/bin/rld-flow.rs")
    copy(HERE / "rld-flow-check.rs", out / "check/src/bin/rld-flow-check.rs")
    with (out / "src/lib.rs").open("a") as f:
        f.write("\npub mod flow;\n")


def install_adapter(out):
    tests = out / "crates/cli/src/v5_tests.rs"
    if (out.is_relative_to(ROOT) or not tests.is_file()
            or tests.resolve(strict=True) != tests or tests.stat().st_nlink != 1
            or "v5_two_real_transitions_from_synthetic_input" not in tests.read_text()
            or "v5_flow_export" in tests.read_text()):
        raise ValueError("expected a freshly staged V5 native host")
    copy(HERE / "extract.rs", tests.with_name("v5_flow.rs"))
    with tests.open("a") as f:
        f.write('\nmod v5_flow { include!("v5_flow.rs"); }\n')
        f.write((HERE / "native_test.rs").read_text())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    parser.add_argument("--circuits", action="store_true")
    options = parser.parse_args()
    (install_circuits if options.circuits else install_adapter)(options.out.resolve())
