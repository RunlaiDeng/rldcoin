"""Add a standalone CBOR history adapter and its test to a staged flow host."""
from pathlib import Path
import argparse

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]


def install(out):
    examples = out / "crates/protocol/examples"
    tests = out / "crates/cli/src/v5_tests.rs"
    if (out.is_relative_to(ROOT) or not tests.is_file()
            or tests.resolve() != tests or tests.stat().st_nlink != 1):
        raise ValueError("expected a fresh temporary V5 host")
    text = tests.read_text()
    hook = "    let mut restored = initial;"
    if (text.count(hook) != 1 or "v5_flow_export" not in text or "check_flow_history" in text
            or "v5_segmented_payments_replay_across_two_boundaries" not in text):
        raise ValueError("run native/stage.py then transitions/install.py first")
    for src, dst in [
        ("extract.rs", examples / "flow/extract.rs"),
        ("history.rs", examples / "flow/history.rs"),
        ("flow_export.rs", examples / "flow_export.rs"),
        ("history.rs", tests.with_name("v5_history.rs")),
    ]:
        if dst.parent.resolve() != dst.parent:
            raise ValueError("invalid stage path")
        dst.parent.mkdir(parents=True, exist_ok=True)
        with dst.open("xb") as f:
            f.write((HERE / src).read_bytes())
    text = text.replace(hook, "    check_flow_history(&currency, &initial, &receipts)?;\n" + hook)
    text += '\nmod v5_history { include!("v5_history.rs"); }\n'
    tests.write_text(text + (HERE / "history_test.rs").read_text())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("out", type=Path)
    install(parser.parse_args().out.resolve(strict=True))
