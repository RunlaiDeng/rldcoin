"""Build the existing import profile and add two-history checks only in examples."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))
from import_replay import stage as base
from profile_check import check

PIN = "3092d39ed9c915927c2dd39b66607456c5a09281e184b5a85ca76db52172b219"


def stage(out):
    out = out.resolve()
    if base.stage(out) != PIN:
        raise ValueError("review changed import profile")
    examples = out / "crates/protocol/examples"
    joint = examples / "joint"
    joint.mkdir()
    fixture = (HERE.parent / "controller_replay/tests.rs").read_text()
    code = fixture[fixture.index("fn key("):fixture.index("fn operation(")]
    if code.count("crypto::inventory_root(") != 2:
        raise ValueError("review changed domain constructor")
    code = (code.replace("crate::", "rld_protocol::")
            .replace("crypto::inventory_root(", "crypto::validate_inventory(")
            .replace("../../../spec/", "../../../../spec/"))
    for target, text in [
        (examples / "verify_pair.rs", (HERE / "verify.rs").read_text()),
        (joint / "tests.rs", (HERE / "tests.rs").read_text()),
        (joint / "domains.rs", code),
    ]:
        with target.open("x") as f:
            f.write(text)
    return check(out, "import")


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("out", type=Path)
    print(json.dumps(stage(p.parse_args().out), indent=2))
