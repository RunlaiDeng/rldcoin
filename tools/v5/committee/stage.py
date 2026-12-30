"""Stage public four-validator research committees over the pinned import profile."""
import argparse
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "settlement_trial"))
import optimized
from runtime.stage import replace


def prepare(out, destination_only=False):
    out = out.resolve()
    optimized.stage.stage(out)
    joint = out / "crates/protocol/examples/joint"
    trial = joint / "trial.rs"
    # Preserve the original verifier examples and their own single-signer tests.
    helpers, marker, _ = (joint / "domains.rs").read_text().partition("struct Domain {")
    if not marker or helpers.count("bootstrap_validators: vec![key(2)]") != 1:
        raise ValueError("review changed fixture constructors")
    helpers = helpers.replace("bootstrap_validators: vec![key(2)]",
                              "bootstrap_validators: bases(1).into_iter().map(|b| key(b + 1)).collect()")
    source_count = 1 if destination_only else 4
    domain = (HERE / "domains.rs").read_text()
    replace(trial, 'include!("domains.rs");',
            helpers + f"\nconst SOURCE_COUNT: usize = {source_count};\n" + domain)
    replace(trial, "let keys = vec![s.domain.leaf(true, s.state.pool_next)];",
            "let keys = s.domain.leaves(true, s.state.pool_next)?;")
    replace(trial, '    if args == ["inventories"] {',
            '    if args == ["committee"] { return committee_trial(); }\n'
            '    if args == ["inventories"] {')
    return source_count


def stage(out, destination_only=False):
    source_count = prepare(out, destination_only)
    variants = {name: optimized.install(out, name) for name in ("settlement_trial", "verify_pair")}
    return dict(reference=optimized.stage.check(out, "import")["source_digest"],
                source_validators=source_count, destination_validators=4,
                separate_example_sources=variants)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("root", type=Path)
    parser.add_argument("--destination-only", action="store_true",
                        help="keep the original source, currency and Mint binding")
    args = parser.parse_args()
    print(json.dumps(stage(args.root, args.destination_only), indent=2))
