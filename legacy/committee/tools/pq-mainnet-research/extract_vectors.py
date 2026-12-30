#!/usr/bin/env python3
"""Verify exact NIST public sample JSON bytes and extract group 3. No network."""
import argparse
import hashlib
import json
from pathlib import Path

LIMIT = 16 * 1024 * 1024
PROMPT_SHA = "c079f98addbde09bb8a577fa37683fa592a32e82ea116f1de21c91eda8c8c9bb"
EXPECTED_SHA = "09404115e6ae01df4d7da39d26923f5e7d0f4f4aa8337968e06151ec322e4013"

def load(path: Path, expected_sha: str) -> dict:
    with path.open("rb") as f:
        data = f.read(LIMIT + 1)
    if len(data) > LIMIT or hashlib.sha256(data).hexdigest() != expected_sha:
        raise ValueError(f"input does not match the pinned NIST sample: {path.name}")
    decoded = json.loads(data)
    assert (decoded["algorithm"], decoded["mode"], decoded["revision"]) == (
        "ML-DSA", "sigVer", "FIPS204"
    )
    return decoded

def hex_field(s: str, maximum: int, exact: bool = False) -> str:
    raw = bytes.fromhex(s)
    if len(raw) > maximum or (exact and len(raw) != maximum) or raw.hex() != s.lower():
        raise ValueError("unexpected sample shape")
    return raw.hex()

def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", type=Path, help="contains prompt.json, expectedResults.json")
    args = parser.parse_args()
    prompt = load(args.directory / "prompt.json", PROMPT_SHA)
    expected = load(args.directory / "expectedResults.json", EXPECTED_SHA)
    group = next(g for g in prompt["testGroups"] if g["tgId"] == 3)
    assert (group["parameterSet"], group["signatureInterface"], group["preHash"]) == (
        "ML-DSA-65", "external", "pure"
    )
    answers = next(g["tests"] for g in expected["testGroups"] if g["tgId"] == 3)
    flags = {item["tcId"]: item["testPassed"] for item in answers}
    assert sorted(flags) == list(range(31, 46)) and sum(flags.values()) == 3
    assert [t["tcId"] for t in group["tests"]] == list(range(31, 46))
    print("\n".join("\t".join((
        str(case["tcId"]), str(int(flags[case["tcId"]])),
        hex_field(case["pk"], 1952, True), hex_field(case["signature"], 3309, True),
        hex_field(case["message"], 8192), hex_field(case["context"], 255),
    )) for case in group["tests"]))

if __name__ == "__main__":
    main()
