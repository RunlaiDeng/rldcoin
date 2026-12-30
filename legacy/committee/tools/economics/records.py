"""Strict input and detached business attestations for the offline cost tools."""

import hashlib
import json
import re
import subprocess
import tempfile
from pathlib import Path

from issuance import ATOMS, CAP
MAX_FILE = 16 * 1024 * 1024
DEMO = "EXAMPLE_ONLY"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def fields(obj, keys, name):
    require(isinstance(obj, dict) and set(obj) == set(keys), f"{name}: missing or unknown field")


def count(value, label, minimum=0):
    require(type(value) is int and minimum <= value <= 10**15, f"{label}: invalid count")
    return value


def amount(value, label, minimum=0):
    require(isinstance(value, str) and len(value) <= len(str(CAP))
            and re.fullmatch(r"0|[1-9][0-9]*", value),
            f"{label}: expected canonical unsigned decimal string")
    n = int(value)
    require(minimum <= n <= CAP, f"{label}: outside amount range")
    return n


def token(value, label):
    require(isinstance(value, str) and re.fullmatch(r"[A-Za-z][A-Za-z0-9_-]{0,63}", value),
            f"{label}: invalid identifier")
    return value


def hex64(value, label):
    require(isinstance(value, str) and re.fullmatch(r"[0-9a-f]{64}", value)
            and value != "0" * 64, f"{label}: expected nonzero 32-byte lowercase hex")
    return value


def _unique(pairs):
    obj = {}
    for k, v in pairs:
        require(k not in obj, "duplicate JSON field")
        obj[k] = v
    return obj


def _reject_float(_):
    raise ValueError("floating point and non-finite values are forbidden")


def read_bytes(path, limit=MAX_FILE):
    require(path.is_file() and not path.is_symlink(), f"missing or indirect file: {path.name}")
    with path.open("rb") as src:
        data = src.read(limit + 1)
    require(0 < len(data) <= limit, f"empty or oversized file: {path.name}")
    return data


def parse(data):
    return json.loads(data.decode("utf-8"), object_pairs_hook=_unique,
                      parse_constant=_reject_float, parse_float=_reject_float)


def verify(public, signature, message):
    # OpenSSL 3, single verification of exact input bytes. No shell, key generation or wallet.
    with tempfile.TemporaryDirectory() as tmp:
        directory = Path(tmp)
        pub, sig, msg = (directory / n for n in ("business.der", "business.sig", "record"))
        pub.write_bytes(bytes.fromhex("302a300506032b6570032100" + public))
        sig.write_bytes(signature)
        msg.write_bytes(message)
        result = subprocess.run(
            ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", str(pub),
             "-keyform", "DER", "-rawin", "-sigfile", str(sig), "-in", str(msg)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20, check=False)
        require(result.returncode == 0, "invalid business signature or unsupported OpenSSL")


def authenticate(record, raw, directory, roster_path, roles, sources, money_keys=()):
    """Verify evidence bytes and a separately supplied roster. Never establish independence."""
    digest = hashlib.sha256(raw).hexdigest()
    if record["mode"] == "example":
        require(roster_path is None and all(s == DEMO for s in sources),
                "examples require example-only evidence and no roster")
        return {"record_sha256": digest, "provenance": "EXAMPLE_ONLY"}
    require(record["mode"] == "documented" and roster_path is not None,
            "documented records require a separate trusted --roster")
    require(not roster_path.resolve().is_relative_to(directory.resolve()),
            "keep the trusted roster outside the submitted evidence directory")
    roster_bytes = read_bytes(roster_path)
    roster = parse(roster_bytes)
    expected = {"format", "signers", "domain"}
    if money_keys:
        expected.add("authorized_owners")
    fields(roster, expected, "roster")
    require(roster["domain"] == record["domain"], "different approved domain")
    if money_keys:
        # Check exact JSON type as well as value, including bool vs int.
        require(json.dumps(roster["authorized_owners"], sort_keys=True) ==
                json.dumps(record["owners"], sort_keys=True), "unapproved recipients")
    require(roster["format"] == "rld-business-roster-v1", "wrong roster format")
    fields(roster["signers"], roles, "roster signers")
    controllers, keys = set(), set(money_keys)
    for role in roles:
        signer = roster["signers"][role]
        fields(signer, ("controller", "public_key"), "signer")
        controller = token(signer["controller"], "controller").casefold()
        key = hex64(signer["public_key"], "business public key")
        require(controller not in controllers and key not in keys, "shared controller or key")
        controllers.add(controller)
        keys.add(key)
        signature = read_bytes(directory / f"{role}.sig", 64)
        require(len(signature) == 64, "expected 64-byte Ed25519 signature")
        verify(key, signature, raw)
    evidence = directory / "evidence"
    require(evidence.is_dir() and not evidence.is_symlink(), "missing evidence directory")
    seen = set()
    for source in sources:
        hex64(source, "evidence digest")
        require(source not in seen, "duplicate evidence for distinct records")
        seen.add(source)
        blob = read_bytes(evidence / source)
        require(hashlib.sha256(blob).hexdigest() == source, "evidence digest mismatch")
    return {"record_sha256": digest, "roster_sha256": hashlib.sha256(roster_bytes).hexdigest(),
            "provenance": "SIGNATURES_AND_FILES_CHECKED_ONLY", "signers": sorted(roles),
            "evidence_files": len(seen)}
