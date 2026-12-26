#!/usr/bin/env python3
"""Offline cross-provider functional check of the two public research payments."""
import argparse
import hashlib
from pathlib import Path
import subprocess
import tempfile

import cbor2

PROTOCOL = "RLD-PAYMENT-CTRL-1"
CONTEXT = b"RLD-RESEARCH-LOCAL-OWNER-AUTH-V1"
OTHER_RESEARCH_CONTEXT = b"RLD-RESEARCH-ONLY-PQ-AUTH-V1"
RELATION = "RLD-LOCAL-MLDSA65-FIXTURE-1-NOT-A-PAYMENT-NETWORK"
FIXTURES = {
    "request.cbor": "85fcb0d3afc3e301fc6ec74c498bce85b5fcece419159ea68d2bf888aae2a987",
    "expected-journal.cbor": "53d5c7712eb166c3507101e8291925a46cbb4bf80528930cf7c89b27f5eb4623",
    "respend.cbor": "37afc784c2867eff929c7675b6903f026f71a3637485f3c5b5f4d618b48bd601",
    "expected-respend-journal.cbor": "b7b1ea5e5529a65318e9e4323ec7bf70ae0d40e0937a7030025775fbac3db237",
}
PK_BYTES, SIG_BYTES = 1952, 3309


def require(ok, note):
    if not ok:
        raise ValueError(note)


def digest(data):
    return hashlib.sha256(data).digest()


def canonical(value):
    return cbor2.dumps(value, canonical=True)


def tagged(tag, currency, *values):
    return canonical([tag, PROTOCOL, currency, *values])


def fixture(root, name):
    with (root / name).open("rb") as stream:
        data = stream.read(192 * 1024 + 1)
    require(digest(data).hex() == FIXTURES[name], f"{name}: not the reviewed public fixture")
    value = cbor2.loads(data)
    require(canonical(value) == data, f"{name}: independent CBOR re-encoding differs")
    return value


def payment(request, journal, sequence, threshold):
    currency, state, predecessor, batch = request
    require(currency[12] == "research" and len(batch[0]) == 1, "not a single research transfer")
    currency_id, domain, before, configuration, outputs = state[:5]
    require(currency_id == digest(canonical(["RLD-CURRENCY", PROTOCOL, currency])), "currency ID")
    require(configuration[:2] == [currency_id, domain], "configuration scope")
    require(before + 1 == sequence, "state sequence")
    (op,) = batch[0]
    op_currency, home, nonce, command, covers, authorizations = op
    require([op_currency, home] == [currency_id, domain], "operation scope")
    require(command[0] == 0 and len(command[1][0]) == 1, "not a single-input LocalTransfer")
    (input_id,) = command[1][0]
    (input_output,) = [row for row in outputs if row[0] == input_id]
    ((owner, signatures),) = authorizations
    require(input_output[1] == owner, "signing owner is not the prestate UTXO owner")
    require(owner[0] == threshold == len(signatures), "unexpected signature threshold")
    require([row[0] for row in signatures] == sorted({row[0] for row in signatures}), "signer ordering")
    relation, jcurrency, jdomain, jseq, jpredecessor, old_root, new_root, batch_id = journal
    require([relation, jcurrency, jdomain, jseq, jpredecessor] ==
            [RELATION, currency_id, domain, sequence, predecessor], "journal scope mismatch")
    require(batch_id == digest(tagged("RLD-BATCH", currency_id, *batch)), "journal batch binding")
    operation_id = digest(tagged("RLD-OPERATION", currency_id, home, nonce, command, covers))
    owner_id = digest(tagged("RLD-OWNER", currency_id, *owner))
    configuration_id = digest(tagged("RLD-CONFIG", currency_id, *configuration))
    fields = [1, 1, configuration[6], domain, configuration_id, old_root,
              predecessor, sequence, operation_id, owner_id]
    message = tagged(CONTEXT.decode("ascii"), currency_id, *fields)
    checked = []
    for key_id, wire in signatures:
        require(len(wire) == 2 + PK_BYTES + SIG_BYTES and wire[:2] == b"\x01\x01", "scheme/wire shape")
        pk, sig = wire[2:2 + PK_BYTES], wire[2 + PK_BYTES:]
        require(key_id in owner[1] and key_id ==
                digest(tagged("RLD-RESEARCH-MLDSA65-OWNER-KEY-V1", currency_id, pk)),
                "key commitment or membership")
        checked.append((pk, sig))
    output_id = digest(tagged("RLD-OUTPUT-ID", currency_id, operation_id, 0))
    amount = command[1][1][0][1][0][1]
    return currency_id, input_id, output_id, old_root, new_root, amount, message, fields, checked


def verify(helper, pk, sig, message, context):
    with tempfile.TemporaryDirectory(prefix="rld-transfer-interop-") as work:
        paths = [Path(work) / name for name in ("pk", "sig", "message", "context")]
        for path, data in zip(paths, (pk, sig, message, context)):
            path.write_bytes(data)
        result = subprocess.run([helper, *paths], capture_output=True, timeout=10, check=False)
    require(result.returncode in (0, 1),
            "OpenSSL invocation failed; never count a provider error as rejection")
    return result.returncode == 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("helper", type=Path, help="compiled existing interop/openssl_verify.c")
    parser.add_argument("fixtures", type=Path, help="directory of reviewed public host fixtures")
    args = parser.parse_args()
    first = payment(fixture(args.fixtures, "request.cbor"),
                    fixture(args.fixtures, "expected-journal.cbor"), 1, 2)
    second = payment(fixture(args.fixtures, "respend.cbor"),
                     fixture(args.fixtures, "expected-respend-journal.cbor"), 2, 1)
    require(first[0] == second[0] and first[2] == second[1] and first[4] == second[3],
            "different currency, received UTXO or checkpoint root")
    require((first[5], second[5]) == (97, 94), "unexpected public fixture amounts")
    helper = args.helper.resolve(strict=True)
    for current, other in ((first, second), (second, first)):
        currency, _, _, _, _, _, message, fields, signatures = current
        changed_predecessor = fields[:]
        changed_predecessor[6] = bytes(32)
        wrong_predecessor = tagged(CONTEXT.decode("ascii"), currency, *changed_predecessor)
        for pk, sig in signatures:
            require(verify(helper, pk, sig, message, CONTEXT), "valid ML-DSA-65 signature rejected")
            require(not verify(helper, pk, sig, message, OTHER_RESEARCH_CONTEXT),
                    "separate authorization prototype context accepted")
            require(not verify(helper, pk, sig, other[6], CONTEXT), "other transfer accepted")
            require(not verify(helper, pk, sig, wrong_predecessor, CONTEXT), "wrong predecessor accepted")
            require(not verify(helper, other[8][0][0], sig, message, CONTEXT), "other owner's key accepted")
        print(f"step {fields[7]}: {len(signatures)}/{len(signatures)} valid; "
              f"{4 * len(signatures)}/{4 * len(signatures)} mismatches rejected; "
              f"message_sha256={digest(message).hex()}")
    print("Public research fixtures only: 3/3 valid, 12/12 mismatches rejected; 97 → 94.")


if __name__ == "__main__":
    main()
