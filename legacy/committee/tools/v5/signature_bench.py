"""Host signatures only. No asset execution, PBFT verdict, or proof generation."""
from hashlib import sha256
import json
from time import perf_counter_ns

import cryptography
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from auth import PUBLIC_BYTES, SIGNATURE_BYTES, Policy, Purpose, Scope, sign, verify


def fixture_id(label):
    return sha256(b"RLD-V5-SIGNATURE-BENCH/" + label.encode("ascii")).digest()


def measure(purpose, count):
    if type(purpose) is not Purpose or purpose not in (
            Purpose.OWNER_TRANSFER, Purpose.NATIVE_COMMIT, Purpose.CONTROLLER_COMMIT):
        raise ValueError("unexpected workload")
    if type(count) is not int or not 1 <= count <= 65_536:
        raise ValueError("invalid workload size")
    owner = purpose == Purpose.OWNER_TRANSFER
    controller = purpose == Purpose.CONTROLLER_COMMIT
    members, threshold = (1, 1) if owner else (4, 3)
    cases = []
    for i in range(count):
        # One wallet for the series. Use fresh committee keys at each position.
        if i == 0 or not owner:
            keys = [MLDSA65PrivateKey.generate() for _ in range(members)]
            policy = Policy(purpose, threshold, [k.public_key().public_bytes_raw() for k in keys])
        scope = Scope(
            fixture_id("profile"), fixture_id("currency"), fixture_id("genesis"),
            fixture_id("domain"), epoch=1, sequence=0 if controller else i + 1, view=0,
            predecessor=fixture_id(f"previous/{i}"), operation=fixture_id(f"{purpose.name}/{i}"),
            namespace=fixture_id(f"controller/{i}") if controller else None,
            pool_index=i if controller else None,
        )
        cases.append((policy, scope, keys[:threshold]))

    start = perf_counter_ns()
    batches = [sorted(sign(key, policy, scope) for key in signers)
               for policy, scope, signers in cases]
    signed = perf_counter_ns()
    counts = [verify(policy, scope, votes)
              for (policy, scope, _), votes in zip(cases, batches, strict=True)]
    finished = perf_counter_ns()
    if counts != [threshold] * count:
        raise RuntimeError("unexpected authorization counts")
    raw = sum(len(signature) for batch in batches for _, signature in batch)
    if raw != SIGNATURE_BYTES * sum(counts):
        raise RuntimeError("unexpected signature bytes")
    return dict(purpose=purpose.name, statements=count, members=members, threshold=threshold,
                signatures_verified=sum(counts), raw_signature_bytes=raw,
                key_id_bytes=sum(len(signer) for batch in batches for signer, _ in batch),
                sign_and_sort_ms=(signed - start) / 1e6, verify_ms=(finished - signed) / 1e6)


if __name__ == "__main__":
    print(json.dumps(dict(
        scope=__doc__, cryptography=cryptography.__version__, suite="ML-DSA-65",
        excluded=["key generation", "policy setup", "fixture creation", "network framing"],
        public_key_bytes=PUBLIC_BYTES, signature_bytes=SIGNATURE_BYTES,
        results=[measure(Purpose.OWNER_TRANSFER, 1000),
                 measure(Purpose.NATIVE_COMMIT, 100),
                 measure(Purpose.CONTROLLER_COMMIT, 100)],
    ), indent=2))
