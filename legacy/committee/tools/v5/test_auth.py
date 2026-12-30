"""Only public deterministic fixtures are used. Never use these keys for funds."""
from dataclasses import replace
from hashlib import sha256
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from auth import (
    CONTEXT, PUBLIC_BYTES, SIGNATURE_BYTES, Policy, Purpose, Scope,
    key_id, sign, validate_public, verify,
)


def fixture_id(n):
    return bytes([n]) * 32


class AuthorizationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.keys = [MLDSA65PrivateKey.from_seed_bytes(fixture_id(n)) for n in range(1, 6)]
        cls.public = [k.public_key().public_bytes_raw() for k in cls.keys]
        cls.owner = Policy(Purpose.OWNER_TRANSFER, 2, cls.public[:3])
        cls.scope = Scope(fixture_id(11), fixture_id(12), fixture_id(13), fixture_id(14),
                          2, 6, 0, fixture_id(15), fixture_id(16))
        cls.votes = sorted(sign(k, cls.owner, cls.scope) for k in cls.keys[:3])

    def test_public_encoding_and_transcript_fixture(self):
        validate_public(self.public[0])
        self.assertEqual(len(self.public[0]), PUBLIC_BYTES)
        self.assertEqual(len(self.votes[0][1]), SIGNATURE_BYTES)
        self.assertEqual(key_id(self.public[0]).hex(),
                         "605c91ead32a40c06eb3c9432f2a66dbe2b00292b369425e4dbe257b08653dc4")
        policy = Policy(Purpose.OWNER_TRANSFER, 1, self.public[:1])
        self.assertEqual(sha256(self.scope.statement(policy)).hexdigest(),
                         "1b2655a15c1ffd6ee82fde972f56951c8b36bf502eb8aeda082b8a635b440ea2")
        for bad in [self.public[0][:-1], self.public[0] + b"!", bytearray(self.public[0]), bytes(32)]:
            for check in (validate_public, key_id):
                with self.assertRaises(ValueError):
                    check(bad)

    def test_owner_threshold_and_canonical_policy(self):
        reverse = Policy(Purpose.OWNER_TRANSFER, 2, self.public[:3][::-1])
        self.assertEqual(reverse.id, self.owner.id)
        self.assertEqual(verify(reverse, self.scope, self.votes[:2]), 2)
        self.assertEqual(verify(reverse, self.scope, self.votes), 3)
        changed = Policy(Purpose.OWNER_TRANSFER, 1, self.public[:3])
        with self.assertRaises(ValueError):
            verify(changed, self.scope, self.votes)

    def test_no_partial_success_on_extra_or_invalid_signature(self):
        signer, signature = self.votes[-1]
        invalid = (signer, bytes([signature[0] ^ 1]) + signature[1:])
        unknown = (key_id(self.public[4]), signature)
        for batch in [self.votes[:1], self.votes[::-1], self.votes[:1] * 2,
                      self.votes + [unknown], sorted([self.votes[0], unknown]),
                      [*self.votes[:2], invalid], [*self.votes[:2], (signer, bytes(64))],
                      [*self.votes[:2], (signer, signature + b"!")]]:
            with self.assertRaises(ValueError):
                verify(self.owner, self.scope, batch)
        with self.assertRaises(ValueError):
            sign(self.keys[4], self.owner, self.scope)
        with self.assertRaises(ValueError):
            sign(Ed25519PrivateKey.generate(), self.owner, self.scope)

    def test_reject_context_suite_version_and_scope_substitution(self):
        p = Policy(Purpose.OWNER_TRANSFER, 1, self.public[:1])
        message = self.scope.statement(p)
        for raw, ctx in [(message, b"RLD-RESEARCH-ONLY-PQ-AUTH-V1"),
                         (b"\x04" + message[1:], CONTEXT),
                         (b"\x05\x00" + message[2:], CONTEXT)]:
            v = (key_id(self.public[0]), self.keys[0].sign(raw, context=ctx))
            with self.assertRaises(ValueError):
                verify(p, self.scope, [v])
        for field in ("profile", "currency", "genesis", "domain", "predecessor", "operation",
                      "sequence", "epoch", "view"):
            value = fixture_id(47) if isinstance(getattr(self.scope, field), bytes) else 47
            with self.assertRaises(ValueError):
                verify(self.owner, replace(self.scope, **{field: value}), self.votes)
        for change in (dict(profile=bytes(32)), dict(epoch=-1), dict(view=False),
                       dict(sequence=2**64), dict(namespace=fixture_id(1))):
            with self.assertRaises(ValueError):
                sign(self.keys[0], self.owner, replace(self.scope, **change))

    def test_committee_and_policy_bounds(self):
        for purpose, n, threshold in [(Purpose.IDENTITY, 4, 2), (Purpose.NATIVE_PREPARE, 3, 3),
                                      (Purpose.CONTROLLER_COMMIT, 128, 85),
                                      (Purpose.OWNER_TRANSFER, 17, 1),
                                      (Purpose.OWNER_TRANSFER, 2, 0), (0, 1, 1)]:
            with self.assertRaises(ValueError):
                Policy(purpose, threshold, (self.public * 26)[:n])
        with self.assertRaises(ValueError):
            Policy(Purpose.OWNER_TRANSFER, 1, self.public[:1] * 2)

    def test_voting_scopes_and_controller_position(self):
        native = replace(self.scope, view=3)
        controller = replace(native, sequence=0, namespace=fixture_id(17), pool_index=65535)
        records = []
        for purpose in Purpose:
            if purpose == Purpose.OWNER_TRANSFER:
                continue
            policy = Policy(purpose, 3, self.public[:4])
            scope = controller if purpose.name.startswith("CONTROLLER") else native
            votes = sorted(sign(k, policy, scope) for k in self.keys[:3])
            self.assertEqual(verify(policy, scope, votes), 3)
            with self.assertRaises(ValueError):
                verify(policy, scope, votes[:2])
            for other in records:
                with self.assertRaises(ValueError):
                    verify(policy, scope, other)
            records.append(votes)
            if scope == controller:
                for change in (dict(pool_index=0), dict(pool_index=65536), dict(sequence=1),
                               dict(namespace=fixture_id(18)), dict(namespace=None)):
                    with self.assertRaises(ValueError):
                        verify(policy, replace(scope, **change), votes)

    @unittest.skipUnless(shutil.which("openssl"), "OpenSSL CLI unavailable")
    def test_system_openssl_verifies_the_v5_context(self):
        algorithms = subprocess.check_output(["openssl", "list", "-signature-algorithms"], timeout=10)
        if b"ML-DSA-65" not in algorithms:
            self.skipTest("system OpenSSL lacks ML-DSA-65")
        _, signature = sign(self.keys[0], self.owner, self.scope)
        with tempfile.TemporaryDirectory() as temp:
            folder = Path(temp)
            (folder / "pk.pem").write_bytes(self.keys[0].public_key().public_bytes(
                Encoding.PEM, PublicFormat.SubjectPublicKeyInfo))
            (folder / "sig").write_bytes(signature)
            (folder / "msg").write_bytes(self.scope.statement(self.owner))
            for context, expected in [(CONTEXT, 0), (CONTEXT + b"!", 1)]:
                result = subprocess.run(
                    ["openssl", "pkeyutl", "-verify", "-pubin", "-inkey", "pk.pem",
                     "-rawin", "-in", "msg", "-sigfile", "sig",
                     "-pkeyopt", "context-string:" + context.decode("ascii")],
                    cwd=folder, timeout=10, capture_output=True, check=False)
                self.assertEqual(result.returncode, expected, result.stderr)


if __name__ == "__main__":
    unittest.main()
