"""Offline coverage for the segmented V5 loopback restart driver."""
from hashlib import sha256
from itertools import count
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey

from runtime import soak
from genesis import Failure


class Soak(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "chain"
        self.work.mkdir(mode=0o700)
        self.roles = ["validator", "observer"]
        self.initial = dict(currency="11" * 32, domain="22" * 32, network="research",
                            validators=1, genesis="33" * 32, status="INITIALIZED", height=0,
                            issued_RLD="0", full_replay=True, backend=soak.longrun.BACKEND)
        self.manifest = dict(self.initial, source_digest="44" * 32, inventory_keys=131072)
        self.status = dict(self.initial, synchronized=True, nodes={role: dict(
            height=0, queued=0, latest_execution_receipt=None, checkpoint=self.initial["genesis"],
            last_error=None, last_contact_error=None, state_index_error=None,
            mining_upstream_synced=role == "observer", journal_head="55" * 32)
            for role in self.roles})

    def test_limits(self):
        for args in [(True, 5, 2), (3, 5, 2), (1, 0, 0), (4, 5, 6), (4, 10, False)]:
            with self.assertRaises(ValueError):
                soak.settings(*args)
        soak.settings(4, 86400, 60)

    def test_idle_only(self):
        def sample():
            return soak.inspect(self.status, self.initial, self.roles)
        digest, warnings = sample()
        self.assertFalse(warnings)
        row = self.status["nodes"]["observer"]
        row["last_contact_error"] = "retained text"
        self.assertEqual(sample(), (digest, {"observer"}))
        with patch.dict(row, journal_head="77" * 32):
            self.assertNotEqual(sample()[0], digest)
        for name, value in [("height", 1), ("height", False), ("queued", 1),
                            ("latest_execution_receipt", 1), ("checkpoint", "00" * 32),
                            ("last_error", "error"), ("state_index_error", "error"),
                            ("mining_upstream_synced", False), ("journal_head", "00" * 32)]:
            with patch.dict(row, {name: value}), self.assertRaises(ValueError):
                sample()
        with patch.dict(self.status["nodes"], unexpected=row), self.assertRaises(ValueError):
            sample()

    def test_hello_authentication(self):
        signer = MLDSA65PrivateKey.generate()
        public = signer.public_key().public_bytes_raw()
        key = sha256(b"RLD-RESEARCH-PQ-KEY-ID-V1\x01" + public).hexdigest()
        ident, label = soak.check_contact.ident, soak.check_contact.label
        data = (b"\x85" + ident(self.initial["currency"]) + ident(self.initial["domain"])
                + ident(key) + ident("ab" * 32))
        msg = (b"\x86" + label(b"RLD-CONTACT-CHALLENGE") + label(b"RLD-PAYMENT-CTRL-5") + data[1:])
        frame = b"\x82" + ident(key) + b"\x59" + (5263).to_bytes(2, "big") + b"\x05\x01"
        reply = data + frame + public + signer.sign(msg, b"RLD-V5-RESEARCH-REPLAY-MLDSA65-CBOR5")
        with patch.object(soak.check_contact, "hello", return_value=reply) as hello:
            self.assertEqual(soak.identity({}, None, self.initial), key)
            hello.return_value = reply[:-1] + bytes([reply[-1] ^ 1])
            with self.assertRaises(InvalidSignature):
                soak.identity({}, None, self.initial)
            hello.return_value = reply[:-1]
            with self.assertRaises(ValueError):
                soak.identity({}, None, self.initial)

    def test_sessions_rotate_tls_but_preserve_role_identities(self):
        pins, sessions = set(), set()
        digest = self.manifest["source_digest"]
        def collect(number, epoch):
            info = dict(self.initial, replicas=[], source_digest=digest, session=f"session-{number}")
            folder = self.work / info["session"]
            folder.mkdir(exist_ok=True, mode=0o700)
            for role in self.roles:
                path = folder / (role + ".pem")
                path.touch(mode=0o600, exist_ok=True)
                path.write_text(f"{role}-{epoch}")
                info[role] = dict(tls_certificate=str(path), tls_pin=sha256(path.read_bytes()).hexdigest())
            with (patch.object(soak.check_tls.certs, "verify_leaf", side_effect=Path.read_bytes),
                  patch.object(soak, "identity", side_effect=lambda _, cert, __: cert.stem)):
                return soak.check_session(self.work, info, self.initial, digest, sessions, pins)
        first = collect(1, 1)
        self.assertEqual(first, collect(2, 2))
        with self.assertRaisesRegex(ValueError, "reused research session"):
            collect(2, 3)
        with self.assertRaisesRegex(ValueError, "TLS pin"):
            collect(3, 2)
        self.assertEqual(len(pins), 4)

    def test_existing_requires_stopped_private_directory(self):
        def existing():
            return soak.existing(self.work, self.root / "rld", 1, self.manifest["source_digest"])
        self.work.chmod(0o755)
        with self.assertRaises(Failure):
            existing()
        self.work.chmod(0o700)
        (self.work / "endpoints.json").touch(mode=0o600)
        with self.assertRaisesRegex(ValueError, "stopped"):
            existing()
        self.assertTrue((self.work / "endpoints.json").exists())

    def test_reuse_and_restarts(self):
        digest = self.manifest["source_digest"]
        active = self.work / "endpoints.json"
        profile = {"backend": soak.longrun.BACKEND}
        for name, data in [("manifest", self.manifest), ("initialized", self.initial), ("profile", profile)]:
            path = self.work / (name + ".json")
            path.touch(mode=0o600)
            path.write_text(json.dumps(data))
        (self.work / "admission.cbor").touch(mode=0o600)
        for role in self.roles:
            home = self.work / role
            home.mkdir(mode=0o700)
            (home / "store").mkdir(mode=0o700)
            for file in ("transport.head", "transport.wallet", "head.cbor"):
                (home / file).touch(mode=0o600)

        launches, stops = [], []

        class Session:
            def __enter__(self):
                launches.append(1)
                active.touch(mode=0o600)
                active.write_text("{}")
                return self

            def __exit__(self, *_):
                pass

            def poll(self):
                return None if active.exists() else 0

            def wait(self, timeout):
                return self.poll()

            def terminate(self):
                active.unlink(missing_ok=True)

        def response(*args, **kwargs):
            if "profile" in args:
                return dict(proof_profile=profile, source_digest=digest)
            if "inspect" in args:
                return dict(self.initial, head=self.initial["genesis"], queued=0)
            if "status" in args:
                return self.status
            if "stop" in args:
                stops.append(1)
                active.unlink()
                return {"status": "STOPPED"}
            self.fail("unexpected command")

        contact = dict(signed_hellos_verified=2, peer_bindings_checked=0)
        with (patch.object(soak.stage, "stage", return_value=digest) as stage,
              patch.object(soak, "command", side_effect=response),
              patch.object(soak.subprocess, "Popen", side_effect=lambda *a, **kw: Session()),
              patch.object(soak.check_admission, "verify", return_value={}),
              patch.object(soak.check_tls, "probe", return_value={}),
              patch.object(soak.check_contact, "verify", return_value=contact),
              patch.object(soak, "check_session", return_value=(self.roles, "stable")) as session,
              patch.object(soak.time, "monotonic", side_effect=count()),
              patch.object(soak.time, "sleep")):
            def run():
                return soak.run(self.root, self.root, 1, 2, 1, self.work)
            result = run()
            stage.assert_called_once_with(self.root / "source", long_run=True)
            self.assertEqual((len(launches), len(stops), result["controlled_restarts"]), (3, 3, 2))
            self.assertTrue(result["reused_workspace"])
            self.assertEqual([r["samples"] for r in result["rounds"]], [2, 2, 2])
            self.assertGreaterEqual(result["monitored_seconds"], 6)
            self.assertTrue((self.work / "manifest.json").exists())
            session.side_effect = [(self.roles, "first"), (self.roles, "different")]
            with self.assertRaisesRegex(ValueError, "identity changed"):
                run()
            self.assertFalse(active.exists())


if __name__ == "__main__":
    unittest.main()
