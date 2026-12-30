"""Only synthetic bytes and mock verifier processes. No ledger or work execution."""
import json
import lzma
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import Mock, patch

sys.path.insert(0, str(Path(__file__).resolve().parent))
import capsule
import exchange
from courier import CHUNK, FRAME, Inbox, Route, digest, split


def ident(label):
    return digest(label.encode()).hex()


def encoded(value):
    return json.dumps(value).encode()


class Capsule(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.local = tuple(root / name for name in ("policy", "src", "dst"))
        self.pins = {k: ident(k) for k in (
            "currency", "destination", "source_configuration", "destination_configuration",
            "source_genesis", "destination_genesis", "s5", "d1", "d2", "controller", "ticket_digest",
        )}
        self.pins.update(recipient_atoms="86", destination_fee_atoms="1")
        self.local[0].write_bytes(encoded(self.pins))
        self.local[1].write_bytes(b"synthetic source inventory")
        self.local[2].write_bytes(b"synthetic destination inventory")
        self.context = capsule.context(*self.local)
        self.parts = (b"currency", b"source" * 500, b"destination" * 400)
        self.packet = capsule.encode(self.context, self.parts)
        self.start = len(capsule.TAG) + capsule.HEADER.size
        reward = capsule.budget.REWARD
        self.report = dict(
            backend=capsule.budget.BACKEND, both_histories_replayed=True, ledger_authority=False,
            succinct=False, currency=self.pins["currency"], controller=self.pins["controller"],
            source_export=self.pins["s5"], reservation=self.pins["d1"], destination_tip=self.pins["d2"],
            mint=ident("mint"), mint_root=0, mint_slot=0, source_root=ident("s"),
            destination_root=ident("d"), amounts=dict(
                recipient_output=ident("recipient"), destination_fee_output=ident("fee"),
                recipient_atoms="86", destination_fee_atoms="1", destination_credit_atoms="87",
                issued_atoms=str(reward), destination_issued_atoms="0",
                source_unspent_atoms=str(reward-98), source_service_atoms="11"))

    def test_local_profile_only(self):
        check = capsule.budget.check_verification
        second = dict(self.report, backend=capsule.budget.SINGLE_COPY)
        with self.assertRaises(ValueError):
            check(self.pins, second)
        with self.assertRaises(ValueError):
            check(self.pins, self.report, single_copy=True)
        with self.assertRaises(ValueError):
            check(self.pins, second, single_copy=1)
        check(self.pins, second, single_copy=True)
        with self.assertRaises(ValueError):
            check(self.pins, dict(second, both_histories_replayed=False), single_copy=True)

    def replay(self):
        # The executable is never started. subprocess.run is mocked in every caller.
        return capsule.replay(Path(__file__), *self.local, self.packet)

    def test_round_trip_and_cold_verifier_inputs(self):
        self.assertEqual(capsule.decode(self.context, self.packet), self.parts)

        def verify(argv, *, cwd, env, **kwargs):
            self.assertEqual(Path(argv[1]).read_bytes(), self.local[0].read_bytes())
            self.assertNotEqual(Path(argv[1]), self.local[0])
            self.assertEqual(tuple((cwd / f).read_bytes() for f in argv[2:]), self.parts)
            for key, path in zip(("RLD_PUBLIC_INVENTORY", "RLD_DESTINATION_INVENTORY"),
                                 self.local[1:], strict=True):
                self.assertEqual(Path(env[key]).parent, cwd)
                self.assertEqual(Path(env[key]).read_bytes(), path.read_bytes())
            return subprocess.CompletedProcess(argv, 0, encoded(self.report))

        with patch.object(capsule.subprocess, "run", side_effect=verify) as run:
            result = self.replay()
        run.assert_called_once()
        self.assertEqual(result["settlement"], self.report)
        self.assertEqual(result["packet_sha256"], digest(self.packet).hex())
        self.assertEqual(result["uncompressed_bytes"], sum(map(len, self.parts)))
        self.assertIs(result["ledger_authority"], False)

    def test_wrong_local_policy_or_inventory_never_starts_verifier(self):
        with patch.object(capsule.subprocess, "run") as run:
            for path in self.local:
                original = path.read_bytes()
                path.write_bytes(original + b" ")
                with self.subTest(path=path.name), self.assertRaises(ValueError):
                    self.replay()
                path.write_bytes(original)
            run.assert_not_called()

    def test_corrupt_truncated_overlong_and_concatenated_packets(self):
        packet = self.packet
        bad = [packet[:n] for n in (0, len(capsule.TAG), self.start, len(packet)-1)]
        for offset in (0, len(capsule.TAG) + 96, self.start + 16, len(packet)-1):
            bad.append(packet[:offset] + bytes([packet[offset] ^ 1]) + packet[offset+1:])
        bad += [packet + b"x", packet + packet[self.start:], packet.ljust(capsule.WIRE + 1, b"x")]
        for index, blob in enumerate(bad):
            with self.subTest(index=index), self.assertRaises(ValueError):
                capsule.decode(self.context, blob)

    def test_each_field_has_its_own_bounds(self):
        fields = list(capsule.HEADER.unpack_from(self.packet, len(capsule.TAG)))
        for i, limit in enumerate(capsule.LIMITS):
            for n in (0, limit + 1):
                parts, header = list(self.parts), fields.copy()
                parts[i], header[i+4] = bytes(n), n
                with self.subTest(field=i, length=n):
                    with self.assertRaises(ValueError):
                        capsule.encode(self.context, parts)
                    bad = capsule.TAG + capsule.HEADER.pack(*header) + self.packet[self.start:]
                    with self.assertRaises(ValueError):
                        capsule.decode(self.context, bad)

    def test_decompression_requires_crc64_eof_and_bounded_expansion(self):
        plain = b"".join(self.parts)
        for check in (lzma.CHECK_NONE, lzma.CHECK_CRC32):
            raw = lzma.compress(plain, check=check, preset=2)
            with self.subTest(check=check), self.assertRaises(ValueError):
                capsule.decode(self.context, self.packet[:self.start] + raw)
        with patch.object(capsule, "MEMORY", 1024), self.assertRaises(ValueError):
            capsule.decode(self.context, self.packet)
        # Claim a three-byte body while carrying a much larger valid XZ stream.
        large = lzma.compress(bytes(1 << 20), check=lzma.CHECK_CRC64, preset=2)
        tiny = capsule.encode(self.context, (b"a", b"b", b"c"))
        bounded = lzma.LZMADecompressor(format=lzma.FORMAT_XZ, memlimit=capsule.MEMORY)
        decoder = Mock(wraps=bounded)
        with patch.object(capsule.lzma, "LZMADecompressor", return_value=decoder) as init:
            with self.assertRaises(ValueError):
                capsule.decode(self.context, tiny[:self.start] + large)
            init.assert_called_once_with(format=lzma.FORMAT_XZ, memlimit=capsule.MEMORY)
            decoder.decompress.assert_called_once_with(large, max_length=4)

    def test_invalid_verifier_reports_are_rejected(self):
        good = encoded(self.report)
        bad = [(1, good), (0, b""), (0, b"[]"), (0, b"{"), (0, b"x"*65537),
               (0, b'{"backend":"duplicate",' + good[1:])]
        for field, value in (("backend", "other"), ("ledger_authority", True), ("succinct", True),
                             ("mint_root", False), ("mint_slot", 1), ("source_root", "0"*64),
                             ("both_histories_replayed", 1), ("currency", ident("foreign")),
                             ("controller", ident("foreign")), ("reservation", self.pins["d2"]),
                             ("source_export", self.pins["d2"]), ("destination_tip", self.pins["s5"])):
            bad.append((0, encoded({**self.report, field: value})))
        for field, value in (("recipient_atoms", "0"), ("destination_fee_atoms", "0"),
                             ("destination_credit_atoms", "88"), ("destination_issued_atoms", "1"),
                             ("issued_atoms", "0"), ("source_service_atoms", "12"),
                             ("source_unspent_atoms", "1"), ("recipient_output", "0"*64),
                             ("destination_fee_output", self.report["amounts"]["recipient_output"])):
            amounts = {**self.report["amounts"], field: value}
            bad.append((0, encoded({**self.report, "amounts": amounts})))
        for i, (status, stdout) in enumerate(bad):
            proc = subprocess.CompletedProcess([], status, stdout)
            with self.subTest(i=i), patch.object(capsule.subprocess, "run", return_value=proc):
                with self.assertRaises(ValueError):
                    self.replay()


class OfflineExchange(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.home = Path(tmp.name)
        self.route = Route(*map(digest, (b"currency", b"source", b"destination", b"ticket")))
        self.data = bytes(range(256)) * (4 * CHUNK // 256) + b"tail"
        self.args = (self.home, self.route, digest(b"parent"), digest(b"genesis"), 5, self.data)

    def test_multiframe_resume_recovers_only_missing_and_acknowledges_once(self):
        callback = Mock(return_value=b"next signed stage")
        data, result, stats = exchange.handoff(*self.args, callback)
        self.assertEqual(data, self.data)
        self.assertEqual(result, callback.return_value)
        self.assertEqual((stats["frames"], stats["recovered"], stats["accepted"]), (5, 3, 1))
        header, frames = split(self.route, self.data)
        self.assertGreater(stats["first_delivery_bytes"], len(header) + len(data) + 5*FRAME.size)
        db = self.home / "flight-5.db"
        restarted = Inbox(db, self.route, digest(header), header)
        self.assertTrue(restarted.consumed)
        for frame in frames:
            self.assertFalse(restarted.receive(frame))
        self.assertFalse(restarted.consume(callback))
        callback.assert_called_once_with(self.data)

    def test_callback_failure_rolls_back_acknowledgment(self):
        callback = Mock(side_effect=RuntimeError("native replay failed"))
        with self.assertRaisesRegex(RuntimeError, "native replay failed"):
            exchange.handoff(*self.args, callback)
        callback.assert_called_once_with(self.data)
        header, _ = split(self.route, self.data)
        restarted = Inbox(self.home / "flight-5.db", self.route, digest(header), header)
        self.assertFalse(restarted.consumed)
        self.assertEqual(restarted.missing(audit=True), ())

    def test_invalid_stage_results_never_acknowledged(self):
        header, _ = split(self.route, self.data)
        for i, value in enumerate((None, False, b"", bytearray(b"result"), bytes((16 << 20) + 1))):
            home = self.home / str(i)
            home.mkdir()
            callback = Mock(return_value=value)
            with self.subTest(index=i), self.assertRaisesRegex(RuntimeError, "missing signed result"):
                exchange.handoff(home, *self.args[1:], callback)
            callback.assert_called_once_with(self.data)
            restarted = Inbox(home / "flight-5.db", self.route, digest(header), header)
            self.assertFalse(restarted.consumed)
            self.assertEqual(restarted.missing(audit=True), ())

    def test_expected_rejection_cannot_mask_process_failure_or_output(self):
        for code, stderr, wrote in ((0, b"", False), (2, b"", False),
                                    (1, b"panicked", False), (1, b"", True)):
            def process(argv, **kwargs):
                if wrote:
                    argv[4].write_bytes(b"unexpected output")
                return subprocess.CompletedProcess(argv, code, b"", stderr)

            with self.subTest(code=code, stderr=stderr, wrote=wrote):
                with patch.object(exchange.subprocess, "run", side_effect=process):
                    with self.assertRaisesRegex(RuntimeError, "unexpected result"):
                        exchange.stage(Path(__file__), "d2", "0", self.home, b"d1", b"s3", invalid=True)

    def test_stages_are_isolated_and_only_complete_s5_produces_d2(self):
        prior = self.home / "prior"
        prior.mkdir()
        (self.home / "settlement_trial").touch()
        currency = b"\x8e\x58\x20" + self.route.source + b"synthetic"
        cid = digest(b"\x83\x6cRLD-CURRENCY\x72RLD-PAYMENT-CTRL-5" + currency)
        (prior / "currency.cbor").write_bytes(currency)
        (prior / "policy.json").write_bytes(encoded(dict(
            currency=cid.hex(), destination=self.route.destination.hex(),
            source_genesis=ident("sg"), destination_genesis=ident("dg"), controller=ident("ctrl"))))
        s3, d1, s5, d2 = b"funding", b"reservation", self.data, b"import"
        order = []

        def stage(exe, mode, nonce, directory, *inputs, invalid=False):
            self.assertEqual(directory.name, "source" if mode.startswith("s") else "destination")
            order.append((mode, invalid, inputs))
            if mode == "d2" and not invalid:
                self.assertEqual(inputs, (d1, s5))
                # No precomputed S5 or D2 exists before the final callback.
                (prior / "s5.cbor").write_bytes(s5)
                (prior / "d2.cbor").write_bytes(d2)
            return None if invalid else {"s3": s3, "d1": d1, "s5": s5, "d2": d2}[mode]

        with patch.object(exchange, "stage", side_effect=stage):
            report = exchange.exercise(self.home, "0", prior, self.home)
        self.assertEqual(order, [("s3", False, ()), ("d1", False, (s3,)), ("s5", False, (s3, d1)),
                                 ("d2", True, (d1, s3)), ("d2", False, (d1, s5))])
        self.assertIs(report["verified_import_matches"], True)
        self.assertIs(report["ledger_authority"], False)


if __name__ == "__main__":
    unittest.main()
