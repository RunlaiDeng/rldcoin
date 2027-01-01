"""Cross-language release fixtures, no launch or contact discovery."""
from pathlib import Path
import json
import runpy
import tempfile
import unittest
from unittest.mock import patch

if __package__:
    from . import open_node as app
else:
    import open_node as app

CHECK = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/verify_release.py"))
# Public test vector, never a launch declaration.
START = 1_900_000_000
NETWORK = "2bb76cab663856989ac67c11004e2c2445b997bcfa26d09eb0aa73377fdf48cd"
MESSAGE = "铸造于地球\n愿有一天，地球二字不再多余"


class ReleaseTests(unittest.TestCase):
    def test_profile_uses_explicit_pins(self):
        row = CHECK["pinned"](START, NETWORK)
        self.assertEqual(row["genesis_state"], "a8a55df1f3e0971dd76702a8d8702d3495e0943cb917cf1fb688b8679e367d5b")
        rehearsal = CHECK["profile"](CHECK["CANDIDATE"], START, 64)
        self.assertEqual(rehearsal["network"], "8984d105d7a6bed58a6f9b3afb406865d0c430b2450369bdb36600bf40a554e6")
        for net in (row, rehearsal):
            self.assertEqual(net["genesis_message"], MESSAGE)
        for start, network in [(0, NETWORK), (2**64, NETWORK), (START + 1, NETWORK),
                               (START, None), (None, NETWORK), (START, NETWORK.upper())]:
            with self.subTest(start=start, network=network), self.assertRaises(ValueError):
                CHECK["pinned"](start, network)

    def test_network_report_requires_the_same_transport_as_the_client(self):
        profile = CHECK["profile"]("open-research", 1798588800, 32)
        self.assertEqual(profile["alpn"], app.ALPN)
        for changed in [dict(profile, alpn="rld-pow/2"), {k: v for k, v in profile.items() if k != "alpn"}]:
            with self.assertRaises(ValueError):
                CHECK["check_profile"](json.dumps(changed), profile)

    def test_offline_inventory_has_separate_kit_and_independent_digest(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            for rel in CHECK["PRODUCTION"] | {"rld"}:
                f = folder / rel
                f.parent.mkdir(exist_ok=True)
                f.write_bytes(b"fixture")
            row = CHECK["pinned"](START, NETWORK)
            profile = folder / "mainnet.json"
            profile.write_text(json.dumps(row))
            sums = folder / "SHA256SUMS"
            sums.write_bytes(CHECK["inventory"](folder))
            verify = CHECK["verify"]
            result = verify(folder, START, NETWORK)
            self.assertTrue(result["monetary"])
            digest = result["manifest_sha256"]
            self.assertEqual(verify(folder, START, NETWORK, digest), result)
            with self.assertRaises(ValueError):
                verify(folder)
            (folder / "rld").write_bytes(b"changed")
            with self.assertRaises(ValueError):
                verify(folder, START, NETWORK)
            sums.write_bytes(CHECK["inventory"](folder))
            with self.assertRaises(ValueError):
                verify(folder, START, NETWORK, digest)
            for change in [dict(monetary=1), dict(plan_only=True), dict(genesis_allocation="1"),
                           dict(genesis_message=MESSAGE + "\n"), dict(genesis_message=MESSAGE.replace("\n", "\r\n")),
                           dict(genesis_message=MESSAGE.replace("，", ",")),
                           dict(start=START + 1), dict(genesis_state="ff" * 32)]:
                profile.write_text(json.dumps(row | change))
                sums.write_bytes(CHECK["inventory"](folder))
                with self.subTest(change=change), self.assertRaises(ValueError):
                    verify(folder, START, NETWORK)

    def test_research_distribution_requires_the_complete_inventory(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name)
            for rel in CHECK["RESEARCH"] | {"rld.exe"}:
                f = folder / rel
                f.parent.mkdir(exist_ok=True)
                f.write_bytes(b"fixture")
            for filename, domain, limit in [("network.json", "open-research", 32),
                                             ("testnet.json", "open-testnet-1", 64),
                                             ("rotation.json", "open-rotation-1", 25)]:
                row = CHECK["profile"](domain, 1798588800, limit)
                self.assertNotIn("genesis_message", row)
                (folder / filename).write_text(json.dumps(row))
            sums = folder / "SHA256SUMS"
            sums.write_bytes(CHECK["inventory"](folder))
            verify = CHECK["verify"]
            self.assertEqual(verify(folder)["testnet"], app.TESTNET)
            with self.assertRaises(ValueError):
                verify(folder, START, NETWORK)
            (folder / "spec/V2.md").unlink()
            sums.write_bytes(CHECK["inventory"](folder))
            with self.assertRaises(ValueError):
                verify(folder)
            for rel in CHECK["V2_DOCS"]:
                (folder / rel).unlink(missing_ok=True)
            sums.write_bytes(CHECK["inventory"](folder))
            with self.assertRaises(ValueError):
                verify(folder)

    def test_desktop_checks_network_manifest_and_build(self):
        with tempfile.TemporaryDirectory() as name:
            exe = Path(name) / "rld"
            row = CHECK["pinned"](START, NETWORK)
            profile = exe.with_name("mainnet.json")
            profile.write_text(json.dumps(row, ensure_ascii=False), encoding="utf-8")
            with patch.object(app, "run_json", return_value=row) as run:
                self.assertEqual(app.mainnet_profile(exe, NETWORK), row)
                run.assert_called_once_with([str(exe), "--mainnet", "network"])
                with self.assertRaises(ValueError):
                    app.mainnet_profile(exe, app.TESTNET)
                profile.write_text(json.dumps(row | dict(start=START + 1)))
                with self.assertRaises(ValueError):
                    app.mainnet_profile(exe, NETWORK)

    def test_desktop_never_mixes_profiles_or_starts_an_isolated_miner(self):
        with tempfile.TemporaryDirectory() as name:
            opts = ("rld", name, "127.0.0.1:9736")
            with self.assertRaises(ValueError):
                app.node_args(*opts, "", mainnet=True, testnet=True)
            with self.assertRaises(ValueError):
                app.node_args(*opts, "", "ab" * 32, mainnet=True)
            self.assertEqual(app.node_args(*opts, "", mainnet=True)[1:3], ["--mainnet", "node"])
            cmd = app.node_args(*opts, "127.0.0.1:9737", "ab" * 32, mainnet=True)
            self.assertEqual(cmd[-4:], ["--seed", "127.0.0.1:9737", "--mine-to", "ab" * 32])
            with patch.object(app, "run_json", return_value={"address": "ab" * 32}) as run:
                app.wallet_address("rld", "fixture", "dummy", False, mainnet=True)
                self.assertEqual(run.call_args.args[0][:3], ["rld", "--mainnet", "address"])

    @unittest.skipUnless(app.binary().is_file(), "build rld for Rust profile comparison")
    def test_v2_matches_rust_for_multiple_starts(self):
        exe = str(app.binary())
        for start in [1, START, START + 1, 2**64 - 4_096_000_000]:
            with self.subTest(start=start):
                for cmd, domain, plan in [(["mainnet-plan", "--start", str(start)], CHECK["MAINNET"], True),
                                          (["--mainnet-candidate", str(start), "network"], CHECK["CANDIDATE"], False)]:
                    expected = CHECK["profile"](domain, start, 64, plan=plan)
                    CHECK["check_profile"](json.dumps(app.run_json([exe, *cmd])), expected)
