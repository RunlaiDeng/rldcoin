"""Headless checks. Build the rld binary to include the two local integration checks."""
from pathlib import Path
import json
import queue
import runpy
import sys
import threading
import subprocess
import tempfile
import unittest
from unittest.mock import Mock, patch

if __package__:
    from . import open_node as app
else:
    import open_node as app


ACCOUNT = "ab" * 32
START = 1_900_000_000
CANDIDATE = "8984d105d7a6bed58a6f9b3afb406865d0c430b2450369bdb36600bf40a554e6"


class ConsoleTests(unittest.TestCase):
    @patch.object(app.subprocess, "run")
    def test_wallet_feature_probe_needs_no_private_inputs(self, run):
        for code in (0, 2):
            run.return_value = Mock(returncode=code)
            self.assertEqual(app.has_wallet("rld"), code == 0)
            self.assertEqual(run.call_args.args[0], ["rld", "wallet", "--help"])
            self.assertEqual(run.call_args.kwargs["stdin"], subprocess.DEVNULL)
        run.side_effect = OSError()
        self.assertFalse(app.has_wallet("rld"))

    def test_packaged_binary_next_to_script_has_priority(self):
        with tempfile.TemporaryDirectory() as name:
            here = Path(name)
            exe = here / ("rld.exe" if app.os.name == "nt" else "rld")
            exe.touch()
            with patch.object(app, "__file__", str(here / "open_node.py")):
                self.assertEqual(app.binary(), exe.resolve())

    def test_node_args_use_separate_arguments_and_opt_in_mining(self):
        with tempfile.TemporaryDirectory() as name:
            folder = Path(name) / "RLD records"
            argv = app.node_args("rld", str(folder), "127.0.0.1:9736",
                                 "node.example:9736, [::1]:1001  node.example:9736")
            self.assertEqual(argv, ["rld", "node", "--data", str(folder.resolve()),
                                    "--listen", "127.0.0.1:9736",
                                    "--seed", "node.example:9736", "--seed", "[::1]:1001"])
            self.assertNotIn("--mine-to", argv)
            mine = app.node_args("rld", name, "0.0.0.0:9736", "", ACCOUNT)
            self.assertEqual(mine[-2:], ["--mine-to", ACCOUNT])
            self.assertNotIn("--wallet", mine)
            self.assertNotIn("--password-stdin", mine)
        self.assertEqual(app.endpoint("0.0.0.0:9736", local=True), "127.0.0.1:9736")
        self.assertEqual(app.endpoint("[::]:9736", local=True), "[::1]:9736")

    def test_testnet_console_seeds_and_pruning_are_opt_in(self):
        with tempfile.TemporaryDirectory() as name:
            seed_file = Path(name) / "test network.json"
            args = app.node_args("rld", name, "0.0.0.0:9736", "", testnet=True,
                                 seed_files=[seed_file], prune=True)
            self.assertEqual(args[1:3], ["--testnet", "node"])
            self.assertEqual(args[-4:], ["--seed-file", str(seed_file.resolve()),
                                         "--prune-keep", str(app.KEEP)])
            self.assertNotIn("--mine-to", args)
            self.assertNotEqual(app.TESTNET_DATA, app.DEFAULT_DATA)

    def test_rehearsal_requires_the_nonmonetary_profile_and_matching_start(self):
        verifier = runpy.run_path(str(Path(__file__).resolve().parents[1] / "tools/verify_release.py"))
        expected = verifier["profile"](verifier["CANDIDATE"], START, 64)
        with patch.object(app, "run_json", return_value=expected) as call:
            self.assertEqual(app.candidate_profile("rld", START, CANDIDATE), expected)
            call.assert_called_once_with(["rld", "--mainnet-candidate", str(START), "network"])
            for change in [dict(candidate=1), dict(monetary=True), dict(testnet=True),
                           dict(domain="open-mainnet-2"), dict(start=START + 1),
                           dict(genesis_message=""), dict(window=32)]:
                call.return_value = expected | change
                with self.subTest(change=change), self.assertRaises(ValueError):
                    app.candidate_profile("rld", START, CANDIDATE)
            call.reset_mock()
            for start, network in [(START, app.TESTNET), (0, CANDIDATE), (START + 1, CANDIDATE),
                                   (START, verifier["profile"](verifier["MAINNET"], START, 64)["network"])]:
                with self.assertRaises(ValueError):
                    app.candidate_profile("rld", start, network)
            call.assert_not_called()

    def test_rehearsal_is_exclusive_and_carries_through_to_wallet_and_mining(self):
        pins = ["--mainnet-candidate", str(START)]
        for wrong in [pins, ["--network", CANDIDATE], [*pins, "--mainnet", "--network", CANDIDATE],
                      [*pins, "--testnet", "--network", CANDIDATE]]:
            result = subprocess.run([sys.executable, "-IB", app.__file__, *wrong], capture_output=True)
            self.assertEqual(result.returncode, 2)
        for kwargs in (dict(testnet=True), dict(mainnet=True)):
            with self.assertRaises(ValueError):
                app.network_flags(candidate=START, **kwargs)
        with tempfile.TemporaryDirectory() as tmp:
            cmd = app.node_args("rld", tmp, "127.0.0.1:9736", "", ACCOUNT, candidate=START)
            self.assertEqual(cmd[1:4], [*pins, "node"])
            self.assertEqual(cmd[-2:], ["--mine-to", ACCOUNT])
            with patch.object(app, "run_json", return_value={"address": ACCOUNT}) as run:
                for create in (True, False):
                    app.wallet_address("rld", Path(tmp) / "key", "secret", create, candidate=START)
                    self.assertEqual(run.call_args.args[0][1:4], [*pins, "wallet" if create else "address"])

    def test_invalid_arguments(self):
        for addr in ("", "-help", "a" * 63, "G" * 64, "0" * 64, None):
            with self.assertRaises(ValueError):
                app.address(addr)
        for seed in ("--data", "host:0", "host:65536", "http://host:8999",
                     "0.0.0.0:22", "host;echo:42", "bad name:123"):
            with self.subTest(seed=seed), self.assertRaises(ValueError):
                app.node_args("rld", "local", "127.0.0.1:9736", seed)
        with self.assertRaises(ValueError):
            app.node_args("rld", "", "127.0.0.1:9736", "")

    @patch.object(app.subprocess, "run")
    def test_only_stdin_carries_password_and_child_errors_stay_private(self, run):
        secret = "演练 p@ss"
        run.return_value = Mock(returncode=0, stdout=json.dumps({"address": ACCOUNT}).encode())
        result = app.wallet_address("rld", "existing.wallet", secret, False)
        self.assertEqual(result, ACCOUNT)
        self.assertEqual(run.call_args.args[0],
                         ["rld", "address", "--wallet", "existing.wallet", "--password-stdin"])
        self.assertEqual(run.call_args.kwargs["input"], (secret + "\n").encode())
        self.assertFalse(run.call_args.kwargs.get("shell"))
        self.assertIs(run.call_args.kwargs["stderr"], subprocess.DEVNULL)
        run.return_value = Mock(returncode=1, stderr=secret.encode(), stdout=secret.encode())
        with self.assertRaises(ValueError) as err:
            app.wallet_address("rld", "existing.wallet", secret, False)
        self.assertNotIn(secret, str(err.exception))
        for text in ("", "a\nb", "a\rb", "a\0", "中" * 1400):
            with self.assertRaises(ValueError):
                app.wallet_address("rld", "existing.wallet", text, False)
        self.assertEqual(run.call_count, 2)

    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as name:
            wallet = Path(name) / "existing"
            wallet.write_bytes(b"unchanged")
            with self.assertRaises(ValueError):
                app.wallet_address("rld", wallet, "local", True)
            self.assertEqual(wallet.read_bytes(), b"unchanged")

    def test_decimal_amounts_are_lossless(self):
        self.assertEqual(app.units("1"), "0." + "0" * 23 + "1 RLD")
        self.assertEqual(app.units(str(4096000000 * 10**24)), "4,096,000,000 RLD")
        self.assertEqual(app.units(str(4 * 10**23)), "0.4 RLD")
        self.assertEqual(app.units("0"), "0 RLD")
        for amount in (1, "01", "3.0", "-1"):
            with self.assertRaises(ValueError):
                app.units(amount)

    def test_stop_targets_only_the_live_child(self):
        live = Mock()
        live.poll.return_value = None
        live.wait.side_effect = [subprocess.TimeoutExpired("rld", 4), 0]
        app.stop_child(live)
        live.terminate.assert_called_once_with()
        live.kill.assert_called_once_with()
        exited = Mock()
        exited.poll.return_value = 0
        app.stop_child(exited)
        exited.terminate.assert_not_called()
        app.stop_child(None)


@unittest.skipUnless(app.binary().is_file(), "build rld to run CLI integration")
class NativeTests(unittest.TestCase):
    def test_mainnet_plan_does_not_open_storage_or_activate_mainnet(self):
        exe = str(app.binary())
        with tempfile.TemporaryDirectory() as folder:
            plan = subprocess.run([exe, "mainnet-plan", "--start", "1900000000"], cwd=folder,
                                  capture_output=True, timeout=20, check=True)
            row = json.loads(plan.stdout)
            self.assertTrue(row["plan_only"])
            self.assertFalse(row["monetary"])
            self.assertEqual(row["domain"], "open-mainnet-2")
            self.assertEqual(row["network"], row["genesis_parent"])
            self.assertEqual(row["genesis_allocation"], "0")
            default = subprocess.run([exe, "--mainnet", "network"], cwd=folder,
                                     capture_output=True, timeout=20)
            self.assertNotEqual(default.returncode, 0)
            self.assertEqual(list(Path(folder).iterdir()), [])

    def test_profiles_are_bound_to_network_and_ledger(self):
        exe = str(app.binary())
        research = app.run_json([exe, "network"])
        public = app.run_json([exe, "--testnet", "network"])
        candidate = app.run_json([exe, "--mainnet-candidate", "1900000000", "network"])
        self.assertEqual(public["network"], app.TESTNET)
        self.assertEqual(research["network"], app.RESEARCH)
        self.assertTrue(candidate["candidate"])
        self.assertEqual(app.candidate_profile(exe, START, CANDIDATE), candidate)
        self.assertEqual(len({r["network"] for r in [public, research, candidate]}), 3)
        for net in (research, public, candidate):
            self.assertFalse(net["monetary"])
            self.assertEqual(net["issuance_cap_atoms"], str(4_096_000_000 * 10**24))
            self.assertEqual(net["genesis_allocation"], "0")
        for flags in (["--testnet", "--devnet", "local"], ["--testnet", "--start", "1"],
                      ["--testnet", "--mainnet-candidate", "1900000000"]):
            with self.assertRaises(ValueError):
                app.run_json([exe, *flags, "network"])

    def test_stopped_pruned_database_reports_scope_and_rejects_other_profiles(self):
        with tempfile.TemporaryDirectory() as name:
            exe = str(app.binary())
            args = [exe, "--devnet", "trim", "--start", "100"]
            subprocess.run([*args, "mine", "--to", ACCOUNT, "--data", name, "--blocks", "36"],
                           stdout=subprocess.DEVNULL, check=True, timeout=60)
            before = app.run_json([*args, "audit", "--data", name])
            pruned = app.run_json([*args, "prune", "--data", name, "--keep", "32"])
            self.assertEqual(pruned["pruned_through"], 4)
            self.assertEqual(pruned["removed_bodies"], 4)
            after = app.run_json([*args, "inspect", "--data", name])
            self.assertEqual(before["state_root"], after["state_root"])
            self.assertEqual(before["tip"], after["tip"])
            with self.assertRaises(ValueError):
                app.run_json([exe, "--testnet", "inspect", "--data", name])
            with self.assertRaises(ValueError):
                app.run_json([*args, "audit", "--data", name])

    def test_real_encrypted_wallet_round_trip(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "wallet.rld"
            password = "local-test-密码"
            a = app.wallet_address(app.binary(), path, password, True)
            self.assertEqual(a, app.wallet_address(app.binary(), path, password, False))
            with self.assertRaises(ValueError):
                app.wallet_address(app.binary(), path, "different", False)

    def test_real_node_status_shutdown_and_audit(self):
        with tempfile.TemporaryDirectory() as name:
            exe = str(app.binary())
            # Port zero delegates allocation to the OS for this test only.
            cmd = [exe, "node", "--listen", "127.0.0.1:0", "--data", name]
            child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL)
            try:
                events = queue.Queue()
                thread = threading.Thread(target=lambda: events.put(child.stdout.readline()), daemon=True)
                thread.start()
                event = json.loads(events.get(timeout=30))
                self.assertFalse(event["mining"])
                self.assertFalse(event["monetary"])
                endpoint = app.endpoint(event["listen"], local=True)
                online = app.run_json([exe, "status", "--peer", endpoint, "--address", ACCOUNT])
                self.assertEqual(online["network"], event["network"])
                self.assertEqual(online["address"], ACCOUNT)
                self.assertEqual(app.units(online["balance"]), "0 RLD")
            finally:
                app.stop_child(child)
                child.stdout.close()
            offline = app.run_json([exe, "audit", "--data", name, "--address", ACCOUNT])
            self.assertEqual(online["tip"], offline["tip"])
            self.assertEqual(online["balance"], offline["balance"])


if __name__ == "__main__":
    unittest.main()
