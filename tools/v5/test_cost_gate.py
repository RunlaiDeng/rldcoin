"""Synthetic accounting and rejection tests only. These rows are never observations."""
import argparse
from decimal import Decimal
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import cost_gate as gate

vm = gate.vm
RATE = Decimal("0.036")


def duration(cpu):
    return dict(cpu_ns=cpu, children_cpu_ns=cpu - 1, wall_ns=cpu * 2)


def examples():
    records = []
    for count in (1, 4):
        for i in range(3):
            witness = f"{100 * count + i:064x}"
            workload = dict(stage="prove", validators=count, inventory_keys=131072 * count,
                            profile=dict(backend=gate.meter.BACKEND), timeout=20,
                            currency="d" * 64, domain="e" * 64, segment_po2=18,
                            source_digest="a" * 64, witness_sha256=witness)
            pair = dict(iteration=i, validators=count, preparation=duration(10), workload=workload)
            for arm, cpu in [("baseline", 90), ("candidate", 30)]:
                row = dict(status="ADMISSION_VERIFIED", network="research", exit_code=0,
                           elapsed_seconds=1, timeout_seconds=20, receipt_sha256="c" * 64,
                           receipt_bytes=123, source_digest="a" * 64, admission_sha256=witness,
                           currency="d" * 64, domain="e" * 64, segment_po2=18,
                           proof_stats=dict(segments=2, user_cycles=80, total_cycles=100))
                pair[arm] = dict(status=row["status"], proof=row, inclusive=duration(cpu),
                                 independent_assembly=dict(receipt_sha256="c" * 64, **duration(3)))
            records.append(pair)
    return records


class MeasurementTests(unittest.TestCase):
    def test_includes_preparation_without_double_charging_assembly(self):
        pairs = examples()
        totals = gate.summary(pairs, 3, RATE)
        for total in totals.values():
            self.assertEqual(set(total), {"baseline", "candidate", "reduction_percent"})
            self.assertEqual(total["baseline"]["cpu_ns"], 300)
            self.assertEqual(total["candidate"]["cpu_ns"], 120)
            self.assertEqual(total["candidate"]["wall_ns"], 240)
            self.assertEqual(Decimal(total["reduction_percent"]), 60)
        pairs[0]["preparation"] = duration(11)
        self.assertEqual(Decimal(gate.summary(pairs, 3, RATE)["1"]["reduction_percent"]),
                         Decimal(18000) / 301)
        self.assertEqual(Decimal(gate.cost(gate.HOUR_NS, RATE)), RATE)

    @staticmethod
    def complete(pairs, same_build=False, modes=False):
        report = dict(schema=gate.SCHEMA, status="INCOMPLETE", comparison=None, pairs=pairs,
                      prover_sha256=dict(baseline="a"*64, candidate=("a" if same_build else "b")*64))
        args = argparse.Namespace(repeat=3, usd_per_cpu_hour=RATE, v5_admission_order=modes)
        return gate.finish(report, args)

    def test_cost_improvement_tie_and_regression_are_all_measurements(self):
        for cpu, reduction in ((30, 60), (90, 0), (125, -35)):
            with self.subTest(cpu=cpu):
                pairs = examples()
                for pair in pairs:
                    pair["candidate"]["inclusive"] = duration(cpu)
                result = self.complete(pairs)
                self.assertEqual(result["schema"], "RLD-COLD-ADMISSION-2")
                self.assertEqual(result["status"], "MEASURED")
                self.assertEqual(set(result["comparison"]), {"1", "4"})
                for row in result["comparison"].values():
                    self.assertEqual(Decimal(row["reduction_percent"]), reduction)

    def test_self_comparison_is_only_a_control(self):
        result = self.complete(examples(), same_build=True)
        self.assertEqual(result["status"], "IDENTICAL_BUILD_CONTROL")
        self.assertIsNone(result["comparison"])

    def test_no_data_on_incomplete_or_interrupted_run(self):
        pairs = examples()
        for rows, repeat in [(pairs[:3], 3), (pairs[:-1], 3), (pairs, 2)]:
            self.assertIsNone(gate.summary(rows, repeat, RATE))
        self.assertEqual(self.complete(pairs[:3])["status"], "INCOMPLETE")
        for status in ("TIMEOUT", "FAILED", "TEMP_LIMIT", "RSS_LIMIT"):
            pairs[-1]["candidate"]["status"] = status
            result = self.complete(pairs)
            self.assertEqual(result["status"], "INCOMPLETE")
            self.assertIsNone(result["comparison"])

    def test_execution_replay_cache_bad_context_and_late_results_rejected(self):
        for change in [dict(status="ADMISSION_EXECUTED_ONLY"), dict(proof_generated=False),
                       dict(full_replay=True), dict(backend=vm.FULL_REPLAY_BACKEND),
                       dict(reused=True), dict(cache_hit=True), dict(currency="f" * 64),
                       dict(domain="f" * 64), dict(admission_sha256="f" * 64),
                       dict(segment_po2=19), dict(source_digest="f" * 64),
                       dict(proof_stats=dict(segments=1, user_cycles=0, total_cycles=3)),
                       dict(elapsed_seconds=20.1), dict(receipt_sha256="f" * 64)]:
            pairs = examples()
            pairs[-1]["candidate"]["proof"].update(change)
            with self.subTest(change=change), self.assertRaises(vm.Failure):
                gate.summary(pairs, 3, RATE)

    def test_assembly_inventory_and_cpu_required(self):
        for field, value in [("independent_assembly", None), ("inclusive", duration(0)),
                             ("inclusive", duration(1.1))]:
            pairs = examples()
            pairs[0]["baseline"][field] = value
            with self.assertRaises(vm.Failure):
                gate.summary(pairs, 3, RATE)
        pairs = examples()
        pairs[0]["workload"]["inventory_keys"] -= 1
        with self.assertRaises(vm.Failure):
            gate.summary(pairs, 3, RATE)
        pairs = examples()
        pairs[1] = dict(pairs[0], iteration=1)
        with self.assertRaises(vm.Failure):
            gate.summary(pairs, 3, RATE)

    def test_same_machine_and_files_required(self):
        pairs = examples()
        pairs[-1]["workload"]["profile"]["native_image"] = "e" * 64
        with self.assertRaises(vm.Failure):
            gate.summary(pairs, 3, RATE)
        pin = json.loads(vm.PROFILE.read_bytes())
        with tempfile.TemporaryDirectory() as tmp, patch.object(gate.meter, "machine", return_value={"cores": 4}):
            binary = Path(tmp) / "binary"
            binary.write_bytes(b"first")
            files = {binary: gate.meter.sha(binary)}
            gate.machine_checks(files, {"cores": 4}, pin)
            with self.assertRaises(vm.Failure):
                gate.machine_checks(files, {"cores": 2}, pin)
            with self.assertRaises(vm.Failure):
                gate.machine_checks(files, {"cores": 4}, dict(pin, source_digest="a" * 64))
            binary.write_bytes(b"second")
            with self.assertRaises(vm.Failure):
                gate.machine_checks(files, {"cores": 4}, pin)

    def test_cached_native_response_rejected_before_assembly(self):
        with tempfile.TemporaryDirectory() as tmp:
            directory = Path(tmp)
            lab = gate.TimedLab(directory, directory)
            receipt = directory / "receipt.cbor"
            vm.save(directory / "result", dict(unconditional_verified=True, output=str(receipt),
                    image=lab.pin["proof_profile"]["native_image"], receipt_bytes=12,
                    segments=1, total_cycles=3, user_cycles=1, reserved_cycles=1, paging_cycles=1,
                    cache_hit=True))
            with self.assertRaisesRegex(vm.Failure, "native proof command"):
                lab.assemble({}, receipt, directory / "genesis.json")

    def test_invalid_or_missing_tariff(self):
        self.assertEqual(gate.price("0.036"), RATE)
        for value in ("", "0", "-0.01", "NaN", "Infinity"):
            with self.assertRaises(argparse.ArgumentTypeError):
                gate.price(value)

    def test_v5_flag_is_explicit_and_requires_same_executable(self):
        with tempfile.TemporaryDirectory() as tmp, patch.dict(os.environ, {gate.ORDER_ENV: "packed"}):
            folder = Path(tmp)
            baseline, other = folder / "rld-prover", folder / "second"
            for path in (baseline, other):
                path.write_bytes(b"same content but separate files")
            argv = ["--bin-dir", tmp, "--usd-per-cpu-hour", "1",
                    "--threads", "4", "--segment-po2", "19"]
            with patch.object(gate, "benchmark", side_effect=lambda a: a):
                args = gate.main(argv + ["--candidate-prover", str(other)])
                self.assertFalse(args.v5_admission_order)
                self.assertEqual(gate.select_provers(args)["candidate"], other.resolve())
                args = gate.main(argv + ["--v5-admission-order"])
            self.assertEqual(gate.select_provers(args), dict.fromkeys(gate.ARMS, baseline))
            args.candidate_prover = baseline
            self.assertEqual(gate.select_provers(args), dict.fromkeys(gate.ARMS, baseline))
            args.candidate_prover = other
            with self.assertRaises(vm.Failure):
                gate.select_provers(args)

    def test_exact_capability_response_and_clean_env(self):
        expected = b'{"modes":["reference","packed"],"profile":"RLD-V5-SUCCINCT-ADMISSION-1"}'
        with patch.dict(os.environ, {gate.ORDER_ENV: "packed"}), patch.object(subprocess, "run") as run:
            run.return_value = subprocess.CompletedProcess([], 0, expected + b"\n")
            self.assertEqual(gate.check_modes("binary", None), json.loads(expected))
            self.assertEqual(run.call_args.args[0], ["binary", "admission-modes"])
            self.assertNotIn(gate.ORDER_ENV, run.call_args.kwargs["env"])
            for raw in [expected.replace(b"V5", b"V4"), expected.replace(b"packed", b"reference"),
                        expected[:-1] + b',"other":0}', b'{"modes":[],' + expected[1:],
                        expected + expected, b"{}"]:
                run.return_value = subprocess.CompletedProcess([], 0, raw)
                with self.assertRaises((vm.Failure, ValueError)):
                    gate.check_modes("binary", None)
            run.return_value = subprocess.CompletedProcess([], 1, expected)
            with self.assertRaises(vm.Failure):
                gate.check_modes("binary", None)

    def test_each_arm_passes_requested_order_in_isolation(self):
        observed = []

        def stop(lab, _args, _workload):
            observed.append(lab.env.get(gate.ORDER_ENV))
            raise subprocess.TimeoutExpired("proof", 1)

        with (tempfile.TemporaryDirectory() as tmp,
              patch.dict(os.environ, {gate.ORDER_ENV: "not-an-option"}),
              patch.object(gate.meter, "stage", return_value={}),
              patch.object(gate.meter, "trial", side_effect=stop)):
            args = argparse.Namespace(bin_dir=Path(tmp), v5_admission_order=True)
            for enabled, arm in [(True, "candidate"), (True, "baseline"), (False, "candidate")]:
                args.v5_admission_order = enabled
                result = gate.attempt(args, Path(tmp) / "prover", Path(tmp) / "source",
                                      {}, {"stage": "prove"}, arm)
                self.assertEqual(result["status"], "TIMEOUT")
            self.assertEqual(os.environ[gate.ORDER_ENV], "not-an-option")
        self.assertEqual(observed, ["packed", "reference", None])

    def test_v5_requires_both_modes_and_same_real_proof_checks(self):
        pairs = examples()
        for pair in pairs:
            pair["baseline"]["admission_order"] = "reference"
            pair["candidate"]["admission_order"] = "packed"
        result = self.complete(pairs, same_build=True, modes=True)
        self.assertEqual(result["status"], "MEASURED")
        self.assertEqual(Decimal(result["comparison"]["1"]["reduction_percent"]), 60)
        pairs[0]["candidate"]["admission_order"] = "reference"
        with self.assertRaises(vm.Failure):
            gate.summary(pairs, 3, RATE, v5_admission_order=True)
        pairs[0]["candidate"]["admission_order"] = "packed"
        pairs[0]["baseline"]["independent_assembly"] = None
        with self.assertRaises(vm.Failure):
            gate.summary(pairs, 3, RATE, v5_admission_order=True)


if __name__ == "__main__":
    unittest.main()
