"""Scheduling tests with mocked hardware discovery, never GPU performance evidence."""
import hashlib
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from device import probe, reserve
from schedule import claim, private


class DeviceTests(unittest.TestCase):
    def setUp(self):
        holder = TemporaryDirectory()
        self.addCleanup(holder.cleanup)
        folder = Path(holder.name)
        self.engine = folder / "test-only"
        self.engine.write_bytes(b"not a prover")
        self.engine.chmod(0o700)
        self.uuid = "GPU-00002030-98ab-4567-0000-eeee00112233"
        self.pin = hashlib.sha256(self.engine.read_bytes()).hexdigest()
        self.args = SimpleNamespace(cuda_device=self.uuid, cuda_engine_sha256=self.pin,
                                    min_free_vram_mib=8192, workers=1, engine=self.engine,
                                    receipts=folder)
        mocked = patch("device.subprocess.run", return_value=SimpleNamespace(
            stdout=f"{self.uuid}, 12288\n", returncode=0))
        self.smi = mocked.start()
        self.addCleanup(mocked.stop)
        environ = patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": self.uuid})
        environ.start()
        self.addCleanup(environ.stop)

    def test_exclusive_device_and_release(self):
        with reserve(self.args, claim, private) as (environment, fds):
            self.assertEqual(environment, {"CUDA_VISIBLE_DEVICES": self.uuid})
            self.assertEqual(len(fds), 1)
            with self.assertRaises(ValueError), reserve(self.args, claim, private):
                pass
        with reserve(self.args, claim, private):
            pass

    def test_operator_and_memory_limits(self):
        for device, pin, floor in (("0", self.pin, 1), (self.uuid, "0"*64, 1),
                                   (self.uuid, self.pin, 16384), (self.uuid, self.pin, 0)):
            with self.assertRaises(ValueError):
                probe(device, self.engine, pin, floor)
        with patch.dict(os.environ, {"CUDA_VISIBLE_DEVICES": ""}), self.assertRaises(ValueError):
            probe(self.uuid, self.engine, self.pin, 1)

    def test_no_implicit_cpu_or_device_fallback(self):
        self.smi.return_value.returncode = 1
        with self.assertRaises(ValueError), reserve(self.args, claim, private):
            pass
        self.args.cuda_device = None
        with self.assertRaises(ValueError), reserve(self.args, claim, private):
            pass
        self.args.cuda_engine_sha256 = None
        with reserve(self.args, claim, private) as result:
            self.assertEqual(result, ({}, ()))
