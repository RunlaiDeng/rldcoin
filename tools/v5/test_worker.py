import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest

import worker

CONFIG = dict(slots=2, controller_slots=1, threads=2, segment_po2=19,
              address_mib=4096, free_mib=512, binary_sha256="a"*64)


class WorkerTests(unittest.TestCase):
    def test_limits(self):
        worker.limits(CONFIG)
        for change in [dict(slots=0), dict(controller_slots=2), dict(threads=True),
                       dict(segment_po2=21), dict(binary_sha256="ff"), dict(backend="alternate"),
                       dict(address_mib=0), dict(free_mib=0)]:
            with self.assertRaises(ValueError):
                worker.limits(dict(CONFIG, **change))

    def test_shared_capacity_and_controller_reservation(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            worker.private(home)
            general, fd = worker.try_slot(home, CONFIG, "native")
            self.addCleanup(os.close, fd)
            self.assertIsNone(worker.try_slot(home, CONFIG, "native"))
            reserved, reserved_fd = worker.try_slot(home, CONFIG, "controller")
            self.assertNotEqual(general, reserved)
            self.assertIsNone(worker.try_slot(home, CONFIG, "controller"))
            os.close(reserved_fd)
            self.assertIsNone(worker.try_slot(home, CONFIG, "native"))
            _, recovered = worker.try_slot(home, CONFIG, "controller")
            os.close(recovered)

    def test_mismatched_binary_never_runs(self):
        with self.assertRaisesRegex(ValueError, "binary changed"):
            worker.binding(Path(__file__), CONFIG, {})

    @unittest.skipUnless(os.getenv("RLD_V4_TEST_BIN_DIR"), "set RLD_V4_TEST_BIN_DIR for real worker smoke")
    def test_pinned_worker_with_node(self):
        binaries = Path(os.environ["RLD_V4_TEST_BIN_DIR"]).resolve()
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            env = dict(PATH=os.defpath, RLD_V5_WORKER_HOME=folder)
            exe = root / "rld-prover"
            shutil.copy2(binaries / "rld-prover", exe)
            with exe.open("rb") as stream:
                config = dict(CONFIG, binary_sha256=hashlib.file_digest(stream, "sha256").hexdigest())
            (root / "worker.json").write_text(json.dumps(config))
            program = Path(worker.__file__).resolve()
            actual = subprocess.check_output([binaries / "rld", "profile", "--prover", program],
                                             env=env, timeout=30)
            pin = json.loads(worker.PIN.read_bytes())
            self.assertEqual(json.loads(actual), {k: pin[k] for k in ("source_digest", "proof_profile")})
            witness, output = root / "invalid", root / "out"
            witness.write_bytes(b"not a canonical witness")
            for kind in ("native", "controller"):
                result = subprocess.run([program, kind, "--input", witness, "--output", output],
                                        env=env, capture_output=True, timeout=30)
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn(b"Worker refused", result.stderr)
                self.assertFalse(output.exists())
                self.assertTrue((root / ("slot-1" if kind == "native" else "slot-0")).is_dir())


if __name__ == "__main__":
    unittest.main()
