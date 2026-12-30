"""Regression checks with static bytes, local HTTP and idle Python subprocesses.

These tests never launch rld or perform mining.
"""
import hashlib
from http.client import HTTPConnection
import os
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

import cpu_trial as cpu


class TrialTests(unittest.TestCase):
    def test_encoder_only_permits_the_fixture_types(self):
        self.assertEqual(cpu.field([1, 'test']), b'\x82\x01\x64test')
        for value in [True, -1, 24, 1.1, b'bad id', [0] * 24, 'x' * 24, {}]:
            with self.subTest(value=value), self.assertRaises(ValueError):
                cpu.field(value)

    def test_work_tuple_default_weight_and_fixed_encoding(self):
        page = cpu.page(b'\x80', b'\x80', *(bytes([i])*32 for i in range(1, 7)))
        self.assertTrue(page.startswith(b'\x85\x80\x80'))
        self.assertTrue(page.endswith(b'\x85\x00\x00\x00\x01\x58\x20' + bytes(32)))
        self.assertEqual(hashlib.sha256(page).hexdigest(),
                         '72c36e398061cc1ae5a75e52ea272450e2472ffc2370b1123a20b20ace2d6ddb')

    def test_loopback_supplies_only_work_and_rejects_submissions(self):
        with cpu.server_for(b'test fixture') as server:
            self.assertEqual(server.server_address[0], '127.0.0.1')
            worker = threading.Thread(target=server.serve_forever, daemon=True)
            worker.start()
            try:
                for method, path, status in [('GET', '/v1/status', 404),
                                             ('GET', '/v1/work', 200),
                                             ('POST', '/v1/submit', 409)]:
                    client = HTTPConnection(*server.server_address, timeout=3)
                    try:
                        client.request(method, path)
                        response = client.getresponse()
                        self.assertEqual(response.status, status)
                        data = response.read()
                        if status == 200:
                            self.assertEqual(data, b'test fixture')
                        else:
                            self.assertNotIn(b'queued', data)
                    finally:
                        client.close()
                self.assertTrue(server.requested.is_set())
                self.assertTrue(server.refused.is_set())
            finally:
                server.shutdown()
                worker.join(timeout=3)

    def test_out_of_range_duration_is_rejected_before_cli_lookup(self):
        for seconds in [2, 31, 3.5, True]:
            with self.subTest(seconds=seconds), self.assertRaisesRegex(RuntimeError, '30'):
                cpu.trial(None, seconds)

    def test_ci_is_refused_before_cli_lookup(self):
        for key in ['CI', 'GITHUB_ACTIONS']:
            with patch.dict(os.environ, {key: 'true'}, clear=True):
                with self.assertRaisesRegex(RuntimeError, 'manual'):
                    cpu.trial(None, 4)

    def idle(self, line):
        # This child waits for EOF. The rate line is a parser fixture only.
        program = ("import sys\n"
                   "value = sys.stdin.buffer.readline()\n"
                   "if value != b'fixture\\n': raise SystemExit(1)\n"
                   "if sys.stdin.buffer.read(): raise SystemExit(1)\n"
                   f"print({line!r}, file=sys.stderr)\n")
        with tempfile.TemporaryDirectory() as directory:
            return cpu.measure([sys.executable, '-I', '-c', program], directory, b'fixture',
                               0.2, os.environ.copy())

    def test_stops_on_eof_and_preserves_exact_rate_string(self):
        rates, _stop = self.idle('Work rate: 7.50 attempts/s')
        self.assertEqual(rates, ['7.50'])

    def test_no_invented_rate_or_credited_result(self):
        for line in ['rate 9', 'Work rate: 0.00 attempts/s', 'Waiting for scheduled issuance.']:
            with self.subTest(line=line), self.assertRaisesRegex(RuntimeError, 'positive'):
                self.idle(line)

    def test_password_echo_is_rejected(self):
        with self.assertRaisesRegex(RuntimeError, 'unexpected worker'):
            self.idle('fixture')


if __name__ == '__main__':
    unittest.main()
