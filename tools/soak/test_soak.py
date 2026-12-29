"""Offline tests. No live nodes, wallets or CLI binaries required."""
from contextlib import closing
import json
from pathlib import Path
from subprocess import CompletedProcess
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import Mock, patch

import soak


A, B, C = ("a" * 64, "b" * 64, "c" * 64)
PORTS = {A: 4001, B: 4002, C: 4003}
PLAN = dict(currency="1" * 64, source_digest="2" * 64, protocol="RLD-PAYMENT-CTRL-2",
            network="research", ports=PORTS)
STEP = 60000


def status(port, height=2, **extra):
    domain = {4001: A, 4002: B, 4003: C}[port]
    row = dict(domain=domain, currency=PLAN["currency"], protocol=PLAN["protocol"],
               height=height, checkpoint=f"{height + 4:064x}", journal_head="9" * 64,
               queued=4, unresolved_controllers=7, latest_execution_receipt=height or None,
               last_error=None, last_contact_error=None, state_index_error=None,
               executable_source_digest=PLAN["source_digest"],
               runtime_security_qualified=False, physical_stellar_route_qualified=False)
    for store in ("mint_correspondence_storage", "mint_storage", "utxo_storage",
                  "controller_storage", "service_storage", "definition_storage",
                  "permanent_storage", "applied_storage", "receipt_storage", "native_history"):
        row[store] = dict(accounted_bytes=20, accounted_files=2, cache_bytes=8, cache_objects=1,
                          byte_limit=40, file_limit=20, cache_byte_limit=32, cache_object_limit=5)
    row["native_history"].update(format="RLD-VERIFIED-HISTORY-INDEX-8", records=height)
    return json.dumps({**row, **extra}).encode()


class SoakTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "trial #1.sqlite"
        self.start = self.utc = 1_800_000_000_000
        self.mono = 1000
        timer = patch.object(soak, "clock", lambda: (self.utc, self.mono))
        timer.start()
        self.addCleanup(timer.stop)
        soak.initialize(self.path, PLAN)

    def advance(self, millis=STEP):
        self.utc += millis
        self.mono += millis

    def take(self, session="one", get=status):
        with closing(soak.open_db(self.path, "rw")) as conn:
            start, plan = soak.trial(conn)
            return soak.sample_round(conn, start, plan, session, get)

    def test_research_descriptor_and_three_pinned_domains(self):
        prof = dict(source_digest=PLAN["source_digest"], proof_profile={"native_image": A})
        info = dict(currency=PLAN["currency"], cap_RLD="4096000000", initial_allocation_RLD="0",
                    proof=prof["proof_profile"], network="research")
        domains = [f"{key}={port}" for key, port in PORTS.items()]

        def make(output, pins=domains):
            fake = [CompletedProcess([], 0, stdout=json.dumps(x).encode()) for x in (prof, output)]
            with patch("subprocess.run", side_effect=fake) as cli:
                result = soak.make_plan(self.path, self.path, PLAN["currency"], pins)
                self.assertEqual(cli.call_args_list[0].args[0][1:], ["profile"])
                self.assertEqual(cli.call_args_list[1].args[0][1:4], ["currency", "inspect", "--input"])
                return result

        self.assertEqual(make(info), PLAN)
        for key, wrong in (("network", "monetary"), ("currency", A), ("proof", {}),
                           ("initial_allocation_RLD", "1"), ("cap_RLD", "1"), ("cap_RLD", "21000000")):
            with self.assertRaises(ValueError):
                make({**info, key: wrong})
        for pins in (domains[:2], domains[:2] + [domains[1]], domains + [domains[0]],
                     domains[:2] + [f"{C}=4001"], domains[:2] + [f"{C}=65536"]):
            with self.assertRaises(ValueError):
                make(info, pins)
        with self.assertRaises(FileExistsError):
            soak.initialize(self.path, PLAN)

    def test_read_only_loopback_request_and_bounded_body(self):
        with patch("http.client.HTTPConnection") as client:
            conn = client.return_value
            res = conn.getresponse.return_value
            res.getheader.return_value = None
            res.status = 302
            with self.assertRaisesRegex(ValueError, "http_302"):
                soak.read_local(4001)
            client.assert_called_once_with("127.0.0.1", 4001, timeout=5)
            conn.request.assert_called_once_with("GET", "/v1/status", headers={"Connection": "close"})
            conn.close.assert_called_once()
            res.read.assert_not_called()
            res.status = 200
            res.getheader.side_effect = [None, "65537", None, "12"]
            with self.assertRaisesRegex(ValueError, "body_size"):
                soak.read_local(4001)
            res.read.return_value = b"{}"
            with self.assertRaisesRegex(ValueError, "truncated"):
                soak.read_local(4001)

    def test_status_schema_and_research_pins(self):
        self.assertIsNone(soak.status(status(4001, 0), PLAN, A)["latest_execution_receipt"])
        for key, wrong in (("currency", A), ("protocol", "old"), ("domain", B),
                           ("executable_source_digest", "3" * 64), ("checkpoint", "0" * 64),
                           ("runtime_security_qualified", True), ("journal_head", None),
                           ("latest_execution_receipt", 3), ("queued", True),
                           ("unresolved_controllers", -1), ("height", 2**64),
                           ("utxo_storage", "unknown"), ("last_contact_error", [])):
            with self.assertRaises(ValueError, msg=key):
                soak.status(status(4001, **{key: wrong}), PLAN, A)
        for body in (b'{"domain":1,"domain":2}', b'{"count":NaN}', b'{"count":1.2}',
                     b" " * 65537):
            with self.assertRaises(ValueError):
                soak.status(body, PLAN, A)

    def test_adjacent_rates_gaps_resources_and_no_qualification(self):
        self.take()
        self.advance()
        self.take(get=lambda p: status(p, 8, queued=5, latest_execution_receipt=6,
                                      last_error="private path", state_index_error="private",
                                      mint_storage={"observation_available": False,
                                                    "error": "private"}))
        self.advance(STEP * 3)
        self.take(get=lambda p: status(p, 27))
        self.advance()
        self.take("restart", lambda p: status(p, 33))
        self.advance(STEP * 3)
        with patch("http.client.HTTPConnection", side_effect=AssertionError):
            result = soak.report(self.path)
        self.assertEqual(result["collector_sessions"], 2)
        self.assertEqual(result["missing_slots"], 4)
        self.assertEqual(result["missing_slot_ranges_inclusive"], [(2, 3), (6, 7)])
        self.assertEqual(result["three_valid_statuses_in_slot"], 4)
        a = result["domains"][A]
        self.assertEqual(a["height_per_second"], 0.1)
        self.assertEqual(a["adjacent_pairs"], 1)
        self.assertEqual(a["longest_without_valid_status_slots"], 2)
        self.assertEqual(a["queued"]["p95"], 5)
        self.assertEqual(a["unresolved_controllers_peak"], 7)
        self.assertEqual(a["receipt_sequence_gap_peak"], 2)
        self.assertEqual(a["stores"]["mint_storage"]["unavailable"], 1)
        self.assertEqual(a["stores"]["utxo_storage"]["peak_limit_fraction"]["accounted_bytes"], .5)
        self.assertEqual(a["warnings"], {"last_error": 1, "state_index_error": 1})
        self.assertNotIn(b"private", self.path.read_bytes())
        self.assertFalse(result["b08_qualified"])
        self.assertFalse(result["independent_verification"])
        self.assertIsNone(result["payment_tps"])
        self.assertIsNone(result["payment_latency_ms"])

    def test_failed_round_never_retried_or_counted_as_continuous(self):
        self.take()
        self.advance()
        self.take(get=Mock(side_effect=[TimeoutError(), b"{", status(4002)]))
        self.take("restart", Mock(side_effect=AssertionError))
        self.advance()
        self.take()
        result = soak.report(self.path)
        self.assertEqual(result["three_valid_statuses_in_slot"], 2)
        for key, reason in zip(PORTS, ("timeout", "malformed", "wrong_domain")):
            a = result["domains"][key]
            self.assertEqual(a["failures"], {reason: 1})
            self.assertIsNone(a["height_per_second"])
            self.assertEqual(a["longest_without_valid_status_slots"], 1)

    def test_interruption_and_checkpoint_discontinuity_after_resume(self):
        with self.assertRaises(KeyboardInterrupt):
            self.take(get=Mock(side_effect=[status(4001, 10), KeyboardInterrupt()]))
        self.advance()
        self.take("two", lambda p: status(p, 4))
        self.advance()
        self.take("two", lambda p: status(p, 4, checkpoint=C))
        result = soak.report(self.path)["domains"]
        self.assertEqual(result[B]["failures"], {"interrupted_or_pending": 1})
        self.assertEqual(result[A]["warnings"],
                         {"height_regression": 1, "checkpoint_changed_at_same_height": 1})
        self.assertEqual(result[A]["adjacent_pairs"], 0)

    def test_clock_and_restart(self):
        self.take()
        self.utc += STEP
        with self.assertRaises(ValueError):
            self.take()
        self.utc = self.start - 1
        with self.assertRaises(ValueError):
            self.take("restart")
        result = soak.report(self.path)
        self.assertEqual(result["clock_events"],
                         {"utc_rewind": 1, "clock_drift": 1, "report_clock_behind": 1})
        self.assertEqual(result["reserved_slots"], 1)
        self.utc = self.start + STEP
        self.take("restart")
        self.assertIsNone(soak.report(self.path)["domains"][A]["height_per_second"])

    def test_late_reply_and_clock_jump_within_poll(self):
        def late(port):
            self.advance(STEP)
            return status(port)

        def shifted(port):
            self.utc += 5000
            return status(port)

        self.take(get=late)
        with self.assertRaises(ValueError):
            self.take(get=shifted)
        result = soak.report(self.path)
        self.assertEqual(result["domains"][A]["failures"], {"late_reply": 1, "clock_drift": 1})
        self.assertEqual(result["domains"][B]["failures"], {"missed_slot": 1, "interrupted_or_pending": 1})
        self.assertEqual(result["clock_events"], {"clock_drift": 1})

    def test_restart_compares_last_response_time_even_within_slot(self):
        def slow(port):
            self.advance(250)
            return status(port)

        self.take(get=slow)
        self.utc -= 500
        with self.assertRaises(ValueError):
            self.take("restart")
        result = soak.report(self.path)
        self.assertEqual(result["clock_events"]["utc_rewind"], 1)
        self.assertEqual(result["domains"][A]["status_poll_ms"]["p50"], 250)

    def test_once_resumes_bound_database_without_inspecting_again(self):
        with patch("http.client.HTTPConnection") as client, patch("subprocess.run") as sub:
            response = client.return_value.getresponse.return_value
            response.status = 200
            response.getheader.return_value = None
            response.read.side_effect = [status(port) for port in PORTS.values()]
            soak.run(self.path, True)
            soak.run(self.path, True)
            self.assertEqual(client.call_count, 3)
            sub.assert_not_called()
        result = soak.report(self.path)
        self.assertEqual(result["three_valid_statuses_in_slot"], 1)
        self.assertEqual(result["reserved_slots"], 1)

    def test_full_calendar_window_with_no_samples(self):
        self.advance(STEP * 43200)
        self.assertIsNone(self.take(get=Mock(side_effect=AssertionError)))
        result = soak.report(self.path)
        self.assertEqual(result["missing_slots"], 43200)
        self.assertIsNone(result["domains"][B]["queued_peak"])
        self.assertIsNone(result["domains"][B]["status_poll_ms"]["p99"])
        self.assertFalse(result["b08_qualified"])


if __name__ == "__main__":
    unittest.main()
