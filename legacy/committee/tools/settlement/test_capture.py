import contextlib
import http.server
import io
import os
import ssl
import json
import threading
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

import capture


def key(n):
    return f"{n:064x}"


def encoded(value):
    return json.dumps(value).encode()


def sample():
    return {
        "currency": key(1), "domain": key(2), "genesis": key(3),
        "parties": [key(4), key(5), key(6)], "operations": [key(7), key(8), key(9)],
        "outputs": [key(10), key(11), key(12)], "payments": ["60", "20"],
        "fees": ["1", "1", "1"],
    }


def status(port):
    return {
        "currency": key(1), "domain": key(2), "height": 3, "checkpoint": key(13),
        "protocol": "RLD-PAYMENT-CTRL-5",
        "executable_source_digest": json.loads(capture.PROFILE.read_bytes())["source_digest"],
        "journal_head": key(port), "latest_execution_receipt": 3,
    }


class Capture(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "new"
        self.ports = (9001, 9002)

    def run_case(self, get, plan=None):
        capture.collect(encoded(plan or sample()), self.ports, self.path, get)

    def test_v5_amounts_and_one_atom_margins(self):
        plan = dict(sample(), payments=[str(6 * 10**23), str(4 * 10**23)])
        self.assertEqual(capture.REWARD, 10**24)
        self.assertEqual(capture.plan_from(encoded(plan)), plan)
        exact = dict(plan, payments=[str(10**24 - 3), str(10**24 - 6)])
        self.assertEqual(capture.plan_from(encoded(exact)), exact)
        for payments in ([str(10**24 - 2), '1'], [str(10**24 - 3), str(10**24 - 5)]):
            with self.assertRaisesRegex(ValueError, 'insufficient input'):
                capture.plan_from(encoded(dict(plan, payments=payments)))

    def test_unverified_capture_queries_credit_then_spend_on_each_node(self):
        calls = []

        def get(port, path):
            calls.append((port, path))
            return encoded(status(port)) if path == "status" else b"deliberately not CBOR"

        self.run_case(get)
        self.assertIn("unverified", (self.path / "COLLECTED").read_text())
        self.assertEqual(len(calls), 18)
        for port in self.ports:
            for at in (1, 2, 3):
                route = f"state-proof?at={at}&collection=outputs&key="
                self.assertIn((port, route + key(9 + at)), calls)
                if at > 1:
                    self.assertIn((port, route + key(8 + at)), calls)
        with self.assertRaises(FileExistsError):
            self.run_case(get)

    def test_reject_cross_network_stale_or_queued_only(self):
        for change in ({"protocol": "other"}, {"currency": key(7)}, {"domain": key(7)}, {"height": 2},
                       {"latest_execution_receipt": 2}, {"checkpoint": key(0)}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                capture.status(encoded(status(42) | change), sample())

    def test_no_partial_completion_marker(self):
        def get(port, path):
            if "at=3" in path:
                raise TimeoutError
            return encoded(status(port))

        with self.assertRaises(TimeoutError):
            self.run_case(get)
        self.assertFalse((self.path / "COLLECTED").exists())

    def test_observer_must_report_separate_journal(self):
        with self.assertRaises(ValueError):
            self.run_case(lambda port, path: encoded(status(9001)))
        self.assertFalse((self.path / "COLLECTED").exists())

    def test_plans_reject_duplicate_ids_untrusted_input_and_insufficient_amounts(self):
        for change in ({"domain": key(1)}, {"outputs": [key(4)] * 3},
                       {"fees": ["0", "1", "1"]}, {"payments": [60, 20]},
                       {"payments": ["60", "60"]}, {"payments": [str(capture.REWARD), "1"]},
                       {"payments": ["+60", "20"]}, {"password": "not accepted"},
                       {"operations": ["?"] * 3}):
            get = Mock()
            with self.subTest(change=change), self.assertRaises(ValueError):
                self.run_case(get, sample() | change)
            get.assert_not_called()
        with self.assertRaises(ValueError):
            capture.plan_from(b'{"currency":"a",' + encoded(sample())[1:])

    def make_session(self):
        work = self.path.parent
        folder = work / "session-test"
        folder.mkdir(mode=0o700)
        record = dict(network="research", full_replay=True, backend=capture.network.FULL_REPLAY_BACKEND,
                      session=folder.name, replicas=["replica-2", "replica-3", "replica-4"],
                      currency=key(1), domain=key(2), genesis=key(3),
                      source_digest=json.loads(capture.PROFILE.read_bytes())["source_digest"])
        for idx, role in enumerate(record["replicas"]):
            record[role] = capture.network.endpoint(folder, role, 24000 + idx, {"PATH": os.defpath})
        return work, folder, record

    def test_cli_pinned_tls_reads_only_declared_resources(self):
        requests = []

        class Endpoint(http.server.BaseHTTPRequestHandler):
            def log_message(self, fmt, *args):
                pass

            def do_GET(self):
                port = self.server.server_port
                requests.append((port, self.path))
                if self.path == "/v1/status":
                    body = encoded(status(port))
                else:
                    body = b"unverified public fixture"
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        work, folder, session = self.make_session()
        servers = []
        for role in ("validator", "observer"):
            server = http.server.HTTPServer(("127.0.0.1", 0), Endpoint)
            self.addCleanup(server.server_close)
            peer = capture.network.endpoint(folder, role, server.server_port, {"PATH": os.defpath})
            session[role] = peer
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(peer["tls_certificate"], folder / (role + ".key"))
            server.socket = ctx.wrap_socket(server.socket, server_side=True)
            thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
            thread.start()
            self.addCleanup(thread.join, 1)
            self.addCleanup(server.shutdown)
            servers.append(server.server_port)
        capture.network.save(work / "endpoints.json", session)
        plan = work / "plan.json"
        plan.write_bytes(encoded(sample()))
        with contextlib.redirect_stdout(io.StringIO()):
            result = capture.main(["--work", str(work), "--plan", str(plan), "--output", str(self.path)])
        self.assertEqual(result, 0)
        self.assertEqual(len(requests), 18)
        self.assertTrue(all(path.startswith("/v1/") for _, path in requests))
        for port in servers:
            self.assertIn((port, "/v1/initial"), requests)
            self.assertIn((port, "/v1/blocks?after=0&limit=4"), requests)
        self.assertEqual((self.path / "observer" / "credit-1.cbor").read_bytes(),
                         b"unverified public fixture")

    def test_no_unpinned_read_or_session_fallback(self):
        work, folder, session = self.make_session()
        for role, port in zip(("validator", "observer"), self.ports):
            session[role] = capture.network.endpoint(folder, role, port, {"PATH": os.defpath})
        with self.assertRaises(TypeError):
            capture.collect(encoded(sample()), self.ports, self.path)
        for change in (dict(network="monetary"), dict(full_replay=False), dict(backend="wrong"),
                       dict(source_digest=key(7)), dict(genesis=key(8)),
                       dict(validator=dict(session["validator"], tls_pin=key(11))),
                       dict(observer=dict(session["observer"], node="http://127.0.0.1:9002"))):
            with self.subTest(change=change), patch.object(capture.network, "get") as get:
                path = work / "endpoints.json"
                capture.network.save(path, {**session, **change})
                with self.assertRaises(capture.network.Failure):
                    capture.collect_pinned(encoded(sample()), work, self.path)
                get.assert_not_called()
                path.unlink()
        self.assertFalse(self.path.exists())

    def test_no_redirect_or_oversized_or_truncated_payload(self):
        work, folder, _ = self.make_session()
        peer = capture.network.endpoint(folder, "validator", 9001, {"PATH": os.defpath})
        der = capture.network.verify_leaf(Path(peer["tls_certificate"]))
        for code, length in ((302, 1), (200, 2), (200, 65537)):
            with patch.object(capture.network, "client_context", return_value=(
                    object(), ["hybrid", "signature"])), patch("capture.http.client.HTTPSConnection") as conn:
                tls = conn.return_value.sock
                tls.version.return_value = "TLSv1.3"
                tls.session_reused = False
                tls.getpeercert.return_value = der
                reply = conn.return_value.getresponse.return_value
                reply.status = code
                reply.getheader.side_effect = lambda key: str(length) if key == "Content-Length" else None
                reply.read.return_value = b"a"
                with self.assertRaises(capture.network.Failure):
                    capture.network.get(peer, "/v1/status")
                conn.return_value.request.assert_called_once_with(
                    "GET", "/v1/status", headers={"Connection": "close"})


if __name__ == "__main__":
    unittest.main()
