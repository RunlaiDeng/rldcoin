"""Native disposable wallet + lifetime-pipe checks against a loopback 503 only."""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import secrets
import signal
import subprocess
import sys
import tempfile
import threading
import time
from client import Bundle, Wallet, passphrase, wipe, Unavailable, run_cli, mine, event


def check_descriptor(command, wallet, data, pub, endpoint):
    # Isolated fixture. The desktop's production URL parser still requires pinned HTTPS.
    base = wallet.folder
    identity = str(base / 'identity.json')
    profile = base / 'proof.json'
    descriptor = str(base / 'currency.json')
    domain = run_cli([*command, 'domain', 'identity', *wallet.args, '--output', identity],
                     data).decode('ascii').strip()
    host = json.loads(run_cli([*command, 'profile']))
    profile.write_text(json.dumps(host['proof_profile']), encoding='utf-8')
    currency = run_cli([
        *command, 'currency', 'draft', '--bootstrap-identity', identity,
        '--bootstrap-validator', pub, '--proof-profile', str(profile),
        '--network', 'research', '--issuance-start', '1893456000', '--output', descriptor,
    ]).decode('ascii').strip()
    bundle = Bundle(command, currency, ('--node', endpoint, '--currency', descriptor), endpoint, domain)
    bundle.check()
    return bundle


class NoWork(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path.split('?', 1)[0] == '/v1/work':
            self.server.seen.set()
        else:
            self.server.unexpected.set()
        self.send_response(503)
        self.send_header('Content-Length', '0')
        self.end_headers()

    def do_POST(self):
        self.server.unexpected.set()
        self.send_error(405)


def check_frontend(bundle, wallet, data):
    stop = threading.Event()
    observed = []

    def notify(kind, _):
        if kind == 'offline':
            observed.append(time.monotonic())
            stop.set()

    timeout = threading.Timer(30, stop.set)
    timeout.start()
    try:
        mine(bundle, wallet, 1, data.copy(), stop, notify)
    finally:
        timeout.cancel()
    if not observed or time.monotonic() - observed[0] >= 4:
        raise RuntimeError('Desktop controller failed to stop the waiting child promptly.')


# For the parent-crash case the direct parent, and only writer, exits without
# cleanup. Its child inherits our output pipe. EOF on that pipe proves closure.
OWNER = """
import os, subprocess, sys
from pathlib import Path
child = subprocess.Popen(sys.argv[2:], stdin=subprocess.PIPE,
                         stdout=sys.stdout, stderr=subprocess.STDOUT)
Path(sys.argv[1]).write_text(str(child.pid), encoding='ascii')
child.stdin.write(sys.stdin.buffer.readline())
child.stdin.flush()
sys.stdin.buffer.read(1)
os._exit(0)
"""


def check_pipe(command, folder, data, parent_exit):
    child_id = folder / 'temporary-child.pid'
    args = [sys.executable, '-B', '-c', OWNER, str(child_id), *command] if parent_exit else command
    process = subprocess.Popen(args, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT)
    ready, leaked = threading.Event(), threading.Event()

    def read_output():
        for line in process.stdout:
            if data in line:
                leaked.set()
            if event(line.rstrip(b'\r\n')) == 'offline':
                ready.set()

    reader = threading.Thread(target=read_output, daemon=True)
    reader.start()
    try:
        process.stdin.write(data)
        process.stdin.write(b'\n')
        process.stdin.flush()
        if not ready.wait(20):
            raise RuntimeError('The CLI did not reach the offline waiting state.')
        start = time.monotonic()
        process.stdin.close()
        process.wait(timeout=5)
        reader.join(timeout=max(0, 5 - (time.monotonic() - start)))
        if reader.is_alive() or process.returncode != 0:
            raise RuntimeError('Lifetime pipe did not close with its owner.')
        if leaked.is_set():
            raise RuntimeError('Unexpected test input was echoed.')
    finally:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        reader.join(timeout=1)
        if reader.is_alive() and parent_exit and child_id.is_file():
            # Only the still-open child of this disposable launcher can hold
            # this pipe. Do not leave it running if a regression breaks EOF.
            try:
                os.kill(int(child_id.read_text(encoding='ascii')), signal.SIGTERM)
            except ProcessLookupError:
                pass
            reader.join(timeout=5)
        try:
            process.stdin.close()
        except OSError:
            pass
        if not reader.is_alive():
            process.stdout.close()


def check_no_work(command, wallet, data, pub):
    with ThreadingHTTPServer(('127.0.0.1', 0), NoWork) as server:
        server.seen, server.unexpected = threading.Event(), threading.Event()
        endpoint = f'http://127.0.0.1:{server.server_port}'
        service = threading.Thread(target=server.serve_forever, daemon=True)
        service.start()
        try:
            bundle = check_descriptor(command, wallet, data, pub, endpoint)
            if server.seen.is_set():
                raise RuntimeError('Offline preflight contacted the fixture.')
            check_frontend(bundle, wallet, data)
            if not server.seen.is_set():
                raise RuntimeError('The desktop did not request work from the fixture.')
            args = [*command, 'mine', *bundle.check(), *wallet.args, '--stop-on-stdin-eof']
            for parent_exit in (False, True):
                server.seen.clear()
                check_pipe(args, wallet.folder, data, parent_exit)
                if not server.seen.is_set() or server.unexpected.is_set():
                    raise RuntimeError('Only the isolated work endpoint may be requested.')
        finally:
            server.shutdown()
            service.join(timeout=5)


def check(executable):
    command = (str(Path(executable).resolve(strict=True)),)
    if b'--stop-on-stdin-eof' not in run_cli([*command, 'mine', '--help']):
        raise RuntimeError('Bundled CLI does not support monitored mining.')
    with tempfile.TemporaryDirectory(prefix='rld-desktop-') as folder:
        wallet = Wallet(Path(folder) / 'temporary test wallet')
        data = passphrase(secrets.token_urlsafe(32))
        try:
            pub = wallet.create(command, data)
            if wallet.unlock(command, data) != pub:
                raise RuntimeError('Reopened a different test wallet.')
            check_no_work(command, wallet, data, pub)
            try:
                wallet.unlock(command, bytearray(b'incorrect fixture'))
            except Unavailable:
                pass
            else:
                raise RuntimeError('Unexpected test wallet unlock.')
        finally:
            wipe(data)
    print('Disposable wallet, offline descriptor, loopback 503, EOF and owner-exit checks passed.')


if __name__ == '__main__':
    check(sys.argv[1])
