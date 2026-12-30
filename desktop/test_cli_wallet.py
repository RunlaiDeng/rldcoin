"""Disposable V5 wallet and lifetime-pipe tests without a running node."""
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
from client import Wallet, passphrase, wipe, Unavailable, run_cli, event, certificate_chain, v5_profile

CERT = Path(__file__).resolve().parents[1] / 'crates/cli/tests/support/loopback.crt'


def check_descriptor(command, wallet, data, pub, endpoint):
    # Test only the native command here. A GUI profile additionally needs signed genesis.
    base = wallet.folder
    identity = str(base / 'identity.json')
    profile = base / 'proof.json'
    descriptor = str(base / 'currency.json')
    domain = run_cli([*command, 'domain', 'identity', *wallet.args, '--output', identity],
                     data).decode('ascii').strip()
    host = v5_profile(command)
    profile.write_text(json.dumps(host['proof_profile']), encoding='utf-8')
    currency = run_cli([
        *command, 'currency', 'draft', '--bootstrap-identity', identity,
        '--bootstrap-validator', pub, '--proof-profile', str(profile),
        '--network', 'research', '--issuance-start', '1893456000', '--output', descriptor,
    ]).decode('ascii').strip()
    flags = ['--node', endpoint, '--currency', descriptor, '--expected-domain', domain,
             '--tls-certificate', str(CERT), '--tls-pin', certificate_chain(CERT)]
    report = json.loads(run_cli([*command, 'mine-check', *flags]))
    if (report['currency'] != currency or report['network'] != 'research'
            or report['node_contacted'] or report['wallet_opened'] or report['mining_started']):
        raise RuntimeError('Unexpected V5 research preflight.')
    for bad in (flags[:-2], flags[:-4], ['--node', endpoint.replace('https:', 'http:'), *flags[2:]]):
        try:
            run_cli([*command, 'mine-check', *bad])
        except Unavailable:
            continue
        raise RuntimeError('Unpinned or plaintext endpoint accepted.')
    return flags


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
    # Hold a local port without listening. No work, server key or external network.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as port:
        port.bind(('127.0.0.1', 0))
        endpoint = f'https://127.0.0.1:{port.getsockname()[1]}'
        flags = check_descriptor(command, wallet, data, pub, endpoint)
        args = [*command, 'mine', *flags, *wallet.args, '--stop-on-stdin-eof']
        for parent_exit in (False, True):
            check_pipe(args, wallet.folder, data, parent_exit)


def check(executable):
    command = (str(Path(executable).resolve(strict=True)),)
    v5_profile(command)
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
    print('Disposable wallet, offline descriptor, pinned HTTPS, EOF and owner-exit checks passed.')


if __name__ == '__main__':
    check(sys.argv[1])
