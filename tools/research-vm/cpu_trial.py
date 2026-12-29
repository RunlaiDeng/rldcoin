"""Explicit CPU trial against a synthetic work page. Never starts a network.

Use a trusted local Linux rld build. Every run creates a disposable research
wallet, supplies a synthetic slot via IPv4 loopback, and refuses all submissions.
Only rld computes work. No successful solution, acceptance, or credit is assumed.
"""
import argparse
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import tempfile
import threading
import time


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def digest(name):
    return hashlib.sha256(name.encode('ascii')).digest()


def field(value):
    """Encode only the fixed shapes needed by this fixture, matching codec.rs."""
    if type(value) is int and 0 <= value < 24:
        return bytes([value])
    if isinstance(value, bytes) and len(value) == 32:
        return b'\x58\x20' + value
    if isinstance(value, str) and len(value) < 24:
        return bytes([0x60 + len(value)]) + value.encode('ascii')
    if isinstance(value, list) and len(value) < 24:
        return bytes([0x80 + len(value)]) + b''.join(map(field, value))
    raise ValueError('unsupported synthetic field')


def page(currency, configuration, currency_id, domain, anchor, succession, signature, custody):
    # Mirror the Rust mining_api_tests fixture. rld itself encodes the two
    # large records. No ledger, inventory proof or real grant is loaded.
    def tagged(tag, fields):
        data = field([tag, 'RLD-PAYMENT-CTRL-2', currency_id, *fields])
        return hashlib.sha256(data).digest()

    family = [domain, anchor, [succession], [signature], custody]
    cover = [[family], [digest('synthetic suite')], [custody],
             digest('RLD-CONSERVATIVE-FAMILY-INCIDENT-1')]
    terms = [0, 0, 1, domain, digest('synthetic creation'), tagged('RLD-COVER', cover)]
    grant_id = tagged('RLD-GRANT-ID', terms)
    grant = [grant_id, *terms]
    segment = [grant_id, 0, 1, 0, digest('synthetic mint anchor')]
    pace = [0, 0, 0, 1, bytes(32)]  # MintPace::default()
    return (b'\x85' + currency + configuration + field([cover])
            + field([[grant, segment]]) + field(pace))


class Fixture(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        if self.path != '/v1/work':
            self.send_error(404)
            return
        self.server.requested.set()
        body = self.server.body
        self.send_response(200)
        self.send_header('Content-Type', 'application/cbor')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        # Explicitly reject even a genuine solution. No body is saved or relayed.
        self.server.refused.set()
        self.send_error(409, 'Synthetic work only')


def server_for(body):
    server = ThreadingHTTPServer(('127.0.0.1', 0), Fixture)
    server.body = body
    server.requested = threading.Event()
    server.refused = threading.Event()
    return server


def measure(command, workdir, secret, seconds, env):
    """Keep stdin open during computation, then check that EOF stops it."""
    with subprocess.Popen(command, cwd=workdir, env=env, stdin=subprocess.PIPE,
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE) as child:
        try:
            child.stdin.write(secret + b'\n')
            child.stdin.flush()
            try:
                child.wait(timeout=seconds)
            except subprocess.TimeoutExpired:
                pass
            else:
                raise RuntimeError('CPU worker terminated before the requested stop')
            start = time.monotonic()
            # communicate closes the password pipe before reading the final logs.
            out, err = child.communicate(timeout=5)
            stop_ms = round((time.monotonic() - start) * 1000)
            require(child.returncode == 0 and not out and secret not in err,
                    'unexpected worker output or stop failure')
        finally:
            if child.poll() is None:
                child.kill()
                child.wait(timeout=5)
    rates = re.findall(rb'^Work rate: ([0-9]+\.[0-9]{2}) attempts/s$', err, re.M)
    require(any(float(r) > 0 for r in rates), 'no positive, completed native CPU round')
    return [r.decode('ascii') for r in rates], stop_ms


def trial(bin_dir, seconds):
    require(type(seconds) is int and 3 <= seconds <= 30, 'choose 3 to 30 seconds')
    require(not os.environ.get('CI') and not os.environ.get('GITHUB_ACTIONS'),
            'local manual trial only')
    exe = (Path(bin_dir) / 'rld').resolve(strict=True)
    env = {k: v for k, v in os.environ.items() if not k.lower().endswith('_proxy')}
    env['NO_PROXY'] = '*'
    secret = secrets.token_urlsafe(40).encode('ascii')
    with tempfile.TemporaryDirectory(prefix='rld-cpu-fixture-') as temporary:
        folder = Path(temporary)
        key = ['--key', 'ephemeral.wallet', '--key-head', 'ephemeral.head', '--password-stdin']

        def cli(*args, unlock=False):
            result = subprocess.run([exe, *args], cwd=folder, env=env, timeout=60,
                                    input=secret if unlock else b'', capture_output=True)
            require(result.returncode == 0, 'fixture setup failed at ' + args[0])
            return result.stdout.strip()

        def encode(kind):
            cli('encode', '--kind', kind, '--input', kind+'.json', '--output', kind+'.cbor')
            return (folder / (kind+'.cbor')).read_bytes()

        profile = json.loads(cli('profile'))
        (folder / 'proof.json').write_text(json.dumps(profile['proof_profile']))
        public = json.loads(cli('key', 'create', *key, unlock=True))['public_key']
        domain = cli('domain', 'identity', *key, '--output', 'identity.json',
                     unlock=True).decode('ascii')
        cid = cli('currency', 'draft', '--bootstrap-identity', 'identity.json',
                  '--bootstrap-validator', public, '--proof-profile', 'proof.json',
                  '--network', 'research', '--output', 'currency.json').decode('ascii')
        currency = json.loads((folder / 'currency.json').read_bytes())
        require(currency['network'] == 'research' and currency['encoding'] == 'RLD-CBOR-2'
                and currency['bootstrap'] == domain
                and currency['roots'] == 4096 and currency['slots'] == 1_000_000
                and currency['atoms'] == currency['reward'] == str(10**24)
                and currency['cap'] == str(4_096_000_000 * 10**24),
                'expected a v4 research descriptor, one RLD per certified Mint')
        anchor = digest('synthetic initial anchor')
        sig = digest('RLD-ED25519-HEIGHT-POOL-PBFT-SUMMARY-2')
        custody = digest('synthetic custody')
        owner = {'threshold': 1, 'keys': [public]}
        config = {
            'currency': cid, 'domain': domain, 'epoch': 0, 'first_sequence': 1,
            'pool_epoch': 0, 'initial_anchor': anchor.hex(), 'limits': currency['limits'],
            'signature_profile': sig.hex(), 'custody_profile': custody.hex(),
            'succession': currency['succession'],
            'validators': [{'identity': public, 'native_root': digest('fixture n').hex(),
                            'controller_root': digest('fixture c').hex()}],
            'fee_policy': {'service_owner': owner, 'archive_owner': owner,
                           'archive_custodians': owner, 'minimum_service': '1',
                           'minimum_archive': '1', 'minimum_work_author': '1'},
        }
        (folder / 'configuration.json').write_text(json.dumps(config))
        body = page(encode('currency'), encode('configuration'), bytes.fromhex(cid),
                    bytes.fromhex(domain), anchor, bytes.fromhex(currency['succession']),
                    sig, custody)
        with server_for(body) as server:
            controls = ['--node', 'http://127.0.0.1:' + str(server.server_port),
                        '--currency', 'currency.json', '--expected-domain', domain,
                        '--threads', '1', '--refresh-seconds', '1']
            checked = json.loads(cli('mine-check', *controls))
            require(checked['network'] == 'research' and checked['currency'] == cid
                    and checked['expected_domain'] == domain and checked['threads'] == 1
                    and checked['mining_started'] is False, 'unexpected preflight report')
            thread = threading.Thread(target=server.serve_forever, daemon=True)
            thread.start()
            try:
                command = [exe, 'mine', *controls, *key, '--stop-on-stdin-eof']
                rates, stop_ms = measure(command, folder, secret, seconds, env)
            finally:
                server.shutdown()
                thread.join(timeout=5)
            require(server.requested.is_set(), 'missing fixture read')
            return {'mode': 'synthetic_research_loopback', 'workers': 1,
                    'source_digest': profile['source_digest'], 'duration_limit_s': seconds,
                    'completed_round_rates_attempts_per_s': rates, 'eof_stop_ms': stop_ms,
                    'post_attempt_observed': server.refused.is_set(),
                    'submission_policy': 'reject_all', 'admitted_network': False,
                    'certified_mint': False, 'settled': False}


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', required=True, type=Path)
    parser.add_argument('--seconds', type=int, default=4, choices=range(3, 31))
    parser.add_argument('--run-cpu', action='store_true', required=True,
                        help='Run one local CPU worker against synthetic work, no rewards')
    args = parser.parse_args()
    print(json.dumps(trial(args.bin_dir, args.seconds), indent=2))
