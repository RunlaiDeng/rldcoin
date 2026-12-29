"""Supervise disposable Linux research nodes after genesis.py init.

Run in the foreground with a matching rld and rld-prover. The observer requires
a build with mining_upstream. TLS pins and temporary service configurations
rotate on every start. Only use endpoints.json from the current run. Use stop
or Ctrl+C for cleanup. This tool never mines or submits transactions.
"""
import argparse
import contextlib
import ctypes
import fcntl
import hashlib
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
from pathlib import Path
import re
import signal
import ssl
import stat
import subprocess
import sys
import tempfile
import threading
import time

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from genesis import (FULL_REPLAY_BACKEND, Failure, Lab, ROOT, identifier, key_args, load,
                     private_file, require, save, scratch_directory, validator_names, write_new)


STATUS = '/v1/status'
ROUTES = re.compile(r'/v1/(?:status|initial|blocks\?after=0&limit=4|'
                    r'state-proof\?at=[123]&collection=outputs&key=[a-f0-9]{64})')
HOST = '127.0.0.1'


class StatusBusy(ConnectionError):
    """A pinned node could not admit a read-only status request."""


# Only the node's explicit capacity response is transient. Never resend a
# signed operation, change endpoints, or retry a failed identity check.
TRANSIENT_READ = (ConnectionRefusedError, ConnectionResetError, TimeoutError,
                  http.client.RemoteDisconnected, StatusBusy)


def check_folder(folder):
    st = folder.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == os.getuid() and not st.st_mode & 0o077,
            'Expected a private local directory')
    return folder


def check_ports(base, read, total):
    ports = [*range(base, base + total + 1), read, read + 1]
    require(min(ports) >= 1024 and max(ports) <= 65535 and len(set(ports)) == len(ports),
            'Choose nonoverlapping unprivileged TLS and read ports')


def endpoint(folder, role, port, env):
    cert = folder / (role + '.pem')
    cmd = ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '30',
           '-sha256', '-subj', '/CN=' + HOST, '-addext', 'subjectAltName=IP:' + HOST,
           '-addext', 'basicConstraints=critical,CA:FALSE', '-addext', 'extendedKeyUsage=serverAuth',
           '-addext', 'keyUsage=critical,digitalSignature', '-out', cert,
           '-keyout', folder / (role + '.key')]
    subprocess.run(cmd, env=env, stdin=subprocess.DEVNULL, capture_output=True,
                   check=True, timeout=30, umask=0o077)
    der = ssl.PEM_cert_to_DER_cert(private_file(cert).read_text())
    return dict(node=f'https://{HOST}:{port}', tls_certificate=str(cert),
                tls_pin=hashlib.sha256(der).hexdigest())


def get(node, path, *, timeout=15):
    """Direct TLS 1.3 GET, no proxies, redirects or caller-supplied headers."""
    match = re.fullmatch(r'https://127\.0\.0\.1:([1-9][0-9]{3,4})', node['node'])
    require(match and 1024 <= int(match[1]) <= 65535 and ROUTES.fullmatch(path),
            'Unexpected target')
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.load_verify_locations(cafile=private_file(Path(node['tls_certificate'])))
    conn = http.client.HTTPSConnection(HOST, int(match[1]), timeout=timeout, context=ctx)
    try:
        conn.connect()
        der = conn.sock.getpeercert(binary_form=True)
        require(hashlib.sha256(der).hexdigest() == node['tls_pin'], 'Incorrect TLS pin')
        conn.request('GET', path, headers={'Connection': 'close'})
        reply = conn.getresponse()
        limit = 65536 if path == STATUS else 16 * 1024 * 1024
        length = reply.getheader('Content-Length')
        busy = path == STATUS and reply.status == 503
        require((reply.status == 200 or busy) and reply.getheader('Content-Encoding') in (None, 'identity')
                and (length is None or length.isdecimal() and int(length) <= limit),
                f'Unexpected reply from {path}, HTTP {reply.status}')
        data = reply.read(limit + 1)
        require(0 < len(data) <= limit and (length is None or len(data) == int(length)),
                'Missing, oversized or truncated reply')
        if busy:
            require(data == b'{"error":"public request capacity exhausted before admission","settled":false}',
                    'Unrecognized HTTP 503 status response')
            raise StatusBusy('Node status at capacity')
        return data
    finally:
        conn.close()


class Evidence(BaseHTTPRequestHandler):
    """Expose only the GET routes consumed by settlement/capture.py."""

    timeout = 5

    def log_message(self, *args):
        pass

    def do_GET(self):
        if (not ROUTES.fullmatch(self.path) or 'Origin' in self.headers
                or 'Content-Length' in self.headers or 'Transfer-Encoding' in self.headers
                or self.headers.get('Host') != f'{HOST}:{self.server.server_port}'):
            self.send_error(403)
            return
        try:
            data = get(self.server.node, self.path)
        except (Failure, OSError, http.client.HTTPException):
            self.send_error(502)
            return
        self.send_response(200)
        content = 'application/json' if self.path == STATUS else 'application/cbor'
        self.send_header('Content-Type', content)
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Cache-Control', 'no-store')
        self.end_headers()
        self.wfile.write(data)


@contextlib.contextmanager
def reader(node):
    with HTTPServer((HOST, node['read_port']), Evidence) as server:
        server.node = node
        thread = threading.Thread(target=server.serve_forever, args=(0.1,))
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def identities(work):
    initial = load(work / 'initialized.json')
    private_file(work / 'receipt.cbor')
    private_file(work / 'genesis.json')
    require(initial['status'] == 'INITIALIZED' and initial['network'] == 'research'
            and initial['height'] == 0 and initial['issued_RLD'] == '0',
            'Require an initialized, zero-allocation research run')
    return initial


def signers(record):
    # View zero starts with the least identity. The native service selects one
    # current vault per vote, so use a separate journal and process per voter.
    names = validator_names(record['validators'])
    ordered = sorted(zip(record['validator_keys'], names))
    roles = {'validator': ordered[0], 'observer': None}
    roles.update({f'replica-{n}': pair for n, pair in enumerate(ordered[1:], start=2)})
    return roles


def store_args(role):
    return ['--store', role + '/store', '--latest-head', role + '/head.cbor']


def prepare_role(lab, initial, role, signer, password):
    home = lab.work / role
    if role.startswith('replica-') and not os.path.lexists(home):
        home.mkdir(mode=0o700)
        result = json.loads(lab.cli('node', 'init', *store_args(role), '--currency',
                                    'currency.json', '--genesis', 'genesis.json'))
        require(result == {k: initial[k] for k in ('currency', 'domain', 'network', 'issued_RLD')},
                'Replica genesis mismatch')
    check_folder(home)
    check_folder(home / 'store')
    private_file(home / 'head.cbor')
    for name in ('spool', 'proofs'):
        if os.path.lexists(home / name):
            check_folder(home / name)
    info = json.loads(lab.cli('node', 'inspect', *store_args(role)))
    check_head(initial, info, 'head')
    if signer:
        expected, name = signer
        for suffix in ('.wallet', '.head'):
            private_file(lab.work / (name + '-signer' + suffix))
        public = lab.cli('key', 'public', *key_args(name + '-signer'), password=password)
        require(expected == public, 'Validator vault does not match the research manifest')
    args = key_args(role + '/transport')
    if not any(os.path.lexists(home / f'transport.{suffix}') for suffix in ('wallet', 'head')):
        created = lab.cli('key', 'create', *args, password=password)
        return identifier(json.loads(created)['public_key'])
    private_file(home / 'transport.wallet')
    private_file(home / 'transport.head')
    return identifier(lab.cli('key', 'public', *args, password=password))


def config(lab, folder, role, nodes, transports, domain, proof_timeout, *, full_replay=False):
    def peer(other):
        endpoint = nodes[other]
        return dict(domain=domain, endpoint=endpoint['node'],
                    certificate_pem=endpoint['tls_certificate'],
                    certificate_sha256=endpoint['tls_pin'])

    observer = role == 'observer'
    peers = [] if observer else [dict(identity=transports[k], **peer(k))
                                 for k in nodes if k not in (role, 'observer')]
    return dict(listen=nodes[role]['node'].removeprefix('https://'),
                tls_certificate=nodes[role]['tls_certificate'], tls_key=str(folder / (role + '.key')),
                peers=peers, mining_upstream=peer('validator') if observer else None,
                spool=role + '/spool', spool_bytes=256 * 1024**2,
                # In research full replay each node verifies its own transitions.
                # The separate succinct prover must not run against that profile.
                proof_executable=str(lab.prover) if role == 'validator' and not full_replay else None,
                proof_work=role + '/proofs', proof_bytes=1024**3, proof_concurrency=1,
                proof_timeout_seconds=proof_timeout)


def command(lab, role, signer, path):
    args = [lab.rld, 'node', 'serve', *store_args(role), '--config', path,
            '--transport-key', role + '/transport.wallet',
            '--transport-head', role + '/transport.head', '--password-stdin']
    if signer:
        prefix = signer[1] + '-signer'
        args.extend(['--signer', prefix + '.wallet', '--signer-head', prefix + '.head'])
    return args


def check_head(initial, row, field):
    height = row['height']
    require(row['currency'] == initial['currency'] and row['domain'] == initial['domain']
            and type(height) is int and height >= 0 and identifier(row[field])
            and (height > 0 or row[field] == initial['genesis']), 'Unexpected chain or tip')


def status(info, *, deadline=None):
    result = {}
    for role in ['validator', 'observer', *info['replicas']]:
        remaining = 15 if deadline is None else min(15, deadline - time.monotonic())
        if remaining <= 0:
            raise TimeoutError('Status deadline reached')
        row = json.loads(get(info[role], STATUS, timeout=remaining))
        check_head(info, row, 'checkpoint')
        height, receipt = row['height'], row['latest_execution_receipt']
        require(row['protocol'] == 'RLD-PAYMENT-CTRL-2'
                and row['executable_source_digest'] == info['source_digest']
                and row['mining_upstream_configured'] is (role == 'observer')
                and type(row['mining_upstream_synced']) is bool
                and type(row['queued']) is int and row['queued'] >= 0
                and (receipt is None or type(receipt) is int and 0 < receipt <= height),
                'Expected current research binary with mining upstream support')
        result[role] = dict(height=height, checkpoint=row['checkpoint'], queued=row['queued'],
                            journal_head=identifier(row['journal_head']),
                            latest_execution_receipt=receipt,
                            mining_upstream_synced=row['mining_upstream_synced'],
                            last_error=row['last_error'], last_contact_error=row['last_contact_error'],
                            state_index_error=row['state_index_error'])
    synced = (len({(r['height'], r['checkpoint']) for r in result.values()}) == 1
              and result['observer']['mining_upstream_synced'])
    return dict(network='research', currency=info['currency'], domain=info['domain'],
                synchronized=synced, nodes=result)


def child_pids():
    # The optional /proc/thread-self/children file is missing on some kernels.
    result = []
    for entry in Path('/proc').iterdir():
        if entry.name.isdecimal():
            with contextlib.suppress(FileNotFoundError, PermissionError, ProcessLookupError):
                fields = (entry / 'stat').read_bytes().rsplit(b')', 1)[1].split()
                if int(fields[1]) == os.getpid():
                    result.append(int(entry.name))
    return result


@contextlib.contextmanager
def services():
    # The prover runs in a separate process group. On Linux adopt its children
    # when a node exits, then clean up only children of this dedicated supervisor.
    require(not child_pids() and ctypes.CDLL(None).prctl(36, 1, 0, 0, 0) == 0,
            'Need a dedicated Linux supervisor with PR_SET_CHILD_SUBREAPER')
    processes = {}
    try:
        yield processes
    finally:
        for child in processes.values():
            child.terminate()
        for child in processes.values():
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        while pids := child_pids():
            for pid in pids:
                if os.waitpid(pid, os.WNOHANG) == (0, 0):
                    os.kill(pid, signal.SIGKILL)
                    os.waitpid(pid, 0)


def alive(processes):
    for role, child in processes.items():
        require(child.poll() is None, f'{role} exited, check its private service log')


def replay_mode(lab, record, initial):
    """Use the inventory selected by Lab.resume, never the caller's environment."""
    replay = record.get('full_replay', False)
    require(type(replay) is bool and lab.full_replay is replay
            and initial.get('full_replay', False) is replay
            and (not replay or initial.get('backend') == FULL_REPLAY_BACKEND),
            'Unexpected research execution profile')
    expected = str(private_file(lab.work.resolve() / 'admission.cbor')) if replay else None
    require(lab.env.get('RLD_PUBLIC_INVENTORY') == expected,
            'Unexpected public inventory path')
    return replay


def run(lab, args):
    work = lab.work
    initial = identities(work)
    check_ports(args.base_port, args.read_port, len(validator_names(initial['validators'])))
    require(1 <= args.proof_timeout <= 604800, 'Invalid proof timeout')
    record = lab.resume(proving=True)
    replay = replay_mode(lab, record, initial)
    parent = scratch_directory(args.scratch_parent or work)
    keys = ('currency', 'domain', 'network', 'validators')
    require(all(record[k] == initial[k] for k in keys), 'Wrong initialized research domain')
    password = private_file(work / 'password').read_bytes()
    require(re.fullmatch(rb'[A-Za-z0-9_-]{64}', password), 'Require the temporary test password')
    roles = signers(record)
    active = work / 'endpoints.json'
    if os.path.lexists(active):
        private_file(active).unlink()
    # TLS/session files stay under the private work directory. In particular,
    # avoid putting multi-GiB proof scratch in a RAM-backed /tmp by accident.
    with (tempfile.TemporaryDirectory(prefix='session-', dir=work) as session,
          tempfile.TemporaryDirectory(prefix='rld-workers-', dir=parent) as scratch):
        folder = Path(session)
        lab.assemble(record, work / 'receipt.cbor', folder / 'genesis.json')
        require(load(folder / 'genesis.json') == load(work / 'genesis.json'), 'Changed genesis')
        transports = {r: prepare_role(lab, initial, r, s, password) for r, s in roles.items()}
        require(len(set(transports.values())) == len(roles)
                and set(transports.values()).isdisjoint(record['validator_keys']),
                'Each service requires a separate transport identity')
        nodes = {r: endpoint(folder, r, args.base_port + i, lab.env) for i, r in enumerate(roles)}
        nodes['validator']['read_port'] = args.read_port
        nodes['observer']['read_port'] = args.read_port + 1
        info = dict(network='research', full_replay=replay,
                    currency=record['currency'], domain=record['domain'],
                    genesis=identifier(initial['genesis']), source_digest=record['source_digest'],
                    session=folder.name, replicas=list(nodes)[2:], **nodes)
        with services() as processes, contextlib.ExitStack() as readers:
            for role, signer in roles.items():
                path = folder / (role + '.json')
                save(path, config(lab, folder, role, nodes, transports,
                                  record['domain'], args.proof_timeout, full_replay=replay))
                log = work / role / 'service.log'
                if os.path.lexists(log):
                    private_file(log)
                with log.open('ab') as stream:
                    child = subprocess.Popen(command(lab, role, signer, path),
                                             stdin=subprocess.PIPE, stdout=stream, stderr=stream,
                                             cwd=work, start_new_session=True,
                                             env=dict(lab.env, TMPDIR=scratch))
                processes[role] = child
                with child.stdin:
                    child.stdin.write(password)
            deadline = time.monotonic() + 180
            while True:
                alive(processes)
                try:
                    if status(info, deadline=deadline)['synchronized']:
                        break
                except TRANSIENT_READ:
                    pass
                require(time.monotonic() < deadline, 'Nodes did not synchronize during startup')
                time.sleep(0.5)
            for role in ('validator', 'observer'):
                readers.enter_context(reader(nodes[role]))
            save(folder / 'ready.json', info)
            try:
                (folder / 'ready.json').rename(active)
                print(json.dumps(dict(status='READY', endpoints=str(active), full_replay=replay)),
                      flush=True)
                while not (folder / 'stop').exists():
                    alive(processes)
                    time.sleep(0.5)
            finally:
                active.unlink(missing_ok=True)
    return {'status': 'STOPPED'}


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest='action', required=True)
    start = sub.add_parser('run')
    start.add_argument('--bin-dir', type=Path, required=True)
    start.add_argument('--base-port', type=int, default=18443, help='First native TLS port')
    start.add_argument('--read-port', type=int, default=18081, help='First GET-only capture port')
    start.add_argument('--proof-timeout', type=int, default=3600, help='Seconds per proof attempt')
    start.add_argument('--scratch-parent', type=Path,
                       help='Private 0700 directory outside the checkout for node temporary files')
    for cmd in (start, sub.add_parser('status'), sub.add_parser('stop')):
        cmd.add_argument('--work', type=Path, required=True)
    args = parser.parse_args(argv)
    require(sys.platform.startswith('linux'), 'Linux host required')
    work = check_folder(args.work).resolve(strict=True)
    require(work != ROOT and ROOT not in work.parents
            and not any((p / '.git').exists() for p in (work, *work.parents)),
            'Require the disposable workspace outside Git')
    fd = os.open(work, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        if args.action == 'run':
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return run(Lab(args.bin_dir.resolve(strict=True), work), args)
        try:
            fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
        except BlockingIOError:
            pass
        else:
            raise Failure('No running supervisor')
        info = load(work / 'endpoints.json')
        require(info['network'] == 'research' and re.fullmatch('session-[a-z0-9_-]+', info['session']),
                'Bad research session')
        folder = check_folder(work / info['session'])
        if args.action == 'status':
            require(info['replicas'] in ([], ['replica-2', 'replica-3', 'replica-4']),
                    'Unexpected number of validators')
            for role in ['validator', 'observer', *info['replicas']]:
                require(info[role]['tls_certificate'] == str(folder / (role + '.pem')),
                        'Unexpected certificate location')
            deadline = time.monotonic() + 15
            while True:
                try:
                    return status(info, deadline=deadline)
                except StatusBusy:
                    if time.monotonic() >= deadline:
                        raise
                    time.sleep(0.25)
        write_new(folder / 'stop', b'')
        deadline = time.monotonic() + 45
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_SH | fcntl.LOCK_NB)
                return {'status': 'STOPPED'}
            except BlockingIOError:
                require(time.monotonic() < deadline, 'Timed out waiting for shutdown')
                time.sleep(0.2)
    finally:
        os.close(fd)


if __name__ == '__main__':
    os.umask(0o077)
    signal.signal(signal.SIGTERM, signal.default_int_handler)
    try:
        print(json.dumps(main(), sort_keys=True))
    except KeyboardInterrupt:
        sys.exit(130)
    except (Failure, OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
            http.client.HTTPException) as exc:
        sys.exit(f'Research nodes stopped: {exc}')
