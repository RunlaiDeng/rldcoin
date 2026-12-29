"""Local adapter to the packaged rld CLI. No network, signing or reward logic here."""
from __future__ import annotations

import hashlib
import ssl
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
from dataclasses import dataclass
from typing import Callable
from urllib.parse import urlsplit

CLI_NAME = 'rld.exe' if os.name == 'nt' else 'rld'
PROFILE_FILES = {'research.json', 'node.pem', 'currency.json'}
PINNED_RESEARCH_FILES = PROFILE_FILES | {'genesis.json'}
REPLAY_FILES = PINNED_RESEARCH_FILES | {'admission.cbor'}
REPLAY_BACKEND = 'rld-research-full-replay-1'
MAINNET_FILES = {'mainnet.json', 'node.pem', 'currency.json', 'genesis.json'}
PINNED_KEYS = {'format', 'currency', 'domain', 'node', 'tls_pin', 'genesis',
               'initial_anchor', 'currency_sha256', 'genesis_sha256', 'source_digest'}
GENESIS_NOTE = '网络启动资料未通过校验，已禁止使用本地钱包和挖矿。'
ATOMS = 10**24
ROOTS, SLOTS = 4096, 1_000_000
REWARD_ATOMIC = ATOMS
CAP_ATOMIC = ROOTS * SLOTS * REWARD_ATOMIC
HEXDIGEST = r'[0-9a-f]{64}'
MAX_THREADS = min(64, os.cpu_count() or 1)


class Unavailable(Exception):
    """Only fixed user-facing messages may leave the adapter."""


class MissingProfile(Unavailable):
    """An intentionally offline package has no network profile."""


def require(ok, message='软件包校验失败，请核对发行来源与文件完整性。'):
    if not ok:
        raise Unavailable(message)


def sha256(path):
    with path.open('rb') as source:
        return hashlib.file_digest(source, 'sha256').hexdigest()


def check_windows_volume(root, drive_type=None):
    message = 'Windows 钱包需要本机固定磁盘。当前本地应用数据目录位于网络、可移动或未知磁盘。'
    require(root.is_absolute() and re.fullmatch(r'[A-Za-z]:', root.drive), message)
    if drive_type is None:
        import ctypes
        drive_type = ctypes.windll.kernel32.GetDriveTypeW
        drive_type.argtypes = [ctypes.c_wchar_p]
        drive_type.restype = ctypes.c_uint
    require(drive_type(root.anchor) == 3, message)


def profile_dir(currency, network='research'):
    require(re.fullmatch(HEXDIGEST, currency) and network in ('research', 'monetary'))
    if sys.platform == 'win32':
        root = Path(os.environ.get('LOCALAPPDATA', ''))
        check_windows_volume(root)
    elif sys.platform == 'darwin':
        root = Path.home() / 'Library' / 'Application Support'
    else:
        root = Path(os.environ.get('XDG_DATA_HOME') or (Path.home() / '.local' / 'share'))
    require(root.is_absolute(), '无法定位用户目录。')
    return root / 'Rldcoin' / network / currency


def cli_environment(inventory=None):
    env = os.environ.copy()
    env.pop('RLD_PUBLIC_INVENTORY', None)
    if inventory is not None:
        env['RLD_PUBLIC_INVENTORY'] = str(inventory)
    return env


def run_cli(command, secret=None, timeout=60, *, inventory=None):
    # No shell, no password in argv/env and no raw CLI errors routed to logs or UI.
    try:
        result = subprocess.run(
            command, input=secret if secret is not None else b'', env=cli_environment(inventory),
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=timeout,
            creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0), check=False,
        )
        if result.returncode:
            raise Unavailable('操作未完成，请检查钱包、密码和软件包。')
        return result.stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise Unavailable('本地程序无响应，请检查软件包。') from exc


def certificate_chain(path):
    # Package only the publicly shareable certificates. Never include a combined
    # service file containing the node's private key.
    raw = path.read_bytes()
    require(len(raw) <= 1024 * 1024)
    body = re.compile(rb'-----BEGIN CERTIFICATE-----[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----')
    certs = body.findall(raw)
    require(1 <= len(certs) <= 8 and not body.sub(b'', raw).strip())
    try:
        chain = [ssl.PEM_cert_to_DER_cert(cert.decode('ascii')) for cert in certs]
    except ValueError as exc:
        raise Unavailable('无效的节点证书。') from exc
    require(all(chain))
    return hashlib.sha256(chain[0]).hexdigest()


def parse_object(raw):
    def unique(pairs):
        obj = dict(pairs)
        require(len(obj) == len(pairs), '配置或结果中存在重复字段。')
        return obj

    try:
        report = json.loads(raw, object_pairs_hook=unique)
    except (ValueError, TypeError, UnicodeError) as exc:
        raise Unavailable('本地程序没有返回可验证的结果。') from exc
    require(isinstance(report, dict), '本地程序返回了未知结果。')
    return report


def passphrase(value):
    data = bytearray(value, 'utf-8')
    require(0 < len(data) <= 4096 and not any(c in data for c in (0, 10, 13)),
            '密码不能为空，不能换行，最多 4096 字节。')
    return data


def wipe(data):
    data[:] = b'\0' * len(data)


@dataclass(frozen=True)
class Wallet:
    folder: Path

    @property
    def key(self):
        return self.folder / 'miner.wallet'

    @property
    def head(self):
        return self.folder / 'latest.head'

    @property
    def args(self):
        return ['--key', str(self.key), '--key-head', str(self.head), '--password-stdin']

    def exists(self):
        note = '钱包文件不完整或路径异常。请先核对原有备份，勿覆盖文件。'
        require(not self.folder.is_symlink() and
                (not self.folder.exists() or self.folder.is_dir()), note)
        for path in [self.key, self.head, self.key.with_suffix('.lock')]:
            require(not path.is_symlink() and (not path.exists() or path.is_file()), note)
        for path in [self.key.with_suffix('.next'), self.key.with_suffix('.pending'),
                     self.head.with_suffix('.next')]:
            require(not path.exists() and not path.is_symlink(), note)
        require(self.key.exists() == self.head.exists(), note)
        return self.key.exists()

    def create(self, cli, data):
        require(not self.exists(), '本地已有钱包，不会重复创建。')
        self.folder.mkdir(parents=True, mode=0o700, exist_ok=True)
        report = parse_object(run_cli([*cli, 'key', 'create', *self.args], data))
        public = report.get('public_key')
        require(isinstance(public, str) and re.fullmatch(HEXDIGEST, public)
                and self.exists(), '请核对本地钱包文件。')
        return public

    def unlock(self, cli, data):
        require(self.exists(), '请先建立本地钱包。')
        public = run_cli([*cli, 'key', 'public', *self.args], data).strip()
        require(re.fullmatch(HEXDIGEST.encode(), public), '无法核对钱包地址。')
        return public.decode('ascii')


def local_wallets(primary):
    """Only locally created siblings within this exact network and currency."""
    primary.exists()
    wallets = {'默认钱包': primary}
    if primary.folder.is_dir():
        for folder in sorted(primary.folder.glob('wallet-*')):
            if re.fullmatch(r'wallet-[0-9a-f]{8}', folder.name) and not folder.is_symlink():
                wallets['钱包 ' + folder.name[7:]] = Wallet(folder)
    return wallets


def mint_output(currency, operation):
    # codec::tagged("RLD-OUTPUT-ID", currency, &(operation, 0u32)).
    require(re.fullmatch(HEXDIGEST, currency) and re.fullmatch(HEXDIGEST, operation))
    body = (b'\x85\x6dRLD-OUTPUT-ID\x72RLD-PAYMENT-CTRL-2\x58\x20'
            + bytes.fromhex(currency) + b'\x58\x20' + bytes.fromhex(operation) + b'\x00')
    return hashlib.sha256(body).hexdigest()


@dataclass(frozen=True)
class Checkpoint:
    height: int
    amount: int
    domain: str
    head: str | None = None
    reward_outputs: frozenset[str] = frozenset()

    @property
    def rld(self):
        whole, rest = divmod(self.amount, ATOMS)
        return f'{whole}.{rest:024d}'.rstrip('0').rstrip('.')

    @classmethod
    def read(cls, raw, currency, domain, previous=None, *, anchor=None, public=None):
        obj = parse_object(raw)
        height, amount = obj.get('height'), obj.get('spendable_atomic')
        note = '余额暂未核实，请稍后重试。'
        require(re.fullmatch(HEXDIGEST, domain) and obj.get('domain') == domain,
                '账户所属域与软件包不匹配，已拒绝此余额。')
        require(obj.get('currency') == currency and type(height) is int
                and 0 <= height < 2**64 and obj.get('prepared_escrow_excluded') is True
                and isinstance(obj.get('outputs'), list) and isinstance(amount, str)
                and len(amount) <= len(str(CAP_ATOMIC))
                and re.fullmatch(r'0|[1-9][0-9]*', amount)
                and int(amount) <= CAP_ATOMIC, note)
        head = obj.get('checkpoint')
        if anchor is not None:
            require(obj.get('initial_anchor') == anchor and isinstance(head, str)
                    and re.fullmatch(HEXDIGEST, head) and head != '0'*64 and height > 0,
                    '余额检查点或创世锚不匹配，当前余额未知。')
        rewards = set()
        # The CLI has verified the native receipt. A pending operation is only
        # attributed to this wallet if its exact unspent output can be identified.
        # Conservatively defer attribution if any of the wallet's funds are blocked.
        if public and head and obj.get('quarantined_atomic') == '0':
            for out in obj['outputs']:
                parts = out.get('components', [])
                if (out.get('home') == domain
                        and out.get('owner') == {'threshold': 1, 'keys': [public]}
                        and len(parts) == 1 and parts[0].get('amount') == str(REWARD_ATOMIC)
                        and isinstance(out.get('id'), str) and re.fullmatch(HEXDIGEST, out['id'])):
                    rewards.add(out['id'])
            require(len(rewards) * REWARD_ATOMIC <= int(amount), note)
        result = cls(height, int(amount), domain, head, frozenset(rewards))
        require(previous is None or result == previous or
                (result.domain == previous.domain and result.height > previous.height),
                '检查点倒退或冲突，当前余额未知。')
        return result


@dataclass(frozen=True)
class Bundle:
    cli: tuple[str, ...]
    currency: str
    api: tuple[str, ...]
    node: str
    domain: str
    network: str = 'research'
    genesis: str | None = None
    anchor: str | None = None
    genesis_path: Path | None = None
    inventory: Path | None = None

    @classmethod
    def inspect(cls, root, sealed_files):
        # The file inventory is embedded at build time, never loaded from user settings.
        if not sealed_files:
            raise MissingProfile('开发预览没有网络配置，无法开始挖矿。')
        require(set(sealed_files) in ({CLI_NAME}, PROFILE_FILES | {CLI_NAME}, REPLAY_FILES | {CLI_NAME},
                                      PINNED_RESEARCH_FILES | {CLI_NAME}, MAINNET_FILES | {CLI_NAME}))
        for name, expected in sealed_files.items():
            path = root / name
            require(path.is_file() and not path.is_symlink() and sha256(path) == expected)
        if len(sealed_files) == 1:
            raise MissingProfile('此离线包未附网络配置，挖矿和钱包均未启用。')
        # A previously sealed CLI and descriptor can agree on a retired supply.
        # Check the package denomination before opening or creating a wallet.
        descriptor = parse_object((root / 'currency.json').read_bytes())
        mainnet = 'mainnet.json' in sealed_files
        pinned = 'genesis.json' in sealed_files
        replay = 'admission.cbor' in sealed_files
        network = 'monetary' if mainnet else 'research'
        require(descriptor.get('network') == network
                and ((descriptor.get('proof') or {}).get('backend') == REPLAY_BACKEND) == replay
                and type(descriptor.get('roots')) is int and descriptor['roots'] == ROOTS
                and type(descriptor.get('slots')) is int and descriptor['slots'] == SLOTS
                and descriptor.get('atoms') == str(ATOMS)
                and descriptor.get('reward') == str(REWARD_ATOMIC)
                and descriptor.get('cap') == str(CAP_ATOMIC),
                '网络或发行参数与 v4 不匹配，已禁止挖矿。')
        manifest = parse_object((root / ('mainnet.json' if mainnet else 'research.json')).read_bytes())
        fields = PINNED_KEYS if pinned else {'node', 'currency', 'domain', 'tls_pin'}
        if replay:
            fields = fields | {'inventory_sha256'}
        require(set(manifest) == fields and
                all(isinstance(v, str) for v in manifest.values()))
        node = manifest['node']
        try:
            parts = urlsplit(node)
            port = parts.port
        except ValueError as exc:
            raise Unavailable('节点地址无效。') from exc
        require(parts.scheme == 'https' and parts.hostname and parts.path in ('', '/')
                and not (parts.query or parts.fragment or '@' in parts.netloc)
                and all(33 <= ord(c) <= 126 and c not in '\\?#' for c in node)
                and (port is None or 1 <= port <= 65535)
                and all(re.fullmatch(HEXDIGEST, manifest[k]) and manifest[k] != '0'*64
                        for k in fields - {'format', 'node'}))
        cli = (str(root / CLI_NAME),)
        if pinned:
            expected = 'rld-earth-mainnet-v4' if mainnet else 'rld-earth-research-v4'
            require(manifest['format'] == expected
                    and descriptor.get('bootstrap') == manifest['domain']
                    and manifest['currency_sha256'] == sealed_files['currency.json']
                    and manifest['genesis_sha256'] == sealed_files['genesis.json']
                    and certificate_chain(root / 'node.pem') == manifest['tls_pin'], GENESIS_NOTE)
            host = parse_object(run_cli([*cli, 'profile']))
            require(host.get('source_digest') == manifest['source_digest']
                    and isinstance(host.get('proof_profile'), dict), GENESIS_NOTE)
            proof = host['proof_profile'].copy()
            if replay:
                require(network == 'research'
                        and manifest['inventory_sha256'] == sealed_files['admission.cbor'], GENESIS_NOTE)
                proof['backend'] = REPLAY_BACKEND
            require(proof == descriptor.get('proof'), GENESIS_NOTE)
        api = ('--node', node, '--currency', str(root / 'currency.json'),
               '--tls-certificate', str(root / 'node.pem'), '--tls-pin', manifest['tls_pin'])
        return cls(cli, manifest['currency'], api, node, manifest['domain'], network,
                   manifest.get('genesis'), manifest.get('initial_anchor'),
                   root / 'genesis.json' if pinned else None,
                   root / 'admission.cbor' if replay else None)

    def check(self, workers=1):
        require(type(workers) is int and 1 <= workers <= MAX_THREADS, 'CPU 线程数超出范围。')
        args = [*self.api, '--threads', str(workers), '--expected-domain', self.domain]
        pinned = self.network == 'monetary' or self.genesis_path is not None
        if pinned:
            require(self.genesis and self.anchor and self.genesis_path, GENESIS_NOTE)
            args.extend(['--genesis', str(self.genesis_path), '--expected-genesis', self.genesis,
                         '--expected-initial-anchor', self.anchor])
        try:
            obj = parse_object(run_cli([*self.cli, 'mine-check', *args], inventory=self.inventory))
        except Unavailable as exc:
            raise Unavailable('本地网络资料、证书或创世签名校验失败。') from exc
        if pinned:
            require(obj.get('verified_genesis') == self.genesis
                    and obj.get('expected_initial_anchor') == self.anchor
                    and obj.get('initial_allocation_RLD') == '0', GENESIS_NOTE)
        require(self.network in ('research', 'monetary')
                and obj.get('network') == self.network and obj.get('currency') == self.currency
                and obj.get('expected_domain') == self.domain
                and obj.get('status') == 'configuration_checked_offline'
                and type(obj.get('threads')) is int and obj['threads'] == workers
                and obj.get('minimum_worker_memory_mib') == workers * 64
                and all(obj.get(k) is False for k in ('node_contacted', 'wallet_opened', 'mining_started')),
                '网络与程序不匹配，已禁止挖矿。')
        return args

    def balance(self, public, previous=None):
        require(re.fullmatch(HEXDIGEST, public))
        try:
            raw = run_cli([*self.cli, 'wallet', 'remote-balance', *self.api,
                           '--public-key', public], timeout=100, inventory=self.inventory)
        except Unavailable as exc:
            raise Unavailable('未取得已验证余额。请检查节点连接，或等到下一个认证检查点后重试。') from exc
        return Checkpoint.read(raw, self.currency, self.domain, previous,
                               public=public, anchor=self.anchor)


def work_rate(line):
    # Keep the CLI's exact display precision. Never infer work from a timer,
    # a queue acknowledgement or a reported balance.
    match = re.fullmatch(rb'Work rate: ((?:0|[1-9][0-9]{0,9})\.[0-9]{2}) attempts/s', line)
    return match[1].decode('ascii') if match else None


def event(line):
    if re.fullmatch(rb'Node acknowledged mint queueing: [0-9a-f]{64}; reward requires certified inclusion', line):
        return 'queued'
    if line.startswith(b'Queue acknowledgement not confirmed for '):
        return 'unknown'
    return {
        b'Waiting for scheduled issuance.': 'scheduled',
        b'No active issuance frontiers; waiting for work.': 'waiting',
        b'Work endpoint temporarily unavailable; retrying.': 'offline',
        b'Issuance frontiers available; resuming local search.': 'working',
    }.get(line)


def mine(bundle: Bundle, wallet: Wallet, workers: int, data: bytearray,
         stop: threading.Event, notify: Callable):
    """Run on a worker thread after an explicit click. The CLI owns the wallet.

    The parent holds stdin open only while the user requests mining. A crash
    closes the pipe at OS level. The CLI also exits on EOF in that case.
    """
    process = output = None
    try:
        if stop.is_set():
            return
        args = bundle.check(workers)
        if stop.is_set():
            return
        public = wallet.unlock(bundle.cli, data)
        if stop.is_set():
            return
        command = [*bundle.cli, 'mine', *args, *wallet.args, '--stop-on-stdin-eof']
        process = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                   stderr=subprocess.STDOUT,
                                   env=cli_environment(bundle.inventory),
                                   creationflags=getattr(subprocess, 'CREATE_NO_WINDOW', 0))
        process.stdin.write(data)
        process.stdin.write(b'\n')
        process.stdin.flush()
        wipe(data)
        notify('connecting', public)

        def reader():
            while line := process.stdout.readline(4096):
                line = line.rstrip(b'\r\n')
                if value := event(line):
                    op = re.match(rb'(?:Node acknowledged mint queueing: |Queue acknowledgement '
                                  rb'not confirmed for )([0-9a-f]{64})[;:]', line)
                    notify(value, op[1].decode('ascii') if op else None)
                elif rate := work_rate(line):
                    notify('rate', rate)

        output = threading.Thread(target=reader, daemon=True)
        output.start()
        while process.poll() is None:
            if stop.wait(0.1):
                process.stdin.close()
                try:
                    process.wait(4)
                except subprocess.TimeoutExpired:
                    process.terminate()
                break
        require(stop.is_set(), '挖矿进程已退出。请核对密码、网络配置和钱包。')
    finally:
        wipe(data)
        if process is not None:
            try:
                process.stdin.close()
            except OSError:
                pass
            try:
                process.wait(3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
            if output is not None and output.ident is not None:
                output.join()
            process.stdout.close()
