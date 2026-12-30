"""Export or recheck a three-block, four-validator research payment capture.

Only public protocol inputs from a fixed allowlist go into the archive. Rebuild
the verifier from the matching revision and authenticate the plan digest using
a separate record. No code from the archive is loaded or executed.
"""
import argparse
from hashlib import sha256
import io
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile, ZipInfo, ZIP_STORED

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from check_mint import check_mint
from genesis import ATOMS, Failure, identifier, private_file, require
from payments import ROLES, VALUES, verify_result

MIB = 1024 * 1024
MAX_BYTES = 64 * MIB
STATUS = ('currency', 'domain', 'height', 'checkpoint', 'journal_head',
          'latest_execution_receipt', 'protocol', 'executable_source_digest')
FIELDS = {'currency', 'domain', 'genesis', 'operations', 'outputs', 'parties',
          'payments', 'fees'}
LIMITS = {'admission.cbor': 20 * MIB, 'plan.json': 16384,
          'capture/plan.json': 16384, 'capture/COLLECTED': 128}
for role in ROLES:
    LIMITS[f'capture/{role}/status.json'] = 65536
    for stem in ('initial', 'blocks', 'credit-1', 'credit-2', 'credit-3', 'spent-2', 'spent-3'):
        LIMITS[f'capture/{role}/{stem}.cbor'] = 16 * MIB


def read(path, limit):
    require(0 < path.stat().st_size <= limit, f'Invalid size for {path.name}')
    with path.open('rb') as stream:
        data = stream.read(limit + 1)
    require(0 < len(data) <= limit, f'Changed size for {path.name}')
    return data


def unique(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), 'Duplicate JSON key')
    return obj


def parse(raw):
    return json.loads(raw.decode('utf-8'), object_pairs_hook=unique)


def validate_plan(plan):
    require(set(plan) == FIELDS and plan['payments'] == list(map(str, VALUES[1:])),
            'Expected the two standard research payments')
    for k in ('currency', 'domain', 'genesis'):
        identifier(plan[k])
    for k in ('operations', 'outputs', 'parties'):
        ids = plan[k]
        require(isinstance(ids, list) and len(ids) == 3 and all(map(identifier, ids)),
                f'Invalid {k}')
    fees = plan['fees']
    require(isinstance(fees, list) and len(fees) == 3
            and all(isinstance(f, str) and re.fullmatch(r'[1-9][0-9]{0,23}', f) for f in fees)
            and all(x > y + sum(map(int, fees)) for x, y in zip(VALUES, VALUES[1:])),
            'Invalid fees')


def public_files(work, capture):
    """Never enumerate the private work directory. Do not copy logs or keys."""
    base = (work / 'payments').resolve(strict=True)
    require(capture.resolve(strict=True).parent == base and not capture.is_symlink()
            and re.fullmatch('capture-[a-f0-9]{16}', capture.name),
            'Expected a payments.py capture')
    data = {}
    for name, limit in LIMITS.items():
        if name.startswith('capture/'):
            path = capture / name.removeprefix('capture/')
            require(path.resolve(strict=True).is_relative_to(capture.resolve()), 'External file')
        elif name == 'plan.json':
            path = base / name
        else:
            path = work / name
        raw = read(private_file(path), limit)
        if name.endswith('/status.json'):
            status = parse(raw)
            raw = json.dumps({k: status[k] for k in STATUS}, sort_keys=True).encode('ascii')
        data[name] = raw
    return data


def package(data):
    require(set(data) == set(LIMITS), 'Incomplete or unexpected evidence')
    buf = io.BytesIO()
    with ZipFile(buf, 'w') as archive:
        for name in sorted(LIMITS):
            archive.writestr(ZipInfo(name), data[name])
    require(buf.tell() <= MAX_BYTES, 'Excessive evidence size')
    return buf.getvalue()


def unpack(raw):
    require(0 < len(raw) <= MAX_BYTES, 'Unexpected archive size')
    with ZipFile(io.BytesIO(raw)) as archive:
        names = archive.namelist()
        require(len(names) == len(LIMITS) and set(names) == set(LIMITS), 'Unexpected file set')
        data = {}
        for name, limit in LIMITS.items():
            entry = archive.getinfo(name)
            require(entry.compress_type == ZIP_STORED and not entry.flag_bits
                    and 0 < entry.file_size == entry.compress_size <= limit, 'Invalid entry')
            data[name] = archive.read(entry)
    require(package(data) == raw, 'Noncanonical archive')
    return data


def accounting(fees):
    service, author, archive = map(int, fees)
    paid = service + author + archive
    # Two payments return each work-author fee to A. The archive fees are locked.
    a, b, c = VALUES
    balances = {'A': str(a - b - paid + 2 * author),
                'B': str(b - c - paid), 'C': str(c)}
    require(sum(map(int, balances.values())) + 2 * (service + archive) == ATOMS,
            'Supply conservation mismatch')
    return dict(expected_spendable_atomic=balances, service_atomic=str(2 * service),
                reserved_atomic=str(2 * archive))


def verify(raw, expected_plan, verifier):
    data = unpack(raw)
    require(data['plan.json'] == data['capture/plan.json']
            and sha256(data['plan.json']).hexdigest() == identifier(expected_plan),
            'Plan does not match the retained digest')
    plan = parse(data['plan.json'])
    validate_plan(plan)
    statuses = [parse(data[f'capture/{role}/status.json']) for role in ROLES]
    for status in statuses:
        require(set(status) == set(STATUS) and status['protocol'] == 'RLD-PAYMENT-CTRL-5'
                and status['currency'] == plan['currency'] and status['domain'] == plan['domain']
                and status['height'] == status['latest_execution_receipt'] == 3
                and identifier(status['checkpoint']) and identifier(status['journal_head'])
                and identifier(status['executable_source_digest']), 'Invalid public status')
    require(statuses[0]['executable_source_digest'] == statuses[1]['executable_source_digest']
            and statuses[0]['checkpoint'] == statuses[1]['checkpoint']
            and statuses[0]['journal_head'] != statuses[1]['journal_head'], 'Conflicting status')
    verifier = verifier.resolve(strict=True)
    with tempfile.TemporaryDirectory(prefix='rld-replay-') as temp:
        folder = Path(temp)
        for name, content in data.items():
            dest = folder / name
            dest.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            dest.write_bytes(content)
        proc = subprocess.run([verifier, '--plan', 'plan.json', '--capture', 'capture'],
                              env=dict(PATH=os.defpath, HOME=temp, TMPDIR=temp,
                                       RLD_PUBLIC_INVENTORY=str(folder / 'admission.cbor')),
                              cwd=folder, stdin=subprocess.DEVNULL, capture_output=True, timeout=600)
        require(proc.returncode == 0, 'Native settlement replay rejected the capture')
        result = parse(proc.stdout)
    checkpoints = result['checkpoints']
    require(isinstance(checkpoints, list) and len(checkpoints) == 3
            and all(map(identifier, checkpoints)) and len(set(checkpoints)) == 3
            and checkpoints[-1] == statuses[0]['checkpoint'], 'Invalid checkpoints')
    verify_result(result, plan, checkpoints)
    mint = check_mint(data['capture/validator/blocks.cbor'], plan)
    require(mint == check_mint(data['capture/observer/blocks.cbor'], plan),
            'Different signed work')
    return dict(archive_sha256=sha256(raw).hexdigest(), plan_sha256=expected_plan, mint=mint,
                reported_source_digest=statuses[0]['executable_source_digest'],
                inventory_sha256=sha256(data['admission.cbor']).hexdigest(),
                **accounting(plan['fees']), **result)


def check_online(record, report):
    """Before export, match both live wallet observations to the cold replay."""
    require(record['status'] == 'VERIFIED_RESEARCH_REPLAY' and record['full_replay'] is True
            and record['balances_atomic'] == report['expected_spendable_atomic']
            and record['mainnet_qualified'] is False
            and record['operator_independence_verified'] is False
            and all(record[k] == report[k] for k in
                    ('scope', 'currency', 'genesis', 'operations', 'outputs', 'checkpoints',
                     'issued_atomic', 'payments_atomic', 'fees_per_payment_atomic')),
            'Live wallet balances or settlement differ from independent replay')


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument('--verifier', required=True, type=Path, help='Trusted settlement binary')
    parser.add_argument('--archive', required=True, type=Path)
    sub = parser.add_subparsers(required=True, dest='action')
    export = sub.add_parser('export')
    export.add_argument('--work', required=True, type=Path)
    export.add_argument('--payment-result', required=True, type=Path,
                        help='Complete stdout JSON from a successful payments.py run')
    check = sub.add_parser('verify')
    check.add_argument('--plan-sha256', required=True)
    args = parser.parse_args()
    if args.action == 'export':
        record = parse(read(args.payment_result, 65536))
        data = public_files(args.work, Path(record['capture']))
        raw = package(data)
        result = verify(raw, sha256(data['plan.json']).hexdigest(), args.verifier)
        check_online(record, result)
        with args.archive.open('xb') as out:
            out.write(raw)
    else:
        result = verify(read(args.archive, MAX_BYTES), args.plan_sha256, args.verifier)
    print(json.dumps(result, indent=2, sort_keys=True))


if __name__ == '__main__':
    os.umask(0o077)
    try:
        main()
    except (BadZipFile, Failure, KeyError, OSError, TypeError, ValueError,
            RecursionError, subprocess.SubprocessError) as exc:
        sys.exit(f'Evidence check stopped: {exc}')
