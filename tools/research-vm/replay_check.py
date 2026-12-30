"""Rebuild a rotated lab ledger using only its public inventory, history and tip.

Every run uses an empty temporary folder. No live process, wallet or private
node storage is opened. The caller retains the genesis and terminal IDs.
"""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile

if __name__ == '__main__':
    sys.path.insert(0, str(Path(__file__).resolve().parent))
from genesis import identifier, load, private_file, require


def copy(source, dest, limit):
    require(0 < private_file(source).stat().st_size <= limit, 'Unexpected public object size')
    shutil.copyfile(source, dest, follow_symlinks=False)


def rehearse(verifier, work, genesis, checkpoint, folder):
    initial = load(work / 'initialized.json')
    report = load(work / 'rotation.json')
    require(initial['genesis'] == report['genesis'] == identifier(genesis)
            and initial['currency'] == report['currency'] and report['checkpoint'] == identifier(checkpoint)
            and report['network'] == initial['network'] == 'research', 'Unmatched ledger anchors')
    epoch = report['epoch']
    require(type(epoch) is int and epoch == len(report['checks']) > 0, 'Missing successor list')
    mib = 1024 * 1024
    copy(work / 'currency.json', folder / 'currency.json', mib)
    copy(work / 'admission.cbor', folder / 'admission.cbor', 20 * mib)
    copy(work / f'e{epoch}-certificate.cbor', folder / 'tip.cbor', 16 * mib)
    successor = folder / 'v5-inventories'
    segments = folder / 'v5-segments'
    successor.mkdir(mode=0o700)
    segments.mkdir(mode=0o700)
    for i, row in enumerate(report['checks'], 1):
        require(row['epoch'] == i, 'Out-of-order committee')
        name = identifier(row['configuration']) + '.cbor'
        copy(work / successor.name / name, successor / name, 20 * mib)
    for src in sorted((work / segments.name).glob('*.cbor')):
        digest = identifier(src.stem)
        copy(src, segments / src.name, mib)
        require(sha256((segments / src.name).read_bytes()).hexdigest() == digest, 'Bad segment digest')

    cmd = [verifier, '--currency', 'currency.json', '--currency-id', initial['currency'],
           '--genesis', genesis, '--checkpoint', checkpoint, '--certificate', 'tip.cbor']

    def run(argv, success):
        child = subprocess.run(argv, cwd=folder, capture_output=True, timeout=600,
                               stdin=subprocess.DEVNULL,
                               env={'PATH': os.defpath, 'RLD_PUBLIC_INVENTORY': str(folder / 'admission.cbor')})
        if success:
            require(child.returncode == 0 and json.loads(child.stdout) == report['checks'][-1],
                    'Replayed ledger differs from node result')
        else:
            require(child.returncode == 1 and not child.stdout, 'Expected an explicit verification error')

    run(cmd, True)
    bad = cmd.copy()
    bad[bad.index('--checkpoint') + 1] = '0' * 64
    run(bad, False)
    checks = ['wrong_checkpoint']
    missing = [folder / 'admission.cbor', successor / (report['checks'][0]['configuration'] + '.cbor')]
    if report['height'] > 16:
        # Different valid signer quorums can produce multiple public segment
        # objects at the same height. Remove the archive, not an arbitrary file.
        missing.append(segments)
    for file in missing:
        held = file.with_suffix('.unavailable')
        file.rename(held)
        try:
            run(cmd, False)
            kind = 'genesis_inventory' if file.name == 'admission.cbor' else (
                file.name if held.is_dir() else file.parent.name)
            checks.append('missing_' + kind)
        finally:
            held.rename(file)
    run(cmd, True)
    return dict(verified=True, network='research', height=report['height'], epoch=epoch,
                checkpoint=checkpoint, genesis=genesis, source_digest=report['source_digest'],
                state_root=report['state_root'], rejected=checks, restored=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--verifier', type=Path, required=True)
    parser.add_argument('--work', type=Path, required=True)
    parser.add_argument('--genesis', required=True)
    parser.add_argument('--checkpoint', required=True)
    args = parser.parse_args()
    with tempfile.TemporaryDirectory() as temp:
        return rehearse(args.verifier.resolve(strict=True), args.work.resolve(strict=True),
                        args.genesis, args.checkpoint, Path(temp))


if __name__ == '__main__':
    os.umask(0o077)
    print(json.dumps(main(), indent=2, sort_keys=True))
