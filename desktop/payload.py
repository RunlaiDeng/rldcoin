"""Preserve the exact preflighted CLI bytes across native app bundlers."""
from __future__ import annotations

import shutil
from zipfile import ZipFile

from client import (CLI_NAME, MAINNET_FILES, PINNED_RESEARCH_FILES, PROFILE_FILES,
                    REPLAY_FILES, require, sha256)


def check_inventory(names):
    require(names in ({CLI_NAME}, {CLI_NAME} | PROFILE_FILES, {CLI_NAME} | PINNED_RESEARCH_FILES,
                      {CLI_NAME} | MAINNET_FILES, {CLI_NAME} | REPLAY_FILES))


def pack_payload(root, destination):
    names = {item.name for item in root.iterdir()}
    check_inventory(names)
    sealed = {}
    with ZipFile(destination, 'x') as archive:
        for name in sorted(names):
            source = root / name
            require(source.is_file() and not source.is_symlink())
            sealed[name] = sha256(source)
            archive.write(source, name)
    return sealed, sha256(destination)


def unpack_payload(payload, sealed, digest, folder):
    require(sha256(payload) == digest)
    check_inventory(set(sealed))
    with ZipFile(payload) as archive:
        require(sorted(archive.namelist()) == sorted(sealed))
        for name, expected in sealed.items():
            target = folder / name
            with archive.open(name) as source, target.open('xb') as dest:
                shutil.copyfileobj(source, dest)
            require(sha256(target) == expected)
    (folder / CLI_NAME).chmod(0o700)
    return folder, sealed
