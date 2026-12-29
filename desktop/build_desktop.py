"""Build and check a sealed desktop candidate. Does not sign or publish it."""
import argparse
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from client import (Bundle, CLI_NAME, MAINNET_FILES, PINNED_RESEARCH_FILES, PROFILE_FILES, REPLAY_FILES, certificate_chain,
                    require, run_cli, sha256)
from payload import pack_payload

HERE = Path(__file__).resolve().parent
APP = 'RldcoinResearch'


def stage(source, cli, profile, *, mainnet=None, manifest_sha256=None):
    require((mainnet is None) == (manifest_sha256 is None)
            and (mainnet is None or profile is None),
            'A mainnet build requires its own profile and independently verified manifest digest.')
    source.mkdir()
    require(cli.is_file())
    shutil.copy2(cli, source / CLI_NAME)
    require(b'--stop-on-stdin-eof' in run_cli([str(source / CLI_NAME), 'mine', '--help']))
    folder = mainnet if mainnet is not None else profile
    if folder is not None:
        expected = MAINNET_FILES if mainnet is not None else PROFILE_FILES
        if mainnet is None and (folder / 'genesis.json').exists():
            expected = REPLAY_FILES if (folder / 'admission.cbor').exists() else PINNED_RESEARCH_FILES
        require(folder.is_dir() and not folder.is_symlink()
                and {p.name for p in folder.iterdir()} == expected,
                'Only reviewed public profile files may be packaged.')
        for name in expected:
            original = folder / name
            require(original.is_file() and not original.is_symlink())
            shutil.copy2(original, source / name)
        sealed = {p.name: sha256(p) for p in source.iterdir()}
        if mainnet is not None:
            require(sealed['mainnet.json'] == manifest_sha256,
                    'The supplied release digest does not match the mainnet manifest.')
        certificate_chain(source / "node.pem")
        Bundle.inspect(source, sealed).check()


def build(cli, output, profile=None, *, mainnet=None, manifest_sha256=None):
    mac = sys.platform == 'darwin'
    app = 'RldcoinMiner' if mainnet is not None else APP
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='rld-build-') as work:
        root = Path(work).resolve()
        source, dist = root / 'runtime', root / 'dist'
        stage(source, cli, profile, mainnet=mainnet, manifest_sha256=manifest_sha256)
        sealed, digest = pack_payload(source, root / 'runtime.zip')
        (root / '_desktop_release.py').write_text(
            f'SEALED = {sealed!r}\nDIGEST = {digest!r}\n', encoding='utf-8')
        subprocess.run([
            sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean', '--noupx',
            '--onedir' if mac else '--onefile', '--windowed', '--name', app,
            '--paths', str(root), '--hidden-import', '_desktop_release',
            '--add-data', 'runtime.zip:.', str(HERE / 'app.py'),
        ], cwd=root, check=True)
        suffix = 'mainnet' if mainnet is not None else 'offline' if profile is None else 'research'
        target = output / f'{app}-{platform.system()}-{platform.machine()}-{suffix}.zip'
        # Check the recovered artifact, including native file modes, app layout
        # and resource symlinks. A build-directory-only check can miss these.
        recovered = root / 'unpacked candidate'
        recovered.mkdir()
        if mac:
            package = dist / f'{app}.app'
            subprocess.run(['ditto', '-c', '-k', '--keepParent', str(package), str(target)],
                           check=True)
            subprocess.run(['ditto', '-x', '-k', str(target), str(recovered)], check=True)
            exe = recovered / package.name / 'Contents' / 'MacOS' / app
        else:
            original = dist / (app + ('.exe' if sys.platform == 'win32' else ''))
            with ZipFile(target, 'w') as archive:
                archive.write(original, original.name)
            with ZipFile(target) as archive:
                exe = Path(archive.extract(original.name, recovered))
                if sys.platform != 'win32':
                    mode = archive.getinfo(original.name).external_attr >> 16
                    require(mode & 0o100)
                    exe.chmod(mode & 0o777)
            require(sha256(exe) == sha256(original))
        subprocess.run([str(exe), '--smoke-check'], check=True, timeout=120)
        (output / (target.name + '.sha256')).write_text(
            f'{sha256(target)}  {target.name}\n', encoding='utf-8')
        print('Unsigned desktop candidate:', target.name)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cli', type=Path, default=Path('target/release') / CLI_NAME)
    parser.add_argument('--output', type=Path, default=Path('target/desktop'))
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--research-dir', type=Path, help='Reviewed public research profile.')
    mode.add_argument('--mainnet-dir', type=Path, help='Reviewed public monetary profile.')
    parser.add_argument('--mainnet-manifest-sha256',
                        help='Mainnet only, SHA-256 from an independently authenticated release.')
    args = parser.parse_args()
    if (args.mainnet_dir is None) != (args.mainnet_manifest_sha256 is None):
        parser.error('Supply --mainnet-dir and --mainnet-manifest-sha256 together.')
    build(args.cli.resolve(), args.output.resolve(), args.research_dir,
          mainnet=args.mainnet_dir, manifest_sha256=args.mainnet_manifest_sha256)
