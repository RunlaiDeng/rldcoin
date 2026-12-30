"""Build and check a sealed desktop candidate. Does not sign or publish it."""
import argparse
import platform
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile

from client import Bundle, CLI_NAME, PROFILE_FILES, require, run_cli, sha256
from prepare_profile import checked_profile, checked_certificate
from payload import pack_payload

HERE = Path(__file__).resolve().parent
APP = 'RldcoinResearch'


def stage(source, cli, profile):
    source.mkdir()
    require(cli.is_file() and not cli.is_symlink())
    shutil.copy2(cli, source / CLI_NAME)
    checked_profile(source / CLI_NAME)
    require(b'--stop-on-stdin-eof' in run_cli([str(source / CLI_NAME), 'mine', '--help']))
    if profile is not None:
        require(profile.is_dir() and not profile.is_symlink()
                and {p.name for p in profile.iterdir()} == PROFILE_FILES,
                'Only the complete public V5 research profile may be packaged.')
        for name in PROFILE_FILES:
            original = profile / name
            require(original.is_file() and not original.is_symlink())
            shutil.copy2(original, source / name)
        checked_certificate(source / 'node.pem')
        sealed = {p.name: sha256(p) for p in source.iterdir()}
        Bundle.inspect(source, sealed).check()


def build(cli, output, profile=None):
    mac = sys.platform == 'darwin'
    app = APP
    output.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix='rld-build-') as work:
        root = Path(work).resolve()
        source, dist = root / 'runtime', root / 'dist'
        stage(source, cli, profile)
        sealed, digest = pack_payload(source, root / 'runtime.zip')
        (root / '_desktop_release.py').write_text(
            f'SEALED = {sealed!r}\nDIGEST = {digest!r}\n', encoding='utf-8')
        subprocess.run([
            sys.executable, '-m', 'PyInstaller', '--noconfirm', '--clean', '--noupx',
            '--onedir' if mac else '--onefile', '--windowed', '--name', app,
            '--paths', str(root), '--hidden-import', '_desktop_release',
            '--add-data', 'runtime.zip:.', str(HERE / 'app.py'),
        ], cwd=root, check=True)
        suffix = 'offline' if profile is None else 'research'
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
    parser.add_argument('--research-dir', type=Path, help='Reviewed public V5 research profile.')
    args = parser.parse_args()
    build(args.cli.resolve(), args.output.resolve(), args.research_dir)
