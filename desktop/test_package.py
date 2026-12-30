"""Check package paths and archive recovery. Native build jobs test real binaries."""
import contextlib
import io
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import zipfile

import build_desktop as builder
import client


class PackageTests(unittest.TestCase):
    def test_archive_is_reopened_before_smoke_check(self):
        for platform, system in [('linux', 'Linux'), ('win32', 'Windows'), ('darwin', 'Darwin')]:
            # NTFS and Python's Windows chmod do not expose executable bits.
            # The real Linux and macOS jobs check the Unix archive mode.
            if platform == 'linux' and os.name == 'nt':
                continue
            with self.subTest(platform=platform), tempfile.TemporaryDirectory() as work:
                top = Path(work)
                name = 'rld.exe' if platform == 'win32' else 'rld'
                cli = top / name
                cli.write_bytes(b'non-executable fixture')
                app = builder.APP
                expected = {
                    'win32': Path(app + '.exe'),
                    'linux': Path(app),
                    'darwin': Path(app + '.app') / 'Contents' / 'MacOS' / app,
                }[platform]
                calls = []

                def external(args, **kw):
                    if 'PyInstaller' in args:
                        self.assertIn('--onedir' if platform == 'darwin' else '--onefile', args)
                        base = Path(kw['cwd'])
                        self.assertTrue((base / '_desktop_release.py').is_file())
                        self.assertTrue((base / 'runtime.zip').is_file())
                        exe = base / 'dist' / expected
                        exe.parent.mkdir(parents=True)
                        exe.write_bytes(b'candidate fixture')
                        exe.chmod(0o755)
                    elif args[:2] == ['ditto', '-c']:
                        with zipfile.ZipFile(args[-1], 'w') as archive:
                            archive.write(Path(args[-2]).parent / expected, expected.as_posix())
                    elif args[:2] == ['ditto', '-x']:
                        with zipfile.ZipFile(args[-2]) as archive:
                            archive.extract(expected.as_posix(), args[-1])
                    else:
                        self.assertEqual(args[1:], ['--smoke-check'])
                        recovered = Path(args[0])
                        self.assertIn('unpacked candidate', recovered.parts)
                        self.assertTrue(recovered.is_file())
                        self.assertEqual(recovered.read_bytes(), b'candidate fixture')
                        self.assertEqual(recovered.parts[-len(expected.parts):], expected.parts)
                        calls.append(recovered)

                with (patch.object(builder.sys, 'platform', platform),
                      patch.object(builder.platform, 'system', return_value=system),
                      patch.object(builder.platform, 'machine', return_value='test'),
                      patch.object(builder, 'CLI_NAME', name),
                      patch('payload.CLI_NAME', name),
                      patch.object(builder, 'checked_profile'),
                      patch.object(builder, 'run_cli', return_value=b'--stop-on-stdin-eof'),
                      patch.object(builder.subprocess, 'run', side_effect=external),
                      contextlib.redirect_stdout(io.StringIO())):
                    builder.build(cli, top / 'result')
                self.assertEqual(len(calls), 1)
                artifact = top / 'result' / f'{app}-{system}-test-offline.zip'
                self.assertEqual(artifact.with_suffix('.zip.sha256').read_text().split()[0],
                                 client.sha256(artifact))


if __name__ == '__main__':
    unittest.main()
