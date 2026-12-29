"""Drive the actual controller, including queue and stop behavior, without mining."""
from pathlib import Path
import os
import sys
import tempfile
import time
import tkinter as tk
import unittest
from unittest.mock import patch
import app
from client import Bundle, CLI_NAME, Unavailable, Wallet
from payload import pack_payload, unpack_payload
from test_client import STUB, CURRENCY


class PayloadTests(unittest.TestCase):
    def test_digests_and_no_extra_files(self):
        with tempfile.TemporaryDirectory() as temp:
            top = Path(temp)
            src, dest, archive = top/'src', top/'dest', top/'runtime.zip'
            src.mkdir()
            dest.mkdir()
            (src/CLI_NAME).write_bytes(b'plain file')
            sealed, digest = pack_payload(src, archive)
            unpack_payload(archive, sealed, digest, dest)
            self.assertEqual((dest/CLI_NAME).read_bytes(), b'plain file')
            (src/'unexpected').touch()
            with self.assertRaises(Unavailable):
                pack_payload(src, top/'unexpected.zip')
            archive.write_bytes(b'changed')
            with self.assertRaises(Unavailable):
                unpack_payload(archive, sealed, digest, dest)


class Widget(dict):
    """Minimal headless substitute for the callbacks' widget values."""
    def configure(self, **kw):
        self.update(kw)

    def get(self):
        return self.value

    def delete(self, *args):
        self.value = ''

    def pack(self, **kw):
        pass

    def pack_forget(self):
        pass

    def after(self, *_):
        pass

    def destroy(self):
        self.closed = True


class ControllerTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        base = Path(temp.name)
        mock_cli = base / 'fake_cli.py'
        mock_cli.write_text(STUB, encoding='utf-8')
        self.bundle = Bundle((sys.executable, str(mock_cli)), CURRENCY, ('--node', 'https://test.invalid'), 'https://test.invalid')
        self.wallet = Wallet(base / 'wallet')
        ui = self.ui = app.Desktop.__new__(app.Desktop)
        for field in ('root', 'wallet_label', 'amount', 'network', 'heading', 'detail', 'count',
                      'button', 'backup', 'repeat', 'refresh', 'workers', 'summary', 'notice', 'speed'):
            setattr(ui, field, Widget())
        ui.workers.value = '1'
        ui.inputs = [Widget(), Widget()]
        ui.has_wallet = ui.closing = ui.refreshing = False
        ui.stop = ui.public = ui.bundle = ui.checkpoint = ui.wallet = None
        ui.events = app.queue.Queue()
        ui.state = 'checking'
        ui.queued = 0

    def tearDown(self):
        if self.ui.stop:
            self.ui.stop.set()

    def until(self, predicate):
        end = time.monotonic() + 15
        while not predicate() and time.monotonic() < end:
            self.ui.poll()
            time.sleep(.02)
        self.assertTrue(predicate())

    def test_no_profile_means_no_start(self):
        self.ui.handle('setup', Unavailable('测试'))
        self.ui.primary()
        self.assertEqual(self.ui.button['state'], 'disabled')
        self.assertIsNone(self.ui.stop)

    def test_setup_create_start_balance_close(self):
        ui = self.ui
        ui.handle('setup', (self.bundle, self.wallet, False))
        self.assertFalse(self.wallet.exists())
        ui.inputs[0].value, ui.inputs[1].value = 'test phrase', 'different'
        ui.primary()
        self.assertFalse(self.wallet.exists())
        ui.inputs[0].value = ui.inputs[1].value = 'test phrase'
        with patch.object(ui, 'explain') as reminder:
            ui.primary()
            self.until(lambda: ui.has_wallet)
            reminder.assert_called_once()
        self.assertIsNone(ui.stop)
        self.assertEqual(ui.inputs[0].get(), '')
        ui.inputs[0].value = 'test phrase'
        ui.primary()
        self.until(lambda: ui.queued == 1)
        self.assertIsNone(ui.checkpoint)
        self.assertEqual(ui.state, 'working')
        self.assertEqual(ui.speed['text'], '5.37 次尝试/秒')
        ui.handle('offline', None)
        self.assertEqual(ui.speed['text'], '0.00 次尝试/秒')
        ui.handle('rate', '9.91')
        self.assertEqual(ui.speed['text'], '0.00 次尝试/秒')
        ui.handle('working', None)
        ui.handle('rate', '2.53')
        ui.balance()
        self.until(lambda: ui.checkpoint is not None)
        self.assertEqual(ui.checkpoint.amount, 1)
        self.assertEqual(ui.checkpoint.height, 2)
        ui.close()
        self.until(lambda: getattr(ui.root, 'closed', False))
        self.assertTrue(self.wallet.key.with_suffix('.stopped').is_file())
        self.assertEqual(ui.speed['text'], '0.00 次尝试/秒')


@unittest.skipIf(sys.platform.startswith('linux') and not os.environ.get('DISPLAY'),
                 'Needs an X display. Linux desktop CI runs under xvfb-run.')
class NativeWindow(unittest.TestCase):
    def test_preview_locked_and_ready_with_stub_wallet(self):
        root = tk.Tk()
        root.withdraw()
        try:
            ui = app.Desktop(root, loader=lambda: Unavailable('未配置'))
            end = time.monotonic() + 5
            while ui.state != 'blocked' and time.monotonic() < end:
                root.update()
                time.sleep(.01)
            self.assertTrue(ui.button.instate(['disabled']))
            ui.handle('setup', (Bundle(('not-run',), CURRENCY, ('--node', 'https://test.invalid'), 'https://test.invalid'),
                                Wallet(Path('not-used')), False))
            root.update_idletasks()
            self.assertFalse(ui.button.instate(['disabled']))
            self.assertTrue(ui.refresh.instate(['disabled']))
            self.assertEqual(ui.workers.get(), '1')
            ui.inputs[0].insert(0, 'x')
            ui.inputs[1].insert(0, 'mismatch')
            ui.button.invoke()
            self.assertEqual(ui.state, 'error')
            self.assertEqual(ui.inputs[0].get(), '')
        finally:
            root.destroy()
