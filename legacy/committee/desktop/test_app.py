"""Drive the actual controller, including queue and stop behavior, without mining."""
from pathlib import Path
import os
import sys
import tempfile
import time
import tkinter as tk
import unittest
from unittest.mock import Mock, patch
import app
from client import (ATOMS, Bundle, CLI_NAME, Checkpoint, MissingProfile, Unavailable, Wallet,
                    local_wallets, mint_output, passphrase)
from payload import pack_payload, unpack_payload
from test_client import STUB, CURRENCY, DOMAIN, PUB, stub_bundle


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

    def set(self, value):
        self.value = value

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
        self.bundle = stub_bundle((sys.executable, str(mock_cli)), base)
        self.wallet = Wallet(base / 'wallet')
        ui = self.ui = app.Desktop.__new__(app.Desktop)
        for field in ('root', 'wallet_label', 'account', 'another', 'badge', 'amount',
                      'network', 'heading', 'detail', 'count',
                      'button', 'backup', 'repeat', 'refresh', 'workers', 'summary', 'notice', 'speed'):
            setattr(ui, field, Widget())
        ui.workers.value = '1'
        ui.inputs = [Widget(), Widget()]
        ui.has_wallet = ui.closing = ui.refreshing = False
        ui.stop = ui.public = ui.bundle = ui.checkpoint = ui.wallet = None
        ui.events = app.queue.Queue()
        ui.state = 'checking'
        ui.reset_submissions()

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
        self.ui.handle('setup', MissingProfile('测试'))
        self.assertEqual(self.ui.state, 'blocked')
        self.ui.primary()
        self.assertEqual(self.ui.button['state'], 'disabled')
        self.assertIsNone(self.ui.stop)

    def test_non_research_bundle_cannot_enable_wallet(self):
        from dataclasses import replace
        self.ui.handle('setup', (replace(self.bundle, network='monetary'), self.wallet, False))
        self.assertEqual(self.ui.state, 'setup_error')
        self.assertEqual(self.ui.button['state'], 'disabled')
        self.assertIsNone(self.ui.bundle)

    def test_setup_error_is_distinct_from_offline_preview(self):
        self.ui.handle('setup', Unavailable('本地钱包文件不完整'))
        self.assertEqual(self.ui.state, 'setup_error')
        self.assertEqual(self.ui.detail['text'], '本地钱包文件不完整')
        self.assertEqual(self.ui.button['state'], 'disabled')

    def test_primary_and_additional_wallet_never_share_a_displayed_balance(self):
        ui = self.ui
        self.wallet.create(self.bundle.cli, passphrase('test phrase'))
        ui.handle('setup', (self.bundle, self.wallet, True))
        self.assertIn('无货币价值', ui.badge['text'])
        ui.identify(PUB)
        ui.handle('balance', (PUB, Checkpoint(4, ATOMS, DOMAIN)))
        ui.handle('unknown', DOMAIN)
        ui.inputs[0].value = 'do not carry over'
        ui.add_wallet()
        self.assertFalse(ui.has_wallet)
        self.assertFalse(ui.pending)
        self.assertEqual(ui.inputs[0].get(), '')
        self.assertIsNone(ui.public)
        self.assertIsNone(ui.checkpoint)
        self.assertIn('—', ui.amount['text'])
        self.assertFalse(ui.wallet.exists())
        ui.inputs[0].value = ui.inputs[1].value = 'test phrase'
        with patch.object(ui, 'explain'):
            ui.primary()
            self.until(lambda: ui.has_wallet)
        self.assertIsNone(ui.stop)
        self.assertEqual(len(local_wallets(self.wallet)), 2)
        self.assertNotEqual(ui.wallet, self.wallet)
        ui.account.set('默认钱包')
        ui.select_wallet()
        self.assertEqual(ui.wallet, self.wallet)
        self.assertTrue(ui.has_wallet)

    def test_queued_reward_checked_only_via_matching_verified_output(self):
        from threading import Event
        ui = self.ui
        self.wallet.create(self.bundle.cli, passphrase('test phrase'))
        ui.handle('setup', (self.bundle, self.wallet, True))
        self.assertIn('V5 研究版', ui.badge['text'])
        self.assertIsNone(ui.stop)
        ui.stop = Event()
        ui.handle('connecting', PUB)
        ui.handle('working', None)
        self.assertEqual(ui.account['state'], 'disabled')
        ui.handle('queued', DOMAIN)
        self.assertIsNone(ui.latest_credit)
        ui.handle('balance', (PUB, Checkpoint(4, ATOMS, DOMAIN)))
        self.assertIsNone(ui.latest_credit)
        self.assertIn('暂未核实奖励', ui.count['text'])
        credit = Checkpoint(5, ATOMS, DOMAIN, '3'*64, frozenset({mint_output(CURRENCY, DOMAIN)}))
        with patch.object(Bundle, 'balance', return_value=credit) as confirmed:
            ui.next_check = 0
            ui.poll()
            self.until(lambda: not ui.refreshing)
            confirmed.assert_called_once()
            self.assertEqual(ui.latest_credit, (DOMAIN, 5))
            self.assertFalse(ui.pending)
            self.assertIn('已核实奖励', ui.count['text'])
            ui.handle('unknown', PUB)
            ui.next_check = 0
            ui.primary()
            ui.poll()
            self.assertTrue(ui.stop.is_set())
            confirmed.assert_called_once()
        ui.handle('finished', None)
        self.assertEqual(ui.account['state'], 'readonly')

    def test_reopen_check_snapshot_and_clear_unused_input(self):
        ui = self.ui
        pub = self.wallet.create(self.bundle.cli, passphrase('test phrase'))
        ui.handle('setup', (self.bundle, self.wallet, True))
        self.assertIn('尚未连接', ui.detail['text'])
        ui.inputs[0].value = 'test phrase'
        ui.balance()
        self.until(lambda: not ui.refreshing)
        self.assertEqual(ui.public, pub)
        self.assertEqual(ui.state, 'ready')
        self.assertIn('余额快照', ui.detail['text'])
        self.assertIn(DOMAIN[:10], ui.summary['text'])
        ui.inputs[0].value = ui.inputs[1].value = 'must be cleared'
        ui.balance()
        self.until(lambda: not ui.refreshing)
        self.assertEqual([entry.get() for entry in ui.inputs], ['', ''])
        ui.primary()
        self.assertIsNone(ui.stop)

    def test_macos_quit_and_unexpected_loop_end_both_stop(self):
        from threading import Event
        for platform in ('aqua', 'win32', 'x11'):
            window, ui = Mock(), self.ui
            ui.stop = Event()
            window.tk.call.return_value = platform
            window.mainloop.side_effect = RuntimeError('window destroyed')
            with patch('app.Desktop', return_value=ui):
                with self.assertRaises(RuntimeError):
                    app.run_window(window)
            if platform == 'aqua':
                window.createcommand.assert_called_once_with('::tk::mac::Quit', ui.close)
            self.assertTrue(ui.stop.is_set())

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
            ui = app.Desktop(root, loader=lambda: MissingProfile('未配置'))
            end = time.monotonic() + 5
            while ui.state != 'blocked' and time.monotonic() < end:
                root.update()
                time.sleep(.01)
            self.assertTrue(ui.button.instate(['disabled']))
            ui.handle('setup', (stub_bundle(('not-run',), Path('not-used')),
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
