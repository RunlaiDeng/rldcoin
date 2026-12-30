"""Rldcoin desktop miner. The only start path is an explicit UI action."""
from pathlib import Path
import queue
import secrets
import sys
import threading
import tempfile
import time
from functools import cache
from payload import unpack_payload
import tkinter as tk
from tkinter import font, messagebox, ttk

from client import (Bundle, CLI_NAME, MAX_THREADS, MissingProfile, Unavailable, Wallet,
                    local_wallets, mine, mint_output, passphrase, profile_dir, require, run_cli, v5_profile, wipe)

INK, MUTED, CANVAS, CARD = '#182543', '#51637d', '#edf2f7', '#ffffff'
NAVY, ICE, MINT, ACCENT, RUST = '#122648', '#bbd2eb', '#72ebcf', '#006957', '#a33422'
STATES = {
    'scheduled': '等待发行开始', 'setup_error': '本地检查未通过',
    'balance_check': '正在核对域内余额',
    'checking': '正在核对软件包', 'blocked': '网络尚未配置', 'new': '创建本地钱包',
    'ready': '准备就绪', 'creating': '正在创建本地钱包', 'starting': '正在解锁钱包',
    'connecting': '正在请求任务', 'working': '正在进行 CPU 挖矿', 'waiting': '等待可用任务',
    'offline': '节点暂不可用，正在重试', 'stopping': '正在停止挖矿', 'stopped': '挖矿已停止',
    'error': '操作未完成',
}


@cache
def packaged():
    if not getattr(sys, 'frozen', False):
        raise MissingProfile('开发预览没有网络配置，无法开始挖矿。')
    from _desktop_release import SEALED, DIGEST
    # Never look on PATH or in an adjacent user-editable configuration folder.
    packaged.runtime = tempfile.TemporaryDirectory(prefix='rld-', ignore_cleanup_errors=True)
    return unpack_payload(Path(sys._MEIPASS) / 'runtime.zip', SEALED, DIGEST,
                          Path(packaged.runtime.name))


def setup():
    bundle = Bundle.inspect(*packaged())
    bundle.check()
    wallet = Wallet(profile_dir(bundle.currency, bundle.network))
    return bundle, wallet, wallet.exists()


def draw_orbit(c):
    # A fixed illustration. It is not a network or mining activity indicator.
    for x, y in ((17, 53), (39, 22), (169, 24), (188, 100), (66, 125), (128, 5)):
        c.create_oval(x, y, x+2, y+2, fill='#718ebc', outline='')
    c.create_oval(58, 18, 156, 116, fill='#234370', outline='#5476a3')
    c.create_oval(76, 36, 138, 98, fill='#32728b', outline='')
    c.create_oval(87, 47, 127, 87, fill=MINT, outline='')
    c.create_arc(87, 47, 127, 87, start=46, extent=180, fill='#ccfff2', outline='')
    c.create_line(6, 103, 90, 79, 173, 45, 207, 22, smooth=True, fill=ICE, width=2)
    c.create_oval(165, 37, 177, 49, fill='#ffbe7d', outline=NAVY, width=2)


class Desktop:
    def __init__(self, root, loader=setup):
        self.root = root
        root.title('Rldcoin   /   桌面挖矿')
        root.configure(bg=CANVAS)
        root.protocol('WM_DELETE_WINDOW', self.close)
        self.events = queue.Queue()
        self.bundle = self.wallet = self.public = self.checkpoint = self.stop = None
        self.closing = self.has_wallet = self.refreshing = False
        self.accounts = {}
        self.reset_submissions()
        self.state = 'checking'
        self.inputs = []
        faces = set(font.families())
        self.face = next((s for s in (
            'PingFang SC', 'Microsoft YaHei UI', 'Microsoft YaHei', 'Noto Sans CJK SC',
            'Noto Sans SC', 'Source Han Sans SC', 'WenQuanYi Micro Hei')
                          if s in faces), font.nametofont('TkDefaultFont').actual('family'))
        self.style()
        self.build()
        self.render()
        root.update_idletasks()
        root.minsize(max(720, root.winfo_reqwidth()), root.winfo_reqheight())
        self.post('setup', loader)
        root.after(50, self.poll)

    def style(self):
        s = ttk.Style(self.root)
        s.theme_use('clam')
        for name, bg, active, fg in [('Go', ACCENT, '#005345', CARD), ('Halt', RUST, '#802e1e', CARD),
                                      ('Soft', '#e8eff6', '#d8e5f0', INK)]:
            key = name + '.TButton'
            s.configure(key, font=(self.face, -14, 'bold'), padding=(14, 9), relief='flat',
                        background=bg, borderwidth=0, foreground=fg, focuscolor=fg)
            s.map(key, background=[('disabled', '#e6edf3'), ('active', active)],
                  foreground=[('disabled', '#586b81')])
        s.configure('TEntry', padding=8, bordercolor='#c9d5e6', fieldbackground=CARD, foreground=INK)

    def label(self, parent, text, size=14, color=INK, bold=False, **kw):
        return tk.Label(parent, text=text, fg=color, bg=parent['bg'], anchor='w',
                        font=(self.face, -size, 'bold' if bold else 'normal'),
                        justify='left', padx=0, pady=0, **kw)

    def build(self):
        root = self.root
        body = tk.Frame(root, bg=CANVAS, padx=26, pady=20)
        body.pack(expand=True, fill='both')
        brand = tk.Frame(body, bg=CANVAS)
        brand.pack(fill='x', pady=(0, 13))
        self.label(brand, 'Rldcoin   /   桌面挖矿', 18, bold=True).pack(side='left')
        self.badge = self.label(brand, 'V5    ·    尚未验证研究域', 13, ACCENT, True)
        self.badge.pack(side='right')
        banner = tk.Frame(body, bg=NAVY, padx=24)
        banner.pack(fill='x')
        orbit = tk.Canvas(banner, bg=NAVY, width=216, height=135, highlightthickness=0)
        orbit.pack(side='right')
        draw_orbit(orbit)
        self.network = self.label(banner, 'RLD    /    本地检查', 13, MINT, True)
        self.network.pack(fill='x', pady=(20, 4))
        self.heading = self.label(banner, '', 26, CARD, True)
        self.heading.pack(fill='x')
        self.detail = self.label(banner, '检查配置期间不会连接节点或启动挖矿。', 13, ICE,
                                 wraplength=405, width=1)
        self.detail.pack(fill='x', pady=(6, 19))

        panel = tk.Frame(body, bg=CARD, padx=22, pady=17)
        panel.pack(fill='x', pady=(13, 0))
        wallet = tk.Frame(panel, bg=CARD)
        wallet.pack(fill='x')
        self.account = ttk.Combobox(wallet, width=14, state='disabled', font=(self.face, -13))
        self.account.pack(side='left', padx=(0, 10), ipady=4)
        self.account.bind('<<ComboboxSelected>>', self.select_wallet)
        self.wallet_label = self.label(wallet, '本地钱包', 14, bold=True)
        self.wallet_label.pack(side='left')
        self.backup = ttk.Button(wallet, style='Soft.TButton', text='备份说明', command=self.explain)
        self.backup.pack(side='right')
        self.another = ttk.Button(wallet, style='Soft.TButton', text='新建钱包', command=self.add_wallet)
        self.another.pack(side='right', padx=(0, 8))
        self.fields = tk.Frame(panel, bg=CARD)
        self.fields.pack(fill='x', pady=(9, 4))
        for i, name in enumerate(('钱包密码', '再次输入密码')):
            item = tk.Frame(self.fields, bg=CARD)
            self.label(item, name, 13, MUTED).pack(fill='x', pady=(0, 4))
            entry = ttk.Entry(item, show='●', exportselection=False, font=(self.face, -14))
            entry.pack(fill='x')
            self.inputs.append(entry)
            if i == 0:
                item.pack(side='left', fill='x', expand=True)
            else:
                self.repeat = item

        controls = tk.Frame(panel, bg=CARD)
        controls.pack(fill='x', pady=(14, 0))
        self.label(controls, 'CPU 线程', 14, bold=True).pack(side='left')
        self.workers = ttk.Combobox(controls, width=4, values=list(range(1, MAX_THREADS+1)),
                                    state='readonly', font=(self.face, -14))
        self.workers.current(0)
        self.workers.pack(side='left', padx=10, ipady=4)
        self.workers.bind('<<ComboboxSelected>>', lambda _: self.memory())
        self.ram = self.label(controls, '', 13, MUTED)
        self.ram.pack(side='left')
        self.memory()
        self.speed = self.label(controls, '0.00 次尝试/秒', 13, ACCENT, bold=True)
        self.speed.pack(side='left', padx=(14, 0))
        self.button = ttk.Button(controls, style='Go.TButton', command=self.primary)
        self.button.pack(side='right')
        self.label(panel, '仅在你点击开始后占用 CPU。关闭窗口会停止挖矿。', 13, MUTED).pack(
            fill='x', pady=(11, 0))

        account = tk.Frame(body, bg=CARD, padx=22, pady=17)
        account.pack(fill='x', pady=(13, 0))
        self.refresh = ttk.Button(account, text='核对余额', style='Soft.TButton', command=self.balance)
        self.refresh.pack(side='right', anchor='n')
        self.summary = self.label(account, '域内可用余额    /    未查询', 13, MUTED)
        self.summary.pack(fill='x')
        self.amount = self.label(account, '—   RLD', 20, bold=True)
        self.amount.pack(fill='x', pady=(3, 5))
        self.count = self.label(account, '尚无提交记录。排队中的任务不计入余额。', 13, MUTED)
        self.count.pack(fill='x')
        self.notice = self.label(body, '挖矿会增加电耗和发热。任务入队不代表奖励到账。', 13, MUTED,
                                 wraplength=660, width=1)
        self.notice.pack(fill='x', pady=(13, 0))

    def memory(self):
        self.ram.configure(text=f'至少 {int(self.workers.get()) * 64} MiB 内存')

    def reset_submissions(self):
        self.queued = self.unknown = 0
        self.pending = {}
        self.next_check = None
        self.latest_credit = None

    def show_submissions(self):
        if not self.queued and not self.unknown:
            self.count.configure(text='尚无提交记录。排队中的任务不计入余额。')
            return
        line = f'本次已入队 {self.queued} 笔    ·    回执未知 {self.unknown} 笔'
        if self.latest_credit:
            ref, height = self.latest_credit
            line += f'    ·    已核实奖励 {ref[:10]}…  +1 RLD（高度 {height}）'
        else:
            line += '    ·    暂未核实奖励'
        self.count.configure(text=line)

    def add_wallet(self):
        if self.stop or self.refreshing or not self.has_wallet or self.closing:
            return
        suffix = secrets.token_hex(4)
        name = '钱包 ' + suffix
        wallet = Wallet(self.accounts['默认钱包'].folder / ('wallet-' + suffix))
        if name in self.accounts or wallet.folder.exists() or wallet.folder.is_symlink():
            self.notice.configure(text='请选择已有钱包，或重试创建。')
            return
        self.accounts[name] = wallet
        self.account.configure(values=list(self.accounts))
        self.account.set(name)
        self.select_wallet()

    def select_wallet(self, event=None):
        if (self.stop or self.refreshing or self.closing or self.state == 'creating'
                or self.account.get() not in self.accounts):
            return
        self.clear_inputs()
        chosen = self.accounts[self.account.get()]
        try:
            self.has_wallet = chosen.exists()
        except Unavailable as exc:
            self.account.set(next(name for name, old in self.accounts.items() if old == self.wallet))
            self.notice.configure(text=str(exc))
            return
        self.wallet = chosen
        self.identify(None)
        self.reset_submissions()
        self.show_submissions()
        self.notice.configure(text='钱包仅用于当前网络。挖矿会增加电耗和发热。')
        self.render('ready' if self.has_wallet else 'new',
                    '请核对钱包并输入密码。' if self.has_wallet else '请设置独立的长密码，创建钱包后先备份。')

    def render(self, state=None, detail=None):
        if state is not None:
            self.state = state
        self.heading.configure(text=STATES[self.state])
        if self.state != 'working':
            self.speed.configure(text='0.00 次尝试/秒')
        if detail is not None:
            self.detail.configure(text=detail)
        running = self.stop is not None
        busy = self.state in ('checking', 'creating', 'stopping') or self.closing
        enabled = bool(self.bundle) and not busy
        start = enabled and not running and not self.refreshing
        self.account.configure(state='readonly' if start else 'disabled')
        self.another.configure(state='normal' if start and self.has_wallet else 'disabled')
        if self.has_wallet:
            self.repeat.pack_forget()
            suffix = f'{self.public[:12]}…{self.public[-8:]}' if self.public else '已加密'
            self.wallet_label.configure(text=suffix)
        elif self.bundle:
            self.repeat.pack(side='left', fill='x', expand=True, padx=(12, 0))
            self.wallet_label.configure(text='仅在本机创建')
        self.button.configure(text='停止挖矿' if running else
                              ('创建钱包' if self.bundle and not self.has_wallet else '开始挖矿'),
                              state='normal' if enabled and (running or start) else 'disabled',
                              style='Halt.TButton' if running else 'Go.TButton')
        for entry in self.inputs:
            entry.configure(state='normal' if start else 'disabled')
        self.workers.configure(state='readonly' if start else 'disabled')
        self.backup.configure(state='normal' if self.has_wallet else 'disabled')
        self.refresh.configure(text='核对中…' if self.refreshing else '核对余额',
                               state='normal' if enabled and self.has_wallet and
                               not self.refreshing and (self.public or not running) else 'disabled')

    def explain(self):
        public = f'\n\n本钱包 ML-DSA-65 公钥标识\n{self.public}' if self.public else ''
        messagebox.showinfo('备份本地钱包',
            '停止挖矿后，将 miner.wallet 与 latest.head 分别备份到安全的离线位置。'
            '请保留与钱包匹配的最新 head 文件，妥善保存密码。不要把文件或密码发给别人。'
            '\n\n本地目录\n' + str(self.wallet.folder) + public, parent=self.root)

    def take_secret(self, create=False):
        try:
            if create:
                require(self.inputs[0].get() == self.inputs[1].get(), '两次输入的密码不一致。')
            return passphrase(self.inputs[0].get())
        finally:
            self.clear_inputs()

    def clear_inputs(self):
        for entry in self.inputs:
            entry.delete(0, 'end')

    def post(self, kind, task, data=None):
        def execute():
            try:
                result = task()
            except Unavailable as exc:
                result = exc
            except Exception:
                result = Unavailable('本地操作未完成。请检查软件包和钱包文件。')
            finally:
                if data is not None:
                    wipe(data)
            self.events.put((kind, result))
        threading.Thread(target=execute, daemon=(kind in ('setup', 'balance'))).start()

    def primary(self):
        if self.stop is not None:
            self.stop.set()
            self.render('stopping', '正在释放 CPU 线程。')
            return
        if not self.bundle or self.refreshing or self.closing or self.state == 'creating':
            return
        try:
            data = self.take_secret(not self.has_wallet)
        except Unavailable as exc:
            self.render('error', str(exc))
            return
        if not self.has_wallet:
            self.render('creating', '文件只保存在当前设备上。')
            self.post('created', lambda: self.wallet.create(self.bundle.cli, data), data)
            return
        self.stop = threading.Event()
        workers = int(self.workers.get())
        self.render('starting', '正在核对配置和本地钱包。')
        self.post('finished', lambda: mine(self.bundle, self.wallet, workers, data, self.stop,
                                          lambda k, v: self.events.put((k, v))), data)

    def balance(self):
        if not self.has_wallet or self.refreshing or self.closing:
            return
        try:
            if self.public:
                # An already identified wallet needs no password for this read.
                # Never leave typed credentials available to a later Start click.
                self.clear_inputs()
                data = None
            else:
                data = self.take_secret()
        except Unavailable:
            self.notice.configure(text='请输入钱包密码以核对本地地址。')
            return
        public, previous = self.public, self.checkpoint
        self.refreshing = True
        self.next_check = time.monotonic() + 30
        if self.stop is None:
            self.render('balance_check', '本次查询不会启动挖矿。')
        else:
            self.render()

        def read():
            key = public or self.wallet.unlock(self.bundle.cli, data)
            if data is not None:
                wipe(data)
            return key, self.bundle.balance(key, previous)
        self.post('balance', read, data)

    def identify(self, public):
        if self.public != public:
            self.reset_submissions()
            self.show_submissions()
            self.checkpoint = None
            self.amount.configure(text='—   RLD')
            self.summary.configure(text='域内可用余额    /    未查询')
        self.public = public

    def handle(self, kind, result):
        failed = isinstance(result, Unavailable)
        if kind == 'setup':
            if failed:
                self.badge.configure(text='离线预览' if isinstance(result, MissingProfile) else '配置未通过')
                self.render('blocked' if isinstance(result, MissingProfile) else 'setup_error', str(result))
                return
            if result[0].network != 'research':
                self.badge.configure(text='配置未通过')
                self.render('setup_error', '桌面客户端仅支持 V5 研究网络。')
                return
            try:
                self.accounts = local_wallets(result[1])
            except (OSError, Unavailable):
                self.badge.configure(text='本地检查未通过')
                self.render('setup_error', '钱包目录不可用或文件不完整，请核对备份。')
                return
            self.bundle, self.wallet, self.has_wallet = result
            self.account.configure(values=list(self.accounts))
            self.account.set('默认钱包')
            self.badge.configure(text='V5 研究版    ·    无货币价值')
            self.network.configure(text=f'测试网络    /    {self.bundle.node[:40]}')
            self.notice.configure(text='仅供测试。测试币不转入主网。挖矿会增加电耗和发热。')
            self.render('ready' if self.has_wallet else 'new',
                        '已核对本地配置，尚未连接节点。' if self.has_wallet else
                        '请设置独立的长密码。创建钱包不会自动开始挖矿。')
        elif kind == 'created':
            if failed:
                self.render('error', str(result))
                return
            self.has_wallet = True
            self.identify(result)
            self.render('ready', '请先备份钱包。再输入密码，点击开始挖矿。')
            if not self.closing:
                self.explain()
        elif kind == 'balance':
            self.refreshing = False
            if failed or (self.public and self.public != result[0]):
                self.summary.configure(text='域内可用余额    /    暂未核实')
                self.amount.configure(text='—   RLD')
                self.notice.configure(text=str(result) if failed else '地址已改变，未显示上次查询结果。')
                status = '本次余额未核实。挖矿尚未启动。'
            else:
                self.identify(result[0])
                self.checkpoint = result[1]
                self.amount.configure(text=f'{self.checkpoint.rld}   RLD')
                self.summary.configure(text=f'域内可用余额    /    {self.checkpoint.domain[:10]}…'
                                            f'    /    已验证高度 {self.checkpoint.height}')
                credited = self.checkpoint.reward_outputs.intersection(self.pending)
                for output in sorted(credited):
                    self.latest_credit = self.pending.pop(output), self.checkpoint.height
                self.show_submissions()
                self.notice.configure(text='已核对本钱包的挖矿输出。余额以该高度为准，可能有延迟。'
                                           if credited else '余额是该高度的钱包快照，可能有延迟。仅核对最近 64 笔待确认奖励。')
                status = '已取得域内余额快照。当前未持续连接节点。'
            if self.stop is None and self.state == 'balance_check':
                self.render('ready', status)
            else:
                self.render()
        elif kind == 'finished':
            self.stop = None
            self.next_check = None
            self.render('error', str(result)) if failed else self.render('stopped', '如需继续，请重新输入密码。')
        elif kind == 'rate':
            if self.state == 'working' and self.stop and not self.stop.is_set():
                self.speed.configure(text=f'{result} 次尝试/秒')
        elif kind in ('queued', 'unknown'):
            if kind == 'queued':
                self.queued += 1
            else:
                self.unknown += 1
                self.notice.configure(text='有一笔提交未得到确认，请核对余额。')
            if result:
                if not self.pending:
                    self.next_check = time.monotonic() + 3
                self.pending[mint_output(self.bundle.currency, result)] = result
                if len(self.pending) > 64:
                    self.pending.pop(next(iter(self.pending)))
            self.show_submissions()
        elif self.stop and not self.stop.is_set():
            if kind == 'connecting':
                self.identify(result)
            self.render(kind, {
                'scheduled': '尚未到预定发行时间，当前不会执行计算。',
                'connecting': '尚未收到有效任务。',
                'working': '已收到任务。入队后仍需等待网络确认。',
                'offline': '无法判断当前网络状态，不会将未知结果记为收益。',
                'waiting': '暂无可用发行额度，客户端将稍后重试。',
            }[kind])

    def poll(self):
        for _ in range(100):
            try:
                item = self.events.get_nowait()
            except queue.Empty:
                break
            self.handle(*item)
        if (self.stop and not self.stop.is_set() and not self.closing and self.public
                and self.pending and not self.refreshing and self.next_check is not None
                and time.monotonic() >= self.next_check):
            self.balance()
        if self.closing and not self.stop and self.state != 'creating':
            self.root.destroy()
        else:
            self.root.after(75, self.poll)

    def close(self):
        self.closing = True
        if self.stop is not None:
            self.primary()
        else:
            self.render()


def run_window(window):
    ui = Desktop(window)
    if window.tk.call('tk', 'windowingsystem') == 'aqua':
        window.createcommand('::tk::mac::Quit', ui.close)
    try:
        window.mainloop()
    finally:
        # Also covers root.quit(), unexpected destruction and interrupted loops.
        # No Tk calls are safe here. The worker closes the child's lifetime pipe.
        if ui.stop is not None:
            ui.stop.set()


def smoke_check():
    root, sealed = packaged()
    cli = root / CLI_NAME
    require(cli.is_file())
    v5_profile((str(cli),))
    require(b'--stop-on-stdin-eof' in run_cli([str(cli), 'mine', '--help']))
    if len(sealed) > 1:
        Bundle.inspect(root, sealed).check()
    # No wallet work and no network requests.
    window = tk.Tk()
    window.withdraw()
    Desktop(window, loader=lambda: Unavailable('检查完成'))
    window.update_idletasks()
    window.destroy()


if __name__ == '__main__':
    if sys.argv[1:] == ['--smoke-check']:
        try:
            smoke_check()
        except Exception:
            # A windowed bootloader's interactive traceback would stall CI.
            raise SystemExit(2) from None
    else:
        run_window(tk.Tk())
