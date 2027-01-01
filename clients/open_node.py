"""Local Rldcoin console. Mainnet needs a separately pinned kit and an explicit network ID. Python 3.10+ with Tk."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import runpy
import subprocess
import threading

# Import Tk only when launching the UI, so the adapter can be tested headlessly.
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DEFAULT_DATA = Path.home() / ".rldcoin" / "open-pow"
TESTNET_DATA = DEFAULT_DATA.parent / "open-testnet-1"
TESTNET = "17de0fa7768f711175ee0476ba89dd90f68ea5176bb972bcf79666f62a50abc0"
RESEARCH = "85faf483a864762b553692f2d6ab8f08dcbddbb9eb6f23d882552945d0f3e0eb"
ALPN = "rld-pow/3"
KEEP = 86_400


def binary():
    name = "rld.exe" if os.name == "nt" else "rld"
    here = Path(__file__).resolve().parent
    if (here / name).is_file():
        return here / name
    target = here.parent / "target"
    for profile in ("release", "debug"):
        candidate = target / profile / name
        if candidate.is_file():
            return candidate
    return target / "release" / name


def has_wallet(exe):
    """Check the optional CLI locally, without opening a key file or prompting."""
    try:
        return subprocess.run([str(exe), "wallet", "--help"], timeout=5, creationflags=FLAGS,
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def address(text):
    if not isinstance(text, str) or not re.fullmatch("[0-9a-f]{64}", text) or text == "0" * 64:
        raise ValueError("收款地址须为 64 位小写十六进制字符，不能全为零。")
    return text


def endpoint(text, *, seed=False, local=False):
    """Validate literal listener sockets and optional DNS seed names."""
    host, sep, port = text.rpartition(":")
    if not sep or not re.fullmatch("[0-9]{1,5}", port) or not 1 <= int(port) <= 65535:
        raise ValueError("请填写主机和有效端口，例如 127.0.0.1:9736。")
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        label = r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?"
        if not seed or len(host) > 253 or not all(re.fullmatch(label, s) for s in host.split(".")):
            raise ValueError("监听地址需填写 IP，引导节点也可以使用域名。") from None
    else:
        if ip.is_multicast or (seed and ip.is_unspecified) or "%" in host:
            raise ValueError("节点地址不可用。")
        if ip.version == 6:
            if not (host.startswith("[") and host.endswith("]")):
                raise ValueError("IPv6 地址请用方括号包围。")
            host = "[::1]" if local and ip.is_unspecified else f"[{ip}]"
        else:
            host = "127.0.0.1" if local and ip.is_unspecified else str(ip)
    return f"{host}:{int(port)}"


def network_flags(testnet=False, mainnet=False, candidate=None):
    if sum((bool(testnet), bool(mainnet), candidate is not None)) > 1:
        raise ValueError("每次只能选择一个网络。")
    if candidate is not None:
        if type(candidate) is not int or not 0 < candidate <= 2**64 - 4_096_000_000:
            raise ValueError("请核对预演起始秒数。")
        return ["--mainnet-candidate", str(candidate)]
    return ["--mainnet"] if mainnet else ["--testnet"] if testnet else []


def candidate_profile(exe, start, network):
    """Verify the rehearsal independently before opening the desktop ledger."""
    here = Path(__file__).resolve().parent
    verifier = here / "tools/verify_release.py"
    if not verifier.is_file() and here.name == "clients":
        verifier = here.parent / "tools/verify_release.py"
    try:
        check = runpy.run_path(str(verifier))
        expected = check["profile"](check["CANDIDATE"], start, 64)
        if network != expected["network"]:
            raise ValueError
        actual = run_json([str(exe), *network_flags(candidate=start), "network"])
        check["check_profile"](json.dumps(actual), expected)
        return expected
    except (OSError, ValueError, KeyError) as error:
        raise ValueError("请核对预演程序、起始秒数和独立取得的预演网络 ID。") from error


def mainnet_profile(exe, network):
    """Bind an explicit network ID to the local kit before opening any ledger."""
    if not isinstance(network, str) or not re.fullmatch("[0-9a-f]{64}", network):
        raise ValueError("网络 ID 应为 64 位小写十六进制字符。")
    try:
        expected = json.loads(exe.with_name("mainnet.json").read_bytes())
        actual = run_json([str(exe), "--mainnet", "network"])
        if (actual.get("alpn") == ALPN and actual.get("network") == network
                and actual.get("domain") == "open-mainnet-2"
                and actual.get("monetary") is True and actual.get("plan_only") is False
                and type(actual.get("start")) is int and actual["start"] > 0 and actual == expected):
            return actual
    except (OSError, ValueError):
        pass
    raise ValueError("请核对主网发布包、创世参数文件和独立取得的网络 ID。")


def node_args(exe, data, listen, seeds, recipient=None, *, testnet=False, mainnet=False,
              candidate=None, seed_files=(), prune=False):
    if not data.strip():
        raise ValueError("请选择专用节点目录。")
    cmd = [str(exe), *network_flags(testnet, mainnet, candidate), "node",
           "--data", str(Path(data).expanduser().resolve()), "--listen", endpoint(listen.strip())]
    peers = dict.fromkeys(re.findall(r"[^,，\s]+", seeds))
    for peer in peers:
        cmd += ["--seed", endpoint(peer, seed=True)]
    for path in seed_files:
        cmd += ["--seed-file", str(Path(path).expanduser().resolve())]
    if prune:
        cmd += ["--prune-keep", str(KEEP)]
    if recipient is not None:
        if mainnet and not peers and not seed_files and not (Path(data).expanduser() / "peers.json").is_file():
            raise ValueError("主网首次联网挖矿需要至少一个可达的同网引导节点。")
        cmd += ["--mine-to", address(recipient)]
    return cmd


def run_json(argv, *, password=None, timeout=30):
    """One-shot child with no shell. Never surface wallet output or tracebacks."""
    if password is None:
        options = {"stdin": subprocess.DEVNULL}
    else:
        if not password or any(c in password for c in "\r\n\0") or len(password.encode()) > 4096:
            raise ValueError("密码不能为空、换行或超过 4096 字节。")
        options = {"input": password.encode("utf-8") + b"\n"}
    try:
        result = subprocess.run(argv, timeout=timeout, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, creationflags=FLAGS, **options)
        if not result.returncode:
            report = json.loads(result.stdout)
            if isinstance(report, dict):
                return report
    except (OSError, ValueError, subprocess.TimeoutExpired):
        pass
    if password is not None:
        raise ValueError("钱包操作失败。请核对密码、文件位置及写入权限。")
    raise ValueError("暂时无法读取节点。请核对目录和端口，或稍后重试。")


def wallet_address(exe, path, password, create, *, mainnet=False, testnet=False, candidate=None):
    if create and Path(path).exists():
        raise ValueError("钱包文件已存在，请选择新文件名。")
    argv = [str(exe), *network_flags(testnet, mainnet, candidate), "wallet" if create else "address",
            "--wallet", str(path), "--password-stdin"]
    return address(run_json(argv, password=password).get("address"))


def units(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,33})", value):
        raise ValueError("余额格式不正确。")
    whole, part = divmod(int(value), 10**24)
    return f"{whole:,}.{part:024d}".rstrip("0").rstrip(".") + " RLD"


def stop_child(child):
    if child is not None and child.poll() is None:
        child.terminate()
        try:
            child.wait(timeout=4)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait()


class Console:
    def __init__(self, root, args):
        import tkinter as tk
        from tkinter import ttk
        self.root, self.exe = root, args.rld.resolve()
        self.child = self.peer = self.network = None
        self.busy = self.wallet_busy = self.closing = self.stopping = False
        self.results = queue.SimpleQueue()
        self.testnet = tk.BooleanVar(value=getattr(args, "testnet", False))
        self.mainnet = getattr(args, "mainnet", False)
        self.candidate = getattr(args, "mainnet_candidate", None)
        network_flags(self.testnet.get(), self.mainnet, self.candidate)
        self.pinned_id = None
        default_data = TESTNET_DATA if self.testnet.get() else DEFAULT_DATA
        if self.mainnet or self.candidate is not None:
            profile = (mainnet_profile(self.exe, args.network) if self.mainnet else
                       candidate_profile(self.exe, self.candidate, args.network))
            self.pinned_id = profile["network"]
            default_data = DEFAULT_DATA.parent / f"{profile['domain']}-{profile['start']}"
        else:
            profile = run_json([str(self.exe), *network_flags(self.testnet.get()), "network"])
            if profile.get("alpn") != ALPN or profile.get("network") != self.expected_network():
                raise ValueError("请使用同一发行包中的节点与控制台，并检查所选网络。")
        self.prune = tk.BooleanVar(value=False)
        self.seed_files = list(getattr(args, "seed_file", []))
        self.banner = tk.StringVar()
        root.title("Rldcoin  ·  挖矿与账本验证")
        root.minsize(760, 500)
        style = ttk.Style(root)
        if "clam" in style.theme_names():
            style.theme_use("clam")
        style.configure("TButton", padding=(12, 7))
        style.configure("Primary.TButton", background="#106551", foreground="white")
        style.map("Primary.TButton", background=[("disabled", "#bdc9c6"), ("active", "#164c41")])
        style.configure("Hint.TLabel", foreground="#52666d")
        top = tk.Frame(root, background="#103439", padx=24, pady=17)
        top.pack(fill="x")
        tk.Label(top, text="Rldcoin   /   基础货币节点", fg="white", bg="#103439",
                 font=("TkDefaultFont", 17, "bold")).pack(side="left")
        tk.Label(top, textvariable=self.banner, fg="#ffda93", bg="#103439").pack(side="right")
        body = ttk.Frame(root, padding=(24, 16))
        body.pack(fill="both", expand=True)
        body.columnconfigure(1, weight=1)
        self.data = tk.StringVar(value=str(args.data or default_data))
        self.listen = tk.StringVar(value="0.0.0.0:9736" if self.testnet.get() else "127.0.0.1:9736")
        self.set_banner()
        self.seeds = tk.StringVar(value=", ".join(args.seed))
        self.recipient = tk.StringVar()
        self.mining = tk.BooleanVar(value=False)
        self.locked = []
        for row, (title, var) in enumerate((("节点目录", self.data), ("本机监听", self.listen),
                                            ("引导节点", self.seeds), ("收款地址", self.recipient))):
            ttk.Label(body, text=title).grid(row=row, column=0, sticky="w", padx=(0, 14))
            field = ttk.Entry(body, textvariable=var, width=63)
            field.grid(row=row, column=1, sticky="ew", pady=5, ipady=4)
            if var is self.recipient:
                self.address_field = field
            else:
                self.locked.append(field)
        choose = ttk.Button(body, text="选择目录", command=self.choose)
        choose.grid(row=0, column=2, padx=(10, 0))
        self.locked.append(choose)
        lists = ttk.Button(body, text="节点清单", command=self.choose_lists)
        lists.grid(row=2, column=2, padx=(10, 0))
        self.locked.append(lists)
        ttk.Button(body, text="复制地址", command=self.copy).grid(row=3, column=2, padx=(10, 0))
        self.seed_hint = tk.StringVar()
        self.update_lists()
        ttk.Label(body, textvariable=self.seed_hint,
                  style="Hint.TLabel").grid(row=4, column=1, sticky="w", pady=3)
        bar = ttk.Frame(body)
        bar.grid(row=5, columnspan=3, sticky="ew", pady=(12, 14))
        self.wallet_buttons = []
        if has_wallet(self.exe):
            for create, caption in [(True, "新建加密钱包"), (False, "读取钱包地址")]:
                b = ttk.Button(bar, text=caption, command=lambda flag=create: self.wallet(flag))
                b.pack(side="left", padx=(0, 8))
                self.wallet_buttons.append(b)
        else:
            ttk.Label(bar, text="独立节点模式，请使用外部收款地址。",
                      style="Hint.TLabel").pack(side="left")
        check = ttk.Checkbutton(bar, text="同时挖矿，奖励发往上方地址", variable=self.mining)
        check.pack(side="right")
        self.locked.append(check)
        modes = ttk.Frame(body)
        modes.grid(row=6, columnspan=3, sticky="ew", pady=(0, 8))
        for text, var, command in [
            ("公开测试网", self.testnet, self.switch_network),
            ("节省空间，仅保留最近 86,400 个高度的区块正文", self.prune, self.confirm_prune),
        ]:
            if self.pinned_id and var is self.testnet:
                continue
            toggle = ttk.Checkbutton(modes, text=text, variable=var, command=command)
            toggle.pack(side="left", padx=(0, 18))
            self.locked.append(toggle)

        actions = ttk.Frame(body)
        actions.grid(row=7, columnspan=3, sticky="ew", pady=(14, 8))
        self.start_button = ttk.Button(actions, text="启动全节点", style="Primary.TButton", command=self.start)
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="停止", command=self.stop)
        self.stop_button.pack(side="left", padx=8)
        self.refresh_button = ttk.Button(actions, text="查询状态和余额", command=self.refresh)
        self.refresh_button.pack(side="right")
        self.state = tk.StringVar(value="已停止")
        ttk.Label(actions, textvariable=self.state).pack(side="left", padx=6)
        self.metrics = tk.StringVar(value="启动后自动刷新。停机时可离线读取本地账本。")
        self.balance = tk.StringVar(value="余额待查询")
        self.note = tk.StringVar(value="仅需公开收款地址即可挖矿。完整归档节点请保持关闭「节省空间」。")
        ttk.Label(body, textvariable=self.balance, font=("TkDefaultFont", 15, "bold")).grid(
            row=8, columnspan=3, sticky="w", pady=(10, 4))
        ttk.Label(body, textvariable=self.metrics).grid(row=9, columnspan=3, sticky="w", pady=4)
        ttk.Label(body, textvariable=self.note, wraplength=680, style="Hint.TLabel").grid(
            row=10, columnspan=3, sticky="w", pady=(7, 0))
        self.recipient.trace_add("write", lambda *_: self.balance.set("余额待查询"))
        self.controls()
        root.protocol("WM_DELETE_WINDOW", self.close)
        root.after(100, self.drain)
        root.after(5000, self.periodic)

    def expected_network(self):
        if self.pinned_id:
            return self.pinned_id
        return TESTNET if self.testnet.get() else RESEARCH

    def set_banner(self):
        if self.mainnet:
            self.banner.set(f"主网   ·   {self.pinned_id[:12]}…   ·   测试余额不转入")
            return
        if self.candidate is not None:
            self.banner.set(f"预演网   ·   {self.pinned_id[:12]}…   ·   无真实币值")
            return
        name = "公开测试网" if self.testnet.get() else "研究网"
        self.banner.set(f"{name}   ·   无真实币值")

    def update_lists(self):
        count = len(self.seed_files)
        self.seed_hint.set(f"已选 {count} 份清单。可另填主机名和端口，多个引导地址用逗号分隔。")

    def choose_lists(self):
        from tkinter import filedialog, messagebox
        paths = filedialog.askopenfilenames(parent=self.root, title="选择当前网络的引导节点清单",
                                           filetypes=[("JSON", "*.json")])
        if paths:
            self.seed_files = list(paths)
        elif self.seed_files and messagebox.askyesno("节点清单", "清空已选清单？", parent=self.root):
            self.seed_files.clear()
        self.update_lists()

    def switch_network(self):
        if self.pinned_id:
            return
        self.set_banner()
        self.data.set(str(TESTNET_DATA if self.testnet.get() else DEFAULT_DATA))
        self.listen.set("0.0.0.0:9736" if self.testnet.get() else "127.0.0.1:9736")
        self.seeds.set("")
        self.seed_files.clear()
        self.update_lists()
        self.prune.set(False)
        self.mining.set(False)
        self.recipient.set("")
        self.metrics.set("已切换账本目录，请核对监听地址，并填写本网络的引导节点。")
        self.note.set("0.0.0.0 将监听所有 IPv4 接口。仅限本机时请改为 127.0.0.1。")

    def confirm_prune(self):
        from tkinter import messagebox
        if self.prune.get() and not messagebox.askyesno(
            "启用自动裁剪",
            "节点仍会验证每个区块，但会删除旧区块正文。关闭裁剪无法恢复已删除的历史。"
            "如需从创世重放、导出完整档案或支持新节点从零同步，须重新取得完整历史。继续吗？",
            parent=self.root, default="no"
        ):
            self.prune.set(False)

    def controls(self):
        running = self.child is not None
        for widget in self.locked:
            widget.configure(state="disabled" if running else "normal")
        self.address_field.configure(state="disabled" if running and self.mining.get() else "normal")
        for button in self.wallet_buttons:
            button.configure(state="disabled" if running or self.wallet_busy else "normal")
        self.start_button.configure(state="disabled" if running or self.wallet_busy or self.busy else "normal")
        self.stop_button.configure(state="normal" if running and not self.stopping else "disabled")
        self.refresh_button.configure(state="disabled" if self.busy or (running and not self.peer) else "normal")

    def choose(self):
        from tkinter import filedialog
        folder = filedialog.askdirectory(parent=self.root, title="选择空目录或已有的开放工作量账本")
        if folder:
            self.data.set(folder)
            self.balance.set("余额待查询")

    def copy(self):
        try:
            value = address(self.recipient.get().strip())
        except ValueError as error:
            self.note.set(str(error))
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(value)
        self.note.set("已复制公开收款地址。")

    def drain(self):
        while not self.results.empty():
            fn, args = self.results.get_nowait()
            fn(*args)
            if self.closing and self.child is None:
                self.root.destroy()
                return
        self.root.after(100, self.drain)

    def task(self, operation, callback):
        def worker():
            try:
                result = operation()
            except (ValueError, OSError) as error:
                result = str(error)
            self.results.put((callback, (result,)))
        threading.Thread(target=worker, daemon=True).start()

    def wallet(self, create):
        from tkinter import filedialog, simpledialog
        if create:
            path = filedialog.asksaveasfilename(parent=self.root, title="新钱包请保存在节点目录之外",
                                               defaultextension=".wallet", confirmoverwrite=False)
        else:
            path = filedialog.askopenfilename(parent=self.root, title="打开加密钱包")
        if not path:
            return
        if create and self.data.get().strip() and Path(path).resolve().is_relative_to(
                Path(self.data.get()).expanduser().resolve()):
            self.note.set("请将新钱包保存在节点目录之外。")
            return
        prompt = lambda label: simpledialog.askstring("本地钱包", label, show="*", parent=self.root)
        password = prompt("设置密码，遗失后无法找回" if create else "填写钱包密码")
        if password is None:
            return
        if create and password != prompt("再输入一次密码"):
            self.note.set("两次密码不同，未创建钱包。")
            return
        self.wallet_busy = True
        self.controls()

        def done(result):
            self.wallet_busy = False
            self.controls()
            if isinstance(result, tuple):
                self.recipient.set(result[0])
                self.note.set("公开收款地址已填入。请备份加密钱包，并另外保管密码。")
            else:
                self.note.set(result)
        testnet = self.testnet.get()
        self.task(lambda: (wallet_address(self.exe, path, password, create,
                                         mainnet=self.mainnet, testnet=testnet,
                                         candidate=self.candidate),), done)

    def start(self):
        if self.child is not None:
            return
        try:
            recipient = self.recipient.get().strip()
            if recipient:
                address(recipient)
            cmd = node_args(self.exe, self.data.get(), self.listen.get(), self.seeds.get(),
                            recipient if self.mining.get() else None,
                            testnet=self.testnet.get(), mainnet=self.mainnet, candidate=self.candidate,
                            seed_files=self.seed_files, prune=self.prune.get())
            child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, creationflags=FLAGS)
        except (ValueError, OSError) as error:
            self.note.set(str(error))
            return
        self.child = child
        self.state.set("正在打开账本")
        self.balance.set("余额待查询")
        self.metrics.set("等待本机节点就绪")
        self.note.set("首次同步或重放可能需要一段时间。")
        self.controls()

        def read():
            with child.stdout:
                for line in child.stdout:
                    try:
                        row = json.loads(line)
                    except (ValueError, UnicodeError):
                        continue
                    if isinstance(row, dict) and row.get("event") == "listening":
                        self.results.put((self.ready, (child, row)))
                    elif isinstance(row, dict) and row.get("event") == "mining_ready":
                        self.results.put((self.mining_ready, (child, row)))
            child.wait()
            self.results.put((self.exited, (child,)))
        threading.Thread(target=read, daemon=True).start()

    def mining_ready(self, child, row):
        if self.child is child and not self.stopping and row.get("network") == self.network:
            self.state.set("挖矿中")

    def ready(self, child, row):
        if self.child is not child or self.stopping:
            return
        try:
            self.network = address(row.get("network"))
            self.peer = endpoint(row.get("listen", ""), local=True)
            if row.get("monetary") is not self.mainnet or self.network != self.expected_network():
                raise ValueError("所选网络不匹配")
        except (ValueError, AttributeError):
            self.stop()
            return
        waiting = "等待创世或同步" if self.pinned_id else "等待同步"
        self.state.set(waiting if row.get("waiting") else "挖矿中" if row.get("mining") else "仅验证")
        self.note.set(f"本地节点 {self.peer}   ·   网络 {self.network[:12]}…")
        self.controls()
        self.refresh()

    def exited(self, child):
        if self.child is not child:
            return
        self.child = self.peer = self.network = None
        self.state.set("已停止")
        self.note.set("已停止本窗口启动的节点。" if self.stopping else
                      "节点已退出。请检查目录、端口占用、引导节点和网络起始时间。")
        self.stopping = False
        self.controls()

    def stop(self):
        if self.child is None or self.stopping:
            return
        self.stopping = True
        self.state.set("停止中")
        self.controls()
        threading.Thread(target=stop_child, args=(self.child,), daemon=True).start()

    def close(self):
        if self.wallet_busy:
            self.note.set("请等待本地钱包操作完成后再退出。")
        elif self.child is None:
            self.root.destroy()
        else:
            self.closing = True
            self.stop()

    def periodic(self):
        if self.peer and not self.stopping:
            self.refresh()
        self.root.after(5000, self.periodic)

    def refresh(self):
        if self.busy or self.stopping:
            return
        child = self.child
        data = self.data.get().strip()
        account = self.recipient.get().strip()
        testnet = self.testnet.get()
        cmd = [str(self.exe), *network_flags(testnet, self.mainnet, self.candidate)]
        try:
            if account:
                address(account)
            if self.peer:
                cmd += ["status", "--peer", self.peer]
            else:
                if child is not None:
                    return
                if not data or not (Path(data).expanduser() / "ledger.redb").is_file():
                    raise ValueError("请先启动新节点，或选择已有账本后离线查询。")
                cmd += ["inspect", "--data", str(Path(data).expanduser().resolve())]
            if account:
                cmd += ["--address", account]
        except ValueError as error:
            self.note.set(str(error))
            return
        self.busy = True
        self.controls()

        def done(report):
            self.busy = False
            self.controls()
            if (testnet != self.testnet.get() or child is not self.child or
                    account != self.recipient.get().strip() or data != self.data.get().strip()):
                return
            if isinstance(report, str):
                self.note.set(report)
                return
            try:
                if report["network"] != self.expected_network():
                    raise ValueError
                if child and (report["network"] != self.network or report.get("address") != (account or None)):
                    raise ValueError
                peers = len(report["peers"]) if child else "离线"
                self.metrics.set(f"高度 {report['height']:,}     已联通节点 {peers}     待处理 {report['pending']:,}"
                                 f"     累计工作量 {int(report['total_work']):,}"
                                 f"     存储 {report['storage_bytes'] / 2**20:,.1f} MiB")
                self.balance.set(units(report["balance"]) if account else "填写地址后可查询余额")
                note = "本地节点每 5 秒刷新。链重组可能改变余额。" if child else "已读取本地状态，未重放全部历史。"
                if child and not peers:
                    note = "尚未成功拨出连接，可能处于孤立分支。请核对引导地址。"
                if report["pruned_through"]:
                    note += f" 已裁剪至高度 {report['pruned_through']:,}。"
                self.note.set(note)
            except (KeyError, ValueError, TypeError):
                self.note.set("节点返回的数据与本次查询不一致。")
        self.task(lambda: run_json(cmd, timeout=15 if child else 300), done)


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--rld", type=Path, default=binary())
    parser.add_argument("--data", type=Path)
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--testnet", action="store_true", help="public testnet")
    group.add_argument("--mainnet-candidate", type=int, metavar="START",
                       help="non-monetary rehearsal Unix start, requires --network ID")
    group.add_argument("--mainnet", action="store_true", help="requires a separately verified mainnet kit")
    parser.add_argument("--network", help="independently agreed rehearsal or mainnet ID")
    parser.add_argument("--seed-file", type=Path, action="append", default=[])
    parser.add_argument("--seed", action="append", default=[])
    args = parser.parse_args()
    if (args.mainnet or args.mainnet_candidate is not None) != (args.network is not None):
        parser.error("specify --network ID with either --mainnet-candidate START or --mainnet")
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    if not args.rld.is_file():
        messagebox.showerror("未找到本地程序", "请先运行 cargo build --release，或用 --rld 指定本地程序。")
        root.destroy()
        return
    try:
        Console(root, args)
    except ValueError as error:
        root.destroy()
        parser.error(str(error))
    root.mainloop()


if __name__ == "__main__":
    main()
