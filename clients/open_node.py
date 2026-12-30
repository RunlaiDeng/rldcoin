"""Optional local console for the Rldcoin research node. Python 3.10+ with Tk."""
import argparse
import ipaddress
import json
import os
from pathlib import Path
import queue
import re
import subprocess
import threading

# Import Tk only when launching the UI, so the adapter can be tested headlessly.
FLAGS = getattr(subprocess, "CREATE_NO_WINDOW", 0)
DEFAULT_DATA = Path.home() / ".rldcoin" / "open-pow"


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


def node_args(exe, data, listen, seeds, recipient=None):
    if not data.strip():
        raise ValueError("请选择专用节点目录。")
    cmd = [str(exe), "node", "--data", str(Path(data).expanduser().resolve()),
           "--listen", endpoint(listen.strip())]
    for peer in dict.fromkeys(re.findall(r"[^,，\s]+", seeds)):
        cmd += ["--seed", endpoint(peer, seed=True)]
    if recipient is not None:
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


def wallet_address(exe, path, password, create):
    if create and Path(path).exists():
        raise ValueError("钱包文件已存在，请选择新文件名。")
    argv = [str(exe), "wallet" if create else "address", "--wallet", str(path), "--password-stdin"]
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
        root.title("Rldcoin  ·  开放工作量研究网")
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
        tk.Label(top, text="Rldcoin   /   本地节点", fg="white", bg="#103439",
                 font=("TkDefaultFont", 17, "bold")).pack(side="left")
        tk.Label(top, text="研究网   ·   无真实币值", fg="#ffda93", bg="#103439").pack(side="right")
        body = ttk.Frame(root, padding=(24, 16))
        body.pack(fill="both", expand=True)
        body.columnconfigure(1, weight=1)
        self.data = tk.StringVar(value=str(args.data))
        self.listen = tk.StringVar(value="127.0.0.1:9736")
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
        ttk.Button(body, text="复制地址", command=self.copy).grid(row=3, column=2, padx=(10, 0))
        ttk.Label(body, text="引导节点用逗号分隔，可填 主机名:端口。留空时需等待其他节点主动连接。",
                  style="Hint.TLabel").grid(row=4, column=1, sticky="w", pady=3)
        bar = ttk.Frame(body)
        bar.grid(row=5, columnspan=3, sticky="ew", pady=(12, 14))
        self.wallet_buttons = []
        for create, caption in [(True, "新建加密钱包"), (False, "读取钱包地址")]:
            b = ttk.Button(bar, text=caption, command=lambda flag=create: self.wallet(flag))
            b.pack(side="left", padx=(0, 8))
            self.wallet_buttons.append(b)
        check = ttk.Checkbutton(bar, text="同时挖矿，奖励发往上方地址", variable=self.mining)
        check.pack(side="right")
        self.locked.append(check)
        ttk.Separator(body).grid(row=6, columnspan=3, sticky="ew")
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
        self.metrics = tk.StringVar(value="启动后自动刷新。停机时可离线重放已存在的账本。")
        self.balance = tk.StringVar(value="余额待查询")
        self.note = tk.StringVar(value="钱包请单独备份。启动节点和挖矿都不需要钱包密码。")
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
        self.task(lambda: (wallet_address(self.exe, path, password, create),), done)

    def start(self):
        if self.child is not None:
            return
        try:
            recipient = self.recipient.get().strip()
            if recipient:
                address(recipient)
            cmd = node_args(self.exe, self.data.get(), self.listen.get(), self.seeds.get(),
                            recipient if self.mining.get() else None)
            child = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                     stderr=subprocess.DEVNULL, creationflags=FLAGS)
        except (ValueError, OSError) as error:
            self.note.set(str(error))
            return
        self.child = child
        self.state.set("正在重放账本")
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
            child.wait()
            self.results.put((self.exited, (child,)))
        threading.Thread(target=read, daemon=True).start()

    def ready(self, child, row):
        if self.child is not child or self.stopping:
            return
        try:
            self.network = address(row.get("network"))
            self.peer = endpoint(row.get("listen", ""), local=True)
            if row.get("monetary") is not False:
                raise ValueError("非研究网")
        except (ValueError, AttributeError):
            self.stop()
            return
        self.state.set("挖矿中" if row.get("mining") else "仅验证")
        self.note.set(f"本地节点 {self.peer}   ·   研究网 {self.network[:12]}…")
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
        try:
            if account:
                address(account)
            if self.peer:
                cmd = [str(self.exe), "status", "--peer", self.peer]
            else:
                if child is not None:
                    return
                if not data or not (Path(data).expanduser() / "HEAD").is_file():
                    raise ValueError("请先启动新节点，或选择已有账本后离线查询。")
                cmd = [str(self.exe), "audit", "--data", str(Path(data).expanduser().resolve())]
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
            if child is not self.child or account != self.recipient.get().strip() or data != self.data.get().strip():
                return
            if isinstance(report, str):
                self.note.set(report)
                return
            try:
                if child and (report["network"] != self.network or report.get("address") != (account or None)):
                    raise ValueError
                peers = len(report["peers"]) if child else "离线"
                self.metrics.set(f"高度 {report['height']:,}     已联通节点 {peers}     待处理 {report['pending']:,}"
                                 f"     累计工作量 {int(report['total_work']):,}")
                self.balance.set(units(report["balance"]) if account else "填写地址后可查询余额")
                self.note.set("本地节点报告，每 5 秒刷新。链重组可能改变余额。" if child else "本地完整重放已完成。")
            except (KeyError, ValueError, TypeError):
                self.note.set("节点返回的数据与本次查询不一致。")
        self.task(lambda: run_json(cmd, timeout=15 if child else 300), done)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--rld", type=Path, default=binary())
    parser.add_argument("--data", type=Path, default=DEFAULT_DATA)
    parser.add_argument("--seed", action="append", default=[])
    args = parser.parse_args()
    import tkinter as tk
    from tkinter import messagebox
    root = tk.Tk()
    if not args.rld.is_file():
        messagebox.showerror("未找到本地程序", "请先运行 cargo build --release，或用 --rld 指定本地程序。")
        root.destroy()
        return
    Console(root, args)
    root.mainloop()


if __name__ == "__main__":
    main()
