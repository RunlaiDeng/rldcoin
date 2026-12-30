"""Exercise the real Tk event loop and the built client on a disposable display."""
import argparse
from pathlib import Path
import socket
import tempfile
import time
import tkinter as tk
from types import SimpleNamespace

from open_node import Console, binary, stop_child


def wait(console, ready):
    deadline = time.monotonic() + 30
    while not ready():
        console.root.update()
        if time.monotonic() > deadline:
            raise RuntimeError((console.state.get(), console.note.get()))
        time.sleep(0.02)


def trial(root, folder, testnet, exe, wallet):
    console = Console(root, SimpleNamespace(rld=exe, seed=[], data=folder, testnet=testnet))
    try:
        assert len(console.wallet_buttons) == (2 if wallet else 0)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            console.listen.set("127.0.0.1:" + str(s.getsockname()[1]))
        console.recipient.set("ab" * 32)
        console.start_button.invoke()
        wait(console, lambda: console.balance.get() == "0 RLD")
        assert console.state.get() == "仅验证"
        assert console.start_button.instate(["disabled"])
        console.stop_button.invoke()
        wait(console, lambda: console.child is None)
        assert console.state.get() == "已停止"
        console.refresh_button.invoke()
        wait(console, lambda: "离线" in console.metrics.get())
        assert console.balance.get() == "0 RLD"
        assert console.start_button.instate(["!disabled"])
    finally:
        stop_child(console.child)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--node-only", type=Path, help="CLI built without the wallet feature")
    args = parser.parse_args()
    for use_testnet in (False, True):
        window = tk.Tk()
        try:
            with tempfile.TemporaryDirectory() as folder:
                trial(window, Path(folder), use_testnet, args.node_only or binary(),
                      args.node_only is None)
        finally:
            for handle in window.tk.splitlist(window.tk.call("after", "info")):
                window.after_cancel(handle)
            window.destroy()
