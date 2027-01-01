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


def trial(root, folder, testnet, exe, wallet, network, candidate=None):
    console = Console(root, SimpleNamespace(rld=exe, seed=[], data=folder, testnet=testnet,
                                            mainnet=bool(network) and candidate is None,
                                            mainnet_candidate=candidate, network=network))
    try:
        assert len(console.wallet_buttons) == (2 if wallet else 0)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            console.listen.set("127.0.0.1:" + str(s.getsockname()[1]))
        console.recipient.set("ab" * 32)
        console.start_button.invoke()
        wait(console, lambda: console.balance.get() == "0 RLD")
        assert console.state.get() == "仅验证"
        if candidate is not None:
            assert console.network == network and console.banner.get().startswith("预演网   ·")
            assert "无真实币值" in console.banner.get() and not console.mining.get()
        elif network:
            assert console.network == network and console.banner.get().startswith("主网")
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
    parser.add_argument("--kit", type=Path, help="disposable build fixture only, never a live network")
    parser.add_argument("--network", help="fixture mainnet ID")
    args = parser.parse_args()
    if bool(args.kit) != bool(args.network) or (args.kit and args.node_only):
        parser.error("use --kit and --network together without --node-only")
    exe = args.kit / binary().name if args.kit else args.node_only or binary()
    profiles = [(False, args.network, None)]
    if not args.kit:
        profiles += [(True, None, None),
                     (False, "8984d105d7a6bed58a6f9b3afb406865d0c430b2450369bdb36600bf40a554e6", 1_900_000_000)]
    for use_testnet, network, candidate in profiles:
        window = tk.Tk()
        try:
            with tempfile.TemporaryDirectory() as folder:
                trial(window, Path(folder), use_testnet, exe, args.node_only is None, network, candidate)
        finally:
            for handle in window.tk.splitlist(window.tk.call("after", "info")):
                window.after_cancel(handle)
            window.destroy()
