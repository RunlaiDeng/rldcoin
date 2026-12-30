"""Install one unprivileged Linux testnet service. No wallet or firewall access."""
import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

TOOLS = Path(__file__).resolve().parents[1] / "tools"
sys.path.insert(0, str(TOOLS))
from soak import DIGEST, endpoints


def service(args):
    name = "rld-testnet-" + args.role
    base = Path("/usr/local/lib") / name
    state = Path("/var/lib") / name
    if args.role == "node":
        cmd = f"{base}/rld --testnet node --data {state}/ledger --listen 0.0.0.0:9736"
        cmd += "".join(f" --seed {ip}" for ip in endpoints(args.seed, minimum=1 if args.seed else 0))
        if args.prune_keep is not None:
            if not 32 <= args.prune_keep < 2**64:
                raise ValueError("expected at least 32 recent block heights")
            cmd += f" --prune-keep {args.prune_keep}"
        if args.mine_to:
            if not DIGEST.fullmatch(args.mine_to) or args.mine_to == "0" * 64:
                raise ValueError("expected the public payout address")
            cmd += f" --mine-to {args.mine_to}"
    else:
        cmd = f"/usr/bin/python3 -IB {base}/soak.py --db {state}/samples.db run --binary {base}/rld"
        cmd += "".join(f" --peer {ip}" for ip in endpoints(args.peer))
    unit = f"""[Unit]
Description=Rldcoin public testnet {args.role}
Wants=network-online.target
After=network-online.target
StartLimitIntervalSec=300
StartLimitBurst=8

[Service]
DynamicUser=yes
StateDirectory={name}
StateDirectoryMode=0700
WorkingDirectory={state}
UMask=0077
ExecStart={cmd}
Restart=on-failure
RestartSec=15
ProtectSystem=strict
ProtectHome=yes
PrivateDevices=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
ProtectClock=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
CapabilityBoundingSet=
LockPersonality=yes
RestrictSUIDSGID=yes
LogRateLimitIntervalSec=60s
LogRateLimitBurst=30

[Install]
WantedBy=multi-user.target
"""
    return name + ".service", base, unit


def install_file(src, path, mode):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as tmp:
        try:
            shutil.copyfileobj(src, tmp)
            tmp.flush()
            os.fchmod(tmp.fileno(), mode)
            os.fsync(tmp.fileno())
            os.replace(tmp.name, path)
        finally:
            Path(tmp.name).unlink(missing_ok=True)


def main():
    import io
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", type=Path, default=Path("target/release/rld"))
    parser.add_argument("--show-unit", action="store_true", help="print only, no installation")
    parser.add_argument("--replace", action="store_true", help="replace previous service files, keep data")
    roles = parser.add_subparsers(dest="role", required=True)
    node = roles.add_parser("node")
    sources = node.add_mutually_exclusive_group(required=True)
    sources.add_argument("--seed", action="append", default=[], help="public IPv4:port, repeatable")
    sources.add_argument("--bootstrap", action="store_true", help="first host, wait for inbound contacts")
    node.add_argument("--prune-keep", type=int, help="remove older block bodies, omit on archives")
    node.add_argument("--mine-to", help="public test payout address, omit for verification only")
    monitor = roles.add_parser("monitor")
    monitor.add_argument("--peer", action="append", required=True, help="public IPv4:port, repeat 3–8 times")
    args = parser.parse_args()
    name, base, unit = service(args)
    if args.show_unit:
        print(unit, end="")
        return
    if os.geteuid() or not Path("/run/systemd/system").is_dir():
        parser.error("installation requires root on a Linux host running systemd")
    path = Path("/etc/systemd/system") / name
    if (path.exists() or base.exists()) and not args.replace:
        parser.error("service already installed; inspect files and data before using --replace")
    if not args.binary.is_file() or base.is_symlink() or path.is_symlink():
        parser.error("expected ordinary source binary, service directory and unit file")
    base.mkdir(parents=True, mode=0o755, exist_ok=True)
    with args.binary.open("rb") as src:
        install_file(src, base / "rld", 0o755)
    if args.role == "monitor":
        with (TOOLS / "soak.py").open("rb") as src:
            install_file(src, base / "soak.py", 0o644)
    install_file(io.BytesIO(unit.encode("ascii")), path, 0o644)
    for command in (["daemon-reload"], ["enable", name], ["restart", name]):
        subprocess.run(["systemctl", *command], check=True)
    time.sleep(3)
    subprocess.run(["systemctl", "is-active", name], check=True)
    print(f"Inspect service logs: journalctl -u {name} -n 20")


if __name__ == "__main__":
    main()
