"""Schedule an operator's private V5 inventory plan on Linux. No ledger access.

Only the runner verifies or publishes receipts. Each stdout line describes a
completed job. Success for the whole plan requires an exit code of zero after
the runner's final verification pass.
"""
import argparse
import asyncio
from collections import deque
from contextlib import suppress
import fcntl
import json
import os
from pathlib import Path
import re
import signal
import stat
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))


def require(ok, message):
    if not ok:
        raise ValueError(message)


def private(folder):
    info = folder.lstat()
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == os.getuid()
            and stat.S_IMODE(info.st_mode) == 0o700, f"expected private 0700 directory: {folder}")


def tree(folder):
    """Match the runner's ordered, single-use tree. The runner checks the actual statements."""
    path = folder / "plan.json"
    require(stat.S_ISREG(path.lstat().st_mode), "expected regular plan.json")
    with path.open("rb") as f:
        data = f.read((4 << 20) + 1)
    require(len(data) <= 4 << 20, "oversize plan")
    jobs = json.loads(data)
    require(isinstance(jobs, list) and 1 <= len(jobs) <= 8192, "invalid job count")
    remaining, parent = {}, {}
    for job in jobs:
        require(isinstance(job, dict) and job.keys() == {"name", "children"}, "invalid job")
        name, children = job["name"], job["children"]
        require(isinstance(name, str) and re.fullmatch("[a-z0-9_-]{1,128}", name)
                and name not in remaining and isinstance(children, list), "invalid job name or shape")
        for child in children:
            require(isinstance(child, str) and child in remaining and child not in parent,
                    "missing, forward or reused child")
            parent[child] = name
        remaining[name] = len(children)
    require(len(parent) == len(jobs) - 1, "disconnected plan")
    return remaining, parent


def claim(directory, name):
    """Claim a job until the calling process and its runner have both exited."""
    path = directory / f"{name}.lock"
    fd = os.open(path, os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK, 0o600)
    try:
        meta = os.fstat(fd)
        require(stat.S_ISREG(meta.st_mode) and meta.st_uid == os.getuid()
                and stat.S_IMODE(meta.st_mode) == 0o600 and meta.st_nlink == 1, "invalid slot")
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        return fd
    except BlockingIOError:
        os.close(fd)
        return None
    except BaseException:
        os.close(fd)
        raise


async def invoke(args, env, command, name=None, lock=None):
    argv = [args.runner, command, args.plan]
    if command != "host":
        argv.append(args.receipts)
    if name:
        argv.append(name)
    proc = await asyncio.create_subprocess_exec(
        *argv, env=env, start_new_session=True, stdin=asyncio.subprocess.DEVNULL,
        pass_fds=getattr(args, "device_fds", ()) + ((lock,) if lock is not None else ()),
        stdout=asyncio.subprocess.PIPE if name else asyncio.subprocess.DEVNULL, limit=16384)
    label = name or command
    try:
        async with asyncio.timeout(args.timeout):
            if name:
                line = await proc.stdout.readline()
                require(not await proc.stdout.read(1), f"{name}: extra job output")
            status = await proc.wait()
            require(status == 0, f"{label}: runner exited {status}")
    except BaseException as exc:
        # The runner can have an r0vm child. Stop the process group on timeout
        # or cancellation and drain buffered output before reaping the runner.
        with suppress(ProcessLookupError):
            os.killpg(proc.pid, signal.SIGKILL)
        await proc.communicate()
        if isinstance(exc, TimeoutError):
            raise TimeoutError(f"{label}: timed out after {args.timeout}s") from exc
        raise
    if name:
        row = json.loads(line)
        require(isinstance(row, dict) and row.get("name") == name
                and row.get("status") in ("VERIFIED", "PROVED")
                and row.get("proof_verified") is True, f"{name}: unverified job result")
        print(json.dumps(row, allow_nan=False), flush=True)
    return name


async def run(args):
    require(sys.platform == "linux" and "RISC0_DEV_MODE" not in os.environ,
            "Linux required and RISC0_DEV_MODE forbidden")
    require(1 <= args.workers <= 8 and 1 <= args.threads <= 256 and 1 <= args.timeout <= 86400,
            "workers 1..8, threads 1..256 and timeout 1..86400 seconds required")
    for exe in (args.runner, args.engine):
        require(exe.is_absolute() and exe.is_file() and os.access(exe, os.X_OK),
                f"expected absolute executable: {exe}")
    private(args.plan)
    remaining, parent = tree(args.plan)
    args.receipts.mkdir(mode=0o700, exist_ok=True)
    private(args.receipts)
    require(not args.plan.samefile(args.receipts), "use a separate receipts directory")
    from device import reserve
    with reserve(args, claim, private) as (environment, device_fds):
        args.device_fds = device_fds
        await schedule(args, remaining, parent, environment)


async def schedule(args, remaining, parent, environment):
    loop = asyncio.get_running_loop()
    loop.add_signal_handler(signal.SIGTERM, asyncio.current_task().cancel)
    scratch = str(args.receipts.absolute())
    env = dict(PATH=os.defpath, HOME=scratch, TMPDIR=scratch, LANG="C",
               RLD_V5_R0VM=str(args.engine), RAYON_NUM_THREADS=str(args.threads))
    env.update(environment)
    await invoke(args, env, "host")
    ready = deque(name for name, count in remaining.items() if not count)
    # Multiple independent schedulers may cooperate on the same local plan.
    # Never treat a released lock, leftover lock file or peer's stdout as
    # evidence. The runner always rechecks the receipt after taking the lock.
    locks = args.receipts / ".job-locks"
    locks.mkdir(mode=0o700, exist_ok=True)
    private(locks)
    waiting = {}
    active = set()
    try:
        while ready or active:
            # Try other siblings immediately when a peer owns the first one.
            for _ in range(len(ready)):
                if len(active) >= args.workers:
                    break
                name = ready.popleft()
                fd = claim(locks, name)
                if fd is None:
                    deadline = waiting.setdefault(name, loop.time() + args.timeout)
                    if loop.time() >= deadline:
                        raise TimeoutError(f"{name}: timed out waiting for another runner")
                    ready.append(name)
                    continue
                waiting.pop(name, None)
                task = asyncio.create_task(invoke(args, env, "job", name, fd))
                # Also closes a descriptor if cancelled before invoke starts.
                task.add_done_callback(lambda task, slot=fd: os.close(slot))
                active.add(task)
            if not active:
                await asyncio.sleep(0.1)
                continue
            retry = bool(ready) and len(active) < args.workers
            done, _ = await asyncio.wait(active, timeout=0.1 if retry else None,
                                         return_when=asyncio.FIRST_COMPLETED)
            for task in done:
                child = task.result()
                active.remove(task)
                if child in parent:
                    name = parent[child]
                    remaining[name] -= 1
                    if not remaining[name]:
                        ready.appendleft(name)
    finally:
        for task in active:
            task.cancel()
        await asyncio.gather(*active, return_exceptions=True)
    await invoke(args, env, "verify")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for option in ("runner", "engine", "plan", "receipts"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    parser.add_argument("--workers", type=int, default=1)
    parser.add_argument("--threads", type=int, default=1)
    parser.add_argument("--cuda-device", help="full GPU UUID, one scheduler per device")
    parser.add_argument("--cuda-engine-sha256", help="reviewed CUDA r0vm binary digest")
    parser.add_argument("--min-free-vram-mib", type=int, default=8192)
    parser.add_argument("--timeout", type=int, default=3600, help="Wall seconds per runner command")
    os.umask(0o077)
    try:
        asyncio.run(run(parser.parse_args()))
    except (asyncio.CancelledError, KeyboardInterrupt):
        sys.exit("V5 inventory schedule interrupted")
    except (OSError, ValueError, RecursionError) as error:
        sys.exit(f"V5 inventory schedule failed: {error}")
