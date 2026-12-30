"""Optional operator-selected CUDA device for a local inventory worker."""
from contextlib import contextmanager
from hashlib import file_digest
import os
from pathlib import Path
import re
import subprocess


def check(ok, message):
    if not ok:
        raise ValueError(message)


def probe(device, engine, digest, minimum):
    check(re.fullmatch(r"GPU-[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", device),
          "expected a full NVIDIA GPU UUID")
    check(isinstance(digest, str) and re.fullmatch("[0-9a-f]{64}", digest),
          "pin the operator's CUDA r0vm SHA-256")
    check(engine.is_absolute() and not engine.is_symlink() and engine.is_file()
          and os.access(engine, os.X_OK), "expected the reviewed CUDA executable")
    with engine.open("rb") as stream:
        check(file_digest(stream, "sha256").hexdigest() == digest, "CUDA r0vm digest mismatch")
    check(type(minimum) is int and 1 <= minimum <= 1048576, "invalid free VRAM budget")
    visible = os.getenv("CUDA_VISIBLE_DEVICES")
    if visible is not None:
        check(device in visible.split(","), "device is outside the current CUDA UUID allowlist")
    proc = subprocess.run(["/usr/bin/nvidia-smi", "-i", device,
                           "--query-gpu=uuid,memory.free", "--format=csv,noheader,nounits"],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True,
                          timeout=10, env={"PATH": os.defpath, "LANG": "C"})
    check(proc.returncode == 0, "could not confirm GPU identity or free memory")
    data = proc.stdout.strip().split(",")
    check(len(data) == 2 and data[0] == device and data[1].strip().isdigit()
          and int(data[1]) >= minimum, "GPU identity mismatch or insufficient free VRAM")
    return {"CUDA_VISIBLE_DEVICES": device}


@contextmanager
def reserve(args, claim, private):
    device = getattr(args, "cuda_device", None)
    pin = getattr(args, "cuda_engine_sha256", None)
    if device is None:
        check(pin is None, "CUDA pin requires a device")
        yield {}, ()
        return
    check(args.workers == 1, "launch one scheduler per CUDA device")
    updates = probe(device, args.engine, pin, args.min_free_vram_mib)
    directory = args.receipts / ".gpu-locks"
    directory.mkdir(mode=0o700, exist_ok=True)
    private(directory)
    fd = claim(directory, device)
    check(fd is not None, "device already reserved in this receipt directory")
    try:
        yield updates, (fd,)
    finally:
        os.close(fd)
