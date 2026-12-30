import datetime, os, pathlib, signal, subprocess, sys, time

root = pathlib.Path(sys.argv[1])
stage = root / "proof-stage-po2-19"
log = stage / "prover.log"
resource = stage / "resource.tsv"
deadline = 780
max_rss_kib = 5 * 1024 * 1024
reserve_kib = 1800 * 1024

def kb(path, key):
    try:
        for line in pathlib.Path(path).read_text().splitlines():
            if line.startswith(key + ":"):
                return int(line.split()[1])
    except (OSError, ValueError):
        return None

def aggregate(group_id):
    # Include all inherited child/worker processes, even when a worker thread
    # rather than the leader caused another process to spawn.
    rss, members = 0, 0
    for entry in pathlib.Path("/proc").iterdir():
        if not entry.name.isdecimal(): continue
        try:
            stat = (entry / "stat").read_text().rsplit(")", 1)[1].split()
            if int(stat[2]) != group_id: continue
        except (OSError, ValueError, IndexError):
            continue
        value = kb(entry / "status", "VmRSS")
        if value is not None:
            rss += value
            members += 1
    return rss, members

env = os.environ.copy()
for key in ("RISC0_DEV_MODE", "RISC0_PROVER", "RISC0_EXECUTOR", "RISC0_SERVER_PATH", "RISC0_PPROF_OUT",
            "BONSAI_API_KEY", "BONSAI_API_URL", "RISC0_REMOTE_PROVER_URL"):
    env.pop(key, None)
env["RAYON_NUM_THREADS"] = "1"
env["OMP_NUM_THREADS"] = "1"
env["RUST_LOG"] = "risc0_zkvm=info,risc0_circuit_rv32im=warn,risc0_circuit_recursion=warn"
binary = root / "targets/host/debug/research-succinct"
proof = stage / "first-payment.succinct"
commands = [binary, "prove", root/"toolchains/zkvm/r0vm", root/"research-image/program.bin",
            root/"fixtures/request.cbor", root/"fixtures/expected-journal.cbor", proof, "19"]
start=time.monotonic()
peak=0
member_peak=0
min_available=None
stop="exited"
with log.open("x", buffering=1) as lf, resource.open("x", buffering=1) as rf:
    rf.write("elapsed_s\tgroup_rss_kib\tobserved_group_members\tmem_available_kib\n")
    lf.write(f"BOUNDED_LOCAL_RUN utc={datetime.datetime.now(datetime.timezone.utc).isoformat()} wall_seconds={deadline} rss_limit_kib={max_rss_kib} mem_reserve_kib={reserve_kib} rayon_threads=1 segment_limit_po2=19\n")
    p=subprocess.Popen([str(x) for x in commands],cwd=stage,env=env,start_new_session=True,stdout=lf,stderr=subprocess.STDOUT)
    try:
        while p.poll() is None:
            elapsed=time.monotonic()-start
            rss,members=aggregate(p.pid)
            available=kb("/proc/meminfo","MemAvailable")
            peak=max(peak,rss)
            member_peak=max(member_peak,members)
            if available is not None: min_available = available if min_available is None else min(min_available, available)
            rf.write(f"{elapsed:.1f}\t{rss}\t{members}\t{available}\n")
            if elapsed>=deadline:
                stop="wall_limit"
            elif rss>=max_rss_kib:
                stop="rss_limit"
            elif available is not None and available<reserve_kib:
                stop="shared_memory_reserve"
            if stop!="exited":
                break
            time.sleep(0.8)
    finally:
        if p.poll() is None:
            os.killpg(p.pid,signal.SIGTERM)
            try: p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                os.killpg(p.pid,signal.SIGKILL)
                p.wait()
        lf.write(f"BOUNDED_LOCAL_RESULT stop={stop} return_code={p.returncode} peak_group_rss_kib={peak} max_observed_group_members={member_peak} min_available_kib={min_available} elapsed_s={time.monotonic()-start:.1f}\n")
if p.returncode or stop!="exited" or not proof.is_file():
    sys.exit(2)

