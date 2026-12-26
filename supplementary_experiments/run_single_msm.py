"""Run the paired archived vs. single-MSM verifier benchmark.

On Windows, mirrors reproduce.py (pins logical CPU 2, single-threaded,
x86_64-pc-windows-msvc --locked --release). On macOS/Linux, builds and runs
natively for verification testing.
"""
from pathlib import Path
import csv, datetime as dt, hashlib, json, os, platform, shutil, statistics, subprocess, sys, tempfile

here = Path(__file__).resolve().parent
src = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else here.parent
out = Path(sys.argv[2]).resolve() if len(sys.argv) > 2 else here / "single_msm_out"
code = src / "code"
is_windows = platform.system() == "Windows"

threads = ["OMP_NUM_THREADS", "RAYON_NUM_THREADS", "GOMAXPROCS", "MKL_NUM_THREADS", "OPENBLAS_NUM_THREADS"]
for name in threads:
    os.environ[name] = "1"
for name in ["CARGO_TARGET_DIR", "RUSTFLAGS", "CARGO_ENCODED_RUSTFLAGS"]:
    os.environ.pop(name, None)
os.environ["PYTHONUTF8"] = "1"
if is_windows:
    os.environ["CARGO_BUILD_TARGET"] = "x86_64-pc-windows-msvc"

def text(*args):
    return subprocess.check_output(args, encoding="utf8").strip()

def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()

def now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat()

def quartiles(values):
    s = sorted(values)
    n = len(s)
    def pct(p):
        idx = p * (n - 1)
        lo = int(idx)
        hi = min(lo + 1, n - 1)
        frac = idx - lo
        return s[lo] + frac * (s[hi] - s[lo])
    med = pct(0.5)
    iqr = pct(0.75) - pct(0.25)
    return med, iqr

out.mkdir(exist_ok=True, parents=True)
processor = int(os.environ.get("RING_CPU", "2"))

if is_windows:
    import ctypes as ct, msvcrt
    lock = open(Path(tempfile.gettempdir()) / "ring_single_msm.lock", "a+b")
    msvcrt.locking(lock.fileno(), msvcrt.LK_NBLCK, 1)
    k32 = ct.WinDLL("kernel32", use_last_error=True)
    proc = ct.c_void_p(-1)
    def affinity():
        a, b = ct.c_size_t(), ct.c_size_t()
        if not k32.GetProcessAffinityMask(proc, ct.byref(a), ct.byref(b)):
            raise ct.WinError(ct.get_last_error())
        return a.value
    def setmask(mask):
        if not k32.SetProcessAffinityMask(proc, ct.c_size_t(mask)) or affinity() != mask:
            raise ct.WinError(ct.get_last_error())

meta = dict(
    start=now(),
    platform=platform.platform(),
    cpu=platform.processor(),
    logical_cpu=processor if is_windows else None,
    threads={n: os.environ[n] for n in threads},
    rust=text("rustc", "-Vv"),
    cargo=text("cargo", "-V"),
    lock_sha256=sha(code / "inverse/Cargo.lock"),
    status="started",
)

with tempfile.TemporaryDirectory() as temp:
    work = Path(temp) / "inverse"
    shutil.copytree(code / "inverse", work, ignore=shutil.ignore_patterns("target", ".git"))
    lib = work / "ringsignature/src/lib.rs"
    lib.write_text(lib.read_text(encoding="utf8").replace("#![feature(test)]\nextern crate test;\n", ""), encoding="utf8")
    builder = (work / "ringsignature/src/bin/paper_benchmark.rs").read_text(encoding="utf8").split("fn build_case(", 1)[1].split("fn paper_size_bytes(")[0]
    (work / "ringsignature/src/bin/single_msm.rs").write_text(
        (here / "single_msm.rs").read_text(encoding="utf8") + "\nfn build_case(" + builder,
        encoding="utf8",
    )
    subprocess.run(
        ["cargo", "build", "--locked", "--release", "-p", "ringsignature", "--bin", "single_msm"],
        cwd=work,
        check=True,
    )
    if is_windows:
        exe = work / "target/x86_64-pc-windows-msvc/release/single_msm.exe"
        meta["binary_sha256"] = sha(exe)
        old = affinity()
        setmask(1 << processor)
        try:
            with (out / "single_msm.csv").open("w", encoding="utf8") as f:
                subprocess.run([str(exe)], cwd=work, stdout=f, check=True)
        finally:
            setmask(old)
    else:
        exe = work / "target/release/single_msm"
        meta["binary_sha256"] = sha(exe)
        with (out / "single_msm.csv").open("w", encoding="utf8") as f:
            subprocess.run([str(exe)], cwd=work, stdout=f, check=True)

meta.update(end=now(), status="complete")
(out / "single_msm_run.json").write_text(json.dumps(meta, indent=2), encoding="utf8")

# Summarize paired results
rows = []
with (out / "single_msm.csv").open("r", encoding="utf8") as f:
    for r in csv.DictReader(f):
        if int(r["round"]) >= 0:
            rows.append((int(r["ring_size"]), int(r["k"]), int(r["round"]), r["verifier"], int(r["verify_ns"]) / 1e6))

sizes = sorted({r[0] for r in rows})
print("\n=== Single-MSM Verifier Summary (ms, 30 measured pairs) ===")
print(f"{'N':>5}  {'Archived med (IQR)':>22}  {'Single-MSM med (IQR)':>22}  {'Speedup':>8}  {'Paired diff (arch-fused)':>24}")
for n in sizes:
    arch = {r[2]: r[4] for r in rows if r[0] == n and r[3] == "archived"}
    fused = {r[2]: r[4] for r in rows if r[0] == n and r[3] == "single_msm"}
    a_med, a_iqr = quartiles(list(arch.values()))
    f_med, f_iqr = quartiles(list(fused.values()))
    diffs = [arch[i] - fused[i] for i in sorted(arch)]
    d_med, d_iqr = quartiles(diffs)
    wins = sum(1 for d in diffs if d > 0)
    print(f"{n:>5}  {a_med:8.3f} ({a_iqr:6.3f})    {f_med:8.3f} ({f_iqr:6.3f})    {a_med/f_med:6.2f}x   {d_med:7.3f} ({d_iqr:6.3f}) [{wins}/30]")
