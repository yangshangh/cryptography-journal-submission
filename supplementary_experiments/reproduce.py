"""Run the four Section 6.4 benchmarks in a fresh Windows build directory."""
from pathlib import Path
import ctypes as ct, datetime as dt, hashlib, json, os, platform, shutil, subprocess, sys, tempfile
import msvcrt
here=Path(__file__).resolve().parent
src=Path(sys.argv[1]).resolve()
code=src/'code'
out=Path(sys.argv[2]).resolve()
if not __debug__: raise RuntimeError('Run without Python -O')
pin='1f68517afbf35f410ccfbc0a585533358e3b3951'
def text(*args):return subprocess.check_output(args,encoding='utf8').strip()
if (src/'.git').exists():
    assert text('git','-C',str(src),'rev-parse','HEAD')==pin
    assert not text('git','-C',str(src),'status','--porcelain','--','code/inverse','code/gk15')
out.mkdir(exist_ok=False,parents=True)
lock=open(Path(tempfile.gettempdir())/'ring_section64.lock','a+b')
msvcrt.locking(lock.fileno(),msvcrt.LK_NBLCK,1)
threads=['OMP_NUM_THREADS','RAYON_NUM_THREADS','GOMAXPROCS','MKL_NUM_THREADS','OPENBLAS_NUM_THREADS']
for name in threads:os.environ[name]='1'
for name in ['CARGO_TARGET_DIR','RUSTFLAGS','CARGO_ENCODED_RUSTFLAGS']:os.environ.pop(name,None)
os.environ['CARGO_BUILD_TARGET']='x86_64-pc-windows-msvc'
os.environ['PYTHONUTF8']='1'
processor=int(os.environ.get('RING_CPU','2'))
k=ct.WinDLL('kernel32',use_last_error=True);proc=ct.c_void_p(-1)
def affinity():
    a,b=ct.c_size_t(),ct.c_size_t()
    if not k.GetProcessAffinityMask(proc,ct.byref(a),ct.byref(b)):raise ct.WinError(ct.get_last_error())
    return a.value
def setmask(mask):
    if not k.SetProcessAffinityMask(proc,ct.c_size_t(mask)) or affinity()!=mask:raise ct.WinError(ct.get_last_error())
def now():return dt.datetime.now(dt.timezone.utc).isoformat()
def sha(p):return hashlib.sha256(p.read_bytes()).hexdigest()
meta=dict(start=now(),platform=platform.platform(),cpu=platform.processor(),logical_cpu=processor,threads={n:os.environ[n] for n in threads},rust=text('rustc','-Vv'),cargo=text('cargo','-V'),source=pin,lock_sha256=sha(code/'inverse/Cargo.lock'),binaries={},status='started')
def record(): (out/'run.json').write_text(json.dumps(meta,indent=2),encoding='utf8')
record()
def run(*args,stdout=None,stderr=None):
    timed=args[0].startswith('target/')
    if timed:
        exe=(work/args[0].replace('target/release/','target/x86_64-pc-windows-msvc/release/')).with_suffix('.exe')
        meta['binaries'][exe.name]={'sha256':sha(exe),'start':now()};record()
        args=(str(exe),*args[1:]);old=affinity();setmask(1<<processor)
    try:
        subprocess.run(args,cwd=work,stdout=stdout,stderr=stderr,check=True)
        if timed:meta['binaries'][exe.name]['end']=now();record()
    finally:
        if timed:setmask(old)
def build(args):run('cargo','build','--locked','--release',*args)
with tempfile.TemporaryDirectory() as temp:
    work=Path(temp)/'inverse'
    shutil.copytree(code/'inverse',work,ignore=shutil.ignore_patterns('target','.git'))
    (work/'bulletproofs/examples').mkdir(exist_ok=True)
    shutil.copy(here/'ipa_pair.rs',work/'bulletproofs/examples')
    lib=work/'ringsignature/src/lib.rs'
    lib.write_text(lib.read_text().replace('#![feature(test)]\nextern crate test;\n',''))
    gk=(code/'gk15/src/main.rs').read_text().split('fn main()')[0]
    builder=(work/'ringsignature/src/bin/paper_benchmark.rs').read_text().split('fn build_case(',1)[1].split('fn paper_size_bytes(')[0]
    (work/'ringsignature/src/bin/one_signer.rs').write_text(gk+(here/'one_signer.rs').read_text()+'\nfn build_case('+builder)
    build(['-p','ringsignature','--bin','one_signer'])
    with (out/'one_signer.csv').open('w') as f:run('target/release/one_signer',stdout=f)
    build(['-p','bulletproofs','--example','ipa_pair'])
    with (out/'ipa_pair.csv').open('w') as f:run('target/release/examples/ipa_pair',stdout=f)
    run(sys.executable,str(here/'instrument.py'))
    build(['-p','ringsignature','--bin','paper_benchmark'])
    with (out/'profile_totals.csv').open('w') as f,(out/'profile.csv').open('w') as e:run('target/release/paper_benchmark','--main-k4',stdout=f,stderr=e)
    # Restore uninstrumented source before generating the two matched arms.
    for name in ('ringsig/protocol_compressed.rs','bin/paper_benchmark.rs'):
        shutil.copy(code/'inverse/ringsignature/src'/name, work/'ringsignature/src'/name)
    run(sys.executable,str(here/'prepare_range.py'))
    build(['-p','ringsignature','--bin','range_pair'])
    with (out/'range_pair.csv').open('w') as f:run('target/release/range_pair',stdout=f)
    shutil.copy(here/'summarize.py',out)
    run(sys.executable,str(out/'summarize.py'))
meta.update(end=now(),status='complete');record()
lock.close()
