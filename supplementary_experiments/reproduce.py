from pathlib import Path
import sys,subprocess,tempfile,shutil
here=Path(__file__).resolve().parent
code=Path(sys.argv[1]).resolve()/'code'
out=Path(sys.argv[2]).resolve();out.mkdir(exist_ok=False,parents=True)
def run(*args,stdout=None,stderr=None):
    subprocess.run(args,cwd=work,stdout=stdout,stderr=stderr,check=True)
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
