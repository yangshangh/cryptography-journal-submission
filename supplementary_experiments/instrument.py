from pathlib import Path
p=Path('ringsignature/src/ringsig/protocol_compressed.rs')
s=p.read_text().splitlines(True)
assert len(s)>480 and 'let compression_proof' in s[342] and 'verify_with_context' in s[459]
# Exclusive intervals ending before each line. The first four buckets are
# outer commitments/checks, outer transcript, derived bases, and IPA.
for kind,start,ends in [('prove',175,[(228,4),(229,1),(231,4),(243,0),(245,1),(271,4),(295,0),(299,1),(316,4),(322,1),(343,2),(345,3)]),('verify',364,[(388,4),(407,1),(421,0),(443,2),(460,0),(467,3)])]:
    s[start-1]='        let mut ns=[0u128;5]; let mut mark=std::time::Instant::now();\n'+s[start-1]
    for j,(end,bucket) in enumerate(ends):
        timer=f'        let now{j}=std::time::Instant::now(); ns[{bucket}]+=(now{j}-mark).as_nanos(); '
        if j<len(ends)-1:timer+=f'mark=now{j};\n'
        else:timer+='eprintln!("'+kind+',{},{},{},{},{}",ns[0],ns[1],ns[2],ns[3],ns[4]);\n'
        s[end-1]=timer+s[end-1]
p.write_text(''.join(s))
p=Path('ringsignature/src/bin/paper_benchmark.rs')
s=p.read_text().replace('= &[(128, 4), (256, 4), (512, 4)];','= &[(128, 4)];'); assert '= &[(128, 4)];' in s
p.write_text(s)
p=Path('ringsignature/src/lib.rs')
p.write_text(p.read_text().replace('#![feature(test)]\nextern crate test;\n',''))
