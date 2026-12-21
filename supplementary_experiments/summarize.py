import csv,sys,statistics as st
from pathlib import Path
root=Path(sys.argv[1]).resolve() if len(sys.argv)>1 else Path(__file__).resolve().parent
def data(f):
    with (root/f).open() as a:return list(csv.reader(a))
def stats(x, *, signed=False):
    assert len(x)==30 and (signed or min(x)>0)
    q=st.quantiles(x,method='inclusive');return st.median(x),q[2]-q[0]
r=data('ipa_pair.csv')[1:]; assert len(r)==68
assert [(int(x[0]),int(x[1]),int(x[2])) for x in r]==[(i,j,128*(1+(i+j)%2)) for i in range(-4,30) for j in (0,1)]
for c in (3,4):
    v=[stats([int(x[c])/1e6 for x in r if int(x[0])>=0 and int(x[2])==n]) for n in (128,256)]
    print(('prove','verify')[c-3],v,'ratio',v[1][0]/v[0][0])
p=data('profile.csv'); assert len(p)==66
z=data('profile_totals.csv')[1:];assert len(z)==30 and all(x[1:3]==['128','4'] for x in z)
for j,kind in enumerate(['prove','verify']):
    assert all(x[0]==kind for x in p[j::2]);rows=[[int(y)/1e6 for y in x[1:]] for x in p[6+j::2]]
    print(kind,'outer, transcript, bases, IPA, other, sum of intervals (ms)')
    for col in list(zip(*rows))+[list(map(sum,rows))]: print('%.6f (IQR %.6f)'%stats(col))
y=data('one_signer.csv')[1:];assert len(y)==108
for k in ['GK15-1','inverse-1','inverse-4']:
    z=[x for x in y if x[2]==k and int(x[0])>=0]
    assert [int(x[0]) for x in z]==list(range(30)) and all(sum(int(x[1])==j for x in z)==10 for j in range(3))
    assert all(int(x[5])==(1628 if k=='GK15-1' else 851) for x in z)
    print(k, [stats([int(x[j])/1e6 for x in z]) for j in (3,4)])
a=data('range_pair.csv')[1:]
assert len(a)==68
assert [(int(x[0]),int(x[1]),x[4]) for x in a]==[(i,j,['inverse','linked-range'][(i+j)%2]) for i in range(-4,30) for j in (0,1)]
assert all(x[2:4]==['128','4'] and int(x[7])=={'inverse':851,'linked-range':1342}[x[4]] for x in a)
for j in (5,6):
    arms=[[int(x[j])/1e6 for x in a if x[4]==key and int(x[0])>=0] for key in ('inverse','linked-range')]
    delta=[y-x for x,y in zip(*arms)]
    print(('prove','verify')[j-5], 'inverse, linked range, paired difference (ms)',stats(arms[0]),stats(arms[1]),stats(delta, signed=True),'positive differences',sum(x>0 for x in delta))
