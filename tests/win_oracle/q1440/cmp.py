import sys,re,collections
def load(p):
    d=collections.OrderedDict()
    for l in open(p,encoding='latin1'):
        if l.startswith('#'): continue
        f=l.rstrip('\n').split('\t'); d[f[0]]=f[1:]
    return d
w,t=load(sys.argv[1]),load(sys.argv[2]); pat=re.compile(sys.argv[3]); flaky=set(open(sys.argv[4]).read().split()) if len(sys.argv)>4 else set()
n=c=0; g=collections.OrderedDict()
for k in w:
    if not pat.search(k) or k.endswith('.end'): continue
    n+=1
    if w[k]!=t.get(k):
        c+=1; g.setdefault((' '.join(w[k]),' '.join(t.get(k,['MISSING']))),[]).append(k[6:])
print(f'{n} rows, {c} differ')
for (a,b),ks in g.items(): print(f'[{len(ks)}] '+', '.join(ks[:14])+(' ...' if len(ks)>14 else '')+f'\n     W {a}\n     T {b}')
