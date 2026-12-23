#!/usr/bin/env python3
"""Compare Titania's exports with Windows 11 10.0.26100's, by DLL.

Usage: exports_diff.py q1440_exports_<arch>.tsv PROBE_OUTPUT [KIND [MAX]]   (PROBE_OUTPUT: exports_probe.c)

Without KIND the numbers per DLL. KIND lists one of them:
  extra           names only Titania has          miss      names only Windows has
  gpa_not_in_eat  GetProcAddress finds a Windows name that the export directory lacks
  named_unnamed   Titania names an ordinal that Windows exports by number only
  extra_ord       ordinals only Titania has       shift     the same name with another ordinal
  fwd             the same name with another forwarder
"""
import sys,collections
mode=sys.argv[3] if len(sys.argv)>3 else 'sum'
win=collections.defaultdict(list); absent=set()
for l in open(sys.argv[1]):
    if l[0]=='#': continue
    d,o,n,f=l.rstrip('\n').split('\t')
    if o=='-': absent.add(d); continue
    win[d].append((int(o),n,f))
eat=collections.defaultdict(list); N={};O={};load={}
for l in open(sys.argv[2]):
    p=l.rstrip('\n').split('\t')
    if p[0]=='L': load[p[1]]=p[2]
    elif p[0]=='E': eat[p[1]].append((int(p[2]),p[3],p[4]))
    elif p[0]=='N': N[p[1],p[2]]=p[3]
    elif p[0]=='O': O[p[1],int(p[2])]=p[3]
tot=collections.Counter()
for d in sorted(win):
    if load.get(d)=='NOLOAD': tot['noload']+=1
    if d not in load or load[d]=='NOLOAD': continue
    wn={n:(o,f) for o,n,f in win[d] if n!='-'}; wo={o:(n,f) for o,n,f in win[d]}
    tn={n:(o,f) for o,n,f in eat[d] if n!='-'}; to={o:(n,f) for o,n,f in eat[d]}
    extra=sorted(set(tn)-set(wn)); miss=sorted(n for n in wn if n not in tn)
    leak=sorted(n for n in wn if n not in tn and N[d,n]!='NULL')
    xo=sorted(o for o in to if o not in wo and to[o][0]=='-')
    # ordinals both sides have, naming different things
    badord=sorted((o,to[o][0],wo[o][0]) for o in to if o in wo and to[o][0]!=wo[o][0] )
    extran=[(n,tn[n][0]) for n in extra]
    # named in titania, unnamed on windows at same ordinal
    unn=[(o,a) for o,a,b in badord if b=='-' ]
    shift=[(n,tn[n][0],wn[n][0]) for n in tn if n in wn and tn[n][0]!=wn[n][0]]
    fwdiff=[(n,tn[n][1],wn[n][1]) for n in tn if n in wn and tn[n][1].lower()!=wn[n][1].lower()]
    r=dict(extra=extra,miss=miss,gpa_not_in_eat=leak,extra_ord=xo,named_unnamed=unn,shift=shift,fwd=fwdiff)
    for k in r: tot[k]+=len(r[k])
    if mode=='sum':
        if any(r[k] for k in r if k not in('shift','fwd')): print(d,len(wn),{k:len(v) for k,v in r.items() if v})
    elif mode in r and r[mode]: print(d,len(r[mode]),r[mode][:int(sys.argv[4]) if len(sys.argv)>4 else 40])
print(dict(tot), 'absent on windows',len(absent))
