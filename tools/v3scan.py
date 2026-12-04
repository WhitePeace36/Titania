#!/usr/bin/env python3
"""i386 stack-alignment audit (topic 275): which exported functions of a 32-bit library can execute an aligned SSE/AVX
stack access (movdqa/movaps/... on (%esp)/(%ebp)) before any realign (and $-16/-32,%esp), following direct calls and
jumps. Those crash when host code that Windows code calls straight (4-byte aligned stack) calls them: CachyOS's
x86-64-v3 lib32-glibc. Intersect the output with the caller's imports; src/process.cpp realigns the ones it needs.
usage: v3scan.py LIB.so [--unreached]   (--unreached: spilling functions no export reaches through direct calls)
Function = range from a start (export, call target, out-of-range jump target) to the next start.
Limits: indirect calls/jumps (IFUNC, PLT, function pointers) are not followed; addresses derived from esp/ebp are not tracked."""
import sys, re, subprocess, bisect
ins = []  # (addr, text)
for l in subprocess.run(['objdump', '-d', '--no-show-raw-insn', sys.argv[1]], capture_output=True, text=True).stdout.splitlines():
    m = re.match(r'\s+([0-9a-f]+):\t(.*)', l)
    if m: ins.append((int(m.group(1), 16), m.group(2).strip()))
addrs = [a for a, _ in ins]
exp = {}
for l in subprocess.run(['readelf', '-W', '--dyn-syms', sys.argv[1]], capture_output=True, text=True).stdout.splitlines():
    f = l.split()
    if len(f) >= 8 and f[3] in ('FUNC', 'IFUNC') and f[6] != 'UND':
        exp.setdefault(int(f[1], 16), []).append(f[7])
ALIGNED = re.compile(r'^(v?movdqa|v?movap[sd]|vmovntdq|movntdq|v?movntp[sd])\s.*\(%e[bs]p')
REALIGN = re.compile(r'^and\s+\$0xffffff[ce]0,%esp$|^and\s+\$0xfffffff0,%esp$')
BR = re.compile(r'^(?:(?:addr16|data16|bnd|notrack|ds|cs) +)*(call|j[a-z]+)\s+([0-9a-f]+)\b')
starts = set(exp) | {t for _, x in ins for m in [BR.match(x)] if m and m.group(1) == 'call' for t in [int(m.group(2), 16)]}
for _ in range(3):
    s = sorted(starts)
    for a, x in ins:
        m = BR.match(x)
        if m and m.group(1) != 'call':
            t = int(m.group(2), 16); i = bisect.bisect_right(s, a) - 1
            if i < 0 or t < s[i] or (i + 1 < len(s) and t >= s[i + 1]): starts.add(t)
s = sorted(starts)
def body(st):
    i = bisect.bisect_left(addrs, st); j = bisect.bisect_right(s, st)
    end = s[j] if j < len(s) else 1 << 40
    while i < len(ins) and ins[i][0] < end: yield ins[i]; i += 1
info = {}
for st in s:
    res = None; edges = []
    for a, x in body(st):
        if REALIGN.match(x): break   # what follows the realign (and its callees) is safe; what came before is not
        if ALIGNED.match(x) and res is None: res = (a, x)
        m = BR.match(x)
        if m:
            t = int(m.group(2), 16)
            if t in starts and t != st: edges.append(t)
    info[st] = (res, edges)
why = {st: (info[st][0], st) for st in s if info[st][0]}
changed = True
while changed:   # fixpoint over the call graph (cycles included)
    changed = False
    for st in s:
        if st not in why:
            for t in info[st][1]:
                if t in why: why[st] = why[t]; changed = True; break
for st in sorted(exp):
    r = why.get(st)
    if r: print('%s\t%x %s (in fn %x)' % (','.join(exp[st]), r[0][0], r[0][1], r[1]))
if '--unreached' in sys.argv[2:]:
    seen = set(); stack = list(exp)
    while stack:
        st = stack.pop()
        if st in seen or st not in info: continue
        seen.add(st); stack += info[st][1]
    for st in s:
        if info[st][0] and st not in seen: print('unreached %x %s' % (st, info[st][0][1]))
