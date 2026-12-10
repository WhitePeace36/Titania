#!/usr/bin/env python3
"""i386 stack-alignment audit (topic 275): which exported functions of a 32-bit library can execute an aligned SSE/AVX
stack access (movdqa/movaps/... on (%esp)/(%ebp)) before any realign (and $-16/-32,%esp), following direct calls and
jumps. Those crash when host code that Windows code calls straight (4-byte aligned stack) calls them: CachyOS's
x86-64-v3 lib32-glibc. Intersect the output with the caller's imports; src/process.cpp realigns the ones it needs.
usage: v3scan.py LIB.so [--unreached]   (--unreached: spilling functions no export reaches through direct calls)
Function = range from a start (export, call target, out-of-range jump target) to the next start.
Limits: indirect calls/jumps (IFUNC, PLT, function pointers) are not followed; addresses derived from esp/ebp are not tracked."""
import os, sys, re, subprocess, bisect

if len(sys.argv) < 2 or sys.argv[1] in ('-h', '--help') or '--help' in sys.argv[1:]:
    if any(a in ('-h', '--help') for a in sys.argv[1:]):
        print(__doc__.strip())
        sys.exit(0)
    sys.stderr.write('usage: v3scan.py LIB.so [--unreached]\n')
    sys.exit(2)

lib_path = sys.argv[1]
extra_args = sys.argv[2:]
if any(a != '--unreached' for a in extra_args) or not os.path.isfile(lib_path):
    sys.stderr.write(f'v3scan.py: invalid arguments or missing file: {lib_path}\n')
    sys.exit(2)

env = dict(os.environ, LC_ALL='C')
ins = []  # (addr, text)
try:
    dis = subprocess.run(['objdump', '-d', '--no-show-raw-insn', lib_path], capture_output=True, text=True, env=env, check=True)
    sym = subprocess.run(['readelf', '-W', '--dyn-syms', lib_path], capture_output=True, text=True, env=env, check=True)
except subprocess.CalledProcessError as e:
    sys.stderr.write(f'v3scan.py: command failed ({e.cmd[0]}): {e.stderr.strip()}\n')
    sys.exit(2)

for l in dis.stdout.splitlines():
    m = re.match(r'\s+([0-9a-f]+):\t(.*)', l)
    if m: ins.append((int(m.group(1), 16), m.group(2).strip()))
addrs = [a for a, _ in ins]
exp = {}
for l in sym.stdout.splitlines():
    f = l.split()
    if len(f) >= 8 and f[3] in ('FUNC', 'IFUNC') and f[6] != 'UND':
        exp.setdefault(int(f[1], 16), []).append(f[7])

# Aligned stack accesses:
# - VEX/AVX aligned moves require 32B alignment for %ymm, 16B for %xmm.
# - Legacy non-VEX 128-bit SSE memory-operand instructions referencing (%esp)/(%ebp) with %xmm require 16B alignment.
ALIGNED_MOVE = re.compile(r'^(v?movdqa(?:32|64)?|v?movap[sd]|v?movntdq|v?movntp[sd]|movntdqa)\s.*\(%e[bs]p')
LEGACY_SSE_MEM = re.compile(
    r'^(?:p(?:or|andn?|xor|cmpeq[bwdq]|cmpgt[bwdq]|add(?:[bwdq]|u?s[bw])|sub(?:[bwdq]|u?s[bw])|'
    r'mul(?:(?:h?u?|l)[wd]|dq|udq|hrsw)|madd(?:wd|ubsw)|unpck[lh](?:bw|wd|dq|qdq)|packu?s(?:wb|dw)|'
    r'shuf(?:d|hw|lw|b)|alignr|min[su][bwd]|max[su][bwd]|avg[bw]|sadbw|hadd(?:w|d|sw)|hsub(?:w|d|sw)|'
    r'sign[bwd]|abs[bwd]|test|blend(?:vb|w)|clmulqdq)|'
    r'(?:add|sub|mul|div|min|max|andn?|or|xor|cmp|shuf|unpck[lh]|round|dp|hadd|hsub|addsub|blend)p[sd]|'
    r'sqrtp[sd]|rcpps|rsqrtps|cvtdq2ps|cvtp[sd]2dq|cvttp[sd]2dq|cvtpd2ps|aes(?:enc|enclast|dec|declast|imc|keygenassist)|'
    r'mpsadbw|blendvp[sd])\s.*%xmm\d+.*'
)
REALIGN_16 = re.compile(r'^andl?\s+\$(?:0xfffffff0|-16|-0x10),%esp$')
REALIGN_32 = re.compile(r'^andl?\s+\$(?:0xffffff[ce]0|-32|-0x20|-64|-0x40),%esp$')
BR = re.compile(r'^(?:(?:addr16|data16|bnd|notrack|ds|cs) +)*(call|j[a-z]+)\s+([0-9a-f]+)\b')
TERM = re.compile(r'^(?:(?:bnd|notrack|repz|rep) +)*(?:ret|retl|ud2|hlt|jmp)\b')

def req_align(x):
    if ALIGNED_MOVE.match(x):
        return 32 if '%ymm' in x else 16
    if '(%esp' in x or '(%ebp' in x:
        if LEGACY_SSE_MEM.match(x):
            return 16
    return 0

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
    out = []
    while i < len(ins) and ins[i][0] < end:
        out.append(ins[i]); i += 1
    return out

# Intra-function CFG worklist tracking min guaranteed stack alignment (4, 16, or 32) at each instruction
# so forward jumps past realignment and 16B realigns before 32B %ymm spills are never missed.
info = {}  # st -> (direct_violation_by_req: {16: (a,x), 32: (a,x)}, call_edges: [(callee_st, guaranteed_align)])
for st in s:
    blist = body(st)
    if not blist:
        info[st] = ({}, [])
        continue
    idx_of = {a: idx for idx, (a, _) in enumerate(blist)}
    min_al = {}  # idx -> min guaranteed alignment (4, 16, 32)
    work = [(0, 4)]
    while work:
        idx, al = work.pop()
        prev = min_al.get(idx)
        if prev is not None and prev <= al:
            continue
        min_al[idx] = al if prev is None else min(prev, al)
        cur_al = min_al[idx]
        _, x = blist[idx]
        nxt_al = cur_al
        if REALIGN_32.match(x):
            nxt_al = max(nxt_al, 32)
        elif REALIGN_16.match(x):
            nxt_al = max(nxt_al, 16)
        m = BR.match(x)
        if m and m.group(1) != 'call':
            t = int(m.group(2), 16)
            if t in idx_of:
                work.append((idx_of[t], nxt_al))
            if m.group(1) == 'jmp':
                continue
        if not TERM.match(x) and idx + 1 < len(blist):
            work.append((idx + 1, nxt_al))

    direct = {}  # req -> (addr, insn)
    edges = []   # (target_st, guaranteed_align_at_call)
    for idx, (a, x) in enumerate(blist):
        al = min_al.get(idx)
        if al is None:
            continue
        ra = req_align(x)
        if ra > al and ra not in direct:
            direct[ra] = (a, x)
        m = BR.match(x)
        if m:
            t = int(m.group(2), 16)
            if t in starts and t != st:
                edges.append((t, min(al, 16)))
    info[st] = (direct, edges)

# why[st] = {req_align: ((addr, insn), owner_st)} for requirements not satisfied by entry 4B alignment
why = {st: {ra: (v, st) for ra, v in info[st][0].items()} for st in s if info[st][0]}
changed = True
while changed:   # fixpoint over the call graph (cycles included)
    changed = False
    for st in s:
        w = why.setdefault(st, {})
        for t, al in info[st][1]:
            tw = why.get(t)
            if not tw:
                continue
            for ra, val in tw.items():
                if ra > al and ra not in w:
                    w[ra] = val
                    changed = True

for st in sorted(exp):
    w = why.get(st)
    if w:
        r = w[min(w)]
        print('%s\t%x %s (in fn %x)' % (','.join(exp[st]), r[0][0], r[0][1], r[1]))
if '--unreached' in extra_args:
    seen = set(); stack = list(exp)
    while stack:
        st = stack.pop()
        if st in seen or st not in info: continue
        seen.add(st); stack += [t for t, _ in info[st][1]]
    for st in s:
        if info[st][0] and st not in seen:
            v = info[st][0][min(info[st][0])]
            print('unreached %x %s' % (st, v[1]))
