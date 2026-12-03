#!/usr/bin/env python3
"""Turn clang's MSVC-ABI x64 assembly (FH3: __CxxFrameHandler3 + FuncInfo) into FH4 (__CxxFrameHandler4 + the
compressed FuncInfo4 MSVC emits with /d2FH4, the default since VS 2019), so tests run the builtin FH4 handler
on real compiler output: clang itself only emits FH3.

  fh4conv.py IN.s OUT.s MODE CC...
  MODE fh3     FH3 kept; only the noexcept flag is added (below)
       fh4     FuncInfo4 per function and catch funclet, each with its own ip-to-state map; continuation
               addresses in the handler map relative to the function (one, or two chosen by the funclet's
               return value 0/1); minimal integer encodings
       fh4sep  separated: one segmented ip-to-state map per function (funclet start, map) referenced by
               every FuncInfo4, BBT flags, continuation addresses as RVAs (two) or none (the funclet returns
               the address); integer encodings cycle through all five widths
  CC           the assembler command (clang --target=x86_64-pc-windows-msvc): a first pass assembles the
               code once to learn the label distances the compressed encodings need

clang does not mark noexcept functions in the EH tables (MSVC does: FuncInfo flag 4, FuncInfo4 NoExcept):
functions named nx_* get the flag. Unwind map entries are of type RVA (the cleanup funclet), as MSVC emits
for funclets; the handler gets (object, establisher frame) and the funclet uses the frame (rdx).
"""
import os, re, struct, subprocess, sys, tempfile

LABEL = re.compile(r'^("(?:[^"]+)"|[^\s:#"]+):')

def strip(s):
    return s[1:-1] if s.startswith('"') and s.endswith('"') else s

def quote(s):
    return '"' + s + '"'

def operand(line):
    m = re.match(r'\s*\.long\s+(.*?)\s*(#.*)?$', line)
    return m.group(1) if m else None

def parse_ref(op):
    """'sym@IMGREL[+n]' -> (symbol name, addend); '0' -> None"""
    op = op.strip()
    if op == '0':
        return None
    m = re.match(r'^\(?(.+?)\)?@IMGREL(?:\+(\d+))?$', op)
    if not m:
        raise SystemExit('fh4conv: unexpected operand ' + op)
    return strip(m.group(1)), int(m.group(2) or 0)

def enc(v, width=None):
    assert v >= 0
    minw = 1 if v < 1 << 7 else 2 if v < 1 << 14 else 3 if v < 1 << 21 else 4 if v < 1 << 28 else 5
    w = max(minw, width or 1)
    if w == 1: return [v << 1]
    if w == 2: return [(v << 2 | 1) & 0xFF, v >> 6]
    if w == 3: return [(v << 3 | 3) & 0xFF, (v >> 5) & 0xFF, v >> 13]
    if w == 4: return [(v << 4 | 7) & 0xFF, (v >> 4) & 0xFF, (v >> 12) & 0xFF, v >> 20]
    return [0x0F] + list(struct.pack('<I', v))

def coff_section(path, name):
    d = open(path, 'rb').read()
    nsec, = struct.unpack_from('<H', d, 2)
    opt, = struct.unpack_from('<H', d, 16)
    for i in range(nsec):
        o = 20 + opt + 40 * i
        if d[o:o + 8].rstrip(b'\0').decode() == name:
            size, ptr = struct.unpack_from('<II', d, o + 16)
            return d[ptr:ptr + size]
    raise SystemExit('fh4conv: no section ' + name)

def dtor_with_obj(code):
    """a cleanup funclet that only calls a destructor on an object of the parent frame (clang:
    leaq N(%rdx), %rbp ... leaq M(%rbp), %rcx; callq DTOR): (DTOR, N + M), for an unwind map entry of type
    DtorWithObj (MSVC's usual entry: the handler gets the object), else None"""
    if '.seh_endprologue' not in code or '.seh_startepilogue' not in code: return None
    pro, rest = code[:code.index('.seh_endprologue')], code[code.index('.seh_endprologue') + 1:code.index('.seh_startepilogue')]
    rest = [l for l in rest if l != 'nop']
    fr = [re.match(r'leaq\s+(-?\d+)\(%rdx\), %rbp$', l) for l in pro]
    fr = [m for m in fr if m]
    if len(fr) != 1 or len(rest) != 2: return None
    m1, m2 = re.match(r'leaq\s+(-?\d+)\(%rbp\), %rcx$', rest[0]), re.match(r'callq\s+(\S+)$', rest[1])
    if not m1 or not m2: return None
    off = int(fr[0].group(1)) + int(m1.group(1))
    return (m2.group(1), off) if off >= 0 else None

def split_states(f, label_proc, x):
    """FH3 has one state space per function, its catch funclets included; FH4 (as MSVC emits it) gives the
    function and each catch funclet a state space of its own: the funclet's states are local to it (its
    unwind map ends at -1 where the catch begins) and the catch of a try is one state in its owner's
    numbering (catchHigh). Returns {proc: {'unwind': [(to, action)], 'tries': [...], 'ip': [(ref, state)]}}."""
    n = len(f['unwind'])
    to = [t for t, _ in f['unwind']]
    rng = []                                      # (try, its catch states (tryHigh, catchHigh], handler funclets)
    for t in f['tries']:
        rng.append((t, set(range(t[1] + 1, t[2] + 1)), [h[3] for h in t[3]]))
    func_of = {}                                  # catch funclet -> its try's catch states
    for t, r, hs in rng:
        for h in hs: func_of[h] = r
    per = {}
    for ref, st in f['ip']:
        per.setdefault(label_proc[ref[0]], []).append((ref, st))
    parent = x
    procs = [parent] + [h for _, _, hs in rng for h in hs]
    owner = [None] * n
    for p in procs:
        for _, st in per.get(p, []):
            s = st
            while s >= 0 and (p == parent or s in func_of[p]):
                if owner[s] is None: owner[s] = p
                s = to[s]
    for s in range(n):
        if owner[s] is None:
            inner = [(len(r), hs[0]) for _, r, hs in rng if s in r]
            owner[s] = min(inner)[1] if inner else parent
    res = {}
    for p in procs:
        tries = [(t, r) for t, r, _ in rng if owner[t[0]] == p]
        keep = sorted(set(s for s in range(n) if owner[s] == p) | set(t[2] for t, _ in tries))
        rank = {s: k for k, s in enumerate(keep)}
        def local(s):
            if s in rank and owner[s] == p: return rank[s]
            for t, r in tries:
                if s in r: return rank[t[2]]
            return -1
        uw = []
        for s in keep:
            coll = [r for t, r in tries if t[2] == s]
            if coll:
                base = [q for q in coll[0] if to[q] not in coll[0]]
                uw.append((local(to[base[0]]) if base else -1, None))
            else:
                uw.append((local(to[s]), f['unwind'][s][1]))
        res[p] = dict(unwind=uw, tries=[(local(t[0]), local(t[1]), rank[t[2]], t[3]) for t, _ in tries],
                      ip=[(ref, local(st) if st >= 0 else -1) for ref, st in per.get(p, [])])
    return res

def main():
    src, dst, mode, cc = sys.argv[1], sys.argv[2], sys.argv[3], sys.argv[4:]
    # clang prints names ending in '@' unquoted before @IMGREL (_CTA4PEAUMulti@@@IMGREL), which it then
    # cannot assemble: quote them
    text = re.sub(r'(^|[\s,(])([^\s",()]+@)@IMGREL', r'\1"\2"@IMGREL', open(src).read(), flags=re.M)
    lines = text.split('\n')

    # procedures, the labels in them, their handler data and catch return labels
    body = {}
    label_line, label_proc, procs, handlerdata, leas, handler_line = {}, {}, [], {}, {}, {}
    cur, pending, section, after_hd = None, [], '.text', None
    blocks, block_lines, curblock = {}, {}, None
    for i, l in enumerate(lines):
        s = l.strip()
        m = LABEL.match(l)
        if m:
            name = strip(m.group(1))
            label_line[name] = i
            if section.startswith('.xdata'):
                curblock = name; blocks[name] = []; block_lines[name] = []
            elif cur: label_proc[name] = cur
            else: pending.append(name)
            continue
        if s.startswith('.seh_proc'):
            cur = strip(s.split(None, 1)[1]); procs.append(cur); body[cur] = []
            for p in pending: label_proc[p] = cur
            pending = []
            label_proc[cur] = cur
        elif s.startswith('.seh_endproc'):
            body.setdefault(cur, [])
            cur = None
        elif s.startswith('.seh_handler ') and '__CxxFrameHandler3' in s:
            handler_line[cur] = i
        elif s == '.seh_handlerdata':
            after_hd = cur
        elif after_hd and s.startswith('.long') and '$cppxdata$' in s:
            handlerdata[after_hd] = (strip(parse_ref(operand(l))[0])[len('$cppxdata$'):], i)
            after_hd = None
        elif s.startswith('.section') or s in ('.text', '.data', '.bss'):
            section = s.split()[1] if s.startswith('.section') else s
            curblock = None; after_hd = None
        elif cur and s and not s.startswith('#') and (not s.startswith('.') or s.startswith('.seh_endprologue') or s.startswith('.seh_startepilogue')):
            body[cur].append(re.sub(r'\s*#.*$', '', s))
            if re.match(r'leaq\s+(\.LBB\S+)\(%rip\), %rax$', s):
                leas.setdefault(cur, []).append((i, re.match(r'leaq\s+(\S+)\(%rip\)', s).group(1)))
        elif False and cur and re.match(r'leaq\s+(\.LBB\S+)\(%rip\), %rax$', s):
            leas.setdefault(cur, []).append((i, re.match(r'leaq\s+(\S+)\(%rip\)', s).group(1)))
        elif curblock and s.startswith('.long'):
            blocks[curblock].append(operand(l)); block_lines[curblock].append(i)
        elif curblock and s and not s.startswith('#') and not s.startswith('.p2align'):
            curblock = None

    out = list(lines)
    if mode == 'fh3':   # i386: FuncInfo is L__ehtable$<function>, EHFlags its ninth field
        for name in blocks:
            if name.startswith('L__ehtable$?nx_') and len(blocks[name]) >= 9:
                out[block_lines[name][8]] = '\t.long\t%d' % (int(blocks[name][8]) | 4)
    funcs = {}
    for name in blocks:
        if not name.startswith('$cppxdata$'): continue
        x = name[len('$cppxdata$'):]
        b = blocks[name]
        f = dict(maxstate=int(b[1]), ntry=int(b[3]), nip=int(b[5]), ehflags=int(b[9]), ehflags_line=block_lines[name][9])
        uw = blocks.get('$stateUnwindMap$' + x, [])
        f['unwind'] = [(int(uw[2 * k]), parse_ref(uw[2 * k + 1])) for k in range(f['maxstate'])]
        tm = blocks.get('$tryMap$' + x, [])
        f['tries'] = []
        for k in range(f['ntry']):
            t = tm[5 * k:5 * k + 5]
            hm = blocks[parse_ref(t[4])[0]]
            hs = [(int(hm[5 * j]), hm[5 * j + 1], int(hm[5 * j + 2]), parse_ref(hm[5 * j + 3])[0], int(hm[5 * j + 4])) for j in range(int(t[3]))]
            f['tries'].append((int(t[0]), int(t[1]), int(t[2]), hs))
        ip = blocks.get('$ip2state$' + x, [])
        f['ip'] = [(parse_ref(ip[2 * k]), int(ip[2 * k + 1])) for k in range(f['nip'])]
        funcs[x] = f

    if mode == 'fh3':
        for x, f in funcs.items():
            if x.startswith('?nx_'):
                out[f['ehflags_line']] = '\t.long\t%d' % (f['ehflags'] | 4)
        open(dst, 'w').write('\n'.join(out))
        return
    sep = mode == 'fh4sep'

    # catch funclets: the parent frame slot and the catch return targets (two: the funclet returns 0 or 1)
    catch_frame, conts = {}, {}
    for f in funcs.values():
        for t in f['tries']:
            for h in t[3]:
                catch_frame[h[3]] = h[4]
    for p, ls in leas.items():
        if p not in catch_frame: continue
        targets = []
        for _, lab in ls:
            if lab not in targets: targets.append(lab)
        if len(targets) == 2 or (len(targets) == 1 and not sep):
            conts[p] = targets
            if len(targets) == 2:
                for li, lab in ls: out[li] = '\tmovl\t$%d, %%eax' % targets.index(lab)

    # pass 1: the label distances (ip map deltas, function-relative continuations)
    exprs, aliases = [], {}
    def alias(name):                      # llvm-mc misreads differences of quoted names with '@' in them
        if name not in aliases: aliases[name] = '.Lfh4_%d' % len(aliases)
        return aliases[name]
    def dist(a, b):                       # (sym, addend) pairs: a - b, via the first pass
        exprs.append('(%s+%d)-(%s+%d)' % (alias(a[0]), a[1], alias(b[0]), b[1]))
        return len(exprs) - 1
    split = {x: split_states(f, label_proc, x) for x, f in funcs.items()}
    ipmaps = {}
    for x, sp in split.items():
        maps = {}
        for p, o in sp.items():
            prev, row = (p, 0), []
            for ref, st in o['ip']:
                row.append((dist(ref, prev), st)); prev = ref
            maps[p] = row
        ipmaps[x] = maps
    cont_dist = {}
    if not sep:
        for p, targets in conts.items():
            cont_dist[p] = [dist((lab, 0), (label_proc[lab], 0)) for lab in targets]
    with tempfile.TemporaryDirectory() as tmp:
        s1, o1 = os.path.join(tmp, 'p1.s'), os.path.join(tmp, 'p1.o')
        p1 = list(out)
        for name, a in aliases.items(): p1[label_line[name]] += '\n' + a + ':'
        open(s1, 'w').write('\n'.join(p1) + '\n\t.section\t.fh4dbg,"dr"\n' + ''.join('\t.long\t%s\n' % e for e in exprs))
        subprocess.check_call(cc + ['-c', '-o', o1, s1])
        raw = coff_section(o1, '.fh4dbg')
    vals = struct.unpack('<%di' % len(exprs), raw[:4 * len(exprs)])
    bad = [exprs[k] for k, v in enumerate(vals) if v < 0]
    if bad: raise SystemExit('fh4conv: negative distances: ' + ' '.join(bad[:4]))

    counter = [0]
    def E(v):
        w = None
        if sep:
            w = 1 + counter[0] % 5; counter[0] += 1
        return '\t.byte\t' + ', '.join(str(b) for b in enc(v, w)) + '\n'
    asm = ['\n\t.section\t.xdata,"dr"\n']
    for x, f in funcs.items():
        maps = ipmaps[x]
        for p, o in split[x].items():
            if p not in handlerdata: continue
            if o['unwind']:
                cnt = E(len(o['unwind']))   # state -1 points at this count, as MSVC encodes it (map-2 from 128 entries)
                asm.append('%s:\n' % quote('$fh4uw$' + p) + cnt)
                first = -(cnt.count(',') + cnt.count('.byte'))
                starts, pos = [], 0
                for k, (to, act) in enumerate(o['unwind']):
                    if to >= k: raise SystemExit('fh4conv: unwind map of %s goes forward' % p)
                    starts.append(pos)
                    dt = sep and act and dtor_with_obj(body.get(act[0], []))
                    typ = 1 if dt else 3 if act else 0
                    e = E((pos - (starts[to] if to >= 0 else first)) << 2 | typ)
                    if dt: e += '\t.long\t%s@IMGREL\n' % dt[0] + E(dt[1])
                    elif act: e += '\t.long\t%s@IMGREL\n' % quote(act[0])
                    asm.append(e)
                    pos += e.count(',') + e.count('.byte') + 4 * e.count('.long')
            if o['tries']:
                asm.append('%s:\n' % quote('$fh4try$' + p) + E(len(o['tries'])))
                for k, (lo, hi, ch, _) in enumerate(o['tries']):
                    asm.append(E(lo) + E(hi) + E(ch) + '\t.long\t%s@IMGREL\n' % quote('$fh4hm$%d$%s' % (k, p)))
                for k, (_, _, _, hs) in enumerate(o['tries']):
                    asm.append('%s:\n' % quote('$fh4hm$%d$%s' % (k, p)) + E(len(hs)))
                    for adj, ty, obj, handler, _ in hs:
                        c = conts.get(handler, [])
                        hdr = (1 if adj else 0) | (2 if ty != '0' else 0) | (4 if obj else 0) | (8 if sep and c else 0) | len(c) << 4
                        e = '\t.byte\t%d\n' % hdr
                        if adj: e += E(adj)
                        if ty != '0': e += '\t.long\t%s\n' % ty
                        if obj: e += E(obj)
                        e += '\t.long\t%s@IMGREL\n' % quote(handler)
                        for n, lab in enumerate(c):
                            e += '\t.long\t%s@IMGREL\n' % lab if sep else E(vals[cont_dist[handler][n]])
                        asm.append(e)
            row = maps.get(p, [])
            asm.append('%s:\n' % quote('$fh4ip$' + p) + E(len(row)) + ''.join(E(vals[d]) + E(st + 1) for d, st in row))
        owners = [p for p in split[x] if p in handlerdata]
        if sep:
            asm.append('%s:\n' % quote('$fh4seg$' + x) + E(len(owners)) +
                       ''.join('\t.long\t%s@IMGREL\n\t.long\t%s@IMGREL\n' % (quote(p), quote('$fh4ip$' + p)) for p in owners))
        for p in owners:
            o = split[x][p]
            is_catch = p in catch_frame
            hdr = (1 if is_catch else 0) | (6 if sep else 0) | (8 if o['unwind'] else 0) | (0x10 if o['tries'] else 0) | \
                  (0x20 if f['ehflags'] & 1 else 0) | (0x40 if x.startswith('?nx_') else 0)
            e = '%s:\n\t.byte\t%d\n' % (quote('$fh4$' + p), hdr)
            if sep: e += E(0)                                      # BBT flags
            if o['unwind']: e += '\t.long\t%s@IMGREL\n' % quote('$fh4uw$' + p)
            if o['tries']: e += '\t.long\t%s@IMGREL\n' % quote('$fh4try$' + p)
            e += '\t.long\t%s@IMGREL\n' % quote(('$fh4seg$' + x) if sep else ('$fh4ip$' + p))
            if is_catch: e += E(catch_frame[p])
            asm.append(e)
            out[handler_line[p]] = out[handler_line[p]].replace('__CxxFrameHandler3', '__CxxFrameHandler4')
            out[handlerdata[p][1]] = '\t.long\t%s@IMGREL' % quote('$fh4$' + p)
    open(dst, 'w').write('\n'.join(out) + ''.join(asm))

main()
