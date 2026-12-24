#!/usr/bin/env python3
"""How many bytes each x86 export of Windows 11 (10.0.26100) takes off the stack, put to work.

Input: the tables pops.py read from the code of Windows' own DLLs (dll, name or #ordinal, kind, bytes, how), and the
one of the differences (dll, name, bytes, "by dll!name"): it has the exports that lead through an API set to another DLL.
Writes, from the repository's root:
  tests/conformance/windows-26100-i386-pops.tsv   dll, name, bytes, s (`ret N` of a system call stub: certain) or
                                                  c (a walk through the code; 0 is left out: it can also mean cdecl)
  src/win32u_table.inc                            the counts that were unknown (-1), and x86's where Titania's was another
  src/*.cpp                                       the "not implemented" stubs of ordinals without a name: TT_TAKES(stub, n)
  tests/stack_bytes_table.h                       what tests/stack_bytes.c calls: every export that only says "not implemented"
usage: gen/gen_stack_bytes.py pops.tsv... stack_bytes_differences.tsv
"""
import re, sys

OUT, W32, HDR = 'tests/conformance/windows-26100-i386-pops.tsv', 'src/win32u_table.inc', 'tests/stack_bytes_table.h'
STUBS = {'src/ordinals_win26100.cpp': 'ord_(?:hr|w32|err)_0', 'src/shcore_ext.cpp': 'tt_shcore_ord_stub',
         'src/shlwapi_misc.cpp': 'tt_shlwapi_ord_stub', 'src/dwmapi_ext.cpp': 'tt_dwmapi_ord_stub',
         'src/uxtheme_ext.cpp': 'tt_uxtheme_ord_(?:stub|zero)', 'src/mmdevapi.cpp': 'tt_mmdevapi_ord_stub',
         'src/kernel32_p3_ext.cpp': 'tt_userenv_ord_stub', 'src/wininet.cpp': 'tt_wininet_ord_stub',
         'src/comdlg_extra.cpp': 'tt_comdlg32_ord_stub', 'src/comctl32.cpp': 'tt_comctl32_ord_stub',
         'src/xinput.cpp': 'tt_xinput14_ord109_stub'}

rows, known = {}, {}
for l in (l for f in sys.argv[1:] for l in open(f, encoding='latin1')):
    p = l.rstrip('\n').split('\t')
    if p[0][0] == '#': continue
    if p[3].startswith('by ') and int(p[2]): known[p[0], p[1]] = int(p[2]), 'c'
    elif p[0].endswith('.dll') and p[1] != '-': rows[p[0].removesuffix('.dll'), p[1]] = p[2:]

def pops(dll, name):
    """(bytes, kind) of an export, through forwarders and `jmp [import]`; None when not known"""
    for _ in range(8):
        r = rows.get((dll, name))
        if not r: return None
        if r[0] in ('stub', 'code'): return int(r[1]), r[0][0]
        m = re.match(r'(.+?)(?:\.dll)?\.([^.]+)$', r[2]) if r[0] in ('forward', 'import') else None
        if not m: return None
        dll, name = m[1].lower(), m[2]
    return None

for k in rows:
    p = pops(*k)
    if p and (p[1] == 's' or p[0]): known[k] = p
with open(OUT, 'w') as f:
    f.write('# bytes that each x86 export of Windows 11 (10.0.26100) takes off the stack: gen/gen_stack_bytes.py\n')
    for (d, n), (b, k) in sorted(known.items()): f.write(f'{d}\t{n}\t{b}\t{k}\n')

def count(m):
    k = known.get(('win32u', m[1]))
    if not k or k[0] == 4 * int(m[2]): return m[0]
    return f'TT_WIN32U({m[1]}, {k[0] // 4})' if m[2] == '-1' else f'TT_WIN32U({m[1]}, TT_64 ? {m[2]} : {k[0] // 4})'
s = open(W32).read()
s = re.sub(r'TT_WIN32U\((\w+), (-?\d+)\)', count, s)
open(W32, 'w').write(s)

test = []
real = set(re.findall(r'\bTT_X\((Nt\w+)\)', open('src/win32u_ext.cpp').read()))
sysc = open('src/syscall.cpp').read()
real |= set(re.findall(r'\{ "(Nt\w+)", "', sysc[sysc.index('w32_forward[] ='):sysc.index('w32_adapters[] =')]))
for n in re.findall(r'^TT_WIN32U\((\w+),', s, re.M):
    if n not in real and ('win32u', n) in known: test.append(('win32u', n))

for path, stub in STUBS.items():
    dll, out = '', []
    entry = re.compile(r'((?:"#|ORD_X\()(\d+)(?:"|), (?:\(void \*\))?)(?:TT_TAKES\((%s), \d+\)|(%s)\b)' % (stub, stub))
    def takes(m):
        k = known.get((dll, '#' + m[2]))
        if not k: return m[0]
        test.append((dll, '#' + m[2]))
        return f'{m[1]}TT_TAKES({m[3] or m[4]}, {k[0] // 4})'
    for l in open(path):
        m = re.match(r'TT_EXPORTS\("(\w+)"', l)
        if m: dll = m[1]
        out.append(entry.sub(takes, l))
    open(path, 'w').writelines(out)

with open(HDR, 'w') as f:
    f.write('/* exports that only answer "not implemented", with the bytes Windows 11 takes off the x86 stack: gen/gen_stack_bytes.py */\n')
    for d, n in test: f.write(f'{{ "{d}", "{n}", {known[d, n][0]} }},\n')
