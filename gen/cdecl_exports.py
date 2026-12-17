#!/usr/bin/env python3
"""Mark the exports that are __cdecl on 32-bit Windows as CDECL in their definitions.

On x64 there is one calling convention (CDECL == WINAPI == ms_abi), so this changes nothing there.
On x86, Win32 APIs are __stdcall (callee pops) but the C runtime, ICU, ntdll's C-runtime subset and
the varargs exports are __cdecl. Run after adding CRT exports; it is idempotent.

usage: gen/cdecl_exports.py [--check]
"""
import glob
import re
import sys

CDECL_DLLS = {'msvcrt', 'icu', 'icuuc', 'icuin', 'ucrtbase'}
EXTRA = {'wsprintfA', 'wsprintfW', 'wnsprintfA', 'wnsprintfW', 'DbgPrint', 'DbgPrintEx'}

files = sorted(glob.glob('src/*.cpp'))
exports = {}   # symbol -> set of (dll, export name)
block_re = re.compile(r'TT_EXPORTS\(\s*"([^"]+)"\s*,\s*\w+\s*,(.*?)\)\s*\n(?=\S|\Z)', re.S)
for f in files:
    s = open(f).read()
    for m in block_re.finditer(s):
        dll, body = m.group(1), m.group(2)
        for n in re.findall(r'TT_X(?:NT)?\((\w+)\)', body):
            exports.setdefault('tt_' + n, set()).add((dll, n))
        for n, sym in re.findall(r'\{\s*"([^"]+)"\s*,\s*\(void \*\)\s*(\w+)\s*\}', body):
            exports.setdefault(sym, set()).add((dll, n))


def is_cdecl(dll, name):
    if dll in CDECL_DLLS or name in EXTRA:
        return True
    return dll == 'ntdll' and (name[0] == '_' or name[0].islower())


cdecl, conflicts = set(), []
for sym, uses in exports.items():
    kinds = {is_cdecl(d, n) for d, n in uses}
    if True in kinds:
        cdecl.add(sym)
    if len(kinds) == 2:
        conflicts.append((sym, sorted(uses)))

changed = 0
for f in files:
    s = open(f).read()
    orig = s
    for sym in cdecl:
        s = re.sub(r'\bWINAPI(\s+(?:const\s+)?[\w:<>]+(?:\s*\*+\s*|\s+)' + re.escape(sym) + r'\s*\()', r'CDECL\1', s)
    if s != orig:
        changed += 1
        if '--check' not in sys.argv:
            open(f, 'w').write(s)
        print('cdecl:', f)
for sym, uses in conflicts:
    print('warning: %s is exported as both cdecl and stdcall: %s' % (sym, uses), file=sys.stderr)
print('%d cdecl exports, %d files changed' % (len(cdecl), changed))
sys.exit(1 if '--check' in sys.argv and changed else 0)
