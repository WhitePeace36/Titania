#!/usr/bin/env python3
"""Compare Titania's builtin exports with Wine's .spec files.

For every DLL Titania serves as a builtin (src/loader.cpp `builtins[]`), list the functions Wine
implements (spec entries that are not `stub`) and that no Titania export table provides, by name,
within the DLL's builtin group (a function exported by any DLL of the same group resolves).

Resolution uses the built runtime (`build/titania --resolve`), so the loader's own fallbacks
(groups, ntdll's C runtime, kernelbase's shlwapi part, generated ICU/OpenGL tables) count.

usage: gen/wine_gap.py WINE/dlls [--dll NAME] [--names] [--summary] [--titania build/titania]
  --summary       one line per DLL: implemented-by-wine, missing, coverage
  --dll NAME      only this DLL; with --names print the missing function names
  --names         print "dll!name" for every missing function
Only x86_64-relevant exports are considered (spec lines restricted with -arch=win32/i386 are skipped).
"""
import argparse
import glob
import os
import re
import subprocess

line_re = re.compile(r'^\s*(?:\d+|@)\s+(stdcall|cdecl|varargs|thiscall|extern|stub|fastcall)\s+((?:-\S+\s+)*)([\w$@?.]+)')


def builtins():
    src = open('src/loader.cpp').read()
    a = src.index('builtins[] = {')
    return dict(re.findall(r'\{ "([\w.\-]+)", "(\w+)" \}', src[a:src.index('};', a)]))


def titania_exports():
    """{dll: set(names)} from TT_EXPORTS tables (see gen/list_exports.py)."""
    out = {}
    for fn in sorted(glob.glob('src/*.cpp') + glob.glob('src/*.inc')):
        text = open(fn, encoding='utf-8', errors='replace').read()
        for m in re.finditer(r'TT_EXPORTS\(\s*"([^"]+)"\s*,\s*\w+\s*,(.*?)\)\s*$', text, re.S | re.M):
            dll, body = m.group(1), m.group(2)
            s = out.setdefault(dll, set())
            for x in re.finditer(r'TT_X(?:NT)?\((\w+)\)|\{\s*"([^"]+)"\s*,', body):
                s.add(x.group(1) or x.group(2))
    return out


def wine_exports(root, dll):
    d = os.path.join(root, dll if os.path.isdir(os.path.join(root, dll)) else dll + '.dll')
    spec = os.path.join(d, os.path.basename(d).split('.')[0] + '.spec')
    if not os.path.exists(spec):
        return None
    names = set()
    for line in open(spec, errors='replace'):
        m = line_re.match(line)
        if not m:
            continue
        kind, flags, name = m.groups()
        if kind == 'stub' or '-private' in flags:
            continue
        if '-arch=' in flags and not re.search(r'-arch=[^ ]*(x86_64|win64|!i386|!win32)', flags):
            continue
        if '-arch=!' in flags and re.search(r'-arch=![^ ]*(x86_64|win64)', flags):
            continue
        names.add(name)
    return names


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument('wine_dlls')
    ap.add_argument('--dll')
    ap.add_argument('--names', action='store_true')
    ap.add_argument('--summary', action='store_true')
    ap.add_argument('--titania', default='build/titania')
    a = ap.parse_args()
    groups = builtins()
    wine = {}
    for dll in sorted(groups):
        if a.dll and dll != a.dll:
            continue
        w = wine_exports(a.wine_dlls, dll)
        if w:
            wine[dll] = w
    query = ''.join('%s!%s\n' % (dll, n) for dll, w in wine.items() for n in sorted(w))
    out = subprocess.run([a.titania, '--resolve'], input=query, capture_output=True, text=True, check=True).stdout
    unresolved = {}
    for line in out.splitlines():
        dll, name = line.split('!', 1)
        unresolved.setdefault(dll, []).append(name)
    total_w = total_m = 0
    rows = []
    for dll, w in wine.items():
        missing = sorted(unresolved.get(dll, []))
        total_w += len(w)
        total_m += len(missing)
        rows.append((dll, len(w), missing))
    if a.summary or not a.names:
        for dll, n, missing in sorted(rows, key=lambda r: -len(r[2])):
            print('%-20s wine %5d  missing %5d  coverage %5.1f%%' % (dll, n, len(missing), 100.0 * (n - len(missing)) / n))
        print('%-20s wine %5d  missing %5d  coverage %5.1f%%' % ('TOTAL', total_w, total_m, 100.0 * (total_w - total_m) / max(total_w, 1)))
    if a.names:
        for dll, n, missing in rows:
            for name in missing:
                print('%s!%s' % (dll, name))


main()
