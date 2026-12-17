#!/usr/bin/env python3
"""List imports (lines "dll!name", e.g. from delay_imports.py) that no Titania source exports.

usage: missing_imports.py imports.txt
Matches by name only (TT_X(name) or { "name", ... } in src/), so a name exported by another DLL
counts as present; check the reported DLL groups by hand.
"""
import glob
import re
import sys

names = set()
for f in glob.glob('src/*.cpp') + glob.glob('src/*.inc'):
    s = open(f, errors='replace').read()
    names |= set(re.findall(r'TT_X(?:NT)?\((\w+)\)', s))
    names |= set(re.findall(r'\{\s*"(\w+)"\s*,', s))
missing = {}
for line in open(sys.argv[1]):
    if '!' not in line:
        continue
    dll, name = line.strip().split('!', 1)
    if name not in names:
        missing.setdefault(dll.lower(), []).append(name)
for dll, v in sorted(missing.items()):
    print(dll, len(v), ' '.join(v))
