#!/usr/bin/env python3
"""Resolve "dll!#N" import lines through src/ordinals.inc and report whether Titania exports them.

usage: resolve_ordinals.py imports.txt
"""
import glob
import re
import sys

table = {}
for m in re.finditer(r'\{ "([^"]+)", (\d+), "(\w+)" \}', open('src/ordinals.inc').read()):
    table[(m.group(1), int(m.group(2)))] = m.group(3)
names = set()
for f in glob.glob('src/*.cpp'):
    s = open(f, errors='replace').read()
    names |= set(re.findall(r'TT_X(?:NT)?\((\w+)\)', s))
    names |= set(re.findall(r'\{\s*"(\w+)"\s*,', s))
for line in open(sys.argv[1]):
    line = line.strip()
    if '!#' not in line:
        continue
    dll, n = line.split('!#')
    dll = dll.lower()
    for ext in ('.dll', '.drv'):
        if dll.endswith(ext) and dll != 'winspool.drv':
            dll = dll[:-len(ext)]
    name = table.get((dll, int(n)))
    state = 'unknown ordinal' if not name else ('have' if name in names else 'MISSING')
    print(f'{dll} #{n} {name or "?"}: {state}')
