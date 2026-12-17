#!/usr/bin/env python3
"""List the functions Titania's builtins export, per DLL table, from the TT_EXPORTS blocks in src/.
Usage: list_exports.py [src-dir]   ->  "<dll>\t<name>" lines (useful to diff against .spec files)."""
import os, re, sys

src = sys.argv[1] if len(sys.argv) > 1 else 'src'
for fn in sorted(os.listdir(src)):
    if not fn.endswith('.cpp'):
        continue
    text = open(os.path.join(src, fn), encoding='utf-8', errors='replace').read()
    for m in re.finditer(r'TT_EXPORTS\(\s*"([^"]+)"\s*,\s*\w+\s*,(.*?)\)\s*$', text, re.S | re.M):
        dll, body = m.group(1), m.group(2)
        for x in re.finditer(r'TT_X(?:NT)?\((\w+)\)|\{\s*"([^"]+)"\s*,', body):
            print(f'{dll}\t{x.group(1) or x.group(2)}')
