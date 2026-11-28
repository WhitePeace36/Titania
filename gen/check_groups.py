#!/usr/bin/env python3
"""Find exports registered under the wrong builtin group.

Titania serves DLLs from two groups (kernel32, user32; see builtins[] in src/loader.cpp). A
function exported in one group's tables cannot be found through a DLL of the other group. This
lists functions Windows exports from DLL X (Wine's spec files) that Titania only provides in the
other group, i.e. that a GetProcAddress/import of X.dll would miss.

usage: check_groups.py <wine-specs dir>
"""
import os
import re
import subprocess
import sys

specs = sys.argv[1]
root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
loader = open(os.path.join(root, 'src/loader.cpp')).read()
group = dict(re.findall(r'\{ "([a-z0-9_.]+)", "(kernel32|user32|msvcrt|vulkan-1)" \}', loader))
out = subprocess.run([sys.executable, '-I', os.path.join(root, 'gen/list_exports.py'), os.path.join(root, 'src')], capture_output=True, text=True).stdout
provided = {}   # group -> names
for line in out.splitlines():
    dll, name = line.split('\t')
    g = group.get(dll, 'kernel32' if dll.startswith('api-ms-') else None)
    if g:
        provided.setdefault(g, set()).add(name)


def spec_names(path):
    names = set()
    for line in open(path, encoding='utf-8', errors='replace'):
        f = line.split('#')[0].split()
        if len(f) < 3 or not (f[0][0].isdigit() or f[0] == '@'):
            continue
        i = 2
        while i < len(f) and f[i].startswith('-'):
            i += 1
        if i < len(f):
            names.add(re.sub(r'\(.*', '', f[i]))
    return names


for spec in sorted(os.listdir(specs)):
    dll = spec[:-5]
    g = group.get(dll)
    if g not in ('kernel32', 'user32'):
        continue
    other = 'user32' if g == 'kernel32' else 'kernel32'
    wrong = sorted(n for n in spec_names(os.path.join(specs, spec)) if n in provided.get(other, set()) and n not in provided.get(g, set()))
    if wrong:
        print('%s (%s group) misses %d provided in %s: %s' % (dll, g, len(wrong), other, ' '.join(wrong)))
