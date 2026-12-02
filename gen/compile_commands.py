#!/usr/bin/env python3
"""Write compile_commands.json (clangd, code navigation) for the runtime's C++ sources: one entry per
source with the Makefile's real compiler command. `make compile-commands` runs it.

Usage: compile_commands.py out.json build-dir compiler "flags" source...
"""
import json, os, shlex, sys

out, build, cxx, flags = sys.argv[1:5]
root = os.getcwd()
entries = []
for src in sys.argv[5:]:
    obj = os.path.join(build, os.path.splitext(os.path.basename(src))[0] + '.o')
    entries.append({'directory': root, 'file': os.path.join(root, src),
                    'arguments': shlex.split(cxx) + shlex.split(flags) + ['-c', '-o', obj, src]})
with open(out + '.tmp', 'w') as f:
    json.dump(entries, f, indent=1)
    f.write('\n')
os.replace(out + '.tmp', out)
