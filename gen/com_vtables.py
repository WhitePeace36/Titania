#!/usr/bin/env python3
"""Print the method order of COM interfaces from a mingw SDK header (the C vtable structs).

usage: com_vtables.py /usr/x86_64-w64-mingw32/include/dwrite.h IDWriteFactory IDWriteFont ...
Each interface prints its vtable in order (inherited methods first), as the C *Vtbl struct has it.
"""
import re
import sys

text = open(sys.argv[1], encoding='utf-8', errors='replace').read()
for name in sys.argv[2:]:
    m = re.search(r'typedef struct %sVtbl \{(.*?)\} %sVtbl;' % (name, name), text, re.S)
    if not m:
        print('%s: not found' % name)
        continue
    body = m.group(1)
    methods = re.findall(r'\(STDMETHODCALLTYPE \*(\w+)\)\s*\((.*?)\);', body, re.S)
    print('%s (%d):' % (name, len(methods)))
    for i, (meth, args) in enumerate(methods):
        args = ' '.join(args.split())
        args = re.sub(r'^\s*\w+ \*This,?\s*', '', args)
        print('  %2d %s(%s)' % (i, meth, args))
