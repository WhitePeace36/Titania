#!/usr/bin/env python3
"""gen/skeleton.txt (the Windows skeleton reference list) -> a C++ table (src/skeleton.cpp includes it).

usage: gen_skeleton.py OUT.inc [IN.txt]
Checks the list: known kinds, hives, types and owners; C:\\ paths; no duplicates; nothing Wine-specific;
every named content block exists and is used. The table's hash (FNV-1a 64 of the list) is the version
stamp src/skeleton.cpp and src/registry.cpp keep in a prefix: a changed list is applied once more."""
import os
import re
import sys

KINDS = {'dir': 0, 'file': 1, 'key': 2, 'value': 3}
TYPES = {'sz': 1, 'expand': 2, 'binary': 3, 'dword': 4}
OWNERS = {'seed', '212b', '216', 'redist', 'gap'}


def fail(n, msg):
    sys.exit(f'gen/skeleton.txt:{n}: {msg}')


def cstr(b):
    out = '"'
    for c in b:
        if c in (0x22, 0x5C):
            out += '\\' + chr(c)
        elif 0x20 <= c < 0x7F and c != 0x3F:   # no '?': trigraphs
            out += chr(c)
        else:
            out += '\\%03o' % c
    return out + '"'


def main():
    out = sys.argv[1]
    src = sys.argv[2] if len(sys.argv) > 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), 'skeleton.txt')
    raw = open(src, 'rb').read()
    lines = raw.decode('utf-8').split('\n')
    entries, contents, seen = [], {}, set()
    i = 0
    while i < len(lines):
        n, line = i + 1, lines[i].rstrip()
        i += 1
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if line.startswith('content '):
            name = line[8:].strip()
            body = []
            while i < len(lines) and lines[i].rstrip() != 'end':
                body.append(lines[i].rstrip())
                i += 1
            if i == len(lines):
                fail(n, f'content {name}: no "end"')
            i += 1
            if name in contents:
                fail(n, f'content {name} twice')
            contents[name] = ''.join(b + '\r\n' for b in body).encode('utf-8')
            continue
        owner = ''
        m = re.search(r'\s@(\w+)$', line)
        if m:
            owner = m.group(1)
            if owner not in OWNERS:
                fail(n, f'unknown owner @{owner}')
            line = line[:m.start()].rstrip()
        kind, _, rest = line.partition(' ')
        if kind not in KINDS:
            fail(n, f'unknown kind {kind!r}')
        rest = rest.strip()
        name, typ, data = '', 0, ''
        if kind == 'value':
            parts = [p.strip() for p in rest.split('|')]
            if len(parts) != 4:
                fail(n, 'value: KEY | NAME | TYPE | DATA')
            rest, name, t, data = parts
            if t not in TYPES:
                fail(n, f'unknown type {t!r}')
            typ = TYPES[t]
            if name == '(default)':
                name = ''
            if t == 'dword' and data != '*':
                try:
                    v = int(data, 0)
                except ValueError:
                    fail(n, f'dword {data!r}')
                if not 0 <= v <= 0xFFFFFFFF:
                    fail(n, f'dword {data!r} out of range')
            if t == 'binary' and data != '*':
                fail(n, 'binary values are only checked (DATA "*")')
        elif kind == 'file' and '<' in rest:
            rest, _, cname = rest.partition('<')
            rest, data = rest.strip(), cname.strip()
        path = rest
        if any(re.fullmatch(r'wine([^a-z].*)?', c) for c in path.lower().split('\\') + [name.lower()]):
            fail(n, 'nothing Wine-specific')
        if kind in ('dir', 'file'):
            if not path.startswith('C:\\') or path.endswith('\\') or '\\\\' in path or '/' in path:
                fail(n, f'path {path!r}: C:\\ and backslashes')
            if '*' in path[:path.rfind('\\')]:
                fail(n, 'a pattern only in the last component')
            if '*' in path and not owner:
                fail(n, 'a pattern is only checked: it needs an owner')
            if kind == 'file' and not owner and not data:
                fail(n, 'a file the skeleton creates needs a content block')
        else:
            if not (path.startswith('HKLM\\') or path.startswith('HKCU\\')):
                fail(n, f'hive of {path!r}: HKLM or HKCU')
            if path.endswith('\\') or '\\\\' in path:
                fail(n, f'key path {path!r}')
        if data == '*' and not owner:
            fail(n, '"*" is only checked: it needs an owner')
        k = (kind, path.lower(), name.lower())
        if k in seen:
            fail(n, f'{kind} {path} {name} twice')
        seen.add(k)
        entries.append((n, KINDS[kind], path, name, typ, data, owner))
    used = set()
    rows = []
    for n, kind, path, name, typ, data, owner in entries:
        if kind == 1 and data:
            if data not in contents:
                fail(n, f'no content block {data!r}')
            used.add(data)
            blob = contents[data]
        elif kind == 3 and typ == 4 and data != '*':
            v = int(data, 0)
            blob = bytes([v & 255, (v >> 8) & 255, (v >> 16) & 255, v >> 24])
        else:
            blob = data.encode('utf-8')
        rows.append('    { %d, %d, %s, %s, %s, %d, %s },' % (kind, typ, cstr(path.encode()), cstr(name.encode()),
                                                         cstr(blob), len(blob), cstr(owner.encode())))
    for c in contents:
        if c not in used:
            sys.exit(f'gen/skeleton.txt: content {c} is not used')
    h = 0xcbf29ce484222325
    for b in raw:
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    text = ('/* generated by gen/gen_skeleton.py from gen/skeleton.txt: do not edit */\n'
            f'#define TT_SKELETON_HASH 0x{h:016x}ull\n'
            'static const tt_skel_entry tt_skel_table[] = {\n' + '\n'.join(rows) + '\n};\n')
    tmp = out + '.tmp'
    with open(tmp, 'w') as f:
        f.write(text)
    os.replace(tmp, out)


main()
