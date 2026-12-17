#!/usr/bin/env python3
"""gen/skeleton.txt (the Windows skeleton reference list) -> a C++ table (src/skeleton.cpp includes it).

usage: gen_skeleton.py OUT.inc [IN.txt [REGISTRY.cpp]]
Checks the list: known kinds, hives, types, owners and placeholders; C:\\ paths and key paths without empty, "." or
".." components or characters Windows forbids in names, a "*" pattern only in the last component of a checked entry;
no Wow6432Node entry below a key both registry views share (src/registry.cpp sh_software, read from there), nothing
below HKLM\\HARDWARE (rebuilt at every start) or HKLM\\SECURITY\\Runtime (Titania's own); no duplicates; nothing
Wine-specific; every named content block exists and is used. The table's hash (FNV-1a 64 of the generated rows,
so a comment edit changes nothing) is the version stamp src/skeleton.cpp and src/registry.cpp keep in a prefix: a
changed list is applied once more."""
import os
import re
import sys

KINDS = {'dir': 0, 'file': 1, 'key': 2, 'value': 3}
TYPES = {'sz': 1, 'expand': 2, 'binary': 3, 'dword': 4, 'multi': 7}
OWNERS = {'seed', '216', 'redist', 'gap'}
PLACEHOLDERS = {'{USER}', '{SID}'}
BAD_CHARS = set('<>:"|?[]/')


def shared_tree(path):
    """src/registry.cpp's sh_* arrays (the keys below Software both registry views share) as nested dicts:
    {lowercase name: subtree}, None for a shared key (and everything below it)."""
    src = open(path, encoding='utf-8').read()
    arrays = {}
    for m in re.finditer(r'const SharedNode (sh_\w+)\[\] = \{(.*?)\};', src, re.S):
        arrays[m.group(1)] = re.findall(r'SNK?\("([^"]+)"(?:,\s*(sh_\w+))?\)', m.group(2))

    def build(name):
        return {n.lower(): (build(k) if k else None) for n, k in arrays[name]}
    if 'sh_software' not in arrays:
        sys.exit(f'{path}: no sh_software table')
    return build('sh_software')


def is_shared(tree, comps):
    """whether comps (below Software) is a shared key or lies below one"""
    for c in comps:
        if c.lower() not in tree:
            return False
        tree = tree[c.lower()]
        if tree is None:
            return True
    return False


def check_components(n, comps, allow_pattern_last):
    for i, c in enumerate(comps):
        if c in ('', '.', '..') or c != c.strip():
            fail(n, f'component {c!r}: empty, "." or "..", or blanks at its ends')
        bad = BAD_CHARS & set(c)
        if bad:
            fail(n, f'component {c!r}: {"".join(sorted(bad))} not allowed')
        if '*' in c and not (allow_pattern_last and i == len(comps) - 1):
            fail(n, 'a pattern "*" only in the last component of a file or directory')


def check_placeholders(n, text):
    for p in re.findall(r'\{[A-Z]+\}', text):
        if p not in PLACEHOLDERS:
            fail(n, f'unknown placeholder {p!r} ({", ".join(sorted(PLACEHOLDERS))}; {{SIDBIN}} as binary data)')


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
    here = os.path.dirname(os.path.abspath(__file__))
    src = sys.argv[2] if len(sys.argv) > 2 else os.path.join(here, 'skeleton.txt')
    shared = shared_tree(sys.argv[3] if len(sys.argv) > 3 else os.path.join(here, '..', 'src', 'registry.cpp'))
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
            if t == 'binary' and data not in ('*', '{SIDBIN}') and not re.fullmatch(r'([0-9a-fA-F]{2})( [0-9a-fA-F]{2})*', data):
                fail(n, 'binary DATA: hex bytes "01 02 ...", "{SIDBIN}" or "*"')
        elif kind == 'file' and '<' in rest:
            rest, _, cname = rest.partition('<')
            rest, data = rest.strip(), cname.strip()
        path = rest
        if any(re.fullmatch(r'wine([^a-z].*)?', c) for c in path.lower().split('\\') + [name.lower()]):
            fail(n, 'nothing Wine-specific')
        if kind in ('dir', 'file'):
            if not path.startswith('C:\\') or path.endswith('\\') or '\\\\' in path or '/' in path:
                fail(n, f'path {path!r}: C:\\ and backslashes')
            check_components(n, path[3:].split('\\'), True)
            if '*' in path and not owner:
                fail(n, 'a pattern is only checked: it needs an owner')
            if kind == 'file' and not owner and not data:
                fail(n, 'a file the skeleton creates needs a content block')
        else:
            if not (path.startswith('HKLM\\') or path.startswith('HKCU\\')):
                fail(n, f'hive of {path!r}: HKLM or HKCU')
            if path.endswith('\\') or '\\\\' in path:
                fail(n, f'key path {path!r}')
            comps = path.split('\\')[1:]
            for c in comps:
                if c in ('', '.', '..') or '*' in c:
                    fail(n, f'key path component {c!r}')
            lc = [c.lower() for c in comps]
            if path.startswith('HKLM\\') and (lc[:1] == ['hardware'] or lc[:2] == ['security', 'runtime']):
                fail(n, 'nothing below HKLM\\HARDWARE (volatile, rebuilt) or HKLM\\SECURITY\\Runtime (private)')
            if path.startswith('HKLM\\') and lc[:2] == ['software', 'wow6432node'] and is_shared(shared, comps[2:]):
                fail(n, 'a key both registry views share (src/registry.cpp sh_software): list it without Wow6432Node')
        check_placeholders(n, path)
        check_placeholders(n, name)
        if kind == 'value' and data != '{SIDBIN}':
            check_placeholders(n, data)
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
        elif kind == 3 and typ == 3 and data not in ('*', '{SIDBIN}'):
            blob = bytes(int(x, 16) for x in data.split())
        elif kind == 3 and typ == 7 and data != '*':
            blob = data.replace('\\0', '\0').encode('utf-8') + b'\0'   # "A\0B" -> A NUL B NUL (the final NUL: set_sz)
        else:
            blob = data.encode('utf-8')
        rows.append('    { %d, %d, %s, %s, %s, %d, %s },' % (kind, typ, cstr(path.encode()), cstr(name.encode()),
                                                         cstr(blob), len(blob), cstr(owner.encode())))
    for c in contents:
        if c not in used:
            sys.exit(f'gen/skeleton.txt: content {c} is not used')
    h = 0xcbf29ce484222325
    for b in '\n'.join(rows).encode():
        h = ((h ^ b) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    text = ('/* generated by gen/gen_skeleton.py from gen/skeleton.txt: do not edit */\n'
            f'#define TT_SKELETON_HASH 0x{h:016x}ull\n'
            'static const tt_skel_entry tt_skel_table[] = {\n' + '\n'.join(rows) + '\n};\n')
    tmp = out + '.tmp'
    with open(tmp, 'w') as f:
        f.write(text)
    os.replace(tmp, out)


main()
