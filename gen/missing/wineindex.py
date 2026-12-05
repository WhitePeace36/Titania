#!/usr/bin/env python3
"""For every missing/stub function of coverage.py's JSON: Wine's spec status, its implementation (file:line) in Wine,
the prototype from Wine's headers, and Microsoft's documentation page (from the MicrosoftDocs/sdk-api file list).
usage: wineindex.py COV_JSON WINE_SRC SDKAPI_FILELIST OUT_JSON"""
import json, os, re, sys, glob, collections

cov = json.load(open(sys.argv[1]))
WINE = sys.argv[2]
DLLS = os.path.join(WINE, 'dlls')
INC = os.path.join(WINE, 'include')
sdk = [l.strip() for l in open(sys.argv[3])]
OUT = sys.argv[4]

spec_re = re.compile(r'^\s*(#\s*)?(\d+|@)\s+(stdcall|cdecl|varargs|thiscall|extern|stub|fastcall|pascal)\s+((?:-\S+\s+)*)([\w$@?.]+)(?:\s*\(([^)]*)\))?\s*([\w.]+)?')


def spec_of(d):
    p = os.path.join(DLLS, d, d.split('.')[0] + '.spec')
    if not os.path.exists(p):
        c = glob.glob(os.path.join(DLLS, d, '*.spec'))
        if not c:
            return {}
        p = c[0]
    out = {}
    for line in open(p, errors='replace'):
        m = spec_re.match(line)
        if not m:
            continue
        com, _, kind, flags, name, args, fwd = m.groups()
        if name in out and out[name]['kind'] != 'commented':
            continue
        out[name] = {'kind': 'commented' if com else ('stub' if kind == 'stub' else 'impl'),
                     'args': (args or '').split(), 'fwd': fwd if fwd and '.' in fwd else None,
                     'alias': fwd if fwd and '.' not in fwd else None}
    return out


wanted = collections.defaultdict(set)   # dll dir -> names
for d, v in cov['dlls'].items():
    if v['source'] != 'titania':
        continue
    for n in v['missing'] + v['stub']:
        wanted[d].add(n)

dirname = {d: (d if os.path.isdir(os.path.join(DLLS, d)) else d + '.dll') for d in wanted}
specs = {d: spec_of(dirname[d]) for d in wanted}

# definitions in Wine's sources, per directory, only for names we look for
_src_cache = {}


def sources(dirn):
    if dirn not in _src_cache:
        fs = glob.glob(os.path.join(DLLS, dirn, '*.c')) + glob.glob(os.path.join(DLLS, dirn, 'unix', '*.c'))
        fs.sort(key=lambda f: (('arm' in os.path.basename(f)) or ('i386' in os.path.basename(f)), f))   # x86-64 code first
        _src_cache[dirn] = [(f, open(f, errors='replace').read()) for f in fs]
    return _src_cache[dirn]


def find_def(dirn, name):
    pat = re.compile(r'(?<![\w.>])' + re.escape(name) + r'\s*\(')
    for f, s in sources(dirn):
        for m in pat.finditer(s):
            # the line must look like a definition: a return type before it on the same or the previous line, parens closed, then '{'
            ls = s.rfind('\n', 0, m.start()) + 1
            pre = s[ls:m.start()]
            if ';' in pre or '=' in pre or 'return' in pre or pre.strip().startswith(('*', '/', '#')):
                continue
            depth, j = 0, m.end() - 1
            while j < len(s):
                c = s[j]
                if c == '(':
                    depth += 1
                elif c == ')':
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            k = j + 1
            while k < len(s) and s[k] in ' \t\r\n':
                k += 1
            if k < len(s) and s[k] == '{':
                return os.path.relpath(f, WINE), s.count('\n', 0, m.start()) + 1
    return None

# prototypes from the headers
proto = {}
proto_re = re.compile(r'(?:^|;|\}|\n)\s*((?:[\w*]+[ \t\n*]+){1,8}?\b(\w+)\s*\(([^;{}()]*(?:\([^()]*\)[^;{}()]*)*)\)\s*;)', re.S)
allnames = set(n for v in wanted.values() for n in v)
for h in glob.glob(os.path.join(INC, '*.h')):
    t = re.sub(r'/\*.*?\*/', ' ', open(h, errors='replace').read(), flags=re.S)
    t = re.sub(r'^\s*#.*$', '', t, flags=re.M)
    for m in proto_re.finditer(t):
        name = m.group(2)
        if name in allnames and name not in proto:
            p = ' '.join(m.group(1).split())
            if re.search(r'\b(WINAPI|WINAPIV|CDECL|__cdecl|STDAPI\w*|NTAPI|APIENTRY|CALLBACK|__stdcall|WINBASEAPI|WINUSERAPI|WINGDIAPI|NTSYSAPI|RPCRTAPI|WINOLEAPI\w*|DECLSPEC_IMPORT|_ACRTIMP|HRESULT|BOOL|DWORD|HANDLE|NTSTATUS|int|void|LONG|ULONG|UINT)\b', p):
                proto[name] = (os.path.basename(h), p[:260])

# Microsoft docs pages: nf-<header>-<name>.md
doc = {}
for f in sdk:
    m = re.match(r'sdk-api-src/content/([^/]+)/nf-\1-([^/]+)\.md$', f)
    if m and '-' not in m.group(2):
        doc.setdefault(m.group(2), m.group(1))


def doc_url(name):
    for n in (name.lower(), name.lower()[:-1] if name[-1:] in 'AW' else None):
        if n and n in doc:
            h = doc[n]
            return 'https://learn.microsoft.com/en-us/windows/win32/api/%s/nf-%s-%s' % (h, h, n)
    return None


out = {}
for d, names in wanted.items():
    sp = specs[d]
    for n in names:
        e = sp.get(n, {})
        rec = {'wine': e.get('kind'), 'args': e.get('args', [])}
        tgt_dir, tgt = dirname[d], n
        if e.get('fwd'):
            fd, fn = e['fwd'].split('.', 1)
            rec['fwd'] = e['fwd']
            tgt_dir = fd if os.path.isdir(os.path.join(DLLS, fd)) else fd + '.dll'
            tgt = fn
            fe = spec_of(tgt_dir).get(fn, {})
            if fe:
                rec['wine'] = fe.get('kind') if rec['wine'] == 'impl' else rec['wine']
                if fe.get('fwd'):   # one more hop (kernel32 -> kernelbase -> ntdll)
                    fd2, fn2 = fe['fwd'].split('.', 1)
                    tgt_dir = fd2 if os.path.isdir(os.path.join(DLLS, fd2)) else fd2 + '.dll'
                    tgt = fn2
        if e.get('alias'):
            tgt = e['alias']
        if rec['wine'] == 'impl':
            loc = find_def(tgt_dir, tgt)
            for alt in ('win32u', 'ntdll', 'kernelbase', 'combase', 'msvcrt', 'ucrtbase'):
                if loc:
                    break
                loc = find_def(alt, tgt)
            if loc:
                rec['src'] = loc
        if n in proto:
            rec['hdr'], rec['proto'] = proto[n]
        u = doc_url(n)
        if u:
            rec['doc'] = u
        out[d + '!' + n] = rec
json.dump(out, open(OUT, 'w'))
c = collections.Counter()
for r in out.values():
    c['all'] += 1
    c['wine_' + str(r['wine'])] += 1
    c['src'] += 'src' in r
    c['doc'] += 'doc' in r
    c['proto'] += 'proto' in r
print(dict(c))
