#!/usr/bin/env python3
"""Import Wine's conformance tests, unchanged, into tests/conformance/wine/ (replaces what is there).

  gen/conformance/import.py WINE-CHECKOUT

Takes every dlls/*/tests and programs/*/tests, and what building them needs: the headers and IDL files they include
(found by following #include, import and importlib), the C parts of Wine's static and import libraries, and the
.spec files the import libraries are made of. Paths are Wine's. Wine's include/wine/test.h is left out:
Titania's own (tests/conformance/include/wine/test.h) takes its place.
"""
import filecmp, os, re, shutil, subprocess, sys

sys.dont_write_bytecode = True
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import coverage, mk     # noqa: E402

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEST = os.path.join(ROOT, 'tests/conformance/wine')
# always linked or included by the build itself (gen/conformance/mk.py), not named in any Makefile.in
BASE_LIBS = ['winecrt0', 'msvcrt', 'ucrtbase', 'kernel32', 'ntdll', 'advapi32', 'vcruntime140']
BASE_FILES = ['COPYING.LIB', 'include/Makefile.in', 'include/rpc.h', 'include/rpcndr.h', 'include/rpcproxy.h', 'include/objbase.h',
              'include/wine/exception.h']
LEFT_OUT = {'include/wine/test.h'}

INCLUDE = re.compile(rb'(?:#\s*include(?:_next)?\s*|\bimport\s+|\bimportlib\s*\(\s*)\\?["<]([^">\\]+)\\?[">]')


def lib_dir(wine, name):
    """the Wine directory that makes lib<name>.a"""
    for d in ('dlls/' + name, 'libs/' + name):
        if os.path.isfile(os.path.join(wine, d, 'Makefile.in')):
            return d
    for top in ('dlls', 'libs'):        # winspool is dlls/winspool.drv: IMPORTLIB = winspool
        for d in sorted(os.listdir(os.path.join(wine, top))):
            makefile = os.path.join(wine, top, d, 'Makefile.in')
            if os.path.isfile(makefile):
                v = mk.make_vars(makefile)
                if name in v.get('IMPORTLIB', []) or 'lib%s.a' % name in v.get('STATICLIB', []):
                    return top + '/' + d
    return None


def lib_files(wine, name):
    d = lib_dir(wine, name)
    if not d:
        sys.exit('no Wine library called ' + name)
    files = [d + '/Makefile.in']
    v = mk.make_vars(os.path.join(wine, files[0]))
    for s in v.get('SOURCES', []):
        path = d + '/' + s
        if s.endswith('.spec'):
            files.append(path)
        elif s.endswith(('.c', '.cpp')):
            for p in [path] + [d + '/' + x + '/' + s for x in v.get('PARENTSRC', [])]:
                p = os.path.normpath(p)
                if not os.path.isfile(os.path.join(wine, p)):
                    continue
                with open(os.path.join(wine, p), 'rb') as f:
                    if 'STATICLIB' in v or b'pragma makedep implib' in f.read():
                        files.append(p)
                break
    spec = d + '/' + os.path.basename(d).removesuffix('.dll') + '.spec'
    if spec not in files and os.path.isfile(os.path.join(wine, spec)):
        files.append(spec)
    return files


def resolve(wine, by, name):
    """the file an #include, import or importlib of `by` names; None: a system or generated file"""
    alt = {'.h': '.idl', '.winmd': '.idl', '.tlb': '.idl'}
    names = [name]
    base, ext = os.path.splitext(name)
    if ext in alt:
        names.append(base + alt[ext])
    if name.endswith('_i.c'):
        names.append(name[:-4] + '.idl')
    names += [n + '.in' for n in names[:1]]
    dirs = [os.path.dirname(by), os.path.dirname(os.path.dirname(by)), 'include', 'include/msvcrt']
    if by.startswith('dlls/'):
        dirs.append('dlls/msvcrt')      # the CRT DLLs share msvcrt's private headers
    for d in dirs:
        for n in names:
            p = os.path.normpath(os.path.join(d, n))
            if os.path.isfile(os.path.join(wine, p)):
                return p
    return None


def main():
    if len(sys.argv) != 2 or not os.path.isfile(os.path.join(sys.argv[1], 'VERSION')):
        sys.exit(__doc__)
    wine = os.path.abspath(sys.argv[1])
    files, libs = [], set(BASE_LIBS)
    for top in ('dlls', 'programs'):
        for d in sorted(os.listdir(os.path.join(wine, top))):
            t = os.path.join(top, d, 'tests')
            for where, _, names in os.walk(os.path.join(wine, t)):
                files += [os.path.relpath(os.path.join(where, n), wine) for n in names if n != '.gitignore']
            makefile = os.path.join(wine, t, 'Makefile.in')
            if os.path.isfile(makefile):
                spec = os.path.join(top, d, d.removesuffix('.dll') + '.spec')    # what the tested DLL exports
                files += [spec] if os.path.isfile(os.path.join(wine, spec)) else []
                for k, v in mk.make_vars(makefile).items():
                    if k.endswith('IMPORTS'):
                        libs.update(v)
    # the exports gen/conformance/coverage.py looks at, beyond the tested DLLs'
    files += [s for s in ('dlls/%s/%s.spec' % (d, d) for d in coverage.NETWORK + coverage.CORE)
              if os.path.isfile(os.path.join(wine, s))]
    for l in sorted(libs):
        files += lib_files(wine, l)
    files += BASE_FILES
    seen, unresolved = set(), set()
    while files:
        f = files.pop()
        if f in seen or f in LEFT_OUT:
            continue
        seen.add(f)
        if not f.endswith(('.c', '.h', '.idl', '.rc', '.inl', '.cpp', '.in', '.ver', '.dlg')):
            continue
        with open(os.path.join(wine, f), 'rb') as fp:
            for m in INCLUDE.finditer(fp.read()):
                name = m.group(1).decode('latin-1')
                p = resolve(wine, f, name)
                if p:
                    files.append(p)
                else:
                    unresolved.add(name)
    for where, _, names in os.walk(DEST):   # no longer there
        for n in names:
            if os.path.relpath(os.path.join(where, n), DEST) not in seen:
                os.unlink(os.path.join(where, n))
    for f in seen:      # only what changed, so that only that is compiled again
        to = os.path.join(DEST, f)
        if not (os.path.isfile(to) and filecmp.cmp(os.path.join(wine, f), to, shallow=False)):
            os.makedirs(os.path.dirname(to), exist_ok=True)
            shutil.copyfile(os.path.join(wine, f), to)
    with open(os.path.join(wine, 'VERSION')) as f:
        version = f.read().split()[-1]
    commit = subprocess.run(['git', '-C', wine, 'rev-parse', 'HEAD'], capture_output=True, text=True).stdout.strip()
    with open(os.path.join(DEST, 'IMPORTED'), 'w') as f:
        f.write('Wine %s, commit %s\n' % (version, commit or 'unknown (not a git checkout)'))
    print('%d files from Wine %s; not in Wine (system or generated): %s'
          % (len(seen), version, ' '.join(sorted(unresolved))))


if __name__ == '__main__':
    main()
