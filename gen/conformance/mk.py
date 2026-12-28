#!/usr/bin/env python3
"""Write the make rules that build the conformance tests (tests/conformance/) with mingw.

  gen/conformance/mk.py ARCH OUT [test ...]      -> OUT/rules.mk    ("make conformance-bins")

Reads the same Makefile.in files Wine's build reads and does what its makedep does for a test: one
<dll>_test.exe per test directory, from its .c, .rc and .idl files, the helper DLLs embedded as resources, and import
libraries made from Wine's .spec files. Wine's headers are used for everything (no mingw headers: the tests need
Wine's, and the two sets do not mix), its CRT startup code too; mingw gives the compiler, the linker and windres.
A test is named after its directory: "ntdll", "cmd", or "titania/ntdll" for tests/conformance/titania/ntdll.
"""
import os, re, subprocess, sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
BASE = 'tests/conformance'
WINE = BASE + '/wine'
TRIPLE = {'x86_64': 'x86_64-w64-mingw32', 'i386': 'i686-w64-mingw32'}
# Titania's own units link against all of these: an import library only costs what a unit uses from it
OWN_IMPORTS = ('user32 gdi32 shell32 shlwapi ole32 oleaut32 combase rpcrt4 ws2_32 iphlpapi crypt32 secur32 version psapi '
               'setupapi winmm uuid advapi32').split()


def make_vars(path):
    """the variables of a Makefile.in"""
    with open(os.path.join(ROOT, path)) as f:
        text = f.read().replace('\\\n', ' ')
    return {m.group(1): m.group(2).split() for m in re.finditer(r'^(\w[\w.]*)\s*=[ \t]*(.*)$', text, re.M)}


def exists(p):
    return os.path.isfile(os.path.join(ROOT, p))


def read(p):
    with open(os.path.join(ROOT, p), encoding='latin-1') as f:
        return f.read()


def pragma(p):
    """the words of the file's #pragma makedep lines"""
    return set(w for l in re.findall(r'^#pragma makedep (.*)$', read(p), re.M) for w in l.split())


def tests():
    """every test: its name -> its directory"""
    found = {}
    for top, prefix in ((WINE + '/dlls', ''), (WINE + '/programs', ''), (BASE + '/titania', 'titania/')):
        if not os.path.isdir(os.path.join(ROOT, top)):
            continue
        for d in sorted(os.listdir(os.path.join(ROOT, top))):
            t = top + '/' + d + ('' if prefix else '/tests')
            if prefix and os.path.isdir(os.path.join(ROOT, t)) or exists(t + '/Makefile.in'):
                found[prefix + d] = t
    return found


def not_built():
    """tests/conformance/status.txt: test -> (status, reason)"""
    try:
        with open(os.path.join(ROOT, BASE, 'status.txt')) as f:
            return {r[0]: r[1:] for r in (l.rstrip('\n').split('\t') for l in f) if len(r) == 3 and r[0][0] != '#'}
    except FileNotFoundError:
        return {}


def wanted(names):
    """the tests of a DLL= list: "ntdll" is Wine's and Titania's own for it, "all" everything; [(test, unit or None)]"""
    all_tests, out = tests(), []
    for word in names:
        name, _, unit = word.partition(':')
        hits = list(all_tests) if name == 'all' else [n for n in (name, 'titania/' + name) if n in all_tests]
        if not hits:
            sys.exit('no conformance test called %s: not a name in %s/dlls, %s/programs or %s/titania'
                     % (name, WINE, WINE, BASE))
        if unit:
            hits = [n for n in hits if unit in units_of(n, all_tests[n])]
            if not hits:
                sys.exit('%s has no unit %s' % (name, unit))
        out += [(n, unit or None) for n in hits]
    return list(dict.fromkeys(out))


def test_vars(name, src):
    if exists(src + '/Makefile.in'):
        v = make_vars(src + '/Makefile.in')
    else:
        v = {}
    if name.startswith('titania/'):
        v.setdefault('SOURCES', sorted(f for f in os.listdir(os.path.join(ROOT, src))
                                       if f.endswith(('.c', '.rc', '.idl', '.spec'))))
        dll = name[len('titania/'):]
        v['IMPORTS'] = list(dict.fromkeys(v.get('IMPORTS', []) + [dll] + OWN_IMPORTS))
        v.setdefault('TESTDLL', [dll + '.dll'])
    return v


def exe_of(name, src):
    return test_vars(name, src)['TESTDLL'][0].removesuffix('.dll') + '_test.exe'


def source_file(src, v, s):
    for d in [src] + [os.path.normpath(src + '/' + p) for p in v.get('PARENTSRC', [])]:
        if exists(d + '/' + s):
            return d + '/' + s
    return src + '/' + s


def units_of(name, src):
    """the names of a test's units"""
    v = test_vars(name, src)
    return [s[:-2] for s in v['SOURCES'] if s.endswith('.c') and 'testdll' not in pragma(source_file(src, v, s))]


def is_crt(name):
    return name.startswith(('msvcr', 'ucrt')) or name == 'crtdll'


def crt_define(imports, default='msvcrt'):
    crt = next((i for i in imports if is_crt(i)), default)
    if crt.startswith('ucrt'):
        return '-D_UCRT'
    return '-D_MSVCR_VER=%s' % (re.sub(r'^msvcr(\d*).*', r'\1', crt) or '0')


def spec_exports(path, arch):
    """the entries of a .spec file: (ordinal or None, type, flags, name, argument words, target)"""
    for l in read(path).splitlines():
        m = re.match(r'\s*(\d+|@)\s+(\w+)\s+((?:-[\w=,!]+\s+)*)(\S+?)\s*(?:\(([^)]*)\))?(?:\s+(\S+))?\s*(?:#.*)?$', l)
        if not m or m.group(2) not in ('stdcall', 'cdecl', 'varargs', 'extern', 'stub', 'equate', 'fastcall',
                                       'thiscall', 'pascal'):
            continue
        ordinal, kind, flags, name, args, target = m.groups()
        flags = flags.split()
        only = next((f[6:].split(',') for f in flags if f.startswith('-arch=')), None)
        if only:
            words = {'x86_64': {'x86_64', 'win64'}, 'i386': {'i386', 'win32'}}[arch]
            if only[0].startswith('!'):
                if words & {w.lstrip('!') for w in only}:
                    continue
            elif not words & set(only):
                continue
        yield None if ordinal == '@' else int(ordinal), kind, flags, name, (args or '').split(), target


def def_name(kind, flags, name, args, arch):
    """an export as it is spelled in a .def for dlltool -k"""
    if arch == 'i386' and kind in ('stdcall', 'fastcall'):
        size = sum({'int64': 8, 'double': 8, 'int128': 16}.get(a, 4) for a in args)
        if '-fastcall' in flags or kind == 'fastcall':
            return '@%s@%d' % (name, size)
        if '-thiscall' not in flags:
            return '%s@%d' % (name, size)
    return name


def cmd_def(spec, arch, module, for_dll):
    """a .def from a .spec: for an import library, or (for_dll) the exports of a helper DLL"""
    out = ['LIBRARY "%s"' % module, 'EXPORTS']
    for ordinal, kind, flags, name, args, target in spec_exports(spec, arch):
        if kind in ('stub', 'equate') or not for_dll and re.search(r'[?@]', name.lstrip('@')):
            continue
        private = '-private' in flags
        if not for_dll and private:
            continue
        noname = name == '@' or '-noname' in flags
        if name == '@':
            name = target
            target = None
        l = def_name(kind, flags, name, args, arch) if not for_dll else name
        if for_dll and target and target != name:
            l = '%s=%s' % (name, target)
        if ordinal and (noname or '-ordinal' in flags or for_dll):
            l += ' @%d' % ordinal + (' NONAME' if noname or '-ordinal' in flags else '')
        out.append('  ' + l + (' DATA' if kind == 'extern' else '') + (' PRIVATE' if private else ''))
    print('\n'.join(out))


_IDL_REF_RE = re.compile(r'^[ \t]*(?:#[ \t]*include[ \t]*[<"]([^">]+)[>"]|import[ \t]+([^;\n]+))', re.M)
_INC_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*[<"]([^">]+)[>"]', re.M)
_RC_RES_RE = re.compile(
    r'^[ \t]*\S+[ \t]+(\S+)[ \t]+(?:(?:PRELOAD|LOADONCALL|FIXED|MOVEABLE|DISCARDABLE|PURE|IMPURE|SHARED|NONSHARED)[ \t]+)*'
    r'(?:"([^"\n]+)"|([^\s{},;"\n]+))[ \t]*(?://.*|/\*.*\*/)?$', re.M)
_RC_BLOCK_TYPES = frozenset({'DIALOG', 'DIALOGEX', 'MENU', 'MENUEX', 'STRINGTABLE', 'ACCELERATORS',
                             'VERSIONINFO', 'LANGUAGE', 'DESIGNINFO', 'TEXTINCLUDE', 'STYLE', 'CAPTION',
                             'FONT', 'CLASS', 'EXSTYLE', 'CHARACTERISTICS', 'VERSION'})


def scan_deps(path, dirs, cache, active=None):
    """Transitive imported/included/embedded source dependencies of an .idl, .rc, or header file."""
    key = (path, dirs)
    if key in cache:
        return cache[key], False
    if active is None:
        active = set()
    if path in active or not exists(path):
        return (), path in active
    active.add(path)
    here = os.path.dirname(path)
    search = (here,) + dirs if here and here not in dirs else dirs
    text = read(path)
    ext = os.path.splitext(path)[1].lower()
    names = []
    if ext == '.idl':
        for inc, imp in _IDL_REF_RE.findall(text):
            if inc:
                names.append(inc)
            else:
                names.extend(re.findall(r'"([^"]+)"', imp))
    elif ext == '.rc':
        names = _INC_RE.findall(text)
        for rtype, qf, uf in _RC_RES_RE.findall(text):
            if rtype.upper() not in _RC_BLOCK_TYPES:
                names.append(qf or uf)
    else:
        names = _INC_RE.findall(text)
    found, seen_local, cycled = [], set(), False
    for n in names:
        n = n.replace('\\', '/')
        if not n or ' ' in n or '\t' in n:
            continue
        for d in search:
            cand = os.path.normpath(d + '/' + n) if d else os.path.normpath(n)
            if cand != path and exists(cand):
                if cand not in seen_local:
                    seen_local.add(cand)
                    found.append(cand)
                    if cand.endswith(('.idl', '.h', '.rh', '.rc', '.inc')):
                        sub, cyc = scan_deps(cand, dirs, cache, active)
                        cycled = cycled or cyc
                        for s in sub:
                            if s != path and s not in seen_local:
                                seen_local.add(s)
                                found.append(s)
                break
    active.remove(path)
    res = tuple(found)
    if not cycled:
        cache[key] = res
    return res, cycled


class Rules:
    def __init__(self, arch, out):
        self.arch, self.out, self.lines, self.libs, self.goals, self.dep_cache = arch, out, [], {}, {}, {}
        cc = TRIPLE[arch] + '-gcc'
        gccinc = subprocess.run([cc, '-print-file-name=include'], capture_output=True, text=True, check=True).stdout.strip()
        inc = '-I%s/include -I%s/include -I%s/include -I%s/include/msvcrt' % (BASE, out, WINE, WINE)
        machine = {'x86_64': '-mcx16 -mcmodel=small',
                   'i386': '-fno-omit-frame-pointer -mpreferred-stack-boundary=2 -msse2'}[arch]
        widl = {'x86_64': '-m64', 'i386': '-m32'}[arch]
        self.lines += [
            'CC = ' + cc, 'WIDL ?= widl', 'WINDRES ?= %s-windres' % TRIPLE[arch], 'DLLTOOL ?= %s-dlltool' % TRIPLE[arch],
            'AR = %s-ar' % TRIPLE[arch], 'MK = python3 -I gen/conformance/mk.py',
            'INC = ' + inc,
            'CFLAGS = -O2 -nostdinc -isystem %s -D__WINESRC__ -D__WINE_PE_BUILD -fno-strict-aliasing '
            '-ffunction-sections -mlong-double-64 %s' % (gccinc, machine),
            'IDLFLAGS = --nostdinc -D__WINESRC__ -L%s/tlb %s' % (out, widl),
            'RCFLAGS = -D__WINESRC__ -D_MSVCR_VER=0',
            'LDFLAGS = -nostdlib -s -Wl,--nxcompat -Wl,--dynamicbase -Wl,--disable-auto-image-base '
            '-Wl,--enable-stdcall-fixup -Wl,--exclude-all-symbols -Wl,--undefined,%s__wine_call_gcc_ctors'
            % ('_' if arch == 'i386' else ''),
            '.DELETE_ON_ERROR:', '.SUFFIXES:', '.PHONY: all headers check', 'all:', '']
        # Wine's headers that are made from IDL, all of them: which one a test includes is only known after compiling
        idls = [x[:-4] for x in make_vars(WINE + '/include/Makefile.in')['SOURCES']
                if x.endswith('.idl') and exists(WINE + '/include/' + x)]
        # "install": a part another IDL file includes
        idls = [i for i in idls if pragma('%s/include/%s.idl' % (WINE, i)) != {'install'}]
        self.headers = ['%s/include/%s.h' % (out, i) for i in idls] + [out + '/include/ntverp.h']
        for i in idls:
            p = '%s/include/%s.idl' % (WINE, i)
            deps = ' '.join((p,) + scan_deps(p, (WINE + '/include',), self.dep_cache)[0])
            self.rule('%s/include/%s.h' % (out, i), deps,
                      '$(WIDL) -h -o $@ $(IDLFLAGS) -I%s/include -I%s/include $<' % (out, WINE), headers=False)
        self.rule(out + '/include/ntverp.h', WINE + '/include/ntverp.h.in',
                  "sed -e 's,@bindir@,,g' -e 's,@PACKAGE_STRING@,Wine,g' -e 's,@PACKAGE_VERSION@,0,g' $< > $@", headers=False)
        # what the tests' typelibs import
        bits = {'x86_64': '64', 'i386': '32'}[arch]
        self.rule(out + '/tlb/stdole2.tlb', 'src/typelib/stdole2_win%s.tlb' % bits, 'cp $< $@', headers=False)
        self.add('headers: ' + ' '.join(self.headers + [out + '/tlb/stdole2.tlb']))

    def add(self, *lines):
        self.lines += lines

    def rule(self, target, deps, *cmds, headers=True, flags=None):
        if flags:
            self.add('%s: %s' % (target, flags))
        self.add('%s: %s%s' % (target, deps, ' | headers' if headers else ''), '\t@mkdir -p $(@D)',
                 *['\t' + c for c in cmds])

    def compile(self, obj, src, flags):
        self.rule(obj, src, '$(CC) -c -o $@ $< -MMD -MP -MF $@.d %s $(INC) $(CFLAGS)' % flags)
        self.add('-include %s.d' % obj)

    def lib(self, name):
        """-> the import or static library <name>, with rules to make it"""
        if name in self.libs:
            return self.libs[name]
        d = lib_dir(name)
        if not d:       # not one of Wine's (a Titania unit's own DLL): mingw may have it
            self.libs[name] = '-l' + name
            return self.libs[name]
        a = '%s/lib/lib%s.a' % (self.out, name)
        self.libs[name] = a
        v = make_vars(d + '/Makefile.in')
        module = v.get('MODULE', [name + '.dll'])[0]
        static = 'STATICLIB' in v
        objs = []
        define = crt_define([name]) if is_crt(name) else '-D_MSVCR_VER=0'
        for s in v.get('SOURCES', []):
            p = source_file(d, v, s)
            # no C++ parts: the CRT's operator new and RTTI, for C++ programs
            if s.endswith('.c') and exists(p) and (static or 'implib' in pragma(p)) and 'unix' not in pragma(p):
                o = '%s/lib/%s/%s.o' % (self.out, name, s[:-2])
                parents = ' '.join('-I' + os.path.normpath(d + '/' + x) for x in v.get('PARENTSRC', []))
                self.compile(o, p, '-w -I%s %s -I%s/dlls/msvcrt %s %s' % (d, parents, WINE, define, '-fno-builtin' if is_crt(name) else ''))
                objs.append(o)
        if name == 'winecrt0':
            objs.append(self.out + '/lib/crt_sections.o')
            self.compile(objs[-1], BASE + '/include/crt_sections.c', '')
        spec = d + '/' + os.path.basename(module).removesuffix('.dll') + '.spec'
        if not static:
            if not exists(spec):
                spec = d + '/' + os.path.basename(d).removesuffix('.dll') + '.spec'
            self.rule(a[:-2] + '.def', spec + ' gen/conformance/mk.py', '$(MK) def $< %s %s > $@' % (self.arch, module), headers=False)
            self.rule(a, ' '.join([a[:-2] + '.def'] + objs), 'rm -f $@; $(DLLTOOL) -k -d $< -l $@ --temp-prefix $@'
                      + (' && $(AR) rcs $@ ' + ' '.join(objs) if objs else ''), headers=False)
        else:
            self.rule(a, ' '.join(objs), 'rm -f $@; $(AR) rcs $@ $^', headers=False)
        return a

    def link_libs(self, imports, nodefault=False):
        names = list(imports)
        if 'winecrt0' not in names:
            names.append('winecrt0')
        if not nodefault:
            if not any(is_crt(i) for i in names):
                names.append('msvcrt')
            names += [x for x in ('kernel32', 'ntdll') if x not in names]
        libs = [self.lib(n) for n in names]
        return ' '.join(l for l in libs if l[0] != '-'), '-Wl,--start-group %s -lgcc -Wl,--end-group' % ' '.join(libs)

    def test(self, name, src):
        v = test_vars(name, src)
        t = self.out + '/t/' + name
        imports = v.get('IMPORTS', [])
        parents = [os.path.normpath(src + '/' + p) for p in v.get('PARENTSRC', [])]
        inc = ' '.join('-I' + d for d in [t, src] + parents)
        extra = ' '.join(v.get('EXTRADEFS', []))
        # warnings off for the imported code: it is not ours to fix
        warn = '-Wall' if name.startswith('titania/') else '-w'
        flags = '%s %s %s %s' % (warn, inc, extra, crt_define(imports))
        if is_crt(v['TESTDLL'][0].removesuffix('.dll')):
            flags += ' -fno-builtin'
        inc_dirs = tuple(dict.fromkeys([src] + parents + [WINE + '/include', BASE + '/include']))
        objs, idl_headers, units, proxies, sources, generated = [], [], [], [], [], []
        for s in v['SOURCES']:
            p = source_file(src, v, s)
            base, ext = os.path.splitext(s)
            if ext == '.idl':
                words = pragma(p)
                idl_deps = ' '.join((p,) + scan_deps(p, inc_dirs, self.dep_cache)[0])
                idl = ' '.join(['$(IDLFLAGS)', inc, '$(INC)', extra] + v.get('EXTRAIDLFLAGS', [])
                               + v.get(base + '_EXTRAIDLFLAGS', []) + [p])
                def widl(to, opt):
                    self.rule(to, idl_deps, '$(WIDL) %s -o $@ %s' % (opt, idl))
                    idl_headers.append(to)
                if words <= {'header', 'winmd'} or any(re.search(r'[<"]%s\.h[>"]' % re.escape(base), read(source_file(src, v, x)))
                                                       for x in v['SOURCES'] if x.endswith('.c')):
                    widl('%s/%s.h' % (t, base), '-h')
                if 'winmd' in words:
                    widl('%s/%s.winmd' % (t, base), '--winmd')
                for w, suffix, opt in (('client', '_c.c', '-c'), ('server', '_s.c', '-s'), ('ident', '_i.c', '-u'),
                                       ('proxy', '_p.c', '-p')):
                    if w in words:
                        out = '%s/%s%s' % (t, base, suffix)
                        widl(out, opt)
                        generated.append(out)
                if 'proxy' in words:
                    proxies.append(s)
                if 'typelib' in words:
                    tlb = '%s/%s.tlb' % (t, base)
                    widl(tlb, '-t')
                    # widl's _l.res: the typelib as resource TYPELIB 1, or the number of "#pragma makedep typelib"'s file
                    res = '%s/%s_l.res' % (t, base)
                    self.rule(res, idl_deps, '$(WIDL) -t -o $@ %s' % idl)
                    self.rule(res + '.o', res, '$(WINDRES) -J res -O coff -i $< -o $@')
                    objs.append(res + '.o')
            elif ext == '.c':
                sources.append((base, p))
            elif ext == '.rc':
                o = '%s/%s.rc.o' % (t, base)
                rc_deps = ' '.join((p,) + scan_deps(p, inc_dirs, self.dep_cache)[0])
                self.rule(o, rc_deps, '$(WINDRES) -O coff -i $< -o $@ %s $(INC) $(RCFLAGS) %s '
                          '--preprocessor-arg=-MMD --preprocessor-arg=-MP --preprocessor-arg=-MF --preprocessor-arg=$@.d '
                          '--preprocessor-arg=-MT --preprocessor-arg=$@' % (inc, extra))
                self.add('-include %s.d' % o)
                if not any(b == base and 'testdll' in pragma(q) for b, q in
                           ((x[:-2], source_file(src, v, x)) for x in v['SOURCES'] if x.endswith('.c'))):
                    objs.append(o)
        if proxies:
            self.rule(t + '/dlldata.c', ' '.join(source_file(src, v, s) for s in proxies),
                      '$(WIDL) --dlldata-only -o $@ ' + ' '.join(proxies))
            generated.append(t + '/dlldata.c')
        for base, p in sources + [(os.path.basename(g)[:-2], g) for g in generated]:
            o = '%s/%s.o' % (t, base)
            self.compile(o, p, flags)
            if not p.startswith(self.out) and 'testdll' in pragma(p):
                objs.append(self.helper(t, src, v, base, o, imports))
                continue
            objs.append(o)
            if not p.startswith(self.out):
                units.append(base)
        # the generated files first: the .c and .rc files include them
        if idl_headers:
            mine = [o for o in objs + ['%s/%s.o' % (t, b) for b, _ in sources]]
            self.add(' '.join(dict.fromkeys(mine)) + ': | ' + ' '.join(idl_headers))
        tl = t + '/testlist.c'
        tl_path = os.path.join(ROOT, tl)
        if os.path.isfile(tl_path):
            want = testlist_text(units)
            with open(tl_path) as f:
                have = f.read()
            if have != want:
                with open(tl_path, 'w') as f:
                    f.write(want)
        tl_dep = src + '/Makefile.in' if exists(src + '/Makefile.in') else src
        self.rule(tl, tl_dep, '$(MK) testlist %s > $@' % name, headers=False)
        self.compile(t + '/testlist.o', tl, flags)
        objs.append(t + '/testlist.o')
        files, libs = self.link_libs(imports)
        if name.startswith('titania/'):     # what Wine's .spec does not have, mingw's library may
            own = subprocess.run([TRIPLE[self.arch] + '-gcc', '-print-file-name=lib%s.a' % os.path.basename(name)],
                                 capture_output=True, text=True).stdout.strip()
            libs += ' ' + own if '/' in own else ''
        exe = '%s/%s' % (t, exe_of(name, src))
        link = ' '.join(v.get('EXTRADLLFLAGS', []) or ['-Wl,--subsystem,console'])
        self.rule(exe, ' '.join(objs) + ' ' + files, '$(CC) -o $@ $(LDFLAGS) %s %s %s' % (link, ' '.join(objs), libs), headers=False)
        self.goals[name] = exe

    def helper(self, t, src, v, base, obj, imports):
        """a helper DLL (#pragma makedep testdll), embedded in the test as the resource <name>.dll TESTDLL"""
        extra = v.get('EXTRADLLFLAGS', []) + v.get(base + '_EXTRADLLFLAGS', [])
        files, libs = self.link_libs(v.get(base + '_IMPORTS', imports), '-nodefaultlibs' in extra)
        ext = '.exe' if '-mconsole' in extra else '.dll'
        dll = t + '/' + base + ext
        deps, args = [obj], [obj]
        spec = source_file(src, v, base + '.spec')
        if ext == '.dll':
            args.append('-shared')
            if '-Wl,--subsystem,native' in extra:
                args.append('-Wl,--entry=' + ('_DriverEntry@8' if self.arch == 'i386' else 'DriverEntry'))
            if not any(f.startswith('-Wl,--entry') for f in extra) and '-nostartfiles' not in extra:
                args.append('-Wl,--entry=' + ('_DllMainCRTStartup@12' if self.arch == 'i386' else 'DllMainCRTStartup'))
        if exists(spec):
            self.rule(dll + '.def', spec + ' gen/conformance/mk.py', '$(MK) def $< %s %s dll > $@' % (self.arch, base + ext), headers=False)
            deps.append(dll + '.def')
            args.append(dll + '.def')
        if exists(source_file(src, v, base + '.rc')):
            deps.append('%s/%s.rc.o' % (t, base))
            args.append('%s/%s.rc.o' % (t, base))
        link = [f for f in extra if f not in ('-nodefaultlibs', '-nostartfiles')]
        self.rule(dll, ' '.join(deps) + ' ' + files, '$(CC) -o $@ $(LDFLAGS) -Wl,--kill-at %s %s %s'
                  % (' '.join(link), ' '.join(args), libs), headers=False)
        self.rule(dll + '.rc', dll, "echo '%s TESTDLL \"%s\"' > $@" % (base + ext, dll), headers=False)
        self.rule(dll + '.o', dll + '.rc', '$(WINDRES) -O coff -i $< -o $@', headers=False)
        return dll + '.o'

    def write(self):
        self.add('all: ' + ' '.join(self.goals.values()))
        # after "make -k": the tests that are not there
        for i, (name, exe) in enumerate(self.goals.items()):
            self.add('check-%d:' % i, '\t@[ -f %s ] || (echo "does not build: %s"; exit 1)' % (exe, name))
        self.add('check: ' + ' '.join('check-%d' % i for i in range(len(self.goals))))
        path = os.path.join(ROOT, self.out, 'rules.mk')
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w') as f:
            f.write('# made by gen/conformance/mk.py\n' + '\n'.join(self.lines) + '\n')


def lib_dir(name):
    """the imported Wine directory that makes lib<name>.a"""
    if not LIBS:
        for top in ('libs', 'dlls'):
            for d in sorted(os.listdir(os.path.join(ROOT, WINE, top))):
                p = '%s/%s/%s' % (WINE, top, d)
                if exists(p + '/Makefile.in'):
                    v = make_vars(p + '/Makefile.in')
                    names = v.get('IMPORTLIB', []) + [x[3:-2] for x in v.get('STATICLIB', [])]
                    for n in names:
                        LIBS[n] = p
                    LIBS.setdefault(d, p)
    return LIBS.get(name)


LIBS = {}


def testlist_text(units):
    lines = [
        '/* made by gen/conformance/mk.py */',
        '#define WIN32_LEAN_AND_MEAN',
        '#include <windows.h>',
        '',
        '#define STANDALONE',
        '#include "wine/test.h"',
        '',
    ] + ['extern void func_%s(void);' % u for u in units] + [
        '',
        'const struct test winetest_testlist[] =',
        '{',
    ] + ['    { "%s", func_%s },' % (u, u) for u in units] + [
        '    { 0, 0 }',
        '};',
        '',
    ]
    return '\n'.join(lines)


def cmd_testlist(name):
    sys.stdout.write(testlist_text(units_of(name, tests()[name])))


def main():
    if len(sys.argv) == 3 and sys.argv[1] == 'testlist':
        return cmd_testlist(sys.argv[2])
    if len(sys.argv) >= 5 and sys.argv[1] == 'def':
        return cmd_def(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5:] == ['dll'])
    if len(sys.argv) < 3 or sys.argv[1] not in TRIPLE:
        sys.exit(__doc__)
    all_tests = tests()
    r = Rules(sys.argv[1], sys.argv[2])
    skip = not_built()
    for name in dict.fromkeys(n for n, _ in wanted(sys.argv[3:] or ['all'])):
        if name not in skip:
            r.test(name, all_tests[name])
    r.write()


if __name__ == '__main__':
    main()
