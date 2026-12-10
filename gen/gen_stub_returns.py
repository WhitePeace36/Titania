#!/usr/bin/env python3
"""What the unimplemented-import stub of each builtin export returns, from Wine's headers and sources.

Titania answers imports it does not implement with a stub (src/loader_builtin.cpp). Returning 0 from every
stub is success for every function whose 0 means success: S_OK, STATUS_SUCCESS, ERROR_SUCCESS (Reg*, Ras*,
Net*, Wlan*), MMSYSERR_NOERROR, CR_SUCCESS; the caller then reads output parameters nobody wrote (audit
2026-12-04 5.1: rasapi32, Godot). This lists the failure each stub must return instead, by the function's
return type in Wine's include/*.h (the SDK's) or, failing that, in Wine's implementation, whose body also tells
an error-code DWORD/LONG (it returns ERROR_*) and an INVALID_HANDLE_VALUE / -1 failure value apart.

Kinds (loader_builtin.cpp stub_kinds[]):
  zero      BOOL, pointers, handles, counts: 0 + ERROR_CALL_NOT_IMPLEMENTED
  void      nothing (no last error)
  hresult   E_NOTIMPL                       ntstatus  STATUS_NOT_IMPLEMENTED
  error     ERROR_CALL_NOT_IMPLEMENTED      mmresult  MMSYSERR_NOTSUPPORTED      mcierror  MCIERR_UNSUPPORTED_FUNCTION
  configret CR_CALL_NOT_IMPLEMENTED         secstatus SEC_E_UNSUPPORTED_FUNCTION
  minus1    -1 (INVALID_HANDLE_VALUE, INVALID_FILE_ATTRIBUTES, SOCKET_ERROR, HFILE_ERROR, CRT -1) + last error
  gpstatus  NotImplemented (6), the GDI+ flat API's GpStatus
Exports with no prototype anywhere are left out: the stub returns 0 and says so under TITANIA_DEBUG.

usage: gen/gen_stub_returns.py wine src/stub_returns.inc build/titania build32/titania
                                                                 (wine: the source tree, with dlls/ and include/)
       The runtimes say which exports are stubs (`titania --resolve`, in bwrap): a row for each one that either
       architecture does not resolve. Without them the source's names decide, whichever DLL implements them: that
       drops the row of a DLL's stub when another DLL has a function of that name (DllInstall, DllMain, ...).
       gen/gen_stub_returns.py --check wine src/stub_returns.inc build/titania build32/titania
       regenerates to a temporary file and exits 1 with the differing rows when the checked-in table is stale
       (a builtin DLL was added, exports became stubs or were implemented): `make audit-guardrails` runs it.
       gen/gen_stub_returns.py --self-test                       (the classifier on sample prototypes)
"""
import glob
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from gen_stub_args import builtin_dlls, implemented_names, any_re   # noqa: E402

MINGW_INCLUDE = os.environ.get('MINGW_INCLUDE', '/usr/x86_64-w64-mingw32/include')

KINDS = ['zero', 'void', 'hresult', 'ntstatus', 'error', 'mmresult', 'mcierror', 'configret', 'secstatus', 'minus1', 'gpstatus']
CONV = (r'WINAPIV|WINAPI|NTAPI|APIENTRY|CALLBACK|CDECL|__cdecl|__stdcall|STDAPICALLTYPE|STDMETHODCALLTYPE|WSAAPI|'
        r'RPC_ENTRY|SEC_ENTRY|PASCAL|FASTCALL|__fastcall|IMAGEAPI|NET_API_FUNCTION|DNS_API_FUNCTION|WINGDIPAPI|'
        r'GDIPCONST_WINAPI|MSCMSAPI|D3DAPI|DWMAPI|WINHTTPAPI|INTERNETAPI|URLCACHEAPI|BOOLAPI|STDAPIVCALLTYPE')
conv_re = re.compile(r'\b(?:%s)\s+(\w+)\s*\(' % CONV)
hr_macro_re = re.compile(r'\b(?:STDAPI|WINOLEAPI|WINOLEAUTAPI|SHSTDAPI|LWSTDAPI|SHDOCAPI|PSSTDAPI|INTSHCUTAPI|'
                         r'DWMAPI|THEMEAPI|STDAPIV)\s+(\w+)\s*\(')
typed_macro_re = re.compile(r'\b(?:STDAPI|WINOLEAPI|WINOLEAUTAPI|SHSTDAPI|LWSTDAPI|SHDOCAPI|PSSTDAPI|THEMEAPI|'
                            r'DWMAPI|STDAPIV)_\s*\(([^()]*)\)\s*(\w+)\s*\(')
comment_re = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)
decor_re = re.compile(r'\b(?:[A-Z0-9_]*API|DECLSPEC_\w+|extern|static|inline|__inline|EXTERN_C|const|CONST|'
                      r'__WINE_\w+|WINE_\w+|NTSYSCALLAPI|__attribute__\s*\(\(.*?\)\))\b')

ERROR_TYPES = {'LSTATUS', 'NET_API_STATUS', 'RPC_STATUS', 'DNS_STATUS', 'WINSTATUS', 'LRESULT_ERROR', 'WSTATUS',
               'DWORD_ERROR', 'PDH_STATUS'}
COUNT_TYPES = {'DWORD', 'LONG', 'ULONG', 'UINT', 'INT', 'int', 'unsigned', 'unsigned int', 'long', 'unsigned long',
               'WORD', 'SHORT', 'USHORT', 'short', 'HFILE', 'SOCKET', 'LONG_PTR', 'DWORD_PTR', 'INT_PTR',
               'UINT_PTR', 'ULONG_PTR', 'intptr_t', 'HANDLE', 'HDEVINFO', 'HCERTSTORE', 'HFILE', 'HPCON'}
ERR_BODY = re.compile(r'\breturn\s*\(?\s*(?:ERROR_(?!SUCCESS\b)\w+|NERR_\w+|RPC_S_\w+|WSAE\w+|ERROR_SUCCESS\b)')
MINUS1_BODY = re.compile(r'\breturn\s*\(?\s*(?:\(\s*\w+\s*\)\s*)?(?:INVALID_HANDLE_VALUE|INVALID_FILE_ATTRIBUTES|'
                         r'INVALID_FILE_SIZE|INVALID_SET_FILE_POINTER|TLS_OUT_OF_INDEXES|FLS_OUT_OF_INDEXES|'
                         r'HFILE_ERROR|SOCKET_ERROR|INVALID_SOCKET|-1\b|~0)')
# documented INVALID_HANDLE_VALUE / -1 failures whose Wine code may not show it (a FIXME stub returning 0)
MINUS1_NAMES = re.compile(r'^(?:CreateFile\w*|FindFirst\w+|CreateNamedPipe[AW]?|CreateMailslot[AW]?|'
                          r'CreateToolhelp32Snapshot|SetupDiGetClassDevs\w*|SetupDiCreateDeviceInfoList\w*|'
                          r'GetFileAttributes[AW]?|GetFileSize|SetFilePointer|TlsAlloc|FlsAlloc|OpenFile|_lopen|'
                          r'_lcreat|FindFirstChangeNotification[AW]?|CreateIoCompletionPort)$')


# a DWORD/UINT whose failures are small values and success > 31 (ERROR_CALL_NOT_IMPLEMENTED would be success)
OVERRIDES = {'LoadModule': 'zero', 'WinExec': 'zero'}
# functions Windows always succeeds and whose callers fire and forget (or assert on success): a stub keeps the old 0
# (S_OK / STATUS_SUCCESS / ERROR_SUCCESS). Add a name here, not a hand-written stub in hresult_stubs.cpp, when a
# caller breaks on the failure; empty while none is known (review 222: none found)
ALWAYS_OK = set()
# comparisons (lstrcmp, CompareString*, UrlCompare*, VariantCompare): their -1 is "less than", not a failure
CMP_NAMES = re.compile(r'(?:^|[a-z_])cmpi?\w*$|Compare\w*$')


def strip_decor(t):
    t = decor_re.sub(' ', t)
    t = re.sub(r'\s+', ' ', t.replace('*', ' * ')).strip()
    return t.replace(' *', '*')


# DLLs whose integer-returning functions return Win32 error codes (ERROR_SUCCESS = 0) throughout
ERROR_DLLS = {'rasapi32', 'iphlpapi', 'wlanapi', 'netapi32', 'dhcpcsvc', 'mpr', 'msi', 'clusapi', 'wkscli', 'srvcli',
              'netutils', 'samcli', 'rasdlg', 'dsrole', 'logoncli', 'dnsapi', 'fwpuclnt', 'winscard', 'pdh', 'cfgmgr32'}


def classify(name, rettype, bodies=(), dll=''):
    """The stub kind for dll's export returning rettype (as written in C), its Wine function bodies"""
    if name in OVERRIDES:
        return OVERRIDES[name]
    if name in ALWAYS_OK:
        return 'zero'
    t = strip_decor(rettype)
    if not t:
        return None
    if '*' in t:
        return 'zero'
    if t in ('void', 'VOID'):
        return 'void'
    if t in ('HRESULT', 'SCODE'):
        return 'hresult'
    if t == 'NTSTATUS':
        return 'ntstatus'
    if t in ('GpStatus', 'Status'):
        return 'gpstatus'                                 # GDI+ flat API: Ok is 0, NotImplemented is 6
    if t in ('MMRESULT',):
        return 'mmresult'
    if t == 'MCIERROR':
        return 'mcierror'
    if t in ('CONFIGRET', 'CMAPI CONFIGRET'):
        return 'configret'
    if t == 'SECURITY_STATUS':
        return 'secstatus'
    if t in ERROR_TYPES or re.fullmatch(r'[A-Z_]+(?:STATUS|ERROR)', t):
        return 'error'
    if t == 'JET_ERR':
        return 'minus1'                                   # JET_ERR: negative errors, positive warnings
    if t in COUNT_TYPES:
        if CMP_NAMES.search(name):
            return 'zero'
        if MINUS1_NAMES.match(name) or any(MINUS1_BODY.search(b) for b in bodies):
            return 'minus1'
        if t not in ('HANDLE', 'HDEVINFO', 'HCERTSTORE', 'HFILE', 'SOCKET', 'HPCON') and \
                (any(ERR_BODY.search(b) for b in bodies) or dll in ERROR_DLLS and t in ('DWORD', 'UINT', 'LONG', 'ULONG') and not NOT_STATUS.search(name)):
            return 'error'
    return 'zero'


# prototype-less exports of ERROR_DLLS that still return a Win32 error: only the families whose functions return
# one by convention, never a predicate, a length/size/count or a pointer (those stay unknown, 0 = NULL / FALSE)
STATUS_FAMILY = re.compile(r'^(?:Ras|Net|Wlan|Dhcp|WNet|Mpr|Msi|Pdh|SCard)[A-Z]')
NOT_STATUS = re.compile(r'Is[A-Z]|Get\w*(?:Length|Size|Count(?!ry)|Number)|Count$|Alloc(?!ateAndGet)|Event$|Handle$|Hport$|Ptr$|'
                        r'MessageBox')


def by_name(dll, name):
    """the kind of an export no header or source declares (Wine's 'stub' entries), by naming convention"""
    if dll == 'ntdll' and re.match(r'^(?:Nt|Zw)[A-Z]', name):
        return 'ntstatus'                                 # system calls return NTSTATUS (Csr*/Ldr*/DbgUi* also pointers)
    if name.endswith('_Proxy') or dll in ('mf', 'mfplat', 'mfreadwrite') and name.startswith('MF') or \
            dll == 'propsys' and re.match(r'^(?:Init)?PropVariant|^InitVariantFrom|^VariantTo|^PropVariantTo', name):
        return 'hresult'                                  # MIDL proxies, Media Foundation, PROPVARIANT helpers
    if name.endswith('_Stub'):
        return 'void'                                     # MIDL server stubs
    if name.startswith('Jet'):
        return 'minus1'
    if dll in ERROR_DLLS and STATUS_FAMILY.match(name) and not NOT_STATUS.search(name):
        return 'error'
    if dll == 'cfgmgr32' and name.startswith('CM_'):
        return 'configret'
    return None


def matching(text, i, open_c, close_c):
    """index just past the bracket closing the one at text[i]"""
    depth = 0
    for j in range(i, len(text)):
        c = text[j]
        if c == open_c:
            depth += 1
        elif c == close_c:
            depth -= 1
            if not depth:
                return j + 1
    return len(text)


def prefix_type(text, start):
    """the return type written before a declaration's calling convention at text[start] (None: not a prototype)"""
    k = max(text.rfind(c, 0, start) for c in ';{}') + 1
    lines = [l for l in text[k:start].split('\n') if not l.lstrip().startswith('#')]
    t = re.sub(r'__attribute__\s*\(\(.*?\)\)|DECLSPEC_\w+\s*\([^()]*\)', ' ', ' '.join(lines))
    if re.search(r'\b(?:typedef|return|define|else|case|virtual)\b|[()=,:]', t):
        return None
    return t


def scan(path, protos, bodies, is_header):
    text = comment_re.sub(' ', open(path, errors='replace').read())
    found = []
    for m in conv_re.finditer(text):
        t = prefix_type(text, m.start())
        if t is not None and t.strip():
            found.append((m.group(1), t, m.end() - 1))
    for m in hr_macro_re.finditer(text):
        found.append((m.group(1), 'HRESULT', m.end() - 1))
    for m in typed_macro_re.finditer(text):
        found.append((m.group(2), m.group(1), m.end() - 1))
    for name, t, paren in found:
        if is_header:
            protos.setdefault(name, t)
            continue
        protos.setdefault('impl:' + name, t)
        end = matching(text, paren, '(', ')')
        rest = text[end:end + 200].lstrip()
        if rest.startswith('{'):
            b = end + (len(text[end:]) - len(text[end:].lstrip()))
            bodies.setdefault(name, []).append(text[b:matching(text, b, '{', '}')])


def wine_version(wine):
    """'wine-11.23 (6a4bd25)': the Wine tree the table was generated from (VERSION, plus git commit if a checkout)"""
    try:
        v = open(os.path.join(wine, 'VERSION')).read().split()[-1]
    except OSError:
        v = '?'
    try:
        import subprocess
        c = subprocess.run(['git', '-C', wine, 'rev-parse', '--short', 'HEAD'], capture_output=True, text=True).stdout.strip()
    except OSError:
        c = ''
    return 'wine-%s%s' % (v, ' (%s)' % c if c else '')


def spec_archs(flags):
    """The x86 architectures a spec line's flags allow (-arch=arm,x86_64 / -arch=!i386 / -arch=win32; none: both)."""
    m = re.search(r'-arch=(\S+)', flags)
    if not m:
        return {'i386', 'x86_64'}
    alias = {'win32': ('i386', 'arm'), 'win64': ('x86_64', 'arm64', 'arm64ec')}
    pos, neg = set(), set()
    for a in m.group(1).split(','):
        (neg if a.startswith('!') else pos).update(alias.get(a.lstrip('!'), (a.lstrip('!'),)))
    return {a for a in ('i386', 'x86_64') if (a in pos if pos else True) and a not in neg}


def stubs_of(exports, archs, runtimes):
    """The exports no builtin table of at least one runtime resolves (`titania --resolve` prints those); each
    runtime is asked for its architecture's spec lines only."""
    import subprocess
    keep = {}
    for binary in runtimes:
        with open(binary, 'rb') as f:
            arch = 'x86_64' if f.read(5)[4] == 2 else 'i386'          # EI_CLASS
        query = ''.join('%s!%s\n' % (d, n) for d in sorted(exports) for n in sorted(exports[d]) if arch in archs[d, n])
        cmd = ['bwrap', '--ro-bind', '/', '/', '--dev', '/dev', '--proc', '/proc', '--tmpfs', '/tmp', '--unshare-pid', '--',
               os.path.abspath(binary), '--resolve']
        r = subprocess.run(cmd, input=query, capture_output=True, text=True, check=True,
                           env=dict(os.environ, PIPEWIRE_REMOTE='titania-no-such-server'))
        for line in r.stdout.splitlines():
            d, _, n = line.partition('!')
            if n in exports.get(d, ()):
                keep.setdefault(d, {})[n] = exports[d][n]
    return keep


def main():
    check = sys.argv[1] == '--check'
    wine, out, runtimes = sys.argv[1 + check], sys.argv[2 + check], sys.argv[3 + check:]
    root = os.path.join(wine, 'dlls')
    builtins, implemented = builtin_dlls(), (set() if runtimes else implemented_names())
    exports, archs = {}, {}                               # dll -> names; (dll, name) -> its x86 architectures
    for d in sorted(os.listdir(root)):
        spec = os.path.join(root, d, d.split('.')[0] + '.spec')
        dll = d.lower()[:-4] if d.lower().endswith('.dll') else d.lower()
        if not os.path.exists(spec) or dll not in builtins:
            continue
        for line in open(spec, errors='replace'):
            m = any_re.match(line)
            if not m or m.group(1) in ('extern', 'equate'):
                continue
            name = m.group(3)
            if not spec_archs(m.group(2)):                # an ARM-only export: no x86 program imports it
                continue
            if name not in implemented and re.match(r'^[A-Za-z_]\w*$', name):
                exports.setdefault(dll, {})[name] = None
                archs[dll, name] = archs.get((dll, name), set()) | spec_archs(m.group(2))
                fwd = re.search(r'\)\s+(?:[\w-]+\.)?(\w+)\s*(?:#.*)?$', line)   # "PlaySound(...) PlaySoundA": its target's type
                if fwd and fwd.group(1) != name:
                    exports[dll][name] = fwd.group(1)
    if runtimes:
        exports = stubs_of(exports, archs, runtimes)
    protos, bodies, sdk = {}, {}, {}
    for h in glob.glob(os.path.join(wine, 'include', '**', '*.h'), recursive=True):
        scan(h, protos, bodies, True)
    for c in glob.glob(os.path.join(root, '*', '*.c')):
        if '/tests/' not in c:
            scan(c, protos, bodies, False)
    for h in glob.glob(os.path.join(MINGW_INCLUDE, '**', '*.h'), recursive=True):   # the SDK's own prototypes last
        scan(h, sdk, bodies, True)
    table, unknown, counts = {}, 0, {}
    for dll, names in exports.items():
        for name, target in names.items():
            kind = None
            for n in (name, target) if target else (name,):
                t = protos.get(n) or protos.get('impl:' + n) or sdk.get(n)
                kind = classify(n, t, bodies.get(n, ()), dll) if t else None
                if kind:
                    break
            if kind is None:
                kind = by_name(dll, name)
            if kind is None:
                unknown += 1
                continue
            counts[kind] = counts.get(kind, 0) + 1
            table['%s!%s' % (dll, name)] = kind
    target = out
    if check:
        import tempfile
        fd, out = tempfile.mkstemp(suffix='.inc')
        os.close(fd)
    with open(out, 'w') as f:
        f.write('/* generated by gen/gen_stub_returns.py from Wine\'s headers and sources (%s): the failure\n'
                ' * the unimplemented-import stub of each builtin export returns (loader_builtin.cpp stub_kinds).\n'
                ' * One row per export the built x64 or i386 runtime does not resolve: regenerate after adding a\n'
                ' * builtin DLL or exports (`make audit-guardrails` runs the generator\'s --check when both are built) */\n'
                % wine_version(wine))
        f.write('static const struct stub_return { const char *name; unsigned char kind; } stub_returns[] = {\n')
        for k in sorted(table):
            f.write('    { "%s", STUB_%s },\n' % (k, table[k].upper()))
        f.write('};\n')
    print('%d exports: %s; %d without a prototype' % (len(table), ', '.join('%s %d' % (k, counts.get(k, 0))
          for k in KINDS), unknown), file=sys.stderr)
    if check:
        import difflib
        new, old = open(out).readlines(), open(target).readlines()
        os.unlink(out)
        diff = [l for l in difflib.unified_diff(old, new, target, 'regenerated', n=0) if l[0] in '+-']
        if diff:
            sys.stderr.write('%s is stale (%d lines differ); regenerate without --check:\n%s' % (target, len(diff) - 2, ''.join(diff[:60])))
            return 1
        print('%s is current' % target, file=sys.stderr)
    return 0


def self_test():
    assert spec_archs('-norelay -arch=arm,x86_64 ') == {'x86_64'} and spec_archs('-arch=!i386 ') == {'x86_64'}
    assert spec_archs('-arch=arm ') == set() and spec_archs('-arch=win32 ') == {'i386'} and spec_archs('-ret64 ') == {'i386', 'x86_64'}
    cases = [
        ('RegOpenKeyExW', 'WINADVAPI LSTATUS', [], 'error'),
        ('RasDialW', 'DWORD', [], 'error', 'rasapi32'),
        ('PdhFoo', 'PDH_STATUS', [], 'error'),
        ('JetAddColumn', 'JET_ERR', [], 'minus1'),
        ('SendMessageW', 'LRESULT', [], 'zero'),
        ('Foo', 'MY_RESULT', [], 'zero'),
        ('RasEnumConnectionsW', 'DWORD', ['{ FIXME("stub\\n"); return ERROR_CALL_NOT_IMPLEMENTED; }'], 'error'),
        ('GetTickCount', 'WINBASEAPI DWORD', ['{ return ticks; }'], 'zero'),
        ('CoCreateFoo', 'HRESULT', [], 'hresult'),
        ('NtFoo', 'NTSYSAPI NTSTATUS', [], 'ntstatus'),
        ('GdipFoo', 'GpStatus WINGDIPAPI', [], 'gpstatus'),
        ('waveInFoo', 'MMRESULT', [], 'mmresult'),
        ('mciSendCommandA', 'MCIERROR', [], 'mcierror'),
        ('CM_Get_Foo', 'CMAPI CONFIGRET', [], 'configret'),
        ('AcquireCredentialsHandleW', 'SECURITY_STATUS', [], 'secstatus'),
        ('CreateFileW', 'WINBASEAPI HANDLE', [], 'minus1'),
        ('CreateEventW', 'WINBASEAPI HANDLE', ['{ return 0; }'], 'zero'),
        ('FooHandle', 'HANDLE', ['{ SetLastError(1); return INVALID_HANDLE_VALUE; }'], 'minus1'),
        ('GetFoo', 'LPWSTR', [], 'zero'),
        ('Sleep', 'WINBASEAPI void', [], 'void'),
        ('IsFoo', 'BOOL', ['{ SetLastError(ERROR_INVALID_PARAMETER); return FALSE; }'], 'zero'),
        ('_close', 'int', ['{ if (bad) return -1; return 0; }'], 'minus1'),
        ('LoadModule', 'DWORD', ['{ return ERROR_BAD_FORMAT; }'], 'zero'),
        ('GetDeviceCaps', 'INT', ['{ return 0; }'], 'zero'),
        ('Foo', 'const char *', [], 'zero'),
        ('Foo', 'DECLSPEC_HOTPATCH', [], None),
        ('lstrcmpiW', 'int', ['{ if (!a) return -1; return 0; }'], 'zero'),
        ('UrlCompareW', 'INT', ['{ return -1; }'], 'zero'),
        ('CompareStringEx', 'INT', [], 'zero'),
        ('VariantCompare', 'INT', ['{ return -1; }'], 'zero'),
        ('MsiRecordGetFieldCount', 'UINT', [], 'zero', 'msi'),
        ('MsiMessageBoxA', 'UINT', [], 'zero', 'msi'),
        ('MsiOpenDatabaseW', 'UINT', [], 'error', 'msi'),
        ('RasGetCountryInfoW', 'DWORD', [], 'error', 'rasapi32'),
        ('EnumICMProfilesW', 'INT', ['{ return -1; }'], 'minus1'),
        ('CMP_WaitNoPendingInstallEvents', 'DWORD', ['{ return -1; }'], 'minus1'),
        ('ldap_compareW', 'ULONG', ['{ return -1; }'], 'minus1'),
        ('_wcsicmp', 'int', ['{ return -1; }'], 'zero'),
    ]
    bad = 0
    for name, t, b, want, *dll in cases:
        got = classify(name, t, b, *dll)
        if got != want:
            print('FAIL %s %r -> %s, want %s' % (name, t, got, want))
            bad += 1
    # declarations as Wine writes them
    import tempfile
    src = ('WINBASEAPI HANDLE WINAPI CreateFoo(LPCWSTR);\n'
           'HRESULT WINAPI\nBarFactory(void **out)\n{\n    return E_FAIL;\n}\n'
           'typedef BOOL (WINAPI *PFN)(int);\n'
           'STDAPI DllFoo(void);\nWINOLEAPI_(LPVOID) CoTaskFoo(SIZE_T);\n'
           'static inline LONG WINAPI Ex(void) { return ERROR_ACCESS_DENIED; }\n'
           'struct IFoo { virtual HRESULT STDMETHODCALLTYPE PlaySound(int) = 0; };\n')
    with tempfile.NamedTemporaryFile('w', suffix='.c', delete=False) as f:
        f.write(src)
    protos, bodies = {}, {}
    scan(f.name, protos, bodies, False)
    os.unlink(f.name)
    want = {'CreateFoo': 'zero', 'BarFactory': 'hresult', 'DllFoo': 'hresult', 'CoTaskFoo': 'zero', 'Ex': 'error'}
    for name, k in want.items():
        t = protos.get('impl:' + name)
        got = classify(name, t, bodies.get(name, ())) if t else None
        if got != k:
            print('FAIL scan %s %r -> %s, want %s' % (name, t, got, k))
            bad += 1
    if 'impl:PlaySound' in protos:
        print('FAIL scan: a COM method (virtual) read as a prototype')
        bad += 1
    if 'impl:PFN' in protos:
        print('FAIL scan: a function pointer typedef read as a prototype')
        bad += 1
    byname = (('ntdll', 'NtFooBar', 'ntstatus'), ('ntdll', 'CsrClientCall', None),
                         ('rasapi32', 'RasDialWow', 'error'), ('mfplat', 'MFCreateGuid', 'hresult'),
                         ('windowscodecs', 'IWICBitmap_Lock_Proxy', 'hresult'), ('kernel32', 'VxDCall0', None),
                         ('rpcrt4', 'IFoo_Bar_Stub', 'void'), ('ntdll', 'RtlFoo', None),
                         # review 222 M1: pointers, BOOLs, lengths and counts keep 0 (NULL / FALSE)
                         ('dnsapi', 'DnsGetIpAddressList', None), ('ntdll', 'CsrAllocateCaptureBuffer', None),
                         ('ntdll', 'CsrCaptureTimeout', None), ('ntdll', 'LdrEnumResources', None),
                         ('dnsapi', 'DnsIsAMailboxType', None), ('dnsapi', 'DnsGetBufferLengthForStringCopy', None),
                         ('dnsapi', 'DnsGetMaxNumberOfAddressesToRegister', None), ('netapi32', 'NetpAllocStrFromStr', None),
                         ('winscard', 'SCardAccessNewReaderEvent', None), ('rasapi32', 'RasGetHport', None),
                         ('pdh', 'PdhIsRealTimeQuery', None), ('pdh', 'PdhVbGetLogFileSize', None),
                         ('netapi32', 'NetpTStrArrayEntryCount', None), ('ntdll', 'ZwFooBar', 'ntstatus'),
                         ('mpr', 'WNetAddConnection2W', 'error'), ('cfgmgr32', 'CM_Foo', 'configret'),
                         ('cfgmgr32', 'CMP_Foo', None))
    for dll, name, k in byname:
        if by_name(dll, name) != k:
            print('FAIL by_name %s!%s -> %s, want %s' % (dll, name, by_name(dll, name), k))
            bad += 1
    print('gen_stub_returns self-test: %d of %d failed' % (bad, len(cases) + len(want) + len(byname) + 2))
    return 1 if bad else 0


if __name__ == '__main__':
    sys.exit(self_test() if sys.argv[1:] == ['--self-test'] else main())
