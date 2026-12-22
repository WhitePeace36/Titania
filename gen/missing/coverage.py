#!/usr/bin/env python3
"""Measured implementation coverage of Titania against the Windows API surface (static, no runtime needed).

usage: coverage.py TITANIA_TREE WINE_DLLS OUT_TSV

Windows side ("what Windows has"): Wine's .spec files list every export of each Windows DLL, including the
ones Wine itself only stubs; Wine's register .idl files list the COM classes and WinRT runtime classes each
DLL registers. Wine-only DLLs and names, kernel drivers, 16-bit and Win9x/ARM/WOW64 internals are left out,
and so are the API-set forwarders (api-ms-win-*, ext-ms-win-*: they resolve to the DLLs counted here).

Titania side ("really implemented"): an export counts when GetProcAddress would find it (own table, then the
builtin group, the loader's fallbacks) AND its body is not a stub. Stubs: bodies that ignore every argument
and return a constant, bodies that only return E_NOTIMPL / STATUS_NOT_IMPLEMENTED / ERROR_CALL_NOT_IMPLEMENTED,
shared stub helpers, and wrappers around a stub. A COM class or WinRT class counts when its CLSID or class name
appears in Titania's source. DLLs Microsoft's installers or DXVK/VKD3D-Proton supply are reported apart.
"""
import glob, os, re, sys, collections

TREE, WINE, OUT = sys.argv[1], sys.argv[2], sys.argv[3]
SRC = os.path.join(TREE, 'src')

# ---------------------------------------------------------------- Windows side
SKIP_DLL = re.compile(r'^(api-ms-|ext-ms-|wine|.*16$|.*\.sys$|.*\.vxd$|hal$|ntoskrnl\.exe$|wow64.*|wow32$|xtajit64$|'
                      r'w32skrnl$|sane\.ds$|gphoto2\.ds$|apisetschema$|unicows$|ctapi32$|winecrt0$|mscorwks$|'
                      r'initpki$)')   # initpki: in no Windows 10/11 build (winbindex)
EXTERNAL = re.compile(r'^(d3d8|d3d9|d3d10core|d3d11|d3d12|d3d12core|dxgi)$')            # DXVK, VKD3D-Proton
NATIVE = re.compile(r'^(msvcp\d*.*|vcruntime\d*.*|msvcr(80|90|100|110|120)(_app)?|msvcm\d+|mfc\d+.*|concrt\d+|vcomp\d*|'
                    r'vccorlib\d+|d3dx\w*|d3dcompiler_(3\d|4[0-3])|xactengine\w*|x3daudio\w*|xapofx\w*|xaudio2_[0-7]|'
                    r'msxml4|atl(80|90|100|110)|diasymreader)$')                           # Microsoft's installers
PLUMBING = {'DllGetClassObject', 'DllCanUnloadNow', 'DllRegisterServer', 'DllUnregisterServer', 'DllInstall',
            'DllGetActivationFactory', 'DllMain', 'DllGetVersion', 'DllRegisterServerEx'}
# Wine lists these as comments, but no Windows 10 exports them (not in src/syscall_table.inc, 19041-19045)
# Wine's specs keep these, but Windows 11 26100 exports none of them (tools/win_probe/oracle_surface_table.h / Win11 26100 binaries)
NOT_WIN10 = {('ntdll', 'NtGetPlugPlayEvent'), ('ntdll', 'ZwGetPlugPlayEvent'),
             ('fusion', 'InstallCustomAssembly'),   # not in Windows 11 26100's .NET 4.8.1 fusion.dll
             ('gdi32', 'UpdateICMRegKey'), ('kernel32', 'ConsoleSubst'), ('ole32', 'CoGetState'),
             ('kernel32', 'CreateSocketHandle'), ('kernel32', 'GetHandleContext'), ('kernel32', 'SetHandleContext'),
             ('wininet', 'InternetDebugGetLocalTime'), ('wininet', 'InternetOpenServerPushParse'),
             ('wininet', 'InternetServerPushParse'),
             ('mscoree', 'RunDll@ShimW'),            # Wine spec typo for RunDll32ShimW (which Titania exports)
             ('msvcrt', '__lc_collate'),             # Win9x/VC4 ghost absent on Win11 26100 (exports __lc_collate_cp)
             ('imagehlp', 'MarkImageAsRunFromSwap')  # NT4/Win2k ghost absent on Win11 26100 (all 29 Win11 exports present)
             } | {('dnsapi', 'DnsServiceNotification%s_%s' % (op, cs))
             for op in ('Register', 'Deregister') for cs in ('A', 'UTF8', 'W')} | {('ddraw', n) for n in (
             'DDHAL32_VidMemAlloc', 'DDHAL32_VidMemFree', 'GetNextMipMap', 'HeapVidMemAllocAligned',
             'InternalLock', 'InternalUnlock', 'LateAllocateSurfaceMem', 'VidMemAlloc', 'VidMemAmountFree',
             'VidMemFini', 'VidMemFree', 'VidMemInit', 'VidMemLargestFree')} | {
             # Wine spec typos / Win9x-Vista ghosts absent from Win11 26100 (real winspool.drv exports *Devmode lowercase 'm')
             ('winspool.drv', 'ConvertAnsiDevModeToUnicodeDevMode'),
             ('winspool.drv', 'ConvertUnicodeDevModeToAnsiDevMode'),
             ('d3d10', 'RevertToOldImplementation'), ('d3d10_1', 'RevertToOldImplementation'),
             # Wave 1433 Win11 10.0.26100 x64 oracle-verified absent named exports
             ('msftedit', 'RichComboBoxWndProc'), ('msftedit', 'RichListBoxWndProc'),
             ('comctl32', 'Cctl1632_ThunkData32'), ('comctl32_v6', 'Cctl1632_ThunkData32'),
             ('ole32', 'CoGetTIDFromIPID'), ('ole32', 'I_RemoteMain'),
             ('glu32', 'gluCheckExtension')} | {('oleaut32', 'User%s_%s' % (t, op))
             for t in ('HWND', 'BSTR', 'VARIANT', 'EXCEPINFO', 'MSG')
             for op in ('from_local', 'to_local', 'free_inst', 'free_local')} | {('shell32', n) for n in (
             # Absent on Win11 10.0.26100 x64 (legacy Win9x/NT4/Briefcase/16-bit thunks)
             'SheRemoveQuotesA', 'SheRemoveQuotesW', 'SheShortenPathA', 'SheShortenPathW',
             'Desktop_UpdateBriefcaseOnEvent', 'SHGetFileIcon', 'Link_ReadExtraDataSection',
             'Link_RemoveExtraDataSection', 'ReceiveAddToRecentDocs', 'FOOBAR1217',
             'ExtractIconResInfoA', 'ExtractIconResInfoW', 'FindExeDlgProc',
             'FixupOptionalComponents', 'OCInstall', 'SHGetFreeDiskSpace', 'SheConvertPathW',
             'SheFullPathA', 'SheFullPathW', 'SheGetDirExW', 'SheGetPathOffsetW',
             'Shl1632_ThunkData32', 'Shl3216_ThunkData32',
             # Win11 10.0.26100 ordinal-only (-noname) exports where Wine's stub lines omitted -noname
             # (all 23 are implemented by ordinal in src/ordinals_win26100.cpp)
             'LogoffWindowsDialog', 'DragQueryInfo', 'SHIsBadInterfacePtr', 'SHFindComputer',
             'SHNetConnectionDialog', 'DAD_SetDragImageFromListView', 'SHHandleDiskFull',
             'ILGetPseudoNameW', 'SHGlobalDefect', 'SHLocalAlloc', 'SHLocalFree', 'SHLocalReAlloc',
             'AddCommasW', 'ShortSizeFormatW', 'Link_AddExtraDataSection', 'Int64ToString',
             'LargeIntegerToString', 'Printers_GetPidl', 'Printers_AddPrinterPropPages',
             'RealDriveTypeFlags', 'SHChangeNotifyReceive', 'SHChangeRegistrationReceive',
             'SHWaitOp_Operate')} | {('query', n) for n in (
             # Wave 1211 Win11 10.0.26100 oracle-verified removed in Win8+ (tests/wave_1211_w22_s103_snmp_net.c)
             'CIBuildQueryNode', 'CIBuildQueryTree', 'CITextToSelectTree', 'CITextToSelectTreeEx',
             'CITextToFullTree', 'CITextToFullTreeEx')} | {
             # Absent on Win11 10.0.26100 (tools/win_probe/oracle_surface_table.h: 26 exports in nddeapi.dll)
             ('nddeapi', 'NDdeSpecialCommandA'), ('nddeapi', 'NDdeSpecialCommandW'),
             # Absent on Win11 10.0.26100 mprapi.dll (pinned by wave_1199_p3_stubs_snmp_net & wave_1211_w22_s103_snmp_net)
             ('mprapi', 'RasAdminGetErrorString')}
# Windows 11 26100 itself returns a constant / ignores these functions' arguments (clr.dll 4.8.1, oracle matrix / pass 28 / Wave 814):
# a body that does the same is the implementation, not a stub; the tests pin the answer.
WIN_CONST = {('fusion', n) for n in ('CreateHistoryReader', 'GetHistoryFileDirectory', 'LookupHistoryAssembly',
                                     'InstallCustomModule')} | {
             ('gdi32', 'UpdateICMRegKeyA'), ('gdi32', 'UpdateICMRegKeyW'), ('dwmapi', 'DwmEnableComposition'),
             ('imm32', 'ImmReleaseContext'), ('combase', 'CLIPFORMAT_UserFree'), ('ole32', 'CLIPFORMAT_UserFree'),
             ('ole32', 'CoInitialize'), ('ole32', 'CoSetState'), ('wmvcore', 'WMCreateBackupRestorer'),
             ('wmvcore', 'WMCreateBackupRestorerPrivate'), ('ddraw', 'DirectDrawEnumerateExW'),
             # Win11 26100 ntdll read-only RTL_MEMORY_STREAM IStream methods unconditionally return E_NOTIMPL
             ('ntdll', 'RtlSetMemoryStreamSize'), ('ntdll', 'RtlCommitMemoryStream'),
             ('ntdll', 'RtlRevertMemoryStream'), ('ntdll', 'RtlLockMemoryStreamRegion'),
             ('ntdll', 'RtlUnlockMemoryStreamRegion'),
             # Win11 26100 oracle-pinned constant returns (waves 872, 1037, 1158, 1159, 1178, 1179; p2_inst_440, p4_other_460)
             ('sfc', 'SfcGetNextProtectedFile'), ('sfc_os', 'SfcGetNextProtectedFile'),
             ('sfc', 'SfpVerifyFile'), ('sfc_os', 'SfpVerifyFile'),
             ('dbghelp', 'dbghelp'),
             ('rpcrt4', 'RpcMgmtSetServerStackSize'), ('rpcrt4', 'I_RpcSystemFunction001'),
             ('rpcrt4', 'I_RpcNsBindingSetEntryName'), ('rpcrt4', 'I_RpcNsBindingSetEntryNameA'),
             ('rpcrt4', 'I_RpcNsBindingSetEntryNameW'),
             ('bluetoothapis', 'BthpFindPnpInfo'), ('bthprops.cpl', 'BthpFindPnpInfo'),
             ('bluetoothapis', 'BthpGATTCloseSession'),
             # Wave 1433 Win11 10.0.26100 oracle-verified constant-return behaviors
             ('schannel', 'SslGetMaximumKeySize'),
             ('sspicli', 'SspiGetComputerNameForSPN'),
             ('msv1_0', 'MsvSamLogoff'),
             ('spoolss', 'PrinterMessageBoxW'), ('winspool.drv', 'PrinterMessageBoxW'),
             ('wininet', 'InternetQueryFortezzaStatus'),
             ('wininet', 'ParseX509EncodedCertificateForListBoxEntry'),
             ('kernel32', 'VerifyConsoleIoHandle'),
             ('dwmapi', 'DwmGetGraphicsStreamTransformHint'),
             ('twinapi.appcore', 'PsmIsProcessInApplication'),
             ('twinapi.appcore', 'ValidateSystemShutdown'),
             ('urlmon', 'CoInternetGetProtocolFlags'),
             ('faultrep', 'CreateMinidumpA'), ('faultrep', 'CreateMinidumpW'),
             ('msctf', 'TF_InitSystem')} | {('netapi32', n) for n in (
             'I_NetDatabaseRedo', 'I_NetLogonUasLogoff', 'I_NetServerAuthenticate',
             'I_NetServerPasswordSet', 'I_NetServerReqChallenge', 'RxNetAccessDel',
             'RxNetUserPasswordSet')} | {('nddeapi', n) for n in (
             'NDdeGetErrorStringA', 'NDdeGetErrorStringW', 'NDdeShareAddA', 'NDdeShareAddW',
             'NDdeShareDelA', 'NDdeShareDelW', 'NDdeShareEnumA', 'NDdeShareEnumW',
             'NDdeShareGetInfoA', 'NDdeShareGetInfoW', 'NDdeShareSetInfoA', 'NDdeShareSetInfoW',
             'NDdeGetShareSecurityA', 'NDdeGetShareSecurityW', 'NDdeSetShareSecurityA', 'NDdeSetShareSecurityW',
             'NDdeSetTrustedShareA', 'NDdeSetTrustedShareW', 'NDdeGetTrustedShareA', 'NDdeGetTrustedShareW',
             'NDdeTrustedShareEnumA', 'NDdeTrustedShareEnumW',
             # Wave 1212 / p4_other_460 Win11 10.0.26100 oracle-verified NetDDE removed in Vista (always FALSE)
             'NDdeIsValidShareNameA', 'NDdeIsValidShareNameW',
             'NDdeIsValidAppTopicListA', 'NDdeIsValidAppTopicListW')} | {('query', n) for n in (
             # Wave 1211 Win11 10.0.26100 oracle-verified E_NOTIMPL stubs (tests/wave_1211_w22_s103_snmp_net.c)
             'CIState', 'LocateCatalogs', 'LocateCatalogsA', 'LocateCatalogsW')}
spec_re = re.compile(r'^\s*(?:\d+|@)\s+(stdcall|cdecl|varargs|thiscall|extern|stub|fastcall|pascal)\s+((?:-\S+\s+)*)([\w$@?.]+)')


def arch_ok(flags):
    m = re.search(r'-arch=(\S+)', flags)
    if not m:
        return True
    a = m.group(1)
    if a.startswith('!'):
        return not re.search(r'x86_64|win64', a)
    return bool(re.search(r'x86_64|win64', a))


def windows_exports(d):
    spec = os.path.join(WINE, d, d.split('.')[0] + '.spec')
    if not os.path.exists(spec):
        c = glob.glob(os.path.join(WINE, d, '*.spec'))
        if not c:
            return None
        spec = c[0]
    names = set()
    for line in open(spec, errors='replace'):
        # Wine lists Windows exports it does not even stub as comments ("# @ stub Name"): they count too
        line = re.sub(r'^#\s*(?=(?:\d+|@)\s+(?:stdcall|cdecl|varargs|thiscall|extern|stub|fastcall|pascal)\s)', '', line)
        m = spec_re.match(line)
        if not m:
            continue
        kind, flags, name = m.groups()
        if '-noname' in flags or not arch_ok(flags) or name in PLUMBING or (d, name) in NOT_WIN10:
            continue
        if name == '@' or re.match(r'(__)?wine', name, re.I) or name.startswith('#'):
            continue
        names.add(name)
    return names


def windows_classes(d):
    """(kind, key, label): COM coclasses by uuid, WinRT runtime classes by full name, from register idl files."""
    out = []
    INC = os.path.join(os.path.dirname(os.path.normpath(WINE)), 'include')
    seen = set()
    texts = []
    for idl in glob.glob(os.path.join(WINE, d, '*.idl')):
        t = open(idl, errors='replace').read()
        if 'makedep register' not in t and 'makedep regtypelib' not in t:
            continue
        texts.append(t)
        if 'makedep regtypelib' in t:
            for inc in re.findall(r'#include\s+"([\w.]+\.idl)"', t):
                p = os.path.join(INC, inc)
                if os.path.exists(p):
                    texts.append(open(p, errors='replace').read())
    for t in texts:
        t = re.sub(r'/\*.*?\*/|//[^\n]*', '', t, flags=re.S)
        for m in re.finditer(r'\[([^\[\]]*?)\]\s*coclass\s+(\w+)', t, re.S):
            u = re.search(r'uuid\(\s*([0-9a-fA-F-]{36})\s*\)', m.group(1))
            if u and not re.search(r'PSFactory|Proxy|Wine', m.group(2), re.I) and u.group(1).lower() not in seen:
                seen.add(u.group(1).lower())
                out.append(('com', u.group(1).lower(), m.group(2)))
        ns = []   # namespace stack via brace depth
        depth = 0
        stack = []
        for tok in re.finditer(r'namespace\s+([\w.]+)\s*\{|runtimeclass\s+(\w+)\s*;|\{|\}', t):
            if tok.group(1):
                stack.append((tok.group(1), depth)); depth += 1
            elif tok.group(2):
                if stack and 'wine' not in tok.group(2).lower():
                    out.append(('winrt', '.'.join(s for s, _ in stack) + '.' + tok.group(2), tok.group(2)))
            elif tok.group(0) == '{':
                depth += 1
            else:
                depth -= 1
                while stack and stack[-1][1] >= depth:
                    stack.pop()
    return out

# ---------------------------------------------------------------- Titania side
files = sorted(glob.glob(os.path.join(SRC, '*.cpp')) + glob.glob(os.path.join(SRC, '*.inc')) + glob.glob(os.path.join(SRC, '*.h')))
text = {f: open(f, encoding='utf-8', errors='replace').read() for f in files}
alltext = '\n'.join(text.values())

# builtin groups (mirror of loader_builtin.cpp (loader.cpp before the 206c split) builtin_group)
lt = text[os.path.join(SRC, 'loader_builtin.cpp') if os.path.join(SRC, 'loader_builtin.cpp') in text else os.path.join(SRC, 'loader.cpp')]
a = lt.index('builtins[] = {')
GROUP = dict(re.findall(r'\{ "([\w.\-]+)", "([\w\-]+)" \}', lt[a:lt.index('};', a)]))


def group_of(d):
    if d.startswith('api-ms-win-crt-') or d == 'ucrtbase' or d.startswith('msvcrt') or d in ('msvcr70', 'msvcr71'):
        return 'msvcrt'
    if d.startswith('xinput'):
        return 'user32'
    if d in ('d3dcompiler_47', 'd3dcompiler_46'):
        return 'd3dcompiler'
    if d in ('dinput8', 'dinput'):
        return 'dinput8'
    if d in ('ddraw',):
        return 'ddraw'
    if d in ('xaudio2_8', 'xaudio2_9'):
        return 'user32'
    if d in ('mscoree', 'gameinput', 'taskschd'):
        return d
    return GROUP.get(d)


# export tables: dll -> {name: function token}
tables = collections.defaultdict(dict)
macros = {}
for f, s in text.items():
    for m in re.finditer(r'^#define\s+(\w+)\s+((?:[^\n]*\\\n)*[^\n]*)', s, re.M):
        macros[m.group(1)] = m.group(2).replace('\\\n', ' ')


def is_export_macro(val):
    return 'TT_X' in val or 'WS_X' in val or bool(re.search(r'\{\s*"[^"]+"\s*,', val))


def expand(body, depth=0):
    if depth > 4:
        return body
    return re.sub(r'\b([A-Z][A-Z0-9_]{3,})\b', lambda m: expand(macros[m.group(1)], depth + 1) if m.group(1) in macros and is_export_macro(macros[m.group(1)]) else m.group(0), body)


def iter_tt_exports(s):
    for m in re.finditer(r'TT_EXPORTS\(\s*"([^"]+)"\s*,\s*\w+\s*,', s):
        i, depth = m.end(), 1
        while i < len(s) and depth > 0:
            c = s[i]
            if c == '"':
                i += 1
                while i < len(s) and s[i] != '"':
                    i += 2 if s[i] == '\\' else 1
            elif c == '/' and i + 1 < len(s) and s[i + 1] == '/':
                nl = s.find('\n', i + 2)
                i = len(s) if nl < 0 else nl
            elif c == '/' and i + 1 < len(s) and s[i + 1] == '*':
                end = s.find('*/', i + 2)
                i = len(s) if end < 0 else end + 1
            elif c == '(':
                depth += 1
            elif c == ')':
                depth -= 1
                if depth == 0:
                    yield m.group(1), s[m.end():i]
                    break
            i += 1


def expand_fn_macros(s, body):
    """expand this file's one-parameter export macros (TT_NTZW(name) -> TT_X(Nt##name), { "Zw" #name, ... })"""
    defs = [(n, p, v.replace('\\\n', ' ')) for n, p, v in
            re.findall(r'^#\s*define\s+(\w+)\((\w+)\)[ \t]+((?:[^\n]*\\\n)*[^\n]*)', s, re.M)]
    for name, par, val in defs:   # X-macro lists first: LIST(EXP) with #define LIST(X) X(a) X(b) -> EXP(a) EXP(b)
        if re.search(r'\b%s\(' % par, val):
            body = re.sub(r'\b%s\(\s*(\w+)\s*\)' % name, lambda m, par=par, val=val: re.sub(r'\b%s\(' % par, m.group(1) + '(', val), body)
    for name, par, val in defs:
        if not is_export_macro(val) and not re.search(r'\{\s*(?:"[^"]*"\s*)?#', val):   # { "Etw" #n, ... }, { #n, ... }
            continue
        def one(m, par=par, val=val):
            a = m.group(1)
            v = re.sub(r'"\s*#\s*%s\b' % par, a + '"', val)          # "Zw" #name -> "ZwX"
            v = re.sub(r'#\s*%s\b' % par, '"' + a + '"', v.replace('##', '\x00'))
            return re.sub(r'\x00?\b%s\b\x00?' % par, a, v).replace('\x00', '')
        body = re.sub(r'\b%s\(\s*(\w+)\s*\)' % name, one, body)
    return body


for f, s in text.items():
    for dll, body in iter_tt_exports(s):
        body = expand_fn_macros(s, body)
        for x in re.finditer(r'(?:TT|WS)_X(?:NT)?\((\w+)\)|\{\s*"([^"]+)"\s*,\s*(?:\([^)]*\)\s*)?&?\s*\(?\s*(\w+)', expand(body)):
            if x.group(1):
                tables[dll].setdefault(x.group(1), x.group(1) if x.group(0).startswith('WS_') else 'tt_' + x.group(1))   # WS_X: webservices, plain names
            else:
                tables[dll].setdefault(x.group(2), x.group(3))
        for tp, k32 in re.findall(r'\bTP_ALIAS\((\w+),\s*(\w+)\)', body):   # threadpool.cpp: ntdll!Tp* = the kernel32 function
            tables[dll].setdefault(tp, 'tt_' + k32)

for n in re.findall(r'^ICU_FN\((\w+)\)', text[os.path.join(SRC, 'icu_exports.inc')], re.M):
    for d in ('icu', 'icuuc', 'icuin'):
        tables[d][n] = 'ICU_HOST'   # thunk into the host's ICU: a real implementation

# function bodies by name
fn_head = re.compile(r'\b(tt_\w+|\w+)\s*\(([^()]*(?:\([^()]*\)[^()]*)*)\)\s*(?:const\s*)?(?:noexcept\s*)?\{')
bodies = {}
for f, s in text.items():
    for m in fn_head.finditer(s):
        name = m.group(1)
        if name in ('if', 'for', 'while', 'switch', 'return', 'sizeof'):
            continue
        i, depth, j = m.end(), 1, m.end()
        while depth and j < len(s):
            c = s[j]
            depth += (c == '{') - (c == '}')
            j += 1
        bodies.setdefault(name, (m.group(2), s[i:j - 1], f, s.count('\n', 0, m.start()) + 1))

NOTIMPL = re.compile(r'\b(E_NOTIMPL|STATUS_NOT_IMPLEMENTED|ST_NOT_IMPLEMENTED|ERROR_CALL_NOT_IMPLEMENTED|0xC0000002|0x80004001)_?\b')
STUBNAME = re.compile(r'stub|unimpl|not_?impl|noop|_nop\b|ret(urn)?_?(0|zero|false|true|null|s_ok|one)\b', re.I)
LOGGING = re.compile(r'^(TT_FIXME|TT_TRACE|TT_WARN|tt_fixme|tt_log|tt_trace|FIXME|TRACE)\b')
_memo = {}


def is_stub(fn, depth=0):
    if fn == 'ICU_HOST':
        return False
    if fn in _memo:
        return _memo[fn]
    if STUBNAME.search(fn):
        _memo[fn] = True
        return True
    b = bodies.get(fn)
    if not b:
        _memo[fn] = None   # unknown: counted as implemented, reported
        return None
    params, body, _, _ = b
    params = params.strip()
    code = re.sub(r'/\*.*?\*/|//[^\n]*', '', body, flags=re.S)
    code = re.sub(r'"(?:\\.|[^"\\])*"', '""', code).strip()
    stmts = [x.strip() for x in re.split(r';|\{|\}', code) if x.strip()]
    res = False
    if len(stmts) <= 4 and NOTIMPL.search(code) and not re.search(r'\b(if|switch|for|while)\b.*\b(return\s+(S_OK|TRUE|STATUS_SUCCESS))', code):
        # only a not-implemented answer (maybe after zeroing an out pointer / logging)
        if all(LOGGING.match(st) or st.startswith('return') or st.startswith('(void)') or re.match(r'(tt_set_last_error|SetLastError)\(', st)
               or re.fullmatch(r'if \(\w+\) \*\w+ = (NULL|nullptr|0)', st) for st in stmts):
            res = True
    if not res and params not in ('', 'void') and len(stmts) <= 8:
        pnames = set(re.findall(r'(\w+)\s*(?:\[[^\]]*\])?\s*(?:,|$)', params))
        ok = True
        for st in stmts:
            if re.fullmatch(r'\(void\)\s*\w+', st) or re.match(r'(tt_set_last_error|SetLastError)\(', st) or LOGGING.match(st) \
               or st.startswith('return') or re.fullmatch(r'if \(\w+\) \*\w+ = (NULL|nullptr|0|FALSE)', st):
                continue
            ok = False
            break
        if ok:
            uses = set()
            for st in stmts:
                if not st.startswith('(void)') and not st.startswith('if (') and not LOGGING.match(st):
                    uses |= set(re.findall(r'\w+', st)) & pnames
            if not uses:
                res = True
    if not res and depth < 2 and len(stmts) == 1:
        # a thin wrapper: return tt_Other(...) where tt_Other is a stub
        m = re.match(r'return\s+(tt_\w+)\s*\(', stmts[0])
        if m and m.group(1) != fn and is_stub(m.group(1), depth + 1):
            res = True
    _memo[fn] = res
    return res


def lookup(d, name):
    """function token GetProcAddress(d, name) would reach, mirroring builtin_lookup_uncached, else None"""
    g = group_of(d)
    own = 'ucrtbase' if d.startswith('api-ms-win-crt-') else d
    for dll in (own, g):
        if dll and name in tables.get(dll, {}):
            return tables[dll][name]
    if g:
        for dll, t in tables.items():
            if (dll == g or group_of(dll) == g) and name in t:
                return t[name]
    if d == 'kernelbase':
        for dll in ('shlwapi', 'psapi', 'version', 'wmi'):
            r = tables.get(dll, {}).get(name)
            if r: return r
        if name.startswith(('Char', 'IsChar')) or name in ('LoadStringA', 'LoadStringW'):
            r = tables.get('user32', {}).get(name)
            if r: return r
        if name in ('CommandLineToArgvW', 'SHCoCreateInstance'):
            r = tables.get('shell32', {}).get(name)
            if r: return r
        if name in ('DsCrackNamesW', 'DsFreeDomainControllerInfoW', 'DsFreeNameResultW',
                    'DsFreePasswordCredentials', 'DsGetDomainControllerInfoW',
                    'DsMakePasswordCredentialsW', 'DsUnBindW'):
            r = tables.get('ntdsapi', {}).get(name)
            if r: return r
        if name in ('InternetTimeFromSystemTimeA', 'InternetTimeFromSystemTimeW',
                    'InternetTimeToSystemTimeA', 'InternetTimeToSystemTimeW'):
            r = tables.get('wininet', {}).get(name)
            if r: return r
        if name in ('__wgetmainargs', '_amsg_exit', '_c_exit', '_cexit', '_exit',
                    '_initterm', '_initterm_e', '_invalid_parameter', '_onexit',
                    '_purecall', '_time64', 'atexit', 'exit', 'time', 'wprintf'):
            r = tables.get('msvcrt', {}).get(name)
            if r: return r
    if d == 'comctl32_v6':   # Wine's side-by-side build; Titania's comctl32 is the v6 one (actctx.cpp)
        return lookup('comctl32', name)
    if d == 'gdi32' and (name.startswith('Script') or name == 'LpkPresent'):
        return lookup('usp10', name)
    if d == 'ncrypt' and name.startswith('BCrypt'):
        return lookup('bcrypt', name)
    if d == 'ntdll' and re.match(r'Zw[A-Z]', name) and name[2:] not in ('CurrentTeb', 'GetTickCount'):
        r = lookup('ntdll', 'Nt' + name[2:])   # tt_loader::ntdll_has_zw_alias: every Nt system call answers as Zw too
        if r: return r
    if d == 'ntdll' and (name[0] == '_' or name[0].islower()):
        r = lookup('msvcrt', name)
        if r: return r
    if d == 'combase':
        r = lookup('kernel32', name)
        if r: return r
    if name.startswith('_o_') and d == 'ucrtbase':
        return lookup(d, name[3:])
    return None


def guid_present(u):
    p = u.split('-')
    d4 = p[3] + p[4]
    pieces = [p[0], p[1], p[2]] + [d4[i:i + 2] for i in range(0, 16, 2)]
    num = r'[\s,{}()]*'.join(r'0x0*' + x.lstrip('0') if x.lstrip('0') else r'0x0+' for x in pieces)
    le = [p[0][6:8], p[0][4:6], p[0][2:4], p[0][0:2], p[1][2:4], p[1][0:2], p[2][2:4], p[2][0:2]] + pieces[3:]
    raw = r'[\s,{}()]*'.join(r'0x0*' + x.lstrip('0') if x.lstrip('0') else r'0x0+' for x in le)
    return bool(re.search(num, alltext, re.I) or re.search(raw, alltext, re.I) or re.search(re.escape(u), alltext, re.I))


GENERATED = {'opengl32': re.compile(r'^gl[A-Z]'), 'vulkan-1': re.compile(r'^vk[A-Z]')}

rows, unknown_bodies = [], collections.Counter()
full, full_cls, stub_loc = {}, {}, {}
for d in sorted(os.listdir(WINE)):
    if SKIP_DLL.match(d) or not os.path.isdir(os.path.join(WINE, d)):
        continue
    ex = windows_exports(d)
    if ex is None:
        continue
    cls = windows_classes(d)
    dn = d[:-4] if d.endswith('.dll') else d
    src = 'dxvk' if EXTERNAL.match(dn) else 'native' if NATIVE.match(dn) else 'wine-pe' if dn in ('gdiplus', 'mlang', 'rtworkq') else 'titania'
    real = stub = missing = 0
    miss_names, stub_names = [], []
    for n in sorted(ex):
        if src != 'titania':
            continue
        if dn in GENERATED and GENERATED[dn].match(n):
            real += 1
            continue
        fn = lookup(dn, n)
        if fn is None:
            missing += 1; miss_names.append(n)
        elif (dn, n) not in WIN_CONST and is_stub(fn):
            stub += 1; stub_names.append(n)
            b = bodies.get(fn)
            stub_loc[(dn, n)] = (os.path.relpath(b[2], TREE), b[3]) if b else None
        else:
            real += 1
            if is_stub(fn) is None:
                unknown_bodies[dn] += 1
    creal = cmiss = 0
    cmiss_names = []
    if src == 'titania':
        for kind, key, label in cls:
            ok = guid_present(key) if kind == 'com' else (key in alltext)
            if ok: creal += 1
            else: cmiss += 1; cmiss_names.append(label); full_cls.setdefault(dn, []).append((kind, key, label))
    full[dn] = {'source': src, 'missing': miss_names, 'stub': stub_names}
    rows.append((dn, src, len(ex), real, stub, missing, len(cls), creal, cmiss,
                 ' '.join(stub_names[:40]), ' '.join(miss_names[:60]), ' '.join(cmiss_names[:30])))

with open(OUT, 'w') as o:
    o.write('dll\tsource\twin_exports\treal\tstub\tmissing\twin_classes\tclasses_real\tclasses_missing\tstub_names\tmissing_names\tmissing_classes\n')
    for r in rows:
        o.write('\t'.join(str(x) for x in r) + '\n')

# COM methods inside Titania's own objects
meth = re.compile(r'\b(?:HRESULT|ULONG|BOOL|void|UINT32|UINT|float|D2D1_\w+|DWORD)\s+(?:WINAPI|STDMETHODCALLTYPE)\s+(\w+)\s*\(([^()]*)\)\s*(?:const\s*)?override\s*\{')
mt = mn = 0
for f, s in text.items():
    for m in meth.finditer(s):
        i, depth, j = m.end(), 1, m.end()
        while depth and j < len(s):
            depth += (s[j] == '{') - (s[j] == '}'); j += 1
        body = re.sub(r'"(?:\\.|[^"\\])*"', '""', s[i:j - 1])
        mt += 1
        st = [x for x in re.split(r';', body) if x.strip()]
        if NOTIMPL.search(body) and len(st) <= 3:
            mn += 1
print('COM methods (override): %d, only E_NOTIMPL: %d' % (mt, mn), file=sys.stderr)
print('unknown bodies (counted real):', sum(unknown_bodies.values()), unknown_bodies.most_common(8), file=sys.stderr)

# Windows system calls (x86-64 numbers Titania dispatches)
sc = re.findall(r'TT_SYSCALL(?:_NOSTUB)?\(0x[0-9A-Fa-f]+,\s*(\w+)', text[os.path.join(SRC, 'syscall_table.inc')])
sr = ss = sm = 0
sc_missing = []
for n in sc:
    fn = lookup('ntdll', n)
    if fn is None: sm += 1; sc_missing.append(n)
    elif is_stub(fn): ss += 1; sc_missing.append(n)
    else: sr += 1
with open(OUT + '.syscalls', 'w') as o:
    o.write('%d\t%d\t%d\t%d\n%s\n' % (len(sc), sr, ss, sm, ' '.join(sc_missing)))
with open(OUT + '.com', 'w') as o:
    o.write('%d\t%d\n' % (mt, mn))

import json
# the export table file of each DLL (where a new function goes)
table_file = {}
for f, s_ in text.items():
    for m in re.finditer(r'TT_EXPORTS\(\s*"([^"]+)"', s_):
        table_file.setdefault(m.group(1), os.path.relpath(f, TREE))
json.dump({'dlls': full, 'classes': full_cls, 'stub_loc': {a + '!' + b: v for (a, b), v in stub_loc.items()},
           'table_file': table_file, 'group': {d: group_of(d) for d in full},
           'syscalls_missing': sc_missing}, open(OUT + '.json', 'w'))
