#!/usr/bin/env python3
"""Generate tools/win_probe/oracle_matrix_table.h for Layer 1 (matrix_oracle).

Parses Titania's TT_EXPORTS blocks across src/*.cpp, matches each (dll, name)
against Wine's dlls/<dll>/<dll>.spec per architecture (x86_64 and i386),
applies a fail-closed ABI and side-effect filter, classifies return kinds via
gen/gen_stub_returns.py, and emits a compact deterministic C header.
"""
import argparse
import fnmatch
import glob
import os
import re
import sys

DEFAULT_TITANIA = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
DEFAULT_WINE = '/home/timon/Projects/titania-deps/wine-upstream/src'
DEFAULT_OUT = 'tools/win_probe/oracle_matrix_table.h'

ARG_CODES = {
    'word': 0,
    's_word': 0,
    'long': 0,
    'ptr': 1,
    'str': 2,
    'wstr': 3,
    'int64': 4,
}
ARG_X86_SLOTS = {
    'word': 1,
    's_word': 1,
    'long': 1,
    'ptr': 1,
    'str': 1,
    'wstr': 1,
    'int64': 2,
}
MAX_ARGS = 18
MAX_X86_SLOTS = 18

SPEC_LINE_RE = re.compile(
    r'^\s*(?:\d+|@)\s+(\w+)\s+((?:-\S+\s+)*)([\w$@?]+)\s*(?:\(([^)]*)\))?(.*)$'
)
COMMENT_RE = re.compile(r'/\*.*?\*/|//[^\n]*', re.S)
REJECT_FLAG_TOKENS = {'-fastcall', '-i386', '-private', '-noname', '-register', '-ret16'}
EXTRA_DECOR_RE = re.compile(r'\b(?:FORCEINLINE|\w+_LINKAGE|APICONTRACT|WINIMPM|_ACRTIMP)\b')

R_EXACT = 0
R_BOOL = 1
R_HANDLE_PTR = 2
R_VOID = 3
R_SCALAR = 4
R_RET64 = 5

MAT_CDECL = 0x01
MAT_X64 = 0x10
MAT_X86 = 0x20

DENIED_DLLS = {
    # CRT
    'msvcrt', 'ucrtbase', 'crtdll', 'msvcirt',
    'msvcr70', 'msvcr71', 'msvcrt20', 'msvcrt40',
    'msvcr80', 'msvcr90', 'msvcr100', 'msvcr110', 'msvcr120',
    'msvcr120_clr0400', 'vcruntime140', 'vcruntime140_1',
    # GPU ICDs
    'vulkan-1', 'winevulkan', 'opengl32', 'glu32', 'opencl',
    # ICU
    'icu', 'icuuc', 'icuin',
}
DENIED_DLL_EXTS = ('.cpl', '.drv', '.acm')
KEEP_DLL_EXTS = ('.ax', '.ocx')

DENIED_NAME_PATTERNS = (
    # Process/thread/system kill, context jump & debug traps
    'Exit*', 'Terminate*', 'Fatal*', 'Abort*', 'Raise*', 'BugCheck*',
    'FastFail*', 'RoFailFastWithErrorContext*', 'DebugBreak*', 'DbgBreakPoint*',
    'DbgUserBreakPoint*', 'Shutdown*', 'Reboot*', 'ExitWindows*',
    'LockWorkStation', 'SetSuspendState', 'SetSystemPowerState', 'PowerOff*',
    'Logoff*', 'InitiateSystem*', 'InitiateShutdown*',
    'NtTerminate*', 'ZwTerminate*', 'RtlExitUser*', 'NtRaise*', 'ZwRaise*',
    'RtlRaise*', 'NtShutdown*', 'ZwShutdown*', 'CorExitProcess',
    'KiRaiseUserExceptionDispatcher', 'KiUser*', 'LdrShutdown*',
    'RtlDestroyProcessParameters', 'RtlRestoreContext', 'NtContinue*',
    'ZwContinue*', 'NtCallbackReturn', 'ZwCallbackReturn',
    'SwitchToFiber', 'DeleteFiber',
    'CreateThread', 'NtCreateThread*', 'ZwCreateThread*', 'SHCreateThread*',
    'SuspendThread', 'NtSuspend*', 'ZwSuspend*', 'RtlWow64SuspendThread',
    'SetThreadContext', 'Wow64SetThreadContext', 'RtlWow64SetThreadContext',
    'NtSetContextThread', 'ZwSetContextThread',
    'WTSShutdownSystem', 'WTSTerminateProcess', 'WTSWaitSystemEvent',
    'WTSLogoffSession', 'WTSDisconnectSession', 'WTSSendMessage*',
    # Console, Ctrl-C, ErrorMode, SEH/VEH, VM protect & internal locks
    'GenerateConsoleCtrlEvent', 'CtrlRoutine', 'VirtualProtect*', 'NtProtectVirtualMemory',
    'ZwProtectVirtualMemory', 'SetErrorMode', 'SetUnhandledExceptionFilter',
    'RtlSetUnhandledExceptionFilter', 'AddVectored*', 'RemoveVectored*',
    'RtlUnwind*', 'SetConsole*', 'AllocConsole', 'FreeConsole', 'AttachConsole',
    'ReadConsole*', 'LdrLockLoaderLock', 'RtlAcquirePebLock',
    'RtlEnterCriticalSection',
    # Custom-ABI stack/register helpers
    '__chkstk', '_chkstk', '_alloca_probe*', '_alldvrm', '_aulldvrm',
    '_allshl', '_allshr', '_aullshr', '_alldiv', '_allmul', '_allrem',
    '_aulldiv', '_aullrem',
    # Session/power/system-state/display/clipboard/driver/installer mutators
    'NtInitiatePowerAction', 'ZwInitiatePowerAction', 'NtPowerInformation',
    'ZwPowerInformation', 'NtSetSystemTime', 'ZwSetSystemTime',
    'NtSetSystemInformation', 'ZwSetSystemInformation', 'NtLoadDriver',
    'ZwLoadDriver', 'NtUnloadDriver', 'ZwUnloadDriver', 'NtCreateUserProcess',
    'ZwCreateUserProcess', 'NtWriteVirtualMemory', 'ZwWriteVirtualMemory',
    'CallNtPowerInformation', 'SetActivePwrScheme', 'DeletePwrScheme',
    'Write*Pwr*', 'PowerSetActiveScheme', 'PowerWrite*',
    'SetSystemTime*', 'SetLocalTime', 'SetTimeZoneInformation',
    'SetComputerName*', 'SwapMouseButton', 'ClipCursor', 'SetDisplayConfig',
    'SwitchDesktop', 'SetThreadDesktop', 'SetProcessWindowStation',
    'EmptyClipboard', 'BroadcastSystemMessage*', 'SHEmptyRecycleBin*',
    'SHFormatDrive', 'RestartDialog', 'Win32DeleteFile', 'WOWShellExecute',
    'SHRegDeleteKey*', 'SHDelete*', 'SHSetValue*', 'SHRegSetPath*',
    'SHSendMessageBroadcast*', 'DelNode*', 'LaunchINFSection*',
    'RunSetupCommand*', 'ExecuteCab*', 'DoInfInstall', 'RegInstall*',
    'RegisterOCX', 'RmShutdown', 'RmRestart', 'ReportFault', 'WerReportSubmit',
    'MiniDumpWriteDump', 'CredDelete*', 'CredWrite*', 'LsaDelete*', 'LsaSet*',
    'LsaRemove*', 'LsaAdd*', 'LsaStore*', 'LockServiceDatabase',
    'DriverPackage*', 'DiInstallDriver*', 'InstallNewDevice',
    'InstallPerfDll*', 'UnloadPerfCounterTextStrings*', 'MsiInstall*',
    'MsiConfigure*', 'MsiApply*', 'MsiReinstall*', 'SQLInstall*', 'SQLRemove*',
    'NetUserAdd', 'NetShareAdd', 'NetLocalGroup*', 'NetScheduleJobAdd',
    'NetUseAdd', 'NCryptDeleteKey', 'NCryptCreatePersistedKey',
    'BCryptRegisterProvider', 'BCryptUnregisterProvider',
    'WSCWriteProviderOrder',
    # Network / IP stack / Winsock catalog / WFP / RAS / ETW / volume system-wide mutators
    # (critical on elevated GitHub Actions runners where SetIpTTL(1) severs VM network!)
    'SetIp*', 'DeleteIp*', 'DeleteIP*', 'FlushIp*', 'CreateIp*', 'SetIf*', 'SetTcp*',
    'SetPerTcp*', 'IpRelease*', 'IpRenew*', 'AddIPAddress', 'EnableRouter', 'UnenableRouter',
    'DnsFlush*', 'FwpmFilterAdd*', 'FwpmSubLayerAdd*', 'WSCDeinstall*', 'WSCEnable*',
    'WSCInstall*', 'WSCUpdate*', 'WinHttpSetDefaultProxyConfiguration',
    'RasDelete*', 'RasHangUp*', 'RasRename*', 'RasSet*', 'WNetCancel*',
    'Net*Del*', 'NetGroupAdd*', 'NetrJobAdd', 'NetrJobDel',
    'ClearEventLog*', 'ControlTrace*', 'FlushTrace*', 'StopTrace*',
    'DefineDosDevice*', 'DeleteVolumeMountPoint*', 'SetVolume*', 'SetLocaleInfo*',
    'SetSystemFileCacheSize', 'SetSystemCursor', 'PowerSetRequest',
    'NtSetDefaultLocale', 'ZwSetDefaultLocale', 'NtSetDefaultUILanguage', 'ZwSetDefaultUILanguage',
    'NtSetTimerResolution', 'ZwSetTimerResolution', 'NtSetThreadExecutionState', 'ZwSetThreadExecutionState',
    'NtSetVolumeInformationFile', 'ZwSetVolumeInformationFile',
    'SetServiceBits', 'SetServiceObjectSecurity', 'SetServiceA', 'SetServiceW',
    # Modal UI / interactive input / display
    'MessageBox*', 'DialogBox*', 'TaskDialog*', 'ChooseColor*', 'ChooseFont*',
    'GetOpenFileName*', 'GetSaveFileName*', 'PageSetupDlg*', 'PrintDlg*',
    'SHBrowseForFolder*', 'ShellAbout*', 'CredUIPrompt*', 'PromptFor*',
    'ChangeDisplaySettings*', 'BlockInput', 'SendInput', 'mouse_event',
    'keybd_event', 'SystemParametersInfo*', 'SetWindowsHook*', 'WinHelp*',
    'HtmlHelp*', 'OleUI*', 'CryptUIDlg*', 'CryptUIWiz*',
    'SspiPromptForCredentials*', 'RasEntryDlg*', 'EditSecurity',
    'MsiMessageBox*', 'MsiPreviewDialog*', 'CommConfigDialog*',
    'drvCommConfigDialog*', 'WNetConnectionDialog*', 'WNetDisconnectDialog*',
    'acm*Choose*', 'ICCompressorChoose', 'ShowHTMLDialog', 'Show*UI',
    'SetupPromptReboot', 'SetupColorMatching*', 'AtlAxDialogBox*',
    'AtlWaitWithMessageLoop', 'FindText*', 'ReplaceText*', 'PickIconDlg',
    'SHOpenWithDialog', 'FileProtocolHandler*', 'OpenURL*',
    'TelnetProtocolHandler*', 'DoOrganizeFavDlg*',
    # Blocking waits / message pumps
    'Sleep*', 'WaitFor*', 'MsgWait*', 'SignalObjectAndWait',
    'NtDelayExecution', 'ZwDelayExecution', 'NtWaitFor*', 'ZwWaitFor*',
    'NtSignalAndWaitForSingleObject', 'ZwSignalAndWaitForSingleObject',
    'NtRemoveIoCompletion*', 'ZwRemoveIoCompletion*',
    'NtAlpcSendWaitReceivePort', 'ZwAlpcSendWaitReceivePort',
    'NtReplyWaitReceivePort*', 'ZwReplyWaitReceivePort*',
    'NtRequestWaitReplyPort', 'ZwRequestWaitReplyPort',
    'TpWaitFor*', 'DbgUiWaitStateChange',
    'GetMessage*', 'WaitMessage', 'RunOnce*',
    'RtlSleepConditionVariable*', 'RtlWaitOnAddress',
    'RtlpWaitForCriticalSection', 'CoWaitForMultipleHandles',
    'WSAWaitForMultipleEvents', 'NtUserMsgWaitForMultipleObjectsEx',
    'NtUserWaitMessage', 'NtUserWaitForInputIdle', 'WaitNamedPipe*',
    'WaitCommEvent', 'sqlite3_sleep', 'sqlite3_win32_sleep',
    # Filesystem / registry / service / process mutations
    'DeleteFile*', 'RemoveDirectory*', 'MoveFile*', 'ReplaceFile*',
    'CopyFile*', 'CreateHardLink*', 'CreateSymbolicLink*', 'SetFile*',
    'WriteFile*', 'FlushFileBuffers', 'RegDelete*', 'RegSet*', 'RegCreate*',
    'RegSave*', 'RegRestore*', 'RegLoad*', 'RegUnLoad*', 'RegReplace*',
    'NtDelete*', 'ZwDelete*', 'NtSetValueKey', 'ZwSetValueKey',
    'NtCreateKey', 'ZwCreateKey', 'NtCreateKeyTransacted',
    'ZwCreateKeyTransacted', 'NtLoadKey*', 'ZwLoadKey*', 'NtUnloadKey',
    'ZwUnloadKey', 'RtlpNtCreateKey', 'RtlpNtSetValueKey',
    'CreateProcess*', 'ShellExecute*', 'WinExec', 'LoadModule',
    'CreateRemoteThread*', 'WriteProcessMemory', 'StartService*',
    'ControlService*', 'DeleteService*', 'CreateService*',
    'ChangeServiceConfig*', 'SetServiceStatus', 'SHFileOperation*',
    # Memory/module/handle free on arbitrary pointers
    'FreeLibrary*', 'LdrUnloadDll', 'VirtualFree*', 'HeapFree', 'HeapDestroy',
    'LocalFree', 'GlobalFree', 'CoTaskMemFree', 'SysFreeString', 'RtlFreeHeap',
    'RtlFree*', 'RtlDestroyHeap', 'CredFree', 'FreeMibTable',
    'WTSFreeMemory*', 'WmiFreeBuffer', 'freeaddrinfo', 'FreeAddrInfo*',
    'FreeEnvironmentStrings*', 'CoFreeLibrary', 'PropSysFreeString',
    'MLFreeLibrary', 'SHFreeShared', 'MFHeapFree', 'DllFree*',
    'NetApiBufferFree', 'DsRoleFreeMemory', 'BCryptFreeBuffer',
    'NCryptFreeBuffer', 'NCryptFreeObject',
    'UnmapViewOfFile*', 'NtUnmapViewOfSection', 'ZwUnmapViewOfSection',
    'NtUnmapViewOfSectionEx', 'ZwUnmapViewOfSectionEx',
    'NtFreeVirtualMemory', 'ZwFreeVirtualMemory', 'CloseHandle', 'NtClose',
    'ZwClose',
    # Entrypoints, COM lifecycle & CRT unsafe
    'DllMain', 'DllRegisterServer', 'DllUnregisterServer', 'DllInstall',
    'ServiceMain', 'CPlApplet', '*RunDLL*', 'CoInitialize*', 'CoUninitialize',
    'OleInitialize*', 'OleUninitialize', 'RoInitialize*', 'RoUninitialize',
    'longjmp', 'setjmp', '_setjmp', '_longjmp', 'signal', 'system', 'popen',
    'atexit', '_exit',
    # Outbound network / audio / print side effects
    'PlaySound*', 'Beep', 'MessageBeep', 'InternetOpenUrl*', 'URLDownload*',
    'WinHttpSendRequest', 'WSAConnect*', 'connect', 'sendto', 'StartDoc*',
    'Print*',
)
DENIED_NAME_PATTERNS_LOWER = tuple(p.lower() for p in DENIED_NAME_PATTERNS)

FP_TYPES = {'float', 'double', 'long double', 'FLOAT', 'DOUBLE', 'REAL', 'DATE', 'D3DVALUE'}
# Struct-by-value returns (>8B or FP/SIMD aggregates) have ABI-divergent sret/XMM return conventions.
KNOWN_NON_SCALAR_RET_TYPES = {
    'GUID', 'CLSID', 'IID', 'UUID', 'VARIANT', 'DECIMAL', 'CY', 'CURRENCY',
    'LARGE_INTEGER', 'ULARGE_INTEGER', 'FILETIME', 'SYSTEMTIME', 'POINT',
    'POINTL', 'SIZE', 'SIZEL', 'RECT', 'RECTL', 'COORD', 'SMALL_RECT',
    'D2D1_SIZE_F', 'D2D1_SIZE_U', 'D2D1_POINT_2F', 'D2D1_POINT_2U',
    'D2D1_RECT_F', 'D2D1_COLOR_F', 'D2D1_MATRIX_3X2_F', 'D2D1_PIXEL_FORMAT',
    'D3DXVECTOR2', 'D3DXVECTOR3', 'D3DXVECTOR4', 'D3DXMATRIX', 'D3DXQUATERNION',
    'D3DXCOLOR', 'XMMATRIX', 'XMVECTOR', 'M128A', 'LUID', 'PROPVARIANT',
}

BOOL_TYPES = {'BOOL', 'WINBOOL', 'BOOLEAN', 'bool', 'VARIANT_BOOL', '_Bool'}
RET64_TYPES = {
    'ULONGLONG', 'LONGLONG', 'UINT64', 'INT64', 'ULONG64', 'LONG64',
    'DWORD64', 'QWORD', 'uint64_t', 'int64_t', '__int64', 'unsigned __int64',
    'MFTIME', 'GROUPID',
}
HANDLE_PTR_RE = re.compile(
    r'^(?:HANDLE|BSTR|SOCKET|FARPROC|PROC|WINSTA|HDESK|HWND|HDC|HKEY|HMODULE|HINSTANCE|'
    r'HGLOBAL|HLOCAL|HRSRC|HMENU|HICON|HCURSOR|HBITMAP|HBRUSH|HPEN|HFONT|'
    r'HRGN|HGDIOBJ|HPALETTE|HACCEL|HMONITOR|HHOOK|HDWP|HDROP|HTHEME|'
    r'HIMAGELIST|HCRYPTPROV|HCRYPTHASH|HCRYPTKEY|HCERTSTORE|HDEVINFO|'
    r'HINTERNET|SC_HANDLE|WSAEVENT|HPROPSHEETPAGE|HDSA|HDPA|HPCON|HFILE|'
    r'LP[A-Z0-9_]+|PC[A-Z0-9_]+|P[A-Z][A-Z0-9_]*|H[A-Z][A-Z0-9_]*|'
    r'[A-Z0-9_]+_HANDLE)$'
)
# Exclude integer/enum typedefs starting with P/H that are not handles/pointers.
NOT_HANDLE_PTR_TYPES = {
    'HRESULT', 'HALF_PTR', 'HFILE_ERROR', 'PDH_STATUS', 'PROPID', 'PSID_NAME_USE',
    'PRINTER_ENUM', 'PIXELFORMATDESCRIPTOR', 'POWER_ACTION', 'PLATFORM_ID',
    'POWER_PLATFORM_ROLE',
}

EXACT_STUB_KINDS = {
    'ntstatus', 'hresult', 'error', 'mmresult', 'mcierror',
    'configret', 'secstatus', 'gpstatus',
}


def load_titania_gen_helpers(titania_root):
    gen_dir = os.path.join(titania_root, 'gen')
    if gen_dir not in sys.path:
        sys.path.insert(0, gen_dir)
    import gen_stub_returns as gsr
    return gsr


def is_denied_dll(dll):
    d = dll.lower()
    if d in DENIED_DLLS:
        return True
    if any(d.endswith(ext) for ext in DENIED_DLL_EXTS):
        return True
    if d.startswith('msvcp') or d.startswith('msvcr') or d.startswith('vcruntime') or d.startswith('ucrtbase'):
        return True
    return False


def is_denied_name(name):
    low = name.lower()
    return any(fnmatch.fnmatchcase(low, pat) for pat in DENIED_NAME_PATTERNS_LOWER)


def normalize_dll_base(raw):
    d = raw.strip().lower()
    if d.endswith('.dll'):
        d = d[:-4]
    return d


def dll_filename(dll_base):
    if any(dll_base.endswith(ext) for ext in KEEP_DLL_EXTS):
        return dll_base
    return dll_base + '.dll'


def clean_rettype(rettype, gsr):
    if not rettype:
        return ''
    return gsr.strip_decor(EXTRA_DECOR_RE.sub(' ', rettype))


def parse_tt_exports(titania_root):
    """Parse TT_EXPORTS blocks across src/*.cpp -> dict[dll_base, set[export_name]]."""
    src_dir = os.path.join(titania_root, 'src')
    exports = {}
    for path in sorted(glob.glob(os.path.join(src_dir, '*.cpp'))):
        text = COMMENT_RE.sub(' ', open(path, errors='replace').read())
        mscoree_names = []
        mm = re.search(r'#define\s+MSCOREE_FWD\s*\(\s*X\s*\)(.*?)(?:\n\s*\n|\n[^\\\n]*\n)', text, re.S)
        if mm:
            mscoree_names = re.findall(r'\bX\(\s*([A-Za-z_]\w*)\s*\)', mm.group(1))
        pos = 0
        while True:
            m = re.search(r'\bTT_EXPORTS\s*\(', text[pos:])
            if not m:
                break
            open_idx = pos + m.end() - 1
            depth = 0
            close_idx = None
            in_str = False
            esc = False
            for j in range(open_idx, len(text)):
                c = text[j]
                if in_str:
                    if esc:
                        esc = False
                    elif c == '\\':
                        esc = True
                    elif c == '"':
                        in_str = False
                    continue
                if c == '"':
                    in_str = True
                elif c == '(':
                    depth += 1
                elif c == ')':
                    depth -= 1
                    if depth == 0:
                        close_idx = j
                        break
            if close_idx is None:
                break
            body = text[open_idx + 1:close_idx]
            pos = close_idx + 1

            dm = re.match(r'\s*"([^"]+)"\s*,\s*\w+\s*,(.*)', body, re.S)
            if not dm:
                continue
            dll = normalize_dll_base(dm.group(1))
            rest = dm.group(2)
            names = exports.setdefault(dll, set())

            for n in re.findall(r'\bTT_X(?:NT)?\(\s*([A-Za-z_]\w*)\s*\)', rest):
                names.add(n)
            for n in re.findall(r'\{\s*"([^"]+)"\s*,', rest):
                names.add(n)
            for n in re.findall(r'\b(?:TT|WF|SEC|VM)_NTZW\(\s*([A-Za-z_]\w*)\s*\)', rest):
                names.add('Nt' + n)
                names.add('Zw' + n)
            for n in re.findall(r'\bTT_ETW\(\s*([A-Za-z_]\w*)\s*\)', rest):
                names.add('Etw' + n)
            for n in re.findall(r'\bTP_ALIAS\(\s*([A-Za-z_]\w*)\s*,', rest):
                names.add(n)
            if 'MSCOREE_FWD' in rest and mscoree_names:
                names.update(mscoree_names)

    cleaned = {}
    for dll, names in exports.items():
        keep = {
            n for n in names
            if not n.startswith('Titania') and not n.startswith('#')
            and re.fullmatch(r'[A-Za-z_]\w*', n)
        }
        if keep:
            cleaned[dll] = keep
    return cleaned


def find_wine_spec(wine_dlls_dir, dll):
    """Locate Wine's .spec file for dll (handles both kernel32 and hhctrl.ocx/windows.storage)."""
    candidates = [
        os.path.join(wine_dlls_dir, dll, dll + '.spec'),
        os.path.join(wine_dlls_dir, dll, dll.split('.')[0] + '.spec'),
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    return None


def parse_spec_line(line, spec_archs_fn):
    """Parse one Wine .spec line.

    Returns (name, archs, ok, sig_or_None, fwd_target_or_None) or None if not a spec entry.
    sig = (is_cdecl, arg_codes_tuple, is_ret64)
    """
    m = SPEC_LINE_RE.match(line)
    if not m:
        return None
    kind, flags, name, args_str, tail = m.groups()
    archs = spec_archs_fn(flags)
    if not archs:
        return None

    fwd = None
    if tail:
        fm = re.match(r'\s*(?:[\w.-]+\.)?([A-Za-z_]\w*)\s*(?:#.*)?$', tail)
        if fm and fm.group(1) != name:
            fwd = fm.group(1)

    if kind not in ('stdcall', 'cdecl') or args_str is None:
        return (name, archs, False, None, fwd)

    flag_tokens = set(flags.split())
    if flag_tokens & REJECT_FLAG_TOKENS:
        return (name, archs, False, None, fwd)
    is_ret64 = '-ret64' in flag_tokens

    arg_tokens = args_str.split()
    if len(arg_tokens) > MAX_ARGS:
        return (name, archs, False, None, fwd)

    codes = []
    x86_slots = 0
    for tok in arg_tokens:
        if tok not in ARG_CODES:
            return (name, archs, False, None, fwd)
        codes.append(ARG_CODES[tok])
        x86_slots += ARG_X86_SLOTS[tok]
    if x86_slots > MAX_X86_SLOTS:
        return (name, archs, False, None, fwd)

    sig = (kind == 'cdecl', tuple(codes), is_ret64)
    return (name, archs, True, sig, fwd)


def parse_wine_spec(spec_path, spec_archs_fn):
    """Parse a Wine .spec file -> dict[name, dict[arch, list[(ok, sig, fwd)]]]."""
    by_name = {}
    with open(spec_path, errors='replace') as f:
        for line in f:
            parsed = parse_spec_line(line, spec_archs_fn)
            if not parsed:
                continue
            name, archs, ok, sig, fwd = parsed
            per_arch = by_name.setdefault(name, {})
            for a in archs:
                per_arch.setdefault(a, []).append((ok, sig, fwd))
    return by_name


def resolve_spec_abi(per_arch):
    """Fail-closed ABI resolution across x86_64 and i386 for one export.

    Returns (arch_flags, is_cdecl, arg_codes, is_ret64, fwd_target) or None.
    """
    valid_per_arch = {}
    fwd_target = None
    for arch in ('x86_64', 'i386'):
        lines = per_arch.get(arch)
        if not lines:
            continue
        if not all(ok for ok, _, _ in lines):
            continue
        sigs = {sig for _, sig, _ in lines}
        if len(sigs) != 1:
            continue
        valid_per_arch[arch] = next(iter(sigs))
        for _, _, fwd in lines:
            if fwd and not fwd_target:
                fwd_target = fwd

    if not valid_per_arch:
        return None
    unique_sigs = set(valid_per_arch.values())
    if len(unique_sigs) != 1:
        return None
    is_cdecl, arg_codes, is_ret64 = next(iter(unique_sigs))
    arch_flags = 0
    if 'x86_64' in valid_per_arch:
        arch_flags |= MAT_X64
    if 'i386' in valid_per_arch:
        arch_flags |= MAT_X86
    return (arch_flags, is_cdecl, arg_codes, is_ret64, fwd_target)


def is_rejected_return_type(cleaned_t):
    """Reject FP-returning and non-scalar struct-by-value returning functions."""
    if not cleaned_t or '*' in cleaned_t:
        return False
    if cleaned_t in FP_TYPES or cleaned_t in KNOWN_NON_SCALAR_RET_TYPES:
        return True
    low = cleaned_t.lower()
    if low in ('float', 'double', 'long double') or 'float' in low.split() or 'double' in low.split():
        return True
    if cleaned_t.startswith('struct ') or cleaned_t.startswith('union '):
        return True
    return False


def classify_return_kind(dll, name, fwd_target, is_ret64, protos, bodies, sdk, gsr):
    """Classify into one of the 6 normalization classes, or None to reject (FP/struct)."""
    cleaned_t = ''
    stub_kind = None
    for cand in ((name, fwd_target) if fwd_target else (name,)):
        raw_t = protos.get(cand) or protos.get('impl:' + cand) or sdk.get(cand)
        if raw_t:
            t = clean_rettype(raw_t, gsr)
            if is_rejected_return_type(t):
                return None
            cleaned_t = t
            stub_kind = gsr.classify(cand, t, bodies.get(cand, ()), dll)
            if stub_kind:
                break

    if is_ret64:
        return R_RET64

    if stub_kind is None:
        stub_kind = gsr.by_name(dll, name)

    if stub_kind in EXACT_STUB_KINDS:
        return R_EXACT
    if stub_kind == 'void':
        return R_VOID

    if cleaned_t:
        if cleaned_t in BOOL_TYPES:
            return R_BOOL
        if '*' in cleaned_t:
            return R_HANDLE_PTR
        if cleaned_t not in NOT_HANDLE_PTR_TYPES and HANDLE_PTR_RE.match(cleaned_t):
            return R_HANDLE_PTR
        if cleaned_t in RET64_TYPES:
            return R_RET64

    return R_SCALAR


def pack_arg_types(arg_codes):
    packed = 0
    for i, code in enumerate(arg_codes):
        packed |= (code & 0x7) << (3 * i)
    return packed


def build_matrix(titania_root, wine_root):
    gsr = load_titania_gen_helpers(titania_root)
    tt_exports = parse_tt_exports(titania_root)
    wine_dlls_dir = os.path.join(wine_root, 'dlls')

    protos, bodies, sdk = {}, {}, {}
    for h in sorted(glob.glob(os.path.join(wine_root, 'include', '**', '*.h'), recursive=True)):
        gsr.scan(h, protos, bodies, True)

    matched_dlls = []
    for dll in sorted(tt_exports):
        if is_denied_dll(dll):
            continue
        spec_path = find_wine_spec(wine_dlls_dir, dll)
        if spec_path:
            matched_dlls.append((dll, spec_path))

    for dll, _ in matched_dlls:
        for c in sorted(glob.glob(os.path.join(wine_dlls_dir, dll, '*.c'))):
            gsr.scan(c, protos, bodies, False)

    if os.path.isdir(gsr.MINGW_INCLUDE):
        for h in sorted(glob.glob(os.path.join(gsr.MINGW_INCLUDE, '**', '*.h'), recursive=True)):
            gsr.scan(h, sdk, bodies, True)

    dll_names = []
    entries = []
    stats = {
        'raw_tt_exports': sum(len(v) for v in tt_exports.values()),
        'matched_spec_dlls': len(matched_dlls),
        'rejected_denylist': 0,
        'rejected_abi': 0,
        'rejected_fp_struct': 0,
        'ret_counts': [0] * 6,
    }

    for dll, spec_path in matched_dlls:
        spec_map = parse_wine_spec(spec_path, gsr.spec_archs)
        dll_entries = []
        for name in sorted(tt_exports[dll]):
            if is_denied_name(name):
                stats['rejected_denylist'] += 1
                continue
            per_arch = spec_map.get(name)
            if not per_arch:
                continue
            abi = resolve_spec_abi(per_arch)
            if not abi:
                stats['rejected_abi'] += 1
                continue
            arch_flags, is_cdecl, arg_codes, is_ret64, fwd_target = abi
            if fwd_target and is_denied_name(fwd_target):
                stats['rejected_denylist'] += 1
                continue
            ret_kind = classify_return_kind(
                dll, name, fwd_target, is_ret64, protos, bodies, sdk, gsr
            )
            if ret_kind is None:
                stats['rejected_fp_struct'] += 1
                continue

            flags = arch_flags | (MAT_CDECL if is_cdecl else 0) | ((ret_kind & 0x7) << 1)
            dll_entries.append((name, flags, len(arg_codes), pack_arg_types(arg_codes), arg_codes))
            stats['ret_counts'][ret_kind] += 1

        if dll_entries:
            dll_entries.sort(key=lambda e: e[0])
            dll_names.append(dll_filename(dll))
            dll_idx = len(dll_names) - 1
            for name, flags, nargs, arg_bits, arg_codes in dll_entries:
                entries.append((dll_idx, name, flags, nargs, arg_bits, arg_codes))

    order = sorted(range(len(dll_names)), key=lambda i: dll_names[i])
    remap = {old_i: new_i for new_i, old_i in enumerate(order)}
    sorted_dlls = [dll_names[i] for i in order]
    sorted_entries = sorted(
        ((remap[di], name, flags, nargs, arg_bits, arg_codes)
         for di, name, flags, nargs, arg_bits, arg_codes in entries),
        key=lambda e: (e[0], e[1]),
    )

    ranges = []
    idx = 0
    n_ent = len(sorted_entries)
    for di in range(len(sorted_dlls)):
        start = idx
        while idx < n_ent and sorted_entries[idx][0] == di:
            idx += 1
        ranges.append((di, start, idx - start))

    return sorted_dlls, ranges, sorted_entries, stats, (protos, bodies, sdk)


def emit_header(out_path, dlls, ranges, entries, stats):
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, 'w', newline='\n') as f:
        f.write('/* Generated by tools/win_probe/gen_oracle_matrix.py — DO NOT EDIT.\n')
        f.write(' * DLLs: %d, Exports: %d (R_EXACT=%d R_BOOL=%d R_HANDLE_PTR=%d R_VOID=%d R_SCALAR=%d R_RET64=%d)\n' % (
            len(dlls), len(entries), *stats['ret_counts']))
        f.write(' */\n')
        f.write('#ifndef ORACLE_MATRIX_TABLE_H\n')
        f.write('#define ORACLE_MATRIX_TABLE_H\n\n')
        f.write('#include <stdint.h>\n\n')
        f.write('#define MAT_CDECL       0x01u\n')
        f.write('#define MAT_RET_SHIFT   1u\n')
        f.write('#define MAT_RET_MASK    0x0Eu\n')
        f.write('#define MAT_X64         0x10u\n')
        f.write('#define MAT_X86         0x20u\n')
        f.write('#define MAT_RET_KIND(f) (((unsigned)(f) & MAT_RET_MASK) >> MAT_RET_SHIFT)\n\n')
        f.write('enum {\n')
        f.write('    R_EXACT      = 0,\n')
        f.write('    R_BOOL       = 1,\n')
        f.write('    R_HANDLE_PTR = 2,\n')
        f.write('    R_VOID       = 3,\n')
        f.write('    R_SCALAR     = 4,\n')
        f.write('    R_RET64      = 5\n')
        f.write('};\n\n')
        f.write('enum {\n')
        f.write('    MAT_ARG_LONG  = 0,\n')
        f.write('    MAT_ARG_PTR   = 1,\n')
        f.write('    MAT_ARG_STR   = 2,\n')
        f.write('    MAT_ARG_WSTR  = 3,\n')
        f.write('    MAT_ARG_INT64 = 4\n')
        f.write('};\n\n')
        f.write('typedef struct {\n')
        f.write('    uint16_t dll_idx;\n')
        f.write('    uint32_t start;\n')
        f.write('    uint32_t count;\n')
        f.write('} MatDllRange;\n\n')
        f.write('typedef struct {\n')
        f.write('    uint16_t    dll_idx;\n')
        f.write('    const char *name;\n')
        f.write('    uint8_t     flags;\n')
        f.write('    uint8_t     nargs;\n')
        f.write('    uint64_t    arg_types;\n')
        f.write('} MatEntry;\n\n')

        f.write('#define MAT_DLL_COUNT   %du\n' % len(dlls))
        f.write('#define MAT_ENTRY_COUNT %du\n\n' % len(entries))

        f.write('static const char *const g_mat_dlls[MAT_DLL_COUNT] = {\n')
        for i, d in enumerate(dlls):
            f.write('    "%s", /* %d */\n' % (d, i))
        f.write('};\n\n')

        f.write('static const MatDllRange g_mat_ranges[MAT_DLL_COUNT] = {\n')
        for di, start, count in ranges:
            f.write('    { %uu, %uu, %uu },\n' % (di, start, count))
        f.write('};\n\n')

        f.write('static const MatEntry g_mat_entries[MAT_ENTRY_COUNT] = {\n')
        for di, name, flags, nargs, arg_bits, _ in entries:
            f.write('    { %uu, "%s", 0x%02xu, %uu, 0x%xULL },\n' % (di, name, flags, nargs, arg_bits))
        f.write('};\n\n')
        f.write('#endif /* ORACLE_MATRIX_TABLE_H */\n')


def run_self_test(titania_root, dlls, ranges, entries, scan_data):
    gsr = load_titania_gen_helpers(titania_root)
    protos, bodies, sdk = scan_data

    # 1. Unit assertions on spec filter, denylist, and return-type classifier
    assert is_denied_dll('msvcrt') and is_denied_dll('ucrtbase') and is_denied_dll('opengl32')
    assert is_denied_dll('icuuc') and is_denied_dll('foo.cpl') and is_denied_dll('winspool.drv')
    assert is_denied_dll('imaadp32.acm') and not is_denied_dll('kernel32') and not is_denied_dll('hhctrl.ocx')
    assert is_denied_name('ExitProcess') and is_denied_name('MessageBoxW') and is_denied_name('Sleep')
    assert is_denied_name('DeleteFileW') and is_denied_name('FreeLibrary') and is_denied_name('CoInitializeEx')
    assert is_denied_name('NtTerminateProcess') and is_denied_name('GenerateConsoleCtrlEvent')
    assert is_denied_name('__chkstk') and is_denied_name('FreeMibTable') and is_denied_name('FooRunDLL32')
    assert not is_denied_name('GetVersion')
    assert dll_filename('kernel32') == 'kernel32.dll'
    assert dll_filename('hhctrl.ocx') == 'hhctrl.ocx'
    assert dll_filename('ksproxy.ax') == 'ksproxy.ax'

    # Return-type classifier assertions (decorators, FP, WINBOOL, POWER_PLATFORM_ROLE, 64-bit)
    assert classify_return_kind('kernel32', 'SetLastError', None, False, protos, bodies, sdk, gsr) == R_VOID
    assert classify_return_kind('iphlpapi', 'FreeMibTable', None, False, protos, bodies, sdk, gsr) == R_VOID
    assert classify_return_kind('kernel32', 'GetProcessHeap', None, False, protos, bodies, sdk, gsr) == R_HANDLE_PTR
    assert classify_return_kind('ws2_32', 'WSASocketA', None, False, protos, bodies, sdk, gsr) == R_HANDLE_PTR
    assert classify_return_kind('d3drm', 'D3DRMColorGetAlpha', None, False, protos, bodies, sdk, gsr) is None
    assert classify_return_kind('httpapi', 'HttpInitialize', None, False, protos, bodies, sdk, gsr) == R_EXACT
    assert classify_return_kind('iphlpapi', 'GetIpForwardTable', None, False, protos, bodies, sdk, gsr) == R_EXACT
    assert classify_return_kind('powrprof', 'PowerDeterminePlatformRole', None, False, protos, bodies, sdk, gsr) == R_SCALAR
    assert classify_return_kind('test', 'SynBool', None, False, {'SynBool': 'WINBOOL'}, {}, {}, gsr) == R_BOOL
    assert classify_return_kind('test', 'SynMfTime', None, False, {'SynMfTime': 'MFTIME'}, {}, {}, gsr) == R_RET64
    assert classify_return_kind('test', 'SynGroupId', None, False, {'SynGroupId': 'GROUPID'}, {}, {}, gsr) == R_RET64

    # Spec ABI filter checks
    p = parse_spec_line('@ stdcall -arch=i386 Foo(long ptr str wstr int64)', gsr.spec_archs)
    assert p and p[1] == {'i386'} and p[2] is True and p[3] == (False, (0, 1, 2, 3, 4), False)
    for bad_line in (
        '@ stdcall -i386 Bar(ptr)',
        '@ stdcall -fastcall Baz(long)',
        '@ stdcall -private Priv(long)',
        '@ stdcall -noname Noname(long)',
        '@ cdecl FpArg(double)',
        '@ varargs VFn(str)',
        '@ stdcall TooManySlots(' + ' '.join(['int64'] * 10) + ')',
    ):
        bp = parse_spec_line(bad_line, gsr.spec_archs)
        assert bp and bp[2] is False, 'Should reject: %s' % bad_line
    p = parse_spec_line('@ stdcall -ret64 Get64(long)', gsr.spec_archs)
    assert p and p[2] is True and p[3] == (False, (0,), True)

    # 2. Sanity assertions on generated dataset
    assert len(dlls) >= 40, 'Expected >= 40 DLLs, got %d' % len(dlls)
    assert len(entries) >= 1000, 'Expected >= 1000 exports, got %d' % len(entries)
    assert dlls == sorted(dlls), 'g_mat_dlls not sorted'
    assert len(set(dlls)) == len(dlls), 'duplicate DLL in g_mat_dlls'

    by_pair = {}
    for di, name, flags, nargs, arg_bits, arg_codes in entries:
        assert 0 <= di < len(dlls)
        assert not is_denied_dll(normalize_dll_base(dlls[di])), 'Denied DLL leaked: %s' % dlls[di]
        assert not is_denied_name(name), 'Denied export leaked: %s!%s' % (dlls[di], name)
        assert not name.startswith('Titania') and not name.startswith('#')
        key = (dlls[di], name)
        assert key not in by_pair, 'Duplicate entry: %s!%s' % key
        by_pair[key] = flags
        assert flags & (MAT_X64 | MAT_X86), 'Entry has neither arch: %s!%s' % key
        assert 0 <= ((flags & 0x0E) >> 1) <= R_RET64
        assert 0 <= nargs <= MAX_ARGS
        slots = 0
        for i in range(nargs):
            code = (arg_bits >> (3 * i)) & 0x7
            assert code == arg_codes[i] and 0 <= code <= 4
            slots += 2 if code == 4 else 1
        assert slots <= MAX_X86_SLOTS, 'x86 slot overflow on %s!%s: %d' % (dlls[di], name, slots)

    # Verify key emitted entries have exact expected return kinds and denied/FP ones are excluded
    for pair, want_rk in (
        (('kernel32.dll', 'SetLastError'), R_VOID),
        (('kernel32.dll', 'GetProcessHeap'), R_HANDLE_PTR),
        (('ws2_32.dll', 'WSASocketA'), R_HANDLE_PTR),
        (('httpapi.dll', 'HttpInitialize'), R_EXACT),
        (('iphlpapi.dll', 'GetIpForwardTable'), R_EXACT),
        (('powrprof.dll', 'PowerDeterminePlatformRole'), R_SCALAR),
    ):
        assert pair in by_pair, 'Expected entry missing: %s!%s' % pair
        got_rk = (by_pair[pair] & 0x0E) >> 1
        assert got_rk == want_rk, 'Wrong ret_kind for %s!%s: got %d want %d' % (*pair, got_rk, want_rk)
    for absent in (('d3drm.dll', 'D3DRMColorGetAlpha'), ('iphlpapi.dll', 'FreeMibTable')):
        assert absent not in by_pair, 'Should be excluded: %s!%s' % absent

    total = 0
    for i, (di, start, count) in enumerate(ranges):
        assert di == i and start == total and count > 0
        for k in range(start, start + count):
            assert entries[k][0] == di
        total += count
    assert total == len(entries)


def main():
    ap = argparse.ArgumentParser(description='Generate oracle_matrix_table.h for Layer 1 matrix_oracle.')
    ap.add_argument('--titania-root', default=DEFAULT_TITANIA)
    ap.add_argument('--wine-root', default=DEFAULT_WINE)
    ap.add_argument('--out', default=DEFAULT_OUT)
    ap.add_argument('--self-test', action='store_true')
    args = ap.parse_args()

    dlls, ranges, entries, stats, scan_data = build_matrix(args.titania_root, args.wine_root)
    if args.self_test:
        run_self_test(args.titania_root, dlls, ranges, entries, scan_data)
        print('self-test: PASS (%d DLLs, %d exports)' % (len(dlls), len(entries)), file=sys.stderr)

    emit_header(args.out, dlls, ranges, entries, stats)
    x64_cnt = sum(1 for e in entries if e[2] & MAT_X64)
    x86_cnt = sum(1 for e in entries if e[2] & MAT_X86)
    print(
        'Generated %s: %d DLLs, %d exports (x64=%d, x86=%d; '
        'R_EXACT=%d R_BOOL=%d R_HANDLE_PTR=%d R_VOID=%d R_SCALAR=%d R_RET64=%d; '
        'rejected: deny=%d abi=%d fp/struct=%d)'
        % (args.out, len(dlls), len(entries), x64_cnt, x86_cnt,
           *stats['ret_counts'],
           stats['rejected_denylist'], stats['rejected_abi'], stats['rejected_fp_struct']),
        file=sys.stderr,
    )
    return 0


if __name__ == '__main__':
    sys.exit(main())
