#!/usr/bin/env python3
"""The forwarders of all DLLs but kernel32 and kernelbase (gen_kernelbase_only.py) as Windows 11 (10.0.26100) has them.

A program that walks an export table itself, or compares GetProcAddress of two DLLs, sees whether a name is a forwarder and
to which DLL. (user32's four and icmp's are in export_forwarder, src/loader.cpp.) Input: q1440_exports_x64.tsv and q1440_exports_x86.tsv (dll, ordinal, name, forwarder), recorded on real Windows
(titania-patches/win-26100-q1440/run13, how: tests/win_oracle/q1440).

usage: gen_eat_forwarders.py q1440_exports_x64.tsv q1440_exports_x86.tsv table > src/eat_forwarders.inc
       gen_eat_forwarders.py q1440_exports_x64.tsv q1440_exports_x86.tsv test > tests/eat_forwarders_26100.inc
       gen_eat_forwarders.py q1440_exports_x64.tsv q1440_exports_x86.tsv left     (recorded, but not in the table)
"""
import sys

# DLLs and API sets Titania has not, or not with these functions: the names stay functions (or missing) until it has them
NO_TARGET = '''shunimpl mfcore mftranscode dfscli dsreg netjoin schedcli dsparse wmiclnt devrtl dbgcore dpapi efsutil ieframe
ext-ms-win-rdr-davhlpr-l1-1-0 ext-ms-win-shell32-shellcom-l1-1-0 ext-ms-win-gdi-desktop-l1-1-0'''.split()
# ... and gdi32's D3DKMT functions: win32u, where dxcore's ordinals lead, answers STATUS_NOT_IMPLEMENTED for many of them
NO_TARGET.append('ext-ms-win-dx-d3dkmt-dxcore-l1-1-5')
HAS = {('shdocvw', 'OpenURL')}   # ... but this function of ieframe
# (dll, name or ordinal): the target DLL lacks this function or does less than ours
OWN = {('shlwapi', 'GUIDFromStringW'), ('shlwapi', 'SHUnicodeToAnsiCP'),   # (shcore's ordinals lead back here for these:)
       *(('shlwapi', o) for o in (166, 175, 194, 205, 206, 216, 439, 476, 514)),
       ('ieframe', 153), ('ieframe', 256), ('shell32', 93), ('comcat', 'DllGetClassObject'),
       ('xaudio2_8', 'CreateAudioReverb'), ('xaudio2_8', 'CreateAudioReverb@4'),
       ('msvcrt40', '??_EIostream_init@@QAEPAXI@Z'), ('msvcrt40', '??_GIostream_init@@QAEPAXI@Z')}
# the recorded text names the function twice (a mistake in Microsoft's .def file, it leads nowhere)
FIX = {('bthprops.cpl', 'BluetoothEnableDiscovery'): 'ext-ms-win-bluetooth-apis-l1-1-0.BluetoothEnableDiscovery'}
# not forwarders on Windows, but the code is in the other DLL here
HERE = {
    'rpcrt4': {'I_RpcBindingInqDynamicEndPoint': 'RPCRT4.I_RpcBindingInqDynamicEndPointW'},
    'shell32': {'GUIDFromStringW': 'SHLWAPI.#270'},
    'shlwapi': {
        'GlobalAddAtomWrapW': 'KERNEL32.GlobalAddAtomW', 'MLGetUILanguage': 'KERNEL32.GetThreadUILanguage',
        'RegisterClipboardFormatWrapW': 'USER32.RegisterClipboardFormatW',
        'RegisterWindowMessageWrapW': 'USER32.RegisterWindowMessageW', 'SHChangeNotifyWrap': 'SHELL32.SHChangeNotify',
        'SHFlushSFCacheWrap': 'SHELL32.SHFlushSFCache',
        'SHGetSystemWindowsDirectoryA': 'KERNEL32.GetSystemWindowsDirectoryA',
        'SHGetSystemWindowsDirectoryW': 'KERNEL32.GetSystemWindowsDirectoryW',
        'SHQueueUserWorkItem': 'SHCORE.#162',
        119: 'ADVAPI32.RegCreateKeyW', 120: 'ADVAPI32.RegCreateKeyExW', 121: 'ADVAPI32.RegDeleteKeyW',
        122: 'ADVAPI32.RegEnumKeyW', 123: 'ADVAPI32.RegEnumKeyExW', 124: 'ADVAPI32.RegOpenKeyW',
        125: 'ADVAPI32.RegOpenKeyExW', 126: 'ADVAPI32.RegQueryInfoKeyW', 127: 'ADVAPI32.RegQueryValueW',
        128: 'ADVAPI32.RegQueryValueExW', 129: 'ADVAPI32.RegSetValueW', 130: 'ADVAPI32.RegSetValueExW',
        347: 'ADVAPI32.RegDeleteValueW', 350: 'VERSION.GetFileVersionInfoSizeW', 351: 'VERSION.GetFileVersionInfoW',
        352: 'VERSION.VerQueryValueW', 366: 'ADVAPI32.RegEnumValueW', 390: 'MPR.WNetRestoreConnectionW',
        435: 'COMBASE.CLSIDFromProgID', 436: 'COMBASE.CLSIDFromString',
    },
    'shcore': {
        102: 'SHLWAPI.SHIsEmptyStream', 123: 'SHLWAPI.SHRegGetBoolValueFromHKCUHKLM', 124: 'SHLWAPI.SHGetValueGoodBootA',
        125: 'SHLWAPI.SHGetValueGoodBootW', 126: 'SHLWAPI.SHLoadRegUIStringW', 140: 'SHLWAPI.IUnknown_ProfferService',
        142: 'SHLWAPI.IUnknown_GetClassID', 143: 'SHLWAPI.StrRetToStrW', 144: 'SHLWAPI.StrRetToBSTR',
        145: 'SHLWAPI.StrRetToBufW', 150: 'SHLWAPI.SHAnsiToUnicodeCP', 151: 'SHLWAPI.SHUnicodeToAnsiCP',
        160: 'SHLWAPI.SHWaitForSendMessageThread', 170: 'SHLWAPI.PathIsNetworkPathW', 171: 'SHLWAPI.PathIsNetworkPathA',
        172: 'SHLWAPI.PathBuildRootW', 173: 'SHLWAPI.PathBuildRootA', 174: 'SHELL32.DriveType', 175: 'SHELL32.IsNetDrive',
        188: 'SHLWAPI.SHCreateWorkerWindowW', 193: 'SHLWAPI.SHGetObjectCompatFlags', 200: 'SHLWAPI.GUIDFromStringW',
        234: 'SHLWAPI.SHRegisterClassW', 290: 'SHELL32.SHCreateDirectoryExW', 291: 'SHELL32.SHCreateDirectoryExA',
        292: 'SHELL32.SHCreateDirectory',
    },
}


def read(path):
    rows = {}
    for line in open(path):
        dll, ordinal, name, fwd = line.rstrip('\n').split('\t')
        if line[0] == '#' or ordinal == '-':
            continue
        dll = dll.removesuffix('.dll')
        if dll not in ('kernel32', 'kernelbase', 'icmp', 'user32') and fwd != '-':   # (icmp, user32: export_forwarder)
            key = (dll, name if name != '-' else int(ordinal))
            rows[key] = FIX.get(key, fwd)
    return rows


recorded = [read(p) for p in sys.argv[1:3]]
left = [{k: f for k, f in r.items() if k in OWN or f.rsplit('.', 1)[0].lower() in NO_TARGET and k not in HAS} for r in recorded]
table = [{k: f for k, f in r.items() if k not in l} for r, l in zip(recorded, left)]
note = 'generated by gen/gen_eat_forwarders.py from the export tables of Windows 10.0.26100; do not edit'


def section(name, keys, rows):
    print(f'#ifdef TT_EAT_FWD_{name}')
    guard = None
    kernel = name == 'ORD'
    for key in keys:
        f64, f86 = (r.get(key) for r in rows)
        dll, func = key
        if not kernel and dll > 'kernel32':
            if guard:
                print('#endif')
                guard = None
            print('#include "kernel_forwarders.inc"   /* kernel32, kernelbase */')
            kernel = True
        for fwd, cond in [(f64, None)] if f64 == f86 else [(f64, '#ifdef __x86_64__'), (f86, '#ifndef __x86_64__')]:
            if not fwd:
                continue
            if cond != guard:
                if guard:
                    print('#endif')
                if cond:
                    print(cond)
                guard = cond
            target, to = fwd.rsplit('.', 1)
            if isinstance(func, int):
                print(f'{{ "{dll}", {func}, "{fwd}" }},')
            else:
                print(f'{{ "{dll}", "{func}", "{target}.{"" if to == func else to}" }},')
    if guard:
        print('#endif')
    print('#endif')


if sys.argv[3] == 'table':
    for r in table:
        for dll, names in HERE.items():
            for k, f in names.items():
                r.setdefault((dll, k), f)
    print(f'''/* {note}.
 * Sorted by (dll, name) and (dll, ordinal) for a binary search in a signal handler. A trailing '.' in a named row stands for
 * the same name. */''')
    keys = set(table[0]) | set(table[1])
    section('NAMED', sorted(k for k in keys if isinstance(k[1], str)), table)
    section('ORD', sorted(k for k in keys if isinstance(k[1], int)), table)
elif sys.argv[3] == 'test':
    print(f'/* {note}.\n * R(arch, dll, name or 0, ordinal or 0, forwarder): arch 1 = x64, 2 = x86, 3 = both */')
    rows = {}
    for bit, r in enumerate(table):
        for k, f in r.items():
            if k in FIX:   # ours, not recorded
                continue
            rows[k, f] = rows.get((k, f), 0) | 1 << bit
    for (dll, k), f in sorted(rows, key=lambda r: (r[0][0], isinstance(r[0][1], int), r[0][1], r[1])):
        n, o = (0, k) if isinstance(k, int) else (f'"{k}"', 0)
        print(f'R({rows[(dll, k), f]}, "{dll}", {n}, {o}, "{f}")')
else:
    for (dll, k), f in sorted({**left[0], **left[1]}.items(), key=lambda r: (r[0][0], str(r[0][1]))):
        print(dll, k, f, sep='\t')
