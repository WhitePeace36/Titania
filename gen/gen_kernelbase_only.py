#!/usr/bin/env python3
"""Tables of what kernel32.dll and kernelbase.dll export on Windows 11 (10.0.26100).

Titania's kernel32 and kernelbase share one table. GetProcAddress(kernel32, name) must still fail for the names
only kernelbase has: programs probe kernel32 to pick a code path (VLC's DllMain checks kernel32!WaitOnAddress and
only initialises its fallback when the probe fails, as it does on Windows).

Input: q1440_exports_x64.tsv and q1440_exports_x86.tsv (dll, ordinal, name, forwarder), recorded on real Windows
(tests/win_oracle/q1440/raw.tar.zst, run1/).

usage: gen_kernelbase_only.py q1440_exports_x64.tsv q1440_exports_x86.tsv only > src/kernelbase_only.inc
       gen_kernelbase_only.py q1440_exports_x64.tsv q1440_exports_x86.tsv forwarders > src/kernel_forwarders.inc
       gen_kernelbase_only.py q1440_exports_x64.tsv q1440_exports_x86.tsv test > tests/kernel_exports_26100.inc
"""
import sys

DLLS = ('kernel32.dll', 'kernelbase.dll')
# names of Titania's kernelbase that neither DLL exports on Windows: not in kernel32 either
EXTRA = '''BaseGetProcessDllPath BaseGetProcessExePath BaseInvalidateDllSearchPathCache BaseInvalidateProcessSearchPathCache
BaseReleaseProcessDllPath BaseReleaseProcessExePath BemCopyReference BemCreateContractFrom BemCreateReference BemFreeContract
BemFreeReference CloseGlobalizationUserSettingsKey GetPackageInstallTime InvalidateTzSpecificCache
IsGlobalizationUserSettingsKeyRedirected StmAlignSize StmAllocateFlat StmCoalesceChunks StmDeinitialize StmInitialize
StmReduceSize StmReserve StmWrite'''.split()
# ... and names of older Windows whose code is in Titania's kernel32 table
EXTRA += '''AllocLSCallback AllocSLCallback BaseAttachCompleteThunk BaseCheckRunApp BaseCleanupAppcompatCache BaseInitAppcompatCache
BasepCheckBadapp BaseProcessInitPostImport BaseVerifyUnicodeString CloseSystemHandle ConvertToGlobalHandle
CreateKernelThread CreateNlsSecurityDescriptor CreateProcessInternalWSecure CreateVirtualBuffer _DebugOut _DebugPrintf
dprintf ExtendVirtualBuffer FlsSetValue2 FreeLSCallback FreeSLCallback FreeVirtualBuffer FT_Exit0 FT_Exit12 FT_Exit16
FT_Exit20 FT_Exit24 FT_Exit28 FT_Exit32 FT_Exit36 FT_Exit4 FT_Exit40 FT_Exit44 FT_Exit48 FT_Exit52 FT_Exit56 FT_Exit8
FT_Prolog FT_Thunk Get16DLLAddress GetCurrentProcessToken GetCurrentThreadEffectiveToken GetDaylightFlag
GetDefaultSortkeySize GetLinguistLangSize GetLSCallbackTarget GetLSCallbackTemplate GetNlsSectionName
GetNumaAvailableMemory GetNumaProcessorMap GetProcessFlags GetProcessUserModeExceptionPolicy GetProductName
GetSLCallbackTarget GetSLCallbackTemplate HeapCreateTagsW HeapExtend HeapQueryTagW HeapSetFlags HeapUsage
InvalidateNLSCache IsLSCallback IsSLCallback IsValidUILanguage K32Thk1632Epilog K32Thk1632Prolog
MakeCriticalSectionGlobal MapHInstLS MapHInstLS_PN MapHInstSL MapHInstSL_PN MapHModuleLS MapHModuleSL MapLS MapSL
MapSLFix NlsConvertIntegerToString NlsEventDataDescCreate NlsResetProcessLocale NlsWriteEtwEvent NotifyNLSUserCache
NumaVirtualQueryNode OpenDataFile OpenVxDHandle PerfAddCounters PerfCloseQueryHandle PerfDeleteCounters
PerfEnumerateCounterSet PerfEnumerateCounterSetInstances PerfOpenQueryHandle PerfQueryCounterData PerfQueryCounterInfo
PerfQueryCounterSetRegistrationInfo PrivateFreeLibrary PrivateLoadLibrary QT_Thunk QueryNumberOfEventLogRecords
QueryOldestEventLogRecord QueryWin31IniFilesMappedToRegistry RegisterServiceProcess RegisterSysMsgHandler
ReinitializeCriticalSection SetConsoleCommandHistoryMode SetCPGlobal SetDaylightFlag SetProcessUserModeExceptionPolicy
SMapLS SMapLS_IP_EBP_12 SMapLS_IP_EBP_16 SMapLS_IP_EBP_20 SMapLS_IP_EBP_24 SMapLS_IP_EBP_28 SMapLS_IP_EBP_32
SMapLS_IP_EBP_36 SMapLS_IP_EBP_40 SMapLS_IP_EBP_8 SUnMapLS SUnMapLS_IP_EBP_12 SUnMapLS_IP_EBP_16 SUnMapLS_IP_EBP_20
SUnMapLS_IP_EBP_24 SUnMapLS_IP_EBP_28 SUnMapLS_IP_EBP_32 SUnMapLS_IP_EBP_36 SUnMapLS_IP_EBP_40 SUnMapLS_IP_EBP_8
ThunkConnect32 TlsAllocInternal TlsFreeInternal TrimVirtualBuffer UninitializeCriticalSection UnMapLS UnMapSLFixArray
ValidateLCType ValidateLocale VirtualBufferExceptionHandler WerpCleanupMessageMapping WerpNotifyLoadStringResourceEx
WerpStringLookup'''.split()
# kernel32 has these on x64 only
X64_ONLY = '''CreateUmsCompletionList CreateUmsThreadContext DeleteUmsCompletionList DeleteUmsThreadContext
DequeueUmsCompletionListItems EnterUmsSchedulingMode ExecuteUmsThread GetCurrentUmsThread GetNextUmsListItem
GetUmsCompletionListEvent GetUmsSystemThreadInformation __misaligned_access QueryUmsThreadInformation
SetUmsThreadInformation uaw_lstrcmpiW uaw_lstrcmpW uaw_lstrlenW uaw_wcschr uaw_wcscpy uaw_wcsicmp uaw_wcslen uaw_wcsrchr
UmsThreadYield'''.split()
# kernelbase forwards these to ntdll functions that take other arguments in Titania: they stay functions until it is known
# what Windows' take
OWN = 'GetFeatureToggleConfiguration GetFeatureTogglesChangeToken'.split()

win = []   # kernel32 x64, kernelbase x64, kernel32 x86, kernelbase x86: name -> forwarder or '-'
for path in sys.argv[1:3]:
    for dll in DLLS:
        rows = (line.rstrip('\n').split('\t') for line in open(path))
        win.append({r[2]: r[3] for r in rows if r[0] == dll and r[2] != '-'})
k64, b64, k86, b86 = win
note = 'generated by gen/gen_kernelbase_only.py from the export tables of Windows 10.0.26100; do not edit'

if sys.argv[3] == 'only':
    print(f'/* {note} */')
    for name in sorted((set(b64) | set(b86) | set(EXTRA)) - set(k64) - set(k86) | set(X64_ONLY)):
        print(f'#ifndef __x86_64__\n"{name}",\n#endif' if name in X64_ONLY else f'"{name}",')
elif sys.argv[3] == 'forwarders':
    print(f'/* {note}.\n * Rows of eat_forwarders.inc: sorted by (dll, name), a trailing \'.\' stands for the same name. */')
    for dll, x64, x86 in (('kernel32', k64, k86), ('kernelbase', b64, b86)):
        for name in sorted(set(x64) | set(x86)):
            if dll == 'kernelbase' and name in OWN:
                continue
            f64, f86 = x64.get(name, '-'), x86.get(name, '-')
            for fwd, cond in [(f64, None)] if f64 == f86 else [(f64, '#ifdef __x86_64__'), (f86, '#ifndef __x86_64__')]:
                if fwd == '-':
                    continue
                target, func = fwd.rsplit('.', 1)
                row = f'{{ "{dll}", "{name}", "{target}.{"" if func == name else func}" }},'
                print(f'{cond}\n{row}\n#endif' if cond else row)
elif sys.argv[3] == 'test':
    print(f'/* {note}.\n * R(who, name, forwarder): who 1 = kernel32 x64, 2 = kernelbase x64, 4 = kernel32 x86, 8 = kernelbase x86 */')
    rows = {}
    for bit, table in enumerate(win):
        for name, fwd in table.items():
            rows[name, fwd] = rows.get((name, fwd), 0) | 1 << bit
    for (name, fwd), who in sorted(rows.items()):
        print(f'R({who}, "{name}", {"0" if fwd == "-" else chr(34) + fwd + chr(34)})')
