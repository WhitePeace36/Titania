#!/usr/bin/env python3
"""Generate src/ordinals.inc: (dll, ordinal) -> export name for system DLLs that programs import
by ordinal (ws2_32, oleaut32, shlwapi, comctl32, ...).

Input: .spec export tables (e.g. Wine's dlls/<name>/<name>.spec, which mirror the ordinals of
Microsoft's import libraries). Only the number -> name mapping is used; the loader resolves the
name against Titania's own exports.

Usage: gen_ordinals.py out.inc spec...
"""
import os, re, sys

out = sys.argv[1]
rows = []
# Ordinals Windows exports that Wine's specs omit or leave as '@' (unnumbered)
EXTRA = {
    'dinput': [(1, 'DirectInputCreateA'), (2, 'DirectInputCreateEx'), (3, 'DirectInputCreateW'),
               (4, 'DllCanUnloadNow'), (5, 'DllGetClassObject'), (6, 'DllRegisterServer'), (7, 'DllUnregisterServer')],
    'dinput8': [(1, 'DirectInput8Create'), (2, 'DllCanUnloadNow'), (3, 'DllGetClassObject'),
                (4, 'DllRegisterServer'), (5, 'DllUnregisterServer'), (6, 'GetdfDIJoystick')],
    # Win11 26100 recorded named ordinals (x64/x86 #137/#138 swap is in EXTRA_ARCH; #24/#142 are ordinal-only)
    'mscoree': [(17, 'InitErrors'), (18, 'PostError'), (19, 'InitSSAutoEnterThread'), (20, 'UpdateError'),
                (21, 'CloseCtrs'), (22, 'LoadStringRC'), (23, 'ReOpenMetaDataWithMemory'), (25, 'CollectCtrs'),
                (26, 'CorDllMainWorker'), (27, 'EEDllGetClassObjectFromClass'),
                (28, 'GetPrivateContextsPerfCounters'), (29, 'GetProcessExecutableHeap'), (30, 'GetStartupFlags'),
                (31, 'GetTargetForVTableEntry'), (32, 'GetTokenForVTableEntry'), (33, 'LogHelp_LogAssert'),
                (34, 'LogHelp_NoGuiOnAssert'), (35, 'LogHelp_TerminateOnAssert'), (36, 'OpenCtrs'),
                (37, 'SetTargetForVTableEntry'), (38, 'CLRCreateInstance'), (39, 'CallFunctionShim'),
                (40, 'ClrCreateManagedInstance'), (41, 'CoEEShutDownCOM'), (42, 'CoInitializeCor'),
                (43, 'CoInitializeEE'), (44, 'CoUninitializeCor'), (45, 'CoUninitializeEE'),
                (46, 'CorBindToCurrentRuntime'), (47, 'CorBindToRuntime'), (48, 'CorBindToRuntimeByCfg'),
                (49, 'CorBindToRuntimeByPath'), (50, 'CorBindToRuntimeByPathEx'), (51, 'CorBindToRuntimeEx'),
                (52, 'CorBindToRuntimeHost'), (53, 'CorExitProcess'), (54, 'CorGetSvc'), (55, 'CorIsLatestSvc'),
                (56, 'CorMarkThreadInThreadPool'), (57, 'CorTickleSvc'), (58, 'CreateConfigStream'),
                (59, 'CreateDebuggingInterfaceFromVersion'), (60, 'CreateInterface'), (61, 'DllCanUnloadNow'),
                (62, 'DllGetClassObject'), (63, 'DllRegisterServer'), (64, 'DllUnregisterServer'),
                (65, 'EEDllRegisterServer'), (66, 'EEDllUnregisterServer'), (67, 'GetAssemblyMDImport'),
                (68, 'GetCLRMetaHost'), (69, 'GetCORRequiredVersion'), (70, 'GetCORRootDirectory'),
                (71, 'GetCORSystemDirectory'), (72, 'GetCORVersion'), (73, 'GetCompileInfo'), (74, 'GetFileVersion'),
                (75, 'GetHashFromAssemblyFile'), (76, 'GetHashFromAssemblyFileW'), (77, 'GetHashFromBlob'),
                (78, 'GetHashFromFile'), (79, 'GetHashFromFileW'), (80, 'GetHashFromHandle'),
                (81, 'GetHostConfigurationFile'), (82, 'GetMetaDataInternalInterface'),
                (83, 'GetMetaDataInternalInterfaceFromPublic'), (84, 'GetMetaDataPublicInterfaceFromInternal'),
                (85, 'GetPermissionRequests'), (86, 'GetRealProcAddress'), (87, 'GetRequestedRuntimeInfo'),
                (88, 'GetRequestedRuntimeVersion'), (89, 'GetRequestedRuntimeVersionForCLSID'),
                (90, 'GetVersionFromProcess'), (91, 'GetXMLElement'), (92, 'GetXMLElementAttribute'),
                (93, 'GetXMLObject'), (94, 'IEE'), (95, 'LoadLibraryShim'), (96, 'LoadLibraryWithPolicyShim'),
                (97, 'LoadStringRCEx'), (98, 'LockClrVersion'), (99, 'MetaDataGetDispenser'), (100, 'ND_CopyObjDst'),
                (101, 'ND_CopyObjSrc'), (102, 'ND_RI2'), (103, 'ND_RI4'), (104, 'ND_RI8'), (105, 'ND_RU1'),
                (106, 'ND_WI2'), (107, 'ND_WI4'), (108, 'ND_WI8'), (109, 'ND_WU1'),
                (110, 'ReOpenMetaDataWithMemoryEx'), (111, 'RunDll32ShimW'), (112, 'RuntimeOSHandle'),
                (113, 'RuntimeOpenImage'), (114, 'RuntimeReleaseHandle'), (115, 'StrongNameCompareAssemblies'),
                (116, 'StrongNameErrorInfo'), (117, 'StrongNameFreeBuffer'), (118, 'StrongNameGetBlob'),
                (119, 'StrongNameGetBlobFromImage'), (120, 'StrongNameGetPublicKey'), (121, 'StrongNameHashSize'),
                (122, 'StrongNameKeyDelete'), (123, 'StrongNameKeyGen'), (124, 'StrongNameKeyGenEx'),
                (125, 'StrongNameKeyInstall'), (126, 'StrongNameSignatureGeneration'),
                (127, 'StrongNameSignatureGenerationEx'), (128, 'StrongNameSignatureSize'),
                (129, 'StrongNameSignatureVerification'), (130, 'StrongNameSignatureVerificationEx'),
                (131, 'StrongNameSignatureVerificationFromImage'), (132, 'StrongNameTokenFromAssembly'),
                (133, 'StrongNameTokenFromAssemblyEx'), (134, 'StrongNameTokenFromPublicKey'),
                (135, 'TranslateSecurityAttributes'), (136, '_CorDllMain'), (139, '_CorImageUnloading'),
                (140, '_CorValidateImage')],
    'shfolder': [(1, 'SHGetFolderPathA'), (2, 'SHGetFolderPathW')],
    'uxtheme': [(139, 'IsDarkModeAllowedForApp')],
    'wsock32': [(1000, 'WSApSetPostRoutine'), (1102, 'rcmd'), (1103, 'rexec'), (1104, 'rresvport'), (1105, 'sethostname'),
                (1106, 'dn_expand'), (1115, 'GetNameByTypeA'), (1116, 'GetNameByTypeW'), (1130, 'NPLoadNameSpaces')],
    'xinput1_1': [(2, 'XInputGetState'), (3, 'XInputSetState'), (4, 'XInputGetCapabilities'),
                  (5, 'XInputEnable'), (6, 'XInputGetDSoundAudioDeviceGuids')],
    'xinput1_2': [(2, 'XInputGetState'), (3, 'XInputSetState'), (4, 'XInputGetCapabilities'),
                  (5, 'XInputEnable'), (6, 'XInputGetDSoundAudioDeviceGuids')],
    'xinput9_1_0': [(2, 'XInputGetState'), (3, 'XInputSetState'), (4, 'XInputGetCapabilities'),
                    (5, 'XInputGetDSoundAudioDeviceGuids')],
}
# Arch-specific Win11 ordinals where x86-64 and i386 differ: dll -> (x64_rows, x86_rows)
EXTRA_ARCH = {
    'mscoree': (
        [(137, '_CorExeMain'), (138, '_CorExeMain2')],
        [(137, '_CorExeMain2'), (138, '_CorExeMain')],
    ),
}
for spec in sorted(sys.argv[2:]):
    raw_dll = os.path.basename(spec)[:-5].lower()
    dlls = [raw_dll[:-4], raw_dll] if raw_dll.endswith('.drv') else [raw_dll]
    spec_rows = []
    for line in open(spec, encoding='utf-8', errors='replace'):
        line = line.split('#', 1)[0].strip()
        m = re.match(r'^(\d+)\s+(\S+)\s+(.*)$', line)
        if not m:
            continue
        ordinal, rest = int(m.group(1)), m.group(3)
        toks = [t for t in re.split(r'\s+', rest) if t and not t.startswith('-')]
        if not toks:
            continue
        name = re.split(r'[(\s]', toks[0])[0]
        if name == '@':
            m2 = re.match(r'^@\([^)]*\)\s+(\S+)', ' '.join(toks))
            if not m2:
                continue
            tgt = m2.group(1)
            if '.exe16.' in tgt or '.dll16.' in tgt or tgt.lower().startswith(raw_dll + '_'):
                continue
            name = tgt.rsplit('.', 1)[-1]
        if name == 'DllMain' and '-private' in rest:
            continue
        if not re.match(r'^[A-Za-z_][A-Za-z0-9_@?$]*$', name):
            continue
        spec_rows.append((ordinal, name))
    for dll in dlls:
        combined = {}
        for o, n in spec_rows:
            combined.setdefault(o, n)
        for o, n in EXTRA.get(dll, ()):
            combined.setdefault(o, n)
        arch = EXTRA_ARCH.get(dll)
        if arch:
            x64_rows, x86_rows = arch
            arch_ords = {o for o, _ in x64_rows} | {o for o, _ in x86_rows}
            for o in arch_ords:
                combined.pop(o, None)
            first_arch = min(arch_ords)
            inserted = False
            for o, n in sorted(combined.items()):
                if not inserted and o > first_arch:
                    rows.append((dll, None, (x64_rows, x86_rows)))
                    inserted = True
                rows.append((dll, o, n))
            if not inserted:
                rows.append((dll, None, (x64_rows, x86_rows)))
        else:
            rows.extend((dll, o, n) for o, n in sorted(combined.items()))

with open(out, 'w') as f:
    f.write('/* generated by gen/gen_ordinals.py - (dll, ordinal) -> export name; do not edit */\n')
    n_out = 0
    for dll, ordinal, name in rows:
        if ordinal is None:
            x64_rows, x86_rows = name
            f.write('#ifdef __x86_64__\n')
            for o, n in x64_rows:
                f.write(f'{{ "{dll}", {o}, "{n}" }},\n')
            f.write('#else\n')
            for o, n in x86_rows:
                f.write(f'{{ "{dll}", {o}, "{n}" }},\n')
            f.write('#endif\n')
            n_out += max(len(x64_rows), len(x86_rows))
        else:
            f.write(f'{{ "{dll}", {ordinal}, "{name}" }},\n')
            n_out += 1
print(f'gen_ordinals: {n_out} ordinals from {len(sys.argv) - 2} DLLs')
