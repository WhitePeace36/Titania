/*
 * Wave 861 regression test: Synthetic PE EAT Overhaul
 *   1. src/ordinals.inc & src/ordinals_win26100.cpp fixes:
 *      - kernel32 #1..#96 populated (no Win95 VxDCall 96-ordinal shift)
 *      - rasapi32 #500..#569 bogus ordinals removed
 *      - combase #205..#224 and dbghelp #1111..#1114 present on both x64 and x86
 *      - secur32 #1/#2 bogus ordinals removed (alphabetical forwarders to sspicli)
 *   2. Generic !is_code() DATA exports in synthetic PE EAT:
 *      - Present in IMAGE_EXPORT_DIRECTORY inside non-executable .data section
 *      - GetProcAddress returns live readable host data addresses (never code thunks)
 *      - riched20/msftedit data ordinals #2,#3,#5,#6,#7 present in EAT
 *   3. Data-driven PE EAT forwarders (named + ordinal-only):
 *      - Real forwarder strings inside DIR_EXPORT resolving cleanly via GetProcAddress
 *        and matching target DLL pointer identity on both x64 and x86
 *   4. kernel32 AppPolicyGet*, NtVdm64CreateProcessInternalW, and satellite hygiene:
 *      - All 6 AppPolicyGet* forward kernel32 -> kernelbase and return ERROR_SUCCESS
 *      - NtVdm64CreateProcessInternalW present in kernel32
 *      - Satellite exports (sspi/wts/dxva2/winrt/dsrole/bcryptprimitives) excluded from kernel32 EAT
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: " #c " ", __LINE__); \
        printf("" __VA_ARGS__); \
        printf("\n"); \
        fails++; \
    } \
} while (0)

static const IMAGE_EXPORT_DIRECTORY *get_eat(HMODULE mod, DWORD *dir_rva, DWORD *dir_size, const IMAGE_NT_HEADERS **nt_out)
{
    const BYTE *b = (const BYTE *)mod;
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    if (!b || dos->e_magic != IMAGE_DOS_SIGNATURE) return NULL;
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(b + dos->e_lfanew);
    if (nt->Signature != IMAGE_NT_SIGNATURE) return NULL;
    const IMAGE_DATA_DIRECTORY *dd = &nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!dd->VirtualAddress || !dd->Size) return NULL;
    if (dir_rva) *dir_rva = dd->VirtualAddress;
    if (dir_size) *dir_size = dd->Size;
    if (nt_out) *nt_out = nt;
    return (const IMAGE_EXPORT_DIRECTORY *)(b + dd->VirtualAddress);
}

static int eat_find_name_rva(HMODULE mod, const char *name, DWORD *out_rva, const char **out_fwd)
{
    DWORD drva = 0, dsz = 0;
    const IMAGE_EXPORT_DIRECTORY *ed = get_eat(mod, &drva, &dsz, NULL);
    if (!ed) return 0;
    const BYTE *b = (const BYTE *)mod;
    const DWORD *names = (const DWORD *)(b + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(b + ed->AddressOfNameOrdinals);
    const DWORD *funcs = (const DWORD *)(b + ed->AddressOfFunctions);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (strcmp((const char *)(b + names[i]), name) == 0) {
            DWORD rva = funcs[ords[i]];
            if (out_rva) *out_rva = rva;
            if (out_fwd) *out_fwd = (rva >= drva && rva < drva + dsz) ? (const char *)(b + rva) : NULL;
            return 1;
        }
    }
    return 0;
}

static int eat_find_ord_rva(HMODULE mod, WORD ord, DWORD *out_rva, const char **out_fwd)
{
    DWORD drva = 0, dsz = 0;
    const IMAGE_EXPORT_DIRECTORY *ed = get_eat(mod, &drva, &dsz, NULL);
    if (!ed || ord < ed->Base || (DWORD)(ord - ed->Base) >= ed->NumberOfFunctions) return 0;
    const BYTE *b = (const BYTE *)mod;
    const DWORD *funcs = (const DWORD *)(b + ed->AddressOfFunctions);
    DWORD rva = funcs[ord - ed->Base];
    if (!rva) return 0;
    if (out_rva) *out_rva = rva;
    if (out_fwd) *out_fwd = (rva >= drva && rva < drva + dsz) ? (const char *)(b + rva) : NULL;
    return 1;
}

static int rva_is_nonexec_data(HMODULE mod, DWORD rva)
{
    DWORD drva = 0, dsz = 0;
    const IMAGE_NT_HEADERS *nt = NULL;
    if (!get_eat(mod, &drva, &dsz, &nt) || !nt) return 0;
    if (rva >= drva && rva < drva + dsz) return 0; /* forwarder, not data */
    const IMAGE_SECTION_HEADER *sec = IMAGE_FIRST_SECTION(nt);
    for (WORD i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        DWORD va = sec[i].VirtualAddress;
        DWORD vsz = sec[i].Misc.VirtualSize ? sec[i].Misc.VirtualSize : sec[i].SizeOfRawData;
        if (rva >= va && rva < va + vsz)
            return (sec[i].Characteristics & IMAGE_SCN_MEM_EXECUTE) == 0;
    }
    return 0;
}

static void test_ordinals(void)
{
    /* kernel32: no Win95 VxDCall shift (#1..#96 all populated, NumberOfFunctions == NumberOfNames) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    const IMAGE_EXPORT_DIRECTORY *ked = get_eat(k32, NULL, NULL, NULL);
    CHECK(ked != NULL && ked->Base == 1, "kernel32 EAT");
    if (ked) {
        CHECK(ked->NumberOfFunctions == ked->NumberOfNames,
              "kernel32 nfuncs=%lu nnames=%lu", (unsigned long)ked->NumberOfFunctions, (unsigned long)ked->NumberOfNames);
        DWORD non_zero = 0;
        for (WORD o = 1; o <= 96; o++) {
            DWORD rva = 0;
            if (eat_find_ord_rva(k32, o, &rva, NULL)) non_zero++;
        }
        CHECK(non_zero == 96, "kernel32 #1..#96 populated=%lu", (unsigned long)non_zero);
        const char *fwd1 = NULL;
        CHECK(eat_find_ord_rva(k32, 1, NULL, &fwd1) && fwd1 && !_stricmp(fwd1, "NTDLL.RtlAcquireSRWLockExclusive"),
              "kernel32 #1 fwd=%s", fwd1 ? fwd1 : "(null)");
    }

    /* rasapi32: no bogus #500..#569 ordinals */
    HMODULE ras = LoadLibraryA("rasapi32.dll");
    CHECK(ras != NULL, "load rasapi32");
    if (ras) {
        const IMAGE_EXPORT_DIRECTORY *red = get_eat(ras, NULL, NULL, NULL);
        CHECK(red && red->NumberOfFunctions == red->NumberOfNames && red->NumberOfFunctions < 500,
              "rasapi32 nfuncs=%lu nnames=%lu", red ? (unsigned long)red->NumberOfFunctions : 0,
              red ? (unsigned long)red->NumberOfNames : 0);
        CHECK(GetProcAddress(ras, MAKEINTRESOURCEA(500)) == NULL, "rasapi32 #500 absent");
    }

    /* combase #205..#224 present on both x64 and x86 */
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "load combase");
    if (cb) {
        for (WORD o = 205; o <= 224; o++) {
            CHECK(eat_find_ord_rva(cb, o, NULL, NULL) && GetProcAddress(cb, MAKEINTRESOURCEA(o)) != NULL,
                  "combase #%u missing", o);
        }
    }

    /* dbghelp #1111..#1114 present on both x64 and x86 */
    HMODULE dbg = LoadLibraryA("dbghelp.dll");
    CHECK(dbg != NULL, "load dbghelp");
    if (dbg) {
        for (WORD o = 1111; o <= 1114; o++) {
            CHECK(eat_find_ord_rva(dbg, o, NULL, NULL) && GetProcAddress(dbg, MAKEINTRESOURCEA(o)) != NULL,
                  "dbghelp #%u missing", o);
        }
    }

    /* secur32: bogus #1/#2 removed -> #1 forwards to sspicli.AcceptSecurityContext */
    HMODULE sec = LoadLibraryA("secur32.dll");
    CHECK(sec != NULL, "load secur32");
    if (sec) {
        const char *fwd = NULL;
        CHECK(eat_find_ord_rva(sec, 1, NULL, &fwd) && fwd && !_stricmp(fwd, "sspicli.AcceptSecurityContext"),
              "secur32 #1 fwd=%s", fwd ? fwd : "(null)");
    }
}

static void test_data_exports(void)
{
    static const struct { const char *dll, *sym; } data_syms[] = {
        { "msvcrt.dll",     "_iob" },
        { "msvcrt.dll",     "__argc" },
        { "msvcrt.dll",     "_acmdln" },
        { "ntdll.dll",      "NlsAnsiCodePage" },
        { "aclui.dll",      "IID_ISecurityInformation" },
        { "msftedit.dll",   "IID_ITextServices" },
        { "riched20.dll",   "IID_ITextServices" },
        { "rpcrt4.dll",     "NdrTypeFlags" },
        { "winsqlite3.dll", "sqlite3_version" },
    };
    for (size_t i = 0; i < sizeof(data_syms) / sizeof(data_syms[0]); i++) {
        HMODULE m = LoadLibraryA(data_syms[i].dll);
        CHECK(m != NULL, "load %s", data_syms[i].dll);
        if (!m) continue;
        DWORD rva = 0;
        const char *fwd = NULL;
        CHECK(eat_find_name_rva(m, data_syms[i].sym, &rva, &fwd) && !fwd,
              "%s!%s in EAT", data_syms[i].dll, data_syms[i].sym);
        CHECK(rva_is_nonexec_data(m, rva), "%s!%s RVA %#lx in non-exec section",
              data_syms[i].dll, data_syms[i].sym, (unsigned long)rva);
        void *p = (void *)GetProcAddress(m, data_syms[i].sym);
        CHECK(p != NULL, "%s!%s GetProcAddress", data_syms[i].dll, data_syms[i].sym);
        if (p) {
            /* Must be readable data, not an executable code thunk */
            MEMORY_BASIC_INFORMATION mbi;
            CHECK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi &&
                  !(mbi.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)),
                  "%s!%s prot=%#lx is non-exec", data_syms[i].dll, data_syms[i].sym, (unsigned long)mbi.Protect);
        }
    }

    /* Verify live data readability on ntdll!NlsAnsiCodePage and winsqlite3!sqlite3_version */
    USHORT *acp = (USHORT *)(void *)GetProcAddress(GetModuleHandleA("ntdll.dll"), "NlsAnsiCodePage");
    CHECK(acp && *acp != 0, "NlsAnsiCodePage=%u", acp ? *acp : 0);
    const char *sqv = (const char *)(void *)GetProcAddress(LoadLibraryA("winsqlite3.dll"), "sqlite3_version");
    CHECK(sqv && sqv[0] >= '3' && sqv[0] <= '9', "sqlite3_version=%s", sqv ? sqv : "(null)");

    /* riched20 data ordinals #2,#3,#5,#6,#7 in EAT */
    HMODULE re20 = LoadLibraryA("riched20.dll");
    if (re20) {
        static const WORD rords[] = { 2, 3, 5, 6, 7 };
        for (size_t i = 0; i < sizeof(rords) / sizeof(rords[0]); i++) {
            DWORD rva = 0;
            CHECK(eat_find_ord_rva(re20, rords[i], &rva, NULL) && rva_is_nonexec_data(re20, rva),
                  "riched20 #%u data RVA", rords[i]);
        }
    }

    /* Windows 11 10.0.26100's msvcrt.dll does not export it (no such row in tests/win_oracle/q1440 q1440_exports_*.tsv) */
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    SetLastError(0);
    CHECK(crt && GetProcAddress(crt, "??_7type_info@@6B@") == NULL && GetLastError() == ERROR_PROC_NOT_FOUND, "msvcrt type_info vtable via GPA");
    CHECK(crt && !eat_find_name_rva(crt, "??_7type_info@@6B@", NULL, NULL), "msvcrt type_info omitted from EAT");
}

static void test_forwarders(void)
{
    static const struct { const char *src_dll, *src_sym, *tgt_dll, *tgt_sym; } named_fwds[] = {
        { "kernel32.dll",  "GetCurrentProcessorNumber",    "ntdll.dll",      "RtlGetCurrentProcessorNumber" },
        { "kernel32.dll",  "AppPolicyGetClrCompat",        "kernelbase.dll", "AppPolicyGetClrCompat" },
        { "ole32.dll",     "CoInitializeEx",               "combase.dll",    "CoInitializeEx" },
        { "ncrypt.dll",    "BCryptOpenAlgorithmProvider",  "bcrypt.dll",     "BCryptOpenAlgorithmProvider" },
        { "netapi32.dll",  "NetApiBufferFree",             "netutils.dll",   "NetApiBufferFree" },
        { "advapi32.dll",  "EventRegister",                "ntdll.dll",      "EtwEventRegister" },
        { "wsock32.dll",   "accept",                       "ws2_32.dll",     "accept" },
        { "usp10.dll",     "ScriptFreeCache",              "gdi32.dll",      "ScriptFreeCache" },
        { "slc.dll",       "SLClose",                      "sppc.dll",       "SLClose" },
        { "lz32.dll",      "LZClose",                      "kernel32.dll",   "LZClose" },
        { "xaudio2_8.dll", "XAudio2Create",                "xaudio2_9.dll",  "XAudio2Create" },
        { "bthprops.cpl",  "BluetoothFindFirstRadio",      "bluetoothapis.dll", "BluetoothFindFirstRadio" },
        { "bthprops.cpl",  "BluetoothEnableDiscovery",     "bluetoothapis.dll", "BluetoothEnableDiscovery" },
    };
    for (size_t i = 0; i < sizeof(named_fwds) / sizeof(named_fwds[0]); i++) {
        HMODULE sm = LoadLibraryA(named_fwds[i].src_dll);
        HMODULE tm = LoadLibraryA(named_fwds[i].tgt_dll);
        CHECK(sm && tm, "load %s / %s", named_fwds[i].src_dll, named_fwds[i].tgt_dll);
        if (!sm || !tm) continue;
        const char *fwd = NULL;
        CHECK(eat_find_name_rva(sm, named_fwds[i].src_sym, NULL, &fwd) && fwd != NULL,
              "%s!%s is PE EAT forwarder", named_fwds[i].src_dll, named_fwds[i].src_sym);
        FARPROC sp = GetProcAddress(sm, named_fwds[i].src_sym);
        FARPROC tp = GetProcAddress(tm, named_fwds[i].tgt_sym);
        CHECK(sp != NULL && sp == tp, "%s!%s (%p) == %s!%s (%p)",
              named_fwds[i].src_dll, named_fwds[i].src_sym, (void *)sp,
              named_fwds[i].tgt_dll, named_fwds[i].tgt_sym, (void *)tp);
    }

    /* Ordinal-only forwarders (shlwapi, shell32, wsock32, xaudio2_8) */
    static const struct { const char *src_dll; WORD ord; const char *tgt_dll, *tgt_sym; } ord_fwds[] = {
        { "shlwapi.dll",   100, "user32.dll",    "LoadAcceleratorsW" },
        { "shlwapi.dll",   105, "kernel32.dll",  "LoadLibraryExW" },
        { "shell32.dll",   145, "shlwapi.dll",   "PathFindOnPathW" },
        { "wsock32.dll",     1, "ws2_32.dll",    "accept" },
        { "xaudio2_8.dll",   1, "xaudio2_9.dll", "XAudio2Create" },
    };
    for (size_t i = 0; i < sizeof(ord_fwds) / sizeof(ord_fwds[0]); i++) {
        HMODULE sm = LoadLibraryA(ord_fwds[i].src_dll);
        HMODULE tm = LoadLibraryA(ord_fwds[i].tgt_dll);
        CHECK(sm && tm, "load %s / %s", ord_fwds[i].src_dll, ord_fwds[i].tgt_dll);
        if (!sm || !tm) continue;
        const char *fwd = NULL;
        CHECK(eat_find_ord_rva(sm, ord_fwds[i].ord, NULL, &fwd) && fwd != NULL,
              "%s#%u is PE EAT forwarder", ord_fwds[i].src_dll, ord_fwds[i].ord);
        FARPROC sp = GetProcAddress(sm, MAKEINTRESOURCEA(ord_fwds[i].ord));
        FARPROC tp = GetProcAddress(tm, ord_fwds[i].tgt_sym);
        CHECK(sp != NULL && sp == tp, "%s#%u (%p) == %s!%s (%p)",
              ord_fwds[i].src_dll, ord_fwds[i].ord, (void *)sp,
              ord_fwds[i].tgt_dll, ord_fwds[i].tgt_sym, (void *)tp);
    }

    /* Live call through forwarded function pointer (netapi32!NetApiBufferFree) */
    DWORD (WINAPI *pNetFree)(void *) = (void *)GetProcAddress(LoadLibraryA("netapi32.dll"), "NetApiBufferFree");
    CHECK(pNetFree && pNetFree(NULL) == ERROR_SUCCESS, "live call netapi32!NetApiBufferFree(NULL)");
}

static void test_kernel32_hygiene(void)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE kb = LoadLibraryA("kernelbase.dll");
    CHECK(k32 && kb, "kernel32/kernelbase handles");
    if (!k32 || !kb) return;

    /* All 6 AppPolicyGet* exported by kernel32 as forwarders to kernelbase */
    static const char *const app_policies[] = {
        "AppPolicyGetClrCompat",
        "AppPolicyGetCreateFileAccess",
        "AppPolicyGetLifecycleManagement",
        "AppPolicyGetProcessTerminationMethod",
        "AppPolicyGetShowDeveloperDiagnostic",
        "AppPolicyGetThreadInitializationType",
    };
    for (size_t i = 0; i < sizeof(app_policies) / sizeof(app_policies[0]); i++) {
        const char *fwd = NULL;
        CHECK(eat_find_name_rva(k32, app_policies[i], NULL, &fwd) && fwd != NULL,
              "kernel32!%s forwarded", app_policies[i]);
        LONG (WINAPI *pK32)(HANDLE, int *) = (void *)GetProcAddress(k32, app_policies[i]);
        LONG (WINAPI *pKB)(HANDLE, int *) = (void *)GetProcAddress(kb, app_policies[i]);
        CHECK(pK32 != NULL && pK32 == pKB, "kernel32!%s == kernelbase", app_policies[i]);
        int val = -1;
        if (pK32) CHECK(pK32((HANDLE)(LONG_PTR)-6, &val) == ERROR_SUCCESS, "%s call", app_policies[i]);
    }

    /* NtVdm64CreateProcessInternalW present in kernel32 */
    CHECK(eat_find_name_rva(k32, "NtVdm64CreateProcessInternalW", NULL, NULL) &&
          GetProcAddress(k32, "NtVdm64CreateProcessInternalW") != NULL,
          "kernel32!NtVdm64CreateProcessInternalW");

    /* Satellite exports must NOT pollute kernel32 EAT */
    static const char *const no_pollute[] = {
        "AcceptSecurityContext", "AcquireCredentialsHandleW", "WTSCloseServer",
        "DXVA2CreateDirect3DDeviceManager9", "RoInitialize", "DsRoleFreeMemory",
        "ProcessPrng", "SystemFunction036", "GetUserNameW",
    };
    for (size_t i = 0; i < sizeof(no_pollute) / sizeof(no_pollute[0]); i++) {
        CHECK(!eat_find_name_rva(k32, no_pollute[i], NULL, NULL) &&
              GetProcAddress(k32, no_pollute[i]) == NULL,
              "kernel32!%s must not pollute kernel32", no_pollute[i]);
    }
    /* Real kernel32 WTS export stays present */
    CHECK(eat_find_name_rva(k32, "WTSGetActiveConsoleSessionId", NULL, NULL) &&
          GetProcAddress(k32, "WTSGetActiveConsoleSessionId") != NULL,
          "kernel32!WTSGetActiveConsoleSessionId kept");
}

int main(void)
{
    test_ordinals();
    test_data_exports();
    test_forwarders();
    test_kernel32_hygiene();
    if (!fails) printf("WAVE_861 OK\n");
    return fails ? 1 : 0;
}
