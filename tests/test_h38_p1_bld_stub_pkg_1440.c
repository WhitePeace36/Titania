/*
 * Hunt 38 P1/P2 regression test (H38-BLD-01..07):
 *   1. H38-BLD-05: ApiSetQueryApiSetPresenceEx / ApiSetQueryApiSetPresence / IsApiSetImplemented /
 *      dpapi!CryptUpdateProtectedState fault-safe guest reads/writes (no raw ns->Buffer deref or TOCTOU).
 *   2. H38-BLD-06: builtin_lookup_uncached ordinal recursion for wsock32 (#1101..#1120 -> mswsock)
 *      and combase WinRT ordinals (-> kernel32).
 *   3. H38-BLD-07: is_apiset_name() covers the 3 Win11 26100 prefixes in apiset_schema.inc
 *      (ext-ms-mf-pal-l2-1-1, ext-ms-win32-subsystem-query-l1-1-0, ext-ms-windowscore-deviceinfo-l1-1-0)
 *      without misclassifying non-contract api-*.dll files.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <setjmp.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} H38_USTR;

static void init_ustr(H38_USTR *u, const WCHAR *s)
{
    size_t n = wcslen(s);
    u->Length = (USHORT)(n * sizeof(WCHAR));
    u->MaximumLength = (USHORT)((n + 1) * sizeof(WCHAR));
    u->Buffer = (PWSTR)s;
}

static volatile LONG g_av_armed;
static volatile DWORD g_av_code;
static volatile ULONG_PTR g_av_type;
static volatile ULONG_PTR g_av_addr;
static jmp_buf g_av_jb;

static LONG CALLBACK h38_veh(EXCEPTION_POINTERS *ep)
{
    if (!g_av_armed || ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    g_av_armed = 0;
    g_av_code = ep->ExceptionRecord->ExceptionCode;
    g_av_type = ep->ExceptionRecord->NumberParameters >= 1 ? ep->ExceptionRecord->ExceptionInformation[0] : 99;
    g_av_addr = ep->ExceptionRecord->NumberParameters >= 2 ? ep->ExceptionRecord->ExceptionInformation[1] : 0;
    longjmp(g_av_jb, 1);
}

#define EXPECT_AV(expr, want_type, want_addr, msg) do { \
    g_av_code = 0; g_av_type = 99; g_av_addr = 0; \
    if (setjmp(g_av_jb) == 0) { g_av_armed = 1; (void)(expr); g_av_armed = 0; } \
    CHECK(g_av_code == EXCEPTION_ACCESS_VIOLATION && g_av_type == (ULONG_PTR)(want_type) && \
          ((ULONG_PTR)(want_addr) == (ULONG_PTR)-1 || g_av_addr == (ULONG_PTR)(want_addr)), \
          msg " (code=0x%lx type=%lu addr=0x%Ix)", \
          (unsigned long)g_av_code, (unsigned long)g_av_type, (size_t)g_av_addr); \
} while (0)

static void test_apiset_dpapi_fault_safety(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    HMODULE dp = LoadLibraryA("dpapi.dll");
    typedef LONG (WINAPI *fn_pres)(const H38_USTR *, BOOLEAN *);
    typedef LONG (WINAPI *fn_presex)(const H38_USTR *, BOOLEAN *, BOOLEAN *);
    typedef BOOL (WINAPI *fn_impl)(LPCSTR);
    typedef BOOL (WINAPI *fn_cup)(void *, const WCHAR *, DWORD, DWORD *, DWORD *);

    fn_pres pPres = (fn_pres)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresence");
    fn_presex pPresEx = (fn_presex)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    fn_impl pImpl = (fn_impl)(void *)GetProcAddress(kb ? kb : GetModuleHandleA("kernel32.dll"), "IsApiSetImplemented");
    fn_cup pCup = dp ? (fn_cup)(void *)GetProcAddress(dp, "CryptUpdateProtectedState") : NULL;
    CHECK(pPres && pPresEx && pImpl && pCup, "exports missing");
    if (!pPres || !pPresEx || !pImpl || !pCup) return;

    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc");
    if (!pages) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "PAGE_NOACCESS");
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc ro");
    if (!ro) { VirtualFree(pages, 0, MEM_RELEASE); return; }
    memset(ro, 0x5A, 4096);
    CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "PAGE_READONLY");

    PVOID vh = AddVectoredExceptionHandler(1, h38_veh);

    /* ApiSetQueryApiSetPresenceEx: unmapped ns raises read AV at ns and zeroes outputs */
    BOOLEAN ins = 0xAA, pres = 0xBB;
    EXPECT_AV(pPresEx((const H38_USTR *)(uintptr_t)0x1000, &ins, &pres), 0, 0x1000, "PresEx unmapped ns");
    CHECK(ins == FALSE && pres == FALSE, "PresEx unmapped ns zeroed outputs (%u,%u)", ins, pres);

    /* ApiSetQueryApiSetPresenceEx: valid ns with unmapped Buffer raises read AV at Buffer (no host SIGSEGV) */
    H38_USTR ubad = { 32, 32, (PWSTR)(uintptr_t)0x2000 };
    ins = 0xAA; pres = 0xBB;
    EXPECT_AV(pPresEx(&ubad, &ins, &pres), 0, 0x2000, "PresEx unmapped Buffer");
    CHECK(ins == FALSE && pres == FALSE, "PresEx unmapped Buffer zeroed outputs (%u,%u)", ins, pres);

    /* ApiSetQueryApiSetPresenceEx: Buffer straddling into PAGE_NOACCESS page raises read AV */
    WCHAR *straddle = (WCHAR *)(pages + 4096 - 16);
    memcpy(straddle, L"api-ms-w", 16);
    H38_USTR ustr = { 32, 32, straddle };
    ins = 0xAA; pres = 0xBB;
    EXPECT_AV(pPresEx(&ustr, &ins, &pres), 0, (uintptr_t)-1, "PresEx straddling Buffer");
    CHECK(ins == FALSE && pres == FALSE, "PresEx straddling Buffer zeroed outputs (%u,%u)", ins, pres);

    /* ApiSetQueryApiSetPresenceEx: read-only output pointers raise write AV */
    WCHAR wvalid[] = L"api-ms-win-core-synch-l1-2-0";
    H38_USTR uok;
    init_ustr(&uok, wvalid);
    EXPECT_AV(pPresEx(&uok, (BOOLEAN *)ro, &pres), 1, (uintptr_t)ro, "PresEx RO in_schema");
    EXPECT_AV(pPresEx(&uok, &ins, (BOOLEAN *)ro), 1, (uintptr_t)ro, "PresEx RO present");

    /* Valid hosted contract succeeds */
    ins = 0xAA; pres = 0xBB;
    CHECK(pPresEx(&uok, &ins, &pres) == 0 && ins == TRUE && pres == TRUE,
          "PresEx valid got ins=%u pres=%u", ins, pres);

    if (vh) RemoveVectoredExceptionHandler(vh);

    /* ApiSetQueryApiSetPresence: returns STATUS_ACCESS_VIOLATION on bad ptrs, never crashes */
    const LONG ST_AV = (LONG)0xC0000005;
    const LONG ST_INV = (LONG)0xC000000D;
    CHECK(pPres(&uok, NULL) == ST_INV, "Pres NULL present");
    CHECK(pPres(&uok, (BOOLEAN *)ro) == ST_AV, "Pres RO present");
    CHECK(pPres((const H38_USTR *)(uintptr_t)0x1000, &pres) == ST_AV, "Pres unmapped ns");
    CHECK(pPres(&ubad, &pres) == ST_AV, "Pres unmapped Buffer");
    CHECK(pPres(&ustr, &pres) == ST_AV, "Pres straddling Buffer");
    pres = 0xAA;
    CHECK(pPres(&uok, &pres) == 0 && pres == TRUE, "Pres valid");

    /* IsApiSetImplemented: bad/straddling pointers return FALSE without crashing */
    CHECK(pImpl(NULL) == FALSE, "IsApiSetImplemented NULL");
    CHECK(pImpl((LPCSTR)(uintptr_t)0x1000) == FALSE, "IsApiSetImplemented unmapped");
    memcpy(pages + 4096 - 16, "api-ms-win-core-", 16);
    CHECK(pImpl((LPCSTR)(pages + 4096 - 16)) == FALSE, "IsApiSetImplemented straddling");
    CHECK(pImpl("api-ms-win-core-synch-l1-2-0") == TRUE, "IsApiSetImplemented valid");

    /* dpapi!CryptUpdateProtectedState: fault-safe writes via tt_mem_writable + tt_probe_poke_copy */
    DWORD unc = 0xDEADBEEFu, rec = 0xCAFEBABEu;
    CHECK(pCup(NULL, NULL, 0, &unc, &rec) == TRUE && unc == 0 && rec == 0,
          "CryptUpdateProtectedState writable");
    CHECK(pCup(NULL, NULL, 0, (DWORD *)ro, (DWORD *)(ro + 4)) == TRUE,
          "CryptUpdateProtectedState RO outputs no crash");
    CHECK(pCup(NULL, NULL, 0, NULL, NULL) == TRUE, "CryptUpdateProtectedState NULL outputs");
    /* RW->RO straddling DWORD pointers must not partially clobber trailing bytes on the RW page */
    {
        BYTE *sr = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(sr != NULL, "VirtualAlloc straddle rw->ro");
        if (sr) {
            sr[4094] = 0xAB; sr[4095] = 0xCD;
            sr[4096] = 0x12; sr[4097] = 0x34;
            CHECK(VirtualProtect(sr + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO page 1");
            DWORD *str_p = (DWORD *)(sr + 4094);
            CHECK(pCup(NULL, NULL, 0, str_p, str_p) == TRUE, "CryptUpdateProtectedState RW->RO straddle");
            CHECK(sr[4094] == 0xAB && sr[4095] == 0xCD,
                  "CryptUpdateProtectedState RW->RO straddle clobbered RW page (0x%02x 0x%02x)",
                  (unsigned)sr[4094], (unsigned)sr[4095]);
            VirtualFree(sr, 0, MEM_RELEASE);
        }
    }

    VirtualFree(ro, 0, MEM_RELEASE);
    VirtualFree(pages, 0, MEM_RELEASE);
    FreeLibrary(dp);
}

static void test_ordinal_cross_dll_recursion(void)
{
    /* H38-BLD-06: wsock32 ordinals #1101..#1120 forward to mswsock */
    HMODULE ws = LoadLibraryA("wsock32.dll");
    CHECK(ws != NULL, "LoadLibraryA(wsock32.dll)");
    if (ws) {
        static const struct { WORD ord; const char *name; } ws_ords[] = {
            { 1101, "getnetbyname" }, { 1102, "rcmd" }, { 1103, "rexec" }, { 1104, "rresvport" },
            { 1105, "sethostname" }, { 1106, "dn_expand" }, { 1108, "s_perror" },
            { 1109, "GetAddressByNameA" }, { 1110, "GetAddressByNameW" },
            { 1111, "EnumProtocolsA" }, { 1112, "EnumProtocolsW" },
            { 1113, "GetTypeByNameA" }, { 1114, "GetTypeByNameW" },
            { 1115, "GetNameByTypeA" }, { 1116, "GetNameByTypeW" },
            { 1117, "SetServiceA" }, { 1118, "SetServiceW" },
            { 1119, "GetServiceA" }, { 1120, "GetServiceW" },
        };
        for (size_t i = 0; i < sizeof(ws_ords) / sizeof(ws_ords[0]); i++) {
            FARPROC by_ord = GetProcAddress(ws, MAKEINTRESOURCEA(ws_ords[i].ord));
            FARPROC by_name = GetProcAddress(ws, ws_ords[i].name);
            CHECK(by_ord != NULL && by_ord == by_name,
                  "wsock32 #%u (%s): ord=%p name=%p", ws_ords[i].ord, ws_ords[i].name, (void *)by_ord, (void *)by_name);
        }
        FreeLibrary(ws);
    }

    /* H38-BLD-06: combase WinRT ordinals forward to kernel32 */
    HMODULE cb = LoadLibraryA("combase.dll");
    CHECK(cb != NULL, "LoadLibraryA(combase.dll)");
    if (cb) {
        static const struct { WORD ord; const char *name; } cb_ords[] = {
#ifdef _WIN64
            { 542, "RoActivateInstance" },
            { 548, "RoGetActivationFactory" },
            { 558, "RoOriginateError" },
            { 559, "RoOriginateErrorW" },
            { 591, "WindowsCreateString" },
            { 593, "WindowsDeleteString" },
#else
            { 470, "RoActivateInstance" },
            { 476, "RoGetActivationFactory" },
            { 486, "RoOriginateError" },
            { 487, "RoOriginateErrorW" },
            { 515, "WindowsCreateString" },
            { 517, "WindowsDeleteString" },
#endif
        };
        for (size_t i = 0; i < sizeof(cb_ords) / sizeof(cb_ords[0]); i++) {
            FARPROC by_ord = GetProcAddress(cb, MAKEINTRESOURCEA(cb_ords[i].ord));
            FARPROC by_name = GetProcAddress(cb, cb_ords[i].name);
            CHECK(by_ord != NULL && by_ord == by_name,
                  "combase #%u (%s): ord=%p name=%p", cb_ords[i].ord, cb_ords[i].name, (void *)by_ord, (void *)by_name);
        }
        FreeLibrary(cb);
    }
}

static void test_apiset_win11_prefixes(void)
{
    /* H38-BLD-07: 3 Win11 26100 prefixes already in apiset_schema.inc must be recognized by is_apiset_name() */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef LONG (WINAPI *fn_presex)(const H38_USTR *, BOOLEAN *, BOOLEAN *);
    fn_presex pPresEx = (fn_presex)(void *)GetProcAddress(nt, "ApiSetQueryApiSetPresenceEx");
    CHECK(pPresEx != NULL, "ApiSetQueryApiSetPresenceEx missing");

    char tmp[MAX_PATH], dir[MAX_PATH], orig[MAX_PATH];
    CHECK(GetCurrentDirectoryA(sizeof orig, orig) > 0, "GetCurrentDirectoryA");
    CHECK(GetTempPathA(sizeof tmp, tmp) > 0, "GetTempPathA");
    snprintf(dir, sizeof dir, "%sh38_apiset_%lu", tmp, (unsigned long)GetCurrentProcessId());
    CHECK(CreateDirectoryA(dir, NULL) || GetLastError() == ERROR_ALREADY_EXISTS, "CreateDirectoryA");
    CHECK(SetCurrentDirectoryA(dir), "SetCurrentDirectoryA");

    static const struct { const char *a; const WCHAR *w; } contracts[] = {
        { "ext-ms-mf-pal-l2-1-1", L"ext-ms-mf-pal-l2-1-1" },
        { "ext-ms-win32-subsystem-query-l1-1-0", L"ext-ms-win32-subsystem-query-l1-1-0" },
        { "ext-ms-windowscore-deviceinfo-l1-1-0", L"ext-ms-windowscore-deviceinfo-l1-1-0" },
    };
    const char garbage[64] = "NOT_A_VALID_PE_FILE_FOR_H38_BLD_07";
    for (size_t i = 0; i < sizeof(contracts) / sizeof(contracts[0]); i++) {
        if (pPresEx) {
            H38_USTR u;
            init_ustr(&u, contracts[i].w);
            BOOLEAN ins = 0xAA, pres = 0xBB;
            LONG st = pPresEx(&u, &ins, &pres);
            CHECK(st == 0 && ins == TRUE && pres == FALSE,
                  "%s: PresEx st=0x%lx ins=%u pres=%u", contracts[i].a, (unsigned long)st, ins, pres);
        }
        /* Place a corrupt local file with the contract's DLL name in CWD:
         * if is_apiset_name() recognizes the contract, LoadLibraryA intercepts it and returns
         * ERROR_MOD_NOT_FOUND (126) instead of opening the local file (ERROR_BAD_EXE_FORMAT 193). */
        char fn[MAX_PATH];
        snprintf(fn, sizeof fn, "%s.dll", contracts[i].a);
        HANDLE hf = CreateFileA(fn, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(hf, garbage, sizeof garbage, &bw, NULL);
            CloseHandle(hf);
        }
        SetLastError(0);
        HMODULE h = LoadLibraryA(fn);
        DWORD gle = GetLastError();
        CHECK(h == NULL && gle == ERROR_MOD_NOT_FOUND,
              "%s: LoadLibraryA h=%p gle=%lu (want NULL, 126)", fn, (void *)h, (unsigned long)gle);
        if (h) FreeLibrary(h);
        DeleteFileA(fn);
    }

    /* Non-contract DLL starting with api- (no -l<M>-<m> suffix) MUST still resolve on disk (ERROR_BAD_EXE_FORMAT 193) */
    {
        const char *nonc = "api-noncontract-h38.dll";
        HANDLE hf = CreateFileA(nonc, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        if (hf != INVALID_HANDLE_VALUE) {
            DWORD bw = 0;
            WriteFile(hf, garbage, sizeof garbage, &bw, NULL);
            CloseHandle(hf);
        }
        SetLastError(0);
        HMODULE h = LoadLibraryA(nonc);
        DWORD gle = GetLastError();
        CHECK(h == NULL && gle == ERROR_BAD_EXE_FORMAT,
              "%s: non-contract LoadLibraryA h=%p gle=%lu (want NULL, 193)", nonc, (void *)h, (unsigned long)gle);
        if (h) FreeLibrary(h);
        DeleteFileA(nonc);
    }

    SetCurrentDirectoryA(orig);
    RemoveDirectoryA(dir);
}

int main(void)
{
    test_apiset_dpapi_fault_safety();
    test_ordinal_cross_dll_recursion();
    test_apiset_win11_prefixes();
    if (!g_fail) printf("TEST_H38_P1_BLD_STUB_PKG_1440 OK\n");
    return g_fail != 0;
}
