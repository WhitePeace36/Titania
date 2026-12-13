/*
 * tests/wave_889.c: Win11 10.0.26100 Oracle Pass 28 parity regressions (x64 & x86).
 *   1. PAGE_EXECUTE is readable (IsBadReadPtr == 0, VirtualQuery still PAGE_EXECUTE)
 *   2. VirtualProtect / VirtualProtectEx with lpflOldProtect on PAGE_GUARD -> GLE 0x80000001 + consumes guard
 *   3. LdrGetDllHandleEx with NULL DllHandle -> STATUS_SUCCESS for loaded module
 *   4. EnumResource{Types,Names}Ex{W,A} NULL callback -> ERROR_NOACCESS on builtin/rsrc module, 0x714 on non-rsrc
 *   5. CoCreateInstanceFromApp bad CLSCTX -> E_INVALIDARG even when COM initialized
 *   6. CoSetState no-op returning S_OK without AddRef/Release; CoGetState -> S_FALSE
 *   7. GetCPInfoExW/A(CP_UTF8, 1, ...) succeeds while non-UTF8 bad flag still -> ERROR_INVALID_FLAGS
 *   8. InternetCrackUrlW(ICU_DECODE) non-ASCII invalid UTF-8 (%FF) -> len=13, GLE=0x459, raw decoded bytes
 *   9. CryptCATPutMemberInfo oversized cbSIPIndirectData on 4 KiB page -> succeeds safely
 *  10. (x64) ProcessInstrumentationCallback fires on KiUserExceptionDispatcher for PAGE_GUARD fault
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;

#define CHK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { const GUID *pIID; void *pItf; HRESULT hr; } MQI_;

typedef struct {
    void **vtbl;
    LONG refs;
    LONG addref_cnt;
    LONG rel_cnt;
} MIN_UNK_;

static const GUID k_iid_unk = { 0, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID k_clsid_dummy = { 0x88900001u, 0x8892u, 0x8893u, { 1, 2, 3, 4, 5, 6, 7, 8 } };

static HRESULT WINAPI unk_qi(void *self, const GUID *iid, void **out)
{
    MIN_UNK_ *u = (MIN_UNK_ *)self;
    if (!out) return E_POINTER;
    if (iid && memcmp(iid, &k_iid_unk, sizeof(GUID)) == 0) {
        u->refs++;
        u->addref_cnt++;
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI unk_ar(void *self)
{
    MIN_UNK_ *u = (MIN_UNK_ *)self;
    u->addref_cnt++;
    return (ULONG)(++u->refs);
}
static ULONG WINAPI unk_rl(void *self)
{
    MIN_UNK_ *u = (MIN_UNK_ *)self;
    u->rel_cnt++;
    return (ULONG)(--u->refs);
}

static void test_vm_parity(void)
{
    /* 1. PAGE_EXECUTE is readable on Win11 x64/x86 */
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHK(p != NULL, "VirtualAlloc p");
    if (p) {
        *(volatile DWORD *)p = 0x12345678u;
        DWORD oldp = 0;
        CHK(VirtualProtect(p, 4096, PAGE_EXECUTE, &oldp) && oldp == PAGE_READWRITE, "VP->PAGE_EXECUTE");
        MEMORY_BASIC_INFORMATION mbi;
        memset(&mbi, 0, sizeof mbi);
        CHK(VirtualQuery(p, &mbi, sizeof mbi) == sizeof mbi && mbi.Protect == PAGE_EXECUTE,
            "VQ PAGE_EXECUTE got 0x%lx", (unsigned long)mbi.Protect);
        CHK(!IsBadReadPtr(p, 1), "IsBadReadPtr(PAGE_EXECUTE) must be 0");
        CHK(*(volatile DWORD *)p == 0x12345678u, "direct read of PAGE_EXECUTE");
        CHK(VirtualProtect(p, 4096, PAGE_NOACCESS, &oldp) && oldp == PAGE_EXECUTE, "VP->PAGE_NOACCESS");
        CHK(IsBadReadPtr(p, 1), "IsBadReadPtr(PAGE_NOACCESS) must be 1");
        VirtualFree(p, 0, MEM_RELEASE);
    }

    /* 2. VirtualProtect & VirtualProtectEx with lpflOldProtect on PAGE_GUARD */
    void *t = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHK(t != NULL && gp != NULL, "VirtualAlloc t/gp");
    if (t && gp) {
        DWORD tmp = 0;
        CHK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &tmp), "arm guard 1");
        SetLastError(0x5A5A5A5Au);
        BOOL ok = VirtualProtect(t, 4096, PAGE_READONLY, (PDWORD)gp);
        DWORD gle = GetLastError();
        MEMORY_BASIC_INFORMATION tmbi, gmbi;
        memset(&tmbi, 0, sizeof tmbi);
        memset(&gmbi, 0, sizeof gmbi);
        VirtualQuery(t, &tmbi, sizeof tmbi);
        VirtualQuery(gp, &gmbi, sizeof gmbi);
        CHK(!ok && gle == 0x80000001u, "VP guard old: ok=%d gle=0x%lx", ok, (unsigned long)gle);
        CHK(tmbi.Protect == PAGE_READWRITE && gmbi.Protect == PAGE_READWRITE,
            "VP guard old prots: t=0x%lx g=0x%lx", (unsigned long)tmbi.Protect, (unsigned long)gmbi.Protect);

        CHK(VirtualProtect(gp, 4096, PAGE_READWRITE | PAGE_GUARD, &tmp), "arm guard 2");
        SetLastError(0x5A5A5A5Au);
        ok = VirtualProtectEx(GetCurrentProcess(), t, 4096, PAGE_READONLY, (PDWORD)gp);
        gle = GetLastError();
        VirtualQuery(t, &tmbi, sizeof tmbi);
        VirtualQuery(gp, &gmbi, sizeof gmbi);
        CHK(!ok && gle == 0x80000001u && tmbi.Protect == PAGE_READWRITE && gmbi.Protect == PAGE_READWRITE,
            "VPEx guard old: ok=%d gle=0x%lx t=0x%lx g=0x%lx",
            ok, (unsigned long)gle, (unsigned long)tmbi.Protect, (unsigned long)gmbi.Protect);
    }
    if (t) VirtualFree(t, 0, MEM_RELEASE);
    if (gp) VirtualFree(gp, 0, MEM_RELEASE);
}

static void test_ldr_get_dll_handle_ex(void)
{
    typedef LONG (NTAPI *fn_LdrGDHE)(ULONG, PWSTR, PULONG, const USTR_ *, HMODULE *);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_LdrGDHE pLdrEx = (fn_LdrGDHE)(void *)GetProcAddress(nt, "LdrGetDllHandleEx");
    CHK(pLdrEx != NULL, "LdrGetDllHandleEx export");
    if (!pLdrEx) return;

    WCHAR ntdll_w[] = L"ntdll.dll";
    WCHAR missing_w[] = L"definitely_missing_wave889_xyz.dll";
    USTR_ us_ok = { (USHORT)(wcslen(ntdll_w) * 2), (USHORT)((wcslen(ntdll_w) + 1) * 2), ntdll_w };
    USTR_ us_no = { (USHORT)(wcslen(missing_w) * 2), (USHORT)((wcslen(missing_w) + 1) * 2), missing_w };
    HMODULE h = NULL;
    CHK(pLdrEx(0x2u, NULL, NULL, &us_ok, NULL) == 0, "LdrGetDllHandleEx(PIN, NULL out) loaded");
    CHK(pLdrEx(0x1u, NULL, NULL, &us_ok, NULL) == 0, "LdrGetDllHandleEx(UNCHANGED, NULL out) loaded");
    CHK((DWORD)pLdrEx(0x1u, NULL, NULL, &us_no, NULL) == 0xC0000135u, "LdrGetDllHandleEx(NULL out) missing");
    CHK((DWORD)pLdrEx(0x3u, NULL, NULL, &us_ok, &h) == 0xC000000Du, "LdrGetDllHandleEx(0x3) invalid");
    CHK((DWORD)pLdrEx(0x80u, NULL, NULL, &us_ok, &h) == 0xC000000Du, "LdrGetDllHandleEx(0x80) invalid");
}

static void test_enum_res_ex_null_cb(void)
{
    typedef BOOL (WINAPI *fn_ERTW)(HMODULE, void *, LONG_PTR, DWORD, WORD);
    typedef BOOL (WINAPI *fn_ERTA)(HMODULE, void *, LONG_PTR, DWORD, WORD);
    typedef BOOL (WINAPI *fn_ERNW)(HMODULE, LPCWSTR, void *, LONG_PTR, DWORD, WORD);
    typedef BOOL (WINAPI *fn_ERNA)(HMODULE, LPCSTR, void *, LONG_PTR, DWORD, WORD);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE sh = LoadLibraryA("shell32.dll");
    fn_ERTW pERTW = (fn_ERTW)(void *)GetProcAddress(k32, "EnumResourceTypesExW");
    fn_ERTA pERTA = (fn_ERTA)(void *)GetProcAddress(k32, "EnumResourceTypesExA");
    fn_ERNW pERNW = (fn_ERNW)(void *)GetProcAddress(k32, "EnumResourceNamesExW");
    fn_ERNA pERNA = (fn_ERNA)(void *)GetProcAddress(k32, "EnumResourceNamesExA");
    CHK(sh && pERTW && pERTA && pERNW && pERNA, "EnumResource*Ex exports");
    if (!sh || !pERTW || !pERTA || !pERNW || !pERNA) return;

    SetLastError(0);
    CHK(!pERTW(sh, NULL, 0, 1u, 0) && GetLastError() == ERROR_NOACCESS, "ERTW null cb gle=%lu", GetLastError());
    SetLastError(0);
    CHK(!pERTA(sh, NULL, 0, 1u, 0) && GetLastError() == ERROR_NOACCESS, "ERTA null cb gle=%lu", GetLastError());
    SetLastError(0);
    CHK(!pERNW(sh, MAKEINTRESOURCEW(16), NULL, 0, 1u, 0) && GetLastError() == ERROR_NOACCESS, "ERNW null cb gle=%lu", GetLastError());
    SetLastError(0);
    CHK(!pERNA(sh, MAKEINTRESOURCEA(16), NULL, 0, 1u, 0) && GetLastError() == ERROR_NOACCESS, "ERNA null cb gle=%lu", GetLastError());

    /* Invalid handle still returns ERROR_RESOURCE_DATA_NOT_FOUND (0x714) */
    SetLastError(0);
    CHK(!pERTW((HMODULE)INVALID_HANDLE_VALUE, NULL, 0, 1u, 0) && GetLastError() == 0x714u,
        "ERTW bad handle gle=%lu", GetLastError());
}

static void test_com_parity(void)
{
    typedef HRESULT (WINAPI *fn_CoInitEx)(void *, DWORD);
    typedef void    (WINAPI *fn_CoUninit)(void);
    typedef HRESULT (WINAPI *fn_CCFA)(const GUID *, void *, DWORD, void *, DWORD, MQI_ *);
    typedef HRESULT (WINAPI *fn_CoSetState)(void *);
    typedef HRESULT (WINAPI *fn_CoGetState)(void **);

    HMODULE ole = LoadLibraryA("ole32.dll");
    CHK(ole != NULL, "LoadLibrary ole32");
    if (!ole) return;
    fn_CoInitEx pInit = (fn_CoInitEx)(void *)GetProcAddress(ole, "CoInitializeEx");
    fn_CoUninit pUninit = (fn_CoUninit)(void *)GetProcAddress(ole, "CoUninitialize");
    fn_CCFA pCCFA = (fn_CCFA)(void *)GetProcAddress(ole, "CoCreateInstanceFromApp");
    fn_CoSetState pSet = (fn_CoSetState)(void *)GetProcAddress(ole, "CoSetState");
    fn_CoGetState pGet = (fn_CoGetState)(void *)GetProcAddress(ole, "CoGetState");
    CHK(pInit && pUninit && pCCFA && pSet && pGet, "ole32 exports");
    if (!pInit || !pUninit || !pCCFA || !pSet || !pGet) return;

    void *vtbl[3] = { (void *)(uintptr_t)unk_qi, (void *)(uintptr_t)unk_ar, (void *)(uintptr_t)unk_rl };
    MIN_UNK_ obj = { vtbl, 1, 0, 0 };

    /* Uninitialized phase */
    MQI_ mqi = { &k_iid_unk, NULL, 0 };
    CHK(pCCFA(&k_clsid_dummy, NULL, 0x7F55AA55u, NULL, 1, &mqi) == E_INVALIDARG, "CCFA bad ctx uninit");
    CHK(pCCFA(&k_clsid_dummy, NULL, 0x80000000u, NULL, 1, &mqi) == (HRESULT)0x800401F0u, "CCFA PS_DLL uninit");
    CHK(pSet(&obj) == S_OK && obj.addref_cnt == 0 && obj.rel_cnt == 0, "CoSetState uninit no-op");

    /* Initialized phase */
    CHK(SUCCEEDED(pInit(NULL, 0)), "CoInitializeEx");
    CHK(pCCFA(&k_clsid_dummy, NULL, 0x7F55AA55u, NULL, 1, &mqi) == E_INVALIDARG, "CCFA bad ctx init");
    CHK(pCCFA(&k_clsid_dummy, NULL, 0x80000000u, NULL, 1, &mqi) == (HRESULT)0x80040154u, "CCFA PS_DLL init");
    CHK(pCCFA(&k_clsid_dummy, NULL, 0x00800001u, NULL, 1, &mqi) == (HRESULT)0x80040154u, "CCFA AAA_AS_IU init");

    CHK(pSet(&obj) == S_OK && obj.addref_cnt == 0 && obj.rel_cnt == 0, "CoSetState init no-op");
    void *got = (void *)(uintptr_t)1;
    CHK(pGet(&got) == S_FALSE && got == NULL, "CoGetState S_FALSE");
    CHK(pSet(NULL) == S_OK && obj.addref_cnt == 0 && obj.rel_cnt == 0, "CoSetState(NULL) no-op");
    pUninit();
}

static void test_codepage_utf8_flag(void)
{
    CPINFOEXW ci;
    CPINFOEXA cia;
    memset(&ci, 0, sizeof ci);
    memset(&cia, 0, sizeof cia);
    SetLastError(0x12345678u);
    CHK(GetCPInfoExW(CP_UTF8, 1u, &ci) && ci.CodePage == CP_UTF8 && GetLastError() == 0x12345678u,
        "GetCPInfoExW(CP_UTF8, 1) failed gle=%lu", GetLastError());
    SetLastError(0x12345678u);
    CHK(GetCPInfoExA(CP_UTF8, 1u, &cia) && cia.CodePage == CP_UTF8 && GetLastError() == 0x12345678u,
        "GetCPInfoExA(CP_UTF8, 1) failed gle=%lu", GetLastError());
    SetLastError(0);
    CHK(!GetCPInfoExW(932, 1u, &ci) && GetLastError() == ERROR_INVALID_FLAGS,
        "GetCPInfoExW(932, 1) must fail ERROR_INVALID_FLAGS gle=%lu", GetLastError());
}

static void test_wininet_crack_nonascii(void)
{
    typedef struct {
        DWORD dwStructSize;
        LPWSTR lpszScheme;    DWORD dwSchemeLength;
        int    nScheme;
        LPWSTR lpszHostName;  DWORD dwHostNameLength;
        WORD   nPort;
        LPWSTR lpszUserName;  DWORD dwUserNameLength;
        LPWSTR lpszPassword;  DWORD dwPasswordLength;
        LPWSTR lpszUrlPath;   DWORD dwUrlPathLength;
        LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
    } UCW_;
    typedef BOOL (WINAPI *fn_CrackW)(LPCWSTR, DWORD, DWORD, UCW_ *);
    HMODULE inet = LoadLibraryA("wininet.dll");
    fn_CrackW pCrack = inet ? (fn_CrackW)(void *)GetProcAddress(inet, "InternetCrackUrlW") : NULL;
    CHK(pCrack != NULL, "InternetCrackUrlW export");
    if (!pCrack) return;

    WCHAR path[128];
    UCW_ uc;
    memset(path, 0, sizeof path);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 128;
    SetLastError(0);
    BOOL ok = pCrack(L"http://example.com/a%C3%A9b/%FF", 0, 0x10000000u /* ICU_DECODE */, &uc);
    DWORD gle = GetLastError();
    CHK(ok && gle == 0x459u && uc.dwUrlPathLength == 13u &&
        path[0] == 0x002fu && path[1] == 0x0061u && path[2] == 0x00c3u &&
        path[3] == 0x00a9u && path[4] == 0x0062u && path[5] == 0x002fu && path[6] == 0x00ffu && path[7] == 0,
        "InternetCrackUrlW invalid UTF-8: ok=%d gle=0x%lx len=%lu u=%04x,%04x,%04x,%04x,%04x",
        ok, (unsigned long)gle, (unsigned long)uc.dwUrlPathLength,
        path[0], path[1], path[2], path[3], path[4]);

    /* Valid UTF-8 percent-encoded path decodes cleanly */
    memset(path, 0, sizeof path);
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.lpszUrlPath = path;
    uc.dwUrlPathLength = 128;
    ok = pCrack(L"http://example.com/a%C3%A9b", 0, 0x10000000u, &uc);
    gle = GetLastError();
    CHK(ok && gle == 0 && uc.dwUrlPathLength == 4u &&
        path[0] == L'/' && path[1] == L'a' && path[2] == 0x00E9u && path[3] == L'b' && path[4] == 0,
        "InternetCrackUrlW valid UTF-8: ok=%d gle=0x%lx len=%lu u=%04x,%04x,%04x,%04x",
        ok, (unsigned long)gle, (unsigned long)uc.dwUrlPathLength, path[0], path[1], path[2], path[3]);
}

static void test_wintrust_cat_oversize(void)
{
    typedef HANDLE (WINAPI *fn_CatOpen)(LPWSTR, DWORD, ULONG_PTR, DWORD, DWORD);
    typedef void *(WINAPI *fn_CatPutMem)(HANDLE, LPWSTR, LPWSTR, GUID *, DWORD, DWORD, BYTE *);
    typedef BOOL (WINAPI *fn_CatClose)(HANDLE);
    HMODULE wt = LoadLibraryA("wintrust.dll");
    fn_CatOpen pCO = wt ? (fn_CatOpen)(void *)GetProcAddress(wt, "CryptCATOpen") : NULL;
    fn_CatPutMem pCP = wt ? (fn_CatPutMem)(void *)GetProcAddress(wt, "CryptCATPutMemberInfo") : NULL;
    fn_CatClose pCC = wt ? (fn_CatClose)(void *)GetProcAddress(wt, "CryptCATClose") : NULL;
    CHK(pCO && pCP && pCC, "wintrust CryptCAT* exports");
    if (!pCO || !pCP || !pCC) return;

    WCHAR tmpdir[MAX_PATH], catp[MAX_PATH];
    GetTempPathW(MAX_PATH, tmpdir);
    swprintf(catp, MAX_PATH, L"%ls\\tt_w889_%lu.cat", tmpdir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(catp);

    HANDLE hcat = pCO(catp, 1u /* CRYPTCAT_OPEN_CREATENEW */, 0, 0x100u, 0x00010001u);
    unsigned char *reg = (unsigned char *)VirtualAlloc(NULL, 65536, MEM_RESERVE, PAGE_NOACCESS);
    unsigned char *pg = reg ? (unsigned char *)VirtualAlloc(reg, 4096, MEM_COMMIT, PAGE_READWRITE) : NULL;
    CHK(hcat && hcat != INVALID_HANDLE_VALUE && pg != NULL, "CryptCATOpen / alloc");
    if (hcat && hcat != INVALID_HANDLE_VALUE && pg) {
        GUID subj = k_clsid_dummy;
        SetLastError(0x5A5A5A5Au);
        void *m = pCP(hcat, (LPWSTR)L"a.dll", (LPWSTR)L"tag1", &subj, 0x200u, 0x10000u, pg);
        CHK(m != NULL && GetLastError() == 0x5A5A5A5Au, "CryptCATPutMemberInfo oversize m=%p gle=0x%lx", m, GetLastError());
        /* Unmapped pointer must still fail safely */
        SetLastError(0);
        void *bad = pCP(hcat, (LPWSTR)L"a.dll", (LPWSTR)L"tag2", &subj, 0x200u, 64u, reg + 4096);
        CHK(bad == NULL && GetLastError() == ERROR_INVALID_PARAMETER, "CryptCATPutMemberInfo unmapped bad=%p gle=%lu", bad, GetLastError());
    }
    if (hcat && hcat != INVALID_HANDLE_VALUE) pCC(hcat);
    if (reg) VirtualFree(reg, 0, MEM_RELEASE);
    DeleteFileW(catp);
}

#if defined(_WIN64)
typedef struct { ULONG Version, Reserved; PVOID Callback; } ICB_INFO_;
typedef struct {
    volatile uint64_t target_tid;
    volatile uint64_t total_hits;
    volatile uint64_t kued_addr;
    volatile uint64_t kued_hits;
} ICB_DATA_;

static volatile DWORD g_guard_tid = 0;
static volatile int g_guard_hits = 0;
static LONG CALLBACK guard_veh_cb(EXCEPTION_POINTERS *ep)
{
    if (GetCurrentThreadId() == g_guard_tid &&
        ep->ExceptionRecord->ExceptionCode == STATUS_GUARD_PAGE_VIOLATION) {
        g_guard_hits++;
        return EXCEPTION_CONTINUE_EXECUTION;
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

static void test_icb_kued_x64(void)
{
    typedef LONG (NTAPI *fn_NtSIP)(HANDLE, ULONG, PVOID, ULONG);
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    fn_NtSIP pSIP = (fn_NtSIP)(void *)GetProcAddress(nt, "NtSetInformationProcess");
    void *pKued = (void *)GetProcAddress(nt, "KiUserExceptionDispatcher");
    unsigned char *stub = (unsigned char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHK(pSIP && pKued && stub, "icb prereqs");
    if (!pSIP || !pKued || !stub) return;

    static const unsigned char tmpl[] = {
        0x9C, 0x50,
        0x65, 0x48, 0x8B, 0x04, 0x25, 0x48, 0x00, 0x00, 0x00,
        0x48, 0x3B, 0x05, 0xEE, 0x01, 0x00, 0x00,
        0x75, 0x17,
        0x48, 0xFF, 0x05, 0xED, 0x01, 0x00, 0x00,
        0x4C, 0x3B, 0x15, 0xEE, 0x01, 0x00, 0x00,
        0x75, 0x07,
        0x48, 0xFF, 0x05, 0xED, 0x01, 0x00, 0x00,
        0x58, 0x9D,
        0x41, 0xFF, 0xE2
    };
    memcpy(stub, tmpl, sizeof tmpl);
    FlushInstructionCache(GetCurrentProcess(), stub, sizeof tmpl);
    ICB_DATA_ *data = (ICB_DATA_ *)(stub + 0x200);
    data->target_tid = (uint64_t)GetCurrentThreadId();
    data->kued_addr = (uint64_t)(uintptr_t)pKued;
    data->total_hits = 0;
    data->kued_hits = 0;

    ICB_INFO_ info = { 0, 0, stub };
    if (pSIP(GetCurrentProcess(), 40, &info, sizeof info) == 0) {
        void *gp = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE | PAGE_GUARD);
        if (gp) {
            g_guard_tid = GetCurrentThreadId();
            g_guard_hits = 0;
            PVOID vh = AddVectoredExceptionHandler(1, guard_veh_cb);
            data->total_hits = 0;
            data->kued_hits = 0;
            (void)(*(volatile DWORD *)gp);
            uint64_t kh = data->kued_hits;
            uint64_t th = data->total_hits;
            int gh = g_guard_hits;
            if (vh) RemoveVectoredExceptionHandler(vh);
            g_guard_tid = 0;
            VirtualFree(gp, 0, MEM_RELEASE);
            CHK(gh == 1 && kh >= 1 && th >= 1, "ICB KUED fire: gh=%d kh=%llu th=%llu",
                gh, (unsigned long long)kh, (unsigned long long)th);
        }
        ICB_INFO_ clr = { 0, 0, NULL };
        pSIP(GetCurrentProcess(), 40, &clr, sizeof clr);
    }
    VirtualFree(stub, 0, MEM_RELEASE);
}
#endif

int main(void)
{
    test_vm_parity();
    test_ldr_get_dll_handle_ex();
    test_enum_res_ex_null_cb();
    test_com_parity();
    test_codepage_utf8_flag();
    test_wininet_crack_nonascii();
    test_wintrust_cat_oversize();
#if defined(_WIN64)
    test_icb_kued_x64();
#endif
    if (g_fails) {
        printf("WAVE_889 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("WAVE_889 OK\n");
    return 0;
}
