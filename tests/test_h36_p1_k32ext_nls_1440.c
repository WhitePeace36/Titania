#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <tlhelp32.h>
#include <psapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} UNICODE_STRING_;

static BYTE *get_peb_ptr(void)
{
#ifdef _WIN64
    BYTE *peb = NULL;
    __asm__ volatile("mov %%gs:0x60, %0" : "=r"(peb));
    return peb;
#else
    BYTE *peb = NULL;
    __asm__ volatile("mov %%fs:0x30, %0" : "=r"(peb));
    return peb;
#endif
}

static ULONG *get_peb_session_id_ptr(void)
{
    BYTE *peb = get_peb_ptr();
#ifdef _WIN64
    return (ULONG *)(peb + 0x2C0);
#else
    return (ULONG *)(peb + 0x1D4);
#endif
}

/* ---- 1. kernel32_ext: SearchPathW unprobed guest strings (H36-AV-05) ---- */
static void test_search_path(void *noacc)
{
    WCHAR out[MAX_PATH] = {0};
    WCHAR *part = NULL;

    SetLastError(0);
    CHECK(SearchPathW(NULL, (const WCHAR *)noacc, NULL, MAX_PATH, out, &part) == 0 &&
          GetLastError() == ERROR_NOACCESS,
          "SearchPathW bad file gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(SearchPathW(NULL, L"no_such_file_h36_xyz", (const WCHAR *)noacc, MAX_PATH, out, &part) == 0 &&
          GetLastError() == ERROR_NOACCESS,
          "SearchPathW bad ext gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(SearchPathW((const WCHAR *)noacc, L"no_such_file_h36_xyz", NULL, MAX_PATH, out, &part) == 0 &&
          GetLastError() == ERROR_NOACCESS,
          "SearchPathW bad path gle=%lu", (unsigned long)GetLastError());

    SetLastError(0);
    CHECK(SearchPathW(NULL, L"   ", NULL, MAX_PATH, out, &part) == 0 &&
          GetLastError() == ERROR_INVALID_PARAMETER,
          "SearchPathW spaces gle=%lu", (unsigned long)GetLastError());

    /* Valid SearchPathW against a real temp file */
    WCHAR tmpdir[MAX_PATH] = {0}, fpath[MAX_PATH] = {0}, fname[64] = {0};
    GetTempPathW(MAX_PATH, tmpdir);
    _snwprintf(fname, 64, L"h36_sp_%lu.txt", (unsigned long)GetCurrentProcessId());
    _snwprintf(fpath, MAX_PATH, L"%ls%ls", tmpdir, fname);
    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW temp");
    if (hf != INVALID_HANDLE_VALUE) {
        CloseHandle(hf);
        WCHAR base[64] = {0};
        _snwprintf(base, 64, L"h36_sp_%lu", (unsigned long)GetCurrentProcessId());
        DWORD n = SearchPathW(tmpdir, base, L".txt", MAX_PATH, out, &part);
        CHECK(n > 0 && part && _wcsicmp(part, fname) == 0,
              "SearchPathW valid n=%lu part=%ls", (unsigned long)n, part ? part : L"(null)");
        DeleteFileW(fpath);
    }
}

/* ---- 2. kernel32_ext: WER registration APIs (H36-AV-03 & H36-AV-05) ---- */
typedef LONG (WINAPI *pWerRegMeta_t)(PCWSTR, PCWSTR);
typedef LONG (WINAPI *pWerUnregMeta_t)(PCWSTR);
typedef LONG (WINAPI *pWerRegFile_t)(PCWSTR, int, DWORD);
typedef LONG (WINAPI *pWerUnregFile_t)(PCWSTR);
typedef LONG (WINAPI *pWerRegMod_t)(PCWSTR, PVOID);
typedef LONG (WINAPI *pWerUnregMod_t)(PCWSTR, PVOID);

static void test_wer_apis(void *noacc)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pWerRegMeta_t reg_meta = (pWerRegMeta_t)(void *)GetProcAddress(k32, "WerRegisterCustomMetadata");
    pWerUnregMeta_t unreg_meta = (pWerUnregMeta_t)(void *)GetProcAddress(k32, "WerUnregisterCustomMetadata");
    pWerRegFile_t reg_file = (pWerRegFile_t)(void *)GetProcAddress(k32, "WerRegisterFile");
    pWerUnregFile_t unreg_file = (pWerUnregFile_t)(void *)GetProcAddress(k32, "WerUnregisterFile");
    pWerRegMod_t reg_mod = (pWerRegMod_t)(void *)GetProcAddress(k32, "WerRegisterRuntimeExceptionModule");
    pWerUnregMod_t unreg_mod = (pWerUnregMod_t)(void *)GetProcAddress(k32, "WerUnregisterRuntimeExceptionModule");
    CHECK(reg_meta && unreg_meta && reg_file && unreg_file && reg_mod && unreg_mod, "WER exports missing");
    if (!reg_meta || !unreg_meta || !reg_file || !unreg_file || !reg_mod || !unreg_mod) return;

    CHECK(reg_meta((PCWSTR)noacc, L"v") == (LONG)0x80070057, "WerRegisterCustomMetadata bad key");
    CHECK(reg_meta(L"k_h36", (PCWSTR)noacc) == (LONG)0x80070057, "WerRegisterCustomMetadata bad value");
    CHECK(reg_meta(L"", L"v") == (LONG)0x80070057, "WerRegisterCustomMetadata empty key");
    CHECK(reg_meta(L"k_h36", L"val1") == 0, "WerRegisterCustomMetadata valid");
    CHECK(reg_meta(L"k_h36", L"val2") == 0, "WerRegisterCustomMetadata replace");
    CHECK(unreg_meta((PCWSTR)noacc) == (LONG)0x80070057, "WerUnregisterCustomMetadata bad key");
    CHECK(unreg_meta(L"k_h36") == 0, "WerUnregisterCustomMetadata valid");
    CHECK(unreg_meta(L"k_h36") == (LONG)0x80070490, "WerUnregisterCustomMetadata not found");

    CHECK(reg_file((PCWSTR)noacc, 1, 0) == (LONG)0x80070057, "WerRegisterFile bad ptr");
    WCHAR long_path[MAX_PATH + 4];
    for (int i = 0; i < MAX_PATH; i++) long_path[i] = L'a';
    long_path[MAX_PATH] = 0;
    CHECK(reg_file(long_path, 1, 0) == (LONG)0x80070057, "WerRegisterFile >= MAX_PATH");
    CHECK(reg_file(L"h36_test.dmp", 2, 1) == 0, "WerRegisterFile valid");
    CHECK(unreg_file((PCWSTR)noacc) == (LONG)0x80070057, "WerUnregisterFile bad ptr");
    CHECK(unreg_file(L"h36_test.dmp") == 0, "WerUnregisterFile valid");
    CHECK(unreg_file(L"h36_test.dmp") == (LONG)0x80070490, "WerUnregisterFile not found");

    CHECK(reg_mod((PCWSTR)noacc, NULL) == (LONG)0x80070057, "WerRegisterRuntimeExceptionModule bad ptr");
    CHECK(reg_mod(L"h36_mod.dll", (void *)0x1234) == 0, "WerRegisterRuntimeExceptionModule valid");
    CHECK(unreg_mod((PCWSTR)noacc, NULL) == (LONG)0x80070057, "WerUnregisterRuntimeExceptionModule bad ptr");
    CHECK(unreg_mod(L"h36_mod.dll", (void *)0x1234) == 0, "WerUnregisterRuntimeExceptionModule valid");
}

/* ---- 3. kernel32_ext: DeriveAppContainerSidFromAppContainerName (H36-AV-05) ---- */
typedef LONG (WINAPI *pDeriveAC_t)(PCWSTR, PSID *);

static void test_derive_ac_sid(void *noacc, void *ro_page)
{
    HMODULE ue = LoadLibraryA("userenv.dll");
    CHECK(ue != NULL, "LoadLibrary userenv.dll");
    if (!ue) return;
    pDeriveAC_t derive = (pDeriveAC_t)(void *)GetProcAddress(ue, "DeriveAppContainerSidFromAppContainerName");
    CHECK(derive != NULL, "DeriveAppContainerSidFromAppContainerName export");
    if (!derive) return;

    PSID sid1 = NULL, sid2 = NULL;
    CHECK(derive((PCWSTR)noacc, &sid1) == (LONG)0x80070057, "DeriveAC bad name");
    CHECK(derive(L"ValidName", (PSID *)ro_page) == (LONG)0x80070057, "DeriveAC ro out");
    CHECK(derive(L"", &sid1) == (LONG)0x80070057, "DeriveAC empty name");
    WCHAR toolong[66];
    for (int i = 0; i < 65; i++) toolong[i] = L'x';
    toolong[65] = 0;
    CHECK(derive(toolong, &sid1) == (LONG)0x80070057, "DeriveAC 65 chars");

    CHECK(derive(L"H36.TestApp", &sid1) == 0 && sid1 != NULL, "DeriveAC valid 1");
    CHECK(derive(L"h36.testapp", &sid2) == 0 && sid2 != NULL, "DeriveAC valid 2");
    if (sid1 && sid2) {
        CHECK(EqualSid(sid1, sid2), "DeriveAC case-insensitive SID match");
    }
    if (sid1) FreeSid(sid1);
    if (sid2) FreeSid(sid2);
}

/* ---- 4. kernel32_ext: peek_ldr_ustr (H35-UNIFY-01) & PSS (H36-AV-02) ---- */
typedef DWORD (WINAPI *pPssCapture_t)(HANDLE, DWORD, DWORD, HANDLE *);
typedef DWORD (WINAPI *pPssFree_t)(HANDLE, HANDLE);

static void test_ldr_and_pss(void)
{
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPMODULE, GetCurrentProcessId());
    CHECK(snap != INVALID_HANDLE_VALUE, "CreateToolhelp32Snapshot SNAPMODULE");
    if (snap != INVALID_HANDLE_VALUE) {
        MODULEENTRY32W me;
        me.dwSize = sizeof(me);
        BOOL ok = Module32FirstW(snap, &me);
        CHECK(ok && me.szModule[0] != 0 && me.szExePath[0] != 0, "Module32FirstW valid names");
        CloseHandle(snap);
    }

    WCHAR base[MAX_PATH] = {0};
    DWORD bn = GetModuleBaseNameW(GetCurrentProcess(), GetModuleHandleW(NULL), base, MAX_PATH);
    CHECK(bn > 0, "GetModuleBaseNameW bn=%lu", (unsigned long)bn);

    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pPssCapture_t pCap = (pPssCapture_t)(void *)GetProcAddress(k32, "PssCaptureSnapshot");
    pPssFree_t pFree = (pPssFree_t)(void *)GetProcAddress(k32, "PssFreeSnapshot");
    if (pCap && pFree) {
        HANDLE hs = NULL;
        DWORD rc = pCap(GetCurrentProcess(), 0x00000001u /* PSS_CAPTURE_VA_CLONE? no, 0x00000002 = VA_SPACE / 0x00000010 = HANDLES */, 0, &hs);
        if (rc == 0 && hs) pFree(GetCurrentProcess(), hs);
        CHECK(rc == 0 || rc == ERROR_NOT_SUPPORTED, "PssCaptureSnapshot rc=%lu", (unsigned long)rc);
    }
}

/* ---- 5. kernel32_ext: AppPolicyGet* (H36-ABI-04) ---- */
typedef LONG (WINAPI *pAppPolicy_t)(HANDLE, int *);

static void test_app_policy(void *ro_page)
{
    HMODULE kb = GetModuleHandleA("kernelbase.dll");
    CHECK(kb != NULL, "kernelbase loaded");
    if (!kb) return;

    static const struct { const char *name; int want; } kPolicies[] = {
        { "AppPolicyGetProcessTerminationMethod", 0 },
        { "AppPolicyGetThreadInitializationType", 0 },
        { "AppPolicyGetShowDeveloperDiagnostic",  1 },
        { "AppPolicyGetWindowingModel",           2 },
        { "AppPolicyGetClrCompat",                1 },
        { "AppPolicyGetMediaFoundationCodecLoading", 0 },
        { "AppPolicyGetCreateFileAccess",         0 },
        { "AppPolicyGetLifecycleManagement",      0 },
    };

    HANDLE hEvt = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE hTokQuery = NULL, hTokNoQuery = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTokQuery), "OpenProcessToken TOKEN_QUERY");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &hTokNoQuery), "OpenProcessToken TOKEN_DUPLICATE");

    for (size_t i = 0; i < sizeof(kPolicies) / sizeof(kPolicies[0]); i++) {
        pAppPolicy_t fn = (pAppPolicy_t)(void *)GetProcAddress(kb, kPolicies[i].name);
        CHECK(fn != NULL, "%s export", kPolicies[i].name);
        if (!fn) continue;

        int v = 999;
        CHECK(fn(NULL, &v) == ERROR_INVALID_PARAMETER && v == 999, "%s NULL tok", kPolicies[i].name);
        CHECK(fn((HANDLE)(LONG_PTR)-4, (int *)ro_page) == ERROR_NOACCESS, "%s ro out", kPolicies[i].name);

        v = 999;
        CHECK(fn((HANDLE)(LONG_PTR)-4, &v) == ERROR_SUCCESS && v == kPolicies[i].want, "%s -4", kPolicies[i].name);
        v = 999;
        CHECK(fn((HANDLE)(LONG_PTR)-6, &v) == ERROR_SUCCESS && v == kPolicies[i].want, "%s -6", kPolicies[i].name);

        /* -5 when NOT impersonating must fail with ERROR_NO_TOKEN */
        v = 999;
        CHECK(fn((HANDLE)(LONG_PTR)-5, &v) == ERROR_NO_TOKEN && v == 0,
              "%s -5 no impersonation rc=%ld v=%d", kPolicies[i].name, fn((HANDLE)(LONG_PTR)-5, &v), v);

        /* -1, -2, event handle, bogus handle -> 0xD0000008 and *p = 0 */
        v = 999;
        CHECK((DWORD)fn((HANDLE)(LONG_PTR)-1, &v) == 0xD0000008u && v == 0, "%s -1", kPolicies[i].name);
        v = 999;
        CHECK((DWORD)fn((HANDLE)(LONG_PTR)-2, &v) == 0xD0000008u && v == 0, "%s -2", kPolicies[i].name);
        v = 999;
        CHECK((DWORD)fn(hEvt, &v) == 0xD0000008u && v == 0, "%s event handle", kPolicies[i].name);

        /* Real token with TOKEN_QUERY -> SUCCESS; without TOKEN_QUERY -> ERROR_ACCESS_DENIED */
        v = 999;
        CHECK(fn(hTokQuery, &v) == ERROR_SUCCESS && v == kPolicies[i].want, "%s TOKEN_QUERY", kPolicies[i].name);
        v = 999;
        CHECK(fn(hTokNoQuery, &v) == ERROR_ACCESS_DENIED && v == 0, "%s no TOKEN_QUERY", kPolicies[i].name);
    }

    /* -5 while impersonating must succeed */
    if (ImpersonateSelf(SecurityImpersonation)) {
        pAppPolicy_t fn = (pAppPolicy_t)(void *)GetProcAddress(kb, "AppPolicyGetWindowingModel");
        int v = 999;
        CHECK(fn && fn((HANDLE)(LONG_PTR)-5, &v) == ERROR_SUCCESS && v == 2,
              "AppPolicyGetWindowingModel -5 while impersonating v=%d", v);
        RevertToSelf();
    }

    if (hTokNoQuery) CloseHandle(hTokNoQuery);
    if (hTokQuery) CloseHandle(hTokQuery);
    if (hEvt) CloseHandle(hEvt);
}

/* ---- 6. nls.cpp: IsNLSDefinedString (H36-AV-05) & lstrcmp* / locale name (H36-PERF-10) ---- */
typedef BOOL (WINAPI *pIsNLSDefinedString_t)(DWORD, DWORD, void *, LPCWSTR, int);

static void test_nls(void *noacc)
{
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pIsNLSDefinedString_t fnDef = (pIsNLSDefinedString_t)(void *)GetProcAddress(k32, "IsNLSDefinedString");
    CHECK(fnDef != NULL, "IsNLSDefinedString export");
    if (fnDef) {
        SetLastError(0);
        CHECK(!fnDef(1, 0, NULL, (LPCWSTR)noacc, -1) && GetLastError() == ERROR_INVALID_PARAMETER,
              "IsNLSDefinedString bad ptr n=-1 gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!fnDef(1, 0, NULL, (LPCWSTR)noacc, 8) && GetLastError() == ERROR_INVALID_PARAMETER,
              "IsNLSDefinedString bad ptr n=8 gle=%lu", (unsigned long)GetLastError());

        /* Page boundary test: readable page followed by NOACCESS page */
        BYTE *two = (BYTE *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        CHECK(two != NULL, "VirtualAlloc 2 pages");
        if (two) {
            DWORD oldp = 0;
            VirtualProtect(two + 4096, 4096, PAGE_NOACCESS, &oldp);
            WCHAR *tail = (WCHAR *)(two + 4096 - 4);
            tail[0] = L'A';
            tail[1] = L'B'; /* unterminated before NOACCESS */
            SetLastError(0);
            CHECK(!fnDef(1, 0, NULL, tail, -1) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "IsNLSDefinedString straddle n=-1 gle=%lu", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(!fnDef(1, 0, NULL, tail, 4) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "IsNLSDefinedString straddle n=4 gle=%lu", (unsigned long)GetLastError());
            VirtualFree(two, 0, MEM_RELEASE);
        }

        /* Surrogate pair split across 256-WCHAR chunk boundary (indices 255 & 256) */
        WCHAR big[300];
        for (int i = 0; i < 299; i++) big[i] = L'A';
        big[255] = 0xD83D; /* U+1F600 GRINNING FACE lead */
        big[256] = 0xDE00; /* trail */
        big[299] = 0;
        CHECK(fnDef(1, 0, NULL, big, -1) == TRUE, "IsNLSDefinedString chunk-straddling surrogate valid");
        CHECK(fnDef(1, 0, NULL, big, 299) == TRUE, "IsNLSDefinedString chunk-straddling surrogate explicit len");
        /* Cut right after lead at 255 -> unpaired lead -> FALSE */
        CHECK(fnDef(1, 0, NULL, big, 256) == FALSE, "IsNLSDefinedString unpaired lead at chunk end");
        /* Unpaired trail -> FALSE */
        big[10] = 0xDE00;
        CHECK(fnDef(1, 0, NULL, big, 20) == FALSE, "IsNLSDefinedString unpaired trail");
        /* Private use area U+E000 -> FALSE */
        WCHAR pua[2] = { 0xE000, 0 };
        CHECK(fnDef(1, 0, NULL, pua, -1) == FALSE, "IsNLSDefinedString PUA");
    }

    /* lstrcmpW / lstrcmpiW / lstrcmpA / lstrcmpiA */
    CHECK(lstrcmpW(L"alpha", L"alpha") == 0, "lstrcmpW eq");
    CHECK(lstrcmpW(L"alpha", L"beta") < 0, "lstrcmpW lt");
    CHECK(lstrcmpW(L"beta", L"alpha") > 0, "lstrcmpW gt");
    CHECK(lstrcmpW(L"alpha", L"ALPHA") != 0, "lstrcmpW case");
    CHECK(lstrcmpiW(L"alpha", L"ALPHA") == 0, "lstrcmpiW eq");
    CHECK(lstrcmpW(NULL, NULL) == 0 && lstrcmpW(L"a", NULL) > 0 && lstrcmpW(NULL, L"a") < 0, "lstrcmpW NULL");
    CHECK(lstrcmpW((LPCWSTR)noacc, L"a") == 0, "lstrcmpW bad ptr");

    CHECK(lstrcmpA("alpha", "alpha") == 0, "lstrcmpA eq");
    CHECK(lstrcmpA("alpha", "beta") < 0, "lstrcmpA lt");
    CHECK(lstrcmpA("beta", "alpha") > 0, "lstrcmpA gt");
    CHECK(lstrcmpA("alpha", "ALPHA") != 0, "lstrcmpA case");
    CHECK(lstrcmpiA("alpha", "ALPHA") == 0, "lstrcmpiA eq");
    CHECK(lstrcmpA(NULL, NULL) == 0 && lstrcmpA("a", NULL) > 0 && lstrcmpA(NULL, "a") < 0, "lstrcmpA NULL");
    CHECK(lstrcmpA((LPCSTR)noacc, "a") == 0, "lstrcmpA bad ptr");

    /* GetUserDefaultLocaleName / GetSystemDefaultLocaleName / ConvertDefaultLocale */
    WCHAR loc[85] = {0};
    int ln = GetUserDefaultLocaleName(loc, 85);
    CHECK(ln > 1 && loc[0] != 0, "GetUserDefaultLocaleName ln=%d", ln);
    CHECK(GetUserDefaultLocaleName(NULL, 0) == ln, "GetUserDefaultLocaleName query");
    WCHAR tiny[2] = {0};
    SetLastError(0);
    CHECK(GetUserDefaultLocaleName(tiny, 2) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetUserDefaultLocaleName insufficient");
    WCHAR sloc[85] = {0};
    CHECK(GetSystemDefaultLocaleName(sloc, 85) > 1, "GetSystemDefaultLocaleName");
    CHECK(ConvertDefaultLocale(0x005Du) == 0x085Du, "ConvertDefaultLocale 0x5D");
    CHECK(ConvertDefaultLocale(0x0400u) == GetUserDefaultLCID(), "ConvertDefaultLocale 0x400");
}

/* ---- 7. ntdll_sec_syscalls: RtlGet*NamedObjectPath & RtlIsUntrustedObject (H36-ABI-04) ---- */
typedef LONG (WINAPI *pRtlGetAcPath_t)(HANDLE, const void *, BOOLEAN, UNICODE_STRING_ *);
typedef LONG (WINAPI *pRtlGetTokPath_t)(HANDLE, const void *, UNICODE_STRING_ *);
typedef LONG (WINAPI *pRtlIsUntrusted_t)(HANDLE, HANDLE, BOOLEAN *);
typedef void (WINAPI *pRtlFreeUs_t)(UNICODE_STRING_ *);

static void test_ntdll_sec_paths(void *ro_page)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    HMODULE ue = LoadLibraryA("userenv.dll");
    pRtlGetAcPath_t pAcPath = (pRtlGetAcPath_t)(void *)GetProcAddress(nt, "RtlGetAppContainerNamedObjectPath");
    pRtlGetTokPath_t pTokPath = (pRtlGetTokPath_t)(void *)GetProcAddress(nt, "RtlGetTokenNamedObjectPath");
    pRtlIsUntrusted_t pUntrusted = (pRtlIsUntrusted_t)(void *)GetProcAddress(nt, "RtlIsUntrustedObject");
    pRtlFreeUs_t pFreeUs = (pRtlFreeUs_t)(void *)GetProcAddress(nt, "RtlFreeUnicodeString");
    pDeriveAC_t pDerive = ue ? (pDeriveAC_t)(void *)GetProcAddress(ue, "DeriveAppContainerSidFromAppContainerName") : NULL;
    CHECK(pAcPath && pTokPath && pUntrusted && pFreeUs, "ntdll exports missing");
    if (!pAcPath || !pTokPath || !pUntrusted || !pFreeUs) return;

    HANDLE hEvt = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE hTokQuery = NULL, hTokNoQuery = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTokQuery), "OpenProcessToken Q");
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE, &hTokNoQuery), "OpenProcessToken NoQ");

    UNICODE_STRING_ us = {0};
    /* RtlGetAppContainerNamedObjectPath handle/rights/pseudo-handle validation */
    CHECK(pAcPath((HANDLE)(uintptr_t)0xDEADBEEF, NULL, FALSE, &us) == (LONG)0xC0000008, "AcPath bogus tok");
    CHECK(pAcPath(hEvt, NULL, FALSE, &us) == (LONG)0xC0000024, "AcPath wrong-type tok");
    CHECK(pAcPath((HANDLE)(LONG_PTR)-1, NULL, FALSE, &us) == (LONG)0xC0000024, "AcPath -1 tok");
    CHECK(pAcPath((HANDLE)(LONG_PTR)-5, NULL, FALSE, &us) == (LONG)0xC000007C, "AcPath -5 no imp");
    CHECK(pAcPath(hTokNoQuery, NULL, FALSE, &us) == (LONG)0xC0000022, "AcPath no TOKEN_QUERY");
    CHECK(pAcPath(hTokQuery, NULL, FALSE, (UNICODE_STRING_ *)ro_page) == (LONG)0xC0000005, "AcPath ro out");

    /* RtlGetTokenNamedObjectPath handle/rights/pseudo-handle validation */
    CHECK(pTokPath((HANDLE)(uintptr_t)0xDEADBEEF, NULL, &us) == (LONG)0xC0000008, "TokPath bogus tok");
    CHECK(pTokPath(hEvt, NULL, &us) == (LONG)0xC0000024, "TokPath wrong-type tok");
    CHECK(pTokPath((HANDLE)(LONG_PTR)-2, NULL, &us) == (LONG)0xC0000024, "TokPath -2 tok");
    CHECK(pTokPath((HANDLE)(LONG_PTR)-5, NULL, &us) == (LONG)0xC000007C, "TokPath -5 no imp");
    CHECK(pTokPath(hTokNoQuery, NULL, &us) == (LONG)0xC0000022, "TokPath no TOKEN_QUERY");

    /* Live PEB->SessionId parity (canary = 77) */
    ULONG *pSess = get_peb_session_id_ptr();
    ULONG orig_sess = *pSess;
    *pSess = 77u;

    memset(&us, 0, sizeof(us));
    CHECK(pTokPath(hTokQuery, NULL, &us) == 0 && us.Buffer &&
          wcscmp(us.Buffer, L"\\Sessions\\77\\BaseNamedObjects") == 0,
          "TokPath live PEB SessionId=77 got=%ls", us.Buffer ? us.Buffer : L"(null)");
    if (us.Buffer) pFreeUs(&us);

    PSID ac_sid = NULL;
    if (pDerive && pDerive(L"h36.ac.path", &ac_sid) == 0 && ac_sid) {
        CHECK(pAcPath(hTokQuery, ac_sid, FALSE, &us) == (LONG)0xC000000D, "AcPath both tok and sid");

        memset(&us, 0, sizeof(us));
        CHECK(pAcPath(NULL, ac_sid, FALSE, &us) == 0 && us.Buffer &&
              wcsncmp(us.Buffer, L"\\Sessions\\77\\AppContainerNamedObjects\\S-1-15-2-", 47) == 0,
              "AcPath live PEB SessionId=77 got=%ls", us.Buffer ? us.Buffer : L"(null)");
        if (us.Buffer) pFreeUs(&us);

        memset(&us, 0, sizeof(us));
        CHECK(pAcPath(NULL, ac_sid, TRUE, &us) == 0 && us.Buffer &&
              wcsncmp(us.Buffer, L"AppContainerNamedObjects\\S-1-15-2-", 34) == 0,
              "AcPath relative got=%ls", us.Buffer ? us.Buffer : L"(null)");
        if (us.Buffer) pFreeUs(&us);

        /* AppContainer token + caller-supplied non-AC sid must format the AC token's S-1-15-2-* SID */
        HMODULE kb = GetModuleHandleA("kernelbase.dll");
        typedef struct { PSID AppContainerSid; void *Capabilities; DWORD CapabilityCount; DWORD Reserved; } SEC_CAPS_;
        typedef BOOL (WINAPI *pCreateAcTok_t)(HANDLE, SEC_CAPS_ *, HANDLE *);
        pCreateAcTok_t pCreateAcTok = kb ? (pCreateAcTok_t)(void *)GetProcAddress(kb, "CreateAppContainerToken") : NULL;
        if (pCreateAcTok) {
            SEC_CAPS_ caps;
            memset(&caps, 0, sizeof(caps));
            caps.AppContainerSid = ac_sid;
            HANDLE ac_tok = NULL;
            CHECK(pCreateAcTok(NULL, &caps, &ac_tok) && ac_tok != NULL, "CreateAppContainerToken");
            if (ac_tok) {
                SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
                PSID non_ac_sid = NULL;
                CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &non_ac_sid) && non_ac_sid,
                      "AllocateAndInitializeSid World");
                if (non_ac_sid) {
                    memset(&us, 0, sizeof(us));
                    CHECK(pTokPath(ac_tok, non_ac_sid, &us) == 0 && us.Buffer &&
                          wcsncmp(us.Buffer, L"\\Sessions\\77\\AppContainerNamedObjects\\S-1-15-2-", 47) == 0,
                          "TokPath(ac_tok, non_ac_sid) got=%ls", us.Buffer ? us.Buffer : L"(null)");
                    if (us.Buffer) pFreeUs(&us);
                    FreeSid(non_ac_sid);
                }
                CloseHandle(ac_tok);
            }
        }

        FreeSid(ac_sid);
    }
    *pSess = orig_sess;

    /* RtlIsUntrustedObject handle/rights/pseudo-handle validation */
    BOOLEAN unt = TRUE;
    CHECK(pUntrusted(NULL, NULL, NULL) == (LONG)0xC000000D, "Untrusted NULL out");
    CHECK(pUntrusted(NULL, NULL, (BOOLEAN *)ro_page) == (LONG)0xC0000005, "Untrusted ro out");
    CHECK(pUntrusted((HANDLE)(uintptr_t)0xDEADBEEF, hEvt, &unt) == (LONG)0xC0000008, "Untrusted bogus tok");
    CHECK(pUntrusted(hEvt, hEvt, &unt) == (LONG)0xC0000024, "Untrusted wrong-type tok");
    CHECK(pUntrusted((HANDLE)(LONG_PTR)-1, hEvt, &unt) == (LONG)0xC0000024, "Untrusted -1 tok");
    CHECK(pUntrusted((HANDLE)(LONG_PTR)-5, hEvt, &unt) == (LONG)0xC000007C, "Untrusted -5 tok no imp");
    CHECK(pUntrusted(hTokNoQuery, hEvt, &unt) == (LONG)0xC0000022, "Untrusted no TOKEN_QUERY");
    CHECK(pUntrusted(hTokQuery, (HANDLE)(uintptr_t)0xDEADBEEF, &unt) == (LONG)0xC0000008, "Untrusted bogus obj");
    CHECK(pUntrusted(hTokQuery, (HANDLE)(LONG_PTR)-5, &unt) == (LONG)0xC000007C, "Untrusted -5 obj no imp");
    unt = TRUE;
    CHECK(pUntrusted(hTokQuery, hEvt, &unt) == 0 && unt == FALSE, "Untrusted valid tok+obj");
    unt = TRUE;
    CHECK(pUntrusted((HANDLE)(LONG_PTR)-4, (HANDLE)(LONG_PTR)-1, &unt) == 0 && unt == FALSE, "Untrusted -4 + -1");

    if (hTokNoQuery) CloseHandle(hTokNoQuery);
    if (hTokQuery) CloseHandle(hTokQuery);
    if (hEvt) CloseHandle(hEvt);
}

int main(void)
{
    void *noacc = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(noacc && ro_page, "VirtualAlloc guard pages");
    if (!noacc || !ro_page) return 1;

    test_search_path(noacc);
    test_wer_apis(noacc);
    test_derive_ac_sid(noacc, ro_page);
    test_ldr_and_pss();
    test_app_policy(ro_page);
    test_nls(noacc);
    test_ntdll_sec_paths(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    VirtualFree(noacc, 0, MEM_RELEASE);

    if (g_fail == 0) {
        printf("TEST_H36_P1_K32EXT_NLS_1440 OK\n");
        return 0;
    }
    fprintf(stderr, "TEST_H36_P1_K32EXT_NLS_1440 FAILED (%d)\n", g_fail);
    return 1;
}
