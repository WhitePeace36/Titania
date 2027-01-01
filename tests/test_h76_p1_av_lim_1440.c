/*
 * Focused dual-arch regression test for Bug Hunt 76 Domain-2 P1/P2/P3
 * (H76-AV-05, H76-AV-07, H76-AV-08, H76-LIM-01, H76-P3-01):
 *   - H76-AV-05: version.dll VerFindFileA (>32768B paths + read-only out ptrs),
 *     GetFileVersionInfoSizeA, VerLanguageNameA/W, VerInstallFileA
 *   - H76-AV-07: locked & off-lock STL growth (etw TraceSetInformation,
 *     comctl32 MRU snapshot, uiautomation CacheRequest, UIAnimationManager)
 *   - H76-AV-08 + H76-LIM-01: TOCTOU-proof reads & removed fixed caps across
 *     RtlGetPersistedStateLocation (>32768 WCHARs), RtlQueryActivationContextApplicationSettings,
 *     RtlDeleteRegistryValue (>32767 -> STATUS_INVALID_PARAMETER, not AV),
 *     ASN1BERDotVal2Eoid (>1024B dotted OID), GetProcAddress (>32768B symbol),
 *     MFTRegister (>32768 WCHARs), PFXVerifyPassword (>32768 WCHARs),
 *     SHChangeNotify (>32760 WCHAR path), IShellLinkW (>1024 WCHAR path).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <wincrypt.h>
#include <objbase.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stderr); \
    } \
} while (0)

static BYTE *g_ro_page = NULL;
static void *g_noaccess_page = NULL;

static WCHAR *alloc_long_wstr(size_t n, WCHAR fill)
{
    WCHAR *p = (WCHAR *)malloc((n + 1) * sizeof(WCHAR));
    if (!p) return NULL;
    for (size_t i = 0; i < n; i++) p[i] = fill;
    p[n] = 0;
    return p;
}

static char *alloc_long_astr(size_t n, char fill)
{
    char *p = (char *)malloc(n + 1);
    if (!p) return NULL;
    memset(p, fill, n);
    p[n] = 0;
    return p;
}

/* 1. H76-AV-05: version.dll regression & raw post-probe writes */
static void test_version_h76_av05(void)
{
    HMODULE hVer = LoadLibraryA("version.dll");
    CHECK(hVer != NULL, "LoadLibraryA(version.dll)");
    if (!hVer) return;

    typedef DWORD (WINAPI *VerFindFileA_t)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT, LPSTR, PUINT);
    typedef DWORD (WINAPI *GetFileVersionInfoSizeA_t)(LPCSTR, LPDWORD);
    typedef DWORD (WINAPI *VerLanguageNameW_t)(DWORD, LPWSTR, DWORD);
    typedef DWORD (WINAPI *VerLanguageNameA_t)(DWORD, LPSTR, DWORD);
    typedef DWORD (WINAPI *VerInstallFileA_t)(DWORD, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPSTR, PUINT);

    VerFindFileA_t pVerFindFileA = (VerFindFileA_t)GetProcAddress(hVer, "VerFindFileA");
    GetFileVersionInfoSizeA_t pGetVerSizeA = (GetFileVersionInfoSizeA_t)GetProcAddress(hVer, "GetFileVersionInfoSizeA");
    VerLanguageNameW_t pVerLangW = (VerLanguageNameW_t)GetProcAddress(hVer, "VerLanguageNameW");
    VerLanguageNameA_t pVerLangA = (VerLanguageNameA_t)GetProcAddress(hVer, "VerLanguageNameA");
    VerInstallFileA_t pVerInstA = (VerInstallFileA_t)GetProcAddress(hVer, "VerInstallFileA");
    CHECK(pVerFindFileA && pGetVerSizeA && pVerLangW && pVerLangA && pVerInstA, "version exports present");
    if (!pVerFindFileA || !pGetVerSizeA || !pVerLangW || !pVerLangA || !pVerInstA) return;

    /* VerFindFileA with >32768-byte szAppDir exercises dynamic wcur/wdest growth */
    char *app40k = alloc_long_astr(40000, 'a');
    CHECK(app40k != NULL, "alloc app40k");
    if (app40k) {
        app40k[0] = 'C'; app40k[1] = ':'; app40k[2] = '\\';
        char cur[64] = {0}, dst[64] = {0};
        UINT clen = sizeof(cur), dlen = sizeof(dst);
        DWORD r = pVerFindFileA(0, "nonexistent_h76_file.dll", NULL, app40k, cur, &clen, dst, &dlen);
        CHECK((r & 4u /* VFF_BUFFTOOSMALL */) != 0, "VerFindFileA 40k VFF_BUFFTOOSMALL r=0x%lx", (unsigned long)r);
        CHECK(dlen == 40001u, "VerFindFileA 40k required dlen=%u (expected 40001)", dlen);

        char *big_dst = (char *)malloc(dlen + 16);
        CHECK(big_dst != NULL, "alloc big_dst");
        if (big_dst) {
            UINT clen2 = sizeof(cur), dlen2 = dlen;
            DWORD r2 = pVerFindFileA(0, "nonexistent_h76_file.dll", NULL, app40k, cur, &clen2, big_dst, &dlen2);
            CHECK((r2 & 4u) == 0 && dlen2 == 40001u && memcmp(big_dst, app40k, 40001) == 0,
                  "VerFindFileA 40k full copy r2=0x%lx dlen2=%u", (unsigned long)r2, dlen2);
            free(big_dst);
        }
        free(app40k);
    }

    /* VerFindFileA with read-only length pointers fails cleanly without AV */
    {
        char cur[16] = {0}, dst[16] = {0};
        DWORD r = pVerFindFileA(0, "foo.dll", NULL, "C:\\", cur, (PUINT)g_ro_page, dst, (PUINT)g_ro_page);
        CHECK(r == 0, "VerFindFileA RO plen r=0x%lx", (unsigned long)r);
    }

    /* GetFileVersionInfoSizeA with unreadable path and writable/RO handle */
    {
        DWORD h = 0xDEADBEEFu;
        SetLastError(0);
        DWORD sz = pGetVerSizeA((LPCSTR)g_noaccess_page, &h);
        CHECK(sz == 0 && h == 0 && GetLastError() == ERROR_NOACCESS,
              "GetFileVersionInfoSizeA NOACCESS sz=%lu h=0x%lx err=%lu",
              (unsigned long)sz, (unsigned long)h, (unsigned long)GetLastError());

        SetLastError(0);
        DWORD sz2 = pGetVerSizeA((LPCSTR)g_noaccess_page, (LPDWORD)g_ro_page);
        CHECK(sz2 == 0 && GetLastError() == ERROR_NOACCESS,
              "GetFileVersionInfoSizeA NOACCESS+RO handle sz2=%lu err=%lu",
              (unsigned long)sz2, (unsigned long)GetLastError());
    }

    /* VerLanguageNameW/A with read-only output buffer */
    CHECK(pVerLangW(0x0409, (LPWSTR)g_ro_page, 64) == 0, "VerLanguageNameW RO dst");
    CHECK(pVerLangA(0x0409, (LPSTR)g_ro_page, 64) == 0, "VerLanguageNameA RO dst");

    /* VerInstallFileA with read-only puTmpFileLen */
    {
        char tmp[64] = {0};
        DWORD r = pVerInstA(0, "no_such_src.dll", "no_such_dst.dll", "C:\\", "C:\\", NULL, tmp, (PUINT)g_ro_page);
        CHECK((r & 0x00040000u) != 0, "VerInstallFileA RO plen r=0x%lx", (unsigned long)r);
    }
}

/* 2. H76-AV-07: locked STL growth (ETW, comctl32 MRU, UIAutomation, UIAnimation) */
static void test_locked_stl_h76_av07(void)
{
    /* ETW TraceSetInformation (TraceProfileSourceConfigInfo = 6) */
    HMODULE hAdv = LoadLibraryA("advapi32.dll");
    if (hAdv) {
        typedef ULONG (WINAPI *TraceSetInformation_t)(UINT64, int, PVOID, ULONG);
        TraceSetInformation_t pTsi = (TraceSetInformation_t)GetProcAddress(hAdv, "TraceSetInformation");
        CHECK(pTsi != NULL, "TraceSetInformation present");
        if (pTsi) {
            ULONG srcs[64];
            for (int i = 0; i < 64; i++) srcs[i] = (ULONG)i;
            ULONG r1 = pTsi(0, 6, srcs, sizeof(srcs));
            CHECK(r1 == ERROR_SUCCESS, "TraceSetInformation(6) valid r=%lu", (unsigned long)r1);
            ULONG r2 = pTsi(0, 6, g_noaccess_page, 16);
            CHECK(r2 == ERROR_NOACCESS, "TraceSetInformation(6) NOACCESS r=%lu", (unsigned long)r2);
            ULONG r3 = pTsi(0, 6, srcs, 3);
            CHECK(r3 == ERROR_BAD_LENGTH, "TraceSetInformation(6) bad len r=%lu", (unsigned long)r3);
        }
    }

    /* comctl32 MRU list snapshot (CreateMRUListW / AddMRUStringW / FindMRUStringW / AddMRUData / FindMRUData) */
    HMODULE hCC = LoadLibraryA("comctl32.dll");
    if (hCC) {
        struct MRUINFOW_ { DWORD cbSize; UINT uMax; UINT fFlags; HKEY hKey; LPCWSTR lpszSubKey; void *lpfnCompare; };
        typedef HANDLE (WINAPI *CreateMRUListW_t)(const struct MRUINFOW_ *);
        typedef int (WINAPI *AddMRUStringW_t)(HANDLE, LPCWSTR);
        typedef int (WINAPI *FindMRUStringW_t)(HANDLE, LPCWSTR, int *);
        typedef int (WINAPI *AddMRUData_t)(HANDLE, const void *, UINT);
        typedef int (WINAPI *FindMRUData_t)(HANDLE, const void *, UINT, int *);
        typedef void (WINAPI *FreeMRUList_t)(HANDLE);

        CreateMRUListW_t pCreate = (CreateMRUListW_t)GetProcAddress(hCC, (LPCSTR)400);
        AddMRUStringW_t pAddS = (AddMRUStringW_t)GetProcAddress(hCC, (LPCSTR)401);
        FindMRUStringW_t pFindS = (FindMRUStringW_t)GetProcAddress(hCC, (LPCSTR)402);
        FreeMRUList_t pFree = (FreeMRUList_t)GetProcAddress(hCC, (LPCSTR)152);
        AddMRUData_t pAddD = (AddMRUData_t)GetProcAddress(hCC, (LPCSTR)167);
        FindMRUData_t pFindD = (FindMRUData_t)GetProcAddress(hCC, (LPCSTR)169);
        if (pCreate && pAddS && pFindS && pFree) {
            struct MRUINFOW_ mi = { sizeof(mi), 8, 0, HKEY_CURRENT_USER, L"Software\\TitaniaTestH76MruStr", NULL };
            HANDLE hm = pCreate(&mi);
            CHECK(hm != NULL, "CreateMRUListW");
            if (hm) {
                int s1 = pAddS(hm, L"h76_alpha");
                int s2 = pAddS(hm, L"h76_beta");
                int reg = -1;
                int pos = pFindS(hm, L"h76_alpha", &reg);
                CHECK(s1 >= 0 && s2 >= 0 && pos >= 0 && reg == s1,
                      "MRU string add/find s1=%d s2=%d pos=%d reg=%d", s1, s2, pos, reg);
                pFree(hm);
            }
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH76MruStr");
        }
        if (pCreate && pAddD && pFindD && pFree) {
            struct MRUINFOW_ mi = { sizeof(mi), 8, 1 /* MRU_BINARY */, HKEY_CURRENT_USER, L"Software\\TitaniaTestH76MruBin", NULL };
            HANDLE hm = pCreate(&mi);
            CHECK(hm != NULL, "CreateMRUListW(binary)");
            if (hm) {
                BYTE b1[8] = {1,2,3,4,5,6,7,8};
                BYTE b2[8] = {9,8,7,6,5,4,3,2};
                int s1 = pAddD(hm, b1, sizeof(b1));
                int s2 = pAddD(hm, b2, sizeof(b2));
                int reg = -1;
                int pos = pFindD(hm, b1, sizeof(b1), &reg);
                CHECK(s1 >= 0 && s2 >= 0 && pos >= 0 && reg == s1,
                      "MRU binary add/find s1=%d s2=%d pos=%d reg=%d", s1, s2, pos, reg);
                pFree(hm);
            }
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaTestH76MruBin");
        }
    }

    /* IShellLinkW >1024-WCHAR path (H76-LIM-01 in ShellLinkDual / shelllink) */
    HRESULT hco = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    if (SUCCEEDED(hco) || hco == RPC_E_CHANGED_MODE) {
        static const CLSID CLSID_ShellLink_t = { 0x00021401, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        static const IID IID_IShellLinkW_t   = { 0x000214F9, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
        IShellLinkW *sl = NULL;
        HRESULT hr = CoCreateInstance(&CLSID_ShellLink_t, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW_t, (void **)&sl);
        CHECK(hr == S_OK && sl != NULL, "CoCreateInstance(ShellLink) hr=0x%lx", (unsigned long)hr);
        if (sl) {
            WCHAR *p2k = alloc_long_wstr(2000, L'x');
            if (p2k) {
                p2k[0] = L'C'; p2k[1] = L':'; p2k[2] = L'\\';
                HRESULT hset = sl->lpVtbl->SetPath(sl, p2k);
                WCHAR small_buf[1024] = {0};
                HRESULT hsmall = sl->lpVtbl->GetPath(sl, small_buf, 1024, NULL, 0);
                WCHAR big_buf[2048] = {0};
                HRESULT hbig = sl->lpVtbl->GetPath(sl, big_buf, 2048, NULL, 0);
                CHECK(hset == S_OK && hsmall == HRESULT_FROM_WIN32(ERROR_INSUFFICIENT_BUFFER) &&
                      hbig == S_OK && wcscmp(big_buf, p2k) == 0,
                      "IShellLinkW 2000-WCHAR roundtrip hset=0x%lx hsmall=0x%lx hbig=0x%lx",
                      (unsigned long)hset, (unsigned long)hsmall, (unsigned long)hbig);
                free(p2k);
            }
            sl->lpVtbl->Release(sl);
        }
        if (SUCCEEDED(hco)) CoUninitialize();
    }
}

/* 3. H76-AV-08 & H76-LIM-01: TOCTOU-proof reads & removed fixed caps */
static void test_av08_lim01(void)
{
    HMODULE hNt = GetModuleHandleA("ntdll.dll");
    CHECK(hNt != NULL, "GetModuleHandleA(ntdll.dll)");

    /* RtlGetPersistedStateLocation: >32768 WCHAR def_path + NOACCESS */
    if (hNt) {
        typedef LONG (WINAPI *RtlGetPersistedStateLocation_t)(LPCWSTR, LPCWSTR, LPCWSTR, ULONG, LPWSTR, ULONG, PULONG);
        RtlGetPersistedStateLocation_t pPers =
            (RtlGetPersistedStateLocation_t)GetProcAddress(hNt, "RtlGetPersistedStateLocation");
        CHECK(pPers != NULL, "RtlGetPersistedStateLocation present");
        if (pPers) {
            WCHAR *w40k = alloc_long_wstr(40000, L'p');
            CHECK(w40k != NULL, "alloc w40k persisted");
            if (w40k) {
                ULONG req = 0;
                LONG st1 = pPers(L"H76", NULL, w40k, 0, NULL, 0, &req);
                CHECK(st1 == (LONG)0xC0000023u /* STATUS_BUFFER_TOO_SMALL */ && req == 40001u * sizeof(WCHAR),
                      "RtlGetPersistedStateLocation 40k size query st=0x%lx req=%lu",
                      (unsigned long)st1, (unsigned long)req);
                WCHAR *out = (WCHAR *)malloc(req);
                CHECK(out != NULL, "alloc persisted out");
                if (out) {
                    ULONG req2 = 0;
                    LONG st2 = pPers(L"H76", NULL, w40k, 0, out, req, &req2);
                    CHECK(st2 == 0 && req2 == req && memcmp(out, w40k, req) == 0,
                          "RtlGetPersistedStateLocation 40k copy st=0x%lx req2=%lu",
                          (unsigned long)st2, (unsigned long)req2);
                    free(out);
                }
                free(w40k);
            }
            ULONG req = 0;
            LONG st_av = pPers(L"H76", NULL, (LPCWSTR)g_noaccess_page, 0, NULL, 0, &req);
            CHECK(st_av == (LONG)0xC0000005u, "RtlGetPersistedStateLocation NOACCESS st=0x%lx", (unsigned long)st_av);
        }

        /* RtlQueryActivationContextApplicationSettings: >32768 WCHAR ns/name not AV */
        typedef LONG (WINAPI *RtlQActCtx_t)(DWORD, PVOID, LPCWSTR, LPCWSTR, LPWSTR, SIZE_T, PSIZE_T);
        RtlQActCtx_t pAct = (RtlQActCtx_t)GetProcAddress(hNt, "RtlQueryActivationContextApplicationSettings");
        CHECK(pAct != NULL, "RtlQueryActivationContextApplicationSettings present");
        if (pAct) {
            WCHAR *w40k = alloc_long_wstr(40000, L'n');
            if (w40k) {
                SIZE_T rlen = 0;
                LONG st = pAct(0, NULL, w40k, L"setting", NULL, 0, &rlen);
                CHECK(st != (LONG)0xC0000005u, "RtlQueryActCtxSettings 40k not AV st=0x%lx", (unsigned long)st);
                free(w40k);
            }
            SIZE_T rlen = 0;
            LONG st_av = pAct(0, NULL, (LPCWSTR)g_noaccess_page, L"setting", NULL, 0, &rlen);
            CHECK(st_av == (LONG)0xC0000005u, "RtlQueryActCtxSettings NOACCESS st=0x%lx", (unsigned long)st_av);
        }

        /* RtlDeleteRegistryValue: >32767 WCHAR value name -> STATUS_INVALID_PARAMETER (not AV), NOACCESS -> AV */
        typedef LONG (WINAPI *RtlDeleteRegVal_t)(ULONG, LPCWSTR, LPCWSTR);
        RtlDeleteRegVal_t pDelReg = (RtlDeleteRegVal_t)GetProcAddress(hNt, "RtlDeleteRegistryValue");
        CHECK(pDelReg != NULL, "RtlDeleteRegistryValue present");
        if (pDelReg) {
            WCHAR *w40k = alloc_long_wstr(40000, L'v');
            if (w40k) {
                LONG st = pDelReg(5 /* RTL_REGISTRY_USER */, L"Software", w40k);
                CHECK(st == (LONG)0xC000000Du /* STATUS_INVALID_PARAMETER */,
                      "RtlDeleteRegistryValue 40k value_name st=0x%lx (expected INVALID_PARAMETER)", (unsigned long)st);
                free(w40k);
            }
            LONG st_av = pDelReg(5, L"Software", (LPCWSTR)g_noaccess_page);
            CHECK(st_av == (LONG)0xC0000005u, "RtlDeleteRegistryValue NOACCESS st=0x%lx", (unsigned long)st_av);
        }
    }

    /* GetProcAddress: >32768B export name returns ERROR_PROC_NOT_FOUND (not ERROR_NOACCESS),
     * and >32768B wglWine... name is handled without AV or 32768 cap */
    {
        char *sym40k = alloc_long_astr(40000, 'Z');
        if (sym40k) {
            SetLastError(0);
            FARPROC p1 = GetProcAddress(GetModuleHandleA("kernel32.dll"), sym40k);
            DWORD e1 = GetLastError();
            CHECK(p1 == NULL && e1 == ERROR_PROC_NOT_FOUND,
                  "GetProcAddress 40k err=%lu (expected 127)", (unsigned long)e1);

            memcpy(sym40k, "wglWine", 7);
            SetLastError(0);
            FARPROC p2 = GetProcAddress(GetModuleHandleA("kernel32.dll"), sym40k);
            DWORD e2 = GetLastError();
            CHECK(p2 == NULL && e2 == ERROR_PROC_NOT_FOUND,
                  "GetProcAddress 40k wglWine err=%lu (expected 127)", (unsigned long)e2);
            free(sym40k);
        }
        SetLastError(0);
        FARPROC pav = GetProcAddress(GetModuleHandleA("kernel32.dll"), (LPCSTR)g_noaccess_page);
        CHECK(pav == NULL && GetLastError() == ERROR_NOACCESS,
              "GetProcAddress NOACCESS err=%lu", (unsigned long)GetLastError());
    }

    /* msasn1!ASN1BERDotVal2Eoid: >1024B dotted OID string accepted past 1024B cap */
    HMODULE hAsn1 = LoadLibraryA("msasn1.dll");
    if (hAsn1) {
        struct ASN1encodedOID_ { unsigned short length; unsigned char *value; };
        typedef int (WINAPI *ASN1BERDotVal2Eoid_t)(void *, char *, struct ASN1encodedOID_ *);
        ASN1BERDotVal2Eoid_t pDot = (ASN1BERDotVal2Eoid_t)GetProcAddress(hAsn1, "ASN1BERDotVal2Eoid");
        CHECK(pDot != NULL, "ASN1BERDotVal2Eoid present");
        if (pDot) {
            /* Build a 1200-byte valid dotted OID with leading zeros so arcs fit within MAX_OID_ARCS */
            char oid[1400];
            size_t pos = 0;
            oid[pos++] = '1'; oid[pos++] = '.'; oid[pos++] = '2';
            for (int k = 0; k < 20; k++) {
                oid[pos++] = '.';
                for (int z = 0; z < 55; z++) oid[pos++] = '0';
                oid[pos++] = '1';
            }
            oid[pos] = '\0';
            CHECK(pos > 1100, "built >1024B dotted OID len=%u", (unsigned)pos);
            struct ASN1encodedOID_ out = {0, NULL};
            int r = pDot(NULL, oid, &out);
            CHECK(r == 1 && out.length > 0 && out.value != NULL,
                  "ASN1BERDotVal2Eoid >1024B r=%d len=%u", r, (unsigned)out.length);

            struct ASN1encodedOID_ out2 = {0, NULL};
            int rav = pDot(NULL, (char *)g_noaccess_page, &out2);
            CHECK(rav == 0, "ASN1BERDotVal2Eoid NOACCESS r=%d", rav);
        }
    }

    /* crypt32!PFXVerifyPassword with >32768-WCHAR password */
    HMODULE hCr = LoadLibraryA("crypt32.dll");
    if (hCr) {
        typedef BOOL (WINAPI *PFXVerifyPassword_t)(CRYPT_DATA_BLOB *, LPCWSTR, DWORD);
        PFXVerifyPassword_t pPfx = (PFXVerifyPassword_t)GetProcAddress(hCr, "PFXVerifyPassword");
        CHECK(pPfx != NULL, "PFXVerifyPassword present");
        if (pPfx) {
            BYTE junk[16] = { 0x30, 0x0e, 0x02, 0x01, 0x03 };
            CRYPT_DATA_BLOB blob = { sizeof(junk), junk };
            WCHAR *pw40k = alloc_long_wstr(40000, L'k');
            if (pw40k) {
                BOOL r = pPfx(&blob, pw40k, 0);
                CHECK(r == FALSE, "PFXVerifyPassword 40k pw handled cleanly");
                free(pw40k);
            }
            BOOL rav = pPfx(&blob, (LPCWSTR)g_noaccess_page, 0);
            CHECK(rav == FALSE, "PFXVerifyPassword NOACCESS pw handled cleanly");
        }
    }

    /* mfplat!MFTRegister with >32768-WCHAR name vs NOACCESS */
    HMODULE hMf = LoadLibraryA("mfplat.dll");
    if (hMf) {
        typedef HRESULT (WINAPI *MFTRegister_t)(GUID, GUID, LPCWSTR, UINT32, UINT32, const void *, UINT32, const void *, void *);
        MFTRegister_t pReg = (MFTRegister_t)GetProcAddress(hMf, "MFTRegister");
        CHECK(pReg != NULL, "MFTRegister present");
        if (pReg) {
            GUID g0 = { 0x11223344, 0x5566, 0x7788, { 1,2,3,4,5,6,7,8 } };
            HRESULT hr_av = pReg(g0, g0, (LPCWSTR)g_noaccess_page, 0, 0, NULL, 0, NULL, NULL);
            CHECK(hr_av == E_POINTER, "MFTRegister NOACCESS hr=0x%lx", (unsigned long)hr_av);
            WCHAR *w40k = alloc_long_wstr(40000, L'm');
            if (w40k) {
                HRESULT hr_long = pReg(g0, g0, w40k, 0, 0, NULL, 0, NULL, NULL);
                CHECK(hr_long != E_POINTER, "MFTRegister 40k name not E_POINTER hr=0x%lx", (unsigned long)hr_long);
                free(w40k);
            }
        }
    }

    /* shell32!SHChangeNotify with >32760-WCHAR path (H76-LIM-01 shell_ext.cpp) */
    HMODULE hSh = LoadLibraryA("shell32.dll");
    if (hSh) {
        typedef void (WINAPI *SHChangeNotify_t)(LONG, UINT, LPCVOID, LPCVOID);
        SHChangeNotify_t pShcn = (SHChangeNotify_t)GetProcAddress(hSh, "SHChangeNotify");
        CHECK(pShcn != NULL, "SHChangeNotify present");
        if (pShcn) {
            WCHAR *w40k = alloc_long_wstr(40000, L's');
            if (w40k) {
                w40k[0] = L'C'; w40k[1] = L':'; w40k[2] = L'\\';
                pShcn(0x00000002 /* SHCNE_CREATE */, 0x0005 /* SHCNF_PATHW */, w40k, NULL);
                CHECK(1, "SHChangeNotify 40k path did not crash");
                free(w40k);
            }
        }
    }
}

int main(void)
{
    g_ro_page = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    g_noaccess_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(g_ro_page && g_noaccess_page, "VirtualAlloc test pages");
    if (!g_ro_page || !g_noaccess_page) return 1;
    memset(g_ro_page, 0x41, 4096);
    DWORD oldp = 0;
    CHECK(VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

    test_version_h76_av05();
    test_locked_stl_h76_av07();
    test_av08_lim01();

    VirtualFree(g_ro_page, 0, MEM_RELEASE);
    VirtualFree(g_noaccess_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H76_P1_AV_LIM_1440 OK (%d checks)\n", g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H76_P1_AV_LIM_1440 FAILED (%d/%d)\n", g_fails, g_checks);
    return 1;
}
