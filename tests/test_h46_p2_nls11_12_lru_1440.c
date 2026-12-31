/*
 * Regression test for Hunt 46 P2:
 *   - H46-NLS-11: shlwapi StrCmp*A / StrIsIntlEqualA / ChrCmpIA (zero-alloc CompareStringA path),
 *                 oleaut32 LHashValOfNameSys/A (ASCII fast path + cached lookups + non-ASCII fallback),
 *                 oleaut32 VarDateFromStr (lazy month/AM/PM/IDATE loading) & VarDecFromR8/R4 (zero-alloc from_digits).
 *   - H46-NLS-12: kernelbase_p3_ext SetLocaleInfoW override bitmask & nls_geo GetGeoInfoW/A/Ex caching.
 *   - H46-OOM-07: fixed-capacity LRU/eviction caches (profile ini_cache, cryptnet neg_cache,
 *                 user32_pointer touch_handles, p3_nobuiltin_a drmclien g_drm_licenses).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <shlwapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef ULONG (WINAPI *pLHashValOfNameSys)(int, LCID, LPCOLESTR);
typedef ULONG (WINAPI *pLHashValOfNameSysA)(int, LCID, LPCSTR);
typedef int (WINAPI *pGetGeoInfoW)(LONG, DWORD, LPWSTR, int, WORD);
typedef int (WINAPI *pGetGeoInfoA)(LONG, DWORD, LPSTR, int, WORD);
typedef int (WINAPI *pGetGeoInfoEx)(LPCWSTR, DWORD, LPWSTR, int);
typedef BOOL (WINAPI *pCryptRetrieveObjectByUrlW)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HANDLE, void *, LPVOID, LPVOID);
typedef HRESULT (WINAPI *pCreatePMLicense)(LPCSTR, const BYTE *, DWORD);
typedef HRESULT (WINAPI *pCanDecryptEx)(LPCSTR, DWORD, BOOL *);
typedef BOOL (WINAPI *pInitTouchInj)(UINT32, DWORD);
typedef BOOL (WINAPI *pInjTouch)(UINT32, const POINTER_TOUCH_INFO *);
typedef BOOL (WINAPI *pRegTouch)(HWND, ULONG);
typedef BOOL (WINAPI *pGetTouchInfo)(HTOUCHINPUT, UINT, PTOUCHINPUT, int);
typedef BOOL (WINAPI *pCloseTouch)(HTOUCHINPUT);

static void test_shlwapi_ansi_cmp(void)
{
    CHECK(StrCmpA("alpha", "alpha") == 0, "StrCmpA eq");
    CHECK(StrCmpA("alpha", "beta") < 0, "StrCmpA lt");
    CHECK(StrCmpA("beta", "alpha") > 0, "StrCmpA gt");
    CHECK(StrCmpA("alpha_1", "alpha_2") < 0, "StrCmpA punct");
    CHECK(StrCmpA(NULL, NULL) == 0 && StrCmpA("a", NULL) > 0 && StrCmpA(NULL, "a") < 0, "StrCmpA NULL");

    CHECK(StrCmpIA("Hello_World", "hello_world") == 0, "StrCmpIA eq");
    CHECK(StrCmpIA("abc", "ABD") < 0, "StrCmpIA lt");
    CHECK(StrCmpIA("ABD", "abc") > 0, "StrCmpIA gt");

    CHECK(StrCmpNA("abcX", "abcY", 3) == 0, "StrCmpNA n=3 eq");
    CHECK(StrCmpNA("abcX", "abcY", 4) < 0, "StrCmpNA n=4 lt");
    CHECK(StrCmpNA("a", "ab", 5) < 0, "StrCmpNA embedded NUL lt");
    CHECK(StrCmpNA("ab", "a", 5) > 0, "StrCmpNA embedded NUL gt");
    CHECK(StrCmpNA("a", "a", 5) == 0, "StrCmpNA embedded NUL eq");
    SetLastError(0x12345678);
    CHECK(StrCmpNA(NULL, NULL, 0) == 0 && GetLastError() == 0x12345678, "StrCmpNA NULL leaves GLE");

    CHECK(StrCmpNIA("ABCx", "abcY", 3) == 0, "StrCmpNIA n=3 eq");
    CHECK(StrCmpNIA("ABCx", "abcY", 4) < 0, "StrCmpNIA n=4 lt");
    CHECK(StrCmpNIA("a", "b", 0) == 0, "StrCmpNIA n=0 eq");
    SetLastError(0);
    CHECK(StrCmpNIA(NULL, "a", 1) == -2 && GetLastError() == ERROR_INVALID_PARAMETER, "StrCmpNIA NULL GLE");

    CHECK(StrIsIntlEqualA(TRUE, "abcX", "abcY", 3) == TRUE, "StrIsIntlEqualA cs eq");
    CHECK(StrIsIntlEqualA(TRUE, "ABCx", "abcY", 3) == FALSE, "StrIsIntlEqualA cs ne");
    CHECK(StrIsIntlEqualA(FALSE, "ABCx", "abcY", 3) == TRUE, "StrIsIntlEqualA ci eq");
    CHECK(StrIsIntlEqualA(FALSE, "ABCx", "abcY", 4) == FALSE, "StrIsIntlEqualA ci ne");

    /* Guard-page boundary: StrCmpNA / StrCmpNIA must never read past n bytes */
    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
        memcpy(pages + 4092, "AbCd", 4);
        CHECK(StrCmpNA(pages + 4092, "AbCdEF", 4) == 0, "StrCmpNA guard page eq");
        CHECK(StrCmpNIA(pages + 4092, "abcdEF", 4) == 0, "StrCmpNIA guard page eq");
        CHECK(StrCmpNIA(pages + 4092, "abczEF", 4) < 0, "StrCmpNIA guard page lt");
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* ChrCmpIA fast path + high-byte masking + ordering */
    CHECK(ChrCmpIA('a', 'A') == 0, "ChrCmpIA a==A");
    CHECK(ChrCmpIA('z', 'z') == 0, "ChrCmpIA z==z");
    CHECK(ChrCmpIA('a', 'z') == -1, "ChrCmpIA a<z");
    CHECK(ChrCmpIA('Z', 'a') == 1, "ChrCmpIA Z>a");
    CHECK(ChrCmpIA(0x0141, 'a') == 0, "ChrCmpIA high byte ignored for SBCS");
    CHECK(ChrCmpIA(0x0100, 'a') < 0, "ChrCmpIA NUL < 'a'");
    CHECK(ChrCmpIA(0x0100, 0x0200) == 0, "ChrCmpIA NUL == NUL");
}

static void test_oleaut32_hash_and_num(void)
{
    HMODULE oa = LoadLibraryA("oleaut32.dll");
    CHECK(oa != NULL, "LoadLibrary oleaut32");
    if (!oa) return;

    pLHashValOfNameSys fnW = (pLHashValOfNameSys)(void *)GetProcAddress(oa, "LHashValOfNameSys");
    pLHashValOfNameSysA fnA = (pLHashValOfNameSysA)(void *)GetProcAddress(oa, "LHashValOfNameSysA");
    CHECK(fnW && fnA, "LHashValOfNameSys/A exports");
    if (fnW && fnA) {
        static const LCID lcids[] = { 0x0409, 0x0407, 0x0411, 0x0419, 0x0400, 0x0009 };
        for (size_t i = 0; i < sizeof(lcids) / sizeof(lcids[0]); i++) {
            for (int sk = 1; sk <= 2; sk++) {
                ULONG hw = fnW(sk, lcids[i], L"QueryInterface_Way/123");
                ULONG ha = fnA(sk, lcids[i], "QueryInterface_Way/123");
                CHECK(hw == ha && hw != 0, "LHashValOfNameSys W==A lcid=0x%lx sk=%d (0x%lx vs 0x%lx)",
                      (unsigned long)lcids[i], sk, (unsigned long)hw, (unsigned long)ha);
            }
        }
        /* Western table quirks: case-insensitive, W==V, Y==U, '/'==0 */
        CHECK(fnW(1, 0x0409, L"QueryInterface") == fnW(1, 0x0409, L"queryinterface"), "LHash case-insensitive");
        CHECK(fnW(1, 0x0409, L"Way") == fnW(1, 0x0409, L"Vau"), "LHash Western W/Y fold");
        CHECK(fnW(1, 0x0409, NULL) == 0 && fnA(1, 0x0409, NULL) == 0, "LHash NULL == 0");
        /* Non-ASCII path (both short <=256 and long >256) */
        ULONG h_e1 = fnW(1, 0x0409, L"caf\x00e9");
        ULONG h_e2 = fnW(1, 0x0409, L"CAF\x00c9");
        CHECK(h_e1 == h_e2 && h_e1 != 0, "LHash non-ASCII fold");
        WCHAR long_na[320];
        for (int i = 0; i < 310; i++) long_na[i] = (i == 5) ? 0x00e9 : (WCHAR)('a' + (i % 26));
        long_na[310] = 0;
        ULONG h_long = fnW(1, 0x0409, long_na);
        CHECK(h_long != 0, "LHash long non-ASCII (>256)");
    }

    /* VarDateFromStr: numeric fast path (lazy month/AM/PM) + alphabetic path + invalid */
    DATE d1 = 0, d2 = 0, d3 = 0;
    CHECK(VarDateFromStr(L"2026-12-29", 0x0409, 0, &d1) == S_OK && d1 > 46000.0 && d1 < 47000.0,
          "VarDateFromStr ISO numeric");
    CHECK(VarDateFromStr(L"12/29/2026 14:30:00", 0x0409, 0, &d2) == S_OK && d2 > d1 && d2 < d1 + 1.0,
          "VarDateFromStr numeric datetime");
    CHECK(VarDateFromStr(L"14:30:00", 0x0409, 0, &d3) == S_OK && d3 > 0.6 && d3 < 0.61,
          "VarDateFromStr time-only");
    DATE dm1 = 0, dm2 = 0;
    CHECK(VarDateFromStr(L"December 29, 2026", 0x0409, 0, &dm1) == S_OK && dm1 == d1,
          "VarDateFromStr month name matches numeric");
    CHECK(VarDateFromStr(L"Dec. 29, 2026 2:30 PM", 0x0409, 0, &dm2) == S_OK && dm2 == d2,
          "VarDateFromStr abbrev month + PM matches numeric");
    CHECK(VarDateFromStr(L"not-a-date", 0x0409, 0, &d3) == DISP_E_TYPEMISMATCH,
          "VarDateFromStr invalid word");
    CHECK(VarDateFromStr(L"2026-13-40", 0x0409, 0, &d3) == DISP_E_TYPEMISMATCH,
          "VarDateFromStr invalid numeric");

    /* VarDecFromR8 / VarDecFromR4 fractional (zero-alloc from_digits / from_double / parse_number) */
    DECIMAL dec;
    memset(&dec, 0, sizeof(dec));
    CHECK(VarDecFromR8(123.456, &dec) == S_OK && dec.scale == 3 && dec.Lo64 == 123456 && dec.Hi32 == 0 && dec.sign == 0,
          "VarDecFromR8 123.456");
    CHECK(VarDecFromR8(-0.1, &dec) == S_OK && dec.scale == 1 && dec.Lo64 == 1 && dec.sign == 0x80,
          "VarDecFromR8 -0.1");
    CHECK(VarDecFromR8(1e20, &dec) == S_OK && dec.scale == 0 && dec.Hi32 != 0,
          "VarDecFromR8 1e20 exp10>0");
    CHECK(VarDecFromR8(1e35, &dec) == DISP_E_OVERFLOW, "VarDecFromR8 overflow");
    CHECK(VarDecFromR4(-0.125f, &dec) == S_OK && dec.scale == 3 && dec.Lo64 == 125 && dec.sign == 0x80,
          "VarDecFromR4 -0.125f");
    CHECK(VarDecFromR4(1234.5f, &dec) == S_OK && dec.scale == 1 && dec.Lo64 == 12345 && dec.sign == 0,
          "VarDecFromR4 1234.5f");
}

static void test_locale_override_and_geo(void)
{
    /* H46-NLS-12: locale override bitmask */
    WCHAR orig_list[32] = { 0 }, buf[128] = { 0 }, thou_before[32] = { 0 }, thou_after[32] = { 0 };
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SLIST, orig_list, 32) > 0, "GetLocaleInfoW orig SLIST");
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, thou_before, 32) > 0, "GetLocaleInfoW STHOUSAND before");
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SNAME, buf, 128) > 0 && buf[0] != 0, "GetLocaleInfoW immutable SNAME before");

    CHECK(SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SLIST, L";"), "SetLocaleInfoW SLIST=';'");
    buf[0] = 0;
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SLIST, buf, 32) > 0 && wcscmp(buf, L";") == 0,
          "GetLocaleInfoW overridden SLIST==';'");
    /* Non-overridden mutable and immutable LCTYPEs must still return exact values lock-free */
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_STHOUSAND, thou_after, 32) > 0 &&
          wcscmp(thou_before, thou_after) == 0, "GetLocaleInfoW non-overridden STHOUSAND unchanged");
    buf[0] = 0;
    CHECK(GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SNAME, buf, 128) > 0 && buf[0] != 0,
          "GetLocaleInfoW immutable SNAME after override");
    /* Invalid / immutable LCTYPE rejected by SetLocaleInfoW */
    SetLastError(0);
    CHECK(!SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SNAME, L"xx-XX") && GetLastError() == ERROR_INVALID_FLAGS,
          "SetLocaleInfoW immutable rejected");
    /* Restore original SLIST */
    CHECK(SetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SLIST, orig_list), "SetLocaleInfoW restore SLIST");

    /* H46-NLS-12: nls_geo caching (GEO_FRIENDLYNAME, GEO_OFFICIALNAME, GEO_CURRENCYSYMBOL) */
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    pGetGeoInfoW fnW = (pGetGeoInfoW)(void *)GetProcAddress(k32, "GetGeoInfoW");
    pGetGeoInfoA fnA = (pGetGeoInfoA)(void *)GetProcAddress(k32, "GetGeoInfoA");
    pGetGeoInfoEx fnEx = (pGetGeoInfoEx)(void *)GetProcAddress(k32, "GetGeoInfoEx");
    CHECK(fnW && fnA && fnEx, "GetGeoInfoW/A/Ex exports");
    if (fnW && fnA && fnEx) {
        static const LONG geo_ids[] = { 244 /* US */, 94 /* DE */, 122 /* JP */, 203 /* RU */, 39070 /* World/XDR */ };
        for (size_t i = 0; i < sizeof(geo_ids) / sizeof(geo_ids[0]); i++) {
            WCHAR f1[128] = { 0 }, f2[128] = { 0 }, c1[64] = { 0 }, c2[64] = { 0 };
            int nf1 = fnW(geo_ids[i], 8 /* GEO_FRIENDLYNAME */, f1, 128, 0);
            int nf2 = fnW(geo_ids[i], 8 /* GEO_FRIENDLYNAME */, f2, 128, 0);
            CHECK(nf1 > 1 && nf1 == nf2 && wcscmp(f1, f2) == 0,
                  "GetGeoInfoW FRIENDLYNAME cache match id=%ld", (long)geo_ids[i]);
            int nc1 = fnW(geo_ids[i], 16 /* GEO_CURRENCYSYMBOL */, c1, 64, 0);
            int nc2 = fnW(geo_ids[i], 16 /* GEO_CURRENCYSYMBOL */, c2, 64, 0);
            CHECK(nc1 > 1 && nc1 == nc2 && wcscmp(c1, c2) == 0,
                  "GetGeoInfoW CURRENCYSYMBOL cache match id=%ld", (long)geo_ids[i]);
            if (geo_ids[i] == 39070)
                CHECK(c1[0] == 0x00A4 && c1[1] == 0, "World XDR currency symbol == U+00A4");
        }
        WCHAR ex1[128] = { 0 }, ex2[128] = { 0 };
        CHECK(fnEx(L"US", 8 /* GEO_FRIENDLYNAME */, ex1, 128) > 1 &&
              fnEx(L"US", 8 /* GEO_FRIENDLYNAME */, ex2, 128) > 1 &&
              wcscmp(ex1, ex2) == 0, "GetGeoInfoEx US FRIENDLYNAME cached");
        char abuf[128] = { 0 };
        CHECK(fnA(244, 8 /* GEO_FRIENDLYNAME */, abuf, 128, 0) > 1 && abuf[0] != 0,
              "GetGeoInfoA US FRIENDLYNAME");
        SetLastError(0);
        CHECK(fnW(244, 8, ex1, 2, 0) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GetGeoInfoW short buffer ERROR_INSUFFICIENT_BUFFER");
    }
}

static void test_lru_eviction_caches(void)
{
    /* 1. profile.cpp ini_cache (cap 64): write/read 80 distinct INI files to exercise extract+rekey+insert */
    WCHAR tmpdir[MAX_PATH] = { 0 };
    DWORD tlen = GetTempPathW(MAX_PATH, tmpdir);
    CHECK(tlen > 0 && tlen < MAX_PATH - 40, "GetTempPathW");
    if (tlen > 0 && tlen < MAX_PATH - 40) {
        WCHAR dir[MAX_PATH];
        wsprintfW(dir, L"%sh46_lru_%lu", tmpdir, (unsigned long)GetCurrentProcessId());
        CreateDirectoryW(dir, NULL);
        const int N_INI = 80;
        for (int i = 0; i < N_INI; i++) {
            WCHAR path[MAX_PATH], val[32], got[32] = { 0 };
            wsprintfW(path, L"%s\\f_%03d.ini", dir, i);
            wsprintfW(val, L"val_%03d", i);
            CHECK(WritePrivateProfileStringW(L"sec", L"k", val, path), "WritePrivateProfileStringW %d", i);
            DWORD n = GetPrivateProfileStringW(L"sec", L"k", L"", got, 32, path);
            CHECK(n > 0 && wcscmp(got, val) == 0, "GetPrivateProfileStringW %d", i);
        }
        /* Re-read evicted oldest (0) and resident newest (79) */
        for (int idx = 0; idx < 2; idx++) {
            int i = idx == 0 ? 0 : (N_INI - 1);
            WCHAR path[MAX_PATH], expect[32], got[32] = { 0 };
            wsprintfW(path, L"%s\\f_%03d.ini", dir, i);
            wsprintfW(expect, L"val_%03d", i);
            DWORD n = GetPrivateProfileStringW(L"sec", L"k", L"", got, 32, path);
            CHECK(n > 0 && wcscmp(got, expect) == 0, "re-read ini %d after eviction", i);
        }
        for (int i = 0; i < N_INI; i++) {
            WCHAR path[MAX_PATH];
            wsprintfW(path, L"%s\\f_%03d.ini", dir, i);
            DeleteFileW(path);
        }
        RemoveDirectoryW(dir);
    }

    /* 2. cryptnet.cpp g_neg_cache (cap 256): 270 unreachable localhost URLs -> extract+rekey+insert */
    HMODULE cn = LoadLibraryA("cryptnet.dll");
    CHECK(cn != NULL, "LoadLibrary cryptnet");
    if (cn) {
        pCryptRetrieveObjectByUrlW fnRet = (pCryptRetrieveObjectByUrlW)(void *)GetProcAddress(cn, "CryptRetrieveObjectByUrlW");
        CHECK(fnRet != NULL, "CryptRetrieveObjectByUrlW export");
        if (fnRet) {
            void *obj = NULL;
            for (int i = 0; i < 270; i++) {
                WCHAR url[96];
                wsprintfW(url, L"http://127.0.0.1:1/h46_neg_%03d.crl", i);
                BOOL ok = fnRet(url, (LPCSTR)(ULONG_PTR)3 /* CONTEXT_OID_CRL */, 0, 50, &obj, NULL, NULL, NULL, NULL);
                CHECK(!ok, "CryptRetrieveObjectByUrlW unreachable %d fails", i);
            }
            /* Repeat latest URL: should hit negative cache cleanly and fail immediately */
            BOOL ok2 = fnRet(L"http://127.0.0.1:1/h46_neg_269.crl", (LPCSTR)(ULONG_PTR)3, 0, 50, &obj, NULL, NULL, NULL, NULL);
            CHECK(!ok2, "CryptRetrieveObjectByUrlW cached negative hit");
        }
    }

    /* 3. p3_nobuiltin_a.cpp drmclien g_drm_licenses (unbounded per 4dff0b5c0): 4150 keys retained without artificial cap */
    HMODULE drm = LoadLibraryA("drmclien.dll");
    CHECK(drm != NULL, "LoadLibrary drmclien");
    if (drm) {
        pCreatePMLicense fnStore = (pCreatePMLicense)(void *)GetProcAddress(drm, "CreatePMLicense");
        pCanDecryptEx fnCan = (pCanDecryptEx)(void *)GetProcAddress(drm, "CanDecryptEx");
        CHECK(fnStore && fnCan, "drmclien CreatePMLicense/CanDecryptEx exports");
        if (fnStore && fnCan) {
            const BYTE payload[4] = { 1, 2, 3, 4 };
            char kid[32];
            for (int i = 0; i < 4150; i++) {
                wsprintfA(kid, "h46_drm_%05d", i);
                CHECK(fnStore(kid, payload, sizeof(payload)) == S_OK, "CreatePMLicense %d", i);
            }
            BOOL can0 = FALSE, canLast = FALSE;
            CHECK(fnCan("h46_drm_00000", 1, &can0) == S_OK && can0, "oldest DRM license retained (>4096 without artificial eviction)");
            CHECK(fnCan("h46_drm_04149", 1, &canLast) == S_OK && canLast, "newest DRM license retained");
        }
    }

    /* 4. user32_pointer.cpp touch_handles: inject touch frames and verify handle allocation & close */
    HMODULE u32 = GetModuleHandleA("user32.dll");
    if (!u32) u32 = LoadLibraryA("user32.dll");
    pInitTouchInj fnInitT = (pInitTouchInj)(void *)GetProcAddress(u32, "InitializeTouchInjection");
    pInjTouch fnInjT = (pInjTouch)(void *)GetProcAddress(u32, "InjectTouchInput");
    pRegTouch fnRegT = (pRegTouch)(void *)GetProcAddress(u32, "RegisterTouchWindow");
    pGetTouchInfo fnGetT = (pGetTouchInfo)(void *)GetProcAddress(u32, "GetTouchInputInfo");
    pCloseTouch fnCloseT = (pCloseTouch)(void *)GetProcAddress(u32, "CloseTouchInputHandle");
    CHECK(fnInitT && fnInjT && fnRegT && fnGetT && fnCloseT, "user32 touch exports");
    if (fnInitT && fnInjT && fnRegT && fnGetT && fnCloseT) {
        WNDCLASSA wc;
        memset(&wc, 0, sizeof(wc));
        wc.lpfnWndProc = DefWindowProcA;
        wc.hInstance = GetModuleHandleA(NULL);
        wc.lpszClassName = "H46TouchLruCls";
        RegisterClassA(&wc);
        HWND hw = CreateWindowExA(0, wc.lpszClassName, "H46Touch", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  10, 10, 200, 200, NULL, NULL, wc.hInstance, NULL);
        CHECK(hw != NULL, "CreateWindowExA touch");
        if (hw) {
            CHECK(fnRegT(hw, 0), "RegisterTouchWindow");
            CHECK(fnInitT(4, 3 /* TOUCH_FEEDBACK_NONE */), "InitializeTouchInjection");
            POINTER_TOUCH_INFO ti;
            memset(&ti, 0, sizeof(ti));
            ti.pointerInfo.pointerType = PT_TOUCH;
            ti.pointerInfo.pointerId = 1;
            ti.pointerInfo.ptPixelLocation.x = 50;
            ti.pointerInfo.ptPixelLocation.y = 50;
            ti.pointerInfo.pointerFlags = POINTER_FLAG_DOWN | POINTER_FLAG_INRANGE | POINTER_FLAG_INCONTACT;
            CHECK(fnInjT(1, &ti), "InjectTouchInput DOWN");
            ti.pointerInfo.pointerFlags = POINTER_FLAG_UP;
            CHECK(fnInjT(1, &ti), "InjectTouchInput UP");

            int saw_touch = 0;
            MSG msg;
            while (PeekMessageA(&msg, hw, 0, 0, PM_REMOVE)) {
                if (msg.message == WM_TOUCH) {
                    TOUCHINPUT out[4];
                    UINT cnt = LOWORD(msg.wParam);
                    if (cnt > 0 && cnt <= 4 && fnGetT((HTOUCHINPUT)msg.lParam, cnt, out, sizeof(TOUCHINPUT))) {
                        saw_touch++;
                        CHECK(fnCloseT((HTOUCHINPUT)msg.lParam), "CloseTouchInputHandle");
                    }
                } else {
                    DispatchMessageA(&msg);
                }
            }
            CHECK(saw_touch >= 1, "WM_TOUCH handle allocated & closed (saw=%d)", saw_touch);
            DestroyWindow(hw);
        }
    }
}

int main(void)
{
    test_shlwapi_ansi_cmp();
    test_oleaut32_hash_and_num();
    test_locale_override_and_geo();
    test_lru_eviction_caches();
    if (g_fail) {
        fprintf(stderr, "TEST_H46_P2_NLS11_12_LRU_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H46_P2_NLS11_12_LRU_1440 OK\n");
    return 0;
}
