/*
 * test_s122_nls_msi_1440.c: Regression test for Sweep-122 Wave B (7 Win11 26100 bugs):
 *   - S122-OPEN-3  (S122-CSN-44, src/rtl.cpp): GetNumberFormatEx/GetCurrencyFormatEx accept
 *     transient BCP-47 locales like L"zz-ZZ" via tt_nls_from_name_any.
 *   - S122-OPEN-4  (S122-CSN-52, src/nls.cpp): FindNLSStringEx accepts transient BCP-47 locales
 *     and FindNLSString(Ex) accepts empty search value (vl == 0) returning 0/sl with found == 0.
 *   - S122-OPEN-11 (S122-GMU-45, src/msi_package.cpp): MsiFormatRecordW without a package handle
 *     balances [\[] / [\]] escapes during bracket scanning while keeping them literal.
 *   - S122-OPEN-12 (S122-GMU-60, src/oleaut32_ext.cpp): VarFormat{Number,Percent,Currency}(VT_NULL)
 *     returns S_OK + NULL BSTR, and format_number_core rounds half-away-from-zero (2.5 -> "3").
 *   - S122-OPEN-15 (S122-CSN-43, src/kernel32_ext.cpp): GetTimeFormat{Ex,W,A} reject unknown flag
 *     bits with ERROR_INVALID_FLAGS (1004) while keeping valid flags and wSecond == 60.
 *   - S122-OPEN-16 (S122-CSN-45, src/nls.cpp): LCMapStringEx/W with LCMAP_TITLECASE title-cases
 *     under the invariant locale (L"" / LOCALE_INVARIANT).
 *   - S122-OPEN-17 (S122-CSN-49, src/nls.cpp): GetStringTypeExW validates lcid and rejects
 *     invalid LCIDs (0xDEAD) with ERROR_INVALID_PARAMETER (87).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fails = 0;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: " fmt " (err=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

typedef int (WINAPI *pGetNumberFormatEx)(LPCWSTR, DWORD, LPCWSTR, const NUMBERFMTW *, LPWSTR, int);
typedef int (WINAPI *pGetCurrencyFormatEx)(LPCWSTR, DWORD, LPCWSTR, const CURRENCYFMTW *, LPWSTR, int);
typedef int (WINAPI *pFindNLSStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPCWSTR, int, LPINT, void *, void *, LPARAM);
typedef int (WINAPI *pFindNLSString)(LCID, DWORD, LPCWSTR, int, LPCWSTR, int, LPINT);
typedef int (WINAPI *pLCMapStringEx)(LPCWSTR, DWORD, LPCWSTR, int, LPWSTR, int, void *, void *, LPARAM);
typedef int (WINAPI *pGetTimeFormatEx)(LPCWSTR, DWORD, const SYSTEMTIME *, LPCWSTR, LPWSTR, int);

typedef DWORD (WINAPI *pMsiCreateRecord)(UINT);
typedef UINT (WINAPI *pMsiRecordSetStringW)(DWORD, UINT, LPCWSTR);
typedef UINT (WINAPI *pMsiFormatRecordW)(DWORD, DWORD, LPWSTR, LPDWORD);
typedef UINT (WINAPI *pMsiOpenPackageW)(LPCWSTR, DWORD *);
typedef UINT (WINAPI *pMsiCloseHandle)(DWORD);

typedef HRESULT (WINAPI *pVarFormatNumber)(LPVARIANT, int, int, int, int, ULONG, BSTR *);
typedef HRESULT (WINAPI *pVarFormatPercent)(LPVARIANT, int, int, int, int, ULONG, BSTR *);
typedef HRESULT (WINAPI *pVarFormatCurrency)(LPVARIANT, int, int, int, int, ULONG, BSTR *);

static void test_open3_num_curr_zz(HMODULE k32)
{
    pGetNumberFormatEx fn_nf = (pGetNumberFormatEx)GetProcAddress(k32, "GetNumberFormatEx");
    pGetCurrencyFormatEx fn_cf = (pGetCurrencyFormatEx)GetProcAddress(k32, "GetCurrencyFormatEx");
    CHECK(fn_nf && fn_cf, "S122-OPEN-3: GetNumberFormatEx/GetCurrencyFormatEx missing");
    if (!fn_nf || !fn_cf) return;

    WCHAR buf[64] = { 0 };
    SetLastError(0);
    int n = fn_nf(L"zz-ZZ", 0, L"123", NULL, buf, 64);
    CHECK(n == 7 && GetLastError() == 0 && wcscmp(buf, L"123.00") == 0,
          "S122-OPEN-3: GetNumberFormatEx(zz-ZZ) n=%d buf=%ls", n, buf);

    SetLastError(0);
    int nc = fn_cf(L"zz-ZZ", 0, L"123", NULL, buf, 64);
    CHECK(nc > 0 && GetLastError() == 0, "S122-OPEN-3: GetCurrencyFormatEx(zz-ZZ) nc=%d buf=%ls", nc, buf);

    SetLastError(0);
    CHECK(fn_nf(L"zz-INVALID-999", 0, L"123", NULL, buf, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "S122-OPEN-3: GetNumberFormatEx malformed locale");
    SetLastError(0);
    CHECK(fn_cf(L"zz-INVALID-999", 0, L"123", NULL, buf, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "S122-OPEN-3: GetCurrencyFormatEx malformed locale");
    SetLastError(0);
    CHECK(fn_nf((LPCWSTR)(uintptr_t)0x1000, 0, L"123", NULL, buf, 64) == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "S122-OPEN-3: GetNumberFormatEx unreadable locale");
}

static void test_open4_findnls(HMODULE k32)
{
    pFindNLSStringEx fn_ex = (pFindNLSStringEx)GetProcAddress(k32, "FindNLSStringEx");
    pFindNLSString fn = (pFindNLSString)GetProcAddress(k32, "FindNLSString");
    CHECK(fn_ex && fn, "S122-OPEN-4: FindNLSString(Ex) missing");
    if (!fn_ex || !fn) return;

    int found = -1;
    SetLastError(0);
    int r = fn_ex(L"zz-ZZ", 0x400000 /* FIND_FROMSTART */, L"abc", -1, L"b", -1, &found, NULL, NULL, 0);
    CHECK(r == 1 && found == 1 && GetLastError() == 0, "S122-OPEN-4: zz-ZZ r=%d found=%d", r, found);

    found = -1;
    SetLastError(0);
    r = fn_ex(L"en-US", 0x400000 /* FIND_FROMSTART */, L"abc", 3, L"", 0, &found, NULL, NULL, 0);
    CHECK(r == 0 && found == 0 && GetLastError() == 0, "S122-OPEN-4: empty FROMSTART r=%d found=%d", r, found);

    found = -1;
    SetLastError(0);
    r = fn_ex(L"en-US", 0x800000 /* FIND_FROMEND */, L"abc", 3, L"", 0, &found, NULL, NULL, 0);
    CHECK(r == 3 && found == 0 && GetLastError() == 0, "S122-OPEN-4: empty FROMEND r=%d found=%d", r, found);

    found = -1;
    SetLastError(0);
    r = fn_ex(L"en-US", 0x100000 /* FIND_STARTSWITH */, L"abc", 3, L"", 0, &found, NULL, NULL, 0);
    CHECK(r == 0 && found == 0 && GetLastError() == 0, "S122-OPEN-4: empty STARTSWITH r=%d found=%d", r, found);

    found = -1;
    SetLastError(0);
    r = fn_ex(L"en-US", 0x200000 /* FIND_ENDSWITH */, L"abc", 3, L"", 0, &found, NULL, NULL, 0);
    CHECK(r == 3 && found == 0 && GetLastError() == 0, "S122-OPEN-4: empty ENDSWITH r=%d found=%d", r, found);

    found = -1;
    SetLastError(0);
    r = fn_ex(L"en-US", 0x400000, L"abc", 3, (LPCWSTR)(uintptr_t)0x1000, 0, &found, NULL, NULL, 0);
    CHECK(r == 0 && found == 0 && GetLastError() == 0, "S122-OPEN-4: vl==0 skips probe on val r=%d found=%d", r, found);

    found = -1;
    SetLastError(0);
    r = fn(0x409, 0x400000, L"abc", 3, L"", 0, &found);
    CHECK(r == 0 && found == 0 && GetLastError() == 0, "S122-OPEN-4: FindNLSString vl==0 r=%d found=%d", r, found);

    SetLastError(0);
    CHECK(fn_ex(L"en-US", 0x400000, L"abc", 3, NULL, 0, &found, NULL, NULL, 0) == -1 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "S122-OPEN-4: val==NULL rejected");
    SetLastError(0);
    CHECK(fn_ex(L"en-US", 0x400000, L"abc", 0, L"a", 1, &found, NULL, NULL, 0) == -1 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "S122-OPEN-4: sl==0 rejected");
    SetLastError(0);
    CHECK(fn_ex(L"zz-INVALID-999", 0x400000, L"abc", 3, L"a", 1, &found, NULL, NULL, 0) == -1 &&
          GetLastError() == ERROR_INVALID_PARAMETER, "S122-OPEN-4: malformed locale rejected");
}

static void test_open11_msi_formatrecord(void)
{
    HMODULE msi = LoadLibraryW(L"msi.dll");
    CHECK(msi != NULL, "S122-OPEN-11: LoadLibraryW(msi.dll)");
    if (!msi) return;

    pMsiCreateRecord fn_cr = (pMsiCreateRecord)GetProcAddress(msi, "MsiCreateRecord");
    pMsiRecordSetStringW fn_ss = (pMsiRecordSetStringW)GetProcAddress(msi, "MsiRecordSetStringW");
    pMsiFormatRecordW fn_fmt = (pMsiFormatRecordW)GetProcAddress(msi, "MsiFormatRecordW");
    pMsiOpenPackageW fn_op = (pMsiOpenPackageW)GetProcAddress(msi, "MsiOpenPackageW");
    pMsiCloseHandle fn_cl = (pMsiCloseHandle)GetProcAddress(msi, "MsiCloseHandle");
    CHECK(fn_cr && fn_ss && fn_fmt && fn_op && fn_cl, "S122-OPEN-11: msi exports");
    if (!fn_cr || !fn_ss || !fn_fmt || !fn_op || !fn_cl) { FreeLibrary(msi); return; }

    DWORD h = fn_cr(3);
    CHECK(h != 0, "S122-OPEN-11: MsiCreateRecord");
    if (h) {
        WCHAR buf[64] = { 0 };
        DWORD nq = 0, n = 64;
        fn_ss(h, 0, L"A=[1],E=[\\[],[9],{Y=[1]},{N=[2]}");
        fn_ss(h, 1, L"ok");
        CHECK(fn_fmt(0, h, NULL, &nq) == ERROR_SUCCESS && nq == 18,
              "S122-OPEN-11: query len=%lu (want 18)", (unsigned long)nq);
        CHECK(fn_fmt(0, h, buf, &n) == ERROR_SUCCESS && n == 18 &&
              wcscmp(buf, L"A=ok,E=[\\[],,Y=ok,") == 0,
              "S122-OPEN-11: fmt len=%lu buf=%ls", (unsigned long)n, buf);

        /* [\]] escape also stays balanced without package handle */
        fn_ss(h, 0, L"P=[\\]],Q=[1]");
        n = 64;
        memset(buf, 0, sizeof buf);
        CHECK(fn_fmt(0, h, buf, &n) == ERROR_SUCCESS && wcscmp(buf, L"P=[\\]],Q=ok") == 0,
              "S122-OPEN-11: [\\]] without pkg buf=%ls", buf);

        /* With a package handle, escapes still expand in pass 2 */
        DWORD hpkg = 0;
        if (fn_op(L"", &hpkg) == ERROR_SUCCESS && hpkg) {
            fn_ss(h, 0, L"A=[1],E=[\\[],[9],{Y=[1]},{N=[2]}");
            n = 64;
            memset(buf, 0, sizeof buf);
            CHECK(fn_fmt(hpkg, h, buf, &n) == ERROR_SUCCESS && wcscmp(buf, L"A=ok,E=[,,Y=ok,") == 0,
                  "S122-OPEN-11: with pkg buf=%ls", buf);
            fn_cl(hpkg);
        }
        fn_cl(h);
    }
    FreeLibrary(msi);
}

static void test_open12_oleaut_varformat(void)
{
    HMODULE oa = LoadLibraryW(L"oleaut32.dll");
    CHECK(oa != NULL, "S122-OPEN-12: LoadLibraryW(oleaut32.dll)");
    if (!oa) return;

    pVarFormatNumber fn_num = (pVarFormatNumber)GetProcAddress(oa, "VarFormatNumber");
    pVarFormatPercent fn_pct = (pVarFormatPercent)GetProcAddress(oa, "VarFormatPercent");
    pVarFormatCurrency fn_cur = (pVarFormatCurrency)GetProcAddress(oa, "VarFormatCurrency");
    CHECK(fn_num && fn_pct && fn_cur, "S122-OPEN-12: VarFormat* exports");
    if (!fn_num || !fn_pct || !fn_cur) { FreeLibrary(oa); return; }

    VARIANT v;
    BSTR b = (BSTR)(uintptr_t)1;

    /* VT_NULL returns S_OK with *pbstrOut == NULL across Number/Percent/Currency */
    VariantInit(&v);
    V_VT(&v) = VT_NULL;
    CHECK(fn_num(&v, 2, -1, 0, 0, 0, &b) == S_OK && b == NULL, "S122-OPEN-12: VarFormatNumber(VT_NULL) b=%p", (void *)b);
    b = (BSTR)(uintptr_t)1;
    CHECK(fn_pct(&v, 2, -1, 0, 0, 0, &b) == S_OK && b == NULL, "S122-OPEN-12: VarFormatPercent(VT_NULL) b=%p", (void *)b);
    b = (BSTR)(uintptr_t)1;
    CHECK(fn_cur(&v, 2, -1, 0, 0, 0, &b) == S_OK && b == NULL, "S122-OPEN-12: VarFormatCurrency(VT_NULL) b=%p", (void *)b);

    /* VT_EMPTY also returns S_OK + NULL */
    VariantInit(&v);
    b = (BSTR)(uintptr_t)1;
    CHECK(fn_num(&v, 2, -1, 0, 0, 0, &b) == S_OK && b == NULL, "S122-OPEN-12: VarFormatNumber(VT_EMPTY)");

    /* Round half-away-from-zero: 0.5 -> 1, 2.5 -> 3, 3.5 -> 4, -2.5 -> -3, below 0.5 -> 0 */
    V_VT(&v) = VT_R8;
    V_R8(&v) = 2.5;
    b = NULL;
    CHECK(fn_num(&v, 0, -1, 0, 0, 0, &b) == S_OK && b && wcscmp(b, L"3") == 0,
          "S122-OPEN-12: VarFormatNumber(2.5, 0) got=%ls", b ? b : L"(null)");
    SysFreeString(b); b = NULL;

    V_R8(&v) = 0.5;
    CHECK(fn_num(&v, 0, -1, 0, 0, 0, &b) == S_OK && b && wcscmp(b, L"1") == 0,
          "S122-OPEN-12: VarFormatNumber(0.5, 0) got=%ls", b ? b : L"(null)");
    SysFreeString(b); b = NULL;

    V_R8(&v) = -2.5;
    CHECK(fn_num(&v, 0, -1, 0, 0, 0, &b) == S_OK && b && wcscmp(b, L"-3") == 0,
          "S122-OPEN-12: VarFormatNumber(-2.5, 0) got=%ls", b ? b : L"(null)");
    SysFreeString(b); b = NULL;

    /* Largest IEEE-754 double strictly < 0.5 must round to 0, not 1 */
    V_R8(&v) = 0.49999999999999994;
    CHECK(fn_num(&v, 0, -1, 0, 0, 0, &b) == S_OK && b && wcscmp(b, L"0") == 0,
          "S122-OPEN-12: VarFormatNumber(0.5-eps, 0) got=%ls", b ? b : L"(null)");
    SysFreeString(b); b = NULL;

    /* VarFormatPercent shares format_number_core */
    V_R8(&v) = 0.025;
    CHECK(fn_pct(&v, 0, -1, 0, 0, 0, &b) == S_OK && b && wcscmp(b, L"3%") == 0,
          "S122-OPEN-12: VarFormatPercent(0.025, 0) got=%ls", b ? b : L"(null)");
    SysFreeString(b); b = NULL;

    /* Negative with parens and suppressed leading zero (respects LOCALE_USER_DEFAULT decimal sep) */
    WCHAR dec_sep[8] = L".", exp_neg[16];
    GetLocaleInfoW(LOCALE_USER_DEFAULT, LOCALE_SDECIMAL, dec_sep, 8);
    wsprintfW(exp_neg, L"(%ls50)", dec_sep);
    V_R8(&v) = -0.5;
    CHECK(fn_num(&v, 2, 0, -1, 0, 0, &b) == S_OK && b && wcscmp(b, exp_neg) == 0,
          "S122-OPEN-12: VarFormatNumber(-0.5, parens) got=%ls exp=%ls", b ? b : L"(null)", exp_neg);
    SysFreeString(b); b = NULL;

    CHECK(fn_num(&v, -2, -1, 0, 0, 0, &b) == E_INVALIDARG, "S122-OPEN-12: iNumDig=-2 -> E_INVALIDARG");
    FreeLibrary(oa);
}

static void test_open15_timeformat_flags(HMODULE k32)
{
    pGetTimeFormatEx fn_tf = (pGetTimeFormatEx)GetProcAddress(k32, "GetTimeFormatEx");
    CHECK(fn_tf != NULL, "S122-OPEN-15: GetTimeFormatEx missing");
    if (!fn_tf) return;

    SYSTEMTIME st = { 2026, 6, 1, 15, 14, 5, 9, 0 };
    SYSTEMTIME st60 = st;
    st60.wSecond = 60;
    WCHAR wb[64] = { 0 };
    char ab[64] = { 0 };

    SetLastError(0);
    CHECK(fn_tf(L"en-US", 0x100, &st, NULL, wb, 64) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "S122-OPEN-15: GetTimeFormatEx(0x100)");
    SetLastError(0);
    CHECK(fn_tf(L"en-US", 0x10, &st, L"HH:mm", wb, 64) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "S122-OPEN-15: GetTimeFormatEx(0x10, fmt)");
    SetLastError(0);
    CHECK(GetTimeFormatW(0x409, 0x100, &st, NULL, wb, 64) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "S122-OPEN-15: GetTimeFormatW(0x100)");
    SetLastError(0);
    CHECK(GetTimeFormatA(0x409, 0x100, &st, NULL, ab, 64) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "S122-OPEN-15: GetTimeFormatA(0x100)");

    /* LOCALE_USE_CP_ACP stays valid for GetTimeFormatA, rejected on W/Ex */
    SetLastError(0);
    CHECK(GetTimeFormatA(0x409, LOCALE_USE_CP_ACP, &st, NULL, ab, 64) > 0,
          "S122-OPEN-15: GetTimeFormatA(LOCALE_USE_CP_ACP) ok");
    SetLastError(0);
    CHECK(fn_tf(L"en-US", LOCALE_USE_CP_ACP, &st, NULL, wb, 64) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "S122-OPEN-15: GetTimeFormatEx(LOCALE_USE_CP_ACP) rejected");

    /* Valid flags and wSecond == 60 still succeed */
    SetLastError(0);
    int n60 = fn_tf(L"en-US", 0, &st60, L"HH:mm:ss", wb, 64);
    CHECK(n60 == 9 && GetLastError() == 0 && wcscmp(wb, L"14:05:60") == 0,
          "S122-OPEN-15: wSecond==60 n=%d wb=%ls", n60, wb);
    CHECK(fn_tf(L"en-US", TIME_FORCE24HOURFORMAT | TIME_NOSECONDS, &st, NULL, wb, 64) == 9 &&
          wcscmp(wb, L"14:05 PM") == 0, "S122-OPEN-15: valid flags wb=%ls", wb);
}

static void test_open16_titlecase_invariant(HMODULE k32)
{
    pLCMapStringEx fn = (pLCMapStringEx)GetProcAddress(k32, "LCMapStringEx");
    CHECK(fn != NULL, "S122-OPEN-16: LCMapStringEx missing");
    if (!fn) return;

    WCHAR b[64] = { 0 };
    CHECK(fn(L"", 0x300 /* LCMAP_TITLECASE */, L"hello", -1, b, 64, NULL, NULL, 0) == 6 &&
          wcscmp(b, L"Hello") == 0, "S122-OPEN-16: invariant L\"hello\" -> %ls", b);
    CHECK(fn(L"", 0x300, L"hello wORLD", -1, b, 64, NULL, NULL, 0) == 12 &&
          wcscmp(b, L"Hello World") == 0, "S122-OPEN-16: invariant L\"hello wORLD\" -> %ls", b);
    CHECK(LCMapStringW(LOCALE_INVARIANT, 0x300, L"foo bAR", -1, b, 64) == 8 &&
          wcscmp(b, L"Foo Bar") == 0, "S122-OPEN-16: LCMapStringW(INVARIANT) -> %ls", b);
}

static void test_open17_getstringtypeexw_lcid(void)
{
    WORD c1[4] = { 0 };
    SetLastError(0);
    CHECK(!GetStringTypeExW(0xDEADu, CT_CTYPE1, L"A", 1, c1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "S122-OPEN-17: GetStringTypeExW(0xDEAD)");
    SetLastError(0);
    CHECK(!GetStringTypeExW(0x12345678u, CT_CTYPE1, L"A", 1, c1) && GetLastError() == ERROR_INVALID_PARAMETER,
          "S122-OPEN-17: GetStringTypeExW(0x12345678)");
    CHECK(GetStringTypeExW(0x409, CT_CTYPE1, L"A", 1, c1) && (c1[0] & C1_UPPER),
          "S122-OPEN-17: GetStringTypeExW(0x409) valid");
    CHECK(GetStringTypeExW(LOCALE_INVARIANT, CT_CTYPE1, L"a", 1, c1) && (c1[0] & C1_LOWER),
          "S122-OPEN-17: GetStringTypeExW(INVARIANT) valid");
    CHECK(GetStringTypeExW(LOCALE_USER_DEFAULT, CT_CTYPE1, L"1", 1, c1) && (c1[0] & C1_DIGIT),
          "S122-OPEN-17: GetStringTypeExW(USER_DEFAULT) valid");
    CHECK(GetStringTypeExW(0, CT_CTYPE1, L" ", 1, c1) && (c1[0] & C1_SPACE),
          "S122-OPEN-17: GetStringTypeExW(0) valid");
}

int main(void)
{
    HMODULE k32 = GetModuleHandleW(L"kernel32.dll");
    test_open3_num_curr_zz(k32);
    test_open4_findnls(k32);
    test_open11_msi_formatrecord();
    test_open12_oleaut_varformat();
    test_open15_timeformat_flags(k32);
    test_open16_titlecase_invariant(k32);
    test_open17_getstringtypeexw_lcid();
    if (g_fails) {
        printf("TEST_S122_NLS_MSI_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_S122_NLS_MSI_1440 OK\n");
    return 0;
}
