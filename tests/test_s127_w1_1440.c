/*
 * Regression test for Sweep 127 Wave 1 (Win11 10.0.26100 parity):
 *   - S127-OPEN-3 (src/comctl32.cpp): Rebar RB_INSERTBAND/RB_SETBANDINFO/RB_GETBANDINFO
 *     accept small cbSize (e.g. 12 with fMask=0) and validate cbSize against requested fMask fields
 *   - S127-OPEN-4 (src/wininet.cpp): InternetCrackUrlW/A("http:///path") -> ERROR_INTERNET_INVALID_URL (12005)
 *     while bare "http://" stays ERROR_INTERNET_UNRECOGNIZED_SCHEME (12006)
 *   - S127-OPEN-5 (src/file_path.cpp): SetCurrentDirectoryW/A("") -> ERROR_INVALID_NAME (123)
 *   - S127-OPEN-7 (src/crypto_cng_props.inc): BCryptSetProperty on hash alg handle -> STATUS_INVALID_HANDLE (0xC0000008)
 *   - S127-OPEN-8 (src/oleaut32_var.cpp): VarParseNumFromStr resets pnumprs->cDig = 0 on DISP_E_TYPEMISMATCH
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <wininet.h>
#include <oleauto.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS_T;
#ifndef STATUS_INVALID_HANDLE
#define STATUS_INVALID_HANDLE ((NTSTATUS_T)0xC0000008L)
#endif
#ifndef STATUS_ACCESS_DENIED
#define STATUS_ACCESS_DENIED  ((NTSTATUS_T)0xC0000022L)
#endif
#ifndef STATUS_NOT_SUPPORTED
#define STATUS_NOT_SUPPORTED  ((NTSTATUS_T)0xC00000BBL)
#endif

static void test_rebar_cbsize(void)
{
    HMODULE hcc = LoadLibraryW(L"comctl32.dll");
    CHECK(hcc != NULL, "LoadLibraryW(comctl32)");
    if (!hcc) return;
    typedef BOOL (WINAPI *fn_icce)(const INITCOMMONCONTROLSEX *);
    fn_icce pIcce = (fn_icce)(void *)GetProcAddress(hcc, "InitCommonControlsEx");
    if (pIcce) {
        INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_COOL_CLASSES };
        pIcce(&icc);
    }

    HWND par = CreateWindowExW(0, L"STATIC", L"s127par", WS_OVERLAPPEDWINDOW,
                               0, 0, 320, 120, NULL, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(par != NULL, "CreateWindowExW parent");
    if (!par) return;
    HWND hrb = CreateWindowExW(0, REBARCLASSNAMEW, NULL, WS_CHILD,
                               0, 0, 300, 30, par, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(hrb != NULL, "CreateWindowExW ReBarWindow32");
    if (!hrb) { DestroyWindow(par); return; }

    /* S127-WO-10 exact case: cbSize=12, fMask=0 must succeed on Win11 26100 */
    REBARBANDINFOW rbi;
    memset(&rbi, 0, sizeof rbi);
    rbi.cbSize = 12;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) != 0,
          "RB_INSERTBANDW cbSize=12 fMask=0 should succeed");
    CHECK(SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0) == 1,
          "band count after cbSize=12 insert");

    /* Small cbSize=12 with RBBIM_STYLE (fits in 12 bytes) */
    REBARBANDINFOA rba;
    memset(&rba, 0, sizeof rba);
    rba.cbSize = 12;
    rba.fMask = RBBIM_STYLE;
    rba.fStyle = RBBS_BREAK;
    CHECK(SendMessageA(hrb, RB_INSERTBANDA, (WPARAM)-1, (LPARAM)&rba) != 0,
          "RB_INSERTBANDA cbSize=12 RBBIM_STYLE should succeed");
    CHECK(SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0) == 2,
          "band count after 2nd insert");

    /* RB_GETBANDINFOW & RB_SETBANDINFOW with cbSize=12 RBBIM_STYLE */
    memset(&rbi, 0, sizeof rbi);
    rbi.cbSize = 12;
    rbi.fMask = RBBIM_STYLE;
    CHECK(SendMessageW(hrb, RB_GETBANDINFOW, 1, (LPARAM)&rbi) != 0 && rbi.fStyle == RBBS_BREAK,
          "RB_GETBANDINFOW cbSize=12 RBBIM_STYLE got style=0x%x", rbi.fStyle);

    rbi.fStyle = RBBS_FIXEDSIZE;
    CHECK(SendMessageW(hrb, RB_SETBANDINFOW, 1, (LPARAM)&rbi) != 0,
          "RB_SETBANDINFOW cbSize=12 RBBIM_STYLE should succeed");
    memset(&rba, 0, sizeof rba);
    rba.cbSize = 12;
    rba.fMask = RBBIM_STYLE;
    CHECK(SendMessageA(hrb, RB_GETBANDINFOA, 1, (LPARAM)&rba) != 0 && rba.fStyle == RBBS_FIXEDSIZE,
          "RB_GETBANDINFOA cbSize=12 RBBIM_STYLE got style=0x%x", rba.fStyle);

    /* cbSize=8 with fMask=0 fits cbSize+fMask */
    memset(&rbi, 0, sizeof rbi);
    rbi.cbSize = 8;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) != 0,
          "RB_INSERTBANDW cbSize=8 fMask=0 should succeed");
    CHECK(SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0) == 3, "band count=3");

    /* Too small for header (cbSize=0, 4) or for requested fMask fields must fail */
    memset(&rbi, 0, sizeof rbi);
    rbi.cbSize = 0;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) == 0, "cbSize=0 must fail");
    rbi.cbSize = 4;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) == 0, "cbSize=4 must fail");
    rbi.cbSize = 8;
    rbi.fMask = RBBIM_STYLE;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) == 0, "cbSize=8 RBBIM_STYLE must fail");
    rbi.cbSize = 12;
    rbi.fMask = RBBIM_COLORS;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) == 0, "cbSize=12 RBBIM_COLORS must fail");
    rbi.fMask = RBBIM_TEXT;
    rbi.lpText = L"x";
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) == 0, "cbSize=12 RBBIM_TEXT must fail");
    rbi.fMask = RBBIM_SIZE;
    rbi.cx = 50;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) == 0, "cbSize=12 RBBIM_SIZE must fail");
    CHECK(SendMessageW(hrb, RB_SETBANDINFOW, 0, (LPARAM)&rbi) == 0, "SETBANDINFOW cbSize=12 RBBIM_SIZE must fail");
    CHECK(SendMessageW(hrb, RB_GETBANDINFOW, 0, (LPARAM)&rbi) == 0, "GETBANDINFOW cbSize=12 RBBIM_SIZE must fail");
    rbi.fMask = RBBIM_LPARAM;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) == 0, "cbSize=12 RBBIM_LPARAM must fail");

    /* V6 struct still works as expected */
    memset(&rbi, 0, sizeof rbi);
    rbi.cbSize = REBARBANDINFOW_V6_SIZE;
    rbi.fMask = RBBIM_TEXT | RBBIM_SIZE;
    rbi.lpText = L"Band0";
    rbi.cx = 100;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) != 0,
          "RB_INSERTBANDW V6 should succeed");
    CHECK(SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0) == 4, "band count=4");

    /* V3 struct with V6 mask bit stays accepted (never stricter than main) */
    memset(&rbi, 0, sizeof rbi);
    rbi.cbSize = (UINT)(offsetof(REBARBANDINFOW, wID) + sizeof(UINT));
    rbi.fMask = RBBIM_ID | RBBIM_IDEALSIZE;
    rbi.wID = 42;
    CHECK(SendMessageW(hrb, RB_INSERTBANDW, (WPARAM)-1, (LPARAM)&rbi) != 0,
          "RB_INSERTBANDW V3 with V6 mask must stay accepted");
    CHECK(SendMessageW(hrb, RB_GETBANDCOUNT, 0, 0) == 5, "band count=5");

    DestroyWindow(hrb);
    DestroyWindow(par);
}

static void test_wininet_crackurl_empty_host(void)
{
    HMODULE hinet = LoadLibraryW(L"wininet.dll");
    CHECK(hinet != NULL, "LoadLibraryW(wininet)");
    if (!hinet) return;
    typedef BOOL (WINAPI *fn_cuw)(LPCWSTR, DWORD, DWORD, LPURL_COMPONENTSW);
    typedef BOOL (WINAPI *fn_cua)(LPCSTR, DWORD, DWORD, LPURL_COMPONENTSA);
    fn_cuw cuw = (fn_cuw)(void *)GetProcAddress(hinet, "InternetCrackUrlW");
    fn_cua cua = (fn_cua)(void *)GetProcAddress(hinet, "InternetCrackUrlA");
    CHECK(cuw && cua, "InternetCrackUrlW/A exports");
    if (!cuw || !cua) return;

    WCHAR whost[64], wpath[64];
    char ahost[64], apath[64];
    URL_COMPONENTSW ucw;
    URL_COMPONENTSA uca;

    /* http:///path -> ERROR_INTERNET_INVALID_URL (12005), writes nothing */
    memset(&ucw, 0, sizeof ucw); ucw.dwStructSize = sizeof ucw;
    ucw.lpszHostName = whost; ucw.dwHostNameLength = 64;
    ucw.lpszUrlPath = wpath; ucw.dwUrlPathLength = 64;
    SetLastError(0x12345);
    CHECK(!cuw(L"http:///path", 0, 0, &ucw) && GetLastError() == ERROR_INTERNET_INVALID_URL &&
          ucw.nScheme == 0 && ucw.nPort == 0,
          "InternetCrackUrlW('http:///path') gle=%lu (want 12005)", GetLastError());

    memset(&uca, 0, sizeof uca); uca.dwStructSize = sizeof uca;
    uca.lpszHostName = ahost; uca.dwHostNameLength = 64;
    uca.lpszUrlPath = apath; uca.dwUrlPathLength = 64;
    SetLastError(0x12345);
    CHECK(!cua("http:///path", 0, 0, &uca) && GetLastError() == ERROR_INTERNET_INVALID_URL,
          "InternetCrackUrlA('http:///path') gle=%lu (want 12005)", GetLastError());

    /* Other empty-host URLs with tail (port, query, https path) -> 12005 */
    SetLastError(0x12345);
    CHECK(!cuw(L"https:///a/b", 0, 0, &ucw) && GetLastError() == ERROR_INTERNET_INVALID_URL,
          "https:///a/b gle=%lu", GetLastError());
    SetLastError(0x12345);
    CHECK(!cuw(L"http://:80", 0, 0, &ucw) && GetLastError() == ERROR_INTERNET_INVALID_URL,
          "http://:80 gle=%lu", GetLastError());
    SetLastError(0x12345);
    CHECK(!cuw(L"http://?q=1", 0, 0, &ucw) && GetLastError() == ERROR_INTERNET_INVALID_URL,
          "http://?q=1 gle=%lu", GetLastError());

    /* Bare http:// (empty tail) stays ERROR_INTERNET_UNRECOGNIZED_SCHEME (12006) */
    memset(&ucw, 0, sizeof ucw); ucw.dwStructSize = sizeof ucw;
    ucw.dwHostNameLength = 1; ucw.dwUrlPathLength = 1;
    SetLastError(0x12345);
    CHECK(!cuw(L"http://", 0, 0, &ucw) && GetLastError() == ERROR_INTERNET_UNRECOGNIZED_SCHEME,
          "InternetCrackUrlW('http://') gle=%lu (want 12006)", GetLastError());

    memset(&uca, 0, sizeof uca); uca.dwStructSize = sizeof uca;
    uca.dwHostNameLength = 1; uca.dwUrlPathLength = 1;
    SetLastError(0x12345);
    CHECK(!cua("http://", 0, 0, &uca) && GetLastError() == ERROR_INTERNET_UNRECOGNIZED_SCHEME,
          "InternetCrackUrlA('http://') gle=%lu (want 12006)", GetLastError());

    /* Missing scheme stays 12006, valid URL still succeeds */
    SetLastError(0x12345);
    CHECK(!cuw(L"example.com/a", 0, 0, &ucw) && GetLastError() == ERROR_INTERNET_UNRECOGNIZED_SCHEME,
          "example.com/a gle=%lu", GetLastError());
    memset(&ucw, 0, sizeof ucw); ucw.dwStructSize = sizeof ucw;
    ucw.lpszHostName = whost; ucw.dwHostNameLength = 64;
    CHECK(cuw(L"http://ex.com/a", 0, 0, &ucw) && wcscmp(whost, L"ex.com") == 0,
          "valid http://ex.com/a");
}

static void test_setcurdir_empty(void)
{
    WCHAR orig[MAX_PATH] = { 0 }, after[MAX_PATH] = { 0 };
    DWORD n = GetCurrentDirectoryW(MAX_PATH, orig);
    CHECK(n > 0 && n < MAX_PATH, "GetCurrentDirectoryW orig");

    SetLastError(0x12345);
    CHECK(!SetCurrentDirectoryW(L"") && GetLastError() == ERROR_INVALID_NAME,
          "SetCurrentDirectoryW(L\"\") gle=%lu (want 123)", GetLastError());

    SetLastError(0x12345);
    CHECK(!SetCurrentDirectoryA("") && GetLastError() == ERROR_INVALID_NAME,
          "SetCurrentDirectoryA(\"\") gle=%lu (want 123)", GetLastError());

    SetLastError(0x12345);
    CHECK(!SetCurrentDirectoryW(NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetCurrentDirectoryW(NULL) gle=%lu (want 87)", GetLastError());

    DWORD n2 = GetCurrentDirectoryW(MAX_PATH, after);
    CHECK(n2 == n && wcscmp(orig, after) == 0, "CWD unchanged after failed SetCurrentDirectory");
}

static void test_bcrypt_setprop_hash_alg(void)
{
    HMODULE hbc = LoadLibraryW(L"bcrypt.dll");
    CHECK(hbc != NULL, "LoadLibraryW(bcrypt)");
    if (!hbc) return;
    typedef NTSTATUS_T (WINAPI *fn_open)(void **, LPCWSTR, LPCWSTR, ULONG);
    typedef NTSTATUS_T (WINAPI *fn_close)(void *, ULONG);
    typedef NTSTATUS_T (WINAPI *fn_setp)(void *, LPCWSTR, BYTE *, ULONG, ULONG);
    fn_open  bopen  = (fn_open)(void *)GetProcAddress(hbc, "BCryptOpenAlgorithmProvider");
    fn_close bclose = (fn_close)(void *)GetProcAddress(hbc, "BCryptCloseAlgorithmProvider");
    fn_setp  bsetp  = (fn_setp)(void *)GetProcAddress(hbc, "BCryptSetProperty");
    CHECK(bopen && bclose && bsetp, "BCrypt exports");
    if (!bopen || !bclose || !bsetp) return;

    void *hsha = NULL, *hmd5 = NULL, *haes = NULL;
    ULONG v = 32;
    CHECK(bopen(&hsha, L"SHA256", NULL, 0) == 0 && hsha != NULL, "open SHA256");
    if (hsha) {
        NTSTATUS_T st1 = bsetp(hsha, L"HashDigestLength", (BYTE *)&v, sizeof v, 0);
        CHECK(st1 == STATUS_INVALID_HANDLE, "SHA256 SetProperty(HashDigestLength) = 0x%08lx (want 0xC0000008)", (unsigned long)st1);
        NTSTATUS_T st2 = bsetp(hsha, L"ChainingMode", (BYTE *)L"ChainingModeCBC", sizeof L"ChainingModeCBC", 0);
        CHECK(st2 == STATUS_INVALID_HANDLE, "SHA256 SetProperty(ChainingMode) = 0x%08lx (want 0xC0000008)", (unsigned long)st2);
        NTSTATUS_T st3 = bsetp(hsha, L"NoSuchProp_S127", (BYTE *)&v, sizeof v, 0);
        CHECK(st3 == STATUS_INVALID_HANDLE, "SHA256 SetProperty(unknown) = 0x%08lx (want 0xC0000008)", (unsigned long)st3);
        bclose(hsha, 0);
    }

    CHECK(bopen(&hmd5, L"MD5", NULL, 0) == 0 && hmd5 != NULL, "open MD5");
    if (hmd5) {
        NTSTATUS_T st = bsetp(hmd5, L"HashDigestLength", (BYTE *)&v, sizeof v, 0);
        CHECK(st == STATUS_INVALID_HANDLE, "MD5 SetProperty = 0x%08lx (want 0xC0000008)", (unsigned long)st);
        bclose(hmd5, 0);
    }

    /* Pseudo-handle stays STATUS_ACCESS_DENIED (0xC0000022) */
    NTSTATUS_T stp = bsetp((void *)(ULONG_PTR)0x41 /* BCRYPT_SHA256_ALG_HANDLE */, L"HashDigestLength", (BYTE *)&v, sizeof v, 0);
    CHECK(stp == STATUS_ACCESS_DENIED, "pseudo SHA256 SetProperty = 0x%08lx (want 0xC0000022)", (unsigned long)stp);

    /* Cipher alg handle stays STATUS_NOT_SUPPORTED (0xC00000BB) for unsupported props */
    CHECK(bopen(&haes, L"AES", NULL, 0) == 0 && haes != NULL, "open AES");
    if (haes) {
        NTSTATUS_T sta = bsetp(haes, L"NoSuchProp_S127", (BYTE *)&v, sizeof v, 0);
        CHECK(sta == STATUS_NOT_SUPPORTED, "AES SetProperty(unknown) = 0x%08lx (want 0xC00000BB)", (unsigned long)sta);
        bclose(haes, 0);
    }
}

static void test_varparsenum_reset_cdig(void)
{
    HMODULE hoa = LoadLibraryW(L"oleaut32.dll");
    CHECK(hoa != NULL, "LoadLibraryW(oleaut32)");
    if (!hoa) return;
    typedef HRESULT (WINAPI *fn_vpns)(LPCOLESTR, LCID, ULONG, NUMPARSE *, BYTE *);
    fn_vpns vpns = (fn_vpns)(void *)GetProcAddress(hoa, "VarParseNumFromStr");
    CHECK(vpns != NULL, "VarParseNumFromStr export");
    if (!vpns) return;

    NUMPARSE np;
    BYTE digs[32];

    /* Valid parse */
    memset(&np, 0, sizeof np);
    np.cDig = 32;
    np.dwInFlags = NUMPRS_STD;
    HRESULT hr = vpns(L"  -1,234.56 ", 0x0409, 0, &np, digs);
    CHECK(hr == S_OK && np.cDig == 6 && np.nPwr10 == -2,
          "valid parse hr=0x%08lx cDig=%d pwr=%d", (unsigned long)hr, np.cDig, np.nPwr10);

    /* Empty string -> DISP_E_TYPEMISMATCH and cDig reset to 0 */
    np.cDig = 32;
    hr = vpns(L"", 0x0409, 0, &np, digs);
    CHECK(hr == DISP_E_TYPEMISMATCH && np.cDig == 0 && np.cchUsed == 0 &&
          np.dwOutFlags == 0 && np.nPwr10 == 0,
          "empty parse hr=0x%08lx cDig=%d cch=%d out=0x%lx pwr=%d",
          (unsigned long)hr, np.cDig, np.cchUsed, (unsigned long)np.dwOutFlags, np.nPwr10);

    /* Non-numeric -> DISP_E_TYPEMISMATCH and cDig reset to 0 */
    np.cDig = 32;
    hr = vpns(L"abc", 0x0409, 0, &np, digs);
    CHECK(hr == DISP_E_TYPEMISMATCH && np.cDig == 0,
          "non-numeric hr=0x%08lx cDig=%d", (unsigned long)hr, np.cDig);

    /* Unclosed paren -> DISP_E_TYPEMISMATCH and cDig reset to 0 */
    np.cDig = 32;
    hr = vpns(L"(123", 0x0409, 0, &np, digs);
    CHECK(hr == DISP_E_TYPEMISMATCH && np.cDig == 0,
          "unclosed paren hr=0x%08lx cDig=%d", (unsigned long)hr, np.cDig);

    /* Trailing junk with NUMPRS_USE_ALL -> DISP_E_TYPEMISMATCH and cDig reset to 0 */
    np.cDig = 32;
    np.dwInFlags = NUMPRS_STD | NUMPRS_USE_ALL;
    hr = vpns(L"123xyz", 0x0409, 0, &np, digs);
    CHECK(hr == DISP_E_TYPEMISMATCH && np.cDig == 0,
          "trailing junk hr=0x%08lx cDig=%d", (unsigned long)hr, np.cDig);

    /* Follow-up valid parse still works */
    np.cDig = 32;
    np.dwInFlags = NUMPRS_STD;
    hr = vpns(L"42", 0x0409, 0, &np, digs);
    CHECK(hr == S_OK && np.cDig == 2 && digs[0] == 4 && digs[1] == 2,
          "followup valid parse hr=0x%08lx cDig=%d", (unsigned long)hr, np.cDig);
}

int main(void)
{
    test_rebar_cbsize();
    test_wininet_crackurl_empty_host();
    test_setcurdir_empty();
    test_bcrypt_setprop_hash_alg();
    test_varparsenum_reset_cdig();
    if (g_fail) {
        printf("TEST_S127_W1_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_S127_W1_1440 OK\n");
    return 0;
}
