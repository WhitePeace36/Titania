/* Wave 1024: Win11 26100 parity for Sweep Packs 75 and 76 (tools/win_probe/sweep7{5,6}_oracle.c):
 *   comctl32 (inverted trackbar range, UDM_GETPOS32 unclamped, tab insert while nothing is focused), ole32
 *   (file moniker ".." collapse / hash / self-relative path, class + composite RelativePathTo, Shell ProgIDs,
 *   lnkfile, CLSIDFromString partial Data4), bcrypt (HKDF flags and empty secret, REUSABLE on a cipher, finished
 *   hash handle, IV checks after the size query, ImportKey on a hash), MEM_RESET protection, NtQuerySection size,
 *   GDI (GetPixel outside the clip, FillRect over a deleted selected brush), shlwapi (ColorAdjustLuma,
 *   StrFormatKBSizeW wrap, StrToInt64ExW(NULL)), NLS transient locales ("xx-XX"), crypt32 (CNG-only OIDs, ALGID
 *   in the signature group, X.500 parse errors, CertNameToStr decode error, CryptBinaryToString HEXADDR size,
 *   CryptStringToBinary HEXASCII / BASE64 junk), WinHTTP/WinINet (CreateUrl, ICU_REJECT_USERPWD, host decode,
 *   time buffers and lone words), GDI+ (matrix times itself, PARGB LockBits write, untouched pixels after draws),
 *   unknown locale tags not starving real ones.
 */
#define _WIN32_WINNT 0x0A00
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <objbase.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <shlwapi.h>
#include <winhttp.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC gp(const char *dll, const char *fn)
{
    HMODULE m = LoadLibraryA(dll);
    return m ? GetProcAddress(m, fn) : NULL;
}

/* ------------------------------------------------------------------ comctl32 */
static void test_comctl(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_BAR_CLASSES | ICC_UPDOWN_CLASS | ICC_TAB_CLASSES };
    InitCommonControlsEx(&icc);
    HWND tb = CreateWindowW(TRACKBAR_CLASSW, L"", WS_POPUP, 0, 0, 100, 30, NULL, NULL, NULL, NULL);
    CHECK(tb != NULL, "trackbar");
    if (tb) {
        SendMessageW(tb, TBM_SETPOS, TRUE, 5);
        SendMessageW(tb, TBM_SETRANGE, TRUE, MAKELONG(28, 17));   /* min above max: the thumb rests at min */
        CHECK(SendMessageW(tb, TBM_GETPOS, 0, 0) == 28, "inverted range pos %ld", (long)SendMessageW(tb, TBM_GETPOS, 0, 0));
        DestroyWindow(tb);
    }
    HWND ud = CreateWindowW(UPDOWN_CLASSW, L"", WS_POPUP, 0, 0, 20, 30, NULL, NULL, NULL, NULL);
    CHECK(ud != NULL, "updown");
    if (ud) {
        SendMessageW(ud, UDM_SETRANGE32, 0, 200);
        SendMessageW(ud, UDM_SETPOS32, 0, 139);
        SendMessageW(ud, UDM_SETRANGE32, (WPARAM)-26, 61);
        BOOL err = FALSE;
        LRESULT p32 = SendMessageW(ud, UDM_GETPOS32, 0, (LPARAM)&err);
        CHECK(p32 == 139 && err, "GETPOS32 outside a later range: %ld err %d", (long)p32, err);
        LRESULT p16 = SendMessageW(ud, UDM_GETPOS, 0, 0);
        CHECK(LOWORD(p16) == 61 && HIWORD(p16), "GETPOS clamps: %08lx", (unsigned long)p16);
        DestroyWindow(ud);
    }
    HWND tc = CreateWindowW(WC_TABCONTROLW, L"", WS_POPUP, 0, 0, 200, 50, NULL, NULL, NULL, NULL);
    CHECK(tc != NULL, "tab");
    if (tc) {
        TCITEMW ti = { TCIF_TEXT };
        ti.pszText = (WCHAR *)L"a";
        for (int i = 0; i < 3; i++) SendMessageW(tc, TCM_INSERTITEMW, i, (LPARAM)&ti);
        CHECK(SendMessageW(tc, TCM_GETCURSEL, 0, 0) == 0, "first insert selects");
        SendMessageW(tc, TCM_DELETEITEM, 0, 0);   /* the selected and focused item: nothing left selected */
        CHECK(SendMessageW(tc, TCM_GETCURSEL, 0, 0) == -1, "no selection after delete");
        SendMessageW(tc, TCM_INSERTITEMW, 1, (LPARAM)&ti);
        CHECK(SendMessageW(tc, TCM_GETCURSEL, 0, 0) == 1, "insert with no focus selects: %ld", (long)SendMessageW(tc, TCM_GETCURSEL, 0, 0));
        DestroyWindow(tc);
    }
}

/* ------------------------------------------------------------------ ole32 */
static void test_ole(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IMoniker *a = NULL, *b = NULL, *rel = NULL;
    CHECK(CreateFileMoniker(L"C:\\sw75\\dir\\..\\file.txt", &a) == S_OK, "file moniker");
    if (a) {
        IBindCtx *bc = NULL;
        CreateBindCtx(0, &bc);
        WCHAR *dn = NULL;
        CHECK(IMoniker_GetDisplayName(a, bc, NULL, &dn) == S_OK && dn && !wcscmp(dn, L"C:\\sw75\\file.txt"), "dir\\.. collapsed: %ls", dn ? dn : L"(null)");
        CoTaskMemFree(dn);
        if (bc) IBindCtx_Release(bc);
        IMoniker_Release(a); a = NULL;
    }
    CreateFileMoniker(L"..\\rel\\a.txt", &a);
    CreateFileMoniker(L"rel\\a.txt", &b);
    if (a && b) {
        DWORD ha = 0, hb = 0;
        IMoniker_Hash(a, &ha); IMoniker_Hash(b, &hb);
        CHECK(ha == (hb ^ 1), "hash of ..\\rel\\a.txt %08lx vs %08lx", ha, hb);
        CHECK(IMoniker_RelativePathTo(a, a, &rel) == S_OK, "relative to itself");
        if (rel) IMoniker_Release(rel);
    }
    if (a) IMoniker_Release(a);
    if (b) IMoniker_Release(b);
    /* a class moniker has no relative path: MonikerRelativePathTo's "him" */
    static const CLSID clsid_sl = { 0x00021401, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
    IMoniker *cm = NULL, *fm = NULL;
    CreateClassMoniker(&clsid_sl, &cm);
    CreateFileMoniker(L"C:\\x.txt", &fm);
    if (cm && fm) {
        rel = NULL;
        CHECK(IMoniker_RelativePathTo(cm, fm, &rel) == MK_S_HIM, "class moniker RelativePathTo");
        if (rel) IMoniker_Release(rel);
    }
    /* a composite asks its first part: two pointer monikers give E_NOTIMPL */
    IMoniker *p1 = NULL, *p2 = NULL, *comp = NULL;
    CreatePointerMoniker((IUnknown *)fm, &p1);
    CreatePointerMoniker((IUnknown *)fm, &p2);
    if (p1 && p2 && CreateGenericComposite(p1, p2, &comp) == S_OK) {
        rel = NULL;
        CHECK(IMoniker_RelativePathTo(comp, fm, &rel) == E_NOTIMPL, "composite RelativePathTo");
        if (rel) IMoniker_Release(rel);
        IMoniker_Release(comp);
    }
    if (p1) IMoniker_Release(p1);
    if (p2) IMoniker_Release(p2);
    if (cm) IMoniker_Release(cm);
    if (fm) IMoniker_Release(fm);

    static const CLSID clsid_shell = { 0x13709620, 0xC279, 0x11CE, { 0xA4, 0x9E, 0x44, 0x45, 0x53, 0x54, 0x00, 0x00 } };
    CLSID c;
    CHECK(CLSIDFromProgID(L"Shell.Application", &c) == S_OK && IsEqualCLSID(&c, &clsid_shell), "Shell.Application");
    WCHAR *pid = NULL;
    CHECK(ProgIDFromCLSID(&clsid_shell, &pid) == S_OK && pid && !wcscmp(pid, L"Shell.Application.1"), "ProgID %ls", pid ? pid : L"(null)");
    CoTaskMemFree(pid);
    CHECK(CLSIDFromProgID(L"lnkfile", &c) == S_OK && IsEqualCLSID(&c, &clsid_sl), "lnkfile");
    /* one hex digit short: the last Data4 byte is not stored */
    memset(&c, 0xA5, sizeof c);
    CHECK(CLSIDFromString(L"{00021401-0000-0000-C000-00000000004}", &c) == CO_E_CLASSSTRING &&
          c.Data1 == 0x00021401 && c.Data4[0] == 0xC0 && c.Data4[6] == 0 && c.Data4[7] == 0xA5, "partial Data4 %02x", c.Data4[7]);
    CoUninitialize();
}

/* ------------------------------------------------------------------ bcrypt */
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((NTSTATUS)0xC000000DL)
#endif
#define ST_INVALID_HANDLE ((NTSTATUS)0xC0000008L)
#define ST_INVALID_BUFFER_SIZE ((NTSTATUS)0xC0000206L)
#define ST_NOT_SUPPORTED ((NTSTATUS)0xC00000BBL)
static void test_bcrypt(void)
{
    BCRYPT_ALG_HANDLE h = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&h, L"HKDF", NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG) == STATUS_INVALID_PARAMETER, "HKDF + HMAC flag");
    if (h) { BCryptCloseAlgorithmProvider(h, 0); h = NULL; }
    CHECK(BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, BCRYPT_HASH_REUSABLE_FLAG) == STATUS_INVALID_PARAMETER, "AES + REUSABLE");
    if (h) { BCryptCloseAlgorithmProvider(h, 0); h = NULL; }
    if (BCryptOpenAlgorithmProvider(&h, L"HKDF", NULL, 0) == 0) {
        BCRYPT_KEY_HANDLE k = NULL;
        BYTE dummy = 0;
        CHECK(BCryptGenerateSymmetricKey(h, &k, NULL, 0, &dummy, 0, 0) == STATUS_INVALID_PARAMETER, "HKDF empty secret");
        if (k) BCryptDestroyKey(k);
        BCryptCloseAlgorithmProvider(h, 0); h = NULL;
    }
    if (BCryptOpenAlgorithmProvider(&h, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0) {
        BCRYPT_HASH_HANDLE hh = NULL;
        BYTE out[32];
        if (BCryptCreateHash(h, &hh, NULL, 0, NULL, 0, 0) == 0) {
            BCryptHashData(hh, (BYTE *)"abc", 3, 0);
            CHECK(BCryptFinishHash(hh, out, 32, 0) == 0, "finish");
            CHECK(BCryptHashData(hh, (BYTE *)"abc", 3, 0) == ST_INVALID_HANDLE, "data after finish");
            CHECK(BCryptFinishHash(hh, NULL, 0, 0) == ST_INVALID_HANDLE, "finish twice, before the argument check");
            BCryptDestroyHash(hh);
        }
        BCRYPT_KEY_HANDLE k = NULL;
        CHECK(BCryptImportKey(h, NULL, BCRYPT_KEY_DATA_BLOB, &k, NULL, 0, out, 32, 0) == ST_NOT_SUPPORTED, "ImportKey on a hash");
        BCryptCloseAlgorithmProvider(h, 0); h = NULL;
    }
    BCRYPT_KEY_HANDLE k0 = NULL;
    BYTE kb[16] = { 0 };
    CHECK(BCryptImportKey(NULL, NULL, BCRYPT_KEY_DATA_BLOB, &k0, NULL, 0, kb, 16, 0) == ST_INVALID_HANDLE, "ImportKey NULL alg");
    if (BCryptOpenAlgorithmProvider(&h, BCRYPT_AES_ALGORITHM, NULL, 0) == 0) {
        BCRYPT_KEY_HANDLE k = NULL;
        BYTE key[16] = { 1 }, iv[8] = { 0 }, in[16] = { 2 }, out[32];
        ULONG n = 0;
        BCryptSetProperty(h, BCRYPT_CHAINING_MODE, (BYTE *)BCRYPT_CHAIN_MODE_CBC, sizeof BCRYPT_CHAIN_MODE_CBC, 0);
        if (BCryptGenerateSymmetricKey(h, &k, NULL, 0, key, 16, 0) == 0) {
            /* a short IV: the size query still answers, the real call fails */
            CHECK(BCryptEncrypt(k, in, 16, NULL, iv, 8, NULL, 0, &n, 0) == 0 && n == 16, "size query with a short IV: %lu", n);
            CHECK(BCryptEncrypt(k, in, 16, NULL, iv, 8, out, 32, &n, 0) == ST_INVALID_BUFFER_SIZE, "short IV");
            BCryptDestroyKey(k);
        }
        BCryptCloseAlgorithmProvider(h, 0);
    }
}

/* ------------------------------------------------------------------ memory, sections */
typedef LONG (NTAPI *nt_alloc_t)(HANDLE, void **, ULONG_PTR, SIZE_T *, ULONG, ULONG);
typedef LONG (NTAPI *nt_qsec_t)(HANDLE, int, void *, SIZE_T, SIZE_T *);
typedef struct { void *Base; ULONG Attributes; LARGE_INTEGER Size; } SBI_;
static void test_vm(void)
{
    void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(p != NULL, "alloc");
    SetLastError(0);
    CHECK(!VirtualAlloc(p, 4096, MEM_RESET, 3) && GetLastError() == ERROR_INVALID_PARAMETER, "MEM_RESET with a bad protection");
    nt_alloc_t nalloc = (nt_alloc_t)gp("ntdll.dll", "NtAllocateVirtualMemory");
    if (nalloc && p) {
        void *b = p; SIZE_T sz = 4096;
        CHECK(nalloc(GetCurrentProcess(), &b, 0, &sz, MEM_RESET, 3) == (LONG)0xC0000045, "NtAllocateVirtualMemory MEM_RESET prot 3");
    }
    if (p) VirtualFree(p, 0, MEM_RELEASE);
    nt_qsec_t qs = (nt_qsec_t)gp("ntdll.dll", "NtQuerySection");
    HANDLE m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 1, NULL);
    if (qs && m) {
        SBI_ sbi; SIZE_T ret = 0;
        memset(&sbi, 0, sizeof sbi);
        CHECK(qs(m, 0, &sbi, sizeof sbi, &ret) == 0 && sbi.Size.QuadPart == 4096, "pagefile section size %lld", (long long)sbi.Size.QuadPart);
    }
    if (m) CloseHandle(m);
}

/* ------------------------------------------------------------------ GDI */
static void test_gdi(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    BITMAPINFO bi = { { sizeof(BITMAPINFOHEADER), 10, -10, 1, 32, BI_RGB } };
    void *bits = NULL;
    HBITMAP bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ ob = SelectObject(dc, bm);
    IntersectClipRect(dc, 0, 0, 5, 5);
    CHECK(GetPixel(dc, 2, 2) != CLR_INVALID, "inside the clip");
    CHECK(GetPixel(dc, 7, 7) == CLR_INVALID, "outside the clip: %08lx", (unsigned long)GetPixel(dc, 7, 7));
    SelectClipRgn(dc, NULL);
    /* FillRect over a deleted (doomed) selected brush leaves the passed brush selected */
    HBRUSH a = CreateSolidBrush(RGB(1, 2, 3)), b2 = CreateSolidBrush(RGB(4, 5, 6));
    SelectObject(dc, a);
    DeleteObject(a);
    RECT rc = { 0, 0, 4, 4 };
    FillRect(dc, &rc, b2);
    CHECK(GetCurrentObject(dc, OBJ_BRUSH) == b2, "FillRect brush after a doomed one");
    SelectObject(dc, GetStockObject(WHITE_BRUSH));
    DeleteObject(b2);
    SelectObject(dc, ob);
    DeleteObject(bm);
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ shlwapi */
static void test_shlwapi(void)
{
    static const struct { COLORREF in; int n; BOOL scale; COLORREF out; } luma[] = {
        { 0x000000, 494, TRUE, 0x7E7E7E }, { 0x7E7E7E, 131, TRUE, 0x8E8E8E }, { 0x474747, -822, TRUE, 0x0B0B0B },
        { 0x696969, -365, FALSE, 0x0C0C0C }, { 0xFFFFFF, -202, TRUE, 0xCACACA }, { 0xFFBE7D, -542, TRUE, 0xAC5600 },
        { 0xAC5600, 415, FALSE, 0xFFBF80 }, { 0x838383, -232, FALSE, 0x484848 }, { 0x563412, 318, TRUE, 0xC17528 },
    };
    for (size_t i = 0; i < sizeof luma / sizeof *luma; i++) {
        COLORREF r = ColorAdjustLuma(luma[i].in, luma[i].n, luma[i].scale);
        CHECK(r == luma[i].out, "ColorAdjustLuma(%06lx,%d,%d) = %06lx, want %06lx", luma[i].in, luma[i].n, luma[i].scale, r, luma[i].out);
    }
    WCHAR b[64];
    CHECK(StrFormatKBSizeW(0x7FFFFFFFFFFFFFFFLL, b, 64) && !wcscmp(b, L"(9,007,199,254,740,991) KB"), "KB size wrap: %ls", b);
    CHECK(StrFormatKBSizeW(-1, b, 64) && !wcscmp(b, L"0 KB"), "KB -1: %ls", b);
    LONGLONG ll = 0x5A5A;
    int iv = 0x5A5A;
    CHECK(!StrToInt64ExW(NULL, 0, &ll) && ll == 0x5A5A, "StrToInt64ExW(NULL) leaves the output");
    CHECK(!StrToIntExW(NULL, 0, &iv) && iv == 0, "StrToIntExW(NULL) zeroes");
    ll = 0x5A5A;
    CHECK(!StrToInt64ExW(L"abc", 0, &ll) && ll == 0, "StrToInt64ExW failure zeroes");
}

/* ------------------------------------------------------------------ NLS */
static void test_nls(void)
{
    CHECK(LocaleNameToLCID(L"xx-XX", 0) == 0x1000, "xx-XX LCID");
    CHECK(IsValidLocaleName(L"xx-XX"), "xx-XX valid");
    CHECK(!IsValidLocaleName(L"zz-INVALID-LOCALE") && !LocaleNameToLCID(L"zz-INVALID-LOCALE", 0), "malformed tag");
    SYSTEMTIME st = { 1601, 1, 1, 1, 0, 0, 0, 0 };
    WCHAR b[128];
    CHECK(GetDateFormatEx(L"xx-XX", DATE_SHORTDATE, &st, NULL, b, 128, NULL) == 11 && !wcscmp(b, L"01/01/1601"), "xx-XX date %ls", b);
    SYSTEMTIME t = { 2000, 1, 6, 1, 0, 0, 0, 0 };
    CHECK(GetTimeFormatEx(L"xx-XX", 0, &t, L"HH':'mm':'ss tt", b, 128) == 12 && !wcscmp(b, L"00:00:00 AM"), "xx-XX time %ls", b);
    DWORD v = 0;
    CHECK(GetCalendarInfoEx(L"xx-XX", CAL_GREGORIAN, NULL, CAL_ITWODIGITYEARMAX | CAL_RETURN_NUMBER, NULL, 0, &v) == 2 && v == 2049,
          "xx-XX two-digit year max %lu", v);
    /* bug: every unknown tag took a permanent locale slot, ~4,000 of them left none for a real locale */
    int bad = 0;
    for (int i = 0; i < 4200; i++) {
        WCHAR tag[6] = { (WCHAR)('a' + i % 26), (WCHAR)('a' + i / 26 % 26), '-', (WCHAR)('A' + i / 676 % 26), (WCHAR)('A' + i % 26), 0 };
        WCHAR out[64];
        if (!IsValidLocaleName(tag) || !LocaleNameToLCID(tag, 0)) bad++;
        GetDateFormatEx(tag, DATE_SHORTDATE, &st, NULL, out, 64, NULL);
    }
    CHECK(!bad, "%d unknown tags rejected", bad);
    CHECK(IsValidLocaleName(L"fr-CA") && LocaleNameToLCID(L"fr-CA", 0) == 0x0C0C, "fr-CA after 4200 unknown tags");
    CHECK(GetDateFormatEx(L"fr-CA", DATE_SHORTDATE, &st, NULL, b, 128, NULL) > 0, "fr-CA date after 4200 unknown tags");
}

/* ------------------------------------------------------------------ crypt32 */
static void test_crypt(void)
{
    PCCRYPT_OID_INFO oi = CryptFindOIDInfo(CRYPT_OID_INFO_OID_KEY, (void *)szOID_RSA_SHA256RSA, 0);
    CHECK(oi && oi->Algid == CALG_OID_INFO_CNG_ONLY && oi->ExtraInfo.cbData == 4, "sha256RSA CNG-only");
    ALG_ID alg = CALG_SHA1;
    oi = CryptFindOIDInfo(CRYPT_OID_INFO_ALGID_KEY, &alg, CRYPT_SIGN_ALG_OID_GROUP_ID);
    CHECK(oi && !strcmp(oi->pszOID, szOID_RSA_SHA1RSA), "CALG_SHA1 in the signature group");
    alg = CALG_AES_256;
    CHECK(!CryptFindOIDInfo(CRYPT_OID_INFO_ALGID_KEY, &alg, 0), "CALG_AES_256 not found");

    DWORD cb = 0;
    const WCHAR *err = NULL, *x = L"CN=Test,,O=X";
    CHECK(!CertStrToNameW(X509_ASN_ENCODING, x, CERT_X500_NAME_STR, NULL, NULL, &cb, &err) &&
          GetLastError() == (DWORD)CRYPT_E_INVALID_X500_STRING && err == x + 8, "empty RDN");
    x = L"CN=\"unterminated";
    CHECK(!CertStrToNameW(X509_ASN_ENCODING, x, CERT_X500_NAME_STR, NULL, NULL, &cb, &err) && err == x + 3, "unterminated quote at the quote");
    cb = 0;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"", CERT_SIMPLE_NAME_STR, NULL, NULL, &cb, NULL) && cb == 2, "empty simple name: %lu", cb);
    BYTE bad[6] = { 0x30, 0x7F };
    CERT_NAME_BLOB nb = { 6, bad };
    WCHAR w[64];
    SetLastError(0);
    CHECK(CertNameToStrW(X509_ASN_ENCODING, &nb, CERT_X500_NAME_STR, w, 64) == 1 && GetLastError() == (DWORD)CRYPT_E_ASN1_EOD, "bad name blob");

    BYTE d3[3] = { 1, 2, 3 };
    DWORD cch = 0;
    DWORD fmt = CRYPT_STRING_HEXADDR | CRYPT_STRING_NOCR;
    if (CryptBinaryToStringW(d3, 3, fmt, NULL, &cch) && cch) {
        DWORD c2 = cch - 1;
        WCHAR o[64];
        CHECK(!CryptBinaryToStringW(d3, 3, fmt, o, &c2) && GetLastError() == ERROR_MORE_DATA && c2 == cch - 1, "HEXADDR one short: %lu", c2);
    }
    BYTE src[48], out[128];
    for (int i = 0; i < 48; i++) src[i] = (BYTE)(i * 37 + 11);
    WCHAR dump[512];
    cch = 512;
    if (CryptBinaryToStringW(src, 48, CRYPT_STRING_HEXASCII | CRYPT_STRING_NOCRLF, dump, &cch)) {
        cb = sizeof out;
        CHECK(!CryptStringToBinaryW(dump, 0, CRYPT_STRING_HEXASCII, out, &cb, NULL, NULL) && GetLastError() == ERROR_INVALID_DATA,
              "HEXASCII dump without line ends");
    }
    cb = sizeof out;
    DWORD used = 0;
    CHECK(CryptStringToBinaryW(L"SGVsbG8h.junk", 0, CRYPT_STRING_BASE64, out, &cb, NULL, &used) && cb == 6 && !memcmp(out, "Hello!", 6),
          "BASE64 ends at junk after whole groups: %lu", cb);
    cb = sizeof out;
    CHECK(!CryptStringToBinaryW(L"SGVsb.x", 0, CRYPT_STRING_BASE64, out, &cb, NULL, NULL) && GetLastError() == ERROR_INVALID_DATA,
          "BASE64 junk inside a group");
}

/* ------------------------------------------------------------------ WinHTTP / WinINet */
typedef BOOL (WINAPI *itfst_t)(const SYSTEMTIME *, DWORD, WCHAR *, DWORD);
typedef BOOL (WINAPI *ittst_t)(const WCHAR *, SYSTEMTIME *, DWORD);
typedef BOOL (WINAPI *ittsta_t)(const char *, SYSTEMTIME *, DWORD);
static void create_url(const WCHAR *sch, INTERNET_SCHEME ns, const WCHAR *host, INTERNET_PORT port, const WCHAR *user,
                       const WCHAR *pass, const WCHAR *path, const WCHAR *extra, DWORD fl, const WCHAR *want)
{
    URL_COMPONENTS u;
    memset(&u, 0, sizeof u);
    u.dwStructSize = sizeof u;
    u.lpszScheme = (WCHAR *)sch; u.nScheme = ns; u.lpszHostName = (WCHAR *)host; u.nPort = port;
    u.lpszUserName = (WCHAR *)user; u.lpszPassword = (WCHAR *)pass; u.lpszUrlPath = (WCHAR *)path; u.lpszExtraInfo = (WCHAR *)extra;
    WCHAR b[256];
    DWORD n = 256;
    CHECK(WinHttpCreateUrl(&u, fl, b, &n) && !wcscmp(b, want), "CreateUrl %ls, want %ls", b, want);
}
static void test_http(void)
{
    create_url(NULL, INTERNET_SCHEME_HTTPS, L"h", 0, L"u", L"p w", L"", NULL, ICU_ESCAPE, L"https://u:p w@h:0/");
    create_url(L"http", INTERNET_SCHEME_HTTP, NULL, 8080, L"u", NULL, L"", NULL, 0, L"http://u@/");
    create_url(L"https", INTERNET_SCHEME_HTTPS, NULL, 80, NULL, NULL, L"", NULL, 0, L"https://");
    create_url(L"http", INTERNET_SCHEME_HTTP, L"::1", 443, L"u", NULL, L"", NULL, 0, L"http://u@[::1]:443/");
    create_url(L"https", INTERNET_SCHEME_HTTPS, L"h", 443, NULL, NULL, NULL, L"?x=1", 0, L"https://h?x=1");

    URL_COMPONENTS u;
    memset(&u, 0, sizeof u);
    u.dwStructSize = sizeof u;
    u.dwHostNameLength = u.dwUserNameLength = (DWORD)-1;
    CHECK(!WinHttpCrackUrl(L"https://user:pass@host.example:8443/a", 0, ICU_REJECT_USERPWD, &u) &&
          GetLastError() == ERROR_WINHTTP_INVALID_URL, "ICU_REJECT_USERPWD");
    WCHAR host[64], path[64];
    memset(&u, 0, sizeof u);
    u.dwStructSize = sizeof u;
    u.lpszHostName = host; u.dwHostNameLength = 64;
    u.lpszUrlPath = path; u.dwUrlPathLength = 64;
    CHECK(WinHttpCrackUrl(L"http://[fe80::1%25eth0]/", 0, ICU_DECODE, &u) && u.dwHostNameLength == 14 && !wcscmp(host, L"[fe80::1%eth0]"),
          "ICU_DECODE host %ls", host);

    SYSTEMTIME st = { 2024, 2, 4, 29, 23, 59, 59, 999 }, bad = { 2023, 13, 0, 40, 25, 61, 61, 0 }, o;
    WCHAR tb[256];
    itfst_t tf = (itfst_t)gp("wininet.dll", "InternetTimeFromSystemTimeW");
    if (tf) {
        CHECK(!tf(&st, 0, tb, 60) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "60 bytes too small");
        CHECK(tf(&st, 0, tb, 62) && !wcscmp(tb, L"Thu, 29 Feb 2024 23:59:59 GMT"), "62 bytes: %ls", tb);
        CHECK(!tf(&bad, 0, tb, sizeof tb) && GetLastError() == ERROR_INVALID_PARAMETER, "month 13");
    }
    ittst_t tt = (ittst_t)gp("wininet.dll", "InternetTimeToSystemTimeW");
    ittsta_t tta = (ittsta_t)gp("wininet.dll", "InternetTimeToSystemTimeA");
    SYSTEMTIME now;
    GetSystemTime(&now);
    if (tt) CHECK(tt(L"garbage", &o, 0) && o.wYear == now.wYear, "InternetTimeToSystemTimeW lone word");
    if (tta) CHECK(!tta("garbage", &o, 0) && GetLastError() == ERROR_INVALID_PARAMETER, "the A form still fails");
    CHECK(WinHttpTimeToSystemTime(L"garbage", &o) && o.wYear == now.wYear, "WinHttpTimeToSystemTime lone word");
    CHECK(!WinHttpTimeToSystemTime(L"not a date", &o) && GetLastError() == ERROR_INVALID_PARAMETER, "words still fail");
}

/* ------------------------------------------------------------------ GDI+ */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GP_INPUT;
typedef struct { INT X, Y, Width, Height; } GP_RECT;
typedef struct { UINT Width, Height; INT Stride; INT PixelFormat; void *Scan0; UINT_PTR Reserved; } GP_BMPDATA;
static void test_gdiplus(void)
{
    int (WINAPI *startup)(ULONG_PTR *, const GP_INPUT *, void *) = (void *)gp("gdiplus.dll", "GdiplusStartup");
    int (WINAPI *mk)(float, float, float, float, float, float, void **) = (void *)gp("gdiplus.dll", "GdipCreateMatrix2");
    int (WINAPI *mul)(void *, void *, int) = (void *)gp("gdiplus.dll", "GdipMultiplyMatrix");
    int (WINAPI *delm)(void *) = (void *)gp("gdiplus.dll", "GdipDeleteMatrix");
    int (WINAPI *mkbmp)(INT, INT, INT, INT, BYTE *, void **) = (void *)gp("gdiplus.dll", "GdipCreateBitmapFromScan0");
    int (WINAPI *lock)(void *, const GP_RECT *, UINT, INT, GP_BMPDATA *) = (void *)gp("gdiplus.dll", "GdipBitmapLockBits");
    int (WINAPI *unlock)(void *, GP_BMPDATA *) = (void *)gp("gdiplus.dll", "GdipBitmapUnlockBits");
    int (WINAPI *getpx)(void *, INT, INT, DWORD *) = (void *)gp("gdiplus.dll", "GdipBitmapGetPixel");
    int (WINAPI *dispose)(void *) = (void *)gp("gdiplus.dll", "GdipDisposeImage");
    CHECK(startup && mk && mul && delm && mkbmp && lock && unlock && getpx && dispose, "gdiplus exports");
    if (!(startup && mk && mul && delm && mkbmp && lock && unlock && getpx && dispose)) return;
    ULONG_PTR tok = 0;
    GP_INPUT in = { 1, NULL, FALSE, FALSE };
    if (startup(&tok, &in, NULL)) return;
    void *m = NULL, *m2 = NULL;
    mk(2, 0, 0, 3, 5, -7, &m);
    mk(1, 0, 0, 1, 0, 0, &m2);
    CHECK(mul(m, m, 0) == 4 /* ObjectBusy */, "matrix times itself");
    CHECK(mul(m, m2, 0) == 0, "matrix times another");
    delm(m); delm(m2);
    void *bmp = NULL;
    if (!mkbmp(16, 16, 0, 0x26200A /* ARGB */, NULL, &bmp) && bmp) {
        GP_RECT rc = { 5, 6, 2, 2 };
        GP_BMPDATA bd;
        memset(&bd, 0, sizeof bd);
        if (!lock(bmp, &rc, 2 /* write */, 0xE200B /* PARGB */, &bd)) {
            BYTE *row = (BYTE *)bd.Scan0;
            row[0] = 0x5B; row[1] = 0x20; row[2] = 0x31; row[3] = 0x49;   /* B G R A, premultiplied (B above A) */
            unlock(bmp, &bd);
            DWORD px = 0;
            CHECK(!getpx(bmp, 5, 6, &px) && px == 0x49AB6FFF, "PARGB write unpremultiplies truncating: %08lx", px);
        }
        dispose(bmp);
    }
    /* bug: draws and GetDC/ReleaseDC on ARGB wrote back through the truncating unpremultiply, darkening pixels
     * they never touched by one step per call */
    int (WINAPI *setpx)(void *, INT, INT, DWORD) = (void *)gp("gdiplus.dll", "GdipBitmapSetPixel");
    int (WINAPI *ctx)(void *, void **) = (void *)gp("gdiplus.dll", "GdipGetImageGraphicsContext");
    int (WINAPI *mkpen)(DWORD, float, int, void **) = (void *)gp("gdiplus.dll", "GdipCreatePen1");
    int (WINAPI *line)(void *, void *, INT, INT, INT, INT) = (void *)gp("gdiplus.dll", "GdipDrawLineI");
    int (WINAPI *getdc)(void *, HDC *) = (void *)gp("gdiplus.dll", "GdipGetDC");
    int (WINAPI *reldc)(void *, HDC) = (void *)gp("gdiplus.dll", "GdipReleaseDC");
    int (WINAPI *delpen)(void *) = (void *)gp("gdiplus.dll", "GdipDeletePen");
    int (WINAPI *delg)(void *) = (void *)gp("gdiplus.dll", "GdipDeleteGraphics");
    CHECK(setpx && ctx && mkpen && line && getdc && reldc && delpen && delg, "gdiplus draw exports");
    bmp = NULL;
    if (setpx && ctx && mkpen && line && getdc && reldc && delpen && delg && !mkbmp(16, 16, 0, 0x26200A, NULL, &bmp) && bmp) {
        for (INT y = 0; y < 16; y++)
            for (INT x = 0; x < 16; x++) setpx(bmp, x, y, 0xFEFFFFFF);
        void *g = NULL, *pen = NULL;
        CHECK(!ctx(bmp, &g) && !mkpen(0xFF000000, 1.0f, 2 /* UnitPixel */, &pen), "graphics and pen");
        for (int i = 0; g && pen && i < 10; i++) {
            CHECK(!line(g, pen, 0, 0, 15, 15), "draw %d", i);
            HDC dc = NULL;
            if (!getdc(g, &dc)) reldc(g, dc);
        }
        if (pen) delpen(pen);
        if (g) delg(g);
        DWORD a = 0, c = 0;
        CHECK(!getpx(bmp, 15, 0, &a) && a == 0xFEFFFFFF && !getpx(bmp, 0, 15, &c) && c == 0xFEFFFFFF,
              "untouched pixels after 10 draws: %08lx %08lx", a, c);
        dispose(bmp);
    }
}

int main(void)
{
    test_comctl();
    test_ole();
    test_bcrypt();
    test_vm();
    test_gdi();
    test_shlwapi();
    test_nls();
    test_crypt();
    test_http();
    test_gdiplus();
    if (g_fail) { printf("WAVE_1024 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1024 OK\n");
    return 0;
}
