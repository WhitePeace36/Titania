/*
 * test_s123_w4_sh_gdi_1440.c: Regression test for Sweep 123 Wave 4 Win11 26100 parity:
 *   - S123-CMS-02 (src/shell32_folder.cpp): IShellItem::GetDisplayName unknown SIGDN
 *     forwards to SHGDNF (sigdn & 0xFFFF) and returns S_OK instead of E_INVALIDARG.
 *   - S123-CMS-09 (src/shlwapi_url.cpp, src/urlmon.cpp): UrlCanonicalizeW/A keeps
 *     URL_DONT_ESCAPE_EXTRA_INFO when URL_ESCAPE_SPACES_ONLY is set; CoInternetParseUrl
 *     PARSE_URL_FROM_PATH returns S_FALSE + original case on already-URLs; PARSE_MIME
 *     failure leaves *pcchResult untouched.
 *   - S123-CMS-16 (src/shlwapi.cpp): SHCreateMemStream Stat sets grfMode=STGM_READWRITE (2)
 *     and Revert() returns E_NOTIMPL, while preserving CreateStreamOnHGlobal (grfMode=0, S_OK).
 *   - S123-CMS-57 (src/gdi_text.cpp): GetOutlineTextMetricsW/A returns required byte size when
 *     cbData==0 with non-NULL buffer, and returns sizeof(OUTLINETEXTMETRICW)+32 (264 x64 / 248 x86)
 *     on stock SYSTEM_FONT (while GetFontData remains GDI_ERROR).
 *   - S123-CMS-59 (src/clipboard.cpp): GetClipboardFormatNameW(f, NULL, n>0) sets ERROR_NOACCESS
 *     (998), while (f, NULL, 0) preserves LastError and (f, buf, 0/1) sets ERROR_INSUFFICIENT_BUFFER.
 *   - S123-CMS-60 (src/atom.cpp): GlobalAddAtom/FindAtom/AddAtom "#65578" rejects with 0 +
 *     ERROR_INVALID_PARAMETER (87) instead of wrapping mod 65536 to 42.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <shlwapi.h>
#include <urlmon.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>

#ifndef URL_DONT_ESCAPE_EXTRA_INFO
#define URL_DONT_ESCAPE_EXTRA_INFO 0x02000000
#endif
#ifndef URL_ESCAPE_SPACES_ONLY
#define URL_ESCAPE_SPACES_ONLY 0x04000000
#endif

static int g_fails = 0;
#define CHECK(c, fmt, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: " fmt " (err=%lu)\n", __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

#define SENTINEL_ERR 0x12345678u

/* S123-CMS-02: IShellItem::GetDisplayName unknown SIGDN */
static void test_cms02_shell_item_sigdn(void)
{
    WCHAR tmp[MAX_PATH], path[MAX_PATH];
    DWORD n = GetTempPathW(MAX_PATH, tmp);
    CHECK(n > 0 && n < MAX_PATH - 40, "GetTempPathW");
    if (n > 0 && tmp[n - 1] == L'\\') tmp[n - 1] = 0;
    swprintf(path, MAX_PATH, L"%ls\\s123_w4_item_%lu.txt", tmp, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileW(path, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFileW");
    if (hf != INVALID_HANDLE_VALUE) CloseHandle(hf);

    IShellItem *si = NULL;
    HRESULT hr = SHCreateItemFromParsingName(path, NULL, &IID_IShellItem, (void **)&si);
    CHECK(hr == S_OK && si != NULL, "SHCreateItemFromParsingName hr=0x%08lx", (unsigned long)hr);
    if (si) {
        LPWSTR name = NULL;
        hr = IShellItem_GetDisplayName(si, (SIGDN)0x12345678u, &name);
        CHECK(hr == S_OK && name != NULL && name[0] != 0,
              "GetDisplayName(0x12345678) hr=0x%08lx name=%ls", (unsigned long)hr, name ? name : L"(null)");
        CoTaskMemFree(name);

        name = NULL;
        hr = IShellItem_GetDisplayName(si, (SIGDN)0x12345u, &name);
        CHECK(hr == S_OK && name != NULL && name[0] != 0,
              "GetDisplayName(0x12345) hr=0x%08lx name=%ls", (unsigned long)hr, name ? name : L"(null)");
        CoTaskMemFree(name);

        /* Known SIGDN_FILESYSPATH and SIGDN_URL remain intact */
        name = NULL;
        hr = IShellItem_GetDisplayName(si, SIGDN_FILESYSPATH, &name);
        CHECK(hr == S_OK && name != NULL && _wcsicmp(name, path) == 0,
              "GetDisplayName(FILESYSPATH) hr=0x%08lx", (unsigned long)hr);
        CoTaskMemFree(name);

        name = NULL;
        hr = IShellItem_GetDisplayName(si, SIGDN_URL, &name);
        CHECK(hr == S_OK && name != NULL && wcsncmp(name, L"file:///", 8) == 0,
              "GetDisplayName(URL) hr=0x%08lx", (unsigned long)hr);
        CoTaskMemFree(name);

        IShellItem_Release(si);
    }

    /* Virtual non-filesystem item still rejects SIGDN_FILESYSPATH with E_INVALIDARG */
    IShellItem *comp = NULL;
    hr = SHCreateItemFromParsingName(L"::{20D04FE0-3AEA-1069-A2D8-08002B30309D}", NULL, &IID_IShellItem, (void **)&comp);
    if (hr == S_OK && comp) {
        LPWSTR name = (LPWSTR)(uintptr_t)1;
        hr = IShellItem_GetDisplayName(comp, SIGDN_FILESYSPATH, &name);
        CHECK(hr == E_INVALIDARG && name == NULL, "Computer FILESYSPATH hr=0x%08lx", (unsigned long)hr);
        IShellItem_Release(comp);
    }

    DeleteFileW(path);
}

/* S123-CMS-09: UrlCanonicalizeW/A extra-info flag + CoInternetParseUrl PARSE_URL_FROM_PATH / PARSE_MIME */
static void test_cms09_url_and_parse(void)
{
    WCHAR out[256];
    char outA[256];
    DWORD n = 256;

    HRESULT hr = UrlCanonicalizeW(L"http://h/x/y/../a b?c d#e f", out, &n,
                                  URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK && wcscmp(out, L"http://h/x/a%20b?c d#e f") == 0,
          "UrlCanonicalizeW hr=0x%08lx out='%ls'", (unsigned long)hr, out);

    n = 256;
    hr = UrlCanonicalizeA("http://h/x/y/../a b?c d#e f", outA, &n,
                          URL_ESCAPE_SPACES_ONLY | URL_DONT_ESCAPE_EXTRA_INFO);
    CHECK(hr == S_OK && strcmp(outA, "http://h/x/a%20b?c d#e f") == 0,
          "UrlCanonicalizeA hr=0x%08lx out='%s'", (unsigned long)hr, outA);

    /* Without URL_DONT_ESCAPE_EXTRA_INFO, spaces in query/fragment ARE still escaped */
    n = 256;
    hr = UrlCanonicalizeW(L"http://h/x/a b?c d#e f", out, &n, URL_ESCAPE_SPACES_ONLY);
    CHECK(hr == S_OK && wcscmp(out, L"http://h/x/a%20b?c%20d#e%20f") == 0,
          "UrlCanonicalizeW(SPACES_ONLY) hr=0x%08lx out='%ls'", (unsigned long)hr, out);

    /* CoInternetParseUrl(PARSE_URL_FROM_PATH=10) on existing URL -> S_FALSE + original case */
    DWORD got = 0;
    out[0] = 0;
    hr = CoInternetParseUrl(L"https://Example.COM:8443/p?q=1#top", PARSE_URL_FROM_PATH, 0, out, 256, &got, 0);
    CHECK(hr == S_FALSE && wcscmp(out, L"https://Example.COM:8443/p?q=1#top") == 0 && got == 34,
          "PARSE_URL_FROM_PATH(url) hr=0x%08lx got=%lu out='%ls'", (unsigned long)hr, (unsigned long)got, out);

    /* CoInternetParseUrl(PARSE_URL_FROM_PATH=10) on DOS path -> S_OK + file:/// */
    got = 0;
    out[0] = 0;
    hr = CoInternetParseUrl(L"C:\\dir\\a b.txt", PARSE_URL_FROM_PATH, 0, out, 256, &got, 0);
    CHECK(hr == S_OK && wcscmp(out, L"file:///C:/dir/a%20b.txt") == 0 && got == 24,
          "PARSE_URL_FROM_PATH(path) hr=0x%08lx got=%lu out='%ls'", (unsigned long)hr, (unsigned long)got, out);

    /* Short buffer on PARSE_URL_FROM_PATH -> E_POINTER + required size incl. NUL */
    got = 0;
    hr = CoInternetParseUrl(L"C:\\dir\\a b.txt", PARSE_URL_FROM_PATH, 0, out, 4, &got, 0);
    CHECK(hr == E_POINTER && got == 25,
          "PARSE_URL_FROM_PATH(short) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

    /* CoInternetParseUrl(PARSE_MIME=11) failure leaves *pcchResult untouched */
    got = 99;
    hr = CoInternetParseUrl(L"https://Example.COM:8443/p?q=1#top", PARSE_MIME, 0, out, 256, &got, 0);
    CHECK(hr == E_FAIL && got == 99,
          "PARSE_MIME(fail) hr=0x%08lx got=%lu", (unsigned long)hr, (unsigned long)got);

    /* CoInternetParseUrl(PARSE_MIME=11) on known extension still succeeds */
    got = 0;
    out[0] = 0;
    hr = CoInternetParseUrl(L"https://Example.COM:8443/page.html", PARSE_MIME, 0, out, 256, &got, 0);
    CHECK(hr == S_OK && wcscmp(out, L"text/html") == 0 && got == 9,
          "PARSE_MIME(html) hr=0x%08lx got=%lu out='%ls'", (unsigned long)hr, (unsigned long)got, out);
}

/* S123-CMS-16: SHCreateMemStream Stat::grfMode & Revert() vs CreateStreamOnHGlobal */
static void test_cms16_memstream_stat_revert(void)
{
    IStream *s0 = SHCreateMemStream(NULL, 0);
    CHECK(s0 != NULL, "SHCreateMemStream(NULL, 0)");
    if (s0) {
        STATSTG st;
        memset(&st, 0xCC, sizeof(st));
        HRESULT hr = IStream_Stat(s0, &st, STATFLAG_NONAME);
        CHECK(hr == S_OK && st.cbSize.QuadPart == 0 && st.grfMode == STGM_READWRITE && st.type == STGTY_STREAM,
              "MemStream Stat hr=0x%08lx cb=%llu mode=%lu type=%lu",
              (unsigned long)hr, (unsigned long long)st.cbSize.QuadPart,
              (unsigned long)st.grfMode, (unsigned long)st.type);

        hr = IStream_Revert(s0);
        CHECK(hr == E_NOTIMPL, "MemStream Revert hr=0x%08lx", (unsigned long)hr);

        /* Cloned SHCreateMemStream preserves grfMode=STGM_READWRITE and Revert=E_NOTIMPL */
        IStream *cl = NULL;
        hr = IStream_Clone(s0, &cl);
        CHECK(hr == S_OK && cl != NULL, "MemStream Clone hr=0x%08lx", (unsigned long)hr);
        if (cl) {
            memset(&st, 0xCC, sizeof(st));
            hr = IStream_Stat(cl, &st, STATFLAG_NONAME);
            CHECK(hr == S_OK && st.grfMode == STGM_READWRITE, "Clone Stat mode=%lu", (unsigned long)st.grfMode);
            CHECK(IStream_Revert(cl) == E_NOTIMPL, "Clone Revert");
            IStream_Release(cl);
        }
        IStream_Release(s0);
    }

    IStream *s16 = SHCreateMemStream(NULL, 16);
    CHECK(s16 != NULL, "SHCreateMemStream(NULL, 16)");
    if (s16) {
        STATSTG st;
        memset(&st, 0, sizeof(st));
        CHECK(IStream_Stat(s16, &st, STATFLAG_NONAME) == S_OK && st.cbSize.QuadPart == 0 && st.grfMode == STGM_READWRITE,
              "MemStream(NULL,16) cb=%llu mode=%lu", (unsigned long long)st.cbSize.QuadPart, (unsigned long)st.grfMode);
        IStream_Release(s16);
    }

    /* HGLOBAL stream keeps grfMode == 0 and Revert() == S_OK */
    IStream *shg = NULL;
    CHECK(CreateStreamOnHGlobal(NULL, TRUE, &shg) == S_OK && shg != NULL, "CreateStreamOnHGlobal");
    if (shg) {
        STATSTG st;
        memset(&st, 0xCC, sizeof(st));
        CHECK(IStream_Stat(shg, &st, STATFLAG_NONAME) == S_OK && st.grfMode == 0 && st.type == STGTY_STREAM,
              "HGlobal Stat mode=%lu type=%lu", (unsigned long)st.grfMode, (unsigned long)st.type);
        CHECK(IStream_Revert(shg) == S_OK, "HGlobal Revert");
        IStream_Release(shg);
    }
}

/* S123-CMS-57: GetOutlineTextMetricsW/A cbData==0 non-NULL out & SYSTEM_FONT */
static void test_cms57_outline_text_metrics(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "CreateCompatibleDC");
    if (!dc) return;

    /* Stock SYSTEM_FONT (default DC font): verified Win11 26100 size = sizeof(OUTLINETEXTMETRICW) + 32 (264 x64 / 248 x86) */
    const UINT expect_sys = (UINT)(sizeof(OUTLINETEXTMETRICW) + 32);
    UINT sys_null = GetOutlineTextMetricsW(dc, 0, NULL);
    CHECK(sys_null == expect_sys, "SYSTEM_FONT GetOutlineTextMetricsW(0, NULL)=%u expected %u", sys_null, expect_sys);

    OUTLINETEXTMETRICW otmW;
    memset(&otmW, 0, sizeof(otmW));
    UINT sys_z = GetOutlineTextMetricsW(dc, 0, &otmW);
    CHECK(sys_z == expect_sys, "SYSTEM_FONT GetOutlineTextMetricsW(0, &otm)=%u expected %u", sys_z, expect_sys);

    UINT sys_st = GetOutlineTextMetricsW(dc, sizeof(otmW), &otmW);
    CHECK(sys_st == sizeof(otmW) && otmW.otmTextMetrics.tmHeight > 0,
          "SYSTEM_FONT GetOutlineTextMetricsW(sizeof)=%u tmHeight=%ld", sys_st, (long)otmW.otmTextMetrics.tmHeight);

    /* GetFontData on SYSTEM_FONT must still return GDI_ERROR (S123-CMS-56) */
    BYTE fd_buf[16];
    CHECK(GetFontData(dc, 0x64616568u, 0, fd_buf, sizeof(fd_buf)) == GDI_ERROR,
          "GetFontData(SYSTEM_FONT) should stay GDI_ERROR");

    /* TrueType Arial: cbData==0 with non-NULL out returns required size in both W and A */
    HFONT hf = CreateFontW(-16, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                           DEFAULT_CHARSET, OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS,
                           DEFAULT_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Arial");
    CHECK(hf != NULL, "CreateFontW(Arial)");
    if (hf) {
        HFONT old = (HFONT)SelectObject(dc, hf);
        UINT needW = GetOutlineTextMetricsW(dc, 0, NULL);
        CHECK(needW > sizeof(OUTLINETEXTMETRICW), "Arial needW=%u", needW);
        UINT zW = GetOutlineTextMetricsW(dc, 0, &otmW);
        CHECK(zW == needW, "Arial GetOutlineTextMetricsW(0, &otm)=%u expected %u", zW, needW);
        UINT s16W = GetOutlineTextMetricsW(dc, 16, &otmW);
        CHECK(s16W == 16, "Arial GetOutlineTextMetricsW(16, &otm)=%u", s16W);

        OUTLINETEXTMETRICA otmA;
        memset(&otmA, 0, sizeof(otmA));
        UINT needA = GetOutlineTextMetricsA(dc, 0, NULL);
        CHECK(needA > sizeof(OUTLINETEXTMETRICA), "Arial needA=%u", needA);
        UINT zA = GetOutlineTextMetricsA(dc, 0, &otmA);
        CHECK(zA == needA, "Arial GetOutlineTextMetricsA(0, &otm)=%u expected %u", zA, needA);

        SelectObject(dc, old);
        DeleteObject(hf);
    }
    DeleteDC(dc);
}

/* S123-CMS-59: GetClipboardFormatNameW/A NULL buffer & small/negative counts */
static void test_cms59_clipboard_format_name(void)
{
    UINT fmt = RegisterClipboardFormatW(L"S123_W4_Clip_Fmt");
    CHECK(fmt >= 0xC000 && fmt <= 0xFFFF, "RegisterClipboardFormatW fmt=0x%x", fmt);

    WCHAR wbuf[64];
    char abuf[64];
    int r;

    /* NULL buffer with n > 0 -> 0 + ERROR_NOACCESS (998) */
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameW(fmt, NULL, 16);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
          "GetClipboardFormatNameW(NULL, 16) r=%d gle=%lu", r, (unsigned long)GetLastError());

    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameW(fmt, NULL, 1);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
          "GetClipboardFormatNameW(NULL, 1) r=%d gle=%lu", r, (unsigned long)GetLastError());

    /* NULL buffer with n == 0 -> 0 + LastError preserved (wave_944 / Win11 p38_sweep323) */
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameW(fmt, NULL, 0);
    CHECK(r == 0 && GetLastError() == SENTINEL_ERR,
          "GetClipboardFormatNameW(NULL, 0) r=%d gle=%lu", r, (unsigned long)GetLastError());

    /* Non-NULL buffer with n == 0 / n == 1 -> 0 + ERROR_INSUFFICIENT_BUFFER, buf untouched */
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameW(fmt, wbuf, 0);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetClipboardFormatNameW(buf, 0) r=%d gle=%lu", r, (unsigned long)GetLastError());

    wbuf[0] = L'X';
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameW(fmt, wbuf, 1);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && wbuf[0] == L'X',
          "GetClipboardFormatNameW(buf, 1) r=%d gle=%lu b0=%u", r, (unsigned long)GetLastError(), (unsigned)wbuf[0]);

    /* Negative n -> 0 + ERROR_NOACCESS (Win11 p38_sweep323) */
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameW(fmt, wbuf, -1);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
          "GetClipboardFormatNameW(buf, -1) r=%d gle=%lu", r, (unsigned long)GetLastError());

    /* Normal truncation & full copy */
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameW(fmt, wbuf, 4);
    CHECK(r == 3 && GetLastError() == SENTINEL_ERR && wcscmp(wbuf, L"S12") == 0,
          "GetClipboardFormatNameW(buf, 4) r=%d gle=%lu s='%ls'", r, (unsigned long)GetLastError(), wbuf);

    r = GetClipboardFormatNameW(fmt, wbuf, 64);
    CHECK(r == 16 && wcscmp(wbuf, L"S123_W4_Clip_Fmt") == 0, "GetClipboardFormatNameW full r=%d", r);

    /* ANSI small/NULL counts */
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameA(fmt, NULL, 0);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "GetClipboardFormatNameA(NULL, 0) r=%d gle=%lu", r, (unsigned long)GetLastError());

    abuf[0] = 'X';
    SetLastError(SENTINEL_ERR);
    r = GetClipboardFormatNameA(fmt, abuf, 1);
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && abuf[0] == 'X',
          "GetClipboardFormatNameA(buf, 1) r=%d gle=%lu", r, (unsigned long)GetLastError());

    /* Class atom fallback path: NULL+n>0 -> ERROR_NOACCESS, NULL+0 -> preserved */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"S123_W4_ClipClass";
    ATOM ca = RegisterClassW(&wc);
    if (ca >= 0xC000) {
        SetLastError(SENTINEL_ERR);
        r = GetClipboardFormatNameW(ca, NULL, 16);
        CHECK(r == 0 && GetLastError() == ERROR_NOACCESS,
              "GetClipboardFormatNameW(class, NULL, 16) r=%d gle=%lu", r, (unsigned long)GetLastError());
        SetLastError(SENTINEL_ERR);
        r = GetClipboardFormatNameW(ca, NULL, 0);
        CHECK(r == 0 && GetLastError() == SENTINEL_ERR,
              "GetClipboardFormatNameW(class, NULL, 0) r=%d gle=%lu", r, (unsigned long)GetLastError());
        UnregisterClassW(L"S123_W4_ClipClass", wc.hInstance);
    }
}

/* S123-CMS-60: Global/Local atom "#digits" 16-bit wraparound & overflow rejection */
static void test_cms60_atom_int_overflow(void)
{
    ATOM a;

    /* 65578 == 65536 + 42 must NOT wrap mod 65536 to 42 */
    SetLastError(SENTINEL_ERR);
    a = GlobalAddAtomW(L"#65578");
    CHECK(a == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GlobalAddAtomW(#65578) a=%u gle=%lu", (unsigned)a, (unsigned long)GetLastError());

    SetLastError(SENTINEL_ERR);
    a = GlobalAddAtomA("#65578");
    CHECK(a == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GlobalAddAtomA(#65578) a=%u gle=%lu", (unsigned)a, (unsigned long)GetLastError());

    SetLastError(SENTINEL_ERR);
    a = GlobalFindAtomW(L"#65578");
    CHECK(a == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GlobalFindAtomW(#65578) a=%u gle=%lu", (unsigned)a, (unsigned long)GetLastError());

    SetLastError(SENTINEL_ERR);
    a = AddAtomW(L"#65578");
    CHECK(a == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "AddAtomW(#65578) a=%u gle=%lu", (unsigned)a, (unsigned long)GetLastError());

    SetLastError(SENTINEL_ERR);
    a = GlobalAddAtomW(L"#65536");
    CHECK(a == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GlobalAddAtomW(#65536) a=%u gle=%lu", (unsigned)a, (unsigned long)GetLastError());

    SetLastError(SENTINEL_ERR);
    a = GlobalAddAtomW(L"#131114");
    CHECK(a == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GlobalAddAtomW(#131114) a=%u gle=%lu", (unsigned)a, (unsigned long)GetLastError());

    /* Huge digit string (overflows uint32/uint64 if unguarded) */
    SetLastError(SENTINEL_ERR);
    a = GlobalAddAtomW(L"#999999999999999999999999");
    CHECK(a == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "GlobalAddAtomW(huge) a=%u gle=%lu", (unsigned)a, (unsigned long)GetLastError());

    /* Boundary values, leading zeros, and non-digit suffix string atoms remain valid */
    CHECK(GlobalAddAtomW(L"#49151") == 49151, "GlobalAddAtomW(#49151)");
    SetLastError(SENTINEL_ERR);
    CHECK(GlobalAddAtomW(L"#49152") == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GlobalAddAtomW(#49152)");
    CHECK(GlobalAddAtomW(L"#00000000000000000042") == 42, "GlobalAddAtomW(leading zeros #42)");
    ATOM sa = GlobalAddAtomW(L"#65578x");
    CHECK(sa >= 0xC000, "GlobalAddAtomW(#65578x) string atom sa=0x%x", (unsigned)sa);
    if (sa >= 0xC000) GlobalDeleteAtom(sa);
}

int main(void)
{
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    test_cms02_shell_item_sigdn();
    test_cms09_url_and_parse();
    test_cms16_memstream_stat_revert();
    test_cms57_outline_text_metrics();
    test_cms59_clipboard_format_name();
    test_cms60_atom_int_overflow();
    CoUninitialize();
    if (!g_fails) printf("TEST_S123_W4_SH_GDI_1440 OK\n");
    return g_fails ? 1 : 0;
}
