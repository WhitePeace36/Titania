/* Regression test for H46-APC-06/07, H47-AV-03 (dsound/mf_ext_asf), H46-PKO-05 (gdiplus_text/image),
 * H46-NLS-07 (CRT _l fast paths, xfrm, towupper/towlower, _ismbb*_l), and H46-NLS-09 (UIDNA/UNormalizer2 cache, FoldString). */
#define COBJMACROS
#define INITGUID
#include <windows.h>
#include <dsound.h>
#include <locale.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: %s: ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. H46-NLS-07: CRT _l fast paths (msvcrt + ucrtbase) */

typedef void *(CDECL *fn_create_locale)(int, const char *);
typedef void (CDECL *fn_free_locale)(void *);
typedef char *(CDECL *fn_setlocale)(int, const char *);
typedef int (CDECL *fn_stricmp)(const char *, const char *);
typedef int (CDECL *fn_stricmp_l)(const char *, const char *, void *);
typedef int (CDECL *fn_strnicmp)(const char *, const char *, size_t);
typedef int (CDECL *fn_strnicmp_l)(const char *, const char *, size_t, void *);
typedef int (CDECL *fn_case_l)(int, void *);
typedef int (CDECL *fn_isctype_l)(int, int, void *);
typedef int (CDECL *fn_ispunct_l)(int, void *);
typedef int (CDECL *fn_isblank_l)(int, void *);
typedef size_t (CDECL *fn_strxfrm)(char *, const char *, size_t);
typedef size_t (CDECL *fn_wcsxfrm)(WCHAR *, const WCHAR *, size_t);
typedef int (CDECL *fn_strcoll)(const char *, const char *);
typedef WCHAR (CDECL *fn_wcase)(WCHAR);
typedef WCHAR (CDECL *fn_wcase_l)(WCHAR, void *);
typedef int (CDECL *fn_ismbb_l)(unsigned int, void *);

static void test_crt_dll(const char *dll_name, int is_ucrt)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "%s load failed", dll_name);
    if (!m) return;

    fn_create_locale p_create_locale = (fn_create_locale)(void *)GetProcAddress(m, "_create_locale");
    fn_free_locale p_free_locale = (fn_free_locale)(void *)GetProcAddress(m, "_free_locale");
    fn_setlocale p_setlocale = (fn_setlocale)(void *)GetProcAddress(m, "setlocale");
    fn_stricmp p_stricmp = (fn_stricmp)(void *)GetProcAddress(m, "_stricmp");
    fn_stricmp_l p_stricmp_l = (fn_stricmp_l)(void *)GetProcAddress(m, "_stricmp_l");
    fn_strnicmp p_strnicmp = (fn_strnicmp)(void *)GetProcAddress(m, "_strnicmp");
    fn_strnicmp_l p_strnicmp_l = (fn_strnicmp_l)(void *)GetProcAddress(m, "_strnicmp_l");
    fn_case_l p_tolower_l = (fn_case_l)(void *)GetProcAddress(m, "_tolower_l");
    fn_case_l p_toupper_l = (fn_case_l)(void *)GetProcAddress(m, "_toupper_l");
    fn_isctype_l p_isctype_l = (fn_isctype_l)(void *)GetProcAddress(m, "_isctype_l");
    fn_ispunct_l p_ispunct_l = (fn_ispunct_l)(void *)GetProcAddress(m, "_ispunct_l");
    fn_isblank_l p_isblank_l = (fn_isblank_l)(void *)GetProcAddress(m, "_isblank_l");
    fn_strxfrm p_strxfrm = (fn_strxfrm)(void *)GetProcAddress(m, "strxfrm");
    fn_wcsxfrm p_wcsxfrm = (fn_wcsxfrm)(void *)GetProcAddress(m, "wcsxfrm");
    fn_strcoll p_strcoll = (fn_strcoll)(void *)GetProcAddress(m, "strcoll");
    fn_wcase p_towupper = (fn_wcase)(void *)GetProcAddress(m, "towupper");
    fn_wcase p_towlower = (fn_wcase)(void *)GetProcAddress(m, "towlower");
    fn_wcase_l p_towupper_l = (fn_wcase_l)(void *)GetProcAddress(m, "_towupper_l");
    fn_wcase_l p_towlower_l = (fn_wcase_l)(void *)GetProcAddress(m, "_towlower_l");

    CHECK(p_create_locale && p_free_locale && p_setlocale && p_stricmp && p_stricmp_l &&
          p_strnicmp && p_strnicmp_l && p_tolower_l && p_toupper_l && p_isctype_l &&
          p_ispunct_l && p_isblank_l && p_strxfrm && p_wcsxfrm && p_strcoll &&
          p_towupper && p_towlower && p_towupper_l && p_towlower_l,
          "%s missing expected CRT locale exports", dll_name);
    if (!p_create_locale || !p_free_locale || !p_setlocale) return;

    /* Fast-path setlocale(LC_ALL, "C") and _create_locale(..., "C") */
    char *s0 = p_setlocale(LC_ALL, "C");
    CHECK(s0 && strcmp(s0, "C") == 0, "%s setlocale(C) -> %s", dll_name, s0 ? s0 : "(null)");
    void *c_loc = p_create_locale(LC_ALL, "C");
    void *de_loc = p_create_locale(LC_ALL, "German_Germany.1252");
    CHECK(c_loc != NULL && de_loc != NULL, "%s _create_locale failed", dll_name);
    if (c_loc && de_loc) {
        /* _stricmp_l / _strnicmp_l with C and CP1252 _locale_t (0-spill inline table path) */
        CHECK(p_stricmp_l("HelloWorld", "hElLoWoRlD", c_loc) == 0, "%s _stricmp_l(C) eq", dll_name);
        CHECK(p_stricmp_l("abc", "abd", c_loc) < 0, "%s _stricmp_l(C) lt", dll_name);
        CHECK(p_stricmp_l("\xC4", "\xE4", c_loc) != 0, "%s _stricmp_l(C) high bytes distinct", dll_name);
        CHECK(p_stricmp_l("\xC4", "\xE4", de_loc) == 0, "%s _stricmp_l(1252) folds A-umlaut", dll_name);
        CHECK(p_strnicmp_l("AbCd\xC4x", "aBcD\xE4y", 5, de_loc) == 0, "%s _strnicmp_l(1252) prefix", dll_name);
        CHECK(p_strnicmp_l("AbCd\xC4x", "aBcD\xE4y", 6, de_loc) < 0, "%s _strnicmp_l(1252) diff", dll_name);
        CHECK(p_stricmp_l("abc", "ABC", NULL) == 0, "%s _stricmp_l(NULL)", dll_name);
        CHECK(p_strnicmp_l("abcZ", "abcy", 3, NULL) == 0, "%s _strnicmp_l(NULL)", dll_name);

        /* _tolower_l / _toupper_l with C, CP1252, NULL, and EOF */
        CHECK(p_tolower_l('Z', c_loc) == 'z', "%s _tolower_l(C,'Z')", dll_name);
        CHECK(p_toupper_l('a', c_loc) == 'A', "%s _toupper_l(C,'a')", dll_name);
        CHECK(p_tolower_l(0xC4, c_loc) == 0xC4, "%s _tolower_l(C,0xC4)", dll_name);
        CHECK(p_tolower_l(0xC4, de_loc) == 0xE4, "%s _tolower_l(1252,0xC4)", dll_name);
        CHECK(p_toupper_l(0xE4, de_loc) == 0xC4, "%s _toupper_l(1252,0xE4)", dll_name);
        CHECK(p_tolower_l(-1, de_loc) == -1, "%s _tolower_l(EOF)", dll_name);
        CHECK(p_toupper_l(-1, de_loc) == -1, "%s _toupper_l(EOF)", dll_name);
        CHECK(p_tolower_l('Q', NULL) == 'q', "%s _tolower_l(NULL,'Q')", dll_name);
        CHECK(p_toupper_l('q', NULL) == 'Q', "%s _toupper_l(NULL,'q')", dll_name);

        /* _isctype_l / _ispunct_l / _isblank_l with C, CP1252, EOF, out-of-range */
        CHECK(p_isctype_l('A', 0x01 /* _UPPER */, c_loc) != 0, "%s _isctype_l(C,'A')", dll_name);
        CHECK(p_isctype_l(0xE4, 0x02 /* _LOWER */, c_loc) == 0, "%s _isctype_l(C,0xE4)", dll_name);
        CHECK(p_isctype_l(0xE4, 0x02 /* _LOWER */, de_loc) != 0, "%s _isctype_l(1252,0xE4)", dll_name);
        CHECK(p_isctype_l(-1, 0x1FF, de_loc) == 0, "%s _isctype_l(EOF)", dll_name);
        CHECK(p_isctype_l(300, 0x1FF, de_loc) == 0, "%s _isctype_l(300)", dll_name);
        CHECK(p_ispunct_l('!', c_loc) != 0 && p_ispunct_l('a', c_loc) == 0, "%s _ispunct_l", dll_name);
        CHECK(p_isblank_l(' ', c_loc) != 0 && p_isblank_l('x', c_loc) == 0, "%s _isblank_l", dll_name);

        /* towupper / towlower / _l via tt_upcase16_ms / tt_downcase16_ms */
        CHECK(p_towupper_l(0x00E4, c_loc) == 0x00E4, "%s _towupper_l(C,0xE4)", dll_name);
        CHECK(p_towupper_l(0x00E4, de_loc) == 0x00C4, "%s _towupper_l(1252,0xE4)", dll_name);
        CHECK(p_towlower_l(0x00C4, de_loc) == 0x00E4, "%s _towlower_l(1252,0xC4)", dll_name);

        /* Switch process locale to German_Germany.1252 -> test non-C _stricmp, towupper, strxfrm (<=512 & >512) */
        char *de_set = p_setlocale(LC_ALL, "German_Germany.1252");
        CHECK(de_set != NULL, "%s setlocale(German_Germany.1252)", dll_name);
        CHECK(p_stricmp("\xC4", "\xE4") == 0, "%s _stricmp(non-C) folds A-umlaut", dll_name);
        CHECK(p_strnicmp("\xC4z", "\xE4y", 1) == 0, "%s _strnicmp(non-C) prefix", dll_name);
        CHECK(p_towupper(0x00E4) == 0x00C4 && p_towlower(0x00C4) == 0x00E4, "%s towupper/lower(non-C)", dll_name);

        /* strxfrm / wcsxfrm: short (fits kbuf[512] in 1 sortkey call) and long (>512 overflow fallback), preserving LastError */
        SetLastError(0x13579u);
        char xa[128] = {0}, xb[128] = {0};
        size_t la = p_strxfrm(xa, "alpha", sizeof xa);
        size_t lb = p_strxfrm(xb, "beta", sizeof xb);
        CHECK(GetLastError() == 0x13579u, "%s strxfrm clobbered LastError=%lu", dll_name, (unsigned long)GetLastError());
        CHECK(la > 0 && la < sizeof xa && lb > 0 && lb < sizeof xb && strcmp(xa, xb) < 0,
              "%s strxfrm short failed la=%zu lb=%zu", dll_name, la, lb);

        char long_in[640];
        WCHAR wlong_in[640];
        for (int i = 0; i < 600; i++) { long_in[i] = (char)('a' + (i % 26)); wlong_in[i] = (WCHAR)long_in[i]; }
        long_in[600] = 0; wlong_in[600] = 0;
        char long_out[2048] = {0};
        WCHAR wlong_out[2048] = {0};
        SetLastError(0x2468Au);
        size_t ll = p_strxfrm(long_out, long_in, sizeof long_out);
        size_t wll = p_wcsxfrm(wlong_out, wlong_in, 2048);
        CHECK(GetLastError() == 0x2468Au, "%s long xfrm clobbered LastError=%lu", dll_name, (unsigned long)GetLastError());
        CHECK(ll > 512 && ll < sizeof long_out && wll == ll,
              "%s long xfrm mismatch ll=%zu wll=%zu", dll_name, ll, wll);

        /* Restore "C" via fast path */
        char *back = p_setlocale(LC_ALL, "C");
        CHECK(back && strcmp(back, "C") == 0, "%s setlocale back to C", dll_name);
        CHECK(p_stricmp("\xC4", "\xE4") != 0, "%s _stricmp after C restore", dll_name);

        p_free_locale(de_loc);
        p_free_locale(c_loc);
    }

    if (!is_ucrt) {
        static const char *const mbb_names[] = {
            "_ismbbalnum_l", "_ismbbalpha_l", "_ismbbgraph_l", "_ismbbprint_l", "_ismbbpunct_l",
            "_ismbbkalnum_l", "_ismbbkprint_l", "_ismbbkpunct_l"
        };
        for (int i = 0; i < 8; i++) {
            fn_ismbb_l fn = (fn_ismbb_l)(void *)GetProcAddress(m, mbb_names[i]);
            CHECK(fn != NULL, "missing %s", mbb_names[i]);
            if (fn) {
                int r1 = fn('A', NULL), r2 = fn('!', NULL);
                if (i < 4) CHECK(r1 != 0, "%s('A')=%d", mbb_names[i], r1);
                if (i == 4) CHECK(r2 != 0 && r1 == 0, "_ismbbpunct_l('!')=%d ('A')=%d", r2, r1);
            }
        }
    }
}

/* ------------------------------------------------------------------ 2. H46-NLS-09: IDN / NormalizeString / FoldString */

typedef int (WINAPI *fn_idn)(DWORD, const WCHAR *, int, WCHAR *, int);
typedef LONG (NTAPI *fn_rtl_idn)(DWORD, const WCHAR *, INT, WCHAR *, INT *);
typedef int (WINAPI *fn_norm)(int, const WCHAR *, int, WCHAR *, int);

struct idn_thr_arg {
    fn_idn to_ascii;
    fn_idn to_uni;
    int fails;
};

static DWORD WINAPI idn_worker(void *p)
{
    struct idn_thr_arg *a = (struct idn_thr_arg *)p;
    const WCHAR uni[] = { 'b', 0x00FC, 'c', 'h', 'e', 'r', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    const WCHAR asc[] = L"xn--bcher-kva.example";
    WCHAR out[128], back[128];
    for (int i = 0; i < 64; i++) {
        DWORD fl = (i & 1) ? 2u /* IDN_USE_STD3_ASCII_RULES */ : 0u;
        int n1 = a->to_ascii(fl, uni, -1, out, 128);
        int n2 = a->to_uni(fl, out, -1, back, 128);
        if (n1 <= 0 || wcscmp(out, asc) != 0 || n2 <= 0 || wcscmp(back, uni) != 0)
            a->fails++;
    }
    return 0;
}

static void test_normaliz(void)
{
    HMODULE norm = LoadLibraryA("normaliz.dll");
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(norm && k32 && ntdll, "normaliz/k32/ntdll handles");
    if (!norm || !k32 || !ntdll) return;

    fn_idn p_idn_a = (fn_idn)(void *)GetProcAddress(norm, "IdnToAscii");
    fn_idn p_idn_u = (fn_idn)(void *)GetProcAddress(norm, "IdnToUnicode");
    fn_norm p_norm = (fn_norm)(void *)GetProcAddress(norm, "NormalizeString");
    fn_rtl_idn p_rtl_a = (fn_rtl_idn)(void *)GetProcAddress(ntdll, "RtlIdnToAscii");
    fn_rtl_idn p_rtl_u = (fn_rtl_idn)(void *)GetProcAddress(ntdll, "RtlIdnToUnicode");
    CHECK(p_idn_a && p_idn_u && p_norm && p_rtl_a && p_rtl_u, "missing normaliz/RtlIdn exports");
    if (!p_idn_a || !p_idn_u || !p_norm || !p_rtl_a || !p_rtl_u) return;

    const WCHAR uni[] = { 'b', 0x00FC, 'c', 'h', 'e', 'r', '.', 'e', 'x', 'a', 'm', 'p', 'l', 'e', 0 };
    const WCHAR asc[] = L"xn--bcher-kva.example";
    WCHAR buf[128] = {0}, back[128] = {0};

    /* Cached UIDNA singleton (flags=0 and flags=IDN_USE_STD3_ASCII_RULES=2) */
    CHECK(p_idn_a(0, uni, -1, buf, 128) > 0 && wcscmp(buf, asc) == 0, "IdnToAscii(0) failed");
    CHECK(p_idn_u(0, asc, -1, back, 128) > 0 && wcscmp(back, uni) == 0, "IdnToUnicode(0) failed");
    CHECK(p_idn_a(2, uni, -1, buf, 128) > 0 && wcscmp(buf, asc) == 0, "IdnToAscii(STD3) failed");
    SetLastError(0);
    CHECK(p_idn_a(2, L"bad_host.example", -1, buf, 128) == 0 && GetLastError() == ERROR_INVALID_NAME,
          "IdnToAscii(STD3, underscore) err=%lu", (unsigned long)GetLastError());

    /* RtlIdnToAscii / RtlIdnToUnicode */
    INT rlen = 128;
    CHECK(p_rtl_a(0, uni, -1, buf, &rlen) == 0 && wcscmp(buf, asc) == 0, "RtlIdnToAscii failed");
    rlen = 128;
    CHECK(p_rtl_u(0, asc, -1, back, &rlen) == 0 && wcscmp(back, uni) == 0, "RtlIdnToUnicode failed");

    /* Concurrent threads exercising cached UIDNA singletons */
    struct idn_thr_arg ta = { p_idn_a, p_idn_u, 0 }, tb = { p_idn_a, p_idn_u, 0 };
    HANDLE h1 = CreateThread(NULL, 0, idn_worker, &ta, 0, NULL);
    HANDLE h2 = CreateThread(NULL, 0, idn_worker, &tb, 0, NULL);
    if (h1) { WaitForSingleObject(h1, 10000); CloseHandle(h1); }
    if (h2) { WaitForSingleObject(h2, 10000); CloseHandle(h2); }
    CHECK(ta.fails == 0 && tb.fails == 0, "concurrent IDN fails=%d,%d", ta.fails, tb.fails);

    /* Cached UNormalizer2 singletons */
    const WCHAR decomp[] = { 'e', 0x0301, 0 };
    const WCHAR comp[] = { 0x00E9, 0 };
    for (int round = 0; round < 2; round++) {
        int r1 = p_norm(1 /* NormalizationC */, decomp, -1, buf, 128);
        int r2 = p_norm(2 /* NormalizationD */, comp, -1, back, 128);
        CHECK(r1 == 2 && buf[0] == 0x00E9 && buf[1] == 0, "NormalizeString(C) round %d", round);
        CHECK(r2 == 3 && back[0] == 'e' && back[1] == 0x0301 && back[2] == 0, "NormalizeString(D) round %d", round);
    }

    /* FoldStringW / FoldStringA pure-ASCII fast path + non-ASCII parity */
    WCHAR fw[64] = {0};
    char fa[64] = {0};
    CHECK(FoldStringW(MAP_FOLDCZONE | MAP_FOLDDIGITS | MAP_PRECOMPOSED, L"Test123", -1, fw, 64) == 8 &&
          wcscmp(fw, L"Test123") == 0, "FoldStringW ASCII");
    CHECK(FoldStringW(MAP_EXPAND_LIGATURES, L"abc", 3, fw, 2) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER &&
          fw[0] == 'a' && fw[1] == 'b', "FoldStringW ASCII insufficient buffer");
    const WCHAR lig_in[] = { 'a', 0x00DF, 0x0667, 0 };
    CHECK(FoldStringW(MAP_EXPAND_LIGATURES | MAP_FOLDDIGITS, lig_in, -1, fw, 64) == 5 &&
          wcscmp(fw, L"ass7") == 0, "FoldStringW ligature+digit");
    CHECK(FoldStringA(MAP_FOLDCZONE | MAP_FOLDDIGITS | MAP_PRECOMPOSED, "Hello42", -1, fa, 64) == 8 &&
          strcmp(fa, "Hello42") == 0, "FoldStringA ASCII");
    CHECK(FoldStringA(MAP_PRECOMPOSED, "", -1, fa, 64) == 1 && fa[0] == 0, "FoldStringA empty");
    CHECK(FoldStringA(MAP_PRECOMPOSED, "\0", 1, fa, 64) == 1 && fa[0] == 0, "FoldStringA embedded NUL");
    SetLastError(0);
    CHECK(FoldStringA(0, "abc", -1, fa, 64) == 0 && GetLastError() == ERROR_INVALID_FLAGS,
          "FoldStringA invalid flags err=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(FoldStringA(MAP_PRECOMPOSED, "abcdef", -1, fa, 3) == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER,
          "FoldStringA insufficient buffer err=%lu", (unsigned long)GetLastError());
}

/* ------------------------------------------------------------------ 3. H46-PKO-05: gdiplus_text MAT2 & gdiplus_image stack IIDs */

struct GpStartupInput { UINT32 ver; void *cb; BOOL no_bg; BOOL no_codecs; };
struct GpRectF { float X, Y, Width, Height; };

static int g_qi_called;
static int g_qi_riid_high;

struct FakeSurfVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
};
struct FakeSurf { const struct FakeSurfVtbl *vtbl; };

static HRESULT WINAPI fake_surf_qi(void *self, const GUID *riid, void **out)
{
    (void)self;
    g_qi_called++;
#ifndef _WIN64
    if ((uintptr_t)riid >= 0x80000000u) g_qi_riid_high++;
#else
    (void)riid;
#endif
    if (out) *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_surf_addref(void *self) { (void)self; return 1; }
static ULONG WINAPI fake_surf_release(void *self) { (void)self; return 1; }

static void test_gdiplus_pko05(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "gdiplus.dll load");
    if (!gp) return;

    int (WINAPI *p_startup)(ULONG_PTR *, const struct GpStartupInput *, void *) =
        (void *)GetProcAddress(gp, "GdiplusStartup");
    void (WINAPI *p_shutdown)(ULONG_PTR) = (void *)GetProcAddress(gp, "GdiplusShutdown");
    int (WINAPI *p_create_path)(int, void **) = (void *)GetProcAddress(gp, "GdipCreatePath");
    int (WINAPI *p_delete_path)(void *) = (void *)GetProcAddress(gp, "GdipDeletePath");
    int (WINAPI *p_get_sans)(void **) = (void *)GetProcAddress(gp, "GdipGetGenericFontFamilySansSerif");
    int (WINAPI *p_delete_fam)(void *) = (void *)GetProcAddress(gp, "GdipDeleteFontFamily");
    int (WINAPI *p_add_str)(void *, const WCHAR *, int, const void *, int, float, const struct GpRectF *, const void *) =
        (void *)GetProcAddress(gp, "GdipAddPathString");
    int (WINAPI *p_pts)(void *, int *) = (void *)GetProcAddress(gp, "GdipGetPointCount");
    int (WINAPI *p_from_dd)(void *, void **) = (void *)GetProcAddress(gp, "GdipCreateBitmapFromDirectDrawSurface");

    CHECK(p_startup && p_shutdown && p_create_path && p_delete_path && p_get_sans &&
          p_delete_fam && p_add_str && p_pts && p_from_dd, "missing gdiplus exports");
    if (!p_startup || !p_shutdown) return;

    ULONG_PTR tok = 0;
    struct GpStartupInput si = { 1, NULL, FALSE, FALSE };
    CHECK(p_startup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    /* glyph_path -> GetGlyphOutlineW with asm-volatile stack MAT2_ id */
    void *path = NULL, *fam = NULL;
    CHECK(p_create_path(0, &path) == 0 && path != NULL, "GdipCreatePath");
    CHECK(p_get_sans(&fam) == 0 && fam != NULL, "GdipGetGenericFontFamilySansSerif");
    if (path && fam) {
        struct GpRectF rc = { 0.f, 0.f, 400.f, 100.f };
        int st = p_add_str(path, L"Ag0", 3, fam, 0, 32.f, &rc, NULL);
        int cnt = -1;
        int st2 = p_pts(path, &cnt);
        CHECK(st == 0 && st2 == 0 && cnt >= 0, "GdipAddPathString st=%d st2=%d cnt=%d", st, st2, cnt);
    }
    if (fam) p_delete_fam(fam);
    if (path) p_delete_path(path);

    /* GdipCreateBitmapFromDirectDrawSurface -> QI must receive <2 GiB stack IID on i386 */
    static const struct FakeSurfVtbl fv = { fake_surf_qi, fake_surf_addref, fake_surf_release };
    struct FakeSurf fs = { &fv };
    void *bmp = (void *)(uintptr_t)0x1234;
    int dst = p_from_dd(&fs, &bmp);
    CHECK(dst != 0 && bmp == NULL && g_qi_called == 1 && g_qi_riid_high == 0,
          "GdipCreateBitmapFromDirectDrawSurface st=%d qi=%d high_riid=%d", dst, g_qi_called, g_qi_riid_high);

    p_shutdown(tok);
}

/* ------------------------------------------------------------------ 4. H47-AV-03 & H46-APC-06/07: dsound & mf_ext_asf */

struct AsfSplitterVtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(void *);
    ULONG (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *);
    HRESULT (WINAPI *SetFlags)(void *, DWORD);
    HRESULT (WINAPI *GetFlags)(void *, DWORD *);
    HRESULT (WINAPI *SelectStreams)(void *, WORD *, WORD);
    HRESULT (WINAPI *GetSelectedStreams)(void *, WORD *, WORD *);
};
struct AsfSplitter { const struct AsfSplitterVtbl *vtbl; };

static void test_dsound_and_asf_faults(void)
{
    /* Allocate a 2-page region: page 0 RW, page 1 PAGE_NOACCESS */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard != NULL, "VirtualAlloc 2-page guard");
    if (!guard) return;
    DWORD oldp = 0;
    CHECK(VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS");
    BYTE *noacc = guard + 4096;

    /* DirectSound notify_positions_sorted faulting buffers */
    HMODULE hds = LoadLibraryA("dsound.dll");
    CHECK(hds != NULL, "dsound.dll load");
    if (hds) {
        HRESULT (WINAPI *p_dsc8)(const GUID *, IDirectSound8 **, IUnknown *) =
            (void *)GetProcAddress(hds, "DirectSoundCreate8");
        IDirectSound8 *ds = NULL;
        HRESULT hr = p_dsc8 ? p_dsc8(NULL, &ds, NULL) : E_FAIL;
        CHECK(hr == DS_OK && ds != NULL, "DirectSoundCreate8 hr=%#lx", (unsigned long)hr);
        if (ds) {
            WAVEFORMATEX wfx = { WAVE_FORMAT_PCM, 2, 44100, 44100 * 4, 4, 16, 0 };
            DSBUFFERDESC bd = { sizeof bd, DSBCAPS_CTRLPOSITIONNOTIFY | DSBCAPS_GLOBALFOCUS, 44100 * 4, 0, &wfx };
            IDirectSoundBuffer *buf = NULL;
            hr = IDirectSound8_CreateSoundBuffer(ds, &bd, &buf, NULL);
            CHECK(hr == DS_OK && buf != NULL, "CreateSoundBuffer hr=%#lx", (unsigned long)hr);
            if (buf) {
                IDirectSoundNotify *noti = NULL;
                hr = IDirectSoundBuffer_QueryInterface(buf, &IID_IDirectSoundNotify, (void **)&noti);
                CHECK(hr == DS_OK && noti != NULL, "QI IDirectSoundNotify hr=%#lx", (unsigned long)hr);
                if (noti) {
                    /* Fully unmapped/NOACCESS buffer */
                    hr = IDirectSoundNotify_SetNotificationPositions(noti, 2, (const DSBPOSITIONNOTIFY *)noacc);
                    CHECK(hr == DSERR_INVALIDPARAM, "SetNotificationPositions(NOACCESS) hr=%#lx", (unsigned long)hr);
                    /* Buffer straddling RW -> PAGE_NOACCESS boundary */
                    const DSBPOSITIONNOTIFY *straddle = (const DSBPOSITIONNOTIFY *)(noacc - sizeof(DSBPOSITIONNOTIFY) / 2);
                    hr = IDirectSoundNotify_SetNotificationPositions(noti, 2, straddle);
                    CHECK(hr == DSERR_INVALIDPARAM, "SetNotificationPositions(straddle) hr=%#lx", (unsigned long)hr);
                    /* Valid positions (exercises DsLock + notify_positions_sorted) */
                    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
                    DSBPOSITIONNOTIFY okpos[2] = { { 4096, ev }, { 1024, ev } };
                    hr = IDirectSoundNotify_SetNotificationPositions(noti, 2, okpos);
                    CHECK(hr == DS_OK, "SetNotificationPositions(valid) hr=%#lx", (unsigned long)hr);
                    if (ev) CloseHandle(ev);
                    IDirectSoundNotify_Release(noti);
                }
                IDirectSoundBuffer_Release(buf);
            }
            IDirectSound8_Release(ds);
        }
    }

    /* MF ASF Splitter SelectStreams / GetSelectedStreams faulting buffers + AsfLock SetFlags/GetFlags */
    HMODULE hmfplat = LoadLibraryA("mfplat.dll");
    HMODULE hmf = LoadLibraryA("mf.dll");
    CHECK(hmfplat && hmf, "mfplat/mf load");
    if (hmfplat && hmf) {
        HRESULT (WINAPI *p_mfstart)(ULONG, DWORD) = (void *)GetProcAddress(hmfplat, "MFStartup");
        HRESULT (WINAPI *p_mfshut)(void) = (void *)GetProcAddress(hmfplat, "MFShutdown");
        HRESULT (WINAPI *p_create_spl)(struct AsfSplitter **) = (void *)GetProcAddress(hmf, "MFCreateASFSplitter");
        CHECK(p_mfstart && p_mfshut && p_create_spl, "missing MFStartup/MFCreateASFSplitter");
        if (p_mfstart && p_mfshut && p_create_spl) {
            CHECK(p_mfstart(0x00020070u, 0) == S_OK, "MFStartup");
            struct AsfSplitter *spl = NULL;
            HRESULT hr = p_create_spl(&spl);
            CHECK(hr == S_OK && spl != NULL, "MFCreateASFSplitter hr=%#lx", (unsigned long)hr);
            if (spl) {
                DWORD fl = 0;
                CHECK(spl->vtbl->SetFlags(spl, 1u) == S_OK && spl->vtbl->GetFlags(spl, &fl) == S_OK && fl == 1u,
                      "AsfSplitter SetFlags/GetFlags");
                /* Faulting nums buffer: NOACCESS and RW->NOACCESS straddle */
                hr = spl->vtbl->SelectStreams(spl, (WORD *)noacc, 4);
                CHECK(hr == E_INVALIDARG, "SelectStreams(NOACCESS) hr=%#lx", (unsigned long)hr);
                hr = spl->vtbl->SelectStreams(spl, (WORD *)(noacc - 2), 4);
                CHECK(hr == E_INVALIDARG, "SelectStreams(straddle) hr=%#lx", (unsigned long)hr);
                /* Valid nums on uninitialized splitter -> MF_E_NOT_INITIALIZED (0xC00D36B6) */
                WORD valid_s[2] = { 1, 2 };
                hr = spl->vtbl->SelectStreams(spl, valid_s, 2);
                CHECK(hr == (HRESULT)0xC00D36B6u, "SelectStreams(uninit) hr=%#lx", (unsigned long)hr);
                /* GetSelectedStreams with NOACCESS count pointer -> E_POINTER */
                hr = spl->vtbl->GetSelectedStreams(spl, valid_s, (WORD *)noacc);
                CHECK(hr == E_POINTER, "GetSelectedStreams(NOACCESS n) hr=%#lx", (unsigned long)hr);
                spl->vtbl->Release(spl);
            }
            p_mfshut();
        }
    }

    VirtualFree(guard, 0, MEM_RELEASE);
}

int main(void)
{
    test_crt_dll("msvcrt.dll", 0);
    test_crt_dll("ucrtbase.dll", 1);
    test_normaliz();
    test_gdiplus_pko05();
    test_dsound_and_asf_faults();

    if (!g_fails) printf("TEST_H46_P1_APC06_PKO05_1440 OK\n");
    return g_fails != 0;
}
