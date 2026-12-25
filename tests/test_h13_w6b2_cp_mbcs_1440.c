/*
 * Regression tests for Hunt-13 Wave 6B-2 (Codepage, MBCS, NLS & CRT-Legacy):
 *   - H13E-2:  DBCS WideCharToMultiByte lpDefaultChar must check tt_cp_lead before reading
 *              defchar[1] (no OOB read past 1-byte stack/page-edge default char, no 2-byte "??").
 *   - H13E-5:  _mbscspn / _mbscspn_l must skip DBCS trail bytes (e.g. Shift-JIS 0x95 0x5C)
 *              and stop safely on a trailing lone lead byte.
 *   - H13E-12: _mbsnbcat_s_l must honor _TRUNCATE (return STRUNCATE 80 without ERANGE).
 *   - H13E-16: OemToCharW / OemToCharBuffW must probe destination for actual converted WCHARs
 *              (not input byte count) and set LastError on probe failure.
 *   - H13E-18: NLS getters and GetStringTypeW ASCII fast path (correctness + 0-spill path).
 *   - H13E-23: Extended SBCS code pages: MB_ERR_INVALID_CHARS on PUA/unmapped bytes,
 *              *used updated on short buffer, and CP55000/55004 map L"?" to 0x3F (not 0x1B).
 *   - H13E-24: _ismbclegal / _ismbcprint / _ismbcgraph must return 0 for c > 0xFFFF.
 *   - H13E-25: Nothrow NLS locale lists (EnumSystemLocalesW/Ex) and msvcrtd debug heap map.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

static SIZE_T g_page_sz = 4096;

static unsigned char *alloc_guarded_page(void)
{
    unsigned char *base = (unsigned char *)VirtualAlloc(NULL, g_page_sz * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!base) return NULL;
    DWORD oldp = 0;
    if (!VirtualProtect(base + g_page_sz, g_page_sz, PAGE_NOACCESS, &oldp)) {
        VirtualFree(base, 0, MEM_RELEASE);
        return NULL;
    }
    return base;
}

/* =========================================================================
 * H13E-2: DBCS WideCharToMultiByte lpDefaultChar OOB & 2-byte corruption
 * ========================================================================= */
static void test_h13e2_dbcs_defchar(void)
{
    unsigned char *pages = alloc_guarded_page();
    CHECK(pages != NULL, "H13E-2: alloc_guarded_page");
    if (!pages) return;

    char *edge_def = (char *)(pages + g_page_sz - 1);
    *edge_def = '?';

    /* CP932 (best-fit table -> wcstombs_slow), CP10001 (ICU -> ext_cp_wcstombs), CP1361 (iconv -> ext_cp_wcstombs) */
    const UINT cps[] = { 932, 10001, 1361 };
    const WCHAR unmap[1] = { 0x05D0 }; /* Hebrew Alef: unmappable (no best-fit) in CP932/10001/1361 */
    for (size_t i = 0; i < sizeof(cps) / sizeof(cps[0]); i++) {
        UINT cp = cps[i];
        char out[8];
        BOOL used = FALSE;

        /* 1-byte '?' at exact last readable byte before PAGE_NOACCESS */
        memset(out, 0xCC, sizeof out);
        SetLastError(0);
        int n = WideCharToMultiByte(cp, 0, unmap, 1, out, (int)sizeof out, edge_def, &used);
        CHECK(n == 1 && out[0] == '?' && used == TRUE,
              "H13E-2 cp=%u edge '?': n=%d out0=0x%02X used=%d gle=%lu",
              cp, n, (unsigned char)out[0], used, GetLastError());

        /* "??" must emit only 1 byte '?' because '?' is not a DBCS lead byte */
        memset(out, 0xCC, sizeof out);
        used = FALSE;
        n = WideCharToMultiByte(cp, 0, unmap, 1, out, (int)sizeof out, "??", &used);
        CHECK(n == 1 && out[0] == '?' && (unsigned char)out[1] == 0xCC && used == TRUE,
              "H13E-2 cp=%u two-q: n=%d out=%02X %02X used=%d",
              cp, n, (unsigned char)out[0], (unsigned char)out[1], used);
    }

    /* Valid 2-byte DBCS default char in CP932 (fullwidth '?' = 0x81 0x48) must still emit 2 bytes */
    {
        char out[8];
        BOOL used = FALSE;
        const char def_fw[2] = { (char)0x81, (char)0x48 };
        memset(out, 0xCC, sizeof out);
        int n = WideCharToMultiByte(932, 0, unmap, 1, out, (int)sizeof out, def_fw, &used);
        CHECK(n == 2 && (unsigned char)out[0] == 0x81 && (unsigned char)out[1] == 0x48 && used == TRUE,
              "H13E-2 cp=932 2-byte def: n=%d out=%02X %02X used=%d",
              n, (unsigned char)out[0], (unsigned char)out[1], used);
    }

    /* Lone lead byte followed by NUL emits 1 byte */
    {
        char out[8];
        BOOL used = FALSE;
        const char def_lone[2] = { (char)0x81, 0 };
        memset(out, 0xCC, sizeof out);
        int n = WideCharToMultiByte(932, 0, unmap, 1, out, (int)sizeof out, def_lone, &used);
        CHECK(n == 1 && (unsigned char)out[0] == 0x81 && used == TRUE,
              "H13E-2 cp=932 lone lead def: n=%d out0=0x%02X used=%d",
              n, (unsigned char)out[0], used);
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* =========================================================================
 * H13E-5, H13E-12, H13E-24: msvcrt_mbcs.cpp
 * ========================================================================= */
typedef int (__cdecl *setmbcp_t)(int);
typedef int (__cdecl *getmbcp_t)(void);
typedef size_t (__cdecl *mbscspn_t)(const unsigned char *, const unsigned char *);
typedef size_t (__cdecl *mbscspn_l_t)(const unsigned char *, const unsigned char *, void *);
typedef int (__cdecl *mbsnbcat_s_l_t)(unsigned char *, size_t, const unsigned char *, size_t, void *);
typedef int (__cdecl *ismbc_t)(unsigned int);
typedef int (__cdecl *ismbc_l_t)(unsigned int, void *);

static void test_mbcs_dll(const char *dll_name)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "MBCS: LoadLibrary(%s)", dll_name);
    if (!m) return;

    setmbcp_t p_setmbcp = (setmbcp_t)GetProcAddress(m, "_setmbcp");
    getmbcp_t p_getmbcp = (getmbcp_t)GetProcAddress(m, "_getmbcp");
    mbscspn_t p_mbscspn = (mbscspn_t)GetProcAddress(m, "_mbscspn");
    mbscspn_l_t p_mbscspn_l = (mbscspn_l_t)GetProcAddress(m, "_mbscspn_l");
    mbsnbcat_s_l_t p_mbsnbcat_s_l = (mbsnbcat_s_l_t)GetProcAddress(m, "_mbsnbcat_s_l");
    ismbc_t p_legal = (ismbc_t)GetProcAddress(m, "_ismbclegal");
    ismbc_t p_print = (ismbc_t)GetProcAddress(m, "_ismbcprint");
    ismbc_t p_graph = (ismbc_t)GetProcAddress(m, "_ismbcgraph");
    ismbc_l_t p_legal_l = (ismbc_l_t)GetProcAddress(m, "_ismbclegal_l");
    ismbc_l_t p_print_l = (ismbc_l_t)GetProcAddress(m, "_ismbcprint_l");
    ismbc_l_t p_graph_l = (ismbc_l_t)GetProcAddress(m, "_ismbcgraph_l");

    CHECK(p_setmbcp && p_getmbcp && p_mbscspn && p_mbscspn_l && p_mbsnbcat_s_l &&
          p_legal && p_print && p_graph && p_legal_l && p_print_l && p_graph_l,
          "MBCS %s: missing exports", dll_name);
    if (!p_setmbcp || !p_getmbcp) return;

    int old_cp = p_getmbcp();
    CHECK(p_setmbcp(932) == 0, "MBCS %s: _setmbcp(932)", dll_name);

    /* H13E-5: _mbscspn / _mbscspn_l skips DBCS trail byte 0x5C ('\\') inside 0x95 0x5C */
    if (p_mbscspn && p_mbscspn_l) {
        const unsigned char s1[] = { 0x95, 0x5C, 'a', '\\', 'b', 0 };
        const unsigned char sep[] = "\\";
        size_t r1 = p_mbscspn(s1, sep);
        size_t r2 = p_mbscspn_l(s1, sep, NULL);
        CHECK(r1 == 3, "H13E-5 %s _mbscspn trail skip: got %zu want 3", dll_name, r1);
        CHECK(r2 == 3, "H13E-5 %s _mbscspn_l trail skip: got %zu want 3", dll_name, r2);

        /* 2-byte match in set still matches at offset 2 */
        const unsigned char s2[] = { 'a', 'b', 0x95, 0x5C, 'c', 0 };
        const unsigned char set2[] = { 0x95, 0x5C, 0 };
        size_t r3 = p_mbscspn(s2, set2);
        CHECK(r3 == 2, "H13E-5 %s _mbscspn 2-byte match: got %zu want 2", dll_name, r3);

        /* Trailing lone lead byte at page boundary before PAGE_NOACCESS: no OOB read, returns 1 */
        unsigned char *pages = alloc_guarded_page();
        if (pages) {
            unsigned char *edge = pages + g_page_sz - 2;
            edge[0] = 0x95;
            edge[1] = 0x00;
            size_t r4 = p_mbscspn(edge, sep);
            CHECK(r4 == 1, "H13E-5 %s _mbscspn trailing lone lead: got %zu want 1", dll_name, r4);
            VirtualFree(pages, 0, MEM_RELEASE);
        }
    }

    /* H13E-12: _mbsnbcat_s_l honors _TRUNCATE ((size_t)-1) */
    if (p_mbsnbcat_s_l) {
        unsigned char dst[8];
        strcpy((char *)dst, "ab");
        int rc = p_mbsnbcat_s_l(dst, 5, (const unsigned char *)"cdef", (size_t)-1, NULL);
        CHECK(rc == 80 && strcmp((char *)dst, "abcd") == 0,
              "H13E-12 %s _mbsnbcat_s_l _TRUNCATE: rc=%d dst='%s'", dll_name, rc, (char *)dst);

        /* DBCS lead-byte boundary truncation: must not split 0x81 0x40 across room=2 */
        strcpy((char *)dst, "a");
        const unsigned char src_dbcs[] = { 'x', 0x81, 0x40, 0 };
        rc = p_mbsnbcat_s_l(dst, 4, src_dbcs, (size_t)-1, NULL);
        CHECK(rc == 80 && strcmp((char *)dst, "ax") == 0,
              "H13E-12 %s _mbsnbcat_s_l DBCS trunc: rc=%d dst='%s'", dll_name, rc, (char *)dst);

        /* Non-_TRUNCATE overflow still returns ERANGE (34) and clears dst[0] */
        strcpy((char *)dst, "ab");
        rc = p_mbsnbcat_s_l(dst, 5, (const unsigned char *)"cdef", 4, NULL);
        CHECK(rc == 34 && dst[0] == 0,
              "H13E-12 %s _mbsnbcat_s_l ERANGE: rc=%d dst0=%u", dll_name, rc, dst[0]);
    }

    /* H13E-24: _ismbclegal / _ismbcprint / _ismbcgraph reject c > 0xFFFF */
    if (p_legal && p_print && p_graph && p_legal_l && p_print_l && p_graph_l) {
        CHECK(p_legal(0x8140) == 1 && p_print(0x8140) == 1 && p_graph(0x8141) == 1,
              "H13E-24 %s valid 16-bit DBCS", dll_name);
        CHECK(p_legal(0x18140) == 0 && p_legal_l(0x18140, NULL) == 0,
              "H13E-24 %s _ismbclegal(0x18140)=%d", dll_name, p_legal(0x18140));
        CHECK(p_print(0x18140) == 0 && p_print_l(0x18140, NULL) == 0,
              "H13E-24 %s _ismbcprint(0x18140)=%d", dll_name, p_print(0x18140));
        CHECK(p_graph(0x18141) == 0 && p_graph_l(0x18141, NULL) == 0,
              "H13E-24 %s _ismbcgraph(0x18141)=%d", dll_name, p_graph(0x18141));
        CHECK(p_legal(0xFFFF8140u) == 0 && p_print(0xFFFF8140u) == 0 && p_graph(0xFFFF8141u) == 0,
              "H13E-24 %s high-bit c > 0xFFFF", dll_name);
    }

    p_setmbcp(old_cp);
}

/* =========================================================================
 * H13E-16: OemToCharW / OemToCharBuffW exact destination probe & LastError
 * ========================================================================= */
static void test_h13e16_oem_conv(void)
{
    unsigned char *pages = alloc_guarded_page();
    CHECK(pages != NULL, "H13E-16: alloc_guarded_page");
    if (!pages) return;

    /* Default Titania OEM CP is UTF-8 (65001): 9 UTF-8 bytes + NUL -> 4 WCHARs (8 bytes). */
    if (GetOEMCP() == 65001) {
        const char utf8_jp[] = "\xE6\x97\xA5\xE6\x9C\xAC\xE8\xAA\x9E"; /* U+65E5 U+672C U+8A9E */
        WCHAR *exact_w = (WCHAR *)(pages + g_page_sz - 4 * sizeof(WCHAR));
        memset(exact_w, 0xCC, 4 * sizeof(WCHAR));
        SetLastError(0x1234);
        BOOL ok = OemToCharW(utf8_jp, exact_w);
        CHECK(ok && exact_w[0] == 0x65E5 && exact_w[1] == 0x672C && exact_w[2] == 0x8A9E && exact_w[3] == 0,
              "H13E-16 OemToCharW exact WCHAR[4] at page edge: ok=%d gle=%lu w=%04X %04X %04X %04X",
              ok, GetLastError(), exact_w[0], exact_w[1], exact_w[2], exact_w[3]);

        /* OemToCharBuffW with 9 bytes -> exact 3 WCHARs before guard page */
        WCHAR *exact_b = (WCHAR *)(pages + g_page_sz - 3 * sizeof(WCHAR));
        memset(exact_b, 0xCC, 3 * sizeof(WCHAR));
        ok = OemToCharBuffW(utf8_jp, exact_b, 9);
        CHECK(ok && exact_b[0] == 0x65E5 && exact_b[1] == 0x672C && exact_b[2] == 0x8A9E,
              "H13E-16 OemToCharBuffW exact WCHAR[3] at page edge: ok=%d gle=%lu", ok, GetLastError());

        /* Too-short buffer hitting PAGE_NOACCESS must fail AND set ERROR_NOACCESS */
        WCHAR *short_w = (WCHAR *)(pages + g_page_sz - 2 * sizeof(WCHAR));
        SetLastError(0x1234);
        ok = OemToCharW(utf8_jp, short_w);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "H13E-16 OemToCharW probe failure: ok=%d gle=%lu (want %d)", ok, GetLastError(), ERROR_NOACCESS);

        /* CharToOemW hitting PAGE_NOACCESS on expanded UTF-8 output (10 bytes into 4-byte tail) */
        const WCHAR w_jp[] = { 0x65E5, 0x672C, 0x8A9E, 0 };
        char *short_a = (char *)(pages + g_page_sz - 4);
        SetLastError(0x1234);
        ok = CharToOemW(w_jp, short_a);
        CHECK(!ok && GetLastError() == ERROR_NOACCESS,
              "H13E-16 CharToOemW probe failure: ok=%d gle=%lu (want %d)", ok, GetLastError(), ERROR_NOACCESS);
    }

    /* CharToOemW(NULL, buf) sets ERROR_INVALID_PARAMETER */
    {
        char tmp[8];
        SetLastError(0x1234);
        BOOL ok = CharToOemW(NULL, tmp);
        CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "H13E-16 CharToOemW(NULL): ok=%d gle=%lu", ok, GetLastError());
    }

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* =========================================================================
 * H13E-23: Extended single-byte codepages (55000/55004 '?', 21027/10004 strict, *used on short buf)
 * ========================================================================= */
static void test_h13e23_ext_sb(void)
{
    /* CP55000 & CP55004: L"?" must encode to 0x3F, not 0x1B (GSM ESC) */
    const UINT gsm_cps[] = { 55000, 55001, 55002, 55003, 55004 };
    for (size_t i = 0; i < sizeof(gsm_cps) / sizeof(gsm_cps[0]); i++) {
        char out[4] = { 0 };
        int n = WideCharToMultiByte(gsm_cps[i], 0, L"?", 1, out, sizeof out, NULL, NULL);
        CHECK(n == 1 && (unsigned char)out[0] == 0x3F,
              "H13E-23 CP%u L'?': n=%d byte=0x%02X (want 0x3F)", gsm_cps[i], n, (unsigned char)out[0]);
    }

    /* CP21027 & CP10004 & CP10005: MB_ERR_INVALID_CHARS rejects unmapped (0x0000 for b!=0) and PUA */
    {
        WCHAR w[4];
        SetLastError(0);
        int n = MultiByteToWideChar(21027, MB_ERR_INVALID_CHARS, "\x80", 1, w, 4);
        CHECK(n == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
              "H13E-23 CP21027 0x80 strict: n=%d gle=%lu", n, GetLastError());

        SetLastError(0);
        n = MultiByteToWideChar(21027, MB_ERR_INVALID_CHARS, "\x80", 1, NULL, 0);
        CHECK(n == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
              "H13E-23 CP21027 0x80 strict query: n=%d gle=%lu", n, GetLastError());

        SetLastError(0);
        n = MultiByteToWideChar(21027, MB_ERR_INVALID_CHARS, "\x20", 1, w, 4); /* PUA 0xF8C4 */
        CHECK(n == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
              "H13E-23 CP21027 0x20 PUA strict: n=%d gle=%lu", n, GetLastError());

        SetLastError(0);
        n = MultiByteToWideChar(10004, MB_ERR_INVALID_CHARS, "\xA0", 1, w, 4); /* PUA 0xF827 */
        CHECK(n == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
              "H13E-23 CP10004 0xA0 PUA strict: n=%d gle=%lu", n, GetLastError());

        SetLastError(0);
        n = MultiByteToWideChar(10005, MB_ERR_INVALID_CHARS, "\xA0", 1, w, 4); /* PUA 0xF7FC */
        CHECK(n == 0 && GetLastError() == ERROR_NO_UNICODE_TRANSLATION,
              "H13E-23 CP10005 0xA0 PUA strict: n=%d gle=%lu", n, GetLastError());

        /* Valid defmb ('?' = 0x3F in 10004, 0x6F in 21027) and NUL (0x00) must still succeed under strict */
        n = MultiByteToWideChar(10004, MB_ERR_INVALID_CHARS, "\x3F\x00", 2, w, 4);
        CHECK(n == 2 && w[0] == L'?' && w[1] == 0, "H13E-23 CP10004 valid '?'+NUL strict: n=%d", n);
        n = MultiByteToWideChar(21027, MB_ERR_INVALID_CHARS, "\x6F\x00", 2, w, 4);
        CHECK(n == 2 && w[0] == L'?' && w[1] == 0, "H13E-23 CP21027 valid '?'+NUL strict: n=%d", n);
    }

    /* Short buffer in ext_cp_wcstombs must still update *used (e->sb, e->icu, e->iconv_name) */
    {
        const WCHAR s_unmap_first[2] = { 0x4E2D, L'A' };
        const WCHAR s_map_first[2] = { L'A', 0x4E2D };
        char out[2];
        BOOL used;

        /* e->sb (CP10004) */
        used = FALSE;
        SetLastError(0);
        int n = WideCharToMultiByte(10004, 0, s_unmap_first, 2, out, 1, "?", &used);
        CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == TRUE,
              "H13E-23 CP10004 short buf used=TRUE: n=%d gle=%lu used=%d", n, GetLastError(), used);

        used = TRUE;
        SetLastError(0);
        n = WideCharToMultiByte(10004, 0, s_map_first, 2, out, 1, "?", &used);
        CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == FALSE,
              "H13E-23 CP10004 short buf used=FALSE: n=%d gle=%lu used=%d", n, GetLastError(), used);

        /* e->icu (CP10006 Mac Greek) */
        used = FALSE;
        SetLastError(0);
        n = WideCharToMultiByte(10006, 0, s_unmap_first, 2, out, 1, "?", &used);
        CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == TRUE,
              "H13E-23 CP10006 short buf used=TRUE: n=%d gle=%lu used=%d", n, GetLastError(), used);

        /* e->iconv_name (CP20106 IA5 German) */
        used = FALSE;
        SetLastError(0);
        n = WideCharToMultiByte(20106, 0, s_unmap_first, 2, out, 1, "?", &used);
        CHECK(n == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER && used == TRUE,
              "H13E-23 CP20106 short buf used=TRUE: n=%d gle=%lu used=%d", n, GetLastError(), used);
    }
}

/* =========================================================================
 * H13E-18: NLS getters & GetStringTypeW correctness
 * ========================================================================= */
static void test_h13e18_nls_hot(void)
{
    LCID user_lcid = GetUserDefaultLCID();
    LCID sys_lcid = GetSystemDefaultLCID();
    LANGID user_lang = GetUserDefaultLangID();
    LANGID sys_lang = GetSystemDefaultLangID();
    LCID orig_tl = GetThreadLocale();
    CHECK(user_lcid != 0 && sys_lcid == user_lcid, "H13E-18 LCIDs: user=%#lx sys=%#lx", user_lcid, sys_lcid);
    CHECK(user_lang == (LANGID)user_lcid && sys_lang == (LANGID)sys_lcid, "H13E-18 LangIDs");

    /* SetThreadLocale round-trip & invalid 0x7F rejection */
    SetLastError(0);
    CHECK(!SetThreadLocale(0x7F) && GetLastError() == ERROR_INVALID_PARAMETER, "H13E-18 SetThreadLocale(0x7F)");
    CHECK(SetThreadLocale(0x0407) && GetThreadLocale() == 0x0407, "H13E-18 SetThreadLocale(0x0407)");
    /* Exercise CP_THREAD_ACP (tt_thread_acp) with non-default thread locale */
    {
        char mb[8] = { 0 };
        int n = WideCharToMultiByte(CP_THREAD_ACP, 0, L"\u00E4", 1, mb, sizeof mb, NULL, NULL);
        CHECK(n == 1 && (unsigned char)mb[0] == 0xE4, "H13E-18 CP_THREAD_ACP de-DE: n=%d b=0x%02X", n, (unsigned char)mb[0]);
    }
    CHECK(SetThreadLocale(orig_tl) && GetThreadLocale() == orig_tl, "H13E-18 restore thread locale");

    /* GetStringTypeW ASCII fast path (n > 0 and n == -1), non-ASCII fallback, CT_CTYPE2/3, and errors */
    {
        WORD ct[8];
        memset(ct, 0, sizeof ct);
        CHECK(GetStringTypeW(CT_CTYPE1, L"A1 ", 3, ct) &&
              (ct[0] & C1_UPPER) && (ct[1] & C1_DIGIT) && (ct[2] & C1_SPACE),
              "H13E-18 GetStringTypeW ASCII n=3: %04X %04X %04X", ct[0], ct[1], ct[2]);

        memset(ct, 0, sizeof ct);
        CHECK(GetStringTypeW(CT_CTYPE1, L"a9!", -1, ct) &&
              (ct[0] & C1_LOWER) && (ct[1] & C1_DIGIT) && (ct[2] & C1_PUNCT) && (ct[3] & C1_CNTRL),
              "H13E-18 GetStringTypeW ASCII n=-1: %04X %04X %04X %04X", ct[0], ct[1], ct[2], ct[3]);

        /* Mixed ASCII + non-ASCII (hits fallback mid-string for both n > 0 and n == -1) */
        const WCHAR mix[] = { L'A', 0x00E9, L'2', 0 };
        memset(ct, 0, sizeof ct);
        CHECK(GetStringTypeW(CT_CTYPE1, mix, 3, ct) &&
              (ct[0] & C1_UPPER) && (ct[1] & C1_LOWER) && (ct[2] & C1_DIGIT),
              "H13E-18 GetStringTypeW mix n=3: %04X %04X %04X", ct[0], ct[1], ct[2]);

        memset(ct, 0, sizeof ct);
        CHECK(GetStringTypeW(CT_CTYPE1, mix, -1, ct) &&
              (ct[0] & C1_UPPER) && (ct[1] & C1_LOWER) && (ct[2] & C1_DIGIT) && (ct[3] & C1_CNTRL),
              "H13E-18 GetStringTypeW mix n=-1: %04X %04X %04X %04X", ct[0], ct[1], ct[2], ct[3]);

        /* CT_CTYPE2 & CT_CTYPE3 */
        memset(ct, 0, sizeof ct);
        CHECK(GetStringTypeW(CT_CTYPE2, L"A1", 2, ct) && ct[0] == C2_LEFTTORIGHT && ct[1] == C2_EUROPENUMBER,
              "H13E-18 GetStringTypeW CT_CTYPE2: %04X %04X", ct[0], ct[1]);
        memset(ct, 0, sizeof ct);
        CHECK(GetStringTypeW(CT_CTYPE3, L"A", 1, ct) && (ct[0] & C3_ALPHA),
              "H13E-18 GetStringTypeW CT_CTYPE3: %04X", ct[0]);

        /* Error paths */
        SetLastError(0);
        CHECK(!GetStringTypeW(99, L"A", 1, ct) && GetLastError() == ERROR_INVALID_FLAGS,
              "H13E-18 GetStringTypeW invalid flags");
        SetLastError(0);
        CHECK(!GetStringTypeW(CT_CTYPE1, NULL, 1, ct) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H13E-18 GetStringTypeW NULL src");
        SetLastError(0);
        CHECK(!GetStringTypeW(CT_CTYPE1, (const WCHAR *)ct, 1, ct) && GetLastError() == ERROR_INVALID_PARAMETER,
              "H13E-18 GetStringTypeW src==dst");
    }
}

/* =========================================================================
 * H13E-25: NLS locale enum + msvcrtd debug heap table (grow/erase/rehash/dump)
 * ========================================================================= */
static int g_loc_count = 0;
static BOOL CALLBACK enum_loc_cb(LPWSTR name)
{
    (void)name;
    g_loc_count++;
    return g_loc_count < 20;
}

typedef struct {
    void *pBlockHeader;
    size_t lCounts[5];
    size_t lSizes[5];
    size_t lHighWaterCount;
    size_t lTotalCount;
} crt_mem_state_t;

static int g_client_seen = 0;
static void __cdecl client_cb(void *ptr, void *ctx)
{
    (void)ptr;
    int *cnt = (int *)ctx;
    (*cnt)++;
}

static void test_h13e25_nls_and_crt_dbg(void)
{
    /* NLS EnumSystemLocalesW exercises available() and listed_locales() */
    g_loc_count = 0;
    CHECK(EnumSystemLocalesW(enum_loc_cb, LCID_INSTALLED) && g_loc_count == 20,
          "H13E-25 EnumSystemLocalesW: count=%d", g_loc_count);

    /* msvcrtd debug heap map: alloc/realloc/expand/client-enum/checkpoint/free/rehash */
    HMODULE dbg = LoadLibraryA("msvcrtd.dll");
    CHECK(dbg != NULL, "H13E-25 LoadLibrary(msvcrtd.dll)");
    if (!dbg) return;

    typedef void *(__cdecl *malloc_dbg_t)(size_t, int, const char *, int);
    typedef void *(__cdecl *realloc_dbg_t)(void *, size_t, int, const char *, int);
    typedef void (__cdecl *free_dbg_t)(void *, int);
    typedef size_t (__cdecl *msize_dbg_t)(void *, int);
    typedef int (__cdecl *is_mem_t)(const void *, unsigned int, LONG *, char **, int *);
    typedef void (__cdecl *do_clients_t)(void (__cdecl *)(void *, void *), void *);
    typedef void (__cdecl *checkpoint_t)(crt_mem_state_t *);
    typedef int (__cdecl *memdiff_t)(crt_mem_state_t *, const crt_mem_state_t *, const crt_mem_state_t *);
    typedef int (__cdecl *rep_bt_t)(const void *);

    malloc_dbg_t p_malloc_dbg = (malloc_dbg_t)GetProcAddress(dbg, "_malloc_dbg");
    realloc_dbg_t p_realloc_dbg = (realloc_dbg_t)GetProcAddress(dbg, "_realloc_dbg");
    free_dbg_t p_free_dbg = (free_dbg_t)GetProcAddress(dbg, "_free_dbg");
    msize_dbg_t p_msize_dbg = (msize_dbg_t)GetProcAddress(dbg, "_msize_dbg");
    is_mem_t p_is_mem = (is_mem_t)GetProcAddress(dbg, "_CrtIsMemoryBlock");
    do_clients_t p_do_clients = (do_clients_t)GetProcAddress(dbg, "_CrtDoForAllClientObjects");
    checkpoint_t p_ckpt = (checkpoint_t)GetProcAddress(dbg, "_CrtMemCheckpoint");
    memdiff_t p_diff = (memdiff_t)GetProcAddress(dbg, "_CrtMemDifference");
    rep_bt_t p_rep_bt = (rep_bt_t)GetProcAddress(dbg, "_CrtReportBlockType");

    CHECK(p_malloc_dbg && p_realloc_dbg && p_free_dbg && p_msize_dbg &&
          p_is_mem && p_do_clients && p_ckpt && p_diff && p_rep_bt,
          "H13E-25 msvcrtd exports");
    if (!p_malloc_dbg || !p_free_dbg) return;

    crt_mem_state_t s0, s1, sd;
    p_ckpt(&s0);

    /* Allocate 120 blocks (> initial table capacity to force grow + rehash), including client blocks */
    enum { NBLKS = 120 };
    void *ptrs[NBLKS];
    for (int i = 0; i < NBLKS; i++) {
        int bt = (i % 10 == 0) ? 4 /* _CLIENT_BLOCK */ : 1 /* _NORMAL_BLOCK */;
        ptrs[i] = p_malloc_dbg((size_t)(16 + i), bt, "test_h13e25.c", 100 + i);
        CHECK(ptrs[i] != NULL, "H13E-25 _malloc_dbg %d", i);
    }

    /* Verify metadata lookup, msize, report block type, and realloc */
    LONG req = 0;
    char *fn = NULL;
    int ln = 0;
    CHECK(p_is_mem(ptrs[5], 21, &req, &fn, &ln) == 1 && req > 0 && ln == 105 && fn && strcmp(fn, "test_h13e25.c") == 0,
          "H13E-25 _CrtIsMemoryBlock: req=%ld ln=%d", req, ln);
    CHECK(p_msize_dbg(ptrs[5], 1) == 21, "H13E-25 _msize_dbg");
    CHECK(p_rep_bt(ptrs[0]) == 4 && p_rep_bt(ptrs[1]) == 1, "H13E-25 _CrtReportBlockType");

    ptrs[7] = p_realloc_dbg(ptrs[7], 256, 1, "test_h13e25.c", 777);
    CHECK(ptrs[7] != NULL && p_msize_dbg(ptrs[7], 1) == 256, "H13E-25 _realloc_dbg");

    /* Client object enumeration */
    g_client_seen = 0;
    p_do_clients(client_cb, &g_client_seen);
    CHECK(g_client_seen == 12, "H13E-25 _CrtDoForAllClientObjects: seen=%d want 12", g_client_seen);

    /* Checkpoint diff */
    p_ckpt(&s1);
    CHECK(p_diff(&sd, &s0, &s1) == 1 && sd.lCounts[1] == 108 && sd.lCounts[4] == 12,
          "H13E-25 _CrtMemDifference: norm=%zu client=%zu", sd.lCounts[1], sd.lCounts[4]);

    /* Free half, allocate another 80 to exercise tombstone reuse/rehash, then free all */
    for (int i = 0; i < NBLKS; i += 2) { p_free_dbg(ptrs[i], (i % 10 == 0) ? 4 : 1); ptrs[i] = NULL; }
    for (int i = 0; i < NBLKS; i += 2) {
        ptrs[i] = p_malloc_dbg(32, 1, "test_h13e25.c", 200 + i);
        CHECK(ptrs[i] != NULL, "H13E-25 re-alloc %d", i);
    }
    for (int i = 0; i < NBLKS; i++) p_free_dbg(ptrs[i], 1);

    p_ckpt(&s1);
    CHECK(p_diff(&sd, &s0, &s1) == 0, "H13E-25 after free all: diff != 0 (norm=%zu client=%zu)",
          sd.lCounts[1], sd.lCounts[4]);
}

int main(void)
{
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    if (si.dwPageSize >= 4096) g_page_sz = si.dwPageSize;

    test_h13e2_dbcs_defchar();
    test_mbcs_dll("msvcrt.dll");
    test_mbcs_dll("ucrtbase.dll");
    test_h13e16_oem_conv();
    test_h13e23_ext_sb();
    test_h13e18_nls_hot();
    test_h13e25_nls_and_crt_dbg();

    if (g_fails != 0) {
        printf("TEST_H13_W6B2_CP_MBCS_1440 FAILED (%ld failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H13_W6B2_CP_MBCS_1440 OK\n");
    return 0;
}
