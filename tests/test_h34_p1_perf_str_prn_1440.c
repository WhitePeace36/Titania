/*
 * Regression test for Bug Hunt 34 P1:
 *   H34-PERF-03 (src/msvcrt_str.cpp): ASCII/Latin-1 SSE2 + inline UTF-8 fast paths & 0-XMM wrappers
 *     for mbstowcs/wcstombs/mbsrtowcs/wcsrtombs (+ _s, _l, mbrtowc, mbrlen, mbtowc, wctomb, btowc, wctob).
 *   H34-PERF-05 (src/msvcrt_printf.cpp): Direct-into-caller-buffer formatting & 0-XMM wrappers
 *     for snprintf/vsnprintf/sprintf/vsprintf/swprintf/_snwprintf/_vscprintf/__stdio_common_vs*printf.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <errno.h>
#include <locale.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        if (++fails <= 40) { \
            printf("FAIL line %d: ", __LINE__); \
            printf(__VA_ARGS__); \
            printf("\n"); \
        } \
    } \
} while (0)

typedef int *(__cdecl *errno_fn)(void);
typedef char *(__cdecl *setlocale_fn)(int, const char *);
typedef void *(__cdecl *create_locale_fn)(int, const char *);
typedef void (__cdecl *free_locale_fn)(void *);
typedef size_t (__cdecl *mbstowcs_fn)(WCHAR *, const char *, size_t);
typedef size_t (__cdecl *mbstowcs_l_fn)(WCHAR *, const char *, size_t, void *);
typedef size_t (__cdecl *wcstombs_fn)(char *, const WCHAR *, size_t);
typedef size_t (__cdecl *wcstombs_l_fn)(char *, const WCHAR *, size_t, void *);
typedef size_t (__cdecl *mbsrtowcs_fn)(WCHAR *, const char **, size_t, void *);
typedef size_t (__cdecl *wcsrtombs_fn)(char *, const WCHAR **, size_t, void *);
typedef int (__cdecl *mbsrtowcs_s_fn)(size_t *, WCHAR *, size_t, const char **, size_t, void *);
typedef int (__cdecl *wcsrtombs_s_fn)(size_t *, char *, size_t, const WCHAR **, size_t, void *);
typedef size_t (__cdecl *mbrtowc_fn)(WCHAR *, const char *, size_t, void *);
typedef size_t (__cdecl *mbrlen_fn)(const char *, size_t, void *);
typedef int (__cdecl *mbtowc_fn)(WCHAR *, const char *, size_t);
typedef int (__cdecl *wctomb_fn)(char *, WCHAR);
typedef WCHAR (__cdecl *btowc_fn)(int);
typedef int (__cdecl *wctob_fn)(WCHAR);

typedef int (__cdecl *snprintf_fn)(char *, size_t, const char *, ...);
typedef int (__cdecl *vsnprintf_fn)(char *, size_t, const char *, va_list);
typedef int (__cdecl *sprintf_fn)(char *, const char *, ...);
typedef int (__cdecl *snwprintf_fn)(WCHAR *, size_t, const WCHAR *, ...);
typedef int (__cdecl *swprintf_fn)(WCHAR *, const WCHAR *, ...);
typedef int (__cdecl *vscprintf_fn)(const char *, va_list);
typedef int (__cdecl *vscwprintf_fn)(const WCHAR *, va_list);
typedef int (__cdecl *snprintf_s_fn)(char *, size_t, size_t, const char *, ...);
typedef int (__cdecl *sprintf_s_fn)(char *, size_t, const char *, ...);
typedef int (__cdecl *common_vsprintf_fn)(uint64_t, char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *common_vswprintf_fn)(uint64_t, WCHAR *, size_t, const WCHAR *, void *, va_list);
typedef int (__cdecl *snprintf_l_fn)(char *, size_t, const char *, void *, ...);

static common_vsprintf_fn u_vsprintf;
static common_vswprintf_fn u_vswprintf;
static vsnprintf_fn m_vsnprintf;
static vscprintf_fn m_vscprintf;
static vscwprintf_fn m_vscwprintf;

static void *av_jb[5];
static volatile int av_armed, av_hit;
static LONG CALLBACK av_veh(EXCEPTION_POINTERS *p)
{
    if (!av_armed || p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION)
        return EXCEPTION_CONTINUE_SEARCH;
    av_armed = 0;
    av_hit = 1;
#ifdef _WIN64
    p->ContextRecord->Rip = (DWORD64)av_jb[1];
    p->ContextRecord->Rsp = (DWORD64)av_jb[2];
    p->ContextRecord->Rbp = (DWORD64)av_jb[0];
#else
    p->ContextRecord->Eip = (DWORD)av_jb[1];
    p->ContextRecord->Esp = (DWORD)av_jb[2];
    p->ContextRecord->Ebp = (DWORD)av_jb[0];
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}

static int call_u_vsprintf(uint64_t opt, char *b, size_t n, void *loc, const char *f, ...)
{
    va_list a;
    va_start(a, f);
    int r = u_vsprintf(opt, b, n, f, loc, a);
    va_end(a);
    return r;
}

static int call_u_vswprintf(uint64_t opt, WCHAR *b, size_t n, void *loc, const WCHAR *f, ...)
{
    va_list a;
    va_start(a, f);
    int r = u_vswprintf(opt, b, n, f, loc, a);
    va_end(a);
    return r;
}

static int call_m_vsnprintf(char *b, size_t n, const char *f, ...)
{
    va_list a;
    va_start(a, f);
    int r = m_vsnprintf(b, n, f, a);
    va_end(a);
    return r;
}

static int call_m_vscprintf(const char *f, ...)
{
    va_list a;
    va_start(a, f);
    int r = m_vscprintf(f, a);
    va_end(a);
    return r;
}

static int call_m_vscwprintf(const WCHAR *f, ...)
{
    va_list a;
    va_start(a, f);
    int r = m_vscwprintf(f, a);
    va_end(a);
    return r;
}

static void test_mb_wc(HMODULE ucrt, HMODULE msvcrt)
{
    errno_fn u_errno = (errno_fn)GetProcAddress(ucrt, "_errno");
    setlocale_fn u_setlocale = (setlocale_fn)GetProcAddress(ucrt, "setlocale");
    create_locale_fn u_create_locale = (create_locale_fn)GetProcAddress(ucrt, "_create_locale");
    free_locale_fn u_free_locale = (free_locale_fn)GetProcAddress(ucrt, "_free_locale");
    mbstowcs_fn u_mbstowcs = (mbstowcs_fn)GetProcAddress(ucrt, "mbstowcs");
    mbstowcs_l_fn u_mbstowcs_l = (mbstowcs_l_fn)GetProcAddress(ucrt, "_mbstowcs_l");
    wcstombs_fn u_wcstombs = (wcstombs_fn)GetProcAddress(ucrt, "wcstombs");
    wcstombs_l_fn u_wcstombs_l = (wcstombs_l_fn)GetProcAddress(ucrt, "_wcstombs_l");
    mbsrtowcs_fn u_mbsrtowcs = (mbsrtowcs_fn)GetProcAddress(ucrt, "mbsrtowcs");
    wcsrtombs_fn u_wcsrtombs = (wcsrtombs_fn)GetProcAddress(ucrt, "wcsrtombs");
    mbsrtowcs_s_fn u_mbsrtowcs_s = (mbsrtowcs_s_fn)GetProcAddress(ucrt, "mbsrtowcs_s");
    wcsrtombs_s_fn u_wcsrtombs_s = (wcsrtombs_s_fn)GetProcAddress(ucrt, "wcsrtombs_s");
    mbrtowc_fn u_mbrtowc = (mbrtowc_fn)GetProcAddress(ucrt, "mbrtowc");
    mbrlen_fn u_mbrlen = (mbrlen_fn)GetProcAddress(ucrt, "mbrlen");
    mbtowc_fn u_mbtowc = (mbtowc_fn)GetProcAddress(ucrt, "mbtowc");
    wctomb_fn u_wctomb = (wctomb_fn)GetProcAddress(ucrt, "wctomb");
    btowc_fn u_btowc = (btowc_fn)GetProcAddress(ucrt, "btowc");
    wctob_fn u_wctob = (wctob_fn)GetProcAddress(ucrt, "wctob");

    setlocale_fn m_setlocale = (setlocale_fn)GetProcAddress(msvcrt, "setlocale");
    mbstowcs_fn m_mbstowcs = (mbstowcs_fn)GetProcAddress(msvcrt, "mbstowcs");
    wcstombs_fn m_wcstombs = (wcstombs_fn)GetProcAddress(msvcrt, "wcstombs");
    errno_fn m_errno = (errno_fn)GetProcAddress(msvcrt, "_errno");

    CHECK(u_setlocale && u_mbstowcs && u_wcstombs && u_mbsrtowcs && u_wcsrtombs, "ucrt exports");
    CHECK(u_mbsrtowcs_s && u_wcsrtombs_s && m_mbstowcs && m_wcstombs, "extra mb/wc exports");
    if (!u_setlocale || !u_mbstowcs || !u_wcstombs || !u_mbsrtowcs || !u_wcsrtombs) return;

    /* 1. UTF-8 locale: pure ASCII lengths across SSE2 boundaries (0..520) */
    CHECK(u_setlocale(LC_CTYPE, ".UTF-8") != NULL, "setlocale .UTF-8");
    const size_t lens[] = { 0, 1, 2, 7, 8, 9, 15, 16, 17, 31, 32, 33, 64, 127, 513 };
    static char src_a[600];
    static WCHAR dst_w[600];
    static char dst_a[600];
    for (size_t li = 0; li < sizeof(lens) / sizeof(lens[0]); li++) {
        size_t L = lens[li];
        for (size_t i = 0; i < L; i++) src_a[i] = (char)('A' + (i % 26));
        src_a[L] = 0;
        CHECK(u_mbstowcs(NULL, src_a, 0) == L, "u8 ascii mbstowcs(NULL) len=%u", (unsigned)L);
        memset(dst_w, 0xCC, sizeof dst_w);
        size_t r = u_mbstowcs(dst_w, src_a, L + 1);
        CHECK(r == L && dst_w[L] == 0, "u8 ascii mbstowcs len=%u r=%u", (unsigned)L, (unsigned)r);
        for (size_t i = 0; i < L; i++)
            CHECK(dst_w[i] == (WCHAR)(unsigned char)src_a[i], "u8 widen mismatch L=%u i=%u", (unsigned)L, (unsigned)i);

        CHECK(u_wcstombs(NULL, dst_w, 0) == L, "u8 ascii wcstombs(NULL) len=%u", (unsigned)L);
        memset(dst_a, 0x55, sizeof dst_a);
        r = u_wcstombs(dst_a, dst_w, L + 1);
        CHECK(r == L && dst_a[L] == 0 && memcmp(dst_a, src_a, L) == 0, "u8 ascii wcstombs len=%u r=%u", (unsigned)L, (unsigned)r);

        /* exact-fit without room for NUL */
        if (L > 0) {
            dst_w[L] = 0xBEEF;
            r = u_mbstowcs(dst_w, src_a, L);
            CHECK(r == L && dst_w[L] == 0xBEEF, "u8 mbstowcs exact-fit len=%u", (unsigned)L);
            dst_a[L] = 0x5A;
            r = u_wcstombs(dst_a, dst_w, L);
            CHECK(r == L && dst_a[L] == 0x5A, "u8 wcstombs exact-fit len=%u", (unsigned)L);
        }

        /* mbsrtowcs / wcsrtombs full + partial */
        const char *sp = src_a;
        uint32_t st = 0;
        memset(dst_w, 0xCC, (L + 2) * sizeof(WCHAR));
        r = u_mbsrtowcs(dst_w, &sp, L + 1, &st);
        CHECK(r == L && sp == NULL && dst_w[L] == 0, "u8 mbsrtowcs full L=%u", (unsigned)L);
        const WCHAR *wp = dst_w;
        st = 0;
        memset(dst_a, 0x55, L + 2);
        r = u_wcsrtombs(dst_a, &wp, L + 1, &st);
        CHECK(r == L && wp == NULL && dst_a[L] == 0 && memcmp(dst_a, src_a, L) == 0, "u8 wcsrtombs full L=%u", (unsigned)L);
    }

    /* 2. UTF-8 multi-byte (2B U+00E9, 3B U+65E5, 4B U+1F600 surrogate pair) + ASCII runs */
    const char *u8_mix = "0123456789\xC3\xA9" "abcdefgh\xE6\x97\xA5" "ABCDEFGH\xF0\x9F\x98\x80" "tail!";
    const WCHAR w_exp[] = {
        '0','1','2','3','4','5','6','7','8','9', 0x00E9,
        'a','b','c','d','e','f','g','h', 0x65E5,
        'A','B','C','D','E','F','G','H', 0xD83D, 0xDE00,
        't','a','i','l','!', 0
    };
    size_t w_exp_len = sizeof(w_exp) / sizeof(w_exp[0]) - 1;
    size_t u8_exp_len = strlen(u8_mix);

    CHECK(u_mbstowcs(NULL, u8_mix, 0) == w_exp_len, "u8 mix mbstowcs(NULL)");
    memset(dst_w, 0xCC, sizeof dst_w);
    CHECK(u_mbstowcs(dst_w, u8_mix, 128) == w_exp_len && memcmp(dst_w, w_exp, (w_exp_len + 1) * sizeof(WCHAR)) == 0, "u8 mix mbstowcs");

    CHECK(u_wcstombs(NULL, w_exp, 0) == u8_exp_len, "u8 mix wcstombs(NULL)");
    memset(dst_a, 0x55, sizeof dst_a);
    CHECK(u_wcstombs(dst_a, w_exp, 128) == u8_exp_len && memcmp(dst_a, u8_mix, u8_exp_len + 1) == 0, "u8 mix wcstombs");

    /* Truncation right before a 4-byte emoji (needs 2 WCHARs) */
    const char *sp = "\xF0\x9F\x98\x80" "x";
    WCHAR w1[4] = { 0xAAAA, 0xBBBB, 0, 0 };
    uint32_t st = 0;
    CHECK(u_mbsrtowcs(w1, &sp, 1, &st) == 0 && sp[0] == (char)0xF0 && w1[0] == 0xAAAA, "u8 mbsrtowcs surrogate-split");
    CHECK(u_mbsrtowcs(w1, &sp, 2, &st) == 2 && w1[0] == 0xD83D && w1[1] == 0xDE00 && sp[0] == 'x', "u8 mbsrtowcs surrogate-fit");

    /* Truncation right before a 3-byte UTF-8 char */
    const WCHAR w_jp[] = { 'a', 0x65E5, 'b', 0 };
    const WCHAR *wp = w_jp;
    char mb3[8] = { 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0 };
    CHECK(u_wcsrtombs(mb3, &wp, 3, &st) == 1 && mb3[0] == 'a' && wp == w_jp + 1, "u8 wcsrtombs 3B-split");
    CHECK(u_wcsrtombs(mb3, &wp, 3, &st) == 3 && (unsigned char)mb3[0] == 0xE6 && wp == w_jp + 2, "u8 wcsrtombs 3B-fit");

    /* Invalid UTF-8 sequences -> EILSEQ (42) */
    const char *bad_u8[] = {
        "abcdefgh\xFF" "z",        /* invalid lead byte after 8-byte ASCII run */
        "12345678\x80" "z",        /* stray continuation */
        "\xC0\xAF",                /* overlong '/' */
        "\xED\xA0\x80",            /* UTF-8 encoded surrogate */
        "abcdef\xE6\x97"           /* truncated 3-byte before NUL */
    };
    for (size_t i = 0; i < sizeof(bad_u8) / sizeof(bad_u8[0]); i++) {
        *u_errno() = 0;
        CHECK(u_mbstowcs(dst_w, bad_u8[i], 32) == (size_t)-1 && *u_errno() == 42, "u8 bad mbstowcs[%u] errno=%d", (unsigned)i, *u_errno());
        *u_errno() = 0;
        CHECK(u_mbstowcs(NULL, bad_u8[i], 0) == (size_t)-1 && *u_errno() == 42, "u8 bad mbstowcs(NULL)[%u]", (unsigned)i);
        *u_errno() = 0;
        sp = bad_u8[i];
        st = 0;
        CHECK(u_mbsrtowcs(dst_w, &sp, 32, &st) == (size_t)-1 && *u_errno() == 42 && sp != bad_u8[i] + strlen(bad_u8[i]), "u8 bad mbsrtowcs[%u]", (unsigned)i);
    }

    /* Lone surrogates in wcstombs/wcsrtombs -> EILSEQ (42) */
    const WCHAR bad_surr1[] = { '0','1','2','3','4','5','6','7', 0xD800, 'a', 0 };
    const WCHAR bad_surr2[] = { 'a', 0xDC00, 0 };
    *u_errno() = 0;
    CHECK(u_wcstombs(dst_a, bad_surr1, 32) == (size_t)-1 && *u_errno() == 42, "u8 lone high surr wcstombs");
    *u_errno() = 0;
    wp = bad_surr2;
    CHECK(u_wcsrtombs(dst_a, &wp, 32, &st) == (size_t)-1 && *u_errno() == 42 && wp == bad_surr2 + 1, "u8 lone low surr wcsrtombs");

    /* _s variants with _TRUNCATE and NULL dst count */
    size_t conv = 0;
    sp = "0123456789ABCDEF";
    st = 0;
    CHECK(u_mbsrtowcs_s(&conv, NULL, 0, &sp, 0, &st) == 0 && conv == 17, "u8 mbsrtowcs_s NULL");
    CHECK(u_mbsrtowcs_s(&conv, dst_w, 5, &sp, (size_t)-1 /* _TRUNCATE */, &st) == 80 && conv == 5 && dst_w[4] == 0 && sp == "0123456789ABCDEF" + 4, "u8 mbsrtowcs_s TRUNC");
    wp = w_exp;
    CHECK(u_wcsrtombs_s(&conv, NULL, 0, &wp, 0, &st) == 0 && conv == u8_exp_len + 1, "u8 wcsrtombs_s NULL");
    CHECK(u_wcsrtombs_s(&conv, dst_a, 6, &wp, (size_t)-1, &st) == 80 && conv == 6 && dst_a[5] == 0, "u8 wcsrtombs_s TRUNC");

    /* Single-char helpers in UTF-8 */
    WCHAR wc = 0;
    st = 0;
    CHECK(u_mbrtowc(&wc, "A", 1, &st) == 1 && wc == 'A', "u8 mbrtowc ASCII");
    CHECK(u_mbrlen("\xC3\xA9", 2, &st) == 2, "u8 mbrlen 2B");
    CHECK(u_mbtowc(&wc, "\xE6\x97\xA5", 3) == 3 && wc == 0x65E5, "u8 mbtowc 3B");
    char cb[4];
    CHECK(u_wctomb(cb, 0x65E5) == 3 && (unsigned char)cb[0] == 0xE6 && (unsigned char)cb[1] == 0x97 && (unsigned char)cb[2] == 0xA5, "u8 wctomb 3B");
    CHECK(u_btowc('Z') == 'Z' && u_btowc(0xC3) == 0xFFFF, "u8 btowc");
    CHECK(u_wctob('Z') == 'Z' && u_wctob(0x00E9) == -1, "u8 wctob");

    /* 3. Page-boundary guard-page test (must never touch guard page past NUL!) */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD pgsz = si.dwPageSize;
    char *pages = (char *)VirtualAlloc(NULL, (size_t)pgsz * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard test");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + pgsz, pgsz, PAGE_NOACCESS, &oldp), "VirtualProtect guard page");
        for (size_t back = 1; back <= 24; back++) {
            char *p = pages + pgsz - back;
            for (size_t i = 0; i + 1 < back; i++) p[i] = (char)('a' + (i % 26));
            p[back - 1] = 0;
            size_t r = u_mbstowcs(dst_w, p, 32);
            CHECK(r == back - 1 && dst_w[back - 1] == 0, "guard narrow mbstowcs back=%u", (unsigned)back);
            r = u_mbstowcs(NULL, p, 0);
            CHECK(r == back - 1, "guard narrow mbstowcs(NULL) back=%u", (unsigned)back);
            const char *sp2 = p;
            st = 0;
            r = u_mbsrtowcs(dst_w, &sp2, 32, &st);
            CHECK(r == back - 1 && sp2 == NULL, "guard narrow mbsrtowcs back=%u", (unsigned)back);
        }
        for (size_t back = 1; back <= 18; back++) {
            WCHAR *wp2 = (WCHAR *)(pages + pgsz - back * sizeof(WCHAR));
            for (size_t i = 0; i + 1 < back; i++) wp2[i] = (WCHAR)('A' + (i % 26));
            wp2[back - 1] = 0;
            size_t r = u_wcstombs(dst_a, wp2, 32);
            CHECK(r == back - 1 && dst_a[back - 1] == 0, "guard wide wcstombs back=%u", (unsigned)back);
            r = u_wcstombs(NULL, wp2, 0);
            CHECK(r == back - 1, "guard wide wcstombs(NULL) back=%u", (unsigned)back);
            const WCHAR *wp3 = wp2;
            st = 0;
            r = u_wcsrtombs(dst_a, &wp3, 32, &st);
            CHECK(r == back - 1 && wp3 == NULL, "guard wide wcsrtombs back=%u", (unsigned)back);
        }
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    /* 4. "C" locale: bytes 0x80..0xFF round-trip, WCHAR > 0xFF EILSEQ (UCRT NULL validates, msvcrt NULL counts) */
    CHECK(u_setlocale(LC_CTYPE, "C") != NULL, "ucrt setlocale C");
    CHECK(m_setlocale(LC_CTYPE, "C") != NULL, "msvcrt setlocale C");
    char c_hi[20];
    for (int i = 0; i < 16; i++) c_hi[i] = (char)(0x80 + i);
    c_hi[16] = 0;
    CHECK(u_mbstowcs(dst_w, c_hi, 32) == 16 && dst_w[0] == 0x80 && dst_w[15] == 0x8F && dst_w[16] == 0, "C locale widen 0x80..0x8F");
    CHECK(u_wcstombs(dst_a, dst_w, 32) == 16 && memcmp(dst_a, c_hi, 17) == 0, "C locale narrow 0x80..0x8F");
    const WCHAR w_hi[] = { '0','1','2','3','4','5','6','7', 0x0100, 0 };
    *u_errno() = 0;
    CHECK(u_wcstombs(NULL, w_hi, 0) == (size_t)-1 && *u_errno() == 42, "UCRT C locale wcstombs(NULL, >0xFF) EILSEQ");
    CHECK(m_wcstombs(NULL, w_hi, 0) == 9, "msvcrt C locale wcstombs(NULL, >0xFF) == wcslen");
    *m_errno() = 0;
    CHECK(m_wcstombs(dst_a, w_hi, 32) == (size_t)-1 && *m_errno() == 42, "msvcrt C locale wcstombs(dst, >0xFF) EILSEQ");

    /* C-locale mbsrtowcs AV-before-EILSEQ parity (Push 302 regression): invalid *src with nonzero mbstate_t must AV */
    mbsrtowcs_fn u_o_mbsrtowcs = (mbsrtowcs_fn)GetProcAddress(ucrt, "_o_mbsrtowcs");
    mbsrtowcs_fn m_mbsrtowcs = (mbsrtowcs_fn)GetProcAddress(msvcrt, "mbsrtowcs");
    PVOID vh = AddVectoredExceptionHandler(1, av_veh);
    if (vh) {
        mbsrtowcs_fn fns[3] = { u_mbsrtowcs, u_o_mbsrtowcs, m_mbsrtowcs };
        for (int fi = 0; fi < 3; fi++) {
            if (!fns[fi]) continue;
            const char *bad_p = (const char *)(uintptr_t)0x61;
            uint32_t bad_st = 0x5A5A5A5Au;
            av_hit = 0;
            av_armed = 1;
            if (!__builtin_setjmp(av_jb)) (void)fns[fi](dst_w, &bad_p, 3, &bad_st);
            av_armed = 0;
            CHECK(av_hit == 1 && bad_st == 0x5A5A5A5Au, "C locale mbsrtowcs[%d] bad *src + nonzero st must AV (hit=%d st=%x)", fi, av_hit, bad_st);
        }
        /* n == 0 must not dereference *src or st */
        const char *bad_p = (const char *)(uintptr_t)0x61;
        av_hit = 0;
        av_armed = 1;
        size_t zret = (size_t)-1;
        if (!__builtin_setjmp(av_jb)) zret = u_mbsrtowcs(dst_w, &bad_p, 0, (void *)(uintptr_t)0x1234);
        av_armed = 0;
        CHECK(av_hit == 0 && zret == 0, "C locale mbsrtowcs n==0 no AV (hit=%d r=%u)", av_hit, (unsigned)zret);
        RemoveVectoredExceptionHandler(vh);
    }
    /* valid *src with nonzero mbstate_t in C locale still fails with EILSEQ and clears state */
    {
        const char *vp = "abc";
        uint32_t bad_st = 0x5A5A5A5Au;
        *u_errno() = 0;
        CHECK(u_mbsrtowcs(dst_w, &vp, 3, &bad_st) == (size_t)-1 && *u_errno() == 42 && bad_st == 0 && vp[0] == 'a', "C locale mbsrtowcs valid *src + nonzero st EILSEQ");
    }

    /* 5. CP1252 locale via _create_locale + _mbstowcs_l / _wcstombs_l */
    void *loc1252 = u_create_locale ? u_create_locale(LC_CTYPE, ".1252") : NULL;
    if (loc1252) {
        const char *cp_in = "HelloWorld!\x80\xE9";
        CHECK(u_mbstowcs_l(dst_w, cp_in, 32, loc1252) == 13 && dst_w[11] == 0x20AC && dst_w[12] == 0x00E9, "CP1252 _mbstowcs_l");
        CHECK(u_wcstombs_l(dst_a, dst_w, 32, loc1252) == 13 && memcmp(dst_a, cp_in, 14) == 0, "CP1252 _wcstombs_l");
        u_free_locale(loc1252);
    }
}

static void test_printf(HMODULE ucrt, HMODULE msvcrt)
{
    u_vsprintf = (common_vsprintf_fn)GetProcAddress(ucrt, "__stdio_common_vsprintf");
    u_vswprintf = (common_vswprintf_fn)GetProcAddress(ucrt, "__stdio_common_vswprintf");
    snprintf_fn m_snprintf = (snprintf_fn)GetProcAddress(msvcrt, "snprintf");
    snprintf_fn m__snprintf = (snprintf_fn)GetProcAddress(msvcrt, "_snprintf");
    m_vsnprintf = (vsnprintf_fn)GetProcAddress(msvcrt, "vsnprintf");
    sprintf_fn m_sprintf = (sprintf_fn)GetProcAddress(msvcrt, "sprintf");
    snwprintf_fn m__snwprintf = (snwprintf_fn)GetProcAddress(msvcrt, "_snwprintf");
    swprintf_fn m_swprintf = (swprintf_fn)GetProcAddress(msvcrt, "swprintf");
    m_vscprintf = (vscprintf_fn)GetProcAddress(msvcrt, "_vscprintf");
    m_vscwprintf = (vscwprintf_fn)GetProcAddress(msvcrt, "_vscwprintf");
    snprintf_s_fn m__snprintf_s = (snprintf_s_fn)GetProcAddress(msvcrt, "_snprintf_s");
    sprintf_s_fn m_sprintf_s = (sprintf_s_fn)GetProcAddress(msvcrt, "sprintf_s");
    snprintf_l_fn m__snprintf_l = (snprintf_l_fn)GetProcAddress(msvcrt, "_snprintf_l");
    create_locale_fn u_create_locale = (create_locale_fn)GetProcAddress(ucrt, "_create_locale");
    free_locale_fn u_free_locale = (free_locale_fn)GetProcAddress(ucrt, "_free_locale");
    errno_fn m_errno = (errno_fn)GetProcAddress(msvcrt, "_errno");

    CHECK(u_vsprintf && u_vswprintf && m_snprintf && m__snprintf && m_vsnprintf && m_sprintf && m__snwprintf && m_swprintf && m_vscprintf && m_vscwprintf, "printf exports");
    if (!u_vsprintf || !u_vswprintf || !m_snprintf || !m__snprintf || !m_vsnprintf || !m_sprintf || !m__snwprintf || !m_swprintf || !m_vscprintf || !m_vscwprintf) return;

    /* 1. Short, exact-fit, truncation, NULL count */
    char buf[64];
    memset(buf, 'X', sizeof buf);
    CHECK(m_snprintf(buf, 6, "%s", "hello") == 5 && strcmp(buf, "hello") == 0, "snprintf exact+nul");
    memset(buf, 'X', sizeof buf);
    CHECK(m_snprintf(buf, 5, "%s", "hello") == 5 && strcmp(buf, "hell") == 0 && buf[5] == 'X', "snprintf trunc");
    CHECK(m_snprintf(NULL, 0, "abc %d %s", 42, "xyz") == 10, "snprintf NULL count");
    CHECK(call_m_vsnprintf(buf, 16, "%04x:%d", 0xAB, -7) == 7 && strcmp(buf, "00ab:-7") == 0, "vsnprintf");
    CHECK(call_m_vscprintf("hello %s %d", "world", 12345) == 17, "_vscprintf");
    CHECK(call_m_vscwprintf(L"hello %ls %d", L"world", 12345) == 17, "_vscwprintf");

    /* _snprintf exact-fit (no NUL, sets ERANGE) vs cut (-1, no NUL, ERANGE) */
    memset(buf, 'Q', sizeof buf);
    *m_errno() = 0;
    CHECK(m__snprintf(buf, 5, "hello") == 5 && memcmp(buf, "hello", 5) == 0 && buf[5] == 'Q' && *m_errno() == ERANGE, "_snprintf exact-fit");
    memset(buf, 'Q', sizeof buf);
    *m_errno() = 0;
    CHECK(m__snprintf(buf, 4, "hello") == -1 && memcmp(buf, "hell", 4) == 0 && buf[4] == 'Q' && *m_errno() == ERANGE, "_snprintf trunc");

    /* UCRT __stdio_common_vsprintf / vswprintf default (swprintf: -2 on trunc, terminated) & O_STANDARD_SNPRINTF (0x2) */
    WCHAR wbuf[64];
    memset(wbuf, 0x55, sizeof wbuf);
    CHECK(call_u_vswprintf(0, wbuf, 5, NULL, L"%ls", L"hello") == -2 && wbuf[4] == 0 && memcmp(wbuf, L"hell", 4 * sizeof(WCHAR)) == 0, "UCRT vswprintf trunc -2");
    CHECK(call_u_vswprintf(0, wbuf, 6, NULL, L"%ls", L"hello") == 5 && wcscmp(wbuf, L"hello") == 0, "UCRT vswprintf fit");
    CHECK(call_u_vsprintf(0x2 /* O_STANDARD_SNPRINTF */, NULL, 0, NULL, "%d+%d=%d", 10, 20, 30) == 8, "UCRT vsprintf NULL count");

    /* msvcrt two-arg swprintf & _snwprintf */
    memset(wbuf, 0x55, sizeof wbuf);
    CHECK(m_swprintf(wbuf, L"val=%d", 99) == 6 && wcscmp(wbuf, L"val=99") == 0, "msvcrt swprintf");
    memset(wbuf, 0x55, sizeof wbuf);
    CHECK(m__snwprintf(wbuf, 4, L"abcdef") == -1 && memcmp(wbuf, L"abcd", 4 * sizeof(WCHAR)) == 0 && wbuf[4] == 0x5555, "msvcrt _snwprintf trunc");

    /* 2. >512B and >4096B direct-buffer formatting (both narrow and wide, bounded and unbounded, plus NULL count) */
    static char big_src[5000];
    static char big_dst[6000];
    static WCHAR wbig_src[5000];
    static WCHAR wbig_dst[6000];
    for (int i = 0; i < 4999; i++) {
        char c = (char)('a' + (i % 26));
        big_src[i] = c;
        wbig_src[i] = (WCHAR)c;
    }
    big_src[4999] = 0;
    wbig_src[4999] = 0;

    /* >512B (700 chars) */
    big_src[700] = 0;
    wbig_src[700] = 0;
    int r = m_snprintf(big_dst, sizeof big_dst, "P:%s:%d", big_src, 700);
    CHECK(r == 706 && big_dst[0] == 'P' && big_dst[1] == ':' && memcmp(big_dst + 2, big_src, 700) == 0 && strcmp(big_dst + 702, ":700") == 0, "snprintf >512B r=%d", r);
    CHECK(call_m_vscprintf("P:%s:%d", big_src, 700) == 706, "_vscprintf >512B");
    r = m__snwprintf(wbig_dst, 6000, L"W:%ls:%d", wbig_src, 700);
    CHECK(r == 706 && wbig_dst[0] == 'W' && wbig_dst[1] == ':' && memcmp(wbig_dst + 2, wbig_src, 700 * sizeof(WCHAR)) == 0 && wcscmp(wbig_dst + 702, L":700") == 0, "_snwprintf >512W r=%d", r);

    /* >4096B (4999 chars + framing) */
    big_src[700] = (char)('a' + (700 % 26));
    wbig_src[700] = (WCHAR)big_src[700];
    r = m_snprintf(big_dst, sizeof big_dst, "[%s|%d]", big_src, 4999);
    CHECK(r == 5006 && big_dst[0] == '[' && memcmp(big_dst + 1, big_src, 4999) == 0 && strcmp(big_dst + 5000, "|4999]") == 0, "snprintf >4096B r=%d", r);
    CHECK(m_snprintf(NULL, 0, "[%s|%d]", big_src, 4999) == 5006, "snprintf(NULL) >4096B");
    r = m_sprintf(big_dst, "<%s>", big_src);
    CHECK(r == 5001 && big_dst[0] == '<' && big_dst[5000] == '>' && big_dst[5001] == 0, "sprintf >4096B r=%d", r);
    r = call_u_vswprintf(0, wbig_dst, 6000, NULL, L"[%ls|%d]", wbig_src, 4999);
    CHECK(r == 5006 && wbig_dst[0] == '[' && memcmp(wbig_dst + 1, wbig_src, 4999 * sizeof(WCHAR)) == 0 && wcscmp(wbig_dst + 5000, L"|4999]") == 0, "UCRT vswprintf >4096W r=%d", r);
    /* >4096B truncated to 600 */
    big_dst[600] = 'Z';
    r = m_snprintf(big_dst, 600, "[%s]", big_src);
    CHECK(r == 5001 && big_dst[599] == 0 && big_dst[600] == 'Z' && big_dst[0] == '[' && memcmp(big_dst + 1, big_src, 598) == 0, "snprintf >4096B trunc600 r=%d", r);

    /* 3. Float formatting (%f / %g / %e) & locale decimal point */
    CHECK(m_snprintf(buf, sizeof buf, "%.2f|%.4g|%e", 3.14159, 0.00012345, 1.5) > 0 && strcmp(buf, "3.14|0.0001234|1.500000e+000") == 0, "msvcrt float: %s", buf);
    CHECK(call_u_vsprintf(0x2, buf, sizeof buf, NULL, "%.2f|%.4g|%e", 3.14159, 0.00012345, 1.5) > 0 && strcmp(buf, "3.14|0.0001234|1.500000e+00") == 0, "ucrt float: %s", buf);
    CHECK(call_u_vswprintf(0, wbuf, 64, NULL, L"%.2f|%g", -2.5, 12.25) > 0 && wcscmp(wbuf, L"-2.50|12.25") == 0, "ucrt wfloat");

    void *loc_de = u_create_locale ? u_create_locale(LC_NUMERIC, "de-DE") : NULL;
    if (loc_de) {
        r = call_u_vsprintf(0x2, buf, sizeof buf, loc_de, "%.2f|%g", 3.25, 1.5);
        CHECK(r == 8 && strcmp(buf, "3,25|1,5") == 0, "UCRT de-DE locale float: %s", buf);
        r = call_u_vswprintf(0, wbuf, 64, loc_de, L"%.2f|%g", 3.25, 1.5);
        CHECK(r == 8 && wcscmp(wbuf, L"3,25|1,5") == 0, "UCRT de-DE locale wfloat");
        u_free_locale(loc_de);
    }
    if (m__snprintf_l) {
        create_locale_fn m_create_locale = (create_locale_fn)GetProcAddress(msvcrt, "_create_locale");
        free_locale_fn m_free_locale = (free_locale_fn)GetProcAddress(msvcrt, "_free_locale");
        void *mloc_de = m_create_locale ? m_create_locale(LC_NUMERIC, "German_Germany.1252") : NULL;
        if (mloc_de) {
            r = m__snprintf_l(buf, sizeof buf, "%.2f", mloc_de, 4.75);
            CHECK(r == 4 && strcmp(buf, "4,75") == 0, "msvcrt _snprintf_l de-DE: %s", buf);
            m_free_locale(mloc_de);
        }
    }

    /* 4. Self-overlap safety (including wide n = SIZE_MAX/2 + 1 wrap test) & _s variants */
    strcpy(buf, "hello");
    CHECK(m_snprintf(buf, sizeof buf, "%s_world", buf) == 11 && strcmp(buf, "hello_world") == 0, "snprintf self-append: %s", buf);
    strcpy(buf, "fmt=%d");
    CHECK(m_snprintf(buf, sizeof buf, buf, 123) == 7 && strcmp(buf, "fmt=123") == 0, "snprintf fmt==buf: %s", buf);
    wcscpy(wbuf, L"w=%d");
    CHECK(m__snwprintf(wbuf, (size_t)-1 / 2 + 1, wbuf, 456) == 5 && wcscmp(wbuf, L"w=456") == 0, "_snwprintf fmt==buf huge n");
    wcscpy(wbuf, L"u=%d");
    CHECK(call_u_vswprintf(0, wbuf, (size_t)-1 / 2 + 1, NULL, wbuf, 789) == 5 && wcscmp(wbuf, L"u=789") == 0, "UCRT vswprintf fmt==buf huge n");
    if (m__snprintf_s && m_sprintf_s) {
        memset(buf, '#', 16);
        CHECK(m__snprintf_s(buf, 8, (size_t)-1, "abcdefghi") == -1 && strcmp(buf, "abcdefg") == 0, "_snprintf_s _TRUNCATE");
        CHECK(m_sprintf_s(buf, 4, "abcd") == -1 && buf[0] == 0, "sprintf_s ERANGE");
    }
}

int main(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msvcrt = LoadLibraryA("msvcrt.dll");
    CHECK(ucrt != NULL && msvcrt != NULL, "LoadLibrary ucrtbase/msvcrt");
    if (ucrt && msvcrt) {
        test_mb_wc(ucrt, msvcrt);
        test_printf(ucrt, msvcrt);
    }
    if (fails) {
        printf("TEST_H34_P1_PERF_STR_PRN_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_H34_P1_PERF_STR_PRN_1440 OK\n");
    return 0;
}
