/*
 * Focused dual-arch regression test for Bug Hunt 91 P2+P3 Perf Batch 6:
 *   - H91-PRF-10 (src/codepage.cpp): GetCPInfo / GetCPInfoExW / GetCPInfoExA 0-spill fast paths,
 *     CharToOem* / OemToChar* ASCII fast path + <0x20 & 0x7F glyph preservation in OemToChar*W,
 *     in-place/overlap safety, SBO (<=256) & heap (>256) non-ASCII slow paths, RO/NULL probes
 *   - H91-PRF-11 (src/file.cpp): console_write stack staging (<=4096) & large (>4096) pure-ASCII
 *     fast path, embedded NUL, non-ASCII CP437, and CP932 DBCS split lead/trail byte (--console-pty)
 *   - H91-PRF-16 (src/ansi_compat.cpp): GetKeyNameTextA single-pass ASCII fast path, exact fit,
 *     truncated small buffers (0, 1, 2..len), RO/NULL probes
 *   - x64 XMM6-15 callee-saved register preservation across all tested exports.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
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
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
static const xmm128_t k_xmm_canary[10] = {
    { 0x1111111111111106ULL, 0xaaaaaaa000000006ULL },
    { 0x2222222222222207ULL, 0xbbbbbbb000000007ULL },
    { 0x3333333333333308ULL, 0xccccccc000000008ULL },
    { 0x4444444444444409ULL, 0xddddddd000000009ULL },
    { 0x555555555555550aULL, 0xeeeeeee00000000aULL },
    { 0x666666666666660bULL, 0xfffffff00000000bULL },
    { 0x777777777777770cULL, 0x123456700000000cULL },
    { 0x888888888888880dULL, 0x234567800000000dULL },
    { 0x999999999999990eULL, 0x345678900000000eULL },
    { 0x0a0a0a0a0a0a0a0fULL, 0x456789a00000000fULL },
};
static __attribute__((noinline)) void xmm_fill(uint64_t saved[20])
{
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(saved), "r"(k_xmm_canary) : "memory");
}
static __attribute__((noinline)) void xmm_check(const uint64_t saved[20], const char *tag)
{
    xmm128_t got[10];
    __asm__ __volatile__(
        "movdqu %%xmm6,  0x00(%0)\n\t" "movdqu %%xmm7,  0x10(%0)\n\t"
        "movdqu %%xmm8,  0x20(%0)\n\t" "movdqu %%xmm9,  0x30(%0)\n\t"
        "movdqu %%xmm10, 0x40(%0)\n\t" "movdqu %%xmm11, 0x50(%0)\n\t"
        "movdqu %%xmm12, 0x60(%0)\n\t" "movdqu %%xmm13, 0x70(%0)\n\t"
        "movdqu %%xmm14, 0x80(%0)\n\t" "movdqu %%xmm15, 0x90(%0)\n\t"
        "movdqu 0x00(%1), %%xmm6\n\t"  "movdqu 0x10(%1), %%xmm7\n\t"
        "movdqu 0x20(%1), %%xmm8\n\t"  "movdqu 0x30(%1), %%xmm9\n\t"
        "movdqu 0x40(%1), %%xmm10\n\t" "movdqu 0x50(%1), %%xmm11\n\t"
        "movdqu 0x60(%1), %%xmm12\n\t" "movdqu 0x70(%1), %%xmm13\n\t"
        "movdqu 0x80(%1), %%xmm14\n\t" "movdqu 0x90(%1), %%xmm15\n\t"
        : : "r"(got), "r"(saved) : "memory");
    CHECK(memcmp(k_xmm_canary, got, sizeof(got)) == 0, "XMM6-15 clobbered in %s", tag);
}
#else
static void xmm_fill(uint64_t saved[20]) { (void)saved; }
static void xmm_check(const uint64_t saved[20], const char *tag) { (void)saved; (void)tag; }
#endif

static void test_get_cp_info(void *ro_page)
{
    uint64_t xmm[20];
    const UINT cps[] = { CP_ACP, CP_OEMCP, CP_MACCP, CP_THREAD_ACP, CP_UTF8, CP_UTF7, 1252, 437, 932 };
    for (size_t i = 0; i < sizeof(cps) / sizeof(cps[0]); i++) {
        UINT cp = cps[i];
        CPINFO cpi;
        CPINFOEXW cw;
        CPINFOEXA ca;
        memset(&cpi, 0xCC, sizeof(cpi));
        memset(&cw, 0xCC, sizeof(cw));
        memset(&ca, 0xCC, sizeof(ca));

        xmm_fill(xmm);
        BOOL ok1 = GetCPInfo(cp, &cpi);
        xmm_check(xmm, "GetCPInfo");
        xmm_fill(xmm);
        BOOL ok2 = GetCPInfoExW(cp, 0, &cw);
        xmm_check(xmm, "GetCPInfoExW");
        xmm_fill(xmm);
        BOOL ok3 = GetCPInfoExA(cp, 0, &ca);
        xmm_check(xmm, "GetCPInfoExA");

        CHECK(ok1 && ok2 && ok3, "GetCPInfo* failed for cp=%u", cp);
        CHECK(cpi.MaxCharSize == cw.MaxCharSize && cw.MaxCharSize == ca.MaxCharSize,
              "MaxCharSize mismatch cp=%u: %u/%u/%u", cp, cpi.MaxCharSize, cw.MaxCharSize, ca.MaxCharSize);
        CHECK(memcmp(cpi.DefaultChar, cw.DefaultChar, 2) == 0 && memcmp(cw.DefaultChar, ca.DefaultChar, 2) == 0,
              "DefaultChar mismatch cp=%u", cp);
        CHECK(memcmp(cpi.LeadByte, cw.LeadByte, 12) == 0 && memcmp(cw.LeadByte, ca.LeadByte, 12) == 0,
              "LeadByte mismatch cp=%u", cp);
        CHECK(cw.UnicodeDefaultChar == ca.UnicodeDefaultChar && cw.CodePage == ca.CodePage,
              "UnicodeDefaultChar/CodePage mismatch cp=%u", cp);

        /* CodePageName W vs A match + trailing zeroed */
        int nlen = (int)strlen(ca.CodePageName);
        CHECK(nlen > 0 && nlen < MAX_PATH, "bad CodePageName len=%d cp=%u", nlen, cp);
        for (int j = 0; j < MAX_PATH; j++) {
            WCHAR want = j < nlen ? (WCHAR)(unsigned char)ca.CodePageName[j] : 0;
            if (cw.CodePageName[j] != want || (j >= nlen && ca.CodePageName[j] != 0)) {
                CHECK(0, "CodePageName mismatch at %d cp=%u", j, cp);
                break;
            }
        }
        if (cp == 932) {
            CHECK(cpi.MaxCharSize == 2 && cpi.LeadByte[0] == 0x81 && cpi.LeadByte[1] == 0x9F,
                  "CP932 DBCS lead bytes wrong: max=%u lead=%02x,%02x", cpi.MaxCharSize, cpi.LeadByte[0], cpi.LeadByte[1]);
        } else if (cp == CP_UTF8) {
            CHECK(cw.MaxCharSize == 4 && cw.CodePage == 65001 && cw.UnicodeDefaultChar == 0xFFFD, "CP_UTF8 fields wrong");
        } else if (cp == CP_UTF7) {
            CHECK(cw.MaxCharSize == 5 && cw.CodePage == 65000 && cw.UnicodeDefaultChar == 0xFFFD, "CP_UTF7 fields wrong");
        }
    }

    /* Win11 26100 flags parity: ignored on UTF-8/UTF-7, ERROR_INVALID_FLAGS on table CPs */
    CPINFOEXW cw;
    CPINFOEXA ca;
    CHECK(GetCPInfoExW(CP_UTF8, 1, &cw) && cw.CodePage == 65001, "UTF-8 flags=1 W");
    CHECK(GetCPInfoExA(CP_UTF8, 1, &ca) && ca.CodePage == 65001, "UTF-8 flags=1 A");
    CHECK(GetCPInfoExW(CP_UTF7, 1, &cw) && cw.CodePage == 65000, "UTF-7 flags=1 W");
    CHECK(GetCPInfoExA(CP_UTF7, 1, &ca) && ca.CodePage == 65000, "UTF-7 flags=1 A");

    SetLastError(0);
    CHECK(!GetCPInfoExW(1252, 1, &cw) && GetLastError() == ERROR_INVALID_FLAGS, "1252 flags=1 W");
    SetLastError(0);
    CHECK(!GetCPInfoExA(1252, 1, &ca) && GetLastError() == ERROR_INVALID_FLAGS, "1252 flags=1 A");

    /* Invalid CP & NULL / RO output pointers */
    CPINFO cpi;
    SetLastError(0);
    CHECK(!GetCPInfo(99999, &cpi) && GetLastError() == ERROR_INVALID_PARAMETER, "bad cp GetCPInfo");
    SetLastError(0);
    CHECK(!GetCPInfoExW(99999, 0, &cw) && GetLastError() == ERROR_INVALID_PARAMETER, "bad cp GetCPInfoExW");
    SetLastError(0);
    CHECK(!GetCPInfoExA(99999, 0, &ca) && GetLastError() == ERROR_INVALID_PARAMETER, "bad cp GetCPInfoExA");
    SetLastError(0);
    CHECK(!GetCPInfo(1252, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL GetCPInfo");
    SetLastError(0);
    CHECK(!GetCPInfoExW(1252, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL GetCPInfoExW");
    SetLastError(0);
    CHECK(!GetCPInfoExA(1252, 0, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL GetCPInfoExA");
    SetLastError(0);
    CHECK(!GetCPInfo(1252, (LPCPINFO)ro_page) && GetLastError() == ERROR_NOACCESS, "RO GetCPInfo");
    SetLastError(0);
    CHECK(!GetCPInfoExW(1252, 0, (LPCPINFOEXW)ro_page) && GetLastError() == ERROR_NOACCESS, "RO GetCPInfoExW");
    SetLastError(0);
    CHECK(!GetCPInfoExA(1252, 0, (LPCPINFOEXA)ro_page) && GetLastError() == ERROR_NOACCESS, "RO GetCPInfoExA");
}

static void test_oem_conv(void *ro_page)
{
    uint64_t xmm[20];
    UINT acp = GetACP(), oemcp = GetOEMCP();

    /* 1. Short pure ASCII + n==0 + XMM6-15 preservation across all 8 exports */
    char a_out[64];
    WCHAR w_out[64];
    memset(a_out, 0x55, sizeof(a_out));
    CHECK(CharToOemBuffA("abc", a_out, 0) && a_out[0] == 0x55, "CharToOemBuffA n=0");
    CHECK(OemToCharBuffA("abc", a_out, 0) && a_out[0] == 0x55, "OemToCharBuffA n=0");
    CHECK(CharToOemBuffW(L"abc", a_out, 0) && a_out[0] == 0x55, "CharToOemBuffW n=0");
    memset(w_out, 0x55, sizeof(w_out));
    CHECK(OemToCharBuffW("abc", w_out, 0) && w_out[0] == 0x5555, "OemToCharBuffW n=0");

    xmm_fill(xmm);
    CHECK(CharToOemA("Hello, World! 0123", a_out) && strcmp(a_out, "Hello, World! 0123") == 0, "CharToOemA ascii");
    xmm_check(xmm, "CharToOemA");

    xmm_fill(xmm);
    CHECK(OemToCharA("Hello, World! 0123", a_out) && strcmp(a_out, "Hello, World! 0123") == 0, "OemToCharA ascii");
    xmm_check(xmm, "OemToCharA");

    xmm_fill(xmm);
    CHECK(CharToOemW(L"Hello, World! 0123", a_out) && strcmp(a_out, "Hello, World! 0123") == 0, "CharToOemW ascii");
    xmm_check(xmm, "CharToOemW");

    xmm_fill(xmm);
    CHECK(OemToCharW("Hello, World! 0123", w_out) && wcscmp(w_out, L"Hello, World! 0123") == 0, "OemToCharW ascii");
    xmm_check(xmm, "OemToCharW");

    xmm_fill(xmm);
    CHECK(CharToOemBuffA("ABC\x01\x1F\x7F", a_out, 6) && memcmp(a_out, "ABC\x01\x1F\x7F", 6) == 0, "CharToOemBuffA ctrl");
    xmm_check(xmm, "CharToOemBuffA");

    xmm_fill(xmm);
    CHECK(OemToCharBuffA("ABC\x01\x1F\x7F", a_out, 6) && memcmp(a_out, "ABC\x01\x1F\x7F", 6) == 0, "OemToCharBuffA ctrl");
    xmm_check(xmm, "OemToCharBuffA");

    xmm_fill(xmm);
    CHECK(CharToOemBuffW(L"ABC\x01\x1F\x7F", a_out, 6) && memcmp(a_out, "ABC\x01\x1F\x7F", 6) == 0, "CharToOemBuffW ctrl");
    xmm_check(xmm, "CharToOemBuffW");

    /* 2. Control characters (< 0x20 and 0x7F) in OemToCharBuffW / OemToCharW */
    const char ctrl_in[7] = { 'A', 0x01, 0x02, 0x1F, 0x7F, 'Z', 0x00 };
    memset(w_out, 0xCC, sizeof(w_out));
    xmm_fill(xmm);
    CHECK(OemToCharBuffW(ctrl_in, w_out, 7), "OemToCharBuffW ctrl");
    xmm_check(xmm, "OemToCharBuffW ctrl");
    if (oemcp == 437 || oemcp == 850) {
        CHECK(w_out[0] == L'A' && w_out[1] == 0x263A && w_out[2] == 0x263B &&
              w_out[3] == 0x25BC && w_out[4] == 0x2302 && w_out[5] == L'Z' && w_out[6] == 0,
              "OemToCharBuffW glyph mismatch: %04x %04x %04x %04x",
              w_out[1], w_out[2], w_out[3], w_out[4]);
    } else if (oemcp == 65001) {
        CHECK(w_out[0] == L'A' && w_out[1] == 0x01 && w_out[4] == 0x7F && w_out[6] == 0, "OemToCharBuffW utf8 ctrl");
    }
    memset(w_out, 0xCC, sizeof(w_out));
    CHECK(OemToCharW(ctrl_in, w_out), "OemToCharW ctrl");
    if (oemcp == 437 || oemcp == 850) {
        CHECK(w_out[1] == 0x263A && w_out[4] == 0x2302 && w_out[6] == 0, "OemToCharW glyph mismatch");
    }

    /* 3. In-place (s == d) and overlapping buffers */
    char ov[64];
    strcpy(ov, "InPlaceAscii!");
    CHECK(CharToOemA(ov, ov) && strcmp(ov, "InPlaceAscii!") == 0, "CharToOemA in-place");
    CHECK(OemToCharA(ov, ov) && strcmp(ov, "InPlaceAscii!") == 0, "OemToCharA in-place");
    /* Forward overlap d > s */
    memcpy(ov, "0123456789abcdef", 16);
    CHECK(CharToOemBuffA(ov, ov + 3, 10) && memcmp(ov + 3, "0123456789", 10) == 0, "CharToOemBuffA overlap d>s");
    /* Backward overlap d < s */
    memcpy(ov, "0123456789abcdef", 16);
    CHECK(OemToCharBuffA(ov + 3, ov, 10) && memcmp(ov, "3456789abc", 10) == 0, "OemToCharBuffA overlap d<s");

    /* Wide in-place (s == d) and overlap */
    union { WCHAR w[32]; char c[64]; } u;
    wcscpy(u.w, L"WideInPlace!");
    CHECK(CharToOemW(u.w, u.c) && strcmp(u.c, "WideInPlace!") == 0, "CharToOemW in-place");
    /* OemToCharW in-place expands char -> WCHAR in same buffer */
    CHECK(OemToCharW(u.c, u.w) && wcscmp(u.w, L"WideInPlace!") == 0, "OemToCharW in-place");
    /* Partial overlap CharToOemBuffW (d > s inside s..s+2*n) */
    wcscpy(u.w, L"OverlapW1234");
    CHECK(CharToOemBuffW(u.w, u.c + 4, 12) && memcmp(u.c + 4, "OverlapW1234", 12) == 0, "CharToOemBuffW partial overlap");
    /* Partial overlap OemToCharBuffW (d < s with d+2*n > s) */
    memset(u.c, 0, sizeof(u.c));
    memcpy(u.c + 6, "BackOvlp", 8);
    CHECK(OemToCharBuffW(u.c + 6, u.w, 8) && memcmp(u.w, L"BackOvlp", 8 * sizeof(WCHAR)) == 0, "OemToCharBuffW partial overlap");

    /* 4. Long (>256) pure ASCII and non-ASCII (both <=256 SBO and >256 malloc paths) */
    char long_a[520], long_a2[520];
    WCHAR long_w[520], long_w2[520];
    for (int i = 0; i < 512; i++) {
        long_a[i] = (char)(' ' + (i % 95));
        long_w[i] = (WCHAR)(unsigned char)long_a[i];
    }
    long_a[512] = 0;
    long_w[512] = 0;
    CHECK(CharToOemBuffA(long_a, long_a2, 513) && memcmp(long_a, long_a2, 513) == 0, "long ASCII CharToOemBuffA");
    CHECK(OemToCharBuffA(long_a, long_a2, 513) && memcmp(long_a, long_a2, 513) == 0, "long ASCII OemToCharBuffA");
    CHECK(CharToOemBuffW(long_w, long_a2, 513) && memcmp(long_a, long_a2, 513) == 0, "long ASCII CharToOemBuffW");
    CHECK(OemToCharBuffW(long_a, long_w2, 513) && memcmp(long_w, long_w2, 513 * sizeof(WCHAR)) == 0, "long ASCII OemToCharBuffW");

    /* Non-ASCII: short SBO (64) and long malloc (400) */
    if (acp == 1252 && (oemcp == 437 || oemcp == 850)) {
        const int lens[2] = { 64, 400 };
        for (int li = 0; li < 2; li++) {
            int L = lens[li];
            for (int i = 0; i < L; i++) {
                long_a[i] = (i % 4 == 0) ? (char)0xE9 : (char)('a' + (i % 26));
                long_w[i] = (i % 4 == 0) ? (WCHAR)0x00E9 : (WCHAR)('a' + (i % 26));
            }
            long_a[L] = 0;
            long_w[L] = 0;
            memset(long_a2, 0, sizeof(long_a2));
            CHECK(CharToOemBuffA(long_a, long_a2, (DWORD)L), "non-ASCII CharToOemBuffA L=%d", L);
            CHECK((unsigned char)long_a2[0] == 0x82 && long_a2[1] == 'b', "CP1252->OEM e-acute L=%d got=0x%02x", L, (unsigned char)long_a2[0]);
            char back_a[520] = {0};
            CHECK(OemToCharBuffA(long_a2, back_a, (DWORD)L) && memcmp(back_a, long_a, (size_t)L) == 0, "OEM->CP1252 roundtrip L=%d", L);
            memset(long_w2, 0, sizeof(long_w2));
            CHECK(OemToCharBuffW(long_a2, long_w2, (DWORD)L) && memcmp(long_w2, long_w, (size_t)L * sizeof(WCHAR)) == 0, "OemToCharBuffW non-ASCII L=%d", L);
            memset(back_a, 0, sizeof(back_a));
            CHECK(CharToOemBuffW(long_w, back_a, (DWORD)L) && memcmp(back_a, long_a2, (size_t)L) == 0, "CharToOemBuffW non-ASCII L=%d", L);
        }
        /* Unmappable WCHAR -> '_' in CharToOemBuffW */
        WCHAR snow[3] = { L'X', 0x2603, 0 };
        CHECK(CharToOemBuffW(snow, a_out, 3) && strcmp(a_out, "X_") == 0, "CharToOemBuffW unmappable '_'");
    }

    /* 5. NULL and read-only destination probes (including s == d on RO ASCII!) */
    SetLastError(0);
    CHECK(!CharToOemBuffA(NULL, a_out, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL s");
    SetLastError(0);
    CHECK(!CharToOemBuffA("abc", NULL, 4) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL d");
    SetLastError(0);
    CHECK(!CharToOemBuffA("abc", (LPSTR)ro_page, 4) && GetLastError() == ERROR_NOACCESS, "RO d CharToOemBuffA");
    SetLastError(0);
    CHECK(!CharToOemBuffA((LPCSTR)ro_page, (LPSTR)ro_page, 4) && GetLastError() == ERROR_NOACCESS, "RO s==d CharToOemBuffA");
    SetLastError(0);
    CHECK(!CharToOemBuffW(L"abc", (LPSTR)ro_page, 4) && GetLastError() == ERROR_NOACCESS, "RO d CharToOemBuffW");
    SetLastError(0);
    CHECK(!OemToCharBuffW("abc", (LPWSTR)ro_page, 4) && GetLastError() == ERROR_NOACCESS, "RO d OemToCharBuffW");
}

static void test_get_key_name_text(void *ro_page)
{
    uint64_t xmm[20];
    char buf[64];

    /* NULL / negative / 0 / 1 edge cases */
    CHECK(GetKeyNameTextA(0x39 << 16, NULL, 16) == 0, "NULL buf");
    CHECK(GetKeyNameTextA(0x39 << 16, buf, -1) == 0, "n < 0");

    buf[0] = 'X'; buf[1] = 'Y';
    CHECK(GetKeyNameTextA(0x39 << 16, buf, 0) == 0 && buf[0] == 0 && buf[1] == 'Y', "n == 0");
    SetLastError(0);
    CHECK(GetKeyNameTextA(0x39 << 16, (LPSTR)ro_page, 0) == 0 && GetLastError() == ERROR_NOACCESS, "n == 0 RO");

    buf[0] = 'X'; buf[1] = 'Y';
    CHECK(GetKeyNameTextA(0x39 << 16, buf, 1) == 0 && buf[0] == 0 && buf[1] == 'Y', "n == 1");
    SetLastError(0);
    CHECK(GetKeyNameTextA(0x39 << 16, (LPSTR)ro_page, 32) == 0 && GetLastError() == ERROR_NOACCESS, "n == 32 RO");

    /* Compare full, exact-fit, and every truncated size against GetKeyNameTextW */
    const LONG lparams[] = {
        0x39 << 16,               /* Space */
        0x0E << 16,               /* Backspace */
        0x1C << 16,               /* Enter */
        0x01 << 16,               /* Esc */
        (0x49 << 16) | (1 << 24), /* Page Up (extended) */
    };
    for (size_t i = 0; i < sizeof(lparams) / sizeof(lparams[0]); i++) {
        WCHAR wfull[64] = {0};
        int wlen = GetKeyNameTextW(lparams[i], wfull, 64);
        CHECK(wlen > 0 && wlen < 63, "GetKeyNameTextW lp=0x%lx len=%d", (unsigned long)lparams[i], wlen);
        char expected[128] = {0};
        int alen = WideCharToMultiByte(CP_ACP, 0, wfull, wlen, expected, (int)sizeof(expected) - 1, NULL, NULL);
        CHECK(alen > 0, "expected ACP len=%d", alen);

        memset(buf, 0x5A, sizeof(buf));
        xmm_fill(xmm);
        int got = GetKeyNameTextA(lparams[i], buf, 64);
        xmm_check(xmm, "GetKeyNameTextA full");
        CHECK(got == alen && memcmp(buf, expected, (size_t)alen + 1) == 0,
              "full mismatch lp=0x%lx got=%d(%s) exp=%d(%s)", (unsigned long)lparams[i], got, buf, alen, expected);

        /* Exact fit: n == alen + 1 */
        memset(buf, 0x5A, sizeof(buf));
        got = GetKeyNameTextA(lparams[i], buf, alen + 1);
        CHECK(got == alen && memcmp(buf, expected, (size_t)alen + 1) == 0 && buf[alen + 1] == 0x5A,
              "exact fit mismatch lp=0x%lx got=%d", (unsigned long)lparams[i], got);

        /* Truncated sizes 2 .. alen */
        for (int n = 2; n <= alen; n++) {
            memset(buf, 0x5A, sizeof(buf));
            got = GetKeyNameTextA(lparams[i], buf, n);
            CHECK(got <= n - 1 && got > 0 && buf[got] == 0 && buf[n] == 0x5A,
                  "trunc n=%d lp=0x%lx got=%d", n, (unsigned long)lparams[i], got);
            CHECK(memcmp(buf, expected, (size_t)got) == 0,
                  "trunc content n=%d lp=0x%lx", n, (unsigned long)lparams[i]);
        }
    }
}

static int run_console_pty_mode(void)
{
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD wr = 0;
    if (!SetConsoleOutputCP(437)) return 10;
    /* 1. Short pure ASCII (<=4096 stack sbuf + ASCII fast path) */
    const char *s1 = "H91_ASCII_SHORT:";
    if (!WriteFile(hOut, s1, (DWORD)strlen(s1), &wr, NULL) || wr != strlen(s1)) return 11;
    /* 2. Embedded NUL in ASCII fast path */
    const char s2[5] = { 'A', 'B', 0, 'C', 'D' };
    if (!WriteFile(hOut, s2, 5, &wr, NULL) || wr != 5) return 12;
    /* 3. Large pure ASCII (>4096 heap staged + ASCII fast path) */
    char big[5000];
    memset(big, 'Z', sizeof(big));
    if (!WriteFile(hOut, big, (DWORD)sizeof(big), &wr, NULL) || wr != sizeof(big)) return 13;
    /* 4. Non-ASCII CP437 byte 0x82 -> UTF-8 0xC3 0xA9 (e-acute) */
    const char s4[2] = { (char)0x82, '|' };
    if (!WriteFile(hOut, s4, 2, &wr, NULL) || wr != 2) return 14;
    /* 5. DBCS CP932 split lead/trail byte across two WriteFile calls: 0x82 + 0xA0 -> UTF-8 E3 81 82 */
    if (!SetConsoleOutputCP(932)) return 15;
    const char b1 = (char)0x82, b2 = (char)0xA0;
    if (!WriteFile(hOut, &b1, 1, &wr, NULL) || wr != 1) return 16;
    if (!WriteFile(hOut, &b2, 1, &wr, NULL) || wr != 1) return 17;
    /* 6. Pure ASCII after DBCS verifies console_lead reset to 0 */
    const char *s6 = ":END\n";
    if (!WriteFile(hOut, s6, (DWORD)strlen(s6), &wr, NULL) || wr != strlen(s6)) return 18;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--console-pty") == 0)
        return run_console_pty_mode();

    /* Prepare a PAGE_READONLY page containing ASCII text for write-probe tests */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (!ro_page) { fprintf(stderr, "VirtualAlloc failed\n"); return 1; }
    strcpy((char *)ro_page, "ReadOnlyAscii");
    DWORD oldp = 0;
    if (!VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp)) { fprintf(stderr, "VirtualProtect failed\n"); return 1; }

    test_get_cp_info(ro_page);
    test_oem_conv(ro_page);
    test_get_key_name_text(ro_page);

    VirtualFree(ro_page, 0, MEM_RELEASE);
    if (g_fails) {
        fprintf(stderr, "TEST_H91_P2_PERF6_1440 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_H91_P2_PERF6_1440 OK (%d checks)\n", g_checks);
    return 0;
}
