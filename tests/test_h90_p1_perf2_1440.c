/*
 * Focused dual-arch regression test for Bug Hunt 90 P1+P2 perf2:
 *   - H90-PRF-02: RtlUnicodeToMultiByteN / RtlMultiByteToUnicodeN single-pass
 *     ASCII fast path (BB0=0 ALL=0), non-ASCII & truncation/overflow slow paths,
 *     *written / NULL-out / partial-copy / RO & NOACCESS probe parity.
 *   - H90-PRF-06: LocalFileTimeToFileTime (BB0=0 ALL=0) round-trip with
 *     FileTimeToLocalFileTime, in-place aliasing & NULL pointer parity.
 *   - H90-AV-11: GetComputerNameExA guest probing (NULL/NOACCESS/RO *n and buf),
 *     ERROR_MORE_DATA *n parity, and W/A parity.
 *   - x64 XMM6-15 callee-saved register preservation across all tested paths.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_checks = 0;
static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    InterlockedIncrement(&g_checks); \
    if (!(cond)) { \
        InterlockedIncrement(&g_fails); \
        fprintf(stderr, "FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stderr); \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS            ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_BUFFER_OVERFLOW
#define STATUS_BUFFER_OVERFLOW    ((NTSTATUS)0x80000005L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION   ((NTSTATUS)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER  ((NTSTATUS)0xC000000DL)
#endif

typedef NTSTATUS (WINAPI *pRtlUnicodeToMultiByteN_t)(char *, ULONG, ULONG *, const WCHAR *, ULONG);
typedef NTSTATUS (WINAPI *pRtlMultiByteToUnicodeN_t)(WCHAR *, ULONG, ULONG *, const char *, ULONG);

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
static __attribute__((noinline)) void load_xmm_canary(xmm128_t *saved)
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
static __attribute__((noinline)) int check_and_restore_xmm(const xmm128_t *saved)
{
    xmm128_t cur[10];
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
        : : "r"(cur), "r"(saved) : "memory");
    return memcmp(cur, k_xmm_canary, sizeof(cur)) == 0;
}
#define XMM_GUARD_BEGIN() xmm128_t _xmm_s[10]; load_xmm_canary(_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

static pRtlUnicodeToMultiByteN_t pU2MBN;
static pRtlMultiByteToUnicodeN_t pMB2UN;

static NTSTATUS call_u2mbn(char *dst, ULONG dlen, ULONG *written, const WCHAR *src, ULONG slen, const char *tag)
{
    XMM_GUARD_BEGIN();
    NTSTATUS st = pU2MBN(dst, dlen, written, src, slen);
    XMM_GUARD_END(tag);
    return st;
}

static NTSTATUS call_mb2un(WCHAR *dst, ULONG dlen, ULONG *written, const char *src, ULONG slen, const char *tag)
{
    XMM_GUARD_BEGIN();
    NTSTATUS st = pMB2UN(dst, dlen, written, src, slen);
    XMM_GUARD_END(tag);
    return st;
}

static void test_rtl_convert(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleW(ntdll)");
    pU2MBN = (pRtlUnicodeToMultiByteN_t)GetProcAddress(nt, "RtlUnicodeToMultiByteN");
    pMB2UN = (pRtlMultiByteToUnicodeN_t)GetProcAddress(nt, "RtlMultiByteToUnicodeN");
    CHECK(pU2MBN != NULL && pMB2UN != NULL, "resolve RtlUnicodeToMultiByteN/RtlMultiByteToUnicodeN");
    if (!pU2MBN || !pMB2UN) return;

    UINT acp = GetACP();
    char abuf[64];
    WCHAR wbuf[64];
    ULONG wr = 0xDEADBEEFu;

    /* 1. Pure ASCII short + medium (SIMD 8-char path + scalar tail) + NULL written */
    memset(abuf, 0x55, sizeof(abuf));
    NTSTATUS st = call_u2mbn(abuf, sizeof(abuf), &wr, L"Hello", 10, "U2MBN short ASCII");
    CHECK(st == STATUS_SUCCESS && wr == 5 && memcmp(abuf, "Hello", 5) == 0 && abuf[5] == 0x55,
          "U2MBN short ASCII st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);

    const WCHAR *med_w = L"The quick brown fox jumps over 0123456789!";
    const char *med_a  =  "The quick brown fox jumps over 0123456789!";
    ULONG med_len = (ULONG)strlen(med_a);
    memset(abuf, 0x5A, sizeof(abuf));
    wr = 0;
    st = call_u2mbn(abuf, sizeof(abuf), &wr, med_w, med_len * 2, "U2MBN medium ASCII");
    CHECK(st == STATUS_SUCCESS && wr == med_len && memcmp(abuf, med_a, med_len) == 0 && abuf[med_len] == 0x5A,
          "U2MBN medium ASCII st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);

    memset(abuf, 0x33, sizeof(abuf));
    st = call_u2mbn(abuf, sizeof(abuf), NULL, med_w, med_len * 2, "U2MBN NULL written");
    CHECK(st == STATUS_SUCCESS && memcmp(abuf, med_a, med_len) == 0, "U2MBN NULL written");

    memset(wbuf, 0x55, sizeof(wbuf));
    wr = 0;
    st = call_mb2un(wbuf, sizeof(wbuf), &wr, med_a, med_len, "MB2UN medium ASCII");
    CHECK(st == STATUS_SUCCESS && wr == med_len * 2 && memcmp(wbuf, med_w, med_len * 2) == 0 && wbuf[med_len] == 0x5555,
          "MB2UN medium ASCII st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);

    memset(wbuf, 0x22, sizeof(wbuf));
    st = call_mb2un(wbuf, sizeof(wbuf), NULL, med_a, med_len, "MB2UN NULL written");
    CHECK(st == STATUS_SUCCESS && memcmp(wbuf, med_w, med_len * 2) == 0, "MB2UN NULL written");

    /* 2. Empty & odd-slen edge cases */
    wr = 99;
    st = call_u2mbn(NULL, 0, &wr, L"", 0, "U2MBN empty NULL dst");
    CHECK(st == STATUS_SUCCESS && wr == 0, "U2MBN empty NULL dst");
    wr = 99;
    st = call_u2mbn(NULL, 0, &wr, L"A", 1, "U2MBN slen=1");
    CHECK(st == STATUS_SUCCESS && wr == 0, "U2MBN slen=1");
    wr = 99;
    st = call_mb2un(NULL, 0, &wr, "", 0, "MB2UN empty NULL dst");
    CHECK(st == STATUS_SUCCESS && wr == 0, "MB2UN empty NULL dst");

    /* 3. Pure ASCII truncation / overflow */
    memset(abuf, 0x77, sizeof(abuf));
    wr = 99;
    st = call_u2mbn(abuf, 3, &wr, L"Hello", 10, "U2MBN ASCII trunc");
    CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 3 && memcmp(abuf, "Hel", 3) == 0 && abuf[3] == 0x77,
          "U2MBN ASCII trunc st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);

    wr = 99;
    st = call_u2mbn(NULL, 0, &wr, L"Hello", 10, "U2MBN dlen=0 NULL dst");
    CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 0, "U2MBN dlen=0 NULL dst");

    memset(wbuf, 0x77, sizeof(wbuf));
    wr = 99;
    st = call_mb2un(wbuf, 5, &wr, "Hello", 5, "MB2UN odd dlen=5 trunc");
    CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 4 && wbuf[0] == L'H' && wbuf[1] == L'e' && wbuf[2] == 0x7777,
          "MB2UN odd dlen=5 trunc st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);

    wr = 99;
    st = call_mb2un(wbuf, 1, &wr, "Hello", 5, "MB2UN dlen=1");
    CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 0, "MB2UN dlen=1");

    wr = 99;
    st = call_mb2un(NULL, 0, &wr, "Hello", 5, "MB2UN dlen=0 NULL dst");
    CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 0, "MB2UN dlen=0 NULL dst");

    /* 4. Non-ASCII + mixed ASCII prefix / non-ASCII tail (compare against WideCharToMultiByte/MultiByteToWideChar) */
    static const WCHAR mix_w[] = { 'A','B','C','D','E','F','G','H','I','J', 0x00E9, 'Z', 0 };
    char exp_mb[32];
    int exp_n = WideCharToMultiByte(CP_ACP, 0, mix_w, 12, exp_mb, sizeof(exp_mb), NULL, NULL);
    CHECK(exp_n > 0, "WideCharToMultiByte reference");
    memset(abuf, 0x44, sizeof(abuf));
    wr = 0;
    st = call_u2mbn(abuf, sizeof(abuf), &wr, mix_w, 12 * 2, "U2MBN mixed ASCII+non-ASCII");
    CHECK(st == STATUS_SUCCESS && (int)wr == exp_n && memcmp(abuf, exp_mb, (size_t)exp_n) == 0,
          "U2MBN mixed st=0x%08lx wr=%lu exp=%d", (unsigned long)st, (unsigned long)wr, exp_n);

    WCHAR exp_w[32];
    int exp_wn = MultiByteToWideChar(CP_ACP, 0, exp_mb, exp_n, exp_w, 32);
    CHECK(exp_wn > 0, "MultiByteToWideChar reference");
    memset(wbuf, 0x44, sizeof(wbuf));
    wr = 0;
    st = call_mb2un(wbuf, sizeof(wbuf), &wr, exp_mb, (ULONG)exp_n, "MB2UN mixed ASCII+non-ASCII");
    CHECK(st == STATUS_SUCCESS && (int)wr == exp_wn * 2 && memcmp(wbuf, exp_w, (size_t)exp_wn * 2) == 0,
          "MB2UN mixed st=0x%08lx wr=%lu exp=%d", (unsigned long)st, (unsigned long)wr, exp_wn * 2);

    if (acp == 65001) {
        /* UTF-8 boundary split after ASCII prefix: 10 ASCII bytes + 2-byte 0xC3 0xA9, dlen=11 must write 10 */
        memset(abuf, 0x66, sizeof(abuf));
        wr = 0;
        st = call_u2mbn(abuf, 11, &wr, mix_w, 12 * 2, "U2MBN UTF-8 prefix+split");
        CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 10 && memcmp(abuf, "ABCDEFGHIJ", 10) == 0 && abuf[10] == 0x66,
              "U2MBN UTF-8 prefix+split st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);

        /* Non-ASCII at index 0 with dlen=1: 0 bytes written, overflow */
        static const WCHAR u_non0[] = { 0x00E9, 'A' };
        memset(abuf, 0x66, sizeof(abuf));
        wr = 99;
        st = call_u2mbn(abuf, 1, &wr, u_non0, 4, "U2MBN UTF-8 non-ASCII idx0 dlen=1");
        CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 0 && abuf[0] == 0x66,
              "U2MBN UTF-8 idx0 dlen=1 st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);

        /* Mixed MB2UN truncation: 10 ASCII + 2-byte UTF-8 + 'Z' = 12 WCHARs, dlen=22 -> 11 WCHARs */
        memset(wbuf, 0x66, sizeof(wbuf));
        wr = 0;
        st = call_mb2un(wbuf, 22, &wr, exp_mb, (ULONG)exp_n, "MB2UN UTF-8 trunc");
        CHECK(st == STATUS_BUFFER_OVERFLOW && wr == 22 && wbuf[10] == 0x00E9 && wbuf[11] == 0x6666,
              "MB2UN UTF-8 trunc st=0x%08lx wr=%lu", (unsigned long)st, (unsigned long)wr);
    }

    /* 5. Multi-page ASCII (> 4096 chars) + odd-aligned WCHAR dst across page boundary */
    const ULONG big_n = 5000;
    char *big_a = (char *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    WCHAR *big_w = (WCHAR *)VirtualAlloc(NULL, 16384, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big_a && big_w, "VirtualAlloc multi-page buffers");
    if (big_a && big_w) {
        for (ULONG i = 0; i < big_n; i++) big_w[i] = (WCHAR)('A' + (i % 26));
        wr = 0;
        st = call_u2mbn(big_a, big_n, &wr, big_w, big_n * 2, "U2MBN multi-page ASCII");
        int ok = (st == STATUS_SUCCESS && wr == big_n);
        for (ULONG i = 0; ok && i < big_n; i++) if (big_a[i] != (char)('A' + (i % 26))) ok = 0;
        CHECK(ok, "U2MBN multi-page ASCII");

        /* Odd-aligned dst straddling page 0 / page 1 boundary */
        WCHAR *odd_w = (WCHAR *)((char *)big_w + 4095);
        wr = 0;
        st = call_mb2un(odd_w, big_n * 2, &wr, big_a, big_n, "MB2UN multi-page odd-aligned ASCII");
        ok = (st == STATUS_SUCCESS && wr == big_n * 2);
        for (ULONG i = 0; ok && i < big_n; i++) if (odd_w[i] != (WCHAR)('A' + (i % 26))) ok = 0;
        CHECK(ok, "MB2UN multi-page odd-aligned ASCII");

        /* Overlap (dst == src) must still work cleanly */
        char ov[32];
        memcpy(ov, L"Overlap!", 16);
        wr = 0;
        st = call_u2mbn(ov, 16, &wr, (const WCHAR *)ov, 16, "U2MBN overlap ASCII");
        CHECK(st == STATUS_SUCCESS && wr == 8 && memcmp(ov, "Overlap!", 8) == 0, "U2MBN overlap ASCII");

        VirtualFree(big_a, 0, MEM_RELEASE);
        VirtualFree(big_w, 0, MEM_RELEASE);
    }

    /* 6. Invalid parameters + RO / NOACCESS guest pointer probing */
    CHECK(call_u2mbn(NULL, 4, &wr, L"hi", 4, "U2MBN NULL dst dlen>0") == STATUS_INVALID_PARAMETER, "U2MBN NULL dst dlen>0");
    CHECK(call_u2mbn(abuf, 4, &wr, NULL, 4, "U2MBN NULL src slen>0") == STATUS_INVALID_PARAMETER, "U2MBN NULL src slen>0");
    CHECK(call_u2mbn(abuf, 4, &wr, L"hi", 0x80000002u, "U2MBN huge slen") == STATUS_INVALID_PARAMETER, "U2MBN huge slen");
    CHECK(call_mb2un(NULL, 4, &wr, "hi", 2, "MB2UN NULL dst dlen>0") == STATUS_INVALID_PARAMETER, "MB2UN NULL dst dlen>0");
    CHECK(call_mb2un(wbuf, 4, &wr, NULL, 2, "MB2UN NULL src slen>0") == STATUS_INVALID_PARAMETER, "MB2UN NULL src slen>0");
    CHECK(call_mb2un(wbuf, 4, &wr, "hi", 0x80000001u, "MB2UN huge slen") == STATUS_INVALID_PARAMETER, "MB2UN huge slen");

    char *pages = (char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *noacc = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(pages && noacc, "VirtualAlloc RO/NOACCESS pages");
    if (pages && noacc) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO page");
        char *ro = pages + 4096;

        wr = 0x12345678u;
        CHECK(call_u2mbn(ro, 16, &wr, L"Hello", 10, "U2MBN RO dst ASCII") == STATUS_ACCESS_VIOLATION && wr == 0x12345678u,
              "U2MBN RO dst ASCII");
        wr = 0x12345678u;
        CHECK(call_u2mbn(ro, 16, &wr, mix_w, 24, "U2MBN RO dst mixed") == STATUS_ACCESS_VIOLATION && wr == 0x12345678u,
              "U2MBN RO dst mixed");
        CHECK(call_u2mbn(abuf, 16, (ULONG *)ro, L"Hello", 10, "U2MBN RO written") == STATUS_ACCESS_VIOLATION,
              "U2MBN RO written");
        CHECK(call_u2mbn(abuf, 16, &wr, (const WCHAR *)noacc, 4, "U2MBN NOACCESS src") == STATUS_ACCESS_VIOLATION,
              "U2MBN NOACCESS src");
        CHECK(call_u2mbn(abuf, 16, &wr, (const WCHAR *)noacc, 1, "U2MBN NOACCESS src slen=1") == STATUS_ACCESS_VIOLATION,
              "U2MBN NOACCESS src slen=1");
        /* Multi-page dst where page 0 is RW and page 1 is RO */
        wr = 0x12345678u;
        CHECK(call_u2mbn(pages + 4090, 16, &wr, L"0123456789AB", 24, "U2MBN straddle RO dst") == STATUS_ACCESS_VIOLATION &&
              wr == 0x12345678u, "U2MBN straddle RO dst");

        wr = 0x12345678u;
        CHECK(call_mb2un((WCHAR *)ro, 16, &wr, "Hello", 5, "MB2UN RO dst ASCII") == STATUS_ACCESS_VIOLATION && wr == 0x12345678u,
              "MB2UN RO dst ASCII");
        CHECK(call_mb2un(wbuf, 16, (ULONG *)ro, "Hello", 5, "MB2UN RO written") == STATUS_ACCESS_VIOLATION,
              "MB2UN RO written");
        CHECK(call_mb2un(wbuf, 16, &wr, noacc, 2, "MB2UN NOACCESS src") == STATUS_ACCESS_VIOLATION,
              "MB2UN NOACCESS src");
        wr = 0x12345678u;
        CHECK(call_mb2un((WCHAR *)(pages + 4092), 16, &wr, "ABCDEF", 6, "MB2UN straddle RO dst") == STATUS_ACCESS_VIOLATION &&
              wr == 0x12345678u, "MB2UN straddle RO dst");

        VirtualFree(pages, 0, MEM_RELEASE);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

static BOOL call_ft2lft(const FILETIME *in, FILETIME *out, const char *tag)
{
    XMM_GUARD_BEGIN();
    BOOL r = FileTimeToLocalFileTime(in, out);
    XMM_GUARD_END(tag);
    return r;
}

static BOOL call_lft2ft(const FILETIME *in, FILETIME *out, const char *tag)
{
    XMM_GUARD_BEGIN();
    BOOL r = LocalFileTimeToFileTime(in, out);
    XMM_GUARD_END(tag);
    return r;
}

static BOOL call_gcnea(COMPUTER_NAME_FORMAT fmt, char *buf, DWORD *n, const char *tag)
{
    XMM_GUARD_BEGIN();
    BOOL r = GetComputerNameExA(fmt, buf, n);
    XMM_GUARD_END(tag);
    return r;
}

static void test_local_filetime(void)
{
    FILETIME ft, loc, back;
    GetSystemTimeAsFileTime(&ft);

    BOOL ok1 = call_ft2lft(&ft, &loc, "FileTimeToLocalFileTime");
    BOOL ok2 = call_lft2ft(&loc, &back, "LocalFileTimeToFileTime");

    CHECK(ok1 && ok2 && CompareFileTime(&ft, &back) == 0,
          "FileTimeToLocalFileTime/LocalFileTimeToFileTime round-trip");

    /* Multiple timestamps + in-place aliasing (in == out) */
    const uint64_t samples[] = {
        116444736000000000ULL, /* 1970-01-01 */
        132537600000000000ULL, /* 2021-01-01 */
        134000000000000000ULL, /* 2025-08-20 */
    };
    for (size_t i = 0; i < sizeof(samples) / sizeof(samples[0]); i++) {
        FILETIME t0, t1, t2;
        t0.dwLowDateTime = (DWORD)samples[i];
        t0.dwHighDateTime = (DWORD)(samples[i] >> 32);
        BOOL a = call_ft2lft(&t0, &t1, "FileTimeToLocalFileTime sample");
        BOOL b = call_lft2ft(&t1, &t2, "LocalFileTimeToFileTime sample");
        CHECK(a && b && CompareFileTime(&t0, &t2) == 0, "sample %u round-trip", (unsigned)i);

        t1 = t0;
        a = call_ft2lft(&t1, &t1, "FileTimeToLocalFileTime in-place");
        b = call_lft2ft(&t1, &t1, "LocalFileTimeToFileTime in-place");
        CHECK(a && b && CompareFileTime(&t0, &t1) == 0, "sample %u in-place round-trip", (unsigned)i);
    }

    /* Bad / NULL pointers */
    SetLastError(0);
    BOOL r1 = call_lft2ft(NULL, &back, "LocalFileTimeToFileTime NULL in");
    CHECK(!r1 && GetLastError() == ERROR_INVALID_PARAMETER, "LocalFileTimeToFileTime(NULL, &out)");

    SetLastError(0);
    BOOL r2 = call_lft2ft(&loc, NULL, "LocalFileTimeToFileTime NULL out");
    CHECK(!r2 && GetLastError() == ERROR_INVALID_PARAMETER, "LocalFileTimeToFileTime(&in, NULL)");

    SetLastError(0);
    BOOL r3 = call_lft2ft(NULL, NULL, "LocalFileTimeToFileTime NULL both");
    CHECK(!r3 && GetLastError() == ERROR_INVALID_PARAMETER, "LocalFileTimeToFileTime(NULL, NULL)");
}

static void test_get_computer_name_ex_a(void)
{
    COMPUTER_NAME_FORMAT fmts[] = {
        ComputerNameNetBIOS,
        ComputerNameDnsHostname,
        ComputerNameDnsDomain,
        ComputerNamePhysicalDnsFullyQualified,
    };
    for (size_t i = 0; i < sizeof(fmts) / sizeof(fmts[0]); i++) {
        WCHAR wbuf[256];
        DWORD wn = 256;
        CHECK(GetComputerNameExW(fmts[i], wbuf, &wn), "GetComputerNameExW fmt=%d", (int)fmts[i]);
        char exp[1024];
        int exp_len = wn ? WideCharToMultiByte(CP_ACP, 0, wbuf, (int)wn, exp, sizeof(exp) - 1, NULL, NULL) : 0;
        exp[exp_len] = '\0';

        /* Size query with NULL buf */
        DWORD n = 0;
        SetLastError(0);
        BOOL ok = call_gcnea(fmts[i], NULL, &n, "GetComputerNameExA NULL buf");
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA && n == (DWORD)exp_len + 1,
              "GetComputerNameExA fmt=%d NULL buf: ok=%d gle=%lu n=%lu exp=%d",
              (int)fmts[i], ok, (unsigned long)GetLastError(), (unsigned long)n, exp_len + 1);

        /* Too-small buffer (exact length without NUL) */
        char abuf[1024];
        DWORD n_small = (DWORD)exp_len;
        SetLastError(0);
        ok = call_gcnea(fmts[i], abuf, &n_small, "GetComputerNameExA small buf");
        CHECK(!ok && GetLastError() == ERROR_MORE_DATA && n_small == (DWORD)exp_len + 1,
              "GetComputerNameExA fmt=%d small buf: ok=%d n=%lu exp=%d",
              (int)fmts[i], ok, (unsigned long)n_small, exp_len + 1);

        /* Exact-fit buffer */
        memset(abuf, 0x55, sizeof(abuf));
        DWORD n_fit = (DWORD)exp_len + 1;
        ok = call_gcnea(fmts[i], abuf, &n_fit, "GetComputerNameExA exact fit");
        CHECK(ok && n_fit == (DWORD)exp_len && strcmp(abuf, exp) == 0,
              "GetComputerNameExA fmt=%d exact fit: ok=%d n=%lu got='%s' exp='%s'",
              (int)fmts[i], ok, (unsigned long)n_fit, abuf, exp);
    }

    /* Invalid format & NULL n */
    char abuf[64];
    DWORD n = sizeof(abuf);
    SetLastError(0);
    CHECK(!GetComputerNameExA(ComputerNameMax, abuf, &n) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetComputerNameExA invalid format");
    SetLastError(0);
    CHECK(!GetComputerNameExA(ComputerNameNetBIOS, abuf, NULL) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetComputerNameExA NULL n");

    /* RO / NOACCESS *n and buf probing */
    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(ro_page && noacc, "VirtualAlloc RO/NOACCESS for GetComputerNameExA");
    if (ro_page && noacc) {
        DWORD *ro_n_zero = (DWORD *)ro_page;
        DWORD *ro_n_big = (DWORD *)ro_page + 1;
        *ro_n_zero = 0;
        *ro_n_big = 256;
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

        SetLastError(0);
        BOOL ok = call_gcnea(ComputerNameNetBIOS, abuf, (DWORD *)noacc, "GetComputerNameExA NOACCESS n");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetComputerNameExA NOACCESS n");

        SetLastError(0);
        ok = call_gcnea(ComputerNameNetBIOS, NULL, ro_n_zero, "GetComputerNameExA RO n size query");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS, "GetComputerNameExA RO n size query");

        memset(abuf, 0x33, sizeof(abuf));
        SetLastError(0);
        ok = call_gcnea(ComputerNameNetBIOS, abuf, ro_n_big, "GetComputerNameExA RO n valid buf");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS && abuf[0] == 0x33, "GetComputerNameExA RO n valid buf");

        n = 256;
        SetLastError(0);
        ok = call_gcnea(ComputerNameNetBIOS, (char *)ro_page, &n, "GetComputerNameExA RO buf");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS && n == 256, "GetComputerNameExA RO buf");

        n = 256;
        SetLastError(0);
        ok = call_gcnea(ComputerNameNetBIOS, (char *)noacc, &n, "GetComputerNameExA NOACCESS buf");
        CHECK(!ok && GetLastError() == ERROR_NOACCESS && n == 256, "GetComputerNameExA NOACCESS buf");

        VirtualFree(ro_page, 0, MEM_RELEASE);
        VirtualFree(noacc, 0, MEM_RELEASE);
    }
}

int main(void)
{
    test_rtl_convert();
    test_local_filetime();
    test_get_computer_name_ex_a();

    if (g_fails) {
        fprintf(stderr, "TEST_H90_P1_PERF2_1440 FAILED: %ld/%ld checks failed\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H90_P1_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
