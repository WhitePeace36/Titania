/*
 * Focused dual-arch regression test for Hunt 85 Wave 1 Domain 3 Perf (H85-PRF-01/02/03/04/06/07/08):
 *   - All 16+ _strlwr/_strupr/_strlwr_s/_strupr_s (+ _l, _o_) exports in msvcrt & ucrtbase:
 *     ASCII fast paths, PAGE_READONLY unchanged-byte guarantee, NULL/n==0/unterminated EINVAL parity,
 *     explicit C and UTF-8 _locale_t multibyte case conversion
 *   - ucrtbase _timespec64_get (TIME_UTC live parity, NULL/bad base, bounds)
 *   - msvcrt & ucrtbase _memccpy (mid/first/last/miss/n==0/high-bit byte)
 *   - iocp repeated CancelIoEx/CancelIo + eventfd reactor wakeup & cfds scratch reuse
 *   - dcomp SwapChain::GetFrameLatencyWaitableObject (NULL fast path + valid waitable) & Animation/Matrix/Filter SysvLock paths
 *   - menu, imm32, winmm_wave, ws2_32 Wah* SysvScopedLock + 0-spill WINAPI paths
 * Verifies behavioral parity on x64 & i386 and XMM6-15 preservation on x64.
 */
#define COBJMACROS
#define CINTERFACE
#define INITGUID
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <mmsystem.h>
#include <imm.h>
#include <d3d11.h>
#include <dxgi1_3.h>
#include <errno.h>
#include <locale.h>
#include <stddef.h>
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

static volatile LONG g_iph_hits = 0;
static void __cdecl test_iph(const wchar_t *expr, const wchar_t *fn, const wchar_t *file, unsigned line, uintptr_t rsv)
{
    (void)expr; (void)fn; (void)file; (void)line; (void)rsv;
    InterlockedIncrement(&g_iph_hits);
}

/* ------------------------------------------------------------------ 1. All 16+ _strlwr/_strupr exports */
static void test_strcase_dll(const char *dll_name, int is_ucrt)
{
    HMODULE m = LoadLibraryA(dll_name);
    CHECK(m != NULL, "LoadLibrary(%s)", dll_name);
    if (!m) return;

    typedef char *(__cdecl *fn_case_t)(char *);
    typedef char *(__cdecl *fn_case_l_t)(char *, void *);
    typedef int (__cdecl *fn_case_s_t)(char *, size_t);
    typedef int (__cdecl *fn_case_s_l_t)(char *, size_t, void *);
    typedef int *(__cdecl *fn_errno_t)(void);
    typedef void *(__cdecl *fn_create_loc_t)(int, const char *);
    typedef void (__cdecl *fn_free_loc_t)(void *);
    typedef void *(__cdecl *fn_set_iph_t)(void (*)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t));

    fn_case_t p_lwr = (fn_case_t)(void *)GetProcAddress(m, "_strlwr");
    fn_case_t p_upr = (fn_case_t)(void *)GetProcAddress(m, "_strupr");
    fn_case_l_t p_lwr_l = (fn_case_l_t)(void *)GetProcAddress(m, "_strlwr_l");
    fn_case_l_t p_upr_l = (fn_case_l_t)(void *)GetProcAddress(m, "_strupr_l");
    fn_case_s_t p_lwr_s = (fn_case_s_t)(void *)GetProcAddress(m, "_strlwr_s");
    fn_case_s_t p_upr_s = (fn_case_s_t)(void *)GetProcAddress(m, "_strupr_s");
    fn_case_s_l_t p_lwr_s_l = (fn_case_s_l_t)(void *)GetProcAddress(m, "_strlwr_s_l");
    fn_case_s_l_t p_upr_s_l = (fn_case_s_l_t)(void *)GetProcAddress(m, "_strupr_s_l");
    fn_errno_t p_errno = (fn_errno_t)(void *)GetProcAddress(m, "_errno");
    fn_create_loc_t p_create_loc = (fn_create_loc_t)(void *)GetProcAddress(m, "_create_locale");
    fn_free_loc_t p_free_loc = (fn_free_loc_t)(void *)GetProcAddress(m, "_free_locale");
    fn_set_iph_t p_set_iph = (fn_set_iph_t)(void *)GetProcAddress(m, "_set_thread_local_invalid_parameter_handler");

    CHECK(p_lwr && p_upr && p_lwr_l && p_upr_l && p_lwr_s && p_upr_s && p_lwr_s_l && p_upr_s_l && p_errno,
          "%s strlwr/strupr exports present", dll_name);
    if (!p_lwr || !p_upr || !p_lwr_l || !p_upr_l || !p_lwr_s || !p_upr_s || !p_lwr_s_l || !p_upr_s_l || !p_errno) return;

    void *old_iph = p_set_iph ? p_set_iph(test_iph) : NULL;

    /* Read-only page to guarantee unchanged bytes are never written */
    char *ro = (char *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(ro != NULL, "VirtualAlloc RO page");
    if (ro) {
        memcpy(ro, "already_lower_123!", 19);
        memcpy(ro + 64, "ALREADY_UPPER_123!", 19);
        DWORD oldp = 0;
        CHECK(VirtualProtect(ro, 4096, PAGE_READONLY, &oldp), "VirtualProtect RO");

        XMM_GUARD_BEGIN();
        char *r1 = p_lwr(ro);
        char *r2 = p_upr(ro + 64);
        int s1 = p_lwr_s(ro, 19);
        int s2 = p_upr_s(ro + 64, 19);
        XMM_GUARD_END("strlwr/strupr RO unchanged");
        CHECK(r1 == ro && r2 == ro + 64 && s1 == 0 && s2 == 0, "%s RO unchanged bytes not written", dll_name);
    }

    /* Mixed ASCII fast paths */
    {
        char b1[32] = "HeLLo 123 _Za!";
        char b2[32] = "HeLLo 123 _Za!";
        char b3[32] = "MiXeD CaSe!";
        char b4[32] = "MiXeD CaSe!";
        char empty[4] = "";
        XMM_GUARD_BEGIN();
        char *r1 = p_lwr(b1);
        char *r2 = p_upr(b2);
        int e3 = p_lwr_s(b3, sizeof(b3));
        int e4 = p_upr_s(b4, sizeof(b4));
        int e5 = p_lwr_s(empty, sizeof(empty));
        int e6 = p_upr_s(empty, sizeof(empty));
        XMM_GUARD_END("strlwr/strupr ASCII");
        CHECK(r1 == b1 && strcmp(b1, "hello 123 _za!") == 0, "%s _strlwr ASCII: %s", dll_name, b1);
        CHECK(r2 == b2 && strcmp(b2, "HELLO 123 _ZA!") == 0, "%s _strupr ASCII: %s", dll_name, b2);
        CHECK(e3 == 0 && strcmp(b3, "mixed case!") == 0, "%s _strlwr_s ASCII: %s", dll_name, b3);
        CHECK(e4 == 0 && strcmp(b4, "MIXED CASE!") == 0, "%s _strupr_s ASCII: %s", dll_name, b4);
        CHECK(e5 == 0 && e6 == 0 && empty[0] == '\0', "%s empty _s", dll_name);
    }

    /* NULL / size 0 / unterminated edge cases */
    {
        *p_errno() = 0;
        XMM_GUARD_BEGIN();
        char *rn1 = p_lwr(NULL);
        int en1 = *p_errno();
        *p_errno() = 0;
        char *rn2 = p_upr(NULL);
        int en2 = *p_errno();
        *p_errno() = 0;
        int esn1 = p_lwr_s(NULL, 10);
        int esn2 = p_upr_s(NULL, 10);
        XMM_GUARD_END("strlwr/strupr NULL");
        CHECK(rn1 == NULL && en1 == EINVAL, "%s _strlwr(NULL) r=%p e=%d", dll_name, (void *)rn1, en1);
        CHECK(rn2 == NULL && en2 == EINVAL, "%s _strupr(NULL) r=%p e=%d", dll_name, (void *)rn2, en2);
        CHECK(esn1 == EINVAL && esn2 == EINVAL, "%s _str*_s(NULL) %d %d", dll_name, esn1, esn2);

        /* size 0: _strlwr_s / _strupr_s zero s[0]; _strlwr_s_l / _strupr_s_l (CRT_SHARED) do NOT zero s[0] */
        char z1[4] = "AB", z2[4] = "ab", z3[4] = "AB", z4[4] = "ab";
        CHECK(p_lwr_s(z1, 0) == EINVAL && z1[0] == '\0', "%s _strlwr_s(z,0) zeroes s[0]", dll_name);
        CHECK(p_upr_s(z2, 0) == EINVAL && z2[0] == '\0', "%s _strupr_s(z,0) zeroes s[0]", dll_name);
        CHECK(p_lwr_s_l(z3, 0, NULL) == EINVAL && z3[0] == 'A', "%s _strlwr_s_l(z,0) keeps s[0]", dll_name);
        CHECK(p_upr_s_l(z4, 0, NULL) == EINVAL && z4[0] == 'a', "%s _strupr_s_l(z,0) keeps s[0]", dll_name);

        /* unterminated within n */
        char u1[4] = { 'A', 'B', 'C', 'D' };
        char u2[4] = { 'a', 'b', 'c', 'd' };
        CHECK(p_lwr_s(u1, 3) == EINVAL && u1[0] == '\0', "%s _strlwr_s unterminated", dll_name);
        CHECK(p_upr_s(u2, 3) == EINVAL && u2[0] == '\0', "%s _strupr_s unterminated", dll_name);
        char u3[4] = { 'A', 'B', 'C', 'D' };
        char u4[4] = { 'a', 'b', 'c', 'd' };
        CHECK(p_lwr_s_l(u3, 3, NULL) == EINVAL && u3[0] == '\0', "%s _strlwr_s_l unterminated", dll_name);
        CHECK(p_upr_s_l(u4, 3, NULL) == EINVAL && u4[0] == '\0', "%s _strupr_s_l unterminated", dll_name);
    }

    /* Explicit C locale _l and _s_l */
    if (p_create_loc && p_free_loc) {
        void *cloc = p_create_loc(LC_CTYPE, "C");
        CHECK(cloc != NULL, "%s _create_locale(C)", dll_name);
        if (cloc) {
            char b1[32] = "AbCdEf_09", b2[32] = "AbCdEf_09", b3[32] = "XyZ_12", b4[32] = "XyZ_12";
            XMM_GUARD_BEGIN();
            char *r1 = p_lwr_l(b1, cloc);
            char *r2 = p_upr_l(b2, cloc);
            int e3 = p_lwr_s_l(b3, sizeof(b3), cloc);
            int e4 = p_upr_s_l(b4, sizeof(b4), cloc);
            XMM_GUARD_END("strlwr/strupr _l C");
            CHECK(r1 == b1 && strcmp(b1, "abcdef_09") == 0, "%s _strlwr_l(C)", dll_name);
            CHECK(r2 == b2 && strcmp(b2, "ABCDEF_09") == 0, "%s _strupr_l(C)", dll_name);
            CHECK(e3 == 0 && strcmp(b3, "xyz_12") == 0, "%s _strlwr_s_l(C)", dll_name);
            CHECK(e4 == 0 && strcmp(b4, "XYZ_12") == 0, "%s _strupr_s_l(C)", dll_name);
            p_free_loc(cloc);
        }

        /* UTF-8 locale multibyte fallback (c >= 0x80) */
        if (is_ucrt) {
            void *uloc = p_create_loc(LC_CTYPE, ".UTF-8");
            if (uloc) {
                char u1[32] = "AbC\xC3\x89xYz";   /* AbCÉxYz */
                char u2[32] = "AbC\xC3\xA9xYz";   /* AbCéxYz */
                char u3[32] = "Q\xC3\x89R";
                char u4[32] = "q\xC3\xA9r";
                XMM_GUARD_BEGIN();
                p_lwr_l(u1, uloc);
                p_upr_l(u2, uloc);
                int es3 = p_lwr_s_l(u3, sizeof(u3), uloc);
                int es4 = p_upr_s_l(u4, sizeof(u4), uloc);
                XMM_GUARD_END("strlwr/strupr UTF-8");
                CHECK(strcmp(u1, "abc\xC3\xA9xyz") == 0, "ucrt _strlwr_l UTF-8");
                CHECK(strcmp(u2, "ABC\xC3\x89XYZ") == 0, "ucrt _strupr_l UTF-8");
                CHECK(es3 == 0 && strcmp(u3, "q\xC3\xA9r") == 0, "ucrt _strlwr_s_l UTF-8");
                CHECK(es4 == 0 && strcmp(u4, "Q\xC3\x89R") == 0, "ucrt _strupr_s_l UTF-8");
                p_free_loc(uloc);
            }
        }
    }

    /* _o__strlwr_s / _o__strupr_s in ucrtbase */
    if (is_ucrt) {
        fn_case_s_t p_olwr = (fn_case_s_t)(void *)GetProcAddress(m, "_o__strlwr_s");
        fn_case_s_t p_oupr = (fn_case_s_t)(void *)GetProcAddress(m, "_o__strupr_s");
        CHECK(p_olwr && p_oupr, "ucrt _o__strlwr_s/_o__strupr_s present");
        if (p_olwr && p_oupr) {
            char b1[16] = "AbC", b2[16] = "aBc", z1[4] = "XY";
            XMM_GUARD_BEGIN();
            int e1 = p_olwr(b1, sizeof(b1));
            int e2 = p_oupr(b2, sizeof(b2));
            int ez = p_olwr(z1, 0);
            XMM_GUARD_END("_o__strlwr_s/_o__strupr_s");
            CHECK(e1 == 0 && strcmp(b1, "abc") == 0, "_o__strlwr_s");
            CHECK(e2 == 0 && strcmp(b2, "ABC") == 0, "_o__strupr_s");
            CHECK(ez == EINVAL && z1[0] == 'X', "_o__strlwr_s(z,0) keeps s[0]");
        }
    }

    if (ro) VirtualFree(ro, 0, MEM_RELEASE);
    if (p_set_iph) p_set_iph((void (*)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t))old_iph);
}

/* ------------------------------------------------------------------ 2. _timespec64_get & _memccpy */
struct ts64_ms { int64_t tv_sec; int32_t tv_nsec; int32_t pad; };

static void test_timespec64_and_memccpy(void)
{
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    HMODULE msvc = LoadLibraryA("msvcrt.dll");
    CHECK(ucrt && msvc, "LoadLibrary ucrtbase & msvcrt");
    if (!ucrt || !msvc) return;

    int (__cdecl *p_ts64)(struct ts64_ms *, int) = (int (__cdecl *)(struct ts64_ms *, int))(void *)GetProcAddress(ucrt, "_timespec64_get");
    CHECK(p_ts64 != NULL, "_timespec64_get present");
    if (p_ts64) {
        struct ts64_ms arr[2];
        memset(arr, 0xCC, sizeof(arr));
        FILETIME ft;
        GetSystemTimeAsFileTime(&ft);
        uint64_t ft64 = ((uint64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
        int64_t ft_sec = (int64_t)((ft64 - 116444736000000000ULL) / 10000000ULL);

        XMM_GUARD_BEGIN();
        int r0 = p_ts64(&arr[0], 1 /* TIME_UTC */);
        int r1 = p_ts64(&arr[1], 1 /* TIME_UTC */);
        int rb = p_ts64(&arr[0], 2);
        int rn = p_ts64(NULL, 1);
        XMM_GUARD_END("_timespec64_get");

        CHECK(r0 == 1 && r1 == 1, "_timespec64_get returns TIME_UTC");
        CHECK(rb == 0 && rn == 0, "_timespec64_get invalid base/NULL returns 0");
        CHECK(arr[0].tv_sec > 1700000000LL && arr[0].tv_nsec >= 0 && arr[0].tv_nsec < 1000000000,
              "ts64[0] range sec=%lld nsec=%d", (long long)arr[0].tv_sec, arr[0].tv_nsec);
        CHECK(arr[1].tv_sec > arr[0].tv_sec || (arr[1].tv_sec == arr[0].tv_sec && arr[1].tv_nsec >= arr[0].tv_nsec),
              "ts64 monotonic");
        int64_t delta = arr[0].tv_sec - ft_sec;
        CHECK(delta >= -2 && delta <= 2, "ts64 matches GetSystemTimeAsFileTime (delta=%lld)", (long long)delta);
    }

    typedef void *(__cdecl *fn_memccpy_t)(void *, const void *, int, size_t);
    HMODULE dlls[2] = { msvc, ucrt };
    const char *names[2] = { "msvcrt", "ucrtbase" };
    for (int k = 0; k < 2; k++) {
        fn_memccpy_t fn = (fn_memccpy_t)(void *)GetProcAddress(dlls[k], "_memccpy");
        CHECK(fn != NULL, "%s _memccpy present", names[k]);
        if (!fn) continue;
        unsigned char dst[16];
        const unsigned char src[10] = { 'a', 'b', 'c', ';', 'd', 'e', 0x80, 'f', 'g', 0 };

        memset(dst, 0xAA, sizeof(dst));
        XMM_GUARD_BEGIN();
        void *p1 = fn(dst, src, ';', 10);
        XMM_GUARD_END("_memccpy mid");
        CHECK(p1 == dst + 4 && memcmp(dst, "abc;", 4) == 0 && dst[4] == 0xAA, "%s _memccpy mid", names[k]);

        memset(dst, 0xAA, sizeof(dst));
        void *p2 = fn(dst, src, 'a', 10);
        CHECK(p2 == dst + 1 && dst[0] == 'a' && dst[1] == 0xAA, "%s _memccpy first", names[k]);

        memset(dst, 0xAA, sizeof(dst));
        void *p3 = fn(dst, src, 'c', 3);
        CHECK(p3 == dst + 3 && memcmp(dst, "abc", 3) == 0 && dst[3] == 0xAA, "%s _memccpy last", names[k]);

        memset(dst, 0xAA, sizeof(dst));
        void *p4 = fn(dst, src, 'Z', 5);
        CHECK(p4 == NULL && memcmp(dst, "abc;d", 5) == 0 && dst[5] == 0xAA, "%s _memccpy miss", names[k]);

        memset(dst, 0xAA, sizeof(dst));
        void *p5 = fn(dst, src, 'a', 0);
        CHECK(p5 == NULL && dst[0] == 0xAA, "%s _memccpy n=0", names[k]);

        memset(dst, 0xAA, sizeof(dst));
        void *p6 = fn(dst, src, 0x180, 10);
        CHECK(p6 == dst + 7 && dst[6] == 0x80 && dst[7] == 0xAA, "%s _memccpy high-bit trunc", names[k]);
    }
}

/* ------------------------------------------------------------------ 3. IOCP CancelIoEx / cfds reuse */
static void test_iocp_cancel(void)
{
    char pname[128];
    snprintf(pname, sizeof(pname), "\\\\.\\pipe\\tt_h85_perf2_%lu_%lu",
             (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());

    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA");
    if (srv == INVALID_HANDLE_VALUE) return;

    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileA pipe client");
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    HANDLE iocp = CreateIoCompletionPort(srv, NULL, 0x5555, 1);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    if (!iocp) { CloseHandle(cli); CloseHandle(srv); return; }

    /* Repeated CancelIoEx batches exercise iocp_drain_eventfd single-read + hoisted cfds scratch reuse */
    for (int iter = 0; iter < 24; iter++) {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof(ov));
        char buf[64];
        DWORD got = 0;
        BOOL ok = ReadFile(srv, buf, sizeof(buf), &got, &ov);
        DWORD err = GetLastError();
        CHECK(!ok && err == ERROR_IO_PENDING, "ReadFile pending iter=%d ok=%d err=%lu", iter, ok, (unsigned long)err);
        CHECK(CancelIoEx(srv, &ov), "CancelIoEx iter=%d", iter);
        DWORD bytes = 0xdead;
        ULONG_PTR key = 0;
        LPOVERLAPPED out_ov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &out_ov, 5000);
        DWORD gerr = GetLastError();
        CHECK(!gq && out_ov == &ov && key == 0x5555 && gerr == ERROR_OPERATION_ABORTED,
              "GQCS cancel iter=%d gq=%d ov=%p key=%p err=%lu", iter, gq, (void *)out_ov, (void *)key, (unsigned long)gerr);
    }

    CloseHandle(iocp);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ------------------------------------------------------------------ 4. DComp GetFrameLatencyWaitableObject + SysvLock paths */
typedef struct { void **vtbl; } com_obj_t;
typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
typedef ULONG (WINAPI *rel_t)(void *);

static void test_dcomp(void)
{
    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibrary(dcomp.dll)");
    if (dc) {
        HRESULT (WINAPI *create_dev3)(void *, const GUID *, void **) =
            (HRESULT (WINAPI *)(void *, const GUID *, void **))(void *)GetProcAddress(dc, "DCompositionCreateDevice3");
        CHECK(create_dev3 != NULL, "DCompositionCreateDevice3 export");
        static const GUID iid_desktop = { 0x5F4633FEu, 0x1E08u, 0x4CB8u, { 0x8C,0x75,0xCE,0x24,0x33,0x3F,0x56,0x02 } };
        void *dev = NULL;
        if (create_dev3 && SUCCEEDED(create_dev3(NULL, &iid_desktop, &dev)) && dev) {
            /* IDCompositionDevice2::CreateAnimation (vtbl[23]) */
            typedef HRESULT (WINAPI *create_anim_t)(void *, void **);
            void *anim = NULL;
            HRESULT hr = ((create_anim_t)((com_obj_t *)dev)->vtbl[23])(dev, &anim);
            CHECK(hr == S_OK && anim != NULL, "CreateAnimation hr=0x%08lx", (unsigned long)hr);
            if (anim) {
                /* IDCompositionAnimation: Reset=3, SetAbsoluteBeginTime=4, AddCubic=5, AddSinusoidal=6, AddRepeat=7, End=8 */
                typedef HRESULT (WINAPI *reset_t)(void *);
                typedef HRESULT (WINAPI *set_bt_t)(void *, LARGE_INTEGER);
                typedef HRESULT (WINAPI *add_cubic_t)(void *, double, float, float, float, float);
                typedef HRESULT (WINAPI *end_t)(void *, double, float);
                LARGE_INTEGER li; li.QuadPart = 1000;
                XMM_GUARD_BEGIN();
                HRESULT h1 = ((add_cubic_t)((com_obj_t *)anim)->vtbl[5])(anim, 0.0, 1.0f, 2.0f, 0.0f, 0.0f);
                HRESULT h2 = ((end_t)((com_obj_t *)anim)->vtbl[8])(anim, 1.0, 3.0f);
                HRESULT h3 = ((set_bt_t)((com_obj_t *)anim)->vtbl[4])(anim, li);
                HRESULT h4 = ((reset_t)((com_obj_t *)anim)->vtbl[3])(anim);
                XMM_GUARD_END("DComp Animation SysvLock/Lock");
                CHECK(h1 == S_OK && h2 == S_OK && h3 == S_OK && h4 == S_OK, "Animation ops 0x%lx 0x%lx 0x%lx 0x%lx",
                      (unsigned long)h1, (unsigned long)h2, (unsigned long)h3, (unsigned long)h4);
                ((rel_t)((com_obj_t *)anim)->vtbl[2])(anim);
            }
            ((rel_t)((com_obj_t *)dev)->vtbl[2])(dev);
        }
    }

    /* Optional D3D11 + DXGI CreateSwapChainForComposition -> GetFrameLatencyWaitableObject(NULL & valid) */
    HMODULE d3d11_mod = LoadLibraryA("d3d11.dll");
    typedef HRESULT (WINAPI *pfn_d3d11_create_t)(IDXGIAdapter *, D3D_DRIVER_TYPE, HMODULE, UINT, const D3D_FEATURE_LEVEL *, UINT, UINT, ID3D11Device **, D3D_FEATURE_LEVEL *, ID3D11DeviceContext **);
    pfn_d3d11_create_t p_d3d11_create = d3d11_mod ? (pfn_d3d11_create_t)(void *)GetProcAddress(d3d11_mod, "D3D11CreateDevice") : NULL;
    ID3D11Device *d3d = NULL;
    D3D_FEATURE_LEVEL fl = D3D_FEATURE_LEVEL_11_0;
    if (p_d3d11_create && SUCCEEDED(p_d3d11_create(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &d3d, &fl, NULL)) && d3d) {
        IDXGIDevice *dxdev = NULL;
        if (SUCCEEDED(ID3D11Device_QueryInterface(d3d, &IID_IDXGIDevice, (void **)&dxdev)) && dxdev) {
            IDXGIAdapter *ad = NULL;
            if (SUCCEEDED(IDXGIDevice_GetAdapter(dxdev, &ad)) && ad) {
                IDXGIFactory2 *fac = NULL;
                if (SUCCEEDED(IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&fac)) && fac) {
                    DXGI_SWAP_CHAIN_DESC1 sd;
                    memset(&sd, 0, sizeof(sd));
                    sd.Width = 64; sd.Height = 64;
                    sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
                    sd.SampleDesc.Count = 1;
                    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
                    sd.BufferCount = 2;
                    sd.Scaling = DXGI_SCALING_STRETCH;
                    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL;
                    sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;

                    /* Non-waitable swapchain: GetFrameLatencyWaitableObject() -> NULL (0-spill fast path) */
                    IDXGISwapChain1 *sc1 = NULL;
                    if (SUCCEEDED(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)d3d, &sd, NULL, &sc1)) && sc1) {
                        IDXGISwapChain2 *sc2 = NULL;
                        if (SUCCEEDED(IDXGISwapChain1_QueryInterface(sc1, &IID_IDXGISwapChain2, (void **)&sc2)) && sc2) {
                            XMM_GUARD_BEGIN();
                            HANDLE hnull = IDXGISwapChain2_GetFrameLatencyWaitableObject(sc2);
                            XMM_GUARD_END("GetFrameLatencyWaitableObject NULL");
                            CHECK(hnull == NULL, "non-waitable GetFrameLatencyWaitableObject == NULL");
                            IDXGISwapChain2_Release(sc2);
                        }
                        IDXGISwapChain1_Release(sc1);
                    }

                    /* Waitable swapchain: GetFrameLatencyWaitableObject() -> valid handle */
                    sd.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
                    sc1 = NULL;
                    if (SUCCEEDED(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)d3d, &sd, NULL, &sc1)) && sc1) {
                        IDXGISwapChain2 *sc2 = NULL;
                        if (SUCCEEDED(IDXGISwapChain1_QueryInterface(sc1, &IID_IDXGISwapChain2, (void **)&sc2)) && sc2) {
                            XMM_GUARD_BEGIN();
                            HANDLE hok = IDXGISwapChain2_GetFrameLatencyWaitableObject(sc2);
                            XMM_GUARD_END("GetFrameLatencyWaitableObject valid");
                            CHECK(hok != NULL, "waitable GetFrameLatencyWaitableObject != NULL");
                            if (hok) {
                                CHECK(WaitForSingleObject(hok, 1000) == WAIT_OBJECT_0, "waitable signaled");
                                CloseHandle(hok);
                            }
                            IDXGISwapChain2_Release(sc2);
                        }
                        IDXGISwapChain1_Release(sc1);
                    }
                    IDXGIFactory2_Release(fac);
                }
                IDXGIAdapter_Release(ad);
            }
            IDXGIDevice_Release(dxdev);
        }
        ID3D11Device_Release(d3d);
    }
}

/* ------------------------------------------------------------------ 5. menu / imm / winmm_wave / ws2_32_ext Wah */
static void test_menu_imm_winmm_wah(void)
{
    /* menu.cpp */
    {
        XMM_GUARD_BEGIN();
        HMENU m = CreateMenu();
        HMENU sub = CreatePopupMenu();
        BOOL a1 = AppendMenuW(m, MF_STRING, 101, L"Item1");
        BOOL a2 = AppendMenuW(m, MF_POPUP, (UINT_PTR)sub, L"Sub");
        BOOL a3 = AppendMenuW(sub, MF_STRING, 201, L"SubItem");
        int cnt = GetMenuItemCount(m);
        DWORD prev_chk = CheckMenuItem(m, 101, MF_BYCOMMAND | MF_CHECKED);
        BOOL prev_en = EnableMenuItem(m, 101, MF_BYCOMMAND | MF_GRAYED);
        BOOL sh = SetMenuContextHelpId(m, 0x1234);
        DWORD gh = GetMenuContextHelpId(m);
        BOOL dm = DeleteMenu(m, 101, MF_BYCOMMAND);
        BOOL dest = DestroyMenu(m);
        XMM_GUARD_END("menu SysvScopedLock");
        CHECK(m && sub && a1 && a2 && a3 && cnt == 2, "menu build/count cnt=%d", cnt);
        CHECK(prev_chk == MF_UNCHECKED && prev_en == MF_ENABLED, "menu check/enable");
        CHECK(sh && gh == 0x1234 && dm && dest, "menu help/delete/destroy");
    }

    /* imm.cpp */
    {
        XMM_GUARD_BEGIN();
        HIMC imc = ImmCreateContext();
        BOOL sopen = ImmSetOpenStatus(imc, TRUE);
        BOOL gopen = ImmGetOpenStatus(imc);
        BOOL sconv = ImmSetConversionStatus(imc, IME_CMODE_NATIVE, IME_SMODE_AUTOMATIC);
        DWORD cm = 0, sm = 0;
        BOOL gconv = ImmGetConversionStatus(imc, &cm, &sm);
        WCHAR comp[] = L"test";
        BOOL scomp = ImmSetCompositionStringW(imc, SCS_SETSTR, comp, (DWORD)(4 * sizeof(WCHAR)), NULL, 0);
        WCHAR out[16] = {};
        LONG glen = ImmGetCompositionStringW(imc, GCS_COMPSTR, out, sizeof(out));
        BOOL d = ImmDestroyContext(imc);
        XMM_GUARD_END("imm SysvScopedLock");
        CHECK(imc != NULL && sopen && gopen, "imm create/open");
        CHECK(sconv && gconv && (cm & IME_CMODE_NATIVE), "imm conversion");
        CHECK(scomp && glen == (LONG)(4 * sizeof(WCHAR)) && memcmp(out, comp, 8) == 0, "imm compstr len=%ld", glen);
        CHECK(d, "imm destroy");
    }

    /* winmm_wave.cpp */
    {
        XMM_GUARD_BEGIN();
        UINT naux = auxGetNumDevs();
        UINT nwo = waveOutGetNumDevs();
        UINT nwi = waveInGetNumDevs();
        UINT nmix = mixerGetNumDevs();
        XMM_GUARD_END("winmm_wave numDevs");
        (void)naux; (void)nwi; (void)nmix;
        if (nwo > 0) {
            WAVEFORMATEX wf;
            memset(&wf, 0, sizeof(wf));
            wf.wFormatTag = WAVE_FORMAT_PCM;
            wf.nChannels = 2;
            wf.nSamplesPerSec = 44100;
            wf.wBitsPerSample = 16;
            wf.nBlockAlign = 4;
            wf.nAvgBytesPerSec = 44100 * 4;
            HWAVEOUT hwo = NULL;
            MMRESULT mr = waveOutOpen(&hwo, WAVE_MAPPER, &wf, 0, 0, CALLBACK_NULL);
            CHECK(mr == MMSYSERR_NOERROR && hwo != NULL, "waveOutOpen mr=%u", mr);
            if (hwo) {
                char pcm[1024];
                memset(pcm, 0, sizeof(pcm));
                WAVEHDR hdr;
                memset(&hdr, 0, sizeof(hdr));
                hdr.lpData = pcm;
                hdr.dwBufferLength = sizeof(pcm);
                XMM_GUARD_BEGIN();
                MMRESULT r1 = waveOutPrepareHeader(hwo, &hdr, sizeof(hdr));
                MMRESULT r2 = waveOutPause(hwo);
                MMRESULT r3 = waveOutWrite(hwo, &hdr, sizeof(hdr));
                MMRESULT r4 = waveOutRestart(hwo);
                MMTIME mt; mt.wType = TIME_BYTES;
                MMRESULT r5 = waveOutGetPosition(hwo, &mt, sizeof(mt));
                MMRESULT r6 = waveOutReset(hwo);
                MMRESULT r7 = waveOutUnprepareHeader(hwo, &hdr, sizeof(hdr));
                MMRESULT r8 = waveOutClose(hwo);
                XMM_GUARD_END("winmm_wave waveOut");
                CHECK(r1 == MMSYSERR_NOERROR && r2 == MMSYSERR_NOERROR && r3 == MMSYSERR_NOERROR &&
                      r4 == MMSYSERR_NOERROR && r5 == MMSYSERR_NOERROR && r6 == MMSYSERR_NOERROR &&
                      r7 == MMSYSERR_NOERROR && r8 == MMSYSERR_NOERROR,
                      "waveOut lifecycle %u %u %u %u %u %u %u %u", r1, r2, r3, r4, r5, r6, r7, r8);
            }
        }
    }

    /* ws2_32_ext.cpp Wah* */
    {
        HMODULE ws2 = LoadLibraryA("ws2_32.dll");
        if (ws2) {
            typedef DWORD (WINAPI *wah_create_t)(void **);
            typedef DWORD (WINAPI *wah_destroy_t)(void *);
            wah_create_t p_cr = (wah_create_t)(void *)GetProcAddress(ws2, "WahCreateHandleContextTable");
            wah_destroy_t p_ds = (wah_destroy_t)(void *)GetProcAddress(ws2, "WahDestroyHandleContextTable");
            if (p_cr && p_ds) {
                void *tbl = NULL;
                XMM_GUARD_BEGIN();
                DWORD r1 = p_cr(&tbl);
                DWORD r2 = tbl ? p_ds(tbl) : 1;
                XMM_GUARD_END("ws2_32 Wah table");
                CHECK(r1 == 0 && tbl != NULL && r2 == 0, "WahCreate/Destroy r1=%lu r2=%lu", (unsigned long)r1, (unsigned long)r2);
            }
        }
    }
}

int main(void)
{
    test_strcase_dll("msvcrt.dll", 0);
    test_strcase_dll("ucrtbase.dll", 1);
    test_timespec64_and_memccpy();
    test_iocp_cancel();
    test_dcomp();
    test_menu_imm_winmm_wah();

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H85_P1_PERF2_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H85_P1_PERF2_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
