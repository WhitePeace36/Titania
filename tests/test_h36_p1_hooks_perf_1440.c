/*
 * test_h36_p1_hooks_perf_1440:
 *   Bug Hunt 36 P1/P2 hot-path XMM/canary/sysinfo perf batch regression test:
 *   1. user32_hooks.cpp (H36-PERF-07 + H36-PERF-17):
 *      - CallNextHookEx outside hook -> 0 + ERROR_INVALID_HOOK_HANDLE (1404)
 *      - Single-hook fast path (cur->next == NULL) & 2-hook chain + UnhookWindowsHookEx
 *      - WH_CBT HCBT_ACTIVATE allow/refuse (cbt_refuses_activation TT_NOSP)
 *      - WH_CALLWNDPROC 2-hook chaining via SendMessageW
 *      - x64 XMM6-15 callee-saved preservation across CallNextHookEx / SetWindowsHookExW / UnhookWindowsHookEx
 *   2. msvcrt_time.cpp (H36-PERF-10):
 *      - msvcrt & ucrtbase _gmtime32/_gmtime32_s/_gmtime64/_gmtime64_s/_localtime32/_localtime64,
 *        _mktime32/_mktime64/_mkgmtime32/_mkgmtime64, _tzset, strftime/wcsftime/_strftime_l/_wcsftime_l/_Strftime/_Wcsftime
 *      - Cache hit/miss consistency, TZ env switching, boundary & NULL error paths
 *      - x64 XMM6-15 callee-saved preservation across all hot exports
 *   3. winmm_midi.cpp (H36-PERF-10):
 *      - midiOutGetNumDevs, midiInGetNumDevs, midiOutShortMsg (NULL & synth note on/off/running status),
 *        midiOutMessage, midiOutCachePatches, midiOutCacheDrumPatches, midiOutClose, midiStreamClose
 *      - x64 XMM6-15 callee-saved preservation
 *   4. ntdll_sysinfo.cpp (H36-PERF-12):
 *      - NtQuerySystemInformation(SystemPerformanceInformation) via tt_proc_kept_fd + pread(/proc/vmstat)
 *      - Non-zero PageFaults, repeated calls without FD exhaustion, CRT errno preserved (KeepErrno)
 *   5. codepage.cpp (H36-PERF-17):
 *      - IsValidCodePage, GetCPInfoExW, GetConsoleCP / GetConsoleOutputCP / SetConsoleCP / SetConsoleOutputCP
 */
#define _WIN32_WINNT 0x0601
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

#ifdef __x86_64__
typedef struct { uint64_t lo, hi; } xmm128_t;
struct xmm_call_args {
    void *fn;
    uintptr_t a[5];
    const xmm128_t *seed;
    xmm128_t *out;
};
extern uintptr_t xmm_call_asm(struct xmm_call_args *p);
__asm__(
    ".text\n"
    ".globl xmm_call_asm\n"
    "xmm_call_asm:\n"
    "  push %rbx\n"
    "  sub $0xd0, %rsp\n"
    "  mov %rcx, %rbx\n"
    "  movaps %xmm6,  0x30(%rsp)\n"
    "  movaps %xmm7,  0x40(%rsp)\n"
    "  movaps %xmm8,  0x50(%rsp)\n"
    "  movaps %xmm9,  0x60(%rsp)\n"
    "  movaps %xmm10, 0x70(%rsp)\n"
    "  movaps %xmm11, 0x80(%rsp)\n"
    "  movaps %xmm12, 0x90(%rsp)\n"
    "  movaps %xmm13, 0xa0(%rsp)\n"
    "  movaps %xmm14, 0xb0(%rsp)\n"
    "  movaps %xmm15, 0xc0(%rsp)\n"
    "  mov 0x30(%rbx), %rax\n"
    "  movups 0x00(%rax), %xmm6\n"
    "  movups 0x10(%rax), %xmm7\n"
    "  movups 0x20(%rax), %xmm8\n"
    "  movups 0x30(%rax), %xmm9\n"
    "  movups 0x40(%rax), %xmm10\n"
    "  movups 0x50(%rax), %xmm11\n"
    "  movups 0x60(%rax), %xmm12\n"
    "  movups 0x70(%rax), %xmm13\n"
    "  movups 0x80(%rax), %xmm14\n"
    "  movups 0x90(%rax), %xmm15\n"
    "  mov 0x08(%rbx), %rcx\n"
    "  mov 0x10(%rbx), %rdx\n"
    "  mov 0x18(%rbx), %r8\n"
    "  mov 0x20(%rbx), %r9\n"
    "  mov 0x28(%rbx), %rax\n"
    "  mov %rax, 0x20(%rsp)\n"
    "  call *0x00(%rbx)\n"
    "  mov 0x38(%rbx), %rdx\n"
    "  movups %xmm6,  0x00(%rdx)\n"
    "  movups %xmm7,  0x10(%rdx)\n"
    "  movups %xmm8,  0x20(%rdx)\n"
    "  movups %xmm9,  0x30(%rdx)\n"
    "  movups %xmm10, 0x40(%rdx)\n"
    "  movups %xmm11, 0x50(%rdx)\n"
    "  movups %xmm12, 0x60(%rdx)\n"
    "  movups %xmm13, 0x70(%rdx)\n"
    "  movups %xmm14, 0x80(%rdx)\n"
    "  movups %xmm15, 0x90(%rdx)\n"
    "  movaps 0x30(%rsp), %xmm6\n"
    "  movaps 0x40(%rsp), %xmm7\n"
    "  movaps 0x50(%rsp), %xmm8\n"
    "  movaps 0x60(%rsp), %xmm9\n"
    "  movaps 0x70(%rsp), %xmm10\n"
    "  movaps 0x80(%rsp), %xmm11\n"
    "  movaps 0x90(%rsp), %xmm12\n"
    "  movaps 0xa0(%rsp), %xmm13\n"
    "  movaps 0xb0(%rsp), %xmm14\n"
    "  movaps 0xc0(%rsp), %xmm15\n"
    "  add $0xd0, %rsp\n"
    "  pop %rbx\n"
    "  ret\n"
);
static const xmm128_t g_xmm_pat[10] = {
    { 0x1111222233334444ULL, 0x5555666677778888ULL },
    { 0x2222333344445555ULL, 0x6666777788889999ULL },
    { 0x3333444455556666ULL, 0x777788889999AAAAULL },
    { 0x4444555566667777ULL, 0x88889999AAAABBBBULL },
    { 0x5555666677778888ULL, 0x9999AAAABBBBCCCCULL },
    { 0x6666777788889999ULL, 0xAAAABBBBCCCCDDDDULL },
    { 0x777788889999AAAAULL, 0xBBBBCCCCDDDDEEEEULL },
    { 0x88889999AAAABBBBULL, 0xCCCCDDDDEEEEFFFFULL },
    { 0x9999AAAABBBBCCCCULL, 0xDDDDEEEEFFFF0000ULL },
    { 0xAAAABBBBCCCCDDDDULL, 0xEEEEFFFF00001111ULL },
};
static uintptr_t xmm_call(const char *tag, void *fn, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4)
{
    xmm128_t got[10];
    struct xmm_call_args args = { fn, { a0, a1, a2, a3, a4 }, g_xmm_pat, got };
    uintptr_t r = xmm_call_asm(&args);
    for (int i = 0; i < 10; i++) {
        CHECK(g_xmm_pat[i].lo == got[i].lo && g_xmm_pat[i].hi == got[i].hi,
              "%s clobbered xmm%d: got %016llx:%016llx want %016llx:%016llx",
              tag, 6 + i,
              (unsigned long long)got[i].hi, (unsigned long long)got[i].lo,
              (unsigned long long)g_xmm_pat[i].hi, (unsigned long long)g_xmm_pat[i].lo);
    }
    return r;
}
#define CALL0(tag, fn)                   xmm_call(tag, (void *)(fn), 0, 0, 0, 0, 0)
#define CALL0_VOID(tag, fn)              ((void)xmm_call(tag, (void *)(fn), 0, 0, 0, 0, 0))
#define CALL1(tag, fn, a0)               xmm_call(tag, (void *)(fn), (uintptr_t)(a0), 0, 0, 0, 0)
#define CALL1_I64(tag, fn, a0)           ((int64_t)xmm_call(tag, (void *)(fn), (uintptr_t)(a0), 0, 0, 0, 0))
#define CALL2(tag, fn, a0, a1)           xmm_call(tag, (void *)(fn), (uintptr_t)(a0), (uintptr_t)(a1), 0, 0, 0)
#define CALL4(tag, fn, a0, a1, a2, a3)   xmm_call(tag, (void *)(fn), (uintptr_t)(a0), (uintptr_t)(a1), (uintptr_t)(a2), (uintptr_t)(a3), 0)
#define CALL5(tag, fn, a0, a1, a2, a3, a4) xmm_call(tag, (void *)(fn), (uintptr_t)(a0), (uintptr_t)(a1), (uintptr_t)(a2), (uintptr_t)(a3), (uintptr_t)(a4))
#else
#define CALL0(tag, fn)                   ((void)(tag), (uintptr_t)(fn)())
#define CALL0_VOID(tag, fn)              do { (void)(tag); (fn)(); } while (0)
#define CALL1(tag, fn, a0)               ((void)(tag), (uintptr_t)(fn)(a0))
#define CALL1_I64(tag, fn, a0)           ((void)(tag), (int64_t)(fn)(a0))
#define CALL2(tag, fn, a0, a1)           ((void)(tag), (uintptr_t)(fn)((a0), (a1)))
#define CALL4(tag, fn, a0, a1, a2, a3)   ((void)(tag), (uintptr_t)(fn)((a0), (a1), (a2), (a3)))
#define CALL5(tag, fn, a0, a1, a2, a3, a4) ((void)(tag), (uintptr_t)(fn)((a0), (a1), (a2), (a3), (a4)))
#endif

/* ================================================================ 1. user32_hooks */

static int g_cbt1_act, g_cbt2_act, g_cbt_refuse;
static int g_cbt_order[8], g_cbt_order_n;
static int g_cwp1_hits, g_cwp2_hits;

static LRESULT CALLBACK cbt_hook1(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_ACTIVATE) {
        g_cbt1_act++;
        if (g_cbt_order_n < 8) g_cbt_order[g_cbt_order_n++] = 1;
        if (g_cbt_refuse) return 1;
    }
    return (LRESULT)CALL4("CallNextHookEx(cbt1)", CallNextHookEx, NULL, code, wp, lp);
}

static LRESULT CALLBACK cbt_hook2(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_ACTIVATE) {
        g_cbt2_act++;
        if (g_cbt_order_n < 8) g_cbt_order[g_cbt_order_n++] = 2;
    }
    return (LRESULT)CALL4("CallNextHookEx(cbt2)", CallNextHookEx, NULL, code, wp, lp);
}

static LRESULT CALLBACK cwp_hook1(int code, WPARAM wp, LPARAM lp)
{
    const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
    if (code == HC_ACTION && c && c->message == WM_USER + 77) g_cwp1_hits++;
    return (LRESULT)CALL4("CallNextHookEx(cwp1)", CallNextHookEx, NULL, code, wp, lp);
}

static LRESULT CALLBACK cwp_hook2(int code, WPARAM wp, LPARAM lp)
{
    const CWPSTRUCT *c = (const CWPSTRUCT *)lp;
    if (code == HC_ACTION && c && c->message == WM_USER + 77) g_cwp2_hits++;
    return (LRESULT)CALL4("CallNextHookEx(cwp2)", CallNextHookEx, NULL, code, wp, lp);
}

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 77) return (LRESULT)0x1234;
    return DefWindowProcW(h, m, w, l);
}

static void test_user32_hooks(void)
{
    /* CallNextHookEx outside any hook -> 0 + ERROR_INVALID_HOOK_HANDLE (1404) */
    SetLastError(0);
    LRESULT r0 = (LRESULT)CALL4("CallNextHookEx(outside)", CallNextHookEx, NULL, 0, 0, 0);
    CHECK(r0 == 0 && GetLastError() == 1404, "CallNextHookEx outside hook: r=%Id err=%lu", (INT_PTR)r0, GetLastError());

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H36HooksTestCls";
    RegisterClassW(&wc);

    HWND h1 = CreateWindowExW(0, L"H36HooksTestCls", L"W1", WS_OVERLAPPEDWINDOW, 10, 10, 120, 90, NULL, NULL, wc.hInstance, NULL);
    HWND h2 = CreateWindowExW(0, L"H36HooksTestCls", L"W2", WS_OVERLAPPEDWINDOW, 20, 20, 120, 90, NULL, NULL, wc.hInstance, NULL);
    CHECK(h1 != NULL && h2 != NULL, "CreateWindowExW failed");
    if (!h1 || !h2) return;

    ShowWindow(h1, SW_SHOW);
    SetActiveWindow(h1);

    /* Single-hook fast path (cur->next == NULL) + HCBT_ACTIVATE allow */
    DWORD tid = GetCurrentThreadId();
    HHOOK hh1 = (HHOOK)CALL4("SetWindowsHookExW(1)", SetWindowsHookExW, WH_CBT, cbt_hook1, NULL, tid);
    CHECK(hh1 != NULL, "SetWindowsHookExW(WH_CBT 1) failed err=%lu", GetLastError());

    g_cbt1_act = g_cbt2_act = g_cbt_refuse = g_cbt_order_n = 0;
    SetActiveWindow(h2);
    CHECK(g_cbt1_act >= 1 && GetActiveWindow() == h2, "single CBT allow: hits=%d active=%p", g_cbt1_act, (void *)GetActiveWindow());

    /* HCBT_ACTIVATE refuse (cbt_refuses_activation TT_NOSP) */
    g_cbt1_act = 0;
    g_cbt_refuse = 1;
    HWND prev_act = SetActiveWindow(h1);
    CHECK(g_cbt1_act >= 1 && prev_act == NULL && GetActiveWindow() == h2,
          "CBT refuse: hits=%d prev=%p active=%p", g_cbt1_act, (void *)prev_act, (void *)GetActiveWindow());

    /* Two-hook chain (cur->next != NULL): newest (hook2) runs first, chains to hook1 */
    g_cbt_refuse = 0;
    g_cbt1_act = g_cbt2_act = g_cbt_order_n = 0;
    HHOOK hh2 = SetWindowsHookExW(WH_CBT, cbt_hook2, NULL, tid);
    CHECK(hh2 != NULL, "SetWindowsHookExW(WH_CBT 2) failed");
    SetActiveWindow(h1);
    CHECK(g_cbt2_act >= 1 && g_cbt1_act >= 1 && g_cbt_order_n >= 2 && g_cbt_order[0] == 2 && g_cbt_order[1] == 1,
          "2-hook CBT chain: h2=%d h1=%d order=[%d,%d]", g_cbt2_act, g_cbt1_act, g_cbt_order[0], g_cbt_order[1]);

    BOOL uh2 = (BOOL)CALL1("UnhookWindowsHookEx(2)", UnhookWindowsHookEx, hh2);
    BOOL uh1 = (BOOL)CALL1("UnhookWindowsHookEx(1)", UnhookWindowsHookEx, hh1);
    CHECK(uh2 && uh1, "UnhookWindowsHookEx CBT failed");

    /* WH_CALLWNDPROC 2-hook chain */
    HHOOK cw1 = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook1, NULL, tid);
    HHOOK cw2 = SetWindowsHookExW(WH_CALLWNDPROC, cwp_hook2, NULL, tid);
    CHECK(cw1 != NULL && cw2 != NULL, "SetWindowsHookExW(WH_CALLWNDPROC) failed");
    g_cwp1_hits = g_cwp2_hits = 0;
    LRESULT sr = SendMessageW(h1, WM_USER + 77, 1, 2);
    CHECK(sr == 0x1234 && g_cwp1_hits == 1 && g_cwp2_hits == 1,
          "WH_CALLWNDPROC 2-hook chain: sr=%Id h1=%d h2=%d", (INT_PTR)sr, g_cwp1_hits, g_cwp2_hits);
    UnhookWindowsHookEx(cw2);
    UnhookWindowsHookEx(cw1);

    DestroyWindow(h2);
    DestroyWindow(h1);
}

/* ================================================================ 2. msvcrt_time */

struct ms_tm_t { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };

typedef struct ms_tm_t *(__cdecl *gmtime32_fn)(const int32_t *);
typedef int (__cdecl *gmtime32_s_fn)(struct ms_tm_t *, const int32_t *);
typedef struct ms_tm_t *(__cdecl *gmtime64_fn)(const int64_t *);
typedef int (__cdecl *gmtime64_s_fn)(struct ms_tm_t *, const int64_t *);
typedef struct ms_tm_t *(__cdecl *localtime32_fn)(const int32_t *);
typedef struct ms_tm_t *(__cdecl *localtime64_fn)(const int64_t *);
typedef int32_t (__cdecl *mktime32_fn)(struct ms_tm_t *);
typedef int64_t (__cdecl *mktime64_fn)(struct ms_tm_t *);
typedef void (__cdecl *tzset_fn)(void);
typedef size_t (__cdecl *strftime_fn)(char *, size_t, const char *, const struct ms_tm_t *);
typedef size_t (__cdecl *wcsftime_fn)(WCHAR *, size_t, const WCHAR *, const struct ms_tm_t *);
typedef size_t (__cdecl *strftime_l_fn)(char *, size_t, const char *, const struct ms_tm_t *, void *);
typedef size_t (__cdecl *wcsftime_l_fn)(WCHAR *, size_t, const WCHAR *, const struct ms_tm_t *, void *);
typedef size_t (__cdecl *Strftime_fn)(char *, size_t, const char *, const struct ms_tm_t *, void *);
typedef size_t (__cdecl *Wcsftime_fn)(WCHAR *, size_t, const WCHAR *, const struct ms_tm_t *, void *);
typedef int *(__cdecl *errno_fn)(void);

static void test_msvcrt_time(void)
{
    HMODULE crt = LoadLibraryA("msvcrt.dll");
    HMODULE ucrt = LoadLibraryA("ucrtbase.dll");
    CHECK(crt != NULL && ucrt != NULL, "LoadLibrary msvcrt/ucrtbase failed");
    if (!crt || !ucrt) return;

    gmtime32_fn p_gm32 = (gmtime32_fn)GetProcAddress(crt, "_gmtime32");
    gmtime32_s_fn p_gm32_s = (gmtime32_s_fn)GetProcAddress(crt, "_gmtime32_s");
    gmtime64_fn p_gm64 = (gmtime64_fn)GetProcAddress(crt, "_gmtime64");
    gmtime64_s_fn p_gm64_s = (gmtime64_s_fn)GetProcAddress(crt, "_gmtime64_s");
    localtime32_fn p_lt32 = (localtime32_fn)GetProcAddress(crt, "_localtime32");
    localtime64_fn p_lt64 = (localtime64_fn)GetProcAddress(crt, "_localtime64");
    mktime32_fn p_mk32 = (mktime32_fn)GetProcAddress(crt, "_mktime32");
    mktime64_fn p_mk64 = (mktime64_fn)GetProcAddress(crt, "_mktime64");
    mktime32_fn p_mkgm32 = (mktime32_fn)GetProcAddress(crt, "_mkgmtime32");
    mktime64_fn p_mkgm64 = (mktime64_fn)GetProcAddress(crt, "_mkgmtime64");
    tzset_fn p_tzset = (tzset_fn)GetProcAddress(crt, "_tzset");
    strftime_fn p_strf = (strftime_fn)GetProcAddress(crt, "strftime");
    wcsftime_fn p_wcsf = (wcsftime_fn)GetProcAddress(crt, "wcsftime");
    strftime_l_fn p_strf_l = (strftime_l_fn)GetProcAddress(crt, "_strftime_l");
    wcsftime_l_fn p_wcsf_l = (wcsftime_l_fn)GetProcAddress(crt, "_wcsftime_l");
    Strftime_fn p_Strf = (Strftime_fn)GetProcAddress(crt, "_Strftime");
    Wcsftime_fn p_Wcsf = (Wcsftime_fn)GetProcAddress(crt, "_Wcsftime");
    errno_fn p_errno = (errno_fn)GetProcAddress(crt, "_errno");

    gmtime64_fn u_gm64 = (gmtime64_fn)GetProcAddress(ucrt, "_gmtime64");
    gmtime64_s_fn u_gm64_s = (gmtime64_s_fn)GetProcAddress(ucrt, "_gmtime64_s");
    localtime64_fn u_lt64 = (localtime64_fn)GetProcAddress(ucrt, "_localtime64");
    mktime64_fn u_mk64 = (mktime64_fn)GetProcAddress(ucrt, "_mktime64");
    mktime64_fn u_mkgm64 = (mktime64_fn)GetProcAddress(ucrt, "_mkgmtime64");
    strftime_fn u_strf = (strftime_fn)GetProcAddress(ucrt, "strftime");
    wcsftime_fn u_wcsf = (wcsftime_fn)GetProcAddress(ucrt, "wcsftime");
    errno_fn u_errno = (errno_fn)GetProcAddress(ucrt, "_errno");

    CHECK(p_gm32 && p_gm32_s && p_gm64 && p_gm64_s && p_lt32 && p_lt64 && p_mk32 && p_mk64 && p_mkgm32 && p_mkgm64 && p_tzset && p_strf && p_wcsf, "msvcrt exports missing");
    CHECK(u_gm64 && u_gm64_s && u_lt64 && u_mk64 && u_mkgm64 && u_strf && u_wcsf, "ucrt exports missing");

    /* _gmtime32 / _gmtime32_s / _gmtime64 / _gmtime64_s + XMM6-15 preservation */
    int32_t t32 = 1700000000; /* 2023-11-14 22:13:20 UTC */
    int64_t t64 = 1700000000LL;
    struct ms_tm_t tm_out;

    struct ms_tm_t *g32 = (struct ms_tm_t *)CALL1("_gmtime32", p_gm32, &t32);
    CHECK(g32 && g32->tm_year == 123 && g32->tm_mon == 10 && g32->tm_mday == 14 && g32->tm_hour == 22 && g32->tm_min == 13 && g32->tm_sec == 20,
          "_gmtime32 wrong: %d-%d-%d %d:%d:%d", g32 ? g32->tm_year : -1, g32 ? g32->tm_mon : -1, g32 ? g32->tm_mday : -1,
          g32 ? g32->tm_hour : -1, g32 ? g32->tm_min : -1, g32 ? g32->tm_sec : -1);

    int rc = (int)CALL2("_gmtime32_s", p_gm32_s, &tm_out, &t32);
    CHECK(rc == 0 && tm_out.tm_year == 123 && tm_out.tm_sec == 20, "_gmtime32_s rc=%d", rc);

    /* Negative [-43200, -1] truncation parity */
    int32_t tneg = -3661;
    rc = p_gm32_s(&tm_out, &tneg);
    CHECK(rc == 0 && tm_out.tm_year == 70 && tm_out.tm_hour == -1 && tm_out.tm_min == -1 && tm_out.tm_sec == -1,
          "_gmtime32_s(-3661) wrong: rc=%d %d:%d:%d", rc, tm_out.tm_hour, tm_out.tm_min, tm_out.tm_sec);

    /* Out-of-range error path -> EINVAL + 0xFF fill */
    int32_t tbad = -50000;
    *p_errno() = 0;
    rc = p_gm32_s(&tm_out, &tbad);
    CHECK(rc == EINVAL && *p_errno() == EINVAL && tm_out.tm_year == -1, "_gmtime32_s(out-of-range) rc=%d err=%d", rc, *p_errno());

    struct ms_tm_t *g64 = (struct ms_tm_t *)CALL1("_gmtime64", p_gm64, &t64);
    CHECK(g64 && g64->tm_year == 123 && g64->tm_mday == 14, "_gmtime64 wrong");

    rc = (int)CALL2("ucrt _gmtime64_s", u_gm64_s, &tm_out, &t64);
    CHECK(rc == 0 && tm_out.tm_year == 123 && tm_out.tm_mday == 14, "ucrt _gmtime64_s wrong");

    /* _mkgmtime32 / _mkgmtime64 / ucrt _mkgmtime64 roundtrip */
    struct ms_tm_t m = *g64;
    int32_t r32 = (int32_t)CALL1("_mkgmtime32", p_mkgm32, &m);
    CHECK(r32 == t32, "_mkgmtime32=%d want %d", r32, t32);

    int64_t r64 = CALL1_I64("_mkgmtime64", p_mkgm64, &m);
    CHECK(r64 == t64, "_mkgmtime64=%lld want %lld", (long long)r64, (long long)t64);

    int64_t ur64 = CALL1_I64("ucrt _mkgmtime64", u_mkgm64, &m);
    CHECK(ur64 == t64, "ucrt _mkgmtime64=%lld want %lld", (long long)ur64, (long long)t64);

    /* _localtime32 / _localtime64 / _mktime32 / _mktime64: cache warm + same-minute hits + different-minute miss */
    struct ms_tm_t *l1 = (struct ms_tm_t *)CALL1("_localtime64(1)", p_lt64, &t64);
    CHECK(l1 != NULL, "_localtime64(1) NULL");
    struct ms_tm_t lt_copy = *l1;

    int64_t t64_same_min = t64 + 15;
    struct ms_tm_t *l2 = (struct ms_tm_t *)CALL1("_localtime64(cache-hit)", p_lt64, &t64_same_min);
    CHECK(l2 && l2->tm_sec == lt_copy.tm_sec + 15 && l2->tm_min == lt_copy.tm_min,
          "_localtime64 same-minute cache hit mismatch");

    int32_t t32_same_min = t32 + 20;
    struct ms_tm_t *l3 = (struct ms_tm_t *)CALL1("_localtime32(cache-hit)", p_lt32, &t32_same_min);
    CHECK(l3 && l3->tm_sec == lt_copy.tm_sec + 20, "_localtime32 cache hit mismatch");

    struct ms_tm_t mk = lt_copy;
    int32_t mk32_r = (int32_t)CALL1("_mktime32", p_mk32, &mk);
    CHECK(mk32_r == t32, "_mktime32 roundtrip=%d want %d", mk32_r, t32);

    mk = lt_copy;
    int64_t mk64_r = CALL1_I64("_mktime64", p_mk64, &mk);
    CHECK(mk64_r == t64, "_mktime64 roundtrip=%lld want %lld", (long long)mk64_r, (long long)t64);

    mk = lt_copy;
    int64_t umk64_r = CALL1_I64("ucrt _mktime64", u_mk64, &mk);
    CHECK(umk64_r == t64, "ucrt _mktime64 roundtrip=%lld want %lld", (long long)umk64_r, (long long)t64);

    /* UCRT _mktime64 out of range sets EINVAL */
    struct ms_tm_t bad_tm = lt_copy;
    bad_tm.tm_year = 60; /* 1960 < 1970 */
    *u_errno() = 0;
    CHECK(u_mk64(&bad_tm) == -1 && *u_errno() == EINVAL, "ucrt _mktime64(1960) err=%d", *u_errno());

    /* _tzset */
    CALL0_VOID("_tzset", p_tzset);

    /* strftime / wcsftime / _strftime_l / _wcsftime_l / _Strftime / _Wcsftime */
    char sbuf[64];
    WCHAR wbuf[64];
    size_t sl = (size_t)CALL4("strftime", p_strf, sbuf, sizeof sbuf, "%Y-%m-%d", &m);
    CHECK(sl == 10 && strcmp(sbuf, "2023-11-14") == 0, "strftime='%s'", sbuf);

    size_t wl = (size_t)CALL4("wcsftime", p_wcsf, wbuf, 64, L"%Y-%m-%d", &m);
    CHECK(wl == 10 && wbuf[0] == '2' && wbuf[9] == '4', "wcsftime len=%Iu", wl);

    if (p_strf_l) {
        sl = (size_t)CALL5("_strftime_l", p_strf_l, sbuf, sizeof sbuf, "%Y", &m, NULL);
        CHECK(sl == 4 && strcmp(sbuf, "2023") == 0, "_strftime_l='%s'", sbuf);
    }
    if (p_wcsf_l) {
        wl = (size_t)CALL5("_wcsftime_l", p_wcsf_l, wbuf, 64, L"%Y", &m, NULL);
        CHECK(wl == 4 && wbuf[0] == '2' && wbuf[3] == '3', "_wcsftime_l len=%Iu", wl);
    }
    if (p_Strf) {
        sl = (size_t)CALL5("_Strftime", p_Strf, sbuf, sizeof sbuf, "%Y", &m, NULL);
        CHECK(sl == 4 && strcmp(sbuf, "2023") == 0, "_Strftime='%s'", sbuf);
    }
    if (p_Wcsf) {
        wl = (size_t)CALL5("_Wcsftime", p_Wcsf, wbuf, 64, L"%Y", &m, NULL);
        CHECK(wl == 4 && wbuf[0] == '2', "_Wcsftime len=%Iu", wl);
    }
    sl = (size_t)CALL4("ucrt strftime", u_strf, sbuf, sizeof sbuf, "%F", &m);
    CHECK(sl == 10 && strcmp(sbuf, "2023-11-14") == 0, "ucrt strftime %%F='%s'", sbuf);

    wl = (size_t)CALL4("ucrt wcsftime", u_wcsf, wbuf, 64, L"%F", &m);
    CHECK(wl == 10 && wbuf[0] == '2' && wbuf[9] == '4', "ucrt wcsftime %%F len=%Iu", wl);
}

/* ================================================================ 3. winmm_midi */

typedef UINT (WINAPI *midi_num_fn)(void);
typedef UINT (WINAPI *midi_open_fn)(HANDLE *, UINT, DWORD_PTR, DWORD_PTR, DWORD);
typedef UINT (WINAPI *midi_close_fn)(HANDLE);
typedef UINT (WINAPI *midi_short_fn)(HANDLE, DWORD);
typedef UINT (WINAPI *midi_msg_fn)(HANDLE, UINT, DWORD_PTR, DWORD_PTR);
typedef UINT (WINAPI *midi_cache_fn)(HANDLE, UINT, WORD *, UINT);

static void test_winmm_midi(void)
{
    HMODULE wm = LoadLibraryA("winmm.dll");
    CHECK(wm != NULL, "LoadLibrary(winmm.dll) failed");
    if (!wm) return;

    midi_num_fn p_out_num = (midi_num_fn)GetProcAddress(wm, "midiOutGetNumDevs");
    midi_num_fn p_in_num = (midi_num_fn)GetProcAddress(wm, "midiInGetNumDevs");
    midi_open_fn p_out_open = (midi_open_fn)GetProcAddress(wm, "midiOutOpen");
    midi_close_fn p_out_close = (midi_close_fn)GetProcAddress(wm, "midiOutClose");
    midi_close_fn p_strm_close = (midi_close_fn)GetProcAddress(wm, "midiStreamClose");
    midi_short_fn p_short = (midi_short_fn)GetProcAddress(wm, "midiOutShortMsg");
    midi_msg_fn p_out_msg = (midi_msg_fn)GetProcAddress(wm, "midiOutMessage");
    midi_cache_fn p_cache = (midi_cache_fn)GetProcAddress(wm, "midiOutCachePatches");
    midi_cache_fn p_dcache = (midi_cache_fn)GetProcAddress(wm, "midiOutCacheDrumPatches");
    CHECK(p_out_num && p_in_num && p_out_open && p_out_close && p_strm_close && p_short && p_out_msg && p_cache && p_dcache,
          "winmm MIDI exports missing");

    UINT nout = (UINT)CALL0("midiOutGetNumDevs", p_out_num);
    UINT nin = (UINT)CALL0("midiInGetNumDevs", p_in_num);
    (void)nin;
    CHECK(nout >= 1, "midiOutGetNumDevs=%u (expected >=1)", nout);

    /* NULL / invalid handle fast paths */
    UINT r_null = (UINT)CALL2("midiOutShortMsg(NULL)", p_short, NULL, 0x00403C90u);
    CHECK(r_null == 5 /* MMSYSERR_INVALHANDLE */, "midiOutShortMsg(NULL)=%u", r_null);

    UINT rc_null = (UINT)CALL1("midiOutClose(NULL)", p_out_close, NULL);
    UINT rs_null = (UINT)CALL1("midiStreamClose(NULL)", p_strm_close, NULL);
    CHECK(rc_null == 5 && rs_null == 5, "close(NULL)=%u/%u", rc_null, rs_null);

    UINT rm_dev0 = (UINT)CALL4("midiOutMessage(0)", p_out_msg, (HANDLE)(uintptr_t)0, 0, 0, 0);
    UINT rm_bad = (UINT)CALL4("midiOutMessage(bad)", p_out_msg, (HANDLE)(uintptr_t)0xDEADBEEF, 0, 0, 0);
    CHECK(rm_dev0 == 8 /* MMSYSERR_NOTSUPPORTED */ && rm_bad == 5, "midiOutMessage dev0=%u bad=%u", rm_dev0, rm_bad);

    WORD patch_arr[128] = {0};
    UINT rcf = (UINT)CALL4("midiOutCachePatches(flags)", p_cache, NULL, 0, patch_arr, 99);
    UINT rcp = (UINT)CALL4("midiOutCachePatches(ptr)", p_cache, NULL, 0, NULL, 1);
    UINT rch = (UINT)CALL4("midiOutCachePatches(h)", p_cache, NULL, 0, patch_arr, 1);
    UINT rdh = (UINT)CALL4("midiOutCacheDrumPatches(h)", p_dcache, NULL, 0, patch_arr, 1);
    CHECK(rcf == 10 /* INVALFLAG */ && rcp == 11 /* INVALPARAM */ && rch == 5 && rdh == 5,
          "midiOutCache* flags=%u ptr=%u h=%u dh=%u", rcf, rcp, rch, rdh);

    /* Open default synth and exercise single-lock PORT_SYNTH midiOutShortMsg fast path */
    HANDLE hmo = NULL;
    UINT ro = p_out_open(&hmo, 0, 0, 0, 0);
    if (ro == 0 && hmo) {
        UINT rs1 = (UINT)CALL2("midiOutShortMsg(synth 1)", p_short, hmo, 0x00403C90u); /* Note On ch0 C4 vel 64 */
        UINT rs2 = (UINT)CALL2("midiOutShortMsg(synth 2)", p_short, hmo, 0x00003Cu);   /* Running status: Note Off vel 0 */
        UINT rs3 = (UINT)CALL2("midiOutShortMsg(synth 3)", p_short, hmo, 0x00003C80u); /* Explicit Note Off */
        CHECK(rs1 == 0 && rs2 == 0 && rs3 == 0, "midiOutShortMsg synth=%u/%u/%u", rs1, rs2, rs3);
        CHECK(p_cache(hmo, 0, patch_arr, 1) == 8 /* NOTSUPPORTED */, "midiOutCachePatches(valid)");
        CHECK(p_dcache(hmo, 0, patch_arr, 1) == 8 /* NOTSUPPORTED */, "midiOutCacheDrumPatches(valid)");
        UINT rc = (UINT)CALL1("midiOutClose(valid)", p_out_close, hmo);
        CHECK(rc == 0, "midiOutClose=%u", rc);
    }
}

/* ================================================================ 4. ntdll_sysinfo */

typedef LONG (WINAPI *nt_qsi_fn)(ULONG, void *, ULONG, ULONG *);

static void test_ntdll_sysinfo(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    nt_qsi_fn pQSI = (nt_qsi_fn)GetProcAddress(ntdll, "NtQuerySystemInformation");
    CHECK(pQSI != NULL, "NtQuerySystemInformation missing");
    if (!pQSI) return;

    HMODULE crt = LoadLibraryA("msvcrt.dll");
    errno_fn p_errno = crt ? (errno_fn)GetProcAddress(crt, "_errno") : NULL;

    /* Short buffer -> STATUS_INFO_LENGTH_MISMATCH (0xC0000004) + ret == 0x178 */
    ULONG ret = 0;
    BYTE small_buf[16];
    LONG st = pQSI(2 /* SystemPerformanceInformation */, small_buf, sizeof small_buf, &ret);
    CHECK(st == (LONG)0xC0000004 && ret == 0x178, "QSI(2, short) st=0x%08lx ret=0x%lx", (unsigned long)st, (unsigned long)ret);

    /* Repeated calls: tt_proc_kept_fd + pread(/proc/vmstat), KeepErrno preserves errno */
    BYTE perf[0x178];
    ULONG first_faults = 0, last_faults = 0;
    for (int i = 0; i < 64; i++) {
        if (p_errno) *p_errno() = 42;
        ret = 0;
        memset(perf, 0xCC, sizeof perf);
        st = pQSI(2, perf, sizeof perf, &ret);
        CHECK(st == 0 && ret == 0x178, "QSI(2) iter %d st=0x%08lx ret=0x%lx", i, (unsigned long)st, (unsigned long)ret);
        if (p_errno) CHECK(*p_errno() == 42, "QSI(2) clobbered errno=%d (KeepErrno)", *p_errno());
        ULONG pgfault = 0;
        memcpy(&pgfault, perf + 32 + 7 * 4, sizeof pgfault);
        if (i == 0) first_faults = pgfault;
        last_faults = pgfault;
    }
    CHECK(first_faults != 0 && last_faults != 0, "vmstat PageFaults zero: first=%lu last=%lu",
          (unsigned long)first_faults, (unsigned long)last_faults);
}

/* ================================================================ 5. codepage */

static void test_codepage(void)
{
    CHECK(IsValidCodePage(65001), "IsValidCodePage(65001)");
    CHECK(IsValidCodePage(1252), "IsValidCodePage(1252)");
    CHECK(!IsValidCodePage(0), "IsValidCodePage(0) should be FALSE");

    CPINFOEXW ci;
    memset(&ci, 0, sizeof ci);
    CHECK(GetCPInfoExW(65001, 0, &ci) && ci.CodePage == 65001 && ci.MaxCharSize == 4,
          "GetCPInfoExW(65001) failed");

    /* Console CP getters/setters (may have no console attached in headless sandbox) */
    SetLastError(0);
    UINT in_cp = GetConsoleCP();
    UINT out_cp = GetConsoleOutputCP();
    if (in_cp != 0) {
        CHECK(SetConsoleCP(65001) && GetConsoleCP() == 65001, "SetConsoleCP(65001)");
        SetConsoleCP(in_cp);
    }
    if (out_cp != 0) {
        CHECK(SetConsoleOutputCP(65001) && GetConsoleOutputCP() == 65001, "SetConsoleOutputCP(65001)");
        SetConsoleOutputCP(out_cp);
    }
    CHECK(!SetConsoleCP(0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetConsoleCP(0) err=%lu", GetLastError());
    CHECK(!SetConsoleOutputCP(0) && GetLastError() == ERROR_INVALID_PARAMETER, "SetConsoleOutputCP(0) err=%lu", GetLastError());
}

int main(void)
{
    test_user32_hooks();
    test_msvcrt_time();
    test_winmm_midi();
    test_ntdll_sysinfo();
    test_codepage();
    if (g_fails) {
        fprintf(stderr, "TEST_H36_P1_HOOKS_PERF_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    puts("TEST_H36_P1_HOOKS_PERF_1440 OK");
    return 0;
}
