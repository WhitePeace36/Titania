/*
 * Focused dual-arch regression test for Bug Hunt 89 P2 H89-PRF-04:
 *   - user32_window tt_GetTopWindow 0-spill fast path (BB0=0 ALL=0 XMM6-15):
 *     GetTopWindow(NULL), GetTopWindow(GetDesktopWindow()), GetTopWindow(msg_root),
 *     GetTopWindow(parent) child Z-order & SetWindowPos updates, childless parent,
 *     invalid / destroyed HWND ERROR_INVALID_WINDOW_HANDLE parity, and x64 XMM6-15
 *     callee-saved register preservation across fast and cold paths.
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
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

static HWND call_get_top_xmm(HWND h, const char *tag)
{
    XMM_GUARD_BEGIN();
    HWND r = GetTopWindow(h);
    XMM_GUARD_END(tag);
    return r;
}

int main(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H89Prf04TopWinCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW");

    HWND desk = GetDesktopWindow();
    CHECK(desk != NULL, "GetDesktopWindow");

    /* Invalid handles (cold foreign/invalid path + GLE + XMM6-15) */
    SetLastError(0);
    HWND bad_r = call_get_top_xmm((HWND)(ULONG_PTR)0xdead0, "invalid HWND");
    CHECK(bad_r == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "invalid HWND 0xdead0");

    SetLastError(0);
    HWND msg_sent = call_get_top_xmm(HWND_MESSAGE, "HWND_MESSAGE sentinel");
    CHECK(msg_sent == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "HWND_MESSAGE sentinel");

    /* Top-level Z-order: NULL vs GetDesktopWindow() */
    HWND t1 = CreateWindowExW(0, wc.lpszClassName, L"t1", WS_OVERLAPPEDWINDOW, 10, 10, 120, 90, NULL, NULL, wc.hInstance, NULL);
    HWND t2 = CreateWindowExW(0, wc.lpszClassName, L"t2", WS_OVERLAPPEDWINDOW, 20, 20, 120, 90, NULL, NULL, wc.hInstance, NULL);
    CHECK(t1 && t2, "create top-level windows");

    CHECK(SetWindowPos(t1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "t1 HWND_TOP");
    HWND top_null = call_get_top_xmm(NULL, "GetTopWindow(NULL) t1");
    HWND top_desk = call_get_top_xmm(desk, "GetTopWindow(desk) t1");
    CHECK(top_null == t1, "GetTopWindow(NULL) == t1 (got %p, want %p)", (void *)top_null, (void *)t1);
    CHECK(top_desk == t1, "GetTopWindow(desk) == t1 (got %p, want %p)", (void *)top_desk, (void *)t1);

    CHECK(SetWindowPos(t2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "t2 HWND_TOP");
    CHECK(call_get_top_xmm(NULL, "GetTopWindow(NULL) t2") == t2, "GetTopWindow(NULL) == t2");
    CHECK(call_get_top_xmm(desk, "GetTopWindow(desk) t2") == t2, "GetTopWindow(desk) == t2");

    CHECK(SetWindowPos(t1, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "t1 HWND_TOPMOST");
    CHECK(call_get_top_xmm(NULL, "GetTopWindow(NULL) t1 topmost") == t1, "GetTopWindow(NULL) == t1 topmost");
    CHECK(SetWindowPos(t1, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "t1 HWND_NOTOPMOST");
    CHECK(SetWindowPos(t1, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "t1 HWND_BOTTOM");
    CHECK(call_get_top_xmm(NULL, "GetTopWindow(NULL) after t1 bottom") == t2, "GetTopWindow(NULL) == t2 after t1 bottom");

    /* Message-only windows: excluded from NULL/desktop, returned via message root */
    HWND m1 = CreateWindowExW(0, wc.lpszClassName, L"m1", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    HWND m2 = CreateWindowExW(0, wc.lpszClassName, L"m2", 0, 0, 0, 0, 0, HWND_MESSAGE, NULL, wc.hInstance, NULL);
    CHECK(m1 && m2, "create message-only windows");
    HWND msg_root = GetAncestor(m1, GA_PARENT);
    CHECK(msg_root != NULL && msg_root != desk, "message root HWND");
    CHECK(call_get_top_xmm(NULL, "GetTopWindow(NULL) excludes msg-only") == t2, "GetTopWindow(NULL) still t2");
    CHECK(SetWindowPos(m2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "m2 HWND_TOP");
    CHECK(call_get_top_xmm(msg_root, "GetTopWindow(msg_root) m2") == m2, "GetTopWindow(msg_root) == m2");
    CHECK(SetWindowPos(m1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "m1 HWND_TOP");
    CHECK(call_get_top_xmm(msg_root, "GetTopWindow(msg_root) m1") == m1, "GetTopWindow(msg_root) == m1");

    /* Childless parent -> NULL (cold foreign-child fallback + XMM6-15) */
    CHECK(call_get_top_xmm(t1, "childless parent t1") == NULL, "GetTopWindow(childless t1) == NULL");

    /* Child Z-order under parent t1 */
    HWND c1 = CreateWindowExW(0, wc.lpszClassName, L"c1", WS_CHILD, 0, 0, 20, 20, t1, (HMENU)(ULONG_PTR)1, wc.hInstance, NULL);
    HWND c2 = CreateWindowExW(0, wc.lpszClassName, L"c2", WS_CHILD, 0, 0, 20, 20, t1, (HMENU)(ULONG_PTR)2, wc.hInstance, NULL);
    HWND c3 = CreateWindowExW(0, wc.lpszClassName, L"c3", WS_CHILD, 0, 0, 20, 20, t1, (HMENU)(ULONG_PTR)3, wc.hInstance, NULL);
    CHECK(c1 && c2 && c3, "create child windows");

    CHECK(SetWindowPos(c1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "c1 HWND_TOP");
    CHECK(SetWindowPos(c2, c1, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "c2 below c1");
    CHECK(SetWindowPos(c3, c2, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "c3 below c2");
    CHECK(call_get_top_xmm(t1, "parent t1 top c1") == c1, "GetTopWindow(t1) == c1");
    CHECK(GetWindow(c1, GW_HWNDNEXT) == c2 && GetWindow(c2, GW_HWNDNEXT) == c3 && GetWindow(c3, GW_HWNDNEXT) == NULL,
          "child Z-order c1->c2->c3");

    CHECK(SetWindowPos(c3, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "c3 HWND_TOP");
    CHECK(call_get_top_xmm(t1, "parent t1 top c3") == c3, "GetTopWindow(t1) == c3");
    CHECK(SetWindowPos(c3, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE), "c3 HWND_BOTTOM");
    CHECK(call_get_top_xmm(t1, "parent t1 top c1 again") == c1, "GetTopWindow(t1) == c1 after c3 bottom");

    /* Tight hot loop exercising 0-spill fast paths with XMM6-15 canary intact */
    {
        int ok_loop = 1;
        XMM_GUARD_BEGIN();
        for (int i = 0; i < 2000; i++) {
            if (GetTopWindow(t1) != c1 || GetTopWindow(NULL) != t2 ||
                GetTopWindow(desk) != t2 || GetTopWindow(msg_root) != m1) {
                ok_loop = 0;
                break;
            }
        }
        XMM_GUARD_END("GetTopWindow hot loop");
        CHECK(ok_loop, "GetTopWindow hot loop 2000 iterations");
    }

    /* Destroying top child advances GetTopWindow(t1); destroying all -> NULL; destroyed handle -> ERROR_INVALID_WINDOW_HANDLE */
    CHECK(DestroyWindow(c1), "DestroyWindow(c1)");
    CHECK(call_get_top_xmm(t1, "parent t1 after destroy c1") == c2, "GetTopWindow(t1) == c2 after destroying c1");
    SetLastError(0);
    CHECK(call_get_top_xmm(c1, "destroyed c1") == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetTopWindow(destroyed c1) -> ERROR_INVALID_WINDOW_HANDLE");

    CHECK(DestroyWindow(c2) && DestroyWindow(c3), "destroy c2/c3");
    CHECK(call_get_top_xmm(t1, "parent t1 empty again") == NULL, "GetTopWindow(t1) == NULL after destroying all children");

    CHECK(DestroyWindow(m1) && DestroyWindow(m2), "destroy msg-only windows");
    CHECK(DestroyWindow(t1) && DestroyWindow(t2), "destroy top-level windows");
    SetLastError(0);
    CHECK(call_get_top_xmm(t1, "destroyed t1") == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetTopWindow(destroyed t1) -> ERROR_INVALID_WINDOW_HANDLE");

    if (g_fails == 0) {
        printf("TEST_H89_P2_PRF04_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H89_P2_PRF04_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
