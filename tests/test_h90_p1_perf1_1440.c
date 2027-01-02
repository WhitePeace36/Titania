/*
 * Focused dual-arch regression test for Bug Hunt 90 P1+P2 User32 Perf Batch 1:
 *   - H90-PRF-01: set_window_long 0-spill fast path (GWLP_USERDATA, GWLP_HINSTANCE,
 *     child/zero GWL_ID, same-thread non-DWLP_DLGPROC extra bytes incl. DWLP_MSGRESULT)
 *     + slow paths (GWL_STYLE, DWLP_DLGPROC, top-level invalid menu GWL_ID, invalid/desktop
 *     HWND, cross-thread writes) with Win11 GLE & XMM6-15 preservation.
 *   - H90-PRF-08: GetWindowPlacement lock-free 0-spill fast path before SetWindowPlacement,
 *     per-HWND placement bitset accuracy after SetWindowPlacement / ShowWindow, and invalid/RO
 *     error parity.
 *   - H90-PRF-05: GetClassNameW/A 0-spill fast paths (inline ASCII stack path, non-ASCII
 *     fallback, truncation, nMaxCount <= 0 / 1, NULL & RO buffers, pseudo-window & invalid HWND).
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
static __thread xmm128_t g_xmm_s[10];
#define XMM_GUARD_BEGIN() load_xmm_canary(g_xmm_s)
#define XMM_GUARD_END(tag) CHECK(check_and_restore_xmm(g_xmm_s), "XMM6-15 clobbered in %s", tag)
#else
#define XMM_GUARD_BEGIN() ((void)0)
#define XMM_GUARD_END(tag) ((void)0)
#endif

static int g_style_changing = 0;
static int g_style_changed = 0;

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_STYLECHANGING) g_style_changing++;
    else if (m == WM_STYLECHANGED) g_style_changed++;
    return DefWindowProcW(h, m, w, l);
}

static INT_PTR CALLBACK test_dlgproc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (msg == WM_INITDIALOG) {
        XMM_GUARD_BEGIN();
        SetWindowLongPtrW(hdlg, DWLP_MSGRESULT, (LONG_PTR)0x1234);
        XMM_GUARD_END("dlg WM_INITDIALOG DWLP_MSGRESULT");
        CHECK(GetWindowLongPtrW(hdlg, DWLP_MSGRESULT) == (LONG_PTR)0x1234, "DWLP_MSGRESULT inside WM_INITDIALOG");
        return TRUE;
    }
    if (msg == WM_USER + 7) {
        XMM_GUARD_BEGIN();
        LONG_PTR prev = SetWindowLongPtrW(hdlg, DWLP_MSGRESULT, (LONG_PTR)0x55aa);
        XMM_GUARD_END("dlg WM_USER+7 DWLP_MSGRESULT");
        (void)prev;
        return TRUE;
    }
    return FALSE;
}

typedef struct {
    HWND top;
    HWND child;
} xthread_args_t;

static DWORD WINAPI xthread_swl_proc(LPVOID param)
{
    xthread_args_t *a = (xthread_args_t *)param;
    XMM_GUARD_BEGIN();
    LONG_PTR prev_u = SetWindowLongPtrW(a->top, GWLP_USERDATA, (LONG_PTR)0x33445566);
    LONG_PTR prev_ex = SetWindowLongPtrW(a->top, 0, (LONG_PTR)0x778899aa);
    LONG_PTR prev_id = SetWindowLongPtrW(a->child, GWLP_ID, (LONG_PTR)777);
    XMM_GUARD_END("xthread SetWindowLongPtrW");
    CHECK(prev_u == (LONG_PTR)0x11223344, "xthread GWLP_USERDATA prev=%p", (void *)prev_u);
    CHECK(prev_ex == (LONG_PTR)0x01020304, "xthread extra[0] prev=%p", (void *)prev_ex);
    CHECK(prev_id == (LONG_PTR)42, "xthread child GWL_ID prev=%p", (void *)prev_id);
    return 0;
}

static void test_set_window_long(HWND top, HWND top_noextra, HWND child, HINSTANCE hinst)
{
    /* GWLP_USERDATA (fast path W/A + SetWindowLong W/A + GLE preserved) */
    SetLastError(0x1357);
    XMM_GUARD_BEGIN();
#ifdef __x86_64__
    LONG_PTR u1 = (LONG_PTR)0x123456789ABCDEF0LL;
    LONG_PTR u2 = (LONG_PTR)0x0FEDCBA987654321LL;
#else
    LONG_PTR u1 = (LONG_PTR)0x12345678L;
    LONG_PTR u2 = (LONG_PTR)0x76543210L;
#endif
    LONG_PTR prev = SetWindowLongPtrW(top, GWLP_USERDATA, u1);
    XMM_GUARD_END("SetWindowLongPtrW GWLP_USERDATA");
    CHECK(prev == 0 && GetLastError() == 0x1357, "GWLP_USERDATA initial prev=%p", (void *)prev);
    CHECK(GetWindowLongPtrW(top, GWLP_USERDATA) == u1, "GWLP_USERDATA readback W");

    XMM_GUARD_BEGIN();
    prev = SetWindowLongPtrA(top, GWLP_USERDATA, u2);
    XMM_GUARD_END("SetWindowLongPtrA GWLP_USERDATA");
    CHECK(prev == u1 && GetWindowLongPtrA(top, GWLP_USERDATA) == u2, "GWLP_USERDATA W->A roundtrip");

    XMM_GUARD_BEGIN();
    LONG prev32 = SetWindowLongW(top, GWLP_USERDATA, 0x11223344);
    XMM_GUARD_END("SetWindowLongW GWLP_USERDATA");
    CHECK(prev32 == (LONG)u2 && GetWindowLongW(top, GWLP_USERDATA) == 0x11223344, "SetWindowLongW GWLP_USERDATA");

    /* GWLP_HINSTANCE (fast path + x64 32-bit rejection) */
    HINSTANCE fake_inst = (HINSTANCE)(ULONG_PTR)0x40000000;
    SetLastError(0x2468);
    XMM_GUARD_BEGIN();
    LONG_PTR old_inst = SetWindowLongPtrW(top, GWLP_HINSTANCE, (LONG_PTR)fake_inst);
    XMM_GUARD_END("SetWindowLongPtrW GWLP_HINSTANCE");
    CHECK((HINSTANCE)old_inst == hinst && GetLastError() == 0x2468, "GWLP_HINSTANCE old=%p", (void *)old_inst);
    CHECK((HINSTANCE)GetWindowLongPtrW(top, GWLP_HINSTANCE) == fake_inst, "GWLP_HINSTANCE readback");
#ifdef __x86_64__
    SetLastError(0);
    XMM_GUARD_BEGIN();
    LONG bad_inst = SetWindowLongW(top, GWLP_HINSTANCE, 0);
    XMM_GUARD_END("SetWindowLongW GWLP_HINSTANCE x64 reject");
    CHECK(bad_inst == 0 && GetLastError() == ERROR_INVALID_INDEX, "SetWindowLongW GWLP_HINSTANCE -> ERROR_INVALID_INDEX");
#endif
    CHECK((HINSTANCE)SetWindowLongPtrA(top, GWLP_HINSTANCE, (LONG_PTR)hinst) == fake_inst, "restore GWLP_HINSTANCE");

    /* Child GWL_ID (fast path) and top-level invalid menu GWL_ID (slow path) */
    SetLastError(0x3579);
    XMM_GUARD_BEGIN();
    LONG_PTR old_id = SetWindowLongPtrW(child, GWLP_ID, 42);
    XMM_GUARD_END("SetWindowLongPtrW child GWLP_ID");
    CHECK(old_id == 101 && GetLastError() == 0x3579, "child GWLP_ID old=%p", (void *)old_id);
    CHECK(GetWindowLongPtrW(child, GWLP_ID) == 42, "child GWLP_ID == 42");
    CHECK(SetWindowLongPtrA(child, GWLP_ID, 99) == 42, "child GWLP_ID A -> 99");
    CHECK(SetWindowLongPtrW(child, GWLP_ID, 0) == 99, "child GWLP_ID -> 0");
    CHECK(SetWindowLongPtrW(child, GWLP_ID, 42) == 0, "child GWLP_ID -> 42");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    LONG_PTR bad_menu = SetWindowLongPtrW(top, GWLP_ID, (LONG_PTR)0xdeadbeef);
    XMM_GUARD_END("SetWindowLongPtrW top invalid menu");
    CHECK(bad_menu == 0 && GetLastError() == ERROR_INVALID_MENU_HANDLE, "top-level invalid menu GWL_ID");
    SetLastError(0x468a);
    CHECK(SetWindowLongPtrW(top, GWLP_ID, 0) == 0 && GetLastError() == 0x468a, "top-level GWL_ID=0 fast path");

    /* Same-thread extra bytes (idx >= 0): ptr-sized & 4-byte non-clobbering */
    SetLastError(0x579b);
    XMM_GUARD_BEGIN();
    LONG_PTR ex0_prev = SetWindowLongPtrW(top, 0, (LONG_PTR)0x01020304);
    LONG_PTR ex8_prev = SetWindowLongPtrA(top, 8, (LONG_PTR)0x10203040);
    XMM_GUARD_END("SetWindowLongPtr extra bytes");
    CHECK(ex0_prev == 0 && ex8_prev == 0 && GetLastError() == 0x579b, "extra bytes initial");
    CHECK(GetWindowLongPtrW(top, 0) == (LONG_PTR)0x01020304, "extra[0] readback");
    CHECK(GetWindowLongPtrW(top, 8) == (LONG_PTR)0x10203040, "extra[8] readback");

    XMM_GUARD_BEGIN();
    LONG e16 = SetWindowLongW(top, 16, 0x11112222);
    LONG e20 = SetWindowLongA(top, 20, 0x33334444);
    XMM_GUARD_END("SetWindowLong 4-byte extra");
    CHECK(e16 == 0 && e20 == 0, "extra[16/20] initial");
    CHECK(GetWindowLongW(top, 16) == 0x11112222 && GetWindowLongW(top, 20) == 0x33334444, "4-byte extra adjacent preserved");

    /* Invalid indices and zero-extra window */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    LONG_PTR bad_idx = SetWindowLongPtrW(top, 29, 1);
    XMM_GUARD_END("SetWindowLongPtr OOB idx");
    CHECK(bad_idx == 0 && GetLastError() == ERROR_INVALID_INDEX, "OOB extra idx -> ERROR_INVALID_INDEX");

    SetLastError(0);
    CHECK(SetWindowLongPtrW(top, -99, 1) == 0 && GetLastError() == ERROR_INVALID_INDEX, "unknown neg idx -> ERROR_INVALID_INDEX");

    SetLastError(0);
    CHECK(SetWindowLongPtrW(top_noextra, 0, 1) == 0 && GetLastError() == ERROR_INVALID_INDEX, "no-extra idx 0 -> ERROR_INVALID_INDEX");

    /* GWL_STYLE slow path + WM_STYLECHANGING / WM_STYLECHANGED */
    g_style_changing = 0;
    g_style_changed = 0;
    LONG orig_style = GetWindowLongW(top, GWL_STYLE);
    XMM_GUARD_BEGIN();
    LONG old_st = SetWindowLongW(top, GWL_STYLE, orig_style | WS_DISABLED);
    XMM_GUARD_END("SetWindowLongW GWL_STYLE");
    CHECK(old_st == orig_style, "GWL_STYLE old match");
    CHECK((GetWindowLongW(top, GWL_STYLE) & WS_DISABLED) != 0, "GWL_STYLE WS_DISABLED set");
    CHECK(g_style_changing >= 1 && g_style_changed >= 1, "WM_STYLECHANGING/CHANGED fired (%d/%d)", g_style_changing, g_style_changed);
    SetWindowLongW(top, GWL_STYLE, orig_style);

    /* Dialog DWLP_MSGRESULT fast path + DWLP_DLGPROC slow path */
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tpl;
    memset(&tpl, 0, sizeof(tpl));
    tpl.dt.style = WS_POPUP | WS_CAPTION;
    tpl.dt.cx = 80;
    tpl.dt.cy = 40;
    HWND hdlg = CreateDialogIndirectParamW(hinst, &tpl.dt, NULL, test_dlgproc, 0);
    CHECK(hdlg != NULL, "CreateDialogIndirectParamW");
    if (hdlg) {
        LRESULT res = SendMessageW(hdlg, WM_USER + 7, 0, 0);
        CHECK(res == (LRESULT)0x55aa, "DWLP_MSGRESULT return from SendMessage (got %p)", (void *)res);
        CHECK(GetWindowLongPtrW(hdlg, DWLP_MSGRESULT) == (LONG_PTR)0x55aa, "DWLP_MSGRESULT readback after SendMessage");
        XMM_GUARD_BEGIN();
        LONG_PTR old_mr = SetWindowLongPtrW(hdlg, DWLP_MSGRESULT, (LONG_PTR)0x2244);
        XMM_GUARD_END("SetWindowLongPtrW DWLP_MSGRESULT direct");
        CHECK(old_mr == (LONG_PTR)0x55aa && GetWindowLongPtrW(hdlg, DWLP_MSGRESULT) == (LONG_PTR)0x2244, "DWLP_MSGRESULT direct roundtrip");
        XMM_GUARD_BEGIN();
        LONG_PTR old_dp = SetWindowLongPtrW(hdlg, DWLP_DLGPROC, (LONG_PTR)test_dlgproc);
        XMM_GUARD_END("SetWindowLongPtrW DWLP_DLGPROC");
        CHECK(old_dp == (LONG_PTR)test_dlgproc, "DWLP_DLGPROC slow path");
        DestroyWindow(hdlg);
    }

    /* Invalid HWND & desktop HWND */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    LONG_PTR inv = SetWindowLongPtrW((HWND)(ULONG_PTR)0xdead0, GWLP_USERDATA, 1);
    XMM_GUARD_END("SetWindowLongPtrW invalid HWND");
    CHECK(inv == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "invalid HWND -> ERROR_INVALID_WINDOW_HANDLE");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    LONG_PTR desk_r = SetWindowLongPtrW(GetDesktopWindow(), GWLP_USERDATA, 1);
    XMM_GUARD_END("SetWindowLongPtrW desktop HWND");
    CHECK(desk_r == 0 && GetLastError() == ERROR_ACCESS_DENIED, "desktop HWND -> ERROR_ACCESS_DENIED");

    /* Cross-thread writes (GWLP_USERDATA, extra[0], child GWL_ID) */
    xthread_args_t xa = { top, child };
    HANDLE th = CreateThread(NULL, 0, xthread_swl_proc, &xa, 0, NULL);
    CHECK(th != NULL, "CreateThread xthread_swl");
    if (th) {
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "xthread_swl join");
        CloseHandle(th);
        CHECK(GetWindowLongPtrW(top, GWLP_USERDATA) == (LONG_PTR)0x33445566, "xthread GWLP_USERDATA visible");
        CHECK(GetWindowLongPtrW(top, 0) == (LONG_PTR)0x778899aa, "xthread extra[0] visible");
        CHECK(GetWindowLongPtrW(child, GWLP_ID) == 777, "xthread child GWL_ID visible");
    }
}

static void test_window_placement(HWND top, HWND top_untouched, HWND child, void *ro_page)
{
    /* Before SetWindowPlacement (lock-free 0-spill fast path) */
    WINDOWPLACEMENT wp;
    memset(&wp, 0xCC, sizeof(wp));
    wp.length = sizeof(wp);
    RECT rc;
    CHECK(GetWindowRect(top, &rc), "GetWindowRect(top)");

    XMM_GUARD_BEGIN();
    BOOL ok = GetWindowPlacement(top, &wp);
    XMM_GUARD_END("GetWindowPlacement fast path");
    CHECK(ok, "GetWindowPlacement(top) before SetWindowPlacement");
    CHECK(wp.length == sizeof(wp), "wp.length=%u", wp.length);
    CHECK(wp.flags == 0 && wp.showCmd == SW_SHOWNORMAL, "wp flags=%u showCmd=%u", wp.flags, wp.showCmd);
    CHECK(wp.ptMinPosition.x == -1 && wp.ptMinPosition.y == -1, "wp default min pos");
    CHECK(wp.ptMaxPosition.x == -1 && wp.ptMaxPosition.y == -1, "wp default max pos");
    CHECK(wp.rcNormalPosition.left == rc.left && wp.rcNormalPosition.top == rc.top &&
          wp.rcNormalPosition.right == rc.right && wp.rcNormalPosition.bottom == rc.bottom,
          "wp normal rect matches window rect");

    /* After SetWindowPlacement on child (sets placement bit -> cold lookup path) */
    WINDOWPLACEMENT swp;
    memset(&swp, 0, sizeof(swp));
    swp.length = sizeof(swp);
    swp.flags = WPF_SETMINPOSITION;
    swp.showCmd = SW_SHOWNORMAL;
    swp.ptMinPosition.x = 12;
    swp.ptMinPosition.y = 34;
    swp.ptMaxPosition.x = 56;
    swp.ptMaxPosition.y = 78;
    swp.rcNormalPosition.left = 10;
    swp.rcNormalPosition.top = 20;
    swp.rcNormalPosition.right = 110;
    swp.rcNormalPosition.bottom = 90;
    CHECK(SetWindowPlacement(child, &swp), "SetWindowPlacement(child)");

    WINDOWPLACEMENT cwp;
    memset(&cwp, 0, sizeof(cwp));
    cwp.length = sizeof(cwp);
    XMM_GUARD_BEGIN();
    ok = GetWindowPlacement(child, &cwp);
    XMM_GUARD_END("GetWindowPlacement after SetWindowPlacement");
    CHECK(ok, "GetWindowPlacement(child) after SetWindowPlacement");
    CHECK((cwp.flags & WPF_SETMINPOSITION) != 0, "child WPF_SETMINPOSITION preserved");
    CHECK(cwp.ptMinPosition.x == 12 && cwp.ptMinPosition.y == 34, "child ptMinPosition (%ld,%ld)", cwp.ptMinPosition.x, cwp.ptMinPosition.y);
    CHECK(cwp.ptMaxPosition.x == 56 && cwp.ptMaxPosition.y == 78, "child ptMaxPosition (%ld,%ld)", cwp.ptMaxPosition.x, cwp.ptMaxPosition.y);
    CHECK(cwp.rcNormalPosition.left == 10 && cwp.rcNormalPosition.top == 20 &&
          cwp.rcNormalPosition.right == 110 && cwp.rcNormalPosition.bottom == 90,
          "child rcNormalPosition preserved");

    /* Untouched top-level window remains clean via per-HWND fast path */
    WINDOWPLACEMENT uwp;
    memset(&uwp, 0xAA, sizeof(uwp));
    XMM_GUARD_BEGIN();
    ok = GetWindowPlacement(top_untouched, &uwp);
    XMM_GUARD_END("GetWindowPlacement untouched window");
    CHECK(ok && uwp.flags == 0 && uwp.showCmd == SW_SHOWNORMAL &&
          uwp.ptMinPosition.x == -1 && uwp.ptMaxPosition.x == -1,
          "untouched window unaffected by sibling SetWindowPlacement");

    /* Minimize/restore transitions update placement_map & bitset */
    ShowWindow(top, SW_SHOWMINIMIZED);
    memset(&wp, 0, sizeof(wp));
    wp.length = sizeof(wp);
    XMM_GUARD_BEGIN();
    ok = GetWindowPlacement(top, &wp);
    XMM_GUARD_END("GetWindowPlacement minimized");
    CHECK(ok && wp.showCmd == SW_SHOWMINIMIZED && wp.ptMinPosition.x == -32000 && wp.ptMinPosition.y == -32000,
          "minimized placement showCmd=%u min=(%ld,%ld)", wp.showCmd, wp.ptMinPosition.x, wp.ptMinPosition.y);
    ShowWindow(top, SW_RESTORE);
    XMM_GUARD_BEGIN();
    ok = GetWindowPlacement(top, &wp);
    XMM_GUARD_END("GetWindowPlacement restored");
    CHECK(ok && wp.showCmd == SW_SHOWNORMAL, "restored placement showCmd=%u", wp.showCmd);

    /* Error cases: invalid HWND, NULL buffer, RO buffer */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetWindowPlacement((HWND)(ULONG_PTR)0xdead0, &wp);
    XMM_GUARD_END("GetWindowPlacement invalid HWND");
    CHECK(!ok && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "invalid HWND -> ERROR_INVALID_WINDOW_HANDLE");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetWindowPlacement(top, NULL);
    XMM_GUARD_END("GetWindowPlacement NULL ptr");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "NULL ptr -> ERROR_NOACCESS");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = GetWindowPlacement(top, (WINDOWPLACEMENT *)ro_page);
    XMM_GUARD_END("GetWindowPlacement RO ptr");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "RO ptr -> ERROR_NOACCESS");
}

static void test_get_class_name(HWND w_ascii, HWND w_nonascii, void *ro_page)
{
    static const WCHAR k_ascii_w[] = L"H90Perf1AsciiClass";
    static const char k_ascii_a[] = "H90Perf1AsciiClass";
    static const WCHAR k_nonascii_w[] = { 'H','9','0','C','l','s','_',0x00E9,0x00FC,0 };

    /* ASCII GetClassNameW */
    WCHAR wbuf[64];
    memset(wbuf, 0xCC, sizeof(wbuf));
    XMM_GUARD_BEGIN();
    int r = GetClassNameW(w_ascii, wbuf, 64);
    XMM_GUARD_END("GetClassNameW ASCII");
    CHECK(r == 18 && wcscmp(wbuf, k_ascii_w) == 0, "GetClassNameW ASCII r=%d", r);

    /* ASCII GetClassNameW truncation + sentinel untouched */
    memset(wbuf, 0x55, sizeof(wbuf));
    XMM_GUARD_BEGIN();
    r = GetClassNameW(w_ascii, wbuf, 8);
    XMM_GUARD_END("GetClassNameW ASCII trunc");
    CHECK(r == 7 && wcsncmp(wbuf, k_ascii_w, 7) == 0 && wbuf[7] == 0 && wbuf[8] == 0x5555,
          "GetClassNameW ASCII trunc r=%d", r);

    /* ASCII GetClassNameA (inline stack fast path) */
    char abuf[64];
    memset(abuf, 0xCC, sizeof(abuf));
    XMM_GUARD_BEGIN();
    r = GetClassNameA(w_ascii, abuf, 64);
    XMM_GUARD_END("GetClassNameA ASCII");
    CHECK(r == 18 && strcmp(abuf, k_ascii_a) == 0, "GetClassNameA ASCII r=%d '%s'", r, abuf);

    /* ASCII GetClassNameA truncation + sentinel untouched */
    memset(abuf, 0x55, sizeof(abuf));
    XMM_GUARD_BEGIN();
    r = GetClassNameA(w_ascii, abuf, 8);
    XMM_GUARD_END("GetClassNameA ASCII trunc");
    CHECK(r == 7 && memcmp(abuf, "H90Perf\0", 8) == 0 && (unsigned char)abuf[8] == 0x55,
          "GetClassNameA ASCII trunc r=%d", r);

    /* nMaxCount == 0, 1, -1 and NULL buffer parity */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    r = GetClassNameW(w_ascii, wbuf, 0);
    XMM_GUARD_END("GetClassNameW n=0");
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetClassNameW n=0 buf!=NULL -> ERROR_INSUFFICIENT_BUFFER");

    SetLastError(0x7777);
    r = GetClassNameW(w_ascii, NULL, 0);
    CHECK(r == 0 && GetLastError() == 0x7777, "GetClassNameW n=0 buf==NULL preserves GLE");

    SetLastError(0);
    wbuf[0] = 0x1234;
    XMM_GUARD_BEGIN();
    r = GetClassNameW(w_ascii, wbuf, 1);
    XMM_GUARD_END("GetClassNameW n=1");
    CHECK(r == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "GetClassNameW n=1 -> ERROR_INSUFFICIENT_BUFFER");

    SetLastError(0);
    r = GetClassNameW(w_ascii, wbuf, -1);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameW n=-1 -> ERROR_NOACCESS");

    SetLastError(0);
    r = GetClassNameW(w_ascii, NULL, 16);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameW NULL buf -> ERROR_NOACCESS");

    SetLastError(0x8888);
    XMM_GUARD_BEGIN();
    r = GetClassNameA(w_ascii, abuf, 0);
    XMM_GUARD_END("GetClassNameA n=0");
    CHECK(r == 0 && GetLastError() == 0x8888, "GetClassNameA n=0 preserves GLE");

    abuf[0] = 'X';
    abuf[1] = 'Y';
    XMM_GUARD_BEGIN();
    r = GetClassNameA(w_ascii, abuf, 1);
    XMM_GUARD_END("GetClassNameA n=1");
    CHECK(r == 0 && abuf[0] == '\0' && abuf[1] == 'Y', "GetClassNameA n=1 NUL-terminates");

    SetLastError(0);
    r = GetClassNameA(w_ascii, NULL, 16);
    CHECK(r == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "GetClassNameA NULL buf -> ERROR_INVALID_PARAMETER");

    /* Read-only buffer checks (ASCII fast path + n=1 + non-ASCII slow path) */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    r = GetClassNameW(w_ascii, (LPWSTR)ro_page, 32);
    XMM_GUARD_END("GetClassNameW RO");
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameW RO -> ERROR_NOACCESS");

    SetLastError(0);
    r = GetClassNameW(w_ascii, (LPWSTR)ro_page, 1);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameW n=1 RO -> ERROR_NOACCESS");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    r = GetClassNameA(w_ascii, (LPSTR)ro_page, 32);
    XMM_GUARD_END("GetClassNameA RO");
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameA RO -> ERROR_NOACCESS");

    SetLastError(0);
    r = GetClassNameA(w_ascii, (LPSTR)ro_page, 1);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameA n=1 RO -> ERROR_NOACCESS");

    /* Non-ASCII class name (W + A cold fallback + truncation + RO) */
    memset(wbuf, 0, sizeof(wbuf));
    XMM_GUARD_BEGIN();
    r = GetClassNameW(w_nonascii, wbuf, 64);
    XMM_GUARD_END("GetClassNameW non-ASCII");
    CHECK(r == 9 && wcscmp(wbuf, k_nonascii_w) == 0, "GetClassNameW non-ASCII r=%d", r);

    memset(wbuf, 0x77, sizeof(wbuf));
    r = GetClassNameW(w_nonascii, wbuf, 9);
    CHECK(r == 8 && wbuf[7] == 0x00E9 && wbuf[8] == 0 && wbuf[9] == 0x7777, "GetClassNameW non-ASCII trunc r=%d", r);

    char expected_a[64];
    memset(expected_a, 0, sizeof(expected_a));
    int exp_n = WideCharToMultiByte(CP_ACP, 0, k_nonascii_w, -1, expected_a, (int)sizeof(expected_a), NULL, NULL) - 1;
    memset(abuf, 0xCC, sizeof(abuf));
    XMM_GUARD_BEGIN();
    r = GetClassNameA(w_nonascii, abuf, 64);
    XMM_GUARD_END("GetClassNameA non-ASCII");
    CHECK(exp_n > 0 && r == exp_n && strcmp(abuf, expected_a) == 0,
          "GetClassNameA non-ASCII r=%d exp=%d", r, exp_n);

    memset(abuf, 0x44, sizeof(abuf));
    XMM_GUARD_BEGIN();
    r = GetClassNameA(w_nonascii, abuf, 6);
    XMM_GUARD_END("GetClassNameA non-ASCII trunc");
    CHECK(r == 5 && memcmp(abuf, "H90Cl\0", 6) == 0 && (unsigned char)abuf[6] == 0x44,
          "GetClassNameA non-ASCII trunc r=%d", r);

    SetLastError(0);
    r = GetClassNameA(w_nonascii, (LPSTR)ro_page, 32);
    CHECK(r == 0 && GetLastError() == ERROR_NOACCESS, "GetClassNameA non-ASCII RO -> ERROR_NOACCESS");

    /* Pseudo-window (desktop -> "#32769") and invalid HWND */
    memset(wbuf, 0, sizeof(wbuf));
    memset(abuf, 0, sizeof(abuf));
    XMM_GUARD_BEGIN();
    int rw = GetClassNameW(GetDesktopWindow(), wbuf, 32);
    int ra = GetClassNameA(GetDesktopWindow(), abuf, 32);
    XMM_GUARD_END("GetClassName desktop");
    CHECK(rw == 6 && wcscmp(wbuf, L"#32769") == 0, "GetClassNameW(desktop)='%ls' r=%d", wbuf, rw);
    CHECK(ra == 6 && strcmp(abuf, "#32769") == 0, "GetClassNameA(desktop)='%s' r=%d", abuf, ra);

    SetLastError(0);
    CHECK(GetClassNameW((HWND)(ULONG_PTR)0xdead0, wbuf, 32) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetClassNameW invalid HWND");
    SetLastError(0);
    CHECK(GetClassNameA((HWND)(ULONG_PTR)0xdead0, abuf, 32) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "GetClassNameA invalid HWND");
}

int main(void)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);

    WNDCLASSW wc1;
    memset(&wc1, 0, sizeof(wc1));
    wc1.lpfnWndProc = test_wndproc;
    wc1.hInstance = hinst;
    wc1.cbWndExtra = 32;
    wc1.lpszClassName = L"H90Perf1AsciiClass";
    CHECK(RegisterClassW(&wc1) != 0, "RegisterClassW ASCII");

    WNDCLASSW wc2;
    memset(&wc2, 0, sizeof(wc2));
    wc2.lpfnWndProc = DefWindowProcW;
    wc2.hInstance = hinst;
    wc2.cbWndExtra = 0;
    static const WCHAR k_nonascii_cls[] = { 'H','9','0','C','l','s','_',0x00E9,0x00FC,0 };
    wc2.lpszClassName = k_nonascii_cls;
    CHECK(RegisterClassW(&wc2) != 0, "RegisterClassW non-ASCII");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc PAGE_READONLY");

    HWND top = CreateWindowExW(0, wc1.lpszClassName, L"top", WS_OVERLAPPEDWINDOW, 40, 50, 240, 160, NULL, NULL, hinst, NULL);
    HWND top2 = CreateWindowExW(0, wc2.lpszClassName, L"top2", WS_OVERLAPPEDWINDOW, 60, 70, 200, 120, NULL, NULL, hinst, NULL);
    HWND child = CreateWindowExW(0, wc1.lpszClassName, L"child", WS_CHILD, 5, 5, 80, 40, top, (HMENU)(ULONG_PTR)101, hinst, NULL);
    CHECK(top && top2 && child, "create test windows");

    test_set_window_long(top, top2, child, hinst);
    test_window_placement(top, top2, child, ro_page);
    test_get_class_name(top, top2, ro_page);

    /* Combined hot loop exercising all 0-spill fast paths with XMM6-15 guard */
    {
        int ok = 1;
        WINDOWPLACEMENT wp;
        WCHAR wbuf[32];
        char abuf[32];
        XMM_GUARD_BEGIN();
        for (int i = 0; i < 1000; i++) {
            SetWindowLongPtrW(top, GWLP_USERDATA, (LONG_PTR)i);
            SetWindowLongPtrA(top, 0, (LONG_PTR)(i ^ 0x55));
            SetWindowLongPtrW(child, GWLP_ID, (LONG_PTR)(100 + (i & 7)));
            wp.length = sizeof(wp);
            if (!GetWindowPlacement(top2, &wp) ||
                GetClassNameW(top, wbuf, 32) != 18 ||
                GetClassNameA(top, abuf, 32) != 18) {
                ok = 0;
                break;
            }
        }
        XMM_GUARD_END("combined hot loop");
        CHECK(ok, "combined 1000-iter fast-path loop");
    }

    CHECK(DestroyWindow(child), "DestroyWindow(child)");
    CHECK(DestroyWindow(top), "DestroyWindow(top)");
    CHECK(DestroyWindow(top2), "DestroyWindow(top2)");
    VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails == 0) {
        printf("TEST_H90_P1_PERF1_1440 OK (%ld checks)\n", (long)g_checks);
        return 0;
    }
    fprintf(stderr, "TEST_H90_P1_PERF1_1440 FAILED (%ld/%ld failed)\n", (long)g_fails, (long)g_checks);
    return 1;
}
