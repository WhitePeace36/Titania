/*
 * Focused dual-arch regression test for Bug Hunt 91 P2 perf7 (H91-PRF-12 + H91-PRF-18):
 *   - RealGetWindowClassW/A: local ASCII fast path, non-ASCII slow path, ComboLBox->ListBox
 *     mapping (including truncation), n=0/1, NULL/RO buffers, invalid/desktop HWND, dialog
 *     real-class map path, and XMM6-15 preservation.
 *   - GetScaleFactorForMonitor: valid HMONITOR parity with GetDpiForMonitor, NULL scale
 *     (E_INVALIDARG), RO scale (E_POINTER), invalid HMONITOR (E_HANDLE), and XMM6-15 preservation.
 *   - TrackMouseEvent: bad ptr/cbSize/HWND errors, TME_LEAVE (outside immediate WM_MOUSELEAVE
 *     + inside active track), TME_HOVER (explicit & HOVER_DEFAULT), TME_QUERY (valid & RO),
 *     TME_CANCEL (partial & full), child window path, and XMM6-15 preservation.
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

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static INT_PTR CALLBACK dummy_dlgproc(HWND hdlg, UINT msg, WPARAM wp, LPARAM lp)
{
    (void)hdlg; (void)msg; (void)wp; (void)lp;
    return FALSE;
}

static void test_real_get_window_class(HINSTANCE hinst, HWND hw_ascii, void *ro_page)
{
    WCHAR wbuf[64];
    char abuf[64];

    /* 1. Local ASCII fast path (W & A) */
    memset(wbuf, 0xCC, sizeof(wbuf));
    XMM_GUARD_BEGIN();
    UINT rw = RealGetWindowClassW(hw_ascii, wbuf, 64);
    XMM_GUARD_END("RealGetWindowClassW ascii");
    CHECK(rw == 14 && wcscmp(wbuf, L"H91Perf7AsciiW") == 0, "RealGetWindowClassW ascii rw=%u", rw);

    memset(abuf, 0xCC, sizeof(abuf));
    XMM_GUARD_BEGIN();
    UINT ra = RealGetWindowClassA(hw_ascii, abuf, 64);
    XMM_GUARD_END("RealGetWindowClassA ascii");
    CHECK(ra == 14 && strcmp(abuf, "H91Perf7AsciiW") == 0, "RealGetWindowClassA ascii ra=%u s=%s", ra, abuf);

    /* 2. Truncation (W & A) */
    memset(wbuf, 0xCC, sizeof(wbuf));
    XMM_GUARD_BEGIN();
    rw = RealGetWindowClassW(hw_ascii, wbuf, 5);
    XMM_GUARD_END("RealGetWindowClassW trunc");
    CHECK(rw == 4 && wcscmp(wbuf, L"H91P") == 0, "RealGetWindowClassW trunc rw=%u", rw);

    memset(abuf, 0xCC, sizeof(abuf));
    XMM_GUARD_BEGIN();
    ra = RealGetWindowClassA(hw_ascii, abuf, 5);
    XMM_GUARD_END("RealGetWindowClassA trunc");
    CHECK(ra == 4 && strcmp(abuf, "H91P") == 0, "RealGetWindowClassA trunc ra=%u s=%s", ra, abuf);

    /* 3. n=0, n=1, NULL buf, RO buf */
    SetLastError(0);
    rw = RealGetWindowClassW(hw_ascii, wbuf, 0);
    CHECK(rw == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "RealGetWindowClassW n=0");

    SetLastError(0);
    ra = RealGetWindowClassA(hw_ascii, abuf, 0);
    CHECK(ra == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "RealGetWindowClassA n=0");

    SetLastError(0);
    rw = RealGetWindowClassW(hw_ascii, NULL, 16);
    CHECK(rw == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "RealGetWindowClassW NULL buf");

    SetLastError(0);
    ra = RealGetWindowClassA(hw_ascii, NULL, 16);
    CHECK(ra == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "RealGetWindowClassA NULL buf");

    SetLastError(0);
    wbuf[0] = L'Z';
    rw = RealGetWindowClassW(hw_ascii, wbuf, 1);
    CHECK(rw == 0 && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "RealGetWindowClassW n=1");

    SetLastError(0);
    abuf[0] = 'Z';
    ra = RealGetWindowClassA(hw_ascii, abuf, 1);
    CHECK(ra == 0 && abuf[0] == '\0' && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "RealGetWindowClassA n=1");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    rw = RealGetWindowClassW(hw_ascii, (LPWSTR)ro_page, 32);
    XMM_GUARD_END("RealGetWindowClassW RO");
    CHECK(rw == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "RealGetWindowClassW RO");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    ra = RealGetWindowClassA(hw_ascii, (LPSTR)ro_page, 32);
    XMM_GUARD_END("RealGetWindowClassA RO");
    CHECK(ra == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "RealGetWindowClassA RO");

    SetLastError(0);
    ra = RealGetWindowClassA(hw_ascii, (LPSTR)ro_page, 1);
    CHECK(ra == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "RealGetWindowClassA RO n=1");

    /* 4. Invalid HWND & Desktop HWND */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    rw = RealGetWindowClassW((HWND)(ULONG_PTR)0xdead0, wbuf, 32);
    XMM_GUARD_END("RealGetWindowClassW invalid");
    CHECK(rw == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "RealGetWindowClassW invalid HWND");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    ra = RealGetWindowClassA((HWND)(ULONG_PTR)0xdead0, abuf, 32);
    XMM_GUARD_END("RealGetWindowClassA invalid");
    CHECK(ra == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "RealGetWindowClassA invalid HWND");

    HWND desk = GetDesktopWindow();
    memset(wbuf, 0, sizeof(wbuf));
    memset(abuf, 0, sizeof(abuf));
    rw = RealGetWindowClassW(desk, wbuf, 32);
    ra = RealGetWindowClassA(desk, abuf, 32);
    CHECK(rw == 6 && wcscmp(wbuf, L"#32769") == 0, "RealGetWindowClassW desktop rw=%u", rw);
    CHECK(ra == 6 && strcmp(abuf, "#32769") == 0, "RealGetWindowClassA desktop ra=%u s=%s", ra, abuf);

    /* 5. Non-ASCII class name (exercises slow conversion path in A + exact W) */
    static const WCHAR kNonAscii[] = { L'H', L'9', L'1', L'_', 0x00E9, 0x00F6, 0 };
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = hinst;
    wc.lpszClassName = kNonAscii;
    ATOM a_na = RegisterClassW(&wc);
    CHECK(a_na != 0, "RegisterClassW non-ASCII");
    HWND hw_na = CreateWindowExW(0, kNonAscii, L"", WS_OVERLAPPEDWINDOW, 0, 0, 64, 64, NULL, NULL, hinst, NULL);
    CHECK(hw_na != NULL, "CreateWindowExW non-ASCII");
    if (hw_na) {
        memset(wbuf, 0, sizeof(wbuf));
        XMM_GUARD_BEGIN();
        rw = RealGetWindowClassW(hw_na, wbuf, 32);
        XMM_GUARD_END("RealGetWindowClassW non-ASCII");
        CHECK(rw == 6 && wcscmp(wbuf, kNonAscii) == 0, "RealGetWindowClassW non-ASCII rw=%u", rw);

        char expected_a[32] = { 0 };
        int exp_len = WideCharToMultiByte(CP_ACP, 0, kNonAscii, -1, expected_a, sizeof(expected_a), NULL, NULL) - 1;
        CHECK(exp_len > 0, "WideCharToMultiByte non-ASCII exp_len=%d", exp_len);

        memset(abuf, 0xCC, sizeof(abuf));
        XMM_GUARD_BEGIN();
        ra = RealGetWindowClassA(hw_na, abuf, 32);
        XMM_GUARD_END("RealGetWindowClassA non-ASCII");
        CHECK((int)ra == exp_len && memcmp(abuf, expected_a, (size_t)exp_len + 1) == 0,
              "RealGetWindowClassA non-ASCII ra=%u exp=%d", ra, exp_len);

        memset(abuf, 0xCC, sizeof(abuf));
        ra = RealGetWindowClassA(hw_na, abuf, 4);
        CHECK(ra == 3 && strcmp(abuf, "H91") == 0, "RealGetWindowClassA non-ASCII trunc ra=%u s=%s", ra, abuf);
        DestroyWindow(hw_na);
    }

    /* 6. ComboLBox -> ListBox mapping (exact + truncated) */
    HWND hw_clb = CreateWindowExW(0, L"ComboLBox", L"", WS_POPUP, 0, 0, 64, 64, NULL, NULL, hinst, NULL);
    if (hw_clb) {
        memset(wbuf, 0, sizeof(wbuf));
        XMM_GUARD_BEGIN();
        rw = RealGetWindowClassW(hw_clb, wbuf, 32);
        XMM_GUARD_END("RealGetWindowClassW ComboLBox");
        CHECK(rw == 7 && wcscmp(wbuf, L"ListBox") == 0, "ComboLBox W -> ListBox rw=%u", rw);

        memset(abuf, 0, sizeof(abuf));
        XMM_GUARD_BEGIN();
        ra = RealGetWindowClassA(hw_clb, abuf, 32);
        XMM_GUARD_END("RealGetWindowClassA ComboLBox");
        CHECK(ra == 7 && strcmp(abuf, "ListBox") == 0, "ComboLBox A -> ListBox ra=%u s=%s", ra, abuf);

        memset(abuf, 0, sizeof(abuf));
        ra = RealGetWindowClassA(hw_clb, abuf, 5);
        CHECK(ra == 4 && strcmp(abuf, "List") == 0, "ComboLBox A trunc(5) -> List ra=%u s=%s", ra, abuf);
        DestroyWindow(hw_clb);
    }

    /* 7. Dialog real-class map path (g_real_cls_count > 0) */
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tpl;
    memset(&tpl, 0, sizeof(tpl));
    tpl.dt.style = WS_POPUP | WS_CAPTION;
    tpl.dt.cx = 60;
    tpl.dt.cy = 30;
    HWND hdlg = CreateDialogIndirectParamW(hinst, &tpl.dt, NULL, dummy_dlgproc, 0);
    CHECK(hdlg != NULL, "CreateDialogIndirectParamW");
    if (hdlg) {
        memset(wbuf, 0, sizeof(wbuf));
        memset(abuf, 0, sizeof(abuf));
        rw = RealGetWindowClassW(hdlg, wbuf, 32);
        ra = RealGetWindowClassA(hdlg, abuf, 32);
        CHECK(rw == 6 && wcscmp(wbuf, L"#32770") == 0, "RealGetWindowClassW dlg rw=%u", rw);
        CHECK(ra == 6 && strcmp(abuf, "#32770") == 0, "RealGetWindowClassA dlg ra=%u s=%s", ra, abuf);

        /* Local window still returns its class while g_real_cls_count > 0 */
        memset(abuf, 0, sizeof(abuf));
        ra = RealGetWindowClassA(hw_ascii, abuf, 64);
        CHECK(ra == 14 && strcmp(abuf, "H91Perf7AsciiW") == 0, "RealGetWindowClassA ascii with active dlg");
        DestroyWindow(hdlg);
    }
}

static void test_scale_factor_for_monitor(HWND hwnd, void *ro_page)
{
    HMODULE shcore = LoadLibraryA("shcore.dll");
    CHECK(shcore != NULL, "LoadLibraryA(shcore.dll)");
    if (!shcore) return;

    typedef HRESULT (WINAPI *get_scale_t)(HMONITOR, int *);
    typedef HRESULT (WINAPI *get_dpi_t)(HMONITOR, int, UINT *, UINT *);
    get_scale_t pGetScale = (get_scale_t)(void *)GetProcAddress(shcore, "GetScaleFactorForMonitor");
    get_dpi_t pGetDpi = (get_dpi_t)(void *)GetProcAddress(shcore, "GetDpiForMonitor");
    CHECK(pGetScale != NULL && pGetDpi != NULL, "GetProcAddress shcore DPI exports");
    if (!pGetScale || !pGetDpi) return;

    HMONITOR mon = MonitorFromWindow(hwnd, MONITOR_DEFAULTTOPRIMARY);
    CHECK(mon != NULL, "MonitorFromWindow");

    /* Valid monitor + parity with GetDpiForMonitor */
    int scale = -1;
    UINT dx = 0, dy = 0;
    CHECK(pGetDpi(mon, 0, &dx, &dy) == S_OK && dx >= 96, "GetDpiForMonitor dx=%u dy=%u", dx, dy);

    XMM_GUARD_BEGIN();
    HRESULT hr = pGetScale(mon, &scale);
    XMM_GUARD_END("GetScaleFactorForMonitor valid");
    CHECK(hr == S_OK, "GetScaleFactorForMonitor valid hr=0x%08lx", (unsigned long)hr);

    static const int steps[] = { 100, 120, 125, 140, 150, 160, 175, 180, 200, 225, 250, 300, 350, 400, 450, 500 };
    int want = MulDiv((int)dx, 100, 96), exp_scale = 100;
    for (size_t i = 0; i < sizeof(steps) / sizeof(steps[0]); i++) {
        int dv = steps[i] >= want ? steps[i] - want : want - steps[i];
        int db = exp_scale >= want ? exp_scale - want : want - exp_scale;
        if (dv < db) exp_scale = steps[i];
    }
    CHECK(scale == exp_scale, "GetScaleFactorForMonitor scale=%d exp=%d (dx=%u)", scale, exp_scale, dx);

    /* NULL scale -> E_INVALIDARG */
    XMM_GUARD_BEGIN();
    hr = pGetScale(mon, NULL);
    XMM_GUARD_END("GetScaleFactorForMonitor NULL");
    CHECK(hr == E_INVALIDARG, "GetScaleFactorForMonitor NULL hr=0x%08lx", (unsigned long)hr);

    /* Read-only scale -> E_POINTER */
    XMM_GUARD_BEGIN();
    hr = pGetScale(mon, (int *)ro_page);
    XMM_GUARD_END("GetScaleFactorForMonitor RO");
    CHECK(hr == E_POINTER, "GetScaleFactorForMonitor RO hr=0x%08lx", (unsigned long)hr);

    /* Invalid HMONITOR -> E_HANDLE */
    scale = 777;
    XMM_GUARD_BEGIN();
    hr = pGetScale((HMONITOR)(ULONG_PTR)0xdead0, &scale);
    XMM_GUARD_END("GetScaleFactorForMonitor invalid");
    CHECK(hr == (HRESULT)0x80070006L && scale == 777, "GetScaleFactorForMonitor invalid hr=0x%08lx scale=%d", (unsigned long)hr, scale);

    FreeLibrary(shcore);
}

static void drain_messages(HWND hwnd, int *got_leave)
{
    MSG msg;
    while (PeekMessageW(&msg, hwnd, 0, 0, PM_REMOVE)) {
        if (msg.message == WM_MOUSELEAVE) (*got_leave)++;
    }
}

static void test_track_mouse_event(HINSTANCE hinst, HWND top, void *ro_page)
{
    /* 1. Bad pointer & bad cbSize & invalid HWND */
    SetLastError(0);
    XMM_GUARD_BEGIN();
    BOOL ok = TrackMouseEvent(NULL);
    XMM_GUARD_END("TrackMouseEvent NULL");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "TrackMouseEvent(NULL)");

    TRACKMOUSEEVENT tme;
    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme) - 4;
    tme.dwFlags = TME_LEAVE;
    tme.hwndTrack = top;
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent bad cbSize");
    CHECK(!ok && GetLastError() == ERROR_INVALID_PARAMETER, "TrackMouseEvent bad cbSize");

    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme);
    tme.dwFlags = TME_LEAVE;
    tme.hwndTrack = (HWND)(ULONG_PTR)0xdead0;
    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent invalid HWND");
    CHECK(!ok && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "TrackMouseEvent invalid HWND");

    /* 2. Show window and place cursor OUTSIDE -> immediate WM_MOUSELEAVE */
    ShowWindow(top, SW_SHOW);
    UpdateWindow(top);
    RECT wr = { 0 };
    CHECK(GetWindowRect(top, &wr), "GetWindowRect(top)");

    SetCursorPos(wr.right + 100, wr.bottom + 100);
    int leaves = 0;
    drain_messages(top, &leaves);
    leaves = 0;

    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme);
    tme.dwFlags = TME_LEAVE;
    tme.hwndTrack = top;
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent TME_LEAVE outside");
    CHECK(ok, "TrackMouseEvent TME_LEAVE outside");
    drain_messages(top, &leaves);
    CHECK(leaves >= 1, "TME_LEAVE outside posted WM_MOUSELEAVE (%d)", leaves);

    /* 3. Move cursor INSIDE client area -> active TME_LEAVE, verified by TME_QUERY */
    POINT cl_mid = { 30, 30 };
    CHECK(ClientToScreen(top, &cl_mid), "ClientToScreen");
    SetCursorPos(cl_mid.x, cl_mid.y);
    leaves = 0;
    drain_messages(top, &leaves);

    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme);
    tme.dwFlags = TME_LEAVE;
    tme.hwndTrack = top;
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent TME_LEAVE inside");
    CHECK(ok, "TrackMouseEvent TME_LEAVE inside");

    TRACKMOUSEEVENT q;
    memset(&q, 0, sizeof(q));
    q.cbSize = sizeof(q);
    q.dwFlags = TME_QUERY;
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&q);
    XMM_GUARD_END("TrackMouseEvent TME_QUERY after leave");
    CHECK(ok && q.hwndTrack == top && (q.dwFlags & TME_LEAVE) && !(q.dwFlags & TME_HOVER),
          "TME_QUERY after TME_LEAVE flags=0x%lx hwnd=%p", (unsigned long)q.dwFlags, (void *)q.hwndTrack);

    /* 4. Add TME_HOVER with explicit hover time */
    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme);
    tme.dwFlags = TME_HOVER;
    tme.hwndTrack = top;
    tme.dwHoverTime = 123;
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent TME_HOVER explicit");
    CHECK(ok, "TrackMouseEvent TME_HOVER explicit");

    memset(&q, 0, sizeof(q));
    q.cbSize = sizeof(q);
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.hwndTrack == top &&
          (q.dwFlags & (TME_LEAVE | TME_HOVER)) == (TME_LEAVE | TME_HOVER) &&
          q.dwHoverTime == 123,
          "TME_QUERY after TME_HOVER flags=0x%lx ht=%lu", (unsigned long)q.dwFlags, (unsigned long)q.dwHoverTime);

    /* 5. TME_HOVER with HOVER_DEFAULT (exercises SPI_GETMOUSEHOVERTIME cold helper) */
    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme);
    tme.dwFlags = TME_HOVER;
    tme.hwndTrack = top;
    tme.dwHoverTime = HOVER_DEFAULT;
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent TME_HOVER default");
    CHECK(ok, "TrackMouseEvent TME_HOVER default");

    UINT spi_ht = 0;
    SystemParametersInfoW(SPI_GETMOUSEHOVERTIME, 0, &spi_ht, 0);
    memset(&q, 0, sizeof(q));
    q.cbSize = sizeof(q);
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.dwHoverTime == spi_ht && spi_ht > 0,
          "TME_QUERY HOVER_DEFAULT ht=%lu spi=%u", (unsigned long)q.dwHoverTime, spi_ht);

    /* 6. Partial cancel (TME_CANCEL | TME_HOVER) leaves TME_LEAVE active */
    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme);
    tme.dwFlags = TME_CANCEL | TME_HOVER;
    tme.hwndTrack = top;
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent TME_CANCEL hover");
    CHECK(ok, "TrackMouseEvent TME_CANCEL|TME_HOVER");

    memset(&q, 0, sizeof(q));
    q.cbSize = sizeof(q);
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.hwndTrack == top && (q.dwFlags & TME_LEAVE) && !(q.dwFlags & TME_HOVER) && q.dwHoverTime == 0,
          "TME_QUERY after cancel hover flags=0x%lx ht=%lu", (unsigned long)q.dwFlags, (unsigned long)q.dwHoverTime);

    /* 7. Full cancel (TME_CANCEL | TME_LEAVE) clears tracking */
    memset(&tme, 0, sizeof(tme));
    tme.cbSize = sizeof(tme);
    tme.dwFlags = TME_CANCEL | TME_LEAVE;
    tme.hwndTrack = top;
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(&tme);
    XMM_GUARD_END("TrackMouseEvent TME_CANCEL leave");
    CHECK(ok, "TrackMouseEvent TME_CANCEL|TME_LEAVE");

    memset(&q, 0, sizeof(q));
    q.cbSize = sizeof(q);
    q.dwFlags = TME_QUERY;
    CHECK(TrackMouseEvent(&q) && q.hwndTrack == NULL && q.dwFlags == 0,
          "TME_QUERY after cancel leave flags=0x%lx hwnd=%p", (unsigned long)q.dwFlags, (void *)q.hwndTrack);

    /* 8. TME_QUERY into read-only page -> FALSE, ERROR_NOACCESS */
    TRACKMOUSEEVENT *ro_tme = (TRACKMOUSEEVENT *)ro_page;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READWRITE, &old_prot), "VirtualProtect RW for ro_tme");
    ro_tme->cbSize = sizeof(*ro_tme);
    ro_tme->dwFlags = TME_QUERY;
    ro_tme->hwndTrack = NULL;
    ro_tme->dwHoverTime = 0;
    CHECK(VirtualProtect(ro_page, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO for ro_tme");

    SetLastError(0);
    XMM_GUARD_BEGIN();
    ok = TrackMouseEvent(ro_tme);
    XMM_GUARD_END("TrackMouseEvent TME_QUERY RO");
    CHECK(!ok && GetLastError() == ERROR_NOACCESS, "TrackMouseEvent TME_QUERY RO");

    /* 9. Child window path (exercises cursor_inside_cold) */
    HWND child = CreateWindowExW(0, L"STATIC", L"ch", WS_CHILD | WS_VISIBLE, 10, 10, 50, 50, top, NULL, hinst, NULL);
    CHECK(child != NULL, "CreateWindowExW child");
    if (child) {
        POINT ch_mid = { 20, 20 };
        CHECK(ClientToScreen(child, &ch_mid), "ClientToScreen child");
        SetCursorPos(ch_mid.x, ch_mid.y);

        memset(&tme, 0, sizeof(tme));
        tme.cbSize = sizeof(tme);
        tme.dwFlags = TME_LEAVE;
        tme.hwndTrack = child;
        XMM_GUARD_BEGIN();
        ok = TrackMouseEvent(&tme);
        XMM_GUARD_END("TrackMouseEvent child TME_LEAVE");
        CHECK(ok, "TrackMouseEvent child TME_LEAVE");

        memset(&q, 0, sizeof(q));
        q.cbSize = sizeof(q);
        q.dwFlags = TME_QUERY;
        CHECK(TrackMouseEvent(&q) && q.hwndTrack == child && (q.dwFlags & TME_LEAVE),
              "TME_QUERY child flags=0x%lx hwnd=%p", (unsigned long)q.dwFlags, (void *)q.hwndTrack);

        tme.dwFlags = TME_CANCEL | TME_LEAVE;
        CHECK(TrackMouseEvent(&tme), "TrackMouseEvent child cancel");
        DestroyWindow(child);
    }
}

int main(void)
{
    HINSTANCE hinst = GetModuleHandleW(NULL);
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = hinst;
    wc.lpszClassName = L"H91Perf7AsciiW";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW(H91Perf7AsciiW)");

    HWND top = CreateWindowExW(0, L"H91Perf7AsciiW", L"H91Perf7", WS_OVERLAPPEDWINDOW,
                               100, 100, 240, 200, NULL, NULL, hinst, NULL);
    CHECK(top != NULL, "CreateWindowExW(top)");

    void *ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(ro_page != NULL, "VirtualAlloc RO page");

    if (top && ro_page) {
        test_real_get_window_class(hinst, top, ro_page);
        test_scale_factor_for_monitor(top, ro_page);
        test_track_mouse_event(hinst, top, ro_page);
    }

    if (top) DestroyWindow(top);
    if (ro_page) VirtualFree(ro_page, 0, MEM_RELEASE);

    if (g_fails != 0) {
        fprintf(stderr, "TEST_H91_P2_PERF7_1440 FAILED (%ld/%ld checks failed)\n", (long)g_fails, (long)g_checks);
        return 1;
    }
    printf("TEST_H91_P2_PERF7_1440 OK (%ld checks)\n", (long)g_checks);
    return 0;
}
