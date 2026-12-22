/*
 * Phase 7 Wave 7.2 Sanitizer Sweep regression test:
 *  1. msvcrt/ucrtbase SWAR strlen/strnlen across exact-sized heap buffers of lengths 0..63
 *     at every alignment (pins ASan/TSan no_sanitize_address/thread on tt_strlen/tt_strnlen).
 *  2. Cross-thread user32 paint/update flag concurrency (ShowWindow/SetWindowPos/RedrawWindow/
 *     GetUpdateRect/PrintWindow racing with owner-thread BeginPaint/EndPaint/DispatchMessage,
 *     pinning upd_lock + release/acquire synchronization of needs_paint/needs_ncpaint/
 *     ncpaint_dirty/erase_pending/internal_paint).
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, msg) do { \
    if (!(cond)) { printf("FAIL line %d: %s (gle=%lu)\n", __LINE__, (msg), (unsigned long)GetLastError()); g_fails++; } \
} while (0)

typedef size_t (__cdecl *pfn_strlen)(const char *);
typedef size_t (__cdecl *pfn_strnlen)(const char *, size_t);

static void test_crt_strlen_strnlen_dll(const char *dll_name, int required)
{
    HMODULE mod = LoadLibraryA(dll_name);
    if (!mod) {
        if (required) CHECK(0, "LoadLibrary CRT failed");
        return;
    }
    pfn_strlen fn_len = (pfn_strlen)GetProcAddress(mod, "strlen");
    pfn_strnlen fn_nlen = (pfn_strnlen)GetProcAddress(mod, "strnlen");
    CHECK(fn_len != NULL, "GetProcAddress strlen");
    CHECK(fn_nlen != NULL, "GetProcAddress strnlen");
    if (!fn_len || !fn_nlen) return;

    /* Exact-sized malloc(len + 1) places the NUL byte immediately before ASan's heap redzone
     * at every alignment 0..7 and every length 0..63, exercising SWAR 8-byte word reads. */
    for (size_t len = 0; len < 64; len++) {
        char *buf = (char *)malloc(len + 1);
        CHECK(buf != NULL, "malloc");
        if (!buf) continue;
        memset(buf, 'A' + (int)(len % 26), len);
        buf[len] = '\0';
        CHECK(fn_len(buf) == len, "strlen exact-sized heap buffer");
        CHECK(fn_nlen(buf, len + 16) == len, "strnlen limit > len on exact-sized heap buffer");
        CHECK(fn_nlen(buf, len) == len, "strnlen limit == len");
        if (len > 0) CHECK(fn_nlen(buf, len / 2) == len / 2, "strnlen truncated limit");
        if (len >= 3) {
            CHECK(fn_len(buf + 1) == len - 1, "strlen unaligned +1");
            CHECK(fn_nlen(buf + 3, len + 8) == len - 3, "strnlen unaligned +3");
        }
        free(buf);
    }
}

typedef struct PaintRaceCtx {
    HANDLE ready_ev;
    HANDLE stop_ev;
    HWND   hwnd;
    HWND   child;
    volatile LONG paints;
    volatile LONG ncpaints;
    volatile LONG erases;
} PaintRaceCtx;

static LRESULT CALLBACK race_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    PaintRaceCtx *ctx = (PaintRaceCtx *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        if (ctx) InterlockedIncrement(&ctx->paints);
        if (dc) EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_NCPAINT) {
        if (ctx) InterlockedIncrement(&ctx->ncpaints);
    }
    if (m == WM_ERASEBKGND) {
        if (ctx) InterlockedIncrement(&ctx->erases);
        return 1;
    }
    return DefWindowProcW(h, m, w, l);
}

static DWORD WINAPI owner_thread_proc(void *arg)
{
    PaintRaceCtx *ctx = (PaintRaceCtx *)arg;
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = race_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtSanPaintRaceClass1440";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, wc.lpszClassName, L"SanPaintRace",
                             WS_OVERLAPPEDWINDOW | WS_VISIBLE | WS_CLIPCHILDREN,
                             20, 20, 200, 160, NULL, NULL, wc.hInstance, NULL);
    HWND c = h ? CreateWindowExW(0, wc.lpszClassName, L"Child",
                                 WS_CHILD | WS_VISIBLE,
                                 10, 10, 80, 60, h, NULL, wc.hInstance, NULL) : NULL;
    if (h) SetWindowLongPtrW(h, GWLP_USERDATA, (LONG_PTR)ctx);
    if (c) SetWindowLongPtrW(c, GWLP_USERDATA, (LONG_PTR)ctx);
    ctx->hwnd = h;
    ctx->child = c;
    SetEvent(ctx->ready_ev);

    while (WaitForSingleObject(ctx->stop_ev, 0) != WAIT_OBJECT_0) {
        MSG msg;
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        if (h) {
            PAINTSTRUCT ps;
            HDC dc = BeginPaint(h, &ps);
            if (dc) EndPaint(h, &ps);
        }
        Sleep(1);
    }
    if (c) DestroyWindow(c);
    if (h) DestroyWindow(h);
    UnregisterClassW(wc.lpszClassName, wc.hInstance);
    return 0;
}

static void test_user32_paint_flags_race(void)
{
    PaintRaceCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.ready_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ctx.ready_ev && ctx.stop_ev, "CreateEvent");

    HANDLE th = CreateThread(NULL, 0, owner_thread_proc, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread owner");
    if (!th) return;

    CHECK(WaitForSingleObject(ctx.ready_ev, 5000) == WAIT_OBJECT_0, "owner window ready");
    CHECK(ctx.hwnd != NULL && ctx.child != NULL, "owner created parent & child");

    HDC memdc = CreateCompatibleDC(NULL);
    HBITMAP bmp = memdc ? CreateCompatibleBitmap(memdc, 64, 64) : NULL;
    HGDIOBJ old = (memdc && bmp) ? SelectObject(memdc, bmp) : NULL;

    for (int i = 0; i < 200; i++) {
        HWND target = (i & 1) ? ctx.child : ctx.hwnd;
        switch (i % 10) {
        case 0:
            ShowWindow(ctx.hwnd, (i & 2) ? SW_SHOWNORMAL : SW_SHOWNA);
            break;
        case 1:
            SetWindowPos(ctx.hwnd, NULL, 0, 0, 180 + (i % 40), 140 + (i % 30),
                         SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
            break;
        case 2:
            RedrawWindow(target, NULL, NULL,
                         RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_ERASENOW | RDW_ALLCHILDREN);
            break;
        case 3:
            InvalidateRect(target, NULL, TRUE);
            break;
        case 4: {
            RECT ur;
            GetUpdateRect(target, &ur, TRUE);
            break;
        }
        case 5:
            RedrawWindow(target, NULL, NULL, RDW_INTERNALPAINT | RDW_FRAME | RDW_UPDATENOW);
            break;
        case 6:
            if (memdc) PrintWindow(ctx.hwnd, memdc, 0);
            ValidateRect(target, NULL);
            break;
        case 7: {
            /* Exercise SetWindowLongW(GWL_STYLE/EXSTYLE) custom_frame & rect/client concurrency */
            LONG_PTR st = GetWindowLongPtrW(ctx.hwnd, GWL_STYLE);
            SetWindowLongPtrW(ctx.hwnd, GWL_STYLE, st ^ WS_THICKFRAME);
            LONG_PTR ex = GetWindowLongPtrW(ctx.hwnd, GWL_EXSTYLE);
            SetWindowLongPtrW(ctx.hwnd, GWL_EXSTYLE, ex ^ WS_EX_CLIENTEDGE);
            break;
        }
        case 8: {
            RECT wr, cr;
            GetWindowRect(ctx.hwnd, &wr);
            GetClientRect(ctx.hwnd, &cr);
            break;
        }
        case 9: {
            HDC wdc = GetWindowDC(ctx.hwnd);
            if (wdc) ReleaseDC(ctx.hwnd, wdc);
            break;
        }
        }
    }

    SetEvent(ctx.stop_ev);
    CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0, "owner thread joined cleanly");
    CloseHandle(th);
    if (old) SelectObject(memdc, old);
    if (bmp) DeleteObject(bmp);
    if (memdc) DeleteDC(memdc);
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.stop_ev);

    /* Ensure paint/NC/erase paths were actually exercised */
    CHECK(ctx.paints > 0 || ctx.ncpaints > 0 || ctx.erases > 0, "paint/nc/erase handlers ran");
}

int main(void)
{
    test_crt_strlen_strnlen_dll("msvcrt.dll", 1);
    test_crt_strlen_strnlen_dll("ucrtbase.dll", 0);
    test_user32_paint_flags_race();

    if (g_fails) {
        printf("TEST_P7F_SAN_FIXES_1440 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_P7F_SAN_FIXES_1440 OK\n");
    return 0;
}
