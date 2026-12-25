/*
 * Wave 951: Audit #1/#2 P0/P1/P2 User32 & GDI32 Hardening + Timer Lock-Free Fast Path
 *
 * Covers:
 *   1. Concurrent SetWindowTextW + FindWindowExW / InternalGetWindowText stress (5000 iters, no UAF/crash).
 *   2. GetObjectW/A negative cbBuffer (n=-1) and read-only output buffer -> 0 (no crash/corruption).
 *   3. GetDIBits / CreateDIBSection with read-only BITMAPINFO, guard-page palette tail, read-only bits,
 *      and huge biSize -> clean failure (no crash).
 *   4. ClipCursor((RECT*)0x1000) -> FALSE + ERROR_NOACCESS;
 *      LoadKeyboardLayoutA/W((void*)0x1000, 0) -> NULL + ERROR_NOACCESS.
 *   5. Timer lock-free fast path: armed long timer (5000ms) + tight PeekMessageW / MsgWaitForMultipleObjectsEx
 *      polls + short timer (30ms) still fires promptly.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); } \
} while (0)

typedef int (WINAPI *InternalGetWindowText_t)(HWND, LPWSTR, int);

/* ---- 1. Concurrent w->title stress ---- */
struct title_stress_ctx {
    HWND hwnd;
    volatile LONG stop;
    volatile LONG reader_iters;
    volatile LONG valid_reads;
    InternalGetWindowText_t pInternalGetWindowText;
};

static DWORD WINAPI title_reader_thread(LPVOID arg)
{
    struct title_stress_ctx *ctx = (struct title_stress_ctx *)arg;
    WCHAR buf[256];
    for (int i = 0; i < 5000 || !InterlockedCompareExchange(&ctx->stop, 0, 0); i++) {
        if (i >= 5000 && InterlockedCompareExchange(&ctx->stop, 0, 0)) break;
        if (ctx->pInternalGetWindowText) {
            buf[0] = 0;
            int n = ctx->pInternalGetWindowText(ctx->hwnd, buf, 256);
            if (n > 0 && wcsncmp(buf, L"W951_", 5) == 0)
                InterlockedIncrement(&ctx->valid_reads);
        }
        HWND f = FindWindowExW(NULL, NULL, L"Wave951TitleCls", L"W951_MATCH");
        (void)f;
        InterlockedIncrement(&ctx->reader_iters);
        if (i >= 20000) break;
    }
    return 0;
}

static void test_title_uaf_stress(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"Wave951TitleCls";
    RegisterClassW(&wc);

    HWND h = CreateWindowExW(0, L"Wave951TitleCls", L"W951_INIT", WS_OVERLAPPEDWINDOW,
                             10, 10, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW failed");
    if (!h) return;

    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    struct title_stress_ctx ctx = {};
    ctx.hwnd = h;
    ctx.pInternalGetWindowText = u32 ? (InternalGetWindowText_t)GetProcAddress(u32, "InternalGetWindowText") : NULL;
    CHECK(ctx.pInternalGetWindowText != NULL, "InternalGetWindowText missing");

    HANDLE th = CreateThread(NULL, 0, title_reader_thread, &ctx, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");

    WCHAR title[128];
    for (int i = 0; i < 5000; i++) {
        if ((i & 7) == 0)
            wcscpy(title, L"W951_MATCH");
        else
            wsprintfW(title, L"W951_%d_abcdefghijklmnopqrstuvwxyz_%d", i, i * 17);
        /* DefWindowProcW directly mutates w->title via WM_SETTEXT without blocking on cross-thread SendMessage */
        DefWindowProcW(h, WM_SETTEXT, 0, (LPARAM)title);
    }
    InterlockedExchange(&ctx.stop, 1);
    if (th) {
        DWORD w = WaitForSingleObject(th, 10000);
        CHECK(w == WAIT_OBJECT_0, "reader thread timed out w=%lu", (unsigned long)w);
        CloseHandle(th);
    }
    CHECK(ctx.reader_iters >= 5000 && ctx.valid_reads > 0,
          "title stress iters=%ld valid=%ld", (long)ctx.reader_iters, (long)ctx.valid_reads);

    /* Final sanity check */
    SetWindowTextW(h, L"W951_FINAL");
    HWND found = FindWindowExW(NULL, NULL, L"Wave951TitleCls", L"W951_FINAL");
    CHECK(found == h, "FindWindowExW final mismatch got=%p want=%p", (void *)found, (void *)h);
    WCHAR out[64] = {};
    int got = ctx.pInternalGetWindowText ? ctx.pInternalGetWindowText(h, out, 64) : 0;
    CHECK(got == 10 && wcscmp(out, L"W951_FINAL") == 0, "InternalGetWindowText final got=%d", got);

    DestroyWindow(h);
}

/* ---- 2. GetObjectW/A negative n & read-only buffer ---- */
static void test_get_object_hardening(void)
{
    HFONT hf = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    HPEN hp = (HPEN)GetStockObject(BLACK_PEN);
    HBRUSH hb = (HBRUSH)GetStockObject(WHITE_BRUSH);
    HBITMAP hbm = CreateBitmap(4, 4, 1, 32, NULL);
    HPALETTE hpal = (HPALETTE)GetStockObject(DEFAULT_PALETTE);
    CHECK(hf && hp && hb && hbm && hpal, "GDI objects creation");

    LOGFONTW lfw = {};
    /* recorded on Windows 11 26100 (own-tests wave_951:122-125, sweep298 values.GetObject*.size_-1): cb is unsigned */
    BYTE objbuf[512] = {};
    CHECK(GetObjectW(hf, -1, objbuf) == 356, "GetObjectW(hfont, -1, buf) must return 356");
    CHECK(GetObjectA(hf, -1, objbuf) == 260, "GetObjectA(hfont, -1, buf) must return 260");
    CHECK(GetObjectW(hf, -100, objbuf) == 356, "GetObjectW(hfont, -100, buf) must return 356");
    CHECK(GetObjectW(hb, -1, objbuf) == (int)sizeof(LOGBRUSH), "GetObjectW(hbrush, -1, buf) must return sizeof(LOGBRUSH)");

    /* Read-only page output buffer must fail cleanly and not poison gdi_lock. GetObjectW of Win11 26100 x64 leaves the last error
     * alone (sweep290 getobj.GetObjectW.*.PAGE_READONLY: "0 kept" for all five kinds; x86: pen, brush, bitmap 998) */
#ifdef _WIN64
    const DWORD ro_err = 0xdead;
#else
    const DWORD ro_err = ERROR_NOACCESS;
#endif
    SYSTEM_INFO si; GetSystemInfo(&si);
    void *ro = VirtualAlloc(NULL, si.dwPageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(ro != NULL, "VirtualAlloc PAGE_READONLY");
    if (ro) {
        SetLastError(0xdead);
        CHECK(GetObjectW(hf, sizeof(LOGFONTW), ro) == 0 && GetLastError() == ro_err,
              "GetObjectW(hfont, ro) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetObjectA(hf, sizeof(LOGFONTA), ro) == 0 && GetLastError() == ERROR_NOACCESS,
              "GetObjectA(hfont, ro) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0xdead);
        CHECK(GetObjectW(hp, sizeof(LOGPEN), ro) == 0 && GetLastError() == ro_err,
              "GetObjectW(hpen, ro) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0xdead);
        CHECK(GetObjectW(hb, sizeof(LOGBRUSH), ro) == 0 && GetLastError() == ro_err,
              "GetObjectW(hbrush, ro) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0xdead);
        CHECK(GetObjectW(hbm, sizeof(BITMAP), ro) == 0 && GetLastError() == ro_err,
              "GetObjectW(hbm, ro) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0xdead);
        CHECK(GetObjectW(hpal, sizeof(WORD), ro) == 0 && GetLastError() == ro_err,
              "GetObjectW(hpal, ro) gle=%lu", (unsigned long)GetLastError());
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Verify normal GetObjectW still works (gdi_lock not poisoned) */
    CHECK(GetObjectW(hf, sizeof(LOGFONTW), &lfw) == (int)sizeof(LOGFONTW), "GetObjectW valid after ro");
    if (hbm) DeleteObject(hbm);
}

/* ---- 3. GetDIBits / dib_parse bounds & write probes ---- */
static void test_dib_hardening(void)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bmp = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(dc && bmp, "DC/BMP creation");
    if (!dc || !bmp) return;

    SYSTEM_INFO si; GetSystemInfo(&si);
    DWORD ps = si.dwPageSize;
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, ps * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;

        /* 3a. Read-only BITMAPINFO to GetDIBits -> clean failure */
        BITMAPINFO *ro_bi = (BITMAPINFO *)pages;
        memset(ro_bi, 0, sizeof(*ro_bi));
        ro_bi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        ro_bi->bmiHeader.biWidth = 4;
        ro_bi->bmiHeader.biHeight = 4;
        ro_bi->bmiHeader.biPlanes = 1;
        ro_bi->bmiHeader.biBitCount = 32;
        ro_bi->bmiHeader.biCompression = BI_RGB;
        CHECK(VirtualProtect(pages, ps, PAGE_READONLY, &oldp), "VirtualProtect RO");
        DWORD px[16] = {};
        CHECK(GetDIBits(dc, bmp, 0, 4, px, ro_bi, DIB_RGB_COLORS) == 0, "GetDIBits RO BITMAPINFO must fail");
        CHECK(GetDIBits(dc, bmp, 0, 4, NULL, ro_bi, DIB_RGB_COLORS) == 0, "GetDIBits RO query must fail");

        /* Restore RW on page 0, set guard PAGE_NOACCESS on page 1 */
        CHECK(VirtualProtect(pages, ps, PAGE_READWRITE, &oldp), "VirtualProtect RW");
        CHECK(VirtualProtect(pages + ps, ps, PAGE_NOACCESS, &oldp), "VirtualProtect guard");

        /* 3b. 8bpp BITMAPINFOHEADER right before guard page: 256*4 palette overflows into guard page */
        BITMAPINFO *edge_bi = (BITMAPINFO *)(pages + ps - sizeof(BITMAPINFOHEADER));
        memset(edge_bi, 0, sizeof(BITMAPINFOHEADER));
        edge_bi->bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        edge_bi->bmiHeader.biWidth = 4;
        edge_bi->bmiHeader.biHeight = 4;
        edge_bi->bmiHeader.biPlanes = 1;
        edge_bi->bmiHeader.biBitCount = 8;
        edge_bi->bmiHeader.biCompression = BI_RGB;
        CHECK(GetDIBits(dc, bmp, 0, 4, px, edge_bi, DIB_RGB_COLORS) == 0,
              "GetDIBits 8bpp guard palette must fail cleanly");

        void *dib_bits = NULL;
        HBITMAP dib = CreateDIBSection(dc, edge_bi, DIB_RGB_COLORS, &dib_bits, NULL, 0);
        CHECK(dib == NULL, "CreateDIBSection 8bpp guard palette must fail cleanly");
        if (dib) DeleteObject(dib);

        /* 3c. Huge biSize -> clean failure */
        BITMAPINFO big_bi = {};
        big_bi.bmiHeader.biSize = 0x100000;
        big_bi.bmiHeader.biWidth = 4;
        big_bi.bmiHeader.biHeight = 4;
        big_bi.bmiHeader.biPlanes = 1;
        big_bi.bmiHeader.biBitCount = 8;
        CHECK(GetDIBits(dc, bmp, 0, 4, px, &big_bi, DIB_RGB_COLORS) == 0,
              "GetDIBits huge biSize must fail");
        CHECK(CreateDIBSection(dc, &big_bi, DIB_RGB_COLORS, &dib_bits, NULL, 0) == NULL,
              "CreateDIBSection huge biSize must fail");

        /* 3d. Read-only bits buffer to GetDIBits -> clean failure */
        BITMAPINFO ok_bi = {};
        ok_bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        ok_bi.bmiHeader.biWidth = 4;
        ok_bi.bmiHeader.biHeight = 4;
        ok_bi.bmiHeader.biPlanes = 1;
        ok_bi.bmiHeader.biBitCount = 32;
        ok_bi.bmiHeader.biCompression = BI_RGB;
        CHECK(VirtualProtect(pages, ps, PAGE_READONLY, &oldp), "VirtualProtect bits RO");
        CHECK(GetDIBits(dc, bmp, 0, 4, pages, &ok_bi, DIB_RGB_COLORS) == 0,
              "GetDIBits RO bits must fail cleanly");

        VirtualFree(pages, 0, MEM_RELEASE);
    }

    DeleteObject(bmp);
    DeleteDC(dc);
}

/* ---- 4. ClipCursor & LoadKeyboardLayoutA/W pointer probes ---- */
static void test_input_ptr_probes(void)
{
    SetLastError(0);
    BOOL r = ClipCursor((const RECT *)(uintptr_t)0x1000);
    CHECK(!r && GetLastError() == ERROR_NOACCESS,
          "ClipCursor(0x1000) r=%d gle=%lu", r, (unsigned long)GetLastError());

    SetLastError(0);
    HKL ka = LoadKeyboardLayoutA((LPCSTR)(uintptr_t)0x1000, 0);
    CHECK(ka == NULL && GetLastError() == ERROR_NOACCESS,
          "LoadKeyboardLayoutA(0x1000) hkl=%p gle=%lu", (void *)ka, (unsigned long)GetLastError());

    SetLastError(0);
    HKL kw = LoadKeyboardLayoutW((LPCWSTR)(uintptr_t)0x1000, 0);
    CHECK(kw == NULL && GetLastError() == ERROR_NOACCESS,
          "LoadKeyboardLayoutW(0x1000) hkl=%p gle=%lu", (void *)kw, (unsigned long)GetLastError());

    /* Overlong readable string still yields ERROR_INVALID_PARAMETER */
    SetLastError(0);
    ka = LoadKeyboardLayoutA("0123456789ABCDEF01234", 0);
    CHECK(ka == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
          "LoadKeyboardLayoutA(overlong) gle=%lu", (unsigned long)GetLastError());

    /* Valid layout still loads */
    ka = LoadKeyboardLayoutA("00000409", 0);
    CHECK(ka != NULL, "LoadKeyboardLayoutA(00000409) failed gle=%lu", (unsigned long)GetLastError());
}

/* ---- 5. Timer lock-free fast path ---- */
static void test_timer_fastpath(void)
{
    HWND h = CreateWindowExW(0, L"STATIC", L"W951Timer", 0, 0, 0, 10, 10,
                             HWND_MESSAGE, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(h != NULL, "timer HWND_MESSAGE creation");
    if (!h) return;

    /* Drain any creation messages */
    MSG msg;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {}

    /* Arm a long 5000ms timer (heartbeat) -> PeekMessageW & MsgWaitForMultipleObjectsEx stay fast */
    UINT_PTR t_long = SetTimer(h, 1, 5000, NULL);
    CHECK(t_long == 1, "SetTimer(5000) failed");

    DWORD t0 = GetTickCount();
    int empty_peeks = 0;
    for (int i = 0; i < 2000; i++) {
        if (!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) empty_peeks++;
    }
    DWORD mw_poll = MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_ALLINPUT, 0);
    CHECK(empty_peeks == 2000, "expected 2000 empty peeks, got %d", empty_peeks);
    CHECK(mw_poll == WAIT_TIMEOUT, "MsgWait poll with 5000ms timer got=%lu", (unsigned long)mw_poll);

    /* Arm a short 30ms timer while 5000ms timer is still active -> must fire promptly via PeekMessageW */
    UINT_PTR t_short = SetTimer(h, 2, 30, NULL);
    CHECK(t_short == 2, "SetTimer(30) failed");

    BOOL got_short = FALSE;
    DWORD s0 = GetTickCount();
    while (GetTickCount() - s0 < 1500) {
        if (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
            if (msg.message == WM_TIMER && msg.hwnd == h && msg.wParam == 2) {
                got_short = TRUE;
                break;
            }
        } else {
            Sleep(1);
        }
    }
    DWORD elapsed_peek = GetTickCount() - s0;
    CHECK(got_short && elapsed_peek < 1000,
          "short timer via PeekMessageW got=%d elapsed=%lums", got_short, (unsigned long)elapsed_peek);

    /* Short timer must also wake MsgWaitForMultipleObjectsEx promptly */
    DWORD m0 = GetTickCount();
    DWORD mw = MsgWaitForMultipleObjectsEx(0, NULL, 1000, QS_TIMER, 0);
    DWORD elapsed_mw = GetTickCount() - m0;
    CHECK(mw == WAIT_OBJECT_0 && elapsed_mw < 1000,
          "short timer via MsgWait mw=%lu elapsed=%lums", (unsigned long)mw, (unsigned long)elapsed_mw);
    BOOL got_short2 = FALSE;
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
        if (msg.message == WM_TIMER && msg.hwnd == h && msg.wParam == 2) got_short2 = TRUE;
    }
    CHECK(got_short2, "WM_TIMER id=2 after MsgWait wakeup");
    (void)t0;

    KillTimer(h, 2);
    KillTimer(h, 1);
    DestroyWindow(h);
}

int main(void)
{
    test_title_uaf_stress();
    test_get_object_hardening();
    test_dib_hardening();
    test_input_ptr_probes();
    test_timer_fastpath();

    printf("wave_951: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("WAVE_951 OK\n");
    return g_fail ? 1 : 0;
}
