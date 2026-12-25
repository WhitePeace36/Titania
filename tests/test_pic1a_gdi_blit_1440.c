/* Regression test for PIC-1a: off-lock window-DC 32-bpp BitBlt/FillRect parallelism
 * and full synchronization with resize, child-visibility, same-window draw, destroy, and SuspendThread. */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

static const WCHAR kClsName[] = L"Pic1aGdiBlitCls";

static LRESULT CALLBACK wnd_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void register_cls(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = wnd_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = kClsName;
    RegisterClassW(&wc);
}

static HWND make_popup(int w, int h, DWORD extra_style)
{
    return CreateWindowExW(0, kClsName, L"", WS_POPUP | WS_VISIBLE | extra_style,
                           0, 0, w, h, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static HDC make_ddb_src(HDC ref, int w, int h, COLORREF color, HBITMAP *out_bm)
{
    HDC mdc = CreateCompatibleDC(ref);
    HBITMAP bm = CreateCompatibleBitmap(ref, w, h);
    SelectObject(mdc, bm);
    HBRUSH br = CreateSolidBrush(color);
    RECT rc = { 0, 0, w, h };
    FillRect(mdc, &rc, br);
    DeleteObject(br);
    *out_bm = bm;
    return mdc;
}

static HDC make_dib_src(HDC ref, int w, int h, COLORREF color, HBITMAP *out_bm)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    DWORD *bits = NULL;
    HDC mdc = CreateCompatibleDC(ref);
    HBITMAP bm = CreateDIBSection(ref, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
    SelectObject(mdc, bm);
    DWORD px = ((DWORD)GetRValue(color) << 16) | ((DWORD)GetGValue(color) << 8) | (DWORD)GetBValue(color);
    if (bits) {
        size_t n = (size_t)w * (size_t)h;
        for (size_t i = 0; i < n; i++) bits[i] = px;
    }
    *out_bm = bm;
    return mdc;
}

/* ---- Test 1A: off-lock gdi_lock parallelism across two windows */
#define PAR_ROUNDS 12
struct probe_ctx {
    HDC hdc2;
    HDC src_tiny;
    volatile LONG round_id;
    volatile LONG stop;
    LONG round_ops[PAR_ROUNDS + 1];
};

static DWORD WINAPI probe_thread(void *arg)
{
    struct probe_ctx *c = (struct probe_ctx *)arg;
    LONG last_round = 0;
    int seen_in_round = 0;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        LONG r = InterlockedCompareExchange(&c->round_id, 0, 0);
        if (r <= 0 || r > PAR_ROUNDS) {
            YieldProcessor();
            continue;
        }
        if (r != last_round) {
            last_round = r;
            seen_in_round = 0;
        }
        BitBlt(c->hdc2, 0, 0, 1, 1, c->src_tiny, 0, 0, SRCCOPY);
        if (InterlockedCompareExchange(&c->round_id, 0, 0) == r) {
            /* Skip first call per round so any pre-lock slip-in cannot mask a held gdi_lock. */
            if (++seen_in_round > 1)
                c->round_ops[r]++;
        }
    }
    return 0;
}

static int cmp_long(const void *a, const void *b)
{
    LONG x = *(const LONG *)a, y = *(const LONG *)b;
    return (x > y) - (x < y);
}

static void test_offlock_parallelism(void)
{
    const int W = 2048, H = 2048;
    HWND w1 = make_popup(W, H, 0);
    HWND w2 = make_popup(64, 64, 0);
    CHECK(w1 && w2, "create windows failed");
    HDC hdc1 = GetDC(w1);
    HDC hdc2 = GetDC(w2);
    CHECK(hdc1 && hdc2, "GetDC failed");

    HBITMAP bm_ddb = NULL, bm_dib = NULL, bm_tiny = NULL;
    HDC src_ddb = make_ddb_src(hdc1, W, H, RGB(0x12, 0x34, 0x56), &bm_ddb);
    HDC src_dib = make_dib_src(hdc1, W, H, RGB(0x65, 0x43, 0x21), &bm_dib);
    HDC src_tiny = make_ddb_src(hdc2, 1, 1, RGB(0xAA, 0xBB, 0xCC), &bm_tiny);

    HDC srcs[2] = { src_ddb, src_dib };
    COLORREF cols[2] = { RGB(0x12, 0x34, 0x56), RGB(0x65, 0x43, 0x21) };
    const char *names[2] = { "DDB", "DIBSection" };

    for (int s = 0; s < 2; s++) {
        struct probe_ctx ctx;
        memset(&ctx, 0, sizeof ctx);
        ctx.hdc2 = hdc2;
        ctx.src_tiny = src_tiny;
        HANDLE th = CreateThread(NULL, 0, probe_thread, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread probe failed");
        for (int r = 1; r <= PAR_ROUNDS; r++) {
            InterlockedExchange(&ctx.round_id, r);
            BOOL ok = BitBlt(hdc1, 0, 0, W, H, srcs[s], 0, 0, SRCCOPY);
            InterlockedExchange(&ctx.round_id, 0);
            CHECK(ok, "BitBlt %s failed", names[s]);
        }
        InterlockedExchange(&ctx.stop, 1);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "probe thread join timeout");
        CloseHandle(th);

        LONG sorted[PAR_ROUNDS];
        memcpy(sorted, &ctx.round_ops[1], sizeof sorted);
        qsort(sorted, PAR_ROUNDS, sizeof(LONG), cmp_long);
        LONG med = sorted[PAR_ROUNDS / 2];
        printf("offlock %s median_ops=%ld (min=%ld max=%ld)\n",
               names[s], (long)med, (long)sorted[0], (long)sorted[PAR_ROUNDS - 1]);
        CHECK(med >= 20, "BitBlt %s into window DC held gdi_lock (median_ops=%ld < 20)", names[s], (long)med);

        COLORREF p0 = GetPixel(hdc1, 0, 0);
        COLORREF pm = GetPixel(hdc1, W / 2, H / 2);
        COLORREF pe = GetPixel(hdc1, W - 1, H - 1);
        CHECK(p0 == cols[s] && pm == cols[s] && pe == cols[s],
              "%s pixel mismatch: got %06lx/%06lx/%06lx want %06lx",
              names[s], (unsigned long)p0, (unsigned long)pm, (unsigned long)pe, (unsigned long)cols[s]);
        CHECK(GetPixel(hdc2, 0, 0) == RGB(0xAA, 0xBB, 0xCC), "w2 pixel mismatch");
    }

    DeleteDC(src_ddb); DeleteObject(bm_ddb);
    DeleteDC(src_dib); DeleteObject(bm_dib);
    DeleteDC(src_tiny); DeleteObject(bm_tiny);
    ReleaseDC(w1, hdc1); ReleaseDC(w2, hdc2);
    DestroyWindow(w1); DestroyWindow(w2);
}

/* ---- Test 1B: 4 windows blitting/filling concurrently */
struct multi_ctx {
    HWND hwnd;
    COLORREF col;
    HANDLE go_ev;
};

static DWORD WINAPI multi_worker(void *arg)
{
    struct multi_ctx *c = (struct multi_ctx *)arg;
    HDC hdc = GetDC(c->hwnd);
    HBITMAP bm_ddb = NULL, bm_dib = NULL;
    HDC src_ddb = make_ddb_src(hdc, 256, 256, c->col, &bm_ddb);
    HDC src_dib = make_dib_src(hdc, 256, 256, c->col, &bm_dib);
    HBRUSH br = CreateSolidBrush(c->col);
    RECT rc = { 0, 0, 256, 256 };

    WaitForSingleObject(c->go_ev, 5000);
    for (int i = 0; i < 40; i++) {
        PatBlt(hdc, 0, 0, 256, 256, (i & 1) ? WHITENESS : BLACKNESS);
        FillRect(hdc, &rc, br);
        BitBlt(hdc, 0, 0, 256, 256, (i & 1) ? src_ddb : src_dib, 0, 0, SRCCOPY);
    }
    DeleteObject(br);
    DeleteDC(src_ddb); DeleteObject(bm_ddb);
    DeleteDC(src_dib); DeleteObject(bm_dib);
    ReleaseDC(c->hwnd, hdc);
    return 0;
}

static void test_multi_window_parallel(void)
{
    static const COLORREF cols[4] = {
        RGB(0x11, 0x22, 0x33), RGB(0x44, 0x55, 0x66),
        RGB(0x77, 0x88, 0x99), RGB(0xAA, 0xBB, 0xCC)
    };
    struct multi_ctx ctx[4];
    HANDLE th[4];
    HANDLE go_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < 4; i++) {
        ctx[i].hwnd = make_popup(256, 256, 0);
        ctx[i].col = cols[i];
        ctx[i].go_ev = go_ev;
        CHECK(ctx[i].hwnd != NULL, "multi window %d create failed", i);
        th[i] = CreateThread(NULL, 0, multi_worker, &ctx[i], 0, NULL);
        CHECK(th[i] != NULL, "multi thread %d create failed", i);
    }
    SetEvent(go_ev);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 5000) == WAIT_OBJECT_0, "multi workers timeout");
    for (int i = 0; i < 4; i++) {
        CloseHandle(th[i]);
        HDC hdc = GetDC(ctx[i].hwnd);
        COLORREF p0 = GetPixel(hdc, 0, 0);
        COLORREF pm = GetPixel(hdc, 128, 128);
        COLORREF pe = GetPixel(hdc, 255, 255);
        CHECK(p0 == cols[i] && pm == cols[i] && pe == cols[i],
              "multi win %d pixel mismatch: %06lx/%06lx/%06lx != %06lx",
              i, (unsigned long)p0, (unsigned long)pm, (unsigned long)pe, (unsigned long)cols[i]);
        ReleaseDC(ctx[i].hwnd, hdc);
        DestroyWindow(ctx[i].hwnd);
    }
    CloseHandle(go_ev);
}

/* ---- Test 1C: same-window unhooked stress (BitBlt + FillRect + resize + child toggle) */
struct stress_ctx {
    HWND hwnd;
    COLORREF col;
    volatile LONG stop;
};

static DWORD WINAPI stress_worker(void *arg)
{
    struct stress_ctx *c = (struct stress_ctx *)arg;
    HDC hdc = GetDC(c->hwnd);
    HBITMAP bm = NULL;
    HDC src = make_ddb_src(hdc, 320, 240, c->col, &bm);
    HBRUSH br = CreateSolidBrush(c->col);
    RECT rc = { 0, 0, 320, 240 };
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        BitBlt(hdc, 0, 0, 320, 240, src, 0, 0, SRCCOPY);
        FillRect(hdc, &rc, br);
        (void)GetPixel(hdc, 10, 10);
    }
    DeleteObject(br);
    DeleteDC(src); DeleteObject(bm);
    ReleaseDC(c->hwnd, hdc);
    return 0;
}

static void test_same_window_stress(void)
{
    HWND parent = make_popup(320, 240, WS_CLIPCHILDREN);
    HWND child = CreateWindowExW(0, kClsName, L"", WS_CHILD, 40, 40, 80, 80, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(parent && child, "stress windows failed");
    struct stress_ctx c1 = { parent, RGB(0x20, 0x80, 0x40), 0 };
    struct stress_ctx c2 = { parent, RGB(0x80, 0x20, 0x60), 0 };
    HANDLE t1 = CreateThread(NULL, 0, stress_worker, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, stress_worker, &c2, 0, NULL);
    for (int i = 0; i < 16; i++) {
        SetWindowPos(parent, NULL, 0, 0, (i & 1) ? 400 : 200, (i & 1) ? 300 : 160, SWP_NOMOVE | SWP_NOZORDER);
        ShowWindow(child, (i & 1) ? SW_SHOW : SW_HIDE);
    }
    InterlockedExchange(&c1.stop, 1);
    InterlockedExchange(&c2.stop, 1);
    CHECK(WaitForSingleObject(t1, 5000) == WAIT_OBJECT_0, "stress t1 timeout");
    CHECK(WaitForSingleObject(t2, 5000) == WAIT_OBJECT_0, "stress t2 timeout");
    CloseHandle(t1); CloseHandle(t2);
    ShowWindow(child, SW_HIDE);
    SetWindowPos(parent, NULL, 0, 0, 320, 240, SWP_NOMOVE | SWP_NOZORDER);
    HDC hdc = GetDC(parent);
    HBITMAP bm = NULL;
    HDC src = make_ddb_src(hdc, 320, 240, RGB(0x01, 0x02, 0x03), &bm);
    CHECK(BitBlt(hdc, 0, 0, 320, 240, src, 0, 0, SRCCOPY), "final BitBlt failed");
    CHECK(GetPixel(hdc, 100, 100) == RGB(0x01, 0x02, 0x03), "final stress pixel mismatch");
    DeleteDC(src); DeleteObject(bm);
    ReleaseDC(parent, hdc);
    DestroyWindow(parent);
}

/* ---- Deterministic mid-blit race tests (run with TITANIA_TEST_HOOKS=1 TITANIA_TEST_GDI_BLIT_PAUSE_MS=25) */
struct race_blit_ctx {
    HWND hwnd;
    HDC hdc;          /* NULL -> worker calls GetDC/ReleaseDC itself */
    HDC src;
    HBRUSH brush;     /* non-NULL -> FillRect instead of BitBlt */
    int w, h;
    HANDLE started_ev;
    BOOL ret;
};

static DWORD WINAPI race_blit_worker(void *arg)
{
    struct race_blit_ctx *c = (struct race_blit_ctx *)arg;
    HDC dc = c->hdc ? c->hdc : GetDC(c->hwnd);
    SetEvent(c->started_ev);
    if (c->brush) {
        RECT rc = { 0, 0, c->w, c->h };
        c->ret = FillRect(dc, &rc, c->brush) != 0;
    } else {
        c->ret = BitBlt(dc, 0, 0, c->w, c->h, c->src, 0, 0, SRCCOPY);
    }
    if (!c->hdc) ReleaseDC(c->hwnd, dc);
    return 0;
}

static void fill_win(HDC hdc, int w, int h, COLORREF col)
{
    HBRUSH br = CreateSolidBrush(col);
    RECT rc = { 0, 0, w, h };
    FillRect(hdc, &rc, br);
    DeleteObject(br);
}

static void run_races(void)
{
    const int W = 300, H = 300;
    const COLORREF RED = RGB(255, 0, 0), GREEN = RGB(0, 255, 0), BLUE = RGB(0, 0, 255), YELLOW = RGB(255, 255, 0);

    /* Race 2A: SetWindowPos resize during mid-blit copy */
    {
        HWND w = make_popup(W, H, 0);
        HDC hdc = GetDC(w);
        fill_win(hdc, W, H, RED);
        HBITMAP bm = NULL;
        HDC src = make_ddb_src(hdc, W, H, GREEN, &bm);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct race_blit_ctx c = { w, hdc, src, NULL, W, H, ev, FALSE };
        HANDLE th = CreateThread(NULL, 0, race_blit_worker, &c, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(8);
        SetWindowPos(w, NULL, 0, 0, 400, 400, SWP_NOMOVE | SWP_NOZORDER);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "race_resize join timeout");
        CloseHandle(th); CloseHandle(ev);
        CHECK(c.ret, "race_resize BitBlt returned FALSE");
        COLORREF top_px = GetPixel(hdc, 10, 10);
        COLORREF bot_px = GetPixel(hdc, 10, 250);
        CHECK(top_px == GREEN && bot_px == GREEN,
              "race_resize lost pixels: top=%06lx bot=%06lx want=%06lx",
              (unsigned long)top_px, (unsigned long)bot_px, (unsigned long)GREEN);
        DeleteDC(src); DeleteObject(bm);
        ReleaseDC(w, hdc);
        DestroyWindow(w);
    }

    /* Race 2B: Child ShowWindow + paint during parent mid-blit copy */
    {
        HWND parent = make_popup(W, H, WS_CLIPCHILDREN);
        HWND child = CreateWindowExW(0, kClsName, L"", WS_CHILD, 50, 180, 100, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
        HDC hdcP = GetDC(parent);
        fill_win(hdcP, W, H, RED);
        HBITMAP bm = NULL;
        HDC src = make_ddb_src(hdcP, W, H, GREEN, &bm);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct race_blit_ctx c = { parent, hdcP, src, NULL, W, H, ev, FALSE };
        HANDLE th = CreateThread(NULL, 0, race_blit_worker, &c, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(8);
        ShowWindow(child, SW_SHOW);
        HDC hdcC = GetDC(child);
        fill_win(hdcC, 100, 100, BLUE);
        ReleaseDC(child, hdcC);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "race_child_show join timeout");
        CloseHandle(th); CloseHandle(ev);
        hdcC = GetDC(child);
        COLORREF cpx = GetPixel(hdcC, 50, 50);
        ReleaseDC(child, hdcC);
        COLORREF ppx = GetPixel(hdcP, 10, 250);
        CHECK(cpx == BLUE, "race_child_show child overwritten: got %06lx want %06lx", (unsigned long)cpx, (unsigned long)BLUE);
        CHECK(ppx == GREEN, "race_child_show parent bottom mismatch: got %06lx want %06lx", (unsigned long)ppx, (unsigned long)GREEN);
        DeleteDC(src); DeleteObject(bm);
        ReleaseDC(parent, hdcP);
        DestroyWindow(parent);
    }

    /* Race 2C: Same-window GetPixel and FillRect during mid-blit copy */
    {
        HWND w = make_popup(W, H, 0);
        HDC hdc = GetDC(w);
        fill_win(hdc, W, H, RED);
        HBITMAP bm = NULL;
        HDC src = make_ddb_src(hdc, W, H, GREEN, &bm);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct race_blit_ctx c = { w, hdc, src, NULL, W, H, ev, FALSE };
        HANDLE th = CreateThread(NULL, 0, race_blit_worker, &c, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(8);
        COLORREF mid_px = GetPixel(hdc, 10, 250);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "race_getpixel join timeout");
        CloseHandle(th);
        CHECK(mid_px == GREEN, "race_getpixel saw torn bottom half: got %06lx want %06lx", (unsigned long)mid_px, (unsigned long)GREEN);

        fill_win(hdc, W, H, RED);
        ResetEvent(ev);
        th = CreateThread(NULL, 0, race_blit_worker, &c, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(8);
        fill_win(hdc, W, H, YELLOW);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "race_fillrect join timeout");
        CloseHandle(th); CloseHandle(ev);
        COLORREF top_px = GetPixel(hdc, 10, 10);
        COLORREF bot_px = GetPixel(hdc, 10, 250);
        CHECK(top_px == YELLOW && bot_px == YELLOW,
              "race_fillrect overwritten by stale blit: top=%06lx bot=%06lx want=%06lx",
              (unsigned long)top_px, (unsigned long)bot_px, (unsigned long)YELLOW);
        DeleteDC(src); DeleteObject(bm);
        ReleaseDC(w, hdc);
        DestroyWindow(w);
    }

    /* Race 2D: DestroyWindow during mid-blit copy (both owner-DC and worker-DC) */
    for (int worker_dc = 0; worker_dc < 2; worker_dc++) {
        HWND w = make_popup(W, H, 0);
        HDC ref = GetDC(w);
        HBITMAP bm = NULL;
        HDC src = make_ddb_src(ref, W, H, GREEN, &bm);
        if (worker_dc) { ReleaseDC(w, ref); ref = NULL; }
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct race_blit_ctx c = { w, ref, src, NULL, W, H, ev, FALSE };
        HANDLE th = CreateThread(NULL, 0, race_blit_worker, &c, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(8);
        CHECK(DestroyWindow(w), "race_destroy(%d) DestroyWindow failed", worker_dc);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "race_destroy(%d) join timeout", worker_dc);
        CloseHandle(th); CloseHandle(ev);
        DeleteDC(src); DeleteObject(bm);
    }

    /* Race 2E: SuspendThread during mid-blit copy must NOT deadlock GDI waiters */
    {
        HWND w = make_popup(W, H, 0);
        HDC hdc = GetDC(w);
        fill_win(hdc, W, H, RED);
        HBITMAP bm = NULL;
        HDC src = make_ddb_src(hdc, W, H, GREEN, &bm);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct race_blit_ctx c = { w, hdc, src, NULL, W, H, ev, FALSE };
        HANDLE th = CreateThread(NULL, 0, race_blit_worker, &c, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(8);
        DWORD sc = SuspendThread(th);
        CHECK(sc != (DWORD)-1, "race_suspend SuspendThread failed");
        COLORREF px = GetPixel(hdc, 10, 250);
        CHECK(px == GREEN, "race_suspend pixel mismatch: got %06lx want %06lx", (unsigned long)px, (unsigned long)GREEN);
        ResumeThread(th);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "race_suspend join timeout");
        CloseHandle(th); CloseHandle(ev);
        DeleteDC(src); DeleteObject(bm);
        ReleaseDC(w, hdc);
        DestroyWindow(w);
    }

    /* Race 2F: Off-lock FillRect + SetWindowPos resize */
    {
        HWND w = make_popup(W, H, 0);
        HDC hdc = GetDC(w);
        fill_win(hdc, W, H, RED);
        HBRUSH gbr = CreateSolidBrush(GREEN);
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        struct race_blit_ctx c = { w, hdc, NULL, gbr, W, H, ev, FALSE };
        HANDLE th = CreateThread(NULL, 0, race_blit_worker, &c, 0, NULL);
        WaitForSingleObject(ev, 2000);
        Sleep(8);
        SetWindowPos(w, NULL, 0, 0, 360, 360, SWP_NOMOVE | SWP_NOZORDER);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "race_fillrect_resize join timeout");
        CloseHandle(th); CloseHandle(ev);
        COLORREF bot_px = GetPixel(hdc, 10, 250);
        CHECK(bot_px == GREEN, "race_fillrect_resize lost pixels: got %06lx want %06lx", (unsigned long)bot_px, (unsigned long)GREEN);
        DeleteObject(gbr);
        ReleaseDC(w, hdc);
        DestroyWindow(w);
    }
}

int main(int argc, char **argv)
{
    register_cls();
    if (argc >= 2 && strcmp(argv[1], "races") == 0) {
        run_races();
        if (g_fails) return 1;
        printf("TEST_PIC1A_GDI_BLIT_1440_RACES OK\n");
        return 0;
    }
    test_offlock_parallelism();
    test_multi_window_parallel();
    test_same_window_stress();
    if (g_fails) return 1;
    printf("TEST_PIC1A_GDI_BLIT_1440 OK\n");
    return 0;
}
