/* Regression test for Bug Hunt 48 P1 H48-PRF-01..06:
 *   H48-PRF-01: gdi_region shared/per-object locking (queries & private HRGN/MEMDC clip mutators)
 *   H48-PRF-02: gdi_internal always_inline fast_mu (concurrent G_MEMDC draw/DC)
 *   H48-PRF-03: threadpool lock-free stripe pin + inline io_packet in job + timers/work/IO
 *   H48-PRF-04: usp10 sharded seqlock cache + TLS hb_buffer_t reuse + stack SBO (>256 spill)
 *   H48-PRF-05: d3dkmt context sync Signal/Wait(2) via fast_syncs + waiter-gated sync_lock
 *   H48-PRF-06: gdiplus_draw axis-aligned solid rect fast path, batched FillRectangles, scratch reuse, *I SBO (>64 spill)
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <usp10.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

/* ---- H48-PRF-01 & H48-PRF-02: GDI region/clip shared locking + MEMDC drawing ---- */
struct gdi_worker_arg {
    int tid;
    HRGN shared_rgn;
    int ok;
};

static DWORD WINAPI gdi_region_worker(void *param)
{
    struct gdi_worker_arg *a = (struct gdi_worker_arg *)param;
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(dc, 64, 64);
    HGDIOBJ old = SelectObject(dc, bm);
    HRGN r1 = CreateRectRgn(2, 3, 22, 25);
    HRGN r2 = CreateRectRgn(10, 10, 40, 40);
    HRGN rd = CreateRectRgn(0, 0, 1, 1);
    if (!dc || !bm || !r1 || !r2 || !rd) { a->ok = 0; return 1; }

    for (int i = 0; i < 150; i++) {
        RECT box = {0};
        if (GetRgnBox(a->shared_rgn, &box) != SIMPLEREGION || box.left != 5 || box.right != 55) { a->ok = 0; break; }
        if (!PtInRegion(a->shared_rgn, 10, 10) || PtInRegion(a->shared_rgn, 100, 100)) { a->ok = 0; break; }
        RECT qr = { 10, 10, 20, 20 };
        if (!RectInRegion(a->shared_rgn, &qr)) { a->ok = 0; break; }
        DWORD sz = GetRegionData(a->shared_rgn, 0, NULL);
        if (sz < sizeof(RGNDATAHEADER) + sizeof(RECT)) { a->ok = 0; break; }
        BYTE dbuf[128];
        if (GetRegionData(a->shared_rgn, sizeof(dbuf), (RGNDATA *)dbuf) != sz) { a->ok = 0; break; }

        if (!SetRectRgn(r1, 2, 3, 22, 25)) { a->ok = 0; break; }
        if (OffsetRgn(r1, 4, 5) != SIMPLEREGION) { a->ok = 0; break; }
        if (GetRgnBox(r1, &box) != SIMPLEREGION || box.left != 6 || box.top != 8 || box.right != 26 || box.bottom != 30) { a->ok = 0; break; }
        /* 28-bit overflow check leaves region unchanged */
        if (OffsetRgn(r1, 0x07FFFFF0, 0) != ERROR) { a->ok = 0; break; }
        if (GetRgnBox(r1, &box) != SIMPLEREGION || box.left != 6) { a->ok = 0; break; }

        if (CombineRgn(rd, r1, NULL, RGN_COPY) != SIMPLEREGION) { a->ok = 0; break; }
        if (!EqualRgn(rd, r1)) { a->ok = 0; break; }
        if (CombineRgn(rd, r1, r2, RGN_OR) != COMPLEXREGION) { a->ok = 0; break; }
        if (EqualRgn(rd, r1)) { a->ok = 0; break; }
        if (CombineRgn(rd, rd, rd, RGN_COPY) != COMPLEXREGION) { a->ok = 0; break; }

        /* MEMDC clip mutators & queries (SaveDC/RestoreDC resets meta region each iteration) */
        int sv = SaveDC(dc);
        if (SelectClipRgn(dc, r1) != SIMPLEREGION) { a->ok = 0; fprintf(stderr, "w%d i%d SelectClipRgn\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (IntersectClipRect(dc, 10, 10, 24, 28) != COMPLEXREGION) { a->ok = 0; fprintf(stderr, "w%d i%d IntersectClipRect\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (GetClipBox(dc, &box) != SIMPLEREGION || box.left != 10 || box.top != 10 || box.right != 24 || box.bottom != 28) { a->ok = 0; fprintf(stderr, "w%d i%d GetClipBox\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (!PtVisible(dc, 15, 15) || PtVisible(dc, 2, 2)) { a->ok = 0; fprintf(stderr, "w%d i%d PtVisible\n", a->tid, i); RestoreDC(dc, sv); break; }
        RECT vr = { 12, 12, 16, 16 }, out_vr = { 0, 0, 4, 4 };
        if (!RectVisible(dc, &vr) || RectVisible(dc, &out_vr)) { a->ok = 0; fprintf(stderr, "w%d i%d RectVisible\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (OffsetClipRgn(dc, 2, 2) != SIMPLEREGION) { a->ok = 0; fprintf(stderr, "w%d i%d OffsetClipRgn\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (GetClipRgn(dc, rd) != 1) { a->ok = 0; fprintf(stderr, "w%d i%d GetClipRgn\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (GetRgnBox(rd, &box) != SIMPLEREGION || box.left != 12 || box.top != 12 || box.right != 26 || box.bottom != 30) { a->ok = 0; fprintf(stderr, "w%d i%d GetRgnBox(rd)\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (ExcludeClipRect(dc, 12, 12, 20, 20) == ERROR) { a->ok = 0; fprintf(stderr, "w%d i%d ExcludeClipRect\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (SetMetaRgn(dc) == ERROR) { a->ok = 0; fprintf(stderr, "w%d i%d SetMetaRgn\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (GetRandomRgn(dc, rd, 2 /* METARGN */) != 1) { a->ok = 0; fprintf(stderr, "w%d i%d GetRandomRgn(METARGN)\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (GetRandomRgn(dc, rd, 1 /* CLIPRGN */) != 0) { a->ok = 0; fprintf(stderr, "w%d i%d GetRandomRgn(CLIPRGN)\n", a->tid, i); RestoreDC(dc, sv); break; }
        if (SelectClipRgn(dc, NULL) == ERROR) { a->ok = 0; fprintf(stderr, "w%d i%d SelectClipRgn(NULL)\n", a->tid, i); RestoreDC(dc, sv); break; }
        RestoreDC(dc, sv);

        /* H48-PRF-02: MEMDC draw fast paths */
        MoveToEx(dc, 0, 0, NULL);
        LineTo(dc, 30, 30);
        Rectangle(dc, 4, 4, 20, 20);
        Ellipse(dc, 6, 6, 18, 18);
    }

    SelectObject(dc, old);
    DeleteObject(rd);
    DeleteObject(r2);
    DeleteObject(r1);
    DeleteObject(bm);
    DeleteDC(dc);
    return 0;
}

static void test_gdi_regions(void)
{
    HRGN shared = CreateRectRgn(5, 5, 55, 55);
    CHECK(shared != NULL, "CreateRectRgn failed");
    HANDLE th[4];
    struct gdi_worker_arg args[4];
    for (int i = 0; i < 4; i++) {
        args[i].tid = i;
        args[i].shared_rgn = shared;
        args[i].ok = 1;
        th[i] = CreateThread(NULL, 0, gdi_region_worker, &args[i], 0, NULL);
        CHECK(th[i] != NULL, "CreateThread gdi %d failed", i);
    }
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(th[i]);
        CHECK(args[i].ok == 1, "gdi_region_worker %d failed", i);
    }
    /* Invalid handle & degenerate-rect RectVisible parity (simple-clip fast path vs complex-clip slow path) */
    RECT rc;
    CHECK(GetRgnBox(NULL, &rc) == 0, "GetRgnBox(NULL) should return 0");
    CHECK(PtVisible(NULL, 0, 0) == -1, "PtVisible(NULL) should return -1");
    CHECK(RectVisible(NULL, &rc) == FALSE, "RectVisible(NULL) should return FALSE");
    CHECK(GetRandomRgn(NULL, shared, 1 /* CLIPRGN */) == -1, "GetRandomRgn(NULL) should return -1");
    {
        HDC dc = CreateCompatibleDC(NULL);
        HBITMAP bm = CreateCompatibleBitmap(dc, 64, 64);
        HGDIOBJ old = SelectObject(dc, bm);
        RECT deg_w = { 10, 10, 10, 20 }, deg_h = { 10, 10, 20, 10 }, deg_p = { 10, 10, 10, 10 };
        BOOL s_w = RectVisible(dc, &deg_w), s_h = RectVisible(dc, &deg_h), s_p = RectVisible(dc, &deg_p);
        /* Complex clip (2 rects covering [0,64)x[0,64) minus [40,44)x[40,44)) forces rect_visible_locked_ms */
        ExcludeClipRect(dc, 40, 40, 44, 44);
        BOOL c_w = RectVisible(dc, &deg_w), c_h = RectVisible(dc, &deg_h), c_p = RectVisible(dc, &deg_p);
        CHECK(s_w == c_w && s_h == c_h && s_p == c_p && s_w == FALSE,
              "RectVisible degenerate rect mismatch: simple=(%d,%d,%d) complex=(%d,%d,%d)", s_w, s_h, s_p, c_w, c_h, c_p);
        SelectObject(dc, old);
        DeleteObject(bm);
        DeleteDC(dc);
    }
    DeleteObject(shared);
}

/* ---- H48-PRF-03: threadpool pinning, timers, work, and inline TP_IO ---- */
static volatile LONG g_tp_work_cnt = 0;
static void CALLBACK tp_work_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_WORK work)
{
    (void)inst; (void)work;
    InterlockedAdd(&g_tp_work_cnt, (LONG)(intptr_t)ctx);
}

static volatile LONG g_tp_timer_cnt = 0;
static HANDLE g_tp_timer_ev = NULL;
static void CALLBACK tp_timer_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PTP_TIMER timer)
{
    (void)inst; (void)ctx; (void)timer;
    InterlockedIncrement(&g_tp_timer_cnt);
    SetEvent(g_tp_timer_ev);
}

struct tp_io_ctx {
    volatile LONG done;
    volatile LONG bytes_sum;
    volatile LONG errs;
    HANDLE ev;
};
static void CALLBACK tp_io_cb(PTP_CALLBACK_INSTANCE inst, PVOID ctx, PVOID ov, ULONG io_res, ULONG_PTR bytes, PTP_IO io)
{
    (void)inst; (void)ov; (void)io;
    struct tp_io_ctx *c = (struct tp_io_ctx *)ctx;
    if (io_res != 0) InterlockedIncrement(&c->errs);
    InterlockedAdd(&c->bytes_sum, (LONG)bytes);
    if (InterlockedIncrement(&c->done) == 64) SetEvent(c->ev);
}

static DWORD WINAPI tp_submit_worker(void *param)
{
    PTP_WORK w = (PTP_WORK)param;
    for (int i = 0; i < 250; i++) SubmitThreadpoolWork(w);
    return 0;
}

static void test_threadpool(void)
{
    /* Invalid pointer safety */
    SubmitThreadpoolWork(NULL);
    StartThreadpoolIo(NULL);
    CHECK(SetThreadpoolTimerEx(NULL, NULL, 0, 0) == FALSE, "SetThreadpoolTimerEx(NULL)");
    CHECK(IsThreadpoolTimerSet(NULL) == FALSE, "IsThreadpoolTimerSet(NULL)");
    CloseThreadpoolWork(NULL);
    CloseThreadpoolTimer(NULL);
    CloseThreadpoolWait(NULL);
    CloseThreadpoolIo(NULL);

    /* Concurrent work submit */
    g_tp_work_cnt = 0;
    PTP_WORK w = CreateThreadpoolWork(tp_work_cb, (PVOID)(intptr_t)1, NULL);
    CHECK(w != NULL, "CreateThreadpoolWork failed");
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, tp_submit_worker, w, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    WaitForThreadpoolWorkCallbacks(w, FALSE);
    CloseThreadpoolWork(w);
    CHECK(g_tp_work_cnt == 1000, "expected 1000 work callbacks, got %ld", g_tp_work_cnt);

    /* Timer Ex arm/query/cancel/fire */
    g_tp_timer_cnt = 0;
    g_tp_timer_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    PTP_TIMER tm = CreateThreadpoolTimer(tp_timer_cb, NULL, NULL);
    CHECK(tm != NULL, "CreateThreadpoolTimer failed");
    CHECK(IsThreadpoolTimerSet(tm) == FALSE, "new timer must not be set");
    FILETIME ft;
    LONGLONG due = -50000000LL; /* 5s */
    ft.dwLowDateTime = (DWORD)(due & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)((ULONGLONG)due >> 32);
    CHECK(SetThreadpoolTimerEx(tm, &ft, 0, 0) == FALSE, "first SetThreadpoolTimerEx should return FALSE");
    CHECK(IsThreadpoolTimerSet(tm) == TRUE, "armed timer must be set");
    CHECK(SetThreadpoolTimerEx(tm, NULL, 0, 0) == TRUE, "cancel SetThreadpoolTimerEx should return TRUE");
    CHECK(IsThreadpoolTimerSet(tm) == FALSE, "cancelled timer must not be set");
    due = -100000LL; /* 10ms */
    ft.dwLowDateTime = (DWORD)(due & 0xFFFFFFFFULL);
    ft.dwHighDateTime = (DWORD)((ULONGLONG)due >> 32);
    SetThreadpoolTimer(tm, &ft, 0, 0);
    CHECK(WaitForSingleObject(g_tp_timer_ev, 5000) == WAIT_OBJECT_0, "timer did not fire");
    WaitForThreadpoolTimerCallbacks(tm, FALSE);
    CloseThreadpoolTimer(tm);
    CloseHandle(g_tp_timer_ev);
    CHECK(g_tp_timer_cnt >= 1, "timer callback count >= 1");

    /* Inline io_packet TP_IO test over overlapped named pipe */
    WCHAR pname[128];
    wsprintfW(pname, L"\\\\.\\pipe\\tt_h48_prf03_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_WAIT, 1, 65536, 65536, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeW failed (%lu)", GetLastError());
    HANDLE cli = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFileW pipe failed (%lu)", GetLastError());

    struct tp_io_ctx ictx = { 0, 0, 0, CreateEventW(NULL, TRUE, FALSE, NULL) };
    PTP_IO pio = CreateThreadpoolIo(srv, tp_io_cb, &ictx, NULL);
    CHECK(pio != NULL, "CreateThreadpoolIo failed (%lu)", GetLastError());
    OVERLAPPED ovs[64];
    char rbuf[64][8];
    memset(ovs, 0, sizeof(ovs));
    for (int i = 0; i < 64; i++) {
        StartThreadpoolIo(pio);
        DWORD got = 0;
        BOOL ok = ReadFile(srv, rbuf[i], 8, &got, &ovs[i]);
        if (!ok && GetLastError() != ERROR_IO_PENDING) {
            CancelThreadpoolIo(pio);
            CHECK(0, "ReadFile %d failed err=%lu", i, GetLastError());
        }
    }
    for (int i = 0; i < 64; i++) {
        char msg[8] = "ABCDEFG";
        OVERLAPPED wov;
        memset(&wov, 0, sizeof(wov));
        wov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        DWORD wr = 0;
        if (!WriteFile(cli, msg, 8, &wr, &wov) && GetLastError() == ERROR_IO_PENDING)
            GetOverlappedResult(cli, &wov, &wr, TRUE);
        CloseHandle(wov.hEvent);
    }
    CHECK(WaitForSingleObject(ictx.ev, 10000) == WAIT_OBJECT_0, "TP_IO 64 completions timed out (done=%ld)", ictx.done);
    WaitForThreadpoolIoCallbacks(pio, FALSE);
    CloseThreadpoolIo(pio);
    CloseHandle(ictx.ev);
    CloseHandle(cli);
    CloseHandle(srv);
    CHECK(ictx.done == 64 && ictx.errs == 0 && ictx.bytes_sum == 64 * 8,
          "TP_IO results mismatch: done=%ld errs=%ld bytes=%ld", ictx.done, ictx.errs, ictx.bytes_sum);
}

/* ---- H48-PRF-04: Uniscribe sharded cache + TLS hb_buffer + SBO (>256 spill) ---- */
static DWORD WINAPI usp_worker(void *param)
{
    int *ok = (int *)param;
    HDC dc = CreateCompatibleDC(NULL);
    HFONT f = (HFONT)GetStockObject(DEFAULT_GUI_FONT);
    HGDIOBJ old = SelectObject(dc, f);
    SCRIPT_CACHE sc = NULL;

    /* Small run (<=256 stack SBO) */
    const WCHAR *small_s = L"Hello Uniscribe fast path 0123456789!";
    int slen = lstrlenW(small_s);
    SCRIPT_ITEM items[16];
    int nitems = 0;
    if (ScriptItemize(small_s, slen, 16, NULL, NULL, items, &nitems) != S_OK || nitems < 1) { *ok = 0; goto out; }

    for (int iter = 0; iter < 120; iter++) {
        WORD glyphs[128], logc[128];
        SCRIPT_VISATTR va[128];
        int ng = 0;
        SCRIPT_ANALYSIS sa = items[0].a;
        int rlen = items[1].iCharPos - items[0].iCharPos;
        if (ScriptShape(dc, &sc, small_s, rlen, 128, &sa, glyphs, logc, va, &ng) != S_OK || ng <= 0) { *ok = 0; goto out; }
        int adv[128];
        GOFFSET off[128];
        ABC abc;
        if (ScriptPlace(dc, &sc, glyphs, ng, va, &sa, adv, off, &abc) != S_OK) { *ok = 0; goto out; }
        LONG h = 0;
        if (ScriptCacheGetHeight(dc, &sc, &h) != S_OK || h <= 0) { *ok = 0; goto out; }
        SCRIPT_FONTPROPERTIES fp;
        fp.cBytes = sizeof(fp);
        if (ScriptGetFontProperties(dc, &sc, &fp) != S_OK) { *ok = 0; goto out; }
    }

    /* Large run (>256 chars, tests heap spill path & zero artificial cap) */
    {
        WCHAR big[400];
        for (int i = 0; i < 400; i++) big[i] = (WCHAR)(L'A' + (i % 26));
        SCRIPT_ITEM bitems[8];
        int bn = 0;
        if (ScriptItemize(big, 400, 8, NULL, NULL, bitems, &bn) != S_OK || bn < 1) { *ok = 0; goto out; }
        WORD bglyphs[512], blogc[400];
        SCRIPT_VISATTR bva[512];
        int bng = 0;
        SCRIPT_ANALYSIS bsa = bitems[0].a;
        if (ScriptShape(dc, &sc, big, 400, 512, &bsa, bglyphs, blogc, bva, &bng) != S_OK || bng != 400) { *ok = 0; goto out; }
    }

out:
    if (sc) ScriptFreeCache(&sc);
    SelectObject(dc, old);
    DeleteDC(dc);
    return 0;
}

static void test_usp10(void)
{
    HANDLE th[4];
    int ok[4] = { 1, 1, 1, 1 };
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, usp_worker, &ok[i], 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        CloseHandle(th[i]);
        CHECK(ok[i] == 1, "usp_worker %d failed", i);
    }
    /* Invalid SCRIPT_CACHE handle returns E_FAIL */
    SCRIPT_CACHE bad = (SCRIPT_CACHE)(uintptr_t)0x12340;
    LONG h = 0;
    CHECK(ScriptCacheGetHeight(NULL, &bad, &h) == E_FAIL, "invalid SCRIPT_CACHE must return E_FAIL");
}

/* ---- H48-PRF-05: D3DKMT context sync Signal/Wait(2) via fast_syncs ---- */
typedef LONG (WINAPI *pfn_D3DKMT)(void *);
struct kmt_adapter_info { UINT hAdapter; LUID luid; UINT nSources; UINT bPresentMoveRegionsPreferred; };
struct kmt_enum_adapters { UINT NumAdapters; struct kmt_adapter_info Adapters[16]; };
struct kmt_create_device {
    union { UINT hAdapter; void *pAdapter; };
    UINT Flags;
    UINT hDevice;
    void *pCmdBuf; UINT CmdBufSize;
    void *pAllocList; UINT AllocListSize;
    void *pPatchList; UINT PatchListSize;
};
struct kmt_destroy_device { UINT hDevice; };
struct kmt_close_adapter { UINT hAdapter; };
struct kmt_sync_info2 {
    UINT Type;
    UINT Flags;
    union {
        struct {
            ULONGLONG InitialFenceValue;
            void *FenceValueCPUVirtualAddress;
            ULONGLONG FenceValueGPUVirtualAddress;
            UINT EngineAffinity;
        } MonitoredFence;
        ULONGLONG Reserved[8];
    };
    UINT SharedHandle;
};
struct kmt_create_sync2 {
    UINT hDevice;
    struct kmt_sync_info2 Info;
    UINT hSyncObject;
};
struct kmt_destroy_sync { UINT hSyncObject; };
struct kmt_signal_sync1 { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; UINT Flags; };
struct kmt_signal_sync2 {
    UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; UINT Flags;
    UINT BroadcastContextCount; UINT BroadcastContext[64];
    union { ULONGLONG FenceValue; HANDLE CpuEventHandle; ULONGLONG Reserved[8]; };
};
struct kmt_wait_sync1 { UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32]; };
struct kmt_wait_sync2 {
    UINT hContext; UINT ObjectCount; UINT ObjectHandleArray[32];
    union { struct { ULONGLONG FenceValue; } Fence; ULONGLONG Reserved[8]; };
};

struct kmt_wait_arg {
    pfn_D3DKMT fn_wait2;
    UINT hSync;
    ULONGLONG target;
    LONG status;
};
static DWORD WINAPI kmt_waiter_thread(void *param)
{
    struct kmt_wait_arg *a = (struct kmt_wait_arg *)param;
    struct kmt_wait_sync2 w;
    memset(&w, 0, sizeof(w));
    w.ObjectCount = 1;
    w.ObjectHandleArray[0] = a->hSync;
    w.Fence.FenceValue = a->target;
    a->status = a->fn_wait2(&w);
    return 0;
}

static void test_d3dkmt_sync(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    CHECK(gdi != NULL, "LoadLibraryA(gdi32) failed");
    pfn_D3DKMT fnEnum = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTEnumAdapters");
    pfn_D3DKMT fnCloseAd = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    pfn_D3DKMT fnCreateDev = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTCreateDevice");
    pfn_D3DKMT fnDestroyDev = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTDestroyDevice");
    pfn_D3DKMT fnCreateSync2 = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTCreateSynchronizationObject2");
    pfn_D3DKMT fnDestroySync = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTDestroySynchronizationObject");
    pfn_D3DKMT fnSig1 = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject");
    pfn_D3DKMT fnSig2 = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTSignalSynchronizationObject2");
    pfn_D3DKMT fnWait1 = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject");
    pfn_D3DKMT fnWait2 = (pfn_D3DKMT)GetProcAddress(gdi, "D3DKMTWaitForSynchronizationObject2");
    CHECK(fnEnum && fnCreateDev && fnCreateSync2 && fnSig1 && fnSig2 && fnWait1 && fnWait2, "missing D3DKMT exports");
    if (!fnEnum || !fnCreateDev || !fnCreateSync2 || !fnSig1 || !fnSig2 || !fnWait1 || !fnWait2) return;

    struct kmt_enum_adapters ea;
    memset(&ea, 0, sizeof(ea));
    LONG st = fnEnum(&ea);
    CHECK(st == 0 && ea.NumAdapters > 0, "D3DKMTEnumAdapters failed st=0x%lx n=%u", (unsigned long)st, ea.NumAdapters);
    if (st != 0 || ea.NumAdapters == 0) return;

    struct kmt_create_device cd;
    memset(&cd, 0, sizeof(cd));
    cd.hAdapter = ea.Adapters[0].hAdapter;
    st = fnCreateDev(&cd);
    CHECK(st == 0 && cd.hDevice != 0, "D3DKMTCreateDevice failed st=0x%lx", (unsigned long)st);

    struct kmt_create_sync2 cs;
    memset(&cs, 0, sizeof(cs));
    cs.hDevice = cd.hDevice;
    cs.Info.Type = 5; /* D3DDDI_MONITORED_FENCE */
    cs.Info.MonitoredFence.InitialFenceValue = 10;
    st = fnCreateSync2(&cs);
    CHECK(st == 0 && cs.hSyncObject != 0 && cs.Info.MonitoredFence.FenceValueCPUVirtualAddress != NULL,
          "D3DKMTCreateSynchronizationObject2 failed st=0x%lx", (unsigned long)st);
    if (st != 0 || !cs.hSyncObject || !cs.Info.MonitoredFence.FenceValueCPUVirtualAddress) return;
    volatile ULONGLONG *fcpu = (volatile ULONGLONG *)cs.Info.MonitoredFence.FenceValueCPUVirtualAddress;
    CHECK(*fcpu == 10, "initial fence expected 10, got %llu", (unsigned long long)*fcpu);

    /* Signal1 increments by 1 (fast_syncs) */
    struct kmt_signal_sync1 s1;
    memset(&s1, 0, sizeof(s1));
    s1.ObjectCount = 1;
    s1.ObjectHandleArray[0] = cs.hSyncObject;
    CHECK(fnSig1(&s1) == 0 && *fcpu == 11, "Signal1 failed, fence=%llu", (unsigned long long)*fcpu);

    /* Signal2 sets fence value monotonically (fast_syncs) */
    struct kmt_signal_sync2 s2;
    memset(&s2, 0, sizeof(s2));
    s2.ObjectCount = 1;
    s2.ObjectHandleArray[0] = cs.hSyncObject;
    s2.FenceValue = 42;
    CHECK(fnSig2(&s2) == 0 && *fcpu == 42, "Signal2(42) failed, fence=%llu", (unsigned long long)*fcpu);

    /* Wait1 & already-satisfied Wait2 via fast_syncs */
    struct kmt_wait_sync1 w1;
    memset(&w1, 0, sizeof(w1));
    w1.ObjectCount = 1;
    w1.ObjectHandleArray[0] = cs.hSyncObject;
    CHECK(fnWait1(&w1) == 0, "Wait1 failed");

    struct kmt_wait_sync2 w2;
    memset(&w2, 0, sizeof(w2));
    w2.ObjectCount = 1;
    w2.ObjectHandleArray[0] = cs.hSyncObject;
    w2.Fence.FenceValue = 42;
    CHECK(fnWait2(&w2) == 0, "Wait2(42) fast path failed");

    /* Blocking Wait2 woken by Signal2 from main thread */
    struct kmt_wait_arg wa = { fnWait2, cs.hSyncObject, 100, -1 };
    HANDLE wt = CreateThread(NULL, 0, kmt_waiter_thread, &wa, 0, NULL);
    Sleep(20);
    s2.FenceValue = 100;
    CHECK(fnSig2(&s2) == 0, "Signal2(100) wake failed");
    CHECK(WaitForSingleObject(wt, 5000) == WAIT_OBJECT_0 && wa.status == 0, "blocking Wait2 failed st=0x%lx", (unsigned long)wa.status);
    CloseHandle(wt);

    /* EnqueueCpuEvent via Signal2 slow path */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    memset(&s2, 0, sizeof(s2));
    s2.Flags = 2; /* EnqueueCpuEvent */
    s2.CpuEventHandle = ev;
    CHECK(fnSig2(&s2) == 0 && WaitForSingleObject(ev, 0) == WAIT_OBJECT_0, "Signal2 EnqueueCpuEvent failed");
    CloseHandle(ev);

    /* Invalid handle checks */
    s1.ObjectHandleArray[0] = 0xDEADBEEF;
    CHECK(fnSig1(&s1) != 0, "Signal1 invalid handle must fail");
    w2.ObjectHandleArray[0] = 0xDEADBEEF;
    CHECK(fnWait2(&w2) != 0, "Wait2 invalid handle must fail");

    struct kmt_destroy_sync ds = { cs.hSyncObject };
    fnDestroySync(&ds);
    struct kmt_destroy_device dd = { cd.hDevice };
    fnDestroyDev(&dd);
    struct kmt_close_adapter ca = { ea.Adapters[0].hAdapter };
    fnCloseAd(&ca);
}

/* ---- H48-PRF-06: GDI+ axis-aligned rect fast path, batched FillRectangles, scratch reuse, *I SBO ---- */
typedef struct { UINT32 GdiplusVersion; void *DebugEventCallback; BOOL SuppressBackgroundThread; BOOL SuppressExternalCodecs; } GdiplusStartupInput;
typedef struct { float X, Y, Width, Height; } GpRectF;
typedef struct { int X, Y, Width, Height; } GpRect;
typedef struct { int X, Y; } GpPoint;

static void test_gdiplus_draw(void)
{
    HMODULE gp = LoadLibraryA("gdiplus.dll");
    CHECK(gp != NULL, "LoadLibraryA(gdiplus) failed");
    if (!gp) return;

    int (WINAPI *pStartup)(ULONG_PTR *, const GdiplusStartupInput *, void *) = (void *)GetProcAddress(gp, "GdiplusStartup");
    void (WINAPI *pShutdown)(ULONG_PTR) = (void *)GetProcAddress(gp, "GdiplusShutdown");
    int (WINAPI *pCreateBmp)(int, int, int, int, BYTE *, void **) = (void *)GetProcAddress(gp, "GdipCreateBitmapFromScan0");
    int (WINAPI *pDisposeImg)(void *) = (void *)GetProcAddress(gp, "GdipDisposeImage");
    int (WINAPI *pGetCtx)(void *, void **) = (void *)GetProcAddress(gp, "GdipGetImageGraphicsContext");
    int (WINAPI *pDelGr)(void *) = (void *)GetProcAddress(gp, "GdipDeleteGraphics");
    int (WINAPI *pCreateSolid)(DWORD, void **) = (void *)GetProcAddress(gp, "GdipCreateSolidFill");
    int (WINAPI *pDelBrush)(void *) = (void *)GetProcAddress(gp, "GdipDeleteBrush");
    int (WINAPI *pCreatePen)(DWORD, float, int, void **) = (void *)GetProcAddress(gp, "GdipCreatePen1");
    int (WINAPI *pDelPen)(void *) = (void *)GetProcAddress(gp, "GdipDeletePen");
    int (WINAPI *pFillRect)(void *, void *, float, float, float, float) = (void *)GetProcAddress(gp, "GdipFillRectangle");
    int (WINAPI *pFillRects)(void *, void *, const GpRectF *, int) = (void *)GetProcAddress(gp, "GdipFillRectangles");
    int (WINAPI *pFillRectsI)(void *, void *, const GpRect *, int) = (void *)GetProcAddress(gp, "GdipFillRectanglesI");
    int (WINAPI *pSetClipRect)(void *, float, float, float, float, int) = (void *)GetProcAddress(gp, "GdipSetClipRect");
    int (WINAPI *pResetClip)(void *) = (void *)GetProcAddress(gp, "GdipResetClip");
    int (WINAPI *pSetSmooth)(void *, int) = (void *)GetProcAddress(gp, "GdipSetSmoothingMode");
    int (WINAPI *pDrawLinesI)(void *, void *, const GpPoint *, int) = (void *)GetProcAddress(gp, "GdipDrawLinesI");
    int (WINAPI *pFillPolyI)(void *, void *, const GpPoint *, int, int) = (void *)GetProcAddress(gp, "GdipFillPolygonI");
    int (WINAPI *pDrawPolyI)(void *, void *, const GpPoint *, int) = (void *)GetProcAddress(gp, "GdipDrawPolygonI");

    ULONG_PTR tok = 0;
    GdiplusStartupInput si = { 1, NULL, FALSE, FALSE };
    CHECK(pStartup(&tok, &si, NULL) == 0, "GdiplusStartup failed");

    /* 32bppPARGB bitmap (PixelFormat32bppPARGB = 0xE200B) */
    uint32_t pixels[64 * 64];
    memset(pixels, 0, sizeof(pixels));
    void *bmp = NULL, *gr = NULL, *br_red = NULL, *br_blue = NULL, *br_alpha = NULL, *pen = NULL;
    CHECK(pCreateBmp(64, 64, 64 * 4, 0xE200B, (BYTE *)pixels, &bmp) == 0, "CreateBitmap PARGB failed");
    CHECK(pGetCtx(bmp, &gr) == 0, "GetImageGraphicsContext failed");
    CHECK(pCreateSolid(0xFFFF0000u, &br_red) == 0, "CreateSolidFill red");
    CHECK(pCreateSolid(0xFF0000FFu, &br_blue) == 0, "CreateSolidFill blue");
    CHECK(pCreateSolid(0x8000FF00u, &br_alpha) == 0, "CreateSolidFill alpha");
    CHECK(pCreatePen(0xFFFFFFFFu, 1.0f, 2, &pen) == 0, "CreatePen1");

    /* Single axis-aligned solid rect */
    CHECK(pFillRect(gr, br_red, 4.0f, 6.0f, 10.0f, 8.0f) == 0, "FillRectangle failed");
    CHECK(pixels[6 * 64 + 4] == 0xFFFF0000u && pixels[13 * 64 + 13] == 0xFFFF0000u, "FillRectangle inside pixel mismatch");
    CHECK(pixels[5 * 64 + 4] == 0u && pixels[6 * 64 + 14] == 0u && pixels[14 * 64 + 4] == 0u, "FillRectangle outside pixel mismatch");

    /* Clipped + translucent solid rect */
    CHECK(pSetClipRect(gr, 8.0f, 8.0f, 4.0f, 4.0f, 0) == 0, "SetClipRect");
    CHECK(pFillRect(gr, br_alpha, 4.0f, 6.0f, 10.0f, 8.0f) == 0, "FillRectangle alpha failed");
    CHECK(pixels[6 * 64 + 4] == 0xFFFF0000u, "clipped-out pixel should remain red");
    CHECK((pixels[9 * 64 + 9] & 0x00FF00u) > 0x6000u && (pixels[9 * 64 + 9] & 0xFF0000u) > 0x600000u,
          "blended pixel expected green+red, got 0x%08x", pixels[9 * 64 + 9]);
    pResetClip(gr);

    /* Batched GdipFillRectangles + GdipFillRectanglesI (both <=64 and >64) */
    GpRectF rf[3] = { { 20, 2, 5, 5 }, { 30, 2, 5, 5 }, { 40, 2, 5, 5 } };
    CHECK(pFillRects(gr, br_blue, rf, 3) == 0, "FillRectangles failed");
    CHECK(pixels[4 * 64 + 22] == 0xFF0000FFu && pixels[4 * 64 + 32] == 0xFF0000FFu && pixels[4 * 64 + 42] == 0xFF0000FFu,
          "FillRectangles pixel mismatch");
    CHECK(pixels[4 * 64 + 27] == 0u, "gap between batched rects must stay 0");

    GpRect ri[70];
    for (int i = 0; i < 70; i++) { ri[i].X = (i % 10) * 6; ri[i].Y = 20 + (i / 10) * 4; ri[i].Width = 3; ri[i].Height = 2; }
    CHECK(pFillRectsI(gr, br_red, ri, 70) == 0, "FillRectanglesI(70) failed");
    CHECK(pixels[20 * 64 + 0] == 0xFFFF0000u && pixels[44 * 64 + 54] == 0xFFFF0000u, "FillRectanglesI(70) pixel mismatch");

    /* AA fractional rect (must fall back to fill_polys & scratch reuse cleanly) */
    pSetSmooth(gr, 4 /* SmoothingModeAntiAlias */);
    CHECK(pFillRect(gr, br_blue, 50.25f, 50.25f, 8.5f, 8.5f) == 0, "AA fractional FillRectangle failed");
    CHECK((pixels[54 * 64 + 54] & 0xFFu) == 0xFFu, "AA rect center should be blue");
    pSetSmooth(gr, 0);

    /* *I point wrappers: both <=64 SBO and >64 heap spill */
    GpPoint pts80[80];
    for (int i = 0; i < 80; i++) { pts80[i].X = 2 + (i % 40); pts80[i].Y = 56 + (i & 1) * 4; }
    CHECK(pDrawLinesI(gr, pen, pts80, 10) == 0, "DrawLinesI(10) SBO failed");
    CHECK(pDrawLinesI(gr, pen, pts80, 80) == 0, "DrawLinesI(80) heap spill failed");
    CHECK(pDrawPolyI(gr, pen, pts80, 80) == 0, "DrawPolygonI(80) heap spill failed");
    CHECK(pFillPolyI(gr, br_blue, pts80, 80, 0) == 0, "FillPolygonI(80) heap spill failed");

    /* Sparse GdipFillRectangles on non-PARGB 32bppARGB bitmap (triggers sparse fallback to per-rect fast path) */
    {
        uint32_t *argb_px = (uint32_t *)calloc(1024 * 1024, sizeof(uint32_t));
        CHECK(argb_px != NULL, "calloc argb_px");
        if (argb_px) {
            void *abmp = NULL, *agr = NULL;
            CHECK(pCreateBmp(1024, 1024, 1024 * 4, 0x26200A /* PixelFormat32bppARGB */, (BYTE *)argb_px, &abmp) == 0, "CreateBitmap ARGB");
            CHECK(pGetCtx(abmp, &agr) == 0, "GetImageGraphicsContext ARGB");
            GpRectF sparse[2] = { { 2, 2, 4, 4 }, { 1000, 1000, 4, 4 } };
            CHECK(pFillRects(agr, br_red, sparse, 2) == 0, "sparse FillRectangles on ARGB failed");
            CHECK(argb_px[3 * 1024 + 3] == 0xFFFF0000u && argb_px[1001 * 1024 + 1001] == 0xFFFF0000u &&
                  argb_px[500 * 1024 + 500] == 0u, "sparse ARGB FillRectangles pixel mismatch");
            pDelGr(agr);
            pDisposeImg(abmp);
            free(argb_px);
        }
    }

    pDelPen(pen);
    pDelBrush(br_alpha);
    pDelBrush(br_blue);
    pDelBrush(br_red);
    pDelGr(gr);
    pDisposeImg(bmp);
    pShutdown(tok);
}

int main(void)
{
    test_gdi_regions();
    test_threadpool();
    test_usp10();
    test_d3dkmt_sync();
    test_gdiplus_draw();
    if (g_fail) {
        fprintf(stderr, "TEST_H48_P1_PRF01_06_GDI_1440 FAILED (%d)\n", g_fail);
        return 1;
    }
    printf("TEST_H48_P1_PRF01_06_GDI_1440 OK\n");
    return 0;
}
