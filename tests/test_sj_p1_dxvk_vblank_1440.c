/*
 * Regression test for Strafe-Judder WSI/DXVK/VBlank P1/P2 fixes:
 *  - SJ-WSI-01: Native-host DXVK wait_vblank host API + PE D3DKMTWaitForVerticalBlankEvent anchored pacing
 *  - SJ-WSI-04: Native-host DXVK host_set_fullscreen user32 state sync, WS_CAPTION|WS_THICKFRAME stripping,
 *               non-native display mode emulation & restore, style/rect save-restore callbacks
 *  - T-5:       D3DKMTWaitForVerticalBlankEvent2 exact 100 ns wait, final < 1 ms object monitoring,
 *               earlier vblank re-anchor wakeup, invalid handle error parity
 *  - SJ-WSI-08: Multi-monitor active-window monitor resolution in DirectDraw & DComposition clock stats
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        fails++; \
    } \
} while (0)

typedef struct { WCHAR DeviceName[32]; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPEN_GDI;
typedef struct { UINT hAdapter, hDevice, VidPnSourceId; } KMT_WAITVBLANK;
typedef struct { UINT hAdapter, hDevice, VidPnSourceId, NumObjects; HANDLE ObjectHandleArray[8]; } KMT_WAITVBLANK2;
typedef struct { UINT hAdapter; } KMT_CLOSE;

typedef LONG (WINAPI *kmt_fn)(void *);
typedef BOOL (WINAPI *vbl_hook_fn)(int, const LONGLONG *, LONGLONG *);
typedef LONG (WINAPI *mock_sj_fn)(HWND, UINT, UINT, UINT);

static LONGLONG qpc_100ns(void)
{
    LARGE_INTEGER c;
    QueryPerformanceCounter(&c);
    return c.QuadPart;
}

static HWND g_destroy_on_dispchg = NULL;

static LRESULT CALLBACK test_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DISPLAYCHANGE && h == g_destroy_on_dispchg) {
        g_destroy_on_dispchg = NULL;
        DestroyWindow(h);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

/* ---------------- T-5 helper threads ---------------- */

typedef struct {
    HANDLE ev;
    LONGLONG target_qpc;
} SubMsSigArgs;

static DWORD WINAPI subms_signal_thread(void *p)
{
    SubMsSigArgs *a = (SubMsSigArgs *)p;
    while (qpc_100ns() < a->target_qpc) {
        LONGLONG rem = a->target_qpc - qpc_100ns();
        if (rem > 20000) Sleep(1);
    }
    SetEvent(a->ev);
    return 0;
}

typedef struct {
    vbl_hook_fn hook;
    int mon;
    DWORD delay_ms;
    LONGLONG period_ns;
} ReanchorArgs;

static DWORD WINAPI reanchor_thread(void *p)
{
    ReanchorArgs *a = (ReanchorArgs *)p;
    Sleep(a->delay_ms);
    LONGLONG now_ns = qpc_100ns() * 100LL;
    LONGLONG in[4] = { now_ns, a->period_ns, 0, 1 };
    a->hook(a->mon, in, NULL);
    return 0;
}

static void test_sj_wsi_01_04_native_bridge(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SjP1DxvkCls";
    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(0, L"SjP1DxvkCls", L"sj_p1",
                                WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                100, 100, 640, 480, NULL, NULL, wc.hInstance, NULL);
    CHECK(hwnd != NULL, "CreateWindowExW failed");
    if (!hwnd) return;

    HMODULE dxgi = LoadLibraryA("dxgi.dll");
    CHECK(dxgi != NULL, "LoadLibraryA(dxgi.dll) failed");
    if (dxgi) {
        mock_sj_fn fn = (mock_sj_fn)(void *)GetProcAddress(dxgi, "DXGIMockSjP1Check1440");
        mock_sj_fn fs_enter = (mock_sj_fn)(void *)GetProcAddress(dxgi, "DXGIMockSjP1FsEnter1440");
        CHECK(fn != NULL && fs_enter != NULL, "GetProcAddress(DXGIMockSjP1*) failed");
        if (fn) {
            LONG rc = fn(hwnd, 1, 1280, 720);
            CHECK(rc == 0x00510000, "DXGIMockSjP1Check1440 returned 0x%08lx (want 0x00510000)", (unsigned long)rc);
        }
        /* Review #5: DestroyWindow while in emulated fullscreen restores monitor 1 back to native 2560x1440. */
        if (fs_enter) {
            HWND h2 = CreateWindowExW(0, L"SjP1DxvkCls", L"sj_fs_destroy",
                                      WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                      100, 100, 640, 480, NULL, NULL, wc.hInstance, NULL);
            CHECK(h2 != NULL, "CreateWindowExW(h2) failed");
            if (h2) {
                CHECK(fs_enter(h2, 1, 1280, 720) == 1, "fs_enter(h2) failed");
                DEVMODEW dm = { 0 };
                dm.dmSize = sizeof(dm);
                CHECK(EnumDisplaySettingsW(L"\\\\.\\DISPLAY2", ENUM_CURRENT_SETTINGS, &dm) &&
                      dm.dmPelsWidth == 1280 && dm.dmPelsHeight == 720,
                      "DISPLAY2 not emulated before destroy (%lux%lu)", (unsigned long)dm.dmPelsWidth, (unsigned long)dm.dmPelsHeight);
                DestroyWindow(h2);
                memset(&dm, 0, sizeof(dm));
                dm.dmSize = sizeof(dm);
                CHECK(EnumDisplaySettingsW(L"\\\\.\\DISPLAY2", ENUM_CURRENT_SETTINGS, &dm) &&
                      dm.dmPelsWidth == 2560 && dm.dmPelsHeight == 1440,
                      "DestroyWindow did not restore DISPLAY2 (%lux%lu)", (unsigned long)dm.dmPelsWidth, (unsigned long)dm.dmPelsHeight);
            }
            /* Review #5: Re-entrant DestroyWindow inside WM_DISPLAYCHANGE during set_fullscreen(true) must not UAF or leak mode. */
            HWND h3 = CreateWindowExW(0, L"SjP1DxvkCls", L"sj_fs_reent",
                                      WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                      100, 100, 640, 480, NULL, NULL, wc.hInstance, NULL);
            CHECK(h3 != NULL, "CreateWindowExW(h3) failed");
            if (h3) {
                g_destroy_on_dispchg = h3;
                CHECK(fs_enter(h3, 1, 1280, 720) == 0, "fs_enter(h3) should return false after re-entrant destroy");
                DEVMODEW dm = { 0 };
                dm.dmSize = sizeof(dm);
                CHECK(EnumDisplaySettingsW(L"\\\\.\\DISPLAY2", ENUM_CURRENT_SETTINGS, &dm) &&
                      dm.dmPelsWidth == 2560 && dm.dmPelsHeight == 1440,
                      "re-entrant destroy leaked DISPLAY2 mode (%lux%lu)", (unsigned long)dm.dmPelsWidth, (unsigned long)dm.dmPelsHeight);
            }
        }
    }
    DestroyWindow(hwnd);
}

static void test_pe_d3dkmt_vblank_and_t5(void)
{
    HMODULE gdi = LoadLibraryA("gdi32.dll");
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    CHECK(gdi != NULL && dwm != NULL, "load gdi32/dwmapi failed");
    if (!gdi || !dwm) return;

    kmt_fn p_open = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTOpenAdapterFromGdiDisplayName");
    kmt_fn p_wait = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent");
    kmt_fn p_wait2 = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTWaitForVerticalBlankEvent2");
    kmt_fn p_close = (kmt_fn)(void *)GetProcAddress(gdi, "D3DKMTCloseAdapter");
    vbl_hook_fn p_hook = (vbl_hook_fn)(void *)GetProcAddress(dwm, "TitaniaVblankTest");
    CHECK(p_open && p_wait && p_wait2 && p_close && p_hook, "missing D3DKMT / TitaniaVblankTest");
    if (!p_open || !p_wait || !p_wait2 || !p_close || !p_hook) return;

    /* 1. SJ-WSI-01 PE path: DISPLAY2 (144 Hz monitor 1) paces at ~6.94 ms/frame via D3DKMT. */
    KMT_OPEN_GDI o1 = { L"\\\\.\\DISPLAY2" };
    CHECK(p_open(&o1) == 0 && o1.hAdapter != 0 && o1.VidPnSourceId == 1,
          "OpenAdapterFromGdiDisplayName(DISPLAY2) failed (h=%u src=%u)", o1.hAdapter, o1.VidPnSourceId);
    if (o1.hAdapter) {
        KMT_WAITVBLANK w1 = { o1.hAdapter, 0, o1.VidPnSourceId };
        LONGLONG info0[6] = { 0 }, info1[6] = { 0 };
        CHECK(p_wait(&w1) == 0, "D3DKMTWaitForVerticalBlankEvent mon1 align failed");
        CHECK(p_hook(1, NULL, info0), "TitaniaVblankTest(1) failed");
        LONGLONG t0 = qpc_100ns();
        for (int i = 0; i < 6; i++) CHECK(p_wait(&w1) == 0, "D3DKMTWaitForVerticalBlankEvent mon1[%d] failed", i);
        LONGLONG dt_ms = (qpc_100ns() - t0) / 10000;
        CHECK(p_hook(1, NULL, info1), "TitaniaVblankTest(1) post failed");
        CHECK(info1[2] >= info0[2] + 6, "mon1 cRefresh did not advance by 6 (%lld -> %lld)", (long long)info0[2], (long long)info1[2]);
        CHECK(dt_ms >= 25 && dt_ms <= 85, "mon1 144Hz 6x vblank elapsed %lld ms (want 25..85 ms)", (long long)dt_ms);
        KMT_CLOSE cl1 = { o1.hAdapter };
        p_close(&cl1);
    }

    /* 2. T-5: D3DKMTWaitForVerticalBlankEvent2 on DISPLAY1 (60 Hz monitor 0). */
    KMT_OPEN_GDI o0 = { L"\\\\.\\DISPLAY1" };
    CHECK(p_open(&o0) == 0 && o0.hAdapter != 0 && o0.VidPnSourceId == 0, "OpenAdapterFromGdiDisplayName(DISPLAY1) failed");
    if (!o0.hAdapter) return;

    /* 2a. Invalid handle check. */
    KMT_WAITVBLANK2 w2 = { 0 };
    w2.hAdapter = o0.hAdapter;
    w2.VidPnSourceId = 0;
    w2.NumObjects = 1;
    w2.ObjectHandleArray[0] = (HANDLE)(ULONG_PTR)0xdead0;
    CHECK(p_wait2(&w2) == (LONG)0xC0000008, "invalid handle did not return STATUS_INVALID_HANDLE");

    /* 2b. Final < 1 ms object monitoring: auto-reset event signaled ~450 us before next vblank must be consumed! */
    HANDLE auto_ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    CHECK(auto_ev != NULL, "CreateEventW failed");
    int consumed = 0;
    for (int attempt = 0; attempt < 5 && !consumed; attempt++) {
        ResetEvent(auto_ev);
        KMT_WAITVBLANK align = { o0.hAdapter, 0, 0 };
        CHECK(p_wait(&align) == 0, "align wait failed");
        LONGLONG info[6] = { 0 };
        CHECK(p_hook(0, NULL, info), "TitaniaVblankTest(0) failed");
        /* info[1] is last_ns + bias (QPC ns), info[0] is period_ns (~16.67 ms). Aim 450 us before next vblank. */
        LONGLONG next_qpc = (info[1] + info[0]) / 100LL;
        SubMsSigArgs sa = { auto_ev, next_qpc - 4500 }; /* 450 us before vblank */
        HANDLE th = CreateThread(NULL, 0, subms_signal_thread, &sa, 0, NULL);
        CHECK(th != NULL, "CreateThread(subms) failed");
        w2.NumObjects = 1;
        w2.ObjectHandleArray[0] = auto_ev;
        CHECK(p_wait2(&w2) == 0, "D3DKMTWaitForVerticalBlankEvent2(subms) failed");
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
        /* If D3DKMTWaitForVerticalBlankEvent2 kept monitoring through the final < 1 ms, it satisfied auto_ev. */
        if (WaitForSingleObject(auto_ev, 0) == WAIT_TIMEOUT) consumed = 1;
    }
    CHECK(consumed == 1, "T-5: auto-reset event signaled ~450 us before vblank was NOT consumed by D3DKMTWaitForVerticalBlankEvent2");

    /* 2c. Earlier vblank re-anchor: slow 5 Hz (200 ms period) grid re-anchored at +15 ms wakes waiter early. */
    HANDLE idle_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(idle_ev != NULL, "CreateEventW(idle) failed");
    LONGLONG slow_mhz = 5000; /* 5 Hz = 200 ms */
    CHECK(p_hook(0x10000 | 0, &slow_mhz, NULL), "TitaniaVblankTest set 5 Hz failed");
    KMT_WAITVBLANK align0 = { o0.hAdapter, 0, 0 };
    CHECK(p_wait(&align0) == 0, "align 5 Hz failed");
    ReanchorArgs ra = { p_hook, 0, 15, 16666667LL };
    HANDLE rth = CreateThread(NULL, 0, reanchor_thread, &ra, 0, NULL);
    CHECK(rth != NULL, "CreateThread(reanchor) failed");
    w2.NumObjects = 1;
    w2.ObjectHandleArray[0] = idle_ev;
    LONGLONG rt0 = qpc_100ns();
    CHECK(p_wait2(&w2) == 0, "D3DKMTWaitForVerticalBlankEvent2(reanchor) failed");
    LONGLONG rdt_ms = (qpc_100ns() - rt0) / 10000;
    WaitForSingleObject(rth, 5000);
    CloseHandle(rth);
    /* Original vblank was 200 ms away; earlier re-anchor at +15 ms must wake well under 100 ms. */
    CHECK(rdt_ms >= 10 && rdt_ms < 100, "T-5: earlier re-anchor took %lld ms (want 10..99 ms, original period 200 ms)", (long long)rdt_ms);

    /* Restore monitor 0 refresh rate and forget synthetic feedback. */
    LONGLONG restore_mhz = -1;
    CHECK(p_hook(0x10000 | 0, &restore_mhz, NULL), "restore mon0 mode failed");
    CHECK(p_hook(0x80000 | 0, NULL, NULL), "forget mon0 feedback failed");

    /* 2d. Normal vblank expiry with unsignaled object: advances cRefresh without early return. */
    LONGLONG b0[6] = { 0 }, b1[6] = { 0 };
    CHECK(p_wait(&align0) == 0, "re-align mon0 failed");
    CHECK(p_hook(0, NULL, b0), "hook b0 failed");
    for (int i = 0; i < 3; i++) CHECK(p_wait2(&w2) == 0, "vblank2 normal[%d] failed", i);
    CHECK(p_hook(0, NULL, b1), "hook b1 failed");
    CHECK(b1[2] >= b0[2] + 3, "vblank2 normal cRefresh %lld -> %lld (want +3)", (long long)b0[2], (long long)b1[2]);

    CloseHandle(auto_ev);
    CloseHandle(idle_ev);
    KMT_CLOSE cl0 = { o0.hAdapter };
    p_close(&cl0);
}

/* ---------------- SJ-WSI-08 DirectDraw & DComp ---------------- */

typedef struct {
    DWORD dwSize, dwFlags, dwHeight, dwWidth;
    LONG  lPitch;
    DWORD dwBackBufferCount, dwRefreshRate, dwAlphaBitDepth, dwReserved;
    void *lpSurface;
    DWORD ck1[2], ck2[2], ck3[2], ck4[2];
    DWORD pf[8];
    DWORD caps[4];
    DWORD dwTextureStage;
} DDSD2_MIN;

typedef struct IDD7Vtbl {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *m3, *m4, *m5, *m6, *m7, *m8, *m9, *m10;
    HRESULT (WINAPI *GetCaps)(void *, void *, void *);
    HRESULT (WINAPI *GetDisplayMode)(void *, DDSD2_MIN *);
    void   *m13, *m14;
    HRESULT (WINAPI *GetMonitorFrequency)(void *, DWORD *);
    HRESULT (WINAPI *GetScanLine)(void *, DWORD *);
    HRESULT (WINAPI *GetVerticalBlankStatus)(void *, BOOL *);
    void   *m18, *m19;
    HRESULT (WINAPI *SetCooperativeLevel)(void *, HWND, DWORD);
    void   *m21;
    HRESULT (WINAPI *WaitForVerticalBlank)(void *, DWORD, HANDLE);
} IDD7Vtbl;
typedef struct { const IDD7Vtbl *lpVtbl; } IDD7;

static const GUID IID_IDD7 = { 0x15e65ec0, 0x3b9c, 0x11d2, { 0xb9, 0x2f, 0x00, 0x60, 0x97, 0x97, 0xea, 0x5b } };

typedef struct { UINT64 start, target, period; } DCFrameStats;
typedef struct { DWORD dl; LONG dh; DWORD rl; LONG rh; UINT src, tgt, uniq; } DCTargetId;

typedef struct {
    HRESULT (WINAPI *pId)(int, UINT64 *);
    HRESULT (WINAPI *pStats)(UINT64, DCFrameStats *, UINT, DCTargetId *, UINT *);
    volatile LONG backwards;
    volatile LONG stats_fail;
} DcStressArgs;

static DWORD WINAPI dcomp_mono_thread(void *p)
{
    DcStressArgs *a = (DcStressArgs *)p;
    UINT64 prev = 0;
    for (int i = 0; i < 400; i++) {
        UINT64 cur = 0;
        if (a->pId(0, &cur) != S_OK || cur == 0 || cur < prev) {
            InterlockedIncrement(&a->backwards);
            break;
        }
        prev = cur;
        DCFrameStats fs = { 0 };
        if (a->pStats(cur, &fs, 0, NULL, NULL) != S_OK || fs.period == 0) {
            InterlockedIncrement(&a->stats_fail);
            break;
        }
    }
    return 0;
}

static void test_sj_wsi_08_ddraw_dcomp(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = test_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"SjP1DdCls";
    RegisterClassW(&wc);

    /* Monitor 0 is 1920x1080@60 at (0,0); Monitor 1 is 2560x1440@144 at (1920,0). */
    HWND hw0 = CreateWindowExW(0, L"SjP1DdCls", L"dd0", WS_POPUP | WS_VISIBLE,
                               100, 100, 320, 240, NULL, NULL, wc.hInstance, NULL);
    HWND hw1 = CreateWindowExW(0, L"SjP1DdCls", L"dd1", WS_POPUP | WS_VISIBLE,
                               1920 + 100, 100, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(hw0 != NULL && hw1 != NULL, "CreateWindowExW(dd0/dd1) failed");

    HMODULE dd_mod = LoadLibraryA("ddraw.dll");
    CHECK(dd_mod != NULL, "LoadLibraryA(ddraw.dll) failed");
    if (dd_mod && hw0 && hw1) {
        typedef HRESULT (WINAPI *dd_create_ex_t)(GUID *, void **, const GUID *, void *);
        dd_create_ex_t pCreate = (dd_create_ex_t)(void *)GetProcAddress(dd_mod, "DirectDrawCreateEx");
        CHECK(pCreate != NULL, "GetProcAddress(DirectDrawCreateEx) failed");
        if (pCreate) {
            IDD7 *dd1 = NULL, *dd0 = NULL;
            CHECK(pCreate(NULL, (void **)&dd1, &IID_IDD7, NULL) == S_OK && dd1 != NULL, "DirectDrawCreateEx(dd1) failed");
            CHECK(pCreate(NULL, (void **)&dd0, &IID_IDD7, NULL) == S_OK && dd0 != NULL, "DirectDrawCreateEx(dd0) failed");
            if (dd1) {
                CHECK(dd1->lpVtbl->SetCooperativeLevel(dd1, hw1, 8 /* DDSCL_NORMAL */) == S_OK, "dd1 SetCooperativeLevel failed");
                DWORD hz1 = 0;
                CHECK(dd1->lpVtbl->GetMonitorFrequency(dd1, &hz1) == S_OK, "dd1 GetMonitorFrequency failed");
                CHECK(hz1 == 144, "SJ-WSI-08: dd1 GetMonitorFrequency=%lu (want 144 for monitor 1)", (unsigned long)hz1);

                DDSD2_MIN dm = { 0 };
                dm.dwSize = sizeof(dm);
                CHECK(dd1->lpVtbl->GetDisplayMode(dd1, &dm) == S_OK, "dd1 GetDisplayMode failed");
                CHECK(dm.dwRefreshRate == 144, "SJ-WSI-08: dd1 GetDisplayMode refresh=%lu (want 144)", (unsigned long)dm.dwRefreshRate);

                DWORD scan = 0;
                HRESULT shr = dd1->lpVtbl->GetScanLine(dd1, &scan);
                CHECK(shr == S_OK || shr == (HRESULT)0x88760219 /* DDERR_VERTICALBLANKINPROGRESS */,
                      "dd1 GetScanLine unexpected hr=0x%08lx", (unsigned long)shr);

                /* 6x WaitForVerticalBlank on 144 Hz monitor 1 should take ~41.7 ms (< 80 ms), not 60 Hz (~100 ms). */
                CHECK(dd1->lpVtbl->WaitForVerticalBlank(dd1, 1 /* DDWAITVB_BLOCKBEGIN */, NULL) == S_OK, "dd1 align vblank failed");
                LONGLONG t0 = qpc_100ns();
                for (int i = 0; i < 6; i++)
                    CHECK(dd1->lpVtbl->WaitForVerticalBlank(dd1, 1, NULL) == S_OK, "dd1 WaitForVerticalBlank[%d] failed", i);
                LONGLONG dt_ms = (qpc_100ns() - t0) / 10000;
                CHECK(dt_ms >= 25 && dt_ms <= 85, "SJ-WSI-08: dd1 6x WaitForVerticalBlank=%lld ms (want 25..85 ms for 144 Hz)", (long long)dt_ms);

                dd1->lpVtbl->Release(dd1);
            }
            if (dd0) {
                CHECK(dd0->lpVtbl->SetCooperativeLevel(dd0, hw0, 8 /* DDSCL_NORMAL */) == S_OK, "dd0 SetCooperativeLevel failed");
                DWORD hz0 = 0;
                CHECK(dd0->lpVtbl->GetMonitorFrequency(dd0, &hz0) == S_OK, "dd0 GetMonitorFrequency failed");
                CHECK(hz0 == 60, "SJ-WSI-08: dd0 GetMonitorFrequency=%lu (want 60 for monitor 0)", (unsigned long)hz0);
                dd0->lpVtbl->Release(dd0);
            }
        }
    }

    HMODULE dc = LoadLibraryA("dcomp.dll");
    CHECK(dc != NULL, "LoadLibraryA(dcomp.dll) failed");
    if (dc) {
        typedef HRESULT (WINAPI *dc_id_t)(int, UINT64 *);
        typedef HRESULT (WINAPI *dc_stats_t)(UINT64, DCFrameStats *, UINT, DCTargetId *, UINT *);
        typedef DWORD   (WINAPI *dc_wait_t)(UINT, const HANDLE *, DWORD);
        dc_id_t pId = (dc_id_t)(void *)GetProcAddress(dc, "DCompositionGetFrameId");
        dc_stats_t pStats = (dc_stats_t)(void *)GetProcAddress(dc, "DCompositionGetStatistics");
        dc_wait_t pWait = (dc_wait_t)(void *)GetProcAddress(dc, "DCompositionWaitForCompositorClock");
        CHECK(pId && pStats && pWait, "missing dcomp clock exports");
        if (pId && pStats && pWait) {
            UINT64 id0 = 0, id1 = 0;
            CHECK(pId(0, &id0) == S_OK && id0 > 0, "DCompositionGetFrameId(0) failed");
            CHECK(pWait(0, NULL, INFINITE) == 0, "DCompositionWaitForCompositorClock failed");
            CHECK(pId(0, &id1) == S_OK && id1 > id0, "DCompositionGetFrameId did not advance (%llu -> %llu)",
                  (unsigned long long)id0, (unsigned long long)id1);
            DCFrameStats fs = { 0 };
            DCTargetId tgts[4];
            UINT total = 0;
            CHECK(pStats(id1, &fs, 4, tgts, &total) == S_OK, "DCompositionGetStatistics failed");
            CHECK(total == 2 && fs.period > 0 && fs.target == fs.start + fs.period,
                  "DCompositionGetStatistics invalid (total=%u period=%llu)", total, (unsigned long long)fs.period);
            /* Review #3: concurrent DCompositionGetFrameId/GetStatistics must stay strictly monotonic. */
            DcStressArgs dsa = { pId, pStats, 0, 0 };
            HANDLE dth[4];
            for (int i = 0; i < 4; i++) dth[i] = CreateThread(NULL, 0, dcomp_mono_thread, &dsa, 0, NULL);
            for (int i = 0; i < 4; i++) if (dth[i]) { WaitForSingleObject(dth[i], 5000); CloseHandle(dth[i]); }
            CHECK(dsa.backwards == 0 && dsa.stats_fail == 0,
                  "concurrent dcomp clock race (backwards=%ld stats_fail=%ld)", (long)dsa.backwards, (long)dsa.stats_fail);
        }
    }

    if (hw0) DestroyWindow(hw0);
    if (hw1) DestroyWindow(hw1);
}

int main(void)
{
    CHECK(GetSystemMetrics(SM_CMONITORS) == 2, "expected 2 synthetic monitors, got %d", GetSystemMetrics(SM_CMONITORS));
    test_sj_wsi_01_04_native_bridge();
    test_pe_d3dkmt_vblank_and_t5();
    test_sj_wsi_08_ddraw_dcomp();

    if (fails) {
        fprintf(stderr, "TEST_SJ_P1_DXVK_VBLANK_1440 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_SJ_P1_DXVK_VBLANK_1440 OK\n");
    return 0;
}
