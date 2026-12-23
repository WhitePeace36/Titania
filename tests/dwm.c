/* Vertical blank timing (src/vblank.cpp, src/misc.cpp): DwmFlush, DwmGetCompositionTimingInfo,
 * D3DKMTGetScanLine, D3DKMTWaitForVerticalBlankEvent(2), D3DKMTOpenAdapterFromHdc,
 * DwmSetPresentParameters.
 *
 *   dwm.exe              headless on the fake DRM tree (tests/fake_drm.py: 1920x1080, 1125 lines
 *                        total, 60 Hz), the grid without feedback and with injected feedback
 *                        (TITANIA_TEST_HOOKS=1)
 *   dwm.exe wayland HZ   a painting window on a compositor whose output runs at HZ: real
 *                        wp_presentation feedback anchors the grid, DwmFlush paces at HZ
 *   dwm.exe multi        two outputs (kwin_wayland --virtual --output-count 2): each VidPn source
 *                        has its own grid (injected 144 Hz on DISPLAY2 next to DISPLAY1's 60 Hz)
 *
 *   dwm.exe resume [wayland HZ]   under TITANIA_TEST_SUSPEND_OFFSET_MS=N@T: the host "resumes" from a
 *                        suspend while the test paces on vblanks; QueryPerformanceCounter jumps by it
 *                        (as on Windows), the vblank grid in QPC time follows, the counter does not jump
 *
 * Headless and multi also change the output's mode under the running counter and inject feedback
 * no vblank can have (future timestamps, absurd periods, non-vsync presents only): cRefresh never
 * decreases. multi: DwmFlush and DwmGetCompositionTimingInfo follow the focus window's output, also after
 * another program (dwm.exe front) has taken the focus.
 *
 * Error values: Wine's dwmapi tests (run against Windows) and the documented D3DKMT behaviour. */
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <dwmapi.h>
#include "abi32.h"
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

#ifndef MILERR_MISMATCHED_SIZE
#define MILERR_MISMATCHED_SIZE ((HRESULT)0x88980090)
#endif
#define ST_INVALID_PARAMETER ((LONG)0xC000000D)
#define ST_INVALID_HANDLE ((LONG)0xC0000008)

/* d3dkmthk.h is not in mingw-w64 */
typedef struct { HDC hDc; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPENADAPTERFROMHDC;
typedef struct { WCHAR DeviceName[32]; UINT hAdapter; LUID AdapterLuid; UINT VidPnSourceId; } KMT_OPENADAPTERFROMGDIDISPLAYNAME;
typedef struct { UINT hAdapter; UINT VidPnSourceId; BOOLEAN InVerticalBlank; UINT ScanLine; } KMT_GETSCANLINE;
typedef struct { UINT hAdapter, hDevice, VidPnSourceId; } KMT_WAITFORVBLANK;
typedef struct { UINT hAdapter, hDevice, VidPnSourceId, NumObjects; HANDLE ObjectHandleArray[8]; } KMT_WAITFORVBLANK2;
typedef LONG (WINAPI *kmt_fn)(void *);
static kmt_fn p_open_hdc, p_open_name, p_scanline, p_wait, p_wait2, p_close;
static HRESULT (WINAPI *p_set_present)(HWND, void *);
static BOOL (WINAPI *p_hook)(int, const LONGLONG *, LONGLONG *);

static LONGLONG qpc(void) { LARGE_INTEGER c; QueryPerformanceCounter(&c); return c.QuadPart; }   /* 100 ns */
static UINT adapter, source0;

static void load(void)
{
    HMODULE g = LoadLibraryA("gdi32.dll"), d = LoadLibraryA("dwmapi.dll");
    p_open_hdc = (kmt_fn)GetProcAddress(g, "D3DKMTOpenAdapterFromHdc");
    p_open_name = (kmt_fn)GetProcAddress(g, "D3DKMTOpenAdapterFromGdiDisplayName");
    p_scanline = (kmt_fn)GetProcAddress(g, "D3DKMTGetScanLine");
    p_wait = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForVerticalBlankEvent");
    p_wait2 = (kmt_fn)GetProcAddress(g, "D3DKMTWaitForVerticalBlankEvent2");
    p_close = (kmt_fn)GetProcAddress(g, "D3DKMTCloseAdapter");
    p_set_present = (void *)GetProcAddress(d, "DwmSetPresentParameters");
    p_hook = (void *)GetProcAddress(d, "TitaniaVblankTest");
    CHECK(p_open_hdc && p_open_name && p_scanline && p_wait && p_wait2 && p_close && p_set_present);
    KMT_OPENADAPTERFROMGDIDISPLAYNAME o = { L"\\\\.\\DISPLAY1" };
    CHECK(p_open_name && p_open_name(&o) == 0);
    adapter = o.hAdapter; source0 = o.VidPnSourceId;
}

static int timing(DWM_TIMING_INFO *t)
{
    memset(t, 0, sizeof *t);
    t->cbSize = sizeof *t;
    return DwmGetCompositionTimingInfo(NULL, t) == S_OK;
}
/* |a - b| within tol */
static int close_to(LONGLONG a, LONGLONG b, LONGLONG tol) { return a - b <= tol && b - a <= tol; }
/* v lies on the grid base + k * period (100 ns units): 1 tick rounding without a compositor; with
 * one, its feedback re-anchors the grid with its timestamps' jitter (Weston headless: a timer) */
static LONGLONG grid_tol = 2;
static int on_grid(LONGLONG v, LONGLONG base, LONGLONG period)
{
    LONGLONG d = v - base, r = ((d % period) + period) % period;
    return r <= grid_tol || period - r <= grid_tol;
}

/* ---------------------------------------------------------------- DwmGetCompositionTimingInfo */
static void test_timing_info(UINT hz)
{
    DWM_TIMING_INFO t, t2;
    CHECK(DwmGetCompositionTimingInfo(NULL, NULL) == E_INVALIDARG);
    memset(&t, 0, sizeof t);
    CHECK(DwmGetCompositionTimingInfo(NULL, &t) == MILERR_MISMATCHED_SIZE);   /* cbSize 0 */
    memset(&t, 0xab, sizeof t); t.cbSize = sizeof t + 1;
    CHECK(DwmGetCompositionTimingInfo(NULL, &t) == MILERR_MISMATCHED_SIZE && t.cbSize == sizeof t + 1 && t.qpcVBlank == 0xababababababababULL);   /* untouched */
    t.cbSize = sizeof t - 4;
    CHECK(DwmGetCompositionTimingInfo(NULL, &t) == MILERR_MISMATCHED_SIZE);
    /* Windows 8.1+: hwnd must be NULL */
    HWND w = CreateWindowA("static", "t", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    t.cbSize = sizeof t;
    CHECK(DwmGetCompositionTimingInfo(w, &t) == E_INVALIDARG && t.qpcVBlank == 0xababababababababULL);
    /* DwmSetWindowAttribute. Audit 5.5: S_OK for an invalid window, attribute or size */
    BOOL on = TRUE; DWORD corner = 2 /* DWMWCP_ROUND */; RECT rc = { 0 };
    CHECK(DwmSetWindowAttribute(w, 20 /* DWMWA_USE_IMMERSIVE_DARK_MODE */, &on, sizeof on) == S_OK);
    CHECK(DwmSetWindowAttribute(w, 33 /* DWMWA_WINDOW_CORNER_PREFERENCE */, &corner, sizeof corner) == S_OK);
    CHECK(DwmSetWindowAttribute(w, DWMWA_NCRENDERING_POLICY, &corner, 4) == S_OK);
    CHECK(DwmSetWindowAttribute(w, 38 /* DWMWA_SYSTEMBACKDROP_TYPE */, &corner, 4) == S_OK);
    CHECK(DwmSetWindowAttribute(NULL, 20, &on, sizeof on) == E_HANDLE);
    CHECK(DwmSetWindowAttribute((HWND)(ULONG_PTR)0xdead0, 20, &on, sizeof on) == E_HANDLE);
    CHECK(DwmSetWindowAttribute(w, DWMWA_EXTENDED_FRAME_BOUNDS, &rc, sizeof rc) == E_INVALIDARG);   /* get-only */
    CHECK(DwmSetWindowAttribute(w, DWMWA_NCRENDERING_ENABLED, &on, sizeof on) == E_INVALIDARG);
    CHECK(DwmSetWindowAttribute(w, 14 /* DWMWA_CLOAKED */, &on, sizeof on) == E_INVALIDARG);
    /* DWMWA_CLOAK by the app: DWMWA_CLOAKED reads DWM_CLOAKED_APP until uncloaked */
    DWORD cl = 0xFF;
    CHECK(DwmSetWindowAttribute(w, 13 /* DWMWA_CLOAK */, &on, sizeof on) == S_OK);
    CHECK(DwmGetWindowAttribute(w, 14, &cl, sizeof cl) == S_OK && cl == 1);
    on = FALSE;
    CHECK(DwmSetWindowAttribute(w, 13, &on, sizeof on) == S_OK);
    CHECK(DwmGetWindowAttribute(w, 14, &cl, sizeof cl) == S_OK && cl == 0);
    on = TRUE;
    CHECK(DwmSetWindowAttribute(w, 0, &on, sizeof on) == E_INVALIDARG);
    CHECK(DwmSetWindowAttribute(w, 39, &on, sizeof on) == S_OK && DwmSetWindowAttribute(w, 1029, &on, sizeof on) == S_OK);
    CHECK(DwmSetWindowAttribute(w, 40, &on, sizeof on) == E_INVALIDARG && DwmSetWindowAttribute(w, 1028, &on, sizeof on) == E_INVALIDARG &&
          DwmSetWindowAttribute(w, 1030, &on, sizeof on) == E_INVALIDARG && DwmSetWindowAttribute(w, 0xFFFFFFFF, &on, sizeof on) == E_INVALIDARG);
    CHECK(DwmSetWindowAttribute(w, 1029, &on, 8) == E_INVALIDARG && DwmSetWindowAttribute(w, 39, NULL, sizeof on) == E_INVALIDARG);
    CHECK(DwmSetWindowAttribute(w, 20, &on, 0) == E_INVALIDARG && DwmSetWindowAttribute(w, 20, &on, 2) == E_INVALIDARG);
    CHECK(DwmSetWindowAttribute(w, 20, &rc, 8) == E_INVALIDARG && DwmSetWindowAttribute(w, 20, NULL, 4) == E_INVALIDARG);
    /* DwmExtendFrameIntoClientArea, DwmEnableBlurBehindWindow: were S_OK for anything */
    MARGINS mg = { -1, -1, -1, -1 }; DWM_BLURBEHIND bb = { DWM_BB_ENABLE, TRUE, NULL, FALSE };
    CHECK(DwmExtendFrameIntoClientArea(w, &mg) == S_OK && DwmEnableBlurBehindWindow(w, &bb) == S_OK);
    CHECK(DwmExtendFrameIntoClientArea(w, NULL) == E_INVALIDARG && DwmEnableBlurBehindWindow(w, NULL) == E_INVALIDARG);
    CHECK(DwmExtendFrameIntoClientArea((HWND)(ULONG_PTR)0xdead0, &mg) == E_INVALIDARG && DwmEnableBlurBehindWindow(NULL, &bb) == E_HANDLE);
    /* no DWM-drawn caption buttons, so DwmDefWindowProc handles nothing; MMCSS for DWM's thread is a no-op request */
    LRESULT lr = 77;
    CHECK(!DwmDefWindowProc(w, WM_NCHITTEST, 0, 0, &lr) && lr == 0);
    CHECK(DwmEnableMMCSS(TRUE) == S_OK && DwmEnableMMCSS(FALSE) == S_OK);
    DestroyWindow(w);
    CHECK(DwmSetWindowAttribute(w, 20, &on, sizeof on) == E_HANDLE);   /* destroyed */
    CHECK(DwmExtendFrameIntoClientArea(w, &mg) == E_INVALIDARG);

    LONGLONG before = qpc();
    CHECK(timing(&t));
    LONGLONG after = qpc();
    CHECK(t.cbSize == sizeof t);
    CHECK(t.rateRefresh.uiNumerator == hz && t.rateRefresh.uiDenominator == 1);
    CHECK(t.rateCompose.uiNumerator == hz && t.rateCompose.uiDenominator == 1);
    /* the period: the mode's (Wine's test: QPF / Hz), or the compositor's measured one within 0.1% */
    CHECK(close_to((LONGLONG)t.qpcRefreshPeriod, 10000000 / hz, 10000000 / hz / 1000 + 1));
    /* the last vblank: at or before now, less than a period ago */
    CHECK((LONGLONG)t.qpcVBlank <= after && (LONGLONG)t.qpcVBlank > before - (LONGLONG)t.qpcRefreshPeriod - 1);
    CHECK(t.cRefresh > 0);
    CHECK(t.cbSize == sizeof t && t.cDXRefresh == 0 && t.cFramesDropped == 0);   /* zeroed beyond what is known */
    /* later: a vblank on the same grid, the counter advanced by the vblanks in between. On a
     * compositor the grid follows its presentation timestamps, which a loaded compositor can
     * shift: up to three pairs of readings; a grid that does not hold still fails every pair. */
    for (int attempt = 0; attempt < 3; attempt++) {
        if (attempt) CHECK(timing(&t));
        Sleep(50);
        CHECK(timing(&t2));
        LONGLONG n = ((LONGLONG)(t2.qpcVBlank - t.qpcVBlank) + (LONGLONG)t.qpcRefreshPeriod / 2) / (LONGLONG)t.qpcRefreshPeriod;
        int grid = on_grid((LONGLONG)t2.qpcVBlank, (LONGLONG)t.qpcVBlank, (LONGLONG)t.qpcRefreshPeriod);
        if (n >= 2 && t2.cRefresh == t.cRefresh + (ULONGLONG)n && grid) break;
        if (attempt < 2) { printf("note: timing info read again (%lld periods, counter +%lld, on grid %d)\n", n, (LONGLONG)(t2.cRefresh - t.cRefresh), grid); continue; }
        CHECK(n >= 2);
        CHECK(t2.cRefresh == t.cRefresh + (ULONGLONG)n);
        CHECK(grid);
    }
}

/* ---------------------------------------------------------------- DwmFlush */
static void CALLBACK apc_func(ULONG_PTR p) { ++*(unsigned *)p; }
static void test_flush(UINT hz)
{
    LONGLONG period = 10000000 / hz;
    /* not alertable (Wine's test) */
    unsigned apc = 0;
    CHECK(QueueUserAPC(apc_func, GetCurrentThread(), (ULONG_PTR)&apc));
    CHECK(DwmFlush() == S_OK);
    CHECK(apc == 0);
    SleepEx(0, TRUE);
    CHECK(apc == 1);
    /* returns at the next vblank: just after the grid's vblank, which is the newest one then.
     * Bug: DwmFlush was a 1 ms sleep, so a DwmFlush loop ran at ~1000 "frames" per second. */
    /* A loaded machine wakes this thread late now and then: up to three rounds of N calls, the
     * pacing has to hold in one of them; a DwmFlush off the grid is late in every round. */
    for (int round = 0; round < 3; round++) {
        DWM_TIMING_INFO t0, t1;
        DwmFlush();
        CHECK(timing(&t0));
        LONGLONG start = qpc();
        const int N = 30;
        int late = 0;
        for (int i = 0; i < N; i++) {
            CHECK(DwmFlush() == S_OK);
            DWM_TIMING_INFO t;
            LONGLONG now = qpc();
            if (timing(&t) && now - (LONGLONG)t.qpcVBlank > period / 4) late++;   /* woke well after the vblank (load) */
        }
        LONGLONG el = qpc() - start;
        CHECK(timing(&t1));
        CHECK(el >= (N - 1) * period);
        CHECK(t1.cRefresh >= t0.cRefresh + N);
        printf("DwmFlush: %d calls in %.2f ms (%.3f ms each, period %.3f ms), %d late\n", N, el / 1e4, el / 1e4 / N, period / 1e4, late);
        if (el <= (N + N / 2) * period && late <= N / 3) break;
        if (round < 2) continue;
        CHECK(el <= (N + N / 2) * period);   /* misses under load: generous */
        CHECK(late <= N / 3);
    }
}

/* ---------------------------------------------------------------- DwmSetPresentParameters */
static void test_set_present(void)
{
    DWM_PRESENT_PARAMETERS pp = { sizeof pp };
    if (!p_set_present) return;
    CHECK(p_set_present(NULL, &pp) == E_NOTIMPL);   /* Windows 8.1+: always E_NOTIMPL */
    CHECK(p_set_present(NULL, NULL) == E_NOTIMPL);
    CHECK(p_set_present((HWND)0xdead, &pp) == E_NOTIMPL);
}

/* ---------------------------------------------------------------- D3DKMTOpenAdapterFromHdc */
static void test_open_hdc(void)
{
    if (!p_open_hdc) return;
    CHECK(p_open_hdc(NULL) == ST_INVALID_PARAMETER);
    KMT_OPENADAPTERFROMHDC o;
    memset(&o, 0xcc, sizeof o); o.hDc = NULL;
    CHECK(p_open_hdc(&o) == ST_INVALID_PARAMETER && o.hAdapter == 0xcccccccc);   /* untouched */
    o.hDc = (HDC)(ULONG_PTR)0x12345678;
    CHECK(p_open_hdc(&o) == ST_INVALID_PARAMETER);
    HBRUSH br = CreateSolidBrush(0);   /* a GDI object that is not a DC */
    o.hDc = (HDC)br;
    CHECK(p_open_hdc(&o) == ST_INVALID_PARAMETER);
    DeleteObject(br);
    HDC dc = CreateCompatibleDC(NULL);   /* deleted DC */
    DeleteDC(dc);
    o.hDc = dc;
    CHECK(p_open_hdc(&o) == ST_INVALID_PARAMETER);

    HDC s = GetDC(NULL);
    memset(&o, 0, sizeof o); o.hDc = s;
    CHECK(p_open_hdc(&o) == 0 && o.hAdapter != 0 && o.hAdapter != adapter && o.VidPnSourceId == source0 && o.AdapterLuid.LowPart == 0x54540001);
    CHECK(p_close(&o.hAdapter) == 0);
    ReleaseDC(NULL, s);
    HDC m = CreateCompatibleDC(NULL);
    memset(&o, 0, sizeof o); o.hDc = m;
    CHECK(p_open_hdc(&o) == 0 && o.hAdapter != 0 && o.hAdapter != adapter && o.VidPnSourceId == source0);
    CHECK(p_close(&o.hAdapter) == 0);
    DeleteDC(m);
    HDC d1 = CreateDCA("\\\\.\\DISPLAY1", NULL, NULL, NULL);
    memset(&o, 0, sizeof o); o.hDc = d1;
    CHECK(d1 && p_open_hdc(&o) == 0 && o.hAdapter != 0 && o.VidPnSourceId == 0);
    CHECK(p_close(&o.hAdapter) == 0);
    DeleteDC(d1);
    HWND w = CreateWindowA("static", "t", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    HDC wd = GetDC(w);
    memset(&o, 0, sizeof o); o.hDc = wd;
    CHECK(p_open_hdc(&o) == 0 && o.hAdapter != 0 && o.hAdapter != adapter && o.VidPnSourceId < (UINT)GetSystemMetrics(SM_CMONITORS));
    CHECK(p_close(&o.hAdapter) == 0);
    ReleaseDC(w, wd);
    DestroyWindow(w);
}

/* ---------------------------------------------------------------- D3DKMTSetVidPnSourceOwner */
/* Exclusive fullscreen ownership of a VidPn source (rules from Wine's d3dkmt tests on Windows): the
 * desktop shares every source already, one exclusive/emulated owner, the exclusive owner occludes. */
typedef struct { UINT hDevice; const UINT *pType; const UINT *pVidPnSourceId; UINT VidPnSourceCount; } KMT_SETVIDPNSOURCEOWNER;
typedef struct { UINT hAdapter; UINT VidPnSourceId; } KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP;
#define ST_OCCLUDED ((LONG)0xC01E0006)
#define ST_SOURCE_IN_USE ((LONG)0xC01E0342)
static void test_vidpn_owner(void)
{
    HMODULE g = GetModuleHandleA("gdi32.dll");
    kmt_fn set = (kmt_fn)GetProcAddress(g, "D3DKMTSetVidPnSourceOwner"), check = (kmt_fn)GetProcAddress(g, "D3DKMTCheckVidPnExclusiveOwnership");
    kmt_fn create = (kmt_fn)GetProcAddress(g, "D3DKMTCreateDevice"), destroy = (kmt_fn)GetProcAddress(g, "D3DKMTDestroyDevice");
    CHECK(set && check && create && destroy);
    if (!set || !check || !create || !destroy) return;
    struct { union { UINT hAdapter; void *pAdapter; }; UINT Flags, hDevice; void *rest[6]; } c1 = { { 0 } }, c2 = { { 0 } };
    c1.hAdapter = c2.hAdapter = adapter;
    CHECK(create(&c1) == 0 && create(&c2) == 0 && c1.hDevice && c2.hDevice && c1.hDevice != c2.hDevice);
    UINT src = source0, excl = 2, shared = 1, gdi = 3, emu = 4, bad = 5, unowned = 0;
    KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP ck = { adapter, source0 };
    CHECK(check(&ck) == 0);
    CHECK(check(NULL) == ST_INVALID_PARAMETER);
    KMT_CHECKVIDPNEXCLUSIVEOWNERSHIP ck0 = { 0, source0 };
    CHECK(check(&ck0) == ST_INVALID_PARAMETER);
    /* misuse */
    KMT_SETVIDPNSOURCEOWNER o = { 0, &excl, &src, 1 };
    CHECK(set(NULL) == ST_INVALID_PARAMETER && set(&o) == ST_INVALID_PARAMETER);
    o.hDevice = c1.hDevice; o.pType = NULL;
    CHECK(set(&o) == ST_INVALID_PARAMETER);
    o.pType = &excl; o.pVidPnSourceId = NULL;
    CHECK(set(&o) == ST_INVALID_PARAMETER);
    o.pVidPnSourceId = &src;
    o.pType = &shared; CHECK(set(&o) == ST_SOURCE_IN_USE);   /* the compositor shares it */
    o.pType = &gdi; CHECK(set(&o) == ST_INVALID_PARAMETER);
    o.pType = &bad; CHECK(set(&o) == ST_INVALID_PARAMETER);
    CHECK(check(&ck) == 0);   /* nothing changed */
    /* exclusive: occluded for everyone, a second owner is refused */
    o.pType = &excl; CHECK(set(&o) == 0);
    CHECK(set(&o) == 0);   /* again: no change */
    CHECK(check(&ck) == ST_OCCLUDED);
    KMT_SETVIDPNSOURCEOWNER o2 = { c2.hDevice, &excl, &src, 1 };
    CHECK(set(&o2) == ST_SOURCE_IN_USE);
    o2.pType = &emu; CHECK(set(&o2) == ST_SOURCE_IN_USE);
    o2.pType = &unowned; CHECK(set(&o2) == 0);
    o.pType = &emu; CHECK(set(&o) == ST_INVALID_PARAMETER);   /* the owner cannot switch kind */
    o.pType = &shared; CHECK(set(&o) == ST_INVALID_PARAMETER);
    /* release: no sources, no arrays */
    KMT_SETVIDPNSOURCEOWNER rel = { c1.hDevice, NULL, NULL, 0 };
    CHECK(set(&rel) == 0 && check(&ck) == 0);
    /* emulated ownership blocks other owners but does not occlude */
    o.pType = &emu; CHECK(set(&o) == 0 && check(&ck) == 0);
    o2.pType = &excl; CHECK(set(&o2) == ST_SOURCE_IN_USE);
    o.pType = &excl; CHECK(set(&o) == ST_INVALID_PARAMETER);
    /* destroying the device ends its ownership */
    CHECK(destroy(&c1.hDevice) == 0);
    CHECK(set(&o2) == 0 && check(&ck) == ST_OCCLUDED);
    CHECK(destroy(&c2.hDevice) == 0 && check(&ck) == 0);
    UINT zero = 0;
    CHECK(destroy(NULL) == ST_INVALID_PARAMETER && destroy(&zero) == ST_INVALID_PARAMETER);
    /* D3DKMTShareObjects takes 5 stdcall parameters (20 bytes on i386), unlike the 1-arg D3DKMT_* calls */
    {
        typedef LONG (WINAPI *share_fn)(UINT, const UINT *, void *, DWORD, HANDLE *);
        share_fn share = (share_fn)(void *)GetProcAddress(g, "D3DKMTShareObjects");
        HANDLE shared = NULL;
        CHECK(share && share(0, NULL, NULL, 0, &shared) == (LONG)0xC000000D);
#ifdef __i386__
        if (share) {
            unsigned a[5] = { 0, 0, 0, 0, (unsigned)(uintptr_t)&shared }, eax = 0;
            CHECK(abi32_esp_drift((const void *)share, a, 5, 0, &eax) == 0 && eax == 0xC000000Du);
        }
#endif
    }
}

/* ---------------------------------------------------------------- D3DKMTGetScanLine */
/* vtotal 0: unknown (a compositor's output without an EDID here), only bounded by vactive * 1.5 */
static void test_scanline(UINT vactive, UINT vtotal)
{
    KMT_GETSCANLINE s;
    int exact = vtotal != 0;
    if (!exact) vtotal = vactive * 3 / 2;
    if (!p_scanline) return;
    CHECK(p_scanline(NULL) == ST_INVALID_PARAMETER);
    memset(&s, 0xcc, sizeof s); s.hAdapter = 0; s.VidPnSourceId = 0;
    CHECK(p_scanline(&s) == ST_INVALID_PARAMETER && s.ScanLine == 0xcccccccc);   /* untouched */
    s.hAdapter = adapter + 1;
    CHECK(p_scanline(&s) == ST_INVALID_PARAMETER);
    s.hAdapter = adapter; s.VidPnSourceId = (UINT)GetSystemMetrics(SM_CMONITORS);
    CHECK(p_scanline(&s) == ST_INVALID_PARAMETER && s.ScanLine == 0xcccccccc);
    s.VidPnSourceId = 0xffffffff;
    CHECK(p_scanline(&s) == ST_INVALID_PARAMETER);

    /* the beam over 60 ms: always below vtotal, the blank flag exactly from vactive on, lines
     * increasing within a frame and wrapping once per vblank, and the position where the vblank
     * grid says it is. Bug: the scanline was a fake 60 Hz beam unrelated to the output.
     * A loaded machine can take this thread off the CPU at every vblank (the vblank thread wakes
     * then) and so never sample the blanking: what the 60 ms saw (wraps, lines in the blank, the
     * last line reached, samples on the grid) gets up to five windows, started at shifting phases;
     * a line beyond vtotal or a blank flag off its line fails at once, a beam off the grid fails
     * every window. */
    s.VidPnSourceId = source0;
    for (int attempt = 0; attempt < 5; attempt++) {
        UINT prev = 0, wraps = 0, blank = 0, samples = 0, maxline = 0, mismatch = 0, bad = 0;
        DWM_TIMING_INFO t;
        CHECK(timing(&t));
        LONGLONG end = qpc() + 600000;
        while (qpc() < end) {
            LONGLONG a = qpc();
            CHECK(p_scanline(&s) == 0);
            LONGLONG b = qpc();
            if (s.ScanLine >= vtotal) { CHECK(s.ScanLine < vtotal); bad = 1; break; }
            if ((s.ScanLine >= vactive) != (s.InVerticalBlank != 0)) { CHECK(!"InVerticalBlank matches the line"); bad = 1; break; }
            if (samples && s.ScanLine < prev) wraps++;
            blank += s.InVerticalBlank != 0; samples++;
            if (s.ScanLine > maxline) maxline = s.ScanLine;
            /* expected from the grid (the timing info's vblank + k periods), +- the call's duration */
            if (exact && b - a < 200) {
                LONGLONG ph = ((a - (LONGLONG)t.qpcVBlank) % (LONGLONG)t.qpcRefreshPeriod + (LONGLONG)t.qpcRefreshPeriod) % (LONGLONG)t.qpcRefreshPeriod;
                LONGLONG exp = ph * vtotal / (LONGLONG)t.qpcRefreshPeriod;
                LONGLONG d = (LONGLONG)s.ScanLine - exp;
                if (d < 0) d = -d;
                if (d > vtotal / 2) d = vtotal - d;   /* across the wrap */
                if (d > (LONGLONG)vtotal / 50 + 2) mismatch++;
            }
            prev = s.ScanLine;
        }
        if (bad) break;
        UINT frames = (UINT)(60 * 10000000LL / (LONGLONG)t.qpcRefreshPeriod / 1000);   /* in 60 ms */
        printf("scanline: %u samples, %u wraps, %u in vblank, max line %u (vactive %u vtotal %u), %u off-grid\n", samples, wraps, blank, maxline, vactive, vtotal, mismatch);
        int ok = samples > 100 && wraps + 1 >= frames && wraps <= frames + 1 && blank > 0 && blank < samples
                 && maxline >= vactive && maxline < vtotal && (!exact || maxline + vtotal / 50 + 2 >= vtotal - 1)   /* reaches the end of the blanking */
                 && mismatch <= samples / 20;
        if (ok) break;
        if (attempt < 4) { printf("note: scanline sampled again\n"); Sleep(3 + 4 * attempt); continue; }
        CHECK(samples > 100);
        CHECK(wraps + 1 >= frames && wraps <= frames + 1);
        CHECK(blank > 0 && blank < samples);
        CHECK(maxline >= vactive && maxline < vtotal);
        CHECK(!exact || maxline + vtotal / 50 + 2 >= vtotal - 1);
        CHECK(mismatch <= samples / 20);
    }
}

/* ---------------------------------------------------------------- D3DKMTWaitForVerticalBlankEvent(2) */
static void test_wait(void)
{
    KMT_WAITFORVBLANK w = { adapter, 0, source0 };
    if (!p_wait || !p_wait2) return;
    CHECK(p_wait(NULL) == ST_INVALID_PARAMETER);
    w.hAdapter = 0;
    CHECK(p_wait(&w) == ST_INVALID_PARAMETER);
    w.hAdapter = adapter; w.VidPnSourceId = (UINT)GetSystemMetrics(SM_CMONITORS);
    CHECK(p_wait(&w) == ST_INVALID_PARAMETER);
    w.VidPnSourceId = source0;
    /* returns at the vblank: right after it the beam is at the start of the frame */
    DWM_TIMING_INFO t0, t1;
    CHECK(p_wait(&w) == 0);
    CHECK(timing(&t0));
    LONGLONG start = qpc();
    int early = 0;
    for (int i = 0; i < 10; i++) {
        LONGLONG before = qpc();
        CHECK(p_wait(&w) == 0);
        DWM_TIMING_INFO t;
        if (timing(&t) && (LONGLONG)t.qpcVBlank < before) early++;   /* returned before a new vblank */
    }
    LONGLONG el = qpc() - start;
    CHECK(timing(&t1));
    CHECK(early == 0);
    CHECK(t1.cRefresh >= t0.cRefresh + 10);
    CHECK(el >= 9 * (LONGLONG)t0.qpcRefreshPeriod);

    KMT_WAITFORVBLANK2 w2;
    memset(&w2, 0, sizeof w2);
    w2.hAdapter = adapter; w2.VidPnSourceId = source0;
    CHECK(p_wait2(NULL) == ST_INVALID_PARAMETER);
    w2.NumObjects = 9;
    CHECK(p_wait2(&w2) == ST_INVALID_PARAMETER);
    w2.NumObjects = 0xffffffff;   /* huge count */
    CHECK(p_wait2(&w2) == ST_INVALID_PARAMETER);
    w2.NumObjects = 0; w2.hAdapter = 7;
    CHECK(p_wait2(&w2) == ST_INVALID_PARAMETER);
    w2.hAdapter = adapter; w2.VidPnSourceId = 99;
    CHECK(p_wait2(&w2) == ST_INVALID_PARAMETER);
    w2.VidPnSourceId = source0;
    /* no objects: the vblank */
    CHECK(timing(&t0));
    CHECK(p_wait2(&w2) == 0);
    CHECK(timing(&t1) && t1.cRefresh > t0.cRefresh);
    /* an invalid or closed handle */
    w2.NumObjects = 1; w2.ObjectHandleArray[0] = (HANDLE)(ULONG_PTR)0xdead0;
    CHECK(p_wait2(&w2) == ST_INVALID_HANDLE);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    CloseHandle(ev);
    w2.ObjectHandleArray[0] = ev;
    CHECK(p_wait2(&w2) == ST_INVALID_HANDLE);
    /* a signaled object ends the wait at once: 20 calls well within one 60 Hz-ish vblank wait each */
    ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    HANDLE ev2 = CreateEventA(NULL, TRUE, FALSE, NULL);
    w2.NumObjects = 2; w2.ObjectHandleArray[0] = ev2; w2.ObjectHandleArray[1] = ev;
    start = qpc();
    for (int i = 0; i < 20; i++) CHECK(p_wait2(&w2) == 0);
    el = qpc() - start;
    CHECK(el < 5 * (LONGLONG)t0.qpcRefreshPeriod);
    /* unsignaled objects: the vblank ends it */
    ResetEvent(ev);
    CHECK(timing(&t0));
    start = qpc();
    for (int i = 0; i < 5; i++) CHECK(p_wait2(&w2) == 0);
    el = qpc() - start;
    CHECK(timing(&t1) && t1.cRefresh >= t0.cRefresh + 5);
    CHECK(el >= 4 * (LONGLONG)t0.qpcRefreshPeriod);
    CloseHandle(ev); CloseHandle(ev2);
}

/* a waiter on another thread: concurrent waits on the same grid each return at a vblank */
static DWORD WINAPI wait_thread(void *p)
{
    KMT_WAITFORVBLANK w = { adapter, 0, source0 };
    for (int i = 0; i < 5; i++) if (p_wait(&w) != 0) ++*(LONG *)p;
    for (int i = 0; i < 5; i++) if (DwmFlush() != S_OK) ++*(LONG *)p;
    return 0;
}
static void test_concurrent(void)
{
    LONG errs = 0;
    HANDLE th[4];
    DWM_TIMING_INFO t0, t1;
    CHECK(timing(&t0));
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, wait_thread, &errs, 0, NULL);
    CHECK(WaitForMultipleObjects(4, th, TRUE, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < 4; i++) CloseHandle(th[i]);
    CHECK(timing(&t1));
    CHECK(errs == 0);
    CHECK(t1.cRefresh >= t0.cRefresh + 10);
}

/* ---------------------------------------------------------------- injected feedback (test hook) */
static void test_injected(int mon, UINT mode_hz)
{
    LONGLONG out[6], in[4];
    if (!p_hook || !p_hook(mon, NULL, out)) { CHECK(!test_hooks_on()); printf("skip: no TitaniaVblankTest (TITANIA_TEST_HOOKS=1)\n"); return; }
    CHECK(!p_hook(-1, NULL, out) && !p_hook(GetSystemMetrics(SM_CMONITORS), NULL, out));
    CHECK(out[4] == 0 && out[3] == 0);   /* nothing presented yet: the plain grid of the mode */
    CHECK(close_to(out[0], 1000000000LL / mode_hz, 1));
    LONGLONG mode_count = out[2];
    KMT_GETSCANLINE s = { adapter, (UINT)mon };

    /* a 144 Hz feedback (the output runs another rate than its advertised mode, e.g. VRR or a
     * stale mode event): the period and the phase follow the feedback */
    LONGLONG P = 6944444, now = qpc() * 100;
    LONGLONG t0 = now - 40 * P - P / 2;   /* every injected vblank below lies in the past */
    in[0] = t0; in[1] = P; in[2] = 1000; in[3] = 1;
    CHECK(p_hook(mon, in, out));
    CHECK(out[4] == 1 && out[3] == 1 && out[0] == P && out[5] == 144000);
    CHECK(out[1] >= t0 && (out[1] - t0) % P == 0 && qpc() * 100 - out[1] < P + 2000000);
    /* the counter continued from the mode's grid: never back */
    CHECK(out[2] >= mode_count);
    LONGLONG c0 = out[2] - (out[1] - t0) / P;   /* the count at t0 */
    if (mon == 0) {
        DWM_TIMING_INFO t;
        CHECK(timing(&t) && t.rateRefresh.uiNumerator == 144 && t.rateRefresh.uiDenominator == 1 && t.qpcRefreshPeriod == (ULONGLONG)(P / 100));
        CHECK(on_grid((LONGLONG)t.qpcVBlank, t0 / 100, P / 100) || close_to((LONGLONG)t.qpcVBlank * 100, out[1], 100));
    }
    /* the beam follows the 144 Hz grid: the wait on the source returns 144 times a second */
    KMT_WAITFORVBLANK w = { adapter, 0, (UINT)mon };
    p_wait(&w);
    LONGLONG st = qpc();
    for (int i = 0; i < 14; i++) CHECK(p_wait(&w) == 0);
    LONGLONG el = qpc() - st;
    CHECK(el >= 13 * P / 100 && el < 14 * 10000000LL / mode_hz);   /* faster than the mode's 14 periods */
    CHECK(p_scanline(&s) == 0);

    /* the compositor's counter: 10 vblanks later by msc */
    in[0] = t0 + 10 * P; in[2] = 1010;
    CHECK(p_hook(mon, in, out));
    CHECK(out[2] - (out[1] - in[0]) / P == c0 + 10);
    /* out of order (older than the anchor): counted as a present, the grid stays */
    LONGLONG keep = out[1];
    in[0] = t0 + 5 * P + 12345; in[2] = 1005;
    CHECK(p_hook(mon, in, out));
    CHECK(out[3] == 3 && out[1] == keep);
    /* a tearing (non-vsync) present after vsync feedback: a present, not a vblank */
    in[0] = t0 + 11 * P + P / 3; in[2] = 0; in[3] = 0;
    CHECK(p_hook(mon, in, out));
    CHECK(out[3] == 4 && (out[1] - (t0 + 10 * P)) % P == 0);
    /* no msc: the elapsed periods count (rounded): 20 periods after the anchor, 100 us early (a
     * later timestamp could put now one period back on the new grid; the counter then stays) */
    in[0] = t0 + 30 * P - 100000; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, out));
    CHECK(out[2] - (out[1] - in[0]) / P == c0 + 30);
    /* msc going back (compositor restart) is not trusted: elapsed periods again */
    in[0] = t0 + 31 * P; in[2] = 5;
    CHECK(p_hook(mon, in, out));
    CHECK(out[2] - (out[1] - in[0]) / P == c0 + 31);
    /* a nonsense refresh (0: unknown, > 1 s): the last known period stays */
    in[0] = t0 + 32 * P; in[1] = 0; in[2] = 0;
    CHECK(p_hook(mon, in, out));
    CHECK(out[0] == P);
    in[0] = t0 + 33 * P; in[1] = 5000000000LL;
    CHECK(p_hook(mon, in, out));
    CHECK(out[0] == P && out[2] - (out[1] - in[0]) / P == c0 + 33);
    /* refresh 0 (no constant rate: VRR) shows a frame when it is ready: a present, no vblank. Bug: the grid
     * moved to it (here by 2 ms), and the next DwmFlush came late or early */
    LONGLONG vrr0[6];
    CHECK(p_hook(mon, NULL, vrr0));
    for (int i = 0; i < 4; i++) {   /* with and without the vsync flag and the compositor's counter */
        in[0] = t0 + (34 + i) * P + 2000000; in[1] = 0; in[2] = i & 2 ? 2000 + i : 0; in[3] = i & 1;
        CHECK(p_hook(mon, in, out));
        CHECK((out[1] - t0) % P == 0 && out[0] == P && out[4] == 1 && out[3] == vrr0[3] + 1 + i);
        CHECK(out[2] - vrr0[2] == (out[1] - vrr0[1]) / P);
    }
    /* back to a constant rate: the first such frame anchors again, the counter goes on */
    in[0] = t0 + 38 * P + 2000000; in[1] = P; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, out));
    CHECK((out[1] - in[0]) % P == 0 && out[2] >= vrr0[2] && out[2] - vrr0[2] <= (out[1] - vrr0[1]) / P + 1);
    /* a longer period (59.94 Hz after 144 Hz, anchored at a recent past vblank): the counter at now never goes back */
    LONGLONG before[6];
    CHECK(p_hook(mon, NULL, before));
    LONGLONG P2 = 16683350;
    in[0] = qpc() * 100 - P / 2; in[1] = P2; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, out));
    CHECK(out[0] == P2 && out[2] >= before[2]);
    /* bug: feedback just over half a period before the grid's vblank rounded to the previous
     * vblank, so right after a vblank the counter went one back (cRefresh must only increase) */
    p_wait(&w); p_wait(&w);
    CHECK(p_hook(mon, NULL, before));
    in[0] = before[1] - P2 / 2 - 1000000; in[1] = P2; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, out));
    CHECK(out[2] >= before[2]);
    /* restore a mode-rate grid for later tests */
    in[0] = qpc() * 100 - 1000; in[1] = 1000000000LL / mode_hz; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, out));
    CHECK(close_to(out[0], 1000000000LL / mode_hz, 1));
}

/* ---------------------------------------------------------------- mode changes, feedback sanity */
#define HOOK_MODE 0x10000        /* in[0]: the output's new mode refresh (mHz), -1: the original */
#define HOOK_MODE_LAZY 0x20000   /* the same, noticed by a reader first */
#define HOOK_DWM_MONITOR 0x40000
#define HOOK_FORGET 0x80000
static int set_mode(int mon, LONGLONG mhz, int lazy, LONGLONG *out)
{
    LONGLONG in[4] = { mhz, 0, 0, 0 };
    return p_hook((lazy ? HOOK_MODE_LAZY : HOOK_MODE) | mon, in, out);
}
static volatile LONG mode_stop, mode_back, mode_reads;
static int mode_mon;
static DWORD WINAPI mode_reader(void *p)
{
    LONGLONG out[6], last = 0;
    DWM_TIMING_INFO t;
    ULONGLONG lastc = 0;
    (void)p;
    while (!mode_stop) {
        if (!p_hook(mode_mon, NULL, out) || out[2] < last) InterlockedIncrement(&mode_back);
        last = out[2];
        if (mode_mon == 0) {   /* the same counter as a program sees it */
            if (!timing(&t) || t.cRefresh < lastc) InterlockedIncrement(&mode_back);
            lastc = t.cRefresh;
        }
        InterlockedIncrement(&mode_reads);
    }
    return 0;
}
static DWORD WINAPI mode_waiter(void *p)
{
    KMT_WAITFORVBLANK w = { adapter, 0, (UINT)mode_mon };
    LONGLONG st = qpc();
    p_wait(&w);
    *(LONGLONG *)p = qpc() - st;
    return 0;
}
/* the output's mode changes under a running counter. Bug: the count was the time since the
 * anchor (CLOCK_MONOTONIC zero without feedback) divided by the *current* mode's period, so a
 * switch from 144 Hz to 60 Hz took cRefresh back by uptime * 84 (unsigned deltas of a program
 * explode); with feedback it stayed below the old value after the first new feedback, too. */
static void test_mode_change(int mon, UINT mode_hz)
{
    LONGLONG a[6], b[6], c[6], in[4];
    if (!p_hook || !p_hook(mon, NULL, a)) { CHECK(!test_hooks_on()); printf("skip: no TitaniaVblankTest (TITANIA_TEST_HOOKS=1)\n"); return; }
    mode_mon = mon;
    /* misuse of the hook's mode call: no data, unknown operation */
    CHECK(!p_hook(HOOK_MODE | mon, NULL, b) && !p_hook(0x100000 | mon, NULL, b) && !p_hook(HOOK_DWM_MONITOR, NULL, NULL));
    CHECK(p_hook(HOOK_FORGET | mon, NULL, a) && a[4] == 0 && a[3] == 0);

    /* unanchored: up to 144 Hz, the counter continues (no jump back, none ahead) */
    CHECK(set_mode(mon, 144000, 0, b));
    CHECK(b[0] == 6944444 && b[5] == 144000 && b[4] == 0);
    CHECK(b[2] >= a[2] && b[2] <= a[2] + 3);
    if (mon == 0) {
        DWM_TIMING_INFO t;
        CHECK(timing(&t) && t.rateRefresh.uiNumerator == 144 && t.rateRefresh.uiDenominator == 1 && t.qpcRefreshPeriod == 69444);
        CHECK(t.cRefresh >= (ULONGLONG)b[2] && t.cRefresh <= (ULONGLONG)b[2] + 3);
    }
    /* it now counts 144 per second, on one grid */
    Sleep(100);
    CHECK(p_hook(mon, NULL, c));
    CHECK(c[2] - b[2] >= 13 && c[2] - b[2] <= 40 && c[2] - b[2] == (c[1] - b[1]) / 6944444 && (c[1] - b[1]) % 6944444 == 0);
    /* down to 60 Hz: the bug case */
    CHECK(set_mode(mon, 60000, 0, b));
    CHECK(b[0] == 16666667 && b[5] == 60000 && b[2] >= c[2] && b[2] <= c[2] + 3);
    /* a reader sees the new mode before the event thread reported it: the same rebase */
    CHECK(set_mode(mon, 30000, 1, c));
    CHECK(c[0] == 33333333 && c[5] == 30000 && c[2] >= b[2] && c[2] <= b[2] + 3);
    /* the same mode again: nothing moves */
    CHECK(set_mode(mon, 30000, 0, b));
    CHECK(b[0] == c[0] && (b[1] - c[1]) % 33333333 == 0 && b[2] - c[2] == (b[1] - c[1]) / 33333333);
    /* modes without a usable refresh (0: unknown, as virtual outputs send; negative; absurd): 60 Hz */
    CHECK(set_mode(mon, 0, 0, c) && c[0] == 16666667 && c[5] == 60000 && c[2] >= b[2]);
    CHECK(set_mode(mon, 240000, 0, b) && b[0] == 4166667 && b[2] >= c[2]);
    CHECK(set_mode(mon, -5, 0, c) && c[0] == 16666667 && c[2] >= b[2]);
    CHECK(set_mode(mon, 2000000000, 1, b) && b[0] == 16666667 && b[5] == 60000 && b[2] >= c[2]);
    CHECK(set_mode(mon, 999, 0, c) && c[0] == 16666667 && c[2] >= b[2]);
    CHECK(set_mode(mon, 1000, 0, b) && b[0] == 1000000000 && b[5] == 1000 && b[2] >= c[2]);   /* 1 Hz: the slowest taken */

    /* a waiter sleeping towards the 1 Hz grid's vblank (>= 0.9 s away: the grid continues from
     * the 60 Hz grid's last vblank) is re-aimed by the mode change */
    LONGLONG waited = 0;
    HANDLE th = CreateThread(NULL, 0, mode_waiter, &waited, 0, NULL);
    Sleep(50);
    CHECK(WaitForSingleObject(th, 0) == WAIT_TIMEOUT);
    CHECK(set_mode(mon, 144000, 0, c) && c[2] >= b[2]);
    CHECK(WaitForSingleObject(th, 500) == WAIT_OBJECT_0);
    CHECK(waited >= 450000 && waited < 5000000);
    CloseHandle(th);

    /* anchored and idle for a while (the review's case: feedback 200 ms ago at 144 Hz), then
     * 60 Hz: the periods counted at 144 Hz stay counted, also after the first 60 Hz feedback */
    LONGLONG P = 6944444, P60 = 16666667;
    in[0] = qpc() * 100 - 1000; in[1] = P; in[2] = 7000; in[3] = 1;
    CHECK(p_hook(mon, in, a) && a[4] == 1 && a[0] == P);
    Sleep(200);
    CHECK(p_hook(mon, NULL, a));
    CHECK(set_mode(mon, 60000, 0, b));
    CHECK(b[0] == P60 && b[5] == 60000 && b[4] == 1 && b[2] >= a[2] && b[2] <= a[2] + 3);
    in[0] = qpc() * 100 - 1000; in[1] = P60; in[2] = 7001; in[3] = 1;   /* the compositor's counter is not diffed across the change */
    CHECK(p_hook(mon, in, c));
    CHECK(c[0] == P60 && c[2] >= b[2] && c[2] <= b[2] + 3);
    /* feedback still on its way from before the change (the old period, older than the rebased
     * grid's vblank or not): never back */
    in[0] = qpc() * 100 - 500; in[1] = P; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, a) && a[2] >= c[2]);
    /* VRR feedback (refresh 0) after a mode change: the new mode's period, not the old feedback's */
    CHECK(set_mode(mon, 120000, 0, b) && b[0] == 8333333 && b[2] >= a[2]);
    in[0] = qpc() * 100 - 500; in[1] = 0; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, c) && c[0] == 8333333 && c[2] >= b[2]);

    /* modes flipping while two threads read: no reader ever sees the counter go back */
    mode_stop = 0; mode_back = 0; mode_reads = 0;
    HANDLE rd[2];
    for (int i = 0; i < 2; i++) rd[i] = CreateThread(NULL, 0, mode_reader, NULL, 0, NULL);
    static const LONGLONG modes[] = { 240000, 24000, 144000, 59940, 1000, 360000, 60000, 0 };
    LONGLONG last = c[2];
    for (int i = 0; i < 400; i++) {
        CHECK(set_mode(mon, modes[i % 8], i & 1, a));
        if (a[2] < last) { CHECK(a[2] >= last); break; }
        last = a[2];
        if (i % 50 == 0) Sleep(1);
    }
    mode_stop = 1;
    CHECK(WaitForMultipleObjects(2, rd, TRUE, 5000) == WAIT_OBJECT_0);
    for (int i = 0; i < 2; i++) CloseHandle(rd[i]);
    CHECK(mode_back == 0 && mode_reads > 100);

    /* back to the monitor's own mode */
    CHECK(set_mode(mon, -1, 0, b) && b[2] >= last);
    CHECK(close_to(b[0], 1000000000LL / mode_hz, 1) || b[0] == 16666667 /* a compositor's output without a refresh */);
    in[0] = qpc() * 100 - 1000; in[1] = b[0]; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, c) && c[0] == b[0] && c[2] >= b[2]);
}

/* An output without a constant refresh rate (VRR: refresh 0) that was never seen with one: no frame says where
 * a vblank is, so the grid stays the mode's, also over mode changes and with VRR switched on and off. */
static void test_vrr(int mon)
{
    LONGLONG a[6], b[6], in[4];
    const LONGLONG P = 6060606, P2 = 8333333;   /* 165 Hz, 120 Hz */
    if (!p_hook || !p_hook(mon, NULL, a)) return;
    CHECK(set_mode(mon, 165000, 0, a) && a[0] == P);
    CHECK(p_hook(HOOK_FORGET | mon, NULL, a) && a[4] == 0 && a[3] == 0);
    LONGLONG g0 = a[1], c0 = a[2];
    for (int i = 0; i < 3; i++) {   /* frames 1.1, 2.2 and 3.3 ms off the grid, the vsync flag as KWin sets it */
        CHECK(p_hook(mon, NULL, b));
        in[0] = b[1] - P + (i + 1) * 1100000; in[1] = 0; in[2] = 0; in[3] = 1;
        CHECK(p_hook(mon, in, b));
        CHECK((b[1] - g0) % P == 0 && b[2] - c0 == (b[1] - g0) / P && b[0] == P && b[3] == i + 1 && b[4] == 0);
    }
    /* the monitor's mode changes: the new highest rate, from the last vblank on */
    CHECK(set_mode(mon, 120000, 0, b) && b[0] == P2 && b[2] >= c0);
    LONGLONG g1 = b[1], c1 = b[2];
    in[0] = b[1] - 2300000;
    CHECK(p_hook(mon, in, b) && (b[1] - g1) % P2 == 0 && b[0] == P2 && b[2] - c1 == (b[1] - g1) / P2);
    /* VRR off, on, off: a constant rate anchors every time, frames in between do not */
    for (int i = 0; i < 2; i++) {
        LONGLONG at = qpc() * 100 - 1000;
        in[0] = at; in[1] = P2; in[2] = 0; in[3] = 1;
        CHECK(p_hook(mon, in, a) && (a[1] - at) % P2 == 0 && a[4] == 1 && a[2] >= b[2]);
        Sleep(20);
        in[0] = at + P2 + 3000000; in[1] = 0;
        CHECK(p_hook(mon, in, b) && (b[1] - at) % P2 == 0 && b[2] - a[2] == (b[1] - a[1]) / P2);
    }
    CHECK(set_mode(mon, -1, 0, a) && a[2] >= b[2]);
    in[0] = qpc() * 100 - 1000; in[1] = a[0]; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, b) && b[0] == a[0] && b[2] >= a[2]);
}

/* what a compositor may send that is no usable vblank */
static void test_feedback_sanity(int mon)
{
    LONGLONG a[6], b[6], c[6], in[4];
    if (!p_hook || !p_hook(mon, NULL, a)) return;
    LONGLONG P = a[0];
    KMT_WAITFORVBLANK w = { adapter, 0, (UINT)mon };

    /* a timestamp ahead of now (a predicted present). Bug: the anchor went into the future and
     * the counter back by the periods until then (336710 -> 336708 in the review). */
    in[0] = qpc() * 100 - 1000; in[1] = P; in[2] = 100; in[3] = 1;
    CHECK(p_hook(mon, in, a) && a[4] == 1);
    LONGLONG fut = qpc() * 100 + 3 * P + P / 3;
    in[0] = fut; in[2] = 104;
    CHECK(p_hook(mon, in, b));
    LONGLONG now = qpc() * 100;
    CHECK(b[2] >= a[2] && b[2] <= a[2] + 2);
    CHECK(b[1] <= now + 100 && (fut - b[1]) % P == 0);   /* the last vblank is not ahead; the phase is the feedback's */
    if (mon == 0) {
        DWM_TIMING_INFO t;
        CHECK(timing(&t) && (LONGLONG)t.qpcCompose <= qpc() && (LONGLONG)t.qpcVBlank <= qpc());   /* nor is the last present */
    }
    /* the counter reaches the compositor's count for that vblank when it comes: 104 - 100 after a */
    p_wait(&w); p_wait(&w); p_wait(&w); p_wait(&w); p_wait(&w);
    CHECK(p_hook(mon, NULL, c));
    CHECK(c[2] > b[2] && (c[1] - b[1]) % P == 0 && c[2] - b[2] == (c[1] - b[1]) / P);
    LONGLONG at_fut = c[2] - (c[1] - fut) / P;   /* the count at the predicted vblank */
    CHECK(at_fut - a[2] >= 3 && at_fut - a[2] <= 5);
    /* the real feedback for that vblank: the compositor's counter leads to the same count */
    in[0] = fut; in[2] = 104;
    CHECK(p_hook(mon, in, b));
    CHECK(b[2] - (b[1] - fut) / P == at_fut && (b[1] - fut) % P == 0);
    /* more than a second ahead: another clock's time, a present but no vblank of this grid */
    CHECK(p_hook(mon, NULL, a));
    in[0] = qpc() * 100 + 10000000000LL; in[1] = P; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, b));
    CHECK(b[3] == a[3] + 1 && (b[1] - a[1]) % P == 0 && b[2] - a[2] == (b[1] - a[1]) / P && b[1] <= qpc() * 100 + 100);
    if (mon == 0) {
        DWM_TIMING_INFO t;
        CHECK(timing(&t) && (LONGLONG)t.qpcCompose <= qpc());
    }
    in[0] = 0x7fffffffffffff00LL;   /* no overflow in the comparison either */
    CHECK(p_hook(mon, in, c) && c[3] == b[3] + 1 && (c[1] - b[1]) % P == 0 && c[2] >= b[2]);
    /* far in the past / negative: out of order, the grid stays */
    in[0] = -5000000000LL;
    CHECK(p_hook(mon, in, b) && b[3] == c[3] + 1 && (b[1] - c[1]) % P == 0 && b[2] >= c[2]);

    /* a refresh period below 500 us. Bug: 1 ns was taken as the period: the rate overflowed an
     * int (-727379968 mHz) and every wait returned at once (2.5 million DwmFlush per second). */
    static const LONGLONG tiny[] = { 1, 1000, 499999, -1, -6944444 };
    for (int i = 0; i < 5; i++) {
        in[0] = qpc() * 100 - 1000; in[1] = tiny[i]; in[2] = 0; in[3] = 1;
        CHECK(p_hook(mon, in, b));
        CHECK(b[0] == P && b[5] > 0 && close_to(b[5], 1000000000000LL / P, 2) && b[2] >= c[2]);
    }
    LONGLONG st = qpc();
    for (int i = 0; i < 4; i++) CHECK(p_wait(&w) == 0);
    CHECK(qpc() - st >= 3 * P / 100);
    if (mon == 0) {
        st = qpc();
        for (int i = 0; i < 4; i++) CHECK(DwmFlush() == S_OK);
        CHECK(qpc() - st >= 3 * P / 100);
        DWM_TIMING_INFO t;
        CHECK(timing(&t) && t.qpcRefreshPeriod == (ULONGLONG)(P / 100) && t.rateRefresh.uiNumerator > 0 && t.rateRefresh.uiNumerator < 0x7fffffff);
    }
    /* the bounds themselves are taken: 2 kHz and 1 Hz */
    in[0] = qpc() * 100 - 1000; in[1] = 500000;
    CHECK(p_hook(mon, in, b) && b[0] == 500000 && b[5] == 2000000);
    in[0] = qpc() * 100 - 1000; in[1] = 1000000000;
    CHECK(p_hook(mon, in, c) && c[0] == 1000000000 && c[5] == 1000 && c[2] >= b[2]);
    in[0] = qpc() * 100 - 1000; in[1] = 1000000001;
    CHECK(p_hook(mon, in, b) && b[0] == 1000000000 && b[2] >= c[2]);
    in[0] = qpc() * 100 - 1000; in[1] = P;
    CHECK(p_hook(mon, in, c) && c[0] == P && c[2] >= b[2]);

    /* an output that never flags vsync, presenting faster than twice its refresh rate, without a
     * compositor counter (tearing from the start). Bug: each anchor was less than half a period
     * after the last, the rounded difference 0: the counter advanced 3 in a second instead of 144. */
    /* The loop paces itself with Sleep(0): on a loaded machine it may present less often than
     * planned, so what counts is how much of the time it really presented less than half a
     * period apart (where the bug lost every period), not the iteration count; up to three tries
     * to get there. The counter must follow the elapsed periods on every try. */
    for (int attempt = 0; attempt < 3; attempt++) {
        CHECK(p_hook(HOOK_FORGET | mon, NULL, a) && a[4] == 0 && a[3] == 0 && a[0] == P && a[2] >= c[2]);
        st = qpc();
        int n = 0;
        LONGLONG fast = 0, last = 0;   /* ns covered by presents under half a period apart */
        while (qpc() - st < 5000000) {
            in[0] = qpc() * 100 - 100000; in[1] = P; in[2] = 0; in[3] = 0;
            CHECK(p_hook(mon, in, b));
            if (b[2] < a[2] || b[4] != 1) { CHECK(b[2] >= a[2] && b[4] == 1); break; }
            if (n && in[0] - last < P / 2) fast += in[0] - last;
            last = in[0];
            n++;
            LONGLONG until = qpc() + P / 100 / 5;   /* five presents per refresh */
            while (qpc() < until) Sleep(0);
        }
        CHECK(p_hook(mon, NULL, b));
        LONGLONG want = (qpc() - st) * 100 / P;
        printf("non-vsync feedback: %d presents (%lld periods under half a period apart), counter +%lld in %lld periods\n",
               n, fast / P, b[2] - a[2], want);
        CHECK(b[2] - a[2] >= want - 2 && b[2] - a[2] <= want + want / 4 + 3);
        if (fast / P >= want / 2) break;
        CHECK(attempt < 2);   /* never fast enough to show the bug */
        c[2] = b[2];
    }
    /* vsync feedback ends that: tearing presents no longer move the grid */
    in[0] = qpc() * 100 - 1000; in[1] = P; in[2] = 0; in[3] = 1;
    CHECK(p_hook(mon, in, a) && a[2] >= b[2]);
    in[0] = qpc() * 100 - 100; in[3] = 0;
    CHECK(p_hook(mon, in, b) && (b[1] - a[1]) % P == 0 && b[2] >= a[2]);
}

/* ---------------------------------------------------------------- real compositor feedback */
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    static int n;
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        HBRUSH b = CreateSolidBrush(RGB(n * 7 & 255, 80, 160)); n++;
        FillRect(dc, &ps.rcPaint, b);
        DeleteObject(b);
        EndPaint(h, &ps);
        return 0;
    }
    return DefWindowProcA(h, m, w, l);
}
static void test_wayland(UINT hz)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = paint_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "dwmtest";
    RegisterClassA(&wc);
    HWND h = CreateWindowA("dwmtest", "dwm", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
    CHECK(h != NULL);
    /* repaint for 1 s: every GDI commit asks for presentation feedback */
    LONGLONG end = qpc() + 10000000;
    MSG msg;
    while (qpc() < end) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        InvalidateRect(h, NULL, FALSE);
        UpdateWindow(h);
        DwmFlush();
    }
    LONGLONG out[6];
    if (p_hook && p_hook(0, NULL, out)) {
        printf("feedback: %lld presents, anchored %lld, period %lld ns, %lld mHz\n", out[3], out[4], out[0], out[5]);
        CHECK(out[3] > 10 && out[4] == 1);
        CHECK(close_to(out[0], 1000000000LL / hz, 1000000000LL / hz / 200));
        CHECK(close_to(out[5], hz * 1000, hz * 5));
    }
    /* the window's DC names the output the compositor shows it on */
    KMT_OPENADAPTERFROMHDC o = { GetDC(h) };
    CHECK(p_open_hdc(&o) == 0 && o.VidPnSourceId == 0);
    ReleaseDC(h, o.hDc);
    grid_tol = 10000000 / hz / 50;
    test_timing_info(hz);
    test_flush(hz);
    DEVMODEW dm = { 0 }; dm.dmSize = sizeof dm;
    CHECK(EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &dm));
    test_scanline(dm.dmPelsHeight, 0);
    DestroyWindow(h);
}

/* ---------------------------------------------------------------- a re-anchor under a waiter
 * Bug: DwmFlush / D3DKMTWaitForVerticalBlankEvent returned at the first vblank of the grid later than the
 * time of the call. When the grid had run early (no feedback for a while) and feedback then placed the
 * vblank the previous wait had returned on a little later, a waiter already asleep found that vblank
 * "after" its call and returned at once: twice within one counted vblank (cRefresh unchanged), an extra
 * frame in a loop paced by it. The wait is on the counter: it returns when cRefresh has advanced.
 * A 20 Hz grid (50 ms) so that the steps of the test are far apart. */
struct reanchor { LONGLONG t_ret1, t_ret2; ULONGLONG c1, c2; volatile LONG stage; };
static DWORD WINAPI reanchor_waiter(void *p)
{
    struct reanchor *r = p;
    KMT_WAITFORVBLANK w = { adapter, 0, source0 };
    DWM_TIMING_INFO t;
    p_wait(&w);
    r->t_ret1 = qpc(); timing(&t); r->c1 = t.cRefresh;
    r->stage = 1;
    DwmFlush();   /* asleep towards the next vblank when the feedback comes */
    r->t_ret2 = qpc(); timing(&t); r->c2 = t.cRefresh;
    r->stage = 2;
    return 0;
}
static void test_reanchor_wait(void)
{
    const LONGLONG P = 50000000;
    LONGLONG in[4], out[6];
    if (!p_hook || !p_hook(0, NULL, out)) return;
    for (int attempt = 0; attempt < 3; attempt++) {
        /* the grid: a vblank 1 ms ago, compositor counter 5000, every 50 ms */
        LONGLONG a0 = qpc() * 100 - 1000000;
        in[0] = a0; in[1] = P; in[2] = 5000 + attempt * 100; in[3] = 1;
        CHECK(p_hook(0, in, out) && out[4] == 1 && out[0] == P);
        struct reanchor r; memset(&r, 0, sizeof r);
        HANDLE th = CreateThread(NULL, 0, reanchor_waiter, &r, 0, NULL);
        /* the waiter's first wait returns at V = a0 + P. 15 ms later (it sleeps in its second wait since V)
         * the compositor reports that very vblank, counter + 1, as presented 10 ms after V: the grid ran early */
        LONGLONG V = a0 + P;
        while (qpc() * 100 < V + 15000000) Sleep(1);
        int in_time = r.stage == 1 && qpc() * 100 < V + 30000000;
        in[0] = V + 10000000; in[1] = P; in[2] = 5000 + attempt * 100 + 1; in[3] = 1;
        CHECK(p_hook(0, in, out));
        CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0);
        CloseHandle(th);
        if (!in_time) continue;   /* this thread or the waiter was late (load): once more */
        printf("re-anchor: second wait returned %.1f ms after the first, counter +%lld\n", (r.t_ret2 - r.t_ret1) / 1e4, (long long)(r.c2 - r.c1));
        CHECK(r.c2 > r.c1);                                /* a new vblank of the counter */
        CHECK(r.t_ret2 * 100 >= V + 10000000 + P - 2000000);   /* the re-anchored grid's next one, not the feedback's arrival */
        return;
    }
    CHECK(!"re-anchor test: never in time");
}

/* ---------------------------------------------------------------- a host resume under the grid
 * QueryPerformanceCounter counts the time the host was suspended (CLOCK_BOOTTIME), the compositor's
 * presentation times and the vblank grid do not (CLOCK_MONOTONIC). TITANIA_TEST_SUSPEND_OFFSET_MS=600000@T
 * lets ten minutes of suspend appear while this loop paces on vblanks. The unbiased interrupt time does
 * not jump: it measures the waits and the vblank counter's rate.
 * Bug (with QPC on CLOCK_BOOTTIME): qpcVBlank and qpcCompose stayed on the compositor's clock, the whole
 * suspend behind QPC, so qpcVBlank + k * qpcRefreshPeriod predicted vblanks ten minutes in the past. */
static ULONGLONG unbiased(void)
{
    static void (WINAPI *quitp)(ULONGLONG *);
    if (!quitp) {
        HMODULE kb = GetModuleHandleA("kernelbase.dll"); if (!kb) kb = GetModuleHandleA("kernel32.dll");
        quitp = (void *)GetProcAddress(kb, "QueryUnbiasedInterruptTimePrecise");
        if (!quitp) { CHECK(!"QueryUnbiasedInterruptTimePrecise"); ExitProcess(1); }
    }
    ULONGLONG t = 0; quitp(&t); return t;
}
/* The conversion checks the suspended time against the clocks in the call itself: the first query after the
 * resume is right, whatever the tick updater has done by then (bug of an earlier version: the updater
 * published the value at its next tick, and queries until then were converted with the old one). */
struct resume_st {
    LONGLONG gap, period, off0, u_start, u_jump, u;   /* u: the unbiased time of the last sample */
    LONGLONG slack;   /* how far behind QPC a converted time may be: the tick rounding and a tick of the suspended time's */
    int jumped, bad_vblank, bad_compose;
    DWM_TIMING_INFO t;
};
/* one timing query between two QPC readings; 0: the query failed */
static int resume_sample(struct resume_st *r)
{
    LONGLONG q0 = qpc();
    int ok = timing(&r->t);
    LONGLONG q1 = qpc();
    r->u = (LONGLONG)unbiased();
    if (!ok) return 0;
    if (!r->jumped && (q1 - r->u) - r->off0 >= r->gap / 2) { r->jumped = 1; r->u_jump = r->u; }
    /* the last vblank: at or before now, less than a period ago, on QPC's clock (also when the resume
     * falls between the two QPC readings: then it is after the first). A converted time is never ahead of
     * QPC and at most a tick behind. */
    r->bad_vblank += (LONGLONG)r->t.qpcVBlank > q1 || (LONGLONG)r->t.qpcVBlank <= q0 - r->period - r->slack;
    /* the last present: not in the future, and no older than this test (plus a second) */
    r->bad_compose += (LONGLONG)r->t.qpcCompose > q1 || q0 - (LONGLONG)r->t.qpcCompose > (r->u - r->u_start) + 10000000;
    return 1;
}
static void test_resume(int wayland)
{
    const LONGLONG gap = 600000LL * 10000, P = 6944444;
    LONGLONG in[4], out[6];
    HWND h = NULL; MSG msg;
    if (wayland) {
        WNDCLASSA wc = { 0 };
        wc.lpfnWndProc = paint_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "dwmresume";
        RegisterClassA(&wc);
        h = CreateWindowA("dwmresume", "dwm", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 320, 240, NULL, NULL, NULL, NULL);
        CHECK(h != NULL);
    } else if (p_hook) {   /* a 144 Hz output, its last vblank just now (in QPC time, as every hook time) */
        in[0] = qpc() * 100 - 1000; in[1] = P; in[2] = 0; in[3] = 1;
        CHECK(p_hook(0, in, out) && out[4] == 1 && out[0] == P);
    }
    DWM_TIMING_INFO t, pt;
    CHECK(timing(&pt));
    const LONGLONG period = (LONGLONG)pt.qpcRefreshPeriod;
    KMT_WAITFORVBLANK w = { adapter, 0, source0 };
    KMT_GETSCANLINE s = { adapter, source0 };
    LONGLONG u_start = (LONGLONG)unbiased(), u_prev = u_start, longest = 0, u_end = u_start;
    struct resume_st r; memset(&r, 0, sizeof r);
    r.gap = gap; r.period = period; r.u_start = u_start; r.off0 = qpc() - u_start;
    /* under TITANIA_TEST_SLOW_CLOCK_US (clock reads as slow as hpet's) the suspended time is known to about a clock read */
    char slow[16]; r.slack = 3;
    if (GetEnvironmentVariableA("TITANIA_TEST_SLOW_CLOCK_US", slow, sizeof slow)) r.slack += atoi(slow) * 20;
    ULONGLONG c_start = pt.cRefresh;
    int n = 0, n_after = 0, back = 0, cjump = 0, early = 0, bad_scan = 0, bad_wait = 0, spun = 0, spin_samples = 0;
    /* the resume comes 1500 ms after the process started: around then the timing info is queried in a tight
     * loop instead of once per vblank, so the first queries after the resume are seen */
    FILETIME fc, fe, fk, fu, fnow;
    CHECK(GetProcessTimes(GetCurrentProcess(), &fc, &fe, &fk, &fu));
    GetSystemTimeAsFileTime(&fnow);
    LONGLONG age0 = (LONGLONG)(((ULONGLONG)fnow.dwHighDateTime << 32 | fnow.dwLowDateTime) - ((ULONGLONG)fc.dwHighDateTime << 32 | fc.dwLowDateTime));
    for (;;) {
        LONGLONG age = age0 + ((LONGLONG)unbiased() - u_start);
        if (!spun && !r.jumped && age >= 13500000 && age < 18000000) {
            spun = 1;
            LONGLONG su = (LONGLONG)unbiased(), u = su;
            while (u - su < 5000000 && !(r.jumped && u - r.u_jump > 300000)) {   /* until 30 ms after the resume */
                if (!resume_sample(&r)) { CHECK(!"timing info"); break; }
                spin_samples++;
                u = (LONGLONG)unbiased();
            }
            pt = r.t; u_prev = r.u;
        }
        if (wayland) {
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
            InvalidateRect(h, NULL, FALSE);
            UpdateWindow(h);
        }
        LONGLONG ua = (LONGLONG)unbiased();
        if (n & 1) bad_wait += p_wait(&w) != 0; else bad_wait += DwmFlush() != S_OK;
        LONGLONG ub = (LONGLONG)unbiased();
        if (!resume_sample(&r)) { CHECK(!"timing info"); break; }
        t = r.t;
        if (ub - ua > longest) longest = ub - ua;
        /* the counter: never back, at least one more after every wait, and no more than the vblanks that
         * passed between the two queries */
        if (t.cRefresh < pt.cRefresh) back++;
        if (t.cRefresh == pt.cRefresh) early++;
        if ((LONGLONG)(t.cRefresh - pt.cRefresh) > (r.u - u_prev) / period + 3) cjump++;
        if (p_scanline(&s) != 0 || s.ScanLine > 0xffff) bad_scan++;
        pt = t; u_prev = r.u; u_end = ub; n++;
        if (r.jumped) n_after++;
        if (r.jumped && ub - r.u_jump > 3000000) break;    /* 300 ms after the resume */
        if (ub - u_start > 100000000) break;           /* 10 s: it never came */
    }
    printf("resume: %d waits (%d after the resume), longest %.2f ms, %llu vblanks in %.1f ms\n", n, n_after, longest / 1e4,
           (unsigned long long)(pt.cRefresh - c_start), (u_end - u_start) / 1e4);
    printf("resume: %d queries in the tight loop, %d wrong vblank times, %d wrong present times\n", spin_samples, r.bad_vblank, r.bad_compose);
    CHECK(r.jumped && n_after >= 5);
    CHECK(spun && spin_samples > 100);
    CHECK(bad_wait == 0 && bad_scan == 0);
    CHECK(r.bad_vblank == 0);    /* never, also not in the first queries after the resume */
    CHECK(r.bad_compose == 0);
    CHECK(back == 0 && cjump == 0);
    /* every wait returns on a vblank the counter had not counted before, also when feedback re-anchors
     * the grid while it sleeps (bug: a wait could return twice within one counted vblank, see test_reanchor_wait) */
    CHECK(early == 0);
    CHECK(longest < 5000000);   /* no wait stalled (0.5 s: load) */
    /* the counter ran at the refresh rate throughout: ten minutes are 86400 vblanks at 144 Hz */
    LONGLONG want = (u_end - u_start) / period, got = (LONGLONG)(pt.cRefresh - c_start);
    CHECK(got >= want - 3 - want / 50 && got <= want + 3 + want / 50);
    /* QPC and GetTickCount went through the resume together */
    LONGLONG qa = qpc(); ULONGLONG tick = GetTickCount64(); LONGLONG qb = qpc();
    CHECK(tick >= (ULONGLONG)qa / 10000 && tick <= (ULONGLONG)qb / 10000);
    /* feedback after the resume (the hook takes QPC times): the grid is anchored where it says, the timing
     * info reports that vblank on QPC's clock.
     * Bug (with QPC on CLOCK_BOOTTIME): a time ten minutes ahead of the compositor's clock is no vblank at all. */
    if (!wayland && p_hook) {
        CHECK(p_hook(0, NULL, out));
        LONGLONG presents = out[3], count = out[2];
        LONGLONG now = qpc() * 100;
        in[0] = now - 1000; in[1] = P; in[2] = 0; in[3] = 1;
        CHECK(p_hook(0, in, out) && out[4] == 1 && out[3] == presents + 1 && out[2] >= count);
        CHECK(out[1] >= in[0] && (out[1] - in[0]) % P == 0 && qpc() * 100 - out[1] < P + 2000000);
        CHECK(timing(&t));
        CHECK(on_grid((LONGLONG)t.qpcVBlank, in[0] / 100, P / 100) && (LONGLONG)t.qpcVBlank <= qpc());
        CHECK((LONGLONG)t.qpcCompose >= in[0] / 100 - 1 && (LONGLONG)t.qpcCompose <= qpc());
    }
    if (wayland) {
        if (p_hook && p_hook(0, NULL, out)) {
            printf("feedback: %lld presents, anchored %lld, period %lld ns\n", out[3], out[4], out[0]);
            CHECK(out[3] > 10 && out[4] == 1);
            /* the compositor's last present, as the timing info has it: within the last 100 ms of QPC */
            CHECK(timing(&t) && qpc() - (LONGLONG)t.qpcCompose < 1000000);
        }
        DestroyWindow(h);
    }
}

/* the composition is DISPLAY2's (144 Hz injected there, 100 Hz on DISPLAY1) */
static void check_paced_by_display2(const char *when)
{
    LONGLONG out[6], in[4];
    DWM_TIMING_INFO t;
    in[0] = qpc() * 100 - 1000; in[1] = 10000000; in[2] = 0; in[3] = 1;
    CHECK(p_hook(0, in, out) && out[0] == 10000000);
    in[0] = qpc() * 100 - 1000; in[1] = 6944444;
    CHECK(p_hook(1, in, out) && out[0] == 6944444);
    CHECK(timing(&t) && t.qpcRefreshPeriod == 69444 && t.rateRefresh.uiNumerator == 144);
    CHECK(on_grid((LONGLONG)t.qpcVBlank, out[1] / 100, 69444));
    DwmFlush();
    LONGLONG st = qpc();
    for (int i = 0; i < 12; i++) CHECK(DwmFlush() == S_OK);
    LONGLONG el = qpc() - st;
    printf("12 DwmFlush %s: %.2f ms\n", when, el / 1e4);
    CHECK(el >= 11 * 69444 && el < 12 * 100000 * 3 / 4);
}
/* dwm.exe front: another program, whose window comes to the front on DISPLAY1 for at most 10 s */
static int front(void)
{
    WNDCLASSA wc = { 0 };
    MSG msg;
    wc.lpfnWndProc = paint_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "dwmfront";
    RegisterClassA(&wc);
    HWND h = CreateWindowA("dwmfront", "front", WS_POPUP | WS_VISIBLE, 50, 50, 300, 200, NULL, NULL, NULL, NULL);
    SetForegroundWindow(h);
    for (LONGLONG end = qpc() + 100000000; qpc() < end; Sleep(10))
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
    return 0;
}

/* DwmFlush and DwmGetCompositionTimingInfo describe one monitor: the focus window's.
 * Bug: the timing info was always monitor 0's while DwmFlush waited on the focus window's
 * monitor: with focus on the other output, qpcVBlank + qpcRefreshPeriod predicted another grid
 * than the one DwmFlush returned on. */
static void test_dwm_monitor_multi(void)
{
    LONGLONG out[6], in[4];
    DWM_TIMING_INFO t;
    if (!p_hook || !p_hook(HOOK_DWM_MONITOR, NULL, out)) return;
    CHECK(out[0] == 0);   /* no window: the primary */
    in[0] = qpc() * 100 - 1000; in[1] = 10000000; in[2] = 0; in[3] = 1;   /* DISPLAY1 at 100 Hz, DISPLAY2 at 144 Hz */
    CHECK(p_hook(0, in, out) && out[0] == 10000000);
    in[0] = qpc() * 100 - 1000; in[1] = 6944444;
    CHECK(p_hook(1, in, out) && out[0] == 6944444);
    CHECK(timing(&t) && t.qpcRefreshPeriod == 100000 && t.rateRefresh.uiNumerator == 100);
    /* a window filling DISPLAY2 (fullscreen there) with the keyboard focus */
    DEVMODEW dm = { 0 }; dm.dmSize = sizeof dm;
    CHECK(EnumDisplaySettingsW(L"\\\\.\\DISPLAY2", ENUM_CURRENT_SETTINGS, &dm));
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = paint_proc; wc.hInstance = GetModuleHandleA(NULL); wc.lpszClassName = "dwmtest";
    RegisterClassA(&wc);
    HWND h = CreateWindowA("dwmtest", "dwm", WS_POPUP | WS_VISIBLE, dm.dmPosition.x, dm.dmPosition.y, (int)dm.dmPelsWidth, (int)dm.dmPelsHeight, NULL, NULL, NULL, NULL);
    CHECK(h != NULL);
    SetForegroundWindow(h); SetFocus(h);
    LONGLONG end = qpc() + 20000000;
    MSG msg;
    out[0] = 0;
    while (qpc() < end && out[0] != 1) {
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        InvalidateRect(h, NULL, FALSE);
        UpdateWindow(h);
        Sleep(10);
        p_hook(HOOK_DWM_MONITOR, NULL, out);
    }
    KMT_OPENADAPTERFROMHDC o = { GetDC(h) };
    CHECK(p_open_hdc(&o) == 0);
    ReleaseDC(h, o.hDc);
    printf("window on source %u, composition monitor %lld\n", o.VidPnSourceId, out[0]);
    if (out[0] != 1) printf("skip: the compositor did not give the window on DISPLAY2 the keyboard focus\n");
    else {
        CHECK(o.VidPnSourceId == 1);
        Sleep(300);   /* the compositor's feedback for the paints above has come */
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        check_paced_by_display2("with focus on DISPLAY2");
        /* the user goes to another program: the window stays where it is, and so does its pace (bug: DISPLAY1's) */
        STARTUPINFOA si = { .cb = sizeof si };
        PROCESS_INFORMATION pi = { 0 };
        char cmd[] = "dwm.exe front";
        CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
        end = qpc() + 80000000;
        while (qpc() < end && GetForegroundWindow() == h) {
            while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
            Sleep(10);
        }
        CHECK(GetForegroundWindow() != h);
        Sleep(100);
        CHECK(p_hook(HOOK_DWM_MONITOR, NULL, out) && out[0] == 1);
        check_paced_by_display2("with another program in front");
        TerminateProcess(pi.hProcess, 0);
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
        CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    }
    DestroyWindow(h);
    /* the focus window gone: the primary again */
    CHECK(p_hook(HOOK_DWM_MONITOR, NULL, out) && out[0] == 0);
}

int main(int argc, char **argv)
{
    load();
    if (argc > 1 && !strcmp(argv[1], "wayland")) {
        UINT hz = argc > 2 ? (UINT)atoi(argv[2]) : 60;
        test_wayland(hz);
        if (!fails) printf("DWM WAYLAND OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "resume")) {
        int wayland = argc > 2 && !strcmp(argv[2], "wayland");
        test_resume(wayland);
        if (!fails) printf("DWM RESUME OK\n");
        return fails;
    }
    if (argc > 1 && !strcmp(argv[1], "front")) return front();
    if (argc > 1 && !strcmp(argv[1], "multi")) {
        int n = GetSystemMetrics(SM_CMONITORS);
        CHECK(n >= 2);
        if (n >= 2) {
            KMT_OPENADAPTERFROMGDIDISPLAYNAME o = { L"\\\\.\\DISPLAY2" };
            CHECK(p_open_name(&o) == 0 && o.VidPnSourceId == 1);
            DEVMODEW dm = { 0 }; dm.dmSize = sizeof dm;
            CHECK(EnumDisplaySettingsW(L"\\\\.\\DISPLAY2", ENUM_CURRENT_SETTINGS, &dm));
            UINT hz1 = dm.dmDisplayFrequency ? dm.dmDisplayFrequency : 60;
            CHECK(EnumDisplaySettingsW(L"\\\\.\\DISPLAY1", ENUM_CURRENT_SETTINGS, &dm));
            UINT hz0 = dm.dmDisplayFrequency ? dm.dmDisplayFrequency : 60;
            /* DISPLAY2 gets a 144 Hz grid; DISPLAY1 keeps its own */
            test_injected(1, hz1);
            LONGLONG a[6], b[6], in[4] = { qpc() * 100, 6944444, 0, 1 }   /* newer than test_injected's last anchor */;
            if (p_hook && p_hook(1, in, b) && p_hook(0, NULL, a)) {
                CHECK(b[0] == 6944444 && close_to(a[0], 1000000000LL / hz0, 1000000000LL / hz0 / 200));
                KMT_WAITFORVBLANK w0 = { adapter, 0, 0 }, w1 = { adapter, 0, 1 };
                p_wait(&w1);
                LONGLONG st = qpc();
                for (int i = 0; i < 12; i++) p_wait(&w1);
                LONGLONG e1 = qpc() - st;
                p_wait(&w0);
                st = qpc();
                for (int i = 0; i < 12; i++) p_wait(&w0);
                LONGLONG e0 = qpc() - st;
                printf("12 vblanks: DISPLAY1 %.2f ms, DISPLAY2 %.2f ms\n", e0 / 1e4, e1 / 1e4);
                CHECK(e1 >= 11 * 69444 && e1 < 12 * 10000000LL / hz0 * 3 / 4);
                CHECK(e0 >= 11 * 10000000LL / hz0);
                /* the beam of each source on its own grid */
                KMT_GETSCANLINE s1 = { adapter, 1 }, s0 = { adapter, 0 };
                CHECK(p_scanline(&s1) == 0 && p_scanline(&s0) == 0);
            }
            test_mode_change(1, hz1);
            test_vrr(1);
            test_feedback_sanity(1);
            grid_tol = 4;
            test_dwm_monitor_multi();
        }
        if (!fails) printf("DWM MULTI OK\n");
        return fails;
    }
    /* headless, fake DRM: 1920x1080 in 1125 lines at 60 Hz */
    test_timing_info(60);
    test_set_present();
    test_open_hdc();
    test_vidpn_owner();
    test_scanline(1080, 1125);
    test_wait();
    test_flush(60);
    test_concurrent();
    test_injected(0, 60);
    test_flush(60);
    test_reanchor_wait();
    test_mode_change(0, 60);
    test_vrr(0);
    test_feedback_sanity(0);
    test_flush(60);
    test_timing_info(60);
    if (!fails) printf("DWM OK\n");
    return fails;
}
