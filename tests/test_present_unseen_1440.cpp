/*
 * IDXGISwapChain::Present for a window that nobody sees. Bug: a minimized window's Present(1, 0) answered
 * DXGI_STATUS_OCCLUDED at once (up to four million presents a second, one to four cores busy), and one of a composition
 * swapchain without a target S_OK at once.
 * Recorded (Windows 11 26100, x64 and x86, win-26100-q1440/run25/p53_sweep385_* and p53_sweep386_*):
 *   q1440.pace11.D3D11.FLIP_DISCARD.minimized, q1440.pace12.D3D12.FLIP_DISCARD.minimized: S_OK, about one refresh for each
 *       Present(1, 0) once three frames are queued, PRESENT_TEST S_OK at once, the swapchain keeps its size
 *   q1440.pace12.D3D12.FLIP_DISCARD.minimized_before_the_swapchain: the same
 *   q1440.pace11b.D3D11.DISCARD.minimized: DXGI_STATUS_OCCLUDED at once, PRESENT_TEST too
 *   q1440.pace11c/pace12c.*.composition_without_a_target.alone: S_OK, one refresh for each, DO_NOT_WAIT three times S_OK,
 *       then DXGI_ERROR_WAS_STILL_DRAWING at once
 *       Present(0, 0): never paced, 17 to 109 ms for 60
 *   blt | comp | comp12
 *   flip | flip12 | early12   a minimized flip-model window of Direct3D 11 (GFX-20 in the list of bugs) or 12 (GFX-1)
 *                   early12 is RED on KWin and therefore not in tests/run_tests.sh: the compositor's late answer to the first show
 *                   ("activated") restores the window that was minimized directly after its creation (P2W-2)
 *   early12 answered   the same, minimized when the compositor has answered the first show
 *   ... drained     for tests/no_fifo.c, a compositor without wp_fifo_v1: no present is under way when the window is minimized (one
 *                   that is stands still there, PRE-4), and it is not shown again (Weston lets no program do that: no frame callback)
 *   shown | shown12 a composition swapchain in a window that is minimized and restored: paced, and the window's own D3D12
 *                   swapchain is the same afterwards (test hook)
 *   waitable        DO_NOT_WAIT with a frame latency waitable object, waited for before each present: never refused, paced
 */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <dcomp.h>
#include <dwmapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define NEED(e) do { HRESULT hr_ = (e); if (hr_ != S_OK) { printf("FAIL line %d: %s = %#lx\n", __LINE__, #e, (unsigned long)hr_); return 1; } } while (0)

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void pump() { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static double now() { LARGE_INTEGER f, t; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t); return t.QuadPart * 1000.0 / f.QuadPart; }
/* the refreshes so far, on the grid Present is paced on: a loaded computer makes both later, never one of them */
static ULONGLONG refreshes()
{
    static auto info = (HRESULT (WINAPI *)(HWND, DWM_TIMING_INFO *))(void *)GetProcAddress(LoadLibraryW(L"dwmapi.dll"), "DwmGetCompositionTimingInfo");
    DWM_TIMING_INFO ti = {}; ti.cbSize = sizeof ti;
    CHECK(info(NULL, &ti) == S_OK && ti.cRefresh);
    return ti.cRefresh;
}
static double cpu()
{
    FILETIME c, e, k, u;
    GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    return ((((ULONGLONG)k.dwHighDateTime << 32) + k.dwLowDateTime) + (((ULONGLONG)u.dwHighDateTime << 32) + u.dwLowDateTime)) / 10000.0;
}
/* n presents: all answer `want`; returns the time they took in milliseconds */
static double presents(IDXGISwapChain1 *sc, const char *what, int n, UINT sync, UINT flags, HRESULT want)
{
    int other = 0; HRESULT last = want;
    double t0 = now(), c0 = cpu();
    for (int i = 0; i < n; i++) { HRESULT hr = sc->Present(sync, flags); if (hr != want) { other++; last = hr; } pump(); }
    double t = now() - t0, c = cpu() - c0;
    printf("%s: %d calls %.1f ms, %.0f a second, cpu %.0f ms, %d other results (%#lx)\n", what, n, t, n * 1000 / (t > 0.001 ? t : 0.001), c, other, (unsigned long)last);
    CHECK(!other);
    return t;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    const char *mode = argc > 1 ? argv[1] : "flip";
    const bool d12 = strstr(mode, "12"), blt = !strcmp(mode, "blt"), target = !strncmp(mode, "shown", 5), waitable = !strcmp(mode, "waitable");
    const bool comp = waitable || !strncmp(mode, "comp", 4), early = !strncmp(mode, "early", 5), drained = argc > 2 && !strcmp(argv[2], "drained");
    if (comp || target) LoadLibraryW(L"dcomp.dll");   /* as Godot: the swapchain first, the DirectComposition device later */
    WNDCLASSW wc = {}; wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"unseen";
    RegisterClassW(&wc);
    HWND w = CreateWindowExW(0, L"unseen", L"unseen", WS_OVERLAPPEDWINDOW | (comp ? 0 : WS_VISIBLE), 50, 50, 660, 400, NULL, NULL, wc.hInstance, NULL);
    if (argc > 2 && !strcmp(argv[2], "answered")) for (double t0 = now(); now() - t0 < 200; Sleep(5)) pump();
    if (early) ShowWindow(w, SW_MINIMIZE);
    pump();

    IDXGIFactory2 *fac = NULL; IDXGIAdapter1 *ad = NULL; IUnknown *on = NULL;
    HRESULT hr = CreateDXGIFactory1(__uuidof(IDXGIFactory2), (void **)&fac);
    if (hr == S_OK) hr = fac->EnumAdapters1(0, &ad);
    if (hr == S_OK && d12) {
        ID3D12Device *dev = NULL;
        hr = D3D12CreateDevice(ad, D3D_FEATURE_LEVEL_11_0, __uuidof(ID3D12Device), (void **)&dev);
        D3D12_COMMAND_QUEUE_DESC qd = {};
        if (hr == S_OK) hr = dev->CreateCommandQueue(&qd, __uuidof(ID3D12CommandQueue), (void **)&on);
    } else if (hr == S_OK) hr = D3D11CreateDevice(ad, D3D_DRIVER_TYPE_UNKNOWN, NULL, 0, NULL, 0, D3D11_SDK_VERSION, (ID3D11Device **)&on, NULL, NULL);
    if (hr != S_OK) { printf("PRESENT UNSEEN SKIP: no Direct3D device (%#lx)\n", (unsigned long)hr); return 0; }

    DXGI_SWAP_CHAIN_DESC1 sd = {};
    sd.Width = 640; sd.Height = 360; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM; sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.SwapEffect = blt ? DXGI_SWAP_EFFECT_DISCARD : DXGI_SWAP_EFFECT_FLIP_DISCARD;
    if (waitable) sd.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
    IDXGISwapChain1 *sc = NULL;
    if (comp || target) NEED(fac->CreateSwapChainForComposition(on, &sd, NULL, &sc));
    else NEED(fac->CreateSwapChainForHwnd(on, w, &sd, NULL, NULL, &sc));

    long long (WINAPI *hook)(int) = target ? (long long (WINAPI *)(int))(void *)GetProcAddress(GetModuleHandleW(L"dcomp.dll"), "TitaniaDcompTest") : NULL;
    if (target) {
        IDCompositionDesktopDevice *dc = NULL; IDCompositionTarget *t = NULL; IDCompositionVisual2 *v = NULL;
        auto create = (HRESULT (WINAPI *)(IUnknown *, REFIID, void **))(void *)GetProcAddress(GetModuleHandleW(L"dcomp.dll"), "DCompositionCreateDevice2");
        NEED(create(d12 ? NULL : on, __uuidof(IDCompositionDesktopDevice), (void **)&dc));
        NEED(dc->CreateTargetForHwnd(w, TRUE, &t));
        NEED(dc->CreateVisual(&v));
        NEED(v->SetContent(sc));
        NEED(t->SetRoot(v));
        NEED(dc->Commit());
    }
    if (!comp && !early) {
        presents(sc, "shown", 5, 1, 0, S_OK);
        if (drained) Sleep(200);   /* twice as long as five refreshes and more */
        ShowWindow(w, SW_MINIMIZE);
        CHECK(IsIconic(w));
    }
    HDC dc = GetDC(NULL); int hz = GetDeviceCaps(dc, VREFRESH); ReleaseDC(NULL, dc);
    const double refresh = 1000.0 / (hz > 1 ? hz : 60);
    const HRESULT want = blt ? DXGI_STATUS_OCCLUDED : S_OK;
    const int n = 33;
    const long long made = hook ? hook(2) : 0;
    const ULONGLONG r0 = refreshes();
    double c0 = cpu(), t;
    if (waitable) {
        IDXGISwapChain2 *sc2 = NULL;
        NEED(sc->QueryInterface(__uuidof(IDXGISwapChain2), (void **)&sc2));
        HANDLE h = sc2->GetFrameLatencyWaitableObject();
        double t0 = now();
        for (int i = 0; i < n; i++) {
            CHECK(WaitForSingleObject(h, 1000) == WAIT_OBJECT_0);
            CHECK(sc->Present(1, DXGI_PRESENT_DO_NOT_WAIT) == S_OK);
        }
        t = now() - t0;
        CloseHandle(h); sc2->Release();
        printf("waitable object: %d presents %.1f ms\n", n, t);
    } else t = presents(sc, "unseen, Present(1, 0)", n, 1, 0, want);
    const double c = cpu() - c0;
    const int passed = (int)(refreshes() - r0);
    printf("refresh %d Hz, %d refreshes for %d presents\n", hz, passed, n);
    /* a loaded computer only makes them later: at least one refresh for each after the three that are queued (and one that had begun) */
    if (blt) CHECK(t < refresh * n / 2);
    else {
        CHECK(t >= refresh * (n - 4) * 0.9);
        CHECK(c < t);   /* less than one processor */
        CHECK(passed >= n - 4);
        CHECK(passed <= n + n / 2);   /* one for each, not one for every third (KWin's pace for a minimized window) */
    }
    if (!comp && !target) CHECK(presents(sc, "unseen, Present(0, 0)", 60, 0, 0, want) < refresh * 30);
    CHECK(presents(sc, "unseen, PRESENT_TEST", 20, 1, DXGI_PRESENT_TEST, want) < refresh * 10);
    if (comp && !waitable) {
        int ok = 0, busy = 0, longest = 0;
        for (double t0 = now(); now() - t0 < refresh * 6;) {   /* time for six frames, and three in the queue */
            HRESULT hr2 = sc->Present(1, DXGI_PRESENT_DO_NOT_WAIT);
            if (hr2 == S_OK) { ok++; longest = busy > longest ? busy : longest; busy = 0; } else if (hr2 == DXGI_ERROR_WAS_STILL_DRAWING) busy++; else { CHECK(!"another result"); break; }
        }
        printf("unseen, DO_NOT_WAIT: %d presents, up to %d refused in between\n", ok, longest);
        CHECK(ok >= 1 && ok <= 6 + 3 + 1 && longest);
    }
    DXGI_SWAP_CHAIN_DESC1 d = {};
    NEED(sc->GetDesc1(&d));
    CHECK(d.Width == 640 && d.Height == 360);
    if (!comp) CHECK(IsIconic(w));
    if (!comp && !drained) {
        ShowWindow(w, SW_RESTORE); pump();
        CHECK(!IsIconic(w));
        presents(sc, "shown again", 5, 1, 0, S_OK);
        if (target && d12) { CHECK(hook && hook(2) > 0 && hook(2) == made); printf("%lld D3D12 window swapchains made\n", hook ? hook(2) : -1); }
    }
    sc->Release();
    printf(fails ? "PRESENT UNSEEN FAIL\n" : "PRESENT UNSEEN OK\n");
    return fails != 0;
}
