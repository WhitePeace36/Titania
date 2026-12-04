/* Direct3D 11 through DXVK: device + DXGI swapchain on a Win32 window, clear + Present. */
#define COBJMACROS
#include <stdio.h>
#include <windows.h>
#include <d3d11.h>
#include <dxgi.h>
static int running = 1;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_DESTROY) { running = 0; PostQuitMessage(0); return 0; } return DefWindowProcW(h, m, w, l); }
int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);   /* output survives a timeout kill */
    int want = argc > 1 ? atoi(argv[1]) : 120;
    /* "d3d11clear.exe N 0": sync interval 0 (vsync off), the presenter picks IMMEDIATE or MAILBOX */
    UINT interval = argc > 2 ? (UINT)atoi(argv[2]) : 1;
    int unpaced = !interval && argc > 3 && !strcmp(argv[3], "unpaced");   /* fps must exceed the refresh rate */
    /* "d3d11clear.exe N 1 two": then a second device and swapchain on the same window while the first
     * lives (bug 266, BattleBit: a game's second swapchain ended the program with a Wayland protocol
     * error, wp_fifo_manager_v1 already_exists); both present (bug 282: the second was refused while the
     * first lived, a black window), and the second goes on once the first is released */
    int two = argc > 3 && !strcmp(argv[3], "two");
    WNDCLASSEXW wc = { sizeof wc, 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"D3D11Clear", NULL };
    RegisterClassExW(&wc);
    RECT rc = { 0, 0, 960, 540 }; AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowExW(0, L"D3D11Clear", L"Titania D3D11 (DXVK)", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50, rc.right - rc.left, rc.bottom - rc.top, NULL, NULL, wc.hInstance, NULL);
    DXGI_SWAP_CHAIN_DESC sd = { 0 };
    sd.BufferDesc.Width = 960; sd.BufferDesc.Height = 540; sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = 2; sd.OutputWindow = hwnd; sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    IDXGISwapChain *sc; ID3D11Device *dev; ID3D11DeviceContext *ctx; D3D_FEATURE_LEVEL fl;
    HRESULT hr = D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &sd, &sc, &dev, &fl, &ctx);
    printf("D3D11CreateDeviceAndSwapChain hr=%#lx feature level %#x\n", hr, fl);
    if (FAILED(hr)) return 1;
    IDXGIDevice *xd; IDXGIAdapter *ad; DXGI_ADAPTER_DESC desc;
    ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd); IDXGIDevice_GetAdapter(xd, &ad); IDXGIAdapter_GetDesc(ad, &desc);
    printf("adapter: %ls, %llu MB dedicated\n", desc.Description, (unsigned long long)desc.DedicatedVideoMemory >> 20);
    ID3D11Texture2D *bb; IDXGISwapChain_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&bb);
    ID3D11RenderTargetView *rtv; ID3D11Device_CreateRenderTargetView(dev, (ID3D11Resource *)bb, NULL, &rtv);
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    int frames = 0;
    while (running && frames < want) {
        MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        float t = frames / (float)want, col[4] = { 0.9f - 0.6f * t, 0.25f + 0.5f * t, 0.3f, 1.0f };
        ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL);
        ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, col);
        hr = IDXGISwapChain_Present(sc, interval, 0);
        if (FAILED(hr)) { printf("Present failed %#lx\n", hr); break; }
        frames++;
    }
    QueryPerformanceCounter(&t1);
    double s = (double)(t1.QuadPart - t0.QuadPart) / f.QuadPart;
    printf("presented %d frames in %.2fs (%.1f fps)\n", frames, s, frames / s);
    /* Present(1, 0) is FIFO: unpaced thousands of fps mean DXVK dropped the frames (its Present
     * returns S_OK even when the presenter fails, e.g. VK_ERROR_SURFACE_LOST_KHR) */
    int paced = frames / s < 360.0;
    if (!paced && interval) printf("presentation is not paced: frames were not presented\n");
    int ok = frames == want && (paced || !interval);
    if (unpaced) {
        HDC dc = GetDC(NULL); int hz = GetDeviceCaps(dc, VREFRESH); ReleaseDC(NULL, dc);
        printf("refresh %d Hz\n", hz);
        if (frames / s < 1.5 * (hz > 1 ? hz : 60)) { printf("vsync off is paced to the refresh rate\n"); ok = 0; }
    }
    if (two && ok) {
        IDXGISwapChain *sc2; ID3D11Device *dev2; ID3D11DeviceContext *ctx2;
        DXGI_SWAP_CHAIN_DESC sd2 = sd;
        sd2.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;   /* Windows allows one flip-model swapchain per window, any number of blt-model ones */
        hr = D3D11CreateDeviceAndSwapChain(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, 0, NULL, 0, D3D11_SDK_VERSION, &sd2, &sc2, &dev2, &fl, &ctx2);
        printf("second device and swapchain on the window: hr=%#lx\n", hr);
        if (FAILED(hr)) ok = 0;
        else {
            ID3D11Texture2D *bb2; IDXGISwapChain_GetBuffer(sc2, 0, &IID_ID3D11Texture2D, (void **)&bb2);
            ID3D11RenderTargetView *rtv2; ID3D11Device_CreateRenderTargetView(dev2, (ID3D11Resource *)bb2, NULL, &rtv2);
            float col[4] = { 0.1f, 0.2f, 0.9f, 1.0f };
            for (int i = 0; i < 60 && ok; i++) {   /* both present (own subsurfaces), the latest on top */
                MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
                ID3D11DeviceContext_OMSetRenderTargets(ctx2, 1, &rtv2, NULL); ID3D11DeviceContext_ClearRenderTargetView(ctx2, rtv2, col);
                if (FAILED(hr = IDXGISwapChain_Present(sc2, 1, 0))) { printf("second Present failed %#lx\n", hr); ok = 0; }
                ID3D11DeviceContext_OMSetRenderTargets(ctx, 1, &rtv, NULL); ID3D11DeviceContext_ClearRenderTargetView(ctx, rtv, col);
                if (FAILED(hr = IDXGISwapChain_Present(sc, 1, 0))) { printf("first Present failed %#lx\n", hr); ok = 0; }
            }
            ID3D11RenderTargetView_Release(rtv); rtv = NULL; ID3D11Texture2D_Release(bb); bb = NULL;
            IDXGISwapChain_Release(sc); sc = NULL; ID3D11DeviceContext_Release(ctx); ctx = NULL; ID3D11Device_Release(dev); dev = NULL;
            /* the first is gone: the second's frames stay paced (shown) */
            QueryPerformanceCounter(&t0);
            int n2 = 0;
            for (; n2 < 60 && ok; n2++) {
                MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
                ID3D11DeviceContext_OMSetRenderTargets(ctx2, 1, &rtv2, NULL); ID3D11DeviceContext_ClearRenderTargetView(ctx2, rtv2, col);
                if (FAILED(hr = IDXGISwapChain_Present(sc2, 1, 0))) { printf("second Present failed %#lx\n", hr); ok = 0; }
            }
            QueryPerformanceCounter(&t1);
            s = (double)(t1.QuadPart - t0.QuadPart) / f.QuadPart;
            printf("second swapchain alone: %d frames in %.2fs (%.1f fps)\n", n2, s, n2 / s);
            if (ok && n2 / s >= 360.0) { printf("the second swapchain's frames are not paced: not presented\n"); ok = 0; }
            ID3D11RenderTargetView_Release(rtv2); ID3D11Texture2D_Release(bb2); IDXGISwapChain_Release(sc2); ID3D11DeviceContext_Release(ctx2); ID3D11Device_Release(dev2);
        }
        printf("%s\n", ok ? "D3D11 TWO OK" : "D3D11 TWO FAIL");
    }
    printf("%s\n", ok ? "D3D11 OK" : "D3D11 FAIL");
    if (rtv) ID3D11RenderTargetView_Release(rtv);
    if (bb) ID3D11Texture2D_Release(bb);
    if (sc) IDXGISwapChain_Release(sc);
    if (ctx) ID3D11DeviceContext_Release(ctx);
    if (dev) ID3D11Device_Release(dev);
    return ok ? 0 : 1;
}
