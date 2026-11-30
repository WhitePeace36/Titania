/* Direct3D 12 through VKD3D-Proton (d3d12.dll + d3d12core.dll), presented through DXGI from
 * DXVK's dxgi.dll: device, direct queue, IDXGIFactory4::CreateSwapChainForHwnd on the queue,
 * RTV heap, per-frame clear + Present, and a fence wait per frame. */
#define COBJMACROS
#define WIDL_C_INLINE_WRAPPERS   /* C wrappers for methods that return structs (descriptor handles) */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <windows.h>
#include <initguid.h>   /* instantiate the SDK IIDs (libuuid lacks the D3D12 ones) */
#include <d3d12.h>
#include <dxgi1_4.h>

#define FRAMES 3
static int running = 1;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_DESTROY) { running = 0; PostQuitMessage(0); return 0; } return DefWindowProcW(h, m, w, l); }
#define CHECK_HR(x) do { HRESULT hr_ = (x); if (FAILED(hr_)) { printf("%s failed: %#lx\n", #x, hr_); printf("D3D12 FAIL\n"); return 1; } } while (0)

int main(int argc, char **argv) {
    setvbuf(stdout, NULL, _IONBF, 0);   /* output survives a timeout kill */
    int want = argc > 1 ? atoi(argv[1]) : 120;
    /* "d3d12clear.exe N 0 [unpaced]": sync interval 0 (vsync off); unpaced: fps must exceed the refresh rate */
    UINT interval = argc > 2 ? (UINT)atoi(argv[2]) : 1;
    int unpaced = !interval && argc > 3 && !strcmp(argv[3], "unpaced");
    WNDCLASSEXW wc = { sizeof wc, 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"D3D12Clear", NULL };
    RegisterClassExW(&wc);
    RECT rc = { 0, 0, 960, 540 }; AdjustWindowRect(&rc, WS_OVERLAPPEDWINDOW, FALSE);
    HWND hwnd = CreateWindowExW(0, L"D3D12Clear", L"Titania D3D12 (VKD3D-Proton)", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 50, 50,
                                rc.right - rc.left, rc.bottom - rc.top, NULL, NULL, wc.hInstance, NULL);

    IDXGIFactory4 *factory;
    CHECK_HR(CreateDXGIFactory2(0, &IID_IDXGIFactory4, (void **)&factory));
    IDXGIAdapter1 *adapter;
    CHECK_HR(IDXGIFactory4_EnumAdapters1(factory, 0, &adapter));
    DXGI_ADAPTER_DESC1 ad; IDXGIAdapter1_GetDesc1(adapter, &ad);

    ID3D12Device *dev;
    CHECK_HR(D3D12CreateDevice((IUnknown *)adapter, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&dev));
    D3D12_FEATURE_DATA_FEATURE_LEVELS fl = { 0 };
    D3D_FEATURE_LEVEL levels[] = { D3D_FEATURE_LEVEL_12_2, D3D_FEATURE_LEVEL_12_1, D3D_FEATURE_LEVEL_12_0, D3D_FEATURE_LEVEL_11_1, D3D_FEATURE_LEVEL_11_0 };
    fl.NumFeatureLevels = 5; fl.pFeatureLevelsRequested = levels;
    ID3D12Device_CheckFeatureSupport(dev, D3D12_FEATURE_FEATURE_LEVELS, &fl, sizeof fl);
    printf("D3D12CreateDevice ok, max feature level %#x, adapter: %ls\n", fl.MaxSupportedFeatureLevel, ad.Description);

    D3D12_COMMAND_QUEUE_DESC qd = { D3D12_COMMAND_LIST_TYPE_DIRECT, 0, D3D12_COMMAND_QUEUE_FLAG_NONE, 0 };
    ID3D12CommandQueue *queue;
    CHECK_HR(ID3D12Device_CreateCommandQueue(dev, &qd, &IID_ID3D12CommandQueue, (void **)&queue));

    DXGI_SWAP_CHAIN_DESC1 sd = { 0 };
    sd.Width = 960; sd.Height = 540; sd.Format = DXGI_FORMAT_R8G8B8A8_UNORM; sd.SampleDesc.Count = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; sd.BufferCount = FRAMES; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    IDXGISwapChain1 *sc1; IDXGISwapChain3 *sc;
    CHECK_HR(IDXGIFactory4_CreateSwapChainForHwnd(factory, (IUnknown *)queue, hwnd, &sd, NULL, NULL, &sc1));
    CHECK_HR(IDXGISwapChain1_QueryInterface(sc1, &IID_IDXGISwapChain3, (void **)&sc));
    IDXGISwapChain1_Release(sc1);
    printf("swapchain on the command queue: %u buffers\n", FRAMES);

    D3D12_DESCRIPTOR_HEAP_DESC hd = { D3D12_DESCRIPTOR_HEAP_TYPE_RTV, FRAMES, D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0 };
    ID3D12DescriptorHeap *heap;
    CHECK_HR(ID3D12Device_CreateDescriptorHeap(dev, &hd, &IID_ID3D12DescriptorHeap, (void **)&heap));
    UINT inc = ID3D12Device_GetDescriptorHandleIncrementSize(dev, D3D12_DESCRIPTOR_HEAP_TYPE_RTV);
    D3D12_CPU_DESCRIPTOR_HANDLE base = ID3D12DescriptorHeap_GetCPUDescriptorHandleForHeapStart(heap), rtv[FRAMES];
    ID3D12Resource *bufs[FRAMES]; ID3D12CommandAllocator *alloc[FRAMES]; UINT64 fence_at[FRAMES] = { 0 };
    for (UINT i = 0; i < FRAMES; i++) {
        CHECK_HR(IDXGISwapChain3_GetBuffer(sc, i, &IID_ID3D12Resource, (void **)&bufs[i]));
        rtv[i].ptr = base.ptr + i * inc;
        ID3D12Device_CreateRenderTargetView(dev, bufs[i], NULL, rtv[i]);
        CHECK_HR(ID3D12Device_CreateCommandAllocator(dev, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void **)&alloc[i]));
    }
    ID3D12GraphicsCommandList *cl;
    CHECK_HR(ID3D12Device_CreateCommandList(dev, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, alloc[0], NULL, &IID_ID3D12GraphicsCommandList, (void **)&cl));
    ID3D12GraphicsCommandList_Close(cl);
    ID3D12Fence *fence; UINT64 fval = 0;
    CHECK_HR(ID3D12Device_CreateFence(dev, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&fence));
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);

    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    int frames = 0, waits = 0;
    while (running && frames < want) {
        MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
        UINT bi = IDXGISwapChain3_GetCurrentBackBufferIndex(sc);
        /* wait until the GPU is done with this back buffer's previous frame */
        if (ID3D12Fence_GetCompletedValue(fence) < fence_at[bi]) {
            CHECK_HR(ID3D12Fence_SetEventOnCompletion(fence, fence_at[bi], ev));
            if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) { printf("fence wait timed out (frame %d)\n", frames); break; }
            waits++;
        }
        CHECK_HR(ID3D12CommandAllocator_Reset(alloc[bi]));
        CHECK_HR(ID3D12GraphicsCommandList_Reset(cl, alloc[bi], NULL));
        D3D12_RESOURCE_BARRIER b = { D3D12_RESOURCE_BARRIER_TYPE_TRANSITION, D3D12_RESOURCE_BARRIER_FLAG_NONE };
        b.Transition.pResource = bufs[bi]; b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
        ID3D12GraphicsCommandList_ResourceBarrier(cl, 1, &b);
        float t = frames / (float)want, col[4] = { 0.2f, 0.3f + 0.6f * t, 0.9f - 0.6f * t, 1.0f };
        ID3D12GraphicsCommandList_ClearRenderTargetView(cl, rtv[bi], col, 0, NULL);
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET; b.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
        ID3D12GraphicsCommandList_ResourceBarrier(cl, 1, &b);
        CHECK_HR(ID3D12GraphicsCommandList_Close(cl));
        ID3D12CommandQueue_ExecuteCommandLists(queue, 1, (ID3D12CommandList **)&cl);
        HRESULT hr = IDXGISwapChain3_Present(sc, interval, 0);
        if (FAILED(hr)) { printf("Present failed %#lx\n", hr); break; }
        CHECK_HR(ID3D12CommandQueue_Signal(queue, fence, ++fval));
        fence_at[bi] = fval;
        frames++;
    }
    /* drain the queue */
    if (ID3D12Fence_GetCompletedValue(fence) < fval) {
        ID3D12Fence_SetEventOnCompletion(fence, fval, ev);
        if (WaitForSingleObject(ev, 5000) != WAIT_OBJECT_0) printf("final fence wait timed out\n");
    }
    QueryPerformanceCounter(&t1);
    double s = (double)(t1.QuadPart - t0.QuadPart) / f.QuadPart;
    printf("presented %d frames in %.2fs (%.1f fps), %d fence waits, fence %llu/%llu\n", frames, s, frames / s, waits,
           (unsigned long long)ID3D12Fence_GetCompletedValue(fence), (unsigned long long)fval);
    /* Present(1, 0) is FIFO: unpaced thousands of fps mean frames were dropped */
    int paced = frames / s < 360.0;
    if (!paced && interval) printf("presentation is not paced: frames were not presented\n");
    int ok = frames == want && (paced || !interval) && ID3D12Fence_GetCompletedValue(fence) == fval;
    if (unpaced) {
        HDC dc = GetDC(NULL); int hz = GetDeviceCaps(dc, VREFRESH); ReleaseDC(NULL, dc);
        printf("refresh %d Hz\n", hz);
        if (frames / s < 1.5 * (hz > 1 ? hz : 60)) { printf("vsync off is paced to the refresh rate\n"); ok = 0; }
    }

    ID3D12GraphicsCommandList_Release(cl);
    for (UINT i = 0; i < FRAMES; i++) { ID3D12Resource_Release(bufs[i]); ID3D12CommandAllocator_Release(alloc[i]); }
    ID3D12DescriptorHeap_Release(heap); ID3D12Fence_Release(fence); CloseHandle(ev);
    IDXGISwapChain3_Release(sc); ID3D12CommandQueue_Release(queue); ID3D12Device_Release(dev);
    IDXGIAdapter1_Release(adapter); IDXGIFactory4_Release(factory);
    printf("%s\n", ok ? "D3D12 OK" : "D3D12 FAIL");
    fflush(stdout);
    return ok ? 0 : 1;
}
