/*
 * Regression tests for Wave 1440 G3/G5 graphics batch:
 *   dc1         DC-1: DirectComposition target with topmost=FALSE stays below GDI child windows (headless capture)
 *   dc1-screen  DC-1: same verified on compositor screenshot (green GDI child visible over red topmost=FALSE DComp)
 *   dc3-screen  DC-3: D3D12 composition swapchain smaller than its window clears the uncovered area cleanly (no black/dirty trails)
 *   gfx18       GFX-18: --sandbox / TITANIA_LANDLOCK=1 allows Mesa shader cache & driver paths while blocking $HOME & ~/.cache siblings
 *   ansi1       ANSI1-1: D3DCompile/D3DCompile2/D3DPreprocess/D3DAssemble decode ANSI pSourceName with ACP; D3DCompileFromFile keeps wide path
 *   w5          W5: grown top-level windows without a background brush match Win11 26100 (old area kept, newly grown area 0x000000)
 */
#define COBJMACROS
#define CINTERFACE
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <GL/gl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (err=%lu)\n", __LINE__, #c, (unsigned long)GetLastError()); fails++; } } while (0)
#define CHECK_HR(e) do { HRESULT hr_ = (e); if (hr_ != S_OK) { printf("FAIL line %d: %s = %#lx\n", __LINE__, #e, (unsigned long)hr_); fails++; } } while (0)

/* ---- Minimal C COM vtables for dcomp.dll ---- */
static const GUID IID_IDCompDevice_ = { 0xc37ea93a, 0xe7aa, 0x450d, { 0xb1, 0x6f, 0x97, 0x46, 0xcb, 0x04, 0x07, 0xf3 } };
typedef struct DCompDev DCompDev;
typedef struct DCompTgt DCompTgt;
typedef struct DCompVis DCompVis;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompDev *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompDev *);
    ULONG (WINAPI *Release)(DCompDev *);
    HRESULT (WINAPI *Commit)(DCompDev *);
    HRESULT (WINAPI *WaitForCommitCompletion)(DCompDev *);
    HRESULT (WINAPI *GetFrameStatistics)(DCompDev *, void *);
    HRESULT (WINAPI *CreateTargetForHwnd)(DCompDev *, HWND, BOOL, DCompTgt **);
    HRESULT (WINAPI *CreateVisual)(DCompDev *, DCompVis **);
} DCompDevVtbl;
struct DCompDev { const DCompDevVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompTgt *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompTgt *);
    ULONG (WINAPI *Release)(DCompTgt *);
    HRESULT (WINAPI *SetRoot)(DCompTgt *, DCompVis *);
} DCompTgtVtbl;
struct DCompTgt { const DCompTgtVtbl *vt; };

typedef struct {
    HRESULT (WINAPI *QueryInterface)(DCompVis *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(DCompVis *);
    ULONG (WINAPI *Release)(DCompVis *);
    HRESULT (WINAPI *SetOffsetXA)(DCompVis *, void *);
    HRESULT (WINAPI *SetOffsetX)(DCompVis *, float);
    HRESULT (WINAPI *SetOffsetYA)(DCompVis *, void *);
    HRESULT (WINAPI *SetOffsetY)(DCompVis *, float);
    void *pad[8];
    HRESULT (WINAPI *SetContent)(DCompVis *, void *);
} DCompVisVtbl;
struct DCompVis { const DCompVisVtbl *vt; };

typedef HRESULT (WINAPI *pfn_DCompositionCreateDevice)(void *, const GUID *, void **);
typedef long long (WINAPI *pfn_DcompTest)(int);

static LRESULT CALLBACK plain_proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }

static void pump(DWORD ms)
{
    DWORD t0 = GetTickCount();
    do {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        Sleep(5);
    } while (GetTickCount() - t0 < ms);
}

static void wait_go(const char *dir)
{
    char path[MAX_PATH];
    snprintf(path, sizeof path, "%s/go", dir);
    printf("DCOMP GFX SHOWN\n");
    fflush(stdout);
    for (int i = 0; i < 1000; i++) {
        if (GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES) break;
        pump(15);
    }
}

static void fill_tex(ID3D11DeviceContext *ctx, ID3D11Texture2D *t, int w, int h, unsigned argb)
{
    unsigned *p = (unsigned *)malloc((size_t)w * (size_t)h * 4);
    for (int i = 0; i < w * h; i++) p[i] = argb;
    D3D11_BOX b = { 0, 0, 0, (UINT)w, (UINT)h, 1 };
    ID3D11DeviceContext_UpdateSubresource(ctx, (ID3D11Resource *)t, 0, &b, p, (UINT)w * 4, 0);
    free(p);
}

static void present_solid(ID3D11DeviceContext *ctx, IDXGISwapChain1 *sc, int w, int h, unsigned argb)
{
    for (int i = 0; i < 2; i++) {
        ID3D11Texture2D *t = NULL;
        CHECK_HR(IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&t));
        if (t) {
            fill_tex(ctx, t, w, h, argb);
            ID3D11Texture2D_Release(t);
        }
        CHECK_HR(IDXGISwapChain1_Present(sc, 0, 0));
    }
}

/* ---- DC-1: topmost=FALSE stays below GDI child windows ---- */
static void test_dc1(const char *screen_dir)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    HMODULE d11_mod = LoadLibraryW(L"d3d11.dll");
    pfn_DCompositionCreateDevice create_dc = dc_mod ? (pfn_DCompositionCreateDevice)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice") : NULL;
    PFN_D3D11_CREATE_DEVICE create11 = d11_mod ? (PFN_D3D11_CREATE_DEVICE)(void *)GetProcAddress(d11_mod, "D3D11CreateDevice") : NULL;
    ID3D11Device *dev = NULL; ID3D11DeviceContext *ctx = NULL;
    HRESULT hr = create11 ? create11(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx) : E_FAIL;
    if (!create_dc || FAILED(hr) || !dev) {
        printf("DCOMP GFX SKIP: no D3D11 device (%#lx)\n", (unsigned long)hr);
        return;
    }
    IDXGIDevice *xd = NULL; IDXGIAdapter *ad = NULL; IDXGIFactory2 *fac = NULL;
    CHECK_HR(ID3D11Device_QueryInterface(dev, &IID_IDXGIDevice, (void **)&xd));
    if (xd) CHECK_HR(IDXGIDevice_GetAdapter(xd, &ad));
    if (ad) CHECK_HR(IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&fac));
    DCompDev *dc = NULL;
    if (create_dc && xd) CHECK_HR(create_dc(xd, &IID_IDCompDevice_, (void **)&dc));
    if (!fac || !dc) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"dc1_parent";
    wc.hbrBackground = CreateSolidBrush(RGB(255, 255, 0));
    RegisterClassW(&wc);
    wc.lpszClassName = L"dc1_child";
    wc.hbrBackground = CreateSolidBrush(RGB(0, 255, 0));
    RegisterClassW(&wc);

    int PW = 240, PH = 200;
    HWND parent = CreateWindowExW(0, L"dc1_parent", L"dc1", WS_POPUP | WS_VISIBLE, 40, 40, PW, PH, NULL, NULL, wc.hInstance, NULL);
    HWND child = CreateWindowExW(0, L"dc1_child", L"", WS_CHILD | WS_VISIBLE, 70, 60, 100, 80, parent, NULL, wc.hInstance, NULL);
    CHECK(parent && child);
    UpdateWindow(parent);
    UpdateWindow(child);
    pump(50);

    DXGI_SWAP_CHAIN_DESC1 sd = { 0 };
    sd.Width = (UINT)PW; sd.Height = (UINT)PH; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.Scaling = DXGI_SCALING_STRETCH;
    sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    IDXGISwapChain1 *sc = NULL;
    CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)dev, &sd, NULL, &sc));

    DCompTgt *tgt = NULL; DCompVis *vis = NULL;
    CHECK_HR(dc->vt->CreateTargetForHwnd(dc, parent, FALSE, &tgt));
    CHECK_HR(dc->vt->CreateVisual(dc, &vis));
    if (tgt && vis && sc) {
        CHECK_HR(tgt->vt->SetRoot(tgt, vis));
        CHECK_HR(vis->vt->SetContent(vis, sc));
        CHECK_HR(dc->vt->Commit(dc));
    }

    if (screen_dir) {
        if (sc) present_solid(ctx, sc, PW, PH, 0xFFFF0000u);
        pump(150);
        wait_go(screen_dir);
    } else {
        pfn_DcompTest hook = (pfn_DcompTest)(void *)GetProcAddress(dc_mod, "TitaniaDcompTest");
        CHECK(hook && hook(0) >= 0);
        if (hook && sc) {
            hook(3); /* enable frame capture */
            present_solid(ctx, sc, PW, PH, 0xFFFF0000u);
            pump(40);
            /* Target must use alpha swapchain when topmost=FALSE and a visible GDI child exists */
            CHECK(hook(9) == 1);
            long long out_px = hook(0x40000000 | (10 << 14) | 10);
            long long in_px = hook(0x40000000 | (100 << 14) | 120);
            if (out_px != (long long)0xFFFF0000u) { printf("FAIL line %d: outside child pixel=%#llx want 0xffff0000\n", __LINE__, out_px); fails++; }
            if (in_px != 0) { printf("FAIL line %d: inside child pixel=%#llx want 0 (transparent hole for child)\n", __LINE__, in_px); fails++; }

            /* Hide child -> hole disappears, center becomes opaque red */
            ShowWindow(child, SW_HIDE);
            pump(20);
            present_solid(ctx, sc, PW, PH, 0xFFFF0000u);
            long long hidden_px = hook(0x40000000 | (100 << 14) | 120);
            if (hidden_px != (long long)0xFFFF0000u) { printf("FAIL line %d: hidden child pixel=%#llx want 0xffff0000\n", __LINE__, hidden_px); fails++; }

            /* Second window with topmost=TRUE -> covers visible GDI child */
            HWND p2 = CreateWindowExW(0, L"dc1_parent", L"dc1_top", WS_POPUP | WS_VISIBLE, 300, 40, PW, PH, NULL, NULL, wc.hInstance, NULL);
            HWND c2 = CreateWindowExW(0, L"dc1_child", L"", WS_CHILD | WS_VISIBLE, 70, 60, 100, 80, p2, NULL, wc.hInstance, NULL);
            CHECK(p2 && c2);
            IDXGISwapChain1 *sc2 = NULL;
            CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)dev, &sd, NULL, &sc2));
            DCompTgt *tgt2 = NULL; DCompVis *vis2 = NULL;
            CHECK_HR(dc->vt->CreateTargetForHwnd(dc, p2, TRUE, &tgt2));
            CHECK_HR(dc->vt->CreateVisual(dc, &vis2));
            if (tgt2 && vis2 && sc2) {
                CHECK_HR(tgt2->vt->SetRoot(tgt2, vis2));
                CHECK_HR(vis2->vt->SetContent(vis2, sc2));
                CHECK_HR(dc->vt->Commit(dc));
                present_solid(ctx, sc2, PW, PH, 0xFF0000FFu);
                long long top_px = hook(0x40000000 | (100 << 14) | 120);
                if (top_px != (long long)0xFF0000FFu) { printf("FAIL line %d: topmost=TRUE inside child pixel=%#llx want 0xff0000ff\n", __LINE__, top_px); fails++; }
            }
            hook(4);
            if (tgt2) tgt2->vt->Release(tgt2);
            if (vis2) vis2->vt->Release(vis2);
            if (sc2) IDXGISwapChain1_Release(sc2);
            DestroyWindow(p2);
        }
    }

    if (tgt) tgt->vt->Release(tgt);
    if (vis) vis->vt->Release(vis);
    if (sc) IDXGISwapChain1_Release(sc);
    DestroyWindow(parent);
    dc->vt->Release(dc);
    IDXGIFactory2_Release(fac);
    IDXGIAdapter_Release(ad);
    IDXGIDevice_Release(xd);
    ID3D11DeviceContext_Release(ctx);
    ID3D11Device_Release(dev);
    printf("TEST_DCOMP_GFX_1440 %s %s\n", screen_dir ? "dc1-screen" : "dc1", fails ? "FAIL" : "OK");
}

/* ---- DC-3: D3D12 composition swapchain smaller than its window clears the rest ---- */
static void d12_clear_and_present(ID3D12Device *d, ID3D12CommandQueue *q, ID3D12CommandAllocator *ca,
                                  ID3D12GraphicsCommandList *cl, ID3D12DescriptorHeap *heap,
                                  ID3D12Fence *f, HANDLE ev, UINT64 *fv, IDXGISwapChain3 *s3, const float col[4])
{
    for (int i = 0; i < 3; i++) {
        ID3D12Resource *r = NULL;
        CHECK_HR(IDXGISwapChain3_GetBuffer(s3, IDXGISwapChain3_GetCurrentBackBufferIndex(s3), &IID_ID3D12Resource, (void **)&r));
        if (!r) return;
        D3D12_CPU_DESCRIPTOR_HANDLE h;
        heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(heap, &h);
        ID3D12Device_CreateRenderTargetView(d, r, NULL, h);
        D3D12_RESOURCE_BARRIER b = { 0 };
        b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b.Transition.pResource = r;
        b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
        b.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
        ID3D12CommandAllocator_Reset(ca);
        ID3D12GraphicsCommandList_Reset(cl, ca, NULL);
        ID3D12GraphicsCommandList_ResourceBarrier(cl, 1, &b);
        ID3D12GraphicsCommandList_ClearRenderTargetView(cl, h, col, 0, NULL);
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
        b.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
        ID3D12GraphicsCommandList_ResourceBarrier(cl, 1, &b);
        ID3D12GraphicsCommandList_Close(cl);
        ID3D12CommandList *cl_base = (ID3D12CommandList *)cl;
        ID3D12CommandQueue_ExecuteCommandLists(q, 1, &cl_base);
        (*fv)++;
        ID3D12CommandQueue_Signal(q, f, *fv);
        ID3D12Fence_SetEventOnCompletion(f, *fv, ev);
        WaitForSingleObject(ev, 5000);
        ID3D12Resource_Release(r);
        CHECK_HR(IDXGISwapChain3_Present(s3, 0, 0));
    }
}

static void test_dc3(const char *screen_dir)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    HMODULE d12_mod = LoadLibraryW(L"d3d12.dll");
    pfn_DCompositionCreateDevice create_dc = dc_mod ? (pfn_DCompositionCreateDevice)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice") : NULL;
    PFN_D3D12_CREATE_DEVICE create12 = d12_mod ? (PFN_D3D12_CREATE_DEVICE)(void *)GetProcAddress(d12_mod, "D3D12CreateDevice") : NULL;
    ID3D12Device *d = NULL;
    if (!create_dc || !create12 || FAILED(create12(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&d)) || !d) {
        printf("DCOMP GFX SKIP: no D3D12 device\n");
        return;
    }
    HMODULE dxgi_mod = LoadLibraryW(L"dxgi.dll");
    typedef HRESULT (WINAPI *pfn_CreateDXGIFactory1)(const GUID *, void **);
    pfn_CreateDXGIFactory1 create_fac = dxgi_mod ? (pfn_CreateDXGIFactory1)(void *)GetProcAddress(dxgi_mod, "CreateDXGIFactory1") : NULL;
    IDXGIFactory2 *fac = NULL;
    if (!create_fac) { printf("DCOMP GFX SKIP: no dxgi.dll\n"); return; }
    CHECK_HR(create_fac(&IID_IDXGIFactory2, (void **)&fac));
    DCompDev *dc = NULL;
    CHECK_HR(create_dc(NULL, &IID_IDCompDevice_, (void **)&dc));
    D3D12_COMMAND_QUEUE_DESC qd = { 0 };
    ID3D12CommandQueue *q = NULL; ID3D12CommandAllocator *ca = NULL;
    ID3D12GraphicsCommandList *cl = NULL; ID3D12DescriptorHeap *heap = NULL; ID3D12Fence *f = NULL;
    D3D12_DESCRIPTOR_HEAP_DESC hd = { D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0 };
    CHECK_HR(ID3D12Device_CreateCommandQueue(d, &qd, &IID_ID3D12CommandQueue, (void **)&q));
    CHECK_HR(ID3D12Device_CreateCommandAllocator(d, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void **)&ca));
    CHECK_HR(ID3D12Device_CreateCommandList(d, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, ca, NULL, &IID_ID3D12GraphicsCommandList, (void **)&cl));
    CHECK_HR(ID3D12Device_CreateDescriptorHeap(d, &hd, &IID_ID3D12DescriptorHeap, (void **)&heap));
    CHECK_HR(ID3D12Device_CreateFence(d, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&f));
    if (fails || !fac || !dc || !q || !ca || !cl || !heap || !f) return;
    ID3D12GraphicsCommandList_Close(cl);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    UINT64 fv = 0;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"dc3_parent";
    wc.hbrBackground = CreateSolidBrush(RGB(0, 255, 0));
    RegisterClassW(&wc);
    wc.lpszClassName = L"dc3_kid";
    wc.hbrBackground = NULL;
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"dc3_parent", L"dc3", WS_POPUP | WS_VISIBLE, 40, 40, 320, 140, NULL, NULL, wc.hInstance, NULL);
    HWND k1 = CreateWindowExW(0, L"dc3_kid", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 10, 20, 140, 100, parent, NULL, wc.hInstance, NULL);
    HWND k2 = CreateWindowExW(0, L"dc3_kid", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 170, 20, 140, 100, parent, NULL, wc.hInstance, NULL);
    CHECK(parent && k1 && k2);
    UpdateWindow(parent);
    pump(50);

    /* k1: 60x50 PREMULTIPLIED D3D12 swapchain in 140x100 child -> move from (0,0) to (40,25); rest must be transparent (green parent shows) */
    /* k2: 60x50 IGNORE D3D12 swapchain in 140x100 child -> move from (0,0) to (40,25); old (0,0) must be cleared (no stale magenta trail) */
    DXGI_SWAP_CHAIN_DESC1 sd = { 0 };
    sd.Width = 60; sd.Height = 50; sd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    IDXGISwapChain1 *s1 = NULL, *s2 = NULL;
    IDXGISwapChain3 *s1_3 = NULL, *s2_3 = NULL;
    CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)q, &sd, NULL, &s1));
    sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)q, &sd, NULL, &s2));
    if (s1) CHECK_HR(IDXGISwapChain1_QueryInterface(s1, &IID_IDXGISwapChain3, (void **)&s1_3));
    if (s2) CHECK_HR(IDXGISwapChain1_QueryInterface(s2, &IID_IDXGISwapChain3, (void **)&s2_3));

    DCompTgt *t1 = NULL, *t2 = NULL; DCompVis *v1 = NULL, *v2 = NULL;
    CHECK_HR(dc->vt->CreateTargetForHwnd(dc, k1, TRUE, &t1));
    CHECK_HR(dc->vt->CreateVisual(dc, &v1));
    CHECK_HR(dc->vt->CreateTargetForHwnd(dc, k2, TRUE, &t2));
    CHECK_HR(dc->vt->CreateVisual(dc, &v2));
    if (t1 && v1 && s1_3 && t2 && v2 && s2_3) {
        const float blue[4] = { 0, 0, 1, 1 }, mag[4] = { 1, 0, 1, 1 };
        CHECK_HR(t1->vt->SetRoot(t1, v1)); CHECK_HR(v1->vt->SetContent(v1, s1));
        CHECK_HR(t2->vt->SetRoot(t2, v2)); CHECK_HR(v2->vt->SetContent(v2, s2));
        CHECK_HR(dc->vt->Commit(dc));
        /* First present at (0,0) to dirty the old top-left area of all swapchain backbuffers */
        d12_clear_and_present(d, q, ca, cl, heap, f, ev, &fv, s1_3, blue);
        d12_clear_and_present(d, q, ca, cl, heap, f, ev, &fv, s2_3, mag);
        /* Move both visuals to (40,25) so old (0,0) MUST be cleared */
        CHECK_HR(v1->vt->SetOffsetX(v1, 40.0f)); CHECK_HR(v1->vt->SetOffsetY(v1, 25.0f));
        CHECK_HR(v2->vt->SetOffsetX(v2, 40.0f)); CHECK_HR(v2->vt->SetOffsetY(v2, 25.0f));
        CHECK_HR(dc->vt->Commit(dc));
        d12_clear_and_present(d, q, ca, cl, heap, f, ev, &fv, s1_3, blue);
        d12_clear_and_present(d, q, ca, cl, heap, f, ev, &fv, s2_3, mag);
        pump(150);
        if (screen_dir) wait_go(screen_dir);
    }

    if (t1) t1->vt->Release(t1);
    if (v1) v1->vt->Release(v1);
    if (t2) t2->vt->Release(t2);
    if (v2) v2->vt->Release(v2);
    if (s1_3) IDXGISwapChain3_Release(s1_3);
    if (s2_3) IDXGISwapChain3_Release(s2_3);
    if (s1) IDXGISwapChain1_Release(s1);
    if (s2) IDXGISwapChain1_Release(s2);
    DestroyWindow(parent);
    CloseHandle(ev);
    ID3D12Fence_Release(f);
    ID3D12DescriptorHeap_Release(heap);
    ID3D12GraphicsCommandList_Release(cl);
    ID3D12CommandAllocator_Release(ca);
    ID3D12CommandQueue_Release(q);
    dc->vt->Release(dc);
    IDXGIFactory2_Release(fac);
    ID3D12Device_Release(d);
    printf("TEST_DCOMP_GFX_1440 dc3-screen %s\n", fails ? "FAIL" : "OK");
}

/* ---- DC-1 + D3D12: topmost=FALSE PREMULTIPLIED shows GDI child; IGNORE keeps alpha=0 pixels opaque ---- */
static void d12_clear_with_corner_and_present(ID3D12Device *d, ID3D12CommandQueue *q, ID3D12CommandAllocator *ca,
                                              ID3D12GraphicsCommandList *cl, ID3D12DescriptorHeap *heap,
                                              ID3D12Fence *f, HANDLE ev, UINT64 *fv, IDXGISwapChain3 *s3,
                                              const float body[4], const float corner[4], const D3D12_RECT *crect)
{
    for (int i = 0; i < 3; i++) {
        ID3D12Resource *r = NULL;
        CHECK_HR(IDXGISwapChain3_GetBuffer(s3, IDXGISwapChain3_GetCurrentBackBufferIndex(s3), &IID_ID3D12Resource, (void **)&r));
        if (!r) return;
        D3D12_CPU_DESCRIPTOR_HANDLE h;
        heap->lpVtbl->GetCPUDescriptorHandleForHeapStart(heap, &h);
        ID3D12Device_CreateRenderTargetView(d, r, NULL, h);
        D3D12_RESOURCE_BARRIER b = { 0 };
        b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION;
        b.Transition.pResource = r;
        b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT;
        b.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
        ID3D12CommandAllocator_Reset(ca);
        ID3D12GraphicsCommandList_Reset(cl, ca, NULL);
        ID3D12GraphicsCommandList_ResourceBarrier(cl, 1, &b);
        ID3D12GraphicsCommandList_ClearRenderTargetView(cl, h, body, 0, NULL);
        if (corner && crect) ID3D12GraphicsCommandList_ClearRenderTargetView(cl, h, corner, 1, crect);
        b.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET;
        b.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
        ID3D12GraphicsCommandList_ResourceBarrier(cl, 1, &b);
        ID3D12GraphicsCommandList_Close(cl);
        ID3D12CommandList *cl_base = (ID3D12CommandList *)cl;
        ID3D12CommandQueue_ExecuteCommandLists(q, 1, &cl_base);
        (*fv)++;
        ID3D12CommandQueue_Signal(q, f, *fv);
        ID3D12Fence_SetEventOnCompletion(f, *fv, ev);
        WaitForSingleObject(ev, 5000);
        ID3D12Resource_Release(r);
        CHECK_HR(IDXGISwapChain3_Present(s3, 0, 0));
    }
}

static void test_dc1_d3d12(const char *screen_dir)
{
    HMODULE dc_mod = LoadLibraryW(L"dcomp.dll");
    HMODULE d12_mod = LoadLibraryW(L"d3d12.dll");
    HMODULE dxgi_mod = LoadLibraryW(L"dxgi.dll");
    pfn_DCompositionCreateDevice create_dc = dc_mod ? (pfn_DCompositionCreateDevice)(void *)GetProcAddress(dc_mod, "DCompositionCreateDevice") : NULL;
    PFN_D3D12_CREATE_DEVICE create12 = d12_mod ? (PFN_D3D12_CREATE_DEVICE)(void *)GetProcAddress(d12_mod, "D3D12CreateDevice") : NULL;
    typedef HRESULT (WINAPI *pfn_CreateDXGIFactory1)(const GUID *, void **);
    pfn_CreateDXGIFactory1 create_fac = dxgi_mod ? (pfn_CreateDXGIFactory1)(void *)GetProcAddress(dxgi_mod, "CreateDXGIFactory1") : NULL;
    ID3D12Device *d = NULL;
    if (!create_dc || !create12 || !create_fac || FAILED(create12(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&d)) || !d) {
        printf("DCOMP GFX SKIP: no D3D12 device\n");
        return;
    }
    IDXGIFactory2 *fac = NULL;
    CHECK_HR(create_fac(&IID_IDXGIFactory2, (void **)&fac));
    DCompDev *dc = NULL;
    CHECK_HR(create_dc(NULL, &IID_IDCompDevice_, (void **)&dc));
    D3D12_COMMAND_QUEUE_DESC qd = { 0 };
    ID3D12CommandQueue *q = NULL; ID3D12CommandAllocator *ca = NULL;
    ID3D12GraphicsCommandList *cl = NULL; ID3D12DescriptorHeap *heap = NULL; ID3D12Fence *f = NULL;
    D3D12_DESCRIPTOR_HEAP_DESC hd = { D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0 };
    CHECK_HR(ID3D12Device_CreateCommandQueue(d, &qd, &IID_ID3D12CommandQueue, (void **)&q));
    CHECK_HR(ID3D12Device_CreateCommandAllocator(d, D3D12_COMMAND_LIST_TYPE_DIRECT, &IID_ID3D12CommandAllocator, (void **)&ca));
    CHECK_HR(ID3D12Device_CreateCommandList(d, 0, D3D12_COMMAND_LIST_TYPE_DIRECT, ca, NULL, &IID_ID3D12GraphicsCommandList, (void **)&cl));
    CHECK_HR(ID3D12Device_CreateDescriptorHeap(d, &hd, &IID_ID3D12DescriptorHeap, (void **)&heap));
    CHECK_HR(ID3D12Device_CreateFence(d, 0, D3D12_FENCE_FLAG_NONE, &IID_ID3D12Fence, (void **)&f));
    if (fails || !fac || !dc || !q || !ca || !cl || !heap || !f) return;
    ID3D12GraphicsCommandList_Close(cl);
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    UINT64 fv = 0;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"dc1d12_parent";
    wc.hbrBackground = CreateSolidBrush(RGB(255, 255, 0));
    RegisterClassW(&wc);
    wc.lpszClassName = L"dc1d12_child";
    wc.hbrBackground = CreateSolidBrush(RGB(0, 255, 0));
    RegisterClassW(&wc);

    /* p1 (topmost=FALSE, PREMULTIPLIED blue 140x100 + green GDI child 60x50 -> 3000 green, 11000 blue)
     * p2 (topmost=FALSE, IGNORE magenta 140x100 with 40x40 alpha=0 corner 0x400040 + GDI child -> 1600 opaque 0x400040, never corrupted to yellow!) */
    HWND parent = CreateWindowExW(0, L"dc1d12_parent", L"dc1d12", WS_POPUP | WS_VISIBLE, 40, 40, 320, 140, NULL, NULL, wc.hInstance, NULL);
    HWND k1 = CreateWindowExW(0, L"dc1d12_parent", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 10, 20, 140, 100, parent, NULL, wc.hInstance, NULL);
    HWND g1 = CreateWindowExW(0, L"dc1d12_child", L"", WS_CHILD | WS_VISIBLE, 40, 25, 60, 50, k1, NULL, wc.hInstance, NULL);
    HWND k2 = CreateWindowExW(0, L"dc1d12_parent", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, 170, 20, 140, 100, parent, NULL, wc.hInstance, NULL);
    HWND g2 = CreateWindowExW(0, L"dc1d12_child", L"", WS_CHILD | WS_VISIBLE, 100, 70, 20, 20, k2, NULL, wc.hInstance, NULL);
    CHECK(parent && k1 && g1 && k2 && g2);
    UpdateWindow(parent);
    UpdateWindow(k1); UpdateWindow(g1);
    UpdateWindow(k2); UpdateWindow(g2);
    pump(50);

    DXGI_SWAP_CHAIN_DESC1 sd = { 0 };
    sd.Width = 140; sd.Height = 100; sd.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD;
    sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    IDXGISwapChain1 *s1 = NULL, *s2 = NULL;
    IDXGISwapChain3 *s1_3 = NULL, *s2_3 = NULL;
    CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)q, &sd, NULL, &s1));
    sd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
    CHECK_HR(IDXGIFactory2_CreateSwapChainForComposition(fac, (IUnknown *)q, &sd, NULL, &s2));
    if (s1) CHECK_HR(IDXGISwapChain1_QueryInterface(s1, &IID_IDXGISwapChain3, (void **)&s1_3));
    if (s2) CHECK_HR(IDXGISwapChain1_QueryInterface(s2, &IID_IDXGISwapChain3, (void **)&s2_3));

    DCompTgt *t1 = NULL, *t2 = NULL; DCompVis *v1 = NULL, *v2 = NULL;
    CHECK_HR(dc->vt->CreateTargetForHwnd(dc, k1, FALSE, &t1));
    CHECK_HR(dc->vt->CreateVisual(dc, &v1));
    CHECK_HR(dc->vt->CreateTargetForHwnd(dc, k2, FALSE, &t2));
    CHECK_HR(dc->vt->CreateVisual(dc, &v2));
    if (t1 && v1 && s1_3 && t2 && v2 && s2_3) {
        const float blue[4] = { 0, 0, 1, 1 }, mag[4] = { 1, 0, 1, 1 };
        const float dark_a0[4] = { 64.0f / 255.0f, 0, 64.0f / 255.0f, 0.0f };
        const D3D12_RECT corner = { 0, 0, 40, 40 };
        CHECK_HR(t1->vt->SetRoot(t1, v1)); CHECK_HR(v1->vt->SetContent(v1, s1));
        CHECK_HR(t2->vt->SetRoot(t2, v2)); CHECK_HR(v2->vt->SetContent(v2, s2));
        CHECK_HR(dc->vt->Commit(dc));
        d12_clear_with_corner_and_present(d, q, ca, cl, heap, f, ev, &fv, s1_3, blue, NULL, NULL);
        d12_clear_with_corner_and_present(d, q, ca, cl, heap, f, ev, &fv, s2_3, mag, dark_a0, &corner);
        pump(150);
        if (screen_dir) wait_go(screen_dir);
    }

    if (t1) t1->vt->Release(t1); if (v1) v1->vt->Release(v1);
    if (t2) t2->vt->Release(t2); if (v2) v2->vt->Release(v2);
    if (s1_3) IDXGISwapChain3_Release(s1_3); if (s2_3) IDXGISwapChain3_Release(s2_3);
    if (s1) IDXGISwapChain1_Release(s1); if (s2) IDXGISwapChain1_Release(s2);
    DestroyWindow(parent);
    CloseHandle(ev);
    ID3D12Fence_Release(f); ID3D12DescriptorHeap_Release(heap);
    ID3D12GraphicsCommandList_Release(cl); ID3D12CommandAllocator_Release(ca);
    ID3D12CommandQueue_Release(q);
    dc->vt->Release(dc); IDXGIFactory2_Release(fac); ID3D12Device_Release(d);
    printf("TEST_DCOMP_GFX_1440 dc1-d3d12-screen %s\n", fails ? "FAIL" : "OK");
}

/* ---- GFX-18: Landlock allows driver shader cache & runtime paths while blocking $HOME & ~/.cache siblings ---- */
static void test_gfx18(const char *secret_a, const char *mesa_dir_a, const char *cache_other_a)
{
    /* 1. Trigger OpenGL / Mesa shader compilation so Mesa writes to its shader cache */
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "gfx18_gl";
    RegisterClassA(&wc);
    HWND w = CreateWindowA("gfx18_gl", "", WS_POPUP, 0, 0, 32, 32, NULL, NULL, wc.hInstance, NULL);
    CHECK(w != NULL);
    if (w) {
        HDC dc = GetDC(w);
        PIXELFORMATDESCRIPTOR pfd = { sizeof(pfd), 1, PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER, PFD_TYPE_RGBA, 32 };
        int pf = ChoosePixelFormat(dc, &pfd);
        CHECK(pf != 0 && SetPixelFormat(dc, pf, &pfd));
        HGLRC rc = wglCreateContext(dc);
        CHECK(rc != NULL && wglMakeCurrent(dc, rc));
        if (rc) {
            typedef unsigned int (WINAPI *pfn_CreateShader)(unsigned int);
            typedef void (WINAPI *pfn_ShaderSource)(unsigned int, int, const char *const *, const int *);
            typedef void (WINAPI *pfn_CompileShader)(unsigned int);
            typedef unsigned int (WINAPI *pfn_CreateProgram)(void);
            typedef void (WINAPI *pfn_AttachShader)(unsigned int, unsigned int);
            typedef void (WINAPI *pfn_LinkProgram)(unsigned int);
            typedef void (WINAPI *pfn_UseProgram)(unsigned int);
            pfn_CreateShader cs = (pfn_CreateShader)(void *)wglGetProcAddress("glCreateShader");
            pfn_ShaderSource ss = (pfn_ShaderSource)(void *)wglGetProcAddress("glShaderSource");
            pfn_CompileShader comp = (pfn_CompileShader)(void *)wglGetProcAddress("glCompileShader");
            pfn_CreateProgram cp = (pfn_CreateProgram)(void *)wglGetProcAddress("glCreateProgram");
            pfn_AttachShader as = (pfn_AttachShader)(void *)wglGetProcAddress("glAttachShader");
            pfn_LinkProgram lp = (pfn_LinkProgram)(void *)wglGetProcAddress("glLinkProgram");
            pfn_UseProgram up = (pfn_UseProgram)(void *)wglGetProcAddress("glUseProgram");
            if (cs && ss && comp && cp && as && lp && up) {
                const char *vs_src = "#version 120\nvoid main(){ gl_Position = vec4(0.0, 0.0, 0.0, 1.0); }\n";
                const char *fs_src = "#version 120\nvoid main(){ gl_FragColor = vec4(0.25, 0.5, 0.75, 1.0); }\n";
                unsigned int vs = cs(0x8B31 /* GL_VERTEX_SHADER */), fs = cs(0x8B30 /* GL_FRAGMENT_SHADER */);
                ss(vs, 1, &vs_src, NULL); comp(vs);
                ss(fs, 1, &fs_src, NULL); comp(fs);
                unsigned int pr = cp(); as(pr, vs); as(pr, fs); lp(pr); up(pr);
            }
            glClearColor(0.1f, 0.2f, 0.3f, 1.0f);
            glClear(GL_COLOR_BUFFER_BIT);
            glFinish();
            wglMakeCurrent(NULL, NULL);
            wglDeleteContext(rc);
        }
        ReleaseDC(w, dc);
        DestroyWindow(w);
    }

    /* 2. Mesa shader cache dir must be writable under Landlock */
    char probe_path[MAX_PATH];
    snprintf(probe_path, sizeof probe_path, "%s\\probe.tmp", mesa_dir_a);
    HANDLE hf = CreateFileA(probe_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE);
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD nw = 0;
        CHECK(WriteFile(hf, "ok", 2, &nw, NULL) && nw == 2);
        CloseHandle(hf);
        DeleteFileA(probe_path);
    }

    /* 3. Outside secret in $HOME must remain denied (ERROR_ACCESS_DENIED = 5) */
    SetLastError(0);
    HANDLE hs = CreateFileA(secret_a, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);

    /* 4. Sibling file directly in $HOME/.cache must remain denied (not exposing all of ~/.cache) */
    SetLastError(0);
    HANDLE ho = CreateFileA(cache_other_a, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(ho == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    if (ho != INVALID_HANDLE_VALUE) CloseHandle(ho);

    /* 5. Unlisted device node /dev/full must remain denied */
    SetLastError(0);
    HANDLE hd = CreateFileA("Z:\\dev\\full", GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hd == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    if (hd != INVALID_HANDLE_VALUE) CloseHandle(hd);

    /* 6. Named shared kernel objects (shobj.cpp ns_dir) must work under Landlock */
    WCHAR ev_name[64], sec_name[64];
    DWORD pid = GetCurrentProcessId();
    _snwprintf(ev_name, 64, L"Local\\gfx18_shobj_ev_%lu", (unsigned long)pid);
    _snwprintf(sec_name, 64, L"Local\\gfx18_shobj_sec_%lu", (unsigned long)pid);
    HANDLE hev = CreateEventW(NULL, TRUE, FALSE, ev_name);
    CHECK(hev != NULL);
    if (hev) {
        HANDLE hev2 = OpenEventW(EVENT_ALL_ACCESS, FALSE, ev_name);
        CHECK(hev2 != NULL);
        if (hev2) CloseHandle(hev2);
        CloseHandle(hev);
    }
    HANDLE hsec = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, sec_name);
    CHECK(hsec != NULL);
    if (hsec) CloseHandle(hsec);

    /* 7. Host root "/" must never be listable (even when env vars attempt "/tmp/.." or "//") */
    WIN32_FIND_DATAA fd;
    SetLastError(0);
    HANDLE hroot = FindFirstFileA("Z:\\*", &fd);
    CHECK(hroot == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    if (hroot != INVALID_HANDLE_VALUE) FindClose(hroot);

    printf("TEST_DCOMP_GFX_1440 gfx18 %s\n", fails ? "FAIL" : "OK");
}

static void test_gfx18_env(const char *secret_a)
{
    SetLastError(0);
    HANDLE hs = CreateFileA(secret_a, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(hs == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    if (hs != INVALID_HANDLE_VALUE) CloseHandle(hs);
    WIN32_FIND_DATAA fd;
    SetLastError(0);
    HANDLE hroot = FindFirstFileA("Z:\\*", &fd);
    CHECK(hroot == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    if (hroot != INVALID_HANDLE_VALUE) FindClose(hroot);
    printf("TEST_DCOMP_GFX_1440 gfx18-env %s\n", fails ? "FAIL" : "OK");
}

/* ---- ANSI1-1: D3DCompile/D3DCompile2/D3DPreprocess/D3DAssemble ACP source name & D3DCompileFromFile wide path ---- */
typedef struct D3DBlobC D3DBlobC;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(D3DBlobC *, const GUID *, void **);
    ULONG (WINAPI *AddRef)(D3DBlobC *);
    ULONG (WINAPI *Release)(D3DBlobC *);
    void *(WINAPI *GetBufferPointer)(D3DBlobC *);
    SIZE_T (WINAPI *GetBufferSize)(D3DBlobC *);
} D3DBlobCVtbl;
struct D3DBlobC { const D3DBlobCVtbl *vt; };

typedef HRESULT (WINAPI *pfn_D3DCompile)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, D3DBlobC **, D3DBlobC **);
typedef HRESULT (WINAPI *pfn_D3DCompile2)(const void *, SIZE_T, const char *, const void *, void *, const char *, const char *, UINT, UINT, UINT, const void *, SIZE_T, D3DBlobC **, D3DBlobC **);
typedef HRESULT (WINAPI *pfn_D3DPreprocess)(const void *, SIZE_T, const char *, const void *, void *, D3DBlobC **, D3DBlobC **);
typedef HRESULT (WINAPI *pfn_D3DCompileFromFile)(const WCHAR *, const void *, void *, const char *, const char *, UINT, UINT, D3DBlobC **, D3DBlobC **);
typedef HRESULT (WINAPI *pfn_D3DAssemble)(const void *, SIZE_T, const char *, const void *, void *, UINT, D3DBlobC **, D3DBlobC **);

static BOOL write_text_w(const WCHAR *path, const char *txt)
{
    HANDLE h = CreateFileW(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return FALSE;
    DWORD nw = 0, len = (DWORD)strlen(txt);
    BOOL ok = WriteFile(h, txt, len, &nw, NULL) && nw == len;
    CloseHandle(h);
    return ok;
}

static void test_ansi1(void)
{
    HMODULE m = LoadLibraryW(L"d3dcompiler_47.dll");
    CHECK(m != NULL);
    if (!m) return;
    pfn_D3DCompile pCompile = (pfn_D3DCompile)(void *)GetProcAddress(m, "D3DCompile");
    pfn_D3DCompile2 pCompile2 = (pfn_D3DCompile2)(void *)GetProcAddress(m, "D3DCompile2");
    pfn_D3DPreprocess pPreprocess = (pfn_D3DPreprocess)(void *)GetProcAddress(m, "D3DPreprocess");
    pfn_D3DCompileFromFile pFromFile = (pfn_D3DCompileFromFile)(void *)GetProcAddress(m, "D3DCompileFromFile");
    pfn_D3DAssemble pAssemble = (pfn_D3DAssemble)(void *)GetProcAddress(m, "D3DAssemble");
    CHECK(pCompile && pCompile2 && pPreprocess && pFromFile && pAssemble);
    if (!pCompile || !pCompile2 || !pPreprocess || !pFromFile || !pAssemble) return;

    WCHAR tmp[MAX_PATH], dir_acp[MAX_PATH], dir_uni[MAX_PATH], p_inc[MAX_PATH], p_main[MAX_PATH], p_asminc[MAX_PATH], p_asmmain[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp) > 0);
    DWORD pid = GetCurrentProcessId();
    /* U+00E9 (e-acute) is 0xE9 in CP1252 (valid ACP, invalid UTF-8) */
    _snwprintf(dir_acp, MAX_PATH, L"%lsd3dc_caf\x00E9_%lu", tmp, (unsigned long)pid);
    _snwprintf(dir_uni, MAX_PATH, L"%lsd3dc_caf\x00E9_\x65E5\x672C_%lu", tmp, (unsigned long)pid);
    CHECK(CreateDirectoryW(dir_acp, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);
    CHECK(CreateDirectoryW(dir_uni, NULL) || GetLastError() == ERROR_ALREADY_EXISTS);

    const char *inc_src = "#define INC_VAL 42.0\n";
    const char *hlsl_src = "#include \"inc.hlsl\"\nfloat4 main() : SV_Target { return float4(INC_VAL, 0, 0, 1); }\n";
    const char *asminc_src = "def c0, 1, 0, 0, 1\n";
    const char *asm_src = "ps_2_0\n#include \"asminc.inc\"\nmov oC0, c0\n";

    _snwprintf(p_inc, MAX_PATH, L"%ls\\inc.hlsl", dir_acp);
    _snwprintf(p_main, MAX_PATH, L"%ls\\main.hlsl", dir_acp);
    _snwprintf(p_asminc, MAX_PATH, L"%ls\\asminc.inc", dir_acp);
    _snwprintf(p_asmmain, MAX_PATH, L"%ls\\main.asm", dir_acp);
    CHECK(write_text_w(p_inc, inc_src));
    CHECK(write_text_w(p_main, hlsl_src));
    CHECK(write_text_w(p_asminc, asminc_src));
    CHECK(write_text_w(p_asmmain, asm_src));

    char ansi_main[MAX_PATH * 2], ansi_asm[MAX_PATH * 2];
    BOOL used_def = FALSE;
    CHECK(WideCharToMultiByte(CP_ACP, 0, p_main, -1, ansi_main, sizeof ansi_main, NULL, &used_def) > 0 && !used_def);
    CHECK(WideCharToMultiByte(CP_ACP, 0, p_asmmain, -1, ansi_asm, sizeof ansi_asm, NULL, &used_def) > 0 && !used_def);
    void *STD_INC = (void *)(ULONG_PTR)1;

    /* 1. D3DCompile with ACP pSourceName */
    D3DBlobC *code = NULL, *err = NULL;
    HRESULT hr = pCompile(hlsl_src, strlen(hlsl_src), ansi_main, NULL, STD_INC, "main", "ps_4_0", 0, 0, &code, &err);
    if (hr == HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND)) {
        printf("DCOMP GFX SKIP: no libvkd3d-utils.so.1\n");
        if (err) err->vt->Release(err);
        DeleteFileW(p_inc); DeleteFileW(p_main); DeleteFileW(p_asminc); DeleteFileW(p_asmmain);
        RemoveDirectoryW(dir_acp); RemoveDirectoryW(dir_uni);
        return;
    } else {
        CHECK_HR(hr);
        CHECK(code != NULL && code->vt->GetBufferSize(code) > 0);
        if (code) { code->vt->Release(code); code = NULL; }
        if (err) { err->vt->Release(err); err = NULL; }

        /* 2. D3DCompile2 with ACP pSourceName */
        CHECK_HR(pCompile2(hlsl_src, strlen(hlsl_src), ansi_main, NULL, STD_INC, "main", "ps_4_0", 0, 0, 0, NULL, 0, &code, &err));
        CHECK(code != NULL && code->vt->GetBufferSize(code) > 0);
        if (code) { code->vt->Release(code); code = NULL; }
        if (err) { err->vt->Release(err); err = NULL; }

        /* 3. D3DPreprocess with ACP pSourceName */
        CHECK_HR(pPreprocess(hlsl_src, strlen(hlsl_src), ansi_main, NULL, STD_INC, &code, &err));
        CHECK(code != NULL && strstr((const char *)code->vt->GetBufferPointer(code), "42.0") != NULL);
        if (code) { code->vt->Release(code); code = NULL; }
        if (err) { err->vt->Release(err); err = NULL; }

        /* 4. D3DCompileFromFile with wide path containing non-ACP Unicode (Japanese kanji) */
        WCHAR u_inc[MAX_PATH], u_main[MAX_PATH];
        _snwprintf(u_inc, MAX_PATH, L"%ls\\inc.hlsl", dir_uni);
        _snwprintf(u_main, MAX_PATH, L"%ls\\main.hlsl", dir_uni);
        CHECK(write_text_w(u_inc, inc_src));
        CHECK(write_text_w(u_main, hlsl_src));
        CHECK_HR(pFromFile(u_main, NULL, STD_INC, "main", "ps_4_0", 0, 0, &code, &err));
        CHECK(code != NULL && code->vt->GetBufferSize(code) > 0);
        if (code) { code->vt->Release(code); code = NULL; }
        if (err) { err->vt->Release(err); err = NULL; }
        DeleteFileW(u_inc);
        DeleteFileW(u_main);
    }

    /* 5. D3DAssemble with ACP filename (no vkd3d needed) */
    CHECK_HR(pAssemble(asm_src, strlen(asm_src), ansi_asm, NULL, STD_INC, 0, &code, &err));
    CHECK(code != NULL && code->vt->GetBufferSize(code) > 0);
    if (code) { code->vt->Release(code); code = NULL; }
    if (err) { err->vt->Release(err); err = NULL; }

    DeleteFileW(p_inc); DeleteFileW(p_main); DeleteFileW(p_asminc); DeleteFileW(p_asmmain);
    RemoveDirectoryW(dir_acp); RemoveDirectoryW(dir_uni);
    printf("TEST_DCOMP_GFX_1440 ansi1 %s\n", fails ? "FAIL" : "OK");
}

/* ---- W5: grown top-level windows without background brush match Win11 26100 (sweep112) ---- */
static void test_w5(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = plain_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"w5_nobrush";
    wc.hbrBackground = NULL;
    RegisterClassW(&wc);

    DWORD styles[2] = { WS_POPUP | WS_VISIBLE, WS_OVERLAPPEDWINDOW | WS_VISIBLE };
    for (int i = 0; i < 2; i++) {
        HWND h = CreateWindowExW(0, L"w5_nobrush", L"w5", styles[i], 20, 20, 160, 100, NULL, NULL, wc.hInstance, NULL);
        CHECK(h != NULL);
        if (!h) continue;
        pump(15);
        RECT cr = { 0 };
        GetClientRect(h, &cr);
        HDC dc = GetDC(h);
        HBRUSH br = CreateSolidBrush(RGB(0xC8, 0x0A, 0x14));
        FillRect(dc, &cr, br);
        DeleteObject(br);
        CHECK(GetPixel(dc, 10, 10) == RGB(0xC8, 0x0A, 0x14));
        ReleaseDC(h, dc);

        CHECK(SetWindowPos(h, NULL, 0, 0, 260, 200, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE));
        pump(15);
        dc = GetDC(h);
        CHECK(GetPixel(dc, 10, 10) == RGB(0xC8, 0x0A, 0x14));
        CHECK(GetPixel(dc, cr.right + 20, 10) == 0x000000);
        CHECK(GetPixel(dc, 10, cr.bottom + 20) == 0x000000);
        CHECK(GetPixel(dc, cr.right + 20, cr.bottom + 20) == 0x000000);
        ReleaseDC(h, dc);
        DestroyWindow(h);
    }
    printf("TEST_DCOMP_GFX_1440 w5 %s\n", fails ? "FAIL" : "OK");
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "dc1")) test_dc1(NULL);
    else if (!strcmp(mode, "dc1-screen") && argc > 2) test_dc1(argv[2]);
    else if (!strcmp(mode, "dc1-d3d12-screen") && argc > 2) test_dc1_d3d12(argv[2]);
    else if (!strcmp(mode, "dc3-screen") && argc > 2) test_dc3(argv[2]);
    else if (!strcmp(mode, "gfx18") && argc > 4) test_gfx18(argv[2], argv[3], argv[4]);
    else if (!strcmp(mode, "gfx18-env") && argc > 2) test_gfx18_env(argv[2]);
    else if (!strcmp(mode, "ansi1")) test_ansi1();
    else if (!strcmp(mode, "w5")) test_w5();
    else {
        printf("usage: test_dcomp_gfx_1440.exe dc1 | dc1-screen DIR | dc3-screen DIR | gfx18 SEC MESA OTHER | ansi1 | w5\n");
        return 2;
    }
    return fails ? 1 : 0;
}
