/* DirectComposition (dcomp.dll) through the SDK headers: devices, targets, visual trees, surfaces and
 * composition swapchains (IDXGIFactory2::CreateSwapChainForComposition, D3D11 and D3D12) shown in a window.
 *   dcomp.exe            the API and its errors; then (with DXVK) a window: a red composition swapchain as
 *                        the root's content, a green surface on a child visual at 100,50 clipped to 60x80,
 *                        presented 60 times; "DCOMP SHOWN" and a hold of DCOMP_HOLD ms (the runner takes a
 *                        compositor screenshot: 4800 green pixels, a 1x1 blue surface scaled to
 *                        40x30 at 300,200, a 10x10 yellow R8G8B8A8 surface at 0,0, the rest of 400x300 red).
 *                        Prints DCOMP OK.
 *   dcomp.exe off        with TITANIA_DCOMP=0: no DirectComposition (E_NOTIMPL). Prints DCOMP OFF OK. */
#include <stdio.h>
#include <string.h>
#include <initializer_list>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <dcomp.h>
#include <dxgi1_5.h>
#include <d3d12.h>
#include <d3d11_4.h>
#include "test_hooks.h"
#include "parts.h"
__CRT_UUID_DECL(IDCompositionVirtualSurface, 0xae471c51, 0x5f53, 0x4a24, 0x8d, 0x3e, 0xd0, 0xc3, 0x9c, 0x30, 0xb3, 0xf0)   /* missing in mingw's dcomp.h */
__CRT_UUID_DECL(IDCompositionEffectGroup, 0xa7929a74, 0xe6b2, 0x4bd6, 0x8b, 0x95, 0x40, 0x40, 0x11, 0x9c, 0xa3, 0x4d)
__CRT_UUID_DECL(IDCompositionEffect, 0xec81b08f, 0xbfcb, 0x4e8d, 0xb1, 0x93, 0xa9, 0x15, 0x58, 0x79, 0x99, 0xe8)
__CRT_UUID_DECL(IDCompositionTransform3D, 0x71185722, 0x246b, 0x41f2, 0xaa, 0xd1, 0x04, 0x43, 0xf7, 0xf4, 0xbf, 0xc2)
__CRT_UUID_DECL(IDCompositionTransform, 0xfd55faa7, 0x37e0, 0x4c20, 0x95, 0xd2, 0x9b, 0xe4, 0x5b, 0xc3, 0x3f, 0x55)
__CRT_UUID_DECL(IDCompositionScaleTransform, 0x71fde914, 0x40ef, 0x45ef, 0xbd, 0x51, 0x68, 0xb0, 0x37, 0xc3, 0x39, 0xf9)
static_assert(sizeof(DXGI_FRAME_STATISTICS) == 32 && alignof(DXGI_FRAME_STATISTICS) == 8 &&
              __builtin_offsetof(DXGI_FRAME_STATISTICS, SyncQPCTime) == 16 &&
              __builtin_offsetof(DXGI_FRAME_STATISTICS, SyncGPUTime) == 24);

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
#define CHECK_HR(e, want) do { HRESULT hr_ = (e); if (hr_ != (HRESULT)(want)) { printf("FAIL line %d: %s = %#lx, want %#lx\n", __LINE__, #e, (unsigned long)hr_, (unsigned long)(want)); fails++; } } while (0)
#define DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED_ ((HRESULT)0x88980800)
#define DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED_ ((HRESULT)0x88980801)
#define DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED_ ((HRESULT)0x88980802)
static const GUID IID_Visual3 = { 0x2775f462, 0xb6c1, 0x4015, { 0xb0, 0xbe, 0xb3, 0xe7, 0xd6, 0xa4, 0x97, 0x6d } };

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    do { MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg); Sleep(5); } while ((LONG)(end - GetTickCount()) > 0);
}
static void clear(ID3D11Device *dev, ID3D11DeviceContext *ctx, ID3D11Texture2D *t, float r, float g, float b)
{
    ID3D11RenderTargetView *rtv = NULL;
    CHECK(dev->CreateRenderTargetView(t, NULL, &rtv) == S_OK);
    float c[4] = { r, g, b, 1 };
    if (rtv) { ctx->ClearRenderTargetView(rtv, c); rtv->Release(); }
}

/* the API without a rendering device: what it takes and what it refuses */
static void test_api(HWND w, HWND w2)
{
    IDCompositionDevice *d = NULL;
    CHECK_HR(DCompositionCreateDevice(NULL, __uuidof(IDCompositionDevice), NULL), E_INVALIDARG);
    CHECK_HR(DCompositionCreateDevice(NULL, __uuidof(IDXGIDevice), (void **)&d), E_NOINTERFACE);
    CHECK(d == NULL);
    CHECK_HR(DCompositionCreateDevice(NULL, __uuidof(IDCompositionDevice), (void **)&d), S_OK);
    if (!d) return;
    /* the other faces of one device: the same object for IUnknown; Device4 and later are not there */
    IDCompositionDesktopDevice *dd = NULL; IDCompositionDevice3 *d3 = NULL; IUnknown *u1 = NULL, *u2 = NULL; IUnknown *d4 = (IUnknown *)1;
    CHECK_HR(d->QueryInterface(__uuidof(IDCompositionDesktopDevice), (void **)&dd), S_OK);
    CHECK_HR(d->QueryInterface(__uuidof(IDCompositionDevice3), (void **)&d3), S_OK);
    CHECK_HR(d->QueryInterface(__uuidof(IDCompositionDevice4), (void **)&d4), E_NOINTERFACE);
    CHECK(d4 == NULL);
    CHECK_HR(d->QueryInterface(IID_IUnknown, (void **)&u1), S_OK);
    if (dd) CHECK_HR(dd->QueryInterface(IID_IUnknown, (void **)&u2), S_OK);
    CHECK(u1 && u1 == u2);
    if (u1) u1->Release();
    if (u2) u2->Release();
    BOOL valid = FALSE;
    CHECK_HR(d->CheckDeviceState(&valid), S_OK);
    CHECK(valid == TRUE);
    CHECK_HR(d->CheckDeviceState(NULL), E_INVALIDARG);
    DCOMPOSITION_FRAME_STATISTICS st; memset(&st, 0, sizeof st);
    CHECK_HR(d->GetFrameStatistics(&st), S_OK);
    CHECK(st.timeFrequency.QuadPart > 0 && st.currentTime.QuadPart > 0 && st.currentCompositionRate.Numerator > 0 && st.nextEstimatedFrameTime.QuadPart > st.lastFrameTime.QuadPart);
    CHECK_HR(d->GetFrameStatistics(NULL), E_INVALIDARG);

    /* targets: a window of ours once per topmost/not; not NULL, not a destroyed window */
    IDCompositionTarget *t = NULL, *t2 = (IDCompositionTarget *)1;
    CHECK_HR(d->CreateTargetForHwnd(NULL, TRUE, &t2), E_INVALIDARG);
    CHECK(t2 == NULL);
    CHECK_HR(d->CreateTargetForHwnd(w, TRUE, NULL), E_INVALIDARG);
    CHECK_HR(d->CreateTargetForHwnd(w, TRUE, &t), S_OK);
    CHECK_HR(d->CreateTargetForHwnd(w, TRUE, &t2), DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED_);
    if (dd) CHECK_HR(dd->CreateTargetForHwnd(w, TRUE, &t2), DCOMPOSITION_ERROR_WINDOW_ALREADY_COMPOSED_);   /* another face, the same window */
    CHECK_HR(d->CreateTargetForHwnd(w, FALSE, &t2), S_OK);   /* the other layer */
    if (t2) t2->Release();
    HWND gone = CreateWindowW(L"STATIC", NULL, WS_OVERLAPPEDWINDOW, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    DestroyWindow(gone);
    CHECK_HR(d->CreateTargetForHwnd(gone, TRUE, &t2), E_INVALIDARG);

    /* visuals: trees without loops, one parent, references among the siblings */
    IDCompositionVisual *a = NULL, *b = NULL, *c = NULL;
    CHECK_HR(d->CreateVisual(NULL), E_INVALIDARG);
    CHECK_HR(d->CreateVisual(&a), S_OK); CHECK_HR(d->CreateVisual(&b), S_OK); CHECK_HR(d->CreateVisual(&c), S_OK);
    if (!a || !b || !c || !t) { fails++; return; }
    IUnknown *v3 = NULL; IDCompositionVisual2 *v2 = NULL;
    CHECK_HR(a->QueryInterface(IID_Visual3, (void **)&v3), S_OK);   /* Chromium casts every visual to IDCompositionVisual3 */
    CHECK_HR(a->QueryInterface(__uuidof(IDCompositionVisual2), (void **)&v2), S_OK);
    CHECK((void *)v3 == (void *)a && (void *)v2 == (void *)a);
    if (v3) v3->Release();
    if (v2) v2->Release();
    CHECK_HR(a->AddVisual(NULL, FALSE, NULL), E_INVALIDARG);
    CHECK_HR(a->AddVisual(a, FALSE, NULL), E_INVALIDARG);    /* itself */
    CHECK_HR(a->AddVisual(b, FALSE, NULL), S_OK);
    CHECK_HR(c->AddVisual(b, FALSE, NULL), E_INVALIDARG);    /* b has a parent already */
    CHECK_HR(b->AddVisual(a, FALSE, NULL), E_INVALIDARG);    /* a loop */
    CHECK_HR(a->AddVisual(c, TRUE, b), S_OK);                /* above b */
    CHECK_HR(a->AddVisual(c, TRUE, b), E_INVALIDARG);
    CHECK_HR(a->RemoveVisual(a), E_INVALIDARG);              /* not its child */
    CHECK_HR(a->RemoveVisual(c), S_OK);
    CHECK_HR(a->RemoveVisual(c), E_INVALIDARG);
    CHECK_HR(b->AddVisual(c, FALSE, a), E_INVALIDARG);       /* the reference is no child of b */
    CHECK_HR(t->SetRoot(b), E_INVALIDARG);                   /* a child cannot be a root */
    CHECK_HR(t->SetRoot(a), S_OK);
    CHECK_HR(c->AddVisual(a, FALSE, NULL), E_INVALIDARG);    /* a root cannot be a child */
    CHECK_HR(t->SetRoot(NULL), S_OK);
    CHECK_HR(a->RemoveAllVisuals(), S_OK);
    CHECK_HR(a->RemoveVisual(b), E_INVALIDARG);
    /* another device's visual */
    IDCompositionDevice *o = NULL; IDCompositionVisual *ov = NULL;
    CHECK_HR(DCompositionCreateDevice(NULL, __uuidof(IDCompositionDevice), (void **)&o), S_OK);
    if (o) { CHECK_HR(o->CreateVisual(&ov), S_OK); }
    if (ov) { CHECK_HR(a->AddVisual(ov, FALSE, NULL), E_INVALIDARG); CHECK_HR(t->SetRoot(ov), E_INVALIDARG); ov->Release(); }
    if (o) o->Release();
    /* content: only surfaces and swapchains */
    CHECK_HR(a->SetContent((IUnknown *)d), E_INVALIDARG);
    CHECK_HR(a->SetContent(NULL), S_OK);
    CHECK_HR(a->SetEffect(NULL), S_OK);
    /* clips: a rectangle or a clip object of ours */
    D2D_RECT_F r = { 0, 0, 10, 10 };
    CHECK_HR(a->SetClip(r), S_OK);
    IDCompositionRectangleClip *rc = NULL;
    CHECK_HR(d->CreateRectangleClip(&rc), S_OK);
    if (rc) { CHECK_HR(rc->SetLeft(5.0f), S_OK); CHECK_HR(rc->SetTopLeftRadiusX(-1.0f), E_INVALIDARG); CHECK_HR(a->SetClip(rc), S_OK); rc->Release(); }
    CHECK_HR(a->SetClip((IDCompositionClip *)NULL), S_OK);
    CHECK_HR(a->SetBorderMode((DCOMPOSITION_BORDER_MODE)7), E_INVALIDARG);
    /* surfaces need a rendering device */
    IDCompositionSurface *s = (IDCompositionSurface *)1;
    CHECK_HR(d->CreateSurface(16, 16, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &s), E_INVALIDARG);
    CHECK(s == NULL);
    /* filter effects: real objects accepted by Visual::SetEffect */
    IDCompositionGaussianBlurEffect *bl = NULL;
    if (d3) {
        CHECK_HR(d3->CreateGaussianBlurEffect(&bl), S_OK);
        CHECK(bl != NULL);
        if (bl) {
            CHECK_HR(bl->SetStandardDeviation(4.0f), S_OK);
            CHECK_HR(a->SetEffect(bl), S_OK);
            CHECK_HR(a->SetEffect(NULL), S_OK);
            bl->Release();
        }
    }
    CHECK_HR(d->Commit(), S_OK);   /* nothing to show */
    a->Release(); b->Release(); c->Release(); t->Release();
    if (d3) d3->Release();
    if (dd) dd->Release();
    d->Release();
    (void)w2;
}

/* IDXGIFactory2::CreateSwapChainForComposition and the swapchain's methods: what DXGI takes and refuses */
static void test_swapchain_api(ID3D11Device *dev, IDXGIFactory2 *fac, const DXGI_SWAP_CHAIN_DESC1 &good)
{
    IDXGISwapChain1 *sc = (IDXGISwapChain1 *)1;
    DXGI_SWAP_CHAIN_DESC1 d;
    CHECK_HR(fac->CreateSwapChainForComposition(dev, &good, NULL, NULL), DXGI_ERROR_INVALID_CALL);
    CHECK_HR(fac->CreateSwapChainForComposition(NULL, &good, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    CHECK(sc == NULL);
    CHECK_HR(fac->CreateSwapChainForComposition(dev, NULL, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    d = good; d.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;        CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), DXGI_ERROR_INVALID_CALL);   /* flip model only */
    d = good; d.BufferCount = 1;                              CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    d = good; d.Width = 0;                                    CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), DXGI_ERROR_INVALID_CALL);   /* no window to size it */
    d = good; d.Scaling = DXGI_SCALING_NONE;                  CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    d = good; d.AlphaMode = DXGI_ALPHA_MODE_STRAIGHT;         CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    d = good; d.Format = DXGI_FORMAT_R8G8_UNORM;              CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    d = good; d.SampleDesc.Count = 4;                         CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    CHECK(sc == NULL);
    d = good; d.Flags = DXGI_SWAP_CHAIN_FLAG_FRAME_LATENCY_WAITABLE_OBJECT;
    CHECK_HR(fac->CreateSwapChainForComposition(dev, &d, NULL, &sc), S_OK);
    if (!sc) return;
    /* one object for every face; its device and factory; a description of its own */
    IDXGISwapChain4 *s4 = NULL; IDXGISwapChain2 *s2 = NULL;
    CHECK_HR(sc->QueryInterface(__uuidof(IDXGISwapChain4), (void **)&s4), S_OK);
    CHECK_HR(sc->QueryInterface(__uuidof(IDXGISwapChain2), (void **)&s2), S_OK);
    CHECK((void *)s4 == (void *)sc && (void *)s2 == (void *)sc);
    ID3D11Device *dd = NULL; IDXGIFactory2 *ff = NULL;
    CHECK_HR(sc->GetDevice(__uuidof(ID3D11Device), (void **)&dd), S_OK);
    CHECK(dd == dev);
    if (dd) dd->Release();
    CHECK_HR(sc->GetParent(__uuidof(IDXGIFactory2), (void **)&ff), S_OK);
    CHECK(ff != NULL);
    if (ff) ff->Release();
    DXGI_SWAP_CHAIN_DESC1 got = {};
    CHECK_HR(sc->GetDesc1(&got), S_OK);
    CHECK(got.Width == 400 && got.Height == 300 && got.Format == DXGI_FORMAT_B8G8R8A8_UNORM && got.BufferCount == 2 && got.Flags == d.Flags);
    DXGI_SWAP_CHAIN_DESC old = {};
    CHECK_HR(sc->GetDesc(&old), S_OK);
    CHECK(old.BufferDesc.Width == 400 && old.OutputWindow == NULL && old.Windowed && old.SwapEffect == DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL);
    HWND h = (HWND)1;
    CHECK_HR(sc->GetHwnd(&h), DXGI_ERROR_INVALID_CALL);   /* no window */
    CHECK(h == NULL);
    CHECK_HR(sc->SetFullscreenState(TRUE, NULL), DXGI_ERROR_INVALID_CALL);
    /* buffers: 0 is the one drawn into, the same object each time */
    ID3D11Texture2D *b0 = NULL, *b1 = NULL, *bx = (ID3D11Texture2D *)1;
    CHECK_HR(sc->GetBuffer(0, __uuidof(ID3D11Texture2D), (void **)&b0), S_OK);
    CHECK_HR(sc->GetBuffer(0, __uuidof(ID3D11Texture2D), (void **)&b1), S_OK);
    CHECK(b0 && b0 == b1);
    CHECK_HR(sc->GetBuffer(5, __uuidof(ID3D11Texture2D), (void **)&bx), DXGI_ERROR_INVALID_CALL);
    CHECK(bx == NULL);
    CHECK_HR(sc->GetBuffer(0, __uuidof(ID3D11Texture2D), NULL), E_INVALIDARG);
    /* resize: refused while the program holds a buffer, then the new size */
    CHECK_HR(sc->ResizeBuffers(0, 200, 100, DXGI_FORMAT_UNKNOWN, d.Flags), DXGI_ERROR_INVALID_CALL);
    if (b1) b1->Release();
    if (b0) b0->Release();
    CHECK_HR(sc->ResizeBuffers(0, 200, 100, DXGI_FORMAT_R8G8_UNORM, d.Flags), DXGI_ERROR_INVALID_CALL);
    CHECK_HR(sc->ResizeBuffers(0, 200, 100, DXGI_FORMAT_UNKNOWN, d.Flags), S_OK);
    CHECK_HR(sc->GetDesc1(&got), S_OK);
    CHECK(got.Width == 200 && got.Height == 100 && got.Format == DXGI_FORMAT_B8G8R8A8_UNORM);
    UINT w = 0, hh = 0;
    if (s2) {
        CHECK_HR(s2->SetSourceSize(300, 50), E_INVALIDARG);   /* larger than the buffers */
        CHECK_HR(s2->SetSourceSize(150, 50), S_OK);
        CHECK_HR(s2->GetSourceSize(&w, &hh), S_OK);
        CHECK(w == 150 && hh == 50);
        /* the frame latency object (asked for at creation) */
        CHECK_HR(s2->SetMaximumFrameLatency(0), E_INVALIDARG);
        CHECK_HR(s2->SetMaximumFrameLatency(2), S_OK);
        UINT lat = 0;
        CHECK_HR(s2->GetMaximumFrameLatency(&lat), S_OK);
        CHECK(lat == 2);
        HANDLE wo = s2->GetFrameLatencyWaitableObject();
        CHECK(wo != NULL);
        if (wo) { CHECK(WaitForSingleObject(wo, 1000) == WAIT_OBJECT_0); CloseHandle(wo); }
        DXGI_MATRIX_3X2_F m = { 2, 1, 0, 2, 0, 0 };
        CHECK_HR(s2->SetMatrixTransform(&m), E_INVALIDARG);   /* scale and translation only */
    }
    /* presents: a test present, an out-of-range interval, a counted one */
    CHECK_HR(sc->Present(0, DXGI_PRESENT_TEST), S_OK);
    CHECK_HR(sc->Present(5, 0), DXGI_ERROR_INVALID_CALL);
    UINT n = 9;
    CHECK_HR(sc->Present(0, 0), S_OK);
    CHECK_HR(sc->GetLastPresentCount(&n), S_OK);
    CHECK(n == 1);
    /* private data */
    static const GUID key = { 0x1234, 0, 0, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    UINT sz = 0; char buf[8] = {};
    CHECK_HR(sc->GetPrivateData(key, &sz, buf), DXGI_ERROR_NOT_FOUND);
    CHECK_HR(sc->SetPrivateData(key, 5, "name"), S_OK);
    sz = sizeof buf;
    CHECK_HR(sc->GetPrivateData(key, &sz, buf), S_OK);
    CHECK(sz == 5 && !strcmp(buf, "name"));
    sz = 2;
    CHECK_HR(sc->GetPrivateData(key, &sz, buf), DXGI_ERROR_MORE_DATA);
    if (s4) s4->Release();
    if (s2) s2->Release();
    /* a swapchain without the latency object has no latency to set */
    sc->Release(); sc = NULL;
    CHECK_HR(fac->CreateSwapChainForComposition(dev, &good, NULL, &sc), S_OK);
    if (sc) {
        IDXGISwapChain2 *x2 = NULL;
        sc->QueryInterface(__uuidof(IDXGISwapChain2), (void **)&x2);
        if (x2) { CHECK_HR(x2->SetMaximumFrameLatency(2), DXGI_ERROR_INVALID_CALL); CHECK(x2->GetFrameLatencyWaitableObject() == NULL); x2->Release(); }
        sc->Release();
    }
}
/* review 107 H2: a D3D12 command queue gets a composition swapchain too (Godot 4.4/4.5's D3D12 driver makes one and has
 * no other path: its window stayed black): buffers of the queue's device, shown in the target's window */
static void d3d12_clear(ID3D12Device *dev, ID3D12CommandQueue *q, ID3D12CommandAllocator *ca, ID3D12GraphicsCommandList *cl,
                        ID3D12DescriptorHeap *heap, ID3D12Resource *r, const float *c)
{
    D3D12_CPU_DESCRIPTOR_HANDLE h = heap->GetCPUDescriptorHandleForHeapStart();
    dev->CreateRenderTargetView(r, NULL, h);
    ca->Reset(); cl->Reset(ca, NULL);
    D3D12_RESOURCE_BARRIER b = {}; b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION; b.Transition.pResource = r;
    b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES; b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
    cl->ResourceBarrier(1, &b);
    cl->ClearRenderTargetView(h, c, 0, NULL);
    b.Transition.StateBefore = D3D12_RESOURCE_STATE_RENDER_TARGET; b.Transition.StateAfter = D3D12_RESOURCE_STATE_PRESENT;
    cl->ResourceBarrier(1, &b);
    cl->Close();
    ID3D12CommandList *l = cl;
    q->ExecuteCommandLists(1, &l);
}
static void d3d12_idle(ID3D12Device *dev, ID3D12CommandQueue *q)
{
    ID3D12Fence *f = NULL;
    if (FAILED(dev->CreateFence(0, D3D12_FENCE_FLAG_NONE, __uuidof(ID3D12Fence), (void **)&f)) || !f) return;
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    q->Signal(f, 1);
    if (f->GetCompletedValue() < 1) { f->SetEventOnCompletion(1, ev); CHECK(WaitForSingleObject(ev, 5000) == WAIT_OBJECT_0); }
    CloseHandle(ev); f->Release();
}
static void test_d3d12(IDXGIFactory2 *fac, const DXGI_SWAP_CHAIN_DESC1 &sd0, IDCompositionDesktopDevice *dc)
{
    HMODULE m = LoadLibraryW(L"d3d12.dll");
    PFN_D3D12_CREATE_DEVICE create = m ? (PFN_D3D12_CREATE_DEVICE)(void *)GetProcAddress(m, "D3D12CreateDevice") : NULL;
    ID3D12Device *dev = NULL;
    if (!create || FAILED(create(NULL, D3D_FEATURE_LEVEL_11_0, __uuidof(ID3D12Device), (void **)&dev)) || !dev) { printf("skip: no D3D12 device\n"); return; }
    long long (WINAPI *hook)(int) = (long long (WINAPI *)(int))GetProcAddress(GetModuleHandleW(L"dcomp.dll"), "TitaniaDcompTest");
    CHECK((hook && hook(0) >= 0) || !test_hooks_on());
    D3D12_COMMAND_QUEUE_DESC qd = {};
    ID3D12CommandQueue *q = NULL;
    ID3D12CommandAllocator *ca = NULL; ID3D12GraphicsCommandList *cl = NULL; ID3D12DescriptorHeap *heap = NULL;
    D3D12_DESCRIPTOR_HEAP_DESC hd = { D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0 };
    CHECK(SUCCEEDED(dev->CreateCommandQueue(&qd, __uuidof(ID3D12CommandQueue), (void **)&q)) && q);
    CHECK(SUCCEEDED(dev->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, __uuidof(ID3D12CommandAllocator), (void **)&ca)) && ca);
    if (ca) CHECK(SUCCEEDED(dev->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, ca, NULL, __uuidof(ID3D12GraphicsCommandList), (void **)&cl)) && cl);
    if (cl) cl->Close();
    CHECK(SUCCEEDED(dev->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap), (void **)&heap)) && heap);
    if (!q || !cl || !heap) { if (q) q->Release(); if (cl) cl->Release(); if (ca) ca->Release(); if (heap) heap->Release(); dev->Release(); return; }
    /* as Godot asks: flip discard, premultiplied alpha, 3 buffers */
    DXGI_SWAP_CHAIN_DESC1 sd = sd0;
    sd.Width = 320; sd.Height = 200; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD; sd.BufferCount = 3;
    IDXGISwapChain1 *sc = NULL;
    DXGI_SWAP_CHAIN_DESC1 bad = sd; bad.BufferCount = 1;
    CHECK_HR(fac->CreateSwapChainForComposition(q, &bad, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    CHECK(sc == NULL);
    bad = sd; bad.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;
    CHECK_HR(fac->CreateSwapChainForComposition(q, &bad, NULL, &sc), DXGI_ERROR_INVALID_CALL);
    CHECK_HR(fac->CreateSwapChainForComposition(q, &sd, NULL, &sc), S_OK);
    IDXGISwapChain3 *sc3 = NULL;
    if (sc) CHECK_HR(sc->QueryInterface(__uuidof(IDXGISwapChain3), (void **)&sc3), S_OK);
    if (!sc3) { if (sc) sc->Release(); q->Release(); cl->Release(); ca->Release(); heap->Release(); dev->Release(); return; }
    ID3D12Resource *b[3] = {}, *b3 = (ID3D12Resource *)1;
    for (int i = 0; i < 3; i++) {
        CHECK_HR(sc3->GetBuffer(i, __uuidof(ID3D12Resource), (void **)&b[i]), S_OK);
        if (b[i]) { D3D12_RESOURCE_DESC rd = b[i]->GetDesc(); CHECK(rd.Width == 320 && rd.Height == 200 && rd.Format == sd.Format && (rd.Flags & D3D12_RESOURCE_FLAG_ALLOW_RENDER_TARGET)); }
    }
    CHECK(b[0] != b[1] && b[1] != b[2]);
    CHECK_HR(sc3->GetBuffer(3, __uuidof(ID3D12Resource), (void **)&b3), DXGI_ERROR_INVALID_CALL);
    CHECK(b3 == NULL);
    IUnknown *gd = NULL;
    CHECK_HR(sc3->GetDevice(__uuidof(ID3D12CommandQueue), (void **)&gd), S_OK);   /* the queue, as DXGI answers */
    CHECK(gd == (IUnknown *)q);
    if (gd) gd->Release();
    CHECK(sc3->GetCurrentBackBufferIndex() == 0);
    CHECK_HR(sc3->ResizeBuffers(0, 400, 300, DXGI_FORMAT_UNKNOWN, 0), DXGI_ERROR_INVALID_CALL);   /* buffers still held */
    for (ID3D12Resource *&r : b) { if (r) r->Release(); r = NULL; }
    CHECK_HR(sc3->Present(0, 0), S_OK);   /* shown nowhere yet */
    CHECK(sc3->GetCurrentBackBufferIndex() == 1);
    CHECK_HR(sc3->Present(1, DXGI_PRESENT_ALLOW_TEARING), DXGI_ERROR_INVALID_CALL);
    d3d12_idle(dev, q);
    CHECK_HR(sc3->ResizeBuffers(0, 400, 300, DXGI_FORMAT_UNKNOWN, 0), S_OK);
    CHECK(sc3->GetCurrentBackBufferIndex() == 0);
    CHECK_HR(sc3->GetBuffer(0, __uuidof(ID3D12Resource), (void **)&b[0]), S_OK);
    if (b[0]) { D3D12_RESOURCE_DESC rd = b[0]->GetDesc(); CHECK(rd.Width == 400 && rd.Height == 300); b[0]->Release(); b[0] = NULL; }
    /* shown in a window: the target's root (Godot's tree) */
    RECT rr = { 0, 0, 400, 300 }; AdjustWindowRect(&rr, WS_OVERLAPPEDWINDOW, FALSE);
    HWND w = CreateWindowW(L"dcomptest", L"D3D12 composition", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 40, 40, rr.right - rr.left, rr.bottom - rr.top, NULL, NULL, GetModuleHandleW(NULL), NULL);
    IDCompositionTarget *t = NULL; IDCompositionVisual2 *v = NULL;
    CHECK(w != NULL);
    pump(100);
    CHECK_HR(dc->CreateTargetForHwnd(w, TRUE, &t), S_OK);
    CHECK_HR(dc->CreateVisual(&v), S_OK);
    if (t && v) {
        CHECK_HR(v->SetContent(sc3), S_OK);
        CHECK_HR(t->SetRoot(v), S_OK);
        CHECK_HR(dc->Commit(), S_OK);
        long long c0 = hook ? hook(0) & 0xFFFFFFFF : -1;
        const float red[4] = { 1, 0, 0, 1 };
        int frames = 0;
        for (; frames < 30; frames++) {
            ID3D12Resource *r = NULL;
            CHECK_HR(sc3->GetBuffer(sc3->GetCurrentBackBufferIndex(), __uuidof(ID3D12Resource), (void **)&r), S_OK);
            if (!r) break;
            d3d12_clear(dev, q, ca, cl, heap, r, red);
            d3d12_idle(dev, q);   /* (one allocator, one list here) */
            r->Release();
            HRESULT hr = sc3->Present(1, 0);
            if (FAILED(hr)) { printf("FAIL: D3D12 Present %#lx\n", (unsigned long)hr); fails++; break; }
            MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        }
        long long c1 = hook ? hook(0) & 0xFFFFFFFF : -1;
        printf("d3d12: %d frames presented, %lld copied into the window\n", frames, c1 - c0);
        if (hook && c0 >= 0) CHECK(c1 - c0 == frames);   /* every present reached the window */
        /* review 107 R2-L1: a format change remakes the window swapchain (a copy needs one format); R2-L2: a failed
         * resize leaves no buffers and Present refuses, a good one after it works again */
        long long m0 = hook ? hook(2) : -1;
        d3d12_idle(dev, q);
        CHECK_HR(sc3->ResizeBuffers(0, 0, 0, DXGI_FORMAT_R10G10B10A2_UNORM, 0), S_OK);
        CHECK_HR(sc3->Present(1, 0), S_OK);
        if (hook && m0 >= 0) CHECK(hook(2) == m0 + 1);
        CHECK_HR(sc3->Present(1, 0), S_OK);
        if (hook && m0 >= 0) CHECK(hook(2) == m0 + 1);   /* same format: kept */
        d3d12_idle(dev, q);
        if (m0 >= 0) hook(101);   /* the second buffer cannot be made */
        CHECK(m0 < 0 || FAILED(sc3->ResizeBuffers(0, 0, 0, DXGI_FORMAT_UNKNOWN, 0)));
        ID3D12Resource *r0 = (ID3D12Resource *)1;
        if (m0 >= 0) CHECK(FAILED(sc3->GetBuffer(0, __uuidof(ID3D12Resource), (void **)&r0)) && r0 == NULL);
        long long c3 = hook ? hook(0) & 0xFFFFFFFF : -1;
        if (m0 >= 0) CHECK_HR(sc3->Present(1, 0), DXGI_ERROR_INVALID_CALL);
        if (hook && c0 >= 0) CHECK((hook(0) & 0xFFFFFFFF) == c3);
        CHECK_HR(sc3->ResizeBuffers(0, 400, 300, DXGI_FORMAT_R8G8B8A8_UNORM, 0), S_OK);
        CHECK(sc3->GetCurrentBackBufferIndex() == 0);
        CHECK_HR(sc3->Present(1, 0), S_OK);
        if (hook && c0 >= 0) CHECK((hook(0) & 0xFFFFFFFF) == c3 + 1);
        if (hook && m0 >= 0) CHECK(hook(2) == m0 + 2);
        const char *hold = getenv("DCOMP12_HOLD");
        if (hold) { printf("DCOMP12 SHOWN\n"); pump((DWORD)atoi(hold)); }
        CHECK_HR(t->SetRoot(NULL), S_OK);
        CHECK_HR(dc->Commit(), S_OK);
        long long c2 = hook ? hook(0) & 0xFFFFFFFF : -1;
        CHECK_HR(sc3->Present(0, 0), S_OK);   /* shown nowhere any more: nothing copied */
        if (hook && c0 >= 0) CHECK((hook(0) & 0xFFFFFFFF) == c2);
    }
    if (v) v->Release();
    if (t) t->Release();
    d3d12_idle(dev, q);
    sc3->Release(); sc->Release();
    DestroyWindow(w);
    heap->Release(); cl->Release(); ca->Release(); q->Release();
    dev->Release();
}
static long long (WINAPI *hook_fn)(int);
static bool hooks()   /* without the test hooks nothing composed can be seen */
{
    const bool on = hook_fn && hook_fn(0) >= 0;
    CHECK(on || !test_hooks_on());
    return on;
}
/* what main made for all parts */
static HWND g_w, g_w2;
static ID3D11Device *g_dev; static ID3D11DeviceContext *g_ctx; static IDXGIFactory2 *g_fac; static IDCompositionDesktopDevice *g_d; static DXGI_SWAP_CHAIN_DESC1 g_sd;

/* ---- what is composed, read back from Titania's copy of the last composed frame (test hook) */
static bool near_px(int x, int y, unsigned want, int tol, int line)
{
    long long v = hook_fn(0x40000000 | y << 14 | x);
    for (int i = 0; i < 24; i += 8) if (v < 0 || abs((int)(v >> i & 255) - (int)(want >> i & 255)) > tol) {
        printf("FAIL line %d: pixel %d,%d is %06llx, want %06x\n", line, x, y, v & 0xFFFFFF, want); fails++;
        return false;
    }
    return true;
}
#define PX(x, y, want) near_px(x, y, want, 3, __LINE__)
static const float NAN_ = __builtin_nanf(""), INF_ = __builtin_inff();
struct Shown {   /* a window of 400x300 (black) and its tree: a 100x60 visual v (white with a red left half) under root */
    ID3D11Device *dev; ID3D11DeviceContext *ctx; IDCompositionDesktopDevice *d;
    HWND w; IDCompositionTarget *t; IDCompositionVisual2 *root, *v; IDCompositionSurface *s;
    IDCompositionSurface *surface(int w_, int h_, float r, float g, float b, int redw = 0)
    {
        IDCompositionSurface *o = NULL; ID3D11Texture2D *tex = NULL; POINT off;
        CHECK_HR(d->CreateSurface(w_, h_, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &o), S_OK);
        if (!o) ExitProcess(1);
        CHECK_HR(o->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
        if (tex) {
            clear(dev, ctx, tex, r, g, b);
            if (redw) { unsigned *p = (unsigned *)malloc(redw * h_ * 4); for (int i = 0; i < redw * h_; i++) p[i] = 0xFFFF0000; D3D11_BOX bx = { 0, 0, 0, (UINT)redw, (UINT)h_, 1 }; ctx->UpdateSubresource(tex, 0, &bx, p, redw * 4, 0); free(p); }
            tex->Release();
        }
        CHECK_HR(o->EndDraw(), S_OK);
        return o;
    }
    bool open(ID3D11Device *dev_, ID3D11DeviceContext *ctx_, IDCompositionDesktopDevice *d_)
    {
        dev = dev_; ctx = ctx_; d = d_; t = NULL; root = v = NULL;
        RECT rr = { 0, 0, 400, 300 }; AdjustWindowRect(&rr, WS_OVERLAPPEDWINDOW, FALSE);
        w = CreateWindowW(L"dcomptest", L"objects", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 60, 60, rr.right - rr.left, rr.bottom - rr.top, NULL, NULL, GetModuleHandleW(NULL), NULL);
        pump(100);
        CHECK_HR(d->CreateTargetForHwnd(w, TRUE, &t), S_OK);
        CHECK_HR(d->CreateVisual(&root), S_OK); CHECK_HR(d->CreateVisual(&v), S_OK);
        if (!t || !root || !v) { fails++; return false; }
        s = surface(100, 60, 1, 1, 1, 50);
        CHECK_HR(v->SetContent(s), S_OK);
        CHECK_HR(root->AddVisual(v, FALSE, NULL), S_OK);
        CHECK_HR(t->SetRoot(root), S_OK);
        hook_fn(3);
        return true;
    }
    void close()
    {
        hook_fn(4);
        CHECK_HR(t->SetRoot(NULL), S_OK);
        CHECK_HR(d->Commit(), S_OK);
        t->Release(); root->Release(); v->Release(); s->Release();
        DestroyWindow(w);
    }
};
/* IDCompositionTransform objects: what they take, and where a visual ends up with them */
static void test_transforms(Shown &o, IDCompositionDesktopDevice *other)
{
    IDCompositionDesktopDevice *d = o.d; IDCompositionVisual2 *v = o.v;
    IDCompositionTranslateTransform *tr = NULL; IDCompositionScaleTransform *sc = NULL; IDCompositionRotateTransform *ro = NULL;
    IDCompositionSkewTransform *sk = NULL; IDCompositionMatrixTransform *mx = NULL, *mx2 = NULL;
    CHECK_HR(d->CreateTranslateTransform(NULL), E_INVALIDARG);
    CHECK_HR(d->CreateTranslateTransform(&tr), S_OK); CHECK_HR(d->CreateScaleTransform(&sc), S_OK); CHECK_HR(d->CreateRotateTransform(&ro), S_OK);
    CHECK_HR(d->CreateSkewTransform(&sk), S_OK); CHECK_HR(d->CreateMatrixTransform(&mx), S_OK); CHECK_HR(other->CreateMatrixTransform(&mx2), S_OK);
    if (!tr || !sc || !ro || !sk || !mx || !mx2) return;
    /* a transform is an effect, a 3D transform and a 2D one, but no other kind */
    IUnknown *q = NULL;
    CHECK_HR(tr->QueryInterface(__uuidof(IDCompositionTransform), (void **)&q), S_OK); if (q) q->Release();
    CHECK_HR(tr->QueryInterface(__uuidof(IDCompositionEffect), (void **)&q), S_OK); if (q) q->Release();
    CHECK_HR(tr->QueryInterface(__uuidof(IDCompositionTransform3D), (void **)&q), S_OK); if (q) q->Release();
    CHECK_HR(tr->QueryInterface(__uuidof(IDCompositionScaleTransform), (void **)&q), E_NOINTERFACE);
    CHECK(q == NULL);
    /* values: no NaN, no infinity; matrix elements in range */
    CHECK_HR(tr->SetOffsetX(NAN_), E_INVALIDARG); CHECK_HR(sc->SetScaleY(INF_), E_INVALIDARG); CHECK_HR(ro->SetAngle(-INF_), E_INVALIDARG);
    CHECK_HR(v->SetOffsetX(NAN_), E_INVALIDARG);
    D2D_MATRIX_3X2_F bad = { { { 1, 0, 0, NAN_, 0, 0 } } };
    CHECK_HR(mx->SetMatrix(bad), E_INVALIDARG); CHECK_HR(v->SetTransform(bad), E_INVALIDARG);
    CHECK_HR(mx->SetMatrixElement(3, 0, 1.0f), E_INVALIDARG); CHECK_HR(mx->SetMatrixElement(0, 2, 1.0f), E_INVALIDARG); CHECK_HR(mx->SetMatrixElement(-1, 0, 1.0f), E_INVALIDARG);
    /* objects: another device's, or no transform at all */
    CHECK_HR(v->SetTransform(mx2), E_INVALIDARG);
    CHECK_HR(v->SetTransform((IDCompositionTransform *)v), E_INVALIDARG);
    IDCompositionTransform *g = (IDCompositionTransform *)1, *g2 = NULL;
    IDCompositionTransform *in[3] = { sc, NULL, tr };
    CHECK_HR(d->CreateTransformGroup(in, 3, &g), E_INVALIDARG);
    CHECK(g == NULL);
    in[1] = mx2; CHECK_HR(d->CreateTransformGroup(in, 3, &g), E_INVALIDARG);
    CHECK_HR(d->CreateTransformGroup(NULL, 1, &g), E_INVALIDARG);
    CHECK_HR(d->CreateTransformGroup(in, 1, NULL), E_INVALIDARG);

    /* plain translation; nothing changes before the Commit */
    CHECK_HR(tr->SetOffsetX(30.0f), S_OK); CHECK_HR(tr->SetOffsetY(40.0f), S_OK);
    CHECK_HR(v->SetTransform(tr), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(30, 40, 0xFF0000); PX(79, 99, 0xFF0000); PX(80, 99, 0xFFFFFF); PX(129, 99, 0xFFFFFF); PX(130, 99, 0); PX(29, 40, 0); PX(30, 100, 0);
    long long n0 = hook_fn(0) & 0xFFFFFFFF;
    CHECK_HR(tr->SetOffsetX(200.0f), S_OK);   /* the visual uses it: the next Commit shows it */
    PX(30, 40, 0xFF0000);
    CHECK((hook_fn(0) & 0xFFFFFFFF) == n0);
    CHECK_HR(d->Commit(), S_OK);
    PX(30, 40, 0); PX(200, 40, 0xFF0000); PX(299, 99, 0xFFFFFF); PX(300, 99, 0);
    /* the offset comes after the transform */
    CHECK_HR(sc->SetScaleX(2.0f), S_OK); CHECK_HR(sc->SetScaleY(0.5f), S_OK); CHECK_HR(sc->SetCenterX(50.0f), S_OK); CHECK_HR(sc->SetCenterY(30.0f), S_OK);
    CHECK_HR(v->SetTransform(sc), S_OK); CHECK_HR(v->SetOffsetX(100.0f), S_OK); CHECK_HR(v->SetOffsetY(50.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);   /* 100x60 about 50,30: -50..150 x 15..45, moved by 100,50 */
    PX(52, 67, 0xFF0000); PX(145, 92, 0xFF0000); PX(155, 92, 0xFFFFFF); PX(247, 67, 0xFFFFFF); PX(48, 80, 0); PX(252, 80, 0); PX(100, 62, 0); PX(100, 97, 0);
    /* 90 degrees clockwise about the visual's corner: x goes down, y to the left */
    CHECK_HR(ro->SetAngle(90.0f), S_OK);
    CHECK_HR(v->SetTransform(ro), S_OK); CHECK_HR(v->SetOffsetX(200.0f), S_OK); CHECK_HR(v->SetOffsetY(100.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(199, 100, 0xFF0000); PX(140, 145, 0xFF0000); PX(140, 155, 0xFFFFFF); PX(199, 199, 0xFFFFFF); PX(199, 200, 0); PX(139, 120, 0); PX(200, 120, 0);
    /* skew: x moves by tan(45) * y */
    CHECK_HR(sk->SetAngleX(45.0f), S_OK);
    CHECK_HR(v->SetTransform(sk), S_OK); CHECK_HR(v->SetOffsetX(0.0f), S_OK); CHECK_HR(v->SetOffsetY(0.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(3, 1, 0xFF0000); PX(3, 10, 0); PX(98, 10, 0xFFFFFF); PX(108, 10, 0xFFFFFF); PX(112, 10, 0); PX(45, 50, 0); PX(55, 50, 0xFF0000); PX(148, 50, 0xFFFFFF);
    /* a matrix and its elements */
    D2D_MATRIX_3X2_F m = { { { 1, 0, 0, 1, 10, 20 } } };
    CHECK_HR(mx->SetMatrix(m), S_OK); CHECK_HR(mx->SetMatrixElement(2, 0, 250.0f), S_OK);
    CHECK_HR(v->SetTransform(mx), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(250, 20, 0xFF0000); PX(349, 79, 0xFFFFFF); PX(249, 20, 0); PX(250, 19, 0);
    /* a group applies its members in their order: scaled by 2 about 0,0, then moved by 100,0; members may repeat */
    CHECK_HR(sc->SetScaleY(2.0f), S_OK); CHECK_HR(sc->SetCenterX(0.0f), S_OK); CHECK_HR(sc->SetCenterY(0.0f), S_OK);
    CHECK_HR(tr->SetOffsetX(50.0f), S_OK); CHECK_HR(tr->SetOffsetY(0.0f), S_OK);
    IDCompositionTransform *in2[3] = { sc, tr, tr };
    CHECK_HR(d->CreateTransformGroup(in2, 3, &g), S_OK);
    CHECK_HR(v->SetTransform(g), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(102, 2, 0xFF0000); PX(198, 118, 0xFF0000); PX(202, 2, 0xFFFFFF); PX(298, 118, 0xFFFFFF); PX(98, 2, 0); PX(302, 2, 0); PX(102, 122, 0);
    CHECK_HR(tr->SetOffsetX(25.0f), S_OK);   /* a member's change reaches the group */
    tr->Release(); sc->Release();            /* (the group keeps its members) */
    CHECK_HR(d->Commit(), S_OK);
    PX(52, 2, 0xFF0000); PX(252, 2, 0);
    /* groups of groups, each the same one twice: 2^60 paths to one object, one matrix each */
    CHECK_HR(ro->SetAngle(0.0f), S_OK);
    g2 = ro; g2->AddRef();
    for (int i = 0; i < 60 && g2; i++) { IDCompositionTransform *two[2] = { g2, g2 }, *n = NULL; CHECK_HR(d->CreateTransformGroup(two, 2, &n), S_OK); g2->Release(); g2 = n; }
    CHECK_HR(v->SetTransform(g2), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(0, 0, 0xFF0000); PX(99, 59, 0xFFFFFF); PX(100, 59, 0);
    HRESULT hr = S_OK; int deep = 0;
    for (; deep < 5000 && hr == S_OK; deep++) { IDCompositionTransform *n = NULL; hr = d->CreateTransformGroup(&g2, 1, &n); if (n) { g2->Release(); g2 = n; } }
    CHECK(hr == E_INVALIDARG && deep < 5000);   /* nested without end: refused, no stack overflow */
    /* none: the identity again; the program's references were the last */
    CHECK_HR(v->SetTransform((IDCompositionTransform *)NULL), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(0, 0, 0xFF0000); PX(99, 59, 0xFFFFFF);
    CHECK(g2->Release() == 0); CHECK(g->Release() == 0); CHECK(ro->Release() == 0); CHECK(sk->Release() == 0); CHECK(mx->Release() == 0); CHECK(mx2->Release() == 0);
}
/* IDCompositionRectangleClip's rounded corners, and clips of rotated visuals (were their bounding boxes) */
static void test_clips(Shown &o)
{
    IDCompositionDesktopDevice *d = o.d; IDCompositionVisual2 *v = o.v;
    IDCompositionRectangleClip *c = NULL, *big = NULL;
    CHECK_HR(d->CreateRectangleClip(NULL), E_INVALIDARG);
    CHECK_HR(d->CreateRectangleClip(&c), S_OK); CHECK_HR(d->CreateRectangleClip(&big), S_OK);
    if (!c || !big) return;
    CHECK_HR(c->SetLeft(NAN_), E_INVALIDARG); CHECK_HR(c->SetTopRightRadiusY(INF_), E_INVALIDARG); CHECK_HR(c->SetBottomLeftRadiusX(-1.0f), E_INVALIDARG);
    D2D_RECT_F bad = { 0, 0, NAN_, 10 };
    CHECK_HR(v->SetClip(bad), E_INVALIDARG);
    /* 100x60 at 50,50: a circle of 20 at the top left, an ellipse of 30x15 at the top right, a square corner, a circle of 10 */
    CHECK_HR(c->SetLeft(0.0f), S_OK); CHECK_HR(c->SetTop(0.0f), S_OK); CHECK_HR(c->SetRight(100.0f), S_OK); CHECK_HR(c->SetBottom(60.0f), S_OK);
    CHECK_HR(c->SetTopLeftRadiusX(20.0f), S_OK); CHECK_HR(c->SetTopLeftRadiusY(20.0f), S_OK);
    CHECK_HR(c->SetTopRightRadiusX(30.0f), S_OK); CHECK_HR(c->SetTopRightRadiusY(15.0f), S_OK);
    CHECK_HR(c->SetBottomRightRadiusX(10.0f), S_OK); CHECK_HR(c->SetBottomRightRadiusY(10.0f), S_OK);
    CHECK_HR(v->SetOffsetX(50.0f), S_OK); CHECK_HR(v->SetOffsetY(50.0f), S_OK);
    CHECK_HR(v->SetClip(c), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(50, 50, 0); PX(55, 55, 0); PX(50, 60, 0); PX(56, 56, 0xFF0000); PX(50, 70, 0xFF0000); PX(70, 50, 0xFF0000);
    near_px(55, 56, 0xB00000, 14, __LINE__);   /* the edge is smooth: 0.69 of the pixel */
    PX(145, 55, 0); PX(140, 55, 0xFFFFFF); PX(149, 65, 0xFFFFFF); PX(119, 50, 0xFFFFFF);
    PX(50, 109, 0xFF0000); PX(149, 109, 0); PX(146, 106, 0xFFFFFF); PX(150, 80, 0); PX(100, 110, 0);
    /* a radius of one axis only is a square corner; the clip's changes show at the next Commit */
    CHECK_HR(c->SetTopLeftRadiusY(0.0f), S_OK);
    PX(50, 50, 0);
    CHECK_HR(d->Commit(), S_OK);
    PX(50, 50, 0xFF0000);
    /* too large radii shrink together: 100 in a 100x60 rectangle becomes 30 */
    CHECK_HR(c->SetTopLeftRadiusX(100.0f), S_OK); CHECK_HR(c->SetTopLeftRadiusY(100.0f), S_OK); CHECK_HR(c->SetTopRightRadiusX(100.0f), S_OK); CHECK_HR(c->SetTopRightRadiusY(100.0f), S_OK);
    CHECK_HR(c->SetBottomLeftRadiusX(100.0f), S_OK); CHECK_HR(c->SetBottomLeftRadiusY(100.0f), S_OK); CHECK_HR(c->SetBottomRightRadiusX(100.0f), S_OK); CHECK_HR(c->SetBottomRightRadiusY(100.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(50, 80, 0xFF0000); PX(55, 55, 0); PX(60, 60, 0xFF0000); PX(80, 50, 0xFF0000); PX(149, 80, 0xFFFFFF); PX(144, 104, 0);
    /* the parent's round clip cuts the child: the window's corner */
    CHECK_HR(v->SetClip((IDCompositionClip *)NULL), S_OK); CHECK_HR(v->SetOffsetX(0.0f), S_OK); CHECK_HR(v->SetOffsetY(0.0f), S_OK);
    CHECK_HR(big->SetLeft(0.0f), S_OK); CHECK_HR(big->SetTop(0.0f), S_OK);   /* the other sides: unbounded */
    CHECK_HR(big->SetTopLeftRadiusX(40.0f), S_OK); CHECK_HR(big->SetTopLeftRadiusY(40.0f), S_OK);
    CHECK_HR(o.root->SetClip(big), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(5, 5, 0); PX(13, 13, 0xFF0000); PX(0, 45, 0xFF0000); PX(99, 0, 0xFFFFFF); PX(99, 59, 0xFFFFFF);
    /* both: the child's own capsule as well */
    CHECK_HR(v->SetClip(c), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(5, 5, 0); PX(13, 13, 0xFF0000); PX(99, 0, 0); PX(99, 59, 0); PX(99, 30, 0xFFFFFF);
    CHECK_HR(o.root->SetClip((IDCompositionClip *)NULL), S_OK);
    /* a plain rectangle on a visual turned by 45 degrees: a diamond, not its bounding box */
    IDCompositionRotateTransform *ro = NULL;
    CHECK_HR(d->CreateRotateTransform(&ro), S_OK);
    if (!ro) return;
    CHECK_HR(ro->SetAngle(45.0f), S_OK); CHECK_HR(ro->SetCenterX(50.0f), S_OK); CHECK_HR(ro->SetCenterY(30.0f), S_OK);
    CHECK_HR(v->SetTransform(ro), S_OK); CHECK_HR(v->SetOffsetX(100.0f), S_OK); CHECK_HR(v->SetOffsetY(100.0f), S_OK);
    D2D_RECT_F mid = { 30, 10, 70, 50 };
    CHECK_HR(v->SetClip(mid), S_OK);
    CHECK_HR(d->Commit(), S_OK);   /* centre 150,130, the corners 28.3 from it */
    PX(160, 140, 0xFFFFFF); PX(140, 120, 0xFF0000); PX(168, 148, 0); PX(132, 112, 0); PX(150, 105, 0xFF0000); PX(150, 100, 0); PX(176, 130, 0xFFFFFF); PX(180, 130, 0);
    /* none: a plain copy again, no quad drawn */
    D2D_RECT_F back = { 60, 10, 20, 50 };   /* right of its right edge: empty, turned or not */
    CHECK_HR(v->SetClip(back), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    for (int x = 2; x < 400; x += 9) for (int y = 2; y < 300; y += 9) if (hook_fn(0x40000000 | y << 14 | x) & 0xFFFFFF) { printf("FAIL: a reversed clip shows %d,%d\n", x, y); fails++; x = 400; break; }
    CHECK_HR(v->SetTransform((IDCompositionTransform *)NULL), S_OK); CHECK_HR(v->SetOffsetX(0.0f), S_OK); CHECK_HR(v->SetOffsetY(0.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(40, 30, 0); PX(30, 20, 0); PX(70, 30, 0);
    CHECK_HR(v->SetClip((IDCompositionClip *)NULL), S_OK); CHECK_HR(v->SetTransform((IDCompositionTransform *)NULL), S_OK);
    CHECK_HR(v->SetOffsetX(0.0f), S_OK); CHECK_HR(v->SetOffsetY(0.0f), S_OK);
    long long q = hook_fn(0) >> 32;
    CHECK_HR(d->Commit(), S_OK);
    CHECK(hook_fn(0) >> 32 == q);
    PX(0, 0, 0xFF0000); PX(99, 59, 0xFFFFFF);
    CHECK(ro->Release() == 0); CHECK(c->Release() == 0); CHECK(big->Release() == 0);
}
/* ---- animations */
static LARGE_INTEGER qpc(double ahead = 0)
{
    LARGE_INTEGER n, f; QueryPerformanceCounter(&n); QueryPerformanceFrequency(&f);
    n.QuadPart += (LONGLONG)(ahead * f.QuadPart);
    return n;
}
static double seconds(LARGE_INTEGER a, LARGE_INTEGER b) { LARGE_INTEGER f; QueryPerformanceFrequency(&f); return (double)(b.QuadPart - a.QuadPart) / f.QuadPart; }
static long long frames() { return hook_fn(0) & 0xFFFFFFFF; }
/* where the first pixel that is not black stands in row y of the newest composed frame; -1: none */
static int left_edge(int y)
{
    hook_fn(6);
    int x = 0;
    while (x < 400 && (hook_fn(0x40000000 | y << 14 | x) & 0xFFFFFF) == 0) x++;
    long long v = hook_fn(0x40000000 | y << 14);
    hook_fn(3);
    return v < 0 || x == 400 ? -1 : x;
}
/* n more frames, however long a busy machine takes */
static bool more_frames(int n) { long long n0 = frames(); for (int ms = 0; ms < 10000 && frames() - n0 < n; ms += 10) pump(10); return frames() - n0 >= n; }
static bool animator_gone(int ms = 10000) { while (hook_fn(5) && ms > 0) { pump(10); ms -= 10; } return !hook_fn(5); }
static void test_animation_api(Shown &o, IDCompositionDesktopDevice *other)
{
    IDCompositionDesktopDevice *d = o.d; IDCompositionVisual2 *v = o.v;
    IDCompositionAnimation *a = NULL, *oa = NULL; IDCompositionRectangleClip *c = NULL; IDCompositionMatrixTransform *m = NULL;
    CHECK_HR(d->CreateAnimation(NULL), E_INVALIDARG);
    CHECK_HR(d->CreateAnimation(&a), S_OK); CHECK_HR(other->CreateAnimation(&oa), S_OK);
    CHECK_HR(d->CreateRectangleClip(&c), S_OK); CHECK_HR(d->CreateMatrixTransform(&m), S_OK);
    if (!a || !oa || !c || !m) return;
    CHECK_HR(v->SetOffsetX(a), E_INVALIDARG);      /* no segments: no value */
    CHECK_HR(a->AddRepeat(1.0, 0.5), E_INVALIDARG);   /* nothing to repeat */
    CHECK_HR(a->AddCubic(-1.0, 0, 0, 0, 0), E_INVALIDARG); CHECK_HR(a->AddCubic(NAN_, 0, 0, 0, 0), E_INVALIDARG); CHECK_HR(a->AddCubic(0, 0, INF_, 0, 0), E_INVALIDARG);
    CHECK_HR(a->AddSinusoidal(0, 0, 0, NAN_, 0), E_INVALIDARG); CHECK_HR(a->End(0, NAN_), E_INVALIDARG);
    CHECK_HR(a->AddCubic(1.0, 5, 0, 0, 0), S_OK);
    CHECK_HR(a->AddCubic(1.0, 5, 0, 0, 0), E_INVALIDARG); CHECK_HR(a->AddSinusoidal(0.5, 5, 0, 0, 0), E_INVALIDARG);   /* not after the last */
    CHECK_HR(a->AddRepeat(2.0, 0.0), E_INVALIDARG); CHECK_HR(a->AddRepeat(2.0, 2.5), E_INVALIDARG); CHECK_HR(a->AddRepeat(2.0, INF_), E_INVALIDARG);
    CHECK_HR(a->AddRepeat(2.0, 1.0), S_OK);
    CHECK_HR(a->End(1.5, 1), E_INVALIDARG); CHECK_HR(a->End(2.0, 1), S_OK);   /* the end may cut the last one to nothing */
    CHECK_HR(a->AddCubic(4.0, 0, 0, 0, 0), E_INVALIDARG);   /* it has ended */
    CHECK_HR(a->Reset(), S_OK);
    CHECK_HR(a->AddCubic(0.0, 0, 0, 0, 0), S_OK);
    CHECK_HR(oa->AddCubic(0.0, 0, 0, 0, 0), S_OK);
    /* every property takes one of its device's and nothing else */
    IDCompositionAnimation *none = NULL, *wrong = (IDCompositionAnimation *)c;
    for (IDCompositionAnimation *x : { none, oa, wrong }) {
        CHECK_HR(v->SetOffsetX(x), E_INVALIDARG); CHECK_HR(v->SetOffsetY(x), E_INVALIDARG);
        CHECK_HR(c->SetLeft(x), E_INVALIDARG); CHECK_HR(c->SetBottomRightRadiusY(x), E_INVALIDARG); CHECK_HR(m->SetMatrixElement(0, 0, x), E_INVALIDARG);
    }
    CHECK_HR(m->SetMatrixElement(3, 0, a), E_INVALIDARG);
    CHECK(a->Release() == 0); CHECK(oa->Release() == 0); CHECK(c->Release() == 0); CHECK(m->Release() == 0);
}
/* the values: animations whose begin time makes them constant by now, or that are checked against the clock */
static void test_animation(Shown &o)
{
    IDCompositionDesktopDevice *d = o.d; IDCompositionVisual2 *v = o.v;
    IDCompositionAnimation *a = NULL;
    CHECK_HR(d->CreateAnimation(&a), S_OK);
    if (!a) return;
    CHECK(hook_fn(5) == 0);   /* no thread while nothing is animated */
    /* ended long ago: the end's value; then a zero-frequency sine: its phase (90 degrees: bias + amplitude) */
    CHECK_HR(a->SetAbsoluteBeginTime(qpc(-10)), S_OK); CHECK_HR(a->AddCubic(0, 0, 100, 0, 0), S_OK); CHECK_HR(a->End(1.0, 77), S_OK);
    CHECK_HR(v->SetOffsetX(a), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(left_edge(10) == 77);
    CHECK(animator_gone());
    CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddSinusoidal(0, 100, 30, 0, 90), S_OK);
    CHECK_HR(v->SetOffsetX(a), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(left_edge(10) == 130);
    /* of length 0: the end's value at once */
    CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddCubic(0, 5, 10, 0, 0), S_OK); CHECK_HR(a->End(0, 42), S_OK);
    CHECK_HR(v->SetOffsetX(a), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(left_edge(10) == 42);
    CHECK(animator_gone());
    CHECK_HR(v->SetOffsetX(130.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    /* before its first segment an animation leaves the property where it was */
    CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddCubic(1000, 5, 0, 0, 0), S_OK);
    CHECK_HR(v->SetOffsetX(a), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(left_edge(10) == 130);
    long long n0 = frames();
    pump(150);
    CHECK(frames() == n0);   /* it waits for the segment: nothing to compose */

    /* 60 pixels a second for 1.5 s, to 100: nothing before the Commit, then on its way without any call of ours */
    CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddCubic(0, 10, 60, 0, 0), S_OK); CHECK_HR(a->End(1.5, 100), S_OK);
    CHECK_HR(v->SetOffsetX(a), S_OK);
    CHECK_HR(a->Reset(), S_OK);   /* the property has its copy */
    pump(50);
    CHECK(left_edge(10) == 130);
    DCOMPOSITION_FRAME_STATISTICS st; CHECK_HR(d->GetFrameStatistics(&st), S_OK);
    double rate = (double)st.currentCompositionRate.Numerator / st.currentCompositionRate.Denominator;
    n0 = frames();
    LARGE_INTEGER t0 = qpc();
    CHECK_HR(d->Commit(), S_OK);
    int last = 0, seen = 0;
    for (;;) {
        pump(100);
        double lo = seconds(t0, qpc());
        int x = left_edge(10);
        double hi = seconds(t0, qpc());
        if (hi > 1.3) break;
        /* a frame may be up to 1 s old here (a busy machine), or made for a refresh to come */
        if (x < 10 + 60 * (lo - 1) - 2 || x > 10 + 60 * (hi + 0.1) + 2 || x < last) { printf("FAIL line %d: at %.3f..%.3f s the visual stands at %d (before: %d)\n", __LINE__, lo, hi, x, last); fails++; }
        if (x > last) seen++;
        last = x;
    }
    CHECK(seen >= 1 || seconds(t0, qpc()) > 2);
    CHECK(animator_gone());
    double took = seconds(t0, qpc());
    long long n1 = frames();
    CHECK(left_edge(10) == 100);   /* the end's value */
    printf("animation: %lld frames in %.2f s at %.1f Hz\n", n1 - n0, took, rate);
    CHECK(n1 - n0 <= (long long)(took * rate) + 4 && n1 - n0 >= 3);   /* once per refresh at most */
    pump(200);
    CHECK(frames() == n1 && hook_fn(5) == 0);   /* over: no composing, no thread */
    CHECK_HR(v->SetOffsetX(0.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(a->Release() == 0);
}
static void test_animation_repeats(Shown &o)
{
    IDCompositionDesktopDevice *d = o.d; IDCompositionVisual2 *v = o.v;
    IDCompositionAnimation *a = NULL; long long n0;
    CHECK_HR(d->CreateAnimation(&a), S_OK);
    if (!a) return;
    /* a constant stretch composes nothing until its end; a transform's and a clip's properties */
    IDCompositionTranslateTransform *tr = NULL; IDCompositionTransform *g = NULL; IDCompositionRectangleClip *c = NULL;
    CHECK_HR(d->CreateTranslateTransform(&tr), S_OK); CHECK_HR(d->CreateRectangleClip(&c), S_OK);
    if (!tr || !c) return;
    IDCompositionTransform *two[2] = { tr, tr };
    CHECK_HR(d->CreateTransformGroup(two, 2, &g), S_OK);
    CHECK_HR(a->AddCubic(0, 20, 0, 0, 0), S_OK); CHECK_HR(a->End(0.6, 40), S_OK);
    CHECK_HR(tr->SetOffsetX(a), S_OK); CHECK_HR(v->SetOffsetX(0.0f), S_OK); CHECK_HR(v->SetTransform(g), S_OK);
    n0 = frames();
    CHECK_HR(d->Commit(), S_OK);
    CHECK(left_edge(10) == 40);   /* 20 twice */
    CHECK(animator_gone());
    CHECK(left_edge(10) == 80);
    CHECK(frames() - n0 <= 5);
    CHECK_HR(v->SetTransform((IDCompositionTransform *)NULL), S_OK);
    CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddCubic(0, 5, 20, 0, 0), S_OK); CHECK_HR(a->End(0.5, 30), S_OK);
    CHECK_HR(c->SetTop(0.0f), S_OK); CHECK_HR(c->SetLeft(a), S_OK); CHECK_HR(c->SetTopLeftRadiusX(a), S_OK); CHECK_HR(c->SetTopLeftRadiusY(a), S_OK);
    CHECK_HR(v->SetClip(c), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(animator_gone());
    PX(29, 40, 0); PX(30, 40, 0xFF0000); PX(33, 3, 0); PX(45, 10, 0xFF0000);   /* from 30, the corner round by 30 */
    CHECK_HR(v->SetClip((IDCompositionClip *)NULL), S_OK);

    /* a repeat goes on for good, within its piece; a number instead ends it */
    CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddCubic(0, 50, 200, 0, 0), S_OK); CHECK_HR(a->AddRepeat(0.25, 0.25), S_OK);
    CHECK_HR(v->SetOffsetX(a), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    pump(400);
    int lo = 400, hi = 0;
    for (int i = 0; i < 25; i++) { pump(23); int x = left_edge(10); if (x < lo) lo = x; if (x > hi) hi = x; }
    printf("repeat: %d..%d\n", lo, hi);
    CHECK(lo >= 50 && hi <= 100 && hi - lo >= 10);
    CHECK(hook_fn(5) == 1);
    CHECK_HR(v->SetOffsetX(60.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(animator_gone());
    CHECK(left_edge(10) == 60);
    CHECK_HR(v->SetOffsetX(0.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(g->Release() == 0); CHECK(tr->Release() == 0); CHECK(c->Release() == 0); CHECK(a->Release() == 0);
}
/* ---- effects: IDCompositionVisual3 (not in mingw's headers) */
struct Visual3 : IDCompositionVisualDebug {
    virtual HRESULT WINAPI SetDepthMode(int mode) = 0;
    virtual HRESULT WINAPI SetOffsetZ(IDCompositionAnimation *a) = 0;
    virtual HRESULT WINAPI SetOffsetZ(float v) = 0;
    virtual HRESULT WINAPI SetOpacity(IDCompositionAnimation *a) = 0;
    virtual HRESULT WINAPI SetOpacity(float v) = 0;
    virtual HRESULT WINAPI SetTransform3D(IDCompositionTransform3D *t) = 0;
    virtual HRESULT WINAPI SetTransform3D(const D3DMATRIX &m) = 0;
    virtual HRESULT WINAPI SetVisible(BOOL v) = 0;
};
static void test_effects(Shown &o, IDCompositionDesktopDevice *other)
{
    IDCompositionDesktopDevice *d = o.d; IDCompositionVisual2 *v = o.v; Visual3 *v3 = NULL;
    IDCompositionEffectGroup *g = NULL, *g2 = NULL, *og = NULL; IDCompositionAnimation *a = NULL;
    IDCompositionRotateTransform3D *ro = NULL; IDCompositionTranslateTransform3D *t1 = NULL, *t2 = NULL; IDCompositionMatrixTransform3D *mx = NULL; IDCompositionScaleTransform3D *sc = NULL;
    IDCompositionTransform3D *gr = (IDCompositionTransform3D *)1; IDCompositionTransform *flat = (IDCompositionTransform *)1; IUnknown *q = NULL;
    CHECK_HR(v->QueryInterface(IID_Visual3, (void **)&v3), S_OK);
    CHECK_HR(d->CreateEffectGroup(NULL), E_INVALIDARG);
    CHECK_HR(d->CreateEffectGroup(&g), S_OK); CHECK_HR(d->CreateEffectGroup(&g2), S_OK); CHECK_HR(other->CreateEffectGroup(&og), S_OK); CHECK_HR(d->CreateAnimation(&a), S_OK);
    CHECK_HR(d->CreateRotateTransform3D(&ro), S_OK); CHECK_HR(d->CreateTranslateTransform3D(&t1), S_OK); CHECK_HR(d->CreateTranslateTransform3D(&t2), S_OK);
    CHECK_HR(d->CreateMatrixTransform3D(&mx), S_OK); CHECK_HR(d->CreateScaleTransform3D(&sc), S_OK);
    if (!v3 || !g || !g2 || !og || !a || !ro || !t1 || !t2 || !mx || !sc) return;
    /* what is what: a group is an effect, a 3D transform is no 2D one */
    CHECK_HR(g->QueryInterface(__uuidof(IDCompositionEffect), (void **)&q), S_OK); if (q) q->Release();
    CHECK_HR(g->QueryInterface(__uuidof(IDCompositionTransform3D), (void **)&q), E_NOINTERFACE);
    CHECK_HR(ro->QueryInterface(__uuidof(IDCompositionTransform3D), (void **)&q), S_OK); if (q) q->Release();
    CHECK_HR(ro->QueryInterface(__uuidof(IDCompositionTransform), (void **)&q), E_NOINTERFACE);
    CHECK_HR(v->SetTransform((IDCompositionTransform *)(IUnknown *)ro), E_INVALIDARG);
    IDCompositionTransform *three = (IDCompositionTransform *)(IUnknown *)ro;
    CHECK_HR(d->CreateTransformGroup(&three, 1, &flat), E_INVALIDARG); CHECK(flat == NULL);
    IDCompositionTransform3D *nul = NULL;
    CHECK_HR(d->CreateTransform3DGroup(&nul, 1, &gr), E_INVALIDARG); CHECK(gr == NULL);
    /* another device's, or no effect; values */
    CHECK_HR(v->SetEffect(og), E_INVALIDARG); CHECK_HR(v->SetEffect((IDCompositionEffect *)v), E_INVALIDARG); CHECK_HR(g->SetTransform3D((IDCompositionTransform3D *)g2), E_INVALIDARG);
    CHECK_HR(g->SetOpacity(NAN_), E_INVALIDARG); CHECK_HR(g->SetOpacity((IDCompositionAnimation *)NULL), E_INVALIDARG);
    CHECK_HR(v3->SetOpacity(INF_), E_INVALIDARG); CHECK_HR(v3->SetOffsetZ(NAN_), E_INVALIDARG); CHECK_HR(ro->SetAxisX(NAN_), E_INVALIDARG);
    CHECK_HR(mx->SetMatrixElement(4, 0, 1.0f), E_INVALIDARG); CHECK_HR(mx->SetMatrixElement(0, 4, 1.0f), E_INVALIDARG);
    D3DMATRIX p = {}; p._11 = p._22 = p._33 = p._44 = 1; p._34 = INF_;
    CHECK_HR(mx->SetMatrix(p), E_INVALIDARG); CHECK_HR(v3->SetTransform3D(p), E_INVALIDARG);
    CHECK_HR(v->SetOpacityMode((DCOMPOSITION_OPACITY_MODE)5), E_INVALIDARG); CHECK_HR(v->SetBackFaceVisibility((DCOMPOSITION_BACKFACE_VISIBILITY)5), E_INVALIDARG);
    CHECK_HR(v->SetBorderMode(DCOMPOSITION_BORDER_MODE_INHERIT), S_OK);

    /* opacity: the group's, the visual's own, and both */
    CHECK_HR(g->SetOpacity(0.5f), S_OK); CHECK_HR(v->SetEffect(g), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(10, 10, 0x800000); PX(90, 10, 0x808080);
    CHECK_HR(v3->SetOpacity(0.5f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(10, 10, 0x400000); PX(90, 10, 0x404040);
    CHECK_HR(v3->SetOpacity(1.0f), S_OK); CHECK_HR(v->SetEffect(NULL), S_OK);
    /* a subtree fades as one picture: the blue square hides the red below it at half opacity too */
    IDCompositionSurface *blue = o.surface(40, 40, 0, 0, 1), *green = o.surface(20, 20, 0, 1, 0);
    IDCompositionVisual2 *kid = NULL, *side = NULL;
    CHECK_HR(d->CreateVisual(&kid), S_OK); CHECK_HR(d->CreateVisual(&side), S_OK);
    if (!kid || !side) return;
    CHECK_HR(kid->SetContent(blue), S_OK); CHECK_HR(kid->SetOffsetX(10.0f), S_OK); CHECK_HR(kid->SetOffsetY(10.0f), S_OK); CHECK_HR(v->AddVisual(kid, FALSE, NULL), S_OK);
    CHECK_HR(side->SetContent(green), S_OK); CHECK_HR(side->SetOffsetX(200.0f), S_OK); CHECK_HR(o.root->AddVisual(side, FALSE, NULL), S_OK);
    CHECK_HR(v->SetEffect(g), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(5, 5, 0x800000); PX(20, 20, 0x000080); PX(90, 20, 0x808080); PX(210, 10, 0x00FF00); PX(150, 10, 0);
    /* faded groups within a faded group */
    CHECK_HR(g2->SetOpacity(0.5f), S_OK); CHECK_HR(o.root->SetEffect(g2), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(5, 5, 0x400000); PX(20, 20, 0x000040); PX(210, 10, 0x008000);
    CHECK_HR(o.root->SetEffect(NULL), S_OK);
    /* DCOMPOSITION_OPACITY_MODE_MULTIPLY: each part by itself, the red shines through the blue */
    CHECK_HR(v->SetOpacityMode(DCOMPOSITION_OPACITY_MODE_MULTIPLY), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(5, 5, 0x800000); PX(20, 20, 0x400080);
    CHECK_HR(v->SetOpacityMode(DCOMPOSITION_OPACITY_MODE_INHERIT), S_OK);
    /* more groups within each other than there are layers: faded all the same */
    IDCompositionVisual2 *chain[12] = {}, *up = kid;
    CHECK_HR(g2->SetOpacity(0.9f), S_OK);
    for (IDCompositionVisual2 *&c : chain) { CHECK_HR(d->CreateVisual(&c), S_OK); if (!c) return; CHECK_HR(c->SetContent(green), S_OK); CHECK_HR(c->SetEffect(g2), S_OK); CHECK_HR(up->AddVisual(c, FALSE, NULL), S_OK); up = c; }
    CHECK_HR(d->Commit(), S_OK);
    PX(45, 45, 0x000080); PX(5, 5, 0x800000);
    CHECK_HR(kid->RemoveAllVisuals(), S_OK);
    for (int i = 0; i < 11; i++) { CHECK_HR(chain[i]->RemoveVisual(chain[i + 1]), S_OK); }
    for (IDCompositionVisual2 *c : chain) CHECK(c->Release() == 0);
    /* opacity 0 shows nothing of the subtree */
    CHECK_HR(g->SetOpacity(0.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(5, 5, 0); PX(20, 20, 0); PX(210, 10, 0x00FF00);
    /* animated, to a half */
    CHECK_HR(a->AddCubic(0, 1, -1, 0, 0), S_OK); CHECK_HR(a->End(0.3, 0.5f), S_OK);
    CHECK_HR(g->SetOpacity(a), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(animator_gone());
    PX(5, 5, 0x800000); PX(20, 20, 0x000080);
    CHECK_HR(v->RemoveVisual(kid), S_OK); CHECK_HR(o.root->RemoveVisual(side), S_OK); CHECK_HR(g->SetOpacity(1.0f), S_OK);

    /* 3D: turned by 60 degrees about the upright axis through its middle: half as wide */
    CHECK_HR(ro->SetAxisX(0.0f), S_OK); CHECK_HR(ro->SetAxisY(1.0f), S_OK); CHECK_HR(ro->SetAxisZ(0.0f), S_OK); CHECK_HR(ro->SetCenterX(50.0f), S_OK); CHECK_HR(ro->SetAngle(60.0f), S_OK);
    CHECK_HR(g->SetTransform3D(ro), S_OK); CHECK_HR(v->SetOffsetX(100.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(127, 30, 0xFF0000); PX(147, 30, 0xFF0000); PX(152, 30, 0xFFFFFF); PX(172, 30, 0xFFFFFF); PX(122, 30, 0); PX(178, 30, 0); PX(150, 61, 0);
    /* half a turn: the back, mirrored; hidden when asked, but not a mirroring scale */
    CHECK_HR(ro->SetAngle(180.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(105, 30, 0xFFFFFF); PX(195, 30, 0xFF0000);
    CHECK_HR(v->SetBackFaceVisibility(DCOMPOSITION_BACKFACE_VISIBILITY_HIDDEN), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(105, 30, 0); PX(195, 30, 0);
    CHECK_HR(sc->SetScaleX(-1.0f), S_OK); CHECK_HR(sc->SetCenterX(50.0f), S_OK); CHECK_HR(g->SetTransform3D(sc), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(105, 30, 0xFFFFFF); PX(195, 30, 0xFF0000);
    CHECK_HR(v->SetBackFaceVisibility(DCOMPOSITION_BACKFACE_VISIBILITY_INHERIT), S_OK);
    /* perspective, a viewer 100 away: the near (left) edge is 106 tall at x = 106, the far one 42 tall at 167 */
    CHECK_HR(ro->SetCenterX(0.0f), S_OK); CHECK_HR(ro->SetAngle(60.0f), S_OK);
    CHECK_HR(t1->SetOffsetX(-50.0f), S_OK); CHECK_HR(t1->SetOffsetY(-30.0f), S_OK); CHECK_HR(t2->SetOffsetX(150.0f), S_OK); CHECK_HR(t2->SetOffsetY(130.0f), S_OK);
    p._34 = -1 / 100.0f;
    CHECK_HR(mx->SetMatrix(p), S_OK);
    IDCompositionTransform3D *in[4] = { t1, ro, mx, t2 };
    CHECK_HR(d->CreateTransform3DGroup(in, 4, &gr), S_OK);
    CHECK_HR(v->SetEffect(gr), S_OK); CHECK_HR(v->SetOffsetX(0.0f), S_OK);   /* a transform by itself is an effect too */
    CHECK_HR(d->Commit(), S_OK);
    PX(110, 84, 0xFF0000); PX(110, 74, 0); PX(110, 176, 0xFF0000); PX(165, 112, 0xFFFFFF); PX(165, 103, 0); PX(147, 130, 0xFF0000); PX(153, 130, 0xFFFFFF); PX(103, 130, 0); PX(170, 130, 0);
    /* clips go with it */
    D2D_RECT_F half = { 0, 0, 50, 60 };
    CHECK_HR(v->SetClip(half), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(147, 130, 0xFF0000); PX(153, 130, 0); PX(110, 84, 0xFF0000);
    CHECK_HR(v->SetClip((IDCompositionClip *)NULL), S_OK);
    /* a viewer 20 away: the near part is behind him, the rest reaches the window's edge */
    CHECK_HR(mx->SetMatrixElement(2, 3, -1 / 20.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(155, 130, 0xFFFFFF); PX(160, 130, 0); PX(50, 130, 0xFF0000); PX(2, 130, 0xFF0000);
    /* seen edge-on: nothing */
    CHECK_HR(ro->SetAngle(90.0f), S_OK); CHECK_HR(mx->SetMatrixElement(2, 3, 0.0f), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(140, 130, 0); PX(160, 130, 0);
    /* IDCompositionVisual3's own 3D transform: an object, a matrix */
    CHECK_HR(v->SetEffect(NULL), S_OK); CHECK_HR(v3->SetTransform3D(t2), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(150, 130, 0xFF0000); PX(249, 189, 0xFFFFFF); PX(149, 130, 0);
    p._34 = 0; p._14 = 0.01f; p._41 = 20;   /* w = 1 + x / 100: the right edge at (100 + 20) / 2, half as tall */
    CHECK_HR(v3->SetTransform3D(p), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(21, 50, 0xFF0000); PX(17, 10, 0); PX(58, 10, 0xFFFFFF); PX(58, 40, 0); PX(64, 10, 0);
    CHECK_HR(v3->SetTransform3D((IDCompositionTransform3D *)NULL), S_OK);
    /* an animated angle, over half a turn */
    CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddCubic(0, 0, 600, 0, 0), S_OK); CHECK_HR(a->End(0.3, 180), S_OK);
    CHECK_HR(ro->SetAngle(a), S_OK); CHECK_HR(ro->SetCenterX(50.0f), S_OK); CHECK_HR(g->SetTransform3D(ro), S_OK); CHECK_HR(v->SetEffect(g), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    CHECK(animator_gone());
    PX(5, 30, 0xFFFFFF); PX(95, 30, 0xFF0000);
    CHECK_HR(v->SetEffect(NULL), S_OK);
    long long n = hook_fn(0) >> 32;
    CHECK_HR(d->Commit(), S_OK);
    PX(5, 30, 0xFF0000);
    CHECK(hook_fn(0) >> 32 == n);   /* a plain copy again */
    v3->Release(); blue->Release(); green->Release(); kid->Release(); side->Release();
    CHECK(gr->Release() == 0); CHECK(g->Release() == 0); CHECK(g2->Release() == 0); CHECK(og->Release() == 0); CHECK(a->Release() == 0);
    CHECK(ro->Release() == 0); CHECK(t1->Release() == 0); CHECK(t2->Release() == 0); CHECK(mx->Release() == 0); CHECK(sc->Release() == 0);
}
/* ---- surface factories, IDCompositionSurface::Scroll */
static void test_surfaces(Shown &o)
{
    IDCompositionDesktopDevice *d = o.d; IDCompositionSurfaceFactory *f = (IDCompositionSurfaceFactory *)1; IDCompositionSurface *s = (IDCompositionSurface *)1; IDCompositionVirtualSurface *vs = NULL;
    CHECK_HR(d->CreateSurfaceFactory(NULL, &f), E_INVALIDARG); CHECK(f == NULL);
    CHECK_HR(d->CreateSurfaceFactory(o.ctx, &f), E_INVALIDARG);   /* no rendering device */
    CHECK_HR(d->CreateSurfaceFactory(o.dev, NULL), E_INVALIDARG);
    /* a composition device without a rendering device gets its surfaces from a factory */
    IDCompositionDesktopDevice *bare = NULL; IDCompositionSurfaceFactory *bf = NULL; ID3D11Texture2D *tex = NULL; POINT off;
    CHECK_HR(DCompositionCreateDevice2(NULL, __uuidof(IDCompositionDesktopDevice), (void **)&bare), S_OK);
    if (bare) {
        CHECK_HR(bare->CreateSurfaceFactory(o.dev, &bf), S_OK);
        if (!bf) return;
        CHECK_HR(bf->CreateSurface(0, 8, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &s), E_INVALIDARG); CHECK(s == NULL);
        CHECK_HR(bf->CreateSurface(8, 8, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &s), S_OK);
        CHECK_HR(bf->CreateVirtualSurface(0, 0, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &vs), S_OK);
        CHECK(bf->Release() == 0);   /* its surfaces live on */
        if (vs) { CHECK_HR(vs->Scroll(NULL, NULL, 1, 1), S_OK); /* (no pixels) */ CHECK_HR(vs->Resize(16, 16), S_OK); vs->Release(); }
        if (s) {
            ID3D11Device *got = NULL;
            CHECK_HR(s->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
            if (tex) { tex->GetDevice(&got); CHECK(got == o.dev); if (got) got->Release(); tex->Release(); }
            CHECK_HR(s->EndDraw(), S_OK);
            CHECK_HR(o.v->SetContent(s), E_INVALIDARG);   /* still another composition device's */
            s->Release();
        }
        CHECK(bare->Release() == 0);
    }
    CHECK_HR(d->CreateSurfaceFactory(o.dev, &f), S_OK);
    if (!f) return;
    CHECK_HR(f->CreateSurface(100, 60, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &s), S_OK);
    CHECK(f->Release() == 0);
    if (!s) return;
    CHECK_HR(s->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
    if (tex) { clear(o.dev, o.ctx, tex, 0, 1, 0); tex->Release(); }
    CHECK_HR(s->Scroll(NULL, NULL, 1, 0), DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED_);
    CHECK_HR(s->EndDraw(), S_OK);
    CHECK_HR(o.v->SetContent(s), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(50, 30, 0x00FF00);
    CHECK_HR(o.v->SetContent(o.s), S_OK);
    s->Release();
    /* the red half (0..49) and the white one: everything 30 to the right, what is uncovered stays; parts overlap */
    CHECK_HR(o.s->Scroll(NULL, NULL, 30, 0), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(0, 5, 0xFF0000); PX(79, 5, 0xFF0000); PX(80, 5, 0xFFFFFF); PX(99, 59, 0xFFFFFF);
    /* a piece: white 80..99 x 0..19 by -80,+20, seen only where x < 10 */
    RECT from = { 80, -5, 500, 20 }, in = { -100, 0, 10, 100 }, none = { 10, 10, 10, 10 };
    CHECK_HR(o.s->Scroll(&from, &in, -80, 20), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    PX(0, 20, 0xFFFFFF); PX(9, 39, 0xFFFFFF); PX(10, 30, 0xFF0000); PX(5, 19, 0xFF0000); PX(5, 40, 0xFF0000); PX(85, 5, 0xFFFFFF);
    /* nothing to move: no change, also with offsets far outside */
    CHECK_HR(o.s->Scroll(&none, NULL, 5, 5), S_OK); CHECK_HR(o.s->Scroll(NULL, &none, 5, 5), S_OK); CHECK_HR(o.s->Scroll(NULL, NULL, 0x7FFFFFFF, -0x7FFFFFFF - 1), S_OK);
    long long n = frames();
    CHECK_HR(d->Commit(), S_OK);
    CHECK(frames() == n);
}
/* an unprotected device whose program goes on drawing while the animator composes, and Commits inside Enter/Leave (a
 * lock order inversion would hang here); a single-threaded device has no animator */
static void test_animation_threads(UINT flags)
{
    ID3D11Device *dev = NULL; ID3D11DeviceContext *ctx = NULL; IDCompositionDesktopDevice *d = NULL; Shown o; IDCompositionAnimation *a = NULL; ID3D11Multithread *mt = NULL;
    CHECK_HR(D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT | flags, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx), S_OK);
    if (!dev) return;
    CHECK_HR(DCompositionCreateDevice2(dev, __uuidof(IDCompositionDesktopDevice), (void **)&d), S_OK);
    if (!d || !o.open(dev, ctx, d)) return;
    CHECK_HR(d->CreateAnimation(&a), S_OK);
    CHECK_HR(a->AddCubic(0, 0, 100, 0, 0), S_OK);
    if (flags & D3D11_CREATE_DEVICE_SINGLETHREADED) CHECK_HR(a->End(3.0, 300), S_OK);
    else CHECK_HR(a->AddRepeat(1.0, 1.0), S_OK);
    CHECK_HR(o.v->SetOffsetX(a), S_OK);
    ctx->QueryInterface(__uuidof(ID3D11Multithread), (void **)&mt);
    CHECK(mt && !mt->GetMultithreadProtected());
    CHECK_HR(d->Commit(), S_OK);
    if (flags & D3D11_CREATE_DEVICE_SINGLETHREADED) {
        CHECK(hook_fn(5) == 0 && !mt->GetMultithreadProtected());
        long long n = frames();
        pump(300);
        CHECK(frames() == n);          /* nobody else may touch the device ... */
        CHECK(left_edge(10) < 30);
        CHECK_HR(d->Commit(), S_OK);   /* ... and every Commit shows the value of the moment */
        CHECK(frames() == n + 1);
        CHECK(left_edge(10) >= 25);
    } else {
        CHECK(hook_fn(5) == 1 && mt->GetMultithreadProtected());
        /* draw: each clear and copy arrives whole, the bound state stays the program's */
        D3D11_TEXTURE2D_DESC td = { 64, 64, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0 };
        ID3D11Texture2D *t = NULL, *st = NULL; ID3D11RenderTargetView *rtv = NULL, *got = NULL;
        CHECK_HR(dev->CreateTexture2D(&td, NULL, &t), S_OK); CHECK_HR(dev->CreateRenderTargetView(t, NULL, &rtv), S_OK);
        td.BindFlags = 0; td.Usage = D3D11_USAGE_STAGING; td.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
        CHECK_HR(dev->CreateTexture2D(&td, NULL, &st), S_OK);
        long long n0 = frames(); int bad = 0;
        LARGE_INTEGER t0 = qpc();
        for (int i = 0; seconds(t0, qpc()) < 1.0 && rtv && st; i++) {
            float c[4] = { (i & 255) / 255.0f, 0, 1, 1 };
            ctx->OMSetRenderTargets(1, &rtv, NULL);
            ctx->ClearRenderTargetView(rtv, c);
            for (int k = 0; k < 50; k++) ctx->CopySubresourceRegion(st, 0, 0, 0, 0, t, 0, NULL);
            ctx->OMGetRenderTargets(1, &got, NULL);
            if (got != rtv) bad++;
            if (got) got->Release();
            D3D11_MAPPED_SUBRESOURCE m;
            if (FAILED(ctx->Map(st, 0, D3D11_MAP_READ, 0, &m))) { bad++; continue; }
            if (*(unsigned *)m.pData != (0xFF0000FFu | (unsigned)(i & 255) << 16)) bad++;
            ctx->Unmap(st, 0);
        }
        CHECK(bad == 0);
        CHECK(frames() > n0);   /* it moved meanwhile */
        t0 = qpc();
        for (int i = 0; i < 100; i++) {
            mt->Enter();
            CHECK_HR(o.v->SetOffsetY((float)(i & 3)), S_OK);
            CHECK_HR(d->Commit(), S_OK);
            mt->Leave();
            if (i % 10 == 0) pump(5);
        }
        printf("100 commits inside Enter/Leave: %.2f s\n", seconds(t0, qpc()));
        CHECK(seconds(t0, qpc()) < 5);
        CHECK((hook_fn(1) >> 32) == 0);   /* never two presents of one window at once */
        /* the program turns the protection off again: the animator leaves the device alone */
        mt->SetMultithreadProtected(FALSE);
        CHECK(animator_gone());
        ctx->ClearState();
        if (rtv) rtv->Release();
        if (t) t->Release();
        if (st) st->Release();
    }
    /* the window and its objects go while it is animated */
    a->Release(); mt->Release();
    o.close();
    d->Release(); ctx->Release(); dev->Release();
}
/* the program presents every refresh beside something animated: its presents show the animation, nobody composes twice */
static void animation_presents(void)
{
    if (!hooks()) return;
    ID3D11Device *dev = g_dev; ID3D11DeviceContext *ctx = g_ctx; IDXGIFactory2 *fac = g_fac; const DXGI_SWAP_CHAIN_DESC1 &sd = g_sd;
    IDCompositionDesktopDevice *d = NULL; Shown o; IDCompositionAnimation *a = NULL; IDXGISwapChain1 *sc = NULL;
    CHECK_HR(DCompositionCreateDevice2(dev, __uuidof(IDCompositionDesktopDevice), (void **)&d), S_OK);
    CHECK_HR(fac->CreateSwapChainForComposition(dev, &sd, NULL, &sc), S_OK);
    if (!d || !sc || !o.open(dev, ctx, d)) return;
    CHECK_HR(d->CreateAnimation(&a), S_OK);
    CHECK_HR(a->AddCubic(0, 0, 100, 0, 0), S_OK); CHECK_HR(a->AddRepeat(2.0, 2.0), S_OK);
    CHECK_HR(o.root->SetContent(sc), S_OK); CHECK_HR(o.v->SetOffsetX(a), S_OK);
    CHECK_HR(sc->Present(0, 0), S_OK);
    CHECK_HR(d->Commit(), S_OK);
    DCOMPOSITION_FRAME_STATISTICS st; CHECK_HR(d->GetFrameStatistics(&st), S_OK);
    double rate = (double)st.currentCompositionRate.Numerator / st.currentCompositionRate.Denominator;
    pump(100);   /* the animator's swapchain first: presents meanwhile are left to it (one frame for several) */
    long long n0 = frames();
    LARGE_INTEGER t0 = qpc();
    for (int i = 0; i < 60; i++) { CHECK_HR(sc->Present(1, 0), S_OK); pump(1); }
    double refreshes = seconds(t0, qpc()) * rate;
    long long n = frames() - n0;
    printf("60 presents beside an animation: %lld frames composed in %.0f refreshes\n", n, refreshes);
    CHECK(n >= 60 && n <= 60 + refreshes + 4);
    if (refreshes < 66) CHECK(n <= 90);   /* the presents missed no refresh: nothing was left for the animator */
    CHECK(more_frames(5));   /* the presents stop, the animation does not */
    a->Release(); sc->Release();
    o.close();
    d->Release();
}
/* a deadlock fails the test instead of hanging it */
struct Watch {
    const char *what; HANDLE done, th;
    static DWORD WINAPI main(void *p) { Watch *w = (Watch *)p; if (WaitForSingleObject(w->done, 60000) == WAIT_TIMEOUT) { printf("FAIL: %s hangs\n", w->what); ExitProcess(1); } return 0; }
    Watch(const char *s) : what(s) { done = CreateEventW(NULL, TRUE, FALSE, NULL); th = CreateThread(NULL, 0, main, this, 0, NULL); }
    ~Watch() { SetEvent(done); WaitForSingleObject(th, INFINITE); CloseHandle(th); CloseHandle(done); }
};
static double cpu_seconds()
{
    FILETIME c, e, k, u; GetProcessTimes(GetCurrentProcess(), &c, &e, &k, &u);
    return (double)((((ULONGLONG)k.dwHighDateTime << 32) | k.dwLowDateTime) + (((ULONGLONG)u.dwHighDateTime << 32) | u.dwLowDateTime)) * 1e-7;
}
/* another thread of the program: draws, and calls dcomp while it has the context entered */
struct Inside { ID3D11Device *dev; ID3D11DeviceContext *ctx; ID3D11Multithread *mt; IDCompositionDesktopDevice *d; volatile LONG stop; int turns, bad; };
static DWORD WINAPI inside_main(void *p)
{
    Inside *a = (Inside *)p;
    D3D11_TEXTURE2D_DESC td = { 64, 64, 1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, { 1, 0 }, D3D11_USAGE_DEFAULT, D3D11_BIND_RENDER_TARGET, 0, 0 };
    ID3D11Texture2D *t = NULL; ID3D11RenderTargetView *rtv = NULL, *got = NULL; IDCompositionVisual2 *v = NULL;
    if (FAILED(a->dev->CreateTexture2D(&td, NULL, &t)) || FAILED(a->dev->CreateRenderTargetView(t, NULL, &rtv))) { a->bad++; return 0; }
    for (; !a->stop; a->turns++) {
        a->ctx->OMSetRenderTargets(1, &rtv, NULL);   /* another thread's compose must leave it bound */
        for (int i = 0; i < 20; i++) { a->ctx->OMGetRenderTargets(1, &got, NULL); if (got != rtv) a->bad++; if (got) got->Release(); }
        a->mt->Enter();
        if (SUCCEEDED(a->d->CreateVisual(&v))) { v->SetOffsetX(1.0f); v->Release(); } else a->bad++;
        a->mt->Leave();
    }
    a->ctx->OMSetRenderTargets(0, NULL, NULL);
    rtv->Release(); t->Release();
    return 0;
}
enum { ENTER = 1, TARGETS = 2, PROTECTION = 4, HIDDEN = 8 };   /* the parts of it; from, to: the rounds of TARGETS */
static void test_animation_locks(int part, int from = 0, int to = 0)
{
    ID3D11Device *dev = g_dev; ID3D11DeviceContext *ctx = g_ctx; IDXGIFactory2 *fac = g_fac; const DXGI_SWAP_CHAIN_DESC1 &sd = g_sd;
    IDCompositionDesktopDevice *d = NULL; Shown o; IDCompositionAnimation *a = NULL; IDXGISwapChain1 *sc = NULL; ID3D11Multithread *mt = NULL;
    CHECK_HR(DCompositionCreateDevice2(dev, __uuidof(IDCompositionDesktopDevice), (void **)&d), S_OK);
    CHECK_HR(fac->CreateSwapChainForComposition(dev, &sd, NULL, &sc), S_OK);
    ctx->QueryInterface(__uuidof(ID3D11Multithread), (void **)&mt);
    if (!d || !sc || !mt || !o.open(dev, ctx, d)) { fails++; return; }
    CHECK_HR(sc->Present(0, 0), S_OK);
    CHECK_HR(o.root->SetContent(sc), S_OK);
    if (part == ENTER) {   /* no animation: one thread composes (quads: at half a pixel), scrolls, presents and makes surfaces, the other one calls in with the context entered */
        Watch w("dcomp calls inside Enter/Leave beside a thread that presents");
        Inside in = { dev, ctx, mt, d, 0, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, inside_main, &in, 0, NULL);
        for (int i = 0; i < 200 || in.turns < 20; i++) {
            IDCompositionSurface *s = NULL;
            CHECK_HR(o.v->SetOffsetX((i & 7) + 0.5f), S_OK);
            CHECK_HR(d->Commit(), S_OK);
            CHECK_HR(sc->Present(0, 0), S_OK);
            CHECK_HR(o.s->Scroll(NULL, NULL, i & 1 ? 1 : -1, 0), S_OK);
            CHECK_HR(d->CreateSurface(16, 16, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &s), S_OK);
            if (s) s->Release();
        }
        in.stop = 1;
        WaitForSingleObject(th, INFINITE); CloseHandle(th);
        printf("inside Enter/Leave: %d turns, %d bad\n", in.turns, in.bad);
        CHECK(in.bad == 0);
    }
    CHECK_HR(d->CreateAnimation(&a), S_OK);
    if (part != HIDDEN) {
        CHECK_HR(a->AddCubic(0, 0, 100, 0, 0), S_OK); CHECK_HR(a->AddRepeat(2.0, 2.0), S_OK);
        CHECK_HR(o.v->SetOffsetX(a), S_OK);
        CHECK_HR(d->Commit(), S_OK);
    }
    if (part == ENTER) {   /* Present inside Enter beside the animator's presents: it waited 0.5 s for one that waited for the context */
        Watch w("Present inside Enter/Leave beside an animation");
        int slow = 0; double worst = 0;
        for (int i = 0; i < 80; i++) {
            mt->Enter();
            Sleep(i % 5);
            LARGE_INTEGER t0 = qpc();
            CHECK_HR(sc->Present(0, 0), S_OK);
            double s = seconds(t0, qpc());
            mt->Leave();
            if (s > worst) worst = s;
            if (s > 0.4) slow++;
            pump(1 + i % 30);
        }
        printf("Present inside Enter/Leave: %.1f ms at worst\n", worst * 1000);
        CHECK(slow <= 1);   /* (a busy machine) */
    }
    if (part == ENTER) {   /* Presents inside Enter while a Commit of another thread waits for that context: the fairness wait for it (2 ms) runs out
         * once, not at every Present */
        Watch w("Presents inside Enter beside a Commit that waits for the context");
        struct Late { IDCompositionDesktopDevice *d; IDCompositionVisual2 *root; static DWORD WINAPI main(void *p) { Late *l = (Late *)p; l->root->SetOffsetY(1.0f); return (DWORD)l->d->Commit(); } } late = { d, o.root };
        mt->Enter();
        CHECK_HR(sc->Present(0, 0), S_OK);   /* this thread presented last */
        long long n = hook_fn(8);
        HANDLE th = CreateThread(NULL, 0, Late::main, &late, 0, NULL);
        Sleep(50);   /* (it waits for the context now) */
        for (int i = 0; i < 20; i++) CHECK_HR(sc->Present(0, 0), S_OK);
        long long waits = hook_fn(8) - n;
        mt->Leave();
        DWORD rc = 1;
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &rc) && rc == S_OK);
        CloseHandle(th);
        printf("Presents inside Enter beside a waiting Commit: %lld fairness waits ran out\n", waits);
        CHECK(waits <= 1);   /* (20 when it waited at every Present) */
        CHECK_HR(o.root->SetOffsetY(0.0f), S_OK); CHECK_HR(d->Commit(), S_OK);
    }
    if (part == TARGETS) {   /* the target goes while the animator is at it: the window and the root are free at once */
        Watch w("targets released during an animation");
        for (int i = from; i < to; i++) {
            CHECK(o.t->Release() == 0);
            o.t = NULL;
            HRESULT hr = d->CreateTargetForHwnd(o.w, TRUE, &o.t);
            if (FAILED(hr) || !o.t) { printf("FAIL: target %d again: %#lx\n", i, hr); fails++; CHECK_HR(d->CreateTargetForHwnd(o.w, TRUE, &o.t), S_OK); if (!o.t) ExitProcess(1); }
            CHECK_HR(o.t->SetRoot(o.root), S_OK);
            CHECK_HR(d->Commit(), S_OK);
            Sleep(i % 7 * 3);
        }
        CHECK(more_frames(3));
    }
    if (part == PROTECTION) {   /* the protection goes off and on again, also while the animator has the context: it lets go of it all the same */
        Watch w("a device whose protection was switched during an animation");
        for (int i = 0; i < 150; i++) {
            mt->SetMultithreadProtected(FALSE);
            Sleep(i % 3);
            mt->SetMultithreadProtected(TRUE);
            CHECK_HR(d->Commit(), S_OK);
            Sleep(i % 10);
        }
        mt->Enter(); mt->Leave();
        ctx->Flush();
        CHECK(mt->GetMultithreadProtected());
        CHECK_HR(d->Commit(), S_OK);
        CHECK(more_frames(3));   /* on again: so is the animator */
    }
    if (part == PROTECTION) {   /* a begin time to come: the thread sleeps until then */
        CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->SetAbsoluteBeginTime(qpc(1.0)), S_OK); CHECK_HR(a->AddCubic(0, 50, 0, 0, 0), S_OK); CHECK_HR(a->End(0.1, 77), S_OK);
        CHECK_HR(o.root->SetContent(NULL), S_OK); CHECK_HR(o.v->SetOffsetX(a), S_OK);
        CHECK_HR(d->Commit(), S_OK);
        pump(50);
        long long turns = hook_fn(7);
        LARGE_INTEGER t0 = qpc(); double c0 = cpu_seconds();
        CHECK(animator_gone());
        double wall = seconds(t0, qpc()), cpu = cpu_seconds() - c0;
        turns = hook_fn(7) - turns;
        printf("a begin time in 1 s: %lld turns of the animator, %.0f ms of CPU time in %.0f ms\n", turns, cpu * 1000, wall * 1000);
        CHECK(turns <= 20);   /* (thousands when it waited in a circle for the last refresh) */
        CHECK(cpu < wall / 2);
        CHECK(left_edge(10) == 77);
    }
    /* minimized or hidden: no frames, no turns; what the animation came to is there after the restore or show, on every way
     * there (a compositor's focus restores with SC_RESTORE as well) */
    static const struct Way { const char *what; void (*away)(HWND); void (*back)(HWND); } ways[] = {
        { "minimized", [](HWND h) { ShowWindow(h, SW_MINIMIZE); }, [](HWND h) { ShowWindow(h, SW_RESTORE); } },
        { "minimized, SC_RESTORE", [](HWND h) { ShowWindow(h, SW_MINIMIZE); }, [](HWND h) { SendMessageW(h, WM_SYSCOMMAND, SC_RESTORE, 0); } },
        { "hidden", [](HWND h) { ShowWindow(h, SW_HIDE); }, [](HWND h) { ShowWindow(h, SW_SHOW); } },
        { "hidden, SetWindowPos", [](HWND h) { SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_HIDEWINDOW); },
          [](HWND h) { SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_SHOWWINDOW); } },
    };
    if (part == HIDDEN) { CHECK_HR(o.root->SetContent(NULL), S_OK); CHECK_HR(d->Commit(), S_OK); }
    for (int k = 0; k < (part == HIDDEN ? 4 : 0); k++) {
        const Way &way = ways[k];
        CHECK_HR(a->Reset(), S_OK); CHECK_HR(a->AddCubic(0, 0, 100, 0, 0), S_OK); CHECK_HR(a->End(0.5, 120 + k), S_OK);
        way.away(o.w);
        pump(100);
        CHECK_HR(o.v->SetOffsetX(a), S_OK);
        CHECK_HR(d->Commit(), S_OK);
        pump(100);
        long long n = frames(), turns = hook_fn(7);
        LARGE_INTEGER t0 = qpc(); double c0 = cpu_seconds();
        pump(k ? 400 : 1000);
        double wall = seconds(t0, qpc()), cpu = cpu_seconds() - c0;
        printf("%s: %lld turns of the animator, %.0f ms of CPU time in %.0f ms\n", way.what, hook_fn(7) - turns, cpu * 1000, wall * 1000);
        CHECK(frames() == n && hook_fn(7) - turns <= 5 && hook_fn(5) == 1);
        CHECK(cpu < wall / 2);
        way.back(o.w);
        CHECK(animator_gone());
        CHECK(frames() > n);
        if (left_edge(10) != 120 + k) { printf("FAIL: %s: left edge %d after the way back\n", way.what, left_edge(10)); fails++; }
    }
    CHECK((hook_fn(1) >> 32) == 0);
    a->Release(); sc->Release(); mt->Release();
    o.close();
    CHECK(d->Release() == 0);
}
/* objects set on visuals (needs the test hook: the composed pixels) */
static void test_objects(void (*test)(Shown &o, IDCompositionDesktopDevice *other))
{
    if (!hooks()) return;
    IDCompositionDesktopDevice *d = NULL, *other = NULL; Shown o;   /* a device of its own: no other window is composed */
    CHECK_HR(DCompositionCreateDevice2(g_dev, __uuidof(IDCompositionDesktopDevice), (void **)&d), S_OK);
    CHECK_HR(DCompositionCreateDevice2(g_dev, __uuidof(IDCompositionDesktopDevice), (void **)&other), S_OK);
    if (!d || !other || !o.open(g_dev, g_ctx, d)) return;
    test(o, other);
    o.close();
    CHECK(other->Release() == 0); CHECK(d->Release() == 0);   /* every object let go of its device */
}
static void objects_still(void)
{
    test_objects([](Shown &o, IDCompositionDesktopDevice *other) { test_transforms(o, other); test_clips(o); test_animation_api(o, other); test_effects(o, other); test_surfaces(o); });
}
static void animation_values(void) { test_objects([](Shown &o, IDCompositionDesktopDevice *) { test_animation(o); }); }
static void animation_repeats(void) { test_objects([](Shown &o, IDCompositionDesktopDevice *) { test_animation_repeats(o); }); }
static void animation_threads(void) { if (hooks()) { test_animation_threads(0); test_animation_threads(D3D11_CREATE_DEVICE_SINGLETHREADED); } }
static void locks_enter(void) { if (hooks()) test_animation_locks(ENTER); }
static void locks_targets_a(void) { if (hooks()) test_animation_locks(TARGETS, 0, 50); }
static void locks_targets_b(void) { if (hooks()) test_animation_locks(TARGETS, 50, 100); }
static void locks_protection(void) { if (hooks()) test_animation_locks(PROTECTION); }
static void locks_hidden(void) { if (hooks()) test_animation_locks(HIDDEN); }
static void direct3d12(void) { test_d3d12(g_fac, g_sd, g_d); }
/* review 107 R-L8: Present's flags as DXGI checks them */
static void test_present_flags(IDXGISwapChain1 *sc)
{
    CHECK_HR(sc->Present(1, DXGI_PRESENT_ALLOW_TEARING), DXGI_ERROR_INVALID_CALL);   /* tearing with a sync interval */
    CHECK_HR(sc->Present(0, DXGI_PRESENT_ALLOW_TEARING), DXGI_ERROR_INVALID_CALL);   /* a swapchain not made for tearing */
    CHECK_HR(sc->Present(5, 0), DXGI_ERROR_INVALID_CALL);
    CHECK_HR(sc->Present(1, DXGI_PRESENT_TEST), S_OK);
    CHECK_HR(sc->Present(0, DXGI_PRESENT_DO_NOT_WAIT), S_OK);   /* nobody else presents: it goes through */
}
/* review 107 R-M2: one thread presents the swapchain shown in the window (sync 1) while another commits tree
 * changes and resizes the window: the window's chain is never presented by both at once (frames in order, no
 * resize during a present); the second waits, a DO_NOT_WAIT present gets WAS_STILL_DRAWING instead. */
struct ThreadArgs { IDXGISwapChain1 *sc; volatile LONG stop; int presents, still; };
static DWORD WINAPI presenter(void *p)
{
    ThreadArgs *a = (ThreadArgs *)p;
    while (!a->stop && a->presents < 400) {
        HRESULT hr = a->sc->Present(1, 0);
        if (FAILED(hr)) { printf("FAIL: presenter thread Present %#lx\n", (unsigned long)hr); fails++; break; }
        a->presents++;
    }
    return 0;
}
static void test_threads(IDCompositionDesktopDevice *d, IDXGISwapChain1 *sc, IDCompositionVisual2 *kid, HWND w, int from)   /* 60 of 120 rounds */
{
    long long w0 = hook_fn(1);
    ThreadArgs a = { sc, 0, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, presenter, &a, 0, NULL);
    CHECK(th != NULL);
    RECT wr; GetWindowRect(w, &wr);
    int commits = 0, still = 0, slow = 0;
    DWORD t0 = GetTickCount();
    for (int i = from; i < from + 60 && th; i++) {
        CHECK_HR(kid->SetOffsetX((float)(100 + (i & 7))), S_OK);
        DWORD c0 = GetTickCount();
        CHECK_HR(d->Commit(), S_OK);
        if (GetTickCount() - c0 > 300) slow++;
        commits++;
        if (i % 20 == 10) SetWindowPos(w, NULL, 0, 0, wr.right - wr.left - (i & 16), wr.bottom - wr.top, SWP_NOMOVE | SWP_NOZORDER);
        HRESULT hr = sc->Present(0, DXGI_PRESENT_DO_NOT_WAIT);
        CHECK(hr == S_OK || hr == DXGI_ERROR_WAS_STILL_DRAWING);
        if (hr == DXGI_ERROR_WAS_STILL_DRAWING) still++;
        MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    }
    printf("60 commits beside a presenting thread: %lu ms\n", (unsigned long)(GetTickCount() - t0));
    a.stop = 1;
    if (th) { CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0); CloseHandle(th); }
    long long w1 = hook_fn(1);
    long long waits = (w1 & 0xFFFFFFFF) - (w0 & 0xFFFFFFFF), overlaps = (w1 >> 32) - (w0 >> 32);
    printf("threads: %d presents, %d commits, %d WAS_STILL_DRAWING, %lld waits, %lld overlapping presents\n", a.presents, commits, still, waits, overlaps);
    CHECK(overlaps == 0);          /* the bug: both threads in the window chain's Present at once */
    CHECK(waits > 0 || still > 0);  /* they did meet */
    CHECK(slow <= (from ? 1 : 2));              /* a Commit gets its turn (some, 3 of all 120: a busy machine), it does not wait until the other thread pauses */
    CHECK(a.presents > 0);
    /* review 107 R-L6: a resize with an unchanged tree is composed at the next Commit */
    SetWindowPos(w, NULL, 0, 0, wr.right - wr.left, wr.bottom - wr.top, SWP_NOMOVE | SWP_NOZORDER);
    CHECK_HR(d->Commit(), S_OK);
    long long c0 = hook_fn(0) & 0xFFFFFFFF;
    CHECK_HR(d->Commit(), S_OK);
    CHECK((hook_fn(0) & 0xFFFFFFFF) == c0);
    SetWindowPos(w, NULL, 0, 0, wr.right - wr.left - 20, wr.bottom - wr.top - 10, SWP_NOMOVE | SWP_NOZORDER);
    CHECK_HR(d->Commit(), S_OK);
    CHECK((hook_fn(0) & 0xFFFFFFFF) == c0 + 1);
    SetWindowPos(w, NULL, 0, 0, wr.right - wr.left, wr.bottom - wr.top, SWP_NOMOVE | SWP_NOZORDER);
    CHECK_HR(d->Commit(), S_OK);
}

/* the tree in the window. from < 0: composed at every present, paced; else the rounds from `from` on beside a thread that presents */
static void shown(int from)
{
    HWND w = g_w, w2 = g_w2; ID3D11Device *dev = g_dev; ID3D11DeviceContext *ctx = g_ctx; IDXGIFactory2 *fac = g_fac; IDCompositionDesktopDevice *d = g_d;
    const DXGI_SWAP_CHAIN_DESC1 &sd = g_sd;
    IDXGISwapChain1 *sc = NULL;
    if (from < 0) test_swapchain_api(dev, fac, sd);
    CHECK_HR(fac->CreateSwapChainForComposition(dev, &sd, NULL, &sc), S_OK);
    if (!sc) { fails++; return; }
    IDCompositionTarget *t = NULL; IDCompositionVisual2 *root = NULL, *kid = NULL;
    CHECK_HR(d->CreateTargetForHwnd(w, TRUE, &t), S_OK);
    CHECK_HR(d->CreateVisual(&root), S_OK); CHECK_HR(d->CreateVisual(&kid), S_OK);
    if (!t || !root || !kid) { fails++; return; }
    /* a surface: drawn between BeginDraw and EndDraw */
    IDCompositionSurface *s = NULL;
    CHECK_HR(d->CreateSurface(0, 80, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &s), E_INVALIDARG);
    CHECK_HR(d->CreateSurface(120, 80, DXGI_FORMAT_R8G8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &s), E_INVALIDARG);
    CHECK_HR(d->CreateSurface(120, 80, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_STRAIGHT, &s), E_INVALIDARG);
    CHECK_HR(d->CreateSurface(120, 80, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &s), S_OK);
    if (!s) { fails++; return; }
    IDCompositionVirtualSurface *vs = (IDCompositionVirtualSurface *)1;
    CHECK_HR(s->QueryInterface(__uuidof(IDCompositionVirtualSurface), (void **)&vs), E_NOINTERFACE);   /* not a virtual one */
    ID3D11Texture2D *tex = NULL; POINT off = { -1, -1 };
    CHECK_HR(s->EndDraw(), DCOMPOSITION_ERROR_SURFACE_NOT_BEING_RENDERED_);
    RECT bad = { 0, 0, 121, 80 };
    CHECK_HR(s->BeginDraw(&bad, __uuidof(ID3D11Texture2D), (void **)&tex, &off), E_INVALIDARG);
    CHECK_HR(s->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, NULL), E_INVALIDARG);
    RECT part = { 10, 20, 30, 40 };
    CHECK_HR(s->BeginDraw(&part, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
    CHECK(tex && off.x == 10 && off.y == 20);
    ID3D11Texture2D *tex2 = NULL;
    CHECK_HR(s->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex2, &off), DCOMPOSITION_ERROR_SURFACE_BEING_RENDERED_);
    CHECK_HR(s->EndDraw(), S_OK);
    if (tex) tex->Release();
    tex = NULL;
    CHECK_HR(s->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
    CHECK(tex && off.x == 0 && off.y == 0);
    if (tex) { clear(dev, ctx, tex, 0, 1, 0); tex->Release(); }
    CHECK_HR(s->EndDraw(), S_OK);
    /* a virtual surface grows and keeps its pixels */
    IDCompositionVirtualSurface *v = NULL;
    CHECK_HR(d->CreateVirtualSurface(0, 0, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &v), S_OK);
    if (v) {
        CHECK_HR(v->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), E_INVALIDARG);   /* no pixels yet */
        CHECK_HR(v->Resize(64, 64), S_OK);
        CHECK_HR(v->Resize(20000, 64), S_OK); /* Win11 26100 own-tests/classified.tsv:2513 */
        CHECK_HR(v->Resize(16777217, 64), E_INVALIDARG);
        CHECK_HR(v->Trim(NULL, 0), S_OK);
        CHECK_HR(v->Trim(NULL, 1), E_INVALIDARG);
        v->Release();
    }

    /* the tree: the swapchain fills the window, the surface sits at 100,50 clipped to 60x80 */
    CHECK_HR(root->SetContent(sc), S_OK);
    /* review 107 H2: a swapchain made for a window is not composition content (it was taken and never shown) */
    {
        DXGI_SWAP_CHAIN_DESC1 hd = sd; IDXGISwapChain1 *hsc = NULL;
        hd.AlphaMode = DXGI_ALPHA_MODE_IGNORE;
        CHECK_HR(fac->CreateSwapChainForHwnd(dev, w2, &hd, NULL, NULL, &hsc), S_OK);
        if (hsc) { CHECK_HR(kid->SetContent(hsc), E_INVALIDARG); hsc->Release(); }
    }
    /* review 107 R-L5: another device's surface or clip is refused (its changes would not reach this device) */
    {
        IDCompositionDesktopDevice *o = NULL; IDCompositionSurface *os = NULL; IDCompositionRectangleClip *oc = NULL;
        CHECK_HR(DCompositionCreateDevice2(dev, __uuidof(IDCompositionDesktopDevice), (void **)&o), S_OK);
        if (o) {
            CHECK_HR(o->CreateSurface(8, 8, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &os), S_OK);
            CHECK_HR(o->CreateRectangleClip(&oc), S_OK);
            if (os) { CHECK_HR(kid->SetContent(os), E_INVALIDARG); os->Release(); }
            if (oc) { CHECK_HR(kid->SetClip(oc), E_INVALIDARG); oc->Release(); }
            o->Release();
        }
    }
    CHECK_HR(kid->SetContent(s), S_OK);
    CHECK_HR(kid->SetOffsetX(100.0f), S_OK); CHECK_HR(kid->SetOffsetY(50.0f), S_OK);
    D2D_RECT_F clip = { 0, 0, 60, 80 };
    CHECK_HR(kid->SetClip(clip), S_OK);
    CHECK_HR(root->AddVisual(kid, FALSE, NULL), S_OK);
    /* a 1x1 surface scaled to 40x30 at 300,200 (Chromium draws solid colours so): drawn, not copied */
    IDCompositionSurface *one = NULL; IDCompositionVisual2 *solid = NULL;
    CHECK_HR(d->CreateSurface(1, 1, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_PREMULTIPLIED, &one), S_OK);
    CHECK_HR(d->CreateVisual(&solid), S_OK);
    if (!one || !solid) { fails++; return; }
    CHECK_HR(one->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
    if (tex) { clear(dev, ctx, tex, 0, 0, 1); tex->Release(); }
    CHECK_HR(one->EndDraw(), S_OK);
    D2D_MATRIX_3X2_F scale = { { { 40, 0, 0, 30, 0, 0 } } };
    CHECK_HR(solid->SetTransform(scale), S_OK);
    CHECK_HR(solid->SetOffsetX(300.0f), S_OK); CHECK_HR(solid->SetOffsetY(200.0f), S_OK);
    CHECK_HR(solid->SetContent(one), S_OK);
    CHECK_HR(root->AddVisual(solid, TRUE, kid), S_OK);
    /* review 107 L6: an R8G8B8A8 surface (composed only if B8G8R8A8 before): yellow, 10x10 at 0,0 */
    IDCompositionSurface *rgba = NULL; IDCompositionVisual2 *rv = NULL;
    CHECK_HR(d->CreateSurface(10, 10, DXGI_FORMAT_R8G8B8A8_UNORM, DXGI_ALPHA_MODE_IGNORE, &rgba), S_OK);
    CHECK_HR(d->CreateVisual(&rv), S_OK);
    if (!rgba || !rv) { fails++; return; }
    CHECK_HR(rgba->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
    if (tex) { clear(dev, ctx, tex, 1, 1, 0); tex->Release(); }
    CHECK_HR(rgba->EndDraw(), S_OK);
    CHECK_HR(rv->SetContent(rgba), S_OK);
    CHECK_HR(root->AddVisual(rv, FALSE, NULL), S_OK);
    CHECK_HR(t->SetRoot(root), S_OK);
    auto hook = [] { return hook_fn ? hook_fn(0) : -1; };
    long long before = hook();
    CHECK(before >= 0 || !test_hooks_on());
    CHECK_HR(d->Commit(), S_OK);
    if (from >= 0) {
        test_threads(d, sc, kid, w, from);
        goto out;
    }
    {
    ID3D11Texture2D *bb = NULL;
    CHECK_HR(sc->GetBuffer(0, __uuidof(ID3D11Texture2D), (void **)&bb), S_OK);
    LARGE_INTEGER f, t0, t1; QueryPerformanceFrequency(&f); QueryPerformanceCounter(&t0);
    int frames = 0;
    for (; frames < 60 && bb; frames++) {
        clear(dev, ctx, bb, 1, 0, 0);
        DXGI_PRESENT_PARAMETERS pp = {};
        HRESULT hr = sc->Present1(1, 0, &pp);
        if (FAILED(hr)) { printf("Present1 %#lx\n", hr); fails++; break; }
        MSG msg; while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    }
    QueryPerformanceCounter(&t1);
    double secs = (double)(t1.QuadPart - t0.QuadPart) / f.QuadPart;
    long long after = hook();
    long long composed = (after & 0xFFFFFFFF) - (before & 0xFFFFFFFF), drawn = (after >> 32) - (before >> 32);
    printf("presented %d frames in %.2fs (%.1f fps), %lld composed, %lld quads drawn\n", frames, secs, frames / secs, composed, drawn);
    if (hook() >= 0) CHECK(composed == frames + 1 && drawn >= 2 * frames);   /* the Commit and every present composed the window once, the scaled and the RGBA one drawn */
    CHECK(frames / secs < 360.0);   /* paced: the window's swapchain presents with the same interval */
    if (hook() >= 0) {
        /* review 107 M3: a Commit with nothing changed composes nothing (the presents did; it composed again) */
        long long c0 = hook() & 0xFFFFFFFF;
        CHECK_HR(d->Commit(), S_OK);
        CHECK((hook() & 0xFFFFFFFF) == c0);
        /* review 107 L7: a surface being drawn is not composed half-drawn: a present meanwhile composes nothing,
         * the Commit after EndDraw does */
        CHECK_HR(one->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&tex, &off), S_OK);
        if (tex) tex->Release();
        CHECK_HR(sc->Present(0, 0), S_OK);
        CHECK((hook() & 0xFFFFFFFF) == c0);
        CHECK_HR(one->EndDraw(), S_OK);
        CHECK_HR(d->Commit(), S_OK);
        CHECK((hook() & 0xFFFFFFFF) == c0 + 1);
    }
    const char *hold = getenv("DCOMP_HOLD");
    if (hold) { printf("DCOMP SHOWN\n"); pump((DWORD)atoi(hold)); }
    if (bb) bb->Release();
    bb = NULL;
    test_present_flags(sc);
    }
out:
    /* the swapchain is no visual's content any more: it presents as before (nothing shown) */
    CHECK_HR(root->SetContent(NULL), S_OK);
    CHECK_HR(sc->Present(0, 0), S_OK);
    /* objects released in any order */
    CHECK_HR(root->SetContent(sc), S_OK);
    t->Release(); root->Release(); kid->Release(); s->Release(); solid->Release(); one->Release(); rv->Release(); rgba->Release();
    sc->Release();
}
static void threads_first(void) { if (hooks()) shown(0); }
static void threads_last(void) { if (hooks()) shown(60); }

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    if (argc > 1 && !strcmp(argv[1], "off")) {   /* TITANIA_DCOMP=0 (review 107 H2: the switch left DComp on) */
        IDCompositionDevice *d = (IDCompositionDevice *)1;
        CHECK_HR(DCompositionCreateDevice(NULL, __uuidof(IDCompositionDevice), (void **)&d), E_NOTIMPL);
        CHECK(d == NULL);
        CHECK_HR(DCompositionCreateDevice3(NULL, __uuidof(IDCompositionDesktopDevice), (void **)&d), E_NOTIMPL);
        if (fails) { printf("%d failures\n", fails); return 1; }
        printf("DCOMP OFF OK\n");
        return 0;
    }
    WNDCLASSW wc = {}; wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"dcomptest";
    RegisterClassW(&wc);
    RECT rr = { 0, 0, 400, 300 }; AdjustWindowRect(&rr, WS_OVERLAPPEDWINDOW, FALSE);
    HWND w = CreateWindowW(L"dcomptest", L"DirectComposition", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 20, 20, rr.right - rr.left, rr.bottom - rr.top, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowW(L"dcomptest", L"other", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    CHECK(w && w2);
    pump(200);
    test_api(w, w2);

    /* with a D3D11 device (DXVK) */
    ID3D11Device *dev = NULL; ID3D11DeviceContext *ctx = NULL;
    HRESULT hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    if (FAILED(hr)) { printf("DCOMP SKIP: no D3D11 device (%#lx): set TITANIA_DLL_PATH to DXVK\n", hr); return fails ? 1 : 0; }
    {   /* the presenter thread of test_threads and the main thread share the immediate context */
        ID3D11Multithread *mt = NULL;
        if (SUCCEEDED(ctx->QueryInterface(__uuidof(ID3D11Multithread), (void **)&mt)) && mt) { mt->SetMultithreadProtected(TRUE); mt->Release(); }
    }
    IDXGIDevice *xd = NULL; IDXGIAdapter *ad = NULL; IDXGIFactory2 *fac = NULL;
    dev->QueryInterface(__uuidof(IDXGIDevice), (void **)&xd);
    if (xd) xd->GetAdapter(&ad);
    if (ad) ad->GetParent(__uuidof(IDXGIFactory2), (void **)&fac);
    CHECK(xd && ad && fac);
    if (!fac) return 1;
    IDCompositionDesktopDevice *d = NULL;
    CHECK_HR(DCompositionCreateDevice2(dev, __uuidof(IDCompositionDesktopDevice), (void **)&d), S_OK);
    IDCompositionDevice *d1 = NULL;
    CHECK_HR(DCompositionCreateDevice3((IUnknown *)ctx, __uuidof(IDCompositionDevice), (void **)&d1), E_INVALIDARG);   /* not a rendering device */
    CHECK(d1 == NULL);
    if (!d) return 1;
    /* the composition swapchain: Titania's (DXVK has none), presenting to no window */
    DXGI_SWAP_CHAIN_DESC1 &sd = g_sd;
    sd.Width = 400; sd.Height = 300; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM; sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.Scaling = DXGI_SCALING_STRETCH; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; sd.AlphaMode = DXGI_ALPHA_MODE_PREMULTIPLIED;
    hook_fn = (long long (WINAPI *)(int))GetProcAddress(GetModuleHandleW(L"dcomp.dll"), "TitaniaDcompTest");
    g_w = w; g_w2 = w2; g_dev = dev; g_ctx = ctx; g_fac = fac; g_d = d;
    static const struct part list[] = { PART(objects_still), PART(animation_values), PART(animation_repeats), PART(animation_threads), PART(animation_presents), PART(locks_enter),
        PART(locks_targets_a), PART(locks_targets_b), PART(locks_protection), PART(locks_hidden), PART(direct3d12), PART(threads_first), PART(threads_last) };
    if (!parts(list, getenv("DCOMP_HOLD") ? 0 : sizeof list / sizeof list[0], &fails)) goto out;   /* (DCOMP_HOLD, a picture is taken: only that window) */
    shown(-1);
out:
    d->Release();
    fac->Release(); ad->Release(); xd->Release(); ctx->Release(); dev->Release();
    DestroyWindow(w); DestroyWindow(w2);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("DCOMP OK\n");
    return 0;
}
