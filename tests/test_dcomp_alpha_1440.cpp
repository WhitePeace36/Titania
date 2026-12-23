/*
 * What shows through DirectComposition content that is not opaque. Bug: the round corners of a launcher (a WebView2 in a
 * layered WPF window) were black: dcomp presented every visual tree through an opaque swapchain, so transparent pixels
 * of the web page hid the window below instead of showing it.
 * Microsoft documents (IDCompositionDevice::CreateTargetForHwnd) that the tree is composed on top of what is drawn to
 * the window itself, below that the parent; and (CreateSurface) that DXGI_ALPHA_MODE_UNSPECIFIED means IGNORE.
 * Recorded (Windows 11 26100, sweep121, rows q1440.child.aware.*.layered_and_style.attributes): a child window without a
 * bitmap of its own shows its parent. The blending itself is documented, not recorded.
 *   own DIR | layered DIR    seven children of a green window (layered: of an UpdateLayeredWindow one), composed here
 *   remote DIR               the same children made and composed by a second process, in a layered window
 *   nested DIR               the launcher's windows: the second process has one child there, a third one the children in it
 *   again DIR                the same after the launcher's window was minimized, hidden and shown while the game started,
 *       and resized while hidden: the second process's child never draws, so nothing of it may cover the parent (bug: its
 *       white, never drawn GDI surface came up below the transparent corners)
 *   popup DIR                an owned popup without a bitmap of its own over the green window (a web view's menus),
 *       which is maximized: the compositor places the popup where it likes
 *   d3d12 DIR                two children composed from D3D12 swapchains
 *   gl DIR                   the opposite mistake: an OpenGL child whose pixels have alpha 0, which Windows ignores
 *       prints DCOMP ALPHA SHOWN, waits for the file DIR/go (the runner takes a compositor screenshot and counts the
 *       colours, see tests/run_tests.sh), then DCOMP ALPHA OK.
 *   opaque                   a window's own flip-model swapchain, one that a full IGNORE tree gets, and an own one in a
 *       window that had a transparent tree before: the runner checks
 *       the requests to the compositor (buffers without alpha, opaque regions). DCOMP OPAQUE OK.
 *   opaque-remote            the full IGNORE tree in another process's window. DCOMP OPAQUE OK.
 *   switch                   a child window whose tree goes from opaque to transparent, back, and again, and is then
 *       animated: it keeps its picture. The runner checks that no surface goes between DCOMP SWITCH BEGIN and END.
 *       DCOMP SWITCH OK.
 *   devices                  a tree of a second D3D11 device after the change to a transparent swapchain failed: nothing of
 *       the first device may be left to draw with (seen in the program's context state). DCOMP DEVICES OK.
 *   bench N [remote]         microseconds per present: a plain swapchain, dcomp opaque, dcomp premultiplied
 */
#include <stdio.h>
#include <stdlib.h>
#include <utility>
#include <string.h>
#include <windows.h>
#include <initguid.h>
#include <d3d11.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <dcomp.h>
#include <GL/gl.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CHECK_HR(e) do { HRESULT hr_ = (e); if (hr_ != S_OK) { printf("FAIL line %d: %s = %#lx\n", __LINE__, #e, (unsigned long)hr_); fails++; } } while (0)

enum { PW = 640, PH = 480, W = 140, H = 100, CORNER = 20, HALFW = 40, HALFH = 20, KIDS = 7 };
#define GREEN 0xFF00FF00u
#define EX_NOREDIR 0x00200000u   /* WS_EX_NOREDIRECTIONBITMAP */

static ID3D11Device *dev; static ID3D11DeviceContext *ctx; static IDXGIFactory2 *fac; static IDCompositionDesktopDevice *dc;

static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l) { return DefWindowProcW(h, m, w, l); }
static void pump(DWORD ms)
{
    DWORD t0 = GetTickCount();
    do { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } while (GetTickCount() - t0 < ms);
}
static bool open_devices()
{
    HRESULT hr = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx);
    if (FAILED(hr)) { printf("DCOMP ALPHA SKIP: no D3D11 device (%#lx): set TITANIA_DLL_PATH to DXVK\n", (unsigned long)hr); return false; }
    IDXGIDevice *xd = NULL; IDXGIAdapter *ad = NULL;
    CHECK_HR(dev->QueryInterface(__uuidof(IDXGIDevice), (void **)&xd));
    if (xd) CHECK_HR(xd->GetAdapter(&ad));
    if (ad) CHECK_HR(ad->GetParent(__uuidof(IDXGIFactory2), (void **)&fac));
    if (ad) ad->Release();
    if (xd) xd->Release();
    CHECK_HR(DCompositionCreateDevice2(dev, __uuidof(IDCompositionDesktopDevice), (void **)&dc));
    return fac && dc;
}
/* body, with corners of alpha 0 (colour `corner`) and in the middle a block of half transparent red */
static void draw(ID3D11Texture2D *t, UINT x0, UINT y0, int w, int h, unsigned body, unsigned corner, bool plain)
{
    unsigned *p = (unsigned *)malloc((size_t)w * h * 4);
    for (int y = 0; y < h; y++) for (int x = 0; x < w; x++) {
        bool c = (x < CORNER || x >= w - CORNER) && (y < CORNER || y >= h - CORNER);
        bool m = x >= (w - HALFW) / 2 && x < (w + HALFW) / 2 && y >= (h - HALFH) / 2 && y < (h + HALFH) / 2;
        p[y * w + x] = plain ? body : c ? corner : m ? 0x80800000u : body;
    }
    D3D11_BOX b = { x0, y0, 0, x0 + w, y0 + h, 1 };
    ctx->UpdateSubresource(t, 0, &b, p, w * 4, 0);
    free(p);
}
static IDXGISwapChain1 *swapchain(int w, int h, DXGI_ALPHA_MODE a, HWND window = NULL)
{
    DXGI_SWAP_CHAIN_DESC1 sd = {};
    sd.Width = w; sd.Height = h; sd.Format = DXGI_FORMAT_B8G8R8A8_UNORM; sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.BufferCount = 2; sd.Scaling = DXGI_SCALING_STRETCH; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; sd.AlphaMode = a;
    IDXGISwapChain1 *sc = NULL;
    if (window) CHECK_HR(fac->CreateSwapChainForHwnd(dev, window, &sd, NULL, NULL, &sc));
    else CHECK_HR(fac->CreateSwapChainForComposition(dev, &sd, NULL, &sc));
    return sc;
}
static void present(IDXGISwapChain1 *sc, int n, unsigned body, unsigned corner, bool plain = false)
{
    DXGI_SWAP_CHAIN_DESC1 d = {};
    if (!sc) return;
    sc->GetDesc1(&d);
    for (int i = 0; i < n; i++) {
        ID3D11Texture2D *t = NULL;
        CHECK_HR(sc->GetBuffer(0, __uuidof(ID3D11Texture2D), (void **)&t));
        if (!t) return;
        draw(t, 0, 0, d.Width, d.Height, body, corner, plain);
        t->Release();
        CHECK_HR(sc->Present(0, 0));
    }
}
struct Kid { HWND w; IDCompositionTarget *t; IDCompositionVisual2 *v; };
static Kid kid(HWND parent, int x, int y, int w, int h, DWORD ex)
{
    Kid k = {};
    k.w = CreateWindowExW(ex, L"dcompalpha", L"", WS_CHILD | WS_VISIBLE | WS_CLIPSIBLINGS, x, y, w, h, parent, NULL, GetModuleHandleW(NULL), NULL);
    CHECK(k.w != NULL);
    pump(20);
    CHECK_HR(dc->CreateTargetForHwnd(k.w, TRUE, &k.t));
    CHECK_HR(dc->CreateVisual(&k.v));
    if (k.t && k.v) CHECK_HR(k.t->SetRoot(k.v)); else ExitProcess(1);
    return k;
}
static void content(Kid &k, IUnknown *c) { CHECK_HR(k.v->SetContent(c)); CHECK_HR(dc->Commit()); }

typedef long long (WINAPI *hook_t)(int);
static hook_t test_hook()
{
    hook_t h = (hook_t)(void *)GetProcAddress(GetModuleHandleW(L"dcomp.dll"), "TitaniaDcompTest");
    if (!h || h(0) < 0) { printf("FAIL: no test hook (TITANIA_TEST_HOOKS=1)\n"); ExitProcess(1); }
    return h;
}
/* seven children (the colours are counted by tests/run_tests.sh) */
static void children(HWND parent, DWORD ex)
{
    const unsigned dark = 0x00400040u;   /* the corners' colour where the alpha is to be ignored */
    Kid a = kid(parent, 10, 10, W, H, ex), b = kid(parent, 160, 10, 60, 50, ex), c = kid(parent, 310, 10, W, H, ex), d = kid(parent, 460, 10, W, H, ex);
    Kid e = kid(parent, 10, 120, W, H, ex), f = kid(parent, 160, 120, W, H, ex), g = kid(parent, 310, 120, W, H, ex);
    IDXGISwapChain1 *s;
    /* premultiplied: the corners show the parent, the red block is blended with it */
    content(a, s = swapchain(W, H, DXGI_ALPHA_MODE_PREMULTIPLIED)); present(s, 3, 0xFF0000FFu, 0);
    /* the same after a resize */
    content(b, s = swapchain(60, 50, DXGI_ALPHA_MODE_PREMULTIPLIED)); present(s, 3, 0xFF0060FFu, 0);
    CHECK(SetWindowPos(b.w, NULL, 0, 0, W, H, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)); pump(30);
    CHECK_HR(s->ResizeBuffers(0, W, H, DXGI_FORMAT_UNKNOWN, 0)); present(s, 3, 0xFF0060FFu, 0);
    /* IGNORE: opaque, the alpha of the pixels means nothing */
    content(c, s = swapchain(W, H, DXGI_ALPHA_MODE_IGNORE)); present(s, 3, 0xFFFF00FFu, dark);
    /* opaque content first, then premultiplied */
    content(d, s = swapchain(W, H, DXGI_ALPHA_MODE_IGNORE)); present(s, 3, 0xFFFFFFFFu, dark);
    content(d, s = swapchain(W, H, DXGI_ALPHA_MODE_PREMULTIPLIED)); present(s, 3, 0xFF00FFFFu, 0);
    /* and the other way round, for long enough that an opaque swapchain is worth it again */
    content(e, s = swapchain(W, H, DXGI_ALPHA_MODE_PREMULTIPLIED)); present(s, 3, 0xFFFFFFFFu, 0);
    content(e, s = swapchain(W, H, DXGI_ALPHA_MODE_IGNORE)); present(s, 100, 0xFFFFFF00u, dark);
    /* a surface of unspecified alpha is one of ignored alpha */
    IDCompositionSurface *u = NULL; ID3D11Texture2D *t = NULL; POINT off = {};
    CHECK_HR(dc->CreateSurface(W, H, DXGI_FORMAT_B8G8R8A8_UNORM, DXGI_ALPHA_MODE_UNSPECIFIED, &u));
    if (u) {
        CHECK_HR(u->BeginDraw(NULL, __uuidof(ID3D11Texture2D), (void **)&t, &off));
        if (t) { draw(t, off.x, off.y, W, H, 0xFFFF8000u, dark, false); t->Release(); }
        CHECK_HR(u->EndDraw());
        content(f, u);
    }
    /* opaque content on the left half only: the parent beside it */
    content(g, s = swapchain(W / 2, H, DXGI_ALPHA_MODE_IGNORE)); present(s, 3, 0xFFC0C0FFu, 0, true);
    pump(300);
    /* which targets have a swapchain with alpha: a, b, d, g; the opaque ones do without (test hook) */
    CHECK(test_hook()(9) == 4);
}
static HWND top(const WCHAR *title, int w, int h, HBRUSH br, DWORD ex)
{
    WNDCLASSW wc = {}; wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = title; wc.hbrBackground = br;
    RegisterClassW(&wc);
    HWND r = CreateWindowExW(ex, title, title, WS_POPUP | (ex & WS_EX_LAYERED ? 0 : WS_VISIBLE), 40, 40, w, h, NULL, NULL, wc.hInstance, NULL);
    CHECK(r != NULL);
    return r;
}
/* UpdateLayeredWindow with a green picture of w x h */
static void picture(HWND p, int w, int h)
{
    BITMAPINFO bi = {}; bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -h; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    unsigned *px = NULL;
    HDC m = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateDIBSection(m, &bi, DIB_RGB_COLORS, (void **)&px, NULL, 0);
    CHECK(px != NULL);
    if (px) for (int i = 0; i < w * h; i++) px[i] = GREEN;
    HGDIOBJ old = SelectObject(m, bm);
    SIZE sz = { w, h }; POINT z = { 0, 0 }; BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    CHECK(UpdateLayeredWindow(p, NULL, NULL, &sz, m, &z, 0, &bf, ULW_ALPHA));
    SelectObject(m, old); DeleteObject(bm); DeleteDC(m);
}
static HWND parent_window(bool layered)
{
    HWND p = top(L"dcompalphatop", PW, PH, CreateSolidBrush(RGB(0, 255, 0)), layered ? WS_EX_LAYERED : 0);
    if (layered) {
        picture(p, PW, PH);
        ShowWindow(p, SW_SHOWNOACTIVATE);
    } else UpdateWindow(p);
    pump(100);
    return p;
}
/* gone while the game starts and back, as the launcher does it (a WPF window draws itself again each time) */
static void hide_and_show(HWND p)
{
    ShowWindow(p, SW_MINIMIZE); pump(50);
    ShowWindow(p, SW_HIDE); pump(50);
    ShowWindow(p, SW_RESTORE); picture(p, PW, PH); pump(100);
    ShowWindow(p, SW_HIDE); pump(50);
    CHECK(SetWindowPos(p, NULL, 0, 0, PW + 60, PH + 40, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)); picture(p, PW + 60, PH + 40);
    ShowWindow(p, SW_SHOW); pump(100);
    ShowWindow(p, SW_HIDE); pump(50);
    CHECK(SetWindowPos(p, NULL, 0, 0, PW, PH, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)); picture(p, PW, PH);
    ShowWindow(p, SW_SHOW); pump(300);
    CHECK(IsWindowVisible(p) && !IsIconic(p));
}
/* premultiplied and IGNORE swapchains of a D3D12 queue: drawn with clears of rectangles. false: no D3D12 device */
static bool children12(HWND parent)
{
    HMODULE m = LoadLibraryW(L"d3d12.dll");
    PFN_D3D12_CREATE_DEVICE create = m ? (PFN_D3D12_CREATE_DEVICE)(void *)GetProcAddress(m, "D3D12CreateDevice") : NULL;
    ID3D12Device *d = NULL;
    if (!create || FAILED(create(NULL, D3D_FEATURE_LEVEL_11_0, __uuidof(ID3D12Device), (void **)&d))) { printf("DCOMP ALPHA SKIP: no D3D12 device\n"); return false; }
    D3D12_COMMAND_QUEUE_DESC qd = {}; ID3D12CommandQueue *q = NULL; ID3D12CommandAllocator *ca = NULL; ID3D12GraphicsCommandList *cl = NULL; ID3D12DescriptorHeap *heap = NULL; ID3D12Fence *f = NULL;
    D3D12_DESCRIPTOR_HEAP_DESC hd = { D3D12_DESCRIPTOR_HEAP_TYPE_RTV, 1, D3D12_DESCRIPTOR_HEAP_FLAG_NONE, 0 };
    CHECK_HR(d->CreateCommandQueue(&qd, __uuidof(ID3D12CommandQueue), (void **)&q));
    CHECK_HR(d->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, __uuidof(ID3D12CommandAllocator), (void **)&ca));
    CHECK_HR(d->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, ca, NULL, __uuidof(ID3D12GraphicsCommandList), (void **)&cl));
    CHECK_HR(d->CreateDescriptorHeap(&hd, __uuidof(ID3D12DescriptorHeap), (void **)&heap));
    CHECK_HR(d->CreateFence(0, D3D12_FENCE_FLAG_NONE, __uuidof(ID3D12Fence), (void **)&f));
    if (fails) return true;
    cl->Close();
    HANDLE ev = CreateEventW(NULL, FALSE, FALSE, NULL);
    UINT64 fv = 0;
    for (int k = 0; k < 2; k++) {
        const float body[2][4] = { { 0, 0, 1, 1 }, { 1, 0, 1, 1 } }, corner[2][4] = { { 0, 0, 0, 0 }, { 64 / 255.f, 0, 64 / 255.f, 0 } }, half[4] = { 128 / 255.f, 0, 0, 128 / 255.f };
        const D3D12_RECT corners[4] = { { 0, 0, CORNER, CORNER }, { W - CORNER, 0, W, CORNER }, { 0, H - CORNER, CORNER, H }, { W - CORNER, H - CORNER, W, H } };
        const D3D12_RECT mid = { (W - HALFW) / 2, (H - HALFH) / 2, (W + HALFW) / 2, (H + HALFH) / 2 };
        Kid c = kid(parent, 10 + 150 * k, 10, W, H, 0);
        DXGI_SWAP_CHAIN_DESC1 sd = {};
        sd.Width = W; sd.Height = H; sd.Format = DXGI_FORMAT_R8G8B8A8_UNORM; sd.SampleDesc.Count = 1; sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
        sd.BufferCount = 2; sd.SwapEffect = DXGI_SWAP_EFFECT_FLIP_DISCARD; sd.AlphaMode = k ? DXGI_ALPHA_MODE_IGNORE : DXGI_ALPHA_MODE_PREMULTIPLIED;
        IDXGISwapChain1 *s = NULL; IDXGISwapChain3 *s3 = NULL;
        CHECK_HR(fac->CreateSwapChainForComposition(q, &sd, NULL, &s));
        if (!s) return true;
        CHECK_HR(s->QueryInterface(__uuidof(IDXGISwapChain3), (void **)&s3));
        content(c, s);
        for (int i = 0; s3 && i < 4; i++) {
            ID3D12Resource *r = NULL;
            CHECK_HR(s3->GetBuffer(s3->GetCurrentBackBufferIndex(), __uuidof(ID3D12Resource), (void **)&r));
            if (!r) return true;
            D3D12_CPU_DESCRIPTOR_HANDLE h = heap->GetCPUDescriptorHandleForHeapStart();
            d->CreateRenderTargetView(r, NULL, h);
            D3D12_RESOURCE_BARRIER b = {}; b.Type = D3D12_RESOURCE_BARRIER_TYPE_TRANSITION; b.Transition.pResource = r; b.Transition.Subresource = D3D12_RESOURCE_BARRIER_ALL_SUBRESOURCES;
            b.Transition.StateBefore = D3D12_RESOURCE_STATE_PRESENT; b.Transition.StateAfter = D3D12_RESOURCE_STATE_RENDER_TARGET;
            ca->Reset(); cl->Reset(ca, NULL); cl->ResourceBarrier(1, &b);
            cl->ClearRenderTargetView(h, body[k], 0, NULL); cl->ClearRenderTargetView(h, corner[k], 4, corners); cl->ClearRenderTargetView(h, half, 1, &mid);
            std::swap(b.Transition.StateBefore, b.Transition.StateAfter); cl->ResourceBarrier(1, &b); cl->Close();
            ID3D12CommandList *l = cl; q->ExecuteCommandLists(1, &l);
            q->Signal(f, ++fv); f->SetEventOnCompletion(fv, ev); WaitForSingleObject(ev, 5000);
            r->Release();
            CHECK_HR(s->Present(0, 0));
        }
        pump(50);
    }
    pump(200);
    return true;
}
/* an OpenGL window with 8 alpha bits, cleared to blue with alpha 0 */
static bool gl_window(HWND h)
{
    PIXELFORMATDESCRIPTOR pf = {}; pf.nSize = sizeof pf; pf.nVersion = 1; pf.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
    pf.iPixelType = PFD_TYPE_RGBA; pf.cColorBits = 32; pf.cAlphaBits = 8; pf.cDepthBits = 24;
    HDC d = GetDC(h);
    int f = ChoosePixelFormat(d, &pf);
    if (!f) { printf("DCOMP ALPHA SKIP: no OpenGL\n"); return false; }
    CHECK(SetPixelFormat(d, f, &pf));
    CHECK(DescribePixelFormat(d, f, sizeof pf, &pf) && pf.cAlphaBits == 8);
    HGLRC rc = wglCreateContext(d);
    CHECK(rc && wglMakeCurrent(d, rc));
    if (!rc) return true;
    for (int i = 0; i < 4; i++) { glClearColor(0, 0, 1, 0); glClear(GL_COLOR_BUFFER_BIT); CHECK(SwapBuffers(d)); pump(20); }
    CHECK(wglMakeCurrent(NULL, NULL));
    return true;
}
static void switches()
{
    hook_t hook = test_hook();
    Kid k = kid(parent_window(false), 10, 10, W, H, 0);
    IDXGISwapChain1 *o = swapchain(W, H, DXGI_ALPHA_MODE_IGNORE), *a = swapchain(W, H, DXGI_ALPHA_MODE_PREMULTIPLIED);
    content(k, o); present(o, 5, 0xFF2040C0u, 0, true); pump(200);
    CHECK(hook(9) == 0);
    printf("DCOMP SWITCH BEGIN\n");
    content(k, a); present(a, 5, 0xFF2040C0u, 0); pump(200);
    CHECK(hook(9) == 1);
    content(k, o); present(o, 70, 0xFF2040C0u, 0, true); pump(200);   /* (opaque again after 60 frames: one change before) */
    CHECK(hook(9) == 0);
    content(k, a); present(a, 5, 0xFF2040C0u, 0); pump(200);
    CHECK(hook(9) == 1);
    /* ... and as the animator takes it over, with a swapchain of its own */
    printf("DCOMP SWITCH ANIMATOR\n");
    IDCompositionAnimation *an = NULL;
    CHECK_HR(dc->CreateAnimation(&an));
    if (fails) return;
    CHECK_HR(an->AddCubic(0, 0, 10, 0, 0)); CHECK_HR(an->End(1, 10)); CHECK_HR(k.v->SetOffsetX(an)); CHECK_HR(dc->Commit());
    pump(700);
    CHECK(hook(5) == 1 && hook(9) == 1);
    printf("DCOMP SWITCH END\n");
}
static void devices()
{
    hook_t hook = test_hook();
    HWND w = top(L"devices", 300, 200, NULL, 0); pump(100);
    IDCompositionTarget *t = NULL; IDCompositionVisual2 *root = NULL, *back = NULL, *item = NULL;
    CHECK_HR(dc->CreateTargetForHwnd(w, TRUE, &t)); CHECK_HR(dc->CreateVisual(&root)); CHECK_HR(dc->CreateVisual(&back)); CHECK_HR(dc->CreateVisual(&item));
    if (fails) return;
    CHECK_HR(root->AddVisual(back, FALSE, NULL)); CHECK_HR(root->AddVisual(item, TRUE, back)); CHECK_HR(t->SetRoot(root));
    D2D_MATRIX_3X2_F half = { { { 0.5f, 0, 0, 0.5f, 40, 40 } } };   /* scaled: drawn, not copied */
    CHECK_HR(item->SetTransform(half));
    IDXGISwapChain1 *b = swapchain(300, 200, DXGI_ALPHA_MODE_IGNORE), *i = swapchain(100, 100, DXGI_ALPHA_MODE_IGNORE);
    CHECK_HR(back->SetContent(b)); CHECK_HR(item->SetContent(i)); CHECK_HR(dc->Commit());
    hook(3);
    present(b, 2, 0xFF2040C0u, 0, true); present(i, 2, 0xFFFF0000u, 0, true);
    CHECK(hook(0x40000000 | 60 << 14 | 60) == 0xFFFF0000ll && hook(9) == 0);
    /* the window becomes transparent, but there is no swapchain for that */
    hook(10);
    CHECK_HR(back->SetContent(NULL)); CHECK_HR(dc->Commit());
    CHECK(hook(9) == 0);
    /* the program goes on with another device */
    ID3D11Device *d1 = dev; ID3D11DeviceContext *c1 = ctx;
    CHECK_HR(D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &dev, NULL, &ctx));
    CHECK(dev && dev != d1);
    if (fails) return;
    IDXGISwapChain1 *n = swapchain(100, 100, DXGI_ALPHA_MODE_IGNORE);
    CHECK_HR(item->SetContent(n)); CHECK_HR(dc->Commit());
    pump(600);   /* (a swapchain that failed is tried again after half a second) */
    /* (composing leaves the program's state on its context alone: with the first device's objects it saved that one's) */
    ctx->IASetPrimitiveTopology(D3D11_PRIMITIVE_TOPOLOGY_LINELIST);
    D3D11_VIEWPORT vp = { 1, 2, 33, 44, 0, 1 }, got = {}; UINT nvp = 1; D3D11_PRIMITIVE_TOPOLOGY topo;
    ctx->RSSetViewports(1, &vp);
    present(n, 3, 0xFF00FF00u, 0, true);
    CHECK(hook(9) == 1);
    ctx->IAGetPrimitiveTopology(&topo); ctx->RSGetViewports(&nvp, &got);
    if (topo != D3D11_PRIMITIVE_TOPOLOGY_LINELIST || nvp != 1 || memcmp(&vp, &got, sizeof vp))
        printf("FAIL: the program's state changed: topology %d, viewport %g %g %g %g\n", topo, got.TopLeftX, got.TopLeftY, got.Width, got.Height), fails++;
    long long in = hook(0x40000000 | 60 << 14 | 60), out = hook(0x40000000 | 20 << 14 | 20);
    if (in != 0xFF00FF00ll || out != 0) printf("FAIL: pixels %llx %llx, want ff00ff00 0\n", in, out), fails++;
    hook(4);
    dev = d1; ctx = c1;
}
static bool wait_go(const char *dir)
{
    char f[600]; snprintf(f, sizeof f, "Z:%s/go", dir);
    for (DWORD t0 = GetTickCount(); GetTickCount() - t0 < 20000; pump(50)) if (GetFileAttributesA(f) != INVALID_FILE_ATTRIBUTES) return true;
    printf("FAIL: no %s\n", f); fails++;
    return false;
}
/* a second process of ours on `parent`: its process handle; it runs until `stop` */
static HANDLE second(const char *what, HWND parent, HANDLE *stop)
{
    char ready[64], cmd[MAX_PATH + 100], exe[MAX_PATH];
    snprintf(ready, sizeof ready, "dcompalpha-ready-%lu", GetCurrentProcessId());
    HANDLE r = CreateEventA(NULL, TRUE, FALSE, ready);
    ready[11] = 's'; *stop = CreateEventA(NULL, TRUE, FALSE, ready);   /* "seady": the stop event */
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" second %s %lu %llx", exe, what, GetCurrentProcessId(), (unsigned long long)(ULONG_PTR)parent);
    STARTUPINFOA si = {}; si.cb = sizeof si; PROCESS_INFORMATION pi = {};
    if (!CreateProcessA(NULL, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { printf("FAIL: CreateProcess %lu\n", GetLastError()); fails++; return NULL; }
    CloseHandle(pi.hThread);
    HANDLE both[2] = { r, pi.hProcess };
    DWORD w, t0 = GetTickCount();
    while ((w = MsgWaitForMultipleObjects(2, both, FALSE, 1000, QS_ALLINPUT)) != WAIT_OBJECT_0 && w != WAIT_OBJECT_0 + 1 && GetTickCount() - t0 < 30000) pump(0);
    if (w == WAIT_OBJECT_0 + 1) {
        DWORD code = 1; GetExitCodeProcess(pi.hProcess, &code);
        if (code != 77) { printf("FAIL: the second process ended early with %lu\n", code); fails++; }
        CloseHandle(pi.hProcess); return NULL;
    }
    CHECK(w == WAIT_OBJECT_0);
    CloseHandle(r);
    return pi.hProcess;
}
static void end_second(HANDLE p, HANDLE stop)
{
    if (!p) return;
    SetEvent(stop);
    for (DWORD t0 = GetTickCount(); WaitForSingleObject(p, 0) != WAIT_OBJECT_0 && GetTickCount() - t0 < 10000;) pump(10);
    DWORD code = 1; GetExitCodeProcess(p, &code);
    if (code) { printf("FAIL: the second process: %lu\n", code); fails++; }
    CloseHandle(p);
}
/* a tree that covers a w x h window with ignored alpha */
static IDXGISwapChain1 *full(HWND h, int w, int hh, DXGI_ALPHA_MODE a, int n, IDCompositionTarget **t)
{
    IDCompositionVisual2 *v = NULL;
    CHECK_HR(dc->CreateTargetForHwnd(h, TRUE, t)); CHECK_HR(dc->CreateVisual(&v));
    IDXGISwapChain1 *s = swapchain(w, hh, a);
    if (!*t || !v || !s) ExitProcess(1);
    CHECK_HR(v->SetContent(s)); CHECK_HR((*t)->SetRoot(v)); CHECK_HR(dc->Commit());
    present(s, n, 0xFF2040C0u, 0x00400040u);
    return s;
}
static double per_present(IDXGISwapChain1 *s, int n)
{
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    for (int i = 0; i < 20; i++) s->Present(0, 0);
    QueryPerformanceCounter(&a);
    for (int i = 0; i < n; i++) s->Present(0, 0);
    QueryPerformanceCounter(&b);
    return (double)(b.QuadPart - a.QuadPart) * 1e6 / f.QuadPart / n;
}
static void bench(HWND w1, HWND w2, HWND w3, int n)
{
    IDCompositionTarget *t = NULL, *t2 = NULL;
    IDXGISwapChain1 *p = swapchain(300, 200, DXGI_ALPHA_MODE_IGNORE, w1), *o = full(w2, 300, 200, DXGI_ALPHA_MODE_IGNORE, 3, &t), *m = full(w3, 300, 200, DXGI_ALPHA_MODE_PREMULTIPLIED, 3, &t2);
    present(p, 3, 0xFF2040C0u, 0, true);
    double r[3] = { 1e9, 1e9, 1e9 };
    const char *only = getenv("BENCH_KIND");   /* 0-2: that one alone (instructions with perf stat: the difference of two N) */
    IDXGISwapChain1 *s[3] = { p, o, m };
    for (int i = 0; i < 15; i++) if (!only || atoi(only) == i % 3) { double v = per_present(s[i % 3], n); if (v < r[i % 3]) r[i % 3] = v; }
    printf("us per present (best of 5 x %d): plain %.2f, dcomp opaque %.2f, dcomp premultiplied %.2f\n", n, r[0], r[1], r[2]);
}
static int run_second(char **argv)
{
    char ready[64]; HWND parent = (HWND)(ULONG_PTR)strtoull(argv[4], NULL, 16);
    snprintf(ready, sizeof ready, "dcompalpha-ready-%s", argv[3]);
    HANDLE r = OpenEventA(EVENT_MODIFY_STATE, FALSE, ready);
    ready[11] = 's';
    HANDLE stop = OpenEventA(SYNCHRONIZE, FALSE, ready);
    CHECK(r && stop && IsWindow(parent));
    HANDLE third = NULL, stop3 = NULL;
    if (!strcmp(argv[2], "nest")) {
        HWND k = CreateWindowExW(EX_NOREDIR, L"dcompalpha", L"", WS_CHILD | WS_VISIBLE | WS_CLIPCHILDREN, 0, 0, PW, PH, parent, NULL, GetModuleHandleW(NULL), NULL);
        CHECK(k != NULL);
        pump(100);
        ReleaseDC(k, GetDC(k));   /* as a browser: it asks for a DC (BeginPaint) and draws nothing */
        if (!(third = second("children", k, &stop3))) return fails ? 1 : 77;
    } else if (!open_devices()) return fails ? 1 : 77;
    if (third) {}
    else if (!strcmp(argv[2], "children")) children(parent, EX_NOREDIR);
    else if (!strcmp(argv[2], "full")) { Kid k = {}; IDCompositionTarget *t = NULL; k.w = CreateWindowExW(EX_NOREDIR, L"dcompalpha", L"", WS_CHILD | WS_VISIBLE, 0, 0, 300, 200, parent, NULL, GetModuleHandleW(NULL), NULL); pump(100); full(k.w, 300, 200, DXGI_ALPHA_MODE_IGNORE, 5, &t); pump(200); }
    else {
        HWND k[3]; for (int i = 0; i < 3; i++) k[i] = CreateWindowExW(EX_NOREDIR, L"dcompalpha", L"", WS_CHILD | WS_VISIBLE, i * 310, 0, 300, 200, parent, NULL, GetModuleHandleW(NULL), NULL);
        pump(100); bench(k[0], k[1], k[2], atoi(argv[2]));
    }
    fflush(stdout);
    SetEvent(r);
    for (DWORD t0 = GetTickCount(); WaitForSingleObject(stop, 0) != WAIT_OBJECT_0 && GetTickCount() - t0 < 30000;) pump(20);
    end_second(third, stop3);
    return fails ? 1 : 0;
}
int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    WNDCLASSW wc = {}; wc.lpfnWndProc = proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"dcompalpha";
    RegisterClassW(&wc);
    const char *mode = argc > 1 ? argv[1] : "";
    if (argc > 4 && !strcmp(mode, "second")) return run_second(argv);
    if (argc > 2 && (!strcmp(mode, "own") || !strcmp(mode, "layered"))) {
        if (!open_devices()) return fails ? 1 : 0;
        children(parent_window(!strcmp(mode, "layered")), 0);
        printf("DCOMP ALPHA SHOWN\n");
        wait_go(argv[2]);
    } else if (argc > 2 && !strcmp(mode, "popup")) {
        if (!open_devices()) return fails ? 1 : 0;
        HWND p = parent_window(false); RECT r;
        ShowWindow(p, SW_MAXIMIZE); pump(300);
        GetWindowRect(p, &r);
        CHECK(IsZoomed(p) && r.right - r.left > PW && r.bottom - r.top > PH);
        InvalidateRect(p, NULL, TRUE); UpdateWindow(p); pump(100);
        Kid k = {};
        k.w = CreateWindowExW(EX_NOREDIR | WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST, L"dcompalpha", L"", WS_POPUP, r.left + 100, r.top + 100, W, H, p, NULL, GetModuleHandleW(NULL), NULL);
        CHECK_HR(dc->CreateTargetForHwnd(k.w, TRUE, &k.t)); CHECK_HR(dc->CreateVisual(&k.v));
        if (!k.t || !k.v) return 1;
        CHECK_HR(k.t->SetRoot(k.v));
        IDXGISwapChain1 *s = swapchain(W, H, DXGI_ALPHA_MODE_PREMULTIPLIED);
        content(k, s); present(s, 1, 0xFF0000FFu, 0);
        ShowWindow(k.w, SW_SHOWNOACTIVATE); pump(100);
        present(s, 3, 0xFF0000FFu, 0); pump(200);
        printf("DCOMP ALPHA SHOWN\n");
        wait_go(argv[2]);
    } else if (argc > 2 && !strcmp(mode, "gl")) {
        HWND k = CreateWindowExW(0, L"dcompalpha", L"", WS_CHILD | WS_VISIBLE, 10, 10, W, H, parent_window(false), NULL, GetModuleHandleW(NULL), NULL);
        if (!gl_window(k)) return fails ? 1 : 0;
        pump(200);
        printf("DCOMP ALPHA SHOWN\n");
        wait_go(argv[2]);
    } else if (argc > 2 && !strcmp(mode, "d3d12")) {
        if (!open_devices()) return fails ? 1 : 0;
        if (!children12(parent_window(false))) return fails ? 1 : 0;
        printf("DCOMP ALPHA SHOWN\n");
        wait_go(argv[2]);
    } else if (argc > 2 && (!strcmp(mode, "remote") || !strcmp(mode, "nested") || !strcmp(mode, "again"))) {
        HWND w = parent_window(true);
        HANDLE stop = NULL, p = second(strcmp(mode, "remote") ? "nest" : "children", w, &stop);
        if (!p) return fails ? 1 : 0;
        if (!strcmp(mode, "again")) hide_and_show(w);
        printf("DCOMP ALPHA SHOWN\n");
        wait_go(argv[2]);
        end_second(p, stop);
    } else if (!strcmp(mode, "opaque")) {
        if (!open_devices()) return fails ? 1 : 0;
        HWND a = top(L"plain", 300, 200, NULL, 0), b = top(L"tree", 300, 200, NULL, 0); IDCompositionTarget *t = NULL;
        pump(100);
        present(swapchain(300, 200, DXGI_ALPHA_MODE_IGNORE, a), 5, 0xFF2040C0u, 0, true);
        full(b, 300, 200, DXGI_ALPHA_MODE_IGNORE, 5, &t);
        /* a window that showed a transparent tree (the size tells its buffers apart), then the program's own swapchain */
        HWND c = top(L"both", 280, 200, NULL, 0); IDCompositionTarget *t2 = NULL;
        pump(50);
        IDXGISwapChain1 *s = full(c, 280, 200, DXGI_ALPHA_MODE_PREMULTIPLIED, 3, &t2);
        t2->Release(); s->Release();
        CHECK(SetWindowPos(c, NULL, 0, 0, 300, 200, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE)); pump(50);
        present(swapchain(300, 200, DXGI_ALPHA_MODE_IGNORE, c), 5, 0xFF2040C0u, 0, true);
        pump(200);
        if (!fails) printf("DCOMP OPAQUE OK\n");
        return fails ? 1 : 0;
    } else if (!strcmp(mode, "opaque-remote")) {
        HANDLE stop = NULL, p = second("full", parent_window(false), &stop);
        if (p) end_second(p, stop);
        if (p && !fails) printf("DCOMP OPAQUE OK\n");
        return fails ? 1 : 0;
    } else if (!strcmp(mode, "switch") || !strcmp(mode, "devices")) {
        if (!open_devices()) return fails ? 1 : 0;
        if (!strcmp(mode, "switch")) switches(); else devices();
        if (!fails) printf(!strcmp(mode, "switch") ? "DCOMP SWITCH OK\n" : "DCOMP DEVICES OK\n");
        return fails ? 1 : 0;
    } else if (argc > 2 && !strcmp(mode, "bench")) {
        if (argc > 3) { HANDLE stop = NULL, p = second(argv[2], top(L"host", 930, 200, NULL, 0), &stop); end_second(p, stop); }
        else if (open_devices()) { HWND h[3]; for (int i = 0; i < 3; i++) { WCHAR n[8] = L"bench0"; n[5] = (WCHAR)(L'0' + i); h[i] = top(n, 300, 200, NULL, 0); } pump(100); bench(h[0], h[1], h[2], atoi(argv[2])); }
        return fails ? 1 : 0;
    } else { printf("usage: own|layered|remote|nested|again|popup|d3d12|gl DIR, opaque, opaque-remote, switch, devices, bench N [remote]\n"); return 2; }
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("DCOMP ALPHA OK\n");
    return 0;
}
