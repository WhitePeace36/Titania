/*
 * sweep180_oracle.c - suite "q1440comp" (question 182 and the first list): which pixels are on the screen when a DirectComposition tree
 * with transparent parts lies over a window and its parent. A green window lies behind everything.
 *   tree    a target on a top-level window or on a child, topmost or not, with and without WS_EX_NOREDIRECTIONBITMAP, the swap chain
 *           with DXGI_ALPHA_MODE_PREMULTIPLIED, IGNORE or UNSPECIFIED. Five squares are read back: opaque red, half red over what is
 *           below, nothing (all zero), colour without alpha, and a place that the surface does not cover
 *   glass   the same place painted by GDI with alpha, after DwmExtendFrameIntoClientArea or DwmEnableBlurBehindWindow
 * The colours come from a copy of the screen (BitBlt from GetDC(NULL)). A control row says whether that copy shows our windows at all.
 * dcomp.h is C++ only: called by the place in the table. Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <initguid.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <dwmapi.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "ole32.lib")
#define VT(p, n, ...) ((HRESULT(WINAPI *)(void *, ##__VA_ARGS__))(*(void ***)(p))[n])

static ID3D11Device *g_d; static ID3D11DeviceContext *g_c; static IDXGIFactory2 *g_fa; static IDXGIDevice *g_dx;
static COLORREF b_col[3] = { RGB(0, 200, 0), RGB(0, 0, 200), RGB(200, 200, 0) };        /* behind, parent, the window itself */
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_NCCREATE) SetWindowLongPtrW(w, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW *)b)->lpCreateParams);     /* before the first WM_ERASEBKGND */
    if (m == WM_ERASEBKGND) { LONG_PTR k = GetWindowLongPtrW(w, GWLP_USERDATA); RECT r; HBRUSH h; if (k < 0) return 1; h = CreateSolidBrush(b_col[k]); GetClientRect(w, &r); FillRect((HDC)a, &r, h); DeleteObject(h); return 1; }
    if (m == WM_PAINT) { PAINTSTRUCT p; BeginPaint(w, &p); EndPaint(w, &p); return 0; } return DefWindowProcW(w, m, a, b);
}
static void pump(DWORD ms) { DWORD t = GetTickCount(); MSG m; do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); } while (GetTickCount() - t < ms); }
static HWND win(DWORD ex, DWORD st, int x, int y, int w, int h, HWND parent, int kind)
{
    static WNDCLASSW c; HWND r; if (!c.lpszClassName) { c.lpfnWndProc = proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440comp"; RegisterClassW(&c); }
    r = CreateWindowExW(ex, L"q1440comp", L"q", st, x, y, w, h, parent, NULL, c.hInstance, (void *)(LONG_PTR)kind); return r;
}
static BOOL d3d(void)
{
    static const D3D_DRIVER_TYPE ty[] = { D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP }; int i; IDXGIAdapter *ad = NULL;
    for (i = 0; i < 2 && !g_d; i++) D3D11CreateDevice(NULL, ty[i], NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &g_d, NULL, &g_c);
    if (!g_d || ID3D11Device_QueryInterface(g_d, &IID_IDXGIDevice, (void **)&g_dx) || IDXGIDevice_GetAdapter(g_dx, &ad)) return FALSE; return IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&g_fa) == S_OK;
}
/* the picture: 100 x 100, four squares of 50 */
static void picture(DWORD *p) { int x, y; for (y = 0; y < 100; y++) for (x = 0; x < 100; x++) p[y * 100 + x] = y < 50 ? (x < 50 ? 0xFFFF0000 : 0x80800000) : (x < 50 ? 0 : 0x00800000); }
static IDXGISwapChain1 *chain(DXGI_ALPHA_MODE am, HRESULT *hr)
{
    DXGI_SWAP_CHAIN_DESC1 d; IDXGISwapChain1 *s = NULL; ID3D11Texture2D *t = NULL; static DWORD px[10000]; int i; memset(&d, 0, sizeof d); d.Width = d.Height = 100; d.Format = DXGI_FORMAT_B8G8R8A8_UNORM; d.SampleDesc.Count = 1; d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; d.BufferCount = 2; d.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; d.AlphaMode = am;
    *hr = IDXGIFactory2_CreateSwapChainForComposition(g_fa, (IUnknown *)g_d, &d, NULL, &s); if (*hr) return NULL; picture(px);
    for (i = 0; i < 2; i++) { *hr = IDXGISwapChain1_GetBuffer(s, 0, &IID_ID3D11Texture2D, (void **)&t); if (*hr) return s; ID3D11DeviceContext_UpdateSubresource(g_c, (ID3D11Resource *)t, 0, NULL, px, 400, 0); ID3D11Texture2D_Release(t); *hr = IDXGISwapChain1_Present(s, 0, 0); }
    return s;
}
/* the five places relative to the surface's corner on the screen, named if they are one of the plain colours */
static void look(int x, int y, char *o)
{
    static const POINT at[] = { { 25, 25 }, { 75, 25 }, { 25, 75 }, { 75, 75 }, { 125, 25 } }; static const char *const n[] = { "opaque", "half", "zero", "colour_without_alpha", "beside" }; HDC s = GetDC(NULL), m = CreateCompatibleDC(s); BITMAPINFO bi; void *bits = NULL; HBITMAP b; int i; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 150; bi.bmiHeader.biHeight = -100; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    b = CreateDIBSection(NULL, &bi, 0, &bits, NULL, 0); SelectObject(m, b); BitBlt(m, 0, 0, 150, 100, s, x, y, SRCCOPY); GdiFlush(); *o = 0;
    for (i = 0; i < 5; i++) { DWORD c = ((DWORD *)bits)[at[i].y * 150 + at[i].x] & 0xFFFFFF; sprintf(o + strlen(o), " %s=%06lX%s", n[i], c, c == 0x00C800 ? "(behind)" : c == 0x0000C8 ? "(parent)" : c == 0xC8C800 ? "(own window)" : c == 0xFF0000 ? "(surface)" : c == 0 ? "(black)" : ""); }
    DeleteDC(m); DeleteObject(b); ReleaseDC(NULL, s);
}
static HRESULT (WINAPI *mkdev)(IUnknown *, const GUID *, void **);
static const GUID IID_DDev = { 0xC37EA93A, 0xE7AA, 0x450D, { 0xB1, 0x6F, 0x97, 0x46, 0xCB, 0x04, 0x07, 0xF3 } };
static BOOL begin(void)
{
    HMODULE d = LoadLibraryW(L"dcomp.dll"); BOOL ok, on = FALSE; HWND a; char o[200]; mkdev = d ? GET(d, "DCompositionCreateDevice") : NULL; ok = d3d(); DwmIsCompositionEnabled(&on);
    a = win(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, WS_POPUP | WS_VISIBLE, 0, 0, 600, 400, NULL, 0); UpdateWindow(a); pump(300); look(100, 100, o); INFO("setup", "Direct3D 11=%d dcomp=%d composition=%d screen %dx%d; control, only the green window:%s", ok, mkdev != NULL, on, GetSystemMetrics(0), GetSystemMetrics(1), o); return ok && mkdev;
}
static void grp_tree(int arg)
{
    static const char *const an[] = { "UNSPECIFIED", "PREMULTIPLIED", "STRAIGHT", "IGNORE" }, *const wn[] = { "top_level", "child", "layered_top_level", "child_of_NOREDIRECTIONBITMAP_parent" }, *const pn[] = { "window_paints", "window_does_not_paint" }; int w, a, t, nr, p; (void)arg; if (!begin()) return;
    for (w = 0; w < 4; w++) for (nr = 0; nr < 2; nr++) for (t = 0; t < 2; t++) for (a = 0; a < 4; a++) for (p = 0; p < 2; p++) {
        HWND top, h, par = NULL; HRESULT hr, h1 = 0, h2 = 0, h3 = 0, h4 = 0; IDXGISwapChain1 *s; void *dev = NULL, *tg = NULL, *v = NULL; char o[300]; DWORD ex = nr ? WS_EX_NOREDIRECTIONBITMAP : 0; if ((a == 0 || a == 2) && (w || t || p)) continue; if (p && nr) continue; if (w == 2 && nr) continue;
        if (!CASE("%s.%s.%s.%s.%s", wn[w], nr ? "NOREDIRECTIONBITMAP" : "ordinary", t ? "topmost" : "not_topmost", an[a], pn[p])) continue;
        if (w == 1 || w == 3) { par = win(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | (w == 3 ? WS_EX_NOREDIRECTIONBITMAP : 0), WS_POPUP | WS_VISIBLE | WS_CLIPCHILDREN, 50, 50, 300, 250, NULL, 1); top = par; h = win(ex, WS_CHILD | WS_VISIBLE, 50, 50, 200, 150, par, p ? -1 : 2); }
        else top = h = win(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | ex | (w == 2 ? WS_EX_LAYERED : 0), WS_POPUP | WS_VISIBLE, 100, 100, 200, 150, NULL, p ? -1 : 2);
        if (w == 2) SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA); SetWindowPos(top, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE); if (par) UpdateWindow(par); UpdateWindow(h); pump(60);
        s = chain((DXGI_ALPHA_MODE)a, &hr); CALL(hr); if (!s) { ROWST("(CreateSwapChainForComposition)"); DestroyWindow(top); continue; }
        h1 = mkdev((IUnknown *)g_dx, &IID_DDev, &dev); if (dev) { h2 = VT(dev, 6, HWND, BOOL, void **)(dev, h, t, &tg); h3 = VT(dev, 7, void **)(dev, &v); if (v) h3 = VT(v, 15, IUnknown *)(v, (IUnknown *)s); if (tg) h4 = VT(tg, 3, void *)(tg, v); VT(dev, 3)(dev); VT(dev, 4)(dev); }
        pump(150); look(100, 100, o); ROWST("CreateDevice=%08lX CreateTargetForHwnd=%08lX SetContent=%08lX SetRoot=%08lX;%s", h1, h2, h3, h4, o);
        if (v) IUnknown_Release((IUnknown *)v); if (tg) IUnknown_Release((IUnknown *)tg); if (dev) { VT(dev, 3)(dev); IUnknown_Release((IUnknown *)dev); } IDXGISwapChain1_Release(s); DestroyWindow(top); pump(20);
    }
}
static void grp_glass(int arg)
{
    static const char *const wn[] = { "nothing", "ExtendFrame_-1", "ExtendFrame_0", "BlurBehind_whole", "BlurBehind_empty_region", "BlurBehind_off", "ExtendFrame_-1.opaque_swap_chain_ignore", "ExtendFrame_-1.HWND_swap_chain" }; int k, f; (void)arg; if (!begin()) return;
    for (k = 0; k < 6; k++) for (f = 0; f < 2; f++) {
        HWND h; HRESULT hr = 0; MARGINS all = { -1, -1, -1, -1 }, no = { 0, 0, 0, 0 }; DWM_BLURBEHIND bb; HDC dc, m; BITMAPINFO bi; void *bits; HBITMAP b; char o[300]; if (!CASE("%s.%s", wn[k], f ? "popup_with_frame" : "popup")) continue;
        h = win(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, f ? WS_POPUP | WS_VISIBLE | WS_THICKFRAME | WS_CAPTION : WS_POPUP | WS_VISIBLE, 100, 100, 200, 150, NULL, 2); SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE); memset(&bb, 0, sizeof bb); bb.dwFlags = DWM_BB_ENABLE | (k == 4 ? DWM_BB_BLURREGION : 0); bb.fEnable = k != 5; bb.hRgnBlur = k == 4 ? CreateRectRgn(0, 0, -1, -1) : NULL;
        CALL(k == 1 ? DwmExtendFrameIntoClientArea(h, &all) : k == 2 ? DwmExtendFrameIntoClientArea(h, &no) : k >= 3 ? DwmEnableBlurBehindWindow(h, &bb) : 0); (void)hr;
        memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 100; bi.bmiHeader.biHeight = -100; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; UpdateWindow(h); pump(50); dc = GetDC(h); m = CreateCompatibleDC(dc); b = CreateDIBSection(NULL, &bi, 0, &bits, NULL, 0); picture(bits); SelectObject(m, b); BitBlt(dc, 0, 0, 100, 100, m, 0, 0, SRCCOPY); GdiFlush(); ReleaseDC(h, dc); DwmFlush(); pump(150);
        { POINT p = { 0, 0 }; ClientToScreen(h, &p); look(p.x, p.y, o); } ROWST("%s", o); DeleteDC(m); DeleteObject(b); DestroyWindow(h); pump(20);
    }
}
static const Group groups[] = { { "tree", grp_tree, 0, 0, 40000 }, { "glass", grp_glass, 0, 0, 20000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440comp"); }
