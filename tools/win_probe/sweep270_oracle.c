/*
 * sweep270_oracle.c - suite "q1440picture" (PIC-10): what a window shows after its swapchain was destroyed.
 *   Steps of a case: "paint X left" fills the left half of the client area with GDI (GetDC), "paint white" all of it; the swapchain shows red.
 *   Every look: the colour on the screen in the left and the right half, and the colour GetPixel gives from the window's own DC (left/right).
 * Frame and output: see q1440.h.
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
#pragma comment(lib, "uuid.lib")

static ID3D11Device *g_d; static ID3D11DeviceContext *g_c; static IDXGIFactory2 *g_fa; static char o_[4000]; static int g_warp;
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static int g_erase;     /* the class brush is yellow: 1 lets DefWindowProc erase with it */
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_ERASEBKGND && !g_erase) return 1;
    if (m == WM_PAINT) { PAINTSTRUCT p; BeginPaint(w, &p); EndPaint(w, &p); return 0; }
    return DefWindowProcW(w, m, a, b);
}
static void pump(DWORD ms) { DWORD t = GetTickCount(); MSG m; do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); } while (GetTickCount() - t < ms); }
static const char *name(COLORREF c)
{
    static char b[2][16]; static int k; int r = GetRValue(c), g = GetGValue(c), l = GetBValue(c); if (c == CLR_INVALID) return "none";
    if (r > 240 && g < 15 && l < 15) return "red"; if (r < 15 && g > 240 && l < 15) return "green"; if (r < 15 && g < 15 && l > 240) return "blue"; if (r > 240 && g > 240 && l > 240) return "white"; if (!r && !g && !l) return "black"; if (r > 240 && g > 240 && l < 15) return "yellow"; if (r < 15 && g > 240 && l > 240) return "behind";
    k ^= 1; sprintf(b[k], "%02X%02X%02X", r, g, l); return b[k];
}
static void look(HWND w)
{
    HDC s, m, d; HBITMAP b; POINT p = { 0, 0 }; COLORREF c[2]; pump(20); DwmFlush(); DwmFlush(); pump(40); ClientToScreen(w, &p);
    s = GetDC(NULL); m = CreateCompatibleDC(s); b = CreateCompatibleBitmap(s, 200, 100); SelectObject(m, b); BitBlt(m, 0, 0, 200, 100, s, p.x, p.y, SRCCOPY | CAPTUREBLT); c[0] = GetPixel(m, 50, 50); c[1] = GetPixel(m, 150, 50); DeleteDC(m); DeleteObject(b); ReleaseDC(NULL, s);
    SAY(" [%s", name(c[0])); SAY("/%s", name(c[1])); d = GetDC(w); c[0] = GetPixel(d, 50, 50); c[1] = GetPixel(d, 150, 50); ReleaseDC(w, d); SAY(" own %s", name(c[0])); SAY("/%s]", name(c[1]));
}
static void fill(HWND w, COLORREF c, int right) { HDC d = GetDC(w); RECT r = { 0, 0, 100, 100 }; HBRUSH b = CreateSolidBrush(c); r.right = right; FillRect(d, &r, b); DeleteObject(b); ReleaseDC(w, d); GdiFlush(); }
static IDXGISwapChain1 *g_s;
static HRESULT chain(HWND w, DXGI_SWAP_EFFECT e)
{
    DXGI_SWAP_CHAIN_DESC1 d; memset(&d, 0, sizeof d); d.Width = 200; d.Height = 100; d.Format = DXGI_FORMAT_B8G8R8A8_UNORM; d.SampleDesc.Count = 1; d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; d.BufferCount = 2; d.SwapEffect = e; return IDXGIFactory2_CreateSwapChainForHwnd(g_fa, (IUnknown *)g_d, w, &d, NULL, NULL, &g_s);
}
static HRESULT present(void) { ID3D11Texture2D *t = NULL; static DWORD px[20000]; int i; HRESULT h = 0; for (i = 0; i < 20000; i++) px[i] = 0xFFFF0000; for (i = 0; i < 2 && !h; i++) { h = IDXGISwapChain1_GetBuffer(g_s, 0, &IID_ID3D11Texture2D, (void **)&t); if (h) return h; ID3D11DeviceContext_UpdateSubresource(g_c, (ID3D11Resource *)t, 0, NULL, px, 800, 0); ID3D11Texture2D_Release(t); h = IDXGISwapChain1_Present(g_s, 1, 0); } return h; }
static BOOL d3d(void)
{
    IDXGIDevice *dx = NULL; IDXGIAdapter *ad = NULL; if (D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &g_d, NULL, &g_c)) { g_warp = 1; D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &g_d, NULL, &g_c); }
    return g_d && !ID3D11Device_QueryInterface(g_d, &IID_IDXGIDevice, (void **)&dx) && !IDXGIDevice_GetAdapter(dx, &ad) && !IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&g_fa);
}
/* W paint all white, G paint left green, B paint left blue, S swapchain, R present red (twice), D destroy it, F destroy it and flush the device, I invalidate and paint without erasing, E the same with the class brush, H hide and show, M move there and back, w wait 300 ms, L look */
static void grp_after(int arg)
{
    static const struct { const char *n, *do_; } st[] = {
        { "never_painted.red.destroyed", "SRLFLwLILGLwLBL" }, { "painted_white.red.destroyed", "WLSRLFLwLILGLwLBL" }, { "red.painted_green_while_it_lives.destroyed", "SRLGLwLFLwLBL" }, { "painted_white.red.painted_green_while_it_lives.destroyed", "WSRLGLwLFLwLBL" },
        { "red.painted_green.red_again.destroyed", "WSRLGLRLFLwL" }, { "a_swapchain_that_never_presented", "WLSLwLGLFLwLBL" }, { "painted_white.red.destroyed.erased_by_the_class_brush", "WSRLFLELGL" }, { "painted_white.red.destroyed.hidden_and_shown", "WSRLFHLGL" }, { "painted_white.red.destroyed.moved", "WSRLFMLGL" },
        { "painted_white.red.destroyed_without_a_flush", "WSRLDLwLGL" }, { "red.destroyed.a_second_swapchain", "SRLFLSLRLFLGL" }, { "red.destroyed.erased_while_nothing_was_painted_before", "SRLFELGL" } };
    static const struct { const char *n; DXGI_SWAP_EFFECT e; } ef[] = { { "FLIP_DISCARD", DXGI_SWAP_EFFECT_FLIP_DISCARD }, { "DISCARD", DXGI_SWAP_EFFECT_DISCARD }, { "FLIP_SEQUENTIAL", DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL }, { "SEQUENTIAL", DXGI_SWAP_EFFECT_SEQUENTIAL } }; int i, k; WNDCLASSW c; HWND back; BOOL ok = d3d(), on = FALSE; (void)arg;
    memset(&c, 0, sizeof c); c.lpfnWndProc = proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440pic"; c.hbrBackground = CreateSolidBrush(RGB(255, 255, 0)); RegisterClassW(&c); c.lpfnWndProc = DefWindowProcW; c.lpszClassName = L"q1440back"; c.hbrBackground = CreateSolidBrush(RGB(0, 255, 255)); RegisterClassW(&c);
    back = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440back", L"", WS_POPUP | WS_VISIBLE, 0, 0, 500, 400, NULL, NULL, c.hInstance, NULL); UpdateWindow(back); DwmIsCompositionEnabled(&on); INFO("setup", "Direct3D 11=%s composition=%d", !ok ? "none" : g_warp ? "WARP" : "hardware", on); if (!ok) return;
    for (k = 0; k < 4; k++) for (i = 0; i < (int)(sizeof st / sizeof *st); i++) {
        HWND w; const char *p; HRESULT h = 0; if (!CASE("%s.%s", ef[k].n, st[i].n)) continue; o_[0] = 0; g_erase = 0; g_s = NULL;
        w = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440pic", L"q", WS_POPUP | WS_VISIBLE, 100, 100, 200, 100, NULL, NULL, c.hInstance, NULL); pump(30);
        for (p = st[i].do_; *p; p++) switch (*p) {
        case 'W': SAY(" paint_white"); fill(w, RGB(255, 255, 255), 200); break; case 'G': SAY(" paint_green_left"); fill(w, RGB(0, 255, 0), 100); break; case 'B': SAY(" paint_blue_left"); fill(w, RGB(0, 0, 255), 100); break;
        case 'S': h = chain(w, ef[k].e); SAY(" create"); if (h) SAY("=%08lX", (unsigned long)h); break; case 'R': if (g_s) { h = present(); SAY(" present_red"); if (h) SAY("=%08lX", (unsigned long)h); } break;
        case 'F': case 'D': if (g_s) { ULONG n = IDXGISwapChain1_Release(g_s); g_s = NULL; if (*p == 'F') { ID3D11DeviceContext_ClearState(g_c); ID3D11DeviceContext_Flush(g_c); } SAY(" destroy"); if (n) SAY("(refs %lu)", n); } break;
        case 'I': case 'E': g_erase = *p == 'E'; SAY(g_erase ? " erase_and_paint" : " paint_without_drawing"); InvalidateRect(w, NULL, g_erase); UpdateWindow(w); break; case 'H': SAY(" hide_show"); ShowWindow(w, SW_HIDE); pump(60); ShowWindow(w, SW_SHOWNA); break;
        case 'M': SAY(" move"); SetWindowPos(w, NULL, 130, 130, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); pump(60); SetWindowPos(w, NULL, 100, 100, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); break; case 'w': SAY(" wait"); pump(300); break; default: look(w); }
        if (g_s) IDXGISwapChain1_Release(g_s); DestroyWindow(w); ID3D11DeviceContext_ClearState(g_c); ID3D11DeviceContext_Flush(g_c); pump(30); g_ret = 0; g_exc = 0; ROWST("%s", o_);
    }
    DestroyWindow(back);
}
static const Group groups[] = { { "after", grp_after, 0, 0, 80000 } };
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440picture"); }
