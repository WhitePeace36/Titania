/*
 * sweep469_oracle.c - suite "q1440glasschain": question 45 a (rows D9-1, DWG-1): the alpha of what Direct3D 9, Direct3D 11 and OpenGL present into a window of glass, on the screen. The picture is that of run30/glass.h.
 */
#include "run30/glass.h"
#include <initguid.h>
#include <d3d9.h>
#include <d3d11.h>
#include <dxgi1_2.h>
#include <GL/gl.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "d3d9.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "opengl32.lib")
#endif
static void ready_(const char *what) { BOOL on = FALSE; DwmIsCompositionEnabled(&on); behind(); pump(200); shot(); INFO("setup", "%s composition=%d control: %s", what, on, nm(at(300, 300))); }
static const char *const gn[] = { "nothing", "ExtendFrame_-1", "blur" }, *const fn[] = { "popup", "popup_with_frame", "layered_255" };
static HWND glass(int g, int f) { HWND h = win(WS_EX_TOPMOST | WS_EX_TOOLWINDOW | (f == 2 ? WS_EX_LAYERED : 0), WS_POPUP | WS_VISIBLE | (f == 1 ? WS_CAPTION | WS_THICKFRAME : 0), 100, 100, 320, 280, NULL, 2); o_[0] = 0; if (f == 2) SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA); raise_(h); if (g == 1) extend(h, -1, -1, -1, -1); if (g == 2) blur(h); UpdateWindow(h); pump(30); return h; }
static void seen(HWND h) { DwmFlush(); pump(130); shot(); block(h, "middle", 120, 120); put_row(); }
static void grp_d3d9(int arg)
{
    static const char *const sn[] = { "DISCARD", "COPY", "FLIPEX" }; static const D3DFORMAT fm[] = { D3DFMT_A8R8G8B8, D3DFMT_X8R8G8B8 }; int s, a, g, f; IDirect3D9Ex *d9 = NULL; HRESULT hr; hr = Direct3DCreate9Ex(D3D_SDK_VERSION, &d9); { char t[60]; D3DCAPS9 c; HRESULT h2 = d9 ? IDirect3D9Ex_GetDeviceCaps(d9, 0, D3DDEVTYPE_HAL, &c) : 0; snprintf(t, 60, "Direct3DCreate9Ex=%08lX GetDeviceCaps=%08lX", hr, h2); ready_(t); } if (!d9) return;
    for (s = arg; s < arg + 1; s++) for (a = 0; a < 2; a++) for (g = 0; g < 3; g++) for (f = 0; f < 3; f++) if ((f < 2 || g) && CASE("%s.%s.%s.%s", sn[s], a ? "X8R8G8B8" : "A8R8G8B8", gn[g], fn[f])) {
        HWND h = glass(g, f); IDirect3DDevice9Ex *d = NULL; D3DPRESENT_PARAMETERS p; RECT c; int i, x, y; HRESULT r1, r2 = 1; GetClientRect(h, &c); memset(&p, 0, sizeof p); p.BackBufferWidth = c.right; p.BackBufferHeight = c.bottom; p.BackBufferFormat = fm[a]; p.BackBufferCount = s == 2 ? 2 : 1; p.SwapEffect = s == 0 ? D3DSWAPEFFECT_DISCARD : s == 1 ? D3DSWAPEFFECT_COPY : D3DSWAPEFFECT_FLIPEX; p.hDeviceWindow = h; p.Windowed = TRUE; p.PresentationInterval = D3DPRESENT_INTERVAL_IMMEDIATE;
        r1 = IDirect3D9Ex_CreateDeviceEx(d9, 0, D3DDEVTYPE_HAL, h, D3DCREATE_SOFTWARE_VERTEXPROCESSING | D3DCREATE_FPU_PRESERVE, &p, NULL, &d); SAY("CreateDeviceEx=%08lX", r1); if (!d) { put_row(); bye(h); continue; }
        for (i = 0; i < 3; i++) { IDirect3DDevice9Ex_Clear(d, 0, NULL, D3DCLEAR_TARGET, 0, 1, 0); for (y = 0; y < 280; y += 20) for (x = 0; x < 320; x += 20) if (cell(x, y)) { D3DRECT q; q.x1 = x; q.y1 = y; q.x2 = x + 20; q.y2 = y + 20; IDirect3DDevice9Ex_Clear(d, 1, &q, D3DCLEAR_TARGET, cell(x, y), 1, 0); } r2 = IDirect3DDevice9Ex_PresentEx(d, NULL, NULL, NULL, NULL, 0); } SAY(" Present=%08lX", r2); seen(h); IDirect3DDevice9Ex_Release(d); bye(h); }
}
static ID3D11Device *g_d; static ID3D11DeviceContext *g_c; static IDXGIFactory2 *g_fa;
static void grp_d3d11(int arg)
{
    static const char *const sn[] = { "DISCARD", "SEQUENTIAL", "FLIP_DISCARD", "FLIP_SEQUENTIAL" }, *const an[] = { "UNSPECIFIED", "PREMULTIPLIED", "STRAIGHT", "IGNORE" }; static const DXGI_SWAP_EFFECT se[] = { DXGI_SWAP_EFFECT_DISCARD, DXGI_SWAP_EFFECT_SEQUENTIAL, (DXGI_SWAP_EFFECT)4, DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL }; static const D3D_DRIVER_TYPE ty[] = { D3D_DRIVER_TYPE_HARDWARE, D3D_DRIVER_TYPE_WARP }; int s, a, g, f, i; IDXGIDevice *dx = NULL; IDXGIAdapter *ad = NULL; char t[60]; static DWORD pic[320 * 280];
    for (i = 0; i < 2 && !g_d; i++) D3D11CreateDevice(NULL, ty[i], NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &g_d, NULL, &g_c); if (g_d && !ID3D11Device_QueryInterface(g_d, &IID_IDXGIDevice, (void **)&dx) && !IDXGIDevice_GetAdapter(dx, &ad)) IDXGIAdapter_GetParent(ad, &IID_IDXGIFactory2, (void **)&g_fa); snprintf(t, 60, "device=%d factory=%d", g_d != NULL, g_fa != NULL); ready_(t); if (!g_fa) return;
    for (s = arg; s < arg + 2; s++) for (a = 0; a < 4; a++) for (g = 0; g < 3; g++) for (f = 0; f < 3; f++) if ((a != 2 || (!g && !f)) && (a != 1 || f < 2) && (f < 2 || g) && CASE("%s.%s.%s.%s", sn[s], an[a], gn[g], fn[f])) {
        HWND h = glass(g, f); DXGI_SWAP_CHAIN_DESC1 d; IDXGISwapChain1 *c = NULL; HRESULT r, r2 = 1; RECT q; int x, y; GetClientRect(h, &q); memset(&d, 0, sizeof d); d.Width = q.right; d.Height = q.bottom; d.Format = DXGI_FORMAT_B8G8R8A8_UNORM; d.SampleDesc.Count = 1; d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; d.BufferCount = s < 2 ? 1 : 2; d.SwapEffect = se[s]; d.AlphaMode = (DXGI_ALPHA_MODE)a; r = IDXGIFactory2_CreateSwapChainForHwnd(g_fa, (IUnknown *)g_d, h, &d, NULL, NULL, &c); SAY("CreateSwapChainForHwnd=%08lX", r); if (!c) { put_row(); bye(h); continue; }
        for (y = 0; y < q.bottom; y++) for (x = 0; x < q.right; x++) pic[y * q.right + x] = cell(x, y); for (i = 0; i < 3; i++) { ID3D11Texture2D *tx = NULL; if (IDXGISwapChain1_GetBuffer(c, 0, &IID_ID3D11Texture2D, (void **)&tx)) break; ID3D11DeviceContext_UpdateSubresource(g_c, (ID3D11Resource *)tx, 0, NULL, pic, (UINT)q.right * 4, 0); ID3D11Texture2D_Release(tx); r2 = IDXGISwapChain1_Present(c, 0, 0); } SAY(" Present=%08lX", r2); seen(h); IDXGISwapChain1_Release(c); ID3D11DeviceContext_ClearState(g_c); ID3D11DeviceContext_Flush(g_c); bye(h); }
}
static void grp_gl(int arg)
{
    static const char *const pn[] = { "alpha_8", "alpha_8_SUPPORT_COMPOSITION", "alpha_0", "alpha_8_one_buffer" }; int p, g, f; (void)arg; ready_("OpenGL");
    for (p = 0; p < 4; p++) for (g = 0; g < 3; g++) for (f = 0; f < 3; f++) if ((f < 2 || g) && CASE("%s.%s.%s", pn[p], gn[g], fn[f])) {
        HWND h = glass(g, f); HDC dc = GetDC(h); PIXELFORMATDESCRIPTOR d; HGLRC rc; int n, x, y, i; RECT c; GetClientRect(h, &c); memset(&d, 0, sizeof d); d.nSize = sizeof d; d.nVersion = 1; d.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | (p == 3 ? 0 : PFD_DOUBLEBUFFER) | (p == 1 ? 0x8000 : 0); d.cColorBits = p == 2 ? 24 : 32; d.cAlphaBits = p == 2 ? 0 : 8; n = ChoosePixelFormat(dc, &d); DescribePixelFormat(dc, n, sizeof d, &d); SAY("format flags=%lX color=%d alpha=%d", d.dwFlags, d.cColorBits, d.cAlphaBits); SetPixelFormat(dc, n, &d); rc = wglCreateContext(dc); if (!rc || !wglMakeCurrent(dc, rc)) { SAY(" no context/%lu", GetLastError()); put_row(); bye(h); continue; }
        for (i = 0; i < 3; i++) { glDisable(GL_SCISSOR_TEST); glClearColor(0, 0, 0, 0); glClear(GL_COLOR_BUFFER_BIT); glEnable(GL_SCISSOR_TEST); for (y = 0; y < 280; y += 20) for (x = 0; x < 320; x += 20) { DWORD v = cell(x, y); if (v) { glScissor(x, c.bottom - y - 20, 20, 20); glClearColor((float)((v >> 16) & 255) / 255, 0, 0, (float)(v >> 24) / 255); glClear(GL_COLOR_BUFFER_BIT); } } if (p == 3) glFinish(); else SwapBuffers(dc); } SAY(" error=%X", glGetError()); wglMakeCurrent(NULL, NULL); seen(h); wglDeleteContext(rc); ReleaseDC(h, dc); bye(h); }
}
static const Group groups[] = { { "d3d9d", grp_d3d9, 0, 0, 14000 }, { "d3d9c", grp_d3d9, 1, 0, 14000 }, { "d3d9f", grp_d3d9, 2, 0, 14000 }, { "d3d11", grp_d3d11, 0, 0, 20000 }, { "d3d11flip", grp_d3d11, 2, 0, 20000 }, { "gl", grp_gl, 0, 0, 16000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)gdi_picture; return frame_main(argc, argv, groups, 6, "q1440glasschain"); }
