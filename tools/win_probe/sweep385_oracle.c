/*
 * sweep385_oracle.c - suite "q1440pace" (GFX-1, GFX-3): pace and result of Present for a window nobody sees; Direct3D 11 (Direct3D 12 and composition swapchains: sweep386).
 *   Row: for each way of presenting: calls, whole time, median and longest call in ms, processor time of the process in ms, the results in their order (code x how often).
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <initguid.h>
#include <d3d11.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <dwmapi.h>
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "d3d11.lib")
#pragma comment(lib, "d3d12.lib")
#pragma comment(lib, "dxgi.lib")
#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "uuid.lib")
static void sv_work(int m) { (void)m; }
enum { D11_FLIP, D11_BLT, D12_FLIP, D11_COMP, D12_COMP };
static ID3D11Device *d11; static ID3D11DeviceContext *ctx; static ID3D12Device *d12; static ID3D12CommandQueue *q12; static IDXGIFactory2 *fac; static IDXGISwapChain1 *sc; static HWND win;
static void pump(DWORD ms) { DWORD t = GetTickCount(); MSG m; do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); if (ms) Sleep(5); } while (GetTickCount() - t < ms); }
static double now(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return 1000.0 * (double)c.QuadPart / (double)f.QuadPart; }
static double cpu(void) { FILETIME a, b, k, u; ULARGE_INTEGER x, y; GetProcessTimes(GetCurrentProcess(), &a, &b, &k, &u); x.LowPart = k.dwLowDateTime; x.HighPart = k.dwHighDateTime; y.LowPart = u.dwLowDateTime; y.HighPart = u.dwHighDateTime; return (double)(x.QuadPart + y.QuadPart) / 1e4; }
static int up(const void *a, const void *b) { double x = *(const double *)a, y = *(const double *)b; return x < y ? -1 : x > y; }
static HRESULT device(int kind)
{
    HRESULT h = CreateDXGIFactory1(&IID_IDXGIFactory2, (void **)&fac); if (h) return h;
    if (kind == D12_FLIP || kind == D12_COMP) { D3D12_COMMAND_QUEUE_DESC q; memset(&q, 0, sizeof q); h = D3D12CreateDevice(NULL, D3D_FEATURE_LEVEL_11_0, &IID_ID3D12Device, (void **)&d12); if (h) return h; return ID3D12Device_CreateCommandQueue(d12, &q, &IID_ID3D12CommandQueue, (void **)&q12); }
    h = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_HARDWARE, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d11, NULL, &ctx); if (h) h = D3D11CreateDevice(NULL, D3D_DRIVER_TYPE_WARP, NULL, D3D11_CREATE_DEVICE_BGRA_SUPPORT, NULL, 0, D3D11_SDK_VERSION, &d11, NULL, &ctx); return h;
}
static HRESULT chain(int kind)
{
    DXGI_SWAP_CHAIN_DESC1 d; IUnknown *dev = d12 ? (IUnknown *)q12 : (IUnknown *)d11; memset(&d, 0, sizeof d); d.Format = DXGI_FORMAT_B8G8R8A8_UNORM; d.SampleDesc.Count = 1; d.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT; d.BufferCount = 2; d.SwapEffect = kind == D11_BLT ? DXGI_SWAP_EFFECT_DISCARD : DXGI_SWAP_EFFECT_FLIP_DISCARD;
    if (kind >= D11_COMP) { d.Width = 640; d.Height = 360; d.SwapEffect = DXGI_SWAP_EFFECT_FLIP_SEQUENTIAL; return IDXGIFactory2_CreateSwapChainForComposition(fac, dev, &d, NULL, &sc); }
    return IDXGIFactory2_CreateSwapChainForHwnd(fac, dev, win, &d, NULL, NULL, &sc);
}
static void draw(void) { ID3D11Texture2D *t = NULL; ID3D11RenderTargetView *v = NULL; static float c[4]; if (!d11 || IDXGISwapChain1_GetBuffer(sc, 0, &IID_ID3D11Texture2D, (void **)&t)) return; c[0] = c[0] > 0.9f ? 0 : c[0] + 0.1f; if (!ID3D11Device_CreateRenderTargetView(d11, (ID3D11Resource *)t, NULL, &v)) { ID3D11DeviceContext_ClearRenderTargetView(ctx, v, c); ID3D11RenderTargetView_Release(v); } ID3D11Texture2D_Release(t); }
static void run(const char *n, UINT iv, UINT fl, int cnt)
{
    static double t[100]; HRESULT last = 0; int i, same = 0; double t0 = now(), c0 = cpu(), all; char r[600] = "";
    for (i = 0; i < cnt; i++) { double a; HRESULT h; pump(0); draw(); a = now(); h = IDXGISwapChain1_Present(sc, iv, fl); t[i] = now() - a; if (i && h != last) { snprintf(r + strlen(r), sizeof r - strlen(r), " %08lXx%d", (unsigned long)last, same); same = 0; } last = h; same++; if (now() - t0 > 4000) { cnt = i + 1; break; } }
    all = now() - t0; c0 = cpu() - c0; snprintf(r + strlen(r), sizeof r - strlen(r), " %08lXx%d", (unsigned long)last, same); SAY(" | %s: %d calls %.0f ms, first %.1f %.1f %.1f", n, cnt, all, t[0], t[1], t[2]); qsort(t, (size_t)cnt, sizeof *t, up); SAY(", median %.2f, longest %.1f, cpu %.0f, results%s", t[cnt / 2], t[cnt - 1], c0, r);
}
static void all_runs(void) { run("Present(1,0)", 1, 0, 60); run("Present(0,0)", 0, 0, 60); run("Present(1,TEST)", 1, DXGI_PRESENT_TEST, 60); run("Present(1,DO_NOT_WAIT)", 1, DXGI_PRESENT_DO_NOT_WAIT, 60); run("Present(2,0)", 2, 0, 20); }
static void grp_pace(int kind)
{
    static const char *const st[] = { "shown", "minimized", "hidden", "covered", "off_the_screen", "minimized_before_the_swapchain", "never_shown", "cloaked", "client_area_0x0" }, *const kn[] = { "D3D11.FLIP_DISCARD", "D3D11.DISCARD", "D3D12.FLIP_DISCARD", "D3D11.composition_without_a_target", "D3D12.composition_without_a_target" };
    int i; HRESULT h; WNDCLASSW c; memset(&c, 0, sizeof c); c.lpfnWndProc = DefWindowProcW; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440pace"; c.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH); RegisterClassW(&c);
    if (CASE("%s.machine", kn[kind])) { DWM_TIMING_INFO ti; BOOL on = 0; DEVMODEW m; memset(&ti, 0, sizeof ti); ti.cbSize = sizeof ti; memset(&m, 0, sizeof m); m.dmSize = sizeof m; EnumDisplaySettingsW(NULL, ENUM_CURRENT_SETTINGS, &m); DwmIsCompositionEnabled(&on); h = DwmGetCompositionTimingInfo(NULL, &ti); o_[0] = 0; SAY("composition=%d timing=%08lX refresh %u/%u mode %lux%lu %lu Hz", on, (unsigned long)h, ti.rateRefresh.uiNumerator, ti.rateRefresh.uiDenominator, m.dmPelsWidth, m.dmPelsHeight, m.dmDisplayFrequency); put_row(); }
    for (i = 0; i < (kind >= D11_COMP ? 1 : 9); i++) if (CASE("%s.%s", kn[kind], kind >= D11_COMP ? "alone" : st[i])) {
        HWND cover = NULL; RECT r = { 0, 0, 0, 0 }; DXGI_SWAP_CHAIN_DESC1 d; BOOL on = TRUE; o_[0] = 0; h = device(kind); if (h) { SAY("no device %08lX", (unsigned long)h); put_row(); NEXT_PROCESS(); }
        if (kind < D11_COMP) { win = CreateWindowExW(0, L"q1440pace", L"q", i == 8 ? WS_POPUP : WS_OVERLAPPEDWINDOW, 100, 100, i == 8 ? 0 : 656, i == 8 ? 0 : 399, NULL, NULL, c.hInstance, NULL); if (i != 6) ShowWindow(win, SW_SHOW); if (i == 5) ShowWindow(win, SW_MINIMIZE); SetForegroundWindow(win); pump(300); }
        h = chain(kind); if (h) { SAY("no swapchain %08lX", (unsigned long)h); put_row(); NEXT_PROCESS(); }
        if (i && i != 5 && i != 6 && i != 8) run("before, shown", 1, 0, 10);
        if (i == 1) ShowWindow(win, SW_MINIMIZE); else if (i == 2) ShowWindow(win, SW_HIDE); else if (i == 3) { cover = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440pace", L"c", WS_POPUP | WS_VISIBLE, 0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN), NULL, NULL, c.hInstance, NULL); UpdateWindow(cover); } else if (i == 4) SetWindowPos(win, NULL, -5000, -5000, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); else if (i == 7) { h = DwmSetWindowAttribute(win, DWMWA_CLOAK, &on, sizeof on); if (h) SAY(" cloak=%08lX", (unsigned long)h); }
        pump(400); all_runs(); if (win) GetClientRect(win, &r); memset(&d, 0, sizeof d); IDXGISwapChain1_GetDesc1(sc, &d); SAY(" | client %ldx%ld swapchain %ux%u", r.right, r.bottom, d.Width, d.Height);
        if (i && i != 8) { on = FALSE; if (i == 1 || i == 5) ShowWindow(win, SW_RESTORE); else if (i == 2 || i == 6) ShowWindow(win, SW_SHOW); else if (i == 3) DestroyWindow(cover); else if (i == 4) SetWindowPos(win, NULL, 100, 100, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE); else DwmSetWindowAttribute(win, DWMWA_CLOAK, &on, sizeof on); run("visible again, at once", 1, 0, 20); }
        put_row(); NEXT_PROCESS(); }
}
static const Group groups[] = {
#ifdef Q385_TWELVE
    { "pace12", grp_pace, D12_FLIP, 0, 60000 }, { "pace11c", grp_pace, D11_COMP, 0, 10000 }, { "pace12c", grp_pace, D12_COMP, 0, 10000 } };
#define SUITE "q1440pace2"
#else
    { "pace11", grp_pace, D11_FLIP, 0, 42000 }, { "pace11b", grp_pace, D11_BLT, 0, 42000 } };
#define SUITE "q1440pace"
#endif
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, SUITE); }
