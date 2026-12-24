/* glass.h - windows of glass over a green window, a picture of four kinds of pixels, and what the screen shows of it (question 45) */
#include "../q20.h"
#include <dwmapi.h>
static void sv_work(int m) { (void)m; }
static int g_nc; /* g_nc: 1 WM_NCCALCSIZE returns 0, 2 only the caption goes */
static LRESULT CALLBACK proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if (m == WM_NCCREATE) SetWindowLongPtrW(w, GWLP_USERDATA, (LONG_PTR)((CREATESTRUCTW *)b)->lpCreateParams);
    if (m == WM_ERASEBKGND) { LONG_PTR k = GetWindowLongPtrW(w, GWLP_USERDATA); RECT r; HBRUSH h; if (k < 0) return 1; h = CreateSolidBrush(k == 0 ? RGB(0, 200, 0) : RGB(200, 200, 0)); GetClientRect(w, &r); FillRect((HDC)a, &r, h); DeleteObject(h); return 1; }
    if (m == WM_PAINT) { PAINTSTRUCT p; BeginPaint(w, &p); EndPaint(w, &p); return 0; }
    if (m == WM_NCCALCSIZE && a && g_nc && GetWindowLongPtrW(w, GWLP_USERDATA) == 2) { RECT *r = (RECT *)b; LONG t = r->top; if (g_nc == 1) return 0; DefWindowProcW(w, m, a, b); r->top = t; return 0; }
    return DefWindowProcW(w, m, a, b);
}
static void pump(DWORD ms) { DWORD t = GetTickCount(); MSG m; do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(10); } while (GetTickCount() - t < ms); }
static HWND win(DWORD ex, DWORD st, int x, int y, int w, int h, HWND parent, int kind)
{
    static WNDCLASSW c; if (!c.lpszClassName) { c.lpfnWndProc = proc; c.hInstance = GetModuleHandleW(NULL); c.lpszClassName = L"q1440glass"; c.style = CS_OWNDC; RegisterClassW(&c); }
    return CreateWindowExW(ex, L"q1440glass", L"q", st, x, y, w, h, parent, NULL, c.hInstance, (void *)(LONG_PTR)kind);
}
/* blocks of 40 x 40: opaque red, half red, nothing, colour without alpha */
static DWORD cell(int x, int y) { return y % 40 < 20 ? (x % 40 < 20 ? 0xFFFF0000 : 0x80800000) : (x % 40 < 20 ? 0 : 0x00800000); }
static HWND behind_;
static void behind(void) { behind_ = win(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, WS_POPUP | WS_VISIBLE, 0, 0, 1024, 768, NULL, 0); UpdateWindow(behind_); }
static HDC shot_; static DWORD *px_;
static void shot(void) { HDC s = GetDC(NULL); static HBITMAP b; if (!shot_) { BITMAPINFO bi; memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = 1024; bi.bmiHeader.biHeight = -768; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; shot_ = CreateCompatibleDC(s); b = CreateDIBSection(NULL, &bi, 0, (void **)&px_, NULL, 0); SelectObject(shot_, b); } BitBlt(shot_, 0, 0, 1024, 768, s, 0, 0, SRCCOPY); GdiFlush(); ReleaseDC(NULL, s); }
static DWORD at(int x, int y) { return x < 0 || y < 0 || x > 1023 || y > 767 ? 0x1000000 : px_[y * 1024 + x] & 0xFFFFFF; }
static const char *nm(DWORD c) { static char b[4][16]; static int i; if (c == 0x00C800) return "BEHIND"; if (c == 0xC8C800) return "OWN"; if (c == 0xFF0000) return "RED"; if (!c) return "BLACK"; if (c == 0xFFFFFF) return "WHITE"; i = (i + 1) & 3; sprintf(b[i], "%06lX", c); return b[i]; }
/* the four kinds of the block whose corner is at x, y of the window's client area */
static void block(HWND h, const char *n, int x, int y) { POINT p; p.x = x; p.y = y; ClientToScreen(h, &p); SAY(" %s=%s,", n, nm(at(p.x + 10, p.y + 10))); SAY("%s,", nm(at(p.x + 30, p.y + 10))); SAY("%s,", nm(at(p.x + 10, p.y + 30))); SAY("%s", nm(at(p.x + 30, p.y + 30))); }
static void gdi_picture(HWND h) { RECT r; HDC dc = GetDC(h), m = CreateCompatibleDC(dc); BITMAPINFO bi; DWORD *b; HBITMAP o; int x, y, w, z; GetClientRect(h, &r); w = r.right; z = r.bottom; if (w > 1100) w = 1100; if (z > 800) z = 800; if (w > 0 && z > 0) { memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = 40; bi.bmiHeader.biWidth = w; bi.bmiHeader.biHeight = -z; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; o = CreateDIBSection(NULL, &bi, 0, (void **)&b, NULL, 0); for (y = 0; y < z; y++) for (x = 0; x < w; x++) b[y * w + x] = cell(x, y); SelectObject(m, o); BitBlt(dc, 0, 0, w, z, m, 0, 0, SRCCOPY); GdiFlush(); DeleteDC(m); DeleteObject(o); } ReleaseDC(h, dc); }
static HRESULT extend(HWND h, int l, int r, int t, int b) { MARGINS m; m.cxLeftWidth = l; m.cxRightWidth = r; m.cyTopHeight = t; m.cyBottomHeight = b; return DwmExtendFrameIntoClientArea(h, &m); }
static HRESULT blur(HWND h) { DWM_BLURBEHIND bb; HRESULT r; memset(&bb, 0, sizeof bb); bb.dwFlags = DWM_BB_ENABLE | DWM_BB_BLURREGION; bb.fEnable = TRUE; bb.hRgnBlur = CreateRectRgn(0, 0, -1, -1); r = DwmEnableBlurBehindWindow(h, &bb); DeleteObject(bb.hRgnBlur); return r; }
static void raise_(HWND h) { SetWindowPos(h, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE); }
static void bye(HWND h) { DestroyWindow(h); g_nc = 0; pump(20); }
