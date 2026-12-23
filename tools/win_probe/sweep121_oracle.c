/*
 * sweep121_oracle.c - suite "q1440gui2": open questions of wave 1440, part 10. Frame and output: see q1440.h.
 *
 *   gui_env    the machine
 *   manifest   writes a manifest (Windows 10 aware) next to the copy of this program that the groups *.aware use
 *   top        windows with WS_EX_NOREDIRECTIONBITMAP set or cleared after creation, layered windows that were never drawn
 *   child      child windows with that style and layered child windows, also of another process
 *   meta       FillRect, FrameRect, InvertRect, Rectangle and PatBlt in a metafile with the rectangle upside down
 *   audio      multimedia calls with bad pointers, as far as they work without a sound device
 */
#include "q1440.h"
#include <mmsystem.h>
#ifdef _MSC_VER
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "winmm.lib")
#endif
#ifndef WS_EX_NOREDIRECTIONBITMAP
#define WS_EX_NOREDIRECTIONBITMAP 0x00200000
#endif
#define NRB WS_EX_NOREDIRECTIONBITMAP
#define RED RGB(255, 0, 0)          /* the window behind */
#define YELLOW RGB(255, 255, 0)     /* the parent */
#define GREEN RGB(0, 255, 0)        /* the first picture of the window */
#define BLUE RGB(0, 0, 255)         /* the second one */
#define PINK RGB(255, 0, 255)       /* the third one */

static PF(HRESULT, (WINAPI *g_flush))(void);
static void pump(DWORD ms)
{
    MSG m;
    DWORD t = GetTickCount();
    do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } Sleep(5); } while (GetTickCount() - t < ms);
}
static char *colour(COLORREF c)
{
    static char b[8][12];
    static int i;
    char *s = b[i++ & 7];
    c &= 0xFFFFFF;
    strcpy(s, c == RED ? "back" : c == YELLOW ? "parent" : c == GREEN ? "first" : c == BLUE ? "second" : c == PINK ? "third" : c == 0 ? "black" : c == 0xFFFFFF ? "white" : "");
    if (!*s) sprintf(s, "%06lX", c);
    return s;
}
static void paint(HWND h, COLORREF c)
{
    HDC dc = GetDC(h);
    HBRUSH b = CreateSolidBrush(c);
    RECT r;
    GetClientRect(h, &r);
    FillRect(dc, &r, b);
    DeleteObject(b);
    ReleaseDC(h, dc);
    GdiFlush();
}
/* a DIB of 200 x 200 in one colour */
static HDC dib(COLORREF c, HBITMAP *bm, DWORD **px)
{
    BITMAPINFO bi;
    HDC dc = CreateCompatibleDC(NULL);
    int i;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 200; bi.bmiHeader.biHeight = -200; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
    *bm = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)px, NULL, 0);
    SelectObject(dc, *bm);
    for (i = 0; i < 200 * 200; i++) (*px)[i] = 0xFF000000 | (DWORD)GetRValue(c) << 16 | (DWORD)GetGValue(c) << 8 | GetBValue(c);
    return dc;
}
#define PX(px, x, y) RGB((px)[(y) * 200 + (x)] >> 16 & 255, (px)[(y) * 200 + (x)] >> 8 & 255, (px)[(y) * 200 + (x)] & 255)

static char g_log[2600];
#define LOG(...) do { size_t u_ = strlen(g_log); if (u_ < sizeof g_log - 200) snprintf(g_log + u_, 200, __VA_ARGS__); } while (0)
static long last(void) { DWORD e = GetLastError(); return e == SEED ? -1L : (long)e; }    /* -1: untouched */
/* what is seen at the points (10,10) and (60,50) of the window: on the screen, through PrintWindow, in the window's DC */
static void snap(const char *label, HWND h)
{
    HBITMAP bm;
    DWORD *px;
    HDC dc, s;
    POINT o = { 0, 0 };
    int f;
    pump(100);
    if (g_flush) { g_flush(); g_flush(); }
    pump(20);
    ClientToScreen(h, &o);
    s = GetDC(NULL);
    dc = dib(RGB(1, 2, 3), &bm, &px);
    BitBlt(dc, 0, 0, 100, 80, s, o.x, o.y, SRCCOPY);
    GdiFlush();
    LOG("%s: screen=%s,%s", label, colour(PX(px, 10, 10)), colour(PX(px, 60, 50)));
    ReleaseDC(NULL, s);
    DeleteDC(dc); DeleteObject(bm);
    for (f = 0; f < 2; f++) {
        BOOL r;
        dc = dib(RGB(1, 2, 3), &bm, &px);       /* 030201 in the log: nothing was drawn */
        r = PrintWindow(h, dc, f ? 2 /* PW_RENDERFULLCONTENT */ : 0);
        GdiFlush();
        LOG(" print%d=%d,%s", f * 2, r, colour(PX(px, 60, 50)));
        DeleteDC(dc); DeleteObject(bm);
    }
    s = GetDC(h);
    LOG(" dc=%s ex=%lX; ", colour(GetPixel(s, 60, 50)), (DWORD)GetWindowLongPtrW(h, GWL_EXSTYLE) & (NRB | WS_EX_LAYERED));
    ReleaseDC(h, s);
}
static LRESULT CALLBACK quiet_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    PAINTSTRUCT ps;
    if (m == WM_ERASEBKGND) return 1;
    if (m == WM_PAINT) { BeginPaint(h, &ps); EndPaint(h, &ps); return 0; }
    if (m == WM_APP) { paint(h, BLUE); SetPropW(h, L"q_step", (HANDLE)2); return 0; }
    if (m == WM_APP + 1) { PostQuitMessage(0); return 0; }
    return DefWindowProcW(h, m, w, l);
}
static HWND g_back;
static void gui_init(void)
{
    WNDCLASSW c;
    HMODULE d = LoadLibraryW(L"dwmapi.dll");
    g_flush = d ? GET(d, "DwmFlush") : NULL;
    memset(&c, 0, sizeof c);
    c.hInstance = GetModuleHandleW(NULL);
    c.hCursor = LoadCursorW(NULL, (const WCHAR *)IDC_ARROW);
    c.lpfnWndProc = quiet_proc; c.lpszClassName = L"q1440quiet";
    RegisterClassW(&c);
    c.lpfnWndProc = DefWindowProcW; c.lpszClassName = L"q1440back"; c.hbrBackground = CreateSolidBrush(RED);
    RegisterClassW(&c);
}
static void back(void)
{
    g_back = CreateWindowExW(WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440back", L"", WS_POPUP | WS_VISIBLE, 100, 100, 400, 300, NULL, NULL, GetModuleHandleW(NULL), NULL);
    UpdateWindow(g_back);
    pump(30);
}
static HWND top_window(DWORD ex, int visible)
{
    HWND h = CreateWindowExW(ex | WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440quiet", L"", WS_POPUP, 150, 150, 120, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    if (visible) { ShowWindow(h, SW_SHOWNOACTIVATE); pump(20); }
    return h;
}
static void change_ex(HWND h, DWORD set, DWORD clear)
{
    LONG_PTR now = GetWindowLongPtrW(h, GWL_EXSTYLE), r;
    long e;
    SetLastError(SEED);
    r = SetWindowLongPtrW(h, GWL_EXSTYLE, (now | set) & ~(LONG_PTR)clear);
    e = last();
    LOG("[SetWindowLongPtr old=%lX error=%ld] ", (DWORD)r & (NRB | WS_EX_LAYERED), e);
}
static void slwa(HWND h)
{
    BOOL r;
    long e;
    SetLastError(SEED);
    r = SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA);
    e = last();
    LOG("[SetLayeredWindowAttributes=%d/%ld] ", r, e);
}
/* UpdateLayeredWindow with an opaque picture; w: the size, 0: no size given; dirty: only this much is dirty */
static BOOL ulw(HWND h, COLORREF c, int w, int hgt, int dirty, long *err)
{
    HBITMAP bm;
    DWORD *px;
    HDC dc = dib(c, &bm, &px);
    SIZE sz;
    POINT z = { 0, 0 };
    BLENDFUNCTION b = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
    RECT d = { 0, 0, 0, 0 };
    BOOL r;
    long e;
    sz.cx = w; sz.cy = hgt;
    d.right = d.bottom = dirty;
    SetLastError(SEED);
    if (dirty) {
        UPDATELAYEREDWINDOWINFO u;
        memset(&u, 0, sizeof u);
        u.cbSize = sizeof u; u.psize = w ? &sz : NULL; u.hdcSrc = dc; u.pptSrc = &z; u.pblend = &b; u.dwFlags = ULW_ALPHA; u.prcDirty = &d;
        r = UpdateLayeredWindowIndirect(h, &u);
    } else r = UpdateLayeredWindow(h, NULL, NULL, w ? &sz : NULL, dc, &z, 0, &b, ULW_ALPHA);
    e = last();
    if (err) *err = e;
    else LOG("[UpdateLayeredWindow=%d/%ld] ", r, e);
    DeleteDC(dc); DeleteObject(bm);
    return r;
}

static void grp_top(int arg)
{
    static const char *const cn[] = { "plain", "created_with_style", "style_set_later", "style_cleared_later", "style_set_while_hidden", "style_cleared_while_hidden", "layered.no_attributes", "layered.style_set_later",
        "layered.attributes_then_noredirection", "layered_and_style.attributes", "layered_and_style.UpdateLayeredWindow", "UpdateLayeredWindow.full", "UpdateLayeredWindow.first_partial_dirty", "UpdateLayeredWindow.second_partial_dirty",
        "UpdateLayeredWindow.first_smaller_size", "UpdateLayeredWindow.first_no_size", "UpdateLayeredWindow.then_attributes", "attributes.then_UpdateLayeredWindow" };
    int i;
    (void)arg;
    gui_init();
    INFO("setup", "DwmFlush=%d screen=%dx%d", g_flush != NULL, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN));
    for (i = 0; i < 18; i++) {
        HWND h = NULL;
        RECT r;
        if (!CASE("%s", cn[i])) continue;
        g_log[0] = 0;
        back();
        switch (i) {
        case 0: h = top_window(0, 1); snap("shown", h); paint(h, GREEN); snap("painted", h); break;
        case 1: h = top_window(NRB, 1); snap("shown", h); paint(h, GREEN); snap("painted", h); break;
        case 2: case 3:
            h = top_window(i == 2 ? 0 : NRB, 1); paint(h, GREEN); snap("painted", h);
            if (i == 2) change_ex(h, NRB, 0); else change_ex(h, 0, NRB);
            snap("changed", h); paint(h, BLUE); snap("painted", h);
            SetWindowPos(h, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED); snap("frame_changed", h);
            SetWindowPos(h, NULL, 0, 0, 130, 110, SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE); paint(h, PINK); snap("resized_painted", h);
            ShowWindow(h, SW_HIDE); pump(30); ShowWindow(h, SW_SHOWNOACTIVATE); pump(30);
            paint(h, GREEN); snap("hidden_shown_painted", h); break;
        case 4: h = top_window(0, 0); change_ex(h, NRB, 0); ShowWindow(h, SW_SHOWNOACTIVATE); pump(30); paint(h, GREEN); snap("shown_painted", h); break;
        case 5: h = top_window(NRB, 0); change_ex(h, 0, NRB); ShowWindow(h, SW_SHOWNOACTIVATE); pump(30); paint(h, GREEN); snap("shown_painted", h); break;
        case 6: h = top_window(WS_EX_LAYERED, 1); snap("shown", h); paint(h, GREEN); snap("painted", h); slwa(h); snap("attributes", h); paint(h, BLUE); snap("painted", h); break;
        case 7: h = top_window(0, 1); paint(h, GREEN); snap("painted", h); change_ex(h, WS_EX_LAYERED, 0); snap("set", h); paint(h, BLUE); snap("painted", h); slwa(h); snap("attributes", h); change_ex(h, 0, WS_EX_LAYERED); snap("cleared", h); break;
        case 8: h = top_window(WS_EX_LAYERED, 1); slwa(h); paint(h, GREEN); snap("painted", h); change_ex(h, NRB, 0); snap("set", h); paint(h, BLUE); snap("painted", h); break;
        case 9: h = top_window(WS_EX_LAYERED | NRB, 1); slwa(h); paint(h, GREEN); snap("painted", h); break;
        case 10: h = top_window(WS_EX_LAYERED | NRB, 1); ulw(h, GREEN, 120, 100, 0, NULL); snap("updated", h); break;
        case 11: h = top_window(WS_EX_LAYERED, 1); ulw(h, GREEN, 120, 100, 0, NULL); snap("updated", h); paint(h, BLUE); snap("painted", h); break;
        case 12: h = top_window(WS_EX_LAYERED, 1); ulw(h, GREEN, 120, 100, 40, NULL); snap("dirty_0_0_40_40", h); break;
        case 13: h = top_window(WS_EX_LAYERED, 1); ulw(h, GREEN, 120, 100, 0, NULL); ulw(h, BLUE, 120, 100, 40, NULL); snap("dirty_0_0_40_40", h); break;
        case 14: h = top_window(WS_EX_LAYERED, 1); ulw(h, GREEN, 40, 40, 0, NULL); GetWindowRect(h, &r); LOG("size=%ldx%ld ", r.right - r.left, r.bottom - r.top); snap("updated", h); break;
        case 15: h = top_window(WS_EX_LAYERED, 1); ulw(h, GREEN, 0, 0, 0, NULL); snap("updated", h); break;
        case 16: h = top_window(WS_EX_LAYERED, 1); ulw(h, GREEN, 120, 100, 0, NULL); slwa(h); snap("attributes", h); paint(h, BLUE); snap("painted", h); break;
        case 17: h = top_window(WS_EX_LAYERED, 1); slwa(h); paint(h, GREEN); snap("painted", h); ulw(h, BLUE, 120, 100, 0, NULL); snap("updated", h); break;
        }
        g_ret = h != NULL; g_err = SEED;
        ROW("%s", g_log);
        DestroyWindow(h);
        DestroyWindow(g_back);
        pump(10);
    }
}

/* ---- children: made by this process or by a helper process ---- */
enum { K_PLAIN, K_NRB, K_NRB_LATER, K_NRB_CLEARED, K_ATTR, K_ATTR_NRB, K_ULW, K_ULW_NRB, K_UNDRAWN, KINDS };
static const char *const g_kn[] = { "plain", "style", "style_set_after_creation", "style_cleared_after_creation", "layered.attributes", "layered_and_style.attributes", "layered.UpdateLayeredWindow", "layered_and_style.UpdateLayeredWindow", "layered.no_attributes" };
static HWND make_child(HWND parent, int k)
{
    DWORD ex = k == K_NRB || k == K_NRB_CLEARED ? NRB : k == K_ATTR || k == K_ULW || k == K_UNDRAWN ? WS_EX_LAYERED : k == K_ATTR_NRB || k == K_ULW_NRB ? WS_EX_LAYERED | NRB : 0;
    HWND h;
    long e;
    BOOL r = 2;         /* 2: no layer call */
    SetLastError(SEED);
    h = CreateWindowExW(ex, L"q1440quiet", L"", WS_CHILD | WS_VISIBLE, 40, 30, 120, 100, parent, NULL, GetModuleHandleW(NULL), NULL);
    e = last();
    if (!h) { LOG("[CreateWindowEx error=%ld] ", e); return NULL; }
    pump(20);
    SetLastError(SEED);
    if (k == K_NRB_LATER) SetWindowLongPtrW(h, GWL_EXSTYLE, GetWindowLongPtrW(h, GWL_EXSTYLE) | NRB);
    if (k == K_NRB_CLEARED) SetWindowLongPtrW(h, GWL_EXSTYLE, GetWindowLongPtrW(h, GWL_EXSTYLE) & ~(LONG_PTR)NRB);
    if (k == K_ATTR || k == K_ATTR_NRB) r = SetLayeredWindowAttributes(h, 0, 255, LWA_ALPHA);
    e = last();
    if (k == K_ULW || k == K_ULW_NRB) r = ulw(h, GREEN, 120, 100, 0, &e);
    else paint(h, GREEN);
    SetPropW(h, L"q_result", (HANDLE)(ULONG_PTR)(r + 1));
    SetPropW(h, L"q_error", (HANDLE)(ULONG_PTR)(e + 2));
    SetPropW(h, L"q_step", (HANDLE)1);
    return h;
}
static int helper_main(char **argv)
{
    HWND h;
    MSG m;
    gui_init();
    h = make_child((HWND)(ULONG_PTR)strtoull(argv[2], NULL, 10), atoi(argv[3]));
    if (!h) return 1;
    SetTimer(h, 1, 6000, NULL);
    while (GetMessageW(&m, NULL, 0, 0) > 0) { if (m.message == WM_TIMER) break; DispatchMessageW(&m); }
    return 0;
}
static int step_of(HWND h, int want)
{
    int i;
    for (i = 0; i < 200 && (int)(ULONG_PTR)GetPropW(h, L"q_step") != want; i++) pump(5);
    return i < 200;
}
static void grp_child(int arg)
{
    PF(BOOL, (WINAPI *gv))(OSVERSIONINFOW *) = GET(g_k32, "GetVersionExW");
    OSVERSIONINFOW v;
    WCHAR me[MAX_PATH], cmd[MAX_PATH + 60];
    int p, k, other;
    (void)arg;
    gui_init();
    memset(&v, 0, sizeof v); v.dwOSVersionInfoSize = sizeof v;
    gv(&v);
    INFO("setup", "GetVersionEx=%lu.%lu (10.0: this program has a manifest for Windows 10)", v.dwMajorVersion, v.dwMinorVersion);
    GetModuleFileNameW(NULL, me, MAX_PATH);
    for (other = 0; other < 2; other++) for (p = 0; p < 2; p++) for (k = 0; k < KINDS; k++) {
        HWND parent, h = NULL;
        PROCESS_INFORMATION pi;
        STARTUPINFOW si;
        int i;
        POINT o = { 10, 10 };
        HDC s;
        if (!CASE("%s.parent_%s.%s", other ? "other_process" : "same_process", p ? "style" : "plain", g_kn[k])) continue;
        g_log[0] = 0;
        pi.hProcess = NULL;
        back();
        parent = CreateWindowExW((p ? NRB : 0) | WS_EX_TOPMOST | WS_EX_TOOLWINDOW, L"q1440quiet", L"", WS_POPUP | WS_CLIPCHILDREN, 150, 150, 200, 160, NULL, NULL, GetModuleHandleW(NULL), NULL);
        ShowWindow(parent, SW_SHOWNOACTIVATE);
        pump(20);
        paint(parent, YELLOW);
        if (!other) h = make_child(parent, k);
        else {
            _snwprintf(cmd, MAX_PATH + 60, L"\"%ls\" helper %llu %d", me, (unsigned long long)(ULONG_PTR)parent, k);
            memset(&si, 0, sizeof si); si.cb = sizeof si;
            if (CreateProcessW(me, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
                CloseHandle(pi.hThread);
                for (i = 0; i < 400 && !h; i++) { pump(5); h = FindWindowExW(parent, NULL, L"q1440quiet", NULL); }
            }
        }
        if (h && !step_of(h, 1)) LOG("[the child was not ready] ");
        if (h) {
            long r = (long)(ULONG_PTR)GetPropW(h, L"q_result") - 1, e = (long)(ULONG_PTR)GetPropW(h, L"q_error") - 2;
            if (r != 2) LOG("[layer call=%ld/%ld] ", r, e);
            snap("child", h);
            if (k != K_ULW && k != K_ULW_NRB) { PostMessageW(h, WM_APP, 0, 0); step_of(h, 2); snap("painted_again", h); }
            else if (!other) { ulw(h, BLUE, 120, 100, 0, NULL); snap("updated_again", h); }
        }
        ClientToScreen(parent, &o);
        s = GetDC(NULL);
        LOG("parent_on_screen=%s ", colour(GetPixel(s, o.x, o.y)));
        ReleaseDC(NULL, s);
        s = GetDCEx(parent, NULL, DCX_CACHE);      /* without DCX_CLIPCHILDREN: the place of the child in the picture of the parent */
        LOG("childs_place_in_parent_dc=%s", colour(GetPixel(s, 100, 80)));
        ReleaseDC(parent, s);
        g_ret = h != NULL; g_err = SEED;
        ROW("%s", g_log);
        if (h && other) PostMessageW(h, WM_APP + 1, 0, 0);
        if (pi.hProcess) { for (i = 0; i < 100 && WaitForSingleObject(pi.hProcess, 0); i++) pump(10); TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); }
        DestroyWindow(parent);
        DestroyWindow(g_back);
        pump(10);
    }
}
static void grp_manifest(int arg)
{
    static const char m[] = "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n<compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\">"
        "<application><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application></compatibility>\r\n</assembly>\r\n";
    WCHAR p[MAX_PATH];
    HANDLE h;
    DWORD n = 0;
    (void)arg;
    if (!CASE("write")) return;
    h = CreateFileW(path_in(p, L"laa.exe.manifest"), GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    CALL(WriteFile(h, m, sizeof m - 1, &n, NULL));
    CloseHandle(h);
    ROW("complete=%d", n == sizeof m - 1);
}

/* ==== metafiles ==== */
static int CALLBACK enh_rec(HDC dc, HANDLETABLE *t, const ENHMETARECORD *r, int n, LPARAM out)
{
    const LONG *d = (const LONG *)r->dParm;
    (void)dc; (void)t; (void)n; (void)out;
    if (r->iType == EMR_HEADER) { const ENHMETAHEADER *h = (const ENHMETAHEADER *)r; LOG("bounds=%ld,%ld,%ld,%ld ", h->rclBounds.left, h->rclBounds.top, h->rclBounds.right, h->rclBounds.bottom); }
    else if (r->iType == EMR_BITBLT) LOG("BITBLT(at=%ld,%ld size=%ld,%ld rop=%08lX) ", d[4], d[5], d[6], d[7], (DWORD)d[8]);
    else if (r->iType == EMR_RECTANGLE) LOG("RECTANGLE(%ld,%ld,%ld,%ld) ", d[0], d[1], d[2], d[3]);
    else if (r->iType != EMR_EOF) LOG("%lu ", r->iType);
    return 1;
}
static void grp_meta(int arg)
{
    static const char *const kn[] = { "memory_dc", "metafile", "enhanced_metafile" }, *const fn[] = { "FillRect", "FrameRect", "InvertRect", "Rectangle", "PatBlt" }, *const rn[] = { "normal", "y_up", "right_to_left", "both", "empty" }, *const mn[] = { "text", "lometric" };
    static const RECT rc[] = { { 10, 20, 60, 50 }, { 10, 50, 60, 20 }, { 60, 20, 10, 50 }, { 60, 50, 10, 20 }, { 10, 20, 10, 50 } };
    int k, f, i, m;
    HDC scr = GetDC(NULL);
    (void)arg;
    for (m = 0; m < 2; m++) for (k = 0; k < 3; k++) for (f = 0; f < 5; f++) for (i = 0; i < 5; i++) {
        HDC dc, out;
        HBITMAP bm;
        DWORD *px;
        HGDIOBJ old;
        HBRUSH br;
        RECT r = rc[i], fr, all = { 0, 0, 200, 200 };
        LONGLONG ret;
        DWORD e, x;
        int a, b, x0 = 999, y0 = 999, x1 = -1, y1 = -1, cnt = 0, played = -1;
        if (!CASE("%s.%s.%s.%s", mn[m], kn[k], fn[f], rn[i])) continue;
        if (m) { r.left *= 5; r.right *= 5; r.top *= -5; r.bottom *= -5; }     /* 0.1 mm, y points up: here "normal" is the picture that a program wants */
        g_log[0] = 0;
        out = dib(RGB(255, 255, 255), &bm, &px);
        fr.left = fr.top = 0;                                   /* the frame is 200 x 200 pixels */
        fr.right = MulDiv(200, GetDeviceCaps(scr, HORZSIZE) * 100, GetDeviceCaps(scr, HORZRES));
        fr.bottom = MulDiv(200, GetDeviceCaps(scr, VERTSIZE) * 100, GetDeviceCaps(scr, VERTRES));
        dc = k == 0 ? out : k == 1 ? CreateMetaFileW(NULL) : CreateEnhMetaFileW(scr, NULL, &fr, NULL);
        if (m) SetMapMode(dc, MM_LOMETRIC);
        br = CreateSolidBrush(GREEN);
        old = SelectObject(dc, br);
        switch (f) {
        case 0: CALL(FillRect(dc, &r, br)); break;
        case 1: CALL(FrameRect(dc, &r, br)); break;
        case 2: CALL(InvertRect(dc, &r)); break;
        case 3: CALL(Rectangle(dc, r.left, r.top, r.right, r.bottom)); break;
        case 4: CALL(PatBlt(dc, r.left, r.top, r.right - r.left, r.bottom - r.top, PATCOPY)); break;
        }
        ret = g_ret; e = g_err; x = g_exc;
        if (old) SelectObject(dc, old);
        if (k == 1) {
            HMETAFILE mf = CloseMetaFile(dc);
            static WORD w[2000];
            UINT n = GetMetaFileBitsEx(mf, sizeof w, w), at = 9, q;
            while (at * 2 + 6 <= n) {
                DWORD len = w[at] | (DWORD)w[at + 1] << 16;
                if (len < 3 || !w[at + 2]) break;
                if (w[at + 2] != 0x02FC && w[at + 2] != 0x012D && w[at + 2] != 0x01F0) {        /* without CREATEBRUSHINDIRECT, SELECTOBJECT, DELETEOBJECT */
                    LOG("%04X(", w[at + 2]);
                    for (q = 3; q < len && q < 12; q++) LOG(q > 3 ? ",%d" : "%d", (short)w[at + q]);
                    LOG(") ");
                }
                at += len;
            }
            played = PlayMetaFile(out, mf);
            DeleteMetaFile(mf);
        } else if (k == 2) {
            HENHMETAFILE mf = CloseEnhMetaFile(dc);
            EnumEnhMetaFile(NULL, mf, enh_rec, NULL, NULL);
            played = PlayEnhMetaFile(out, mf, &all);
            DeleteEnhMetaFile(mf);
        }
        GdiFlush();
        for (b = 0; b < 200; b++) for (a = 0; a < 200; a++) if ((px[b * 200 + a] & 0xFFFFFF) != 0xFFFFFF) { cnt++; if (a < x0) x0 = a; if (a > x1) x1 = a; if (b < y0) y0 = b; if (b > y1) y1 = b; }
        g_ret = ret; g_err = e; g_exc = x;
        if (cnt) ROW("rect=%ld,%ld,%ld,%ld records=%splayed=%d drawn=%d,%d-%d,%d pixels=%d", r.left, r.top, r.right, r.bottom, g_log, played, x0, y0, x1, y1, cnt);
        else ROW("rect=%ld,%ld,%ld,%ld records=%splayed=%d nothing_drawn", r.left, r.top, r.right, r.bottom, g_log, played);
        DeleteObject(br);
        DeleteDC(out);
        DeleteObject(bm);
    }
}

/* ==== multimedia ==== */
static WAVEFORMATEX g_wf = { WAVE_FORMAT_PCM, 2, 44100, 176400, 4, 16, 0 };
static BYTE *g_na, *g_ro;
static const char *alias_state(void)       /* "<error>:<mode>": is the alias open? */
{
    static char s[80];
    WCHAR b[40] = L"";
    MCIERROR e = mciSendStringW(L"status q1440a mode", b, 40, NULL);
    snprintf(s, sizeof s, "%lu:%.20ls", e, b);
    return s;
}
static void make_file(const WCHAR *p, const void *a, DWORD na, DWORD zeros)
{
    static BYTE d[8000];
    DWORD n;
    HANDLE f = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
    memset(d, 0x80, sizeof d);
    WriteFile(f, a, na, &n, NULL);
    WriteFile(f, d, zeros, &n, NULL);
    CloseHandle(f);
}
static void grp_audio(int arg)
{
    static const DWORD wavh[] = { 0x46464952, 8036, 0x45564157, 0x20746d66, 16, 0x00010001, 8000, 8000, 0x00080001, 0x61746164, 8000 };
    static const BYTE midh[] = { 'M', 'T', 'h', 'd', 0, 0, 0, 6, 0, 0, 0, 1, 0, 96, 'M', 'T', 'r', 'k', 0, 0, 0, 12, 0, 0x90, 60, 64, 96, 0x80, 60, 64, 0, 0xFF, 0x2F, 0 };
    static const char *const wn[] = { "waveOutOpen.mapper", "waveOutOpen.device_0", "waveOutOpen.mapper.query", "waveOutOpen.mapper.null_format", "waveOutOpen.mapper.noaccess_format", "waveOutOpen.mapper.null_handle", "waveOutOpen.mapper.noaccess_handle",
        "waveInOpen.mapper", "midiOutOpen.mapper", "midiOutOpen.device_0", "midiOutOpen.mapper.noaccess_handle", "midiStreamOpen.device_0", "midiStreamOpen.mapper", "midiInOpen.device_0", "waveOutGetDevCaps.mapper", "waveOutGetDevCaps.mapper.noaccess", "midiOutGetDevCaps.device_0",
        "waveOutGetErrorText.noaccess", "waveOutPrepareHeader.null_handle", "waveOutPrepareHeader.null_handle.noaccess_header", "waveOutWrite.null_handle", "waveOutReset.null_handle", "PlaySound.file", "mixerOpen.0" };
    static const char *const tn[] = { "waveaudio", "sequencer", "cdaudio", "avivideo", "mpegvideo" }, *const pn[] = { "good", "null", "noaccess", "readonly", "noaccess_type", "noaccess_element", "noaccess_alias" };
    static const WCHAR *const tw[] = { L"waveaudio", L"sequencer", L"cdaudio", L"avivideo", L"mpegvideo" };
    static const struct { const char *n; UINT msg; DWORD fl; } mc[] = {
        { "MCI_STATUS.length", MCI_STATUS, MCI_STATUS_ITEM }, { "MCI_GETDEVCAPS.type", MCI_GETDEVCAPS, MCI_GETDEVCAPS_ITEM }, { "MCI_INFO.product", MCI_INFO, MCI_INFO_PRODUCT }, { "MCI_SEEK.to", MCI_SEEK, MCI_TO },
        { "MCI_SET.time_format", MCI_SET, MCI_SET_TIME_FORMAT }, { "MCI_PLAY.from", MCI_PLAY, MCI_FROM } };
    static const char *const an[] = { "good", "null", "noaccess", "readonly" };
    static const char *const sn[] = { "mciSendString.null_command", "mciSendString.noaccess_command", "mciSendString.noaccess_return", "mciSendString.readonly_return", "mciGetErrorString.noaccess", "mciGetErrorString.null", "mciGetDeviceID.null", "mciGetDeviceID.noaccess" };
    static const char *const vn[] = { "good.index_0", "index.null", "index.noaccess", "index.readonly", "index.12345", "task.null", "task.noaccess", "task.empty", "task.unknown", "max.good", "max.index.null", "max.index.noaccess", "max.second_null", "good.index_from_first_call", "revert.null" };
    HMODULE av = LoadLibraryW(L"avrt.dll");
    PF(HANDLE, (WINAPI *setw))(const WCHAR *, DWORD *) = av ? GET(av, "AvSetMmThreadCharacteristicsW") : NULL;
    PF(HANDLE, (WINAPI *setm))(const WCHAR *, const WCHAR *, DWORD *) = av ? GET(av, "AvSetMmMaxThreadCharacteristicsW") : NULL;
    PF(BOOL, (WINAPI *rev))(HANDLE) = av ? GET(av, "AvRevertMmThreadCharacteristics") : NULL;
    WCHAR wav[MAX_PATH], mid[MAX_PATH];
    int i, t;
    DWORD old;
    LONGLONG r;
    DWORD e, x;
    (void)arg;
    INFO("start", "wave_out=%u wave_in=%u midi_out=%u midi_in=%u mixer=%u", waveOutGetNumDevs(), waveInGetNumDevs(), midiOutGetNumDevs(), midiInGetNumDevs(), mixerGetNumDevs());
    guarded(4096, 4096, &g_na);
    g_ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    make_file(path_in(wav, L"a.wav"), wavh, sizeof wavh, 8000);
    make_file(path_in(mid, L"a.mid"), midh, sizeof midh, 0);
    for (i = 0; i < 24; i++) {
        HANDLE h = NULL;
        UINT dev = 0;
        WAVEOUTCAPSW wc;
        MIDIOUTCAPSW oc;
        WAVEHDR hdr;
        if (!CASE("%s", wn[i])) continue;
        memset(&hdr, 0, sizeof hdr); hdr.lpData = (char *)g_ro; hdr.dwBufferLength = 100;
        switch (i) {
        case 0: CALL(waveOutOpen((HWAVEOUT *)&h, WAVE_MAPPER, &g_wf, 0, 0, CALLBACK_NULL)); break;
        case 1: CALL(waveOutOpen((HWAVEOUT *)&h, 0, &g_wf, 0, 0, CALLBACK_NULL)); break;
        case 2: CALL(waveOutOpen(NULL, WAVE_MAPPER, &g_wf, 0, 0, WAVE_FORMAT_QUERY)); break;
        case 3: CALL(waveOutOpen((HWAVEOUT *)&h, WAVE_MAPPER, NULL, 0, 0, CALLBACK_NULL)); break;
        case 4: CALL(waveOutOpen((HWAVEOUT *)&h, WAVE_MAPPER, (WAVEFORMATEX *)g_na, 0, 0, CALLBACK_NULL)); break;
        case 5: CALL(waveOutOpen(NULL, WAVE_MAPPER, &g_wf, 0, 0, CALLBACK_NULL)); break;
        case 6: CALL(waveOutOpen((HWAVEOUT *)g_na, WAVE_MAPPER, &g_wf, 0, 0, CALLBACK_NULL)); break;
        case 7: CALL(waveInOpen((HWAVEIN *)&h, WAVE_MAPPER, &g_wf, 0, 0, CALLBACK_NULL)); break;
        case 8: CALL(midiOutOpen((HMIDIOUT *)&h, MIDI_MAPPER, 0, 0, CALLBACK_NULL)); break;
        case 9: CALL(midiOutOpen((HMIDIOUT *)&h, 0, 0, 0, CALLBACK_NULL)); break;
        case 10: CALL(midiOutOpen((HMIDIOUT *)g_na, MIDI_MAPPER, 0, 0, CALLBACK_NULL)); break;
        case 11: CALL(midiStreamOpen((HMIDISTRM *)&h, &dev, 1, 0, 0, CALLBACK_NULL)); break;
        case 12: dev = (UINT)MIDI_MAPPER; CALL(midiStreamOpen((HMIDISTRM *)&h, &dev, 1, 0, 0, CALLBACK_NULL)); break;
        case 13: CALL(midiInOpen((HMIDIIN *)&h, 0, 0, 0, CALLBACK_NULL)); break;
        case 14: CALL(waveOutGetDevCapsW(WAVE_MAPPER, &wc, sizeof wc)); break;
        case 15: CALL(waveOutGetDevCapsW(WAVE_MAPPER, (WAVEOUTCAPSW *)g_na, sizeof wc)); break;
        case 16: CALL(midiOutGetDevCapsW(0, &oc, sizeof oc)); break;
        case 17: CALL(waveOutGetErrorTextW(2, (WCHAR *)g_na, 100)); break;
        case 18: CALL(waveOutPrepareHeader(NULL, &hdr, sizeof hdr)); break;
        case 19: CALL(waveOutPrepareHeader(NULL, (WAVEHDR *)g_na, sizeof hdr)); break;
        case 20: CALL(waveOutWrite(NULL, &hdr, sizeof hdr)); break;
        case 21: CALL(waveOutReset(NULL)); break;
        case 22: CALL(PlaySoundW(wav, NULL, SND_FILENAME | SND_SYNC | SND_NODEFAULT)); break;
        case 23: CALL(mixerOpen((HMIXER *)&h, 0, 0, 0, 0)); break;
        }
        ROW("handle=%d", h != NULL);
    }
    /* MCI_OPEN: which devices work here, and what is left behind when the parameter block is bad */
    for (t = 0; t < 5; t++) for (i = 0; i < 7; i++) {
        MCI_OPEN_PARMSW op, *q = &op;
        MCIERROR again;
        char st[80];
        if (!CASE("MCI_OPEN.%s.%s", tn[t], pn[i])) continue;
        memset(&op, 0, sizeof op);
        op.lpstrDeviceType = i == 4 ? (WCHAR *)g_na : tw[t];
        op.lpstrElementName = i == 5 ? (WCHAR *)g_na : t == 1 ? mid : wav;
        op.lpstrAlias = i == 6 ? (WCHAR *)g_na : L"q1440a";
        if (i == 1) q = NULL;
        if (i == 2) q = (MCI_OPEN_PARMSW *)g_na;
        if (i == 3) { memcpy(g_ro, &op, sizeof op); VirtualProtect(g_ro, 4096, PAGE_READONLY, &old); q = (MCI_OPEN_PARMSW *)g_ro; }
        CALL(mciSendCommandW(0, MCI_OPEN, MCI_OPEN_TYPE | (t == 2 ? 0 : MCI_OPEN_ELEMENT) | MCI_OPEN_ALIAS | MCI_WAIT, (DWORD_PTR)q));
        r = g_ret; e = g_err; x = g_exc;
        if (i == 3) VirtualProtect(g_ro, 4096, PAGE_READWRITE, &old);
        strcpy(st, alias_state());
        op.lpstrDeviceType = tw[t]; op.lpstrElementName = t == 1 ? mid : wav; op.lpstrAlias = L"q1440a";
        again = mciSendCommandW(0, MCI_OPEN, MCI_OPEN_TYPE | (t == 2 ? 0 : MCI_OPEN_ELEMENT) | MCI_OPEN_ALIAS | MCI_WAIT, (DWORD_PTR)&op);
        g_ret = r; g_err = e; g_exc = x;
        ROW("alias_status=%s open_again=%lu", st, again);
        NEXT_PROCESS();
    }
    /* the other commands on an open wave file */
    for (i = 0; i < 24; i++) {
        union { MCI_STATUS_PARMS s; MCI_GETDEVCAPS_PARMS g; MCI_INFO_PARMSW i; MCI_SEEK_PARMS k; MCI_SET_PARMS t; MCI_PLAY_PARMS p; } u;
        WCHAR text[100] = L"", cmd[MAX_PATH + 60];
        MCIERROR o;
        void *q = &u;
        int k = i / 4, a = i % 4;
        if (!CASE("%s.%s", mc[k].n, an[a])) continue;
        _snwprintf(cmd, MAX_PATH + 60, L"open \"%ls\" type waveaudio alias q1440a", wav);
        o = mciSendStringW(cmd, NULL, 0, NULL);
        memset(&u, 0, sizeof u);
        if (k == 0) u.s.dwItem = MCI_STATUS_LENGTH;
        if (k == 1) u.g.dwItem = MCI_GETDEVCAPS_DEVICE_TYPE;
        if (k == 2) { u.i.lpstrReturn = text; u.i.dwRetSize = 100; }
        if (k == 4) u.t.dwTimeFormat = MCI_FORMAT_BYTES;
        if (a == 1) q = NULL;
        if (a == 2) q = g_na;
        if (a == 3) { memcpy(g_ro, &u, sizeof u); VirtualProtect(g_ro, 4096, PAGE_READONLY, &old); q = g_ro; }
        CALL(mciSendCommandW(mciGetDeviceIDW(L"q1440a"), mc[k].msg, mc[k].fl, (DWORD_PTR)q));
        if (a == 3) VirtualProtect(g_ro, 4096, PAGE_READWRITE, &old);
        ROW("opened=%lu status_afterwards=%s", o, alias_state());
        NEXT_PROCESS();
    }
    for (i = 0; i < 8; i++) {
        if (!CASE("%s", sn[i])) continue;
        VirtualProtect(g_ro, 4096, PAGE_READONLY, &old);
        switch (i) {
        case 0: CALL(mciSendStringW(NULL, NULL, 0, NULL)); break;
        case 1: CALL(mciSendStringW((WCHAR *)g_na, NULL, 0, NULL)); break;
        case 2: CALL(mciSendStringW(L"sysinfo all quantity", (WCHAR *)g_na, 40, NULL)); break;
        case 3: CALL(mciSendStringW(L"sysinfo all quantity", (WCHAR *)g_ro, 40, NULL)); break;
        case 4: CALL(mciGetErrorStringW(257, (WCHAR *)g_na, 40)); break;
        case 5: CALL(mciGetErrorStringW(257, NULL, 40)); break;
        case 6: CALL(mciGetDeviceIDW(NULL)); break;
        case 7: CALL(mciGetDeviceIDW((WCHAR *)g_na)); break;
        }
        VirtualProtect(g_ro, 4096, PAGE_READWRITE, &old);
        ROW(NULL);
    }
    for (i = 0; i < 15; i++) {
        DWORD idx = i == 4 ? 12345 : 0, *q = &idx, given, z = 0;
        HANDLE h = NULL, h2 = NULL, h3;
        BOOL after;
        if (!CASE("AvSetMmThreadCharacteristics.%s", vn[i])) continue;
        if (!setw || !setm || !rev) { SKIPROW("no_avrt"); continue; }
        if (i == 1 || i == 10) q = NULL;
        if (i == 2 || i == 11) q = (DWORD *)g_na;
        if (i == 3) { *(DWORD *)g_ro = 0; VirtualProtect(g_ro, 4096, PAGE_READONLY, &old); q = (DWORD *)g_ro; }
        if (i == 13) h2 = setw(L"Audio", &idx);
        given = idx;
        if (i == 14) CALL(rev(NULL));
        else if (i >= 9 && i <= 12) PCALL(h = setm(L"Audio", i == 12 ? NULL : L"Capture", q));
        else PCALL(h = setw(i == 5 ? NULL : i == 6 ? (WCHAR *)g_na : i == 7 ? L"" : i == 8 ? L"NoSuchTask" : L"Audio", q));
        r = i == 14 ? g_ret : g_ret != 0; e = g_err; x = g_exc;
        if (i == 3) VirtualProtect(g_ro, 4096, PAGE_READWRITE, &old);
        after = h ? rev(h) : 2;
        if (h2) rev(h2);
        h3 = setw(L"Audio", &z);        /* does the thread still count as registered? */
        if (h3) rev(h3);
        g_ret = r; g_err = e; g_exc = x;
        ROW("index_%s first=%d revert=%d set_again=%d", idx == given ? "unchanged" : "written", h2 != NULL, after, h3 != NULL);
    }
    if (CASE("IMMDeviceEnumerator.default_render")) {
        static const GUID clsid = { 0xBCDE0395, 0xE52F, 0x467C, { 0x8E, 0x3D, 0xC4, 0x57, 0x92, 0x91, 0x69, 0x2E } }, iid = { 0xA95664D2, 0x9614, 0x4F35, { 0xA7, 0x46, 0xDE, 0x8D, 0xB6, 0x36, 0x17, 0xE6 } };
        HMODULE ole = LoadLibraryW(L"ole32.dll");
        PF(HRESULT, (WINAPI *ini))(void *) = GET(ole, "CoInitialize");
        PF(HRESULT, (WINAPI *cci))(const GUID *, void *, DWORD, const GUID *, void **) = GET(ole, "CoCreateInstance");
        void **en = NULL, *d = NULL;
        HRESULT hr;
        ini(NULL);
        hr = cci(&clsid, NULL, 1, &iid, (void **)&en);
        g_ret = hr;
        if (!hr) CALL(((HRESULT (WINAPI *)(void *, int, int, void **))(*(void ***)en)[4])(en, 0, 0, &d));
        ROWST("create=%08lX device=%d", hr, d != NULL);
    }
}

#ifndef Q121_PART
static const Group groups[] = {
    { "gui_env", grp_env, 0, 0, 5000 },
    { "manifest", grp_manifest, 0, 0, 5000 },
    { "top", grp_top, 0, 0, 25000 },
    { "meta", grp_meta, 0, 0, 10000 },
    { "audio", grp_audio, 0, 0, 25000 },
    { "child.aware", grp_child, 0, 2, 40000 },
    { "child.unaware", grp_child, 0, 1, 40000 },
};

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "helper")) return helper_main(argv);
    return frame_main(argc, argv, groups, (int)(sizeof groups / sizeof *groups), "q1440gui2");
}
#endif
