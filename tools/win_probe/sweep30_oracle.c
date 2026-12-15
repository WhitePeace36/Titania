/*
 * sweep30_oracle.c - Sweep Pack 30: Windowing, GDI, Font & Cursor Behavioral
 *                    Contracts
 *
 * Strictly OFFLINE, headless, and CI-safe. Probes live Windows 11 10.0.26100
 * behavioral invariants across:
 *   1. Window creation/destruction message ordering, WM_NCCALCSIZE custom
 *      client insets (borderless/fullscreen), WM_GETMINMAXINFO &
 *      WM_WINDOWPOSCHANGING interception, style transitions, child/owner
 *      coordinate & ancestor contracts, window props & extra bytes.
 *   2. Message queue FIFO, PeekMessage/GetMessage WM_QUIT priority,
 *      SendMessageTimeoutW, WM_PAINT Invalidate/Validate/BeginPaint, SetTimer.
 *   3. GDI DC SaveDC/RestoreDC stack, MM_ANISOTROPIC LPtoDP/DPtoLP transforms,
 *      Region algebra (normalized inverted rects, CombineRgn, GetRegionData),
 *      Clip region operations.
 *   4. DIBSection top-down (-h) vs bottom-up (+h) pixel & GetObject invariants,
 *      BitBlt ROPs + alpha preservation, AlphaBlend premultiplied ARGB math,
 *      CreateCompatibleBitmap on memory DC (1bpp) vs screen DC.
 *   5. Font & Text contracts: GetTextFaceW/A NUL-inclusive buffer sizing,
 *      GetTextMetricsW invariants, GetTextExtentPoint32W / ExPointW, DrawTextW
 *      DT_CALCRECT.
 *   6. Cursor & Icon contracts: CreateIconIndirect (32bpp ARGB + monochrome),
 *      GetIconInfo / GetIconInfoExW handle freshness/hotspot/dimensions,
 *      CopyIcon independence, CreateCursor.
 *
 * Imports ONLY KERNEL32.dll + CRT; compiles cleanly with both MSVC
 * (cl /nologo /O2 /std:c11) and MinGW GCC (-O2 -std=c11 -Wall -Wextra -Werror).
 */
#ifndef _CRT_SECURE_NO_WARNINGS
#define _CRT_SECURE_NO_WARNINGS
#endif
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <inttypes.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#define GLE_SENTINEL 0x55AA1234u

static void *gpa(const WCHAR *dll, const char *fn)
{
    HMODULE m = GetModuleHandleW(dll);
    if (!m) m = LoadLibraryW(dll);
    return m ? (void *)(uintptr_t)GetProcAddress(m, fn) : NULL;
}

static void fmt_gle(char *dst, size_t cap, DWORD gle)
{
    if (gle == GLE_SENTINEL) snprintf(dst, cap, "UNCHANGED");
    else snprintf(dst, cap, "0x%08lx", (unsigned long)gle);
}

static void emit(const char *k, const char *r, const char *g, const char *ex)
{
    printf("%s\t%s\t%s\t%s\n", k, r, g, (ex && ex[0]) ? ex : "-");
}

static void emit_int(const char *k, long long v, DWORD gle, const char *ex)
{
    char rb[32], gb[24];
    snprintf(rb, sizeof(rb), "%lld", v);
    fmt_gle(gb, sizeof(gb), gle);
    emit(k, rb, gb, ex);
}

/* ============================================================================
 * Dynamic User32 / GDI32 / MSImg32 bindings (zero static imports)
 * ============================================================================ */
typedef ATOM (WINAPI *pRegisterClassExW)(const WNDCLASSEXW *);
typedef BOOL (WINAPI *pUnregisterClassW)(LPCWSTR, HINSTANCE);
typedef HWND (WINAPI *pCreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef BOOL (WINAPI *pDestroyWindow)(HWND);
typedef LRESULT (WINAPI *pDefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL (WINAPI *pShowWindow)(HWND, int);
typedef BOOL (WINAPI *pIsWindowVisible)(HWND);
typedef BOOL (WINAPI *pIsIconic)(HWND);
typedef BOOL (WINAPI *pIsZoomed)(HWND);
typedef BOOL (WINAPI *pSetWindowPos)(HWND, HWND, int, int, int, int, UINT);
typedef BOOL (WINAPI *pMoveWindow)(HWND, int, int, int, int, BOOL);
typedef BOOL (WINAPI *pGetWindowRect)(HWND, LPRECT);
typedef BOOL (WINAPI *pGetClientRect)(HWND, LPRECT);
typedef BOOL (WINAPI *pAdjustWindowRectEx)(LPRECT, DWORD, BOOL, DWORD);
typedef LONG_PTR (WINAPI *pGetWindowLongPtrW)(HWND, int);
typedef LONG_PTR (WINAPI *pSetWindowLongPtrW)(HWND, int, LONG_PTR);
typedef BOOL (WINAPI *pClientToScreen)(HWND, LPPOINT);
typedef BOOL (WINAPI *pScreenToClient)(HWND, LPPOINT);
typedef int  (WINAPI *pMapWindowPoints)(HWND, HWND, LPPOINT, UINT);
typedef HWND (WINAPI *pGetParent)(HWND);
typedef HWND (WINAPI *pGetAncestor)(HWND, UINT);
typedef BOOL (WINAPI *pSetPropW)(HWND, LPCWSTR, HANDLE);
typedef HANDLE (WINAPI *pGetPropW)(HWND, LPCWSTR);
typedef HANDLE (WINAPI *pRemovePropW)(HWND, LPCWSTR);
typedef BOOL (WINAPI *pPostMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef void (WINAPI *pPostQuitMessage)(int);
typedef BOOL (WINAPI *pPeekMessageW)(LPMSG, HWND, UINT, UINT, UINT);
typedef BOOL (WINAPI *pGetMessageW)(LPMSG, HWND, UINT, UINT);
typedef LRESULT (WINAPI *pSendMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef LRESULT (WINAPI *pSendMessageTimeoutW)(HWND, UINT, WPARAM, LPARAM, UINT, UINT, PDWORD_PTR);
typedef DWORD (WINAPI *pGetQueueStatus)(UINT);
typedef BOOL (WINAPI *pInvalidateRect)(HWND, const RECT *, BOOL);
typedef BOOL (WINAPI *pValidateRect)(HWND, const RECT *);
typedef BOOL (WINAPI *pGetUpdateRect)(HWND, LPRECT, BOOL);
typedef HDC  (WINAPI *pBeginPaint)(HWND, LPPAINTSTRUCT);
typedef BOOL (WINAPI *pEndPaint)(HWND, const PAINTSTRUCT *);
typedef UINT_PTR (WINAPI *pSetTimer)(HWND, UINT_PTR, UINT, TIMERPROC);
typedef BOOL (WINAPI *pKillTimer)(HWND, UINT_PTR);
typedef HDC  (WINAPI *pGetDC)(HWND);
typedef int  (WINAPI *pReleaseDC)(HWND, HDC);
typedef int  (WINAPI *pDrawTextW)(HDC, LPCWSTR, int, LPRECT, UINT);
typedef HICON (WINAPI *pCreateIconIndirect)(PICONINFO);
typedef BOOL (WINAPI *pGetIconInfo)(HICON, PICONINFO);
typedef BOOL (WINAPI *pGetIconInfoExW)(HICON, PICONINFOEXW);
typedef HICON (WINAPI *pCopyIcon)(HICON);
typedef BOOL (WINAPI *pDestroyIcon)(HICON);
typedef HCURSOR (WINAPI *pCreateCursor)(HINSTANCE, int, int, int, int, const void *, const void *);
typedef BOOL (WINAPI *pDestroyCursor)(HCURSOR);

typedef HDC  (WINAPI *pCreateCompatibleDC)(HDC);
typedef BOOL (WINAPI *pDeleteDC)(HDC);
typedef HGDIOBJ (WINAPI *pSelectObject)(HDC, HGDIOBJ);
typedef BOOL (WINAPI *pDeleteObject)(HGDIOBJ);
typedef HGDIOBJ (WINAPI *pGetStockObject)(int);
typedef int  (WINAPI *pSaveDC)(HDC);
typedef BOOL (WINAPI *pRestoreDC)(HDC, int);
typedef COLORREF (WINAPI *pSetTextColor)(HDC, COLORREF);
typedef COLORREF (WINAPI *pGetTextColor)(HDC);
typedef int  (WINAPI *pSetBkMode)(HDC, int);
typedef int  (WINAPI *pGetBkMode)(HDC);
typedef int  (WINAPI *pSetMapMode)(HDC, int);
typedef int  (WINAPI *pGetMapMode)(HDC);
typedef BOOL (WINAPI *pSetWindowOrgEx)(HDC, int, int, LPPOINT);
typedef BOOL (WINAPI *pSetViewportOrgEx)(HDC, int, int, LPPOINT);
typedef BOOL (WINAPI *pSetWindowExtEx)(HDC, int, int, LPSIZE);
typedef BOOL (WINAPI *pSetViewportExtEx)(HDC, int, int, LPSIZE);
typedef BOOL (WINAPI *pLPtoDP)(HDC, LPPOINT, int);
typedef BOOL (WINAPI *pDPtoLP)(HDC, LPPOINT, int);
typedef HRGN (WINAPI *pCreateRectRgn)(int, int, int, int);
typedef int  (WINAPI *pCombineRgn)(HRGN, HRGN, HRGN, int);
typedef int  (WINAPI *pOffsetRgn)(HRGN, int, int);
typedef BOOL (WINAPI *pEqualRgn)(HRGN, HRGN);
typedef BOOL (WINAPI *pPtInRegion)(HRGN, int, int);
typedef BOOL (WINAPI *pRectInRegion)(HRGN, const RECT *);
typedef int  (WINAPI *pGetRgnBox)(HRGN, LPRECT);
typedef DWORD (WINAPI *pGetRegionData)(HRGN, DWORD, LPRGNDATA);
typedef int  (WINAPI *pSelectClipRgn)(HDC, HRGN);
typedef int  (WINAPI *pExcludeClipRect)(HDC, int, int, int, int);
typedef int  (WINAPI *pIntersectClipRect)(HDC, int, int, int, int);
typedef int  (WINAPI *pGetClipBox)(HDC, LPRECT);
typedef HBITMAP (WINAPI *pCreateDIBSection)(HDC, const BITMAPINFO *, UINT, void **, HANDLE, DWORD);
typedef HBITMAP (WINAPI *pCreateCompatibleBitmap)(HDC, int, int);
typedef HBITMAP (WINAPI *pCreateBitmap)(int, int, UINT, UINT, const void *);
typedef int  (WINAPI *pGetObjectW)(HGDIOBJ, int, LPVOID);
typedef COLORREF (WINAPI *pGetPixel)(HDC, int, int);
typedef int  (WINAPI *pGetDIBits)(HDC, HBITMAP, UINT, UINT, LPVOID, LPBITMAPINFO, UINT);
typedef int  (WINAPI *pSetDIBitsToDevice)(HDC, int, int, DWORD, DWORD, int, int, UINT, UINT, const void *, const BITMAPINFO *, UINT);
typedef BOOL (WINAPI *pBitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
typedef HBRUSH (WINAPI *pCreateSolidBrush)(COLORREF);
typedef HFONT (WINAPI *pCreateFontW)(int, int, int, int, int, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, LPCWSTR);
typedef int  (WINAPI *pGetTextFaceW)(HDC, int, LPWSTR);
typedef int  (WINAPI *pGetTextFaceA)(HDC, int, LPSTR);
typedef BOOL (WINAPI *pGetTextMetricsW)(HDC, LPTEXTMETRICW);
typedef BOOL (WINAPI *pGetTextExtentPoint32W)(HDC, LPCWSTR, int, LPSIZE);
typedef BOOL (WINAPI *pGetTextExtentExPointW)(HDC, LPCWSTR, int, int, LPINT, LPINT, LPSIZE);
typedef BOOL (WINAPI *pAlphaBlend)(HDC, int, int, int, int, HDC, int, int, int, int, BLENDFUNCTION);

static struct {
    pRegisterClassExW RegisterClassExW;
    pUnregisterClassW UnregisterClassW;
    pCreateWindowExW CreateWindowExW;
    pDestroyWindow DestroyWindow;
    pDefWindowProcW DefWindowProcW;
    pShowWindow ShowWindow;
    pIsWindowVisible IsWindowVisible;
    pIsIconic IsIconic;
    pIsZoomed IsZoomed;
    pSetWindowPos SetWindowPos;
    pMoveWindow MoveWindow;
    pGetWindowRect GetWindowRect;
    pGetClientRect GetClientRect;
    pAdjustWindowRectEx AdjustWindowRectEx;
    pGetWindowLongPtrW GetWindowLongPtrW;
    pSetWindowLongPtrW SetWindowLongPtrW;
    pClientToScreen ClientToScreen;
    pScreenToClient ScreenToClient;
    pMapWindowPoints MapWindowPoints;
    pGetParent GetParent;
    pGetAncestor GetAncestor;
    pSetPropW SetPropW;
    pGetPropW GetPropW;
    pRemovePropW RemovePropW;
    pPostMessageW PostMessageW;
    pPostQuitMessage PostQuitMessage;
    pPeekMessageW PeekMessageW;
    pGetMessageW GetMessageW;
    pSendMessageW SendMessageW;
    pSendMessageTimeoutW SendMessageTimeoutW;
    pGetQueueStatus GetQueueStatus;
    pInvalidateRect InvalidateRect;
    pValidateRect ValidateRect;
    pGetUpdateRect GetUpdateRect;
    pBeginPaint BeginPaint;
    pEndPaint EndPaint;
    pSetTimer SetTimer;
    pKillTimer KillTimer;
    pGetDC GetDC;
    pReleaseDC ReleaseDC;
    pDrawTextW DrawTextW;
    pCreateIconIndirect CreateIconIndirect;
    pGetIconInfo GetIconInfo;
    pGetIconInfoExW GetIconInfoExW;
    pCopyIcon CopyIcon;
    pDestroyIcon DestroyIcon;
    pCreateCursor CreateCursor;
    pDestroyCursor DestroyCursor;

    pCreateCompatibleDC CreateCompatibleDC;
    pDeleteDC DeleteDC;
    pSelectObject SelectObject;
    pDeleteObject DeleteObject;
    pGetStockObject GetStockObject;
    pSaveDC SaveDC;
    pRestoreDC RestoreDC;
    pSetTextColor SetTextColor;
    pGetTextColor GetTextColor;
    pSetBkMode SetBkMode;
    pGetBkMode GetBkMode;
    pSetMapMode SetMapMode;
    pGetMapMode GetMapMode;
    pSetWindowOrgEx SetWindowOrgEx;
    pSetViewportOrgEx SetViewportOrgEx;
    pSetWindowExtEx SetWindowExtEx;
    pSetViewportExtEx SetViewportExtEx;
    pLPtoDP LPtoDP;
    pDPtoLP DPtoLP;
    pCreateRectRgn CreateRectRgn;
    pCombineRgn CombineRgn;
    pOffsetRgn OffsetRgn;
    pEqualRgn EqualRgn;
    pPtInRegion PtInRegion;
    pRectInRegion RectInRegion;
    pGetRgnBox GetRgnBox;
    pGetRegionData GetRegionData;
    pSelectClipRgn SelectClipRgn;
    pExcludeClipRect ExcludeClipRect;
    pIntersectClipRect IntersectClipRect;
    pGetClipBox GetClipBox;
    pCreateDIBSection CreateDIBSection;
    pCreateCompatibleBitmap CreateCompatibleBitmap;
    pCreateBitmap CreateBitmap;
    pGetObjectW GetObjectW;
    pGetPixel GetPixel;
    pGetDIBits GetDIBits;
    pSetDIBitsToDevice SetDIBitsToDevice;
    pBitBlt BitBlt;
    pCreateSolidBrush CreateSolidBrush;
    pCreateFontW CreateFontW;
    pGetTextFaceW GetTextFaceW;
    pGetTextFaceA GetTextFaceA;
    pGetTextMetricsW GetTextMetricsW;
    pGetTextExtentPoint32W GetTextExtentPoint32W;
    pGetTextExtentExPointW GetTextExtentExPointW;
    pAlphaBlend AlphaBlend;
} fn;

static void load_apis(void)
{
    const WCHAR *U = L"user32.dll", *G = L"gdi32.dll", *M = L"msimg32.dll";
#define LU(x) fn.x = (p##x)gpa(U, #x)
#define LG(x) fn.x = (p##x)gpa(G, #x)
    LU(RegisterClassExW); LU(UnregisterClassW); LU(CreateWindowExW); LU(DestroyWindow);
    LU(DefWindowProcW); LU(ShowWindow); LU(IsWindowVisible); LU(IsIconic); LU(IsZoomed);
    LU(SetWindowPos); LU(MoveWindow); LU(GetWindowRect); LU(GetClientRect); LU(AdjustWindowRectEx);
#ifdef _WIN64
    fn.GetWindowLongPtrW = (pGetWindowLongPtrW)gpa(U, "GetWindowLongPtrW");
    fn.SetWindowLongPtrW = (pSetWindowLongPtrW)gpa(U, "SetWindowLongPtrW");
#else
    fn.GetWindowLongPtrW = (pGetWindowLongPtrW)gpa(U, "GetWindowLongW");
    fn.SetWindowLongPtrW = (pSetWindowLongPtrW)gpa(U, "SetWindowLongW");
#endif
    LU(ClientToScreen); LU(ScreenToClient); LU(MapWindowPoints); LU(GetParent); LU(GetAncestor);
    LU(SetPropW); LU(GetPropW); LU(RemovePropW);
    LU(PostMessageW); LU(PostQuitMessage); LU(PeekMessageW); LU(GetMessageW);
    LU(SendMessageW); LU(SendMessageTimeoutW); LU(GetQueueStatus);
    LU(InvalidateRect); LU(ValidateRect); LU(GetUpdateRect); LU(BeginPaint); LU(EndPaint);
    LU(SetTimer); LU(KillTimer); LU(GetDC); LU(ReleaseDC); LU(DrawTextW);
    LU(CreateIconIndirect); LU(GetIconInfo); LU(GetIconInfoExW); LU(CopyIcon);
    LU(DestroyIcon); LU(CreateCursor); LU(DestroyCursor);

    LG(CreateCompatibleDC); LG(DeleteDC); LG(SelectObject); LG(DeleteObject); LG(GetStockObject);
    LG(SaveDC); LG(RestoreDC); LG(SetTextColor); LG(GetTextColor); LG(SetBkMode); LG(GetBkMode);
    LG(SetMapMode); LG(GetMapMode); LG(SetWindowOrgEx); LG(SetViewportOrgEx);
    LG(SetWindowExtEx); LG(SetViewportExtEx); LG(LPtoDP); LG(DPtoLP);
    LG(CreateRectRgn); LG(CombineRgn); LG(OffsetRgn); LG(EqualRgn); LG(PtInRegion);
    LG(RectInRegion); LG(GetRgnBox); LG(GetRegionData);
    LG(SelectClipRgn); LG(ExcludeClipRect); LG(IntersectClipRect); LG(GetClipBox);
    LG(CreateDIBSection); LG(CreateCompatibleBitmap); LG(CreateBitmap); LG(GetObjectW);
    LG(GetPixel); LG(GetDIBits); LG(SetDIBitsToDevice); LG(BitBlt); LG(CreateSolidBrush);
    LG(CreateFontW); LG(GetTextFaceW); LG(GetTextFaceA); LG(GetTextMetricsW);
    LG(GetTextExtentPoint32W); LG(GetTextExtentExPointW);
    fn.AlphaBlend = (pAlphaBlend)gpa(M, "AlphaBlend");
#undef LU
#undef LG
}

/* ============================================================================
 * 1. Windowing Contracts (Message Ordering, Borderless, NCCALCSIZE, SWP)
 * ============================================================================ */
static char g_seq[512];
static int g_nccalc_mode = 0;   /* 0=default, 1=full client (0), 2=inset 5px */
static int g_mmi_clamp = 0;     /* 1=clamp min 200x150 max 500x400 */
static int g_wpc_block_size = 0;/* 1=set SWP_NOSIZE in WM_WINDOWPOSCHANGING */
static int g_paint_count = 0;

static void seq_add(const char *tag)
{
    size_t cur = strlen(g_seq);
    size_t add = strlen(tag);
    if (cur + add + 2 < sizeof(g_seq)) {
        if (cur) g_seq[cur++] = ',';
        memcpy(g_seq + cur, tag, add + 1);
    }
}

static LRESULT CALLBACK probe_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    switch (msg) {
    case WM_GETMINMAXINFO:
        seq_add("MMI");
        if (g_mmi_clamp && lp) {
            MINMAXINFO *m = (MINMAXINFO *)lp;
            m->ptMinTrackSize.x = 200; m->ptMinTrackSize.y = 150;
            m->ptMaxTrackSize.x = 500; m->ptMaxTrackSize.y = 400;
            return 0;
        }
        break;
    case WM_NCCREATE:
        seq_add("NCCREATE");
        break;
    case WM_NCCALCSIZE:
        seq_add(wp ? "NCCALC1" : "NCCALC0");
        if (g_nccalc_mode == 1 && wp) {
            return 0; /* borderless full-client */
        }
        if (g_nccalc_mode == 2 && wp) {
            NCCALCSIZE_PARAMS *np = (NCCALCSIZE_PARAMS *)lp;
            np->rgrc[0].left   += 5;
            np->rgrc[0].top    += 10;
            np->rgrc[0].right  -= 5;
            np->rgrc[0].bottom -= 10;
            return 0;
        }
        break;
    case WM_CREATE:
        seq_add("CREATE");
        break;
    case WM_STYLECHANGING:
        seq_add("STYCHGING");
        break;
    case WM_STYLECHANGED:
        seq_add("STYCHGD");
        break;
    case WM_WINDOWPOSCHANGING:
        seq_add("WPC");
        if (g_wpc_block_size && lp) {
            WINDOWPOS *p = (WINDOWPOS *)lp;
            p->flags |= SWP_NOSIZE;
            return 0;
        }
        break;
    case WM_WINDOWPOSCHANGED:
        seq_add("WPD");
        break;
    case WM_SIZE:
        seq_add("SIZE");
        break;
    case WM_MOVE:
        seq_add("MOVE");
        break;
    case WM_DESTROY:
        seq_add("DESTROY");
        break;
    case WM_NCDESTROY:
        seq_add("NCDESTROY");
        break;
    case WM_PAINT: {
        PAINTSTRUCT ps;
        g_paint_count++;
        fn.BeginPaint(hwnd, &ps);
        fn.EndPaint(hwnd, &ps);
        return 0;
    }
    case WM_USER + 7:
        return (LRESULT)(wp + lp + 100);
    default:
        break;
    }
    return fn.DefWindowProcW(hwnd, msg, wp, lp);
}

static void probe_windowing(void)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = probe_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.cbWndExtra = 16;
    wc.lpszClassName = L"TitaniaSweep30Cls";
    ATOM a = fn.RegisterClassExW(&wc);
    if (!a) {
        emit("wnd.register", "FAIL", "-", "-");
        return;
    }

    /* 1a. CreateWindowExW message order (overlapped) */
    g_seq[0] = 0; g_nccalc_mode = 0; g_mmi_clamp = 0; g_wpc_block_size = 0;
    HWND hw = fn.CreateWindowExW(0, L"TitaniaSweep30Cls", L"W30", WS_OVERLAPPEDWINDOW,
                                 50, 60, 320, 240, NULL, NULL, wc.hInstance, NULL);
    emit("wnd.create_seq", hw ? "OK" : "NULL", "-", g_seq);

    /* 1b. AdjustWindowRectEx matches actual client size */
    {
        RECT r = { 0, 0, 200, 150 };
        BOOL aok = fn.AdjustWindowRectEx(&r, WS_OVERLAPPEDWINDOW, FALSE, 0);
        HWND h2 = fn.CreateWindowExW(0, L"TitaniaSweep30Cls", L"Adj", WS_OVERLAPPEDWINDOW,
                                     10, 10, r.right - r.left, r.bottom - r.top,
                                     NULL, NULL, wc.hInstance, NULL);
        RECT cr = { 0 };
        fn.GetClientRect(h2, &cr);
        char ex[96];
        snprintf(ex, sizeof(ex), "aok=%d,cw=%ld,ch=%ld", (int)aok,
                 (long)(cr.right - cr.left), (long)(cr.bottom - cr.top));
        emit("wnd.adjust_rect_overlapped", (cr.right == 200 && cr.bottom == 150) ? "MATCH" : "DIFF", "-", ex);
        fn.DestroyWindow(h2);
    }

    /* 1c. AdjustWindowRectEx on WS_POPUP (zero frame) */
    {
        RECT r = { 0, 0, 200, 150 };
        fn.AdjustWindowRectEx(&r, WS_POPUP, FALSE, 0);
        char ex[96];
        snprintf(ex, sizeof(ex), "l=%ld,t=%ld,r=%ld,b=%ld",
                 (long)r.left, (long)r.top, (long)r.right, (long)r.bottom);
        emit("wnd.adjust_rect_popup", (r.left == 0 && r.top == 0 && r.right == 200 && r.bottom == 150) ? "ZERO" : "NONZERO", "-", ex);
    }

    /* 1d. WM_NCCALCSIZE custom full-client borderless (mode=1) & custom inset (mode=2) */
    {
        g_nccalc_mode = 1;
        fn.SetWindowPos(hw, NULL, 50, 60, 320, 240, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        RECT wr = { 0 }, cr = { 0 };
        fn.GetWindowRect(hw, &wr);
        fn.GetClientRect(hw, &cr);
        char ex[96];
        snprintf(ex, sizeof(ex), "w=%ldx%ld,c=%ldx%ld",
                 (long)(wr.right - wr.left), (long)(wr.bottom - wr.top),
                 (long)cr.right, (long)cr.bottom);
        emit("wnd.nccalc_borderless",
             ((wr.right - wr.left) == cr.right && (wr.bottom - wr.top) == cr.bottom) ? "FULL" : "FRAMED",
             "-", ex);

        g_nccalc_mode = 2;
        fn.SetWindowPos(hw, NULL, 50, 60, 320, 240, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        fn.GetClientRect(hw, &cr);
        snprintf(ex, sizeof(ex), "c=%ldx%ld", (long)cr.right, (long)cr.bottom);
        emit("wnd.nccalc_inset5x10", (cr.right == 310 && cr.bottom == 220) ? "EXACT" : "DIFF", "-", ex);
        g_nccalc_mode = 0;
        fn.SetWindowPos(hw, NULL, 50, 60, 320, 240, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
    }

    /* 1e. Overlapped -> Borderless WS_POPUP style transition + SWP_FRAMECHANGED */
    {
        g_seq[0] = 0;
        fn.SetWindowLongPtrW(hw, GWL_STYLE, (LONG_PTR)(WS_POPUP));
        fn.SetWindowPos(hw, NULL, 40, 50, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        RECT wr = { 0 }, cr = { 0 };
        fn.GetWindowRect(hw, &wr);
        fn.GetClientRect(hw, &cr);
        char ex[160];
        snprintf(ex, sizeof(ex), "w=%ldx%ld,c=%ldx%ld,seq=%s",
                 (long)(wr.right - wr.left), (long)(wr.bottom - wr.top),
                 (long)cr.right, (long)cr.bottom, g_seq);
        emit("wnd.overlapped_to_popup",
             (wr.left == 40 && wr.top == 50 && cr.right == 300 && cr.bottom == 200) ? "EXACT" : "DIFF",
             "-", ex);
    }

    /* 1f. WM_WINDOWPOSCHANGING setting SWP_NOSIZE blocks resize */
    {
        g_wpc_block_size = 1;
        fn.SetWindowPos(hw, NULL, 45, 55, 450, 350, SWP_NOZORDER | SWP_NOACTIVATE);
        RECT wr = { 0 };
        fn.GetWindowRect(hw, &wr);
        char ex[96];
        snprintf(ex, sizeof(ex), "pos=%ld,%ld,sz=%ldx%ld",
                 (long)wr.left, (long)wr.top,
                 (long)(wr.right - wr.left), (long)(wr.bottom - wr.top));
        emit("wnd.wpc_block_size",
             (wr.left == 45 && wr.top == 55 && (wr.right - wr.left) == 300 && (wr.bottom - wr.top) == 200) ? "BLOCKED" : "RESIZED",
             "-", ex);
        g_wpc_block_size = 0;
    }

    /* 1g. WM_GETMINMAXINFO clamping during SetWindowPos on WS_THICKFRAME */
    {
        fn.SetWindowLongPtrW(hw, GWL_STYLE, (LONG_PTR)(WS_OVERLAPPEDWINDOW));
        fn.SetWindowPos(hw, NULL, 40, 50, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        g_mmi_clamp = 1;
        fn.SetWindowPos(hw, NULL, 40, 50, 100, 80, SWP_NOZORDER | SWP_NOACTIVATE);
        RECT w1 = { 0 }; fn.GetWindowRect(hw, &w1);
        fn.SetWindowPos(hw, NULL, 40, 50, 700, 600, SWP_NOZORDER | SWP_NOACTIVATE);
        RECT w2 = { 0 }; fn.GetWindowRect(hw, &w2);
        char ex[96];
        snprintf(ex, sizeof(ex), "small=%ldx%ld,big=%ldx%ld",
                 (long)(w1.right - w1.left), (long)(w1.bottom - w1.top),
                 (long)(w2.right - w2.left), (long)(w2.bottom - w2.top));
        emit("wnd.mmi_swp_clamp", "DONE", "-", ex);
        g_mmi_clamp = 0;
    }

    /* 1h. ShowWindow transitions (HIDE -> SHOWNOACTIVATE -> MINIMIZE -> RESTORE) */
    {
        fn.ShowWindow(hw, SW_HIDE);
        int v0 = !!fn.IsWindowVisible(hw);
        fn.ShowWindow(hw, SW_SHOWNOACTIVATE);
        int v1 = !!fn.IsWindowVisible(hw), i1 = !!fn.IsIconic(hw), z1 = !!fn.IsZoomed(hw);
        fn.ShowWindow(hw, SW_MINIMIZE);
        int v2 = !!fn.IsWindowVisible(hw), i2 = !!fn.IsIconic(hw), z2 = !!fn.IsZoomed(hw);
        fn.ShowWindow(hw, SW_RESTORE);
        int v3 = !!fn.IsWindowVisible(hw), i3 = !!fn.IsIconic(hw), z3 = !!fn.IsZoomed(hw);
        char ex[96];
        snprintf(ex, sizeof(ex), "hide=%d,show=%d:%d:%d,min=%d:%d:%d,rest=%d:%d:%d",
                 v0, v1, i1, z1, v2, i2, z2, v3, i3, z3);
        emit("wnd.show_states", "OK", "-", ex);
        fn.ShowWindow(hw, SW_HIDE);
    }

    /* 1i. Child vs Owned popup GetParent / GetAncestor & MapWindowPoints */
    {
        fn.SetWindowLongPtrW(hw, GWL_STYLE, (LONG_PTR)WS_POPUP);
        fn.SetWindowPos(hw, NULL, 100, 120, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE | SWP_FRAMECHANGED);
        HWND hchild = fn.CreateWindowExW(0, L"TitaniaSweep30Cls", L"Ch", WS_CHILD,
                                         15, 25, 80, 60, hw, (HMENU)(UINT_PTR)101, wc.hInstance, NULL);
        HWND howned = fn.CreateWindowExW(0, L"TitaniaSweep30Cls", L"Ow", WS_POPUP,
                                         200, 220, 80, 60, hw, NULL, wc.hInstance, NULL);
        int cp = (fn.GetParent(hchild) == hw);
        int ca_p = (fn.GetAncestor(hchild, GA_PARENT) == hw);
        int ca_r = (fn.GetAncestor(hchild, GA_ROOT) == hw);
        int op = (fn.GetParent(howned) == hw);
        int oa_p = (fn.GetAncestor(howned, GA_PARENT) != hw && fn.GetAncestor(howned, GA_PARENT) != NULL);
        int oa_r = (fn.GetAncestor(howned, GA_ROOT) == howned);
        int oa_ro = (fn.GetAncestor(howned, GA_ROOTOWNER) == hw);
        POINT pt = { 3, 4 };
        fn.ClientToScreen(hchild, &pt);
        POINT pt2 = pt;
        fn.ScreenToClient(hw, &pt2);
        POINT pt3 = { 3, 4 };
        fn.MapWindowPoints(hchild, hw, &pt3, 1);
        char ex[128];
        snprintf(ex, sizeof(ex), "c=%d%d%d,o=%d%d%d%d,c2s=%ld:%ld,s2c=%ld:%ld,map=%ld:%ld",
                 cp, ca_p, ca_r, op, oa_p, oa_r, oa_ro,
                 (long)pt.x, (long)pt.y, (long)pt2.x, (long)pt2.y, (long)pt3.x, (long)pt3.y);
        emit("wnd.child_owner_coords", "OK", "-", ex);
        fn.DestroyWindow(howned);
        fn.DestroyWindow(hchild);
    }

    /* 1j. Window props (case-insensitive) & cbWndExtra bounds */
    {
        fn.SetPropW(hw, L"MyTestProp", (HANDLE)(uintptr_t)0x1234);
        HANDLE p1 = fn.GetPropW(hw, L"mytestprop");
        HANDLE p2 = fn.RemovePropW(hw, L"MYTESTPROP");
        HANDLE p3 = fn.GetPropW(hw, L"MyTestProp");
        SetLastError(GLE_SENTINEL);
        fn.SetWindowLongPtrW(hw, 0, (LONG_PTR)0x5678);
        LONG_PTR g0 = fn.GetWindowLongPtrW(hw, 0);
        SetLastError(GLE_SENTINEL);
        LONG_PTR goob = fn.GetWindowLongPtrW(hw, 16);
        DWORD goob_gle = GetLastError();
        char ex[128];
        snprintf(ex, sizeof(ex), "p=%d:%d:%d,e0=%lld,oob=%lld",
                 p1 == (HANDLE)(uintptr_t)0x1234, p2 == (HANDLE)(uintptr_t)0x1234, p3 == NULL,
                 (long long)g0, (long long)goob);
        emit_int("wnd.props_and_extra", (long long)(goob_gle == ERROR_INVALID_INDEX), goob_gle, ex);
    }

    /* 1k. DestroyWindow message sequence */
    {
        g_seq[0] = 0;
        fn.DestroyWindow(hw);
        emit("wnd.destroy_seq", "OK", "-", g_seq);
    }

    fn.UnregisterClassW(L"TitaniaSweep30Cls", wc.hInstance);
}

/* ============================================================================
 * 2. Message Queue, WM_QUIT, SendMessageTimeout, WM_PAINT, SetTimer
 * ============================================================================ */
static void probe_messages(void)
{
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = probe_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitaniaSweep30Msg";
    fn.RegisterClassExW(&wc);
    HWND hw = fn.CreateWindowExW(0, L"TitaniaSweep30Msg", L"M", WS_POPUP,
                                 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);

    /* 2a. PostMessage FIFO + PeekMessage NOREMOVE vs REMOVE + WM_QUIT priority */
    {
        MSG m;
        while (fn.PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
        fn.PostMessageW(hw, WM_USER + 1, 11, 0);
        fn.PostQuitMessage(42);
        fn.PostMessageW(hw, WM_USER + 2, 22, 0);
        DWORD qs = fn.GetQueueStatus(QS_POSTMESSAGE);
        BOOL p0 = fn.PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
        UINT m0 = m.message; WPARAM w0 = m.wParam;
        BOOL p1 = fn.PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        UINT m1 = m.message; WPARAM w1 = m.wParam;
        BOOL p2 = fn.PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        UINT m2 = m.message; WPARAM w2 = m.wParam;
        BOOL p3 = fn.GetMessageW(&m, NULL, 0, 0); /* WM_QUIT -> returns 0! */
        UINT m3 = m.message; WPARAM w3 = m.wParam;
        BOOL p4 = fn.PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        char ex[160];
        snprintf(ex, sizeof(ex), "qs=%d,nr=%d:%u:%llu,r1=%d:%u:%llu,r2=%d:%u:%llu,gm=%d:%u:%llu,left=%d",
                 (qs & QS_POSTMESSAGE) != 0,
                 (int)p0, m0 - WM_USER, (unsigned long long)w0,
                 (int)p1, m1 - WM_USER, (unsigned long long)w1,
                 (int)p2, m2 - WM_USER, (unsigned long long)w2,
                 (int)p3, m3, (unsigned long long)w3, (int)p4);
        emit("msg.fifo_and_quit_prio", "OK", "-", ex);
    }

    /* 2b. SendMessageTimeoutW same-thread */
    {
        DWORD_PTR res = 0;
        SetLastError(GLE_SENTINEL);
        LRESULT ok = fn.SendMessageTimeoutW(hw, WM_USER + 7, 15, 25, SMTO_NORMAL, 500, &res);
        DWORD gle = GetLastError();
        char ex[64];
        snprintf(ex, sizeof(ex), "res=%llu", (unsigned long long)res);
        emit_int("msg.send_timeout", (long long)ok, gle, ex);
    }

    /* 2c. WM_PAINT InvalidateRect / GetUpdateRect / ValidateRect */
    {
        RECT ur = { 0 };
        fn.ValidateRect(hw, NULL);
        BOOL u0 = fn.GetUpdateRect(hw, &ur, FALSE);
        RECT sub = { 10, 20, 40, 50 };
        fn.InvalidateRect(hw, &sub, FALSE);
        BOOL u1 = fn.GetUpdateRect(hw, &ur, FALSE);
        RECT ur1 = ur;
        fn.ValidateRect(hw, NULL);
        BOOL u2 = fn.GetUpdateRect(hw, &ur, FALSE);
        char ex[96];
        snprintf(ex, sizeof(ex), "u0=%d,u1=%d(%ld,%ld,%ld,%ld),u2=%d",
                 (int)u0, (int)u1, (long)ur1.left, (long)ur1.top, (long)ur1.right, (long)ur1.bottom, (int)u2);
        emit("msg.invalidate_validate", "OK", "-", ex);
    }

    /* 2d. SetTimer / KillTimer */
    {
        UINT_PTR t1 = fn.SetTimer(hw, 77, 10000, NULL);
        UINT_PTR t2 = fn.SetTimer(hw, 77, 20000, NULL); /* replace same ID */
        BOOL k1 = fn.KillTimer(hw, 77);
        SetLastError(GLE_SENTINEL);
        BOOL k2 = fn.KillTimer(hw, 77); /* already killed */
        DWORD gle2 = GetLastError();
        UINT_PTR t3 = fn.SetTimer(NULL, 0, 10000, NULL);
        BOOL k3 = t3 ? fn.KillTimer(NULL, t3) : FALSE;
        char ex[96];
        snprintf(ex, sizeof(ex), "t1=%llu,t2=%llu,k1=%d,k2=%d,t3nz=%d,k3=%d",
                 (unsigned long long)t1, (unsigned long long)t2, (int)k1, (int)k2, t3 != 0, (int)k3);
        emit_int("msg.timer_lifecycle", (long long)k2, gle2, ex);
    }

    fn.DestroyWindow(hw);
    fn.UnregisterClassW(L"TitaniaSweep30Msg", wc.hInstance);
}

/* ============================================================================
 * 3. GDI DC State Stack, Transforms, Regions & Clipping
 * ============================================================================ */
static void probe_gdi_state(void)
{
    HDC dc = fn.CreateCompatibleDC(NULL);

    /* 3a. SaveDC / RestoreDC (positive, negative -1, invalid) */
    {
        fn.SetTextColor(dc, RGB(1, 2, 3));
        fn.SetBkMode(dc, TRANSPARENT);
        int s1 = fn.SaveDC(dc);
        fn.SetTextColor(dc, RGB(4, 5, 6));
        fn.SetBkMode(dc, OPAQUE);
        int s2 = fn.SaveDC(dc);
        fn.SetTextColor(dc, RGB(7, 8, 9));
        BOOL r1 = fn.RestoreDC(dc, -1);
        COLORREF c1 = fn.GetTextColor(dc);
        int b1 = fn.GetBkMode(dc);
        BOOL r2 = fn.RestoreDC(dc, s1);
        COLORREF c2 = fn.GetTextColor(dc);
        int b2 = fn.GetBkMode(dc);
        BOOL rbad = fn.RestoreDC(dc, 99);
        char ex[128];
        snprintf(ex, sizeof(ex), "s1=%d,s2=%d,r1=%d:c=%06lx:b=%d,r2=%d:c=%06lx:b=%d,rbad=%d",
                 s1, s2, (int)r1, (unsigned long)c1, b1, (int)r2, (unsigned long)c2, b2, (int)rbad);
        emit("gdi.save_restore_dc", "OK", "-", ex);
    }

    /* 3b. MM_ANISOTROPIC LPtoDP / DPtoLP exact math */
    {
        fn.SetMapMode(dc, MM_ANISOTROPIC);
        fn.SetWindowOrgEx(dc, 10, 20, NULL);
        fn.SetWindowExtEx(dc, 100, 100, NULL);
        fn.SetViewportOrgEx(dc, 5, 7, NULL);
        fn.SetViewportExtEx(dc, 200, 300, NULL);
        POINT pt = { 60, 70 }; /* (60-10)*2 + 5 = 105, (70-20)*3 + 7 = 157 */
        fn.LPtoDP(dc, &pt, 1);
        POINT back = pt;
        fn.DPtoLP(dc, &back, 1);
        char ex[96];
        snprintf(ex, sizeof(ex), "dp=%ld:%ld,lp=%ld:%ld",
                 (long)pt.x, (long)pt.y, (long)back.x, (long)back.y);
        emit("gdi.anisotropic_xform", (pt.x == 105 && pt.y == 157 && back.x == 60 && back.y == 70) ? "EXACT" : "DIFF", "-", ex);
        fn.SetMapMode(dc, MM_TEXT);
        fn.SetWindowOrgEx(dc, 0, 0, NULL);
        fn.SetViewportOrgEx(dc, 0, 0, NULL);
    }

    /* 3c. Region algebra + inverted rect normalization + GetRegionData */
    {
        HRGN rinv = fn.CreateRectRgn(50, 60, 10, 20); /* inverted -> normalized (10,20,50,60)! */
        RECT rb = { 0 };
        int rtype = fn.GetRgnBox(rinv, &rb);
        HRGN r2 = fn.CreateRectRgn(30, 40, 70, 80);
        HRGN rd = fn.CreateRectRgn(0, 0, 0, 0);
        int c_and = fn.CombineRgn(rd, rinv, r2, RGN_AND);
        RECT rand_b = { 0 }; fn.GetRgnBox(rd, &rand_b);
        int c_or  = fn.CombineRgn(rd, rinv, r2, RGN_OR);
        DWORD sz  = fn.GetRegionData(rd, 0, NULL);
        RGNDATA *data = sz ? (RGNDATA *)malloc(sz) : NULL;
        DWORD sz2 = data ? fn.GetRegionData(rd, sz, data) : 0;
        DWORD nrc = data ? data->rdh.nCount : 0;
        int pt_in = fn.PtInRegion(rd, 35, 45);
        int pt_out = fn.PtInRegion(rd, 5, 5);
        int c_diff_empty = fn.CombineRgn(rd, rinv, rinv, RGN_DIFF);
        free(data);
        fn.DeleteObject(rinv); fn.DeleteObject(r2); fn.DeleteObject(rd);
        char ex[160];
        snprintf(ex, sizeof(ex), "inv=%d(%ld,%ld,%ld,%ld),and=%d(%ld,%ld,%ld,%ld),or=%d,nrc=%lu,sz=%d,in=%d,out=%d,emp=%d",
                 rtype, (long)rb.left, (long)rb.top, (long)rb.right, (long)rb.bottom,
                 c_and, (long)rand_b.left, (long)rand_b.top, (long)rand_b.right, (long)rand_b.bottom,
                 c_or, (unsigned long)nrc, (sz > 0 && sz2 == sz), pt_in, pt_out, c_diff_empty);
        emit("gdi.region_algebra", "OK", "-", ex);
    }

    /* 3d. Clip region operations on 32x32 DIB DC */
    {
        BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -32;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        void *bits = NULL;
        HBITMAP bm = fn.CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
        HGDIOBJ old = fn.SelectObject(dc, bm);
        RECT cb = { 0 };
        int t0 = fn.GetClipBox(dc, &cb);
        RECT cb0 = cb;
        int t1 = fn.IntersectClipRect(dc, 4, 6, 20, 22);
        fn.GetClipBox(dc, &cb);
        RECT cb1 = cb;
        int t2 = fn.ExcludeClipRect(dc, 4, 6, 10, 22); /* leaves (10,6,20,22) simple! */
        fn.GetClipBox(dc, &cb);
        RECT cb2 = cb;
        int t3 = fn.SelectClipRgn(dc, NULL); /* reset clip */
        fn.GetClipBox(dc, &cb);
        char ex[160];
        snprintf(ex, sizeof(ex), "t0=%d(%ld,%ld,%ld,%ld),t1=%d(%ld,%ld,%ld,%ld),t2=%d(%ld,%ld,%ld,%ld),t3=%d(%ld,%ld)",
                 t0, (long)cb0.left, (long)cb0.top, (long)cb0.right, (long)cb0.bottom,
                 t1, (long)cb1.left, (long)cb1.top, (long)cb1.right, (long)cb1.bottom,
                 t2, (long)cb2.left, (long)cb2.top, (long)cb2.right, (long)cb2.bottom,
                 t3, (long)cb.right, (long)cb.bottom);
        emit("gdi.clip_ops", "OK", "-", ex);
        fn.SelectObject(dc, old);
        fn.DeleteObject(bm);
    }

    fn.DeleteDC(dc);
}

/* ============================================================================
 * 4. DIB, Bitmap, Pixel, BitBlt & AlphaBlend Contracts
 * ============================================================================ */
static void probe_dib_blt(void)
{
    HDC dc1 = fn.CreateCompatibleDC(NULL);
    HDC dc2 = fn.CreateCompatibleDC(NULL);

    /* 4a. Top-down (-8) vs Bottom-up (+8) CreateDIBSection & GetObject(DIBSECTION) */
    {
        BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 8; bi.bmiHeader.biHeight = -8;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        uint32_t *td = NULL, *bu = NULL;
        HBITMAP btd = fn.CreateDIBSection(dc1, &bi, DIB_RGB_COLORS, (void **)&td, NULL, 0);
        bi.bmiHeader.biHeight = 8;
        HBITMAP bbu = fn.CreateDIBSection(dc2, &bi, DIB_RGB_COLORS, (void **)&bu, NULL, 0);
        memset(td, 0, 8 * 8 * 4);
        memset(bu, 0, 8 * 8 * 4);
        /* Top-down: row 0 is y=0 (RGB(0x11,0x22,0x33) -> BGRA 0x80112233) */
        td[0 * 8 + 0] = 0x80112233u; /* B=0x33, G=0x22, R=0x11, A=0x80 */
        /* Bottom-up: row 0 is y=7, row 7 is y=0 */
        bu[0 * 8 + 0] = 0x90445566u;
        bu[7 * 8 + 0] = 0xA0778899u;

        DIBSECTION ds_td, ds_bu;
        memset(&ds_td, 0, sizeof(ds_td)); memset(&ds_bu, 0, sizeof(ds_bu));
        fn.GetObjectW(btd, sizeof(ds_td), &ds_td);
        fn.GetObjectW(bbu, sizeof(ds_bu), &ds_bu);

        HGDIOBJ o1 = fn.SelectObject(dc1, btd);
        HGDIOBJ o2 = fn.SelectObject(dc2, bbu);
        COLORREF p_td0 = fn.GetPixel(dc1, 0, 0); /* 0x00332211 (BGR in COLORREF) */
        COLORREF p_bu0 = fn.GetPixel(dc2, 0, 0); /* row 7 -> 0x00998877 */
        COLORREF p_bu7 = fn.GetPixel(dc2, 0, 7); /* row 0 -> 0x00665544 */

        /* GetDIBits into top-down buffer from bottom-up bitmap */
        uint32_t out_td[64]; memset(out_td, 0, sizeof(out_td));
        BITMAPINFO qbi; memset(&qbi, 0, sizeof(qbi));
        qbi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        qbi.bmiHeader.biWidth = 8; qbi.bmiHeader.biHeight = -8;
        qbi.bmiHeader.biPlanes = 1; qbi.bmiHeader.biBitCount = 32;
        fn.SelectObject(dc2, o2);
        int lines = fn.GetDIBits(dc2, bbu, 0, 8, out_td, &qbi, DIB_RGB_COLORS);
        fn.SelectObject(dc2, bbu);

        char ex[192];
        snprintf(ex, sizeof(ex), "td_bmH=%ld,td_biH=%ld,bu_biH=%ld,p=%06lx:%06lx:%06lx,gd=%d:%08lx:%08lx",
                 (long)ds_td.dsBm.bmHeight, (long)ds_td.dsBmih.biHeight, (long)ds_bu.dsBmih.biHeight,
                 (unsigned long)p_td0, (unsigned long)p_bu0, (unsigned long)p_bu7,
                 lines, (unsigned long)out_td[0], (unsigned long)out_td[7 * 8]);
        emit("gdi.dib_topdown_bottomup", "OK", "-", ex);

        /* 4b. BitBlt SRCCOPY alpha preservation + BLACKNESS / WHITENESS */
        fn.BitBlt(dc2, 0, 0, 8, 8, dc1, 0, 0, SRCCOPY);
        uint32_t copied_top = bu[7 * 8 + 0]; /* y=0 of bottom-up should get td[0] = 0x80112233 */
        fn.BitBlt(dc2, 1, 0, 1, 1, NULL, 0, 0, BLACKNESS);
        fn.BitBlt(dc2, 2, 0, 1, 1, NULL, 0, 0, WHITENESS);
        snprintf(ex, sizeof(ex), "copy=%08lx,blk=%08lx,wht=%08lx",
                 (unsigned long)copied_top,
                 (unsigned long)bu[7 * 8 + 1],
                 (unsigned long)bu[7 * 8 + 2]);
        emit("gdi.bitblt_32bpp_rops", "OK", "-", ex);

        /* 4c. AlphaBlend premultiplied AC_SRC_ALPHA */
        if (fn.AlphaBlend) {
            /* dst = opaque (A=255, R=100, G=100, B=100) -> 0xFF646464
             * src = premultiplied 50% (A=128, R=64, G=0, B=32) -> 0x80400020 */
            bu[7 * 8 + 3] = 0xFF646464u;
            td[0 * 8 + 3] = 0x80400020u;
            BLENDFUNCTION bf = { AC_SRC_OVER, 0, 255, AC_SRC_ALPHA };
            BOOL ab = fn.AlphaBlend(dc2, 3, 0, 1, 1, dc1, 3, 0, 1, 1, bf);
            snprintf(ex, sizeof(ex), "ok=%d,px=%08lx", (int)ab, (unsigned long)bu[7 * 8 + 3]);
            emit("gdi.alphablend_premul", "OK", "-", ex);
        }

        fn.SelectObject(dc1, o1);
        fn.SelectObject(dc2, o2);
        fn.DeleteObject(btd);
        fn.DeleteObject(bbu);
    }

    /* 4d. CreateCompatibleBitmap on fresh memory DC is 1bpp monochrome! */
    {
        HBITMAP bm_mem = fn.CreateCompatibleBitmap(dc1, 16, 16);
        BITMAP b1; memset(&b1, 0, sizeof(b1));
        fn.GetObjectW(bm_mem, sizeof(b1), &b1);
        HDC scr = fn.GetDC(NULL);
        HBITMAP bm_scr = fn.CreateCompatibleBitmap(scr, 16, 16);
        BITMAP b2; memset(&b2, 0, sizeof(b2));
        fn.GetObjectW(bm_scr, sizeof(b2), &b2);
        fn.ReleaseDC(NULL, scr);
        char ex[64];
        snprintf(ex, sizeof(ex), "mem_bpp=%u,scr_bpp_ge16=%d", b1.bmBitsPixel, b2.bmBitsPixel >= 16);
        emit("gdi.compat_bmp_bpp", "OK", "-", ex);
        fn.DeleteObject(bm_mem);
        fn.DeleteObject(bm_scr);
    }

    fn.DeleteDC(dc1);
    fn.DeleteDC(dc2);
}

/* ============================================================================
 * 5. Font & Text Contracts (BDO/CoherentUI GetTextFaceW + Metrics + Extent)
 * ============================================================================ */
static void probe_fonts(void)
{
    HDC dc = fn.CreateCompatibleDC(NULL);
    HGDIOBJ oldf = fn.SelectObject(dc, fn.GetStockObject(SYSTEM_FONT));

    /* 5a. GetTextFaceW & GetTextFaceA NUL-inclusive count contract */
    {
        WCHAR fullw[128];
        int lw = fn.GetTextFaceW(dc, 128, fullw);
        int q0w = fn.GetTextFaceW(dc, 0, NULL);
        WCHAR b1w[4] = { 0x5555, 0x5555, 0x5555, 0x5555 };
        int c1w = fn.GetTextFaceW(dc, 1, b1w);
        WCHAR b3w[8]; for (int i = 0; i < 8; i++) b3w[i] = 0x5555;
        int c3w = fn.GetTextFaceW(dc, 3, b3w);

        char fulla[128];
        int la = fn.GetTextFaceA(dc, 128, fulla);
        int q0a = fn.GetTextFaceA(dc, 0, NULL);
        char b1a[4] = { 0x55, 0x55, 0x55, 0x55 };
        int c1a = fn.GetTextFaceA(dc, 1, b1a);
        char b3a[8]; memset(b3a, 0x55, sizeof(b3a));
        int c3a = fn.GetTextFaceA(dc, 3, b3a);

        char ex[160];
        snprintf(ex, sizeof(ex),
                 "w_eq=%d,w_len=%d,w_c1=%d:z=%d,w_c3=%d:z=%d,a_eq=%d,a_len=%d,a_c1=%d:z=%d,a_c3=%d:z=%d",
                 (lw == q0w && lw == (int)wcslen(fullw) + 1), (lw > 1),
                 c1w, (b1w[0] == 0), c3w, (b3w[2] == 0 && b3w[3] == 0x5555),
                 (la == q0a && la == (int)strlen(fulla) + 1), (la > 1),
                 c1a, (b1a[0] == 0), c3a, (b3a[2] == 0 && (unsigned char)b3a[3] == 0x55));
        emit("font.gettextface_nul_contract", "OK", "-", ex);
    }

    /* 5b. GetTextMetricsW & GetTextExtentPoint32W / ExPointW invariants */
    {
        TEXTMETRICW tm; memset(&tm, 0, sizeof(tm));
        BOOL tmok = fn.GetTextMetricsW(dc, &tm);
        SIZE s0 = { -1, -1 }, s1 = { 0, 0 }, s2 = { 0, 0 };
        BOOL e0 = fn.GetTextExtentPoint32W(dc, L"", 0, &s0);
        BOOL e1 = fn.GetTextExtentPoint32W(dc, L"A", 1, &s1);
        BOOL e2 = fn.GetTextExtentPoint32W(dc, L"ABCD", 4, &s2);
        int fit = -1; int dx[4] = { 0 }; SIZE sx = { 0, 0 };
        BOOL exok = fn.GetTextExtentExPointW(dc, L"ABCD", 4, s1.cx, &fit, dx, &sx);
        int mono = (dx[0] > 0 && dx[1] >= dx[0] && dx[2] >= dx[1] && dx[3] >= dx[2] && dx[3] == s2.cx);
        RECT drc = { 0, 0, 10, 0 };
        int dh = fn.DrawTextW(dc, L"Hello World", -1, &drc, DT_CALCRECT | DT_SINGLELINE);
        char ex[160];
        snprintf(ex, sizeof(ex), "tm=%d:%d:%d,e0=%d:%ld:%d,e12=%d:%d,fit=%d:%d,mono=%d,dt=%d:%d",
                 (int)tmok, (tm.tmHeight == tm.tmAscent + tm.tmDescent && tm.tmHeight > 0),
                 (tm.tmAveCharWidth > 0 && tm.tmMaxCharWidth >= tm.tmAveCharWidth),
                 (int)e0, (long)s0.cx, (s0.cy > 0),
                 (int)(e1 && e2), (s1.cx > 0 && s2.cx > s1.cx && s1.cy == tm.tmHeight),
                 (int)exok, (fit >= 1 && fit < 4), mono,
                 (dh > 0 && dh == (drc.bottom - drc.top)), (drc.right > 10));
        emit("font.metrics_extent_drawtext", "OK", "-", ex);
    }

    fn.SelectObject(dc, oldf);
    fn.DeleteDC(dc);
}

/* ============================================================================
 * 6. Cursor & Icon Contracts (POE2 CreateIconIndirect / GetIconInfo)
 * ============================================================================ */
static void probe_cursors(void)
{
    /* 6a. 32x32 32bpp ARGB color cursor via CreateIconIndirect */
    {
        HDC dc = fn.CreateCompatibleDC(NULL);
        BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 32; bi.bmiHeader.biHeight = -32;
        bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32;
        uint32_t *bits = NULL;
        HBITMAP hcol = fn.CreateDIBSection(dc, &bi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        for (int i = 0; i < 32 * 32; i++) bits[i] = 0x80FFFFFFu;
        BYTE mask[32 * 4]; memset(mask, 0, sizeof(mask));
        HBITMAP hmsk = fn.CreateBitmap(32, 32, 1, 1, mask);

        ICONINFO ii;
        ii.fIcon = FALSE;
        ii.xHotspot = 7;
        ii.yHotspot = 9;
        ii.hbmMask = hmsk;
        ii.hbmColor = hcol;
        HICON cur = fn.CreateIconIndirect(&ii);

        ICONINFO out; memset(&out, 0, sizeof(out));
        BOOL gi = cur ? fn.GetIconInfo(cur, &out) : FALSE;
        BITMAP bm_c, bm_m;
        memset(&bm_c, 0, sizeof(bm_c)); memset(&bm_m, 0, sizeof(bm_m));
        if (out.hbmColor) fn.GetObjectW(out.hbmColor, sizeof(bm_c), &bm_c);
        if (out.hbmMask)  fn.GetObjectW(out.hbmMask, sizeof(bm_m), &bm_m);

        /* CopyIcon survives DestroyIcon of original */
        HICON cp = cur ? fn.CopyIcon(cur) : NULL;
        BOOL d1 = cur ? fn.DestroyIcon(cur) : FALSE;
        ICONINFO out2; memset(&out2, 0, sizeof(out2));
        BOOL gi2 = cp ? fn.GetIconInfo(cp, &out2) : FALSE;

        /* GetIconInfoExW cbSize check + valid call */
        ICONINFOEXW iex; memset(&iex, 0, sizeof(iex));
        iex.cbSize = sizeof(iex) - 4;
        BOOL ex_bad = cp && fn.GetIconInfoExW ? fn.GetIconInfoExW(cp, &iex) : FALSE;
        memset(&iex, 0, sizeof(iex));
        iex.cbSize = sizeof(iex);
        BOOL ex_ok = cp && fn.GetIconInfoExW ? fn.GetIconInfoExW(cp, &iex) : FALSE;

        char ex[192];
        snprintf(ex, sizeof(ex),
                 "cur=%d,gi=%d,fi=%d,hot=%lu:%lu,fresh=%d:%d,c=%ldx%ldx%u,m=%ldx%ldx%u,cp=%d:%d,d1=%d,iex=%d:%d",
                 cur != NULL, (int)gi, (int)out.fIcon, (unsigned long)out.xHotspot, (unsigned long)out.yHotspot,
                 (out.hbmColor != NULL && out.hbmColor != hcol),
                 (out.hbmMask != NULL && out.hbmMask != hmsk),
                 (long)bm_c.bmWidth, (long)bm_c.bmHeight, bm_c.bmBitsPixel,
                 (long)bm_m.bmWidth, (long)bm_m.bmHeight, bm_m.bmBitsPixel,
                 cp != NULL, (int)(gi2 && out2.xHotspot == 7 && out2.yHotspot == 9),
                 (int)d1, (int)ex_bad, (int)(ex_ok && iex.xHotspot == 7));
        emit("cursor.color_argb_indirect", "OK", "-", ex);

        if (out.hbmColor) fn.DeleteObject(out.hbmColor);
        if (out.hbmMask)  fn.DeleteObject(out.hbmMask);
        if (out2.hbmColor) fn.DeleteObject(out2.hbmColor);
        if (out2.hbmMask)  fn.DeleteObject(out2.hbmMask);
        if (iex.hbmColor) fn.DeleteObject(iex.hbmColor);
        if (iex.hbmMask)  fn.DeleteObject(iex.hbmMask);
        if (cp) fn.DestroyIcon(cp);
        fn.DeleteObject(hcol);
        fn.DeleteObject(hmsk);
        fn.DeleteDC(dc);
    }

    /* 6b. Monochrome cursor (hbmColor=NULL, double-height 32x64 1bpp hbmMask) & CreateCursor */
    {
        BYTE mono[64 * 4]; memset(mono, 0, sizeof(mono));
        HBITMAP hmsk = fn.CreateBitmap(32, 64, 1, 1, mono);
        ICONINFO ii = { FALSE, 3, 5, hmsk, NULL };
        HICON cur = fn.CreateIconIndirect(&ii);
        ICONINFO out; memset(&out, 0, sizeof(out));
        BOOL gi = cur ? fn.GetIconInfo(cur, &out) : FALSE;
        BITMAP bm_m; memset(&bm_m, 0, sizeof(bm_m));
        if (out.hbmMask) fn.GetObjectW(out.hbmMask, sizeof(bm_m), &bm_m);

        BYTE andp[32 * 4], xorp[32 * 4];
        memset(andp, 0xFF, sizeof(andp)); memset(xorp, 0, sizeof(xorp));
        HCURSOR cc = fn.CreateCursor(GetModuleHandleW(NULL), 4, 6, 32, 32, andp, xorp);
        ICONINFO outc; memset(&outc, 0, sizeof(outc));
        BOOL gic = cc ? fn.GetIconInfo(cc, &outc) : FALSE;
        BITMAP bm_mc; memset(&bm_mc, 0, sizeof(bm_mc));
        if (outc.hbmMask) fn.GetObjectW(outc.hbmMask, sizeof(bm_mc), &bm_mc);

        char ex[160];
        snprintf(ex, sizeof(ex), "gi=%d,fi=%d,hot=%lu:%lu,colN=%d,mh=%ld,cc=%d,hotc=%lu:%lu,ccolN=%d,cmh=%ld",
                 (int)gi, (int)out.fIcon, (unsigned long)out.xHotspot, (unsigned long)out.yHotspot,
                 out.hbmColor == NULL, (long)bm_m.bmHeight,
                 (int)gic, (unsigned long)outc.xHotspot, (unsigned long)outc.yHotspot,
                 outc.hbmColor == NULL, (long)bm_mc.bmHeight);
        emit("cursor.monochrome_and_create", "OK", "-", ex);

        if (out.hbmMask) fn.DeleteObject(out.hbmMask);
        if (outc.hbmMask) fn.DeleteObject(outc.hbmMask);
        if (cur) fn.DestroyIcon(cur);
        if (cc) fn.DestroyCursor(cc);
        fn.DeleteObject(hmsk);
    }
}

int main(void)
{
    load_apis();
    printf("key\tret\tgle\textra\n");
    probe_windowing();
    probe_messages();
    probe_gdi_state();
    probe_dib_blt();
    probe_fonts();
    probe_cursors();
    return 0;
}
