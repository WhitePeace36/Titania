/*
 * sweep37_oracle.c - Sweep Pack 37: Deterministic-Seed Multi-Step Sequence Fuzzer #3
 *
 * Covers 5 core User32 & GDI32 stateful subsystems (200 steps x 5 = 1,000 transitions):
 *   1. fuzz.wnd      (200 steps): RegisterClassExW, CreateWindowExW, Set/GetWindowLongPtrW,
 *                                 Set/GetWindowTextW, SetParent/GetParent/GetAncestor,
 *                                 ShowWindow/EnableWindow, SetWindowPos/GetClientRect,
 *                                 SetPropW/GetPropW/RemovePropW, DestroyWindow/IsWindow
 *   2. fuzz.menu_msg (200 steps): CreateMenu/CreatePopupMenu, Insert/Modify/Check/Enable/
 *                                 Remove/DeleteMenu, GetMenuItemCount/GetMenuState,
 *                                 SendMessageW/PostMessageW/PeekMessageW custom WM_APP+N
 *   3. fuzz.gdi_dc   (200 steps): CreateCompatibleDC, SaveDC/RestoreDC (+/-/invalid),
 *                                 SetMapMode/ViewportOrg/WindowOrg/ViewportExt/WindowExt/LPtoDP,
 *                                 SetTextColor/BkColor/BkMode/ROP2/PolyFillMode/StretchBltMode,
 *                                 SelectObject (Pen/Brush/Font), GetCurrentObject
 *   4. fuzz.gdi_rgn  (200 steps): CreateRectRgn/EllipticRgn, SetRectRgn/OffsetRgn, CombineRgn
 *                                 (AND/OR/XOR/DIFF/COPY), PtInRegion/RectInRegion/EqualRgn/
 *                                 GetRgnBox, SelectClipRgn/ExcludeClipRect/IntersectClipRect/
 *                                 GetClipBox
 *   5. fuzz.gdi_bmp  (200 steps): CreateDIBSection (32bpp top-down/bottom-up), SetPixel/GetPixel,
 *                                 PatBlt/BitBlt(SRCCOPY/NOTSRCCOPY/SRCINVERT/BLACKNESS/WHITENESS),
 *                                 FillRect/InvertRect, GetDIBits/SetDIBits, exact pixel CRC32
 *
 * Static imports: ONLY kernel32.dll + CRT (user32.dll & gdi32.dll loaded dynamically).
 */

#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static uint64_t g_rng = 0x544954414E494137ULL;

static uint64_t rng_next(void)
{
    uint64_t x = g_rng;
    x ^= x >> 12;
    x ^= x << 25;
    x ^= x >> 27;
    g_rng = x;
    return x * 0x2545F4914F6CDD1DULL;
}

static uint32_t rng_u32(uint32_t bound)
{
    return (uint32_t)(rng_next() % (uint64_t)bound);
}

static uint32_t crc32_buf(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint32_t c = 0xFFFFFFFFu;
    for (size_t i = 0; i < len; i++) {
        c ^= p[i];
        for (int b = 0; b < 8; b++)
            c = (c >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(c & 1u)));
    }
    return c ^ 0xFFFFFFFFu;
}

static COLORREF rng_rgb(void)
{
    unsigned r = rng_u32(256);
    unsigned g = rng_u32(256);
    unsigned b = rng_u32(256);
    return RGB(r, g, b);
}

static void emit(const char *key, const char *val, const char *err, const char *extra)
{
    printf("%s\t%s\t%s\t%s\n", key, val, err, extra);
}

/* Dynamic function pointers for user32 & gdi32 */
static HMODULE g_u32 = NULL, g_gdi = NULL;

typedef LRESULT (WINAPI *PFN_DefWindowProcW)(HWND, UINT, WPARAM, LPARAM);
typedef ATOM (WINAPI *PFN_RegisterClassExW)(const WNDCLASSEXW *);
typedef BOOL (WINAPI *PFN_UnregisterClassW)(LPCWSTR, HINSTANCE);
typedef HWND (WINAPI *PFN_CreateWindowExW)(DWORD, LPCWSTR, LPCWSTR, DWORD, int, int, int, int, HWND, HMENU, HINSTANCE, LPVOID);
typedef BOOL (WINAPI *PFN_DestroyWindow)(HWND);
typedef BOOL (WINAPI *PFN_IsWindow)(HWND);
typedef LONG_PTR (WINAPI *PFN_SetWindowLongPtrW)(HWND, int, LONG_PTR);
typedef LONG_PTR (WINAPI *PFN_GetWindowLongPtrW)(HWND, int);
typedef BOOL (WINAPI *PFN_SetWindowTextW)(HWND, LPCWSTR);
typedef int (WINAPI *PFN_GetWindowTextW)(HWND, LPWSTR, int);
typedef int (WINAPI *PFN_GetWindowTextLengthW)(HWND);
typedef HWND (WINAPI *PFN_SetParent)(HWND, HWND);
typedef HWND (WINAPI *PFN_GetParent)(HWND);
typedef HWND (WINAPI *PFN_GetAncestor)(HWND, UINT);
typedef BOOL (WINAPI *PFN_ShowWindow)(HWND, int);
typedef BOOL (WINAPI *PFN_IsWindowVisible)(HWND);
typedef BOOL (WINAPI *PFN_EnableWindow)(HWND, BOOL);
typedef BOOL (WINAPI *PFN_IsWindowEnabled)(HWND);
typedef BOOL (WINAPI *PFN_SetWindowPos)(HWND, HWND, int, int, int, int, UINT);
typedef BOOL (WINAPI *PFN_GetClientRect)(HWND, LPRECT);
typedef BOOL (WINAPI *PFN_SetPropW)(HWND, LPCWSTR, HANDLE);
typedef HANDLE (WINAPI *PFN_GetPropW)(HWND, LPCWSTR);
typedef HANDLE (WINAPI *PFN_RemovePropW)(HWND, LPCWSTR);
typedef HMENU (WINAPI *PFN_CreateMenu)(void);
typedef HMENU (WINAPI *PFN_CreatePopupMenu)(void);
typedef BOOL (WINAPI *PFN_DestroyMenu)(HMENU);
typedef BOOL (WINAPI *PFN_InsertMenuItemW)(HMENU, UINT, BOOL, const MENUITEMINFOW *);
typedef BOOL (WINAPI *PFN_ModifyMenuW)(HMENU, UINT, UINT, UINT_PTR, LPCWSTR);
typedef DWORD (WINAPI *PFN_CheckMenuItem)(HMENU, UINT, UINT);
typedef BOOL (WINAPI *PFN_EnableMenuItem)(HMENU, UINT, UINT);
typedef int (WINAPI *PFN_GetMenuItemCount)(HMENU);
typedef UINT (WINAPI *PFN_GetMenuState)(HMENU, UINT, UINT);
typedef BOOL (WINAPI *PFN_RemoveMenu)(HMENU, UINT, UINT);
typedef BOOL (WINAPI *PFN_DeleteMenu)(HMENU, UINT, UINT);
typedef LRESULT (WINAPI *PFN_SendMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL (WINAPI *PFN_PostMessageW)(HWND, UINT, WPARAM, LPARAM);
typedef BOOL (WINAPI *PFN_PeekMessageW)(LPMSG, HWND, UINT, UINT, UINT);
typedef int (WINAPI *PFN_FillRect)(HDC, const RECT *, HBRUSH);
typedef BOOL (WINAPI *PFN_InvertRect)(HDC, const RECT *);

typedef HDC (WINAPI *PFN_CreateCompatibleDC)(HDC);
typedef BOOL (WINAPI *PFN_DeleteDC)(HDC);
typedef int (WINAPI *PFN_SaveDC)(HDC);
typedef BOOL (WINAPI *PFN_RestoreDC)(HDC, int);
typedef int (WINAPI *PFN_SetMapMode)(HDC, int);
typedef int (WINAPI *PFN_GetMapMode)(HDC);
typedef BOOL (WINAPI *PFN_SetViewportOrgEx)(HDC, int, int, LPPOINT);
typedef BOOL (WINAPI *PFN_SetWindowOrgEx)(HDC, int, int, LPPOINT);
typedef BOOL (WINAPI *PFN_SetViewportExtEx)(HDC, int, int, LPSIZE);
typedef BOOL (WINAPI *PFN_SetWindowExtEx)(HDC, int, int, LPSIZE);
typedef BOOL (WINAPI *PFN_LPtoDP)(HDC, LPPOINT, int);
typedef BOOL (WINAPI *PFN_DPtoLP)(HDC, LPPOINT, int);
typedef COLORREF (WINAPI *PFN_SetTextColor)(HDC, COLORREF);
typedef COLORREF (WINAPI *PFN_GetTextColor)(HDC);
typedef COLORREF (WINAPI *PFN_SetBkColor)(HDC, COLORREF);
typedef COLORREF (WINAPI *PFN_GetBkColor)(HDC);
typedef int (WINAPI *PFN_SetBkMode)(HDC, int);
typedef int (WINAPI *PFN_GetBkMode)(HDC);
typedef int (WINAPI *PFN_SetROP2)(HDC, int);
typedef int (WINAPI *PFN_GetROP2)(HDC);
typedef int (WINAPI *PFN_SetPolyFillMode)(HDC, int);
typedef int (WINAPI *PFN_GetPolyFillMode)(HDC);
typedef int (WINAPI *PFN_SetStretchBltMode)(HDC, int);
typedef int (WINAPI *PFN_GetStretchBltMode)(HDC);
typedef HGDIOBJ (WINAPI *PFN_SelectObject)(HDC, HGDIOBJ);
typedef HGDIOBJ (WINAPI *PFN_GetCurrentObject)(HDC, UINT);
typedef HGDIOBJ (WINAPI *PFN_GetStockObject)(int);
typedef BOOL (WINAPI *PFN_DeleteObject)(HGDIOBJ);
typedef HPEN (WINAPI *PFN_CreatePen)(int, int, COLORREF);
typedef HBRUSH (WINAPI *PFN_CreateSolidBrush)(COLORREF);
typedef HRGN (WINAPI *PFN_CreateRectRgn)(int, int, int, int);
typedef HRGN (WINAPI *PFN_CreateEllipticRgn)(int, int, int, int);
typedef BOOL (WINAPI *PFN_SetRectRgn)(HRGN, int, int, int, int);
typedef int (WINAPI *PFN_OffsetRgn)(HRGN, int, int);
typedef int (WINAPI *PFN_CombineRgn)(HRGN, HRGN, HRGN, int);
typedef BOOL (WINAPI *PFN_PtInRegion)(HRGN, int, int);
typedef BOOL (WINAPI *PFN_RectInRegion)(HRGN, const RECT *);
typedef BOOL (WINAPI *PFN_EqualRgn)(HRGN, HRGN);
typedef int (WINAPI *PFN_GetRgnBox)(HRGN, LPRECT);
typedef int (WINAPI *PFN_SelectClipRgn)(HDC, HRGN);
typedef int (WINAPI *PFN_ExcludeClipRect)(HDC, int, int, int, int);
typedef int (WINAPI *PFN_IntersectClipRect)(HDC, int, int, int, int);
typedef int (WINAPI *PFN_GetClipBox)(HDC, LPRECT);
typedef HBITMAP (WINAPI *PFN_CreateDIBSection)(HDC, const BITMAPINFO *, UINT, VOID **, HANDLE, DWORD);
typedef COLORREF (WINAPI *PFN_SetPixel)(HDC, int, int, COLORREF);
typedef COLORREF (WINAPI *PFN_GetPixel)(HDC, int, int);
typedef BOOL (WINAPI *PFN_PatBlt)(HDC, int, int, int, int, DWORD);
typedef BOOL (WINAPI *PFN_BitBlt)(HDC, int, int, int, int, HDC, int, int, DWORD);
typedef int (WINAPI *PFN_GetDIBits)(HDC, HBITMAP, UINT, UINT, LPVOID, LPBITMAPINFO, UINT);
typedef int (WINAPI *PFN_SetDIBits)(HDC, HBITMAP, UINT, UINT, const VOID *, const BITMAPINFO *, UINT);

static PFN_DefWindowProcW pDefWindowProcW;
static PFN_RegisterClassExW pRegisterClassExW;
static PFN_UnregisterClassW pUnregisterClassW;
static PFN_CreateWindowExW pCreateWindowExW;
static PFN_DestroyWindow pDestroyWindow;
static PFN_IsWindow pIsWindow;
static PFN_SetWindowLongPtrW pSetWindowLongPtrW;
static PFN_GetWindowLongPtrW pGetWindowLongPtrW;
static PFN_SetWindowTextW pSetWindowTextW;
static PFN_GetWindowTextW pGetWindowTextW;
static PFN_GetWindowTextLengthW pGetWindowTextLengthW;
static PFN_SetParent pSetParent;
static PFN_GetParent pGetParent;
static PFN_GetAncestor pGetAncestor;
static PFN_ShowWindow pShowWindow;
static PFN_IsWindowVisible pIsWindowVisible;
static PFN_EnableWindow pEnableWindow;
static PFN_IsWindowEnabled pIsWindowEnabled;
static PFN_SetWindowPos pSetWindowPos;
static PFN_GetClientRect pGetClientRect;
static PFN_SetPropW pSetPropW;
static PFN_GetPropW pGetPropW;
static PFN_RemovePropW pRemovePropW;
static PFN_CreateMenu pCreateMenu;
static PFN_CreatePopupMenu pCreatePopupMenu;
static PFN_DestroyMenu pDestroyMenu;
static PFN_InsertMenuItemW pInsertMenuItemW;
static PFN_ModifyMenuW pModifyMenuW;
static PFN_CheckMenuItem pCheckMenuItem;
static PFN_EnableMenuItem pEnableMenuItem;
static PFN_GetMenuItemCount pGetMenuItemCount;
static PFN_GetMenuState pGetMenuState;
static PFN_RemoveMenu pRemoveMenu;
static PFN_DeleteMenu pDeleteMenu;
static PFN_SendMessageW pSendMessageW;
static PFN_PostMessageW pPostMessageW;
static PFN_PeekMessageW pPeekMessageW;
static PFN_FillRect pFillRect;
static PFN_InvertRect pInvertRect;

static PFN_CreateCompatibleDC pCreateCompatibleDC;
static PFN_DeleteDC pDeleteDC;
static PFN_SaveDC pSaveDC;
static PFN_RestoreDC pRestoreDC;
static PFN_SetMapMode pSetMapMode;
static PFN_GetMapMode pGetMapMode;
static PFN_SetViewportOrgEx pSetViewportOrgEx;
static PFN_SetWindowOrgEx pSetWindowOrgEx;
static PFN_SetViewportExtEx pSetViewportExtEx;
static PFN_SetWindowExtEx pSetWindowExtEx;
static PFN_LPtoDP pLPtoDP;
static PFN_DPtoLP pDPtoLP;
static PFN_SetTextColor pSetTextColor;
static PFN_GetTextColor pGetTextColor;
static PFN_SetBkColor pSetBkColor;
static PFN_GetBkColor pGetBkColor;
static PFN_SetBkMode pSetBkMode;
static PFN_GetBkMode pGetBkMode;
static PFN_SetROP2 pSetROP2;
static PFN_GetROP2 pGetROP2;
static PFN_SetPolyFillMode pSetPolyFillMode;
static PFN_GetPolyFillMode pGetPolyFillMode;
static PFN_SetStretchBltMode pSetStretchBltMode;
static PFN_GetStretchBltMode pGetStretchBltMode;
static PFN_SelectObject pSelectObject;
static PFN_GetCurrentObject pGetCurrentObject;
static PFN_GetStockObject pGetStockObject;
static PFN_DeleteObject pDeleteObject;
static PFN_CreatePen pCreatePen;
static PFN_CreateSolidBrush pCreateSolidBrush;
static PFN_CreateRectRgn pCreateRectRgn;
static PFN_CreateEllipticRgn pCreateEllipticRgn;
static PFN_SetRectRgn pSetRectRgn;
static PFN_OffsetRgn pOffsetRgn;
static PFN_CombineRgn pCombineRgn;
static PFN_PtInRegion pPtInRegion;
static PFN_RectInRegion pRectInRegion;
static PFN_EqualRgn pEqualRgn;
static PFN_GetRgnBox pGetRgnBox;
static PFN_SelectClipRgn pSelectClipRgn;
static PFN_ExcludeClipRect pExcludeClipRect;
static PFN_IntersectClipRect pIntersectClipRect;
static PFN_GetClipBox pGetClipBox;
static PFN_CreateDIBSection pCreateDIBSection;
static PFN_SetPixel pSetPixel;
static PFN_GetPixel pGetPixel;
static PFN_PatBlt pPatBlt;
static PFN_BitBlt pBitBlt;
static PFN_GetDIBits pGetDIBits;
static PFN_SetDIBits pSetDIBits;

#define LOAD(mod, name) p##name = (PFN_##name)GetProcAddress(mod, #name)

static int init_libs(void)
{
    g_u32 = LoadLibraryW(L"user32.dll");
    g_gdi = LoadLibraryW(L"gdi32.dll");
    if (!g_u32 || !g_gdi) return 0;

    LOAD(g_u32, DefWindowProcW);
    LOAD(g_u32, RegisterClassExW);
    LOAD(g_u32, UnregisterClassW);
    LOAD(g_u32, CreateWindowExW);
    LOAD(g_u32, DestroyWindow);
    LOAD(g_u32, IsWindow);
#ifdef _WIN64
    LOAD(g_u32, SetWindowLongPtrW);
    LOAD(g_u32, GetWindowLongPtrW);
#else
    pSetWindowLongPtrW = (PFN_SetWindowLongPtrW)GetProcAddress(g_u32, "SetWindowLongW");
    pGetWindowLongPtrW = (PFN_GetWindowLongPtrW)GetProcAddress(g_u32, "GetWindowLongW");
#endif
    LOAD(g_u32, SetWindowTextW);
    LOAD(g_u32, GetWindowTextW);
    LOAD(g_u32, GetWindowTextLengthW);
    LOAD(g_u32, SetParent);
    LOAD(g_u32, GetParent);
    LOAD(g_u32, GetAncestor);
    LOAD(g_u32, ShowWindow);
    LOAD(g_u32, IsWindowVisible);
    LOAD(g_u32, EnableWindow);
    LOAD(g_u32, IsWindowEnabled);
    LOAD(g_u32, SetWindowPos);
    LOAD(g_u32, GetClientRect);
    LOAD(g_u32, SetPropW);
    LOAD(g_u32, GetPropW);
    LOAD(g_u32, RemovePropW);
    LOAD(g_u32, CreateMenu);
    LOAD(g_u32, CreatePopupMenu);
    LOAD(g_u32, DestroyMenu);
    LOAD(g_u32, InsertMenuItemW);
    LOAD(g_u32, ModifyMenuW);
    LOAD(g_u32, CheckMenuItem);
    LOAD(g_u32, EnableMenuItem);
    LOAD(g_u32, GetMenuItemCount);
    LOAD(g_u32, GetMenuState);
    LOAD(g_u32, RemoveMenu);
    LOAD(g_u32, DeleteMenu);
    LOAD(g_u32, SendMessageW);
    LOAD(g_u32, PostMessageW);
    LOAD(g_u32, PeekMessageW);
    LOAD(g_u32, FillRect);
    LOAD(g_u32, InvertRect);

    LOAD(g_gdi, CreateCompatibleDC);
    LOAD(g_gdi, DeleteDC);
    LOAD(g_gdi, SaveDC);
    LOAD(g_gdi, RestoreDC);
    LOAD(g_gdi, SetMapMode);
    LOAD(g_gdi, GetMapMode);
    LOAD(g_gdi, SetViewportOrgEx);
    LOAD(g_gdi, SetWindowOrgEx);
    LOAD(g_gdi, SetViewportExtEx);
    LOAD(g_gdi, SetWindowExtEx);
    LOAD(g_gdi, LPtoDP);
    LOAD(g_gdi, DPtoLP);
    LOAD(g_gdi, SetTextColor);
    LOAD(g_gdi, GetTextColor);
    LOAD(g_gdi, SetBkColor);
    LOAD(g_gdi, GetBkColor);
    LOAD(g_gdi, SetBkMode);
    LOAD(g_gdi, GetBkMode);
    LOAD(g_gdi, SetROP2);
    LOAD(g_gdi, GetROP2);
    LOAD(g_gdi, SetPolyFillMode);
    LOAD(g_gdi, GetPolyFillMode);
    LOAD(g_gdi, SetStretchBltMode);
    LOAD(g_gdi, GetStretchBltMode);
    LOAD(g_gdi, SelectObject);
    LOAD(g_gdi, GetCurrentObject);
    LOAD(g_gdi, GetStockObject);
    LOAD(g_gdi, DeleteObject);
    LOAD(g_gdi, CreatePen);
    LOAD(g_gdi, CreateSolidBrush);
    LOAD(g_gdi, CreateRectRgn);
    LOAD(g_gdi, CreateEllipticRgn);
    LOAD(g_gdi, SetRectRgn);
    LOAD(g_gdi, OffsetRgn);
    LOAD(g_gdi, CombineRgn);
    LOAD(g_gdi, PtInRegion);
    LOAD(g_gdi, RectInRegion);
    LOAD(g_gdi, EqualRgn);
    LOAD(g_gdi, GetRgnBox);
    LOAD(g_gdi, SelectClipRgn);
    LOAD(g_gdi, ExcludeClipRect);
    LOAD(g_gdi, IntersectClipRect);
    LOAD(g_gdi, GetClipBox);
    LOAD(g_gdi, CreateDIBSection);
    LOAD(g_gdi, SetPixel);
    LOAD(g_gdi, GetPixel);
    LOAD(g_gdi, PatBlt);
    LOAD(g_gdi, BitBlt);
    LOAD(g_gdi, GetDIBits);
    LOAD(g_gdi, SetDIBits);
    return 1;
}

static LRESULT CALLBACK fuzz_wndproc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg >= WM_APP && msg < WM_APP + 16)
        return (LRESULT)((wp * 3 + lp) ^ (msg - WM_APP));
    return pDefWindowProcW(hwnd, msg, wp, lp);
}

/* =========================================================================
 * DOMAIN 1: User32 Windowing & Properties State Machine (200 steps)
 * ========================================================================= */
static void fuzz_wnd(void)
{
    g_rng = 0x3701111122223333ULL;
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = fuzz_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitFuzz37Wnd";
    wc.cbWndExtra = 16;
    pRegisterClassExW(&wc);

    HWND wnds[6] = {0};
    static const LPCWSTR props[4] = { L"P0", L"p0", L"PropAlpha", L"PropBeta" };

    /* Create stable root popup window at slot 0 */
    wnds[0] = pCreateWindowExW(0, L"TitFuzz37Wnd", L"Root0", WS_POPUP, 0, 0, 200, 150, NULL, NULL, wc.hInstance, NULL);

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.wnd.%03d", step);
        uint32_t op = rng_u32(9);

        if (op == 0) {
            /* Create child/popup window */
            uint32_t si = 1 + rng_u32(5);
            if (wnds[si] && pIsWindow(wnds[si])) { pDestroyWindow(wnds[si]); wnds[si] = NULL; }
            int is_child = rng_u32(2) && wnds[0] != NULL;
            DWORD st = is_child ? (WS_CHILD | (rng_u32(2) ? WS_VISIBLE : 0)) : WS_POPUP;
            int w = 40 + (int)rng_u32(120), h = 30 + (int)rng_u32(100);
            wnds[si] = pCreateWindowExW(0, L"TitFuzz37Wnd", L"Init", st, 5, 5, w, h, is_child ? wnds[0] : NULL, (HMENU)(UINT_PTR)(is_child ? (100 + si) : 0), wc.hInstance, NULL);
            RECT rc = {0, 0, 0, 0};
            if (wnds[si]) pGetClientRect(wnds[si], &rc);
            snprintf(v, sizeof(v), "cw:%d", wnds[si] != NULL);
            snprintf(ex, sizeof(ex), "s=%u,ch=%d,rc=%ldx%ld", si, is_child, (long)rc.right, (long)rc.bottom);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* Set/GetWindowTextW */
            uint32_t si = rng_u32(6);
            if (!wnds[si] || !pIsWindow(wnds[si])) { emit(k, "wt:skip", "0", "none"); continue; }
            WCHAR txt[32], out[32];
            if (rng_u32(4) == 0) txt[0] = 0;
            else swprintf(txt, 32, L"Win_%d_%u", step, si);
            BOOL ok = pSetWindowTextW(wnds[si], txt);
            int len = pGetWindowTextLengthW(wnds[si]);
            memset(out, 0, sizeof(out));
            int cap = rng_u32(3) == 0 ? 4 : 32;
            int got = pGetWindowTextW(wnds[si], out, cap);
            snprintf(v, sizeof(v), "wt:%d,%d,%d", ok != 0, len, got);
            snprintf(ex, sizeof(ex), "s=%u,cap=%d,crc=%08x", si, cap, crc32_buf(out, (size_t)got * sizeof(WCHAR)));
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* Set/GetWindowLongPtrW (USERDATA & cbWndExtra offset 0) */
            uint32_t si = rng_u32(6);
            if (!wnds[si] || !pIsWindow(wnds[si])) { emit(k, "wl:skip", "0", "none"); continue; }
            int idx = rng_u32(2) ? GWLP_USERDATA : 0;
            LONG_PTR nv = (LONG_PTR)(0x10000 + step * 13);
            LONG_PTR prev = pSetWindowLongPtrW(wnds[si], idx, nv);
            LONG_PTR cur = pGetWindowLongPtrW(wnds[si], idx);
            snprintf(v, sizeof(v), "wl:%d", cur == nv);
            snprintf(ex, sizeof(ex), "s=%u,idx=%d,prev=%ld", si, idx, (long)(prev & 0xFFFFF));
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* ShowWindow / EnableWindow */
            uint32_t si = 1 + rng_u32(5);
            if (!wnds[si] || !pIsWindow(wnds[si])) { emit(k, "se:skip", "0", "none"); continue; }
            if (rng_u32(2)) {
                int cmd = rng_u32(2) ? SW_SHOWNA : SW_HIDE;
                BOOL prev = pShowWindow(wnds[si], cmd);
                BOOL vis = pIsWindowVisible(wnds[si]);
                snprintf(v, sizeof(v), "sw:%d,%d", prev != 0, vis != 0);
                snprintf(ex, sizeof(ex), "s=%u,cmd=%d", si, cmd);
                emit(k, v, "0", ex);
            } else {
                BOOL en = rng_u32(2) ? TRUE : FALSE;
                BOOL prev = pEnableWindow(wnds[si], en);
                BOOL now = pIsWindowEnabled(wnds[si]);
                snprintf(v, sizeof(v), "ew:%d,%d", prev != 0, now != 0);
                snprintf(ex, sizeof(ex), "s=%u,en=%d", si, en != 0);
                emit(k, v, "0", ex);
            }
        } else if (op == 4) {
            /* SetWindowPos + GetClientRect */
            uint32_t si = 1 + rng_u32(5);
            if (!wnds[si] || !pIsWindow(wnds[si])) { emit(k, "wp:skip", "0", "none"); continue; }
            int nw = 20 + (int)rng_u32(150), nh = 15 + (int)rng_u32(120);
            BOOL ok = pSetWindowPos(wnds[si], NULL, 10, 10, nw, nh, SWP_NOZORDER | SWP_NOACTIVATE);
            RECT rc = {0, 0, 0, 0};
            pGetClientRect(wnds[si], &rc);
            snprintf(v, sizeof(v), "wp:%d", ok != 0);
            snprintf(ex, sizeof(ex), "s=%u,rc=%ldx%ld", si, (long)rc.right, (long)rc.bottom);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* SetPropW / GetPropW / RemovePropW */
            uint32_t si = rng_u32(6);
            if (!wnds[si] || !pIsWindow(wnds[si])) { emit(k, "pr:skip", "0", "none"); continue; }
            uint32_t pi = rng_u32(4);
            uint32_t act = rng_u32(3);
            if (act == 0) {
                HANDLE val = (HANDLE)(uintptr_t)(0x500 + step);
                BOOL ok = pSetPropW(wnds[si], props[pi], val);
                HANDLE got = pGetPropW(wnds[si], props[pi]);
                snprintf(v, sizeof(v), "ps:%d,%d", ok != 0, got == val);
                snprintf(ex, sizeof(ex), "s=%u,p=%u", si, pi);
                emit(k, v, "0", ex);
            } else if (act == 1) {
                HANDLE got = pGetPropW(wnds[si], props[pi]);
                snprintf(v, sizeof(v), "pg:%u", (unsigned)((uintptr_t)got & 0xFFFFu));
                snprintf(ex, sizeof(ex), "s=%u,p=%u", si, pi);
                emit(k, v, "0", ex);
            } else {
                HANDLE rem = pRemovePropW(wnds[si], props[pi]);
                HANDLE after = pGetPropW(wnds[si], props[pi]);
                snprintf(v, sizeof(v), "pr:%u,%d", (unsigned)((uintptr_t)rem & 0xFFFFu), after == NULL);
                snprintf(ex, sizeof(ex), "s=%u,p=%u", si, pi);
                emit(k, v, "0", ex);
            }
        } else if (op == 6) {
            /* SetParent / GetParent / GetAncestor */
            uint32_t si = 1 + rng_u32(5);
            if (!wnds[si] || !pIsWindow(wnds[si])) { emit(k, "sp:skip", "0", "none"); continue; }
            HWND target = rng_u32(2) ? wnds[0] : NULL;
            /* Only reparent WS_CHILD to wnds[0] or NULL cleanly */
            LONG_PTR st = pGetWindowLongPtrW(wnds[si], GWL_STYLE);
            if (!(st & WS_CHILD)) { emit(k, "sp:popup", "0", "skip"); continue; }
            HWND oldp = pSetParent(wnds[si], target);
            HWND curp = pGetParent(wnds[si]);
            HWND root = pGetAncestor(wnds[si], GA_ROOT);
            snprintf(v, sizeof(v), "sp:%d,%d,%d", oldp == wnds[0], curp == target, root == (target ? wnds[0] : wnds[si]));
            snprintf(ex, sizeof(ex), "s=%u,t0=%d", si, target != NULL);
            emit(k, v, "0", ex);
        } else if (op == 7) {
            /* DestroyWindow + IsWindow */
            uint32_t si = 1 + rng_u32(5);
            if (!wnds[si]) { emit(k, "dw:skip", "0", "none"); continue; }
            HWND h = wnds[si];
            BOOL ok = pDestroyWindow(h);
            BOOL still = pIsWindow(h);
            wnds[si] = NULL;
            snprintf(v, sizeof(v), "dw:%d,%d", ok != 0, still != 0);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, "0", ex);
        } else {
            /* SendMessageW custom WM_APP+k */
            uint32_t si = rng_u32(6);
            if (!wnds[si] || !pIsWindow(wnds[si])) { emit(k, "sm:skip", "0", "none"); continue; }
            UINT msg = WM_APP + (step % 16);
            LRESULT r = pSendMessageW(wnds[si], msg, (WPARAM)(step + 5), (LPARAM)(si * 7));
            snprintf(v, sizeof(v), "sm:%ld", (long)r);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, "0", ex);
        }
    }

    for (int i = 5; i >= 0; i--) if (wnds[i] && pIsWindow(wnds[i])) pDestroyWindow(wnds[i]);
    pUnregisterClassW(L"TitFuzz37Wnd", wc.hInstance);
}

/* =========================================================================
 * DOMAIN 2: Menus & Thread Message Queue State Machine (200 steps)
 * ========================================================================= */
static void fuzz_menu_msg(void)
{
    g_rng = 0x3702222244446666ULL;
    WNDCLASSEXW wc;
    memset(&wc, 0, sizeof(wc));
    wc.cbSize = sizeof(wc);
    wc.lpfnWndProc = fuzz_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TitFuzz37Msg";
    pRegisterClassExW(&wc);
    HWND hw = pCreateWindowExW(0, L"TitFuzz37Msg", L"M", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);

    HMENU menus[3];
    menus[0] = pCreateMenu();
    menus[1] = pCreatePopupMenu();
    menus[2] = pCreatePopupMenu();

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.mm.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* InsertMenuItemW */
            uint32_t mi = rng_u32(3);
            UINT id = 100 + rng_u32(8);
            UINT pos = rng_u32(10);
            WCHAR lbl[24]; swprintf(lbl, 24, L"Item%u", id);
            MENUITEMINFOW mii;
            memset(&mii, 0, sizeof(mii));
            mii.cbSize = sizeof(mii);
            mii.fMask = MIIM_ID | MIIM_STRING | MIIM_STATE;
            mii.wID = id;
            UINT fs1 = rng_u32(2) ? MFS_CHECKED : 0;
            UINT fs2 = (rng_u32(3) == 0) ? MFS_DISABLED : 0;
            mii.fState = fs1 | fs2;
            mii.dwTypeData = lbl;
            BOOL ok = pInsertMenuItemW(menus[mi], pos, TRUE, &mii);
            int cnt = pGetMenuItemCount(menus[mi]);
            snprintf(v, sizeof(v), "im:%d,%d", ok != 0, cnt);
            snprintf(ex, sizeof(ex), "m=%u,id=%u,pos=%u", mi, id, pos);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* CheckMenuItem */
            uint32_t mi = rng_u32(3);
            UINT id = 100 + rng_u32(8);
            UINT chk = rng_u32(2) ? MF_CHECKED : MF_UNCHECKED;
            DWORD prev = pCheckMenuItem(menus[mi], id, MF_BYCOMMAND | chk);
            UINT st = pGetMenuState(menus[mi], id, MF_BYCOMMAND);
            snprintf(v, sizeof(v), "cm:%#lx,%#x", (unsigned long)prev, st);
            snprintf(ex, sizeof(ex), "m=%u,id=%u,c=%d", mi, id, chk != 0);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* EnableMenuItem */
            uint32_t mi = rng_u32(3);
            UINT id = 100 + rng_u32(8);
            static const UINT efl[3] = { MF_ENABLED, MF_GRAYED, MF_DISABLED };
            UINT ef = efl[rng_u32(3)];
            BOOL prev = pEnableMenuItem(menus[mi], id, MF_BYCOMMAND | ef);
            UINT st = pGetMenuState(menus[mi], id, MF_BYCOMMAND);
            snprintf(v, sizeof(v), "em:%d,%#x", (int)prev, st);
            snprintf(ex, sizeof(ex), "m=%u,id=%u,ef=%#x", mi, id, ef);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* ModifyMenuW */
            uint32_t mi = rng_u32(3);
            UINT id = 100 + rng_u32(8);
            UINT nid = 100 + rng_u32(8);
            BOOL ok = pModifyMenuW(menus[mi], id, MF_BYCOMMAND | MF_STRING, nid, L"Mod");
            int cnt = pGetMenuItemCount(menus[mi]);
            snprintf(v, sizeof(v), "mm:%d,%d", ok != 0, cnt);
            snprintf(ex, sizeof(ex), "m=%u,id=%u,nid=%u", mi, id, nid);
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* DeleteMenu / RemoveMenu */
            uint32_t mi = rng_u32(3);
            UINT id = 100 + rng_u32(8);
            BOOL ok = rng_u32(2) ? pDeleteMenu(menus[mi], id, MF_BYCOMMAND)
                                 : pRemoveMenu(menus[mi], id, MF_BYCOMMAND);
            int cnt = pGetMenuItemCount(menus[mi]);
            snprintf(v, sizeof(v), "dm:%d,%d", ok != 0, cnt);
            snprintf(ex, sizeof(ex), "m=%u,id=%u", mi, id);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* PostMessageW WM_APP+k */
            UINT msg = WM_APP + 1 + rng_u32(6);
            BOOL ok = pPostMessageW(hw, msg, (WPARAM)step, (LPARAM)(step * 3));
            snprintf(v, sizeof(v), "pm:%d", ok != 0);
            snprintf(ex, sizeof(ex), "msg=%u", msg - WM_APP);
            emit(k, v, "0", ex);
        } else if (op == 6) {
            /* PeekMessageW (PM_NOREMOVE or PM_REMOVE, filtered to WM_APP+1..WM_APP+6) */
            UINT rem = rng_u32(2) ? PM_REMOVE : PM_NOREMOVE;
            MSG m; memset(&m, 0, sizeof(m));
            BOOL ok = pPeekMessageW(&m, hw, WM_APP + 1, WM_APP + 6, rem);
            snprintf(v, sizeof(v), "pk:%d", ok != 0);
            snprintf(ex, sizeof(ex), "rem=%u,msg=%u,wp=%lu,lp=%ld",
                     rem, ok ? (m.message - WM_APP) : 0u,
                     ok ? (unsigned long)m.wParam : 0ul,
                     ok ? (long)m.lParam : 0l);
            emit(k, v, "0", ex);
        } else {
            /* GetMenuState by position */
            uint32_t mi = rng_u32(3);
            UINT pos = rng_u32(6);
            UINT st = pGetMenuState(menus[mi], pos, MF_BYPOSITION);
            int cnt = pGetMenuItemCount(menus[mi]);
            snprintf(v, sizeof(v), "gs:%#x", st);
            snprintf(ex, sizeof(ex), "m=%u,pos=%u,cnt=%d", mi, pos, cnt);
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 3; i++) pDestroyMenu(menus[i]);
    if (hw) pDestroyWindow(hw);
    pUnregisterClassW(L"TitFuzz37Msg", wc.hInstance);
}

/* =========================================================================
 * DOMAIN 3: GDI32 DC State Stack & Transforms (200 steps)
 * ========================================================================= */
static void fuzz_gdi_dc(void)
{
    g_rng = 0x3703333366669999ULL;
    HDC dc = pCreateCompatibleDC(NULL);
    HPEN pens[3] = {
        pCreatePen(PS_SOLID, 1, RGB(255, 0, 0)),
        pCreatePen(PS_DASH, 1, RGB(0, 255, 0)),
        pCreatePen(PS_SOLID, 3, RGB(0, 0, 255))
    };
    HBRUSH brushes[3] = {
        pCreateSolidBrush(RGB(10, 20, 30)),
        pCreateSolidBrush(RGB(40, 50, 60)),
        pCreateSolidBrush(RGB(70, 80, 90))
    };
    int saved_depth = 0;

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.dc.%03d", step);
        uint32_t op = rng_u32(9);

        if (op == 0) {
            /* SaveDC */
            if (saved_depth >= 8) { emit(k, "sv:cap", "0", "max"); continue; }
            int id = pSaveDC(dc);
            if (id > 0) saved_depth = id;
            snprintf(v, sizeof(v), "sv:%d", id);
            emit(k, v, "0", "ok");
        } else if (op == 1) {
            /* RestoreDC (positive, negative, or out-of-range) */
            int idx;
            uint32_t mode = rng_u32(4);
            if (mode == 0) idx = -1;
            else if (mode == 1) idx = (saved_depth > 0) ? (1 + (int)rng_u32((uint32_t)saved_depth)) : 1;
            else if (mode == 2) idx = 0;
            else idx = 99;
            BOOL ok = pRestoreDC(dc, idx);
            if (ok) {
                if (idx < 0) saved_depth = saved_depth + idx;
                else saved_depth = idx - 1;
                if (saved_depth < 0) saved_depth = 0;
            }
            snprintf(v, sizeof(v), "rs:%d", ok != 0);
            snprintf(ex, sizeof(ex), "idx=%d,mm=%d,bk=%d,tc=%#lx",
                     idx, pGetMapMode(dc), pGetBkMode(dc), (unsigned long)pGetTextColor(dc));
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* SetMapMode + LPtoDP / DPtoLP */
            static const int mms[3] = { MM_TEXT, MM_ISOTROPIC, MM_ANISOTROPIC };
            int mm = mms[rng_u32(3)];
            int prev = pSetMapMode(dc, mm);
            if (mm == MM_ANISOTROPIC || mm == MM_ISOTROPIC) {
                pSetWindowExtEx(dc, 100, 100, NULL);
                pSetViewportExtEx(dc, 200, 200, NULL);
            }
            POINT pt = { 10, 20 };
            BOOL ok1 = pLPtoDP(dc, &pt, 1);
            POINT rt = pt;
            BOOL ok2 = pDPtoLP(dc, &rt, 1);
            snprintf(v, sizeof(v), "mm:%d,%d,%d", prev, ok1 != 0, ok2 != 0);
            snprintf(ex, sizeof(ex), "now=%d,dp=%ld,%ld,rt=%ld,%ld",
                     pGetMapMode(dc), (long)pt.x, (long)pt.y, (long)rt.x, (long)rt.y);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* SetViewportOrgEx / SetWindowOrgEx */
            int x = (int)rng_u32(41) - 20, y = (int)rng_u32(41) - 20;
            POINT oldp = {0, 0};
            BOOL ok = rng_u32(2) ? pSetViewportOrgEx(dc, x, y, &oldp)
                                 : pSetWindowOrgEx(dc, x, y, &oldp);
            POINT pt = { 5, 7 };
            pLPtoDP(dc, &pt, 1);
            snprintf(v, sizeof(v), "org:%d", ok != 0);
            snprintf(ex, sizeof(ex), "old=%ld,%ld,dp=%ld,%ld", (long)oldp.x, (long)oldp.y, (long)pt.x, (long)pt.y);
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* SetTextColor / SetBkColor */
            COLORREF c = rng_rgb();
            COLORREF prev = rng_u32(2) ? pSetTextColor(dc, c) : pSetBkColor(dc, c);
            snprintf(v, sizeof(v), "col:%#lx", (unsigned long)prev);
            snprintf(ex, sizeof(ex), "tc=%#lx,bc=%#lx", (unsigned long)pGetTextColor(dc), (unsigned long)pGetBkColor(dc));
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* SetBkMode / SetROP2 / SetPolyFillMode / SetStretchBltMode */
            uint32_t which = rng_u32(4);
            int prev = 0, cur = 0;
            if (which == 0) { prev = pSetBkMode(dc, rng_u32(2) ? TRANSPARENT : OPAQUE); cur = pGetBkMode(dc); }
            else if (which == 1) { prev = pSetROP2(dc, 1 + (int)rng_u32(16)); cur = pGetROP2(dc); }
            else if (which == 2) { prev = pSetPolyFillMode(dc, rng_u32(2) ? ALTERNATE : WINDING); cur = pGetPolyFillMode(dc); }
            else { prev = pSetStretchBltMode(dc, 1 + (int)rng_u32(4)); cur = pGetStretchBltMode(dc); }
            snprintf(v, sizeof(v), "md:%d,%d", prev, cur);
            snprintf(ex, sizeof(ex), "w=%u", which);
            emit(k, v, "0", ex);
        } else if (op == 6) {
            /* SelectObject Pen */
            uint32_t pi = rng_u32(3);
            HGDIOBJ old = pSelectObject(dc, pens[pi]);
            HGDIOBJ cur = pGetCurrentObject(dc, OBJ_PEN);
            snprintf(v, sizeof(v), "sp:%d,%d", old != NULL, cur == pens[pi]);
            snprintf(ex, sizeof(ex), "p=%u", pi);
            emit(k, v, "0", ex);
        } else if (op == 7) {
            /* SelectObject Brush */
            uint32_t bi = rng_u32(3);
            HGDIOBJ old = pSelectObject(dc, brushes[bi]);
            HGDIOBJ cur = pGetCurrentObject(dc, OBJ_BRUSH);
            snprintf(v, sizeof(v), "sb:%d,%d", old != NULL, cur == brushes[bi]);
            snprintf(ex, sizeof(ex), "b=%u", bi);
            emit(k, v, "0", ex);
        } else {
            /* Query full DC state snapshot */
            POINT pt = { 12, 34 };
            pLPtoDP(dc, &pt, 1);
            snprintf(v, sizeof(v), "snap:%d,%d,%d,%d", pGetMapMode(dc), pGetBkMode(dc), pGetROP2(dc), pGetPolyFillMode(dc));
            snprintf(ex, sizeof(ex), "sbm=%d,dp=%ld,%ld", pGetStretchBltMode(dc), (long)pt.x, (long)pt.y);
            emit(k, v, "0", ex);
        }
    }

    pSelectObject(dc, pGetStockObject(BLACK_PEN));
    pSelectObject(dc, pGetStockObject(WHITE_BRUSH));
    for (int i = 0; i < 3; i++) { pDeleteObject(pens[i]); pDeleteObject(brushes[i]); }
    pDeleteDC(dc);
}

/* =========================================================================
 * DOMAIN 4: GDI32 Regions & Clipping State Machine (200 steps)
 * ========================================================================= */
static void fuzz_gdi_rgn(void)
{
    g_rng = 0x370444448888CCCCULL;
    HDC dc = pCreateCompatibleDC(NULL);
    BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 64;
    bi.bmiHeader.biHeight = -64;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = pCreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    HGDIOBJ oldb = pSelectObject(dc, bmp);

    HRGN rgns[5] = {0};
    for (int i = 0; i < 5; i++) rgns[i] = pCreateRectRgn(0, 0, 10 + i * 5, 10 + i * 5);

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.rgn.%03d", step);
        uint32_t op = rng_u32(8);

        if (op == 0) {
            /* SetRectRgn */
            uint32_t si = rng_u32(5);
            int l = (int)rng_u32(30), t = (int)rng_u32(30);
            int r = l + (int)rng_u32(35), b = t + (int)rng_u32(35);
            BOOL ok = pSetRectRgn(rgns[si], l, t, r, b);
            RECT box = {0, 0, 0, 0};
            int ty = pGetRgnBox(rgns[si], &box);
            snprintf(v, sizeof(v), "sr:%d,%d", ok != 0, ty);
            snprintf(ex, sizeof(ex), "s=%u,b=%ld,%ld,%ld,%ld", si, (long)box.left, (long)box.top, (long)box.right, (long)box.bottom);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* OffsetRgn */
            uint32_t si = rng_u32(5);
            int dx = (int)rng_u32(15) - 7, dy = (int)rng_u32(15) - 7;
            int ty = pOffsetRgn(rgns[si], dx, dy);
            RECT box = {0, 0, 0, 0};
            pGetRgnBox(rgns[si], &box);
            snprintf(v, sizeof(v), "or:%d", ty);
            snprintf(ex, sizeof(ex), "s=%u,b=%ld,%ld,%ld,%ld", si, (long)box.left, (long)box.top, (long)box.right, (long)box.bottom);
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* CombineRgn */
            uint32_t dst = rng_u32(5), s1 = rng_u32(5), s2 = rng_u32(5);
            static const int modes[5] = { RGN_AND, RGN_OR, RGN_XOR, RGN_DIFF, RGN_COPY };
            int m = modes[rng_u32(5)];
            int ty = pCombineRgn(rgns[dst], rgns[s1], rgns[s2], m);
            RECT box = {0, 0, 0, 0};
            pGetRgnBox(rgns[dst], &box);
            snprintf(v, sizeof(v), "cr:%d", ty);
            snprintf(ex, sizeof(ex), "d=%u,m=%d,b=%ld,%ld,%ld,%ld", dst, m, (long)box.left, (long)box.top, (long)box.right, (long)box.bottom);
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* PtInRegion + RectInRegion + EqualRgn */
            uint32_t s1 = rng_u32(5), s2 = rng_u32(5);
            int px = (int)rng_u32(50), py = (int)rng_u32(50);
            RECT rc = { px, py, px + 8, py + 8 };
            BOOL pin = pPtInRegion(rgns[s1], px, py);
            BOOL rin = pRectInRegion(rgns[s1], &rc);
            BOOL eq = pEqualRgn(rgns[s1], rgns[s2]);
            snprintf(v, sizeof(v), "q:%d,%d,%d", pin != 0, rin != 0, eq != 0);
            snprintf(ex, sizeof(ex), "s1=%u,s2=%u,pt=%d,%d", s1, s2, px, py);
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* SelectClipRgn (valid or NULL reset) */
            uint32_t si = rng_u32(6);
            int ty = pSelectClipRgn(dc, si < 5 ? rgns[si] : NULL);
            RECT cb = {0, 0, 0, 0};
            int cty = pGetClipBox(dc, &cb);
            snprintf(v, sizeof(v), "sc:%d,%d", ty, cty);
            snprintf(ex, sizeof(ex), "s=%u,cb=%ld,%ld,%ld,%ld", si, (long)cb.left, (long)cb.top, (long)cb.right, (long)cb.bottom);
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* ExcludeClipRect */
            int l = (int)rng_u32(40), t = (int)rng_u32(40);
            int ty = pExcludeClipRect(dc, l, t, l + 16, t + 16);
            RECT cb = {0, 0, 0, 0};
            pGetClipBox(dc, &cb);
            snprintf(v, sizeof(v), "ec:%d", ty);
            snprintf(ex, sizeof(ex), "cb=%ld,%ld,%ld,%ld", (long)cb.left, (long)cb.top, (long)cb.right, (long)cb.bottom);
            emit(k, v, "0", ex);
        } else if (op == 6) {
            /* IntersectClipRect */
            int l = (int)rng_u32(30), t = (int)rng_u32(30);
            int ty = pIntersectClipRect(dc, l, t, l + 32, t + 32);
            RECT cb = {0, 0, 0, 0};
            pGetClipBox(dc, &cb);
            snprintf(v, sizeof(v), "ic:%d", ty);
            snprintf(ex, sizeof(ex), "cb=%ld,%ld,%ld,%ld", (long)cb.left, (long)cb.top, (long)cb.right, (long)cb.bottom);
            emit(k, v, "0", ex);
        } else {
            /* Replace slot with CreateEllipticRgn */
            uint32_t si = rng_u32(5);
            pDeleteObject(rgns[si]);
            int l = (int)rng_u32(20), t = (int)rng_u32(20);
            rgns[si] = pCreateEllipticRgn(l, t, l + 24, t + 20);
            BOOL pin = pPtInRegion(rgns[si], l + 12, t + 10);
            BOOL pout = pPtInRegion(rgns[si], l, t);
            snprintf(v, sizeof(v), "el:%d,%d", pin != 0, pout != 0);
            snprintf(ex, sizeof(ex), "s=%u", si);
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 5; i++) pDeleteObject(rgns[i]);
    pSelectObject(dc, oldb);
    pDeleteObject(bmp);
    pDeleteDC(dc);
}

/* =========================================================================
 * DOMAIN 5: GDI32 DIB/Bitmap Pixel & Blt State Machine (200 steps)
 * ========================================================================= */
static void fuzz_gdi_bmp(void)
{
    g_rng = 0x37055555AAAAFFFFULL;
    HDC dc[2] = { pCreateCompatibleDC(NULL), pCreateCompatibleDC(NULL) };
    HBITMAP bm[2];
    HGDIOBJ ob[2];
    uint32_t *pix[2] = { NULL, NULL };

    for (int i = 0; i < 2; i++) {
        BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
        bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
        bi.bmiHeader.biWidth = 32;
        bi.bmiHeader.biHeight = (i == 0) ? -32 : 32; /* 0=top-down, 1=bottom-up */
        bi.bmiHeader.biPlanes = 1;
        bi.bmiHeader.biBitCount = 32;
        bi.bmiHeader.biCompression = BI_RGB;
        bm[i] = pCreateDIBSection(dc[i], &bi, DIB_RGB_COLORS, (void **)&pix[i], NULL, 0);
        ob[i] = pSelectObject(dc[i], bm[i]);
        memset(pix[i], 0, 32 * 32 * 4);
    }

    for (int step = 0; step < 200; step++) {
        char k[64], v[64], e[32], ex[128];
        snprintf(k, sizeof(k), "fuzz.bmp.%03d", step);
        uint32_t op = rng_u32(7);

        if (op == 0) {
            /* SetPixel + GetPixel */
            uint32_t di = rng_u32(2);
            int x = (int)rng_u32(34) - 1, y = (int)rng_u32(34) - 1;
            COLORREF c = rng_rgb();
            COLORREF sr = pSetPixel(dc[di], x, y, c);
            COLORREF gr = pGetPixel(dc[di], x, y);
            snprintf(v, sizeof(v), "px:%#lx,%#lx", (unsigned long)sr, (unsigned long)gr);
            snprintf(ex, sizeof(ex), "d=%u,xy=%d,%d", di, x, y);
            emit(k, v, "0", ex);
        } else if (op == 1) {
            /* FillRect with solid brush */
            uint32_t di = rng_u32(2);
            int l = (int)rng_u32(24), t = (int)rng_u32(24);
            int rw = 1 + (int)rng_u32(12);
            int rh = 1 + (int)rng_u32(12);
            RECT rc = { l, t, l + rw, t + rh };
            HBRUSH br = pCreateSolidBrush(rng_rgb());
            int r = pFillRect(dc[di], &rc, br);
            pDeleteObject(br);
            /* Mask alpha byte out when hashing RGB because GDI 32bpp DIB alpha is undefined on some ops */
            uint32_t rgb[32 * 32];
            for (int i = 0; i < 32 * 32; i++) rgb[i] = pix[di][i] & 0x00FFFFFFu;
            snprintf(v, sizeof(v), "fr:%d", r != 0);
            snprintf(ex, sizeof(ex), "d=%u,crc=%08x", di, crc32_buf(rgb, sizeof(rgb)));
            emit(k, v, "0", ex);
        } else if (op == 2) {
            /* InvertRect */
            uint32_t di = rng_u32(2);
            int l = (int)rng_u32(24), t = (int)rng_u32(24);
            RECT rc = { l, t, l + 8, t + 8 };
            BOOL ok = pInvertRect(dc[di], &rc);
            uint32_t rgb[32 * 32];
            for (int i = 0; i < 32 * 32; i++) rgb[i] = pix[di][i] & 0x00FFFFFFu;
            snprintf(v, sizeof(v), "ir:%d", ok != 0);
            snprintf(ex, sizeof(ex), "d=%u,crc=%08x", di, crc32_buf(rgb, sizeof(rgb)));
            emit(k, v, "0", ex);
        } else if (op == 3) {
            /* PatBlt */
            uint32_t di = rng_u32(2);
            static const DWORD rops[4] = { PATCOPY, PATINVERT, BLACKNESS, WHITENESS };
            DWORD rop = rops[rng_u32(4)];
            HBRUSH br = pCreateSolidBrush(rng_rgb());
            HGDIOBJ old = pSelectObject(dc[di], br);
            int x = (int)rng_u32(20), y = (int)rng_u32(20);
            BOOL ok = pPatBlt(dc[di], x, y, 10, 10, rop);
            pSelectObject(dc[di], old);
            pDeleteObject(br);
            uint32_t rgb[32 * 32];
            for (int i = 0; i < 32 * 32; i++) rgb[i] = pix[di][i] & 0x00FFFFFFu;
            snprintf(v, sizeof(v), "pb:%d", ok != 0);
            snprintf(ex, sizeof(ex), "d=%u,crc=%08x", di, crc32_buf(rgb, sizeof(rgb)));
            emit(k, v, "0", ex);
        } else if (op == 4) {
            /* BitBlt between top-down (0) and bottom-up (1) DIBs */
            uint32_t dst = rng_u32(2), src = rng_u32(2);
            static const DWORD rops[3] = { SRCCOPY, NOTSRCCOPY, SRCINVERT };
            DWORD rop = rops[rng_u32(3)];
            int dx = (int)rng_u32(16), dy = (int)rng_u32(16);
            int sx = (int)rng_u32(16), sy = (int)rng_u32(16);
            BOOL ok = pBitBlt(dc[dst], dx, dy, 12, 12, dc[src], sx, sy, rop);
            uint32_t rgb[32 * 32];
            for (int i = 0; i < 32 * 32; i++) rgb[i] = pix[dst][i] & 0x00FFFFFFu;
            snprintf(v, sizeof(v), "bb:%d", ok != 0);
            snprintf(ex, sizeof(ex), "d=%u,s=%u,crc=%08x", dst, src, crc32_buf(rgb, sizeof(rgb)));
            emit(k, v, "0", ex);
        } else if (op == 5) {
            /* GetDIBits (top-down query of either DIB) */
            uint32_t di = rng_u32(2);
            BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
            bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bi.bmiHeader.biWidth = 32;
            bi.bmiHeader.biHeight = -32;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            uint32_t out[32 * 32]; memset(out, 0, sizeof(out));
            int lines = pGetDIBits(dc[di], bm[di], 0, 32, out, &bi, DIB_RGB_COLORS);
            for (int i = 0; i < 32 * 32; i++) out[i] &= 0x00FFFFFFu;
            snprintf(v, sizeof(v), "gd:%d", lines);
            snprintf(ex, sizeof(ex), "d=%u,crc=%08x", di, crc32_buf(out, sizeof(out)));
            emit(k, v, "0", ex);
        } else {
            /* SetDIBits (write deterministic gradient into 8 scanlines) */
            uint32_t di = rng_u32(2);
            BITMAPINFO bi; memset(&bi, 0, sizeof(bi));
            bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
            bi.bmiHeader.biWidth = 32;
            bi.bmiHeader.biHeight = -8;
            bi.bmiHeader.biPlanes = 1;
            bi.bmiHeader.biBitCount = 32;
            bi.bmiHeader.biCompression = BI_RGB;
            uint32_t srcbuf[32 * 8];
            for (int i = 0; i < 32 * 8; i++) srcbuf[i] = (uint32_t)((step * 37 + i * 13) & 0x00FFFFFFu);
            UINT start = rng_u32(24);
            int lines = pSetDIBits(dc[di], bm[di], start, 8, srcbuf, &bi, DIB_RGB_COLORS);
            uint32_t rgb[32 * 32];
            for (int i = 0; i < 32 * 32; i++) rgb[i] = pix[di][i] & 0x00FFFFFFu;
            snprintf(v, sizeof(v), "sd:%d", lines);
            snprintf(ex, sizeof(ex), "d=%u,st=%u,crc=%08x", di, start, crc32_buf(rgb, sizeof(rgb)));
            emit(k, v, "0", ex);
        }
    }

    for (int i = 0; i < 2; i++) {
        pSelectObject(dc[i], ob[i]);
        pDeleteObject(bm[i]);
        pDeleteDC(dc[i]);
    }
}

int main(void)
{
    if (!init_libs()) {
        emit("init", "FAIL", "0", "load_failed");
        return 1;
    }
    fuzz_wnd();
    fuzz_menu_msg();
    fuzz_gdi_dc();
    fuzz_gdi_rgn();
    fuzz_gdi_bmp();
    return 0;
}
