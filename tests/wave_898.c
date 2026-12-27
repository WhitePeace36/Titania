/*
 * Wave 898 regression test:
 *  - Part A: BDO WM_CREATE fullscreen sequence (SetWindowLongPtr(GWL_STYLE, WS_POPUP) +
 *            ShowWindow(SW_SHOW) inside WM_CREATE at full monitor rect) + combo popup toggle
 *  - Part B: Cross-process HWND sibling coverage across user32/dwmapi/uxtheme/oleacc
 *            (valid foreign HWND succeeds without ERROR_INVALID_WINDOW_HANDLE; 0xdeadbeef fails)
 *  - Part C: SDL3 BI_ALPHABITFIELDS (compression == 6) in CreateDIBSection
 */
#define COBJMACROS
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu)\n", GetLastError()); \
        fails++; \
    } \
} while (0)

static HWND parse_hwnd(const char *s) { return (HWND)(ULONG_PTR)strtoull(s, NULL, 16); }

/* ---- Part A: BDO WM_CREATE fullscreen sequence ---- */
static BOOL g_in_create_shown;
static LRESULT CALLBACK bdo_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CREATE) {
        SetWindowLongPtrW(h, GWL_STYLE, (LONG_PTR)WS_POPUP);
        ShowWindow(h, SW_SHOW);
        g_in_create_shown = IsWindowVisible(h);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}

static void test_bdo_wm_create_fullscreen(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = bdo_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W898BdoClass";
    RegisterClassW(&wc);

    int mw = GetSystemMetrics(SM_CXSCREEN);
    int mh = GetSystemMetrics(SM_CYSCREEN);
    if (mw <= 0) mw = 1280;
    if (mh <= 0) mh = 720;

    g_in_create_shown = FALSE;
    /* Hidden initially (no WS_VISIBLE); WM_CREATE strips style to WS_POPUP and calls ShowWindow(SW_SHOW) */
    HWND h = CreateWindowExW(0, L"W898BdoClass", L"BDO", WS_OVERLAPPEDWINDOW,
                             0, 0, mw, mh, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "BDO CreateWindowExW failed");
    if (h) {
        CHECK(g_in_create_shown, "ShowWindow(SW_SHOW) inside WM_CREATE did not set visible");
        CHECK(IsWindowVisible(h), "BDO window not visible after CreateWindowExW");
        LONG style = GetWindowLongW(h, GWL_STYLE);
        CHECK((style & WS_POPUP) && (style & WS_VISIBLE) && !(style & WS_CAPTION),
              "BDO style=%#lx", (unsigned long)style);
        RECT wr = {}, cr = {};
        CHECK(GetWindowRect(h, &wr) && GetClientRect(h, &cr), "BDO rect query failed");
        CHECK(wr.right - wr.left == mw && wr.bottom - wr.top == mh,
              "BDO wr=%ldx%ld expect=%dx%d", wr.right - wr.left, wr.bottom - wr.top, mw, mh);
        CHECK(cr.right == mw && cr.bottom == mh,
              "BDO cr=%ldx%ld expect=%dx%d", cr.right, cr.bottom, mw, mh);

        /* Combo box popup toggle exercises tt_window_set_popup safely */
        HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                                  10, 10, 120, 120, h, (HMENU)101, wc.hInstance, NULL);
        CHECK(cb != NULL, "ComboBox create failed");
        if (cb) {
            SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"Item1");
            SendMessageW(cb, CB_SHOWDROPDOWN, TRUE, 0);
            SendMessageW(cb, CB_SHOWDROPDOWN, FALSE, 0);
            DestroyWindow(cb);
        }
        DestroyWindow(h);
    }
}

/* ---- Part C: Win11 BI_ALPHABITFIELDS rejection & BITMAPV4HEADER BI_BITFIELDS in CreateDIBSection ---- */
static void test_sdl3_alphabitfields(void)
{
    struct { BITMAPINFOHEADER h; DWORD masks[4]; } bmi;
    memset(&bmi, 0, sizeof bmi);
    bmi.h.biSize = sizeof(BITMAPINFOHEADER);
    bmi.h.biWidth = 16;
    bmi.h.biHeight = -16;
    bmi.h.biPlanes = 1;
    bmi.h.biBitCount = 32;
    bmi.h.biCompression = 6; /* BI_ALPHABITFIELDS */
    bmi.masks[0] = 0x00FF0000;
    bmi.masks[1] = 0x0000FF00;
    bmi.masks[2] = 0x000000FF;
    bmi.masks[3] = 0xFF000000;
    void *bits = NULL;
    /* Win11 10.0.26100 rejects WinCE-only BI_ALPHABITFIELDS in CreateDIBSection without changing LastError */
    SetLastError(0);
    CHECK(CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0) == NULL && GetLastError() == 0,
          "BI_ALPHABITFIELDS RGB CreateDIBSection must return NULL with GLE=0");
    SetLastError(0);
    CHECK(CreateDIBSection(NULL, (const BITMAPINFO *)&bmi, DIB_PAL_COLORS, &bits, NULL, 0) == NULL && GetLastError() == 0,
          "BI_ALPHABITFIELDS PAL CreateDIBSection must return NULL with GLE=0");

    /* Desktop Windows uses BITMAPV4HEADER/V5HEADER + BI_BITFIELDS for explicit alpha mask */
    BITMAPV4HEADER v4;
    memset(&v4, 0, sizeof v4);
    v4.bV4Size = sizeof(BITMAPV4HEADER);
    v4.bV4Width = 16;
    v4.bV4Height = -16;
    v4.bV4Planes = 1;
    v4.bV4BitCount = 32;
    v4.bV4V4Compression = BI_BITFIELDS;
    v4.bV4RedMask = 0x00FF0000;
    v4.bV4GreenMask = 0x0000FF00;
    v4.bV4BlueMask = 0x000000FF;
    v4.bV4AlphaMask = 0xFF000000;
    HBITMAP hb = CreateDIBSection(NULL, (const BITMAPINFO *)&v4, DIB_RGB_COLORS, &bits, NULL, 0);
    CHECK(hb != NULL && bits != NULL, "BITMAPV4HEADER BI_BITFIELDS BGRA CreateDIBSection failed");
    if (hb) DeleteObject(hb);

    /* DIB_PAL_COLORS / zero alpha / overlapping masks with BI_ALPHABITFIELDS must fail cleanly with GLE=0 */
    HDC hdc = GetDC(NULL);
    SetLastError(0);
    CHECK(CreateDIBSection(hdc, (const BITMAPINFO *)&bmi, DIB_PAL_COLORS, &bits, NULL, 0) == NULL && GetLastError() == 0,
          "BI_ALPHABITFIELDS + DIB_PAL_COLORS must fail with GLE=0");
    bmi.masks[3] = 0;
    SetLastError(0);
    CHECK(CreateDIBSection(hdc, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0) == NULL && GetLastError() == 0,
          "BI_ALPHABITFIELDS zero alpha mask must fail with GLE=0");
    bmi.masks[0] = bmi.masks[1] = bmi.masks[2] = bmi.masks[3] = 0xaaaaaaaa;
    SetLastError(0);
    CHECK(CreateDIBSection(hdc, (const BITMAPINFO *)&bmi, DIB_RGB_COLORS, &bits, NULL, 0) == NULL && GetLastError() == 0,
          "BI_ALPHABITFIELDS overlapping masks must fail with GLE=0");
    ReleaseDC(NULL, hdc);

    /* Guard-page short-header BI_ALPHABITFIELDS (40-byte BIH at page end before PAGE_NOACCESS): must fail cleanly */
    SYSTEM_INFO si;
    GetSystemInfo(&si);
    DWORD pg = si.dwPageSize ? si.dwPageSize : 4096;
    BYTE *mem = (BYTE *)VirtualAlloc(NULL, (SIZE_T)pg * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc guard-page buffer failed");
    if (mem) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(mem + pg, pg, PAGE_NOACCESS, &oldp), "VirtualProtect PAGE_NOACCESS failed");
        BITMAPINFOHEADER *short_hdr = (BITMAPINFOHEADER *)(mem + pg - sizeof(BITMAPINFOHEADER));
        memset(short_hdr, 0, sizeof *short_hdr);
        short_hdr->biSize = sizeof(BITMAPINFOHEADER);
        short_hdr->biWidth = 16;
        short_hdr->biHeight = -16;
        short_hdr->biPlanes = 1;
        short_hdr->biBitCount = 32;
        short_hdr->biCompression = 6; /* BI_ALPHABITFIELDS */
        bits = NULL;
        SetLastError(0);
        CHECK(CreateDIBSection(NULL, (const BITMAPINFO *)short_hdr, DIB_RGB_COLORS, &bits, NULL, 0) == NULL &&
              GetLastError() == 0,
              "short-header BI_ALPHABITFIELDS before guard page must return NULL cleanly");
        VirtualFree(mem, 0, MEM_RELEASE);
    }
}

/* ---- Part B: Cross-process HWND siblings ---- */
static BOOL CALLBACK enum_prop_cb(HWND h, LPWSTR s, HANDLE d, ULONG_PTR lp)
{
    (void)h; (void)s; (void)d; (void)lp;
    return TRUE;
}

typedef HRESULT (WINAPI *dwm_gwa_t)(HWND, DWORD, void *, DWORD);
typedef HANDLE  (WINAPI *gwt_t)(HWND);
typedef HRESULT (WINAPI *aofw_t)(HWND, DWORD, const GUID *, void **);
typedef HRESULT (WINAPI *csao_t)(HWND, LONG, const GUID *, void **);
typedef HRESULT (WINAPI *aofe_t)(HWND, DWORD, DWORD, void **, void *);
typedef HRESULT (WINAPI *agrus_t)(HWND, DWORD, DWORD *);
typedef int     (WINAPI *igwt_t)(HWND, LPWSTR, int);
typedef HICON   (WINAPI *igwi_t)(HWND, UINT);
typedef DWORD   (WINAPI *cmb_t)(HWND, DWORD, DWORD, DWORD, RECT *);
typedef BOOL    (WINAPI *iwrfp_t)(HWND);
typedef BOOL    (WINAPI *iiw_t)(HWND, BOOL *);
typedef BOOL    (WINAPI *gwb_t)(HWND, DWORD *);
typedef BOOL    (WINAPI *gwca_t)(HWND, void *);
typedef BOOL    (WINAPI *gwci_t)(HWND, void *);
typedef BOOL    (WINAPI *gwmr_t)(HWND, RECT *);
typedef BOOL    (WINAPI *iidwb_t)(HWND);
typedef BOOL    (WINAPI *issw_t)(HWND);
typedef BOOL    (WINAPI *iwid_t)(HWND);
typedef int     (WINAPI *gwdhb_t)(HWND);
typedef BOOL    (WINAPI *l2p_t)(HWND, POINT *);
typedef BOOL    (WINAPI *itw_t)(HWND, ULONG *);
typedef BOOL    (WINAPI *gwfs_t)(HWND, UINT32, DWORD, UINT32 *, void *);
typedef BOOL    (WINAPI *ggc_t)(HWND, DWORD, DWORD, UINT *, void *, UINT);
typedef HWND    (WINAPI *gwfhw_t)(HWND);
typedef BOOL    (WINAPI *iwa_t)(HWND);
typedef BOOL    (WINAPI *gatiw_t)(HWND, int, void *, LPWSTR, UINT);
typedef BOOL    (WINAPI *gatia_t)(HWND, int, void *, LPSTR, UINT);

struct WCA_DATA_ { DWORD Attrib; void *pvData; SIZE_T cbData; };
struct GESTCFG_  { DWORD dwID, dwWant, dwBlock; };
struct ALTTAB_   { DWORD cbSize; int a[7]; POINT pt; };

static const GUID kIID_IUnknown = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
static const GUID kIID_IAccessible = { 0x618736E0, 0x3C3D, 0x11CF, { 0x81,0x0C,0x00,0xAA,0x00,0x38,0x9B,0x71 } };

typedef struct IUnkVtbl_ {
    HRESULT (WINAPI *QueryInterface)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} IUnkVtbl_;
typedef struct IUnk_ { IUnkVtbl_ *lpVtbl; } IUnk_;

static int run_child(int argc, char **argv)
{
    if (argc < 8) return 90;
    HWND fh = parse_hwnd(argv[2]);
    HWND fchild = parse_hwnd(argv[3]);
    RECT want_wr = { atol(argv[4]), atol(argv[5]), atol(argv[6]), atol(argv[7]) };
    HWND bad = (HWND)(ULONG_PTR)0xdeadbeef;

    CHECK(IsWindow(fh) && IsWindow(fchild), "foreign HWNDs not recognized as valid windows");

    HMODULE u32 = GetModuleHandleA("user32.dll");
    HMODULE dwm = LoadLibraryA("dwmapi.dll");
    HMODULE uxt = LoadLibraryA("uxtheme.dll");
    HMODULE acc = LoadLibraryA("oleacc.dll");

    /* 1. DwmGetWindowAttribute */
    dwm_gwa_t pDwmGwa = dwm ? (dwm_gwa_t)GetProcAddress(dwm, "DwmGetWindowAttribute") : NULL;
    CHECK(pDwmGwa != NULL, "DwmGetWindowAttribute missing");
    if (pDwmGwa) {
        RECT efb = {};
        HRESULT hr = pDwmGwa(fh, 9 /* DWMWA_EXTENDED_FRAME_BOUNDS */, &efb, sizeof efb);
        CHECK(hr == S_OK && EqualRect(&efb, &want_wr), "DwmGetWindowAttribute(9) foreign hr=%#lx", (unsigned long)hr);
        hr = pDwmGwa(fchild, 9, &efb, sizeof efb);
        CHECK(hr == (HRESULT)0x80070006, "DwmGetWindowAttribute(9) foreign child expect E_HANDLE got=%#lx", (unsigned long)hr);
        DWORD cloaked = 0x55;
        hr = pDwmGwa(fh, 14 /* DWMWA_CLOAKED */, &cloaked, sizeof cloaked);
        CHECK(hr == S_OK && cloaked == 0, "DwmGetWindowAttribute(14) foreign hr=%#lx cloaked=%lu", (unsigned long)hr, cloaked);
        hr = pDwmGwa(bad, 14, &cloaked, sizeof cloaked);
        CHECK(hr == (HRESULT)0x80070006, "DwmGetWindowAttribute(14) bad expect E_HANDLE got=%#lx", (unsigned long)hr);
    }

    /* 2. RealGetWindowClassW/A */
    WCHAR cw[64] = {};
    char ca[64] = {};
    CHECK(RealGetWindowClassW(fh, cw, 64) > 0 && wcscmp(cw, L"W898ParentClass") == 0, "RealGetWindowClassW foreign");
    CHECK(RealGetWindowClassA(fh, ca, 64) > 0 && strcmp(ca, "W898ParentClass") == 0, "RealGetWindowClassA foreign");
    SetLastError(0);
    CHECK(RealGetWindowClassW(bad, cw, 64) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "RealGetWindowClassW bad");

    /* 3. GetWindowInfo */
    WINDOWINFO wi = {};
    wi.cbSize = sizeof wi;
    CHECK(GetWindowInfo(fh, &wi) && EqualRect(&wi.rcWindow, &want_wr) && (wi.dwStyle & WS_VISIBLE) && wi.wCreatorVersion == 0x0400,
          "GetWindowInfo foreign");
    SetLastError(0);
    CHECK(!GetWindowInfo(bad, &wi) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowInfo bad");

    /* 4. GetTitleBarInfo */
    TITLEBARINFO tbi = {};
    tbi.cbSize = sizeof tbi;
    CHECK(GetTitleBarInfo(fh, &tbi), "GetTitleBarInfo foreign");
    SetLastError(0);
    CHECK(!GetTitleBarInfo(bad, &tbi) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetTitleBarInfo bad");

    /* 5. GetPropW/A & EnumPropsExW */
    SetLastError(0);
    CHECK(GetPropW(fh, L"NoSuchPropW898") == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetPropW foreign");
    SetLastError(0);
    CHECK(EnumPropsExW(fh, enum_prop_cb, 0) == -1 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "EnumPropsExW foreign");
    SetLastError(0);
    CHECK(GetPropW(bad, L"NoSuchPropW898") == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetPropW bad");
    SetLastError(0);
    CHECK(EnumPropsExW(bad, enum_prop_cb, 0) == -1 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "EnumPropsExW bad");

    /* 6. ChildWindowFromPoint */
    POINT inside = { 5, 5 }, outside = { 99999, 99999 };
    CHECK(ChildWindowFromPoint(fh, inside) == fh, "ChildWindowFromPoint foreign inside");
    CHECK(ChildWindowFromPoint(fh, outside) == NULL, "ChildWindowFromPoint foreign outside");
    SetLastError(0);
    CHECK(ChildWindowFromPoint(bad, inside) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "ChildWindowFromPoint bad");

    /* 7. GetWindow / GetTopWindow / GetLastActivePopup */
    SetLastError(0);
    CHECK(GetWindow(fh, GW_OWNER) == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetWindow(GW_OWNER) foreign");
    CHECK(GetWindow(fh, GW_CHILD) == fchild, "GetWindow(GW_CHILD) foreign got=%p want=%p", GetWindow(fh, GW_CHILD), fchild);
    SetLastError(0);
    CHECK(GetWindow(fh, GW_HWNDNEXT) == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetWindow(GW_HWNDNEXT) foreign");
    SetLastError(0);
    CHECK(GetWindow(fh, 99) == NULL && GetLastError() == 1443 /* ERROR_INVALID_GW_COMMAND */, "GetWindow(99) foreign");
    SetLastError(0);
    CHECK(GetWindow(bad, GW_OWNER) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindow bad");

    CHECK(GetTopWindow(fh) == fchild, "GetTopWindow foreign");
    SetLastError(0);
    CHECK(GetTopWindow(bad) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetTopWindow bad");

    SetLastError(0);
    CHECK(GetLastActivePopup(fh) == fh && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetLastActivePopup foreign");
    SetLastError(0);
    CHECK(GetLastActivePopup(bad) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetLastActivePopup bad");

    /* 8. GetWindowPlacement & MapWindowPoints */
    WINDOWPLACEMENT wp = {};
    wp.length = sizeof wp;
    CHECK(GetWindowPlacement(fh, &wp) && wp.showCmd == SW_SHOWNORMAL && EqualRect(&wp.rcNormalPosition, &want_wr),
          "GetWindowPlacement foreign");
    SetLastError(0);
    CHECK(!GetWindowPlacement(bad, &wp) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowPlacement bad");

    POINT mp = { 10, 20 };
    SetLastError(0);
    MapWindowPoints(fh, NULL, &mp, 1);
    CHECK(GetLastError() != ERROR_INVALID_WINDOW_HANDLE && mp.x == wi.rcClient.left + 10 && mp.y == wi.rcClient.top + 20,
          "MapWindowPoints(fh -> screen)");
    MapWindowPoints(NULL, fh, &mp, 1);
    CHECK(mp.x == 10 && mp.y == 20, "MapWindowPoints(screen -> fh) roundtrip");
    SetLastError(0);
    CHECK(MapWindowPoints(bad, NULL, &mp, 1) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "MapWindowPoints bad");

    /* 9. GetClassLongPtrW / SetClassLongPtrW */
    SetLastError(0);
    CHECK(GetClassLongPtrW(fh, GCL_STYLE) == 0 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetClassLongPtrW foreign");
    SetLastError(0);
    CHECK(GetClassLongPtrW(fh, 999) == 0 && GetLastError() == ERROR_INVALID_INDEX, "GetClassLongPtrW foreign bad index");
    SetLastError(0);
    CHECK(SetClassLongPtrW(fh, GCL_STYLE, 0) == 0 && GetLastError() == ERROR_ACCESS_DENIED, "SetClassLongPtrW foreign");
    SetLastError(0);
    CHECK(GetClassLongPtrW(bad, GCL_STYLE) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetClassLongPtrW bad");

    /* 10. user32_ext: GetWindowDisplayAffinity, GetLayeredWindowAttributes, GetWindowRgn/Box, IsWindowArranged, PrintWindow */
    DWORD aff = 99;
    CHECK(GetWindowDisplayAffinity(fh, &aff) && aff == 0, "GetWindowDisplayAffinity foreign");
    SetLastError(0);
    CHECK(!GetWindowDisplayAffinity(bad, &aff) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowDisplayAffinity bad");

    SetLastError(0);
    CHECK(!GetLayeredWindowAttributes(fh, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "GetLayeredWindowAttributes foreign");
    SetLastError(0);
    CHECK(!GetLayeredWindowAttributes(bad, NULL, NULL, NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetLayeredWindowAttributes bad");

    HRGN rgn = CreateRectRgn(0, 0, 1, 1);
    RECT rbox = {};
    SetLastError(0);
    CHECK(GetWindowRgn(fh, rgn) == 0 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetWindowRgn foreign");
    SetLastError(0);
    CHECK(GetWindowRgnBox(fh, &rbox) == 0 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetWindowRgnBox foreign");
    SetLastError(0);
    CHECK(GetWindowRgn(bad, rgn) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowRgn bad");
    DeleteObject(rgn);

    iwa_t pIwa = (iwa_t)GetProcAddress(u32, "IsWindowArranged");
    if (pIwa) {
        SetLastError(0);
        CHECK(!pIwa(fh) && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "IsWindowArranged foreign");
        SetLastError(0);
        CHECK(!pIwa(bad) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsWindowArranged bad");
    }
    CHECK(PrintWindow(fh, NULL, 0) != FALSE, "PrintWindow foreign");
    CHECK(!PrintWindow(bad, NULL, 0), "PrintWindow bad");

    /* 11. user32_ui_ext: InternalGetWindowText/Icon, GetWindowWord, GetListBoxInfo, CalcMenuBar, GetAltTabInfoW/A, IsWindowRedirectedForPrint, IsInterceptWindow */
    igwt_t pIgwt = (igwt_t)GetProcAddress(u32, "InternalGetWindowText");
    if (pIgwt) {
        WCHAR tbuf[64] = {};
        CHECK(pIgwt(fh, tbuf, 64) > 0 && wcscmp(tbuf, L"W898ParentTitle") == 0, "InternalGetWindowText foreign");
        SetLastError(0);
        CHECK(pIgwt(bad, tbuf, 64) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "InternalGetWindowText bad");
    }
    igwi_t pIgwi = (igwi_t)GetProcAddress(u32, "InternalGetWindowIcon");
    if (pIgwi) {
        SetLastError(0);
        CHECK(pIgwi(fh, 0) == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "InternalGetWindowIcon foreign");
        SetLastError(0);
        CHECK(pIgwi(bad, 0) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "InternalGetWindowIcon bad");
    }
    SetLastError(0);
    /* Win11 26100 (user32:win test_set_window_word_size): GetWindowWord rejects GWL_ID with ERROR_INVALID_INDEX */
    CHECK(GetWindowWord(fchild, GWL_ID) == 0 && GetLastError() == ERROR_INVALID_INDEX, "GetWindowWord(GWL_ID) foreign child");
    SetLastError(0);
    CHECK(GetWindowWord(bad, GWL_ID) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowWord bad");

    SetLastError(0);
    GetListBoxInfo(fh);
    CHECK(GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetListBoxInfo foreign");
    SetLastError(0);
    CHECK(GetListBoxInfo(bad) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetListBoxInfo bad");

    cmb_t pCmb = (cmb_t)GetProcAddress(u32, "CalcMenuBar");
    if (pCmb) {
        RECT mr = {};
        SetLastError(0);
        pCmb(fh, 0, 100, 0, &mr);
        CHECK(GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "CalcMenuBar foreign");
        SetLastError(0);
        CHECK(pCmb(bad, 0, 100, 0, &mr) == 0 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "CalcMenuBar bad");
    }
    gatiw_t pGatiW = (gatiw_t)GetProcAddress(u32, "GetAltTabInfoW");
    gatia_t pGatiA = (gatia_t)GetProcAddress(u32, "GetAltTabInfoA");
    if (pGatiW && pGatiA) {
        struct ALTTAB_ ati = {};
        ati.cbSize = sizeof ati;
        WCHAR tw[64] = {};
        char ta[64] = {};
        CHECK(pGatiW(fh, -1, &ati, tw, 64), "GetAltTabInfoW foreign");
        CHECK(pGatiA(fh, -1, &ati, ta, 64), "GetAltTabInfoA foreign");
        SetLastError(0);
        CHECK(!pGatiW(bad, -1, &ati, tw, 64) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetAltTabInfoW bad");
    }
    iwrfp_t pIwrfp = (iwrfp_t)GetProcAddress(u32, "IsWindowRedirectedForPrint");
    if (pIwrfp) {
        SetLastError(0);
        CHECK(!pIwrfp(fh) && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "IsWindowRedirectedForPrint foreign");
        SetLastError(0);
        CHECK(!pIwrfp(bad) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsWindowRedirectedForPrint bad");
    }
    iiw_t pIiw = (iiw_t)GetProcAddress(u32, "IsInterceptWindow");
    if (pIiw) {
        BOOL ic = TRUE;
        CHECK(pIiw(fh, &ic) && !ic, "IsInterceptWindow foreign");
        SetLastError(0);
        CHECK(!pIiw(bad, &ic) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsInterceptWindow bad");
    }

    /* 12. user32_display: GetWindowDpiHostingBehavior, LogicalToPhysicalPoint* */
    gwdhb_t pDhb = (gwdhb_t)GetProcAddress(u32, "GetWindowDpiHostingBehavior");
    if (pDhb) {
        SetLastError(0);
        CHECK(pDhb(fh) == 0 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetWindowDpiHostingBehavior foreign");
        SetLastError(0);
        CHECK(pDhb(bad) == -1 && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowDpiHostingBehavior bad");
    }
    l2p_t pL2p = (l2p_t)GetProcAddress(u32, "LogicalToPhysicalPointForPerMonitorDPI");
    l2p_t pP2l = (l2p_t)GetProcAddress(u32, "PhysicalToLogicalPointForPerMonitorDPI");
    if (pL2p && pP2l) {
        POINT pt = { want_wr.left + 10, want_wr.top + 10 };
        CHECK(pL2p(fh, &pt), "LogicalToPhysicalPointForPerMonitorDPI foreign");
        CHECK(pP2l(fh, &pt), "PhysicalToLogicalPointForPerMonitorDPI foreign");
        SetLastError(0);
        CHECK(!pL2p(bad, &pt) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "LogicalToPhysicalPoint bad");
    }

    /* 13. user32_dwm_band_ext */
    gwb_t pGwb = (gwb_t)GetProcAddress(u32, "GetWindowBand");
    gwca_t pGwca = (gwca_t)GetProcAddress(u32, "GetWindowCompositionAttribute");
    gwci_t pGwci = (gwci_t)GetProcAddress(u32, "GetWindowCompositionInfo");
    gwmr_t pGwmr = (gwmr_t)GetProcAddress(u32, "GetWindowMinimizeRect");
    iidwb_t pIidwb = (iidwb_t)GetProcAddress(u32, "IsInDesktopWindowBand");
    issw_t pIssw = (issw_t)GetProcAddress(u32, "IsServerSideWindow");
    iwid_t pIwid = (iwid_t)GetProcAddress(u32, "IsWindowInDestroy");
    if (pGwb) {
        DWORD band = 0;
        CHECK(pGwb(fh, &band) && band == 1, "GetWindowBand foreign");
        SetLastError(0);
        CHECK(!pGwb(bad, &band) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowBand bad");
    }
    if (pGwca) {
        RECT r = {};
        struct WCA_DATA_ d = { 8 /* WCA_EXTENDED_FRAME_BOUNDS */, &r, sizeof r };
        CHECK(pGwca(fh, &d) && EqualRect(&r, &want_wr), "GetWindowCompositionAttribute foreign");
        SetLastError(0);
        CHECK(!pGwca(bad, &d) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowCompositionAttribute bad");
    }
    if (pGwci) {
        DWORD ci[4] = { sizeof ci, 0, 0, 0 };
        CHECK(pGwci(fh, ci), "GetWindowCompositionInfo foreign");
        SetLastError(0);
        CHECK(!pGwci(bad, ci) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowCompositionInfo bad");
    }
    if (pGwmr) {
        RECT mr = {};
        CHECK(pGwmr(fh, &mr), "GetWindowMinimizeRect foreign");
        SetLastError(0);
        CHECK(!pGwmr(bad, &mr) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowMinimizeRect bad");
    }
    if (pIidwb) {
        CHECK(pIidwb(fh), "IsInDesktopWindowBand foreign");
        SetLastError(0);
        CHECK(!pIidwb(bad) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsInDesktopWindowBand bad");
    }
    if (pIssw) {
        SetLastError(0);
        CHECK(!pIssw(fh) && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "IsServerSideWindow foreign");
        SetLastError(0);
        CHECK(!pIssw(bad) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsServerSideWindow bad");
    }
    if (pIwid) {
        SetLastError(0);
        CHECK(!pIwid(fh) && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "IsWindowInDestroy foreign");
        SetLastError(0);
        CHECK(!pIwid(bad) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsWindowInDestroy bad");
    }

    /* 14. user32_pointer: IsTouchWindow, GetWindowFeedbackSetting, GetGestureConfig */
    itw_t pItw = (itw_t)GetProcAddress(u32, "IsTouchWindow");
    gwfs_t pGwfs = (gwfs_t)GetProcAddress(u32, "GetWindowFeedbackSetting");
    ggc_t pGgc = (ggc_t)GetProcAddress(u32, "GetGestureConfig");
    if (pItw) {
        ULONG tf = 99;
        SetLastError(0);
        CHECK(!pItw(fh, &tf) && tf == 0 && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "IsTouchWindow foreign");
        SetLastError(0);
        CHECK(!pItw(bad, &tf) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsTouchWindow bad");
    }
    if (pGwfs) {
        UINT32 sz = sizeof(BOOL);
        BOOL cfg = FALSE;
        SetLastError(0);
        CHECK(!pGwfs(fh, 1, 0, &sz, &cfg) && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GetWindowFeedbackSetting foreign");
        SetLastError(0);
        CHECK(!pGwfs(bad, 1, 0, &sz, &cfg) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetWindowFeedbackSetting bad");
    }
    if (pGgc) {
        UINT cnt = 1;
        struct GESTCFG_ gc = { 0, 0, 0 };
        CHECK(pGgc(fh, 0, 0, &cnt, &gc, sizeof gc), "GetGestureConfig foreign");
        SetLastError(0);
        CHECK(!pGgc(bad, 0, 0, &cnt, &gc, sizeof gc) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GetGestureConfig bad");
    }

    /* 15. user32_shell_legacy_ext: GhostWindowFromHungWindow / HungWindowFromGhostWindow */
    gwfhw_t pGfh = (gwfhw_t)GetProcAddress(u32, "GhostWindowFromHungWindow");
    gwfhw_t pHfg = (gwfhw_t)GetProcAddress(u32, "HungWindowFromGhostWindow");
    if (pGfh && pHfg) {
        SetLastError(0);
        CHECK(pGfh(fh) == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "GhostWindowFromHungWindow foreign");
        SetLastError(0);
        CHECK(pHfg(fh) == NULL && GetLastError() != ERROR_INVALID_WINDOW_HANDLE, "HungWindowFromGhostWindow foreign");
        SetLastError(0);
        CHECK(pGfh(bad) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "GhostWindowFromHungWindow bad");
        SetLastError(0);
        CHECK(pHfg(bad) == NULL && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "HungWindowFromGhostWindow bad");
    }

    /* 16. shell_ext: GetWindowTheme, AccessibleObjectFromWindow, CreateStdAccessibleObject, AccessibleObjectFromEvent, AccGetRunningUtilityState */
    gwt_t pGwt = uxt ? (gwt_t)GetProcAddress(uxt, "GetWindowTheme") : NULL;
    if (pGwt) {
        SetLastError(0);
        CHECK(pGwt(fh) == NULL && GetLastError() != 0x80070006u, "GetWindowTheme foreign");
        SetLastError(0);
        CHECK(pGwt(bad) == NULL && GetLastError() == 0x80070006u, "GetWindowTheme bad");
    }
    if (acc) {
        aofw_t pAofw = (aofw_t)GetProcAddress(acc, "AccessibleObjectFromWindow");
        csao_t pCsao = (csao_t)GetProcAddress(acc, "CreateStdAccessibleObject");
        aofe_t pAofe = (aofe_t)GetProcAddress(acc, "AccessibleObjectFromEvent");
        agrus_t pAgrus = (agrus_t)GetProcAddress(acc, "AccGetRunningUtilityState");
        if (pAofw) {
            IUnk_ *obj = NULL;
            HRESULT hr = pAofw(fh, 0 /* OBJID_WINDOW */, &kIID_IAccessible, (void **)&obj);
            CHECK(hr == S_OK && obj != NULL, "AccessibleObjectFromWindow foreign hr=%#lx", (unsigned long)hr);
            if (obj) obj->lpVtbl->Release(obj);
            obj = NULL;
            CHECK(FAILED(pAofw(bad, 0, &kIID_IAccessible, (void **)&obj)), "AccessibleObjectFromWindow bad");
        }
        if (pCsao) {
            IUnk_ *obj = NULL;
            HRESULT hr = pCsao(fh, 0, &kIID_IUnknown, (void **)&obj);
            CHECK(hr == S_OK && obj != NULL, "CreateStdAccessibleObject foreign hr=%#lx", (unsigned long)hr);
            if (obj) obj->lpVtbl->Release(obj);
            obj = NULL;
            CHECK(FAILED(pCsao(bad, 0, &kIID_IUnknown, (void **)&obj)), "CreateStdAccessibleObject bad");
        }
        if (pAofe) {
            IUnk_ *obj = NULL;
            BYTE var[32] = {};
            HRESULT hr = pAofe(fh, 0, 0 /* CHILDID_SELF */, (void **)&obj, var);
            CHECK(hr == S_OK && obj != NULL, "AccessibleObjectFromEvent foreign hr=%#lx", (unsigned long)hr);
            if (obj) obj->lpVtbl->Release(obj);
            obj = NULL;
            CHECK(FAILED(pAofe(bad, 0, 0, (void **)&obj, var)), "AccessibleObjectFromEvent bad");
        }
        if (pAgrus) {
            DWORD st = 99;
            CHECK(pAgrus(fh, 0xFFFF, &st) == S_OK && st == 0, "AccGetRunningUtilityState foreign");
            CHECK(FAILED(pAgrus(bad, 0xFFFF, &st)), "AccGetRunningUtilityState bad");
        }
    }

    return fails ? 1 : 0;
}

static void test_cross_process_siblings(void)
{
    WNDCLASSW wc = {};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W898ParentClass";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"W898ParentClass", L"W898ParentTitle",
                                  WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  80, 90, 320, 240, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "parent create failed");
    HWND child = CreateWindowExW(0, L"BUTTON", L"W898ChildBtn",
                                 WS_CHILD | WS_VISIBLE,
                                 10, 10, 80, 25, parent, (HMENU)202, wc.hInstance, NULL);
    CHECK(child != NULL, "child create failed");
    RECT wr = {};
    CHECK(GetWindowRect(parent, &wr), "GetWindowRect parent failed");

    char exe[MAX_PATH], cmd[1024];
    GetModuleFileNameA(NULL, exe, MAX_PATH);
    snprintf(cmd, sizeof cmd, "\"%s\" child %llx %llx %ld %ld %ld %ld",
             exe,
             (unsigned long long)(ULONG_PTR)parent,
             (unsigned long long)(ULONG_PTR)child,
             wr.left, wr.top, wr.right, wr.bottom);

    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = {};
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "spawn child failed");
    if (pi.hProcess) {
        DWORD deadline = GetTickCount() + 30000;
        for (;;) {
            DWORD now = GetTickCount();
            DWORD rem = (now < deadline) ? (deadline - now) : 0;
            DWORD r = MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, rem, QS_ALLINPUT);
            if (r == WAIT_OBJECT_0) break;
            if (r == WAIT_OBJECT_0 + 1) {
                MSG msg;
                while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                    TranslateMessage(&msg);
                    DispatchMessageW(&msg);
                }
            } else {
                CHECK(0, "child timed out (r=%lu)", r);
                TerminateProcess(pi.hProcess, 99);
                break;
            }
        }
        DWORD code = 99;
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "child failed with exit code %lu", code);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    }
    DestroyWindow(parent);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "child") == 0)
        return run_child(argc, argv);

    test_bdo_wm_create_fullscreen();
    test_sdl3_alphabitfields();
    test_cross_process_siblings();

    if (fails) {
        printf("WAVE_898 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_898 OK\n");
    return 0;
}
