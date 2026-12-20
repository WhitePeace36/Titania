/*
 * Wave 1334 regression test: Win11 10.0.26100 comctl32, quartz (via user32), and user32 closure.
 * Exercises every verified fix in Wave 1334 on both x86_64 and i386.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_IE 0x0600
#define _WIN32_WINNT 0x0600
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int g_failures = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_failures++; \
    } \
} while (0)

static int g_hd_prepaint = 0, g_hd_itempre = 0, g_hd_postpaint = 0, g_hd_drawitem = 0;
static int g_lv_measure = 0, g_lv_delall = 0;

static LRESULT CALLBACK host_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        NMHDR *nh = (NMHDR *)lp;
        if (nh->code == NM_CUSTOMDRAW) {
            NMCUSTOMDRAW *cd = (NMCUSTOMDRAW *)lp;
            if (cd->dwDrawStage == CDDS_PREPAINT) { g_hd_prepaint++; return CDRF_NOTIFYITEMDRAW | CDRF_NOTIFYPOSTPAINT; }
            if (cd->dwDrawStage == CDDS_ITEMPREPAINT) { g_hd_itempre++; return CDRF_DODEFAULT; }
            if (cd->dwDrawStage == CDDS_POSTPAINT) { g_hd_postpaint++; return CDRF_DODEFAULT; }
        }
        if (nh->code == LVN_DELETEALLITEMS) g_lv_delall++;
    }
    if (m == WM_DRAWITEM && lp) {
        DRAWITEMSTRUCT *di = (DRAWITEMSTRUCT *)lp;
        if (di->CtlType == ODT_HEADER) g_hd_drawitem++;
        return TRUE;
    }
    if (m == WM_MEASUREITEM && lp) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi->CtlType == ODT_LISTVIEW) { g_lv_measure++; mi->itemHeight = 18; }
        return TRUE;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static void test_user32_metrics_activation_visibility(void)
{
    /* SM_CXMIN / SM_CYMIN (quartz videorenderer/vmr7/vmr9) */
    CHECK(GetSystemMetrics(SM_CXMIN) == 136, "SM_CXMIN got %d expected 136", GetSystemMetrics(SM_CXMIN));
    CHECK(GetSystemMetrics(SM_CYMIN) == 39, "SM_CYMIN got %d expected 39", GetSystemMetrics(SM_CYMIN));

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = host_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1334Host";
    RegisterClassW(&wc);

    HWND w1 = CreateWindowExW(0, L"W1334Host", L"W1", WS_OVERLAPPEDWINDOW, 10, 10, 240, 200, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowExW(0, L"W1334Host", L"W2", WS_OVERLAPPEDWINDOW, 40, 40, 240, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2, "CreateWindowExW host windows failed");

    ShowWindow(w1, SW_SHOW);
    CHECK(GetActiveWindow() == w1, "ShowWindow(w1) did not activate w1");
    ShowWindow(w2, SW_SHOW);
    CHECK(GetActiveWindow() == w2, "ShowWindow(w2) did not activate w2");
    ShowWindow(w2, SW_HIDE);
    CHECK(GetActiveWindow() == w1, "ShowWindow(w2, SW_HIDE) did not transfer activation to w1");

    SetWindowPos(w2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_SHOWWINDOW);
    CHECK(GetActiveWindow() == w2, "SetWindowPos(SWP_SHOWWINDOW) did not activate w2");

    /* SetWindowLong(GWL_STYLE, WS_VISIBLE) updates IsWindowVisible + QS_PAINT */
    HWND child = CreateWindowExW(0, L"Static", L"hi", WS_CHILD, 5, 5, 60, 20, w1, NULL, wc.hInstance, NULL);
    CHECK(child && !IsWindowVisible(child), "child should start invisible");
    InvalidateRect(child, NULL, FALSE);
    LONG st = GetWindowLongW(child, GWL_STYLE);
    SetWindowLongW(child, GWL_STYLE, st | WS_VISIBLE);
    CHECK(IsWindowVisible(child), "SetWindowLong(WS_VISIBLE) did not update IsWindowVisible");
    InvalidateRect(child, NULL, FALSE);
    DWORD wr = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_PAINT);
    CHECK(wr == WAIT_OBJECT_0, "QS_PAINT not signaled after invisible->visible, wr=%lu", (unsigned long)wr);

    DestroyWindow(child);
    DestroyWindow(w2);
    DestroyWindow(w1);
}

static void test_user32_class_scroll_dce_menu(void)
{
    /* GCLP_MENUNAME integer resource ID + SetClassLongPtr(GCW_ATOM) error */
    WNDCLASSW wc = {0};
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1334MenuResCls";
    wc.lpszMenuName = MAKEINTRESOURCEW(42);
    ATOM a = RegisterClassW(&wc);
    CHECK(a != 0, "RegisterClassW failed");
    HWND h = CreateWindowExW(0, L"W1334MenuResCls", L"T", WS_OVERLAPPEDWINDOW, 0, 0, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindowExW menu cls failed");
    CHECK(GetClassLongPtrW(h, GCLP_MENUNAME) == 0, "GCLP_MENUNAME for int resource should be 0");
    SetLastError(0);
    ULONG_PTR old_atom = SetClassLongPtrW(h, GCW_ATOM, 0x1234);
    CHECK(old_atom == 0 && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetClassLongPtr(GCW_ATOM) got %lu err %lu", (unsigned long)old_atom, (unsigned long)GetLastError());

    /* SetScrollRange shows WS_VSCROLL when style bit was absent */
    SetScrollRange(h, SB_VERT, 0, 100, TRUE);
    CHECK((GetWindowLongW(h, GWL_STYLE) & WS_VSCROLL) != 0, "SetScrollRange did not add WS_VSCROLL");

    /* RealGetWindowClass on MDIClient */
    CLIENTCREATESTRUCT ccs = {0};
    HWND mdi = CreateWindowExW(0, L"MDIClient", NULL, WS_CHILD | WS_VISIBLE, 0, 0, 50, 50, h, NULL, wc.hInstance, &ccs);
    if (mdi) {
        char cls[64] = {0};
        RealGetWindowClassA(mdi, cls, sizeof cls);
        CHECK(strcmp(cls, "MDIClient") == 0, "MDIClient real class got '%s'", cls);
        DestroyWindow(mdi);
    }

    /* DefDlgProcA/W direct proc (not handle) & Edit wndproc handle */
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)DefDlgProcW);
    LONG_PTR dp = GetWindowLongPtrW(h, GWLP_WNDPROC);
    CHECK((void *)dp == (void *)DefDlgProcW, "DefDlgProcW returned handle instead of direct proc");

    HWND ed = CreateWindowExW(0, L"Edit", L"abc", WS_CHILD, 0, 0, 60, 20, h, NULL, wc.hInstance, NULL);
    CHECK(ed != NULL, "CreateWindowExW Edit failed");
    ULONG_PTR epA = (ULONG_PTR)GetWindowLongPtrA(ed, GWLP_WNDPROC);
    CHECK((epA & ~(ULONG_PTR)0xFFFFu) == (ULONG_PTR)0xFFFF0000u || (epA >> 16) == 0xFFFFu || (epA & 0xFFFF0000u) == 0xFFFF0000u,
          "Edit A wndproc on Unicode Edit should be a handle, got %p", (void *)epA);
    DestroyWindow(ed);
    DestroyWindow(h);
    UnregisterClassW(L"W1334MenuResCls", wc.hInstance);

    /* ScrollWindow on CS_OWNDC with MM_ANISOTROPIC scales dx/dy */
    WNDCLASSW owc = {0};
    owc.style = CS_OWNDC;
    owc.lpfnWndProc = DefWindowProcW;
    owc.hInstance = GetModuleHandleW(NULL);
    owc.lpszClassName = L"W1334OwnDC";
    RegisterClassW(&owc);
    HWND ow = CreateWindowExW(0, L"W1334OwnDC", L"O", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 120, 120, NULL, NULL, owc.hInstance, NULL);
    CHECK(ow != NULL, "CreateWindowExW CS_OWNDC failed");
    ValidateRect(ow, NULL);
    HDC dc = GetDC(ow);
    SetMapMode(dc, MM_ANISOTROPIC);
    SetWindowExtEx(dc, 10, 10, NULL);
    SetViewportExtEx(dc, 20, 20, NULL);
    ReleaseDC(ow, dc);
    ScrollWindow(ow, 5, 0, NULL, NULL);
    RECT ur = {0};
    CHECK(GetUpdateRect(ow, &ur, FALSE) && ur.right == 10, "CS_OWNDC ScrollWindow expected scaled right=10 got %ld", ur.right);
    DestroyWindow(ow);
    UnregisterClassW(L"W1334OwnDC", owc.hInstance);

    /* Menu separator with MF_HELP preserves MFT_RIGHTJUSTIFY */
    HMENU hm = CreateMenu();
    CHECK(InsertMenuW(hm, 0, MF_BYPOSITION | MF_SEPARATOR | MF_HELP, 0, NULL), "InsertMenuW failed");
    MENUITEMINFOW mii = {0};
    mii.cbSize = sizeof mii;
    mii.fMask = MIIM_FTYPE;
    CHECK(GetMenuItemInfoW(hm, 0, TRUE, &mii) && (mii.fType & MFT_RIGHTJUSTIFY),
          "MF_SEPARATOR|MF_HELP lost MFT_RIGHTJUSTIFY (fType=0x%x)", mii.fType);
    DestroyMenu(hm);

    /* ntdll!RtlRetrieveNtUserPfn populated */
    typedef LONG (WINAPI *rnp_t)(void **, void **, void **);
    rnp_t pRnp = (rnp_t)GetProcAddress(GetModuleHandleA("ntdll.dll"), "RtlRetrieveNtUserPfn");
    if (pRnp) {
        void *a_tbl = NULL, *w_tbl = NULL, *x_tbl = NULL;
        LONG st = pRnp(&a_tbl, &w_tbl, &x_tbl);
        CHECK(st == 0 && a_tbl && w_tbl && ((void **)w_tbl)[0] != NULL,
              "RtlRetrieveNtUserPfn failed or zeroed: st=0x%lx", (unsigned long)st);
    }
}

static void test_comctl32_header_tooltips_status_listview_monthcal_imagelist(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_LISTVIEW_CLASSES | ICC_BAR_CLASSES | ICC_DATE_CLASSES };
    InitCommonControlsEx(&icc);

    WNDCLASSW wc = {0};
    wc.lpfnWndProc = host_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"W1334CtlHost";
    RegisterClassW(&wc);
    HWND host = CreateWindowExW(0, L"W1334CtlHost", L"Host", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                0, 0, 320, 260, NULL, NULL, wc.hInstance, NULL);
    CHECK(host != NULL, "host window failed");

    /* Header: NM_CUSTOMDRAW + ODT_HEADER + HDM_LAYOUT preserves hwnd + unknown mask clamp */
    HWND hdr = CreateWindowExW(0, WC_HEADERW, NULL, WS_CHILD | WS_VISIBLE | HDS_BUTTONS,
                               0, 0, 200, 24, host, (HMENU)10, wc.hInstance, NULL);
    CHECK(hdr != NULL, "header failed");
    HDITEMW hi = {0};
    hi.mask = HDI_TEXT | HDI_WIDTH | HDI_FORMAT;
    hi.cxy = 80; hi.fmt = HDF_LEFT | HDF_STRING; hi.pszText = L"Col0";
    SendMessageW(hdr, HDM_INSERTITEMW, 0, (LPARAM)&hi);
    hi.fmt = HDF_OWNERDRAW; hi.pszText = L"Col1";
    SendMessageW(hdr, HDM_INSERTITEMW, 1, (LPARAM)&hi);

    RECT lr = { 0, 0, 200, 100 };
    WINDOWPOS wp = {0};
    wp.hwnd = (HWND)(ULONG_PTR)0x1234;
    HDLAYOUT hl = { &lr, &wp };
    CHECK(SendMessageW(hdr, HDM_LAYOUT, 0, (LPARAM)&hl) != 0, "HDM_LAYOUT failed");
    CHECK(wp.hwnd == (HWND)(ULONG_PTR)0x1234, "HDM_LAYOUT clobbered pwpos->hwnd");
    /* Review #8: bad guest pointers to HDM_LAYOUT fail safely */
    CHECK(!SendMessageW(hdr, HDM_LAYOUT, 0, (LPARAM)0x1234), "HDM_LAYOUT bad lParam should return FALSE");
    HDLAYOUT bad_hl = { (RECT *)(ULONG_PTR)0x1234, &wp };
    CHECK(!SendMessageW(hdr, HDM_LAYOUT, 0, (LPARAM)&bad_hl), "HDM_LAYOUT bad prc should return FALSE");
    HDLAYOUT bad_hl2 = { &lr, (WINDOWPOS *)(ULONG_PTR)0x1234 };
    CHECK(!SendMessageW(hdr, HDM_LAYOUT, 0, (LPARAM)&bad_hl2), "HDM_LAYOUT bad pwpos should return FALSE");

    g_hd_prepaint = g_hd_itempre = g_hd_postpaint = g_hd_drawitem = 0;
    InvalidateRect(hdr, NULL, TRUE);
    UpdateWindow(hdr);
    CHECK(g_hd_prepaint > 0 && g_hd_itempre > 0 && g_hd_postpaint > 0 && g_hd_drawitem > 0,
          "header paint notifications missing: pre=%d item=%d post=%d draw=%d",
          g_hd_prepaint, g_hd_itempre, g_hd_postpaint, g_hd_drawitem);
    DestroyWindow(hdr);

    /* Tooltips v5: WS_BORDER on normal vs balloon, cbSize validation, TTM_ADJUSTRECT title delta, statusbar tooltip */
    HWND tt = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP, 0, 0, 0, 0, host, NULL, wc.hInstance, NULL);
    HWND ttb = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, WS_POPUP | TTS_BALLOON, 0, 0, 0, 0, host, NULL, wc.hInstance, NULL);
    CHECK(tt && ttb, "tooltips creation failed");
    CHECK((GetWindowLongW(tt, GWL_STYLE) & WS_BORDER) != 0, "v5 tooltip missing WS_BORDER");
    CHECK((GetWindowLongW(ttb, GWL_STYLE) & WS_BORDER) == 0, "v5 balloon tooltip should not force WS_BORDER");

    TTTOOLINFOW ti = {0};
    ti.cbSize = sizeof(TTTOOLINFOW); /* V3 size on MinGW -> rejected by v5 TTM_ADDTOOLW */
    ti.hwnd = host; ti.uId = 1; ti.lpszText = L"bad";
    if (sizeof(TTTOOLINFOW) > TTTOOLINFOW_V2_SIZE)
        CHECK(!SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti), "v5 TTM_ADDTOOLW should reject V3 cbSize");
    ti.cbSize = TTTOOLINFOW_V2_SIZE;
    CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&ti), "v5 TTM_ADDTOOLW V2 failed");
    RECT r1 = { 10, 10, 100, 40 }, r2 = r1;
    SendMessageW(tt, TTM_ADJUSTRECT, TRUE, (LPARAM)&r1);
    SendMessageW(tt, TTM_SETTITLEW, TTI_INFO, (LPARAM)L"Title");
    SendMessageW(tt, TTM_ADJUSTRECT, TRUE, (LPARAM)&r2);
    CHECK((r2.bottom - r2.top) > (r1.bottom - r1.top), "TTM_ADJUSTRECT did not add title height");
    /* Review #8: bad guest pointer to TTM_ADJUSTRECT fails safely */
    CHECK(!SendMessageW(tt, TTM_ADJUSTRECT, TRUE, (LPARAM)0x1234), "TTM_ADJUSTRECT bad ptr should return FALSE");
    DestroyWindow(ttb);
    DestroyWindow(tt);

    /* Statusbar SBARS_TOOLTIPS works with v5 tooltips */
    HWND sb = CreateWindowExW(0, STATUSCLASSNAMEW, NULL, WS_CHILD | WS_VISIBLE | SBARS_TOOLTIPS,
                              0, 0, 200, 24, host, (HMENU)11, wc.hInstance, NULL);
    CHECK(sb != NULL, "statusbar failed");
    int parts[2] = { 100, 200 };
    SendMessageW(sb, SB_SETPARTS, 2, (LPARAM)parts);
    SendMessageW(sb, SB_SETTIPTEXTW, 0, (LPARAM)L"TipZero");
    WCHAR tipbuf[64] = {0};
    SendMessageW(sb, SB_GETTIPTEXTW, MAKEWPARAM(0, 64), (LPARAM)tipbuf);
    CHECK(wcscmp(tipbuf, L"TipZero") == 0, "SB_GETTIPTEXTW got '%ls'", tipbuf);
    DestroyWindow(sb);

    /* ListView: LVS_OWNERDRAWFIXED WM_MEASUREITEM + LVS_OWNERDATA no LVN_DELETEALLITEMS */
    g_lv_measure = 0; g_lv_delall = 0;
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, NULL, WS_CHILD | WS_VISIBLE | LVS_REPORT | LVS_OWNERDRAWFIXED | LVS_OWNERDATA,
                              0, 0, 200, 120, host, (HMENU)12, wc.hInstance, NULL);
    CHECK(lv != NULL && g_lv_measure > 0, "LVS_OWNERDRAWFIXED did not send WM_MEASUREITEM");
    SendMessageW(lv, LVM_SETITEMCOUNT, 5, 0);
    DestroyWindow(lv);
    CHECK(g_lv_delall == 0, "LVS_OWNERDATA should not send LVN_DELETEALLITEMS on destroy (got %d)", g_lv_delall);

    /* MonthCal: time preservation, MCM_SETTODAY, GMR_DAYSTATE, MCS_MULTISELECT freeze, MCM_HITTEST */
    HWND mc = CreateWindowExW(0, MONTHCAL_CLASSW, NULL, WS_CHILD | WS_VISIBLE,
                              0, 0, 220, 180, host, (HMENU)13, wc.hInstance, NULL);
    CHECK(mc != NULL, "monthcal failed");
    SYSTEMTIME st = { 2024, 5, 3, 15, 13, 45, 22, 123 }, got = {0};
    CHECK(SendMessageW(mc, MCM_SETCURSEL, 0, (LPARAM)&st) != 0, "MCM_SETCURSEL failed");
    CHECK(SendMessageW(mc, MCM_GETCURSEL, 0, (LPARAM)&got) != 0, "MCM_GETCURSEL failed");
    CHECK(got.wHour == 13 && got.wMinute == 45 && got.wSecond == 22 && got.wMilliseconds == 123,
          "MCM_GETCURSEL lost time: %u:%u:%u.%u", got.wHour, got.wMinute, got.wSecond, got.wMilliseconds);
    SYSTEMTIME td = { 1752, 9, 0, 14, 7, 8, 9, 10 }, tdg = {0};
    SendMessageW(mc, MCM_SETTODAY, 0, (LPARAM)&td);
    SendMessageW(mc, MCM_GETTODAY, 0, (LPARAM)&tdg);
    CHECK(tdg.wYear == 1752 && tdg.wMonth == 9 && tdg.wDay == 14 && tdg.wHour == 7,
          "MCM_GETTODAY mismatch %u-%u-%u %u", tdg.wYear, tdg.wMonth, tdg.wDay, tdg.wHour);
    SetWindowLongW(mc, GWL_STYLE, GetWindowLongW(mc, GWL_STYLE) | MCS_MULTISELECT);
    CHECK((GetWindowLongW(mc, GWL_STYLE) & MCS_MULTISELECT) == 0, "MCS_MULTISELECT should be frozen after create");
    MCHITTESTINFO mhi = {0};
    mhi.cbSize = 4;
    CHECK(SendMessageW(mc, MCM_HITTEST, 0, (LPARAM)&mhi) == (LRESULT)(UINT)~0u, "invalid cbSize MCM_HITTEST should return ~0u");
    /* Review #6: MCM_SETTODAY with invalid month + Today click must not OOB */
    SYSTEMTIME bad_td = { 2024, 99, 0, 1, 0, 0, 0, 0 };
    SendMessageW(mc, MCM_SETTODAY, 0, (LPARAM)&bad_td);
    SendMessageW(mc, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(40, 170));
    SYSTEMTIME mr[2] = {0};
    CHECK(SendMessageW(mc, MCM_GETMONTHRANGE, GMR_VISIBLE, (LPARAM)mr) >= 1 && mr[0].wMonth >= 1 && mr[0].wMonth <= 12,
          "MCM_GETMONTHRANGE after invalid Today click gave month %u", mr[0].wMonth);
    DestroyWindow(mc);

    /* ImageList: vertical atlas in GetImageInfo + Remove(-1) + top-down DIB DrawIndirect */
    HIMAGELIST himl = ImageList_Create(4, 4, ILC_COLOR32 | ILC_MASK, 2, 4);
    CHECK(himl != NULL, "ImageList_Create failed");
    BITMAPINFO bi = {0};
    bi.bmiHeader.biSize = sizeof(BITMAPINFOHEADER);
    bi.bmiHeader.biWidth = 4;
    bi.bmiHeader.biHeight = -4;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    DWORD *src_bits = NULL, *dst_bits = NULL;
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP hsrc = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&src_bits, NULL, 0);
    HBITMAP hdst = CreateDIBSection(hdc, &bi, DIB_RGB_COLORS, (void **)&dst_bits, NULL, 0);
    CHECK(hsrc && hdst && src_bits && dst_bits, "CreateDIBSection failed");
    for (int y = 0; y < 4; y++)
        for (int x = 0; x < 4; x++)
            src_bits[y * 4 + x] = (y == 0) ? 0xFF112233u : 0xFF445566u;
    CHECK(ImageList_Add(himl, hsrc, NULL) == 0, "ImageList_Add 0 failed");
    CHECK(ImageList_Add(himl, hsrc, NULL) == 1, "ImageList_Add 1 failed");
    IMAGEINFO ii0 = {0}, ii1 = {0};
    CHECK(ImageList_GetImageInfo(himl, 0, &ii0) && ImageList_GetImageInfo(himl, 1, &ii1), "ImageList_GetImageInfo failed");
    CHECK(ii0.hbmImage == ii1.hbmImage && ii0.rcImage.top == 0 && ii0.rcImage.bottom == 4 &&
          ii1.rcImage.top == 4 && ii1.rcImage.bottom == 8,
          "vertical atlas mismatch: i0=(%ld..%ld) i1=(%ld..%ld)",
          ii0.rcImage.top, ii0.rcImage.bottom, ii1.rcImage.top, ii1.rcImage.bottom);

    memset(dst_bits, 0, 16 * sizeof(DWORD));
    HGDIOBJ old = SelectObject(hdc, hdst);
    IMAGELISTDRAWPARAMS dp = {0};
    dp.cbSize = sizeof dp;
    dp.himl = himl; dp.i = 0; dp.hdcDst = hdc; dp.cx = 4; dp.cy = 4;
    dp.rgbBk = CLR_NONE; dp.rgbFg = CLR_NONE; dp.fStyle = ILD_NORMAL;
    CHECK(ImageList_DrawIndirect(&dp), "ImageList_DrawIndirect failed");
    SelectObject(hdc, old);
    CHECK((dst_bits[0] & 0x00FFFFFFu) == 0x00112233u && (dst_bits[12] & 0x00FFFFFFu) == 0x00445566u,
          "top-down DIB DrawIndirect flipped: row0=0x%08lx row3=0x%08lx",
          (unsigned long)dst_bits[0], (unsigned long)dst_bits[12]);

    /* Review #1: 32bpp ImageList_AddMasked with magenta key preserves opaque black pixel */
    HIMAGELIST himl_k = ImageList_Create(4, 4, ILC_COLOR32 | ILC_MASK, 1, 1);
    for (int i = 0; i < 16; i++) src_bits[i] = 0x00FF00FFu; /* magenta key */
    src_bits[0] = 0x00000000u; /* opaque black pixel */
    src_bits[5] = 0x0000FF00u; /* opaque green pixel */
    CHECK(ImageList_AddMasked(himl_k, hsrc, RGB(255, 0, 255)) == 0, "AddMasked 32bpp failed");
    for (int i = 0; i < 16; i++) dst_bits[i] = 0x001122CCu;
    old = SelectObject(hdc, hdst);
    CHECK(ImageList_Draw(himl_k, 0, hdc, 0, 0, ILD_TRANSPARENT), "Draw 32bpp AddMasked failed");
    SelectObject(hdc, old);
    CHECK((dst_bits[0] & 0x00FFFFFFu) == 0x00000000u && (dst_bits[1] & 0x00FFFFFFu) == 0x001122CCu &&
          (dst_bits[5] & 0x00FFFFFFu) == 0x0000FF00u,
          "32bpp AddMasked black/key mismatch: p0=0x%08lx p1=0x%08lx p5=0x%08lx",
          (unsigned long)dst_bits[0], (unsigned long)dst_bits[1], (unsigned long)dst_bits[5]);

    /* Review #2: draw_one_dib32 respects SetViewportOrgEx and clipping */
    for (int i = 0; i < 16; i++) dst_bits[i] = 0x00AABBCCu;
    old = SelectObject(hdc, hdst);
    SetViewportOrgEx(hdc, 2, 1, NULL);
    IntersectClipRect(hdc, 0, 0, 1, 1); /* clips to device pixel (2, 1) only */
    CHECK(ImageList_Draw(himl, 0, hdc, 0, 0, ILD_NORMAL), "Draw with viewport org + clip failed");
    SelectClipRgn(hdc, NULL);
    SetViewportOrgEx(hdc, 0, 0, NULL);
    SelectObject(hdc, old);
    CHECK((dst_bits[1 * 4 + 2] & 0x00FFFFFFu) == 0x00112233u &&
          (dst_bits[0] & 0x00FFFFFFu) == 0x00AABBCCu &&
          (dst_bits[1 * 4 + 3] & 0x00FFFFFFu) == 0x00AABBCCu,
          "ViewportOrg/clip ignored: (2,1)=0x%08lx (0,0)=0x%08lx (3,1)=0x%08lx",
          (unsigned long)dst_bits[1 * 4 + 2], (unsigned long)dst_bits[0], (unsigned long)dst_bits[1 * 4 + 3]);
    ImageList_Destroy(himl_k);

    CHECK(ImageList_Remove(himl, -1), "ImageList_Remove(-1) failed");
    CHECK(ImageList_GetImageCount(himl) == 0, "ImageList count not 0 after Remove(-1)");
    DeleteObject(hsrc);
    DeleteObject(hdst);
    DeleteDC(hdc);
    ImageList_Destroy(himl);

    DestroyWindow(host);
    UnregisterClassW(L"W1334CtlHost", wc.hInstance);
}

int main(void)
{
    test_user32_metrics_activation_visibility();
    test_user32_class_scroll_dce_menu();
    test_comctl32_header_tooltips_status_listview_monthcal_imagelist();
    if (g_failures) {
        fprintf(stderr, "WAVE_1334_COMCTL32_QUARTZ_USER32_CLOSURE FAILED (%d failures)\n", g_failures);
        return 1;
    }
    printf("WAVE_1334_COMCTL32_QUARTZ_USER32_CLOSURE OK\n");
    return 0;
}
