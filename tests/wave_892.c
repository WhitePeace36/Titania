/*
 * tests/wave_892.c: Wave 892 combined comctl32 Wine conformance (Win11 10.0.26100) regressions.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <commoncontrols.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, " (gle=0x%lx)\n", (unsigned long)GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- 1. ImageList ---- */
static void test_imagelist(void)
{
    /* Negative cGrow must succeed and not crash */
    HIMAGELIST himl = ImageList_Create(16, 16, ILC_COLOR4 | ILC_MASK, 2, -20);
    CHECK(himl != NULL, "ImageList_Create(grow=-20) should succeed");
    if (himl) {
        int cx = 0, cy = 0;
        CHECK(ImageList_GetIconSize(himl, &cx, &cy) && cx == 16 && cy == 16, "GetIconSize");
        ImageList_Destroy(himl);
    }

    /* ILC_COLOR (0) defaults to ILC_COLOR4 */
    himl = ImageList_Create(16, 16, 0, 2, 2);
    CHECK(himl != NULL, "ImageList_Create(flags=0)");
    if (himl) {
        typedef DWORD (WINAPI *pfn_gf)(HIMAGELIST);
        pfn_gf pGetFlags = (pfn_gf)GetProcAddress(GetModuleHandleA("comctl32.dll"), "ImageList_GetFlags");
        if (pGetFlags) CHECK(pGetFlags(himl) == ILC_COLOR4, "flags=0 -> ILC_COLOR4, got 0x%lx", (unsigned long)pGetFlags(himl));
        ImageList_Destroy(himl);
    }

    /* Merge with empty/negative indices succeeds; BeginDrag negative index; SetDragCursorImage preserves hotspot */
    HIMAGELIST h1 = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 1, 1);
    HIMAGELIST h2 = ImageList_Create(12, 14, ILC_COLOR32 | ILC_MASK, 1, 1);
    CHECK(h1 && h2, "Create h1/h2");
    if (h1 && h2) {
        HIMAGELIST hm = ImageList_Merge(h1, -1, h2, 0, 0, 0);
        CHECK(hm != NULL, "ImageList_Merge empty/-1 should succeed");
        if (hm) ImageList_Destroy(hm);

        HDC dc = CreateCompatibleDC(NULL);
        BITMAPINFO bmi = {};
        bmi.bmiHeader.biSize = sizeof(bmi.bmiHeader);
        bmi.bmiHeader.biWidth = 16;
        bmi.bmiHeader.biHeight = 16;
        bmi.bmiHeader.biPlanes = 1;
        bmi.bmiHeader.biBitCount = 32;
        DWORD *bits = NULL;
        HBITMAP bmp1 = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        if (bits) bits[0] = 0x80112233u; /* non-zero alpha -> ILIF_ALPHA */
        int idx = ImageList_Add(h1, bmp1, NULL);
        CHECK(idx == 0, "Add alpha bmp");

        static const GUID kIID_IImageList = { 0x46eb5926, 0x582e, 0x4017, { 0x9f, 0xdf, 0xe8, 0x99, 0x8d, 0xaa, 0x09, 0x50 } };
        typedef HRESULT (WINAPI *pfn_qi)(HIMAGELIST, REFIID, void **);
        pfn_qi pQI = (pfn_qi)GetProcAddress(GetModuleHandleA("comctl32.dll"), "HIMAGELIST_QueryInterface");
        if (pQI) {
            IImageList *il = NULL;
            if (pQI(h1, &kIID_IImageList, (void **)&il) == S_OK && il) {
                DWORD fl = 0;
                CHECK(IImageList_GetItemFlags(il, 0, &fl) == S_OK && (fl & ILIF_ALPHA), "ILIF_ALPHA set");
                CHECK(IImageList_GetItemFlags(il, 99, &fl) == E_INVALIDARG, "GetItemFlags OOB E_INVALIDARG");
                CHECK(IImageList_GetItemFlags(il, 0, NULL) == E_INVALIDARG, "GetItemFlags NULL E_INVALIDARG");
                IMAGELISTDRAWPARAMS dp = {};
                dp.cbSize = sizeof(dp);
                dp.himl = h1;
                dp.i = 99;
                dp.hdcDst = dc;
                CHECK(IImageList_Draw(il, &dp) == E_INVALIDARG, "IImageList_Draw OOB E_INVALIDARG");
                IImageList_Release(il);
            }
        }

        CHECK(ImageList_BeginDrag(h1, -1, 0, 0), "BeginDrag(-1) succeeds");
        ImageList_EndDrag();

        bmi.bmiHeader.biWidth = 12;
        bmi.bmiHeader.biHeight = 14;
        HBITMAP bmp2 = CreateDIBSection(dc, &bmi, DIB_RGB_COLORS, (void **)&bits, NULL, 0);
        ImageList_Add(h2, bmp2, NULL);
        CHECK(ImageList_BeginDrag(h1, 0, 10, 7), "BeginDrag(0,10,7)");
        CHECK(ImageList_SetDragCursorImage(h2, 0, -5, 11), "SetDragCursorImage");
        POINT hot = { 0, 0 };
        HIMAGELIST drag = ImageList_GetDragImage(NULL, &hot);
        CHECK(drag != NULL && hot.x == 10 && hot.y == 7, "hotspot preserved (%ld,%ld)", hot.x, hot.y);
        ImageList_EndDrag();

        DeleteObject(bmp1);
        DeleteObject(bmp2);
        DeleteDC(dc);
    }
    if (h1) ImageList_Destroy(h1);
    if (h2) ImageList_Destroy(h2);
}

/* ---- 2. SysIPAddress32 ---- */
static void test_ipaddress(void)
{
    HWND h = CreateWindowExA(0, WC_IPADDRESSA, NULL, WS_BORDER | WS_VISIBLE, 0, 0, 120, 24, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindow SysIPAddress32");
    if (!h) return;

    char buf[32] = {};
    int n = GetWindowTextA(h, buf, sizeof(buf));
    CHECK(n == 7 && strcmp(buf, "0.0.0.0") == 0, "initial ip '%s' len=%d", buf, n);
    CHECK(SendMessageA(h, IPM_ISBLANK, 0, 0) == TRUE, "initially blank");

    CHECK(SendMessageA(h, IPM_SETADDRESS, 0, MAKEIPADDRESS(127, 0, 0, 1)) == 1, "IPM_SETADDRESS");
    n = GetWindowTextA(h, buf, sizeof(buf));
    CHECK(n == 9 && strcmp(buf, "127.0.0.1") == 0, "set ip '%s' len=%d", buf, n);
    DWORD addr = 0;
    CHECK(SendMessageA(h, IPM_GETADDRESS, 0, (LPARAM)&addr) == 4 && addr == MAKEIPADDRESS(127, 0, 0, 1), "IPM_GETADDRESS");

    CHECK(SendMessageA(h, IPM_CLEARADDRESS, 0, 0) != 0, "IPM_CLEARADDRESS");
    CHECK(SendMessageA(h, IPM_ISBLANK, 0, 0) == TRUE, "blank after clear");
    n = GetWindowTextA(h, buf, sizeof(buf));
    CHECK(n == 7 && strcmp(buf, "0.0.0.0") == 0, "cleared ip '%s'", buf);

    DestroyWindow(h);
}

/* ---- 3. SysDateTimePick32 ---- */
static void test_datetime(void)
{
    HWND h = CreateWindowExA(0, DATETIMEPICK_CLASSA, "ignored", DTS_SHOWNONE, 0, 0, 200, 24, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindow SysDateTimePick32");
    if (!h) return;

    CHECK(SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"abc") == CB_ERR, "WM_SETTEXT -> CB_ERR");
    CHECK(SendMessageA(h, DTM_SETFORMATA, 0, (LPARAM)"'hh' hh") == 1, "DTM_SETFORMATA");

    SYSTEMTIME st = {};
    st.wYear = 2009; st.wMonth = 10; st.wDay = 1; st.wDayOfWeek = 1; st.wHour = 0;
    CHECK(SendMessageA(h, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&st) == 1, "DTM_SETSYSTEMTIME");
    SYSTEMTIME got = {};
    CHECK(SendMessageA(h, DTM_GETSYSTEMTIME, 0, (LPARAM)&got) == GDT_VALID && got.wDayOfWeek == 4,
          "dow auto-computed=%u", got.wDayOfWeek);

    char txt[64] = {};
    GetWindowTextA(h, txt, sizeof(txt));
    CHECK(strcmp(txt, "hh 12") == 0, "formatted text '%s'", txt);

    CHECK(SendMessageA(h, DTM_SETSYSTEMTIME, GDT_NONE, 0) == 1, "GDT_NONE");
    CHECK(SendMessageA(h, DTM_GETSYSTEMTIME, 0, (LPARAM)&got) == GDT_NONE, "GET -> GDT_NONE");

    COLORREF prev = (COLORREF)SendMessageA(h, DTM_SETMCCOLOR, MCSC_BACKGROUND, RGB(10, 20, 30));
    CHECK(prev != (COLORREF)~0u, "DTM_SETMCCOLOR prev");
    CHECK((COLORREF)SendMessageA(h, DTM_GETMCCOLOR, MCSC_BACKGROUND, 0) == RGB(10, 20, 30), "DTM_GETMCCOLOR");

    SIZE sz = {};
    CHECK(SendMessageA(h, DTM_GETIDEALSIZE, 0, (LPARAM)&sz) == TRUE && sz.cx > 0 && sz.cy > 0, "DTM_GETIDEALSIZE");

    /* DTS_SHOWNONE cannot be cleared after creation */
    SetWindowLongA(h, GWL_STYLE, GetWindowLongA(h, GWL_STYLE) & ~DTS_SHOWNONE);
    CHECK((GetWindowLongA(h, GWL_STYLE) & DTS_SHOWNONE) != 0, "DTS_SHOWNONE immutable");

    DestroyWindow(h);
}

/* ---- 4. Tooltips, Trackbar, UpDown, Tab, MonthCal ---- */
static void test_small_controls(HWND parent)
{
    /* Tooltips: style strip, tab stripping, ANSI 80 vs Wide full, TTS_BALLOON adjust */
    HWND tt = CreateWindowExA(0, TOOLTIPS_CLASSA, NULL, 0x7fffffff | WS_POPUP, 0, 0, 100, 50, parent, NULL, NULL, NULL);
    CHECK(tt != NULL, "Create tooltips");
    if (tt) {
        DWORD st = GetWindowLongA(tt, GWL_STYLE);
        CHECK(!(st & (WS_CHILD | WS_MAXIMIZE | WS_BORDER | WS_DLGFRAME)), "tooltip style stripped 0x%lx", (unsigned long)st);
        DestroyWindow(tt);
    }
    tt = CreateWindowExW(0, TOOLTIPS_CLASSW, NULL, 0, 0, 0, 100, 50, parent, NULL, NULL, NULL);
    if (tt) {
        TTTOOLINFOA tia = {};
        tia.cbSize = TTTOOLINFOA_V2_SIZE;
        tia.uId = 1;
        tia.lpszText = (LPSTR)"hello\tctrl+h";
        CHECK(SendMessageA(tt, TTM_ADDTOOLA, 0, (LPARAM)&tia) != 0, "TTM_ADDTOOLA");
        char out[64] = {};
        tia.lpszText = out;
        SendMessageA(tt, TTM_GETTEXTA, 0, (LPARAM)&tia);
        CHECK(strcmp(out, "hello") == 0, "tab stripped: '%s'", out);
        SetWindowLongA(tt, GWL_STYLE, GetWindowLongA(tt, GWL_STYLE) | TTS_NOPREFIX);
        SendMessageA(tt, TTM_GETTEXTA, 0, (LPARAM)&tia);
        CHECK(strcmp(out, "hello\tctrl+h") == 0, "TTS_NOPREFIX preserves tab: '%s'", out);

        TTTOOLINFOW tiw = {};
        WCHAR longw[120];
        for (int i = 0; i < 110; i++) longw[i] = L'A';
        longw[110] = 0;
        tiw.cbSize = TTTOOLINFOW_V2_SIZE;
        tiw.uId = 2;
        tiw.lpszText = longw;
        CHECK(SendMessageW(tt, TTM_ADDTOOLW, 0, (LPARAM)&tiw) != 0, "TTM_ADDTOOLW long");
        WCHAR outw[128] = {};
        tiw.lpszText = outw;
        SendMessageW(tt, TTM_GETTEXTW, 0, (LPARAM)&tiw);
        CHECK(lstrlenW(outw) == 110, "Wide TTM_GETTEXTW not truncated (%d)", lstrlenW(outw));
        DestroyWindow(tt);
    }

    /* Trackbar: TBS_FIXEDLENGTH survives WM_SIZE */
    HWND tb = CreateWindowExA(0, TRACKBAR_CLASSA, "", WS_CHILD | TBS_FIXEDLENGTH, 0, 0, 100, 40, parent, NULL, NULL, NULL);
    if (tb) {
        SendMessageA(tb, TBM_SETTHUMBLENGTH, 20, 0);
        SendMessageA(tb, WM_SIZE, 0, MAKELPARAM(50, 50));
        CHECK(SendMessageA(tb, TBM_GETTHUMBLENGTH, 0, 0) == 20, "TBM_GETTHUMBLENGTH preserved");
        DestroyWindow(tb);
    }

    /* UpDown: buddy Edit read via WM_GETTEXT with inverted range */
    HWND ed = CreateWindowExA(0, "Edit", "50", WS_CHILD | WS_VISIBLE, 0, 0, 60, 20, parent, NULL, NULL, NULL);
    HWND ud = CreateWindowExA(0, UPDOWN_CLASSA, "", WS_CHILD | UDS_SETBUDDYINT | UDS_ALIGNRIGHT, 0, 0, 20, 20, parent, NULL, NULL, NULL);
    if (ed && ud) {
        SendMessageA(ud, UDM_SETBUDDY, (WPARAM)ed, 0);
        SendMessageA(ud, UDM_SETRANGE, 0, MAKELONG(1, 40));
        SendMessageA(ud, UDM_SETPOS, 0, MAKELONG(0, 0));
        LRESULT gp = SendMessageA(ud, UDM_GETPOS, 0, 0);
        CHECK(LOWORD(gp) == 1 && HIWORD(gp) == 0, "UDM_GETPOS got (%u,%u)", LOWORD(gp), HIWORD(gp));
    }
    if (ud) DestroyWindow(ud);
    if (ed) DestroyWindow(ed);

    /* Tab: TCIS_BUTTONPRESSED synced on focus/sel */
    HWND tc = CreateWindowExA(0, WC_TABCONTROLA, "", WS_CHILD, 0, 0, 200, 60, parent, NULL, NULL, NULL);
    if (tc) {
        TCITEMA ti = {};
        ti.mask = TCIF_TEXT;
        ti.pszText = (LPSTR)"T0";
        SendMessageA(tc, TCM_INSERTITEMA, 0, (LPARAM)&ti);
        ti.pszText = (LPSTR)"T1";
        SendMessageA(tc, TCM_INSERTITEMA, 1, (LPARAM)&ti);
        SendMessageA(tc, TCM_SETCURFOCUS, 1, 0);
        TCITEMA gi = {};
        gi.mask = TCIF_STATE;
        gi.dwStateMask = TCIS_BUTTONPRESSED;
        SendMessageA(tc, TCM_GETITEMA, 1, (LPARAM)&gi);
        CHECK((gi.dwState & TCIS_BUTTONPRESSED) != 0, "Tab 1 pressed");
        SendMessageA(tc, TCM_SETCURSEL, (WPARAM)-1, 0);
        CHECK(SendMessageA(tc, TCM_GETCURSEL, 0, 0) == -1, "TCM_SETCURSEL(-1) clears");
        DestroyWindow(tc);
    }

    /* MonthCal: MCM_SETRANGE fixes invalid time in-place and allows min > max */
    HWND mc = CreateWindowExA(0, MONTHCAL_CLASSA, "", WS_CHILD, 0, 0, 220, 180, parent, NULL, NULL, NULL);
    if (mc) {
        SYSTEMTIME st[2] = {}, today = {};
        SendMessageA(mc, MCM_GETTODAY, 0, (LPARAM)&today);
        st[0] = today; st[1] = today;
        st[1].wHour = st[1].wMinute = st[1].wSecond = 70;
        st[1].wMilliseconds = 1200;
        CHECK(SendMessageA(mc, MCM_SETRANGE, GDTR_MAX, (LPARAM)st) != 0, "MCM_SETRANGE bad time");
        CHECK(st[1].wHour == today.wHour && st[1].wMilliseconds == 1200, "MCM_SETRANGE wrote back today time");
        st[0].wYear = 2026; st[0].wMonth = 5; st[0].wDay = 20;
        st[1] = st[0]; st[1].wMonth = 4;
        CHECK(SendMessageA(mc, MCM_SETRANGE, GDTR_MIN | GDTR_MAX, (LPARAM)st) != 0, "MCM_SETRANGE min>max succeeds");
        DestroyWindow(mc);
    }
}

/* ---- 5. Header, Toolbar, TreeView, ListView ---- */
static int g_lv_changing = 0, g_lv_changed = 0, g_lv_cachehint = 0;
static LRESULT CALLBACK host_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == LVN_ITEMCHANGING) g_lv_changing++;
        if (nm->code == LVN_ITEMCHANGED) g_lv_changed++;
        if (nm->code == LVN_ODCACHEHINT) g_lv_cachehint++;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_big_controls(HWND parent)
{
    /* Header: zero-mask rejected, auto HDF_STRING, HDM_SETORDERARRAY, filter timeout, hot divider, OBJID */
    HWND hd = CreateWindowExA(0, WC_HEADERA, "", WS_CHILD, 0, 0, 200, 30, parent, NULL, NULL, NULL);
    if (hd) {
        CHECK(SendMessageA(hd, WM_GETOBJECT, 0, OBJID_QUERYCLASSNAMEIDX) == 0x10011, "Header OBJID 0x10011");
        HDITEMA hi = {};
        CHECK(SendMessageA(hd, HDM_INSERTITEMA, 0, (LPARAM)&hi) == -1, "zero mask rejected");
        hi.mask = HDI_TEXT;
        hi.pszText = (LPSTR)"C0";
        hi.cxy = 55;
        hi.lParam = 0x1234;
        hi.fmt = HDF_CENTER;
        CHECK(SendMessageA(hd, HDM_INSERTITEMA, 0, (LPARAM)&hi) == 0, "insert C0");
        HDITEMA r = {};
        r.mask = HDI_WIDTH | HDI_LPARAM | HDI_FORMAT;
        SendMessageA(hd, HDM_GETITEMA, 0, (LPARAM)&r);
        CHECK(r.cxy == 55 && r.lParam == 0x1234 && r.fmt == (HDF_CENTER | HDF_STRING), "auto fields & HDF_STRING");
        hi.pszText = (LPSTR)"C1"; SendMessageA(hd, HDM_INSERTITEMA, 1, (LPARAM)&hi);
        hi.pszText = (LPSTR)"C2"; SendMessageA(hd, HDM_INSERTITEMA, 2, (LPARAM)&hi);
        int ord[3] = { 1, 0, 2 };
        CHECK(SendMessageA(hd, HDM_SETORDERARRAY, 3, (LPARAM)ord) == TRUE, "SETORDERARRAY valid");
        int bad[3] = { 3, 0, 1 };
        CHECK(SendMessageA(hd, HDM_SETORDERARRAY, 3, (LPARAM)bad) == TRUE, "SETORDERARRAY OOB succeeds");
        int out[3] = {};
        SendMessageA(hd, HDM_GETORDERARRAY, 3, (LPARAM)out);
        CHECK(out[0] == 0 && out[1] == 2 && out[2] == 1, "SETORDERARRAY (1,0,2)->(3,0,1)=(0,2,1), got (%d,%d,%d)", out[0], out[1], out[2]);
        CHECK(SendMessageA(hd, HDM_SETHOTDIVIDER, FALSE, 100) == 100, "HDM_SETHOTDIVIDER");
        CHECK(SendMessageA(hd, HDM_SETFILTERCHANGETIMEOUT, 0, 0) == 1000, "HDM_SETFILTERCHANGETIMEOUT default");
        CHECK(SendMessageA(hd, HDM_SETFILTERCHANGETIMEOUT, 0, 250) == 1000, "HDM_SETFILTERCHANGETIMEOUT set");
        CHECK(SendMessageA(hd, HDM_SETFILTERCHANGETIMEOUT, 0, 0) == 250, "HDM_SETFILTERCHANGETIMEOUT get");
        DestroyWindow(hd);
    }

    /* Toolbar: TB_SETBUTTONSIZE clamping + TBSTYLE_FLAT style change preserves top_margin */
    HWND tb = CreateWindowExA(0, TOOLBARCLASSNAMEA, "", WS_CHILD, 0, 0, 200, 40, parent, NULL, NULL, NULL);
    if (tb) {
        SendMessageA(tb, TB_BUTTONSTRUCTSIZE, sizeof(TBBUTTON), 0);
        TBBUTTON btn = { 0, 1, TBSTATE_ENABLED, BTNS_BUTTON, {0}, 0, -1 };
        SendMessageA(tb, TB_ADDBUTTONSA, 1, (LPARAM)&btn);
        SendMessageA(tb, TB_SETBUTTONSIZE, 0, MAKELONG(3, 3));
        LRESULT sz = SendMessageA(tb, TB_GETBUTTONSIZE, 0, 0);
        CHECK(LOWORD(sz) == 23 && HIWORD(sz) == 22, "TB_SETBUTTONSIZE clamped (%u,%u)", LOWORD(sz), HIWORD(sz));
        SetWindowLongA(tb, GWL_STYLE, GetWindowLongA(tb, GWL_STYLE) | TBSTYLE_FLAT);
        RECT rc = {};
        SendMessageA(tb, TB_GETITEMRECT, 0, (LPARAM)&rc);
        CHECK(rc.top == 2, "TBSTYLE_FLAT toggle preserves top=2, got %ld", rc.top);
        DestroyWindow(tb);
    }

    /* TreeView: tooltips lifecycle & scroll time */
    HWND tv = CreateWindowExA(0, WC_TREEVIEWA, "", WS_CHILD, 0, 0, 120, 120, parent, NULL, NULL, NULL);
    if (tv) {
        HWND tip = (HWND)SendMessageA(tv, TVM_GETTOOLTIPS, 0, 0);
        CHECK(IsWindow(tip), "TreeView creates tooltip by default");
        SetWindowLongA(tv, GWL_STYLE, GetWindowLongA(tv, GWL_STYLE) | TVS_NOTOOLTIPS);
        CHECK(!IsWindow(tip) && SendMessageA(tv, TVM_GETTOOLTIPS, 0, 0) == 0, "TVS_NOTOOLTIPS destroys tooltip");
        CHECK(SendMessageA(tv, TVM_SETSCROLLTIME, 20, 0) == 100, "TVM_SETSCROLLTIME old=100");
        CHECK(SendMessageA(tv, TVM_GETSCROLLTIME, 0, 0) == 20, "TVM_GETSCROLLTIME=20");
        DestroyWindow(tv);
    }

    /* ListView: LVS_OWNERDATA skips LVN_ITEMCHANGING & sends LVN_ODCACHEHINT on deselect-all */
    HWND lv = CreateWindowExA(0, WC_LISTVIEWA, "", WS_CHILD | LVS_REPORT | LVS_OWNERDATA, 0, 0, 200, 100, parent, NULL, NULL, NULL);
    if (lv) {
        SendMessageA(lv, LVM_SETITEMCOUNT, 10, 0);
        g_lv_changing = g_lv_changed = g_lv_cachehint = 0;
        LVITEMA it = {};
        it.stateMask = LVIS_SELECTED;
        it.state = LVIS_SELECTED;
        SendMessageA(lv, LVM_SETITEMSTATE, 0, (LPARAM)&it);
        CHECK(g_lv_changing == 0 && g_lv_changed == 1, "ownerdata single select changing=%d changed=%d", g_lv_changing, g_lv_changed);
        g_lv_changing = g_lv_changed = g_lv_cachehint = 0;
        it.state = 0;
        SendMessageA(lv, LVM_SETITEMSTATE, (WPARAM)-1, (LPARAM)&it);
        CHECK(g_lv_changing == 0 && g_lv_cachehint == 1 && g_lv_changed == 1,
              "ownerdata deselect-all changing=%d cachehint=%d changed=%d", g_lv_changing, g_lv_cachehint, g_lv_changed);
        DestroyWindow(lv);
    }
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), 0xFFFF };
    InitCommonControlsEx(&icc);

    WNDCLASSA wc = {};
    wc.lpfnWndProc = host_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "Wave892Host";
    RegisterClassA(&wc);
    HWND parent = CreateWindowExA(0, "Wave892Host", "W892", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
    CHECK(parent != NULL, "Create host window");

    test_imagelist();
    test_ipaddress();
    test_datetime();
    if (parent) {
        test_small_controls(parent);
        test_big_controls(parent);
        DestroyWindow(parent);
    }

    if (g_fail) {
        fprintf(stderr, "WAVE_892 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("WAVE_892 OK\n");
    return 0;
}
