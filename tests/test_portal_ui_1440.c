/*
 * B28-PORTAL-DIALOGS-UI regression tests:
 *   ui         - CONST-7 (LVKF_ALT/CONTROL/SHIFT in NMITEMACTIVATE.uKeyFlags),
 *                LV1269-1 (icon-view ListView SB_VERT scroll range on insert/setitempos/arrange),
 *                OOM-4 (large clipboard text conversion directly into HGLOBAL, clean NULL+ERROR_NOT_ENOUGH_MEMORY on OOM).
 *   portal     - CM-5 (WM_QUIT preserved and cancels file dialog cleanly),
 *                WAIT-1 (portal crash while file dialog open returns cancelled & re-enables owner).
 *   screencast - WAIT-2 (async non-blocking GraphicsCaptureSession.StartCapture, UI messages pumped during picker,
 *                no 15s drop while portal alive, Close/Release/portal-crash wake & close cleanly).
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>
#include <windows.h>
#include <commdlg.h>
#include <commctrl.h>

static int fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s (", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf(")\n"); \
        fflush(stdout); \
        fails++; \
    } \
} while (0)

/* ================================================================ 1. CONST-7 + LV1269-1 + OOM-4 (ui) */

static UINT g_last_click_flags;
static UINT g_last_act_flags;
static int  g_click_cnt;
static int  g_act_cnt;

static LRESULT CALLBACK host_wndproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && lp) {
        NMHDR *nh = (NMHDR *)lp;
        if (nh->code == NM_CLICK) {
            NMITEMACTIVATE *na = (NMITEMACTIVATE *)lp;
            g_last_click_flags = na->uKeyFlags;
            g_click_cnt++;
        } else if (nh->code == LVN_ITEMACTIVATE) {
            NMITEMACTIVATE *na = (NMITEMACTIVATE *)lp;
            g_last_act_flags = na->uKeyFlags;
            g_act_cnt++;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static HWND make_host(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = host_wndproc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtPortalUi1440Host";
    RegisterClassW(&wc);
    return CreateWindowExW(0, wc.lpszClassName, L"host", WS_OVERLAPPEDWINDOW,
                           0, 0, 400, 300, NULL, NULL, wc.hInstance, NULL);
}

static void test_const7_lvkf(HWND host)
{
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | LVS_REPORT,
                              0, 0, 300, 200, host, (HMENU)(INT_PTR)101, NULL, NULL);
    CHECK(lv != NULL, "create report listview");
    if (!lv) return;

    LVCOLUMNW col = { 0 };
    col.mask = LVCF_TEXT | LVCF_WIDTH;
    col.cx = 120;
    col.pszText = (LPWSTR)L"Col0";
    SendMessageW(lv, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);

    LVITEMW it = { 0 };
    it.mask = LVIF_TEXT | LVIF_STATE;
    it.iItem = 0;
    it.pszText = (LPWSTR)L"Item0";
    it.state = LVIS_FOCUSED | LVIS_SELECTED;
    it.stateMask = LVIS_FOCUSED | LVIS_SELECTED;
    CHECK(SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "insert item0");

    RECT rc = { 0 };
    rc.left = LVIR_BOUNDS;
    CHECK(SendMessageW(lv, LVM_GETITEMRECT, 0, (LPARAM)&rc) != 0, "get item0 rect");
    LPARAM pt_lp = MAKELPARAM((rc.left + rc.right) / 2, (rc.top + rc.bottom) / 2);

    BYTE orig_ks[256], ks[256];
    GetKeyboardState(orig_ks);

    /* None held -> 0 */
    memset(ks, 0, sizeof ks);
    SetKeyboardState(ks);
    g_click_cnt = g_act_cnt = 0;
    g_last_click_flags = g_last_act_flags = 0xDEAD;
    SendMessageW(lv, WM_LBUTTONDOWN, 0, pt_lp);
    SendMessageW(lv, WM_LBUTTONUP, 0, pt_lp);
    SendMessageW(lv, WM_KEYDOWN, VK_RETURN, 0);
    CHECK(g_click_cnt == 1 && g_last_click_flags == 0, "none click flags=0x%x want 0", g_last_click_flags);
    CHECK(g_act_cnt == 1 && g_last_act_flags == 0, "none act flags=0x%x want 0", g_last_act_flags);

    /* Alt held -> LVKF_ALT (0x0001) */
    memset(ks, 0, sizeof ks);
    ks[VK_MENU] = 0x80;
    SetKeyboardState(ks);
    g_click_cnt = g_act_cnt = 0;
    g_last_click_flags = g_last_act_flags = 0xDEAD;
    SendMessageW(lv, WM_LBUTTONDOWN, 0, pt_lp);
    SendMessageW(lv, WM_LBUTTONUP, 0, pt_lp);
    SendMessageW(lv, WM_KEYDOWN, VK_RETURN, 0);
    CHECK(g_click_cnt == 1 && g_last_click_flags == LVKF_ALT, "alt click flags=0x%x want 0x%x", g_last_click_flags, LVKF_ALT);
    CHECK(g_act_cnt == 1 && g_last_act_flags == LVKF_ALT, "alt act flags=0x%x want 0x%x", g_last_act_flags, LVKF_ALT);

    /* Ctrl held -> LVKF_CONTROL (0x0002) */
    memset(ks, 0, sizeof ks);
    ks[VK_CONTROL] = 0x80;
    SetKeyboardState(ks);
    g_click_cnt = g_act_cnt = 0;
    g_last_click_flags = g_last_act_flags = 0xDEAD;
    SendMessageW(lv, WM_LBUTTONDOWN, 0, pt_lp);
    SendMessageW(lv, WM_LBUTTONUP, 0, pt_lp);
    SendMessageW(lv, WM_KEYDOWN, VK_RETURN, 0);
    CHECK(g_click_cnt == 1 && g_last_click_flags == LVKF_CONTROL, "ctrl click flags=0x%x want 0x%x", g_last_click_flags, LVKF_CONTROL);
    CHECK(g_act_cnt == 1 && g_last_act_flags == LVKF_CONTROL, "ctrl act flags=0x%x want 0x%x", g_last_act_flags, LVKF_CONTROL);

    /* Shift held -> LVKF_SHIFT (0x0004) */
    memset(ks, 0, sizeof ks);
    ks[VK_SHIFT] = 0x80;
    SetKeyboardState(ks);
    g_click_cnt = g_act_cnt = 0;
    g_last_click_flags = g_last_act_flags = 0xDEAD;
    SendMessageW(lv, WM_LBUTTONDOWN, 0, pt_lp);
    SendMessageW(lv, WM_LBUTTONUP, 0, pt_lp);
    SendMessageW(lv, WM_KEYDOWN, VK_RETURN, 0);
    CHECK(g_click_cnt == 1 && g_last_click_flags == LVKF_SHIFT, "shift click flags=0x%x want 0x%x", g_last_click_flags, LVKF_SHIFT);
    CHECK(g_act_cnt == 1 && g_last_act_flags == LVKF_SHIFT, "shift act flags=0x%x want 0x%x", g_last_act_flags, LVKF_SHIFT);

    /* All three held -> LVKF_ALT | LVKF_CONTROL | LVKF_SHIFT (0x0007) */
    memset(ks, 0, sizeof ks);
    ks[VK_MENU] = 0x80;
    ks[VK_CONTROL] = 0x80;
    ks[VK_SHIFT] = 0x80;
    SetKeyboardState(ks);
    g_click_cnt = g_act_cnt = 0;
    g_last_click_flags = g_last_act_flags = 0xDEAD;
    SendMessageW(lv, WM_LBUTTONDOWN, 0, pt_lp);
    SendMessageW(lv, WM_LBUTTONUP, 0, pt_lp);
    SendMessageW(lv, WM_LBUTTONDBLCLK, 0, pt_lp);
    CHECK(g_click_cnt == 1 && g_last_click_flags == (LVKF_ALT | LVKF_CONTROL | LVKF_SHIFT),
          "all click flags=0x%x want 0x7", g_last_click_flags);
    CHECK(g_act_cnt == 1 && g_last_act_flags == (LVKF_ALT | LVKF_CONTROL | LVKF_SHIFT),
          "all dblclk act flags=0x%x want 0x7", g_last_act_flags);

    SetKeyboardState(orig_ks);
    DestroyWindow(lv);
}

static void test_lv1269_icon_scroll(HWND host)
{
    const DWORD styles[2] = { LVS_ICON, LVS_SMALLICON };
    const char *names[2] = { "LVS_ICON", "LVS_SMALLICON" };
    for (int s = 0; s < 2; s++) {
        HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"",
                                  WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | styles[s],
                                  0, 0, 320, 240, host, (HMENU)(INT_PTR)(200 + s), NULL, NULL);
        CHECK(lv != NULL, "create %s", names[s]);
        if (!lv) continue;
        WCHAR txt[32];
        LVITEMW it = { 0 };
        it.mask = LVIF_TEXT;
        it.pszText = txt;
        for (int i = 0; i < 600; i++) {
            swprintf(txt, 32, L"it_%04d", i);
            it.iItem = i;
            SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        }
        SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_PAGE | SIF_POS, 0, 0, 0, 0, 0 };
        CHECK(GetScrollInfo(lv, SB_VERT, &si) && si.nMax > 1000, "%s insert SB_VERT nMax=%d", names[s], si.nMax);
        int grid_max = si.nMax;

        POINT p = { 10, 60000 };
        CHECK(SendMessageW(lv, LVM_SETITEMPOSITION32, 0, (LPARAM)&p) != 0, "%s setitempos32", names[s]);
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        CHECK(GetScrollInfo(lv, SB_VERT, &si) && si.nMax >= 60000, "%s placed SB_VERT nMax=%d", names[s], si.nMax);

        CHECK(SendMessageW(lv, LVM_ARRANGE, LVA_DEFAULT, 0) != 0, "%s arrange", names[s]);
        si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
        CHECK(GetScrollInfo(lv, SB_VERT, &si) && si.nMax == grid_max, "%s post-arrange nMax=%d want=%d", names[s], si.nMax, grid_max);
        DestroyWindow(lv);
    }

    /* Ensure LVS_LIST LVM_GETCOUNTPERPAGE stays stable after LVM_INSERTITEM (Wave 1370) */
    HWND lvl = CreateWindowExW(0, WC_LISTVIEWW, L"",
                               WS_CHILD | WS_VISIBLE | LVS_LIST,
                               0, 0, 150, 150, host, (HMENU)(INT_PTR)205, NULL, NULL);
    CHECK(lvl != NULL, "create LVS_LIST");
    if (lvl) {
        int cpp0 = (int)SendMessageW(lvl, LVM_GETCOUNTPERPAGE, 0, 0);
        LVITEMW it = { 0 };
        it.mask = LVIF_TEXT;
        it.pszText = (LPWSTR)L"item0";
        CHECK(SendMessageW(lvl, LVM_INSERTITEMW, 0, (LPARAM)&it) == 0, "list insert0");
        int cpp1 = (int)SendMessageW(lvl, LVM_GETCOUNTPERPAGE, 0, 0);
        CHECK(cpp0 > 0 && cpp1 == cpp0, "LVS_LIST cpp0=%d cpp1=%d", cpp0, cpp1);
        DestroyWindow(lvl);
    }
}

static void test_oom4_clipboard(HWND host)
{
    /* Round-trip conversions for empty, small, and multi-MB text (both arches) */
    const size_t small_n = 256 * 1024;
    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, small_n + 1);
    CHECK(hg != NULL, "alloc 256KB CF_TEXT");
    if (hg) {
        char *p = (char *)GlobalLock(hg);
        memset(p, 'B', small_n);
        p[0] = 'X';
        p[small_n - 1] = 'Z';
        p[small_n] = 0;
        GlobalUnlock(hg);
        CHECK(OpenClipboard(host), "open clip small");
        CHECK(EmptyClipboard(), "empty clip small");
        CHECK(SetClipboardData(CF_TEXT, hg) != NULL, "set CF_TEXT small");
        CHECK(CloseClipboard(), "close clip small");

        CHECK(OpenClipboard(host), "reopen clip small");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "synth CF_UNICODETEXT small");
        if (hu) {
            WCHAR *wp = (WCHAR *)GlobalLock(hu);
            CHECK(wp && wp[0] == L'X' && wp[small_n - 1] == L'Z' && wp[small_n] == 0, "synth u16 content");
            GlobalUnlock(hu);
        }
        HANDLE ho = GetClipboardData(CF_OEMTEXT);
        CHECK(ho != NULL, "synth CF_OEMTEXT small");
        if (ho) {
            char *op = (char *)GlobalLock(ho);
            CHECK(op && op[0] == 'X' && op[small_n - 1] == 'Z' && op[small_n] == 0, "synth oem content");
            GlobalUnlock(ho);
        }
        EmptyClipboard();
        CloseClipboard();
    }

    /* Empty string round-trip */
    {
        HGLOBAL he = GlobalAlloc(GMEM_MOVEABLE, 1);
        char *p = (char *)GlobalLock(he);
        p[0] = 0;
        GlobalUnlock(he);
        CHECK(OpenClipboard(host) && EmptyClipboard() && SetClipboardData(CF_TEXT, he) != NULL && CloseClipboard(), "empty str set");
        CHECK(OpenClipboard(host), "empty str open");
        HANDLE hu = GetClipboardData(CF_UNICODETEXT);
        CHECK(hu != NULL, "empty str u16");
        if (hu) {
            WCHAR *wp = (WCHAR *)GlobalLock(hu);
            CHECK(wp && wp[0] == 0, "empty str u16 NUL");
            GlobalUnlock(hu);
        }
        EmptyClipboard();
        CloseClipboard();
    }

    /* Reverse CF_UNICODETEXT -> CF_TEXT */
    {
        const size_t wn = 64 * 1024;
        HGLOBAL hw = GlobalAlloc(GMEM_MOVEABLE, (wn + 1) * sizeof(WCHAR));
        WCHAR *wp = (WCHAR *)GlobalLock(hw);
        for (size_t i = 0; i < wn; i++) wp[i] = L'M';
        wp[0] = L'Q'; wp[wn - 1] = L'R'; wp[wn] = 0;
        GlobalUnlock(hw);
        CHECK(OpenClipboard(host) && EmptyClipboard() && SetClipboardData(CF_UNICODETEXT, hw) != NULL && CloseClipboard(), "set u16");
        CHECK(OpenClipboard(host), "open u16");
        HANDLE ha = GetClipboardData(CF_TEXT);
        CHECK(ha != NULL, "synth CF_TEXT from u16");
        if (ha) {
            char *ap = (char *)GlobalLock(ha);
            CHECK(ap && ap[0] == 'Q' && ap[wn - 1] == 'R' && ap[wn] == 0, "synth ansi content");
            GlobalUnlock(ha);
        }
        EmptyClipboard();
        CloseClipboard();
    }

#if !defined(_WIN64)
    /* i386 low address-space OOM-4 test: 20 MB CF_TEXT -> CF_UNICODETEXT (40 MB) must return NULL + ERROR_NOT_ENOUGH_MEMORY, never abort! */
    {
        const size_t big_n = 20u * 1024u * 1024u;
        HGLOBAL hb = GlobalAlloc(GMEM_MOVEABLE, big_n + 1);
        CHECK(hb != NULL, "i386 alloc 20MB CF_TEXT");
        if (hb) {
            char *p = (char *)GlobalLock(hb);
            memset(p, 'A', big_n);
            p[0] = 'S';
            p[big_n - 1] = 'E';
            p[big_n] = 0;
            GlobalUnlock(hb);
            CHECK(OpenClipboard(host) && EmptyClipboard() && SetClipboardData(CF_TEXT, hb) != NULL && CloseClipboard(),
                  "i386 set+close 20MB CF_TEXT");

            /* Reserve every contiguous free VA block >= 16 MB so 40 MB CF_UNICODETEXT cannot fit */
            void *res[256];
            int nres = 0;
            for (size_t blk = 256u << 20; blk >= (16u << 20); blk >>= 1) {
                while (nres < 256) {
                    void *q = VirtualAlloc(NULL, blk, MEM_RESERVE, PAGE_NOACCESS);
                    if (!q) break;
                    res[nres++] = q;
                }
            }
            CHECK(nres > 0, "reserved i386 VA blocks=%d", nres);

            CHECK(OpenClipboard(host), "i386 open under OOM");
            SetLastError(0);
            HANDLE hu = GetClipboardData(CF_UNICODETEXT);
            DWORD err_u = GetLastError();
            CHECK(hu == NULL && err_u == ERROR_NOT_ENOUGH_MEMORY,
                  "i386 20MB->u16 OOM h=%p err=%lu (want NULL, 8)", hu, (unsigned long)err_u);

            SetLastError(0);
            HANDLE ho = GetClipboardData(CF_OEMTEXT);
            DWORD err_o = GetLastError();
            CHECK(ho == NULL && err_o == ERROR_NOT_ENOUGH_MEMORY,
                  "i386 20MB->oem OOM h=%p err=%lu (want NULL, 8)", ho, (unsigned long)err_o);
            CloseClipboard();

            /* Release reserved VA and verify synthesis succeeds cleanly */
            for (int i = 0; i < nres; i++) VirtualFree(res[i], 0, MEM_RELEASE);

            CHECK(OpenClipboard(host), "i386 open after VA free");
            HANDLE hu2 = GetClipboardData(CF_UNICODETEXT);
            CHECK(hu2 != NULL, "i386 20MB->u16 after VA free");
            if (hu2) {
                WCHAR *wp = (WCHAR *)GlobalLock(hu2);
                CHECK(wp && wp[0] == L'S' && wp[big_n - 1] == L'E' && wp[big_n] == 0, "i386 20MB u16 ends");
                GlobalUnlock(hu2);
            }
            EmptyClipboard();
            CloseClipboard();
        }
    }
#endif
}

/* ================================================================ 2. CM-5 + WAIT-1 (portal) */

static LRESULT CALLBACK portal_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_TIMER && wp == 77) {
        KillTimer(h, 77);
        PostQuitMessage(0x1234);
        return 0;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static DWORD WINAPI hang_watchdog(void *arg)
{
    HANDLE ev = (HANDLE)arg;
    if (WaitForSingleObject(ev, 2500) == WAIT_TIMEOUT) {
        printf("FAIL: portal dialog hung past 2500ms watchdog!\n");
        fflush(stdout);
        ExitProcess(2);
    }
    return 0;
}

static void test_portal_cm5_wait1(void)
{
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = portal_owner_proc;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TtPortalOwner1440";
    RegisterClassW(&wc);
    HWND owner = CreateWindowExW(0, wc.lpszClassName, L"owner", WS_OVERLAPPEDWINDOW,
                                 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(owner != NULL && IsWindowEnabled(owner), "owner created and enabled");

    WCHAR dir[MAX_PATH], file[MAX_PATH] = L"";
    GetCurrentDirectoryW(MAX_PATH, dir);

    /* CM-5: WM_QUIT posted while modal file dialog is open must cancel dialog promptly & survive in queue */
    {
        SetTimer(owner, 77, 100, NULL);
        OPENFILENAMEW o = { 0 };
        o.lStructSize = sizeof o;
        o.hwndOwner = owner;
        o.lpstrFile = file;
        o.nMaxFile = MAX_PATH;
        o.lpstrInitialDir = dir;
        o.lpstrTitle = L"slow_cancel";
        o.Flags = OFN_NOCHANGEDIR;

        DWORD t0 = GetTickCount();
        BOOL ok = GetOpenFileNameW(&o);
        DWORD dt = GetTickCount() - t0;
        CHECK(!ok && CommDlgExtendedError() == 0, "CM-5 cancelled ok=%d err=%lu", (int)ok, (unsigned long)CommDlgExtendedError());
        CHECK(dt < 1200, "CM-5 returned promptly dt=%lu ms (not waiting 2000ms)", (unsigned long)dt);
        CHECK(IsWindowEnabled(owner), "CM-5 owner re-enabled");

        MSG msg = { 0 };
        BOOL got_quit = PeekMessageW(&msg, NULL, WM_QUIT, WM_QUIT, PM_REMOVE);
        CHECK(got_quit && msg.message == WM_QUIT && msg.wParam == 0x1234,
              "CM-5 WM_QUIT preserved got=%d msg=0x%x wp=0x%lx", (int)got_quit, msg.message, (unsigned long)msg.wParam);
    }

    /* WAIT-1: portal crashes while file dialog is open -> returns cancelled promptly & owner re-enabled */
    {
        HANDLE done_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        HANDLE wd = CreateThread(NULL, 0, hang_watchdog, done_ev, 0, NULL);

        OPENFILENAMEW o = { 0 };
        o.lStructSize = sizeof o;
        o.hwndOwner = owner;
        o.lpstrFile = file;
        o.nMaxFile = MAX_PATH;
        o.lpstrInitialDir = dir;
        o.lpstrTitle = L"crash_portal";
        o.Flags = OFN_NOCHANGEDIR;

        DWORD t0 = GetTickCount();
        BOOL ok = GetOpenFileNameW(&o);
        DWORD dt = GetTickCount() - t0;
        SetEvent(done_ev);
        if (wd) { WaitForSingleObject(wd, 1000); CloseHandle(wd); }
        CloseHandle(done_ev);

        CHECK(!ok && CommDlgExtendedError() == 0, "WAIT-1 cancelled ok=%d err=%lu", (int)ok, (unsigned long)CommDlgExtendedError());
        CHECK(dt < 1500, "WAIT-1 returned promptly dt=%lu ms", (unsigned long)dt);
        CHECK(IsWindowEnabled(owner), "WAIT-1 owner re-enabled");
    }

    DestroyWindow(owner);
}

/* ================================================================ 3. WAIT-2 (screencast) */

typedef void *MY_HSTRING;
typedef struct { int32_t Width, Height; } MySizeInt32;
typedef struct { int64_t value; } MyEventToken;
typedef struct { int64_t Duration; } MyTimeSpan;

typedef HRESULT (WINAPI *fn_RoInitialize)(int);
typedef void    (WINAPI *fn_RoUninitialize)(void);
typedef HRESULT (WINAPI *fn_WindowsCreateString)(LPCWSTR, UINT32, MY_HSTRING *);
typedef HRESULT (WINAPI *fn_WindowsDeleteString)(MY_HSTRING);
typedef HRESULT (WINAPI *fn_RoGetActivationFactory)(MY_HSTRING, REFIID, void **);

static const GUID MY_IID_IClosable                       = { 0x30d5a829, 0x7fa4, 0x4026, { 0x83,0xbb,0xd7,0x5b,0xae,0x4e,0xa9,0x9e } };
static const GUID MY_IID_IDirect3D11CaptureFramePoolStat2= { 0x589b103f, 0x6bbc, 0x5df5, { 0xa9,0x91,0x02,0xe2,0x8b,0x3b,0x66,0xd5 } };
static const GUID MY_IID_IGraphicsCaptureItem            = { 0x79c3f95b, 0x31f7, 0x4ec2, { 0xa4,0x64,0x63,0x2e,0xf5,0xd3,0x07,0x60 } };
static const GUID MY_IID_IGraphicsCaptureItemInterop     = { 0x3628e81b, 0x3cac, 0x4c60, { 0xb7,0xf4,0x23,0xce,0x0e,0x0c,0x33,0x56 } };

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Close)(void *);
} WgcClosableVtbl;
typedef struct { WgcClosableVtbl *v; } WgcClosable;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *CreateForWindow)(void *, HWND, REFIID, void **);
    HRESULT (WINAPI *CreateForMonitor)(void *, HMONITOR, REFIID, void **);
} WgcInteropVtbl;
typedef struct { WgcInteropVtbl *v; } WgcInterop;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_DisplayName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *get_Size)(void *, MySizeInt32 *);
} WgcItemVtbl;
typedef struct { WgcItemVtbl *v; } WgcItem;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *get_Surface)(void *, void **);
    HRESULT (WINAPI *get_SystemRelativeTime)(void *, MyTimeSpan *);
    HRESULT (WINAPI *get_ContentSize)(void *, MySizeInt32 *);
} WgcFrameVtbl;
typedef struct { WgcFrameVtbl *v; } WgcFrame;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *StartCapture)(void *);
} WgcSessVtbl;
typedef struct { WgcSessVtbl *v; } WgcSess;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Recreate)(void *, void *, int32_t, int32_t, MySizeInt32);
    HRESULT (WINAPI *TryGetNextFrame)(void *, WgcFrame **);
    HRESULT (WINAPI *add_FrameArrived)(void *, IUnknown *, MyEventToken *);
    HRESULT (WINAPI *remove_FrameArrived)(void *, MyEventToken);
    HRESULT (WINAPI *CreateCaptureSession)(void *, WgcItem *, WgcSess **);
} WgcPoolVtbl;
typedef struct { WgcPoolVtbl *v; } WgcPool;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *GetIids)(void *, ULONG *, GUID **);
    HRESULT (WINAPI *GetRuntimeClassName)(void *, MY_HSTRING *);
    HRESULT (WINAPI *GetTrustLevel)(void *, int *);
    HRESULT (WINAPI *Create)(void *, void *, int32_t, int32_t, MySizeInt32, WgcPool **);
} WgcPoolStatVtbl;
typedef struct { WgcPoolStatVtbl *v; } WgcPoolStat;

typedef struct {
    void **vtbl;
    LONG refs;
    int calls;
    MySizeInt32 got_size;
    HANDLE ev;
} ScFrameHandler;

static HRESULT WINAPI sc_fah_qi(ScFrameHandler *o, REFIID iid, void **out)
{
    if (!out) return E_POINTER;
    if (IsEqualGUID(iid, &IID_IUnknown)) { InterlockedIncrement(&o->refs); *out = o; return S_OK; }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI sc_fah_addref(ScFrameHandler *o) { return (ULONG)InterlockedIncrement(&o->refs); }
static ULONG WINAPI sc_fah_release(ScFrameHandler *o) { return (ULONG)InterlockedDecrement(&o->refs); }
static HRESULT WINAPI sc_fah_invoke(ScFrameHandler *o, WgcPool *sender, void *args)
{
    (void)args;
    o->calls++;
    if (sender) {
        WgcFrame *fr = NULL;
        if (sender->v->TryGetNextFrame(sender, &fr) == S_OK && fr) {
            fr->v->get_ContentSize(fr, &o->got_size);
            fr->v->Release(fr);
        }
    }
    if (o->ev) SetEvent(o->ev);
    return S_OK;
}
static void *g_sc_fah_vtbl[4] = { sc_fah_qi, sc_fah_addref, sc_fah_release, sc_fah_invoke };

static int g_ui_ping_seen;
static LRESULT CALLBACK sc_ui_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 1) { g_ui_ping_seen++; return 0; }
    return DefWindowProcW(h, m, wp, lp);
}

typedef struct {
    WgcClosable *cl;
    HANDLE go_ev;
    HRESULT hr;
} ConcCloseArg;

static DWORD WINAPI conc_close_thread(void *arg)
{
    ConcCloseArg *a = (ConcCloseArg *)arg;
    WaitForSingleObject(a->go_ev, 2000);
    a->hr = a->cl->v->Close(a->cl);
    return 0;
}

static void test_screencast_wait2(const char *mode)
{
    HMODULE hcb = LoadLibraryA("combase.dll");
    CHECK(hcb != NULL, "load combase");
    if (!hcb) return;
    fn_RoInitialize pRoInit = (fn_RoInitialize)GetProcAddress(hcb, "RoInitialize");
    fn_RoUninitialize pRoUninit = (fn_RoUninitialize)GetProcAddress(hcb, "RoUninitialize");
    fn_WindowsCreateString pWcs = (fn_WindowsCreateString)GetProcAddress(hcb, "WindowsCreateString");
    fn_WindowsDeleteString pWds = (fn_WindowsDeleteString)GetProcAddress(hcb, "WindowsDeleteString");
    fn_RoGetActivationFactory pRoFactory = (fn_RoGetActivationFactory)GetProcAddress(hcb, "RoGetActivationFactory");
    CHECK(pRoInit && pRoUninit && pWcs && pWds && pRoFactory, "combase exports");
    if (!pRoInit || !pRoFactory) return;

    pRoInit(1);

    MY_HSTRING hs = NULL;
    WgcInterop *interop = NULL;
    const WCHAR *s_item = L"Windows.Graphics.Capture.GraphicsCaptureItem";
    pWcs(s_item, (UINT32)wcslen(s_item), &hs);
    CHECK(pRoFactory(hs, &MY_IID_IGraphicsCaptureItemInterop, (void **)&interop) == S_OK && interop, "interop factory");
    pWds(hs);

    POINT pt = { 0, 0 };
    HMONITOR hmon = MonitorFromPoint(pt, MONITOR_DEFAULTTOPRIMARY);
    WgcItem *item = NULL;
    CHECK(interop && interop->v->CreateForMonitor(interop, hmon, &MY_IID_IGraphicsCaptureItem, (void **)&item) == S_OK && item, "item");
    if (interop) interop->v->Release(interop);

    WgcPoolStat *pstat = NULL;
    const WCHAR *s_pool = L"Windows.Graphics.Capture.Direct3D11CaptureFramePool";
    pWcs(s_pool, (UINT32)wcslen(s_pool), &hs);
    CHECK(pRoFactory(hs, &MY_IID_IDirect3D11CaptureFramePoolStat2, (void **)&pstat) == S_OK && pstat, "pool factory");
    pWds(hs);

    WgcPool *pool = NULL;
    MySizeInt32 init_sz = { 640, 480 };
    CHECK(pstat && pstat->v->Create(pstat, NULL, 87, 2, init_sz, &pool) == S_OK && pool, "create pool");
    if (pstat) pstat->v->Release(pstat);

    if (!pool || !item) return;

    if (!strcmp(mode, "delay")) {
        /* 1. StartCapture must return immediately (< 150ms) while fake_portal delays Start by 450ms;
         *    UI thread pumps WM_APP+1 meanwhile; frame arrives with portal stream size 320x240 afterwards! */
        WNDCLASSW wc = { 0 };
        wc.lpfnWndProc = sc_ui_proc;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"TtScUi1440";
        RegisterClassW(&wc);
        HWND wnd = CreateWindowExW(0, wc.lpszClassName, L"ui", WS_OVERLAPPEDWINDOW,
                                   0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
        HANDLE ev = CreateEventA(NULL, TRUE, FALSE, NULL);
        ScFrameHandler fh = { g_sc_fah_vtbl, 1, 0, { 0, 0 }, ev };
        MyEventToken tok = { 0 };
        CHECK(pool->v->add_FrameArrived(pool, (IUnknown *)&fh, &tok) == S_OK, "add_FrameArrived");

        WgcSess *sess = NULL;
        CHECK(pool->v->CreateCaptureSession(pool, item, &sess) == S_OK && sess, "create sess");
        if (sess) {
            g_ui_ping_seen = 0;
            PostMessageW(wnd, WM_APP + 1, 0, 0);

            DWORD t0 = GetTickCount();
            HRESULT hr = sess->v->StartCapture(sess);
            DWORD dt = GetTickCount() - t0;
            CHECK(hr == S_OK, "StartCapture hr=0x%lx", (unsigned long)hr);
            CHECK(dt < 200, "WAIT-2 StartCapture non-blocking dt=%lu ms (portal Start delays 450ms)", (unsigned long)dt);

            /* Pump UI messages immediately while portal Start is still open */
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            CHECK(g_ui_ping_seen == 1, "WAIT-2 UI message pumped during portal Start (seen=%d)", g_ui_ping_seen);
            CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT, "WAIT-2 frame not yet arrived before 450ms delay");

            /* Now wait for delayed Start response + frame delivery (portal returns 320x240 after 450ms) */
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "WAIT-2 delayed frame arrived");
            CHECK(fh.calls >= 1 && fh.got_size.Width == 320 && fh.got_size.Height == 240,
                  "WAIT-2 frame size=%dx%d want 320x240", fh.got_size.Width, fh.got_size.Height);

            WgcClosable *cl = NULL;
            if (sess->v->QI(sess, &MY_IID_IClosable, (void **)&cl) == S_OK && cl) {
                CHECK(cl->v->Close(cl) == S_OK, "close sess");
                cl->v->Release(cl);
            }
            sess->v->Release(sess);
        }
        pool->v->remove_FrameArrived(pool, tok);
        CloseHandle(ev);
        DestroyWindow(wnd);
    } else if (!strcmp(mode, "hang")) {
        /* 2a. Close() while portal Start hangs forever must wake worker & return promptly */
        WgcSess *sess1 = NULL;
        CHECK(pool->v->CreateCaptureSession(pool, item, &sess1) == S_OK && sess1, "create sess1");
        if (sess1) {
            DWORD t0 = GetTickCount();
            CHECK(sess1->v->StartCapture(sess1) == S_OK, "sess1 StartCapture");
            CHECK(GetTickCount() - t0 < 200, "sess1 StartCapture non-blocking");
            Sleep(80);
            WgcClosable *cl = NULL;
            CHECK(sess1->v->QI(sess1, &MY_IID_IClosable, (void **)&cl) == S_OK && cl, "sess1 QI IClosable");
            DWORD tc0 = GetTickCount();
            if (cl) { CHECK(cl->v->Close(cl) == S_OK, "sess1 Close"); cl->v->Release(cl); }
            DWORD tc = GetTickCount() - tc0;
            CHECK(tc < 1000, "WAIT-2 Close() wakes hanging Start dt=%lu ms", (unsigned long)tc);
            sess1->v->Release(sess1);
        }
        /* 2b. Last Release() WITHOUT Close() while portal Start hangs forever must wake & clean up promptly */
        WgcSess *sess2 = NULL;
        CHECK(pool->v->CreateCaptureSession(pool, item, &sess2) == S_OK && sess2, "create sess2");
        if (sess2) {
            CHECK(sess2->v->StartCapture(sess2) == S_OK, "sess2 StartCapture");
            Sleep(80);
            DWORD tr0 = GetTickCount();
            ULONG rem = sess2->v->Release(sess2);
            DWORD tr = GetTickCount() - tr0;
            CHECK(rem == 0, "sess2 final release rem=%lu", (unsigned long)rem);
            CHECK(tr < 1000, "WAIT-2 final Release() wakes hanging Start dt=%lu ms", (unsigned long)tr);
        }
        /* 2c. Concurrent Close() from two threads on hanging StartCapture: both wait for teardown and return S_OK */
        WgcSess *sess3 = NULL;
        CHECK(pool->v->CreateCaptureSession(pool, item, &sess3) == S_OK && sess3, "create sess3");
        if (sess3) {
            CHECK(sess3->v->StartCapture(sess3) == S_OK, "sess3 StartCapture");
            Sleep(80);
            WgcClosable *cl1 = NULL, *cl2 = NULL;
            CHECK(sess3->v->QI(sess3, &MY_IID_IClosable, (void **)&cl1) == S_OK && cl1, "sess3 QI1");
            CHECK(sess3->v->QI(sess3, &MY_IID_IClosable, (void **)&cl2) == S_OK && cl2, "sess3 QI2");
            if (cl1 && cl2) {
                HANDLE go = CreateEventA(NULL, TRUE, FALSE, NULL);
                ConcCloseArg ca = { cl2, go, E_FAIL };
                HANDLE th = CreateThread(NULL, 0, conc_close_thread, &ca, 0, NULL);
                SetEvent(go);
                DWORD tc0 = GetTickCount();
                HRESULT hr1 = cl1->v->Close(cl1);
                if (th) { WaitForSingleObject(th, 2000); CloseHandle(th); }
                DWORD tc = GetTickCount() - tc0;
                CloseHandle(go);
                CHECK(hr1 == S_OK && ca.hr == S_OK, "WAIT-2 concurrent Close hr1=0x%lx hr2=0x%lx", (unsigned long)hr1, (unsigned long)ca.hr);
                CHECK(tc < 1000, "WAIT-2 concurrent Close dt=%lu ms", (unsigned long)tc);
            }
            if (cl2) cl2->v->Release(cl2);
            if (cl1) cl1->v->Release(cl1);
            sess3->v->Release(sess3);
        }
    } else if (!strcmp(mode, "crash")) {
        /* 3. Portal crashes while ScreenCast.Start is open -> worker exits cleanly on NameOwnerChanged */
        WgcSess *sess = NULL;
        CHECK(pool->v->CreateCaptureSession(pool, item, &sess) == S_OK && sess, "create crash sess");
        if (sess) {
            CHECK(sess->v->StartCapture(sess) == S_OK, "crash StartCapture");
            Sleep(200);
            DWORD tr0 = GetTickCount();
            sess->v->Release(sess);
            DWORD tr = GetTickCount() - tr0;
            CHECK(tr < 1000, "WAIT-2 portal crash release dt=%lu ms", (unsigned long)tr);
        }
    }

    WgcClosable *pcl = NULL;
    if (pool->v->QI(pool, &MY_IID_IClosable, (void **)&pcl) == S_OK && pcl) {
        pcl->v->Close(pcl);
        pcl->v->Release(pcl);
    }
    pool->v->Release(pool);
    item->v->Release(item);
    pRoUninit();
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "ui";
    if (!strcmp(mode, "ui")) {
        HWND host = make_host();
        CHECK(host != NULL, "make_host");
        if (host) {
            test_const7_lvkf(host);
            test_lv1269_icon_scroll(host);
            test_oom4_clipboard(host);
            DestroyWindow(host);
        }
        if (fails) return 1;
        printf("TEST_PORTAL_UI_1440 UI OK\n");
        return 0;
    }
    if (!strcmp(mode, "portal")) {
        test_portal_cm5_wait1();
        if (fails) return 1;
        printf("TEST_PORTAL_UI_1440 PORTAL OK\n");
        return 0;
    }
    if (!strcmp(mode, "sc-delay")) {
        test_screencast_wait2("delay");
        if (fails) return 1;
        printf("TEST_PORTAL_UI_1440 SC-DELAY OK\n");
        return 0;
    }
    if (!strcmp(mode, "sc-hang")) {
        test_screencast_wait2("hang");
        if (fails) return 1;
        printf("TEST_PORTAL_UI_1440 SC-HANG OK\n");
        return 0;
    }
    if (!strcmp(mode, "sc-crash")) {
        test_screencast_wait2("crash");
        if (fails) return 1;
        printf("TEST_PORTAL_UI_1440 SC-CRASH OK\n");
        return 0;
    }
    printf("unknown mode: %s\n", mode);
    return 1;
}
