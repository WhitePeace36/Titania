#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, msg, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " msg "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. Dialogs */
static INT_PTR CALLBACK dummy_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp; (void)lp;
    if (m == WM_INITDIALOG) return TRUE;
    return FALSE;
}

static HWND make_modeless_dialog(void)
{
    /* Minimal DLGTEMPLATE aligned to DWORD: style, dwExtendedStyle, cdit=0, x,y,cx,cy, menu=0, class=0, title=0 */
    struct {
        DLGTEMPLATE dt;
        WORD menu;
        WORD cls;
        WORD title;
    } tpl;
    memset(&tpl, 0, sizeof(tpl));
    tpl.dt.style = WS_POPUP | DS_MODALFRAME;
    tpl.dt.cx = 100;
    tpl.dt.cy = 50;
    return CreateDialogIndirectParamW(GetModuleHandleW(NULL), &tpl.dt, NULL, dummy_dlg_proc, 0);
}

static void test_dialogs(void)
{
    enum { N = 40 };
    HWND dlgs[N];
    for (int i = 0; i < N; i++) {
        dlgs[i] = make_modeless_dialog();
        CHECK(dlgs[i] != NULL, "CreateDialogIndirectParamW #%d failed (%lu)", i, GetLastError());
        RECT r = { 0, 0, 100, 50 };
        CHECK(MapDialogRect(dlgs[i], &r) && r.right > 0 && r.bottom > 0,
              "MapDialogRect #%d failed (%ld,%ld)", i, r.right, r.bottom);
    }
    /* Cross >32 -> <=32 bloom rebuild boundary */
    for (int i = 0; i < 20; i++) {
        CHECK(DestroyWindow(dlgs[i]), "DestroyWindow dlg #%d failed", i);
    }
    for (int i = 20; i < N; i++) {
        RECT r = { 0, 0, 80, 40 };
        CHECK(MapDialogRect(dlgs[i], &r) && r.right > 0 && r.bottom > 0,
              "MapDialogRect surviving dlg #%d failed", i);
    }
    /* Drain to 0 */
    for (int i = 20; i < N; i++) {
        CHECK(DestroyWindow(dlgs[i]), "DestroyWindow dlg #%d failed", i);
    }
    /* Post-drain reuse */
    HWND d = make_modeless_dialog();
    CHECK(d != NULL, "post-drain dialog create failed");
    RECT r = { 0, 0, 50, 25 };
    CHECK(MapDialogRect(d, &r) && r.right > 0 && r.bottom > 0, "post-drain MapDialogRect failed");
    CHECK(DestroyWindow(d), "post-drain dialog destroy failed");
}

/* ------------------------------------------------------------------ 2. ListBox & MDIClient */
static void test_listbox_and_mdi(void)
{
    enum { N = 40 };
    HWND parent = CreateWindowExW(0, L"STATIC", L"p", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "parent create failed");

    HWND lbs[N];
    for (int i = 0; i < N; i++) {
        lbs[i] = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_HASSTRINGS, 0, 0, 100, 100, parent, NULL, NULL, NULL);
        CHECK(lbs[i] != NULL, "LISTBOX #%d create failed", i);
        LRESULT idx = SendMessageW(lbs[i], LB_ADDSTRING, 0, (LPARAM)L"alpha");
        CHECK(idx == 0, "LB_ADDSTRING #%d returned %Id", i, idx);
    }
    for (int i = 0; i < 20; i++) CHECK(DestroyWindow(lbs[i]), "DestroyWindow lb #%d", i);
    for (int i = 20; i < N; i++) {
        CHECK(SendMessageW(lbs[i], LB_GETCOUNT, 0, 0) == 1, "surviving lb #%d count != 1", i);
        CHECK(SendMessageW(lbs[i], LB_ADDSTRING, 0, (LPARAM)L"beta") == 1, "surviving lb #%d add failed", i);
    }
    for (int i = 20; i < N; i++) CHECK(DestroyWindow(lbs[i]), "DestroyWindow lb #%d", i);
    /* Post-drain reuse */
    HWND lb = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | LBS_HASSTRINGS, 0, 0, 100, 100, parent, NULL, NULL, NULL);
    CHECK(lb != NULL && SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"ok") == 0, "post-drain listbox failed");
    CHECK(DestroyWindow(lb), "post-drain listbox destroy failed");

    /* MDIClient */
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefMDIChildProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"H35MdiChildCls";
    RegisterClassW(&wc);

    CLIENTCREATESTRUCT ccs = { NULL, 5000 };
    HWND mdis[4];
    HWND kids[4];
    for (int i = 0; i < 4; i++) {
        mdis[i] = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_CLIPCHILDREN | WS_VISIBLE,
                                  0, 0, 180, 180, parent, NULL, GetModuleHandleW(NULL), &ccs);
        CHECK(mdis[i] != NULL, "MDICLIENT #%d create failed", i);
        MDICREATESTRUCTW mcs;
        memset(&mcs, 0, sizeof(mcs));
        mcs.szClass = L"H35MdiChildCls";
        mcs.szTitle = L"kid";
        mcs.hOwner = GetModuleHandleW(NULL);
        mcs.x = CW_USEDEFAULT; mcs.y = CW_USEDEFAULT; mcs.cx = 80; mcs.cy = 60;
        kids[i] = (HWND)SendMessageW(mdis[i], WM_MDICREATE, 0, (LPARAM)&mcs);
        CHECK(kids[i] != NULL, "WM_MDICREATE #%d failed", i);
        HWND act = (HWND)SendMessageW(mdis[i], WM_MDIGETACTIVE, 0, 0);
        CHECK(act == kids[i], "WM_MDIGETACTIVE #%d mismatch (%p vs %p)", i, act, kids[i]);
    }
    for (int i = 0; i < 2; i++) CHECK(DestroyWindow(mdis[i]), "DestroyWindow mdi #%d", i);
    for (int i = 2; i < 4; i++) {
        HWND act = (HWND)SendMessageW(mdis[i], WM_MDIGETACTIVE, 0, 0);
        CHECK(act == kids[i], "surviving MDIClient #%d active mismatch", i);
    }
    for (int i = 2; i < 4; i++) CHECK(DestroyWindow(mdis[i]), "DestroyWindow mdi #%d", i);
    /* Post-drain reuse */
    HWND m2 = CreateWindowExW(0, L"MDICLIENT", NULL, WS_CHILD | WS_CLIPCHILDREN,
                              0, 0, 100, 100, parent, NULL, GetModuleHandleW(NULL), &ccs);
    CHECK(m2 != NULL, "post-drain MDICLIENT create failed");
    CHECK(DestroyWindow(m2), "post-drain MDICLIENT destroy failed");
    DestroyWindow(parent);
}

/* ------------------------------------------------------------------ 3. ComboBox */
static void test_comboboxes(void)
{
    enum { N = 40 };
    HWND parent = CreateWindowExW(0, L"STATIC", L"cp", WS_POPUP, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL, "combo parent failed");
    HWND cbs[N];
    for (int i = 0; i < N; i++) {
        cbs[i] = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWN | CBS_HASSTRINGS,
                                 0, 0, 120, 100, parent, NULL, NULL, NULL);
        CHECK(cbs[i] != NULL, "COMBOBOX #%d create failed", i);
        CHECK(SendMessageW(cbs[i], CB_ADDSTRING, 0, (LPARAM)L"item0") == 0, "CB_ADDSTRING #%d failed", i);
        COMBOBOXINFO cbi;
        memset(&cbi, 0, sizeof(cbi));
        cbi.cbSize = sizeof(cbi);
        CHECK(GetComboBoxInfo(cbs[i], &cbi) && cbi.hwndCombo == cbs[i] && cbi.hwndList != NULL && cbi.hwndItem != NULL,
              "GetComboBoxInfo #%d failed", i);
    }
    for (int i = 0; i < 20; i++) CHECK(DestroyWindow(cbs[i]), "DestroyWindow cb #%d", i);
    for (int i = 20; i < N; i++) {
        COMBOBOXINFO cbi;
        memset(&cbi, 0, sizeof(cbi));
        cbi.cbSize = sizeof(cbi);
        CHECK(GetComboBoxInfo(cbs[i], &cbi) && cbi.hwndCombo == cbs[i], "surviving GetComboBoxInfo #%d failed", i);
        CHECK(SendMessageW(cbs[i], CB_GETCOUNT, 0, 0) == 1, "surviving CB_GETCOUNT #%d != 1", i);
    }
    for (int i = 20; i < N; i++) CHECK(DestroyWindow(cbs[i]), "DestroyWindow cb #%d", i);
    /* Post-drain reuse */
    HWND cb = CreateWindowExW(0, L"COMBOBOX", L"", WS_CHILD | CBS_DROPDOWNLIST, 0, 0, 100, 80, parent, NULL, NULL, NULL);
    COMBOBOXINFO cbi;
    memset(&cbi, 0, sizeof(cbi));
    cbi.cbSize = sizeof(cbi);
    CHECK(cb != NULL && GetComboBoxInfo(cb, &cbi) && cbi.hwndCombo == cb, "post-drain combo failed");
    CHECK(DestroyWindow(cb), "post-drain combo destroy failed");
    DestroyWindow(parent);
}

/* ------------------------------------------------------------------ 4. Scrollbar + FlatSB + rwlock concurrency */
typedef BOOL (WINAPI *pfnInitializeFlatSB)(HWND);
typedef HRESULT (WINAPI *pfnUninitializeFlatSB)(HWND);
typedef BOOL (WINAPI *pfnFlatSB_SetScrollProp)(HWND, UINT, INT_PTR, BOOL);
typedef BOOL (WINAPI *pfnFlatSB_GetScrollProp)(HWND, UINT, LPINT);

struct sb_reader_ctx {
    HWND w[8];
    volatile LONG stop;
    LONG err;
};

static DWORD WINAPI sb_reader_thread(LPVOID arg)
{
    struct sb_reader_ctx *c = (struct sb_reader_ctx *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        for (int i = 0; i < 8; i++) {
            SCROLLINFO si;
            si.cbSize = sizeof(si);
            si.fMask = SIF_ALL;
            if (!GetScrollInfo(c->w[i], SB_VERT, &si)) {
                InterlockedIncrement(&c->err);
                return 0;
            }
            if (si.nMin != 0 || si.nMax != 1000 || si.nPos < 0 || si.nPos > 1000) {
                InterlockedIncrement(&c->err);
                return 0;
            }
            int lo = -1, hi = -1;
            if (!GetScrollRange(c->w[i], SB_VERT, &lo, &hi) || lo != 0 || hi != 1000) {
                InterlockedIncrement(&c->err);
                return 0;
            }
            SCROLLBARINFO sbi;
            memset(&sbi, 0, sizeof(sbi));
            sbi.cbSize = sizeof(sbi);
            if (!GetScrollBarInfo(c->w[i], OBJID_VSCROLL, &sbi)) {
                InterlockedIncrement(&c->err);
                return 0;
            }
        }
    }
    return 0;
}

static void test_scrollbars(void)
{
    enum { N = 40 };
    HWND sbs[N], plains[N];
    for (int i = 0; i < N; i++) {
        plains[i] = CreateWindowExW(0, L"STATIC", L"pl", WS_POPUP, 0, 0, 60, 60, NULL, NULL, NULL, NULL);
        CHECK(plains[i] != NULL, "plain window #%d failed", i);
        sbs[i] = CreateWindowExW(0, L"STATIC", L"sb", WS_POPUP | WS_VSCROLL | WS_HSCROLL, 0, 0, 120, 120, NULL, NULL, NULL, NULL);
        CHECK(sbs[i] != NULL, "scroll window #%d failed", i);
        SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_PAGE | SIF_POS, 0, 1000, 10, i + 10, 0 };
        SetScrollInfo(sbs[i], SB_VERT, &si, FALSE);
        CHECK(GetScrollPos(sbs[i], SB_VERT) == i + 10, "GetScrollPos #%d mismatch", i);
    }
    /* FlatSB bloom + cleanup test */
    HMODULE cc = LoadLibraryA("comctl32.dll");
    if (cc) {
        pfnInitializeFlatSB init_fsb = (pfnInitializeFlatSB)GetProcAddress(cc, "InitializeFlatSB");
        pfnUninitializeFlatSB uninit_fsb = (pfnUninitializeFlatSB)GetProcAddress(cc, "UninitializeFlatSB");
        pfnFlatSB_SetScrollProp set_fprop = (pfnFlatSB_SetScrollProp)GetProcAddress(cc, "FlatSB_SetScrollProp");
        pfnFlatSB_GetScrollProp get_fprop = (pfnFlatSB_GetScrollProp)GetProcAddress(cc, "FlatSB_GetScrollProp");
        if (init_fsb && uninit_fsb && set_fprop && get_fprop) {
            CHECK(init_fsb(plains[0]), "InitializeFlatSB(plains[0]) failed");
            CHECK(init_fsb(plains[1]), "InitializeFlatSB(plains[1]) failed");
            CHECK(set_fprop(plains[0], WSB_PROP_CXVSCROLL, 24, FALSE), "FlatSB_SetScrollProp failed");
            int val = 0;
            CHECK(get_fprop(plains[0], WSB_PROP_CXVSCROLL, &val) && val == 24, "FlatSB_GetScrollProp mismatch (%d)", val);
            CHECK(uninit_fsb(plains[0]) == S_OK, "UninitializeFlatSB(plains[0]) failed");
            CHECK(!get_fprop(plains[0], WSB_PROP_CXVSCROLL, &val), "FlatSB_GetScrollProp after uninit should fail");
            /* Leave plains[1] initialized so DestroyWindow exercises tt_scroll_forget flat_map erase */
        }
    }
    /* Cross >32 -> <=32 boundary */
    for (int i = 0; i < 20; i++) {
        CHECK(DestroyWindow(plains[i]), "DestroyWindow plain #%d", i);
        CHECK(DestroyWindow(sbs[i]), "DestroyWindow sb #%d", i);
    }
    for (int i = 20; i < N; i++) {
        CHECK(GetScrollPos(sbs[i], SB_VERT) == i + 10, "surviving GetScrollPos #%d mismatch", i);
    }

    /* Concurrent rwlock reader/writer + scrollbar create/destroy stress */
    struct sb_reader_ctx rctx;
    memset(&rctx, 0, sizeof(rctx));
    for (int i = 0; i < 8; i++) rctx.w[i] = sbs[20 + i];
    HANDLE th[4];
    for (int t = 0; t < 4; t++) th[t] = CreateThread(NULL, 0, sb_reader_thread, &rctx, 0, NULL);
    for (int iter = 0; iter < 120; iter++) {
        SCROLLINFO si = { sizeof(si), SIF_POS, 0, 1000, 10, (iter * 7) % 900, 0 };
        SetScrollInfo(rctx.w[iter & 7], SB_VERT, &si, FALSE);
        HWND ctl = CreateWindowExW(0, L"SCROLLBAR", L"", WS_POPUP | SBS_VERT, 0, 0, 20, 80, NULL, NULL, NULL, NULL);
        if (ctl) DestroyWindow(ctl);
        HWND pl = CreateWindowExW(0, L"STATIC", L"", WS_POPUP, 0, 0, 20, 20, NULL, NULL, NULL, NULL);
        if (pl) DestroyWindow(pl);
    }
    InterlockedExchange(&rctx.stop, 1);
    WaitForMultipleObjects(4, th, TRUE, 10000);
    for (int t = 0; t < 4; t++) CloseHandle(th[t]);
    CHECK(rctx.err == 0, "concurrent sb reader saw %ld errors", rctx.err);

    for (int i = 20; i < N; i++) {
        CHECK(DestroyWindow(plains[i]), "DestroyWindow plain #%d", i);
        CHECK(DestroyWindow(sbs[i]), "DestroyWindow sb #%d", i);
    }
    /* Post-drain reuse */
    HWND w = CreateWindowExW(0, L"STATIC", L"sb2", WS_POPUP | WS_VSCROLL, 0, 0, 80, 80, NULL, NULL, NULL, NULL);
    SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_POS, 0, 50, 0, 25, 0 };
    SetScrollInfo(w, SB_VERT, &si, FALSE);
    CHECK(GetScrollPos(w, SB_VERT) == 25, "post-drain scrollbar failed");
    CHECK(DestroyWindow(w), "post-drain scrollbar destroy failed");
}

/* ------------------------------------------------------------------ 5. Menu & SystemMenu */
static void test_menus(void)
{
    enum { N = 40 };
    HWND wins[N];
    HMENU menus[N];
    HMENU sysms[N];
    for (int i = 0; i < N; i++) {
        wins[i] = CreateWindowExW(0, L"STATIC", L"mn", WS_OVERLAPPEDWINDOW, 0, 0, 120, 80, NULL, NULL, NULL, NULL);
        CHECK(wins[i] != NULL, "menu window #%d failed", i);
        menus[i] = CreateMenu();
        CHECK(menus[i] != NULL && AppendMenuW(menus[i], MF_STRING, 100 + (UINT)i, L"File"), "CreateMenu #%d failed", i);
        CHECK(SetMenu(wins[i], menus[i]), "SetMenu #%d failed", i);
        CHECK(GetMenu(wins[i]) == menus[i], "GetMenu #%d mismatch", i);
        sysms[i] = GetSystemMenu(wins[i], FALSE);
        CHECK(sysms[i] != NULL && IsMenu(sysms[i]), "GetSystemMenu #%d failed", i);
    }
    /* Revert first 10 system menus and verify recreation */
    for (int i = 0; i < 10; i++) {
        CHECK(GetSystemMenu(wins[i], TRUE) == NULL, "GetSystemMenu revert #%d != NULL", i);
        CHECK(!IsMenu(sysms[i]), "reverted sysmenu #%d still valid", i);
        sysms[i] = GetSystemMenu(wins[i], FALSE);
        CHECK(sysms[i] != NULL && IsMenu(sysms[i]), "recreated sysmenu #%d failed", i);
    }
    /* Cross >32 -> <=32 boundary */
    for (int i = 0; i < 20; i++) {
        CHECK(DestroyWindow(wins[i]), "DestroyWindow menu #%d", i);
        CHECK(!IsMenu(menus[i]), "destroyed window menu #%d leaked", i);
        CHECK(!IsMenu(sysms[i]), "destroyed window sysmenu #%d leaked", i);
    }
    for (int i = 20; i < N; i++) {
        CHECK(GetMenu(wins[i]) == menus[i] && IsMenu(menus[i]), "surviving menu #%d lost", i);
        CHECK(GetSystemMenu(wins[i], FALSE) == sysms[i] && IsMenu(sysms[i]), "surviving sysmenu #%d lost", i);
    }
    /* Drain to 0 */
    for (int i = 20; i < N; i++) {
        CHECK(DestroyWindow(wins[i]), "DestroyWindow menu #%d", i);
        CHECK(!IsMenu(menus[i]) && !IsMenu(sysms[i]), "drained menu/sysmenu #%d leaked", i);
    }
    /* Post-drain reuse + revert on absent HWND fast path */
    HWND w = CreateWindowExW(0, L"STATIC", L"mn2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 80, NULL, NULL, NULL, NULL);
    CHECK(GetSystemMenu(w, TRUE) == NULL, "revert on uncreated sysmenu != NULL");
    HMENU m = CreateMenu();
    AppendMenuW(m, MF_STRING, 1, L"X");
    CHECK(SetMenu(w, m) && GetMenu(w) == m, "post-drain SetMenu failed");
    HMENU sm = GetSystemMenu(w, FALSE);
    CHECK(sm != NULL && IsMenu(sm), "post-drain GetSystemMenu failed");
    CHECK(DestroyWindow(w) && !IsMenu(m) && !IsMenu(sm), "post-drain menu cleanup failed");
}

/* ------------------------------------------------------------------ 6. Parallel plain lifecycle storm */
static DWORD WINAPI lifecycle_storm_thread(LPVOID arg)
{
    (void)arg;
    for (int i = 0; i < 150; i++) {
        HWND w = CreateWindowExW(0, L"STATIC", L"s", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (!w || !DestroyWindow(w)) return 1;
    }
    return 0;
}

static void test_parallel_lifecycle(void)
{
    HANDLE th[4];
    for (int i = 0; i < 4; i++) th[i] = CreateThread(NULL, 0, lifecycle_storm_thread, NULL, 0, NULL);
    WaitForMultipleObjects(4, th, TRUE, 15000);
    for (int i = 0; i < 4; i++) {
        DWORD ec = 99;
        GetExitCodeThread(th[i], &ec);
        CHECK(ec == 0, "lifecycle storm thread #%d exited %lu", i, ec);
        CloseHandle(th[i]);
    }
}

/* ------------------------------------------------------------------ 7. Concurrent lazy-insert vs DestroyWindow (Dekker race) */
struct race_ctx {
    volatile HWND target;
    volatile LONG stop;
    pfnInitializeFlatSB init_fsb;
};

static DWORD WINAPI lazy_insert_racer(LPVOID arg)
{
    struct race_ctx *rc = (struct race_ctx *)arg;
    while (!InterlockedCompareExchange(&rc->stop, 0, 0)) {
        HWND h = (HWND)InterlockedCompareExchangePointer((PVOID *)&rc->target, NULL, NULL);
        if (!h) continue;
        /* Exercise lazy inserts concurrently with DestroyWindow on the owner thread */
        DefDlgProcW(h, DM_SETDEFID, 1, 0);
        HMENU hm = CreateMenu();
        if (hm && !SetMenu(h, hm)) DestroyMenu(hm);
        GetSystemMenu(h, FALSE);
        SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_POS, 0, 100, 0, 7, 0 };
        SetScrollInfo(h, SB_VERT, &si, FALSE);
        EnableScrollBar(h, SB_VERT, ESB_ENABLE_BOTH);
        if (rc->init_fsb) rc->init_fsb(h);
    }
    return 0;
}

static void test_concurrent_insert_vs_destroy(void)
{
    struct race_ctx rc;
    memset(&rc, 0, sizeof(rc));
    HMODULE cc = LoadLibraryA("comctl32.dll");
    if (cc) rc.init_fsb = (pfnInitializeFlatSB)GetProcAddress(cc, "InitializeFlatSB");
    HANDLE th[2];
    for (int i = 0; i < 2; i++) th[i] = CreateThread(NULL, 0, lazy_insert_racer, &rc, 0, NULL);
    for (int iter = 0; iter < 80; iter++) {
        HWND h = CreateWindowExW(0, L"#32770", L"r", WS_OVERLAPPEDWINDOW, 0, 0, 100, 80, NULL, NULL, NULL, NULL);
        CHECK(h != NULL, "race #32770 create #%d failed", iter);
        InterlockedExchangePointer((PVOID *)&rc.target, h);
        if ((iter & 3) == 0) Sleep(0);
        DestroyWindow(h);
        InterlockedExchangePointer((PVOID *)&rc.target, NULL);
    }
    InterlockedExchange(&rc.stop, 1);
    WaitForMultipleObjects(2, th, TRUE, 10000);
    for (int i = 0; i < 2; i++) CloseHandle(th[i]);

    /* Verify a freshly created #32770 afterwards has clean state (no leaked/poisoned dialog/scroll/sysmenu) */
    HWND clean = CreateWindowExW(0, L"#32770", L"clean", WS_OVERLAPPEDWINDOW, 0, 0, 100, 80, NULL, NULL, NULL, NULL);
    CHECK(clean != NULL, "post-race #32770 create failed");
    RECT r = { 0, 0, 10, 10 };
    CHECK(MapDialogRect(clean, &r) && r.right == 0 && r.bottom == 0,
          "post-race raw #32770 had stale dialog state (%ld,%ld)", r.right, r.bottom);
    CHECK(DestroyWindow(clean), "post-race clean destroy failed");
}

int main(void)
{
    test_parallel_lifecycle();
    test_dialogs();
    test_listbox_and_mdi();
    test_comboboxes();
    test_scrollbars();
    test_menus();
    test_concurrent_insert_vs_destroy();
    test_parallel_lifecycle();
    if (g_fail) {
        fprintf(stderr, "TEST_H35_P2_CONT06_B_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H35_P2_CONT06_B_1440 OK\n");
    return 0;
}
