/*
 * test_wave_am_comctl_combo_1439.c — Wave AM (1439) Win11 26100 comctl32/user32
 * ComboBox & ListBox conformance regression tests:
 *   1. combobox.cpp (comctl32:combo Wayland timeout fix):
 *      - Destroying a CBS_DROPDOWNLIST or CBS_DROPDOWN combo while dropped
 *        destroys its ComboLBox (never leaves an orphaned popup spinning WM_PAINT)
 *        and drains PeekMessageA cleanly in bounded iterations.
 *      - Destroying the parent window while a child combo is dropped also
 *        destroys the ComboLBox without leaving orphan windows or spin loops.
 *      - Destroying an owner-draw combo while dropped delivers WM_DELETEITEM
 *        for its items and destroys the ComboLBox.
 *      - Hiding ComboLBox via ShowWindow(SW_HIDE) while dropped then destroying
 *        the combo still destroys ComboLBox cleanly.
 *   2. controls.cpp (comctl32:listbox:363 + user32:msg LB_DELETESTRING order):
 *      - Deleting non-last items via LB_DELETESTRING sends EVENT_OBJECT_DESTROY
 *        then WM_DELETEITEM without LB_RESETCONTENT.
 *      - Deleting the last item via LB_DELETESTRING sends EVENT_OBJECT_DESTROY,
 *        then LB_RESETCONTENT(0, 0), then WM_DELETEITEM (once, exact itemData),
 *        returning 0 with LB_GETCOUNT == 0.
 *      - LBS_OWNERDRAWFIXED | LBS_NODATA deleting down to 0 sends LB_RESETCONTENT
 *        only on the final deletion.
 *      - Destroying the listbox reentrantly inside LB_RESETCONTENT during
 *        LB_DELETESTRING returns LB_ERR without UAF or crash.
 *      - Invalid LB_DELETESTRING indices return LB_ERR without LB_RESETCONTENT.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int g_checks, g_fails;
#define CHECK(cond, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        printf("FAIL %s:%d: ", __FILE__, __LINE__); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        g_fails++; \
    } \
} while (0)

/* ---- 1. ComboBox dropped-popup teardown & bounded message drain ---- */

static int g_combo_delete_items;
static HWND g_reent_combo;
static WNDPROC g_reent_list_orig;
static int g_reent_redrop_fired;

static LRESULT CALLBACK reent_list_sub_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (((msg == WM_SHOWWINDOW && !wp) || msg == WM_DESTROY) && g_reent_combo && !g_reent_redrop_fired) {
        g_reent_redrop_fired = 1;
        SendMessageA(g_reent_combo, CB_SHOWDROPDOWN, TRUE, 0);
    }
    return CallWindowProcW(g_reent_list_orig, hwnd, msg, wp, lp);
}

static LRESULT CALLBACK combo_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi) mi->itemHeight = 18;
        return TRUE;
    }
    if (msg == WM_DELETEITEM) {
        DELETEITEMSTRUCT *di = (DELETEITEMSTRUCT *)lp;
        if (di && di->CtlType == ODT_COMBOBOX) g_combo_delete_items++;
        return TRUE;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static int drain_messages_bounded(int limit)
{
    MSG msg;
    int n = 0;
    while (n < limit && PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
        n++;
    }
    return n;
}

static void test_combo_dropped_destroy(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = combo_parent_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveAMComboParent";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"WaveAMComboParent", L"p",
                                  WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  40, 40, 320, 240, NULL, NULL, inst, NULL);
    CHECK(parent != NULL, "parent create failed");
    drain_messages_bounded(100);

    /* Case 1a: CBS_DROPDOWNLIST dropped then DestroyWindow(combo) */
    HWND cb = CreateWindowExW(0, L"ComboBox", L"",
                              WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_SORT,
                              10, 10, 140, 120, parent, (HMENU)101, inst, NULL);
    CHECK(cb != NULL, "dropdownlist combo create failed");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"beta");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"alpha");
    SendMessageA(cb, CB_SHOWDROPDOWN, TRUE, 0);
    CHECK(SendMessageA(cb, CB_GETDROPPEDSTATE, 0, 0) != 0, "expected dropped state");

    COMBOBOXINFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(cb, &ci), "GetComboBoxInfo failed");
    CHECK(ci.hwndList != NULL && IsWindow(ci.hwndList), "hwndList should be live while dropped");

    DestroyWindow(cb);
    CHECK(!IsWindow(cb), "combo should be destroyed");
    CHECK(!IsWindow(ci.hwndList), "dropped ComboLBox must be destroyed with combo (no orphan)");

    int drained = drain_messages_bounded(200);
    CHECK(drained < 200, "PeekMessageA spun after destroying dropped CBS_DROPDOWNLIST (%d msgs)", drained);

    /* Case 1b: CBS_DROPDOWN dropped, ComboLBox hidden manually, then DestroyWindow(combo) */
    cb = CreateWindowExW(0, L"ComboBox", L"",
                         WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                         10, 40, 140, 120, parent, (HMENU)102, inst, NULL);
    CHECK(cb != NULL, "dropdown combo create failed");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"one");
    SendMessageA(cb, CB_SHOWDROPDOWN, TRUE, 0);
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(cb, &ci) && IsWindow(ci.hwndList), "dropdown hwndList live");
    ShowWindow(ci.hwndList, SW_HIDE);
    DestroyWindow(cb);
    CHECK(!IsWindow(cb) && !IsWindow(ci.hwndList), "hidden dropped ComboLBox must be destroyed");
    drained = drain_messages_bounded(200);
    CHECK(drained < 200, "PeekMessageA spun after hidden-list combo destroy (%d msgs)", drained);

    /* Case 1c: Owner-draw combo destroyed while dropped sends WM_DELETEITEM and destroys list */
    g_combo_delete_items = 0;
    cb = CreateWindowExW(0, L"ComboBox", L"",
                         WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
                         10, 70, 140, 120, parent, (HMENU)103, inst, NULL);
    CHECK(cb != NULL, "owner-draw combo create failed");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"od0");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"od1");
    SendMessageA(cb, CB_SETITEMDATA, 0, 0x1111);
    SendMessageA(cb, CB_SETITEMDATA, 1, 0x2222);
    SendMessageA(cb, CB_SHOWDROPDOWN, TRUE, 0);
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(cb, &ci) && IsWindow(ci.hwndList), "owner-draw hwndList live");
    DestroyWindow(cb);
    CHECK(!IsWindow(ci.hwndList), "owner-draw dropped ComboLBox must be destroyed");
    CHECK(g_combo_delete_items == 2, "owner-draw dropped combo WM_DELETEITEM count=%d expected 2", g_combo_delete_items);

    /* Case 1e: Drop -> close (CB_SHOWDROPDOWN(FALSE)) -> DestroyWindow(cb) must not leak ComboLBox */
    g_combo_delete_items = 0;
    cb = CreateWindowExW(0, L"ComboBox", L"",
                         WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST | CBS_OWNERDRAWFIXED | CBS_HASSTRINGS,
                         10, 70, 140, 120, parent, (HMENU)105, inst, NULL);
    CHECK(cb != NULL, "drop-close-destroy combo create failed");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"cd0");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"cd1");
    SendMessageA(cb, CB_SETITEMDATA, 0, 0x3333);
    SendMessageA(cb, CB_SETITEMDATA, 1, 0x4444);
    SendMessageA(cb, CB_SHOWDROPDOWN, TRUE, 0);
    CHECK(SendMessageA(cb, CB_GETDROPPEDSTATE, 0, 0) != 0, "expected dropped before close");
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(cb, &ci) && IsWindow(ci.hwndList), "drop-close hwndList live");
    SendMessageA(cb, CB_SHOWDROPDOWN, FALSE, 0);
    CHECK(SendMessageA(cb, CB_GETDROPPEDSTATE, 0, 0) == 0, "expected closed after CB_SHOWDROPDOWN(FALSE)");
    CHECK(IsWindow(ci.hwndList), "hwndList should stay valid after closing dropdown");
    DestroyWindow(cb);
    CHECK(!IsWindow(cb) && !IsWindow(ci.hwndList), "close-then-destroy must destroy ComboLBox (no leak)");
    CHECK(g_combo_delete_items == 2, "close-then-destroy WM_DELETEITEM count=%d expected 2", g_combo_delete_items);
    drained = drain_messages_bounded(200);
    CHECK(drained < 200, "PeekMessageA spun after close-then-destroy (%d msgs)", drained);

    /* Case 1f: Reentrant CB_SHOWDROPDOWN(TRUE) during DestroyWindow(cb) hide/destroy cannot re-open dying list */
    cb = CreateWindowExW(0, L"ComboBox", L"",
                         WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                         10, 100, 140, 120, parent, (HMENU)106, inst, NULL);
    CHECK(cb != NULL, "reentrant-redrop combo create failed");
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"r0");
    SendMessageA(cb, CB_SHOWDROPDOWN, TRUE, 0);
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(cb, &ci) && IsWindow(ci.hwndList), "reentrant hwndList live");
    g_reent_combo = cb;
    g_reent_redrop_fired = 0;
    g_reent_list_orig = (WNDPROC)SetWindowLongPtrW(ci.hwndList, GWLP_WNDPROC, (LONG_PTR)reent_list_sub_proc);
    DestroyWindow(cb);
    g_reent_combo = NULL;
    CHECK(g_reent_redrop_fired == 1, "reentrant CB_SHOWDROPDOWN hook should have fired");
    CHECK(!IsWindow(cb) && !IsWindow(ci.hwndList), "reentrant redrop during destroy must still destroy ComboLBox");
    drained = drain_messages_bounded(200);
    CHECK(drained < 200, "PeekMessageA spun after reentrant redrop destroy (%d msgs)", drained);

    /* Case 1g: Reparented/orphaned ComboLBox & Edit validate WM_PAINT via DefWindowProcW (even headless) */
    HWND other = CreateWindowExW(0, L"WaveAMComboParent", L"other",
                                 WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 380, 40, 240, 200, NULL, NULL, inst, NULL);
    CHECK(other != NULL, "other parent create failed");
    cb = CreateWindowExW(0, L"ComboBox", L"",
                         WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                         10, 10, 140, 120, parent, (HMENU)107, inst, NULL);
    CHECK(cb != NULL, "reparent combo create failed");
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(cb, &ci) && IsWindow(ci.hwndList) && IsWindow(ci.hwndItem) && ci.hwndItem != cb,
          "reparent combo children live");
    SetParent(ci.hwndList, other);
    SetParent(ci.hwndItem, other);
    ShowWindow(ci.hwndList, SW_SHOW);
    ShowWindow(ci.hwndItem, SW_SHOW);
    DestroyWindow(cb);
    CHECK(!IsWindow(cb), "reparented combo destroyed");
    CHECK(IsWindow(ci.hwndList) && IsWindow(ci.hwndItem), "reparented ComboLBox and Edit survive combo destroy");
    InvalidateRect(ci.hwndList, NULL, TRUE);
    InvalidateRect(ci.hwndItem, NULL, TRUE);
    drained = drain_messages_bounded(200);
    CHECK(drained < 200, "orphaned ComboLBox/Edit spun WM_PAINT (%d msgs)", drained);
    CHECK(!GetUpdateRect(ci.hwndList, NULL, FALSE), "orphaned ComboLBox update rect should be validated");
    CHECK(!GetUpdateRect(ci.hwndItem, NULL, FALSE), "orphaned Edit update rect should be validated");
    DestroyWindow(other);

    /* Case 1d: Destroying parent while child combo is dropped destroys ComboLBox too */
    cb = CreateWindowExW(0, L"ComboBox", L"",
                         WS_CHILD | WS_VISIBLE | CBS_DROPDOWNLIST,
                         10, 100, 140, 120, parent, (HMENU)104, inst, NULL);
    SendMessageA(cb, CB_ADDSTRING, 0, (LPARAM)"parent-gone");
    SendMessageA(cb, CB_SHOWDROPDOWN, TRUE, 0);
    memset(&ci, 0, sizeof(ci));
    ci.cbSize = sizeof(ci);
    CHECK(GetComboBoxInfo(cb, &ci) && IsWindow(ci.hwndList), "parent-destroy hwndList live");
    DestroyWindow(parent);
    CHECK(!IsWindow(parent) && !IsWindow(cb) && !IsWindow(ci.hwndList),
          "DestroyWindow(parent) must destroy dropped child ComboLBox");
    drained = drain_messages_bounded(200);
    CHECK(drained < 200, "PeekMessageA spun after destroying parent of dropped combo (%d msgs)", drained);

    UnregisterClassW(L"WaveAMComboParent", inst);
}

/* ---- 2. ListBox LB_DELETESTRING -> EVENT_OBJECT_DESTROY -> LB_RESETCONTENT -> WM_DELETEITEM ---- */

enum {
    EV_LB_DEL = 1,
    EV_LB_DESTROY_HOOK,
    EV_LB_RESET,
    EV_LB_WM_DELETEITEM
};

static int g_lb_seq[64];
static int g_lb_nseq;
static HWND g_lb_watch;
static WNDPROC g_lb_orig_proc;
static int g_lb_destroy_on_reset;
static int g_lb_insert_on_deleteitem;
static int g_lb_insert_on_destroy_hook;
static ULONG_PTR g_lb_last_del_data;
static UINT g_lb_last_del_id;

static void lb_push(int ev)
{
    if (g_lb_nseq < (int)(sizeof(g_lb_seq) / sizeof(g_lb_seq[0])))
        g_lb_seq[g_lb_nseq++] = ev;
}

static void CALLBACK lb_winevent_cb(HWINEVENTHOOK hook, DWORD event, HWND hwnd,
                                    LONG idObject, LONG idChild, DWORD thread, DWORD time)
{
    (void)hook; (void)thread; (void)time;
    if (hwnd == g_lb_watch && event == EVENT_OBJECT_DESTROY && idObject == OBJID_CLIENT && idChild >= 1) {
        lb_push(EV_LB_DESTROY_HOOK);
        if (g_lb_insert_on_destroy_hook) {
            g_lb_insert_on_destroy_hook = 0;
            SendMessageA(hwnd, LB_ADDSTRING, 0, (LPARAM)"reborn");
            SendMessageA(hwnd, LB_SETITEMDATA, 0, 0xE005);
        }
    }
}

static LRESULT CALLBACK lb_sub_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == LB_DELETESTRING) lb_push(EV_LB_DEL);
    else if (msg == LB_RESETCONTENT) {
        lb_push(EV_LB_RESET);
        if (g_lb_destroy_on_reset) {
            g_lb_destroy_on_reset = 0;
            DestroyWindow(hwnd);
            return 0;
        }
    }
    return CallWindowProcW(g_lb_orig_proc, hwnd, msg, wp, lp);
}

static LRESULT CALLBACK lb_parent_proc(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_MEASUREITEM) {
        MEASUREITEMSTRUCT *mi = (MEASUREITEMSTRUCT *)lp;
        if (mi) mi->itemHeight = 16;
        return TRUE;
    }
    if (msg == WM_DELETEITEM) {
        DELETEITEMSTRUCT *di = (DELETEITEMSTRUCT *)lp;
        if (di && di->CtlType == ODT_LISTBOX && di->hwndItem == g_lb_watch) {
            g_lb_last_del_id = di->itemID;
            g_lb_last_del_data = di->itemData;
            lb_push(EV_LB_WM_DELETEITEM);
            if (g_lb_insert_on_deleteitem) {
                g_lb_insert_on_deleteitem = 0;
                SendMessageW(di->hwndItem, LB_INSERTSTRING, 0, (LPARAM)99);
            }
        }
        return TRUE;
    }
    return DefWindowProcW(hwnd, msg, wp, lp);
}

static void test_listbox_delete_reset(HINSTANCE inst)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = lb_parent_proc;
    wc.hInstance = inst;
    wc.lpszClassName = L"WaveAMLbParent";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"WaveAMLbParent", L"lbp",
                                  WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                  40, 40, 240, 200, NULL, NULL, inst, NULL);
    CHECK(parent != NULL, "lb parent create failed");

    HWINEVENTHOOK hook = SetWinEventHook(EVENT_OBJECT_DESTROY, EVENT_OBJECT_DESTROY,
                                         inst, lb_winevent_cb, GetCurrentProcessId(),
                                         GetCurrentThreadId(), WINEVENT_INCONTEXT);   /* in-context: synchronous (out of context is queued) */
    CHECK(hook != NULL, "SetWinEventHook failed");

    /* Case 2a: Owner-draw listbox with 3 items -> exact order on non-last vs last delete */
    HWND lb = CreateWindowExW(0, L"ListBox", L"",
                              WS_CHILD | WS_VISIBLE | LBS_NOTIFY | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
                              10, 10, 160, 120, parent, (HMENU)201, inst, NULL);
    CHECK(lb != NULL, "owner-draw listbox create failed");
    g_lb_watch = lb;
    g_lb_orig_proc = (WNDPROC)SetWindowLongPtrW(lb, GWLP_WNDPROC, (LONG_PTR)lb_sub_proc);

    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"a");
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"b");
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"c");
    SendMessageA(lb, LB_SETITEMDATA, 0, 0xA001);
    SendMessageA(lb, LB_SETITEMDATA, 1, 0xB002);
    SendMessageA(lb, LB_SETITEMDATA, 2, 0xC003);

    /* Invalid indices must return LB_ERR and NOT send LB_RESETCONTENT */
    g_lb_nseq = 0;
    CHECK(SendMessageA(lb, LB_DELETESTRING, (WPARAM)-1, 0) == LB_ERR, "delete -1 should fail");
    CHECK(SendMessageA(lb, LB_DELETESTRING, 3, 0) == LB_ERR, "delete 3 should fail");
    CHECK(g_lb_nseq == 2 && g_lb_seq[0] == EV_LB_DEL && g_lb_seq[1] == EV_LB_DEL,
          "invalid LB_DELETESTRING emitted unexpected events (n=%d)", g_lb_nseq);

    /* Delete item 0 (2 remaining): DEL -> DESTROY_HOOK -> WM_DELETEITEM (NO RESET) */
    g_lb_nseq = 0;
    LRESULT r = SendMessageA(lb, LB_DELETESTRING, 0, 0);
    CHECK(r == 2, "delete 1st item returned %ld expected 2", (long)r);
    CHECK(g_lb_nseq == 3 && g_lb_seq[0] == EV_LB_DEL && g_lb_seq[1] == EV_LB_DESTROY_HOOK && g_lb_seq[2] == EV_LB_WM_DELETEITEM,
          "non-last delete seq mismatch (n=%d: %d,%d,%d)", g_lb_nseq, g_lb_seq[0], g_lb_seq[1], g_lb_seq[2]);
    CHECK(g_lb_last_del_id == 0 && g_lb_last_del_data == 0xA001, "1st WM_DELETEITEM data mismatch");

    /* Delete item 0 (1 remaining): DEL -> DESTROY_HOOK -> WM_DELETEITEM (NO RESET) */
    g_lb_nseq = 0;
    r = SendMessageA(lb, LB_DELETESTRING, 0, 0);
    CHECK(r == 1, "delete 2nd item returned %ld expected 1", (long)r);
    CHECK(g_lb_nseq == 3 && g_lb_seq[0] == EV_LB_DEL && g_lb_seq[1] == EV_LB_DESTROY_HOOK && g_lb_seq[2] == EV_LB_WM_DELETEITEM,
          "2nd non-last delete seq mismatch (n=%d)", g_lb_nseq);
    CHECK(g_lb_last_del_data == 0xB002, "2nd WM_DELETEITEM data mismatch");

    /* Delete last item (0 remaining): DEL -> DESTROY_HOOK -> LB_RESETCONTENT -> WM_DELETEITEM (once!) */
    g_lb_nseq = 0;
    r = SendMessageA(lb, LB_DELETESTRING, 0, 0);
    CHECK(r == 0, "delete last item returned %ld expected 0", (long)r);
    CHECK(SendMessageA(lb, LB_GETCOUNT, 0, 0) == 0, "count after emptying should be 0");
    CHECK(g_lb_nseq == 4 &&
          g_lb_seq[0] == EV_LB_DEL &&
          g_lb_seq[1] == EV_LB_DESTROY_HOOK &&
          g_lb_seq[2] == EV_LB_RESET &&
          g_lb_seq[3] == EV_LB_WM_DELETEITEM,
          "last delete seq mismatch (n=%d: %d,%d,%d,%d)",
          g_lb_nseq, g_lb_seq[0], g_lb_seq[1], g_lb_seq[2], g_lb_seq[3]);
    CHECK(g_lb_last_del_id == 0 && g_lb_last_del_data == 0xC003,
          "last WM_DELETEITEM mismatch id=%u data=0x%Ix", g_lb_last_del_id, g_lb_last_del_data);

    DestroyWindow(lb);

    /* Case 2b: LBS_OWNERDRAWFIXED | LBS_NODATA deleting down to 0 sends LB_RESETCONTENT on last item only */
    lb = CreateWindowExW(0, L"ListBox", L"",
                         WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED | LBS_NODATA,
                         10, 10, 160, 120, parent, (HMENU)202, inst, NULL);
    CHECK(lb != NULL, "nodata listbox create failed");
    g_lb_watch = lb;
    g_lb_orig_proc = (WNDPROC)SetWindowLongPtrW(lb, GWLP_WNDPROC, (LONG_PTR)lb_sub_proc);
    SendMessageA(lb, LB_SETCOUNT, 2, 0);

    g_lb_nseq = 0;
    CHECK(SendMessageA(lb, LB_DELETESTRING, 0, 0) == 1, "nodata delete 1st should return 1");
    CHECK(g_lb_nseq == 3 && g_lb_seq[0] == EV_LB_DEL && g_lb_seq[1] == EV_LB_DESTROY_HOOK && g_lb_seq[2] == EV_LB_WM_DELETEITEM,
          "nodata non-last delete seq mismatch (n=%d)", g_lb_nseq);

    g_lb_nseq = 0;
    CHECK(SendMessageA(lb, LB_DELETESTRING, 0, 0) == 0, "nodata delete last should return 0");
    CHECK(g_lb_nseq == 4 && g_lb_seq[0] == EV_LB_DEL && g_lb_seq[1] == EV_LB_DESTROY_HOOK &&
          g_lb_seq[2] == EV_LB_RESET && g_lb_seq[3] == EV_LB_WM_DELETEITEM,
          "nodata last delete seq mismatch (n=%d: %d,%d,%d,%d)",
          g_lb_nseq, g_lb_seq[0], g_lb_seq[1], g_lb_seq[2], g_lb_seq[3]);
    DestroyWindow(lb);

    /* Case 2c: Reentrant DestroyWindow inside LB_RESETCONTENT during LB_DELETESTRING of last item */
    lb = CreateWindowExW(0, L"ListBox", L"",
                         WS_CHILD | WS_VISIBLE | LBS_NOTIFY,
                         10, 10, 160, 120, parent, (HMENU)203, inst, NULL);
    CHECK(lb != NULL, "reentrant listbox create failed");
    g_lb_watch = lb;
    g_lb_orig_proc = (WNDPROC)SetWindowLongPtrW(lb, GWLP_WNDPROC, (LONG_PTR)lb_sub_proc);
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"sole");
    g_lb_destroy_on_reset = 1;
    r = SendMessageA(lb, LB_DELETESTRING, 0, 0);
    CHECK(r == LB_ERR, "reentrant destroy in LB_RESETCONTENT should return LB_ERR, got %ld", (long)r);
    CHECK(!IsWindow(lb), "reentrant listbox should be destroyed");

    /* Case 2d: Reentrant LB_INSERTSTRING inside WM_DELETEITEM returns live count(b), not stale pre-callback count */
    lb = CreateWindowExW(0, L"ListBox", L"",
                         WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED,
                         10, 10, 160, 120, parent, (HMENU)204, inst, NULL);
    CHECK(lb != NULL, "reentrant-insert listbox create failed");
    g_lb_watch = lb;
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)11);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)22);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)33);
    g_lb_insert_on_deleteitem = 1;
    r = SendMessageW(lb, LB_DELETESTRING, 1, 0);
    CHECK(r == 3, "reentrant insert during LB_DELETESTRING should return live count 3, got %ld", (long)r);
    CHECK(SendMessageW(lb, LB_GETCOUNT, 0, 0) == 3, "reentrant insert count should be 3");
    CHECK(SendMessageW(lb, LB_GETITEMDATA, 0, 0) == 99 &&
          SendMessageW(lb, LB_GETITEMDATA, 1, 0) == 11 &&
          SendMessageW(lb, LB_GETITEMDATA, 2, 0) == 33,
          "reentrant insert items mismatch");
    DestroyWindow(lb);

    /* Case 2e: EVENT_OBJECT_DESTROY hook inserts an item when last item is deleted -> no LB_RESETCONTENT wipe */
    lb = CreateWindowExW(0, L"ListBox", L"",
                         WS_CHILD | WS_VISIBLE | LBS_OWNERDRAWFIXED | LBS_HASSTRINGS,
                         10, 10, 160, 120, parent, (HMENU)205, inst, NULL);
    CHECK(lb != NULL, "hook-insert listbox create failed");
    g_lb_watch = lb;
    g_lb_orig_proc = (WNDPROC)SetWindowLongPtrW(lb, GWLP_WNDPROC, (LONG_PTR)lb_sub_proc);
    SendMessageA(lb, LB_ADDSTRING, 0, (LPARAM)"only");
    SendMessageA(lb, LB_SETITEMDATA, 0, 0xD004);
    g_lb_nseq = 0;
    g_lb_insert_on_destroy_hook = 1;
    r = SendMessageA(lb, LB_DELETESTRING, 0, 0);
    CHECK(r == 1, "EVENT_OBJECT_DESTROY hook insert should return live count 1, got %ld", (long)r);
    CHECK(SendMessageA(lb, LB_GETCOUNT, 0, 0) == 1, "item inserted in EVENT_OBJECT_DESTROY must survive (no LB_RESETCONTENT)");
    CHECK(SendMessageA(lb, LB_GETITEMDATA, 0, 0) == 0xE005, "reborn item data mismatch");
    CHECK(g_lb_nseq == 3 &&
          g_lb_seq[0] == EV_LB_DEL &&
          g_lb_seq[1] == EV_LB_DESTROY_HOOK &&
          g_lb_seq[2] == EV_LB_WM_DELETEITEM,
          "hook-insert delete seq mismatch (n=%d: %d,%d,%d)",
          g_lb_nseq, g_lb_seq[0], g_lb_seq[1], g_lb_seq[2]);
    CHECK(g_lb_last_del_data == 0xD004, "hook-insert WM_DELETEITEM data mismatch");
    DestroyWindow(lb);

    g_lb_watch = NULL;
    UnhookWinEvent(hook);
    DestroyWindow(parent);
    UnregisterClassW(L"WaveAMLbParent", inst);
}

int main(void)
{
    HINSTANCE inst = GetModuleHandleW(NULL);
    test_combo_dropped_destroy(inst);
    test_listbox_delete_reset(inst);
    if (g_fails) {
        printf("TEST_WAVE_AM_COMCTL_COMBO_1439 FAIL (%d/%d failed)\n", g_fails, g_checks);
        return 1;
    }
    printf("TEST_WAVE_AM_COMCTL_COMBO_1439 OK (%d checks)\n", g_checks);
    return 0;
}
