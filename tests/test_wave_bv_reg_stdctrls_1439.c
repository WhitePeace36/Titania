/*
 * Wave BV (1439): Win11 26100 Edit/ComboBox focus, WM_CTLCOLOREDIT, 0x0167
 * CBEC_KILLCOMBOFOCUS, and WM_SETREDRAW/WM_SETTEXT message-sequence parity
 * (user32:msg lines 8258, 8264, 8272, 8278, 8286).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <limits.h>

static int g_pass = 0, g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

enum {
    WHO_PARENT = 1,
    WHO_COMBO  = 2,
    WHO_EDIT   = 3
};

struct log_entry {
    int who;
    UINT msg;
    WPARAM wp;
    LPARAM lp;
    int nested;
};

static struct log_entry g_log[256];
static int g_nlog = 0;
static int g_recording = 0;

static WNDPROC g_old_combo = NULL;
static WNDPROC g_old_edit = NULL;
static LONG g_combo_depth = 0;
static LONG g_edit_depth = 0;

static void reset_log(void) { g_nlog = 0; }

static void record(int who, UINT msg, WPARAM wp, LPARAM lp, int nested)
{
    if (!g_recording || g_nlog >= (int)(sizeof(g_log) / sizeof(g_log[0]))) return;
    g_log[g_nlog].who = who;
    g_log[g_nlog].msg = msg;
    g_log[g_nlog].wp = wp;
    g_log[g_nlog].lp = lp;
    g_log[g_nlog].nested = nested;
    g_nlog++;
}

static int find_entry(int start, int who, UINT msg, int check_wp, WPARAM wp)
{
    for (int i = start; i < g_nlog; i++) {
        if (g_log[i].who == who && g_log[i].msg == msg && (!check_wp || g_log[i].wp == wp))
            return i;
    }
    return -1;
}

static int count_entries(int who, UINT msg, int check_wp, WPARAM wp)
{
    int c = 0;
    for (int i = 0; i < g_nlog; i++) {
        if (g_log[i].who == who && g_log[i].msg == msg && (!check_wp || g_log[i].wp == wp))
            c++;
    }
    return c;
}

static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KILLFOCUS || m == WM_COMMAND || m == WM_CTLCOLOREDIT || m == WM_CTLCOLORSTATIC ||
        m == WM_CTLCOLORBTN || m == 0x0167)
        record(WHO_PARENT, m, wp, lp, 0);
    return DefWindowProcA(h, m, wp, lp);
}

static LRESULT CALLBACK combo_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETFOCUS || m == WM_KILLFOCUS || m == WM_COMMAND || m == WM_CTLCOLOREDIT ||
        m == WM_LBUTTONUP || m == 0x0167 || m == CB_SETCURSEL)
        record(WHO_COMBO, m, wp, lp, g_combo_depth > 0);
    g_combo_depth++;
    LRESULT r = CallWindowProcA(g_old_combo, h, m, wp, lp);
    g_combo_depth--;
    return r;
}

static LRESULT CALLBACK edit_sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETFOCUS || m == WM_KILLFOCUS || m == EM_SETSEL || m == WM_SETTEXT)
        record(WHO_EDIT, m, wp, lp, g_edit_depth > 0);
    g_edit_depth++;
    LRESULT r = CallWindowProcA(g_old_edit, h, m, wp, lp);
    g_edit_depth--;
    return r;
}

#define ID_COMBO 15
#define ID_SEDIT 42

static void test_combo_edit_focus_and_redraw(void)
{
    HINSTANCE hi = GetModuleHandleA(NULL);

    WNDCLASSA wc = {0};
    wc.lpfnWndProc = parent_proc;
    wc.hInstance = hi;
    wc.lpszClassName = "WaveBvParent";
    RegisterClassA(&wc);

    WNDCLASSA cwc = {0};
    CHECK(GetClassInfoA(NULL, "ComboBox", &cwc), "GetClassInfoA ComboBox");
    g_old_combo = cwc.lpfnWndProc;
    cwc.hInstance = hi;
    cwc.lpfnWndProc = combo_sub_proc;
    cwc.lpszClassName = "WaveBvCombo";
    RegisterClassA(&cwc);

    HWND par = CreateWindowExA(0, "WaveBvParent", "P", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                               10, 10, 300, 300, NULL, NULL, hi, NULL);
    CHECK(par != NULL, "create parent");

    HWND combo = CreateWindowExA(0, "WaveBvCombo", "test",
                                 WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                                 5, 5, 120, 100, par, (HMENU)ID_COMBO, hi, NULL);
    CHECK(combo != NULL, "create combo");

    COMBOBOXINFO ci = { sizeof(ci) };
    CHECK(GetComboBoxInfo(combo, &ci) && ci.hwndItem != NULL, "GetComboBoxInfo");
    HWND edit = ci.hwndItem;
    g_old_edit = (WNDPROC)SetWindowLongPtrA(edit, GWLP_WNDPROC, (LONG_PTR)edit_sub_proc);

    HWND btn = CreateWindowExA(0, "Button", "OK", WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                               5, 50, 100, 24, par, NULL, hi, NULL);
    CHECK(btn != NULL, "create button");

    /* 1. msg.c:8258 — WM_SETFOCUS on empty ComboBox: EN_SETFOCUS -> EM_SETSEL -> CBN_SETFOCUS,
     *    zero WM_CTLCOLOREDIT before EN_SETFOCUS. */
    SetFocus(par);
    reset_log();
    g_recording = 1;
    SendMessageA(combo, WM_SETFOCUS, 0, (LPARAM)edit);
    g_recording = 0;

    int i_enf = find_entry(0, WHO_COMBO, WM_COMMAND, 1, MAKEWPARAM(1001, EN_SETFOCUS));
    int i_sel = find_entry(0, WHO_EDIT, EM_SETSEL, 1, 0);
    int i_cbf = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_SETFOCUS));
    int i_cc0 = find_entry(0, WHO_COMBO, WM_CTLCOLOREDIT, 0, 0);
    CHECK(i_enf >= 0 && i_sel > i_enf && i_cbf > i_sel,
          "8258 order: EN_SETFOCUS(%d) < EM_SETSEL(%d) < CBN_SETFOCUS(%d)", i_enf, i_sel, i_cbf);
    CHECK(i_cc0 < 0 || i_cc0 > i_sel,
          "8258 no WM_CTLCOLOREDIT before EN_SETFOCUS/EM_SETSEL (cc=%d enf=%d)", i_cc0, i_enf);
    CHECK(i_enf >= 0 && g_log[i_enf].nested == 1, "8258 EN_SETFOCUS nested in combo");
    CHECK(i_sel >= 0 && g_log[i_sel].lp == INT_MAX && g_log[i_sel].nested == 1,
          "8258 EM_SETSEL(0, INT_MAX) nested in edit");

    /* 2. msg.c:8264 — SetFocus(button) from empty ComboBox:
     *    WM_KILLFOCUS -> 0x0167 -> WM_LBUTTONUP (nested) -> CBN_SELENDCANCEL -> EM_SETSEL(0,0) -> CBN_KILLFOCUS -> WM_CTLCOLORBTN,
     *    and ZERO EN_KILLFOCUS to combo. */
    reset_log();
    g_recording = 1;
    SetFocus(btn);
    g_recording = 0;

    int i_kf   = find_entry(0, WHO_EDIT, WM_KILLFOCUS, 0, 0);
    int i_167  = find_entry(0, WHO_COMBO, 0x0167, 0, 0);
    int i_lbu  = find_entry(0, WHO_COMBO, WM_LBUTTONUP, 0, 0);
    int i_canc = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_SELENDCANCEL));
    int i_sel0 = find_entry(0, WHO_EDIT, EM_SETSEL, 1, 0);
    int i_cbk  = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_KILLFOCUS));
    int i_btn  = find_entry(0, WHO_PARENT, WM_CTLCOLORBTN, 0, 0);
    int n_enk  = count_entries(WHO_COMBO, WM_COMMAND, 1, MAKEWPARAM(1001, EN_KILLFOCUS));
    CHECK(i_kf >= 0 && i_167 > i_kf && i_lbu > i_167 && i_canc > i_lbu &&
          i_sel0 > i_canc && i_cbk > i_sel0 && i_btn > i_cbk,
          "8264 order: kf=%d 167=%d lbu=%d canc=%d sel0=%d cbk=%d btn=%d",
          i_kf, i_167, i_lbu, i_canc, i_sel0, i_cbk, i_btn);
    CHECK(i_lbu >= 0 && g_log[i_lbu].nested == 1, "8264 WM_LBUTTONUP nested in combo 0x0167");
    CHECK(n_enk == 0, "8264 zero EN_KILLFOCUS on combo (got %d)", n_enk);

    /* 3. msg.c:8272 — SetFocus(combo) with non-empty text:
     *    EN_SETFOCUS -> EM_SETSEL(0, INT_MAX) -> WM_CTLCOLOREDIT (combo nested, then parent) -> CBN_SETFOCUS. */
    SendMessageA(combo, WM_SETTEXT, 0, (LPARAM)"WaveBV Text");
    reset_log();
    g_recording = 1;
    SetFocus(combo);
    g_recording = 0;

    i_enf = find_entry(0, WHO_COMBO, WM_COMMAND, 1, MAKEWPARAM(1001, EN_SETFOCUS));
    i_sel = find_entry(0, WHO_EDIT, EM_SETSEL, 1, 0);
    int i_ccc = find_entry(0, WHO_COMBO, WM_CTLCOLOREDIT, 0, 0);
    int i_ccp = find_entry(0, WHO_PARENT, WM_CTLCOLOREDIT, 0, 0);
    i_cbf = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_SETFOCUS));
    CHECK(i_enf >= 0 && i_sel > i_enf && i_ccc > i_sel && i_ccp > i_ccc && i_cbf > i_ccp,
          "8272 order: enf=%d sel=%d ccc=%d ccp=%d cbf=%d", i_enf, i_sel, i_ccc, i_ccp, i_cbf);
    CHECK(i_ccc >= 0 && g_log[i_ccc].nested == 1, "8272 WM_CTLCOLOREDIT nested in combo");

    /* 4. msg.c:8278 — SetFocus(button) with non-empty selected text:
     *    EM_SETSEL(0,0) emits WM_CTLCOLOREDIT (combo nested, then parent) strictly before CBN_KILLFOCUS,
     *    with zero EN_KILLFOCUS. */
    reset_log();
    g_recording = 1;
    SetFocus(btn);
    g_recording = 0;

    i_kf   = find_entry(0, WHO_EDIT, WM_KILLFOCUS, 0, 0);
    i_167  = find_entry(0, WHO_COMBO, 0x0167, 0, 0);
    i_lbu  = find_entry(0, WHO_COMBO, WM_LBUTTONUP, 0, 0);
    i_canc = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_SELENDCANCEL));
    i_sel0 = find_entry(0, WHO_EDIT, EM_SETSEL, 1, 0);
    i_ccc  = find_entry(0, WHO_COMBO, WM_CTLCOLOREDIT, 0, 0);
    i_ccp  = find_entry(0, WHO_PARENT, WM_CTLCOLOREDIT, 0, 0);
    i_cbk  = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_KILLFOCUS));
    n_enk  = count_entries(WHO_COMBO, WM_COMMAND, 1, MAKEWPARAM(1001, EN_KILLFOCUS));
    CHECK(i_kf >= 0 && i_167 > i_kf && i_lbu > i_167 && i_canc > i_lbu &&
          i_sel0 > i_canc && i_ccc > i_sel0 && i_ccp > i_ccc && i_cbk > i_ccp,
          "8278 order: kf=%d 167=%d lbu=%d canc=%d sel0=%d ccc=%d ccp=%d cbk=%d",
          i_kf, i_167, i_lbu, i_canc, i_sel0, i_ccc, i_ccp, i_cbk);
    CHECK(i_ccc >= 0 && g_log[i_ccc].nested == 1, "8278 WM_CTLCOLOREDIT nested in combo 0x0167");
    CHECK(n_enk == 0, "8278 zero EN_KILLFOCUS on combo (got %d)", n_enk);

    /* 5. Dropped ComboBox losing focus must send CBN_SELENDCANCEL exactly once (not duplicated). */
    SendMessageA(combo, CB_ADDSTRING, 0, (LPARAM)"alpha");
    SetFocus(combo);
    SendMessageA(combo, CB_SHOWDROPDOWN, TRUE, 0);
    reset_log();
    g_recording = 1;
    SetFocus(btn);
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_SELENDCANCEL)) == 1,
          "dropped killfocus sends CBN_SELENDCANCEL once");
    CHECK(count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_COMBO, CBN_KILLFOCUS)) == 1,
          "dropped killfocus sends CBN_KILLFOCUS once");

    /* 6. msg.c:8286 — WM_SETREDRAW(FALSE) on ComboBox forwards to child Edit so CB_SETCURSEL's
     *    WM_SETTEXT suppresses EN_UPDATE / EN_CHANGE and EM_SETSEL suppresses WM_CTLCOLOREDIT. */
    SetFocus(combo);
    SendMessageA(combo, WM_SETREDRAW, FALSE, 0);
    reset_log();
    g_recording = 1;
    SendMessageA(combo, CB_SETCURSEL, 0, 0);
    g_recording = 0;
    CHECK(g_nlog == 3 &&
          g_log[0].who == WHO_COMBO && g_log[0].msg == CB_SETCURSEL &&
          g_log[1].who == WHO_EDIT  && g_log[1].msg == WM_SETTEXT &&
          g_log[2].who == WHO_EDIT  && g_log[2].msg == EM_SETSEL && g_log[2].lp == INT_MAX,
          "8286 exact 3-msg sequence under WM_SETREDRAW(FALSE) (nlog=%d)", g_nlog);
    CHECK(count_entries(WHO_COMBO, WM_COMMAND, 1, MAKEWPARAM(1001, EN_UPDATE)) == 0 &&
          count_entries(WHO_COMBO, WM_COMMAND, 1, MAKEWPARAM(1001, EN_CHANGE)) == 0,
          "8286 zero EN_UPDATE/EN_CHANGE under WM_SETREDRAW(FALSE)");
    char cbuf[64] = {0};
    GetWindowTextA(edit, cbuf, sizeof(cbuf));
    CHECK(strcmp(cbuf, "alpha") == 0, "8286 ComboBox edit text updated under WM_SETREDRAW(FALSE) (got '%s')", cbuf);
    SendMessageA(combo, WM_SETREDRAW, TRUE, 0);

    /* 7. Standalone single-line Edit preserves Win11 sl_edit_setfocus / sl_edit_killfocus
     *    and WM_SETREDRAW(FALSE/TRUE) gating of WM_SETTEXT EN_UPDATE/EN_CHANGE. */
    HWND sedit = CreateWindowExA(0, "Edit", "solo", WS_CHILD | WS_VISIBLE,
                                 5, 120, 120, 24, par, (HMENU)ID_SEDIT, hi, NULL);
    CHECK(sedit != NULL, "create standalone edit");
    SetFocus(par);
    reset_log();
    g_recording = 1;
    SetFocus(sedit);
    g_recording = 0;
    int s_cc = find_entry(0, WHO_PARENT, WM_CTLCOLOREDIT, 0, 0);
    int s_ef = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_SEDIT, EN_SETFOCUS));
    CHECK(s_cc >= 0 && s_ef > s_cc, "standalone Edit WM_CTLCOLOREDIT(%d) < EN_SETFOCUS(%d)", s_cc, s_ef);

    /* 7b. Caret-only empty-to-empty EM_SETSEL(2,2) from (0,0) must NOT emit WM_CTLCOLOREDIT;
     *     non-empty selection EM_SETSEL(0,3) DOES emit WM_CTLCOLOREDIT. */
    SendMessageA(sedit, EM_SETSEL, 0, 0);
    reset_log();
    g_recording = 1;
    SendMessageA(sedit, EM_SETSEL, 2, 2);
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_CTLCOLOREDIT, 0, 0) == 0 &&
          count_entries(WHO_PARENT, WM_CTLCOLORSTATIC, 0, 0) == 0,
          "caret-only EM_SETSEL(2,2) emits 0 WM_CTLCOLOR*");

    reset_log();
    g_recording = 1;
    SendMessageA(sedit, EM_SETSEL, 0, 3);
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_CTLCOLOREDIT, 0, 0) == 1 &&
          count_entries(WHO_PARENT, WM_CTLCOLORSTATIC, 0, 0) == 0,
          "non-empty EM_SETSEL(0,3) on normal Edit emits WM_CTLCOLOREDIT");

    reset_log();
    g_recording = 1;
    SetFocus(btn);
    g_recording = 0;
    int s_kf = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_SEDIT, EN_KILLFOCUS));
    CHECK(s_kf >= 0, "standalone Edit sends EN_KILLFOCUS (%d)", s_kf);

    SendMessageA(sedit, WM_SETREDRAW, FALSE, 0);
    reset_log();
    g_recording = 1;
    SendMessageA(sedit, WM_SETTEXT, 0, (LPARAM)"muted");
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_SEDIT, EN_UPDATE)) == 0 &&
          count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_SEDIT, EN_CHANGE)) == 0,
          "standalone Edit WM_SETREDRAW(FALSE) suppresses WM_SETTEXT EN_UPDATE/EN_CHANGE");
    char sbuf[64] = {0};
    GetWindowTextA(sedit, sbuf, sizeof(sbuf));
    CHECK(strcmp(sbuf, "muted") == 0, "standalone Edit text updated under WM_SETREDRAW(FALSE) (got '%s')", sbuf);

    SendMessageA(sedit, WM_SETREDRAW, TRUE, 0);
    reset_log();
    g_recording = 1;
    SendMessageA(sedit, WM_SETTEXT, 0, (LPARAM)"loud");
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_SEDIT, EN_UPDATE)) == 1 &&
          count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(ID_SEDIT, EN_CHANGE)) == 1,
          "standalone Edit WM_SETREDRAW(TRUE) restores WM_SETTEXT EN_UPDATE/EN_CHANGE");

    /* 8. ES_READONLY single-line Edit EM_SETSEL emits WM_CTLCOLORSTATIC (not WM_CTLCOLOREDIT),
     *    and caret-only empty-to-empty EM_SETSEL emits neither. */
    HWND ro_edit = CreateWindowExA(0, "Edit", "readonly", WS_CHILD | WS_VISIBLE | ES_READONLY,
                                   5, 150, 120, 24, par, (HMENU)43, hi, NULL);
    CHECK(ro_edit != NULL, "create readonly edit");
    SetFocus(ro_edit);
    SendMessageA(ro_edit, EM_SETSEL, 0, 0);
    reset_log();
    g_recording = 1;
    SendMessageA(ro_edit, EM_SETSEL, 3, 3);
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_CTLCOLORSTATIC, 0, 0) == 0 &&
          count_entries(WHO_PARENT, WM_CTLCOLOREDIT, 0, 0) == 0,
          "ES_READONLY caret-only EM_SETSEL(3,3) emits 0 WM_CTLCOLOR*");

    reset_log();
    g_recording = 1;
    SendMessageA(ro_edit, EM_SETSEL, 0, 4);
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_CTLCOLORSTATIC, 0, 0) == 1 &&
          count_entries(WHO_PARENT, WM_CTLCOLOREDIT, 0, 0) == 0,
          "ES_READONLY EM_SETSEL(0,4) emits WM_CTLCOLORSTATIC only");

    /* 9. Reparenting a ComboBox child Edit out to a normal parent via SetParent must switch
     *    WM_SETFOCUS/WM_KILLFOCUS to standalone Edit behavior (WM_CTLCOLOREDIT + EN_KILLFOCUS, no 0x0167). */
    HWND combo2 = CreateWindowExA(0, "ComboBox", "repar", WS_CHILD | WS_VISIBLE | CBS_DROPDOWN,
                                  5, 180, 120, 80, par, (HMENU)44, hi, NULL);
    CHECK(combo2 != NULL, "create combo2 for reparent test");
    COMBOBOXINFO ci2 = { sizeof(ci2) };
    CHECK(GetComboBoxInfo(combo2, &ci2) && ci2.hwndItem != NULL, "GetComboBoxInfo combo2");
    HWND rep_edit = ci2.hwndItem;
    SetParent(rep_edit, par);
    SetFocus(par);
    reset_log();
    g_recording = 1;
    SetFocus(rep_edit);
    g_recording = 0;
    int r_cc = find_entry(0, WHO_PARENT, WM_CTLCOLOREDIT, 0, 0);
    int r_ef = find_entry(0, WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(1001, EN_SETFOCUS));
    CHECK(r_cc >= 0 && r_ef > r_cc, "reparented Edit WM_CTLCOLOREDIT(%d) < EN_SETFOCUS(%d)", r_cc, r_ef);

    reset_log();
    g_recording = 1;
    SetFocus(btn);
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(1001, EN_KILLFOCUS)) == 1,
          "reparented Edit sends EN_KILLFOCUS to new parent");
    CHECK(count_entries(WHO_PARENT, 0x0167, 0, 0) == 0,
          "reparented Edit sends 0 bogus 0x0167 to new parent");

    /* Even after the original ComboBox is destroyed, the reparented Edit keeps working as standalone Edit. */
    DestroyWindow(combo2);
    SetFocus(par);
    reset_log();
    g_recording = 1;
    SetFocus(rep_edit);
    SetFocus(btn);
    g_recording = 0;
    CHECK(count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(1001, EN_SETFOCUS)) == 1 &&
          count_entries(WHO_PARENT, WM_COMMAND, 1, MAKEWPARAM(1001, EN_KILLFOCUS)) == 1 &&
          count_entries(WHO_PARENT, 0x0167, 0, 0) == 0,
          "reparented Edit keeps EN_SETFOCUS/EN_KILLFOCUS after original ComboBox destroyed");

    DestroyWindow(rep_edit);
    DestroyWindow(ro_edit);
    DestroyWindow(sedit);
    DestroyWindow(btn);
    DestroyWindow(combo);
    DestroyWindow(par);
    UnregisterClassA("WaveBvCombo", hi);
    UnregisterClassA("WaveBvParent", hi);
}

int main(void)
{
    test_combo_edit_focus_and_redraw();
    printf("test_wave_bv_reg_stdctrls_1439: %d passed, %d failed\n", g_pass, g_fail);
    if (g_fail == 0) printf("TEST_WAVE_BV_REG_STDCTRLS_1439 OK\n");
    return g_fail ? 1 : 0;
}
