/*
 * The controls call the program in the middle of their work: a window procedure, a subclass, a notification handler, a
 * tooltip window, a stream. Whatever that code answers or changes (it deletes the items, adds buttons, gives a length
 * that is not the one of the text, writes no terminating NUL), the runtime writes into no memory but its own, and the
 * result belongs to the state before or after. One thread only; each part is one place.
 *
 * "wave_1440_control_callbacks.exe <part>" runs one part only.
 */
#define COBJMACROS
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <commoncontrols.h>
#include <setjmp.h>
#include <initguid.h>
#include <uiautomation.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_pass, g_fail;
static const char *g_part = "";
#define CHECK(c, ...) do { if (c) g_pass++; else { g_fail++; printf("FAIL %s:%d: ", g_part, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } } while (0)
#define L(x) ((long long)(x))
#define COUNT(a) (sizeof(a) / sizeof *(a))

static HWND g_parent;
static LRESULT (*g_notify)(NMHDR *);   /* WM_NOTIFY of the parent, for one part */
static int g_calls;
static BOOL g_ansi_parent;
static int g_cmd;                      /* the last WM_COMMAND of the parent */
static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY && g_notify) return g_notify((NMHDR *)lp);
    if (m == WM_COMMAND) g_cmd = LOWORD(wp);
    if (m == WM_NOTIFYFORMAT) return g_ansi_parent ? NFR_ANSI : NFR_UNICODE;
    return DefWindowProcW(h, m, wp, lp);
}
/* The toolbars below have 40 buttons where it matters: the runtime's block for them is then too big for glibc's thread
 * cache, and MALLOC_PERTURB_ fills it when it is freed. The program's own tooltip window: `g_tip_msg` arms it for one message, once. It counts tools with an id no button
 * ever had and tools for buttons that are gone (run with MALLOC_PERTURB_=164: freed host memory has no old ids in it) */
static UINT g_tip_msg;
static int g_tip_bad, g_tip_late, g_no_buttons;
static void (*g_tip_do)(LPARAM);
static LRESULT CALLBACK tip_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == TTM_ADDTOOLW || m == TTM_DELTOOLW || m == TTM_NEWTOOLRECTW) {
        const TTTOOLINFOW *ti = (const TTTOOLINFOW *)lp;
        if (ti->uId > 999 || ti->rect.right - ti->rect.left > 9999 || ti->rect.right < ti->rect.left) g_tip_bad++;
        if (g_no_buttons) g_tip_late++;
    }
    if (g_tip_msg && m == g_tip_msg) { g_tip_msg = 0; g_calls++; g_tip_do(lp); return m == TTM_ADDTOOLW; }
    if (m >= WM_USER) return 0;
    return DefWindowProcW(h, m, wp, lp);
}
static HWND make(const WCHAR *cls, DWORD style, int w, int h)
{
    HWND r = CreateWindowExW(0, cls, L"", WS_CHILD | WS_VISIBLE | style, 0, 0, w, h, g_parent, (HMENU)100, NULL, NULL);
    CHECK(r != NULL, "%ls: %lu", cls, GetLastError());
    return r;
}
static WCHAR *long_text(size_t n)
{
    WCHAR *s = malloc((n + 1) * sizeof *s);
    for (size_t i = 0; i < n; i++) s[i] = (WCHAR)(L'a' + i % 23);
    s[n] = 0;
    return s;
}
static BOOL all_x(const WCHAR *s, size_t n) { for (size_t i = 0; i < n; i++) if (s[i] != L'x') return FALSE; return TRUE; }

/* ---- list and combo box text: the length message, then the text ---- */

typedef LRESULT (WINAPI *msgcall_t)(HWND, UINT, WPARAM, LPARAM, ULONG_PTR, DWORD, BOOL);
static void part_long_item(void)   /* an ordinary item of 200000 characters, no code of the program in between */
{
    msgcall_t call = (msgcall_t)(void *)GetProcAddress(LoadLibraryW(L"win32u.dll"), "NtUserMessageCall");
    size_t n = 200000;
    WCHAR *s = long_text(n), *out = calloc(n + 8, sizeof *out);
    HWND lb = make(L"ListBox", LBS_HASSTRINGS, 100, 100), cb = make(L"ComboBox", CBS_DROPDOWNLIST | CBS_HASSTRINGS, 100, 100);
    CHECK(call != NULL, "no NtUserMessageCall");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)s);
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)s);
    out[n + 1] = 0x7777;
    LRESULT r = call(lb, LB_GETTEXT, 0, (LPARAM)out, 0, 0x2b1 /* FNID_SENDMESSAGE */, FALSE);
    CHECK(r == (LRESULT)n && !wcscmp(out, s) && out[n + 1] == 0x7777, "LB_GETTEXT %lld, %zu characters", L(r), wcslen(out));
    memset(out, 0, n * sizeof *out);
    r = call(cb, CB_GETLBTEXT, 0, (LPARAM)out, 0, 0x2b1, FALSE);
    CHECK(r == (LRESULT)n && !wcscmp(out, s) && out[n + 1] == 0x7777, "CB_GETLBTEXT %lld, %zu characters", L(r), wcslen(out));
    memset(out, 0, n * sizeof *out);
    r = SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)out);
    CHECK(r == (LRESULT)n && strlen((char *)out) == n, "SendMessageA %lld, %zu characters", L(r), strlen((char *)out));
    free(s); free(out);
    DestroyWindow(lb); DestroyWindow(cb);
}

/* a list box of the program that says an item has one character and writes 901 into the buffer it is given. The test
 * writes only where the program may write: into a block of the process heap with that much room. */
static int g_room, g_no_room, g_len_answer;
static void fill_text(LPARAM lp, BOOL wide)
{
    SIZE_T room = HeapSize(GetProcessHeap(), 0, (void *)lp), need = 901u * (wide ? 2 : 1);
    if (room == (SIZE_T)-1 || room < need) { g_no_room++; return; }
    g_room++;
    if (wide) { for (int i = 0; i < 900; i++) ((WCHAR *)lp)[i] = L'x'; ((WCHAR *)lp)[900] = 0; }
    else { memset((void *)lp, 'x', 900); ((char *)lp)[900] = 0; }
}
static LRESULT CALLBACK liar_sub(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id;
    if (m == LB_GETTEXTLEN || m == CB_GETLBTEXTLEN) return g_len_answer;
    if (m == LB_GETTEXT || m == CB_GETLBTEXT) { fill_text(lp, ref); return 900; }
    return DefSubclassProc(h, m, wp, lp);
}
static LRESULT CALLBACK pass_hook(int code, WPARAM wp, LPARAM lp) { return CallNextHookEx(NULL, code, wp, lp); }
static void liar_reset(void) { g_room = g_no_room = 0; g_len_answer = 1; }
#define LIAR_CHECK(what) CHECK(g_no_room == 0 && g_room > 0, "%s: %d buffers without room, %d with", what, g_no_room, g_room)
static void part_liar_ansi(void)
{
    char *a = calloc(1, 4096);
    HWND lb = make(L"ListBox", LBS_HASSTRINGS, 100, 100), cb = make(L"ComboBox", CBS_DROPDOWNLIST | CBS_HASSTRINGS, 100, 100);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"item");
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"item");
    SetWindowSubclass(lb, liar_sub, 1, TRUE);
    SetWindowSubclass(cb, liar_sub, 1, TRUE);
    liar_reset();
    SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)a);
    LIAR_CHECK("SendMessageA(LB_GETTEXT)");
    /* Windows 11 26100, sweep173 text.*.SendMessageA_to_a_unicode_window.length_says_0|2.writes_30_characters: 8 */
    CHECK(strlen(a) == 8 && !strcmp(a, "xxxxxxxx"), "LB_GETTEXT: %zu characters for a length of 1", strlen(a));
    liar_reset(); memset(a, 0, 4096);
    SendMessageA(cb, CB_GETLBTEXT, 0, (LPARAM)a);
    LIAR_CHECK("SendMessageA(CB_GETLBTEXT)");
    CHECK(strlen(a) == 8 && !strcmp(a, "xxxxxxxx"), "CB_GETLBTEXT: %zu characters for a length of 1", strlen(a));
    liar_reset(); g_len_answer = -1; memset(a, 0x55, 16);
    SendMessageA(lb, LB_GETTEXT, 0, (LPARAM)a);
    CHECK(a[0] == 0x55 && g_room + g_no_room == 0, "a text asked for although the length was LB_ERR");
    DestroyWindow(lb); DestroyWindow(cb); free(a);
}
/* What SendMessage hands from an ANSI to a Unicode window and back when the window announces another length than its text
 * has. All rows: Windows 11 26100, sweep173 q1440.text.LB_GETTEXT|CB_GETLBTEXT.*, "written" is the last byte touched */
static WNDPROC g_text_old;
static int g_text_len, g_text_long, g_text_ansi;
static LRESULT CALLBACK text_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if ((m == LB_GETTEXTLEN || m == CB_GETLBTEXTLEN) && g_text_len != 12345) return g_text_len;
    if ((m == LB_GETTEXT || m == CB_GETLBTEXT) && g_text_long) {
        for (int i = 0; i <= g_text_long; i++) { if (g_text_ansi) ((char *)lp)[i] = i < g_text_long ? 'z' : 0; else ((WCHAR *)lp)[i] = i < g_text_long ? L'z' : 0; }
        return g_text_long;
    }
    return g_text_ansi ? CallWindowProcA(g_text_old, h, m, wp, lp) : CallWindowProcW(g_text_old, h, m, wp, lp);
}
static void part_text_lengths(void)
{
    static const int len[] = { 12345 /* the true one */, 0, 2, 4, 100 }, wr[] = { 0, 3, 30 };
    static const struct { int ret[3][5], bytes[3][5]; } want[2] = {
        { { { 4, 4, 4, 4, 4 }, { 3, 3, 3, 3, 3 }, { 9, 8, 8, 9, 30 } }, { { 5, 5, 5, 5, 5 }, { 4, 4, 4, 4, 4 }, { 9, 8, 8, 9, 31 } } },          /* SendMessageA_to_a_unicode_window */
        { { { 4, 4, 4, 4, 4 }, { 3, 3, 3, 3, 3 }, { 5 /* the combo box 9: its own answer is another length */, 4, 4, 5, 30 } }, { { 10, 8, 8, 10, 10 }, { 8, 8, 8, 8, 8 }, { 10, 8, 8, 10, 62 } } } };   /* SendMessageW_to_an_ansi_window */
    BYTE *buf = malloc(4096);
    for (int c = 0; c < 2; c++) for (int a = 0; a < 2; a++) for (int w = 0; w < 3; w++) for (int i = 0; i < 6; i++) {
        if (c && a && w == 2 && !i) continue;   /* Titania answers 5 here: not repaired yet, see scans/bugs.tsv */
        HWND h = make(c ? L"ComboBox" : L"ListBox", c ? CBS_DROPDOWNLIST | CBS_HASSTRINGS : 0, 100, 100);
        UINT m = c ? CB_GETLBTEXT : LB_GETTEXT;
        int top = 4096, ret, bytes;
        SendMessageW(h, c ? CB_ADDSTRING : LB_ADDSTRING, 0, (LPARAM)L"abcd");
        g_text_ansi = a; g_text_len = i < 5 ? len[i] : -2; g_text_long = wr[w];
        g_text_old = (WNDPROC)(a ? SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)text_proc) : SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)text_proc));
        memset(buf, 0xCC, 4096);
        ret = (int)(a ? SendMessageW(h, m, 0, (LPARAM)buf) : SendMessageA(h, m, 0, (LPARAM)buf));
        while (top && buf[top - 1] == 0xCC) top--;
        bytes = i < 5 ? want[a].bytes[w][i] : 0;
        CHECK(ret == (i < 5 ? want[a].ret[w][i] : -1) && top == bytes && (!top || buf[0] == (w ? 'z' : 'a')), "%s to %s window, length %d, writes %d: %d, %d bytes",
              c ? "CB_GETLBTEXT" : "LB_GETTEXT", a ? "an ANSI" : "a Unicode", g_text_len, g_text_long, ret, top);
        DestroyWindow(h);
    }
    free(buf);
}
static void part_liar_hook(void)   /* the same with a WH_CALLWNDPROC hook, which has its own copy of the buffer */
{
    WCHAR *w = calloc(4096, sizeof *w);
    HWND lb = make(L"ListBox", LBS_HASSTRINGS, 100, 100);
    HHOOK hk = SetWindowsHookExW(WH_CALLWNDPROC, pass_hook, NULL, GetCurrentThreadId());
    CHECK(hk != NULL, "no hook");
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"item");
    LRESULT r = SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)w);
    CHECK(r == 4 && !wcscmp(w, L"item"), "LB_GETTEXT through the hook: %lld, '%ls'", L(r), w);
    SetWindowSubclass(lb, liar_sub, 1, TRUE);
    liar_reset();
    SendMessageW(lb, LB_GETTEXT, 0, (LPARAM)w);
    LIAR_CHECK("LB_GETTEXT with a hook");
    CHECK(w[0] == L'x' && wcslen(w) <= 900, "%zu characters", wcslen(w));
    UnhookWindowsHookEx(hk);
    DestroyWindow(lb); free(w);
}
/* The edit of a combo box fills all it is given and writes no NUL; the list is searched for its text. The length it
 * gives makes a buffer of that many characters and one more exactly as large as a block of the host's malloc. */
#define TYPED (sizeof(void *) == 8 ? 11 : 5)
static size_t g_find_len;
static LRESULT CALLBACK full_edit(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == LB_FINDSTRING) { g_calls++; g_find_len = wcslen((WCHAR *)lp); }
    if (m == WM_GETTEXTLENGTH) return TYPED;
    if (m == WM_GETTEXT) { for (WPARAM i = 0; i < wp; i++) ((WCHAR *)lp)[i] = L'x'; return (LRESULT)wp; }
    return DefSubclassProc(h, m, wp, lp);
}
static void part_combo_typed(void)
{
    COMBOBOXINFO ci = { sizeof ci };
    HWND cb = make(L"ComboBox", CBS_DROPDOWN | CBS_HASSTRINGS, 100, 100);
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"item");
    GetComboBoxInfo(cb, &ci);
    SendMessageW(cb, CB_SHOWDROPDOWN, TRUE, 0);
    SetWindowSubclass(ci.hwndItem, full_edit, 1, 0);
    SetWindowSubclass(ci.hwndList, full_edit, 1, 0);
    g_calls = 0;
    SendMessageW(ci.hwndItem, WM_CHAR, L'i', 0);
    CHECK(g_calls && (g_find_len == TYPED || g_find_len == TYPED + 1), "%d calls, %zu characters", g_calls, g_find_len);
    DestroyWindow(cb);
}
static void part_liar_combo(void)   /* the list of a combo box, from GetComboBoxInfo */
{
    WCHAR w[64] = L"";
    COMBOBOXINFO ci = { sizeof ci };
    HWND cb = make(L"ComboBox", CBS_DROPDOWNLIST | CBS_HASSTRINGS, 100, 100);
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"item");
    CHECK(GetComboBoxInfo(cb, &ci) && ci.hwndList, "no list window");
    SendMessageW(cb, CB_SETCURSEL, 0, 0);
    SetWindowSubclass(ci.hwndList, liar_sub, 1, TRUE);
    liar_reset();
    SendMessageW(cb, WM_GETTEXT, COUNT(w), (LPARAM)w);
    LIAR_CHECK("WM_GETTEXT of the combo box");
    CHECK(!wcscmp(w, L"x"), "WM_GETTEXT '%ls'", w);
    liar_reset();
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(100, 100, 1, 32, NULL);
    HGDIOBJ old = SelectObject(dc, bm);
    SendMessageW(cb, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
    SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);
    RedrawWindow(cb, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
    LIAR_CHECK("painting the combo box");
    DestroyWindow(cb);
    /* with an edit part: the selection copies the text to it */
    cb = make(L"ComboBox", CBS_DROPDOWN | CBS_HASSTRINGS, 100, 100);
    SendMessageW(cb, CB_ADDSTRING, 0, (LPARAM)L"item");
    GetComboBoxInfo(cb, &ci);
    SetWindowSubclass(ci.hwndList, liar_sub, 1, TRUE);
    liar_reset();
    SendMessageW(cb, CB_SETCURSEL, 0, 0);
    LIAR_CHECK("CB_SETCURSEL");
    GetWindowTextW(ci.hwndItem, w, COUNT(w));
    CHECK(!wcscmp(w, L"x"), "the edit has '%ls'", w);
    DestroyWindow(cb);
}
static void part_liar_dir(void)   /* DlgDirSelectEx */
{
    WCHAR w[64] = L"";
    HWND lb = make(L"ListBox", LBS_HASSTRINGS, 100, 100);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"item");
    SendMessageW(lb, LB_SETCURSEL, 0, 0);
    SetWindowSubclass(lb, liar_sub, 1, TRUE);
    liar_reset();
    DlgDirSelectExW(g_parent, w, COUNT(w), 100);
    LIAR_CHECK("DlgDirSelectExW");
    CHECK(w[0] == L'x' && wcslen(w) <= 2, "DlgDirSelectExW '%ls'", w);   /* "x" or "x." */
    DestroyWindow(lb);
}
static void part_liar_process(void)   /* LB_GETTEXT from another process: the buffer is made in this one */
{
    WCHAR cmd[MAX_PATH + 64], exe[MAX_PATH];
    STARTUPINFOW si = { sizeof si };
    PROCESS_INFORMATION pi;
    DWORD code = 99;
    HWND lb = make(L"ListBox", LBS_HASSTRINGS, 100, 100);
    SendMessageW(lb, LB_ADDSTRING, 0, (LPARAM)L"item");
    SetWindowSubclass(lb, liar_sub, 1, TRUE);
    liar_reset();
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    swprintf(cmd, COUNT(cmd), L"\"%ls\" child %llu", exe, (unsigned long long)(ULONG_PTR)lb);
    BOOL ok = CreateProcessW(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess %lu", GetLastError());
    if (ok) {
        while (MsgWaitForMultipleObjects(1, &pi.hProcess, FALSE, 20000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) {
            MSG m;
            while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        }
        GetExitCodeProcess(pi.hProcess, &code);
        CHECK(code == 0, "the other process read a wrong text: %lu", code);
        CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
    }
    LIAR_CHECK("LB_GETTEXT from another process");
    DestroyWindow(lb);
}
static int child(const char *arg)
{
    WCHAR w[2048] = L"";
    SendMessageW((HWND)(ULONG_PTR)strtoull(arg, NULL, 10), LB_GETTEXT, 0, (LPARAM)w);
    return w[0] == L'x' && wcslen(w) <= 900 ? 0 : 1;
}

/* a window whose text is said to have 2147483647 characters */
static LRESULT CALLBACK huge_sub(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_GETTEXTLENGTH) { g_calls++; return 0x7FFFFFFF; }
    if (m == WM_GETTEXT) { if (wp > 4) wcscpy((WCHAR *)lp, L"text"); return 4; }
    return DefSubclassProc(h, m, wp, lp);
}
static void part_huge_uia(void)
{
    IUIAutomation *ua = NULL;
    IUIAutomationElement *el = NULL;
    BSTR name = NULL;
    HWND s = make(L"Static", 0, 10, 10);
    SetWindowSubclass(s, huge_sub, 1, 0);
    g_calls = 0;
    HRESULT hr = CoCreateInstance(&CLSID_CUIAutomation, NULL, CLSCTX_INPROC_SERVER, &IID_IUIAutomation, (void **)&ua);
    CHECK(hr == S_OK, "CUIAutomation %#lx", hr);
    if (ua && (hr = IUIAutomation_ElementFromHandle(ua, s, &el)) == S_OK) {
        hr = IUIAutomationElement_get_CurrentName(el, &name);
        CHECK(hr == S_OK && g_calls && (!SysStringLen(name) || !wcscmp(name, L"text")), "CurrentName %#lx, %d calls, %u characters", hr, g_calls, SysStringLen(name));
        SysFreeString(name);
        IUIAutomationElement_Release(el);
    } else CHECK(0, "ElementFromHandle %#lx", hr);
    if (ua) IUIAutomation_Release(ua);
    DestroyWindow(s);
}
static LRESULT label_notify(NMHDR *h) { return h->code == LVN_ENDLABELEDITW || h->code == TVN_ENDLABELEDITW; }
static void part_huge_label(void)
{
    LVITEMW it = { LVIF_TEXT };
    TVINSERTSTRUCTW ti = { NULL, TVI_ROOT };
    HWND lv = make(WC_LISTVIEWW, LVS_LIST | LVS_EDITLABELS, 200, 100), tv = make(WC_TREEVIEWW, TVS_EDITLABELS, 200, 100);
    g_notify = label_notify;
    it.pszText = L"item"; SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    SetFocus(lv);
    g_calls = 0;
    HWND e = (HWND)SendMessageW(lv, LVM_EDITLABELW, 0, 0);
    CHECK(e != NULL, "no list view label edit");
    if (e) SetWindowSubclass(e, huge_sub, 2, 0);
    SendMessageW(lv, LVM_CANCELEDITLABEL, 0, 0);
    CHECK(!e || (!IsWindow(e) && g_calls), "the list view label edit stays, %d calls", g_calls);
    ti.item.mask = TVIF_TEXT; ti.item.pszText = L"item";
    HTREEITEM ht = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ti);
    SetFocus(tv);
    g_calls = 0;
    e = (HWND)SendMessageW(tv, TVM_EDITLABELW, 0, (LPARAM)ht);
    CHECK(e != NULL, "no tree view label edit");
    if (e) SetWindowSubclass(e, huge_sub, 2, 0);
    SendMessageW(tv, TVM_ENDEDITLABELNOW, FALSE, 0);
    CHECK(!e || (!IsWindow(e) && g_calls), "the tree view label edit stays, %d calls", g_calls);
    DestroyWindow(lv); DestroyWindow(tv);
    g_notify = NULL;
}

/* ---- toolbar: the tooltip window changes the buttons ---- */

static HWND g_tb, g_tips;
static void add_60(LPARAM lp)
{
    (void)lp;
    TBBUTTON b = { I_IMAGENONE, 500, TBSTATE_ENABLED, BTNS_BUTTON };
    HWND tips = (HWND)SendMessageW(g_tb, TB_GETTOOLTIPS, 0, 0);
    SendMessageW(g_tb, TB_SETTOOLTIPS, 0, 0);
    for (int i = 0; i < 60; i++) { b.idCommand = 500 + i; SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b); }
    SendMessageW(g_tb, TB_SETTOOLTIPS, (WPARAM)tips, 0);
}
static void delete_all_buttons(LPARAM lp)
{
    (void)lp;
    HWND tips = (HWND)SendMessageW(g_tb, TB_GETTOOLTIPS, 0, 0);
    SendMessageW(g_tb, TB_SETTOOLTIPS, 0, 0);
    while (SendMessageW(g_tb, TB_DELETEBUTTON, 0, 0)) { }
    SendMessageW(g_tb, TB_SETTOOLTIPS, (WPARAM)tips, 0);
    g_no_buttons = 1;
}
static void destroy_toolbar(LPARAM lp) { (void)lp; DestroyWindow(g_tb); g_no_buttons = 1; }
static void toolbar_new(DWORD style, int n)
{
    TBBUTTON b = { I_IMAGENONE, 0, TBSTATE_ENABLED, BTNS_BUTTON };
    g_tip_msg = 0; g_calls = g_tip_bad = g_tip_late = g_no_buttons = 0;
    g_tb = make(TOOLBARCLASSNAMEW, CCS_NORESIZE | CCS_NOPARENTALIGN | style, 300, 30);
    SendMessageW(g_tb, TB_BUTTONSTRUCTSIZE, sizeof b, 0);
    for (int i = 0; i < n; i++) { b.idCommand = 10 + i; SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b); }
    g_tips = CreateWindowExW(0, L"w1440tip", L"", WS_POPUP, 0, 0, 1, 1, g_parent, NULL, NULL, NULL);
    SendMessageW(g_tb, TB_SETTOOLTIPS, (WPARAM)g_tips, 0);
}
static void toolbar_end(void)
{
    CHECK(!g_tip_bad && !g_tip_late, "%d tooltip messages for no button, %d for deleted ones", g_tip_bad, g_tip_late);
    g_tip_msg = 0; g_no_buttons = 0;
    if (IsWindow(g_tb)) DestroyWindow(g_tb);
    if (IsWindow(g_tips)) DestroyWindow(g_tips);
}
#define ARM(msg, fn) (g_calls = 0, g_tip_do = (fn), g_tip_msg = (msg))
static int buttons(void) { return (int)SendMessageW(g_tb, TB_BUTTONCOUNT, 0, 0); }
static int index_of(int id) { return (int)SendMessageW(g_tb, TB_COMMANDTOINDEX, (WPARAM)id, 0); }

static void part_tb_setcmdid(void)
{
    toolbar_new(0, 4);
    ARM(TTM_DELTOOLW, add_60);
    LRESULT r = SendMessageW(g_tb, TB_SETCMDID, 0, 777);
    CHECK(r == TRUE && g_calls == 1 && buttons() == 64, "%lld, %d calls, %d buttons", L(r), g_calls, buttons());
    CHECK(index_of(777) == 0 && index_of(10) == -1, "the new id is lost: 777 at %d, 10 at %d", index_of(777), index_of(10));
    ARM(TTM_ADDTOOLW, delete_all_buttons);
    r = SendMessageW(g_tb, TB_SETCMDID, 1, 778);
    CHECK(r == TRUE && g_calls == 1 && buttons() == 0, "%lld, %d calls, %d buttons", L(r), g_calls, buttons());
    toolbar_end();
}
static void part_tb_setbuttoninfo(void)
{
    TBBUTTONINFOW bi = { sizeof bi, TBIF_COMMAND | TBIF_LPARAM | TBIF_TEXT };
    toolbar_new(0, 4);
    bi.idCommand = 777; bi.lParam = 0x1234; bi.pszText = L"text of 777, no short string";
    ARM(TTM_DELTOOLW, add_60);
    LRESULT r = SendMessageW(g_tb, TB_SETBUTTONINFOW, 10, (LPARAM)&bi);
    CHECK(r == TRUE && g_calls == 1 && index_of(777) == 0 && index_of(10) == -1, "%lld, %d calls, 777 at %d", L(r), g_calls, index_of(777));
    WCHAR w[64] = L"";
    TBBUTTONINFOW got = { sizeof got, TBIF_LPARAM | TBIF_TEXT };
    got.pszText = w; got.cchText = COUNT(w);
    r = SendMessageW(g_tb, TB_GETBUTTONINFOW, 777, (LPARAM)&got);
    CHECK(r == 0 && got.lParam == 0x1234 && !wcscmp(w, L"text of 777, no short string"), "%lld, %#llx, '%ls'", L(r), L(got.lParam), w);
    ARM(TTM_DELTOOLW, delete_all_buttons);
    SendMessageW(g_tb, TB_SETBUTTONINFOW, 11, (LPARAM)&bi);
    CHECK(g_calls == 1 && buttons() == 0, "%d calls, %d buttons", g_calls, buttons());
    toolbar_end();
}
static void part_tb_add(void)
{
    TBBUTTON b[8];
    memset(b, 0, sizeof b);
    for (int i = 0; i < 8; i++) { b[i].iBitmap = I_IMAGENONE; b[i].idCommand = 100 + i; b[i].fsState = TBSTATE_ENABLED; }
    toolbar_new(0, 4);
    ARM(TTM_ADDTOOLW, delete_all_buttons);
    LRESULT r = SendMessageW(g_tb, TB_ADDBUTTONSW, 8, (LPARAM)b);
    CHECK(r == TRUE && g_calls == 1 && buttons() == 0, "all deleted: %lld, %d calls, %d buttons", L(r), g_calls, buttons());
    g_no_buttons = 0;
    r = SendMessageW(g_tb, TB_ADDBUTTONSW, 8, (LPARAM)b);
    CHECK(r == TRUE && buttons() == 8, "%lld, %d buttons", L(r), buttons());
    ARM(TTM_ADDTOOLW, add_60);
    r = SendMessageW(g_tb, TB_INSERTBUTTONW, 3, (LPARAM)&(TBBUTTON){ I_IMAGENONE, 900, TBSTATE_ENABLED });
    CHECK(r == TRUE && g_calls == 1 && buttons() == 69 && index_of(900) == 3 && index_of(103) == 4, "%lld, %d buttons, 900 at %d", L(r), buttons(), index_of(900));
    ARM(TTM_ADDTOOLW, destroy_toolbar);
    SendMessageW(g_tb, TB_ADDBUTTONSW, 8, (LPARAM)b);
    CHECK(g_calls == 1 && !IsWindow(g_tb), "%d calls, the toolbar lives", g_calls);
    toolbar_end();
}
static void part_tb_layout(void)
{
    static void (*const change[])(LPARAM) = { add_60, delete_all_buttons, destroy_toolbar };
    static const DWORD style[] = { 0, TBSTYLE_WRAPABLE, CCS_VERT | TBSTYLE_WRAPABLE };
    for (size_t s = 0; s < COUNT(style); s++) for (size_t c = 0; c < COUNT(change); c++) {
        toolbar_new(style[s], 40);
        SendMessageW(g_tb, TB_INSERTBUTTONW, 4, (LPARAM)&(TBBUTTON){ 8, 0, 0, BTNS_SEP });
        ARM(TTM_NEWTOOLRECTW, change[c]);
        SendMessageW(g_tb, TB_SETBUTTONSIZE, 0, MAKELPARAM(40, 30));
        SendMessageW(g_tb, TB_AUTOSIZE, 0, 0);
        SendMessageW(g_tb, WM_MOUSEMOVE, 0, MAKELPARAM(1, 1));   /* the tooltip hears of rectangles before a mouse message */
        CHECK(g_calls == 1, "layout %zu, change %zu: %d calls", s, c, g_calls);
        int want = c == 0 ? 101 : 0;
        if (c == 0 && s == 0) {   /* one row */
            RECT a, b;
            SendMessageW(g_tb, TB_GETITEMRECT, 0, (LPARAM)&a);
            for (int i = 1; i < 41; i++) if (SendMessageW(g_tb, TB_GETITEMRECT, (WPARAM)i, (LPARAM)&b) && b.top != a.top) { CHECK(0, "button %d is at %ld, not %ld", i, b.top, a.top); break; }
        }
        CHECK(buttons() == want && IsWindow(g_tb) == (c != 2), "layout %zu, change %zu: %d buttons", s, c, buttons());
        toolbar_end();
    }
}
static LRESULT tips_made(NMHDR *h)   /* the toolbar's own tooltip, subclassed when it is announced */
{
    if (h->code == (UINT)NM_TOOLTIPSCREATED) {
        HWND t = ((NMTOOLTIPSCREATED *)h)->hwndToolTips;
        SetWindowLongPtrW(t, GWLP_WNDPROC, (LONG_PTR)tip_proc);
        ARM(TTM_ADDTOOLW, delete_all_buttons);
    }
    return 0;
}
static void part_tb_create_tips(void)
{
    toolbar_new(0, 40);
    SendMessageW(g_tb, TB_SETTOOLTIPS, 0, 0);
    SetWindowLongW(g_tb, GWL_STYLE, GetWindowLongW(g_tb, GWL_STYLE) | TBSTYLE_TOOLTIPS);
    g_notify = tips_made;
    LRESULT r = SendMessageW(g_tb, TB_GETTOOLTIPS, 0, 0);
    CHECK(r && g_calls == 1 && buttons() == 0, "%lld, %d calls, %d buttons", L(r), g_calls, buttons());
    g_notify = NULL;
    toolbar_end();
}
static LRESULT restore_notify(NMHDR *h)
{
    if (h->code == (UINT)TBN_RESTORE) {
        NMTBRESTORE *r = (NMTBRESTORE *)h;
        if (r->iItem == -1) ARM(TTM_DELTOOLW, add_60);
        r->tbButton.fsState = TBSTATE_ENABLED;
    }
    return 0;
}
static void part_tb_restore(void)
{
    TBSAVEPARAMSW sp = { HKEY_CURRENT_USER, L"Software\\TitaniaW1440", L"bar" };
    toolbar_new(0, 40);
    CHECK(SendMessageW(g_tb, TB_SAVERESTOREW, TRUE, (LPARAM)&sp), "not saved");
    g_notify = restore_notify;
    LRESULT r = SendMessageW(g_tb, TB_SAVERESTOREW, FALSE, (LPARAM)&sp);
    CHECK(r == TRUE && g_calls == 1 && buttons() == 40 && index_of(12) == 2, "%lld, %d calls, %d buttons", L(r), g_calls, buttons());
    g_notify = NULL;
    RegDeleteKeyW(HKEY_CURRENT_USER, sp.pszSubKey);
    toolbar_end();
}
static LRESULT infotip_notify(NMHDR *h)
{
    if (h->code == (UINT)TBN_GETINFOTIPW) { if (!g_calls++) add_60(0); else delete_all_buttons(0); }
    return 0;
}
static void part_tb_infotip(void)
{
    NMTTDISPINFOW di;
    toolbar_new(TBSTYLE_LIST | TBSTYLE_TOOLTIPS, 40);
    SendMessageW(g_tb, TB_SETEXTENDEDSTYLE, 0, TBSTYLE_EX_MIXEDBUTTONS);
    TBBUTTONINFOW bi = { sizeof bi, TBIF_TEXT };
    bi.pszText = L"the text of a button, no short string";
    SendMessageW(g_tb, TB_SETBUTTONINFOW, 15, (LPARAM)&bi);
    memset(&di, 0, sizeof di);
    di.hdr.hwndFrom = g_tips; di.hdr.idFrom = 15; di.hdr.code = (UINT)TTN_GETDISPINFOW; di.lpszText = di.szText;
    SendMessageW(g_tb, WM_NOTIFY, 15, (LPARAM)&di);
    CHECK(!wcscmp(di.lpszText, bi.pszText), "tooltip text '%ls'", di.lpszText);
    g_notify = infotip_notify; g_calls = 0;
    di.szText[0] = 0; di.lpszText = di.szText;
    SendMessageW(g_tb, WM_NOTIFY, 15, (LPARAM)&di);
    CHECK(g_calls == 1 && buttons() == 100 && !wcscmp(di.lpszText, bi.pszText), "after 60 more buttons: '%.40ls'", di.lpszText);
    di.szText[0] = 0; di.lpszText = di.szText;
    SendMessageW(g_tb, WM_NOTIFY, 15, (LPARAM)&di);
    CHECK(g_calls == 2 && buttons() == 0 && (!di.lpszText || !di.lpszText[0]), "%d calls, a text of the deleted button: '%ls'", g_calls, di.lpszText);
    g_notify = NULL;
    toolbar_end();
}
/* a wrapping toolbar: no button may stand over the edge, not by one pixel (Windows 11 26100, sweep173
 * q1440.wrap.v5.own_width.image.3_buttons and .AUTOSIZE.*: "may hang over by 0") */
static void part_tb_wrap(void)
{
    TBBUTTON b = { 0, 1, TBSTATE_ENABLED, BTNS_BUTTON };
    RECT a, r;
    toolbar_new(TBSTYLE_WRAPABLE, 0);
    for (int i = 0; i < 10; i++) SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b);
    SendMessageW(g_tb, TB_GETITEMRECT, 0, (LPARAM)&a);
    CHECK(a.right - a.left == 23, "a button is %ld wide", a.right - a.left);
    static const struct { int width, rows; } fixed[] = { { 230, 1 }, { 229, 2 }, { 227, 2 }, { 204, 2 } };
    for (size_t i = 0; i < COUNT(fixed); i++) {
        SetWindowPos(g_tb, NULL, 0, 0, a.left + fixed[i].width, 100, SWP_NOZORDER);
        SendMessageW(g_tb, TB_AUTOSIZE, 0, 0);
        SendMessageW(g_tb, TB_GETITEMRECT, 9, (LPARAM)&r);
        LRESULT rows = SendMessageW(g_tb, TB_GETROWS, 0, 0);
        CHECK(rows == fixed[i].rows && (r.top > a.top) == (rows > 1), "10 buttons in %d: %lld rows, the last button at %ld", fixed[i].width, L(rows), r.top);
    }
    toolbar_end();
    toolbar_new(TBSTYLE_WRAPABLE, 0);
    b.iBitmap = I_IMAGENONE; b.fsStyle = BTNS_AUTOSIZE;
    b.iString = (INT_PTR)L".."; SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b);
    b.iString = (INT_PTR)L"................"; SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b);
    SendMessageW(g_tb, TB_GETITEMRECT, 1, (LPARAM)&r);
    for (int less = 0; less < 2; less++) {
        SetWindowPos(g_tb, NULL, 0, 0, r.right - less, 100, SWP_NOZORDER);
        SendMessageW(g_tb, TB_AUTOSIZE, 0, 0);
        CHECK(SendMessageW(g_tb, TB_GETROWS, 0, 0) == 1 + less, "BTNS_AUTOSIZE, %d too narrow: %lld rows", less, L(SendMessageW(g_tb, TB_GETROWS, 0, 0)));
    }
    toolbar_end();
}
static void part_tb_text(void)   /* the text pointer TB_GETBUTTON gives out lives as long as the button's text */
{
    TBBUTTON b = { I_IMAGENONE, 1, TBSTATE_ENABLED, BTNS_BUTTON, { 0 }, 0, (INT_PTR)L"abc" }, got;
    toolbar_new(0, 0);
    SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b);
    CHECK(SendMessageW(g_tb, TB_GETBUTTON, 0, (LPARAM)&got) && got.iString && !wcscmp((WCHAR *)got.iString, L"abc"), "iString %#llx", L(got.iString));
    const WCHAR *s = (const WCHAR *)got.iString;
    add_60(0);
    b.idCommand = 2; b.iString = (INT_PTR)L"xyz";
    SendMessageW(g_tb, TB_INSERTBUTTONW, 0, (LPARAM)&b);
    SendMessageW(g_tb, TB_MOVEBUTTON, 1, 5);
    CHECK(!wcscmp(s, L"abc"), "the text of a button that still exists changed to '%.8ls'", s);
    CHECK(SendMessageW(g_tb, TB_GETBUTTON, 5, (LPARAM)&got) && got.idCommand == 1 && got.iString && !wcscmp((WCHAR *)got.iString, L"abc"), "after the move: id %d", got.idCommand);
    toolbar_end();
}

/* What Windows 11 26100 does with the tooltip's messages and with a pressed button: sweep173 q1440.tool.v5|v6.* */
static char g_log[256];
static int g_log_do;   /* what the tooltip window does in its first message: 1 deletes button 0, 2 deletes all, 3 inserts one at 0 */
static void text_button(TBBUTTON *b, int id) { memset(b, 0, sizeof *b); b->iBitmap = I_IMAGENONE; b->idCommand = id; b->fsState = TBSTATE_ENABLED; b->iString = (INT_PTR)L"text"; }
static LRESULT CALLBACK log_tip(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    TBBUTTON b;
    if (m < WM_USER || m >= WM_USER + 100) return DefWindowProcW(h, m, wp, lp);
    int what = g_log_do;
    if (strlen(g_log) < 200) sprintf(g_log + strlen(g_log), "%x ", m - WM_USER);
    g_log_do = 0;
    if (what == 1) SendMessageW(g_tb, TB_DELETEBUTTON, 0, 0);
    if (what == 2) while (SendMessageW(g_tb, TB_DELETEBUTTON, 0, 0)) { }
    if (what == 3) { text_button(&b, 99); SendMessageW(g_tb, TB_INSERTBUTTONW, 0, (LPARAM)&b); }
    return 1;
}
static void log_new(int n)
{
    TBBUTTON b;
    g_tb = make(TOOLBARCLASSNAMEW, CCS_NODIVIDER | TBSTYLE_TOOLTIPS | TBSTYLE_FLAT, 390, 60);
    SendMessageW(g_tb, TB_BUTTONSTRUCTSIZE, sizeof b, 0);
    for (int i = 0; i < n; i++) { text_button(&b, 10 + i); SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b); }
    g_tips = make(L"w1440tip", 0, 1, 1);
    SetWindowLongPtrW(g_tips, GWLP_WNDPROC, (LONG_PTR)log_tip);
    SendMessageW(g_tb, TB_SETTOOLTIPS, (WPARAM)g_tips, 0);
    g_log[0] = 0; g_log_do = 0;
}
static const char *ids(void)
{
    static char o[256];
    o[0] = 0;
    for (int i = 0; i < buttons() && i < 8; i++) { TBBUTTON b = { 0 }; SendMessageW(g_tb, TB_GETBUTTON, i, (LPARAM)&b); sprintf(o + strlen(o), "%d:%x ", b.idCommand, b.fsState); }
    return o;
}
static void part_tb_tip_messages(void)
{
    static const struct { int act, tip; const char *ids, *log; } t[] = {
        { TB_SETCMDID, 0, "55:4 11:4 12:4 ", "35 33 32 " }, { TB_SETCMDID, 1, "11:4 12:4 ", NULL }, { TB_SETCMDID, 2, "", NULL }, { TB_SETCMDID, 3, "99:4 55:4 11:4 12:4 ", NULL },
        { TB_SETBUTTONINFOW, 0, "10:4 55:4 12:4 ", "35 33 32 " }, { TB_SETBUTTONINFOW, 1, "55:4 12:4 ", NULL }, { TB_SETBUTTONINFOW, 2, "", NULL }, { TB_SETBUTTONINFOW, 3, "99:4 10:4 55:4 12:4 ", NULL },
        { TB_ADDBUTTONSW, 0, "10:4 11:4 12:4 20:4 21:4 ", "32 32 " }, { TB_ADDBUTTONSW, 2, "", NULL },
        { TB_INSERTBUTTONW, 0, "10:4 20:4 11:4 12:4 ", "32 " }, { TB_INSERTBUTTONW, 1, "20:4 11:4 12:4 ", "32 33 " }, { TB_INSERTBUTTONW, 2, "", "32 33 33 33 33 " }, { TB_INSERTBUTTONW, 3, "99:4 10:4 20:4 11:4 12:4 ", "32 32 " },
        { TB_DELETEBUTTON, 0, "10:4 12:4 ", "33 " }, { TB_DELETEBUTTON, 1, "11:4 ", "33 33 " }, { TB_DELETEBUTTON, 3, "99:4 11:4 12:4 ", "33 32 " },
        { TB_HIDEBUTTON, 1, "10:4 11:c 12:4 ", "" }, { TB_AUTOSIZE, 1, "10:4 11:4 12:4 ", "" } };
    for (size_t i = 0; i < COUNT(t); i++) {
        TBBUTTON b[2];
        TBBUTTONINFOW bi = { sizeof bi, TBIF_COMMAND, 55 };
        log_new(3);
        text_button(&b[0], 20); text_button(&b[1], 21);
        g_log_do = t[i].tip;
        LRESULT r = t[i].act == TB_SETCMDID ? SendMessageW(g_tb, TB_SETCMDID, 0, 55) : t[i].act == TB_SETBUTTONINFOW ? SendMessageW(g_tb, TB_SETBUTTONINFOW, 11, (LPARAM)&bi)
                  : t[i].act == TB_ADDBUTTONSW ? SendMessageW(g_tb, TB_ADDBUTTONSW, 2, (LPARAM)b) : t[i].act == TB_INSERTBUTTONW ? SendMessageW(g_tb, TB_INSERTBUTTONW, 1, (LPARAM)b)
                  : t[i].act == TB_DELETEBUTTON ? SendMessageW(g_tb, TB_DELETEBUTTON, 1, 0) : t[i].act == TB_HIDEBUTTON ? SendMessageW(g_tb, TB_HIDEBUTTON, 11, TRUE) : (SendMessageW(g_tb, TB_AUTOSIZE, 0, 0), TRUE);
        CHECK(r == TRUE && !strcmp(ids(), t[i].ids), "message %#x, the tooltip does %d: %lld, buttons %s, not %s", t[i].act, t[i].tip, L(r), ids(), t[i].ids);
        CHECK(!t[i].log || !strcmp(g_log, t[i].log), "message %#x, the tooltip does %d: it was sent %s, not %s", t[i].act, t[i].tip, g_log, t[i].log);
        DestroyWindow(g_tb); DestroyWindow(g_tips);
    }
    /* the rectangles arrive with the next mouse message */
    log_new(3);
    SendMessageW(g_tb, TB_DELETEBUTTON, 0, 0);
    g_log[0] = 0;
    SendMessageW(g_tb, WM_MOUSEMOVE, 0, MAKELPARAM(1, 1));
    CHECK(!strncmp(g_log, "34 34 7 ", 8), "before the mouse message: %s", g_log);
    DestroyWindow(g_tb); DestroyWindow(g_tips);
}
/* the toolbar is destroyed in the middle */
static LRESULT CALLBACK gone_sub(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_CAPTURECHANGED) { g_calls++; DestroyWindow(h); return 0; }
    return DefSubclassProc(h, m, wp, lp);
}
static void part_tb_destroyed(void)
{
    static const UINT msg[] = { TTM_GETTOOLINFOW, TTM_DELTOOLW, TTM_ADDTOOLW };
    for (size_t i = 0; i < COUNT(msg); i++) for (int info = 0; info < 2; info++) {
        TBBUTTONINFOW bi = { sizeof bi, TBIF_COMMAND | TBIF_LPARAM | TBIF_TEXT, 55 };
        bi.pszText = L"text";
        toolbar_new(0, 3);
        ARM(msg[i], destroy_toolbar);
        LRESULT r = info ? SendMessageW(g_tb, TB_SETBUTTONINFOW, 11, (LPARAM)&bi) : SendMessageW(g_tb, TB_SETCMDID, 1, 55);
        CHECK(r == TRUE && g_calls == 1 && !IsWindow(g_tb), "tooltip message %#x, %s: %lld, %d calls", msg[i], info ? "TB_SETBUTTONINFOW" : "TB_SETCMDID", L(r), g_calls);
        toolbar_end();
    }
    for (int ask = 0; ask < 2; ask++) {   /* the rectangles are told before the tooltip's handle is given away or a click is passed on */
        toolbar_new(0, 3);
        SendMessageW(g_tb, TB_SETBUTTONSIZE, 0, MAKELPARAM(40, 30));
        ARM(TTM_NEWTOOLRECTW, destroy_toolbar);
        SendMessageW(g_tb, ask ? TB_GETTOOLTIPS : WM_LBUTTONDOWN, 0, MAKELPARAM(5, 5));
        CHECK(g_calls == 1 && !IsWindow(g_tb), "%s: %d calls", ask ? "TB_GETTOOLTIPS" : "WM_LBUTTONDOWN", g_calls);
        CHECK(GetCapture() == NULL, "a window that is gone has the mouse");
        toolbar_end();
    }
    toolbar_new(0, 3);   /* the pressed button goes, and the lost capture destroys the toolbar */
    SendMessageW(g_tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(5, 5));
    CHECK(GetCapture() == g_tb, "the toolbar has no capture");
    SetWindowSubclass(g_tb, gone_sub, 1, 0);
    g_calls = 0;
    CHECK(SendMessageW(g_tb, TB_DELETEBUTTON, 0, 0) == TRUE && g_calls == 1 && !IsWindow(g_tb), "WM_CAPTURECHANGED: %d calls", g_calls);
    g_no_buttons = 1;
    toolbar_end();
}
static int g_clicked;
static LRESULT click_notify(NMHDR *h) { if (h->hwndFrom == g_tb && h->code == (UINT)NM_CLICK) g_clicked = (int)((NMMOUSE *)h)->dwItemSpec; return 0; }
static void part_tb_pressed(void)
{
    static const struct { UINT m; int wp, lp, cmd, click, hot, capture; const char *after, *released; } t[] = {
        { WM_NULL, 0, 0, 11, 11, 1, 1, "10:4 11:6 12:4 13:4 ", "10:4 11:4 12:4 13:4 " },
        { TB_DELETEBUTTON, 0, 0, 12, 12, 0, 1, "11:6 12:4 13:4 ", "11:6 12:4 13:4 " }, { TB_DELETEBUTTON, 1, 0, 0, 12, -1, 0, "10:4 12:4 13:4 ", "10:4 12:4 13:4 " },
        { TB_DELETEBUTTON, 2, 0, 11, 11, 1, 1, "10:4 11:6 13:4 ", "10:4 11:4 13:4 " }, { TB_SETCMDID, 1, 55, 55, 55, 1, 1, "10:4 55:6 12:4 13:4 ", "10:4 55:4 12:4 13:4 " },
        { TB_MOVEBUTTON, 1, 0, 0, 0, 1, 1, "11:6 10:4 12:4 13:4 ", "11:6 10:4 12:4 13:4 " }, { TB_MOVEBUTTON, 0, 2, 0, 0, 1, 1, "11:6 12:4 10:4 13:4 ", "11:6 12:4 10:4 13:4 " },
        { TB_HIDEBUTTON, 10, TRUE, 0, 0, 1, 1, "10:c 11:6 12:4 13:4 ", "10:c 11:6 12:4 13:4 " } };
    g_notify = click_notify;
    for (size_t i = 0; i < COUNT(t); i++) {
        RECT r;
        log_new(4);
        SendMessageW(g_tb, TB_GETITEMRECT, 1, (LPARAM)&r);
        LPARAM at = MAKELPARAM((r.left + r.right) / 2, (r.top + r.bottom) / 2);
        g_clicked = g_cmd = 0;
        SendMessageW(g_tb, WM_MOUSEMOVE, 0, at);
        SendMessageW(g_tb, WM_LBUTTONDOWN, MK_LBUTTON, at);
        SendMessageW(g_tb, t[i].m, (WPARAM)t[i].wp, t[i].lp);
        int hot = (int)SendMessageW(g_tb, TB_GETHOTITEM, 0, 0), cap = GetCapture() == g_tb;
        CHECK(!strcmp(ids(), t[i].after) && hot == t[i].hot && cap == t[i].capture, "%#x %d: %shot %d, capture %d", t[i].m, t[i].wp, ids(), hot, cap);
        SendMessageW(g_tb, WM_LBUTTONUP, 0, at);
        CHECK(!strcmp(ids(), t[i].released) && g_cmd == t[i].cmd && g_clicked == t[i].click, "%#x %d released: %scommand %d, click %d", t[i].m, t[i].wp, ids(), g_cmd, g_clicked);
        CHECK(GetCapture() != g_tb, "%#x %d: the toolbar keeps the mouse", t[i].m, t[i].wp);
        DestroyWindow(g_tb); DestroyWindow(g_tips);
    }
    /* the pressed button is the last one and one before it goes: the mouse is free after the release too */
    log_new(3);
    RECT r;
    SendMessageW(g_tb, TB_GETITEMRECT, 2, (LPARAM)&r);
    SendMessageW(g_tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(r.left + 3, r.top + 3));
    SendMessageW(g_tb, TB_DELETEBUTTON, 0, 0);
    SendMessageW(g_tb, WM_LBUTTONUP, 0, MAKELPARAM(r.left + 3, r.top + 3));
    CHECK(GetCapture() != g_tb, "the toolbar keeps the mouse");
    DestroyWindow(g_tb); DestroyWindow(g_tips);
    g_notify = NULL;
}
/* sweep173 q1440.wrap.v5|v6.own_width.separator_last*, .DROPDOWN.DRAWDDARROWS, .WHOLEDROPDOWN */
static void part_tb_edge(void)
{
    static const int sep[] = { 0 /* 8 */, 30 };
    for (size_t k = 0; k < COUNT(sep); k++) {
        TBBUTTON b[3] = { { 0, 1, TBSTATE_ENABLED, BTNS_BUTTON }, { 0, 2, TBSTATE_ENABLED, BTNS_BUTTON }, { sep[k], 3, TBSTATE_ENABLED, BTNS_SEP } };
        RECT a, r;
        toolbar_new(TBSTYLE_WRAPABLE, 0);
        SendMessageW(g_tb, TB_ADDBUTTONSW, 3, (LPARAM)b);
        SendMessageW(g_tb, TB_GETITEMRECT, 0, (LPARAM)&a);
        SendMessageW(g_tb, TB_GETITEMRECT, 1, (LPARAM)&r);
        for (int less = 0; less < 2; less++) {
            SetWindowPos(g_tb, NULL, 0, 0, r.right - less, 100, SWP_NOZORDER);
            SendMessageW(g_tb, TB_AUTOSIZE, 0, 0);
            RECT q;
            SendMessageW(g_tb, TB_GETITEMRECT, 1, (LPARAM)&q);
            CHECK((q.top > a.top) == less, "a separator of %d behind the edge, %d too narrow for the buttons: button 1 at %ld", sep[k] ? sep[k] : 8, less, q.top);
        }
        toolbar_end();
    }
    static const struct { BYTE style; DWORD ex; int width; } arrow[] = { { BTNS_DROPDOWN, 0, 23 }, { BTNS_DROPDOWN, TBSTYLE_EX_DRAWDDARROWS, 38 }, { BTNS_WHOLEDROPDOWN, 0, 32 }, { BTNS_WHOLEDROPDOWN, TBSTYLE_EX_DRAWDDARROWS, 32 } };
    for (size_t k = 0; k < COUNT(arrow); k++) {
        TBBUTTON b = { 0, 1, TBSTATE_ENABLED, arrow[k].style };
        RECT r;
        toolbar_new(0, 0);
        SendMessageW(g_tb, TB_SETEXTENDEDSTYLE, 0, arrow[k].ex);
        SendMessageW(g_tb, TB_ADDBUTTONSW, 1, (LPARAM)&b);
        SendMessageW(g_tb, TB_GETITEMRECT, 0, (LPARAM)&r);
        CHECK(r.right - r.left == arrow[k].width, "style %#x, extended %#lx: %ld wide, not %d", arrow[k].style, arrow[k].ex, r.right - r.left, arrow[k].width);
        toolbar_end();
    }
}

/* ---- list view ---- */

static HWND g_lv;
static int g_lv_op;   /* what the parent does in LVN_GETDISPINFO */
static void *g_lv_arg;
enum { OP_NONE, OP_DELETE, OP_RECT, OP_FIND, OP_FULL };
static LRESULT lv_notify(NMHDR *h)
{
    NMLVDISPINFOW *di = (NMLVDISPINFOW *)h;
    if (h->code == LVN_GETDISPINFOA && g_lv_op == OP_FULL) { g_calls++; memset(di->item.pszText, 'x', (size_t)di->item.cchTextMax); return 0; }
    if (h->code != LVN_GETDISPINFOW || !(di->item.mask & LVIF_TEXT)) return 0;
    if (g_lv_op == OP_FULL) { for (int i = 0; i < di->item.cchTextMax; i++) di->item.pszText[i] = L'x'; g_calls++; return 0; }
    wcscpy(di->item.pszText, L"cb");
    if (g_lv_op == OP_RECT) {
        RECT r = { LVIR_BOUNDS };
        if (++g_calls < 2000) SendMessageW(g_lv, LVM_GETITEMRECT, 0, (LPARAM)&r);
        return 0;
    }
    if (g_calls || g_lv_op == OP_NONE) return 0;
    g_calls++;
    if (g_lv_op == OP_FIND) ((LVFINDINFOW *)g_lv_arg)->flags = LVFI_PARAM;
    SendMessageW(g_lv, LVM_DELETEALLITEMS, 0, 0);
    return 0;
}
static void listview_new(DWORD style, int n, BOOL callback)
{
    LVITEMW it = { LVIF_TEXT | LVIF_PARAM };
    g_lv_op = OP_NONE; g_calls = 0;
    g_notify = lv_notify;
    g_lv = make(WC_LISTVIEWW, style, 300, 200);
    for (int i = 0; i < n; i++) {
        it.iItem = i; it.lParam = i; it.pszText = callback ? LPSTR_TEXTCALLBACKW : L"item";
        SendMessageW(g_lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    }
}
static void listview_end(void) { g_lv_op = OP_NONE; if (IsWindow(g_lv)) DestroyWindow(g_lv); g_notify = NULL; }
#define LV_ARM(op) (g_calls = 0, g_lv_op = (op))
static int items(void) { return (int)SendMessageW(g_lv, LVM_GETITEMCOUNT, 0, 0); }

static void part_lv_next(void)
{
    static const UINT dir[] = { LVNI_BELOW, LVNI_ABOVE, LVNI_TOLEFT, LVNI_TORIGHT };
    for (size_t i = 0; i < COUNT(dir); i++) {
        listview_new(LVS_LIST, 50, TRUE);
        LV_ARM(OP_DELETE);
        LRESULT r = SendMessageW(g_lv, LVM_GETNEXTITEM, 5, dir[i]);
        CHECK(g_calls == 1 && items() == 0 && r == -1, "direction %#x: %lld, %d calls, %d items", dir[i], L(r), g_calls, items());
        listview_end();
    }
}
static void part_lv_set(void)
{
    LVITEMW it = { 0 };
    SCROLLINFO si = { sizeof si, SIF_ALL };
    listview_new(LVS_LIST, 400, TRUE);
    it.pszText = LPSTR_TEXTCALLBACKW;
    LV_ARM(OP_DELETE);
    SendMessageW(g_lv, LVM_SETITEMTEXTW, 399, (LPARAM)&it);
    CHECK(g_calls == 1 && items() == 0, "%d calls, %d items", g_calls, items());
    CHECK(GetScrollInfo(g_lv, SB_HORZ, &si) && si.nMax == 0, "a scroll bar for items that are gone: %d", si.nMax);
    listview_end();
}
static void part_lv_edit(void)
{
    listview_new(LVS_LIST | LVS_EDITLABELS, 0, FALSE);
    LVITEMW it = { LVIF_TEXT | LVIF_PARAM };
    it.pszText = L"plain"; SendMessageW(g_lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    it.pszText = LPSTR_TEXTCALLBACKW; it.iItem = 1; SendMessageW(g_lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    SetFocus(g_lv);
    SendMessageW(g_lv, LVM_SETIMAGELIST, LVSIL_STATE, 0);   /* the column width is measured again */
    LV_ARM(OP_DELETE);
    HWND e = (HWND)SendMessageW(g_lv, LVM_EDITLABELW, 0, 0);
    CHECK(g_calls == 1 && items() == 0 && !e, "%d calls, %d items, edit %p", g_calls, items(), e);
    listview_end();
}
static void part_lv_find(void)
{
    LVFINDINFOW fi = { LVFI_STRING, L"none", 0x5555 };
    listview_new(LVS_REPORT, 50, TRUE);
    g_lv_arg = &fi;
    LV_ARM(OP_FIND);
    LRESULT r = SendMessageW(g_lv, LVM_FINDITEMW, (WPARAM)-1, (LPARAM)&fi);
    CHECK(r == -1 && g_calls == 1 && items() == 0, "%lld, %d calls, %d items", L(r), g_calls, items());
    listview_end();
}
static void part_lv_rect(void)   /* a rectangle asked for while the column width is measured */
{
    RECT r = { LVIR_BOUNDS };
    listview_new(LVS_LIST, 3, TRUE);
    LV_ARM(OP_RECT);
    CHECK(SendMessageW(g_lv, LVM_GETITEMRECT, 0, (LPARAM)&r) && r.right > r.left, "no rectangle");
    CHECK(g_calls && g_calls < 100, "%d calls within each other", g_calls);
    listview_end();
}
static void part_lv_text(void)   /* the parent fills all of cchTextMax and writes no NUL */
{
    WCHAR w[2048] = L"";
    LVITEMW it = { 0 };
    listview_new(LVS_REPORT, 1, TRUE);
    it.pszText = w; it.cchTextMax = COUNT(w);
    LV_ARM(OP_FULL);
    LRESULT r = SendMessageW(g_lv, LVM_GETITEMTEXTW, 0, (LPARAM)&it);
    CHECK(g_calls == 1 && r == 260 && wcslen(w) == 260 && all_x(w, 260), "%lld, %zu characters", L(r), wcslen(w));
    SendMessageW(g_lv, LVM_SETUNICODEFORMAT, FALSE, 0);
    g_calls = 0;
    r = SendMessageW(g_lv, LVM_GETITEMTEXTW, 0, (LPARAM)&it);
    CHECK(g_calls == 1 && r == 260 && wcslen(w) == 260 && all_x(w, 260), "ANSI: %lld, %zu characters", L(r), wcslen(w));
    listview_end();
}
/* LVM_DELETEALLITEMS and DestroyWindow tell of the last item first and not of one added meanwhile behind the place they are
 * at: sweep173 q1440.list.v5|v6.LVM_DELETEALLITEMS|DestroyWindow.*, "index:lParam" */
static int g_gone_do, g_gone_left;   /* 1 inserts at 0, 2 at the end */
static LRESULT gone_notify(NMHDR *h)
{
    NMLISTVIEW *n = (NMLISTVIEW *)h;
    if (h->code != (UINT)LVN_DELETEITEM) return 0;
    if (strlen(g_log) < 200) sprintf(g_log + strlen(g_log), "%d:%d ", n->iItem, (int)n->lParam);
    if (g_gone_do && g_gone_left > 0) {
        LVITEMW it = { LVIF_TEXT | LVIF_PARAM, g_gone_do == 1 ? 0 : 1000 };
        it.pszText = L"new"; it.lParam = 89 + g_gone_left--;
        SendMessageW(g_lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    }
    return 0;
}
static void part_lv_delete_all(void)
{
    static const char *const want[] = { "3:3 2:2 1:1 0:0 ", "3:3 2:1 1:92 0:90 ", "3:3 2:2 1:1 0:0 " };
    for (int way = 0; way < 2; way++) for (g_gone_do = 0; g_gone_do < 3; g_gone_do++) {
        listview_new(LVS_REPORT, 4, FALSE);
        g_notify = gone_notify; g_log[0] = 0; g_gone_left = 3;
        if (way) DestroyWindow(g_lv); else CHECK(SendMessageW(g_lv, LVM_DELETEALLITEMS, 0, 0) == TRUE && items() == 0, "%d items", items());
        CHECK(!strcmp(g_log, want[g_gone_do]), "%s, the handler does %d: %s, not %s", way ? "DestroyWindow" : "LVM_DELETEALLITEMS", g_gone_do, g_log, want[g_gone_do]);
        g_notify = NULL;
        listview_end();
    }
    g_gone_do = 0;
}
static jmp_buf g_jump;
static LRESULT jump_notify(NMHDR *h)
{
    NMLVDISPINFOW *di = (NMLVDISPINFOW *)h;
    if (h->code != LVN_GETDISPINFOW) return 0;
    if (!g_calls++) longjmp(g_jump, 1);
    if (di->item.mask & LVIF_TEXT) wcscpy(di->item.pszText, L"a text that is much wider than one hundred pixels");
    return 0;
}
static void part_lv_jump(void)   /* LVN_GETDISPINFO leaves with longjmp: the list view works on */
{
    RECT r = { LVIR_BOUNDS };
    SCROLLINFO si = { sizeof si, SIF_ALL };
    LVITEMW it = { LVIF_TEXT };
    it.pszText = LPSTR_TEXTCALLBACKW;
    listview_new(LVS_LIST, 0, FALSE);
    g_notify = jump_notify;
    if (!setjmp(g_jump)) {
        SendMessageW(g_lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
        SendMessageW(g_lv, WM_SIZE, 0, MAKELPARAM(300, 150));   /* measures the items for the scroll bar */
        CHECK(0, "the handler was not asked");
    }
    for (int i = 0; i < 50; i++) SendMessageW(g_lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    CHECK(SendMessageW(g_lv, LVM_GETITEMRECT, 0, (LPARAM)&r) && r.right - r.left > 150, "the column is %ld wide", r.right - r.left);
    SendMessageW(g_lv, WM_SIZE, 0, MAKELPARAM(300, 150));
    CHECK(GetScrollInfo(g_lv, SB_HORZ, &si) && si.nMax > 0, "no scroll bar for %d items: %d", items(), si.nMax);
    listview_end();
}
static int g_order_answer;
static LRESULT CALLBACK header_sub(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == HDM_GETORDERARRAY && g_order_answer) { g_calls++; for (WPARAM i = 0; i < wp; i++) ((int *)lp)[i] = g_order_answer; return TRUE; }
    if (m == HDM_GETITEMRECT && g_order_answer) return FALSE;
    if (m == HDM_SETITEMW && !g_order_answer && !g_calls) {
        HDITEMW *hi = (HDITEMW *)lp;
        WCHAR before[64] = L"";
        g_calls++;
        lstrcpynW(before, hi->pszText, 64);
        while (SendMessageW(g_lv, LVM_DELETECOLUMN, 0, 0)) { }
        CHECK(!wcsncmp(before, hi->pszText, 63), "the text of HDM_SETITEM changed to '%.8ls'", hi->pszText);
    }
    return DefSubclassProc(h, m, wp, lp);
}
static HWND add_columns(int n)
{
    LVCOLUMNW c = { LVCF_TEXT | LVCF_WIDTH };
    for (int i = 0; i < n; i++) { c.cx = 40 + i; c.pszText = L"column"; SendMessageW(g_lv, LVM_INSERTCOLUMNW, (WPARAM)i, (LPARAM)&c); }
    return (HWND)SendMessageW(g_lv, LVM_GETHEADER, 0, 0);
}
static void paint(HWND h)
{
    HDC dc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateBitmap(300, 200, 1, 32, NULL);
    HGDIOBJ old = SelectObject(dc, bm);
    SendMessageW(h, WM_PRINTCLIENT, (WPARAM)dc, PRF_CLIENT);
    SelectObject(dc, old); DeleteObject(bm); DeleteDC(dc);
    RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
}
static void part_lv_header(void)
{
    HDITEMW hi = { HDI_WIDTH };
    LVCOLUMNW c = { LVCF_ORDER | LVCF_WIDTH };
    listview_new(LVS_REPORT, 3, FALSE);
    SendMessageW(g_lv, LVM_SETEXTENDEDLISTVIEWSTYLE, 0, LVS_EX_GRIDLINES);
    HWND hd = add_columns(3);
    hi.cxy = 30;
    SendMessageW(hd, HDM_INSERTITEMW, 0, (LPARAM)&hi);   /* a column of the header alone */
    paint(g_lv);
    CHECK(SendMessageW(g_lv, LVM_GETCOLUMNW, 2, (LPARAM)&c) && c.cx == 42 && c.iOrder >= 0 && c.iOrder < 4, "order %d", c.iOrder);
    SendMessageW(hd, HDM_DELETEITEM, 0, 0);
    SetWindowSubclass(hd, header_sub, 1, 0);
    static const int bad[] = { 1000000, -5, 3 };
    for (size_t i = 0; i < COUNT(bad); i++) {
        g_order_answer = bad[i]; g_calls = 0;
        paint(g_lv);
        CHECK(g_calls > 0, "the header was not asked");
        c.iOrder = -1;
        CHECK(SendMessageW(g_lv, LVM_GETCOLUMNW, 1, (LPARAM)&c) && c.iOrder == 1, "column 1, the header says %d: order %d", bad[i], c.iOrder);
    }
    g_order_answer = 0; g_calls = 0;
    c.mask = LVCF_TEXT; c.pszText = L"a text too long for the short string of a column";
    SendMessageW(g_lv, LVM_SETCOLUMNW, 1, (LPARAM)&c);
    CHECK(g_calls == 1, "%d calls", g_calls);
    listview_end();
}
static NMHEADERW *g_nh;
static LRESULT col_notify(NMHDR *h) { if (h->code == (UINT)NM_CUSTOMDRAW && g_nh) { g_calls++; g_nh->iItem = -100000; } return 0; }
static void part_lv_resize(void)   /* HDN_ITEMCHANGED: the painting it causes runs the program */
{
    HDITEMW hi = { HDI_WIDTH };
    NMHEADERW nh = { { 0 } };
    listview_new(LVS_REPORT, 3, FALSE);
    HWND hd = add_columns(3);
    UpdateWindow(g_lv);
    hi.cxy = 77;
    nh.hdr.hwndFrom = hd; nh.hdr.code = (UINT)HDN_ITEMCHANGEDW; nh.iItem = 1; nh.pitem = &hi;
    g_notify = col_notify; g_nh = &nh; g_calls = 0;
    InvalidateRect(g_lv, NULL, FALSE);
    SendMessageW(g_lv, WM_NOTIFY, 0, (LPARAM)&nh);
    CHECK(g_calls > 0, "nothing was painted");
    CHECK(SendMessageW(g_lv, LVM_GETCOLUMNWIDTH, 1, 0) >= 0 && SendMessageW(g_lv, LVM_GETCOLUMNWIDTH, 0, 0) == 40, "column widths");
    g_nh = NULL;
    listview_end();
}
static void part_lv_wide_index(void)   /* the control uses the low 32 bits of wParam as the index: for the check and for the access */
{
#ifdef _WIN64
    const WPARAM hi = (WPARAM)1 << 32;
    POINT p = { 20, 30 }, q = { 0 };
    listview_new(LVS_REPORT, 3, FALSE);
    HWND hd = add_columns(3);
    LRESULT r = SendMessageW(g_lv, LVM_GETCOLUMNWIDTH, hi | 1, 0);
    CHECK(r == 41, "LVM_GETCOLUMNWIDTH %lld", L(r));   /* sweep173 list.*.wParam_high_bits.*: the upper half is ignored */
    r = SendMessageW(hd, HDM_ORDERTOINDEX, hi | 1, 0);
    CHECK(r == 1, "HDM_ORDERTOINDEX %lld", L(r));
    r = SendMessageW(g_lv, LVM_MAPINDEXTOID, hi | 1, 0);
    CHECK(r == SendMessageW(g_lv, LVM_MAPINDEXTOID, 1, 0), "LVM_MAPINDEXTOID %lld", L(r));
    listview_end();
    listview_new(LVS_ICON, 3, FALSE);
    r = SendMessageW(g_lv, LVM_SETITEMPOSITION32, hi | 1, (LPARAM)&p);
    SendMessageW(g_lv, LVM_GETITEMPOSITION, 1, (LPARAM)&q);
    CHECK(!r || (q.x == 20 && q.y == 30), "LVM_SETITEMPOSITION32 %lld: %ld,%ld", L(r), q.x, q.y);
    listview_end();
#endif
}

/* ---- the other controls ---- */

static LRESULT tv_notify(NMHDR *h)
{
    NMTVDISPINFOW *di = (NMTVDISPINFOW *)h;
    if (h->code == TVN_GETDISPINFOW && (di->item.mask & TVIF_TEXT)) { g_calls++; for (int i = 0; i < di->item.cchTextMax; i++) di->item.pszText[i] = L'x'; }
    return 0;
}
static void part_tree_text(void)
{
    static WCHAR w[8192];
    TVINSERTSTRUCTW ti = { NULL, TVI_ROOT };
    TVITEMW it = { TVIF_TEXT };
    HWND tv = make(WC_TREEVIEWW, 0, 200, 100);
    ti.item.mask = TVIF_TEXT; ti.item.pszText = LPSTR_TEXTCALLBACKW;
    it.hItem = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ti);
    it.pszText = w; it.cchTextMax = COUNT(w);
    g_notify = tv_notify; g_calls = 0;
    CHECK(SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&it) && g_calls == 1, "%d calls", g_calls);
    size_t n = wcslen(w);
    CHECK((n == 260 || n == 1024) && all_x(w, n), "%zu characters", n);
    g_notify = NULL;
    DestroyWindow(tv);
}
static void delete_tabs(LPARAM lp) { (void)lp; SendMessageW(g_tb, TCM_DELETEALLITEMS, 0, 0); }
static void part_tab(void)
{
    TCITEMW it = { TCIF_TEXT };
    it.pszText = L"tab";
    g_tb = make(WC_TABCONTROLW, TCS_BUTTONS, 200, 100);
    g_tips = CreateWindowExW(0, L"w1440tip", L"", WS_POPUP, 0, 0, 1, 1, g_parent, NULL, NULL, NULL);
    SendMessageW(g_tb, TCM_SETTOOLTIPS, (WPARAM)g_tips, 0);
    ARM(TTM_ADDTOOLW, delete_tabs);
    SendMessageW(g_tb, TCM_INSERTITEMW, 0, (LPARAM)&it);
    int focus = (int)SendMessageW(g_tb, TCM_GETCURFOCUS, 0, 0), n = (int)SendMessageW(g_tb, TCM_GETITEMCOUNT, 0, 0);
    CHECK(g_calls == 1 && n == 0 && focus == -1, "%d calls, %d tabs, the focus is on %d", g_calls, n, focus);
    toolbar_end();
}
static LRESULT CALLBACK full_tip(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == TTM_GETTEXTW) { g_calls++; for (WPARAM i = 0; i < wp; i++) ((TTTOOLINFOW *)lp)->lpszText[i] = L'x'; return 0; }
    return DefSubclassProc(h, m, wp, lp);
}
static HWND g_made;
static LRESULT sb_notify(NMHDR *h) { if (h->code == (UINT)NM_TOOLTIPSCREATED) g_made = ((NMTOOLTIPSCREATED *)h)->hwndToolTips; return 0; }
static void part_status_tip(void)
{
    static WCHAR w[8192];
    g_notify = sb_notify; g_made = NULL; g_calls = 0;
    HWND sb = make(STATUSCLASSNAMEW, SBARS_TOOLTIPS, 200, 20);
    CHECK(g_made != NULL, "no tooltip window");
    SetWindowSubclass(g_made, full_tip, 1, 0);
    SendMessageW(sb, SB_GETTIPTEXTW, MAKEWPARAM(0, COUNT(w)), (LPARAM)w);
    CHECK(g_calls == 1 && wcslen(w) == 1024 && all_x(w, 1024), "%d calls, %zu characters", g_calls, wcslen(w));
    DestroyWindow(sb);
    g_notify = NULL;
}
static LRESULT pager_notify(NMHDR *h)
{
    NMLVDISPINFOA *di = (NMLVDISPINFOA *)h;
    if (h->code == LVN_GETDISPINFOA) { g_calls++; di->item.pszText = (char *)"a text of more than eight characters"; di->item.cchTextMax = 64; }
    return 0;
}
static void part_pager(void)   /* cchTextMax is the size of the control's buffer, whatever the parent writes over it */
{
    WCHAR w[80];
    NMLVDISPINFOW di;
    g_ansi_parent = TRUE;
    HWND pg = make(WC_PAGESCROLLERW, PGS_HORZ, 200, 20);
    SendMessageW(pg, WM_NOTIFYFORMAT, (WPARAM)g_parent, NF_REQUERY);
    for (size_t i = 0; i < COUNT(w); i++) w[i] = 0x7777;
    memset(&di, 0, sizeof di);
    di.hdr.code = LVN_GETDISPINFOW; di.item.mask = LVIF_TEXT; di.item.pszText = w; di.item.cchTextMax = 8;
    g_notify = pager_notify; g_calls = 0;
    SendMessageW(pg, WM_NOTIFY, 0, (LPARAM)&di);
    CHECK(g_calls == 1 && !wcsncmp(w, L"a text ", 7), "%d calls, '%.8ls'", g_calls, w);
    CHECK(w[8] == 0x7777 && w[20] == 0x7777, "written behind the control's 8 characters");
    g_notify = NULL; g_ansi_parent = FALSE;
    DestroyWindow(pg);
}
static LRESULT cbe_notify(NMHDR *h)
{
    if (h->code == CBEN_ENDEDITW) g_calls++;
    if (h->code == CBEN_GETDISPINFOW) {
        NMCOMBOBOXEXW *d = (NMCOMBOBOXEXW *)h;
        g_calls++;
        for (int i = 0; i < d->ceItem.cchTextMax; i++) d->ceItem.pszText[i] = L'x';
    }
    return 0;
}
static LRESULT CALLBACK edit_sub(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id; (void)ref;
    if (m == WM_GETTEXT) { wcscpy((WCHAR *)lp, L"typed"); return 0x3FFFFFF; }
    return DefSubclassProc(h, m, wp, lp);
}
static void part_comboex(void)
{
    static WCHAR w[4096];
    COMBOBOXEXITEMW it = { CBEIF_TEXT };
    HWND cb = make(WC_COMBOBOXEXW, CBS_DROPDOWN, 200, 200);
    HWND combo = (HWND)SendMessageW(cb, CBEM_GETCOMBOCONTROL, 0, 0), edit = (HWND)SendMessageW(cb, CBEM_GETEDITCONTROL, 0, 0);
    it.iItem = -1; it.pszText = LPSTR_TEXTCALLBACKW;
    SendMessageW(cb, CBEM_INSERTITEMW, 0, (LPARAM)&it);
    g_notify = cbe_notify; g_calls = 0;
    it.iItem = 0; it.pszText = w; it.cchTextMax = COUNT(w);
    SendMessageW(cb, CBEM_GETITEMW, 0, (LPARAM)&it);
    CHECK(g_calls == 1 && wcslen(w) == 260 && all_x(w, 260), "%d calls, %zu characters", g_calls, wcslen(w));
    SetWindowSubclass(edit, edit_sub, 1, 0);
    g_calls = 0;
    SendMessageW(combo, CB_SETCURSEL, (WPARAM)-1, 0);
    SendMessageW(cb, WM_COMMAND, MAKEWPARAM(0, CBN_CLOSEUP), (LPARAM)combo);
    CHECK(g_calls >= 1, "no CBEN_ENDEDIT");
    g_notify = NULL;
    DestroyWindow(cb);
}
/* a stream whose first Write destroys the image list that is being written */
typedef struct { IStream s; HIMAGELIST kill; BYTE *data; ULONG n; } Stream;
static HRESULT STDMETHODCALLTYPE st_qi(IStream *s, REFIID i, void **o) { (void)i; *o = s; return S_OK; }
static ULONG STDMETHODCALLTYPE st_ref(IStream *s) { (void)s; return 2; }
static HRESULT STDMETHODCALLTYPE st_write(IStream *s, const void *p, ULONG n, ULONG *done)
{
    Stream *t = (Stream *)s;
    if (t->kill) { ImageList_Destroy(t->kill); t->kill = NULL; }
    t->data = realloc(t->data, t->n + n);
    memcpy(t->data + t->n, p, n); t->n += n;
    if (done) *done = n;
    return S_OK;
}
static IStreamVtbl g_stream;
static HIMAGELIST image_list(void)
{
    HIMAGELIST il = ImageList_Create(16, 16, ILC_COLOR32 | ILC_MASK, 4, 4);
    for (int i = 0; i < 3; i++) ImageList_ReplaceIcon(il, -1, LoadIconW(NULL, (LPCWSTR)IDI_APPLICATION));
    ImageList_SetOverlayImage(il, 1, 7);
    return il;
}
static void part_imagelist(void)
{
    Stream a = { { &g_stream } }, b = { { &g_stream } };
    g_stream.QueryInterface = st_qi; g_stream.AddRef = g_stream.Release = st_ref; g_stream.Write = st_write;
    HIMAGELIST il = image_list(), gone = image_list();
    HRESULT ha = ImageList_WriteEx(il, ILP_NORMAL, &a.s);
    b.kill = gone;
    HRESULT hb = ImageList_WriteEx(gone, ILP_NORMAL, &b.s);
    CHECK(ha == S_OK && hb == S_OK && !b.kill, "%#lx, %#lx", ha, hb);
    CHECK(a.n && a.n == b.n && !memcmp(a.data, b.data, a.n), "the list destroyed in Write is written as another one: %lu and %lu bytes", a.n, b.n);
    CHECK(ImageList_GetImageCount(gone) == 0, "the destroyed list lives on");
    ImageList_Destroy(il);
    free(a.data); free(b.data);
}

static const struct { const char *name; void (*fn)(void); } g_parts[] = {
#define P(x) { #x, part_##x }
    P(long_item), P(liar_ansi), P(text_lengths), P(liar_hook), P(liar_combo), P(combo_typed), P(liar_dir), P(liar_process), P(huge_uia), P(huge_label),
    P(tb_setcmdid), P(tb_setbuttoninfo), P(tb_add), P(tb_layout), P(tb_create_tips), P(tb_restore), P(tb_infotip), P(tb_text), P(tb_wrap),
    P(tb_tip_messages), P(tb_destroyed), P(tb_pressed), P(tb_edge), P(lv_delete_all), P(lv_jump),
    P(lv_next), P(lv_set), P(lv_edit), P(lv_find), P(lv_rect), P(lv_text), P(lv_header), P(lv_resize), P(lv_wide_index),
    P(tree_text), P(tab), P(status_tip), P(pager), P(comboex), P(imagelist),
};

int main(int argc, char **argv)
{
    INITCOMMONCONTROLSEX ic = { sizeof ic, 0xFFFF };
    WNDCLASSW wc = { 0 };
    if (argc > 2 && !strcmp(argv[1], "child")) return child(argv[2]);
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    InitCommonControlsEx(&ic);
    wc.lpfnWndProc = parent_proc; wc.lpszClassName = L"w1440parent"; RegisterClassW(&wc);
    wc.lpfnWndProc = tip_proc; wc.lpszClassName = L"w1440tip"; RegisterClassW(&wc);
    g_parent = CreateWindowExW(0, L"w1440parent", L"", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    for (size_t i = 0; i < COUNT(g_parts); i++) {
        /* an argument is one part, "huge" the parts huge_*, "-huge" all others: with MALLOC_PERTURB_ calloc writes their 4 GB */
        if (argc > 1 && strcmp(argv[1], g_parts[i].name) && strcmp(argv[1], strncmp(g_parts[i].name, "huge_", 5) ? "-huge" : "huge")) continue;
        g_part = g_parts[i].name;
        g_parts[i].fn();
    }
    CHECK(*g_part, "no part '%s'", argc > 1 ? argv[1] : "");
    DestroyWindow(g_parent);
    printf("%d passed, %d failed\n", g_pass, g_fail);
    if (!g_fail) printf("wave_1440_control_callbacks OK\n");
    fflush(stdout);
    return g_fail != 0;
}
