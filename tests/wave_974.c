/*
 * Wave 974: RichEdit / ListView / ListBox re-entrancy and guest-pointer hardening.
 *  - RichEdit destroyed inside EN_CHANGE / EN_SELCHANGE / EN_MAXTEXT / EDITSTREAM callback / TOM SetText
 *  - EM_POSFROMCHAR with a read-only POINTL
 *  - LVM_FINDITEM with out-of-range starts, VK_SPACE checkbox toggle deleting all items,
 *    LVM_SETITEMPOSITION32 with NULL/bad pointers, LVM_SETITEMCOUNT(INT_MAX)
 *  - LB_INITSTORAGE(0x7fffffff), LB_GETSELITEMS with NULL/bad pointers
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <richedit.h>
#include <richole.h>
#include <tom.h>
#include <limits.h>
#include <stdio.h>

static int failures;
#define CHECK(c, ...) do { if (!(c)) { failures++; printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)

static const GUID IID_ITextDocument_T = { 0x8cc497c0, 0xa1df, 0x11ce, { 0x80, 0x98, 0x00, 0xaa, 0x00, 0x47, 0xbe, 0x5d } };

static HWND g_parent, g_victim;
static UINT g_kill_on;     /* EN_* code (WM_COMMAND) or WM_NOTIFY code that destroys g_victim */
static int g_killed;

static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND && g_victim && (HWND)lp == g_victim && HIWORD(wp) == g_kill_on) {
        HWND v = g_victim; g_victim = NULL; g_killed++; DestroyWindow(v); return 0;
    }
    if (m == WM_NOTIFY && g_victim && ((NMHDR *)lp)->hwndFrom == g_victim) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == g_kill_on) {
            if (nm->code == LVN_ITEMCHANGED) { g_killed++; SendMessageW(g_victim, LVM_DELETEALLITEMS, 0, 0); return 0; }
            HWND v = g_victim; g_victim = NULL; g_killed++; DestroyWindow(v); return 0;
        }
    }
    return DefWindowProcW(h, m, wp, lp);
}

static HWND make_re(DWORD mask)
{
    HWND h = CreateWindowExW(0, L"RichEdit20W", L"", WS_CHILD | WS_VISIBLE | ES_MULTILINE, 0, 0, 200, 100, g_parent, (HMENU)7, NULL, NULL);
    CHECK(h != NULL, "RichEdit20W created");
    if (h) SendMessageW(h, EM_SETEVENTMASK, 0, mask);
    return h;
}

static void arm(HWND h, UINT code) { g_victim = h; g_kill_on = code; g_killed = 0; }

static DWORD CALLBACK stream_cb(DWORD_PTR cookie, BYTE *buf, LONG cb, LONG *got)
{
    int *calls = (int *)cookie;
    (*calls)++;
    if (*calls == 1 && g_victim) { HWND v = g_victim; g_victim = NULL; g_killed++; DestroyWindow(v); }
    if (*calls > 2 || cb < 4) { *got = 0; return 0; }
    memcpy(buf, "abcd", 4);
    *got = 4;
    return 0;
}

static void test_richedit(void)
{
    HWND h;

    /* EN_CHANGE destroys the control inside WM_SETTEXT / EM_REPLACESEL */
    h = make_re(ENM_CHANGE);
    arm(h, EN_CHANGE);
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"hello");
    CHECK(g_killed == 1 && !IsWindow(h), "EN_CHANGE destroy (WM_SETTEXT) killed=%d", g_killed);

    h = make_re(ENM_CHANGE);
    arm(h, EN_CHANGE);
    SendMessageW(h, EM_REPLACESEL, TRUE, (LPARAM)L"world");
    CHECK(g_killed == 1 && !IsWindow(h), "EN_CHANGE destroy (EM_REPLACESEL)");

    /* EN_SELCHANGE destroys the control inside EM_SETSEL */
    h = make_re(0);
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"selection text");
    SendMessageW(h, EM_SETEVENTMASK, 0, ENM_SELCHANGE);
    arm(h, EN_SELCHANGE);
    SendMessageW(h, EM_SETSEL, 2, 6);
    CHECK(g_killed == 1 && !IsWindow(h), "EN_SELCHANGE destroy");

    /* EN_MAXTEXT destroys the control inside typing (EM_REPLACESEL ignores the limit on Win11) */
    h = make_re(0);
    SendMessageW(h, EM_EXLIMITTEXT, 0, 3);
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"abc");
    arm(h, EN_MAXTEXT);
    SendMessageW(h, WM_CHAR, 'x', 1);
    CHECK(g_killed == 1 && !IsWindow(h), "EN_MAXTEXT destroy");

    /* the EDITSTREAM callback destroys the control */
    h = make_re(ENM_CHANGE | ENM_SELCHANGE);
    {
        int calls = 0;
        EDITSTREAM es = { (DWORD_PTR)&calls, 0, stream_cb };
        arm(h, 0xFFFF);
        LRESULT r = SendMessageW(h, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
        CHECK(g_killed == 1 && !IsWindow(h) && r == 0, "EDITSTREAM destroy r=%ld", (long)r);
    }

    /* TOM: ITextRange::SetText fires EN_CHANGE, the parent destroys the control */
    h = make_re(ENM_CHANGE);
    {
        IRichEditOle *ole = NULL;
        ITextDocument *doc = NULL;
        ITextRange *rng = NULL;
        SendMessageW(h, EM_GETOLEINTERFACE, 0, (LPARAM)&ole);
        CHECK(ole != NULL, "EM_GETOLEINTERFACE");
        if (ole && SUCCEEDED(ole->lpVtbl->QueryInterface(ole, &IID_ITextDocument_T, (void **)&doc)) && doc &&
            SUCCEEDED(ITextDocument_Range(doc, 0, 0, &rng)) && rng) {
            BSTR b = SysAllocString(L"tom text");
            arm(h, EN_CHANGE);
            ITextRange_SetText(rng, b);
            CHECK(g_killed == 1 && !IsWindow(h), "TOM SetText destroy");
            LONG start = 0;
            CHECK(ITextRange_GetStart(rng, &start) == CO_E_RELEASED, "TOM range released after destroy");
            CHECK(ITextDocument_New(doc) == CO_E_RELEASED, "TOM doc released after destroy");
            SysFreeString(b);
        } else CHECK(0, "TOM interfaces");
        if (rng) ITextRange_Release(rng);
        if (doc) ITextDocument_Release(doc);
        if (ole) ole->lpVtbl->Release(ole);
        if (IsWindow(h)) DestroyWindow(h);
    }

    /* EM_POSFROMCHAR (POINTL form) on a read-only page: no write, no crash */
    h = make_re(0);
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"abc");
    {
        POINTL *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        DWORD old;
        ro->x = 0x1234; ro->y = 0x5678;
        VirtualProtect(ro, 4096, PAGE_READONLY, &old);
        SendMessageW(h, EM_POSFROMCHAR, (WPARAM)ro, 1);
        CHECK(ro->x == 0x1234 && ro->y == 0x5678, "EM_POSFROMCHAR left the read-only POINTL alone");
        POINTL ok = { -1, -1 };
        SendMessageW(h, EM_POSFROMCHAR, (WPARAM)&ok, 1);
        CHECK(ok.x != -1, "EM_POSFROMCHAR writable POINTL x=%ld", ok.x);
        SendMessageW(h, EM_GETSCROLLPOS, 0, (LPARAM)ro);
        CHECK(ro->x == 0x1234, "EM_GETSCROLLPOS left the read-only POINT alone");
        void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
        CHECK(SendMessageW(h, EM_CHARFROMPOS, 0, (LPARAM)na) == -1, "EM_CHARFROMPOS no-access");
        SendMessageW(h, EM_SETSCROLLPOS, 0, (LPARAM)na);
        VirtualFree(na, 0, MEM_RELEASE);
        VirtualFree(ro, 0, MEM_RELEASE);
    }
    DestroyWindow(h);
}

static HWND make_lv(DWORD style)
{
    HWND h = CreateWindowExW(0, WC_LISTVIEWW, L"", WS_CHILD | WS_VISIBLE | style, 0, 0, 300, 200, g_parent, (HMENU)5, NULL, NULL);
    CHECK(h != NULL, "listview created");
    return h;
}

static void lv_add(HWND h, int n)
{
    for (int i = 0; i < n; i++) {
        LVITEMW it = { 0 };
        it.mask = LVIF_TEXT | LVIF_PARAM; it.iItem = i; it.pszText = (WCHAR *)L"item"; it.lParam = 100 + i;
        SendMessageW(h, LVM_INSERTITEMW, 0, (LPARAM)&it);
    }
}

static void test_listview(void)
{
    HWND h = make_lv(LVS_REPORT);
    LVCOLUMNW col = { LVCF_WIDTH, 0, 100 };
    SendMessageW(h, LVM_INSERTCOLUMNW, 0, (LPARAM)&col);
    lv_add(h, 5);

    /* LVM_FINDITEM: out-of-range starts never index past the items */
    LVFINDINFOW fi = { LVFI_PARAM, NULL, 101 };
    LRESULT r = SendMessageW(h, LVM_FINDITEMW, (WPARAM)-5, (LPARAM)&fi);
    CHECK(r == 1 || r == -1, "FINDITEM start=-5 r=%ld", (long)r);
    fi.flags = LVFI_PARAM | LVFI_WRAP;
    r = SendMessageW(h, LVM_FINDITEMW, 999, (LPARAM)&fi);
    CHECK(r == -1, "FINDITEM start=999 WRAP r=%ld", (long)r);
    fi.flags = LVFI_PARAM;
    r = SendMessageW(h, LVM_FINDITEMW, INT_MAX, (LPARAM)&fi);
    CHECK(r == -1, "FINDITEM start=INT_MAX r=%ld", (long)r);
    fi.flags = LVFI_STRING | LVFI_WRAP; fi.psz = L"item";
    r = SendMessageW(h, LVM_FINDITEMW, INT_MAX, (LPARAM)&fi);
    CHECK(r == -1, "FINDITEM string start=INT_MAX WRAP r=%ld", (long)r);
    r = SendMessageW(h, LVM_GETNEXTITEM, INT_MAX, LVNI_ALL);
    CHECK(r == -1, "GETNEXTITEM start=INT_MAX r=%ld", (long)r);

    /* LVM_SETITEMCOUNT(INT_MAX) on a normal list: a hint, no abort */
    CHECK(SendMessageW(h, LVM_SETITEMCOUNT, INT_MAX, 0), "SETITEMCOUNT INT_MAX");
    CHECK(SendMessageW(h, LVM_GETITEMCOUNT, 0, 0) == 5, "items kept");

    /* VK_SPACE checkbox toggle: the parent deletes every item in LVN_ITEMCHANGED */
    SendMessageW(h, LVM_SETEXTENDEDLISTVIEWSTYLE, LVS_EX_CHECKBOXES, LVS_EX_CHECKBOXES);
    LVITEMW st = { 0 };
    st.stateMask = LVIS_SELECTED | LVIS_FOCUSED; st.state = LVIS_SELECTED | LVIS_FOCUSED;
    SendMessageW(h, LVM_SETITEMSTATE, 0, (LPARAM)&st);
    st.stateMask = LVIS_SELECTED; st.state = LVIS_SELECTED;
    for (int i = 1; i < 5; i++) SendMessageW(h, LVM_SETITEMSTATE, i, (LPARAM)&st);
    arm(h, LVN_ITEMCHANGED);
    SendMessageW(h, WM_KEYDOWN, VK_SPACE, 0);
    g_victim = NULL;
    CHECK(g_killed >= 1 && SendMessageW(h, LVM_GETITEMCOUNT, 0, 0) == 0, "VK_SPACE delete-all killed=%d", g_killed);
    DestroyWindow(h);

    /* LVM_SETITEMPOSITION32 with NULL / unreadable POINT */
    h = make_lv(LVS_ICON);
    lv_add(h, 2);
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(!SendMessageW(h, LVM_SETITEMPOSITION32, 0, 0), "SETITEMPOSITION32 NULL");
    CHECK(!SendMessageW(h, LVM_SETITEMPOSITION32, 0, (LPARAM)na), "SETITEMPOSITION32 no-access");
    CHECK(!SendMessageW(h, LVM_GETORIGIN, 0, (LPARAM)na), "GETORIGIN no-access");
    CHECK(!SendMessageW(h, LVM_GETITEMPOSITION, 0, (LPARAM)na), "GETITEMPOSITION no-access");
    POINT p = { 10, 20 };
    CHECK(SendMessageW(h, LVM_SETITEMPOSITION32, 0, (LPARAM)&p), "SETITEMPOSITION32 valid");
    VirtualFree(na, 0, MEM_RELEASE);
    DestroyWindow(h);

    /* LVS_OWNERDATA: LVM_SETITEMCOUNT(INT_MAX) is refused instead of aborting */
    h = make_lv(LVS_REPORT | LVS_OWNERDATA);
    CHECK(!SendMessageW(h, LVM_SETITEMCOUNT, INT_MAX, 0), "ownerdata SETITEMCOUNT INT_MAX");
    CHECK(SendMessageW(h, LVM_SETITEMCOUNT, 10, 0), "ownerdata SETITEMCOUNT 10");
    CHECK(SendMessageW(h, LVM_GETITEMCOUNT, 0, 0) == 10, "ownerdata count 10");
    DestroyWindow(h);
}

static void test_listbox(void)
{
    HWND h = CreateWindowExW(0, L"LISTBOX", L"", WS_CHILD | WS_VISIBLE | LBS_EXTENDEDSEL, 0, 0, 100, 100, g_parent, NULL, NULL, NULL);
    CHECK(h != NULL, "listbox created");
    LRESULT r = SendMessageW(h, LB_INITSTORAGE, 0x7fffffff, 0x7fffffff);
    CHECK(r == LB_ERRSPACE, "LB_INITSTORAGE huge r=%ld", (long)r);
    CHECK(SendMessageW(h, LB_INITSTORAGE, 10, 100) >= 10, "LB_INITSTORAGE small");
    for (int i = 0; i < 4; i++) SendMessageW(h, LB_ADDSTRING, 0, (LPARAM)L"x");
    SendMessageW(h, LB_SELITEMRANGEEX, 1, 2);
    CHECK(SendMessageW(h, LB_GETSELITEMS, 10, 0) == LB_ERR, "LB_GETSELITEMS NULL");
    void *na = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(SendMessageW(h, LB_GETSELITEMS, 10, (LPARAM)na) == LB_ERR, "LB_GETSELITEMS no-access");
    VirtualFree(na, 0, MEM_RELEASE);
    int sel[8] = { -1, -1, -1 };
    CHECK(SendMessageW(h, LB_GETSELITEMS, 8, (LPARAM)sel) == 2 && sel[0] == 1 && sel[1] == 2, "LB_GETSELITEMS valid");
    CHECK(SendMessageW(h, LB_GETSELITEMS, 0, 0) == 0, "LB_GETSELITEMS zero");
    /* Win11 26100 (comctl32:listbox ok 6542, commit ef2fbf7c1): LB_GETITEMRECT returns 1 on valid visible item */
    RECT rc = { -1, -1, -1, -1 };
    CHECK(SendMessageW(h, LB_GETITEMRECT, 0, (LPARAM)&rc) == 1 && rc.right > rc.left && rc.bottom > rc.top, "LB_GETITEMRECT valid");
    DestroyWindow(h);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_LISTVIEW_CLASSES };
    InitCommonControlsEx(&icc);
    CHECK(LoadLibraryA("riched20.dll") != NULL, "riched20 loaded");
    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = parent_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"W974Parent";
    RegisterClassW(&wc);
    g_parent = CreateWindowExW(0, L"W974Parent", L"w974", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    CHECK(g_parent != NULL, "parent created");
    test_richedit();
    test_listview();
    test_listbox();
    DestroyWindow(g_parent);
    if (failures) {
        printf("WAVE_974 FAIL (%d failures)\n", failures);
        return 1;
    }
    printf("WAVE_974 OK\n");
    return 0;
}
