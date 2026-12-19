/* Wave 1269: O(N) UI / text-layout sibling fixes regression + Win11 parity test
 *  1. Win32 EDIT: cached line_starts + upper_bound line_of + binary-search char_at
 *  2. RichEdit (Msftedit): guarded 0xFFFC OLE scan, paragraph-scoped auto_detect, lazy layout
 *  3. TreeView: O(1) sibling links, O(1)-amortized TVGN_NEXTVISIBLE/PREVIOUSVISIBLE,
 *     unordered_set sort_kids, deferred update_scroll on insert
 *  4. IDWriteTextLayout: upper_bound span_at, localized set_range & boundary coalescing
 *  5. ListView (LVS_ICON & LVS_SMALLICON): closed-form O(1) scroll bounds when !any_placed,
 *     exact fallback when LVM_SETITEMPOSITION places an item
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <commctrl.h>
#include <richedit.h>
#include <dwrite.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s — ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static double qpc_ms(LARGE_INTEGER t0, LARGE_INTEGER t1, LARGE_INTEGER freq)
{
    return (double)(t1.QuadPart - t0.QuadPart) * 1000.0 / (double)freq.QuadPart;
}

static const IID IID_IDWriteFactory_ = { 0xb859ee5a, 0xd838, 0x4b5b, { 0xa2, 0xe8, 0x1a, 0xdc, 0x7d, 0x93, 0xdb, 0x48 } };
typedef HRESULT (WINAPI *PFN_DWriteCreateFactory)(DWRITE_FACTORY_TYPE, REFIID, IUnknown **);
typedef BOOL (WINAPI *PFN_InitCommonControlsEx)(const INITCOMMONCONTROLSEX *);

static HWND make_host(void)
{
    static ATOM cls;
    if (!cls) {
        WNDCLASSW wc = {0};
        wc.lpfnWndProc = DefWindowProcW;
        wc.hInstance = GetModuleHandleW(NULL);
        wc.lpszClassName = L"Wave1269Host";
        cls = RegisterClassW(&wc);
    }
    return CreateWindowExW(0, L"Wave1269Host", L"host", WS_OVERLAPPEDWINDOW,
                           0, 0, 500, 400, NULL, NULL, GetModuleHandleW(NULL), NULL);
}

static void test_edit(HWND parent)
{
    HWND h = CreateWindowExW(0, L"EDIT", L"",
                             WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL,
                             0, 0, 400, 200, parent, (HMENU)101, NULL, NULL);
    CHECK(h != NULL, "CreateWindow EDIT");
    if (!h) return;

    SendMessageW(h, EM_SETLIMITTEXT, 0, 0);
    const int N = 5000;
    WCHAR line[32];
    for (int i = 0; i < N; i++) {
        swprintf(line, 32, L"line %04d\r\n", i); /* 11 chars per line */
        SendMessageW(h, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
        SendMessageW(h, EM_REPLACESEL, FALSE, (LPARAM)line);
    }
    /* Split \r + \n across two pure appends to test boundary handling */
    SendMessageW(h, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
    SendMessageW(h, EM_REPLACESEL, FALSE, (LPARAM)L"tail\r");
    SendMessageW(h, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
    SendMessageW(h, EM_REPLACESEL, FALSE, (LPARAM)L"\nnext");

    int lc = (int)SendMessageW(h, EM_GETLINECOUNT, 0, 0);
    CHECK(lc == N + 2, "EDIT line count got %d want %d", lc, N + 2);

    /* Query all 5,000 lines for index, length, linefromchar, getline */
    for (int i = 0; i < N; i++) {
        int want_idx = i * 11;
        int idx = (int)SendMessageW(h, EM_LINEINDEX, (WPARAM)i, 0);
        if (idx != want_idx) { CHECK(0, "EM_LINEINDEX(%d) got %d want %d", i, idx, want_idx); break; }
        int len = (int)SendMessageW(h, EM_LINELENGTH, (WPARAM)want_idx, 0);
        if (len != 9) { CHECK(0, "EM_LINELENGTH(%d) got %d want 9", i, len); break; }
        int lfc = (int)SendMessageW(h, EM_LINEFROMCHAR, (WPARAM)(want_idx + 4), 0);
        if (lfc != i) { CHECK(0, "EM_LINEFROMCHAR(%d) got %d want %d", want_idx + 4, lfc, i); break; }
        if (i == 0 || i == 1234 || i == N - 1) {
            WCHAR buf[32] = {0};
            *(WORD *)buf = 31;
            int got = (int)SendMessageW(h, EM_GETLINE, (WPARAM)i, (LPARAM)buf);
            WCHAR exp[32];
            swprintf(exp, 32, L"line %04d", i);
            CHECK(got == 9 && wcsncmp(buf, exp, 9) == 0, "EM_GETLINE(%d) got=%d", i, got);
        }
    }
    /* Verify the split \r + \n lines */
    CHECK((int)SendMessageW(h, EM_LINEINDEX, (WPARAM)N, 0) == N * 11, "split line N idx");
    CHECK((int)SendMessageW(h, EM_LINELENGTH, (WPARAM)(N * 11), 0) == 4, "split line N len");
    CHECK((int)SendMessageW(h, EM_LINEINDEX, (WPARAM)(N + 1), 0) == N * 11 + 6, "split line N+1 idx");
    CHECK((int)SendMessageW(h, EM_LINELENGTH, (WPARAM)(N * 11 + 6), 0) == 4, "split line N+1 len");
    WCHAR tailbuf[16] = {0};
    *(WORD *)tailbuf = 15;
    int got_next = (int)SendMessageW(h, EM_GETLINE, (WPARAM)(N + 1), (LPARAM)tailbuf);
    CHECK(got_next == 4 && wcsncmp(tailbuf, L"next", 4) == 0, "split line N+1 text got=%d", got_next);

    /* EM_CHARFROMPOS on a 2,000-char line (binary-search char_at) */
    HWND h1 = CreateWindowExW(0, L"EDIT", L"",
                              WS_CHILD | WS_VISIBLE | ES_AUTOHSCROLL,
                              0, 0, 400, 30, parent, (HMENU)102, NULL, NULL);
    CHECK(h1 != NULL, "CreateWindow single-line EDIT");
    if (h1) {
        const int L = 2000;
        WCHAR *big = (WCHAR *)malloc((L + 1) * sizeof(WCHAR));
        for (int i = 0; i < L; i++) big[i] = (WCHAR)(L'A' + (i % 26));
        big[L] = 0;
        SendMessageW(h1, WM_SETTEXT, 0, (LPARAM)big);
        free(big);
        /* Hit-test several positions along the 2,000-char line */
        int probes[] = { 0, 1, 17, 500, 1000, 1500, 1998, 1999 };
        for (size_t k = 0; k < sizeof(probes) / sizeof(probes[0]); k++) {
            int p = probes[k];
            LRESULT pos = SendMessageW(h1, EM_POSFROMCHAR, (WPARAM)p, 0);
            int x = (short)LOWORD(pos), y = (short)HIWORD(pos);
            LRESULT hit = SendMessageW(h1, EM_CHARFROMPOS, 0, MAKELPARAM(x, y));
            int ch = (int)LOWORD(hit);
            CHECK(ch == p, "EM_CHARFROMPOS probe=%d x=%d got=%d", p, x, ch);
        }
        /* Out of bounds left & far right */
        LRESULT hit_left = SendMessageW(h1, EM_CHARFROMPOS, 0, MAKELPARAM(-50, 2));
        CHECK(LOWORD(hit_left) == 0, "EM_CHARFROMPOS left got=%d", (int)LOWORD(hit_left));
        LRESULT hit_right = SendMessageW(h1, EM_CHARFROMPOS, 0, MAKELPARAM(30000, 2));
        CHECK(LOWORD(hit_right) == L, "EM_CHARFROMPOS right got=%d want=%d", (int)LOWORD(hit_right), L);
        DestroyWindow(h1);
    }
    DestroyWindow(h);
}

static void test_richedit(HWND parent)
{
    HMODULE hm = LoadLibraryW(L"msftedit.dll");
    CHECK(hm != NULL, "LoadLibrary msftedit.dll");
    if (!hm) return;

    HWND h = CreateWindowExW(0, L"RICHEDIT50W", L"",
                             WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_AUTOVSCROLL | ES_AUTOHSCROLL,
                             0, 0, 480, 200, parent, (HMENU)103, NULL, NULL);
    CHECK(h != NULL, "CreateWindow RICHEDIT50W");
    if (!h) return;

    SendMessageW(h, EM_EXLIMITTEXT, 0, 0x100000);
    SendMessageW(h, EM_AUTOURLDETECT, TRUE, 0);
    CHECK(SendMessageW(h, EM_GETAUTOURLDETECT, 0, 0) != 0, "EM_GETAUTOURLDETECT");

    const int N = 3000;
    WCHAR line[96];
    int first_url_cp = -1, last_url_cp = -1, plain_cp = -1;
    int cur_cp = 0;
    for (int i = 0; i < N; i++) {
        int len_norm;
        if (i % 10 == 0) {
            swprintf(line, 96, L"row %04d https://example.com/%04d ok\r\n", i, i);
            if (i == 0) first_url_cp = cur_cp + 9;
            if (i == N - 10) last_url_cp = cur_cp + 9;
            len_norm = 37; /* \r\n normalized to \r */
        } else {
            swprintf(line, 96, L"plain line %04d text\r\n", i);
            if (i == 1) plain_cp = cur_cp + 6;
            len_norm = 21;
        }
        SendMessageW(h, EM_SETSEL, (WPARAM)-1, (LPARAM)-1);
        SendMessageW(h, EM_REPLACESEL, FALSE, (LPARAM)line);
        cur_cp += len_norm;
    }

    int lc = (int)SendMessageW(h, EM_GETLINECOUNT, 0, 0);
    CHECK(lc == N + 1, "RichEdit line count got %d want %d", lc, N + 1);

    /* EM_POSFROMCHAR accuracy on first and last lines */
    POINT p0 = { -1, -1 }, p1 = { -1, -1 }, plast = { -1, -1 };
    int idx1 = (int)SendMessageW(h, EM_LINEINDEX, 1, 0);
    int idx_last = (int)SendMessageW(h, EM_LINEINDEX, N - 1, 0);
    SendMessageW(h, EM_POSFROMCHAR, (WPARAM)&p0, 0);
    SendMessageW(h, EM_POSFROMCHAR, (WPARAM)&p1, idx1);
    SendMessageW(h, EM_POSFROMCHAR, (WPARAM)&plast, idx_last);
    CHECK(p1.y > p0.y && plast.y > p1.y, "EM_POSFROMCHAR monotonic y: p0=%ld p1=%ld plast=%ld", p0.y, p1.y, plast.y);

    /* Verify auto URL detection on first and late appended lines + non-link on plain line */
    CHARFORMAT2W cf;
    memset(&cf, 0, sizeof(cf));
    cf.cbSize = sizeof(cf);
    SendMessageW(h, EM_SETSEL, first_url_cp, first_url_cp + 5);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_LINK) != 0, "first URL CFE_LINK");

    memset(&cf, 0, sizeof(cf));
    cf.cbSize = sizeof(cf);
    SendMessageW(h, EM_SETSEL, last_url_cp, last_url_cp + 5);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_LINK) != 0, "last URL CFE_LINK");

    memset(&cf, 0, sizeof(cf));
    cf.cbSize = sizeof(cf);
    SendMessageW(h, EM_SETSEL, plain_cp, plain_cp + 4);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_LINK) == 0, "plain text no CFE_LINK");

    /* Breaking the URL on line N-10 clears its CFE_LINK while leaving line 0 intact */
    SendMessageW(h, EM_SETSEL, last_url_cp, last_url_cp + 6); /* "https:" */
    SendMessageW(h, EM_REPLACESEL, FALSE, (LPARAM)L"plain");
    memset(&cf, 0, sizeof(cf));
    cf.cbSize = sizeof(cf);
    SendMessageW(h, EM_SETSEL, last_url_cp, last_url_cp + 5);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_LINK) == 0, "broken URL CFE_LINK cleared");

    memset(&cf, 0, sizeof(cf));
    cf.cbSize = sizeof(cf);
    SendMessageW(h, EM_SETSEL, first_url_cp, first_url_cp + 5);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_LINK) != 0, "first URL still CFE_LINK");

    DestroyWindow(h);
}

static void test_treeview(HWND parent)
{
    HMODULE hc = LoadLibraryW(L"comctl32.dll");
    CHECK(hc != NULL, "LoadLibrary comctl32");
    if (!hc) return;
    PFN_InitCommonControlsEx pInit = (PFN_InitCommonControlsEx)GetProcAddress(hc, "InitCommonControlsEx");
    if (pInit) {
        INITCOMMONCONTROLSEX ic = { sizeof(ic), ICC_TREEVIEW_CLASSES | ICC_LISTVIEW_CLASSES };
        pInit(&ic);
    }

    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | TVS_HASBUTTONS | TVS_HASLINES | TVS_LINESATROOT,
                              0, 0, 300, 300, parent, (HMENU)104, NULL, NULL);
    CHECK(tv != NULL, "CreateWindow TreeView");
    if (!tv) return;

    const int TOP_N = 4990;
    const int SUB_N = 9;
    WCHAR txt[32];
    HTREEITEM first_top = NULL, last_top = NULL, parent_node = NULL, first_child = NULL;

    for (int i = 0; i < TOP_N; i++) {
        swprintf(txt, 32, L"n%04d", TOP_N - 1 - i); /* reverse order so sort does real work */
        TVINSERTSTRUCTW ins = {0};
        ins.hParent = TVI_ROOT;
        ins.hInsertAfter = TVI_LAST;
        ins.item.mask = TVIF_TEXT | TVIF_PARAM;
        ins.item.pszText = txt;
        ins.item.lParam = TOP_N - 1 - i;
        HTREEITEM it = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        if (i == 0) first_top = it;
        if (i == TOP_N - 1) last_top = it;
    }
    /* One parent node with SUB_N children, expanded */
    {
        TVINSERTSTRUCTW ins = {0};
        ins.hParent = TVI_ROOT;
        ins.hInsertAfter = TVI_LAST;
        ins.item.mask = TVIF_TEXT | TVIF_PARAM;
        ins.item.pszText = L"z_parent";
        ins.item.lParam = 99999;
        parent_node = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
        for (int j = 0; j < SUB_N; j++) {
            swprintf(txt, 32, L"child_%d", j);
            ins.hParent = parent_node;
            ins.hInsertAfter = TVI_LAST;
            ins.item.pszText = txt;
            ins.item.lParam = j;
            HTREEITEM ch = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
            if (j == 0) first_child = ch;
        }
        SendMessageW(tv, TVM_EXPAND, TVE_EXPAND, (LPARAM)parent_node);
    }

    int total = (int)SendMessageW(tv, TVM_GETCOUNT, 0, 0);
    CHECK(total == TOP_N + 1 + SUB_N, "TVM_GETCOUNT got %d want %d", total, TOP_N + 1 + SUB_N);

    /* Walk top-level siblings via TVGN_NEXT and TVGN_PREVIOUS */
    int sib_cnt = 0;
    HTREEITEM cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
    CHECK(cur == first_top, "TVGN_ROOT matches first_top");
    HTREEITEM tail = NULL;
    while (cur) {
        sib_cnt++;
        tail = cur;
        cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)cur);
    }
    CHECK(sib_cnt == TOP_N + 1 && tail == parent_node, "TVGN_NEXT count=%d", sib_cnt);

    int back_cnt = 0;
    cur = tail;
    HTREEITEM head = NULL;
    while (cur) {
        back_cnt++;
        head = cur;
        cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_PREVIOUS, (LPARAM)cur);
    }
    CHECK(back_cnt == TOP_N + 1 && head == first_top, "TVGN_PREVIOUS count=%d", back_cnt);
    (void)last_top;

    /* Walk ALL visible items forward (TVGN_NEXTVISIBLE) and backward (TVGN_PREVIOUSVISIBLE) */
    int vis_fwd = 0;
    cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
    HTREEITEM last_vis = NULL;
    while (cur) {
        vis_fwd++;
        last_vis = cur;
        cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXTVISIBLE, (LPARAM)cur);
    }
    CHECK(vis_fwd == total, "TVGN_NEXTVISIBLE expanded count=%d want=%d", vis_fwd, total);
    CHECK(last_vis == (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_LASTVISIBLE, 0), "TVGN_LASTVISIBLE match");

    int vis_bwd = 0;
    cur = last_vis;
    HTREEITEM first_vis = NULL;
    while (cur) {
        vis_bwd++;
        first_vis = cur;
        cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_PREVIOUSVISIBLE, (LPARAM)cur);
    }
    CHECK(vis_bwd == total && first_vis == first_top, "TVGN_PREVIOUSVISIBLE count=%d", vis_bwd);

    /* Collapse parent_node: visible count drops by SUB_N, hidden child returns NULL for NEXTVISIBLE */
    SendMessageW(tv, TVM_EXPAND, TVE_COLLAPSE, (LPARAM)parent_node);
    CHECK(SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXTVISIBLE, (LPARAM)first_child) == 0, "hidden child NEXTVISIBLE == NULL");
    int vis_col = 0;
    cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
    while (cur) {
        vis_col++;
        cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXTVISIBLE, (LPARAM)cur);
    }
    CHECK(vis_col == TOP_N + 1, "collapsed visible count=%d want=%d", vis_col, TOP_N + 1);

    /* Sort via TVM_SORTCHILDREN and verify exact ascending order */
    CHECK(SendMessageW(tv, TVM_SORTCHILDREN, FALSE, (LPARAM)TVI_ROOT) != 0, "TVM_SORTCHILDREN");
    cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_ROOT, 0);
    int sorted_cnt = 0;
    int bad_order = 0;
    while (cur) {
        TVITEMW it = {0};
        WCHAR buf[32] = {0};
        it.mask = TVIF_TEXT | TVIF_PARAM;
        it.hItem = cur;
        it.pszText = buf;
        it.cchTextMax = 32;
        SendMessageW(tv, TVM_GETITEMW, 0, (LPARAM)&it);
        if (sorted_cnt < TOP_N) {
            if (it.lParam != sorted_cnt) { bad_order++; break; }
        } else {
            if (it.lParam != 99999) { bad_order++; break; }
        }
        sorted_cnt++;
        cur = (HTREEITEM)SendMessageW(tv, TVM_GETNEXTITEM, TVGN_NEXT, (LPARAM)cur);
    }
    CHECK(sorted_cnt == TOP_N + 1 && bad_order == 0, "TVM_SORTCHILDREN order cnt=%d bad=%d", sorted_cnt, bad_order);

    DestroyWindow(tv);
}

static void test_dwrite_layout(void)
{
    HMODULE hd = LoadLibraryW(L"dwrite.dll");
    CHECK(hd != NULL, "LoadLibrary dwrite.dll");
    if (!hd) return;
    PFN_DWriteCreateFactory pCreate = (PFN_DWriteCreateFactory)GetProcAddress(hd, "DWriteCreateFactory");
    CHECK(pCreate != NULL, "GetProcAddress DWriteCreateFactory");
    if (!pCreate) return;

    IDWriteFactory *fac = NULL;
    HRESULT hr = pCreate(DWRITE_FACTORY_TYPE_SHARED, &IID_IDWriteFactory_, (IUnknown **)&fac);
    CHECK(SUCCEEDED(hr) && fac != NULL, "DWriteCreateFactory hr=0x%lx", (unsigned long)hr);
    if (!fac) return;

    IDWriteTextFormat *fmt = NULL;
    hr = IDWriteFactory_CreateTextFormat(fac, L"Segoe UI", NULL, DWRITE_FONT_WEIGHT_NORMAL,
                                         DWRITE_FONT_STYLE_NORMAL, DWRITE_FONT_STRETCH_NORMAL,
                                         12.0f, L"en-US", &fmt);
    CHECK(SUCCEEDED(hr) && fmt != NULL, "CreateTextFormat hr=0x%lx", (unsigned long)hr);
    if (!fmt) { IDWriteFactory_Release(fac); return; }

    const UINT32 RANGES = 3000;
    const UINT32 LEN = RANGES * 2;
    WCHAR *str = (WCHAR *)malloc((LEN + 1) * sizeof(WCHAR));
    for (UINT32 i = 0; i < LEN; i++) str[i] = L'x';
    str[LEN] = 0;

    IDWriteTextLayout *lay = NULL;
    hr = IDWriteFactory_CreateTextLayout(fac, str, LEN, fmt, 400.0f, 400.0f, &lay);
    free(str);
    CHECK(SUCCEEDED(hr) && lay != NULL, "CreateTextLayout hr=0x%lx", (unsigned long)hr);
    if (!lay) { IDWriteTextFormat_Release(fmt); IDWriteFactory_Release(fac); return; }

    /* Apply 3,000 distinct alternating weight & size ranges */
    for (UINT32 i = 0; i < RANGES; i++) {
        DWRITE_TEXT_RANGE r = { i * 2, 2 };
        DWRITE_FONT_WEIGHT w = (i & 1) ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_LIGHT;
        FLOAT sz = 10.0f + (FLOAT)(i % 20);
        IDWriteTextLayout_SetFontWeight(lay, w, r);
        IDWriteTextLayout_SetFontSize(lay, sz, r);
    }

    /* Verify values & span ranges at boundaries */
    UINT32 checks[] = { 0, 1, 2, 3, 1500, 1501, 2998, 2999, 5998, 5999 };
    for (size_t k = 0; k < sizeof(checks) / sizeof(checks[0]); k++) {
        UINT32 pos = checks[k];
        UINT32 idx = pos / 2;
        DWRITE_FONT_WEIGHT w = 0;
        FLOAT sz = 0;
        DWRITE_TEXT_RANGE rw = {0}, rsz = {0};
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontWeight(lay, pos, &w, &rw)), "GetFontWeight(%u)", pos);
        CHECK(SUCCEEDED(IDWriteTextLayout_GetFontSize(lay, pos, &sz, &rsz)), "GetFontSize(%u)", pos);
        DWRITE_FONT_WEIGHT exp_w = (idx & 1) ? DWRITE_FONT_WEIGHT_BOLD : DWRITE_FONT_WEIGHT_LIGHT;
        FLOAT exp_sz = 10.0f + (FLOAT)(idx % 20);
        CHECK(w == exp_w && rw.startPosition == idx * 2 && rw.length == 2,
              "weight pos=%u got=%d [%u,+%u] want=%d [%u,+2]", pos, (int)w, rw.startPosition, rw.length, (int)exp_w, idx * 2);
        CHECK(sz == exp_sz && rsz.startPosition == idx * 2 && rsz.length == 2,
              "size pos=%u got=%.1f want=%.1f", pos, sz, exp_sz);
    }

    /* Coalescing test: unify [98, 202) to identical weight+size and verify merged range */
    DWRITE_TEXT_RANGE merge_r = { 100, 100 }; /* neighbors are idx=49 ([98,100), BOLD, sz=19) and idx=100 ([200,202), LIGHT, sz=10) */
    DWRITE_TEXT_RANGE right_r = { 200, 2 };
    IDWriteTextLayout_SetFontWeight(lay, DWRITE_FONT_WEIGHT_BOLD, right_r);
    IDWriteTextLayout_SetFontSize(lay, 19.0f, right_r);
    IDWriteTextLayout_SetFontWeight(lay, DWRITE_FONT_WEIGHT_BOLD, merge_r);
    IDWriteTextLayout_SetFontSize(lay, 19.0f, merge_r);
    DWRITE_FONT_WEIGHT mw = 0;
    DWRITE_TEXT_RANGE mr = {0};
    CHECK(SUCCEEDED(IDWriteTextLayout_GetFontWeight(lay, 150, &mw, &mr)), "GetFontWeight coalesced");
    CHECK(mw == DWRITE_FONT_WEIGHT_BOLD && mr.startPosition == 98 && mr.length == 104,
          "coalesced span got [%u,+%u] want [98,+104]", mr.startPosition, mr.length);

    IDWriteTextLayout_Release(lay);
    IDWriteTextFormat_Release(fmt);
    IDWriteFactory_Release(fac);
}

static void test_listview_view(HWND parent, DWORD view_style, int id, const char *name)
{
    HWND lv = CreateWindowExW(0, WC_LISTVIEWW, L"",
                              WS_CHILD | WS_VISIBLE | WS_VSCROLL | WS_HSCROLL | view_style,
                              0, 0, 320, 240, parent, (HMENU)(INT_PTR)id, NULL, NULL);
    CHECK(lv != NULL, "CreateWindow ListView %s", name);
    if (!lv) return;

    const int N = 5000;
    WCHAR txt[32];
    LVITEMW it = {0};
    it.mask = LVIF_TEXT;
    it.pszText = txt;
    for (int i = 0; i < N; i++) {
        swprintf(txt, 32, L"item_%04d", i);
        it.iItem = i;
        SendMessageW(lv, LVM_INSERTITEMW, 0, (LPARAM)&it);
    }

    int cnt = (int)SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0);
    CHECK(cnt == N, "%s count=%d want=%d", name, cnt, N);

    SCROLLINFO si = { sizeof(si), SIF_RANGE | SIF_PAGE | SIF_POS };
    CHECK(GetScrollInfo(lv, SB_VERT, &si) && si.nMax > 1000, "%s closed-form SB_VERT nMax=%d", name, si.nMax);
    int grid_max = si.nMax;

    /* LVM_SETITEMPOSITION32 fallback: place item 0 at y=60000 and verify scroll range expands */
    POINT p = { 10, 60000 };
    CHECK(SendMessageW(lv, LVM_SETITEMPOSITION32, 0, (LPARAM)&p) != 0, "%s LVM_SETITEMPOSITION32", name);
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    CHECK(GetScrollInfo(lv, SB_VERT, &si) && si.nMax >= 60000, "%s placed SB_VERT nMax=%d", name, si.nMax);

    /* LVM_ARRANGE resets placed items back to grid geometry */
    CHECK(SendMessageW(lv, LVM_ARRANGE, LVA_DEFAULT, 0) != 0, "%s LVM_ARRANGE", name);
    si.fMask = SIF_RANGE | SIF_PAGE | SIF_POS;
    CHECK(GetScrollInfo(lv, SB_VERT, &si) && si.nMax == grid_max, "%s post-arrange SB_VERT nMax=%d want=%d", name, si.nMax, grid_max);

    /* LVM_DELETEALLITEMS clears any_placed and count */
    CHECK(SendMessageW(lv, LVM_DELETEALLITEMS, 0, 0) != 0, "%s LVM_DELETEALLITEMS", name);
    CHECK(SendMessageW(lv, LVM_GETITEMCOUNT, 0, 0) == 0, "%s post-delete count", name);

    DestroyWindow(lv);
}

int main(void)
{
    LARGE_INTEGER freq, t0, t1;
    QueryPerformanceFrequency(&freq);
    QueryPerformanceCounter(&t0);

    HWND host = make_host();
    CHECK(host != NULL, "make_host");
    if (host) {
        test_edit(host);
        test_richedit(host);
        test_treeview(host);
        test_dwrite_layout();
        test_listview_view(host, LVS_ICON, 105, "LVS_ICON");
        test_listview_view(host, LVS_SMALLICON, 106, "LVS_SMALLICON");
        DestroyWindow(host);
    }

    QueryPerformanceCounter(&t1);
    double ms = qpc_ms(t0, t1, freq);
    printf("wave_1269_quad_ui_controls: elapsed=%.1f ms fails=%d\n", ms, fails);
    CHECK(ms < 5000.0, "total elapsed %.1f ms exceeds budget", ms);
    if (fails) return 1;
    printf("WAVE_1269 OK\n");
    return 0;
}
