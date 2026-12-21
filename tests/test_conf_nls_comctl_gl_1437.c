/*
 * Wave 1437 regression test:
 *  - fr-FR LOCALE_STHOUSAND U+202F (NNBSP) in W-APIs vs CP1252 0xA0 (NBSP) in A-APIs
 *    (GetLocaleInfoW/A, GetNumberFormatEx/A, GetCurrencyFormatA, VarParseNumFromStr)
 *  - Win11 26100 collation fixes in CompareStringEx / LCMapStringEx(LCMAP_SORTKEY):
 *    NORM_IGNORESYMBOLS C0 ctrls, fr-FR backwards diacritics, tr-TR Ö/Ü without
 *    NORM_LINGUISTIC_CASING, en-US Æ==AE vs da-DK, kana/width/halfwidth-Hangul & small katakana
 *  - comctl32 propsheet: DM_REPOSITION/work-area clamp, WM_CHILDACTIVATE on page, wizard caption update
 *  - comctl32 treeview: synchronous WM_PAINT on visible selected WM_KILLFOCUS, no spurious paint on TVM_SELECTITEM
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <oleauto.h>
#include <commctrl.h>
#include <prsht.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* ------------------------------------------------------------------ 1. fr-FR 0x202F vs 0xA0 */

static void test_fr_nbsp_nnbsp(void)
{
    LCID fr = MAKELCID(MAKELANGID(LANG_FRENCH, SUBLANG_FRENCH), SORT_DEFAULT);
    WCHAR wb[64];
    char ab[64];
    int n;

    n = GetLocaleInfoW(fr, LOCALE_STHOUSAND | LOCALE_NOUSEROVERRIDE, wb, 64);
    CHECK(n == 2 && wb[0] == 0x202F && wb[1] == 0, "GetLocaleInfoW(fr-FR, STHOUSAND) n=%d ch=0x%04x", n, (unsigned)wb[0]);

    n = GetLocaleInfoA(fr, LOCALE_STHOUSAND | LOCALE_NOUSEROVERRIDE, ab, 64);
    CHECK(n == 2 && (unsigned char)ab[0] == 0xA0 && ab[1] == 0, "GetLocaleInfoA(fr-FR, STHOUSAND) n=%d ch=0x%02x", n, (unsigned char)ab[0]);

    n = GetNumberFormatEx(L"fr-FR", LOCALE_NOUSEROVERRIDE, L"-12345", NULL, wb, 64);
    {
        static const WCHAR exp[] = { '-', '1', '2', 0x202F, '3', '4', '5', ',', '0', '0', 0 };
        CHECK(n == 11 && memcmp(wb, exp, sizeof(exp)) == 0, "GetNumberFormatEx(fr-FR) n=%d", n);
    }

    n = GetNumberFormatA(fr, LOCALE_NOUSEROVERRIDE, "-12345", NULL, ab, 64);
    CHECK(n == 11 && memcmp(ab, "-12\xa0" "345,00", 11) == 0, "GetNumberFormatA(fr-FR) n=%d buf=%s", n, ab);

    n = GetCurrencyFormatA(fr, LOCALE_NOUSEROVERRIDE, "12345", NULL, ab, 64);
    CHECK(n > 0 && strchr(ab, '?') == NULL, "GetCurrencyFormatA(fr-FR) must not emit '?' (n=%d buf=%s)", n, ab);

    /* VarParseNumFromStr fr-FR: NNBSP (0x202F) & ASCII space are thousands seps, NBSP (0x00A0) is whitespace */
    {
        NUMPARSE np;
        BYTE digs[32];
        WCHAR s_nbsp[4] = { '3', 0x00A0, 0 };
        WCHAR s_1nbsp[6] = { '1', 0x00A0, '0', '0', '0', 0 };
        WCHAR s_1nnbsp[6] = { '1', 0x202F, '0', '0', '0', 0 };
        WCHAR s_1sp[6] = { '1', ' ', '0', '0', '0', 0 };

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_TRAILING_WHITE | NUMPRS_USE_ALL;
        CHECK(VarParseNumFromStr(s_nbsp, fr, 0, &np, digs) == S_OK && np.cchUsed == 2, "fr '3\\xA0' TRAILING_WHITE");

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_THOUSANDS | NUMPRS_USE_ALL;
        CHECK(FAILED(VarParseNumFromStr(s_1nbsp, fr, 0, &np, digs)), "fr '1\\xA0000' must fail THOUSANDS");

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_THOUSANDS | NUMPRS_USE_ALL;
        CHECK(VarParseNumFromStr(s_1nnbsp, fr, 0, &np, digs) == S_OK && np.cchUsed == 5, "fr '1\\x202F000' THOUSANDS");

        memset(&np, 0, sizeof np); np.cDig = 32; np.dwInFlags = NUMPRS_THOUSANDS | NUMPRS_USE_ALL;
        CHECK(VarParseNumFromStr(s_1sp, fr, 0, &np, digs) == S_OK && np.cchUsed == 5, "fr '1 000' THOUSANDS");
    }
}

/* ------------------------------------------------------------------ 2. Collation */

static int cmp_sortkey(const WCHAR *loc, DWORD flags, const WCHAR *a, const WCHAR *b)
{
    BYTE k1[512], k2[512];
    int n1 = LCMapStringEx(loc, LCMAP_SORTKEY | flags, a, -1, (WCHAR *)k1, sizeof(k1), NULL, NULL, 0);
    int n2 = LCMapStringEx(loc, LCMAP_SORTKEY | flags, b, -1, (WCHAR *)k2, sizeof(k2), NULL, NULL, 0);
    CHECK(n1 > 0 && n2 > 0, "LCMapStringEx(SORTKEY) failed n1=%d n2=%d", n1, n2);
    int m = n1 < n2 ? n1 : n2;
    int r = memcmp(k1, k2, (size_t)m);
    if (r < 0) return -1;
    if (r > 0) return 1;
    return n1 < n2 ? -1 : n1 > n2 ? 1 : 0;
}

static void check_cmp(const char *tag, const WCHAR *loc, DWORD flags, const WCHAR *a, const WCHAR *b, int exp_cmp)
{
    int c = CompareStringEx(loc, flags, a, -1, b, -1, NULL, NULL, 0);
    int sk = cmp_sortkey(loc, flags, a, b);
    int exp_sk = exp_cmp - 2;
    CHECK(c == exp_cmp, "%s: CompareStringEx got %d expected %d", tag, c, exp_cmp);
    CHECK(sk == exp_sk, "%s: SortKey got %d expected %d", tag, sk, exp_sk);
}

static void test_collation(void)
{
    /* NORM_IGNORESYMBOLS suppresses C0 control tie-breakers without shifting kana/width positions */
    check_cmp("ignsym ctrl1", L"en-US", NORM_IGNORESYMBOLS, L"\x207b", L"\x0008", CSTR_EQUAL);
    check_cmp("ignsym ctrl2", L"en-US", NORM_IGNORESYMBOLS, L"\x0004", L"\x0011", CSTR_EQUAL);
    check_cmp("ignsym strsort ctrl1", L"en-US", NORM_IGNORESYMBOLS | SORT_STRINGSORT, L"\x207b", L"\x0008", CSTR_EQUAL);
    check_cmp("ignsym strsort ctrl2", L"en-US", NORM_IGNORESYMBOLS | SORT_STRINGSORT, L"\x0004", L"\x0011", CSTR_EQUAL);
    check_cmp("ignsym ctrl before kana", L"en-US", NORM_IGNORESYMBOLS, L"\x0008\x3042", L"\x3042", CSTR_EQUAL);
    check_cmp("ignsym ctrl before hw kata", L"en-US", NORM_IGNORESYMBOLS, L"\x0008\xff80", L"\xff80", CSTR_EQUAL);
    check_cmp("ignsym ctrl before hira vs kata", L"en-US", NORM_IGNORESYMBOLS, L"\x0008\x3042", L"\x30a2", CSTR_GREATER_THAN);

    /* fr-FR reversed diacritics vs en-US forward diacritics */
    check_cmp("en-US diacritics", L"en-US", 0, L"\x00e9\x00e8", L"\x00e8\x00e9", CSTR_LESS_THAN);
    check_cmp("fr-FR reversed diacritics", L"fr-FR", 0, L"\x00e9\x00e8", L"\x00e8\x00e9", CSTR_GREATER_THAN);

    /* tr-TR without NORM_LINGUISTIC_CASING keeps Ö/Ü tailoring while ordering i/I normally */
    check_cmp("tr-TR U-umlaut", L"tr-TR", 0, L"\x00dc", L"\x1ee9", CSTR_GREATER_THAN);
    check_cmp("tr-TR u-umlaut", L"tr-TR", 0, L"\x00fc", L"\x1ee6", CSTR_GREATER_THAN);
    check_cmp("tr-TR OE vs O-umlaut", L"tr-TR", 0, L"\x0152", L"\x00d6", CSTR_LESS_THAN);
    check_cmp("tr-TR i vs I", L"tr-TR", 0, L"i", L"I", CSTR_LESS_THAN);
    check_cmp("tr-TR i==I ignorecase", L"tr-TR", NORM_IGNORECASE, L"i", L"I", CSTR_EQUAL);
    check_cmp("tr-TR dotless-i < dotted-I", L"tr-TR", 0, L"\x0131", L"\x0130", CSTR_LESS_THAN);

    /* en-US AE expansion vs tailored locales (da-DK, sv-SE, fi-FI) */
    check_cmp("en-US AE==AE", L"en-US", 0, L"\x00c6", L"AE", CSTR_EQUAL);
    check_cmp("da-DK AE>AE", L"da-DK", 0, L"\x00c6", L"AE", CSTR_GREATER_THAN);
    check_cmp("sv-SE AE>z", L"sv-SE", 0, L"\x00c6", L"z", CSTR_GREATER_THAN);
    check_cmp("fi-FI AE>z", L"fi-FI", 0, L"\x00c6", L"z", CSTR_GREATER_THAN);

    /* Kana type (katakana < hiragana), width (half < full), priority (kana > width), small katakana, Hangul */
    check_cmp("kata < hira", L"en-US", 0, L"\x30d5", L"\x3075", CSTR_LESS_THAN);
    check_cmp("hira > kata", L"en-US", 0, L"\x306a", L"\x30ca", CSTR_GREATER_THAN);
    check_cmp("ign kana", L"en-US", NORM_IGNOREKANATYPE, L"\x30d5", L"\x3075", CSTR_EQUAL);
    check_cmp("full > half kata", L"en-US", 0, L"\x30bf", L"\xff80", CSTR_GREATER_THAN);
    check_cmp("ign width kata", L"en-US", NORM_IGNOREWIDTH, L"\x30bf", L"\xff80", CSTR_EQUAL);
    check_cmp("kana over width", L"en-US", 0, L"\x30a6\x30a8", L"\xff73\x3048", CSTR_LESS_THAN);
    check_cmp("small kata < full kata", L"en-US", 0, L"\x31fb", L"\x30e9", CSTR_LESS_THAN);
    check_cmp("half kata > small kata", L"en-US", 0, L"\xff8b", L"\x31f6", CSTR_GREATER_THAN);
    check_cmp("hw hangul == fw hangul ignwidth", L"en-US", NORM_IGNOREWIDTH, L"\xffb7", L"\x3147", CSTR_EQUAL);
    check_cmp("hw hangul < fw hangul igncase", L"en-US", NORM_IGNORECASE, L"\xffb7", L"\x3147", CSTR_LESS_THAN);
    check_cmp("fw hangul > hw hangul igncase", L"en-US", NORM_IGNORECASE, L"\x3145", L"\xffb5", CSTR_GREATER_THAN);
}

/* ------------------------------------------------------------------ 3. PropertySheet */

static WNDPROC g_old_sheet_proc;
static int g_sheet_wpc_before_page;
static int g_page_created;
static int g_page_child_activate;
static int g_sheet_settext_after_setactive;
static int g_page_setactive;

static int g_swallow_dm_reposition;
static int g_destroy_on_dm_reposition;
static int g_destroy_on_settext;
static int g_wpc_after_dm_reposition;
static int g_seen_dm_reposition;

static LRESULT CALLBACK wiz_sheet_subproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == DM_REPOSITION) {
        g_seen_dm_reposition++;
        if (g_destroy_on_dm_reposition) { DestroyWindow(h); return 0; }
        if (g_swallow_dm_reposition) return 0;
    }
    if (m == WM_WINDOWPOSCHANGING && !g_page_created) {
        g_sheet_wpc_before_page++;
        if (g_seen_dm_reposition) g_wpc_after_dm_reposition++;
    }
    if (m == WM_PARENTNOTIFY && LOWORD(wp) == WM_CREATE) g_page_created = 1;
    if (m == WM_SETTEXT && g_page_setactive) {
        g_sheet_settext_after_setactive++;
        if (g_destroy_on_settext) { DestroyWindow(h); return 0; }
    }
    return CallWindowProcW(g_old_sheet_proc, h, m, wp, lp);
}

static int CALLBACK wiz_sheet_cb(HWND h, UINT m, LPARAM lp)
{
    (void)lp;
    if (m == PSCB_INITIALIZED)
        g_old_sheet_proc = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)wiz_sheet_subproc);
    return 0;
}

static INT_PTR CALLBACK wiz_page_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)h; (void)wp;
    if (m == WM_CHILDACTIVATE) g_page_child_activate++;
    if (m == WM_NOTIFY && ((NMHDR *)lp)->code == (UINT)PSN_SETACTIVE) g_page_setactive = 1;
    return FALSE;
}

static void test_propsheet(void)
{
    /* Minimal DLGTEMPLATE in memory with title "Wiz Page Title" */
    struct {
        DLGTEMPLATE dt;
        WORD menu;
        WORD cls;
        WCHAR title[16];
    } tmpl;
    memset(&tmpl, 0, sizeof(tmpl));
    tmpl.dt.style = WS_CHILD | WS_CAPTION;
    tmpl.dt.cx = 120;
    tmpl.dt.cy = 80;
    wcscpy(tmpl.title, L"Wiz Page Title");

    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof(psp));
    psp.dwSize = sizeof(psp);
    psp.dwFlags = PSP_DLGINDIRECT;
    psp.pResource = &tmpl.dt;
    psp.pfnDlgProc = wiz_page_proc;

    HPROPSHEETPAGE hp = CreatePropertySheetPageW(&psp);
    CHECK(hp != NULL, "CreatePropertySheetPageW");
    if (!hp) return;

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof(psh));
    psh.dwSize = sizeof(psh);
    psh.dwFlags = PSH_WIZARD | PSH_MODELESS | PSH_USECALLBACK;
    psh.hwndParent = GetDesktopWindow();
    psh.pszCaption = L"Initial Sheet";
    psh.nPages = 1;
    psh.phpage = &hp;
    psh.pfnCallback = wiz_sheet_cb;

    HWND hdlg = (HWND)PropertySheetW(&psh);
    CHECK(hdlg != NULL && hdlg != INVALID_HANDLE_VALUE, "PropertySheetW");
    if (hdlg && hdlg != INVALID_HANDLE_VALUE) {
        WCHAR cap[64] = { 0 };
        GetWindowTextW(hdlg, cap, 64);
        CHECK(g_sheet_wpc_before_page >= 2, "propsheet DM_REPOSITION WM_WINDOWPOSCHANGING count=%d (expected >=2)", g_sheet_wpc_before_page);
        CHECK(g_page_child_activate >= 1, "propsheet page WM_CHILDACTIVATE count=%d", g_page_child_activate);
        CHECK(g_sheet_settext_after_setactive >= 1, "propsheet wizard WM_SETTEXT after PSN_SETACTIVE count=%d", g_sheet_settext_after_setactive);
        CHECK(wcscmp(cap, L"Wiz Page Title") == 0, "propsheet wizard caption got '%ls'", cap);
        DestroyWindow(hdlg);
    }

    /* DM_REPOSITION via DefDlgProc clamps off-screen top-level dialog into work area */
    {
        struct {
            DLGTEMPLATE dt;
            WORD menu;
            WORD cls;
            WCHAR title[8];
        } dtmpl;
        memset(&dtmpl, 0, sizeof(dtmpl));
        dtmpl.dt.style = WS_POPUP | WS_CAPTION;
        dtmpl.dt.cx = 80;
        dtmpl.dt.cy = 40;
        wcscpy(dtmpl.title, L"Clamp");
        HWND d = CreateDialogIndirectParamW(GetModuleHandleW(NULL), &dtmpl.dt, NULL, NULL, 0);
        CHECK(d != NULL, "CreateDialogIndirectParamW for DM_REPOSITION");
        if (d) {
            RECT wa = {}, wr = {};
            if (SystemParametersInfoW(SPI_GETWORKAREA, 0, &wa, 0) && wa.right > wa.left && wa.bottom > wa.top) {
                SetWindowPos(d, NULL, wa.right + 500, wa.bottom + 500, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
                SendMessageW(d, DM_REPOSITION, 0, 0);
                GetWindowRect(d, &wr);
                CHECK(wr.right <= wa.right && wr.bottom <= wa.bottom && wr.left >= wa.left && wr.top >= wa.top,
                      "DM_REPOSITION failed to clamp (%ld,%ld,%ld,%ld) into (%ld,%ld,%ld,%ld)",
                      wr.left, wr.top, wr.right, wr.bottom, wa.left, wa.top, wa.right, wa.bottom);
            }
            DestroyWindow(d);
        }
    }

    /* Subclass swallowing DM_REPOSITION suppresses post-layout WM_WINDOWPOSCHANGING */
    g_sheet_wpc_before_page = g_page_created = g_page_child_activate = g_sheet_settext_after_setactive = g_page_setactive = 0;
    g_seen_dm_reposition = g_wpc_after_dm_reposition = g_destroy_on_dm_reposition = g_destroy_on_settext = 0;
    g_swallow_dm_reposition = 1;
    hp = CreatePropertySheetPageW(&psp);
    psh.phpage = &hp;
    hdlg = (HWND)PropertySheetW(&psh);
    CHECK(hdlg != NULL && hdlg != INVALID_HANDLE_VALUE, "PropertySheetW swallow DM_REPOSITION");
    CHECK(g_seen_dm_reposition == 1 && g_wpc_after_dm_reposition == 0,
          "swallowed DM_REPOSITION must not emit WM_WINDOWPOSCHANGING (seen=%d wpc=%d)",
          g_seen_dm_reposition, g_wpc_after_dm_reposition);
    if (hdlg && hdlg != INVALID_HANDLE_VALUE) DestroyWindow(hdlg);
    g_swallow_dm_reposition = 0;

    /* Subclass destroying sheet inside DM_REPOSITION must not UAF */
    g_sheet_wpc_before_page = g_page_created = g_page_setactive = g_seen_dm_reposition = 0;
    g_destroy_on_dm_reposition = 1;
    hp = CreatePropertySheetPageW(&psp);
    psh.phpage = &hp;
    hdlg = (HWND)PropertySheetW(&psh);
    CHECK(g_seen_dm_reposition == 1 && g_page_created == 0,
          "destroy in DM_REPOSITION must abort init cleanly (seen=%d page=%d)",
          g_seen_dm_reposition, g_page_created);
    if (hdlg && hdlg != INVALID_HANDLE_VALUE && IsWindow(hdlg)) DestroyWindow(hdlg);
    g_destroy_on_dm_reposition = 0;

    /* Subclass destroying sheet inside wizard WM_SETTEXT must not UAF */
    g_sheet_wpc_before_page = g_page_created = g_page_setactive = g_sheet_settext_after_setactive = g_seen_dm_reposition = 0;
    g_destroy_on_settext = 1;
    hp = CreatePropertySheetPageW(&psp);
    psh.phpage = &hp;
    hdlg = (HWND)PropertySheetW(&psh);
    CHECK(g_sheet_settext_after_setactive == 1,
          "destroy in wizard WM_SETTEXT must abort cleanly (settext=%d)", g_sheet_settext_after_setactive);
    if (hdlg && hdlg != INVALID_HANDLE_VALUE && IsWindow(hdlg)) DestroyWindow(hdlg);
    g_destroy_on_settext = 0;
}

/* ------------------------------------------------------------------ 4. TreeView */

static WNDPROC g_old_tv_proc;
static int g_tv_paints;
static int g_tv_in_select;
static int g_tv_paints_in_select;
static int g_tv_in_killfocus;
static int g_tv_paints_in_killfocus;

static LRESULT CALLBACK tv_subproc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        g_tv_paints++;
        if (g_tv_in_select) g_tv_paints_in_select++;
        if (g_tv_in_killfocus) g_tv_paints_in_killfocus++;
    }
    if (m == WM_KILLFOCUS) {
        g_tv_in_killfocus++;
        LRESULT r = CallWindowProcW(g_old_tv_proc, h, m, wp, lp);
        g_tv_in_killfocus--;
        return r;
    }
    return CallWindowProcW(g_old_tv_proc, h, m, wp, lp);
}

static void test_treeview(void)
{
    WNDCLASSW wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcW;
    wc.hInstance = GetModuleHandleW(NULL);
    wc.lpszClassName = L"TvHost1437";
    RegisterClassW(&wc);

    HWND parent = CreateWindowExW(0, L"TvHost1437", L"host", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND other = CreateWindowExW(0, L"Edit", L"", WS_CHILD | WS_VISIBLE, 0, 120, 100, 20, parent, NULL, wc.hInstance, NULL);
    HWND tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE | TVS_EDITLABELS, 0, 0, 180, 100, parent, NULL, wc.hInstance, NULL);
    CHECK(parent && other && tv, "CreateWindow treeview host");
    if (!parent || !tv) return;

    g_old_tv_proc = (WNDPROC)SetWindowLongPtrW(tv, GWLP_WNDPROC, (LONG_PTR)tv_subproc);

    TVINSERTSTRUCTW ins;
    memset(&ins, 0, sizeof(ins));
    ins.hParent = TVI_ROOT;
    ins.hInsertAfter = TVI_LAST;
    ins.item.mask = TVIF_TEXT;
    ins.item.pszText = (LPWSTR)L"Root";
    HTREEITEM hRoot = (HTREEITEM)SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins);
    CHECK(hRoot != NULL, "TVM_INSERTITEMW");

    /* Hidden parent: TVM_SELECTITEM must not synchronously paint */
    g_tv_in_select = 1;
    SendMessageW(tv, TVM_SELECTITEM, TVGN_CARET, (LPARAM)hRoot);
    g_tv_in_select = 0;
    CHECK(g_tv_paints_in_select == 0, "TVM_SELECTITEM painted synchronously (%d)", g_tv_paints_in_select);

    /* Visible parent + selected item: WM_KILLFOCUS synchronously paints */
    ShowWindow(parent, SW_SHOW);
    SetFocus(tv);
    g_tv_paints_in_killfocus = 0;
    SetFocus(other);
    CHECK(g_tv_paints_in_killfocus >= 1, "visible selected treeview WM_KILLFOCUS did not paint (%d)", g_tv_paints_in_killfocus);

    DestroyWindow(parent);
}

int main(void)
{
    InitCommonControls();
    test_fr_nbsp_nnbsp();
    test_collation();
    test_propsheet();
    test_treeview();
    if (g_fail) {
        fprintf(stderr, "TEST_CONF_NLS_COMCTL_GL_1437 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_CONF_NLS_COMCTL_GL_1437 OK\n");
    return 0;
}
