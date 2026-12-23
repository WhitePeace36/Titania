/*
 * sweep273_oracle.c - suite "q1440ctl2": open questions of common controls and fonts.
 *   limit    (LISTS-3) from which length on LB_GETTEXT / CB_GETLBTEXT between ANSI and Unicode answer -1
 *   press    (LISTS-9) a toolbar button is pressed and another one is shown
 *   groups   (LISTS-11) the group messages of a list view with comctl32 version 5 and 6
 *   faces    (FONT-17) EnumFontFamiliesEx with a font's name in its own language, every callback
 *   gdiplus  (FONT-11) a GDI+ family made by its own name
 * Helpers: sweep173_oracle.c. Frame and output: see q1440.h.
 */
#define Q173_PART
#include "sweep173_oracle.c"

static char o_[5000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void say_w(const WCHAR *s) { for (; *s; s++) if (*s >= 32 && *s < 127) SAY("%c", *s); else SAY("{%04X}", *s); }

/* ==== limit (LISTS-3) ==== */
static HWND lim_make(int c, int w)
{
    HWND h = c ? ctl(L"ComboBox", CBS_DROPDOWNLIST | CBS_HASSTRINGS, 100, 100) : ctl(L"ListBox", 0, 100, 100); SM(h, c ? CB_ADDSTRING : LB_ADDSTRING, 0, (LPARAM)L"abcd");
    x_ansi = w == 1 || w == 3; x_old = (WNDPROC)(x_ansi ? SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)x_proc) : SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)x_proc)); x_mlen = c ? CB_GETLBTEXTLEN : LB_GETTEXTLEN; x_mtext = c ? CB_GETLBTEXT : LB_GETTEXT; x_long = 0; return h;
}
static LRESULT lim_ask(HWND h, int w, LONG len, BYTE *buf) { x_len = len; x_texts = 0; return w == 1 || w == 2 ? SendMessageW(h, x_mtext, 0, (LPARAM)buf) : SendMessageA(h, x_mtext, 0, (LPARAM)buf); }
static void grp_limit(int arg)
{
    static const char *const way[] = { "SendMessageA_to_a_unicode_window", "SendMessageW_to_an_ansi_window", "SendMessageW_to_a_unicode_window", "SendMessageA_to_an_ansi_window" }; static const LONG tryv[] = { 4001, 0x7FFE, 0x7FFF, 0x8000, 0xFFFE, 0xFFFF, 0x10000, 100000, 0x3FFFF, 0x40000, 500000, 1000000, 0x1FFFFF, 0x200000, 5000000, 10000000 }; int c, w, i; (void)arg;
    common(0);
    for (c = 0; c < 2; c++) for (w = 0; w < 4; w++) {
        BYTE *buf = VirtualAlloc(NULL, 0x4000000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        if (CASE("%s.%s.the_lengths_one_by_one", c ? "CB_GETLBTEXT" : "LB_GETTEXT", way[w])) { HWND h = lim_make(c, w); o_[0] = 0; for (i = 0; i < 16; i++) { LRESULT r = lim_ask(h, w, tryv[i], buf); SAY(" %lX=%ld%s", tryv[i], (long)r, x_texts ? "" : "(not_asked)"); } g_ret = 0; g_exc = 0; ROWST("%s", o_); DestroyWindow(h); }
        if (CASE("%s.%s.the_largest_length_that_works", c ? "CB_GETLBTEXT" : "LB_GETTEXT", way[w])) { HWND h = lim_make(c, w); LONG lo = 4000, hi = 0x7FFFFFFF, mid; if (lim_ask(h, w, hi, buf) == 4) lo = hi; while (hi - lo > 1) { mid = lo + (hi - lo) / 2; if (lim_ask(h, w, mid, buf) == 4) lo = mid; else hi = mid; } g_ret = lo; g_exc = 0; ROWST("(hexadecimal)"); DestroyWindow(h); }
        VirtualFree(buf, 0, MEM_RELEASE);
    }
}

/* ==== press (LISTS-9) ==== */
static void grp_press(int arg)
{
    static const char *const an[] = { "TB_HIDEBUTTON_FALSE_of_the_hidden_first", "TB_HIDEBUTTON_FALSE_of_the_hidden_last", "TB_HIDEBUTTON_FALSE_of_a_shown_one", "TB_HIDEBUTTON_TRUE_of_the_hidden_first", "TB_SETSTATE_shows_the_hidden_first", "TB_SETSTATE_shows_the_hidden_last", "TB_SETBUTTONINFO_shows_the_hidden_first", "TB_HIDEBUTTON_FALSE_of_the_pressed_one", "TB_HIDEBUTTON_TRUE_of_a_shown_one", "TB_ENABLEBUTTON_FALSE_of_another" }; int i; char o[300], o2[300], o3[300];
    if (!common(arg)) { INFO("setup", "comctl32 %s is not there", c_ver); return; } h_notify = t_notify;
    for (i = 0; i < 10; i++) if (CASE("%s.button_1_is_pressed_then.%s", c_ver, an[i])) {
        RECT r; LPARAM p; int hot, cap, hid = i == 0 || i == 3 || i == 4 || i == 6 ? 10 : i == 1 || i == 5 ? 13 : 0; TBBUTTONINFOW bi; LONGLONG res; t_do = 0; t_make(4); if (hid) SM(t_tb, TB_HIDEBUTTON, hid, TRUE); SM(t_tb, TB_GETITEMRECT, 1, (LPARAM)&r); p = MAKELPARAM((r.left + r.right) / 2, (r.top + r.bottom) / 2); h_log[0] = 0; h_cmd = 0;
        SM(t_tb, WM_MOUSEMOVE, 0, p); SM(t_tb, WM_LBUTTONDOWN, MK_LBUTTON, p); t_state(o); memset(&bi, 0, sizeof bi); bi.cbSize = sizeof bi; bi.dwMask = TBIF_STATE; bi.fsState = TBSTATE_ENABLED;
        switch (i) { case 0: case 1: res = SM(t_tb, TB_HIDEBUTTON, hid, FALSE); break; case 2: res = SM(t_tb, TB_HIDEBUTTON, 12, FALSE); break; case 3: res = SM(t_tb, TB_HIDEBUTTON, 10, TRUE); break; case 4: case 5: res = SM(t_tb, TB_SETSTATE, hid, TBSTATE_ENABLED); break; case 6: res = SM(t_tb, TB_SETBUTTONINFOW, 10, (LPARAM)&bi); break; case 7: res = SM(t_tb, TB_HIDEBUTTON, 11, FALSE); break; case 8: res = SM(t_tb, TB_HIDEBUTTON, 12, TRUE); break; default: res = SM(t_tb, TB_ENABLEBUTTON, 12, FALSE); }
        t_state(o2); hot = (int)SM(t_tb, TB_GETHOTITEM, 0, 0); cap = GetCapture() == t_tb; SM(t_tb, TB_GETITEMRECT, 1, (LPARAM)&r); p = MAKELPARAM((r.left + r.right) / 2, (r.top + r.bottom) / 2); SM(t_tb, WM_MOUSEMOVE, MK_LBUTTON, p); SM(t_tb, WM_LBUTTONUP, 0, p); t_state(o3); g_ret = h_cmd; g_exc = 0; g_err = SEED;
        ROW("(command that is sent) pressed: %s; the message=%lld; afterwards: %s hot=%d capture=%d; released over button 1: %s;%.60s", o, res, o2, hot, cap, o3, h_log); DestroyWindow(t_tb);
    }
}

/* ==== groups (LISTS-11) ==== */
static LRESULT g_insert(HWND l, int id, const WCHAR *t) { LVGROUP g; memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.mask = LVGF_HEADER | LVGF_GROUPID; g.pszHeader = (WCHAR *)t; g.iGroupId = id; return SM(l, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g); }
static int CALLBACK g_cmp(int a, int b, void *p) { (void)p; return a - b; }
static void grp_groups(int arg)
{
    static const char *const mn[] = { "LVM_MAPINDEXTOID", "LVM_MAPIDTOINDEX", "LVM_ENABLEGROUPVIEW_TRUE", "LVM_ENABLEGROUPVIEW_FALSE", "LVM_ENABLEGROUPVIEW_TRUE_twice", "LVM_ISGROUPVIEWENABLED", "LVM_INSERTGROUP", "LVM_INSERTGROUP_same_id", "LVM_INSERTGROUP_cbSize_0", "LVM_INSERTGROUP_V5_SIZE", "LVM_GETGROUPINFO", "LVM_GETGROUPINFO_unknown_id", "LVM_SETGROUPINFO", "LVM_REMOVEGROUP", "LVM_MOVEGROUP", "LVM_GETGROUPCOUNT", "LVM_GETGROUPINFOBYINDEX", "LVM_MOVEITEMTOGROUP", "LVM_SETGROUPMETRICS", "LVM_GETGROUPMETRICS", "LVM_INSERTGROUPSORTED", "LVM_SORTGROUPS", "LVM_REMOVEALLGROUPS", "LVM_HASGROUP", "LVM_GETGROUPSTATE", "LVM_GETFOCUSEDGROUP", "LVM_GETGROUPRECT", "LVM_GETSELECTEDCOLUMN", "LVM_SETVIEW_TILE", "LVM_GETVIEW", "LVM_SETTILEVIEWINFO", "LVM_SETINFOTIP", "LVM_GETINSERTMARK" }; int i, s;
    if (!common(arg)) { INFO("setup", "comctl32 %s is not there", c_ver); return; }
    for (s = 0; s < 2; s++) for (i = 0; i < (int)(sizeof mn / sizeof *mn); i++) if (CASE("%s.%s.%s", c_ver, s ? "two_groups_and_the_view_on" : "new_list", mn[i])) {
        HWND l = ctl(WC_LISTVIEWW, LVS_REPORT, 300, 200); LVITEMW it; int k; LVGROUP g; WCHAR t[40] = L"?"; RECT r = { 0, 0, 0, 0 }; LVGROUPMETRICS m; LVINSERTGROUPSORTED is; LVCOLUMNW co; LRESULT x = 0, on, n; LVTILEVIEWINFO tv; LVINSERTMARK im; LVSETINFOTIP si; o_[0] = 0;
        memset(&co, 0, sizeof co); co.mask = LVCF_WIDTH; co.cx = 100; SM(l, LVM_INSERTCOLUMNW, 0, (LPARAM)&co); for (k = 0; k < 3; k++) { memset(&it, 0, sizeof it); it.mask = LVIF_TEXT; it.iItem = k; it.pszText = (WCHAR *)L"item"; SM(l, LVM_INSERTITEMW, 0, (LPARAM)&it); }
        if (s) { SAY("setup=%ld", (long)SM(l, LVM_ENABLEGROUPVIEW, TRUE, 0)); SAY(",%ld", (long)g_insert(l, 5, L"five")); SAY(",%ld; ", (long)g_insert(l, 7, L"seven")); }
        memset(&g, 0, sizeof g); g.cbSize = sizeof g; g.mask = LVGF_HEADER | LVGF_GROUPID; g.pszHeader = t; g.cchHeader = 40; g.iGroupId = 77; memset(&m, 0, sizeof m); m.cbSize = sizeof m; m.mask = LVGMF_BORDERSIZE; m.Left = 11; memset(&is, 0, sizeof is); is.pfnGroupCompare = g_cmp; is.lvGroup = g; is.lvGroup.iGroupId = 6; is.lvGroup.pszHeader = (WCHAR *)L"six";
        switch (i) {
        case 0: x = SM(l, LVM_MAPINDEXTOID, 1, 0); break; case 1: x = SM(l, LVM_MAPIDTOINDEX, SM(l, LVM_MAPINDEXTOID, 1, 0), 0); break; case 2: x = SM(l, LVM_ENABLEGROUPVIEW, TRUE, 0); break; case 3: x = SM(l, LVM_ENABLEGROUPVIEW, FALSE, 0); break; case 4: SAY("first=%ld ", (long)SM(l, LVM_ENABLEGROUPVIEW, TRUE, 0)); x = SM(l, LVM_ENABLEGROUPVIEW, TRUE, 0); break; case 5: x = SM(l, LVM_ISGROUPVIEWENABLED, 0, 0); break; case 6: x = g_insert(l, 9, L"nine"); break; case 7: x = g_insert(l, 5, L"again"); break;
        case 8: g.cbSize = 0; g.pszHeader = (WCHAR *)L"x"; x = SM(l, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g); break; case 9: g.cbSize = LVGROUP_V5_SIZE; g.pszHeader = (WCHAR *)L"x"; x = SM(l, LVM_INSERTGROUP, (WPARAM)-1, (LPARAM)&g); break;
        case 10: x = SM(l, LVM_GETGROUPINFO, 5, (LPARAM)&g); SAY("id=%d header=", g.iGroupId); say_w(g.pszHeader && g.pszHeader != t ? L"(other pointer)" : t); break; case 11: x = SM(l, LVM_GETGROUPINFO, 1440, (LPARAM)&g); break; case 12: g.mask = LVGF_HEADER; g.pszHeader = (WCHAR *)L"changed"; x = SM(l, LVM_SETGROUPINFO, 5, (LPARAM)&g); break;
        case 13: x = SM(l, LVM_REMOVEGROUP, 5, 0); break; case 14: x = SM(l, LVM_MOVEGROUP, 7, 0); break; case 15: x = SM(l, LVM_GETGROUPCOUNT, 0, 0); break; case 16: x = SM(l, LVM_GETGROUPINFOBYINDEX, 1, (LPARAM)&g); SAY("id=%d ", g.iGroupId); break; case 17: x = SM(l, LVM_MOVEITEMTOGROUP, 0, 5); break;
        case 18: x = SM(l, LVM_SETGROUPMETRICS, 0, (LPARAM)&m); break; case 19: m.Left = 77; x = SM(l, LVM_GETGROUPMETRICS, 0, (LPARAM)&m); SAY("left=%u ", m.Left); break; case 20: x = SM(l, LVM_INSERTGROUPSORTED, (WPARAM)&is, 0); break; case 21: x = SM(l, LVM_SORTGROUPS, (WPARAM)g_cmp, 0); break; case 22: x = SM(l, LVM_REMOVEALLGROUPS, 0, 0); break; case 23: x = SM(l, LVM_HASGROUP, 5, 0); break;
        case 24: x = SM(l, LVM_GETGROUPSTATE, 5, 0xFF); break; case 25: x = SM(l, LVM_GETFOCUSEDGROUP, 0, 0); break; case 26: r.top = LVGGR_HEADER; x = SM(l, LVM_GETGROUPRECT, 5, (LPARAM)&r); SAY("rect=%ld,%ld,%ld,%ld ", r.left, r.top, r.right, r.bottom); break; case 27: x = (int)SM(l, LVM_GETSELECTEDCOLUMN, 0, 0); break; case 28: x = SM(l, LVM_SETVIEW, LV_VIEW_TILE, 0); SAY("view=%ld ", (long)SM(l, LVM_GETVIEW, 0, 0)); break; case 29: x = SM(l, LVM_GETVIEW, 0, 0); break;
        case 30: memset(&tv, 0, sizeof tv); tv.cbSize = sizeof tv; tv.dwMask = LVTVIM_COLUMNS; tv.cLines = 2; x = SM(l, LVM_SETTILEVIEWINFO, 0, (LPARAM)&tv); break; case 31: memset(&si, 0, sizeof si); si.cbSize = sizeof si; si.pszText = (WCHAR *)L"tip"; x = SM(l, LVM_SETINFOTIP, 0, (LPARAM)&si); break; default: memset(&im, 0, sizeof im); im.cbSize = sizeof im; im.iItem = 77; x = SM(l, LVM_GETINSERTMARK, 0, (LPARAM)&im); SAY("item=%d ", im.iItem); break; }
        on = SM(l, LVM_ISGROUPVIEWENABLED, 0, 0); n = SM(l, LVM_GETGROUPCOUNT, 0, 0); g_ret = x; g_exc = 0; g_err = SEED; ROW("%s| afterwards: ISGROUPVIEWENABLED=%ld GETGROUPCOUNT=%ld HASGROUP(5)=%ld,(6)=%ld", o_, (long)on, (long)n, (long)SM(l, LVM_HASGROUP, 5, 0), (long)SM(l, LVM_HASGROUP, 6, 0)); DestroyWindow(l);
    }
}

/* ==== faces (FONT-17) ==== */
static const struct { const char *n; const WCHAR *w; LANGID l; } face[] = {
    { "Microsoft_YaHei.own", L"\x5FAE\x8F6F\x96C5\x9ED1", 0x804 }, { "Microsoft_YaHei_Light.own", L"\x5FAE\x8F6F\x96C5\x9ED1 Light", 0x804 }, { "Microsoft_YaHei", L"Microsoft YaHei", 0x804 }, { "Microsoft_YaHei_Light", L"Microsoft YaHei Light", 0x804 }, { "Microsoft_JhengHei.own", L"\x5FAE\x8EDF\x6B63\x9ED1\x9AD4", 0x404 }, { "Microsoft_JhengHei_Light.own", L"\x5FAE\x8EDF\x6B63\x9ED1\x9AD4 Light", 0x404 }, { "Microsoft_JhengHei_Light", L"Microsoft JhengHei Light", 0x404 },
    { "Malgun_Gothic.own", L"\xB9D1\xC740 \xACE0\xB515", 0x412 }, { "Malgun_Gothic_Semilight.own", L"\xB9D1\xC740 \xACE0\xB515 Semilight", 0x412 }, { "Malgun_Gothic_Semilight", L"Malgun Gothic Semilight", 0x412 }, { "MS_Gothic.own", L"\xFF2D\xFF33 \x30B4\x30B7\x30C3\x30AF", 0x411 }, { "MS_Gothic", L"MS Gothic", 0x411 }, { "SimSun.own", L"\x5B8B\x4F53", 0x804 }, { "SimSun", L"SimSun", 0x804 }, { "NSimSun.own", L"\x65B0\x5B8B\x4F53", 0x804 }, { "Yu_Gothic.own", L"\x6E38\x30B4\x30B7\x30C3\x30AF", 0x411 }, { "Yu_Gothic_Light.own", L"\x6E38\x30B4\x30B7\x30C3\x30AF Light", 0x411 },
    { "Segoe_UI_Light", L"Segoe UI Light", 0x409 }, { "Segoe_UI_Semibold", L"Segoe UI Semibold", 0x409 }, { "Segoe_UI", L"Segoe UI", 0x409 }, { "Arial_Black", L"Arial Black", 0x409 }, { "Arial_Bold.full_name", L"Arial Bold", 0x409 }, { "Microsoft_YaHei_Bold.full_name", L"Microsoft YaHei Bold", 0x804 } };
typedef struct { WCHAR k[40][140]; int n, cnt[40], all; } Seen;
static int CALLBACK f_all(const LOGFONTW *l, const TEXTMETRICW *t, DWORD ty, LPARAM p) { Seen *s = (Seen *)p; const ENUMLOGFONTEXW *e = (const ENUMLOGFONTEXW *)l; WCHAR k[140]; int i; (void)t; (void)ty; s->all++; _snwprintf(k, 139, L"%ls|%ls|%ls|%ld", l->lfFaceName, e->elfFullName, e->elfStyle, l->lfWeight); k[139] = 0; for (i = 0; i < s->n; i++) if (!wcscmp(s->k[i], k)) { s->cnt[i]++; return 1; } if (s->n < 40) { wcscpy(s->k[s->n], k); s->cnt[s->n++] = 1; } return 1; }
static void grp_faces(int arg)
{
    static Seen s; int i, w; (void)arg;
    for (i = 0; i < (int)(sizeof face / sizeof *face); i++) {
        if (CASE("EnumFontFamiliesExW.%s", face[i].n)) { LOGFONTW lf; HDC d = CreateCompatibleDC(NULL); int k; memset(&s, 0, sizeof s); memset(&lf, 0, sizeof lf); lf.lfCharSet = DEFAULT_CHARSET; wcsncpy(lf.lfFaceName, face[i].w, 31); CALL(EnumFontFamiliesExW(d, &lf, f_all, (LPARAM)&s, 0)); o_[0] = 0; SAY("(face|full name|style|weight x character sets)"); for (k = 0; k < s.n; k++) { SAY(" ["); say_w(s.k[k]); SAY(" x%d]", s.cnt[k]); } g_err = SEED; ROW("%s", o_); DeleteDC(d); }
        for (w = 0; w < 3; w++) if (CASE("CreateFontW.%s.weight_%d", face[i].n, w == 0 ? 400 : w == 1 ? 300 : 700)) { HDC d = CreateCompatibleDC(NULL); HFONT f = CreateFontW(-32, 0, 0, 0, w == 0 ? 400 : w == 1 ? 300 : 700, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, face[i].w); WCHAR t[80] = L""; static BYTE ob[4096]; OUTLINETEXTMETRICW *m = (OUTLINETEXTMETRICW *)ob; HGDIOBJ old = SelectObject(d, f); CALL(GetTextFaceW(d, 80, t)); o_[0] = 0; SAY("GetTextFaceW="); say_w(t); memset(ob, 0, sizeof ob); if (GetOutlineTextMetricsW(d, sizeof ob, m)) { SAY(" family="); say_w((WCHAR *)(ob + (ULONG_PTR)m->otmpFamilyName)); SAY(" full="); say_w((WCHAR *)(ob + (ULONG_PTR)m->otmpFullName)); SAY(" style="); say_w((WCHAR *)(ob + (ULONG_PTR)m->otmpStyleName)); SAY(" weight=%ld", m->otmTextMetrics.tmWeight); } g_err = SEED; ROW("%s", o_); SelectObject(d, old); DeleteObject(f); DeleteDC(d); }
    }
}

/* ==== gdiplus (FONT-11) ==== */
typedef struct { UINT32 v; void *cb; BOOL a, b; } GpIn;
static void grp_gdiplus(int arg)
{
    HMODULE g = LoadLibraryW(L"gdiplus.dll"); int i, k; ULONG_PTR tok; GpIn in = { 1, NULL, FALSE, FALSE }; static const LANGID lang[] = { 0, 0x409, 0x411, 0x804, 0x404, 0x412, 0x407 }; (void)arg;
    PF(int, (WINAPI *start))(ULONG_PTR *, const GpIn *, void *) = g ? GET(g, "GdiplusStartup") : NULL; PF(int, (WINAPI *mk))(const WCHAR *, void *, void **) = g ? GET(g, "GdipCreateFontFamilyFromName") : NULL; PF(int, (WINAPI *nm))(const void *, WCHAR *, LANGID) = g ? GET(g, "GdipGetFamilyName") : NULL; PF(int, (WINAPI *mf))(const void *, float, int, int, void **) = g ? GET(g, "GdipCreateFont") : NULL; PF(int, (WINAPI *lg))(void *, void *, LOGFONTW *) = g ? GET(g, "GdipGetLogFontW") : NULL; PF(int, (WINAPI *hd))(HDC, void **) = g ? GET(g, "GdipCreateFromHDC") : NULL; PF(int, (WINAPI *cl))(void *, void **) = g ? GET(g, "GdipCloneFontFamily") : NULL; PF(int, (WINAPI *dcf))(HDC, const LOGFONTW *, void **) = g ? GET(g, "GdipCreateFontFromLogfontW") : NULL; PF(int, (WINAPI *ff))(void *, void **) = g ? GET(g, "GdipGetFamily") : NULL;
    if (!start || !mk || !nm || !mf || !lg || !hd || !cl || !dcf || !ff || start(&tok, &in, NULL)) { INFO("setup", "no gdiplus.dll"); return; }
    for (i = 0; i < (int)(sizeof face / sizeof *face); i++) if (CASE("GdipCreateFontFamilyFromName.%s", face[i].n)) {
        void *f = NULL, *f2 = NULL, *en = NULL, *cp = NULL, *fo = NULL, *gr = NULL, *f3 = NULL; WCHAR t[80] = L"", e[80] = L""; HDC d = CreateCompatibleDC(NULL); LOGFONTW lf; o_[0] = 0;
        CALL(mk(face[i].w, NULL, &f)); if (g_ret || !f) { g_err = SEED; ROW("no family"); DeleteDC(d); continue; } mk(face[i].w, NULL, &f2); nm(f, e, 0x409); mk(e, NULL, &en); cl(f, &cp); SAY("same name again=%s, by the English name=%s, clone=%s; GdipGetFamilyName", f == f2 ? "the same pointer" : "another", !en ? "none" : f == en ? "the same pointer" : "another", f == cp ? "the same pointer" : "another");
        for (k = 0; k < 7; k++) { int r; wcscpy(t, L"?"); r = nm(f, t, lang[k]); SAY(" %X=", lang[k]); if (r) SAY("(%d)", r); say_w(t); } hd(d, &gr); k = mf(f, 20.0f, 0, 2, &fo); SAY("; GdipCreateFont=%d", k); if (fo) { memset(&lf, 0, sizeof lf); k = lg(fo, gr, &lf); SAY(" GdipGetLogFontW=%d ", k); say_w(lf.lfFaceName); fo = NULL; memset(&lf, 0, sizeof lf); lf.lfHeight = -20; lf.lfWeight = 400; lf.lfCharSet = DEFAULT_CHARSET; wcsncpy(lf.lfFaceName, face[i].w, 31); k = dcf(d, &lf, &fo); SAY("; GdipCreateFontFromLogfontW=%d", k); if (fo) { ff(fo, &f3); SAY(" family=%s ", f3 == f ? "the same pointer" : "another"); wcscpy(t, L"?"); nm(f3, t, 0); say_w(t); } }
        g_ret = 0; g_exc = 0; g_err = SEED; ROW("%s", o_); DeleteDC(d);
    }
}
static const Group groups[] = {
    { "limit", grp_limit, 0, 0, 15000 }, { "press", grp_press, 0, 0, 8000 }, { "press", grp_press, 1, 0, 8000 }, { "groups", grp_groups, 0, 0, 10000 }, { "groups", grp_groups, 1, 0, 10000 }, { "faces", grp_faces, 0, 0, 15000 }, { "gdiplus", grp_gdiplus, 0, 0, 12000 },
};
int main(int argc, char **argv) { (void)grp_env; (void)grp_wrap; (void)grp_list; (void)grp_text; (void)grp_tool; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ctl2"); }
