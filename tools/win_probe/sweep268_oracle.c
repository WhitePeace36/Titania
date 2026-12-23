/*
 * sweep268_oracle.c - suite "q1440win6": questions of tests of windows and GDI whose expectations no recording proves.
 *   getobj   (330) GetObject into memory that cannot be written
 *   menu     (331) menu items with the caption bitmaps 1 to 6 and a plain item that is added after them
 *   replace  (332) EM_REPLACESEL with a line break in a rich edit control of one line
 *   owner    (337) owners that are child controls
 *   show     (338) STARTF_USESHOWWINDOW changed in the running program
 *   cpsui    (335) CommonPropertySheetUI: the order of the reasons
 *   lang     (IV-4, IV-9) VerLanguageName
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <commctrl.h>
#include <prsht.h>
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "version.lib")

static char o_[3000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void say_w(const WCHAR *s, int n) { int i; for (i = 0; n < 0 ? s[i] : i < n; i++) if (s[i] >= 32 && s[i] < 127 && s[i] != '\\') SAY("%c", s[i]); else SAY("\\%x.", s[i]); }
static void pump(int ms) { DWORD t = GetTickCount(); MSG m; do { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&m); DispatchMessageW(&m); } Sleep(5); } while (GetTickCount() - t < (DWORD)ms); }

/* ==== getobj (330) ==== */
static void grp_getobj(int arg)
{
    static const char *const kind[] = { "font", "pen", "brush", "bitmap", "palette", "ext_pen", "dib_section" }, *const where[] = { "good", "PAGE_READONLY", "0x1000", "PAGE_NOACCESS", "two_bytes_before_the_end" };
    int k, a, w; BYTE *na, *ro = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY), *g = guarded(0x1000, 0x1000, &na); (void)arg;
    for (k = 0; k < 7; k++) for (a = 0; a < 2; a++) for (w = 0; w < 5; w++) {
        HGDIOBJ h; LOGPALETTE lp = { 0x300, 1, { { 1, 2, 3, 0 } } }; LOGBRUSH lb = { BS_SOLID, 0x123456, 0 }; BYTE *p; int n; BITMAPINFO bi; void *bits; HDC dc;
        if (!CASE("GetObject%c.%s.%s", a ? 'A' : 'W', kind[k], where[w])) continue;
        memset(&bi, 0, sizeof bi); bi.bmiHeader.biSize = sizeof bi.bmiHeader; bi.bmiHeader.biWidth = 8; bi.bmiHeader.biHeight = 8; bi.bmiHeader.biPlanes = 1; bi.bmiHeader.biBitCount = 32; dc = GetDC(NULL);
        switch (k) { case 0: h = CreateFontW(-12, 0, 0, 0, 400, 0, 0, 0, 0, 0, 0, 0, 0, L"Arial"); n = a ? sizeof(LOGFONTA) : sizeof(LOGFONTW); break; case 1: h = CreatePen(PS_SOLID, 3, 0x123456); n = sizeof(LOGPEN); break; case 2: h = CreateBrushIndirect(&lb); n = sizeof(LOGBRUSH); break;
        case 3: h = CreateBitmap(8, 8, 1, 1, NULL); n = sizeof(BITMAP); break; case 4: h = CreatePalette(&lp); n = sizeof(WORD); break; case 5: h = ExtCreatePen(PS_GEOMETRIC | PS_SOLID, 3, &lb, 0, NULL); n = (int)GetObjectW(h, 0, NULL); break; default: h = CreateDIBSection(dc, &bi, DIB_RGB_COLORS, &bits, NULL, 0); n = sizeof(DIBSECTION); }
        ReleaseDC(NULL, dc); memset(g, 0xCC, 0x1000);
        p = w == 0 ? g : w == 1 ? ro : w == 2 ? (BYTE *)0x1000 : w == 3 ? na : na - 2;
        CALL(a ? GetObjectA(h, n, p) : GetObjectW(h, n, p)); ROW("object=%d size=%d first_2_bytes_before_the_end=%02x%02x", h != NULL, n, na[-2], na[-1]); DeleteObject(h);
    }
}

/* ==== menu (331) ==== */
static void menu_say(HMENU m)
{
    int i, n = GetMenuItemCount(m); SAY("count=%d:", n);
    for (i = 0; i < n; i++) { MENUITEMINFOW mi; memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_ID | MIIM_FTYPE | MIIM_BITMAP; GetMenuItemInfoW(m, i, TRUE, &mi); SAY(" %u(type=%x,bitmap=%d)", mi.wID, mi.fType, (int)(INT_PTR)mi.hbmpItem < 20 && (INT_PTR)mi.hbmpItem > -2 ? (int)(INT_PTR)mi.hbmpItem : 99); }
}
static void grp_menu(int arg)
{
    static const char *const how[] = { "AppendMenu_MF_BITMAP", "InsertMenuItem_MIIM_BITMAP", "InsertMenuItem_MIIM_TYPE_MFT_BITMAP", "AppendMenu_MF_BITMAP_MF_HELP", "SetMenuItemInfo_MIIM_BITMAP" }, *const add[] = { "AppendMenu", "InsertMenuItem_minus_1_by_position", "InsertMenu_minus_1_by_position", "InsertMenuItem_at_count" };
    int pop, h, b, a; (void)arg;
    for (pop = 0; pop < 2; pop++) for (h = 0; h < 5; h++) for (b = 1; b < 9; b++) for (a = 0; a < 4; a++) {
        HMENU m; MENUITEMINFOW mi; BOOL ok; HBITMAP bm = (HBITMAP)(INT_PTR)b, own = NULL;
        if ((b == 4 || b == 6 || b == 7) && a) continue;
        if (!CASE("%s.%s.bitmap_%d.then_%s", pop ? "popup" : "bar", how[h], b == 8 ? 0 : b, add[a])) continue;
        if (b == 8) bm = own = CreateBitmap(1, 1, 1, 1, NULL);      /* a bitmap of the program, called bitmap_0 */
        o_[0] = 0; m = pop ? CreatePopupMenu() : CreateMenu(); AppendMenuW(m, MF_STRING, 1, L"one"); memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.wID = 50;
        switch (h) {
        case 0: ok = AppendMenuW(m, MF_BITMAP, 50, (const WCHAR *)bm); break; case 3: ok = AppendMenuW(m, MF_BITMAP | MF_HELP, 50, (const WCHAR *)bm); break;
        case 1: mi.fMask = MIIM_ID | MIIM_BITMAP; mi.hbmpItem = bm; ok = InsertMenuItemW(m, (UINT)-1, TRUE, &mi); break;
        case 2: mi.fMask = MIIM_ID | MIIM_TYPE; mi.fType = MFT_BITMAP; mi.dwTypeData = (WCHAR *)bm; ok = InsertMenuItemW(m, (UINT)-1, TRUE, &mi); break;
        default: ok = AppendMenuW(m, MF_STRING, 50, L"fifty"); mi.fMask = MIIM_BITMAP; mi.hbmpItem = bm; ok = ok && SetMenuItemInfoW(m, 50, FALSE, &mi);
        }
        SAY("added=%d ", ok); memset(&mi, 0, sizeof mi); mi.cbSize = sizeof mi; mi.fMask = MIIM_ID | MIIM_STRING; mi.wID = 9; mi.dwTypeData = (WCHAR *)L"late";
        switch (a) { case 0: CALL(AppendMenuW(m, MF_STRING, 9, L"late")); break; case 1: CALL(InsertMenuItemW(m, (UINT)-1, TRUE, &mi)); break; case 2: CALL(InsertMenuW(m, (UINT)-1, MF_BYPOSITION | MF_STRING, 9, L"late")); break; default: CALL(InsertMenuItemW(m, 2, TRUE, &mi)); }
        menu_say(m); ROW("%s", o_); DestroyMenu(m); if (own) DeleteObject(own);
    }
}

/* ==== replace (332) ==== */
static void grp_replace(int arg)
{
    static const struct { const char *n; const WCHAR *dll, *cls; } c[] = { { "RichEdit20A", L"riched20.dll", L"RichEdit20A" }, { "RichEdit20W", L"riched20.dll", L"RichEdit20W" }, { "RICHEDIT50W", L"msftedit.dll", L"RICHEDIT50W" }, { "RICHEDIT", L"riched32.dll", L"RICHEDIT" }, { "EDIT", L"user32.dll", L"EDIT" } };
    static const struct { const char *n; const WCHAR *w; const char *a; } t[] = { { "line1_CR_LF_line2", L"line1\r\nline2", "line1\r\nline2" }, { "line1_LF_line2", L"line1\nline2", "line1\nline2" }, { "line1_CR_line2", L"line1\rline2", "line1\rline2" }, { "CR_LF_line2", L"\r\nline2", "\r\nline2" }, { "abc", L"abc", "abc" }, { "line1_TAB_line2", L"line1\tline2", "line1\tline2" } };
    int k, i, s, ml, un; (void)arg;
    for (k = 0; k < 5; k++) for (ml = 0; ml < 2; ml++) for (un = 0; un < 2; un++) for (s = 0; s < 2; s++) for (i = 0; i < 6; i++) {
        HWND h; WCHAR x[100]; DWORD b = 0, e = 0;
        if (ml && (un || s || i > 1)) continue;
        if (s && i > 1) continue;
        if (!CASE("%s%s.SendMessage%c.%s%s", c[k].n, ml ? ".ES_MULTILINE" : "", un ? 'W' : 'A', t[i].n, s ? ".into_the_middle_of_xxyy" : "")) continue;
        LoadLibraryW(c[k].dll); h = CreateWindowExW(0, c[k].cls, L"", WS_POPUP | (ml ? ES_MULTILINE : 0), 0, 0, 200, 60, NULL, NULL, NULL, NULL); if (!h) { SKIPROW("no_control"); continue; }
        if (s) { SetWindowTextW(h, L"xxyy"); SendMessageW(h, EM_SETSEL, 2, 2); }
        CALL(un ? SendMessageW(h, EM_REPLACESEL, 0, (LPARAM)t[i].w) : SendMessageA(h, EM_REPLACESEL, 0, (LPARAM)t[i].a)); g_err = SEED;
        x[0] = 0; GetWindowTextW(h, x, 100); SendMessageW(h, EM_GETSEL, (WPARAM)&b, (LPARAM)&e); o_[0] = 0; say_w(x, -1); ROW("text=\"%s\" length=%d selection=%lu..%lu lines=%d", o_, (int)SendMessageW(h, WM_GETTEXTLENGTH, 0, 0), b, e, (int)SendMessageW(h, EM_GETLINECOUNT, 0, 0)); DestroyWindow(h);
    }
}

/* ==== owner (337) ==== */
static HWND w_a, w_b, w_c, w_d; static char w_log[400];
static const char *w_name(HWND h) { return !h ? "none" : h == w_a ? "a" : h == w_b ? "b" : h == w_c ? "c" : h == w_d ? "d" : h == GetDesktopWindow() ? "desktop" : "other"; }
static LRESULT CALLBACK w_proc(HWND w, UINT m, WPARAM a, LPARAM b)
{
    if ((m == WM_DESTROY || m == WM_NCDESTROY) && strlen(w_log) < 300) sprintf(w_log + strlen(w_log), " %s:%s", w_name(w), m == WM_DESTROY ? "DESTROY" : "NCDESTROY");
    return DefWindowProcW(w, m, a, b);
}
static HWND w_new(DWORD st, HWND parent) { return CreateWindowExW(0, L"q1440win", L"", st, 0, 0, 60, 40, parent, NULL, GetModuleHandleW(NULL), NULL); }
static void grp_owner(int arg)
{
    static const char *const how[] = { "SetWindowLongPtr_HWNDPARENT", "CreateWindowEx" }, *const then[] = { "nothing", "a_gets_the_owner_b", "a_gets_the_owner_d_a_child_of_b" }, *const kill[] = { "DestroyWindow_a", "DestroyWindow_b", "DestroyWindow_c" }, *const own[] = { "c_a_child_of_a", "a_itself" };
    WNDCLASSW wc; int h, t, k, o, vis; (void)arg; memset(&wc, 0, sizeof wc); wc.lpfnWndProc = w_proc; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440win"; RegisterClassW(&wc);
    for (vis = 0; vis < 2; vis++) for (o = 0; o < 2; o++) for (h = 0; h < 2; h++) for (t = 0; t < 3; t++) for (k = 0; k < 3; k++) {
        LONG_PTR r = 0, r2 = 0; DWORD e = SEED, e2 = SEED; DWORD st = WS_POPUP | (vis ? WS_VISIBLE : 0);
        if (!CASE("%s.b_gets_the_owner_%s_by_%s.%s.%s", vis ? "visible" : "hidden", own[o], how[h], then[t], kill[k])) continue;
        w_a = w_b = w_c = w_d = NULL; w_a = w_new(st, NULL); w_c = w_new(WS_CHILD | (vis ? WS_VISIBLE : 0), w_a); SetLastError(SEED);
        if (h) w_b = w_new(st, o ? w_a : w_c); else { w_b = w_new(st, NULL); SetLastError(SEED); r = SetWindowLongPtrW(w_b, GWLP_HWNDPARENT, (LONG_PTR)(o ? w_a : w_c)); } e = GetLastError();
        w_d = w_new(WS_CHILD, w_b); o_[0] = 0; SAY("b: call=%s%s GW_OWNER=%s GetParent=%s HWNDPARENT=%s", h ? "created" : w_name((HWND)r), e == SEED || !e ? "" : " (error)", w_name(GetWindow(w_b, GW_OWNER)), w_name(GetParent(w_b)), w_name((HWND)GetWindowLongPtrW(w_b, GWLP_HWNDPARENT)));
        if (t) { SetLastError(SEED); r2 = SetWindowLongPtrW(w_a, GWLP_HWNDPARENT, (LONG_PTR)(t == 1 ? w_b : w_d)); e2 = GetLastError(); SAY("; a: call=%s error=%ld GW_OWNER=%s HWNDPARENT=%s", w_name((HWND)r2), e2 == SEED ? -1L : (long)e2, w_name(GetWindow(w_a, GW_OWNER)), w_name((HWND)GetWindowLongPtrW(w_a, GWLP_HWNDPARENT))); }
        w_log[0] = 0; CALL(DestroyWindow(k == 0 ? w_a : k == 1 ? w_b : w_c)); SAY("; order:%s; left: %s%s%s%s", w_log, IsWindow(w_a) ? "a" : "", IsWindow(w_b) ? "b" : "", IsWindow(w_c) ? "c" : "", IsWindow(w_d) ? "d" : "");
        if (IsWindow(w_b)) SAY(" (b: GW_OWNER=%s)", w_name(GetWindow(w_b, GW_OWNER))); if (IsWindow(w_a)) SAY(" (a: GW_OWNER=%s)", w_name(GetWindow(w_a, GW_OWNER)));
        if (g_err != SEED) g_err = g_ret ? SEED : g_err; ROW("%s", o_); if (IsWindow(w_a)) DestroyWindow(w_a); if (IsWindow(w_b)) DestroyWindow(w_b);
    }
}

/* ==== show (338) ==== */
#ifdef _WIN64
#define TEB_PEB 0x60
#define PEB_PP 0x20
#define PP_FLAGS 0xA4
#else
#define TEB_PEB 0x30
#define PEB_PP 0x10
#define PP_FLAGS 0x68
#endif
static void grp_show(int arg)
{
    static const char *const when[] = { "before_the_first_window", "after_a_window_was_created", "after_a_window_was_shown", "in_a_copied_PEB_the_TEB_points_to", "after_a_hidden_control_only", "with_a_first_window_that_is_shown_with_SW_SHOWDEFAULT_before" }, *const call[] = { "SW_SHOWDEFAULT", "SW_SHOWNORMAL", "SW_SHOW", "WS_VISIBLE", "SW_SHOWDEFAULT_twice", "SW_HIDE_then_SW_SHOWDEFAULT" }, *const val[] = { "SW_SHOWMAXIMIZED", "SW_SHOWMINIMIZED", "SW_HIDE" };
    static const int vv[] = { SW_SHOWMAXIMIZED, SW_SHOWMINIMIZED, SW_HIDE }; int w, c, v; (void)arg;
    for (w = 0; w < 6; w++) for (c = 0; c < 6; c++) for (v = 0; v < 3; v++) {
        BYTE *teb = (BYTE *)NtCurrentTeb(), *peb = *(BYTE **)(teb + TEB_PEB), *pp = *(BYTE **)(peb + PEB_PP), *np, *nq; HWND h = NULL, x = NULL; WINDOWPLACEMENT p; WNDCLASSW wc;
        if (v && c > 1) continue;
        if (!CASE("changed_%s.%s.to_%s", when[w], call[c], val[v])) continue;
        memset(&wc, 0, sizeof wc); wc.lpfnWndProc = DefWindowProcW; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = L"q1440show"; RegisterClassW(&wc);
#define NEWWIN(st) CreateWindowExW(0, L"q1440show", L"q", WS_OVERLAPPEDWINDOW | (st), 10, 10, 220, 180, NULL, NULL, wc.hInstance, NULL)
        if (w == 1) h = NEWWIN(0); else if (w == 2) { x = NEWWIN(0); ShowWindow(x, SW_SHOW); } else if (w == 4) x = CreateWindowExW(0, L"STATIC", L"q", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL); else if (w == 5) { x = NEWWIN(0); ShowWindow(x, SW_SHOWDEFAULT); }
        if (w == 3) { np = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); nq = VirtualAlloc(NULL, 0x2000, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); memcpy(np, peb, 0x800); memcpy(nq, pp, 0x400); *(BYTE **)(np + PEB_PP) = nq; pp = nq; *(BYTE **)(teb + TEB_PEB) = np; }
        *(DWORD *)(pp + PP_FLAGS) |= STARTF_USESHOWWINDOW; *(DWORD *)(pp + PP_FLAGS + 4) = (DWORD)vv[v];
        if (w != 1) h = NEWWIN(c == 3 ? WS_VISIBLE : 0);
        switch (c) { case 0: case 4: CALL(ShowWindow(h, SW_SHOWDEFAULT)); if (c == 4) { ShowWindow(h, SW_SHOWNORMAL); ShowWindow(h, SW_SHOWDEFAULT); } break; case 1: CALL(ShowWindow(h, SW_SHOWNORMAL)); break; case 2: CALL(ShowWindow(h, SW_SHOW)); break; case 5: ShowWindow(h, SW_HIDE); CALL(ShowWindow(h, SW_SHOWDEFAULT)); break; default: CALL(h != NULL); }
        memset(&p, 0, sizeof p); p.length = sizeof p; GetWindowPlacement(h, &p); g_err = SEED;
        ROW("maximized=%d minimized=%d visible=%d showCmd=%u; WindowFlags has the bit=%d ShowWindowFlags=%lu", IsZoomed(h), IsIconic(h), IsWindowVisible(h), p.showCmd, (*(DWORD *)(pp + PP_FLAGS) & STARTF_USESHOWWINDOW) != 0, *(DWORD *)(pp + PP_FLAGS + 4));
        if (w == 3) *(BYTE **)(teb + TEB_PEB) = peb; if (h) DestroyWindow(h); if (x) DestroyWindow(x); NEXT_PROCESS();
    }
}

/* ==== cpsui (335) ==== */
typedef struct { WORD cbSize, Version, Flags, Reason; HANDLE hComPropSheet; LONG_PTR(CALLBACK *pfnComPropSheet)(HANDLE, UINT, LPARAM, LPARAM); LPARAM lParamInit; ULONG_PTR UserData, Result; } PsInfo;
typedef struct { WORD cbSize, Flags; WCHAR *pTitle; HWND hWndParent; HINSTANCE hInst; ULONG_PTR IconID; } PsHead;
static int c_mode, c_button, c_noresult; static char c_log[1500]; static DWORD c_main;
#define NOTE(...) snprintf(c_log + strlen(c_log), sizeof c_log - strlen(c_log), __VA_ARGS__)
static INT_PTR CALLBACK c_page(HWND d, UINT m, WPARAM a, LPARAM b)
{
    (void)a; if (m == WM_INITDIALOG) { NOTE(" page:INITDIALOG"); PostMessageW(GetParent(d), PSM_PRESSBUTTON, (WPARAM)c_button, 0); return TRUE; }
    if (m == WM_NOTIFY) { int c = (int)((NMHDR *)b)->code; if (c <= -200 && c > -230) NOTE(" page:PSN%d", c + 200); }
    return FALSE;
}
static HPROPSHEETPAGE c_new_page(void)
{
    static struct { DLGTEMPLATE t; WORD menu, cls, title; } dt; PROPSHEETPAGEW p; memset(&dt, 0, sizeof dt); dt.t.style = WS_CHILD | DS_3DLOOK; dt.t.cx = 200; dt.t.cy = 100;
    memset(&p, 0, sizeof p); p.dwSize = PROPSHEETPAGEW_V1_SIZE; p.dwFlags = PSP_DLGINDIRECT | PSP_USETITLE; p.hInstance = GetModuleHandleW(NULL); p.pResource = &dt.t; p.pfnDlgProc = c_page; p.pszTitle = L"page"; return CreatePropertySheetPageW(&p);
}
static LONG CALLBACK c_cb(PsInfo *f, LPARAM l)
{
    int i; NOTE(" R%d(cb=%d,ver=%x,flags=%x,param=%s)", f->Reason, f->cbSize == sizeof *f, f->Version, f->Flags, l == 42 ? "42" : l ? "pointer" : "0");
    if (f->Reason == 0) {
        if (f->lParamInit != 42) NOTE("(lParamInit differs)");
        for (i = 0; i < 2 && c_mode != 2; i++) { LONG_PTR r = f->pfnComPropSheet(f->hComPropSheet, 0, c_mode ? (LPARAM)c_new_page() : 0, 0); NOTE(" ADD=%s", r > 0 ? "handle" : r == 0 ? "0" : "negative"); if (r < 0) NOTE("(%d)", (int)r); }
        { HANDLE pg[4] = { 0, 0, 0, 0 }; LONG_PTR n = f->pfnComPropSheet(f->hComPropSheet, 10, 0, 0); NOTE(" GET_HPSUIPAGES(0)=%d", (int)n); n = f->pfnComPropSheet(f->hComPropSheet, 10, (LPARAM)pg, 4); NOTE(" (4)=%d", (int)n); }
        if (!c_noresult) { LONG_PTR n = f->pfnComPropSheet(f->hComPropSheet, 9, 0, 1); NOTE(" SET_RESULT=%d", (int)n); }
        if (c_mode == 3) return -1;
    } else if (f->Reason == 1 && l) { PsHead *h = (PsHead *)l; h->pTitle = (WCHAR *)L"sheet"; h->hInst = GetModuleHandleW(NULL); } else if (f->Reason == 3) NOTE("(Result=%d)", (int)f->Result);
    return 1;
}
static BOOL CALLBACK c_close(HWND w, LPARAM l) { WCHAR k[40] = L""; GetClassNameW(w, k, 40); if (IsWindowVisible(w)) { if (InterlockedIncrement((LONG *)l) < 4) NOTE(" closer:%s", k[0] == '#' ? "dialog" : "window"); PostMessageW(w, PSM_PRESSBUTTON, PSBTN_CANCEL, 0); PostMessageW(w, WM_CLOSE, 0, 0); } return TRUE; }
static DWORD WINAPI c_closer(void *stop) { LONG n = 0; if (WaitForSingleObject(stop, 2500) == WAIT_TIMEOUT) do EnumThreadWindows(c_main, c_close, (LPARAM)&n); while (WaitForSingleObject(stop, 500) == WAIT_TIMEOUT); return 0; }
static void grp_cpsui(int arg)
{
    static const char *const mode[] = { "two_NULL_pages", "two_real_pages", "no_page", "two_real_pages_and_the_callback_refuses" }, *const btn[] = { "OK", "CANCEL" }; int m, b, n, u; HMODULE d = LoadLibraryW(L"compstui.dll"); (void)arg;
    if (!d) { INFO("setup", "no compstui.dll"); return; }
    c_main = GetCurrentThreadId();
    for (u = 0; u < 2; u++) for (m = 0; m < 4; m++) for (b = 0; b < 2; b++) for (n = 0; n < 2; n++) {
        PF(LONG, (WINAPI *f))(HWND, void *, LPARAM, DWORD *) = GET(d, u ? "CommonPropertySheetUIA" : "CommonPropertySheetUIW"); DWORD res = 0x77; HANDLE stop, t;
        if ((m != 1 && b) || (u && (m != 1 || b || n))) continue;
        if (!CASE("CommonPropertySheetUI%c.%s%s%s%s", u ? 'A' : 'W', mode[m], m == 1 ? ".closed_by_" : "", m == 1 ? btn[b] : "", n ? ".no_SET_RESULT" : "")) continue;
        c_mode = m; c_button = b ? PSBTN_CANCEL : PSBTN_OK; c_noresult = n; c_log[0] = 0; stop = CreateEventW(NULL, TRUE, FALSE, NULL); t = CreateThread(NULL, 0, c_closer, stop, 0, NULL);
        CALL(f(NULL, (void *)c_cb, 42, &res)); SetEvent(stop); WaitForSingleObject(t, 5000); CloseHandle(t); CloseHandle(stop); ROW("result=%lu calls:%s", res, c_log);
    }
}

/* ==== lang (IV-4, IV-9) ==== */
static void grp_lang(int arg)
{
    static const WORD id[] = { 0x0000, 0x0400, 0x0800, 0x0C00, 0x1000, 0x1400, 0x007F, 0x0403, 0x0405, 0x0409, 0x040A, 0x080A, 0x0C0A, 0x0412, 0x0414, 0x0814, 0x0014, 0x041F, 0x0404, 0x0804, 0x0C04, 0x0004, 0x7C04, 0x0009, 0x000A, 0x0425, 0x081A, 0x0C1A, 0x241A, 0x0803, 0x0480, 0x0492, 0x0407, 0x0007, 0x0410, 0x0436, 0x0401, 0x0001, 0x1234, 0xFFFF }; int i; (void)arg;
    for (i = 0; i < (int)(sizeof id / sizeof *id); i++) {
        WCHAR w[200] = L"", l[200] = L"?"; char a[200] = ""; DWORD na, nw;
        if (!CASE("VerLanguageName.%04X", id[i])) continue;
        CALL(VerLanguageNameW(id[i], w, 200)); nw = VerLanguageNameW(id[i], l, 6); o_[0] = 0; SAY("\""); say_w(w, -1); SAY("\" with room for 6: %lu \"", nw); say_w(l, -1); na = VerLanguageNameA(id[i], a, 200); SAY("\" A: %lu%s", na, na == g_ret ? "" : " (differs)");
        wcscpy(l, L"?"); GetLocaleInfoW(id[i], LOCALE_SLANGUAGE, l, 200); SAY(" LOCALE_SLANGUAGE=\""); say_w(l, -1); wcscpy(l, L"?"); GetLocaleInfoW(id[i], LOCALE_SENGLISHDISPLAYNAME, l, 200); SAY("\" LOCALE_SENGLISHDISPLAYNAME=\""); say_w(l, -1); SAY("\""); ROW("%s", o_);
    }
}

#ifndef Q268_PART
static const Group groups[] = {
    { "getobj", grp_getobj, 0, 0, 8000 }, { "menu", grp_menu, 0, 0, 8000 }, { "replace", grp_replace, 0, 0, 12000 }, { "owner", grp_owner, 0, 0, 12000 },
    { "lang", grp_lang, 0, 0, 5000 }, { "show", grp_show, 0, 0, 25000 }, { "cpsui", grp_cpsui, 0, 0, 40000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440win6"); }
#endif
