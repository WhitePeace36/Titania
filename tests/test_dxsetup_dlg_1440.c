/*
 * Regression tests for DXSETUP.exe Wizard97 dialog + multiline Edit / Button fixes:
 *   - DXW-1 (src/propsheet.cpp): PSH_WATERMARK / PSH_USEHBMWATERMARK / PSH_STRETCHWATERMARK
 *     painting on exterior PSP_HIDEHEADER pages (+ ANSI page preservation).
 *   - DXW-2 (src/propsheet.cpp): Per-page DS_SETFONT DLU mapping + no double-counted header_h
 *     on exterior PSP_HIDEHEADER pages.
 *   - DXW-3 (src/stdctrls.cpp): Multiline Edit soft word-wrap when !ES_AUTOHSCROLL && !WS_HSCROLL.
 *   - DXW-4 (src/stdctrls.cpp): CS_PARENTDC strict client-rect clipping in edit_paint & button_paint.
 *   - DXW-5 (src/stdctrls.cpp): WS_VSCROLL preserved across WM_SETFONT -> WM_SETTEXT (SIF_DISABLENOSCROLL).
 *   - DXW-6 (src/stdctrls.cpp): VK_NEXT / VK_PRIOR Page Down / Page Up in multiline Edit.
 *   - DXW-7 (src/propsheet.cpp): PSH_USEHICON / PSH_USEICONID -> WM_SETICON on PropertySheet window.
 *   - H18F-4 (src/stdctrls.cpp): painter EndPaint/ReleaseDC guarded with tt::UnwindUndo across WM_CTLCOLOR*.
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <commctrl.h>
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        g_fails++; \
        printf("FAIL line %d: %s: " fmt "\n", __LINE__, #cond, ##__VA_ARGS__); \
        fflush(stdout); \
    } \
} while (0)

/* ---- Helper: build an in-memory DLGTEMPLATE with optional DS_SETFONT and one child control ---- */
static const DLGTEMPLATE *build_page_tmpl(BYTE *buf, size_t cap,
    short cx, short cy, WORD font_pt, const WCHAR *font_face,
    WORD ctrl_atom, DWORD ctrl_style, short ix, short iy, short icx, short icy, WORD id)
{
    memset(buf, 0, cap);
    DLGTEMPLATE *t = (DLGTEMPLATE *)buf;
    t->style = WS_CHILD | DS_CONTROL | (font_face ? DS_SETFONT : 0);
    t->dwExtendedStyle = 0;
    t->cdit = ctrl_atom ? 1 : 0;
    t->x = 0; t->y = 0; t->cx = cx; t->cy = cy;
    WORD *p = (WORD *)(t + 1);
    *p++ = 0; /* no menu */
    *p++ = 0; /* default dialog class */
    for (const WCHAR *s = L"Page"; ; s++) { *p++ = *s; if (!*s) break; }
    if (font_face) {
        *p++ = font_pt;
        for (const WCHAR *s = font_face; ; s++) { *p++ = *s; if (!*s) break; }
    }
    if (ctrl_atom) {
        if ((ULONG_PTR)p & 2) *p++ = 0;
        DLGITEMTEMPLATE *it = (DLGITEMTEMPLATE *)p;
        it->style = WS_CHILD | WS_VISIBLE | ctrl_style;
        it->dwExtendedStyle = 0;
        it->x = ix; it->y = iy; it->cx = icx; it->cy = icy;
        it->id = id;
        p = (WORD *)(it + 1);
        *p++ = 0xFFFF; *p++ = ctrl_atom;
        for (const WCHAR *s = L"Ctrl"; ; s++) { *p++ = *s; if (!*s) break; }
        *p++ = 0; /* no creation data */
    }
    return t;
}

static INT_PTR CALLBACK noop_dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)h; (void)w; (void)l;
    return m == WM_INITDIALOG ? TRUE : FALSE;
}

static HBITMAP make_solid_dib(int w, int h, COLORREF rgb, DWORD **bits_out)
{
    BITMAPINFO bi;
    memset(&bi, 0, sizeof bi);
    bi.bmiHeader.biSize = sizeof bi.bmiHeader;
    bi.bmiHeader.biWidth = w;
    bi.bmiHeader.biHeight = -h;
    bi.bmiHeader.biPlanes = 1;
    bi.bmiHeader.biBitCount = 32;
    bi.bmiHeader.biCompression = BI_RGB;
    void *bits = NULL;
    HBITMAP bmp = CreateDIBSection(NULL, &bi, DIB_RGB_COLORS, &bits, NULL, 0);
    if (bmp && bits) {
        DWORD px = ((DWORD)GetRValue(rgb) << 16) | ((DWORD)GetGValue(rgb) << 8) | (DWORD)GetBValue(rgb);
        DWORD *d = (DWORD *)bits;
        for (int i = 0; i < w * h; i++) d[i] = px;
    }
    if (bits_out) *bits_out = (DWORD *)bits;
    return bmp;
}

/* ---- DXW-1: Wizard97 PSH_WATERMARK / PSH_USEHBMWATERMARK / PSH_STRETCHWATERMARK + ANSI ---- */
static void test_dxw1_watermark(void)
{
    COLORREF wm_col = RGB(220, 20, 30);
    HBITMAP hbm = make_solid_dib(24, 40, wm_col, NULL);
    CHECK(hbm != NULL, "CreateDIBSection watermark failed");
    if (!hbm) return;

    static BYTE tmpl_ext[512];
    const DLGTEMPLATE *dt = build_page_tmpl(tmpl_ext, sizeof tmpl_ext,
        200, 120, 8, L"MS Shell Dlg", 0x0082 /* STATIC */, 0, 80, 10, 100, 16, 101);

    /* 1a: 1:1 left-panel watermark on exterior PSP_HIDEHEADER page */
    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp;
    psp.dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER;
    psp.pResource = dt;
    psp.pfnDlgProc = noop_dlg_proc;

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh;
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_WIZARD97 | PSH_HEADER | PSH_WATERMARK | PSH_USEHBMWATERMARK;
    psh.nPages = 1;
    psh.ppsp = &psp;
    psh.hbmWatermark = hbm;

    HWND sheet = (HWND)PropertySheetW(&psh);
    CHECK(sheet != NULL && IsWindow(sheet), "Wizard97 sheet creation failed");
    if (sheet) {
        HWND page = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        CHECK(page != NULL, "exterior page hwnd is NULL");
        if (page) {
            RECT rc;
            GetClientRect(page, &rc);
            int w = rc.right - rc.left, h = rc.bottom - rc.top;
            CHECK(w >= 60 && h >= 50, "unexpected page size %dx%d", w, h);

            HDC mdc = CreateCompatibleDC(NULL);
            HBITMAP mbmp = make_solid_dib(w, h, RGB(0, 0, 200), NULL);
            HGDIOBJ old = SelectObject(mdc, mbmp);
            LRESULT er = SendMessageW(page, WM_ERASEBKGND, (WPARAM)mdc, 0);
            CHECK(er != 0, "WM_ERASEBKGND returned 0");
            COLORREF p_in = GetPixel(mdc, 10, 10);
            COLORREF p_out = GetPixel(mdc, 40, 10);
            COLORREF win_col = GetSysColor(COLOR_WINDOW);
            CHECK(p_in == wm_col, "DXW-1: watermark pixel (10,10)=0x%06lx expected 0x%06lx", (unsigned long)p_in, (unsigned long)wm_col);
            CHECK(p_out == win_col, "DXW-1: right-side bg pixel (40,10)=0x%06lx expected COLOR_WINDOW 0x%06lx", (unsigned long)p_out, (unsigned long)win_col);

            HWND lbl = GetDlgItem(page, 101);
            HBRUSH sb = (HBRUSH)SendMessageW(page, WM_CTLCOLORSTATIC, (WPARAM)mdc, (LPARAM)lbl);
            CHECK(sb == GetSysColorBrush(COLOR_WINDOW), "DXW-1: exterior WM_CTLCOLORSTATIC brush=%p expected COLOR_WINDOW=%p",
                  (void *)sb, (void *)GetSysColorBrush(COLOR_WINDOW));

            SelectObject(mdc, old);
            DeleteObject(mbmp);
            DeleteDC(mdc);
        }
        DestroyWindow(sheet);
    }
    /* Caller owns hbm under PSH_USEHBMWATERMARK — must still be alive */
    BITMAP bm;
    memset(&bm, 0, sizeof bm);
    CHECK(GetObjectW(hbm, sizeof bm, &bm) > 0, "DXW-1: PropertySheet destroyed caller-owned hbmWatermark");

    /* 1b: PSH_STRETCHWATERMARK stretches across entire exterior page */
    psh.dwFlags |= PSH_STRETCHWATERMARK;
    sheet = (HWND)PropertySheetW(&psh);
    CHECK(sheet != NULL, "Wizard97 stretch sheet creation failed");
    if (sheet) {
        HWND page = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        if (page) {
            RECT rc; GetClientRect(page, &rc);
            int w = rc.right - rc.left, h = rc.bottom - rc.top;
            HDC mdc = CreateCompatibleDC(NULL);
            HBITMAP mbmp = make_solid_dib(w, h, RGB(0, 0, 200), NULL);
            HGDIOBJ old = SelectObject(mdc, mbmp);
            SendMessageW(page, WM_ERASEBKGND, (WPARAM)mdc, 0);
            COLORREF p_far = GetPixel(mdc, w - 4, h - 4);
            CHECK(p_far == wm_col, "DXW-1: stretched watermark pixel (%d,%d)=0x%06lx expected 0x%06lx",
                  w - 4, h - 4, (unsigned long)p_far, (unsigned long)wm_col);
            SelectObject(mdc, old);
            DeleteObject(mbmp);
            DeleteDC(mdc);
        }
        DestroyWindow(sheet);
    }

    /* 1c: PropertySheetA preserves ANSI page window (IsWindowUnicode == FALSE) while painting watermark */
    PROPSHEETPAGEA pspa;
    memset(&pspa, 0, sizeof pspa);
    pspa.dwSize = sizeof pspa;
    pspa.dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER;
    pspa.pResource = dt;
    pspa.pfnDlgProc = noop_dlg_proc;

    PROPSHEETHEADERA psha;
    memset(&psha, 0, sizeof psha);
    psha.dwSize = sizeof psha;
    psha.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_WIZARD97 | PSH_WATERMARK | PSH_USEHBMWATERMARK;
    psha.nPages = 1;
    psha.ppsp = &pspa;
    psha.hbmWatermark = hbm;

    sheet = (HWND)PropertySheetA(&psha);
    CHECK(sheet != NULL, "PropertySheetA creation failed");
    if (sheet) {
        HWND page = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        CHECK(page != NULL && !IsWindowUnicode(page), "DXW-1: PropertySheetA exterior page must remain ANSI");
        if (page) {
            RECT rc; GetClientRect(page, &rc);
            HDC mdc = CreateCompatibleDC(NULL);
            HBITMAP mbmp = make_solid_dib(rc.right, rc.bottom, RGB(0, 0, 200), NULL);
            HGDIOBJ old = SelectObject(mdc, mbmp);
            SendMessageA(page, WM_ERASEBKGND, (WPARAM)mdc, 0);
            COLORREF p_in = GetPixel(mdc, 10, 10);
            CHECK(p_in == wm_col, "DXW-1: ANSI watermark pixel (10,10)=0x%06lx expected 0x%06lx", (unsigned long)p_in, (unsigned long)wm_col);
            SelectObject(mdc, old);
            DeleteObject(mbmp);
            DeleteDC(mdc);
        }
        DestroyWindow(sheet);
    }

    DeleteObject(hbm);
}

/* ---- DXW-2: Per-page DS_SETFONT DLU mapping + no double-counted header_h ---- */
static void test_dxw2_dlu_and_header_height(void)
{
    static BYTE tmpl_ext[512], tmpl_int[512], tmpl_sys[512];
    /* Page 0 (exterior): 317x193 DLU in 14pt Arial, Edit control reaching x=310 DLU */
    const DLGTEMPLATE *dt_ext = build_page_tmpl(tmpl_ext, sizeof tmpl_ext,
        317, 193, 14, L"Arial", 0x0081 /* EDIT */, ES_MULTILINE | WS_BORDER, 115, 40, 195, 80, 201);
    /* Page 1 (interior): 317x143 DLU in 8pt MS Shell Dlg */
    const DLGTEMPLATE *dt_int = build_page_tmpl(tmpl_int, sizeof tmpl_int,
        317, 143, 8, L"MS Shell Dlg", 0x0082 /* STATIC */, 0, 10, 10, 200, 16, 202);

    PROPSHEETPAGEW pages[2];
    memset(pages, 0, sizeof pages);
    pages[0].dwSize = sizeof pages[0];
    pages[0].dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER;
    pages[0].pResource = dt_ext;
    pages[0].pfnDlgProc = noop_dlg_proc;
    pages[1].dwSize = sizeof pages[1];
    pages[1].dwFlags = PSP_DLGINDIRECT;
    pages[1].pResource = dt_int;
    pages[1].pfnDlgProc = noop_dlg_proc;

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh;
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_WIZARD97 | PSH_HEADER;
    psh.nPages = 2;
    psh.ppsp = pages;

    HWND sheet = (HWND)PropertySheetW(&psh);
    CHECK(sheet != NULL, "DXW-2 sheet creation failed");
    if (sheet) {
        HWND p0 = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        HWND ed = p0 ? GetDlgItem(p0, 201) : NULL;
        CHECK(p0 != NULL && ed != NULL, "DXW-2 page0/edit missing");
        if (p0 && ed) {
            RECT sc, er, p0c, exp_dlu = { 0, 0, 317, 193 }, hr = { 0, 0, 0, 36 };
            GetClientRect(sheet, &sc);
            GetWindowRect(ed, &er);
            MapWindowPoints(NULL, sheet, (POINT *)&er, 2);
            GetClientRect(p0, &p0c);
            MapDialogRect(p0, &exp_dlu);
            MapDialogRect(sheet, &hr);

            CHECK(er.right <= sc.right, "DXW-2: Edit right (%ld) clipped past sheet client right (%ld)",
                  (long)er.right, (long)sc.right);
            CHECK(p0c.right >= exp_dlu.right, "DXW-2: exterior page width (%ld) < expected (%ld)",
                  (long)p0c.right, (long)exp_dlu.right);
            /* Must NOT double-count header_h on top of exterior page height */
            CHECK(p0c.bottom == exp_dlu.bottom, "DXW-2: exterior page height (%ld) != expected (%ld) (header_h=%ld)",
                  (long)p0c.bottom, (long)exp_dlu.bottom, (long)hr.bottom);
        }
        /* Switch to interior page and check it sits below header_h */
        CHECK(SendMessageW(sheet, PSM_SETCURSEL, 1, 0) != 0, "DXW-2: switch to page 1 failed");
        HWND p1 = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        if (p1) {
            RECT p1r, hr = { 0, 0, 0, 36 };
            GetWindowRect(p1, &p1r);
            MapWindowPoints(NULL, sheet, (POINT *)&p1r, 2);
            MapDialogRect(sheet, &hr);
            CHECK(p1r.top == hr.bottom, "DXW-2: interior page top (%ld) != header_h (%ld)", (long)p1r.top, (long)hr.bottom);
        }
        DestroyWindow(sheet);
    }

    /* Mixed-font pages: page 0 is 8pt MS Shell Dlg, page 1 is 14pt Arial -> sheet must fit page 1's wider DLUs! */
    const DLGTEMPLATE *dt_small = build_page_tmpl(tmpl_int, sizeof tmpl_int,
        200, 120, 8, L"MS Shell Dlg", 0x0082 /* STATIC */, 0, 10, 10, 100, 16, 203);
    const DLGTEMPLATE *dt_big = build_page_tmpl(tmpl_ext, sizeof tmpl_ext,
        200, 120, 14, L"Arial", 0x0081 /* EDIT */, WS_BORDER, 10, 10, 185, 40, 204);
    pages[0].dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER; pages[0].pResource = dt_small;
    pages[1].dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER; pages[1].pResource = dt_big;
    sheet = (HWND)PropertySheetW(&psh);
    if (sheet) {
        SendMessageW(sheet, PSM_SETCURSEL, 1, 0);
        HWND p1 = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        HWND ed = p1 ? GetDlgItem(p1, 204) : NULL;
        CHECK(ed != NULL, "DXW-2 mixed-font page1 edit missing");
        if (ed) {
            RECT sc, er;
            GetClientRect(sheet, &sc);
            GetWindowRect(ed, &er);
            MapWindowPoints(NULL, sheet, (POINT *)&er, 2);
            CHECK(er.right <= sc.right, "DXW-2 mixed-font: page1 Edit right (%ld) > sheet right (%ld)",
                  (long)er.right, (long)sc.right);
        }
        DestroyWindow(sheet);
    }

    /* Page without DS_SETFONT (SYSTEM_FONT) paired with an 8pt page */
    const DLGTEMPLATE *dt_sys = build_page_tmpl(tmpl_sys, sizeof tmpl_sys,
        200, 120, 0, NULL, 0x0081 /* EDIT */, WS_BORDER, 10, 10, 185, 40, 205);
    pages[0].dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER; pages[0].pResource = dt_small;
    pages[1].dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER; pages[1].pResource = dt_sys;
    sheet = (HWND)PropertySheetW(&psh);
    if (sheet) {
        SendMessageW(sheet, PSM_SETCURSEL, 1, 0);
        HWND p1 = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        HWND ed = p1 ? GetDlgItem(p1, 205) : NULL;
        if (ed) {
            RECT sc, er;
            GetClientRect(sheet, &sc);
            GetWindowRect(ed, &er);
            MapWindowPoints(NULL, sheet, (POINT *)&er, 2);
            CHECK(er.right <= sc.right, "DXW-2 SYSTEM_FONT: page1 Edit right (%ld) > sheet right (%ld)",
                  (long)er.right, (long)sc.right);
        }
        DestroyWindow(sheet);
    }
}

/* ---- DXW-7: PSH_USEHICON -> WM_SETICON ---- */
static void test_dxw7_icon(void)
{
    BYTE and_mask[32], xor_mask[32];
    memset(and_mask, 0, sizeof and_mask);
    memset(xor_mask, 0xFF, sizeof xor_mask);
    HICON hico = CreateIcon(NULL, 16, 16, 1, 1, and_mask, xor_mask);
    CHECK(hico != NULL, "CreateIcon failed");
    if (!hico) return;

    static BYTE tmpl_ic[512];
    const DLGTEMPLATE *dt = build_page_tmpl(tmpl_ic, sizeof tmpl_ic,
        150, 100, 8, L"MS Shell Dlg", 0x0082, 0, 5, 5, 50, 12, 301);

    PROPSHEETPAGEW psp;
    memset(&psp, 0, sizeof psp);
    psp.dwSize = sizeof psp;
    psp.dwFlags = PSP_DLGINDIRECT;
    psp.pResource = dt;
    psp.pfnDlgProc = noop_dlg_proc;

    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh;
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_USEHICON;
    psh.hIcon = hico;
    psh.nPages = 1;
    psh.ppsp = &psp;

    HWND sheet = (HWND)PropertySheetW(&psh);
    CHECK(sheet != NULL, "DXW-7 sheet creation failed");
    if (sheet) {
        HICON big = (HICON)SendMessageW(sheet, WM_GETICON, ICON_BIG, 0);
        HICON sml = (HICON)SendMessageW(sheet, WM_GETICON, ICON_SMALL, 0);
        CHECK(big == hico, "DXW-7: WM_GETICON(ICON_BIG)=%p expected %p", (void *)big, (void *)hico);
        CHECK(sml == hico, "DXW-7: WM_GETICON(ICON_SMALL)=%p expected %p", (void *)sml, (void *)hico);
        DestroyWindow(sheet);
    }

    ICONINFO ii;
    memset(&ii, 0, sizeof ii);
    BOOL alive = GetIconInfo(hico, &ii);
    CHECK(alive != FALSE, "DXW-7: PropertySheet destroyed caller-owned HICON");
    if (alive) {
        if (ii.hbmMask) DeleteObject(ii.hbmMask);
        if (ii.hbmColor) DeleteObject(ii.hbmColor);
    }
    DestroyIcon(hico);
}

/* ---- DXW-3: Multiline Edit soft word-wrap ---- */
static void test_dxw3_wordwrap(HWND parent)
{
    HWND ed = CreateWindowExW(0, L"Edit", L"",
        WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_READONLY,
        0, 0, 120, 80, parent, (HMENU)401, NULL, NULL);
    CHECK(ed != NULL, "DXW-3 CreateWindow Edit failed");
    if (!ed) return;
    SendMessageW(ed, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), FALSE);

    const WCHAR *para =
        L"Alpha Bravo Charlie Delta Echo Foxtrot Golf Hotel India Juliet Kilo Lima Mike November Oscar Papa Quebec Romeo Sierra Tango";
    SendMessageW(ed, WM_SETTEXT, 0, (LPARAM)para);

    int lc = (int)SendMessageW(ed, EM_GETLINECOUNT, 0, 0);
    CHECK(lc >= 4, "DXW-3: expected >= 4 wrapped lines at 120px width, got %d", lc);

    /* Reconstruct text from EM_GETLINE and verify EM_LINEINDEX / EM_LINELENGTH parity */
    WCHAR rebuilt[512];
    size_t rpos = 0;
    for (int i = 0; i < lc; i++) {
        int idx = (int)SendMessageW(ed, EM_LINEINDEX, (WPARAM)i, 0);
        int llen = (int)SendMessageW(ed, EM_LINELENGTH, (WPARAM)idx, 0);
        WCHAR line[256];
        *(WORD *)line = 255;
        int got = (int)SendMessageW(ed, EM_GETLINE, (WPARAM)i, (LPARAM)line);
        CHECK(got == llen, "DXW-3: line %d EM_GETLINE=%d != EM_LINELENGTH=%d", i, got, llen);
        if (i + 1 < lc) {
            int next_idx = (int)SendMessageW(ed, EM_LINEINDEX, (WPARAM)(i + 1), 0);
            CHECK(idx + llen == next_idx, "DXW-3: soft wrap line %d idx(%d)+len(%d) != next(%d)", i, idx, llen, next_idx);
        }
        if (i > 0 && got > 0) CHECK(line[0] != L' ', "DXW-3: wrapped line %d starts with stray space", i);
        if (rpos + (size_t)got < 512) {
            memcpy(rebuilt + rpos, line, (size_t)got * sizeof(WCHAR));
            rpos += (size_t)got;
        }
    }
    rebuilt[rpos] = 0;
    CHECK(wcscmp(rebuilt, para) == 0, "DXW-3: reconstructed wrapped lines differ from original");

    /* Re-wrap when widened via WM_SIZE */
    MoveWindow(ed, 0, 0, 420, 80, TRUE);
    int lc_wide = (int)SendMessageW(ed, EM_GETLINECOUNT, 0, 0);
    CHECK(lc_wide < lc && lc_wide >= 1, "DXW-3: widening Edit did not reduce line count (%d -> %d)", lc, lc_wide);

    /* Re-wrap when formatting rect narrowed via EM_SETRECT */
    RECT nr = { 0, 0, 90, 80 };
    SendMessageW(ed, EM_SETRECT, 0, (LPARAM)&nr);
    int lc_rect = (int)SendMessageW(ed, EM_GETLINECOUNT, 0, 0);
    CHECK(lc_rect > lc_wide, "DXW-3: narrowing EM_SETRECT did not increase line count (%d -> %d)", lc_wide, lc_rect);
    SendMessageW(ed, EM_SETRECT, 0, 0);

    /* Single unbreakable word wider than client width wraps at char boundaries */
    MoveWindow(ed, 0, 0, 80, 80, TRUE);
    const WCHAR *longword = L"WWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW";
    SendMessageW(ed, WM_SETTEXT, 0, (LPARAM)longword);
    int lc_word = (int)SendMessageW(ed, EM_GETLINECOUNT, 0, 0);
    CHECK(lc_word >= 3, "DXW-3: long unbreakable word did not wrap (lc=%d)", lc_word);
    rpos = 0;
    for (int i = 0; i < lc_word; i++) {
        WCHAR line[256];
        *(WORD *)line = 255;
        int got = (int)SendMessageW(ed, EM_GETLINE, (WPARAM)i, (LPARAM)line);
        if (rpos + (size_t)got < 512) { memcpy(rebuilt + rpos, line, (size_t)got * sizeof(WCHAR)); rpos += (size_t)got; }
    }
    rebuilt[rpos] = 0;
    CHECK(wcscmp(rebuilt, longword) == 0, "DXW-3: char-wrapped long word lost/duplicated chars");

    /* Hard \r\n mixed with soft wrap: hard line's EM_LINELENGTH excludes \r\n */
    MoveWindow(ed, 0, 0, 120, 80, TRUE);
    const WCHAR *mixed = L"First paragraph has enough words to soft wrap cleanly\r\nSecond\r\nThird";
    SendMessageW(ed, WM_SETTEXT, 0, (LPARAM)mixed);
    int lc_mix = (int)SendMessageW(ed, EM_GETLINECOUNT, 0, 0);
    CHECK(lc_mix >= 4, "DXW-3: mixed hard+soft expected >=4 lines, got %d", lc_mix);
    int sec_idx = (int)SendMessageW(ed, EM_LINEINDEX, (WPARAM)(lc_mix - 2), 0);
    int sec_len = (int)SendMessageW(ed, EM_LINELENGTH, (WPARAM)sec_idx, 0);
    CHECK(sec_len == 6, "DXW-3: hard line 'Second' EM_LINELENGTH=%d expected 6", sec_len);
    int thd_idx = (int)SendMessageW(ed, EM_LINEINDEX, (WPARAM)(lc_mix - 1), 0);
    CHECK(sec_idx + sec_len + 2 == thd_idx, "DXW-3: hard CRLF gap expected +2, got %d", thd_idx - (sec_idx + sec_len));

    DestroyWindow(ed);

    /* Contrast: ES_AUTOHSCROLL and WS_HSCROLL must NOT soft-wrap */
    HWND ed_ahs = CreateWindowExW(0, L"Edit", para,
        WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOHSCROLL,
        0, 0, 120, 80, parent, (HMENU)402, NULL, NULL);
    CHECK(SendMessageW(ed_ahs, EM_GETLINECOUNT, 0, 0) == 1, "DXW-3: ES_AUTOHSCROLL must not soft-wrap");
    DestroyWindow(ed_ahs);

    HWND ed_hs = CreateWindowExW(0, L"Edit", para,
        WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_HSCROLL,
        0, 0, 120, 80, parent, (HMENU)403, NULL, NULL);
    CHECK(SendMessageW(ed_hs, EM_GETLINECOUNT, 0, 0) == 1, "DXW-3: WS_HSCROLL must not soft-wrap");
    DestroyWindow(ed_hs);
}

/* ---- DXW-4: CS_PARENTDC strict client-rect clipping in edit_paint & button_paint ---- */
static const COLORREF SENTINEL_GREEN = RGB(0, 220, 0);
static HBRUSH g_green_br = NULL;
static int g_jump_on_ctlcolor = 0;
static HDC g_ctlcolor_dc = NULL;
static jmp_buf g_ctlcolor_jb;

static LRESULT CALLBACK clip_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ERASEBKGND) {
        RECT r; GetClientRect(h, &r);
        FillRect((HDC)w, &r, g_green_br);
        return 1;
    }
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = BeginPaint(h, &ps);
        FillRect(dc, &ps.rcPaint, g_green_br);
        EndPaint(h, &ps);
        return 0;
    }
    if (m == WM_CTLCOLOREDIT && g_jump_on_ctlcolor) {
        g_ctlcolor_dc = (HDC)w;
        g_jump_on_ctlcolor = 0;
        longjmp(g_ctlcolor_jb, 1);
    }
    return DefWindowProcW(h, m, w, l);
}

static int check_rect_sentinel(HDC dc, int x0, int y0, int x1, int y1, const char *label)
{
    int bad = 0;
    for (int y = y0; y < y1; y++) {
        for (int x = x0; x < x1; x++) {
            COLORREF c = GetPixel(dc, x, y);
            if (c != SENTINEL_GREEN) {
                if (!bad) printf("  leak in %s at (%d,%d): got 0x%06lx expected 0x%06lx\n",
                                 label, x, y, (unsigned long)c, (unsigned long)SENTINEL_GREEN);
                bad++;
            }
        }
    }
    return bad;
}

static void test_dxw4_parentdc_clip(void)
{
    g_green_br = CreateSolidBrush(SENTINEL_GREEN);
    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = clip_parent_proc;
    wc.hbrBackground = g_green_br;
    wc.lpszClassName = L"DxwClipParent";
    RegisterClassW(&wc);

    HWND par = CreateWindowExW(0, L"DxwClipParent", L"clip",
        WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 320, 260, NULL, NULL, NULL, NULL);
    CHECK(par != NULL, "DXW-4 parent creation failed");
    if (!par) { DeleteObject(g_green_br); return; }

    /* Short (20px: 1 full line + partial 2nd line) narrow (100px) multiline Edit overflowing both right and bottom! */
    HWND ed = CreateWindowExW(0, L"Edit",
        L"WWWWWWWWWWWWWWWWWWWWWWWWWWWWWW\r\nWWWWWWWWWWWWWWWWWWWWWWWWWWWWWW\r\nWWWWWWWWWW",
        WS_CHILD | WS_VISIBLE | ES_MULTILINE | ES_AUTOHSCROLL,
        20, 20, 100, 20, par, (HMENU)501, NULL, NULL);
    /* Narrow push button, checkbox, and groupbox whose long text would spill past right/bottom if unclipped */
    HWND pb = CreateWindowExW(0, L"Button", L"WWWWWWWWWWWWWWWWWWWWWWWW",
        WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
        20, 90, 40, 14, par, (HMENU)502, NULL, NULL);
    HWND cb = CreateWindowExW(0, L"Button", L"WWWWWWWWWWWWWWWWWWWWWWWW",
        WS_CHILD | WS_VISIBLE | BS_AUTOCHECKBOX,
        20, 130, 40, 14, par, (HMENU)503, NULL, NULL);
    HWND gb = CreateWindowExW(0, L"Button", L"WWWWWWWWWWWWWWWWWWWWWWWW",
        WS_CHILD | WS_VISIBLE | BS_GROUPBOX,
        20, 170, 40, 24, par, (HMENU)504, NULL, NULL);

    /* Fill parent background cleanly, then force child paints */
    HDC pdc = GetDC(par);
    RECT pr; GetClientRect(par, &pr);
    FillRect(pdc, &pr, g_green_br);
    ReleaseDC(par, pdc);

    InvalidateRect(ed, NULL, TRUE); UpdateWindow(ed);
    InvalidateRect(pb, NULL, TRUE); UpdateWindow(pb);
    InvalidateRect(cb, NULL, TRUE); UpdateWindow(cb);
    InvalidateRect(gb, NULL, TRUE); UpdateWindow(gb);

    pdc = GetDC(par);
    int bad_ed_bot = check_rect_sentinel(pdc, 20, 41, 120, 62, "Edit-below");
    int bad_ed_rgt = check_rect_sentinel(pdc, 121, 20, 190, 41, "Edit-right");
    int bad_pb_rgt = check_rect_sentinel(pdc, 61, 90, 150, 105, "PushBtn-right");
    int bad_pb_bot = check_rect_sentinel(pdc, 20, 105, 60, 120, "PushBtn-below");
    int bad_cb_rgt = check_rect_sentinel(pdc, 61, 130, 150, 145, "CheckBox-right");
    int bad_cb_bot = check_rect_sentinel(pdc, 20, 145, 60, 160, "CheckBox-below");
    int bad_gb_rgt = check_rect_sentinel(pdc, 61, 170, 180, 195, "GroupBox-right");
    ReleaseDC(par, pdc);

    CHECK(bad_ed_bot == 0, "DXW-4: Edit smeared %d pixels below its client rect onto parent!", bad_ed_bot);
    CHECK(bad_ed_rgt == 0, "DXW-4: Edit smeared %d pixels right of its client rect onto parent!", bad_ed_rgt);
    CHECK(bad_pb_rgt == 0, "DXW-4: PushButton smeared %d pixels right of its client rect!", bad_pb_rgt);
    CHECK(bad_pb_bot == 0, "DXW-4: PushButton smeared %d pixels below its client rect!", bad_pb_bot);
    CHECK(bad_cb_rgt == 0, "DXW-4: CheckBox smeared %d pixels right of its client rect!", bad_cb_rgt);
    CHECK(bad_cb_bot == 0, "DXW-4: CheckBox smeared %d pixels below its client rect!", bad_cb_bot);
    CHECK(bad_gb_rgt == 0, "DXW-4: GroupBox smeared %d pixels right of its client rect!", bad_gb_rgt);

    /* Verify Button WM_PAINT(wParam=caller_dc) preserves button's font AND restores caller's clip box */
    HFONT bf = CreateFontW(-12, 0, 0, 0, FW_NORMAL, 0, 0, 0, DEFAULT_CHARSET, 0, 0, 0, 0, L"Arial");
    SendMessageW(pb, WM_SETFONT, (WPARAM)bf, FALSE);
    HDC mdc = CreateCompatibleDC(NULL);
    HBITMAP mbmp = make_solid_dib(120, 60, SENTINEL_GREEN, NULL);
    HGDIOBJ ob = SelectObject(mdc, mbmp);
    RECT before_clip = {}, after_clip = {};
    GetClipBox(mdc, &before_clip);
    SendMessageW(pb, WM_PAINT, (WPARAM)mdc, 0);
    GetClipBox(mdc, &after_clip);
    CHECK(GetCurrentObject(mdc, OBJ_FONT) == bf, "DXW-4: Button WM_PAINT(hdc) lost button font on caller DC");
    CHECK(after_clip.right == before_clip.right && after_clip.bottom == before_clip.bottom,
          "DXW-4: Button WM_PAINT(hdc) mutated caller clip box (%ld,%ld -> %ld,%ld)",
          (long)before_clip.right, (long)before_clip.bottom, (long)after_clip.right, (long)after_clip.bottom);
    SelectObject(mdc, ob);
    DeleteObject(mbmp);
    DeleteDC(mdc);
    DeleteObject(bf);

    /* ---- H18F-4: painter EndPaint unwind safety when parent WM_CTLCOLOREDIT longjmps out ---- */
    volatile int jumped = 0;
    g_ctlcolor_dc = NULL;
    InvalidateRect(ed, NULL, TRUE);
    if (setjmp(g_ctlcolor_jb) == 0) {
        g_jump_on_ctlcolor = 1;
        SendMessageW(ed, WM_PAINT, 0, 0);
    } else {
        jumped = 1;
    }
    g_jump_on_ctlcolor = 0;
    CHECK(jumped == 1, "H18F-4: longjmp from WM_CTLCOLOREDIT did not trigger");
    CHECK(g_ctlcolor_dc != NULL, "H18F-4: WM_CTLCOLOREDIT did not receive paint DC");
    if (g_ctlcolor_dc) {
        /* EndPaint must have released the paint DC during unwind */
        HWND owner = WindowFromDC(g_ctlcolor_dc);
        CHECK(owner == NULL, "H18F-4: BeginPaint DC leaked across unwind (WindowFromDC=%p)", (void *)owner);
    }

    DestroyWindow(par);
    DeleteObject(g_green_br);
    g_green_br = NULL;
}

/* ---- DXW-5 & DXW-6: WS_VSCROLL preserved across WM_SETFONT+WM_SETTEXT, and VK_NEXT/VK_PRIOR ---- */
static void test_dxw5_and_dxw6_vscroll_pgdn(HWND parent)
{
    HWND ed = CreateWindowExW(0, L"Edit", L"",
        WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_READONLY,
        0, 0, 140, 60, parent, (HMENU)601, NULL, NULL);
    CHECK(ed != NULL, "DXW-5 Edit creation failed");
    if (!ed) return;

    /* Simulate dialog.cpp:787 sending WM_SETFONT while Edit is still empty */
    SendMessageW(ed, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), FALSE);
    DWORD st_after_font = (DWORD)GetWindowLongW(ed, GWL_STYLE);
    CHECK((st_after_font & WS_VSCROLL) != 0, "DXW-5: WM_SETFONT stripped WS_VSCROLL on empty Edit (style=0x%08lx)",
          (unsigned long)st_after_font);

    /* Populate 30 lines via WM_SETTEXT (like WM_INITDIALOG setting EULA text) */
    WCHAR buf[1024];
    int pos = 0;
    for (int i = 1; i <= 30; i++) {
        pos += swprintf(buf + pos, 1024 - pos, i < 30 ? L"Agreement line %02d\r\n" : L"Agreement line %02d", i);
    }
    SendMessageW(ed, WM_SETTEXT, 0, (LPARAM)buf);

    DWORD st_after_text = (DWORD)GetWindowLongW(ed, GWL_STYLE);
    CHECK((st_after_text & WS_VSCROLL) != 0, "DXW-5: WS_VSCROLL missing after WM_SETTEXT");

    SCROLLINFO si;
    memset(&si, 0, sizeof si);
    si.cbSize = sizeof si;
    si.fMask = SIF_ALL;
    CHECK(GetScrollInfo(ed, SB_VERT, &si) != FALSE, "DXW-5: GetScrollInfo(SB_VERT) failed");
    CHECK(si.nMin == 0 && si.nMax == 29 && si.nPage >= 1 && si.nPage < 29 && si.nPos == 0,
          "DXW-5: bad SCROLLINFO min=%d max=%d page=%u pos=%d", si.nMin, si.nMax, si.nPage, si.nPos);

    /* DXW-6: VK_NEXT (Page Down) and VK_PRIOR (Page Up) scroll by a page */
    CHECK(SendMessageW(ed, EM_GETFIRSTVISIBLELINE, 0, 0) == 0, "DXW-6: initial top line != 0");
    SendMessageW(ed, WM_KEYDOWN, VK_NEXT, 0);
    int top1 = (int)SendMessageW(ed, EM_GETFIRSTVISIBLELINE, 0, 0);
    int ln1 = (int)SendMessageW(ed, EM_LINEFROMCHAR, (WPARAM)-1, 0);
    CHECK(top1 >= (int)si.nPage && top1 > 1, "DXW-6: first VK_NEXT top=%d expected >= page (%u)", top1, si.nPage);
    CHECK(ln1 >= (int)si.nPage, "DXW-6: first VK_NEXT caret line=%d expected >= page (%u)", ln1, si.nPage);

    SendMessageW(ed, WM_KEYDOWN, VK_NEXT, 0);
    int top2 = (int)SendMessageW(ed, EM_GETFIRSTVISIBLELINE, 0, 0);
    CHECK(top2 > top1, "DXW-6: second VK_NEXT did not advance (%d -> %d)", top1, top2);

    SendMessageW(ed, WM_KEYDOWN, VK_PRIOR, 0);
    int top3 = (int)SendMessageW(ed, EM_GETFIRSTVISIBLELINE, 0, 0);
    CHECK(top3 < top2, "DXW-6: VK_PRIOR did not scroll up (%d -> %d)", top2, top3);

    SendMessageW(ed, WM_KEYDOWN, VK_PRIOR, 0);
    SendMessageW(ed, WM_KEYDOWN, VK_PRIOR, 0);
    int top0 = (int)SendMessageW(ed, EM_GETFIRSTVISIBLELINE, 0, 0);
    CHECK(top0 == 0, "DXW-6: repeated VK_PRIOR did not return to 0 (got %d)", top0);

    DestroyWindow(ed);
}

/* ---- R1-1: layout() re-entrancy safety when page WM_SIZE mutates s->pages or destroys sheet ---- */
static int g_r1_size_mode = 0;
static int g_r1_size_hits = 0;
static const DLGTEMPLATE *g_r1_extra_tmpl = NULL;

static INT_PTR CALLBACK r1_reentrant_page_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)w; (void)l;
    if (m == WM_INITDIALOG) return TRUE;
    if (m == WM_SIZE && g_r1_size_mode) {
        int mode = g_r1_size_mode;
        g_r1_size_mode = 0;
        g_r1_size_hits++;
        HWND sheet = GetParent(h);
        if (mode == 1) {
            /* Add 16 pages to force s->pages std::vector reallocation mid-layout */
            for (int k = 0; k < 16; k++) {
                PROPSHEETPAGEW np;
                memset(&np, 0, sizeof np);
                np.dwSize = sizeof np;
                np.dwFlags = PSP_DLGINDIRECT;
                np.pResource = g_r1_extra_tmpl;
                np.pfnDlgProc = noop_dlg_proc;
                HPROPSHEETPAGE hp = CreatePropertySheetPageW(&np);
                if (hp) SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)hp);
            }
        } else if (mode == 2) {
            DestroyWindow(sheet);
        }
    }
    return FALSE;
}

static void test_r1_review_regressions(HWND host)
{
    /* R1-1a: PSM_RECALCPAGESIZES where page WM_SIZE reallocates s->pages via PSM_ADDPAGE */
    static BYTE t_r1[512], t_r1_big[512];
    g_r1_extra_tmpl = build_page_tmpl(t_r1, sizeof t_r1, 160, 100, 8, L"MS Shell Dlg", 0x0082, 0, 5, 5, 50, 12, 701);
    const DLGTEMPLATE *dt_r1_big = build_page_tmpl(t_r1_big, sizeof t_r1_big, 240, 150, 8, L"MS Shell Dlg", 0x0082, 0, 5, 5, 50, 12, 704);

    PROPSHEETPAGEW psp[2];
    memset(psp, 0, sizeof psp);
    for (int i = 0; i < 2; i++) {
        psp[i].dwSize = sizeof psp[i];
        psp[i].dwFlags = PSP_DLGINDIRECT | PSP_PREMATURE;
        psp[i].pResource = g_r1_extra_tmpl;
        psp[i].pfnDlgProc = r1_reentrant_page_proc;
    }
    PROPSHEETHEADERW psh;
    memset(&psh, 0, sizeof psh);
    psh.dwSize = sizeof psh;
    psh.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_WIZARD97;
    psh.nPages = 2;
    psh.ppsp = psp;

    PROPSHEETPAGEW big_psp;
    memset(&big_psp, 0, sizeof big_psp);
    big_psp.dwSize = sizeof big_psp;
    big_psp.dwFlags = PSP_DLGINDIRECT;
    big_psp.pResource = dt_r1_big;
    big_psp.pfnDlgProc = noop_dlg_proc;

    g_r1_size_mode = 0;
    g_r1_size_hits = 0;
    HWND sheet = (HWND)PropertySheetW(&psh);
    CHECK(sheet != NULL, "R1-1a sheet creation failed");
    if (sheet) {
        HPROPSHEETPAGE hb = CreatePropertySheetPageW(&big_psp);
        CHECK(hb && SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)hb), "R1-1a add bigger page failed");
        g_r1_size_mode = 1;
        SendMessageW(sheet, PSM_RECALCPAGESIZES, 0, 0);
        CHECK(g_r1_size_hits == 1, "R1-1a: WM_SIZE re-entrancy hook did not fire");
        CHECK(IsWindow(sheet), "R1-1a: sheet unexpectedly destroyed");
        DestroyWindow(sheet);
    }

    /* R1-1b: PSM_RECALCPAGESIZES where page WM_SIZE destroys the sheet mid-loop */
    g_r1_size_mode = 0;
    g_r1_size_hits = 0;
    sheet = (HWND)PropertySheetW(&psh);
    CHECK(sheet != NULL, "R1-1b sheet creation failed");
    if (sheet) {
        HPROPSHEETPAGE hb = CreatePropertySheetPageW(&big_psp);
        CHECK(hb && SendMessageW(sheet, PSM_ADDPAGE, 0, (LPARAM)hb), "R1-1b add bigger page failed");
        g_r1_size_mode = 2;
        SendMessageW(sheet, PSM_RECALCPAGESIZES, 0, 0);
        CHECK(g_r1_size_hits == 1 && !IsWindow(sheet), "R1-1b: sheet destroy in WM_SIZE did not complete cleanly");
    }

    /* R1-2: Surrogate pair preservation across narrow soft word-wrap widths (including fit == 1) */
    if (host) {
        HWND ed = CreateWindowExW(0, L"Edit", L"",
            WS_CHILD | WS_VISIBLE | ES_MULTILINE | WS_VSCROLL | ES_READONLY,
            0, 0, 20, 80, host, (HMENU)702, NULL, NULL);
        CHECK(ed != NULL, "R1-2 Edit creation failed");
        if (ed) {
            SendMessageW(ed, WM_SETFONT, (WPARAM)GetStockObject(DEFAULT_GUI_FONT), FALSE);
            /* Repeated UTF-16 surrogate pairs U+1F600 (0xD83D 0xDE00) */
            WCHAR surr[33];
            for (int i = 0; i < 16; i++) { surr[i * 2] = 0xD83D; surr[i * 2 + 1] = 0xDE00; }
            surr[32] = 0;
            SendMessageW(ed, WM_SETTEXT, 0, (LPARAM)surr);
            int splits = 0, bad_recon = 0;
            for (int w = 4; w <= 36; w += 2) {
                MoveWindow(ed, 0, 0, w, 80, TRUE);
                int lc = (int)SendMessageW(ed, EM_GETLINECOUNT, 0, 0);
                WCHAR recon[64];
                int rpos = 0;
                for (int l = 0; l < lc; l++) {
                    WCHAR line[64];
                    *(WORD *)line = 63;
                    int got = (int)SendMessageW(ed, EM_GETLINE, (WPARAM)l, (LPARAM)line);
                    if (got > 0 && (line[0] & 0xFC00) == 0xDC00) splits++;
                    if (got > 0 && (line[got - 1] & 0xFC00) == 0xD800) splits++;
                    if (rpos + got < 64) { memcpy(recon + rpos, line, (size_t)got * sizeof(WCHAR)); rpos += got; }
                }
                recon[rpos] = 0;
                if (wcscmp(recon, surr) != 0) bad_recon++;
            }
            CHECK(splits == 0, "R1-2: soft-wrap split %d UTF-16 surrogate pairs across lines", splits);
            CHECK(bad_recon == 0, "R1-2: surrogate pair reconstruction failed on %d widths", bad_recon);
            DestroyWindow(ed);
        }
    }

    /* R1-3a: DS_SETFONT with point == 0x7FFF and empty face L"" uses DEFAULT_GUI_FONT (matches MapDialogRect) */
    static BYTE t_7fff[512];
    const DLGTEMPLATE *dt_7fff = build_page_tmpl(t_7fff, sizeof t_7fff,
        200, 120, 0x7FFF, L"", 0x0082, 0, 5, 5, 50, 12, 703);
    PROPSHEETPAGEW p7;
    memset(&p7, 0, sizeof p7);
    p7.dwSize = sizeof p7;
    p7.dwFlags = PSP_DLGINDIRECT | PSP_HIDEHEADER;
    p7.pResource = dt_7fff;
    p7.pfnDlgProc = noop_dlg_proc;
    PROPSHEETHEADERW h7;
    memset(&h7, 0, sizeof h7);
    h7.dwSize = sizeof h7;
    h7.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS | PSH_WIZARD97;
    h7.nPages = 1;
    h7.ppsp = &p7;
    sheet = (HWND)PropertySheetW(&h7);
    CHECK(sheet != NULL, "R1-3a 0x7FFF empty-face sheet creation failed");
    if (sheet) {
        HWND p0 = (HWND)SendMessageW(sheet, PSM_GETCURRENTPAGEHWND, 0, 0);
        CHECK(p0 != NULL, "R1-3a page0 missing");
        if (p0) {
            RECT p0c, exp = { 0, 0, 200, 120 };
            GetClientRect(p0, &p0c);
            MapDialogRect(p0, &exp);
            CHECK(p0c.right == exp.right && p0c.bottom == exp.bottom,
                  "R1-3a: 0x7FFF empty-face page size (%ldx%ld) != MapDialogRect (%ldx%ld)",
                  (long)p0c.right, (long)p0c.bottom, (long)exp.right, (long)exp.bottom);
        }
        DestroyWindow(sheet);
    }

    /* R1-3b: Unterminated DS_SETFONT face string abutting PAGE_NOACCESS does not crash or hang */
    BYTE *guard = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(guard != NULL, "R1-3b VirtualAlloc failed");
    if (guard) {
        DWORD old_prot = 0;
        VirtualProtect(guard + 4096, 4096, PAGE_NOACCESS, &old_prot);
        /* Place DLGTEMPLATE (18B) + menu(2B)+cls(2B)+title(2B)+point(2B)+unterminated face(6B) = 32B right before guard */
        BYTE *tp = guard + 4096 - 32;
        memset(tp, 0, 32);
        DLGTEMPLATE *t = (DLGTEMPLATE *)tp;
        t->style = WS_CHILD | DS_SETFONT;
        t->cx = 100; t->cy = 60;
        WORD *pw = (WORD *)(t + 1);
        pw[0] = 0; pw[1] = 0; pw[2] = 0; /* menu, cls, title */
        pw[3] = 8;                        /* point */
        pw[4] = L'A'; pw[5] = L'B'; pw[6] = L'C'; /* unterminated, hits PAGE_NOACCESS at guard+4096 */

        PROPSHEETPAGEW pb;
        memset(&pb, 0, sizeof pb);
        pb.dwSize = sizeof pb;
        pb.dwFlags = PSP_DLGINDIRECT;
        pb.pResource = t;
        pb.pfnDlgProc = noop_dlg_proc;
        PROPSHEETHEADERW hb;
        memset(&hb, 0, sizeof hb);
        hb.dwSize = sizeof hb;
        hb.dwFlags = PSH_PROPSHEETPAGE | PSH_MODELESS;
        hb.nPages = 1;
        hb.ppsp = &pb;
        HWND bad_sheet = (HWND)PropertySheetW(&hb);
        /* Must fail cleanly (or return empty/closed sheet) without faulting */
        if (bad_sheet && IsWindow(bad_sheet)) DestroyWindow(bad_sheet);
        CHECK(1, "R1-3b survived unterminated face string before PAGE_NOACCESS");
        VirtualFree(guard, 0, MEM_RELEASE);
    }
}

int main(void)
{
    InitCommonControls();

    HWND host = CreateWindowExW(0, L"Static", L"host", WS_OVERLAPPEDWINDOW,
        0, 0, 500, 300, NULL, NULL, NULL, NULL);
    CHECK(host != NULL, "host window creation failed");

    test_dxw1_watermark();
    test_dxw2_dlu_and_header_height();
    test_dxw7_icon();
    if (host) {
        test_dxw3_wordwrap(host);
        test_dxw5_and_dxw6_vscroll_pgdn(host);
    }
    test_dxw4_parentdc_clip();
    test_r1_review_regressions(host);
    if (host) DestroyWindow(host);

    if (g_fails == 0) {
        printf("TEST_DXSETUP_DLG_1440 OK\n");
        return 0;
    }
    printf("TEST_DXSETUP_DLG_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
