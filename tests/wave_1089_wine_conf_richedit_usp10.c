/* Wave 1089: Wine conformance riched20:editor against Windows 11 26100 (src/richedit.cpp, src/richedit_rtf.cpp):
 *  - CHARFORMAT2A/W are the C++ SDK layout: wWeight at offset 60 / 92 (mingw's C header has it 2 bytes earlier)
 *  - bUnderlineType is kept apart from CFE_UNDERLINE; sStyle reads 0
 *  - the same empty EM_SETSEL / EM_EXSETSEL again keeps the insertion format (moving away forgets it)
 *  - SCF_ALL is undoable and sets EM_GETMODIFY even on an empty control; EM_SETPARAFORMAT does not; EM_STREAMIN does
 *  - EM_SETTEXTMODE: E_INVALIDARG for exclusive pairs, E_UNEXPECTED with text; plain text refuses SCF_SELECTION
 *  - EM_SETUNDOLIMIT(-1) is 100; EM_GETOPTIONS from the creation style (WS_[VH]SCROLL -> ECO_AUTO[VH]SCROLL), not
 *    from later SetWindowLong; copying to the end does not copy the final paragraph mark
 *  - Enter is taken at WM_KEYDOWN, WM_CHAR '\r' inserts nothing; dialog mode asks the creation parent (DM_GETDEFID,
 *    WM_NEXTDLGCTL sent) even after SetParent(NULL)
 *  - undo: focus loss ends the typing group, Backspace joins it
 *  - EN_CHANGE masks ENM_CHANGE while the parent handles it; no EN_UPDATE while hidden; WM_SETTEXT that moves the
 *    selection sends EN_SELCHANGE (text not modified); notifications keep going to the creation-time owner
 *  - RTF \pard resets to RTF defaults (PFA_LEFT in an ES_CENTER control); WM_SETFONT(NULL) is the System font */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <richedit.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

static int getdefid, nextdlgctl, en_change, en_update, selchange, mask_in_change = -1, modified_in_selchange = -1;
static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case DM_GETDEFID: getdefid++; return MAKELONG(100, DC_HASDEFID);
    case WM_NEXTDLGCTL: nextdlgctl++; return 0;
    case WM_COMMAND:
        if (HIWORD(wp) == EN_CHANGE) { en_change++; mask_in_change = (int)SendMessageA((HWND)lp, EM_GETEVENTMASK, 0, 0); }
        if (HIWORD(wp) == EN_UPDATE) en_update++;
        return 0;
    case WM_NOTIFY: {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == EN_SELCHANGE) { selchange++; modified_in_selchange = (int)SendMessageA(nm->hwndFrom, EM_GETMODIFY, 0, 0); }
        if (nm->code == EN_MSGFILTER) return ((MSGFILTER *)lp)->wParam == VK_RIGHT;   /* swallow VK_RIGHT */
        return 0;
    }
    }
    return DefWindowProcA(h, m, wp, lp);
}

static HWND parent;
static HWND make(DWORD style, HWND p) { return CreateWindowExA(0, "RichEdit20A", NULL, style, 0, 0, 200, 60, p, NULL, NULL, NULL); }
static void text(HWND h, char *buf, int n) { buf[0] = 0; SendMessageA(h, WM_GETTEXT, n, (LPARAM)buf); }
static void cf_get(HWND h, WPARAM flags, CHARFORMAT2A *cf) { memset(cf, 0, sizeof *cf); cf->cbSize = sizeof *cf; SendMessageA(h, EM_GETCHARFORMAT, flags, (LPARAM)cf); }

static void test_charformat_layout(void)
{
    HWND h = make(WS_POPUP | ES_MULTILINE, NULL);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"winenewi");
    SendMessageA(h, EM_SETSEL, 2, 6);
    /* CHARFORMAT2A: 84 bytes, wWeight at 60; CHARFORMAT2W: 116 bytes, wWeight at 92 */
    static const struct { UINT size, off; } layouts[] = { { 84, 60 }, { 116, 92 } };
    for (int i = 0; i < 2; i++) {
        BYTE b[116] = { 0 };
        UINT cb = layouts[i].size; DWORD mask = CFM_WEIGHT; WORD w = 100;
        memcpy(b, &cb, 4); memcpy(b + 4, &mask, 4); memcpy(b + layouts[i].off, &w, 2);
        CHECK(SendMessageW(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)b) == 1, "[%d] set weight", i);
        memset(b, 0, sizeof b); memcpy(b, &cb, 4);
        SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)b);
        memcpy(&w, b + layouts[i].off, 2);
        CHECK(w == 100, "[%d] wWeight at %u: %u", i, layouts[i].off, w);
        memcpy(&w, b + layouts[i].off - 2, 2);
        CHECK(w == 0, "[%d] the padding before wWeight stays untouched: %u", i, w);
    }
    /* bUnderlineType (offset 80 in both layouts) apart from CFE_UNDERLINE; sStyle 0 */
    CHARFORMAT2A cf;
    SendMessageA(h, EM_SETSEL, 0, -1);
    cf_get(h, SCF_SELECTION, &cf);
    CHECK(!(cf.dwEffects & CFE_UNDERLINE) && cf.bUnderlineType == CFU_UNDERLINE && cf.sStyle == 0, "defaults ul %u style %d", cf.bUnderlineType, cf.sStyle);
    cf.dwMask = CFM_UNDERLINETYPE | CFM_UNDERLINE; cf.bUnderlineType = CFU_UNDERLINEDOUBLE; cf.dwEffects = 0;
    SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    cf_get(h, SCF_SELECTION, &cf);
    CHECK(!(cf.dwEffects & CFE_UNDERLINE) && cf.bUnderlineType == CFU_UNDERLINEDOUBLE, "explicit clear keeps type %u", cf.bUnderlineType);
    cf.dwMask = CFM_UNDERLINETYPE; cf.bUnderlineType = CFU_UNDERLINENONE;
    SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    cf_get(h, SCF_SELECTION, &cf);
    CHECK(!(cf.dwEffects & CFE_UNDERLINE) && cf.bUnderlineType == CFU_UNDERLINENONE, "none %u", cf.bUnderlineType);
    DestroyWindow(h);
}

static void test_insert_format(void)
{
    HWND h = make(WS_POPUP | ES_MULTILINE, NULL);
    CHARFORMAT2A cf;
    for (int move = 0; move < 2; move++) {
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"wine");
        SendMessageA(h, EM_SETSEL, 2, 2);
        memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf; cf.dwMask = CFM_BOLD; cf.dwEffects = CFE_BOLD;
        SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        if (move) SendMessageA(h, EM_SETSEL, 3, 3);
        CHARRANGE cr = { 2, 2 };
        SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr);
        SendMessageA(h, EM_REPLACESEL, 0, (LPARAM)"newi");
        SendMessageA(h, EM_SETSEL, 2, 6);
        cf_get(h, SCF_SELECTION, &cf);
        CHECK((!(cf.dwEffects & CFE_BOLD)) == move, "move=%d: bold %lu", move, cf.dwEffects & CFE_BOLD);
    }
    DestroyWindow(h);
}

static void test_modify_undo(void)
{
    HWND h = make(WS_POPUP | ES_MULTILINE, NULL);
    CHARFORMAT2A cf;
    cf_get(h, SCF_DEFAULT, &cf);
    cf.dwMask |= CFM_ITALIC; cf.dwEffects ^= CFE_ITALIC;
    CHECK(SendMessageA(h, EM_SETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf) == 1, "SCF_DEFAULT");
    CHECK(!SendMessageA(h, EM_CANUNDO, 0, 0) && !SendMessageA(h, EM_GETMODIFY, 0, 0), "SCF_DEFAULT is neither undoable nor a change");
    CHECK(SendMessageA(h, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf) == 1, "SCF_ALL");
    CHECK(SendMessageA(h, EM_CANUNDO, 0, 0) == TRUE, "SCF_ALL on an empty control is undoable");
    CHECK(SendMessageA(h, EM_GETMODIFY, 0, 0) == -1, "SCF_ALL sets the modify flag");
    /* EM_SETPARAFORMAT leaves it */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"abc");
    PARAFORMAT2 pf = { sizeof pf };
    pf.dwMask = PFM_ALIGNMENT; pf.wAlignment = PFA_RIGHT;
    CHECK(SendMessageA(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf) != 0, "EM_SETPARAFORMAT");
    CHECK(SendMessageA(h, EM_GETMODIFY, 0, 0) == 0, "EM_SETPARAFORMAT does not modify");
    /* EM_SETUNDOLIMIT: negative is the default */
    CHECK(SendMessageA(h, EM_SETUNDOLIMIT, (WPARAM)-1, 0) == 100, "undo limit -1");
    CHECK(SendMessageA(h, EM_SETUNDOLIMIT, 5, 0) == 5, "undo limit 5");
    /* typing: focus loss ends the group, Backspace joins it */
    char buf[64];
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
    SendMessageA(h, EM_EMPTYUNDOBUFFER, 0, 0);
    for (const char *p = "one"; *p; p++) SendMessageA(h, WM_CHAR, *p, 1);
    SendMessageA(h, WM_KILLFOCUS, 0, 0);
    SendMessageA(h, WM_SETFOCUS, 0, 0);
    for (const char *p = " two"; *p; p++) SendMessageA(h, WM_CHAR, *p, 1);
    SendMessageA(h, EM_UNDO, 0, 0);
    text(h, buf, sizeof buf);
    CHECK(!strcmp(buf, "one"), "undo after focus change: '%s'", buf);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
    SendMessageA(h, EM_EMPTYUNDOBUFFER, 0, 0);
    for (const char *p = "twx"; *p; p++) SendMessageA(h, WM_CHAR, *p, 1);
    SendMessageA(h, WM_KEYDOWN, VK_BACK, 1);
    SendMessageA(h, WM_CHAR, 'o', 1);
    SendMessageA(h, EM_UNDO, 0, 0);
    text(h, buf, sizeof buf);
    CHECK(!strcmp(buf, ""), "Backspace joins the typing group: '%s'", buf);
    /* the Delete key stays a step of its own */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"abcd");
    SendMessageA(h, EM_SETSEL, 1, 1);
    SendMessageA(h, WM_KEYDOWN, VK_DELETE, 1);
    SendMessageA(h, WM_KEYDOWN, VK_DELETE, 1);
    SendMessageA(h, EM_UNDO, 0, 0);
    text(h, buf, sizeof buf);
    CHECK(!strcmp(buf, "acd"), "Delete undo step: '%s'", buf);
    DestroyWindow(h);
}

static DWORD CALLBACK read_cb(DWORD_PTR cookie, BYTE *buf, LONG cb, LONG *got)
{
    const char **p = (const char **)cookie;
    LONG n = (LONG)strlen(*p);
    if (n > cb) n = cb;
    memcpy(buf, *p, (size_t)n); *p += n; *got = n;
    return 0;
}

static void test_stream_rtf(void)
{
    HWND h = make(WS_POPUP | ES_MULTILINE, NULL);
    const char *src = "streamed";
    EDITSTREAM es = { (DWORD_PTR)&src, 0, read_cb };
    SendMessageA(h, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
    CHECK(SendMessageA(h, EM_GETMODIFY, 0, 0) != 0, "EM_STREAMIN marks modified");
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"x");
    CHECK(SendMessageA(h, EM_GETMODIFY, 0, 0) == 0, "WM_SETTEXT does not");
    DestroyWindow(h);
    /* \pard: RTF defaults, not the control's ES_CENTER */
    h = make(WS_POPUP | ES_MULTILINE | ES_CENTER, NULL);
    src = "{\\rtf1\\ansi{\\fonttbl{\\f0 System;}}\\pard\\f0 TestSomeText\\par}";
    es.dwCookie = (DWORD_PTR)&src;
    SendMessageA(h, EM_STREAMIN, SF_RTF, (LPARAM)&es);
    SendMessageA(h, EM_SETSEL, 0, -1);
    PARAFORMAT2 pf = { sizeof pf };
    SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == PFA_LEFT, "\\pard alignment %u", pf.wAlignment);
    /* WM_SETFONT(NULL) */
    CHARFORMAT2A cf;
    SendMessageA(h, WM_SETFONT, 0, TRUE);
    cf_get(h, SCF_DEFAULT, &cf);
    CHECK(!strcmp(cf.szFaceName, "System"), "WM_SETFONT(NULL) face '%s'", cf.szFaceName);
    DestroyWindow(h);
}

static void test_text_mode_options(void)
{
    HWND h = make(WS_POPUP | ES_MULTILINE, NULL);
    CHECK(SendMessageA(h, EM_SETTEXTMODE, TM_PLAINTEXT | TM_RICHTEXT, 0) == E_INVALIDARG, "exclusive modes");
    CHECK(SendMessageA(h, EM_SETTEXTMODE, TM_SINGLELEVELUNDO | TM_MULTILEVELUNDO, 0) == E_INVALIDARG, "exclusive undo modes");
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"wine");
    CHECK(SendMessageA(h, EM_SETTEXTMODE, TM_PLAINTEXT, 0) == E_UNEXPECTED, "mode change with text");
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
    CHECK(SendMessageA(h, EM_SETTEXTMODE, TM_PLAINTEXT, 0) == 0, "plain text mode");
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"Is Wine an emulator?");
    SendMessageA(h, EM_SETSEL, 3, 7);
    CHARFORMAT2A cf;
    cf_get(h, SCF_DEFAULT, &cf);
    cf.dwMask |= CFM_BOLD; cf.dwEffects ^= CFE_BOLD;
    CHECK(SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf) == 0, "plain text SCF_SELECTION");
    CHECK(SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION | SCF_WORD, (LPARAM)&cf) == 0, "plain text SCF_WORD");
    CHECK(SendMessageA(h, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf) == 1, "plain text SCF_ALL");
    DestroyWindow(h);

    /* options: WS_[VH]SCROLL give ECO_AUTO[VH]SCROLL without the ES_ styles; SetWindowLong does not change them */
    h = make(WS_POPUP | ES_MULTILINE | WS_VSCROLL | WS_HSCROLL, NULL);
    CHECK(SendMessageA(h, EM_GETOPTIONS, 0, 0) == (ECO_AUTOVSCROLL | ECO_AUTOHSCROLL), "options %lx", (long)SendMessageA(h, EM_GETOPTIONS, 0, 0));
    CHECK(!(GetWindowLongA(h, GWL_STYLE) & (ES_AUTOVSCROLL | ES_AUTOHSCROLL)), "style untouched");
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"text");
    SendMessageA(h, EM_SETOPTIONS, ECOOP_SET, ECO_READONLY);
    DWORD st = GetWindowLongA(h, GWL_STYLE);
    CHECK(st & ES_READONLY, "EM_SETOPTIONS sets the style");
    SetWindowLongA(h, GWL_STYLE, st & ~ES_READONLY);
    CHECK(SendMessageA(h, EM_GETOPTIONS, 0, 0) & ECO_READONLY, "SetWindowLong does not clear ECO_READONLY");
    SendMessageA(h, EM_SETSEL, 0, 0);
    SendMessageA(h, WM_CHAR, 'a', 1);
    char buf[32];
    text(h, buf, sizeof buf);
    CHECK(!strcmp(buf, "text"), "still read-only: '%s'", buf);
    SetWindowLongA(h, GWL_STYLE, st | ES_NOHIDESEL | ES_SAVESEL);
    CHECK(SendMessageA(h, EM_GETOPTIONS, 0, 0) == ECO_READONLY, "SetWindowLong does not add options");
    SendMessageA(h, EM_SETREADONLY, FALSE, 0);
    CHECK(!(SendMessageA(h, EM_GETOPTIONS, 0, 0) & ECO_READONLY), "EM_SETREADONLY clears the option");
    DestroyWindow(h);
}

static void test_copy(void)
{
    HWND h = make(WS_POPUP | ES_MULTILINE, NULL);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"Stayin' alive");
    SendMessageA(h, EM_SETSEL, 8, -1);
    SendMessageA(h, WM_COPY, 0, 0);
    if (OpenClipboard(NULL)) {
        HANDLE g = GetClipboardData(CF_UNICODETEXT);
        const WCHAR *s = g ? GlobalLock(g) : NULL;
        CHECK(s && !lstrcmpW(s, L"alive"), "copied '%ls'", s ? s : L"(none)");
        if (s) GlobalUnlock(g);
        CloseClipboard();
    } else CHECK(0, "OpenClipboard %lu", GetLastError());
    DestroyWindow(h);
}

static void test_enter_dialog(void)
{
    char buf[32];
    HWND h = make(WS_POPUP | ES_MULTILINE, NULL);
    SendMessageW(h, WM_CHAR, 'T', 0);
    SendMessageW(h, WM_CHAR, '\r', 0);
    SendMessageW(h, WM_CHAR, '\n', 0);
    text(h, buf, sizeof buf);
    CHECK(!strcmp(buf, "T"), "WM_CHAR CR/LF insert nothing: '%s'", buf);
    CHECK(SendMessageA(h, WM_KEYDOWN, VK_RETURN, 0x1c0001) == 0, "VK_RETURN");
    text(h, buf, sizeof buf);
    CHECK(!strcmp(buf, "T\r\n"), "VK_RETURN inserts a paragraph: '%s'", buf);
    CHECK(SendMessageA(h, EM_GETLINECOUNT, 0, 0) == 2, "lines");
    DestroyWindow(h);

    /* dialog mode: Enter asks the creation parent for its default button, Tab sends WM_NEXTDLGCTL */
    MSG msg = { 0 };
    h = make(WS_POPUP | ES_MULTILINE, parent);
    SendMessageA(h, WM_GETDLGCODE, 0, (LPARAM)&msg);
    getdefid = nextdlgctl = 0;
    SendMessageA(h, WM_KEYDOWN, VK_RETURN, 0x1c0001);
    CHECK(getdefid == 1 && nextdlgctl == 0, "Enter: DM_GETDEFID %d WM_NEXTDLGCTL %d (no button)", getdefid, nextdlgctl);
    CHECK(SendMessageA(h, EM_GETLINECOUNT, 0, 0) == 1, "no line break in dialog mode");
    HWND button = CreateWindowA("BUTTON", "OK", WS_CHILD | BS_PUSHBUTTON, 0, 0, 50, 20, parent, (HMENU)100, NULL, NULL);
    getdefid = nextdlgctl = 0;
    SendMessageA(h, WM_KEYDOWN, VK_RETURN, 0x1c0001);
    CHECK(getdefid == 1 && nextdlgctl == 1, "Enter with a default button: %d %d", getdefid, nextdlgctl);
    nextdlgctl = 0;
    SendMessageA(h, WM_KEYDOWN, VK_TAB, 0xf0001);
    CHECK(nextdlgctl == 1, "Tab sends WM_NEXTDLGCTL: %d", nextdlgctl);
    SetWindowLongA(h, GWL_STYLE, GetWindowLongA(h, GWL_STYLE) & ~WS_POPUP);
    SetParent(h, NULL);
    getdefid = 0;
    SendMessageA(h, WM_KEYDOWN, VK_RETURN, 0x1c0001);
    CHECK(getdefid == 1, "after SetParent(NULL) the creation parent is still asked: %d", getdefid);
    MSG m;
    while (PeekMessageA(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&m);   /* the posted VK_RETURN to the button */
    DestroyWindow(button);
    DestroyWindow(h);
}

static void test_notifications(void)
{
    HWND h = make(WS_POPUP | WS_VISIBLE | ES_MULTILINE, parent);
    SendMessageA(h, EM_SETEVENTMASK, 0, ENM_CHANGE | ENM_UPDATE);
    en_change = en_update = 0; mask_in_change = -1;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"foo bar\n");
    CHECK(en_change == 1 && mask_in_change == ENM_UPDATE, "EN_CHANGE %d, mask during it %x", en_change, mask_in_change);
    CHECK(SendMessageA(h, EM_GETEVENTMASK, 0, 0) == (ENM_CHANGE | ENM_UPDATE), "mask restored");
    DWORD st = GetWindowLongA(h, GWL_STYLE);
    SetWindowLongA(h, GWL_STYLE, st & ~WS_VISIBLE);
    en_update = 0;
    SendMessageA(h, EM_REPLACESEL, 0, (LPARAM)"x");
    CHECK(en_update == 0, "no EN_UPDATE while hidden: %d", en_update);
    SetWindowLongA(h, GWL_STYLE, st);
    SendMessageA(h, EM_REPLACESEL, 0, (LPARAM)"y");
    CHECK(en_update == 1, "EN_UPDATE when visible: %d", en_update);
    /* WM_SETTEXT moving the selection back to 0 sends EN_SELCHANGE, with the modify flag already clear */
    SendMessageA(h, EM_SETEVENTMASK, 0, ENM_SELCHANGE);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"sometext");
    selchange = 0;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"sometext");
    CHECK(selchange == 0, "selection already at 0: %d", selchange);
    SendMessageA(h, EM_SETSEL, 4, 4);
    SendMessageA(h, EM_REPLACESEL, 0, (LPARAM)"z");   /* modified */
    selchange = 0; modified_in_selchange = -1;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"sometext");
    CHECK(selchange == 1 && modified_in_selchange == 0, "EN_SELCHANGE %d modified %d", selchange, modified_in_selchange);
    /* EN_MSGFILTER keeps going to the owner the control was created with */
    SendMessageA(h, EM_SETEVENTMASK, 0, ENM_KEYEVENTS);
    SendMessageA(h, EM_SETSEL, 1, 1);
    SetWindowLongPtrA(h, GWLP_HWNDPARENT, 0);
    SendMessageA(h, WM_KEYDOWN, VK_RIGHT, 0);
    DWORD s = 0, e = 0;
    SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
    CHECK(s == 1 && e == 1, "filtered after the owner change: %lu,%lu", s, e);
    DestroyWindow(h);
}

int main(void)
{
    if (!LoadLibraryA("riched20.dll")) { printf("FAIL: riched20 %lu\n", GetLastError()); return 1; }
    WNDCLASSA wc = { 0, parent_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, "Wave1089Parent" };
    RegisterClassA(&wc);
    parent = CreateWindowA("Wave1089Parent", NULL, WS_OVERLAPPEDWINDOW, 0, 0, 300, 200, NULL, NULL, NULL, NULL);
    test_charformat_layout();
    test_insert_format();
    test_modify_undo();
    test_stream_rtf();
    test_text_mode_options();
    test_copy();
    test_enter_dialog();
    test_notifications();
    DestroyWindow(parent);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("WAVE_1089 OK\n");
    return 0;
}
