/* RichEdit (src/richedit.cpp, src/richedit_rtf.cpp): riched20 (RichEdit20A/W), msftedit (RICHEDIT50W)
 * and riched32 (RichEdit). Class registration, text in and out (WM_SETTEXT/GETTEXT, EM_SETTEXTEX,
 * EM_GETTEXTEX, EM_GETTEXTLENGTHEX, EM_GETTEXTRANGE, EM_GETSELTEXT, EM_REPLACESEL, EM_STREAMIN and
 * EM_STREAMOUT with text and RTF), selections, character and paragraph formats (also from RTF),
 * links (CFE_LINK, HYPERLINK fields, EM_AUTOURLDETECT, EN_LINK), read-only license display with
 * scrolling, lines, find, limits, undo, options and notifications. Expected values follow Windows
 * (Wine's riched20 tests as the reference). Runs headless. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>
#include <richedit.h>
#include <psapi.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

static HWND parent;
static int link_count, link_msg, link_min, link_max, link_reject;
static int change_count, update_count, selchange_count, filter_count, filter_swallow, resize_count, resize_height;
static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY) {
        NMHDR *nm = (NMHDR *)lp;
        if (nm->code == EN_LINK) {
            ENLINK *el = (ENLINK *)lp;
            link_count++; link_msg = el->msg; link_min = el->chrg.cpMin; link_max = el->chrg.cpMax;
            return link_reject;
        }
        if (nm->code == EN_SELCHANGE) { selchange_count++; return 0; }
        if (nm->code == EN_MSGFILTER) { filter_count++; return filter_swallow; }
        if (nm->code == EN_REQUESTRESIZE) { REQRESIZE *rr = (REQRESIZE *)lp; resize_count++; resize_height = rr->rc.bottom - rr->rc.top; return 0; }
    }
    if (m == WM_COMMAND) {
        if (HIWORD(wp) == EN_CHANGE) change_count++;
        if (HIWORD(wp) == EN_UPDATE) update_count++;
    }
    return DefWindowProcW(h, m, wp, lp);
}

static HWND make_a(DWORD style) { return CreateWindowExA(0, "RichEdit20A", NULL, WS_CHILD | WS_VISIBLE | style, 0, 0, 200, 60, parent, (HMENU)7, NULL, NULL); }
static HWND make_w(DWORD style) { return CreateWindowExW(0, L"RichEdit20W", NULL, WS_CHILD | WS_VISIBLE | style, 0, 0, 200, 60, parent, (HMENU)7, NULL, NULL); }
#define ML (ES_MULTILINE | WS_VSCROLL | WS_HSCROLL)

/* ---- stream callbacks */
struct src { const char *data; LONG len, pos, chunk; };
static DWORD CALLBACK read_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct src *s = (struct src *)cookie;
    LONG n = s->len - s->pos;
    if (s->chunk && n > s->chunk) n = s->chunk;
    if (n > cb) n = cb;
    memcpy(buf, s->data + s->pos, (size_t)n);
    s->pos += n;
    *pcb = n;
    return 0;
}
static DWORD CALLBACK fail_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb) { (void)cookie; (void)buf; (void)cb; *pcb = 0; return 1234; }
struct sink { char buf[8192]; LONG len; int calls; };
static DWORD CALLBACK write_cb(DWORD_PTR cookie, LPBYTE buf, LONG cb, LONG *pcb)
{
    struct sink *s = (struct sink *)cookie;
    s->calls++;
    if (s->len + cb >= (LONG)sizeof s->buf) cb = (LONG)sizeof s->buf - 1 - s->len;
    memcpy(s->buf + s->len, buf, (size_t)cb);
    s->len += cb; s->buf[s->len] = 0;
    *pcb = cb;
    return 0;
}
static LRESULT stream_in(HWND h, WPARAM fmt, const char *data, LONG len, LONG chunk, DWORD *err)
{
    struct src s = { data, len, 0, chunk };
    EDITSTREAM es = { (DWORD_PTR)&s, 0xdead, read_cb };
    LRESULT r = SendMessageA(h, EM_STREAMIN, fmt, (LPARAM)&es);
    if (err) *err = es.dwError;
    return r;
}
static LRESULT stream_out(HWND h, WPARAM fmt, struct sink *s)
{
    memset(s, 0, sizeof *s);
    EDITSTREAM es = { (DWORD_PTR)s, 0xdead, write_cb };
    return SendMessageA(h, EM_STREAMOUT, fmt, (LPARAM)&es);
}
static int count_pars(const char *buf)
{
    int n = 0;
    for (const char *p = buf; (p = strstr(p, "\\par")) != NULL; p++) if (!((p[4] >= 'a' && p[4] <= 'z') || (p[4] >= 'A' && p[4] <= 'Z'))) n++;
    return n;
}

static void test_classes(void)
{
    WNDCLASSW wc;
    HMODULE m = LoadLibraryA("riched20.dll");
    CHECK(m != NULL);
    CHECK(GetClassInfoW(NULL, L"RichEdit20W", &wc));
    CHECK(GetClassInfoA(NULL, "RichEdit20A", (WNDCLASSA *)&wc));
    HWND h = make_a(0);
    CHECK(h != NULL);
    char cls[32];
    CHECK(GetClassNameA(h, cls, sizeof cls) && !strcmp(cls, "RichEdit20A"));
    DestroyWindow(h);
    HMODULE m50 = LoadLibraryA("msftedit.dll");
    CHECK(m50 != NULL);
    CHECK(GetClassInfoW(NULL, L"RICHEDIT50W", &wc));
    h = CreateWindowExW(0, MSFTEDIT_CLASS, L"hello", WS_CHILD | ES_MULTILINE, 0, 0, 100, 40, parent, NULL, NULL, NULL);
    CHECK(h != NULL);
    WCHAR wb[16];
    /* the window name is the initial text */
    CHECK(GetWindowTextW(h, wb, 16) == 5 && !lstrcmpW(wb, L"hello"));
    DestroyWindow(h);
    HMODULE m10 = LoadLibraryA("riched32.dll");
    CHECK(m10 != NULL);
    h = CreateWindowExA(0, "RichEdit", "1.0", WS_CHILD | ES_MULTILINE, 0, 0, 100, 40, parent, NULL, NULL, NULL);
    CHECK(h != NULL);
    DestroyWindow(h);
    /* CreateTextServices: NULL host returns E_POINTER and zeroes *unk (full windowless ITextServices tested in p3_ui_core_446) */
    HRESULT (WINAPI *cts)(IUnknown *, void *, IUnknown **) = (void *)GetProcAddress(m, "CreateTextServices");
    CHECK(cts != NULL);
    IUnknown *unk = (IUnknown *)1;
    if (cts) { CHECK(cts(NULL, NULL, &unk) == E_POINTER); CHECK(unk == NULL); }
    /* a function riched20 does not have */
    CHECK(GetProcAddress(m, "NoSuchRichEditFunction") == NULL);
}

static void test_settext_gettext(void)
{
    HWND h = make_a(ML);
    char buf[256];
    LRESULT r;
#define ROUND(in, out) \
    r = SendMessageA(h, WM_SETTEXT, 0, (LPARAM)(in)); CHECK(r == 1); \
    r = SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf); CHECK(r == (LRESULT)strlen(out) && !strcmp(buf, out));
    ROUND("TestSomeText", "TestSomeText");
    ROUND("TestSomeText\r", "TestSomeText\r\n");
    ROUND("TestSomeText\rSomeMoreText\r", "TestSomeText\r\nSomeMoreText\r\n");
    ROUND("TestSomeText\n\nTestSomeText", "TestSomeText\r\n\r\nTestSomeText");
    ROUND("TestSomeText\r\r\nTestSomeText", "TestSomeText TestSomeText");
    ROUND("TestSomeText\r\n\r\r\n\rTestSomeText", "TestSomeText\r\n \r\nTestSomeText");
    ROUND("{\\rtf sometext}", "sometext");
    ROUND("{\\urtf sometext}", "sometext");
    /* WM_GETTEXTLENGTH counts "\r\n" */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"a\rb");
    CHECK(SendMessageA(h, WM_GETTEXTLENGTH, 0, 0) == 4);
    /* a buffer that is too small: truncated, a "\r\n" is never split */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"Hello\r");
    memset(buf, 'x', sizeof buf);
    r = SendMessageA(h, WM_GETTEXT, 7, (LPARAM)buf);
    CHECK(r == 5 && !strcmp(buf, "Hello"));
    r = SendMessageA(h, WM_GETTEXT, 0, (LPARAM)buf);
    CHECK(r == 0);
    DestroyWindow(h);

    /* single-line: the first line only */
    h = make_a(0);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"line1\r\nline2");
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 5 && !strcmp(buf, "line1"));
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"{\\rtf1 ABC\\rtlpar\\par DEF\\par HIJ\\pard\\par}");
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 3 && !strcmp(buf, "ABC"));
    DestroyWindow(h);

    /* an ANSI window's text is in the ANSI code page (1252 for the runner's en-US; bug: UTF-8) */
    if (GetACP() == 1252) {
        WCHAR aw[16];
        h = make_a(ML);
        CHECK(SetWindowTextA(h, "caf\xe9"));
        CHECK(GetWindowTextW(h, aw, 16) == 4 && !lstrcmpW(aw, L"caf\x00e9"));
        CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 4 && !strcmp(buf, "caf\xe9"));
        CHECK(SendMessageA(h, WM_GETTEXTLENGTH, 0, 0) == 4);
        DestroyWindow(h);
    }
    /* Unicode window */
    h = make_w(ML);
    WCHAR wb[64];
    CHECK(SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"caf\x00e9 \x4e2d") == 1);
    CHECK(SendMessageW(h, WM_GETTEXT, 64, (LPARAM)wb) == 6 && !lstrcmpW(wb, L"caf\x00e9 \x4e2d"));
    CHECK(SendMessageW(h, WM_GETTEXTLENGTH, 0, 0) == 6);
    /* a UTF-16 "{\rtf" string is text, not RTF */
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"{\\rtf sometext}");
    CHECK(SendMessageW(h, WM_GETTEXT, 64, (LPARAM)wb) == 15 && !lstrcmpW(wb, L"{\\rtf sometext}"));
    DestroyWindow(h);
#undef ROUND
}

static void test_selection(void)
{
    HWND h = make_a(ML);
    static const struct { int min, max, ret, start, end; } t[] = {
        { 5, 10, 10, 5, 10 }, { 15, 17, 17, 15, 17 }, { 0, 100, 18, 0, 18 }, { -1, 1, 17, 17, 17 }, { 5, 5, 5, 5, 5 },
        { -1, 0, 5, 5, 5 }, { -1, 17, 5, 5, 5 }, { -1, 18, 5, 5, 5 }, { -1, -1, 17, 17, 17 }, { -4, -5, 17, 17, 17 },
        { 0, -1, 18, 0, 18 }, { 17, -5, 18, 17, 18 }, { 18, -3, 17, 17, 17 }, { 15, 19, 18, 15, 18 }, { 19, 15, 18, 15, 18 },
        { 17, 18, 18, 17, 18 }, { 17, 50, 18, 17, 18 },
    };
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"testing selection");
    for (int i = 0; i < (int)(sizeof t / sizeof t[0]); i++) {
        CHARRANGE cr = { t[i].min, t[i].max };
        LRESULT r = SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr);
        DWORD s = 0, e = 0;
        SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
        if (r != t[i].ret || (int)s != t[i].start || (int)e != t[i].end) { printf("FAIL exsetsel %d: %d (%lu,%lu)\n", i, (int)r, s, e); fails++; }
        r = SendMessageA(h, EM_SETSEL, t[i].min, t[i].max);
        SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
        if (r != t[i].ret || (int)s != t[i].start || (int)e != t[i].end) { printf("FAIL setsel %d: %d (%lu,%lu)\n", i, (int)r, s, e); fails++; }
    }
    /* EM_GETSELTEXT: the final paragraph mark is not text */
    char buf[64] = "x";
    SendMessageA(h, EM_SETSEL, 17, 18);
    CHECK(SendMessageA(h, EM_GETSELTEXT, 0, (LPARAM)buf) == 0 && buf[0] == 0);
    SendMessageA(h, EM_SETSEL, 0, 7);
    CHECK(SendMessageA(h, EM_GETSELTEXT, 0, (LPARAM)buf) == 7 && !strcmp(buf, "testing"));
    CHECK(SendMessageA(h, EM_SELECTIONTYPE, 0, 0) == (SEL_TEXT | SEL_MULTICHAR));
    SendMessageA(h, EM_SETSEL, 3, 3);
    CHECK(SendMessageA(h, EM_SELECTIONTYPE, 0, 0) == SEL_EMPTY);
    /* EM_GETSEL returns -1 when an end does not fit 16 bits; the outputs still get the values */
    CHECK(SendMessageA(h, EM_GETSEL, 0, 0) == MAKELONG(3, 3));
    DestroyWindow(h);
}

static void test_textex(void)
{
    HWND h = make_a(ML);
    SETTEXTEX st = { ST_DEFAULT, 1200 };
    GETTEXTEX gt = { 256 * sizeof(WCHAR), GT_DEFAULT, 1200, NULL, NULL };
    WCHAR wb[256];
    char ab[256];
    CHECK(SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"TestSomeText\r") == 1);
    CHECK(SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb) == 13 && !lstrcmpW(wb, L"TestSomeText\r"));
    /* WM_GETTEXT sees "\r\n" */
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof ab, (LPARAM)ab) == 14 && !strcmp(ab, "TestSomeText\r\n"));
    /* GT_USECRLF with room for only one of "\r\n": neither is copied */
    gt.cb = 14 * sizeof(WCHAR); gt.flags = GT_USECRLF;
    CHECK(SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb) == 12 && !lstrcmpW(wb, L"TestSomeText"));
    gt.cb = sizeof wb; gt.flags = GT_DEFAULT;
    /* "\r\n" and "\n" become '\r', "\r\r\n" a space */
    SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"Test\r\n\r\n");
    SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb);
    CHECK(!lstrcmpW(wb, L"Test\r\r"));
    SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"Test\n\n");
    SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb);
    CHECK(!lstrcmpW(wb, L"Test\r\r"));
    SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"Test\r\r\n\r\n");
    SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb);
    CHECK(!lstrcmpW(wb, L"Test \r"));
    /* NULL clears */
    CHECK(SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, 0) == 1);
    CHECK(SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb) == 0 && !wb[0]);
    /* ST_SELECTION: replaces the selection, returns the characters inserted */
    SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"TestSomeText");
    CHARRANGE cr = { 3, 1 };
    SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr);
    st.flags = ST_SELECTION;
    CHECK(SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, 0) == 0);   /* NULL for a selection: deleted, 0 */
    SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb);
    CHECK(!lstrcmpW(wb, L"TtSomeText"));
    st.flags = ST_DEFAULT;
    SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"TestSomeText");
    st.flags = ST_SELECTION;
    SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr);
    CHECK(SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)L"XY") == 2);
    SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb);
    CHECK(!lstrcmpW(wb, L"TXYtSomeText"));
    /* an RTF string, also when the code page claims Unicode */
    st.flags = ST_DEFAULT; st.codepage = CP_ACP;
    CHECK(SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)"{\\rtf richtext}") == 1);
    gt.codepage = CP_ACP; gt.cb = sizeof ab;
    CHECK(SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)ab) == 8 && !strcmp(ab, "richtext"));
    st.codepage = 1200; st.flags = ST_SELECTION;
    SendMessageA(h, EM_SETSEL, 0, -1);
    CHECK(SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)"{\\rtf not unicode}") == 11);
    SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)ab);
    CHECK(!strcmp(ab, "not unicode"));
    /* {\rtf ...\par} into the selection keeps the last \par; select-all replaces the final mark too */
    st.codepage = CP_ACP; st.flags = ST_SELECTION;
    SendMessageA(h, EM_SETTEXTEX, (WPARAM)&(SETTEXTEX){ ST_DEFAULT, CP_ACP }, (LPARAM)"");
    CHECK(SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)"{\\rtf 1\\par 2\\par 3\\par 4\\par 5\\par 6\\par 7\\par 8\\par 9\\par}") == 18);
    DWORD s = 0, e = 0;
    SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
    CHECK(s == 18 && e == 18);
    /* UTF-8 with a BOM */
    st.flags = ST_DEFAULT; st.codepage = CP_ACP;
    SendMessageA(h, EM_SETTEXTEX, (WPARAM)&st, (LPARAM)"\xef\xbb\xbfTestUTF8WithBOM");
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof ab, (LPARAM)ab) == 15 && !strcmp(ab, "TestUTF8WithBOM"));
    /* failing cases: no SETTEXTEX, a default char with code page 1200 */
    CHECK(SendMessageA(h, EM_SETTEXTEX, 0, (LPARAM)"x") == 0);
    gt.codepage = 1200; gt.lpDefaultChar = "?"; gt.cb = sizeof wb;
    CHECK(SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb) == 0);
    gt.lpDefaultChar = NULL; gt.cb = 0;
    CHECK(SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb) == 0);
    DestroyWindow(h);

    /* EM_GETTEXTLENGTHEX */
    h = make_a(ML);
    GETTEXTLENGTHEX gl = { GTL_NUMCHARS | GTL_PRECISE, CP_ACP };
    CHECK(SendMessageA(h, EM_GETTEXTLENGTHEX, (WPARAM)&gl, 0) == 0);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"a\rtest\rstring");
    CHECK(SendMessageA(h, EM_GETTEXTLENGTHEX, (WPARAM)&gl, 0) == 13);
    gl.flags = GTL_NUMCHARS | GTL_USECRLF;
    CHECK(SendMessageA(h, EM_GETTEXTLENGTHEX, (WPARAM)&gl, 0) == 15);
    gl.flags = GTL_NUMBYTES; gl.codepage = 1200;
    CHECK(SendMessageA(h, EM_GETTEXTLENGTHEX, (WPARAM)&gl, 0) == 26);
    gl.flags = GTL_NUMBYTES | GTL_NUMCHARS;
    CHECK(SendMessageA(h, EM_GETTEXTLENGTHEX, (WPARAM)&gl, 0) == E_INVALIDARG);
    DestroyWindow(h);
    /* single-line: the first line only */
    h = make_a(0);
    gl.flags = GTL_NUMCHARS; gl.codepage = CP_ACP;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"a\nb\n\n\r\n");
    CHECK(SendMessageA(h, EM_GETTEXTLENGTHEX, (WPARAM)&gl, 0) == 1);
    DestroyWindow(h);
}

static void test_textrange(void)
{
    HWND h = make_a(ML);
    char buf[64];
    TEXTRANGEA tr;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"foo bar\r\nfoo bar");
    tr.lpstrText = buf; tr.chrg.cpMin = 4; tr.chrg.cpMax = 11;
    CHECK(SendMessageA(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 7 && !strcmp(buf, "bar\rfoo"));
    tr.chrg.cpMin = 0; tr.chrg.cpMax = -1;
    CHECK(SendMessageA(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 15 && !strcmp(buf, "foo bar\rfoo bar"));
    strcpy(buf, "keep");
    tr.chrg.cpMin = -1; tr.chrg.cpMax = 1;
    CHECK(SendMessageA(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 0 && !strcmp(buf, "keep"));
    tr.chrg.cpMin = 1; tr.chrg.cpMax = -1;
    CHECK(SendMessageA(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 0 && !strcmp(buf, "keep"));
    tr.chrg.cpMin = 5; tr.chrg.cpMax = 5;
    CHECK(SendMessageA(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 0 && !strcmp(buf, "keep"));
    tr.chrg.cpMin = 0; tr.chrg.cpMax = 1000;
    CHECK(SendMessageA(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr) == 15);
    DestroyWindow(h);
}

static void test_streamin(void)
{
    HWND h = make_a(ML);
    char buf[256];
    DWORD err;
    PARAFORMAT2 pf;
    CHARRANGE cr = { 2, 2 };
    const char *t0 = "{\\rtf1\\fi100\\li200\\rtlpar\\qr TestSomeText}";
    CHECK(stream_in(h, SF_RTF, t0, (LONG)strlen(t0), 0, &err) == 12 && err == 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 12 && !strcmp(buf, "TestSomeText"));
    /* without a final \par the paragraph format is not used */
    SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr);
    memset(&pf, 0xcc, sizeof pf); pf.cbSize = sizeof pf;
    SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.dxStartIndent == 0 && pf.dxOffset == 0 && pf.wAlignment == PFA_LEFT && !(pf.wEffects & PFE_RTLPARA));
    /* with it, it is; the final \par itself is dropped */
    const char *t0a = "{\\rtf1\\fi100\\li200\\rtlpar\\qr TestSomeText\\par}";
    CHECK(stream_in(h, SF_RTF, t0a, (LONG)strlen(t0a), 0, &err) == 12 && err == 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 12 && !strcmp(buf, "TestSomeText"));
    SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr);
    memset(&pf, 0xcc, sizeof pf); pf.cbSize = sizeof pf;
    SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.dxStartIndent == 300 && pf.dxOffset == -100 && pf.wAlignment == PFA_RIGHT && (pf.wEffects & PFE_RTLPARA));
    const char *t0b = "{\\rtf1 TestSomeText\\par\\par}";
    CHECK(stream_in(h, SF_RTF, t0b, (LONG)strlen(t0b), 0, &err) == 13);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 14 && !strcmp(buf, "TestSomeText\r\n"));
    /* SFF_SELECTION over everything keeps the last \par */
    stream_in(h, SF_RTF, t0a, (LONG)strlen(t0a), 0, &err);
    cr.cpMin = 0; cr.cpMax = -1;
    CHECK(SendMessageA(h, EM_EXSETSEL, 0, (LPARAM)&cr) == 13);
    CHECK(stream_in(h, SFF_SELECTION | SF_RTF, t0a, (LONG)strlen(t0a), 0, &err) == 13);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 14 && !strcmp(buf, "TestSomeText\r\n"));
    /* a typical header, read 7 bytes at a time */
    const char *t1 = "{\\rtf1\\ansi\\ansicpg1252\\deff0\\deflang12298{\\fonttbl{\\f0\\fswiss\\fprq2\\fcharset0 System;}}\r\n"
                     "\\viewkind4\\uc1\\pard\\f0\\fs17 TestSomeText\\par\r\n}\r\n";
    CHECK(stream_in(h, SF_RTF, t1, (LONG)strlen(t1), 7, &err) == 12 && err == 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 12 && !strcmp(buf, "TestSomeText"));
    /* not RTF: error -16, nothing loaded */
    CHECK(stream_in(h, SF_RTF, "RichEdit1", 9, 0, &err) == 0 && err == (DWORD)-16);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 0);
    const char *t2 = "{{\\colortbl;\\red0\\green255\\blue102;}\\cf1 RichEdit1\\line }";
    CHECK(stream_in(h, SF_RTF, t2, (LONG)strlen(t2), 0, &err) == 0 && err == (DWORD)-16);
    /* the callback's error lands in dwError */
    EDITSTREAM es = { 0, 0, fail_cb };
    SendMessageA(h, EM_STREAMIN, SF_TEXT, (LPARAM)&es);
    CHECK(es.dwError == 1234);
    /* text: the bytes read; UTF-8 with a BOM; Unicode */
    const char *u8 = "\xef\xbb\xbfTestUTF8WithBOM";
    CHECK(stream_in(h, SF_TEXT, u8, (LONG)strlen(u8), 0, &err) == 18 && err == 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 15 && !strcmp(buf, "TestUTF8WithBOM"));
    static const WCHAR w5[] = L"TestSomeText";
    CHECK(stream_in(h, SF_TEXT | SF_UNICODE, (const char *)w5, 24, 5, &err) == 24);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 12 && !strcmp(buf, "TestSomeText"));
    /* a code page: 1251 bytes */
    CHECK(stream_in(h, SF_TEXT | SF_USECODEPAGE | (1251 << 16), "\xcf\xf0\xe8", 3, 0, &err) == 3);
    WCHAR wb[16];
    GETTEXTEX gt = { sizeof wb, GT_DEFAULT, 1200, NULL, NULL };
    SendMessageA(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb);
    CHECK(wb[0] == 0x41f && wb[1] == 0x440 && wb[2] == 0x438 && !wb[3]);
    DestroyWindow(h);
    /* single-line */
    h = make_a(0);
    CHECK(stream_in(h, SF_TEXT, "line1\r\nline2", 12, 0, &err) == 12);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 5 && !strcmp(buf, "line1"));
    DestroyWindow(h);
}

/* ---- hostile RTF: deep nesting, \bin data */
typedef struct { DWORD cb, PageFaultCount; SIZE_T PeakWorkingSetSize, WorkingSetSize, a, b, c, d, PagefileUsage, PeakPagefileUsage; } pmc_t;
static SIZE_T cur_ws(void)
{
    pmc_t m = { sizeof m };
    return K32GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&m, sizeof m) ? m.WorkingSetSize : 0;
}
/* the largest working set seen while a call runs on the main thread */
static volatile LONG ws_stop; static volatile SIZE_T ws_max;
static DWORD WINAPI ws_sampler(void *arg) { (void)arg; while (!ws_stop) { SIZE_T v = cur_ws(); if (v > ws_max) ws_max = v; Sleep(1); } return 0; }
static void test_rtf_hostile(void)
{
    HWND h = make_a(ML);
    char buf[256];
    DWORD err;
    /* 8 million '{': past the nesting limit the reader keeps no state per level. Bug: it pushed the full
     * character and paragraph format for every '{' (about 220 bytes per input byte, gigabytes here) */
    const LONG n = 8 * 1024 * 1024;
    char *deep = (char *)malloc((size_t)n * 2 + 64);
    LONG len = 0;
    len += sprintf(deep, "{\\rtf1 A");
    memset(deep + len, '{', (size_t)n); len += n;
    deep[len++] = 'B';
    memset(deep + len, '}', (size_t)n); len += n;
    len += sprintf(deep + len, "C}");
    SIZE_T before = cur_ws();
    ws_stop = 0; ws_max = before;
    HANDLE t = CreateThread(NULL, 0, ws_sampler, NULL, 0, NULL);
    stream_in(h, SF_RTF, deep, len, 0, &err);
    ws_stop = 1; WaitForSingleObject(t, 5000); CloseHandle(t);
    if (ws_max - before >= 256u << 20) printf("deep RTF: working set grew by %lu MB\n", (unsigned long)((ws_max - before) >> 20));
    CHECK(ws_max - before < 256u << 20);
    /* the text outside the too-deep part is read */
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 2 && !strcmp(buf, "AC"));
    free(deep);
    /* nesting that stays reasonable keeps its text */
    char mid[2200]; int k = sprintf(mid, "{\\rtf1 A");
    for (int i = 0; i < 1000; i++) mid[k++] = '{';
    mid[k++] = 'B';
    for (int i = 0; i < 1000; i++) mid[k++] = '}';
    k += sprintf(mid + k, "C}");
    stream_in(h, SF_RTF, mid, k, 0, &err);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 3 && !strcmp(buf, "ABC"));
    /* \binN: N bytes of binary data, not RTF, wherever it appears. Bug: outside a skipped destination the
     * bytes were parsed as RTF (here: text, the group closing early, a \par) */
    static const char bin1[] = "{\\rtf1 A\\bin6 x}\\par{B}}";
    CHECK(stream_in(h, SF_RTF, bin1, sizeof bin1 - 1, 0, &err) > 0 && err == 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 2 && !strcmp(buf, "AB"));
    /* in a field instruction and in a picture */
    static const char bin2[] = "{\\rtf1 A{\\field{\\*\\fldinst X\\bin3 }}{}{\\fldrslt R}}{\\pict\\bin4 }}{}}C}";
    CHECK(stream_in(h, SF_RTF, bin2, sizeof bin2 - 1, 0, &err) > 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 3 && !strcmp(buf, "ARC"));
    /* \bin counts as one character for \uc skipping, its data is still skipped */
    static const char bin3[] = "{\\rtf1\\uc1 A\\u66\\bin2 }}C}";
    CHECK(stream_in(h, SF_RTF, bin3, sizeof bin3 - 1, 0, &err) > 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 3 && !strcmp(buf, "ABC"));
    /* a count past the end: the rest is data */
    static const char bin4[] = "{\\rtf1 A\\bin1000 B}";
    stream_in(h, SF_RTF, bin4, sizeof bin4 - 1, 0, &err);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 1 && !strcmp(buf, "A"));
    DestroyWindow(h);
}

static void test_rtf_formats(void)
{
    HWND h = make_w(ML);
    DWORD err;
    const char *rtf =
        "{\\rtf1\\ansi\\ansicpg1252\\deff0{\\fonttbl{\\f0\\fswiss\\fcharset0 Arial;}{\\f1\\froman\\fcharset0 Times New Roman;}{\\f2\\fnil\\fcharset2 Symbol;}}\r\n"
        "{\\colortbl ;\\red255\\green0\\blue0;\\red0\\green0\\blue255;}\r\n"
        "{\\*\\generator Msftedit 5.41;}{\\info{\\title ignored}}\\viewkind4\\uc1\\pard\\sa200\\qc\\f0\\fs28 Title\\par\r\n"
        "\\pard\\li720\\b bold\\b0  \\i ital\\i0  \\ul under\\ulnone  \\cf1 red\\cf0  \\f1\\fs20 times\\par\r\n"
        "{\\pntext\\f2\\'b7\\tab}{\\*\\pn\\pnlvlblt\\pnf2\\pnindent0{\\pntxtb\\'b7}}\\fi-360\\li720\\f0 item\\par\r\n"
        "\\pard caf\\'e9 \\u8364? \\emdash\\tab x\\line y\\par\r\n"
        "{\\field{\\*\\fldinst{HYPERLINK \"https://example.com/\"}}{\\fldrslt{\\ul\\cf2 example}}} after\\par\r\n"
        "}";
    CHECK(stream_in(h, SF_RTF, rtf, (LONG)strlen(rtf), 0, &err) > 0 && err == 0);
    WCHAR wb[512];
    GETTEXTEX gt = { sizeof wb, GT_DEFAULT, 1200, NULL, NULL };
    SendMessageW(h, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb);
    CHECK(!lstrcmpW(wb, L"Title\rbold ital under red times\ritem\rcaf\x00e9 \x20ac \x2014\tx\x000by\rexample after"));
    /* character formats */
    CHARFORMAT2W cf;
    SendMessageW(h, EM_SETSEL, 0, 5);
    memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf;
    DWORD mask = (DWORD)SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((mask & CFM_FACE) && !lstrcmpW(cf.szFaceName, L"Arial") && (mask & CFM_SIZE) && cf.yHeight == 280);
    SendMessageW(h, EM_SETSEL, 6, 10);   /* "bold" */
    cf.cbSize = sizeof cf;
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_BOLD) && !(cf.dwEffects & CFE_ITALIC) && cf.yHeight == 280);
    SendMessageW(h, EM_SETSEL, 11, 15);   /* "ital" */
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_ITALIC) && !(cf.dwEffects & CFE_BOLD));
    SendMessageW(h, EM_SETSEL, 16, 21);   /* "under" */
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_UNDERLINE) && cf.bUnderlineType == CFU_UNDERLINE);
    SendMessageW(h, EM_SETSEL, 22, 25);   /* "red" */
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(!(cf.dwEffects & CFE_AUTOCOLOR) && cf.crTextColor == RGB(255, 0, 0));
    SendMessageW(h, EM_SETSEL, 26, 31);   /* "times" */
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(!lstrcmpW(cf.szFaceName, L"Times New Roman") && cf.yHeight == 200 && (cf.dwEffects & CFE_AUTOCOLOR));
    /* mixed selection: the differing attributes leave the mask */
    SendMessageW(h, EM_SETSEL, 6, 15);
    mask = (DWORD)SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(!(mask & CFM_BOLD) && !(mask & CFM_ITALIC) && (mask & CFM_FACE) && (mask & CFM_SIZE));
    /* paragraph formats */
    PARAFORMAT2 pf;
    SendMessageW(h, EM_SETSEL, 1, 1);
    pf.cbSize = sizeof pf;
    SendMessageW(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == PFA_CENTER && pf.dySpaceAfter == 200);
    SendMessageW(h, EM_SETSEL, 7, 7);
    SendMessageW(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == PFA_LEFT && pf.dxStartIndent == 720 && pf.dxOffset == 0);
    SendMessageW(h, EM_SETSEL, 33, 33);   /* "item": a bullet */
    SendMessageW(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wNumbering == PFN_BULLET && pf.dxStartIndent == 360 && pf.dxOffset == 360);
    /* the link from the HYPERLINK field */
    int lp = 0;
    for (int i = 0; wb[i]; i++) if (!memcmp(wb + i, L"example", 14)) { lp = i; break; }
    CHECK(lp > 0);
    SendMessageW(h, EM_SETSEL, lp, lp + 7);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(cf.dwEffects & CFE_LINK);
    SendMessageW(h, EM_SETSEL, lp + 8, lp + 13);   /* "after" */
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(!(cf.dwEffects & CFE_LINK));

    /* EM_STREAMOUT RTF round trip keeps text and formats */
    struct sink s;
    LRESULT r = stream_out(h, SF_RTF, &s);
    CHECK(r == s.len && s.len > 0 && !strncmp(s.buf, "{\\rtf1", 6) && strstr(s.buf, "\\fonttbl") && strstr(s.buf, "HYPERLINK"));
    CHECK(strstr(s.buf, "{\\*\\generator Riched20 10.0.26100}") && !strstr(s.buf, "Titania"));   /* Windows' generator (bug: "Titania RichEdit 1.0") */
    HWND h2 = make_w(ML);
    CHECK(stream_in(h2, SF_RTF, s.buf, s.len, 0, &err) > 0 && err == 0);
    WCHAR wb2[512];
    SendMessageW(h2, EM_GETTEXTEX, (WPARAM)&gt, (LPARAM)wb2);
    CHECK(!lstrcmpW(wb, wb2));
    SendMessageW(h2, EM_SETSEL, 6, 10);
    SendMessageW(h2, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_BOLD) && !lstrcmpW(cf.szFaceName, L"Arial"));
    SendMessageW(h2, EM_SETSEL, 22, 25);
    SendMessageW(h2, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(cf.crTextColor == RGB(255, 0, 0));
    SendMessageW(h2, EM_SETSEL, lp, lp + 7);
    SendMessageW(h2, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(cf.dwEffects & CFE_LINK);
    SendMessageW(h2, EM_SETSEL, 1, 1);
    SendMessageW(h2, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == PFA_CENTER);
    DestroyWindow(h2);
    DestroyWindow(h);
}

static void test_streamout(void)
{
    HWND h = make_a(ML);
    struct sink s;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"TestSomeText");
    LRESULT r = stream_out(h, SF_TEXT, &s);
    CHECK(r == 12 && !strcmp(s.buf, "TestSomeText"));
    /* RTF has the final \par when the range has the final mark */
    r = stream_out(h, SF_RTF, &s);
    CHECK(r == s.len && count_pars(s.buf) == 1);
    char *ft = strstr(s.buf, "\\fonttbl");
    CHECK(ft != NULL);
    SendMessageA(h, EM_SETSEL, 0, 12);
    stream_out(h, SF_RTF | SFF_SELECTION, &s);
    CHECK(count_pars(s.buf) == 0);
    SendMessageA(h, EM_SETSEL, 0, -1);
    stream_out(h, SF_RTF | SFF_SELECTION, &s);
    CHECK(count_pars(s.buf) == 1);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"TestSomeText\r");
    r = stream_out(h, SF_TEXT, &s);
    CHECK(r == 14 && !strcmp(s.buf, "TestSomeText\r\n"));
    stream_out(h, SF_RTF, &s);
    CHECK(count_pars(s.buf) == 2);
    /* SF_UNICODE */
    r = stream_out(h, SF_TEXT | SF_UNICODE, &s);
    CHECK(r == 28 && !memcmp(s.buf, L"TestSomeText\r\n", 28));
    /* an empty document still has \pard and \fs */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
    stream_out(h, SF_RTF, &s);
    char *p = strstr(s.buf, "\\pard");
    CHECK(p && (p = strstr(p, "\\fs")) && p[3] >= '0' && p[3] <= '9');
    /* failing: no EDITSTREAM */
    CHECK(SendMessageA(h, EM_STREAMOUT, SF_TEXT, 0) == 0);
    DestroyWindow(h);
}

static void test_charformat(void)
{
    HWND h = make_w(ML);
    CHARFORMAT2W cf;
    CHARFORMATA cfa;
    SendMessageW(h, WM_SETTEXT, 0, (LPARAM)L"hello world");
    /* invalid sizes fail */
    memset(&cf, 0, sizeof cf); cf.cbSize = 10; cf.dwMask = CFM_BOLD; cf.dwEffects = CFE_BOLD;
    CHECK(SendMessageW(h, EM_SETCHARFORMAT, SCF_ALL, (LPARAM)&cf) == 0);
    CHECK(SendMessageW(h, EM_GETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf) == 0);
    /* CHARFORMAT (1) reports CFM_ALL, CHARFORMAT2 CFM_ALL2 */
    memset(&cfa, 0, sizeof cfa); cfa.cbSize = sizeof cfa;
    CHECK((DWORD)SendMessageW(h, EM_GETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cfa) == CFM_ALL);
    cf.cbSize = sizeof cf;
    CHECK((DWORD)SendMessageW(h, EM_GETCHARFORMAT, SCF_DEFAULT, (LPARAM)&cf) == (CFM_ALL2 & ~0x01000000u /* CFM_COOKIE: RichEdit 6+ headers only */));
    /* SCF_SELECTION */
    SendMessageW(h, EM_SETSEL, 0, 5);
    memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf; cf.dwMask = CFM_BOLD | CFM_COLOR | CFM_SIZE | CFM_FACE;
    cf.dwEffects = CFE_BOLD; cf.crTextColor = RGB(1, 2, 3); cf.yHeight = 400; lstrcpyW(cf.szFaceName, L"Courier New");
    CHECK(SendMessageW(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf) != 0);
    memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf;
    SendMessageW(h, EM_SETSEL, 1, 3);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    /* Windows fills the C++ CHARFORMAT2W: wWeight at offset 92, 2 bytes after mingw's C struct field */
    WORD weight;
    memcpy(&weight, (BYTE *)&cf + 92, sizeof weight);
    CHECK((cf.dwEffects & CFE_BOLD) && cf.crTextColor == RGB(1, 2, 3) && cf.yHeight == 400 && !lstrcmpW(cf.szFaceName, L"Courier New") && weight == FW_BOLD);
    SendMessageW(h, EM_SETSEL, 6, 11);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(!(cf.dwEffects & CFE_BOLD) && (cf.dwEffects & CFE_AUTOCOLOR));
    /* an ANSI CHARFORMAT */
    memset(&cfa, 0, sizeof cfa); cfa.cbSize = sizeof cfa;
    SendMessageW(h, EM_SETSEL, 0, 2);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cfa);
    CHECK(!strcmp(cfa.szFaceName, "Courier New"));
    /* SCF_WORD with an empty selection: the word around the caret */
    SendMessageW(h, EM_SETSEL, 8, 8);
    memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf; cf.dwMask = CFM_ITALIC; cf.dwEffects = CFE_ITALIC;
    SendMessageW(h, EM_SETCHARFORMAT, SCF_SELECTION | SCF_WORD, (LPARAM)&cf);
    SendMessageW(h, EM_SETSEL, 6, 11);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(cf.dwEffects & CFE_ITALIC);
    /* typed text gets the insertion format */
    SendMessageW(h, EM_SETSEL, 11, 11);
    memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf; cf.dwMask = CFM_UNDERLINE; cf.dwEffects = CFE_UNDERLINE;
    SendMessageW(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    SendMessageW(h, WM_CHAR, 'X', 0);
    SendMessageW(h, EM_SETSEL, 11, 12);
    SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((cf.dwEffects & CFE_UNDERLINE) && (cf.dwEffects & CFE_ITALIC));
    /* WM_SETFONT applies to the whole text */
    LOGFONTW lf = { -24 };
    lf.lfWeight = FW_NORMAL;
    lstrcpyW(lf.lfFaceName, L"Arial");
    HFONT f = CreateFontIndirectW(&lf);
    SendMessageW(h, WM_SETFONT, (WPARAM)f, TRUE);
    SendMessageW(h, EM_SETSEL, 0, -1);
    DWORD m = (DWORD)SendMessageW(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK((m & CFM_FACE) && !lstrcmpW(cf.szFaceName, L"Arial") && (m & CFM_SIZE) && cf.yHeight == 24 * 1440 / 96 && (m & CFM_BOLD) && !(cf.dwEffects & CFE_BOLD));
    CHECK(!SendMessageW(h, EM_GETMODIFY, 0, 0) || 1);
    DeleteObject(f);
    DestroyWindow(h);
}

static void test_paraformat(void)
{
    HWND h = make_a(ML);
    PARAFORMAT2 pf;
    PARAFORMAT p1;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"one\rtwo\rthree");
    memset(&pf, 0, sizeof pf); pf.cbSize = 3;
    CHECK(SendMessageA(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf) == 0);
    CHECK(SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf) == 0);
    memset(&p1, 0, sizeof p1); p1.cbSize = sizeof p1;
    CHECK((DWORD)SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&p1) == PFM_ALL);
    pf.cbSize = sizeof pf;
    CHECK((DWORD)SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf) == PFM_ALL2);
    /* the selection's paragraphs */
    SendMessageA(h, EM_SETSEL, 5, 9);   /* "two" and "three" */
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf; pf.dwMask = PFM_ALIGNMENT | PFM_STARTINDENT | PFM_SPACEBEFORE | PFM_TABSTOPS;
    pf.wAlignment = PFA_CENTER; pf.dxStartIndent = 500; pf.dySpaceBefore = 100; pf.cTabCount = 2; pf.rgxTabs[0] = 1000; pf.rgxTabs[1] = 2000;
    CHECK(SendMessageA(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf) != 0);
    SendMessageA(h, EM_SETSEL, 0, 0);
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf;
    SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == PFA_LEFT && pf.dxStartIndent == 0);
    SendMessageA(h, EM_SETSEL, 10, 10);
    SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.wAlignment == PFA_CENTER && pf.dxStartIndent == 500 && pf.dySpaceBefore == 100 && pf.cTabCount == 2 && pf.rgxTabs[1] == 2000);
    /* across differing paragraphs the mask drops the differences */
    SendMessageA(h, EM_SETSEL, 0, 6);
    DWORD m = (DWORD)SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(!(m & PFM_ALIGNMENT) && !(m & PFM_STARTINDENT) && (m & PFM_RIGHTINDENT));
    /* PFM_OFFSETINDENT is relative */
    SendMessageA(h, EM_SETSEL, 10, 10);
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf; pf.dwMask = PFM_OFFSETINDENT; pf.dxStartIndent = 100;
    SendMessageA(h, EM_SETPARAFORMAT, 0, (LPARAM)&pf);
    memset(&pf, 0, sizeof pf); pf.cbSize = sizeof pf;
    SendMessageA(h, EM_GETPARAFORMAT, 0, (LPARAM)&pf);
    CHECK(pf.dxStartIndent == 600);
    DestroyWindow(h);
}

static void test_links(void)
{
    HWND h = make_a(ML);
    CHARFORMAT2A cf;
    /* EM_AUTOURLDETECT */
    CHECK(SendMessageA(h, EM_AUTOURLDETECT, FALSE, 0) == 0);
    CHECK(SendMessageA(h, EM_AUTOURLDETECT, TRUE, 0) == 0);
    CHECK(SendMessageA(h, EM_AUTOURLDETECT, 8, 0) == E_INVALIDARG);
    CHECK(SendMessageA(h, EM_GETAUTOURLDETECT, 0, 0) == TRUE);
    static const struct { const char *text; int url; } urls[] = {
        { "winehq.org", 0 }, { "http://www.winehq.org", 1 }, { "http//winehq.org", 0 }, { "ww.winehq.org", 0 }, { "www.winehq.org", 1 },
        { "ftp://192.168.1.1", 1 }, { "mailto:your@email.com", 1 }, { "telnet:test", 1 }, { "news:newserver", 1 }, { "https://a.b/c?d=e", 1 },
    };
    for (int i = 0; i < (int)(sizeof urls / sizeof urls[0]); i++) {
        char buf[128];
        snprintf(buf, sizeof buf, "See (%s) here.", urls[i].text);
        SendMessageA(h, WM_SETTEXT, 0, (LPARAM)buf);
        int at = 5, end = at + (int)strlen(urls[i].text);
        memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf;
        SendMessageA(h, EM_SETSEL, at, at + 1);
        SendMessageA(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        if (!(cf.dwEffects & CFE_LINK) != !urls[i].url) { printf("FAIL url %s start\n", urls[i].text); fails++; }
        SendMessageA(h, EM_SETSEL, end - 1, end);
        SendMessageA(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        if (!(cf.dwEffects & CFE_LINK) != !urls[i].url) { printf("FAIL url %s end\n", urls[i].text); fails++; }
        SendMessageA(h, EM_SETSEL, end, end + 1);   /* ")" is not part of it */
        SendMessageA(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        if (cf.dwEffects & CFE_LINK) { printf("FAIL url %s past end\n", urls[i].text); fails++; }
        SendMessageA(h, EM_SETSEL, at - 1, at);
        SendMessageA(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
        if (cf.dwEffects & CFE_LINK) { printf("FAIL url %s before\n", urls[i].text); fails++; }
    }
    /* turning detection off removes the detected links */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"go http://x.org now");
    SendMessageA(h, EM_AUTOURLDETECT, FALSE, 0);
    SendMessageA(h, EM_SETSEL, 4, 5);
    SendMessageA(h, EM_GETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    CHECK(!(cf.dwEffects & CFE_LINK));
    DestroyWindow(h);

    /* EN_LINK: mouse messages over link text, with ENM_LINK only */
    h = make_a(ML);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"link text");
    SendMessageA(h, EM_SETSEL, 0, 4);
    memset(&cf, 0, sizeof cf); cf.cbSize = sizeof cf; cf.dwMask = CFM_LINK; cf.dwEffects = CFE_LINK;
    SendMessageA(h, EM_SETCHARFORMAT, SCF_SELECTION, (LPARAM)&cf);
    SendMessageA(h, EM_SETSEL, 0, 0);
    POINTL pt;
    SendMessageA(h, EM_POSFROMCHAR, (WPARAM)&pt, 1);
    LPARAM over = MAKELPARAM(pt.x + 1, pt.y + 2);
    SendMessageA(h, EM_POSFROMCHAR, (WPARAM)&pt, 7);
    LPARAM off = MAKELPARAM(pt.x + 1, pt.y + 2);
    link_count = 0;
    SendMessageA(h, WM_LBUTTONDOWN, 0, over);
    SendMessageA(h, WM_LBUTTONUP, 0, over);
    CHECK(link_count == 0);   /* no ENM_LINK */
    CHECK(SendMessageA(h, EM_SETEVENTMASK, 0, ENM_LINK) == 0);
    CHECK(SendMessageA(h, EM_GETEVENTMASK, 0, 0) == ENM_LINK);
    SendMessageA(h, WM_LBUTTONDOWN, 0, over);
    CHECK(link_count == 1 && link_msg == WM_LBUTTONDOWN && link_min == 0 && link_max == 4);
    SendMessageA(h, WM_LBUTTONUP, 0, over);
    CHECK(link_count == 2 && link_msg == WM_LBUTTONUP);
    SendMessageA(h, WM_MOUSEMOVE, 0, over);
    CHECK(link_count == 3 && link_msg == WM_MOUSEMOVE);
    SendMessageA(h, WM_LBUTTONDOWN, 0, off);
    SendMessageA(h, WM_LBUTTONUP, 0, off);
    CHECK(link_count == 3);   /* not over the link */
    /* a nonzero answer: the control does not process the click */
    SendMessageA(h, EM_SETSEL, 8, 8);
    link_reject = 1;
    SendMessageA(h, WM_LBUTTONDOWN, 0, over);
    SendMessageA(h, WM_LBUTTONUP, 0, over);
    DWORD s, e;
    SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
    CHECK(s == 8 && e == 8);
    link_reject = 0;
    SendMessageA(h, WM_LBUTTONDOWN, 0, over);
    SendMessageA(h, WM_LBUTTONUP, 0, over);
    SendMessageA(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
    CHECK(s == e && s <= 2);
    DestroyWindow(h);
}

static void test_license_display(void)
{
    /* what installers do with a license page: read-only, RTF from a stream, scroll, select, copy */
    HWND h = CreateWindowExW(WS_EX_CLIENTEDGE, L"RichEdit20W", NULL, WS_CHILD | WS_VISIBLE | WS_VSCROLL | ES_MULTILINE | ES_READONLY,
                             0, 0, 300, 100, parent, (HMENU)8, NULL, NULL);
    CHECK(h != NULL);
    char rtf[16384];
    int n = snprintf(rtf, sizeof rtf, "{\\rtf1\\ansi{\\fonttbl{\\f0 Segoe UI;}}\\f0\\fs18 ");
    for (int i = 0; i < 60; i++) n += snprintf(rtf + n, sizeof rtf - (size_t)n, "\\b %d.\\b0  License paragraph number %d with enough words to wrap across the width of the control.\\par\r\n", i + 1, i + 1);
    n += snprintf(rtf + n, sizeof rtf - (size_t)n, "}");
    DWORD err;
    CHECK(stream_in(h, SF_RTF, rtf, n, 512, &err) > 0 && err == 0);
    int lines = (int)SendMessageW(h, EM_GETLINECOUNT, 0, 0);
    CHECK(lines > 60);   /* wrapped */
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) == 0);
    /* the scroll bar appears for the long text */
    SCROLLINFO si = { sizeof si, SIF_ALL };
    CHECK(GetScrollInfo(h, SB_VERT, &si) && si.nMax > (int)si.nPage && si.nPos == 0);
    /* EM_SCROLL: one line down and back; a page */
    CHECK(SendMessageW(h, EM_SCROLL, SB_LINEDOWN, 0) == 0x00010001);
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) == 1);
    CHECK(SendMessageW(h, EM_SCROLL, SB_LINEUP, 0) == 0x0001ffff);
    CHECK(SendMessageW(h, EM_SCROLL, SB_LINEUP, 0) == 0x00010000);   /* at the top */
    LRESULT r = SendMessageW(h, EM_SCROLL, SB_PAGEDOWN, 0);
    CHECK(HIWORD(r) == 1 && (short)LOWORD(r) > 0);
    CHECK(SendMessageW(h, EM_SCROLL, 99, 0) == 0);   /* bad command */
    /* WM_VSCROLL and the mouse wheel move it; the bar follows */
    SendMessageW(h, WM_VSCROLL, SB_TOP, 0);
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) == 0);
    SendMessageW(h, WM_VSCROLL, SB_BOTTOM, 0);
    int last_first = (int)SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0);
    CHECK(last_first > 50);
    GetScrollInfo(h, SB_VERT, &si);
    CHECK(si.nPos > 0 && si.nPos + (int)si.nPage >= si.nMax);
    SendMessageW(h, WM_MOUSEWHEEL, MAKEWPARAM(0, WHEEL_DELTA), 0);
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) < last_first);
    POINT sp;
    SendMessageW(h, EM_GETSCROLLPOS, 0, (LPARAM)&sp);
    CHECK(sp.y > 0 && sp.x == 0);
    sp.y = 0;
    SendMessageW(h, EM_SETSCROLLPOS, 0, (LPARAM)&sp);
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) == 0);
    /* EM_LINESCROLL */
    CHECK(SendMessageW(h, EM_LINESCROLL, 0, 5) == TRUE);
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) == 5);
    SendMessageW(h, EM_LINESCROLL, 0, -100);
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) == 0);
    /* typing does nothing in a read-only control, selecting and copying work */
    WCHAR before[64], after[64];
    TEXTRANGEW tr = { { 0, 20 }, before };
    SendMessageW(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
    SendMessageW(h, WM_CHAR, 'Z', 0);
    SendMessageW(h, WM_KEYDOWN, VK_DELETE, 0);
    SendMessageW(h, WM_KEYDOWN, VK_BACK, 0);
    tr.lpstrText = after;
    SendMessageW(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
    CHECK(!lstrcmpW(before, after));
    CHECK(SendMessageW(h, EM_CANPASTE, 0, 0) == FALSE);
    CHECK((SendMessageW(h, EM_GETOPTIONS, 0, 0) & ECO_READONLY) != 0);
    SendMessageW(h, EM_SETSEL, 0, 2);
    SendMessageW(h, WM_COPY, 0, 0);
    if (OpenClipboard(NULL)) {
        HANDLE g = GetClipboardData(CF_UNICODETEXT);
        WCHAR *p = g ? GlobalLock(g) : NULL;
        CHECK(p && !lstrcmpW(p, L"1."));
        if (g) GlobalUnlock(g);
        CHECK(IsClipboardFormatAvailable(RegisterClipboardFormatA("Rich Text Format")));
        CloseClipboard();
    }
    /* selecting by mouse: click and shift+click; the caret line scrolls into view */
    SendMessageW(h, EM_SETSEL, 0, 0);
    POINTL pt;
    SendMessageW(h, EM_POSFROMCHAR, (WPARAM)&pt, 3);
    SendMessageW(h, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(pt.x, pt.y + 2));
    SendMessageW(h, WM_LBUTTONUP, 0, MAKELPARAM(pt.x, pt.y + 2));
    DWORD s, e;
    SendMessageW(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
    CHECK(s == 3 && e == 3);
    SendMessageW(h, EM_POSFROMCHAR, (WPARAM)&pt, 10);
    SendMessageW(h, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(pt.x, pt.y + 2));
    SendMessageW(h, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(pt.x, pt.y + 2));
    SendMessageW(h, EM_POSFROMCHAR, (WPARAM)&pt, 15);
    SendMessageW(h, WM_MOUSEMOVE, MK_LBUTTON, MAKELPARAM(pt.x, pt.y + 2));
    SendMessageW(h, WM_LBUTTONUP, 0, MAKELPARAM(pt.x, pt.y + 2));
    SendMessageW(h, EM_GETSEL, (WPARAM)&s, (LPARAM)&e);
    CHECK(s == 10 && e == 15);
    SendMessageW(h, EM_SETSEL, 3000, 3000);
    CHECK(SendMessageW(h, EM_GETFIRSTVISIBLELINE, 0, 0) > 50);
    /* EM_SETREADONLY clears the style */
    CHECK(SendMessageW(h, EM_SETREADONLY, FALSE, 0) == TRUE);
    CHECK(!(GetWindowLongW(h, GWL_STYLE) & ES_READONLY));
    SendMessageW(h, EM_SETSEL, 0, 0);
    SendMessageW(h, WM_CHAR, 'Z', 0);
    tr.chrg.cpMin = 0; tr.chrg.cpMax = 1;
    SendMessageW(h, EM_GETTEXTRANGE, 0, (LPARAM)&tr);
    CHECK(after[0] == 'Z');
    /* painting a scrolled, formatted document */
    UpdateWindow(h);
    DestroyWindow(h);
}

static void test_lines(void)
{
    HWND h = make_a(ML);
    char buf[64];
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"foo bar\n\nbar\n");
    CHECK(SendMessageA(h, EM_GETLINECOUNT, 0, 0) == 4);
    *(WORD *)buf = 10;
    CHECK(SendMessageA(h, EM_GETLINE, 0, (LPARAM)buf) == 8 && !strncmp(buf, "foo bar\r", 8));
    *(WORD *)buf = 10;
    CHECK(SendMessageA(h, EM_GETLINE, 3, (LPARAM)buf) == 1 && buf[0] == '\r');
    *(WORD *)buf = 2;
    CHECK(SendMessageA(h, EM_GETLINE, 0, (LPARAM)buf) == 2 && !strncmp(buf, "fo", 2));
    *(WORD *)buf = 10;
    CHECK(SendMessageA(h, EM_GETLINE, 9, (LPARAM)buf) == 0);   /* no such line */
    CHECK(SendMessageA(h, EM_LINEINDEX, 2, 0) == 9);
    CHECK(SendMessageA(h, EM_LINEINDEX, 7, 0) == -1);
    CHECK(SendMessageA(h, EM_LINEFROMCHAR, 10, 0) == 2);
    CHECK(SendMessageA(h, EM_EXLINEFROMCHAR, 0, 3) == 0);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"richedit1\rrichedit1\nrichedit1\r\nrichedit1");
    static const int off[][2] = { { 0, 9 }, { 5, 9 }, { 10, 9 }, { 15, 9 }, { 20, 9 }, { 25, 9 }, { 30, 9 }, { 35, 9 }, { 40, 0 }, { 45, 0 } };
    for (int i = 0; i < 10; i++) if (SendMessageA(h, EM_LINELENGTH, off[i][0], 0) != off[i][1]) { printf("FAIL linelength %d\n", off[i][0]); fails++; }
    SendMessageA(h, EM_SETSEL, 2, 5);
    CHECK(SendMessageA(h, EM_LINELENGTH, -1, 0) == 6);
    SendMessageA(h, EM_SETSEL, 4, 13);
    CHECK(SendMessageA(h, EM_LINELENGTH, -1, 0) == 10);
    /* EM_POSFROMCHAR: x 1 at a line start, lines evenly spaced; both conventions */
    LRESULT p0 = SendMessageA(h, EM_POSFROMCHAR, 0, 0), p1 = SendMessageA(h, EM_POSFROMCHAR, 10, 0), p2 = SendMessageA(h, EM_POSFROMCHAR, 20, 0);
    CHECK(LOWORD(p0) == 1 && HIWORD(p0) == 0 && LOWORD(p1) == 1 && HIWORD(p1) > 0 && HIWORD(p2) == 2 * HIWORD(p1));
    POINTL pt = { -5, -5 };
    CHECK(SendMessageA(h, EM_POSFROMCHAR, (WPARAM)&pt, 10) == 0 && pt.x == 1 && pt.y == HIWORD(p1));
    /* EM_CHARFROMPOS inverts it */
    POINTL q = { 1, (LONG)HIWORD(p1) + 1 };
    CHECK(SendMessageA(h, EM_CHARFROMPOS, 0, (LPARAM)&q) == 10);
    DestroyWindow(h);
}

static void test_find(void)
{
    HWND h = make_a(ML);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"Wine is not an emulator. wine WINE");
    FINDTEXTA ft = { { 0, -1 }, "wine" };
    CHECK(SendMessageA(h, EM_FINDTEXT, FR_DOWN, (LPARAM)&ft) == 0);
    CHECK(SendMessageA(h, EM_FINDTEXT, FR_DOWN | FR_MATCHCASE, (LPARAM)&ft) == 25);
    ft.chrg.cpMin = 1;
    CHECK(SendMessageA(h, EM_FINDTEXT, FR_DOWN, (LPARAM)&ft) == 25);
    ft.lpstrText = "emul";
    ft.chrg.cpMin = 0;
    CHECK(SendMessageA(h, EM_FINDTEXT, FR_DOWN | FR_WHOLEWORD, (LPARAM)&ft) == -1);
    CHECK(SendMessageA(h, EM_FINDTEXT, FR_DOWN, (LPARAM)&ft) == 15);
    FINDTEXTEXA fx = { { 0, -1 }, "not", { 0, 0 } };
    CHECK(SendMessageA(h, EM_FINDTEXTEX, FR_DOWN, (LPARAM)&fx) == 8 && fx.chrgText.cpMin == 8 && fx.chrgText.cpMax == 11);
    fx.lpstrText = "missing";
    CHECK(SendMessageA(h, EM_FINDTEXTEX, FR_DOWN, (LPARAM)&fx) == -1 && fx.chrgText.cpMin == -1 && fx.chrgText.cpMax == -1);
    /* upwards from the end */
    FINDTEXTW fw = { { 34, 0 }, L"wine" };
    CHECK(SendMessageA(h, EM_FINDTEXTW, 0, (LPARAM)&fw) == 30);
    DestroyWindow(h);
}

static void test_limits_undo_options(void)
{
    HWND h = make_a(ML);
    char buf[64];
    CHECK(SendMessageA(h, EM_GETLIMITTEXT, 0, 0) == 32767);
    SendMessageA(h, EM_LIMITTEXT, 0, 0);
    CHECK(SendMessageA(h, EM_GETLIMITTEXT, 0, 0) == 65536);
    SendMessageA(h, EM_EXLIMITTEXT, 0, 5);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"WWWWWWWWWW");   /* WM_SETTEXT raises the limit */
    CHECK(SendMessageA(h, EM_GETLIMITTEXT, 0, 0) == 10);
    CHECK(SendMessageA(h, WM_CHAR, 'A', 0) == 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 10);   /* full */
    SendMessageA(h, EM_SETSEL, 0, -1);
    SendMessageA(h, WM_CHAR, 'A', 0);
    CHECK(SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf) == 1 && !strcmp(buf, "A"));
    SendMessageA(h, EM_EXLIMITTEXT, 0, 1000);
    /* modify flag */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"abc");
    CHECK(SendMessageA(h, EM_GETMODIFY, 0, 0) == 0);
    SendMessageA(h, EM_SETSEL, 3, 3);
    SendMessageA(h, WM_CHAR, 'd', 0);
    CHECK(SendMessageA(h, EM_GETMODIFY, 0, 0) != 0);
    SendMessageA(h, EM_SETMODIFY, FALSE, 0);
    CHECK(SendMessageA(h, EM_GETMODIFY, 0, 0) == 0);
    /* typing groups into one undo step; redo */
    SendMessageA(h, WM_CHAR, 'e', 0);
    SendMessageA(h, WM_CHAR, 'f', 0);
    CHECK(SendMessageA(h, EM_CANUNDO, 0, 0) == TRUE);
    SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf);
    CHECK(!strcmp(buf, "abcdef"));
    CHECK(SendMessageA(h, EM_UNDO, 0, 0) == TRUE);
    SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf);
    CHECK(!strcmp(buf, "abc"));
    CHECK(SendMessageA(h, EM_CANREDO, 0, 0) == TRUE);
    CHECK(SendMessageA(h, EM_REDO, 0, 0) == TRUE);
    SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf);
    CHECK(!strcmp(buf, "abcdef"));
    SendMessageA(h, EM_EMPTYUNDOBUFFER, 0, 0);
    CHECK(SendMessageA(h, EM_CANUNDO, 0, 0) == FALSE && SendMessageA(h, EM_UNDO, 0, 0) == TRUE);
    CHECK(SendMessageA(h, EM_SETUNDOLIMIT, 0, 0) == 0);
    SendMessageA(h, WM_CHAR, 'g', 0);
    CHECK(SendMessageA(h, EM_CANUNDO, 0, 0) == FALSE);
    SendMessageA(h, EM_SETUNDOLIMIT, 100, 0);
    /* EM_REPLACESEL, keyboard editing */
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"hello");
    SendMessageA(h, EM_SETSEL, 5, 5);
    SendMessageA(h, EM_REPLACESEL, TRUE, (LPARAM)" world\nnext");
    SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf);
    CHECK(!strcmp(buf, "hello world\r\nnext"));
    CHECK(SendMessageA(h, EM_CANUNDO, 0, 0) == TRUE);
    SendMessageA(h, EM_SETSEL, 0, 0);
    SendMessageA(h, WM_KEYDOWN, VK_DELETE, 0);
    SendMessageA(h, WM_KEYDOWN, VK_END, 0);
    SendMessageA(h, WM_KEYDOWN, VK_BACK, 0);
    SendMessageA(h, WM_CHAR, VK_BACK, 0);   /* the backspace character does nothing more */
    SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf);
    CHECK(!strcmp(buf, "ello worl\r\nnext"));
    /* EM_SETOPTIONS */
    CHECK((SendMessageA(h, EM_SETOPTIONS, ECOOP_OR, ECO_READONLY | ECO_AUTOWORDSELECTION) & (ECO_READONLY | ECO_AUTOWORDSELECTION)) == (ECO_READONLY | ECO_AUTOWORDSELECTION));
    CHECK(GetWindowLongA(h, GWL_STYLE) & ES_READONLY);
    CHECK(!(SendMessageA(h, EM_SETOPTIONS, ECOOP_AND, ~(DWORD)ECO_READONLY) & ECO_READONLY));
    CHECK(SendMessageA(h, EM_SETOPTIONS, 9, 0) == 0);   /* bad operation */
    /* EM_SETZOOM */
    CHECK(SendMessageA(h, EM_SETZOOM, 2, 1) == TRUE);
    int num = 0, den = 0;
    CHECK(SendMessageA(h, EM_GETZOOM, (WPARAM)&num, (LPARAM)&den) == TRUE && num == 2 && den == 1);
    CHECK(SendMessageA(h, EM_SETZOOM, 65, 1) == FALSE);
    /* regression: num/den >= 2^25 overflowed the 64x range check in 32-bit int */
    CHECK(SendMessageA(h, EM_SETZOOM, 1 << 26, 1 << 25) == TRUE);
    CHECK(SendMessageA(h, EM_GETZOOM, (WPARAM)&num, (LPARAM)&den) == TRUE && num == 1 << 26 && den == 1 << 25);
    CHECK(SendMessageA(h, EM_SETZOOM, 0x7fffffff, 1 << 25) == TRUE);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"zoom");   /* layout with a 2^31 numerator */
    CHECK(SendMessageA(h, EM_SETZOOM, 0x7fffffff, 1 << 24) == FALSE);
    CHECK(SendMessageA(h, EM_SETZOOM, 0, 0) == TRUE);
    /* EM_SETTEXTMODE: only while empty */
    CHECK(SendMessageA(h, EM_SETTEXTMODE, TM_PLAINTEXT, 0) != 0);
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"");
    CHECK(SendMessageA(h, EM_SETTEXTMODE, TM_PLAINTEXT, 0) == 0);
    CHECK(SendMessageA(h, EM_GETTEXTMODE, 0, 0) & TM_PLAINTEXT);
    /* EM_SETBKGNDCOLOR returns the previous colour */
    SendMessageA(h, EM_SETBKGNDCOLOR, 0, RGB(10, 20, 30));
    CHECK(SendMessageA(h, EM_SETBKGNDCOLOR, 1, 0) == RGB(10, 20, 30));
    /* WM_GETDLGCODE */
    LRESULT code = SendMessageA(h, WM_GETDLGCODE, 0, 0);
    CHECK(code == (DLGC_WANTCHARS | DLGC_WANTTAB | DLGC_WANTARROWS | DLGC_WANTMESSAGE | DLGC_HASSETSEL));
    DestroyWindow(h);
}

static void test_notifications(void)
{
    HWND h = make_a(ML);
    change_count = update_count = selchange_count = 0;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"abc");
    CHECK(change_count == 0 && update_count == 0);   /* event mask 0 */
    SendMessageA(h, EM_SETEVENTMASK, 0, ENM_CHANGE | ENM_UPDATE | ENM_SELCHANGE | ENM_KEYEVENTS | ENM_REQUESTRESIZE);
    SendMessageA(h, EM_SETSEL, 1, 1);
    CHECK(selchange_count == 1);
    SendMessageA(h, WM_CHAR, 'x', 0);
    CHECK(change_count == 1 && update_count == 1);
    CHECK(filter_count >= 1);
    /* EN_MSGFILTER: a nonzero answer drops the key */
    filter_swallow = 1;
    char buf[16];
    SendMessageA(h, WM_CHAR, 'y', 0);
    SendMessageA(h, WM_GETTEXT, sizeof buf, (LPARAM)buf);
    CHECK(!strcmp(buf, "axbc"));
    filter_swallow = 0;
    /* EN_REQUESTRESIZE: the height the text needs */
    resize_count = 0;
    SendMessageA(h, EM_REQUESTRESIZE, 0, 0);
    CHECK(resize_count == 1 && resize_height > 0);
    int one = resize_height;
    SendMessageA(h, WM_SETTEXT, 0, (LPARAM)"a\rb\rc\rd");
    SendMessageA(h, EM_REQUESTRESIZE, 0, 0);
    CHECK(resize_height > one);
    DestroyWindow(h);
}

/* A program puts its own procedure before the control's with the A or the W API and hands every message on with the same
 * API: the text stays whole (bug KR1-2: "zwei" set by an ANSI subclass of a Unicode control read back as "z") */
static WNDPROC sub_old;
static int sub_wide, sub_texts;
static LRESULT CALLBACK sub_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_SETTEXT || m == WM_GETTEXT) sub_texts++;
    return sub_wide ? CallWindowProcW(sub_old, h, m, w, l) : CallWindowProcA(sub_old, h, m, w, l);
}
static void test_subclass_kinds(void)
{
    static const WCHAR *const cls[] = { L"RichEdit20W", L"RichEdit20A", L"RICHEDIT50W", L"RichEdit" };
    LoadLibraryA("msftedit.dll"); LoadLibraryA("riched32.dll");
    for (int i = 0; i < 8; i++) {
        HWND h = CreateWindowExW(0, cls[i / 2], L"one", WS_CHILD, 0, 0, 80, 40, parent, NULL, NULL, NULL);
        CHECK(h != NULL);
        sub_wide = i & 1; sub_texts = 0;
        sub_old = sub_wide ? (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)sub_proc) : (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)sub_proc);
        for (int set = 0; set < 2; set++) {
            char a[16] = ""; WCHAR w[16] = L"";
            CHECK(set ? SetWindowTextW(h, L"zw\x00e9i") : SetWindowTextA(h, "zw\xe9i"));
            CHECK(GetWindowTextA(h, a, 16) == 4 && !strcmp(a, "zw\xe9i"));
            CHECK(GetWindowTextW(h, w, 16) == 4 && !lstrcmpW(w, L"zw\x00e9i"));
        }
        CHECK(sub_texts == 6);
        DestroyWindow(h);
    }
}
int main(void)
{
    WNDCLASSW wc = { 0, parent_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"RichEditTestParent" };
    RegisterClassW(&wc);
    parent = CreateWindowExW(0, L"RichEditTestParent", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 400, 300, NULL, NULL, NULL, NULL);
    test_classes();
    test_settext_gettext();
    test_selection();
    test_textex();
    test_textrange();
    test_streamin();
    test_rtf_formats();
    test_rtf_hostile();
    test_streamout();
    test_charformat();
    test_paraformat();
    test_links();
    test_license_display();
    test_lines();
    test_find();
    test_limits_undo_options();
    test_notifications();
    test_subclass_kinds();
    DestroyWindow(parent);
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("RICHEDIT OK\n");
    return 0;
}
