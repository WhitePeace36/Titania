/* Wave 1099: text messages of an ANSI-made built-in control behind a Unicode subclass. comctl32's SetWindowSubclass
 * procedure is Unicode on any window (SUBCLASSPROCs take W messages, IsWindowUnicode turns TRUE); bug: on an ANSI
 * EDIT it took the window's kind, so DefSubclassProc's CallWindowProcW wrote UTF-16 into GetWindowTextA's buffer
 * ("51" -> 35 00 31) and turned SetWindowTextA's string into "?" (an UpDown control's ANSI buddy). Also pins
 * SetWindowLongPtrW/A subclasses of A/W-made EDITs and CallWindowProcA/W with the procedure they replaced. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL %s:%d: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

/* the window's text through both APIs is `want` (ASCII), with exact bytes and no write past the terminator */
static void check_text(HWND h, const char *want, int line)
{
    char a[16]; WCHAR w[16]; int n = (int)strlen(want);
    memset(a, 0xCC, sizeof a); memset(w, 0xCC, sizeof w);
    int ra = GetWindowTextA(h, a, 16), rw = GetWindowTextW(h, w, 16);
    CHECK(ra == n && !memcmp(a, want, (size_t)n + 1) && (unsigned char)a[n + 1] == 0xCC,
          "line %d: GetWindowTextA %d %02x %02x %02x", line, ra, (unsigned char)a[0], (unsigned char)a[1], (unsigned char)a[2]);
    int ok = rw == n && !w[n];
    for (int i = 0; i < n && ok; i++) ok = w[i] == (WCHAR)(unsigned char)want[i];
    CHECK(ok, "line %d: GetWindowTextW %d %04x %04x", line, rw, w[0], w[1]);
    CHECK(GetWindowTextLengthA(h) == n && GetWindowTextLengthW(h) == n, "line %d: lengths %d %d", line, GetWindowTextLengthA(h), GetWindowTextLengthW(h));
}
/* sets "51" with SetWindowTextA and "72" with SetWindowTextW, checking both reads after each */
static void check_set(HWND h, int line)
{
    CHECK(SetWindowTextA(h, "51"), "line %d: SetWindowTextA", line);
    check_text(h, "51", line);
    CHECK(SetWindowTextW(h, L"72"), "line %d: SetWindowTextW", line);
    check_text(h, "72", line);
    /* a short buffer: the text is cut, terminated, nothing written past it */
    char a[4]; memset(a, 0xCC, sizeof a);
    CHECK(GetWindowTextA(h, a, 2) == 1 && a[0] == '7' && !a[1] && (unsigned char)a[2] == 0xCC, "line %d: cut %02x %02x", line, (unsigned char)a[0], (unsigned char)a[1]);
}

/* SetWindowSubclass: pass-through, or answering WM_GETTEXT/WM_GETTEXTLENGTH itself (ref != 0) */
static int sub_settext_wide;
static LRESULT CALLBACK sub_proc(HWND h, UINT m, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR ref)
{
    (void)id;
    if (m == WM_SETTEXT && lp) { const WCHAR *s = (const WCHAR *)lp; sub_settext_wide = s[0] && s[0] < 0x80 && s[1] && s[1] < 0x80; }
    if (ref && m == WM_GETTEXTLENGTH) return 6;
    if (ref && m == WM_GETTEXT) {
        if (!wp) return 0;
        int n = wp > 6 ? 6 : (int)wp - 1;
        memcpy((WCHAR *)lp, L"custom", (size_t)n * sizeof(WCHAR)); ((WCHAR *)lp)[n] = 0;
        return n;
    }
    return DefSubclassProc(h, m, wp, lp);
}
static void test_subclass(void)
{
    printf("  SetWindowSubclass on an ANSI EDIT\n");
    HWND h = CreateWindowExA(0, "EDIT", "abc", WS_POPUP, 0, 0, 80, 20, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExA EDIT %lu", GetLastError());
    if (!h) return;
    CHECK(!IsWindowUnicode(h), "A-made EDIT is ANSI");
    CHECK(SetWindowSubclass(h, sub_proc, 1, 0), "SetWindowSubclass");
    CHECK(IsWindowUnicode(h), "subclassed EDIT is Unicode");
    check_text(h, "abc", __LINE__);
    sub_settext_wide = 0;
    check_set(h, __LINE__);
    CHECK(sub_settext_wide, "the SUBCLASSPROC got SetWindowTextW's WM_SETTEXT as UTF-16");
    sub_settext_wide = 0;
    CHECK(SetWindowTextA(h, "51") && sub_settext_wide, "the SUBCLASSPROC got SetWindowTextA's WM_SETTEXT as UTF-16");
    /* custom handling: the subclass answers in UTF-16, the A API gets ANSI */
    CHECK(SetWindowSubclass(h, sub_proc, 1, 1), "SetWindowSubclass ref update");
    check_text(h, "custom", __LINE__);
    CHECK(RemoveWindowSubclass(h, sub_proc, 1), "RemoveWindowSubclass");
    CHECK(!IsWindowUnicode(h), "ANSI again after the last subclass is removed");
    check_set(h, __LINE__);
    DestroyWindow(h);
    /* misuse */
    CHECK(!SetWindowSubclass(NULL, sub_proc, 1, 0), "SetWindowSubclass(NULL)");
    CHECK(!RemoveWindowSubclass(NULL, sub_proc, 1), "RemoveWindowSubclass(NULL)");
}

/* an UpDown control's ANSI buddy: comctl32 subclasses it and sets its text with SetWindowTextW */
static void test_updown(void)
{
    printf("  UpDown with an ANSI EDIT buddy\n");
    HWND p = CreateWindowExA(0, "STATIC", "p", WS_POPUP, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND e = CreateWindowExA(0, "EDIT", "0", WS_CHILD | WS_VISIBLE, 0, 0, 60, 20, p, NULL, NULL, NULL);
    HWND ud = CreateWindowExA(0, UPDOWN_CLASSA, NULL, WS_CHILD | WS_VISIBLE | UDS_SETBUDDYINT | UDS_ARROWKEYS, 60, 0, 16, 20, p, NULL, NULL, NULL);
    CHECK(p && e && ud, "windows %p %p %p", (void *)p, (void *)e, (void *)ud);
    if (!p || !e || !ud) { if (p) DestroyWindow(p); return; }
    SendMessageA(ud, UDM_SETBUDDY, (WPARAM)e, 0);
    CHECK(IsWindowUnicode(e), "UpDown subclasses its ANSI buddy as Unicode");
    CHECK((HWND)SendMessageA(ud, UDM_GETBUDDY, 0, 0) == e, "UDM_GETBUDDY");
    SendMessageA(ud, UDM_SETRANGE32, 0, 100);
    SendMessageA(ud, UDM_SETPOS, 0, MAKELPARAM(51, 0));
    check_text(e, "51", __LINE__);
    SendMessageA(ud, UDM_SETPOS32, 0, 72);
    check_text(e, "72", __LINE__);
    CHECK(SetWindowTextA(e, "33"), "SetWindowTextA buddy");
    check_text(e, "33", __LINE__);
    BOOL err = TRUE;
    CHECK(SendMessageA(ud, UDM_GETPOS32, 0, (LPARAM)&err) == 33 && !err, "UDM_GETPOS32 reads the buddy: err %d", err);
    DestroyWindow(p);
}

/* SetWindowLongPtrW/A subclasses calling the replaced procedure with CallWindowProcW/A */
static WNDPROC old_proc;
static int got_wide_settext, use_other_api;
static LRESULT CALLBACK wide_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETTEXT && lp) got_wide_settext = !lstrcmpW((const WCHAR *)lp, L"51");
    /* a W procedure handing a message without text parameters to CallWindowProcA is untranslated either way */
    if (use_other_api && m == WM_GETTEXTLENGTH) return CallWindowProcA(old_proc, h, m, wp, lp);
    return CallWindowProcW(old_proc, h, m, wp, lp);
}
static int got_ansi_settext;
static LRESULT CALLBACK ansi_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_SETTEXT && lp) got_ansi_settext = !lstrcmpA((const char *)lp, "51");
    if (use_other_api && m == WM_GETTEXTLENGTH) return CallWindowProcW(old_proc, h, m, wp, lp);
    return CallWindowProcA(old_proc, h, m, wp, lp);
}
/* CallWindowProcA/W with the replaced procedure: each API's buffer gets its own kind */
static void check_callproc(HWND h, int line)
{
    char a[16]; WCHAR w[16];
    CHECK(CallWindowProcA(old_proc, h, WM_SETTEXT, 0, (LPARAM)"44") == TRUE, "line %d: CallWindowProcA WM_SETTEXT", line);
    memset(a, 0xCC, sizeof a);
    CHECK(CallWindowProcA(old_proc, h, WM_GETTEXT, 16, (LPARAM)a) == 2 && !memcmp(a, "44", 3), "line %d: CallWindowProcA WM_GETTEXT %02x %02x", line, (unsigned char)a[0], (unsigned char)a[1]);
    CHECK(CallWindowProcW(old_proc, h, WM_SETTEXT, 0, (LPARAM)L"45") == TRUE, "line %d: CallWindowProcW WM_SETTEXT", line);
    memset(w, 0xCC, sizeof w);
    CHECK(CallWindowProcW(old_proc, h, WM_GETTEXT, 16, (LPARAM)w) == 2 && !lstrcmpW(w, L"45"), "line %d: CallWindowProcW WM_GETTEXT %04x", line, w[0]);
    CHECK(CallWindowProcA(old_proc, h, WM_GETTEXTLENGTH, 0, 0) == 2 && CallWindowProcW(old_proc, h, WM_GETTEXTLENGTH, 0, 0) == 2, "line %d: CallWindowProc WM_GETTEXTLENGTH", line);
    check_text(h, "45", line);
}
static void test_setwindowlong(void)
{
    printf("  SetWindowLongPtrW on an ANSI EDIT\n");
    HWND h = CreateWindowExA(0, "EDIT", "abc", WS_POPUP, 0, 0, 80, 20, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExA EDIT");
    if (h) {
        old_proc = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)wide_proc);
        CHECK(old_proc != NULL, "old procedure");
        CHECK(IsWindowUnicode(h), "W subclass makes the window Unicode");
        check_set(h, __LINE__);
        got_wide_settext = 0;
        CHECK(SetWindowTextA(h, "51") && got_wide_settext, "the W procedure got SetWindowTextA's text as UTF-16");
        use_other_api = 1; check_text(h, "51", __LINE__); use_other_api = 0;
        check_callproc(h, __LINE__);
        CHECK((WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)old_proc) == wide_proc, "set back");
        CHECK(!IsWindowUnicode(h), "ANSI again");
        check_set(h, __LINE__);
        DestroyWindow(h);
    }
    printf("  SetWindowLongPtrA on a Unicode EDIT\n");
    h = CreateWindowExW(0, L"EDIT", L"abc", WS_POPUP, 0, 0, 80, 20, NULL, NULL, NULL, NULL);
    CHECK(h != NULL, "CreateWindowExW EDIT");
    if (h) {
        old_proc = (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)ansi_proc);
        CHECK(old_proc != NULL, "old procedure");
        CHECK(!IsWindowUnicode(h), "A subclass makes the window ANSI");
        check_set(h, __LINE__);
        got_ansi_settext = 0;
        CHECK(SetWindowTextW(h, L"51") && got_ansi_settext, "the A procedure got SetWindowTextW's text as ANSI");
        use_other_api = 1; check_text(h, "51", __LINE__); use_other_api = 0;
        check_callproc(h, __LINE__);
        CHECK((WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)old_proc) == ansi_proc, "set back");
        CHECK(IsWindowUnicode(h), "Unicode again");
        check_set(h, __LINE__);
        DestroyWindow(h);
    }
    /* misuse: no procedure */
    SetLastError(0xdeadbeef);
    CHECK(CallWindowProcA(NULL, GetDesktopWindow(), WM_GETTEXTLENGTH, 0, 0) == 0, "CallWindowProcA(NULL)");
    CHECK(CallWindowProcW(NULL, GetDesktopWindow(), WM_GETTEXTLENGTH, 0, 0) == 0, "CallWindowProcW(NULL)");
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_UPDOWN_CLASS | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);
    test_subclass();
    test_updown();
    test_setwindowlong();
    if (fails) { printf("WAVE_1099 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1099 OK\n");
    return 0;
}
