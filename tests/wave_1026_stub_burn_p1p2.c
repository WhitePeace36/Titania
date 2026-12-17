/* Wave 1026: P1/P2 stub burn-down. Ordinal-only (-noname) exports that answered ERROR_CALL_NOT_IMPLEMENTED / E_NOTIMPL
 * or were missing, now real: user32 #2561/#2705/#2546 (win32u forwarders), comctl32 #341/#342 SendNotify(Ex),
 * #384 SetPathWordBreakProc (+ the edit control's EM_SET/GETWORDBREAKPROC), #415-#421 the "Wrap" text helpers,
 * shlwapi #35 GetStringType3ExW, #159 CompareStringAltW, #480 UrlCrackW, wininet #116/#117
 * IsDomain(L|l)egalCookieDomain(A|W), and i386 msvcrt's __libm_sse2_* (XMM0 in/out). Functions are looked up by
 * ordinal, as Windows exports them without names. */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <wininet.h>
#include <math.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

static FARPROC ord(HMODULE m, WORD n) { return m ? GetProcAddress(m, (LPCSTR)(ULONG_PTR)n) : NULL; }

/* ------------------------------------------------------------------ user32 */
static void test_user32(void)
{
    HMODULE u = GetModuleHandleA("user32.dll");
    BOOL (WINAPI *mip_thread)(void) = (void *)ord(u, 2561);
    BOOL (WINAPI *child_dpi)(HWND) = (void *)ord(u, 2705);
    BOOL (WINAPI *touchpad)(BOOL) = (void *)ord(u, 2546);
    CHECK(mip_thread && child_dpi && touchpad, "user32 #2561/#2705/#2546 exported");
    if (!mip_thread || !child_dpi || !touchpad) return;
    CHECK(touchpad(TRUE), "RegisterTouchPadCapable(TRUE)");
    CHECK(touchpad(FALSE), "RegisterTouchPadCapable(FALSE)");
    SetLastError(0xdeadbeef);
    CHECK(!child_dpi(NULL) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "IsChildWindowDpiMessageEnabled(NULL)");
    SetLastError(0xdeadbeef);
    CHECK(!child_dpi((HWND)(ULONG_PTR)0x1234567) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE, "bogus window");
    HWND w = CreateWindowExW(0, L"Static", L"", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "window");
    if (w) {
        CHECK(!child_dpi(w), "a DPI-unaware window has no child DPI messages");
        DestroyWindow(w);
    }
    CHECK(mip_thread(), "EnableMouseInPointerForThread");
}

/* ------------------------------------------------------------------ comctl32 */
static UINT g_notes;
static WPARAM g_wp;
static NMHDR g_hdr;
static LRESULT CALLBACK parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NOTIFY) {
        g_notes++;
        g_wp = wp;
        memcpy(&g_hdr, (void *)lp, sizeof g_hdr);
        return 0x55;
    }
    return DefWindowProcW(h, m, wp, lp);
}
static int CALLBACK my_break(LPWSTR s, int cur, int len, int code) { return 0; }

static void test_comctl32_notify(HMODULE cc)
{
    LRESULT (WINAPI *send_notify)(HWND, HWND, UINT, NMHDR *) = (void *)ord(cc, 341);
    LRESULT (WINAPI *send_notify_ex)(HWND, HWND, UINT, NMHDR *, BOOL) = (void *)ord(cc, 342);
    LRESULT (WINAPI *path_wb)(HWND, BOOL) = (void *)ord(cc, 384);
    CHECK(send_notify && send_notify_ex && path_wb, "comctl32 #341/#342/#384 exported");
    if (!send_notify || !send_notify_ex || !path_wb) return;

    WNDCLASSW wc = { 0 };
    wc.lpfnWndProc = parent_proc;
    wc.lpszClassName = L"wave1026_parent";
    RegisterClassW(&wc);
    HWND parent = CreateWindowExW(0, L"wave1026_parent", L"", WS_OVERLAPPED, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    HWND child = CreateWindowExW(0, L"Static", L"", WS_CHILD, 0, 0, 10, 10, parent, (HMENU)77, NULL, NULL);
    HWND edit = CreateWindowExW(0, L"Edit", L"", WS_CHILD, 0, 20, 50, 20, parent, (HMENU)78, NULL, NULL);
    CHECK(parent && child && edit, "windows");
    if (!parent || !child || !edit) goto out;

    g_notes = 0;
    CHECK(send_notify(parent, child, 1234, NULL) == 0x55, "SendNotify returns the parent's answer");
    CHECK(g_notes == 1 && g_wp == 77 && g_hdr.hwndFrom == child && g_hdr.idFrom == 77 && g_hdr.code == 1234,
          "SendNotify NMHDR from hwndFrom (%u, %lu, %u)", g_notes, (unsigned long)g_wp, g_hdr.code);
    NMHDR h = { 0 };
    CHECK(send_notify(parent, child, 4321, &h) == 0x55 && h.hwndFrom == child && h.idFrom == 77 && h.code == 4321,
          "SendNotify fills the caller's NMHDR");
    NMHDR pre = { child, 5, 42 };
    CHECK(send_notify(parent, (HWND)(LONG_PTR)-1, 999, &pre) == 0x55 && g_wp == 5 && g_hdr.code == 42 && pre.code == 42,
          "hwndFrom -1: the NMHDR goes out as filled");
    g_notes = 0;
    CHECK(send_notify(NULL, child, 1, NULL) == 0 && g_notes == 0, "no hwndTo: nothing sent");
    g_notes = 0;
    CHECK(send_notify_ex(NULL, child, 555, NULL, TRUE) == 0x55 && g_notes == 1 && g_hdr.code == 555 && g_hdr.idFrom == 77,
          "SendNotifyEx without hwndTo notifies hwndFrom's parent");
    CHECK(send_notify_ex(parent, child, 556, NULL, FALSE) == 0x55 && g_hdr.code == 556, "SendNotifyEx to hwndTo");

    /* the edit control keeps its word-break procedure */
    CHECK(SendMessageW(edit, EM_GETWORDBREAKPROC, 0, 0) == 0, "no word-break procedure at first");
    SendMessageW(edit, EM_SETWORDBREAKPROC, 0, (LPARAM)my_break);
    CHECK(SendMessageW(edit, EM_GETWORDBREAKPROC, 0, 0) == (LRESULT)my_break, "EM_GETWORDBREAKPROC returns the procedure");
    path_wb(edit, TRUE);
    EDITWORDBREAKPROCW p = (EDITWORDBREAKPROCW)SendMessageW(edit, EM_GETWORDBREAKPROC, 0, 0);
    CHECK(p && p != my_break, "SetPathWordBreakProc(TRUE) installs comctl32's procedure");
    if (p) {
        WCHAR t[] = L"ab\\cd.ef";
        CHECK(p(t, 2, 8, WB_ISDELIMITER) && !p(t, 0, 8, WB_ISDELIMITER) && p(t, 5, 8, WB_ISDELIMITER), "path delimiters");
        CHECK(p(t, 0, 8, WB_RIGHT) == 2 && p(t, 3, 8, WB_RIGHT) == 5 && p(t, 6, 8, WB_RIGHT) == 8, "WB_RIGHT");
        CHECK(p(t, 4, 8, WB_LEFT) == 2 && p(t, 7, 8, WB_LEFT) == 5, "WB_LEFT");
        CHECK(p(t, 2, 8, WB_RIGHT) == 5 && p(t, 5, 8, WB_LEFT) == 2, "Ctrl+Left/Right do not stay on a separator");
        CHECK(p(t, 0x7FFFFFFF, 8, WB_RIGHT) == 8 && p(t, 8, 8, WB_RIGHT) == 8 && p(t, 0x7FFFFFFF, 8, WB_LEFT) == 5,
              "caret past the end");
    }
    path_wb(edit, FALSE);
    CHECK(SendMessageW(edit, EM_GETWORDBREAKPROC, 0, 0) == 0, "SetPathWordBreakProc(FALSE) removes it");
out:
    if (parent) DestroyWindow(parent);
}

/* Ctrl+Left/Right on an Edit control asks its word-break procedure (WB_LEFT / WB_RIGHT) */
static HWND g_wb_edit;
static int g_wb_cur, g_wb_len, g_wb_code, g_wb_calls, g_wb_mode;
static char g_wb_text[8];
static int CALLBACK edit_break_w(LPWSTR s, int cur, int len, int code)
{
    g_wb_cur = cur; g_wb_len = len; g_wb_code = code; g_wb_calls++;
    if (g_wb_mode == 1) { SetWindowTextW(g_wb_edit, L""); return 40; }   /* empties the edit, answers a stale offset */
    if (g_wb_mode == 2) { DestroyWindow(g_wb_edit); return 40; }         /* destroys the edit */
    return code == WB_RIGHT ? 3 : 1;
}
static int CALLBACK edit_break_a(LPSTR s, int cur, int len, int code)
{
    g_wb_cur = cur; g_wb_len = len; g_wb_code = code; g_wb_calls++;
    memcpy(g_wb_text, s, len < 7 ? len : 7);
    return code == WB_RIGHT ? 4 : 0;
}
static void ctrl_key(HWND e, UINT vk)
{
    BYTE ks[256], old[256];
    GetKeyboardState(old);
    memcpy(ks, old, sizeof ks);
    ks[VK_CONTROL] = 0x80;
    SetKeyboardState(ks);
    SendMessageW(e, WM_KEYDOWN, vk, 1);
    SetKeyboardState(old);
}
static DWORD caret_of(HWND e) { DWORD a = 0, b = 0; SendMessageW(e, EM_GETSEL, (WPARAM)&a, (LPARAM)&b); return b; }

static void test_edit_wordbreak(HMODULE cc)
{
    LRESULT (WINAPI *path_wb)(HWND, BOOL) = (void *)ord(cc, 384);
    HWND parent = CreateWindowExW(0, L"wave1026_parent", L"", WS_OVERLAPPED, 0, 0, 200, 100, NULL, NULL, NULL, NULL);
    HWND e = CreateWindowExW(0, L"Edit", L"abcdef ghij", WS_CHILD, 0, 0, 150, 20, parent, (HMENU)90, NULL, NULL);
    CHECK(parent && e && path_wb, "edit windows");
    if (!parent || !e || !path_wb) goto out;
    g_wb_edit = e;

    SendMessageW(e, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_break_w);
    SendMessageW(e, EM_SETSEL, 2, 2);
    g_wb_calls = 0;
    ctrl_key(e, VK_RIGHT);
    CHECK(g_wb_calls == 1 && g_wb_code == WB_RIGHT && g_wb_cur == 2 && g_wb_len == 11 && caret_of(e) == 3,
          "Ctrl+Right asks WB_RIGHT (%d %d %d %d, caret %lu)", g_wb_calls, g_wb_code, g_wb_cur, g_wb_len, caret_of(e));
    SendMessageW(e, EM_SETSEL, 5, 5);
    ctrl_key(e, VK_LEFT);
    CHECK(g_wb_code == WB_LEFT && g_wb_cur == 5 && caret_of(e) == 1, "Ctrl+Left asks WB_LEFT (caret %lu)", caret_of(e));

    /* the procedure empties the edit and returns an offset into the old text: the caret stays inside the new text */
    WCHAR big[101];
    for (int i = 0; i < 100; i++) big[i] = L'a' + i % 26;
    big[100] = 0;
    SetWindowTextW(e, big);
    SendMessageW(e, EM_SETSEL, 10, 10);
    g_wb_mode = 1;
    ctrl_key(e, VK_RIGHT);
    g_wb_mode = 0;
    CHECK(GetWindowTextLengthW(e) == 0 && caret_of(e) == 0, "SetWindowText in the procedure (caret %lu)", caret_of(e));

    /* comctl32's path procedure on a Unicode and an ANSI user32 edit: always gets WCHARs */
    SetWindowTextW(e, L"ab\\cd.ef");
    path_wb(e, TRUE);
    SendMessageW(e, EM_SETSEL, 0, 0);
    ctrl_key(e, VK_RIGHT);
    CHECK(caret_of(e) == 2, "path procedure Ctrl+Right (caret %lu)", caret_of(e));
    ctrl_key(e, VK_RIGHT);
    CHECK(caret_of(e) == 5, "path procedure Ctrl+Right again (caret %lu)", caret_of(e));
    HWND ea = CreateWindowExA(0, "Edit", "ab\\cd.ef", WS_CHILD, 0, 30, 150, 20, parent, (HMENU)91, NULL, NULL);
    CHECK(ea && !IsWindowUnicode(ea), "ANSI edit");
    if (ea) {
        path_wb(ea, TRUE);
        SendMessageA(ea, EM_SETSEL, 0, 0);
        ctrl_key(ea, VK_RIGHT);
        CHECK(caret_of(ea) == 2, "path procedure on an ANSI edit (caret %lu)", caret_of(ea));
        SendMessageA(ea, EM_SETSEL, 8, 8);
        ctrl_key(ea, VK_LEFT);
        CHECK(caret_of(ea) == 5, "path procedure Ctrl+Left on an ANSI edit (caret %lu)", caret_of(ea));
        /* a program's procedure on an ANSI user32 edit gets the line in the ANSI code page */
        SendMessageA(ea, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_break_a);
        SetWindowTextA(ea, "xyz abc");
        SendMessageA(ea, EM_SETSEL, 1, 1);
        memset(g_wb_text, 0, sizeof g_wb_text);
        ctrl_key(ea, VK_RIGHT);
        CHECK(g_wb_cur == 1 && g_wb_len == 7 && !memcmp(g_wb_text, "xyz abc", 7) && caret_of(ea) == 4,
              "ANSI procedure (%d %d '%s', caret %lu)", g_wb_cur, g_wb_len, g_wb_text, caret_of(ea));
    }

    /* the procedure destroys the edit: no crash, the window is gone */
    SendMessageW(e, EM_SETWORDBREAKPROC, 0, (LPARAM)edit_break_w);
    SetWindowTextW(e, big);
    SendMessageW(e, EM_SETSEL, 10, 10);
    g_wb_mode = 2;
    ctrl_key(e, VK_LEFT);
    g_wb_mode = 0;
    CHECK(!IsWindow(e), "DestroyWindow in the procedure");
out:
    if (parent) DestroyWindow(parent);
}

static void test_comctl32_wraps(HMODULE cc)
{
    int (WINAPI *draw_text)(HDC, LPCWSTR, int, RECT *, UINT) = (void *)ord(cc, 415);
    int (WINAPI *draw_text_ex)(HDC, LPWSTR, int, RECT *, UINT, DRAWTEXTPARAMS *) = (void *)ord(cc, 416);
    BOOL (WINAPI *ext_text_out)(HDC, int, int, UINT, const RECT *, LPCWSTR, UINT, const INT *) = (void *)ord(cc, 417);
    BOOL (WINAPI *char_width)(HDC, UINT, UINT, INT *) = (void *)ord(cc, 418);
    BOOL (WINAPI *extent)(HDC, LPCWSTR, int, SIZE *) = (void *)ord(cc, 419);
    BOOL (WINAPI *extent32)(HDC, LPCWSTR, int, SIZE *) = (void *)ord(cc, 420);
    BOOL (WINAPI *text_out)(HDC, int, int, LPCWSTR, int) = (void *)ord(cc, 421);
    CHECK(draw_text && draw_text_ex && ext_text_out && char_width && extent && extent32 && text_out, "comctl32 #415-#421");
    if (!draw_text || !draw_text_ex || !ext_text_out || !char_width || !extent || !extent32 || !text_out) return;
    HDC dc = CreateCompatibleDC(NULL);
    CHECK(dc != NULL, "memory DC");
    if (!dc) return;
    SIZE a = { 0 }, b = { 0 };
    CHECK(extent32(dc, L"Hello", 5, &a) && GetTextExtentPoint32W(dc, L"Hello", 5, &b) && a.cx == b.cx && a.cy == b.cy && a.cx > 0,
          "GetTextExtentPoint32Wrap");
    CHECK(extent(dc, L"Hello", 5, &a) && GetTextExtentPointW(dc, L"Hello", 5, &b) && a.cx == b.cx && a.cy == b.cy, "GetTextExtentPointWrap");
    INT w1[3] = { 0 }, w2[3] = { 0 };
    CHECK(char_width(dc, 'A', 'C', w1) && GetCharWidthW(dc, 'A', 'C', w2) && !memcmp(w1, w2, sizeof w1) && w1[0] > 0, "GetCharWidthWrap");
    RECT r1 = { 0, 0, 300, 0 }, r2 = r1;
    int h1 = draw_text(dc, L"Hello", -1, &r1, DT_CALCRECT), h2 = DrawTextW(dc, L"Hello", -1, &r2, DT_CALCRECT);
    CHECK(h1 > 0 && h1 == h2 && EqualRect(&r1, &r2), "DrawTextWrap DT_CALCRECT");
    WCHAR buf[16] = L"Hello";
    RECT r3 = { 0, 0, 300, 0 };
    CHECK(draw_text_ex(dc, buf, -1, &r3, DT_CALCRECT, NULL) == h2 && EqualRect(&r3, &r2), "DrawTextExPrivWrap DT_CALCRECT");
    CHECK(text_out(dc, 0, 0, L"x", 1), "TextOutWrap");
    CHECK(ext_text_out(dc, 0, 0, 0, NULL, L"x", 1, NULL), "ExtTextOutWrap");
    CHECK(!text_out(NULL, 0, 0, L"x", 1), "TextOutWrap without a DC fails");
    CHECK(!extent32(NULL, L"x", 1, &a), "GetTextExtentPoint32Wrap without a DC fails");
    DeleteDC(dc);
}

/* ------------------------------------------------------------------ shlwapi */
static void test_shlwapi(void)
{
    HMODULE s = LoadLibraryA("shlwapi.dll");
    BOOL (WINAPI *type3)(LPWSTR, INT, LPWORD) = (void *)ord(s, 35);
    int (WINAPI *cmp_alt)(LCID, DWORD, LPCWSTR, int, LPCWSTR, int) = (void *)ord(s, 159);
    BOOL (WINAPI *crack)(LPCWSTR, DWORD, DWORD, URL_COMPONENTSW *) = (void *)ord(s, 480);
    CHECK(type3 && cmp_alt && crack, "shlwapi #35/#159/#480");
    if (!type3 || !cmp_alt || !crack) return;
    WCHAR str[] = L"aA1 ";
    WORD t1[4] = { 0 }, t2[4] = { 0 };
    CHECK(type3(str, 4, t1) && GetStringTypeW(CT_CTYPE3, str, 4, t2) && !memcmp(t1, t2, sizeof t1), "GetStringType3ExW = CT_CTYPE3");
    CHECK(t1[0] & C3_ALPHA, "'a' is C3_ALPHA");
    SetLastError(0xdeadbeef);
    BOOL ok = type3(NULL, 4, t1);
    DWORD e1 = GetLastError();
    SetLastError(0xdeadbeef);
    BOOL ok2 = GetStringTypeW(CT_CTYPE3, NULL, 4, t2);
    CHECK(!ok && ok == ok2 && e1 == GetLastError(), "NULL string fails as GetStringTypeW (%lu)", e1);

    CHECK(cmp_alt(0x0409, NORM_IGNORECASE, L"abc", -1, L"ABC", -1) == CSTR_EQUAL, "CompareStringAltW ignore case");
    CHECK(cmp_alt(0x0409, 0, L"a", -1, L"b", -1) == CSTR_LESS_THAN, "CompareStringAltW order");
    SetLastError(0xdeadbeef);
    CHECK(cmp_alt(0x0409, 0x80000000, L"a", -1, L"b", -1) == 0 && GetLastError() == ERROR_INVALID_FLAGS, "bad flags");
    SetLastError(0xdeadbeef);
    CHECK(cmp_alt(0x0409, 0, NULL, -1, L"b", -1) == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "NULL string");

    URL_COMPONENTSW uc;
    memset(&uc, 0, sizeof uc);
    uc.dwStructSize = sizeof uc;
    uc.dwHostNameLength = uc.dwUrlPathLength = uc.dwSchemeLength = 1;
    CHECK(crack(L"http://host.example:8080/path/x?q=1", 0, 0, &uc), "UrlCrackW");
    CHECK(uc.nScheme == INTERNET_SCHEME_HTTP && uc.nPort == 8080 && uc.dwHostNameLength == 12 && uc.lpszHostName &&
          !wcsncmp(uc.lpszHostName, L"host.example", 12), "UrlCrackW components");
    URL_COMPONENTSW bad;
    memset(&bad, 0, sizeof bad);
    bad.dwStructSize = sizeof bad;
    SetLastError(0xdeadbeef);
    ok = crack(L"not a url", 0, 0, &bad);
    e1 = GetLastError();
    SetLastError(0xdeadbeef);
    ok2 = InternetCrackUrlW(L"not a url", 0, 0, &bad);
    CHECK(!ok && ok == ok2 && e1 == GetLastError(), "invalid url fails as InternetCrackUrlW (%lu)", e1);
}

/* ------------------------------------------------------------------ wininet */
static void test_wininet(void)
{
    HMODULE w = LoadLibraryA("wininet.dll");
    BOOL (WINAPI *legal_a)(LPCSTR, LPCSTR) = (void *)ord(w, 116);
    BOOL (WINAPI *legal_w)(LPCWSTR, LPCWSTR) = (void *)ord(w, 117);
    CHECK(legal_a && legal_w, "wininet #116/#117");
    if (!legal_a || !legal_w) return;
    CHECK(legal_w(L"example.com", L"www.example.com"), "suffix at a label boundary");
    CHECK(legal_w(L"example.com", L"example.com"), "same domain");
    CHECK(legal_w(L"EXAMPLE.com", L"www.example.COM"), "case-insensitive");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L"ample.com", L"www.example.com") && GetLastError() == ERROR_INVALID_PARAMETER, "not at a label boundary");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L"other.com", L"www.example.com") && GetLastError() == ERROR_INVALID_PARAMETER, "other domain");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L".example.com", L"www.example.com") && GetLastError() == ERROR_INVALID_NAME, "leading dot");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L"example.com", L".example.com") && GetLastError() == ERROR_INVALID_NAME, "leading dot in the host");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L"", L"example.com") && GetLastError() == ERROR_INVALID_NAME, "empty domain");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L"com", L"example.com") && GetLastError() == 0xdeadbeef, "a dotless domain fails without an error code");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L"www.example.com", L"example.com") && GetLastError() == 0xdeadbeef, "domain longer than the host");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(NULL, L"example.com") && GetLastError() == ERROR_INVALID_PARAMETER, "NULL domain");
    SetLastError(0xdeadbeef);
    CHECK(!legal_w(L"example.com", NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "NULL host");
    CHECK(legal_a("example.com", "www.example.com"), "ANSI form");
    SetLastError(0xdeadbeef);
    CHECK(!legal_a("ample.com", "www.example.com") && GetLastError() == ERROR_INVALID_PARAMETER, "ANSI mismatch");
    SetLastError(0xdeadbeef);
    CHECK(!legal_a(NULL, "example.com") && GetLastError() == ERROR_INVALID_PARAMETER, "ANSI NULL");
}

/* ------------------------------------------------------------------ msvcrt __libm_sse2_* (i386 only) */
#ifdef __i386__
#define XCLOB "eax", "ecx", "edx", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "memory", "cc"
__attribute__((target("sse2"), noinline)) static double sse2_d1(FARPROC fn, double x)
{
    double r;
    __asm__ volatile("movsd %1, %%xmm0\n\tcall *%2\n\tmovsd %%xmm0, %0" : "=m"(r) : "m"(x), "r"(fn) : "xmm0", XCLOB);
    return r;
}
__attribute__((target("sse2"), noinline)) static double sse2_d2(FARPROC fn, double x, double y)
{
    double r;
    __asm__ volatile("movsd %1, %%xmm0\n\tmovsd %2, %%xmm1\n\tcall *%3\n\tmovsd %%xmm0, %0"
                     : "=m"(r) : "m"(x), "m"(y), "r"(fn) : "xmm0", XCLOB);
    return r;
}
__attribute__((target("sse2"), noinline)) static float sse2_f1(FARPROC fn, float x)
{
    float r;
    __asm__ volatile("movss %1, %%xmm0\n\tcall *%2\n\tmovss %%xmm0, %0" : "=m"(r) : "m"(x), "r"(fn) : "xmm0", XCLOB);
    return r;
}
__attribute__((target("sse2"), noinline)) static float sse2_f2(FARPROC fn, float x, float y)
{
    float r;
    __asm__ volatile("movss %1, %%xmm0\n\tmovss %2, %%xmm1\n\tcall *%3\n\tmovss %%xmm0, %0"
                     : "=m"(r) : "m"(x), "m"(y), "r"(fn) : "xmm0", XCLOB);
    return r;
}
#endif

static void test_libm_sse2(void)
{
    HMODULE m = LoadLibraryA("msvcrt.dll");
#ifdef __i386__
    static const struct { const char *name; double x, want; } d1[] = {
        { "__libm_sse2_acos", 0.5, 1.0471975511965979 }, { "__libm_sse2_asin", 0.5, 0.5235987755982989 },
        { "__libm_sse2_atan", 1.0, 0.7853981633974483 }, { "__libm_sse2_cos", 0.5, 0.8775825618903728 },
        { "__libm_sse2_exp", 1.0, 2.718281828459045 }, { "__libm_sse2_log", 2.718281828459045, 1.0 },
        { "__libm_sse2_log10", 1000.0, 3.0 }, { "__libm_sse2_sin", 0.5, 0.479425538604203 },
        { "__libm_sse2_tan", 0.5, 0.5463024898437905 },
    };
    for (size_t i = 0; i < sizeof d1 / sizeof d1[0]; i++) {
        FARPROC f = GetProcAddress(m, d1[i].name);
        CHECK(f != NULL, "%s exported", d1[i].name);
        if (f) { double r = sse2_d1(f, d1[i].x); CHECK(fabs(r - d1[i].want) < 1e-12, "%s = %.17g", d1[i].name, r); }
    }
    FARPROC f = GetProcAddress(m, "__libm_sse2_atan2");
    CHECK(f && fabs(sse2_d2(f, 1.0, 1.0) - 0.7853981633974483) < 1e-12, "__libm_sse2_atan2");
    f = GetProcAddress(m, "__libm_sse2_pow");
    CHECK(f && sse2_d2(f, 2.0, 10.0) == 1024.0, "__libm_sse2_pow");
    f = GetProcAddress(m, "__libm_sse2_acos");
    CHECK(f && isnan(sse2_d1(f, 2.0)), "acos(2) is NaN");
    static const struct { const char *name; float x, want; } f1[] = {
        { "__libm_sse2_acosf", 0.5f, 1.0471976f }, { "__libm_sse2_asinf", 0.5f, 0.5235988f },
        { "__libm_sse2_atanf", 1.0f, 0.7853982f }, { "__libm_sse2_cosf", 0.5f, 0.8775826f },
        { "__libm_sse2_expf", 1.0f, 2.7182817f }, { "__libm_sse2_logf", 2.7182817f, 1.0f },
        { "__libm_sse2_log10f", 1000.0f, 3.0f }, { "__libm_sse2_sinf", 0.5f, 0.47942555f },
        { "__libm_sse2_tanf", 0.5f, 0.5463025f },
    };
    for (size_t i = 0; i < sizeof f1 / sizeof f1[0]; i++) {
        f = GetProcAddress(m, f1[i].name);
        CHECK(f != NULL, "%s exported", f1[i].name);
        if (f) { float r = sse2_f1(f, f1[i].x); CHECK(fabsf(r - f1[i].want) < 1e-5f, "%s = %.9g", f1[i].name, (double)r); }
    }
    f = GetProcAddress(m, "__libm_sse2_powf");
    CHECK(f && sse2_f2(f, 2.0f, 10.0f) == 1024.0f, "__libm_sse2_powf");
#else
    CHECK(!GetProcAddress(m, "__libm_sse2_sin"), "64-bit msvcrt has no __libm_sse2_sin");
#endif
}

int main(void)
{
    test_user32();
    HMODULE cc = LoadLibraryA("comctl32.dll");
    CHECK(cc != NULL, "comctl32");
    test_comctl32_notify(cc);
    test_edit_wordbreak(cc);
    test_comctl32_wraps(cc);
    test_shlwapi();
    test_wininet();
    test_libm_sse2();
    if (g_fail) { printf("WAVE_1026 FAIL (%d)\n", g_fail); return 1; }
    printf("WAVE_1026 OK\n");
    return 0;
}
