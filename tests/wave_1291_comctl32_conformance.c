/* Wave 1291: Win11 26100 comctl32 conformance fixes regression test
 *  - Static SS_BITMAP with no bitmap: v5 does not fill with WM_CTLCOLORSTATIC; v6 fills
 *  - SysPager PGM_SETCHILD: brings active child to top of Z-order so switching back delivers WM_WINDOWPOSCHANGED
 *  - SetWindowSubclass: ANSI->Unicode WNDPROC handle via GetWindowLongPtrA, real proc via W,
 *    preserving Unicode on GWLP_WNDPROC restore, and CC32SubclassInfo property lifecycle
 *  - DateTime DTM_SETRANGE: Win11 previous-range inverted-index swap & date-only clamping preserving time
 *  - UpDown UDM_SETBUDDY: WM_STYLECHANGING/WM_STYLECHANGED before SWP, rect preserved on UDM_SETBUDDY(0,0),
 *    and WM_PARENTNOTIFY(WM_CREATE / WM_DESTROY) honoring WS_EX_NOPARENTNOTIFY
 */
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int fails = 0;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL(%d): ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

#define IS_WNDPROC_HANDLE(p) ((((ULONG_PTR)(p)) >> 16) == 0xFFFF)

/* ---- 1. Static SS_BITMAP v5 vs v6 background fill ---- */
static LRESULT CALLBACK static_host_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_CTLCOLORSTATIC)
        return (LRESULT)GetStockObject(BLACK_BRUSH);
    return DefWindowProcA(h, m, w, l);
}

static COLORREF probe_empty_ss_bitmap(HWND host)
{
    HWND st = CreateWindowA("STATIC", NULL, WS_CHILD | WS_VISIBLE | SS_BITMAP,
                            0, 0, 40, 40, host, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(st != NULL, "CreateWindow STATIC SS_BITMAP failed");
    if (!st) return (COLORREF)-1;
    InvalidateRect(host, NULL, TRUE);
    UpdateWindow(host);
    InvalidateRect(st, NULL, FALSE);
    UpdateWindow(st);
    HDC dc = GetDC(st);
    COLORREF px = GetPixel(dc, 10, 10);
    ReleaseDC(st, dc);
    DestroyWindow(st);
    return px;
}

static void test_static_ss_bitmap_v5_v6(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = static_host_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hbrBackground = (HBRUSH)GetStockObject(WHITE_BRUSH);
    wc.lpszClassName = "W1291StaticHost";
    RegisterClassA(&wc);

    HWND host = CreateWindowA("W1291StaticHost", "host", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 120, 120, NULL, NULL, wc.hInstance, NULL);
    CHECK(host != NULL, "CreateWindow static host failed");
    if (!host) return;

    /* v5 / user32 STATIC: empty SS_BITMAP must NOT fill with BLACK_BRUSH */
    COLORREF px_v5 = probe_empty_ss_bitmap(host);
    CHECK(px_v5 != 0, "v5 empty SS_BITMAP painted black (px=0x%08lx)", (unsigned long)px_v5);

    /* Activate comctl32 v6 manifest and re-test */
    static const char manifest_xml[] =
        "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?>\r\n"
        "<assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\">\r\n"
        "  <dependency><dependentAssembly>\r\n"
        "    <assemblyIdentity type=\"win32\" name=\"Microsoft.Windows.Common-Controls\" "
        "version=\"6.0.0.0\" processorArchitecture=\"*\" publicKeyToken=\"6595b64144ccf1df\" language=\"*\"/>\r\n"
        "  </dependentAssembly></dependency>\r\n"
        "</assembly>\r\n";
    char tmp_dir[MAX_PATH], mf_path[MAX_PATH];
    DWORD n = GetTempPathA(sizeof(tmp_dir), tmp_dir);
    CHECK(n > 0 && n < sizeof(tmp_dir) - 32, "GetTempPathA failed");
    snprintf(mf_path, sizeof(mf_path), "%sw1291_cc6_%lu.manifest", tmp_dir, (unsigned long)GetCurrentProcessId());
    HANDLE hf = CreateFileA(mf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "CreateFile manifest failed gle=%lu", (unsigned long)GetLastError());
    if (hf != INVALID_HANDLE_VALUE) {
        DWORD wr = 0;
        WriteFile(hf, manifest_xml, (DWORD)(sizeof(manifest_xml) - 1), &wr, NULL);
        CloseHandle(hf);

        ACTCTXA ctx;
        memset(&ctx, 0, sizeof(ctx));
        ctx.cbSize = sizeof(ctx);
        ctx.lpSource = mf_path;
        HANDLE hctx = CreateActCtxA(&ctx);
        CHECK(hctx != INVALID_HANDLE_VALUE, "CreateActCtxA failed gle=%lu", (unsigned long)GetLastError());
        if (hctx != INVALID_HANDLE_VALUE) {
            ULONG_PTR cookie = 0;
            BOOL act = ActivateActCtx(hctx, &cookie);
            CHECK(act, "ActivateActCtx failed");
            if (act) {
                COLORREF px_v6 = probe_empty_ss_bitmap(host);
                CHECK(px_v6 == 0, "v6 empty SS_BITMAP expected black (0), got 0x%08lx", (unsigned long)px_v6);
                DeactivateActCtx(0, cookie);
            }
            ReleaseActCtx(hctx);
        }
        DeleteFileA(mf_path);
    }

    DestroyWindow(host);
}

/* ---- 2. Pager PGM_SETCHILD Z-order & WM_WINDOWPOSCHANGED ---- */
static int g_child1_wpc = 0;
static HWND g_pager_child1 = NULL;
static LRESULT CALLBACK pager_child_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (h == g_pager_child1 && m == WM_WINDOWPOSCHANGED)
        g_child1_wpc++;
    return DefWindowProcA(h, m, w, l);
}

static void test_pager_switch_child(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1291PagerParent";
    RegisterClassA(&wc);
    wc.lpfnWndProc = pager_child_proc;
    wc.lpszClassName = "W1291PagerChild";
    RegisterClassA(&wc);

    HWND par = CreateWindowA("W1291PagerParent", "p", WS_OVERLAPPED | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    HWND pager = CreateWindowA(WC_PAGESCROLLERA, "pg", WS_CHILD | WS_BORDER | WS_VISIBLE | PGS_HORZ,
                               0, 0, 100, 100, par, NULL, wc.hInstance, NULL);
    HWND c1 = CreateWindowA("W1291PagerChild", "c1", WS_CHILD | WS_BORDER | WS_VISIBLE,
                            0, 0, 300, 300, pager, (HMENU)1, wc.hInstance, NULL);
    HWND c2 = CreateWindowA("W1291PagerChild", "c2", WS_CHILD | WS_BORDER,
                            0, 0, 300, 300, pager, (HMENU)2, wc.hInstance, NULL);
    g_pager_child1 = c1;
    CHECK(par && pager && c1 && c2, "pager window creation failed");
    if (par && pager && c1 && c2) {
        g_child1_wpc = 0;
        SendMessageA(pager, PGM_SETCHILD, 0, (LPARAM)c1);
        CHECK(g_child1_wpc == 1, "initial PGM_SETCHILD(c1) expected 1 WM_WINDOWPOSCHANGED, got %d", g_child1_wpc);

        SendMessageA(pager, PGM_SETCHILD, 0, (LPARAM)c2);
        CHECK(!IsWindowVisible(c2), "hidden c2 must remain hidden after PGM_SETCHILD");

        g_child1_wpc = 0;
        SendMessageA(pager, PGM_SETCHILD, 0, (LPARAM)c1);
        CHECK(g_child1_wpc == 1, "switch back PGM_SETCHILD(c1) expected 1 WM_WINDOWPOSCHANGED, got %d", g_child1_wpc);
    }
    if (par) DestroyWindow(par);
}

/* ---- 3. SetWindowSubclass ANSI->Unicode WNDPROC handle & CC32SubclassInfo ---- */
static int g_sub_hits = 0;
static LRESULT CALLBACK test_sub_proc(HWND h, UINT m, WPARAM w, LPARAM l, UINT_PTR id, DWORD_PTR ref)
{
    if (m == WM_USER + 77) { g_sub_hits++; return (LRESULT)ref; }
    return DefSubclassProc(h, m, w, l);
}

static WNDPROC g_ext_prev = NULL;
static LRESULT CALLBACK ext_wndproc_a(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return CallWindowProcA(g_ext_prev, h, m, w, l);
}
static LRESULT CALLBACK ext_wndproc_w(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return CallWindowProcW(g_ext_prev, h, m, w, l);
}

static void test_subclass_wndproc_and_prop(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = DefWindowProcA;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1291SubAnsi";
    RegisterClassA(&wc);

    HWND h = CreateWindowA("W1291SubAnsi", "s", WS_OVERLAPPED, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    CHECK(h != NULL, "CreateWindow ANSI failed");
    if (!h) return;

    CHECK(!IsWindowUnicode(h), "ANSI window should start non-Unicode");
    CHECK(GetPropA(h, "CC32SubclassInfo") == NULL, "CC32SubclassInfo must be absent before subclass");

    WNDPROC orig_a = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
    CHECK(SetWindowSubclass(h, test_sub_proc, 10, 0x1234), "SetWindowSubclass failed");
    CHECK(IsWindowUnicode(h), "SetWindowSubclass must convert ANSI window to Unicode");
    CHECK(GetPropA(h, "CC32SubclassInfo") != NULL, "CC32SubclassInfo property missing while subclassed");

    WNDPROC wp_a = (WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC);
    WNDPROC wp_w = (WNDPROC)GetWindowLongPtrW(h, GWLP_WNDPROC);
    CHECK(IS_WNDPROC_HANDLE(wp_a), "GetWindowLongPtrA(GWLP_WNDPROC) must return WNDPROC handle, got %p", (void *)wp_a);
    CHECK(!IS_WNDPROC_HANDLE(wp_w) && wp_w != NULL, "GetWindowLongPtrW(GWLP_WNDPROC) must return real proc, got %p", (void *)wp_w);

    /* External ANSI subclass & restore via WNDPROC handle must keep Unicode */
    g_ext_prev = (WNDPROC)SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)ext_wndproc_a);
    CHECK(IS_WNDPROC_HANDLE(g_ext_prev), "SetWindowLongPtrA must return WNDPROC handle, got %p", (void *)g_ext_prev);
    CHECK(!IsWindowUnicode(h), "after SetWindowLongPtrA(ext_a) window should be ANSI");
    g_sub_hits = 0;
    CHECK(SendMessageA(h, WM_USER + 77, 0, 0) == 0x1234 && g_sub_hits == 1, "CallWindowProcA through handle failed");
    SetWindowLongPtrA(h, GWLP_WNDPROC, (LONG_PTR)g_ext_prev);
    CHECK(IsWindowUnicode(h), "restoring WNDPROC handle via SetWindowLongPtrA must restore Unicode");

    /* External Unicode subclass & restore via real comctl32 thunk must keep Unicode */
    g_ext_prev = (WNDPROC)SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)ext_wndproc_w);
    CHECK(!IS_WNDPROC_HANDLE(g_ext_prev) && g_ext_prev == wp_w, "SetWindowLongPtrW returned unexpected %p", (void *)g_ext_prev);
    SetWindowLongPtrW(h, GWLP_WNDPROC, (LONG_PTR)g_ext_prev);
    CHECK(IsWindowUnicode(h), "restoring comctl32 thunk via SetWindowLongPtrW must keep Unicode");

    CHECK(RemoveWindowSubclass(h, test_sub_proc, 10), "RemoveWindowSubclass failed");
    CHECK(GetPropA(h, "CC32SubclassInfo") == NULL, "CC32SubclassInfo must be removed after RemoveWindowSubclass");
    CHECK(!IsWindowUnicode(h), "ANSI window must return to ANSI after RemoveWindowSubclass");
    CHECK((WNDPROC)GetWindowLongPtrA(h, GWLP_WNDPROC) == orig_a, "original ANSI proc not restored");

    /* Destroy while subclassed cleans up cleanly */
    CHECK(SetWindowSubclass(h, test_sub_proc, 11, 0x5678), "re-install subclass failed");
    DestroyWindow(h);
}

/* ---- 4. DateTime DTM_SETRANGE inverted-range swap & date-only clamp ---- */
static void fill_st(SYSTEMTIME *s, WORD y, WORD mo, WORD dow, WORD d, WORD h, WORD mi, WORD sec, WORD ms)
{
    s->wYear = y; s->wMonth = mo; s->wDayOfWeek = dow; s->wDay = d;
    s->wHour = h; s->wMinute = mi; s->wSecond = sec; s->wMilliseconds = ms;
}

static int eq_date(const SYSTEMTIME *a, const SYSTEMTIME *b)
{
    return a->wYear == b->wYear && a->wMonth == b->wMonth && a->wDayOfWeek == b->wDayOfWeek && a->wDay == b->wDay;
}
static int eq_time(const SYSTEMTIME *a, const SYSTEMTIME *b)
{
    return a->wHour == b->wHour && a->wMinute == b->wMinute && a->wSecond == b->wSecond && a->wMilliseconds == b->wMilliseconds;
}

static void test_datetime_inverted_range(void)
{
    HWND dt = CreateWindowExA(0, DATETIMEPICK_CLASSA, NULL, WS_POPUP | DTS_SHOWNONE,
                              0, 0, 120, 24, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(dt != NULL, "CreateWindow DateTime failed");
    if (!dt) return;

    SYSTEMTIME orig, st[2], got[2];
    fill_st(&orig, 2007, 2, 4, 15, 2, 2, 2, 2);
    CHECK(SendMessageA(dt, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&orig) == 1, "DTM_SETSYSTEMTIME orig failed");

    /* Call 1: min > max stores unswapped on Win11 and clamps cur's date (preserving time) */
    fill_st(&st[0], 2007, 3, 2, 31, 23, 59, 59, 999);
    fill_st(&st[1], 1980, 1, 3, 23, 14, 34, 37, 465);
    CHECK(SendMessageA(dt, DTM_SETRANGE, GDTR_MIN | GDTR_MAX, (LPARAM)st) == 1, "DTM_SETRANGE 1 failed");
    CHECK(SendMessageA(dt, DTM_GETRANGE, 0, (LPARAM)got) == (GDTR_MIN | GDTR_MAX), "DTM_GETRANGE 1 flags");
    CHECK(eq_date(&st[0], &got[0]) && eq_time(&st[0], &got[0]), "Call 1 min mismatch (%u)", got[0].wYear);
    CHECK(eq_date(&st[1], &got[1]) && eq_time(&st[1], &got[1]), "Call 1 max mismatch (%u)", got[1].wYear);

    CHECK(SendMessageA(dt, DTM_SETSYSTEMTIME, GDT_VALID, (LPARAM)&st[1]) == 1, "DTM_SETSYSTEMTIME 1980 failed");
    CHECK(SendMessageA(dt, DTM_GETSYSTEMTIME, 0, (LPARAM)&got[0]) == GDT_VALID, "DTM_GETSYSTEMTIME failed");
    CHECK(eq_date(&st[1], &got[0]), "cur date expected 1980-01-23, got %u-%u-%u", got[0].wYear, got[0].wMonth, got[0].wDay);
    CHECK(eq_time(&orig, &got[0]), "cur time should match orig (2:2:2.2), got %u:%u:%u.%u",
          got[0].wHour, got[0].wMinute, got[0].wSecond, got[0].wMilliseconds);

    /* Call 2: normal order {1980, 2007} gets flipped to {2007, 1980} because previous range was inverted */
    fill_st(&st[0], 1980, 1, 3, 23, 14, 34, 37, 465);
    fill_st(&st[1], 2007, 3, 2, 31, 23, 59, 59, 999);
    CHECK(SendMessageA(dt, DTM_SETRANGE, GDTR_MIN | GDTR_MAX, (LPARAM)st) == 1, "DTM_SETRANGE 2 failed");
    CHECK(SendMessageA(dt, DTM_GETRANGE, 0, (LPARAM)got) == (GDTR_MIN | GDTR_MAX), "DTM_GETRANGE 2 flags");
    CHECK(eq_date(&st[1], &got[0]) && eq_date(&st[0], &got[1]), "Call 2 expected swapped {2007,1980}, got {%u,%u}",
          got[0].wYear, got[1].wYear);

    /* Call 3: inverted {2007, 1980} gets flipped back to {1980, 2007} */
    fill_st(&st[0], 2007, 3, 2, 31, 23, 59, 59, 999);
    fill_st(&st[1], 1980, 1, 3, 23, 14, 34, 37, 465);
    CHECK(SendMessageA(dt, DTM_SETRANGE, GDTR_MIN | GDTR_MAX, (LPARAM)st) == 1, "DTM_SETRANGE 3 failed");
    CHECK(SendMessageA(dt, DTM_GETRANGE, 0, (LPARAM)got) == (GDTR_MIN | GDTR_MAX), "DTM_GETRANGE 3 flags");
    CHECK(eq_date(&st[1], &got[0]) && eq_date(&st[0], &got[1]), "Call 3 expected {1980,2007}, got {%u,%u}",
          got[0].wYear, got[1].wYear);

    /* Call 4: {1601, 30827} stays unswapped */
    fill_st(&st[0], 1601, 1, 0, 1, 0, 0, 0, 0);
    fill_st(&st[1], 30827, 12, 6, 31, 23, 59, 59, 999);
    CHECK(SendMessageA(dt, DTM_SETRANGE, GDTR_MIN | GDTR_MAX, (LPARAM)st) == 1, "DTM_SETRANGE 4 failed");
    CHECK(SendMessageA(dt, DTM_GETRANGE, 0, (LPARAM)got) == (GDTR_MIN | GDTR_MAX), "DTM_GETRANGE 4 flags");
    CHECK(got[0].wYear == 1601 && got[1].wYear == 30827, "Call 4 expected {1601,30827}, got {%u,%u}",
          got[0].wYear, got[1].wYear);

    DestroyWindow(dt);
}

/* ---- 5. UpDown buddy style/rect & WM_PARENTNOTIFY ---- */
static int g_pn_create_cnt = 0, g_pn_destroy_cnt = 0;
static WORD g_pn_create_id = 0, g_pn_destroy_id = 0;
static HWND g_pn_create_hwnd = NULL, g_pn_destroy_hwnd = NULL;

static LRESULT CALLBACK ud_parent_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_PARENTNOTIFY) {
        if (LOWORD(w) == WM_CREATE) {
            g_pn_create_cnt++;
            g_pn_create_id = HIWORD(w);
            g_pn_create_hwnd = (HWND)l;
        } else if (LOWORD(w) == WM_DESTROY) {
            g_pn_destroy_cnt++;
            g_pn_destroy_id = HIWORD(w);
            g_pn_destroy_hwnd = (HWND)l;
        }
    }
    return DefWindowProcA(h, m, w, l);
}

static WNDPROC g_ud_orig = NULL;
static int g_ud_style_before_swp = 0, g_ud_style_cnt = 0, g_ud_swp_seen = 0;
static LRESULT CALLBACK ud_spy_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_STYLECHANGING) {
        g_ud_style_cnt++;
        if (!g_ud_swp_seen) g_ud_style_before_swp++;
    } else if (m == WM_WINDOWPOSCHANGING) {
        g_ud_swp_seen++;
    }
    return CallWindowProcA(g_ud_orig, h, m, w, l);
}

static void test_updown_and_parentnotify(void)
{
    WNDCLASSA wc;
    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = ud_parent_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "W1291UdParent";
    RegisterClassA(&wc);

    HWND par = CreateWindowA("W1291UdParent", "p", WS_OVERLAPPED | WS_VISIBLE,
                             0, 0, 200, 200, NULL, NULL, wc.hInstance, NULL);
    CHECK(par != NULL, "CreateWindow ud parent failed");
    if (!par) return;

    /* Child WITH WS_EX_NOPARENTNOTIFY must NOT send WM_PARENTNOTIFY */
    g_pn_create_cnt = g_pn_destroy_cnt = 0;
    HWND quiet = CreateWindowExA(WS_EX_NOPARENTNOTIFY, "EDIT", "", WS_CHILD | WS_VISIBLE,
                                 0, 0, 50, 20, par, (HMENU)77, wc.hInstance, NULL);
    CHECK(quiet != NULL, "CreateWindow quiet edit failed");
    CHECK(g_pn_create_cnt == 0, "WS_EX_NOPARENTNOTIFY child sent WM_PARENTNOTIFY(WM_CREATE)");
    if (quiet) DestroyWindow(quiet);
    CHECK(g_pn_destroy_cnt == 0, "WS_EX_NOPARENTNOTIFY child sent WM_PARENTNOTIFY(WM_DESTROY)");

    /* Normal child edit + updown with ID 42 */
    HWND edit = CreateWindowExA(0, "EDIT", "", WS_CHILD | WS_BORDER | WS_VISIBLE,
                                10, 10, 100, 24, par, (HMENU)10, wc.hInstance, NULL);
    g_pn_create_cnt = g_pn_destroy_cnt = 0;
    g_pn_create_id = g_pn_destroy_id = 0;
    g_pn_create_hwnd = g_pn_destroy_hwnd = NULL;
    HWND ud = CreateWindowExA(0, UPDOWN_CLASSA, NULL,
                              WS_CHILD | WS_BORDER | WS_VISIBLE | UDS_ALIGNRIGHT | UDS_ARROWKEYS,
                              0, 0, 100, 100, par, (HMENU)42, wc.hInstance, NULL);
    CHECK(edit && ud, "CreateWindow edit/updown failed");
    CHECK(g_pn_create_cnt == 1 && g_pn_create_id == 42 && g_pn_create_hwnd == ud,
          "WM_PARENTNOTIFY(WM_CREATE) mismatch cnt=%d id=%u hwnd=%p (exp %p)",
          g_pn_create_cnt, g_pn_create_id, (void *)g_pn_create_hwnd, (void *)ud);

    /* Spy on updown messages during UDM_SETBUDDY(edit) */
    g_ud_orig = (WNDPROC)SetWindowLongPtrA(ud, GWLP_WNDPROC, (LONG_PTR)ud_spy_proc);
    g_ud_style_before_swp = g_ud_style_cnt = g_ud_swp_seen = 0;
    SendMessageA(ud, UDM_SETBUDDY, (WPARAM)edit, 0);
    CHECK(g_ud_style_cnt >= 2 && g_ud_style_before_swp >= 2 && g_ud_swp_seen >= 1,
          "UDM_SETBUDDY expected >=2 WM_STYLECHANGING before SWP, got style=%d before=%d swp=%d",
          g_ud_style_cnt, g_ud_style_before_swp, g_ud_swp_seen);
    CHECK(GetPropA(edit, "CC32SubclassInfo") != NULL, "updown buddy missing CC32SubclassInfo prop");

    /* Detach buddy (UDM_SETBUDDY 0,0) on non-UDS_HORZ updown must NOT resize updown */
    RECT r1, r2;
    GetClientRect(ud, &r1);
    SendMessageA(ud, UDM_SETBUDDY, 0, 0);
    GetClientRect(ud, &r2);
    CHECK(EqualRect(&r1, &r2), "UDM_SETBUDDY(0,0) resized updown (%ldx%ld -> %ldx%ld)",
          r1.right - r1.left, r1.bottom - r1.top, r2.right - r2.left, r2.bottom - r2.top);
    CHECK(GetPropA(edit, "CC32SubclassInfo") == NULL, "CC32SubclassInfo should be cleared after buddy detach");

    /* Destroy updown -> parent must receive WM_PARENTNOTIFY(WM_DESTROY) with id=42 */
    SetWindowLongPtrA(ud, GWLP_WNDPROC, (LONG_PTR)g_ud_orig);
    DestroyWindow(ud);
    CHECK(g_pn_destroy_cnt == 1 && g_pn_destroy_id == 42 && g_pn_destroy_hwnd == ud,
          "WM_PARENTNOTIFY(WM_DESTROY) mismatch cnt=%d id=%u hwnd=%p (exp %p)",
          g_pn_destroy_cnt, g_pn_destroy_id, (void *)g_pn_destroy_hwnd, (void *)ud);

    DestroyWindow(par);
}

int main(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof(icc), ICC_PAGESCROLLER_CLASS | ICC_DATE_CLASSES | ICC_UPDOWN_CLASS | ICC_STANDARD_CLASSES };
    InitCommonControlsEx(&icc);

    test_static_ss_bitmap_v5_v6();
    test_pager_switch_child();
    test_subclass_wndproc_and_prop();
    test_datetime_inverted_range();
    test_updown_and_parentnotify();

    if (fails) {
        printf("WAVE_1291 FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1291 OK\n");
    return 0;
}
