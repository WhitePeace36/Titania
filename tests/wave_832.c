/* Wave 832 regression test (Wine user32/comctl32 conformance): frame sizes for programs marked for a Windows before
 * Vista (no padded border; extended frame styles in AdjustWindowRectEx), CreateWindowEx's messages (CBT style without
 * WS_VISIBLE, WM_SIZE/WM_MOVE without WM_WINDOWPOSCHANGED, an overlapped window's at its first ShowWindow), focus on
 * activation, WM_STYLECHANGING/ED for an unchanged style, EndDialog enabling the owner, WM_GETOBJECT
 * OBJID_QUERYCLASSNAMEIDX and comctl32's class styles. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <commctrl.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (err %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define CHECKX(e, want) do { long long v_ = (long long)(e), w_ = (long long)(want); if (v_ != w_) { fprintf(stderr, "FAIL line %d: %s = %lld, want %lld\n", __LINE__, #e, v_, w_); fails++; } } while (0)

static UINT msgs[64]; static int nmsgs;
static void log_msg(UINT m) { if (nmsgs < 64) msgs[nmsgs++] = m; }
static int msg_index(UINT m) { for (int i = 0; i < nmsgs; i++) if (msgs[i] == m) return i; return -1; }

static LRESULT CALLBACK log_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    switch (m) {
    case WM_NCCREATE: case WM_NCCALCSIZE: case WM_CREATE: case WM_SIZE: case WM_MOVE: case WM_WINDOWPOSCHANGED:
    case WM_STYLECHANGING: case WM_STYLECHANGED: case WM_SHOWWINDOW: log_msg(m); break;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD cbt_style; static int cbt_seen;
static LRESULT CALLBACK cbt_proc(int code, WPARAM wp, LPARAM lp)
{
    if (code == HCBT_CREATEWND && !cbt_seen) { cbt_seen = 1; cbt_style = (DWORD)GetWindowLongA((HWND)wp, GWL_STYLE); }
    return CallNextHookEx(NULL, code, wp, lp);
}

static void test_frames(void)
{
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)GetModuleHandleA(NULL);
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const BYTE *)dos + dos->e_lfanew);
    int pad = nt->OptionalHeader.MajorSubsystemVersion >= 6 ? 4 : 0;
    /* Win11 26100 (sweep136 metrics, the same program with subsystem 4.0, 5.1, 5.2, 6.0 and 10.0): before 6.0 the padding is
     * in SM_CXFRAME and iBorderWidth, and only captioned windows that cannot be sized have a thinner frame */
    CHECKX(GetSystemMetrics(SM_CXPADDEDBORDER), pad);
    CHECKX(GetSystemMetrics(SM_CXFRAME), 8 - pad);
    CHECKX(GetSystemMetrics(SM_CYFRAME), 8 - pad);
    NONCLIENTMETRICSW ncm = { sizeof ncm };
    CHECK(SystemParametersInfoW(SPI_GETNONCLIENTMETRICS, sizeof ncm, &ncm, 0));
    CHECKX(ncm.iPaddedBorderWidth, pad);
    CHECKX(ncm.iBorderWidth, 5 - pad);

    const struct { DWORD style, ex; int border; } cases[] = {
        { WS_POPUP, WS_EX_STATICEDGE, 1 },              /* a lone static edge */
        { WS_POPUP, WS_EX_DLGMODALFRAME, 3 },           /* dialog frame + inner line */
        { WS_POPUP, WS_EX_DLGMODALFRAME | WS_EX_STATICEDGE, 3 },
        { WS_POPUP | WS_DLGFRAME, 0, 3 },
        { WS_POPUP | WS_BORDER, 0, 1 },
        { WS_POPUP, WS_EX_CLIENTEDGE, 2 },
        { WS_POPUP | WS_THICKFRAME, 0, 7 },
        { WS_CAPTION, 0, pad ? 8 : 3 },
        { WS_OVERLAPPEDWINDOW, WS_EX_TOOLWINDOW, 8 },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        RECT r = { 0, 0, 0, 0 };
        CHECK(AdjustWindowRectEx(&r, cases[i].style, FALSE, cases[i].ex));
        int want = cases[i].border;
        if (r.left != -want || r.right != want) { fprintf(stderr, "FAIL case %u: left %ld right %ld, want %d\n", i, r.left, r.right, want); fails++; }
    }
    RECT r = { 0, 0, 100, 100 };
    CHECK(AdjustWindowRectEx(&r, WS_OVERLAPPEDWINDOW, FALSE, 0));
    CHECKX(r.left, -8);
    CHECKX(r.top, -8 - GetSystemMetrics(SM_CYCAPTION));
    /* misuse: no rectangle */
    SetLastError(0xdeadbeef);
    CHECK(!AdjustWindowRectEx(NULL, WS_OVERLAPPEDWINDOW, FALSE, 0));
}

static void test_create_messages(void)
{
    HWND parent = CreateWindowExA(0, "W832Log", "p", WS_POPUP, 10, 10, 200, 200, NULL, NULL, NULL, NULL);
    CHECK(parent != NULL);

    /* a child: CBT sees the style without WS_VISIBLE; WM_SIZE then WM_MOVE after WM_CREATE, no WM_WINDOWPOSCHANGED */
    HHOOK hook = SetWindowsHookExA(WH_CBT, cbt_proc, NULL, GetCurrentThreadId());
    CHECK(hook != NULL);
    nmsgs = 0; cbt_seen = 0;
    HWND child = CreateWindowExA(0, "W832Log", "c", WS_CHILD | WS_VISIBLE, 5, 7, 50, 40, parent, NULL, NULL, NULL);
    UnhookWindowsHookEx(hook);
    CHECK(child != NULL);
    CHECK(cbt_seen);
    CHECK(!(cbt_style & WS_VISIBLE));
    CHECK(cbt_style & WS_CHILD);
    CHECK(msg_index(WM_NCCREATE) == 0);
    CHECK(msg_index(WM_CREATE) > msg_index(WM_NCCALCSIZE));
    CHECK(msg_index(WM_SIZE) > msg_index(WM_CREATE));
    CHECK(msg_index(WM_MOVE) > msg_index(WM_SIZE));
    /* the only WM_WINDOWPOSCHANGED is the WS_VISIBLE show's, after the size messages */
    CHECK(msg_index(WM_SHOWWINDOW) > msg_index(WM_MOVE));
    CHECK(msg_index(WM_WINDOWPOSCHANGED) > msg_index(WM_SHOWWINDOW));
    CHECK(GetWindowLongA(child, GWL_STYLE) & WS_VISIBLE);

    /* an overlapped window gets them at its first ShowWindow, once */
    nmsgs = 0;
    HWND top = CreateWindowExA(0, "W832Log", "t", WS_OVERLAPPEDWINDOW, 30, 30, 160, 120, NULL, NULL, NULL, NULL);
    CHECK(top != NULL);
    CHECK(msg_index(WM_CREATE) >= 0);
    CHECK(msg_index(WM_SIZE) < 0);
    CHECK(msg_index(WM_MOVE) < 0);
    nmsgs = 0;
    ShowWindow(top, SW_SHOW);
    CHECK(msg_index(WM_SHOWWINDOW) >= 0);
    CHECK(msg_index(WM_SIZE) > msg_index(WM_SHOWWINDOW));
    CHECK(msg_index(WM_MOVE) > msg_index(WM_SIZE));
    /* activation gave it the focus (DefWindowProc's WM_ACTIVATE) */
    CHECK(GetFocus() == top);
    nmsgs = 0;
    ShowWindow(top, SW_HIDE); ShowWindow(top, SW_SHOW);
    CHECK(msg_index(WM_SIZE) < 0);

    /* SetWindowLong with the same style still sends WM_STYLECHANGING/ED (styles and extended styles) */
    nmsgs = 0;
    LONG st = GetWindowLongA(child, GWL_STYLE);
    SetLastError(0xdeadbeef);
    CHECKX(SetWindowLongA(child, GWL_STYLE, st), st);
    CHECK(msg_index(WM_STYLECHANGING) >= 0 && msg_index(WM_STYLECHANGED) > msg_index(WM_STYLECHANGING));
    nmsgs = 0;
    LONG ex = GetWindowLongA(child, GWL_EXSTYLE);
    CHECKX(SetWindowLongA(child, GWL_EXSTYLE, ex), ex);
    CHECK(msg_index(WM_STYLECHANGING) >= 0 && msg_index(WM_STYLECHANGED) >= 0);
    /* misuse: a destroyed window */
    DestroyWindow(child);
    SetLastError(0xdeadbeef);
    CHECKX(SetWindowLongA(child, GWL_STYLE, st), 0);
    CHECKX(GetLastError(), ERROR_INVALID_WINDOW_HANDLE);
    DestroyWindow(top);
    DestroyWindow(parent);
}

static INT_PTR CALLBACK dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp) { (void)h; (void)m; (void)wp; (void)lp; return FALSE; }

static void test_end_dialog(void)
{
    HWND owner = CreateWindowExA(0, "W832Log", "o", WS_POPUP, 0, 0, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(owner != NULL);
    struct { DLGTEMPLATE t; WORD menu, cls, title; } tpl = { { WS_POPUP, 0, 0, 0, 0, 50, 50 }, 0, 0, 0 };
    HWND dlg = CreateDialogIndirectParamA(NULL, &tpl.t, owner, dlg_proc, 0);
    CHECK(dlg != NULL);
    /* whoever disabled it, EndDialog enables the owner */
    EnableWindow(owner, FALSE);
    CHECK(EndDialog(dlg, 7));
    CHECK(IsWindowEnabled(owner));
    DestroyWindow(dlg);
    /* failure: not a window; misuse: not a dialog */
    SetLastError(0xdeadbeef);
    CHECK(!EndDialog(dlg, 0));
    CHECKX(GetLastError(), ERROR_INVALID_WINDOW_HANDLE);
    EnableWindow(owner, FALSE);
    EndDialog(owner, 0);
    CHECK(!IsWindowEnabled(owner));
    DestroyWindow(owner);
}

static void test_class_name_index(void)
{
    INITCOMMONCONTROLSEX icc = { sizeof icc, ICC_WIN95_CLASSES };
    CHECK(InitCommonControlsEx(&icc));
    static const struct { const char *cls; LRESULT idx; } cases[] = {
        { "Button", 0x10002 }, { "Static", 0x10003 }, { "Edit", 0x10004 }, { "ListBox", 0x10000 },
        { "SysListView32", 0x10013 }, { "msctls_progress32", 0x1000d }, { "SysTreeView32", 0x10019 },
        { "W832Log", 0 },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        HWND h = CreateWindowExA(0, cases[i].cls, "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (!h) { fprintf(stderr, "FAIL: create %s (err %lu)\n", cases[i].cls, GetLastError()); fails++; continue; }
        LRESULT r = SendMessageA(h, WM_GETOBJECT, 0, (LPARAM)(LONG)OBJID_QUERYCLASSNAMEIDX);
        if (r != cases[i].idx) { fprintf(stderr, "FAIL: %s nameidx %#lx, want %#lx\n", cases[i].cls, (long)r, (long)cases[i].idx); fails++; }
        /* any other object id: nothing */
        CHECKX(SendMessageA(h, WM_GETOBJECT, 0, (LPARAM)(LONG)OBJID_CLIENT), 0);
        DestroyWindow(h);
    }
}

static void test_comctl32_class_styles(void)
{
    static const struct { const char *cls; UINT style; } cases[] = {
        { "msctls_trackbar32", CS_GLOBALCLASS }, { "msctls_progress32", CS_HREDRAW | CS_VREDRAW | CS_GLOBALCLASS },
        { "SysTabControl32", CS_DBLCLKS | CS_HREDRAW | CS_VREDRAW | CS_GLOBALCLASS },
        { "msctls_statusbar32", CS_DBLCLKS | CS_VREDRAW | CS_GLOBALCLASS }, { "SysListView32", CS_DBLCLKS | CS_GLOBALCLASS },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        WNDCLASSA wc;
        if (!GetClassInfoA(NULL, cases[i].cls, &wc)) { fprintf(stderr, "FAIL: no class %s\n", cases[i].cls); fails++; continue; }
        if (wc.style != cases[i].style) { fprintf(stderr, "FAIL: %s style %#x, want %#x\n", cases[i].cls, wc.style, cases[i].style); fails++; }
    }
}

int main(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = log_proc; wc.lpszClassName = "W832Log"; wc.hInstance = GetModuleHandleA(NULL);
    CHECK(RegisterClassA(&wc));
    test_frames();
    test_create_messages();
    test_end_dialog();
    test_class_name_index();
    test_comctl32_class_styles();
    if (fails) { printf("WAVE_832 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_832 OK\n");
    return 0;
}
