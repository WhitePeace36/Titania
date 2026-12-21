/*
 * Wave 1438 regression test:
 *  - user32:clipboard Win11 26100 parity (formats, synth EMF<->MFP, CF_LOCALE, GDI pin,
 *    WM_DESTROYCLIPBOARD/WM_RENDERFORMAT/WM_RENDERALLFORMATS/WM_DRAWCLIPBOARD/WM_CLIPBOARDUPDATE,
 *    owner DestroyWindow ordering, foreign-owner HGLOBAL conversion, cross-process FLS cleanup)
 *  - DD3 background SetActiveWindow + SetFocus isolation
 *  - comctl32 blockers (owned activation WM_WINDOWPOSCHANGING, DM_REPOSITION, DS_CENTER NULL owner,
 *    single-line EDIT WM_CREATE EN_UPDATE/EN_CHANGE)
 *  - user32:win / user32:msg / explorer:explorer fixes (modal/modeless EndDialog, WM_QUIT DIALOGEND,
 *    WS_EX_TOPMOST inheritance, SetParent cycle & WS_POPUP activation, owner SW_MINIMIZE,
 *    WM_NCLBUTTONDOWN HTCAPTION, SW_MINIMIZE SWP_SHOWWINDOW flags, button WM_SETTEXT WM_CTLCOLOR*,
 *    EDIT capture-before-focus, Shell_TrayWnd)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); } \
} while (0)

/* ---- Child process modes for cross-process clipboard tests ---- */
static int run_child_clip_exit_open(void)
{
    HWND h = CreateWindowA("STATIC", "child_clip", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    if (!h) return 10;
    if (!OpenClipboard(h)) return 11;
    if (!EmptyClipboard()) return 12;
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 16);
    if (!g) return 13;
    char *p = (char *)GlobalLock(g);
    strcpy(p, "from_child_1438");
    GlobalUnlock(g);
    if (!SetClipboardData(CF_TEXT, g)) return 14;
    /* Intentionally exit WITHOUT CloseClipboard(): FLS cleanup must close and notify listeners. */
    ExitProcess(0);
    return 0;
}

static int run_child_clip_hijack(void)
{
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 8);
    if (!g) return 20;
    strcpy((char *)GlobalLock(g), "hijack");
    GlobalUnlock(g);
    SetLastError(0);
    HANDLE r = SetClipboardData(CF_TEXT, g);
    DWORD err = GetLastError();
    if (r) return 21; /* MUST fail with ERROR_CLIPBOARD_NOT_OPEN */
    GlobalFree(g);
    return (err == ERROR_CLIPBOARD_NOT_OPEN) ? 0 : 22;
}

static int run_child_clip_dead_listeners(void)
{
    for (int i = 0; i < 16; i++) {
        HWND h = CreateWindowA("STATIC", "dead_l", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
        if (h) AddClipboardFormatListener(h);
    }
    /* Exit abruptly without removing listeners: parent must prune dead slots */
    TerminateProcess(GetCurrentProcess(), 0);
    return 0;
}

static int g_cb_called = 0;
static ULONG_PTR g_cb_data = 0;
static void CALLBACK tray_send_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    (void)h; (void)m; (void)res;
    g_cb_called++;
    g_cb_data = data;
}

struct render_race_ctx {
    HANDLE in_render_ev;
    HANDLE go_ev;
    BOOL set_failed;
    DWORD set_err;
};

static DWORD WINAPI render_other_thread(void *arg)
{
    struct render_race_ctx *c = (struct render_race_ctx *)arg;
    WaitForSingleObject(c->in_render_ev, 5000);
    HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 8);
    strcpy((char *)GlobalLock(g), "race");
    GlobalUnlock(g);
    SetLastError(0);
    HANDLE r = SetClipboardData(CF_TEXT, g);
    c->set_err = GetLastError();
    c->set_failed = (r == NULL);
    if (!r) GlobalFree(g);
    SetEvent(c->go_ev);
    return 0;
}

static struct render_race_ctx *g_render_race = NULL;

/* ---- 1. Clipboard Win11 parity ---- */
static int g_destroy_clip_count = -1;
static int g_render_all_seen = 0;
static int g_draw_clip_before_destroy = 0;
static int g_destroy_seen = 0;
static int g_clip_update_seen = 0;
static DWORD g_seq_before_render = 0;
static DWORD g_seq_after_render_set = 0;
static int g_render_fmt_seen = 0;

static LRESULT CALLBACK clip_owner_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROYCLIPBOARD) {
        g_destroy_clip_count = CountClipboardFormats();
        return 0;
    }
    if (m == WM_RENDERFORMAT) {
        g_render_fmt_seen++;
        if (g_render_race) {
            SetEvent(g_render_race->in_render_ev);
            WaitForSingleObject(g_render_race->go_ev, 5000);
        }
        if (wp == CF_TEXT) {
            g_seq_before_render = GetClipboardSequenceNumber();
            HGLOBAL g = GlobalAlloc(GMEM_MOVEABLE, 8);
            char *p = (char *)GlobalLock(g);
            strcpy(p, "delayed");
            GlobalUnlock(g);
            SetClipboardData(CF_TEXT, g);
            g_seq_after_render_set = GetClipboardSequenceNumber();
        }
        return 0;
    }
    if (m == WM_RENDERALLFORMATS) {
        g_render_all_seen++;
        return 0;
    }
    if (m == WM_DESTROY) {
        g_destroy_seen++;
        return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static LRESULT CALLBACK clip_viewer_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DRAWCLIPBOARD) {
        if (!g_destroy_seen) g_draw_clip_before_destroy++;
        return 0;
    }
    if (m == WM_CLIPBOARDUPDATE) {
        g_clip_update_seen++;
        return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_clipboard(const char *self_exe)
{
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = clip_owner_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "ClipOwner1438";
    RegisterClassA(&wc);
    wc.lpfnWndProc = clip_viewer_proc;
    wc.lpszClassName = "ClipViewer1438";
    RegisterClassA(&wc);

    HWND w1 = CreateWindowA("ClipOwner1438", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    HWND w2 = CreateWindowA("ClipOwner1438", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    HWND vw = CreateWindowA("ClipViewer1438", "", WS_POPUP, 0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    CHECK(w1 && w2 && vw, "clipboard windows created");

    /* SetClipboardData when OpenClipboard(NULL) and owner == NULL */
    CHECK(OpenClipboard(NULL), "OpenClipboard(NULL)");
    CHECK(EmptyClipboard(), "EmptyClipboard with NULL owner");
    HGLOBAL g0 = GlobalAlloc(GMEM_MOVEABLE, 4);
    memcpy(GlobalLock(g0), "ok\0", 3);
    GlobalUnlock(g0);
    CHECK(SetClipboardData(CF_TEXT, g0) != NULL, "SetClipboardData succeeds when open_wnd == owner == NULL");
    CloseClipboard();

    /* Reject CF_UNICODETEXT < 2 bytes; odd-length CF_UNICODETEXT zeroes last 2 bytes; reject discarded HGLOBAL */
    CHECK(OpenClipboard(w1), "OpenClipboard(w1)");
    CHECK(EmptyClipboard(), "EmptyClipboard(w1)");

    HGLOBAL g_small = GlobalAlloc(GMEM_MOVEABLE, 1);
    CHECK(SetClipboardData(CF_UNICODETEXT, g_small) == NULL, "CF_UNICODETEXT size 1 rejected");
    GlobalFree(g_small);

    HGLOBAL g_disc = GlobalAlloc(GMEM_MOVEABLE, 16);
    g_disc = GlobalReAlloc(g_disc, 0, GMEM_MOVEABLE);
    CHECK(SetClipboardData(CF_TEXT, g_disc) == NULL, "discarded GMEM_MOVEABLE rejected");
    GlobalFree(g_disc);

    HGLOBAL g_odd = GlobalAlloc(GMEM_MOVEABLE, 5);
    unsigned char *op = (unsigned char *)GlobalLock(g_odd);
    op[0] = 'A'; op[1] = 0; op[2] = 'B'; op[3] = 0x55; op[4] = 0xAA;
    GlobalUnlock(g_odd);
    CHECK(SetClipboardData(CF_UNICODETEXT, g_odd) != NULL, "odd-length CF_UNICODETEXT accepted");
    CloseClipboard();

    CHECK(OpenClipboard(w1), "OpenClipboard(w1) verify odd unicode");
    HGLOBAL got_u = GetClipboardData(CF_UNICODETEXT);
    CHECK(got_u != NULL, "GetClipboardData(CF_UNICODETEXT)");
    if (got_u) {
        const unsigned char *up = (const unsigned char *)GlobalLock(got_u);
        CHECK(up[0] == 'A' && up[1] == 0 && up[3] == 0 && up[4] == 0,
              "odd CF_UNICODETEXT zeroed last 2 bytes (%02x %02x)", up[3], up[4]);
        GlobalUnlock(got_u);
    }

    /* GetUpdatedClipboardFormats error precedence */
    UINT cnt = 0;
    SetLastError(0);
    CHECK(!GetUpdatedClipboardFormats(NULL, 256, &cnt) && GetLastError() == ERROR_NOACCESS,
          "GetUpdatedClipboardFormats(NULL,256) -> ERROR_NOACCESS (got %lu)", GetLastError());
    SetLastError(0);
    CHECK(!GetUpdatedClipboardFormats(NULL, 0, &cnt) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && cnt >= 1,
          "GetUpdatedClipboardFormats(NULL,0) -> ERROR_INSUFFICIENT_BUFFER (err=%lu cnt=%u)", GetLastError(), cnt);
    CloseClipboard();

    /* EmptyClipboard sends WM_DESTROYCLIPBOARD BEFORE clearing formats */
    g_destroy_clip_count = -1;
    CHECK(OpenClipboard(w2), "OpenClipboard(w2)");
    CHECK(EmptyClipboard(), "EmptyClipboard(w2) triggers WM_DESTROYCLIPBOARD on w1");
    CHECK(g_destroy_clip_count > 0, "WM_DESTROYCLIPBOARD saw old formats (%d)", g_destroy_clip_count);

    /* CloseClipboard bumps sequence number by synth count; WM_RENDERFORMAT does NOT bump seq */
    SetClipboardData(CF_TEXT, NULL); /* delayed */
    DWORD seq_pre_close = GetClipboardSequenceNumber();
    CloseClipboard();
    DWORD seq_post_close = GetClipboardSequenceNumber();
    CHECK(seq_post_close > seq_pre_close, "CloseClipboard bumped seq for synthesized formats (%lu -> %lu)",
          seq_pre_close, seq_post_close);

    /* Unrelated thread cannot SetClipboardData during another thread's WM_RENDERFORMAT (Finding 4) */
    CHECK(OpenClipboard(w1), "OpenClipboard(w1) render delayed");
    struct render_race_ctx rctx = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), FALSE, 0 };
    g_render_race = &rctx;
    HANDLE rth = CreateThread(NULL, 0, render_other_thread, &rctx, 0, NULL);
    g_render_fmt_seen = 0;
    HGLOBAL dr = GetClipboardData(CF_TEXT);
    WaitForSingleObject(rth, 5000);
    CloseHandle(rth);
    CloseHandle(rctx.in_render_ev);
    CloseHandle(rctx.go_ev);
    g_render_race = NULL;
    CHECK(rctx.set_failed && rctx.set_err == ERROR_CLIPBOARD_NOT_OPEN,
          "other thread SetClipboardData during WM_RENDERFORMAT rejected (failed=%d err=%lu)", rctx.set_failed, rctx.set_err);
    CHECK(dr != NULL && g_render_fmt_seen == 1, "delayed CF_TEXT rendered");
    CHECK(g_seq_after_render_set == g_seq_before_render,
          "SetClipboardData inside WM_RENDERFORMAT kept seq (%lu == %lu)", g_seq_after_render_set, g_seq_before_render);
    CHECK(IsClipboardFormatAvailable(CF_UNICODETEXT), "synth CF_UNICODETEXT preserved during WM_RENDERFORMAT");
    CHECK(IsClipboardFormatAvailable(CF_LOCALE), "CF_LOCALE materialized");
    CloseClipboard();

    /* Synthesized CF_BITMAP from CF_DIB is pinned against DeleteObject (Finding 8) */
    {
        size_t dsz = sizeof(BITMAPINFOHEADER) + 4 * 4 * 4;
        HGLOBAL gdib = GlobalAlloc(GMEM_MOVEABLE | GMEM_ZEROINIT, dsz);
        BITMAPINFOHEADER *bih = (BITMAPINFOHEADER *)GlobalLock(gdib);
        bih->biSize = sizeof(BITMAPINFOHEADER);
        bih->biWidth = 4; bih->biHeight = 4; bih->biPlanes = 1; bih->biBitCount = 32;
        GlobalUnlock(gdib);
        CHECK(OpenClipboard(w1) && EmptyClipboard(), "Open+Empty for synth CF_BITMAP");
        CHECK(SetClipboardData(CF_DIB, gdib) != NULL, "SetClipboardData(CF_DIB)");
        CloseClipboard();
        CHECK(OpenClipboard(w1), "Open for synth CF_BITMAP verify");
        HBITMAP sbmp = (HBITMAP)GetClipboardData(CF_BITMAP);
        CHECK(sbmp != NULL, "CF_BITMAP synthesized from CF_DIB");
        if (sbmp) {
            DeleteObject(sbmp);
            BITMAP bm2 = {0};
            CHECK(GetObjectA(sbmp, sizeof(bm2), &bm2) == sizeof(bm2), "synthesized CF_BITMAP survived DeleteObject");
        }
        CloseClipboard();
    }

    /* CF_ENHMETAFILE <-> CF_METAFILEPICT synthesis */
    HDC emfdc = CreateEnhMetaFileA(NULL, NULL, NULL, NULL);
    Rectangle(emfdc, 0, 0, 10, 10);
    HENHMETAFILE hemf = CloseEnhMetaFile(emfdc);
    CHECK(hemf != NULL, "created EMF");
    CHECK(OpenClipboard(w1) && EmptyClipboard(), "Open+Empty for EMF");
    CHECK(SetClipboardData(CF_ENHMETAFILE, hemf) != NULL, "SetClipboardData(CF_ENHMETAFILE)");
    CloseClipboard();
    CHECK(OpenClipboard(w1), "Open for MFP synth");
    CHECK(IsClipboardFormatAvailable(CF_METAFILEPICT), "CF_METAFILEPICT synthesized from CF_ENHMETAFILE");
    HGLOBAL hmfp = GetClipboardData(CF_METAFILEPICT);
    CHECK(hmfp != NULL, "GetClipboardData(CF_METAFILEPICT) synthesized");
    CloseClipboard();

    /* CF_BITMAP pinned against DeleteObject */
    HBITMAP bmp = CreateBitmap(4, 4, 1, 32, NULL);
    CHECK(OpenClipboard(w1) && EmptyClipboard(), "Open+Empty for CF_BITMAP");
    CHECK(SetClipboardData(CF_BITMAP, bmp) != NULL, "SetClipboardData(CF_BITMAP)");
    CloseClipboard();
    DeleteObject(bmp);
    CHECK(OpenClipboard(w1), "Open for CF_BITMAP verify");
    HBITMAP got_bmp = (HBITMAP)GetClipboardData(CF_BITMAP);
    BITMAP bm = {0};
    CHECK(got_bmp != NULL && GetObjectA(got_bmp, sizeof(bm), &bm) == sizeof(bm), "CF_BITMAP survived DeleteObject");
    CloseClipboard();

    /* Owner DestroyWindow sends WM_RENDERALLFORMATS + WM_DRAWCLIPBOARD before WM_DESTROY, keeps CF_LOCALE */
    HWND prev_vw = SetClipboardViewer(vw);
    CHECK(OpenClipboard(w2) && EmptyClipboard(), "Open+Empty w2 for destroy test");
    SetClipboardData(CF_TEXT, NULL);
    CloseClipboard();
    g_render_all_seen = 0;
    g_draw_clip_before_destroy = 0;
    g_destroy_seen = 0;
    DestroyWindow(w2);
    CHECK(g_render_all_seen == 1, "DestroyWindow sent WM_RENDERALLFORMATS (%d)", g_render_all_seen);
    CHECK(g_draw_clip_before_destroy >= 1, "DestroyWindow sent WM_DRAWCLIPBOARD before WM_DESTROY (%d)", g_draw_clip_before_destroy);
    CHECK(IsClipboardFormatAvailable(CF_LOCALE), "CF_LOCALE kept when delayed text dropped on owner DestroyWindow");
    ChangeClipboardChain(vw, prev_vw);

    /* Unrelated child cannot SetClipboardData when parent holds OpenClipboard(w1) with owner != w1 (Win11 clipboard.c:314) */
    CHECK(OpenClipboard(w1), "OpenClipboard(w1) with owner != w1 for hijack check");
    {
        char cmd_h[MAX_PATH + 64];
        snprintf(cmd_h, sizeof(cmd_h), "\"%s\" --child-clip-hijack", self_exe);
        STARTUPINFOA sih = {0}; PROCESS_INFORMATION pih = {0}; sih.cb = sizeof(sih);
        BOOL ok_h = CreateProcessA(self_exe, cmd_h, NULL, NULL, FALSE, 0, NULL, NULL, &sih, &pih);
        CHECK(ok_h, "spawn child hijack helper");
        if (ok_h) {
            WaitForSingleObject(pih.hProcess, 10000);
            DWORD ec = 99; GetExitCodeProcess(pih.hProcess, &ec);
            CloseHandle(pih.hThread); CloseHandle(pih.hProcess);
            CHECK(ec == 0, "unrelated child SetClipboardData rejected with ERROR_CLIPBOARD_NOT_OPEN (ec=%lu)", ec);
        }
    }
    CloseClipboard();

    /* Dead SHM listeners pruned so new listener still receives WM_CLIPBOARDUPDATE (Finding 7) */
    {
        char cmd_d[MAX_PATH + 64];
        snprintf(cmd_d, sizeof(cmd_d), "\"%s\" --child-clip-dead-listeners", self_exe);
        STARTUPINFOA sid = {0}; PROCESS_INFORMATION pid_d = {0}; sid.cb = sizeof(sid);
        BOOL ok_d = CreateProcessA(self_exe, cmd_d, NULL, NULL, FALSE, 0, NULL, NULL, &sid, &pid_d);
        CHECK(ok_d, "spawn dead-listeners child");
        if (ok_d) {
            WaitForSingleObject(pid_d.hProcess, 10000);
            CloseHandle(pid_d.hThread); CloseHandle(pid_d.hProcess);
        }
    }

    /* Cross-process clipboard + FLS cleanup + monotonic seq + listener notification (Findings 2, 3, 7) */
    DWORD seq_before_child = GetClipboardSequenceNumber();
    CHECK(AddClipboardFormatListener(vw), "AddClipboardFormatListener");
    g_clip_update_seen = 0;
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof(cmd), "\"%s\" --child-clip-exit-open", self_exe);
    STARTUPINFOA si = {0};
    PROCESS_INFORMATION pi = {0};
    si.cb = sizeof(si);
    BOOL ok_cp = CreateProcessA(self_exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok_cp, "spawn child clipboard helper");
    if (ok_cp) {
        WaitForSingleObject(pi.hProcess, 10000);
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        CHECK(ec == 0, "child clip helper exit code %lu", ec);
        MSG msg;
        while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageA(&msg);
        CHECK(g_clip_update_seen >= 1, "WM_CLIPBOARDUPDATE delivered after dead-listener prune & child FLS close (%d)", g_clip_update_seen);
        DWORD seq_after_child = GetClipboardSequenceNumber();
        CHECK((int)(seq_after_child - seq_before_child) > 0,
              "clipboard seq advanced monotonically across processes (%lu -> %lu)", seq_before_child, seq_after_child);
        CHECK(OpenClipboard(w1), "OpenClipboard succeeds after child exited without CloseClipboard");
        HGLOBAL cg = GetClipboardData(CF_TEXT);
        CHECK(cg != NULL, "GetClipboardData(CF_TEXT) from child");
        if (cg) {
            const char *s = (const char *)GlobalLock(cg);
            CHECK(s && strcmp(s, "from_child_1438") == 0, "cross-process CF_TEXT matched ('%s')", s ? s : "(null)");
            GlobalUnlock(cg);
        }
        CloseClipboard();
    }
    RemoveClipboardFormatListener(vw);
    DestroyWindow(vw);
    DestroyWindow(w1);
}

/* ---- 2. DD3 background SetActiveWindow + SetFocus ---- */
struct bg_focus_ctx {
    HANDLE ready_ev;
    HANDLE go_ev;
    HWND bg_hwnd;
    HWND set_focus_ret;
};

static DWORD WINAPI bg_focus_thread(void *arg)
{
    struct bg_focus_ctx *c = (struct bg_focus_ctx *)arg;
    c->bg_hwnd = CreateWindowA("STATIC", "bg", WS_POPUP, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    SetEvent(c->ready_ev);
    WaitForSingleObject(c->go_ev, 5000);
    SetActiveWindow(c->bg_hwnd);
    c->set_focus_ret = SetFocus(c->bg_hwnd);
    DestroyWindow(c->bg_hwnd);
    return 0;
}

static void test_dd3_bg_focus(void)
{
    HWND fg = CreateWindowA("STATIC", "fg", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 100, 100, NULL, NULL, NULL, NULL);
    SetForegroundWindow(fg);
    SetFocus(fg);
    struct bg_focus_ctx ctx = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), NULL, (HWND)(LONG_PTR)1 };
    HANDLE th = CreateThread(NULL, 0, bg_focus_thread, &ctx, 0, NULL);
    WaitForSingleObject(ctx.ready_ev, 5000);
    SetEvent(ctx.go_ev);
    WaitForSingleObject(th, 5000);
    CHECK(ctx.set_focus_ret == NULL, "bg SetActiveWindow+SetFocus returned NULL (got %p)", ctx.set_focus_ret);
    CHECK(GetFocus() == fg, "fg focus preserved after bg SetFocus");
    CloseHandle(th);
    CloseHandle(ctx.ready_ev);
    CloseHandle(ctx.go_ev);
    DestroyWindow(fg);
}

/* ---- 3. comctl32 blockers + dialog.cpp:589 + EndDialog + WM_QUIT ---- */
static int g_owner_wpc_count = 0;
static LRESULT CALLBACK owner_wpc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING) g_owner_wpc_count++;
    return DefWindowProcA(h, m, wp, lp);
}

static int g_edit_en_update = 0, g_edit_en_change = 0, g_edit_order_ok = 0;
static int g_edit_destroy_on_upd = 0, g_btn_clicked_cnt = 0;
static int g_btn_ctlcolor_cnt = 0;
static LRESULT CALLBACK ctl_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_COMMAND) {
        WORD code = HIWORD(wp);
        if (code == EN_UPDATE) {
            g_edit_en_update++;
            if (g_edit_destroy_on_upd && lp) DestroyWindow((HWND)lp);
        }
        if (code == EN_CHANGE) {
            if (g_edit_en_update > 0) g_edit_order_ok = 1;
            g_edit_en_change++;
        }
        if (code == BN_CLICKED && LOWORD(wp) == 102) g_btn_clicked_cnt++;
    }
    if (m == WM_CTLCOLORBTN || m == WM_CTLCOLORSTATIC) {
        g_btn_ctlcolor_cnt++;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static int g_dlg_end_event = 0, g_dlg_show_msg = 0;
static void CALLBACK dialog_winevent_proc(HWINEVENTHOOK hk, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD tm)
{
    (void)hk; (void)h; (void)obj; (void)child; (void)tid; (void)tm;
    if (ev == EVENT_SYSTEM_DIALOGEND) g_dlg_end_event++;
}

static INT_PTR CALLBACK quit_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (m == WM_INITDIALOG) {
        PostQuitMessage(0);
        return TRUE;
    }
    if (m == WM_SHOWWINDOW) g_dlg_show_msg++;
    return FALSE;
}

static INT_PTR CALLBACK modal_end_dlg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp; (void)lp;
    if (m == WM_INITDIALOG) {
        EndDialog(h, 42);
        return TRUE;
    }
    return FALSE;
}

static void test_dialog_and_comctl_blockers(void)
{
    HINSTANCE inst = GetModuleHandleA(NULL);
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = owner_wpc_proc;
    wc.hInstance = inst;
    wc.lpszClassName = "OwnerWpc1438";
    RegisterClassA(&wc);

    /* Owned visible top-level activation sends WM_WINDOWPOSCHANGING to owner */
    HWND owner = CreateWindowA("OwnerWpc1438", "own", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 120, NULL, NULL, inst, NULL);
    HWND owned = CreateWindowA("STATIC", "pop", WS_POPUP | WS_VISIBLE, 20, 20, 80, 80, owner, NULL, inst, NULL);
    SetActiveWindow(owner);
    g_owner_wpc_count = 0;
    SetWindowPos(owned, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    CHECK(g_owner_wpc_count > 0, "activating visible owned popup sent WM_WINDOWPOSCHANGING to owner (%d)", g_owner_wpc_count);
    DestroyWindow(owned);
    DestroyWindow(owner);

    /* DM_REPOSITION + DS_CENTER with NULL owner (dialog.cpp:589) */
#pragma pack(push, 2)
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tpl = {0};
#pragma pack(pop)
    tpl.dt.style = WS_POPUP | WS_CAPTION | DS_CENTER;
    tpl.dt.cx = 80;
    tpl.dt.cy = 40;
    HWND dlg = CreateDialogIndirectParamA(inst, &tpl.dt, NULL, NULL, 0);
    CHECK(dlg != NULL, "DS_CENTER modeless dialog with NULL owner created");
    RECT rc = {0}, wa = {0};
    GetWindowRect(dlg, &rc);
    SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
    CHECK(rc.left >= 0 && rc.top >= 0 && rc.right > rc.left, "DS_CENTER NULL owner has valid centered rect");
    SetWindowPos(dlg, NULL, wa.right + 200, wa.bottom + 200, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    SendMessageA(dlg, DM_REPOSITION, 0, 0);
    GetWindowRect(dlg, &rc);
    CHECK(rc.right <= wa.right && rc.bottom <= wa.bottom, "DM_REPOSITION clamped dialog into work area");

    /* DM_REPOSITION must NOT move a minimized dialog (Finding 5) */
    ShowWindow(dlg, SW_MINIMIZE);
    RECT min_rc = {0}, after_min_rc = {0};
    GetWindowRect(dlg, &min_rc);
    SendMessageA(dlg, DM_REPOSITION, 0, 0);
    GetWindowRect(dlg, &after_min_rc);
    CHECK(EqualRect(&min_rc, &after_min_rc), "DM_REPOSITION left minimized dialog rect unchanged");
    DestroyWindow(dlg);

    /* Modal dialog WM_QUIT emits EVENT_SYSTEM_DIALOGEND without WM_SHOWWINDOW */
    tpl.dt.style = WS_POPUP | WS_CAPTION;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_SYSTEM_DIALOGEND, EVENT_SYSTEM_DIALOGEND, NULL, dialog_winevent_proc,
                                       GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_OUTOFCONTEXT);
    g_dlg_end_event = 0;
    g_dlg_show_msg = 0;
    INT_PTR qret = DialogBoxIndirectParamA(inst, &tpl.dt, NULL, quit_dlg_proc, 0);
    MSG qm;
    PeekMessageA(&qm, NULL, WM_QUIT, WM_QUIT, PM_REMOVE);
    if (hk) UnhookWinEvent(hk);
    CHECK(qret == 1, "WM_QUIT modal dialog returned 1 (got %Id)", qret);
    CHECK(g_dlg_end_event >= 1 && g_dlg_show_msg == 0,
          "WM_QUIT modal dialog emitted DIALOGEND (%d) without WM_SHOWWINDOW (%d)", g_dlg_end_event, g_dlg_show_msg);

    /* Modeless WS_CHILD EndDialog enables direct child parent; modal DialogBox resolves non-child ancestor */
    HWND gp = CreateWindowA("STATIC", "gp", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, inst, NULL);
    HWND ch = CreateWindowA("STATIC", "ch", WS_CHILD, 0, 0, 50, 50, gp, NULL, inst, NULL);
    tpl.dt.style = WS_CHILD;
    HWND md = CreateDialogIndirectParamA(inst, &tpl.dt, ch, NULL, 0);
    EnableWindow(ch, FALSE);
    EndDialog(md, 0);
    CHECK(IsWindowEnabled(ch), "modeless WS_CHILD EndDialog re-enabled direct child parent");
    DestroyWindow(md);

    EnableWindow(gp, TRUE);
    INT_PTR mret = DialogBoxIndirectParamA(inst, &tpl.dt, ch, modal_end_dlg_proc, 0);
    CHECK(mret == 42 && IsWindowEnabled(gp), "modal DialogBox on WS_CHILD owner re-enabled grandparent");
    DestroyWindow(ch);
    DestroyWindow(gp);

    /* Single-line EDIT WM_CREATE EN_UPDATE -> EN_CHANGE; classic button WM_SETTEXT WM_CTLCOLOR* */
    wc.lpfnWndProc = ctl_parent_proc;
    wc.lpszClassName = "CtlParent1438";
    RegisterClassA(&wc);
    HWND cp = CreateWindowA("CtlParent1438", "cp", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 200, 120, NULL, NULL, inst, NULL);
    g_edit_en_update = g_edit_en_change = g_edit_order_ok = g_edit_destroy_on_upd = 0;
    HWND ed = CreateWindowA("EDIT", "initial", WS_CHILD | WS_VISIBLE, 5, 5, 80, 24, cp, (HMENU)101, inst, NULL);
    CHECK(ed && g_edit_en_update == 1 && g_edit_en_change == 1 && g_edit_order_ok,
          "EDIT WM_CREATE sent EN_UPDATE then EN_CHANGE (%d,%d,%d)", g_edit_en_update, g_edit_en_change, g_edit_order_ok);

    /* Empty single-line and non-empty multiline EDIT WM_CREATE must NOT emit EN_UPDATE/EN_CHANGE */
    g_edit_en_update = g_edit_en_change = 0;
    HWND ed_empty = CreateWindowA("EDIT", "", WS_CHILD, 5, 5, 80, 24, cp, (HMENU)103, inst, NULL);
    HWND ed_ml = CreateWindowA("EDIT", "multi", WS_CHILD | ES_MULTILINE, 5, 5, 80, 24, cp, (HMENU)104, inst, NULL);
    CHECK(ed_empty && ed_ml && g_edit_en_update == 0 && g_edit_en_change == 0,
          "empty/multiline EDIT WM_CREATE sent 0 EN_UPDATE/EN_CHANGE (%d,%d)", g_edit_en_update, g_edit_en_change);
    DestroyWindow(ed_ml);
    DestroyWindow(ed_empty);

    /* Re-entrant DestroyWindow inside WM_CREATE EN_UPDATE returns NULL, suppresses EN_CHANGE, no UAF */
    g_edit_en_update = g_edit_en_change = 0;
    g_edit_destroy_on_upd = 1;
    HWND ed_kill = CreateWindowA("EDIT", "killme", WS_CHILD, 5, 5, 80, 24, cp, (HMENU)105, inst, NULL);
    g_edit_destroy_on_upd = 0;
    CHECK(ed_kill == NULL && g_edit_en_update == 1 && g_edit_en_change == 0,
          "EDIT destroyed in WM_CREATE EN_UPDATE returned NULL without EN_CHANGE (%p,%d,%d)",
          ed_kill, g_edit_en_update, g_edit_en_change);

    HWND btn = CreateWindowA("BUTTON", "old", WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON, 5, 35, 80, 24, cp, (HMENU)102, inst, NULL);
    g_btn_ctlcolor_cnt = 0;
    SendMessageA(btn, WM_SETTEXT, 0, (LPARAM)"new");
    CHECK(g_btn_ctlcolor_cnt >= 2, "classic visible button WM_SETTEXT sent 2 WM_CTLCOLORBTN (%d)", g_btn_ctlcolor_cnt);
    EnableWindow(btn, FALSE);
    g_btn_clicked_cnt = 0;
    SendMessageA(btn, BM_CLICK, 0, 0);
    CHECK(g_btn_clicked_cnt == 0, "disabled button BM_CLICK suppressed BN_CLICKED (%d)", g_btn_clicked_cnt);
    DestroyWindow(btn);
    DestroyWindow(ed);
    DestroyWindow(cp);
}

/* ---- 4. Window / Activation / SW_MINIMIZE / Shell_TrayWnd ---- */
static UINT g_swp_changing_flags = 0, g_swp_changed_flags = 0;
static LRESULT CALLBACK min_flags_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WINDOWPOSCHANGING && lp) g_swp_changing_flags = ((WINDOWPOS *)lp)->flags;
    if (m == WM_WINDOWPOSCHANGED && lp) g_swp_changed_flags = ((WINDOWPOS *)lp)->flags;
    return DefWindowProcA(h, m, wp, lp);
}

static void test_win_msg_and_tray(void)
{
    HINSTANCE inst = GetModuleHandleA(NULL);
    WNDCLASSA wc = {0};
    wc.lpfnWndProc = min_flags_proc;
    wc.hInstance = inst;
    wc.lpszClassName = "MinFlags1438";
    RegisterClassA(&wc);

    /* Topmost owner -> owned inherits WS_EX_TOPMOST */
    HWND tm_own = CreateWindowExA(WS_EX_TOPMOST, "STATIC", "tm", WS_POPUP, 0, 0, 50, 50, NULL, NULL, inst, NULL);
    HWND tm_sub = CreateWindowExA(0, "STATIC", "sub", WS_POPUP, 0, 0, 50, 50, tm_own, NULL, inst, NULL);
    CHECK((GetWindowLongA(tm_sub, GWL_EXSTYLE) & WS_EX_TOPMOST) != 0, "owned window inherited WS_EX_TOPMOST");
    DestroyWindow(tm_sub);
    DestroyWindow(tm_own);

    /* SetParent WS_POPUP activation + owner SW_MINIMIZE + WM_NCLBUTTONDOWN HTCAPTION */
    HWND p1 = CreateWindowA("MinFlags1438", "p1", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 10, 120, 120, NULL, NULL, inst, NULL);
    HWND p2 = CreateWindowA("STATIC", "p2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 140, 10, 120, 120, NULL, NULL, inst, NULL);
    HWND pop = CreateWindowA("STATIC", "pop", WS_POPUP | WS_VISIBLE, 20, 20, 60, 60, p1, NULL, inst, NULL);
    SetActiveWindow(pop);
    g_swp_changing_flags = g_swp_changed_flags = 0;
    ShowWindow(p1, SW_MINIMIZE);
    CHECK((g_swp_changing_flags & SWP_SHOWWINDOW) != 0 && (g_swp_changed_flags & SWP_SHOWWINDOW) == 0,
          "SW_MINIMIZE had SWP_SHOWWINDOW in CHANGING (%#x) and cleared in CHANGED (%#x)",
          g_swp_changing_flags, g_swp_changed_flags);
    CHECK(GetActiveWindow() == p2, "minimizing owner while owned popup was active activated p2 (got %p)", GetActiveWindow());

    /* Strip WS_CHILD + WM_NCLBUTTONDOWN HTCAPTION activates */
    ShowWindow(p1, SW_RESTORE);
    HWND ch = CreateWindowA("EDIT", "", WS_CHILD | WS_VISIBLE, 0, 0, 40, 20, p1, NULL, inst, NULL);
    SetWindowLongA(ch, GWL_STYLE, GetWindowLongA(ch, GWL_STYLE) & ~WS_CHILD);
    SetActiveWindow(p1);
    PostMessageA(ch, WM_LBUTTONUP, 0, 0);
    SendMessageA(ch, WM_NCLBUTTONDOWN, HTCAPTION, 0);
    CHECK(GetActiveWindow() == ch, "WM_NCLBUTTONDOWN(HTCAPTION) activated stripped-WS_CHILD window (got %p)", GetActiveWindow());
    DestroyWindow(ch);
    DestroyWindow(pop);
    DestroyWindow(p2);

    /* SetParent Win11 cycle parity (win.c:4962-4967): top-level owned cycle fails, child-of-owned succeeds */
    {
        HWND ca = CreateWindowA("STATIC", "ca", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, inst, NULL);
        HWND cb = CreateWindowA("STATIC", "cb", WS_POPUP, 0, 0, 50, 50, ca, NULL, inst, NULL);
        HWND cc = CreateWindowA("STATIC", "cc", WS_CHILD, 0, 0, 30, 30, cb, NULL, inst, NULL);
        HWND cd = CreateWindowA("STATIC", "cd", WS_POPUP, 0, 0, 30, 30, cb, NULL, inst, NULL);
        SetLastError(0);
        HWND sp_top = SetParent(ca, cd);
        CHECK(sp_top == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetParent rejected top-level owner-chain cycle (ret=%p err=%lu)", sp_top, GetLastError());
        HWND sp_ch = SetParent(ca, cc);
        CHECK(sp_ch != NULL, "SetParent(owner, child_of_owned) succeeded as on Win11");
        SetLastError(0);
        HWND sp_back = SetParent(cb, ca);
        CHECK(sp_back == NULL && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetParent rejected parent-chain cycle (ret=%p err=%lu)", sp_back, GetLastError());
        SetParent(ca, GetDesktopWindow());
        DestroyWindow(cd);
        DestroyWindow(cc);
        DestroyWindow(cb);
        DestroyWindow(ca);
    }

    /* Shell_TrayWnd (explorer:explorer + user32:win/msg + Finding 1 threadless guards) */
    HWND tray = FindWindowA("Shell_TrayWnd", NULL);
    CHECK(tray != NULL, "FindWindowA(Shell_TrayWnd) found");
    if (tray) {
        RECT tr = {0}, scr = {0, 0, GetSystemMetrics(SM_CXSCREEN), GetSystemMetrics(SM_CYSCREEN)}, wa = {0}, exp = {0};
        CHECK(GetWindowRect(tray, &tr), "GetWindowRect(Shell_TrayWnd)");
        SystemParametersInfoA(SPI_GETWORKAREA, 0, &wa, 0);
        SubtractRect(&exp, &scr, &wa);
        CHECK(EqualRect(&tr, &exp), "Shell_TrayWnd rect matches screen minus workarea");
        SetLastError(0);
        CHECK(!RegisterHotKey(tray, 77, 0, 'Z') && GetLastError() == ERROR_WINDOW_OF_OTHER_THREAD,
              "RegisterHotKey(Shell_TrayWnd) -> ERROR_WINDOW_OF_OTHER_THREAD (err=%lu)", GetLastError());
        SetLastError(0);
        CHECK(!DestroyWindow(tray) && GetLastError() == ERROR_ACCESS_DENIED,
              "DestroyWindow(Shell_TrayWnd) -> ERROR_ACCESS_DENIED (err=%lu)", GetLastError());
        SetLastError(0);
        CHECK(SetWindowLongPtrA(tray, GWLP_WNDPROC, (LONG_PTR)DefWindowProcA) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "SetWindowLongPtr(GWLP_WNDPROC) on Shell_TrayWnd -> ERROR_ACCESS_DENIED (err=%lu)", GetLastError());
        SetLastError(0);
        CHECK(SetWindowLongPtrA(tray, GWLP_HINSTANCE, (LONG_PTR)inst) == 0 && GetLastError() == ERROR_ACCESS_DENIED,
              "SetWindowLongPtr(GWLP_HINSTANCE) on Shell_TrayWnd -> ERROR_ACCESS_DENIED (err=%lu)", GetLastError());
        CHECK(PostMessageA(tray, WM_NULL, 0, 0), "PostMessageA(Shell_TrayWnd, WM_NULL) succeeded");
        CHECK(SendNotifyMessageA(tray, WM_NULL, 0, 0), "SendNotifyMessageA(Shell_TrayWnd, WM_NULL) succeeded");
        g_cb_called = 0; g_cb_data = 0;
        CHECK(SendMessageCallbackA(tray, WM_NULL, 0, 0, tray_send_cb, 0x1234) && g_cb_called == 1 && g_cb_data == 0x1234,
              "SendMessageCallbackA(Shell_TrayWnd) invoked callback (%d, %Ix)", g_cb_called, g_cb_data);
        DWORD_PTR smto_res = 99;
        CHECK(SendMessageTimeoutA(tray, WM_NULL, 0, 0, SMTO_NORMAL, 1000, &smto_res) && smto_res == 0,
              "SendMessageTimeoutA(Shell_TrayWnd, WM_NULL) succeeded");
        ShowWindow(p1, SW_RESTORE);
        CHECK(!IsIconic(p1), "p1 not iconic before TRAY_MINIMIZE_ALL");
        SendMessageA(tray, WM_COMMAND, 419 /* TRAY_MINIMIZE_ALL */, 0);
        CHECK(IsIconic(p1), "TRAY_MINIMIZE_ALL minimized p1");
        SendMessageA(tray, WM_COMMAND, 416 /* TRAY_MINIMIZE_ALL_UNDO */, 0);
        CHECK(!IsIconic(p1), "TRAY_MINIMIZE_ALL_UNDO restored p1");
    }
    DestroyWindow(p1);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--child-clip-exit-open") == 0)
        return run_child_clip_exit_open();
    if (argc >= 2 && strcmp(argv[1], "--child-clip-hijack") == 0)
        return run_child_clip_hijack();
    if (argc >= 2 && strcmp(argv[1], "--child-clip-dead-listeners") == 0)
        return run_child_clip_dead_listeners();

    char self_exe[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, self_exe, MAX_PATH);

    test_clipboard(self_exe);
    test_dd3_bg_focus();
    test_dialog_and_comctl_blockers();
    test_win_msg_and_tray();

    if (g_fail == 0) {
        printf("TEST_USER32_CLIP_MSG_P2_1438 OK (%d checks)\n", g_pass);
        return 0;
    }
    printf("TEST_USER32_CLIP_MSG_P2_1438 FAILED (%d passed, %d failed)\n", g_pass, g_fail);
    return 1;
}
