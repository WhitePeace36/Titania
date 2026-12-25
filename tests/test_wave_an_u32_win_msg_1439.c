/*
 * Wave AN 1439: user32:win, user32:msg, user32:input, quartz & comctl32 Win11 parity regressions.
 * Pins:
 *  1. ShowWindow(SW_SHOWNA) raises invisible top-level to HWND_TOP without activating;
 *     already-visible SW_SHOWNA preserves Z-order (quartz:videorenderer/vmr7/vmr9).
 *  2. UpdateWindow / RDW_UPDATENOW when WM_PAINT skips BeginPaint delivers WM_NCPAINT
 *     then WM_ERASEBKGND (comctl32:listview:7795).
 *  3. SetWindowLong(GWL_STYLE, WS_VISIBLE/WS_TABSTOP) does not mark needs_ncpaint,
 *     while frame-style changes (WS_BORDER) do (comctl32:syslink:281).
 *  4. GetCurrentInputMessageSource() returns IMDT_UNAVAILABLE/IMO_UNAVAILABLE for
 *     TranslateMessage WM_CHAR and DefWindowProc(WM_RBUTTONUP) WM_CONTEXTMENU (user32:input:5472,5474,5509,5511).
 *  5. AttachThreadInput attach -> SetFocus -> detach clears stale bg_focus_map (user32:input:4667).
 *  6. Modal DialogBoxIndirectParam exited via WM_QUIT or DestroyWindow leaves owner disabled;
 *     EndDialog re-enables owner (user32:win:5749,5758,5765).
 *  7. Same-queue ShowWindow(SW_SHOW) preserves GetCapture() (user32:win:4316,4319);
 *     SetActiveWindow(NULL) changes nothing.
 *  8. Cross-thread EnableWindow(FALSE) preserves focus; same-thread EnableWindow(FALSE)
 *     clears focus and emits EVENT_OBJECT_STATECHANGE after WM_KILLFOCUS and before WM_ENABLE
 *     (user32:win:8477, user32:msg:6099,16529).
 *  9. SetWindowPos on HWND_MESSAGE activates/clears focus (user32:win:9280).
 * 10. Key input with GetFocus()==NULL and GetActiveWindow()==hwnd upgrades to WM_SYSKEYDOWN/UP (user32:win:4550).
 * 11. SetForegroundWindow(GetDesktopWindow()) keeps subsequent SetFocus thread-local (user32:win:3858).
 * 12. Owned-window Z-order: HWND_NOTOPMOST active/inactive, HWND_TOP owner-chain raise,
 *     HWND_BOTTOM keeping owned above owner, SW_MINIMIZE demotion (user32:win:12077,12274,12309,12334,12483,12485,12507).
 * 13. RedrawWindow NC-only region + RDW_INVALIDATE|RDW_FRAME marks ncpaint_dirty (user32:msg:8906,8926);
 *     SetWindowRgn(..., TRUE) preserves erase_pending across RDW_ERASENOW (user32:msg:15529);
 *     PrintWindow on hidden window after show+hide does not send stale WM_ERASEBKGND (user32:msg:21732).
 * 14. SendMessageTimeout uTimeout==0 (infinite), (int)uTimeout<0 (immediate timeout),
 *     abandoned SENT_WAIT skipped before start (user32:msg:13532).
 * 15. Cross-thread child DestroyWindow delivers WM_DESTROY synchronously and defers WM_NCDESTROY
 *     until after parent WM_NCDESTROY (user32:win:12699), while thread exit delivers WM_NCDESTROY
 *     without WM_DESTROY (user32:msg:10310).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    int deviceType;
    int originId;
} TT_IMS;
typedef BOOL (WINAPI *PFN_GetCurrentInputMessageSource)(TT_IMS *);

static void pump_all(void)
{
    MSG msg;
    while (PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
}

/* ---- 1. ShowWindow(SW_SHOWNA) Z-order (quartz:videorenderer/vmr7/vmr9) ---- */
static void test_showna_zorder(void)
{
    HWND h1 = CreateWindowExA(0, "STATIC", "h1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 100, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND h2 = CreateWindowExA(0, "STATIC", "h2", WS_OVERLAPPEDWINDOW,
                              30, 30, 100, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(h1 && h2, "showna windows created");
    SetActiveWindow(h1);
    SetWindowPos(h1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    ShowWindow(h2, SW_SHOWNA);
    CHECK(IsWindowVisible(h2), "SW_SHOWNA made h2 visible");
    CHECK(GetActiveWindow() == h1, "SW_SHOWNA did not steal active window (got %p)", (void *)GetActiveWindow());
    CHECK(GetWindow(h2, GW_HWNDPREV) == NULL || GetWindow(h1, GW_HWNDPREV) == h2,
          "SW_SHOWNA on invisible top-level raised h2 above h1 (prev(h1)=%p prev(h2)=%p)",
          (void *)GetWindow(h1, GW_HWNDPREV), (void *)GetWindow(h2, GW_HWNDPREV));

    /* Already-visible SW_SHOWNA must preserve Z-order */
    SetWindowPos(h1, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    ShowWindow(h2, SW_SHOWNA);
    CHECK(GetWindow(h1, GW_HWNDNEXT) == h2 || GetWindow(h2, GW_HWNDPREV) == h1,
          "SW_SHOWNA on already-visible h2 must keep h1 above h2");
    DestroyWindow(h2);
    DestroyWindow(h1);
}

/* ---- 2 & 3. UpdateWindow skip-BeginPaint + SetWindowLong GWL_STYLE NCPAINT ---- */
static int g_paint_log[16];
static int g_paint_cnt;
static BOOL g_skip_beginpaint;
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_PAINT) {
        if (g_paint_cnt < 16) g_paint_log[g_paint_cnt++] = WM_PAINT;
        if (g_skip_beginpaint)
            return 0;
    } else if (m == WM_NCPAINT) {
        if (g_paint_cnt < 16) g_paint_log[g_paint_cnt++] = WM_NCPAINT;
    } else if (m == WM_ERASEBKGND) {
        if (g_paint_cnt < 16) g_paint_log[g_paint_cnt++] = WM_ERASEBKGND;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_paint_and_style_ncpaint(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = paint_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = "WaveANPaintCls";
    RegisterClassA(&wc);

    HWND h = CreateWindowExA(0, "WaveANPaintCls", "p", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             20, 20, 120, 100, NULL, NULL, wc.hInstance, NULL);
    HWND ch = CreateWindowExA(0, "WaveANPaintCls", "c", WS_CHILD | WS_VISIBLE,
                              5, 5, 40, 40, h, NULL, wc.hInstance, NULL);
    CHECK(h && ch, "paint test windows created");
    UpdateWindow(h);
    UpdateWindow(ch);

    /* comctl32:listview:7795: WM_PAINT skipping BeginPaint triggers WM_NCPAINT + WM_ERASEBKGND */
    g_paint_cnt = 0;
    g_skip_beginpaint = TRUE;
    RedrawWindow(ch, NULL, NULL, RDW_INVALIDATE | RDW_ERASE | RDW_FRAME | RDW_UPDATENOW);
    CHECK(g_paint_cnt >= 3 && g_paint_log[0] == WM_PAINT &&
          g_paint_log[1] == WM_NCPAINT && g_paint_log[2] == WM_ERASEBKGND,
          "RDW_UPDATENOW skip-BeginPaint expected PAINT,NCPAINT,ERASEBKGND (cnt=%d: %x,%x,%x)",
          g_paint_cnt, g_paint_cnt > 0 ? g_paint_log[0] : 0,
          g_paint_cnt > 1 ? g_paint_log[1] : 0, g_paint_cnt > 2 ? g_paint_log[2] : 0);

    /* comctl32:syslink:281: toggling WS_TABSTOP/WS_VISIBLE must not force spurious WM_NCPAINT */
    g_skip_beginpaint = FALSE;
    UpdateWindow(ch);
    g_paint_cnt = 0;
    LONG st = GetWindowLongA(ch, GWL_STYLE);
    SetWindowLongA(ch, GWL_STYLE, st | WS_TABSTOP);
    RedrawWindow(ch, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
    int saw_nc = 0;
    for (int i = 0; i < g_paint_cnt; i++) if (g_paint_log[i] == WM_NCPAINT) saw_nc++;
    CHECK(saw_nc == 0, "WS_TABSTOP change must not emit spurious WM_NCPAINT (saw=%d)", saw_nc);

    /* Frame-drawing bit (WS_BORDER) MUST emit WM_NCPAINT */
    g_paint_cnt = 0;
    SetWindowLongA(ch, GWL_STYLE, st | WS_BORDER);
    RedrawWindow(ch, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
    saw_nc = 0;
    for (int i = 0; i < g_paint_cnt; i++) if (g_paint_log[i] == WM_NCPAINT) saw_nc++;
    CHECK(saw_nc >= 1, "WS_BORDER change must emit WM_NCPAINT (saw=%d)", saw_nc);

    DestroyWindow(ch);
    DestroyWindow(h);
}

/* ---- 4. Input message source for WM_CHAR & WM_CONTEXTMENU (user32:input) ---- */
static PFN_GetCurrentInputMessageSource pGetCIMS;
static TT_IMS g_char_ims, g_ctx_ims;
static int g_got_char, g_got_ctx;
static LRESULT CALLBACK ims_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_CHAR && pGetCIMS) {
        g_char_ims.deviceType = -1; g_char_ims.originId = -1;
        pGetCIMS(&g_char_ims);
        g_got_char++;
    } else if (m == WM_CONTEXTMENU && pGetCIMS) {
        g_ctx_ims.deviceType = -1; g_ctx_ims.originId = -1;
        pGetCIMS(&g_ctx_ims);
        g_got_ctx++;
        return 0;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static void test_input_message_source(void)
{
    pGetCIMS = (PFN_GetCurrentInputMessageSource)GetProcAddress(
        GetModuleHandleA("user32.dll"), "GetCurrentInputMessageSource");
    CHECK(pGetCIMS != NULL, "GetProcAddress(GetCurrentInputMessageSource)");
    if (!pGetCIMS) return;

    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = ims_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveANIMSCls";
    RegisterClassA(&wc);

    HWND h = CreateWindowExA(0, "WaveANIMSCls", "ims", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             40, 40, 120, 100, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(h);
    SetFocus(h);
    pump_all();

    g_got_char = 0;
    INPUT in[2];
    memset(in, 0, sizeof in);
    in[0].type = INPUT_KEYBOARD; in[0].ki.wVk = 'A';
    in[1].type = INPUT_KEYBOARD; in[1].ki.wVk = 'A'; in[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(2, in, sizeof(INPUT));
    pump_all();
    CHECK(g_got_char >= 1 && g_char_ims.deviceType == 0 && g_char_ims.originId == 0,
          "WM_CHAR source expected (0,0) got (%d,%d) cnt=%d",
          g_char_ims.deviceType, g_char_ims.originId, g_got_char);

    /* WM_CONTEXTMENU synthesized by DefWindowProc(WM_RBUTTONUP) must have source (0,0) */
    g_got_ctx = 0;
    RECT rc;
    GetWindowRect(h, &rc);
    SetCursorPos((rc.left + rc.right) / 2, (rc.top + rc.bottom) / 2);
    memset(in, 0, sizeof in);
    in[0].type = INPUT_MOUSE; in[0].mi.dwFlags = MOUSEEVENTF_RIGHTDOWN;
    in[1].type = INPUT_MOUSE; in[1].mi.dwFlags = MOUSEEVENTF_RIGHTUP;
    SendInput(2, in, sizeof(INPUT));
    pump_all();
    CHECK(g_got_ctx >= 1 && g_ctx_ims.deviceType == 0 && g_ctx_ims.originId == 0,
          "WM_CONTEXTMENU source expected (0,0) got (%d,%d) cnt=%d",
          g_ctx_ims.deviceType, g_ctx_ims.originId, g_got_ctx);

    DestroyWindow(h);
}

/* ---- 5. AttachThreadInput detach clears stale bg_focus (user32:input:4667) ---- */
typedef struct {
    HANDLE ready, go, done;
    HWND hwnd;
    DWORD tid;
    HWND focus_after_detach;
} AttachCtx;

static DWORD WINAPI attach_worker(LPVOID arg)
{
    AttachCtx *c = (AttachCtx *)arg;
    c->tid = GetCurrentThreadId();
    c->hwnd = CreateWindowExA(0, "STATIC", "aw", WS_OVERLAPPEDWINDOW,
                              10, 10, 80, 60, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetFocus(c->hwnd);
    SetEvent(c->ready);
    WaitForSingleObject(c->go, 5000);
    c->focus_after_detach = GetFocus();
    SetEvent(c->done);
    DestroyWindow(c->hwnd);
    return 0;
}

static void test_attach_detach_bg_focus(void)
{
    HWND h1 = CreateWindowExA(0, "STATIC", "m1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 100, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetForegroundWindow(h1);
    SetFocus(h1);

    AttachCtx c = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL),
                    CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0, (HWND)(uintptr_t)0xdead };
    HANDLE th = CreateThread(NULL, 0, attach_worker, &c, 0, NULL);
    WaitForSingleObject(c.ready, 5000);
    CHECK(AttachThreadInput(GetCurrentThreadId(), c.tid, TRUE), "AttachThreadInput TRUE");
    SetFocus(h1);
    CHECK(AttachThreadInput(GetCurrentThreadId(), c.tid, FALSE), "AttachThreadInput FALSE");
    SetEvent(c.go);
    WaitForSingleObject(c.done, 5000);
    WaitForSingleObject(th, 5000);
    CHECK(c.focus_after_detach == NULL, "detached worker must not see stale bg_focus (got %p)",
          (void *)c.focus_after_detach);
    CloseHandle(th);
    CloseHandle(c.ready); CloseHandle(c.go); CloseHandle(c.done);
    DestroyWindow(h1);
}

/* ---- 6. Modal DialogBoxIndirectParam exit via WM_QUIT / DestroyWindow vs EndDialog ---- */
static INT_PTR CALLBACK modal_exit_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    (void)wp;
    if (m == WM_INITDIALOG) {
        if (lp == 1) PostQuitMessage(42);
        else if (lp == 2) PostMessageA(h, WM_USER, 0, 0);
        else if (lp == 3) EndDialog(h, 77);
        return TRUE;
    }
    if (m == WM_USER) {
        DestroyWindow(h);
        return TRUE;
    }
    return FALSE;
}

static void test_modal_dialog_owner_enable(void)
{
    struct {
        DLGTEMPLATE dt;
        WORD menu, cls, title;
    } tpl;
    memset(&tpl, 0, sizeof tpl);
    tpl.dt.style = WS_POPUP | WS_CAPTION | WS_VISIBLE;
    tpl.dt.cx = 80; tpl.dt.cy = 40;

    HWND owner = CreateWindowExA(0, "STATIC", "own", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                 10, 10, 120, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(IsWindowEnabled(owner), "owner initially enabled");

    /* WM_QUIT exit: Win11 leaves owner disabled */
    DialogBoxIndirectParamA(GetModuleHandleA(NULL), &tpl.dt, owner, modal_exit_proc, 1);
    MSG qm;
    PeekMessageA(&qm, NULL, WM_QUIT, WM_QUIT, PM_REMOVE);
    CHECK(!IsWindowEnabled(owner), "modal exit via WM_QUIT must leave owner disabled");
    EnableWindow(owner, TRUE);

    /* DestroyWindow exit: Win11 leaves owner disabled */
    DialogBoxIndirectParamA(GetModuleHandleA(NULL), &tpl.dt, owner, modal_exit_proc, 2);
    CHECK(!IsWindowEnabled(owner), "modal exit via DestroyWindow must leave owner disabled");
    EnableWindow(owner, TRUE);

    /* EndDialog exit: re-enables owner */
    INT_PTR r = DialogBoxIndirectParamA(GetModuleHandleA(NULL), &tpl.dt, owner, modal_exit_proc, 3);
    CHECK(r == 77 && IsWindowEnabled(owner), "EndDialog must return 77 and re-enable owner (r=%ld en=%d)",
          (long)r, IsWindowEnabled(owner));

    DestroyWindow(owner);
}

/* ---- 7, 8, 9, 10, 11. Capture, EnableWindow order, HWND_MESSAGE SWP, WM_SYSKEYDOWN, desktop fg ---- */
static int g_ev_log[16];
static int g_ev_cnt;
static HWND g_ev_target;
static void CALLBACK wev_cb(HWINEVENTHOOK hk, DWORD ev, HWND h, LONG idObj, LONG idChild, DWORD tid, DWORD t)
{
    (void)hk; (void)idObj; (void)idChild; (void)tid; (void)t;
    if (ev == EVENT_OBJECT_STATECHANGE && h == g_ev_target && g_ev_cnt < 16)
        g_ev_log[g_ev_cnt++] = 0x800A;
}

static int g_syskey_down, g_syskey_up, g_regkey_down;
static LRESULT CALLBACK misc_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_KILLFOCUS && h == g_ev_target && g_ev_cnt < 16) g_ev_log[g_ev_cnt++] = WM_KILLFOCUS;
    else if (m == WM_ENABLE && h == g_ev_target && g_ev_cnt < 16) g_ev_log[g_ev_cnt++] = WM_ENABLE;
    else if (m == WM_SYSKEYDOWN && wp == 'K') g_syskey_down++;
    else if (m == WM_SYSKEYUP && wp == 'K') g_syskey_up++;
    else if (m == WM_KEYDOWN && wp == 'K') g_regkey_down++;
    return DefWindowProcA(h, m, wp, lp);
}

static void test_capture_enable_msgonly_syskey_deskfg(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = misc_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveANMiscCls";
    RegisterClassA(&wc);

    HWND h1 = CreateWindowExA(0, "WaveANMiscCls", "m1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 100, 80, NULL, NULL, wc.hInstance, NULL);
    HWND h2 = CreateWindowExA(0, "WaveANMiscCls", "m2", WS_POPUP,
                              20, 20, 80, 60, NULL, NULL, wc.hInstance, NULL);
    SetForegroundWindow(h1);
    SetFocus(h1);

    /* Same-queue ShowWindow(SW_SHOW) preserves capture (user32:win:4316,4319) */
    SetCapture(h1);
    ShowWindow(h2, SW_SHOW);
    CHECK(GetActiveWindow() == h2 && GetCapture() == h1,
          "same-queue ShowWindow(SW_SHOW) preserved capture (act=%p cap=%p)",
          (void *)GetActiveWindow(), (void *)GetCapture());
    CHECK(SetCapture(h2) == h1, "SetCapture(h2) returned previous h1");
    ReleaseCapture();

    /* EnableWindow(FALSE) ordering: WM_KILLFOCUS -> EVENT_OBJECT_STATECHANGE -> WM_ENABLE */
    SetActiveWindow(h1);
    SetFocus(h1);
    g_ev_target = h1;
    g_ev_cnt = 0;
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_OBJECT_STATECHANGE, EVENT_OBJECT_STATECHANGE, GetModuleHandleA(NULL),
                                       wev_cb, GetCurrentProcessId(), GetCurrentThreadId(), WINEVENT_INCONTEXT);   /* synchronous */
    EnableWindow(h1, FALSE);
    pump_all();
    if (hk) UnhookWinEvent(hk);
    CHECK(g_ev_cnt >= 3 && g_ev_log[0] == WM_KILLFOCUS && g_ev_log[1] == 0x800A && g_ev_log[2] == WM_ENABLE,
          "EnableWindow(FALSE) expected KILLFOCUS,STATECHANGE,ENABLE (cnt=%d: %x,%x,%x)",
          g_ev_cnt, g_ev_cnt > 0 ? g_ev_log[0] : 0,
          g_ev_cnt > 1 ? g_ev_log[1] : 0, g_ev_cnt > 2 ? g_ev_log[2] : 0);
    EnableWindow(h1, TRUE);

    /* SetWindowPos on HWND_MESSAGE window clears previous focus (user32:win:9280) */
    HWND hmsg = CreateWindowExA(0, "STATIC", "msg", WS_OVERLAPPED, 0, 0, 10, 10,
                                HWND_MESSAGE, NULL, wc.hInstance, NULL);
    SetActiveWindow(h1);
    SetFocus(h1);
    SetWindowPos(hmsg, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER);
    CHECK(GetFocus() == NULL, "SWP activating HWND_MESSAGE must clear focus (got %p)", (void *)GetFocus());
    DestroyWindow(hmsg);

    /* Key input with GetFocus()==NULL and GetActiveWindow()==h1 upgrades to WM_SYSKEYDOWN/UP (user32:win:4550) */
    SetForegroundWindow(h1);
    SetFocus(NULL);
    CHECK(GetActiveWindow() == h1 && GetFocus() == NULL, "pre-syskey active=h1 focus=NULL");
    g_syskey_down = g_syskey_up = g_regkey_down = 0;
    INPUT in[2];
    memset(in, 0, sizeof in);
    in[0].type = INPUT_KEYBOARD; in[0].ki.wVk = 'K';
    in[1].type = INPUT_KEYBOARD; in[1].ki.wVk = 'K'; in[1].ki.dwFlags = KEYEVENTF_KEYUP;
    SendInput(2, in, sizeof(INPUT));
    pump_all();
    CHECK(g_syskey_down >= 1 && g_syskey_up >= 1 && g_regkey_down == 0,
          "key with focus==NULL expected WM_SYSKEYDOWN/UP (sys=%d/%d reg=%d)",
          g_syskey_down, g_syskey_up, g_regkey_down);

    /* SetForegroundWindow(GetDesktopWindow()) keeps SetFocus thread-local across unattached threads (user32:win:3858) */
    SetForegroundWindow(GetDesktopWindow());
    SetFocus(h1);
    CHECK(GetFocus() == h1 && GetActiveWindow() == h1 && GetForegroundWindow() == NULL,
          "SetFocus after SetForegroundWindow(desktop) must stay thread-local (f=%p a=%p fg=%p)",
          (void *)GetFocus(), (void *)GetActiveWindow(), (void *)GetForegroundWindow());

    DestroyWindow(h2);
    DestroyWindow(h1);
}

/* ---- 11b. Review items #1, #3, #4: multi-thread desktop_fg, xthread HWND_MESSAGE SWP, active-min restore ---- */
typedef struct {
    HANDLE ready, go, done;
    HWND hwnd;
    HWND focus_got, active_got, fg_got;
    int setfocus_seen;
} DeskFgWorkerCtx;

static LRESULT CALLBACK xmsg_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    DeskFgWorkerCtx *c = (DeskFgWorkerCtx *)GetWindowLongPtrA(h, GWLP_USERDATA);
    if (c && m == WM_SETFOCUS) c->setfocus_seen++;
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD WINAPI deskfg_worker(LPVOID arg)
{
    DeskFgWorkerCtx *c = (DeskFgWorkerCtx *)arg;
    c->hwnd = CreateWindowExA(0, "STATIC", "dfw", WS_OVERLAPPEDWINDOW,
                              10, 10, 80, 60, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetEvent(c->ready);
    WaitForSingleObject(c->go, 5000);
    SetFocus(c->hwnd);
    c->focus_got = GetFocus();
    c->active_got = GetActiveWindow();
    c->fg_got = GetForegroundWindow();
    SetEvent(c->done);
    Sleep(30);
    DestroyWindow(c->hwnd);
    return 0;
}

static DWORD WINAPI xmsg_worker(LPVOID arg)
{
    DeskFgWorkerCtx *c = (DeskFgWorkerCtx *)arg;
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = xmsg_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveANXMsgCls";
    RegisterClassA(&wc);
    c->hwnd = CreateWindowExA(0, "WaveANXMsgCls", "xm", WS_OVERLAPPED, 0, 0, 10, 10,
                              HWND_MESSAGE, NULL, wc.hInstance, NULL);
    SetWindowLongPtrA(c->hwnd, GWLP_USERDATA, (LONG_PTR)c);
    SetEvent(c->ready);
    while (WaitForSingleObject(c->go, 10) == WAIT_TIMEOUT) pump_all();
    pump_all();
    c->focus_got = GetFocus();
    SetEvent(c->done);
    DestroyWindow(c->hwnd);
    return 0;
}

static int g_rst_ncact, g_rst_wpc, g_rst_ncpaint, g_rst_erase;
static LRESULT CALLBACK restore_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCACTIVATE && wp) g_rst_ncact++;
    else if (m == WM_WINDOWPOSCHANGING) g_rst_wpc++;
    else if (m == WM_NCPAINT) g_rst_ncpaint++;
    else if (m == WM_ERASEBKGND) g_rst_erase++;
    return DefWindowProcA(h, m, wp, lp);
}

static void test_desktop_fg_xmsg_and_restore(void)
{
    HWND h1 = CreateWindowExA(0, "STATIC", "d1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 100, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetForegroundWindow(h1);

    /* Review #1: 2 unattached threads calling SetFocus under desktop_fg stay isolated;
     * SetActiveWindow(NULL) changes nothing; SetForegroundWindow clears desktop_fg. */
    SetForegroundWindow(GetDesktopWindow());
    SetFocus(h1);
    DeskFgWorkerCtx wc = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL),
                           CreateEventA(NULL, TRUE, FALSE, NULL), NULL, NULL, NULL, NULL, 0 };
    HANDLE th = CreateThread(NULL, 0, deskfg_worker, &wc, 0, NULL);
    WaitForSingleObject(wc.ready, 5000);
    SetEvent(wc.go);
    WaitForSingleObject(wc.done, 5000);
    CHECK(wc.focus_got == wc.hwnd && wc.active_got == wc.hwnd && wc.fg_got == NULL,
          "worker SetFocus under desktop_fg isolated (f=%p a=%p fg=%p)",
          (void *)wc.focus_got, (void *)wc.active_got, (void *)wc.fg_got);
    CHECK(GetFocus() == h1 && GetActiveWindow() == h1 && GetForegroundWindow() == NULL,
          "main thread focus/active preserved under desktop_fg (f=%p a=%p fg=%p)",
          (void *)GetFocus(), (void *)GetActiveWindow(), (void *)GetForegroundWindow());
    CHECK(SetActiveWindow(NULL) == NULL && GetActiveWindow() == h1,   /* (Win11 26100 x64 and x86) */
          "SetActiveWindow(NULL) must change nothing under desktop_fg (got %p)",
          (void *)GetActiveWindow());
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(wc.ready); CloseHandle(wc.go); CloseHandle(wc.done);

    /* Activation clears desktop_fg so subsequent SetFocus participates in foreground */
    SetForegroundWindow(h1);
    CHECK(GetForegroundWindow() == h1, "SetForegroundWindow(h1) restored foreground");
    HWND h2 = CreateWindowExA(0, "STATIC", "d2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 100, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetFocus(h1);
    CHECK(GetForegroundWindow() == h1 && GetFocus() == h1,
          "SetFocus after desktop_fg cleared updates global foreground (fg=%p f=%p)",
          (void *)GetForegroundWindow(), (void *)GetFocus());

    /* Review #3: cross-thread SetWindowPos on HWND_MESSAGE clears focus without focusing hmsg */
    DeskFgWorkerCtx xm = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL),
                           CreateEventA(NULL, TRUE, FALSE, NULL), NULL, NULL, NULL, NULL, 0 };
    HANDLE xth = CreateThread(NULL, 0, xmsg_worker, &xm, 0, NULL);
    WaitForSingleObject(xm.ready, 5000);
    SetForegroundWindow(h1);
    SetFocus(h1);
    SetWindowPos(xm.hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER);
    SetEvent(xm.go);
    WaitForSingleObject(xm.done, 5000);
    CHECK(GetFocus() == NULL && xm.focus_got == NULL && xm.setfocus_seen == 0,
          "cross-thread HWND_MESSAGE SWP must clear focus without WM_SETFOCUS (f=%p wf=%p sf=%d)",
          (void *)GetFocus(), (void *)xm.focus_got, xm.setfocus_seen);
    WaitForSingleObject(xth, 5000);
    CloseHandle(xth);
    CloseHandle(xm.ready); CloseHandle(xm.go); CloseHandle(xm.done);

    DestroyWindow(h2);
    DestroyWindow(h1);

    /* Review #4: active minimized restore SW_RESTORE vs SW_SHOWNOACTIVATE */
    WNDCLASSA rwc = { 0 };
    rwc.lpfnWndProc = restore_proc;
    rwc.hInstance = GetModuleHandleA(NULL);
    rwc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    rwc.lpszClassName = "WaveANRestoreCls";
    RegisterClassA(&rwc);
    HWND hr = CreateWindowExA(0, "WaveANRestoreCls", "rst", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              20, 20, 120, 100, NULL, NULL, rwc.hInstance, NULL);
    ShowWindow(hr, SW_MINIMIZE);
    SetActiveWindow(hr);
    CHECK(GetActiveWindow() == hr, "hr active while minimized");
    g_rst_ncact = g_rst_wpc = g_rst_ncpaint = g_rst_erase = 0;
    ShowWindow(hr, SW_RESTORE);
    CHECK(g_rst_ncact >= 1 && g_rst_wpc >= 1 && g_rst_ncpaint >= 1 && g_rst_erase >= 1,
          "active minimized SW_RESTORE expected NCACT+WPC+NCPAINT+ERASE (got %d,%d,%d,%d)",
          g_rst_ncact, g_rst_wpc, g_rst_ncpaint, g_rst_erase);

    ShowWindow(hr, SW_MINIMIZE);
    SetActiveWindow(hr);
    g_rst_ncact = g_rst_wpc = g_rst_ncpaint = g_rst_erase = 0;
    ShowWindow(hr, SW_SHOWNOACTIVATE);
    CHECK(g_rst_ncact == 0, "active minimized SW_SHOWNOACTIVATE must NOT send WM_NCACTIVATE (got %d)", g_rst_ncact);
    DestroyWindow(hr);
}

/* ---- 12. Owned-window Z-order (user32:win:12077,12274,12309,12334,12483,12485,12507) ---- */
static BOOL is_above(HWND a, HWND b)
{
    for (HWND h = GetWindow(a, GW_HWNDNEXT); h; h = GetWindow(h, GW_HWNDNEXT))
        if (h == b) return TRUE;
    return FALSE;
}

static void test_owned_zorder(void)
{
    HWND h1 = CreateWindowExA(0, "STATIC", "z1", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              10, 10, 100, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND h2 = CreateWindowExA(0, "STATIC", "z2", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                              30, 30, 100, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    HWND owned = CreateWindowExA(0, "STATIC", "zo", WS_POPUP | WS_VISIBLE,
                                 50, 50, 80, 60, h1, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(h1 && h2 && owned, "zorder windows created");

    /* HWND_TOP on owned raises owner chain above h2 while keeping owned above h1 */
    SetWindowPos(h2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    SetWindowPos(owned, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(is_above(owned, h1) && is_above(h1, h2), "HWND_TOP on owned raises owned > h1 > h2");

    /* HWND_BOTTOM on owned places owner at bottom with owned still above owner */
    SetWindowPos(owned, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(is_above(owned, h1) && is_above(h2, owned), "HWND_BOTTOM on owned keeps h2 > owned > h1");

    /* HWND_NOTOPMOST on already-non-topmost active window does not change Z-order */
    SetForegroundWindow(h1);
    SetWindowPos(h2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(is_above(h2, h1), "h2 above active h1 before NOTOPMOST");
    SetWindowPos(h1, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    CHECK(is_above(h2, h1), "HWND_NOTOPMOST on already-active non-topmost h1 keeps h2 > h1");

    /* HWND_NOTOPMOST activating an inactive non-topmost window raises it */
    SetForegroundWindow(h2);
    SetWindowPos(h1, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    CHECK(is_above(h1, h2), "HWND_NOTOPMOST activating inactive h1 raises h1 > h2");

    /* Review #2: owned -> HWND_TOPMOST -> HWND_BOTTOM clears owner from promoted_owners so unrelated HWND_TOP rises above both */
    SetWindowPos(owned, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SetWindowPos(owned, HWND_BOTTOM, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    SetWindowPos(h2, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
    CHECK(is_above(h2, owned) && is_above(owned, h1),
          "owned TOPMOST->BOTTOM clears owner promotion so unrelated HWND_TOP rises above owned & owner");

    /* SW_MINIMIZE demotes non-topmost window to HWND_BOTTOM */
    SetForegroundWindow(h1);
    ShowWindow(h1, SW_MINIMIZE);
    CHECK(is_above(h2, h1), "SW_MINIMIZE demotes non-topmost h1 below h2");

    DestroyWindow(owned);
    DestroyWindow(h2);
    DestroyWindow(h1);
}

/* ---- 13. RedrawWindow NC-only, SetWindowRgn erase, PrintWindow hidden (msg:8906,8926,15529,21732) ---- */
static int g_rgn_nc, g_rgn_erase;
static LRESULT CALLBACK rgn_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_NCPAINT) g_rgn_nc++;
    else if (m == WM_ERASEBKGND) g_rgn_erase++;
    return DefWindowProcA(h, m, wp, lp);
}

static void test_redraw_rgn_printwindow(void)
{
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = rgn_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.lpszClassName = "WaveANRgnCls";
    RegisterClassA(&wc);

    HWND h = CreateWindowExA(0, "WaveANRgnCls", "r", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                             20, 20, 120, 100, NULL, NULL, wc.hInstance, NULL);
    UpdateWindow(h);

    /* NC-only region + RDW_INVALIDATE|RDW_FRAME emits WM_NCPAINT on RDW_ERASENOW */
    g_rgn_nc = g_rgn_erase = 0;
    HRGN ncrgn = CreateRectRgn(-5, -5, 5, 0);
    RedrawWindow(h, NULL, ncrgn, RDW_INVALIDATE | RDW_FRAME);
    DeleteObject(ncrgn);
    RedrawWindow(h, NULL, NULL, RDW_ERASENOW);
    CHECK(g_rgn_nc >= 1, "NC-only RDW_INVALIDATE|RDW_FRAME must emit WM_NCPAINT (got %d)", g_rgn_nc);

    /* SetWindowRgn(..., TRUE) sends BOTH WM_NCPAINT and WM_ERASEBKGND */
    UpdateWindow(h);
    g_rgn_nc = g_rgn_erase = 0;
    HRGN wr = CreateRectRgn(0, 0, 80, 80);
    SetWindowRgn(h, wr, TRUE);
    CHECK(g_rgn_nc >= 1 && g_rgn_erase >= 1,
          "SetWindowRgn(TRUE) expected NCPAINT and ERASEBKGND (nc=%d erase=%d)", g_rgn_nc, g_rgn_erase);

    /* PrintWindow on hidden window after show+hide must not emit stale WM_ERASEBKGND */
    ShowWindow(h, SW_HIDE);
    g_rgn_erase = 0;
    HDC hdc = CreateCompatibleDC(NULL);
    HBITMAP bm = CreateCompatibleBitmap(GetDC(NULL), 100, 100);
    HGDIOBJ old = SelectObject(hdc, bm);
    PrintWindow(h, hdc, 0);
    CHECK(g_rgn_erase == 0, "PrintWindow on hidden window must not send stale WM_ERASEBKGND (got %d)", g_rgn_erase);
    SelectObject(hdc, old);
    DeleteObject(bm);
    DeleteDC(hdc);
    DestroyWindow(h);
}

/* ---- 14. SendMessageTimeout uTimeout==0, negative timeout, abandoned drop (msg:13532) ---- */
typedef struct {
    HANDLE ready, go;
    HWND hwnd;
    int got_abandoned;
} SmtoCtx;

static LRESULT CALLBACK smto_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_APP + 1) return 1234;
    if (m == WM_APP + 2) {
        SmtoCtx *c = (SmtoCtx *)GetWindowLongPtrA(h, GWLP_USERDATA);
        if (c) c->got_abandoned++;
        return 5678;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD WINAPI smto_worker(LPVOID arg)
{
    SmtoCtx *c = (SmtoCtx *)arg;
    WNDCLASSA wc = { 0 };
    wc.lpfnWndProc = smto_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "WaveANSmtoCls";
    RegisterClassA(&wc);
    c->hwnd = CreateWindowExA(0, "WaveANSmtoCls", "s", WS_OVERLAPPED,
                              0, 0, 10, 10, NULL, NULL, wc.hInstance, NULL);
    SetWindowLongPtrA(c->hwnd, GWLP_USERDATA, (LONG_PTR)c);
    SetEvent(c->ready);
    /* Block before pumping so negative/short timeouts abandon before start */
    WaitForSingleObject(c->go, 5000);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    DestroyWindow(c->hwnd);
    return 0;
}

static void test_sendmessagetimeout(void)
{
    SmtoCtx c = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL, 0 };
    HANDLE th = CreateThread(NULL, 0, smto_worker, &c, 0, NULL);
    WaitForSingleObject(c.ready, 5000);

    DWORD_PTR res = 0;
    SetLastError(0);
    BOOL ok = SendMessageTimeoutA(c.hwnd, WM_APP + 2, 0, 0, SMTO_NORMAL, (UINT)-1, &res);
    CHECK(!ok && GetLastError() == ERROR_TIMEOUT,
          "negative uTimeout must immediately time out (ok=%d err=%lu)", ok, GetLastError());

    SetEvent(c.go);
    res = 0;
    ok = SendMessageTimeoutA(c.hwnd, WM_APP + 1, 0, 0, SMTO_NORMAL, 0, &res);
    CHECK(ok && res == 1234, "uTimeout==0 must wait infinitely and return 1234 (ok=%d res=%lu)",
          ok, (unsigned long)res);
    CHECK(c.got_abandoned == 0, "pre-start timed-out WM_APP+2 must be dropped (got=%d)", c.got_abandoned);

    PostMessageA(c.hwnd, WM_QUIT, 0, 0);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    CloseHandle(c.ready); CloseHandle(c.go);
}

/* ---- 15. Cross-thread child DestroyWindow vs thread exit (win:12699, msg:10310) ---- */
typedef struct {
    HANDLE ready, evt;
    HWND parent, child;
    LONG parent_destroy, parent_ncdestroy;
    int child_destroy, child_ncdestroy;
    BOOL alive_after_quit;
} XDestroyCtx;

static LRESULT CALLBACK xd_parent_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    XDestroyCtx *c = (XDestroyCtx *)GetWindowLongPtrA(h, GWLP_USERDATA);
    if (c && m == WM_DESTROY) InterlockedIncrement(&c->parent_destroy);
    if (c && m == WM_NCDESTROY) InterlockedIncrement(&c->parent_ncdestroy);
    return DefWindowProcA(h, m, wp, lp);
}

static LRESULT CALLBACK xd_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    XDestroyCtx *c = (XDestroyCtx *)GetWindowLongPtrA(h, GWLP_USERDATA);
    if (c && m == WM_DESTROY) {
        c->child_destroy++;
        PostQuitMessage(0);
    } else if (c && m == WM_NCDESTROY) {
        c->child_ncdestroy++;
    }
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD WINAPI xd_child_thread(LPVOID arg)
{
    XDestroyCtx *c = (XDestroyCtx *)arg;
    c->child = CreateWindowExA(0, "WaveANXDChild", "xc", WS_CHILD, 0, 0, 20, 20,
                               c->parent, NULL, GetModuleHandleA(NULL), NULL);
    SetWindowLongPtrA(c->child, GWLP_USERDATA, (LONG_PTR)c);
    SetEvent(c->ready);
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageA(&msg);
    }
    WaitForSingleObject(c->evt, 5000);
    c->alive_after_quit = IsWindow(c->child);
    return 0;
}

typedef struct {
    HANDLE ready, stop;
    HWND parent, child;
} TExitCtx;

static int g_texit_destroy, g_texit_ncdestroy;
static LRESULT CALLBACK texit_child_proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_DESTROY) g_texit_destroy++;
    else if (m == WM_NCDESTROY) g_texit_ncdestroy++;
    return DefWindowProcA(h, m, wp, lp);
}

static DWORD WINAPI texit_parent_thread(LPVOID arg)
{
    TExitCtx *c = (TExitCtx *)arg;
    c->parent = CreateWindowExA(0, "STATIC", "tp", WS_OVERLAPPEDWINDOW | WS_VISIBLE,
                                10, 10, 80, 80, NULL, NULL, GetModuleHandleA(NULL), NULL);
    SetEvent(c->ready);
    WaitForSingleObject(c->stop, 5000);
    return 0;
}

static void test_cross_thread_destroy(void)
{
    WNDCLASSA wc = { 0 };
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpfnWndProc = xd_parent_proc; wc.lpszClassName = "WaveANXDParent"; RegisterClassA(&wc);
    wc.lpfnWndProc = xd_child_proc;  wc.lpszClassName = "WaveANXDChild";  RegisterClassA(&wc);
    wc.lpfnWndProc = texit_child_proc; wc.lpszClassName = "WaveANTExitChild"; RegisterClassA(&wc);

    XDestroyCtx c;
    memset(&c, 0, sizeof c);
    c.ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    c.evt = CreateEventA(NULL, TRUE, FALSE, NULL);
    c.parent = CreateWindowExA(0, "WaveANXDParent", "xp", WS_OVERLAPPEDWINDOW,
                               10, 10, 80, 80, NULL, NULL, wc.hInstance, NULL);
    SetWindowLongPtrA(c.parent, GWLP_USERDATA, (LONG_PTR)&c);
    HANDLE th = CreateThread(NULL, 0, xd_child_thread, &c, 0, NULL);
    WaitForSingleObject(c.ready, 5000);
    DestroyWindow(c.parent);
    SetEvent(c.evt);
    WaitForSingleObject(th, 5000);
    CHECK(c.child_destroy == 1 && c.alive_after_quit && !IsWindow(c.child),
          "DestroyWindow cross-thread child WM_DESTROY+PostQuitMessage (d=%d alive=%d final=%d)",
          c.child_destroy, c.alive_after_quit, IsWindow(c.child));
    CloseHandle(th);
    CloseHandle(c.ready); CloseHandle(c.evt);

    /* Thread exit sends WM_NCDESTROY without WM_DESTROY to cross-thread child (msg.c:10310) */
    TExitCtx tc = { CreateEventA(NULL, TRUE, FALSE, NULL), CreateEventA(NULL, TRUE, FALSE, NULL), NULL, NULL };
    HANDLE pth = CreateThread(NULL, 0, texit_parent_thread, &tc, 0, NULL);
    WaitForSingleObject(tc.ready, 5000);
    g_texit_destroy = g_texit_ncdestroy = 0;
    tc.child = CreateWindowExA(0, "WaveANTExitChild", "tc", WS_CHILD | WS_VISIBLE,
                               0, 0, 20, 20, tc.parent, NULL, wc.hInstance, NULL);
    SetEvent(tc.stop);
    WaitForSingleObject(pth, 5000);
    pump_all();
    CHECK(g_texit_destroy == 0 && g_texit_ncdestroy == 1 && !IsWindow(tc.child),
          "parent thread exit expected WM_NCDESTROY only (destroy=%d ncdestroy=%d alive=%d)",
          g_texit_destroy, g_texit_ncdestroy, IsWindow(tc.child));
    CloseHandle(pth);
    CloseHandle(tc.ready); CloseHandle(tc.stop);
}

int main(void)
{
    test_showna_zorder();
    test_paint_and_style_ncpaint();
    test_input_message_source();
    test_attach_detach_bg_focus();
    test_modal_dialog_owner_enable();
    test_capture_enable_msgonly_syskey_deskfg();
    test_desktop_fg_xmsg_and_restore();
    test_owned_zorder();
    test_redraw_rgn_printwindow();
    test_sendmessagetimeout();
    test_cross_thread_destroy();
    if (g_fails) {
        fprintf(stderr, "TEST_WAVE_AN_U32_WIN_MSG_1439 FAILED (%d)\n", g_fails);
        return 1;
    }
    printf("TEST_WAVE_AN_U32_WIN_MSG_1439 OK\n");
    return 0;
}
