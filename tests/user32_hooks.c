/* SetWindowsHookEx: what each hook type is called with, when a non-zero return drops the event, which thread it runs on,
 * the chain (order, CallNextHookEx with any handle, unhooking inside a hook, nesting), and bad arguments.
 * Before: every type could be installed and only WH_CBT (create, destroy) and CallMsgFilter ever called one. */
#include <windows.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define FAILS_WITH(e, code) do { SetLastError(0xdead); CHECK(!(e)); CHECK(GetLastError() == (code)); } while (0)

typedef struct { POINT pt; HWND hwnd; UINT ht; ULONG_PTR extra; DWORD data; } MHEX;   /* MOUSEHOOKSTRUCTEX */
/* what the hooks of one type saw */
typedef struct { int n, code; WPARAM wp; LPARAM lp; DWORD tid; LRESULT ret; MSG msg; MHEX mouse; CWPRETSTRUCT cwp; KBDLLHOOKSTRUCT kb; MSLLHOOKSTRUCT ms; HWND active; BOOL byclick; } SEEN;
static SEEN gm, kb, mo, cw, cr, kl, ml, cbt[10];
static int cbt_refuse = -1;
static UINT rewrite_from, rewrite_to;
static void note(SEEN *s, int c, WPARAM w, LPARAM l) { s->n++; s->code = c; s->wp = w; s->lp = l; s->tid = GetCurrentThreadId(); }
static void clear(void)
{
    memset(&gm, 0, sizeof gm); memset(&kb, 0, sizeof kb); memset(&mo, 0, sizeof mo); memset(&cw, 0, sizeof cw); memset(&cr, 0, sizeof cr);
    memset(&kl, 0, sizeof kl); memset(&ml, 0, sizeof ml); memset(cbt, 0, sizeof cbt);
    cbt_refuse = -1;
}
static LRESULT CALLBACK gm_proc(int c, WPARAM w, LPARAM l)
{
    note(&gm, c, w, l); gm.msg = *(MSG *)l;
    if (rewrite_from && ((MSG *)l)->message == rewrite_from) { ((MSG *)l)->message = rewrite_to; ((MSG *)l)->wParam = 77; }
    return CallNextHookEx(NULL, c, w, l);
}
static LRESULT CALLBACK kb_proc(int c, WPARAM w, LPARAM l) { note(&kb, c, w, l); return kb.ret ? kb.ret : CallNextHookEx(NULL, c, w, l); }
static LRESULT CALLBACK mo_proc(int c, WPARAM w, LPARAM l) { note(&mo, c, w, l); mo.mouse = *(MHEX *)l; return mo.ret ? mo.ret : CallNextHookEx(NULL, c, w, l); }
static UINT watch;   /* the message the WH_CALLWNDPROC hooks note */
static LRESULT CALLBACK cw_proc(int c, WPARAM w, LPARAM l)
{
    CWPSTRUCT *s = (CWPSTRUCT *)l;
    if (s->message == watch) { note(&cw, c, w, l); cw.cwp.lParam = s->lParam; cw.cwp.wParam = s->wParam; cw.cwp.message = s->message; cw.cwp.hwnd = s->hwnd; s->wParam = 999; }
    return CallNextHookEx(NULL, c, w, l);
}
static LRESULT CALLBACK cr_proc(int c, WPARAM w, LPARAM l)
{
    CWPRETSTRUCT *s = (CWPRETSTRUCT *)l;
    if (s->message == watch) { note(&cr, c, w, l); cr.cwp = *s; s->lResult = 999; }
    return CallNextHookEx(NULL, c, w, l);
}
/* a hook that waits: the input behind it queues */
static volatile LONG hold; static HANDLE held, go;
static void hold_here(void) { if (hold) { hold = 0; SetEvent(held); WaitForSingleObject(go, 5000); } }
static POINT kl_move; static BOOL kl_moves;
static SHORT kl_async;
static LRESULT CALLBACK kl_proc(int c, WPARAM w, LPARAM l)
{
    note(&kl, c, w, l); kl.kb = *(KBDLLHOOKSTRUCT *)l; kl_async = GetAsyncKeyState((int)kl.kb.vkCode);
    if (kl_moves) SetCursorPos(kl_move.x, kl_move.y);
    hold_here();
    return kl.ret ? kl.ret : CallNextHookEx(NULL, c, w, l);
}
static POINT ml_cursor;
static LRESULT CALLBACK ml_proc(int c, WPARAM w, LPARAM l)
{
    note(&ml, c, w, l); ml.ms = *(MSLLHOOKSTRUCT *)l; GetCursorPos(&ml_cursor);
    hold_here();
    return ml.ret ? ml.ret : CallNextHookEx(NULL, c, w, l);
}
static LRESULT CALLBACK cbt_proc(int c, WPARAM w, LPARAM l)
{
    if (c >= 0 && c < 10) {
        note(&cbt[c], c, w, l);
        if (c == HCBT_ACTIVATE) { cbt[c].active = ((CBTACTIVATESTRUCT *)l)->hWndActive; cbt[c].byclick = ((CBTACTIVATESTRUCT *)l)->fMouse; }
        if (c == HCBT_CLICKSKIPPED) cbt[c].mouse = *(MHEX *)l;
        if (c == cbt_refuse) return 1;
    }
    return CallNextHookEx(NULL, c, w, l);
}

static WPARAM got_wp; static int app_calls, kill_sent;
static LRESULT CALLBACK wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_APP + 1) { app_calls++; got_wp = w; return 1234; }
    if (m == WM_KILLFOCUS) kill_sent++;
    return DefWindowProcW(h, m, w, l);
}
static HWND win, child;
static DWORD me;
static void drain(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) if (m.message == WM_PAINT) DispatchMessageW(&m); }
static void key(WORD vk, BOOL up, ULONG_PTR extra)
{
    INPUT i; memset(&i, 0, sizeof i);
    i.type = INPUT_KEYBOARD; i.ki.wVk = vk; i.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0; i.ki.dwExtraInfo = extra;
    CHECK(SendInput(1, &i, sizeof i) == 1);
}
static void mouse(DWORD flags, LONG dx, LONG dy, DWORD data, ULONG_PTR extra)
{
    INPUT i; memset(&i, 0, sizeof i);
    i.type = INPUT_MOUSE; i.mi.dwFlags = flags; i.mi.dx = dx; i.mi.dy = dy; i.mi.mouseData = data; i.mi.dwExtraInfo = extra;
    CHECK(SendInput(1, &i, sizeof i) == 1);
}
static BOOL get(MSG *m, UINT lo, UINT hi, UINT flags) { memset(m, 0, sizeof *m); return PeekMessageW(m, NULL, lo, hi, flags); }

static void test_args(void)
{
    HMODULE mod = GetModuleHandleW(NULL);
    FAILS_WITH(SetWindowsHookExW(WH_GETMESSAGE, NULL, NULL, me), ERROR_INVALID_FILTER_PROC);
    FAILS_WITH(SetWindowsHookExW(-2, gm_proc, NULL, me), ERROR_INVALID_HOOK_FILTER);
    FAILS_WITH(SetWindowsHookExW(15, gm_proc, NULL, me), ERROR_INVALID_HOOK_FILTER);
    FAILS_WITH(SetWindowsHookExW(0x7FFFFFFF, gm_proc, NULL, me), ERROR_INVALID_HOOK_FILTER);
    FAILS_WITH(SetWindowsHookExW(WH_GETMESSAGE, gm_proc, NULL, 0), ERROR_HOOK_NEEDS_HMOD);
    FAILS_WITH(SetWindowsHookExA(WH_CBT, cbt_proc, NULL, 0), ERROR_HOOK_NEEDS_HMOD);
    FAILS_WITH(SetWindowsHookExW(WH_GETMESSAGE, gm_proc, (HINSTANCE)(UINT_PTR)0x1230000, 0), ERROR_MOD_NOT_FOUND);
    FAILS_WITH(SetWindowsHookExW(WH_KEYBOARD_LL, kl_proc, mod, me), ERROR_GLOBAL_ONLY_HOOK);
    FAILS_WITH(SetWindowsHookExW(WH_MOUSE_LL, ml_proc, mod, me), ERROR_GLOBAL_ONLY_HOOK);
    FAILS_WITH(SetWindowsHookExW(WH_SYSMSGFILTER, gm_proc, mod, me), ERROR_GLOBAL_ONLY_HOOK);
    FAILS_WITH(SetWindowsHookExW(WH_JOURNALRECORD, gm_proc, mod, me), ERROR_ACCESS_DENIED);   /* Win11: journal hooks are refused first */
    FAILS_WITH(SetWindowsHookExW(WH_JOURNALPLAYBACK, gm_proc, mod, 0), ERROR_ACCESS_DENIED);
    FAILS_WITH(SetWindowsHookExW(WH_GETMESSAGE, gm_proc, NULL, 0x7FFFFFF1), ERROR_INVALID_PARAMETER);
    FAILS_WITH(UnhookWindowsHookEx(NULL), ERROR_INVALID_HOOK_HANDLE);
    FAILS_WITH(UnhookWindowsHookEx((HHOOK)(UINT_PTR)0x1234), ERROR_INVALID_HOOK_HANDLE);
    HHOOK h = SetWindowsHookExW(WH_GETMESSAGE, gm_proc, mod, 0);
    CHECK(h && UnhookWindowsHookEx(h));
    FAILS_WITH(UnhookWindowsHookEx(h), ERROR_INVALID_HOOK_HANDLE);
    CHECK(CallNextHookEx(NULL, 0, 0, 0) == 0 && CallNextHookEx(h, 0, 0, 0) == 0);   /* no hook is running */
}

static void test_getmessage(void)
{
    MSG m;
    clear(); drain();
    HHOOK h = SetWindowsHookExW(WH_GETMESSAGE, gm_proc, NULL, me);
    CHECK(h != NULL);
    clear();
    CHECK(!get(&m, 0, 0, PM_REMOVE) && gm.n == 0);   /* nothing retrieved: not called */
    CHECK(PostMessageW(win, WM_APP, 1, 2));
    CHECK(get(&m, 0, 0, PM_NOREMOVE) && gm.n == 1 && gm.code == HC_ACTION && gm.wp == PM_NOREMOVE && gm.msg.message == WM_APP && gm.msg.hwnd == win);
    CHECK(get(&m, 0, 0, PM_REMOVE) && gm.n == 2 && gm.wp == PM_REMOVE && gm.msg.wParam == 1 && gm.msg.lParam == 2 && gm.tid == me);
    /* the hook changes what the program gets */
    rewrite_from = WM_APP; rewrite_to = WM_APP + 5;
    CHECK(PostMessageW(win, WM_APP, 1, 2));
    CHECK(GetMessageW(&m, NULL, 0, 0) > 0 && m.message == WM_APP + 5 && m.wParam == 77);
    CHECK(PostThreadMessageA(me, WM_APP, 1, 2) && GetMessageA(&m, NULL, 0, 0) > 0 && m.message == WM_APP + 5);
    rewrite_from = WM_QUIT; rewrite_to = WM_NULL;
    PostQuitMessage(3);
    CHECK(GetMessageW(&m, NULL, 0, 0) > 0 && m.message == WM_NULL);   /* what it returns follows the changed message */
    rewrite_from = 0;
    PostQuitMessage(3);
    gm.n = 0;
    CHECK(GetMessageW(&m, NULL, 0, 0) == 0 && gm.n == 1 && m.wParam == 3);
    CHECK(UnhookWindowsHookEx(h));
    gm.n = 0;
    CHECK(PostMessageW(win, WM_APP, 0, 0) && get(&m, 0, 0, PM_REMOVE) && gm.n == 0);
}

static void test_keyboard(void)
{
    MSG m;
    drain();
    HHOOK h = SetWindowsHookExA(WH_KEYBOARD, kb_proc, NULL, me), c = SetWindowsHookExW(WH_CBT, cbt_proc, NULL, me);
    CHECK(h && c);
    clear();
    key('A', FALSE, 0);
    CHECK(kb.n == 0);   /* when it is retrieved, not when it happens */
    CHECK(get(&m, WM_KEYFIRST, WM_KEYLAST, PM_NOREMOVE) && kb.n == 1 && kb.code == HC_NOREMOVE);
    CHECK(get(&m, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE) && m.message == WM_KEYDOWN && kb.n == 2 && kb.code == HC_ACTION && kb.wp == 'A' && kb.lp == m.lParam && kb.tid == me);
    key('A', TRUE, 0);
    CHECK(get(&m, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE) && m.message == WM_KEYUP && (kb.lp & 0x80000000) && kb.wp == 'A');
    /* a non-zero return drops it, and a WH_CBT hook is told */
    kb.ret = 1;
    key('B', FALSE, 0); key('B', TRUE, 0);
    CHECK(PostMessageW(win, WM_APP, 5, 0));
    CHECK(!get(&m, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE) && cbt[HCBT_KEYSKIPPED].n == 2 && cbt[HCBT_KEYSKIPPED].wp == 'B' && cbt[HCBT_KEYSKIPPED].lp == kb.lp);
    key('C', FALSE, 0);
    CHECK(!get(&m, WM_KEYFIRST, WM_KEYLAST, PM_NOREMOVE));   /* without PM_REMOVE too, and it is gone then */
    kb.ret = 0;
    CHECK(!get(&m, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE));
    CHECK(get(&m, 0, 0, PM_REMOVE) && m.message == WM_APP && m.wParam == 5);   /* (only the key went) */
    key('C', TRUE, 0); drain();
    /* a posted key message is none */
    kb.n = 0;
    CHECK(PostMessageW(win, WM_KEYDOWN, 'D', 1) && get(&m, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE) && kb.n == 0);
    CHECK(UnhookWindowsHookEx(h) && UnhookWindowsHookEx(c));
    drain();
}

static void test_mouse(void)
{
    MSG m; POINT p = { 40, 50 };
    ClientToScreen(win, &p);
    SetCursorPos(p.x, p.y);
    drain();
    HHOOK h = SetWindowsHookExW(WH_MOUSE, mo_proc, NULL, me), c = SetWindowsHookExW(WH_CBT, cbt_proc, NULL, me);
    CHECK(h && c);
    clear();
    mouse(MOUSEEVENTF_MOVE, 3, 4, 0, 0x55);
    p.x += 3; p.y += 4;
    CHECK(get(&m, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_NOREMOVE) && mo.code == HC_NOREMOVE);
    CHECK(get(&m, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE) && m.message == WM_MOUSEMOVE && mo.code == HC_ACTION && mo.wp == WM_MOUSEMOVE);
    CHECK(mo.mouse.hwnd == win && mo.mouse.ht == HTCLIENT && mo.mouse.pt.x == p.x && mo.mouse.pt.y == p.y && mo.mouse.extra == 0x55 && mo.tid == me);
    mouse(MOUSEEVENTF_WHEEL, 0, 0, (DWORD)-120, 0);
    CHECK(get(&m, WM_MOUSEWHEEL, WM_MOUSEWHEEL, PM_REMOVE) && mo.wp == WM_MOUSEWHEEL && (short)HIWORD(mo.mouse.data) == -120);
    mouse(MOUSEEVENTF_XDOWN, 0, 0, XBUTTON2, 0);
    CHECK(get(&m, WM_XBUTTONDOWN, WM_XBUTTONDOWN, PM_REMOVE) && mo.wp == WM_XBUTTONDOWN && HIWORD(mo.mouse.data) == XBUTTON2);
    mouse(MOUSEEVENTF_XUP, 0, 0, XBUTTON2, 0);
    drain();
    /* dropped, also while captured */
    mo.ret = 1; mo.n = 0;
    mouse(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0); mouse(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);
    CHECK(!get(&m, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE) && mo.n >= 2);
    CHECK(cbt[HCBT_CLICKSKIPPED].n >= 2 && cbt[HCBT_CLICKSKIPPED].wp == WM_RBUTTONUP && cbt[HCBT_CLICKSKIPPED].mouse.hwnd == win);
    SetCapture(win);
    mo.n = 0;
    mouse(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0);
    CHECK(!get(&m, WM_MOUSEFIRST, WM_MOUSELAST, PM_NOREMOVE) && mo.n == 1 && mo.wp == WM_RBUTTONDOWN && mo.mouse.ht == HTCLIENT);
    mo.ret = 0;
    CHECK(!get(&m, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE));
    mouse(MOUSEEVENTF_RIGHTUP, 0, 0, 0, 0);
    CHECK(get(&m, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE) && m.message == WM_RBUTTONUP);
    ReleaseCapture();
    CHECK(UnhookWindowsHookEx(h) && UnhookWindowsHookEx(c));
    drain();
}

static DWORD WINAPI sender(void *a) { (void)a; return SendMessageW(win, WM_APP + 1, 8, 9) == 1234 ? 1 : 0; }
static void test_callwndproc(void)
{
    MSG m; DWORD tid, ec = 0;
    HHOOK a = SetWindowsHookExW(WH_CALLWNDPROC, cw_proc, NULL, me), b = SetWindowsHookExW(WH_CALLWNDPROCRET, cr_proc, NULL, me);
    CHECK(a && b);
    clear(); watch = WM_APP + 1;
    CHECK(SendMessageW(win, WM_APP + 1, 6, 7) == 1234 && got_wp == 6);   /* what the hooks write changes nothing */
    CHECK(cw.n == 1 && cw.code == HC_ACTION && !cw.wp && cw.cwp.hwnd == win && cw.cwp.message == WM_APP + 1 && cw.cwp.wParam == 6 && cw.cwp.lParam == 7);
    CHECK(cr.n == 1 && cr.code == HC_ACTION && !cr.wp && cr.cwp.hwnd == win && cr.cwp.lResult == 1234 && cr.cwp.wParam == 6 && cr.cwp.lParam == 7);
    CHECK(SendMessageA(win, WM_APP + 1, 6, 7) == 1234 && cw.n == 2 && cr.n == 2);
    CHECK(SendNotifyMessageW(win, WM_APP + 1, 6, 7) && cw.n == 3 && cr.n == 3);
    /* a message the program dispatches is not sent */
    CHECK(PostMessageW(win, WM_APP + 1, 1, 0) && get(&m, WM_APP + 1, WM_APP + 1, PM_REMOVE) && DispatchMessageW(&m) == 1234 && cw.n == 3 && cr.n == 3);
    /* from another thread: on the receiver's, wParam 1 (Win11 26100; same thread: 0, the reverse of the documentation) */
    HANDLE t = CreateThread(NULL, 0, sender, NULL, 0, &tid);
    while (MsgWaitForMultipleObjects(1, &t, FALSE, 5000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) drain();
    CHECK(GetExitCodeThread(t, &ec) && ec == 1 && cw.n == 4 && cw.wp && cw.tid == me && cr.n == 4 && cr.wp && cr.tid == me);
    CloseHandle(t);
    /* what Windows itself sends goes by them too */
    clear(); watch = WM_WINDOWPOSCHANGING;
    CHECK(SetWindowPos(win, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE) && cw.n == 1 && cr.n == 1 && cw.cwp.hwnd == win);
    CHECK(UnhookWindowsHookEx(a));
    CHECK(SetWindowPos(win, NULL, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE) && cw.n == 1 && cr.n == 2);
    CHECK(UnhookWindowsHookEx(b));
}

/* ---- low-level hooks ---- */
static HANDLE ll_ready, ll_stop, ll_hang;
static DWORD ll_tid;
static DWORD WINAPI ll_owner(void *hang)
{
    MSG m;
    HHOOK a = SetWindowsHookExW(WH_KEYBOARD_LL, kl_proc, NULL, 0), b = SetWindowsHookExW(WH_MOUSE_LL, ml_proc, GetModuleHandleW(NULL), 0);
    CHECK(a && b);
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(ll_ready);
    if (hang) WaitForSingleObject(ll_hang, 10000);
    while (MsgWaitForMultipleObjects(1, &ll_stop, FALSE, 10000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) drain();
    return 0;   /* (the hooks go with the thread) */
}
static HANDLE start_ll(BOOL hang)
{
    ResetEvent(ll_stop); ResetEvent(ll_hang);
    HANDLE t = CreateThread(NULL, 0, ll_owner, (void *)(INT_PTR)hang, 0, &ll_tid);
    CHECK(WaitForSingleObject(ll_ready, 5000) == WAIT_OBJECT_0);
    return t;
}
static void stop_ll(HANDLE t) { SetEvent(ll_stop); CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0); CloseHandle(t); }
static void ll_cases(DWORD owner)
{
    MSG m; POINT was, now;
    drain(); clear();
    key('K', FALSE, 0x99);
    /* the hook sees the caller's wScan (0 here), not one made up from the key: Windows, Wine's user32 input.c
     * test_SendInput_keyboard_messages (wScan i + 1 -> hook scan i + 1); 60b543f6 */
    CHECK(kl.n == 1 && kl.code == HC_ACTION && kl.wp == WM_KEYDOWN && kl.tid == owner && kl.kb.vkCode == 'K' && !kl.kb.scanCode && kl.kb.flags == LLKHF_INJECTED && kl.kb.dwExtraInfo == 0x99);
    CHECK(!(kl_async & 0x8000) && (GetAsyncKeyState('K') & 0x8000));   /* the hook comes before the key state changes */
    key('K', TRUE, 0);
    CHECK(kl.n == 2 && kl.wp == WM_KEYUP && kl.kb.flags == (LLKHF_INJECTED | LLKHF_UP));
    CHECK(get(&m, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE) && m.message == WM_KEYDOWN && m.wParam == 'K');
    drain();
    key(VK_LMENU, FALSE, 0);
    CHECK(kl.wp == WM_SYSKEYDOWN && kl.kb.vkCode == VK_LMENU && (kl.kb.flags & LLKHF_ALTDOWN));
    key(VK_LMENU, TRUE, 0);
    CHECK(kl.kb.vkCode == VK_LMENU && (kl.kb.flags & LLKHF_UP) && !(kl.kb.flags & LLKHF_ALTDOWN));
    drain();
    kl.ret = 1;
    key('L', FALSE, 0);
    CHECK(!(GetAsyncKeyState('L') & 0x8000) && !get(&m, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE));   /* dropped: as if never pressed */
    kl.ret = 0;

    GetCursorPos(&was);
    mouse(MOUSEEVENTF_MOVE, 2, 1, 0, 0x77);
    CHECK(ml.n == 1 && ml.code == HC_ACTION && ml.wp == WM_MOUSEMOVE && ml.tid == owner && ml.ms.pt.x == was.x + 2 && ml.ms.pt.y == was.y + 1 && ml.ms.flags == LLMHF_INJECTED && ml.ms.dwExtraInfo == 0x77);
    CHECK(ml_cursor.x == was.x && ml_cursor.y == was.y);   /* before the cursor moves */
    GetCursorPos(&now);
    CHECK(now.x == was.x + 2 && now.y == was.y + 1);
    mouse(MOUSEEVENTF_WHEEL, 0, 0, 240, 0);
    CHECK(ml.wp == WM_MOUSEWHEEL && (short)HIWORD(ml.ms.mouseData) == 240);
    mouse(MOUSEEVENTF_XDOWN, 0, 0, XBUTTON1, 0);
    CHECK(ml.wp == WM_XBUTTONDOWN && HIWORD(ml.ms.mouseData) == XBUTTON1);
    mouse(MOUSEEVENTF_XUP, 0, 0, XBUTTON1, 0);
    drain();
    ml.ret = 1;
    mouse(MOUSEEVENTF_MOVE, 5, 5, 0, 0);
    GetCursorPos(&was);
    CHECK(was.x == now.x && was.y == now.y);
    mouse(MOUSEEVENTF_RIGHTDOWN, 0, 0, 0, 0);
    CHECK(ml.wp == WM_RBUTTONDOWN && !(GetAsyncKeyState(VK_RBUTTON) & 0x8000) && !get(&m, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE));
    ml.ret = 0;
}
/* input as the compositor's event thread delivers it (TitaniaTestHostInput): the hooks' thread passes it on, in order */
static BOOL (WINAPI *host)(HWND, int, int, int); static BOOL (WINAPI *wlfocus)(HWND, BOOL);
enum { IN_KEY, IN_MOTION, IN_RELATIVE, IN_BUTTON, IN_ENTER, IN_FOCUS, IN_NUMLOCK };
static BOOL until(int vk, BOOL down) { for (int i = 0; i < 5000; i++) { if (!(GetAsyncKeyState(vk) & 0x8000) == !down) return TRUE; Sleep(1); } return FALSE; }
static void settled(void)   /* everything injected so far is through: a key behind it is */
{
    CHECK(host(win, IN_KEY, 67 /* KEY_F9 */, 1) && until(VK_F9, TRUE) && host(win, IN_KEY, 67, 0) && until(VK_F9, FALSE));
}
static void hold_next(int what, int x, int y) { ResetEvent(go); hold = 1; CHECK(host(win, what, x, y) && WaitForSingleObject(held, 5000) == WAIT_OBJECT_0); }
static void let_go(void) { SetEvent(go); settled(); }
static BOOL at(LONG x, LONG y) { POINT p; GetCursorPos(&p); if (p.x == x && p.y == y) return TRUE; printf("cursor %ld,%ld, not %ld,%ld\n", p.x, p.y, x, y); return FALSE; }
static void test_deferred(void)
{
    MSG m; POINT o;
    host = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestHostInput");
    wlfocus = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaWlTestFocus");
    if (!host || !wlfocus || !host(win, IN_KEY, 67, 0)) { printf("FAIL: no test hooks\n"); fails++; return; }
    settled(); drain(); clear();

    /* keys: in order, through the hook's thread, dropped */
    CHECK(host(win, IN_KEY, 30 /* KEY_A */, 1) && host(win, IN_KEY, 30, 0) && host(win, IN_KEY, 31 /* KEY_S */, 1) && host(win, IN_KEY, 31, 0));
    settled();
    WPARAM seq[6] = { 0 };
    for (int n = 0; n < 6 && get(&m, WM_KEYDOWN, WM_KEYUP, PM_REMOVE); n++) seq[n] = m.wParam | (m.message == WM_KEYUP ? 0x100 : 0);
    CHECK(seq[0] == 'A' && seq[1] == ('A' | 0x100) && seq[2] == 'S' && seq[3] == ('S' | 0x100));
    CHECK(kl.n == 6 && kl.tid == ll_tid && !(kl.kb.flags & LLKHF_INJECTED) && kl.kb.scanCode == 0x43);
    hold_next(IN_KEY, 32 /* KEY_D */, 1);
    kl.ret = 1; SetEvent(go);
    for (int i = 0; i < 100; i++) Sleep(1);
    CHECK(!(GetAsyncKeyState('D') & 0x8000) && !get(&m, WM_KEYDOWN, WM_KEYUP, PM_REMOVE));
    kl.ret = 0;

    /* motion */
    CHECK(host(win, IN_MOTION, 0, 0)); settled(); GetCursorPos(&o);
    drain(); clear();
    CHECK(host(win, IN_MOTION, 40, 50)); settled();
    CHECK(ml.n == 1 && ml.tid == ll_tid && ml.wp == WM_MOUSEMOVE && ml.ms.pt.x == o.x + 40 && ml.ms.pt.y == o.y + 50 && !ml.ms.flags);
    CHECK(at(o.x + 40, o.y + 50) && get(&m, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE) && m.hwnd == win && m.pt.x == o.x + 40);
    hold_next(IN_MOTION, 41, 51);   /* what waits behind a hook is one motion, to the last place */
    CHECK(at(o.x + 40, o.y + 50) && host(win, IN_MOTION, 42, 52) && host(win, IN_MOTION, 43, 53) && host(win, IN_MOTION, 44, 54));
    let_go();
    CHECK(ml.n == 3 && at(o.x + 44, o.y + 54));
    /* a position from before SetCursorPos does not undo it, one from after it counts */
    hold_next(IN_MOTION, 60, 60);
    CHECK(host(win, IN_MOTION, 70, 70) && SetCursorPos(o.x + 10, o.y + 20));
    let_go();
    CHECK(at(o.x + 10, o.y + 20));
    hold_next(IN_MOTION, 60, 60);
    CHECK(host(win, IN_MOTION, 70, 70) && SetCursorPos(o.x + 12, o.y + 22) && host(win, IN_MOTION, 80, 81));
    let_go();
    CHECK(at(o.x + 80, o.y + 81));
    /* SetCursorPos to where the cursor is moves nothing and voids nothing */
    hold_next(IN_MOTION, 60, 61);
    CHECK(at(o.x + 80, o.y + 81) && SetCursorPos(o.x + 80, o.y + 81));
    let_go();
    CHECK(at(o.x + 60, o.y + 61));
    /* the same when SetCursorPos with a hidden cursor starts mouse-look (the pointer lock) */
    CHECK(host(win, IN_ENTER, 1, 0));
    hold_next(IN_MOTION, 60, 60);
    while (ShowCursor(FALSE) >= 0) {}
    CHECK(SetCursorPos(o.x + 100, o.y + 100));
    let_go();
    CHECK(at(o.x + 100, o.y + 100));
    /* relative motion adds to it: what the user moved while the game centred the cursor is not lost */
    hold_next(IN_RELATIVE, 5, 7);
    CHECK(host(win, IN_RELATIVE, 1, 2) && SetCursorPos(o.x + 120, o.y + 120) && host(win, IN_RELATIVE, 1, 1));
    let_go();
    CHECK(at(o.x + 127, o.y + 130));
    /* and is void once the lock ended, also when there is a new one */
    hold_next(IN_RELATIVE, 5, 7);
    while (ShowCursor(TRUE) < 0) {}
    while (ShowCursor(FALSE) >= 0) {}
    CHECK(SetCursorPos(o.x + 100, o.y + 100));
    let_go();
    CHECK(at(o.x + 100, o.y + 100));
    while (ShowCursor(TRUE) < 0) {}
    drain();

    /* a window destroyed while its events wait: not active, not under the pointer; the keys and buttons still count */
    HWND w2 = CreateWindowExW(0, L"hooktest", L"second", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 300, 300, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(w2 && SetActiveWindow(win) && GetActiveWindow() == win);
    SetFocus(win); drain(); clear();
    SetCursorPos(o.x + 100, o.y + 100);
    hold_next(IN_KEY, 30, 1);
    CHECK(host(w2, IN_FOCUS, 1, 0) && host(w2, IN_ENTER, 1, 0) && host(w2, IN_MOTION, 5, 5) && host(w2, IN_KEY, 31, 1) && host(w2, IN_BUTTON, 0x111 /* BTN_RIGHT */, 1));
    CHECK(DestroyWindow(w2));
    let_go();
    CHECK(GetActiveWindow() == win && GetForegroundWindow() == win && GetFocus() == win && at(o.x + 100, o.y + 100));
    CHECK((GetAsyncKeyState('A') & 0x8000) && (GetAsyncKeyState('S') & 0x8000) && (GetAsyncKeyState(VK_RBUTTON) & 0x8000));
    CHECK(host(win, IN_KEY, 30, 0) && host(win, IN_KEY, 31, 0) && host(win, IN_BUTTON, 0x111, 0));
    settled(); drain();

    /* a focus-out from one of the program's threads (ShowWindow) does not overtake a key: the key would stick */
    hold_next(IN_KEY, 30, 1);
    kill_sent = 0;
    CHECK(wlfocus(win, FALSE));
    let_go();
    CHECK(!(GetAsyncKeyState('A') & 0x8000));
    int down = 0, kill = 0;
    while (get(&m, 0, 0, PM_REMOVE)) {
        if (m.message == WM_KEYDOWN && m.wParam == 'A') down++;
        if (m.message == WM_KILLFOCUS) kill++;
        if (m.message == WM_PAINT) DispatchMessageW(&m);
    }
    /* sent inside the PeekMessage call, never returned by it: Windows 11 26100, p54_sweep389 (x64, x86), focus.PeekMessage_all.no_dispatch */
    CHECK(down == 1 && kill_sent == 1 && kill == 0);
    CHECK(wlfocus(win, TRUE)); drain();

    /* raw input does not wait for the hook */
    RAWINPUTDEVICE rid = { 1, 6, RIDEV_INPUTSINK, win };
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
    hold_next(IN_KEY, 30, 1);
    CHECK(get(&m, WM_INPUT, WM_INPUT, PM_REMOVE) && !get(&m, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE));
    /* repeats behind a waiting press are dropped, or they are worked off long after the release */
    clear();
    for (int i = 0; i < 10; i++) CHECK(host(win, IN_KEY, 30, 1 | 2));
    let_go();
    CHECK(kl.n <= 3);   /* one repeat, F9 down and up */
    /* nor for a focus event that waits for it, without a sink and a target window */
    rid.dwFlags = 0; rid.hwndTarget = NULL;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid) && host(win, IN_KEY, 30, 0) && wlfocus(win, FALSE));
    settled(); drain();
    hold_next(IN_KEY, 30, 1);
    CHECK(!get(&m, WM_INPUT, WM_INPUT, PM_REMOVE));   /* not in the foreground */
    CHECK(host(win, IN_FOCUS, 1, 0) && host(win, IN_KEY, 31, 1));
    CHECK(get(&m, WM_INPUT, WM_INPUT, PM_REMOVE) && m.hwnd == win && m.wParam == RIM_INPUT && !get(&m, WM_SETFOCUS, WM_SETFOCUS, PM_REMOVE));
    CHECK(GetActiveWindow() != win);   /* (WM_SETFOCUS is sent, not posted: this shows that the focus event waits) */
    let_go();
    CHECK(GetActiveWindow() == win && host(win, IN_KEY, 30, 0) && host(win, IN_KEY, 31, 0));
    settled(); drain();
    rid.dwFlags = RIDEV_REMOVE;
    CHECK(RegisterRawInputDevices(&rid, 1, sizeof rid));
    /* Num Lock changed behind a waiting key: the next key knows */
    for (int on = 1; on >= 0; on--) {
        CHECK(host(win, IN_NUMLOCK, !on, 0)); settled(); drain();
        hold_next(IN_KEY, 30, 1);
        CHECK(host(win, IN_NUMLOCK, on, 0) && host(win, IN_KEY, 79 /* KEY_KP1 */, 1));
        let_go();
        CHECK(get(&m, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE) && m.wParam == 'A' && get(&m, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE) && m.wParam == (on ? VK_NUMPAD1 : VK_END));
        CHECK(host(win, IN_KEY, 79, 0) && host(win, IN_KEY, 30, 0));
        settled();
    }
    drain();
}
static void test_lowlevel(void)
{
    MSG m;
    HHOOK a = SetWindowsHookExW(WH_KEYBOARD_LL, kl_proc, NULL, 0), b = SetWindowsHookExW(WH_MOUSE_LL, ml_proc, NULL, 0);
    CHECK(a && b);
    ll_cases(me);   /* the sending thread's own hooks: called in SendInput */
    /* what a hook does while SendInput waits is not injected input */
    drain(); GetCursorPos(&kl_move); kl_move.x += 9; kl_moves = TRUE;
    key('P', FALSE, 0x99);
    kl_moves = FALSE;
    CHECK(get(&m, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE) && GetMessageExtraInfo() == 0);
    CHECK(get(&m, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE) && m.wParam == 'P' && GetMessageExtraInfo() == 0x99);
    key('P', TRUE, 0); drain();
    /* a second one in front on another thread; both are called, each on its thread */
    HANDLE t = start_ll(FALSE);
    clear();
    key('Q', FALSE, 0); key('Q', TRUE, 0);
    CHECK(kl.n == 4 && kl.tid == me);
    stop_ll(t);
    clear();
    key('Q', FALSE, 0); key('Q', TRUE, 0);
    CHECK(kl.n == 2);   /* the thread ended: its hook went */
    CHECK(UnhookWindowsHookEx(a) && UnhookWindowsHookEx(b));

    t = start_ll(FALSE);
    ll_cases(ll_tid);
    test_deferred();
    stop_ll(t);

    /* a hook whose thread does not retrieve messages: input goes on after a limited wait, and then without one */
    t = start_ll(TRUE);
    drain(); clear();
    ULONGLONG t0 = GetTickCount64();
    key('Z', FALSE, 0);
    ULONGLONG first = GetTickCount64() - t0;
    CHECK(first >= 200 && first < 2000 && kl.n == 0);
    CHECK(get(&m, WM_KEYDOWN, WM_KEYDOWN, PM_REMOVE) && m.wParam == 'Z');
    t0 = GetTickCount64();
    for (int i = 0; i < 20; i++) key('Z', i & 1, 0);
    CHECK(GetTickCount64() - t0 < 1000);
    SetEvent(ll_hang);   /* it comes back: the hook works again */
    for (t0 = GetTickCount64(); kl.n < 1 && GetTickCount64() - t0 < 5000;) Sleep(1);
    Sleep(20);
    clear();
    key('Z', TRUE, 0);
    CHECK(kl.n == 1 && kl.tid == ll_tid);
    stop_ll(t);
    drain();
}

/* ---- WH_CBT ---- */
static int create_wide; static HWND created;
static LRESULT CALLBACK create_w(int c, WPARAM w, LPARAM l)
{
    if (c == HCBT_CREATEWND) {
        CREATESTRUCTW *cs = ((CBT_CREATEWNDW *)l)->lpcs;
        if (cs->lpszName && !wcscmp(cs->lpszName, L"hooked title")) create_wide |= 1;
        cs->x = 70; cs->y = 80; cs->cx = 222; cs->cy = 111;
        created = (HWND)w;
    }
    return CallNextHookEx(NULL, c, w, l);
}
static LRESULT CALLBACK create_a(int c, WPARAM w, LPARAM l)
{
    if (c == HCBT_CREATEWND) { CREATESTRUCTA *cs = ((CBT_CREATEWNDA *)l)->lpcs; if (cs->lpszName && !strcmp(cs->lpszName, "hooked title")) create_wide |= 2; }
    return CallNextHookEx(NULL, c, w, l);
}
static HWND put_after;
static LRESULT CALLBACK create_z(int c, WPARAM w, LPARAM l) { if (c == HCBT_CREATEWND) ((CBT_CREATEWNDW *)l)->hwndInsertAfter = put_after; return CallNextHookEx(NULL, c, w, l); }
static void test_cbt(void)
{
    HHOOK h = SetWindowsHookExW(WH_CBT, cbt_proc, NULL, me);
    CHECK(h != NULL);
    drain(); clear();
    HWND w2 = CreateWindowExW(0, L"hooktest", L"second", WS_OVERLAPPEDWINDOW, 300, 300, 200, 150, NULL, NULL, NULL, NULL);
    CHECK(w2 && cbt[HCBT_CREATEWND].n == 1 && cbt[HCBT_CREATEWND].wp == (WPARAM)w2);

    cbt_refuse = HCBT_SETFOCUS;
    CHECK(SetFocus(win) == win || GetFocus() != win);
    HWND f = GetFocus();
    CHECK(SetFocus(child) == NULL && GetFocus() == f && cbt[HCBT_SETFOCUS].wp == (WPARAM)child && (HWND)cbt[HCBT_SETFOCUS].lp == f);
    cbt_refuse = -1;
    CHECK(SetFocus(child) == f && GetFocus() == child);

    HWND act = GetActiveWindow();
    cbt[HCBT_ACTIVATE].n = 0;
    cbt_refuse = HCBT_ACTIVATE;
    CHECK(act != w2 && SetActiveWindow(w2) == NULL && GetActiveWindow() == act);
    CHECK(cbt[HCBT_ACTIVATE].n == 1 && cbt[HCBT_ACTIVATE].wp == (WPARAM)w2 && cbt[HCBT_ACTIVATE].active == act && !cbt[HCBT_ACTIVATE].byclick);
    CHECK(!SetForegroundWindow(w2) && GetActiveWindow() == act);
    ShowWindow(w2, SW_SHOW);
    CHECK(IsWindowVisible(w2) && GetActiveWindow() == act);
    ShowWindow(w2, SW_HIDE);
    cbt_refuse = -1;
    ShowWindow(w2, SW_SHOW);
    CHECK(GetActiveWindow() == w2 && GetFocus() == w2);

    cbt_refuse = HCBT_MINMAX;
    ShowWindow(w2, SW_MINIMIZE);
    CHECK(cbt[HCBT_MINMAX].n == 1 && cbt[HCBT_MINMAX].wp == (WPARAM)w2 && LOWORD(cbt[HCBT_MINMAX].lp) == SW_MINIMIZE && !IsIconic(w2));
    cbt_refuse = -1;
    ShowWindow(w2, SW_MINIMIZE);
    CHECK(IsIconic(w2));
    ShowWindow(w2, SW_RESTORE);
    CHECK(!IsIconic(w2) && cbt[HCBT_MINMAX].n == 3 && LOWORD(cbt[HCBT_MINMAX].lp) == SW_RESTORE);

    cbt_refuse = HCBT_SYSCOMMAND;
    SendMessageW(w2, WM_SYSCOMMAND, SC_MAXIMIZE, 0x50005);
    CHECK(cbt[HCBT_SYSCOMMAND].n == 1 && cbt[HCBT_SYSCOMMAND].wp == SC_MAXIMIZE && cbt[HCBT_SYSCOMMAND].lp == 0x50005 && !IsZoomed(w2));
    cbt_refuse = HCBT_DESTROYWND;
    CHECK(!DestroyWindow(w2) && IsWindow(w2));
    cbt_refuse = -1;
    CHECK(DestroyWindow(w2) && UnhookWindowsHookEx(h));

    /* the create structure comes in the hook's kind, whoever creates, and through a mixed chain; place and size count */
    HHOOK a = SetWindowsHookExA(WH_CBT, create_a, NULL, me), b = SetWindowsHookExW(WH_CBT, create_w, NULL, me), c = SetWindowsHookExA(WH_CBT, create_a, NULL, me);
    RECT r;
    for (int wide = 0; wide < 2; wide++) {
        create_wide = 0;
        w2 = wide ? CreateWindowExW(0, L"hooktest", L"hooked title", WS_POPUP, 1, 2, 3, 4, NULL, NULL, NULL, NULL)
                  : CreateWindowExA(0, "hooktest", "hooked title", WS_POPUP, 1, 2, 3, 4, NULL, NULL, NULL, NULL);
        CHECK(w2 && w2 == created && create_wide == 3);
        CHECK(GetWindowRect(w2, &r) && r.left == 70 && r.top == 80 && r.right == 292 && r.bottom == 191);
        DestroyWindow(w2);
    }
    CHECK(UnhookWindowsHookEx(a) && UnhookWindowsHookEx(b) && UnhookWindowsHookEx(c));
    HWND k[3];
    for (int i = 0; i < 3; i++) {
        a = i == 2 ? SetWindowsHookExA(WH_CBT, create_z, NULL, me) : NULL;   /* (of the other kind: through the translated structure) */
        put_after = k[0];
        k[i] = CreateWindowExW(0, L"hooktest", L"", WS_CHILD, 0, 0, 5, 5, child, NULL, NULL, NULL);
        if (a) UnhookWindowsHookEx(a);
    }
    CHECK(GetWindow(k[0], GW_HWNDNEXT) == k[2] && GetWindow(k[2], GW_HWNDNEXT) == k[1]);
    for (int i = 0; i < 3; i++) DestroyWindow(k[i]);
}

/* ---- the chain ---- */
static char order[32]; static HHOOK self; static int nested, max_depth, depth;
static void add(char c) { size_t n = strlen(order); if (n < sizeof order - 1) order[n] = c; }
static LRESULT CALLBACK ord1(int c, WPARAM w, LPARAM l) { add('1'); return CallNextHookEx((HHOOK)(UINT_PTR)0xbad, c, w, l) + 1; }
static LRESULT CALLBACK ord2(int c, WPARAM w, LPARAM l) { add('2'); return CallNextHookEx(NULL, c, w, l) + 10; }
static LRESULT CALLBACK ordg(int c, WPARAM w, LPARAM l) { add('g'); return CallNextHookEx(NULL, c, w, l) + 100; }
static LRESULT CALLBACK once(int c, WPARAM w, LPARAM l) { add('o'); CHECK(UnhookWindowsHookEx(self)); return CallNextHookEx(self, c, w, l); }
static LRESULT CALLBACK stops(int c, WPARAM w, LPARAM l) { (void)c; (void)w; (void)l; add('s'); return 0; }
static LRESULT CALLBACK nest(int c, WPARAM w, LPARAM l)
{
    MSG *m = (MSG *)l;
    if (++depth > max_depth) max_depth = depth;
    nested++;
    if (nested < 100) CallMsgFilterW(m, 7);
    depth--;
    return CallNextHookEx(NULL, c, w, l);
}
static void test_chain(void)
{
    MSG m; memset(&m, 0, sizeof m); m.message = WM_APP;
    HHOOK g, h1, h2, s;
    drain();
    h1 = SetWindowsHookExW(WH_GETMESSAGE, ord1, NULL, me);
    g = SetWindowsHookExW(WH_GETMESSAGE, ordg, GetModuleHandleW(NULL), 0);
    h2 = SetWindowsHookExW(WH_GETMESSAGE, ord2, NULL, me);
    CHECK(g && h1 && h2);
    PostMessageW(win, WM_APP, 0, 0);
    CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE) && !strcmp(order, "21g"));   /* the newest first, thread hooks before global ones */
    memset(order, 0, sizeof order);
    self = SetWindowsHookExW(WH_GETMESSAGE, once, NULL, me);
    for (int i = 0; i < 2; i++) { PostMessageW(win, WM_APP, 0, 0); CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE)); }
    CHECK(!strcmp(order, "o21g21g"));   /* unhooked inside itself: the chain goes on, it is not called again */
    memset(order, 0, sizeof order);
    s = SetWindowsHookExW(WH_GETMESSAGE, stops, NULL, me);
    PostMessageW(win, WM_APP, 0, 0);
    CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE) && !strcmp(order, "s"));   /* without CallNextHookEx the others are not called */
    CHECK(UnhookWindowsHookEx(s) && UnhookWindowsHookEx(h1) && UnhookWindowsHookEx(h2) && UnhookWindowsHookEx(g));
    /* a hook whose own calls reach it again: an end, not a stack overflow */
    s = SetWindowsHookExW(WH_MSGFILTER, nest, NULL, me);
    m.message = WM_APP;
    CHECK(!CallMsgFilterW(&m, 7) && max_depth >= 10 && max_depth <= 60 && depth == 0);
    nested = 100; max_depth = 0;
    CHECK(!CallMsgFilterW(&m, 7) && nested == 101);   /* and it works again afterwards */
    CHECK(UnhookWindowsHookEx(s));
}

static HANDLE th_ready, th_go;
static DWORD WINAPI target(void *a)
{
    MSG m; (void)a;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    SetEvent(th_ready);
    WaitForSingleObject(th_go, 5000);
    BOOL got = GetMessageW(&m, NULL, 0, 0);
    SetEvent(th_ready);
    WaitForSingleObject(th_go, 5000);
    return (DWORD)got;
}
static HHOOK from_thread;
static DWORD WINAPI installer(void *a) { from_thread = SetWindowsHookExW(WH_GETMESSAGE, gm_proc, NULL, (DWORD)(UINT_PTR)a); return 0; }
static void test_threads(void)
{
    MSG m; DWORD tid;
    clear();
    HANDLE t = CreateThread(NULL, 0, target, NULL, 0, &tid);
    WaitForSingleObject(th_ready, 5000);
    /* installed by a thread that ends, for another one: runs there, not on the others */
    HANDLE i = CreateThread(NULL, 0, installer, (void *)(UINT_PTR)tid, 0, NULL);
    WaitForSingleObject(i, 5000); CloseHandle(i);
    CHECK(from_thread != NULL);
    PostMessageW(win, WM_APP, 0, 0);
    CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE) && gm.n == 0);
    CHECK(PostThreadMessageW(tid, WM_APP + 3, 0, 0));
    SetEvent(th_go);
    WaitForSingleObject(th_ready, 5000);
    CHECK(gm.n == 1 && gm.tid == tid && gm.msg.message == WM_APP + 3);
    SetEvent(th_go);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CloseHandle(t);
    FAILS_WITH(UnhookWindowsHookEx(from_thread), ERROR_INVALID_HOOK_HANDLE);   /* it went with its thread */
    FAILS_WITH(SetWindowsHookExW(WH_GETMESSAGE, gm_proc, NULL, tid), ERROR_INVALID_PARAMETER);
}

/* ---- hooks that do not return, and a global hook's DLL ---- */
static void *jump[5]; static int jumps;   /* (the builtin pair: no unwinding, the frames are just gone, as after an exception) */
static LRESULT CALLBACK jumper(int c, WPARAM w, LPARAM l) { (void)c; (void)w; (void)l; jumps++; __builtin_longjmp(jump, 1); return 0; }
static __attribute__((noinline)) void peek_and_jump(void)
{
    MSG m;
    if (!__builtin_setjmp(jump)) { PeekMessageW(&m, NULL, WM_APP, WM_APP, PM_REMOVE); printf("FAIL: the hook returned\n"); fails++; }
}
/* a hook inside which another one left, and which then goes on from deeper in the stack than that one was */
static __attribute__((noinline)) LRESULT next_from_below(int c, WPARAM w, LPARAM l)
{
    volatile char deep[32768];
    for (size_t i = 0; i < sizeof deep; i++) deep[i] = 0x55;
    LRESULT r = CallNextHookEx(NULL, c, w, l);
    return r + (deep[100] != 0x55);
}
static LRESULT CALLBACK around(int c, WPARAM w, LPARAM l)
{
    MSG f = { 0 };
    if (!__builtin_setjmp(jump)) { CallMsgFilterW(&f, 1); printf("FAIL: the inner hook returned\n"); fails++; }
    return next_from_below(c, w, l);
}
static void *ll_jump[5]; static volatile LONG ll_calls;
static LRESULT CALLBACK ll_jumper(int c, WPARAM w, LPARAM l) { if (InterlockedIncrement(&ll_calls) == 1) __builtin_longjmp(ll_jump, 1); return CallNextHookEx(NULL, c, w, l); }
static DWORD WINAPI ll_jump_owner(void *a)
{
    (void)a;
    CHECK(SetWindowsHookExW(WH_KEYBOARD_LL, ll_jumper, NULL, 0));
    SetEvent(ll_ready);
    if (__builtin_setjmp(ll_jump)) {}
    while (MsgWaitForMultipleObjects(1, &ll_stop, FALSE, 10000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) drain();
    return 0;
}
static HHOOK lost;
static DWORD WINAPI dies(void *a) { (void)a; lost = SetWindowsHookExW(WH_GETMESSAGE, gm_proc, GetModuleHandleW(NULL), 0); SetEvent(ll_ready); Sleep(INFINITE); return 0; }
static void test_leaving(void)
{
    MSG m;
    drain(); clear();
    /* more often than hooks may nest */
    HHOOK h = SetWindowsHookExW(WH_GETMESSAGE, jumper, NULL, me);
    for (int i = 0; i < 60; i++) { PostMessageW(win, WM_APP, 0, 0); peek_and_jump(); }
    CHECK(jumps == 60 && UnhookWindowsHookEx(h));
    h = SetWindowsHookExW(WH_GETMESSAGE, gm_proc, NULL, me);
    PostMessageW(win, WM_APP, 0, 0);
    CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE) && gm.n == 1 && UnhookWindowsHookEx(h));
    FAILS_WITH(CallNextHookEx(NULL, 0, 0, 0), ERROR_INVALID_HOOK_HANDLE);   /* none is running */

    /* the next hook is the next of the one that goes on, not of the one that left inside it */
    HHOOK first = SetWindowsHookExW(WH_GETMESSAGE, gm_proc, NULL, me), inner = SetWindowsHookExW(WH_MSGFILTER, jumper, NULL, me);
    h = SetWindowsHookExW(WH_GETMESSAGE, around, NULL, me);
    jumps = 0; clear(); PostMessageW(win, WM_APP, 0, 0);
    CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE) && jumps == 1 && gm.n == 1);
    CHECK(UnhookWindowsHookEx(h) && UnhookWindowsHookEx(inner) && UnhookWindowsHookEx(first));

    /* a low-level one: its event goes on without it after the wait, and it is called for the next */
    ResetEvent(ll_stop);
    HANDLE t = CreateThread(NULL, 0, ll_jump_owner, NULL, 0, NULL);
    CHECK(WaitForSingleObject(ll_ready, 5000) == WAIT_OBJECT_0);
    key('J', FALSE, 0); key('J', TRUE, 0);
    CHECK(ll_calls == 2);
    stop_ll(t); drain();

    /* a global hook keeps its DLL, until it is unhooked; a hook on one of this process's threads does not */
    static const WCHAR dll[] = L"unload_dep.dll";
    for (int global = 1; global >= 0; global--) {
        HMODULE mod = LoadLibraryW(dll);
        CHECK(mod != NULL);
        h = SetWindowsHookExW(WH_GETMESSAGE, gm_proc, mod, global ? 0 : me);
        CHECK(h && FreeLibrary(mod) && (GetModuleHandleW(dll) != NULL) == global);
        clear(); PostMessageW(win, WM_APP, 0, 0);
        CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE) && gm.n == 1 && UnhookWindowsHookEx(h) && !GetModuleHandleW(dll));
    }
    /* also when it never returned */
    HMODULE mod = LoadLibraryW(dll);
    h = SetWindowsHookExW(WH_GETMESSAGE, jumper, mod, 0);
    PostMessageW(win, WM_APP, 0, 0); peek_and_jump();
    CHECK(h && FreeLibrary(mod) && UnhookWindowsHookEx(h));
    CallNextHookEx(NULL, 0, 0, 0);   /* (the next hook call finds it gone) */
    CHECK(!GetModuleHandleW(dll));

    /* the thread of a global hook is terminated: the hook goes with it */
    t = CreateThread(NULL, 0, dies, NULL, 0, NULL);
    CHECK(WaitForSingleObject(ll_ready, 5000) == WAIT_OBJECT_0 && lost && TerminateThread(t, 0) && WaitForSingleObject(t, 5000) == WAIT_OBJECT_0);
    CloseHandle(t);
    FAILS_WITH(UnhookWindowsHookEx(lost), ERROR_INVALID_HOOK_HANDLE);
    clear(); PostMessageW(win, WM_APP, 0, 0);
    CHECK(get(&m, WM_APP, WM_APP, PM_REMOVE) && gm.n == 0);
}

/* ---- WH_MSGFILTER from the modal loops ---- */
static int filter_dialog, filter_menu, dlg_app; static HWND dlg;
static LRESULT CALLBACK filter(int c, WPARAM w, LPARAM l)
{
    MSG *m = (MSG *)l;
    if (c == MSGF_DIALOGBOX && m->message == WM_APP + 8) { filter_dialog++; PostMessageW(dlg, WM_APP + 9, 0, 0); return 1; }   /* taken: the dialog never sees it */
    if (c == MSGF_MENU && m->message == WM_APP + 8) { filter_menu++; EndMenu(); return 1; }
    return CallNextHookEx(NULL, c, w, l);
}
static INT_PTR CALLBACK dlg_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    (void)w; (void)l;
    if (m == WM_INITDIALOG) { dlg = h; PostMessageW(h, WM_APP + 8, 0, 0); return TRUE; }
    if (m == WM_APP + 8) dlg_app++;
    if (m == WM_APP + 9) EndDialog(h, 42);
    return FALSE;
}
static void test_msgfilter(void)
{
    struct { DLGTEMPLATE t; WORD z[3]; } t = { { WS_POPUP | WS_CAPTION, 0, 0, 0, 0, 80, 40 }, { 0, 0, 0 } };
    HHOOK h = SetWindowsHookExW(WH_MSGFILTER, filter, NULL, me);
    CHECK(h && DialogBoxIndirectParamW(NULL, &t.t, win, dlg_proc, 0) == 42 && filter_dialog == 1 && dlg_app == 0);
    HMENU p = CreatePopupMenu();
    AppendMenuW(p, MF_STRING, 5, L"item");
    PostMessageW(win, WM_APP + 8, 0, 0);
    TrackPopupMenu(p, TPM_RETURNCMD, 100, 100, 0, win, NULL);
    CHECK(filter_menu == 1);
    DestroyMenu(p);
    CHECK(UnhookWindowsHookEx(h));
    drain();
}

int main(void)
{
    WNDCLASSW wc; memset(&wc, 0, sizeof wc);
    wc.lpfnWndProc = wndproc; wc.lpszClassName = L"hooktest"; wc.hInstance = GetModuleHandleW(NULL);
    CHECK(RegisterClassW(&wc));
    me = GetCurrentThreadId();
    ll_ready = CreateEventW(NULL, FALSE, FALSE, NULL); ll_stop = CreateEventW(NULL, TRUE, FALSE, NULL); ll_hang = CreateEventW(NULL, TRUE, FALSE, NULL);
    held = CreateEventW(NULL, FALSE, FALSE, NULL); go = CreateEventW(NULL, TRUE, FALSE, NULL);
    th_ready = CreateEventW(NULL, FALSE, FALSE, NULL); th_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    win = CreateWindowExW(0, L"hooktest", L"hooks", WS_OVERLAPPEDWINDOW, 20, 20, 400, 300, NULL, NULL, NULL, NULL);
    child = CreateWindowExW(0, L"hooktest", L"child", WS_CHILD | WS_VISIBLE, 300, 200, 50, 30, win, NULL, NULL, NULL);
    CHECK(win && child);
    ShowWindow(win, SW_SHOW); SetForegroundWindow(win); SetFocus(win);
    drain();
#define RUN(f) do { printf("%s\n", #f); fflush(stdout); f(); fflush(stdout); } while (0)
    RUN(test_args); RUN(test_getmessage); RUN(test_keyboard); RUN(test_mouse); RUN(test_callwndproc); RUN(test_lowlevel);
    RUN(test_cbt); RUN(test_chain); RUN(test_threads); RUN(test_leaving); RUN(test_msgfilter);
    printf(fails ? "USER32_HOOKS: %d failures\n" : "USER32_HOOKS OK\n", fails);
    return fails != 0;
}
