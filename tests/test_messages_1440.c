/* PeekMessage, GetMessage, WM_QUIT, timers and low-level hooks (wave 1440).
 *   quit   what the WM_QUIT of PostQuitMessage and a posted one do under every window and range (CM-3; the rules of the 528
 *          rows quit.* recorded on Windows 11 26100, sweep287; only what MsgWaitForMultipleObjects answers afterwards in 72 of them, a
 *          timer or a paint beside a range that leaves it out, which is still new then, is on the branch w1440-messages-marks: MSGR4-2)
 *   own    the loops of Titania's own that ask with a window or a range leave the program its WM_QUIT (CM-3, CM-4), and a timer or a
 *          paint nobody takes does not keep them running; a message box inside such a wait sees the WM_QUIT, too (MSG14-6); the same
 *          timer and paint beside a program's PeekMessage of keys and WaitMessage (MSG14-5), which leaves it new for GetQueueStatus and
 *          MsgWaitForMultipleObjects (MSGR2-1), also after a PeekMessage of other classes (MSGR3-1); the same beside
 *          MsgWaitForMultipleObjects in place of WaitMessage (MSGR3-2), and a loop that paints at once (MSGR4-1); two fibers inside such loops that end in crossed order (MSGR2-3)
 *   timers GetMessage with a window waits for the soonest of its timers, however many others there are (MSGQ-3)
 *   inside a window procedure that runs inside MsgWaitForMultipleObjects and looks at the queue: the wait still ends (CM-12)
 *   hook   SendInput answers messages at once while a low-level hook runs, and stops waiting at the time limit (SM-1) */
#define COBJMACROS
#include <windows.h>
#include <commctrl.h>
#include <dde.h>
#include <ddeml.h>
#include <objbase.h>
#include <setjmp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "linux_id.h"

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)

static HWND window(WNDPROC p, DWORD style, HWND parent)
{
    WNDCLASSW wc = { 0 };
    WCHAR name[32];
    static volatile LONG n;
    wsprintfW(name, L"q1440m%ld", InterlockedIncrement(&n));
    wc.lpfnWndProc = p; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = name;
    RegisterClassW(&wc);
    return CreateWindowExW(0, name, name, style, 0, 0, 200, 150, parent, NULL, wc.hInstance, NULL);
}
static void drain(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }
static LONG quit_code(void)   /* the next message is a WM_QUIT of PostQuitMessage: its code, else -1 */
{
    MSG m;
    return PeekMessageW(&m, NULL, WM_QUIT, WM_QUIT, PM_REMOVE) && m.message == WM_QUIT && !m.hwnd ? (LONG)m.wParam : -1;
}

/* ==== quit ==== */
enum { REMOVE, NOREMOVE, GET };
enum { ANY_WINDOW, OWN, MINUS_1, OTHER };
enum { ALL, DDE, KEYS, QUIT };
enum { POSTQUIT = 1, W_USER = 2, T_USER = 4, W_QUIT = 8, T_QUIT = 16, TIMER = 32, PAINT = 64, W_DDE = 128 };
static const UINT lo[] = { 0, WM_DDE_FIRST, WM_KEYFIRST, WM_QUIT }, hi[] = { 0, WM_DDE_FIRST, WM_KEYLAST, WM_QUIT };
static const int states[] = { POSTQUIT, POSTQUIT | W_USER, POSTQUIT | T_USER, W_QUIT, T_QUIT, POSTQUIT | W_QUIT, POSTQUIT | T_QUIT, POSTQUIT | TIMER,
                              POSTQUIT | PAINT, POSTQUIT | W_DDE, 0 };
typedef struct { int call, win, range, state; HANDLE thread; char out[300], want[300]; } Case;
static HWND other;
static HANDLE quit_ready, quit_go;

static void add(char *s, UINT msg, const char *whose, int wp) { sprintf(s + strlen(s), " %x(%s,%d)", msg, whose, wp); }
static void add_msg(char *s, const MSG *m, HWND own) { add(s, m->message, !m->hwnd ? "null" : m->hwnd == own ? "own" : "other", (int)m->wParam); }
/* what is in the queue: at most one posted message */
static UINT posted(int state, BOOL *thread, int *wp)
{
    *thread = (state & (T_USER | T_QUIT)) != 0;
    *wp = state & W_QUIT ? 2 : state & T_QUIT ? 3 : 0;
    return state & (W_USER | T_USER) ? WM_USER : state & (W_QUIT | T_QUIT) ? WM_QUIT : state & W_DDE ? WM_DDE_FIRST : 0;
}
/* Windows' rule: a posted message that matches; the WM_QUIT of PostQuitMessage, whatever the filter, once no posted one is there;
 * then a paint or a timer that matches. What comes goes from *state if it is removed. FALSE: nothing */
static BOOL rule(const Case *c, int *state, BOOL remove, char *s)
{
    BOOL thread;
    int wp, off = 0;
    UINT p = posted(*state, &thread, &wp);
    if (p && (c->range == ALL || (p >= lo[c->range] && p <= hi[c->range])) && (c->win == ANY_WINDOW || c->win == (thread ? MINUS_1 : OWN))) {
        add(s, p, thread ? "null" : "own", wp);
        off = W_USER | T_USER | W_QUIT | T_QUIT | W_DDE;
    } else if (!p && (*state & POSTQUIT)) { add(s, WM_QUIT, "null", 1); off = POSTQUIT; }
    else if ((*state & (TIMER | PAINT)) && c->range == ALL && (c->win == ANY_WINDOW || c->win == OWN)) {
        if (*state & TIMER) { add(s, WM_TIMER, "own", 5); off = TIMER; } else add(s, WM_PAINT, "own", 0);   /* (a paint stays until it is painted) */
    } else return FALSE;
    if (remove) *state &= ~off;
    return TRUE;
}
static BOOL quit_expect(Case *c)   /* FALSE: GetMessage waits */
{
    int state = c->state;
    char m[60] = "", m2[60] = "";
    Case any = { 0 };
    BOOL r = rule(c, &state, c->call != NOREMOVE, m);
    if (c->call == GET && !r) return FALSE;
    sprintf(c->want, "%d%s", c->call == GET ? !strstr(m, " 12(") : r, m);
    if (c->call != GET) { r = rule(c, &state, c->call != NOREMOVE, m2); sprintf(c->want + strlen(c->want), " second: %d%s", r, m2); }
    strcat(c->want, c->range != ALL && (c->state & (TIMER | PAINT)) ? " left:" : " wait: 258 left:");   /* (0 beside a timer or a paint that the range left out: MSGR4-2) */
    while (state & ~PAINT) rule(&any, &state, TRUE, c->want);
    if (state & PAINT) rule(&any, &state, TRUE, c->want);
    return TRUE;
}
static DWORD WINAPI quit_case(void *p)
{
    Case *c = p;
    /* (not activated: 48 cases run at once, and a visible window that another one makes sends this one its deactivation, which MsgWait counts as new) */
    HWND own = CreateWindowExW(WS_EX_NOACTIVATE, L"q1440quit", L"", WS_POPUP | (c->state & PAINT ? WS_VISIBLE : 0), 0, 0, 50, 50, NULL, NULL, GetModuleHandleW(NULL), NULL), w;
    MSG m;
    int r, i;
    drain();
    if (c->state & TIMER) SetTimer(own, 5, 400, NULL);   /* due once in this test */
    ReleaseSemaphore(quit_ready, 1, NULL);
    WaitForSingleObject(quit_go, INFINITE);
    if (c->state & W_DDE) PostMessageW(own, WM_DDE_FIRST, 0, 0);
    if (c->state & POSTQUIT) PostQuitMessage(1);
    if (c->state & W_USER) PostMessageW(own, WM_USER, 0, 0);
    if (c->state & T_USER) PostThreadMessageW(GetCurrentThreadId(), WM_USER, 0, 0);
    if (c->state & W_QUIT) PostMessageW(own, WM_QUIT, 2, 0);
    if (c->state & T_QUIT) PostThreadMessageW(GetCurrentThreadId(), WM_QUIT, 3, 0);
    if (c->state & PAINT) InvalidateRect(own, NULL, TRUE);
    w = c->win == ANY_WINDOW ? NULL : c->win == OWN ? own : c->win == MINUS_1 ? (HWND)(LONG_PTR)-1 : other;
    r = c->call == GET ? GetMessageW(&m, w, lo[c->range], hi[c->range]) : PeekMessageW(&m, w, lo[c->range], hi[c->range], c->call == REMOVE);
    sprintf(c->out, "%d", r);
    if (r > 0 || c->call == GET) add_msg(c->out, &m, own);
    if (c->call != GET) {
        r = PeekMessageW(&m, w, lo[c->range], hi[c->range], c->call == REMOVE);
        sprintf(c->out + strlen(c->out), " second: %d", r);
        if (r) add_msg(c->out, &m, own);
    }
    if (c->range == ALL || !(c->state & (TIMER | PAINT))) sprintf(c->out + strlen(c->out), " wait: %lu", MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_ALLINPUT));
    strcat(c->out, " left:");
    for (i = 0; i < 8 && PeekMessageW(&m, NULL, 0, 0, PM_REMOVE); i++) {
        add_msg(c->out, &m, own);
        if (m.message == WM_PAINT) ValidateRect(m.hwnd, NULL);
        if (m.message == WM_TIMER) KillTimer(m.hwnd, m.wParam);
    }
    DestroyWindow(own);
    return 0;
}
static void test_quit(void)
{
    static Case cases[600];
    WNDCLASSW wc = { 0 };
    int n = 0, i, a, b, c, waiting = 0;
    unsigned d;
    wc.lpfnWndProc = DefWindowProcW; wc.lpszClassName = L"q1440quit"; wc.hInstance = GetModuleHandleW(NULL);
    RegisterClassW(&wc);
    other = CreateWindowExW(0, L"q1440quit", L"", WS_POPUP, 0, 0, 50, 50, NULL, NULL, wc.hInstance, NULL);
    quit_ready = CreateSemaphoreW(NULL, 0, 600, NULL); quit_go = CreateEventW(NULL, TRUE, FALSE, NULL);
    /* the cases with a timer first: they start together once theirs is due */
    for (i = 1; i >= 0; i--) for (a = 0; a < 3; a++) for (b = 0; b < 4; b++) for (d = 0; d < sizeof states / sizeof *states; d++) for (c = 0; c < 4; c++) {
        Case *x = &cases[n];
        if (((states[d] & TIMER) != 0) != i) continue;
        x->call = a; x->win = b; x->range = c; x->state = states[d];
        n++;
    }
    CHECK(n == 528, "%d cases", n);
    for (i = 0; i < n; i++) {
        cases[i].thread = CreateThread(NULL, 65536, quit_case, &cases[i], STACK_SIZE_PARAM_IS_A_RESERVATION, NULL);
        if (i < 48) WaitForSingleObject(quit_ready, 5000);
        if (i == 47) { Sleep(420); SetEvent(quit_go); }
        if (i % 48 == 47 || i == n - 1) {   /* 48 at a time; those that must wait are looked at in the end */
            int j;
            for (j = i - i % 48; j <= i; j++) if (quit_expect(&cases[j])) {
                CHECK(WaitForSingleObject(cases[j].thread, 5000) == WAIT_OBJECT_0 && !strcmp(cases[j].out, cases[j].want), "call %d, window %d, range %x, queue %x:\n  got  %s\n  want %s",
                      cases[j].call, cases[j].win, lo[cases[j].range], cases[j].state, cases[j].out, cases[j].want);
            }
        }
    }
    Sleep(50);
    for (i = 0; i < n; i++) if (!quit_expect(&cases[i])) {
        waiting++;
        CHECK(WaitForSingleObject(cases[i].thread, 0) == WAIT_TIMEOUT, "GetMessage came back: window %d, range %x, queue %x: %s", cases[i].win, lo[cases[i].range], cases[i].state, cases[i].out);
    }
    CHECK(waiting == 104, "%d wait", waiting);
}

/* ==== own ==== */
static int dde_quit = 7, dde_requests, clicks, dropdowns;
static jmp_buf dde_jump;
static BOOL dde_jumps;
static DWORD WINAPI post_late(void *h) { Sleep(30); PostMessageW((HWND)h, WM_DDE_ACK, 0, 0); return 0; }
/* a message box while DdeClientTransaction waits: a WM_QUIT ends it, else the timer does */
static int boxes, box_late;   /* boxes: open one at the WM_DDE_ACK; counts them */
static void CALLBACK close_box(HWND h, UINT m, UINT_PTR id, DWORD t)
{
    HWND box = FindWindowW(L"#32770", L"q1440box");
    (void)h; (void)m; (void)id; (void)t;
    if (box) { box_late++; EndDialog(box, IDNO); }
}
static void box(void)
{
    UINT_PTR t = SetTimer(NULL, 0, 1000, close_box);
    CHECK(MessageBoxW(NULL, L"text", L"q1440box", MB_YESNO) != IDYES, "no box opened: run it with TITANIA_MSGBOX=dialog");
    boxes++;
    KillTimer(NULL, t);
}
static LRESULT CALLBACK dde_server(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_DDE_INITIATE) {
        ATOM a = GlobalAddAtomW(L"q1440srv");
        if (LOWORD(l) == a) SendMessageW((HWND)w, WM_DDE_ACK, (WPARAM)h, l);
        GlobalDeleteAtom(a);
        return 0;
    }
    if (m == WM_DDE_REQUEST) {   /* no answer: the program is to end */
        dde_requests++;
        if (dde_quit) PostQuitMessage(dde_quit);
        if (dde_jumps || boxes) CloseHandle(CreateThread(NULL, 0, post_late, h, 0, NULL));
        return 0;
    }
    if (m == WM_DDE_ACK && dde_jumps) longjmp(dde_jump, 1);
    if (m == WM_DDE_ACK && boxes) { box(); return 0; }
    return DefWindowProcW(h, m, w, l);
}
static HDDEDATA CALLBACK dde_cb(UINT t, UINT f, HCONV c, HSZ a, HSZ b, HDDEDATA d, ULONG_PTR x, ULONG_PTR y)
{
    (void)t; (void)f; (void)c; (void)a; (void)b; (void)d; (void)x; (void)y;
    return NULL;
}
static LRESULT CALLBACK notify_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_NOTIFY && ((NMHDR *)l)->code == NM_CLICK) clicks++;
    if (m == WM_NOTIFY && ((NMHDR *)l)->code == TBN_DROPDOWN) { dropdowns++; return TBDDRET_DEFAULT; }
    return DefWindowProcW(h, m, w, l);
}
static ULONGLONG cpu_ms(void)
{
    ULARGE_INTEGER k, u;
    FILETIME c, e, kt, ut;
    GetThreadTimes(GetCurrentThread(), &c, &e, &kt, &ut);
    k.LowPart = kt.dwLowDateTime; k.HighPart = kt.dwHighDateTime; u.LowPart = ut.dwLowDateTime; u.HighPart = ut.dwHighDateTime;
    return (k.QuadPart + u.QuadPart) / 10000;
}
static DWORD WINAPI end_drag(void *h)
{
    INPUT in = { 0 };
    (void)h;
    Sleep(200);
    in.type = INPUT_MOUSE; in.mi.dwFlags = MOUSEEVENTF_LEFTUP;
    SendInput(1, &in, sizeof in);
    return 0;
}
static HANDLE drag_ended, drag_ready;
/* how often this thread went to sleep so far (Linux' count, as in thread_wakes.h; now and then it is one more: the kernel's own) */
static int sleeps(void)
{
    char l[256];
    int n = -1;
    FILE *f;
    sprintf(l, "Z:\\proc\\self\\task\\%lu\\status", linux_id(GetCurrentThreadId()));
    f = fopen(l, "r");
    while (f && fgets(l, sizeof l, f)) sscanf(l, "voluntary_ctxt_switches: %d", &n);
    if (f) fclose(f);
    CHECK(n >= 0, "Linux does not count the sleeps");
    return n;
}
static LONG released;   /* the button came up before DragDetect returned */
static DWORD WINAPI end_drag_late(void *h)   /* no time to measure: a loaded PC only makes DragDetect return later than the WM_QUIT, not after the release */
{
    INPUT in = { 0 };
    (void)h;
    released = SignalObjectAndWait(drag_ready, drag_ended, 2000, FALSE) == WAIT_TIMEOUT;
    in.type = INPUT_MOUSE; in.mi.dwFlags = MOUSEEVENTF_LEFTUP;
    SendInput(1, &in, sizeof in);
    return 0;
}
static BOOL drag_until_quit(HWND h, POINT at)   /* FALSE: DragDetect waited, or went on until the button came up */
{
    HANDLE t = CreateThread(NULL, 0, end_drag_late, NULL, 0, NULL);
    BOOL drag = FALSE;
    int slept = 0, i;
    MSG m;
    WaitForSingleObject(drag_ready, INFINITE);
    InvalidateRect(h, NULL, TRUE);
    for (i = 0; i < 20; i++) {   /* one that waits sleeps in each round */
        int before = sleeps();
        drag |= DragDetect(h, at);
        slept += sleeps() - before;
        while (PeekMessageW(&m, NULL, WM_MOUSEFIRST, WM_MOUSELAST, PM_REMOVE)) {}   /* (the mouse move of the released capture) */
    }
    SetEvent(drag_ended);
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    printf("DragDetect slept %d times in %d calls beside a WM_QUIT\n", slept, i);
    return !drag && !released && slept < 10;
}
/* two fibers of one thread, each inside a DragDetect: a sent message's procedure in the first one's switches to the second, in the
 * second one's back; so the first one's PeekMessage ends before the second one's, which began later */
static void *fiber_main, *fiber[2];
static int fiber_sent, fiber_done;
static HWND fiber_wnd;
static LRESULT CALLBACK fiber_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    BYTE keys[256] = { 0 };
    if (m != WM_APP + 1) return DefWindowProcW(h, m, w, l);
    if (fiber_sent++) SetKeyboardState(keys);   /* the button is up: both DragDetects end */
    SwitchToFiber(fiber[fiber_sent & 1]);
    return 0;
}
static void CALLBACK fiber_drag(void *p)
{
    POINT at = { 5, 5 };
    (void)p;
    DragDetect(fiber_wnd, at);
    fiber_done++;
    SwitchToFiber(fiber_main);
}
static DWORD WINAPI fiber_sender(void *p) { (void)p; SendNotifyMessageW(fiber_wnd, WM_APP + 1, 0, 0); SendNotifyMessageW(fiber_wnd, WM_APP + 1, 0, 0); return 0; }
static void test_fibers(void)
{
    BYTE keys[256] = { 0 };
    HANDLE t;
    LONG r;
    fiber_wnd = window(fiber_proc, WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL);
    drain();
    keys[VK_LBUTTON] = 0x80;
    SetKeyboardState(keys);
    t = CreateThread(NULL, 0, fiber_sender, NULL, 0, NULL);
    while (MsgWaitForMultipleObjects(1, &t, FALSE, INFINITE, 0) != WAIT_OBJECT_0) {}   /* (runs no sent message) */
    CloseHandle(t);
    PostQuitMessage(41);
    fiber_main = ConvertThreadToFiber(NULL);
    for (int i = 0; i < 2; i++) fiber[i] = CreateFiber(0, fiber_drag, NULL);
    SwitchToFiber(fiber[0]);
    CHECK(fiber_sent == 2 && fiber_done == 1, "fibers: %d messages, %d done", fiber_sent, fiber_done);
    SwitchToFiber(fiber[1]);
    CHECK(fiber_done == 2, "fibers: %d done", fiber_done);
    for (int i = 0; i < 2; i++) DeleteFiber(fiber[i]);
    ConvertFiberToThread();
    r = quit_code();
    CHECK(r == 41, "two fibers in loops of Titania's own: WM_QUIT is lost (%ld)", r);
    drain();
    DestroyWindow(fiber_wnd);
    drain();
}
/* what WaitMessage returned for is still new for the next look (not recorded: as before MSG14-5) */
static void new_after_wait(UINT qs, const char *what)
{
    DWORD s;
    WaitMessage();
    s = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, qs);
    CHECK(s == WAIT_OBJECT_0, "MsgWaitForMultipleObjects after a WaitMessage that %s ended: %lu", what, s);
    if (s == WAIT_OBJECT_0) WaitMessage();   /* returns at once (else it would wait for ever) */
    s = GetQueueStatus(qs);
    CHECK(LOWORD(s) == qs && HIWORD(s) == qs, "GetQueueStatus after a WaitMessage that %s ended: %08lx", what, s);
    s = GetQueueStatus(qs);
    CHECK(LOWORD(s) == 0 && HIWORD(s) == qs, "the second GetQueueStatus (%s): %08lx", what, s);
}
/* so it is after a PeekMessage that asks for other classes only: "take the posted ones, then go on; none: take everything" */
static void new_after_peek(UINT qs, UINT pm, const char *what)
{
    MSG m;
    DWORD s;
    WaitMessage();
    CHECK(!PeekMessageW(&m, NULL, 0, 0, PM_REMOVE | pm), "PeekMessage with %x beside %s: %x", pm, what, m.message);
    s = MsgWaitForMultipleObjects(0, NULL, FALSE, 0, qs);
    CHECK(s == WAIT_OBJECT_0, "WaitMessage, PeekMessage with %x, MsgWaitForMultipleObjects beside %s: %lu", pm, what, s);
}
static DWORD end_after;
static DWORD WINAPI post_end(void *h) { Sleep(end_after); PostMessageW((HWND)h, WM_APP, 0, 0); return 0; }
enum { WAITMESSAGE, MSGWAIT, PEEK_CLASS };
static int wait_turns(HWND h, int way)   /* PeekMessage of the keys and WaitMessage, until a message comes end_after ms later */
{
    MSG m;
    int n = 0;
    end_after = way == WAITMESSAGE ? 200 : 50;
    CloseHandle(CreateThread(NULL, 0, post_end, h, 0, NULL));
    while (!PeekMessageW(&m, h, WM_APP, WM_APP, PM_REMOVE)) {
        if (way == PEEK_CLASS) PeekMessageW(&m, NULL, 0, 0, PM_REMOVE | PM_QS_SENDMESSAGE);
        while (PeekMessageW(&m, NULL, WM_KEYFIRST, WM_KEYLAST, PM_REMOVE)) {}
        if (n++ >= 1000) Sleep(10);
        else if (way == MSGWAIT) MsgWaitForMultipleObjects(0, NULL, FALSE, INFINITE, QS_ALLINPUT);
        else WaitMessage();
    }
    return n;
}
/* a frame loop that paints at once and looks for its input alone (MSGR4-1): nothing is pending when it waits again */
static int paint_turns(HWND h, BOOL waitmessage)
{
    MSG m;
    ULONGLONG t0 = GetTickCount64();
    int n = 0;
    end_after = 40;
    if (waitmessage) CloseHandle(CreateThread(NULL, 0, post_end, h, 0, NULL));
    for (;;) {
        BOOL end = !waitmessage && GetTickCount64() - t0 >= 40;
        RedrawWindow(h, NULL, NULL, RDW_INVALIDATE | RDW_UPDATENOW);
        PeekMessageW(&m, NULL, WM_INPUT, WM_INPUT, PM_REMOVE);
        if (waitmessage) WaitMessage(); else MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_ALLINPUT);
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) { if (m.message == WM_APP) end = TRUE; DispatchMessageW(&m); }
        if (n++ >= 100000 || end) return n;
    }
}
static void test_own(void)
{
    HWND srv = window(dde_server, WS_POPUP, NULL), top = window(notify_proc, WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL), tv, tb;
    DWORD inst = 0, ix = 99, r;
    HSZ svc, top_s, item;
    HCONV conv;
    TVINSERTSTRUCTW ins = { 0 };
    TBBUTTON b = { 0 };
    RECT rc = { 0 };
    BYTE keys[256] = { 0 };
    POINT at = { 5, 5 };
    HANDLE never = CreateEventW(NULL, TRUE, FALSE, NULL);
    ULONGLONG c0, t0;
    int slept;
    INPUT in = { 0 };
    MSG m;
    drain();
    /* CM-4: a synchronous transaction */
    CHECK(DdeInitializeW(&inst, dde_cb, APPCMD_CLIENTONLY, 0) == DMLERR_NO_ERROR, "DdeInitialize");
    svc = DdeCreateStringHandleW(inst, L"q1440srv", CP_WINUNICODE); top_s = DdeCreateStringHandleW(inst, L"topic", CP_WINUNICODE); item = DdeCreateStringHandleW(inst, L"item", CP_WINUNICODE);
    conv = DdeConnect(inst, svc, top_s, NULL);
    CHECK(conv != NULL, "DdeConnect: %x", DdeGetLastError(inst));
    drain();
    CHECK(!DdeClientTransaction(NULL, 0, conv, item, CF_TEXT, XTYP_REQUEST, 100, NULL) && dde_requests == 1, "requests %d", dde_requests);
    r = (DWORD)quit_code();
    CHECK(r == 7, "DdeClientTransaction: WM_QUIT is lost (%ld)", (LONG)r);
    dde_quit = 8; dde_jumps = TRUE;
    if (!setjmp(dde_jump)) {
        DdeClientTransaction(NULL, 0, conv, item, CF_TEXT, XTYP_REQUEST, 2000, NULL);
        CHECK(0, "no jump");
    }
    dde_jumps = FALSE;
    r = (DWORD)quit_code();
    CHECK(dde_requests == 2 && r == 8, "a jump out of DdeClientTransaction: WM_QUIT is lost (%ld)", (LONG)r);
    drain();
    /* a message box inside the wait: a WM_QUIT from before it, then one that came during it */
    boxes = 1; dde_quit = 0;
    PostQuitMessage(21);
    DdeClientTransaction(NULL, 0, conv, item, CF_TEXT, XTYP_REQUEST, 100, NULL);
    r = (DWORD)quit_code();
    CHECK(dde_requests == 3 && boxes == 2 && !box_late && r == 21, "WM_QUIT before the wait: box closed late %d, then %ld", box_late, (LONG)r);
    drain();
    box_late = 0; dde_quit = 22;
    c0 = cpu_ms();
    DdeClientTransaction(NULL, 0, conv, item, CF_TEXT, XTYP_REQUEST, 100, NULL);
    c0 = cpu_ms() - c0;
    r = (DWORD)quit_code();
    CHECK(dde_requests == 4 && boxes == 3 && !box_late && r == 22, "WM_QUIT during the wait: box closed late %d, then %ld", box_late, (LONG)r);
    CHECK(c0 < 60, "the WM_QUIT in the queue keeps the wait running: %llu of 100 ms", c0);
    boxes = 0;
    drain();

    /* the controls */
    InitCommonControls();
    tv = CreateWindowExW(0, WC_TREEVIEWW, L"", WS_CHILD | WS_VISIBLE, 0, 40, 150, 90, top, NULL, NULL, NULL);
    ins.hInsertAfter = TVI_LAST; ins.item.mask = TVIF_TEXT; ins.item.pszText = (WCHAR *)L"item";
    CHECK(SendMessageW(tv, TVM_INSERTITEMW, 0, (LPARAM)&ins), "no item");
    rc.left = 25; rc.top = 5;   /* on its text */
    drain();
    PostQuitMessage(9);
    SendMessageW(tv, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(rc.left, rc.top));
    CHECK(!clicks && GetCapture() == tv, "tree view: the WM_QUIT counts as the button's release (%d)", clicks);
    ReleaseCapture();
    r = (DWORD)quit_code();
    CHECK(r == 9, "tree view: WM_QUIT is lost (%ld)", (LONG)r);
    drain();
    b.idCommand = 1; b.fsState = TBSTATE_ENABLED; b.fsStyle = BTNS_DROPDOWN | BTNS_WHOLEDROPDOWN; b.iBitmap = I_IMAGENONE;
    tb = CreateWindowExW(0, TOOLBARCLASSNAMEW, L"", WS_CHILD | WS_VISIBLE, 0, 0, 150, 30, top, NULL, NULL, NULL);
    SendMessageW(tb, TB_BUTTONSTRUCTSIZE, sizeof b, 0);
    SendMessageW(tb, TB_ADDBUTTONSW, 1, (LPARAM)&b);
    CHECK(SendMessageW(tb, TB_GETITEMRECT, 0, (LPARAM)&rc), "no button");
    drain();
    PostQuitMessage(10);
    SendMessageW(tb, WM_LBUTTONDOWN, MK_LBUTTON, MAKELPARAM(rc.left + 2, rc.top + 2));
    r = (DWORD)quit_code();
    CHECK(dropdowns == 1 && r == 10, "toolbar: %d drop-downs, WM_QUIT %ld", dropdowns, (LONG)r);
    DestroyWindow(tv); DestroyWindow(tb);
    drain();

    /* DragDetect ends at a WM_QUIT; a timer that is due and a paint do not keep it running */
    keys[VK_LBUTTON] = 0x80;
    SetKeyboardState(keys);
    PostQuitMessage(11);
    CHECK(!DragDetect(top, at), "DragDetect with a WM_QUIT");
    r = (DWORD)quit_code();
    CHECK(r == 11, "DragDetect: WM_QUIT is lost (%ld)", (LONG)r);
    drain();   /* (the mouse move of the released capture) */
    drag_ended = CreateEventW(NULL, FALSE, FALSE, NULL); drag_ready = CreateEventW(NULL, FALSE, FALSE, NULL);
    PostThreadMessageW(GetCurrentThreadId(), WM_QUIT, 12, 0);
    CHECK(drag_until_quit(top, at), "DragDetect with a posted WM_QUIT waited");
    r = (DWORD)quit_code();
    CHECK(r == 12, "DragDetect: the posted WM_QUIT is lost (%ld)", (LONG)r);
    drain();
    /* the WM_QUIT of PostQuitMessage, which PeekMessage does not give while another posted message waits */
    SetKeyboardState(keys);
    PostMessageW(top, WM_APP, 0, 0);
    PostQuitMessage(13);
    CHECK(drag_until_quit(top, at), "DragDetect with a WM_QUIT behind a posted message waited");
    CHECK(PeekMessageW(&m, top, WM_APP, WM_APP, PM_REMOVE) && m.message == WM_APP, "DragDetect: the posted message is lost");
    r = (DWORD)quit_code();
    CHECK(r == 13, "DragDetect: the WM_QUIT behind a posted message is lost (%ld)", (LONG)r);
    drain();
    SetKeyboardState(keys);
    ClientToScreen(top, &at);
    SetWindowPos(top, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
    SetCursorPos(at.x, at.y);   /* in the client area: a click on the title would move the window */
    in.type = INPUT_MOUSE; in.mi.dwFlags = MOUSEEVENTF_LEFTDOWN;
    SendInput(1, &in, sizeof in);
    drain();
    SetTimer(srv, 1, 10, NULL);
    InvalidateRect(top, NULL, TRUE);
    Sleep(20);
    t0 = GetTickCount64(); c0 = cpu_ms();
    CloseHandle(CreateThread(NULL, 0, end_drag, NULL, 0, NULL));
    slept = sleeps();
    CHECK(!DragDetect(top, at), "DragDetect");
    slept = sleeps() - slept;
    c0 = cpu_ms() - c0; t0 = GetTickCount64() - t0;
    CHECK(t0 >= 150 && c0 < 60, "DragDetect ran for %llu of %llu ms", c0, t0);
    CHECK(slept > 0, "DragDetect never slept in %llu ms", t0);

    /* a program's loop: the timer that is due, then the paint */
    ValidateRect(top, NULL);
    drain();
    Sleep(20);
    new_after_wait(QS_TIMER, "a timer");
    for (int way = WAITMESSAGE; way <= PEEK_CLASS; way++) {
        r = (DWORD)wait_turns(srv, way);
        CHECK(r < 50, "waiting (%d) beside a timer that is due: %lu turns", way, r);
        drain();
        Sleep(20);
    }
    new_after_peek(QS_TIMER, PM_QS_SENDMESSAGE, "a timer");
    KillTimer(srv, 1);
    drain();
    InvalidateRect(top, NULL, TRUE);
    new_after_wait(QS_PAINT, "a paint");
    for (int way = WAITMESSAGE; way <= PEEK_CLASS; way++) {
        InvalidateRect(top, NULL, TRUE);
        r = (DWORD)wait_turns(srv, way);
        CHECK(r < 50, "waiting (%d) beside a paint: %lu turns", way, r);
    }
    drain();
    InvalidateRect(top, NULL, TRUE);
    new_after_peek(QS_PAINT, PM_QS_POSTMESSAGE, "a paint");
    drain();
    for (int way = 0; way < 2; way++) {   /* (at most 12 and 2 turns when every wait sleeps) */
        r = (DWORD)paint_turns(top, way);
        CHECK(r < 20, "a loop that paints at once and waits with %s: %lu turns in 40 ms", way ? "WaitMessage" : "MsgWaitForMultipleObjects", r);
        printf("painting at once, %s: %lu turns\n", way ? "WaitMessage" : "MsgWaitForMultipleObjects of 5 ms", r);
        drain();
    }
    SetTimer(srv, 1, 10, NULL);

    /* COM's wait, too */
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    drain();
    InvalidateRect(top, NULL, TRUE);
    Sleep(20);
    c0 = cpu_ms();
    CHECK(CoWaitForMultipleHandles(0, 200, 1, &never, &ix) == RPC_S_CALLPENDING, "CoWaitForMultipleHandles");
    c0 = cpu_ms() - c0;
    CHECK(c0 < 60, "CoWaitForMultipleHandles ran for %llu of 200 ms", c0);
    boxes = 1; box_late = 0;
    PostQuitMessage(31);
    CloseHandle(CreateThread(NULL, 0, post_late, srv, 0, NULL));
    c0 = cpu_ms();
    CoWaitForMultipleHandles(0, 200, 1, &never, &ix);
    c0 = cpu_ms() - c0;
    r = (DWORD)quit_code();
    CHECK(boxes == 2 && !box_late && r == 31, "a box inside COM's wait: %d, closed late %d, then %ld", boxes, box_late, (LONG)r);
    CHECK(c0 < 60, "the WM_QUIT in the queue keeps COM's wait running: %llu of 200 ms", c0);
    boxes = 0;
    CoUninitialize();
}

/* ==== timers ==== */
static void test_timers(void)
{
    HWND a = window(DefWindowProcW, WS_POPUP, NULL), b = window(DefWindowProcW, WS_POPUP, NULL);
    ULONGLONG t0;
    MSG m;
    int i, n = 0;
    drain();
    for (i = 0; i < 3000; i++) SetTimer(a, 1000 + i, i % 3 ? 10 + i % 50 : 5000 + i, NULL);
    t0 = GetTickCount64();
    SetTimer(b, 3, 4000, NULL); SetTimer(b, 1, 120, NULL); SetTimer(b, 2, 60, NULL);
    CHECK(GetMessageW(&m, b, 0, 0) > 0 && m.hwnd == b && m.message == WM_TIMER && m.wParam == 2, "the first: %x %d", m.message, (int)m.wParam);
    KillTimer(b, 2);
    CHECK(GetMessageW(&m, b, WM_TIMER, WM_TIMER) > 0 && m.hwnd == b && m.wParam == 1, "the second: %x %d", m.message, (int)m.wParam);
    t0 = GetTickCount64() - t0;
    CHECK(t0 >= 100 && t0 < 3000, "after %llu ms", t0);
    /* a wait for new messages: a timer that came due since the last look counts once, one seen already does not */
    KillTimer(b, 1);
    for (i = 0; i < 3000; i++) KillTimer(a, 1000 + i);
    for (i = 0; i < 100; i++) SetTimer(a, 1 + i, 20, NULL);
    Sleep(60);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER) == WAIT_OBJECT_0, "timers that came due are not new");
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_TIMER) == WAIT_TIMEOUT, "timers seen already are new");
    SetTimer(b, 4, 50, NULL);
    t0 = GetTickCount64();
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 5000, QS_TIMER) == WAIT_OBJECT_0 && GetTickCount64() - t0 < 2000, "a timer that comes due later is not new");
    while (PeekMessageW(&m, a, 0, 0, PM_REMOVE)) { KillTimer(a, m.wParam); n++; }
    CHECK(n == 100, "%d timers", n);
}

/* ==== inside ==== */
static int deactivated;
static LRESULT CALLBACK looking_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    MSG x;
    if (m == WM_KILLFOCUS && !deactivated++) {   /* the posted message is not new any more after this */
        PostMessageW(h, WM_APP, 0, 0);
        PeekMessageW(&x, NULL, 0, 0, PM_NOREMOVE);
    }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI take_foreground(void *p)
{
    HWND h = window(DefWindowProcW, WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL);
    drain();
    Sleep(50);
    SetForegroundWindow(h);
    WaitForSingleObject((HANDLE)p, 5000);
    return 0;
}
static void test_inside(void)
{
    HWND h = window(looking_proc, WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL);
    HANDLE end = CreateEventW(NULL, TRUE, FALSE, NULL), t = CreateThread(NULL, 0, take_foreground, end, 0, NULL);
    DWORD r = 0;
    MSG m;
    SetForegroundWindow(h); SetFocus(h);
    while (!deactivated || PeekMessageW(&m, h, WM_APP, WM_APP, PM_NOREMOVE)) {
        r = MsgWaitForMultipleObjects(0, NULL, FALSE, 3000, QS_ALLINPUT);
        if (r == WAIT_TIMEOUT) break;
        drain();
    }
    CHECK(r == WAIT_OBJECT_0 && deactivated, "the wait slept on beside a posted message (%lu, %d)", r, deactivated);
    SetEvent(end);
    WaitForSingleObject(t, 5000);
}

/* ==== hook ==== */
static HANDLE hook_ready, hook_release, input_done;
static DWORD hook_ms;
static volatile LONG hooked, answered;
static LONG took[1000];   /* microseconds */
static LRESULT CALLBACK slow_hook(int c, WPARAM w, LPARAM l)
{
    if (c == HC_ACTION) { InterlockedIncrement(&hooked); SetEvent(hook_ready); WaitForSingleObject(hook_release, hook_ms); }
    return CallNextHookEx(NULL, c, w, l);
}
static DWORD WINAPI hook_thread(void *p)
{
    HHOOK h = SetWindowsHookExW(WH_KEYBOARD_LL, slow_hook, GetModuleHandleW(NULL), 0);
    (void)p;
    drain();
    SetEvent(hook_ready);
    while (MsgWaitForMultipleObjects(1, &input_done, FALSE, 10000, QS_ALLINPUT) == WAIT_OBJECT_0 + 1) drain();
    UnhookWindowsHookEx(h);
    return 0;
}
static LRESULT CALLBACK count_proc(HWND h, UINT m, WPARAM w, LPARAM l) { if (m == WM_APP) return 5; return DefWindowProcW(h, m, w, l); }
static volatile LONG pinging;
static DWORD WINAPI pinger(void *h)
{
    LARGE_INTEGER a, b, f;
    QueryPerformanceFrequency(&f);
    WaitForSingleObject(hook_ready, 5000);   /* the hook runs: the main thread waits for it */
    while (pinging && answered < 1000) {
        QueryPerformanceCounter(&a);
        if (SendMessageW((HWND)h, WM_APP, 0, 0) != 5 || !pinging) break;
        QueryPerformanceCounter(&b);
        took[answered] = (LONG)((b.QuadPart - a.QuadPart) * 1000000 / f.QuadPart);
        InterlockedIncrement(&answered);
        Sleep(1);                            /* the main thread sleeps again */
    }
    return 0;
}
static DWORD key_event(WORD vk, DWORD flags)
{
    INPUT in = { 0 };
    ULONGLONG t0 = GetTickCount64();
    in.type = INPUT_KEYBOARD; in.ki.wVk = vk; in.ki.dwFlags = flags;
    SendInput(1, &in, sizeof in);
    return (DWORD)(GetTickCount64() - t0);
}
static int CDECL by_size(const void *a, const void *b) { return *(const LONG *)a - *(const LONG *)b; }
static void test_hook(void)
{
    HWND h = window(count_proc, WS_OVERLAPPEDWINDOW | WS_VISIBLE, NULL);
    HANDLE t, p;
    LONG n;
    DWORD ms;
    int round;
    drain();
    hook_ready = CreateEventW(NULL, FALSE, FALSE, NULL); hook_release = CreateEventW(NULL, FALSE, FALSE, NULL); input_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    t = CreateThread(NULL, 0, hook_thread, NULL, 0, NULL);
    CHECK(WaitForSingleObject(hook_ready, 5000) == WAIT_OBJECT_0, "no hook");
    /* a hook that takes 150 ms, then one that is hung: Windows' limit is 300 ms */
    for (round = 0; round < 2; round++) {
        hook_ms = round ? 5000 : 150; answered = 0; pinging = 1;
        p = CreateThread(NULL, 0, pinger, h, 0, NULL);
        ms = key_event('A', round ? KEYEVENTF_KEYUP : 0);
        n = answered; pinging = 0;
        CHECK(hooked == round + 1, "%ld hook calls", hooked);
        qsort(took, (size_t)n, sizeof *took, by_size);
        printf("round %d: %ld messages answered, the median after %ld us\n", round, n, n ? took[n / 2] : 0);
        CHECK(n > 5 && took[n / 2] < 2000, "round %d: half of the %ld messages waited %ld us or longer", round, n, n ? took[n / 2] : 0);   /* (it looked every 5 ms) */
        CHECK(round ? ms >= 290 && ms < 1500 : ms >= 140 && ms < 295, "round %d: SendInput took %lu ms", round, ms);
        while (WaitForSingleObject(p, 1) == WAIT_TIMEOUT) drain();
        CloseHandle(p);
        SetEvent(hook_release); if (!round) ResetEvent(hook_release);
    }
    SetEvent(input_done);
    CHECK(WaitForSingleObject(t, 5000) == WAIT_OBJECT_0, "the hook's thread");
}

int main(int argc, char **argv)
{
    const char *what = argc > 1 ? argv[1] : "";
    setvbuf(stdout, NULL, _IONBF, 0);
    if (!strcmp(what, "quit")) test_quit();
    else if (!strcmp(what, "own")) { test_own(); test_fibers(); }
    else if (!strcmp(what, "timers")) test_timers();
    else if (!strcmp(what, "inside")) test_inside();
    else if (!strcmp(what, "hook")) test_hook();
    else CHECK(0, "which part?");
    if (!fails) printf("TEST_MESSAGES_1440 OK\n");
    fflush(stdout);
    ExitProcess(fails != 0);   /* (threads wait in GetMessage) */
}
