/* Window messages, timers and WM_PAINT (wave 1440).
 *   timers  the order of WM_TIMERs that are due together (recorded on Windows 11 26100, sweep227 q1440.timers.order.*)
 *   state   under TITANIA_TEST_HOOKS=1: what must not stay behind when a jump leaves a message loop, when a thread is ended while it
 *           posts, or when a thread got no queue; and when a painted picture goes to the compositor
 *   mm      timeKillEvent after the program ended the timer thread in a callback (recorded, sweep201 q1440.mm.*) */
#include <windows.h>
#include <mmsystem.h>
#include <setjmp.h>
#include <stdio.h>
#include <string.h>

static volatile LONG fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); InterlockedIncrement(&fails); } } while (0)

static HWND window(WNDPROC p, HWND parent, int x, int y, int cx, int cy)
{
    WNDCLASSW wc = { 0 };
    WCHAR name[32];
    static volatile LONG n;
    wsprintfW(name, L"messages%ld", InterlockedIncrement(&n));
    wc.lpfnWndProc = p; wc.hInstance = GetModuleHandleW(NULL); wc.lpszClassName = name;
    RegisterClassW(&wc);
    return CreateWindowExW(0, name, name, (parent ? WS_CHILD : WS_OVERLAPPEDWINDOW) | WS_VISIBLE, x, y, cx, cy, parent, NULL, wc.hInstance, NULL);
}
static void drain(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); }

/* ==== timers that are due together ==== */
struct set { int id, ms; };                                /* id over 100: of the second window */
static void (WINAPI *unbiased)(ULONGLONG *);
static ULONGLONG now(void) { ULONGLONG t; unbiased(&t); return t; }
static void order(const char *name, const struct set *s, int n, int again, int taken_after, HWND a, HWND b, HWND filter, const char *want)
{
    char got[64] = "";
    ULONGLONG t;
    MSG m;
    int i;
    /* all in one tick of 15.625 ms, also when due: a machine that stood still in between sets them again */
    do {
        while (now() % 156250 > 20000) Sleep(1);
        t = now();
        for (i = 0; i < n; i++) SetTimer(s[i].id > 100 ? b : a, s[i].id, s[i].ms, NULL);
        for (i = 0; i < n && (t + s[i].ms * 10000ull) / 156250 == (now() + s[i].ms * 10000ull) / 156250; i++) {}
    } while (i < n);
    if (again) { Sleep(50); SetTimer(a, again, 100, NULL); }
    while (now() - t < taken_after * 10000ull) Sleep(1);
    for (i = 0; i < n && PeekMessageW(&m, filter, WM_TIMER, WM_TIMER, PM_REMOVE); i++) {
        sprintf(got + strlen(got), "%s%d", i ? "," : "", (int)m.wParam);
        KillTimer(m.hwnd, m.wParam);                       /* one tick of each: a second one may be due on a slow machine */
    }
    CHECK(!strcmp(got, want), "%s: %s, Windows %s", name, got, want);
    for (i = 0; i < n; i++) KillTimer(s[i].id > 100 ? b : a, s[i].id);
}
static void test_timers(void)
{
    static const struct set s1[] = { { 1, 100 }, { 2, 50 }, { 3, 150 } }, s2[] = { { 1, 50 }, { 2, 50 }, { 3, 50 } }, s3[] = { { 3, 50 }, { 2, 50 }, { 1, 50 } },
                            s4[] = { { 1, 100 }, { 2, 100 } }, s5[] = { { 1, 100 }, { 102, 50 } }, s6[] = { { 1, 20 }, { 102, 120 }, { 103, 60 } };
    HWND a = window(DefWindowProcW, NULL, 0, 0, 300, 200), b = window(DefWindowProcW, NULL, 0, 0, 300, 200);
    unbiased = (void (WINAPI *)(ULONGLONG *))(void *)GetProcAddress(GetModuleHandleA("kernelbase.dll"), "QueryUnbiasedInterruptTimePrecise");
    CHECK(unbiased, "no QueryUnbiasedInterruptTimePrecise");
    if (!unbiased) return;
    drain();
    order("1_100ms,2_50ms,3_150ms", s1, 3, 0, 160, a, b, NULL, "2,1,3");
    order("1,2,3_50ms", s2, 3, 0, 60, a, b, NULL, "3,2,1");
    order("3,2,1_50ms", s3, 3, 0, 60, a, b, NULL, "1,2,3");
    order("1,2_100ms.1_set_again_after_50", s4, 2, 1, 170, a, b, NULL, "2,1");
    order("A1_100ms,B2_50ms", s5, 2, 0, 110, a, b, NULL, "102,1");
    order("one window asked for, another one's timer due first", s6, 3, 0, 130, a, b, b, "103,102");
    DestroyWindow(a); DestroyWindow(b);
}

/* ==== what stays behind ==== */
static int (WINAPI *hook)(int what, HWND h);
static int (WINAPI *queues)(void);
enum { WAITING, NO_QUEUE, PRESENTS };
static DWORD run(LPTHREAD_START_ROUTINE f, void *p) { DWORD code = 99; HANDLE t = CreateThread(NULL, 0, f, p, 0, NULL); CHECK(!WaitForSingleObject(t, 10000), "a thread hangs"); GetExitCodeThread(t, &code); CloseHandle(t); return code; }

static jmp_buf out;
static LRESULT CALLBACK jump_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_ENTERSIZEMOVE) PostMessageW(h, WM_APP, 0, 0);
    if (m == WM_APP) longjmp(out, 1);
    return DefWindowProcW(h, m, w, l);
}
static void test_jump(void)
{
    HWND h = window(jump_proc, NULL, 0, 0, 300, 200);
    MSG m;
    volatile int jumped = 0;
    drain();
    CHECK(!hook(WAITING, NULL), "%d before", hook(WAITING, NULL));
    if (!setjmp(out)) SendMessageW(h, WM_SYSCOMMAND, SC_SIZE | WMSZ_RIGHT, MAKELPARAM(100, 100)); else jumped = 1;
    CHECK(jumped && !hook(WAITING, NULL), "out of the sizing loop: jumped %d, the thread counts %d times as waiting for messages", jumped, hook(WAITING, NULL));
    ReleaseCapture();
    drain();
    /* the same out of a sent message that arrives inside GetMessage */
    jumped = 0;
    if (!setjmp(out)) { SendNotifyMessageW(h, WM_NULL, 0, 0); PostMessageW(h, WM_APP, 0, 0); while (GetMessageW(&m, NULL, 0, 0) > 0) DispatchMessageW(&m); } else jumped = 1;
    CHECK(jumped && !hook(WAITING, NULL), "out of a loop: jumped %d, %d times", jumped, hook(WAITING, NULL));
    DestroyWindow(h);
}

/* a thread that posts is ended: the queues of ended threads are freed all the same */
struct target { HWND h; HANDLE ready; };
static DWORD WINAPI target_thread(void *p)
{
    struct target *t = p;
    MSG m;
    t->h = window(DefWindowProcW, NULL, 0, 0, 300, 200);
    SetEvent(t->ready);
    while (GetMessageW(&m, NULL, 0, 0) > 0) {}
    DestroyWindow(t->h);
    return 0;
}
static volatile LONG posting;
static DWORD WINAPI poster(void *p) { posting = 1; for (;;) PostMessageW(p, WM_USER, 0, 0); return 0; }
static DWORD WINAPI makes_queue(void *p) { MSG m; (void)p; PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); return 0; }
static void test_ended(void)
{
    struct target t = { NULL, CreateEventW(NULL, FALSE, FALSE, NULL) };
    HANDLE th, p;
    DWORD tid;
    int i, k, before;
    /* Win11 26100 (0f52e48ce / S119-OPEN-2): PostThreadMessageW converts caller to a GUI thread; convert main before baseline */
    CHECK(IsGUIThread(TRUE) == 1 && IsGUIThread(FALSE) == 1, "convert main to GUI thread");
    run(makes_queue, NULL);
    before = queues();
    th = CreateThread(NULL, 0, target_thread, &t, 0, &tid);
    WaitForSingleObject(t.ready, 10000);
    for (i = 0; i < 60; i++) {
        posting = 0;
        p = CreateThread(NULL, 0, poster, t.h, 0, NULL);
        while (!posting) Sleep(0);
        for (k = 0; k < 2000 + i * 100; k++) YieldProcessor();
        TerminateThread(p, 0);
        CloseHandle(p);
    }
    while (!PostThreadMessageW(tid, WM_QUIT, 0, 0) && GetLastError() == ERROR_NOT_ENOUGH_QUOTA) Sleep(1);
    CHECK(!WaitForSingleObject(th, 10000), "the target hangs");
    CloseHandle(th); CloseHandle(t.ready);
    run(makes_queue, NULL);
    CHECK(queues() == before, "%d queues of ended threads are left", queues() - before);
}

static DWORD WINAPI quits_without_queue(void *p) { (void)p; if (hook(NO_QUEUE, NULL) != 1) return 1; PostQuitMessage(5); return 7; }

/* a picture painted in WM_PAINT is shown when it is finished, not when the program looks for messages the next time; once, and
 * together with those of the windows that paint right after it */
static HWND top, child;
static int in_update;                                      /* pictures shown before the parent's EndPaint */
static int in_paint;                                       /* pictures shown when EndPaint came back in the procedure */
static BOOL by_dc, update_child;
static LRESULT CALLBACK paint_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    RECT r = { 0, 0, 50, 50 };
    if (m == WM_PAINT) {
        PAINTSTRUCT ps;
        HDC dc = by_dc ? GetDC(h) : BeginPaint(h, &ps);
        if (update_child && h == top) { InvalidateRect(child, NULL, FALSE); UpdateWindow(child); }
        FillRect(dc, &r, GetStockObject(GRAY_BRUSH));
        if (update_child && h == top) in_update = hook(PRESENTS, top);
        if (by_dc) { ReleaseDC(h, dc); ValidateRect(h, NULL); } else EndPaint(h, &ps);
        in_paint = hook(PRESENTS, top);
        return 0;
    }
    return DefWindowProcW(h, m, w, l);
}
static int presented(int from) { return hook(PRESENTS, top) - from; }
static void test_paint(void)
{
    MSG m;
    int n;
    top = window(paint_proc, NULL, 0, 0, 300, 200);
    child = window(paint_proc, top, 10, 10, 100, 100);
    drain();
    n = hook(PRESENTS, top);
    CHECK(n > 0, "nothing shown at all");
    InvalidateRect(child, NULL, FALSE);
    CHECK(GetMessageW(&m, NULL, WM_PAINT, WM_PAINT) > 0 && m.hwnd == child && !presented(n), "no WM_PAINT for the child");
    DispatchMessageW(&m);
    CHECK(in_paint - n == 1 && presented(n) == 1, "EndPaint: %d pictures shown in the procedure, %d after DispatchMessage", in_paint - n, presented(n));
    drain();
    CHECK(presented(n) == 1, "the next PeekMessage: %d pictures shown for one WM_PAINT", presented(n));
    /* without BeginPaint */
    by_dc = TRUE; n = hook(PRESENTS, top);
    InvalidateRect(child, NULL, FALSE);
    CHECK(PeekMessageW(&m, NULL, WM_PAINT, WM_PAINT, PM_REMOVE), "no WM_PAINT");
    DispatchMessageW(&m);
    CHECK(presented(n) == 1, "GetDC and ReleaseDC: %d pictures shown", presented(n));
    drain();
    CHECK(presented(n) == 1, "GetDC and ReleaseDC, the next PeekMessage: %d pictures shown", presented(n));
    /* two windows: one picture, after the second */
    by_dc = FALSE; n = hook(PRESENTS, top);
    InvalidateRect(top, NULL, FALSE); InvalidateRect(child, NULL, FALSE);
    CHECK(PeekMessageW(&m, NULL, WM_PAINT, WM_PAINT, PM_REMOVE) && m.hwnd == top, "no WM_PAINT for the parent first");
    DispatchMessageW(&m);
    CHECK(!presented(n), "%d pictures shown while the child has not painted yet", presented(n));
    CHECK(PeekMessageW(&m, NULL, WM_PAINT, WM_PAINT, PM_REMOVE) && m.hwnd == child, "no WM_PAINT for the child");
    DispatchMessageW(&m);
    CHECK(presented(n) == 1, "%d pictures shown after both have painted", presented(n));
    drain();
    CHECK(presented(n) == 1, "%d pictures shown for two windows", presented(n));
    InvalidateRect(child, NULL, FALSE);
    n = hook(PRESENTS, top);
    UpdateWindow(child);
    CHECK(presented(n) == 1, "UpdateWindow: %d pictures shown", presented(n));
    /* the last invalid child is updated between the parent's BeginPaint and EndPaint: no half painted parent is shown */
    update_child = TRUE;
    InvalidateRect(top, NULL, FALSE);
    n = hook(PRESENTS, top);
    CHECK(PeekMessageW(&m, NULL, WM_PAINT, WM_PAINT, PM_REMOVE) && m.hwnd == top, "no WM_PAINT for the parent");
    DispatchMessageW(&m);
    drain();
    CHECK(in_update == n && presented(n) == 1, "UpdateWindow of a child inside BeginPaint: %d pictures shown before EndPaint, %d in all", in_update - n, presented(n));
    update_child = FALSE;
    DestroyWindow(top);
}
static void test_state(void)
{
    hook = (int (WINAPI *)(int, HWND))(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestMsg");
    queues = (int (WINAPI *)(void))(void *)GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestQueues");
    CHECK(queues && queues() >= 0, "TITANIA_TEST_HOOKS=1 is not set");
    if (!queues || queues() < 0) return;
    test_ended();
    CHECK(hook, "no test hook TitaniaTestMsg");
    if (!hook) return;
    test_jump();
    test_paint();
    CHECK(run(quits_without_queue, NULL) == 7, "PostQuitMessage without a queue");
}

/* ==== the thread of timeSetEvent ==== */
static HANDLE ended;
static volatile LONG later;
static void CALLBACK tick(UINT id, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { (void)id; (void)m; (void)u; (void)a; (void)b; }
static void CALLBACK late_tick(UINT id, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b) { (void)id; (void)m; (void)u; (void)a; (void)b; InterlockedIncrement(&later); }
static void CALLBACK ends(UINT id, UINT m, DWORD_PTR u, DWORD_PTR a, DWORD_PTR b)
{
    (void)id; (void)m; (void)u; (void)a; (void)b;
    DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(), (HANDLE *)u, SYNCHRONIZE, FALSE, 0);
    SetEvent(ended);
    ExitThread(7);
}
static DWORD WINAPI kill(void *id) { return timeKillEvent((UINT)(UINT_PTR)id); }
static void test_mm(void)
{
    HANDLE timer_thread = NULL, t;
    DWORD code = 99;
    UINT periodic, fresh;
    ended = CreateEventW(NULL, FALSE, FALSE, NULL);
    periodic = timeSetEvent(20, 0, tick, 0, TIME_PERIODIC | TIME_KILL_SYNCHRONOUS);
    CHECK(periodic && timeSetEvent(5, 0, ends, (DWORD_PTR)&timer_thread, TIME_ONESHOT | TIME_KILL_SYNCHRONOUS), "timeSetEvent");
    CHECK(!WaitForSingleObject(ended, 10000) && !WaitForSingleObject(timer_thread, 10000), "the timer thread does not end");
    fresh = timeSetEvent(1, 0, late_tick, 0, TIME_ONESHOT);
    CHECK(fresh, "timeSetEvent gives no id any more");
    t = CreateThread(NULL, 0, kill, (void *)(UINT_PTR)periodic, 0, NULL);
    CHECK(!WaitForSingleObject(t, 1500) && GetExitCodeThread(t, &code) && code == TIMERR_NOERROR, "timeKillEvent of the other timer: %lu (259: hangs)", code);
    CHECK(timeKillEvent(fresh) == TIMERR_NOERROR && !later, "the new timer: %ld ticks", later);
}

int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "";
    if (!strcmp(mode, "timers")) test_timers();
    else if (!strcmp(mode, "state")) test_state();
    else if (!strcmp(mode, "mm")) test_mm();
    else { printf("timers, state or mm\n"); return 2; }
    if (fails) { printf("test_window_messages_1440: %ld failures\n", fails); fflush(stdout); TerminateProcess(GetCurrentProcess(), 1); }
    printf("TEST_WINDOW_MESSAGES_1440 OK\n");
    fflush(stdout);
    TerminateProcess(GetCurrentProcess(), 0);
}
