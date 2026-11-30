/* Message queue status and retrieval order: GetQueueStatus (what arrived since the last look / what
 * is there), GetInputState, PeekMessage's PM_QS_* classes and hWnd filters, Windows' retrieval order
 * (posted, quit, input, paint, timer), MsgWaitForMultipleObjectsEx (new messages only unless
 * MWMO_INPUTAVAILABLE, objects first, messages before APCs, timers), WaitMessage.
 * The expected values follow Wine's user32 msg.c tests (test_PeekMessage,
 * test_MsgWaitForMultipleObjects), which record what Windows returns. TranslateMessage posts the
 * characters of a key-down. */
#include <stdio.h>
#include <stdlib.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s \n", __LINE__, #c); fails++; } } while (0)
#define QS_ALL (QS_ALLINPUT)
#define CHECKQ(f, want) do { DWORD got_ = GetQueueStatus(f), want_ = (want); if (got_ != want_) { printf("FAIL line %d: GetQueueStatus(%s) = %08lx, want %08lx\n", __LINE__, #f, (unsigned long)got_, (unsigned long)want_); fails++; } } while (0)

static HWND g_hwnd;
static int user_msgs, paints;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER) { user_msgs++; return 0; }
    if (m == WM_PAINT) { PAINTSTRUCT ps; BeginPaint(h, &ps); EndPaint(h, &ps); paints++; return 0; }
    return DefWindowProcW(h, m, w, l);
}
static void flush(void) { MSG m; while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); GetQueueStatus(QS_ALL); }

/* another thread: SendNotifyMessage on request (a sent message waiting in our queue) */
static HANDLE ev_send, ev_ack, ev_stop;
static DWORD WINAPI sender(void *p)
{
    HANDLE evs[2] = { ev_stop, ev_send };
    for (;;) {
        DWORD r = WaitForMultipleObjects(2, evs, FALSE, INFINITE);
        if (r != WAIT_OBJECT_0 + 1) return 0;
        SendNotifyMessageW(g_hwnd, WM_USER, 0, 0);
        SetEvent(ev_ack);
    }
}
static void send_one(void) { SetEvent(ev_send); WaitForSingleObject(ev_ack, INFINITE); }
static void key(BYTE vk, BOOL up) { INPUT in = { INPUT_KEYBOARD }; in.ki.wVk = vk; in.ki.dwFlags = up ? KEYEVENTF_KEYUP : 0; SendInput(1, &in, sizeof in); }

static void test_GetQueueStatus(void)
{
    MSG msg;
    flush();
    CHECKQ(QS_ALL, 0);
    SetLastError(0xdeadbeef);
    CHECK(GetQueueStatus(0xffffffff) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(GetQueueStatus(0x2000) == 0 && GetLastError() == ERROR_INVALID_FLAGS);
    SetLastError(0xdeadbeef);
    CHECK(GetQueueStatus(QS_ALL) == 0 && GetLastError() == 0xdeadbeef);       /* valid flags leave the error alone */

    send_one();
    CHECKQ(QS_ALL, MAKELONG(QS_SENDMESSAGE, QS_SENDMESSAGE));
    user_msgs = 0;
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE));                         /* runs the sent message, returns nothing */
    CHECK(user_msgs == 1);
    CHECKQ(QS_ALL, 0);

    key('N', FALSE); key('N', TRUE);   /* no WM_CHAR without TranslateMessage */
    DWORD st = GetQueueStatus(QS_ALL);
    if (getenv("MQ_DEBUG")) { MSG d; while (PeekMessageW(&d, NULL, 0, 0, PM_NOREMOVE | PM_QS_INPUT)) { printf("in %04x %llx\n", d.message, (unsigned long long)d.wParam); PeekMessageW(&d, NULL, 0, 0, PM_REMOVE | PM_QS_INPUT); } }
    CHECK(st == MAKELONG(QS_KEY, QS_KEY));
    CHECK(GetInputState());
    PostMessageW(g_hwnd, WM_CHAR, 'z', 0);
    CHECKQ(QS_ALL, MAKELONG(QS_POSTMESSAGE, QS_POSTMESSAGE | QS_KEY));   /* only the new class is "changed" */
    InvalidateRect(g_hwnd, NULL, FALSE);
    CHECKQ(QS_ALL, MAKELONG(QS_PAINT, QS_PAINT | QS_POSTMESSAGE | QS_KEY));
    send_one();
    CHECKQ(QS_ALL, MAKELONG(QS_SENDMESSAGE, QS_SENDMESSAGE | QS_PAINT | QS_POSTMESSAGE | QS_KEY));
    CHECKQ(QS_KEY | QS_SENDMESSAGE, MAKELONG(0, QS_SENDMESSAGE | QS_KEY));   /* the flags pick the bits */

    /* PM_QS_POSTMESSAGE: only posted messages, though input came first; the sent one runs anyway */
    user_msgs = 0;
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE) && msg.message == WM_CHAR && msg.wParam == 'z');
    CHECK(user_msgs == 1);
    CHECKQ(QS_ALL, MAKELONG(0, QS_PAINT | QS_KEY));
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE));
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_SENDMESSAGE));       /* nothing sent waits */
    /* PM_QS_PAINT */
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_PAINT) && msg.message == WM_PAINT && msg.hwnd == g_hwnd);
    DispatchMessageW(&msg);
    CHECKQ(QS_ALL, MAKELONG(0, QS_KEY));
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_PAINT));
    /* a range filter still finds a posted message behind the input */
    PostMessageW(g_hwnd, WM_CHAR, 'y', 0);
    CHECKQ(QS_ALL, MAKELONG(QS_POSTMESSAGE, QS_POSTMESSAGE | QS_KEY));
    CHECK(PeekMessageW(&msg, NULL, WM_CHAR, WM_CHAR, PM_REMOVE) && msg.message == WM_CHAR && msg.wParam == 'y');
    CHECKQ(QS_ALL, MAKELONG(0, QS_KEY));
    CHECK(!PeekMessageW(&msg, NULL, WM_CHAR, WM_CHAR, PM_REMOVE));
    /* unfiltered: a posted message overtakes queued input */
    PostMessageW(g_hwnd, WM_USER + 7, 0, 0);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_USER + 7);
    /* PM_QS_INPUT: the keys, in order */
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_INPUT) && msg.message == WM_KEYDOWN && msg.wParam == 'N');
    CHECKQ(QS_ALL, MAKELONG(0, QS_KEY));                       /* the key-up is still there */
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_INPUT) && msg.message == WM_KEYUP && msg.wParam == 'N');
    CHECKQ(QS_ALL, 0);
    CHECK(!GetInputState());
    /* PostMessage of an input message is a posted message */
    PostMessageW(g_hwnd, WM_KEYDOWN, 'Q', 0);
    CHECKQ(QS_ALL, MAKELONG(QS_POSTMESSAGE, QS_POSTMESSAGE));
    CHECK(!GetInputState());
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_INPUT));
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_KEYDOWN && msg.wParam == 'Q');

    /* the quit flag counts as a posted message and comes after the posted ones */
    PostQuitMessage(0x1234abcd);
    CHECKQ(QS_ALL, MAKELONG(QS_POSTMESSAGE, QS_POSTMESSAGE));
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECKQ(QS_ALL, MAKELONG(QS_POSTMESSAGE, QS_POSTMESSAGE));
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_USER);
    CHECKQ(QS_ALL, MAKELONG(0, QS_POSTMESSAGE));
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_PAINT));              /* not for other classes */
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_QUIT && msg.wParam == 0x1234abcd && msg.lParam == 0);
    flush();
}

/* the retrieval order of the remaining classes: paint before timers */
static void test_order(void)
{
    MSG msg;
    flush();
    SetTimer(g_hwnd, 5, 1, NULL);
    Sleep(30);
    InvalidateRect(g_hwnd, NULL, FALSE);
    CHECKQ(QS_TIMER | QS_PAINT, MAKELONG(QS_TIMER | QS_PAINT, QS_TIMER | QS_PAINT));   /* a timer that came due is new once */
    CHECKQ(QS_TIMER | QS_PAINT, MAKELONG(0, QS_TIMER | QS_PAINT));
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_PAINT);
    DispatchMessageW(&msg);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_TIMER && msg.wParam == 5);
    /* PM_QS_POSTMESSAGE takes timers too */
    Sleep(20);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE) && msg.message == WM_TIMER);
    Sleep(20);
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_INPUT));            /* but input does not */
    KillTimer(g_hwnd, 5);
    flush();
}

/* hWnd filters: -1 only thread messages, a window also its children */
static void test_hwnd_filter(void)
{
    MSG msg;
    flush();
    HWND child = CreateWindowW(L"QTest", L"c", WS_CHILD | WS_VISIBLE, 0, 0, 10, 10, g_hwnd, NULL, NULL, NULL);
    HWND other = CreateWindowW(L"QTest", L"o", WS_OVERLAPPEDWINDOW, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    PostMessageW(g_hwnd, WM_USER + 1, 0, 0);
    PostThreadMessageW(GetCurrentThreadId(), WM_USER + 2, 0, 0);
    PostMessageW(child, WM_USER + 3, 0, 0);
    PostMessageW(other, WM_USER + 4, 0, 0);
    CHECK(PeekMessageW(&msg, (HWND)-1, 0, 0, PM_REMOVE) && msg.message == WM_USER + 2 && msg.hwnd == NULL);
    CHECK(!PeekMessageW(&msg, (HWND)-1, 0, 0, PM_NOREMOVE));                    /* no other thread message */
    CHECK(PeekMessageW(&msg, child, 0, 0, PM_REMOVE) && msg.message == WM_USER + 3);
    CHECK(PeekMessageW(&msg, g_hwnd, 0, 0, PM_REMOVE) && msg.message == WM_USER + 1);
    PostMessageW(child, WM_USER + 5, 0, 0);
    CHECK(PeekMessageW(&msg, g_hwnd, 0, 0, PM_REMOVE) && msg.message == WM_USER + 5 && msg.hwnd == child);   /* the parent's filter takes its child's */
    CHECK(!PeekMessageW(&msg, g_hwnd, WM_USER, WM_USER + 10, PM_REMOVE));
    CHECK(PeekMessageW(&msg, NULL, WM_USER, WM_USER + 10, PM_REMOVE) && msg.message == WM_USER + 4 && msg.hwnd == other);
    /* a window's WM_PAINT is not lost when another window's filter looks first (bug: the scan dropped the hint) */
    ShowWindow(other, SW_SHOWNA);
    flush();
    InvalidateRect(other, NULL, FALSE);
    CHECK(IsWindowVisible(other));
    CHECK(GetUpdateRect(other, NULL, FALSE));
    CHECK(!PeekMessageW(&msg, g_hwnd, WM_PAINT, WM_PAINT, PM_NOREMOVE));
    CHECK(!PeekMessageW(&msg, (HWND)-1, 0, 0, PM_NOREMOVE));                    /* no WM_PAINT for thread messages */
    CHECK(PeekMessageW(&msg, NULL, WM_PAINT, WM_PAINT, PM_REMOVE) && msg.message == WM_PAINT && msg.hwnd == other);
    DispatchMessageW(&msg);
    /* a timer of the window: -1 does not take it */
    SetTimer(other, 9, 1, NULL);
    Sleep(20);
    CHECK(!PeekMessageW(&msg, (HWND)-1, 0, 0, PM_NOREMOVE));
    CHECK(PeekMessageW(&msg, other, 0, 0, PM_REMOVE) && msg.message == WM_TIMER && msg.wParam == 9);
    KillTimer(other, 9);
    DestroyWindow(other);
    DestroyWindow(child);
    flush();
}

static void CALLBACK apc(ULONG_PTR p) { (void)p; }
static DWORD WINAPI late_poster(void *p) { Sleep((DWORD)(ULONG_PTR)p); PostMessageW(g_hwnd, WM_USER + 9, 0, 0); return 0; }
static void test_MsgWaitForMultipleObjects(void)
{
    MSG msg;
    DWORD r;
    flush();
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_TIMEOUT);
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_OBJECT_0);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_OBJECT_0);   /* waiting does not clear it */
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_KEY) == WAIT_TIMEOUT);           /* the mask counts */
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_USER);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_TIMEOUT);
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_OBJECT_0);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE) && msg.message == WM_USER);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_TIMEOUT);   /* PeekMessage saw it: no longer new */
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, MWMO_INPUTAVAILABLE) == WAIT_OBJECT_0);   /* but it is there */
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_OBJECT_0);   /* a new one signals again */
    flush();
    CHECKQ(QS_ALL, 0);
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECKQ(QS_POSTMESSAGE, MAKELONG(QS_POSTMESSAGE, QS_POSTMESSAGE));
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 0, QS_POSTMESSAGE) == WAIT_TIMEOUT);   /* GetQueueStatus saw it */
    flush();

    /* APCs: never without MWMO_ALERTABLE; with it, messages come first */
    CHECK(QueueUserAPC(apc, GetCurrentThread(), 0));
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, 0) == WAIT_TIMEOUT);
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, MWMO_ALERTABLE) == WAIT_OBJECT_0);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_USER);
    CHECK(MsgWaitForMultipleObjectsEx(0, NULL, 0, QS_POSTMESSAGE, MWMO_ALERTABLE) == WAIT_IO_COMPLETION);

    /* objects come before the message */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT) == WAIT_OBJECT_0);
    ResetEvent(ev);
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT) == WAIT_OBJECT_0 + 1);
    flush();
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT) == WAIT_TIMEOUT);
    /* misuse */
    HANDLE many[64]; for (int i = 0; i < 64; i++) many[i] = ev;
    SetLastError(0xdeadbeef);
    CHECK(MsgWaitForMultipleObjects(64, many, FALSE, 0, QS_ALLINPUT) == WAIT_FAILED && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(MsgWaitForMultipleObjects(1, NULL, FALSE, 0, QS_ALLINPUT) == WAIT_FAILED);
    CloseHandle(ev);

    /* a timer coming due is a new QS_TIMER: the wait ends then (bug: it returned WAIT_TIMEOUT at the timer) */
    SetTimer(g_hwnd, 3, 60, NULL);
    DWORD t0 = GetTickCount();
    r = MsgWaitForMultipleObjects(0, NULL, FALSE, 3000, QS_TIMER);
    DWORD dt = GetTickCount() - t0;
    CHECK(r == WAIT_OBJECT_0 && dt >= 40 && dt < 1500);
    /* a timer does not end a wait for other classes early */
    t0 = GetTickCount();
    r = MsgWaitForMultipleObjects(0, NULL, FALSE, 200, QS_KEY);
    dt = GetTickCount() - t0;
    CHECK(r == WAIT_TIMEOUT && dt >= 180);
    KillTimer(g_hwnd, 3);
    flush();

    /* another thread's post wakes an infinite wait */
    CloseHandle(CreateThread(NULL, 0, late_poster, (void *)50, 0, NULL));
    CHECK(MsgWaitForMultipleObjects(0, NULL, FALSE, 5000, QS_POSTMESSAGE) == WAIT_OBJECT_0);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE) && msg.message == WM_USER + 9);

    /* WaitMessage waits for something new: a message already seen does not end it */
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_NOREMOVE));
    CloseHandle(CreateThread(NULL, 0, late_poster, (void *)150, 0, NULL));
    t0 = GetTickCount();
    CHECK(WaitMessage());
    dt = GetTickCount() - t0;
    CHECK(dt >= 100);
    flush();
}

/* WM_CHAR comes from TranslateMessage, posted for the key-down translated */
static int next_msg(MSG *m) { return PeekMessageW(m, NULL, 0, 0, PM_REMOVE); }
static void test_TranslateMessage(void)
{
    MSG msg, kd;
    flush();
    key('A', FALSE); key('A', TRUE);
    CHECK(next_msg(&msg) && msg.message == WM_KEYDOWN && msg.wParam == 'A');
    CHECK(next_msg(&msg) && msg.message == WM_KEYUP && msg.wParam == 'A');
    CHECK(!next_msg(&msg));                                                     /* not translated: no WM_CHAR */
    key('A', FALSE); key('A', TRUE);
    CHECK(next_msg(&kd) && kd.message == WM_KEYDOWN);
    CHECK(TranslateMessage(&kd));
    CHECK(GetQueueStatus(QS_POSTMESSAGE) == MAKELONG(QS_POSTMESSAGE, QS_POSTMESSAGE));   /* a posted message */
    CHECK(next_msg(&msg) && msg.message == WM_CHAR && msg.wParam == 'a' && msg.hwnd == kd.hwnd && msg.lParam == kd.lParam);   /* before the queued key-up */
    CHECK(next_msg(&msg) && msg.message == WM_KEYUP);
    CHECK(TranslateMessage(&msg));                                              /* key-ups: nonzero, nothing posted */
    CHECK(!next_msg(&msg));
    CHECK(TranslateMessage(&kd));                                               /* translated again: again */
    CHECK(next_msg(&msg) && msg.message == WM_CHAR && msg.wParam == 'a');
    /* Shift */
    key(VK_SHIFT, FALSE); key('A', FALSE); key('A', TRUE); key(VK_SHIFT, TRUE);
    int chars = 0, upper = 0;
    while (next_msg(&msg)) { if (msg.message == WM_KEYDOWN) TranslateMessage(&msg); if (msg.message == WM_CHAR) { chars++; upper += msg.wParam == 'A'; } }
    CHECK(chars == 1 && upper == 1);
    /* Alt: WM_SYSCHAR */
    key(VK_MENU, FALSE); key('A', FALSE); key('A', TRUE); key(VK_MENU, TRUE);
    chars = 0; int sys = 0;
    while (next_msg(&msg)) { if (msg.message == WM_SYSKEYDOWN && msg.wParam == 'A') TranslateMessage(&msg); if (msg.message == WM_SYSCHAR) { sys++; chars += msg.wParam == 'a'; } if (msg.message == WM_CHAR) sys += 100; }
    CHECK(sys == 1 && chars == 1);
    /* a key without a character */
    key(VK_F5, FALSE); key(VK_F5, TRUE);
    CHECK(next_msg(&kd) && kd.message == WM_KEYDOWN && kd.wParam == VK_F5);
    CHECK(TranslateMessage(&kd));
    CHECK(next_msg(&msg) && msg.message == WM_KEYUP);
    CHECK(!next_msg(&msg));
    /* KEYEVENTF_UNICODE: VK_PACKET, the character with TranslateMessage */
    INPUT in = { INPUT_KEYBOARD }; in.ki.wScan = 0x20AC; in.ki.dwFlags = KEYEVENTF_UNICODE;
    SendInput(1, &in, sizeof in);
    CHECK(next_msg(&kd) && kd.message == WM_KEYDOWN && kd.wParam == VK_PACKET);
    CHECK(!PeekMessageW(&msg, NULL, WM_CHAR, WM_CHAR, PM_NOREMOVE));
    CHECK(TranslateMessage(&kd));
    CHECK(next_msg(&msg) && msg.message == WM_CHAR && msg.wParam == 0x20AC);
    /* a program's own VK_PACKET carries its character in the high word of wParam (as Wine reads it) */
    PostMessageW(g_hwnd, WM_KEYDOWN, MAKEWPARAM(VK_PACKET, 0x263A), 1);
    CHECK(next_msg(&kd) && TranslateMessage(&kd));
    CHECK(next_msg(&msg) && msg.message == WM_CHAR && msg.wParam == 0x263A);
    PostMessageW(g_hwnd, WM_KEYDOWN, VK_PACKET, 1);
    CHECK(next_msg(&kd) && TranslateMessage(&kd) && !next_msg(&msg));            /* none: nothing */
    /* a key message the program posted: the layout's character for its virtual key */
    PostMessageW(g_hwnd, WM_KEYDOWN, 'B', 1 | (0x30 << 16));
    CHECK(next_msg(&kd) && kd.message == WM_KEYDOWN);
    CHECK(TranslateMessage(&kd));
    CHECK(next_msg(&msg) && msg.message == WM_CHAR && msg.wParam == 'b' && msg.lParam == (1 | (0x30 << 16)));
    /* anything else: zero */
    msg.message = WM_USER; CHECK(!TranslateMessage(&msg));
    msg.message = WM_CHAR; CHECK(!TranslateMessage(&msg));
    CHECK(!next_msg(&msg));
    flush();
}

/* a message posted while PeekMessage looks is never lost to a following MsgWaitForMultipleObjects
 * (bug: the "new" bit was set before the message was in, so a PeekMessage in between cleared it
 * without finding the message, and the wait slept through it). One message at a time, posted
 * while the receiver polls. */
static HANDLE race_ack;
static DWORD WINAPI race_poster(void *p)
{
    for (int i = 0; i < 2000; i++) {
        if (WaitForSingleObject(race_ack, 5000)) return 1;
        PostMessageW(g_hwnd, WM_USER + 20, i, 0);
    }
    return 0;
}
static void test_post_race(void)
{
    MSG msg;
    flush();
    race_ack = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE t = CreateThread(NULL, 0, race_poster, NULL, 0, NULL);
    int got = 0, missed = 0;
    SetEvent(race_ack);
    while (got < 2000 && missed < 3) {
        if (PeekMessageW(&msg, g_hwnd, WM_USER + 20, WM_USER + 20, PM_REMOVE)) { got++; SetEvent(race_ack); continue; }
        if (MsgWaitForMultipleObjects(0, NULL, FALSE, 300, QS_POSTMESSAGE) == WAIT_TIMEOUT) {
            if (PeekMessageW(&msg, g_hwnd, WM_USER + 20, WM_USER + 20, PM_NOREMOVE)) missed++;   /* there, but the wait did not see it */
            else break;
        }
    }
    WaitForSingleObject(t, 10000); CloseHandle(t); CloseHandle(race_ack);
    CHECK(missed == 0 && got == 2000);
    flush();
}

int main(void)
{
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"QTest" };
    RegisterClassW(&wc);
    g_hwnd = CreateWindowW(L"QTest", L"q", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    SetFocus(g_hwnd);
    flush();
    ev_send = CreateEventW(NULL, FALSE, FALSE, NULL); ev_ack = CreateEventW(NULL, FALSE, FALSE, NULL); ev_stop = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sender, NULL, 0, NULL);
    test_GetQueueStatus();
    test_order();
    test_hwnd_filter();
    test_MsgWaitForMultipleObjects();
    test_post_race();
    test_TranslateMessage();
    SetEvent(ev_stop); WaitForSingleObject(th, 5000);
    printf(fails ? "MSGQUEUE FAILED (%d)\n" : "MSGQUEUE OK\n", fails);
    return fails != 0;
}
