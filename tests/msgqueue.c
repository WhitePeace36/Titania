/* Message queue status and retrieval order: GetQueueStatus (what arrived since the last look / what
 * is there), GetInputState, PeekMessage's PM_QS_* classes and hWnd filters, Windows' retrieval order
 * (posted, quit, input, paint, timer), MsgWaitForMultipleObjectsEx (new messages only unless
 * MWMO_INPUTAVAILABLE, objects first, messages before APCs, timers), WaitMessage.
 * The expected values follow Wine's user32 msg.c tests (test_PeekMessage,
 * test_MsgWaitForMultipleObjects), which record what Windows returns. TranslateMessage posts the
 * characters of a key-down. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <setjmp.h>
#include <windows.h>
#include "test_hooks.h"

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s \n", __LINE__, #c); fails++; } } while (0)
#define QS_ALL (QS_ALLINPUT)
#define CHECKQ(f, want) do { DWORD got_ = GetQueueStatus(f), want_ = (want); if (got_ != want_) { printf("FAIL line %d: GetQueueStatus(%s) = %08lx, want %08lx\n", __LINE__, #f, (unsigned long)got_, (unsigned long)want_); fails++; } } while (0)

static HWND g_hwnd;
static int user_msgs, paints, chars_seen, ime_seen;
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER) { user_msgs++; return 0; }
    if (m == WM_USER + 31) return 31;
    if (m == WM_CHAR) chars_seen++;
    if (m == WM_IME_COMPOSITION) ime_seen++;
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

    /* PM_QS_POSTMESSAGE: only posted messages, though input came first; the sent one runs anyway and that call
     * returns FALSE (Windows: Wine user32 msg.c test_PeekMessage; d133ddd4) */
    user_msgs = 0;
    CHECK(!PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE));
    CHECK(user_msgs == 1);
    CHECKQ(QS_ALL, MAKELONG(0, QS_PAINT | QS_POSTMESSAGE | QS_KEY));
    CHECK(PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE | PM_QS_POSTMESSAGE) && msg.message == WM_CHAR && msg.wParam == 'z');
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
    /* PeekMessageA empty-queue fast path, non-char message, and WM_CHAR retrieval */
    CHECK(!PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE));
    PostMessageW(g_hwnd, WM_USER + 9, 42, 99);
    CHECK(PeekMessageA(&msg, g_hwnd, 0, 0, PM_REMOVE) && msg.message == WM_USER + 9 && msg.wParam == 42 && msg.lParam == 99);
    PostMessageW(g_hwnd, WM_CHAR, 'Q', 0);
    CHECK(PeekMessageA(&msg, g_hwnd, WM_CHAR, WM_CHAR, PM_REMOVE) && msg.message == WM_CHAR && msg.wParam == 'Q');
    CHECK(!PeekMessageA(&msg, NULL, 0, 0, PM_REMOVE));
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

    /* a waiting message is reported before a signalled object (Win11 26100, msgqueue:236) */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    PostMessageW(g_hwnd, WM_USER, 0, 0);
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT) == WAIT_OBJECT_0 + 1);
    flush();
    CHECK(MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT) == WAIT_OBJECT_0);
    ResetEvent(ev);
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
    /* a copy whose hwnd the program changed still finds its characters; the WM_CHAR goes to the
     * new window (bug: the stash matched the hwnd too, and nothing was posted) */
    HWND other = CreateWindowW(L"QTest", L"o", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    SendInput(1, &in, sizeof in);
    CHECK(next_msg(&kd) && kd.message == WM_KEYDOWN && kd.wParam == VK_PACKET);
    kd.hwnd = other;
    CHECK(TranslateMessage(&kd));
    CHECK(PeekMessageW(&msg, other, WM_CHAR, WM_CHAR, PM_REMOVE) && msg.wParam == 0x20AC);
    DestroyWindow(other);
    flush();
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

/* timers come due on time whatever was set before them: PeekMessage looks at timers only from the
 * soonest due time on, which SetTimer, KillTimer and each firing keep current (a 600 s timer set
 * first must not hide a 30 ms one; killing the soonest must not hide the next) */
static int wait_timer(UINT_PTR id, DWORD within, int *others)
{
    MSG msg; DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < within) {
        while (PeekMessageW(&msg, g_hwnd, WM_TIMER, WM_TIMER, PM_REMOVE)) {
            if (msg.wParam == id) return (int)(GetTickCount() - t0);
            if (others) (*others)++;
        }
        MsgWaitForMultipleObjects(0, NULL, FALSE, 5, QS_TIMER);
    }
    return -1;
}
static void test_timer_due(void)
{
    flush();
    int others = 0;
    SetTimer(g_hwnd, 101, 600000, NULL);
    SetTimer(g_hwnd, 102, 30, NULL);
    int t = wait_timer(102, 1000, &others);
    CHECK(t >= 0 && t < 400 && others == 0);
    int n = 0;   /* it fires again and again (re-armed on each retrieval) */
    for (int i = 0; i < 3; i++) if (wait_timer(102, 400, NULL) >= 0) n++;
    CHECK(n == 3);
    KillTimer(g_hwnd, 102);
    SetTimer(g_hwnd, 103, 40, NULL);
    SetTimer(g_hwnd, 104, 120, NULL);
    KillTimer(g_hwnd, 103);   /* the soonest goes: the next still fires */
    others = 0;
    t = wait_timer(104, 1000, &others);
    CHECK(t >= 0 && t < 600 && others == 0);
    KillTimer(g_hwnd, 104);
    KillTimer(g_hwnd, 101);
    MSG msg;
    CHECK(!PeekMessageW(&msg, g_hwnd, WM_TIMER, WM_TIMER, PM_REMOVE));
    flush();
}

/* cross-thread SendMessage against a UI loop of PeekMessage + MsgWaitForMultipleObjects(QS_ALLINPUT):
 * the UI thread never sleeps with a sent message pending (bug: PeekMessage cleared QS_SENDMESSAGE
 * after handling the sent messages, so one sent in between was neither handled nor new). A watchdog
 * counts every half second without progress and frees the UI thread with a post. The window is
 * narrow: run_tests.sh runs this alone ("sendstress") on one CPU (taskset -c 0), where preemption
 * lands in it (without the fix: 10 stalls in 40 s; spread over all CPUs 5 in 16M sends).
 * Seconds: MQ_SEND_SECS (default 20: without the fix ~5 stalls expected, a pass is < 1%). */
static volatile LONG st_stop, st_done, st_stalls;
static DWORD WINAPI st_sender(void *p) { while (!st_stop) { SendMessageW(g_hwnd, WM_USER + 31, 0, 0); InterlockedIncrement(&st_done); } return 0; }
static DWORD WINAPI st_watchdog(void *p)
{
    LONG last = -1;
    while (!st_stop) {
        Sleep(500);
        if (st_stop) break;
        if (st_done == last) { InterlockedIncrement(&st_stalls); PostMessageW(g_hwnd, WM_NULL, 0, 0); }
        last = st_done;
    }
    return 0;
}
static void test_send_stress(void)
{
    MSG msg;
    flush();
    const char *e = getenv("MQ_SEND_SECS");
    DWORD secs = e ? (DWORD)atoi(e) : 20;
    st_stop = st_done = st_stalls = 0;
    HANDLE t[5];
    for (int i = 0; i < 4; i++) t[i] = CreateThread(NULL, 0, st_sender, NULL, 0, NULL);
    t[4] = CreateThread(NULL, 0, st_watchdog, NULL, 0, NULL);
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < secs * 1000) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        MsgWaitForMultipleObjects(0, NULL, FALSE, INFINITE, QS_ALLINPUT);
    }
    st_stop = 1;
    /* Win11 MWMO_WAITALL requires all handles AND a queued message simultaneously, which deadlocks once
     * all workers exit with an empty queue; pump messages while retiring each thread with bWaitAll=FALSE. */
    HANDLE rem[5];
    int nrem = 5;
    memcpy(rem, t, sizeof rem);
    while (nrem > 0) {
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        DWORD w = MsgWaitForMultipleObjects((DWORD)nrem, rem, FALSE, 10, QS_ALLINPUT);
        if (w >= WAIT_OBJECT_0 && w < WAIT_OBJECT_0 + (DWORD)nrem) rem[w - WAIT_OBJECT_0] = rem[--nrem];
    }
    while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    for (int i = 0; i < 5; i++) CloseHandle(t[i]);
    if (st_stalls) printf("send stress: %ld sends, %ld stalls\n", st_done, st_stalls);
    CHECK(st_stalls == 0 && st_done > 1000);
    flush();
}

/* a loop that looks only when GetQueueStatus / GetInputState say so still gets the input method's
 * text: Titania's internal messages (here the commit) count as keys there, the gate opens and the
 * loop's PeekMessage runs them (bug: never reported, the gate stayed shut). Neither function calls a
 * window procedure (Windows does not; bug: they ran the internal messages, and WM_IME_* / WM_CHAR
 * arrived re-entrantly from inside the poll). With a mouse move queued first the GetInputState gate
 * still opens (bug: the commit waited behind any input, also the mouse move that gate ignores). */
typedef BOOL (WINAPI *inject_ime_t)(const WCHAR *, int, int, const WCHAR *, unsigned, unsigned);
static inject_ime_t inject_ime;
static DWORD WINAPI late_commit(void *p) { Sleep(100); inject_ime(L"", -1, -1, L"x", 0, 0); return 0; }
static void test_gated_internal(void)
{
    MSG msg;
    inject_ime = (inject_ime_t)GetProcAddress(LoadLibraryW(L"imm32.dll"), "TitaniaInjectIme");
    CHECK(inject_ime != NULL && inject_ime(L"", -1, -1, L"", 0, 0));   /* TITANIA_TEST_HOOKS=1 */
    if (!inject_ime) return;
    for (int mode = 0; mode < 4; mode++) {
        flush();
        ime_seen = chars_seen = 0;
        if (mode >= 2) {   /* a mouse move waits in the queue */
            INPUT in = { INPUT_MOUSE }; in.mi.dx = 3; in.mi.dy = 3; in.mi.dwFlags = MOUSEEVENTF_MOVE;
            CHECK(SendInput(1, &in, sizeof in) == 1);
            CHECK(HIWORD(GetQueueStatus(QS_MOUSEMOVE)) & QS_MOUSEMOVE);
        }
        CloseHandle(CreateThread(NULL, 0, late_commit, NULL, 0, NULL));
        DWORD t0 = GetTickCount();
        int reentered = 0;
        while (!ime_seen && !chars_seen && GetTickCount() - t0 < 2000) {
            int before = ime_seen + chars_seen;
            BOOL open = (mode & 1) ? GetInputState() : (HIWORD(GetQueueStatus(QS_KEY | QS_MOUSEBUTTON | QS_POSTMESSAGE)) != 0);
            if (ime_seen + chars_seen != before) reentered++;
            if (open) while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
            Sleep(5);
        }
        if (!(ime_seen || chars_seen) || reentered) printf("gated mode %d: ime %d chars %d reentered %d\n", mode, ime_seen, chars_seen, reentered);
        CHECK(ime_seen > 0 || chars_seen > 0);
        CHECK(reentered == 0);
        while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) { TranslateMessage(&msg); DispatchMessageW(&msg); }
    }
    flush();
}

/* a wait whose peeks never cover the class an internal message was reported as does not spin once
 * that message ran (bug: its "new" bit outlived it; MsgWait(QS_ALLINPUT) + PeekMessage(PM_QS_POSTMESSAGE)
 * after one IME commit woke ~400000 times in 300 ms). The same for a plain internal message (like a
 * configure, reported as posted) under a PM_QS_INPUT peek. */
static int spin_wakes(UINT peekflags)
{
    MSG m; int wakes = 0;
    DWORD t0 = GetTickCount();
    while (GetTickCount() - t0 < 300) {
        if (MsgWaitForMultipleObjects(0, NULL, FALSE, 20, QS_ALLINPUT) == WAIT_OBJECT_0) wakes++;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE | peekflags)) { TranslateMessage(&m); DispatchMessageW(&m); }
    }
    return wakes;
}
static void test_no_spin(void)
{
    flush();
    if (!inject_ime) return;
    inject_ime(L"", -1, -1, L"x", 0, 0);
    int w = spin_wakes(PM_QS_POSTMESSAGE | PM_QS_PAINT | PM_QS_SENDMESSAGE);
    if (w > 3) printf("no spin (IME): %d wakes\n", w);
    CHECK(w <= 3);
    CHECK(GetQueueStatus(QS_ALLINPUT) == 0);
    BOOL (WINAPI *post_call)(void) = (void *)GetProcAddress(GetModuleHandleW(L"user32.dll"), "TitaniaTestPostCall");
    CHECK(post_call && post_call());
    if (post_call) {
        w = spin_wakes(PM_QS_INPUT);
        if (w > 3) printf("no spin (internal call): %d wakes\n", w);
        CHECK(w <= 3);
        CHECK(GetQueueStatus(QS_ALLINPUT) == 0);
    }
    flush();
}

/* PeekMessage on an empty queue: games call it every frame, often in a loop. Bug: every call made two
 * system calls (arch_prctl, gettid) to find out whether the thread has a TEB: ~145 ns, now ~16. The
 * best of five runs, with plenty of room for a loaded machine. */
static void test_peek_cost(void)
{
    MSG m; LARGE_INTEGER f, a, b; double best = 1e9;
    flush();
    QueryPerformanceFrequency(&f);
    for (int r = 0; r < 5; r++) {
        QueryPerformanceCounter(&a);
        for (int i = 0; i < 200000; i++) PeekMessageW(&m, NULL, 0, 0, PM_REMOVE);
        QueryPerformanceCounter(&b);
        double ns = (double)(b.QuadPart - a.QuadPart) * 1e9 / f.QuadPart / 200000;
        if (ns < best) best = ns;
    }
    printf("PeekMessage (empty queue) %.1f ns\n", best);
    CHECK(best < 80.0);
}

/* topic 83: only real mouse input is merged; a program's posted WM_MOUSEMOVEs all arrive (bug: merged) */
static void test_posted_mousemove(void)
{
    flush();
    for (int i = 0; i < 3; i++) CHECK(PostMessageW(g_hwnd, WM_MOUSEMOVE, 0, MAKELPARAM(i, i)));
    MSG m; int n = 0;
    while (PeekMessageW(&m, g_hwnd, WM_MOUSEMOVE, WM_MOUSEMOVE, PM_REMOVE)) { CHECK(m.lParam == MAKELPARAM(n, n)); n++; }
    CHECK(n == 3);
}
/* a thread's message queue goes when the thread ends without windows (bug: never freed, ~240 KB each;
 * review 85), as soon as no other thread uses it (review 99 L1: a 2 s wall-time grace instead). Its windows
 * go with the thread, so one with a window keeps no queue either. */
static DWORD WINAPI queue_user(void *p) { MSG m; PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE); if (p) CreateWindowW(L"QTest", L"", 0, 0, 0, 1, 1, NULL, NULL, NULL, NULL); return 0; }
static DWORD WINAPI queue_none(void *p) { (void)p; return 0; }
static void run_thread(LPTHREAD_START_ROUTINE f, void *arg) { HANDLE t = CreateThread(NULL, 0, f, arg, 0, NULL); WaitForSingleObject(t, 5000); CloseHandle(t); }
/* a thread that never looks at messages: a SendMessageCallback to this thread's window, then it ends */
static int cb_runs;
static void CALLBACK queue_cb(HWND h, UINT m, ULONG_PTR d, LRESULT r) { (void)h; (void)m; (void)d; (void)r; cb_runs++; }
static DWORD WINAPI queue_async_sender(void *p) { (void)p; return SendMessageCallbackW(g_hwnd, WM_USER + 7, 0, 0, queue_cb, 0) ? 0 : 1; }
static DWORD queue_none_tid;
static DWORD WINAPI queue_none_id(void *p) { (void)p; queue_none_tid = GetCurrentThreadId(); return 0; }
static void test_queue_freed(void)
{
    int (WINAPI *queues)(void) = (int (WINAPI *)(void))GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestQueues");
    if (!queues || queues() < 0) { CHECK(!test_hooks_on()); printf("note: no test hooks, queue release not checked\n"); return; }
    int n0 = queues();
    for (int i = 0; i < 40; i++) run_thread(queue_user, NULL);
    run_thread(queue_user, (void *)1);   /* its window goes with it */
    run_thread(queue_none, NULL);
    CHECK(queues() == n0);               /* freed at once: nobody else used them */
    /* the reply of a SendMessageCallback goes to a sender that ended without ever having a queue: it is
     * dropped, no queue is made for the dead thread (review 99 L1: a fresh ~240 KB queue that nothing freed) */
    int n1 = queues();
    MSG pm;
    while (PeekMessageW(&pm, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&pm);
    cb_runs = 0;
    run_thread(queue_async_sender, NULL);
    for (int i = 0; i < 5; i++) { while (PeekMessageW(&pm, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&pm); Sleep(10); }
    run_thread(queue_none, NULL);
    CHECK(queues() == n1 && cb_runs == 0);
    /* PostThreadMessage to a thread that ended without a queue: fails like Windows, nothing made */
    HANDLE th = CreateThread(NULL, 0, queue_none_id, NULL, 0, NULL);
    WaitForSingleObject(th, 5000);
    SetLastError(0xdeadbeef);
    CHECK(!PostThreadMessageW(queue_none_tid, WM_USER, 0, 0) && GetLastError() == ERROR_INVALID_THREAD_ID);
    CloseHandle(th);
    CHECK(queues() == n1);
    MSG m; CHECK(!PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE) || m.message);   /* this thread's queue is alive */
}

/* "postperf": ns per PostMessage/PostThreadMessage, to the own queue (post + peek pairs) and to another
 * thread's (bursts of 512 the other thread drains); printed, not checked */
static DWORD perf_tid; static HANDLE perf_ready, perf_drained; static volatile LONG perf_left;
static DWORD WINAPI perf_drain(void *p)
{
    (void)p; MSG m;
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    perf_tid = GetCurrentThreadId(); SetEvent(perf_ready);
    while (GetMessageW(&m, NULL, 0, 0)) if (m.message == WM_USER + 9 && InterlockedDecrement(&perf_left) == 0) SetEvent(perf_drained);
    return 0;
}
static int test_postperf(void)
{
    LARGE_INTEGER f, a, b; QueryPerformanceFrequency(&f);
    perf_ready = CreateEventW(NULL, FALSE, FALSE, NULL); perf_drained = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, perf_drain, NULL, 0, NULL);
    WaitForSingleObject(perf_ready, 5000);
    MSG m;
    for (int round = 0; round < 5; round++) {
        int n = 200000;
        QueryPerformanceCounter(&a);
        for (int i = 0; i < n; i++) { PostMessageW(g_hwnd, WM_USER + 9, 0, 0); PeekMessageW(&m, g_hwnd, WM_USER + 9, WM_USER + 9, PM_REMOVE); }
        QueryPerformanceCounter(&b);
        double same = (double)(b.QuadPart - a.QuadPart) * 1e9 / (double)f.QuadPart / n;
        double cross = 0; int bursts = 200;
        for (int k = 0; k < bursts; k++) {
            perf_left = 512;
            QueryPerformanceCounter(&a);
            for (int i = 0; i < 512; i++) PostThreadMessageW(perf_tid, WM_USER + 9, 0, 0);
            QueryPerformanceCounter(&b);
            cross += (double)(b.QuadPart - a.QuadPart);
            WaitForSingleObject(perf_drained, 5000);
        }
        cross = cross * 1e9 / (double)f.QuadPart / (bursts * 512.0);
        printf("postperf same-thread post+peek %.1f ns, cross-thread post %.1f ns\n", same, cross);
    }
    PostThreadMessageW(perf_tid, WM_QUIT, 0, 0); WaitForSingleObject(th, 5000); CloseHandle(th);
    printf("MSGQUEUE POSTPERF OK\n");
    return 0;
}

/* A slot of the session's HWND table taken from a live window of ours (a process in another pid namespace
 * sharing /dev/shm saw our pid as gone, took it and let it go): the next CreateWindow must not reuse that index.
 * Bug: it did, replaced the live window in the local table, and that window was gone (IsWindow FALSE,
 * ERROR_INVALID_WINDOW_HANDLE; the i386 pace/wlhints/layered failures of batch 14). */
static void test_stolen_slot(void)
{
    BOOL (WINAPI *steal)(HWND) = (BOOL (WINAPI *)(HWND))GetProcAddress(GetModuleHandleA("user32.dll"), "TitaniaTestXwinSteal");
    HWND a = CreateWindowA("static", "a", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(a != NULL);
    if (!steal || !steal(a)) { CHECK(!test_hooks_on()); printf("no shared HWND table: stolen slot check skipped\n"); DestroyWindow(a); return; }
    HWND b = CreateWindowA("static", "b", WS_POPUP, 0, 0, 10, 10, NULL, NULL, NULL, NULL);
    CHECK(b != NULL && b != a && LOWORD(b) != LOWORD(a));
    CHECK(IsWindow(a) && IsWindow(b));
    CHECK(DestroyWindow(a) && DestroyWindow(b) && !IsWindow(a) && !IsWindow(b));
}


/* ------------------------------------------------------------------ WinEvent hooks (SetWinEventHook)
 * What Windows does (Wine's msg.c test_winevents records it, 12608/12611): an out-of-context hook is called when
 * its thread retrieves messages, even for that thread's own events, with idEventThread the generating thread;
 * in-context hooks run at once on the generating thread. */
#define WEV_MAX 64
static struct wev_rec { HWINEVENTHOOK hook; DWORD ev; HWND hwnd; LONG obj, child; DWORD tid, time, on; } wev[WEV_MAX];
static volatile LONG nwev;
static HANDLE wev_seen;   /* set after a call's record is complete: another thread's hook is waited for on it */
static void CALLBACK wev_proc(HWINEVENTHOOK hk, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    LONG i = InterlockedIncrement(&nwev) - 1;
    if (i < WEV_MAX) { wev[i].hook = hk; wev[i].ev = ev; wev[i].hwnd = h; wev[i].obj = obj; wev[i].child = child; wev[i].tid = tid; wev[i].time = time; wev[i].on = GetCurrentThreadId(); }
    if (wev_seen) SetEvent(wev_seen);
}
static int wev_find(DWORD ev, HWND h)   /* index of the first such event, -1: none */
{
    for (LONG i = 0; i < nwev && i < WEV_MAX; i++) if (wev[i].ev == ev && wev[i].hwnd == h) return (int)i;
    return -1;
}
static DWORD wev_main_tid;
static HANDLE wev_go, wev_done;
static DWORD WINAPI wev_notifier(void *p)   /* NotifyWinEvent from another thread on request */
{
    (void)p;
    for (;;) {
        if (WaitForSingleObject(wev_go, 5000) != WAIT_OBJECT_0) return 1;
        LONG code = (LONG)(LONG_PTR)GetPropW(g_hwnd, L"wev");
        if (code < 0) { SetEvent(wev_done); return 0; }
        NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, NULL, OBJID_CLIENT, code);   /* no window: this thread's event (a window's is its thread's) */
        SetEvent(wev_done);
    }
}
static void wev_remote(LONG code) { SetPropW(g_hwnd, L"wev", (HANDLE)(LONG_PTR)code); SetEvent(wev_go); WaitForSingleObject(wev_done, 5000); }
static HWINEVENTHOOK hook_thread_hook; static HANDLE hook_thread_ready, hook_thread_quit;
static DWORD WINAPI hook_thread(void *p)   /* a thread with its own hook and message loop */
{
    (void)p;
    MSG m; PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    hook_thread_hook = SetWinEventHook(EVENT_OBJECT_VALUECHANGE, EVENT_OBJECT_VALUECHANGE, NULL, wev_proc, 0, 0, WINEVENT_OUTOFCONTEXT);
    SetEvent(hook_thread_ready);
    while (MsgWaitForMultipleObjects(1, &hook_thread_quit, FALSE, INFINITE, QS_ALLINPUT) == WAIT_OBJECT_0 + 1)
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
    return 0;   /* (its hook is still installed: it goes with the thread) */
}
/* a hooking thread that does not pump while another thread makes thousands of events (bug: the queue grew
 * without limit and every append walked it): the newest WEV_QUEUE_MAX (1024) wait, and a window's
 * LOCATIONCHANGEs one after another for one hook are one */
static volatile LONG nval, nloc, minchild;
static void CALLBACK wev_count_proc(HWINEVENTHOOK hk, DWORD ev, HWND h, LONG obj, LONG child, DWORD tid, DWORD time)
{
    (void)hk; (void)h; (void)obj; (void)tid; (void)time;
    if (ev == EVENT_OBJECT_VALUECHANGE) { nval++; if (child < minchild) minchild = child; }
    else if (ev == EVENT_OBJECT_LOCATIONCHANGE) nloc++;
}
static DWORD WINAPI wev_flood(void *p)
{
    (void)p;
    for (LONG i = 0; i < 3000; i++) NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, g_hwnd, OBJID_CLIENT, i);
    for (LONG i = 0; i < 500; i++) NotifyWinEvent(EVENT_OBJECT_LOCATIONCHANGE, g_hwnd, OBJID_WINDOW, CHILDID_SELF);
    return 0;
}
static void test_winevent_flood(void)
{
    flush();
    HWINEVENTHOOK k = SetWinEventHook(EVENT_OBJECT_LOCATIONCHANGE, EVENT_OBJECT_VALUECHANGE, NULL, wev_count_proc, 0, 0, WINEVENT_OUTOFCONTEXT);
    CHECK(k != NULL);
    nval = nloc = 0; minchild = 0x7FFFFFFF;
    HANDLE t = CreateThread(NULL, 0, wev_flood, NULL, 0, NULL);
    CHECK(WaitForSingleObject(t, 20000) == WAIT_OBJECT_0);   /* (no messages handled meanwhile) */
    CloseHandle(t);
    CHECK(nval == 0 && nloc == 0);
    flush();
    CHECK(nloc == 1);
    CHECK(nval == 1023 && minchild == 3000 - 1023);
    CHECK(UnhookWinEvent(k));
}
static void test_winevents(void)
{
    MSG m;
    flush();
    wev_main_tid = GetCurrentThreadId();
    /* failures, in Windows' order of checks */
    SetLastError(0xdeadbeef);
    CHECK(!SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, wev_proc, 0, 0, WINEVENT_INCONTEXT) && GetLastError() == ERROR_HOOK_NEEDS_HMOD);
    SetLastError(0xdeadbeef);
    CHECK(!SetWinEventHook(EVENT_OBJECT_HIDE, EVENT_OBJECT_SHOW, NULL, wev_proc, 0, 0, WINEVENT_OUTOFCONTEXT) && GetLastError() == ERROR_INVALID_HOOK_FILTER);
    SetLastError(0xdeadbeef);
    CHECK(!SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, NULL, 0, 0, WINEVENT_OUTOFCONTEXT) && GetLastError() == ERROR_INVALID_FILTER_PROC);
    SetLastError(0xdeadbeef);
    CHECK(!UnhookWinEvent(NULL) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!UnhookWinEvent((HWINEVENTHOOK)(ULONG_PTR)0x4B01) && GetLastError() == ERROR_INVALID_HANDLE);   /* the old stub's fake handle */
    CHECK(!IsWinEventHookInstalled(EVENT_OBJECT_CREATE));

    /* the window's life, for an in-context hook: every event at once, in order */
    HWINEVENTHOOK hk = SetWinEventHook(EVENT_MIN, EVENT_MAX, GetModuleHandleW(NULL), wev_proc, 0, 0, WINEVENT_INCONTEXT);
    CHECK(hk != NULL);
    CHECK(IsWinEventHookInstalled(EVENT_OBJECT_CREATE) && IsWinEventHookInstalled(EVENT_SYSTEM_FOREGROUND));
    nwev = 0;
    DWORD t0 = GetTickCount();
    HWND w = CreateWindowW(L"QTest", L"wev", WS_OVERLAPPEDWINDOW, 10, 20, 100, 100, NULL, NULL, NULL, NULL);
    int c = wev_find(EVENT_OBJECT_CREATE, w);
    CHECK(c >= 0);
    if (c >= 0) {
        CHECK(wev[c].hook == hk && wev[c].obj == OBJID_WINDOW && wev[c].child == CHILDID_SELF);
        CHECK(wev[c].tid == wev_main_tid && wev[c].on == wev_main_tid);
        CHECK(wev[c].time - t0 < 5000);
    }
    CHECK(wev_find(EVENT_OBJECT_SHOW, w) < 0);   /* not shown yet */
    ShowWindow(w, SW_SHOW);
    CHECK(wev_find(EVENT_OBJECT_SHOW, w) > c);
    CHECK(wev_find(EVENT_SYSTEM_FOREGROUND, w) >= 0);   /* SW_SHOW activates it */
    SetWindowTextW(w, L"renamed");
    CHECK(wev_find(EVENT_OBJECT_NAMECHANGE, w) >= 0);
    SetWindowPos(w, NULL, 30, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(wev_find(EVENT_OBJECT_LOCATIONCHANGE, w) >= 0);
    LONG before = nwev;
    SetWindowPos(w, NULL, 30, 40, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);   /* no change: no event */
    CHECK(nwev == before);
    ShowWindow(w, SW_MINIMIZE);
    CHECK(wev_find(EVENT_SYSTEM_MINIMIZESTART, w) >= 0 && wev_find(EVENT_SYSTEM_MINIMIZEEND, w) < 0);
    ShowWindow(w, SW_RESTORE);
    CHECK(wev_find(EVENT_SYSTEM_MINIMIZEEND, w) > wev_find(EVENT_SYSTEM_MINIMIZESTART, w));
    nwev = 0;
    SetForegroundWindow(g_hwnd);
    CHECK(wev_find(EVENT_SYSTEM_FOREGROUND, g_hwnd) >= 0);
    before = nwev;
    SetForegroundWindow(g_hwnd);   /* already the foreground window: nothing changes */
    CHECK(nwev == before);
    ShowWindow(w, SW_HIDE);
    CHECK(wev_find(EVENT_OBJECT_HIDE, w) >= 0);
    nwev = 0;
    DestroyWindow(w);
    CHECK(wev_find(EVENT_OBJECT_DESTROY, w) >= 0 && wev_find(EVENT_OBJECT_HIDE, w) < 0);   /* (it was hidden already) */
    nwev = 0;
    NotifyWinEvent(0x4001, (HWND)(ULONG_PTR)0x1234, -42, 7);   /* a program's own event, any window value */
    CHECK(nwev == 1 && wev[0].ev == 0x4001 && wev[0].hwnd == (HWND)(ULONG_PTR)0x1234 && wev[0].obj == -42 && wev[0].child == 7);
    CHECK(UnhookWinEvent(hk));
    SetLastError(0xdeadbeef);
    CHECK(!UnhookWinEvent(hk) && GetLastError() == ERROR_INVALID_HANDLE);   /* twice */
    nwev = 0;
    NotifyWinEvent(0x4001, NULL, 0, 0);
    CHECK(nwev == 0);
    CHECK(!IsWinEventHookInstalled(EVENT_OBJECT_CREATE));

    /* event range, process and thread filters, WINEVENT_SKIPOWNPROCESS / SKIPOWNTHREAD */
    HWINEVENTHOOK show_only = SetWinEventHook(EVENT_OBJECT_SHOW, EVENT_OBJECT_SHOW, GetModuleHandleW(NULL), wev_proc, 0, 0, WINEVENT_INCONTEXT);
    HWINEVENTHOOK other_proc = SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, wev_proc, GetCurrentProcessId() + 4000, 0, WINEVENT_OUTOFCONTEXT);
    HWINEVENTHOOK skip_proc = SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, wev_proc, 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS);
    HWINEVENTHOOK skip_thread = SetWinEventHook(EVENT_MIN, EVENT_MAX, NULL, wev_proc, 0, 0, WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNTHREAD);
    CHECK(show_only && other_proc && skip_proc && skip_thread);
    nwev = 0;
    w = CreateWindowW(L"QTest", L"wev2", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 10, 20, 100, 100, NULL, NULL, NULL, NULL);
    CHECK(nwev == 1 && wev[0].hook == show_only && wev[0].ev == EVENT_OBJECT_SHOW && wev[0].hwnd == w);
    DestroyWindow(w);
    /* another thread's event: the SKIPOWNTHREAD hook hears it, queued until this thread retrieves messages */
    wev_go = CreateEventW(NULL, FALSE, FALSE, NULL); wev_done = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE nt = CreateThread(NULL, 0, wev_notifier, NULL, 0, NULL);
    DWORD ntid = GetThreadId(nt);
    nwev = 0;
    wev_remote(5);
    CHECK(nwev == 0);   /* not before this thread looks at its messages */
    CHECK(GetQueueStatus(QS_SENDMESSAGE) & QS_SENDMESSAGE);
    PeekMessageW(&m, NULL, 0, 0, PM_NOREMOVE);
    CHECK(nwev == 1 && wev[0].hook == skip_thread && wev[0].tid == ntid && wev[0].on == wev_main_tid && wev[0].child == 5 && wev[0].obj == OBJID_CLIENT);
    UnhookWinEvent(show_only); UnhookWinEvent(other_proc); UnhookWinEvent(skip_proc); UnhookWinEvent(skip_thread);

    /* idThread: only that thread's events */
    HWINEVENTHOOK by_tid = SetWinEventHook(EVENT_OBJECT_VALUECHANGE, EVENT_OBJECT_VALUECHANGE, NULL, wev_proc, 0, ntid, WINEVENT_OUTOFCONTEXT);
    nwev = 0;
    NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, g_hwnd, OBJID_CLIENT, 1);
    CHECK(nwev == 0);
    wev_remote(6);
    flush();
    CHECK(nwev == 1 && wev[0].child == 6);
    /* an event queued for a hook that is unhooked before it is delivered is dropped */
    nwev = 0;
    wev_remote(7);
    CHECK(UnhookWinEvent(by_tid));
    flush();
    CHECK(nwev == 0);

    /* in context: called on the generating thread (another thread's event of this process) */
    HWINEVENTHOOK inctx = SetWinEventHook(EVENT_OBJECT_VALUECHANGE, EVENT_OBJECT_VALUECHANGE, GetModuleHandleW(NULL), wev_proc, 0, 0, WINEVENT_INCONTEXT);
    CHECK(inctx != NULL);
    nwev = 0;
    wev_remote(8);
    CHECK(nwev == 1 && wev[0].on == ntid && wev[0].tid == ntid);
    UnhookWinEvent(inctx);

    /* a hook of another thread: called on that thread, with this thread as idEventThread */
    hook_thread_ready = CreateEventW(NULL, FALSE, FALSE, NULL); hook_thread_quit = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ht = CreateThread(NULL, 0, hook_thread, NULL, 0, NULL);
    WaitForSingleObject(hook_thread_ready, 5000);
    DWORD htid = GetThreadId(ht);
    /* waited for on an event the hook sets once its record is written (bug, a flake under load: a timed poll of nwev,
     * which the hook raises before it writes the record, and a hook thread that left its loop after 5 s idle) */
    nwev = 0;
    wev_seen = CreateEventW(NULL, TRUE, FALSE, NULL);
    NotifyWinEvent(EVENT_OBJECT_VALUECHANGE, g_hwnd, OBJID_CLIENT, 9);
    CHECK(WaitForSingleObject(wev_seen, 30000) == WAIT_OBJECT_0);
    CloseHandle(wev_seen); wev_seen = NULL;
    CHECK(nwev == 1 && wev[0].on == htid && wev[0].tid == wev_main_tid && wev[0].child == 9 && wev[0].hook == hook_thread_hook);
    /* the hooking thread ends: its hook goes with it */
    SetEvent(hook_thread_quit); WaitForSingleObject(ht, 5000); CloseHandle(ht);
    CHECK(!IsWinEventHookInstalled(EVENT_OBJECT_VALUECHANGE));
    SetLastError(0xdeadbeef);
    CHECK(!UnhookWinEvent(hook_thread_hook) && GetLastError() == ERROR_INVALID_HANDLE);

    SetPropW(g_hwnd, L"wev", (HANDLE)(LONG_PTR)-1); SetEvent(wev_go);
    WaitForSingleObject(nt, 5000); CloseHandle(nt);
    RemovePropW(g_hwnd, L"wev");
    flush();
}

/* MsgWaitForMultipleObjects + ExitThread / longjmp unwind from WndProc (audit Critical #4) */
static jmp_buf mw_jb;
static __attribute__((noinline)) void mw_clobber_stack(void)
{
    volatile unsigned char buf[4096];
    for (int i = 0; i < (int)sizeof buf; i++) buf[i] = 0xCC;
    (void)buf[0];
}
static LRESULT CALLBACK mw_unwind_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 77) ExitThread(42);
    if (m == WM_USER + 78) longjmp(mw_jb, 1);
    return DefWindowProcW(h, m, w, l);
}
struct mw_worker_arg { HANDLE ready_ev, wait_ev; HWND hwnd; int mode; int ok; };
static DWORD WINAPI mw_worker(void *param)
{
    struct mw_worker_arg *a = (struct mw_worker_arg *)param;
    a->hwnd = CreateWindowW(L"QUnwind", L"u", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetEvent(a->ready_ev);
    if (a->mode == 0) {
        /* WndProc calls ExitThread(42) when dispatched from the MsgWaitForMultipleObjects loop */
        for (;;) {
            DWORD r = MsgWaitForMultipleObjects(1, &a->wait_ev, FALSE, 5000, QS_ALLINPUT);
            if (r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT || r == WAIT_FAILED) break;
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        }
        return 1;
    }
    if (setjmp(mw_jb) == 0) {
        /* WndProc calls longjmp(mw_jb, 1) when dispatched from the MsgWaitForMultipleObjects loop */
        for (;;) {
            DWORD r = MsgWaitForMultipleObjects(1, &a->wait_ev, FALSE, 5000, QS_ALLINPUT);
            if (r == WAIT_OBJECT_0 || r == WAIT_TIMEOUT || r == WAIT_FAILED) break;
            MSG msg;
            while (PeekMessageW(&msg, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
        }
        a->ok = 0;
    } else {
        /* Stack frame of wait_core is now dead; overwrite it before signaling wait_ev */
        mw_clobber_stack();
        SetEvent(a->wait_ev);
        a->ok = (WaitForSingleObject(a->wait_ev, 0) == WAIT_OBJECT_0);
    }
    if (a->hwnd) DestroyWindow(a->hwnd);
    return 0;
}
static void test_msgwait_exit_and_unwind(void)
{
    WNDCLASSW wc = { 0, mw_unwind_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"QUnwind" };
    RegisterClassW(&wc);
    /* Case 1: ExitThread from WndProc inside MsgWaitForMultipleObjects */
    {
        struct mw_worker_arg a = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, mw_worker, &a, 0, NULL);
        CHECK(th != NULL && WaitForSingleObject(a.ready_ev, 5000) == WAIT_OBJECT_0 && a.hwnd != NULL);
        Sleep(20);
        SendNotifyMessageW(a.hwnd, WM_USER + 77, 0, 0);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
        DWORD ec = 0; GetExitCodeThread(th, &ec);
        CHECK(ec == 42);
        /* wait_ev's wait list must be clean (no dangling stack entries from the exited thread) */
        for (int i = 0; i < 4; i++) { SetEvent(a.wait_ev); ResetEvent(a.wait_ev); }
        SetEvent(a.wait_ev);
        CHECK(WaitForSingleObject(a.wait_ev, 0) == WAIT_OBJECT_0);
        CloseHandle(th); CloseHandle(a.ready_ev); CloseHandle(a.wait_ev);
    }
    /* Case 2: longjmp from WndProc inside MsgWaitForMultipleObjects */
    {
        struct mw_worker_arg a = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 1, 0 };
        HANDLE th = CreateThread(NULL, 0, mw_worker, &a, 0, NULL);
        CHECK(th != NULL && WaitForSingleObject(a.ready_ev, 5000) == WAIT_OBJECT_0 && a.hwnd != NULL);
        Sleep(20);
        SendNotifyMessageW(a.hwnd, WM_USER + 78, 0, 0);
        CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && a.ok == 1);
        CloseHandle(th); CloseHandle(a.ready_ev); CloseHandle(a.wait_ev);
    }
}

/* Topic 360 C3 & M1: wake_sleeping zero-lost-wakeup cross-thread PostMessage/SendMessage/GetMessage
 * stress, PeekMessageW empty-queue + paint_hint delivery, and lock-free GetCursorPos atomic read stress. */
struct ws_arg {
    HANDLE ready, done;
    HWND hwnd;
    volatile LONG posted_seen;
    volatile LONG sent_seen;
};
static LRESULT CALLBACK ws_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct ws_arg *a = (struct ws_arg *)GetWindowLongPtrW(h, GWLP_USERDATA);
    if (m == WM_USER + 90) {
        if (a) InterlockedIncrement(&a->posted_seen);
        return 0;
    }
    if (m == WM_USER + 91) {
        if (a) InterlockedIncrement(&a->sent_seen);
        return (LRESULT)(w * 3 + 1);
    }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI ws_receiver(void *p)
{
    struct ws_arg *a = (struct ws_arg *)p;
    a->hwnd = CreateWindowW(L"QWake", L"w", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    SetWindowLongPtrW(a->hwnd, GWLP_USERDATA, (LONG_PTR)a);
    SetEvent(a->ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) {
        DispatchMessageW(&msg);
    }
    DestroyWindow(a->hwnd);
    SetEvent(a->done);
    return 0;
}
struct cur_writer_arg { volatile LONG stop; };
static DWORD WINAPI cur_writer(void *p)
{
    struct cur_writer_arg *a = (struct cur_writer_arg *)p;
    for (int i = 0; i < 400 && !InterlockedCompareExchange(&a->stop, 0, 0); i++) {
        int x = 10 + (i % 150);
        SetCursorPos(x, x + 50);
    }
    return 0;
}
static void test_wake_sleeping_and_cursor_stress(void)
{
    /* 1. Cross-thread PostMessageW + SendMessageW into sleeping/waking GetMessageW loop (C3) */
    WNDCLASSW wc = { 0, ws_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"QWake" };
    RegisterClassW(&wc);
    struct ws_arg a = { CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), NULL, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, ws_receiver, &a, 0, NULL);
    CHECK(th != NULL && WaitForSingleObject(a.ready, 5000) == WAIT_OBJECT_0 && a.hwnd != NULL);
    DWORD t0 = GetTickCount();
    const int NPOST = 500, NSEND = 200;
    for (int i = 0; i < NPOST; i++) {
        CHECK(PostMessageW(a.hwnd, WM_USER + 90, (WPARAM)i, 0));
        if ((i & 3) == 0) Sleep(0);
    }
    for (int i = 0; i < NSEND; i++) {
        LRESULT r = SendMessageW(a.hwnd, WM_USER + 91, (WPARAM)i, 0);
        CHECK(r == (LRESULT)(i * 3 + 1));
    }
    CHECK(PostMessageW(a.hwnd, WM_QUIT, 0, 0));
    CHECK(WaitForSingleObject(a.done, 5000) == WAIT_OBJECT_0);
    DWORD dt = GetTickCount() - t0;
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CHECK(a.posted_seen == NPOST && a.sent_seen == NSEND);
    CHECK(dt < 4500);
    CloseHandle(th); CloseHandle(a.ready); CloseHandle(a.done);

    /* 2. Empty PeekMessageW polls followed by InvalidateRect must deliver WM_PAINT (M1 paint_hint) */
    flush();
    MSG pm;
    for (int i = 0; i < 500; i++) CHECK(!PeekMessageW(&pm, NULL, 0, 0, PM_REMOVE));
    InvalidateRect(g_hwnd, NULL, FALSE);
    BOOL got_paint = FALSE;
    for (int i = 0; i < 16 && PeekMessageW(&pm, g_hwnd, 0, 0, PM_REMOVE); i++) {
        if (pm.message == WM_PAINT) { got_paint = TRUE; ValidateRect(g_hwnd, NULL); break; }
        DispatchMessageW(&pm);
    }
    CHECK(got_paint);

    /* 3. Lock-free GetCursorPos / GetPhysicalCursorPos: NULL error & zero torn reads under concurrent SetCursorPos (M1) */
    SetLastError(0xdeadbeef);
    CHECK(!GetCursorPos(NULL) && GetLastError() == ERROR_NOACCESS);
    SetCursorPos(10, 60);
    POINT p0 = { -1, -1 };
    CHECK(GetCursorPos(&p0) && p0.x == 10 && p0.y == 60);
    struct cur_writer_arg ca = { 0 };
    HANDLE cw = CreateThread(NULL, 0, cur_writer, &ca, 0, NULL);
    int torn = 0;
    for (int i = 0; i < 10000; i++) {
        POINT p;
        if (!GetCursorPos(&p) || p.y - p.x != 50) torn++;
        if (!GetPhysicalCursorPos(&p) || p.y - p.x != 50) torn++;
    }
    InterlockedExchange(&ca.stop, 1);
    CHECK(WaitForSingleObject(cw, 5000) == WAIT_OBJECT_0);
    CloseHandle(cw);
    CHECK(torn == 0);
}

/* Topic 365: msg_waiting Dekker protocol + coalesced WM_MOUSEMOVE gating.
 * Flooding WM_MOUSEMOVE while a thread sleeps in WaitOnAddress must not disrupt the wait,
 * while GetMessageW and MsgWaitForMultipleObjects still wake reliably with zero lost wakeups. */
struct mw_gate_arg {
    HANDLE ready, go_wait, wait_done, done;
    HWND hwnd;
    volatile LONG woa_word;
    DWORD woa_ms;
    int mm_seen, app_seen;
};
static DWORD WINAPI mw_gate_thread(void *p)
{
    struct mw_gate_arg *a = (struct mw_gate_arg *)p;
    a->hwnd = CreateWindowW(L"QTest", L"mwg", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, GetModuleHandleW(NULL), NULL);
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
    SetEvent(a->ready);
    WaitForSingleObject(a->go_wait, 5000);
    /* Wait in WaitOnAddress (and WaitForSingleObject) while main thread floods WM_MOUSEMOVE */
    BOOL (WINAPI *pWaitOnAddress)(volatile void *, void *, SIZE_T, DWORD) =
        (BOOL (WINAPI *)(volatile void *, void *, SIZE_T, DWORD))GetProcAddress(GetModuleHandleA("kernelbase.dll"), "WaitOnAddress");
    DWORD t0 = GetTickCount();
    if (pWaitOnAddress) {
        LONG zero = 0;
        pWaitOnAddress(&a->woa_word, &zero, sizeof zero, 60);
    } else {
        WaitForSingleObject(a->done, 60);
    }
    a->woa_ms = GetTickCount() - t0;
    SetEvent(a->wait_done);
    /* Now verify MsgWaitForMultipleObjects and GetMessageW receive all subsequent wakes */
    for (;;) {
        DWORD r = MsgWaitForMultipleObjects(0, NULL, FALSE, 5000, QS_ALLINPUT);
        if (r != WAIT_OBJECT_0) break;
        int quit = 0;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            if (m.message == WM_QUIT) { quit = 1; break; }
            if (m.message == WM_MOUSEMOVE) a->mm_seen++;
            else if (m.message == WM_USER + 95) a->app_seen++;
            DispatchMessageW(&m);
        }
        if (quit) break;
    }
    DestroyWindow(a->hwnd);
    SetEvent(a->done);
    return 0;
}
static void test_msg_waiting_gating(void)
{
    struct mw_gate_arg a;
    memset(&a, 0, sizeof a);
    a.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.go_wait = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.wait_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    a.done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, mw_gate_thread, &a, 0, NULL);
    CHECK(WaitForSingleObject(a.ready, 5000) == WAIT_OBJECT_0 && a.hwnd != NULL);
    SetEvent(a.go_wait);
    Sleep(5);
    for (int i = 0; i < 200; i++)
        PostMessageW(a.hwnd, WM_MOUSEMOVE, 0, MAKELPARAM(i, i));
    CHECK(WaitForSingleObject(a.wait_done, 5000) == WAIT_OBJECT_0);
    CHECK(a.woa_ms >= 40 && a.woa_ms < 2000);
    for (int i = 0; i < 100; i++) {
        CHECK(PostMessageW(a.hwnd, WM_USER + 95, (WPARAM)i, 0));
        if ((i & 7) == 0) Sleep(1);
    }
    CHECK(PostMessageW(a.hwnd, WM_QUIT, 0, 0));
    CHECK(WaitForSingleObject(a.done, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CHECK(a.mm_seen >= 1 && a.app_seen == 100);
    CloseHandle(th); CloseHandle(a.ready); CloseHandle(a.go_wait); CloseHandle(a.wait_done); CloseHandle(a.done);
}

/* Topic 390: InSendMessage / InSendMessageEx / ReplyMessage cross-thread & nested behavior */
#ifndef ISMEX_NOSEND
#define ISMEX_NOSEND   0x00000000
#define ISMEX_SEND     0x00000001
#define ISMEX_NOTIFY   0x00000002
#define ISMEX_CALLBACK 0x00000004
#define ISMEX_REPLIED  0x00000008
#endif
struct ismex_ctx {
    HWND hwnd;
    HANDLE ready, ev_replied, ev_unblocked, ev_done;
    DWORD seen_same_ex, seen_send_ex, seen_send_rsvd, seen_reply_before, seen_reply_after, seen_smto_ex;
    DWORD seen_notify_ex, seen_notify_after, seen_cb_ex, seen_cb_after, seen_cb_null_ex;
    DWORD seen_outer_before, seen_inner_ex, seen_outer_after;
    BOOL seen_same_in, seen_send_in, seen_notify_in, seen_notify_reply_rc, seen_cb_in;
    BOOL reply_rc1, reply_rc2, reply_same_rc, reply_out_rc;
    LRESULT cb_result;
    int cb_calls;
    HWND peer_hwnd;
    HANDLE ev_gettext_unblocked;
};
static struct ismex_ctx *g_ismex;
static void CALLBACK ismex_async_cb(HWND h, UINT m, ULONG_PTR data, LRESULT res)
{
    struct ismex_ctx *c = (struct ismex_ctx *)data;
    (void)h; (void)m;
    c->cb_result = res;
    c->cb_calls++;
}
static LRESULT CALLBACK ismex_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    struct ismex_ctx *c = g_ismex;
    if (m == WM_USER + 201) {
        c->seen_same_in = InSendMessage();
        c->seen_same_ex = InSendMessageEx(NULL);
        c->reply_same_rc = ReplyMessage(99);
        return 201;
    }
    if (m == WM_USER + 202) {
        c->seen_send_in = InSendMessage();
        c->seen_send_ex = InSendMessageEx(NULL);
        c->seen_send_rsvd = InSendMessageEx((void *)(ULONG_PTR)1);
        return 0x2020;
    }
    if (m == WM_USER + 203) {
        c->seen_reply_before = InSendMessageEx(NULL);
        c->reply_rc1 = ReplyMessage(0x12345);
        c->seen_reply_after = InSendMessageEx(NULL);
        c->reply_rc2 = ReplyMessage(0x99999);
        SetEvent(c->ev_replied);
        /* Sender MUST already be unblocked by ReplyMessage(0x12345) before we return! */
        WaitForSingleObject(c->ev_unblocked, 5000);
        return 0x55555;
    }
    if (m == WM_USER + 204) {
        c->seen_smto_ex = InSendMessageEx(NULL);
        ReplyMessage(0x777);
        return 0x888;
    }
    if (m == WM_USER + 205) {
        c->seen_notify_in = InSendMessage();
        c->seen_notify_ex = InSendMessageEx(NULL);
        c->seen_notify_reply_rc = ReplyMessage(0x111);
        c->seen_notify_after = InSendMessageEx(NULL);
        return 0;
    }
    if (m == WM_GETTEXT && c && c->ev_gettext_unblocked) {
        /* M2: ReplyMessage during cross-thread A/W translated WM_GETTEXT must NOT write back into sender buffer */
        ReplyMessage(0);
        WaitForSingleObject(c->ev_gettext_unblocked, 5000);
        if (w >= 4 && l) memcpy((void *)l, L"BAD", 4 * sizeof(WCHAR));
        return 3;
    }
    if (m == WM_USER + 206) {
        c->seen_cb_in = InSendMessage();
        c->seen_cb_ex = InSendMessageEx(NULL);
        ReplyMessage(0x4242);
        c->seen_cb_after = InSendMessageEx(NULL);
        return 0x9999;
    }
    if (m == WM_USER + 207) {
        c->seen_cb_null_ex = InSendMessageEx(NULL);
        return 0;
    }
    if (m == WM_USER + 208) {
        /* Outer cross-thread SendMessage: calls peer_hwnd on sender thread, which sends WM_USER+209 back here */
        c->seen_outer_before = InSendMessageEx(NULL);
        SendMessageW(c->peer_hwnd, WM_USER + 210, 0, 0);
        c->seen_outer_after = InSendMessageEx(NULL);
        return 0xA001;
    }
    if (m == WM_USER + 209) {
        c->seen_inner_ex = InSendMessageEx(NULL);
        ReplyMessage(0xB002);
        return 0xB999;
    }
    return DefWindowProcW(h, m, w, l);
}
static LRESULT CALLBACK ismex_peer_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_USER + 210) {
        LRESULT r = SendMessageW(g_ismex->hwnd, WM_USER + 209, 0, 0);
        return r;
    }
    return DefWindowProcW(h, m, w, l);
}
static DWORD WINAPI ismex_receiver_thread(void *p)
{
    struct ismex_ctx *c = (struct ismex_ctx *)p;
    WNDCLASSW wc = { 0, ismex_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"IsmexRecv" };
    RegisterClassW(&wc);
    c->hwnd = CreateWindowW(L"IsmexRecv", L"r", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    /* Same-thread SendMessage before signalling ready */
    SendMessageW(c->hwnd, WM_USER + 201, 0, 0);
    SetEvent(c->ready);
    MSG msg;
    while (GetMessageW(&msg, NULL, 0, 0) > 0) DispatchMessageW(&msg);
    DestroyWindow(c->hwnd);
    SetEvent(c->ev_done);
    return 0;
}
static void test_in_send_message_and_reply(void)
{
    struct ismex_ctx ctx;
    memset(&ctx, 0, sizeof ctx);
    g_ismex = &ctx;
    /* Outside any cross-thread send */
    CHECK(!InSendMessage());
    CHECK(InSendMessageEx(NULL) == ISMEX_NOSEND);
    CHECK(InSendMessageEx((void *)(ULONG_PTR)1) == ISMEX_NOSEND);
    ctx.reply_out_rc = ReplyMessage(123);
    CHECK(!ctx.reply_out_rc);

    WNDCLASSW pwc = { 0, ismex_peer_proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"IsmexPeer" };
    RegisterClassW(&pwc);
    ctx.peer_hwnd = CreateWindowW(L"IsmexPeer", L"p", WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    ctx.ready = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_replied = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_unblocked = CreateEventW(NULL, TRUE, FALSE, NULL);
    ctx.ev_done = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, ismex_receiver_thread, &ctx, 0, NULL);
    CHECK(WaitForSingleObject(ctx.ready, 5000) == WAIT_OBJECT_0 && ctx.hwnd != NULL);

    /* Same-thread SendMessage */
    CHECK(!ctx.seen_same_in && ctx.seen_same_ex == ISMEX_NOSEND && !ctx.reply_same_rc);

    /* Cross-thread SendMessage without ReplyMessage */
    CHECK(SendMessageW(ctx.hwnd, WM_USER + 202, 0, 0) == 0x2020);
    CHECK(ctx.seen_send_in && ctx.seen_send_ex == ISMEX_SEND && ctx.seen_send_rsvd == ISMEX_NOSEND);

    /* Cross-thread SendMessage with early ReplyMessage unblocking sender immediately */
    LRESULT r = SendMessageW(ctx.hwnd, WM_USER + 203, 0, 0);
    CHECK(r == 0x12345);
    CHECK(WaitForSingleObject(ctx.ev_replied, 5000) == WAIT_OBJECT_0);
    CHECK(ctx.seen_reply_before == ISMEX_SEND && ctx.reply_rc1);
    CHECK(ctx.seen_reply_after == (ISMEX_SEND | ISMEX_REPLIED) && ctx.reply_rc2);
    SetEvent(ctx.ev_unblocked);

    /* Cross-thread SendMessageTimeout with ReplyMessage */
    DWORD_PTR smto_res = 0;
    CHECK(SendMessageTimeoutW(ctx.hwnd, WM_USER + 204, 0, 0, SMTO_NORMAL, 5000, &smto_res) != 0);
    CHECK(smto_res == 0x777 && ctx.seen_smto_ex == ISMEX_SEND);

    /* Cross-thread SendNotifyMessage */
    CHECK(SendNotifyMessageW(ctx.hwnd, WM_USER + 205, 0, 0));
    /* Cross-thread SendMessageCallback with ReplyMessage + NULL-callback variant */
    CHECK(SendMessageCallbackW(ctx.hwnd, WM_USER + 206, 0, 0, ismex_async_cb, (ULONG_PTR)&ctx));
    CHECK(SendMessageCallbackW(ctx.hwnd, WM_USER + 207, 0, 0, NULL, 0));
    /* Sync barrier + pump callback reply on sender thread */
    CHECK(SendMessageW(ctx.hwnd, WM_USER + 202, 0, 0) == 0x2020);
    DWORD t0 = GetTickCount();
    while (ctx.cb_calls == 0 && GetTickCount() - t0 < 2000) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        Sleep(5);
    }
    CHECK(ctx.seen_notify_in && ctx.seen_notify_ex == ISMEX_NOTIFY);
    CHECK(ctx.seen_notify_reply_rc && ctx.seen_notify_after == ISMEX_NOTIFY);
    CHECK(ctx.seen_cb_in && ctx.seen_cb_ex == ISMEX_CALLBACK && ctx.seen_cb_after == (ISMEX_CALLBACK | ISMEX_REPLIED));
    CHECK(ctx.cb_calls == 1 && ctx.cb_result == 0x4242);
    CHECK(ctx.seen_cb_null_ex == ISMEX_CALLBACK);

    /* M2: cross-thread SendMessageA(WM_GETTEXT) to Unicode window with early ReplyMessage must not clobber sender buf */
    ctx.ev_gettext_unblocked = CreateEventW(NULL, TRUE, FALSE, NULL);
    char gbuf[16];
    memset(gbuf, 0x5A, sizeof gbuf);
    CHECK(SendMessageA(ctx.hwnd, WM_GETTEXT, sizeof gbuf, (LPARAM)gbuf) == 0);
    SetEvent(ctx.ev_gettext_unblocked);
    CHECK(SendMessageW(ctx.hwnd, WM_USER + 202, 0, 0) == 0x2020);   /* barrier: receiver finished WM_GETTEXT */
    CHECK(gbuf[0] == 0x5A && gbuf[1] == 0x5A && gbuf[2] == 0x5A && gbuf[3] == 0x5A);
    CloseHandle(ctx.ev_gettext_unblocked);
    ctx.ev_gettext_unblocked = NULL;

    /* Nested cross-thread SendMessage: inner frame does not clobber outer frame */
    CHECK(SendMessageW(ctx.hwnd, WM_USER + 208, 0, 0) == 0xA001);
    CHECK(ctx.seen_outer_before == ISMEX_SEND && ctx.seen_inner_ex == ISMEX_SEND && ctx.seen_outer_after == ISMEX_SEND);

    PostMessageW(ctx.hwnd, WM_QUIT, 0, 0);
    CHECK(WaitForSingleObject(ctx.ev_done, 5000) == WAIT_OBJECT_0);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    DestroyWindow(ctx.peer_hwnd);
    CloseHandle(th); CloseHandle(ctx.ready); CloseHandle(ctx.ev_replied); CloseHandle(ctx.ev_unblocked); CloseHandle(ctx.ev_done);
}

/* H1 & H2: cross-process SendMessageCallbackW(..., NULL, 0) + WM_COPYDATA with early ReplyMessage */
static HANDLE g_xchild_ev_unblocked;
static int g_xchild_ok;
static LRESULT CALLBACK xchild_proc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    if (m == WM_COPYDATA) {
        const COPYDATASTRUCT *cds = (const COPYDATASTRUCT *)l;
        BOOL ok1 = cds && cds->dwData == 0x390u && cds->cbData == 12 && !memcmp(cds->lpData, "HELLO-390!!", 12);
        ReplyMessage(0x3901);
        /* Wait until parent receives 0x3901 and signals us; marshaled b.s MUST remain valid! */
        WaitForSingleObject(g_xchild_ev_unblocked, 5000);
        BOOL ok2 = cds && cds->dwData == 0x390u && cds->cbData == 12 && !memcmp(cds->lpData, "HELLO-390!!", 12);
        if (ok1 && ok2) g_xchild_ok = 1;
        return 0x9999;
    }
    if (m == WM_USER + 250) return 0x250;
    if (m == WM_USER + 251) { PostQuitMessage(g_xchild_ok ? 0 : 7); return g_xchild_ok; }
    return DefWindowProcW(h, m, w, l);
}
static int run_xproc_reply_child(const char *tag)
{
    char ev_name[64], cls_name[64];
    snprintf(ev_name, sizeof ev_name, "Local\\TT390Unblock_%s", tag);
    snprintf(cls_name, sizeof cls_name, "TT390XChild_%s", tag);
    g_xchild_ev_unblocked = OpenEventA(SYNCHRONIZE, FALSE, ev_name);
    if (!g_xchild_ev_unblocked) return 2;
    WNDCLASSA wc = { 0, xchild_proc, 0, 0, GetModuleHandleA(NULL), NULL, NULL, NULL, NULL, cls_name };
    RegisterClassA(&wc);
    HWND hw = CreateWindowA(cls_name, tag, WS_OVERLAPPEDWINDOW, 0, 0, 40, 40, NULL, NULL, NULL, NULL);
    if (!hw) return 3;
    MSG msg;
    while (GetMessageA(&msg, NULL, 0, 0) > 0) DispatchMessageA(&msg);
    DestroyWindow(hw);
    CloseHandle(g_xchild_ev_unblocked);
    return (int)msg.wParam;
}
static void test_xproc_reply_and_null_cb(void)
{
    char tag[32], ev_name[64], cls_name[64];
    snprintf(tag, sizeof tag, "%lu", (unsigned long)GetCurrentProcessId());
    snprintf(ev_name, sizeof ev_name, "Local\\TT390Unblock_%s", tag);
    snprintf(cls_name, sizeof cls_name, "TT390XChild_%s", tag);
    HANDLE ev = CreateEventA(NULL, TRUE, FALSE, ev_name);
    CHECK(ev != NULL);
    WCHAR exe[MAX_PATH], cmd[MAX_PATH + 64];
    GetModuleFileNameW(NULL, exe, MAX_PATH);
    WCHAR wtag[32]; MultiByteToWideChar(CP_ACP, 0, tag, -1, wtag, 32);
    wsprintfW(cmd, L"\"%s\" xproc_reply_child %s", exe, wtag);
    STARTUPINFOW si = { sizeof si }; PROCESS_INFORMATION pi = { 0 };
    CHECK(CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi));
    HWND child = NULL;
    DWORD t0 = GetTickCount();
    while (!child && GetTickCount() - t0 < 5000) {
        child = FindWindowA(cls_name, NULL);
        if (!child) Sleep(10);
    }
    CHECK(child != NULL);
    if (child) {
        /* H1: cross-process SendMessageCallbackW with NULL callback must not crash sender */
        CHECK(SendMessageCallbackW(child, WM_USER + 250, 0, 0, NULL, 0));
        MSG m;
        for (int i = 0; i < 10; i++) { while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m); Sleep(5); }
        /* H2: cross-process WM_COPYDATA with early ReplyMessage keeps marshaled lParam alive until receiver returns */
        COPYDATASTRUCT cds = { 0x390u, 12, (void *)"HELLO-390!!" };
        LRESULT r = SendMessageW(child, WM_COPYDATA, (WPARAM)g_hwnd, (LPARAM)&cds);
        CHECK(r == 0x3901);
        SetEvent(ev);
        CHECK(SendMessageW(child, WM_USER + 251, 0, 0) == 1);
    }
    CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0);
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0);
    CloseHandle(pi.hProcess); CloseHandle(pi.hThread); CloseHandle(ev);
}

int main(int argc, char **argv)
{
    if (argc > 2 && !strcmp(argv[1], "xproc_reply_child")) return run_xproc_reply_child(argv[2]);
    int stress = argc > 1 && !strcmp(argv[1], "sendstress");
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"QTest" };
    RegisterClassW(&wc);
    g_hwnd = CreateWindowW(L"QTest", L"q", WS_OVERLAPPEDWINDOW | WS_VISIBLE, 0, 0, 200, 200, NULL, NULL, NULL, NULL);
    SetFocus(g_hwnd);
    flush();
    ev_send = CreateEventW(NULL, FALSE, FALSE, NULL); ev_ack = CreateEventW(NULL, FALSE, FALSE, NULL); ev_stop = CreateEventW(NULL, FALSE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, sender, NULL, 0, NULL);
    if (argc > 1 && !strcmp(argv[1], "postperf")) return test_postperf();
    if (stress) test_send_stress();
    else {
        test_stolen_slot();
        test_GetQueueStatus();
        test_order();
        test_hwnd_filter();
        test_MsgWaitForMultipleObjects();
        test_post_race();
        test_TranslateMessage();
        test_timer_due();
        test_gated_internal();
        test_no_spin();
        test_peek_cost();
        test_posted_mousemove();
        test_queue_freed();
        test_winevents();
        test_winevent_flood();
        test_msgwait_exit_and_unwind();
        test_wake_sleeping_and_cursor_stress();
        test_msg_waiting_gating();
        test_in_send_message_and_reply();
        test_xproc_reply_and_null_cb();
    }
    SetEvent(ev_stop); WaitForSingleObject(th, 5000);
    printf(fails ? "MSGQUEUE FAILED (%d)\n" : "MSGQUEUE OK\n", fails);
    return fails != 0;
}
