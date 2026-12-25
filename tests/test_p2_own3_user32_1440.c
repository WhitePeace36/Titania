/*
 * Pre-Hunt-9 P2 OWN-3 (user32_msg.cpp, user32_window.cpp, user32_misc.cpp)
 * Win11 26100 parity regression test (dual-arch x64 + i386):
 *   1. MsgWaitForMultipleObjects(Ex): waiting message reported before signalled object & APC
 *      without consuming an auto-reset object (msgqueue:236).
 *   2. IsChild: requires (style & (WS_CHILD | WS_POPUP)) == WS_CHILD along the ancestor chain;
 *      a WS_POPUP | WS_CHILD window is not a child (winhier:402).
 *   3. CreateDesktop / OpenDesktop / OpenInputDesktop: new desktop with invalid-only access
 *      0x0000FC00 fails ERROR_NOT_ENOUGH_MEMORY (8), existing desktop with access 0 fails
 *      ERROR_ACCESS_DENIED (5), and OpenDesktop/OpenInputDesktop reject unknown specific bits
 *      even when OR'd with valid rights (wave_1342:135, :139).
 *   4. DeferWindowPos(dwp, GetDesktopWindow(), ...): returns NULL, keeps hdwp valid, and leaves
 *      LastError untouched; genuinely invalid HWND still sets ERROR_INVALID_WINDOW_HANDLE (wave_1416:436).
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <stdio.h>

static int g_fail;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static int g_apc_ran;
static void CALLBACK dummy_apc(ULONG_PTR p) { (void)p; g_apc_ran++; }

static void flush_queue(void)
{
    MSG m;
    while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {}
}

static void test_msgwait_message_before_object(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"mw", WS_OVERLAPPEDWINDOW,
                             0, 0, 40, 40, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowExW failed");
    if (!w) return;
    flush_queue();

    /* Manual-reset signalled event + queued message -> WAIT_OBJECT_0 + 1 (msgqueue:236) */
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    CHECK(ev != NULL, "CreateEventW manual failed");
    PostMessageW(w, WM_USER + 1, 0, 0);
    DWORD r = MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT);
    CHECK(r == WAIT_OBJECT_0 + 1, "MsgWait(signalled ev + msg) got %lu want %lu",
          (unsigned long)r, (unsigned long)(WAIT_OBJECT_0 + 1));

    /* With queued APC + signalled event + queued message -> message still wins */
    g_apc_ran = 0;
    CHECK(QueueUserAPC(dummy_apc, GetCurrentThread(), 0) != 0, "QueueUserAPC failed");
    r = MsgWaitForMultipleObjectsEx(1, &ev, 0, QS_ALLINPUT, MWMO_ALERTABLE);
    CHECK(r == WAIT_OBJECT_0 + 1 && g_apc_ran == 0,
          "MsgWaitEx(alertable, signalled ev + msg + APC) got %lu apc=%d", (unsigned long)r, g_apc_ran);

    /* Auto-reset signalled event + queued message -> message wins AND event stays signalled */
    HANDLE aev = CreateEventW(NULL, FALSE, TRUE, NULL);
    CHECK(aev != NULL, "CreateEventW auto failed");
    r = MsgWaitForMultipleObjects(1, &aev, FALSE, 0, QS_ALLINPUT);
    CHECK(r == WAIT_OBJECT_0 + 1, "MsgWait(auto ev + msg) got %lu want %lu",
          (unsigned long)r, (unsigned long)(WAIT_OBJECT_0 + 1));
    CHECK(WaitForSingleObject(aev, 0) == WAIT_OBJECT_0,
          "auto-reset event must not be consumed when message wins");
    CloseHandle(aev);

    /* MWMO_WAITALL still requires all objects + message */
    CHECK(MsgWaitForMultipleObjects(1, &ev, TRUE, 0, QS_ALLINPUT) == WAIT_OBJECT_0,
          "MsgWait(WAITALL, signalled ev + msg) must return WAIT_OBJECT_0");
    ResetEvent(ev);
    CHECK(MsgWaitForMultipleObjects(1, &ev, TRUE, 0, QS_ALLINPUT) == WAIT_TIMEOUT,
          "MsgWait(WAITALL, unsignalled ev + msg) must return WAIT_TIMEOUT");
    SetEvent(ev);

    /* Once message is drained, signalled event returns WAIT_OBJECT_0; then reset -> WAIT_TIMEOUT */
    flush_queue();
    r = MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT);
    CHECK(r == WAIT_OBJECT_0, "MsgWait(signalled ev, no msg) got %lu want 0", (unsigned long)r);
    ResetEvent(ev);
    r = MsgWaitForMultipleObjects(1, &ev, FALSE, 0, QS_ALLINPUT);
    CHECK(r == WAIT_TIMEOUT, "MsgWait(unsignalled ev, no msg) got %lu want TIMEOUT", (unsigned long)r);

    /* Drain the queued APC cleanly */
    SleepEx(0, TRUE);
    CHECK(g_apc_ran == 1, "APC did not run on SleepEx(0, TRUE): %d", g_apc_ran);

    CloseHandle(ev);
    DestroyWindow(w);
}

static void test_ischild_popup_child_style(void)
{
    HWND top = CreateWindowExA(0, "STATIC", "top", WS_OVERLAPPEDWINDOW,
                               0, 0, 120, 120, NULL, NULL, NULL, NULL);
    HWND host = CreateWindowExA(0, "STATIC", "host", WS_CHILD | WS_VISIBLE,
                                10, 10, 80, 80, top, NULL, NULL, NULL);
    HWND emb = CreateWindowExA(0, "STATIC", "emb", WS_POPUP,
                               0, 0, 40, 40, NULL, NULL, NULL, NULL);
    CHECK(top && host && emb, "windows created");
    if (!top || !host || !emb) return;

    /* Add WS_CHILD while leaving WS_POPUP set, then SetParent -> still NOT IsChild (winhier:402) */
    SetWindowLongA(emb, GWL_STYLE, GetWindowLongA(emb, GWL_STYLE) | WS_CHILD);
    CHECK(SetParent(emb, host) == GetDesktopWindow(), "SetParent(emb, host)");
    CHECK(GetAncestor(emb, GA_PARENT) == host && GetAncestor(emb, GA_ROOT) == top,
          "GetAncestor through WS_POPUP|WS_CHILD");
    CHECK(GetParent(emb) == NULL, "GetParent(WS_POPUP|WS_CHILD) == NULL");

    SetLastError(0xdeadbeef);
    CHECK(!IsChild(host, emb) && GetLastError() == 0xdeadbeef,
          "IsChild(host, WS_POPUP|WS_CHILD) must be FALSE and keep GLE=%#lx", GetLastError());
    CHECK(!IsChild(top, emb), "IsChild(top, WS_POPUP|WS_CHILD) must be FALSE");

    /* Plain WS_CHILD inside emb: child of emb, NOT of host/top because walk stops at WS_POPUP|WS_CHILD */
    HWND grand = CreateWindowExA(0, "STATIC", "grand", WS_CHILD,
                                 0, 0, 10, 10, emb, NULL, NULL, NULL);
    CHECK(grand != NULL, "grandchild created");
    if (grand) {
        CHECK(IsChild(emb, grand), "IsChild(emb, grand) must be TRUE");
        CHECK(!IsChild(host, grand), "IsChild(host, grand) must stop at WS_POPUP|WS_CHILD emb");
        CHECK(!IsChild(top, grand), "IsChild(top, grand) must stop at WS_POPUP|WS_CHILD emb");
    }

    /* Removing WS_POPUP makes emb (and grand) true children of host and top */
    SetWindowLongA(emb, GWL_STYLE, (GetWindowLongA(emb, GWL_STYLE) & ~(LONG)WS_POPUP) | WS_CHILD);
    CHECK(IsChild(host, emb) && IsChild(top, emb), "IsChild after clearing WS_POPUP");
    if (grand)
        CHECK(IsChild(host, grand) && IsChild(top, grand), "IsChild grand after clearing WS_POPUP");

    /* Invalid HWND still sets ERROR_INVALID_WINDOW_HANDLE */
    SetLastError(0);
    CHECK(!IsChild(host, (HWND)(ULONG_PTR)0xdeadbeef) && GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "IsChild(bad) gle=%lu", GetLastError());

    DestroyWindow(top);
}

static void test_desktop_invalid_access(void)
{
    /* New desktop with invalid-only bits 0x0000FC00 -> ERROR_NOT_ENOUGH_MEMORY (8) (wave_1342:135) */
    SetLastError(0);
    HDESK d = CreateDesktopA("p2_own3_desk_inv_a", NULL, NULL, 0, 0x0000FC00u, NULL);
    CHECK(!d && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "CreateDesktopA(invalid-only) d=%p gle=%lu want 8", (void *)d, GetLastError());

    SetLastError(0);
    d = CreateDesktopW(L"p2_own3_desk_inv_w", NULL, NULL, 0, 0x0000FC00u, NULL);
    CHECK(!d && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
          "CreateDesktopW(invalid-only) d=%p gle=%lu want 8", (void *)d, GetLastError());

    /* Existing desktop with access 0 -> ERROR_ACCESS_DENIED (5) (wave_1325:194) */
    SetLastError(0);
    d = CreateDesktopA("Default", NULL, NULL, 0, 0, NULL);
    CHECK(!d && GetLastError() == ERROR_ACCESS_DENIED,
          "CreateDesktopA(Default, 0) d=%p gle=%lu want 5", (void *)d, GetLastError());

    /* OpenDesktop / OpenInputDesktop with invalid-only or valid|invalid -> ERROR_ACCESS_DENIED (5) (wave_1342:129,132,139) */
    SetLastError(0);
    d = OpenDesktopA("Default", 0, FALSE, 0x0000FC00u);
    CHECK(!d && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenDesktopA(invalid-only) d=%p gle=%lu want 5", (void *)d, GetLastError());

    SetLastError(0);
    d = OpenDesktopA("Default", 0, FALSE, DESKTOP_READOBJECTS | 0x0000FC00u);
    CHECK(!d && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenDesktopA(valid|invalid) d=%p gle=%lu want 5", (void *)d, GetLastError());

    SetLastError(0);
    d = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_READOBJECTS | 0x0000FC00u);
    CHECK(!d && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenDesktopW(valid|invalid) d=%p gle=%lu want 5", (void *)d, GetLastError());

    SetLastError(0);
    d = OpenInputDesktop(0, FALSE, DESKTOP_READOBJECTS | 0x0000FC00u);
    CHECK(!d && GetLastError() == ERROR_ACCESS_DENIED,
          "OpenInputDesktop(valid|invalid) d=%p gle=%lu want 5", (void *)d, GetLastError());

    /* Valid OpenDesktop & CreateDesktop continue to succeed */
    d = OpenDesktopA("Default", 0, FALSE, DESKTOP_READOBJECTS);
    CHECK(d != NULL, "OpenDesktopA(Default, READOBJECTS) gle=%lu", GetLastError());
    if (d) CHECK(CloseDesktop(d), "CloseDesktop(Default)");

    d = CreateDesktopA("p2_own3_desk_ok", NULL, NULL, 0, GENERIC_ALL, NULL);
    CHECK(d != NULL, "CreateDesktopA(valid) gle=%lu", GetLastError());
    if (d) CHECK(CloseDesktop(d), "CloseDesktop(valid)");
}

static void test_deferwindowpos_desktop_gle(void)
{
    HWND w = CreateWindowExW(0, L"STATIC", L"dwp", WS_POPUP,
                             10, 20, 80, 60, NULL, NULL, NULL, NULL);
    CHECK(w != NULL, "CreateWindowExW dwp failed");
    if (!w) return;

    /* Desktop HWND -> NULL, hdwp remains valid, LastError untouched (wave_1416:436) */
    HDWP dwp = BeginDeferWindowPos(2);
    CHECK(dwp != NULL, "BeginDeferWindowPos failed");
    SetLastError(0);
    CHECK(DeferWindowPos(dwp, GetDesktopWindow(), NULL, 0, 0, 10, 10, 0) == NULL && GetLastError() == 0,
          "DeferWindowPos(desktop) gle=%lu want 0", GetLastError());

    SetLastError(0x13572468u);
    CHECK(DeferWindowPos(dwp, GetDesktopWindow(), NULL, 0, 0, 10, 10, 0) == NULL && GetLastError() == 0x13572468u,
          "DeferWindowPos(desktop) clobbered gle=%#lx", GetLastError());

    /* Genuinely invalid HWND -> NULL + ERROR_INVALID_WINDOW_HANDLE (1400), hdwp still valid */
    SetLastError(0);
    CHECK(DeferWindowPos(dwp, (HWND)(ULONG_PTR)0xdeadbeef, NULL, 0, 0, 10, 10, 0) == NULL &&
          GetLastError() == ERROR_INVALID_WINDOW_HANDLE,
          "DeferWindowPos(bad hwnd) gle=%lu want 1400", GetLastError());

    /* hdwp still usable and EndDeferWindowPos moves w */
    HDWP dwp2 = DeferWindowPos(dwp, w, NULL, 30, 40, 90, 70, SWP_NOZORDER | SWP_NOACTIVATE);
    CHECK(dwp2 != NULL, "DeferWindowPos(real) after desktop/bad failed gle=%lu", GetLastError());
    CHECK(EndDeferWindowPos(dwp2 ? dwp2 : dwp), "EndDeferWindowPos failed gle=%lu", GetLastError());
    RECT r = { 0 };
    CHECK(GetWindowRect(w, &r) && r.left == 30 && r.top == 40 &&
          r.right - r.left == 90 && r.bottom - r.top == 70,
          "DWP rect (%ld,%ld,%ld,%ld)", r.left, r.top, r.right, r.bottom);

    /* Invalid HDWP -> NULL + ERROR_INVALID_DWP_HANDLE (1405) */
    SetLastError(0);
    CHECK(DeferWindowPos((HDWP)(ULONG_PTR)0x1234, w, NULL, 0, 0, 10, 10, 0) == NULL &&
          GetLastError() == ERROR_INVALID_DWP_HANDLE,
          "DeferWindowPos(bad hdwp) gle=%lu want 1405", GetLastError());

    DestroyWindow(w);
}

int main(void)
{
    test_msgwait_message_before_object();
    test_ischild_popup_child_style();
    test_desktop_invalid_access();
    test_deferwindowpos_desktop_gle();
    if (g_fail) {
        fprintf(stderr, "TEST_P2_OWN3_USER32_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_P2_OWN3_USER32_1440 OK\n");
    return 0;
}
