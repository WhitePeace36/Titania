/* Session notifications: WTSRegisterSessionNotification(Ex) / WTSUnRegisterSessionNotification(Ex) and
 * WM_WTSSESSION_CHANGE from logind (src/session.cpp), against tests/fake_logind.py as the system bus.
 *   wtsapi.exe          with the fake logind: lock, unlock, console disconnect/connect, unregistered windows hear nothing
 *   wtsapi.exe nobus    no system bus: registering works, nothing ever arrives
 *   wtsapi.exe locked   the session is locked when the program registers: the unlock arrives
 *   wtsapi.exe send     WTSSendMessageW/A (TITANIA_MSGBOX=auto: the box is answered at once) */
#include <stdio.h>
#include <string.h>
#include <windows.h>
#include <wtsapi32.h>

/* mingw's header declares the Ex functions without WINAPI (cdecl, undecorated names: no i386 link); the real ones */
typedef BOOL (WINAPI *regex_t)(HANDLE, HWND, DWORD);
typedef BOOL (WINAPI *unregex_t)(HANDLE, HWND);
#define WTSRegisterSessionNotificationEx ((regex_t)GetProcAddress(LoadLibraryA("wtsapi32.dll"), "WTSRegisterSessionNotificationEx"))
#define WTSUnRegisterSessionNotificationEx ((unregex_t)GetProcAddress(LoadLibraryA("wtsapi32.dll"), "WTSUnRegisterSessionNotificationEx"))

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)

static WPARAM got[2][16]; static LPARAM lps[2][16]; static int ngot[2];
static HWND wins[2];
static LRESULT CALLBACK proc(HWND h, UINT m, WPARAM wp, LPARAM lp)
{
    if (m == WM_WTSSESSION_CHANGE) { int k = h == wins[1]; if (ngot[k] < 16) { got[k][ngot[k]] = wp; lps[k][ngot[k]] = lp; } ngot[k]++; return 0; }
    return DefWindowProcW(h, m, wp, lp);
}
static void pump(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    while ((LONG)(end - GetTickCount()) > 0) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) DispatchMessageW(&m);
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}
static void make_windows(void)
{
    WNDCLASSW wc = { 0, proc, 0, 0, GetModuleHandleW(NULL), NULL, NULL, NULL, NULL, L"WtsTest" };
    RegisterClassW(&wc);
    for (int i = 0; i < 2; i++) wins[i] = CreateWindowW(L"WtsTest", L"wts", WS_OVERLAPPEDWINDOW, 0, 0, 50, 50, NULL, NULL, NULL, NULL);
}
static void test_params(void)
{
    SetLastError(0xdeadbeef);
    CHECK(!WTSRegisterSessionNotification(NULL, NOTIFY_FOR_THIS_SESSION) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!WTSRegisterSessionNotification((HWND)(ULONG_PTR)0x1234560, NOTIFY_FOR_THIS_SESSION) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!WTSRegisterSessionNotification(wins[0], 2) && GetLastError() == ERROR_INVALID_PARAMETER);   /* no such flag */
    SetLastError(0xdeadbeef);
    CHECK(!WTSRegisterSessionNotificationEx((HANDLE)(ULONG_PTR)0x4321, wins[0], NOTIFY_FOR_THIS_SESSION) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!WTSUnRegisterSessionNotificationEx((HANDLE)(ULONG_PTR)0x4321, wins[0]) && GetLastError() == ERROR_INVALID_HANDLE);
    CHECK(WTSUnRegisterSessionNotification(wins[1]));   /* never registered: nothing to undo */
}
/* WTSSendMessageW/A (AION 2 imports WTSSendMessageW: bug, the missing export) */
static int test_send(void)
{
    WCHAR title[] = L"Title", text[] = L"Text";
    char atitle[] = "Title", atext[] = "Text";
    DWORD r = 0xdeadbeef;
    CHECK(WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, title, sizeof title - 2, text, sizeof text - 2, MB_OK, 0, &r, TRUE) && r == IDOK);
    r = 0xdeadbeef;
    CHECK(WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, 1, title, sizeof title - 2, text, sizeof text - 2, MB_YESNO, 5, &r, TRUE) && r == IDYES);
    r = 0xdeadbeef;
    CHECK(WTSSendMessageA(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, atitle, 5, atext, 4, MB_OKCANCEL, 0, &r, TRUE) && r == IDOK);
    r = 0xdeadbeef;   /* without waiting: shown on a thread of its own */
    CHECK(WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, title, sizeof title - 2, text, sizeof text - 2, MB_OK, 0, &r, FALSE) && r == IDASYNC);
    r = 0xdeadbeef;   /* session 0: no desktop, the time runs out */
    CHECK(WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, 0, title, sizeof title - 2, text, sizeof text - 2, MB_OK, 1, &r, TRUE) && r == IDTIMEOUT);
    r = 0xdeadbeef;   /* no title, no text */
    CHECK(WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, NULL, 0, NULL, 0, MB_OK, 0, &r, TRUE) && r == IDOK);
    SetLastError(0xdeadbeef);
    CHECK(!WTSSendMessageW((HANDLE)(ULONG_PTR)0x4321, WTS_CURRENT_SESSION, title, 10, text, 8, MB_OK, 0, &r, TRUE) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0xdeadbeef);
    CHECK(!WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, 7, title, 10, text, 8, MB_OK, 0, &r, TRUE) && GetLastError() == ERROR_CTX_WINSTATION_NOT_FOUND);
    SetLastError(0xdeadbeef);
    CHECK(!WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, title, 10, text, 8, MB_OK, 0, NULL, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);
    CHECK(!WTSSendMessageA(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, NULL, 5, atext, 4, MB_OK, 0, &r, TRUE) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0xdeadbeef);   /* an unknown MB_TYPEMASK value: MessageBox's error */
    CHECK(!WTSSendMessageW(WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, title, 10, text, 8, 0xF, 0, &r, TRUE) && GetLastError() == ERROR_INVALID_MSGBOX_STYLE);
    Sleep(200);   /* the asynchronous box's thread */
    printf(fails ? "WTSAPI SEND FAILED (%d)\n" : "WTSAPI SEND OK\n", fails);
    return fails != 0;
}
int main(int argc, char **argv)
{
    int nobus = argc > 1 && !strcmp(argv[1], "nobus");
    if (argc > 1 && !strcmp(argv[1], "send")) return test_send();
    make_windows();
    test_params();
    CHECK(WTSRegisterSessionNotification(wins[0], NOTIFY_FOR_THIS_SESSION));
    CHECK(WTSRegisterSessionNotificationEx(WTS_CURRENT_SERVER_HANDLE, wins[1], NOTIFY_FOR_ALL_SESSIONS));
    CHECK(WTSRegisterSessionNotification(wins[1], NOTIFY_FOR_ALL_SESSIONS));   /* twice: two unregistrations */
    if (argc > 1 && !strcmp(argv[1], "locked")) {   /* bug: only a lock counted as the first change, so this unlock was lost */
        DWORD end = GetTickCount() + 5000;
        while (ngot[0] < 1 && (LONG)(end - GetTickCount()) > 0) pump(20);
        pump(300);
        CHECK(ngot[0] == 1 && got[0][0] == WTS_SESSION_UNLOCK);
        CHECK(ngot[1] == 1 && got[1][0] == WTS_SESSION_UNLOCK);
        printf(fails ? "WTSAPI LOCKED FAILED (%d)\n" : "WTSAPI LOCKED OK\n", fails);
        return fails != 0;
    }
    if (nobus) {
        pump(1500);
        CHECK(ngot[0] == 0 && ngot[1] == 0);
        CHECK(WTSUnRegisterSessionNotification(wins[0]));
        printf(fails ? "WTSAPI NOBUS FAILED (%d)\n" : "WTSAPI NOBUS OK\n", fails);
        return fails != 0;
    }
    /* round 1: lock (the hint and the Lock signal are one change), unlock, console disconnect and connect */
    DWORD end = GetTickCount() + 5000;
    while ((ngot[0] < 4 || ngot[1] < 4) && (LONG)(end - GetTickCount()) > 0) pump(20);
    static const WPARAM want[] = { WTS_SESSION_LOCK, WTS_SESSION_UNLOCK, WTS_CONSOLE_DISCONNECT, WTS_CONSOLE_CONNECT };
    for (int k = 0; k < 2; k++) {
        CHECK(ngot[k] == 4);
        for (int i = 0; i < 4 && i < ngot[k]; i++) CHECK(got[k][i] == want[i] && lps[k][i] == (LPARAM)WTSGetActiveConsoleSessionId());
    }
    /* round 2 (at 3 s): the second window is unregistered (both of its registrations) */
    CHECK(WTSUnRegisterSessionNotification(wins[1]));
    CHECK(WTSUnRegisterSessionNotificationEx(WTS_CURRENT_SERVER_HANDLE, wins[1]));
    end = GetTickCount() + 6000;
    while (ngot[0] < 6 && (LONG)(end - GetTickCount()) > 0) pump(20);
    pump(300);
    CHECK(ngot[0] == 6 && got[0][4] == WTS_SESSION_LOCK && got[0][5] == WTS_SESSION_UNLOCK);
    CHECK(ngot[1] == 4);
    CHECK(WTSUnRegisterSessionNotification(wins[0]));
    printf(fails ? "WTSAPI FAILED (%d)\n" : "WTSAPI OK\n", fails);
    return fails != 0;
}
