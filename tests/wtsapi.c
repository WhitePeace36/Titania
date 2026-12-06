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
/* Topic 390: PowerDeterminePlatformRole{,Ex} & PowerRead{AC,DC}Value{,Index} */
static void test_power(void)
{
    HMODULE pp = LoadLibraryA("powrprof.dll");
    CHECK(pp != NULL);
    if (!pp) return;
    typedef int (WINAPI *role_fn)(void);
    typedef int (WINAPI *role_ex_fn)(ULONG);
    typedef DWORD (WINAPI *active_fn)(HKEY, GUID **);
    typedef DWORD (WINAPI *read_val_fn)(HKEY, const GUID *, const GUID *, const GUID *, PULONG, LPBYTE, LPDWORD);
    typedef DWORD (WINAPI *read_idx_fn)(HKEY, const GUID *, const GUID *, const GUID *, LPDWORD);

    role_fn pRole = (role_fn)(void *)GetProcAddress(pp, "PowerDeterminePlatformRole");
    role_ex_fn pRoleEx = (role_ex_fn)(void *)GetProcAddress(pp, "PowerDeterminePlatformRoleEx");
    active_fn pActive = (active_fn)(void *)GetProcAddress(pp, "PowerGetActiveScheme");
    read_val_fn pReadAC = (read_val_fn)(void *)GetProcAddress(pp, "PowerReadACValue");
    read_val_fn pReadDC = (read_val_fn)(void *)GetProcAddress(pp, "PowerReadDCValue");
    read_idx_fn pReadACIdx = (read_idx_fn)(void *)GetProcAddress(pp, "PowerReadACValueIndex");
    read_idx_fn pReadDCIdx = (read_idx_fn)(void *)GetProcAddress(pp, "PowerReadDCValueIndex");
    CHECK(pRole && pRoleEx && pActive && pReadAC && pReadDC && pReadACIdx && pReadDCIdx);
    if (!pRole || !pRoleEx || !pActive || !pReadAC || !pReadDC || !pReadACIdx || !pReadDCIdx) return;

    int r1 = pRole();
    int r1_ex = pRoleEx(1);
    int r2_ex = pRoleEx(2);
    CHECK(r1 >= 1 && r1 <= 7);
    CHECK(r1 == r1_ex);
    CHECK(r2_ex >= 1 && r2_ex <= 8);
    CHECK(r2_ex == 8 ? r1 == 2 : r1 == r2_ex);
    CHECK(pRoleEx(0) == 0 && pRoleEx(3) == 0);

    GUID *active = NULL;
    CHECK(pActive(NULL, &active) == ERROR_SUCCESS && active != NULL);
    if (active) LocalFree(active);

    static const GUID g_high_perf = { 0x8c5e7fda, 0xe8bf, 0x4a96, { 0x9a, 0x85, 0xa6, 0xe2, 0x3a, 0x8c, 0x63, 0x5c } };
    static const GUID g_saver     = { 0xa1841308, 0x3541, 0x4fab, { 0xbc, 0x81, 0xf7, 0x15, 0x56, 0xf2, 0x0b, 0x4a } };
    static const GUID g_unknown   = { 0x11111111, 0x2222, 0x3333, { 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb } };
    static const GUID sub_video   = { 0x7516b95f, 0xf776, 0x4464, { 0x8c, 0x53, 0x06, 0x16, 0x7f, 0x40, 0xcc, 0x99 } };
    static const GUID sub_sleep   = { 0x238c9fa8, 0x0aad, 0x41ed, { 0x83, 0xf4, 0x97, 0xbe, 0x24, 0x2c, 0x8f, 0x20 } };
    static const GUID sub_proc    = { 0x54533251, 0x82be, 0x4824, { 0x96, 0xc1, 0x47, 0xb6, 0x0b, 0x74, 0x0d, 0x00 } };
    static const GUID set_disp    = { 0x3c0bc021, 0xc8a8, 0x4e07, { 0xa9, 0x73, 0x6b, 0x14, 0xcb, 0xcb, 0x2b, 0x7e } };
    static const GUID set_sleep   = { 0x29f6c1db, 0x86da, 0x48c5, { 0x9f, 0xdb, 0xf2, 0xb6, 0x7b, 0x1f, 0x44, 0xda } };
    static const GUID set_cpumax  = { 0xbc5038f7, 0x23e0, 0x4960, { 0x96, 0xda, 0x33, 0xab, 0xaf, 0x59, 0x35, 0xec } };

    DWORD val = 0;
    CHECK(pReadACIdx(NULL, NULL, &sub_video, &set_disp, &val) == ERROR_SUCCESS && val == 600);
    CHECK(pReadDCIdx(NULL, NULL, &sub_video, &set_disp, &val) == ERROR_SUCCESS && val == 300);
    CHECK(pReadACIdx(NULL, NULL, NULL, &set_sleep, &val) == ERROR_SUCCESS && val == 1800);
    CHECK(pReadACIdx(NULL, &g_high_perf, &sub_sleep, &set_sleep, &val) == ERROR_SUCCESS && val == 0);
    CHECK(pReadDCIdx(NULL, &g_saver, &sub_proc, &set_cpumax, &val) == ERROR_SUCCESS && val == 70);
    /* Errors: unknown setting, mismatched subgroup, unknown scheme, invalid params */
    CHECK(pReadACIdx(NULL, NULL, &sub_video, &g_unknown, &val) == ERROR_FILE_NOT_FOUND);
    CHECK(pReadACIdx(NULL, NULL, &sub_sleep, &set_disp, &val) == ERROR_FILE_NOT_FOUND);
    CHECK(pReadACIdx(NULL, &g_unknown, &sub_video, &set_disp, &val) == ERROR_FILE_NOT_FOUND);
    CHECK(pReadACIdx((HKEY)(ULONG_PTR)1, NULL, &sub_video, &set_disp, &val) == ERROR_INVALID_PARAMETER);
    CHECK(pReadACIdx(NULL, NULL, &sub_video, NULL, &val) == ERROR_INVALID_PARAMETER);
    CHECK(pReadACIdx(NULL, NULL, &sub_video, &set_disp, NULL) == ERROR_INVALID_PARAMETER);

    /* PowerReadACValue / PowerReadDCValue: REG_DWORD, size query, ERROR_MORE_DATA, full read */
    ULONG type = 0; DWORD sz = 0; DWORD dv = 0;
    CHECK(pReadDC(NULL, NULL, &sub_video, &set_disp, &type, NULL, &sz) == ERROR_SUCCESS && type == REG_DWORD && sz == sizeof(DWORD));
    sz = 2; type = 0;
    CHECK(pReadDC(NULL, NULL, &sub_video, &set_disp, &type, (BYTE *)&dv, &sz) == ERROR_MORE_DATA && type == REG_DWORD && sz == sizeof(DWORD));
    sz = sizeof(DWORD); type = 0; dv = 0xdeadbeef;
    CHECK(pReadDC(NULL, NULL, &sub_video, &set_disp, &type, (BYTE *)&dv, &sz) == ERROR_SUCCESS && type == REG_DWORD && sz == sizeof(DWORD) && dv == 300);
    sz = sizeof(DWORD); type = 0; dv = 0xdeadbeef;
    CHECK(pReadAC(NULL, NULL, &sub_video, &set_disp, &type, (BYTE *)&dv, &sz) == ERROR_SUCCESS && type == REG_DWORD && sz == sizeof(DWORD) && dv == 600);
    sz = sizeof(DWORD);
    CHECK(pReadDC(NULL, NULL, &sub_video, &g_unknown, &type, (BYTE *)&dv, &sz) == ERROR_FILE_NOT_FOUND);
    CHECK(pReadDC(NULL, NULL, &sub_video, &set_disp, &type, (BYTE *)&dv, NULL) == ERROR_INVALID_PARAMETER);
}

/* WTSSendMessageW/A (AION 2 imports WTSSendMessageW: bug, the missing export) */
static int test_send(void)
{
    test_power();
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
