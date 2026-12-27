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
    CHECK(pRoleEx(0) == r1 && pRoleEx(3) == r1);   /* Win11: other revisions answer like V1 */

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

/* Topic 414: expanded wtsapi32 coverage (server handles, /proc process enumeration, sessions ex, user config, virtual channels) */
typedef struct _TT_WTS_PROC_EX_W {
    DWORD SessionId;
    DWORD ProcessId;
    LPWSTR pProcessName;
    PSID pUserSid;
    DWORD NumberOfThreads;
    DWORD HandleCount;
    DWORD PagefileUsage;
    DWORD PeakPagefileUsage;
    DWORD WorkingSetSize;
    DWORD PeakWorkingSetSize;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
} TT_WTS_PROC_EX_W;
typedef struct _TT_WTS_PROC_EX_A {
    DWORD SessionId;
    DWORD ProcessId;
    LPSTR pProcessName;
    PSID pUserSid;
    DWORD NumberOfThreads;
    DWORD HandleCount;
    DWORD PagefileUsage;
    DWORD PeakPagefileUsage;
    DWORD WorkingSetSize;
    DWORD PeakWorkingSetSize;
    LARGE_INTEGER UserTime;
    LARGE_INTEGER KernelTime;
} TT_WTS_PROC_EX_A;
typedef struct _TT_WTS_SESS1_W {
    DWORD ExecEnvId;
    DWORD State;
    DWORD SessionId;
    LPWSTR pSessionName;
    LPWSTR pHostName;
    LPWSTR pUserName;
    LPWSTR pDomainName;
    LPWSTR pFarmName;
} TT_WTS_SESS1_W;
typedef struct _TT_WTS_SESS1_A {
    DWORD ExecEnvId;
    DWORD State;
    DWORD SessionId;
    LPSTR pSessionName;
    LPSTR pHostName;
    LPSTR pUserName;
    LPSTR pDomainName;
    LPSTR pFarmName;
} TT_WTS_SESS1_A;

static void test_wts_expanded(void)
{
    HMODULE wts = LoadLibraryA("wtsapi32.dll");
    CHECK(wts != NULL);
    if (!wts) return;

    typedef HANDLE (WINAPI *open_w_t)(LPWSTR);
    typedef HANDLE (WINAPI *open_a_t)(LPSTR);
    typedef VOID   (WINAPI *close_t)(HANDLE);
    typedef BOOL   (WINAPI *enum_proc_w_t)(HANDLE, DWORD, DWORD, PWTS_PROCESS_INFOW *, DWORD *);
    typedef BOOL   (WINAPI *enum_proc_a_t)(HANDLE, DWORD, DWORD, PWTS_PROCESS_INFOA *, DWORD *);
    typedef BOOL   (WINAPI *enum_procex_w_t)(HANDLE, DWORD *, DWORD, void **, DWORD *);
    typedef BOOL   (WINAPI *enum_procex_a_t)(HANDLE, DWORD *, DWORD, void **, DWORD *);
    typedef BOOL   (WINAPI *enum_sessex_w_t)(HANDLE, DWORD *, DWORD, TT_WTS_SESS1_W **, DWORD *);
    typedef BOOL   (WINAPI *enum_sessex_a_t)(HANDLE, DWORD *, DWORD, TT_WTS_SESS1_A **, DWORD *);
    typedef BOOL   (WINAPI *enum_srv_w_t)(LPWSTR, DWORD, DWORD, PWTS_SERVER_INFOW *, DWORD *);
    typedef BOOL   (WINAPI *enum_srv_a_t)(LPSTR, DWORD, DWORD, PWTS_SERVER_INFOA *, DWORD *);
    typedef BOOL   (WINAPI *free_ex_w_t)(DWORD, PVOID, ULONG);
    typedef BOOL   (WINAPI *free_ex_a_t)(DWORD, PVOID, ULONG);
    typedef BOOL   (WINAPI *term_t)(HANDLE, DWORD, DWORD);
    typedef BOOL   (WINAPI *disc_t)(HANDLE, DWORD, BOOL);
    typedef BOOL   (WINAPI *conn_w_t)(ULONG, ULONG, PWSTR, BOOL);
    typedef BOOL   (WINAPI *conn_a_t)(ULONG, ULONG, PSTR, BOOL);
    typedef BOOL   (WINAPI *child_t)(BOOL);
    typedef BOOL   (WINAPI *wait_ev_t)(HANDLE, DWORD, DWORD *);
    typedef BOOL   (WINAPI *set_si_w_t)(HANDLE, DWORD, int, void *, DWORD);
    typedef BOOL   (WINAPI *qcfg_w_t)(LPWSTR, LPWSTR, DWORD, LPWSTR *, DWORD *);
    typedef BOOL   (WINAPI *qcfg_a_t)(LPSTR, LPSTR, DWORD, LPSTR *, DWORD *);
    typedef BOOL   (WINAPI *scfg_w_t)(LPWSTR, LPWSTR, DWORD, LPWSTR, DWORD);
    typedef BOOL   (WINAPI *scfg_a_t)(LPSTR, LPSTR, DWORD, LPSTR, DWORD);
    typedef HANDLE (WINAPI *vc_open_t)(HANDLE, DWORD, LPSTR);
    typedef HANDLE (WINAPI *vc_openex_t)(DWORD, LPSTR, DWORD);
    typedef BOOL   (WINAPI *vc_close_t)(HANDLE);
    typedef BOOL   (WINAPI *vc_read_t)(HANDLE, ULONG, PCHAR, ULONG, PULONG);
    typedef BOOL   (WINAPI *vc_write_t)(HANDLE, PCHAR, ULONG, PULONG);
    typedef BOOL   (WINAPI *vc_purge_t)(HANDLE);
    typedef BOOL   (WINAPI *vc_query_t)(HANDLE, DWORD, PVOID *, DWORD *);

    open_w_t       pOpenW      = (open_w_t)(void *)GetProcAddress(wts, "WTSOpenServerW");
    open_a_t       pOpenA      = (open_a_t)(void *)GetProcAddress(wts, "WTSOpenServerA");
    open_w_t       pOpenExW    = (open_w_t)(void *)GetProcAddress(wts, "WTSOpenServerExW");
    open_a_t       pOpenExA    = (open_a_t)(void *)GetProcAddress(wts, "WTSOpenServerExA");
    close_t        pClose      = (close_t)(void *)GetProcAddress(wts, "WTSCloseServer");
    enum_proc_w_t  pEnumProcW  = (enum_proc_w_t)(void *)GetProcAddress(wts, "WTSEnumerateProcessesW");
    enum_proc_a_t  pEnumProcA  = (enum_proc_a_t)(void *)GetProcAddress(wts, "WTSEnumerateProcessesA");
    enum_procex_w_t pEnumProcExW = (enum_procex_w_t)(void *)GetProcAddress(wts, "WTSEnumerateProcessesExW");
    enum_procex_a_t pEnumProcExA = (enum_procex_a_t)(void *)GetProcAddress(wts, "WTSEnumerateProcessesExA");
    enum_sessex_w_t pEnumSessExW = (enum_sessex_w_t)(void *)GetProcAddress(wts, "WTSEnumerateSessionsExW");
    enum_sessex_a_t pEnumSessExA = (enum_sessex_a_t)(void *)GetProcAddress(wts, "WTSEnumerateSessionsExA");
    enum_srv_w_t   pEnumSrvW   = (enum_srv_w_t)(void *)GetProcAddress(wts, "WTSEnumerateServersW");
    enum_srv_a_t   pEnumSrvA   = (enum_srv_a_t)(void *)GetProcAddress(wts, "WTSEnumerateServersA");
    free_ex_w_t    pFreeExW    = (free_ex_w_t)(void *)GetProcAddress(wts, "WTSFreeMemoryExW");
    free_ex_a_t    pFreeExA    = (free_ex_a_t)(void *)GetProcAddress(wts, "WTSFreeMemoryExA");
    term_t         pTerm       = (term_t)(void *)GetProcAddress(wts, "WTSTerminateProcess");
    disc_t         pDisc       = (disc_t)(void *)GetProcAddress(wts, "WTSDisconnectSession");
    disc_t         pLogoff     = (disc_t)(void *)GetProcAddress(wts, "WTSLogoffSession");
    conn_w_t       pConnW      = (conn_w_t)(void *)GetProcAddress(wts, "WTSConnectSessionW");
    conn_a_t       pConnA      = (conn_a_t)(void *)GetProcAddress(wts, "WTSConnectSessionA");
    child_t        pChild      = (child_t)(void *)GetProcAddress(wts, "WTSEnableChildSessions");
    wait_ev_t      pWaitEv     = (wait_ev_t)(void *)GetProcAddress(wts, "WTSWaitSystemEvent");
    set_si_w_t     pSetSiW     = (set_si_w_t)(void *)GetProcAddress(wts, "WTSSetSessionInformationW");
    qcfg_w_t       pQCfgW      = (qcfg_w_t)(void *)GetProcAddress(wts, "WTSQueryUserConfigW");
    qcfg_a_t       pQCfgA      = (qcfg_a_t)(void *)GetProcAddress(wts, "WTSQueryUserConfigA");
    scfg_w_t       pSCfgW      = (scfg_w_t)(void *)GetProcAddress(wts, "WTSSetUserConfigW");
    scfg_a_t       pSCfgA      = (scfg_a_t)(void *)GetProcAddress(wts, "WTSSetUserConfigA");
    vc_open_t      pVcOpen     = (vc_open_t)(void *)GetProcAddress(wts, "WTSVirtualChannelOpen");
    vc_openex_t    pVcOpenEx   = (vc_openex_t)(void *)GetProcAddress(wts, "WTSVirtualChannelOpenEx");
    vc_close_t     pVcClose    = (vc_close_t)(void *)GetProcAddress(wts, "WTSVirtualChannelClose");
    vc_read_t      pVcRead     = (vc_read_t)(void *)GetProcAddress(wts, "WTSVirtualChannelRead");
    vc_write_t     pVcWrite    = (vc_write_t)(void *)GetProcAddress(wts, "WTSVirtualChannelWrite");
    vc_purge_t     pVcPurgeIn  = (vc_purge_t)(void *)GetProcAddress(wts, "WTSVirtualChannelPurgeInput");
    vc_purge_t     pVcPurgeOut = (vc_purge_t)(void *)GetProcAddress(wts, "WTSVirtualChannelPurgeOutput");
    vc_query_t     pVcQuery    = (vc_query_t)(void *)GetProcAddress(wts, "WTSVirtualChannelQuery");

    CHECK(pOpenW && pOpenA && pOpenExW && pOpenExA && pClose);
    CHECK(pEnumProcW && pEnumProcA && pEnumProcExW && pEnumProcExA);
    CHECK(pEnumSessExW && pEnumSessExA && pEnumSrvW && pEnumSrvA && pFreeExW && pFreeExA);
    CHECK(pTerm && pDisc && pLogoff && pConnW && pConnA && pChild && pWaitEv && pSetSiW);
    CHECK(pQCfgW && pQCfgA && pSCfgW && pSCfgA);
    CHECK(pVcOpen && pVcOpenEx && pVcClose && pVcRead && pVcWrite && pVcPurgeIn && pVcPurgeOut && pVcQuery);
    if (!pOpenW || !pEnumProcW || !pEnumProcExW || !pFreeExW) return;

    /* Server handle table */
    WCHAR compW[64] = { 0 }; DWORD cn = 64;
    CHECK(GetComputerNameW(compW, &cn));
    HANDLE hNull = pOpenW(NULL);
    HANDLE hDot = pOpenW(L".");
    HANDLE hLocal = pOpenExW(compW);
    HANDLE hAnsi = pOpenA("localhost");
    HANDLE hExA = pOpenExA(".");
    CHECK(hNull && hDot && hLocal && hAnsi && hExA);
    CHECK(hNull != hDot && hDot != hLocal);
    SetLastError(0);
    CHECK(pOpenW(L"nonexistent-remote-server.invalid") == NULL && GetLastError() == RPC_S_SERVER_UNAVAILABLE);
    SetLastError(0);
    CHECK(pOpenExA("nonexistent-remote-server.invalid") == NULL && GetLastError() == RPC_S_SERVER_UNAVAILABLE);

    /* QuerySessionInformation using an opened server handle + WTSWinStationName(6) & WTSIsRemoteSession(29) */
    LPWSTR qbuf = NULL; DWORD qbytes = 0;
    CHECK(WTSQuerySessionInformationW(hDot, WTS_CURRENT_SESSION, WTSWinStationName, &qbuf, &qbytes) && qbuf && !wcscmp(qbuf, L"Console"));
    WTSFreeMemory(qbuf);
    qbuf = NULL; qbytes = 0;
    CHECK(WTSQuerySessionInformationW(hDot, WTS_CURRENT_SESSION, WTSIsRemoteSession, &qbuf, &qbytes) && qbuf && qbytes == 1 && *(BYTE *)qbuf == 0);
    WTSFreeMemory(qbuf);

    /* Close hDot and verify it is rejected afterwards */
    pClose(hDot);
    pClose(WTS_CURRENT_SERVER_HANDLE);   /* safe no-op */
    SetLastError(0);
    CHECK(!WTSQuerySessionInformationW(hDot, WTS_CURRENT_SESSION, WTSWinStationName, &qbuf, &qbytes) && GetLastError() == ERROR_INVALID_HANDLE);

    /* Current user SID from process token for comparison */
    HANDLE hTok = NULL;
    BYTE tokBuf[256] = { 0 }; DWORD tokLen = 0;
    PSID mySid = NULL;
    if (OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &hTok)) {
        if (GetTokenInformation(hTok, TokenUser, tokBuf, sizeof tokBuf, &tokLen))
            mySid = ((TOKEN_USER *)tokBuf)->User.Sid;
        CloseHandle(hTok);
    }
    CHECK(mySid && IsValidSid(mySid));
    DWORD myPid = GetCurrentProcessId();

    /* WTSEnumerateProcessesW / A (level 0) */
    PWTS_PROCESS_INFOW procsW = NULL; DWORD nProcs = 0;
    CHECK(pEnumProcW(hLocal, 0, 1, &procsW, &nProcs) && procsW && nProcs > 0);
    int foundW = 0;
    for (DWORD i = 0; i < nProcs; i++) {
        if (procsW[i].ProcessId == myPid) {
            foundW = 1;
            CHECK(procsW[i].pProcessName && procsW[i].pProcessName[0] != 0);
            CHECK(procsW[i].pUserSid && IsValidSid(procsW[i].pUserSid));
            if (mySid) CHECK(EqualSid(procsW[i].pUserSid, mySid));
            CHECK(procsW[i].SessionId == 1);
        }
    }
    CHECK(foundW);
    WTSFreeMemory(procsW);

    PWTS_PROCESS_INFOA procsA = NULL; DWORD nProcsA = 0;
    CHECK(pEnumProcA(WTS_CURRENT_SERVER_HANDLE, 0, 1, &procsA, &nProcsA) && procsA && nProcsA > 0);
    int foundA = 0;
    for (DWORD i = 0; i < nProcsA; i++)
        if (procsA[i].ProcessId == myPid && procsA[i].pProcessName && procsA[i].pProcessName[0]) foundA = 1;
    CHECK(foundA);
    WTSFreeMemory(procsA);

    /* WTSQuerySessionInformation on session 0 (L3) */
    qbuf = NULL; qbytes = 0;
    CHECK(WTSQuerySessionInformationW(hLocal, 0, WTSWinStationName, &qbuf, &qbytes) && qbuf && !wcscmp(qbuf, L"Services"));
    WTSFreeMemory(qbuf);

    /* H2: WTSFreeMemoryEx mismatched class, double-free, and foreign pointer safety */
    int wts_local_dummy = 0;
    SetLastError(0);
    CHECK(!pFreeExW(1, &wts_local_dummy, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    WTSFreeMemory(&wts_local_dummy); /* foreign pointer safely ignored, no SIGABRT */

    /* WTSEnumerateProcessesExW / A (level 1 with threads, memory, handle stats) */
    DWORD level = 1; void *exRaw = NULL; DWORD nEx = 0;
    CHECK(pEnumProcExW(hLocal, &level, WTS_CURRENT_SESSION, &exRaw, &nEx) && exRaw && nEx > 0);
    TT_WTS_PROC_EX_W *exW = (TT_WTS_PROC_EX_W *)exRaw;
    int foundExW = 0;
    for (DWORD i = 0; i < nEx; i++) {
        if (exW[i].ProcessId == myPid) {
            foundExW = 1;
            CHECK(exW[i].NumberOfThreads >= 1);
            CHECK(exW[i].WorkingSetSize > 0);
            CHECK(exW[i].PeakWorkingSetSize >= exW[i].WorkingSetSize);
            CHECK(exW[i].PagefileUsage > 0);
            CHECK(exW[i].HandleCount > 0);
            CHECK(exW[i].pUserSid && IsValidSid(exW[i].pUserSid));
            if (mySid) CHECK(EqualSid(exW[i].pUserSid, mySid));
        }
    }
    CHECK(foundExW);
    /* Wrong WTS_TYPE_CLASS rejected, allocation stays live until freed with matching class */
    SetLastError(0);
    CHECK(!pFreeExW(0 /* WTSTypeProcessInfoLevel0 */, exRaw, nEx) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(pFreeExW(1 /* WTSTypeProcessInfoLevel1 */, exRaw, nEx));
    /* Double-free rejected safely */
    SetLastError(0);
    CHECK(!pFreeExW(1, exRaw, nEx) && GetLastError() == ERROR_INVALID_PARAMETER);
    WTSFreeMemory(exRaw);

    level = 1; exRaw = NULL; nEx = 0;
    CHECK(pEnumProcExA(hAnsi, &level, WTS_ANY_SESSION, &exRaw, &nEx) && exRaw && nEx > 0);
    TT_WTS_PROC_EX_A *exA = (TT_WTS_PROC_EX_A *)exRaw;
    int foundExA = 0;
    for (DWORD i = 0; i < nEx; i++)
        if (exA[i].ProcessId == myPid && exA[i].NumberOfThreads >= 1 && exA[i].WorkingSetSize > 0) foundExA = 1;
    CHECK(foundExA);
    CHECK(pFreeExA(1, exRaw, nEx));

    /* Invalid level / bad handle */
    level = 2;
    SetLastError(0);
    CHECK(!pEnumProcExW(hLocal, &level, WTS_ANY_SESSION, &exRaw, &nEx) && GetLastError() == ERROR_INVALID_PARAMETER);
    CHECK(!pFreeExW(0, NULL, 0));
    SetLastError(0);
    CHECK(!pFreeExW(99, NULL, 0) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* WTSEnumerateSessionsExW / A */
    level = 1; TT_WTS_SESS1_W *s1W = NULL; DWORD ns = 0;
    CHECK(pEnumSessExW(hLocal, &level, 0, &s1W, &ns) && s1W && ns == 2);
    CHECK(s1W[0].SessionId == 0 && s1W[0].State == WTSDisconnected && !wcscmp(s1W[0].pSessionName, L"Services"));
    CHECK(s1W[1].SessionId == 1 && s1W[1].State == WTSActive && !wcscmp(s1W[1].pSessionName, L"Console"));
    CHECK(s1W[1].pUserName && s1W[1].pUserName[0] && s1W[1].pDomainName && s1W[1].pDomainName[0]);
    CHECK(pFreeExW(2 /* WTSTypeSessionInfoLevel1 */, s1W, ns));

    level = 1; TT_WTS_SESS1_A *s1A = NULL; ns = 0;
    CHECK(pEnumSessExA(hExA, &level, 0, &s1A, &ns) && s1A && ns == 2 && !strcmp(s1A[1].pSessionName, "Console"));
    CHECK(pFreeExA(2, s1A, ns));

    /* WTSEnumerateServersW / A */
    PWTS_SERVER_INFOW srvsW = NULL; DWORD nsrv = 0;
    CHECK(pEnumSrvW(NULL, 0, 1, &srvsW, &nsrv) && srvsW && nsrv == 1 && !wcscmp(srvsW[0].pServerName, compW));
    WTSFreeMemory(srvsW);
    PWTS_SERVER_INFOA srvsA = NULL; nsrv = 0;
    CHECK(pEnumSrvA(NULL, 0, 1, &srvsA, &nsrv) && srvsA && nsrv == 1 && srvsA[0].pServerName && srvsA[0].pServerName[0]);
    WTSFreeMemory(srvsA);

    /* WTSTerminateProcess safety (H1): PID 0 & PID 1 denied, non-existent PID invalid, invalid handle denied */
    SetLastError(0);
    CHECK(!pTerm(WTS_CURRENT_SERVER_HANDLE, 0, 1) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    CHECK(!pTerm(WTS_CURRENT_SERVER_HANDLE, 1, 1) && GetLastError() == ERROR_ACCESS_DENIED);
    SetLastError(0);
    CHECK(!pTerm(WTS_CURRENT_SERVER_HANDLE, 0x3FFFFFFF, 1) && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(!pTerm(hDot, myPid, 1) && GetLastError() == ERROR_INVALID_HANDLE);

    /* Session control & wait event */
    CHECK(pChild(TRUE) && pChild(FALSE));
    DWORD evFlags = 0xdeadbeef;
    CHECK(pWaitEv(hLocal, WTS_EVENT_FLUSH, &evFlags) && evFlags == 0);
    SetLastError(0);
    CHECK(!pWaitEv(hDot, WTS_EVENT_FLUSH, &evFlags) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0);
    CHECK(!pDisc(hLocal, 99, FALSE) && GetLastError() == ERROR_CTX_WINSTATION_NOT_FOUND);
    SetLastError(0);
    CHECK(!pDisc(hLocal, 1, FALSE) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0);
    CHECK(!pLogoff(hLocal, 1, FALSE) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0);
    CHECK(!pConnW(1, 1, L"", FALSE) && GetLastError() == ERROR_NOT_SUPPORTED);
    SetLastError(0);
    CHECK(!pConnA(99, 1, "", FALSE) && GetLastError() == ERROR_CTX_WINSTATION_NOT_FOUND);
    SetLastError(0);
    CHECK(!pSetSiW(hLocal, 1, 5, (void *)L"x", 4) && GetLastError() == ERROR_NOT_SUPPORTED);

    /* WTSQueryUserConfig / WTSSetUserConfig round-trip (H4: TCHAR length semantics on W) */
    LPWSTR cfgW = NULL; DWORD cfgBytes = 0;
    CHECK(pQCfgW(NULL, L"testuser414", WTSUserConfigfAllowLogonTerminalServer, &cfgW, &cfgBytes) && cfgW && cfgBytes == 4 && *(DWORD *)cfgW == 1);
    WTSFreeMemory(cfgW);
    DWORD idleVal = 900;
    CHECK(pSCfgW(NULL, L"testuser414", WTSUserConfigTimeoutSettingsIdle, (LPWSTR)&idleVal, sizeof idleVal));
    /* Pass TCHAR (WCHAR) count per MSDN: wcslen(L"notepad.exe") + 1 == 12, must NOT truncate to 6 chars */
    CHECK(pSCfgW(NULL, L"testuser414", WTSUserConfigInitialProgram, L"notepad.exe", (DWORD)(wcslen(L"notepad.exe") + 1)));
    cfgW = NULL; cfgBytes = 0;
    CHECK(pQCfgW(NULL, L"testuser414", WTSUserConfigTimeoutSettingsIdle, &cfgW, &cfgBytes) && cfgW && *(DWORD *)cfgW == 900);
    WTSFreeMemory(cfgW);
    cfgW = NULL; cfgBytes = 0;
    CHECK(pQCfgW(NULL, L"testuser414", WTSUserConfigInitialProgram, &cfgW, &cfgBytes) && cfgW && !wcscmp(cfgW, L"notepad.exe"));
    WTSFreeMemory(cfgW);
    LPSTR cfgA = NULL; cfgBytes = 0;
    CHECK(pQCfgA(NULL, "testuser414", WTSUserConfigInitialProgram, &cfgA, &cfgBytes) && cfgA && !strcmp(cfgA, "notepad.exe"));
    WTSFreeMemory(cfgA);
    CHECK(pSCfgA(NULL, "testuser414", WTSUserConfigWorkingDirectory, "C:\\work", 8));
    cfgW = NULL; cfgBytes = 0;
    CHECK(pQCfgW(NULL, L"testuser414", WTSUserConfigWorkingDirectory, &cfgW, &cfgBytes) && cfgW && !wcscmp(cfgW, L"C:\\work"));
    WTSFreeMemory(cfgW);
    SetLastError(0);
    CHECK(!pSCfgW(NULL, L"invalid_cls_user", 99, (LPWSTR)&idleVal, sizeof idleVal) && GetLastError() == ERROR_INVALID_PARAMETER);

    /* Virtual channel APIs on non-RDP local console session */
    SetLastError(0);
    CHECK(pVcOpen(hLocal, WTS_CURRENT_SESSION, "TESTCH") == NULL && GetLastError() == 1);   /* CONST-47: recorded with NULL, the next line */
    SetLastError(0);
    CHECK(pVcOpen(NULL, WTS_CURRENT_SESSION, "TESTCH") == NULL && GetLastError() == 1);   /* CONST-47: sweep261, q1440.console.WTSVirtualChannelOpen */
    SetLastError(0);
    CHECK(pVcOpen(NULL, 9999, "TESTCH") == NULL && GetLastError() == 2);   /* CONST-47: ...session_9999 */
    SetLastError(0);
    CHECK(pVcOpen(hLocal, WTS_CURRENT_SESSION, "TOOLONGNAME") == NULL && GetLastError() == ERROR_INVALID_PARAMETER);
    SetLastError(0);
    CHECK(pVcOpenEx(WTS_CURRENT_SESSION, "TESTCH", 0) == NULL && GetLastError() == 1);   /* CONST-47 */
    ULONG ioN = 99; char vcBuf[8] = { 0 }; void *vcQ = NULL; DWORD vcQB = 99;
    SetLastError(0); CHECK(!pVcClose((HANDLE)(ULONG_PTR)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(!pVcRead((HANDLE)(ULONG_PTR)0x1234, 0, vcBuf, sizeof vcBuf, &ioN) && GetLastError() == ERROR_INVALID_HANDLE && ioN == 0);
    SetLastError(0); CHECK(!pVcWrite((HANDLE)(ULONG_PTR)0x1234, vcBuf, 4, &ioN) && GetLastError() == ERROR_INVALID_HANDLE && ioN == 0);
    SetLastError(0); CHECK(!pVcPurgeIn((HANDLE)(ULONG_PTR)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(!pVcPurgeOut((HANDLE)(ULONG_PTR)0x1234) && GetLastError() == ERROR_INVALID_HANDLE);
    SetLastError(0); CHECK(!pVcQuery((HANDLE)(ULONG_PTR)0x1234, 0, &vcQ, &vcQB) && GetLastError() == ERROR_INVALID_HANDLE && vcQ == NULL && vcQB == 0);

    pClose(hNull); pClose(hLocal); pClose(hAnsi); pClose(hExA);
}

/* WTSSendMessageW/A (AION 2 imports WTSSendMessageW: bug, the missing export) */
static int test_send(void)
{
    test_power();
    test_wts_expanded();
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
