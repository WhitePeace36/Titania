/*
 * sweep146_oracle.c - suite "q1440reg3": registry files on a full volume and saved through odd handles (questions 129, 117, 106),
 * services (95, 122, 128), LockFileEx whose handle is closed (130), system services that do not exist (101).
 * The volume and the hive helpers are those of sweep133_oracle.c. Frame and output: see q1440.h.
 */
#define main main_133
#define groups groups_133
#include "sweep133_oracle.c"
#undef main
#undef groups
#include <winsvc.h>
#include <aclapi.h>
#include <winternl.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#endif

typedef NTS (NTAPI *save_t)(HKEY, HANDLE);
static HKEY src_key(int kb)
{
    static BYTE d[4000];
    HKEY k;
    int i;
    RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\Q1440sv", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL);
    for (i = 0; i < kb / 4; i++) { WCHAR n[8]; _snwprintf(n, 8, L"v%d", i); RegSetValueExW(k, n, 0, REG_BINARY, d, sizeof d); }
    return k;
}
static const char *head(const WCHAR *f, LONGLONG at)
{
    static char o[2][24]; static int w;
    char b[5] = "";
    DWORD n = 0;
    LARGE_INTEGER p;
    HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL);
    w ^= 1;
    p.QuadPart = at;
    if (h != INVALID_HANDLE_VALUE) { SetFilePointerEx(h, p, NULL, FILE_BEGIN); ReadFile(h, b, 4, &n, NULL); CloseHandle(h); }
    strcpy(o[w], n < 4 ? "short" : !memcmp(b, "regf", 4) ? "regf" : b[0] ? "other" : "zeros");
    return o[w];
}
static void grp_save(int arg)
{
    static const char *const n[] = { "normal", "overlapped_handle", "file_position_100", "larger_file_there_already", "handle_without_write", "handle_append_only", "directory_handle", "event_handle", "null_handle", "no_buffering_handle", "key_without_KEY_READ" };
    save_t sv = GET(g_nt, "NtSaveKey");
    PF(NTS, (NTAPI *sx))(HKEY, HANDLE, ULONG) = GET(g_nt, "NtSaveKeyEx");
    HKEY k;
    int i;
    (void)arg;
    privilege(L"SeBackupPrivilege"); privilege(L"SeRestorePrivilege");
    k = src_key(0);
    for (i = 0; i < 11; i++) {
        WCHAR f[MAX_PATH];
        HANDLE h;
        HKEY u = k;
        LARGE_INTEGER p;
        if (!CASE("NtSaveKey.%s", n[i])) continue;
        path_in(f, L"sv.hiv");
        DeleteFileW(f);
        if (i == 3) CloseHandle(mk(f, 0x9000));
        h = i == 6 ? CreateFileW(g_dir, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL) : i == 7 ? CreateEventW(NULL, TRUE, FALSE, NULL) : i == 8 ? NULL
            : CreateFileW(f, i == 4 ? GENERIC_READ : i == 5 ? FILE_APPEND_DATA | SYNCHRONIZE : GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, i == 1 ? FILE_FLAG_OVERLAPPED : i == 9 ? FILE_FLAG_NO_BUFFERING : 0, NULL);
        if (i == 2) SetFilePointer(h, 100, NULL, FILE_BEGIN);
        if (i == 10) RegOpenKeyExW(k, NULL, 0, KEY_SET_VALUE, &u);
        CALL(sv(u, h));
        p.QuadPart = 0;
        SetFilePointerEx(h, p, &p, FILE_CURRENT);
        if (i != 8) CloseHandle(h);
        ROWST("file_size=%lld at_0=%s at_100=%s position_afterwards=%lld", size_of(f), head(f, 0), head(f, 100), i < 6 ? p.QuadPart : 0);
        if (u != k) RegCloseKey(u);
    }
    for (i = 0; i < 6; i++) {
        static const ULONG fl[] = { 0, 1, 2, 4, 3, 8 };
        WCHAR f[MAX_PATH];
        HANDLE h;
        if (!CASE("NtSaveKeyEx.flags_%lu", fl[i])) continue;
        path_in(f, L"sx.hiv");
        h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL);
        CALL(sx(k, h, fl[i]));
        CloseHandle(h);
        ROWST("file_size=%lld", size_of(f));
    }
    if (make_volume()) for (i = 0; i < 4; i++) {
        static const char *const w[] = { "NtSaveKey.full_volume", "RegSaveKeyExW.full_volume", "NtSaveKey.room_for_a_part", "RegSaveKeyExW.room_for_a_part" };
        WCHAR *f = P(1, g_n, L"sv.hiv");
        HANDLE h;
        HKEY b;
        if (!CASE("%s", w[i])) continue;
        b = src_key(400);
        DeleteFileW(f);
        if (i > 1) CloseHandle(mk(P(2, g_n, L"room.bin"), 100 << 10));
        fill(P(3, g_n, L"fill.bin"));
        if (i > 1) DeleteFileW(P(2, g_n, L"room.bin"));
        if (i & 1) { CALL(RegSaveKeyExW(b, f, NULL, REG_LATEST_FORMAT)); ROW("file_afterwards=%lld", size_of(f)); }
        else { h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); CALL(sv(b, h)); CloseHandle(h); ROWST("handle=%d file_afterwards=%lld at_0=%s", h != INVALID_HANDLE_VALUE, size_of(f), head(f, 0)); }
        DeleteFileW(P(3, g_n, L"fill.bin")); DeleteFileW(f);
        RegCloseKey(b);
    }
    RegCloseKey(k);
    RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\Q1440sv");
}

/* the rest of the registry on a full volume, and hives that may not be written */
static void grp_regfull(int arg)
{
    static const char *const n[] = { "RegSetKeySecurity.8_KB", "SetSecurityInfo.8_KB", "RegCopyTreeW", "RegRestoreKeyW", "RegCreateKeyExW.class_of_8_KB", "RegSetKeyValueW.20000_bytes", "RegSetValueExW.REG_SZ_20000_bytes", "RegCreateKeyTransactedW", "RegDeleteTreeW", "RegSetValueExW.shorter_than_before" };
    static BYTE big[20000], dacl[8192];
    WCHAR f[MAX_PATH], *sf;
    HKEY k = NULL, sub, x;
    int i;
    LONG e, last = 0;
    SECURITY_DESCRIPTOR sd;
    ACL *a = (ACL *)dacl;
    BYTE ev[SECURITY_MAX_SID_SIZE];
    DWORD z = sizeof ev;
    (void)arg;
    if (!make_volume()) return;
    privilege(L"SeBackupPrivilege"); privilege(L"SeRestorePrivilege");
    CreateWellKnownSid(WinWorldSid, NULL, ev, &z);
    InitializeAcl(a, sizeof dacl, ACL_REVISION);
    AddAccessAllowedAce(a, ACL_REVISION, KEY_ALL_ACCESS, ev);
    for (i = 0; i < 300; i++) AddAccessAllowedAce(a, ACL_REVISION, (DWORD)i + 1, ev);
    InitializeSecurityDescriptor(&sd, 1); SetSecurityDescriptorDacl(&sd, TRUE, a, FALSE);
    _snwprintf(f, MAX_PATH, L"Q:\\g.hiv");
    sf = P(4, g_dir, L"small.hiv");
    RegUnLoadKeyW(HKEY_USERS, B);
    make_hive(f, 5); make_hive(sf, 6);
    e = RegLoadKeyW(HKEY_USERS, B, f);
    RegOpenKeyExW(HKEY_USERS, B, 0, KEY_ALL_ACCESS | ACCESS_SYSTEM_SECURITY * 0, &k);
    RegCreateKeyExW(k, L"tree", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &sub, NULL); RegSetValueExW(sub, L"b", 0, REG_BINARY, big, 15000); RegCloseKey(sub);
    RegFlushKey(k);
    fill(P(3, g_n, L"fill.bin"));
    for (i = 0; i < 3000 && !last; i++) { WCHAR nm[12]; _snwprintf(nm, 12, L"f%d", i); last = RegSetValueExW(k, nm, 0, REG_BINARY, big, 4000); }
    INFO("start", "load=%ld key=%d first_error=%ld", e, k != NULL, last);
    if (k) for (i = 0; i < 10; i++) {
        if (!CASE("full_volume.%s", n[i])) continue;
        x = NULL;
        switch (i) {
        case 0: RegOpenKeyExW(k, L"s1", 0, KEY_ALL_ACCESS, &x); CALL(RegSetKeySecurity(x, DACL_SECURITY_INFORMATION, &sd)); break;
        case 1: RegOpenKeyExW(k, L"s2", 0, KEY_ALL_ACCESS, &x); CALL(SetSecurityInfo(x, SE_REGISTRY_KEY, DACL_SECURITY_INFORMATION, NULL, NULL, a, NULL)); break;
        case 2: RegCreateKeyExW(k, L"copy", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &x, NULL); CALL(RegCopyTreeW(k, L"tree", x)); break;
        case 3: RegOpenKeyExW(k, L"s3", 0, KEY_ALL_ACCESS, &x); CALL(RegRestoreKeyW(x, sf, REG_FORCE_RESTORE)); break;
        case 4: { static WCHAR cl[4096]; int j; for (j = 0; j < 4090; j++) cl[j] = L'c'; CALL(RegCreateKeyExW(k, L"withclass", 0, cl, 0, KEY_ALL_ACCESS, NULL, &x, NULL)); break; }
        case 5: CALL(RegSetKeyValueW(k, L"s4", L"kv", REG_BINARY, big, sizeof big)); break;
        case 6: CALL(RegSetValueExW(k, L"sz", 0, REG_SZ, big, sizeof big)); break;
        case 7: { HMODULE m = LoadLibraryW(L"ktmw32.dll"); PF(HANDLE, (WINAPI *ct))(void *, void *, DWORD, DWORD, DWORD, DWORD, WCHAR *) = GET(m, "CreateTransaction"); HANDLE t = ct(NULL, NULL, 0, 0, 0, 0, NULL); CALL(RegCreateKeyTransactedW(k, L"tx", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &x, NULL, t, NULL)); CloseHandle(t); break; }
        case 8: CALL(RegDeleteTreeW(k, L"s5")); break;
        case 9: CALL(RegSetValueExW(k, L"f0", 0, REG_BINARY, big, 100)); break;
        }
        ROW(NULL);
        if (x) RegCloseKey(x);
    }
    if (k) RegCloseKey(k);
    DeleteFileW(P(3, g_n, L"fill.bin"));
    RegUnLoadKeyW(HKEY_USERS, B);
    for (i = 0; i < 4; i++) {               /* 117 */
        static const char *const h[] = { "RegLoadKeyW.file_attribute_readonly", "RegLoadAppKeyW.file_attribute_readonly", "NtLoadKeyEx.REG_OPEN_READ_ONLY", "RegLoadKeyW.read_only_volume" };
        PF(NTS, (NTAPI *lk))(OBJECT_ATTRIBUTES *, OBJECT_ATTRIBUTES *, ULONG, HANDLE, HANDLE, ACCESS_MASK, HANDLE *, void *) = GET(g_nt, "NtLoadKeyEx");
        LONG r[8];
        HKEY v = NULL;
        DWORD one = 1;
        int j;
        WCHAR ro[MAX_PATH];
        if (!CASE("read_only.%s", h[i])) continue;
        wcscpy(ro, i == 3 ? f : path_in(ro, L"ro.hiv"));
        if (i != 3) { make_hive(ro, 9); SetFileAttributesW(ro, i < 2 ? FILE_ATTRIBUTE_READONLY : FILE_ATTRIBUTE_NORMAL); }
        else { disk(0); disk(1); Sleep(800); }
        k = NULL;
        for (j = 0; j < 8; j++) r[j] = -1;
        if (i == 0 || i == 3) CALL(RegLoadKeyW(HKEY_USERS, B, ro));
        if (i == 1) CALL(RegLoadAppKeyW(ro, &k, KEY_ALL_ACCESS, 0, 0));
        if (i == 2) {
            UNICODE_STRING a1, a2; OBJECT_ATTRIBUTES o1, o2; WCHAR nt[MAX_PATH + 8];
            _snwprintf(nt, MAX_PATH + 8, L"\\??\\%ls", ro);
            a1.Buffer = (WCHAR *)L"\\Registry\\User\\" B; a1.Length = (USHORT)(wcslen(a1.Buffer) * 2); a1.MaximumLength = a1.Length + 2;
            a2.Buffer = nt; a2.Length = (USHORT)(wcslen(nt) * 2); a2.MaximumLength = a2.Length + 2;
            InitializeObjectAttributes(&o1, &a1, OBJ_CASE_INSENSITIVE, NULL, NULL); InitializeObjectAttributes(&o2, &a2, OBJ_CASE_INSENSITIVE, NULL, NULL);
            CALL(lk(&o1, &o2, 0x2000, NULL, NULL, 0, NULL, NULL));
        }
        if (i != 1) r[0] = RegOpenKeyExW(HKEY_USERS, B, 0, KEY_ALL_ACCESS, &k);
        if (r[0] && i != 1) r[1] = RegOpenKeyExW(HKEY_USERS, B, 0, KEY_READ, &k);
        if (k) {
            r[2] = RegCreateKeyExW(k, L"vol", 0, NULL, REG_OPTION_VOLATILE, KEY_ALL_ACCESS, NULL, &v, NULL);
            if (v) { r[3] = RegSetValueExW(v, L"a", 0, REG_DWORD, (BYTE *)&one, 4); RegCloseKey(v); }
            r[4] = RegSetValueExW(k, L"a", 0, REG_DWORD, (BYTE *)&one, 4);
            r[5] = RegCreateKeyExW(k, L"new", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &v, NULL);
            r[6] = RegDeleteKeyW(k, L"s1"); r[7] = RegFlushKey(k);
            RegCloseKey(k);
        }
        { LONGLONG q = g_ret; RegUnLoadKeyW(HKEY_USERS, B); g_ret = q; }
        ROW("open_all_access=%ld open_read=%ld volatile_key=%ld value_in_it=%ld value=%ld stable_key=%ld delete_key=%ld flush=%ld", r[0], r[1], r[2], r[3], r[4], r[5], r[6], r[7]);
        SetFileAttributesW(ro, FILE_ATTRIBUTE_NORMAL);
    }
    INFO("detach", "%lu", disk(0));
}

/* ==== services ==== */
static WCHAR g_sd[MAX_PATH]; static int g_mode;     /* <exe> svcx MODE DIR; <exe> svccmd DIR ARGS: the failure command */
static SERVICE_STATUS_HANDLE g_ss;
static void note(const char *s) { WCHAR p[MAX_PATH]; HANDLE h; DWORD n; _snwprintf(p, MAX_PATH, L"%ls\\svc.log", g_sd); h = CreateFileW(p, FILE_APPEND_DATA, 7, NULL, OPEN_ALWAYS, 0, NULL); WriteFile(h, s, (DWORD)strlen(s), &n, NULL); CloseHandle(h); }
static void st_now(DWORD st, DWORD code, DWORD spec) { SERVICE_STATUS s = { SERVICE_WIN32_OWN_PROCESS, 0, 0, 0, 0, 0, 0 }; s.dwCurrentState = st; s.dwControlsAccepted = st == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP : 0; s.dwWin32ExitCode = code; s.dwServiceSpecificExitCode = spec; if (st == SERVICE_START_PENDING || st == SERVICE_STOP_PENDING) { s.dwCheckPoint = 1; s.dwWaitHint = 3000; } SetServiceStatus(g_ss, &s); }
static DWORD WINAPI sv_ctl(DWORD c, DWORD t, void *d, void *x)
{
    (void)t; (void)d; (void)x;
    if (c == 200) { note("[control]"); ExitProcess(5); }
    if (c == 201) { volatile ULONG_PTR a = 16; *(volatile int *)a = 1; }
    if (c == SERVICE_CONTROL_STOP) { if (g_mode == 3) { st_now(SERVICE_STOP_PENDING, 0, 0); note("[dies in STOP_PENDING]"); ExitProcess(6); } st_now(SERVICE_STOPPED, g_mode == 4 ? 1066 : 0, 77); }
    return 0;
}
static void WINAPI sv_main(DWORD c, WCHAR **v)
{
    char b[80];
    (void)c; (void)v;
    sprintf(b, "[start %lu]", GetTickCount());
    note(b);
    g_ss = RegisterServiceCtrlHandlerExW(L"Q1440x", sv_ctl, NULL);
    if (g_mode == 1) { st_now(SERVICE_RUNNING, 0, 0); TerminateProcess(GetCurrentProcess(), 3); }
    st_now(SERVICE_RUNNING, 0, 0);
}
static SC_HANDLE g_m;
static SC_HANDLE new_svc(const WCHAR *name, const WCHAR *disp, int mode)
{
    WCHAR me[MAX_PATH], c[3 * MAX_PATH];
    GetModuleFileNameW(NULL, me, MAX_PATH);
    _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" svcx %d \"%ls\"", me, mode, g_dir);
    return CreateServiceW(g_m, name, disp, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, c, NULL, NULL, NULL, NULL, NULL);
}
static void del(SC_HANDLE s) { SERVICE_STATUS q; if (!s) return; ControlService(s, SERVICE_CONTROL_STOP, &q); DeleteService(s); CloseServiceHandle(s); }
static BOOL actions(SC_HANDLE s, SC_ACTION *a, DWORD n, DWORD reset, WCHAR *cmd) { SERVICE_FAILURE_ACTIONSW f; memset(&f, 0, sizeof f); f.dwResetPeriod = reset; f.cActions = n; f.lpsaActions = a; f.lpCommand = cmd; return ChangeServiceConfig2W(s, SERVICE_CONFIG_FAILURE_ACTIONS, &f); }
static int read_log(char *o, int n) { WCHAR p[MAX_PATH]; HANDLE h; DWORD k = 0; h = CreateFileW(path_in(p, L"svc.log"), GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, o, (DWORD)n - 1, &k, NULL); CloseHandle(h); } o[k] = 0; return (int)k; }
static DWORD state(SC_HANDLE s, DWORD *code, DWORD want, DWORD ms) { SERVICE_STATUS q; DWORD t0 = GetTickCount(); do { memset(&q, 0, sizeof q); QueryServiceStatus(s, &q); if (q.dwCurrentState == want) break; Sleep(20); } while (GetTickCount() - t0 < ms); if (code) *code = q.dwWin32ExitCode; return q.dwCurrentState; }
static void grp_svc(int arg)
{
    WCHAR me[MAX_PATH], cmd[3 * MAX_PATH], lg[MAX_PATH];
    char log[6000];
    int i;
    (void)arg;
    g_m = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    if (!g_m) { INFO("setup", "no manager, error=%lu", GetLastError()); return; }
    GetModuleFileNameW(NULL, me, MAX_PATH);
    path_in(lg, L"svc.log");
    for (i = 0; i < 4; i++) {
        static const char *const n[] = { "RESTART_delay_0.reset_0", "RESTART_delay_0.reset_60", "RESTART_delay_0_then_NONE.reset_0", "RESTART_delay_0_then_NONE.reset_60" };
        SC_ACTION a[2] = { { SC_ACTION_RESTART, 0 }, { SC_ACTION_NONE, 0 } };
        SC_HANDLE s;
        DWORD t[64], k = 0, g = 0;
        char *p, gaps[200] = "";
        if (!CASE("crash_loop.%s", n[i])) continue;
        DeleteFileW(lg);
        s = new_svc(L"Q1440x", L"Q1440x", 1);
        CALL(actions(s, a, i < 2 ? 1 : 2, i & 1 ? 60 : 0, NULL));
        StartServiceW(s, 0, NULL);
        Sleep(5000);
        actions(s, a + 1, 1, 0, NULL);
        read_log(log, sizeof log);
        for (p = log; (p = strstr(p, "[start ")) && k < 64; p++) t[k++] = strtoul(p + 7, NULL, 10);
        for (g = 1; g < k && g < 6; g++) sprintf(gaps + strlen(gaps), "%s ", t[g] - t[g - 1] < 300 ? "below_0.3s" : t[g] - t[g - 1] < 1500 ? "about_1s" : "above_1.5s");
        ROW("starts_in_5_s=%s gaps=%s", k > 20 ? "more_than_20" : k > 5 ? "6_to_20" : k == 1 ? "1" : k == 2 ? "2" : "3_to_5", gaps);
        fprintf(stderr, "%s starts=%lu\n", n[i], k); fflush(stderr);
        del(s); Sleep(200);
    }
    for (i = 0; i < 2; i++) {
        SC_HANDLE s;
        SERVICE_STATUS q;
        DWORD code = 0, st;
        LONGLONG r; DWORD e;
        if (!CASE("ControlService.the_service_dies_in_the_handler.%s", i ? "access_violation" : "ExitProcess")) continue;
        DeleteFileW(lg);
        s = new_svc(L"Q1440x", L"Q1440x", 0);
        StartServiceW(s, 0, NULL); state(s, NULL, SERVICE_RUNNING, 4000);
        CALL(ControlService(s, 200 + (DWORD)i, &q));
        r = g_ret; e = g_err;
        st = state(s, &code, SERVICE_STOPPED, 4000);
        g_ret = r; g_err = e;
        ROW("state_afterwards=%lu exit=%lu", st, code);
        del(s); Sleep(100);
    }
    for (i = 0; i < 3; i++) {
        static const char *const n[] = { "dies_running", "dies_in_STOP_PENDING", "stops_with_an_error_code.failure_flag_off" };
        SC_ACTION a[1] = { { SC_ACTION_RUN_COMMAND, 0 } };
        SC_HANDLE s;
        if (!CASE("failure_command.%s", n[i])) continue;
        DeleteFileW(lg);
        s = new_svc(L"Q1440x", L"Q1440x", i == 0 ? 1 : i == 1 ? 3 : 4);
        _snwprintf(cmd, 3 * MAX_PATH, L"\"%ls\" svccmd \"%ls\" %%1%% %%2 end", me, g_dir);
        CALL(actions(s, a, 1, 60, cmd));
        StartServiceW(s, 0, NULL);
        if (i) { SERVICE_STATUS q; state(s, NULL, SERVICE_RUNNING, 4000); ControlService(s, SERVICE_CONTROL_STOP, &q); }
        Sleep(1500);
        read_log(log, sizeof log);
        { char *p = strstr(log, "[command"); ROW("%s", p ? p : "the_command_did_not_run"); }
        del(s); Sleep(100);
    }
    {
        static const char *const n[] = { "REBOOT.without_the_privilege", "REBOOT.with_the_privilege", "unknown_type_4", "unknown_type_99", "1024_actions", "1025_actions", "10000_actions", "0_actions_pointer_set", "RESTART.without_SERVICE_START" };
        for (i = 0; i < 9; i++) {
            static SC_ACTION a[10000];
            SC_HANDLE s, u;
            DWORD k, need = 0;
            static BYTE qb[1 << 17];
            int j;
            if (!CASE("ChangeServiceConfig2W.failure_actions.%s", n[i])) continue;
            s = new_svc(L"Q1440x", L"Q1440x", 0);
            u = i == 8 ? OpenServiceW(g_m, L"Q1440x", SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG) : s;
            for (j = 0; j < 10000; j++) { a[j].Type = i < 2 ? SC_ACTION_REBOOT : i == 2 ? 4 : i == 3 ? 99 : i == 8 ? SC_ACTION_RESTART : SC_ACTION_NONE; a[j].Delay = 60000; }
            if (i == 1) privilege(L"SeShutdownPrivilege");
            k = i == 4 ? 1024 : i == 5 ? 1025 : i == 6 ? 10000 : i == 7 ? 0 : 1;
            CALL(actions(u, a, k, 60, NULL));
            { LONGLONG r = g_ret; DWORD e = g_err; memset(qb, 0, 64); QueryServiceConfig2W(s, SERVICE_CONFIG_FAILURE_ACTIONS, qb, sizeof qb, &need); g_ret = r; g_err = e; }
            ROW("stored_actions=%lu", ((SERVICE_FAILURE_ACTIONSW *)qb)->cActions);
            actions(s, a, 0, 0, NULL);
            if (u != s) CloseServiceHandle(u);
            del(s); Sleep(50);
        }
    }
    for (i = 0; i < 4; i++) {
        static const char *const n[] = { "display_name_is_another_service_name", "display_name_is_its_own_service_name", "preferred_node_0", "preferred_node_delete" };
        SC_HANDLE a, b;
        struct { USHORT node; BOOLEAN fDelete; } pn;   /* SERVICE_PREFERRED_NODE_INFO */
        if (!CASE("ChangeServiceConfigW.%s", n[i])) continue;
        a = new_svc(L"Q1440x", L"Q1440 Display X", 0); b = new_svc(L"Q1440y", L"Q1440 Display Y", 0);
        memset(&pn, 0, sizeof pn); pn.fDelete = i == 3;
        if (i < 2) CALL(ChangeServiceConfigW(b, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, NULL, NULL, NULL, NULL, NULL, NULL, i ? L"Q1440y" : L"Q1440x"));
        else CALL(ChangeServiceConfig2W(b, 9, &pn));
        ROW(NULL);
        del(a); del(b); Sleep(50);
    }
    if (CASE("EnumServicesStatusExW.a_service_before_the_resume_point_is_deleted")) {
        static const WCHAR *const nm[] = { L"Q1440a1", L"Q1440a2", L"Q1440a3", L"Q1440a4", L"Q1440a5", L"Q1440a6" };
        SC_HANDLE s[6];
        static BYTE b[1200];
        DWORD need, cnt, res = 0;
        int seen[6] = { 0 }, deleted = -1, twice = 0, j;
        BOOL ok;
        for (i = 0; i < 6; i++) s[i] = new_svc(nm[i], nm[i], 0);
        do {
            ok = EnumServicesStatusExW(g_m, SC_ENUM_PROCESS_INFO, SERVICE_WIN32, SERVICE_STATE_ALL, b, sizeof b, &need, &cnt, &res, NULL);
            if (!ok && GetLastError() != ERROR_MORE_DATA) break;
            for (j = 0; j < (int)cnt; j++) for (i = 0; i < 6; i++) if (!_wcsicmp(((ENUM_SERVICE_STATUS_PROCESSW *)b)[j].lpServiceName, nm[i]) && seen[i]++) twice++;
            if (deleted < 0 && seen[2]) { deleted = 0; DeleteService(s[0]); CloseServiceHandle(s[0]); s[0] = NULL; }
        } while (!ok);
        g_ret = ok; g_err = SEED;
        ROW("seen=%d%d%d%d%d%d twice=%d deleted_after_the_third=%d", seen[0], seen[1], seen[2], seen[3], seen[4], seen[5], twice, deleted == 0);
        for (i = 0; i < 6; i++) del(s[i]);
    }
}
static int svccmd(void)
{
    char b[1200], *p = GetCommandLineA(), *q = strstr(p, "svccmd ");
    int i = 0;
    q = q ? strchr(q + 8, '"') : NULL;      /* behind the directory */
    q = q && q[1] ? q + 1 : p;
    i = snprintf(b, sizeof b, "[command:%s]", q);
    note(b);
    return i == 0;
}

/* ==== LockFileEx on a synchronous handle that another thread closes; system services that do not exist ==== */
static HANDLE g_h; static volatile LONG g_done; static BOOL g_r; static DWORD g_e; static OVERLAPPED g_ov; static volatile LONG g_closed;
static DWORD WINAPI locker(void *p) { (void)p; memset(&g_ov, 0, sizeof g_ov); SetLastError(SEED); g_r = LockFileEx(g_h, LOCKFILE_EXCLUSIVE_LOCK, 0, 100, 0, &g_ov); g_e = GetLastError(); InterlockedExchange(&g_done, 1); return 0; }
static DWORD WINAPI closer(void *p) { (void)p; CloseHandle(g_h); InterlockedExchange(&g_closed, 1); return 0; }
static void grp_lock(int arg)
{
    static const char *const n[] = { "CloseHandle_on_another_thread", "TerminateThread_of_the_waiter", "CancelSynchronousIo", "the_lock_goes_away" };
    int i;
    (void)arg;
    for (i = 0; i < 4; i++) {
        WCHAR f[MAX_PATH];
        HANDLE a, t, c = NULL;
        BOOL d1, c1 = 0;
        if (!CASE("LockFileEx.synchronous_handle.waiting.%s", n[i])) continue;
        CloseHandle(mk(path_in(f, L"lk"), 1000));
        a = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        g_h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL);
        g_done = g_closed = 0;
        LockFile(a, 0, 0, 100, 0);
        t = CreateThread(NULL, 0, locker, NULL, 0, NULL);
        Sleep(150);
        CALL(1);
        if (i == 0) c = CreateThread(NULL, 0, closer, NULL, 0, NULL);
        if (i == 1) CALL(TerminateThread(t, 3));
        if (i == 2) CALL(CancelSynchronousIo(t));
        if (i == 3) CALL(UnlockFile(a, 0, 0, 100, 0));
        WaitForSingleObject(t, 1200);
        d1 = g_done; c1 = g_closed;
        if (i == 0 && !d1) { UnlockFile(a, 0, 0, 100, 0); WaitForSingleObject(t, 1000); WaitForSingleObject(c, 1000); }
        ROW("the_waiter_came_back=%d LockFileEx=%d/%lu Internal=%IX CloseHandle_came_back=%d; after the lock went away: came_back=%d LockFileEx=%d/%lu closed=%d", d1, d1 ? g_r : -1, d1 && g_e != SEED ? g_e : 0, d1 ? g_ov.Internal : 0, c1, g_done, g_r, g_e != SEED ? g_e : 0, g_closed);
        CloseHandle(a);
        NEXT_PROCESS();
    }
    {
        static const DWORD no[] = { 0x1FFE, 0x0FFE, 0x0FFF, 0x2000, 0x1FFF, 0x3FFE, 0x7FFE };
        BYTE *src = (BYTE *)GetProcAddress(g_nt, "NtClose"), *st = VirtualAlloc(NULL, 0x1000, MEM_RESERVE | MEM_COMMIT, PAGE_EXECUTE_READWRITE);
        for (i = 0; i < 7; i++) {
            int at = sizeof(void *) == 8 ? 4 : 1;
            if (!CASE("system_service.%lX", no[i])) continue;
            memcpy(st, src, 32);
            if (st[at - 1] != 0xB8) { SKIPROW("another_stub"); continue; }
            memcpy(st + at, &no[i], 4);
            CALL(((NTS (NTAPI *)(HANDLE))(void *)st)(NULL));
            ROWST(NULL);
            NEXT_PROCESS();
        }
    }
    {
        PF(NTS, (NTAPI *qx))(int, void *, ULONG, void *, ULONG, ULONG *) = GET(g_nt, "NtQuerySystemInformationEx");
        PF(NTS, (NTAPI *q))(int, void *, ULONG, ULONG *) = GET(g_nt, "NtQuerySystemInformation");
        static BYTE b[4096];
        for (i = 0; i < 6; i++) {
            ULONG need = 0xDEAD;
            ULONG64 z = 0;
            static const char *const w[] = { "Ex.query_null.length_8", "Ex.query_null.length_0", "Ex.query_zero.length_8", "Ex.query_zero.length_4", "Ex.query_process.length_8", "plain" };
            if (!CASE("class_175.%s", w[i])) continue;
            if (i == 4) z = (ULONG64)(LONG_PTR)GetCurrentProcess();
            if (i == 5) CALL(q(175, b, sizeof b, &need)); else CALL(qx(175, i < 2 ? NULL : &z, i == 1 ? 0 : i == 3 ? 4 : 8, b, sizeof b, &need));
            ROWST("needed=%lX", need);
        }
    }
}

static const Group groups[] = {
    { "reg3_env", grp_env, 0, 0, 5000 },
    { "save", grp_save, 0, 0, 25000 },
    { "regfull", grp_regfull, 0, 0, 30000 },
    { "svc", grp_svc, 0, 0, 45000 },
    { "lock", grp_lock, 0, 0, 15000 },
};
int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "svcx")) {
        SERVICE_TABLE_ENTRYW t[] = { { (WCHAR *)L"Q1440x", sv_main }, { NULL, NULL } };
        g_mode = atoi(argv[2]); MultiByteToWideChar(CP_ACP, 0, argv[3], -1, g_sd, MAX_PATH);
        return !StartServiceCtrlDispatcherW(t);
    }
    if (argc > 3 && !strcmp(argv[1], "svccmd")) { MultiByteToWideChar(CP_ACP, 0, argv[2], -1, g_sd, MAX_PATH); return svccmd(); }
    if (argc >= 4 && !strcmp(argv[1], "hv")) return main_133(argc, argv);
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440reg3");
}
