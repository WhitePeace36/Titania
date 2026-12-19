/* Wave 1264: --builtin steam exit with Session-0 user-installed services + services.exe session-end teardown.
 * Modes:
 *   start-svc <win_dir>  : install & start 3 Session-0 services (shutdown, stoponly, stubborn), write PIDs, exit 0
 *   svc <mode> <log_win> : service entry point (shutdown / stoponly / stubborn)
 *   spawn-gc <win_dir>   : spawn detached Session-1 grandchild and exit immediately with code 7
 *   gc <out_win>         : sleep 800ms, verify Session != 0, write GC_DONE, exit 0 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <winsvc.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static SERVICE_STATUS_HANDLE g_sh;
static HANDLE g_stop_evt;
static char g_svc_mode[32];
static char g_svc_log[MAX_PATH];
static DWORD g_controls;

static void write_text(const char *path, const char *text)
{
    FILE *f = fopen(path, "wb");
    if (f) {
        fputs(text, f);
        fclose(f);
    }
}

static void set_state(DWORD state, DWORD controls)
{
    SERVICE_STATUS st;
    memset(&st, 0, sizeof st);
    st.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    st.dwCurrentState = state;
    st.dwControlsAccepted = controls;
    SetServiceStatus(g_sh, &st);
}

static DWORD WINAPI svc_handler(DWORD ctrl, DWORD evtype, void *evdata, void *ctx)
{
    (void)evtype; (void)evdata; (void)ctx;
    if (ctrl == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    if (ctrl == SERVICE_CONTROL_SHUTDOWN || ctrl == SERVICE_CONTROL_STOP) {
        char buf[64];
        snprintf(buf, sizeof buf, "ctrl=%lu\n", (unsigned long)ctrl);
        write_text(g_svc_log, buf);
        if (strcmp(g_svc_mode, "stubborn") != 0) {
            set_state(SERVICE_STOP_PENDING, 0);
            if (g_stop_evt) SetEvent(g_stop_evt);
        }
        return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI svc_main(DWORD argc, WCHAR **argv)
{
    const WCHAR *name = (argc > 0 && argv && argv[0]) ? argv[0] : L"W1264Svc";
    g_sh = RegisterServiceCtrlHandlerExW(name, svc_handler, NULL);
    if (!g_sh) return;
    g_stop_evt = CreateEventW(NULL, TRUE, FALSE, NULL);
    set_state(SERVICE_RUNNING, g_controls);
    if (g_stop_evt) {
        WaitForSingleObject(g_stop_evt, INFINITE);
        CloseHandle(g_stop_evt);
        g_stop_evt = NULL;
    }
    set_state(SERVICE_STOPPED, 0);
}

static int run_service(const char *mode, const char *log_path)
{
    snprintf(g_svc_mode, sizeof g_svc_mode, "%s", mode);
    snprintf(g_svc_log, sizeof g_svc_log, "%s", log_path);
    if (!strcmp(mode, "shutdown"))
        g_controls = SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN;
    else if (!strcmp(mode, "stoponly"))
        g_controls = SERVICE_ACCEPT_STOP;
    else
        g_controls = 0;

    static WCHAR name_buf[64];
    if (!strcmp(mode, "shutdown")) wcscpy(name_buf, L"W1264SvcShut");
    else if (!strcmp(mode, "stoponly")) wcscpy(name_buf, L"W1264SvcStop");
    else wcscpy(name_buf, L"W1264SvcStub");

    SERVICE_TABLE_ENTRYW tbl[2] = { { name_buf, svc_main }, { NULL, NULL } };
    return StartServiceCtrlDispatcherW(tbl) ? 0 : 1;
}

static DWORD install_and_start(SC_HANDLE scm, const WCHAR *self, const WCHAR *name, const WCHAR *mode, const WCHAR *dir)
{
    WCHAR cmd[1024];
    _snwprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" svc %ls %ls\\%ls.log", self, mode, dir, mode);
    cmd[(sizeof cmd / sizeof cmd[0]) - 1] = 0;
    SC_HANDLE h = CreateServiceW(scm, name, name, SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS,
                                 SERVICE_DEMAND_START, SERVICE_ERROR_NORMAL, cmd,
                                 NULL, NULL, NULL, NULL, NULL);
    if (!h && GetLastError() == ERROR_SERVICE_EXISTS)
        h = OpenServiceW(scm, name, SERVICE_ALL_ACCESS);
    if (!h) {
        fprintf(stderr, "FAIL: CreateServiceW(%ls) err=%lu\n", name, (unsigned long)GetLastError());
        return 0;
    }
    if (!StartServiceW(h, 0, NULL)) {
        fprintf(stderr, "FAIL: StartServiceW(%ls) err=%lu\n", name, (unsigned long)GetLastError());
        CloseServiceHandle(h);
        return 0;
    }
    SERVICE_STATUS_PROCESS ssp;
    DWORD need = 0, pid = 0;
    for (int i = 0; i < 100; i++) {
        memset(&ssp, 0, sizeof ssp);
        if (QueryServiceStatusEx(h, SC_STATUS_PROCESS_INFO, (BYTE *)&ssp, sizeof ssp, &need) &&
            ssp.dwCurrentState == SERVICE_RUNNING && ssp.dwProcessId) {
            pid = ssp.dwProcessId;
            break;
        }
        Sleep(50);
    }
    CloseServiceHandle(h);
    if (!pid) {
        fprintf(stderr, "FAIL: %ls never reached SERVICE_RUNNING\n", name);
        return 0;
    }
    DWORD sid = 0xFFFFFFFFu;
    if (!ProcessIdToSessionId(pid, &sid) || sid != 0) {
        fprintf(stderr, "FAIL: %ls pid=%lu session=%lu (want 0)\n", name, (unsigned long)pid, (unsigned long)sid);
        return 0;
    }
    return pid;
}

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: %s <start-svc|svc|spawn-gc|gc> ...\n", argv[0]);
        return 2;
    }
    if (!strcmp(argv[1], "svc")) {
        if (argc < 4) return 2;
        return run_service(argv[2], argv[3]);
    }
    if (!strcmp(argv[1], "gc")) {
        Sleep(800);
        DWORD sid = 0;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &sid) || sid == 0) {
            fprintf(stderr, "FAIL: grandchild session=%lu (want != 0)\n", (unsigned long)sid);
            return 1;
        }
        write_text(argv[2], "GC_DONE\n");
        return 0;
    }
    WCHAR self[MAX_PATH];
    if (!GetModuleFileNameW(NULL, self, MAX_PATH)) return 1;
    WCHAR dir_w[MAX_PATH];
    MultiByteToWideChar(CP_UTF8, 0, argv[2], -1, dir_w, MAX_PATH);
    CreateDirectoryW(dir_w, NULL);

    if (!strcmp(argv[1], "start-svc")) {
        SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
        if (!scm) {
            fprintf(stderr, "FAIL: OpenSCManagerW err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        DWORD p_shut = install_and_start(scm, self, L"W1264SvcShut", L"shutdown", dir_w);
        DWORD p_stop = install_and_start(scm, self, L"W1264SvcStop", L"stoponly", dir_w);
        DWORD p_stub = install_and_start(scm, self, L"W1264SvcStub", L"stubborn", dir_w);
        CloseServiceHandle(scm);
        if (!p_shut || !p_stop || !p_stub) return 1;
        char ppath[MAX_PATH], ptxt[128];
        snprintf(ppath, sizeof ppath, "%s\\pids.txt", argv[2]);
        snprintf(ptxt, sizeof ptxt, "%lu %lu %lu\n", (unsigned long)p_shut, (unsigned long)p_stop, (unsigned long)p_stub);
        write_text(ppath, ptxt);
        printf("START_SVC OK\n");
        fflush(stdout);
        return 0;
    }
    if (!strcmp(argv[1], "spawn-gc")) {
        DWORD sid = 0;
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &sid) || sid == 0) {
            fprintf(stderr, "FAIL: parent session=%lu (want != 0)\n", (unsigned long)sid);
            return 1;
        }
        WCHAR cmd[1024];
        _snwprintf(cmd, sizeof cmd / sizeof cmd[0], L"\"%ls\" gc %ls\\gc.ok", self, dir_w);
        cmd[(sizeof cmd / sizeof cmd[0]) - 1] = 0;
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        if (!CreateProcessW(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) {
            fprintf(stderr, "FAIL: CreateProcessW(gc) err=%lu\n", (unsigned long)GetLastError());
            return 1;
        }
        CloseHandle(pi.hThread);
        CloseHandle(pi.hProcess);
        printf("SPAWN_GC OK\n");
        fflush(stdout);
        return 7;
    }
    return 2;
}
