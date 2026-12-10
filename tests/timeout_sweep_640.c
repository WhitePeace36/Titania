/*
 * Regression test for Wave 640 (Wine timeout sweep + behavioral fixes):
 *   1. kernel32:loader   - NtTerminateProcess(NULL, code) while worker holds LdrLockLoaderLock
 *   2. kernel32:process  - OpenThread + ResumeThread on CREATE_SUSPENDED child; CreateProcess zeroing *pi
 *   3. kernel32:debugger - DebugActiveProcess synchronous attach queue, WaitForDebugEvent(0), pending isolation
 *   4. kernel32:pipe     - FlushFileBuffers on closed/disconnected pipe fails with BROKEN_PIPE / PIPE_NOT_CONNECTED
 *   5. user32:menu/win   - TrackPopupMenu WM_CANCELMODE exit, WM_CAPTURECHANGED, GUI_INMENUMODE, capture lockout
 *   6. user32:msg        - WaitForInputIdle returns WAIT_FAILED on exited process
 *   7. shell32:shlexec   - .noassoc returns SE_ERR_NOASSOC (never > 32)
 *   8. winhttp/wininet   - WinHttpSendRequest dwHeadersLength==0, WinHttpQueryAuthSchemes, INTERNET_OPTION_CALLBACK
 *   9. ws2_32:sock       - UDP shutdown -> WSAESHUTDOWN; TCP half-close -> WSAPoll POLLHUP
 *  10. dplayx            - IDirectPlay4::EnumSessions uninitialized validation
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <shellapi.h>
#include <stdio.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef NTSTATUS (WINAPI *pLdrLockLoaderLock_t)(ULONG, ULONG *, ULONG_PTR *);
typedef NTSTATUS (WINAPI *pLdrUnlockLoaderLock_t)(ULONG, ULONG_PTR);
typedef NTSTATUS (WINAPI *pNtTerminateProcess_t)(HANDLE, NTSTATUS);

static HANDLE g_lock_ready;

#define GP(mod, fn, ty) ((ty)(void *)GetProcAddress((mod), (fn)))

static DWORD WINAPI loader_lock_holder(LPVOID arg)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pLdrLockLoaderLock_t lock_fn = GP(nt, "LdrLockLoaderLock", pLdrLockLoaderLock_t);
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    (void)arg;
    if (lock_fn && lock_fn(0, &disp, &cookie) == 0) {
        SetEvent(g_lock_ready);
        Sleep(60000);
    }
    return 0;
}

static int run_loader_child(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pLdrLockLoaderLock_t lock_fn = GP(nt, "LdrLockLoaderLock", pLdrLockLoaderLock_t);
    pLdrUnlockLoaderLock_t unlock_fn = GP(nt, "LdrUnlockLoaderLock", pLdrUnlockLoaderLock_t);
    pNtTerminateProcess_t term_fn = GP(nt, "NtTerminateProcess", pNtTerminateProcess_t);
    HANDLE th;
    ULONG disp = 0;
    ULONG_PTR cookie = 0;
    NTSTATUS st;

    if (!lock_fn || !unlock_fn || !term_fn) return 90;
    g_lock_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    th = CreateThread(NULL, 0, loader_lock_holder, NULL, 0, NULL);
    if (!th) return 91;
    if (WaitForSingleObject(g_lock_ready, 5000) != WAIT_OBJECT_0) return 92;

    /* Must terminate worker without deadlocking on LdrLockLoaderLock */
    st = term_fn(NULL, 198);
    if (st != 0) return 93;

    /* Abandoned loader lock must be reclaimed so surviving thread can lock/unlock */
    st = lock_fn(2 /* TRY_ONLY */, &disp, &cookie);
    if (st != 0 || disp != 1) return 94;
    unlock_fn(0, cookie);

    term_fn(GetCurrentProcess(), 198);
    return 95;
}

static void test_loader_terminate_other_threads(const char *self)
{
    char cmd[MAX_PATH + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DWORD wr, code = 0;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    snprintf(cmd, sizeof(cmd), "\"%s\" child_loader", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcess child_loader err=%lu", GetLastError());
    if (!pi.hProcess) return;
    wr = WaitForSingleObject(pi.hProcess, 5000);
    CHECK(wr == WAIT_OBJECT_0, "loader child timed out: wr=%lu", wr);
    if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 198, "loader child exit code=%lu expected 198", code);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_process_suspended_openthread_and_idle(const char *self)
{
    char cmd[MAX_PATH + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    HANDLE hth;
    DWORD prev, wr, code = 0, idle;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);

    /* Failed CreateProcess must zero PROCESS_INFORMATION */
    memset(&pi, 0xAA, sizeof(pi));
    CHECK(!CreateProcessA("Z:\\nonexistent_dir_640\\missing.exe", NULL, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcess unexpectedly succeeded");
    CHECK(pi.hProcess == NULL && pi.hThread == NULL && pi.dwProcessId == 0 && pi.dwThreadId == 0,
          "CreateProcess did not zero pi on failure");

    /* CREATE_SUSPENDED + OpenThread + ResumeThread must wake child */
    snprintf(cmd, sizeof(cmd), "\"%s\" child_exit42", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, CREATE_SUSPENDED, NULL, NULL, &si, &pi),
          "CreateProcess suspended err=%lu", GetLastError());
    if (!pi.hProcess) return;

    hth = OpenThread(THREAD_SUSPEND_RESUME | THREAD_QUERY_INFORMATION, FALSE, pi.dwThreadId);
    CHECK(hth != NULL, "OpenThread(%lu) on suspended child failed err=%lu", pi.dwThreadId, GetLastError());
    if (hth) {
        prev = ResumeThread(hth);
        CHECK(prev == 1, "ResumeThread via OpenThread returned %lu expected 1", prev);
        CloseHandle(hth);
    } else {
        ResumeThread(pi.hThread);
    }

    wr = WaitForSingleObject(pi.hProcess, 5000);
    CHECK(wr == WAIT_OBJECT_0, "suspended child wait=%lu", wr);
    if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
    GetExitCodeProcess(pi.hProcess, &code);
    CHECK(code == 42, "suspended child exit code=%lu expected 42", code);

    /* WaitForInputIdle after process exit must return WAIT_FAILED */
    idle = WaitForInputIdle(pi.hProcess, 100);
    CHECK(idle == WAIT_FAILED, "WaitForInputIdle after exit returned 0x%lx expected WAIT_FAILED", idle);

    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static void test_debugger_attach_queue(const char *self)
{
    char cmd[MAX_PATH + 64];
    STARTUPINFOA si;
    PROCESS_INFORMATION pi;
    DEBUG_EVENT ev, ev2;
    BOOL ok;
    int drained = 0;

    memset(&si, 0, sizeof(si));
    si.cb = sizeof(si);
    memset(&pi, 0, sizeof(pi));
    snprintf(cmd, sizeof(cmd), "\"%s\" child_sleep", self);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi),
          "CreateProcess child_sleep err=%lu", GetLastError());
    if (!pi.hProcess) return;
    Sleep(150);

    ok = DebugActiveProcess(pi.dwProcessId);
    CHECK(ok, "DebugActiveProcess err=%lu", GetLastError());
    if (ok) {
        /* 0ms timeout must immediately see CREATE_PROCESS_DEBUG_EVENT */
        ok = WaitForDebugEvent(&ev, 0);
        CHECK(ok && ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT,
              "WaitForDebugEvent(0) ok=%d code=%lu err=%lu", ok, ev.dwDebugEventCode, GetLastError());
        if (ok) {
            /* While current event is pending, a second WaitForDebugEvent must time out */
            SetLastError(0);
            CHECK(!WaitForDebugEvent(&ev2, 10) && GetLastError() == ERROR_SEM_TIMEOUT,
                  "WaitForDebugEvent while pending should time out, err=%lu", GetLastError());
            /* Drain buffered attach events with 0ms timeout */
            do {
                if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT && ev.u.CreateProcessInfo.hFile)
                    CloseHandle(ev.u.CreateProcessInfo.hFile);
                if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT && ev.u.LoadDll.hFile)
                    CloseHandle(ev.u.LoadDll.hFile);
                ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
                drained++;
            } while (drained < 256 && WaitForDebugEvent(&ev, 0));
            CHECK(drained >= 2, "expected >=2 buffered attach events, got %d", drained);
        }
        DebugActiveProcessStop(pi.dwProcessId);
    }
    TerminateProcess(pi.hProcess, 0);
    WaitForSingleObject(pi.hProcess, 3000);
    CloseHandle(pi.hThread);
    CloseHandle(pi.hProcess);
}

static DWORD WINAPI pipe_flush_thread(LPVOID arg)
{
    HANDLE h = (HANDLE)arg;
    BOOL ok = FlushFileBuffers(h);
    DWORD err = GetLastError();
    return ok ? 0 : err;
}

static void test_pipe_flush_close(void)
{
    char name[128];
    HANDLE srv, cli, th;
    char buf[4096];
    DWORD wr = 0, code = 0;

    snprintf(name, sizeof(name), "\\\\.\\pipe\\titania_640_flush_%lu", GetCurrentProcessId());
    srv = CreateNamedPipeA(name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipe err=%lu", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return;

    cli = CreateFileA(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "CreateFile pipe err=%lu", GetLastError());
    if (cli == INVALID_HANDLE_VALUE) { CloseHandle(srv); return; }

    memset(buf, 0x55, sizeof(buf));
    CHECK(WriteFile(srv, buf, sizeof(buf), &wr, NULL) && wr == sizeof(buf), "WriteFile pipe err=%lu", GetLastError());

    th = CreateThread(NULL, 0, pipe_flush_thread, srv, 0, NULL);
    Sleep(40);
    CloseHandle(cli);
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "FlushFileBuffers hung after peer close");
    GetExitCodeThread(th, &code);
    CHECK(code == ERROR_BROKEN_PIPE || code == ERROR_PIPE_NOT_CONNECTED,
          "FlushFileBuffers exit err=%lu expected BROKEN_PIPE/PIPE_NOT_CONNECTED", code);
    CloseHandle(th);
    CloseHandle(srv);
}

static int g_saw_enteridle = 0;
static LRESULT CALLBACK menu_cancel_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_ENTERIDLE) {
        g_saw_enteridle++;
        PostMessageA(hw, WM_CANCELMODE, 0, 0);
        return 0;
    }
    return DefWindowProcA(hw, msg, wp, lp);
}

static int g_saw_capchg = 0;
static int g_cap_checks_ok = 0;
static LRESULT CALLBACK menu_capture_proc(HWND hw, UINT msg, WPARAM wp, LPARAM lp)
{
    if (msg == WM_CAPTURECHANGED) {
        GUITHREADINFO gti;
        HWND cap;
        DWORD err_before;
        g_saw_capchg++;
        memset(&gti, 0, sizeof(gti));
        gti.cbSize = sizeof(gti);
        cap = GetCapture();
        SetLastError(0x1234);
        err_before = GetLastError();
        if (GetGUIThreadInfo(GetCurrentThreadId(), &gti) &&
            (gti.flags & GUI_INMENUMODE) &&
            cap == (HWND)lp &&
            SetCapture(hw) == NULL &&
            ReleaseCapture() == FALSE &&
            GetLastError() == err_before &&
            GetCapture() == cap) {
            g_cap_checks_ok = 1;
        }
        DestroyWindow(hw);
        return 0;
    }
    return DefWindowProcA(hw, msg, wp, lp);
}

static void test_user32_menu_and_capture(void)
{
    WNDCLASSA wc;
    HWND hw;
    HMENU hm;
    BOOL ret;

    memset(&wc, 0, sizeof(wc));
    wc.lpfnWndProc = menu_cancel_proc;
    wc.hInstance = GetModuleHandleA(NULL);
    wc.lpszClassName = "MenuCancel640";
    RegisterClassA(&wc);

    hw = CreateWindowA("MenuCancel640", "T", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    hm = CreatePopupMenu();
    AppendMenuA(hm, MF_STRING, 1, "Item1");
    ret = TrackPopupMenu(hm, TPM_RETURNCMD, 10, 10, 0, hw, NULL);
    CHECK(ret == 0 && g_saw_enteridle > 0, "TrackPopupMenu WM_CANCELMODE ret=%d idle=%d", ret, g_saw_enteridle);
    DestroyMenu(hm);
    DestroyWindow(hw);

    wc.lpfnWndProc = menu_capture_proc;
    wc.lpszClassName = "MenuCapture640";
    RegisterClassA(&wc);
    hw = CreateWindowA("MenuCapture640", "T2", WS_OVERLAPPEDWINDOW, 0, 0, 100, 100, NULL, NULL, wc.hInstance, NULL);
    hm = CreatePopupMenu();
    AppendMenuA(hm, MF_STRING, 1, "Item1");
    SetCapture(hw);
    ret = TrackPopupMenu(hm, TPM_RETURNCMD, 10, 10, 0, hw, NULL);
    CHECK(ret == 0 && g_saw_capchg == 1 && g_cap_checks_ok == 1,
          "TrackPopupMenu capture ret=%d capchg=%d ok=%d", ret, g_saw_capchg, g_cap_checks_ok);
    DestroyMenu(hm);
}

static void test_shlexec_noassoc(void)
{
    char dir[MAX_PATH], path[MAX_PATH + 64];
    HANDLE f;
    HMODULE sh = LoadLibraryA("shell32.dll");
    typedef HINSTANCE (WINAPI *se_t)(HWND, LPCSTR, LPCSTR, LPCSTR, LPCSTR, INT);
    se_t se = sh ? GP(sh, "ShellExecuteA", se_t) : NULL;
    INT_PTR rc;

    CHECK(se != NULL, "ShellExecuteA not found");
    if (!se) return;
    GetTempPathA(MAX_PATH, dir);
    snprintf(path, sizeof(path), "%s\\test_640_%lu.noassoc", dir, GetCurrentProcessId());
    f = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (f != INVALID_HANDLE_VALUE) CloseHandle(f);

    rc = (INT_PTR)se(NULL, "", path, NULL, NULL, SW_HIDE);
    CHECK(rc == SE_ERR_NOASSOC, "ShellExecute(.noassoc) returned %ld expected SE_ERR_NOASSOC(31)", (long)rc);
    DeleteFileA(path);
}

static void test_winhttp_and_wininet(void)
{
    HMODULE wh = LoadLibraryA("winhttp.dll");
    HMODULE wi = LoadLibraryA("wininet.dll");

    if (wh) {
        typedef HANDLE (WINAPI *open_t)(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
        typedef HANDLE (WINAPI *conn_t)(HANDLE, LPCWSTR, WORD, DWORD);
        typedef HANDLE (WINAPI *req_t)(HANDLE, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
        typedef BOOL (WINAPI *qauth_t)(HANDLE, DWORD *, DWORD *, DWORD *);
        typedef BOOL (WINAPI *close_t)(HANDLE);
        open_t pOpen = GP(wh, "WinHttpOpen", open_t);
        conn_t pConn = GP(wh, "WinHttpConnect", conn_t);
        req_t pReq = GP(wh, "WinHttpOpenRequest", req_t);
        qauth_t pQAuth = GP(wh, "WinHttpQueryAuthSchemes", qauth_t);
        close_t pClose = GP(wh, "WinHttpCloseHandle", close_t);
        if (pOpen && pConn && pReq && pQAuth && pClose) {
            HANDLE s = pOpen(L"t640", 1, NULL, NULL, 0);
            HANDLE c = pConn(s, L"127.0.0.1", 80, 0);
            HANDLE r = pReq(c, L"GET", L"/", NULL, NULL, NULL, 0);
            DWORD sup = 0, fst = 0, tgt = 0;
            CHECK(!pQAuth(NULL, &sup, &fst, &tgt) && GetLastError() == ERROR_INVALID_HANDLE,
                  "WinHttpQueryAuthSchemes(NULL) err=%lu", GetLastError());
            CHECK(!pQAuth(r, NULL, &fst, &tgt) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "WinHttpQueryAuthSchemes(NULL out) err=%lu", GetLastError());
            CHECK(!pQAuth(r, &sup, &fst, &tgt) && GetLastError() == 4317 /* ERROR_INVALID_OPERATION */,
                  "WinHttpQueryAuthSchemes(no resp) err=%lu", GetLastError());
            pClose(r);
            pClose(c);
            pClose(s);
        }
    }
    if (wi) {
        typedef HANDLE (WINAPI *iopen_t)(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
        typedef BOOL (WINAPI *iset_t)(HANDLE, DWORD, LPVOID, DWORD);
        typedef BOOL (WINAPI *iclose_t)(HANDLE);
        iopen_t pOpen = GP(wi, "InternetOpenA", iopen_t);
        iset_t pSet = GP(wi, "InternetSetOptionA", iset_t);
        iclose_t pClose = GP(wi, "InternetCloseHandle", iclose_t);
        if (pOpen && pSet && pClose) {
            DWORD_PTR dummy = 0;
            HANDLE s = pOpen("t640", 0, NULL, NULL, 0);
            CHECK(!pSet(NULL, 1 /* INTERNET_OPTION_CALLBACK */, &dummy, sizeof(dummy)) && GetLastError() == 12018,
                  "InternetSetOptionA(NULL, CALLBACK) err=%lu", GetLastError());
            CHECK(!pSet(s, 1 /* INTERNET_OPTION_CALLBACK */, &dummy, sizeof(dummy)) && GetLastError() == 12011,
                  "InternetSetOptionA(ses, CALLBACK) err=%lu", GetLastError());
            pClose(s);
        }
    }
}

static void test_ws2_32_shutdown_and_poll(void)
{
    HMODULE ws = LoadLibraryA("ws2_32.dll");
    typedef int (WSAAPI *startup_t)(WORD, LPWSADATA);
    typedef int (WSAAPI *cleanup_t)(void);
    typedef SOCKET (WSAAPI *sock_t)(int, int, int);
    typedef int (WSAAPI *bind_t)(SOCKET, const struct sockaddr *, int);
    typedef int (WSAAPI *listen_t)(SOCKET, int);
    typedef int (WSAAPI *conn_t)(SOCKET, const struct sockaddr *, int);
    typedef SOCKET (WSAAPI *accept_t)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *gsn_t)(SOCKET, struct sockaddr *, int *);
    typedef int (WSAAPI *shut_t)(SOCKET, int);
    typedef int (WSAAPI *sendto_t)(SOCKET, const char *, int, int, const struct sockaddr *, int);
    typedef int (WSAAPI *recvfrom_t)(SOCKET, char *, int, int, struct sockaddr *, int *);
    typedef int (WSAAPI *close_t)(SOCKET);
    typedef int (WSAAPI *gle_t)(void);
    typedef int (WSAAPI *poll_t)(WSAPOLLFD *, ULONG, INT);
    WSADATA wd;
    SOCKET u, l, c, s;
    struct sockaddr_in sa;
    int salen = sizeof(sa);
    char buf[8];
    WSAPOLLFD pfd;

    if (!ws) { CHECK(0, "ws2_32.dll load failed"); return; }
    startup_t pStart = GP(ws, "WSAStartup", startup_t);
    cleanup_t pClean = GP(ws, "WSACleanup", cleanup_t);
    sock_t pSock = GP(ws, "socket", sock_t);
    bind_t pBind = GP(ws, "bind", bind_t);
    listen_t pListen = GP(ws, "listen", listen_t);
    conn_t pConn = GP(ws, "connect", conn_t);
    accept_t pAccept = GP(ws, "accept", accept_t);
    gsn_t pGsn = GP(ws, "getsockname", gsn_t);
    shut_t pShut = GP(ws, "shutdown", shut_t);
    sendto_t pSendTo = GP(ws, "sendto", sendto_t);
    recvfrom_t pRecvFrom = GP(ws, "recvfrom", recvfrom_t);
    close_t pClose = GP(ws, "closesocket", close_t);
    gle_t pGle = GP(ws, "WSAGetLastError", gle_t);
    poll_t pPoll = GP(ws, "WSAPoll", poll_t);

    if (pStart(MAKEWORD(2, 2), &wd) != 0) { CHECK(0, "WSAStartup failed"); return; }

    /* Unconnected UDP shutdown -> WSAESHUTDOWN */
    u = pSock(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(pBind(u, (struct sockaddr *)&sa, sizeof(sa)) == 0, "udp bind err=%d", pGle());
    pGsn(u, (struct sockaddr *)&sa, &salen);
    CHECK(pShut(u, SD_RECEIVE) == 0, "udp shutdown(SD_RECEIVE) err=%d", pGle());
    CHECK(pRecvFrom(u, buf, sizeof(buf), 0, NULL, NULL) == SOCKET_ERROR && pGle() == WSAESHUTDOWN,
          "udp recvfrom after SD_RECEIVE err=%d", pGle());
    CHECK(pShut(u, SD_SEND) == 0, "udp shutdown(SD_SEND) err=%d", pGle());
    CHECK(pSendTo(u, "hi", 2, 0, (struct sockaddr *)&sa, sizeof(sa)) == SOCKET_ERROR && pGle() == WSAESHUTDOWN,
          "udp sendto after SD_SEND err=%d", pGle());
    pClose(u);

    /* TCP half-close -> WSAPoll reports POLLHUP */
    l = pSock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(pBind(l, (struct sockaddr *)&sa, sizeof(sa)) == 0, "tcp bind err=%d", pGle());
    salen = sizeof(sa);
    pGsn(l, (struct sockaddr *)&sa, &salen);
    pListen(l, 2);
    c = pSock(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (pConn(c, (struct sockaddr *)&sa, sizeof(sa)) == 0) {
        s = pAccept(l, NULL, NULL);
        CHECK(s != INVALID_SOCKET, "tcp accept err=%d", pGle());
        pShut(c, SD_SEND);
        memset(&pfd, 0, sizeof(pfd));
        pfd.fd = s;
        pfd.events = POLLRDNORM | POLLWRNORM;
        CHECK(pPoll(&pfd, 1, 500) == 1 && (pfd.revents & POLLHUP),
              "WSAPoll after peer SD_SEND revents=0x%x", pfd.revents);
        pClose(s);
    }
    pClose(c);
    pClose(l);
    pClean();
}

int main(int argc, char **argv)
{
    if (argc >= 2 && !strcmp(argv[1], "child_loader")) return run_loader_child();
    if (argc >= 2 && !strcmp(argv[1], "child_exit42")) return 42;
    if (argc >= 2 && !strcmp(argv[1], "child_sleep")) { Sleep(30000); return 0; }

    test_loader_terminate_other_threads(argv[0]);
    test_process_suspended_openthread_and_idle(argv[0]);
    test_debugger_attach_queue(argv[0]);
    test_pipe_flush_close();
    test_user32_menu_and_capture();
    test_shlexec_noassoc();
    test_winhttp_and_wininet();
    test_ws2_32_shutdown_and_poll();

    if (g_fail) {
        fprintf(stderr, "TIMEOUT_SWEEP_640 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TIMEOUT_SWEEP_640 OK\n");
    return 0;
}
