/*
 * Hunt-8 Wave 4A regression test:
 *   1. H8U-9 (WSADuplicateSocketW cross-process socket transfer via hbroker SCM_RIGHTS)
 *   2. H8U-9 (non-blocking send > kernel buffer + closesocket + ExitProcess via snd_rest SCM_RIGHTS)
 *   3. H8U-9 (CreateProcess DEBUG_ONLY_THIS_PROCESS via debugapi SCM_RIGHTS)
 *   4. H8E-2-P4-KTM (NtGetNotificationResourceManager positive absolute timeout never returns
 *      before GetSystemTimeAsFileTime / KUSER_SHARED_DATA.SystemTime reaches due)
 *
 * Companion run_tests.sh entry (`snd_rest_cmsg`) also drives `titania --send-rest` directly with
 * SO_PASSCRED (preceding SCM_CREDENTIALS before SCM_RIGHTS) and >2 FDs (zero FD leak + channel survival).
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

static uint64_t ft_now_100ns(void)
{
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    return ((uint64_t)ft.dwHighDateTime << 32) | (uint64_t)ft.dwLowDateTime;
}

static SOCKET make_listener(USHORT *port_out)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = 0;
    if (bind(s, (struct sockaddr *)&a, sizeof a) != 0 || listen(s, 4) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    int alen = sizeof a;
    if (getsockname(s, (struct sockaddr *)&a, &alen) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    *port_out = ntohs(a.sin_port);
    return s;
}

static SOCKET connect_loopback(USHORT port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&a, sizeof a) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

/* =========================================================================
 * 1. WSADuplicateSocketW cross-process transfer (hbroker SCM_RIGHTS)
 * ========================================================================= */
static int run_dup_child(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 10;
    WSAPROTOCOL_INFOW pi;
    memset(&pi, 0, sizeof pi);
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD got = 0, total = 0;
    while (total < sizeof pi) {
        if (!ReadFile(hIn, (char *)&pi + total, (DWORD)(sizeof pi - total), &got, NULL) || got == 0)
            return 11;
        total += got;
    }
    SOCKET s = WSASocketW(FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, FROM_PROTOCOL_INFO, &pi, 0, WSA_FLAG_OVERLAPPED);
    if (s == INVALID_SOCKET) return 12;
    DWORD rto = 4000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
    char buf[32] = {0};
    int r = recv(s, buf, 9, 0);
    if (r != 9 || memcmp(buf, "PING-H8U9", 9) != 0) {
        closesocket(s);
        return 13;
    }
    if (send(s, "PONG-H8U9", 9, 0) != 9) {
        closesocket(s);
        return 14;
    }
    closesocket(s);
    WSACleanup();
    return 0;
}

static void test_wsadup_xproc(const char *self)
{
    USHORT port = 0;
    SOCKET l = make_listener(&port);
    CHECK(l != INVALID_SOCKET, "wsadup listener failed");
    if (l == INVALID_SOCKET) return;

    SOCKET cli = connect_loopback(port);
    SOCKET srv = accept(l, NULL, NULL);
    closesocket(l);
    CHECK(cli != INVALID_SOCKET && srv != INVALID_SOCKET, "wsadup connect/accept failed");
    if (cli == INVALID_SOCKET || srv == INVALID_SOCKET) {
        if (cli != INVALID_SOCKET) closesocket(cli);
        if (srv != INVALID_SOCKET) closesocket(srv);
        return;
    }

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE pr = NULL, pw = NULL;
    CHECK(CreatePipe(&pr, &pw, &sa, 0), "CreatePipe failed");
    SetHandleInformation(pw, HANDLE_FLAG_INHERIT, 0);

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = pr;
    si.hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE);
    si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" dup-child", self);
    BOOL ok = CreateProcessA(self, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
    CloseHandle(pr);
    CHECK(ok, "CreateProcess dup-child failed gle=%lu", GetLastError());
    if (ok) {
        WSAPROTOCOL_INFOW proto;
        memset(&proto, 0, sizeof proto);
        int rc = WSADuplicateSocketW(cli, pi.dwProcessId, &proto);
        CHECK(rc == 0, "WSADuplicateSocketW failed rc=%d wsa=%d", rc, WSAGetLastError());
        DWORD wr = 0;
        if (rc == 0) {
            CHECK(WriteFile(pw, &proto, sizeof proto, &wr, NULL) && wr == sizeof proto, "WriteFile proto failed");
        }
        CloseHandle(pw);
        closesocket(cli);

        DWORD rto = 4000;
        setsockopt(srv, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
        CHECK(send(srv, "PING-H8U9", 9, 0) == 9, "send PING failed");
        char reply[32] = {0};
        int got = recv(srv, reply, 9, 0);
        CHECK(got == 9 && memcmp(reply, "PONG-H8U9", 9) == 0, "recv PONG got=%d '%s'", got, reply);

        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "dup-child wait timed out");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "dup-child exit code %lu", ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);
    } else {
        CloseHandle(pw);
        closesocket(cli);
    }
    closesocket(srv);
}

/* =========================================================================
 * 2. send-rest end-to-end (ws2_32_sock snd_rest_give / snd_rest_take)
 * ========================================================================= */
enum { REST_BYTES = 8 << 20 };

static char *make_rest_pattern(void)
{
    char *p = (char *)malloc(REST_BYTES);
    if (!p) return NULL;
    for (int i = 0; i < REST_BYTES; i++) p[i] = (char)((i * 13 + (i >> 8)) & 0xFF);
    return p;
}

static int run_rest_child(USHORT port)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) return 20;
    char *p = make_rest_pattern();
    if (!p) return 21;
    SOCKET s = connect_loopback(port);
    if (s == INVALID_SOCKET) { free(p); return 22; }
    u_long nb = 1;
    if (ioctlsocket(s, FIONBIO, &nb) != 0) { closesocket(s); free(p); return 23; }
    if (send(s, p, REST_BYTES, 0) != REST_BYTES) { closesocket(s); free(p); return 24; }
    if (closesocket(s) != 0) { free(p); return 25; }
    free(p);
    ExitProcess(0);
}

static void test_send_rest_e2e(const char *self)
{
    char *want = make_rest_pattern();
    CHECK(want != NULL, "malloc rest pattern failed");
    if (!want) return;

    USHORT port = 0;
    SOCKET l = make_listener(&port);
    CHECK(l != INVALID_SOCKET, "send-rest listener failed");
    if (l == INVALID_SOCKET) { free(want); return; }

    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    char cmd[MAX_PATH + 48];
    snprintf(cmd, sizeof cmd, "\"%s\" rest-child %u", self, (unsigned)port);
    BOOL ok = CreateProcessA(self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess rest-child failed gle=%lu", GetLastError());
    if (ok) {
        SOCKET s = accept(l, NULL, NULL);
        CHECK(s != INVALID_SOCKET, "accept rest-child failed");
        CHECK(WaitForSingleObject(pi.hProcess, 5000) == WAIT_OBJECT_0, "rest-child did not exit");
        DWORD ec = 99;
        GetExitCodeProcess(pi.hProcess, &ec);
        CHECK(ec == 0, "rest-child exit code %lu", ec);
        CloseHandle(pi.hProcess);
        CloseHandle(pi.hThread);

        if (s != INVALID_SOCKET) {
            DWORD rto = 4000;
            setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof rto);
            char *buf = (char *)malloc(1 << 18);
            int got = 0, bad = 0, k;
            while (buf && (k = recv(s, buf, 1 << 18, 0)) > 0) {
                if (got + k > REST_BYTES || memcmp(buf, want + got, (size_t)k) != 0) { bad = 1; break; }
                got += k;
            }
            CHECK(!bad && got == REST_BYTES && k == 0, "send-rest drain bad=%d got=%d/%d last_k=%d wsa=%d",
                  bad, got, REST_BYTES, k, k < 0 ? WSAGetLastError() : 0);
            free(buf);
            closesocket(s);
        }
    }
    closesocket(l);
    free(want);
}

/* =========================================================================
 * 3. Debug port smoke (debugapi send_rec / recv_rec SCM_RIGHTS)
 * ========================================================================= */
static void test_debug_port_smoke(const char *self)
{
    STARTUPINFOA si;
    memset(&si, 0, sizeof si);
    si.cb = sizeof si;
    PROCESS_INFORMATION pi;
    memset(&pi, 0, sizeof pi);
    char cmd[MAX_PATH + 32];
    snprintf(cmd, sizeof cmd, "\"%s\" dbg-child", self);
    BOOL ok = CreateProcessA(self, cmd, NULL, NULL, FALSE, DEBUG_ONLY_THIS_PROCESS, NULL, NULL, &si, &pi);
    CHECK(ok, "CreateProcess dbg-child failed gle=%lu", GetLastError());
    if (!ok) return;

    int saw_create = 0, saw_ods = 0, saw_exit = 0;
    DWORD exit_code = 0;
    DEBUG_EVENT ev;
    while (WaitForDebugEvent(&ev, 4000)) {
        if (ev.dwDebugEventCode == CREATE_PROCESS_DEBUG_EVENT) {
            saw_create = 1;
            if (ev.u.CreateProcessInfo.hFile) CloseHandle(ev.u.CreateProcessInfo.hFile);
        } else if (ev.dwDebugEventCode == LOAD_DLL_DEBUG_EVENT) {
            if (ev.u.LoadDll.hFile) CloseHandle(ev.u.LoadDll.hFile);
        } else if (ev.dwDebugEventCode == OUTPUT_DEBUG_STRING_EVENT) {
            saw_ods = 1;
        } else if (ev.dwDebugEventCode == EXIT_PROCESS_DEBUG_EVENT) {
            saw_exit = 1;
            exit_code = ev.u.ExitProcess.dwExitCode;
            ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
            break;
        }
        ContinueDebugEvent(ev.dwProcessId, ev.dwThreadId, DBG_CONTINUE);
    }
    CHECK(saw_create && saw_ods && saw_exit && exit_code == 42,
          "debug events create=%d ods=%d exit=%d code=%lu", saw_create, saw_ods, saw_exit, exit_code);
    WaitForSingleObject(pi.hProcess, 4000);
    CloseHandle(pi.hProcess);
    CloseHandle(pi.hThread);
}

/* =========================================================================
 * 4. H8E-2-P4-KTM: NtGetNotificationResourceManager absolute timeout
 * ========================================================================= */
typedef struct {
    ULONG  Length;
    HANDLE RootDirectory;
    void  *ObjectName;
    ULONG  Attributes;
    void  *SecurityDescriptor;
    void  *SecurityQualityOfService;
} NT_OA_;

typedef LONG (WINAPI *fn_NtCreateTransactionManager)(HANDLE *, DWORD, NT_OA_ *, void *, ULONG, ULONG);
typedef LONG (WINAPI *fn_NtCreateResourceManager)(HANDLE *, DWORD, HANDLE, GUID *, NT_OA_ *, ULONG, void *);
typedef LONG (WINAPI *fn_NtGetNotificationResourceManager)(HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR);

static void test_ktm_abs_timeout(void)
{
    HMODULE ntdll = GetModuleHandleA("ntdll.dll");
    CHECK(ntdll != NULL, "GetModuleHandle(ntdll) failed");
    if (!ntdll) return;

    fn_NtCreateTransactionManager pCreateTM = (fn_NtCreateTransactionManager)GetProcAddress(ntdll, "NtCreateTransactionManager");
    fn_NtCreateResourceManager pCreateRM = (fn_NtCreateResourceManager)GetProcAddress(ntdll, "NtCreateResourceManager");
    fn_NtGetNotificationResourceManager pGetNotif = (fn_NtGetNotificationResourceManager)GetProcAddress(ntdll, "NtGetNotificationResourceManager");
    CHECK(pCreateTM && pCreateRM && pGetNotif, "KTM exports missing");
    if (!pCreateTM || !pCreateRM || !pGetNotif) return;

    NT_OA_ oa;
    memset(&oa, 0, sizeof oa);
    oa.Length = sizeof oa;

    HANDLE tm = NULL, rm = NULL;
    LONG st = pCreateTM(&tm, 0x1F003Fu, &oa, NULL, 1 /* TRANSACTION_MANAGER_VOLATILE */, 0);
    CHECK(st == 0 && tm != NULL, "NtCreateTransactionManager failed st=0x%08lx", (unsigned long)st);
    if (st != 0 || !tm) return;

    st = pCreateRM(&rm, 0x1F007Fu, tm, NULL, NULL, 1 /* RESOURCE_MANAGER_VOLATILE */, NULL);
    CHECK(st == 0 && rm != NULL, "NtCreateResourceManager failed st=0x%08lx", (unsigned long)st);
    if (st != 0 || !rm) {
        CloseHandle(tm);
        return;
    }

    BYTE notif_buf[128];
    int early = 0;
    const int iters = 30;
    for (int i = 0; i < iters; i++) {
        uint64_t t0 = ft_now_100ns();
        LARGE_INTEGER due;
        due.QuadPart = (LONGLONG)(t0 + 20000ULL); /* +2 ms absolute UTC FILETIME */
        ULONG ret_len = 0xDEAD;
        st = pGetNotif(rm, notif_buf, sizeof notif_buf, &due, &ret_len, 0, 0);
        uint64_t t1 = ft_now_100ns();
        CHECK(st == 0x00000102L, "NtGetNotificationResourceManager iter %d expected STATUS_TIMEOUT got 0x%08lx",
              i, (unsigned long)st);
        CHECK(ret_len == 0, "NtGetNotificationResourceManager iter %d expected ret_len=0 got %lu",
              i, (unsigned long)ret_len);
        if (t1 < (uint64_t)due.QuadPart) early++;
    }
    CHECK(early == 0, "H8E-2-P4-KTM NtGetNotificationResourceManager returned before GetSystemTimeAsFileTime %d/%d times",
          early, iters);

    CloseHandle(rm);
    CloseHandle(tm);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "dup-child") == 0)
        return run_dup_child();
    if (argc >= 3 && strcmp(argv[1], "rest-child") == 0)
        return run_rest_child((USHORT)atoi(argv[2]));
    if (argc >= 2 && strcmp(argv[1], "dbg-child") == 0) {
        OutputDebugStringA("H8U9-DBG");
        return 42;
    }

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    char self[MAX_PATH];
    GetModuleFileNameA(NULL, self, sizeof self);

    test_wsadup_xproc(self);
    test_send_rest_e2e(self);
    test_debug_port_smoke(self);
    test_ktm_abs_timeout();

    WSACleanup();

    if (g_fail != 0) {
        fprintf(stderr, "TEST_H8_W4A_SCM_RIGHTS_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H8_W4A_SCM_RIGHTS_1440 OK\n");
    return 0;
}
