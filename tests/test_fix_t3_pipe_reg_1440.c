/*
 * Focused regression tests for Tier 3 named-pipe / io_uring regression fixes
 * (reviews #1206 Findings #1 & #2 + PeekNamedPipe vs ReadDataAvailable):
 *   1. TerminateThread on a thread blocked in _getch() on a named-pipe stdin
 *      must release live ref, c_rd_pend, and rd_pend_bytes via PipeHold so a
 *      subsequent write of Q+1 bytes still pends (ERROR_IO_PENDING) and xpw works.
 *   2. Concurrent DisconnectNamedPipe() FD retirement on an earlier g_live_pipes
 *      entry while CreatePseudoConsole's pump calls tt_pipe_raw_read(dup_fd)
 *      (live_pipe_for_fd loop 2 fstat) must never return a wrong/closed pipe.
 *   3. PeekNamedPipe on a cross-process byte pipe with a pending quota-waiting
 *      write must return got == avail (socket bytes only, never unread qw_bytes),
 *      while FilePipeLocalInformation::ReadDataAvailable still includes qw_bytes.
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <windows.h>
#include <winternl.h>
#include <conio.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        printf("FAIL line %d (%s): ", __LINE__, #cond); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

typedef NTSTATUS (NTAPI *nt_query_file_t)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);

static ULONG pipe_read_avail(HANDLE h)
{
    nt_query_file_t qf = (nt_query_file_t)(void *)GetProcAddress(GetModuleHandleA("ntdll"), "NtQueryInformationFile");
    ULONG info[10] = { 0 };
    IO_STATUS_BLOCK io = { 0 };
    NTSTATUS st = qf(h, &io, info, sizeof info, 24 /* FilePipeLocalInformation */);
    CHECK(st == 0, "NtQueryInformationFile(24) st=0x%lx", (unsigned long)st);
    return info[5];
}

/* ---- Subtest 1: TerminateThread on _getch() releases PipeHold (rd_pend_bytes + c_rd_pend) ---- */
static HANDLE g_getch_started;
static DWORD WINAPI getch_blocker(void *arg)
{
    (void)arg;
    SetEvent(g_getch_started);
    (void)_getch();
    return 0;
}

static int child_term_getch(DWORD ppid)
{
    char n_killed[64], n_read[64];
    snprintf(n_killed, sizeof n_killed, "Local\\tt_t3p_killed_%lu", (unsigned long)ppid);
    snprintf(n_read, sizeof n_read, "Local\\tt_t3p_read_%lu", (unsigned long)ppid);
    HANDLE ev_killed = OpenEventA(EVENT_ALL_ACCESS, FALSE, n_killed);
    HANDLE ev_read = OpenEventA(EVENT_ALL_ACCESS, FALSE, n_read);
    if (!ev_killed || !ev_read) return 11;

    g_getch_started = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE th = CreateThread(NULL, 0, getch_blocker, NULL, 0, NULL);
    if (!th) return 12;
    WaitForSingleObject(g_getch_started, 3000);
    Sleep(50); /* ensure thread is parked inside tt_pipe_raw_read -> tt_poll_fd_eintr */
    if (!TerminateThread(th, 0)) return 13;
    WaitForSingleObject(th, 3000);
    CloseHandle(th);
    CloseHandle(g_getch_started);

    SetEvent(ev_killed);
    if (WaitForSingleObject(ev_read, 4000) != WAIT_OBJECT_0) return 14;

    HANDLE in = GetStdHandle(STD_INPUT_HANDLE);
    char buf[4097];
    DWORD tot = 0, nr = 0;
    while (tot < sizeof buf) {
        if (!ReadFile(in, buf + tot, (DWORD)(sizeof buf - tot), &nr, NULL) || !nr) break;
        tot += nr;
    }
    int bad = (tot != sizeof buf);
    for (DWORD i = 0; !bad && i < tot; i++) if (buf[i] != 'T') bad = 1;
    CloseHandle(ev_killed);
    CloseHandle(ev_read);
    return bad ? 15 : 0;
}

static void test_term_getch_rd_pend(const char *exe)
{
    DWORD pid = GetCurrentProcessId();
    char pname[80], n_killed[64], n_read[64], cmd[MAX_PATH + 64];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_t3p_term_%lu", (unsigned long)pid);
    snprintf(n_killed, sizeof n_killed, "Local\\tt_t3p_killed_%lu", (unsigned long)pid);
    snprintf(n_read, sizeof n_read, "Local\\tt_t3p_read_%lu", (unsigned long)pid);

    HANDLE ev_killed = CreateEventA(NULL, TRUE, FALSE, n_killed);
    HANDLE ev_read = CreateEventA(NULL, TRUE, FALSE, n_read);
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE cli = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, &sa, OPEN_EXISTING, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE, "pipe create/open err=%lu", (unsigned long)GetLastError());

    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    si.dwFlags = STARTF_USESTDHANDLES;
    si.hStdInput = cli;
    si.hStdOutput = si.hStdError = GetStdHandle(STD_OUTPUT_HANDLE);
    snprintf(cmd, sizeof cmd, "\"%s\" child_term_getch %lu", exe, (unsigned long)pid);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, TRUE, DETACHED_PROCESS, NULL, NULL, &si, &pi),
          "CreateProcess child_term_getch err=%lu", (unsigned long)GetLastError());
    CloseHandle(cli); /* only child owns client end now */
    CloseHandle(pi.hThread);

    CHECK(WaitForSingleObject(ev_killed, 4000) == WAIT_OBJECT_0, "wait ev_killed");

    static char wbuf[4097];
    memset(wbuf, 'T', sizeof wbuf);
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD nw = 0;
    BOOL ok = WriteFile(srv, wbuf, sizeof wbuf, &nw, &ov);
    DWORD gle = GetLastError();
    /* With Q=4096 and no waiting reader left after TerminateThread, 4097B MUST pend! */
    CHECK(!ok && gle == ERROR_IO_PENDING,
          "4097B write into Q=4096 after TerminateThread(_getch) must pend (ok=%d gle=%lu nw=%lu)",
          ok, (unsigned long)gle, (unsigned long)nw);

    SetEvent(ev_read);
    if (!ok && gle == ERROR_IO_PENDING) {
        CHECK(GetOverlappedResultEx(srv, &ov, &nw, 4000, FALSE) && nw == sizeof wbuf,
              "pending 4097B write completion err=%lu nw=%lu", (unsigned long)GetLastError(), (unsigned long)nw);
    }

    CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "child_term_getch exit wait");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "child_term_getch exit=%lu", (unsigned long)ec);

    CloseHandle(ov.hEvent);
    CloseHandle(pi.hProcess);
    CloseHandle(srv);
    CloseHandle(ev_killed);
    CloseHandle(ev_read);
}

/* ---- Subtest 2: Concurrent DisconnectNamedPipe + CreatePseudoConsole live_pipe_for_fd stress ---- */
static volatile LONG g_churn_stop = 0;
static char g_churn_pipe[80];

static DWORD WINAPI churn_worker(void *arg)
{
    HANDLE srv = (HANDLE)arg;
    while (!InterlockedCompareExchange(&g_churn_stop, 0, 0)) {
        HANDLE c = CreateFileA(g_churn_pipe, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
        if (c != INVALID_HANDLE_VALUE) {
            DisconnectNamedPipe(srv);
            CloseHandle(c);
        } else {
            Sleep(1);
        }
    }
    return 0;
}

static int child_pcon_read(void)
{
    int got = 0;
    while (got < 200) {
        int ch = _getch();
        if (ch != 'P') return 20 + (got & 0x3F);
        got++;
    }
    return 0;
}

static void test_pcon_disconnect_stress(const char *exe)
{
    typedef HRESULT (WINAPI *create_pc_t)(COORD, HANDLE, HANDLE, DWORD, void **);
    typedef void (WINAPI *close_pc_t)(void *);
    HMODULE k32 = GetModuleHandleA("kernel32.dll");
    create_pc_t create_pc = (create_pc_t)(void *)GetProcAddress(k32, "CreatePseudoConsole");
    close_pc_t close_pc = (close_pc_t)(void *)GetProcAddress(k32, "ClosePseudoConsole");
    CHECK(create_pc && close_pc, "PseudoConsole exports");
    if (!create_pc || !close_pc) return;

    DWORD pid = GetCurrentProcessId();
    snprintf(g_churn_pipe, sizeof g_churn_pipe, "\\\\.\\pipe\\tt_t3p_churn_%lu", (unsigned long)pid);
    /* Created FIRST so it precedes the pcon input pipe in g_live_pipes! */
    HANDLE s_churn = CreateNamedPipeA(g_churn_pipe, PIPE_ACCESS_DUPLEX,
                                      PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(s_churn != INVALID_HANDLE_VALUE, "s_churn err=%lu", (unsigned long)GetLastError());

    char mpname[80];
    snprintf(mpname, sizeof mpname, "\\\\.\\pipe\\tt_t3p_pcon_%lu", (unsigned long)pid);
    HANDLE s_msg = CreateNamedPipeA(mpname, PIPE_ACCESS_DUPLEX,
                                    PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE c_msg = CreateFileA(mpname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(s_msg != INVALID_HANDLE_VALUE && c_msg != INVALID_HANDLE_VALUE, "msg pipe err=%lu", (unsigned long)GetLastError());

    SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    HANDLE or_p = NULL, ow_p = NULL;
    CHECK(CreatePipe(&or_p, &ow_p, &sa, 0), "CreatePipe");

    void *pc = NULL;
    CHECK(create_pc((COORD){ 80, 25 }, c_msg, ow_p, 0, &pc) == S_OK, "CreatePseudoConsole");

    InterlockedExchange(&g_churn_stop, 0);
    HANDLE cth = CreateThread(NULL, 0, churn_worker, s_churn, 0, NULL);

    ULONGLONG room[32];
    SIZE_T sz = sizeof room;
    LPPROC_THREAD_ATTRIBUTE_LIST list = (void *)room;
    STARTUPINFOEXA si = { { sizeof si } };
    PROCESS_INFORMATION pi = { 0 };
    CHECK(InitializeProcThreadAttributeList(list, 1, 0, &sz) &&
          UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, pc, sizeof pc, NULL, NULL),
          "attr list");
    si.lpAttributeList = list;
    char cmd[MAX_PATH + 64];
    snprintf(cmd, sizeof cmd, "\"%s\" child_pcon_read", exe);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &si.StartupInfo, &pi),
          "CreateProcess child_pcon_read err=%lu", (unsigned long)GetLastError());
    CloseHandle(pi.hThread);

    /* Pump 200 single-byte messages so pcon_pump_main calls live_pipe_for_fd(dup_fd) repeatedly during DisconnectNamedPipe churn */
    for (int i = 0; i < 200; i++) {
        DWORD nw = 0;
        CHECK(WriteFile(s_msg, "P", 1, &nw, NULL) && nw == 1, "pcon msg write %d err=%lu", i, (unsigned long)GetLastError());
    }

    CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "child_pcon_read wait");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "child_pcon_read exit=%lu", (unsigned long)ec);

    InterlockedExchange(&g_churn_stop, 1);
    WaitForSingleObject(cth, 3000);
    CloseHandle(cth);
    DeleteProcThreadAttributeList(list);
    close_pc(pc);
    CloseHandle(pi.hProcess);
    CloseHandle(or_p);
    CloseHandle(ow_p);
    CloseHandle(c_msg);
    CloseHandle(s_msg);
    CloseHandle(s_churn);
}

/* ---- Subtest 3: PeekNamedPipe got == avail (no unread qw_bytes) while ReadDataAvailable includes qw_bytes ---- */
static int child_peek_qw(DWORD ppid)
{
    char pname[80], n_ready[64], n_done[64];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_t3p_pqw_%lu", (unsigned long)ppid);
    snprintf(n_ready, sizeof n_ready, "Local\\tt_t3p_pqw_rdy_%lu", (unsigned long)ppid);
    snprintf(n_done, sizeof n_done, "Local\\tt_t3p_pqw_dn_%lu", (unsigned long)ppid);
    HANDLE ev_rdy = OpenEventA(EVENT_ALL_ACCESS, FALSE, n_ready);
    HANDLE ev_dn = OpenEventA(EVENT_ALL_ACCESS, FALSE, n_done);
    HANDLE c = CreateFileA(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (!ev_rdy || !ev_dn || c == INVALID_HANDLE_VALUE) return 31;

    static char fill[4096], extra[64];
    memset(fill, 'A', sizeof fill);
    memset(extra, 'B', sizeof extra);
    OVERLAPPED ov1 = { 0 }, ov2 = { 0 };
    ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD nw = 0;
    if (!WriteFile(c, fill, sizeof fill, &nw, &ov1) || nw != sizeof fill) return 32;
    if (WriteFile(c, extra, sizeof extra, &nw, &ov2) || GetLastError() != ERROR_IO_PENDING) return 33;

    SetEvent(ev_rdy);
    BOOL ok = GetOverlappedResultEx(c, &ov2, &nw, 4000, FALSE) && nw == sizeof extra;
    WaitForSingleObject(ev_dn, 3000);
    CloseHandle(ov1.hEvent);
    CloseHandle(ov2.hEvent);
    CloseHandle(c);
    CloseHandle(ev_rdy);
    CloseHandle(ev_dn);
    return ok ? 0 : 34;
}

static void test_peek_vs_read_avail(const char *exe)
{
    DWORD pid = GetCurrentProcessId();
    char pname[80], n_ready[64], n_done[64], cmd[MAX_PATH + 64];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_t3p_pqw_%lu", (unsigned long)pid);
    snprintf(n_ready, sizeof n_ready, "Local\\tt_t3p_pqw_rdy_%lu", (unsigned long)pid);
    snprintf(n_done, sizeof n_done, "Local\\tt_t3p_pqw_dn_%lu", (unsigned long)pid);
    HANDLE ev_rdy = CreateEventA(NULL, TRUE, FALSE, n_ready);
    HANDLE ev_dn = CreateEventA(NULL, TRUE, FALSE, n_done);
    HANDLE s = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(s != INVALID_HANDLE_VALUE, "pqw server err=%lu", (unsigned long)GetLastError());

    STARTUPINFOA si = { sizeof si };
    PROCESS_INFORMATION pi = { 0 };
    snprintf(cmd, sizeof cmd, "\"%s\" child_peek_qw %lu", exe, (unsigned long)pid);
    CHECK(CreateProcessA(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi), "CreateProcess child_peek_qw");
    CloseHandle(pi.hThread);
    CHECK(ConnectNamedPipe(s, NULL) || GetLastError() == ERROR_PIPE_CONNECTED, "ConnectNamedPipe pqw");
    CHECK(WaitForSingleObject(ev_rdy, 4000) == WAIT_OBJECT_0, "wait pqw ready");

    ULONG rda = pipe_read_avail(s);
    CHECK(rda == 4160, "ReadDataAvailable=%lu want 4160", (unsigned long)rda);

    static char pbuf[4160];
    DWORD got = 0, avail = 0;
    CHECK(PeekNamedPipe(s, pbuf, sizeof pbuf, &got, &avail, NULL), "PeekNamedPipe err=%lu", (unsigned long)GetLastError());
    CHECK(avail == 4096 && got == 4096, "PeekNamedPipe got=%lu avail=%lu (want both 4096)", (unsigned long)got, (unsigned long)avail);

    DWORD tot = 0, nr = 0;
    while (tot < 4160 && ReadFile(s, pbuf + tot, 4160 - tot, &nr, NULL) && nr) tot += nr;
    CHECK(tot == 4160 && pbuf[0] == 'A' && pbuf[4095] == 'A' && pbuf[4096] == 'B' && pbuf[4159] == 'B',
          "drain pqw tot=%lu", (unsigned long)tot);

    SetEvent(ev_dn);
    CHECK(WaitForSingleObject(pi.hProcess, 4000) == WAIT_OBJECT_0, "child_peek_qw wait");
    DWORD ec = 99;
    GetExitCodeProcess(pi.hProcess, &ec);
    CHECK(ec == 0, "child_peek_qw exit=%lu", (unsigned long)ec);
    CloseHandle(pi.hProcess);
    CloseHandle(s);
    CloseHandle(ev_rdy);
    CloseHandle(ev_dn);
}

int main(int argc, char **argv)
{
    if (argc >= 3 && !strcmp(argv[1], "child_term_getch"))
        return child_term_getch((DWORD)strtoul(argv[2], NULL, 10));
    if (argc >= 2 && !strcmp(argv[1], "child_pcon_read"))
        return child_pcon_read();
    if (argc >= 3 && !strcmp(argv[1], "child_peek_qw"))
        return child_peek_qw((DWORD)strtoul(argv[2], NULL, 10));

    char exe[MAX_PATH];
    GetModuleFileNameA(NULL, exe, sizeof exe);

    test_term_getch_rd_pend(exe);
    test_pcon_disconnect_stress(exe);
    test_peek_vs_read_avail(exe);

    if (g_fails) {
        printf("TEST_FIX_T3_PIPE_REG_1440 FAILED (%ld)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_FIX_T3_PIPE_REG_1440 OK\n");
    return 0;
}
