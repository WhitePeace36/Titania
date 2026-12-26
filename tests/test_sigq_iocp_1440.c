/*
 * Regression test for Wave 2 SIG_IOWAKE/SIG_SOCKWAKE SigQ coalescing & IOCP/Winsock fixes:
 *   - SIB-SIGQ-2: QueueUserAPC burst while thread is in blocking Winsock recv (suspended)
 *   - SIB-SIGQ-3: multi-socket WSAPoll close abort burst + SigQ drain on exit
 *   - SIB-SIGQ-4: Winsock reactor defer_release / wake_sleeping_reactors SigQ stability
 *   - H17E-1 / H17E-8 / SIB-H17HR-10: named IOCP/WCP handle-resurrection TOCTOU & atomic OBJ_INHERIT
 *   - SIB-H17HR-9: sock_publish atomic OBJ_INHERIT + internal socket bit 4 (WSACleanup)
 *   - H17E-5: cancel_wait(..., drain=true) waits for non-uring worker() past 100 ms (no OVERLAPPED UAF)
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        printf("FAIL line %d: %s: ", __LINE__, #c); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;
typedef struct { USHORT Length, MaximumLength; PWSTR Buffer; } USTR_;
typedef struct { ULONG Length; HANDLE RootDirectory; USTR_ *ObjectName; ULONG Attributes; PVOID SecurityDescriptor, SecurityQualityOfService; } OA_;

#define OBJ_INHERIT_          0x00000002UL
#define OBJ_CASE_INSENSITIVE_ 0x00000040UL
#define OBJ_OPENIF_           0x00000080UL
#define IO_COMPLETION_ALL_    0x001F0003UL
#define WCP_ALL_              0x001F0001UL

typedef NTSTATUS (NTAPI *fn_NtCreateIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *, ULONG);
typedef NTSTATUS (NTAPI *fn_NtOpenIoCompletion)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (NTAPI *fn_NtCreateWaitCompletionPacket)(HANDLE *, ACCESS_MASK, OA_ *);
typedef NTSTATUS (NTAPI *fn_NtAssociateWaitCompletionPacket)(HANDLE, HANDLE, HANDLE, PVOID, PVOID, NTSTATUS, ULONG_PTR, BOOLEAN *);
typedef NTSTATUS (NTAPI *fn_NtCancelWaitCompletionPacket)(HANDLE, BOOLEAN);
typedef NTSTATUS (NTAPI *fn_NtAllocateReserveObject)(HANDLE *, OA_ *, ULONG);

static fn_NtCreateIoCompletion pNtCreateIoCompletion;
static fn_NtOpenIoCompletion pNtOpenIoCompletion;
static fn_NtCreateWaitCompletionPacket pNtCreateWaitCompletionPacket;
static fn_NtAssociateWaitCompletionPacket pNtAssociateWaitCompletionPacket;
static fn_NtCancelWaitCompletionPacket pNtCancelWaitCompletionPacket;
static fn_NtAllocateReserveObject pNtAllocateReserveObject;

static int read_sigq(long *cur, long *lim)
{
    HANDLE h = CreateFileA("Z:\\proc\\self\\status", GENERIC_READ,
                           FILE_SHARE_READ | FILE_SHARE_WRITE, NULL,
                           OPEN_EXISTING, 0, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    char buf[4096];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, sizeof(buf) - 1, &got, NULL);
    CloseHandle(h);
    if (!ok || got == 0) return 0;
    buf[got] = '\0';
    const char *p = strstr(buf, "SigQ:");
    if (!p) return 0;
    return sscanf(p + 5, "%ld/%ld", cur, lim) == 2;
}

static int make_tcp_pair(SOCKET *out_a, SOCKET *out_b)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = sizeof sa;
    if (bind(ls, (struct sockaddr *)&sa, slen) != 0 ||
        listen(ls, 8) != 0 ||
        getsockname(ls, (struct sockaddr *)&sa, &slen) != 0) {
        closesocket(ls);
        return 0;
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) { closesocket(ls); return 0; }
    if (connect(c, (struct sockaddr *)&sa, slen) != 0) {
        closesocket(c); closesocket(ls);
        return 0;
    }
    SOCKET a = accept(ls, NULL, NULL);
    closesocket(ls);
    if (a == INVALID_SOCKET) { closesocket(c); return 0; }
    *out_a = a;
    *out_b = c;
    return 1;
}

/* ---- 1. SIB-SIGQ-2: QueueUserAPC burst while thread is suspended in blocking recv ---- */
static volatile LONG g_apc_ran;
static VOID CALLBACK apc_count_cb(ULONG_PTR param)
{
    (void)param;
    InterlockedIncrement(&g_apc_ran);
}

typedef struct {
    SOCKET s;
    HANDLE ev_ready;
    int got;
} recv_worker_t;

static DWORD WINAPI recv_worker(void *arg)
{
    recv_worker_t *w = (recv_worker_t *)arg;
    char buf[16];
    SetEvent(w->ev_ready);
    w->got = recv(w->s, buf, sizeof buf, 0);
    return 0;
}

static void test_sigq2_apc_burst_in_recv(void)
{
    long base = 0, lim = 0, mid = 0, after = 0;
    CHECK(read_sigq(&base, &lim), "cannot read SigQ");

    SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET;
    CHECK(make_tcp_pair(&a, &b), "make_tcp_pair failed");
    if (a == INVALID_SOCKET) return;

    InterlockedExchange(&g_apc_ran, 0);
    recv_worker_t rw = { b, CreateEventA(NULL, TRUE, FALSE, NULL), -99 };
    HANDLE th = CreateThread(NULL, 0, recv_worker, &rw, 0, NULL);
    CHECK(th != NULL, "CreateThread failed");
    if (!th) { closesocket(a); closesocket(b); CloseHandle(rw.ev_ready); return; }

    CHECK(WaitForSingleObject(rw.ev_ready, 2000) == WAIT_OBJECT_0, "worker ready timeout");
    Sleep(20); /* let worker enter ppoll with sock_wait == 1 */

    CHECK(SuspendThread(th) != (DWORD)-1, "SuspendThread failed (%lu)", GetLastError());
    const int N = 1500;
    for (int i = 0; i < N; i++)
        CHECK(QueueUserAPC(apc_count_cb, th, (ULONG_PTR)i) != 0, "QueueUserAPC %d failed", i);

    CHECK(read_sigq(&mid, &lim), "read_sigq mid failed");
    long delta = mid - base;
    /* Without coalescing, 1500 SIG_SOCKWAKE signals pile up in SigQ while suspended. */
    CHECK(delta < 64, "SIB-SIGQ-2: SigQ spiked by %ld during %d APCs in recv (base=%ld mid=%ld)",
          delta, N, base, mid);

    CHECK(ResumeThread(th) != (DWORD)-1, "ResumeThread failed (%lu)", GetLastError());
    DWORD deadline = GetTickCount() + 2000;
    while (InterlockedCompareExchange(&g_apc_ran, 0, 0) < N && (int)(deadline - GetTickCount()) > 0)
        Sleep(2);
    CHECK(InterlockedCompareExchange(&g_apc_ran, 0, 0) == N,
          "expected %d APCs to run in recv, got %ld", N, InterlockedCompareExchange(&g_apc_ran, 0, 0));

    char ch = 'X';
    CHECK(send(a, &ch, 1, 0) == 1, "send wake byte failed");
    CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "recv worker exit timeout");
    CHECK(rw.got == 1, "recv returned %d", rw.got);

    CHECK(read_sigq(&after, &lim), "read_sigq after failed");
    CHECK(after - base < 32, "SIB-SIGQ-2: SigQ not drained after recv (delta=%ld)", after - base);

    CloseHandle(th);
    CloseHandle(rw.ev_ready);
    closesocket(a);
    closesocket(b);
}

/* ---- 2. SIB-SIGQ-3: multi-socket WSAPoll close abort burst + SigQ drain ---- */
#define POLL_BURST_N 160
typedef struct {
    WSAPOLLFD fds[POLL_BURST_N];
    HANDLE ev_ready;
    HANDLE ev_done;
    HANDLE ev_exit;
    int rc;
} poll_worker_t;

static DWORD WINAPI poll_worker(void *arg)
{
    poll_worker_t *w = (poll_worker_t *)arg;
    SetEvent(w->ev_ready);
    w->rc = WSAPoll(w->fds, POLL_BURST_N, 5000);
    SetEvent(w->ev_done);
    /* Stay alive until main samples SigQ so undrained signals are visible! */
    WaitForSingleObject(w->ev_exit, 5000);
    return 0;
}

static void test_sigq3_wsapoll_close_drain(void)
{
    long base = 0, lim = 0, after = 0;
    CHECK(read_sigq(&base, &lim), "cannot read SigQ");

    poll_worker_t *pw = (poll_worker_t *)calloc(1, sizeof *pw);
    CHECK(pw != NULL, "calloc failed");
    if (!pw) return;
    pw->ev_ready = CreateEventA(NULL, TRUE, FALSE, NULL);
    pw->ev_done = CreateEventA(NULL, TRUE, FALSE, NULL);
    pw->ev_exit = CreateEventA(NULL, TRUE, FALSE, NULL);

    int opened = 0;
    for (int i = 0; i < POLL_BURST_N; i++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) break;
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (bind(s, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(s, 1) != 0) {
            closesocket(s);
            break;
        }
        pw->fds[i].fd = s;
        pw->fds[i].events = POLLRDNORM;
        opened++;
    }
    CHECK(opened == POLL_BURST_N, "opened only %d/%d sockets", opened, POLL_BURST_N);
    if (opened == POLL_BURST_N) {
        HANDLE th = CreateThread(NULL, 0, poll_worker, pw, 0, NULL);
        CHECK(th != NULL, "CreateThread poll_worker failed");
        if (th) {
            CHECK(WaitForSingleObject(pw->ev_ready, 2000) == WAIT_OBJECT_0, "poll_worker ready timeout");
            Sleep(20);
            for (int i = 0; i < POLL_BURST_N; i++)
                closesocket(pw->fds[i].fd);
            CHECK(WaitForSingleObject(pw->ev_done, 2000) == WAIT_OBJECT_0, "WSAPoll abort timeout");
            CHECK(read_sigq(&after, &lim), "read_sigq after WSAPoll failed");
            long delta = after - base;
            /* Without coalescing+drain, closing 160 sockets leaks ~159 SIG_SOCKWAKE signals. */
            CHECK(delta < 32, "SIB-SIGQ-3: SigQ leaked %ld signals after closing %d WSAPoll sockets (base=%ld after=%ld)",
                  delta, POLL_BURST_N, base, after);
            SetEvent(pw->ev_exit);
            CHECK(WaitForSingleObject(th, 2000) == WAIT_OBJECT_0, "poll_worker exit timeout");
            CloseHandle(th);
        }
    } else {
        for (int i = 0; i < opened; i++) closesocket(pw->fds[i].fd);
    }
    CloseHandle(pw->ev_ready);
    CloseHandle(pw->ev_done);
    CloseHandle(pw->ev_exit);
    free(pw);
}

/* ---- 3. SIB-SIGQ-4: Winsock reactor defer_release / wake_sleeping_reactors SigQ stability ---- */
static void test_sigq4_reactor_churn(void)
{
    long base = 0, lim = 0, after = 0;
    CHECK(read_sigq(&base, &lim), "cannot read SigQ");

    /* Keep 8 armed sockets briefly so all 4 reactor threads spin up, then churn overlapped recv+close. */
    SOCKET a[8], b[8];
    WSAOVERLAPPED ov[8];
    char buf[8][16];
    WSABUF wb[8];
    for (int round = 0; round < 30; round++) {
        int n = 0;
        for (int i = 0; i < 8; i++) {
            if (!make_tcp_pair(&a[i], &b[i])) break;
            memset(&ov[i], 0, sizeof ov[i]);
            wb[i].buf = buf[i];
            wb[i].len = sizeof buf[i];
            DWORD got = 0, fl = 0;
            WSARecv(b[i], &wb[i], 1, &got, &fl, &ov[i], NULL);
            n++;
        }
        for (int i = 0; i < n; i++) {
            closesocket(b[i]);
            closesocket(a[i]);
        }
    }
    Sleep(30);
    CHECK(read_sigq(&after, &lim), "read_sigq reactor failed");
    CHECK(after - base < 32, "SIB-SIGQ-4: SigQ grew by %ld during reactor churn (base=%ld after=%ld)",
          after - base, base, after);
}

/* ---- 4. H17E-1 / H17E-8 / SIB-H17HR-10: named IOCP/WCP reopen + atomic OBJ_INHERIT ---- */
static void init_ustr(USTR_ *u, WCHAR *buf)
{
    size_t n = wcslen(buf);
    u->Length = (USHORT)(n * 2);
    u->MaximumLength = (USHORT)((n + 1) * 2);
    u->Buffer = buf;
}

typedef struct {
    WCHAR iocp_name[96];
    WCHAR wcp_name[96];
    volatile LONG stop;
    volatile LONG iocp_reopens;
    volatile LONG wcp_reopens;
    HANDLE signaled_ev;
    HANDLE scratch_port;
} reopen_race_t;

static DWORD WINAPI reopen_race_thread(void *arg)
{
    reopen_race_t *r = (reopen_race_t *)arg;
    USTR_ ui, uw;
    init_ustr(&ui, r->iocp_name);
    init_ustr(&uw, r->wcp_name);
    OA_ oai = { sizeof oai, NULL, &ui, OBJ_CASE_INSENSITIVE_ | OBJ_INHERIT_, NULL, NULL };
    OA_ oaw = { sizeof oaw, NULL, &uw, OBJ_CASE_INSENSITIVE_ | OBJ_OPENIF_ | OBJ_INHERIT_, NULL, NULL };
    while (!InterlockedCompareExchange(&r->stop, 0, 0)) {
        HANDLE h = NULL;
        NTSTATUS st = pNtOpenIoCompletion(&h, IO_COMPLETION_ALL_, &oai);
        if (st == 0 && h) {
            DWORD fl = 0;
            CHECK(GetHandleInformation(h, &fl) && (fl & HANDLE_FLAG_INHERIT),
                  "NtOpenIoCompletion missing OBJ_INHERIT (fl=%#lx)", fl);
            /* If H17E-1 resurrected a closed port, Post/Get fails with ERROR_ABANDONED_WAIT_0! */
            CHECK(PostQueuedCompletionStatus(h, 42, 0x1234, NULL),
                  "H17E-1: PostQueuedCompletionStatus failed on reopened IOCP (%lu)", GetLastError());
            DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED ov = NULL;
            BOOL ok = GetQueuedCompletionStatus(h, &bytes, &key, &ov, 500);
            CHECK(ok && bytes == 42 && key == 0x1234,
                  "H17E-1: reopened IOCP dead/abandoned (ok=%d err=%lu bytes=%lu)", ok, GetLastError(), bytes);
            CloseHandle(h);
            InterlockedIncrement(&r->iocp_reopens);
        }
        HANDLE hw = NULL;
        st = pNtCreateWaitCompletionPacket(&hw, WCP_ALL_, &oaw);
        if ((st == 0 || st == 0x40000000L) && hw) {
            DWORD fl = 0;
            CHECK(GetHandleInformation(hw, &fl) && (fl & HANDLE_FLAG_INHERIT),
                  "NtCreateWaitCompletionPacket(OBJ_OPENIF) missing OBJ_INHERIT (fl=%#lx)", fl);
            BOOLEAN already = FALSE;
            NTSTATUS ast = pNtAssociateWaitCompletionPacket(hw, r->scratch_port, r->signaled_ev,
                                                            (PVOID)0x77, NULL, 0, 0, &already);
            /* STATUS_SUCCESS (0) or STATUS_INVALID_PARAMETER_1 if already associated by creator */
            CHECK(ast == 0 || ast == (NTSTATUS)0xC00000EF,
                  "H17E-1: NtAssociateWaitCompletionPacket failed on reopened WCP (st=%#lx)", (unsigned long)ast);
            pNtCancelWaitCompletionPacket(hw, TRUE);
            CloseHandle(hw);
            InterlockedIncrement(&r->wcp_reopens);
        }
    }
    return 0;
}

static void test_iocp_wcp_inherit_and_reopen(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateIoCompletion = (fn_NtCreateIoCompletion)GetProcAddress(nt, "NtCreateIoCompletion");
    pNtOpenIoCompletion = (fn_NtOpenIoCompletion)GetProcAddress(nt, "NtOpenIoCompletion");
    pNtCreateWaitCompletionPacket = (fn_NtCreateWaitCompletionPacket)GetProcAddress(nt, "NtCreateWaitCompletionPacket");
    pNtAssociateWaitCompletionPacket = (fn_NtAssociateWaitCompletionPacket)GetProcAddress(nt, "NtAssociateWaitCompletionPacket");
    pNtCancelWaitCompletionPacket = (fn_NtCancelWaitCompletionPacket)GetProcAddress(nt, "NtCancelWaitCompletionPacket");
    pNtAllocateReserveObject = (fn_NtAllocateReserveObject)GetProcAddress(nt, "NtAllocateReserveObject");
    CHECK(pNtCreateIoCompletion && pNtOpenIoCompletion && pNtCreateWaitCompletionPacket &&
          pNtAssociateWaitCompletionPacket && pNtCancelWaitCompletionPacket && pNtAllocateReserveObject,
          "missing ntdll IOCP/WCP exports");
    if (!pNtCreateIoCompletion || !pNtCreateWaitCompletionPacket) return;

    DWORD pid = GetCurrentProcessId();
    WCHAR iname[96], wname[96];
    swprintf(iname, 96, L"\\BaseNamedObjects\\tt_sigq_iocp_%lu", (unsigned long)pid);
    swprintf(wname, 96, L"\\BaseNamedObjects\\tt_sigq_wcp_%lu", (unsigned long)pid);
    USTR_ ui, uw;
    init_ustr(&ui, iname);
    init_ustr(&uw, wname);

    /* 1. Unnamed IOCP with/without OBJ_INHERIT */
    OA_ oa_inh = { sizeof oa_inh, NULL, NULL, OBJ_INHERIT_, NULL, NULL };
    OA_ oa_no = { sizeof oa_no, NULL, NULL, 0, NULL, NULL };
    HANDLE h1 = NULL, h2 = NULL;
    DWORD fl = 0;
    CHECK(pNtCreateIoCompletion(&h1, IO_COMPLETION_ALL_, &oa_inh, 0) == 0 && h1, "unnamed IOCP inh failed");
    CHECK(GetHandleInformation(h1, &fl) && (fl & HANDLE_FLAG_INHERIT), "unnamed IOCP missing inherit");
    CloseHandle(h1);
    CHECK(pNtCreateIoCompletion(&h2, IO_COMPLETION_ALL_, &oa_no, 0) == 0 && h2, "unnamed IOCP no-inh failed");
    CHECK(GetHandleInformation(h2, &fl) && !(fl & HANDLE_FLAG_INHERIT), "unnamed IOCP unexpected inherit");
    CloseHandle(h2);

    /* 2. Named IOCP create + OBJ_OPENIF + NtOpenIoCompletion with OBJ_INHERIT */
    OA_ oai_new = { sizeof oai_new, NULL, &ui, OBJ_CASE_INSENSITIVE_ | OBJ_INHERIT_, NULL, NULL };
    OA_ oai_openif = { sizeof oai_openif, NULL, &ui, OBJ_CASE_INSENSITIVE_ | OBJ_OPENIF_ | OBJ_INHERIT_, NULL, NULL };
    HANDLE hi1 = NULL, hi2 = NULL, hi3 = NULL;
    CHECK(pNtCreateIoCompletion(&hi1, IO_COMPLETION_ALL_, &oai_new, 0) == 0 && hi1, "named IOCP create failed");
    CHECK(GetHandleInformation(hi1, &fl) && (fl & HANDLE_FLAG_INHERIT), "named IOCP missing inherit");
    CHECK(pNtCreateIoCompletion(&hi2, IO_COMPLETION_ALL_, &oai_openif, 0) == 0x40000000L && hi2, "named IOCP OPENIF failed");
    CHECK(GetHandleInformation(hi2, &fl) && (fl & HANDLE_FLAG_INHERIT), "named IOCP OPENIF missing inherit");
    CHECK(pNtOpenIoCompletion(&hi3, IO_COMPLETION_ALL_, &oai_new) == 0 && hi3, "named IOCP open failed");
    CHECK(GetHandleInformation(hi3, &fl) && (fl & HANDLE_FLAG_INHERIT), "named IOCP open missing inherit");
    CloseHandle(hi3); CloseHandle(hi2); CloseHandle(hi1);

    /* 3. Unnamed + named + OBJ_OPENIF WCP with OBJ_INHERIT */
    OA_ oaw_new = { sizeof oaw_new, NULL, &uw, OBJ_CASE_INSENSITIVE_ | OBJ_INHERIT_, NULL, NULL };
    OA_ oaw_openif = { sizeof oaw_openif, NULL, &uw, OBJ_CASE_INSENSITIVE_ | OBJ_OPENIF_ | OBJ_INHERIT_, NULL, NULL };
    HANDLE hw0 = NULL, hw1 = NULL, hw2 = NULL;
    CHECK(pNtCreateWaitCompletionPacket(&hw0, WCP_ALL_, &oa_inh) == 0 && hw0, "unnamed WCP inh failed");
    CHECK(GetHandleInformation(hw0, &fl) && (fl & HANDLE_FLAG_INHERIT), "unnamed WCP missing inherit");
    CloseHandle(hw0);
    CHECK(pNtCreateWaitCompletionPacket(&hw1, WCP_ALL_, &oaw_new) == 0 && hw1, "named WCP create failed");
    CHECK(GetHandleInformation(hw1, &fl) && (fl & HANDLE_FLAG_INHERIT), "named WCP missing inherit");
    CHECK(pNtCreateWaitCompletionPacket(&hw2, WCP_ALL_, &oaw_openif) == 0x40000000L && hw2, "named WCP OPENIF failed");
    CHECK(GetHandleInformation(hw2, &fl) && (fl & HANDLE_FLAG_INHERIT), "named WCP OPENIF missing inherit");
    CloseHandle(hw2); CloseHandle(hw1);

    /* 4. NtAllocateReserveObject with OBJ_INHERIT */
    HANDLE hr = NULL;
    CHECK(pNtAllocateReserveObject(&hr, &oa_inh, 1) == 0 && hr, "NtAllocateReserveObject failed");
    CHECK(GetHandleInformation(hr, &fl) && (fl & HANDLE_FLAG_INHERIT), "ReserveObject missing inherit");
    CloseHandle(hr);

    /* 5. Concurrent reopen vs last-CloseHandle race stress */
    reopen_race_t rr;
    memset(&rr, 0, sizeof rr);
    swprintf(rr.iocp_name, 96, L"\\BaseNamedObjects\\tt_sigq_race_i_%lu", (unsigned long)pid);
    swprintf(rr.wcp_name, 96, L"\\BaseNamedObjects\\tt_sigq_race_w_%lu", (unsigned long)pid);
    rr.signaled_ev = CreateEventA(NULL, TRUE, TRUE, NULL);
    rr.scratch_port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    HANDLE th = CreateThread(NULL, 0, reopen_race_thread, &rr, 0, NULL);
    CHECK(th != NULL, "reopen_race_thread failed");
    if (th) {
        USTR_ ri, rw;
        init_ustr(&ri, rr.iocp_name);
        init_ustr(&rw, rr.wcp_name);
        OA_ oai = { sizeof oai, NULL, &ri, OBJ_CASE_INSENSITIVE_ | OBJ_OPENIF_, NULL, NULL };
        OA_ oaw = { sizeof oaw, NULL, &rw, OBJ_CASE_INSENSITIVE_ | OBJ_OPENIF_, NULL, NULL };
        for (int i = 0; i < 300; i++) {
            HANDLE h = NULL;
            if (pNtCreateIoCompletion(&h, IO_COMPLETION_ALL_, &oai, 0) >= 0 && h) CloseHandle(h);
            HANDLE hw = NULL;
            if (pNtCreateWaitCompletionPacket(&hw, WCP_ALL_, &oaw) >= 0 && hw) CloseHandle(hw);
        }
        InterlockedExchange(&rr.stop, 1);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "reopen_race_thread exit timeout");
        CloseHandle(th);
    }
    CloseHandle(rr.scratch_port);
    CloseHandle(rr.signaled_ev);
}

/* ---- 5. SIB-H17HR-9: sock_publish atomic OBJ_INHERIT + internal socket bit 4 ---- */
static void test_sock_publish_inherit_and_cleanup(void)
{
    SOCKET s_inh = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    SOCKET s_no = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    CHECK(s_inh != INVALID_SOCKET && s_no != INVALID_SOCKET, "WSASocketW failed");
    DWORD fl = 0;
    CHECK(GetHandleInformation((HANDLE)s_inh, &fl) && (fl & HANDLE_FLAG_INHERIT),
          "SIB-H17HR-9: default socket missing HANDLE_FLAG_INHERIT (fl=%#lx)", fl);
    CHECK(GetHandleInformation((HANDLE)s_no, &fl) && !(fl & HANDLE_FLAG_INHERIT),
          "SIB-H17HR-9: WSA_FLAG_NO_HANDLE_INHERIT socket unexpectedly inheritable (fl=%#lx)", fl);

    SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET;
    CHECK(make_tcp_pair(&a, &b), "make_tcp_pair for accept inherit failed");
    if (a != INVALID_SOCKET) {
        CHECK(GetHandleInformation((HANDLE)a, &fl) && (fl & HANDLE_FLAG_INHERIT),
              "SIB-H17HR-9: accept() socket missing HANDLE_FLAG_INHERIT (fl=%#lx)", fl);
        closesocket(a);
        closesocket(b);
    }

    /* Leave s_inh and s_no open across final WSACleanup; bit 4 must ensure WSACleanup closes them. */
    WSACleanup();
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "re-WSAStartup failed");
    struct sockaddr_in sa; int slen = sizeof sa;
    CHECK(getsockname(s_inh, (struct sockaddr *)&sa, &slen) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "SIB-H17HR-9: s_inh survived WSACleanup (err=%d)", WSAGetLastError());
    CHECK(getsockname(s_no, (struct sockaddr *)&sa, &slen) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "SIB-H17HR-9: s_no survived WSACleanup (err=%d)", WSAGetLastError());
}

/* ---- 6. H17E-5: cancel_wait(..., drain=true) waits for non-uring worker() past 100 ms ---- */
typedef struct {
    HANDLE pipe;
    OVERLAPPED *ov;
} exit_drain_arg_t;

static DWORD WINAPI exit_drain_worker(void *arg)
{
    exit_drain_arg_t *a = (exit_drain_arg_t *)arg;
    BOOL ok = ConnectNamedPipe(a->pipe, a->ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "thread ConnectNamedPipe expected ERROR_IO_PENDING (ok=%d err=%lu)", ok, GetLastError());
    Sleep(20); /* let fallback worker() enter poll(), then exit thread while op is pending */
    return 0;
}

static int run_drain_child(void)
{
    char pname[96];
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_sigq_drain_%lu", (unsigned long)GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                                  PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                                  1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "CreateNamedPipeA failed (%lu)", GetLastError());
    if (srv == INVALID_HANDLE_VALUE) return 1;

    /* 6a. CloseHandle drain on non-uring ConnectNamedPipe worker() */
    char *page = (char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(page != NULL, "VirtualAlloc failed");
    OVERLAPPED *ov = (OVERLAPPED *)page;
    memset(ov, 0, sizeof *ov);
    ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

    BOOL ok = ConnectNamedPipe(srv, ov);
    CHECK(!ok && GetLastError() == ERROR_IO_PENDING, "ConnectNamedPipe expected ERROR_IO_PENDING (ok=%d err=%lu)", ok, GetLastError());
    CHECK(ov->Internal == (ULONG_PTR)0x103, "ov->Internal expected STATUS_PENDING, got %#Ix", ov->Internal);

    Sleep(20); /* let fallback worker() enter poll() */
    ULONGLONG t0 = GetTickCount64();
    CHECK(CloseHandle(srv), "CloseHandle(srv) failed");
    ULONGLONG dt = GetTickCount64() - t0;
    ULONG_PTR st = *(volatile ULONG_PTR *)&ov->Internal;

    /* With TITANIA_TEST_IO_PAUSE=220 and TITANIA_IO_URING=0, worker() sleeps 220ms before complete_pending().
     * Before H17E-5 fix, cancel_wait(..., drain=true) aborts at 100ms while st is STILL 0x103 (STATUS_PENDING)! */
    CHECK(st != (ULONG_PTR)0x103, "H17E-5: CloseHandle returned with worker() still in-flight (ov->Internal=STATUS_PENDING, dt=%llums)",
          (unsigned long long)dt);
    CHECK(dt >= 180, "H17E-5: CloseHandle returned too early (%llums < 180ms)", (unsigned long long)dt);

    CloseHandle(ov->hEvent);
    VirtualFree(page, 0, MEM_RELEASE);

    /* 6b. Thread-exit (tt_io_thread_exit) drain on non-uring worker() */
    snprintf(pname, sizeof pname, "\\\\.\\pipe\\tt_sigq_drain2_%lu", (unsigned long)GetCurrentProcessId());
    srv = CreateNamedPipeA(pname, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED,
                           PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT,
                           1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "pipe2 open failed");
    if (srv != INVALID_HANDLE_VALUE) {
        page = (char *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        ov = (OVERLAPPED *)page;
        memset(ov, 0, sizeof *ov);
        ov->hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
        exit_drain_arg_t ea = { srv, ov };
        t0 = GetTickCount64();
        HANDLE th = CreateThread(NULL, 0, exit_drain_worker, &ea, 0, NULL);
        CHECK(th != NULL, "exit_drain_worker CreateThread failed");
        if (th) {
            CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0, "exit_drain_worker join timeout");
            dt = GetTickCount64() - t0;
            st = *(volatile ULONG_PTR *)&ov->Internal;
            CHECK(st != (ULONG_PTR)0x103, "H17E-5: thread exit returned with worker() still in-flight (ov->Internal=STATUS_PENDING, dt=%llums)",
                  (unsigned long long)dt);
            CHECK(dt >= 180, "H17E-5: thread exit returned too early (%llums < 180ms)", (unsigned long long)dt);
            CloseHandle(th);
        }
        CloseHandle(ov->hEvent);
        VirtualFree(page, 0, MEM_RELEASE);
        CloseHandle(srv);
    }

    if (g_fails) {
        printf("TEST_SIGQ_IOCP_1440 DRAIN FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIGQ_IOCP_1440 DRAIN OK\n");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1 && strcmp(argv[1], "--drain-test") == 0)
        return run_drain_child();

    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    test_sigq2_apc_burst_in_recv();
    test_sigq3_wsapoll_close_drain();
    test_sigq4_reactor_churn();
    test_iocp_wcp_inherit_and_reopen();
    test_sock_publish_inherit_and_cleanup();

    WSACleanup();
    if (g_fails) {
        printf("TEST_SIGQ_IOCP_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_SIGQ_IOCP_1440 OK\n");
    return 0;
}
