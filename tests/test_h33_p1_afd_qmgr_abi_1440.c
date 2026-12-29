/*
 * Bug Hunt 33 P1/P2 Wave 3 dual-arch regression test:
 *   1. H33-CIO-05 (ws2_32_ws1.cpp): WSAProviderConfigChange invalid handle, CancelIoEx (with & without hEvent),
 *      CancelIo, thread-exit cancel, and CloseHandle cancel all set OVERLAPPED::Internal == STATUS_CANCELLED
 *      and wake GetOverlappedResult without hanging.
 *   2. H33-CONT-03 + H33-CIO-07 (ws2_32_afd.cpp): concurrent multi-thread IOCTL_AFD_POLL submit/ready/cancel/
 *      timeout/thread-exit, exclusive poll eviction, and multi-socket poll.
 *   3. H33-ABI-04 (ntdll_vm.cpp): NtOpenPartition(\KernelObjects\MemoryPartition0) enforces
 *      ACCESS_SYSTEM_SECURITY (STATUS_PRIVILEGE_NOT_HELD) and part_sd_allows() DACL + MAXIMUM_ALLOWED.
 *   4. H33-ABI-06 (ntdll_alpc_ext.cpp): NtAlpcQueryInformation(AlpcServerInformation) enforces
 *      THREAD_QUERY_INFORMATION / THREAD_QUERY_LIMITED_INFORMATION on ThreadHandle.
 *   5. H33-ABI-05 (msasn1.cpp): ASN1PERDecFragmented aligned/unaligned decoding + 64-bit nbits (>= 512 MiB on x64).
 *   6. H33-UNIFY-07 (ntdll_nls_ext.cpp): RtlLengthSidAsUnicodeString valid/invalid/PAGE_NOACCESS + concurrent
 *      mutation TOCTOU safety.
 *   7. H33-CIO-03 + H33-UNIFY-10 (qmgr.cpp): BITS .job persistence + GetOwner() returns machine user SID.
 *   8. H33-DLK-04 (upnp.cpp): IUPnPDeviceFinder CreateAsyncFind/StartAsyncFind/CancelAsyncFind + TerminateThread race.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile LONG g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        fflush(stdout); \
        InterlockedIncrement(&g_fails); \
    } \
} while (0)

/* ---- Dynamic function pointers ---- */
typedef int    (WINAPI *pfn_WSAStartup)(WORD, LPWSADATA);
typedef int    (WINAPI *pfn_WSACleanup)(void);
typedef int    (WINAPI *pfn_WSAGetLastError)(void);
typedef int    (WINAPI *pfn_WSAProviderConfigChange)(LPHANDLE, LPWSAOVERLAPPED, LPWSAOVERLAPPED_COMPLETION_ROUTINE);
typedef SOCKET (WINAPI *pfn_socket)(int, int, int);
typedef int    (WINAPI *pfn_bind)(SOCKET, const struct sockaddr *, int);
typedef int    (WINAPI *pfn_listen)(SOCKET, int);
typedef int    (WINAPI *pfn_getsockname)(SOCKET, struct sockaddr *, int *);
typedef int    (WINAPI *pfn_connect)(SOCKET, const struct sockaddr *, int);
typedef SOCKET (WINAPI *pfn_accept)(SOCKET, struct sockaddr *, int *);
typedef int    (WINAPI *pfn_send)(SOCKET, const char *, int, int);
typedef int    (WINAPI *pfn_recv)(SOCKET, char *, int, int);
typedef int    (WINAPI *pfn_closesocket)(SOCKET);

static pfn_WSAStartup              f_WSAStartup;
static pfn_WSACleanup              f_WSACleanup;
static pfn_WSAGetLastError         f_WSAGetLastError;
static pfn_WSAProviderConfigChange f_WSAProviderConfigChange;
static pfn_socket                  f_socket;
static pfn_bind                    f_bind;
static pfn_listen                  f_listen;
static pfn_getsockname             f_getsockname;
static pfn_connect                 f_connect;
static pfn_accept                  f_accept;
static pfn_send                    f_send;
static pfn_recv                    f_recv;
static pfn_closesocket             f_closesocket;

typedef NTSTATUS (NTAPI *pfn_NtOpenFile)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
typedef NTSTATUS (NTAPI *pfn_NtDeviceIoControlFile)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *pfn_NtCancelIoFileEx)(HANDLE, IO_STATUS_BLOCK *, IO_STATUS_BLOCK *);
typedef NTSTATUS (NTAPI *pfn_NtOpenPartition)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
#ifdef _WIN64
typedef NTSTATUS (NTAPI *pfn_NtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, ULONG);
#else
typedef NTSTATUS (NTAPI *pfn_NtCreatePartition)(HANDLE, HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *);
#endif
typedef NTSTATUS (NTAPI *pfn_NtSetSecurityObject)(HANDLE, SECURITY_INFORMATION, PSECURITY_DESCRIPTOR);
typedef NTSTATUS (NTAPI *pfn_NtAlpcQueryInformation)(HANDLE, ULONG, void *, ULONG, ULONG *);
typedef NTSTATUS (NTAPI *pfn_RtlLengthSidAsUnicodeString)(const void *, ULONG *);

static pfn_NtOpenFile                  f_NtOpenFile;
static pfn_NtDeviceIoControlFile       f_NtDeviceIoControlFile;
static pfn_NtCancelIoFileEx            f_NtCancelIoFileEx;
static pfn_NtOpenPartition             f_NtOpenPartition;
static pfn_NtCreatePartition           f_NtCreatePartition;
static pfn_NtSetSecurityObject         f_NtSetSecurityObject;
static pfn_NtAlpcQueryInformation      f_NtAlpcQueryInformation;
static pfn_RtlLengthSidAsUnicodeString f_RtlLengthSidAsUnicodeString;

#define ST_PENDING_       ((NTSTATUS)0x00000103)
#define ST_TIMEOUT_       ((NTSTATUS)0x00000102)
#define ST_CANCELLED_     ((NTSTATUS)0xC0000120)
#define ST_ACCESS_DENIED_ ((NTSTATUS)0xC0000022)
#define ST_PRIV_NOT_HELD_ ((NTSTATUS)0xC0000061)
#define ST_TYPE_MISMATCH_ ((NTSTATUS)0xC0000024)
#define ST_AV_            ((NTSTATUS)0xC0000005)
#define ST_BAD_PARAM_     ((NTSTATUS)0xC000000D)
#define ST_INVALID_SID_   ((NTSTATUS)0xC0000078)

/* =========================================================================
 * 1. H33-CIO-05: WSAProviderConfigChange cancel / close / thread-exit
 * ========================================================================= */
typedef struct {
    HANDLE ch;
    WSAOVERLAPPED *ov;
} PccCancelArg;

static DWORD WINAPI pcc_cancel_thread(void *arg)
{
    PccCancelArg *a = (PccCancelArg *)arg;
    Sleep(30);
    CancelIoEx(a->ch, a->ov);
    return 0;
}

typedef struct {
    HANDLE ch;
    WSAOVERLAPPED *ov;
    HANDLE armed;
} PccIssuerArg;

static DWORD WINAPI pcc_issuer_thread(void *arg)
{
    PccIssuerArg *a = (PccIssuerArg *)arg;
    int rc = f_WSAProviderConfigChange(&a->ch, a->ov, NULL);
    CHECK(rc == SOCKET_ERROR && f_WSAGetLastError() == WSA_IO_PENDING,
          "pcc issuer thread expected WSA_IO_PENDING rc=%d wsa=%d", rc, f_WSAGetLastError());
    SetEvent(a->armed);
    Sleep(20);
    return 0;
}

static void test_h33_cio05_pcc(void)
{
    /* Invalid handle rejected without sticking ov.Internal */
    HANDLE bad = (HANDLE)(ULONG_PTR)0xDEAD1440u;
    WSAOVERLAPPED bov;
    memset(&bov, 0, sizeof bov);
    bov.Internal = 0x1234;
    CHECK(f_WSAProviderConfigChange(&bad, &bov, NULL) == SOCKET_ERROR, "pcc bad handle must fail");
    CHECK(bov.Internal == 0x1234, "pcc bad handle must not mutate ov.Internal (got 0x%lx)", (unsigned long)bov.Internal);

    HANDLE ev_not_file = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(ev_not_file != NULL, "CreateEventW");
    CHECK(f_WSAProviderConfigChange(&ev_not_file, &bov, NULL) == SOCKET_ERROR, "pcc event handle must fail");
    CloseHandle(ev_not_file);

    HANDLE ch = NULL;
    CHECK(f_WSAProviderConfigChange(&ch, NULL, NULL) == 0 && ch != NULL, "pcc create handle");

    /* CancelIoEx with manual-reset hEvent */
    HANDLE ev1 = CreateEventW(NULL, TRUE, TRUE, NULL);
    WSAOVERLAPPED ov1;
    memset(&ov1, 0, sizeof ov1);
    ov1.hEvent = ev1;
    CHECK(f_WSAProviderConfigChange(&ch, &ov1, NULL) == SOCKET_ERROR && f_WSAGetLastError() == WSA_IO_PENDING,
          "pcc ov1 pend wsa=%d", f_WSAGetLastError());
    CHECK(WaitForSingleObject(ev1, 0) == WAIT_TIMEOUT, "pcc ov1 must reset pre-signaled event");
    CHECK((NTSTATUS)ov1.Internal == ST_PENDING_, "pcc ov1 Internal == STATUS_PENDING");
    CHECK(CancelIoEx(ch, &ov1) == TRUE, "CancelIoEx(ch, &ov1)");
    DWORD n1 = 99;
    BOOL gr1 = GetOverlappedResult(ch, &ov1, &n1, TRUE);
    CHECK(!gr1 && GetLastError() == ERROR_OPERATION_ABORTED, "GetOverlappedResult ov1 gr=%d gle=%lu", gr1, (unsigned long)GetLastError());
    CHECK((NTSTATUS)ov1.Internal == ST_CANCELLED_, "pcc ov1 Internal == STATUS_CANCELLED (0x%lx)", (unsigned long)ov1.Internal);
    CHECK(WaitForSingleObject(ev1, 0) == WAIT_OBJECT_0, "pcc ov1 event signaled on cancel");
    CloseHandle(ev1);

    /* CancelIoEx without hEvent (blocking GetOverlappedResult wakes via tt_ov_wake_if_needed) */
    WSAOVERLAPPED ov2;
    memset(&ov2, 0, sizeof ov2);
    CHECK(f_WSAProviderConfigChange(&ch, &ov2, NULL) == SOCKET_ERROR && f_WSAGetLastError() == WSA_IO_PENDING,
          "pcc ov2 pend");
    PccCancelArg ca = { ch, &ov2 };
    HANDLE ct = CreateThread(NULL, 0, pcc_cancel_thread, &ca, 0, NULL);
    CHECK(ct != NULL, "CreateThread pcc_cancel_thread");
    DWORD n2 = 77;
    BOOL gr2 = GetOverlappedResult(ch, &ov2, &n2, TRUE);
    CHECK(!gr2 && GetLastError() == ERROR_OPERATION_ABORTED, "GetOverlappedResult ov2 gr=%d gle=%lu", gr2, (unsigned long)GetLastError());
    CHECK((NTSTATUS)ov2.Internal == ST_CANCELLED_, "pcc ov2 Internal == STATUS_CANCELLED");
    if (ct) { WaitForSingleObject(ct, 2000); CloseHandle(ct); }

    /* CancelIo(ch) cancels calling thread's op */
    HANDLE ev3 = CreateEventW(NULL, TRUE, FALSE, NULL);
    WSAOVERLAPPED ov3;
    memset(&ov3, 0, sizeof ov3);
    ov3.hEvent = ev3;
    CHECK(f_WSAProviderConfigChange(&ch, &ov3, NULL) == SOCKET_ERROR && f_WSAGetLastError() == WSA_IO_PENDING,
          "pcc ov3 pend");
    CHECK(CancelIo(ch) == TRUE, "CancelIo(ch)");
    CHECK((NTSTATUS)ov3.Internal == ST_CANCELLED_, "pcc ov3 Internal == STATUS_CANCELLED");
    CHECK(WaitForSingleObject(ev3, 1000) == WAIT_OBJECT_0, "pcc ov3 event signaled");
    CloseHandle(ev3);

    /* Thread-exit cancellation completes ov4 */
    HANDLE ev4 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE armed = CreateEventW(NULL, TRUE, FALSE, NULL);
    WSAOVERLAPPED ov4;
    memset(&ov4, 0, sizeof ov4);
    ov4.hEvent = ev4;
    PccIssuerArg ia = { ch, &ov4, armed };
    HANDLE it = CreateThread(NULL, 0, pcc_issuer_thread, &ia, 0, NULL);
    CHECK(it != NULL, "CreateThread pcc_issuer_thread");
    if (it) {
        CHECK(WaitForSingleObject(armed, 2000) == WAIT_OBJECT_0, "pcc issuer armed");
        CHECK(WaitForSingleObject(it, 2000) == WAIT_OBJECT_0, "pcc issuer exit");
        CloseHandle(it);
    }
    CHECK((NTSTATUS)ov4.Internal == ST_CANCELLED_, "pcc ov4 thread-exit Internal=0x%lx", (unsigned long)ov4.Internal);
    CHECK(WaitForSingleObject(ev4, 1000) == WAIT_OBJECT_0, "pcc ov4 event signaled on thread exit");
    CloseHandle(armed);
    CloseHandle(ev4);

    /* CloseHandle(ch) cancels pending ov5 */
    HANDLE ev5 = CreateEventW(NULL, TRUE, FALSE, NULL);
    WSAOVERLAPPED ov5;
    memset(&ov5, 0, sizeof ov5);
    ov5.hEvent = ev5;
    CHECK(f_WSAProviderConfigChange(&ch, &ov5, NULL) == SOCKET_ERROR && f_WSAGetLastError() == WSA_IO_PENDING,
          "pcc ov5 pend");
    CHECK(CloseHandle(ch) == TRUE, "CloseHandle(ch)");
    CHECK((NTSTATUS)ov5.Internal == ST_CANCELLED_, "pcc ov5 CloseHandle Internal=0x%lx", (unsigned long)ov5.Internal);
    CHECK(WaitForSingleObject(ev5, 1000) == WAIT_OBJECT_0, "pcc ov5 event signaled on CloseHandle");
    CloseHandle(ev5);
}

/* =========================================================================
 * 2. H33-CONT-03 + H33-CIO-07: Concurrent AFD polls, cancels, timeouts, multi-sock
 * ========================================================================= */
#define AFD_POLL_READ_  1
#define AFD_POLL_WRITE_ 4
#define AFD_POLL_CLOSE_ 0x20
#define IOCTL_AFD_POLL_ 0x12024u

#pragma pack(push, 4)
typedef struct {
    LONGLONG timeout;
    ULONG count;
    BOOLEAN exclusive;
    BYTE pad[3];
    struct { SOCKET s; int flags, status; } e[2];
} AFD_POLLP_;
#pragma pack(pop)
#define AFD_PSIZE_(n) ((ULONG)offsetof(AFD_POLLP_, e[n]))

static HANDLE open_afd(void)
{
    WCHAR path[] = L"\\Device\\Afd\\H33";
    UNICODE_STRING u;
    u.Buffer = path;
    u.Length = (USHORT)(wcslen(path) * 2);
    u.MaximumLength = u.Length + 2;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    IO_STATUS_BLOCK io;
    HANDLE h = NULL;
    NTSTATUS st = f_NtOpenFile(&h, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0);
    return st == 0 ? h : NULL;
}

static int make_tcp_pair(SOCKET *a, SOCKET *b)
{
    SOCKET l = f_socket(AF_INET, SOCK_STREAM, 0);
    if (l == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int slen = sizeof sa;
    if (f_bind(l, (struct sockaddr *)&sa, sizeof sa) || f_listen(l, 4) ||
        f_getsockname(l, (struct sockaddr *)&sa, &slen)) {
        f_closesocket(l);
        return 0;
    }
    *a = f_socket(AF_INET, SOCK_STREAM, 0);
    if (*a == INVALID_SOCKET || f_connect(*a, (struct sockaddr *)&sa, sizeof sa)) {
        if (*a != INVALID_SOCKET) f_closesocket(*a);
        f_closesocket(l);
        return 0;
    }
    *b = f_accept(l, NULL, NULL);
    f_closesocket(l);
    if (*b == INVALID_SOCKET) { f_closesocket(*a); return 0; }
    return 1;
}

static DWORD WINAPI afd_stress_worker(void *arg)
{
    int id = (int)(intptr_t)arg;
    HANDLE afd = open_afd();
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SOCKET a = INVALID_SOCKET, b = INVALID_SOCKET;
    if (!afd || !ev || !make_tcp_pair(&a, &b)) {
        CHECK(0, "afd_stress_worker %d setup failed", id);
        if (afd) CloseHandle(afd);
        if (ev) CloseHandle(ev);
        return 1;
    }
    for (int i = 0; i < 48; i++) {
        AFD_POLLP_ in, out;
        memset(&in, 0, sizeof in);
        in.count = 1;
        in.e[0].s = a;
        in.e[0].flags = AFD_POLL_READ_;
        IO_STATUS_BLOCK io;
        memset(&io, 0, sizeof io);
        if ((i % 3) == 0) {
            /* Data-ready completion */
            in.timeout = 0x7FFFFFFFFFFFFFFFLL;
            NTSTATUS st = f_NtDeviceIoControlFile(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL_, &in, AFD_PSIZE_(1), &out, AFD_PSIZE_(1));
            CHECK(st == ST_PENDING_, "worker %d iter %d data pend st=0x%lx", id, i, (unsigned long)st);
            char ch = 'A';
            CHECK(f_send(b, &ch, 1, 0) == 1, "worker %d send", id);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "worker %d data wait", id);
            CHECK(io.Status == 0 && out.count == 1 && (out.e[0].flags & AFD_POLL_READ_), "worker %d data result", id);
            char r = 0;
            CHECK(f_recv(a, &r, 1, 0) == 1 && r == 'A', "worker %d recv", id);
        } else if ((i % 3) == 1) {
            /* CancelIoEx completion */
            in.timeout = 0x7FFFFFFFFFFFFFFFLL;
            NTSTATUS st = f_NtDeviceIoControlFile(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL_, &in, AFD_PSIZE_(1), &out, AFD_PSIZE_(1));
            CHECK(st == ST_PENDING_, "worker %d iter %d cancel pend", id, i);
            IO_STATUS_BLOCK cio;
            NTSTATUS cst = f_NtCancelIoFileEx(afd, &io, &cio);
            CHECK(cst == 0, "worker %d NtCancelIoFileEx cst=0x%lx", id, (unsigned long)cst);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "worker %d cancel wait", id);
            CHECK(io.Status == ST_CANCELLED_, "worker %d cancel status=0x%lx", id, (unsigned long)io.Status);
        } else {
            /* Short 5ms timeout completion */
            in.timeout = -50000LL; /* 5 ms relative */
            NTSTATUS st = f_NtDeviceIoControlFile(afd, ev, NULL, NULL, &io, IOCTL_AFD_POLL_, &in, AFD_PSIZE_(1), &out, AFD_PSIZE_(1));
            CHECK(st == ST_PENDING_, "worker %d iter %d timeout pend", id, i);
            CHECK(WaitForSingleObject(ev, 2000) == WAIT_OBJECT_0, "worker %d timeout wait", id);
            CHECK(io.Status == ST_TIMEOUT_, "worker %d timeout status=0x%lx", id, (unsigned long)io.Status);
        }
    }
    f_closesocket(a);
    f_closesocket(b);
    CloseHandle(ev);
    CloseHandle(afd);
    return 0;
}

typedef struct {
    HANDLE afd;
    SOCKET s;
    HANDLE ev;
    IO_STATUS_BLOCK *io;
    AFD_POLLP_ *out;
} AfdExitArg;

static DWORD WINAPI afd_exit_thread(void *arg)
{
    AfdExitArg *a = (AfdExitArg *)arg;
    AFD_POLLP_ in;
    memset(&in, 0, sizeof in);
    in.timeout = 0x7FFFFFFFFFFFFFFFLL;
    in.count = 1;
    in.e[0].s = a->s;
    in.e[0].flags = AFD_POLL_READ_;
    NTSTATUS st = f_NtDeviceIoControlFile(a->afd, a->ev, NULL, NULL, a->io, IOCTL_AFD_POLL_, &in, AFD_PSIZE_(1), a->out, AFD_PSIZE_(1));
    CHECK(st == ST_PENDING_, "afd_exit_thread pend st=0x%lx", (unsigned long)st);
    return 0;
}

static void test_h33_cont03_afd(void)
{
    HANDLE ths[4];
    for (int i = 0; i < 4; i++) {
        ths[i] = CreateThread(NULL, 0, afd_stress_worker, (void *)(intptr_t)i, 0, NULL);
        CHECK(ths[i] != NULL, "CreateThread afd_stress_worker %d", i);
    }
    for (int i = 0; i < 4; i++) {
        if (ths[i]) {
            CHECK(WaitForSingleObject(ths[i], 15000) == WAIT_OBJECT_0, "afd worker %d join", i);
            CloseHandle(ths[i]);
        }
    }

    /* Exclusive eviction + multi-socket poll + thread-exit cancel */
    HANDLE afd = open_afd();
    HANDLE ev1 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    SOCKET a1 = INVALID_SOCKET, b1 = INVALID_SOCKET, a2 = INVALID_SOCKET, b2 = INVALID_SOCKET;
    CHECK(afd && ev1 && ev2 && make_tcp_pair(&a1, &b1) && make_tcp_pair(&a2, &b2), "afd extra setup");
    if (afd && ev1 && ev2 && a1 != INVALID_SOCKET && a2 != INVALID_SOCKET) {
        AFD_POLLP_ in1, out1, in2, out2;
        IO_STATUS_BLOCK io1, io2;
        memset(&in1, 0, sizeof in1);
        in1.timeout = 0x7FFFFFFFFFFFFFFFLL; in1.count = 1; in1.exclusive = TRUE;
        in1.e[0].s = a1; in1.e[0].flags = AFD_POLL_READ_;
        CHECK(f_NtDeviceIoControlFile(afd, ev1, NULL, NULL, &io1, IOCTL_AFD_POLL_, &in1, AFD_PSIZE_(1), &out1, AFD_PSIZE_(1)) == ST_PENDING_,
              "exclusive poll 1 pend");
        in2 = in1;
        CHECK(f_NtDeviceIoControlFile(afd, ev2, NULL, NULL, &io2, IOCTL_AFD_POLL_, &in2, AFD_PSIZE_(1), &out2, AFD_PSIZE_(1)) == ST_PENDING_,
              "exclusive poll 2 pend");
        CHECK(WaitForSingleObject(ev1, 2000) == WAIT_OBJECT_0 && io1.Status == 0 && out1.count == 0,
              "exclusive poll 1 evicted cleanly");
        IO_STATUS_BLOCK cio;
        CHECK(f_NtCancelIoFileEx(afd, &io2, &cio) == 0 && WaitForSingleObject(ev2, 2000) == WAIT_OBJECT_0,
              "exclusive poll 2 cancel");

        /* Multi-socket poll (count = 2), 2nd socket becomes readable */
        memset(&in1, 0, sizeof in1);
        in1.timeout = 0x7FFFFFFFFFFFFFFFLL; in1.count = 2;
        in1.e[0].s = a1; in1.e[0].flags = AFD_POLL_READ_;
        in1.e[1].s = a2; in1.e[1].flags = AFD_POLL_READ_;
        CHECK(f_NtDeviceIoControlFile(afd, ev1, NULL, NULL, &io1, IOCTL_AFD_POLL_, &in1, AFD_PSIZE_(2), &out1, AFD_PSIZE_(2)) == ST_PENDING_,
              "multi-socket poll pend");
        char z = 'Z';
        CHECK(f_send(b2, &z, 1, 0) == 1, "send b2");
        CHECK(WaitForSingleObject(ev1, 2000) == WAIT_OBJECT_0 && io1.Status == 0 && out1.count == 1 && out1.e[0].s == a2,
              "multi-socket poll completed on a2");
        char rz = 0;
        CHECK(f_recv(a2, &rz, 1, 0) == 1 && rz == 'Z', "recv a2");

        /* Thread-exit cancellation of AFD poll */
        AfdExitArg ea = { afd, a1, ev2, &io2, &out2 };
        HANDLE et = CreateThread(NULL, 0, afd_exit_thread, &ea, 0, NULL);
        CHECK(et != NULL, "CreateThread afd_exit_thread");
        if (et) {
            CHECK(WaitForSingleObject(et, 2000) == WAIT_OBJECT_0, "afd_exit_thread join");
            CloseHandle(et);
        }
        CHECK(WaitForSingleObject(ev2, 1000) == WAIT_OBJECT_0 && io2.Status == ST_CANCELLED_,
              "afd_exit_thread poll cancelled st=0x%lx", (unsigned long)io2.Status);
    }
    if (a1 != INVALID_SOCKET) f_closesocket(a1);
    if (b1 != INVALID_SOCKET) f_closesocket(b1);
    if (a2 != INVALID_SOCKET) f_closesocket(a2);
    if (b2 != INVALID_SOCKET) f_closesocket(b2);
    if (ev1) CloseHandle(ev1);
    if (ev2) CloseHandle(ev2);
    if (afd) CloseHandle(afd);
}

/* =========================================================================
 * 3. H33-ABI-04: NtOpenPartition(\KernelObjects\MemoryPartition0) SD + priv check
 * ========================================================================= */
typedef BOOL (WINAPI *pfn_InitializeSecurityDescriptor)(PSECURITY_DESCRIPTOR, DWORD);
typedef BOOL (WINAPI *pfn_SetSecurityDescriptorDacl)(PSECURITY_DESCRIPTOR, BOOL, PACL, BOOL);
typedef BOOL (WINAPI *pfn_InitializeAcl)(PACL, DWORD, DWORD);
typedef BOOL (WINAPI *pfn_AddAccessAllowedAce)(PACL, DWORD, DWORD, PSID);
typedef BOOL (WINAPI *pfn_AllocateAndInitializeSid)(PSID_IDENTIFIER_AUTHORITY, BYTE, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, DWORD, PSID *);
typedef PVOID (WINAPI *pfn_FreeSid)(PSID);

static void test_h33_abi04_partition_sd(void)
{
    WCHAR ppath[] = L"\\KernelObjects\\MemoryPartition0";
    UNICODE_STRING u;
    u.Buffer = ppath;
    u.Length = (USHORT)(wcslen(ppath) * 2);
    u.MaximumLength = u.Length + 2;
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &u, OBJ_CASE_INSENSITIVE, NULL, NULL);

    /* ACCESS_SYSTEM_SECURITY without SeSecurityPrivilege -> STATUS_PRIVILEGE_NOT_HELD */
    HANDLE hp = NULL;
    NTSTATUS st = f_NtOpenPartition(&hp, ACCESS_SYSTEM_SECURITY | 0x0001u, &oa);
    CHECK(st == ST_PRIV_NOT_HELD_ && hp == NULL,
          "NtOpenPartition(MemoryPartition0, ACCESS_SYSTEM_SECURITY) st=0x%08lx", (unsigned long)st);
    if (hp) CloseHandle(hp);

    /* Open with WRITE_DAC and attach restrictive DACL allowing ONLY QUERY|READ_CONTROL|WRITE_DAC (no MODIFY=2) */
    HMODULE adv = LoadLibraryA("advapi32.dll");
    CHECK(adv != NULL, "LoadLibraryA(advapi32)");
    if (!adv) return;
    pfn_InitializeSecurityDescriptor f_InitSD = (pfn_InitializeSecurityDescriptor)(void *)GetProcAddress(adv, "InitializeSecurityDescriptor");
    pfn_SetSecurityDescriptorDacl f_SetDacl = (pfn_SetSecurityDescriptorDacl)(void *)GetProcAddress(adv, "SetSecurityDescriptorDacl");
    pfn_InitializeAcl f_InitAcl = (pfn_InitializeAcl)(void *)GetProcAddress(adv, "InitializeAcl");
    pfn_AddAccessAllowedAce f_AddAce = (pfn_AddAccessAllowedAce)(void *)GetProcAddress(adv, "AddAccessAllowedAce");
    pfn_AllocateAndInitializeSid f_AllocSid = (pfn_AllocateAndInitializeSid)(void *)GetProcAddress(adv, "AllocateAndInitializeSid");
    pfn_FreeSid f_FreeSid = (pfn_FreeSid)(void *)GetProcAddress(adv, "FreeSid");
    CHECK(f_InitSD && f_SetDacl && f_InitAcl && f_AddAce && f_AllocSid && f_FreeSid, "advapi32 SD fns");

    HANDLE hAdmin = NULL;
    st = f_NtOpenPartition(&hAdmin, READ_CONTROL | WRITE_DAC | 0x0001u | 0x0002u, &oa);
    CHECK(st == 0 && hAdmin != NULL, "NtOpenPartition admin open st=0x%08lx", (unsigned long)st);
    if (st != 0 || !hAdmin) { FreeLibrary(adv); return; }

    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(f_AllocSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid), "AllocateAndInitializeSid(World)");
    BYTE acl_buf[256];
    SECURITY_DESCRIPTOR sd;
    CHECK(f_InitAcl((PACL)acl_buf, sizeof acl_buf, ACL_REVISION), "InitializeAcl");
    CHECK(f_AddAce((PACL)acl_buf, ACL_REVISION, READ_CONTROL | WRITE_DAC | 0x0001u /* QUERY only */, world_sid), "AddAccessAllowedAce");
    CHECK(f_InitSD(&sd, SECURITY_DESCRIPTOR_REVISION), "InitializeSecurityDescriptor");
    CHECK(f_SetDacl(&sd, TRUE, (PACL)acl_buf, FALSE), "SetSecurityDescriptorDacl");

    st = f_NtSetSecurityObject(hAdmin, DACL_SECURITY_INFORMATION, &sd);
    CHECK(st == 0, "NtSetSecurityObject(MemoryPartition0) st=0x%08lx", (unsigned long)st);

    /* Now requesting MODIFY (0x0002) MUST fail with STATUS_ACCESS_DENIED */
    HANDLE hMod = NULL;
    st = f_NtOpenPartition(&hMod, 0x0002u, &oa);
    CHECK(st == ST_ACCESS_DENIED_ && hMod == NULL,
          "NtOpenPartition(MemoryPartition0, MODIFY) after restrictive DACL expected ACCESS_DENIED got 0x%08lx", (unsigned long)st);
    if (hMod) CloseHandle(hMod);

    /* Requesting QUERY (0x0001) MUST succeed */
    HANDLE hQry = NULL;
    st = f_NtOpenPartition(&hQry, 0x0001u, &oa);
    CHECK(st == 0 && hQry != NULL, "NtOpenPartition(MemoryPartition0, QUERY) st=0x%08lx", (unsigned long)st);
    if (hQry) CloseHandle(hQry);

    /* MAXIMUM_ALLOWED must succeed, but MUST NOT grant MODIFY (so NtCreatePartition using it as parent fails ACCESS_DENIED) */
    HANDLE hMax = NULL;
    st = f_NtOpenPartition(&hMax, MAXIMUM_ALLOWED, &oa);
    CHECK(st == 0 && hMax != NULL, "NtOpenPartition(MemoryPartition0, MAXIMUM_ALLOWED) st=0x%08lx", (unsigned long)st);
    if (hMax && f_NtCreatePartition) {
        HANDLE hChild = NULL;
#ifdef _WIN64
        NTSTATUS cst = f_NtCreatePartition(hMax, &hChild, 0x0003u, NULL, 0xFFFFFFFFu);
#else
        NTSTATUS cst = f_NtCreatePartition(hMax, &hChild, 0x0003u, NULL);
#endif
        CHECK(cst == ST_ACCESS_DENIED_ && hChild == NULL,
              "NtCreatePartition(hMax without MODIFY) expected ACCESS_DENIED got 0x%08lx", (unsigned long)cst);
        if (hChild) CloseHandle(hChild);
    }
    if (hMax) CloseHandle(hMax);

    /* Restore permissive NULL DACL */
    SECURITY_DESCRIPTOR sd_open;
    f_InitSD(&sd_open, SECURITY_DESCRIPTOR_REVISION);
    f_SetDacl(&sd_open, TRUE, NULL, FALSE);
    CHECK(f_NtSetSecurityObject(hAdmin, DACL_SECURITY_INFORMATION, &sd_open) == 0, "restore NULL DACL");
    CloseHandle(hAdmin);
    if (world_sid) f_FreeSid(world_sid);
    FreeLibrary(adv);
}

/* =========================================================================
 * 4. H33-ABI-06: NtAlpcQueryInformation(AlpcServerInformation) thread rights
 * ========================================================================= */
typedef union {
    struct { HANDLE ThreadHandle; } In;
    struct {
        BOOLEAN ThreadBlocked;
        HANDLE  ConnectedProcessId;
        UNICODE_STRING ConnectionPortName;
    } Out;
} ALPC_SERVER_INFO_;

static void test_h33_abi06_alpc_server_info(void)
{
    DWORD tid = GetCurrentThreadId();
    HANDLE hSync = OpenThread(SYNCHRONIZE, FALSE, tid);
    CHECK(hSync != NULL, "OpenThread(SYNCHRONIZE)");
    if (hSync) {
        ALPC_SERVER_INFO_ si;
        memset(&si, 0, sizeof si);
        si.In.ThreadHandle = hSync;
        ULONG rl = 0;
        NTSTATUS st = f_NtAlpcQueryInformation(NULL, 4 /* AlpcServerInformation */, &si, sizeof si, &rl);
        CHECK(st == ST_ACCESS_DENIED_, "NtAlpcQueryInformation(SYNCHRONIZE thread) expected ACCESS_DENIED got 0x%08lx", (unsigned long)st);
        CloseHandle(hSync);
    }

    HANDLE hLim = OpenThread(THREAD_QUERY_LIMITED_INFORMATION, FALSE, tid);
    CHECK(hLim != NULL, "OpenThread(THREAD_QUERY_LIMITED_INFORMATION)");
    if (hLim) {
        ALPC_SERVER_INFO_ si;
        memset(&si, 0, sizeof si);
        si.In.ThreadHandle = hLim;
        ULONG rl = 0;
        NTSTATUS st = f_NtAlpcQueryInformation(NULL, 4, &si, sizeof si, &rl);
        CHECK(st == 0 && rl == sizeof si, "NtAlpcQueryInformation(QUERY_LIMITED) st=0x%08lx", (unsigned long)st);
        CloseHandle(hLim);
    }

    HANDLE hQry = OpenThread(THREAD_QUERY_INFORMATION, FALSE, tid);
    CHECK(hQry != NULL, "OpenThread(THREAD_QUERY_INFORMATION)");
    if (hQry) {
        ALPC_SERVER_INFO_ si;
        memset(&si, 0, sizeof si);
        si.In.ThreadHandle = hQry;
        ULONG rl = 0;
        NTSTATUS st = f_NtAlpcQueryInformation(NULL, 4, &si, sizeof si, &rl);
        CHECK(st == 0, "NtAlpcQueryInformation(QUERY_INFO) st=0x%08lx", (unsigned long)st);
        CloseHandle(hQry);
    }

    /* Current-thread pseudo-handle (-2) still works; non-thread handle returns TYPE_MISMATCH */
    {
        ALPC_SERVER_INFO_ si;
        memset(&si, 0, sizeof si);
        si.In.ThreadHandle = (HANDLE)(LONG_PTR)-2;
        ULONG rl = 0;
        CHECK(f_NtAlpcQueryInformation(NULL, 4, &si, sizeof si, &rl) == 0, "NtAlpcQueryInformation(-2)");
    }
    {
        HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        ALPC_SERVER_INFO_ si;
        memset(&si, 0, sizeof si);
        si.In.ThreadHandle = ev;
        ULONG rl = 0;
        NTSTATUS st = f_NtAlpcQueryInformation(NULL, 4, &si, sizeof si, &rl);
        CHECK(st == ST_TYPE_MISMATCH_, "NtAlpcQueryInformation(event) st=0x%08lx", (unsigned long)st);
        CloseHandle(ev);
    }
}

/* =========================================================================
 * 5. H33-ABI-05: msasn1 ASN1PERDecFragmented 64-bit nbits + unaligned bits
 * ========================================================================= */
typedef struct ASN1decoding_s_ {
    uint32_t magic;
    uint32_t version;
    void    *module;
    BYTE    *buf;
    uint32_t size;
    uint32_t len;
    uint32_t err;
    uint32_t bit;
    BYTE    *pos;
    uint32_t eRule;
    uint32_t dwFlags;
} ASN1decoding_s_;

typedef void * (WINAPI *pfn_ASN1_CreateModule)(uint32_t, uint32_t, uint32_t, uint32_t, const void *, const void *, const void *, const uint32_t *, uint32_t);
typedef void   (WINAPI *pfn_ASN1_CloseModule)(void *);
typedef int    (WINAPI *pfn_ASN1_CreateDecoder)(void *, ASN1decoding_s_ **, BYTE *, uint32_t, ASN1decoding_s_ *);
typedef void   (WINAPI *pfn_ASN1_CloseDecoder)(ASN1decoding_s_ *);
typedef int    (WINAPI *pfn_ASN1PERDecBits)(ASN1decoding_s_ *, uint32_t, BYTE *);
typedef int    (WINAPI *pfn_ASN1PERDecFragmented)(ASN1decoding_s_ *, uint32_t *, void **, uint32_t);
typedef void   (WINAPI *pfn_ASN1_FreeDecoded)(ASN1decoding_s_ *, void *, uint32_t);

static void test_h33_abi05_msasn1_per(void)
{
    HMODULE m = LoadLibraryA("msasn1.dll");
    CHECK(m != NULL, "LoadLibraryA(msasn1.dll)");
    if (!m) return;
    pfn_ASN1_CreateModule  f_CreateMod = (pfn_ASN1_CreateModule)(void *)GetProcAddress(m, "ASN1_CreateModule");
    pfn_ASN1_CloseModule   f_CloseMod  = (pfn_ASN1_CloseModule)(void *)GetProcAddress(m, "ASN1_CloseModule");
    pfn_ASN1_CreateDecoder f_CreateDec = (pfn_ASN1_CreateDecoder)(void *)GetProcAddress(m, "ASN1_CreateDecoder");
    pfn_ASN1_CloseDecoder  f_CloseDec  = (pfn_ASN1_CloseDecoder)(void *)GetProcAddress(m, "ASN1_CloseDecoder");
    pfn_ASN1PERDecBits     f_DecBits   = (pfn_ASN1PERDecBits)(void *)GetProcAddress(m, "ASN1PERDecBits");
    pfn_ASN1PERDecFragmented f_DecFrag = (pfn_ASN1PERDecFragmented)(void *)GetProcAddress(m, "ASN1PERDecFragmented");
    pfn_ASN1_FreeDecoded   f_DecFree   = (pfn_ASN1_FreeDecoded)(void *)GetProcAddress(m, "ASN1_FreeDecoded");
    CHECK(f_CreateMod && f_CloseMod && f_CreateDec && f_CloseDec && f_DecBits && f_DecFrag, "msasn1 PER exports");
    if (!f_CreateMod || !f_CreateDec || !f_DecBits || !f_DecFrag) { FreeLibrary(m); return; }

    /* Aligned PER = 0x0001, Unaligned PER = 0x0002 */
    const void *dummy_fns[1] = { NULL };
    const uint32_t dummy_sz[1] = { 0 };
    void *mod_a = f_CreateMod(0x00010000u, 0x0001u /* aligned PER */, 0, 0, dummy_fns, dummy_fns, dummy_fns, dummy_sz, 0);
    void *mod_u = f_CreateMod(0x00010000u, 0x0002u /* unaligned PER */, 0, 0, dummy_fns, dummy_fns, dummy_fns, dummy_sz, 0);
    CHECK(mod_a != NULL && mod_u != NULL, "ASN1_CreateModule PER");
    if (!mod_a || !mod_u) { if (mod_a) f_CloseMod(mod_a); if (mod_u) f_CloseMod(mod_u); FreeLibrary(m); return; }

    /* Aligned 4-byte fragmented decode */
    {
        BYTE raw[5] = { 0x04, 0xDE, 0xAD, 0xBE, 0xEF };
        ASN1decoding_s_ *dec = NULL;
        CHECK(f_CreateDec(mod_a, &dec, raw, sizeof raw, NULL) == 0 && dec != NULL, "CreateDecoder aligned");
        uint32_t out_len = 0; void *out_buf = NULL;
        CHECK(f_DecFrag(dec, &out_len, &out_buf, 8) == 1 && out_len == 4 && out_buf != NULL, "DecFrag aligned");
        if (out_buf) {
            CHECK(memcmp(out_buf, raw + 1, 4) == 0, "DecFrag aligned bytes match");
            if (f_DecFree) f_DecFree(dec, out_buf, 0);
        }
        CHECK(dec->pos == raw + 5 && dec->bit == 0, "DecFrag aligned pos advanced");
        f_CloseDec(dec);
    }

    /* Unaligned bit-offset (bit == 3) decode */
    {
        /* 3 prefix bits (101) + 8-bit length (0x02) + 16 payload bits (0xA5, 0x5A) + 5 pad bits = 32 bits = 4 bytes:
         * 101 00000 | 010 10100 | 101 01011 | 010 00000 -> 0xA0, 0x54, 0xAB, 0x40 */
        BYTE raw[4] = { 0xA0, 0x54, 0xAB, 0x40 };
        ASN1decoding_s_ *dec = NULL;
        CHECK(f_CreateDec(mod_u, &dec, raw, sizeof raw, NULL) == 0 && dec != NULL, "CreateDecoder unaligned");
        BYTE pfx = 0;
        CHECK(f_DecBits(dec, 3, &pfx) == 1 && pfx == 0xA0 && dec->bit == 3, "DecBits 3-bit prefix");
        uint32_t out_len = 0; void *out_buf = NULL;
        CHECK(f_DecFrag(dec, &out_len, &out_buf, 8) == 1 && out_len == 2 && out_buf != NULL, "DecFrag unaligned");
        if (out_buf) {
            BYTE exp[2] = { 0xA5, 0x5A };
            CHECK(memcmp(out_buf, exp, 2) == 0, "DecFrag unaligned bytes match (got %02x %02x)",
                  ((BYTE *)out_buf)[0], ((BYTE *)out_buf)[1]);
            if (f_DecFree) f_DecFree(dec, out_buf, 0);
        }
        f_CloseDec(dec);
    }

    /* Truncated stream rejected cleanly */
    {
        BYTE raw[5] = { 0xC0, 0x20, 0x00, 0x00, 0x00 }; /* extended 32-bit length = 0x20000000, 0 payload bytes */
        ASN1decoding_s_ *dec = NULL;
        CHECK(f_CreateDec(mod_a, &dec, raw, sizeof raw, NULL) == 0 && dec != NULL, "CreateDecoder trunc");
        uint32_t out_len = 99; void *out_buf = (void *)(uintptr_t)1;
        CHECK(f_DecFrag(dec, &out_len, &out_buf, 8) == 0, "DecFrag truncated 512MiB must fail EOD");
        f_CloseDec(dec);
    }

#ifdef _WIN64
    /* Exact H33-ABI-05 repro: len = 0x20000000, unit_bits = 8 -> nbits = 0x100000000ULL (previously truncated to 0!) */
    {
        const uint32_t payload_sz = 0x20000000u; /* 512 MiB */
        const uint32_t total_sz = 5u + payload_sz;
        BYTE *big = (BYTE *)VirtualAlloc(NULL, total_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        if (big) {
            big[0] = 0xC0; /* extended 32-bit length in per_dec_length */
            big[1] = 0x20; big[2] = 0x00; big[3] = 0x00; big[4] = 0x00;
            big[5] = 0xA5;
            big[5 + payload_sz - 1] = 0x5A;
            ASN1decoding_s_ *dec = NULL;
            if (f_CreateDec(mod_a, &dec, big, total_sz, NULL) == 0 && dec) {
                uint32_t out_len = 0; void *out_buf = NULL;
                int ok = f_DecFrag(dec, &out_len, &out_buf, 8);
                CHECK(ok == 1 && out_len == payload_sz && out_buf != NULL,
                      "DecFrag 512MiB (nbits=0x100000000) ok=%d len=0x%x", ok, out_len);
                if (ok && out_buf) {
                    const BYTE *ob = (const BYTE *)out_buf;
                    CHECK(ob[0] == 0xA5 && ob[payload_sz - 1] == 0x5A,
                          "DecFrag 512MiB bytes first=0x%02x last=0x%02x (0x00 means 32-bit truncation!)",
                          ob[0], ob[payload_sz - 1]);
                    CHECK(dec->pos == big + total_sz, "DecFrag 512MiB dec->pos advanced by full 512MiB");
                    if (f_DecFree) f_DecFree(dec, out_buf, 0);
                }
                f_CloseDec(dec);
            }
            VirtualFree(big, 0, MEM_RELEASE);
        }
    }
#endif

    if (mod_a) f_CloseMod(mod_a);
    if (mod_u) f_CloseMod(mod_u);
    FreeLibrary(m);
}

/* =========================================================================
 * 6. H33-UNIFY-07: RtlLengthSidAsUnicodeString PAGE_NOACCESS + TOCTOU
 * ========================================================================= */
typedef struct {
    volatile BYTE *sid_subcnt;
    volatile LONG stop;
} SidMutArg;

static DWORD WINAPI sid_mut_thread(void *arg)
{
    SidMutArg *a = (SidMutArg *)arg;
    while (!InterlockedCompareExchange(&a->stop, 0, 0)) {
        *a->sid_subcnt = 1;
        *a->sid_subcnt = 15;
    }
    return 0;
}

static void test_h33_unify07_nls_sid(void)
{
    /* Valid SID S-1-5-21-1-2-3-1000 */
    BYTE sid[28];
    memset(sid, 0, sizeof sid);
    sid[0] = 1; sid[1] = 5; sid[7] = 5;
    uint32_t subs[5] = { 21, 1, 2, 3, 1000 };
    memcpy(sid + 8, subs, sizeof subs);
    ULONG lb = 0;
    CHECK(f_RtlLengthSidAsUnicodeString(sid, &lb) == 0 && lb == (ULONG)(strlen("S-1-5-21-1-2-3-1000") * 2),
          "RtlLengthSidAsUnicodeString valid lb=%lu", (unsigned long)lb);
    CHECK(f_RtlLengthSidAsUnicodeString(NULL, &lb) == ST_BAD_PARAM_, "NULL sid");
    CHECK(f_RtlLengthSidAsUnicodeString(sid, NULL) == ST_BAD_PARAM_, "NULL len_bytes");

    /* Invalid revision / subauth count */
    BYTE bad_sid[16];
    memset(bad_sid, 0, sizeof bad_sid);
    bad_sid[0] = 2; bad_sid[1] = 1;
    CHECK(f_RtlLengthSidAsUnicodeString(bad_sid, &lb) == ST_INVALID_SID_, "bad rev sid");
    bad_sid[0] = 1; bad_sid[1] = 16;
    CHECK(f_RtlLengthSidAsUnicodeString(bad_sid, &lb) == ST_INVALID_SID_, "subcnt > 15 sid");

    /* Guard/NOACCESS boundary + concurrent SubAuthorityCount TOCTOU mutation */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc 2 pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
        CHECK(f_RtlLengthSidAsUnicodeString(pages + 4096, &lb) == ST_AV_, "NOACCESS sid -> AV");
        /* Place 12-byte SID at end of page 0 so 1-subauth fits (12B), 15-subauth (68B) crosses into NOACCESS page 1 */
        BYTE *edge = pages + 4096 - 12;
        memset(edge, 0, 12);
        edge[0] = 1; edge[1] = 15; edge[7] = 5;
        CHECK(f_RtlLengthSidAsUnicodeString(edge, &lb) == ST_AV_, "edge 15-subauth crossing NOACCESS -> AV");
        edge[1] = 1;
        CHECK(f_RtlLengthSidAsUnicodeString(edge, &lb) == 0, "edge 1-subauth succeeds");

        /* Concurrent TOCTOU stress: mutator flips edge[1] between 1 and 15 while probing */
        SidMutArg ma = { &edge[1], 0 };
        HANDLE mt = CreateThread(NULL, 0, sid_mut_thread, &ma, 0, NULL);
        for (int i = 0; i < 400; i++) {
            NTSTATUS st = f_RtlLengthSidAsUnicodeString(edge, &lb);
            CHECK(st == 0 || st == ST_AV_ || st == ST_INVALID_SID_,
                  "TOCTOU RtlLengthSidAsUnicodeString unexpected st=0x%08lx", (unsigned long)st);
        }
        InterlockedExchange(&ma.stop, 1);
        if (mt) { WaitForSingleObject(mt, 2000); CloseHandle(mt); }

        /* Read-only len_bytes output rejected cleanly */
        VirtualProtect(pages, 4096, PAGE_READONLY, &oldp);
        CHECK(f_RtlLengthSidAsUnicodeString(sid, (ULONG *)pages) == ST_AV_, "RO len_bytes -> AV");
        VirtualFree(pages, 0, MEM_RELEASE);
    }
}

/* =========================================================================
 * 7. H33-CIO-03 + H33-UNIFY-10: qmgr BITS .job durability + GetOwner()
 * ========================================================================= */
static const GUID CLSID_BCM_ = { 0x4991D34B, 0x80A1, 0x4291, { 0x83, 0xB6, 0x33, 0x28, 0x36, 0x6B, 0x90, 0x97 } };
static const GUID IID_IBCM_  = { 0x5CE34C0D, 0x0DC9, 0x4C1F, { 0x89, 0x7C, 0xDA, 0xA1, 0xB7, 0x8C, 0xEE, 0x7C } };

typedef struct IMyBCJ_ IMyBCJ_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyBCJ_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMyBCJ_ *);
    ULONG   (WINAPI *Release)(IMyBCJ_ *);
    void   *AddFileSet, *AddFile, *EnumFiles, *Suspend, *Resume;
    HRESULT (WINAPI *Cancel)(IMyBCJ_ *);
    HRESULT (WINAPI *Complete)(IMyBCJ_ *);
    HRESULT (WINAPI *GetId)(IMyBCJ_ *, GUID *);
    void   *GetType, *GetProgress, *GetTimes, *GetState, *GetError;
    HRESULT (WINAPI *GetOwner)(IMyBCJ_ *, LPWSTR *);
    HRESULT (WINAPI *SetDisplayName)(IMyBCJ_ *, LPCWSTR);
    HRESULT (WINAPI *GetDisplayName)(IMyBCJ_ *, LPWSTR *);
} IMyBCJ_Vtbl_;
struct IMyBCJ_ { const IMyBCJ_Vtbl_ *vt; };

typedef struct IMyBCM_ IMyBCM_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IMyBCM_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IMyBCM_ *);
    ULONG   (WINAPI *Release)(IMyBCM_ *);
    HRESULT (WINAPI *CreateJob)(IMyBCM_ *, LPCWSTR, DWORD, GUID *, IMyBCJ_ **);
    HRESULT (WINAPI *GetJob)(IMyBCM_ *, const GUID *, IMyBCJ_ **);
} IMyBCM_Vtbl_;
struct IMyBCM_ { const IMyBCM_Vtbl_ *vt; };

typedef HRESULT (WINAPI *pfn_CoInitializeEx)(void *, DWORD);
typedef void    (WINAPI *pfn_CoUninitialize)(void);
typedef HRESULT (WINAPI *pfn_CoCreateInstance)(const GUID *, void *, DWORD, const GUID *, void **);
typedef void    (WINAPI *pfn_CoTaskMemFree)(void *);

static void test_h33_cio03_qmgr(pfn_CoCreateInstance f_CoCreate, pfn_CoTaskMemFree f_CoFree)
{
    IMyBCM_ *mgr = NULL;
    HRESULT hr = f_CoCreate(&CLSID_BCM_, NULL, 0x15 /* CLSCTX_ALL & ~REMOTE */, &IID_IBCM_, (void **)&mgr);
    CHECK(hr == S_OK && mgr != NULL, "CoCreateInstance(BackgroundCopyManager) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !mgr) return;

    GUID jid;
    memset(&jid, 0, sizeof jid);
    IMyBCJ_ *job = NULL;
    hr = mgr->vt->CreateJob(mgr, L"H33DurableJob", 0 /* DOWNLOAD */, &jid, &job);
    CHECK(hr == S_OK && job != NULL, "BITS CreateJob hr=0x%08lx", (unsigned long)hr);
    if (hr == S_OK && job) {
        CHECK(job->vt->SetDisplayName(job, L"H33DurableJobRenamed") == S_OK, "BITS SetDisplayName");
        LPWSTR name = NULL;
        CHECK(job->vt->GetDisplayName(job, &name) == S_OK && name && wcscmp(name, L"H33DurableJobRenamed") == 0,
              "BITS GetDisplayName");
        if (name) f_CoFree(name);

        LPWSTR owner = NULL;
        CHECK(job->vt->GetOwner(job, &owner) == S_OK && owner != NULL, "BITS GetOwner");
        if (owner) {
            CHECK(wcsncmp(owner, L"S-1-5-21-", 9) == 0 && wcscmp(owner, L"S-1-5-21-0-0-0-1000") != 0,
                  "BITS GetOwner uses fingerprint user_sid_string (got %ls)", owner);
            f_CoFree(owner);
        }

        IMyBCJ_ *job2 = NULL;
        CHECK(mgr->vt->GetJob(mgr, &jid, &job2) == S_OK && job2 != NULL, "BITS GetJob round-trip");
        if (job2) job2->vt->Release(job2);

        CHECK(job->vt->Cancel(job) == S_OK, "BITS Cancel");
        job->vt->Release(job);
    }
    mgr->vt->Release(mgr);
}

/* =========================================================================
 * 8. H33-DLK-04: UPnPDeviceFinder StartAsyncFind / CancelAsyncFind + TerminateThread
 * ========================================================================= */
static const GUID CLSID_UPnPFinder_ = { 0xe2085f28, 0xfeb7, 0x404a, { 0xb8, 0xe7, 0xe6, 0x59, 0xbd, 0xea, 0xaa, 0x02 } };
static const GUID IID_IUPnPFinder_  = { 0xadda3d55, 0x6f72, 0x4319, { 0xbf, 0xf9, 0x18, 0x60, 0x0a, 0x53, 0x9b, 0x10 } };
static const GUID IID_IUPnPCb_      = { 0x415a984a, 0x88b3, 0x49f3, { 0x92, 0xaf, 0x05, 0x08, 0xbe, 0xdf, 0x0d, 0x6c } };
static const GUID IID_IUnknown_     = { 0x00000000, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };

typedef struct IUPnPFinder_ IUPnPFinder_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(IUPnPFinder_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(IUPnPFinder_ *);
    ULONG   (WINAPI *Release)(IUPnPFinder_ *);
    void   *GetTypeInfoCount, *GetTypeInfo, *GetIDsOfNames, *Invoke;
    HRESULT (WINAPI *FindByType)(IUPnPFinder_ *, WCHAR *, DWORD, void **);
    HRESULT (WINAPI *CreateAsyncFind)(IUPnPFinder_ *, WCHAR *, DWORD, void *, LONG *);
    HRESULT (WINAPI *StartAsyncFind)(IUPnPFinder_ *, LONG);
    HRESULT (WINAPI *CancelAsyncFind)(IUPnPFinder_ *, LONG);
} IUPnPFinder_Vtbl_;
struct IUPnPFinder_ { const IUPnPFinder_Vtbl_ *vt; };

typedef struct UpnpCb_ UpnpCb_;
typedef struct {
    HRESULT (WINAPI *QueryInterface)(UpnpCb_ *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(UpnpCb_ *);
    ULONG   (WINAPI *Release)(UpnpCb_ *);
    HRESULT (WINAPI *DeviceAdded)(UpnpCb_ *, LONG, void *);
    HRESULT (WINAPI *DeviceRemoved)(UpnpCb_ *, LONG, WCHAR *);
    HRESULT (WINAPI *SearchComplete)(UpnpCb_ *, LONG);
} UpnpCb_Vtbl_;
struct UpnpCb_ { const UpnpCb_Vtbl_ *vt; LONG refs; };

static HRESULT WINAPI upnp_cb_qi(UpnpCb_ *s, const GUID *iid, void **out)
{
    if (!memcmp(iid, &IID_IUnknown_, sizeof(GUID)) || !memcmp(iid, &IID_IUPnPCb_, sizeof(GUID))) {
        InterlockedIncrement(&s->refs);
        *out = s;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI upnp_cb_ar(UpnpCb_ *s) { return (ULONG)InterlockedIncrement(&s->refs); }
static ULONG WINAPI upnp_cb_rel(UpnpCb_ *s) { return (ULONG)InterlockedDecrement(&s->refs); }
static HRESULT WINAPI upnp_cb_add(UpnpCb_ *s, LONG id, void *d) { (void)s; (void)id; (void)d; return S_OK; }
static HRESULT WINAPI upnp_cb_rem(UpnpCb_ *s, LONG id, WCHAR *u) { (void)s; (void)id; (void)u; return S_OK; }
static HRESULT WINAPI upnp_cb_done(UpnpCb_ *s, LONG id) { (void)s; (void)id; return S_OK; }
static const UpnpCb_Vtbl_ g_upnp_cb_vt = { upnp_cb_qi, upnp_cb_ar, upnp_cb_rel, upnp_cb_add, upnp_cb_rem, upnp_cb_done };

typedef WCHAR * (WINAPI *pfn_SysAllocString)(const WCHAR *);
typedef void    (WINAPI *pfn_SysFreeString)(WCHAR *);

typedef struct {
    IUPnPFinder_ *finder;
    LONG find_id;
} UpnpStartArg;

static DWORD WINAPI upnp_start_thread(void *arg)
{
    UpnpStartArg *a = (UpnpStartArg *)arg;
    a->finder->vt->StartAsyncFind(a->finder, a->find_id);
    return 0;
}

static void test_h33_dlk04_upnp(pfn_CoCreateInstance f_CoCreate)
{
    HMODULE oleaut = LoadLibraryA("oleaut32.dll");
    CHECK(oleaut != NULL, "LoadLibraryA(oleaut32.dll)");
    if (!oleaut) return;
    pfn_SysAllocString f_SysAlloc = (pfn_SysAllocString)(void *)GetProcAddress(oleaut, "SysAllocString");
    pfn_SysFreeString  f_SysFree  = (pfn_SysFreeString)(void *)GetProcAddress(oleaut, "SysFreeString");
    CHECK(f_SysAlloc && f_SysFree, "oleaut32 SysAllocString/SysFreeString");

    IUPnPFinder_ *finder = NULL;
    HRESULT hr = f_CoCreate(&CLSID_UPnPFinder_, NULL, 0x1 /* CLSCTX_INPROC_SERVER */, &IID_IUPnPFinder_, (void **)&finder);
    CHECK(hr == S_OK && finder != NULL, "CoCreateInstance(UPnPDeviceFinder) hr=0x%08lx", (unsigned long)hr);
    if (hr != S_OK || !finder) { FreeLibrary(oleaut); return; }

    UpnpCb_ cb = { &g_upnp_cb_vt, 1 };
    WCHAR *uri = f_SysAlloc(L"upnp:rootdevice");

    /* Normal CreateAsyncFind -> StartAsyncFind -> CancelAsyncFind */
    LONG fid = 0;
    hr = finder->vt->CreateAsyncFind(finder, uri, 0, &cb, &fid);
    CHECK(hr == S_OK && fid > 0, "UPnP CreateAsyncFind hr=0x%08lx fid=%ld", (unsigned long)hr, (long)fid);
    if (hr == S_OK) {
        CHECK(finder->vt->StartAsyncFind(finder, fid) == S_OK, "UPnP StartAsyncFind");
        CHECK(finder->vt->CancelAsyncFind(finder, fid) == S_OK, "UPnP CancelAsyncFind");
    }

    /* Race StartAsyncFind with TerminateThread + CancelAsyncFind (must never deadlock) */
    for (int i = 0; i < 6; i++) {
        LONG rfid = 0;
        if (finder->vt->CreateAsyncFind(finder, uri, 0, &cb, &rfid) == S_OK) {
            UpnpStartArg sa = { finder, rfid };
            HANDLE th = CreateThread(NULL, 0, upnp_start_thread, &sa, 0, NULL);
            if (th) {
                if ((i & 1) == 0) Sleep(1);
                TerminateThread(th, 1);
                WaitForSingleObject(th, 2000);
                CloseHandle(th);
            }
            CHECK(finder->vt->CancelAsyncFind(finder, rfid) == S_OK, "UPnP CancelAsyncFind after TerminateThread #%d", i);
        }
    }

    f_SysFree(uri);
    finder->vt->Release(finder);
    FreeLibrary(oleaut);
}

int main(void)
{
    HMODULE ws2 = LoadLibraryA("ws2_32.dll");
    HMODULE nt  = GetModuleHandleA("ntdll.dll");
    HMODULE ole = LoadLibraryA("ole32.dll");
    CHECK(ws2 && nt && ole, "load core DLLs");
    if (!ws2 || !nt || !ole) return 1;

    f_WSAStartup              = (pfn_WSAStartup)(void *)GetProcAddress(ws2, "WSAStartup");
    f_WSACleanup              = (pfn_WSACleanup)(void *)GetProcAddress(ws2, "WSACleanup");
    f_WSAGetLastError         = (pfn_WSAGetLastError)(void *)GetProcAddress(ws2, "WSAGetLastError");
    f_WSAProviderConfigChange = (pfn_WSAProviderConfigChange)(void *)GetProcAddress(ws2, "WSAProviderConfigChange");
    f_socket                  = (pfn_socket)(void *)GetProcAddress(ws2, "socket");
    f_bind                    = (pfn_bind)(void *)GetProcAddress(ws2, "bind");
    f_listen                  = (pfn_listen)(void *)GetProcAddress(ws2, "listen");
    f_getsockname             = (pfn_getsockname)(void *)GetProcAddress(ws2, "getsockname");
    f_connect                 = (pfn_connect)(void *)GetProcAddress(ws2, "connect");
    f_accept                  = (pfn_accept)(void *)GetProcAddress(ws2, "accept");
    f_send                    = (pfn_send)(void *)GetProcAddress(ws2, "send");
    f_recv                    = (pfn_recv)(void *)GetProcAddress(ws2, "recv");
    f_closesocket             = (pfn_closesocket)(void *)GetProcAddress(ws2, "closesocket");

    f_NtOpenFile                  = (pfn_NtOpenFile)(void *)GetProcAddress(nt, "NtOpenFile");
    f_NtDeviceIoControlFile       = (pfn_NtDeviceIoControlFile)(void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    f_NtCancelIoFileEx            = (pfn_NtCancelIoFileEx)(void *)GetProcAddress(nt, "NtCancelIoFileEx");
    f_NtOpenPartition             = (pfn_NtOpenPartition)(void *)GetProcAddress(nt, "NtOpenPartition");
    f_NtCreatePartition           = (pfn_NtCreatePartition)(void *)GetProcAddress(nt, "NtCreatePartition");
    f_NtSetSecurityObject         = (pfn_NtSetSecurityObject)(void *)GetProcAddress(nt, "NtSetSecurityObject");
    f_NtAlpcQueryInformation      = (pfn_NtAlpcQueryInformation)(void *)GetProcAddress(nt, "NtAlpcQueryInformation");
    f_RtlLengthSidAsUnicodeString = (pfn_RtlLengthSidAsUnicodeString)(void *)GetProcAddress(nt, "RtlLengthSidAsUnicodeString");

    pfn_CoInitializeEx   f_CoInit   = (pfn_CoInitializeEx)(void *)GetProcAddress(ole, "CoInitializeEx");
    pfn_CoUninitialize   f_CoUninit = (pfn_CoUninitialize)(void *)GetProcAddress(ole, "CoUninitialize");
    pfn_CoCreateInstance f_CoCreate = (pfn_CoCreateInstance)(void *)GetProcAddress(ole, "CoCreateInstance");
    pfn_CoTaskMemFree    f_CoFree   = (pfn_CoTaskMemFree)(void *)GetProcAddress(ole, "CoTaskMemFree");

    WSADATA wd;
    CHECK(f_WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");
    CHECK(f_CoInit(NULL, 0 /* COINIT_MULTITHREADED */) == S_OK, "CoInitializeEx");

    test_h33_cio05_pcc();
    test_h33_cont03_afd();
    test_h33_abi04_partition_sd();
    test_h33_abi06_alpc_server_info();
    test_h33_abi05_msasn1_per();
    test_h33_unify07_nls_sid();
    test_h33_cio03_qmgr(f_CoCreate, f_CoFree);
    test_h33_dlk04_upnp(f_CoCreate);

    f_CoUninit();
    f_WSACleanup();
    FreeLibrary(ole);
    FreeLibrary(ws2);

    if (g_fails != 0) {
        printf("TEST_H33_P1_AFD_QMGR_ABI_1440 FAILED (%ld failures)\n", (long)g_fails);
        return 1;
    }
    printf("TEST_H33_P1_AFD_QMGR_ABI_1440 OK\n");
    return 0;
}
