/* \Device\Afd ioctls (IOCTL_AFD_POLL as wepoll, libuv and mio use it) and NT asynchronous I/O: NtReadFile, NtWriteFile,
 * NtDeviceIoControlFile and NtFsControlFile with an event, an APC, a completion port; STATUS_PENDING and IO_STATUS_BLOCK
 * rules; completions into memory the program freed. Follows Wine's dlls/ws2_32/tests/afd.c, which runs on Windows. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stddef.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (wsa %d, err %lu)\n", __LINE__, #c, WSAGetLastError(), GetLastError()); fails++; } } while (0)
#define POLL_READ 1
#define POLL_WRITE 4
#define POLL_HUP 8
#define POLL_RESET 0x10
#define POLL_CLOSE 0x20
#define POLL_CONNECT 0x40
#define POLL_ACCEPT 0x80
#define POLL_CONNECT_ERR 0x100
#define IOCTL_POLL 0x12024
#define IOCTL_RECV 0x12017
#define IOCTL_SEND 0x1201F
#define IOCTL_BIND 0x12003
#define IOCTL_DISCONNECT 0x1202B
#define IOCTL_GETSOCKNAME 0x1202F
#pragma pack(push, 4)
typedef struct { LONGLONG timeout; ULONG count; BOOLEAN exclusive; struct { SOCKET s; int flags, status; } e[4]; } POLLP;
#pragma pack(pop)
#define PSIZE(n) ((ULONG)offsetof(POLLP, e[n]))
typedef NTSTATUS (NTAPI *ioctl_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *rw_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, void *, ULONG, LARGE_INTEGER *, ULONG *);
typedef NTSTATUS (NTAPI *cancel_t)(HANDLE, IO_STATUS_BLOCK *, IO_STATUS_BLOCK *);
static ioctl_t pIoctl, pFsctl;
static rw_t pRead, pWrite;
static cancel_t pCancelEx;
static NTSTATUS (NTAPI *pOpen)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
#define PENDING ((NTSTATUS)0x103)
#define TIMEDOUT ((NTSTATUS)0x102)
#define CANCELLED ((NTSTATUS)0xC0000120)
#define BADPARAM ((NTSTATUS)0xC000000D)
#define BADHANDLE ((NTSTATUS)0xC0000008)

static void tcp_pair(SOCKET *a, SOCKET *b)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int len = sizeof sa;
    bind(l, (struct sockaddr *)&sa, sizeof sa); listen(l, 1); getsockname(l, (struct sockaddr *)&sa, &len);
    *a = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!connect(*a, (struct sockaddr *)&sa, sizeof sa));
    *b = accept(l, NULL, NULL);
    closesocket(l);
}
static HANDLE afd_open(const WCHAR *name)
{
    UNICODE_STRING u; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h = NULL;
    u.Buffer = (WCHAR *)name; u.Length = (USHORT)(lstrlenW(name) * 2); u.MaximumLength = u.Length + 2;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    return pOpen(&h, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 0) ? NULL : h;
}
static NTSTATUS poll1(HANDLE h, HANDLE ev, void *ctx, IO_STATUS_BLOCK *io, SOCKET s, int flags, LONGLONG timeout, BOOLEAN excl, POLLP *out)
{
    POLLP in = { .timeout = timeout, .count = 1, .exclusive = excl };
    in.e[0].s = s; in.e[0].flags = flags;
    memset(out, 0xcc, sizeof *out);
    return pIoctl(h, ev, NULL, ctx, io, IOCTL_POLL, &in, PSIZE(1), out, PSIZE(1));
}
/* the events a socket has now */
static int now_(SOCKET s, int flags)
{
    IO_STATUS_BLOCK io; POLLP out;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    NTSTATUS st = poll1((HANDLE)s, ev, NULL, &io, s, flags, 0, FALSE, &out);
    CloseHandle(ev);
    if (st) return -1;
    return io.Information == PSIZE(0) && !out.count ? 0 : io.Information == PSIZE(1) && out.count == 1 && out.e[0].s == s ? out.e[0].flags : -2;
}
static LONG apcs;
static void NTAPI apc(void *ctx, IO_STATUS_BLOCK *io, ULONG r) { CHECK(ctx == (void *)0x1234); CHECK(!r); (void)io; apcs++; }

static void test_poll(void)
{
    SOCKET a, b;
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL), ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
    HANDLE afd = afd_open(L"\\Device\\Afd\\Wepoll"), h2 = afd_open(L"\\Device\\Afd");
    IO_STATUS_BLOCK io, io2, cio; POLLP out, out2, in;
    CHECK(afd && h2); CloseHandle(h2);
    CHECK(!afd_open(L"\\Device\\Afdx"));
    tcp_pair(&a, &b);
    /* arguments */
    memset(&in, 0, sizeof in); in.count = 1; in.e[0].s = a; in.e[0].flags = POLL_READ;
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(1), NULL, 0) == BADPARAM);
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(1) - 1, &out, PSIZE(1)) == BADPARAM);
    in.count = 2;
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(1), &out, PSIZE(1)) == BADPARAM);
    in.count = 0;
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(1), &out, PSIZE(1)) == BADPARAM);
    in.count = 0x7FFFFFFF;
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(1), &out, PSIZE(1)) == BADPARAM);
    CHECK(poll1(afd, ev, NULL, &io, (SOCKET)0xdeadbe0, ~0, 0, FALSE, &out) == BADHANDLE);
    CHECK(poll1(afd, ev, NULL, &io, (SOCKET)ev, ~0, 0, FALSE, &out) == (NTSTATUS)0xC0000024);   /* a handle of another type (Win11 26100, afd:103) */
    CHECK(poll1(afd, ev, NULL, &io, (SOCKET)afd, ~0, 0, FALSE, &out) == BADHANDLE);
    /* what is there at once */
    CHECK(now_(a, ~0) == (POLL_WRITE | POLL_CONNECT));
    CHECK(now_(a, POLL_READ) == 0);
    send(b, "x", 1, 0); Sleep(50);
    CHECK(now_(a, ~0) == (POLL_READ | POLL_WRITE | POLL_CONNECT));
    /* pending until data comes: the block is untouched, the event cleared */
    char c; recv(a, &c, 1, 0);
    memset(&io, 0xcc, sizeof io); SetEvent(ev);
    CHECK(poll1(afd, ev, NULL, &io, a, POLL_READ | POLL_HUP | POLL_RESET, MAXLONGLONG, FALSE, &out) == PENDING);
    CHECK(io.Status == (NTSTATUS)0xcccccccc);
    CHECK(WaitForSingleObject(ev, 50) == WAIT_TIMEOUT);
    send(b, "x", 1, 0);
    CHECK(!WaitForSingleObject(ev, 2000));
    CHECK(!io.Status && io.Information == PSIZE(1) && out.count == 1 && out.e[0].s == a && out.e[0].flags == POLL_READ && !out.e[0].status);
    recv(a, &c, 1, 0);
    /* time */
    DWORD t = GetTickCount();
    CHECK(poll1(afd, ev, NULL, &io, a, POLL_READ, -100 * 10000, FALSE, &out) == PENDING);
    CHECK(!WaitForSingleObject(ev, 2000));
    CHECK(io.Status == TIMEDOUT && io.Information == PSIZE(0) && !out.count);
    t = GetTickCount() - t; CHECK(t >= 90 && t < 1500);
    /* a cancelled one, by its block; nothing left to cancel after */
    CHECK(poll1(afd, ev, NULL, &io, a, POLL_READ, MAXLONGLONG, FALSE, &out) == PENDING);
    CHECK(!pCancelEx(afd, &io, &cio));
    CHECK(!WaitForSingleObject(ev, 2000) && io.Status == CANCELLED);
    CHECK(pCancelEx(afd, &io, &cio) == (NTSTATUS)0xC0000225);
    CHECK(poll1(afd, ev, NULL, &io, a, POLL_READ, MAXLONGLONG, FALSE, &out) == PENDING);
    CHECK(CancelIo(afd) && !WaitForSingleObject(ev, 2000) && io.Status == CANCELLED);
    /* exclusive: the next exclusive one ends the first */
    CHECK(poll1(afd, ev, NULL, &io, a, POLL_READ, MAXLONGLONG, TRUE, &out) == PENDING);
    CHECK(poll1(afd, ev2, NULL, &io2, a, POLL_READ, MAXLONGLONG, TRUE, &out2) == PENDING);
    CHECK(!WaitForSingleObject(ev, 2000) && !io.Status && !out.count);
    CHECK(WaitForSingleObject(ev2, 50) == WAIT_TIMEOUT);
    CancelIo(afd); CHECK(!WaitForSingleObject(ev2, 2000));
    /* several sockets, two polls on one socket: one is over, the other still waits */
    memset(&in, 0, sizeof in); in.timeout = MAXLONGLONG; in.count = 3;
    in.e[0].s = a; in.e[0].flags = POLL_READ; in.e[1].s = b; in.e[1].flags = POLL_READ; in.e[2].s = a; in.e[2].flags = POLL_READ;
    CHECK(pIoctl(afd, ev, NULL, NULL, &io, IOCTL_POLL, &in, PSIZE(3), &out, PSIZE(3)) == PENDING);
    CHECK(poll1(afd, ev2, NULL, &io2, a, POLL_HUP, MAXLONGLONG, FALSE, &out2) == PENDING);
    send(a, "y", 1, 0);
    CHECK(!WaitForSingleObject(ev, 2000) && out.count == 1 && out.e[0].s == b);
    CHECK(WaitForSingleObject(ev2, 50) == WAIT_TIMEOUT);
    shutdown(b, SD_SEND);
    CHECK(!WaitForSingleObject(ev2, 2000) && out2.e[0].flags == POLL_HUP);
    /* the socket closes under a poll, which always says so; the handle of a poll closes */
    CHECK(poll1(afd, ev, NULL, &io, b, 0, MAXLONGLONG, FALSE, &out) == PENDING);
    closesocket(b);
    CHECK(!WaitForSingleObject(ev, 2000) && !io.Status && out.count == 1 && out.e[0].flags == POLL_CLOSE);
    closesocket(a);
    tcp_pair(&a, &b);
    CHECK(poll1(afd, ev, NULL, &io, a, POLL_READ, MAXLONGLONG, FALSE, &out) == PENDING);
    CloseHandle(afd);
    CHECK(!WaitForSingleObject(ev, 2000) && io.Status == CANCELLED);
    /* a reset, through a completion port on the socket itself; FILE_SKIP_COMPLETION_PORT_ON_SUCCESS */
    HANDLE port = CreateIoCompletionPort((HANDLE)a, NULL, 77, 1);
    DWORD n; ULONG_PTR key; OVERLAPPED *ov;
    CHECK(poll1((HANDLE)a, NULL, (void *)0x1234, &io, a, POLL_WRITE, MAXLONGLONG, FALSE, &out) == 0);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 2000) && key == 77 && ov == (void *)0x1234 && n == PSIZE(1));
    CHECK(poll1((HANDLE)a, NULL, NULL, &io, a, POLL_WRITE, MAXLONGLONG, FALSE, &out) == 0);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &ov, 0) && !ov);   /* no context: no packet */
    SetFileCompletionNotificationModes((HANDLE)a, 1);
    CHECK(poll1((HANDLE)a, NULL, (void *)0x1234, &io, a, POLL_WRITE, MAXLONGLONG, FALSE, &out) == 0);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &ov, 0) && !ov);
    CHECK(poll1((HANDLE)a, NULL, (void *)0x1234, &io, a, POLL_RESET | POLL_READ, MAXLONGLONG, FALSE, &out) == PENDING);
    struct linger lg = { 1, 0 };
    setsockopt(b, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg); closesocket(b);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 2000) && out.count == 1 && out.e[0].flags == POLL_RESET);
    CHECK(pIoctl((HANDLE)a, NULL, apc, NULL, &io, IOCTL_POLL, &in, PSIZE(1), &out, PSIZE(1)) == BADPARAM);   /* an APC with a port */
    closesocket(a); CloseHandle(port);
    /* its own shutdown is no hangup */
    tcp_pair(&a, &b);
    shutdown(a, SD_RECEIVE);
    CHECK(now_(a, ~0) == (POLL_WRITE | POLL_CONNECT));
    closesocket(a); closesocket(b);
    /* a listener and a connection that fails */
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int len = sizeof sa;
    CHECK(now_(l, ~0) == 0);
    bind(l, (struct sockaddr *)&sa, sizeof sa); getsockname(l, (struct sockaddr *)&sa, &len);
    u_long one = 1;
    a = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(a, FIONBIO, &one);
    CHECK(poll1((HANDLE)l, ev, NULL, &io, a, ~POLL_CLOSE, MAXLONGLONG, FALSE, &out) == PENDING);   /* before connect */
    connect(a, (struct sockaddr *)&sa, sizeof sa);
    CHECK(!WaitForSingleObject(ev, 5000) && out.e[0].flags == POLL_CONNECT_ERR && out.e[0].status == (int)0xC0000236);
    closesocket(a);
    listen(l, 2);
    CHECK(pIoctl((HANDLE)l, ev, apc, (void *)0x1234, &io, IOCTL_POLL, &(POLLP){ .timeout = MAXLONGLONG, .count = 1, .e = { { l, POLL_ACCEPT, 0 } } }, PSIZE(1), &out, PSIZE(1)) == PENDING);
    a = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(a, FIONBIO, &one);
    connect(a, (struct sockaddr *)&sa, sizeof sa);
    while (SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && !apcs) { }
    CHECK(apcs == 1 && out.e[0].flags == POLL_ACCEPT);
    CHECK(!WaitForSingleObject(ev, 0));
    CHECK(poll1((HANDLE)l, ev, NULL, &io, a, POLL_WRITE, MAXLONGLONG, FALSE, &out) == 0 || !WaitForSingleObject(ev, 2000));
    CHECK(out.e[0].flags == POLL_WRITE);
    closesocket(a); closesocket(l); CloseHandle(ev); CloseHandle(ev2);
}
static void test_sock_io(void)
{
    SOCKET a, b; IO_STATUS_BLOCK io; char buf[16];
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    tcp_pair(&a, &b);
    struct { WSABUF *b; ULONG n; int afd, tdi; } p;
    WSABUF w[2] = { { 2, buf }, { 8, buf + 2 } };
    p.b = w; p.n = 2; p.afd = 0; p.tdi = 0x20;
    memset(&io, 0xcc, sizeof io);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_RECV, &p, sizeof p - 1, NULL, 0) == BADPARAM);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_RECV, &p, sizeof p, NULL, 0) == PENDING);
    CHECK(io.Status == (NTSTATUS)0xcccccccc);
    send(b, "hello", 5, 0);
    CHECK(!WaitForSingleObject(ev, 2000) && !io.Status && io.Information == 5 && !memcmp(buf, "hello", 5));
    u_long one = 1; ioctlsocket(a, FIONBIO, &one);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_RECV, &p, sizeof p, NULL, 0) == (NTSTATUS)0xC00000A3);   /* DEVICE_NOT_READY */
    p.afd = 2;
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_RECV, &p, sizeof p, NULL, 0) == PENDING);
    WSABUF w2 = { 3, (char *)"abc" };
    struct { WSABUF *b; ULONG n; int afd, tdi; } q = { &w2, 1, 0, 0 };
    IO_STATUS_BLOCK io2;
    CHECK(pIoctl((HANDLE)b, NULL, NULL, NULL, &io2, IOCTL_SEND, &q, sizeof q, NULL, 0) == 0 && io2.Information == 3);
    CHECK(!WaitForSingleObject(ev, 2000) && io.Information == 3 && !memcmp(buf, "abc", 3));
    /* NtReadFile/NtWriteFile on an overlapped socket require ByteOffset (Win11 26100) and abort on closesocket */
    LARGE_INTEGER zoff = { 0 };
    CHECK(pRead((HANDLE)a, ev, NULL, NULL, &io, buf, sizeof buf, &zoff, NULL) == PENDING);
    CHECK(pWrite((HANDLE)b, NULL, NULL, NULL, &io2, (void *)"de", 2, &zoff, NULL) == 0);
    CHECK(!WaitForSingleObject(ev, 2000) && io.Information == 2);
    CHECK(pRead((HANDLE)a, ev, NULL, NULL, &io, buf, sizeof buf, &zoff, NULL) == PENDING);
    closesocket(a);
    CHECK(!WaitForSingleObject(ev, 2000) && io.Status == (NTSTATUS)0xC0000241 /* STATUS_CONNECTION_ABORTED */);
    closesocket(b);
    /* bind { unknown, address } gives the address back; getsockname */
    struct { int x; struct sockaddr_in sa; } bi = { 0, { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) } };
    struct sockaddr_in o = { 0 }, o2 = { 0 };
    a = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_GETSOCKNAME, NULL, 0, &o, sizeof o) == BADPARAM);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_BIND, &bi, sizeof bi, &o, sizeof o) == PENDING && !WaitForSingleObject(ev, 2000));
    CHECK(!io.Status && io.Information == sizeof o && o.sin_port);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_BIND, &bi, sizeof bi, &o2, sizeof o2) == (NTSTATUS)0xC0000238);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_BIND, &bi, sizeof bi, &o2, sizeof o2 - 1) == BADPARAM);
    CHECK(!pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_GETSOCKNAME, NULL, 0, &o2, sizeof o2) && o2.sin_port == o.sin_port);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_GETSOCKNAME, NULL, 0, &o2, 4) == (NTSTATUS)0xC0000023);
    CHECK(pIoctl((HANDLE)a, ev, NULL, NULL, &io, 0x12FFF, NULL, 0, NULL, 0) == (NTSTATUS)0xC0000010);
    closesocket(a); CloseHandle(ev);
}
static void test_pipe_file(void)
{
    IO_STATUS_BLOCK io, io2; char buf[16]; DWORD n; ULONG_PTR key; OVERLAPPED *ov;
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    WCHAR name[64]; wsprintfW(name, L"\\\\.\\pipe\\tt_afd_%u", GetCurrentProcessId());
    HANDLE s = CreateNamedPipeW(name, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, 0, 1, 4096, 4096, 0, NULL);
    /* FSCTL_PIPE_LISTEN pends */
    CHECK(pFsctl(s, ev, NULL, NULL, &io, 0x110008, NULL, 0, NULL, 0) == PENDING);
    CHECK(WaitForSingleObject(ev, 20) == WAIT_TIMEOUT);
    HANDLE c = CreateFileW(name, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(!WaitForSingleObject(ev, 2000) && !io.Status);
    CHECK(pFsctl(s, ev, NULL, NULL, &io, 0x110008, NULL, 0, NULL, 0) == (NTSTATUS)0xC00000B2);   /* PIPE_CONNECTED */
    /* NtReadFile pends and leaves its block alone, the event, then an APC */
    memset(&io, 0xcc, sizeof io);
    CHECK(pRead(s, ev, NULL, NULL, &io, buf, sizeof buf, NULL, NULL) == PENDING && io.Status == (NTSTATUS)0xcccccccc);
    CHECK(WaitForSingleObject(ev, 20) == WAIT_TIMEOUT);
    WriteFile(c, "12345", 5, &n, NULL);
    CHECK(!WaitForSingleObject(ev, 2000) && !io.Status && io.Information == 5 && !memcmp(buf, "12345", 5));
    apcs = 0;
    CHECK(pRead(s, NULL, apc, (void *)0x1234, &io, buf, sizeof buf, NULL, NULL) == PENDING);
    WriteFile(c, "1", 1, &n, NULL);
    CHECK(SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && apcs == 1 && io.Information == 1);
    WriteFile(c, "1", 1, &n, NULL);   /* at once: the APC as well */
    CHECK(pRead(s, NULL, apc, (void *)0x1234, &io, buf, sizeof buf, NULL, NULL) == 0 && io.Information == 1);
    CHECK(SleepEx(2000, TRUE) == WAIT_IO_COMPLETION && apcs == 2);
    /* a synchronous handle: its event AND its APC (Win11 26100 ntdll:pipe:1834) */
    WriteFile(s, "1", 1, &n, &(OVERLAPPED){ 0 });
    CHECK(pRead(c, ev, apc, (void *)0x1234, &io, buf, sizeof buf, NULL, NULL) == 0 && io.Information == 1);
    CHECK(SleepEx(1, TRUE) == WAIT_IO_COMPLETION && apcs == 3 && !WaitForSingleObject(ev, 0));
    /* cancelled by its block, through CancelIoEx too */
    io2.Status = PENDING; io2.Information = 0;
    CHECK(pRead(s, ev, NULL, NULL, &io, buf, sizeof buf, NULL, NULL) == PENDING);
    CHECK(pRead(s, NULL, NULL, NULL, &io2, buf, sizeof buf, NULL, NULL) == PENDING);
    CHECK(CancelIoEx(s, (OVERLAPPED *)&io));
    CHECK(!WaitForSingleObject(ev, 2000) && io.Status == CANCELLED);
    WriteFile(c, "77", 2, &n, NULL);
    for (int i = 0; i < 200 && *(volatile NTSTATUS *)&io2.Status; i++) Sleep(5);
    CHECK(!io2.Status && io2.Information == 2);
    /* a port (FileCompletionInformation): the APC context is the packet's OVERLAPPED */
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
    NTSTATUS (NTAPI *setinfo)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int) = (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtSetInformationFile");
    struct { HANDLE port; ULONG_PTR key; } ci = { port, 5 };
    io.Status = 0x55;
    CHECK(setinfo(c, &io, &ci, sizeof ci, 30) == BADPARAM && io.Status == 0x55);   /* synchronous */
    CHECK(setinfo(s, &io, &ci, sizeof ci - 1, 30) == (NTSTATUS)0xC0000004);
    ci.port = ev; CHECK(setinfo(s, &io, &ci, sizeof ci, 30) == (NTSTATUS)0xC0000024);
    ci.port = NULL; CHECK(setinfo(s, &io, &ci, sizeof ci, 30) == BADHANDLE);
    ci.port = port; CHECK(!setinfo(s, &io, &ci, sizeof ci, 30) && !io.Status);
    CHECK(setinfo(s, &io, &ci, sizeof ci, 30) == BADPARAM);   /* has one */
    CHECK(pRead(s, NULL, apc, NULL, &io, buf, sizeof buf, NULL, NULL) == BADPARAM);
    CHECK(pRead(s, NULL, NULL, (void *)0x9999, &io, buf, sizeof buf, NULL, NULL) == PENDING);
    WriteFile(c, "12", 2, &n, NULL);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 2000) && key == 5 && ov == (void *)0x9999 && n == 2);
    /* the OVERLAPPED / IO_STATUS_BLOCK is freed with the read pending: no crash, the packet comes */
    char *vm = VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    OVERLAPPED *fov = (OVERLAPPED *)vm;
    CHECK(!ReadFile(s, buf, sizeof buf, NULL, fov) && GetLastError() == ERROR_IO_PENDING);
    VirtualFree(vm, 0, MEM_RELEASE);
    WriteFile(c, "12", 2, &n, NULL);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 2000) && ov == fov && n == 2);
    vm = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pRead(s, NULL, NULL, (void *)0x8888, (IO_STATUS_BLOCK *)vm, buf, sizeof buf, NULL, NULL) == PENDING);
    VirtualProtect(vm, 4096, PAGE_READONLY, &n);
    WriteFile(c, "12", 2, &n, NULL);
    CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 2000) && ov == (void *)0x8888);
    VirtualFree(vm, 0, MEM_RELEASE);
    CloseHandle(s); CloseHandle(c); CloseHandle(port);
    /* a file: no file pointer, a byte offset is needed; end of file */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"afd", 0, path);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    LARGE_INTEGER off = { .QuadPart = 0 };
    NTSTATUS st = pWrite(f, ev, NULL, NULL, &io, (void *)"abcdef", 6, &off, NULL);
    CHECK((!st || st == PENDING) && !WaitForSingleObject(ev, 2000) && !io.Status && io.Information == 6);
    CHECK(pRead(f, ev, NULL, NULL, &io, buf, 4, NULL, NULL) == BADPARAM);
    off.QuadPart = -2; CHECK(pRead(f, ev, NULL, NULL, &io, buf, 4, &off, NULL) == BADPARAM);
    off.QuadPart = -1; CHECK((st = pWrite(f, ev, NULL, NULL, &io, (void *)"gh", 2, &off, NULL)) == 0 || st == PENDING);
    CHECK(!WaitForSingleObject(ev, 2000) && GetFileSize(f, NULL) == 8);
    off.QuadPart = 6; st = pRead(f, ev, NULL, NULL, &io, buf, 16, &off, NULL);
    CHECK((!st || st == PENDING) && !WaitForSingleObject(ev, 2000) && io.Information == 2 && !memcmp(buf, "gh", 2));
    off.QuadPart = 8; st = pRead(f, ev, NULL, NULL, &io, buf, 16, &off, NULL);
    CHECK(st == PENDING && !WaitForSingleObject(ev, 2000) && io.Status == (NTSTATUS)0xC0000011);
    CloseHandle(f); CloseHandle(ev);
}
/* named objects in a directory the program made: by full path, relative to it, listed by NtQueryDirectoryObject */
static void nt_name(UNICODE_STRING *u, OBJECT_ATTRIBUTES *oa, HANDLE root, const WCHAR *n)
{
    u->Buffer = (WCHAR *)n; u->Length = (USHORT)(lstrlenW(n) * 2); u->MaximumLength = u->Length + 2;
    InitializeObjectAttributes(oa, u, OBJ_CASE_INSENSITIVE, root, NULL);
}
static void test_object_dir(void)
{
    HMODULE nt = GetModuleHandleW(L"ntdll");
    NTSTATUS (NTAPI *mkdir_)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *) = (void *)GetProcAddress(nt, "NtCreateDirectoryObject");
    NTSTATUS (NTAPI *mutant)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, BOOLEAN) = (void *)GetProcAddress(nt, "NtCreateMutant");
    NTSTATUS (NTAPI *omutant)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *) = (void *)GetProcAddress(nt, "NtOpenMutant");
    NTSTATUS (NTAPI *list)(HANDLE, void *, ULONG, BOOLEAN, BOOLEAN, ULONG *, ULONG *) = (void *)GetProcAddress(nt, "NtQueryDirectoryObject");
    NTSTATUS (NTAPI *qobj)(HANDLE, int, void *, ULONG, ULONG *) = (void *)GetProcAddress(nt, "NtQueryObject");
    UNICODE_STRING u; OBJECT_ATTRIBUTES oa; HANDLE dir = NULL, m = NULL, m2 = NULL, x = NULL;
    union { struct { UNICODE_STRING name, type; } e[2]; BYTE b[1024]; } buf;
    ULONG ctx = 0, n = 0;
    nt_name(&u, &oa, NULL, L"\\BaseNamedObjects\\tt_afd_dir");
    CHECK(!mkdir_(&dir, 0xF000F, &oa));
    CHECK(list(dir, &buf, sizeof buf, TRUE, TRUE, &ctx, &n) == (NTSTATUS)0x8000001A);   /* NO_MORE_ENTRIES */
    nt_name(&u, &oa, NULL, L"\\BaseNamedObjects\\tt_afd_dir\\one");
    CHECK(!mutant(&m, MAXIMUM_ALLOWED, &oa, FALSE));
    ctx = 0;
    CHECK(!list(dir, &buf, sizeof buf, TRUE, TRUE, &ctx, &n) && ctx == 1);
    CHECK(buf.e[0].name.Length == 6 && !memcmp(buf.e[0].name.Buffer, L"one", 6) && !lstrcmpW(buf.e[0].type.Buffer, L"Mutant"));
    CHECK(list(dir, &buf, sizeof buf, TRUE, FALSE, &ctx, &n) == (NTSTATUS)0x8000001A);
    nt_name(&u, &oa, dir, L"ONE");   /* relative to the directory: the same object */
    CHECK(!omutant(&m2, MAXIMUM_ALLOWED, &oa));
    if (m2) CloseHandle(m2);
    CHECK(mutant(&x, MAXIMUM_ALLOWED, &oa, FALSE) == (NTSTATUS)0xC0000035);   /* OBJ_CASE_INSENSITIVE collision */
    oa.Attributes = 0;
    CHECK(omutant(&x, MAXIMUM_ALLOWED, &oa) == (NTSTATUS)0xC0000034);         /* case-sensitive miss */
    CHECK(!qobj(m, 1, &buf, sizeof buf, &n) && !lstrcmpW(buf.e[0].name.Buffer, L"\\BaseNamedObjects\\tt_afd_dir\\one"));
    nt_name(&u, &oa, NULL, L"\\BaseNamedObjects\\tt_no_dir\\one");
    CHECK(mutant(&x, MAXIMUM_ALLOWED, &oa, FALSE) == (NTSTATUS)0xC000003A);   /* no such directory: OBJECT_PATH_NOT_FOUND */
    nt_name(&u, &oa, NULL, L"\\BaseNamedObjects\\one");
    CHECK(omutant(&x, MAXIMUM_ALLOWED, &oa) == (NTSTATUS)0xC0000034);
    CloseHandle(m);
    ctx = 0; CHECK(list(dir, &buf, sizeof buf, TRUE, TRUE, &ctx, &n) == (NTSTATUS)0x8000001A);
    CloseHandle(dir);
}
/* NtWriteFile/NtReadFile argument checks on a synchronous file; NtCreateNamedPipeFile's direction */
static void test_arguments(void)
{
    WCHAR dir[MAX_PATH], path[MAX_PATH]; IO_STATUS_BLOCK io; char buf[16] = "abc"; DWORD n = 77;
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"afd", 0, path);
    HANDLE ev = CreateEventW(NULL, TRUE, TRUE, NULL);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    LARGE_INTEGER off;
    io.Status = -1;
    CHECK(pWrite(f, ev, NULL, NULL, &io, NULL, 4, NULL, NULL) == (NTSTATUS)0xC00000E8 && io.Status == -1);   /* INVALID_USER_BUFFER */
    CHECK(WaitForSingleObject(ev, 0) == WAIT_TIMEOUT);   /* cleared as the call began */
    off.QuadPart = -5; CHECK(pWrite(f, ev, NULL, NULL, &io, buf, 3, &off, NULL) == BADPARAM && io.Status == -1);
    off.QuadPart = 0; CHECK(!pWrite(f, ev, NULL, NULL, &io, buf, 3, &off, NULL) && io.Information == 3 && !WaitForSingleObject(ev, 0));
    off.QuadPart = -1; CHECK(pRead(f, ev, NULL, NULL, &io, buf, 3, &off, NULL) == BADPARAM);
    off.QuadPart = 3; CHECK(pRead(f, ev, NULL, NULL, &io, buf, 3, &off, NULL) == (NTSTATUS)0xC0000011 && !WaitForSingleObject(ev, 0));   /* its end: the event too */
    CloseHandle(f);
    CHECK(!ReadFile(INVALID_HANDLE_VALUE, buf, 1, &n, NULL) && !n);   /* the count is cleared on failure */
    n = 77; CHECK(!WriteFile(INVALID_HANDLE_VALUE, buf, 1, &n, NULL) && !n);
    f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(!WriteFile(f, buf, 3, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);   /* an asynchronous file has no file pointer */
    CHECK(!ReadFile(f, buf, 3, &n, NULL) && GetLastError() == ERROR_INVALID_PARAMETER);
    CloseHandle(f);
    NTSTATUS (NTAPI *mkpipe)(HANDLE *, ULONG, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, ULONG, LARGE_INTEGER *) =
        (void *)GetProcAddress(GetModuleHandleW(L"ntdll"), "NtCreateNamedPipeFile");
    UNICODE_STRING u; OBJECT_ATTRIBUTES oa; HANDLE p = NULL, c;
    LARGE_INTEGER to = { .QuadPart = -10000 * 50 };
    nt_name(&u, &oa, NULL, L"\\??\\PIPE\\tt_afd_dir_pipe");
    CHECK(mkpipe(&p, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, 0, 2, 0, 0, 0, 0, 1, 512, 512, &to) == BADPARAM);
    /* Win10/11 (windows-26100-x86_64.tsv ntdll:pipe:403,877,954): metadata-only server handle is not auto-listening -> ERROR_PIPE_BUSY */
    CHECK(!mkpipe(&p, FILE_READ_ATTRIBUTES | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 2, 0, 0, 0, 0, 1, 512, 512, &to));
    c = CreateFileW(L"\\\\.\\pipe\\tt_afd_dir_pipe", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_PIPE_BUSY);
    CloseHandle(p);
    CHECK(!mkpipe(&p, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, 2, 0, 0, 0, 0, 1, 512, 512, &to));
    c = CreateFileW(L"\\\\.\\pipe\\tt_afd_dir_pipe", GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c != INVALID_HANDLE_VALUE);
    CloseHandle(c); CloseHandle(p);
    CHECK(!mkpipe(&p, GENERIC_READ | SYNCHRONIZE, &oa, &io, FILE_SHARE_WRITE, 2, 0, 0, 0, 0, 1, 512, 512, &to));   /* inbound */
    c = CreateFileW(L"\\\\.\\pipe\\tt_afd_dir_pipe", GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(c == INVALID_HANDLE_VALUE && GetLastError() == ERROR_ACCESS_DENIED);
    CloseHandle(p); CloseHandle(ev);
}
/* a receive that completes while closesocket runs: once that returned, nobody writes to the OVERLAPPED */
static SOCKET race_peer;
static HANDLE race_go;
static DWORD WINAPI race_send(void *x) { (void)x; WaitForSingleObject(race_go, 5000); send(race_peer, "x", 1, 0); return 0; }
static void test_close_race(void)
{
    race_go = CreateEventW(NULL, FALSE, FALSE, NULL);
    int late = 0;
    for (int i = 0; i < 200; i++) {
        SOCKET a; tcp_pair(&a, &race_peer);
        char buf[4]; WSABUF w = { 4, buf }; DWORD fl = 0;
        volatile OVERLAPPED ov = { 0 };
        CHECK(WSARecv(a, &w, 1, NULL, &fl, (OVERLAPPED *)&ov, NULL) && WSAGetLastError() == WSA_IO_PENDING);
        HANDLE t = CreateThread(NULL, 0, race_send, NULL, 0, NULL);
        SetEvent(race_go);
        for (volatile int k = 0; k < i * 200; k++) { }
        closesocket(a);
        if (ov.Internal == 0x103) late++;   /* not complete when closesocket returned */
        memset((void *)&ov, 0x5a, sizeof ov);
        WaitForSingleObject(t, 5000); CloseHandle(t);
        closesocket(race_peer);
        if (ov.Internal != (ULONG_PTR)0x5a5a5a5a5a5a5a5aULL) late++;
    }
    CHECK(!late);
    CloseHandle(race_go);
}
/* H1: idle polled sockets with wepoll/mio masks (including CONNECT_ERR, shutdown(SD_RECEIVE),
 * unread data without POLL_READ, peer FIN without POLL_HUP) must not spin the reactor */
static void test_idle_spin(void)
{
    HANDLE afd = afd_open(L"\\Device\\Afd\\Wepoll");
    HANDLE ev[5];
    IO_STATUS_BLOCK io[5];
    POLLP out[5];
    for (int i = 0; i < 5; i++) ev[i] = CreateEventW(NULL, TRUE, FALSE, NULL);
    SOCKET a, b, s1, s2, d1, d2, f1, f2, u;
    tcp_pair(&a, &b);
    tcp_pair(&s1, &s2);
    shutdown(s1, SD_RECEIVE);
    tcp_pair(&d1, &d2);
    send(d2, "x", 1, 0);
    tcp_pair(&f1, &f2);
    shutdown(f2, SD_SEND);
    Sleep(50);
    u = socket(AF_INET, SOCK_DGRAM, 0);
    struct sockaddr_in usa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    bind(u, (struct sockaddr *)&usa, sizeof usa);
    int wepoll_read = POLL_READ | POLL_ACCEPT | POLL_HUP | POLL_RESET | POLL_CONNECT_ERR | POLL_CLOSE;
    int mio_err = POLL_RESET | POLL_CONNECT_ERR | POLL_CLOSE;
    CHECK(poll1(afd, ev[0], NULL, &io[0], a, wepoll_read, MAXLONGLONG, FALSE, &out[0]) == PENDING);
    CHECK(poll1(afd, ev[1], NULL, &io[1], u, wepoll_read, MAXLONGLONG, FALSE, &out[1]) == PENDING);
    CHECK(poll1(afd, ev[2], NULL, &io[2], s1, wepoll_read, MAXLONGLONG, FALSE, &out[2]) == PENDING);
    CHECK(poll1(afd, ev[3], NULL, &io[3], d1, mio_err, MAXLONGLONG, FALSE, &out[3]) == PENDING);
    CHECK(poll1(afd, ev[4], NULL, &io[4], f1, POLL_READ, MAXLONGLONG, FALSE, &out[4]) == PENDING);
    FILETIME ct, et, kt0, ut0, kt1, ut1;
    CHECK(GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt0, &ut0));
    Sleep(500);
    CHECK(GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt1, &ut1));
    ULONGLONG t0 = (((ULONGLONG)kt0.dwHighDateTime << 32) | kt0.dwLowDateTime) +
                   (((ULONGLONG)ut0.dwHighDateTime << 32) | ut0.dwLowDateTime);
    ULONGLONG t1 = (((ULONGLONG)kt1.dwHighDateTime << 32) | kt1.dwLowDateTime) +
                   (((ULONGLONG)ut1.dwHighDateTime << 32) | ut1.dwLowDateTime);
    CHECK((t1 - t0) / 10000 < 100);
    CHECK(CancelIo(afd));
    for (int i = 0; i < 5; i++) {
        CHECK(!WaitForSingleObject(ev[i], 2000) && io[i].Status == CANCELLED);
        CloseHandle(ev[i]);
    }
    CloseHandle(afd);
    closesocket(a); closesocket(b); closesocket(s1); closesocket(s2);
    closesocket(d1); closesocket(d2); closesocket(f1); closesocket(f2); closesocket(u);
}
/* H2: refused non-blocking connect reported as POLL_CONNECT_ERR + SO_ERROR 10061,
 * whether the poll is issued after Sleep(50) (wepoll/tokio) or before connect(), plus ConnectEx */
static void test_connect_refused(void)
{
    HANDLE afd = afd_open(L"\\Device\\Afd\\Wepoll");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    SOCKET closed = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in sa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int sl = sizeof sa;
    CHECK(!bind(closed, (struct sockaddr *)&sa, sizeof sa));
    CHECK(!getsockname(closed, (struct sockaddr *)&sa, &sl));
    /* (a) non-blocking connect, Sleep(50), then poll */
    SOCKET c = socket(AF_INET, SOCK_STREAM, 0);
    u_long one = 1; ioctlsocket(c, FIONBIO, &one);
    CHECK(connect(c, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    Sleep(50);
    IO_STATUS_BLOCK io; POLLP out;
    NTSTATUS st = poll1(afd, ev, NULL, &io, c, POLL_READ | POLL_WRITE | POLL_HUP | POLL_RESET | POLL_CONNECT | POLL_CONNECT_ERR, MAXLONGLONG, FALSE, &out);
    CHECK(st == 0 || (st == PENDING && !WaitForSingleObject(ev, 5000)));
    CHECK(!io.Status && out.count == 1 && out.e[0].flags == POLL_CONNECT_ERR && out.e[0].status == (int)0xC0000236);
    int so_err = 0, el = sizeof so_err;
    CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &el) && so_err == WSAECONNREFUSED);
    closesocket(c);
    /* (b) poll first, then non-blocking connect */
    c = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(c, FIONBIO, &one);
    CHECK(poll1(afd, ev, NULL, &io, c, ~POLL_CLOSE, MAXLONGLONG, FALSE, &out) == PENDING);
    CHECK(connect(c, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK);
    CHECK(!WaitForSingleObject(ev, 5000) && !io.Status && out.count == 1 && out.e[0].flags == POLL_CONNECT_ERR && out.e[0].status == (int)0xC0000236);
    so_err = 0; el = sizeof so_err;
    CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &el) && so_err == WSAECONNREFUSED);
    closesocket(c);
    /* (c) ConnectEx to refused port sets SO_ERROR */
    typedef BOOL (WINAPI *connectex_t)(SOCKET, const struct sockaddr *, int, void *, DWORD, DWORD *, OVERLAPPED *);
    GUID g = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } };
    connectex_t pConnectEx = NULL; DWORD got = 0;
    c = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in bsa = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    CHECK(!bind(c, (struct sockaddr *)&bsa, sizeof bsa));
    if (!WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &pConnectEx, sizeof pConnectEx, &got, NULL, NULL) && pConnectEx) {
        OVERLAPPED ov = { 0 }; ov.hEvent = ev; ResetEvent(ev);
        CHECK(!pConnectEx(c, (struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, &ov) && WSAGetLastError() == WSA_IO_PENDING);
        DWORD tr = 0;
        CHECK(!GetOverlappedResult((HANDLE)c, &ov, &tr, TRUE));
        so_err = -1; el = sizeof so_err;
        CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &el) && so_err == 0);   /* ConnectEx gave the error to its caller, SO_ERROR has none (Win11 26100, afd:531) */
    }
    closesocket(c);
    /* (d) F1: ConnectEx on refused port racing with AFD poll and getsockopt(SO_ERROR) never yields false success */
    if (pConnectEx) {
        HANDLE ev2 = CreateEventW(NULL, TRUE, FALSE, NULL);
        for (int i = 0; i < 16; i++) {
            c = socket(AF_INET, SOCK_STREAM, 0);
            struct sockaddr_in bsa2 = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
            CHECK(!bind(c, (struct sockaddr *)&bsa2, sizeof bsa2));
            ResetEvent(ev); ResetEvent(ev2);
            CHECK(poll1(afd, ev2, NULL, &io, c, POLL_CONNECT | POLL_CONNECT_ERR, MAXLONGLONG, FALSE, &out) == PENDING);
            OVERLAPPED ov = { 0 }; ov.hEvent = ev;
            CHECK(!pConnectEx(c, (struct sockaddr *)&sa, sizeof sa, NULL, 0, NULL, &ov) && WSAGetLastError() == WSA_IO_PENDING);
            so_err = 0; el = sizeof so_err;
            if (i & 1) {
                CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &el));
                CHECK(so_err == 0 || so_err == WSAECONNREFUSED);
            } else {
                int nf = now_(c, POLL_CONNECT | POLL_CONNECT_ERR);
                CHECK(nf == 0 || nf == POLL_CONNECT_ERR);
            }
            DWORD tr = 0;
            CHECK(!GetOverlappedResult((HANDLE)c, &ov, &tr, TRUE) && (NTSTATUS)ov.Internal == (NTSTATUS)0xC0000236);
            CHECK(!WaitForSingleObject(ev2, 5000) && !io.Status && out.count == 1 && out.e[0].flags == POLL_CONNECT_ERR && out.e[0].status == (int)0xC0000236);
            so_err = -1; el = sizeof so_err;
            CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &el) && so_err == 0);   /* ConnectEx gave the error to its caller, SO_ERROR has none (Win11 26100, afd:557) */
            closesocket(c);
        }
        CloseHandle(ev2);
    }
    /* (e) F1: blocking connect() on refused port racing with AFD poll never yields false success */
    for (int i = 0; i < 16; i++) {
        c = socket(AF_INET, SOCK_STREAM, 0);
        ResetEvent(ev);
        CHECK(poll1(afd, ev, NULL, &io, c, POLL_CONNECT | POLL_CONNECT_ERR, MAXLONGLONG, FALSE, &out) == PENDING);
        CHECK(connect(c, (struct sockaddr *)&sa, sizeof sa) == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED);
        CHECK(!WaitForSingleObject(ev, 5000) && !io.Status && out.count == 1 && out.e[0].flags == POLL_CONNECT_ERR && out.e[0].status == (int)0xC0000236);
        so_err = -1; el = sizeof so_err;
        CHECK(!getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&so_err, &el) && so_err == 0);   /* connect() gave the error to its caller, SO_ERROR has none (Win11 26100, sweep279 soerror.blocking_connect.*) */
        closesocket(c);
    }
    closesocket(closed); CloseHandle(ev); CloseHandle(afd);
}
/* H3 + M2 + M4 + L2/L3/L11/L13 regression tests */
static DWORD WINAPI delayed_send(void *p) { Sleep(50); send(*(SOCKET *)p, "q", 1, 0); return 0; }
static void test_parity_fixes(void)
{
    HANDLE afd = afd_open(L"\\Device\\Afd\\Wepoll");
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    IO_STATUS_BLOCK io; POLLP out;
    SOCKET a, b;
    /* M2: peer RST observed by AFD poll still yields WSAECONNRESET on next recv() (not clean EOF 0) */
    tcp_pair(&a, &b);
    CHECK(poll1(afd, ev, NULL, &io, a, POLL_READ | POLL_HUP | POLL_RESET, MAXLONGLONG, FALSE, &out) == PENDING);
    struct linger lg = { 1, 0 };
    setsockopt(b, SOL_SOCKET, SO_LINGER, (char *)&lg, sizeof lg);
    closesocket(b);
    CHECK(!WaitForSingleObject(ev, 2000) && out.count == 1 && out.e[0].flags == POLL_RESET);
    char buf[16];
    int rc = recv(a, buf, sizeof buf, 0);
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAECONNRESET);
    closesocket(a);
    /* H3: event-less AFD poll makes WaitForSingleObject(sock) block until completion */
    tcp_pair(&a, &b);
    CHECK(poll1((HANDLE)a, NULL, NULL, &io, a, POLL_READ, MAXLONGLONG, FALSE, &out) == PENDING);
    CHECK(WaitForSingleObject((HANDLE)a, 50) == WAIT_TIMEOUT);
    send(b, "z", 1, 0);
    CHECK(WaitForSingleObject((HANDLE)a, 2000) == WAIT_OBJECT_0 && !io.Status && out.count == 1 && out.e[0].flags == POLL_READ);
    closesocket(a); closesocket(b);
    /* M4: OVERLAPPED used as IO_STATUS_BLOCK without hEvent wakes GetOverlappedResult(..., TRUE) */
    tcp_pair(&a, &b);
    OVERLAPPED ov = { 0 };
    ov.Internal = (ULONG_PTR)PENDING;
    CHECK(poll1(afd, NULL, NULL, (IO_STATUS_BLOCK *)&ov, a, POLL_READ, MAXLONGLONG, FALSE, &out) == PENDING);
    HANDLE th = CreateThread(NULL, 0, delayed_send, &b, 0, NULL);
    DWORD tr = 0;
    CHECK(GetOverlappedResult(afd, &ov, &tr, TRUE) && tr == PSIZE(1) && out.count == 1 && out.e[0].flags == POLL_READ);
    WaitForSingleObject(th, 2000); CloseHandle(th);
    closesocket(a); closesocket(b);
    /* H3 + L3: overlapped file NtReadFile/NtWriteFile without event/APC/IOCP returns data ready; kernel-range ptr -> ACCESS_VIOLATION */
    WCHAR dir[MAX_PATH], path[MAX_PATH];
    GetTempPathW(MAX_PATH, dir); GetTempFileNameW(dir, L"af3", 0, path);
    HANDLE f = CreateFileW(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_OVERLAPPED | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE);
    unsigned char wbuf[4096], rbuf[4096];
    for (int i = 0; i < 4096; i++) wbuf[i] = (unsigned char)(i * 7 + 3);
    LARGE_INTEGER off = { .QuadPart = 0 };
    NTSTATUS st = pWrite(f, NULL, NULL, NULL, &io, wbuf, sizeof wbuf, &off, NULL);
    if (st == PENDING) { CHECK(!WaitForSingleObject(f, 5000)); st = io.Status; }
    CHECK(!st && !io.Status && io.Information == sizeof wbuf);
    memset(rbuf, 0, sizeof rbuf);
    st = pRead(f, NULL, NULL, NULL, &io, rbuf, sizeof rbuf, &off, NULL);
    if (st == PENDING) { CHECK(!WaitForSingleObject(f, 5000)); st = io.Status; }
    CHECK(!st && !io.Status && io.Information == sizeof rbuf && !memcmp(rbuf, wbuf, sizeof rbuf));
    /* L3: pointer beyond user range gives STATUS_ACCESS_VIOLATION even on regular files */
    CHECK(pWrite(f, ev, NULL, NULL, &io, (void *)(ULONG_PTR)-16, 4, &off, NULL) == (NTSTATUS)0xC0000005);
    CloseHandle(f);
    /* L2: NtWriteFile ignores negative ByteOffset on pipes */
    WCHAR pname[64]; wsprintfW(pname, L"\\\\.\\pipe\\tt_afd_l2_%u", GetCurrentProcessId());
    HANDLE ps = CreateNamedPipeW(pname, PIPE_ACCESS_DUPLEX, 0, 1, 512, 512, 0, NULL);
    HANDLE pc = CreateFileW(pname, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    off.QuadPart = -5;
    CHECK(!pWrite(pc, NULL, NULL, NULL, &io, (void *)"hi", 2, &off, NULL) && io.Information == 2);
    CloseHandle(pc); CloseHandle(ps);
    /* L11: IOCTL_AFD_DISCONNECT with abort flag (4) sets SO_LINGER {1,0} and disconnects */
    tcp_pair(&a, &b);
    struct { int flags; LONGLONG timeout; } darg = { 4, 0 };
    CHECK(!pIoctl((HANDLE)a, ev, NULL, NULL, &io, IOCTL_DISCONNECT, &darg, sizeof darg, NULL, 0));
    struct linger lg2 = { 0, 0 }; int ll = sizeof lg2;
    CHECK(!getsockopt(a, SOL_SOCKET, SO_LINGER, (char *)&lg2, &ll) && lg2.l_onoff && !lg2.l_linger);
    closesocket(a); closesocket(b);
    /* L13: SetFileCompletionNotificationModes ORs flags instead of overwriting */
    tcp_pair(&a, &b);
    HANDLE port = CreateIoCompletionPort((HANDLE)a, NULL, 99, 1);
    CHECK(SetFileCompletionNotificationModes((HANDLE)a, 1));
    CHECK(SetFileCompletionNotificationModes((HANDLE)a, 2));   /* must keep flag 1 */
    DWORD n; ULONG_PTR key; OVERLAPPED *pov;
    CHECK(poll1((HANDLE)a, NULL, (void *)0x4321, &io, a, POLL_WRITE, MAXLONGLONG, FALSE, &out) == 0);
    CHECK(!GetQueuedCompletionStatus(port, &n, &key, &pov, 0) && !pov);
    closesocket(a); closesocket(b); CloseHandle(port);
    CloseHandle(ev); CloseHandle(afd);
}
int main(void)
{
    WSADATA wd; WSAStartup(0x202, &wd);
    HMODULE nt = GetModuleHandleW(L"ntdll");
    pIoctl = (ioctl_t)(void *)GetProcAddress(nt, "NtDeviceIoControlFile"); pFsctl = (ioctl_t)(void *)GetProcAddress(nt, "NtFsControlFile");
    pRead = (rw_t)(void *)GetProcAddress(nt, "NtReadFile"); pWrite = (rw_t)(void *)GetProcAddress(nt, "NtWriteFile");
    pCancelEx = (cancel_t)(void *)GetProcAddress(nt, "NtCancelIoFileEx");
    pOpen = (void *)GetProcAddress(nt, "NtOpenFile");
    test_poll();
    test_idle_spin();
    test_connect_refused();
    test_parity_fixes();
    test_sock_io();
    test_pipe_file();
    test_object_dir();
    test_arguments();
    test_close_race();
    puts(fails ? "AFD FAILED" : "AFD OK");
    return fails != 0;
}
