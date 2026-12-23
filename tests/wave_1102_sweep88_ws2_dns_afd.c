/* Wave 1102: sweep88 ws2_ext_io, ReactOS ws2_32 getnameinfo/getservbyname, \Device\Afd handles (Win11 26100 oracle)
 *   getnameinfo clears WSAGetLastError on success (bug: an earlier call's 10014 stayed).
 *   getservbyname/getservbyport answer from Windows' services database: http has the aliases www and www-http and
 *   no udp entry, smtp the alias mail, 514/tcp is cmd (alias shell), 514/udp syslog (bug: the host's IANA list).
 *   ConnectEx to an IPv6 address from an IPv4 socket fails at once with WSAEADDRNOTAVAIL (bug: WSAEAFNOSUPPORT).
 *   TransmitFile: offset 0 in the OVERLAPPED of a synchronous file handle is its file pointer; a byte count past
 *   the end of the file fails with WSAEINVAL (an overlapped call pends and completes so) and sends nothing.
 *   \Device\Afd opened without FILE_SYNCHRONOUS_IO_* is an asynchronous handle: CreateIoCompletionPort and
 *   FileCompletionInformation take it and an IOCTL_AFD_POLL on it posts to the port (bug: ERROR_INVALID_PARAMETER).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>
#include <stdio.h>
#include <stddef.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

static void *ext_fn(SOCKET s, GUID g)
{
    void *fp = NULL; DWORD rb = 0;
    return WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &fp, sizeof fp, &rb, NULL, NULL) ? NULL : fp;
}

static void lo4(struct sockaddr_in *a)
{
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
}

static void getnameinfo_clears_error(void)
{
    struct sockaddr_in a; lo4(&a); a.sin_port = htons(80);
    char host[NI_MAXHOST], serv[NI_MAXSERV];
    WSASetLastError(WSAEFAULT);
    CHECK(!getnameinfo((struct sockaddr *)&a, sizeof a, host, sizeof host, serv, sizeof serv, NI_NUMERICHOST | NI_NUMERICSERV), "getnameinfo");
    CHECK(WSAGetLastError() == 0, "error after success: %d", WSAGetLastError());
    CHECK(!strcmp(host, "127.0.0.1") && !strcmp(serv, "80"), "%s %s", host, serv);
    /* the service name comes from the same database as getservbyport: 514/tcp cmd, 514/udp syslog, else the number */
    a.sin_port = htons(514);
    CHECK(!getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, serv, sizeof serv, 0) && !strcmp(serv, "cmd"), "514/tcp: %s", serv);
    CHECK(!getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, serv, sizeof serv, NI_DGRAM) && !strcmp(serv, "syslog"), "514/udp: %s", serv);
    a.sin_port = htons(80);
    CHECK(!getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, serv, sizeof serv, 0) && !strcmp(serv, "http"), "80: %s", serv);
    a.sin_port = htons(1);
    CHECK(!getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, serv, sizeof serv, 0) && !strcmp(serv, "1"), "1: %s", serv);
    /* a service name that does not fit: ERROR_INSUFFICIENT_BUFFER, its first characters without a NUL (Win11 26100, wave_1102:56/60); one that just fits */
    a.sin_port = htons(80);
    memcpy(serv, "xy\0p", 5);
    CHECK(getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, serv, 3, 0) == ERROR_INSUFFICIENT_BUFFER && WSAGetLastError() == ERROR_INSUFFICIENT_BUFFER && !strcmp(serv, "http"), "short service buffer: %s", serv);
    a.sin_port = htons(9535);
    CHECK(!getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, serv, 4, 0) && !strcmp(serv, "man"), "9535 in 4 bytes: %s", serv);
    a.sin_port = htons(12345);
    CHECK(getnameinfo((struct sockaddr *)&a, sizeof a, NULL, 0, serv, 3, 0) == ERROR_INSUFFICIENT_BUFFER && WSAGetLastError() == ERROR_INSUFFICIENT_BUFFER, "short number buffer");
    /* failure: still sets it */
    CHECK(getnameinfo(NULL, sizeof a, host, sizeof host, NULL, 0, 0) == WSAEFAULT && WSAGetLastError() == WSAEFAULT, "NULL address");
}

static int has_alias(const struct servent *s, const char *a)
{
    for (char **p = s->s_aliases; p && *p; p++) if (!strcmp(*p, a)) return 1;
    return 0;
}

static void services(void)
{
    struct servent *s = getservbyname("http", "tcp");
    CHECK(s && !strcmp(s->s_name, "http") && s->s_port == htons(80) && !strcmp(s->s_proto, "tcp") && has_alias(s, "www") && has_alias(s, "www-http"), "http/tcp");
    s = getservbyname("http", NULL);
    CHECK(s && !strcmp(s->s_proto, "tcp") && has_alias(s, "www"), "http/any");
    WSASetLastError(0);
    CHECK(!getservbyname("http", "udp") && WSAGetLastError() == WSANO_DATA, "http/udp: %d", WSAGetLastError());
    s = getservbyname("mail", "tcp");
    CHECK(s && !strcmp(s->s_name, "smtp") && s->s_port == htons(25) && has_alias(s, "mail"), "mail -> smtp");
    s = getservbyname("cmd", NULL);
    CHECK(s && !strcmp(s->s_name, "cmd") && s->s_port == htons(514) && !strcmp(s->s_proto, "tcp") && has_alias(s, "shell"), "cmd");
    s = getservbyport(htons(514), NULL);
    CHECK(s && !strcmp(s->s_name, "cmd"), "514/any: %s", s ? s->s_name : "(null)");
    s = getservbyport(htons(514), "udp");
    CHECK(s && !strcmp(s->s_name, "syslog") && !strcmp(s->s_proto, "udp"), "514/udp");
    s = getservbyname("domain", "udp");
    CHECK(s && s->s_port == htons(53) && !strcmp(s->s_proto, "udp"), "domain/udp");
    /* failures and misuse */
    WSASetLastError(0);
    CHECK(!getservbyname("no-such-service", "tcp") && WSAGetLastError() == WSANO_DATA, "unknown name");
    WSASetLastError(0);
    CHECK(!getservbyname("http", "icmp") && WSAGetLastError() == WSANO_DATA, "unknown protocol");
    WSASetLastError(0);
    CHECK(!getservbyport(htons(1), "tcp") && WSAGetLastError() == WSANO_DATA, "unknown port");
    CHECK(!getservbyname(NULL, NULL) && WSAGetLastError() == WSAEINVAL, "NULL name");
    CHECK(!getservbyname("http", (const char *)(ULONG_PTR)1) && WSAGetLastError() == WSAEFAULT, "bad protocol pointer");
    /* getaddrinfo resolves service names from the same database */
    struct addrinfo hints = {0}, *ai = NULL;
    hints.ai_family = AF_INET;
    CHECK(!getaddrinfo("127.0.0.1", "mail", &hints, &ai) && ai && ((struct sockaddr_in *)ai->ai_addr)->sin_port == htons(25), "getaddrinfo mail");
    if (ai) freeaddrinfo(ai), ai = NULL;
    CHECK(!getaddrinfo("127.0.0.1", "cmd", &hints, &ai) && ai && ((struct sockaddr_in *)ai->ai_addr)->sin_port == htons(514), "getaddrinfo cmd");
    if (ai) freeaddrinfo(ai), ai = NULL;
    hints.ai_socktype = SOCK_DGRAM;
    CHECK(!getaddrinfo("127.0.0.1", "syslog", &hints, &ai) && ai && ((struct sockaddr_in *)ai->ai_addr)->sin_port == htons(514), "getaddrinfo syslog/udp");
    if (ai) freeaddrinfo(ai), ai = NULL;
    CHECK(getaddrinfo("127.0.0.1", "http", &hints, &ai) == WSATYPE_NOT_FOUND && !ai, "getaddrinfo http/udp");
}

static void connectex_family(SOCKET lis)
{
    LPFN_CONNECTEX pConnectEx = (LPFN_CONNECTEX)ext_fn(lis, (GUID)WSAID_CONNECTEX);
    CHECK(pConnectEx != NULL, "ConnectEx");
    if (!pConnectEx) return;
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    struct sockaddr_in a; lo4(&a);
    CHECK(!bind(s, (struct sockaddr *)&a, sizeof a), "bind");
    struct sockaddr_in6 a6; memset(&a6, 0, sizeof a6);
    a6.sin6_family = AF_INET6; a6.sin6_addr.s6_addr[15] = 1; a6.sin6_port = htons(9);
    OVERLAPPED ov; memset(&ov, 0, sizeof ov);
    WSASetLastError(0);
    CHECK(!pConnectEx(s, (struct sockaddr *)&a6, sizeof a6, NULL, 0, NULL, &ov) && WSAGetLastError() == WSAEADDRNOTAVAIL, "IPv6 address: %d", WSAGetLastError());
    /* the socket is still usable: the right family connects */
    int al = sizeof a; struct sockaddr_in la; getsockname(lis, (struct sockaddr *)&la, &al);
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    BOOL r = pConnectEx(s, (struct sockaddr *)&la, sizeof la, NULL, 0, NULL, &ov);
    CHECK(r || WSAGetLastError() == ERROR_IO_PENDING, "ConnectEx: %d", WSAGetLastError());
    DWORD n = 0, fl = 0;
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(s, &ov, &n, FALSE, &fl), "connected");
    SOCKET acc = accept(lis, NULL, NULL);
    closesocket(acc); closesocket(s); CloseHandle(ov.hEvent);
}

static int recv_upto(SOCKET s, char *buf, int want, DWORD ms)
{
    int got = 0;
    while (got < want) {
        fd_set rs; FD_ZERO(&rs); FD_SET(s, &rs);
        struct timeval tv = { 0, (long)ms * 1000 };
        if (select(0, &rs, NULL, NULL, &tv) != 1) break;
        int k = recv(s, buf + got, want - got, 0);
        if (k <= 0) break;
        got += k;
    }
    return got;
}

static void transmit_file(SOCKET lis)
{
    LPFN_TRANSMITFILE pTransmitFile = (LPFN_TRANSMITFILE)ext_fn(lis, (GUID)WSAID_TRANSMITFILE);
    CHECK(pTransmitFile != NULL, "TransmitFile");
    if (!pTransmitFile) return;
    struct sockaddr_in a; int al = sizeof a;
    getsockname(lis, (struct sockaddr *)&a, &al);
    SOCKET c = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!connect(c, (struct sockaddr *)&a, sizeof a), "connect");
    SOCKET s = accept(lis, NULL, NULL);
    char path[MAX_PATH], dir[MAX_PATH];
    GetTempPathA(sizeof dir, dir); GetTempFileNameA(dir, "w12", 0, path);
    HANDLE f = CreateFileA(path, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(f != INVALID_HANDLE_VALUE, "temp file");
    static char data[1000], got[2048];
    for (int i = 0; i < 1000; i++) data[i] = (char)(i * 31 + 7);
    DWORD wr = 0;
    CHECK(WriteFile(f, data, sizeof data, &wr, NULL) && wr == sizeof data, "write");   /* the file pointer is at the end */
    char head[] = "HEAD", tail[] = "TL";
    TRANSMIT_FILE_BUFFERS tb = { head, 4, tail, 2 };
    OVERLAPPED ov; memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    DWORD n = 0, fl = 0;
    /* offset 0 of a synchronous file handle: from the file pointer (the end), so head and tail only */
    BOOL r = pTransmitFile(c, f, 0, 0, &ov, &tb, 0);
    CHECK(r || WSAGetLastError() == ERROR_IO_PENDING, "whole file: %d", WSAGetLastError());
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(c, &ov, &n, FALSE, &fl) && n == 6, "bytes %lu", n);
    CHECK(recv_upto(s, got, 6, 1000) == 6 && !memcmp(got, "HEADTL", 6) && recv_upto(s, got, 1, 100) == 0, "head and tail only");
    /* a byte count past the end: pends, completes with WSAEINVAL, nothing sent (head included) */
    SetFilePointer(f, 0, NULL, FILE_BEGIN);
    memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); ov.Offset = 999;
    WSASetLastError(0);
    r = pTransmitFile(c, f, 5000, 0, &ov, &tb, 0);
    CHECK(!r && WSAGetLastError() == ERROR_IO_PENDING, "past the end: %d", WSAGetLastError());
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0, "completed");
    CHECK(!WSAGetOverlappedResult(c, &ov, &n, FALSE, &fl) && WSAGetLastError() == WSAEINVAL && n == 0, "result: %d, %lu", WSAGetLastError(), n);
    CHECK(recv_upto(s, got, 1, 200) == 0, "nothing sent");
    /* synchronous: fails at once */
    WSASetLastError(0);
    CHECK(!pTransmitFile(c, f, 1001, 0, NULL, &tb, 0) && WSAGetLastError() == WSAEINVAL, "sync past the end: %d", WSAGetLastError());
    CHECK(recv_upto(s, got, 1, 200) == 0, "nothing sent (sync)");
    /* a count that fits: a nonzero OVERLAPPED offset is taken as it is */
    memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); ov.Offset = 990;
    r = pTransmitFile(c, f, 10, 0, &ov, NULL, 0);
    CHECK(r || WSAGetLastError() == ERROR_IO_PENDING, "fits: %d", WSAGetLastError());
    CHECK(WaitForSingleObject(ov.hEvent, 3000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(c, &ov, &n, FALSE, &fl) && n == 10, "bytes %lu", n);
    CHECK(recv_upto(s, got, 10, 1000) == 10 && !memcmp(got, data + 990, 10), "last 10 bytes");
    CloseHandle(ov.hEvent); CloseHandle(f); closesocket(c); closesocket(s);
}

static NTSTATUS (NTAPI *pOpen)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, ULONG, ULONG);
static NTSTATUS (NTAPI *pSetInfo)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
static NTSTATUS (NTAPI *pQueryInfo)(HANDLE, IO_STATUS_BLOCK *, void *, ULONG, int);
static NTSTATUS (NTAPI *pIoctl)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);

static HANDLE afd_open(const WCHAR *name, ULONG opts)
{
    UNICODE_STRING u; OBJECT_ATTRIBUTES oa; IO_STATUS_BLOCK io; HANDLE h = NULL;
    u.Buffer = (WCHAR *)name; u.Length = (USHORT)(lstrlenW(name) * 2); u.MaximumLength = u.Length + 2;
    InitializeObjectAttributes(&oa, &u, 0, NULL, NULL);
    return pOpen(&h, SYNCHRONIZE, &oa, &io, FILE_SHARE_READ | FILE_SHARE_WRITE, opts) ? NULL : h;
}

#pragma pack(push, 4)
typedef struct { LONGLONG timeout; ULONG count; BOOLEAN exclusive; struct { SOCKET s; int flags, status; } e[1]; } POLL1;
#pragma pack(pop)

static void afd_overlapped(SOCKET lis)
{
    HMODULE nt = GetModuleHandleW(L"ntdll");
    pOpen = (void *)GetProcAddress(nt, "NtOpenFile");
    pSetInfo = (void *)GetProcAddress(nt, "NtSetInformationFile");
    pQueryInfo = (void *)GetProcAddress(nt, "NtQueryInformationFile");
    pIoctl = (void *)GetProcAddress(nt, "NtDeviceIoControlFile");
    CHECK(pOpen && pSetInfo && pQueryInfo && pIoctl, "ntdll");
    if (!pOpen || !pSetInfo || !pQueryInfo || !pIoctl) return;
    HANDLE h = afd_open(L"\\Device\\Afd\\Wepoll", 0), h2 = afd_open(L"\\Device\\Afd", 0);
    CHECK(h && h2, "open");
    if (!h || !h2) return;
    IO_STATUS_BLOCK io; ULONG mode = 0xdead;
    CHECK(!pQueryInfo(h, &io, &mode, sizeof mode, 16 /* FileModeInformation */) && mode == 0, "mode %#lx", mode);
    HANDLE port = CreateIoCompletionPort(h, NULL, 0x77, 0);
    CHECK(port != NULL, "CreateIoCompletionPort: %lu", GetLastError());
    struct { HANDLE port; ULONG_PTR key; } ci = { port, 0x88 };
    memset(&io, 0x55, sizeof io);
    CHECK(!pSetInfo(h2, &io, &ci, sizeof ci, 30 /* FileCompletionInformation */) && !io.Status, "FileCompletionInformation");
    CHECK(pSetInfo(h2, &io, &ci, sizeof ci, 30) == (NTSTATUS)0xC000000D, "a second port");
    /* wepoll: a poll on the AFD handle completes to the port with the key and the APC context */
    struct sockaddr_in a; int al = sizeof a;
    getsockname(lis, (struct sockaddr *)&a, &al);
    SOCKET sock = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!connect(sock, (struct sockaddr *)&a, sizeof a), "connect");
    SOCKET acc = accept(lis, NULL, NULL);
    if (port) {
        POLL1 in, out; memset(&in, 0, sizeof in);
        in.timeout = -1; in.count = 1; in.e[0].s = sock; in.e[0].flags = 4 /* AFD_POLL_SEND */;
        static IO_STATUS_BLOCK pio;
        NTSTATUS st = pIoctl(h, NULL, NULL, &pio, &pio, 0x12024 /* IOCTL_AFD_POLL */, &in, sizeof in, &out, sizeof out);
        CHECK(st == 0 || st == 0x103, "poll: %#lx", (unsigned long)st);
        DWORD n = 0; ULONG_PTR key = 0; OVERLAPPED *ov = NULL;
        CHECK(GetQueuedCompletionStatus(port, &n, &key, &ov, 3000) && key == 0x77 && ov == (OVERLAPPED *)&pio && (out.e[0].flags & 4), "packet: key %#lx", (unsigned long)key);
        CloseHandle(port);
    }
    closesocket(sock); closesocket(acc);
    /* misuse: a port handle that is not a port */
    ci.port = h;
    CHECK(pSetInfo(h, &io, &ci, sizeof ci, 30) == (NTSTATUS)0xC000000D, "not a port, for a file that has one");   /* the file is looked at first (Win11 26100, wave_1102:254) */
    CloseHandle(h); CloseHandle(h2);
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd)) { printf("WSAStartup failed\n"); return 1; }
    SOCKET lis = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    struct sockaddr_in a; lo4(&a);
    CHECK(!bind(lis, (struct sockaddr *)&a, sizeof a) && !listen(lis, 8), "listener: %d", WSAGetLastError());
    getnameinfo_clears_error();
    services();
    connectex_family(lis);
    transmit_file(lis);
    afd_overlapped(lis);
    closesocket(lis);
    WSACleanup();
    if (g_fail) { printf("WAVE_1102 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1102 OK\n");
    return 0;
}
