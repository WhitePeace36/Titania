#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <windns.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL %s:%d: %s (gle=%lu wsa=%d)\n", __FILE__, __LINE__, #c, GetLastError(), WSAGetLastError()); fails++; } } while (0)

static int apc_calls;
static DWORD apc_err, apc_bytes;
static LPWSAOVERLAPPED apc_ov;
static void CALLBACK test_apc(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)flags;
    apc_calls++;
    apc_err = err;
    apc_bytes = bytes;
    apc_ov = ov;
}

static void tcp_pair(SOCKET *c, SOCKET *s)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0);
    int al = sizeof a;
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0);
    CHECK(listen(l, 2) == 0);
    *c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(*c, (struct sockaddr *)&a, sizeof a) == 0);
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET);
    closesocket(l);
}

static void test_matrix_unmapped_probes(void *bad)
{
    DWORD idx = 0;
    CHECK(GetBestInterface(htonl(INADDR_LOOPBACK), NULL) == ERROR_INVALID_PARAMETER);
    CHECK(GetBestInterface(htonl(INADDR_LOOPBACK), (DWORD *)bad) == ERROR_NOACCESS);
    CHECK(GetBestInterface(htonl(INADDR_LOOPBACK), &idx) == NO_ERROR);

    CHECK(gethostbyname((const char *)bad) == NULL && WSAGetLastError() == WSAEFAULT);
    CHECK(getservbyport(htons(80), (const char *)bad) == NULL && WSAGetLastError() == WSAEFAULT);

    struct in_addr in4 = { 0 };
    char tbuf[64];
    CHECK(inet_pton(AF_INET, (const char *)bad, &in4) == -1 && WSAGetLastError() == WSAEFAULT);
    CHECK(inet_pton(AF_INET, "127.0.0.1", bad) == -1 && WSAGetLastError() == WSAEFAULT);
    CHECK(inet_ntop(AF_INET, bad, tbuf, sizeof tbuf) == NULL);
    CHECK(inet_ntop(AF_INET, &in4, (char *)bad, 32) == NULL);

    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET);
    CHECK(WSAHtons(s, 80, (USHORT *)bad) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSAHtonl(s, 80, (ULONG *)bad) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(WSAHtonl(INVALID_SOCKET, 80, (ULONG *)bad) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK);
    CHECK(WSAEnumNetworkEvents(s, NULL, (LPWSANETWORKEVENTS)bad) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);

    WSAOVERLAPPED ov = { 0 };
    DWORD n = 0;
    CHECK(!WSAGetOverlappedResult(s, &ov, &n, FALSE, (DWORD *)bad) && WSAGetLastError() == WSAEFAULT);
    closesocket(s);

    HMODULE hdns = LoadLibraryA("dnsapi.dll");
    CHECK(hdns != NULL);
    if (hdns) {
        DNS_STATUS (WINAPI *pValA)(const char *, DNS_NAME_FORMAT) = (DNS_STATUS (WINAPI *)(const char *, DNS_NAME_FORMAT))GetProcAddress(hdns, "DnsValidateName_A");
        BOOL (WINAPI *pFlushA)(const char *) = (BOOL (WINAPI *)(const char *))GetProcAddress(hdns, "DnsFlushResolverCacheEntry_A");
        CHECK(pValA && pValA((const char *)bad, DnsNameDomain) == ERROR_INVALID_NAME);
        CHECK(pFlushA && pFlushA((const char *)bad) == FALSE);
        FreeLibrary(hdns);
    }
}

static void test_iphlpapi_win11(void)
{
    MIB_ICMP_EX icmp = { 0 };
    MIB_IPSTATS ip = { 0 };
    MIB_TCPSTATS tcp = { 0 };
    MIB_UDPSTATS udp = { 0 };
    CHECK(GetIcmpStatisticsEx(&icmp, 21 /* AF_BAN */) == ERROR_INVALID_PARAMETER);
    CHECK(GetIpStatisticsEx(&ip, 21 /* AF_BAN */) == ERROR_INVALID_PARAMETER);
    CHECK(GetTcpStatisticsEx(&tcp, 21 /* AF_BAN */) == ERROR_NOT_SUPPORTED);
    CHECK(GetUdpStatisticsEx(&udp, 21 /* AF_BAN */) == ERROR_NOT_SUPPORTED);

    SOCKADDR_INET dst = { 0 }, src = { 0 }, best_src = { 0 };
    MIB_IPFORWARD_ROW2 row = { 0 };
    dst.si_family = AF_INET;
    dst.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    src.si_family = AF_INET6;
    CHECK(GetBestRoute2(NULL, 0, &src, &dst, 0, &row, &best_src) == NO_ERROR);
    src.si_family = 0xbeed;
    CHECK(GetBestRoute2(NULL, 0, &src, &dst, 0, &row, &best_src) == NO_ERROR);
}

static void test_setsockopt_neg_len(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET);
    int v = 1;
    CHECK(setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&v, -1) == SOCKET_ERROR);
    /* Win11 26100: WSAENOBUFS on x64, WSAEFAULT on x86 (golden p3.ws2.setsockopt.neg_len_tcp) */
#ifdef _WIN64
    CHECK(WSAGetLastError() == WSAENOBUFS);
#else
    CHECK(WSAGetLastError() == WSAEFAULT);
#endif
    closesocket(s);
}

static void test_udp_sendto_port0(void)
{
    char buf[8] = "port0!!";
    SOCKET u4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(u4 != INVALID_SOCKET);
    struct sockaddr_in a4 = { 0 };
    a4.sin_family = AF_INET;
    a4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(sendto(u4, buf, sizeof buf, 0, (struct sockaddr *)&a4, sizeof a4) == (int)sizeof buf);
    struct sockaddr_in bound4 = { 0 };
    int bl4 = sizeof bound4;
    CHECK(getsockname(u4, (struct sockaddr *)&bound4, &bl4) == 0 && bound4.sin_port != 0);
    closesocket(u4);

    SOCKET u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    if (u6 != INVALID_SOCKET) {
        struct sockaddr_in6 a6 = { 0 };
        a6.sin6_family = AF_INET6;
        CHECK(inet_pton(AF_INET6, "::1", &a6.sin6_addr) == 1);
        CHECK(sendto(u6, buf, sizeof buf, 0, (struct sockaddr *)&a6, sizeof a6) == (int)sizeof buf);
        closesocket(u6);
    }
}

static void test_acceptex_close_and_fd_accept(void)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == 0);
    int al = sizeof a;
    CHECK(getsockname(l, (struct sockaddr *)&a, &al) == 0);
    CHECK(listen(l, 4) == 0);

    GUID ga = WSAID_ACCEPTEX;
    LPFN_ACCEPTEX pAcceptEx = NULL;
    DWORD n = 0;
    CHECK(WSAIoctl(l, SIO_GET_EXTENSION_FUNCTION_POINTER, &ga, sizeof ga, &pAcceptEx, sizeof pAcceptEx, &n, NULL, NULL) == 0 && pAcceptEx);

    /* 1. Closing acceptor socket alone immediately aborts pending AcceptEx with ERROR_OPERATION_ABORTED */
    SOCKET acc = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    char abuf[128];
    OVERLAPPED ov = { 0 };
    ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    CHECK(!pAcceptEx(l, acc, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &ov) && WSAGetLastError() == ERROR_IO_PENDING);
    closesocket(acc);
    CHECK(WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult((HANDLE)l, &ov, &n, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);

    /* 2. AcceptEx re-enables FD_ACCEPT on listener */
    HANDLE ev = WSACreateEvent();
    CHECK(WSAEventSelect(l, ev, FD_ACCEPT) == 0);
    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c1, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);
    WSANETWORKEVENTS ne = { 0 };
    CHECK(WSAEnumNetworkEvents(l, ev, &ne) == 0 && (ne.lNetworkEvents & FD_ACCEPT));

    acc = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ResetEvent(ov.hEvent);
    BOOL ok = pAcceptEx(l, acc, abuf, 0, sizeof(struct sockaddr_in) + 16, sizeof(struct sockaddr_in) + 16, &n, &ov);
    CHECK(ok || WSAGetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject(ov.hEvent, 1000) == WAIT_OBJECT_0);
    closesocket(acc);
    closesocket(c1);

    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c2, (struct sockaddr *)&a, sizeof a) == 0);
    CHECK(WaitForSingleObject(ev, 1000) == WAIT_OBJECT_0);
    CHECK(WSAEnumNetworkEvents(l, ev, &ne) == 0 && (ne.lNetworkEvents & FD_ACCEPT));
    SOCKET s2 = accept(l, NULL, NULL);
    CHECK(s2 != INVALID_SOCKET);
    closesocket(s2);
    closesocket(c2);
    WSACloseEvent(ev);
    CloseHandle(ov.hEvent);
    closesocket(l);
}

static void test_sio_get_interface_list_ov(void)
{
    SOCKET s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    HANDLE port = CreateIoCompletionPort((HANDLE)s, NULL, 123, 0);
    CHECK(port != NULL);
    char buf[16];
    DWORD size = 0xdeadbeef;
    OVERLAPPED ov = { 0 }, *ovp = NULL;
    ov.Internal = 0xdeadbeef;
    ov.InternalHigh = 0xdeadbeef;
    CHECK(WSAIoctl(s, SIO_GET_INTERFACE_LIST, NULL, 0, buf, sizeof buf, &size, &ov, NULL) == SOCKET_ERROR);
    CHECK(WSAGetLastError() == ERROR_IO_PENDING);
    CHECK(size == 0xdeadbeef);
    ULONG_PTR key = 0;
    CHECK(!GetQueuedCompletionStatus(port, &size, &key, &ovp, 1000));
    CHECK(GetLastError() == ERROR_INSUFFICIENT_BUFFER && size == 0 && key == 123 && ovp == &ov);
    CHECK((DWORD)ov.Internal == 0xC0000023u /* STATUS_BUFFER_TOO_SMALL */ && ov.InternalHigh == 0);
    CloseHandle(port);
    closesocket(s);

    s = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    size = 0xdeadbeef;
    apc_calls = 0; apc_err = 0; apc_bytes = 99; apc_ov = NULL;
    CHECK(WSAIoctl(s, SIO_GET_INTERFACE_LIST, NULL, 0, buf, sizeof buf, &size, &ov, test_apc) == SOCKET_ERROR);
    CHECK(WSAGetLastError() == ERROR_IO_PENDING && size == 0xdeadbeef);
    CHECK(SleepEx(1000, TRUE) == WAIT_IO_COMPLETION);
    CHECK(apc_calls == 1 && apc_err == WSAEFAULT && apc_bytes == 0 && apc_ov == &ov);
    closesocket(s);
}

static void test_eventless_ov_wait_on_socket(void)
{
    SOCKET c, s;
    tcp_pair(&c, &s);
    u_long nb = 1;
    CHECK(ioctlsocket(c, FIONBIO, &nb) == 0);
    OVERLAPPED ov = { 0 };
    char buf[8] = { 0 };
    WSABUF wb = { sizeof buf, buf };
    DWORD flags = 0, got = 0;
    CHECK(WSARecv(c, &wb, 1, NULL, &flags, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == ERROR_IO_PENDING);
    CHECK(WaitForSingleObject((HANDLE)c, 0) == WAIT_TIMEOUT);
    CHECK(send(s, "data", 4, 0) == 4);
    CHECK(WaitForSingleObject((HANDLE)c, 1000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult((HANDLE)c, &ov, &got, FALSE) && got == 4 && !memcmp(buf, "data", 4));
    closesocket(c);
    closesocket(s);
}

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);

    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(bad != NULL);

    test_matrix_unmapped_probes(bad);
    test_iphlpapi_win11();
    test_setsockopt_neg_len();
    test_udp_sendto_port0();
    test_acceptex_close_and_fd_accept();
    test_sio_get_interface_list_ov();
    test_eventless_ov_wait_on_socket();

    VirtualFree(bad, 0, MEM_RELEASE);
    WSACleanup();
    if (fails) { fprintf(stderr, "WAVE_914 FAILED (%d)\n", fails); return 1; }
    puts("WAVE_914 OK");
    return 0;
}
