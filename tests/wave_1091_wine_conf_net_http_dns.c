/*
 * wave_1091_wine_conf_net_http_dns: what Wine's iphlpapi, winhttp and wininet conformance units found against
 * Windows 11 26100.
 *   1. IcmpSendEcho(2): a reply buffer that holds the header but not the data is IP_GENERAL_FAILURE (Win10+;
 *      IP_BUF_TOO_SMALL was 2003's answer). A 0 ms timeout still takes a loopback reply that is already there.
 *   2. Icmp6SendEcho2: an unspecified destination or a source that is no address of this host is
 *      ERROR_INVALID_NETNAME, also with an APC (no ERROR_IO_PENDING); options with Ttl 0 are IP_GENERAL_FAILURE
 *      (the async IO_STATUS_BLOCK: STATUS_INVALID_PARAMETER, Information sizeof(ICMPV6_ECHO_REPLY)).
 *   3. GetOwnerModuleFromTcpEntry: pid 0 is ERROR_NOT_FOUND, a pid of no process ERROR_INVALID_PARAMETER.
 *   4. GetBestRoute2: the loopback interface (named, or the source's) reaches no other host:
 *      ERROR_NETWORK_UNREACHABLE, outputs zeroed. GetBestInterfaceEx: a link-local destination without scope
 *      takes a link-local interface.
 *   5. WinHTTP: synchronous SendRequest, ReceiveResponse, QueryDataAvailable, ReadData and QueryAuthSchemes leave
 *      ERROR_SUCCESS; WinHttpReceiveResponse after a failed send is ERROR_WINHTTP_INCORRECT_HANDLE_STATE;
 *      WinHttpSetCredentials take precedence over the USERNAME/PASSWORD options; a WebSocket upgrade request with a
 *      send buffer under 16 bytes fails with ERROR_NOT_ENOUGH_MEMORY before connecting.
 *   6. WinINet: a synchronous HttpSendRequest / InternetReadFile success leaves ERROR_SUCCESS;
 *      INTERNET_FLAG_KEEP_CONNECTION sends "Connection: Keep-Alive" (only then, and not over the app's own).
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>
#include <winhttp.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fflush(stdout); fails++; } } while (0)

/* ---- 1, 2: ICMP ---- */
static LONG apc_calls;
static ULONG apc_status;
static ULONG_PTR apc_info;
static void NTAPI on_echo(PVOID ctx, PIO_STATUS_BLOCK iosb, ULONG reserved)
{
    (void)reserved;
    if (ctx == (PVOID)0x1091) { apc_status = (ULONG)iosb->Status; apc_info = iosb->Information; apc_calls++; }
}
static void test_icmp4(void)
{
    HANDLE h = IcmpCreateFile();
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    char req[16] = "wave_1091_ping";
    BYTE reply[sizeof(ICMP_ECHO_REPLY) + sizeof req + 64];
    SetLastError(0xdeadbeef);
    CHECK(!IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof(ICMP_ECHO_REPLY), 1000));
    CHECK(GetLastError() == IP_GENERAL_FAILURE);
    SetLastError(0xdeadbeef);
    CHECK(!IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof(ICMP_ECHO_REPLY) + sizeof req - 1, 1000));
    CHECK(GetLastError() == IP_GENERAL_FAILURE);
    SetLastError(0xdeadbeef);
    CHECK(!IcmpSendEcho2(h, NULL, NULL, NULL, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof(ICMP_ECHO_REPLY) + sizeof req, 1000));
    CHECK(GetLastError() == IP_GENERAL_FAILURE);
    /* still ERROR_INVALID_PARAMETER below the header */
    SetLastError(0xdeadbeef);
    CHECK(!IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, 8, 1000) && GetLastError() == ERROR_INVALID_PARAMETER);
    /* 0 ms: the loopback reply is there by the time the send returned (a host without ICMP sockets: access denied) */
    DWORD n = 0, e = 0;
    for (int i = 0; i < 3 && !n; i++) { SetLastError(0xdeadbeef); n = IcmpSendEcho(h, htonl(INADDR_LOOPBACK), req, sizeof req, NULL, reply, sizeof reply, 0); e = GetLastError(); }
    CHECK(n == 1 || e == ERROR_ACCESS_DENIED);
    if (!n && e != ERROR_ACCESS_DENIED) printf("  0 ms echo: error %lu\n", e);
    CHECK(IcmpCloseHandle(h));
}
static void test_icmp6(void)
{
    HANDLE h = Icmp6CreateFile();
    CHECK(h != INVALID_HANDLE_VALUE);
    if (h == INVALID_HANDLE_VALUE) return;
    char req[8] = "w1091";
    BYTE reply[sizeof(ICMPV6_ECHO_REPLY) + sizeof req + 64];
    struct sockaddr_in6 src, dst;
    IP_OPTION_INFORMATION opt;
    memset(&src, 0, sizeof src); src.sin6_family = AF_INET6;
    memset(&dst, 0, sizeof dst); dst.sin6_family = AF_INET6;
    /* unspecified destination: ERROR_INVALID_NETNAME, synchronously and with an APC */
    SetLastError(0xdeadbeef);
    CHECK(!Icmp6SendEcho2(h, NULL, NULL, NULL, &src, &dst, req, sizeof req, NULL, reply, sizeof reply, 1000) && GetLastError() == ERROR_INVALID_NETNAME);
    SetLastError(0xdeadbeef);
    CHECK(!Icmp6SendEcho2(h, NULL, (FARPROC)(void (*)(void))on_echo, (PVOID)0x1091, &src, &dst, req, sizeof req, NULL, reply, sizeof reply, 1000) &&
          GetLastError() == ERROR_INVALID_NETNAME);
    /* a source that is no address of this host */
    dst.sin6_addr.s6_addr[15] = 1;   /* ::1 */
    src.sin6_addr.s6_addr[14] = src.sin6_addr.s6_addr[15] = 0xff;   /* ::ffff */
    SetLastError(0xdeadbeef);
    CHECK(!Icmp6SendEcho2(h, NULL, NULL, NULL, &src, &dst, req, sizeof req, NULL, reply, sizeof reply, 1000) && GetLastError() == ERROR_INVALID_NETNAME);
    /* hop limit 0: IP_GENERAL_FAILURE, nothing sent */
    memset(&src, 0, sizeof src); src.sin6_family = AF_INET6;
    memset(&opt, 0, sizeof opt);
    memset(reply, 0xcc, sizeof reply);
    SetLastError(0xdeadbeef);
    CHECK(!Icmp6SendEcho2(h, NULL, NULL, NULL, &src, &dst, req, sizeof req, &opt, reply, sizeof reply, 1000) && GetLastError() == IP_GENERAL_FAILURE);
    CHECK(((ICMPV6_ECHO_REPLY *)reply)->Status == IP_GENERAL_FAILURE);
    SleepEx(0, TRUE);   /* nothing else may be pending */
    apc_calls = 0; apc_status = apc_info = 0xcccc;
    memset(reply, 0xcc, sizeof reply);
    SetLastError(0xdeadbeef);
    CHECK(!Icmp6SendEcho2(h, NULL, (FARPROC)(void (*)(void))on_echo, (PVOID)0x1091, &src, &dst, req, sizeof req, &opt, reply, sizeof reply, 1000) &&
          GetLastError() == ERROR_IO_PENDING);
    for (int i = 0; i < 50 && !apc_calls; i++) SleepEx(100, TRUE);
    CHECK(apc_calls == 1);
    CHECK(apc_status == 0xC000000D /* STATUS_INVALID_PARAMETER */);
    CHECK(apc_info == sizeof(ICMPV6_ECHO_REPLY));
    CHECK(((ICMPV6_ECHO_REPLY *)reply)->Status == IP_GENERAL_FAILURE);
    static const USHORT zero[8];
    CHECK(!memcmp(((ICMPV6_ECHO_REPLY *)reply)->Address.sin6_addr, zero, sizeof zero));
    CHECK(IcmpCloseHandle(h));
}

/* ---- 3: GetOwnerModuleFromTcpEntry ---- */
static void test_owner_module(void)
{
    MIB_TCPROW_OWNER_MODULE row;
    BYTE buf[4096];
    DWORD sz = sizeof buf;
    memset(&row, 0, sizeof row);
    row.dwOwningPid = 0;
    CHECK(GetOwnerModuleFromTcpEntry(&row, TCPIP_OWNER_MODULE_INFO_BASIC, buf, &sz) == ERROR_NOT_FOUND);
    row.dwOwningPid = 0x7ffffffc;   /* above any pid_max */
    sz = sizeof buf;
    CHECK(GetOwnerModuleFromTcpEntry(&row, TCPIP_OWNER_MODULE_INFO_BASIC, buf, &sz) == ERROR_INVALID_PARAMETER);
    row.dwOwningPid = GetCurrentProcessId();
    sz = sizeof buf;
    CHECK(GetOwnerModuleFromTcpEntry(&row, TCPIP_OWNER_MODULE_INFO_BASIC, buf, &sz) == NO_ERROR);
}

/* ---- 4: routes ---- */
static void test_routes(void)
{
    NET_IFINDEX lo = 0;
    CHECK(GetBestInterface(htonl(INADDR_LOOPBACK), &lo) == NO_ERROR && lo);
    SOCKADDR_INET dst, src, best;
    MIB_IPFORWARD_ROW2 row;
    memset(&dst, 0, sizeof dst); dst.Ipv4.sin_family = AF_INET; dst.Ipv4.sin_addr.s_addr = htonl(0xC0000201);   /* 192.0.2.1 */
    memset(&src, 0, sizeof src); src.Ipv4.sin_family = AF_INET; src.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    memset(&best, 0xcc, sizeof best); memset(&row, 0xcc, sizeof row);
    CHECK(GetBestRoute2(NULL, 0, &src, &dst, 0, &row, &best) == ERROR_NETWORK_UNREACHABLE);
    CHECK(!best.si_family && !best.Ipv6.sin6_addr.u.Word[7] && !row.InterfaceIndex);
    CHECK(GetBestRoute2(NULL, lo, NULL, &dst, 0, &row, &best) == ERROR_NETWORK_UNREACHABLE);
    /* loopback to loopback still routes */
    dst.Ipv4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(GetBestRoute2(NULL, 0, &src, &dst, 0, &row, &best) == NO_ERROR && row.InterfaceIndex == lo);
    CHECK(GetBestRoute2(NULL, lo, NULL, &dst, 0, &row, &best) == NO_ERROR && row.InterfaceIndex == lo);

    /* a link-local destination without a scope: any interface with a link-local address */
    MIB_UNICASTIPADDRESS_TABLE *t = NULL;
    NET_IFINDEX ll_if[64]; int nll = 0;
    if (GetUnicastIpAddressTable(AF_INET6, &t) == NO_ERROR) {
        for (ULONG i = 0; i < t->NumEntries && nll < 64; i++)
            if (IN6_IS_ADDR_LINKLOCAL(&t->Table[i].Address.Ipv6.sin6_addr)) ll_if[nll++] = t->Table[i].InterfaceIndex;
        FreeMibTable(t);
    }
    if (nll) {
        struct sockaddr_in6 d6; DWORD idx = 0;
        memset(&d6, 0, sizeof d6); d6.sin6_family = AF_INET6;
        d6.sin6_addr.s6_addr[0] = 0xfe; d6.sin6_addr.s6_addr[1] = 0x80; d6.sin6_addr.s6_addr[15] = 0x91;
        CHECK(GetBestInterfaceEx((struct sockaddr *)&d6, &idx) == NO_ERROR);
        int known = 0;
        for (int i = 0; i < nll; i++) known |= ll_if[i] == idx;
        CHECK(known);
    } else printf("  skip: no link-local IPv6 address\n");
}

/* ---- 5, 6: a loopback HTTP server ---- */
static SOCKET lsock = INVALID_SOCKET;
static INTERNET_PORT port;
static DWORD WINAPI server(void *arg)
{
    (void)arg;
    for (;;) {
        SOCKET c = accept(lsock, NULL, NULL);
        if (c == INVALID_SOCKET) return 0;
        char req[4096];
        int n = 0, r;
        while (n < (int)sizeof req - 1 && (r = recv(c, req + n, sizeof req - 1 - n, 0)) > 0) {
            n += r; req[n] = 0;
            if (strstr(req, "\r\n\r\n")) break;
        }
        req[n] = 0;
        const char *ok = "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nhello";
        const char *bad = "HTTP/1.1 400 Bad\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        const char *resp = ok;
        int ka = strstr(req, "Connection: Keep-Alive") != NULL, cl = strstr(req, "Connection: Close") != NULL;
        if (strstr(req, " /ka ")) resp = ka && !cl ? ok : bad;
        else if (strstr(req, " /noka ")) resp = !ka && !cl ? ok : bad;
        else if (strstr(req, " /close ")) resp = cl && !ka ? ok : bad;
        else if (strstr(req, " /auth ") && !strstr(req, "Authorization: Basic dXNlcjpwd2Q="))   /* user:pwd */
            resp = "HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic realm=\"w1091\"\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        send(c, resp, (int)strlen(resp), 0);
        shutdown(c, SD_SEND);
        closesocket(c);
    }
}
static BOOL start_server(void)
{
    struct sockaddr_in sa = { 0 };
    int len = sizeof sa;
    lsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (lsock == INVALID_SOCKET || bind(lsock, (struct sockaddr *)&sa, sizeof sa) || listen(lsock, 8) ||
        getsockname(lsock, (struct sockaddr *)&sa, &len))
        return FALSE;
    port = ntohs(sa.sin_port);
    HANDLE t = CreateThread(NULL, 0, server, NULL, 0, NULL);
    if (!t) return FALSE;
    CloseHandle(t);
    return TRUE;
}
/* a loopback port nobody listens on */
static INTERNET_PORT closed_port(void)
{
    struct sockaddr_in sa = { 0 };
    int len = sizeof sa;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(s, (struct sockaddr *)&sa, sizeof sa);
    getsockname(s, (struct sockaddr *)&sa, &len);
    closesocket(s);
    return ntohs(sa.sin_port);
}

static DWORD status_of(HINTERNET req)
{
    DWORD st = 0, sz = sizeof st;
    if (!WinHttpQueryHeaders(req, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER, NULL, &st, &sz, NULL)) return 0;
    return st;
}
static void test_winhttp(void)
{
    HINTERNET ses = WinHttpOpen(L"wave1091", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET con = WinHttpConnect(ses, L"127.0.0.1", port, 0);
    CHECK(ses && con);
    /* synchronous successes leave ERROR_SUCCESS */
    HINTERNET req = WinHttpOpenRequest(con, NULL, L"/plain", NULL, NULL, NULL, 0);
    CHECK(req != NULL);
    SetLastError(0xdeadbeef);
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_SUCCESS);
    SetLastError(0xdeadbeef);
    CHECK(WinHttpReceiveResponse(req, NULL) && GetLastError() == ERROR_SUCCESS);
    CHECK(status_of(req) == 200);
    DWORD avail = 0, got = 0;
    char buf[64];
    SetLastError(0xdeadbeef);
    CHECK(WinHttpQueryDataAvailable(req, &avail) && GetLastError() == ERROR_SUCCESS);
    SetLastError(0xdeadbeef);
    CHECK(WinHttpReadData(req, buf, sizeof buf, &got) && GetLastError() == ERROR_SUCCESS && got == 5 && !memcmp(buf, "hello", 5));
    WinHttpCloseHandle(req);

    /* QueryAuthSchemes; WinHttpSetCredentials win over the USERNAME/PASSWORD options */
    req = WinHttpOpenRequest(con, NULL, L"/auth", NULL, NULL, NULL, 0);
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL));
    CHECK(status_of(req) == 401);
    DWORD sup = 0, first = 0, target = 0xdead;
    SetLastError(0xdeadbeef);
    CHECK(WinHttpQueryAuthSchemes(req, &sup, &first, &target) && GetLastError() == ERROR_SUCCESS);
    CHECK(sup == WINHTTP_AUTH_SCHEME_BASIC && first == WINHTTP_AUTH_SCHEME_BASIC && target == WINHTTP_AUTH_TARGET_SERVER);
    WinHttpCloseHandle(req);
    req = WinHttpOpenRequest(con, NULL, L"/auth", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetCredentials(req, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"user", L"pwd", NULL));
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_USERNAME, (void *)L"user", 4));
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_PASSWORD, (void *)L"pwd2", 4));
    CHECK(WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && WinHttpReceiveResponse(req, NULL));
    CHECK(status_of(req) == 200);
    WCHAR w[16]; DWORD wsz = sizeof w;
    CHECK(WinHttpQueryOption(req, WINHTTP_OPTION_PASSWORD, w, &wsz) && !wcscmp(w, L"pwd2"));   /* the option still reads as set */
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(con);

    /* a failed send leaves nothing to receive */
    INTERNET_PORT dead = closed_port();
    con = WinHttpConnect(ses, L"127.0.0.1", dead, 0);
    req = WinHttpOpenRequest(con, NULL, L"/", NULL, NULL, NULL, 0);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_CANNOT_CONNECT);
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpReceiveResponse(req, NULL) && GetLastError() == ERROR_WINHTTP_INCORRECT_HANDLE_STATE);
    WinHttpCloseHandle(req);

    /* WebSocket upgrade: a send buffer under 16 bytes fails before connecting */
    DWORD v = 15;
    CHECK(WinHttpSetOption(ses, WINHTTP_OPTION_WEB_SOCKET_SEND_BUFFER_SIZE, &v, sizeof v));
    req = WinHttpOpenRequest(con, L"GET", L"/", NULL, NULL, NULL, 0);
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_UPGRADE_TO_WEB_SOCKET, NULL, 0));
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY);
    v = 16;
    CHECK(WinHttpSetOption(req, WINHTTP_OPTION_WEB_SOCKET_SEND_BUFFER_SIZE, &v, sizeof v));
    SetLastError(0xdeadbeef);
    CHECK(!WinHttpSendRequest(req, NULL, 0, NULL, 0, 0, 0) && GetLastError() == ERROR_WINHTTP_CANNOT_CONNECT);
    WinHttpCloseHandle(req);
    WinHttpCloseHandle(con);
    WinHttpCloseHandle(ses);
}

/* WinINet (its header clashes with winhttp.h) */
HINTERNET WINAPI InternetOpenA(LPCSTR, DWORD, LPCSTR, LPCSTR, DWORD);
HINTERNET WINAPI InternetConnectA(HINTERNET, LPCSTR, WORD, LPCSTR, LPCSTR, DWORD, DWORD, DWORD_PTR);
HINTERNET WINAPI HttpOpenRequestA(HINTERNET, LPCSTR, LPCSTR, LPCSTR, LPCSTR, LPCSTR *, DWORD, DWORD_PTR);
BOOL WINAPI HttpSendRequestA(HINTERNET, LPCSTR, DWORD, LPVOID, DWORD);
BOOL WINAPI HttpQueryInfoA(HINTERNET, DWORD, LPVOID, LPDWORD, LPDWORD);
BOOL WINAPI InternetReadFile(HINTERNET, LPVOID, DWORD, LPDWORD);
BOOL WINAPI InternetCloseHandle(HINTERNET);
#define WI_KEEP_CONNECTION 0x00400000
#define WI_NO_CACHE        (0x80000000 /* RELOAD */ | 0x04000000 /* NO_CACHE_WRITE */)

static DWORD wi_request(HINTERNET con, const char *path, DWORD flags, const char *hdrs, DWORD *send_err)
{
    HINTERNET req = HttpOpenRequestA(con, NULL, path, NULL, NULL, NULL, flags | WI_NO_CACHE, 0);
    DWORD st = 0, sz = sizeof st;
    CHECK(req != NULL);
    SetLastError(0xdeadbeef);
    BOOL ok = HttpSendRequestA(req, hdrs, hdrs ? ~0u : 0, NULL, 0);
    *send_err = GetLastError();
    CHECK(ok);
    if (ok) HttpQueryInfoA(req, 19 /* HTTP_QUERY_STATUS_CODE */ | 0x20000000 /* FLAG_NUMBER */, &st, &sz, NULL);
    char buf[32]; DWORD got = 0;
    SetLastError(0xdeadbeef);
    if (st == 200) CHECK(InternetReadFile(req, buf, sizeof buf, &got) && GetLastError() == ERROR_SUCCESS && got == 5);
    InternetCloseHandle(req);
    return st;
}
static void test_wininet(void)
{
    HINTERNET ses = InternetOpenA("wave1091", 1 /* DIRECT */, NULL, NULL, 0);
    HINTERNET con = InternetConnectA(ses, "127.0.0.1", port, NULL, NULL, 3 /* HTTP */, 0, 0);
    DWORD e = 0;
    CHECK(ses && con);
    CHECK(wi_request(con, "/ka", WI_KEEP_CONNECTION, NULL, &e) == 200);
    CHECK(e == ERROR_SUCCESS);
    CHECK(wi_request(con, "/noka", 0, NULL, &e) == 200);
    CHECK(wi_request(con, "/close", WI_KEEP_CONNECTION, "Connection: Close\r\n", &e) == 200);
    InternetCloseHandle(con);
    InternetCloseHandle(ses);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    test_icmp4();
    test_icmp6();
    test_owner_module();
    test_routes();
    if (start_server()) {
        test_winhttp();
        test_wininet();
        closesocket(lsock);
    } else { printf("FAIL: loopback server\n"); fails++; }
    if (fails) { printf("WAVE_1091 FAILED (%d)\n", fails); return 1; }
    printf("WAVE_1091 OK\n");
    return 0;
}
