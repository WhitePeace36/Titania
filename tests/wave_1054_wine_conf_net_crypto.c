/* Wave 1054: Wine conformance ws2_32:sock (Windows 11 10.0.26100 behaviour)
 *   WSAConnectByName / WSAConnectByList report the local address with port 0 (sock.c test_WSAConnectByName).
 *   setsockopt with optlen 0 sets an option whose getsockopt reads back empty (IP_RTHDR, IPV6_HOPOPTS, IPV6_RTHDR).
 *   bind of an IPv6 link-local address: an unknown zone or an address no interface has is WSAEADDRNOTAVAIL, zone 0
 *   is the interface that has it (bug: WSAEINVAL from Linux's ENODEV/EINVAL).
 *   A connect() under way: getpeername names its target, a second connect() is WSAEALREADY and ConnectEx WSAEINVAL;
 *   a ConnectEx under way: connect() and another ConnectEx are WSAEINVAL, getpeername WSAENOTCONN
 *   (sock.c test_connecting_socket; bug: WSAEALREADY / WSAENOTCONN).
 *   AF_UNIX: sun_path is a Windows path (absolute, relative, longer on the host than sun_path); getsockname and
 *   getpeername give it back as written (bug: the string was a host path, "C:\..." a file in the host's cwd).
 *   Two AF_UNIX sockets on the same name in two long directories each report their own path (bug: both went through
 *   /proc/self/fd/<n>/<name> with the same reused descriptor number and came back as the later one).
 *   A non-blocking connect() that fails with nobody waiting for it: getpeername WSAENOTCONN and ConnectEx connects
 *   (bug: the stale connecting state named the old target and failed ConnectEx with WSAEINVAL).
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

typedef struct { ADDRESS_FAMILY sun_family; char sun_path[108]; } UN_ADDR;

static SOCKET tcp_listener(struct sockaddr_in *a, int backlog)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int len = sizeof *a;
    memset(a, 0, sizeof *a);
    a->sin_family = AF_INET; a->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(l, (struct sockaddr *)a, sizeof *a) && !listen(l, backlog) && !getsockname(l, (struct sockaddr *)a, &len), "listener: %d", WSAGetLastError());
    return l;
}

static void test_connect_by_name(void)
{
    struct sockaddr_in la, loc, rem;
    SOCKET l = tcp_listener(&la, 5), c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    char port[8];
    DWORD ll = sizeof loc, rl = sizeof rem;
    snprintf(port, sizeof port, "%u", ntohs(la.sin_port));
    memset(&loc, 0xcc, sizeof loc);
    CHECK(WSAConnectByNameA(c, "127.0.0.1", port, &ll, (struct sockaddr *)&loc, &rl, (struct sockaddr *)&rem, NULL, NULL), "WSAConnectByNameA: %d", WSAGetLastError());
    CHECK(ll == sizeof loc && loc.sin_family == AF_INET && loc.sin_port == 0 && loc.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "local %u port %u", (unsigned)ll, ntohs(loc.sin_port));
    CHECK(rem.sin_port == la.sin_port && rem.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "remote port %u", ntohs(rem.sin_port));
    /* the socket itself is bound to a real port */
    int n = sizeof loc;
    CHECK(!getsockname(c, (struct sockaddr *)&loc, &n) && loc.sin_port != 0, "getsockname port %u", ntohs(loc.sin_port));
    /* misuse: connected already */
    CHECK(!WSAConnectByNameA(c, "127.0.0.1", port, NULL, NULL, NULL, NULL, NULL, NULL) && WSAGetLastError() == WSAEISCONN, "again: %d", WSAGetLastError());
    closesocket(c);

    /* WSAConnectByList: the same local address */
    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET_ADDRESS_LIST list = { 1, { { (struct sockaddr *)&la, sizeof la } } };
    ll = sizeof loc; rl = sizeof rem;
    memset(&loc, 0xcc, sizeof loc);
    CHECK(WSAConnectByList(c2, &list, &ll, (struct sockaddr *)&loc, &rl, (struct sockaddr *)&rem, NULL, NULL), "WSAConnectByList: %d", WSAGetLastError());
    CHECK(loc.sin_family == AF_INET && loc.sin_port == 0 && loc.sin_addr.s_addr == htonl(INADDR_LOOPBACK), "list local port %u", ntohs(loc.sin_port));
    CHECK(rem.sin_port == la.sin_port, "list remote port %u", ntohs(rem.sin_port));
    closesocket(c2);
    closesocket(l);
}

static void zero_len_opts(SOCKET s, int level, const int *opts, int n, const char *what)
{
    char v[8] = { 0 };
    for (int i = 0; i < n; i++) {
        int len = sizeof v;
        CHECK(!getsockopt(s, level, opts[i], v, &len) && len == 0, "%s get %d: len %d err %d", what, opts[i], len, WSAGetLastError());
        WSASetLastError(0xdead);
        CHECK(!setsockopt(s, level, opts[i], v, 0), "%s set %d len 0: %d", what, opts[i], WSAGetLastError());
        /* misuse: a value too short for a DWORD */
        CHECK(setsockopt(s, level, opts[i], v, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "%s set %d len 1: %d", what, opts[i], WSAGetLastError());
    }
}

static void test_zero_len_sockopts(void)
{
    static const int v4[] = { 32 /* IP_RTHDR */ }, v6[] = { 1 /* IPV6_HOPOPTS */, 32 /* IPV6_RTHDR */ };
    for (int t = 0; t < 2; t++) {
        int type = t ? SOCK_DGRAM : SOCK_STREAM;
        SOCKET s = socket(AF_INET, type, 0);
        zero_len_opts(s, IPPROTO_IP, v4, 1, t ? "udp4" : "tcp4");
        closesocket(s);
        s = socket(AF_INET6, type, 0);
        if (s == INVALID_SOCKET) continue;
        zero_len_opts(s, IPPROTO_IPV6, v6, 2, t ? "udp6" : "tcp6");
        closesocket(s);
    }
    /* misuse: an option nobody has still fails */
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    char v[4] = { 0 };
    CHECK(setsockopt(s, IPPROTO_IP, 0x7777, v, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT, "unknown: %d", WSAGetLastError());
    closesocket(s);
}

static int bind6(SOCKET s, const char *addr, ULONG scope)
{
    struct sockaddr_in6 a = { 0 };
    a.sin6_family = AF_INET6; a.sin6_scope_id = scope;
    inet_pton(AF_INET6, addr, &a.sin6_addr);
    return bind(s, (struct sockaddr *)&a, sizeof a);
}

static void test_link_local_bind(void)
{
    SOCKET s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) { printf("no IPv6: link-local bind skipped\n"); return; }
    /* no interface has fe80::1:2:3:4 (zone 0), no interface 0xabacab exists */
    CHECK(bind6(s, "fe80::1:2:3:4", 0) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL, "zone 0: %d", WSAGetLastError());
    CHECK(bind6(s, "fe80::1:2:3:4", 0xabacab) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL, "bad zone: %d", WSAGetLastError());
    /* misuse: a bound socket stays WSAEINVAL */
    CHECK(!bind6(s, "::1", 0), "::1: %d", WSAGetLastError());
    CHECK(bind6(s, "fe80::1:2:3:4", 0) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "bound: %d", WSAGetLastError());
    closesocket(s);

    /* a link-local address an interface has: zone 0 binds on that interface */
    ULONG sz = 0;
    GetAdaptersAddresses(AF_INET6, 0, NULL, NULL, &sz);
    IP_ADAPTER_ADDRESSES *aa = sz ? (IP_ADAPTER_ADDRESSES *)malloc(sz) : NULL;
    int tried = 0;
    if (aa && !GetAdaptersAddresses(AF_INET6, 0, NULL, aa, &sz))
        for (IP_ADAPTER_ADDRESSES *p = aa; p && !tried; p = p->Next)
            for (IP_ADAPTER_UNICAST_ADDRESS *u = p->FirstUnicastAddress; u && !tried; u = u->Next) {
                struct sockaddr_in6 a, got;
                memcpy(&a, u->Address.lpSockaddr, sizeof a);
                if (!IN6_IS_ADDR_LINKLOCAL(&a.sin6_addr) || !a.sin6_scope_id || p->OperStatus != IfOperStatusUp) continue;
                tried = 1;
                ULONG zone = a.sin6_scope_id;
                s = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
                a.sin6_port = 0; a.sin6_scope_id = 0xabacab;
                CHECK(bind(s, (struct sockaddr *)&a, sizeof a) == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL, "ll bad zone: %d", WSAGetLastError());
                a.sin6_scope_id = 0;
                CHECK(!bind(s, (struct sockaddr *)&a, sizeof a), "ll zone 0: %d", WSAGetLastError());
                int n = sizeof got;
                CHECK(!getsockname(s, (struct sockaddr *)&got, &n) && got.sin6_port && got.sin6_scope_id == zone &&
                      !memcmp(&got.sin6_addr, &a.sin6_addr, sizeof a.sin6_addr), "ll getsockname zone %lu (want %lu)", (unsigned long)got.sin6_scope_id, (unsigned long)zone);
                closesocket(s);
            }
    free(aa);
    if (!tried) printf("no link-local address: zone-0 bind skipped\n");
}

static LPFN_CONNECTEX get_connectex(SOCKET s)
{
    GUID g = WSAID_CONNECTEX;
    LPFN_CONNECTEX fn = NULL; DWORD n = 0;
    WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &fn, sizeof fn, &n, NULL, NULL);
    return fn;
}

static SOCKET bound_tcp(void)
{
    struct sockaddr_in b = { 0 };
    u_long one = 1;
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    b.sin_family = AF_INET; b.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(s, (struct sockaddr *)&b, sizeof b) && !ioctlsocket(s, FIONBIO, &one), "bound_tcp: %d", WSAGetLastError());
    return s;
}

/* a listener with a full accept queue: the host drops further SYNs, so a connection to it stays under way */
static void test_connecting_socket(void)
{
    struct sockaddr_in la, pa;
    SOCKET l = tcp_listener(&la, 0), fill[4];
    for (int i = 0; i < 4; i++) { fill[i] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP); u_long one = 1; ioctlsocket(fill[i], FIONBIO, &one); connect(fill[i], (struct sockaddr *)&la, sizeof la); }
    Sleep(100);

    SOCKET c = bound_tcp();
    LPFN_CONNECTEX cx = get_connectex(c);
    CHECK(cx != NULL, "no ConnectEx");
    CHECK(connect(c, (struct sockaddr *)&la, sizeof la) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "connect: %d", WSAGetLastError());
    fd_set w; FD_ZERO(&w); FD_SET(c, &w);
    struct timeval tv = { 0, 200000 };
    if (select(0, NULL, &w, NULL, &tv) == 0) {   /* still connecting */
        int n = sizeof pa;
        memset(&pa, 0, sizeof pa);
        CHECK(!getpeername(c, (struct sockaddr *)&pa, &n) && pa.sin_port == la.sin_port && pa.sin_addr.s_addr == la.sin_addr.s_addr, "getpeername: %d", WSAGetLastError());
        CHECK(connect(c, (struct sockaddr *)&la, sizeof la) == SOCKET_ERROR && WSAGetLastError() == WSAEALREADY, "connect again: %d", WSAGetLastError());
        OVERLAPPED ov = { 0 };
        ov.Internal = 0xdeadbeef;
        DWORD sent = 0;
        CHECK(cx && !cx(c, (struct sockaddr *)&la, sizeof la, NULL, 0, &sent, &ov) && WSAGetLastError() == WSAEINVAL && ov.Internal == STATUS_PENDING,
              "ConnectEx while connecting: %d %#lx", WSAGetLastError(), (unsigned long)ov.Internal);
    } else printf("connect finished at once: connecting-state checks skipped\n");
    closesocket(c);

    SOCKET c2 = bound_tcp();
    OVERLAPPED ov = { 0 }, ov2 = { 0 };
    DWORD sent = 0;
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(cx && !cx(c2, (struct sockaddr *)&la, sizeof la, NULL, 0, &sent, &ov) && WSAGetLastError() == ERROR_IO_PENDING, "ConnectEx: %d", WSAGetLastError());
    if (WaitForSingleObject(ov.hEvent, 200) == WAIT_TIMEOUT) {
        CHECK(connect(c2, (struct sockaddr *)&la, sizeof la) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "connect during ConnectEx: %d", WSAGetLastError());
        ov2.Internal = 0xdeadbeef;
        CHECK(!cx(c2, (struct sockaddr *)&la, sizeof la, NULL, 0, &sent, &ov2) && WSAGetLastError() == WSAEINVAL && ov2.Internal == STATUS_PENDING,
              "ConnectEx during ConnectEx: %d", WSAGetLastError());
        int n = sizeof pa;
        CHECK(getpeername(c2, (struct sockaddr *)&pa, &n) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "getpeername during ConnectEx: %d", WSAGetLastError());
    } else printf("ConnectEx finished at once: pending checks skipped\n");
    closesocket(c2);
    WaitForSingleObject(ov.hEvent, 2000);
    CloseHandle(ov.hEvent);
    for (int i = 0; i < 4; i++) closesocket(fill[i]);
    closesocket(l);

    /* a refused connect() forgets its target: getpeername WSAENOTCONN */
    SOCKET l2 = tcp_listener(&la, 1);
    closesocket(l2);
    SOCKET c3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c3, (struct sockaddr *)&la, sizeof la) == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "refused: %d", WSAGetLastError());
    int n = sizeof pa;
    CHECK(getpeername(c3, (struct sockaddr *)&pa, &n) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "getpeername after refusal: %d", WSAGetLastError());
    closesocket(c3);
}

/* a refused non-blocking connect() nobody waits for (no select or event): once it has failed getpeername is
 * WSAENOTCONN, and ConnectEx starts a new connection (Windows takes ~1-2 s to give up on a refused port) */
static void test_unwatched_failed_connect(void)
{
    struct sockaddr_in dead, la, pa;
    SOCKET l2 = tcp_listener(&dead, 1);
    closesocket(l2);
    SOCKET l = tcp_listener(&la, 1), c = bound_tcp();
    LPFN_CONNECTEX cx = get_connectex(c);
    CHECK(connect(c, (struct sockaddr *)&dead, sizeof dead) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "connect: %d", WSAGetLastError());
    int n = sizeof pa, rc = 0, i;
    for (i = 0; i < 100 && !(rc = getpeername(c, (struct sockaddr *)&pa, &n)); i++) { Sleep(50); n = sizeof pa; }   /* names the target while connecting */
    CHECK(rc == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN, "getpeername after unwatched failure: rc %d err %d", rc, WSAGetLastError());
    OVERLAPPED ov = { 0 };
    DWORD sent = 0, fl = 0;
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL ok = cx && cx(c, (struct sockaddr *)&la, sizeof la, NULL, 0, &sent, &ov);
    CHECK(ok || WSAGetLastError() == ERROR_IO_PENDING, "ConnectEx after unwatched failure: %d", WSAGetLastError());
    CHECK(WaitForSingleObject(ov.hEvent, 2000) == WAIT_OBJECT_0 && WSAGetOverlappedResult(c, &ov, &sent, FALSE, &fl), "ConnectEx result: %d", WSAGetLastError());
    n = sizeof pa;
    CHECK(!setsockopt(c, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) && !getpeername(c, (struct sockaddr *)&pa, &n) && pa.sin_port == la.sin_port,
          "getpeername after ConnectEx: %d", WSAGetLastError());
    CloseHandle(ov.hEvent);
    closesocket(c); closesocket(l);
}

/* bind, listen, connect, accept on path; the names come back as written */
static void unix_roundtrip(const char *path)
{
    UN_ADDR a = { AF_UNIX }, out;
    strcpy(a.sun_path, path);
    DeleteFileA(path);
    SOCKET l = socket(AF_UNIX, SOCK_STREAM, 0), c = INVALID_SOCKET, s = INVALID_SOCKET;
    CHECK(l != INVALID_SOCKET, "%s: socket %d", path, WSAGetLastError());
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a), "%s: bind %d", path, WSAGetLastError());
    CHECK(GetFileAttributesA(path) != INVALID_FILE_ATTRIBUTES, "%s: no socket file at the Windows path", path);
    CHECK(!listen(l, 1), "%s: listen %d", path, WSAGetLastError());
    int n = sizeof out;
    memset(&out, 0x55, sizeof out);
    CHECK(!getsockname(l, (struct sockaddr *)&out, &n) && out.sun_family == AF_UNIX && !strcmp(out.sun_path, path) &&
          n == (int)(sizeof(a.sun_family) + strlen(path) + 1), "%s: getsockname %d %s", path, n, out.sun_path);
    c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(!connect(c, (struct sockaddr *)&a, sizeof a), "%s: connect %d", path, WSAGetLastError());
    s = accept(l, NULL, NULL);
    CHECK(s != INVALID_SOCKET, "%s: accept %d", path, WSAGetLastError());
    n = sizeof out;
    CHECK(!getpeername(c, (struct sockaddr *)&out, &n) && !strcmp(out.sun_path, path), "%s: client getpeername %s", path, out.sun_path);
    n = sizeof out;
    CHECK(!getsockname(s, (struct sockaddr *)&out, &n) && !strcmp(out.sun_path, path), "%s: server getsockname %s", path, out.sun_path);
    char b[8] = { 0 };
    CHECK(send(c, "un", 3, 0) == 3 && recv(s, b, sizeof b, 0) == 3 && !strcmp(b, "un"), "%s: data", path);
    closesocket(s); closesocket(c); closesocket(l);
    CHECK(DeleteFileA(path), "%s: DeleteFile %lu", path, GetLastError());
}

static void test_afunix(void)
{
    SOCKET t = socket(AF_UNIX, SOCK_STREAM, 0);
    if (t == INVALID_SOCKET) { printf("no AF_UNIX: skipped\n"); return; }
    closesocket(t);
    char tmp[64], p[200];
    DWORD tl = GetTempPathA(sizeof tmp, tmp);
    if (!tl || tl >= 60) { CHECK(0, "temp path length %lu", tl); return; }
    snprintf(p, sizeof p, "%swave1054.sock", tmp);
    unix_roundtrip(p);                         /* C:\...\wave1054.sock */
    snprintf(p, sizeof p, "\\??\\%swave1054n.sock", tmp);
    unix_roundtrip(p);                         /* \??\C:\... */
    unix_roundtrip(".\\wave1054r.sock");       /* relative to the current directory */
    /* a directory whose host path is longer than sun_path (108): the host goes through its descriptor */
    char dir[160];
    int k = 102 - (int)tl - 6 - 5;   /* the Windows path ~102 characters, the host's with the prefix in front far more */
    snprintf(dir, sizeof dir, "%sw1054_%.*s", tmp, k > 0 ? k : 1, "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
    CreateDirectoryA(dir, NULL);
    snprintf(p, sizeof p, "%s\\l.sk", dir);
    CHECK(strlen(p) < 108, "long path %u", (unsigned)strlen(p));
    unix_roundtrip(p);
    RemoveDirectoryA(dir);
    /* the same name in two such directories, both bound at once: each socket reports its own path */
    char d2[2][160], p2[2][200];
    SOCKET l2[2], c2[2], s2[2];
    for (int i = 0; i < 2; i++) {
        snprintf(d2[i], sizeof d2[i], "%sw1054%c_%.*s", tmp, 'a' + i, k > 1 ? k - 1 : 1, "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd");
        CreateDirectoryA(d2[i], NULL);
        snprintf(p2[i], sizeof p2[i], "%s\\l.sk", d2[i]);
        DeleteFileA(p2[i]);
        UN_ADDR b = { AF_UNIX };
        strcpy(b.sun_path, p2[i]);
        l2[i] = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(!bind(l2[i], (struct sockaddr *)&b, sizeof b) && !listen(l2[i], 1), "%s: bind %d", p2[i], WSAGetLastError());
    }
    for (int i = 0; i < 2; i++) {
        UN_ADDR b = { AF_UNIX }, o;
        strcpy(b.sun_path, p2[i]);
        c2[i] = socket(AF_UNIX, SOCK_STREAM, 0);
        CHECK(!connect(c2[i], (struct sockaddr *)&b, sizeof b), "%s: connect %d", p2[i], WSAGetLastError());
        s2[i] = accept(l2[i], NULL, NULL);
        int n = sizeof o;
        memset(&o, 0x55, sizeof o);
        CHECK(!getsockname(l2[i], (struct sockaddr *)&o, &n) && !strcmp(o.sun_path, p2[i]) && n == (int)(sizeof(o.sun_family) + strlen(p2[i]) + 1),
              "two dirs: getsockname %d %s (want %s)", n, o.sun_path, p2[i]);
        n = sizeof o;
        memset(&o, 0x55, sizeof o);
        CHECK(!getpeername(c2[i], (struct sockaddr *)&o, &n) && n == (int)sizeof o && !memcmp(o.sun_path, b.sun_path, sizeof b.sun_path),
              "two dirs: getpeername %d %s (want %s)", n, o.sun_path, p2[i]);
        n = sizeof o;
        CHECK(s2[i] != INVALID_SOCKET && !getsockname(s2[i], (struct sockaddr *)&o, &n) && !strcmp(o.sun_path, p2[i]), "two dirs: accepted getsockname %s (want %s)", o.sun_path, p2[i]);
    }
    for (int i = 0; i < 2; i++) {
        closesocket(s2[i]); closesocket(c2[i]); closesocket(l2[i]);
        DeleteFileA(p2[i]); RemoveDirectoryA(d2[i]);
    }
    /* misuse: a directory that does not exist */
    UN_ADDR a = { AF_UNIX };
    snprintf(a.sun_path, sizeof a.sun_path, "%sno_such_dir_1054\\x.sock", tmp);
    SOCKET l = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(l, (struct sockaddr *)&a, sizeof a) == SOCKET_ERROR, "bind in a missing directory succeeded");
    closesocket(l);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    test_connect_by_name();
    test_zero_len_sockopts();
    test_link_local_bind();
    test_connecting_socket();
    test_unwatched_failed_connect();
    test_afunix();
    WSACleanup();
    if (!g_fail) printf("WAVE_1054 OK\n");
    else printf("WAVE_1054 FAILED %d\n", g_fail);
    return g_fail != 0;
}
