/* Winsock: TCP over IPv4/IPv6 loopback, select, non-blocking connect, UDP, WSAPoll, getaddrinfo. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <stdio.h>
#include <string.h>
static int ok = 1;
#define CHECK(c, ...) do { if (!(c)) { ok = 0; printf("FAIL: " __VA_ARGS__); printf(" (WSA %d)\n", WSAGetLastError()); } } while (0)
static SOCKET listener; static int family;
static DWORD WINAPI server(void *p) {
    SOCKET c = accept(listener, NULL, NULL);
    char buf[16] = { 0 }; int n = recv(c, buf, sizeof buf - 1, 0);
    if (n == 4 && !strcmp(buf, "ping")) send(c, "pong", 4, 0);
    closesocket(c);
    return 0;
}
static void tcp_roundtrip(int af, const char *addr) {
    family = af;
    listener = socket(af, SOCK_STREAM, IPPROTO_TCP);
    if (listener == INVALID_SOCKET && af == AF_INET6 && WSAGetLastError() == WSAEAFNOSUPPORT) {
        printf("tcp IPv6 skipped: host has no IPv6 (got the correct WSAEAFNOSUPPORT)\n");
        return;
    }
    CHECK(listener != INVALID_SOCKET, "socket af=%d", af);
    struct sockaddr_storage ss = { 0 }; int len;
    if (af == AF_INET) { struct sockaddr_in *s = (void *)&ss; s->sin_family = AF_INET; inet_pton(AF_INET, addr, &s->sin_addr); len = sizeof *s; }
    else { struct sockaddr_in6 *s = (void *)&ss; s->sin6_family = AF_INET6; inet_pton(AF_INET6, addr, &s->sin6_addr); len = sizeof *s; }
    BOOL on = TRUE; setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on);
    CHECK(bind(listener, (struct sockaddr *)&ss, len) == 0, "bind %s", addr);
    CHECK(listen(listener, SOMAXCONN) == 0, "listen");
    int sl = sizeof ss; getsockname(listener, (struct sockaddr *)&ss, &sl);
    CHECK(ss.ss_family == af, "getsockname family %d", ss.ss_family);
    HANDLE th = CreateThread(NULL, 0, server, NULL, 0, NULL);
    SOCKET c = socket(af, SOCK_STREAM, 0);
    u_long nb = 1; ioctlsocket(c, FIONBIO, &nb);
    int r = connect(c, (struct sockaddr *)&ss, sl);
    CHECK(r == 0 || WSAGetLastError() == WSAEWOULDBLOCK, "non-blocking connect r=%d", r);
    fd_set w; FD_ZERO(&w); FD_SET(c, &w); struct timeval tv = { 2, 0 };
    CHECK(select(0, NULL, &w, NULL, &tv) == 1 && FD_ISSET(c, &w), "select writable");
    int err = -1, el = sizeof err; getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&err, &el);
    CHECK(err == 0, "SO_ERROR %d", err);
    nb = 0; ioctlsocket(c, FIONBIO, &nb);
    BOOL nodelay = TRUE; CHECK(setsockopt(c, IPPROTO_TCP, TCP_NODELAY, (char *)&nodelay, sizeof nodelay) == 0, "TCP_NODELAY");
    DWORD to = 2000; setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, sizeof to);
    DWORD to2 = 0; int tl = sizeof to2; getsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (char *)&to2, &tl);
    CHECK(to2 == 2000, "SO_RCVTIMEO roundtrip %lu", to2);
    send(c, "ping", 4, 0);
    char buf[16] = { 0 }; int n = recv(c, buf, sizeof buf - 1, 0);
    CHECK(n == 4 && !strcmp(buf, "pong"), "tcp echo af=%d got %d '%s'", af, n, buf);
    WaitForSingleObject(th, 2000);
    closesocket(c); closesocket(listener);
    printf("tcp %s ok\n", af == AF_INET ? "IPv4" : "IPv6");
}
int main(void) {
    WSADATA wd; CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0 && wd.wVersion == 0x0202, "WSAStartup");
    tcp_roundtrip(AF_INET, "127.0.0.1");
    tcp_roundtrip(AF_INET6, "::1");
    /* UDP + WSAPoll */
    SOCKET u1 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP), u2 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = { AF_INET }; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    bind(u1, (struct sockaddr *)&a, sizeof a); int al = sizeof a; getsockname(u1, (struct sockaddr *)&a, &al);
    sendto(u2, "dgram", 5, 0, (struct sockaddr *)&a, sizeof a);
    WSAPOLLFD pfd = { u1, POLLRDNORM, 0 };
    CHECK(WSAPoll(&pfd, 1, 2000) == 1 && (pfd.revents & POLLRDNORM), "WSAPoll readable revents=%x", pfd.revents);
    char b[16] = { 0 }; struct sockaddr_in from; int fl = sizeof from;
    CHECK(recvfrom(u1, b, sizeof b, 0, (struct sockaddr *)&from, &fl) == 5 && !strcmp(b, "dgram") && from.sin_family == AF_INET, "udp recvfrom");
    closesocket(u1); closesocket(u2);
    /* H6 regression: WSAPoll stack path (<=32 sockets) and heap fallback (>32 sockets) */
    {
        SOCKET us[40]; WSAPOLLFD pfds[40]; struct sockaddr_in ua = { AF_INET }; ua.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int ual = sizeof ua;
        for (int i = 0; i < 40; i++) {
            us[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
            pfds[i].fd = us[i]; pfds[i].events = POLLRDNORM; pfds[i].revents = 0;
        }
        bind(us[39], (struct sockaddr *)&ua, sizeof ua); getsockname(us[39], (struct sockaddr *)&ua, &ual);
        CHECK(WSAPoll(pfds, 16, 1) == 0, "WSAPoll stack-path timeout");
        CHECK(WSAPoll(pfds, 40, 1) == 0, "WSAPoll heap-path timeout");
        sendto(us[0], "hi", 2, 0, (struct sockaddr *)&ua, sizeof ua);
        CHECK(WSAPoll(pfds, 40, 1000) == 1 && (pfds[39].revents & POLLRDNORM), "WSAPoll 40-socket readable");
        char db[4]; recv(us[39], db, sizeof db, 0);
        for (int i = 0; i < 40; i++) closesocket(us[i]);
    }
    /* resolver */
    struct addrinfo hints = { 0 }, *res = NULL; hints.ai_family = AF_UNSPEC; hints.ai_socktype = SOCK_STREAM; hints.ai_flags = AI_NUMERICSERV;
    CHECK(getaddrinfo("localhost", "8080", &hints, &res) == 0 && res, "getaddrinfo localhost");
    int n4 = 0, n6 = 0;
    for (struct addrinfo *p = res; p; p = p->ai_next) {
        if (p->ai_family == AF_INET && ((struct sockaddr_in *)p->ai_addr)->sin_port == htons(8080)) n4++;
        if (p->ai_family == AF_INET6 && ((struct sockaddr *)p->ai_addr)->sa_family == AF_INET6) n6++;
    }
    CHECK(n4 >= 1, "getaddrinfo IPv4 result with port");
    freeaddrinfo(res);
    CHECK(getaddrinfo("no-such-host.invalid", NULL, &hints, &res) == WSAHOST_NOT_FOUND, "unknown host error");
    char s6[64]; struct in6_addr x; inet_pton(AF_INET6, "fe80::1", &x); inet_ntop(AF_INET6, &x, s6, sizeof s6);
    CHECK(!strcmp(s6, "fe80::1"), "inet_ntop v6");
    CHECK(inet_addr("10.1.2.3") == htonl(0x0A010203), "inet_addr");
    /* Topic 368: WS2_32.dll manual PE EAT ordinal #151 (__WSAFDIsSet) parity */
    {
        HMODULE ws2 = GetModuleHandleA("ws2_32.dll");
        CHECK(ws2 != NULL, "ws2_32 handle");
        if (ws2) {
            IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)ws2;
            IMAGE_NT_HEADERS *nt = (IMAGE_NT_HEADERS *)((BYTE *)ws2 + dos->e_lfanew);
            IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)((BYTE *)ws2 +
                nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
            DWORD *funcs = (DWORD *)((BYTE *)ws2 + ed->AddressOfFunctions);
            CHECK(ed->Base == 1 && 151 - ed->Base < ed->NumberOfFunctions && funcs[151 - ed->Base] != 0,
                  "ws2_32 EAT #151 present (Base=%lu NumFuncs=%lu)", ed->Base, ed->NumberOfFunctions);
            FARPROC eat151 = (151 >= ed->Base && 151 - ed->Base < ed->NumberOfFunctions && funcs[151 - ed->Base])
                ? (FARPROC)((BYTE *)ws2 + funcs[151 - ed->Base]) : NULL;
            FARPROC gpa151 = GetProcAddress(ws2, MAKEINTRESOURCEA(151));
            FARPROC gpaname = GetProcAddress(ws2, "__WSAFDIsSet");
            CHECK(eat151 && eat151 == gpa151 && eat151 == gpaname, "ws2_32 #151 EAT == GetProcAddress");
            if (eat151) {
                typedef int (WINAPI *fdisset_t)(SOCKET, fd_set *);
                SOCKET ts = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                fd_set fds; FD_ZERO(&fds); FD_SET(ts, &fds);
                CHECK(((fdisset_t)eat151)(ts, &fds) != 0, "ws2_32 #151 __WSAFDIsSet call true");
                FD_ZERO(&fds);
                CHECK(((fdisset_t)eat151)(ts, &fds) == 0, "ws2_32 #151 __WSAFDIsSet call false");
                closesocket(ts);
            }
        }
    }
    printf("localhost: %d IPv4, %d IPv6 results\n", n4, n6);
    WSACleanup();
    printf("%s\n", ok ? "SOCKETS OK" : "SOCKETS FAIL");
    return !ok;
}
