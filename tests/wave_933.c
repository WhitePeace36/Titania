/* Wave 933 regression test: ws2_32 Win11 10.0.26100 parity for getsockopt, setsockopt, WSAIoctl, ioctlsocket. */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <mstcpip.h>
#include <stdio.h>
#include <string.h>

#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#ifndef SO_UPDATE_CONNECT_CONTEXT
#define SO_UPDATE_CONNECT_CONTEXT 0x7010
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { fprintf(stderr, "FAIL line %d: %s (wsa=%d)\n", __LINE__, #c, WSAGetLastError()); fails++; } } while (0)

int main(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0);

    SOCKET tcp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET udp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(tcp != INVALID_SOCKET && udp != INVALID_SOCKET);

    char *unmapped = (char *)VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(unmapped != NULL);

    char buf[64];
    int len;
    DWORD cb;

    /* 1. getsockopt: null0 -> WSAEFAULT before option dispatch; kernel errors zero *len; mswsock errors preserve *len */
    len = 0;
    CHECK(getsockopt(tcp, SOL_SOCKET, 0x0000, NULL, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len == 0);
    len = 64;
    CHECK(getsockopt(tcp, SOL_SOCKET, 0x0000, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT && len == 0);
    len = 64;
    CHECK(getsockopt(udp, SOL_SOCKET, 0x0000, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && len == 0);
    len = 64;
    CHECK(getsockopt(udp, SOL_SOCKET, SO_KEEPALIVE, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT && len == 64);
    len = 64;
    CHECK(getsockopt(tcp, SOL_SOCKET, SO_BROADCAST, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT && len == 64);
    len = 1;
    CHECK(getsockopt(tcp, SOL_SOCKET, SO_SNDBUF, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len == 1);
    len = 1;
    CHECK(getsockopt(tcp, IPPROTO_TCP, TCP_KEEPALIVE, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len == 0);

    /* 2. SO_PROTOCOL_INFOA writes required size even on NULL/0; SO_PROTOCOL_INFOW leaves *len untouched on short buffer */
    len = 0;
    CHECK(getsockopt(tcp, SOL_SOCKET, SO_PROTOCOL_INFOA, NULL, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len == (int)sizeof(WSAPROTOCOL_INFOA));
    len = 64;
    CHECK(getsockopt(tcp, SOL_SOCKET, SO_PROTOCOL_INFOW, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len == 64);

    /* 3. setsockopt: unmapped probe before unknown/level errors, except mswsock pre-probe type/RO checks */
    CHECK(setsockopt(tcp, SOL_SOCKET, 0x0000, unmapped, 4) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(setsockopt(udp, SOL_SOCKET, SO_KEEPALIVE, unmapped, 4) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    CHECK(setsockopt(tcp, SOL_SOCKET, SO_BROADCAST, unmapped, 4) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    CHECK(setsockopt(tcp, SOL_SOCKET, SO_PROTOCOL_INFOA, unmapped, 4) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    CHECK(setsockopt(tcp, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN);
    CHECK(setsockopt(tcp, SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, unmapped, 4) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);

    /* 4. SOL_SOCKET modern/legacy options & read-only parity */
    buf[0] = 0;
    CHECK(setsockopt(udp, SOL_SOCKET, SO_GROUP_ID, buf, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(setsockopt(tcp, SOL_SOCKET, SO_GROUP_ID, buf, 1) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT);
    CHECK(setsockopt(tcp, SOL_SOCKET, SO_GROUP_PRIORITY, buf, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    len = 64;
    CHECK(getsockopt(tcp, SOL_SOCKET, 0x7000, buf, &len) == 0 && len == 0);
    CHECK(setsockopt(tcp, SOL_SOCKET, 0x7000, buf, 1) == 0);
    CHECK(setsockopt(udp, SOL_SOCKET, 0x7000, buf, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    len = 64;
    CHECK(getsockopt(tcp, SOL_SOCKET, 0x3005 /* SO_RANDOMIZE_PORT */, buf, &len) == 0 && len == 4);
    len = 64;
    CHECK(getsockopt(udp, SOL_SOCKET, 0x3005 /* SO_RANDOMIZE_PORT */, buf, &len) == 0 && len == 1);

    /* 5. IPPROTO_TCP / IPPROTO_UDP / IPPROTO_IP / IPPROTO_IPV6 parity */
    len = 64;
    CHECK(getsockopt(udp, IPPROTO_TCP, TCP_NODELAY, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && len == 0);
    len = 64;
    CHECK(getsockopt(tcp, IPPROTO_UDP, 1, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && len == 0);
    len = 64;
    CHECK(getsockopt(udp, IPPROTO_UDP, 0, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && len == 0);
    len = 64;
    CHECK(getsockopt(tcp, IPPROTO_TCP, 4 /* TCP_MAXSEG */, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT && len == 0);
    len = 64;
    CHECK(getsockopt(tcp, IPPROTO_TCP, 19 /* TCP_ICMP_ERROR_INFO */, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && len == 0);
    len = 1;
    CHECK(getsockopt(tcp, IPPROTO_TCP, 19, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len == 0);
    buf[0] = 0;
    CHECK(setsockopt(tcp, IPPROTO_IP, IP_OPTIONS, buf, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL);
    CHECK(setsockopt(tcp, IPPROTO_IP, IP_TTL, buf, 1) == 0);
    len = 1;
    CHECK(getsockopt(tcp, IPPROTO_IP, IP_DONTFRAGMENT, buf, &len) == 0 && len == 1);
    len = 64;
    CHECK(getsockopt(udp, IPPROTO_IPV6, IPV6_UNICAST_HOPS, buf, &len) == 0 && len == 4);
    len = 1;
    CHECK(getsockopt(tcp, IPPROTO_IPV6, IPV6_V6ONLY, buf, &len) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && len == 0);
    CHECK(setsockopt(tcp, IPPROTO_IPV6, IPV6_V6ONLY, buf, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);
    CHECK(setsockopt(udp, IPPROTO_IPV6, IPV6_V6ONLY, buf, 1) == 0);

    /* 6. WSAIoctl parity: retlen preservation, SIO_UDP_CONNRESET on TCP, SIO_KEEPALIVE_VALS on UDP, SIO_ADDRESS_LIST_QUERY < 8 */
    cb = 0xdeadbeef;
    CHECK(WSAIoctl(tcp, FIONBIO, NULL, 0, NULL, 0, &cb, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && cb == 0xdeadbeef);
    cb = 0xdeadbeef;
    CHECK(WSAIoctl(tcp, SIO_GET_EXTENSION_FUNCTION_POINTER, buf, 4, buf + 4, 4, &cb, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT && cb == 0xdeadbeef);
    memset(buf, 0, 8);
    cb = 0xdeadbeef;
    CHECK(WSAIoctl(tcp, SIO_UDP_CONNRESET, buf, 4, buf + 4, 4, &cb, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && cb == 0xdeadbeef);
    cb = 0xdeadbeef;
    CHECK(WSAIoctl(udp, SIO_UDP_CONNRESET, buf, 4, buf + 4, 4, &cb, NULL, NULL) == 0 && WSAGetLastError() == 0 && cb == 0xdeadbeef);
    cb = 0xdeadbeef;
    CHECK(WSAIoctl(udp, SIO_KEEPALIVE_VALS, NULL, 0, NULL, 0, &cb, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP && cb == 0);
    cb = 0xdeadbeef;
    CHECK(WSAIoctl(tcp, SIO_ADDRESS_LIST_QUERY, buf, 4, buf + 4, 4, &cb, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL && cb == 0);
    /* FIONREAD has no IOC_IN: must not dereference unmapped input buffer */
    ULONG avail = 0xdeadbeef;
    cb = 0;
    CHECK(WSAIoctl(tcp, FIONREAD, unmapped, 4, &avail, sizeof avail, &cb, NULL, NULL) == 0 && cb == 4 && avail == 0);

    /* 7. ioctlsocket parity: clears WSAGetLastError on success; unknown cmd -> WSAEOPNOTSUPP */
    u_long arg = 0;
    WSASetLastError(0x55aa1234);
    CHECK(ioctlsocket(tcp, FIONREAD, &arg) == 0 && WSAGetLastError() == 0);
    WSASetLastError(0x55aa1234);
    CHECK(ioctlsocket(udp, FIONBIO, &arg) == 0 && WSAGetLastError() == 0);
    CHECK(ioctlsocket(tcp, (LONG)0xdeadbeef, &arg) == SOCKET_ERROR && WSAGetLastError() == WSAEOPNOTSUPP);
    CHECK(ioctlsocket(tcp, (LONG)0xdeadbeef, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT);

    VirtualFree(unmapped, 0, MEM_RELEASE);
    closesocket(udp);
    closesocket(tcp);
    WSACleanup();

    if (fails) {
        fprintf(stderr, "WAVE_933 FAIL (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_933 OK\n");
    return 0;
}
