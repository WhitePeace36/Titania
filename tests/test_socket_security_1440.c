/*
 * Wave 1440, CLR-3: the IPsec calls for sockets (fwpuclnt.dll) took everything: unknown protocols and flags, settings that are
 * too short, a socket that is connected already, no socket at all. The answers are those of Windows 11 26100 (q1440.sock.*).
 */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fails++; } } while (0)

int main(void)
{
    WSADATA wd;
    WSAStartup(0x202, &wd);
    HMODULE m = LoadLibraryA("fwpuclnt.dll");
    int (WINAPI *set)(SOCKET, const void *, ULONG, void *, void *) = (void *)GetProcAddress(m, "WSASetSocketSecurity");
    int (WINAPI *name)(SOCKET, const void *, ULONG, void *, void *) = (void *)GetProcAddress(m, "WSASetSocketPeerTargetName");
    int (WINAPI *query)(SOCKET, const void *, ULONG, void *, ULONG *, void *, void *) = (void *)GetProcAddress(m, "WSAQuerySocketSecurity");
    int (WINAPI *impersonate)(SOCKET, const void *, ULONG) = (void *)GetProcAddress(m, "WSAImpersonateSocketPeer");
    enum { DEFAULT, IPSEC, IPSEC2 };
    /* the error for a stream socket before connect, a connected one, a datagram socket */
    static const struct { ULONG protocol, flags, length; int e[3]; } t[] = {
        { DEFAULT, 0, 8, { 0, WSAEISCONN, 0 } }, { DEFAULT, 1 /* GUARANTEE_ENCRYPTION */, 24, { 0, WSAEISCONN, 0 } }, { DEFAULT, 2 /* ALLOW_INSECURE */, 24, { 0, WSAEISCONN, 0 } },
        { IPSEC, 0, 24, { WSAEMSGSIZE, WSAEISCONN, WSAEMSGSIZE } }, { IPSEC, 1, 24, { WSAEMSGSIZE, WSAEISCONN, WSAEMSGSIZE } }, { IPSEC2, 0, 24, { WSAEMSGSIZE, WSAEISCONN, WSAEMSGSIZE } },
        { IPSEC, 1, 88, { WSAEOPNOTSUPP, WSAEISCONN, WSAEOPNOTSUPP } },   /* (not recorded: there is no IPsec, docs/UNSUPPORTED.md) */
        { 99, 0, 24, { WSAEINVAL, WSAEINVAL, WSAEINVAL } }, { DEFAULT, 0x80, 24, { WSAEINVAL, WSAEINVAL, WSAEINVAL } }, { DEFAULT, 0, 4, { WSAEMSGSIZE, WSAEMSGSIZE, WSAEMSGSIZE } } };
    static const int peer_name[] = { WSAEINVAL, WSAEISCONN, 0 };
    struct { ULONG protocol; struct { short family; char data[126]; } peer; ULONG length; WCHAR text[8]; } target = { 0, { AF_INET, "" }, 5, L"peer" };
    struct { ULONG protocol, flags; UINT64 application, machine; } info;
    ULONG settings[22];
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(l, (struct sockaddr *)&a, sizeof a) && !listen(l, 64) && !getsockname(l, (struct sockaddr *)&a, &al), "listen");
    #define FAILS(call, want, ...) do { WSASetLastError(0); int r = call, e = WSAGetLastError(); CHECK(r == ((want) ? SOCKET_ERROR : 0) && e == (want), __VA_ARGS__); } while (0)
    for (int k = 0; k < 3; k++) {
        SOCKET s = INVALID_SOCKET;
        for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
            if (s != INVALID_SOCKET) closesocket(s);
            s = socket(AF_INET, k == 2 ? SOCK_DGRAM : SOCK_STREAM, 0);
            if (k == 1) CHECK(!connect(s, (struct sockaddr *)&a, sizeof a), "connect: %d", WSAGetLastError());
            memset(settings, 0, sizeof settings);
            settings[0] = t[i].protocol;
            settings[1] = t[i].flags;
            FAILS(set(s, settings, t[i].length, NULL, NULL), t[i].e[k], "kind %d, protocol %lu, flags %#lx, %lu bytes: %d, error %d", k, t[i].protocol, t[i].flags, t[i].length, r, e);
        }
        FAILS(set(s, NULL, 0, NULL, NULL), t[0].e[k], "kind %d, NULL: %d, error %d", k, r, e);
        FAILS(name(s, &target, sizeof target, NULL, NULL), peer_name[k], "kind %d, the peer's name: %d, error %d", k, r, e);
        FAILS(impersonate(s, NULL, 0), WSAEINVAL, "kind %d, impersonate: %d, error %d", k, r, e);
        ULONG len = 0;
        FAILS(query(s, NULL, 0, &info, &len, NULL, NULL), WSAEMSGSIZE, "kind %d, query with 0 bytes: %d, error %d", k, r, e);
        CHECK(len == (k == 2 ? 0 : 24), "kind %d, query with 0 bytes: length %lu", k, len);
        len = sizeof info;
        memset(&info, 0xAA, sizeof info);
        FAILS(query(s, NULL, 0, &info, &len, NULL, NULL), k == 2 ? WSAEMSGSIZE : 0, "kind %d, query: %d, error %d", k, r, e);
        CHECK(k == 2 ? !len : len == 24 && !info.flags && !info.application && !info.machine, "kind %d: a socket without security has flags %#lx, length %lu", k, info.flags, len);
        FAILS(set(s, (void *)16, 24, NULL, NULL), WSAEFAULT, "settings that cannot be read: %d, error %d", r, e);
        closesocket(s);
        FAILS(set(s, NULL, 0, NULL, NULL), WSAENOTSOCK, "a closed socket: %d, error %d", r, e);
        FAILS(name(s, &target, sizeof target, NULL, NULL), WSAENOTSOCK, "a closed socket, the peer's name: %d, error %d", r, e);
    }
    if (!fails) printf("TEST_SOCKET_SECURITY_1440 OK\n");
    return fails != 0;
}
