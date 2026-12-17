/* Wave 1070: live Windows 11 10.0.26100 oracle, libevent regress (iocp/listener, iocp/bufferevent, iocp/http)
 *   libevent's IOCP listener sets SO_UPDATE_ACCEPT_CONTEXT on the fresh accept socket before AcceptEx; Windows still
 *   takes the socket for AcceptEx (bug: the option marked it connected, every AcceptEx failed with WSAEINVAL and
 *   libevent retried with a new socket each time until WSAEMFILE: 7 tests hung).
 *   After the accept, SO_UPDATE_ACCEPT_CONTEXT succeeds and the socket knows its peer; a short optlen is WSAEFAULT;
 *   AcceptEx on the now-connected socket is WSAEINVAL.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

/* One libevent-style round: update context on the fresh socket, AcceptEx through a port, connect, complete. */
static void accept_round(SOCKET l, HANDLE port, const struct sockaddr_in *la, int round)
{
    SOCKET as = socket(AF_INET, SOCK_STREAM, 0), c = socket(AF_INET, SOCK_STREAM, 0);
    char buf[2 * (sizeof(struct sockaddr_storage) + 16)];
    OVERLAPPED ov; DWORD n = 0;
    memset(&ov, 0, sizeof ov);
    CHECK(setsockopt(as, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l) == 0, "round %d: fresh update: %d", round, WSAGetLastError());
    CHECK(CreateIoCompletionPort((HANDLE)as, port, 7, 0) == port, "round %d: associate", round);
    BOOL ok = AcceptEx(l, as, buf, 0, sizeof buf / 2, sizeof buf / 2, &n, &ov);
    int err = ok ? 0 : WSAGetLastError();
    CHECK(ok || err == ERROR_IO_PENDING, "round %d: AcceptEx after a fresh update: %d", round, err);
    CHECK(!connect(c, (const struct sockaddr *)la, sizeof *la), "round %d: connect: %d", round, WSAGetLastError());
    if (ok || err == ERROR_IO_PENDING) {
        DWORD bytes; ULONG_PTR key; LPOVERLAPPED got = NULL;
        CHECK(GetQueuedCompletionStatus(port, &bytes, &key, &got, 5000) && got == &ov && key == 7, "round %d: completion: %lu", round, GetLastError());
    }
    CHECK(setsockopt(as, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, sizeof l) == 0, "round %d: update after accept: %d", round, WSAGetLastError());
    struct sockaddr_in peer, mine; int pl = sizeof peer, ml = sizeof mine;
    CHECK(!getpeername(as, (struct sockaddr *)&peer, &pl) && !getsockname(c, (struct sockaddr *)&mine, &ml) &&
          peer.sin_port == mine.sin_port, "round %d: getpeername: %d", round, WSAGetLastError());
    CHECK(send(c, "x", 1, 0) == 1 && recv(as, buf, 1, 0) == 1 && buf[0] == 'x', "round %d: data: %d", round, WSAGetLastError());
    /* misuse: a short optlen, AcceptEx on a connected socket */
    CHECK(setsockopt(as, SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&l, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT, "round %d: short optlen: %d", round, WSAGetLastError());
    memset(&ov, 0, sizeof ov);
    CHECK(!AcceptEx(l, as, buf, 0, sizeof buf / 2, sizeof buf / 2, &n, &ov) && WSAGetLastError() == WSAEINVAL, "round %d: AcceptEx on a connected socket: %d", round, WSAGetLastError());
    closesocket(c); closesocket(as);
}

int main(void)
{
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    SOCKET l = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in la; int len = sizeof la;
    memset(&la, 0, sizeof la);
    la.sin_family = AF_INET; la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!bind(l, (struct sockaddr *)&la, sizeof la) && !listen(l, 16) && !getsockname(l, (struct sockaddr *)&la, &len), "listener: %d", WSAGetLastError());
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(CreateIoCompletionPort((HANDLE)l, port, 1, 0) == port, "listener port");
    for (int i = 0; i < 3; i++) accept_round(l, port, &la, i);
    closesocket(l); CloseHandle(port);
    WSACleanup();
    if (!g_fail) printf("WAVE_1070 OK\n");
    else printf("WAVE_1070 FAILED %d\n", g_fail);
    return g_fail != 0;
}
