/* Wave 1047: Age of Empires III DE (BattleServer.exe, AoE3DE_s.exe)
 *   A UDP socket without SO_BROADCAST connects to 255.255.255.255 and sends to it (Windows; Wine sock.c test_broadcast);
 *   SO_BROADCAST still reads back 0 and an explicit sendto/WSASendTo a broadcast address still fails WSAEACCES.
 *   Linux refused the connect with EACCES: BattleServer.exe ended in __fastfail (0xc0000409).
 *   GetBestInterface(255.255.255.255) finds the interface (its scratch UDP connect needs SO_BROADCAST on Linux too).
 *   An anti-tamper ring of 9 #UD sites under TITANIA_DEBUG: each site is logged a few times, then counted
 *   (bug: the per-thread repeat filter knew one site, 273,475 full logs in 16 s). "ud": only the ring.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <string.h>

static int g_fail;
#define CHECK(cond, fmt, ...) do { if (!(cond)) { fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); g_fail++; } } while (0)

static struct sockaddr_in bcast_addr(USHORT port)
{
    struct sockaddr_in a = { 0 };
    a.sin_family = AF_INET; a.sin_port = htons(port); a.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    return a;
}
static int get_bcast(SOCKET s)
{
    int v = 7, len = sizeof v;
    if (getsockopt(s, SOL_SOCKET, SO_BROADCAST, (char *)&v, &len)) return -1;
    return v;
}
static void set_bcast(SOCKET s, int v) { CHECK(!setsockopt(s, SOL_SOCKET, SO_BROADCAST, (char *)&v, sizeof v), "set SO_BROADCAST %d: %d", v, WSAGetLastError()); }
static int sendto_bcast(SOCKET s, USHORT port)
{
    struct sockaddr_in b = bcast_addr(port);
    return sendto(s, "test", 4, 0, (struct sockaddr *)&b, sizeof b);
}
/* explicit broadcast destination without SO_BROADCAST: sendto, WSASendTo, overlapped WSASendTo all WSAEACCES */
static void sends_denied(SOCKET s, const char *when)
{
    struct sockaddr_in b = bcast_addr(9);
    WSASetLastError(0);
    CHECK(sendto_bcast(s, 9) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES, "%s: sendto %d", when, WSAGetLastError());
    WSABUF wb = { 4, (char *)"test" }; DWORD sent = 77;
    WSASetLastError(0);
    CHECK(WSASendTo(s, &wb, 1, &sent, 0, (struct sockaddr *)&b, sizeof b, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES,
          "%s: WSASendTo %d", when, WSAGetLastError());
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent();
    WSASetLastError(0);
    CHECK(WSASendTo(s, &wb, 1, &sent, 0, (struct sockaddr *)&b, sizeof b, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES,
          "%s: overlapped WSASendTo %d", when, WSAGetLastError());
    WSACloseEvent(ov.hEvent);
}
/* connected sends to the broadcast peer: send, WSASend, overlapped WSASend */
static void sends_ok(SOCKET s, const char *when)
{
    CHECK(send(s, "test", 4, 0) == 4, "%s: send %d", when, WSAGetLastError());
    WSABUF wb = { 4, (char *)"test" }; DWORD sent = 0;
    CHECK(!WSASend(s, &wb, 1, &sent, 0, NULL, NULL) && sent == 4, "%s: WSASend %d sent %lu", when, WSAGetLastError(), sent);
    WSAOVERLAPPED ov = { 0 }; ov.hEvent = WSACreateEvent(); DWORD fl = 0; sent = 0;
    int rc = WSASend(s, &wb, 1, NULL, 0, &ov, NULL);
    CHECK((!rc || WSAGetLastError() == WSA_IO_PENDING) && WSAGetOverlappedResult(s, &ov, &sent, TRUE, &fl) && sent == 4,
          "%s: overlapped WSASend %d sent %lu", when, WSAGetLastError(), sent);
    WSACloseEvent(ov.hEvent);
}
static void test_broadcast(void)
{
    struct sockaddr_in b = bcast_addr(9), zero = { 0 };
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "socket %d", WSAGetLastError());
    CHECK(get_bcast(s) == 0, "default SO_BROADCAST %d", get_bcast(s));
    CHECK(sendto_bcast(s, 9) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES, "unconnected sendto %d", WSAGetLastError());
    int rc = connect(s, (struct sockaddr *)&b, sizeof b);
    if (rc && WSAGetLastError() == WSAENETUNREACH) {   /* no IPv4 route at all (network namespace without one): nothing to test */
        printf("broadcast: no IPv4 route, skipped\n");
        closesocket(s);
        return;
    }
    CHECK(!rc, "connect 255.255.255.255 without SO_BROADCAST: %d", WSAGetLastError());
    CHECK(get_bcast(s) == 0, "SO_BROADCAST after connect %d", get_bcast(s));
    sends_ok(s, "connected");
    sends_denied(s, "connected");
    OVERLAPPED wov = { 0 }; DWORD wn = 0;
    wov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BOOL wok = WriteFile((HANDLE)s, "test", 4, NULL, &wov) || GetLastError() == ERROR_IO_PENDING;
    CHECK(wok && GetOverlappedResult((HANDLE)s, &wov, &wn, TRUE) && wn == 4, "WriteFile %lu written %lu", GetLastError(), wn);
    CloseHandle(wov.hEvent);

    /* the program's SO_BROADCAST opens explicit broadcast destinations, and closes them again */
    set_bcast(s, 1);
    CHECK(get_bcast(s) == 1, "SO_BROADCAST set %d", get_bcast(s));
    CHECK(sendto_bcast(s, 9) == 4, "sendto with SO_BROADCAST %d", WSAGetLastError());
    set_bcast(s, 0);
    CHECK(get_bcast(s) == 0, "SO_BROADCAST cleared %d", get_bcast(s));
    sends_ok(s, "cleared");
    sends_denied(s, "cleared");

    /* a broadcast peer for another one */
    struct sockaddr_in b2 = bcast_addr(13);
    CHECK(!connect(s, (struct sockaddr *)&b2, sizeof b2), "reconnect broadcast %d", WSAGetLastError());
    sends_ok(s, "reconnected");
    sends_denied(s, "reconnected");

    /* disconnected: nothing reaches a broadcast address without SO_BROADCAST */
    CHECK(!connect(s, (struct sockaddr *)&zero, sizeof zero), "AF_UNSPEC disconnect %d", WSAGetLastError());
    CHECK(get_bcast(s) == 0, "SO_BROADCAST after disconnect %d", get_bcast(s));
    CHECK(sendto_bcast(s, 9) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES, "disconnected sendto %d", WSAGetLastError());
    /* a unicast peer: the broadcast permission of the old one is gone */
    struct sockaddr_in lo = { 0 }; lo.sin_family = AF_INET; lo.sin_port = htons(9); lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(!connect(s, (struct sockaddr *)&b, sizeof b), "connect broadcast again %d", WSAGetLastError());
    CHECK(!connect(s, (struct sockaddr *)&lo, sizeof lo), "connect loopback %d", WSAGetLastError());
    CHECK(sendto_bcast(s, 9) == SOCKET_ERROR && WSAGetLastError() == WSAEACCES, "unicast peer, sendto %d", WSAGetLastError());
    CHECK(get_bcast(s) == 0, "SO_BROADCAST unicast peer %d", get_bcast(s));
    closesocket(s);

    /* connected with SO_BROADCAST set, then cleared: the broadcast peer stays reachable */
    s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    set_bcast(s, 1);
    CHECK(!connect(s, (struct sockaddr *)&b, sizeof b), "connect with SO_BROADCAST %d", WSAGetLastError());
    CHECK(get_bcast(s) == 1, "SO_BROADCAST kept %d", get_bcast(s));
    set_bcast(s, 0);
    sends_ok(s, "set then cleared");
    sends_denied(s, "set then cleared");
    closesocket(s);

    /* misuse: SO_BROADCAST is a datagram option */
    SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int one = 1;
    CHECK(setsockopt(t, SOL_SOCKET, SO_BROADCAST, (char *)&one, sizeof one) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT, "TCP set %d", WSAGetLastError());
    closesocket(t);
    CHECK(getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_BROADCAST, (char *)&one, &(int){ sizeof one }) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "invalid socket %d", WSAGetLastError());

    DWORD idx = 0;
    CHECK(GetBestInterface(htonl(INADDR_BROADCAST), &idx) == NO_ERROR && idx, "GetBestInterface(255.255.255.255) idx %lu", idx);
}

/* ------------------------------------------------------------------ #UD ring */
enum { UD_SITES = 9, UD_ROUNDS = 200 };
static BYTE *ud_code;
static volatile LONG ud_hits;
static LONG CALLBACK ud_veh(EXCEPTION_POINTERS *ep)
{
    BYTE *pc = (BYTE *)ep->ExceptionRecord->ExceptionAddress;
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ILLEGAL_INSTRUCTION || pc < ud_code || pc >= ud_code + 2 * UD_SITES) return EXCEPTION_CONTINUE_SEARCH;
    InterlockedIncrement(&ud_hits);
#ifdef _WIN64
    ep->ContextRecord->Rip += 2;
#else
    ep->ContextRecord->Eip += 2;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static void test_ud_ring(void)
{
    ud_code = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE);
    CHECK(ud_code != NULL, "VirtualAlloc %lu", GetLastError());
    if (!ud_code) return;
    for (int i = 0; i < UD_SITES; i++) { ud_code[2 * i] = 0x0F; ud_code[2 * i + 1] = 0x0B; }   /* ud2 */
    ud_code[2 * UD_SITES] = 0xC3;                                                              /* ret */
    void *h = AddVectoredExceptionHandler(1, ud_veh);
    ULONGLONG t0 = GetTickCount64();
    for (int r = 0; r < UD_ROUNDS; r++) ((void (*)(void))ud_code)();
    ULONGLONG ms = GetTickCount64() - t0;
    RemoveVectoredExceptionHandler(h);
    CHECK(ud_hits == UD_SITES * UD_ROUNDS, "#UD hits %ld", ud_hits);
    CHECK(ms < 30000, "#UD ring took %llu ms", ms);
    VirtualFree(ud_code, 0, MEM_RELEASE);
}

int main(int argc, char **argv)
{
    if (argc > 1 && !strcmp(argv[1], "ud")) {
        test_ud_ring();
        if (!g_fail) printf("WAVE_1047 UD OK\n");
        return g_fail != 0;
    }
    WSADATA wd;
    CHECK(!WSAStartup(MAKEWORD(2, 2), &wd), "WSAStartup");
    test_broadcast();
    WSACleanup();
    test_ud_ring();
    if (!g_fail) printf("WAVE_1047 OK\n");
    else printf("WAVE_1047 FAILED %d\n", g_fail);
    return g_fail != 0;
}
