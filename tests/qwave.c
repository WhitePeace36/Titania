/* qwave: qWAVE flows mark a socket's packets with the traffic type's DSCP value (src/qwave.cpp).
 * Checks the handle and flow rules and their error codes, and the IP traffic class the socket gets
 * (IP_TOS / IPV6_TCLASS read back through getsockopt) and gets back when it leaves its flow. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <qos2.h>
#include <stdio.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s (error %lu)\n", __LINE__, #c, GetLastError()); fails++; } } while (0)
#define FAILS_WITH(call, err) do { SetLastError(0xdeadbeef); BOOL r_ = (call); DWORD e_ = GetLastError(); \
    if (r_ || e_ != (DWORD)(err)) { printf("FAIL line %d: %s: %d, error %lu (want %lu)\n", __LINE__, #call, r_, e_, (DWORD)(err)); fails++; } } while (0)

static int tos(SOCKET s, int v6)
{
    int v = -1, l = sizeof v;
    if (getsockopt(s, v6 ? IPPROTO_IPV6 : IPPROTO_IP, v6 ? IPV6_TCLASS : IP_TOS, (char *)&v, &l)) return -1;
    return v;
}

int main(void)
{
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    QOS_VERSION ver = { 1, 0 }, bad = { 2, 0 };
    HANDLE q = NULL, q2 = NULL;

    /* QOSCreateHandle */
    FAILS_WITH(QOSCreateHandle(NULL, &q), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSCreateHandle(&ver, NULL), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSCreateHandle(&bad, &q), ERROR_INVALID_PARAMETER);
    CHECK(q == NULL);   /* untouched on failure */
    CHECK(QOSCreateHandle(&ver, &q) && q);
    CHECK(QOSCreateHandle(&ver, &q2) && q2 && q2 != q);

    SOCKET u = socket(AF_INET, SOCK_DGRAM, 0), u2 = socket(AF_INET, SOCK_DGRAM, 0), u6 = socket(AF_INET6, SOCK_DGRAM, 0);
    CHECK(u != INVALID_SOCKET && u2 != INVALID_SOCKET);
    struct sockaddr_in to = { AF_INET, htons(9), { { { 127, 0, 0, 1 } } } };
    QOS_FLOWID id = 0, id2 = 0;

    /* QOSAddSocketToFlow: wrong uses */
    FAILS_WITH(QOSAddSocketToFlow((HANDLE)(ULONG_PTR)0x1234, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSAddSocketToFlow(NULL, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSAddSocketToFlow((HANDLE)(ULONG_PTR)0x1234, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, NULL), ERROR_INVALID_HANDLE);   /* the handle first */
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, NULL), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, (QOS_TRAFFIC_TYPE)6, 0, &id), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, (QOS_TRAFFIC_TYPE)-1, 0, &id), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 1, &id), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSAddSocketToFlow(q, (SOCKET)0x7ff0, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), WSAENOTSOCK);
    id = 77;
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id), ERROR_NOT_FOUND);   /* no such flow */
    CHECK(id == 77);
    CHECK(tos(u, 0) == 0);   /* nothing changed by the failures */

    /* a new flow: Voice = DSCP 56 */
    id = 0;
    CHECK(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, QOS_NON_ADAPTIVE_FLOW, &id) && id != 0);
    CHECK(tos(u, 0) == 56 << 2);
    FAILS_WITH(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeVoice, 0, &id2), ERROR_ALREADY_EXISTS);   /* already in a flow */
    /* a second socket into the same flow; the flow's traffic type is fixed */
    id2 = id;
    FAILS_WITH(QOSAddSocketToFlow(q, u2, NULL, QOSTrafficTypeBackground, 0, &id2), ERROR_INVALID_PARAMETER);
    CHECK(QOSAddSocketToFlow(q, u2, NULL, QOSTrafficTypeVoice, 0, &id2) && id2 == id);
    CHECK(tos(u2, 0) == 56 << 2);
    /* flows belong to their handle */
    FAILS_WITH(QOSRemoveSocketFromFlow(q2, u, id, 0), ERROR_NOT_FOUND);

    /* QOSRemoveSocketFromFlow: wrong uses, then one socket (the old class comes back), then the whole flow */
    FAILS_WITH(QOSRemoveSocketFromFlow((HANDLE)(ULONG_PTR)0x1234, u, id, 0), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, id, 1), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, 0, 0, 0), ERROR_INVALID_PARAMETER);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, id + 100, 0), ERROR_NOT_FOUND);
    CHECK(QOSRemoveSocketFromFlow(q, u, id, 0));
    CHECK(tos(u, 0) == 0);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, id, 0), ERROR_NOT_FOUND);   /* twice */
    CHECK(QOSRemoveSocketFromFlow(q, 0, id, 0));
    CHECK(tos(u2, 0) == 0);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, 0, id, 0), ERROR_NOT_FOUND);

    /* a value the program set itself comes back; Background = DSCP 8; IPv6 uses the traffic class */
    int mine = 0x20;
    CHECK(!setsockopt(u, IPPROTO_IP, IP_TOS, (char *)&mine, sizeof mine) && tos(u, 0) == 0x20);
    id = 0;
    CHECK(QOSAddSocketToFlow(q, u, (SOCKADDR *)&to, QOSTrafficTypeBackground, 0, &id) && tos(u, 0) == 8 << 2);
    CHECK(QOSRemoveSocketFromFlow(q, u, 0, 0) && tos(u, 0) == 0x20);   /* FlowId 0: the socket's flow */
    if (u6 != INVALID_SOCKET) {
        id = 0;
        CHECK(QOSAddSocketToFlow(q, u6, NULL, QOSTrafficTypeAudioVideo, 0, &id) && tos(u6, 1) == 40 << 2);
    }

    /* QOSCloseHandle ends the handle's flows and the handle */
    CHECK(QOSCloseHandle(q));
    if (u6 != INVALID_SOCKET) CHECK(tos(u6, 1) == 0);
    FAILS_WITH(QOSCloseHandle(q), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSCloseHandle(NULL), ERROR_INVALID_HANDLE);
    id = 0;
    FAILS_WITH(QOSAddSocketToFlow(q, u, NULL, QOSTrafficTypeVoice, 0, &id), ERROR_INVALID_HANDLE);
    FAILS_WITH(QOSRemoveSocketFromFlow(q, u, 0, 0), ERROR_INVALID_HANDLE);
    CHECK(QOSCloseHandle(q2));
    /* a closed handle never names a later one (review 117 L9: the handle was the heap pointer, and a new handle
     * allocated at the freed address answered to the closed one) */
    for (int i = 0; i < 8; i++) {
        HANDLE n = NULL;
        CHECK(QOSCreateHandle(&ver, &n) && n && n != q && n != q2);
        FAILS_WITH(QOSCloseHandle(q), ERROR_INVALID_HANDLE);
        CHECK(QOSCloseHandle(n));
    }

    /* a flow's member is the socket, not its SOCKET value (review 117 L8): after closesocket a new socket with the
     * same value is not in the flow (bug: ERROR_ALREADY_EXISTS; the flow's end set the stale TOS on it) */
    {
        HANDLE h = NULL;
        CHECK(QOSCreateHandle(&ver, &h));
        SOCKET a = socket(AF_INET, SOCK_DGRAM, 0);
        id = 0;
        CHECK(QOSAddSocketToFlow(h, a, NULL, QOSTrafficTypeVoice, 0, &id) && tos(a, 0) == 56 << 2);
        QOS_FLOWID first = id;
        closesocket(a);
        FAILS_WITH(QOSRemoveSocketFromFlow(h, a, first, 0), ERROR_NOT_FOUND);   /* closing it ended its membership */
        SOCKET b = INVALID_SOCKET, extra[64]; int ne = 0;
        for (; ne < 64; ne++) {   /* the value comes back (Titania reuses it at once; Windows may take longer) */
            SOCKET t = socket(AF_INET, SOCK_DGRAM, 0);
            if (t == a) { b = t; break; }
            extra[ne] = t;
        }
        if (b != INVALID_SOCKET) {
            CHECK(tos(b, 0) == 0);
            FAILS_WITH(QOSRemoveSocketFromFlow(h, b, first, 0), ERROR_NOT_FOUND);   /* not the member */
            id = 0;
            CHECK(QOSAddSocketToFlow(h, b, NULL, QOSTrafficTypeBackground, 0, &id) && id != first && tos(b, 0) == 8 << 2);
            CHECK(QOSRemoveSocketFromFlow(h, 0, first, 0));   /* the old flow's end leaves b alone */
            CHECK(tos(b, 0) == 8 << 2);
            closesocket(b);
        }
        for (int i = 0; i < ne; i++) closesocket(extra[i]);
        CHECK(QOSCloseHandle(h));
    }
    /* QOSSetFlow (traffic type, DSCP value), QOSEnumerateFlows, the unsupported rest (review 117 L11: not exported,
     * a program that imports them did not load) */
    {
        HANDLE h = NULL;
        CHECK(QOSCreateHandle(&ver, &h));
        SOCKET a = socket(AF_INET, SOCK_DGRAM, 0);
        id = 0;
        CHECK(QOSAddSocketToFlow(h, a, NULL, QOSTrafficTypeBestEffort, 0, &id) && tos(a, 0) == 0);
        DWORD v = QOSTrafficTypeVoice;
        CHECK(QOSSetFlow(h, id, QOSSetTrafficType, sizeof v, &v, 0, NULL) && tos(a, 0) == 56 << 2);
        v = 46;
        CHECK(QOSSetFlow(h, id, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL) && tos(a, 0) == 46 << 2);
        v = 64;
        FAILS_WITH(QOSSetFlow(h, id, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL), ERROR_INVALID_PARAMETER);
        FAILS_WITH(QOSSetFlow(h, id, QOSSetOutgoingDSCPValue, 2, &v, 0, NULL), ERROR_INVALID_PARAMETER);
        FAILS_WITH(QOSSetFlow(h, id + 50, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL), ERROR_NOT_FOUND);
        FAILS_WITH(QOSSetFlow((HANDLE)(ULONG_PTR)0x1234, id, QOSSetOutgoingDSCPValue, sizeof v, &v, 0, NULL), ERROR_INVALID_HANDLE);
        QOS_FLOWRATE_OUTGOING rate = { 0 };
        FAILS_WITH(QOSSetFlow(h, id, QOSSetOutgoingRate, sizeof rate, &rate, 0, NULL), ERROR_NOT_SUPPORTED);
        ULONG sz = 0;
        FAILS_WITH(QOSEnumerateFlows(h, &sz, NULL), ERROR_INSUFFICIENT_BUFFER);
        CHECK(sz == sizeof(QOS_FLOWID));
        QOS_FLOWID ids[4] = { 0 };
        sz = sizeof ids;
        CHECK(QOSEnumerateFlows(h, &sz, ids) && sz == sizeof(QOS_FLOWID) && ids[0] == id);
        ULONG qs = sizeof v;
        FAILS_WITH(QOSQueryFlow(h, id, QOSQueryOutgoingRate, &qs, &v, 0, NULL), ERROR_NOT_SUPPORTED);
        FAILS_WITH(QOSNotifyFlow(h, id, QOSNotifyAvailable, &qs, &v, 0, NULL), ERROR_NOT_SUPPORTED);
        struct sockaddr_in to2 = { AF_INET, htons(9), { { { 127, 0, 0, 1 } } } };
        FAILS_WITH(QOSStartTrackingClient(h, (SOCKADDR *)&to2, 0), ERROR_NOT_SUPPORTED);
        FAILS_WITH(QOSStopTrackingClient(h, (SOCKADDR *)&to2, 0), ERROR_NOT_SUPPORTED);
        OVERLAPPED ov = { 0 };
        FAILS_WITH(QOSCancel(h, &ov), ERROR_NOT_FOUND);
        FAILS_WITH(QOSCancel((HANDLE)(ULONG_PTR)0x1234, &ov), ERROR_INVALID_HANDLE);
        CHECK(QOSCloseHandle(h) && tos(a, 0) == 0);
        closesocket(a);
    }
    /* a dual-stack IPv6 socket marks its IPv4-mapped packets too: IP_TOS as well as IPV6_TCLASS (review 117 L12) */
    {
        SOCKET d = socket(AF_INET6, SOCK_DGRAM, 0);
        if (d != INVALID_SOCKET) {
            int off = 0;
            setsockopt(d, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&off, sizeof off);
            HANDLE h = NULL;
            CHECK(QOSCreateHandle(&ver, &h));
            id = 0;
            CHECK(QOSAddSocketToFlow(h, d, NULL, QOSTrafficTypeVoice, 0, &id) && tos(d, 1) == 56 << 2);
            CHECK(tos(d, 0) == 56 << 2);
            CHECK(QOSCloseHandle(h) && tos(d, 1) == 0 && tos(d, 0) == 0);
            closesocket(d);
        }
    }

    closesocket(u); closesocket(u2); if (u6 != INVALID_SOCKET) closesocket(u6);
    WSACleanup();
    if (!fails) printf("QWAVE OK\n");
    return fails;
}
