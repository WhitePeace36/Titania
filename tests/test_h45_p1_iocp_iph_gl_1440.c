/*
 * Regression tests for Hunt 45 P1 (H45-PRF-01, H45-DSE-03 ws2_32_ext, H45-NFI-11, H45-MA-09 opengl):
 *   1. ProcessSocketNotifications (SN_LEVEL|SN_PERSISTENT) + IOCP per-port dirty/queued tracking:
 *      - Unrelated IOCP port dequeues work with zero interference while PSN port has many level sockets.
 *      - Persistent level re-firing on partial drain vs quiet on full drain vs EPOLLET re-wake on new data.
 *      - Shared completion_key collision handling across multiple sockets + re-ENABLE key change + REMOVE.
 *      - WSAEventSelect readability/writability delivery (EINTR-safe poll).
 *   2. iphlpapi ICMP safety:
 *      - Icmp6ParseReplies / IcmpParseReplies fault-safe probing (unmapped/RO -> ERROR_NOACCESS, no SIGSEGV).
 *      - Icmp6SendEcho2 / IcmpSendEcho bad src/dst/req rejection without SIGSEGV.
 *      - GetRTTAndHopCount RW/RO non-clobber and bad-pointer rejection.
 *   3. opengl32 safety & i386 < 2 GiB extension strings:
 *      - wglGetExtensionsStringARB/EXT and gl_extra_ext* strings reside < 2 GiB on i386.
 *      - wrap_glGet* and wrap_glDrawBuffers reject bad/RO guest pointers with GL_INVALID_VALUE (no host SIGSEGV).
 */
#define _CRT_SECURE_NO_WARNINGS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " #cond " -- ", __FILE__, __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fails++; \
    } \
} while (0)

typedef struct {
    SOCKET Socket;
    PVOID CompletionKey;
    UINT16 EventFilter;
    UINT8 Operation;
    UINT8 TriggerFlags;
    DWORD RegistrationResult;
} SOCK_NOTIFY_REG_;

typedef DWORD (WINAPI *pfn_ProcessSocketNotifications)(
    HANDLE, UINT32, SOCK_NOTIFY_REG_ *, UINT32, ULONG, LPOVERLAPPED_ENTRY, UINT32 *);

static int make_tcp_pair(SOCKET *cli_out, SOCKET *srv_out)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || listen(ls, 4) != 0) {
        closesocket(ls);
        return 0;
    }
    int len = sizeof sa;
    if (getsockname(ls, (struct sockaddr *)&sa, &len) != 0) {
        closesocket(ls);
        return 0;
    }
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (c == INVALID_SOCKET) { closesocket(ls); return 0; }
    if (connect(c, (struct sockaddr *)&sa, sizeof sa) != 0) {
        closesocket(c); closesocket(ls); return 0;
    }
    SOCKET s = accept(ls, NULL, NULL);
    closesocket(ls);
    if (s == INVALID_SOCKET) { closesocket(c); return 0; }
    u_long nb = 1;
    ioctlsocket(c, FIONBIO, &nb);
    ioctlsocket(s, FIONBIO, &nb);
    *cli_out = c;
    *srv_out = s;
    return 1;
}

static void test_psn_iocp(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup failed");

    HMODULE hWs2 = GetModuleHandleA("ws2_32.dll");
    pfn_ProcessSocketNotifications pPSN =
        (pfn_ProcessSocketNotifications)(void *)GetProcAddress(hWs2, "ProcessSocketNotifications");
    CHECK(pPSN != NULL, "ProcessSocketNotifications export missing");
    if (!pPSN) return;

    HANDLE port_a = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    HANDLE port_b = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    CHECK(port_a != NULL && port_b != NULL, "CreateIoCompletionPort failed");

#ifdef _WIN64
    enum { N_PAIRS = 40 };
    SOCKET cli[N_PAIRS], srv[N_PAIRS];
    SOCK_NOTIFY_REG_ regs[N_PAIRS];
    int made = 0;
    for (int i = 0; i < N_PAIRS; i++) {
        cli[i] = srv[i] = INVALID_SOCKET;
        if (!make_tcp_pair(&cli[i], &srv[i])) break;
        made++;
        memset(&regs[i], 0, sizeof regs[i]);
        regs[i].Socket = srv[i];
        /* Give slots 3 & 4 the exact same completion key (0x2000) to test shared-key indexing */
        regs[i].CompletionKey = (PVOID)(ULONG_PTR)((i == 3 || i == 4) ? 0x2000u : (0x1000u + (ULONG_PTR)i));
        regs[i].EventFilter = 0x01; /* SN_IN */
        regs[i].Operation = 0x01;   /* ENABLE */
        regs[i].TriggerFlags = 0x02 | 0x04; /* SN_PERSISTENT | SN_LEVEL */
    }
    CHECK(made == N_PAIRS, "make_tcp_pair made=%d", made);

    DWORD rc = pPSN(port_a, (UINT32)made, regs, 0, 0, NULL, NULL);
    CHECK(rc == 0, "PSN ENABLE batch rc=%lu", (unsigned long)rc);
    for (int i = 0; i < made; i++)
        CHECK(regs[i].RegistrationResult == 0, "reg[%d] res=%lu", i, (unsigned long)regs[i].RegistrationResult);

    /* Unrelated IOCP port B must dequeue cleanly while port A has 40 persistent level sockets */
    for (int i = 0; i < 200; i++) {
        OVERLAPPED dummy_ov;
        memset(&dummy_ov, 0, sizeof dummy_ov);
        CHECK(PostQueuedCompletionStatus(port_b, (DWORD)i, (ULONG_PTR)(0xB000u + i), &dummy_ov), "PQCS B");
        DWORD nb = 0; ULONG_PTR k = 0; LPOVERLAPPED pov = NULL;
        CHECK(GetQueuedCompletionStatus(port_b, &nb, &k, &pov, 1000), "GQCS B");
        CHECK(nb == (DWORD)i && k == (ULONG_PTR)(0xB000u + i) && pov == &dummy_ov, "GQCS B mismatch");
    }

    /* All 40 sockets idle: port A must time out with 0 completions */
    OVERLAPPED_ENTRY ents[64];
    UINT32 got = 99;
    rc = pPSN(port_a, 0, NULL, 0, 64, ents, &got);
    CHECK(rc == WAIT_TIMEOUT && got == 0, "idle PSN rc=%lu got=%u", (unsigned long)rc, (unsigned)got);

    /* Non-PSN overlapped packet on port A must pass through cleanly without disturbing PSN state */
    OVERLAPPED non_psn_ov;
    memset(&non_psn_ov, 0, sizeof non_psn_ov);
    CHECK(PostQueuedCompletionStatus(port_a, 77, 0xCAFEu, &non_psn_ov), "PQCS A ov");
    {
        DWORD nb = 0; ULONG_PTR k = 0; LPOVERLAPPED pov = NULL;
        CHECK(GetQueuedCompletionStatus(port_a, &nb, &k, &pov, 1000), "GQCS A ov");
        CHECK(nb == 77 && k == 0xCAFEu && pov == &non_psn_ov, "GQCS A ov mismatch");
    }

    /* Trigger 5 sockets: 0, 1, 2 (unique keys) + 3, 4 (shared key 0x2000) */
    const char payload[10] = "0123456789";
    for (int i = 0; i < 5; i++)
        CHECK(send(cli[i], payload, 10, 0) == 10, "send[%d]", i);

    int saw_0 = 0, saw_1 = 0, saw_2 = 0, saw_2000 = 0;
    for (int tries = 0; tries < 20 && (saw_0 + saw_1 + saw_2 + saw_2000) < 5; tries++) {
        got = 0;
        rc = pPSN(port_a, 0, NULL, 200, 64, ents, &got);
        if (rc == 0) {
            for (UINT32 j = 0; j < got; j++) {
                CHECK(ents[j].lpOverlapped == NULL && (ents[j].dwNumberOfBytesTransferred & 0x01u),
                      "unexpected ent[%u] ov=%p bytes=%lu", j, (void *)ents[j].lpOverlapped,
                      (unsigned long)ents[j].dwNumberOfBytesTransferred);
                if (ents[j].lpCompletionKey == 0x1000u) saw_0++;
                else if (ents[j].lpCompletionKey == 0x1001u) saw_1++;
                else if (ents[j].lpCompletionKey == 0x1002u) saw_2++;
                else if (ents[j].lpCompletionKey == 0x2000u) saw_2000++;
            }
        }
    }
    CHECK(saw_0 == 1 && saw_1 == 1 && saw_2 == 1 && saw_2000 == 2,
          "initial PSN counts 0=%d 1=%d 2=%d 2000=%d", saw_0, saw_1, saw_2, saw_2000);

    /* Partial drain on socket 0 (4/10 bytes), full drain on socket 1 (10/10 bytes), untouched 2, 3, 4 */
    char rbuf[32];
    CHECK(recv(srv[0], rbuf, 4, 0) == 4, "partial recv 0");
    CHECK(recv(srv[1], rbuf, 10, 0) == 10, "full recv 1");

    /* Re-dequeue: 0, 2, 3, 4 must re-fire (level persistent); drained 1 must NOT re-fire */
    saw_0 = saw_1 = saw_2 = saw_2000 = 0;
    got = 0;
    rc = pPSN(port_a, 0, NULL, 100, 64, ents, &got);
    CHECK(rc == 0 && got == 4, "refire PSN rc=%lu got=%u", (unsigned long)rc, (unsigned)got);
    for (UINT32 j = 0; j < got; j++) {
        if (ents[j].lpCompletionKey == 0x1000u) saw_0++;
        else if (ents[j].lpCompletionKey == 0x1001u) saw_1++;
        else if (ents[j].lpCompletionKey == 0x1002u) saw_2++;
        else if (ents[j].lpCompletionKey == 0x2000u) saw_2000++;
    }
    CHECK(saw_0 == 1 && saw_1 == 0 && saw_2 == 1 && saw_2000 == 2,
          "refire counts 0=%d 1=%d 2=%d 2000=%d", saw_0, saw_1, saw_2, saw_2000);

    /* Drain all remaining bytes on 0, 2, 3, 4 */
    CHECK(recv(srv[0], rbuf, 6, 0) == 6, "drain 0");
    CHECK(recv(srv[2], rbuf, 10, 0) == 10, "drain 2");
    CHECK(recv(srv[3], rbuf, 10, 0) == 10, "drain 3");
    CHECK(recv(srv[4], rbuf, 10, 0) == 10, "drain 4");

    /* Next poll clears dirty sockets -> WAIT_TIMEOUT, and psn_dirty returns to 0 */
    got = 0;
    rc = pPSN(port_a, 0, NULL, 0, 64, ents, &got);
    CHECK(rc == WAIT_TIMEOUT && got == 0, "post-drain PSN rc=%lu got=%u", (unsigned long)rc, (unsigned)got);

    /* Fresh data on previously drained idle socket 1 must wake via nt_fd EPOLLET */
    CHECK(send(cli[1], "Z", 1, 0) == 1, "send fresh to 1");
    got = 0;
    rc = pPSN(port_a, 0, NULL, 500, 64, ents, &got);
    CHECK(rc == 0 && got == 1 && ents[0].lpCompletionKey == 0x1001u &&
          (ents[0].dwNumberOfBytesTransferred & 0x01u),
          "epollet wake rc=%lu got=%u key=%Ix ev=%lu",
          (unsigned long)rc, (unsigned)got, (size_t)ents[0].lpCompletionKey,
          (unsigned long)ents[0].dwNumberOfBytesTransferred);

    /* Re-ENABLE socket 1 with a new key while data is still unread */
    SOCK_NOTIFY_REG_ rnew;
    memset(&rnew, 0, sizeof rnew);
    rnew.Socket = srv[1];
    rnew.CompletionKey = (PVOID)(ULONG_PTR)0x9001u;
    rnew.EventFilter = 0x01;
    rnew.Operation = 0x01; /* ENABLE */
    rnew.TriggerFlags = 0x02 | 0x04;
    got = 0;
    rc = pPSN(port_a, 1, &rnew, 200, 64, ents, &got);
    CHECK(rc == 0 && rnew.RegistrationResult == 0 && got == 1 && ents[0].lpCompletionKey == 0x9001u,
          "re-ENABLE rc=%lu reg=%lu got=%u key=%Ix",
          (unsigned long)rc, (unsigned long)rnew.RegistrationResult, (unsigned)got,
          (size_t)(got ? ents[0].lpCompletionKey : 0));
    CHECK(recv(srv[1], rbuf, 1, 0) == 1, "drain 1");

    /* REMOVE socket 1 and verify SN_REMOVE (0x80) */
    rnew.Operation = 0x04; /* REMOVE */
    got = 0;
    rc = pPSN(port_a, 1, &rnew, 200, 64, ents, &got);
    CHECK(rc == 0 && got == 1 && ents[0].lpCompletionKey == 0x9001u &&
          ents[0].dwNumberOfBytesTransferred == 0x80u,
          "REMOVE rc=%lu got=%u ev=%lu", (unsigned long)rc, (unsigned)got,
          (unsigned long)(got ? ents[0].dwNumberOfBytesTransferred : 0));

    for (int i = 0; i < made; i++) {
        closesocket(cli[i]);
        closesocket(srv[i]);
    }
#else
    /* Win11 WoW64 parity: ENABLE returns WSAEINVAL; REMOVE posts 0x80; unrelated IOCP works */
    SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
    CHECK(make_tcp_pair(&c, &s), "make_tcp_pair i386");
    if (s != INVALID_SOCKET) {
        SOCK_NOTIFY_REG_ reg;
        memset(&reg, 0, sizeof reg);
        reg.Socket = s;
        reg.CompletionKey = (PVOID)(ULONG_PTR)0x3232u;
        reg.EventFilter = 0x01;
        reg.Operation = 0x01;
        reg.TriggerFlags = 0x02 | 0x04;
        DWORD rc = pPSN(port_a, 1, &reg, 0, 0, NULL, NULL);
        CHECK(rc == 0 && reg.RegistrationResult == WSAEINVAL, "i386 PSN ENABLE rc=%lu reg=%lu",
              (unsigned long)rc, (unsigned long)reg.RegistrationResult);
        reg.Operation = 0x04; /* REMOVE */
        OVERLAPPED_ENTRY ent;
        UINT32 got = 0;
        rc = pPSN(port_a, 1, &reg, 200, 1, &ent, &got);
        CHECK(rc == 0 && got == 1 && ent.dwNumberOfBytesTransferred == 0x80u,
              "i386 PSN REMOVE rc=%lu got=%u", (unsigned long)rc, (unsigned)got);
        closesocket(c);
        closesocket(s);
    }
    OVERLAPPED ov;
    memset(&ov, 0, sizeof ov);
    CHECK(PostQueuedCompletionStatus(port_b, 42, 0x1234u, &ov), "i386 PQCS B");
    DWORD nb = 0; ULONG_PTR k = 0; LPOVERLAPPED pov = NULL;
    CHECK(GetQueuedCompletionStatus(port_b, &nb, &k, &pov, 1000) && nb == 42 && k == 0x1234u && pov == &ov,
          "i386 GQCS B");
#endif

    /* WSAEventSelect (H45-DSE-03 tt_poll_eintr paths in ws2_32_ext.cpp) */
    SOCKET ec = INVALID_SOCKET, es = INVALID_SOCKET;
    if (make_tcp_pair(&ec, &es)) {
        WSAEVENT ev = WSACreateEvent();
        CHECK(ev != WSA_INVALID_EVENT, "WSACreateEvent");
        CHECK(send(ec, "hi", 2, 0) == 2, "WSAEventSelect send");
        Sleep(10);
        CHECK(WSAEventSelect(es, ev, FD_READ | FD_WRITE) == 0, "WSAEventSelect");
        DWORD wr = WSAWaitForMultipleEvents(1, &ev, FALSE, 500, FALSE);
        CHECK(wr == WSA_WAIT_EVENT_0, "WSAWaitForMultipleEvents wr=%lu", (unsigned long)wr);
        WSANETWORKEVENTS ne;
        memset(&ne, 0, sizeof ne);
        CHECK(WSAEnumNetworkEvents(es, ev, &ne) == 0 && (ne.lNetworkEvents & FD_READ) && (ne.lNetworkEvents & FD_WRITE),
              "WSAEnumNetworkEvents mask=%#lx", (unsigned long)ne.lNetworkEvents);
        WSACloseEvent(ev);
        closesocket(ec);
        closesocket(es);
    }

    CloseHandle(port_a);
    CloseHandle(port_b);
    WSACleanup();
}

/* ==================== 2. iphlpapi ICMP (H45-NFI-11) ==================== */

typedef struct {
    ULONG Address;
    ULONG Status;
    ULONG RoundTripTime;
    USHORT DataSize;
    USHORT Reserved;
    PVOID Data;
    struct { UCHAR Ttl; UCHAR Tos; UCHAR Flags; UCHAR OptionsSize; PUCHAR OptionsData; } Options;
} ICMP_REPLY_T;

typedef struct {
    struct { USHORT sin6_port; ULONG sin6_flowinfo; USHORT sin6_addr[8]; ULONG sin6_scope_id; } Address;
    ULONG Status;
    unsigned int RoundTripTime;
} ICMPV6_REPLY_T;

typedef HANDLE (WINAPI *pfn_IcmpCreateFile)(void);
typedef HANDLE (WINAPI *pfn_Icmp6CreateFile)(void);
typedef BOOL   (WINAPI *pfn_IcmpCloseHandle)(HANDLE);
typedef DWORD  (WINAPI *pfn_IcmpParseReplies)(void *, DWORD);
typedef DWORD  (WINAPI *pfn_Icmp6ParseReplies)(void *, DWORD);
typedef DWORD  (WINAPI *pfn_Icmp6SendEcho2)(HANDLE, HANDLE, void *, void *, void *, void *, void *, WORD, void *, void *, DWORD, DWORD);
typedef BOOL   (WINAPI *pfn_GetRTTAndHopCount)(DWORD, ULONG *, ULONG, ULONG *);

static void test_iphlpapi_icmp(void)
{
    HMODULE hIph = LoadLibraryA("iphlpapi.dll");
    CHECK(hIph != NULL, "LoadLibrary(iphlpapi.dll)");
    if (!hIph) return;

    pfn_IcmpCreateFile pCreate4 = (pfn_IcmpCreateFile)(void *)GetProcAddress(hIph, "IcmpCreateFile");
    pfn_Icmp6CreateFile pCreate6 = (pfn_Icmp6CreateFile)(void *)GetProcAddress(hIph, "Icmp6CreateFile");
    pfn_IcmpCloseHandle pClose = (pfn_IcmpCloseHandle)(void *)GetProcAddress(hIph, "IcmpCloseHandle");
    pfn_IcmpParseReplies pParse4 = (pfn_IcmpParseReplies)(void *)GetProcAddress(hIph, "IcmpParseReplies");
    pfn_Icmp6ParseReplies pParse6 = (pfn_Icmp6ParseReplies)(void *)GetProcAddress(hIph, "Icmp6ParseReplies");
    pfn_Icmp6SendEcho2 pSend6 = (pfn_Icmp6SendEcho2)(void *)GetProcAddress(hIph, "Icmp6SendEcho2");
    pfn_GetRTTAndHopCount pGetRTT = (pfn_GetRTTAndHopCount)(void *)GetProcAddress(hIph, "GetRTTAndHopCount");
    CHECK(pCreate4 && pCreate6 && pClose && pParse4 && pParse6 && pSend6 && pGetRTT, "ICMP exports missing");

    /* Allocate RW + RO adjacent pages */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc");
    if (!pages) return;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(pages + 4096, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO");

    /* 1. Icmp6ParseReplies: unmapped pointer must return 0 + ERROR_NOACCESS (no host SIGSEGV) */
    SetLastError(0);
    DWORD r6_bad = pParse6((void *)(uintptr_t)0x1234, sizeof(ICMPV6_REPLY_T));
    CHECK(r6_bad == 0 && GetLastError() == ERROR_NOACCESS,
          "Icmp6ParseReplies(bad) r=%lu gle=%lu", (unsigned long)r6_bad, (unsigned long)GetLastError());

    ICMPV6_REPLY_T rep6;
    memset(&rep6, 0, sizeof rep6);
    rep6.Status = 0;
    CHECK(pParse6(&rep6, sizeof rep6) == 1, "Icmp6ParseReplies(IP_SUCCESS)");
    rep6.Status = 11010; /* IP_REQ_TIMED_OUT */
    SetLastError(0);
    CHECK(pParse6(&rep6, sizeof rep6) == 0 && GetLastError() == 11010, "Icmp6ParseReplies(timeout)");

    /* 2. IcmpParseReplies: bad & RO buffer must return 0 + ERROR_NOACCESS (no host SIGSEGV) */
    SetLastError(0);
    CHECK(pParse4((void *)(uintptr_t)0x1234, sizeof(ICMP_REPLY_T)) == 0 && GetLastError() == ERROR_NOACCESS,
          "IcmpParseReplies(bad) gle=%lu", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(pParse4(pages + 4096, sizeof(ICMP_REPLY_T)) == 0 && GetLastError() == ERROR_NOACCESS,
          "IcmpParseReplies(RO) gle=%lu", (unsigned long)GetLastError());
    ICMP_REPLY_T rep4;
    memset(&rep4, 0, sizeof rep4);
    rep4.Reserved = 1;
    CHECK(pParse4(&rep4, sizeof rep4) == 1 && rep4.Reserved == 0, "IcmpParseReplies(valid)");

    /* 3. IcmpCreateFile / Icmp6CreateFile + Icmp6SendEcho2 bad src/dst/req safety */
    HANDLE h4 = pCreate4();
    HANDLE h6 = pCreate6();
    CHECK(h4 != INVALID_HANDLE_VALUE && h6 != INVALID_HANDLE_VALUE, "IcmpCreateFile(4/6)");
    if (h6 != INVALID_HANDLE_VALUE) {
        BYTE reply_buf[128];
        SetLastError(0);
        DWORD s1 = pSend6(h6, NULL, NULL, NULL, NULL, (void *)(uintptr_t)0x1234, "abc", 3, NULL, reply_buf, sizeof reply_buf, 100);
        CHECK(s1 == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "Icmp6SendEcho2(bad dst) gle=%lu", (unsigned long)GetLastError());
        struct sockaddr_in6 dst6;
        memset(&dst6, 0, sizeof dst6);
        dst6.sin6_family = AF_INET6;
        dst6.sin6_addr.s6_addr[15] = 1;
        SetLastError(0);
        DWORD s2 = pSend6(h6, NULL, NULL, NULL, (void *)(uintptr_t)0x1234, &dst6, "abc", 3, NULL, reply_buf, sizeof reply_buf, 100);
        CHECK(s2 == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "Icmp6SendEcho2(bad src) gle=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        DWORD s3 = pSend6(h6, NULL, NULL, NULL, NULL, &dst6, (void *)(uintptr_t)0x1234, 8, NULL, reply_buf, sizeof reply_buf, 100);
        CHECK(s3 == 0 && GetLastError() == ERROR_INVALID_PARAMETER, "Icmp6SendEcho2(bad req) gle=%lu", (unsigned long)GetLastError());
        CHECK(pClose(h6), "IcmpCloseHandle(h6)");
    }
    if (h4 != INVALID_HANDLE_VALUE) CHECK(pClose(h4), "IcmpCloseHandle(h4)");

    /* 4. GetRTTAndHopCount: RO rtt must NOT clobber *hops */
    ULONG *rw_hops = (ULONG *)pages;
    ULONG *ro_rtt = (ULONG *)(pages + 4096);
    *rw_hops = 0xDEADBEEFu;
    SetLastError(0);
    BOOL gr = pGetRTT(htonl(INADDR_LOOPBACK), rw_hops, 30, ro_rtt);
    CHECK(!gr && GetLastError() == ERROR_NOACCESS && *rw_hops == 0xDEADBEEFu,
          "GetRTTAndHopCount(RO rtt) gr=%d gle=%lu hops=%#lx",
          (int)gr, (unsigned long)GetLastError(), (unsigned long)*rw_hops);

    VirtualFree(pages, 0, MEM_RELEASE);
}

/* ==================== 3. opengl32 (H45-MA-09 opengl.cpp) ==================== */

typedef unsigned int GLenum_;
typedef unsigned char GLboolean_;
typedef int GLint_;
typedef int GLsizei_;
typedef float GLfloat_;
typedef double GLdouble_;
typedef unsigned char GLubyte_;
typedef const char *(WINAPI *pfn_wglGetExtensionsStringARB)(HDC);
typedef const char *(WINAPI *pfn_wglGetExtensionsStringEXT)(void);
typedef HGLRC (WINAPI *pfn_wglCreateContext)(HDC);
typedef BOOL  (WINAPI *pfn_wglMakeCurrent)(HDC, HGLRC);
typedef BOOL  (WINAPI *pfn_wglDeleteContext)(HGLRC);
typedef PROC  (WINAPI *pfn_wglGetProcAddress)(LPCSTR);
typedef GLenum_ (WINAPI *pfn_glGetError)(void);
typedef void  (WINAPI *pfn_glGetIntegerv)(GLenum_, GLint_ *);
typedef void  (WINAPI *pfn_glGetBooleanv)(GLenum_, GLboolean_ *);
typedef void  (WINAPI *pfn_glGetFloatv)(GLenum_, GLfloat_ *);
typedef void  (WINAPI *pfn_glGetDoublev)(GLenum_, GLdouble_ *);
typedef void  (WINAPI *pfn_glDrawBuffers)(GLsizei_, const GLenum_ *);
typedef const GLubyte_ *(WINAPI *pfn_glGetString)(GLenum_);
typedef const GLubyte_ *(WINAPI *pfn_glGetStringi)(GLenum_, unsigned int);

static void check_guest_ptr_lo2g(const void *p, const char *label)
{
    CHECK(p != NULL, "%s returned NULL", label);
#ifndef _WIN64
    if (p) {
        uintptr_t addr = (uintptr_t)p;
        CHECK(addr < 0x80000000u, "%s returned >2 GiB host ptr %p on i386", label, p);
    }
#endif
}

static void test_opengl(void)
{
    HMODULE hGl = LoadLibraryA("opengl32.dll");
    CHECK(hGl != NULL, "LoadLibrary(opengl32.dll)");
    if (!hGl) return;

    pfn_wglCreateContext pCreateCtx = (pfn_wglCreateContext)(void *)GetProcAddress(hGl, "wglCreateContext");
    pfn_wglMakeCurrent pMakeCur = (pfn_wglMakeCurrent)(void *)GetProcAddress(hGl, "wglMakeCurrent");
    pfn_wglDeleteContext pDelCtx = (pfn_wglDeleteContext)(void *)GetProcAddress(hGl, "wglDeleteContext");
    pfn_wglGetProcAddress pGetProc = (pfn_wglGetProcAddress)(void *)GetProcAddress(hGl, "wglGetProcAddress");
    pfn_glGetError pGetErr = (pfn_glGetError)(void *)GetProcAddress(hGl, "glGetError");
    pfn_glGetIntegerv pGetIv = (pfn_glGetIntegerv)(void *)GetProcAddress(hGl, "glGetIntegerv");
    pfn_glGetBooleanv pGetBv = (pfn_glGetBooleanv)(void *)GetProcAddress(hGl, "glGetBooleanv");
    pfn_glGetFloatv pGetFv = (pfn_glGetFloatv)(void *)GetProcAddress(hGl, "glGetFloatv");
    pfn_glGetDoublev pGetDv = (pfn_glGetDoublev)(void *)GetProcAddress(hGl, "glGetDoublev");
    pfn_glGetString pGetStr = (pfn_glGetString)(void *)GetProcAddress(hGl, "glGetString");
    CHECK(pCreateCtx && pMakeCur && pDelCtx && pGetProc && pGetErr && pGetIv && pGetBv && pGetFv && pGetDv && pGetStr,
          "opengl32 core exports missing");

    /* Create a headless window DC (PFD_DRAW_TO_WINDOW) so wglGetExtensionsString* is exposed */
    HWND hwnd = CreateWindowA("STATIC", "h45gl", WS_POPUP, 0, 0, 32, 32, NULL, NULL, NULL, NULL);
    HDC dc = hwnd ? GetDC(hwnd) : NULL;
    HGLRC ctx = NULL;
    if (dc) {
        PIXELFORMATDESCRIPTOR pfd;
        memset(&pfd, 0, sizeof pfd);
        pfd.nSize = sizeof pfd;
        pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
        pfd.iPixelType = PFD_TYPE_RGBA;
        pfd.cColorBits = 32;
        int pf = ChoosePixelFormat(dc, &pfd);
        if (pf > 0 && SetPixelFormat(dc, pf, &pfd)) {
            ctx = pCreateCtx(dc);
            if (ctx && !pMakeCur(dc, ctx)) {
                pDelCtx(ctx);
                ctx = NULL;
            }
        }
    }

    if (ctx) {
        pfn_wglGetExtensionsStringARB pWglExtArb =
            (pfn_wglGetExtensionsStringARB)(void *)pGetProc("wglGetExtensionsStringARB");
        pfn_wglGetExtensionsStringEXT pWglExtExt =
            (pfn_wglGetExtensionsStringEXT)(void *)pGetProc("wglGetExtensionsStringEXT");
        CHECK(pWglExtArb != NULL && pWglExtExt != NULL, "wglGetExtensionsString* proc lookup");
        if (pWglExtArb) {
            const char *s = pWglExtArb(dc);
            check_guest_ptr_lo2g(s, "wglGetExtensionsStringARB");
            if (s) CHECK(strstr(s, "WGL_ARB_extensions_string") != NULL, "ARB ext content");
        }
        if (pWglExtExt) {
            const char *s = pWglExtExt();
            check_guest_ptr_lo2g(s, "wglGetExtensionsStringEXT");
            if (s) CHECK(strstr(s, "WGL_EXT_extensions_string") != NULL, "EXT ext content");
        }

        /* Check GL_EXTENSIONS and glGetStringi for any Titania extra extensions (< 2 GiB on i386) */
        const GLubyte_ *exts = pGetStr(0x1F03 /* GL_EXTENSIONS */);
        if (exts && (strstr((const char *)exts, "GL_EXT_memory_object_win32") ||
                     strstr((const char *)exts, "GL_EXT_semaphore_win32"))) {
            check_guest_ptr_lo2g(exts, "glGetString(GL_EXTENSIONS) extra");
        }
        pfn_glGetStringi pGetStri = (pfn_glGetStringi)(void *)pGetProc("glGetStringi");
        GLint_ num_ext = 0;
        pGetIv(0x821D /* GL_NUM_EXTENSIONS */, &num_ext);
        if (pGetStri && num_ext > 0) {
            for (int i = 0; i < num_ext; i++) {
                const GLubyte_ *e = pGetStri(0x1F03, (unsigned int)i);
                if (e && (!strcmp((const char *)e, "GL_EXT_memory_object_win32") ||
                          !strcmp((const char *)e, "GL_EXT_semaphore_win32") ||
                          !strcmp((const char *)e, "GL_EXT_semaphore"))) {
                    check_guest_ptr_lo2g(e, "glGetStringi extra ext");
                }
            }
        }

        /* Probe safety for wrap_glGet* and wrap_glDrawBuffers (no host SIGSEGV on bad/RO ptrs) */
        BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
        CHECK(ro != NULL, "VirtualAlloc RO for GL");
        while (pGetErr() != 0) {}

        pGetIv(0x0C32 /* GL_DOUBLEBUFFER */, (GLint_ *)(uintptr_t)0x1234);
        CHECK(pGetErr() == 0x0501 /* GL_INVALID_VALUE */, "glGetIntegerv(bad)");
        if (ro) {
            pGetIv(0x821D /* GL_NUM_EXTENSIONS */, (GLint_ *)ro);
            CHECK(pGetErr() == 0x0501, "glGetIntegerv(RO)");
            pGetBv(0x0C32 /* GL_DOUBLEBUFFER */, (GLboolean_ *)ro);
            CHECK(pGetErr() == 0x0501, "glGetBooleanv(RO)");
            pGetFv(0x0C32 /* GL_DOUBLEBUFFER */, (GLfloat_ *)ro);
            CHECK(pGetErr() == 0x0501, "glGetFloatv(RO)");
            pGetDv(0x0C32 /* GL_DOUBLEBUFFER */, (GLdouble_ *)ro);
            CHECK(pGetErr() == 0x0501, "glGetDoublev(RO)");
        }
        pfn_glDrawBuffers pDrawBufs = (pfn_glDrawBuffers)(void *)pGetProc("glDrawBuffers");
        if (pDrawBufs) {
            pDrawBufs(1, (const GLenum_ *)(uintptr_t)0x1234);
            CHECK(pGetErr() == 0x0501, "glDrawBuffers(bad)");
        }

        if (ro) VirtualFree(ro, 0, MEM_RELEASE);
        pMakeCur(NULL, NULL);
        pDelCtx(ctx);
    }

    if (dc && hwnd) ReleaseDC(hwnd, dc);
    if (hwnd) DestroyWindow(hwnd);
}

int main(void)
{
    test_psn_iocp();
    test_iphlpapi_icmp();
    test_opengl();

    if (g_fails) {
        fprintf(stderr, "TEST_H45_P1_IOCP_IPH_GL_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H45_P1_IOCP_IPH_GL_1440 OK\n");
    return 0;
}
