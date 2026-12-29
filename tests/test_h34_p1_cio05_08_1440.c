/*
 * test_h34_p1_cio05_08_1440.c — Bug Hunt 34 P1 H34-CIO-05 + P2 H34-CIO-08 + P2 H34-SC-07:
 *   1. src/dplay.cpp:
 *      - H34-CIO-05 + H34-CIO-07: DP4 wake_pipe signal/drain EINTR-safe across repeated
 *        Open(DPOPEN_JOIN)/Close under concurrent SuspendThread/ResumeThread (SIG_SUSPEND).
 *      - H34-CIO-08: dp4_recv_from_peers_or_accept accept4 EINTR retry during DP4 wire join.
 *      - H34-SC-07: dp4_recv_worker single-pass O(N) peers compaction preserving surviving
 *        polled peers and newly-accepted peers after a multi-peer disconnect burst;
 *        dp8_host_unregister_locked single-pass compaction preserving remaining hosts & app_desc;
 *        dp8lob_UnregProg std::remove_if compaction.
 *   2. src/p3_kernel_sat.cpp:
 *      - H34-SC-07 sibling: IVssBackupComponents::DeleteSnapshots single-pass std::remove_if
 *        compaction by snapshot ID and snapshot set ID.
 *   3. src/winusb.cpp:
 *      - WinUsb_Initialize invalid-handle sanity check (H34-SC-07 swap-and-pop ops sibling).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: " fmt "\n", __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * 1. DirectPlay4 wire join + multi-peer disconnect compaction + wake_pipe EINTR
 * ============================================================================ */

static const GUID kDPSPGUID_TCPIP = { 0x36e95ee0, 0x8577, 0x11cf, { 0x96,0x0c,0x00,0x80,0xc7,0x53,0x4e,0x82 } };
static const GUID kIID_IDirectPlay4 = { 0x0ab1c530, 0x4745, 0x11d1, { 0xa7,0xa1,0x00,0x00,0xf8,0x03,0xab,0xfc } };
static const GUID kDP4AppGuid  = { 0x34340508, 0x1440, 0x4340, { 0x81,0x05,0x08,0x07,0xaa,0xbb,0xcc,0x01 } };
static const GUID kDP4InstGuid = { 0x34340508, 0x1440, 0x4340, { 0x81,0x05,0x08,0x07,0xaa,0xbb,0xcc,0x02 } };

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    GUID  guidInstance;
    GUID  guidApplication;
    DWORD dwMaxPlayers;
    DWORD dwCurrentPlayers;
    WCHAR *lpszSessionName;
    WCHAR *lpszPassword;
    DWORD dwReserved1;
    DWORD dwReserved2;
    DWORD dwUser1;
    DWORD dwUser2;
    DWORD dwUser3;
    DWORD dwUser4;
} T_DPSESSIONDESC2;

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    WCHAR *lpszShortName;
    WCHAR *lpszLongName;
} T_DPNAME;

#pragma pack(push, 1)
typedef struct {
    uint16_t sin_family;
    uint16_t sin_port;
    uint32_t sin_addr;
    uint8_t  sin_zero[8];
} DP_SockAddrIn;

typedef struct {
    uint32_t mixed;
    DP_SockAddrIn addr;
} DP_SpHeader;

typedef struct {
    uint32_t magic;
    uint16_t command;
    uint16_t version;
} DP_MsgHeader;

typedef struct {
    DP_MsgHeader header;
    T_DPSESSIONDESC2 dpsd;
    uint32_t nameOffset;
} DP_EnumReply;

typedef struct {
    DP_MsgHeader header;
    uint32_t playerCount;
    uint32_t groupCount;
    uint32_t packedOffset;
    uint32_t shortcutCount;
    uint32_t descriptionOffset;
    uint32_t nameOffset;
    uint32_t passwordOffset;
} DP_SuperEnumReply;

typedef struct {
    uint32_t fromId;
    uint32_t toId;
} DP_GameMsgWire;
#pragma pack(pop)

typedef struct {
    DWORD dwSize;
    DWORD dwFlags;
    void *lpszSSPIProvider;
    void *lpszCAPIProvider;
    DWORD dwCAPIProviderType;
    DWORD dwEncryptionAlgorithm;
} DP_SecurityDesc;

#pragma pack(push, 1)
typedef struct {
    DP_MsgHeader header;
    uint32_t id;
    DP_SecurityDesc secDesc;
    uint32_t sspiProviderOffset;
    uint32_t capiProviderOffset;
    HRESULT result;
} DP_ReqPlayerReply;
#pragma pack(pop)

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *slot3_AddP2G;
    HRESULT (WINAPI *Close)(void *);
    void   *slot5_CreateGroup;
    HRESULT (WINAPI *CreatePlayer)(void *, DWORD *, void *, HANDLE, void *, DWORD, DWORD);
    void   *slot7_DelP2G;
    void   *slot8_DestroyGroup;
    void   *slot9_DestroyPlayer;
    void   *slot10_EnumGP;
    void   *slot11_EnumGroups;
    void   *slot12_EnumPlayers;
    HRESULT (WINAPI *EnumSessions)(void *, void *, DWORD, void *, void *, DWORD);
    void   *slot14_GetCaps;
    void   *slot15_GetGData;
    void   *slot16_GetGName;
    void   *slot17_GetMsgCount;
    void   *slot18_GetPAddr;
    void   *slot19_GetPCaps;
    void   *slot20_GetPData;
    void   *slot21_GetPName;
    void   *slot22_GetSDesc;
    HRESULT (WINAPI *Initialize)(void *, const GUID *);
    HRESULT (WINAPI *Open)(void *, const void *, DWORD);
    HRESULT (WINAPI *Receive)(void *, DWORD *, DWORD *, DWORD, void *, DWORD *);
} T_DP4Vtbl;

typedef struct { const T_DP4Vtbl *vtbl; } T_DP4;

static int send_all_sock(SOCKET s, const void *buf, int len)
{
    const char *p = (const char *)buf;
    int off = 0;
    while (off < len) {
        int n = send(s, p + off, len - off, 0);
        if (n <= 0) return 0;
        off += n;
    }
    return 1;
}

static int recv_dp4_frame(SOCKET s, uint8_t *buf, int cap, int timeout_ms)
{
    DWORD tv = (DWORD)timeout_ms;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    int got = 0;
    while (got < (int)sizeof(DP_SpHeader)) {
        int n = recv(s, (char *)buf + got, (int)sizeof(DP_SpHeader) - got, 0);
        if (n <= 0) return -1;
        got += n;
    }
    DP_SpHeader sp;
    memcpy(&sp, buf, sizeof(sp));
    int total = (int)(sp.mixed & 0xFFFFFu);
    if (total < (int)sizeof(DP_SpHeader) || total > cap) return -1;
    while (got < total) {
        int n = recv(s, (char *)buf + got, total - got, 0);
        if (n <= 0) return -1;
        got += n;
    }
    return total;
}

static SOCKET connect_loopback_port(uint16_t port_be)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in dst;
    memset(&dst, 0, sizeof(dst));
    dst.sin_family = AF_INET;
    dst.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    dst.sin_port = port_be;
    if (connect(s, (struct sockaddr *)&dst, sizeof(dst)) != 0) {
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

typedef struct {
    SOCKET udp_sock;
    SOCKET tcp_listen;
    uint16_t host_port_be;
    volatile LONG stop;
    volatile LONG client_listen_port_be;
    volatile LONG join_count;
} MockDp4Host;

static DWORD WINAPI mock_dp4_host_proc(void *arg)
{
    MockDp4Host *h = (MockDp4Host *)arg;
    uint8_t buf[2048];
    DWORD next_player_id = 100;
    while (!InterlockedCompareExchange(&h->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(h->udp_sock, &rfds);
        FD_SET(h->tcp_listen, &rfds);
        struct timeval tv = { 0, 20000 };
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;

        if (FD_ISSET(h->udp_sock, &rfds)) {
            int n = recvfrom(h->udp_sock, (char *)buf, sizeof(buf), 0, NULL, NULL);
            if (n >= (int)(sizeof(DP_SpHeader) + sizeof(DP_MsgHeader))) {
                DP_SpHeader req_sp;
                memcpy(&req_sp, buf, sizeof(req_sp));
                uint16_t cport = req_sp.addr.sin_port;
                InterlockedExchange(&h->client_listen_port_be, (LONG)cport);
                SOCKET reply_s = connect_loopback_port(cport);
                if (reply_s != INVALID_SOCKET) {
                    const WCHAR sname[] = L"H34Sess";
                    uint8_t pkt[sizeof(DP_SpHeader) + sizeof(DP_EnumReply) + sizeof(sname)];
                    memset(pkt, 0, sizeof(pkt));
                    DP_SpHeader sp;
                    memset(&sp, 0, sizeof(sp));
                    sp.mixed = 0xfab00000u + (uint32_t)sizeof(pkt);
                    sp.addr.sin_family = AF_INET;
                    sp.addr.sin_port = h->host_port_be;
                    sp.addr.sin_addr = htonl(INADDR_LOOPBACK);
                    DP_EnumReply rep;
                    memset(&rep, 0, sizeof(rep));
                    rep.header.magic = 0x79616c70u;
                    rep.header.command = 1;
                    rep.header.version = 14;
                    rep.dpsd.dwSize = sizeof(T_DPSESSIONDESC2);
                    rep.dpsd.guidInstance = kDP4InstGuid;
                    rep.dpsd.guidApplication = kDP4AppGuid;
                    rep.dpsd.dwMaxPlayers = 32;
                    rep.dpsd.dwCurrentPlayers = 1;
                    rep.nameOffset = sizeof(DP_EnumReply);
                    memcpy(pkt, &sp, sizeof(sp));
                    memcpy(pkt + sizeof(sp), &rep, sizeof(rep));
                    memcpy(pkt + sizeof(sp) + sizeof(rep), sname, sizeof(sname));
                    send_all_sock(reply_s, pkt, (int)sizeof(pkt));
                    closesocket(reply_s);
                }
            }
        }

        if (FD_ISSET(h->tcp_listen, &rfds)) {
            SOCKET cs = accept(h->tcp_listen, NULL, NULL);
            if (cs == INVALID_SOCKET) continue;
            /* Step 1: REQUESTPLAYERID (cmd 5) */
            int flen = recv_dp4_frame(cs, buf, sizeof(buf), 1000);
            if (flen >= (int)(sizeof(DP_SpHeader) + sizeof(DP_MsgHeader))) {
                DP_SpHeader c_sp;
                memcpy(&c_sp, buf, sizeof(c_sp));
                uint16_t cport = c_sp.addr.sin_port;
                InterlockedExchange(&h->client_listen_port_be, (LONG)cport);
                SOCKET back = connect_loopback_port(cport);
                if (back != INVALID_SOCKET) {
                    /* Send REQUESTPLAYERREPLY (cmd 7) */
                    uint8_t rp[sizeof(DP_SpHeader) + sizeof(DP_ReqPlayerReply)];
                    memset(rp, 0, sizeof(rp));
                    DP_SpHeader rsp;
                    memset(&rsp, 0, sizeof(rsp));
                    rsp.mixed = 0xfab00000u + (uint32_t)sizeof(rp);
                    rsp.addr.sin_family = AF_INET;
                    rsp.addr.sin_port = h->host_port_be;
                    DP_ReqPlayerReply rpl;
                    memset(&rpl, 0, sizeof(rpl));
                    rpl.header.magic = 0x79616c70u;
                    rpl.header.command = 7;
                    rpl.header.version = 14;
                    rpl.id = 42;
                    rpl.result = S_OK;
                    memcpy(rp, &rsp, sizeof(rsp));
                    memcpy(rp + sizeof(rsp), &rpl, sizeof(rpl));
                    send_all_sock(back, rp, (int)sizeof(rp));

                    /* Step 3: read ADDFORWARDREQUEST (cmd 19) */
                    flen = recv_dp4_frame(cs, buf, sizeof(buf), 1000);
                    if (flen >= (int)(sizeof(DP_SpHeader) + sizeof(DP_MsgHeader))) {
                        /* Step 4: send SUPERENUMPLAYERSREPLY (cmd 41) */
                        uint8_t spkt[sizeof(DP_SpHeader) + sizeof(DP_SuperEnumReply)];
                        memset(spkt, 0, sizeof(spkt));
                        rsp.mixed = 0xfab00000u + (uint32_t)sizeof(spkt);
                        DP_SuperEnumReply se;
                        memset(&se, 0, sizeof(se));
                        se.header.magic = 0x79616c70u;
                        se.header.command = 41;
                        se.header.version = 14;
                        memcpy(spkt, &rsp, sizeof(rsp));
                        memcpy(spkt + sizeof(rsp), &se, sizeof(se));
                        send_all_sock(back, spkt, (int)sizeof(spkt));
                        InterlockedIncrement(&h->join_count);

                        /* Optional: handle CreatePlayer cmd 5 -> cmd 7 -> cmd 8 while session lives;
                         * also watch tcp_listen so a rejoin without Close() is accepted immediately. */
                        while (!InterlockedCompareExchange(&h->stop, 0, 0)) {
                            fd_set inner_r;
                            FD_ZERO(&inner_r);
                            FD_SET(cs, &inner_r);
                            FD_SET(h->tcp_listen, &inner_r);
                            struct timeval itv = { 0, 50000 };
                            int isel = select(0, &inner_r, NULL, NULL, &itv);
                            if (isel <= 0) continue;
                            if (FD_ISSET(h->tcp_listen, &inner_r)) break;
                            int mlen = recv_dp4_frame(cs, buf, sizeof(buf), 200);
                            if (mlen < 0) break;
                            if (mlen >= (int)(sizeof(DP_SpHeader) + sizeof(DP_MsgHeader))) {
                                DP_MsgHeader mh;
                                memcpy(&mh, buf + sizeof(DP_SpHeader), sizeof(mh));
                                if (mh.magic == 0x79616c70u && mh.command == 5) {
                                    rpl.id = next_player_id++;
                                    rpl.result = S_OK;
                                    rsp.mixed = 0xfab00000u + (uint32_t)sizeof(rp);
                                    memcpy(rp, &rsp, sizeof(rsp));
                                    memcpy(rp + sizeof(rsp), &rpl, sizeof(rpl));
                                    send_all_sock(back, rp, (int)sizeof(rp));
                                }
                            }
                        }
                    }
                    closesocket(back);
                }
            }
            closesocket(cs);
        }
    }
    return 0;
}

typedef struct {
    HANDLE target_thread;
    volatile LONG stop;
} SuspendStress;

static DWORD WINAPI suspend_stress_proc(void *arg)
{
    SuspendStress *ss = (SuspendStress *)arg;
    while (!InterlockedCompareExchange(&ss->stop, 0, 0)) {
        if (SuspendThread(ss->target_thread) != (DWORD)-1) {
            Sleep(0);
            ResumeThread(ss->target_thread);
        }
        Sleep(1);
    }
    return 0;
}

static BOOL WINAPI dp4_enum_cb(const T_DPSESSIONDESC2 *sd, DWORD *timeout, DWORD flags, void *ctx)
{
    (void)timeout;
    if ((flags & 1u) || !sd) return FALSE;
    int *seen = (int *)ctx;
    if (memcmp(&sd->guidInstance, &kDP4InstGuid, sizeof(GUID)) == 0)
        (*seen)++;
    return TRUE;
}

static int send_dp4_game_msg(SOCKET s, DWORD from_id, DWORD to_id, const char *text)
{
    size_t tlen = strlen(text);
    size_t total = sizeof(DP_SpHeader) + sizeof(DP_GameMsgWire) + tlen;
    uint8_t pkt[256];
    if (total > sizeof(pkt)) return 0;
    memset(pkt, 0, total);
    DP_SpHeader sp;
    memset(&sp, 0, sizeof(sp));
    sp.mixed = 0xfab00000u + (uint32_t)total;
    DP_GameMsgWire gm;
    gm.fromId = from_id;
    gm.toId = to_id;
    memcpy(pkt, &sp, sizeof(sp));
    memcpy(pkt + sizeof(sp), &gm, sizeof(gm));
    memcpy(pkt + sizeof(sp) + sizeof(gm), text, tlen);
    return send_all_sock(s, pkt, (int)total);
}

static void test_dp4_wire_cio_and_peers(void)
{
    HMODULE h_dpx = LoadLibraryA("dplayx.dll");
    CHECK(h_dpx != NULL, "LoadLibraryA(dplayx.dll) failed");
    if (!h_dpx) return;

    typedef HRESULT (WINAPI *PFN_DPCreate)(const GUID *, void **, void *);
    PFN_DPCreate pDPCreate = (PFN_DPCreate)GetProcAddress(h_dpx, "DirectPlayCreate");
    CHECK(pDPCreate != NULL, "DirectPlayCreate missing");
    if (!pDPCreate) return;

    SOCKET us = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    SOCKET ts = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(us != INVALID_SOCKET && ts != INVALID_SOCKET, "mock host sockets failed");
    if (us == INVALID_SOCKET || ts == INVALID_SOCKET) {
        if (us != INVALID_SOCKET) closesocket(us);
        if (ts != INVALID_SOCKET) closesocket(ts);
        return;
    }

    int one = 1;
    setsockopt(us, SOL_SOCKET, SO_REUSEADDR, (const char *)&one, sizeof(one));
    struct sockaddr_in uaddr;
    memset(&uaddr, 0, sizeof(uaddr));
    uaddr.sin_family = AF_INET;
    uaddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    uaddr.sin_port = htons(47624);
    if (bind(us, (struct sockaddr *)&uaddr, sizeof(uaddr)) != 0) {
        fprintf(stderr, "NOTE: UDP 47624 busy (err=%d); skipping live DP4 wire subtest\n", WSAGetLastError());
        closesocket(us);
        closesocket(ts);
        return;
    }

    struct sockaddr_in taddr;
    memset(&taddr, 0, sizeof(taddr));
    taddr.sin_family = AF_INET;
    taddr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    taddr.sin_port = 0;
    CHECK(bind(ts, (struct sockaddr *)&taddr, sizeof(taddr)) == 0 && listen(ts, 16) == 0,
          "mock TCP listen failed");
    int tlen = sizeof(taddr);
    CHECK(getsockname(ts, (struct sockaddr *)&taddr, &tlen) == 0, "getsockname failed");

    MockDp4Host host;
    memset(&host, 0, sizeof(host));
    host.udp_sock = us;
    host.tcp_listen = ts;
    host.host_port_be = taddr.sin_port;
    HANDLE h_host = CreateThread(NULL, 0, mock_dp4_host_proc, &host, 0, NULL);
    CHECK(h_host != NULL, "CreateThread(mock_dp4_host) failed");

    void *dp1 = NULL;
    T_DP4 *dp4 = NULL;
    HRESULT hr = pDPCreate(&kDPSPGUID_TCPIP, &dp1, NULL);
    CHECK(hr == S_OK && dp1 != NULL, "DirectPlayCreate hr=%#lx", (unsigned long)hr);
    if (dp1) {
        hr = ((T_DP4 *)dp1)->vtbl->QI(dp1, &kIID_IDirectPlay4, (void **)&dp4);
        CHECK(hr == S_OK && dp4 != NULL, "QI IDirectPlay4 hr=%#lx", (unsigned long)hr);
        ((T_DP4 *)dp1)->vtbl->Release(dp1);
    }

    if (dp4) {
        T_DPSESSIONDESC2 sd;
        memset(&sd, 0, sizeof(sd));
        sd.dwSize = sizeof(sd);
        sd.guidApplication = kDP4AppGuid;
        int seen = 0;
        hr = dp4->vtbl->EnumSessions(dp4, &sd, 250, (void *)dp4_enum_cb, &seen, 0);
        CHECK(hr == S_OK && seen >= 1, "EnumSessions hr=%#lx seen=%d", (unsigned long)hr, seen);

        /* Start concurrent SuspendThread/ResumeThread stressor to inject SIG_SUSPEND / EINTR */
        HANDLE cur_th = NULL;
        DuplicateHandle(GetCurrentProcess(), GetCurrentThread(), GetCurrentProcess(),
                        &cur_th, THREAD_SUSPEND_RESUME, FALSE, 0);
        SuspendStress stress = { cur_th, 0 };
        HANDLE h_stress = cur_th ? CreateThread(NULL, 0, suspend_stress_proc, &stress, 0, NULL) : NULL;

        sd.guidInstance = kDP4InstGuid;
        /* Open (DPOPEN_JOIN = 1) twice + Close to exercise wake_pipe write/read + accept4 under EINTR */
        for (int iter = 0; iter < 3; iter++) {
            hr = dp4->vtbl->Open(dp4, &sd, 1 /* DPOPEN_JOIN */);
            CHECK(hr == S_OK, "Open(DPOPEN_JOIN) iter %d hr=%#lx", iter, (unsigned long)hr);
            if (iter == 1) {
                /* Exercise dp4_open_join_wire stopping an active recv_worker directly (line 4318) */
                continue;
            }
            if (iter == 0) {
                hr = dp4->vtbl->Close(dp4);
                CHECK(hr == S_OK, "Close iter 0 hr=%#lx", (unsigned long)hr);
            }
        }

        if (h_stress) {
            InterlockedExchange(&stress.stop, 1);
            WaitForSingleObject(h_stress, 3000);
            CloseHandle(h_stress);
        }
        if (cur_th) CloseHandle(cur_th);

        /* Create a local player so dp4_recv_worker delivers incoming game frames to inbox */
        HANDLE ev = CreateEventA(NULL, FALSE, FALSE, NULL);
        DWORD pid = 0;
        T_DPNAME nm;
        memset(&nm, 0, sizeof(nm));
        nm.dwSize = sizeof(nm);
        nm.lpszShortName = (WCHAR *)L"P1";
        hr = dp4->vtbl->CreatePlayer(dp4, &pid, &nm, ev, NULL, 0, 0);
        CHECK(hr == S_OK && pid >= 100, "CreatePlayer hr=%#lx pid=%lu", (unsigned long)hr, (unsigned long)pid);

        /* Multi-peer disconnect compaction test (H34-SC-07):
         * Connect 16 peers to DP4 listen_fd, wait for accept, close 12 of them in one burst,
         * keep 4 live (indices 1, 5, 11, 15), connect 2 new tail peers, and verify game frames
         * sent on surviving peer 11 and new peer 17 both arrive intact! */
        uint16_t cport = (uint16_t)InterlockedCompareExchange(&host.client_listen_port_be, 0, 0);
        CHECK(cport != 0, "client listen port captured");
        if (cport != 0 && hr == S_OK) {
            SOCKET peers[18];
            for (int i = 0; i < 18; i++) peers[i] = INVALID_SOCKET;
            int opened = 0;
            for (int i = 0; i < 16; i++) {
                peers[i] = connect_loopback_port(cport);
                if (peers[i] != INVALID_SOCKET) opened++;
            }
            CHECK(opened == 16, "connected %d/16 extra peers", opened);
            Sleep(80); /* let dp4_recv_worker accept all 16 */

            /* Disconnect 12 peers in a burst (including 0, middle, high indices) */
            for (int i = 0; i < 16; i++) {
                if (i == 1 || i == 5 || i == 11 || i == 15) continue;
                if (peers[i] != INVALID_SOCKET) {
                    closesocket(peers[i]);
                    peers[i] = INVALID_SOCKET;
                }
            }
            /* Open 2 additional peers right during/after the disconnect burst */
            peers[16] = connect_loopback_port(cport);
            peers[17] = connect_loopback_port(cport);
            CHECK(peers[16] != INVALID_SOCKET && peers[17] != INVALID_SOCKET, "tail peer connect");

            Sleep(80);
            CHECK(send_dp4_game_msg(peers[11], 777, pid, "ALIVE-SURVIVOR"), "send surviving peer");
            CHECK(send_dp4_game_msg(peers[17], 778, pid, "ALIVE-NEWPEER"), "send new tail peer");

            int got_surv = 0, got_new = 0;
            DWORD deadline = GetTickCount() + 2000;
            while ((got_surv == 0 || got_new == 0) && (int)(deadline - GetTickCount()) > 0) {
                DWORD from = 0, to = 0, sz = 128;
                char msg[128];
                memset(msg, 0, sizeof(msg));
                HRESULT rhr = dp4->vtbl->Receive(dp4, &from, &to, 0, msg, &sz);
                if (rhr == S_OK) {
                    if (from == 777 && sz == 14 && memcmp(msg, "ALIVE-SURVIVOR", 14) == 0) got_surv = 1;
                    if (from == 778 && sz == 13 && memcmp(msg, "ALIVE-NEWPEER", 13) == 0) got_new = 1;
                } else {
                    WaitForSingleObject(ev, 20);
                }
            }
            CHECK(got_surv == 1, "surviving peer frame lost after compaction");
            CHECK(got_new == 1, "newly accepted tail peer frame lost after compaction");

            for (int i = 0; i < 18; i++) {
                if (peers[i] != INVALID_SOCKET) closesocket(peers[i]);
            }
        }
        if (ev) CloseHandle(ev);

        hr = dp4->vtbl->Close(dp4);
        CHECK(hr == S_OK, "final dp4 Close hr=%#lx", (unsigned long)hr);
        dp4->vtbl->Release(dp4);
    }

    InterlockedExchange(&host.stop, 1);
    if (h_host) {
        WaitForSingleObject(h_host, 3000);
        CloseHandle(h_host);
    }
    closesocket(us);
    closesocket(ts);
}

/* ============================================================================
 * 2. DirectPlay8 multi-host unregister + Lobby UnRegisterProgram (H34-SC-07)
 * ============================================================================ */

static const GUID kCLSID_DP8Server   = { 0xda825e1b, 0x6830, 0x43d7, { 0x83,0x5d,0x0b,0x5a,0xd8,0x29,0x56,0xa2 } };
static const GUID kCLSID_DP8Client   = { 0x743f1dc6, 0x5aba, 0x429f, { 0x8b,0xdf,0xc5,0x4d,0x03,0x25,0x3d,0xc2 } };
static const GUID kCLSID_DP8Address  = { 0x934a9523, 0xa3ca, 0x4bc5, { 0xad,0xa0,0xd6,0xd9,0x5d,0x97,0x94,0x21 } };
static const GUID kCLSID_DP8SP_TCP   = { 0xebfe7ba0, 0x628d, 0x11d2, { 0xae,0x0f,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kCLSID_DP8LobApp   = { 0x667955ad, 0x6b3b, 0x43ca, { 0xb9,0x49,0xbc,0x69,0xb5,0xba,0xff,0x7f } };
static const GUID kCLSID_DP8LobCli   = { 0x3b2b6775, 0x70b6, 0x45af, { 0x8d,0xea,0xa2,0x09,0xc6,0x95,0x59,0xf3 } };

static const GUID kIID_IDP8Server    = { 0x5102dace, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_IDP8Client    = { 0x5102dacd, 0x241b, 0x11d3, { 0xae,0xa7,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_IDP8Address   = { 0x83783300, 0x4063, 0x4c8a, { 0x9d,0xb3,0x82,0x83,0x0a,0x7f,0xeb,0x31 } };
static const GUID kIID_IDP8LobApp    = { 0x819074a3, 0x016c, 0x11d3, { 0xae,0x14,0x00,0x60,0x97,0xb0,0x14,0x11 } };
static const GUID kIID_IDP8LobCli    = { 0x819074a2, 0x016c, 0x11d3, { 0xae,0x14,0x00,0x60,0x97,0xb0,0x14,0x11 } };

typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidInstance, guidApplication;
    DWORD dwMaxPlayers, dwCurrentPlayers;
    WCHAR *pwszSessionName, *pwszPassword;
    void *pvReservedData; DWORD dwReservedDataSize;
    void *pvApplicationReservedData; DWORD dwApplicationReservedDataSize;
} T_DPN_APP_DESC;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *BuildFromURLW)(void *, const WCHAR *);
    HRESULT (WINAPI *BuildFromURLA)(void *, const char *);
    HRESULT (WINAPI *Duplicate)(void *, void **);
    HRESULT (WINAPI *SetEqual)(void *, void *);
    HRESULT (WINAPI *IsEqual)(void *, void *);
    HRESULT (WINAPI *Clear)(void *);
    HRESULT (WINAPI *GetURLW)(void *, WCHAR *, DWORD *);
    HRESULT (WINAPI *GetURLA)(void *, char *, DWORD *);
    HRESULT (WINAPI *GetSP)(void *, GUID *);
    HRESULT (WINAPI *GetUserData)(void *, void *, DWORD *);
    HRESULT (WINAPI *SetSP)(void *, const GUID *);
    HRESULT (WINAPI *SetUserData)(void *, const void *, DWORD);
    HRESULT (WINAPI *GetNumComponents)(void *, DWORD *);
    HRESULT (WINAPI *GetComponentByName)(void *, const WCHAR *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *GetComponentByIndex)(void *, DWORD, WCHAR *, DWORD *, void *, DWORD *, DWORD *);
    HRESULT (WINAPI *AddComponent)(void *, const WCHAR *, const void *, DWORD, DWORD);
} T_DP8AddrVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *GetSendQ)(void *, DWORD, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *GetAppDesc)(void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *SetSrvInfo)(void *, const void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetCliInfo)(void *, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *GetCliAddr)(void *, DWORD, void **, DWORD);
    HRESULT (WINAPI *GetLocalHostAddrs)(void *, void **, DWORD *, DWORD);
    HRESULT (WINAPI *SetAppDesc)(void *, const void *, DWORD);
    HRESULT (WINAPI *Host)(void *, const void *, void **, DWORD, const void *, const void *, void *, DWORD);
    void   *slots[9];
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_DP8SrvVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumSP)(void *, const GUID *, const GUID *, void *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *EnumHosts)(void *, void *, void *, void *, void *, DWORD, DWORD, DWORD, DWORD, void *, DWORD *, DWORD);
    HRESULT (WINAPI *CancelAsync)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Connect)(void *, const void *, void *, void *, const void *, const void *, const void *, DWORD, void *, DWORD *, DWORD);
    void   *slots[6];
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_DP8CliVtbl;

typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidApplication;
    WCHAR *pwszApplicationName, *pwszCommandLine, *pwszCurrentDirectory, *pwszDescription;
    WCHAR *pwszExecutableFilename, *pwszExecutablePath, *pwszLauncherFilename, *pwszLauncherPath;
} T_DPL_PROGRAM_DESC;

typedef struct {
    DWORD dwSize, dwFlags;
    GUID guidApplication;
    void *pdplConnectionSettings;
    void *pvLobbyConnectData;
    DWORD dwLobbyConnectDataSize;
} T_DPL_CONNECT_INFO;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD *, DWORD);
    HRESULT (WINAPI *RegisterProgram)(void *, void *, DWORD);
    HRESULT (WINAPI *UnRegisterProgram)(void *, GUID *, DWORD);
    HRESULT (WINAPI *Send)(void *, DWORD, BYTE *, DWORD, DWORD);
    HRESULT (WINAPI *SetAvail)(void *, BOOL, DWORD);
    HRESULT (WINAPI *UpdateStatus)(void *, DWORD, DWORD, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_DP8LobAppVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, REFIID, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    HRESULT (WINAPI *Initialize)(void *, void *, void *, DWORD);
    HRESULT (WINAPI *EnumLocal)(void *, GUID *, BYTE *, DWORD *, DWORD *, DWORD);
    HRESULT (WINAPI *ConnectApp)(void *, void *, void *, DWORD *, DWORD, DWORD);
    HRESULT (WINAPI *Send)(void *, DWORD, BYTE *, DWORD, DWORD);
    HRESULT (WINAPI *ReleaseApp)(void *, DWORD, DWORD);
    HRESULT (WINAPI *Close)(void *, DWORD);
} T_DP8LobCliVtbl;

static HRESULT WINAPI dp8_noop_handler(void *ctx, DWORD msg_id, void *msg)
{
    (void)ctx; (void)msg_id; (void)msg;
    return S_OK;
}

static void *make_dp8_addr(DWORD port)
{
    void *addr = NULL;
    if (CoCreateInstance(&kCLSID_DP8Address, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Address, &addr) != S_OK || !addr)
        return NULL;
    const T_DP8AddrVtbl *v = *(const T_DP8AddrVtbl **)addr;
    v->SetSP(addr, &kCLSID_DP8SP_TCP);
    v->AddComponent(addr, L"port", &port, sizeof(port), 2 /* DPNA_DATATYPE_DWORD */);
    return addr;
}

static void test_dp8_hosts_and_lobby(void)
{
    enum { N_HOSTS = 12 };
    void *srvs[N_HOSTS];
    GUID app_guids[N_HOSTS];
    memset(srvs, 0, sizeof(srvs));

    for (int i = 0; i < N_HOSTS; i++) {
        HRESULT hr = CoCreateInstance(&kCLSID_DP8Server, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Server, &srvs[i]);
        CHECK(hr == S_OK && srvs[i] != NULL, "DP8Server[%d] create hr=%#lx", i, (unsigned long)hr);
        if (!srvs[i]) continue;
        const T_DP8SrvVtbl *sv = *(const T_DP8SrvVtbl **)srvs[i];
        hr = sv->Initialize(srvs[i], NULL, (void *)dp8_noop_handler, 0);
        CHECK(hr == S_OK, "DP8Server[%d] Init hr=%#lx", i, (unsigned long)hr);
        app_guids[i] = kDP4AppGuid;
        app_guids[i].Data1 = 0x50000000u + (DWORD)i;
        WCHAR sname[32];
        swprintf(sname, 32, L"H34Host_%d", i);
        T_DPN_APP_DESC ad;
        memset(&ad, 0, sizeof(ad));
        ad.dwSize = sizeof(ad);
        ad.guidApplication = app_guids[i];
        ad.pwszSessionName = sname;
        void *addr = make_dp8_addr(34000u + (DWORD)i);
        CHECK(addr != NULL, "DP8Address[%d] create", i);
        if (addr) {
            hr = sv->Host(srvs[i], &ad, &addr, 1, NULL, NULL, NULL, 0);
            CHECK(hr == S_OK, "DP8Server[%d] Host hr=%#lx", i, (unsigned long)hr);
            (*(const T_DP8AddrVtbl **)addr)->Release(addr);
        }
    }

    /* Unregister all even-indexed hosts (exercises dp8_host_unregister_locked single-pass compaction) */
    for (int i = 0; i < N_HOSTS; i += 2) {
        if (srvs[i]) {
            const T_DP8SrvVtbl *sv = *(const T_DP8SrvVtbl **)srvs[i];
            sv->Close(srvs[i], 0);
            sv->Release(srvs[i]);
            srvs[i] = NULL;
        }
    }

    /* Connect a client to surviving odd-indexed host #9 */
    void *cli = NULL;
    HRESULT hr = CoCreateInstance(&kCLSID_DP8Client, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8Client, &cli);
    CHECK(hr == S_OK && cli != NULL, "DP8Client create hr=%#lx", (unsigned long)hr);
    if (cli) {
        const T_DP8CliVtbl *cv = *(const T_DP8CliVtbl **)cli;
        CHECK(cv->Initialize(cli, NULL, (void *)dp8_noop_handler, 0) == S_OK, "DP8Client Init");
        T_DPN_APP_DESC ad;
        memset(&ad, 0, sizeof(ad));
        ad.dwSize = sizeof(ad);
        ad.guidApplication = app_guids[9];
        void *haddr = make_dp8_addr(34009u);
        void *daddr = make_dp8_addr(0u);
        if (haddr && daddr) {
            hr = cv->Connect(cli, &ad, haddr, daddr, NULL, NULL, NULL, 0, NULL, NULL, 0x80000000u /* DPNCONNECT_SYNC */);
            CHECK(hr == S_OK, "DP8Client Connect surviving host 9 hr=%#lx", (unsigned long)hr);
        }
        if (haddr) (*(const T_DP8AddrVtbl **)haddr)->Release(haddr);
        if (daddr) (*(const T_DP8AddrVtbl **)daddr)->Release(daddr);
        cv->Close(cli, 0);
        cv->Release(cli);
    }

    for (int i = 1; i < N_HOSTS; i += 2) {
        if (srvs[i]) {
            const T_DP8SrvVtbl *sv = *(const T_DP8SrvVtbl **)srvs[i];
            sv->Close(srvs[i], 0);
            sv->Release(srvs[i]);
        }
    }

    /* Lobby RegisterProgram / UnRegisterProgram compaction */
    void *lapp = NULL, *lcli = NULL;
    hr = CoCreateInstance(&kCLSID_DP8LobApp, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8LobApp, &lapp);
    CHECK(hr == S_OK && lapp != NULL, "DP8LobApp create hr=%#lx", (unsigned long)hr);
    hr = CoCreateInstance(&kCLSID_DP8LobCli, NULL, CLSCTX_INPROC_SERVER, &kIID_IDP8LobCli, &lcli);
    CHECK(hr == S_OK && lcli != NULL, "DP8LobCli create hr=%#lx", (unsigned long)hr);
    if (lapp && lcli) {
        const T_DP8LobAppVtbl *av = *(const T_DP8LobAppVtbl **)lapp;
        const T_DP8LobCliVtbl *cv = *(const T_DP8LobCliVtbl **)lcli;
        DWORD conn = 0;
        CHECK(av->Initialize(lapp, NULL, (void *)dp8_noop_handler, &conn, 0) == S_OK, "LobApp Init");
        CHECK(cv->Initialize(lcli, NULL, (void *)dp8_noop_handler, 0) == S_OK, "LobCli Init");

        enum { N_PROGS = 32 };
        GUID pguids[N_PROGS];
        for (int i = 0; i < N_PROGS; i++) {
            pguids[i] = kDP4AppGuid;
            pguids[i].Data1 = 0x60000000u + (DWORD)i;
            T_DPL_PROGRAM_DESC pd;
            memset(&pd, 0, sizeof(pd));
            pd.dwSize = sizeof(pd);
            pd.guidApplication = pguids[i];
            CHECK(av->RegisterProgram(lapp, &pd, 0) == S_OK, "RegisterProgram[%d]", i);
        }
        /* Unregister even GUIDs */
        for (int i = 0; i < N_PROGS; i += 2) {
            CHECK(av->UnRegisterProgram(lapp, &pguids[i], 0) == S_OK, "UnRegisterProgram[%d]", i);
        }
        /* Verify even GUIDs fail with DPNERR_DOESNOTEXIST (0x80158105) and odd GUIDs succeed */
        for (int i = 0; i < N_PROGS; i++) {
            T_DPL_CONNECT_INFO ci;
            memset(&ci, 0, sizeof(ci));
            ci.dwSize = sizeof(ci);
            ci.guidApplication = pguids[i];
            DWORD hApp = 0;
            HRESULT chr = cv->ConnectApp(lcli, &ci, NULL, &hApp, 100, 0);
            if ((i & 1) == 0) {
                CHECK(chr == (HRESULT)0x80158180u, "even prog[%d] expected DOESNOTEXIST got %#lx", i, (unsigned long)chr);
            } else {
                CHECK(chr == S_OK && hApp != 0, "odd prog[%d] ConnectApp hr=%#lx h=%lu", i, (unsigned long)chr, (unsigned long)hApp);
                if (chr == S_OK) cv->ReleaseApp(lcli, hApp, 0);
            }
        }
        for (int i = 1; i < N_PROGS; i += 2)
            av->UnRegisterProgram(lapp, &pguids[i], 0);
        av->Close(lapp, 0);
        cv->Close(lcli, 0);
    }
    if (lapp) (*(const T_DP8LobAppVtbl **)lapp)->Release(lapp);
    if (lcli) (*(const T_DP8LobCliVtbl **)lcli)->Release(lcli);
}

/* ============================================================================
 * 3. VSS IVssBackupComponents::DeleteSnapshots O(N) compaction (p3_kernel_sat)
 * ============================================================================ */

typedef struct {
    GUID m_SnapshotId;
    GUID m_SnapshotSetId;
    LONG m_lSnapshotsCount;
    WCHAR *m_pwszSnapshotDeviceObject;
    WCHAR *m_pwszOriginalVolumeName;
    WCHAR *m_pwszOriginatingMachine;
    WCHAR *m_pwszServiceMachine;
    WCHAR *m_pwszExposedName;
    WCHAR *m_pwszExposedPath;
    GUID m_ProviderId;
    LONG m_lSnapshotAttributes;
    LONGLONG m_tsCreationTimestamp;
    LONG m_eStatus;
} __attribute__((aligned(8))) T_VSS_SNAPSHOT_PROP;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
    void   *slots_3_to_35[33];
    HRESULT (WINAPI *StartSnapshotSet)(void *, GUID *);
    HRESULT (WINAPI *AddToSnapshotSet)(void *, WCHAR *, GUID, GUID *);
    HRESULT (WINAPI *DoSnapshotSet)(void *, void **);
    HRESULT (WINAPI *DeleteSnapshots)(void *, GUID, int, BOOL, LONG *, GUID *);
    void   *slot40_Import;
    HRESULT (WINAPI *BreakSnapshotSet)(void *, GUID);
    HRESULT (WINAPI *GetSnapshotProperties)(void *, GUID, void *);
} T_VssBackupVtbl;

typedef struct {
    HRESULT (WINAPI *QI)(void *, const GUID *, void **);
    ULONG   (WINAPI *AddRef)(void *);
    ULONG   (WINAPI *Release)(void *);
} T_UnkVtbl;

static void free_vss_prop(T_VSS_SNAPSHOT_PROP *p)
{
    CoTaskMemFree(p->m_pwszSnapshotDeviceObject);
    CoTaskMemFree(p->m_pwszOriginalVolumeName);
    CoTaskMemFree(p->m_pwszOriginatingMachine);
    CoTaskMemFree(p->m_pwszServiceMachine);
    CoTaskMemFree(p->m_pwszExposedName);
    CoTaskMemFree(p->m_pwszExposedPath);
}

static void test_vss_delete_snapshots(void)
{
    HMODULE h_vss = LoadLibraryA("vssapi.dll");
    CHECK(h_vss != NULL, "LoadLibraryA(vssapi.dll) failed");
    if (!h_vss) return;

    typedef HRESULT (WINAPI *PFN_CreateVss)(void **);
    PFN_CreateVss pCreate = (PFN_CreateVss)GetProcAddress(h_vss, "CreateVssBackupComponentsInternal");
    CHECK(pCreate != NULL, "CreateVssBackupComponentsInternal missing");
    if (!pCreate) return;

    void *bc = NULL;
    HRESULT hr = pCreate(&bc);
    CHECK(hr == S_OK && bc != NULL, "CreateVssBackupComponentsInternal hr=%#lx", (unsigned long)hr);
    if (!bc) return;

    const T_VssBackupVtbl *v = *(const T_VssBackupVtbl **)bc;
    enum { N_SETS = 3, PER_SET = 64 };
    GUID set_ids[N_SETS];
    GUID snap_ids[N_SETS][PER_SET];
    GUID prov_null;
    memset(&prov_null, 0, sizeof(prov_null));

    for (int s = 0; s < N_SETS; s++) {
        hr = v->StartSnapshotSet(bc, &set_ids[s]);
        CHECK(hr == S_OK, "StartSnapshotSet[%d] hr=%#lx", s, (unsigned long)hr);
        for (int i = 0; i < PER_SET; i++) {
            hr = v->AddToSnapshotSet(bc, (WCHAR *)L"C:\\", prov_null, &snap_ids[s][i]);
            CHECK(hr == S_OK, "AddToSnapshotSet[%d][%d] hr=%#lx", s, i, (unsigned long)hr);
        }
        void *async_obj = NULL;
        hr = v->DoSnapshotSet(bc, &async_obj);
        CHECK(hr == S_OK && async_obj != NULL, "DoSnapshotSet[%d] hr=%#lx", s, (unsigned long)hr);
        if (async_obj) (*(const T_UnkVtbl **)async_obj)->Release(async_obj);
    }

    LONG deleted = -1;
    GUID non_del;
    /* Delete a single snapshot in set 0 */
    hr = v->DeleteSnapshots(bc, snap_ids[0][17], 3 /* VSS_OBJECT_SNAPSHOT */, TRUE, &deleted, &non_del);
    CHECK(hr == S_OK && deleted == 1, "DeleteSnapshots single hr=%#lx del=%ld", (unsigned long)hr, (long)deleted);

    /* Re-deleting same snapshot returns VSS_E_OBJECT_NOT_FOUND */
    hr = v->DeleteSnapshots(bc, snap_ids[0][17], 3, TRUE, &deleted, &non_del);
    CHECK(hr == (HRESULT)0x80042308u && deleted == 0, "DeleteSnapshots dup hr=%#lx del=%ld", (unsigned long)hr, (long)deleted);

    /* Delete entire set 0 -> 63 remaining snapshots deleted in one pass */
    hr = v->DeleteSnapshots(bc, set_ids[0], 2 /* VSS_OBJECT_SNAPSHOT_SET */, TRUE, &deleted, &non_del);
    CHECK(hr == S_OK && deleted == PER_SET - 1, "DeleteSnapshots set0 hr=%#lx del=%ld", (unsigned long)hr, (long)deleted);

    /* Delete entire set 1 -> 64 snapshots deleted */
    hr = v->DeleteSnapshots(bc, set_ids[1], 2, TRUE, &deleted, &non_del);
    CHECK(hr == S_OK && deleted == PER_SET, "DeleteSnapshots set1 hr=%#lx del=%ld", (unsigned long)hr, (long)deleted);

    /* Surviving set 2 snapshots intact */
    T_VSS_SNAPSHOT_PROP prop;
    memset(&prop, 0, sizeof(prop));
    hr = v->GetSnapshotProperties(bc, snap_ids[2][0], &prop);
    CHECK(hr == S_OK && memcmp(&prop.m_SnapshotSetId, &set_ids[2], sizeof(GUID)) == 0 && prop.m_lSnapshotsCount == PER_SET,
          "GetSnapshotProperties set2[0] hr=%#lx cnt=%ld", (unsigned long)hr, (long)prop.m_lSnapshotsCount);
    if (hr == S_OK) free_vss_prop(&prop);

    memset(&prop, 0, sizeof(prop));
    hr = v->GetSnapshotProperties(bc, snap_ids[2][PER_SET - 1], &prop);
    CHECK(hr == S_OK && memcmp(&prop.m_SnapshotId, &snap_ids[2][PER_SET - 1], sizeof(GUID)) == 0,
          "GetSnapshotProperties set2[last] hr=%#lx", (unsigned long)hr);
    if (hr == S_OK) free_vss_prop(&prop);

    /* Clean up set 2 */
    hr = v->DeleteSnapshots(bc, set_ids[2], 2, TRUE, &deleted, &non_del);
    CHECK(hr == S_OK && deleted == PER_SET, "DeleteSnapshots set2 hr=%#lx del=%ld", (unsigned long)hr, (long)deleted);

    v->Release(bc);
}

/* ============================================================================
 * 4. WinUSB invalid-handle sanity check
 * ============================================================================ */
static void test_winusb_sanity(void)
{
    HMODULE h_wu = LoadLibraryA("winusb.dll");
    CHECK(h_wu != NULL, "LoadLibraryA(winusb.dll) failed");
    if (!h_wu) return;
    typedef BOOL (WINAPI *PFN_WinUsbInit)(HANDLE, void **);
    PFN_WinUsbInit pInit = (PFN_WinUsbInit)GetProcAddress(h_wu, "WinUsb_Initialize");
    CHECK(pInit != NULL, "WinUsb_Initialize missing");
    if (!pInit) return;
    void *iface = (void *)(uintptr_t)0x1234u;
    SetLastError(0);
    BOOL ok = pInit(INVALID_HANDLE_VALUE, &iface);
    CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE && iface == NULL,
          "WinUsb_Initialize(INVALID_HANDLE_VALUE) ok=%d err=%lu iface=%p",
          ok, (unsigned long)GetLastError(), iface);
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup failed");
    CHECK(SUCCEEDED(CoInitializeEx(NULL, COINIT_MULTITHREADED)), "CoInitializeEx failed");

    test_dp4_wire_cio_and_peers();
    test_dp8_hosts_and_lobby();
    test_vss_delete_snapshots();
    test_winusb_sanity();

    CoUninitialize();
    WSACleanup();

    if (g_fails) {
        fprintf(stderr, "TEST_H34_P1_CIO05_08_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H34_P1_CIO05_08_1440 OK\n");
    return 0;
}
