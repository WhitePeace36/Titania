/* OWN-8 Winsock Win11 26100 parity regression test (sweep162):
 *  - options.fragment (IPv4 & IPv6, TCP & UDP, all 23 sequences = 92 rows)
 *  - options.ttl (IPv4 & IPv6, TCP & UDP & RAW, -1/0/1/255/256/-2)
 *  - arrays & arrays_overlapped (WSARecv/From/Msg, WSASend/To/Msg x 4 states x 10 cases = 480 rows)
 *  - closed.closesocket_during (all 12 stream/UDP/accept/select/ReadFile/AF_UNIX rows + UDP queued-close)
 *  - connect.refused (blocking/second/nonblocking/AF_UNIX) & select negative/mixed timevals
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>

#ifndef AF_UNIX
#define AF_UNIX 1
#endif
#ifndef IP_DONTFRAGMENT
#define IP_DONTFRAGMENT 14
#endif
#ifndef IP_MTU_DISCOVER
#define IP_MTU_DISCOVER 71
#endif
#ifndef IPV6_DONTFRAG
#define IPV6_DONTFRAG 14
#endif
#ifndef IPV6_MTU_DISCOVER
#define IPV6_MTU_DISCOVER 71
#endif
#ifndef MSG_WAITALL
#define MSG_WAITALL 0x8
#endif

typedef struct {
    ADDRESS_FAMILY sun_family;
    char sun_path[108];
} SOCKADDR_UN_;

static int g_fail;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        int w_ = WSAGetLastError(); \
        g_fail++; \
        printf("FAIL line %d: %s (wsa=%d gle=%lu): ", __LINE__, #c, w_, (unsigned long)GetLastError()); \
        printf(__VA_ARGS__); \
        printf("\n"); \
        fflush(stdout); \
    } \
} while (0)

static struct sockaddr_in loop4(USHORT port)
{
    struct sockaddr_in a;
    memset(&a, 0, sizeof a);
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    a.sin_port = port;
    return a;
}

static USHORT port_of(SOCKET s)
{
    struct sockaddr_in a;
    int n = sizeof a;
    memset(&a, 0, sizeof a);
    return getsockname(s, (struct sockaddr *)&a, &n) == 0 ? a.sin_port : 0;
}

static SOCKET udp4_bound(void)
{
    SOCKET s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    struct sockaddr_in a = loop4(0);
    CHECK(s != INVALID_SOCKET && bind(s, (struct sockaddr *)&a, sizeof a) == 0, "udp4_bound");
    return s;
}

static void tcp_pair(SOCKET *c, SOCKET *s)
{
    SOCKET l = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a = loop4(0);
    int one = 1;
    CHECK(l != INVALID_SOCKET && bind(l, (struct sockaddr *)&a, sizeof a) == 0 && listen(l, 4) == 0, "tcp listen");
    a = loop4(port_of(l));
    *c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(*c != INVALID_SOCKET && connect(*c, (struct sockaddr *)&a, sizeof a) == 0, "tcp connect");
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "tcp accept");
    setsockopt(*c, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    setsockopt(*s, IPPROTO_TCP, TCP_NODELAY, (const char *)&one, sizeof one);
    closesocket(l);
}

static void unix_pair(SOCKET *c, SOCKET *s)
{
    char tmp[MAX_PATH];
    GetTempPathA(sizeof tmp, tmp);
    char path[108];
    snprintf(path, sizeof path, "%sown8_%lu_%lu.sock", tmp, (unsigned long)GetCurrentProcessId(), (unsigned long)GetTickCount());
    DeleteFileA(path);
    SOCKET l = socket(AF_UNIX, SOCK_STREAM, 0);
    SOCKADDR_UN_ u;
    memset(&u, 0, sizeof u);
    u.sun_family = AF_UNIX;
    strncpy(u.sun_path, path, sizeof u.sun_path - 1);
    CHECK(l != INVALID_SOCKET && bind(l, (struct sockaddr *)&u, sizeof u) == 0 && listen(l, 4) == 0, "unix listen");
    *c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(*c != INVALID_SOCKET && connect(*c, (struct sockaddr *)&u, sizeof u) == 0, "unix connect");
    *s = accept(l, NULL, NULL);
    CHECK(*s != INVALID_SOCKET, "unix accept");
    closesocket(l);
    DeleteFileA(path);
}

static void wait_readable(SOCKET s)
{
    fd_set rf;
    struct timeval tv = { 2, 0 };
    FD_ZERO(&rf);
    FD_SET(s, &rf);
    CHECK(select(0, &rf, NULL, NULL, &tv) == 1, "wait_readable");
}

static void *get_ext(SOCKET s, GUID g)
{
    void *fn = NULL;
    DWORD cb = 0;
    CHECK(WSAIoctl(s, SIO_GET_EXTENSION_FUNCTION_POINTER, &g, sizeof g, &fn, sizeof fn, &cb, NULL, NULL) == 0 && fn != NULL, "get_ext");
    return fn;
}

/* ------------------------------------------------------------------ 1. options.fragment (92 rows) */
struct frag_seq {
    const char *name;
    int ops[3][2];    /* {opt (0=none, 14=DF, 71=MD), val} */
    int rc[3];        /* 0=ok, WSAEINVAL=err10022 */
    int want_df_tcp;
    int want_df_udp;
    int want_md;
};

static void test_options_fragment(void)
{
    static const struct frag_seq seqs[] = {
        { "fresh",       { {0,0},   {0,0},   {0,0}  }, { 0, 0, 0 },                  1, 0, 0 },
        { "DF1",         { {14,1},  {0,0},   {0,0}  }, { 0, 0, 0 },                  1, 1, 0 },
        { "DF0",         { {14,0},  {0,0},   {0,0}  }, { 0, 0, 0 },                  0, 0, 0 },
        { "DF1_DF0",     { {14,1},  {14,0},  {0,0}  }, { 0, 0, 0 },                  0, 0, 0 },
        { "MD0",         { {71,0},  {0,0},   {0,0}  }, { 0, 0, 0 },                  1, 0, 0 },
        { "MD1",         { {71,1},  {0,0},   {0,0}  }, { 0, 0, 0 },                  1, 1, 1 },
        { "MD2",         { {71,2},  {0,0},   {0,0}  }, { 0, 0, 0 },                  0, 0, 2 },
        { "MD3",         { {71,3},  {0,0},   {0,0}  }, { 0, 0, 0 },                  1, 1, 3 },
        { "MD4",         { {71,4},  {0,0},   {0,0}  }, { WSAEINVAL, 0, 0 },          1, 0, 0 },
        { "MD-1",        { {71,-1}, {0,0},   {0,0}  }, { WSAEINVAL, 0, 0 },          1, 0, 0 },
        { "DF1_MD0",     { {14,1},  {71,0},  {0,0}  }, { 0, WSAEINVAL, 0 },          1, 1, 0 },
        { "DF1_MD1",     { {14,1},  {71,1},  {0,0}  }, { 0, WSAEINVAL, 0 },          1, 1, 0 },
        { "DF1_MD2",     { {14,1},  {71,2},  {0,0}  }, { 0, WSAEINVAL, 0 },          1, 1, 0 },
        { "DF1_MD3",     { {14,1},  {71,3},  {0,0}  }, { 0, WSAEINVAL, 0 },          1, 1, 0 },
        { "DF0_MD1",     { {14,0},  {71,1},  {0,0}  }, { 0, WSAEINVAL, 0 },          0, 0, 0 },
        { "DF0_MD2",     { {14,0},  {71,2},  {0,0}  }, { 0, WSAEINVAL, 0 },          0, 0, 0 },
        { "DF0_MD3",     { {14,0},  {71,3},  {0,0}  }, { 0, WSAEINVAL, 0 },          0, 0, 0 },
        { "MD1_DF0",     { {71,1},  {14,0},  {0,0}  }, { 0, WSAEINVAL, 0 },          1, 1, 1 },
        { "MD1_DF1",     { {71,1},  {14,1},  {0,0}  }, { 0, WSAEINVAL, 0 },          1, 1, 1 },
        { "MD2_DF1",     { {71,2},  {14,1},  {0,0}  }, { 0, WSAEINVAL, 0 },          0, 0, 2 },
        { "MD3_DF0",     { {71,3},  {14,0},  {0,0}  }, { 0, WSAEINVAL, 0 },          1, 1, 3 },
        { "DF1_DF0_MD1", { {14,1},  {14,0},  {71,1} }, { 0, 0, WSAEINVAL },          0, 0, 0 },
        { "MD1_MD0_DF1", { {71,1},  {71,0},  {14,1} }, { 0, 0, 0 },                  1, 1, 0 },
    };
    static const struct { int af, type, level; const char *name; } kinds[] = {
        { AF_INET,  SOCK_STREAM, IPPROTO_IP,   "ipv4.tcp" },
        { AF_INET,  SOCK_DGRAM,  IPPROTO_IP,   "ipv4.udp" },
        { AF_INET6, SOCK_STREAM, IPPROTO_IPV6, "ipv6.tcp" },
        { AF_INET6, SOCK_DGRAM,  IPPROTO_IPV6, "ipv6.udp" },
    };
    for (unsigned k = 0; k < sizeof kinds / sizeof *kinds; k++) {
        for (unsigned i = 0; i < sizeof seqs / sizeof *seqs; i++) {
            SOCKET s = socket(kinds[k].af, kinds[k].type, 0);
            CHECK(s != INVALID_SOCKET, "frag %s.%s socket", kinds[k].name, seqs[i].name);
            for (int step = 0; step < 3; step++) {
                int opt = seqs[i].ops[step][0];
                if (!opt) continue;
                int v = seqs[i].ops[step][1];
                WSASetLastError(0);
                int r = setsockopt(s, kinds[k].level, opt, (const char *)&v, sizeof v);
                if (seqs[i].rc[step] == 0) {
                    CHECK(r == 0, "frag %s.%s step %d opt %d val %d", kinds[k].name, seqs[i].name, step, opt, v);
                } else {
                    CHECK(r == SOCKET_ERROR && WSAGetLastError() == seqs[i].rc[step],
                          "frag %s.%s step %d opt %d val %d got r=%d err=%d want=%d",
                          kinds[k].name, seqs[i].name, step, opt, v, r, WSAGetLastError(), seqs[i].rc[step]);
                }
            }
            int df = -99, md = -99, dl = sizeof df, ml = sizeof md;
            int want_df = kinds[k].type == SOCK_STREAM ? seqs[i].want_df_tcp : seqs[i].want_df_udp;
            CHECK(getsockopt(s, kinds[k].level, 14, (char *)&df, &dl) == 0 && df == want_df,
                  "frag %s.%s DF got=%d want=%d", kinds[k].name, seqs[i].name, df, want_df);
            CHECK(getsockopt(s, kinds[k].level, 71, (char *)&md, &ml) == 0 && md == seqs[i].want_md,
                  "frag %s.%s MD got=%d want=%d", kinds[k].name, seqs[i].name, md, seqs[i].want_md);
            closesocket(s);
        }
    }
}

/* ------------------------------------------------------------------ 2. options.ttl (36 rows) */
static void test_options_ttl(void)
{
    static const struct { int val, err, want; } cases[] = {
        { -1,  0,         255 },
        {  0,  0,           0 },
        {  1,  0,           1 },
        { 255, 0,         255 },
        { 256, WSAEINVAL, 128 },
        { -2,  WSAEINVAL, 128 },
    };
    static const struct { int af, type, proto, level; const char *name; int opt_raw; } kinds[] = {
        { AF_INET,  SOCK_STREAM, IPPROTO_TCP,  IPPROTO_IP,   "ipv4.tcp", 0 },
        { AF_INET,  SOCK_DGRAM,  IPPROTO_UDP,  IPPROTO_IP,   "ipv4.udp", 0 },
        { AF_INET,  SOCK_RAW,    IPPROTO_ICMP, IPPROTO_IP,   "ipv4.raw", 1 },
        { AF_INET6, SOCK_STREAM, IPPROTO_TCP,  IPPROTO_IPV6, "ipv6.tcp", 0 },
        { AF_INET6, SOCK_DGRAM,  IPPROTO_UDP,  IPPROTO_IPV6, "ipv6.udp", 0 },
        { AF_INET6, SOCK_RAW,    IPPROTO_ICMPV6, IPPROTO_IPV6, "ipv6.raw", 1 },
    };
    for (unsigned k = 0; k < sizeof kinds / sizeof *kinds; k++) {
        for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
            SOCKET s = socket(kinds[k].af, kinds[k].type, kinds[k].proto);
            if (s == INVALID_SOCKET && kinds[k].opt_raw) continue;   /* unprivileged sandbox may lack raw */
            CHECK(s != INVALID_SOCKET, "ttl %s socket", kinds[k].name);
            int def = -1, dl = sizeof def;
            CHECK(getsockopt(s, kinds[k].level, 4, (char *)&def, &dl) == 0 && def == 128,
                  "ttl %s default=%d", kinds[k].name, def);
            int v = cases[i].val;
            WSASetLastError(0);
            int r = setsockopt(s, kinds[k].level, 4, (const char *)&v, sizeof v);
            if (cases[i].err == 0) {
                CHECK(r == 0, "ttl %s set(%d)", kinds[k].name, cases[i].val);
            } else {
                CHECK(r == SOCKET_ERROR && WSAGetLastError() == cases[i].err,
                      "ttl %s set(%d) r=%d err=%d", kinds[k].name, cases[i].val, r, WSAGetLastError());
            }
            int got = -99, gl = sizeof got;
            CHECK(getsockopt(s, kinds[k].level, 4, (char *)&got, &gl) == 0 && got == cases[i].want,
                  "ttl %s set(%d) got=%d want=%d", kinds[k].name, cases[i].val, got, cases[i].want);
            if (kinds[k].af == AF_INET6 && !kinds[k].opt_raw) {
                /* IPPROTO_IP/IP_TTL on v6-only reads back the hop limit */
                int got4 = -99, gl4 = sizeof got4;
                CHECK(getsockopt(s, IPPROTO_IP, IP_TTL, (char *)&got4, &gl4) == 0 && got4 == cases[i].want,
                      "ttl %s v6 IP_TTL set(%d) got=%d want=%d", kinds[k].name, cases[i].val, got4, cases[i].want);
            }
            closesocket(s);
        }
    }
}

/* ------------------------------------------------------------------ 3. arrays & arrays_overlapped (480 rows) */
enum { FN_RECV, FN_RECVFROM, FN_RECVMSG, FN_SEND, FN_SENDTO, FN_SENDMSG };
enum { SK_STREAM, SK_STREAM_UNCONN, SK_UDP_BOUND, SK_UDP_UNBOUND };
enum {
    C_NULL_1, C_NULL_0, C_ARR_0, C_WRAPS, C_7FFF, C_FFFF,
    C_2ND_UNREAD, C_ARR_UNREAD, C_NULL_LEN5, C_NULL_LEN0, C_NUM
};

static const char *const kFnName[] = { "WSARecv", "WSARecvFrom", "WSARecvMsg", "WSASend", "WSASendTo", "WSASendMsg" };
static const char *const kSkName[] = { "stream", "stream_unconnected", "udp_bound", "udp_unbound" };
static const char *const kCaseName[] = {
    "NULL_array_count_1", "NULL_array_count_0", "array_count_0", "count_wraps",
    "count_7FFFFFFF", "count_FFFFFFFF", "second_entry_unreadable", "array_unreadable",
    "NULL_buffer_length_5", "NULL_buffer_length_0"
};

static void expected_array(int fn, int sk, int c, int ov, int *ret, int *err, int *touch_bytes, int *want_pend)
{
    *ret = SOCKET_ERROR;
    *touch_bytes = 0;   /* 0=untouched, 1=set to 0 */
    *want_pend = 0;
    if (fn == FN_RECV && sk == SK_STREAM_UNCONN) { *err = WSAENOTCONN; return; }
    if (fn == FN_RECVFROM && sk == SK_STREAM_UNCONN) { *err = WSAEINVAL; return; }
    if ((fn == FN_RECVMSG || fn == FN_SENDMSG) && (sk == SK_STREAM || sk == SK_STREAM_UNCONN)) { *err = WSAEINVAL; return; }
    if (fn == FN_SEND && sk != SK_STREAM) { *err = WSAENOTCONN; return; }
    if (fn == FN_SENDTO && sk == SK_STREAM_UNCONN) { *err = WSAENOTCONN; return; }
    if ((fn == FN_RECV || fn == FN_RECVFROM || fn == FN_RECVMSG) && sk == SK_UDP_UNBOUND) { *err = WSAEINVAL; return; }

    /* Remaining valid-state combinations */
    int udp_zero_recv = (sk == SK_UDP_BOUND && (fn == FN_RECVFROM || fn == FN_RECVMSG));
    if (c == C_NULL_1 || c == C_NULL_0 || c == C_ARR_0) {
        if (udp_zero_recv) {
            if (ov) { *err = WSA_IO_PENDING; *want_pend = 1; }
            else { *err = WSAEMSGSIZE; *touch_bytes = 1; }
            return;
        }
        *err = WSAEINVAL;
        return;
    }
    if (c == C_WRAPS || c == C_7FFF || c == C_FFFF) { *err = WSAEINVAL; return; }
    if (c == C_2ND_UNREAD || c == C_ARR_UNREAD) { *err = WSAEFAULT; return; }
    if (c == C_NULL_LEN5) {
        if (sk == SK_STREAM && (fn == FN_RECV || fn == FN_RECVFROM)) { *err = WSAECONNABORTED; return; }
        *err = WSAEFAULT;
        return;
    }
    /* C_NULL_LEN0 */
    if (sk == SK_UDP_BOUND && (fn == FN_RECV || fn == FN_RECVFROM || fn == FN_RECVMSG)) {
        if (ov) { *err = WSA_IO_PENDING; *want_pend = 1; }
        else { *err = WSAEMSGSIZE; *touch_bytes = 1; }
        return;
    }
    *ret = 0; *err = 0; *touch_bytes = 1;
}

static void test_arrays(void)
{
    SOCKET tmp = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    LPFN_WSARECVMSG pRecvMsg = (LPFN_WSARECVMSG)get_ext(tmp, (GUID)WSAID_WSARECVMSG);
    LPFN_WSASENDMSG pSendMsg = (LPFN_WSASENDMSG)get_ext(tmp, (GUID)WSAID_WSASENDMSG);
    closesocket(tmp);

    /* Guarded memory: page 0 RW, page 1 NOACCESS */
    char *mem = (char *)VirtualAlloc(NULL, 8192, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc");
    DWORD oldp = 0;
    CHECK(VirtualProtect(mem + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect");
    WSABUF *unreadable_arr = (WSABUF *)(mem + 4096);
    WSABUF *straddle_arr = (WSABUF *)(mem + 4096 - sizeof(WSABUF));
    char payload[8] = "hello";
    straddle_arr[0].len = 5;
    straddle_arr[0].buf = payload;

    SOCKET sink = udp4_bound();
    struct sockaddr_in sink_a = loop4(port_of(sink));
    SOCKET sender = udp4_bound();
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);

    for (int ov_mode = 0; ov_mode < 2; ov_mode++) {
        for (int fn = 0; fn < 6; fn++) {
            for (int sk = 0; sk < 4; sk++) {
                for (int c = 0; c < C_NUM; c++) {
                    SOCKET s = INVALID_SOCKET, peer = INVALID_SOCKET;
                    if (sk == SK_STREAM) {
                        tcp_pair(&s, &peer);
                        if (fn == FN_RECV || fn == FN_RECVFROM || fn == FN_RECVMSG) {
                            CHECK(send(peer, "hello", 5, 0) == 5, "seed stream");
                            wait_readable(s);
                        }
                    } else if (sk == SK_STREAM_UNCONN) {
                        s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
                    } else if (sk == SK_UDP_BOUND) {
                        s = udp4_bound();
                        if (fn == FN_RECV || fn == FN_RECVFROM || fn == FN_RECVMSG) {
                            struct sockaddr_in dst = loop4(port_of(s));
                            CHECK(sendto(sender, "hello", 5, 0, (struct sockaddr *)&dst, sizeof dst) == 5, "seed udp");
                            wait_readable(s);
                        }
                    } else {
                        s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
                    }

                    WSABUF good_wb = { 5, payload };
                    WSABUF null5_wb = { 5, NULL };
                    WSABUF null0_wb = { 0, NULL };
                    WSABUF *bufs = NULL;
                    DWORD cnt = 0;
                    switch (c) {
                    case C_NULL_1:     bufs = NULL; cnt = 1; break;
                    case C_NULL_0:     bufs = NULL; cnt = 0; break;
                    case C_ARR_0:      bufs = &good_wb; cnt = 0; break;
                    case C_WRAPS:      bufs = &good_wb; cnt = (sizeof(void *) == 8) ? 0x40000000u : 0x20000001u; break;
                    case C_7FFF:       bufs = &good_wb; cnt = 0x7FFFFFFFu; break;
                    case C_FFFF:       bufs = &good_wb; cnt = 0xFFFFFFFFu; break;
                    case C_2ND_UNREAD: bufs = straddle_arr; cnt = 2; break;
                    case C_ARR_UNREAD: bufs = unreadable_arr; cnt = 1; break;
                    case C_NULL_LEN5:  bufs = &null5_wb; cnt = 1; break;
                    case C_NULL_LEN0:  bufs = &null0_wb; cnt = 1; break;
                    }

                    const DWORD SENTINEL = 0xDEADBEEFu;
                    DWORD bytes = SENTINEL, fl = 0;
                    struct sockaddr_in from;
                    int fromlen = sizeof from;
                    WSAOVERLAPPED ov;
                    memset(&ov, 0, sizeof ov);
                    ResetEvent(ev);
                    ov.hEvent = ev;
                    WSAOVERLAPPED *pov = ov_mode ? &ov : NULL;

                    WSAMSG wmsg;
                    memset(&wmsg, 0, sizeof wmsg);
                    wmsg.lpBuffers = bufs;
                    wmsg.dwBufferCount = cnt;
                    if (fn == FN_RECVMSG) {
                        wmsg.name = (LPSOCKADDR)&from;
                        wmsg.namelen = sizeof from;
                    } else if (fn == FN_SENDMSG && (sk == SK_UDP_BOUND || sk == SK_UDP_UNBOUND)) {
                        wmsg.name = (LPSOCKADDR)&sink_a;
                        wmsg.namelen = sizeof sink_a;
                    }

                    int want_r = 0, want_e = 0, want_tb = 0, want_pend = 0;
                    expected_array(fn, sk, c, ov_mode, &want_r, &want_e, &want_tb, &want_pend);

                    WSASetLastError(0);
                    int r = 0;
                    switch (fn) {
                    case FN_RECV:
                        r = WSARecv(s, bufs, cnt, &bytes, &fl, pov, NULL);
                        break;
                    case FN_RECVFROM:
                        r = WSARecvFrom(s, bufs, cnt, &bytes, &fl, (struct sockaddr *)&from, &fromlen, pov, NULL);
                        break;
                    case FN_RECVMSG:
                        r = pRecvMsg(s, &wmsg, &bytes, pov, NULL);
                        break;
                    case FN_SEND:
                        r = WSASend(s, bufs, cnt, &bytes, 0, pov, NULL);
                        break;
                    case FN_SENDTO:
                        r = WSASendTo(s, bufs, cnt, &bytes, 0,
                                      (sk == SK_UDP_BOUND || sk == SK_UDP_UNBOUND) ? (const struct sockaddr *)&sink_a : NULL,
                                      (sk == SK_UDP_BOUND || sk == SK_UDP_UNBOUND) ? (int)sizeof sink_a : 0,
                                      pov, NULL);
                        break;
                    case FN_SENDMSG:
                        r = pSendMsg(s, &wmsg, 0, &bytes, pov, NULL);
                        break;
                    }
                    int e = r == 0 ? 0 : WSAGetLastError();
                    CHECK(r == want_r && e == want_e,
                          "arr(%s) %s.%s.%s got r=%d e=%d want r=%d e=%d",
                          ov_mode ? "ov" : "sync", kFnName[fn], kSkName[sk], kCaseName[c], r, e, want_r, want_e);
                    if (want_tb) {
                        CHECK(bytes == 0, "arr(%s) %s.%s.%s bytes=0x%lx want 0",
                              ov_mode ? "ov" : "sync", kFnName[fn], kSkName[sk], kCaseName[c], (unsigned long)bytes);
                    } else {
                        CHECK(bytes == SENTINEL, "arr(%s) %s.%s.%s bytes=0x%lx want untouched",
                              ov_mode ? "ov" : "sync", kFnName[fn], kSkName[sk], kCaseName[c], (unsigned long)bytes);
                    }
                    if (want_pend && r == SOCKET_ERROR && e == WSA_IO_PENDING) {
                        DWORD wr = WaitForSingleObject(ev, 2000);
                        DWORD ov_bytes = SENTINEL, ov_fl = 0;
                        BOOL gor = WSAGetOverlappedResult(s, &ov, &ov_bytes, FALSE, &ov_fl);
                        int ge = WSAGetLastError();
                        CHECK(wr == WAIT_OBJECT_0 && !gor && ge == WSAEMSGSIZE && ov_bytes == 0,
                              "arr(ov) %s.%s.%s pend wr=%lu gor=%d ge=%d b=%lu",
                              kFnName[fn], kSkName[sk], kCaseName[c], (unsigned long)wr, gor, ge, (unsigned long)ov_bytes);
                    }
                    closesocket(s);
                    if (peer != INVALID_SOCKET) closesocket(peer);
                }
            }
        }
    }

    /* Drain sink */
    u_long nb = 1;
    ioctlsocket(sink, FIONBIO, &nb);
    char drain[32];
    while (recv(sink, drain, sizeof drain, 0) >= 0) {}
    closesocket(sink);
    closesocket(sender);
    CloseHandle(ev);
    VirtualFree(mem, 0, MEM_RELEASE);
}

/* ------------------------------------------------------------------ 4. closed.closesocket_during (12 rows + queued UDP) */
enum {
    CL_RECV, CL_RECV_PEEK, CL_RECV_WAITALL, CL_WSARECV, CL_READFILE, CL_RECVFROM,
    CL_ACCEPT, CL_SELECT_READ, CL_RECVFROM_UDP, CL_RECV_UNIX, CL_WSARECV_UNIX, CL_READFILE_UNIX,
    CL_UDP_QUEUED_RECV
};
struct cl_ctx {
    SOCKET s;
    int mode;
    HANDLE started;
    int ret;
    int err;
};

static DWORD WINAPI close_worker(void *arg)
{
    struct cl_ctx *ctx = (struct cl_ctx *)arg;
    char buf[16];
    WSABUF wb = { sizeof buf, buf };
    DWORD got = 0, fl = 0;
    struct sockaddr_in from;
    int fromlen = sizeof from;
    fd_set rf;
    struct timeval tv = { 5, 0 };

    SetEvent(ctx->started);
    WSASetLastError(0);
    SetLastError(0);
    switch (ctx->mode) {
    case CL_RECV:
    case CL_RECV_UNIX:
        ctx->ret = recv(ctx->s, buf, sizeof buf, 0);
        ctx->err = WSAGetLastError();
        break;
    case CL_RECV_PEEK:
        ctx->ret = recv(ctx->s, buf, sizeof buf, MSG_PEEK);
        ctx->err = WSAGetLastError();
        break;
    case CL_RECV_WAITALL:
        ctx->ret = recv(ctx->s, buf, sizeof buf, MSG_WAITALL);
        ctx->err = WSAGetLastError();
        break;
    case CL_WSARECV:
    case CL_WSARECV_UNIX:
        ctx->ret = WSARecv(ctx->s, &wb, 1, &got, &fl, NULL, NULL);
        ctx->err = WSAGetLastError();
        break;
    case CL_READFILE:
    case CL_READFILE_UNIX:
        ctx->ret = ReadFile((HANDLE)ctx->s, buf, sizeof buf, &got, NULL) ? 1 : 0;
        ctx->err = (int)GetLastError();
        break;
    case CL_RECVFROM:
    case CL_RECVFROM_UDP:
    case CL_UDP_QUEUED_RECV:
        ctx->ret = recvfrom(ctx->s, buf, sizeof buf, 0, (struct sockaddr *)&from, &fromlen);
        ctx->err = WSAGetLastError();
        break;
    case CL_ACCEPT: {
        SOCKET a = accept(ctx->s, NULL, NULL);
        ctx->ret = (a == INVALID_SOCKET) ? 0 : 1;
        ctx->err = WSAGetLastError();
        if (a != INVALID_SOCKET) closesocket(a);
        break;
    }
    case CL_SELECT_READ:
        FD_ZERO(&rf);
        FD_SET(ctx->s, &rf);
        ctx->ret = select(0, &rf, NULL, NULL, &tv);
        ctx->err = WSAGetLastError();
        break;
    }
    return 0;
}

static void test_closesocket_during(void)
{
    static const struct { int mode; int want_ret; int want_err; const char *name; } cases[] = {
        { CL_RECV,          -1, WSAECONNABORTED,          "recv" },
        { CL_RECV_PEEK,     -1, WSAECONNABORTED,          "recv_PEEK" },
        { CL_RECV_WAITALL,  -1, WSAECONNABORTED,          "recv_WAITALL" },
        { CL_WSARECV,       -1, WSAECONNABORTED,          "WSARecv" },
        { CL_READFILE,       0, ERROR_INVALID_PARAMETER,  "ReadFile" },
        { CL_RECVFROM,      -1, WSAECONNABORTED,          "recvfrom" },
        { CL_ACCEPT,         0, WSAEINTR,                 "accept" },
        { CL_SELECT_READ,    1, 0,                        "select_read" },
        { CL_RECVFROM_UDP,  -1, WSAEINTR,                 "recvfrom_udp" },
        { CL_RECV_UNIX,     -1, WSAECONNABORTED,          "recv_unix" },
        { CL_WSARECV_UNIX,  -1, WSAECONNABORTED,          "WSARecv_unix" },
        { CL_READFILE_UNIX,  0, ERROR_CONNECTION_ABORTED, "ReadFile_unix" },
        { CL_UDP_QUEUED_RECV,-1, WSAEINTR,                "udp_queued_recv" },
    };
    for (unsigned i = 0; i < sizeof cases / sizeof *cases; i++) {
        SOCKET s = INVALID_SOCKET, peer = INVALID_SOCKET;
        WSAOVERLAPPED ov;
        char qbuf[8];
        WSABUF qwb = { sizeof qbuf, qbuf };
        DWORD qfl = 0;
        memset(&ov, 0, sizeof ov);

        if (cases[i].mode == CL_ACCEPT) {
            s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            struct sockaddr_in a = loop4(0);
            CHECK(bind(s, (struct sockaddr *)&a, sizeof a) == 0 && listen(s, 4) == 0, "cl accept");
        } else if (cases[i].mode == CL_RECVFROM_UDP || cases[i].mode == CL_UDP_QUEUED_RECV) {
            s = udp4_bound();
            if (cases[i].mode == CL_UDP_QUEUED_RECV) {
                CHECK(WSARecv(s, &qwb, 1, NULL, &qfl, &ov, NULL) == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "cl udp ov");
            }
        } else if (cases[i].mode == CL_RECV_UNIX || cases[i].mode == CL_WSARECV_UNIX || cases[i].mode == CL_READFILE_UNIX) {
            unix_pair(&s, &peer);
        } else {
            tcp_pair(&s, &peer);
        }

        struct cl_ctx ctx = { s, cases[i].mode, CreateEventW(NULL, TRUE, FALSE, NULL), -999, -999 };
        HANDLE th = CreateThread(NULL, 0, close_worker, &ctx, 0, NULL);
        CHECK(WaitForSingleObject(ctx.started, 2000) == WAIT_OBJECT_0, "cl %s started", cases[i].name);
        Sleep(30);
        CHECK(closesocket(s) == 0, "cl %s closesocket", cases[i].name);
        CHECK(WaitForSingleObject(th, 3000) == WAIT_OBJECT_0, "cl %s joined", cases[i].name);
        CHECK(ctx.ret == cases[i].want_ret && ctx.err == cases[i].want_err,
              "cl %s got ret=%d err=%d want ret=%d err=%d",
              cases[i].name, ctx.ret, ctx.err, cases[i].want_ret, cases[i].want_err);
        CloseHandle(th);
        CloseHandle(ctx.started);
        if (peer != INVALID_SOCKET) closesocket(peer);
    }
}

/* ------------------------------------------------------------------ 5. connect.refused (5 rows) & select */
static void test_connect_refused_and_select(void)
{
    SOCKET u = udp4_bound();
    struct sockaddr_in closed_a = loop4(port_of(u));
    int v = -1, vl = sizeof v;

    /* blocking refused + second connect */
    SOCKET c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c, (struct sockaddr *)&closed_a, sizeof closed_a) == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "refused blocking");
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &vl) == 0 && v == 0, "refused blocking SO_ERROR=%d", v);
    v = -1; vl = sizeof v;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &vl) == 0 && v == 0, "refused blocking SO_ERROR again=%d", v);
    CHECK(connect(c, (struct sockaddr *)&closed_a, sizeof closed_a) == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "refused second_connect");
    v = -1; vl = sizeof v;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &vl) == 0 && v == 0, "refused second SO_ERROR=%d", v);
    closesocket(c);

    /* nonblocking refused */
    c = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    u_long nb = 1;
    ioctlsocket(c, FIONBIO, &nb);
    CHECK(connect(c, (struct sockaddr *)&closed_a, sizeof closed_a) == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK, "refused nb");
    fd_set wf, ef;
    FD_ZERO(&wf); FD_SET(c, &wf);
    FD_ZERO(&ef); FD_SET(c, &ef);
    struct timeval tv = { 5, 0 };
    CHECK(select(0, NULL, &wf, &ef, &tv) == 1 && wf.fd_count == 0 && ef.fd_count == 1, "refused nb select");
    v = -1; vl = sizeof v;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &vl) == 0 && v == WSAECONNREFUSED, "refused nb SO_ERROR=%d", v);
    v = -1; vl = sizeof v;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &vl) == 0 && v == WSAECONNREFUSED, "refused nb SO_ERROR again=%d", v);
    closesocket(c);
    closesocket(u);

    /* AF_UNIX missing path & nobody listens */
    char tmp[MAX_PATH], path[108];
    GetTempPathA(sizeof tmp, tmp);
    snprintf(path, sizeof path, "%sown8_no_%lu.sock", tmp, (unsigned long)GetCurrentProcessId());
    DeleteFileA(path);
    SOCKADDR_UN_ un;
    memset(&un, 0, sizeof un);
    un.sun_family = AF_UNIX;
    strncpy(un.sun_path, path, sizeof un.sun_path - 1);
    c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(c, (struct sockaddr *)&un, sizeof un) == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "unix missing");
    v = -1; vl = sizeof v;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &vl) == 0 && v == 0, "unix missing SO_ERROR=%d", v);
    closesocket(c);

    SOCKET bound_u = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(bind(bound_u, (struct sockaddr *)&un, sizeof un) == 0, "unix bind nolisten");
    c = socket(AF_UNIX, SOCK_STREAM, 0);
    CHECK(connect(c, (struct sockaddr *)&un, sizeof un) == SOCKET_ERROR && WSAGetLastError() == WSAECONNREFUSED, "unix nolisten");
    v = -1; vl = sizeof v;
    CHECK(getsockopt(c, SOL_SOCKET, SO_ERROR, (char *)&v, &vl) == 0 && v == 0, "unix nolisten SO_ERROR=%d", v);
    closesocket(c);
    closesocket(bound_u);
    DeleteFileA(path);

    /* select no_sets with negative/extreme timevals -> WSAEINVAL */
    static const struct timeval tvs[] = {
        { 0, -1 }, { -1, 0 }, { -1, -1 }, { (-2147483647 - 1), (-2147483647 - 1) }, { 2147483647, 2147483647 }
    };
    for (unsigned i = 0; i < sizeof tvs / sizeof *tvs; i++) {
        fd_set empty;
        FD_ZERO(&empty);
        struct timeval t = tvs[i];
        WSASetLastError(0);
        CHECK(select(0, &empty, NULL, NULL, &t) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL, "select no_sets %u", i);
    }
}

/* ------------------------------------------------------------------ 6. Review #1575 regressions:
 * (1) FILE_SKIP_COMPLETION_PORT_ON_SUCCESS still posts IOCP on inline pend_trunc (WSA_IO_PENDING)
 * (2) n > 16 zero-length WSABUFs take submit() slow path and also pend with bytes untouched + IOCP
 * (3) WSASendMsg on unconnected UDP without destination address returns WSAENOTCONN for NULL/0 bufs */
static void test_pend_trunc_iocp_and_many_bufs(void)
{
    SOCKET s = udp4_bound();
    SOCKET sender = udp4_bound();
    struct sockaddr_in dst = loop4(port_of(s));
    LPFN_WSARECVMSG pRecvMsg = (LPFN_WSARECVMSG)get_ext(s, (GUID)WSAID_WSARECVMSG);
    LPFN_WSASENDMSG pSendMsg = (LPFN_WSASENDMSG)get_ext(s, (GUID)WSAID_WSASENDMSG);

    HANDLE iocp = CreateIoCompletionPort((HANDLE)s, NULL, 0x4242, 0);
    CHECK(iocp != NULL, "CreateIoCompletionPort");
    CHECK(SetFileCompletionNotificationModes((HANDLE)s, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS),
          "SetFileCompletionNotificationModes");

    WSABUF zero1 = { 0, NULL };
    WSABUF zero20[20];
    memset(zero20, 0, sizeof zero20);

    for (int mode = 0; mode < 6; mode++) {
        CHECK(sendto(sender, "hello", 5, 0, (struct sockaddr *)&dst, sizeof dst) == 5, "iocp seed %d", mode);
        wait_readable(s);

        const DWORD SENTINEL = 0xCAFEBABEu;
        DWORD bytes = SENTINEL, fl = 0;
        WSAOVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        struct sockaddr_in from;
        int fromlen = sizeof from;
        WSAMSG wmsg;
        memset(&wmsg, 0, sizeof wmsg);
        wmsg.name = (LPSOCKADDR)&from;
        wmsg.namelen = sizeof from;

        WSASetLastError(0);
        int r = 0;
        switch (mode) {
        case 0: r = WSARecv(s, &zero1, 1, &bytes, &fl, &ov, NULL); break;
        case 1: r = WSARecvFrom(s, NULL, 0, &bytes, &fl, (struct sockaddr *)&from, &fromlen, &ov, NULL); break;
        case 2: wmsg.lpBuffers = NULL; wmsg.dwBufferCount = 1; r = pRecvMsg(s, &wmsg, &bytes, &ov, NULL); break;
        case 3: r = WSARecv(s, zero20, 20, &bytes, &fl, &ov, NULL); break;
        case 4: r = WSARecvFrom(s, zero20, 20, &bytes, &fl, (struct sockaddr *)&from, &fromlen, &ov, NULL); break;
        case 5: wmsg.lpBuffers = zero20; wmsg.dwBufferCount = 20; r = pRecvMsg(s, &wmsg, &bytes, &ov, NULL); break;
        }
        int e = WSAGetLastError();
        CHECK(r == SOCKET_ERROR && e == WSA_IO_PENDING && bytes == SENTINEL,
              "iocp_pend mode=%d r=%d e=%d bytes=0x%lx", mode, r, e, (unsigned long)bytes);

        DWORD qn = 999;
        ULONG_PTR key = 0;
        LPOVERLAPPED got_ov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &qn, &key, &got_ov, 2000);
        CHECK(!gq && got_ov == &ov && key == 0x4242 && qn == 0,
              "iocp_pend mode=%d gq=%d ov=%p key=0x%lx qn=%lu gle=%lu",
              mode, gq, (void *)got_ov, (unsigned long)key, (unsigned long)qn, (unsigned long)GetLastError());
        DWORD rn = 999, rfl = 0;
        CHECK(!WSAGetOverlappedResult(s, &ov, &rn, FALSE, &rfl) && WSAGetLastError() == WSAEMSGSIZE && rn == 0,
              "iocp_pend mode=%d gor err=%d rn=%lu", mode, WSAGetLastError(), (unsigned long)rn);
    }

    /* Unconnected UDP WSASendMsg with ms.name == NULL and NULL/0 bufs -> WSAENOTCONN */
    WSAMSG sm;
    memset(&sm, 0, sizeof sm);
    sm.lpBuffers = NULL;
    sm.dwBufferCount = 1;
    DWORD sent = 0xDEADBEEFu;
    WSASetLastError(0);
    CHECK(pSendMsg(sender, &sm, 0, &sent, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN && sent == 0xDEADBEEFu,
          "WSASendMsg unconn no-dest err=%d sent=0x%lx", WSAGetLastError(), (unsigned long)sent);

    CloseHandle(iocp);
    closesocket(sender);
    closesocket(s);
}

int main(void)
{
    WSADATA d;
    CHECK(WSAStartup(MAKEWORD(2, 2), &d) == 0, "WSAStartup");
    test_options_fragment();
    test_options_ttl();
    test_arrays();
    test_closesocket_during();
    test_connect_refused_and_select();
    test_pend_trunc_iocp_and_many_bufs();
    WSACleanup();
    if (!g_fail) printf("TEST_P2_OWN8_WS2_1440 OK\n");
    else printf("TEST_P2_OWN8_WS2_1440 FAILED (%d)\n", g_fail);
    return g_fail ? 1 : 0;
}
