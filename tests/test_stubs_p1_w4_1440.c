/*
 * P1 Stubs Wave 4 regression test (Net/Sock/DNS/ETW/SetupAPI + S138-OPEN-4):
 *  1. dnsapi: S138-OPEN-4 DnsQueryEx(L"", NO_WIRE_QUERY), DnsQueryRaw (UDP/TCP + cancel),
 *             DnsQueryExW/A/UTF8, DnsValidateServerArray_W/A,
 *             Dns_AddRecordsToMessage/ParsePacketRecord/SendAndRecvUdp/OpenTcpConnectionAndSend/RecvTcp.
 *  2. ws2_32_sock: WSAAccept CF_DEFER multi-connection deque + close cleanup.
 *  3. ws2_32_ws1: WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) EVENT/PORT/APC/HWND + Tcpip4/6_WSH*.
 *  4. iphlpapi: AllocateAndGetTcpExTableFromStack(AF_INET6) + CaptureInterfaceHardwareCrossTimestamp.
 *  5. qwave: QOSSetFlow(QOSSetOutgoingRate), QOSQueryFlow(Fundamentals/PacketPriority/OutgoingRate),
 *            QOSStartTrackingClient/QOSStopTrackingClient, QOSNotifyFlow + QOSCancel.
 *  6. etw: .etl file logging + OpenTraceW/A + ProcessTrace playback, TraceSetInformation/Query,
 *          WmiExecuteMethodW/A dispatch.
 *  7. setupapi_inf: UpdateInis, UpdateIniFields, BitReg (REG_BINARY & REG_DWORD), Ini2Reg,
 *                   SetupDiLoadDeviceIcon, pSetupGetDriverDate/Version, pSetupGetSourceInfFilename(@4).
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <qos2.h>
#include <evntrace.h>
#include <evntprov.h>
#include <evntcons.h>
#include <setupapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fail = 0;
static int g_pass = 0;

#define CHECK(cond, fmt, ...) do { \
    if (cond) { g_pass++; } \
    else { \
        g_fail++; \
        fprintf(stderr, "FAIL [%s:%d] " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

/* =========================================================================
 * 1. dnsapi.cpp
 * ========================================================================= */
typedef struct {
    void *pNext;
    void *pName;
    WORD wType, wDataLength;
    DWORD Flags, dwTtl, dwReserved;
    union {
        DWORD A;
        BYTE AAAA[16];
    } Data;
} TEST_DNS_REC;

typedef struct {
    ULONG Version;
    const WCHAR *QueryName;
    WORD QueryType;
    ULONG64 QueryOptions;
    void *pDnsServerList;
    ULONG InterfaceIndex;
    void *pQueryCompletionCallback;
    void *pQueryContext;
} TEST_DNS_QUERY_REQ;

typedef struct {
    ULONG Version;
    LONG QueryStatus;
    ULONG64 QueryOptions;
    TEST_DNS_REC *pQueryRecords;
    void *Reserved;
} TEST_DNS_QUERY_RES;

typedef struct {
    const void *pName;
    WORD wType;
    WORD wPad;
    DWORD Flags;
    DWORD Status;
    TEST_DNS_REC *pAnswerRecords;
    TEST_DNS_REC *pAliasRecords;
    TEST_DNS_REC *pAdditionalRecords;
    TEST_DNS_REC *pAuthorityRecords;
    void *pServerList;
} TEST_DNS_QUERY_INFO;

typedef struct {
    DWORD dwServerType;
    ULONG64 ullFlags;
    WCHAR *pwszTemplate;
    BYTE MaxSa[32];
} TEST_DNS_CUSTOM_SERVER;

typedef struct {
    ULONG version;
    LONG queryStatus;
    ULONG64 queryOptions;
    ULONG64 queryRawOptions;
    ULONG64 responseFlags;
    ULONG queryRawResponseSize;
    BYTE *queryRawResponse;
    TEST_DNS_REC *queryRecords;
    ULONG protocol;
    BYTE maxSa[32];
} TEST_DNS_RAW_RES;

typedef void (WINAPI *dns_raw_cb_t)(void *ctx, TEST_DNS_RAW_RES *res);

typedef struct {
    ULONG version;
    ULONG resultsVersion;
    ULONG dnsQueryRawSize;
    BYTE *dnsQueryRaw;
    WCHAR *dnsQueryName;
    USHORT dnsQueryType;
    ULONG64 queryOptions;
    ULONG interfaceIndex;
    dns_raw_cb_t queryCompletionCallback;
    void *queryContext;
    ULONG64 queryRawOptions;
    ULONG customServersSize;
    TEST_DNS_CUSTOM_SERVER *customServers;
    ULONG protocol;
    BYTE maxSa[32];
} TEST_DNS_RAW_REQ;

typedef struct {
    void *pNext;
    WORD BufferLength;
    WORD MessageLength;
    DWORD fTcp;
    DWORD fSwapped;
    int Socket;
    BYTE RemoteAddr[32];
    BYTE MessageHead[12];
    BYTE MessageBody[512];
} TEST_DNS_MSGBUF;

typedef struct {
    char MaxSa[32];
    DWORD DnsAddrUserDword[8];
} TEST_DNS_ADDR;

typedef struct {
    DWORD MaxCount, AddrCount, Tag;
    WORD Family, WordReserved;
    DWORD Flags, MatchFlag, Reserved1, Reserved2;
    TEST_DNS_ADDR AddrArray[1];
} TEST_DNS_ADDR_ARRAY;

typedef struct {
    SOCKET udp_s;
    SOCKET tcp_s;
    WORD udp_port;
    WORD tcp_port;
    volatile LONG stop;
    int mode; /* 0 = A 10.20.30.40, 1 = SOA ok */
} dns_srv_ctx_t;

static int build_dns_a_reply(const BYTE *req, int req_len, BYTE *out, int out_cap)
{
    if (req_len < 12 || out_cap < req_len + 16) return 0;
    memcpy(out, req, (size_t)req_len);
    out[2] = 0x81; out[3] = 0x80; /* QR=1, RD=1, RA=1, NOERROR */
    out[6] = 0x00; out[7] = 0x01; /* ANCOUNT = 1 */
    out[8] = 0x00; out[9] = 0x00;
    out[10] = 0x00; out[11] = 0x00;
    int p = req_len;
    out[p++] = 0xC0; out[p++] = 0x0C; /* name ptr to offset 12 */
    out[p++] = 0x00; out[p++] = 0x01; /* TYPE A */
    out[p++] = 0x00; out[p++] = 0x01; /* CLASS IN */
    out[p++] = 0x00; out[p++] = 0x00; out[p++] = 0x00; out[p++] = 0x3C; /* TTL 60 */
    out[p++] = 0x00; out[p++] = 0x04; /* RDLEN 4 */
    out[p++] = 10; out[p++] = 20; out[p++] = 30; out[p++] = 40;
    return p;
}

static DWORD WINAPI dns_udp_srv_thread(void *arg)
{
    dns_srv_ctx_t *ctx = (dns_srv_ctx_t *)arg;
    BYTE buf[1500], rep[1500];
    while (!ctx->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctx->udp_s, &rfds);
        struct timeval tv = { 0, 50000 };
        int sr = select(0, &rfds, NULL, NULL, &tv);
        if (sr <= 0) continue;
        struct sockaddr_in from;
        int flen = sizeof from;
        int n = recvfrom(ctx->udp_s, (char *)buf, sizeof buf, 0, (struct sockaddr *)&from, &flen);
        if (n < 12) continue;
        int rlen = build_dns_a_reply(buf, n, rep, sizeof rep);
        if (rlen > 0) sendto(ctx->udp_s, (const char *)rep, rlen, 0, (const struct sockaddr *)&from, flen);
    }
    return 0;
}

static DWORD WINAPI dns_tcp_srv_thread(void *arg)
{
    dns_srv_ctx_t *ctx = (dns_srv_ctx_t *)arg;
    BYTE buf[1500], rep[1500];
    while (!ctx->stop) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctx->tcp_s, &rfds);
        struct timeval tv = { 0, 50000 };
        int sr = select(0, &rfds, NULL, NULL, &tv);
        if (sr <= 0) continue;
        SOCKET c = accept(ctx->tcp_s, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        BYTE hdr[2];
        if (recv(c, (char *)hdr, 2, MSG_WAITALL) == 2) {
            int qlen = (hdr[0] << 8) | hdr[1];
            if (qlen >= 12 && qlen <= (int)sizeof buf && recv(c, (char *)buf, qlen, MSG_WAITALL) == qlen) {
                int rlen = build_dns_a_reply(buf, qlen, rep + 2, (int)sizeof(rep) - 2);
                if (rlen > 0) {
                    rep[0] = (BYTE)(rlen >> 8);
                    rep[1] = (BYTE)(rlen & 0xFF);
                    send(c, (const char *)rep, rlen + 2, 0);
                }
            }
        }
        closesocket(c);
    }
    return 0;
}

typedef struct {
    HANDLE ev;
    LONG status;
    ULONG raw_sz;
    DWORD ip4;
    ULONG proto;
    TEST_DNS_RAW_RES *res_ptr;
} raw_cb_state_t;

static void WINAPI test_dns_raw_cb(void *ctx, TEST_DNS_RAW_RES *res)
{
    raw_cb_state_t *st = (raw_cb_state_t *)ctx;
    st->res_ptr = res;
    if (res) {
        st->status = res->queryStatus;
        st->raw_sz = res->queryRawResponseSize;
        st->proto = res->protocol;
        if (res->queryRecords && res->queryRecords->wType == 1)
            st->ip4 = res->queryRecords->Data.A;
    }
    SetEvent(st->ev);
}

static void test_dnsapi(void)
{
    HMODULE dns = LoadLibraryA("dnsapi.dll");
    CHECK(dns != NULL, "LoadLibrary(dnsapi.dll)");
    if (!dns) return;

    typedef LONG (WINAPI *qex_t)(TEST_DNS_QUERY_REQ *, TEST_DNS_QUERY_RES *, void *);
    typedef LONG (WINAPI *qex1_t)(void *);
    typedef LONG (WINAPI *qraw_t)(const TEST_DNS_RAW_REQ *, void *);
    typedef void (WINAPI *qraw_free_t)(void *);
    typedef void (WINAPI *rlfree_t)(void *, int);
    typedef DWORD (WINAPI *val_arr_w_t)(DWORD, const DWORD *, const WCHAR *);
    typedef DWORD (WINAPI *val_arr_a_t)(DWORD, const DWORD *, const char *);
    typedef BOOL (WINAPI *wq_msg_t)(TEST_DNS_MSGBUF *, const char *, WORD, BOOL);
    typedef DWORD (WINAPI *add_rec_t)(TEST_DNS_MSGBUF *, const TEST_DNS_REC *, BOOL);
    typedef DWORD (WINAPI *parse_rr_t)(const BYTE *, const BYTE *, void *);
    typedef DWORD (WINAPI *send_udp_t)(TEST_DNS_MSGBUF *, TEST_DNS_MSGBUF *, DWORD, const void *, void *);
    typedef DWORD (WINAPI *open_tcp_t)(TEST_DNS_MSGBUF *, const void *, BOOL);
    typedef DWORD (WINAPI *recv_tcp_t)(TEST_DNS_MSGBUF *);
    typedef void (WINAPI *close_s_t)(int);

    qex_t pQEx = (qex_t)(void *)GetProcAddress(dns, "DnsQueryEx");
    qex1_t pQExW = (qex1_t)(void *)GetProcAddress(dns, "DnsQueryExW");
    qex1_t pQExA = (qex1_t)(void *)GetProcAddress(dns, "DnsQueryExA");
    qex1_t pQExU = (qex1_t)(void *)GetProcAddress(dns, "DnsQueryExUTF8");
    qraw_t pQRaw = (qraw_t)(void *)GetProcAddress(dns, "DnsQueryRaw");
    qraw_free_t pQRawFree = (qraw_free_t)(void *)GetProcAddress(dns, "DnsQueryRawResultFree");
    rlfree_t pFree = (rlfree_t)(void *)GetProcAddress(dns, "DnsRecordListFree");
    val_arr_w_t pValW = (val_arr_w_t)(void *)GetProcAddress(dns, "DnsValidateServerArray_W");
    val_arr_a_t pValA = (val_arr_a_t)(void *)GetProcAddress(dns, "DnsValidateServerArray_A");
    wq_msg_t pWriteQ = (wq_msg_t)(void *)GetProcAddress(dns, "Dns_WriteQuestionToMessage");
    add_rec_t pAddRec = (add_rec_t)(void *)GetProcAddress(dns, "Dns_AddRecordsToMessage");
    parse_rr_t pParseRR = (parse_rr_t)(void *)GetProcAddress(dns, "Dns_ParsePacketRecord");
    send_udp_t pSendUdp = (send_udp_t)(void *)GetProcAddress(dns, "Dns_SendAndRecvUdp");
    open_tcp_t pOpenTcp = (open_tcp_t)(void *)GetProcAddress(dns, "Dns_OpenTcpConnectionAndSend");
    recv_tcp_t pRecvTcp = (recv_tcp_t)(void *)GetProcAddress(dns, "Dns_RecvTcp");
    close_s_t pCloseSock = (close_s_t)(void *)GetProcAddress(dns, "Dns_CloseSocket");

    /* 1a. S138-OPEN-4: DnsQueryEx(L"", NO_WIRE_QUERY) == 0 */
    {
        TEST_DNS_QUERY_REQ rq = { 0 };
        TEST_DNS_QUERY_RES rs = { 0 };
        rq.Version = 1;
        rq.QueryName = L"";
        rq.QueryType = 1;
        rq.QueryOptions = 0x10; /* DNS_QUERY_NO_WIRE_QUERY */
        rs.Version = 1;
        LONG st = pQEx(&rq, &rs, NULL);
        CHECK(st == 0 && rs.QueryStatus == 0 && rs.pQueryRecords == NULL,
              "S138-OPEN-4 DnsQueryEx(L\"\", NO_WIRE_QUERY)=%ld res=%ld", (long)st, (long)rs.QueryStatus);
    }

    /* 1b. DnsQueryExW / A / UTF8 (1-arg) */
    {
        CHECK(pQExW(NULL) == ERROR_INVALID_PARAMETER, "DnsQueryExW(NULL)");
        CHECK(pQExA(NULL) == ERROR_INVALID_PARAMETER, "DnsQueryExA(NULL)");
        CHECK(pQExU(NULL) == ERROR_INVALID_PARAMETER, "DnsQueryExUTF8(NULL)");

        TEST_DNS_QUERY_INFO qi = { 0 };
        qi.pName = L"localhost";
        qi.wType = 1;
        LONG st = pQExW(&qi);
        CHECK(st == 0 && qi.Status == 0 && qi.pAnswerRecords != NULL && qi.pAnswerRecords->Data.A == htonl(INADDR_LOOPBACK),
              "DnsQueryExW(localhost) st=%ld rec=%p", (long)st, (void *)qi.pAnswerRecords);
        if (qi.pAnswerRecords) pFree(qi.pAnswerRecords, 1);

        memset(&qi, 0, sizeof qi);
        qi.pName = "localhost";
        qi.wType = 1;
        st = pQExA(&qi);
        CHECK(st == 0 && qi.pAnswerRecords != NULL, "DnsQueryExA(localhost) st=%ld", (long)st);
        if (qi.pAnswerRecords) pFree(qi.pAnswerRecords, 1);

        memset(&qi, 0, sizeof qi);
        qi.pName = "localhost";
        qi.wType = 1;
        st = pQExU(&qi);
        CHECK(st == 0 && qi.pAnswerRecords != NULL, "DnsQueryExUTF8(localhost) st=%ld", (long)st);
        if (qi.pAnswerRecords) pFree(qi.pAnswerRecords, 1);
    }

    /* 1c. Start loopback UDP & TCP DNS responders for DnsQueryRaw & Dns_* wire helpers */
    dns_srv_ctx_t srv = { 0 };
    srv.udp_s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    srv.tcp_s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    int sl = sizeof sa;
    bind(srv.udp_s, (struct sockaddr *)&sa, sizeof sa);
    getsockname(srv.udp_s, (struct sockaddr *)&sa, &sl);
    srv.udp_port = ntohs(sa.sin_port);

    sa.sin_port = 0; sl = sizeof sa;
    bind(srv.tcp_s, (struct sockaddr *)&sa, sizeof sa);
    listen(srv.tcp_s, 4);
    getsockname(srv.tcp_s, (struct sockaddr *)&sa, &sl);
    srv.tcp_port = ntohs(sa.sin_port);

    HANDLE th_udp = CreateThread(NULL, 0, dns_udp_srv_thread, &srv, 0, NULL);
    HANDLE th_tcp = CreateThread(NULL, 0, dns_tcp_srv_thread, &srv, 0, NULL);

    /* DnsQueryRaw exact Win11 struct sizes + UDP/TCP + customServersSize = 2 */
    CHECK(sizeof(TEST_DNS_CUSTOM_SERVER) == 56, "DNS_CUSTOM_SERVER size=%u", (unsigned)sizeof(TEST_DNS_CUSTOM_SERVER));
#ifdef _WIN64
    CHECK(sizeof(TEST_DNS_RAW_RES) == 96 && sizeof(TEST_DNS_RAW_REQ) == 136,
          "DNS_QUERY_RAW x64 sizes res=%u req=%u", (unsigned)sizeof(TEST_DNS_RAW_RES), (unsigned)sizeof(TEST_DNS_RAW_REQ));
#else
    CHECK(sizeof(TEST_DNS_RAW_RES) == 80 && sizeof(TEST_DNS_RAW_REQ) == 104,
          "DNS_QUERY_RAW x86 sizes res=%u req=%u", (unsigned)sizeof(TEST_DNS_RAW_RES), (unsigned)sizeof(TEST_DNS_RAW_REQ));
#endif
    {
        TEST_DNS_CUSTOM_SERVER cs_arr[2];
        memset(cs_arr, 0, sizeof cs_arr);
        /* Win11 26100: invalid/zero MaxSa in any customServers entry must fail with ERROR_INVALID_PARAMETER (87). */
        cs_arr[0].dwServerType = 1;
        cs_arr[1].dwServerType = 1;
        struct sockaddr_in s4 = { 0 };
        s4.sin_family = AF_INET;
        s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s4.sin_port = htons(srv.udp_port);
        memcpy(cs_arr[1].MaxSa, &s4, sizeof s4);

        raw_cb_state_t st = { 0 };
        st.ev = CreateEventW(NULL, TRUE, FALSE, NULL);
        TEST_DNS_RAW_REQ rq = { 0 };
        rq.version = 1;
        rq.resultsVersion = 1;
        rq.dnsQueryName = L"rawtest.example";
        rq.dnsQueryType = 1;
        rq.queryCompletionCallback = test_dns_raw_cb;
        rq.queryContext = &st;
        rq.customServersSize = 2;
        rq.customServers = cs_arr;
        rq.protocol = 1; /* UDP */
        BYTE cancel[32] = { 0 };

        CHECK(pQRaw(&rq, cancel) == ERROR_INVALID_PARAMETER, "DnsQueryRaw rejects zero MaxSa entry");
        /* Now populate cs_arr[0] with valid IPv4 loopback as well (verifies 56B stride across both entries). */
        memcpy(cs_arr[0].MaxSa, &s4, sizeof s4);

        LONG rc = pQRaw(&rq, cancel);
        CHECK(rc == 9506 /* DNS_REQUEST_PENDING */, "DnsQueryRaw(UDP, customServersSize=2) rc=%ld", (long)rc);
        if (rc == 9506) {
            CHECK(WaitForSingleObject(st.ev, 3000) == WAIT_OBJECT_0, "DnsQueryRaw(UDP) callback wait");
            CHECK(st.status == 0 && st.raw_sz >= 28 && st.ip4 == htonl(0x0A141E28u),
                  "DnsQueryRaw(UDP) status=%ld raw_sz=%lu ip=%08lx", (long)st.status, (unsigned long)st.raw_sz, (unsigned long)st.ip4);
            if (st.res_ptr) pQRawFree(st.res_ptr);
        }

        /* TCP DnsQueryRaw */
        ResetEvent(st.ev);
        st.status = -1; st.raw_sz = 0; st.ip4 = 0; st.res_ptr = NULL;
        s4.sin_port = htons(srv.tcp_port);
        memcpy(cs_arr[0].MaxSa, &s4, sizeof s4);
        memcpy(cs_arr[1].MaxSa, &s4, sizeof s4);
        rq.protocol = 2; /* TCP */
        rc = pQRaw(&rq, cancel);
        CHECK(rc == 9506, "DnsQueryRaw(TCP) rc=%ld", (long)rc);
        if (rc == 9506) {
            CHECK(WaitForSingleObject(st.ev, 3000) == WAIT_OBJECT_0, "DnsQueryRaw(TCP) callback wait");
            CHECK(st.status == 0 && st.ip4 == htonl(0x0A141E28u) && st.proto == 2,
                  "DnsQueryRaw(TCP) status=%ld ip=%08lx proto=%lu", (long)st.status, (unsigned long)st.ip4, (unsigned long)st.proto);
            if (st.res_ptr) pQRawFree(st.res_ptr);
        }
        CloseHandle(st.ev);
    }

    /* 1d. DnsValidateServerArray_W/A: exact Win11 26100 (S139-RP-12) parity + probe */
    {
        DWORD zero_ip = 0;
        CHECK(pValW(0, NULL, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_W(0, NULL, NULL) == 87");
        CHECK(pValW(1, NULL, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_W(1, NULL, NULL) == 87");
        CHECK(pValW(1, &zero_ip, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_W(0.0.0.0) == 87");
        CHECK(pValA(0, NULL, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_A(0, NULL, NULL) == 87");
        CHECK(pValA(1, NULL, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_A(1, NULL, NULL) == 87");
        CHECK(pValA(1, &zero_ip, NULL) == ERROR_INVALID_PARAMETER, "DnsValidateServerArray_A(0.0.0.0) == 87");
        DWORD lo_ip = htonl(INADDR_LOOPBACK);
        SetLastError(0);
        CHECK(pValW(1, &lo_ip, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER,
              "DnsValidateServerArray_W(127.0.0.1, NULL) == 87 (gle=%lu)", (unsigned long)GetLastError());
        /* Query against loopback port 53 (no server in bwrap) must NOT silently return 0 */
        DWORD probe_st = pValW(1, &lo_ip, L"example.invalid");
        CHECK(probe_st != 0, "DnsValidateServerArray_W(127.0.0.1, query) must probe (got %lu)", (unsigned long)probe_st);
    }

    /* 1e. Dns_AddRecordsToMessage + Dns_ParsePacketRecord + Dns_SendAndRecvUdp + Dns_OpenTcpConnectionAndSend + Dns_RecvTcp */
    {
        TEST_DNS_MSGBUF sm = { 0 }, rm = { 0 };
        sm.BufferLength = sizeof(sm.MessageBody);
        rm.BufferLength = sizeof(rm.MessageBody);
        CHECK(pWriteQ(&sm, "wire.example", 1, FALSE), "Dns_WriteQuestionToMessage");
        WORD len_before = sm.MessageLength;

        /* Test Dns_AddRecordsToMessage */
        TEST_DNS_MSGBUF addm = sm;
        TEST_DNS_REC rec = { 0 };
        rec.pName = (void *)L"wire.example";
        rec.wType = 1;
        rec.wDataLength = 4;
        rec.Flags = 1 | (1 << 3); /* Answer + Unicode */
        rec.dwTtl = 60;
        rec.Data.A = htonl(0x01020304u);
        DWORD ast = pAddRec(&addm, &rec, FALSE);
        CHECK(ast == 0 && addm.MessageLength > len_before,
              "Dns_AddRecordsToMessage st=%lu len=%u->%u", (unsigned long)ast, len_before, addm.MessageLength);

        /* Overflow T_TXT_ dwStringCount (i386 checked_mul) must return ERROR_INVALID_PARAMETER */
        {
            TEST_DNS_MSGBUF badm = sm;
            struct {
                void *pNext;
                void *pName;
                WORD wType;
                WORD wDataLength;
                DWORD Flags;
                DWORD dwTtl;
                DWORD dwReserved;
                DWORD dwStringCount;
                void *pStringArray[1];
            } txt_rec = { 0 };
            txt_rec.pName = (void *)L"txt.example";
            txt_rec.wType = 16 /* DNS_TYPE_TEXT */;
            txt_rec.Flags = 1 | (1 << 3);
            txt_rec.dwStringCount = 0x40000001u;
            CHECK(pAddRec(&badm, (const TEST_DNS_REC *)&txt_rec, FALSE) == ERROR_INVALID_PARAMETER,
                  "Dns_AddRecordsToMessage TXT dwStringCount overflow");
        }

        /* Multi-record ERROR_MORE_DATA must leave header ANCOUNT and MessageLength untouched */
        {
            TEST_DNS_MSGBUF tiny = sm;
            /* Allow record #1 to fit (~28 bytes after question) but fail on record #2 */
            tiny.BufferLength = (WORD)((len_before - 12) + 32);
            TEST_DNS_REC r1 = rec, r2 = rec;
            r1.pNext = &r2;
            r2.pNext = NULL;
            WORD an_before = (WORD)((tiny.MessageHead[6] << 8) | tiny.MessageHead[7]);
            DWORD mst = pAddRec(&tiny, &r1, FALSE);
            WORD an_after = (WORD)((tiny.MessageHead[6] << 8) | tiny.MessageHead[7]);
            CHECK(mst == ERROR_MORE_DATA && an_after == an_before && tiny.MessageLength == len_before,
                  "Dns_AddRecordsToMessage partial fail preserves header mst=%lu an=%u->%u len=%u->%u",
                  (unsigned long)mst, an_before, an_after, len_before, tiny.MessageLength);
        }

        /* Test Dns_ParsePacketRecord on the record just written */
        TEST_DNS_REC *parsed = NULL;
        DWORD pst = pParseRR(addm.MessageHead, addm.MessageHead + len_before, &parsed);
        CHECK(pst == 0 && parsed != NULL && parsed->wType == 1 && parsed->Data.A == htonl(0x01020304u),
              "Dns_ParsePacketRecord st=%lu rec=%p", (unsigned long)pst, (void *)parsed);
        if (parsed) pFree(parsed, 1);

        /* Test Dns_SendAndRecvUdp against loopback UDP responder */
        TEST_DNS_ADDR_ARRAY arr = { 0 };
        arr.MaxCount = 1; arr.AddrCount = 1; arr.Family = AF_INET;
        struct sockaddr_in s4 = { 0 };
        s4.sin_family = AF_INET;
        s4.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        s4.sin_port = htons(srv.udp_port);
        memcpy(arr.AddrArray[0].MaxSa, &s4, sizeof s4);
        arr.AddrArray[0].DnsAddrUserDword[0] = sizeof s4;
        sm.MessageHead[0] = 0x12; sm.MessageHead[1] = 0x34;
        DWORD ust = pSendUdp(&sm, &rm, 0, &arr, NULL);
        CHECK(ust == 0 && rm.MessageLength >= 28 && rm.MessageHead[0] == 0x12 && rm.MessageHead[1] == 0x34,
              "Dns_SendAndRecvUdp st=%lu rlen=%u", (unsigned long)ust, rm.MessageLength);

        /* Test Dns_OpenTcpConnectionAndSend + Dns_RecvTcp against loopback TCP responder */
        s4.sin_port = htons(srv.tcp_port);
        TEST_DNS_MSGBUF tm = sm;
        tm.Socket = -1;
        DWORD tst = pOpenTcp(&tm, &s4, TRUE);
        CHECK(tst == 0 && tm.Socket >= 0, "Dns_OpenTcpConnectionAndSend st=%lu sock=%d", (unsigned long)tst, tm.Socket);
        if (tst == 0 && tm.Socket >= 0) {
            DWORD rst = pRecvTcp(&tm);
            CHECK(rst == 0 && tm.MessageLength >= 28 && tm.MessageHead[0] == 0x12,
                  "Dns_RecvTcp st=%lu rlen=%u", (unsigned long)rst, tm.MessageLength);
            pCloseSock(tm.Socket);
        }
    }

    srv.stop = 1;
    WaitForSingleObject(th_udp, 2000);
    WaitForSingleObject(th_tcp, 2000);
    CloseHandle(th_udp);
    CloseHandle(th_tcp);
    closesocket(srv.udp_s);
    closesocket(srv.tcp_s);
}

/* =========================================================================
 * 2. ws2_32_sock.cpp: WSAAccept CF_DEFER multi-connection deque
 * ========================================================================= */
typedef struct {
    SOCKET ls;
    HANDLE entered;
    HANDLE release;
    int verdict;
    SOCKET accepted;
    int err;
} defer_thr_ctx_t;

static int CALLBACK defer_cond(LPWSABUF caller, LPWSABUF cd, LPQOS sq, LPQOS gq,
                               LPWSABUF callee, LPWSABUF ced, GROUP *g, DWORD_PTR data)
{
    (void)caller; (void)cd; (void)sq; (void)gq; (void)callee; (void)ced; (void)g;
    defer_thr_ctx_t *ctx = (defer_thr_ctx_t *)data;
    SetEvent(ctx->entered);
    WaitForSingleObject(ctx->release, 2000);
    return ctx->verdict;
}

static DWORD WINAPI defer_accept_thread(void *arg)
{
    defer_thr_ctx_t *ctx = (defer_thr_ctx_t *)arg;
    ctx->accepted = WSAAccept(ctx->ls, NULL, NULL, defer_cond, (DWORD_PTR)ctx);
    ctx->err = WSAGetLastError();
    return 0;
}

static void test_ws2_defer_deque(void)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa;
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof sa) == 0 && listen(ls, 8) == 0, "defer listen");
    getsockname(ls, (struct sockaddr *)&sa, &sl);

    /* Connect 2 clients concurrently and have 2 threads BOTH defer inside WSAAccept condition */
    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c1, (struct sockaddr *)&sa, sizeof sa) == 0, "defer connect c1");
    CHECK(connect(c2, (struct sockaddr *)&sa, sizeof sa) == 0, "defer connect c2");
    send(c1, "AAA", 3, 0);
    send(c2, "BBB", 3, 0);

    defer_thr_ctx_t t1 = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), CF_DEFER, INVALID_SOCKET, 0 };
    defer_thr_ctx_t t2 = { ls, CreateEventW(NULL, TRUE, FALSE, NULL), CreateEventW(NULL, TRUE, FALSE, NULL), CF_DEFER, INVALID_SOCKET, 0 };
    HANDLE h1 = CreateThread(NULL, 0, defer_accept_thread, &t1, 0, NULL);
    HANDLE h2 = CreateThread(NULL, 0, defer_accept_thread, &t2, 0, NULL);
    CHECK(WaitForSingleObject(t1.entered, 2000) == WAIT_OBJECT_0, "t1 entered cond");
    CHECK(WaitForSingleObject(t2.entered, 2000) == WAIT_OBJECT_0, "t2 entered cond");
    /* Both threads now hold two distinct accepted fds simultaneously; release both to CF_DEFER! */
    SetEvent(t1.release);
    SetEvent(t2.release);
    WaitForSingleObject(h1, 2000);
    WaitForSingleObject(h2, 2000);
    CloseHandle(h1); CloseHandle(h2);
    CloseHandle(t1.entered); CloseHandle(t1.release);
    CloseHandle(t2.entered); CloseHandle(t2.release);
    CHECK(t1.accepted == INVALID_SOCKET && t1.err == WSATRY_AGAIN, "t1 CF_DEFER err=%d", t1.err);
    CHECK(t2.accepted == INVALID_SOCKET && t2.err == WSATRY_AGAIN, "t2 CF_DEFER err=%d", t2.err);

    /* BOTH deferred connections must still be alive and acceptable! */
    u_long nb = 1;
    ioctlsocket(ls, FIONBIO, &nb);
    SOCKET a1 = accept(ls, NULL, NULL);
    SOCKET a2 = accept(ls, NULL, NULL);
    CHECK(a1 != INVALID_SOCKET && a2 != INVALID_SOCKET, "both deferred connections accepted (%p, %p)", (void *)a1, (void *)a2);
    if (a1 != INVALID_SOCKET && a2 != INVALID_SOCKET) {
        char b1[8] = { 0 }, b2[8] = { 0 };
        u_long blk = 0;
        ioctlsocket(a1, FIONBIO, &blk);
        ioctlsocket(a2, FIONBIO, &blk);
        int r1 = recv(a1, b1, 3, 0);
        int r2 = recv(a2, b2, 3, 0);
        CHECK(r1 == 3 && r2 == 3 &&
              ((memcmp(b1, "AAA", 3) == 0 && memcmp(b2, "BBB", 3) == 0) ||
               (memcmp(b1, "BBB", 3) == 0 && memcmp(b2, "AAA", 3) == 0)),
              "both deferred peers delivered payload (%d:'%s', %d:'%s')", r1, b1, r2, b2);
    }
    if (a1 != INVALID_SOCKET) closesocket(a1);
    if (a2 != INVALID_SOCKET) closesocket(a2);
    closesocket(c1);
    closesocket(c2);
    closesocket(ls);

    /* Sequential 3-item FIFO order check + close-while-deferred cleanup */
    {
        SOCKET ls2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        struct sockaddr_in sa2 = { 0 };
        sa2.sin_family = AF_INET; sa2.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl2 = sizeof sa2;
        CHECK(bind(ls2, (struct sockaddr *)&sa2, sizeof sa2) == 0 && listen(ls2, 8) == 0, "defer2 listen");
        getsockname(ls2, (struct sockaddr *)&sa2, &sl2);
        SOCKET cl[3];
        const char *tags[3] = { "111", "222", "333" };
        for (int i = 0; i < 3; i++) {
            cl[i] = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
            connect(cl[i], (struct sockaddr *)&sa2, sizeof sa2);
            send(cl[i], tags[i], 3, 0);
        }
        defer_thr_ctx_t dt[3];
        HANDLE dh[3];
        for (int i = 0; i < 3; i++) {
            dt[i].ls = ls2;
            dt[i].entered = CreateEventW(NULL, TRUE, FALSE, NULL);
            dt[i].release = CreateEventW(NULL, TRUE, FALSE, NULL);
            dt[i].verdict = CF_DEFER;
            dt[i].accepted = INVALID_SOCKET;
            dt[i].err = 0;
            dh[i] = CreateThread(NULL, 0, defer_accept_thread, &dt[i], 0, NULL);
            WaitForSingleObject(dt[i].entered, 2000);
        }
        /* Release sequentially in order 0 -> 1 -> 2 to verify FIFO push/pop ordering */
        for (int i = 0; i < 3; i++) {
            SetEvent(dt[i].release);
            WaitForSingleObject(dh[i], 2000);
            CloseHandle(dh[i]); CloseHandle(dt[i].entered); CloseHandle(dt[i].release);
        }
        /* Pop 1 and close listening socket with 2 still queued (must cleanly close all FDs without hang) */
        u_long nb2 = 1;
        ioctlsocket(ls2, FIONBIO, &nb2);
        SOCKET got0 = accept(ls2, NULL, NULL);
        CHECK(got0 != INVALID_SOCKET, "defer2 pop head");
        if (got0 != INVALID_SOCKET) closesocket(got0);
        closesocket(ls2);
        /* Remaining 2 peers must observe EOF/reset once ls2 closes its deferred queue */
        int closed_peers = 0;
        for (int i = 0; i < 3; i++) {
            u_long blk = 0;
            ioctlsocket(cl[i], FIONBIO, &blk);
            DWORD tv = 500;
            setsockopt(cl[i], SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
            char tmp[4];
            if (recv(cl[i], tmp, sizeof tmp, 0) <= 0) closed_peers++;
            closesocket(cl[i]);
        }
        CHECK(closed_peers == 3, "defer2 closesocket drained all deferred peers (%d/3)", closed_peers);
    }
}

typedef struct {
    HANDLE lh;
    HANDLE iocp;
    HANDLE go;
} nsp_race_ctx_t;

static DWORD WINAPI nsp_race_ioctl_thread(void *arg)
{
    nsp_race_ctx_t *rc = (nsp_race_ctx_t *)arg;
    WSAOVERLAPPED ov = { 0 };
    WSACOMPLETION comp = { 0 };
    comp.Type = NSP_NOTIFY_PORT;
    comp.Parameters.Port.lpOverlapped = &ov;
    comp.Parameters.Port.hPort = rc->iocp;
    comp.Parameters.Port.Key = 0x7777u;
    DWORD ret = 0;
    WaitForSingleObject(rc->go, 1000);
    WSANSPIoctl(rc->lh, 0x88000019u, NULL, 0, NULL, 0, &ret, &comp);
    return 0;
}

/* =========================================================================
 * 3. ws2_32_ws1.cpp: WSANSPIoctl all completion types + Tcpip4/6_WSH*
 * ========================================================================= */
static volatile LONG g_nsp_apc_called = 0;
static volatile DWORD g_nsp_apc_err = 0;
static void CALLBACK nsp_apc_cb(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)bytes; (void)ov; (void)flags;
    g_nsp_apc_err = err;
    InterlockedIncrement(&g_nsp_apc_called);
}

static void test_ws2_ws1(void)
{
    /* 3a. WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) PORT, APC, HWND */
    WSAQUERYSETW qs = { 0 };
    qs.dwSize = sizeof qs;
    qs.lpServiceClassId = NULL; /* default NLA network list class */
    qs.dwNameSpace = NS_NLA;

    /* PORT completion */
    {
        HANDLE lh = NULL;
        CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh != NULL, "NLA begin for PORT");
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        WSAOVERLAPPED ov = { 0 };
        WSACOMPLETION comp = { 0 };
        comp.Type = NSP_NOTIFY_PORT;
        comp.Parameters.Port.lpOverlapped = &ov;
        comp.Parameters.Port.hPort = iocp;
        comp.Parameters.Port.Key = 0x55AAu;
        DWORD ret = 0;
        int r = WSANSPIoctl(lh, 0x88000019u /* SIO_NSP_NOTIFY_CHANGE */, NULL, 0, NULL, 0, &ret, &comp);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSANSPIoctl(PORT) r=%d err=%d", r, WSAGetLastError());
        /* Win11 26100 (p8s6 step 13): WSALookupServiceEnd cancels silently without posting to IOCP. */
        CHECK(WSALookupServiceEnd(lh) == 0, "NLA end (PORT)");
        DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
        BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 50);
        CHECK(!gq && GetLastError() == WAIT_TIMEOUT && key == 0 && pov == NULL,
              "WSANSPIoctl(PORT) cancel silent gq=%d err=%lu key=%Ix", gq, (unsigned long)GetLastError(), (size_t)key);
        CloseHandle(iocp);
    }

    /* APC completion */
    {
        HANDLE lh = NULL;
        CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh != NULL, "NLA begin for APC");
        WSAOVERLAPPED ov = { 0 };
        WSACOMPLETION comp = { 0 };
        comp.Type = NSP_NOTIFY_APC;
        comp.Parameters.Apc.lpOverlapped = &ov;
        comp.Parameters.Apc.lpfnCompletionProc = nsp_apc_cb;
        DWORD ret = 0;
        g_nsp_apc_called = 0;
        g_nsp_apc_err = 0;
        int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &ret, &comp);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSANSPIoctl(APC) r=%d err=%d", r, WSAGetLastError());
        /* Win11 26100 (p8s6 step 14): WSALookupServiceEnd cancels silently without queueing an APC. */
        CHECK(WSALookupServiceEnd(lh) == 0, "NLA end (APC)");
        SleepEx(50, TRUE);
        CHECK(g_nsp_apc_called == 0 && g_nsp_apc_err == 0,
              "WSANSPIoctl(APC) cancel silent called=%ld err=%lu", (long)g_nsp_apc_called, (unsigned long)g_nsp_apc_err);
    }

    /* HWND completion */
    {
        HANDLE lh = NULL;
        CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh != NULL, "NLA begin for HWND");
        WSACOMPLETION comp = { 0 };
        comp.Type = NSP_NOTIFY_HWND;
        comp.Parameters.WindowMessage.hWnd = NULL;
        comp.Parameters.WindowMessage.uMsg = WM_USER + 7;
        DWORD ret = 0;
        int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &ret, &comp);
        /* Win11 26100 (S148-RP-16): NSP_NOTIFY_HWND with hWnd=NULL returns WSA_IO_PENDING (997). */
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSANSPIoctl(HWND=NULL) r=%d err=%d", r, WSAGetLastError());
        comp.Parameters.WindowMessage.hWnd = (HWND)(uintptr_t)0x123456;
        r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &ret, &comp);
        CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSANSPIoctl(HWND) r=%d err=%d", r, WSAGetLastError());
        CHECK(WSALookupServiceEnd(lh) == 0, "NLA end (HWND)");
    }

    /* Concurrent WSANSPIoctl + WSALookupServiceEnd race stress */
    {
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        int ok_iters = 0;
        for (int it = 0; it < 24; it++) {
            HANDLE lh = NULL;
            if (WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) != 0 || !lh) break;
            nsp_race_ctx_t rc = { lh, iocp, CreateEventW(NULL, TRUE, FALSE, NULL) };
            HANDLE th = CreateThread(NULL, 0, nsp_race_ioctl_thread, &rc, 0, NULL);
            SetEvent(rc.go);
            if (it & 1) Sleep(0);
            WSALookupServiceEnd(lh);
            WaitForSingleObject(th, 2000);
            CloseHandle(th);
            CloseHandle(rc.go);
            /* Drain any posted completion */
            DWORD b = 0; ULONG_PTR k = 0; LPOVERLAPPED pov = NULL;
            while (GetQueuedCompletionStatus(iocp, &b, &k, &pov, 0) || pov != NULL) { pov = NULL; }
            ok_iters++;
        }
        CloseHandle(iocp);
        CHECK(ok_iters == 24, "WSANSPIoctl+WSALookupServiceEnd race stress (%d/24)", ok_iters);
    }

    /* 3b. Tcpip4_WSH* & Tcpip6_WSH* */
    HMODULE msw = LoadLibraryA("mswsock.dll");
    CHECK(msw != NULL, "LoadLibrary(mswsock.dll)");
    if (!msw) return;

    typedef struct { USHORT Length, MaximumLength; WCHAR *Buffer; } wsh_ustr_t;
    typedef int (WINAPI *wsh_open_t)(int *, int *, int *, wsh_ustr_t *, void **, DWORD *);
    typedef int (WINAPI *wsh_notify_t)(void *, SOCKET, HANDLE, HANDLE, DWORD);
    typedef int (WINAPI *wsh_get_t)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int *);
    typedef int (WINAPI *wsh_set_t)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int);
    typedef int (WINAPI *wsh_ioc_t)(void *, SOCKET, HANDLE, HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, WSAOVERLAPPED *, void *, int *);
    typedef int (WINAPI *wsh_jl_t)(void *, SOCKET, HANDLE, HANDLE, void *, SOCKET, void *, DWORD, void *, void *, void *, void *, DWORD);

    wsh_open_t   pOpen4 = (wsh_open_t)(void *)GetProcAddress(msw, "Tcpip4_WSHOpenSocket");
    wsh_notify_t pNot4  = (wsh_notify_t)(void *)GetProcAddress(msw, "Tcpip4_WSHNotify");
    wsh_get_t    pGet4  = (wsh_get_t)(void *)GetProcAddress(msw, "Tcpip4_WSHGetSocketInformation");
    wsh_set_t    pSet4  = (wsh_set_t)(void *)GetProcAddress(msw, "Tcpip4_WSHSetSocketInformation");
    wsh_ioc_t    pIoc4  = (wsh_ioc_t)(void *)GetProcAddress(msw, "Tcpip4_WSHIoctl");
    wsh_jl_t     pJl4   = (wsh_jl_t)(void *)GetProcAddress(msw, "Tcpip4_WSHJoinLeaf");
    wsh_open_t   pOpen6 = (wsh_open_t)(void *)GetProcAddress(msw, "Tcpip6_WSHOpenSocket");
    wsh_notify_t pNot6  = (wsh_notify_t)(void *)GetProcAddress(msw, "Tcpip6_WSHNotify");
    wsh_get_t    pGet6  = (wsh_get_t)(void *)GetProcAddress(msw, "Tcpip6_WSHGetSocketInformation");
    wsh_set_t    pSet6  = (wsh_set_t)(void *)GetProcAddress(msw, "Tcpip6_WSHSetSocketInformation");
    wsh_ioc_t    pIoc6  = (wsh_ioc_t)(void *)GetProcAddress(msw, "Tcpip6_WSHIoctl");
    wsh_jl_t     pJl6   = (wsh_jl_t)(void *)GetProcAddress(msw, "Tcpip6_WSHJoinLeaf");

    SOCKET s4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int af4 = AF_INET, ty4 = SOCK_DGRAM, pr4 = IPPROTO_UDP;
    wsh_ustr_t dev4 = { 0 }; void *ctx4 = NULL; DWORD ev4 = 0;
    CHECK(pOpen4 && pOpen4(&af4, &ty4, &pr4, &dev4, &ctx4, &ev4) == 0 && ctx4 != NULL, "Tcpip4_WSHOpenSocket");
    int on = 1, got = 0, glen = sizeof got;
    /* Win11 26100 (p8s6 steps 16-18): NULL HelperDllSocketContext -> WSAEINVAL (10022). */
    CHECK(pSet4(NULL, s4, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on) == WSAEINVAL, "Tcpip4_WSHSetSocketInformation(NULL ctx)");
    CHECK(pGet4(NULL, s4, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen) == WSAEINVAL, "Tcpip4_WSHGetSocketInformation(NULL ctx)");
    u_long avail = 0xDEADBEEFu; DWORD retb = 0; int comp = 0;
    CHECK(pIoc4(NULL, s4, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof avail, &retb, NULL, NULL, &comp) == WSAEINVAL && comp == 0,
          "Tcpip4_WSHIoctl(NULL ctx)");
    struct sockaddr_in mc4 = { 0 };
    mc4.sin_family = AF_INET;
    mc4.sin_addr.s_addr = inet_addr("239.255.1.1");
    mc4.sin_port = htons(5000);
    CHECK(pJl4(NULL, s4, NULL, NULL, NULL, INVALID_SOCKET, &mc4, sizeof mc4, NULL, NULL, NULL, NULL, 1 /* JL_SENDER_ONLY */) == WSAEINVAL,
          "Tcpip4_WSHJoinLeaf(NULL ctx)");
    CHECK(pSet4(ctx4, s4, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on) == 0, "Tcpip4_WSHSetSocketInformation");
    CHECK(pGet4(ctx4, s4, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen) == 0 && got != 0, "Tcpip4_WSHGetSocketInformation");
    avail = 0xDEADBEEFu; retb = 0; comp = 0;
    CHECK(pIoc4(ctx4, s4, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof avail, &retb, NULL, NULL, &comp) == 0 && avail == 0 && comp == 1,
          "Tcpip4_WSHIoctl(FIONREAD)");
    CHECK(pJl4(ctx4, s4, NULL, NULL, NULL, INVALID_SOCKET, &mc4, sizeof mc4, NULL, NULL, NULL, NULL, 1 /* JL_SENDER_ONLY */) == 0,
          "Tcpip4_WSHJoinLeaf(multicast)");
    if (pNot4 && ctx4) CHECK(pNot4(ctx4, s4, NULL, NULL, 0x80u /* WSH_NOTIFY_CLOSE */) == 0, "Tcpip4_WSHNotify(CLOSE)");
    closesocket(s4);

    SOCKET s6 = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    if (s6 != INVALID_SOCKET) {
        int af6 = AF_INET6, ty6 = SOCK_DGRAM, pr6 = IPPROTO_UDP;
        wsh_ustr_t dev6 = { 0 }; void *ctx6 = NULL; DWORD ev6 = 0;
        CHECK(pOpen6 && pOpen6(&af6, &ty6, &pr6, &dev6, &ctx6, &ev6) == 0 && ctx6 != NULL, "Tcpip6_WSHOpenSocket");
        on = 1; got = 0; glen = sizeof got;
        CHECK(pSet6(NULL, s6, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on) == WSAEINVAL, "Tcpip6_WSHSetSocketInformation(NULL ctx)");
        CHECK(pGet6(NULL, s6, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen) == WSAEINVAL, "Tcpip6_WSHGetSocketInformation(NULL ctx)");
        avail = 0xDEADBEEFu; retb = 0; comp = 0;
        CHECK(pIoc6(NULL, s6, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof avail, &retb, NULL, NULL, &comp) == WSAEINVAL && comp == 0,
              "Tcpip6_WSHIoctl(NULL ctx)");
        CHECK(pSet6(ctx6, s6, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, sizeof on) == 0, "Tcpip6_WSHSetSocketInformation");
        CHECK(pGet6(ctx6, s6, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen) == 0 && got != 0, "Tcpip6_WSHGetSocketInformation");
        avail = 0xDEADBEEFu; retb = 0; comp = 0;
        CHECK(pIoc6(ctx6, s6, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof avail, &retb, NULL, NULL, &comp) == 0 && avail == 0 && comp == 1,
              "Tcpip6_WSHIoctl(FIONREAD)");
        struct sockaddr_in6 mc6 = { 0 };
        mc6.sin6_family = AF_INET6;
        mc6.sin6_addr.s6_addr[0] = 0xFF; mc6.sin6_addr.s6_addr[1] = 0x02; mc6.sin6_addr.s6_addr[15] = 0x01;
        mc6.sin6_port = htons(5000);
        CHECK(pJl6(ctx6, s6, NULL, NULL, NULL, INVALID_SOCKET, &mc6, sizeof mc6, NULL, NULL, NULL, NULL, 1 /* JL_SENDER_ONLY */) == 0,
              "Tcpip6_WSHJoinLeaf(multicast)");
        if (pNot6 && ctx6) CHECK(pNot6(ctx6, s6, NULL, NULL, 0x80u /* WSH_NOTIFY_CLOSE */) == 0, "Tcpip6_WSHNotify(CLOSE)");
        closesocket(s6);
    }
}

/* =========================================================================
 * 4. iphlpapi.cpp: AllocateAndGetTcpExTableFromStack(AF_INET6) & CrossTimestamp
 * ========================================================================= */
static void test_iphlpapi(void)
{
    HMODULE iph = LoadLibraryA("iphlpapi.dll");
    CHECK(iph != NULL, "LoadLibrary(iphlpapi.dll)");
    if (!iph) return;

    typedef DWORD (WINAPI *alloc_tcp_ex_t)(void **, BOOL, HANDLE, DWORD, DWORD);
    typedef DWORD (WINAPI *xts_t)(const uint64_t *, void *);
    typedef DWORD (WINAPI *idx2luid_t)(DWORD, uint64_t *);

    alloc_tcp_ex_t pAllocTcpEx = (alloc_tcp_ex_t)(void *)GetProcAddress(iph, "AllocateAndGetTcpExTableFromStack");
    xts_t pXts = (xts_t)(void *)GetProcAddress(iph, "CaptureInterfaceHardwareCrossTimestamp");
    idx2luid_t pIdx2Luid = (idx2luid_t)(void *)GetProcAddress(iph, "ConvertInterfaceIndexToLuid");

    SOCKET ls6 = socket(AF_INET6, SOCK_STREAM, IPPROTO_TCP);
    WORD port6 = 0;
    if (ls6 != INVALID_SOCKET) {
        struct sockaddr_in6 sa6 = { 0 };
        sa6.sin6_family = AF_INET6;
        sa6.sin6_addr.s6_addr[15] = 1; /* ::1 */
        int sl = sizeof sa6;
        if (bind(ls6, (struct sockaddr *)&sa6, sizeof sa6) == 0 && listen(ls6, 2) == 0) {
            getsockname(ls6, (struct sockaddr *)&sa6, &sl);
            port6 = sa6.sin6_port;
        }
    }

    void *tbl = NULL;
    DWORD r = pAllocTcpEx(&tbl, TRUE, GetProcessHeap(), 0, AF_INET6);
    CHECK(r == NO_ERROR && tbl != NULL, "AllocateAndGetTcpExTableFromStack(AF_INET6) r=%lu tbl=%p", (unsigned long)r, tbl);
    if (r == NO_ERROR && tbl) {
        DWORD cnt = *(DWORD *)tbl;
        int found = (port6 == 0);
        const BYTE *rows = (const BYTE *)tbl + 4;
        for (DWORD i = 0; i < cnt; i++) {
            const BYTE *row = rows + i * 56;
            DWORD lport = 0;
            memcpy(&lport, row + 20, 4);
            if ((WORD)lport == port6) { found = 1; break; }
        }
        CHECK(found, "AF_INET6 table contains our listening socket (cnt=%lu)", (unsigned long)cnt);
        HeapFree(GetProcessHeap(), 0, tbl);
    }
    if (ls6 != INVALID_SOCKET) closesocket(ls6);

    /* CaptureInterfaceHardwareCrossTimestamp */
    uint64_t bad_luid = 0x000600FFFFFF0000ULL;
    uint64_t xts[3] = { 0 };
    CHECK(pXts(NULL, xts) == ERROR_INVALID_PARAMETER, "CrossTimestamp(NULL luid)");
    CHECK(pXts(&bad_luid, NULL) == ERROR_INVALID_PARAMETER, "CrossTimestamp(NULL out)");
    DWORD xr = pXts(&bad_luid, xts);
    CHECK(xr == ERROR_FILE_NOT_FOUND || xr == ERROR_NOT_FOUND, "CrossTimestamp(bad luid) r=%lu", (unsigned long)xr);
    uint64_t lo_luid = 0;
    if (pIdx2Luid && pIdx2Luid(1, &lo_luid) == NO_ERROR) {
        xr = pXts(&lo_luid, xts);
        CHECK(xr == ERROR_NOT_SUPPORTED || (xr == NO_ERROR && xts[0] <= xts[2]),
              "CrossTimestamp(if1) r=%lu", (unsigned long)xr);
    }
}

/* =========================================================================
 * 5. qwave.cpp: QOSSetOutgoingRate, QOSQueryFlow, Tracking, QOSNotifyFlow
 * ========================================================================= */
static void test_qwave(void)
{
    HMODULE qw = LoadLibraryA("qwave.dll");
    CHECK(qw != NULL, "LoadLibrary(qwave.dll)");
    if (!qw) return;

    typedef BOOL (WINAPI *create_t)(QOS_VERSION *, HANDLE *);
    typedef BOOL (WINAPI *close_t)(HANDLE);
    typedef BOOL (WINAPI *add_t)(HANDLE, SOCKET, PSOCKADDR, QOS_TRAFFIC_TYPE, DWORD, PQOS_FLOWID);
    typedef BOOL (WINAPI *set_t)(HANDLE, QOS_FLOWID, QOS_SET_FLOW, ULONG, PVOID, DWORD, LPOVERLAPPED);
    typedef BOOL (WINAPI *qry_t)(HANDLE, QOS_FLOWID, QOS_QUERY_FLOW, PULONG, PVOID, DWORD, LPOVERLAPPED);
    typedef BOOL (WINAPI *ntf_t)(HANDLE, QOS_FLOWID, QOS_NOTIFY_FLOW, PULONG, PVOID, DWORD, LPOVERLAPPED);
    typedef BOOL (WINAPI *can_t)(HANDLE, LPOVERLAPPED);
    typedef BOOL (WINAPI *trk_t)(HANDLE, PSOCKADDR, DWORD);

    typedef BOOL (WINAPI *rem_t)(HANDLE, SOCKET, QOS_FLOWID, DWORD);
    create_t pCreate = (create_t)(void *)GetProcAddress(qw, "QOSCreateHandle");
    close_t  pClose  = (close_t)(void *)GetProcAddress(qw, "QOSCloseHandle");
    add_t    pAdd    = (add_t)(void *)GetProcAddress(qw, "QOSAddSocketToFlow");
    rem_t    pRem    = (rem_t)(void *)GetProcAddress(qw, "QOSRemoveSocketFromFlow");
    set_t    pSet    = (set_t)(void *)GetProcAddress(qw, "QOSSetFlow");
    qry_t    pQuery  = (qry_t)(void *)GetProcAddress(qw, "QOSQueryFlow");
    ntf_t    pNotify = (ntf_t)(void *)GetProcAddress(qw, "QOSNotifyFlow");
    can_t    pCancel = (can_t)(void *)GetProcAddress(qw, "QOSCancel");
    trk_t    pStartT = (trk_t)(void *)GetProcAddress(qw, "QOSStartTrackingClient");
    trk_t    pStopT  = (trk_t)(void *)GetProcAddress(qw, "QOSStopTrackingClient");

    QOS_VERSION ver = { 1, 0 };
    HANDLE h = NULL;
    SetLastError(0x1234u);
    CHECK(pCreate(&ver, &h) && h != NULL && GetLastError() == 0, "QOSCreateHandle clears LastError=%lu", (unsigned long)GetLastError());

    /* Connected loopback TCP pair so TCP_INFO RTT is available */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa = { 0 };
    sa.sin_family = AF_INET; sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int sl = sizeof sa;
    bind(ls, (struct sockaddr *)&sa, sizeof sa);
    listen(ls, 2);
    getsockname(ls, (struct sockaddr *)&sa, &sl);
    SOCKET cli = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    connect(cli, (struct sockaddr *)&sa, sizeof sa);
    SOCKET srv = accept(ls, NULL, NULL);

    QOS_FLOWID id = 0;
    CHECK(pAdd(h, cli, NULL, QOSTrafficTypeAudioVideo, 0, &id) && id != 0, "QOSAddSocketToFlow");

    /* QOSSetFlow(QOSSetOutgoingRate) + QOSQueryFlow(QOSQueryOutgoingRate) */
    QOS_FLOWRATE_OUTGOING rate = { 0 };
    rate.Bandwidth = 8000000ULL;
    rate.ShapingBehavior = QOSShapeOnly;
    rate.Reason = QOSFlowRateContentChange;
    CHECK(pSet(h, id, QOSSetOutgoingRate, sizeof rate, &rate, 0, NULL), "QOSSetFlow(QOSSetOutgoingRate) err=%lu", (unsigned long)GetLastError());

    QOS_FLOWRATE_OUTGOING qrate = { 0 };
    ULONG sz = 4;
    CHECK(!pQuery(h, id, QOSQueryOutgoingRate, &sz, &qrate, 0, NULL) && GetLastError() == ERROR_INSUFFICIENT_BUFFER && sz == sizeof qrate,
          "QOSQueryFlow(OutgoingRate short) sz=%lu err=%lu", (unsigned long)sz, (unsigned long)GetLastError());
    CHECK(pQuery(h, id, QOSQueryOutgoingRate, &sz, &qrate, 0, NULL) && qrate.Bandwidth == 8000000ULL && qrate.ShapingBehavior == QOSShapeOnly,
          "QOSQueryFlow(OutgoingRate) bw=%llu", (unsigned long long)qrate.Bandwidth);

    /* QOSQueryPacketPriority */
    DWORD dscp = 34;
    CHECK(pSet(h, id, QOSSetOutgoingDSCPValue, sizeof dscp, &dscp, 0, NULL), "QOSSetFlow(DSCP=34)");
    QOS_PACKET_PRIORITY pp = { 0 };
    sz = sizeof pp;
    CHECK(pQuery(h, id, QOSQueryPacketPriority, &sz, &pp, 0, NULL) && pp.ConformantDSCPValue == 34,
          "QOSQueryFlow(PacketPriority) dscp=%lu", (unsigned long)pp.ConformantDSCPValue);

    /* QOSQueryFlowFundamentals */
    QOS_FLOW_FUNDAMENTALS ff = { 0 };
    sz = sizeof ff;
    CHECK(pQuery(h, id, QOSQueryFlowFundamentals, &sz, &ff, 0, NULL) && ff.BottleneckBandwidthSet,
          "QOSQueryFlow(Fundamentals) err=%lu rtt_set=%d rtt=%u", (unsigned long)GetLastError(), ff.RTTSet, ff.RTT);

    /* QOSStartTrackingClient / QOSStopTrackingClient: Win11 26100 (S139-RP-14) rejects loopback with 50, tracks non-loopback */
    CHECK(!pStartT(h, (PSOCKADDR)&sa, 0) && GetLastError() == ERROR_NOT_SUPPORTED, "QOSStartTrackingClient(loopback)==50");
    CHECK(!pStopT(h, (PSOCKADDR)&sa, 0) && GetLastError() == ERROR_NOT_SUPPORTED, "QOSStopTrackingClient(loopback)==50");
    struct sockaddr_in remote_sa = { 0 };
    remote_sa.sin_family = AF_INET;
    remote_sa.sin_port = htons(9);
    remote_sa.sin_addr.s_addr = htonl(0xC0000201u); /* 192.0.2.1 */
    CHECK(pStartT(h, (PSOCKADDR)&remote_sa, 0) && GetLastError() == 0, "QOSStartTrackingClient(non-lo) err=%lu", (unsigned long)GetLastError());
    CHECK(pStopT(h, (PSOCKADDR)&remote_sa, 0) && GetLastError() == 0, "QOSStopTrackingClient(non-lo) err=%lu", (unsigned long)GetLastError());
    CHECK(!pStopT(h, (PSOCKADDR)&remote_sa, 0) && GetLastError() == ERROR_NOT_FOUND, "QOSStopTrackingClient double-stop");

    /* QOSNotifyFlow + QOSCancel + QOSRemoveSocketFromFlow cancels pending notify */
    HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    OVERLAPPED ov = { 0 };
    ov.hEvent = ev;
    CHECK(pNotify(h, id, QOSNotifyUncongested, NULL, NULL, 0, &ov), "QOSNotifyFlow(Uncongested) err=%lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "QOSNotifyFlow(Uncongested) signaled");

    ULONG avail_sz = 4;
    uint64_t avail_val = 0;
    CHECK(!pNotify(h, id, QOSNotifyAvailable, &avail_sz, &avail_val, 0, &ov) &&
          GetLastError() == ERROR_INSUFFICIENT_BUFFER && avail_sz == sizeof(uint64_t),
          "QOSNotifyFlow(Available short) sz=%lu err=%lu", (unsigned long)avail_sz, (unsigned long)GetLastError());

    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    BOOL nr = pNotify(h, id, QOSNotifyCongested, NULL, NULL, 0, &ov);
    CHECK(!nr && GetLastError() == ERROR_IO_PENDING, "QOSNotifyFlow(Congested) pending nr=%d err=%lu", nr, (unsigned long)GetLastError());
    CHECK(pCancel(h, &ov), "QOSCancel(pending notify) err=%lu", (unsigned long)GetLastError());
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0, "QOSCancel signaled event");

    /* Pending QOSNotifyCongested must also cancel when flow is removed via QOSRemoveSocketFromFlow */
    ResetEvent(ev);
    memset(&ov, 0, sizeof ov);
    ov.hEvent = ev;
    nr = pNotify(h, id, QOSNotifyCongested, NULL, NULL, 0, &ov);
    CHECK(!nr && GetLastError() == ERROR_IO_PENDING, "QOSNotifyFlow(Congested #2) pending");
    CHECK(pRem && pRem(h, cli, id, 0), "QOSRemoveSocketFromFlow removes flow");
    CHECK(WaitForSingleObject(ev, 500) == WAIT_OBJECT_0 && (DWORD)ov.Internal == 0xC0000120u,
          "QOSRemoveSocketFromFlow cancelled pending notify status=%08lx", (unsigned long)ov.Internal);
    CloseHandle(ev);

    CHECK(pClose(h), "QOSCloseHandle");
    if (srv != INVALID_SOCKET) closesocket(srv);
    closesocket(cli);
    closesocket(ls);
}

/* =========================================================================
 * 6. etw.cpp: .etl file logging & playback, TraceSetInformation, WmiExecuteMethod
 * ========================================================================= */
static int g_etl_ev_count = 0;
static int g_etl_bin_seen = 0;
static int g_etl_str_seen = 0;
static const GUID g_etl_prov_guid = { 0x44556677, 0x1122, 0x3344, { 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x01, 0x02 } };

#ifdef _WIN64
extern int etl_seh_call(void (*fn)(void *), void *arg);
extern char etl_seh_land[];
__asm__(
    ".text\n.globl etl_seh_call\n.def etl_seh_call; .scl 2; .type 32; .endef\n.seh_proc etl_seh_call\netl_seh_call:\n"
    "\tsubq $40, %rsp\n\t.seh_stackalloc 40\n\t.seh_endprologue\n\t.seh_handler etl_seh_handler, @except\n"
    "\tmovq %rcx, %rax\n\tmovq %rdx, %rcx\n\tcall *%rax\n\txorl %eax, %eax\n"
    ".globl etl_seh_land\netl_seh_land:\n\taddq $40, %rsp\n\tretq\n.seh_endproc\n");
__attribute__((used)) EXCEPTION_DISPOSITION etl_seh_handler(EXCEPTION_RECORD *r, void *frame, CONTEXT *c, DISPATCHER_CONTEXT *d)
{
    if (r->ExceptionFlags & 0x66) return ExceptionContinueSearch;
    if (r->ExceptionCode != 0xE0441440u) return ExceptionContinueSearch;
    RtlUnwindEx(frame, etl_seh_land, r, (void *)1, c, d->HistoryTable);
    return ExceptionContinueSearch;
}
#else
typedef struct etl_seh_frame { struct etl_seh_frame *prev; void *handler; jmp_buf jb; } etl_seh_frame;
static EXCEPTION_DISPOSITION __cdecl etl_seh_handler(EXCEPTION_RECORD *r, etl_seh_frame *f, CONTEXT *c, void *d)
{
    (void)c; (void)d;
    if (r->ExceptionFlags & 6) return ExceptionContinueSearch;
    if (r->ExceptionCode != 0xE0441440u) return ExceptionContinueSearch;
    RtlUnwind(f, NULL, r, 0);
    longjmp(f->jb, 1);
}
static __attribute__((noinline)) int etl_seh_call(void (*fn)(void *), void *arg)
{
    volatile int caught = 0;
    volatile etl_seh_frame f;
    f.prev = (etl_seh_frame *)__readfsdword(0);
    f.handler = etl_seh_handler;
    __writefsdword(0, (DWORD)&f);
    if (!setjmp(*(jmp_buf *)&f.jb)) fn(arg); else caught = 1;
    __writefsdword(0, (DWORD)f.prev);
    return caught;
}
#endif

static void WINAPI etl_unwind_cb(PEVENT_RECORD rec)
{
    (void)rec;
    RaiseException(0xE0441440u, 0, 0, NULL);
}
static void run_process_trace_arg(void *p)
{
    TRACEHANDLE *h = (TRACEHANDLE *)p;
    ProcessTrace(h, 1, NULL, NULL);
}

static void WINAPI etl_event_cb(PEVENT_RECORD rec)
{
    if (!rec) return;
    if (memcmp(&rec->EventHeader.ProviderId, &g_etl_prov_guid, sizeof(GUID)) != 0) return;
    g_etl_ev_count++;
    if (rec->EventHeader.EventDescriptor.Id == 77 && rec->UserDataLength == 4 && rec->UserData) {
        DWORD v = 0;
        memcpy(&v, rec->UserData, 4);
        if (v == 0xCAFEBABEu) g_etl_bin_seen = 1;
    } else if ((rec->EventHeader.Flags & 0x0004) && rec->UserData && rec->UserDataLength >= 8) {
        if (wcsstr((const WCHAR *)rec->UserData, L"etl-hello") != NULL) g_etl_str_seen = 1;
    }
}

typedef struct {
    ULONG BufferSize;
    ULONG ProviderId;
    ULONG64 HistoricalContext;
    LARGE_INTEGER TimeStamp;
    GUID Guid;
    ULONG ClientContext;
    ULONG Flags;
} TEST_WNODE_HDR;

typedef struct {
    TEST_WNODE_HDR WnodeHeader;
    ULONG OffsetInstanceName;
    ULONG InstanceIndex;
    ULONG MethodId;
    ULONG DataBlockOffset;
    ULONG SizeDataBlock;
} TEST_WNODE_METHOD_ITEM;

static volatile LONG g_wmi_method_called = 0;
static ULONG WINAPI test_wmi_ctrl_cb(WMIDPREQUESTCODE code, PVOID ctx, ULONG *buf_sz, PVOID buf)
{
    (void)ctx;
    if (code == 9 /* WMI_EXECUTE_METHOD */ && buf && buf_sz && *buf_sz >= sizeof(TEST_WNODE_METHOD_ITEM)) {
        TEST_WNODE_METHOD_ITEM *mi = (TEST_WNODE_METHOD_ITEM *)buf;
        if (mi->MethodId == 42 && mi->SizeDataBlock == 4) {
            DWORD in_v = 0;
            memcpy(&in_v, (BYTE *)buf + mi->DataBlockOffset, 4);
            DWORD out_v = in_v + 100;
            memcpy((BYTE *)buf + mi->DataBlockOffset, &out_v, 4);
            mi->SizeDataBlock = 4;
            *buf_sz = mi->DataBlockOffset + 4;
            InterlockedIncrement(&g_wmi_method_called);
            return ERROR_SUCCESS;
        }
        if (mi->MethodId == 43) {
            mi->SizeDataBlock = 64;
            return ERROR_INSUFFICIENT_BUFFER;
        }
        if (mi->MethodId == 44) {
            mi->SizeDataBlock = 32;
            return ERROR_SUCCESS;
        }
    }
    return ERROR_SUCCESS;
}

static void test_etw(void)
{
    /* 6a. File-mode StartTraceW -> EventWrite -> Stop -> OpenTraceW/A -> ProcessTrace */
    WCHAR tmp_dir[MAX_PATH] = { 0 }, etl_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(etl_path, L"%stitania_p1w4_%lu.etl", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(etl_path);

    BYTE props_buf[sizeof(EVENT_TRACE_PROPERTIES) + 1024];
    memset(props_buf, 0, sizeof props_buf);
    EVENT_TRACE_PROPERTIES *props = (EVENT_TRACE_PROPERTIES *)props_buf;
    props->Wnode.BufferSize = sizeof props_buf;
    props->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    props->LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    props->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    props->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
    lstrcpyW((WCHAR *)(props_buf + props->LogFileNameOffset), etl_path);

    TRACEHANDLE sh = 0;
    ULONG rc = StartTraceW(&sh, L"TitaniaEtlTest1440", props);
    CHECK(rc == ERROR_SUCCESS && sh != 0, "StartTraceW(file-mode) rc=%lu", (unsigned long)rc);

    /* 6b. TraceSetInformation on live session */
    typedef ULONG (WINAPI *tset_t)(TRACEHANDLE, int, void *, ULONG);
    typedef ULONG (WINAPI *tqry_t)(TRACEHANDLE, int, void *, ULONG, ULONG *);
    HMODULE adv = GetModuleHandleA("advapi32.dll");
    tset_t pTSet = (tset_t)(void *)GetProcAddress(adv, "TraceSetInformation");
    tqry_t pTQry = (tqry_t)(void *)GetProcAddress(adv, "TraceQueryInformation");
    if (sh && pTSet && pTQry) {
        BYTE classic_id[24] = { 0 };
        memcpy(classic_id, &g_etl_prov_guid, 16);
        classic_id[16] = 1;
        CHECK(pTSet(sh, 3 /* TraceStackTracingInfo */, classic_id, sizeof classic_id) == ERROR_SUCCESS, "TraceSetInfo(StackTracing)");
        CHECK(pTSet(sh, 3, classic_id, 7) == ERROR_BAD_LENGTH, "TraceSetInfo(StackTracing bad len)");
        CHECK(pTSet(sh, 8 /* TracePmcEventListInfo */, classic_id, sizeof classic_id) == ERROR_SUCCESS, "TraceSetInfo(PmcEventList)");
        ULONG pmc_cnt = 1;
        CHECK(pTSet(sh, 9 /* TracePmcCounterListInfo */, &pmc_cnt, sizeof pmc_cnt) == ERROR_SUCCESS, "TraceSetInfo(PmcCounterList)");
        ULONG sess_opts = 0x5;
        CHECK(pTSet(sh, 28 /* TraceSessionOptions */, &sess_opts, sizeof sess_opts) == ERROR_SUCCESS, "TraceSetInfo(SessionOptions)");

        ULONG gmask[8] = { 0x11, 0x22, 0x33, 0x44, 0, 0, 0, 0 };
        CHECK(pTSet(sh, 4 /* TraceSystemTraceEnableFlagsInfo */, gmask, sizeof gmask) == ERROR_SUCCESS, "TraceSetInfo(GroupMask)");
        ULONG gmask_out[8] = { 0 }; ULONG rlen = 0;
        CHECK(pTQry(sh, 4, gmask_out, sizeof gmask_out, &rlen) == ERROR_SUCCESS && gmask_out[0] == 0x11 && gmask_out[2] == 0x33,
              "TraceQueryInfo(GroupMask) [0]=%lx [2]=%lx", (unsigned long)gmask_out[0], (unsigned long)gmask_out[2]);

        /* TraceProfileSourceConfigInfo (class 6): round-trip persisted sources & restore empty */
        ULONG psrcs[2] = { 2, 7 }, pout[2] = { 0 };
        CHECK(pTSet(0, 6, psrcs, sizeof psrcs) == ERROR_SUCCESS, "TraceSetInfo(ProfileSourceConfig)");
        rlen = 0;
        CHECK(pTQry(0, 6, pout, sizeof pout, &rlen) == ERROR_SUCCESS && rlen == sizeof pout && pout[0] == 2 && pout[1] == 7,
              "TraceQueryInfo(ProfileSourceConfig) rlen=%lu [%lu,%lu]", (unsigned long)rlen, (unsigned long)pout[0], (unsigned long)pout[1]);
        CHECK(pTSet(0, 6, NULL, 0) == ERROR_SUCCESS, "TraceSetInfo(ProfileSourceConfig clear)");
    }

    if (sh) {
        CHECK(EnableTraceEx2(sh, &g_etl_prov_guid, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0xFF, 0, 0, NULL) == ERROR_SUCCESS,
              "EnableTraceEx2(file-mode)");
        REGHANDLE rh = 0;
        CHECK(EventRegister(&g_etl_prov_guid, NULL, NULL, &rh) == ERROR_SUCCESS, "EventRegister");
        EVENT_DESCRIPTOR ed = { 77, 1, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1 };
        DWORD val = 0xCAFEBABEu;
        EVENT_DATA_DESCRIPTOR edd;
        EventDataDescCreate(&edd, &val, sizeof val);
        CHECK(EventWrite(rh, &ed, 1, &edd) == ERROR_SUCCESS, "EventWrite to .etl");
        CHECK(EventWriteString(rh, TRACE_LEVEL_INFORMATION, 1, L"etl-hello-world") == ERROR_SUCCESS, "EventWriteString to .etl");
        EventUnregister(rh);
        CHECK(ControlTraceW(sh, NULL, props, EVENT_TRACE_CONTROL_STOP) == ERROR_SUCCESS, "ControlTraceW(STOP)");

        /* Playback via OpenTraceW + ProcessTrace */
        g_etl_ev_count = 0; g_etl_bin_seen = 0; g_etl_str_seen = 0;
        EVENT_TRACE_LOGFILEW lf = { 0 };
        lf.LogFileName = etl_path;
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = etl_event_cb;
        TRACEHANDLE ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW(.etl) err=%lu", (unsigned long)GetLastError());
        if (ch != INVALID_PROCESSTRACE_HANDLE) {
            CHECK(lf.LogfileHeader.BufferSize > 0 && lf.LogfileHeader.PointerSize == sizeof(void *),
                  "OpenTraceW(.etl) header bsz=%lu ptr=%lu", (unsigned long)lf.LogfileHeader.BufferSize, (unsigned long)lf.LogfileHeader.PointerSize);
            CHECK(ProcessTrace(&ch, 1, NULL, NULL) == ERROR_SUCCESS, "ProcessTrace(.etl)");
            CHECK(g_etl_ev_count == 2 && g_etl_bin_seen && g_etl_str_seen,
                  "ProcessTrace(.etl) events=%d bin=%d str=%d", g_etl_ev_count, g_etl_bin_seen, g_etl_str_seen);
            CloseTrace(ch);
        }

        /* Playback via OpenTraceA */
        char etl_a[MAX_PATH] = { 0 };
        WideCharToMultiByte(CP_ACP, 0, etl_path, -1, etl_a, MAX_PATH, NULL, NULL);
        EVENT_TRACE_LOGFILEA lfa = { 0 };
        lfa.LogFileName = etl_a;
        lfa.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
        lfa.EventRecordCallback = etl_event_cb;
        g_etl_ev_count = 0;
        TRACEHANDLE cha = OpenTraceA(&lfa);
        CHECK(cha != INVALID_PROCESSTRACE_HANDLE, "OpenTraceA(.etl) err=%lu", (unsigned long)GetLastError());
        if (cha != INVALID_PROCESSTRACE_HANDLE) {
            CHECK(ProcessTrace(&cha, 1, NULL, NULL) == ERROR_SUCCESS && g_etl_ev_count == 2,
                  "ProcessTraceA(.etl) events=%d", g_etl_ev_count);
            CloseTrace(cha);
        }

        /* SEH unwind out of .etl ProcessTrace callback must release dup'd fd & allow clean CloseTrace */
        {
            EVENT_TRACE_LOGFILEW lfu = { 0 };
            lfu.LogFileName = etl_path;
            lfu.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
            lfu.EventRecordCallback = etl_unwind_cb;
            TRACEHANDLE chu = OpenTraceW(&lfu);
            CHECK(chu != INVALID_PROCESSTRACE_HANDLE, "OpenTraceW(.etl SEH unwind)");
            if (chu != INVALID_PROCESSTRACE_HANDLE) {
                int caught = etl_seh_call(run_process_trace_arg, &chu);
                CHECK(caught == 1, "ProcessTrace(.etl) SEH unwind caught=%d", caught);
                CHECK(CloseTrace(chu) == ERROR_SUCCESS, "CloseTrace after .etl SEH unwind");
            }
        }
    }
    DeleteFileW(etl_path);

    /* 6c. WmiExecuteMethodW / WmiExecuteMethodA */
    typedef ULONG (WINAPI *wmi_open_t)(GUID *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *wmi_close_t)(HANDLE);
    typedef ULONG (WINAPI *wmi_exec_w_t)(HANDLE, const WCHAR *, ULONG, ULONG, void *, ULONG *, void *);
    typedef ULONG (WINAPI *wmi_exec_a_t)(HANDLE, const char *, ULONG, ULONG, void *, ULONG *, void *);
    wmi_open_t pWmiOpen = (wmi_open_t)(void *)GetProcAddress(adv, "WmiOpenBlock");
    wmi_close_t pWmiClose = (wmi_close_t)(void *)GetProcAddress(adv, "WmiCloseBlock");
    wmi_exec_w_t pWmiExecW = (wmi_exec_w_t)(void *)GetProcAddress(adv, "WmiExecuteMethodW");
    wmi_exec_a_t pWmiExecA = (wmi_exec_a_t)(void *)GetProcAddress(adv, "WmiExecuteMethodA");

    GUID wmi_guid = { 0x8899AABB, 0xCCDD, 0xEEFF, { 0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80 } };
    TRACE_GUID_REGISTRATION tgr = { &wmi_guid, NULL };
    TRACEHANDLE reg_h = 0;
    CHECK(RegisterTraceGuidsW(test_wmi_ctrl_cb, NULL, &wmi_guid, 1, &tgr, NULL, NULL, &reg_h) == ERROR_SUCCESS, "RegisterTraceGuidsW");

    HANDLE wh = NULL;
    CHECK(pWmiOpen(&wmi_guid, 0, &wh) == ERROR_SUCCESS && wh != NULL, "WmiOpenBlock");
    DWORD in_v = 23, out_v = 0; ULONG out_sz = sizeof out_v;
    g_wmi_method_called = 0;
    ULONG wr = pWmiExecW(wh, L"Inst0", 42, sizeof in_v, &in_v, &out_sz, &out_v);
    CHECK(wr == ERROR_SUCCESS && g_wmi_method_called == 1 && out_sz == 4 && out_v == 123,
          "WmiExecuteMethodW wr=%lu called=%ld out=%lu", (unsigned long)wr, (long)g_wmi_method_called, (unsigned long)out_v);
    in_v = 55; out_v = 0; out_sz = sizeof out_v;
    wr = pWmiExecA(wh, "Inst0", 42, sizeof in_v, &in_v, &out_sz, &out_v);
    CHECK(wr == ERROR_SUCCESS && out_v == 155, "WmiExecuteMethodA wr=%lu out=%lu", (unsigned long)wr, (unsigned long)out_v);
    /* ERROR_INSUFFICIENT_BUFFER + out_cap==0 required-size propagation */
    out_sz = 4;
    wr = pWmiExecW(wh, L"Inst0", 43, 0, NULL, &out_sz, &out_v);
    CHECK(wr == ERROR_INSUFFICIENT_BUFFER && out_sz == 64, "WmiExecuteMethodW(insuff) wr=%lu need=%lu", (unsigned long)wr, (unsigned long)out_sz);
    out_sz = 0;
    wr = pWmiExecW(wh, L"Inst0", 44, 0, NULL, &out_sz, NULL);
    CHECK(wr == ERROR_INSUFFICIENT_BUFFER && out_sz == 32, "WmiExecuteMethodW(cap=0) wr=%lu need=%lu", (unsigned long)wr, (unsigned long)out_sz);
    pWmiClose(wh);
    UnregisterTraceGuids(reg_h);

    /* Unregistered GUID -> ERROR_WMI_INSTANCE_NOT_FOUND (not ERROR_CALL_NOT_IMPLEMENTED) */
    GUID other_guid = { 0x11112222, 0x3333, 0x4444, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    HANDLE wh2 = NULL;
    CHECK(pWmiOpen(&other_guid, 0, &wh2) == ERROR_SUCCESS, "WmiOpenBlock(other)");
    wr = pWmiExecW(wh2, L"Inst0", 1, 0, NULL, &out_sz, &out_v);
    CHECK(wr == ERROR_WMI_INSTANCE_NOT_FOUND, "WmiExecuteMethodW(unreg) wr=%lu", (unsigned long)wr);
    pWmiClose(wh2);
}

/* =========================================================================
 * 7. setupapi_inf.cpp: UpdateInis, UpdateIniFields, BitReg(DWORD), LoadDeviceIcon,
 *                      pSetupGetDriverDate/Version, pSetupGetSourceInfFilename(@4)
 * ========================================================================= */
static void test_setupapi(void)
{
    WCHAR tmp_dir[MAX_PATH] = { 0 }, inf_path[MAX_PATH] = { 0 }, ini_path[MAX_PATH] = { 0 };
    GetTempPathW(MAX_PATH, tmp_dir);
    wsprintfW(inf_path, L"%stitania_p1w4_%lu.inf", tmp_dir, (unsigned long)GetCurrentProcessId());
    wsprintfW(ini_path, L"%stitania_p1w4_%lu.ini", tmp_dir, (unsigned long)GetCurrentProcessId());
    DeleteFileW(inf_path);
    DeleteFileW(ini_path);

    /* Pre-populate INI file */
    WritePrivateProfileStringW(L"Sec", L"Keep", L"val1", ini_path);
    WritePrivateProfileStringW(L"Sec", L"DelMe", L"bye", ini_path);
    WritePrivateProfileStringW(L"Sec", L"Fields", L"alpha beta gamma", ini_path);
    WritePrivateProfileStringW(L"Sec", L"Csv", L"one,two", ini_path);

    /* Pre-populate HKCU registry values for BitReg (both REG_BINARY and REG_DWORD) */
    HKEY hk = NULL;
    const WCHAR *subkey = L"Software\\TitaniaTestP1W4";
    RegCreateKeyExW(HKEY_CURRENT_USER, subkey, 0, NULL, 0, KEY_ALL_ACCESS, NULL, &hk, NULL);
    BYTE bin_v[4] = { 0x05, 0xAA, 0, 0 };
    DWORD dw_v = 0x00000010u;
    RegSetValueExW(hk, L"BinVal", 0, REG_BINARY, bin_v, sizeof bin_v);
    RegSetValueExW(hk, L"DwVal", 0, REG_DWORD, (const BYTE *)&dw_v, sizeof dw_v);
    RegCloseKey(hk);

    char ini_a[MAX_PATH] = { 0 };
    WideCharToMultiByte(CP_ACP, 0, ini_path, -1, ini_a, MAX_PATH, NULL, NULL);

    char inf_txt[2048];
    snprintf(inf_txt, sizeof inf_txt,
        "[Version]\r\n"
        "Signature=\"$Windows NT$\"\r\n"
        "Class=Net\r\n"
        "DriverVer=06/15/2024,10.20.30.40\r\n"
        "\r\n"
        "[DefaultInstall]\r\n"
        "UpdateInis=UpdIniSec\r\n"
        "UpdateIniFields=UpdFldSec\r\n"
        "BitReg=BitRegSec\r\n"
        "Ini2Reg=Ini2RegSec\r\n"
        "\r\n"
        "[UpdIniSec]\r\n"
        "\"%s\",Sec,,\"Added=yes\"\r\n"
        "\"%s\",Sec,\"DelMe=bye\",\r\n"
        "\"%s\",Sec,\"Keep=val1\",\"Keep=val2\"\r\n"
        "\r\n"
        "[UpdFldSec]\r\n"
        "\"%s\",Sec,Fields,beta,BETA\r\n"
        "\"%s\",Sec,Fields,gamma,\r\n"
        "\"%s\",Sec,Fields,,delta\r\n"
        "\"%s\",Sec,Csv,,three,2\r\n"
        "\r\n"
        "[BitRegSec]\r\n"
        "HKCU,\"Software\\TitaniaTestP1W4\",BinVal,1,0x02,0\r\n"
        "HKCU,\"Software\\TitaniaTestP1W4\",DwVal,1,0x03,0\r\n"
        "\r\n"
        "[Ini2RegSec]\r\n"
        "\"%s\",Sec,Added,HKCU,\"Software\\TitaniaTestP1W4\",2\r\n"
        "\r\n"
        "[BadVer1]\r\n"
        "DriverVer=01/15/2025abc,1.bad\r\n"
        "\r\n"
        "[BadVer2]\r\n"
        "DriverVer=01/15/2025,1.2.3.4.\r\n",
        ini_a, ini_a, ini_a, ini_a, ini_a, ini_a, ini_a, ini_a);

    HANDLE hf = CreateFileW(inf_path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD wr = 0;
    WriteFile(hf, inf_txt, (DWORD)strlen(inf_txt), &wr, NULL);
    CloseHandle(hf);

    HINF hinf = SetupOpenInfFileW(inf_path, NULL, INF_STYLE_WIN4, NULL);
    CHECK(hinf != INVALID_HANDLE_VALUE, "SetupOpenInfFileW");
    if (hinf != INVALID_HANDLE_VALUE) {
        BOOL ok = SetupInstallFromInfSectionW(NULL, hinf, L"DefaultInstall",
            SPINST_INIFILES | SPINST_BITREG | SPINST_INI2REG, NULL, NULL, 0, NULL, NULL, NULL, NULL);
        CHECK(ok, "SetupInstallFromInfSectionW(INIFILES|BITREG|INI2REG) err=%lu", (unsigned long)GetLastError());

        WCHAR buf[256] = { 0 };
        GetPrivateProfileStringW(L"Sec", L"Added", L"", buf, 256, ini_path);
        CHECK(wcscmp(buf, L"yes") == 0, "UpdateInis add: '%ls'", buf);
        GetPrivateProfileStringW(L"Sec", L"DelMe", L"GONE", buf, 256, ini_path);
        CHECK(wcscmp(buf, L"GONE") == 0, "UpdateInis delete: '%ls'", buf);
        GetPrivateProfileStringW(L"Sec", L"Keep", L"", buf, 256, ini_path);
        CHECK(wcscmp(buf, L"val2") == 0, "UpdateInis replace: '%ls'", buf);

        GetPrivateProfileStringW(L"Sec", L"Fields", L"", buf, 256, ini_path);
        CHECK(wcscmp(buf, L"alpha BETA delta") == 0, "UpdateIniFields space: '%ls'", buf);
        GetPrivateProfileStringW(L"Sec", L"Csv", L"", buf, 256, ini_path);
        CHECK(wcscmp(buf, L"one,two,three") == 0, "UpdateIniFields comma: '%ls'", buf);

        /* Verify BitReg on REG_BINARY and REG_DWORD + Ini2Reg */
        if (RegOpenKeyExW(HKEY_CURRENT_USER, subkey, 0, KEY_READ, &hk) == 0) {
            BYTE bout[4] = { 0 }; DWORD blen = sizeof bout, ty = 0;
            CHECK(RegQueryValueExW(hk, L"BinVal", NULL, &ty, bout, &blen) == 0 && bout[0] == 0x07, "BitReg REG_BINARY=%02x", bout[0]);
            DWORD dout = 0; DWORD dlen = sizeof dout;
            CHECK(RegQueryValueExW(hk, L"DwVal", NULL, &ty, (BYTE *)&dout, &dlen) == 0 && dout == 0x00000013u, "BitReg REG_DWORD=%08lx", (unsigned long)dout);
            WCHAR rout[64] = { 0 }; DWORD rlen = sizeof rout;
            CHECK(RegQueryValueExW(hk, L"Added", NULL, &ty, (BYTE *)rout, &rlen) == 0 && wcscmp(rout, L"yes") == 0, "Ini2Reg Added='%ls'", rout);
            RegCloseKey(hk);
        }

        /* pSetupGetDriverDate & pSetupGetDriverVersion */
        HMODULE sp = GetModuleHandleA("setupapi.dll");
        typedef BOOL (WINAPI *drv_date_t)(HINF, const WCHAR *, FILETIME *);
        typedef BOOL (WINAPI *drv_ver_t)(HINF, const WCHAR *, uint64_t *);
        typedef WCHAR *(WINAPI *src_inf_t)(const WCHAR *);
        typedef void (WINAPI *pfree_t)(void *);
        typedef BOOL (WINAPI *load_dev_icon_t)(HDEVINFO, PSP_DEVINFO_DATA, UINT, UINT, DWORD, HICON *);

        drv_date_t pDate = (drv_date_t)(void *)GetProcAddress(sp, "pSetupGetDriverDate");
        drv_ver_t  pVer  = (drv_ver_t)(void *)GetProcAddress(sp, "pSetupGetDriverVersion");
        src_inf_t  pSrc  = (src_inf_t)(void *)GetProcAddress(sp, "pSetupGetSourceInfFilename");
        pfree_t    pFree = (pfree_t)(void *)GetProcAddress(sp, "pSetupFree");
        load_dev_icon_t pDevIcon = (load_dev_icon_t)(void *)GetProcAddress(sp, "SetupDiLoadDeviceIcon");

        FILETIME ft = { 0 };
        CHECK(pDate && !pDate(hinf, NULL, &ft), "pSetupGetDriverDate(NULL section) -> FALSE (Win11 26100)");
        CHECK(pDate && pDate(hinf, L"Version", &ft), "pSetupGetDriverDate(Version) err=%lu", (unsigned long)GetLastError());
        SYSTEMTIME st = { 0 };
        FileTimeToSystemTime(&ft, &st);
        CHECK(st.wYear == 2024 && st.wMonth == 6 && st.wDay == 15,
              "pSetupGetDriverDate = %u-%02u-%02u", st.wYear, st.wMonth, st.wDay);

        uint64_t ver64 = 0;
        CHECK(pVer && !pVer(hinf, NULL, &ver64), "pSetupGetDriverVersion(NULL section) -> FALSE (Win11 26100)");
        CHECK(pVer && pVer(hinf, L"Version", &ver64) && ver64 == 0x000A0014001E0028ULL,
              "pSetupGetDriverVersion = 0x%016llx", (unsigned long long)ver64);

        /* Trailing junk in DriverVer date/version; Win11 accepts 4-component '1.2.3.4.' */
        FILETIME bad_ft = { 0 };
        uint64_t bad_ver = 0;
        CHECK(!pDate(hinf, L"BadVer1", &bad_ft) && GetLastError() == ERROR_INVALID_DATA,
              "pSetupGetDriverDate trailing junk err=%lu", (unsigned long)GetLastError());
        CHECK(!pVer(hinf, L"BadVer1", &bad_ver) && GetLastError() == ERROR_INVALID_DATA,
              "pSetupGetDriverVersion '1.bad' err=%lu", (unsigned long)GetLastError());
        CHECK(pVer(hinf, L"BadVer2", &bad_ver) && bad_ver == 0x0001000200030004ULL,
              "pSetupGetDriverVersion '1.2.3.4.' -> TRUE (Win11 26100) ver=0x%016llx", (unsigned long long)bad_ver);

        /* SetupDiLoadDeviceIcon */
        HDEVINFO di = SetupDiCreateDeviceInfoList(NULL, NULL);
        SP_DEVINFO_DATA dd = { 0 };
        dd.cbSize = sizeof dd;
        static const GUID net_cls = { 0x4d36e972, 0xe325, 0x11ce, { 0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18 } };
        dd.ClassGuid = net_cls;
        HICON ico = NULL;
        CHECK(pDevIcon && pDevIcon(di, &dd, 16, 16, 0, &ico) && ico != NULL,
              "SetupDiLoadDeviceIcon ico=%p err=%lu", (void *)ico, (unsigned long)GetLastError());
        if (ico) DestroyIcon(ico);
        SetupDiDestroyDeviceInfoList(di);

        /* pSetupGetSourceInfFilename (@4 single-arg ABI) */
        WCHAR oem_dest[MAX_PATH] = { 0 };
        if (SetupCopyOEMInfW(inf_path, NULL, SPOST_PATH, 0, oem_dest, MAX_PATH, NULL, NULL)) {
            WCHAR *orig = pSrc ? pSrc(oem_dest) : NULL;
            CHECK(orig != NULL && wcsstr(orig, L"titania_p1w4_") != NULL,
                  "pSetupGetSourceInfFilename('%ls')='%ls'", oem_dest, orig ? orig : L"(null)");
            if (orig && pFree) pFree(orig);
            DeleteFileW(oem_dest);
        }
        SetupCloseInfFile(hinf);
    }

    RegDeleteKeyW(HKEY_CURRENT_USER, subkey);
    DeleteFileW(inf_path);
    DeleteFileW(ini_path);
}

int main(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    test_dnsapi();
    test_ws2_defer_deque();
    test_ws2_ws1();
    test_iphlpapi();
    test_qwave();
    test_etw();
    test_setupapi();
    WSACleanup();

    if (g_fail) {
        fprintf(stderr, "TEST_STUBS_P1_W4_1440 FAILED: %d passed, %d failed\n", g_pass, g_fail);
        return 1;
    }
    printf("TEST_STUBS_P1_W4_1440 OK (%d checks)\n", g_pass);
    return 0;
}
