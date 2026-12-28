/*
 * Regression test for Pass-1 Waves F14 + F19 Win11 26100 Parity & P0 ABI fixes:
 *   #57 dnsapi!DnsValidateServerArray_W/A: NULL query -> 87 + GLE=87
 *   #58 dnsapi!DnsQueryRaw: reject invalid/zero customServers entries (87) + valid UDP roundtrip
 *   #59 pdh!PdhSetCounterValue handle-before-arg (PDH_INVALID_HANDLE) + PdhResetRelogCounterValues void
 *   #78 pdh!PDH_RELOG_INFO_W/A union ABI (strLog/hLog at offset 0) + PdhRelogW/A & PdhOpenLogW CSV validation
 *   #60 winspool!Set/Get/Enum/DeleteJobNamedProperty: server handle -> 87 + real printer roundtrip
 *   #61 dbghelp!SymSetDiaSession unknown proc -> E_INVALIDARG (0x80070057) + SymGetOmaps TPI/Stream-1 validation
 *   #79 dbgeng!IDebugControl4::Disassemble requires WaitForEvent after AttachProcess(NONINVASIVE)
 *   #80 wevtapi!EvtQuery corrupt EVTX -> GLE=1287 (empty query -> 15001) + etw!OpenTraceW corrupt ETL -> GLE=1392
 *   #62 wimgapi!WIMCreateFile header/resource validation (11 vs 13) + virtdisk!OpenVirtualDisk VHD footer checksum (1392)
 *   #81 msdelta!GetDeltaInfoB PA19 minimum header validation (>= 28B) + real PA30 roundtrip
 */
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0A00
#endif
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <evntrace.h>
#include <evntprov.h>
#include <evntcons.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_pass = 0, g_fail = 0;
#define CHECK(cond, ...) do { \
    if (cond) { g_pass++; } \
    else { g_fail++; printf("FAIL [%s:%d]: ", __FILE__, __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); } \
} while (0)

static void wr16_le(uint8_t *p, uint16_t v) { p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); }
static void wr32_le(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)v; p[1] = (uint8_t)(v >> 8); p[2] = (uint8_t)(v >> 16); p[3] = (uint8_t)(v >> 24);
}
static int write_all_w(const WCHAR *p, const void *d, DWORD n) {
    HANDLE h = CreateFileW(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = (n == 0) ? TRUE : (WriteFile(h, d, n, &w, NULL) && w == n);
    CloseHandle(h);
    return ok ? 1 : 0;
}
static int write_all_a(const char *p, const void *d, DWORD n) {
    HANDLE h = CreateFileA(p, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (h == INVALID_HANDLE_VALUE) return 0;
    DWORD w = 0;
    BOOL ok = (n == 0) ? TRUE : (WriteFile(h, d, n, &w, NULL) && w == n);
    CloseHandle(h);
    return ok ? 1 : 0;
}

/* ================================================================== #57/#58 dnsapi */
typedef struct {
    DWORD dwServerType;
    ULONG64 ullFlags;
    WCHAR *pwszTemplate;
    BYTE MaxSa[32];
} F14_DNS_CUSTOM_SERVER;

typedef struct {
    ULONG version;
    LONG queryStatus;
    ULONG64 queryOptions;
    ULONG64 queryRawOptions;
    ULONG64 responseFlags;
    ULONG queryRawResponseSize;
    BYTE *queryRawResponse;
    void *pQueryRecords;
    ULONG protocol;
    BYTE maxSa[32];
} F14_DNS_RAW_RES;

typedef void (WINAPI *f14_dns_cb_t)(void *, F14_DNS_RAW_RES *);

typedef struct {
    ULONG version;
    ULONG resultsVersion;
    ULONG dnsQueryRawSize;
    BYTE *dnsQueryRaw;
    WCHAR *dnsQueryName;
    USHORT dnsQueryType;
    ULONG64 queryOptions;
    ULONG interfaceIndex;
    f14_dns_cb_t queryCompletionCallback;
    void *queryContext;
    ULONG64 queryRawOptions;
    ULONG customServersSize;
    F14_DNS_CUSTOM_SERVER *customServers;
    ULONG protocol;
    BYTE sourceAddr[32];
} F14_DNS_RAW_REQ;

typedef struct {
    SOCKET s;
    volatile LONG stop;
} f14_dns_srv_t;

static DWORD WINAPI f14_dns_udp_srv(void *arg) {
    f14_dns_srv_t *ctx = (f14_dns_srv_t *)arg;
    BYTE req[512], resp[512];
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(ctx->s, &rfds);
        struct timeval tv = { 0, 50000 };
        if (select(0, &rfds, NULL, NULL, &tv) <= 0) continue;
        struct sockaddr_in from; int fl = sizeof(from);
        int n = recvfrom(ctx->s, (char *)req, sizeof(req), 0, (struct sockaddr *)&from, &fl);
        if (n < 12) continue;
        memcpy(resp, req, (size_t)n);
        resp[2] = 0x81; resp[3] = 0x80;
        resp[6] = 0; resp[7] = 1;
        resp[8] = 0; resp[9] = 0; resp[10] = 0; resp[11] = 0;
        int pos = n;
        if (pos + 16 <= (int)sizeof(resp)) {
            resp[pos++] = 0xC0; resp[pos++] = 0x0C;
            resp[pos++] = 0; resp[pos++] = 1;
            resp[pos++] = 0; resp[pos++] = 1;
            resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 0; resp[pos++] = 60;
            resp[pos++] = 0; resp[pos++] = 4;
            resp[pos++] = 10; resp[pos++] = 20; resp[pos++] = 30; resp[pos++] = 40;
            sendto(ctx->s, (const char *)resp, pos, 0, (struct sockaddr *)&from, fl);
        }
    }
    return 0;
}

typedef struct {
    HANDLE ev;
    ULONG status;
    DWORD ip4;
    void *res;
} f14_dns_cb_ctx_t;

static void WINAPI f14_dns_raw_cb(void *ctx, F14_DNS_RAW_RES *res) {
    f14_dns_cb_ctx_t *st = (f14_dns_cb_ctx_t *)ctx;
    if (res) {
        st->status = res->queryStatus;
        st->res = res;
        if (res->queryRawResponse && res->queryRawResponseSize >= 16) {
            const BYTE *b = res->queryRawResponse + (res->queryRawResponseSize - 4);
            memcpy(&st->ip4, b, 4);
        }
    }
    SetEvent(st->ev);
}

static void test_dnsapi(void) {
    HMODULE h = LoadLibraryA("dnsapi.dll");
    CHECK(h != NULL, "#57/58 load dnsapi.dll");
    if (!h) return;
    typedef DWORD (WINAPI *vw_t)(DWORD, const DWORD *, const WCHAR *);
    typedef DWORD (WINAPI *va_t)(DWORD, const DWORD *, const char *);
    typedef LONG  (WINAPI *qr_t)(const void *, void *);
    typedef void  (WINAPI *rf_t)(void *);
    vw_t pVW = (vw_t)(void *)GetProcAddress(h, "DnsValidateServerArray_W");
    va_t pVA = (va_t)(void *)GetProcAddress(h, "DnsValidateServerArray_A");
    qr_t pQR = (qr_t)(void *)GetProcAddress(h, "DnsQueryRaw");
    rf_t pRF = (rf_t)(void *)GetProcAddress(h, "DnsQueryRawResultFree");
    CHECK(pVW && pVA && pQR && pRF, "#57/58 dnsapi exports");
    if (!pVW || !pVA || !pQR || !pRF) return;

    DWORD zero_ip = 0, lo_ip = htonl(INADDR_LOOPBACK), mcast_ip = htonl(0xE0000001u);
    SetLastError(0x55AA1234u);
    CHECK(pVW(0, NULL, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER, "#57 VW(0,NULL,NULL)");
    SetLastError(0x55AA1234u);
    CHECK(pVW(1, &zero_ip, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER, "#57 VW(0.0.0.0,NULL)");
    SetLastError(0x55AA1234u);
    CHECK(pVW(1, &lo_ip, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER, "#57 VW(127.0.0.1,NULL)");
    SetLastError(0x55AA1234u);
    CHECK(pVA(1, &zero_ip, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER, "#57 VA(0.0.0.0,NULL)");
    SetLastError(0x55AA1234u);
    CHECK(pVA(1, &lo_ip, NULL) == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER, "#57 VA(127.0.0.1,NULL)");
    SetLastError(0x55AA1234u);
    CHECK(pVW(1, &mcast_ip, L"example.invalid") == ERROR_INVALID_PARAMETER && GetLastError() == ERROR_INVALID_PARAMETER, "#57 VW multicast");

    /* #58 DnsQueryRaw: reject all-zero customServers entry; succeed when all entries are valid */
    f14_dns_srv_t srv = { INVALID_SOCKET, 0 };
    srv.s = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(srv.s != INVALID_SOCKET, "#58 udp socket");
    if (srv.s != INVALID_SOCKET) {
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        int sl = sizeof(sa);
        if (bind(srv.s, (struct sockaddr *)&sa, sizeof(sa)) == 0 &&
            getsockname(srv.s, (struct sockaddr *)&sa, &sl) == 0) {
            HANDLE th = CreateThread(NULL, 0, f14_dns_udp_srv, &srv, 0, NULL);
            F14_DNS_CUSTOM_SERVER cs[2];
            memset(cs, 0, sizeof(cs));
            cs[0].dwServerType = 1;
            cs[1].dwServerType = 1;
            memcpy(cs[1].MaxSa, &sa, sizeof(sa));

            f14_dns_cb_ctx_t cb = { CreateEventW(NULL, TRUE, FALSE, NULL), 999, 0, NULL };
            F14_DNS_RAW_REQ rq;
            memset(&rq, 0, sizeof(rq));
            rq.version = 1;
            rq.resultsVersion = 1;
            rq.dnsQueryName = (WCHAR *)L"f14.example";
            rq.dnsQueryType = 1;
            rq.queryCompletionCallback = f14_dns_raw_cb;
            rq.queryContext = &cb;
            rq.customServersSize = 2;
            rq.customServers = cs;
            rq.protocol = 1;
            BYTE cancel[32] = {0};

            CHECK(pQR(&rq, cancel) == ERROR_INVALID_PARAMETER, "#58 DnsQueryRaw rejects zero cs[0].MaxSa");

            /* Valid both entries -> succeeds and receives 10.20.30.40 */
            memcpy(cs[0].MaxSa, &sa, sizeof(sa));
            LONG st = pQR(&rq, cancel);
            CHECK(st == 9506 /* DNS_REQUEST_PENDING */, "#58 DnsQueryRaw valid customServers -> 9506 (got=%ld)", (long)st);
            if (st == 9506) {
                CHECK(WaitForSingleObject(cb.ev, 3000) == WAIT_OBJECT_0, "#58 DnsQueryRaw callback");
                CHECK(cb.status == 0 && cb.ip4 == htonl(0x0A141E28u), "#58 DnsQueryRaw A=10.20.30.40");
                if (cb.res) pRF(cb.res);
            }
            CloseHandle(cb.ev);
            InterlockedExchange(&srv.stop, 1);
            if (th) { WaitForSingleObject(th, INFINITE); CloseHandle(th); }
        }
        closesocket(srv.s);
    }
}

/* ================================================================== #59/#78 pdh */
typedef struct {
    DWORD CStatus;
    FILETIME TimeStamp;
    LONGLONG FirstValue;
    LONGLONG SecondValue;
    DWORD MultiCount;
} F14_PDH_RAW;

typedef struct {
    DWORD CStatus;
    union { LONG longValue; double doubleValue; LONGLONG largeValue; LPCWSTR WideStringValue; };
} F14_PDH_FMT;

typedef struct {
    LONGLONG StartTime;
    LONGLONG EndTime;
    DWORD SampleCount;
    DWORD Reserved;
} F14_PDH_TIME;

typedef struct {
    union { LPCWSTR strLog; HANDLE hLog; };
    DWORD dwFileFormat;
    DWORD dwFlags;
    DWORD dwMaxSize;
    DWORD dwDefaultLogType;
    F14_PDH_TIME TimeInfo;
    LPCWSTR strCaption;
    DWORD dwStatus;
    DWORD dwReserved;
    HANDLE hQuery;
} F14_PDH_RELOG_W;

static void test_pdh(const WCHAR *tmp) {
    CHECK(offsetof(F14_PDH_RELOG_W, strLog) == 0 && offsetof(F14_PDH_RELOG_W, hLog) == 0, "#78 union offset 0");
    CHECK(offsetof(F14_PDH_RELOG_W, TimeInfo) == 24, "#78 TimeInfo offset 24 (got=%u)", (unsigned)offsetof(F14_PDH_RELOG_W, TimeInfo));
#ifdef _WIN64
    CHECK(sizeof(F14_PDH_RELOG_W) == 72 && offsetof(F14_PDH_RELOG_W, hQuery) == 64, "#78 x64 size=72");
#else
    CHECK(sizeof(F14_PDH_RELOG_W) == 64 && offsetof(F14_PDH_RELOG_W, hQuery) == 60, "#78 x86 size=64");
#endif

    HMODULE h = LoadLibraryA("pdh.dll");
    CHECK(h != NULL, "#59/78 load pdh.dll");
    if (!h) return;
    typedef LONG (WINAPI *oq_t)(LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *cq_t)(HANDLE);
    typedef LONG (WINAPI *ac_t)(HANDLE, LPCWSTR, DWORD_PTR, HANDLE *);
    typedef LONG (WINAPI *sc_t)(HANDLE, const F14_PDH_RAW *, DWORD);
    typedef LONG (WINAPI *gf_t)(HANDLE, DWORD, DWORD *, F14_PDH_FMT *);
    typedef VOID (WINAPI *rs_t)(HANDLE);
    typedef LONG (WINAPI *ol_t)(LPCWSTR, DWORD, DWORD *, HANDLE, DWORD, LPCWSTR, HANDLE *);
    typedef LONG (WINAPI *cl_t)(HANDLE, DWORD);
    typedef LONG (WINAPI *wr_t)(HANDLE, HANDLE, LONGLONG *);
    typedef LONG (WINAPI *rl_t)(HANDLE, F14_PDH_RELOG_W *);
    oq_t pOQ = (oq_t)(void *)GetProcAddress(h, "PdhOpenQueryW");
    cq_t pCQ = (cq_t)(void *)GetProcAddress(h, "PdhCloseQuery");
    ac_t pAC = (ac_t)(void *)GetProcAddress(h, "PdhAddCounterW");
    sc_t pSC = (sc_t)(void *)GetProcAddress(h, "PdhSetCounterValue");
    gf_t pGF = (gf_t)(void *)GetProcAddress(h, "PdhGetFormattedCounterValue");
    rs_t pRS = (rs_t)(void *)GetProcAddress(h, "PdhResetRelogCounterValues");
    ol_t pOL = (ol_t)(void *)GetProcAddress(h, "PdhOpenLogW");
    cl_t pCL = (cl_t)(void *)GetProcAddress(h, "PdhCloseLog");
    wr_t pWR = (wr_t)(void *)GetProcAddress(h, "PdhWriteRelogSample");
    rl_t pRL = (rl_t)(void *)GetProcAddress(h, "PdhRelogW");
    CHECK(pOQ && pCQ && pAC && pSC && pGF && pRS && pOL && pCL && pWR && pRL, "#59/78 pdh exports");
    if (!pOQ || !pSC || !pRS || !pOL || !pCL || !pWR || !pRL) return;

    /* #59 handle-before-arg precedence */
    CHECK((DWORD)pSC(NULL, NULL, 0) == 0xC0000BBCu, "#59 PdhSetCounterValue(NULL,NULL) -> PDH_INVALID_HANDLE");
    CHECK((DWORD)pSC((HANDLE)(ULONG_PTR)0xDEADu, NULL, 0) == 0xC0000BBCu, "#59 PdhSetCounterValue(bad,NULL) -> PDH_INVALID_HANDLE");

    HANDLE hq = NULL, hc = NULL;
    CHECK(pOQ(NULL, 0, &hq) == 0 && hq, "#59 PdhOpenQueryW");
    CHECK(pAC(hq, L"\\Memory\\Available Bytes", 0, &hc) == 0 && hc, "#59 PdhAddCounterW");
    CHECK((DWORD)pSC(hc, NULL, 0) == 0xC0000BBDu, "#59 PdhSetCounterValue(hc,NULL) -> PDH_INVALID_ARGUMENT");

    F14_PDH_RAW raw = { 0, { 0x10000000u, 0x01DB0000u }, 12345678LL, 0, 1 };
    CHECK(pSC(hc, &raw, 0) == 0, "#59 PdhSetCounterValue valid");
    DWORD cty = 0; F14_PDH_FMT fv; memset(&fv, 0, sizeof(fv));
    CHECK(pGF(hc, 0x00000400, &cty, &fv) == 0 && fv.largeValue == 12345678LL, "#59 formatted value");

    /* #78 PdhOpenLogW CSV header validation + PdhRelogW union ABI + hQuery validation */
    WCHAR csv_ok[MAX_PATH], tsv_out[MAX_PATH], csv_empty[MAX_PATH], csv_bad[MAX_PATH], csv_trunc[MAX_PATH];
    _snwprintf(csv_ok, MAX_PATH, L"%ls\\f14_ok.csv", tmp);
    _snwprintf(tsv_out, MAX_PATH, L"%ls\\f14_out.tsv", tmp);
    _snwprintf(csv_empty, MAX_PATH, L"%ls\\f14_empty.csv", tmp);
    _snwprintf(csv_bad, MAX_PATH, L"%ls\\f14_bad.csv", tmp);
    _snwprintf(csv_trunc, MAX_PATH, L"%ls\\f14_trunc.csv", tmp);

    write_all_w(csv_empty, "", 0);
    write_all_w(csv_bad, "\"(BAD-HDR 4.0)\",\"\\\\H\\C\"\r\n\"01/01/2026 00:00:00.000\",\"1\"\r\n", 56);
    write_all_w(csv_trunc, "\"(PDH-CSV 4.0)\",\"\\", 18);
    DWORD lt = 1; HANDLE htmp = NULL;
    CHECK((DWORD)pOL(csv_empty, 0x00010004, &lt, NULL, 0, NULL, &htmp) == 0xC0000BCBu, "#78 empty CSV -> PDH_LOG_FILE_OPEN_ERROR");
    lt = 1;
    CHECK((DWORD)pOL(csv_bad, 0x00010004, &lt, NULL, 0, NULL, &htmp) == 0xC0000BCBu, "#78 bad header CSV -> PDH_LOG_FILE_OPEN_ERROR");
    lt = 1;
    CHECK((DWORD)pOL(csv_trunc, 0x00010004, &lt, NULL, 0, NULL, &htmp) == 0x800007D5u, "#78 truncated CSV -> PDH_NO_DATA");

    lt = 1; HANDLE hlw = NULL;
    CHECK(pOL(csv_ok, 0x00020002, &lt, hq, 0, NULL, &hlw) == 0 && hlw, "#78 PdhOpenLogW write");
    if (hlw) {
        LONGLONG t1 = 0x01DB000010000000LL, t2 = 0x01DB000020000000LL;
        pWR(hlw, hq, &t1);
        raw.FirstValue = 87654321LL; pSC(hc, &raw, 0);
        pWR(hlw, hq, &t2);
        pCL(hlw, 0);
    }
    lt = 1; HANDLE hlr = NULL;
    CHECK(pOL(csv_ok, 0x00010004, &lt, NULL, 0, NULL, &hlr) == 0 && hlr, "#78 PdhOpenLogW read");
    if (hlr) {
        F14_PDH_RELOG_W ri; memset(&ri, 0, sizeof(ri));
        ri.strLog = tsv_out; ri.dwFileFormat = 2; ri.dwFlags = 0x00020002;
        CHECK((DWORD)pRL(hlr, &ri) == 0xC0000BBCu && ri.TimeInfo.SampleCount == 0, "#78 PdhRelogW(hQuery=NULL) -> PDH_INVALID_HANDLE");
        ri.hQuery = hq;
        CHECK(pRL(hlr, &ri) == 0 && ri.TimeInfo.SampleCount == 2 && ri.hLog != NULL && ri.hLog != (HANDLE)tsv_out,
              "#78 PdhRelogW(hQuery=hq) succeeds sc=%lu", (unsigned long)ri.TimeInfo.SampleCount);
        if (ri.hLog && ri.hLog != (HANDLE)tsv_out) pCL(ri.hLog, 0);
        pCL(hlr, 0);
    }
    pRS(hq); /* void return */
    pCQ(hq);
    DeleteFileW(csv_ok); DeleteFileW(tsv_out);
    DeleteFileW(csv_empty); DeleteFileW(csv_bad); DeleteFileW(csv_trunc);
}

/* ================================================================== #60 winspool */
typedef struct {
    DWORD ePropertyType;
    union {
        BYTE propertyByte; LPWSTR propertyString; LONG propertyInt32; LONGLONG propertyInt64;
        struct { DWORD cbBuf; LPVOID pBuf; } propertyBlob;
    } value;
} F14_PRINT_VAL;
typedef struct { LPWSTR propertyName; F14_PRINT_VAL propertyValue; } F14_PRINT_NP;

static void test_winspool(void) {
    HMODULE ws = LoadLibraryA("winspool.drv");
    CHECK(ws != NULL, "#60 load winspool.drv");
    if (!ws) return;
    typedef BOOL  (WINAPI *op_t)(LPWSTR, HANDLE *, void *);
    typedef BOOL  (WINAPI *cp_t)(HANDLE);
    typedef BOOL  (WINAPI *gdp_t)(LPWSTR, LPDWORD);
    typedef DWORD (WINAPI *sj_t)(HANDLE, DWORD, const F14_PRINT_NP *);
    typedef DWORD (WINAPI *gj_t)(HANDLE, DWORD, LPCWSTR, F14_PRINT_VAL *);
    typedef DWORD (WINAPI *ej_t)(HANDLE, DWORD, DWORD *, F14_PRINT_NP **);
    typedef DWORD (WINAPI *dj_t)(HANDLE, DWORD, LPCWSTR);
    typedef void  (WINAPI *fp_t)(F14_PRINT_VAL *);
    typedef void  (WINAPI *fa_t)(DWORD, F14_PRINT_NP **);
    op_t pOP = (op_t)(void *)GetProcAddress(ws, "OpenPrinterW");
    cp_t pCP = (cp_t)(void *)GetProcAddress(ws, "ClosePrinter");
    gdp_t pGDP = (gdp_t)(void *)GetProcAddress(ws, "GetDefaultPrinterW");
    sj_t pSJ = (sj_t)(void *)GetProcAddress(ws, "SetJobNamedProperty");
    gj_t pGJ = (gj_t)(void *)GetProcAddress(ws, "GetJobNamedPropertyValue");
    ej_t pEJ = (ej_t)(void *)GetProcAddress(ws, "EnumJobNamedProperties");
    dj_t pDJ = (dj_t)(void *)GetProcAddress(ws, "DeleteJobNamedProperty");
    fp_t pFP = (fp_t)(void *)GetProcAddress(ws, "FreePrintPropertyValue");
    fa_t pFA = (fa_t)(void *)GetProcAddress(ws, "FreePrintNamedPropertyArray");
    CHECK(pOP && pCP && pSJ && pGJ && pEJ && pDJ && pFP && pFA, "#60 winspool exports");
    if (!pOP || !pCP || !pSJ || !pGJ || !pEJ || !pDJ) return;

    F14_PRINT_NP np; memset(&np, 0, sizeof(np));
    np.propertyName = (LPWSTR)L"F14Key";
    np.propertyValue.ePropertyType = 2;
    np.propertyValue.value.propertyInt32 = 123;
    CHECK(pSJ(NULL, 1, &np) == ERROR_INVALID_HANDLE, "#60 SetJobNamedProperty(NULL) -> 6");

    HANDLE hsrv = NULL;
    CHECK(pOP(NULL, &hsrv, NULL) && hsrv, "#60 OpenPrinterW(NULL) server handle");
    if (hsrv) {
        F14_PRINT_VAL v; memset(&v, 0, sizeof(v));
        DWORD ec = 0; F14_PRINT_NP *ea = NULL;
        CHECK(pSJ(hsrv, 42, &np) == ERROR_INVALID_PARAMETER, "#60 Set(server) -> 87");
        CHECK(pGJ(hsrv, 42, L"F14Key", &v) == ERROR_INVALID_PARAMETER, "#60 Get(server) -> 87");
        CHECK(pEJ(hsrv, 42, &ec, &ea) == ERROR_INVALID_PARAMETER, "#60 Enum(server) -> 87");
        CHECK(pDJ(hsrv, 42, L"F14Key") == ERROR_INVALID_PARAMETER, "#60 Delete(server) -> 87");
        pCP(hsrv);
    }

    WCHAR pname[256] = L"Microsoft Print to PDF";
    DWORD cch = 256;
    if (pGDP) pGDP(pname, &cch);
    HANDLE hp = NULL;
    CHECK(pOP(pname, &hp, NULL) && hp, "#60 OpenPrinterW(printer)");
    if (hp) {
        F14_PRINT_VAL v; memset(&v, 0, sizeof(v));
        CHECK(pSJ(hp, 77, &np) == 0, "#60 Set(printer) ok");
        CHECK(pGJ(hp, 77, L"F14Key", &v) == 0 && v.ePropertyType == 2 && v.value.propertyInt32 == 123, "#60 Get(printer) ok");
        pFP(&v);
        DWORD ec = 0; F14_PRINT_NP *ea = NULL;
        CHECK(pEJ(hp, 77, &ec, &ea) == 0 && ec == 1 && ea != NULL, "#60 Enum(printer) ok");
        if (ea) pFA(ec, &ea);
        CHECK(pDJ(hp, 77, L"F14Key") == 0, "#60 Delete(printer) ok");
        CHECK(pGJ(hp, 77, L"F14Key", &v) == ERROR_FILE_NOT_FOUND, "#60 Get after delete -> 2");
        pCP(hp);
    }
}

/* ================================================================== #61 dbghelp */
typedef struct { const IUnknownVtbl *v; LONG ref; } F14FakeDia;
static HRESULT WINAPI fdia_qi(IUnknown *u, REFIID r, void **o) {
    if (!o) return E_POINTER;
    if (IsEqualIID(r, &IID_IUnknown)) { *o = u; InterlockedIncrement(&((F14FakeDia *)u)->ref); return S_OK; }
    *o = NULL; return E_NOINTERFACE;
}
static ULONG WINAPI fdia_ar(IUnknown *u) { return (ULONG)InterlockedIncrement(&((F14FakeDia *)u)->ref); }
static ULONG WINAPI fdia_rl(IUnknown *u) { return (ULONG)InterlockedDecrement(&((F14FakeDia *)u)->ref); }
static const IUnknownVtbl g_fdia_v = { fdia_qi, fdia_ar, fdia_rl };

static int write_pdb_omap(const char *path, int include_valid_s1_tpi) {
    const DWORD B = 4096, NB = 10;
    uint8_t *buf = (uint8_t *)calloc(NB, B);
    if (!buf) return 0;
    static const char magic[] = "Microsoft C/C++ MSF 7.00\r\n\x1A" "DS\0\0";
    memcpy(buf, magic, 32);
    wr32_le(buf + 32, B); wr32_le(buf + 36, 1); wr32_le(buf + 40, NB);
    wr32_le(buf + 44, include_valid_s1_tpi ? 48 : 44);
    wr32_le(buf + 52, 3);
    wr32_le(buf + 3 * B, 4);
    uint8_t *sd = buf + 4 * B;
    wr32_le(sd + 0, 6);
    wr32_le(sd + 8, include_valid_s1_tpi ? 48 : 28);
    wr32_le(sd + 12, include_valid_s1_tpi ? 56 : 0);
    wr32_le(sd + 16, 76); wr32_le(sd + 20, 16); wr32_le(sd + 24, 8);
    if (include_valid_s1_tpi) {
        wr32_le(sd + 28, 8); wr32_le(sd + 32, 9); wr32_le(sd + 36, 5); wr32_le(sd + 40, 6); wr32_le(sd + 44, 7);
        uint8_t *s2 = buf + 9 * B;
        wr32_le(s2 + 0, 20040203u); wr32_le(s2 + 4, 56u); wr32_le(s2 + 8, 0x1000u); wr32_le(s2 + 12, 0x1000u);
    } else {
        wr32_le(sd + 28, 8); wr32_le(sd + 32, 5); wr32_le(sd + 36, 6); wr32_le(sd + 40, 7);
    }
    uint8_t *s1 = buf + 8 * B;
    wr32_le(s1 + 0, 20000404u); wr32_le(s1 + 4, 0x65000001u); wr32_le(s1 + 8, 1);
    uint8_t *dbi = buf + 5 * B;
    wr32_le(dbi + 0, 0xFFFFFFFFu); wr32_le(dbi + 4, 19990903u); wr32_le(dbi + 8, 1);
    wr16_le(dbi + 20, 0xFFFFu); wr32_le(dbi + 48, 12);
    wr16_le(dbi + 64, 0xFFFFu); wr16_le(dbi + 66, 0xFFFFu); wr16_le(dbi + 68, 0xFFFFu);
    wr16_le(dbi + 70, 4); wr16_le(dbi + 72, 5); wr16_le(dbi + 74, 0xFFFFu);
    uint8_t *ot = buf + 6 * B;
    wr32_le(ot + 0, 0x1000); wr32_le(ot + 4, 0x2000);
    wr32_le(ot + 8, 0x1100); wr32_le(ot + 12, 0x2200);
    uint8_t *of = buf + 7 * B;
    wr32_le(of + 0, 0x2000); wr32_le(of + 4, 0x1000);
    int ok = write_all_a(path, buf, NB * B);
    free(buf);
    return ok;
}

static int write_pe_for_pdb(const char *exe, const char *pdb) {
    BYTE pe[1024]; memset(pe, 0, sizeof(pe));
    IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)pe;
    dos->e_magic = IMAGE_DOS_SIGNATURE; dos->e_lfanew = 0x80;
    IMAGE_NT_HEADERS64 *nt = (IMAGE_NT_HEADERS64 *)(pe + 0x80);
    nt->Signature = IMAGE_NT_SIGNATURE;
    nt->FileHeader.Machine = IMAGE_FILE_MACHINE_AMD64;
    nt->FileHeader.NumberOfSections = 1;
    nt->FileHeader.TimeDateStamp = 0x65000001u;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER64);
    nt->FileHeader.Characteristics = IMAGE_FILE_EXECUTABLE_IMAGE;
    nt->OptionalHeader.Magic = IMAGE_NT_OPTIONAL_HDR64_MAGIC;
    nt->OptionalHeader.ImageBase = 0x140000000ULL;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    nt->OptionalHeader.FileAlignment = 0x200;
    nt->OptionalHeader.SizeOfImage = 0x2000;
    nt->OptionalHeader.SizeOfHeaders = 0x200;
    nt->OptionalHeader.NumberOfRvaAndSizes = IMAGE_NUMBEROF_DIRECTORY_ENTRIES;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].VirtualAddress = 0x1000;
    nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_DEBUG].Size = sizeof(IMAGE_DEBUG_DIRECTORY);
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(pe + 0x80 + sizeof(IMAGE_NT_HEADERS64));
    memcpy(sec->Name, ".rdata", 6);
    sec->Misc.VirtualSize = 0x200; sec->VirtualAddress = 0x1000;
    sec->SizeOfRawData = 0x200; sec->PointerToRawData = 0x200;
    sec->Characteristics = IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ;
    IMAGE_DEBUG_DIRECTORY *dd = (IMAGE_DEBUG_DIRECTORY *)(pe + 0x200);
    dd->Type = IMAGE_DEBUG_TYPE_CODEVIEW;
    size_t plen = strlen(pdb) + 1;
    if (24 + plen > 0x1C0) return 0;
    dd->SizeOfData = (DWORD)(24 + plen);
    dd->AddressOfRawData = 0x1040; dd->PointerToRawData = 0x240;
    BYTE *cv = pe + 0x240;
    memcpy(cv, "RSDS", 4); wr32_le(cv + 20, 1); memcpy(cv + 24, pdb, plen);
    return write_all_a(exe, pe, sizeof(pe));
}

static void test_dbghelp(const char *tmp_a) {
    HMODULE h = LoadLibraryA("dbghelp.dll");
    CHECK(h != NULL, "#61 load dbghelp.dll");
    if (!h) return;
    typedef BOOL    (WINAPI *si_t)(HANDLE, PCSTR, BOOL);
    typedef BOOL    (WINAPI *sc_t)(HANDLE);
    typedef DWORD64 (WINAPI *sl_t)(HANDLE, HANDLE, PCSTR, PCSTR, DWORD64, DWORD, void *, DWORD);
    typedef BOOL    (WINAPI *su_t)(HANDLE, DWORD64);
    typedef BOOL    (WINAPI *sd_t)(HANDLE, DWORD64, void *);
    typedef BOOL    (WINAPI *gd_t)(HANDLE, DWORD64, void **);
    typedef struct { ULONG rva, rvaTo; } OM;
    typedef BOOL    (WINAPI *go_t)(HANDLE, DWORD64, OM **, DWORD64 *, OM **, DWORD64 *);
    si_t pSI = (si_t)(void *)GetProcAddress(h, "SymInitialize");
    sc_t pSC = (sc_t)(void *)GetProcAddress(h, "SymCleanup");
    sl_t pSL = (sl_t)(void *)GetProcAddress(h, "SymLoadModuleEx");
    su_t pSU = (su_t)(void *)GetProcAddress(h, "SymUnloadModule64");
    sd_t pSD = (sd_t)(void *)GetProcAddress(h, "SymSetDiaSession");
    gd_t pGD = (gd_t)(void *)GetProcAddress(h, "SymGetDiaSession");
    go_t pGO = (go_t)(void *)GetProcAddress(h, "SymGetOmaps");
    CHECK(pSI && pSC && pSL && pSU && pSD && pGD && pGO, "#61 dbghelp exports");
    if (!pSI || !pSC || !pSL || !pSU || !pSD || !pGD || !pGO) return;

    HANDLE proc = (HANDLE)(ULONG_PTR)0xF1461u;
    CHECK(pSI(proc, NULL, FALSE), "#61 SymInitialize");
    DWORD64 vb = pSL(proc, NULL, "C:\\f14_virt.dll", NULL, 0x20000000ULL, 0x10000, NULL, 1);
    CHECK(vb != 0, "#61 virtual mod");

    F14FakeDia dia = { &g_fdia_v, 1 };
    SetLastError(0);
    CHECK(!pSD((HANDLE)(ULONG_PTR)0xBADF00Du, vb, &dia) && GetLastError() == 0x80070057u && dia.ref == 1,
          "#61 SymSetDiaSession(bad proc) -> E_INVALIDARG (gle=0x%lx, ref=%ld)", (unsigned long)GetLastError(), (long)dia.ref);
    void *got = NULL;
    CHECK(pSD(proc, vb, &dia) && pGD(proc, vb, &got) && got == &dia, "#61 SymSet/GetDiaSession roundtrip");
    if (got) ((IUnknown *)got)->lpVtbl->Release((IUnknown *)got);
    CHECK(pSD(proc, vb, NULL) && dia.ref == 1, "#61 SymSetDiaSession(NULL) clears");

    char pdb_bad[MAX_PATH], exe_bad[MAX_PATH], pdb_ok[MAX_PATH], exe_ok[MAX_PATH];
    snprintf(pdb_bad, sizeof(pdb_bad), "%s\\f14_bad_om.pdb", tmp_a);
    snprintf(exe_bad, sizeof(exe_bad), "%s\\f14_bad_om.exe", tmp_a);
    snprintf(pdb_ok,  sizeof(pdb_ok),  "%s\\f14_ok_om.pdb",  tmp_a);
    snprintf(exe_ok,  sizeof(exe_ok),  "%s\\f14_ok_om.exe",  tmp_a);

    CHECK(write_pdb_omap(pdb_bad, 0) && write_pe_for_pdb(exe_bad, pdb_bad), "#61b write bad omap pdb");
    DWORD64 ob1 = pSL(proc, NULL, exe_bad, NULL, 0x25000000ULL, 0x2000, NULL, 0);
    if (ob1) {
        OM *to = NULL, *fr = NULL; DWORD64 ct = 0, cf = 0;
        CHECK(!pGO(proc, ob1, &to, &ct, &fr, &cf) && ct == 0 && cf == 0, "#61b SymGetOmaps rejects PDB missing TPI/S1 map");
        pSU(proc, ob1);
    }
    CHECK(write_pdb_omap(pdb_ok, 1) && write_pe_for_pdb(exe_ok, pdb_ok), "#61b write valid omap pdb");
    DWORD64 ob2 = pSL(proc, NULL, exe_ok, NULL, 0x26000000ULL, 0x2000, NULL, 0);
    if (ob2) {
        OM *to = NULL, *fr = NULL; DWORD64 ct = 0, cf = 0;
        CHECK(pGO(proc, ob2, &to, &ct, &fr, &cf) && ct == 2 && cf == 1 &&
              to[0].rva == 0x1000 && to[0].rvaTo == 0x2000 && fr[0].rva == 0x2000,
              "#61b SymGetOmaps accepts valid PDB70 (ct=%llu, cf=%llu)", (unsigned long long)ct, (unsigned long long)cf);
        pSU(proc, ob2);
    }
    pSC(proc);
    DeleteFileA(exe_bad); DeleteFileA(pdb_bad);
    DeleteFileA(exe_ok);  DeleteFileA(pdb_ok);
}

/* ================================================================== #79 dbgeng */
static const GUID kIID_IDebugClient   = { 0x27fe5639, 0x8407, 0x4f47, { 0x83,0x64,0xee,0x11,0x8f,0xb0,0x8a,0xc8 } };
static const GUID kIID_IDebugControl4 = { 0x94e60ce9, 0x9b41, 0x4b19, { 0x9f,0xc0,0x6d,0x9e,0xb3,0x52,0x72,0xb3 } };
static const GUID kIID_IDebugSymbols3 = { 0xf02fbecc, 0x50ac, 0x4f36, { 0x9a,0xd9,0xc9,0x75,0xe8,0xf3,0x2f,0xf8 } };

static void test_dbgeng(void) {
    HMODULE h = LoadLibraryA("dbgeng.dll");
    CHECK(h != NULL, "#79 load dbgeng.dll");
    if (!h) return;
    typedef HRESULT (WINAPI *dc_t)(const GUID *, void **);
    typedef HRESULT (WINAPI *qi_t)(void *, const GUID *, void **);
    typedef ULONG   (WINAPI *rl_t)(void *);
    typedef HRESULT (WINAPI *att_t)(void *, ULONG64, ULONG, ULONG);
    typedef HRESULT (WINAPI *det_t)(void *);
    typedef HRESULT (WINAPI *setp_t)(void *, const char *);
    typedef HRESULT (WINAPI *getp_t)(void *, char *, ULONG, ULONG *);
    typedef HRESULT (WINAPI *wfe_t)(void *, ULONG, ULONG);
    typedef HRESULT (WINAPI *dis_t)(void *, ULONG64, ULONG, char *, ULONG, ULONG *, ULONG64 *);
    dc_t pDC = (dc_t)(void *)GetProcAddress(h, "DebugCreate");
    void *cli = NULL;
    CHECK(pDC && pDC(&kIID_IDebugClient, &cli) == S_OK && cli, "#79 DebugCreate");
    if (!cli) return;
    void **cv = *(void ***)cli;
    CHECK(((att_t)cv[12])(cli, 0, GetCurrentProcessId(), 1 /* NONINVASIVE */) == S_OK, "#79 AttachProcess(NONINVASIVE)");

    void *sym = NULL;
    if (((qi_t)cv[0])(cli, &kIID_IDebugSymbols3, &sym) == S_OK && sym) {
        void **sv = *(void ***)sym;
        char got[64] = {0}; ULONG gsz = 0;
        CHECK(((setp_t)sv[41])(sym, "C:\\F19Sym") == S_OK &&
              ((getp_t)sv[40])(sym, got, sizeof(got), &gsz) == S_OK && strcmp(got, "C:\\F19Sym") == 0,
              "#79 Set/GetSymbolPath before WaitForEvent");
        ((rl_t)sv[2])(sym);
    }

    void *ctl = NULL;
    if (((qi_t)cv[0])(cli, &kIID_IDebugControl4, &ctl) == S_OK && ctl) {
        void **kv = *(void ***)ctl;
        static const BYTE kCode[4] = { 0x90, 0xC3, 0xCC, 0x90 };
        char dbuf[64] = {0}; ULONG dsz = 0; ULONG64 eo = 0;
        ULONG64 base = (ULONG64)(uintptr_t)kCode;
        HRESULT hr1 = ((dis_t)kv[26])(ctl, base, 0, dbuf, sizeof(dbuf), &dsz, &eo);
        CHECK(hr1 == (HRESULT)0x8000FFFFu, "#79 Disassemble before WaitForEvent -> E_UNEXPECTED (got=0x%lx)", (unsigned long)hr1);
        CHECK(((wfe_t)kv[93])(ctl, 0, 0) == S_OK, "#79 WaitForEvent");
        HRESULT hr2 = ((dis_t)kv[26])(ctl, base, 0, dbuf, sizeof(dbuf), &dsz, &eo);
        CHECK(hr2 == S_OK && eo == base + 1, "#79 Disassemble after WaitForEvent ok (hr=0x%lx len=%llu)",
              (unsigned long)hr2, (unsigned long long)(eo - base));
        ((rl_t)kv[2])(ctl);
    }
    ((det_t)cv[19])(cli);
    ((rl_t)cv[2])(cli);
}

/* ================================================================== #80 wevtapi + etw */
static const GUID kF19EtlProv = { 0x1440F190, 0x1111, 0x4222, { 0x83,0x33,0x44,0x55,0x66,0x77,0x88,0x99 } };
static int g_f19_etl_cnt = 0;
static void WINAPI f19_etl_cb(PEVENT_RECORD rec) {
    if (rec && IsEqualGUID(&rec->EventHeader.ProviderId, &kF19EtlProv)) g_f19_etl_cnt++;
}

static void test_wevtapi_etw(const WCHAR *tmp) {
    HMODULE hw = LoadLibraryA("wevtapi.dll");
    CHECK(hw != NULL, "#80 load wevtapi.dll");
    if (hw) {
        typedef HANDLE (WINAPI *eq_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
        typedef HANDLE (WINAPI *ol_t)(HANDLE, LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *en_t)(HANDLE, DWORD, HANDLE *, DWORD, DWORD, DWORD *);
        typedef BOOL   (WINAPI *ec_t)(HANDLE);
        typedef HANDLE (WINAPI *cl_t)(LPCWSTR, DWORD);
        typedef BOOL   (WINAPI *wx_t)(HANDLE, LPCWSTR, DWORD);
        eq_t pEQ = (eq_t)(void *)GetProcAddress(hw, "EvtQuery");
        ol_t pOL = (ol_t)(void *)GetProcAddress(hw, "EvtOpenLog");
        en_t pEN = (en_t)(void *)GetProcAddress(hw, "EvtNext");
        ec_t pEC = (ec_t)(void *)GetProcAddress(hw, "EvtClose");
        cl_t pCL = (cl_t)(void *)GetProcAddress(hw, "EvtIntCreateLocalLogfile");
        wx_t pWX = (wx_t)(void *)GetProcAddress(hw, "EvtIntWriteXmlEventToLocalLogfile");
        CHECK(pEQ && pOL && pEN && pEC && pCL && pWX, "#80 wevtapi exports");
        if (pEQ && pOL && pEN && pEC && pCL && pWX) {
            WCHAR bad_evtx[MAX_PATH], ok_evtx[MAX_PATH];
            _snwprintf(bad_evtx, MAX_PATH, L"%ls\\f19_bad.evtx", tmp);
            _snwprintf(ok_evtx,  MAX_PATH, L"%ls\\f19_ok.evtx",  tmp);
            BYTE junk[256]; memset(junk, 0, sizeof(junk)); memcpy(junk, "ElfFile\0", 8);
            write_all_w(bad_evtx, junk, sizeof(junk));

            SetLastError(0);
            CHECK(pEQ(NULL, bad_evtx, L"", 2) == NULL && GetLastError() == 15001u,
                  "#80 EvtQuery(bad.evtx, L\"\") -> 15001 (gle=%lu)", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(pEQ(NULL, bad_evtx, L"*[System[(EventID=", 2) == NULL && GetLastError() == 1287u,
                  "#80 EvtQuery(bad.evtx, bad xpath) -> 1287 (gle=%lu)", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(pEQ(NULL, bad_evtx, L"*", 2) == NULL && GetLastError() == 1287u,
                  "#80 EvtQuery(bad.evtx, *) -> 1287 (gle=%lu)", (unsigned long)GetLastError());
            SetLastError(0);
            CHECK(pOL(NULL, bad_evtx, 2) == NULL && GetLastError() == 15005u,
                  "#80 EvtOpenLog(bad.evtx) keeps 15005 (gle=%lu)", (unsigned long)GetLastError());

            HANDLE hl = pCL(ok_evtx, 0);
            CHECK(hl != NULL, "#80 EvtIntCreateLocalLogfile");
            if (hl) {
                pWX(hl, L"<Event xmlns='http://schemas.microsoft.com/win/2004/08/events/event'>"
                        L"<System><Provider Name='F19'/><EventID>701</EventID><Level>2</Level></System></Event>", 0);
                pEC(hl);
                SetLastError(0);
                CHECK(pEQ(NULL, ok_evtx, L"*[System[(EventID=", 2) == NULL && GetLastError() == 15001u,
                      "#80 EvtQuery(ok.evtx, bad xpath) -> 15001");
                HANDLE q = pEQ(NULL, ok_evtx, L"*[System[(EventID=701)]]", 2);
                CHECK(q != NULL, "#80 EvtQuery(ok.evtx, valid xpath)");
                if (q) {
                    HANDLE evs[2] = {0}; DWORD got = 0;
                    CHECK(pEN(q, 2, evs, 0, 0, &got) && got == 1, "#80 EvtNext got=1");
                    for (DWORD i = 0; i < got; i++) pEC(evs[i]);
                    pEC(q);
                }
            }
            DeleteFileW(bad_evtx); DeleteFileW(ok_evtx);
        }
    }

    /* #80b OpenTraceW corrupt .etl -> GLE=1392 + valid .etl roundtrip */
    WCHAR bad_etl[MAX_PATH], ok_etl[MAX_PATH], sess[64];
    _snwprintf(bad_etl, MAX_PATH, L"%ls\\f19_bad.etl", tmp);
    _snwprintf(ok_etl,  MAX_PATH, L"%ls\\f19_ok.etl",  tmp);
    _snwprintf(sess, 64, L"TitaniaF19Etl_%lu", (unsigned long)GetCurrentProcessId());
    BYTE ejunk[256] = {0};
    write_all_w(bad_etl, ejunk, sizeof(ejunk));
    EVENT_TRACE_LOGFILEW lf; memset(&lf, 0, sizeof(lf));
    lf.LogFileName = bad_etl;
    lf.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
    lf.EventRecordCallback = f19_etl_cb;
    SetLastError(0);
    TRACEHANDLE ch = OpenTraceW(&lf);
    CHECK((ch == INVALID_PROCESSTRACE_HANDLE || ch == (TRACEHANDLE)(ULONG_PTR)-1) && GetLastError() == 1392u,
          "#80 OpenTraceW(corrupt .etl) -> 1392 (gle=%lu)", (unsigned long)GetLastError());
    DeleteFileW(bad_etl);

    BYTE pb[sizeof(EVENT_TRACE_PROPERTIES) + 1024]; memset(pb, 0, sizeof(pb));
    EVENT_TRACE_PROPERTIES *pr = (EVENT_TRACE_PROPERTIES *)pb;
    pr->Wnode.BufferSize = sizeof(pb);
    pr->Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    pr->LogFileMode = EVENT_TRACE_FILE_MODE_SEQUENTIAL;
    pr->LoggerNameOffset = sizeof(EVENT_TRACE_PROPERTIES);
    pr->LogFileNameOffset = sizeof(EVENT_TRACE_PROPERTIES) + 256;
    lstrcpyW((WCHAR *)(pb + pr->LogFileNameOffset), ok_etl);
    TRACEHANDLE sh = 0;
    g_f19_etl_cnt = 0;
    if (StartTraceW(&sh, sess, pr) == ERROR_SUCCESS && sh) {
        EnableTraceEx2(sh, &kF19EtlProv, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_VERBOSE, 0xFF, 0, 0, NULL);
        REGHANDLE rh = 0;
        if (EventRegister(&kF19EtlProv, NULL, NULL, &rh) == ERROR_SUCCESS) {
            EVENT_DESCRIPTOR ed = { 1, 1, 0, TRACE_LEVEL_INFORMATION, 0, 0, 1 };
            DWORD payload = 0x1919u;
            EVENT_DATA_DESCRIPTOR edd;
            EventDataDescCreate(&edd, &payload, sizeof(payload));
            EventWrite(rh, &ed, 1, &edd);
            EventUnregister(rh);
        }
        ControlTraceW(sh, NULL, pr, EVENT_TRACE_CONTROL_STOP);
        memset(&lf, 0, sizeof(lf));
        lf.LogFileName = ok_etl;
        lf.ProcessTraceMode = PROCESS_TRACE_MODE_EVENT_RECORD;
        lf.EventRecordCallback = f19_etl_cb;
        ch = OpenTraceW(&lf);
        CHECK(ch != INVALID_PROCESSTRACE_HANDLE && ch != (TRACEHANDLE)(ULONG_PTR)-1, "#80 OpenTraceW valid .etl");
        if (ch != INVALID_PROCESSTRACE_HANDLE && ch != (TRACEHANDLE)(ULONG_PTR)-1) {
            ProcessTrace(&ch, 1, NULL, NULL);
            CloseTrace(ch);
        }
        CHECK(g_f19_etl_cnt == 1, "#80 ProcessTrace delivered 1 event (got=%d)", g_f19_etl_cnt);
    }
    DeleteFileW(ok_etl);
}

/* ================================================================== #62/#81 wim, msdelta, virtdisk */
typedef struct { const void *lpcStart; SIZE_T uSize; BOOL Editable; } F19_DIN;
typedef struct { void *lpStart; SIZE_T uSize; } F19_DOUT;
typedef struct { DWORD HashSize; BYTE HashValue[32]; } F19_DHASH;
typedef struct {
    int64_t FileTypeSet, FileType, Flags;
    SIZE_T TargetSize;
    FILETIME TargetFileTime;
    DWORD TargetHashAlgId;
    F19_DHASH TargetHash;
} F19_DHDR;

static void test_wim_msdelta_vhd(const WCHAR *tmp) {
    /* #62a WIMCreateFile */
    HMODULE hw = LoadLibraryA("wimgapi.dll");
    CHECK(hw != NULL, "#62 load wimgapi.dll");
    if (hw) {
        typedef HANDLE (WINAPI *cf_t)(const WCHAR *, DWORD, DWORD, DWORD, DWORD, DWORD *);
        typedef BOOL   (WINAPI *ch_t)(HANDLE);
        typedef BOOL   (WINAPI *stp_t)(HANDLE, const WCHAR *);
        typedef HANDLE (WINAPI *cap_t)(HANDLE, const WCHAR *, DWORD);
        typedef HANDLE (WINAPI *ld_t)(HANDLE, DWORD);
        cf_t pCF = (cf_t)(void *)GetProcAddress(hw, "WIMCreateFile");
        ch_t pCH = (ch_t)(void *)GetProcAddress(hw, "WIMCloseHandle");
        stp_t pSTP = (stp_t)(void *)GetProcAddress(hw, "WIMSetTemporaryPath");
        cap_t pCap = (cap_t)(void *)GetProcAddress(hw, "WIMCaptureImage");
        ld_t pLd = (ld_t)(void *)GetProcAddress(hw, "WIMLoadImage");
        if (pCF && pCH && pSTP && pCap && pLd) {
            WCHAR w_badm[MAX_PATH], w_trunc[MAX_PATH], w_min[MAX_PATH], w_ok[MAX_PATH], w_dir[MAX_PATH], w_f[MAX_PATH];
            _snwprintf(w_badm,  MAX_PATH, L"%ls\\f14_badm.wim",  tmp);
            _snwprintf(w_trunc, MAX_PATH, L"%ls\\f14_trunc.wim", tmp);
            _snwprintf(w_min,   MAX_PATH, L"%ls\\f14_min.wim",   tmp);
            _snwprintf(w_ok,    MAX_PATH, L"%ls\\f14_ok.wim",    tmp);
            _snwprintf(w_dir,   MAX_PATH, L"%ls\\f14_wsrc",      tmp);
            _snwprintf(w_f,     MAX_PATH, L"%ls\\a.txt",         w_dir);

            BYTE buf[256]; memset(buf, 0, sizeof(buf));
            memcpy(buf, "NOTAWIM!", 8);
            write_all_w(w_badm, buf, 256);
            SetLastError(0);
            CHECK(pCF(w_badm, GENERIC_READ, OPEN_EXISTING, 0, 0, NULL) == NULL && GetLastError() == 11u,
                  "#62 WIM bad magic -> 11 (gle=%lu)", (unsigned long)GetLastError());

            memset(buf, 0, sizeof(buf));
            memcpy(buf, "MSWIM\0\0\0", 8);
            wr32_le(buf + 8, 208); wr32_le(buf + 12, 0x00010D00u);
            wr16_le(buf + 40, 1); wr16_le(buf + 42, 1); wr32_le(buf + 44, 1);
            write_all_w(w_trunc, buf, 140);
            SetLastError(0);
            CHECK(pCF(w_trunc, GENERIC_READ, OPEN_EXISTING, 0, 0, NULL) == NULL && GetLastError() == 13u,
                  "#62 WIM truncated -> 13 (gle=%lu)", (unsigned long)GetLastError());

            write_all_w(w_min, buf, 256);
            SetLastError(0);
            CHECK(pCF(w_min, GENERIC_READ, OPEN_EXISTING, 0, 0, NULL) == NULL && GetLastError() == 13u,
                  "#62 WIM missing offset table/xml -> 13 (gle=%lu)", (unsigned long)GetLastError());

            CreateDirectoryW(w_dir, NULL);
            write_all_w(w_f, "hello", 5);
            HANDLE hw1 = pCF(w_ok, GENERIC_READ | GENERIC_WRITE, CREATE_ALWAYS, 0, 1, NULL);
            CHECK(hw1 != NULL, "#62 WIM create valid");
            if (hw1) {
                pSTP(hw1, tmp);
                HANDLE hi = pCap(hw1, w_dir, 0);
                CHECK(hi != NULL, "#62 WIMCaptureImage");
                if (hi) pCH(hi);
                pCH(hw1);
            }
            HANDLE hw2 = pCF(w_ok, GENERIC_READ, OPEN_EXISTING, 0, 0, NULL);
            CHECK(hw2 != NULL, "#62 WIM reopen valid (gle=%lu)", (unsigned long)GetLastError());
            if (hw2) {
                HANDLE hi = pLd(hw2, 1);
                CHECK(hi != NULL, "#62 WIMLoadImage(1)");
                if (hi) pCH(hi);
                pCH(hw2);
            }
            DeleteFileW(w_badm); DeleteFileW(w_trunc); DeleteFileW(w_min); DeleteFileW(w_ok);
            DeleteFileW(w_f); RemoveDirectoryW(w_dir);
        }
    }

    /* #81 msdelta!GetDeltaInfoB PA19 */
    HMODULE hm = LoadLibraryA("msdelta.dll");
    CHECK(hm != NULL, "#81 load msdelta.dll");
    if (hm) {
        typedef BOOL (WINAPI *gi_t)(F19_DIN, F19_DHDR *);
        typedef BOOL (WINAPI *cr_t)(int64_t, int64_t, int64_t, F19_DIN, F19_DIN, F19_DIN, F19_DIN, F19_DIN, const FILETIME *, DWORD, F19_DOUT *);
        typedef BOOL (WINAPI *ap_t)(int64_t, F19_DIN, F19_DIN, F19_DOUT *);
        typedef BOOL (WINAPI *df_t)(void *);
        gi_t pGI = (gi_t)(void *)GetProcAddress(hm, "GetDeltaInfoB");
        cr_t pCR = (cr_t)(void *)GetProcAddress(hm, "CreateDeltaB");
        ap_t pAP = (ap_t)(void *)GetProcAddress(hm, "ApplyDeltaB");
        df_t pDF = (df_t)(void *)GetProcAddress(hm, "DeltaFree");
        if (pGI && pCR && pAP && pDF) {
            static const uint8_t kPa19[36] = {
                'P','A','1','9', 0,0,1,0, 4,0,0,0, 1,0,0,0, 0,0,0,0, 0,0,0,0, 0,0,0,0, 16,0,0,0, 't','e','s','t'
            };
            F19_DHDR hdr;
            F19_DIN s20 = { kPa19, 20, FALSE }, s25 = { kPa19, 25, FALSE }, s30 = { kPa19, 30, FALSE };
            SetLastError(0);
            CHECK(!pGI(s20, &hdr) && GetLastError() == ERROR_INVALID_DATA, "#81 PA19 20B rejected (13)");
            SetLastError(0);
            CHECK(!pGI(s25, &hdr) && GetLastError() == ERROR_INVALID_DATA, "#81 PA19 25B rejected (13)");
            CHECK(pGI(s30, &hdr) == TRUE, "#81 PA19 30B accepted");

            static const char kS[] = "F19_SRC_001122334455";
            static const char kT[] = "F19_TGT_AABBCCDDEEFF";
            F19_DIN sin = { kS, sizeof(kS) - 1, FALSE }, tin = { kT, sizeof(kT) - 1, FALSE }, ein = { NULL, 0, FALSE };
            F19_DOUT dout = { NULL, 0 }, aout = { NULL, 0 };
            if (pCR(1, 0, 0, sin, tin, ein, ein, ein, NULL, 0x8003u, &dout) && dout.lpStart) {
                F19_DIN din = { dout.lpStart, dout.uSize, FALSE };
                CHECK(pGI(din, &hdr) && hdr.TargetSize == sizeof(kT) - 1, "#81 real PA30 GetDeltaInfoB");
                CHECK(pAP(0, sin, din, &aout) && aout.uSize == sizeof(kT) - 1 && memcmp(aout.lpStart, kT, aout.uSize) == 0,
                      "#81 real PA30 ApplyDeltaB");
                if (aout.lpStart) pDF(aout.lpStart);
                pDF(dout.lpStart);
            }
        }
    }

    /* #62b virtdisk!OpenVirtualDisk VHD footer checksum */
    HMODULE hv = LoadLibraryA("virtdisk.dll");
    CHECK(hv != NULL, "#62 load virtdisk.dll");
    if (hv) {
        typedef struct { ULONG DeviceId; GUID VendorId; } VST;
        typedef struct {
            DWORD Version;
            GUID UniqueId;
            ULONGLONG MaximumSize;
            ULONG BlockSizeInBytes;
            ULONG SectorSizeInBytes;
            PCWSTR ParentPath;
            PCWSTR SourcePath;
        } CVD1;
        typedef struct { DWORD Version; ULONGLONG VirtualSize; ULONGLONG PhysicalSize; ULONG BlockSize; ULONG SectorSize; } VDSZ;
        typedef DWORD (WINAPI *cvd_t)(VST *, PCWSTR, DWORD, void *, DWORD, ULONG, void *, void *, HANDLE *);
        typedef DWORD (WINAPI *ovd_t)(VST *, PCWSTR, DWORD, DWORD, void *, HANDLE *);
        typedef DWORD (WINAPI *inf_t)(HANDLE, ULONG *, void *, ULONG *);
        cvd_t pCreate = (cvd_t)(void *)GetProcAddress(hv, "CreateVirtualDisk");
        ovd_t pOpen   = (ovd_t)(void *)GetProcAddress(hv, "OpenVirtualDisk");
        inf_t pInfo   = (inf_t)(void *)GetProcAddress(hv, "GetVirtualDiskInformation");
        if (pCreate && pOpen && pInfo) {
            WCHAR bad_vhd[MAX_PATH], ok_vhd[MAX_PATH];
            _snwprintf(bad_vhd, MAX_PATH, L"%ls\\f14_bad.vhd", tmp);
            _snwprintf(ok_vhd,  MAX_PATH, L"%ls\\f14_ok.vhd",  tmp);
            BYTE vf[512]; memset(vf, 0, sizeof(vf));
            memcpy(vf, "conectix", 8);
            vf[11] = 2; vf[13] = 1; memset(vf + 16, 0xFF, 8); vf[45] = 0x20; vf[53] = 0x20; vf[63] = 2;
            /* Intentionally zero checksum at offset 64 */
            write_all_w(bad_vhd, vf, sizeof(vf));
            VST vst = { 2, {0} };
            HANDLE hvd = INVALID_HANDLE_VALUE;
            CHECK(pOpen(&vst, bad_vhd, 0, 0, NULL, &hvd) == 1392u && hvd == INVALID_HANDLE_VALUE,
                  "#62 OpenVirtualDisk rejects zero-checksum VHD (1392)");
            DeleteFileW(bad_vhd);

            CVD1 cvd; memset(&cvd, 0, sizeof(cvd));
            cvd.Version = 1; cvd.MaximumSize = 3ull * 1024ull * 1024ull; cvd.SectorSizeInBytes = 512;
            CHECK(pCreate(&vst, ok_vhd, 0, NULL, 0, 0, &cvd, NULL, &hvd) == 0 && hvd != INVALID_HANDLE_VALUE,
                  "#62 CreateVirtualDisk valid VHD");
            if (hvd != INVALID_HANDLE_VALUE && hvd != NULL) CloseHandle(hvd);
            hvd = INVALID_HANDLE_VALUE;
            CHECK(pOpen(&vst, ok_vhd, 0, 0, NULL, &hvd) == 0 && hvd != INVALID_HANDLE_VALUE,
                  "#62 OpenVirtualDisk valid VHD");
            if (hvd != INVALID_HANDLE_VALUE && hvd != NULL) {
                VDSZ sz; memset(&sz, 0, sizeof(sz)); sz.Version = 1; ULONG isz = sizeof(sz);
                CHECK(pInfo(hvd, &isz, &sz, NULL) == 0 && sz.VirtualSize == 3ull * 1024ull * 1024ull,
                      "#62 GetVirtualDiskInformation size=3MiB");
                CloseHandle(hvd);
            }
            DeleteFileW(ok_vhd);
        }
    }
}

int main(void) {
    WSADATA wd;
    WSAStartup(MAKEWORD(2, 2), &wd);
    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    WCHAR base[MAX_PATH], tmp[MAX_PATH];
    GetTempPathW(MAX_PATH, base);
    _snwprintf(tmp, MAX_PATH, L"%lsf14_f19_%lu", base, (unsigned long)GetCurrentProcessId());
    CreateDirectoryW(tmp, NULL);
    char tmp_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, tmp, -1, tmp_a, MAX_PATH, NULL, NULL);

    test_dnsapi();
    test_pdh(tmp);
    test_winspool();
    test_dbghelp(tmp_a);
    test_dbgeng();
    test_wevtapi_etw(tmp);
    test_wim_msdelta_vhd(tmp);

    RemoveDirectoryW(tmp);
    CoUninitialize();
    WSACleanup();

    if (g_fail) {
        printf("TEST_FUZZ_F14_F19_1440 FAILED (%d failed, %d passed)\n", g_fail, g_pass);
        return 1;
    }
    printf("TEST_FUZZ_F14_F19_1440 OK (%d checks)\n", g_pass);
    return 0;
}
