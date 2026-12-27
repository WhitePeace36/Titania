/*
 * Pass-1 Win11 26100 Wave F4 + Wave F5 tail Contract & Regression Tests:
 *   1. Bug #11 (src/httpapi.cpp): Http{Set,Update,Delete,Query}ServiceConfiguration
 *      unknown/out-of-range HTTP_SERVICE_CONFIG_ID -> ERROR_INVALID_PARAMETER (87),
 *      plus full UrlAclInfo & IPListenList round-trip lifecycle.
 *   2. Bug #12 (src/httpapi.cpp): HttpFindUrlGroupId NULL queue -> ERROR_INVALID_PARAMETER (87),
 *      closed/invalid non-NULL queue -> ERROR_INVALID_HANDLE (6), plus full v2 session/group/queue
 *      registration, lookup, removal, and closed-queue lifecycle.
 *   3. Bug #13a (src/ws2_32_ws1.cpp): WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) PORT/APC/EVENT/HWND
 *      silent cancel on WSALookupServiceEnd (WAIT_TIMEOUT / 0 APC calls, Overlapped completed),
 *      plus parameter/handle validation.
 *   4. Bug #13b (src/ws2_32_ws1.cpp): Tcpip4/6_WSH* & wshtcpip!WSH* reject NULL
 *      HelperDllSocketContext with WSAEINVAL (10022) without clobbering *lpCompleted, plus full
 *      WSHOpenSocket -> SO_CONTEXT/SO_REUSEADDR/FIONREAD/WSHJoinLeaf -> WSHNotify(CLOSE) lifecycle.
 *   5. Bug #7 (src/opengl.cpp): wglUseFontOutlinesW & wglUseFontOutlinesA invalid format &
 *      negative extrusion -> FALSE with ERROR_NOT_ENOUGH_MEMORY (8), plus full POLYGONS/LINES
 *      display-list & GLYPHMETRICSFLOAT round-trip.
 *   6. Bug #14 (src/ntdll_nls_ext.cpp): RtlReplaceSystemDirectoryInPath short/malformed
 *      UNICODE_STRING {3, 2, NULL} -> STATUS_SUCCESS (0) no-op, NULL Destination ->
 *      STATUS_INVALID_PARAMETER (0xC000000D), long+NULL Buffer -> STATUS_INVALID_PARAMETER,
 *      oversized matching buffer -> STATUS_BUFFER_TOO_SMALL, RO struct+buffer no-op, and
 *      System32 <-> SysWOW64 <-> SysArm32 round-trip.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <stdio.h>
#include <stdint.h>
#include <string.h>
#include <math.h>

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fails++; \
    } \
} while (0)

typedef LONG NTSTATUS;

typedef struct {
    USHORT Length;
    USHORT MaximumLength;
    PWSTR  Buffer;
} F4_UNICODE_STRING;

typedef struct { float x, y; } F4_POINTFLOAT;
typedef struct {
    float gmfBlackBoxX, gmfBlackBoxY;
    F4_POINTFLOAT gmfptGlyphOrigin;
    float gmfCellIncX, gmfCellIncY;
} F4_GLYPHMETRICSFLOAT;

static uint64_t fnv1a64(const void *data, size_t len)
{
    const uint8_t *p = (const uint8_t *)data;
    uint64_t h = 0xcbf29ce484222325ULL;
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)p[i];
        h *= 0x100000001b3ULL;
    }
    return h;
}

/* ---------------- 1 & 2. httpapi: ServiceConfiguration bad ConfigId + HttpFindUrlGroupId ---------------- */
static void test_httpapi_f4(void)
{
    HMODULE hh = LoadLibraryA("httpapi.dll");
    CHECK(hh != NULL, "LoadLibrary(httpapi.dll)");
    if (!hh) return;

    typedef ULONG (WINAPI *fn_UpdateCfg)(HANDLE, ULONG, void *, ULONG, void *);
    typedef ULONG (WINAPI *fn_FindUG)(const WCHAR *, HANDLE, HTTP_URL_GROUP_ID *);
    fn_UpdateCfg pUpdate = (fn_UpdateCfg)(void *)GetProcAddress(hh, "HttpUpdateServiceConfiguration");
    fn_FindUG    pFind   = (fn_FindUG)(void *)GetProcAddress(hh, "HttpFindUrlGroupId");
    CHECK(pUpdate != NULL && pFind != NULL, "HttpUpdateServiceConfiguration/HttpFindUrlGroupId exports");

    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR, "HttpInitialize");

    /* Bug #11: unknown / out-of-range ConfigId -> ERROR_INVALID_PARAMETER (87) across Set/Update/Delete/Query */
    static const ULONG kBadIds[3] = { (ULONG)HttpServiceConfigMax, 99u, 0xFFFFFFFFu };
    DWORD dummy = 0;
    BYTE qbuf[256];
    ULONG qret = 0;
    for (int i = 0; i < 3; i++) {
        ULONG id = kBadIds[i];
        ULONG rc_set = HttpSetServiceConfiguration(NULL, (HTTP_SERVICE_CONFIG_ID)id, &dummy, sizeof(dummy), NULL);
        ULONG rc_del = HttpDeleteServiceConfiguration(NULL, (HTTP_SERVICE_CONFIG_ID)id, &dummy, sizeof(dummy), NULL);
        ULONG rc_qry = HttpQueryServiceConfiguration(NULL, (HTTP_SERVICE_CONFIG_ID)id, &dummy, sizeof(dummy),
                                                     qbuf, sizeof(qbuf), &qret, NULL);
        CHECK(rc_set == ERROR_INVALID_PARAMETER, "HttpSetServiceConfiguration(id=%lu) rc=%lu",
              (unsigned long)id, (unsigned long)rc_set);
        CHECK(rc_del == ERROR_INVALID_PARAMETER, "HttpDeleteServiceConfiguration(id=%lu) rc=%lu",
              (unsigned long)id, (unsigned long)rc_del);
        CHECK(rc_qry == ERROR_INVALID_PARAMETER, "HttpQueryServiceConfiguration(id=%lu) rc=%lu",
              (unsigned long)id, (unsigned long)rc_qry);
        if (pUpdate) {
            ULONG rc_upd = pUpdate(NULL, id, &dummy, sizeof(dummy), NULL);
            CHECK(rc_upd == ERROR_INVALID_PARAMETER, "HttpUpdateServiceConfiguration(id=%lu) rc=%lu",
                  (unsigned long)id, (unsigned long)rc_upd);
        }
    }

    /* Positive end-to-end UrlAclInfo set -> dup -> query -> update -> delete -> missing */
    {
        WCHAR url[128];
        swprintf(url, 128, L"http://+:58440/fuzz_f4_%lu/", (unsigned long)GetCurrentProcessId());
        WCHAR sddl1[] = L"D:(A;;GX;;;WD)";
        WCHAR sddl2[] = L"D:(A;;GA;;;WD)";
        HTTP_SERVICE_CONFIG_URLACL_SET set = { { url }, { sddl1 } };
        HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof(set), NULL);
        CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof(set), NULL) == NO_ERROR,
              "UrlAcl Set");
        CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof(set), NULL) == ERROR_ALREADY_EXISTS,
              "UrlAcl Set duplicate");

        HTTP_SERVICE_CONFIG_URLACL_QUERY q = { 0 };
        q.QueryDesc = HttpServiceConfigQueryExact;
        q.KeyDesc.pUrlPrefix = url;
        BYTE abuf[1024];
        ULONG aret = 0;
        CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &q, sizeof(q),
                                            abuf, sizeof(abuf), &aret, NULL) == NO_ERROR,
              "UrlAcl QueryExact");
        HTTP_SERVICE_CONFIG_URLACL_SET *out = (HTTP_SERVICE_CONFIG_URLACL_SET *)abuf;
        CHECK(out->ParamDesc.pStringSecurityDescriptor &&
              wcscmp(out->ParamDesc.pStringSecurityDescriptor, sddl1) == 0,
              "UrlAcl QueryExact SDDL1");

        if (pUpdate) {
            set.ParamDesc.pStringSecurityDescriptor = sddl2;
            CHECK(pUpdate(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof(set), NULL) == NO_ERROR, "UrlAcl Update");
            CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &q, sizeof(q),
                                                abuf, sizeof(abuf), &aret, NULL) == NO_ERROR,
                  "UrlAcl QueryExact after Update");
            CHECK(out->ParamDesc.pStringSecurityDescriptor &&
                  wcscmp(out->ParamDesc.pStringSecurityDescriptor, sddl2) == 0,
                  "UrlAcl QueryExact SDDL2");
        }
        CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof(set), NULL) == NO_ERROR,
              "UrlAcl Delete");
        CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof(set), NULL) == ERROR_FILE_NOT_FOUND,
              "UrlAcl Delete missing");
    }

    /* Positive IPListenList set -> query -> delete */
    {
        struct sockaddr_in sa = { 0 };
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        HTTP_SERVICE_CONFIG_IP_LISTEN_PARAM ipl = { sizeof(sa), (PSOCKADDR)&sa };
        HttpDeleteServiceConfiguration(NULL, HttpServiceConfigIPListenList, &ipl, sizeof(ipl), NULL);
        CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigIPListenList, &ipl, sizeof(ipl), NULL) == NO_ERROR,
              "IPListenList Set");
        BYTE ibuf[512];
        ULONG iret = 0;
        CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigIPListenList, NULL, 0,
                                            ibuf, sizeof(ibuf), &iret, NULL) == NO_ERROR &&
              ((HTTP_SERVICE_CONFIG_IP_LISTEN_QUERY *)ibuf)->AddrCount >= 1,
              "IPListenList Query");
        CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigIPListenList, &ipl, sizeof(ipl), NULL) == NO_ERROR,
              "IPListenList Delete");
    }

    /* Bug #12: HttpFindUrlGroupId NULL queue -> ERROR_INVALID_PARAMETER (87), closed non-NULL queue -> 6 */
    if (pFind) {
        HTTP_URL_GROUP_ID fgid = 0x12345678ULL;
        CHECK(pFind(NULL, NULL, &fgid) == ERROR_INVALID_PARAMETER && fgid == 0, "HttpFindUrlGroupId NULL url+queue");
        CHECK(pFind(L"http://127.0.0.1:80/", NULL, NULL) == ERROR_INVALID_PARAMETER, "HttpFindUrlGroupId NULL out");
        fgid = 0x12345678ULL;
        CHECK(pFind(L"http://127.0.0.1:65432/x/", NULL, &fgid) == ERROR_INVALID_PARAMETER && fgid == 0,
              "HttpFindUrlGroupId NULL queue -> 87");
        fgid = 0x12345678ULL;
        CHECK(pFind(L"http://127.0.0.1:65432/x/", (HANDLE)(uintptr_t)0xDEADu, &fgid) == ERROR_INVALID_HANDLE && fgid == 0,
              "HttpFindUrlGroupId bogus non-NULL queue -> 6");

        /* End-to-end v2 server session -> URL group -> queue -> AddUrl -> FindUrlGroupId -> RemoveUrl -> CloseQueue */
        HTTP_SERVER_SESSION_ID sid = 0;
        HTTP_URL_GROUP_ID gid = 0;
        HANDLE hq = NULL;
        CHECK(HttpCreateServerSession(v2, &sid, 0) == NO_ERROR, "HttpCreateServerSession");
        CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR, "HttpCreateUrlGroup");
        CHECK(HttpCreateRequestQueue(v2, NULL, NULL, 0, &hq) == NO_ERROR && hq != NULL, "HttpCreateRequestQueue");
        if (sid && gid && hq) {
            HTTP_BINDING_INFO bi = { { 1 }, hq };
            CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof(bi)) == NO_ERROR,
                  "HttpSetUrlGroupProperty bind");
            WCHAR url_w[128];
            WORD port = 0;
            for (WORD p = 51440; p < 51540; p++) {
                swprintf(url_w, 128, L"http://127.0.0.1:%u/f4/", (unsigned)p);
                if (HttpAddUrlToUrlGroup(gid, url_w, 0xF4ULL, 0) == NO_ERROR) { port = p; break; }
            }
            CHECK(port != 0, "HttpAddUrlToUrlGroup ephemeral port");
            if (port) {
                fgid = 0;
                CHECK(pFind(url_w, hq, &fgid) == NO_ERROR && fgid == gid,
                      "HttpFindUrlGroupId found gid=%llu want=%llu", (unsigned long long)fgid, (unsigned long long)gid);
                WCHAR miss_w[128];
                swprintf(miss_w, 128, L"http://127.0.0.1:%u/missing/", (unsigned)port);
                fgid = 0x99ULL;
                CHECK(pFind(miss_w, hq, &fgid) == ERROR_FILE_NOT_FOUND && fgid == 0,
                      "HttpFindUrlGroupId missing URL -> 2");
                CHECK(HttpRemoveUrlFromUrlGroup(gid, url_w, 0) == NO_ERROR, "HttpRemoveUrlFromUrlGroup");
                CHECK(pFind(url_w, hq, &fgid) == ERROR_FILE_NOT_FOUND, "HttpFindUrlGroupId after remove -> 2");
            }
            CHECK(HttpCloseRequestQueue(hq) == NO_ERROR, "HttpCloseRequestQueue");
            if (port) {
                fgid = 0x55ULL;
                CHECK(pFind(url_w, hq, &fgid) == ERROR_INVALID_HANDLE && fgid == 0,
                      "HttpFindUrlGroupId closed queue -> 6");
            }
            HttpCloseUrlGroup(gid);
            HttpCloseServerSession(sid);
        }
    }

    CHECK(HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR, "HttpTerminate");
    FreeLibrary(hh);
}

/* ---------------- 3 & 4. ws2_32_ws1: WSANSPIoctl cancel + Tcpip4/6_WSH* & wshtcpip!WSH* ---------------- */
static volatile LONG g_f4_apc_calls = 0;
static volatile DWORD g_f4_apc_err = 0;
static void CALLBACK f4_nsp_apc(DWORD err, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
{
    (void)bytes; (void)ov; (void)flags;
    g_f4_apc_err = err;
    InterlockedIncrement(&g_f4_apc_calls);
}

typedef int (WINAPI *f4_wsh_open_t)(int *, int *, int *, F4_UNICODE_STRING *, void **, DWORD *);
typedef int (WINAPI *f4_wsh_notify_t)(void *, SOCKET, HANDLE, HANDLE, DWORD);
typedef int (WINAPI *f4_wsh_get_t)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int *);
typedef int (WINAPI *f4_wsh_set_t)(void *, SOCKET, HANDLE, HANDLE, int, int, char *, int);
typedef int (WINAPI *f4_wsh_ioc_t)(void *, SOCKET, HANDLE, HANDLE, DWORD, void *, DWORD, void *, DWORD, DWORD *, WSAOVERLAPPED *, void *, int *);
typedef int (WINAPI *f4_wsh_jl_t)(void *, SOCKET, HANDLE, HANDLE, void *, SOCKET, void *, DWORD, void *, void *, void *, void *, DWORD);

static void exercise_wsh_family(const char *tag, int af, f4_wsh_open_t pOpen, f4_wsh_notify_t pNot,
                                f4_wsh_get_t pGet, f4_wsh_set_t pSet, f4_wsh_ioc_t pIoc, f4_wsh_jl_t pJl)
{
    CHECK(pOpen && pNot && pGet && pSet && pIoc && pJl, "%s exports present", tag);
    if (!pOpen || !pNot || !pGet || !pSet || !pIoc || !pJl) return;

    SOCKET s = socket(af, SOCK_DGRAM, IPPROTO_UDP);
    CHECK(s != INVALID_SOCKET, "%s socket()", tag);
    if (s == INVALID_SOCKET) return;

    int on = 1, got = 0, glen = (int)sizeof(got);
    u_long avail = 0xDEADBEEFu;
    DWORD retb = 0;
    int comp = 0;
    struct sockaddr_storage mc;
    memset(&mc, 0, sizeof(mc));
    DWORD mc_len = 0;
    if (af == AF_INET) {
        struct sockaddr_in *m4 = (struct sockaddr_in *)&mc;
        m4->sin_family = AF_INET;
        m4->sin_addr.s_addr = inet_addr("239.255.1.1");
        m4->sin_port = htons(5000);
        mc_len = (DWORD)sizeof(*m4);
    } else {
        struct sockaddr_in6 *m6 = (struct sockaddr_in6 *)&mc;
        m6->sin6_family = AF_INET6;
        m6->sin6_addr.s6_addr[0] = 0xFF;
        m6->sin6_addr.s6_addr[1] = 0x02;
        m6->sin6_addr.s6_addr[15] = 0x01;
        m6->sin6_port = htons(5000);
        mc_len = (DWORD)sizeof(*m6);
    }

    /* Bug #13b: NULL HelperDllSocketContext -> WSAEINVAL (10022), no side effects on *comp / *avail / *got */
    CHECK(pSet(NULL, s, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, (int)sizeof(on)) == WSAEINVAL,
          "%s Set(NULL ctx) -> WSAEINVAL", tag);
    CHECK(pGet(NULL, s, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen) == WSAEINVAL && got == 0,
          "%s Get(NULL ctx) -> WSAEINVAL", tag);
    CHECK(pIoc(NULL, s, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof(avail), &retb, NULL, NULL, &comp) == WSAEINVAL &&
          avail == 0xDEADBEEFu && comp == 0,
          "%s Ioctl(NULL ctx) -> WSAEINVAL av=0x%lx comp=%d", tag, (unsigned long)avail, comp);
    CHECK(pJl(NULL, s, NULL, NULL, NULL, INVALID_SOCKET, &mc, mc_len, NULL, NULL, NULL, NULL, 1) == WSAEINVAL,
          "%s JoinLeaf(NULL ctx) -> WSAEINVAL", tag);
    CHECK(pNot(NULL, s, NULL, NULL, 0x80u) == WSAEINVAL, "%s Notify(NULL ctx) -> WSAEINVAL", tag);

    /* Positive end-to-end lifecycle with valid WSHOpenSocket context */
    int qaf = af, qty = SOCK_DGRAM, qpr = IPPROTO_UDP;
    F4_UNICODE_STRING dev = { 0, 0, NULL };
    void *ctx = NULL;
    DWORD evs = 0xFFFFFFFFu;
    CHECK(pOpen(&qaf, &qty, &qpr, &dev, &ctx, &evs) == 0 && ctx != NULL && dev.Length > 0 && dev.Buffer != NULL,
          "%s WSHOpenSocket", tag);
    if (ctx) {
        int triple[3] = { 0, 0, 0 };
        int tlen = (int)sizeof(triple);
        CHECK(pGet(ctx, s, NULL, NULL, SOL_SOCKET, 0x700B /* SO_CONTEXT */, (char *)triple, &tlen) == 0 &&
              tlen == 12 && triple[0] == af && triple[1] == SOCK_DGRAM && triple[2] == IPPROTO_UDP,
              "%s SO_CONTEXT read (%d,%d,%d)", tag, triple[0], triple[1], triple[2]);

        CHECK(pSet(ctx, s, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&on, (int)sizeof(on)) == 0,
              "%s Set(SO_REUSEADDR)", tag);
        got = 0; glen = (int)sizeof(got);
        CHECK(pGet(ctx, s, NULL, NULL, SOL_SOCKET, SO_REUSEADDR, (char *)&got, &glen) == 0 && got != 0,
              "%s Get(SO_REUSEADDR) got=%d", tag, got);

        avail = 0xDEADBEEFu; retb = 0; comp = 0;
        CHECK(pIoc(ctx, s, NULL, NULL, FIONREAD, NULL, 0, &avail, sizeof(avail), &retb, NULL, NULL, &comp) == 0 &&
              avail == 0 && comp == 1,
              "%s Ioctl(FIONREAD) av=%lu comp=%d", tag, (unsigned long)avail, comp);

        CHECK(pJl(ctx, s, NULL, NULL, NULL, INVALID_SOCKET, &mc, mc_len, NULL, NULL, NULL, NULL, 1) == 0,
              "%s JoinLeaf(multicast)", tag);
        CHECK(pNot(ctx, s, NULL, NULL, 0x80u /* WSH_NOTIFY_CLOSE */) == 0, "%s Notify(CLOSE)", tag);
    }

    closesocket(s);
}

static void test_ws2_ws1_f4(void)
{
    WSADATA wd;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wd) == 0, "WSAStartup");

    WSAQUERYSETW qs;
    memset(&qs, 0, sizeof(qs));
    qs.dwSize = sizeof(qs);
    qs.dwNameSpace = NS_NLA;

    /* Bug #13a: WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) PORT cancel is silent on Win11 26100 */
    {
        HANDLE lh = NULL;
        CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh != NULL, "NLA begin PORT");
        HANDLE iocp = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 1);
        CHECK(iocp != NULL, "CreateIoCompletionPort");
        if (lh && iocp) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            WSACOMPLETION comp;
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_PORT;
            comp.Parameters.Port.lpOverlapped = &ov;
            comp.Parameters.Port.hPort = iocp;
            comp.Parameters.Port.Key = 0x55AAu;
            DWORD retb = 0;
            int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp);
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSANSPIoctl(PORT) r=%d err=%d", r, WSAGetLastError());
            CHECK(WSALookupServiceEnd(lh) == 0, "WSALookupServiceEnd(PORT)");
            CHECK(HasOverlappedIoCompleted(&ov), "PORT ov marked completed on cancel");
            DWORD bytes = 0; ULONG_PTR key = 0; LPOVERLAPPED pov = NULL;
            BOOL gq = GetQueuedCompletionStatus(iocp, &bytes, &key, &pov, 60);
            DWORD err = GetLastError();
            CHECK(!gq && err == WAIT_TIMEOUT && key == 0 && pov == NULL,
                  "PORT silent cancel gq=%d err=%lu key=%Ix pov=%p", gq, (unsigned long)err, (size_t)key, pov);
        }
        if (iocp) CloseHandle(iocp);
    }

    /* Bug #13a: WSANSPIoctl(SIO_NSP_NOTIFY_CHANGE) APC cancel is silent on Win11 26100 */
    {
        HANDLE lh = NULL;
        CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh != NULL, "NLA begin APC");
        if (lh) {
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            WSACOMPLETION comp;
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_APC;
            comp.Parameters.Apc.lpOverlapped = &ov;
            comp.Parameters.Apc.lpfnCompletionProc = f4_nsp_apc;
            DWORD retb = 0;
            g_f4_apc_calls = 0;
            g_f4_apc_err = 0;
            int r = WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp);
            CHECK(r == SOCKET_ERROR && WSAGetLastError() == WSA_IO_PENDING, "WSANSPIoctl(APC) r=%d err=%d", r, WSAGetLastError());
            CHECK(WSALookupServiceEnd(lh) == 0, "WSALookupServiceEnd(APC)");
            CHECK(HasOverlappedIoCompleted(&ov), "APC ov marked completed on cancel");
            SleepEx(40, TRUE);
            CHECK(g_f4_apc_calls == 0 && g_f4_apc_err == 0,
                  "APC silent cancel calls=%ld err=%lu", (long)g_f4_apc_calls, (unsigned long)g_f4_apc_err);
        }
    }

    /* EVENT & HWND + validation errors */
    {
        HANDLE lh = NULL;
        CHECK(WSALookupServiceBeginW(&qs, LUP_RETURN_NAME, &lh) == 0 && lh != NULL, "NLA begin EVENT/err");
        if (lh) {
            DWORD retb = 0;
            WSACOMPLETION comp;
            memset(&comp, 0, sizeof(comp));
            comp.Type = (WSACOMPLETIONTYPE)99;
            CHECK(WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEOPNOTSUPP, "WSANSPIoctl bad comp.Type -> WSAEOPNOTSUPP");
            CHECK(WSANSPIoctl(lh, 0x12345678u, NULL, 0, NULL, 0, &retb, &comp) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEOPNOTSUPP, "WSANSPIoctl bad ioctl code -> WSAEOPNOTSUPP");
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_PORT;
            CHECK(WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEINVAL, "WSANSPIoctl PORT NULL ov -> WSAEINVAL");
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_APC;
            CHECK(WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp) == SOCKET_ERROR &&
                  WSAGetLastError() == WSAEINVAL, "WSANSPIoctl APC NULL ov/cb -> WSAEINVAL");

            HANDLE ev = CreateEventW(NULL, TRUE, FALSE, NULL);
            WSAOVERLAPPED ov;
            memset(&ov, 0, sizeof(ov));
            ov.hEvent = ev;
            memset(&comp, 0, sizeof(comp));
            comp.Type = NSP_NOTIFY_EVENT;
            comp.Parameters.Event.lpOverlapped = &ov;
            CHECK(WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, &comp) == SOCKET_ERROR &&
                  WSAGetLastError() == WSA_IO_PENDING, "WSANSPIoctl(EVENT) -> WSA_IO_PENDING");
            CHECK(WSALookupServiceEnd(lh) == 0, "WSALookupServiceEnd(EVENT)");
            CloseHandle(ev);
        }
        /* Closed handle rejected */
        DWORD retb = 0;
        CHECK(WSANSPIoctl(lh, 0x88000019u, NULL, 0, NULL, 0, &retb, NULL) == SOCKET_ERROR &&
              WSAGetLastError() == WSA_INVALID_HANDLE, "WSANSPIoctl closed handle -> WSA_INVALID_HANDLE");
    }

    /* Bug #13b: mswsock!Tcpip4_WSH*, mswsock!Tcpip6_WSH*, and wshtcpip!WSH* */
    HMODULE msw = LoadLibraryA("mswsock.dll");
    CHECK(msw != NULL, "LoadLibrary(mswsock.dll)");
    if (msw) {
        exercise_wsh_family("Tcpip4", AF_INET,
            (f4_wsh_open_t)(void *)GetProcAddress(msw, "Tcpip4_WSHOpenSocket"),
            (f4_wsh_notify_t)(void *)GetProcAddress(msw, "Tcpip4_WSHNotify"),
            (f4_wsh_get_t)(void *)GetProcAddress(msw, "Tcpip4_WSHGetSocketInformation"),
            (f4_wsh_set_t)(void *)GetProcAddress(msw, "Tcpip4_WSHSetSocketInformation"),
            (f4_wsh_ioc_t)(void *)GetProcAddress(msw, "Tcpip4_WSHIoctl"),
            (f4_wsh_jl_t)(void *)GetProcAddress(msw, "Tcpip4_WSHJoinLeaf"));
        exercise_wsh_family("Tcpip6", AF_INET6,
            (f4_wsh_open_t)(void *)GetProcAddress(msw, "Tcpip6_WSHOpenSocket"),
            (f4_wsh_notify_t)(void *)GetProcAddress(msw, "Tcpip6_WSHNotify"),
            (f4_wsh_get_t)(void *)GetProcAddress(msw, "Tcpip6_WSHGetSocketInformation"),
            (f4_wsh_set_t)(void *)GetProcAddress(msw, "Tcpip6_WSHSetSocketInformation"),
            (f4_wsh_ioc_t)(void *)GetProcAddress(msw, "Tcpip6_WSHIoctl"),
            (f4_wsh_jl_t)(void *)GetProcAddress(msw, "Tcpip6_WSHJoinLeaf"));
        FreeLibrary(msw);
    }

    HMODULE wsh = LoadLibraryA("wshtcpip.dll");
    CHECK(wsh != NULL, "LoadLibrary(wshtcpip.dll)");
    if (wsh) {
        exercise_wsh_family("wshtcpip", AF_INET,
            (f4_wsh_open_t)(void *)GetProcAddress(wsh, "WSHOpenSocket"),
            (f4_wsh_notify_t)(void *)GetProcAddress(wsh, "WSHNotify"),
            (f4_wsh_get_t)(void *)GetProcAddress(wsh, "WSHGetSocketInformation"),
            (f4_wsh_set_t)(void *)GetProcAddress(wsh, "WSHSetSocketInformation"),
            (f4_wsh_ioc_t)(void *)GetProcAddress(wsh, "WSHIoctl"),
            (f4_wsh_jl_t)(void *)GetProcAddress(wsh, "WSHJoinLeaf"));
        FreeLibrary(wsh);
    }

    WSACleanup();
}

/* ---------------- 5. opengl: wglUseFontOutlinesW & A ERROR_NOT_ENOUGH_MEMORY (8) ---------------- */
static void test_opengl_font_outlines_f4(void)
{
    HMODULE hgl = LoadLibraryA("opengl32.dll");
    CHECK(hgl != NULL, "LoadLibrary(opengl32.dll)");
    if (!hgl) return;

    typedef HGLRC (WINAPI *fn_CC)(HDC);
    typedef BOOL  (WINAPI *fn_DC)(HGLRC);
    typedef BOOL  (WINAPI *fn_MC)(HDC, HGLRC);
    typedef BOOL  (WINAPI *fn_OutW)(HDC, DWORD, DWORD, DWORD, float, float, int, F4_GLYPHMETRICSFLOAT *);
    typedef BOOL  (WINAPI *fn_OutA)(HDC, DWORD, DWORD, DWORD, float, float, int, F4_GLYPHMETRICSFLOAT *);
    typedef UINT  (WINAPI *fn_GL)(int);
    typedef void  (WINAPI *fn_DL)(UINT, int);
    typedef BYTE  (WINAPI *fn_IL)(UINT);
    typedef void  (WINAPI *fn_CL)(UINT);
    typedef UINT  (WINAPI *fn_GE)(void);

    fn_CC   pCC   = (fn_CC)(void *)GetProcAddress(hgl, "wglCreateContext");
    fn_DC   pDC   = (fn_DC)(void *)GetProcAddress(hgl, "wglDeleteContext");
    fn_MC   pMC   = (fn_MC)(void *)GetProcAddress(hgl, "wglMakeCurrent");
    fn_OutW pOutW = (fn_OutW)(void *)GetProcAddress(hgl, "wglUseFontOutlinesW");
    fn_OutA pOutA = (fn_OutA)(void *)GetProcAddress(hgl, "wglUseFontOutlinesA");
    fn_GL   pGL   = (fn_GL)(void *)GetProcAddress(hgl, "glGenLists");
    fn_DL   pDL   = (fn_DL)(void *)GetProcAddress(hgl, "glDeleteLists");
    fn_IL   pIL   = (fn_IL)(void *)GetProcAddress(hgl, "glIsList");
    fn_CL   pCL   = (fn_CL)(void *)GetProcAddress(hgl, "glCallList");
    fn_GE   pGE   = (fn_GE)(void *)GetProcAddress(hgl, "glGetError");
    CHECK(pCC && pDC && pMC && pOutW && pOutA && pGL && pDL && pIL && pCL && pGE, "opengl32 exports");
    if (!pCC || !pDC || !pMC || !pOutW || !pOutA || !pGL || !pDL || !pIL || !pCL || !pGE) {
        FreeLibrary(hgl);
        return;
    }

    HWND hw = CreateWindowExA(0, "STATIC", "f4gl", WS_POPUP, 0, 0, 64, 64, NULL, NULL, GetModuleHandleA(NULL), NULL);
    CHECK(hw != NULL, "CreateWindowExA for GL");
    if (hw) {
        HDC hdc = GetDC(hw);
        PIXELFORMATDESCRIPTOR pfd;
        memset(&pfd, 0, sizeof(pfd));
        pfd.nSize = sizeof(pfd);
        pfd.nVersion = 1;
        pfd.dwFlags = PFD_DRAW_TO_WINDOW | PFD_SUPPORT_OPENGL | PFD_DOUBLEBUFFER;
        pfd.iPixelType = PFD_TYPE_RGBA;
        pfd.cColorBits = 32;
        pfd.cDepthBits = 24;
        int pf = ChoosePixelFormat(hdc, &pfd);
        CHECK(pf > 0 && SetPixelFormat(hdc, pf, &pfd), "SetPixelFormat");
        HGLRC rc = pCC(hdc);
        CHECK(rc != NULL && pMC(hdc, rc), "wglCreateContext + wglMakeCurrent");
        if (rc && pMC(hdc, rc)) {
            LOGFONTW lf;
            memset(&lf, 0, sizeof(lf));
            lf.lfHeight = -24;
            lf.lfWeight = FW_NORMAL;
            wcscpy(lf.lfFaceName, L"Arial");
            HFONT hf = CreateFontIndirectW(&lf);
            HGDIOBJ oldf = hf ? SelectObject(hdc, hf) : NULL;
            UINT base = pGL(12);
            CHECK(base != 0, "glGenLists(12)");

            F4_GLYPHMETRICSFLOAT gmf[2];
            memset(gmf, 0, sizeof(gmf));

            /* Bug #7: invalid format (99, -1) & negative extrusion (-1.0f, -0.001f) -> ERROR_NOT_ENOUGH_MEMORY (8) on W and A */
            SetLastError(0x55AA1234u);
            CHECK(!pOutW(NULL, 'A', 1, base, 0.0f, 0.0f, 1, gmf) && GetLastError() == ERROR_INVALID_HANDLE,
                  "wglUseFontOutlinesW(NULL) gle=%lu", (unsigned long)GetLastError());
            SetLastError(0x55AA1234u);
            CHECK(!pOutA(NULL, 'A', 1, base, 0.0f, 0.0f, 1, gmf) && GetLastError() == ERROR_INVALID_HANDLE,
                  "wglUseFontOutlinesA(NULL) gle=%lu", (unsigned long)GetLastError());

            SetLastError(0x55AA1234u);
            CHECK(!pOutW(hdc, 'A', 1, base, 0.0f, 0.0f, 99, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "wglUseFontOutlinesW(fmt=99) gle=%lu", (unsigned long)GetLastError());
            SetLastError(0x55AA1234u);
            CHECK(!pOutA(hdc, 'A', 1, base, 0.0f, 0.0f, 99, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "wglUseFontOutlinesA(fmt=99) gle=%lu", (unsigned long)GetLastError());
            SetLastError(0x55AA1234u);
            CHECK(!pOutW(hdc, 'A', 1, base, 0.0f, 0.0f, -1, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "wglUseFontOutlinesW(fmt=-1) gle=%lu", (unsigned long)GetLastError());

            SetLastError(0x55AA1234u);
            CHECK(!pOutW(hdc, 'A', 1, base, 0.0f, -1.0f, 1, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "wglUseFontOutlinesW(ext=-1.0) gle=%lu", (unsigned long)GetLastError());
            SetLastError(0x55AA1234u);
            CHECK(!pOutA(hdc, 'A', 1, base, 0.0f, -1.0f, 1, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "wglUseFontOutlinesA(ext=-1.0) gle=%lu", (unsigned long)GetLastError());
            SetLastError(0x55AA1234u);
            CHECK(!pOutA(hdc, 'A', 1, base, 0.0f, -0.001f, 0, gmf) && GetLastError() == ERROR_NOT_ENOUGH_MEMORY,
                  "wglUseFontOutlinesA(ext=-0.001) gle=%lu", (unsigned long)GetLastError());

            /* Positive round-trip: W POLYGONS + extrusion + hole glyph 'O', A LINES, count=0 */
            CHECK(pOutW(hdc, 'A', 2, base, 0.01f, 0.1f, 1, gmf) &&
                  gmf[0].gmfCellIncX > 0.0f && gmf[0].gmfBlackBoxX > 0.0f && gmf[0].gmfBlackBoxY > 0.0f,
                  "wglUseFontOutlinesW POLYGONS");
            CHECK(pIL(base) != 0 && pIL(base + 1) != 0, "glIsList POLYGONS");
            while (pGE() != 0) {}
            pCL(base);
            CHECK(pGE() == 0, "glCallList POLYGONS");
            CHECK(pOutA(hdc, 'O', 1, base + 4, 0.01f, 0.05f, 0, NULL) && pIL(base + 4) != 0,
                  "wglUseFontOutlinesA LINES 'O'");
            CHECK(pOutW(hdc, 'A', 0, base + 5, 0.0f, 0.0f, 1, NULL), "wglUseFontOutlinesW count=0");

            pDL(base, 12);
            if (oldf) SelectObject(hdc, oldf);
            if (hf) DeleteObject(hf);
            pMC(NULL, NULL);
        }
        if (rc) pDC(rc);
        ReleaseDC(hw, hdc);
        DestroyWindow(hw);
    }
    FreeLibrary(hgl);
}

/* ---------------- 6. ntdll: RtlReplaceSystemDirectoryInPath malformed UNICODE_STRING ---------------- */
static void test_rtl_replace_sysdir_f4(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    typedef NTSTATUS (WINAPI *fn_Rep)(F4_UNICODE_STRING *, USHORT, USHORT, ULONG);
    fn_Rep pRep = (fn_Rep)(void *)GetProcAddress(nt, "RtlReplaceSystemDirectoryInPath");
    CHECK(pRep != NULL, "RtlReplaceSystemDirectoryInPath lookup");
    if (!pRep) return;

    /* Bug #14: short/malformed UNICODE_STRINGs -> STATUS_SUCCESS (0) no-op */
    F4_UNICODE_STRING bad1 = { 3, 2, NULL };
    CHECK(pRep(&bad1, 0x014Cu, 0x8664u, 0) == 0 && bad1.Length == 3 && bad1.MaximumLength == 2 && bad1.Buffer == NULL,
          "RtlReplaceSystemDirectoryInPath {3,2,NULL} -> 0");
    F4_UNICODE_STRING bad2 = { 1, 0, NULL };
    CHECK(pRep(&bad2, 0x014Cu, 0x8664u, 0) == 0, "RtlReplaceSystemDirectoryInPath {1,0,NULL} -> 0");
    F4_UNICODE_STRING bad3 = { 0, 0, NULL };
    CHECK(pRep(&bad3, 0x014Cu, 0x8664u, 0) == 0, "RtlReplaceSystemDirectoryInPath {0,0,NULL} -> 0");
    F4_UNICODE_STRING bad4 = { 19, 10, NULL };
    CHECK(pRep(&bad4, 0x014Cu, 0x8664u, 0) == 0, "RtlReplaceSystemDirectoryInPath {19,10,NULL} -> 0");

    /* Safe guards: NULL Destination & long+NULL Buffer must NEVER AV */
    CHECK(pRep(NULL, 0x014Cu, 0x8664u, 0) == (NTSTATUS)0xC000000Du, "NULL Destination -> STATUS_INVALID_PARAMETER");
    F4_UNICODE_STRING long_null = { 64, 64, NULL };
    CHECK(pRep(&long_null, 0x014Cu, 0x8664u, 0) == (NTSTATUS)0xC000000Du,
          "long+NULL Buffer -> STATUS_INVALID_PARAMETER");

    /* Matching path with MaximumLength too small -> STATUS_BUFFER_TOO_SMALL (0xC0000023), buffer untouched */
    WCHAR small_buf[64];
    wcscpy(small_buf, L"C:\\Windows\\SysWOW64\\kernel32.dll");
    F4_UNICODE_STRING small_us = { (USHORT)(wcslen(small_buf) * 2u), 32, small_buf };
    CHECK(pRep(&small_us, 0x014Cu, 0x8664u, 0) == (NTSTATUS)0xC0000023u &&
          wcscmp(small_buf, L"C:\\Windows\\SysWOW64\\kernel32.dll") == 0,
          "matching path MaximumLength < new_bytes -> STATUS_BUFFER_TOO_SMALL");

    /* Read-only UNICODE_STRING struct + read-only Buffer on no-op must not AV */
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (ro) {
        F4_UNICODE_STRING *ro_us = (F4_UNICODE_STRING *)ro;
        WCHAR *ro_str = (WCHAR *)(ro + 64);
        wcscpy(ro_str, L"C:\\Windows\\System32\\ntdll.dll");
        ro_us->Buffer = ro_str;
        ro_us->Length = (USHORT)(wcslen(ro_str) * 2u);
        ro_us->MaximumLength = (USHORT)((wcslen(ro_str) + 1u) * 2u);
        DWORD oldP = 0;
        VirtualProtect(ro, 4096, PAGE_READONLY, &oldP);
        CHECK(pRep(ro_us, 0x014Cu, 0x8664u, 0) == 0, "RO struct+buffer unmatched no-op");
        VirtualFree(ro, 0, MEM_RELEASE);
    }

    /* Full positive round-trip + exact Win11 26100 FNV-1a hashes */
    WCHAR buf[128];
    memset(buf, 0, sizeof(buf));
    wcscpy(buf, L"C:\\Windows\\SysWOW64\\kernel32.dll");
    F4_UNICODE_STRING us = { (USHORT)(wcslen(buf) * 2u), (USHORT)sizeof(buf), buf };
    CHECK(pRep(&us, 0x014Cu, 0x8664u, 0) == 0 &&
          wcscmp(buf, L"C:\\Windows\\System32\\kernel32.dll") == 0 &&
          fnv1a64(buf, us.Length) == 0x5293f24b7e92bb8bULL,
          "SysWOW64 -> System32 Win11 hash");
    CHECK(pRep(&us, 0x8664u, 0x014Cu, 0) == 0 &&
          wcscmp(buf, L"C:\\Windows\\SysWOW64\\kernel32.dll") == 0 &&
          fnv1a64(buf, us.Length) == 0x571b215bdc866e83ULL,
          "System32 -> SysWOW64 Win11 hash");
    CHECK(pRep(&us, 0x014Cu, 0x01C4u, 0) == 0 &&
          wcscmp(buf, L"C:\\Windows\\SysArm32\\kernel32.dll") == 0,
          "SysWOW64 -> SysArm32");
    CHECK(pRep(&us, 0x01C4u, 0x8664u, 0) == 0 &&
          wcscmp(buf, L"C:\\Windows\\System32\\kernel32.dll") == 0,
          "SysArm32 -> System32");
}

int main(void)
{
    test_httpapi_f4();
    test_ws2_ws1_f4();
    test_opengl_font_outlines_f4();
    test_rtl_replace_sysdir_f4();

    if (g_fails) {
        fprintf(stderr, "TEST_FUZZ_F4_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_FUZZ_F4_1440 OK\n");
    return 0;
}
