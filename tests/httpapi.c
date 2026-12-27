/* httpapi.dll: HttpInitialize/HttpTerminate, service configuration store (UrlAclInfo),
 * and HTTP Server API v1 & v2 (request queues, URL groups, server sessions, HTTP/1.1
 * parsing, entity bodies, chunked encoding, streaming responses, file-handle chunks,
 * OVERLAPPED + IOCP, CancelIo/CancelIoEx, HttpShutdownRequestQueue, HttpCancelHttpRequest). */
#define _WIN32_WINNT 0x0601
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <winhttp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

#ifndef HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING
#define HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING 0x00000001
#endif
#ifndef HTTP_URL_FLAG_REMOVE_ALL
#define HTTP_URL_FLAG_REMOVE_ALL 0x00000001
#endif

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ================================================================== Helpers */

static unsigned short pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    unsigned short port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        int slen = sizeof sa;
        if (getsockname(s, (struct sockaddr *)&sa, &slen) == 0)
            port = ntohs(sa.sin_port);
    }
    closesocket(s);
    return port;
}

static unsigned short add_url_v1_ephemeral(HANDLE queue, const WCHAR *fmt, WCHAR *out_url, size_t out_cap)
{
    for (int tries = 0; tries < 32; tries++) {
        unsigned short port = pick_free_port();
        if (!port) continue;
        swprintf(out_url, out_cap, fmt, (unsigned)port);
        ULONG r = HttpAddUrl(queue, out_url, NULL);
        if (r == NO_ERROR) return port;
        if (r != ERROR_SHARING_VIOLATION && r != ERROR_ALREADY_EXISTS) {
            printf("FAIL line %d: HttpAddUrl unexpected err %lu\n", __LINE__, (unsigned long)r);
            fails++;
            return 0;
        }
    }
    CHECK(0 && "could not acquire ephemeral port for v1");
    return 0;
}

static unsigned short add_url_v2_ephemeral(HTTP_URL_GROUP_ID group, const WCHAR *fmt,
                                           HTTP_URL_CONTEXT ctx, WCHAR *out_url, size_t out_cap)
{
    for (int tries = 0; tries < 32; tries++) {
        unsigned short port = pick_free_port();
        if (!port) continue;
        swprintf(out_url, out_cap, fmt, (unsigned)port);
        ULONG r = HttpAddUrlToUrlGroup(group, out_url, ctx, 0);
        if (r == NO_ERROR) return port;
        if (r != ERROR_SHARING_VIOLATION && r != ERROR_ALREADY_EXISTS) {
            printf("FAIL line %d: HttpAddUrlToUrlGroup unexpected err %lu\n", __LINE__, (unsigned long)r);
            fails++;
            return 0;
        }
    }
    CHECK(0 && "could not acquire ephemeral port for v2");
    return 0;
}

static SOCKET connect_loopback(unsigned short port)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(s != INVALID_SOCKET);
    if (s == INVALID_SOCKET) return INVALID_SOCKET;
    DWORD tv = 5000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof tv);
    setsockopt(s, SOL_SOCKET, SO_SNDTIMEO, (const char *)&tv, sizeof tv);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) != 0) {
        printf("FAIL line %d: connect(127.0.0.1:%u) err %d\n", __LINE__, (unsigned)port, WSAGetLastError());
        fails++;
        closesocket(s);
        return INVALID_SOCKET;
    }
    return s;
}

static int send_all(SOCKET s, const void *buf, int len)
{
    const char *p = (const char *)buf;
    int off = 0;
    while (off < len) {
        int n = send(s, p + off, len - off, 0);
        if (n <= 0) return -1;
        off += n;
    }
    return off;
}

static int recv_until_eof_or_full(SOCKET s, char *buf, int cap)
{
    int off = 0;
    while (off < cap - 1) {
        int n = recv(s, buf + off, cap - 1 - off, 0);
        if (n <= 0) break;
        off += n;
    }
    buf[off] = 0;
    return off;
}

/* Read one HTTP/1.1 response with Content-Length from a keep-alive socket */
static int recv_http_response(SOCKET s, char *buf, int cap)
{
    int off = 0;
    int hdr_end = -1;
    int content_len = -1;
    while (off < cap - 1) {
        int n = recv(s, buf + off, cap - 1 - off, 0);
        if (n <= 0) break;
        off += n;
        buf[off] = 0;
        if (hdr_end < 0) {
            char *p = strstr(buf, "\r\n\r\n");
            if (p) {
                hdr_end = (int)(p - buf) + 4;
                char *cl = strstr(buf, "\r\nContent-Length:");
                if (cl && cl < p) {
                    cl += 17;
                    while (*cl == ' ' || *cl == '\t') cl++;
                    content_len = atoi(cl);
                } else {
                    content_len = 0;
                }
            }
        }
        if (hdr_end >= 0 && off >= hdr_end + content_len)
            break;
    }
    return off;
}

static ULONG query_acl(const WCHAR *url, void *buf, ULONG len, ULONG *ret)
{
    HTTP_SERVICE_CONFIG_URLACL_QUERY q = { 0 };
    q.QueryDesc = HttpServiceConfigQueryExact;
    q.KeyDesc.pUrlPrefix = (WCHAR *)url;
    return HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &q, sizeof q, buf, len, ret, NULL);
}

/* ================================================================== Pre-init & Config Store */

static void test_pre_init(void)
{
    /* Before HttpInitialize(..., HTTP_INITIALIZE_SERVER, NULL) */
    HANDLE h = NULL;
    HTTP_SERVER_SESSION_ID sid = 0;
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    BYTE reqbuf[sizeof(HTTP_REQUEST_V2) + 64];
    ULONG got = 0;
    CHECK(HttpCreateHttpHandle(&h, 0) == ERROR_DLL_INIT_FAILED);
    CHECK(HttpCreateServerSession(v2, &sid, 0) == ERROR_DLL_INIT_FAILED);
    CHECK(HttpCreateRequestQueue(v2, NULL, NULL, 0, &h) == ERROR_DLL_INIT_FAILED);
    CHECK(HttpReceiveHttpRequest(NULL, HTTP_NULL_ID, 0, (PHTTP_REQUEST)reqbuf, sizeof reqbuf, &got, NULL) == ERROR_DLL_INIT_FAILED);
}

static void test_service_config_store(void)
{
    HTTPAPI_VERSION v1 = HTTPAPI_VERSION_1, v2 = HTTPAPI_VERSION_2, bad = { 3, 7 };
    /* HttpInitialize / HttpTerminate */
    CHECK(HttpInitialize(v1, HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR);
    CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR);
    CHECK(HttpInitialize(bad, HTTP_INITIALIZE_CONFIG, NULL) == ERROR_INVALID_DLL);          /* unknown version (Win26100: 0x482) */
    CHECK(HttpInitialize(v1, 0, NULL) == ERROR_INVALID_PARAMETER);                          /* no flags */
    CHECK(HttpInitialize(v1, 0x100, NULL) == ERROR_INVALID_PARAMETER);                      /* unknown flag */
    CHECK(HttpInitialize(v1, HTTP_INITIALIZE_CONFIG, (void *)1) == ERROR_INVALID_PARAMETER); /* reserved */

    /* Enable registry handle-rights enforcement (tt_reg_checks) so delete's key access mask is checked */
    {
        HKEY hk = NULL;
        if (RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\TitaniaHttpApiSecCheck", 0, NULL, 0,
                            KEY_ALL_ACCESS | WRITE_DAC, NULL, &hk, NULL) == ERROR_SUCCESS) {
            SECURITY_DESCRIPTOR sd;
            InitializeSecurityDescriptor(&sd, SECURITY_DESCRIPTOR_REVISION);
            SetSecurityDescriptorDacl(&sd, TRUE, NULL, FALSE);
            CHECK(RegSetKeySecurity(hk, DACL_SECURITY_INFORMATION, &sd) == ERROR_SUCCESS);
            RegCloseKey(hk);
            RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\TitaniaHttpApiSecCheck");
        }
    }

    /* a URL reservation: delete on missing key does not create it, then set, query, enum, delete */
    WCHAR url[] = L"http://+:8731/TitaniaTest/", sddl[] = L"D:(A;;GX;;;WD)";
    HTTP_SERVICE_CONFIG_URLACL_SET set = { 0 };
    set.KeyDesc.pUrlPrefix = url;
    set.ParamDesc.pStringSecurityDescriptor = sddl;
    HKEY before = NULL;   /* (a prefix that ran this test before has the key) */
    if (!RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo", 0, KEY_READ, &before)) RegCloseKey(before);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_FILE_NOT_FOUND);
    if (!before) {
        HKEY chk = NULL;
        LONG r = RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                               L"SYSTEM\\CurrentControlSet\\Services\\HTTP\\Parameters\\UrlAclInfo",
                               0, KEY_READ, &chk);
        CHECK(r == ERROR_FILE_NOT_FOUND || r == ERROR_PATH_NOT_FOUND);
        if (chk) RegCloseKey(chk);
    }
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == NO_ERROR);
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_ALREADY_EXISTS);
    ULONG need = 0;
    CHECK(query_acl(url, NULL, 0, &need) == ERROR_INSUFFICIENT_BUFFER && need >= sizeof(HTTP_SERVICE_CONFIG_URLACL_SET) + sizeof url + sizeof sddl);
    CHECK(query_acl(url, NULL, 16, &need) == ERROR_INVALID_PARAMETER);   /* NULL buffer with non-zero length */
    static BYTE buf[4096];
    ULONG got = 0;
    CHECK(query_acl(url, buf, sizeof buf, &got) == NO_ERROR && got == need);
    CHECK(query_acl(url, buf, sizeof buf, NULL) == NO_ERROR);            /* optional pReturnLength */
    CHECK(query_acl(url, buf, 4, NULL) == ERROR_INSUFFICIENT_BUFFER);
    HTTP_SERVICE_CONFIG_URLACL_SET *out = (HTTP_SERVICE_CONFIG_URLACL_SET *)buf;
    CHECK(!wcscmp(out->KeyDesc.pUrlPrefix, url) && !wcscmp(out->ParamDesc.pStringSecurityDescriptor, sddl));
    /* unaligned caller buffers for set, query, delete */
    {
        BYTE raw_in[sizeof(HTTP_SERVICE_CONFIG_URLACL_QUERY) + 4];
        BYTE raw_ret[sizeof(ULONG) + 4];
        HTTP_SERVICE_CONFIG_URLACL_QUERY uq = { 0 };
        uq.QueryDesc = HttpServiceConfigQueryExact;
        uq.KeyDesc.pUrlPrefix = url;
        memcpy(raw_in + 1, &uq, sizeof uq);
        ULONG uret = 0;
        CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, raw_in + 1, sizeof uq,
                                            buf + 1, sizeof buf - 1, (ULONG *)(raw_ret + 1), NULL) == NO_ERROR);
        memcpy(&uret, raw_ret + 1, sizeof uret);
        CHECK(uret == need);
    }
    HTTP_SERVICE_CONFIG_URLACL_QUERY q = { 0 };
    q.QueryDesc = HttpServiceConfigQueryNext;
    int seen = 0;
    for (q.dwToken = 0; q.dwToken < 100; q.dwToken++) {
        ULONG r = HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &q, sizeof q, buf, sizeof buf, &got, NULL);
        if (r == ERROR_NO_MORE_ITEMS) break;
        CHECK(r == NO_ERROR);
        if (r == NO_ERROR && !wcscmp(out->KeyDesc.pUrlPrefix, url)) seen++;
    }
    CHECK(seen == 1);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == NO_ERROR);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_FILE_NOT_FOUND);
    CHECK(query_acl(url, buf, sizeof buf, &got) == ERROR_FILE_NOT_FOUND);

    /* long URL (> 1024 WCHARs) round-trip through QueryNext and unaligned Set/Delete */
    {
        static WCHAR long_url[1200];
        const WCHAR *pfx = L"http://+:8731/";
        size_t plen = wcslen(pfx);
        memcpy(long_url, pfx, plen * sizeof(WCHAR));
        for (size_t i = plen; i < 1150; i++) long_url[i] = L'a';
        long_url[1150] = L'/';
        long_url[1151] = 0;
        HTTP_SERVICE_CONFIG_URLACL_SET lset = { 0 };
        lset.KeyDesc.pUrlPrefix = long_url;
        lset.ParamDesc.pStringSecurityDescriptor = sddl;
        BYTE raw_set[sizeof lset + 4];
        memcpy(raw_set + 1, &lset, sizeof lset);
        CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, raw_set + 1, sizeof lset, NULL) == NO_ERROR);
        HTTP_SERVICE_CONFIG_URLACL_QUERY lq = { 0 };
        lq.QueryDesc = HttpServiceConfigQueryNext;
        int lseen = 0;
        for (lq.dwToken = 0; lq.dwToken < 100; lq.dwToken++) {
            ULONG r = HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &lq, sizeof lq, buf, sizeof buf, &got, NULL);
            if (r == ERROR_NO_MORE_ITEMS) break;
            CHECK(r == NO_ERROR);
            if (r == NO_ERROR && !wcscmp(out->KeyDesc.pUrlPrefix, long_url)) lseen++;
        }
        CHECK(lseen == 1);
        CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, raw_set + 1, sizeof lset, NULL) == NO_ERROR);
    }

    /* wrong use: not a URL prefix, no descriptor, short input, a handle, overlapped */
    WCHAR noslash[] = L"http://+:8731/x", noscheme[] = L"+:8731/x/", emptyhost[] = L"https:///";
    set.KeyDesc.pUrlPrefix = noslash;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.KeyDesc.pUrlPrefix = noscheme;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.KeyDesc.pUrlPrefix = emptyhost;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.KeyDesc.pUrlPrefix = url; set.ParamDesc.pStringSecurityDescriptor = NULL;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    set.ParamDesc.pStringSecurityDescriptor = sddl;
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, 4, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpSetServiceConfiguration((HANDLE)1, HttpServiceConfigUrlAclInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    OVERLAPPED ov = { 0 };
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, &set, sizeof set, &ov) == ERROR_INVALID_PARAMETER);
    CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigUrlAclInfo, NULL, 0, buf, sizeof buf, &got, NULL) == ERROR_INVALID_PARAMETER);
    /* mismatched URLACL structs against SSLCertInfo + unsupported config id */
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &q, sizeof q, buf, sizeof buf, &got, NULL) == ERROR_NO_MORE_ITEMS);
    /* Win11 26100: unknown/out-of-range HTTP_SERVICE_CONFIG_ID returns ERROR_INVALID_PARAMETER (87). */
    CHECK(HttpSetServiceConfiguration(NULL, HttpServiceConfigMax, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpDeleteServiceConfiguration(NULL, HttpServiceConfigMax, &set, sizeof set, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpQueryServiceConfiguration(NULL, HttpServiceConfigMax, &q, sizeof q, buf, sizeof buf, &got, NULL) == ERROR_INVALID_PARAMETER);

    CHECK(HttpTerminate(HTTP_INITIALIZE_CONFIG, NULL) == NO_ERROR);
    CHECK(HttpTerminate(0, NULL) == ERROR_INVALID_PARAMETER);
}

/* ================================================================== HTTP Server API v1 tests */

static void test_v1_get_retry_and_keepalive(void)
{
    HANDLE queue = NULL;
    CHECK(HttpCreateHttpHandle(NULL, 0) == ERROR_INVALID_PARAMETER);
    CHECK(HttpCreateHttpHandle(&queue, 1) == ERROR_INVALID_PARAMETER);
    CHECK(HttpCreateHttpHandle(&queue, 0) == NO_ERROR && queue != NULL);

    /* Invalid URL prefix errors */
    CHECK(HttpAddUrl(NULL, L"http://127.0.0.1:50000/", NULL) == ERROR_INVALID_HANDLE);
    CHECK(HttpAddUrl(queue, L"http://127.0.0.1:50000", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpAddUrl(queue, L"127.0.0.1:50000/", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpAddUrl(queue, L"http://127.0.0.1/", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpAddUrl(queue, L"http://127.0.0.1:0/", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpAddUrl(queue, L"http://127.0.0.1:50000/a?b=c", NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpAddUrl(queue, L"http://127.0.0.1:50000/", (void *)1) == ERROR_INVALID_PARAMETER);

    WCHAR url[128];
    unsigned short port = add_url_v1_ephemeral(queue, L"http://127.0.0.1:%u/oauth/callback/", url, 128);
    CHECK(port != 0);
    /* Duplicate URL -> ERROR_ALREADY_EXISTS */
    CHECK(HttpAddUrl(queue, url, NULL) == ERROR_ALREADY_EXISTS);

    /* Invalid handle / ID checks */
    BYTE small_buf[4096];
    ULONG got = 0;
    CHECK(HttpReceiveHttpRequest(NULL, HTTP_NULL_ID, 0, (PHTTP_REQUEST)small_buf, sizeof small_buf, &got, NULL) == ERROR_INVALID_HANDLE);
    CHECK(HttpReceiveHttpRequest(queue, 0x12345678ULL, 0, (PHTTP_REQUEST)small_buf, sizeof small_buf, &got, NULL) == ERROR_CONNECTION_INVALID);
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, NULL, sizeof small_buf, &got, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)small_buf, sizeof(HTTP_REQUEST_V1) - 1, &got, NULL) == ERROR_INSUFFICIENT_BUFFER);

    SOCKET cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    struct sockaddr_in cli_sa;
    int cli_sa_len = sizeof cli_sa;
    CHECK(getsockname(cli, (struct sockaddr *)&cli_sa, &cli_sa_len) == 0);

    char req_wire[512];
    int req_len = snprintf(req_wire, sizeof req_wire,
        "GET /oauth/callback?code=123&state=ok HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\n"
        "User-Agent: TitaniaTest/1.0\r\n"
        "X-Custom-Hdr: alpha beta \r\n"
        "Connection: keep-alive\r\n"
        "\r\n", (unsigned)port);
    CHECK(send_all(cli, req_wire, req_len) == req_len);

    /* 2-call ERROR_MORE_DATA retry pattern */
    BYTE req_buf[4096];
    memset(req_buf, 0xcc, sizeof req_buf);
    ULONG need = 0;
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof(HTTP_REQUEST_V1), &need, NULL) == ERROR_MORE_DATA);
    CHECK(need > sizeof(HTTP_REQUEST_V2));
    HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)req_buf;
    HTTP_REQUEST_ID rid = req->RequestId;
    HTTP_CONNECTION_ID cid = req->ConnectionId;
    CHECK(rid != HTTP_NULL_ID && cid != HTTP_NULL_ID);

    /* Request assigned to rid must NOT be returned to an HTTP_NULL_ID call */
    OVERLAPPED ov_probe = { 0 };
    ov_probe.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BYTE probe_buf[2048];
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)probe_buf, sizeof probe_buf, NULL, &ov_probe) == ERROR_IO_PENDING);
    CHECK(CancelIoEx(queue, &ov_probe));
    DWORD probe_bytes = 99;
    CHECK(!GetOverlappedResult(queue, &ov_probe, &probe_bytes, TRUE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CloseHandle(ov_probe.hEvent);

    /* Retry with need - 1 -> still ERROR_MORE_DATA */
    ULONG need2 = 0;
    CHECK(HttpReceiveHttpRequest(queue, rid, 0, (PHTTP_REQUEST)req_buf, need - 1, &need2, NULL) == ERROR_MORE_DATA);
    CHECK(need2 == need && req->RequestId == rid);

    /* Retry with exact need -> NO_ERROR */
    memset(req_buf, 0xcc, sizeof req_buf);
    ULONG got2 = 0;
    CHECK(HttpReceiveHttpRequest(queue, rid, 0, (PHTTP_REQUEST)req_buf, need, &got2, NULL) == NO_ERROR);
    CHECK(got2 == need);
    CHECK(req->RequestId == rid && req->ConnectionId == cid);
    CHECK(req->UrlContext == 0);
    CHECK(req->Version.MajorVersion == 1 && req->Version.MinorVersion == 1);
    CHECK(req->Verb == HttpVerbGET && req->UnknownVerbLength == 0 && req->pUnknownVerb == NULL);
    CHECK(req->RawUrlLength == strlen("/oauth/callback?code=123&state=ok"));
    CHECK(strcmp(req->pRawUrl, "/oauth/callback?code=123&state=ok") == 0);
    CHECK(req->Flags == 0);
    CHECK(req->BytesReceived == (ULONGLONG)req_len);

    /* CookedUrl pointers & byte lengths */
    WCHAR expect_full[128], expect_host[64];
    swprintf(expect_full, 128, L"http://127.0.0.1:%u/oauth/callback?code=123&state=ok", (unsigned)port);
    swprintf(expect_host, 64, L"127.0.0.1:%u", (unsigned)port);
    CHECK(wcscmp(req->CookedUrl.pFullUrl, expect_full) == 0);
    CHECK(req->CookedUrl.FullUrlLength == wcslen(expect_full) * sizeof(WCHAR));
    CHECK(req->CookedUrl.pHost == req->CookedUrl.pFullUrl + 7);
    CHECK(req->CookedUrl.HostLength == wcslen(expect_host) * sizeof(WCHAR));
    CHECK(req->CookedUrl.pAbsPath == req->CookedUrl.pHost + wcslen(expect_host));
    CHECK(req->CookedUrl.AbsPathLength == wcslen(L"/oauth/callback") * sizeof(WCHAR));
    CHECK(req->CookedUrl.pQueryString == req->CookedUrl.pAbsPath + wcslen(L"/oauth/callback"));
    CHECK(req->CookedUrl.QueryStringLength == wcslen(L"?code=123&state=ok") * sizeof(WCHAR));
    CHECK(wcscmp(req->CookedUrl.pQueryString, L"?code=123&state=ok") == 0);

    /* Addresses */
    CHECK(memcmp(req->Address.pRemoteAddress, &cli_sa, sizeof cli_sa) == 0);
    const SOCKADDR_IN *loc = (const SOCKADDR_IN *)req->Address.pLocalAddress;
    CHECK(loc->sin_family == AF_INET && ntohs(loc->sin_port) == port && loc->sin_addr.s_addr == htonl(INADDR_LOOPBACK));

    /* Known & unknown headers */
    CHECK(req->Headers.KnownHeaders[HttpHeaderUserAgent].RawValueLength == 15);
    CHECK(strcmp(req->Headers.KnownHeaders[HttpHeaderUserAgent].pRawValue, "TitaniaTest/1.0") == 0);
    CHECK(req->Headers.UnknownHeaderCount == 1 && req->Headers.pUnknownHeaders != NULL);
    CHECK(req->Headers.pUnknownHeaders[0].NameLength == 12 && strcmp(req->Headers.pUnknownHeaders[0].pName, "X-Custom-Hdr") == 0);
    CHECK(req->Headers.pUnknownHeaders[0].RawValueLength == 10 && strcmp(req->Headers.pUnknownHeaders[0].pRawValue, "alpha beta") == 0);

    /* Send response with known + unknown headers + memory chunk */
    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200;
    resp.pReason = "OK";
    resp.ReasonLength = 2;
    resp.Headers.KnownHeaders[HttpHeaderContentType].pRawValue = "text/plain";
    resp.Headers.KnownHeaders[HttpHeaderContentType].RawValueLength = 10;
    HTTP_UNKNOWN_HEADER uh = { 7, 4, "X-Reply", "pong" };
    resp.Headers.UnknownHeaderCount = 1;
    resp.Headers.pUnknownHeaders = &uh;
    HTTP_DATA_CHUNK chunk;
    memset(&chunk, 0, sizeof chunk);
    chunk.DataChunkType = HttpDataChunkFromMemory;
    chunk.FromMemory.pBuffer = (void *)"hello-v1";
    chunk.FromMemory.BufferLength = 8;
    resp.EntityChunkCount = 1;
    resp.pEntityChunks = &chunk;

    ULONG sent = 0;
    CHECK(HttpSendHttpResponse(queue, 0xdeadbeefULL, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL) == ERROR_CONNECTION_INVALID);
    CHECK(HttpSendHttpResponse(queue, rid, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR && sent > 40);

    char resp_buf[2048];
    int rlen = recv_http_response(cli, resp_buf, sizeof resp_buf);
    CHECK(rlen == (int)sent);
    CHECK(strncmp(resp_buf, "HTTP/1.1 200 OK\r\n", 17) == 0);
    CHECK(strstr(resp_buf, "\r\nDate:") != NULL);
    CHECK(strstr(resp_buf, "\r\nContent-Length: 8\r\n") != NULL);
    CHECK(strstr(resp_buf, "\r\nContent-Type: text/plain\r\n") != NULL);
    CHECK(strstr(resp_buf, "\r\nX-Reply: pong\r\n") != NULL);
    CHECK(rlen >= 12 && memcmp(resp_buf + rlen - 12, "\r\n\r\nhello-v1", 12) == 0);

    /* Keep-alive 2nd request with unknown verb + DISCONNECT flag */
    req_len = snprintf(req_wire, sizeof req_wire,
        "MKTEST /oauth/callback/sub HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\n"
        "\r\n", (unsigned)port);
    CHECK(send_all(cli, req_wire, req_len) == req_len);

    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got2, NULL) == NO_ERROR);
    CHECK(req->ConnectionId == cid && req->RequestId != rid);
    CHECK(req->Verb == HttpVerbUnknown && req->UnknownVerbLength == 6 && strcmp(req->pUnknownVerb, "MKTEST") == 0);
    CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR);

    rlen = recv_until_eof_or_full(cli, resp_buf, sizeof resp_buf);
    CHECK(rlen == (int)sent);
    CHECK(strstr(resp_buf, "\r\nConnection: close\r\n") != NULL);
    closesocket(cli);

    /* Bad request -> 400 Bad Request + close */
    cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    CHECK(send_all(cli, "garbage\r\n", 9) == 9);
    rlen = recv_until_eof_or_full(cli, resp_buf, sizeof resp_buf);
    CHECK(strncmp(resp_buf, "HTTP/1.1 400 Bad Request\r\n", 26) == 0);
    CHECK(strstr(resp_buf, "\r\nConnection: close\r\n") != NULL);
    closesocket(cli);

    /* HttpRemoveUrl */
    CHECK(HttpRemoveUrl(NULL, url) == ERROR_INVALID_PARAMETER);
    CHECK(HttpRemoveUrl(queue, url) == NO_ERROR);
    CHECK(HttpRemoveUrl(queue, url) == ERROR_FILE_NOT_FOUND);
    CHECK(CloseHandle(queue));
    CHECK(HttpAddUrl(queue, url, NULL) == ERROR_INVALID_HANDLE);
}

static void test_v1_post_entity_streaming_chunked_and_file(void)
{
    HANDLE queue = NULL;
    CHECK(HttpCreateHttpHandle(&queue, 0) == NO_ERROR);
    WCHAR url[128];
    unsigned short port = add_url_v1_ephemeral(queue, L"http://localhost:%u/", url, 128);
    CHECK(port != 0);

    /* 1) POST with Content-Length (3000 bytes split across 2 sends) + HttpReceiveRequestEntityBody loop + MORE_DATA response */
    SOCKET cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);

    static char body_in[3000];
    for (int i = 0; i < (int)sizeof body_in; i++) body_in[i] = (char)('A' + (i % 26));
    char hdr[256];
    int hlen = snprintf(hdr, sizeof hdr,
        "POST /upload HTTP/1.1\r\n"
        "Host: localhost:%u\r\n"
        "Content-Length: 3000\r\n"
        "Connection: keep-alive\r\n"
        "\r\n", (unsigned)port);
    CHECK(send_all(cli, hdr, hlen) == hlen);
    CHECK(send_all(cli, body_in, 1200) == 1200);

    BYTE req_buf[4096];
    HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)req_buf;
    ULONG got = 0;
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL) == NO_ERROR);
    CHECK(req->Verb == HttpVerbPOST);
    CHECK((req->Flags & HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS) != 0);
    CHECK(req->EntityChunkCount == 0);

    /* Send remaining 1800 bytes AFTER headers were received (tests live streaming body read!) */
    CHECK(send_all(cli, body_in + 1200, 1800) == 1800);

    /* Invalid entity body calls */
    char part[700];
    CHECK(HttpReceiveRequestEntityBody(NULL, req->RequestId, 0, part, sizeof part, &got, NULL) == ERROR_INVALID_HANDLE);
    CHECK(HttpReceiveRequestEntityBody(queue, HTTP_NULL_ID, 0, part, sizeof part, &got, NULL) == ERROR_CONNECTION_INVALID);
    CHECK(HttpReceiveRequestEntityBody(queue, req->RequestId, 0, NULL, sizeof part, &got, NULL) == ERROR_INVALID_PARAMETER);

    static char body_got[3200];
    int total_got = 0;
    for (;;) {
        ULONG n = 0;
        ULONG r = HttpReceiveRequestEntityBody(queue, req->RequestId, 0, part, sizeof part, &n, NULL);
        if (r == ERROR_HANDLE_EOF) break;
        CHECK(r == NO_ERROR && n > 0 && total_got + (int)n <= (int)sizeof body_got);
        memcpy(body_got + total_got, part, n);
        total_got += (int)n;
    }
    CHECK(total_got == 3000 && memcmp(body_got, body_in, 3000) == 0);

    /* Streaming response: HttpSendHttpResponse(MORE_DATA) + HttpSendResponseEntityBody */
    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 201;
    resp.pReason = "Created";
    resp.ReasonLength = 7;
    HTTP_DATA_CHUNK c1 = { 0 };
    c1.DataChunkType = HttpDataChunkFromMemory;
    c1.FromMemory.pBuffer = (void *)"part1-";
    c1.FromMemory.BufferLength = 6;
    resp.EntityChunkCount = 1;
    resp.pEntityChunks = &c1;

    CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_MORE_DATA, &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    CHECK(HttpSendResponseEntityBody(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_MORE_DATA, 0, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);

    HTTP_DATA_CHUNK c2[2];
    memset(c2, 0, sizeof c2);
    c2[0].DataChunkType = HttpDataChunkFromMemory;
    c2[0].FromMemory.pBuffer = (void *)"part2-";
    c2[0].FromMemory.BufferLength = 6;
    c2[1].DataChunkType = HttpDataChunkFromMemory;
    c2[1].FromMemory.pBuffer = (void *)"part3";
    c2[1].FromMemory.BufferLength = 5;
    ULONG sent = 0;
    CHECK(HttpSendResponseEntityBody(queue, req->RequestId, 0, 2, c2, &sent, NULL, 0, NULL, NULL) == NO_ERROR && sent == 11);

    char resp_buf[2048];
    int rlen = recv_until_eof_or_full(cli, resp_buf, sizeof resp_buf);
    CHECK(strncmp(resp_buf, "HTTP/1.1 201 Created\r\n", 22) == 0);
    CHECK(strstr(resp_buf, "\r\nContent-Length:") == NULL);
    CHECK(rlen >= 21 && memcmp(resp_buf + rlen - 21, "\r\n\r\npart1-part2-part3", 21) == 0);
    closesocket(cli);

    /* 2) Chunked Transfer-Encoding POST + COPY_BODY + HttpDataChunkFromFileHandle response */
    cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    char chunked_req[512];
    int clen = snprintf(chunked_req, sizeof chunked_req,
        "POST /chunked HTTP/1.1\r\n"
        "Host: localhost:%u\r\n"
        "Transfer-Encoding: chunked\r\n"
        "\r\n"
        "5\r\nhello\r\n"
        "6;ext=1\r\n world\r\n"
        "0\r\n\r\n", (unsigned)port);
    CHECK(send_all(cli, chunked_req, clen) == clen);
    Sleep(50);

    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, HTTP_RECEIVE_REQUEST_FLAG_COPY_BODY,
                                 (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL) == NO_ERROR);
    CHECK(req->EntityChunkCount == 1 && req->pEntityChunks != NULL);
    CHECK(req->pEntityChunks[0].DataChunkType == HttpDataChunkFromMemory);
    CHECK(req->pEntityChunks[0].FromMemory.BufferLength == 11);
    CHECK(memcmp(req->pEntityChunks[0].FromMemory.pBuffer, "hello world", 11) == 0);
    CHECK((req->Flags & HTTP_REQUEST_FLAG_MORE_ENTITY_BODY_EXISTS) == 0);
    CHECK(HttpReceiveRequestEntityBody(queue, req->RequestId, 0, part, sizeof part, &got, NULL) == ERROR_HANDLE_EOF);

    /* Respond using HttpDataChunkFromFileHandle */
    WCHAR tmp_dir[MAX_PATH], tmp_file[MAX_PATH];
    CHECK(GetTempPathW(MAX_PATH, tmp_dir) > 0);
    CHECK(GetTempFileNameW(tmp_dir, L"htp", 0, tmp_file) != 0);
    HANDLE fh = CreateFileW(tmp_file, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ, NULL,
                            CREATE_ALWAYS, FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE, NULL);
    CHECK(fh != INVALID_HANDLE_VALUE);
    DWORD wr = 0;
    CHECK(WriteFile(fh, "0123456789ABCDEF", 16, &wr, NULL) && wr == 16);

    HTTP_DATA_CHUNK fchunks[2];
    memset(fchunks, 0, sizeof fchunks);
    fchunks[0].DataChunkType = HttpDataChunkFromFileHandle;
    fchunks[0].FromFileHandle.FileHandle = fh;
    fchunks[0].FromFileHandle.ByteRange.StartingOffset.QuadPart = 4;
    fchunks[0].FromFileHandle.ByteRange.Length.QuadPart = 6;
    fchunks[1].DataChunkType = HttpDataChunkFromFileHandle;
    fchunks[1].FromFileHandle.FileHandle = fh;
    fchunks[1].FromFileHandle.ByteRange.StartingOffset.QuadPart = 10;
    fchunks[1].FromFileHandle.ByteRange.Length.QuadPart = HTTP_BYTE_RANGE_TO_EOF;

    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200;
    resp.pReason = "OK";
    resp.ReasonLength = 2;
    resp.EntityChunkCount = 2;
    resp.pEntityChunks = fchunks;
    CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR);
    CloseHandle(fh);

    rlen = recv_until_eof_or_full(cli, resp_buf, sizeof resp_buf);
    CHECK(rlen == (int)sent);
    CHECK(strstr(resp_buf, "\r\nContent-Length: 12\r\n") != NULL);
    CHECK(rlen >= 16 && memcmp(resp_buf + rlen - 16, "\r\n\r\n456789ABCDEF", 16) == 0);
    closesocket(cli);

    CHECK(HttpRemoveUrl(queue, url) == NO_ERROR);
    CHECK(CloseHandle(queue));
}

static void test_v1_overlapped_iocp_cancel_and_wildcards(void)
{
    HANDLE queue = NULL;
    CHECK(HttpCreateHttpHandle(&queue, 0) == NO_ERROR);

    HANDLE port_iocp = CreateIoCompletionPort(queue, NULL, 0x1234, 0);
    CHECK(port_iocp != NULL);

    OVERLAPPED ovl;
    memset(&ovl, 0, sizeof ovl);
    ovl.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    CHECK(ovl.hEvent != NULL);

    BYTE req_buf[2048];
    HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)req_buf;
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, NULL, &ovl) == ERROR_IO_PENDING);

    DWORD bytes = 0;
    CHECK(!GetOverlappedResult(queue, &ovl, &bytes, FALSE) && GetLastError() == ERROR_IO_INCOMPLETE);
    ULONG_PTR key = 0;
    OVERLAPPED *pov = NULL;
    CHECK(!GetQueuedCompletionStatus(port_iocp, &bytes, &key, &pov, 0) && GetLastError() == WAIT_TIMEOUT);

    /* Wildcard '+' URL */
    WCHAR url[128];
    unsigned short port = add_url_v1_ephemeral(queue, L"http://+:%u/", url, 128);
    CHECK(port != 0);

    /* Weak wildcard '*' URL on another port */
    WCHAR url_weak[128];
    unsigned short port_weak = add_url_v1_ephemeral(queue, L"http://*:%u/", url_weak, 128);
    CHECK(port_weak != 0);

    SOCKET cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    char req_wire[256];
    int req_len = snprintf(req_wire, sizeof req_wire,
        "GET /wild HTTP/1.1\r\nHost: anyhost.local:%u\r\n\r\n", (unsigned)port);
    CHECK(send_all(cli, req_wire, req_len) == req_len);

    CHECK(WaitForSingleObject(ovl.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(GetQueuedCompletionStatus(port_iocp, &bytes, &key, &pov, 5000));
    CHECK(key == 0x1234 && pov == &ovl && bytes > sizeof(HTTP_REQUEST_V1));
    CHECK(strcmp(req->pRawUrl, "/wild") == 0);

    /* Overlapped HttpSendHttpResponse completes & posts to IOCP */
    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200;
    resp.pReason = "OK";
    resp.ReasonLength = 2;
    CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, &ovl, NULL) == NO_ERROR);
    bytes = 0; key = 0; pov = NULL;
    CHECK(GetQueuedCompletionStatus(port_iocp, &bytes, &key, &pov, 5000));
    CHECK(key == 0x1234 && pov == &ovl && bytes > 20);
    char rbuf[512];
    CHECK(recv_until_eof_or_full(cli, rbuf, sizeof rbuf) == (int)bytes);
    closesocket(cli);

    /* HttpCancelHttpRequest */
    cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    CHECK(send_all(cli, req_wire, req_len) == req_len);
    ULONG got = 0;
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL) == NO_ERROR);
    CHECK(HttpCancelHttpRequest(queue, req->RequestId, NULL) == NO_ERROR);
    CHECK(HttpSendHttpResponse(queue, req->RequestId, 0, &resp, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_CONNECTION_INVALID);
    closesocket(cli);

    /* CancelIo cancels pending overlapped receive */
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, NULL, &ovl) == ERROR_IO_PENDING);
    CHECK(CancelIo(queue));
    CHECK(WaitForSingleObject(ovl.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(queue, &ovl, &bytes, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);

    /* Test weak wildcard '*' + unaligned HTTP_REQUEST buffer */
    cli = connect_loopback(port_weak);
    CHECK(cli != INVALID_SOCKET);
    req_len = snprintf(req_wire, sizeof req_wire,
        "GET /weak HTTP/1.1\r\nHost: weak.local:%u\r\n\r\n", (unsigned)port_weak);
    CHECK(send_all(cli, req_wire, req_len) == req_len);
    BYTE unaligned_req[2048 + 4];
    ULONG ugot = 0;
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)(unaligned_req + 1), 2048, &ugot, NULL) == NO_ERROR);
    HTTP_REQUEST_V1 ucopy;
    memcpy(&ucopy, unaligned_req + 1, sizeof ucopy);
    CHECK(ucopy.Verb == HttpVerbGET && strcmp(ucopy.pRawUrl, "/weak") == 0);
    BYTE unaligned_resp[sizeof(HTTP_RESPONSE) + 4];
    memcpy(unaligned_resp + 1, &resp, sizeof resp);
    CHECK(HttpSendHttpResponse(queue, ucopy.RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
                               (PHTTP_RESPONSE)(unaligned_resp + 1), NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    CHECK(recv_until_eof_or_full(cli, rbuf, sizeof rbuf) > 0);
    closesocket(cli);

    CHECK(HttpRemoveUrl(queue, url_weak) == NO_ERROR);
    CHECK(HttpRemoveUrl(queue, url) == NO_ERROR);
    CloseHandle(ovl.hEvent);
    CloseHandle(port_iocp);
    CHECK(CloseHandle(queue));
}

/* ================================================================== HTTP Server API v2 tests */

struct sync_recv_ctx {
    HANDLE queue;
    ULONG result;
};

static DWORD WINAPI sync_recv_thread(LPVOID param)
{
    struct sync_recv_ctx *ctx = (struct sync_recv_ctx *)param;
    BYTE buf[2048];
    ULONG got = 0;
    ctx->result = HttpReceiveHttpRequest(ctx->queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)buf, sizeof buf, &got, NULL);
    return 0;
}

static void test_v2_server_winhttp_and_shutdown(void)
{
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2, vbad = { 1, 1 };
    HTTP_SERVER_SESSION_ID session = 0;
    HTTP_URL_GROUP_ID group = 0, group2 = 0;
    HANDLE queue = NULL, queue_dup = NULL;

    /* Session error cases */
    CHECK(HttpCreateServerSession(v2, NULL, 0) == ERROR_INVALID_PARAMETER);
    CHECK(HttpCreateServerSession(vbad, &session, 0) == ERROR_REVISION_MISMATCH);
    CHECK(HttpCloseServerSession(0xdeadbeefULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpCreateServerSession(v2, &session, 0) == NO_ERROR && session != 0);

    /* Session properties */
    HTTP_TIMEOUT_LIMIT_INFO tinfo;
    memset(&tinfo, 0, sizeof tinfo);
    tinfo.Flags.Present = 1;
    tinfo.IdleConnection = 30;
    CHECK(HttpSetServerSessionProperty(session, HttpServerTimeoutsProperty, &tinfo, sizeof tinfo) == NO_ERROR);
    CHECK(HttpSetServerSessionProperty(0xdeadbeefULL, HttpServerTimeoutsProperty, &tinfo, sizeof tinfo) == ERROR_INVALID_PARAMETER);

    /* URL Group */
    CHECK(HttpCreateUrlGroup(0, &group, 0) == ERROR_INVALID_PARAMETER);
    CHECK(HttpCreateUrlGroup(session, &group, 0) == NO_ERROR && group != 0);
    CHECK(HttpCreateUrlGroup(session, &group2, 0) == NO_ERROR && group2 != 0 && group2 != group);

    /* Add URLs BEFORE binding to queue (with 64-bit UrlContext!) */
    const HTTP_URL_CONTEXT ctx64 = 0x1122334455667788ULL;
    WCHAR url_a[128], url_b[128];
    unsigned short port = add_url_v2_ephemeral(group, L"http://127.0.0.1:%u/v2/test/", ctx64, url_a, 128);
    CHECK(port != 0);
    swprintf(url_b, 128, L"http://127.0.0.1:%u/v2/other/", (unsigned)port);
    CHECK(HttpAddUrlToUrlGroup(group, url_b, 0xCAFEBABEULL, 0) == NO_ERROR);
    CHECK(HttpAddUrlToUrlGroup(group, url_a, ctx64, 0) == ERROR_ALREADY_EXISTS);

    /* Port already bound by an external socket -> ERROR_SHARING_VIOLATION */
    {
        SOCKET blocker = socket(AF_INET, SOCK_STREAM, 0);
        CHECK(blocker != INVALID_SOCKET);
        struct sockaddr_in sa;
        memset(&sa, 0, sizeof sa);
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sa.sin_port = 0;
        CHECK(bind(blocker, (struct sockaddr *)&sa, sizeof sa) == 0);
        int slen = sizeof sa;
        CHECK(getsockname(blocker, (struct sockaddr *)&sa, &slen) == 0);
        WCHAR busy_url[128];
        swprintf(busy_url, 128, L"http://127.0.0.1:%u/", (unsigned)ntohs(sa.sin_port));
        CHECK(HttpAddUrlToUrlGroup(group, busy_url, 1, 0) == ERROR_SHARING_VIOLATION);
        closesocket(blocker);
    }

    /* Request Queue creation, named queue OPEN_EXISTING, and properties */
    CHECK(HttpCreateRequestQueue(vbad, NULL, NULL, 0, &queue) == ERROR_REVISION_MISMATCH);
    CHECK(HttpCreateRequestQueue(v2, L"TitaniaTestQueue", NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING, &queue) == ERROR_FILE_NOT_FOUND);
    CHECK(HttpCreateRequestQueue(v2, L"TitaniaTestQueue", NULL, 0, &queue) == NO_ERROR && queue != NULL);
    CHECK(HttpCreateRequestQueue(v2, L"TitaniaTestQueue", NULL, 0, &queue_dup) == ERROR_ALREADY_EXISTS);
    CHECK(HttpCreateRequestQueue(v2, L"TitaniaTestQueue", NULL, HTTP_CREATE_REQUEST_QUEUE_FLAG_OPEN_EXISTING, &queue_dup) == NO_ERROR && queue_dup != NULL);
    CHECK(HttpCloseRequestQueue(queue_dup) == NO_ERROR);

    ULONG qlen = 512;
    CHECK(HttpSetRequestQueueProperty(queue, HttpServerQueueLengthProperty, &qlen, sizeof qlen, 0, NULL) == NO_ERROR);
    CHECK(HttpSetRequestQueueProperty(queue, HttpServerQueueLengthProperty, &qlen, sizeof qlen, 1, NULL) == ERROR_INVALID_PARAMETER);

    /* Bind URL group to request queue */
    HTTP_BINDING_INFO bind_info;
    memset(&bind_info, 0, sizeof bind_info);
    bind_info.Flags.Present = 1;
    bind_info.RequestQueueHandle = queue;
    CHECK(HttpSetUrlGroupProperty(group, HttpServerBindingProperty, &bind_info, sizeof bind_info) == NO_ERROR);

    /* Real loopback client hits /v2/test?k=v (verifies 64-bit UrlContext + HTTP_REQUEST_V2) */
    OVERLAPPED ovl;
    memset(&ovl, 0, sizeof ovl);
    ovl.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    BYTE req_buf[4096];
    HTTP_REQUEST_V2 *req2 = (HTTP_REQUEST_V2 *)req_buf;
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req2, sizeof req_buf, NULL, &ovl) == ERROR_IO_PENDING);

    SOCKET cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    char wire[256];
    int wlen = snprintf(wire, sizeof wire,
        "GET /v2/test?k=v HTTP/1.1\r\n"
        "Host: 127.0.0.1:%u\r\n"
        "Accept: application/json\r\n"
        "\r\n", (unsigned)port);
    CHECK(send_all(cli, wire, wlen) == wlen);

    DWORD got = 0;
    CHECK(WaitForSingleObject(ovl.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(GetOverlappedResult(queue, &ovl, &got, FALSE) && got > sizeof(HTTP_REQUEST_V2));
    CHECK(req2->UrlContext == ctx64);
    CHECK(req2->Verb == HttpVerbGET);
    CHECK(strcmp(req2->Headers.KnownHeaders[HttpHeaderAccept].pRawValue, "application/json") == 0);

    HTTP_RESPONSE_V2 resp2;
    memset(&resp2, 0, sizeof resp2);
    resp2.StatusCode = 200;
    resp2.pReason = "OK";
    resp2.ReasonLength = 2;
    HTTP_DATA_CHUNK ch = { 0 };
    ch.DataChunkType = HttpDataChunkFromMemory;
    ch.FromMemory.pBuffer = (void *)"{\"ok\":true}";
    ch.FromMemory.BufferLength = 11;
    resp2.EntityChunkCount = 1;
    resp2.pEntityChunks = &ch;
    ULONG sent = 0;
    CHECK(HttpSendHttpResponse(queue, req2->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp2, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR);

    char rbuf[1024];
    int rlen = recv_until_eof_or_full(cli, rbuf, sizeof rbuf);
    CHECK(rlen == (int)sent && strstr(rbuf, "{\"ok\":true}") != NULL);
    closesocket(cli);

    /* HttpShutdownRequestQueue cancels BOTH pending overlapped receive AND blocked sync thread */
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req2, sizeof req_buf, NULL, &ovl) == ERROR_IO_PENDING);
    struct sync_recv_ctx sctx = { queue, 0xdeadbeef };
    HANDLE th = CreateThread(NULL, 0, sync_recv_thread, &sctx, 0, NULL);
    CHECK(th != NULL);
    Sleep(40);

    CHECK(HttpShutdownRequestQueue(queue) == NO_ERROR);
    CHECK(WaitForSingleObject(ovl.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(queue, &ovl, &got, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CHECK(sctx.result == ERROR_OPERATION_ABORTED);
    CloseHandle(th);

    /* Post-shutdown receive fails immediately with ERROR_OPERATION_ABORTED */
    ULONG dummy_ret = 0;
    CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req2, sizeof req_buf, &dummy_ret, NULL) == ERROR_OPERATION_ABORTED);

    /* Remove single URL + HTTP_URL_FLAG_REMOVE_ALL + session cascade close */
    CHECK(HttpRemoveUrlFromUrlGroup(group, url_a, 0) == NO_ERROR);
    CHECK(HttpRemoveUrlFromUrlGroup(group, url_a, 0) == ERROR_FILE_NOT_FOUND);
    CHECK(HttpRemoveUrlFromUrlGroup(group, NULL, HTTP_URL_FLAG_REMOVE_ALL) == NO_ERROR);
    CHECK(HttpRemoveUrlFromUrlGroup(group, url_b, 0) == ERROR_FILE_NOT_FOUND);

    CloseHandle(ovl.hEvent);
    CHECK(HttpCloseRequestQueue(queue) == NO_ERROR);
    CHECK(HttpCloseRequestQueue(queue) == ERROR_INVALID_HANDLE);
    CHECK(HttpCloseUrlGroup(group) == NO_ERROR);
    CHECK(HttpCloseUrlGroup(group) == ERROR_INVALID_PARAMETER);
    /* Closing session cascades to group2 */
    CHECK(HttpCloseServerSession(session) == NO_ERROR);
    CHECK(HttpCloseUrlGroup(group2) == ERROR_INVALID_PARAMETER);
}

static void test_pipelining_async_body_and_v2_state_rebind(void)
{
    /* 1) Pipelined keep-alive requests + async overlapped HttpReceiveRequestEntityBody(FILL_BUFFER) */
    HANDLE q = NULL;
    CHECK(HttpCreateHttpHandle(&q, 0) == NO_ERROR);
    WCHAR url[128];
    unsigned short port = add_url_v1_ephemeral(q, L"http://127.0.0.1:%u/", url, 128);
    CHECK(port != 0);

    OVERLAPPED ov1, ov2;
    memset(&ov1, 0, sizeof ov1);
    memset(&ov2, 0, sizeof ov2);
    ov1.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    ov2.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);

    BYTE buf1[2048], buf2[2048];
    HTTP_REQUEST_V1 *r1 = (HTTP_REQUEST_V1 *)buf1, *r2 = (HTTP_REQUEST_V1 *)buf2;
    CHECK(HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)buf1, sizeof buf1, NULL, &ov1) == ERROR_IO_PENDING);
    CHECK(HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)buf2, sizeof buf2, NULL, &ov2) == ERROR_IO_PENDING);

    SOCKET cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    char two_reqs[512];
    int n = snprintf(two_reqs, sizeof two_reqs,
        "GET /p1 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n"
        "POST /p2 HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: 10\r\n\r\n",
        (unsigned)port, (unsigned)port);
    CHECK(send_all(cli, two_reqs, n) == n);

    CHECK(WaitForSingleObject(ov1.hEvent, 5000) == WAIT_OBJECT_0);
    /* Second pipelined request must NOT complete until first response is sent */
    CHECK(WaitForSingleObject(ov2.hEvent, 80) == WAIT_TIMEOUT);
    CHECK(strcmp(r1->pRawUrl, "/p1") == 0);

    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
    CHECK(HttpSendHttpResponse(q, r1->RequestId, 0, &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    char rbuf[1024];
    CHECK(recv_http_response(cli, rbuf, sizeof rbuf) > 0);

    /* Now pipelined POST /p2 completes immediately with SAME ConnectionId, new RequestId */
    CHECK(WaitForSingleObject(ov2.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(r2->ConnectionId == r1->ConnectionId && r2->RequestId != r1->RequestId);
    CHECK(r2->Verb == HttpVerbPOST && strcmp(r2->pRawUrl, "/p2") == 0);

    /* Overlapped HttpReceiveRequestEntityBody with FILL_BUFFER pends until full 10 bytes arrive */
    char body[10];
    memset(body, 0, sizeof body);
    CHECK(HttpReceiveRequestEntityBody(q, r2->RequestId, HTTP_RECEIVE_REQUEST_ENTITY_BODY_FLAG_FILL_BUFFER,
                                       body, sizeof body, NULL, &ov1) == ERROR_IO_PENDING);
    CHECK(send_all(cli, "1234", 4) == 4);
    CHECK(WaitForSingleObject(ov1.hEvent, 60) == WAIT_TIMEOUT);
    CHECK(send_all(cli, "567890", 6) == 6);
    CHECK(WaitForSingleObject(ov1.hEvent, 5000) == WAIT_OBJECT_0);
    DWORD got = 0;
    CHECK(GetOverlappedResult(q, &ov1, &got, FALSE) && got == 10 && memcmp(body, "1234567890", 10) == 0);
    CHECK(HttpReceiveRequestEntityBody(q, r2->RequestId, 0, body, sizeof body, NULL, &ov1) == ERROR_HANDLE_EOF);

    CHECK(HttpSendHttpResponse(q, r2->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    CHECK(recv_until_eof_or_full(cli, rbuf, sizeof rbuf) > 0);
    closesocket(cli);

    /* Closing handle cancels pending overlapped receive with ERROR_OPERATION_ABORTED */
    CHECK(HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)buf1, sizeof buf1, NULL, &ov1) == ERROR_IO_PENDING);
    CHECK(CloseHandle(q));
    CHECK(WaitForSingleObject(ov1.hEvent, 5000) == WAIT_OBJECT_0);
    CHECK(!GetOverlappedResult(q, &ov1, &got, FALSE) && GetLastError() == ERROR_OPERATION_ABORTED);

    /* 2) V2 state Inactive -> 503, unbind -> 503, rebind to queue2 -> 200 */
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    HTTP_SERVER_SESSION_ID sess = 0;
    HTTP_URL_GROUP_ID grp = 0;
    HANDLE q1 = NULL, q2 = NULL;
    CHECK(HttpCreateServerSession(v2, &sess, 0) == NO_ERROR);
    CHECK(HttpCreateUrlGroup(sess, &grp, 0) == NO_ERROR);
    CHECK(HttpCreateRequestQueue(v2, NULL, NULL, 0, &q1) == NO_ERROR);
    CHECK(HttpCreateRequestQueue(v2, NULL, NULL, 0, &q2) == NO_ERROR);
    port = add_url_v2_ephemeral(grp, L"http://127.0.0.1:%u/state/", 0x55AAULL, url, 128);
    CHECK(port != 0);

    HTTP_BINDING_INFO bi;
    memset(&bi, 0, sizeof bi);
    bi.Flags.Present = 1; bi.RequestQueueHandle = q1;
    CHECK(HttpSetUrlGroupProperty(grp, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR);

    /* Mark group Inactive -> client receives 503 */
    HTTP_STATE_INFO si;
    memset(&si, 0, sizeof si);
    si.Flags.Present = 1; si.State = HttpEnabledStateInactive;
    CHECK(HttpSetUrlGroupProperty(grp, HttpServerStateProperty, &si, sizeof si) == NO_ERROR);

    cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    char gwire[128];
    int glen = snprintf(gwire, sizeof gwire, "GET /state/x HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)port);
    CHECK(send_all(cli, gwire, glen) == glen);
    CHECK(recv_until_eof_or_full(cli, rbuf, sizeof rbuf) > 0);
    CHECK(strncmp(rbuf, "HTTP/1.1 503 ", 13) == 0);
    closesocket(cli);

    /* Re-enable, unbind (Flags.Present = 0) -> 503, then rebind to q2 -> 200 */
    si.State = HttpEnabledStateActive;
    CHECK(HttpSetUrlGroupProperty(grp, HttpServerStateProperty, &si, sizeof si) == NO_ERROR);
    bi.Flags.Present = 0; bi.RequestQueueHandle = NULL;
    CHECK(HttpSetUrlGroupProperty(grp, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR);
    cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    CHECK(send_all(cli, gwire, glen) == glen);
    CHECK(recv_until_eof_or_full(cli, rbuf, sizeof rbuf) > 0);
    CHECK(strncmp(rbuf, "HTTP/1.1 503 ", 13) == 0);
    closesocket(cli);

    bi.Flags.Present = 1; bi.RequestQueueHandle = q2;
    CHECK(HttpSetUrlGroupProperty(grp, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR);
    cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    CHECK(send_all(cli, gwire, glen) == glen);
    ULONG ugot = 0;
    CHECK(HttpReceiveHttpRequest(q2, HTTP_NULL_ID, 0, (PHTTP_REQUEST)buf2, sizeof buf2, &ugot, NULL) == NO_ERROR);
    CHECK(r2->UrlContext == 0x55AAULL);
    CHECK(HttpSendHttpResponse(q2, r2->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    CHECK(recv_until_eof_or_full(cli, rbuf, sizeof rbuf) > 0);
    CHECK(strncmp(rbuf, "HTTP/1.1 200 OK\r\n", 17) == 0);
    closesocket(cli);

    CloseHandle(ov1.hEvent);
    CloseHandle(ov2.hEvent);
    CHECK(HttpCloseRequestQueue(q1) == NO_ERROR);
    CHECK(HttpCloseRequestQueue(q2) == NO_ERROR);
    CHECK(HttpCloseServerSession(sess) == NO_ERROR);
}

struct winhttp_srv_ctx {
    HANDLE queue;
    int ok;
};

static DWORD WINAPI winhttp_srv_thread(LPVOID param)
{
    struct winhttp_srv_ctx *c = (struct winhttp_srv_ctx *)param;
    BYTE buf[4096];
    HTTP_REQUEST_V2 *req = (HTTP_REQUEST_V2 *)buf;
    ULONG got = 0;
    if (HttpReceiveHttpRequest(c->queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req, sizeof buf, &got, NULL) != NO_ERROR)
        return 0;
    if (req->Verb != HttpVerbGET || wcscmp(req->CookedUrl.pQueryString, L"?token=xyz") != 0)
        return 0;
    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200;
    resp.pReason = "OK";
    resp.ReasonLength = 2;
    resp.Headers.KnownHeaders[HttpHeaderContentType].pRawValue = "text/plain";
    resp.Headers.KnownHeaders[HttpHeaderContentType].RawValueLength = 10;
    HTTP_DATA_CHUNK ch = { 0 };
    ch.DataChunkType = HttpDataChunkFromMemory;
    ch.FromMemory.pBuffer = (void *)"winhttp-ok";
    ch.FromMemory.BufferLength = 10;
    resp.EntityChunkCount = 1;
    resp.pEntityChunks = &ch;
    if (HttpSendHttpResponse(c->queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, NULL, NULL) != NO_ERROR)
        return 0;
    c->ok = 1;
    return 0;
}

static void test_winhttp_client_interoperability(void)
{
    HINTERNET hSession = WinHttpOpen(L"TitaniaHttpApiTest/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY,
                                     WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0);
    if (!hSession) return; /* libcurl unavailable in minimal environment */

    HANDLE queue = NULL;
    CHECK(HttpCreateHttpHandle(&queue, 0) == NO_ERROR);
    WCHAR url[128];
    unsigned short port = add_url_v1_ephemeral(queue, L"http://127.0.0.1:%u/cb/", url, 128);
    CHECK(port != 0);

    struct winhttp_srv_ctx ctx = { queue, 0 };
    HANDLE th = CreateThread(NULL, 0, winhttp_srv_thread, &ctx, 0, NULL);
    CHECK(th != NULL);

    HINTERNET hConn = WinHttpConnect(hSession, L"127.0.0.1", port, 0);
    CHECK(hConn != NULL);
    HINTERNET hReq = WinHttpOpenRequest(hConn, L"GET", L"/cb/auth?token=xyz", NULL,
                                        WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, 0);
    CHECK(hReq != NULL);
    CHECK(WinHttpSendRequest(hReq, WINHTTP_NO_ADDITIONAL_HEADERS, 0, WINHTTP_NO_REQUEST_DATA, 0, 0, 0));
    CHECK(WinHttpReceiveResponse(hReq, NULL));

    DWORD status = 0, slen = sizeof status;
    CHECK(WinHttpQueryHeaders(hReq, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                              WINHTTP_HEADER_NAME_BY_INDEX, &status, &slen, WINHTTP_NO_HEADER_INDEX));
    CHECK(status == 200);

    char body[64] = { 0 };
    DWORD rd = 0;
    CHECK(WinHttpReadData(hReq, body, sizeof body - 1, &rd) && rd == 10 && memcmp(body, "winhttp-ok", 10) == 0);

    WinHttpCloseHandle(hReq);
    WinHttpCloseHandle(hConn);
    WinHttpCloseHandle(hSession);

    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CHECK(ctx.ok == 1);
    CloseHandle(th);
    CHECK(HttpRemoveUrl(queue, url) == NO_ERROR);
    CHECK(CloseHandle(queue));
}

static void test_relative_routing_longest_prefix(void)
{
    HANDLE q1 = NULL, q2 = NULL;
    CHECK(HttpCreateHttpHandle(&q1, 0) == NO_ERROR);
    CHECK(HttpCreateHttpHandle(&q2, 0) == NO_ERROR);

    WCHAR u1[128], u2[128];
    unsigned short port = add_url_v1_ephemeral(q1, L"http://localhost:%u/", u1, 128);
    CHECK(port != 0);
    swprintf(u2, 128, L"http://localhost:%u/api/v1/", (unsigned)port);
    CHECK(HttpAddUrl(q2, u2, NULL) == NO_ERROR);

    SOCKET cli = connect_loopback(port);
    CHECK(cli != INVALID_SOCKET);
    char req_wire[256];
    BYTE req_buf[2048];
    HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)req_buf;
    HTTP_RESPONSE resp;
    memset(&resp, 0, sizeof resp);
    resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;

    /* /other -> q1 */
    int n = snprintf(req_wire, sizeof req_wire, "GET /other HTTP/1.1\r\nHost: localhost:%u\r\n\r\n", (unsigned)port);
    CHECK(send_all(cli, req_wire, n) == n);
    ULONG got = 0;
    CHECK(HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL) == NO_ERROR);
    CHECK(strcmp(req->pRawUrl, "/other") == 0);
    CHECK(HttpSendHttpResponse(q1, req->RequestId, 0, &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    char rbuf[512];
    CHECK(recv_http_response(cli, rbuf, sizeof rbuf) > 0);

    /* /api/v1/items?x=1 -> q2 (longer prefix wins!) */
    n = snprintf(req_wire, sizeof req_wire, "GET /api/v1/items?x=1 HTTP/1.1\r\nHost: localhost:%u\r\n\r\n", (unsigned)port);
    CHECK(send_all(cli, req_wire, n) == n);
    CHECK(HttpReceiveHttpRequest(q2, HTTP_NULL_ID, 0, (PHTTP_REQUEST)req_buf, sizeof req_buf, &got, NULL) == NO_ERROR);
    CHECK(strcmp(req->pRawUrl, "/api/v1/items?x=1") == 0);
    CHECK(HttpSendHttpResponse(q2, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT, &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
    CHECK(recv_until_eof_or_full(cli, rbuf, sizeof rbuf) > 0);

    closesocket(cli);
    CHECK(HttpRemoveUrl(q1, u1) == NO_ERROR);
    CHECK(HttpRemoveUrl(q2, u2) == NO_ERROR);
    CHECK(CloseHandle(q1));
    CHECK(CloseHandle(q2));
}

/* Regression tests for review findings H1, H7, N1, M5 */
static void test_error_responses_and_smuggling_h1_h7_m5(void)
{
    HANDLE q_api = NULL, q_root = NULL;
    CHECK(HttpCreateHttpHandle(&q_api, 0) == NO_ERROR);
    CHECK(HttpCreateHttpHandle(&q_root, 0) == NO_ERROR);

    WCHAR u_api[128], u_bad[128], u_root[128];
    unsigned short port = add_url_v1_ephemeral(q_api, L"http://127.0.0.1:%u/api/", u_api, 128);
    CHECK(port != 0);

    /* M5: URL prefix validation normalizes missing trailing '/' on v1, rejects '//' and dot segments */
    swprintf(u_bad, 128, L"http://127.0.0.1:%u/notrail", (unsigned)port);
    CHECK(HttpAddUrl(q_api, u_bad, NULL) == NO_ERROR);
    CHECK(HttpRemoveUrl(q_api, u_bad) == NO_ERROR);
    swprintf(u_bad, 128, L"http://127.0.0.1:%u//bad/", (unsigned)port);
    CHECK(HttpAddUrl(q_api, u_bad, NULL) == ERROR_INVALID_PARAMETER);
    swprintf(u_bad, 128, L"http://127.0.0.1:%u/a/../b/", (unsigned)port);
    CHECK(HttpAddUrl(q_api, u_bad, NULL) == ERROR_INVALID_PARAMETER);

    /* Helper: send raw wire request and verify expected status prefix */
    struct { const char *label; const char *req_fmt; const char *expect; } cases[] = {
        { "404 unmatched (H1)",
          "GET /nope HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
          "HTTP/1.1 404 " },
        { "404 repeat (H1 UAF check)",
          "GET /still-nope HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
          "HTTP/1.1 404 " },
        { "CL + TE smuggling (H7)",
          "POST /api/x HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
          "HTTP/1.1 400 " },
        { "duplicate Content-Length (H7)",
          "POST /api/x HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: 5\r\nContent-Length: 5\r\n\r\nhello",
          "HTTP/1.1 400 " },
        { "duplicate Host (H7)",
          "GET /api/x HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nHost: 127.0.0.1:80\r\n\r\n",
          "HTTP/1.1 400 " },
        { "non-final chunked TE (H7)",
          "POST /api/x HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nTransfer-Encoding: chunked, gzip\r\n\r\n0\r\n\r\n",
          "HTTP/1.1 400 " },
        { "unsupported TE gzip (H7)",
          "POST /api/x HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nTransfer-Encoding: gzip\r\n\r\n",
          "HTTP/1.1 501 " },
        { "HTTP/2.0 version (N1)",
          "GET /api/x HTTP/2.0\r\nHost: 127.0.0.1:%u\r\n\r\n",
          "HTTP/1.1 505 " },
        { "HTTP/0.9 version (N1)",
          "GET /api/x HTTP/0.9\r\nHost: 127.0.0.1:%u\r\n\r\n",
          "HTTP/1.1 400 " },
        { "mismatched Host port (M5)",
          "GET /api/x HTTP/1.1\r\nHost: 127.0.0.1:9999\r\n\r\n",
          "HTTP/1.1 400 " },
        { "path escapes root (M5)",
          "GET /../escape HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n",
          "HTTP/1.1 400 " },
    };

    for (size_t i = 0; i < sizeof cases / sizeof cases[0]; i++) {
        SOCKET s = connect_loopback(port);
        CHECK(s != INVALID_SOCKET);
        char wire[512];
        int n = snprintf(wire, sizeof wire, cases[i].req_fmt, (unsigned)port);
        CHECK(send_all(s, wire, n) == n);
        char rbuf[512];
        int rn = recv_until_eof_or_full(s, rbuf, sizeof rbuf);
        if (rn <= 0 || strncmp(rbuf, cases[i].expect, strlen(cases[i].expect)) != 0) {
            printf("FAIL line %d: case '%s' got %d bytes: %.60s\n", __LINE__, cases[i].label, rn, rbuf);
            fails++;
        }
        closesocket(s);
    }

    /* headers in small pieces (the blank line split too) parse as one request; a bad header line in them still gets
     * 400 once the block is complete (the block's end is searched from where the last read stopped) */
    for (int bad = 0; bad < 2; bad++) {
        SOCKET s = connect_loopback(port);
        CHECK(s != INVALID_SOCKET);
        char wire[2048];
        int n = snprintf(wire, sizeof wire, "GET /nope HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n%sX-Pad: ", (unsigned)port, bad ? "Bad Header\r\n" : "");
        for (int i = 0; i < 1500; i++) wire[n++] = 'a';
        memcpy(wire + n, "\r\n\r\n", 4); n += 4;
        for (int off = 0; off < n; ) {
            int k = n - off < 7 ? n - off : 7;
            CHECK(send_all(s, wire + off, k) == k);
            off += k;
            if (off % 70 == 0) Sleep(1);
        }
        char rbuf[512];
        int rn = recv_until_eof_or_full(s, rbuf, sizeof rbuf);
        CHECK(rn > 0 && strncmp(rbuf, bad ? "HTTP/1.1 400 " : "HTTP/1.1 404 ", 13) == 0);
        closesocket(s);
    }

    /* H1: 503 Service Unavailable on unbound v2 URL group */
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0;
    WCHAR u_503[128];
    CHECK(HttpCreateServerSession(v2, &sid, 0) == NO_ERROR);
    CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR);
    swprintf(u_503, 128, L"http://127.0.0.1:%u/disabled/", (unsigned)port);
    CHECK(HttpAddUrlToUrlGroup(gid, u_503, 0, 0) == NO_ERROR);
    {
        SOCKET s = connect_loopback(port);
        CHECK(s != INVALID_SOCKET);
        char wire[256];
        int n = snprintf(wire, sizeof wire, "GET /disabled/test HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)port);
        CHECK(send_all(s, wire, n) == n);
        char rbuf[512];
        int rn = recv_until_eof_or_full(s, rbuf, sizeof rbuf);
        CHECK(rn > 0 && strncmp(rbuf, "HTTP/1.1 503 ", 13) == 0);
        closesocket(s);
    }
    CHECK(HttpCloseUrlGroup(gid) == NO_ERROR);
    CHECK(HttpCloseServerSession(sid) == NO_ERROR);

    /* M5: dot-segment normalization routes /api/../other to q_root (NOT q_api) */
    swprintf(u_root, 128, L"http://127.0.0.1:%u/", (unsigned)port);
    CHECK(HttpAddUrl(q_root, u_root, NULL) == NO_ERROR);
    {
        SOCKET s = connect_loopback(port);
        CHECK(s != INVALID_SOCKET);
        char wire[256];
        int n = snprintf(wire, sizeof wire, "GET /api/../other HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)port);
        CHECK(send_all(s, wire, n) == n);
        BYTE rbuf[2048];
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(q_root, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)rbuf;
        CHECK(req->CookedUrl.AbsPathLength == 6 * sizeof(WCHAR) &&
              wcsncmp(req->CookedUrl.pAbsPath, L"/other", 6) == 0);
        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
        CHECK(HttpSendHttpResponse(q_root, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
                                   &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
        char resp_wire[512];
        CHECK(recv_until_eof_or_full(s, resp_wire, sizeof resp_wire) > 0 &&
              strncmp(resp_wire, "HTTP/1.1 200 ", 13) == 0);
        closesocket(s);
    }

    CHECK(HttpRemoveUrl(q_root, u_root) == NO_ERROR);
    CHECK(HttpRemoveUrl(q_api, u_api) == NO_ERROR);

    /* H7: chunked bad trailer & bare CR in chunk size line -> ERROR_NETNAME_DELETED */
    {
        unsigned short cp = add_url_v1_ephemeral(q_api, L"http://127.0.0.1:%u/chkerr/", u_api, 128);
        CHECK(cp != 0);
        const char *bad_bodies[] = {
            "0\r\nInvalidTrailerWithoutColon\r\n\r\n",
            "1;ext\rbad\r\na\r\n0\r\n\r\n",
        };
        for (size_t i = 0; i < 2; i++) {
            SOCKET s = connect_loopback(cp);
            CHECK(s != INVALID_SOCKET);
            char wire[512];
            int n = snprintf(wire, sizeof wire,
                             "POST /chkerr/ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nTransfer-Encoding: chunked\r\n\r\n%s",
                             (unsigned)cp, bad_bodies[i]);
            CHECK(send_all(s, wire, n) == n);
            BYTE rbuf[2048];
            ULONG got = 0;
            CHECK(HttpReceiveHttpRequest(q_api, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL) == NO_ERROR);
            HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)rbuf;
            BYTE btmp[64];
            ULONG bgot = 0;
            CHECK(HttpReceiveRequestEntityBody(q_api, req->RequestId, 0, btmp, sizeof btmp, &bgot, NULL) == ERROR_NETNAME_DELETED);
            closesocket(s);
        }
        CHECK(HttpRemoveUrl(q_api, u_api) == NO_ERROR);
    }

    /* L4: IPv6 URL canonicalization ([::1] vs [0:0::1]) */
    {
        WCHAR u6a[128], u6b[128];
        unsigned short p6 = pick_free_port();
        if (p6) {
            swprintf(u6a, 128, L"http://[::1]:%u/v6/", (unsigned)p6);
            swprintf(u6b, 128, L"http://[0:0::1]:%u/v6/", (unsigned)p6);
            if (HttpAddUrl(q_api, u6a, NULL) == NO_ERROR) {
                CHECK(HttpAddUrl(q_api, u6b, NULL) == ERROR_ALREADY_EXISTS);
                CHECK(HttpRemoveUrl(q_api, u6b) == NO_ERROR);
            }
        }
    }

    CHECK(CloseHandle(q_root));
    CHECK(CloseHandle(q_api));
}

struct large_cli_ctx {
    unsigned short port;
    int mode;      /* 0 = 320KB keepalive + 2nd GET, 1 = 320KB + SHUT_WR, 2 = 300KB staggered FILL_BUFFER, 3 = recv 640KB resp */
    size_t size;
    int ok;
};

static DWORD WINAPI large_cli_thread(void *arg)
{
    struct large_cli_ctx *c = (struct large_cli_ctx *)arg;
    SOCKET s = connect_loopback(c->port);
    if (s == INVALID_SOCKET) return 1;

    char *payload = (char *)malloc(c->size);
    if (!payload) { closesocket(s); return 1; }
    for (size_t i = 0; i < c->size; i++)
        payload[i] = (char)((i * 131 + 17) & 0xFF);

    if (c->mode == 0 || c->mode == 1 || c->mode == 2) {
        char hdr[256];
        int hn = snprintf(hdr, sizeof hdr,
                          "POST /big/ HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nContent-Length: %lu\r\n\r\n",
                          (unsigned)c->port, (unsigned long)c->size);
        if (send_all(s, hdr, hn) != hn) goto out;
        if (c->mode == 2) {
            size_t off = 0;
            while (off < c->size) {
                size_t step = c->size - off > 20480 ? 20480 : c->size - off;
                if (send_all(s, payload + off, (int)step) != (int)step) goto out;
                off += step;
                Sleep(1);
            }
        } else {
            if (send_all(s, payload, (int)c->size) != (int)c->size) goto out;
        }
        if (c->mode == 1)
            shutdown(s, SD_SEND);

        char rbuf[512];
        if (c->mode == 0) {
            int rn = recv_http_response(s, rbuf, sizeof rbuf);
            if (rn <= 0 || strstr(rbuf, "200 OK") == NULL) goto out;
            /* Send a 2nd request on the SAME keep-alive socket! */
            char req2[256];
            int n2 = snprintf(req2, sizeof req2,
                              "GET /big/second HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                              (unsigned)c->port);
            if (send_all(s, req2, n2) != n2) goto out;
            rn = recv_until_eof_or_full(s, rbuf, sizeof rbuf);
            if (rn > 0 && strstr(rbuf, "SECOND-OK") != NULL) c->ok = 1;
        } else {
            int rn = recv_until_eof_or_full(s, rbuf, sizeof rbuf);
            if (rn > 0 && strstr(rbuf, "BIG-OK") != NULL) c->ok = 1;
        }
    } else if (c->mode == 3) {
        char req[256];
        int n = snprintf(req, sizeof req,
                         "GET /big/download HTTP/1.1\r\nHost: 127.0.0.1:%u\r\nConnection: close\r\n\r\n",
                         (unsigned)c->port);
        if (send_all(s, req, n) != n) goto out;
        size_t cap = c->size + 4096;
        char *rbuf = (char *)malloc(cap);
        if (rbuf) {
            size_t total = 0;
            while (total < cap) {
                int r = recv(s, rbuf + total, (int)(cap - total), 0);
                if (r <= 0) break;
                total += (size_t)r;
            }
            char *sep = NULL;
            for (size_t i = 0; i + 3 < total; i++) {
                if (rbuf[i] == '\r' && rbuf[i+1] == '\n' && rbuf[i+2] == '\r' && rbuf[i+3] == '\n') {
                    sep = rbuf + i + 4;
                    break;
                }
            }
            if (sep && (size_t)(rbuf + total - sep) == c->size && memcmp(sep, payload, c->size) == 0)
                c->ok = 1;
            free(rbuf);
        }
    }

out:
    free(payload);
    closesocket(s);
    return 0;
}

/* Regression tests for review findings H2 (>256KB keep-alive, SHUT_WR, FILL_BUFFER) & M1 (640KB tx) */
static void test_large_body_keepalive_shutwr_and_fill_buffer_h2_m1(void)
{
    HANDLE queue = NULL;
    CHECK(HttpCreateHttpHandle(&queue, 0) == NO_ERROR);
    WCHAR url[128];
    unsigned short port = add_url_v1_ephemeral(queue, L"http://127.0.0.1:%u/big/", url, 128);
    CHECK(port != 0);

    /* Case 1 (H2): 320 KB POST body on keep-alive + 2nd request on same connection */
    {
        const size_t sz = 320 * 1024;
        struct large_cli_ctx ctx = { port, 0, sz, 0 };
        HANDLE th = CreateThread(NULL, 0, large_cli_thread, &ctx, 0, NULL);
        CHECK(th != NULL);

        BYTE rbuf[4096];
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, HTTP_RECEIVE_REQUEST_FLAG_COPY_BODY,
                                     (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)rbuf;
        char *acc = (char *)malloc(sz + 64);
        CHECK(acc != NULL);
        size_t total = 0;
        if (req->EntityChunkCount == 1 && req->pEntityChunks[0].DataChunkType == HttpDataChunkFromMemory) {
            size_t n = req->pEntityChunks[0].FromMemory.BufferLength;
            if (total + n <= sz) memcpy(acc + total, req->pEntityChunks[0].FromMemory.pBuffer, n);
            total += n;
        }
        BYTE chunk[32768];
        for (;;) {
            ULONG cb = 0;
            ULONG r = HttpReceiveRequestEntityBody(queue, req->RequestId, 0, chunk, sizeof chunk, &cb, NULL);
            if (r == ERROR_HANDLE_EOF) break;
            CHECK(r == NO_ERROR && cb > 0);
            if (r != NO_ERROR) break;
            if (total + cb <= sz) memcpy(acc + total, chunk, cb);
            total += cb;
        }
        CHECK(total == sz);
        int match = 1;
        for (size_t i = 0; i < sz && total == sz; i++)
            if (acc[i] != (char)((i * 131 + 17) & 0xFF)) { match = 0; break; }
        CHECK(match == 1);
        free(acc);

        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
        CHECK(HttpSendHttpResponse(queue, req->RequestId, 0, &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);

        /* Receive 2nd keep-alive request */
        CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL) == NO_ERROR);
        CHECK(strcmp(req->pRawUrl, "/big/second") == 0);
        HTTP_DATA_CHUNK dc;
        memset(&dc, 0, sizeof dc);
        dc.DataChunkType = HttpDataChunkFromMemory;
        dc.FromMemory.pBuffer = (void *)"SECOND-OK";
        dc.FromMemory.BufferLength = 9;
        resp.EntityChunkCount = 1; resp.pEntityChunks = &dc;
        CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
                                   &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);

        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CHECK(ctx.ok == 1);
        CloseHandle(th);
    }

    /* Case 2 (H2): 320 KB POST body followed immediately by SHUT_WR */
    {
        const size_t sz = 320 * 1024;
        struct large_cli_ctx ctx = { port, 1, sz, 0 };
        HANDLE th = CreateThread(NULL, 0, large_cli_thread, &ctx, 0, NULL);
        CHECK(th != NULL);

        BYTE rbuf[2048];
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)rbuf;
        char *acc = (char *)malloc(sz + 64);
        CHECK(acc != NULL);
        size_t total = 0;
        BYTE chunk[16384];
        for (;;) {
            ULONG cb = 0;
            ULONG r = HttpReceiveRequestEntityBody(queue, req->RequestId, 0, chunk, sizeof chunk, &cb, NULL);
            if (r == ERROR_HANDLE_EOF) break;
            CHECK(r == NO_ERROR && cb > 0);
            if (r != NO_ERROR) break;
            if (total + cb <= sz) memcpy(acc + total, chunk, cb);
            total += cb;
        }
        CHECK(total == sz);
        int match = 1;
        for (size_t i = 0; i < sz && total == sz; i++)
            if (acc[i] != (char)((i * 131 + 17) & 0xFF)) { match = 0; break; }
        CHECK(match == 1);
        free(acc);

        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
        HTTP_DATA_CHUNK dc;
        memset(&dc, 0, sizeof dc);
        dc.DataChunkType = HttpDataChunkFromMemory;
        dc.FromMemory.pBuffer = (void *)"BIG-OK";
        dc.FromMemory.BufferLength = 6;
        resp.EntityChunkCount = 1; resp.pEntityChunks = &dc;
        CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
                                   &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);

        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CHECK(ctx.ok == 1);
        CloseHandle(th);
    }

    /* Case 3 (H2): HTTP_RECEIVE_REQUEST_ENTITY_BODY_FLAG_FILL_BUFFER with buf_len > 256 KB */
    {
        const size_t sz = 300 * 1024;
        struct large_cli_ctx ctx = { port, 2, sz, 0 };
        HANDLE th = CreateThread(NULL, 0, large_cli_thread, &ctx, 0, NULL);
        CHECK(th != NULL);

        BYTE rbuf[2048];
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)rbuf;

        char *big = (char *)malloc(sz);
        CHECK(big != NULL);
        ULONG cb = 0;
        ULONG r = HttpReceiveRequestEntityBody(queue, req->RequestId,
                                               HTTP_RECEIVE_REQUEST_ENTITY_BODY_FLAG_FILL_BUFFER,
                                               big, (ULONG)sz, &cb, NULL);
        CHECK(r == NO_ERROR && cb == (ULONG)sz);
        int match = 1;
        for (size_t i = 0; i < sz && cb == (ULONG)sz; i++)
            if (big[i] != (char)((i * 131 + 17) & 0xFF)) { match = 0; break; }
        CHECK(match == 1);
        ULONG eof_cb = 99;
        CHECK(HttpReceiveRequestEntityBody(queue, req->RequestId, 0, big, 64, &eof_cb, NULL) == ERROR_HANDLE_EOF);
        free(big);

        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
        HTTP_DATA_CHUNK dc;
        memset(&dc, 0, sizeof dc);
        dc.DataChunkType = HttpDataChunkFromMemory;
        dc.FromMemory.pBuffer = (void *)"BIG-OK";
        dc.FromMemory.BufferLength = 6;
        resp.EntityChunkCount = 1; resp.pEntityChunks = &dc;
        CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
                                   &resp, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);

        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CHECK(ctx.ok == 1);
        CloseHandle(th);
    }

    /* Case 4 (M1): 640 KB response sent through tx_off cursor */
    {
        const size_t sz = 640 * 1024;
        struct large_cli_ctx ctx = { port, 3, sz, 0 };
        HANDLE th = CreateThread(NULL, 0, large_cli_thread, &ctx, 0, NULL);
        CHECK(th != NULL);

        BYTE rbuf[2048];
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(queue, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)rbuf;

        char *payload = (char *)malloc(sz);
        CHECK(payload != NULL);
        for (size_t i = 0; i < sz; i++) payload[i] = (char)((i * 131 + 17) & 0xFF);
        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
        HTTP_DATA_CHUNK dc;
        memset(&dc, 0, sizeof dc);
        dc.DataChunkType = HttpDataChunkFromMemory;
        dc.FromMemory.pBuffer = payload;
        dc.FromMemory.BufferLength = (ULONG)sz;
        resp.EntityChunkCount = 1; resp.pEntityChunks = &dc;
        ULONG sent = 0;
        CHECK(HttpSendHttpResponse(queue, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
                                   &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR);
        CHECK(sent > (ULONG)sz);
        free(payload);

        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0);
        CHECK(ctx.ok == 1);
        CloseHandle(th);
    }

    CHECK(HttpRemoveUrl(queue, url) == NO_ERROR);
    CHECK(CloseHandle(queue));
}

/* Regression tests for review findings H3, M3, M6, L1, L3, L5 */
static void test_probes_and_api_hardening_h3_m3_m6_l1_l3_l5(void)
{
    HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
    HANDLE q1 = NULL, q2 = NULL;
    HTTP_SERVER_SESSION_ID sid = 0;
    HTTP_URL_GROUP_ID gid = 0;

    CHECK(HttpCreateHttpHandle(&q1, 0) == NO_ERROR);
    CHECK(HttpCreateRequestQueue(v2, NULL, NULL, 0, &q2) == NO_ERROR);
    CHECK(HttpCreateServerSession(v2, &sid, 0) == NO_ERROR);
    CHECK(HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR);

    /* H3: Unmapped / read-only caller pointers return ERROR_NOACCESS without deadlocking g_mu */
    void *noacc = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    void *ro = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL);

    BYTE valid_req_buf[2048];
    HANDLE qtmp = NULL;
    CHECK(HttpCreateHttpHandle((HANDLE *)ro, 0) == ERROR_NOACCESS);
    CHECK(HttpCreateServerSession(v2, (PHTTP_SERVER_SESSION_ID)ro, 0) == ERROR_NOACCESS);
    CHECK(HttpCreateUrlGroup(sid, (PHTTP_URL_GROUP_ID)ro, 0) == ERROR_NOACCESS);
    CHECK(HttpAddUrl(q1, (PCWSTR)noacc, NULL) == ERROR_NOACCESS);
    CHECK(HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)ro, 4096, NULL, NULL) == ERROR_NOACCESS);
    CHECK(HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)valid_req_buf, sizeof valid_req_buf,
                                 (PULONG)ro, NULL) == ERROR_NOACCESS);
    CHECK(HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)valid_req_buf, sizeof valid_req_buf,
                                 NULL, (LPOVERLAPPED)ro) == ERROR_NOACCESS);
    CHECK(HttpReceiveRequestEntityBody(q1, 1, 0, ro, 64, NULL, NULL) == ERROR_NOACCESS);
    CHECK(HttpSendHttpResponse(q1, 1, 0, (PHTTP_RESPONSE)noacc, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_NOACCESS);
    CHECK(HttpCreateRequestQueue(v2, (PCWSTR)noacc, NULL, 0, &qtmp) == ERROR_NOACCESS);
    CHECK(HttpCreateRequestQueue(v2, NULL, (PSECURITY_ATTRIBUTES)noacc, 0, &qtmp) == ERROR_NOACCESS);
    CHECK(HttpSetRequestQueueProperty(q2, HttpServerQueueLengthProperty, noacc, sizeof(ULONG), 0, NULL) == ERROR_NOACCESS);

    /* Verify g_mu is NOT deadlocked after all ERROR_NOACCESS probes */
    CHECK(HttpCreateHttpHandle(&qtmp, 0) == NO_ERROR && qtmp != NULL);
    CHECK(CloseHandle(qtmp));
    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);

    /* L3: v1 / v2 queue compatibility */
    WCHAR url[128];
    unsigned short port = add_url_v1_ephemeral(q1, L"http://127.0.0.1:%u/chk/", url, 128);
    CHECK(port != 0);
    CHECK(HttpAddUrl(q2, url, NULL) == ERROR_INVALID_PARAMETER);
    CHECK(HttpRemoveUrl(q2, url) == ERROR_INVALID_PARAMETER);
    {
        HTTP_BINDING_INFO bi;
        memset(&bi, 0, sizeof bi);
        bi.Flags.Present = 1;
        bi.RequestQueueHandle = q1;
        CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi) == ERROR_INVALID_PARAMETER);
    }

    /* L5: ov.hEvent is NOT reset when HttpReceiveHttpRequest fails immediately */
    {
        OVERLAPPED ov;
        memset(&ov, 0, sizeof ov);
        ov.hEvent = CreateEventW(NULL, TRUE, TRUE, NULL); /* pre-signaled */
        CHECK(ov.hEvent != NULL);
        CHECK(HttpReceiveHttpRequest(q1, 0x12345678ULL, 0, (PHTTP_REQUEST)valid_req_buf,
                                     sizeof valid_req_buf, NULL, &ov) == ERROR_CONNECTION_INVALID);
        CHECK(WaitForSingleObject(ov.hEvent, 0) == WAIT_OBJECT_0);
        CloseHandle(ov.hEvent);
    }

    /* M3 & M6: response validation (CRLF, empty header name, Content-Length in unknown, MORE_DATA Connection: close,
     * and ChunkFromFileHandle rejecting pipe & out-of-range ByteRange) */
    {
        SOCKET s = connect_loopback(port);
        CHECK(s != INVALID_SOCKET);
        char wire[256];
        int n = snprintf(wire, sizeof wire, "GET /chk/a HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)port);
        CHECK(send_all(s, wire, n) == n);
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)valid_req_buf,
                                     sizeof valid_req_buf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)valid_req_buf;

        /* M6: reject CRLF in reason, CRLF in header value, empty unknown header name */
        HTTP_RESPONSE bad;
        memset(&bad, 0, sizeof bad);
        bad.StatusCode = 200; bad.pReason = "OK\r\nX-Inject: 1"; bad.ReasonLength = 15;
        CHECK(HttpSendHttpResponse(q1, req->RequestId, 0, &bad, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_PARAMETER);

        memset(&bad, 0, sizeof bad);
        bad.StatusCode = 200; bad.pReason = "OK"; bad.ReasonLength = 2;
        bad.Headers.KnownHeaders[HttpHeaderContentType].pRawValue = "text/plain\r\nEvil: 1";
        bad.Headers.KnownHeaders[HttpHeaderContentType].RawValueLength = 19;
        CHECK(HttpSendHttpResponse(q1, req->RequestId, 0, &bad, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_PARAMETER);

        HTTP_UNKNOWN_HEADER bad_uh;
        memset(&bad_uh, 0, sizeof bad_uh);
        bad_uh.NameLength = 0; bad_uh.pName = "";
        bad_uh.RawValueLength = 1; bad_uh.pRawValue = "x";
        memset(&bad, 0, sizeof bad);
        bad.StatusCode = 200; bad.pReason = "OK"; bad.ReasonLength = 2;
        bad.Headers.UnknownHeaderCount = 1; bad.Headers.pUnknownHeaders = &bad_uh;
        CHECK(HttpSendHttpResponse(q1, req->RequestId, 0, &bad, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_PARAMETER);

        /* M3: ChunkFromFileHandle rejects pipe handle and out-of-range ByteRange */
        HANDLE pr = NULL, pw = NULL;
        CHECK(CreatePipe(&pr, &pw, NULL, 0));
        HTTP_DATA_CHUNK fdc;
        memset(&fdc, 0, sizeof fdc);
        fdc.DataChunkType = HttpDataChunkFromFileHandle;
        fdc.FromFileHandle.FileHandle = pr;
        fdc.FromFileHandle.ByteRange.StartingOffset.QuadPart = 0;
        fdc.FromFileHandle.ByteRange.Length.QuadPart = HTTP_BYTE_RANGE_TO_EOF;
        memset(&bad, 0, sizeof bad);
        bad.StatusCode = 200; bad.pReason = "OK"; bad.ReasonLength = 2;
        bad.EntityChunkCount = 1; bad.pEntityChunks = &fdc;
        CHECK(HttpSendHttpResponse(q1, req->RequestId, 0, &bad, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_HANDLE);
        CloseHandle(pr);
        CloseHandle(pw);

        WCHAR tdir[MAX_PATH], tfile[MAX_PATH];
        CHECK(GetTempPathW(MAX_PATH, tdir) > 0);
        CHECK(GetTempFileNameW(tdir, L"htp", 0, tfile) > 0);
        HANDLE fh = CreateFileW(tfile, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE,
                                NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
        CHECK(fh != INVALID_HANDLE_VALUE);
        DWORD wr = 0;
        CHECK(WriteFile(fh, "abcde", 5, &wr, NULL) && wr == 5);
        fdc.FromFileHandle.FileHandle = fh;
        fdc.FromFileHandle.ByteRange.StartingOffset.QuadPart = 2;
        fdc.FromFileHandle.ByteRange.Length.QuadPart = 100; /* past EOF (size=5) */
        CHECK(HttpSendHttpResponse(q1, req->RequestId, 0, &bad, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_PARAMETER);
        fdc.FromFileHandle.ByteRange.StartingOffset.QuadPart = 10; /* past EOF */
        fdc.FromFileHandle.ByteRange.Length.QuadPart = HTTP_BYTE_RANGE_TO_EOF;
        CHECK(HttpSendHttpResponse(q1, req->RequestId, 0, &bad, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_INVALID_PARAMETER);
        CloseHandle(fh);
        DeleteFileW(tfile);

        /* M6: Content-Length in pUnknownHeaders should not produce duplicate Content-Length */
        HTTP_UNKNOWN_HEADER cl_uh;
        cl_uh.pName = "Content-Length"; cl_uh.NameLength = 14;
        cl_uh.pRawValue = "4"; cl_uh.RawValueLength = 1;
        HTTP_DATA_CHUNK mdc;
        memset(&mdc, 0, sizeof mdc);
        mdc.DataChunkType = HttpDataChunkFromMemory;
        mdc.FromMemory.pBuffer = (void *)"test";
        mdc.FromMemory.BufferLength = 4;
        HTTP_RESPONSE okr;
        memset(&okr, 0, sizeof okr);
        okr.StatusCode = 200; okr.pReason = "OK"; okr.ReasonLength = 2;
        okr.Headers.UnknownHeaderCount = 1; okr.Headers.pUnknownHeaders = &cl_uh;
        okr.EntityChunkCount = 1; okr.pEntityChunks = &mdc;
        CHECK(HttpSendHttpResponse(q1, req->RequestId, HTTP_SEND_RESPONSE_FLAG_DISCONNECT,
                                   &okr, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
        char rwire[1024];
        int rn = recv_until_eof_or_full(s, rwire, sizeof rwire);
        CHECK(rn > 0);
        char *first_cl = strstr(rwire, "Content-Length:");
        CHECK(first_cl != NULL && strstr(first_cl + 15, "Content-Length:") == NULL);
        closesocket(s);
    }

    /* M6: MORE_DATA without Content-Length + caller Connection: keep-alive overrides to Connection: close */
    {
        SOCKET s = connect_loopback(port);
        CHECK(s != INVALID_SOCKET);
        char wire[256];
        int n = snprintf(wire, sizeof wire, "GET /chk/stream HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)port);
        CHECK(send_all(s, wire, n) == n);
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(q1, HTTP_NULL_ID, 0, (PHTTP_REQUEST)valid_req_buf,
                                     sizeof valid_req_buf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)valid_req_buf;
        HTTP_RESPONSE sr;
        memset(&sr, 0, sizeof sr);
        sr.StatusCode = 200; sr.pReason = "OK"; sr.ReasonLength = 2;
        sr.Headers.KnownHeaders[HttpHeaderConnection].pRawValue = "keep-alive";
        sr.Headers.KnownHeaders[HttpHeaderConnection].RawValueLength = 10;
        CHECK(HttpSendHttpResponse(q1, req->RequestId, HTTP_SEND_RESPONSE_FLAG_MORE_DATA,
                                   &sr, NULL, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
        HTTP_DATA_CHUNK dc;
        memset(&dc, 0, sizeof dc);
        dc.DataChunkType = HttpDataChunkFromMemory;
        dc.FromMemory.pBuffer = (void *)"body";
        dc.FromMemory.BufferLength = 4;
        CHECK(HttpSendResponseEntityBody(q1, req->RequestId, 0, 1, &dc, NULL, NULL, 0, NULL, NULL) == NO_ERROR);
        char rwire[1024];
        int rn = recv_until_eof_or_full(s, rwire, sizeof rwire);
        CHECK(rn > 0 && strstr(rwire, "Connection: close\r\n") != NULL &&
              strstr(rwire, "keep-alive") == NULL && strstr(rwire, "\r\n\r\nbody") != NULL);
        closesocket(s);
    }

    /* L1: HttpSendHttpResponse after HttpShutdownRequestQueue returns ERROR_OPERATION_ABORTED */
    {
        HTTP_BINDING_INFO bi;
        memset(&bi, 0, sizeof bi);
        bi.Flags.Present = 1;
        bi.RequestQueueHandle = q2;
        CHECK(HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi) == NO_ERROR);
        WCHAR u2[128];
        unsigned short p2 = add_url_v2_ephemeral(gid, L"http://127.0.0.1:%u/shut/", 0, u2, 128);
        CHECK(p2 != 0);
        SOCKET s = connect_loopback(p2);
        CHECK(s != INVALID_SOCKET);
        char wire[256];
        int n = snprintf(wire, sizeof wire, "GET /shut/x HTTP/1.1\r\nHost: 127.0.0.1:%u\r\n\r\n", (unsigned)p2);
        CHECK(send_all(s, wire, n) == n);
        ULONG got = 0;
        CHECK(HttpReceiveHttpRequest(q2, HTTP_NULL_ID, 0, (PHTTP_REQUEST)valid_req_buf,
                                     sizeof valid_req_buf, &got, NULL) == NO_ERROR);
        HTTP_REQUEST_V1 *req = (HTTP_REQUEST_V1 *)valid_req_buf;
        CHECK(HttpShutdownRequestQueue(q2) == NO_ERROR);
        HTTP_RESPONSE resp;
        memset(&resp, 0, sizeof resp);
        resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
        CHECK(HttpSendHttpResponse(q2, req->RequestId, 0, &resp, NULL, NULL, NULL, 0, NULL, NULL) == ERROR_OPERATION_ABORTED);
        closesocket(s);
    }

    CHECK(HttpRemoveUrl(q1, url) == NO_ERROR);
    CHECK(HttpCloseUrlGroup(gid) == NO_ERROR);
    CHECK(HttpCloseServerSession(sid) == NO_ERROR);
    CHECK(HttpCloseRequestQueue(q2) == NO_ERROR);
    CHECK(CloseHandle(q1));
}

int main(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    test_pre_init();
    test_service_config_store();
    test_v1_get_retry_and_keepalive();
    test_v1_post_entity_streaming_chunked_and_file();
    test_v1_overlapped_iocp_cancel_and_wildcards();
    test_v2_server_winhttp_and_shutdown();
    test_pipelining_async_body_and_v2_state_rebind();
    test_winhttp_client_interoperability();
    test_relative_routing_longest_prefix();
    test_error_responses_and_smuggling_h1_h7_m5();
    test_large_body_keepalive_shutwr_and_fill_buffer_h2_m1();
    test_probes_and_api_hardening_h3_m3_m6_l1_l3_l5();

    /* Terminate server -> verify pre-init error returns, then rapid stop/restart cycles (H4, L2) */
    CHECK(HttpTerminate(HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
    {
        HANDLE h = NULL;
        CHECK(HttpCreateHttpHandle(&h, 0) == ERROR_DLL_INIT_FAILED);
        HTTPAPI_VERSION v2 = HTTPAPI_VERSION_2;
        for (int cyc = 0; cyc < 5; cyc++) {
            CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
            CHECK(HttpCreateHttpHandle(&h, 0) == NO_ERROR && h != NULL);
            WCHAR u[128];
            unsigned short p = add_url_v1_ephemeral(h, L"http://127.0.0.1:%u/cyc/", u, 128);
            CHECK(p != 0);
            CHECK(HttpRemoveUrl(h, u) == NO_ERROR);
            CHECK(CloseHandle(h));
            CHECK(HttpTerminate(HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
        }
        /* L2: Terminate BEFORE closing queue still cleans up I/O thread when queue closes */
        CHECK(HttpInitialize(v2, HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
        CHECK(HttpCreateHttpHandle(&h, 0) == NO_ERROR && h != NULL);
        WCHAR u[128];
        unsigned short p = add_url_v1_ephemeral(h, L"http://127.0.0.1:%u/late/", u, 128);
        CHECK(p != 0);
        CHECK(HttpTerminate(HTTP_INITIALIZE_SERVER, NULL) == NO_ERROR);
        CHECK(CloseHandle(h));
    }
    WSACleanup();

    printf(fails ? "HTTPAPI FAILED (%d)\n" : "HTTPAPI OK\n", fails);
    return fails != 0;
}
