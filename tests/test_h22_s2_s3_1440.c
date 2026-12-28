/*
 * Combined Bug Hunt 22 Slice 2 + Slice 3 Regression Test (all 8 fixes):
 *   1. httpapi.cpp: ERR_clear_error() before TLS I/O prevents poisoned OpenSSL error queue from killing healthy HTTPS connections.
 *   2. httpapi.cpp: HTTPS CookedUrl uses 8-WCHAR "https://" offset (pHost/pAbsPath/pQueryString) & 32767-WCHAR URL cap.
 *   3. rpcrt4_ext.cpp: alignas(8) on RPC_EE_INFO_PARAM::u.PVal -> exact 112B (i386) / 152B (x64) RPC_EXTENDED_ERROR_INFO ABI.
 *   4. winhttp.cpp + http.cpp: Plaintext HTTP/proxy password wiping on overwrite & handle destruction.
 *   5. msasn1.cpp: No artificial 64 MiB buffer / 16 MiB C-string / PER-bit caps (65 MiB BER/PER + 17 MiB ztcharstring).
 *   6. wayland_popup.cpp: Recursive reposition_child_popups_locked & tt_wl_popup_update keep nested popups/subsurfaces aligned.
 *   7. d3d10.cpp: FX10 arrays > 256 elements (float4[512] + struct[300]) populate lazily without falling into cls==5.
 *   8. wic_formats.cpp: Strip-based TIFF decoder accepts > 65,536 strips (70,000 strips) and decodes tail pixels accurately.
 */
#define WIN32_LEAN_AND_MEAN
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <http.h>
#include <winhttp.h>
#include <wincrypt.h>
#include <rpc.h>
#include <msasn1.h>
#include <msber.h>
#include <objbase.h>
#include <wincodec.h>
#include <d3d10.h>
#include <d3d10effect.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "test_hooks.h"

static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, (unsigned long)GetLastError()); \
        g_fails++; \
    } \
} while (0)

/* ============================================================================
 * Fix 1 & 2: HTTP.sys HTTPS ERR_clear_error() isolation + CookedUrl 8-WCHAR offset
 * ============================================================================ */
static uint16_t pick_free_port(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return 0;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    uint16_t port = 0;
    if (bind(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        int len = sizeof sa;
        if (getsockname(s, (struct sockaddr *)&sa, &len) == 0)
            port = ntohs(sa.sin_port);
    }
    closesocket(s);
    return port;
}

static void poison_tls_port(uint16_t port, const void *payload, int len)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (s == INVALID_SOCKET) return;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    if (connect(s, (struct sockaddr *)&sa, sizeof sa) == 0) {
        send(s, (const char *)payload, len, 0);
        DWORD rcv_tmo = 500;
        setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rcv_tmo, sizeof rcv_tmo);
        char drain[64];
        while (recv(s, drain, sizeof drain, 0) > 0) {}
    }
    closesocket(s);
}

typedef struct {
    uint16_t port;
    const WCHAR *path;
    DWORD status;
    DWORD total_read;
    BOOL ok;
} HttpsClientArg;

static DWORD WINAPI https_client_proc(void *p)
{
    HttpsClientArg *a = (HttpsClientArg *)p;
    HINTERNET hS = WinHttpOpen(L"H22Test/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (!hS) return 1;
    WinHttpSetTimeouts(hS, 3000, 3000, 3000, 3000);
    HINTERNET hC = WinHttpConnect(hS, L"127.0.0.1", a->port, 0);
    HINTERNET hR = hC ? WinHttpOpenRequest(hC, L"GET", a->path, NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE) : NULL;
    if (hR) {
        DWORD sec = SECURITY_FLAG_IGNORE_UNKNOWN_CA | SECURITY_FLAG_IGNORE_CERT_CN_INVALID |
                    SECURITY_FLAG_IGNORE_CERT_DATE_INVALID | SECURITY_FLAG_IGNORE_CERT_WRONG_USAGE;
        WinHttpSetOption(hR, WINHTTP_OPTION_SECURITY_FLAGS, &sec, sizeof sec);
        if (WinHttpSendRequest(hR, WINHTTP_NO_ADDITIONAL_HEADERS, 0, NULL, 0, 0, 0) &&
            WinHttpReceiveResponse(hR, NULL)) {
            DWORD sz = sizeof a->status;
            WinHttpQueryHeaders(hR, WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                                NULL, &a->status, &sz, NULL);
            char buf[8192];
            for (;;) {
                DWORD got = 0;
                if (!WinHttpReadData(hR, buf, sizeof buf, &got) || got == 0) break;
                a->total_read += got;
            }
            a->ok = TRUE;
        }
        WinHttpCloseHandle(hR);
    }
    if (hC) WinHttpCloseHandle(hC);
    WinHttpCloseHandle(hS);
    return 0;
}

static void test_httpapi_https_fixes(void)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) { CHECK(0, "WSAStartup"); return; }
    HTTPAPI_VERSION ver = HTTPAPI_VERSION_2;
    ULONG rc = HttpInitialize(ver, HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
    CHECK(rc == NO_ERROR, "HttpInitialize rc=%lu", rc);
    if (rc != NO_ERROR) { WSACleanup(); return; }

    uint16_t port = pick_free_port();
    CHECK(port != 0, "pick_free_port");

    BYTE subj_der[64];
    DWORD subj_len = sizeof subj_der;
    CHECK(CertStrToNameW(X509_ASN_ENCODING, L"CN=127.0.0.1", CERT_X500_NAME_STR, NULL, subj_der, &subj_len, NULL),
          "CertStrToNameW");
    CERT_NAME_BLOB subj_blob = { subj_len, subj_der };
    WCHAR cont_name[64];
    wsprintfW(cont_name, L"tt_h22_tls_%lu", GetCurrentProcessId());
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof kpi);
    kpi.pwszContainerName = cont_name;
    kpi.dwProvType = PROV_RSA_FULL;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT self_cert = CertCreateSelfSignCertificate(0, &subj_blob, 0, &kpi, NULL, NULL, NULL, NULL);
    CHECK(self_cert != NULL, "CertCreateSelfSignCertificate");
    if (!self_cert) { HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL); WSACleanup(); return; }

    HCERTSTORE mystore = CertOpenSystemStoreW(0, L"MY");
    PCCERT_CONTEXT stored_cert = NULL;
    if (mystore && CertAddCertificateContextToStore(mystore, self_cert, CERT_STORE_ADD_REPLACE_EXISTING, &stored_cert)) {
        BYTE sha1[20] = {0};
        DWORD sha1_len = sizeof sha1;
        CertGetCertificateContextProperty(self_cert, CERT_SHA1_HASH_PROP_ID, sha1, &sha1_len);

        struct sockaddr_in ssl_sa;
        memset(&ssl_sa, 0, sizeof ssl_sa);
        ssl_sa.sin_family = AF_INET;
        ssl_sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        ssl_sa.sin_port = htons(port);

        HTTP_SERVICE_CONFIG_SSL_SET ssl_set;
        memset(&ssl_set, 0, sizeof ssl_set);
        ssl_set.KeyDesc.pIpPort = (PSOCKADDR)&ssl_sa;
        ssl_set.ParamDesc.SslHashLength = sha1_len;
        ssl_set.ParamDesc.pSslHash = sha1;
        ssl_set.ParamDesc.pSslCertStoreName = (PWSTR)L"MY";

        HTTP_SERVER_SESSION_ID sid = 0;
        HTTP_URL_GROUP_ID gid = 0;
        HANDLE q = NULL;
        rc = HttpSetServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof ssl_set, NULL);
        CHECK(rc == NO_ERROR, "HttpSetServiceConfiguration SSL rc=%lu", rc);
        if (rc == NO_ERROR &&
            HttpCreateServerSession(ver, &sid, 0) == NO_ERROR &&
            HttpCreateUrlGroup(sid, &gid, 0) == NO_ERROR &&
            HttpCreateRequestQueue(ver, NULL, NULL, 0, &q) == NO_ERROR) {
            HTTP_BINDING_INFO bi = { { 1 }, q };
            HttpSetUrlGroupProperty(gid, HttpServerBindingProperty, &bi, sizeof bi);
            WCHAR url[128];
            wsprintfW(url, L"https://127.0.0.1:%u/", (unsigned)port);
            rc = HttpAddUrlToUrlGroup(gid, url, 0x2201, 0);
            CHECK(rc == NO_ERROR, "HttpAddUrlToUrlGroup rc=%lu", rc);
            if (rc == NO_ERROR) {
                /* Fix 1: Poison g_io_thread's OpenSSL error queue with plain HTTP & corrupt TLS records */
                static const char plain_http[] = "GET /bad HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n";
                static const unsigned char bad_tls[] = { 0x16, 0x03, 0x01, 0x00, 0x05, 0xff, 0xff, 0xff, 0xff, 0xff };
                poison_tls_port(port, plain_http, (int)(sizeof plain_http - 1));
                poison_tls_port(port, bad_tls, (int)sizeof bad_tls);
                Sleep(30);

                /* Healthy HTTPS client must survive after poisoned TLS errors + multi-chunk EAGAIN streaming */
                HttpsClientArg arg;
                memset(&arg, 0, sizeof arg);
                arg.port = port;
                arg.path = L"/api/v1?x=1&y=2";
                HANDLE th = CreateThread(NULL, 0, https_client_proc, &arg, 0, NULL);

                BYTE rbuf[4096];
                ULONG rgot = 0;
                rc = HttpReceiveHttpRequest(q, HTTP_NULL_ID, 0, (PHTTP_REQUEST)rbuf, sizeof rbuf, &rgot, NULL);
                CHECK(rc == NO_ERROR, "Fix1: HTTPS HttpReceiveHttpRequest after TLS poison rc=%lu", rc);
                if (rc == NO_ERROR) {
                    PHTTP_REQUEST req = (PHTTP_REQUEST)rbuf;
                    WCHAR expect_host[64], expect_full[160];
                    wsprintfW(expect_host, L"127.0.0.1:%u", (unsigned)port);
                    wsprintfW(expect_full, L"https://127.0.0.1:%u/api/v1?x=1&y=2", (unsigned)port);
                    size_t host_len = wcslen(expect_host);

                    /* Fix 2: Exact 8-WCHAR https:// scheme offset in CookedUrl */
                    CHECK(req->CookedUrl.pFullUrl && wcscmp(req->CookedUrl.pFullUrl, expect_full) == 0,
                          "Fix2: CookedUrl.pFullUrl mismatch");
                    CHECK(req->CookedUrl.pHost == req->CookedUrl.pFullUrl + 8,
                          "Fix2: CookedUrl.pHost offset=%td want 8",
                          (ptrdiff_t)(req->CookedUrl.pHost - req->CookedUrl.pFullUrl));
                    CHECK(req->CookedUrl.HostLength == host_len * sizeof(WCHAR) &&
                          wcsncmp(req->CookedUrl.pHost, expect_host, host_len) == 0,
                          "Fix2: CookedUrl.pHost content/len mismatch");
                    CHECK(req->CookedUrl.pAbsPath == req->CookedUrl.pFullUrl + 8 + host_len &&
                          req->CookedUrl.AbsPathLength == 7 * sizeof(WCHAR) &&
                          wcsncmp(req->CookedUrl.pAbsPath, L"/api/v1", 7) == 0,
                          "Fix2: CookedUrl.pAbsPath mismatch");
                    CHECK(req->CookedUrl.pQueryString == req->CookedUrl.pFullUrl + 8 + host_len + 7 &&
                          req->CookedUrl.QueryStringLength == 8 * sizeof(WCHAR) &&
                          wcscmp(req->CookedUrl.pQueryString, L"?x=1&y=2") == 0,
                          "Fix2: CookedUrl.pQueryString mismatch");

                    /* Send 4 x 16 KiB chunks to exercise non-blocking SSL_write after poison */
                    HTTP_RESPONSE resp;
                    memset(&resp, 0, sizeof resp);
                    resp.StatusCode = 200; resp.pReason = "OK"; resp.ReasonLength = 2;
                    ULONG sent = 0;
                    CHECK(HttpSendHttpResponse(q, req->RequestId, HTTP_SEND_RESPONSE_FLAG_MORE_DATA,
                                               &resp, NULL, &sent, NULL, 0, NULL, NULL) == NO_ERROR,
                          "Fix1: HttpSendHttpResponse");
                    char *chunk = (char *)malloc(16384);
                    if (chunk) {
                        memset(chunk, 'Z', 16384);
                        for (int ci = 0; ci < 4; ci++) {
                            HTTP_DATA_CHUNK dc;
                            memset(&dc, 0, sizeof dc);
                            dc.DataChunkType = HttpDataChunkFromMemory;
                            dc.FromMemory.pBuffer = chunk;
                            dc.FromMemory.BufferLength = 16384;
                            ULONG fl = (ci < 3) ? HTTP_SEND_RESPONSE_FLAG_MORE_DATA : 0;
                            CHECK(HttpSendResponseEntityBody(q, req->RequestId, fl, 1, &dc, &sent, NULL, 0, NULL, NULL) == NO_ERROR,
                                  "Fix1: HttpSendResponseEntityBody %d", ci);
                        }
                        free(chunk);
                    }
                }
                WaitForSingleObject(th, 5000);
                CloseHandle(th);
                CHECK(arg.ok && arg.status == 200 && arg.total_read == 65536,
                      "Fix1: healthy HTTPS client failed after poison (ok=%d status=%lu read=%lu)",
                      arg.ok, arg.status, arg.total_read);

                /* Fix 2b: Exact 32768-WCHAR HTTPS URL (8 + host + path == 32768 > 32767) -> HTTP 400 */
                WCHAR host_w[64];
                wsprintfW(host_w, L"127.0.0.1:%u", (unsigned)port);
                size_t over_path_len = 32768u - 8u - wcslen(host_w);
                WCHAR *over_path = (WCHAR *)malloc((over_path_len + 1u) * sizeof(WCHAR));
                if (over_path) {
                    over_path[0] = L'/';
                    for (size_t k = 1; k < over_path_len; k++) over_path[k] = L'a';
                    over_path[over_path_len] = 0;
                    HttpsClientArg over_arg;
                    memset(&over_arg, 0, sizeof over_arg);
                    over_arg.port = port;
                    over_arg.path = over_path;
                    https_client_proc(&over_arg);
                    CHECK(over_arg.ok && over_arg.status == 400,
                          "Fix2b: 32768-WCHAR HTTPS URL should get HTTP 400 (ok=%d status=%lu)",
                          over_arg.ok, over_arg.status);
                    free(over_path);
                }
            }
            HttpCloseUrlGroup(gid);
            HttpCloseServerSession(sid);
            HttpCloseRequestQueue(q);
            HttpDeleteServiceConfiguration(NULL, HttpServiceConfigSSLCertInfo, &ssl_set, sizeof ssl_set, NULL);
        }
        if (stored_cert) CertDeleteCertificateFromStore(stored_cert);
        CertCloseStore(mystore, 0);
    }
    CertFreeCertificateContext(self_cert);
    HttpTerminate(HTTP_INITIALIZE_SERVER | HTTP_INITIALIZE_CONFIG, NULL);
    WSACleanup();
}

/* ============================================================================
 * Fix 3: rpcrt4_ext.cpp RPC_EXTENDED_ERROR_INFO / RPC_EE_INFO_PARAM ABI layout
 * ============================================================================ */
static void test_rpc_ee_info_abi(void)
{
    _Static_assert(sizeof(RPC_EE_INFO_PARAM) == (sizeof(void *) == 8 ? 24 : 16), "RPC_EE_INFO_PARAM size");
    _Static_assert(offsetof(RPC_EXTENDED_ERROR_INFO, Parameters) == (sizeof(void *) == 8 ? 56 : 48), "Parameters offset");
    _Static_assert(sizeof(RPC_EXTENDED_ERROR_INFO) == (sizeof(void *) == 8 ? 152 : 112), "RPC_EXTENDED_ERROR_INFO size");

    /* Guard-page probe: RpcErrorAddRecord must probe the full 112B (i386) / 152B (x64) struct */
    BYTE *pages = (BYTE *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL, "VirtualAlloc guard pages");
    if (pages) {
        DWORD oldp = 0;
        CHECK(VirtualProtect(pages + 4096, 4096, PAGE_NOACCESS, &oldp), "VirtualProtect NOACCESS");
        /* Place struct so trailing 8 bytes cross into PAGE_NOACCESS (old 92B i386 bug accepted 104B!) */
        RPC_EXTENDED_ERROR_INFO *trunc = (RPC_EXTENDED_ERROR_INFO *)(pages + 4096 - (sizeof(RPC_EXTENDED_ERROR_INFO) - 8));
        memset(trunc, 0, sizeof(RPC_EXTENDED_ERROR_INFO) - 8);
        trunc->Version = RPC_EEINFO_VERSION;
        RPC_STATUS st = RpcErrorAddRecord(trunc);
        CHECK(st == RPC_S_INVALID_ARG, "Fix3: truncated RPC_EXTENDED_ERROR_INFO must fail (got=%ld)", (long)st);
        VirtualFree(pages, 0, MEM_RELEASE);
    }

    RPC_EXTENDED_ERROR_INFO add;
    memset(&add, 0, sizeof add);
    add.Version = RPC_EEINFO_VERSION;
    add.ComputerName = L"H22HOST";
    add.ProcessID = GetCurrentProcessId();
    add.GeneratingComponent = 7;
    add.Status = 0x1234;
    add.DetectionLocation = 42;
    RPC_STATUS st = RpcErrorAddRecord(&add);
    CHECK(st == RPC_S_OK, "Fix3: RpcErrorAddRecord st=%ld", (long)st);

    RPC_ERROR_ENUM_HANDLE eh;
    memset(&eh, 0, sizeof eh);
    st = RpcErrorStartEnumeration(&eh);
    CHECK(st == RPC_S_OK, "Fix3: RpcErrorStartEnumeration st=%ld", (long)st);
    if (st == RPC_S_OK) {
        RPC_EXTENDED_ERROR_INFO got;
        memset(&got, 0xAA, sizeof got);
        got.Version = RPC_EEINFO_VERSION;
        st = RpcErrorGetNextRecord(&eh, TRUE, &got);
        CHECK(st == RPC_S_OK, "Fix3: RpcErrorGetNextRecord st=%ld", (long)st);
        CHECK(got.Status == 0x1234 && got.GeneratingComponent == 7 && got.DetectionLocation == 42,
              "Fix3: RpcErrorGetNextRecord fields mismatch");
        CHECK(got.ComputerName != NULL && wcscmp(got.ComputerName, L"H22HOST") == 0,
              "Fix3: RpcErrorGetNextRecord ComputerName mismatch");
        /* Every byte of Parameters[0..3] (especially trailing 20B on i386!) must be zeroed, NOT 0xAA */
        const BYTE *pb = (const BYTE *)got.Parameters;
        int nonzero = 0;
        for (size_t i = 0; i < sizeof got.Parameters; i++)
            if (pb[i] != 0) nonzero++;
        CHECK(nonzero == 0, "Fix3: trailing Parameters bytes not zeroed (%d nonzero bytes)", nonzero);
        if (got.ComputerName) HeapFree(GetProcessHeap(), 0, got.ComputerName);
        RpcErrorEndEnumeration(&eh);
    }
}

/* ============================================================================
 * Fix 4: winhttp.cpp & http.cpp password overwrite & close lifecycle
 * ============================================================================ */
typedef struct {
    DWORD version;
    WCHAR *friendly_name;
    DWORD flags;
    DWORD sw;
    union {
        struct { WCHAR *server, *user, *pass, *excep, *extra; WORD port; } config;
        struct { WCHAR *script, *user, *pass; } script;
    };
} WhConnProxyInfo_;

typedef DWORD (WINAPI *pfn_WhConnSetProxy)(const WCHAR *, DWORD, const WhConnProxyInfo_ *);
typedef DWORD (WINAPI *pfn_WhConnGetProxy)(const WCHAR *, DWORD, WhConnProxyInfo_ *);
typedef DWORD (WINAPI *pfn_WhConnDelProxy)(const WCHAR *, DWORD);
typedef void  (WINAPI *pfn_WhConnFreeProxy)(WhConnProxyInfo_ *);
typedef DWORD (WINAPI *pfn_WhSaveProxyCreds)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *);

static void test_winhttp_password_lifecycle(void)
{
    HINTERNET hS = WinHttpOpen(L"H22Pass/1.0", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    HINTERNET hC = hS ? WinHttpConnect(hS, L"127.0.0.1", 80, 0) : NULL;
    HINTERNET hR = hC ? WinHttpOpenRequest(hC, L"GET", L"/", NULL, WINHTTP_NO_REFERER,
                                           WINHTTP_DEFAULT_ACCEPT_TYPES, 0) : NULL;
    CHECK(hS && hC && hR, "Fix4: WinHttp handles");
    if (hR) {
        WCHAR p1[] = L"SecretPasswordOne_1234567890!";
        WCHAR p2[] = L"SecretPasswordTwo_0987654321!";
        WCHAR pp1[] = L"ProxyPassAlpha_1234567890!";
        WCHAR pp2[] = L"ProxyPassBeta_0987654321!";
        CHECK(WinHttpSetOption(hR, WINHTTP_OPTION_PASSWORD, p1, (DWORD)(wcslen(p1) * sizeof(WCHAR))), "SetOption PASSWORD 1");
        CHECK(WinHttpSetOption(hR, WINHTTP_OPTION_PROXY_PASSWORD, pp1, (DWORD)(wcslen(pp1) * sizeof(WCHAR))), "SetOption PROXY_PASSWORD 1");

        WCHAR qbuf[64] = {0};
        DWORD qlen = sizeof qbuf;
        CHECK(WinHttpQueryOption(hR, WINHTTP_OPTION_PASSWORD, qbuf, &qlen) && wcscmp(qbuf, p1) == 0,
              "QueryOption PASSWORD 1");
        qlen = sizeof qbuf;
        CHECK(WinHttpQueryOption(hR, WINHTTP_OPTION_PROXY_PASSWORD, qbuf, &qlen) && wcscmp(qbuf, pp1) == 0,
              "QueryOption PROXY_PASSWORD 1");

        /* Overwrite via SetOption & WinHttpSetCredentials (exercises swap + tt_wipe_on_exit) */
        CHECK(WinHttpSetOption(hR, WINHTTP_OPTION_PASSWORD, p2, (DWORD)(wcslen(p2) * sizeof(WCHAR))), "SetOption PASSWORD 2");
        CHECK(WinHttpSetOption(hR, WINHTTP_OPTION_PROXY_PASSWORD, pp2, (DWORD)(wcslen(pp2) * sizeof(WCHAR))), "SetOption PROXY_PASSWORD 2");
        CHECK(WinHttpSetCredentials(hR, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"u1", p1, NULL), "SetCred server 1");
        CHECK(WinHttpSetCredentials(hR, WINHTTP_AUTH_TARGET_SERVER, WINHTTP_AUTH_SCHEME_BASIC, L"u2", p2, NULL), "SetCred server 2");
        CHECK(WinHttpSetCredentials(hR, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, L"pu1", pp1, NULL), "SetCred proxy 1");
        CHECK(WinHttpSetCredentials(hR, WINHTTP_AUTH_TARGET_PROXY, WINHTTP_AUTH_SCHEME_BASIC, L"pu2", pp2, NULL), "SetCred proxy 2");

        WinHttpCloseHandle(hR);
    }
    if (hC) WinHttpCloseHandle(hC);
    if (hS) WinHttpCloseHandle(hS);

    /* Also exercise ConnProxyStore overwrite + get + delete */
    HMODULE wh = GetModuleHandleW(L"winhttp.dll");
    pfn_WhConnSetProxy pSet = wh ? (pfn_WhConnSetProxy)(void *)GetProcAddress(wh, "WinHttpConnectionSetProxyInfo") : NULL;
    pfn_WhConnGetProxy pGet = wh ? (pfn_WhConnGetProxy)(void *)GetProcAddress(wh, "WinHttpConnectionGetProxyInfo") : NULL;
    pfn_WhConnDelProxy pDel = wh ? (pfn_WhConnDelProxy)(void *)GetProcAddress(wh, "WinHttpConnectionDeleteProxyInfo") : NULL;
    pfn_WhConnFreeProxy pFree = wh ? (pfn_WhConnFreeProxy)(void *)GetProcAddress(wh, "WinHttpConnectionFreeProxyInfo") : NULL;
    if (pSet && pGet && pDel && pFree) {
        WhConnProxyInfo_ in;
        memset(&in, 0, sizeof in);
        in.version = 1; in.sw = 0; in.config.server = L"proxy.local"; in.config.user = L"u"; in.config.pass = L"ConnPass1"; in.config.port = 8080;
        CHECK(pSet(L"h22_conn", 1, &in) == 0, "WinHttpConnectionSetProxyInfo 1");
        in.config.pass = L"ConnPass2";
        CHECK(pSet(L"h22_conn", 1, &in) == 0, "WinHttpConnectionSetProxyInfo overwrite");
        WhConnProxyInfo_ out;
        memset(&out, 0, sizeof out);
        CHECK(pGet(L"h22_conn", 1, &out) == 0 && out.config.pass && wcscmp(out.config.pass, L"ConnPass2") == 0,
              "WinHttpConnectionGetProxyInfo");
        pFree(&out);
        CHECK(pDel(L"h22_conn", 1) == 0, "WinHttpConnectionDeleteProxyInfo");
    }
    pfn_WhSaveProxyCreds pSave = wh ? (pfn_WhSaveProxyCreds)(void *)GetProcAddress(wh, "WinHttpSaveProxyCredentials") : NULL;
    if (pSave) {
        CHECK(pSave(0, L"h22_proxy:8080", L"u1", L"short1") == 0, "WinHttpSaveProxyCredentials 1");
        CHECK(pSave(0, L"h22_proxy:8080", L"u2", L"short2") == 0, "WinHttpSaveProxyCredentials overwrite");
    }
}

/* ============================================================================
 * Fix 5: msasn1.cpp uncapped > 64 MiB BER/PER & > 16 MiB ztcharstring
 * ============================================================================ */
typedef ASN1module_t (WINAPI *pfn_CreateMod)(ASN1uint32_t, ASN1encodingrule_e, ASN1uint32_t, ASN1uint32_t,
                                             const ASN1GenericFun_t[], const ASN1GenericFun_t[],
                                             const ASN1FreeFun_t[], const ASN1uint32_t[], ASN1magic_t);
typedef void (WINAPI *pfn_CloseMod)(ASN1module_t);
typedef ASN1error_e (WINAPI *pfn_CreateEnc)(ASN1module_t, ASN1encoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1encoding_t);
typedef void (WINAPI *pfn_CloseEnc)(ASN1encoding_t);
typedef ASN1error_e (WINAPI *pfn_CreateDec)(ASN1module_t, ASN1decoding_t *, ASN1octet_t *, ASN1uint32_t, ASN1decoding_t);
typedef void (WINAPI *pfn_CloseDec)(ASN1decoding_t);
typedef int (WINAPI *pfn_BEREncOct)(ASN1encoding_t, ASN1uint32_t, ASN1uint32_t, ASN1octet_t *);
typedef int (WINAPI *pfn_BERDecOct2)(ASN1decoding_t, ASN1uint32_t, ASN1octetstring_t *);
typedef int (WINAPI *pfn_BEREncZCS)(ASN1encoding_t, ASN1uint32_t, ASN1ztcharstring_t);
typedef int (WINAPI *pfn_ZtCmp)(ASN1ztcharstring_t, ASN1ztcharstring_t);
typedef int (WINAPI *pfn_PEREncOctNoSz)(ASN1encoding_t, const ASN1octetstring_t *);
typedef int (WINAPI *pfn_PERDecOctNoSz)(ASN1decoding_t, ASN1octetstring_t *);
typedef int (WINAPI *pfn_PEREncRemZero)(ASN1uint32_t *, const ASN1octet_t *, ASN1uint32_t);
typedef void (WINAPI *pfn_DecFree)(ASN1decoding_t, void *);

static void test_msasn1_uncapped(void)
{
    HMODULE m = LoadLibraryW(L"msasn1.dll");
    CHECK(m != NULL, "LoadLibrary(msasn1.dll)");
    if (!m) return;

    pfn_CreateMod     fn_CreateMod   = (pfn_CreateMod)(void *)GetProcAddress(m, "ASN1_CreateModule");
    pfn_CloseMod      fn_CloseMod    = (pfn_CloseMod)(void *)GetProcAddress(m, "ASN1_CloseModule");
    pfn_CreateEnc     fn_CreateEnc   = (pfn_CreateEnc)(void *)GetProcAddress(m, "ASN1_CreateEncoder");
    pfn_CloseEnc      fn_CloseEnc    = (pfn_CloseEnc)(void *)GetProcAddress(m, "ASN1_CloseEncoder");
    pfn_CreateDec     fn_CreateDec   = (pfn_CreateDec)(void *)GetProcAddress(m, "ASN1_CreateDecoder");
    pfn_CloseDec      fn_CloseDec    = (pfn_CloseDec)(void *)GetProcAddress(m, "ASN1_CloseDecoder");
    pfn_BEREncOct     fn_BEREncOct   = (pfn_BEREncOct)(void *)GetProcAddress(m, "ASN1BEREncOctetString");
    pfn_BERDecOct2    fn_BERDecOct2  = (pfn_BERDecOct2)(void *)GetProcAddress(m, "ASN1BERDecOctetString2");
    pfn_BEREncZCS     fn_BEREncZCS   = (pfn_BEREncZCS)(void *)GetProcAddress(m, "ASN1BEREncZeroMultibyteString");
    pfn_ZtCmp         fn_ZtCmp       = (pfn_ZtCmp)(void *)GetProcAddress(m, "ASN1ztcharstring_cmp");
    pfn_PEREncOctNoSz fn_PEREncOct   = (pfn_PEREncOctNoSz)(void *)GetProcAddress(m, "ASN1PEREncOctetString_NoSize");
    pfn_PERDecOctNoSz fn_PERDecOct   = (pfn_PERDecOctNoSz)(void *)GetProcAddress(m, "ASN1PERDecOctetString_NoSize");
    pfn_PEREncRemZero fn_PERRemZero  = (pfn_PEREncRemZero)(void *)GetProcAddress(m, "ASN1PEREncRemoveZeroBits");
    pfn_DecFree       fn_DecFree     = (pfn_DecFree)(void *)GetProcAddress(m, "ASN1DecFree");
    CHECK(fn_CreateMod && fn_CloseMod && fn_CreateEnc && fn_CloseEnc && fn_CreateDec && fn_CloseDec &&
          fn_BEREncOct && fn_BERDecOct2 && fn_BEREncZCS && fn_ZtCmp && fn_PEREncOct && fn_PERDecOct &&
          fn_PERRemZero && fn_DecFree, "msasn1 exports");
    if (!fn_CreateMod || !fn_BEREncOct || !fn_PEREncOct) { FreeLibrary(m); return; }

    static const ASN1GenericFun_t dummy_enc[1] = { NULL };
    static const ASN1GenericFun_t dummy_dec[1] = { NULL };
    static const ASN1FreeFun_t    dummy_free[1] = { NULL };
    static const ASN1uint32_t     dummy_sz[1] = { 0 };

    /* 5a. > 64 MiB BER OctetString + > 64 MiB PER RemoveZeroBits & OctetString_NoSize */
    const ASN1uint32_t big_sz = 65u * 1024u * 1024u;
    ASN1octet_t *big = (ASN1octet_t *)VirtualAlloc(NULL, big_sz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(big != NULL, "VirtualAlloc 65 MiB");
    if (big) {
        big[0] = 0x5Au;
        big[big_sz / 2u] = 0xA5u;
        big[big_sz - 1u] = 0x3Cu;

        /* PER bit count > MAX_PER_BITS (65 MiB * 8 = 545,259,520 bits) */
        ASN1uint32_t nbits = big_sz * 8u;
        CHECK(fn_PERRemZero(&nbits, big, 0) == 1 && nbits == big_sz * 8u - 2u,
              "Fix5: ASN1PEREncRemoveZeroBits > 64 MiB*8 bits (nbits=%lu)", (unsigned long)nbits);

        /* BER encode + zero-copy decode 65 MiB OctetString */
        ASN1module_t mod = fn_CreateMod(0x10000, ASN1_BER_RULE_DER, 0, 0, dummy_enc, dummy_dec, dummy_free, dummy_sz, 0x48323230);
        ASN1encoding_t enc = NULL;
        CHECK(mod && fn_CreateEnc(mod, &enc, NULL, 0, NULL) == ASN1_SUCCESS && enc != NULL, "Fix5: BER encoder");
        if (enc) {
            int ok = fn_BEREncOct(enc, 0x04, big_sz, big);
            CHECK(ok == 1 && enc->len > big_sz, "Fix5: BEREncOctetString 65 MiB ok=%d err=%d len=%lu",
                  ok, (int)enc->err, (unsigned long)enc->len);
            if (ok == 1) {
                ASN1decoding_t dec = NULL;
                CHECK(fn_CreateDec(mod, &dec, enc->buf, enc->len, NULL) == ASN1_SUCCESS && dec != NULL, "Fix5: BER decoder");
                if (dec) {
                    ASN1octetstring_t out = { 0, NULL };
                    int dok = fn_BERDecOct2(dec, 0x04, &out);
                    CHECK(dok == 1 && out.length == big_sz && out.value &&
                          out.value[0] == 0x5Au && out.value[big_sz / 2u] == 0xA5u && out.value[big_sz - 1u] == 0x3Cu,
                          "Fix5: BERDecOctetString2 65 MiB dok=%d len=%lu", dok, (unsigned long)out.length);
                    fn_CloseDec(dec);
                }
            }
            fn_CloseEnc(enc);
        }
        if (mod) fn_CloseMod(mod);

        /* PER encode + decode 65 MiB OctetString_NoSize */
        ASN1module_t pmod = fn_CreateMod(0x10000, ASN1_PER_RULE_ALIGNED, 0, 0, dummy_enc, dummy_dec, dummy_free, dummy_sz, 0x48323231);
        ASN1encoding_t penc = NULL;
        CHECK(pmod && fn_CreateEnc(pmod, &penc, NULL, 0, NULL) == ASN1_SUCCESS && penc != NULL, "Fix5: PER encoder");
        if (penc) {
            ASN1octetstring_t in_os = { big_sz, big };
            int ok = fn_PEREncOct(penc, &in_os);
            CHECK(ok == 1 && penc->len > big_sz, "Fix5: PEREncOctetString_NoSize 65 MiB ok=%d err=%d", ok, (int)penc->err);
            if (ok == 1) {
                ASN1decoding_t pdec = NULL;
                CHECK(fn_CreateDec(pmod, &pdec, penc->buf, penc->len, NULL) == ASN1_SUCCESS && pdec != NULL, "Fix5: PER decoder");
                if (pdec) {
                    ASN1octetstring_t out = { 0, NULL };
                    int dok = fn_PERDecOct(pdec, &out);
                    CHECK(dok == 1 && out.length == big_sz && out.value &&
                          out.value[0] == 0x5Au && out.value[big_sz / 2u] == 0xA5u && out.value[big_sz - 1u] == 0x3Cu,
                          "Fix5: PERDecOctetString_NoSize 65 MiB dok=%d len=%lu", dok, (unsigned long)out.length);
                    if (out.value) fn_DecFree(pdec, out.value);
                    fn_CloseDec(pdec);
                }
            }
            fn_CloseEnc(penc);
        }
        if (pmod) fn_CloseMod(pmod);
        VirtualFree(big, 0, MEM_RELEASE);
    }

    /* 5b. > 16 MiB Zero-terminated C-string (17 MiB) */
    const size_t str_len = 17u * 1024u * 1024u;
    char *s1 = (char *)VirtualAlloc(NULL, str_len + 1u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    char *s2 = (char *)VirtualAlloc(NULL, str_len + 1u, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(s1 && s2, "VirtualAlloc 17 MiB strings");
    if (s1 && s2) {
        memset(s1, 'A', str_len); s1[str_len] = 0;
        memset(s2, 'A', str_len); s2[str_len - 1u] = 'B'; s2[str_len] = 0;
        CHECK(fn_ZtCmp(s1, s2) < 0 && fn_ZtCmp(s2, s1) > 0,
              "Fix5: ASN1ztcharstring_cmp past 16 MiB must detect tail diff");

        ASN1module_t mod = fn_CreateMod(0x10000, ASN1_BER_RULE_DER, 0, 0, dummy_enc, dummy_dec, dummy_free, dummy_sz, 0x48323232);
        ASN1encoding_t enc = NULL;
        if (mod && fn_CreateEnc(mod, &enc, NULL, 0, NULL) == ASN1_SUCCESS && enc) {
            int ok = fn_BEREncZCS(enc, 0x1B, s1);
            CHECK(ok == 1 && enc->len > str_len,
                  "Fix5: ASN1BEREncZeroMultibyteString 17 MiB ok=%d err=%d", ok, (int)enc->err);
            fn_CloseEnc(enc);
        }
        if (mod) fn_CloseMod(mod);
    }
    if (s1) VirtualFree(s1, 0, MEM_RELEASE);
    if (s2) VirtualFree(s2, 0, MEM_RELEASE);
    FreeLibrary(m);
}

/* ============================================================================
 * Fix 6: wayland_popup.cpp recursive reposition_child_popups_locked & tt_wl_popup_update
 * ============================================================================ */
typedef BOOL (WINAPI *pfn_WlCompose)(HWND, int, int, DWORD *, DWORD *, int *);
typedef int  (WINAPI *pfn_WlHints)(HWND, int);

static LRESULT CALLBACK pop_wndproc(HWND h, UINT m, WPARAM w, LPARAM l)
{
    return DefWindowProcW(h, m, w, l);
}

static void pump_ms(DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        MSG m;
        while (PeekMessageW(&m, NULL, 0, 0, PM_REMOVE)) {
            TranslateMessage(&m);
            DispatchMessageW(&m);
        }
        if ((int)(end - GetTickCount()) <= 0) break;
        MsgWaitForMultipleObjects(0, NULL, FALSE, 10, QS_ALLINPUT);
    }
}

static BOOL wait_bits(pfn_WlHints p_hints, HWND h, int mask, int want, DWORD ms)
{
    DWORD end = GetTickCount() + ms;
    for (;;) {
        pump_ms(10);
        int v = p_hints(h, 0x4A);
        if (v >= 0 && (v & mask) == want) return TRUE;
        if ((int)(end - GetTickCount()) <= 0) return FALSE;
    }
}

static void get_pos(pfn_WlHints p_hints, HWND h, int *x, int *y)
{
    int p = p_hints(h, 0x55);
    *x = (short)(p & 0xFFFF);
    *y = (short)((p >> 16) & 0xFFFF);
}

static void test_wayland_nested_popup_reposition(BOOL *out_have_wl)
{
    HINSTANCE hi = GetModuleHandleW(NULL);
    HMODULE u32 = GetModuleHandleW(L"user32.dll");
    pfn_WlCompose p_compose = (pfn_WlCompose)(void *)GetProcAddress(u32, "TitaniaWlTestCompose");
    pfn_WlHints   p_hints   = (pfn_WlHints)(void *)GetProcAddress(u32, "TitaniaWlTestHints");
    CHECK((p_compose && p_hints) || !test_hooks_on(), "Fix6: test hooks available");

    WNDCLASSW wc;
    memset(&wc, 0, sizeof wc);
    wc.hInstance = hi;
    wc.lpfnWndProc = pop_wndproc;
    wc.lpszClassName = L"H22PopCls";
    CHECK(RegisterClassW(&wc) != 0, "RegisterClassW H22PopCls");

    HWND probe = CreateWindowExW(0, L"H22PopCls", L"p", WS_POPUP | WS_VISIBLE, 0, 0, 16, 16, NULL, NULL, hi, NULL);
    DWORD a = 0, m = 0; int r = -2;
    BOOL have_wl = (probe && p_compose && p_compose(probe, 0, 0, &a, &m, &r));
    if (probe) DestroyWindow(probe);
    *out_have_wl = have_wl;
    if (getenv("H22_NEED_WAYLAND") && !have_wl) {
        CHECK(0, "Fix6: H22_NEED_WAYLAND=1 set but Wayland unavailable");
        return;
    }

    HWND owner = CreateWindowExW(0, L"H22PopCls", L"H22Owner", WS_OVERLAPPEDWINDOW,
                                 100, 100, 300, 200, NULL, NULL, hi, NULL);
    ShowWindow(owner, SW_SHOWNORMAL);
    pump_ms(have_wl ? 80 : 10);
    RECT or_rc = {0};
    GetWindowRect(owner, &or_rc);
    int ox = or_rc.left, oy = or_rc.top;

    /* Nested xdg_popup tree: owner -> drop -> sub */
    HWND drop = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
                                L"H22PopCls", L"Drop", WS_POPUP,
                                ox + 20, oy + 40, 140, 80, owner, NULL, hi, NULL);
    ShowWindow(drop, SW_SHOWNA);
    pump_ms(have_wl ? 80 : 10);
    HWND sub = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
                               L"H22PopCls", L"Sub", WS_POPUP,
                               ox + 150, oy + 50, 100, 60, drop, NULL, hi, NULL);
    ShowWindow(sub, SW_SHOWNA);
    pump_ms(have_wl ? 80 : 10);

    /* Subsurface owning an xdg_popup: owner -> shadow (wl_subsurface) -> sub_pop (xdg_popup) */
    HWND shadow = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_LAYERED | WS_EX_TRANSPARENT,
                                  L"H22PopCls", L"Shadow", WS_POPUP,
                                  ox - 4, oy - 4, 308, 208, owner, NULL, hi, NULL);
    SetLayeredWindowAttributes(shadow, 0, 200, LWA_ALPHA);
    ShowWindow(shadow, SW_SHOWNA);
    pump_ms(have_wl ? 80 : 10);
    HWND sub_pop = CreateWindowExW(WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE | WS_EX_TOPMOST,
                                   L"H22PopCls", L"SubPop", WS_POPUP,
                                   ox + 60, oy + 70, 90, 50, shadow, NULL, hi, NULL);
    ShowWindow(sub_pop, SW_SHOWNA);
    pump_ms(have_wl ? 80 : 10);

    CHECK(owner && drop && sub && shadow && sub_pop, "Fix6: popup windows created");

    if (have_wl && p_hints) {
        CHECK(wait_bits(p_hints, drop, 7, 7, 1500), "Fix6: drop mapped xdg_popup (bits=%#x)", p_hints(drop, 0x4A));
        CHECK(wait_bits(p_hints, sub, 7, 7, 1500), "Fix6: sub mapped xdg_popup (bits=%#x)", p_hints(sub, 0x4A));
        CHECK(wait_bits(p_hints, shadow, 0x35, 0x35, 1500), "Fix6: shadow mapped wl_subsurface (bits=%#x)", p_hints(shadow, 0x4A));
        CHECK(wait_bits(p_hints, sub_pop, 7, 7, 1500), "Fix6: sub_pop mapped xdg_popup (bits=%#x)", p_hints(sub_pop, 0x4A));

        /* Move drop via SetWindowPos -> tt_wl_popup_update(drop) must reposition child sub! */
        int sx0 = 0, sy0 = 0, sx1 = 0, sy1 = 0;
        get_pos(p_hints, sub, &sx0, &sy0);
        CHECK(SetWindowPos(drop, NULL, ox + 50, oy + 60, 140, 80, SWP_NOZORDER | SWP_NOACTIVATE), "Fix6: move drop");
        pump_ms(80);
        get_pos(p_hints, sub, &sx1, &sy1);
        CHECK(sx1 == sx0 - 30 && sy1 == sy0 - 20,
              "Fix6: nested sub did not reposition when parent drop moved (before=(%d,%d) after=(%d,%d) want=(%d,%d))",
              sx0, sy0, sx1, sy1, sx0 - 30, sy0 - 20);

        /* Move owner via SetWindowPos -> reposition_child_popups_locked(owner) must recurse through shadow to sub_pop! */
        int px0 = 0, py0 = 0, px1 = 0, py1 = 0;
        get_pos(p_hints, sub_pop, &px0, &py0);
        CHECK(SetWindowPos(owner, NULL, ox + 25, oy + 15, 300, 200, SWP_NOZORDER | SWP_NOACTIVATE), "Fix6: move owner");
        pump_ms(80);
        get_pos(p_hints, sub_pop, &px1, &py1);
        CHECK(px1 == px0 - 25 && py1 == py0 - 15,
              "Fix6: xdg_popup owned by wl_subsurface did not reposition when owner moved (before=(%d,%d) after=(%d,%d) want=(%d,%d))",
              px0, py0, px1, py1, px0 - 25, py0 - 15);
    } else {
        CHECK(SetWindowPos(drop, NULL, ox + 50, oy + 60, 140, 80, SWP_NOZORDER | SWP_NOACTIVATE), "Fix6 headless: move drop");
        RECT dr = {0};
        CHECK(GetWindowRect(drop, &dr) && dr.left == ox + 50 && dr.top == oy + 60, "Fix6 headless: drop rect");
    }

    DestroyWindow(owner);
    pump_ms(have_wl ? 40 : 5);
}

/* ============================================================================
 * Fix 7: d3d10.cpp FX10 arrays > 256 elements (float4[512] + struct S[300])
 * ============================================================================ */
typedef struct { unsigned char buf[2048]; UINT len; } FxOutBuf;
static void fb_bytes(FxOutBuf *b, const void *p, UINT n) { memcpy(b->buf + b->len, p, n); b->len += n; }
static void fb_u32(FxOutBuf *b, UINT v) { fb_bytes(b, &v, 4); }
static UINT fb_str(FxOutBuf *b, const char *s) { UINT o = b->len; fb_bytes(b, s, (UINT)strlen(s) + 1u); return o; }

typedef struct { void **vtbl; LONG refs; } MinDev;
static void *g_min_dev_vtbl[102];
static HRESULT WINAPI md_qi(MinDev *d, REFIID r, void **p) { (void)d; (void)r; *p = NULL; return E_NOINTERFACE; }
static ULONG   WINAPI md_ar(MinDev *d) { return (ULONG)InterlockedIncrement(&d->refs); }
static ULONG   WINAPI md_rl(MinDev *d) { return (ULONG)InterlockedDecrement(&d->refs); }
static void    WINAPI md_nop(void *d) { (void)d; }

typedef HRESULT (WINAPI *pfn_CreateFx)(void *, SIZE_T, UINT, void *, void *, void **);
typedef HRESULT (WINAPI *pfn_CreatePool)(void *, SIZE_T, UINT, void *, void **);

static void test_d3d10_large_fx10_arrays(void)
{
    HMODULE h10 = LoadLibraryW(L"d3d10.dll");
    pfn_CreateFx   pCreateFx   = h10 ? (pfn_CreateFx)(void *)GetProcAddress(h10, "D3D10CreateEffectFromMemory") : NULL;
    pfn_CreatePool pCreatePool = h10 ? (pfn_CreatePool)(void *)GetProcAddress(h10, "D3D10CreateEffectPoolFromMemory") : NULL;
    CHECK(pCreateFx && pCreatePool, "Fix7: D3D10CreateEffect*FromMemory exports");
    if (!pCreateFx) { if (h10) FreeLibrary(h10); return; }

    FxOutBuf u = {{0}, 0}, s = {{0}, 0}, fx10 = {{0}, 0};
    fb_u32(&u, 0);
    UINT n_glob = fb_str(&u, "$Globals");
    UINT n_f4   = fb_str(&u, "float4");
    UINT n_pal  = fb_str(&u, "g_Palette");
    UINT n_st   = fb_str(&u, "ItemS");
    UINT n_a    = fb_str(&u, "a");
    UINT n_it   = fb_str(&u, "g_Items");

    /* Type: float4 (scalar/vec: nc=2 vec, nt=1 float, rows=1, cols=4) */
    UINT ty_f4 = u.len;
    fb_u32(&u, n_f4); fb_u32(&u, 1); fb_u32(&u, 0); fb_u32(&u, 16); fb_u32(&u, 16); fb_u32(&u, 16);
    fb_u32(&u, 2u | (1u << 3) | (1u << 8) | (4u << 11));

    /* Type: float4[512] */
    UINT ty_pal = u.len;
    fb_u32(&u, n_f4); fb_u32(&u, 1); fb_u32(&u, 512); fb_u32(&u, 512u * 16u); fb_u32(&u, 16); fb_u32(&u, 512u * 16u);
    fb_u32(&u, 2u | (1u << 3) | (1u << 8) | (4u << 11));

    /* Type: struct ItemS { float4 a; }[300] (base_ty=3 struct, elems=300, 1 member 'a' at offset 0) */
    UINT ty_items = u.len;
    fb_u32(&u, n_st); fb_u32(&u, 3); fb_u32(&u, 300); fb_u32(&u, 300u * 16u); fb_u32(&u, 16); fb_u32(&u, 300u * 16u);
    fb_u32(&u, 1); /* nmem = 1 */
    fb_u32(&u, n_a); fb_u32(&u, 0); fb_u32(&u, 0); fb_u32(&u, ty_f4);

    /* cbuffer $Globals (size = 812 * 16 = 12992, 2 vars) */
    fb_u32(&s, n_glob); fb_u32(&s, (512u + 300u) * 16u); fb_u32(&s, 0); fb_u32(&s, 2); fb_u32(&s, 0xffffffffu); fb_u32(&s, 0);
    /* var 0: g_Palette at offset 0 */
    fb_u32(&s, n_pal); fb_u32(&s, ty_pal); fb_u32(&s, 0); fb_u32(&s, 0); fb_u32(&s, 0); fb_u32(&s, 0); fb_u32(&s, 0);
    /* var 1: g_Items at offset 512*16 = 8192 */
    fb_u32(&s, n_it); fb_u32(&s, ty_items); fb_u32(&s, 0); fb_u32(&s, 512u * 16u); fb_u32(&s, 0); fb_u32(&s, 0); fb_u32(&s, 0);

    UINT hdr[19];
    memset(hdr, 0, sizeof hdr);
    hdr[0] = 0xfeff1001u;
    hdr[1] = 1; /* buf_count */
    hdr[2] = 2; /* var_count */
    hdr[8] = u.len;
    fb_bytes(&fx10, hdr, sizeof hdr);
    fb_bytes(&fx10, u.buf, u.len);
    fb_bytes(&fx10, s.buf, s.len);

    /* Wrap in DXBC container with 1 FX10 chunk */
    unsigned char dxbc[4096];
    memset(dxbc, 0, sizeof dxbc);
    memcpy(dxbc, "DXBC", 4);
    UINT total_sz = 36u + 8u + fx10.len;
    UINT one = 1, chunk_off = 36u;
    memcpy(dxbc + 24, &total_sz, 4);
    memcpy(dxbc + 28, &one, 4);
    memcpy(dxbc + 32, &chunk_off, 4);
    memcpy(dxbc + 36, "FX10", 4);
    memcpy(dxbc + 40, &fx10.len, 4);
    memcpy(dxbc + 44, fx10.buf, fx10.len);

    for (int i = 0; i < 102; i++) g_min_dev_vtbl[i] = (void *)md_nop;
    g_min_dev_vtbl[0] = (void *)md_qi;
    g_min_dev_vtbl[1] = (void *)md_ar;
    g_min_dev_vtbl[2] = (void *)md_rl;
    MinDev dev = { g_min_dev_vtbl, 1 };

    ID3D10Effect *fx = NULL;
    HRESULT hr = pCreateFx(dxbc, total_sz, 0, &dev, NULL, (void **)&fx);
    CHECK(hr == S_OK && fx != NULL, "Fix7: D3D10CreateEffectFromMemory hr=%#lx", (unsigned long)hr);
    if (fx) {
        ID3D10EffectVariable *pal = fx->lpVtbl->GetVariableByName(fx, "g_Palette");
        CHECK(pal && pal->lpVtbl->IsValid(pal), "Fix7: g_Palette valid");
        ID3D10EffectVariable *e0   = pal->lpVtbl->GetElement(pal, 0);
        ID3D10EffectVariable *e300 = pal->lpVtbl->GetElement(pal, 300);
        ID3D10EffectVariable *e300b= pal->lpVtbl->GetElement(pal, 300);
        ID3D10EffectVariable *e511 = pal->lpVtbl->GetElement(pal, 511);
        ID3D10EffectVariable *e512 = pal->lpVtbl->GetElement(pal, 512);
        CHECK(e0->lpVtbl->IsValid(e0) == TRUE, "Fix7: g_Palette[0] valid");
        CHECK(e300->lpVtbl->IsValid(e300) == TRUE && e300 == e300b, "Fix7: g_Palette[300] valid & cached");
        CHECK(e511->lpVtbl->IsValid(e511) == TRUE, "Fix7: g_Palette[511] valid");
        CHECK(e512->lpVtbl->IsValid(e512) == FALSE, "Fix7: g_Palette[512] out of range");

        float v_in[4] = { 1.5f, 2.5f, 3.5f, 4.5f }, v_out[4] = {0}, v_raw[4] = {0};
        ID3D10EffectVectorVariable *ev300 = e300->lpVtbl->AsVector(e300);
        CHECK(ev300->lpVtbl->IsValid(ev300) && ev300->lpVtbl->SetFloatVector(ev300, v_in) == S_OK, "Fix7: SetFloatVector[300]");
        CHECK(ev300->lpVtbl->GetFloatVector(ev300, v_out) == S_OK &&
              v_out[0] == 1.5f && v_out[3] == 4.5f, "Fix7: GetFloatVector[300]");
        CHECK(pal->lpVtbl->GetRawValue(pal, v_raw, 300u * 16u, 16u) == S_OK &&
              v_raw[0] == 1.5f && v_raw[3] == 4.5f, "Fix7: g_Palette raw offset 300*16 matches");

        /* Struct array > 256 elements must NOT fall through into cls==5 on array variable itself */
        ID3D10EffectVariable *items = fx->lpVtbl->GetVariableByName(fx, "g_Items");
        CHECK(items && items->lpVtbl->IsValid(items), "Fix7: g_Items valid");
        ID3D10EffectVariable *bad_mem = items->lpVtbl->GetMemberByIndex(items, 0);
        CHECK(bad_mem->lpVtbl->IsValid(bad_mem) == FALSE, "Fix7: struct array must not expose members on array itself");
        ID3D10EffectVariable *it299 = items->lpVtbl->GetElement(items, 299);
        ID3D10EffectVariable *it300 = items->lpVtbl->GetElement(items, 300);
        CHECK(it299->lpVtbl->IsValid(it299) == TRUE && it300->lpVtbl->IsValid(it300) == FALSE,
              "Fix7: g_Items[299] valid, [300] invalid");
        ID3D10EffectVariable *mem_a = it299->lpVtbl->GetMemberByName(it299, "a");
        CHECK(mem_a->lpVtbl->IsValid(mem_a) == TRUE, "Fix7: g_Items[299].a valid");
        float s_in[4] = { 9.0f, 8.0f, 7.0f, 6.0f }, s_out[4] = {0};
        ID3D10EffectVectorVariable *ma_v = mem_a->lpVtbl->AsVector(mem_a);
        CHECK(ma_v->lpVtbl->IsValid(ma_v) && ma_v->lpVtbl->SetFloatVector(ma_v, s_in) == S_OK &&
              ma_v->lpVtbl->GetFloatVector(ma_v, s_out) == S_OK && s_out[0] == 9.0f && s_out[3] == 6.0f,
              "Fix7: g_Items[299].a round-trip");

        fx->lpVtbl->Release(fx);
    }

    /* Pooled effect: lazy array elements & their struct members must retain D3D10_EFFECT_VARIABLE_POOLED (1) */
    if (pCreatePool) {
        ID3D10EffectPool *pool = NULL;
        hr = pCreatePool(dxbc, total_sz, 0, &dev, (void **)&pool);
        CHECK(hr == S_OK && pool != NULL, "Fix7: D3D10CreateEffectPoolFromMemory hr=%#lx", (unsigned long)hr);
        if (pool) {
            ID3D10Effect *pfx = pool->lpVtbl->AsEffect(pool);
            CHECK(pfx != NULL, "Fix7: pool->AsEffect");
            if (pfx) {
                ID3D10EffectVariable *pe = pfx->lpVtbl->GetVariableByName(pfx, "g_Palette")->lpVtbl->GetElement(
                    pfx->lpVtbl->GetVariableByName(pfx, "g_Palette"), 300);
                D3D10_EFFECT_VARIABLE_DESC vd;
                memset(&vd, 0, sizeof vd);
                CHECK(pe->lpVtbl->IsValid(pe) && pe->lpVtbl->GetDesc(pe, &vd) == S_OK && (vd.Flags & 1u) != 0,
                      "Fix7: pooled g_Palette[300] missing POOLED flag (Flags=%#x)", vd.Flags);

                ID3D10EffectVariable *pit = pfx->lpVtbl->GetVariableByName(pfx, "g_Items");
                ID3D10EffectVariable *pit299 = pit->lpVtbl->GetElement(pit, 299);
                ID3D10EffectVariable *pmem = pit299->lpVtbl->GetMemberByName(pit299, "a");
                memset(&vd, 0, sizeof vd);
                CHECK(pmem->lpVtbl->IsValid(pmem) && pmem->lpVtbl->GetDesc(pmem, &vd) == S_OK && (vd.Flags & 1u) != 0,
                      "Fix7: pooled g_Items[299].a missing POOLED flag (Flags=%#x)", vd.Flags);
            }
            pool->lpVtbl->Release(pool);
        }
    }
    FreeLibrary(h10);
}

/* ============================================================================
 * Fix 8: wic_formats.cpp strip-based TIFF with > 65,536 strips (70,000 strips)
 * ============================================================================ */
static void wr16_le(BYTE *p, uint16_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); }
static void wr32_le(BYTE *p, uint32_t v) { p[0] = (BYTE)v; p[1] = (BYTE)(v >> 8); p[2] = (BYTE)(v >> 16); p[3] = (BYTE)(v >> 24); }
static void wr_ifd(BYTE *p, uint16_t tag, uint16_t type, uint32_t cnt, uint32_t val)
{
    wr16_le(p, tag); wr16_le(p + 2, type); wr32_le(p + 4, cnt); wr32_le(p + 8, val);
}

static void test_wic_tiff_over_65536_strips(void)
{
    const uint32_t H = 70000u;
    /* Header (8) + IFD (2 + 9*12 + 4 = 114) -> pad to 128 + StripOffsets (H*4) + StripByteCounts (H*4) + pixels (H) */
    const uint32_t offs_off = 128u;
    const uint32_t cnts_off = offs_off + H * 4u;
    const uint32_t pix_off  = cnts_off + H * 4u;
    const size_t   tiff_sz  = (size_t)pix_off + H;

    HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, tiff_sz);
    CHECK(hg != NULL, "Fix8: GlobalAlloc TIFF");
    if (!hg) return;
    BYTE *buf = (BYTE *)GlobalLock(hg);
    memset(buf, 0, tiff_sz);
    buf[0] = 'I'; buf[1] = 'I'; wr16_le(buf + 2, 42); wr32_le(buf + 4, 8);
    wr16_le(buf + 8, 9);
    BYTE *e = buf + 10;
    wr_ifd(e +  0 * 12, 256, 4, 1, 1);        /* ImageWidth = 1 */
    wr_ifd(e +  1 * 12, 257, 4, 1, H);        /* ImageLength = 70000 */
    wr_ifd(e +  2 * 12, 258, 3, 1, 8);        /* BitsPerSample = 8 */
    wr_ifd(e +  3 * 12, 259, 3, 1, 1);        /* Compression = None */
    wr_ifd(e +  4 * 12, 262, 3, 1, 1);        /* Photometric = BlackIsZero */
    wr_ifd(e +  5 * 12, 273, 4, H, offs_off); /* StripOffsets[70000] */
    wr_ifd(e +  6 * 12, 277, 3, 1, 1);        /* SamplesPerPixel = 1 */
    wr_ifd(e +  7 * 12, 278, 4, 1, 1);        /* RowsPerStrip = 1 */
    wr_ifd(e +  8 * 12, 279, 4, H, cnts_off); /* StripByteCounts[70000] */
    wr32_le(e + 9 * 12, 0);
    for (uint32_t k = 0; k < H; k++) {
        wr32_le(buf + offs_off + k * 4u, pix_off + k);
        wr32_le(buf + cnts_off + k * 4u, 1u);
        buf[pix_off + k] = (BYTE)((k * 13u + 7u) & 0xFFu);
    }
    GlobalUnlock(hg);

    HRESULT hr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
    BOOL com_ok = SUCCEEDED(hr);
    IStream *stm = NULL;
    hr = CreateStreamOnHGlobal(hg, TRUE, &stm);
    CHECK(hr == S_OK && stm != NULL, "Fix8: CreateStreamOnHGlobal hr=%#lx", (unsigned long)hr);
    if (stm) {
        IWICImagingFactory *fac = NULL;
        hr = CoCreateInstance(&CLSID_WICImagingFactory, NULL, CLSCTX_INPROC_SERVER, &IID_IWICImagingFactory, (void **)&fac);
        CHECK(hr == S_OK && fac != NULL, "Fix8: CoCreateInstance WICImagingFactory hr=%#lx", (unsigned long)hr);
        if (fac) {
            IWICBitmapDecoder *dec = NULL;
            hr = IWICImagingFactory_CreateDecoderFromStream(fac, stm, NULL, WICDecodeMetadataCacheOnDemand, &dec);
            CHECK(hr == S_OK && dec != NULL, "Fix8: 70000-strip TIFF CreateDecoderFromStream hr=%#lx", (unsigned long)hr);
            if (dec) {
                UINT fc = 0;
                IWICBitmapDecoder_GetFrameCount(dec, &fc);
                CHECK(fc == 1, "Fix8: TIFF frame count=%u want 1", fc);
                IWICBitmapFrameDecode *fr = NULL;
                if (IWICBitmapDecoder_GetFrame(dec, 0, &fr) == S_OK && fr) {
                    UINT w = 0, h = 0;
                    IWICBitmapFrameDecode_GetSize(fr, &w, &h);
                    CHECK(w == 1 && h == H, "Fix8: TIFF size=%ux%u want 1x%u", w, h, H);
                    static const uint32_t ys[3] = { 0u, 65536u, 69999u };
                    for (int i = 0; i < 3; i++) {
                        WICRect rc = { 0, (INT)ys[i], 1, 1 };
                        BYTE px = 0;
                        hr = IWICBitmapFrameDecode_CopyPixels(fr, &rc, 1, 1, &px);
                        BYTE want = (BYTE)((ys[i] * 13u + 7u) & 0xFFu);
                        CHECK(hr == S_OK && px == want,
                              "Fix8: TIFF pixel y=%u hr=%#lx got=%#x want=%#x", ys[i], (unsigned long)hr, px, want);
                    }
                    IWICBitmapFrameDecode_Release(fr);
                }
                IWICBitmapDecoder_Release(dec);
            }
            IWICImagingFactory_Release(fac);
        }
        IStream_Release(stm);
    } else {
        GlobalFree(hg);
    }
    if (com_ok) CoUninitialize();
}

int main(void)
{
    BOOL have_wl = FALSE;
    test_httpapi_https_fixes();
    test_rpc_ee_info_abi();
    test_winhttp_password_lifecycle();
    test_msasn1_uncapped();
    test_wayland_nested_popup_reposition(&have_wl);
    test_d3d10_large_fx10_arrays();
    test_wic_tiff_over_65536_strips();

    if (g_fails) {
        printf("TEST_H22_S2_S3_1440 FAILED (%d failures, wayland=%d)\n", g_fails, (int)have_wl);
        return 1;
    }
    printf("TEST_H22_S2_S3_1440 OK (wayland=%d)\n", (int)have_wl);
    return 0;
}
