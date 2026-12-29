/*
 * test_h45_p0_winhttp_dse_1440.c — Hunt 45 WinHTTP P0 + P1 + P2 regression test:
 *  - H45-NFI-01 [P0]: snapshot+zero-before-free in WinHttpFreeProxySettings,
 *                     WinHttpConnectionFreeProxyList, WinHttpConnectionFreeProxyInfo,
 *                     WinHttpConnectionFreeNameList, WinHttpFreeProxyResult/Ex,
 *                     WinHttpFreeProxySettingsEx (incl. RO struct & overflow count).
 *  - H45-DSE-01 [P1]: ws_close_handle breaks cleanly during ExitProcess DLL_PROCESS_DETACH
 *                     when a peer thread is stopped inside WinHttpWebSocketReceive, and
 *                     completes quickly on normal close via condvar (no 1 kHz poll hang).
 *  - H45-NFI-09 [P1]: RO & RW->RO straddling output safety (no crash, no partial clobber)
 *                     across WinHttpGetIEProxyConfigForCurrentUser,
 *                     WinHttpGetDefaultProxyConfiguration, WinHttpSetDefaultProxyConfiguration,
 *                     WinHttpReadProxySettings, WinHttpQueryHeaders, WinHttpQueryOption,
 *                     WinHttpSetOption, WinHttpTimeFromSystemTime/ToSystemTime,
 *                     WinHttpCreateUrl/CrackUrl, WinHttpConnection*, WinHttpGetTunnelSocket,
 *                     WinHttpQueryHeadersEx, WinHttpGetProxySettingsResultEx, etc.
 *  - H45-NFI-12 [P2]: errno preserved across WinHttpDetectAutoProxyConfigUrl &
 *                     WinHttpQueryHeaders(FLAG_NUMBER/NUMBER64) overflow parsing.
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <windows.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%lu)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- WinHTTP ABI structs ---- */
typedef struct { BOOL fAutoDetect; WCHAR *lpszAutoConfigUrl, *lpszProxy, *lpszProxyBypass; } IE_PROXY_CONFIG_;
typedef struct { DWORD dwAccessType; WCHAR *lpszProxy, *lpszProxyBypass; } PROXY_INFO_;
typedef struct { BOOL fProxy, fBypass; int ProxyScheme; WCHAR *pwszProxy; WORD ProxyPort; } PROXY_RESULT_ENTRY_;
typedef struct { DWORD cEntries; PROXY_RESULT_ENTRY_ *pEntries; } PROXY_RESULT_;
typedef struct {
    DWORD cEntries;
    PROXY_RESULT_ENTRY_ *pEntries;
    HANDLE hProxyDetectionHandle;
    DWORD dwProxyInterfaceAffinity;
} PROXY_RESULT_EX_;
typedef struct { BYTE pbBuffer[128]; } PROXY_NET_KEY_;
typedef struct { DWORD dwLowDateTime, dwHighDateTime; } PROXY_FT_;
typedef struct {
    DWORD dwStructSize;
    DWORD dwFlags;
    DWORD dwCurrentSettingsVersion;
    WCHAR *pwszConnectionName;
    WCHAR *pwszProxy;
    WCHAR *pwszProxyBypass;
    WCHAR *pwszAutoconfigUrl;
    WCHAR *pwszAutoconfigSecondaryUrl;
    DWORD dwAutoDiscoveryFlags;
    WCHAR *pwszLastKnownGoodAutoConfigUrl;
    DWORD dwAutoconfigReloadDelayMins;
    PROXY_FT_ ftLastKnownDetectTime;
    DWORD dwDetectedInterfaceIpCount;
    DWORD *pdwDetectedInterfaceIp;
    DWORD cNetworkKeys;
    PROXY_NET_KEY_ *pNetworkKeys;
} PROXY_SETTINGS_;
typedef struct {
    DWORD dwStructSize;
    LPWSTR lpszScheme; DWORD dwSchemeLength; int nScheme;
    LPWSTR lpszHostName; DWORD dwHostNameLength; WORD nPort;
    LPWSTR lpszUserName; DWORD dwUserNameLength;
    LPWSTR lpszPassword; DWORD dwPasswordLength;
    LPWSTR lpszUrlPath; DWORD dwUrlPathLength;
    LPWSTR lpszExtraInfo; DWORD dwExtraInfoLength;
} URL_COMP_W_;
typedef struct {
    DWORD version;
    WCHAR *friendly_name;
    DWORD flags;
    DWORD sw;
    union {
        struct { WCHAR *server, *user, *pass, *excep, *extra; WORD port; } config;
        struct { WCHAR *script, *user, *pass; } script;
    } u;
} CONN_PROXY_INFO_;
typedef struct { WCHAR wszName[65]; } CONN_NAME_;
typedef struct { DWORD count; CONN_NAME_ *names; } CONN_NAME_LIST_;
typedef struct { DWORD type; CONN_PROXY_INFO_ info; } CONN_PROXY_ELEM_;
typedef struct { DWORD count; CONN_PROXY_ELEM_ *proxies; } CONN_PROXY_LIST_;
#if !defined(_WIN64)
#pragma pack(push, 4)
#endif
typedef struct {
    uint64_t generation_id;
    uint64_t flags;
    WCHAR *pac_url;
    WCHAR *proxy;
    WCHAR *secure_proxy;
    DWORD bypass_count;
    WCHAR **bypasses;
    DWORD if_index;
    WCHAR *conn_name;
} PROXY_SETTINGS_EX_;
#if !defined(_WIN64)
#pragma pack(pop)
#endif
typedef struct { const void *name; const void *value; } EXT_HEADER_;

/* ---- Dynamic WinHTTP & Winsock imports ---- */
typedef void *(WINAPI *fn_Open)(const WCHAR *, DWORD, const WCHAR *, const WCHAR *, DWORD);
typedef void *(WINAPI *fn_Connect)(void *, const WCHAR *, WORD, DWORD);
typedef void *(WINAPI *fn_OpenReq)(void *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR **, DWORD);
typedef BOOL  (WINAPI *fn_Close)(void *);
typedef BOOL  (WINAPI *fn_AddHdrs)(void *, const WCHAR *, DWORD, DWORD);
typedef BOOL  (WINAPI *fn_SendReq)(void *, const WCHAR *, DWORD, void *, DWORD, DWORD, DWORD_PTR);
typedef BOOL  (WINAPI *fn_RecvResp)(void *, void *);
typedef BOOL  (WINAPI *fn_QueryHdrs)(void *, DWORD, const WCHAR *, void *, DWORD *, DWORD *);
typedef BOOL  (WINAPI *fn_QueryOpt)(void *, DWORD, void *, DWORD *);
typedef BOOL  (WINAPI *fn_SetOpt)(void *, DWORD, void *, DWORD);
typedef BOOL  (WINAPI *fn_GetIEProxy)(IE_PROXY_CONFIG_ *);
typedef BOOL  (WINAPI *fn_GetDefProxy)(PROXY_INFO_ *);
typedef BOOL  (WINAPI *fn_SetDefProxy)(PROXY_INFO_ *);
typedef BOOL  (WINAPI *fn_DetectAuto)(DWORD, WCHAR **);
typedef DWORD (WINAPI *fn_CreateRes)(void *, void **);
typedef void  (WINAPI *fn_FreeRes)(PROXY_RESULT_ *);
typedef void  (WINAPI *fn_FreeResEx)(PROXY_RESULT_EX_ *);
typedef void  (WINAPI *fn_FreeSettings)(PROXY_SETTINGS_ *);
typedef DWORD (WINAPI *fn_ReadSettings)(void *, const WCHAR *, BOOL, BOOL, DWORD *, BOOL *, PROXY_SETTINGS_ *);
typedef DWORD (WINAPI *fn_WriteSettings)(void *, BOOL, PROXY_SETTINGS_ *);
typedef BOOL  (WINAPI *fn_TimeFrom)(const SYSTEMTIME *, WCHAR *);
typedef BOOL  (WINAPI *fn_TimeTo)(const WCHAR *, SYSTEMTIME *);
typedef BOOL  (WINAPI *fn_CreateUrl)(URL_COMP_W_ *, DWORD, WCHAR *, DWORD *);
typedef BOOL  (WINAPI *fn_CrackUrl)(const WCHAR *, DWORD, DWORD, URL_COMP_W_ *);
typedef void *(WINAPI *fn_WsUpgrade)(void *, DWORD_PTR);
typedef DWORD (WINAPI *fn_WsRecv)(void *, void *, DWORD, DWORD *, DWORD *);
typedef DWORD (WINAPI *fn_QueryHdrsEx)(void *, DWORD, uint64_t, UINT, DWORD *, const void *, void *, DWORD *, EXT_HEADER_ **, DWORD *);
typedef DWORD (WINAPI *fn_GetTunnel)(void *, uintptr_t *, BYTE **, DWORD *);
typedef DWORD (WINAPI *fn_ConnSetProxy)(const WCHAR *, DWORD, const CONN_PROXY_INFO_ *);
typedef DWORD (WINAPI *fn_ConnGetProxy)(const WCHAR *, DWORD, CONN_PROXY_INFO_ *);
typedef void  (WINAPI *fn_ConnFreeProxy)(CONN_PROXY_INFO_ *);
typedef DWORD (WINAPI *fn_ConnGetNames)(CONN_NAME_LIST_ *);
typedef void  (WINAPI *fn_ConnFreeNames)(CONN_NAME_LIST_ *);
typedef DWORD (WINAPI *fn_ConnGetList)(const WCHAR *, CONN_PROXY_LIST_ *);
typedef void  (WINAPI *fn_ConnFreeList)(CONN_PROXY_LIST_ *);
typedef DWORD (WINAPI *fn_ConnSetPolicy)(const WCHAR *, DWORD, const void *);
typedef DWORD (WINAPI *fn_GetSettingsResEx)(void *, PROXY_SETTINGS_EX_ *);
typedef DWORD (WINAPI *fn_FreeSettingsEx)(DWORD, PROXY_SETTINGS_EX_ *);
typedef DWORD (WINAPI *fn_RegProxyChg)(uint64_t, void (WINAPI *)(uint64_t, void *), void *, void **);
typedef DWORD (WINAPI *fn_UnregProxyChg)(void *);
typedef DWORD (WINAPI *fn_UiProxyStr)(const PROXY_SETTINGS_ *, WCHAR **);
typedef DWORD (WINAPI *fn_SaveCreds)(DWORD, const WCHAR *, const WCHAR *, const WCHAR *);
typedef DWORD (WINAPI *fn_QueryConnGrp)(void *, const void *, uint64_t, void **);
typedef void  (WINAPI *fn_FreeConnGrp)(void *);
typedef DWORD (WINAPI *fn_ProbeConn)(void *, DWORD, const WCHAR *, DWORD *, void *, void *);

static fn_Open pOpen;
static fn_Connect pConnect;
static fn_OpenReq pOpenReq;
static fn_Close pClose;
static fn_AddHdrs pAddHdrs;
static fn_SendReq pSendReq;
static fn_RecvResp pRecvResp;
static fn_QueryHdrs pQueryHdrs;
static fn_QueryOpt pQueryOpt;
static fn_SetOpt pSetOpt;
static fn_GetIEProxy pGetIEProxy;
static fn_GetDefProxy pGetDefProxy;
static fn_SetDefProxy pSetDefProxy;
static fn_DetectAuto pDetectAuto;
static fn_CreateRes pCreateRes;
static fn_FreeRes pFreeRes;
static fn_FreeResEx pFreeResEx;
static fn_FreeSettings pFreeSettings;
static fn_ReadSettings pReadSettings;
static fn_WriteSettings pWriteSettings;
static fn_TimeFrom pTimeFrom;
static fn_TimeTo pTimeTo;
static fn_CreateUrl pCreateUrl;
static fn_CrackUrl pCrackUrl;
static fn_WsUpgrade pWsUpgrade;
static fn_WsRecv pWsRecv;
static fn_QueryHdrsEx pQueryHdrsEx;
static fn_GetTunnel pGetTunnel;
static fn_ConnSetProxy pConnSetProxy;
static fn_ConnGetProxy pConnGetProxy;
static fn_ConnFreeProxy pConnFreeProxy;
static fn_ConnGetNames pConnGetNames;
static fn_ConnFreeNames pConnFreeNames;
static fn_ConnGetList pConnGetList;
static fn_ConnFreeList pConnFreeList;
static fn_ConnSetPolicy pConnSetPolicy;
static fn_GetSettingsResEx pGetSettingsResEx;
static fn_FreeSettingsEx pFreeSettingsEx;
static fn_RegProxyChg pRegProxyChg;
static fn_UnregProxyChg pUnregProxyChg;
static fn_UiProxyStr pUiProxyStr;
static fn_SaveCreds pSaveCreds;
static fn_QueryConnGrp pQueryConnGrp;
static fn_FreeConnGrp pFreeConnGrp;
static fn_ProbeConn pProbeConn;

static int load_winhttp(void)
{
    HMODULE m = LoadLibraryA("winhttp.dll");
    CHECK(m != NULL, "LoadLibrary(winhttp.dll)");
    if (!m) return 0;
#define G(var, name) do { var = (__typeof__(var))(void *)GetProcAddress(m, name); CHECK(var != NULL, "export " name); } while (0)
    G(pOpen, "WinHttpOpen");
    G(pConnect, "WinHttpConnect");
    G(pOpenReq, "WinHttpOpenRequest");
    G(pClose, "WinHttpCloseHandle");
    G(pAddHdrs, "WinHttpAddRequestHeaders");
    G(pSendReq, "WinHttpSendRequest");
    G(pRecvResp, "WinHttpReceiveResponse");
    G(pQueryHdrs, "WinHttpQueryHeaders");
    G(pQueryOpt, "WinHttpQueryOption");
    G(pSetOpt, "WinHttpSetOption");
    G(pGetIEProxy, "WinHttpGetIEProxyConfigForCurrentUser");
    G(pGetDefProxy, "WinHttpGetDefaultProxyConfiguration");
    G(pSetDefProxy, "WinHttpSetDefaultProxyConfiguration");
    G(pDetectAuto, "WinHttpDetectAutoProxyConfigUrl");
    G(pCreateRes, "WinHttpCreateProxyResolver");
    G(pFreeRes, "WinHttpFreeProxyResult");
    G(pFreeResEx, "WinHttpFreeProxyResultEx");
    G(pFreeSettings, "WinHttpFreeProxySettings");
    G(pReadSettings, "WinHttpReadProxySettings");
    G(pWriteSettings, "WinHttpWriteProxySettings");
    G(pTimeFrom, "WinHttpTimeFromSystemTime");
    G(pTimeTo, "WinHttpTimeToSystemTime");
    G(pCreateUrl, "WinHttpCreateUrl");
    G(pCrackUrl, "WinHttpCrackUrl");
    G(pWsUpgrade, "WinHttpWebSocketCompleteUpgrade");
    G(pWsRecv, "WinHttpWebSocketReceive");
    G(pQueryHdrsEx, "WinHttpQueryHeadersEx");
    G(pGetTunnel, "WinHttpGetTunnelSocket");
    G(pConnSetProxy, "WinHttpConnectionSetProxyInfo");
    G(pConnGetProxy, "WinHttpConnectionGetProxyInfo");
    G(pConnFreeProxy, "WinHttpConnectionFreeProxyInfo");
    G(pConnGetNames, "WinHttpConnectionGetNameList");
    G(pConnFreeNames, "WinHttpConnectionFreeNameList");
    G(pConnGetList, "WinHttpConnectionGetProxyList");
    G(pConnFreeList, "WinHttpConnectionFreeProxyList");
    G(pConnSetPolicy, "WinHttpConnectionSetPolicyEntries");
    G(pGetSettingsResEx, "WinHttpGetProxySettingsResultEx");
    G(pFreeSettingsEx, "WinHttpFreeProxySettingsEx");
    G(pRegProxyChg, "WinHttpRegisterProxyChangeNotification");
    G(pUnregProxyChg, "WinHttpUnregisterProxyChangeNotification");
    G(pUiProxyStr, "WinHttpCreateUiCompatibleProxyString");
    G(pSaveCreds, "WinHttpSaveProxyCredentials");
    G(pQueryConnGrp, "WinHttpQueryConnectionGroup");
    G(pFreeConnGrp, "WinHttpFreeQueryConnectionGroupResult");
    G(pProbeConn, "WinHttpProbeConnectivity");
#undef G
    return g_fail == 0;
}

static WCHAR *alloc_wstr(const WCHAR *s)
{
    size_t n = (wcslen(s) + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)LocalAlloc(LPTR, n);
    if (p) memcpy(p, s, n);
    return p;
}

static int all_bytes_eq(const void *p, size_t n, unsigned char val)
{
    const unsigned char *b = (const unsigned char *)p;
    for (size_t i = 0; i < n; i++) if (b[i] != val) return 0;
    return 1;
}

static void WINAPI dummy_proxy_cb(uint64_t flags, void *ctx) { (void)flags; (void)ctx; }

/* ---- H45-DSE-01: ExitProcess DLL_PROCESS_DETACH WebSocket close ---- */
static void *volatile g_detach_ws = NULL;
static volatile LONG g_detach_ran = 0;

static void WINAPI ws_exit_tls_cb(PVOID dll, DWORD reason, PVOID reserved)
{
    (void)dll; (void)reserved;
    if (reason == DLL_PROCESS_DETACH && g_detach_ws && pClose) {
        void *ws = g_detach_ws;
        g_detach_ws = NULL;
        pClose(ws);
        InterlockedExchange(&g_detach_ran, 1);
    }
}
__attribute__((section(".CRT$XLB"), used)) PIMAGE_TLS_CALLBACK g_h45_ws_tls_cb = ws_exit_tls_cb;

/* Minimal RFC 6455 SHA-1 + Base64 for loopback WebSocket upgrade server */
static void sha1(const unsigned char *m, size_t n, unsigned char out[20])
{
    unsigned h[5] = { 0x67452301, 0xEFCDAB89, 0x98BADCFE, 0x10325476, 0xC3D2E1F0 };
    size_t total = ((n + 9 + 63) / 64) * 64;
    unsigned char *b = (unsigned char *)calloc(1, total);
    memcpy(b, m, n); b[n] = 0x80;
    unsigned long long bits = (unsigned long long)n * 8;
    for (int i = 0; i < 8; i++) b[total - 1 - i] = (unsigned char)(bits >> (8 * i));
    for (size_t off = 0; off < total; off += 64) {
        unsigned w[80];
        for (int i = 0; i < 16; i++)
            w[i] = (unsigned)b[off + 4 * i] << 24 | (unsigned)b[off + 4 * i + 1] << 16 |
                   (unsigned)b[off + 4 * i + 2] << 8 | b[off + 4 * i + 3];
        for (int i = 16; i < 80; i++) {
            unsigned x = w[i - 3] ^ w[i - 8] ^ w[i - 14] ^ w[i - 16];
            w[i] = x << 1 | x >> 31;
        }
        unsigned a = h[0], bb = h[1], c = h[2], d = h[3], e = h[4];
        for (int i = 0; i < 80; i++) {
            unsigned f, k;
            if (i < 20) { f = (bb & c) | (~bb & d); k = 0x5A827999; }
            else if (i < 40) { f = bb ^ c ^ d; k = 0x6ED9EBA1; }
            else if (i < 60) { f = (bb & c) | (bb & d) | (c & d); k = 0x8F1BBCDC; }
            else { f = bb ^ c ^ d; k = 0xCA62C1D6; }
            unsigned t = (a << 5 | a >> 27) + f + e + k + w[i];
            e = d; d = c; c = bb << 30 | bb >> 2; bb = a; a = t;
        }
        h[0] += a; h[1] += bb; h[2] += c; h[3] += d; h[4] += e;
    }
    for (int i = 0; i < 5; i++) for (int j = 0; j < 4; j++) out[4 * i + j] = (unsigned char)(h[i] >> (24 - 8 * j));
    free(b);
}
static void b64(const unsigned char *p, size_t n, char *out)
{
    static const char t[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    size_t o = 0;
    for (size_t i = 0; i < n; i += 3) {
        unsigned v = p[i] << 16 | (i + 1 < n ? p[i + 1] << 8 : 0) | (i + 2 < n ? p[i + 2] : 0);
        out[o++] = t[v >> 18]; out[o++] = t[(v >> 12) & 63];
        out[o++] = i + 1 < n ? t[(v >> 6) & 63] : '='; out[o++] = i + 2 < n ? t[v & 63] : '=';
    }
    out[o] = 0;
}

typedef int    (WSAAPI *fn_WSAStartup)(WORD, LPWSADATA);
typedef SOCKET (WSAAPI *fn_socket)(int, int, int);
typedef int    (WSAAPI *fn_bind)(SOCKET, const struct sockaddr *, int);
typedef int    (WSAAPI *fn_listen)(SOCKET, int);
typedef SOCKET (WSAAPI *fn_accept)(SOCKET, struct sockaddr *, int *);
typedef int    (WSAAPI *fn_getsockname)(SOCKET, struct sockaddr *, int *);
typedef int    (WSAAPI *fn_recv)(SOCKET, char *, int, int);
typedef int    (WSAAPI *fn_send)(SOCKET, const char *, int, int);
typedef int    (WSAAPI *fn_closesocket)(SOCKET);

static fn_WSAStartup pWSAStartup;
static fn_socket pSocket;
static fn_bind pBind;
static fn_listen pListen;
static fn_accept pAccept;
static fn_getsockname pGetsockname;
static fn_recv pRecv;
static fn_send pSend;
static fn_closesocket pClosesocket;

static int load_ws2(void)
{
    HMODULE m = LoadLibraryA("ws2_32.dll");
    if (!m) return 0;
    pWSAStartup = (fn_WSAStartup)(void *)GetProcAddress(m, "WSAStartup");
    pSocket = (fn_socket)(void *)GetProcAddress(m, "socket");
    pBind = (fn_bind)(void *)GetProcAddress(m, "bind");
    pListen = (fn_listen)(void *)GetProcAddress(m, "listen");
    pAccept = (fn_accept)(void *)GetProcAddress(m, "accept");
    pGetsockname = (fn_getsockname)(void *)GetProcAddress(m, "getsockname");
    pRecv = (fn_recv)(void *)GetProcAddress(m, "recv");
    pSend = (fn_send)(void *)GetProcAddress(m, "send");
    pClosesocket = (fn_closesocket)(void *)GetProcAddress(m, "closesocket");
    return pWSAStartup && pSocket && pBind && pListen && pAccept && pGetsockname && pRecv && pSend && pClosesocket;
}

static unsigned short bs16(unsigned short x) { return (unsigned short)((x << 8) | (x >> 8)); }
static unsigned long bs32(unsigned long x)
{
    return ((x & 0xFFu) << 24) | ((x & 0xFF00u) << 8) | ((x & 0xFF0000u) >> 8) | ((x & 0xFF000000u) >> 24);
}

typedef struct {
    SOCKET ls;
    HANDLE stop_ev;
} ws_srv_arg;

static DWORD WINAPI ws_srv_thread(void *arg)
{
    ws_srv_arg *a = (ws_srv_arg *)arg;
    SOCKET c = pAccept(a->ls, NULL, NULL);
    if (c == INVALID_SOCKET) return 0;
    char req[4096];
    int got = 0;
    while (got < (int)sizeof(req) - 1) {
        int r = pRecv(c, req + got, (int)sizeof(req) - 1 - got, 0);
        if (r <= 0) break;
        got += r;
        req[got] = 0;
        if (strstr(req, "\r\n\r\n")) break;
    }
    const char *kp = strstr(req, "Sec-WebSocket-Key:");
    if (kp) {
        kp += 18;
        while (*kp == ' ' || *kp == '\t') kp++;
        const char *ke = strstr(kp, "\r\n");
        if (ke && ke > kp && (ke - kp) < 128) {
            char in[256];
            size_t kl = (size_t)(ke - kp);
            memcpy(in, kp, kl);
            memcpy(in + kl, "258EAFA5-E914-47DA-95CA-C5AB0DC85B11", 37);
            unsigned char dig[20];
            char acc[64];
            sha1((const unsigned char *)in, kl + 36, dig);
            b64(dig, 20, acc);
            char resp[512];
            int rn = snprintf(resp, sizeof resp,
                "HTTP/1.1 101 Switching Protocols\r\n"
                "Upgrade: websocket\r\n"
                "Connection: Upgrade\r\n"
                "Sec-WebSocket-Accept: %s\r\n\r\n", acc);
            pSend(c, resp, rn, 0);
            /* Hold socket open silently so client WinHttpWebSocketReceive blocks */
            WaitForSingleObject(a->stop_ev, 10000);
        }
    }
    pClosesocket(c);
    return 0;
}

typedef struct {
    void *ws;
    HANDLE entered_ev;
    DWORD rc;
} ws_recv_arg;

static DWORD WINAPI ws_recv_thread(void *arg)
{
    ws_recv_arg *a = (ws_recv_arg *)arg;
    char buf[64];
    DWORD got = 0, type = 0;
    SetEvent(a->entered_ev);
    a->rc = pWsRecv(a->ws, buf, sizeof buf, &got, &type);
    return 0;
}

static void *open_loopback_ws(SOCKET *out_ls, HANDLE *out_stop, HANDLE *out_srv,
                              void **out_ses, void **out_con, void **out_req)
{
    WSADATA wd;
    if (pWSAStartup(0x0202, &wd) != 0) return NULL;
    SOCKET ls = pSocket(AF_INET, SOCK_STREAM, 0);
    if (ls == INVALID_SOCKET) return NULL;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof sa);
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = bs32(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (pBind(ls, (struct sockaddr *)&sa, sizeof sa) != 0 || pListen(ls, 4) != 0) {
        pClosesocket(ls);
        return NULL;
    }
    int slen = sizeof sa;
    pGetsockname(ls, (struct sockaddr *)&sa, &slen);
    WORD port = bs16(sa.sin_port);

    HANDLE stop_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    static ws_srv_arg srv_arg;
    srv_arg.ls = ls;
    srv_arg.stop_ev = stop_ev;
    HANDLE srv = CreateThread(NULL, 0, ws_srv_thread, &srv_arg, 0, NULL);

    void *ses = pOpen(L"H45-WS/1.0", 1 /* NO_PROXY */, NULL, NULL, 0);
    void *con = ses ? pConnect(ses, L"127.0.0.1", port, 0) : NULL;
    void *req = con ? pOpenReq(con, L"GET", L"/ws", NULL, NULL, NULL, 0) : NULL;
    void *ws = NULL;
    if (req && pSetOpt(req, 114 /* UPGRADE_TO_WEB_SOCKET */, NULL, 0) &&
        pSendReq(req, NULL, 0, NULL, 0, 0, 0) && pRecvResp(req, NULL)) {
        ws = pWsUpgrade(req, 0);
    }
    *out_ls = ls; *out_stop = stop_ev; *out_srv = srv;
    *out_ses = ses; *out_con = con; *out_req = req;
    return ws;
}

static int run_ws_exit_child(void)
{
    if (!load_winhttp() || !load_ws2()) return 10;
    SOCKET ls = INVALID_SOCKET;
    HANDLE stop_ev = NULL, srv = NULL;
    void *ses = NULL, *con = NULL, *req = NULL;
    void *ws = open_loopback_ws(&ls, &stop_ev, &srv, &ses, &con, &req);
    if (!ws) return 11;

    static ws_recv_arg rarg;
    rarg.ws = ws;
    rarg.entered_ev = CreateEventA(NULL, TRUE, FALSE, NULL);
    rarg.rc = 0;
    HANDLE rt = CreateThread(NULL, 0, ws_recv_thread, &rarg, 0, NULL);
    if (!rt) return 12;
    WaitForSingleObject(rarg.entered_ev, 5000);
    Sleep(80); /* Ensure worker thread is blocked inside WinHttpWebSocketReceive (ws_use active) */

    /* Arm TLS DLL_PROCESS_DETACH callback to call WinHttpCloseHandle(ws) during ExitProcess */
    g_detach_ws = ws;
    ExitProcess(0);
    return 13; /* unreachable */
}

static void test_h45_dse_01(void)
{
    if (!load_ws2()) { CHECK(0, "load ws2_32.dll"); return; }

    /* 1. Normal close while a peer thread is blocked in WinHttpWebSocketReceive (condvar wakeup) */
    {
        SOCKET ls = INVALID_SOCKET;
        HANDLE stop_ev = NULL, srv = NULL;
        void *ses = NULL, *con = NULL, *req = NULL;
        void *ws = open_loopback_ws(&ls, &stop_ev, &srv, &ses, &con, &req);
        CHECK(ws != NULL, "open_loopback_ws normal");
        if (ws) {
            ws_recv_arg rarg = { ws, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
            HANDLE rt = CreateThread(NULL, 0, ws_recv_thread, &rarg, 0, NULL);
            CHECK(rt != NULL, "CreateThread ws_recv");
            if (rt) {
                WaitForSingleObject(rarg.entered_ev, 5000);
                Sleep(60);
                DWORD t0 = GetTickCount();
                CHECK(pClose(ws), "WinHttpCloseHandle(ws) normal");
                DWORD dt = GetTickCount() - t0;
                CHECK(dt < 2000, "WinHttpCloseHandle(ws) fast close (dt=%lu)", dt);
                CHECK(WaitForSingleObject(rt, 3000) == WAIT_OBJECT_0, "ws_recv_thread exited after close");
                CHECK(rarg.rc == 12017 /* ERROR_WINHTTP_OPERATION_CANCELLED */,
                      "ws_recv returned OPERATION_CANCELLED (got %lu)", rarg.rc);
                CloseHandle(rt);
            }
            CloseHandle(rarg.entered_ev);
        }
        SetEvent(stop_ev);
        if (srv) { WaitForSingleObject(srv, 3000); CloseHandle(srv); }
        if (req) pClose(req);
        if (con) pClose(con);
        if (ses) pClose(ses);
        if (ls != INVALID_SOCKET) pClosesocket(ls);
        if (stop_ev) CloseHandle(stop_ev);
    }

    /* 2. ExitProcess DLL_PROCESS_DETACH close while peer thread is stopped inside WinHttpWebSocketReceive */
    {
        WCHAR exe[MAX_PATH];
        DWORD el = GetModuleFileNameW(NULL, exe, MAX_PATH);
        CHECK(el > 0 && el < MAX_PATH, "GetModuleFileNameW");
        WCHAR cmd[MAX_PATH + 64];
        _snwprintf(cmd, MAX_PATH + 64, L"\"%s\" --ws-exit-child", exe);
        STARTUPINFOW si;
        PROCESS_INFORMATION pi;
        memset(&si, 0, sizeof si);
        memset(&pi, 0, sizeof pi);
        si.cb = sizeof si;
        DWORD t0 = GetTickCount();
        BOOL ok = CreateProcessW(NULL, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi);
        CHECK(ok, "CreateProcessW --ws-exit-child");
        if (ok) {
            DWORD wr = WaitForSingleObject(pi.hProcess, 4000);
            DWORD dt = GetTickCount() - t0;
            DWORD ec = 999;
            GetExitCodeProcess(pi.hProcess, &ec);
            CHECK(wr == WAIT_OBJECT_0, "ws-exit-child exited without ExitProcess hang (wr=%lu, dt=%lu)", wr, dt);
            CHECK(ec == 0, "ws-exit-child exit code 0 (got %lu, dt=%lu)", ec, dt);
            CHECK(dt < 3500, "ws-exit-child exited cleanly before watchdog (dt=%lu ms)", dt);
            if (wr != WAIT_OBJECT_0) TerminateProcess(pi.hProcess, 1);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
    }
}

/* ---- H45-NFI-01: Safe snapshot + zero-before-free in WinHttp*Free* ---- */
static void test_h45_nfi_01(void *ro_page, void *na_page)
{
    /* 1. WinHttpFreeProxySettings: valid 8-field struct -> zeroed + safe double-call + RO safety */
    {
        PROXY_SETTINGS_ ps;
        memset(&ps, 0, sizeof ps);
        ps.dwStructSize = sizeof ps;
        ps.dwFlags = 3;
        ps.pwszConnectionName = alloc_wstr(L"conn0");
        ps.pwszProxy = alloc_wstr(L"http=127.0.0.1:8080");
        ps.pwszProxyBypass = alloc_wstr(L"localhost");
        ps.pwszAutoconfigUrl = alloc_wstr(L"http://127.0.0.1/pac");
        ps.pwszAutoconfigSecondaryUrl = alloc_wstr(L"http://127.0.0.1/pac2");
        ps.pwszLastKnownGoodAutoConfigUrl = alloc_wstr(L"http://127.0.0.1/lkg");
        ps.dwDetectedInterfaceIpCount = 1;
        ps.pdwDetectedInterfaceIp = (DWORD *)LocalAlloc(LPTR, sizeof(DWORD));
        ps.cNetworkKeys = 1;
        ps.pNetworkKeys = (PROXY_NET_KEY_ *)LocalAlloc(LPTR, sizeof(PROXY_NET_KEY_));
        pFreeSettings(&ps);
        CHECK(all_bytes_eq(&ps, sizeof ps, 0), "WinHttpFreeProxySettings zeroed entire struct");
        /* Second call on zeroed struct must be a safe no-op */
        pFreeSettings(&ps);
        /* RO and NOACCESS pointers must not crash */
        pFreeSettings((PROXY_SETTINGS_ *)ro_page);
        pFreeSettings((PROXY_SETTINGS_ *)na_page);
    }

    /* 2. WinHttpConnectionFreeProxyList: valid multi-element list + overflow count + RO safety */
    {
        CONN_PROXY_ELEM_ *elems = (CONN_PROXY_ELEM_ *)LocalAlloc(LPTR, 2 * sizeof(CONN_PROXY_ELEM_));
        CHECK(elems != NULL, "LocalAlloc elems");
        if (elems) {
            elems[0].type = 0;
            elems[0].info.version = 1;
            elems[0].info.sw = 0;
            elems[0].info.friendly_name = alloc_wstr(L"cfg0");
            elems[0].info.u.config.server = alloc_wstr(L"proxy.local");
            elems[0].info.u.config.user = alloc_wstr(L"alice");
            elems[0].info.u.config.pass = alloc_wstr(L"s3cr3t");
            elems[0].info.u.config.excep = alloc_wstr(L"*.local");
            elems[0].info.u.config.extra = alloc_wstr(L"x");

            elems[1].type = 0;
            elems[1].info.version = 1;
            elems[1].info.sw = 1;
            elems[1].info.friendly_name = alloc_wstr(L"scr1");
            elems[1].info.u.script.script = alloc_wstr(L"http://proxy.local/wpad.dat");
            elems[1].info.u.script.user = alloc_wstr(L"bob");
            elems[1].info.u.script.pass = alloc_wstr(L"p@ss");

            CONN_PROXY_LIST_ list = { 2, elems };
            pConnFreeList(&list);
            CHECK(list.count == 0 && list.proxies == NULL, "WinHttpConnectionFreeProxyList zeroed list");
        }
        /* Overflow count with unmapped pointer must not crash */
        CONN_PROXY_LIST_ bad_list = { 0xFFFFFFFFu, (CONN_PROXY_ELEM_ *)na_page };
        pConnFreeList(&bad_list);
        CHECK(bad_list.count == 0 && bad_list.proxies == NULL, "WinHttpConnectionFreeProxyList bad count zeroed");
        pConnFreeList((CONN_PROXY_LIST_ *)ro_page);
        pConnFreeList((CONN_PROXY_LIST_ *)na_page);
    }

    /* 3. WinHttpFreeProxyResult / Ex / WinHttpFreeProxySettingsEx / WinHttpConnectionFreeNameList */
    {
        PROXY_RESULT_ENTRY_ *e1 = (PROXY_RESULT_ENTRY_ *)LocalAlloc(LPTR, sizeof(PROXY_RESULT_ENTRY_));
        e1->pwszProxy = alloc_wstr(L"127.0.0.1");
        PROXY_RESULT_ pr = { 1, e1 };
        pFreeRes(&pr);
        CHECK(pr.cEntries == 0 && pr.pEntries == NULL, "WinHttpFreeProxyResult zeroed");
        pFreeRes((PROXY_RESULT_ *)ro_page);
        pFreeRes((PROXY_RESULT_ *)na_page);

        PROXY_RESULT_ENTRY_ *e2 = (PROXY_RESULT_ENTRY_ *)LocalAlloc(LPTR, sizeof(PROXY_RESULT_ENTRY_));
        e2->pwszProxy = alloc_wstr(L"127.0.0.1");
        PROXY_RESULT_EX_ pre = { 1, e2, (HANDLE)(uintptr_t)0x1234, 7 };
        pFreeResEx(&pre);
        CHECK(all_bytes_eq(&pre, sizeof pre, 0), "WinHttpFreeProxyResultEx zeroed");
        pFreeResEx((PROXY_RESULT_EX_ *)ro_page);

        PROXY_SETTINGS_EX_ pse;
        memset(&pse, 0, sizeof pse);
        pse.pac_url = alloc_wstr(L"http://a/pac");
        pse.proxy = alloc_wstr(L"127.0.0.1:8080");
        pse.secure_proxy = alloc_wstr(L"127.0.0.1:8443");
        pse.conn_name = alloc_wstr(L"lan");
        pse.bypass_count = 1;
        pse.bypasses = (WCHAR **)LocalAlloc(LPTR, sizeof(WCHAR *));
        pse.bypasses[0] = alloc_wstr(L"*.internal");
        CHECK(pFreeSettingsEx(0, &pse) == 0, "WinHttpFreeProxySettingsEx ok");
        CHECK(all_bytes_eq(&pse, sizeof pse, 0), "WinHttpFreeProxySettingsEx zeroed");
        CHECK(pFreeSettingsEx(0, (PROXY_SETTINGS_EX_ *)ro_page) == ERROR_INVALID_PARAMETER, "FreeProxySettingsEx RO");

        CONN_NAME_LIST_ nl = { 1, (CONN_NAME_ *)LocalAlloc(LPTR, sizeof(CONN_NAME_)) };
        pConnFreeNames(&nl);
        CHECK(nl.count == 0 && nl.names == NULL, "WinHttpConnectionFreeNameList zeroed");
        pConnFreeNames((CONN_NAME_LIST_ *)ro_page);
    }
}

/* ---- H45-NFI-09 + H45-NFI-12: RW->RO output safety, TOCTOU, STL locks, errno ---- */
static void test_h45_nfi_09_12(unsigned char *rw_ro_base, void *ro_page, void *na_page)
{
    /* rw_ro_base[0..4095] is RW, rw_ro_base[4096..8191] is RO */
    unsigned char *edge4 = rw_ro_base + 4096 - 4;
    unsigned char *edge8 = rw_ro_base + 4096 - 8;

    /* 1. WinHttpGetIEProxyConfigForCurrentUser & WinHttpGetDefaultProxyConfiguration on RW->RO */
    memset(edge4, 0xA5, 4);
    SetLastError(0);
    CHECK(!pGetIEProxy((IE_PROXY_CONFIG_ *)edge4) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetIEProxyConfig RW->RO rejected");
    CHECK(all_bytes_eq(edge4, 4, 0xA5), "GetIEProxyConfig RW->RO zero clobber");

    memset(edge4, 0xA5, 4);
    SetLastError(0);
    CHECK(!pGetDefProxy((PROXY_INFO_ *)edge4) && GetLastError() == ERROR_INVALID_PARAMETER,
          "GetDefaultProxy RW->RO rejected");
    CHECK(all_bytes_eq(edge4, 4, 0xA5), "GetDefaultProxy RW->RO zero clobber");

    /* Unprobed pointer to WinHttpSetDefaultProxyConfiguration must not crash */
    SetLastError(0);
    CHECK(!pSetDefProxy((PROXY_INFO_ *)na_page) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetDefaultProxy NOACCESS rejected");
    PROXY_INFO_ bad_pi = { 3, (WCHAR *)na_page, NULL };
    SetLastError(0);
    CHECK(!pSetDefProxy(&bad_pi) && GetLastError() == ERROR_INVALID_PARAMETER,
          "SetDefaultProxy bad lpszProxy rejected");

    /* 2. WinHttpOpen / Connect / Request / Headers / Options / ProxySettings */
    void *ses = pOpen(L"H45TestAgent/1.0", 1 /* NO_PROXY */, NULL, NULL, 0x10000000u /* ASYNC */);
    CHECK(ses != NULL, "WinHttpOpen async");
    if (!ses) return;

    /* WinHttpReadProxySettings: RW settings + RO version -> settings must NOT be clobbered! */
    PROXY_SETTINGS_ ps_canary;
    memset(&ps_canary, 0x5A, sizeof ps_canary);
    CHECK(pReadSettings(ses, L"h45conn", TRUE, FALSE, (DWORD *)ro_page, NULL, &ps_canary) == ERROR_INVALID_PARAMETER,
          "ReadProxySettings RO version rejected");
    CHECK(all_bytes_eq(&ps_canary, sizeof ps_canary, 0x5A), "ReadProxySettings RO version zero clobber");
    memset(edge8, 0xA5, 8);
    CHECK(pReadSettings(ses, L"h45conn", TRUE, FALSE, NULL, NULL, (PROXY_SETTINGS_ *)edge8) == ERROR_INVALID_PARAMETER,
          "ReadProxySettings RW->RO settings rejected");
    CHECK(all_bytes_eq(edge8, 8, 0xA5), "ReadProxySettings RW->RO settings zero clobber");

    /* Round-trip WriteProxySettings + ReadProxySettings + FreeProxySettings */
    PROXY_SETTINGS_ wps;
    memset(&wps, 0, sizeof wps);
    wps.dwStructSize = sizeof wps;
    wps.dwFlags = 3;
    wps.pwszConnectionName = (WCHAR *)L"h45conn";
    wps.pwszProxy = (WCHAR *)L"http=127.0.0.1:8888";
    wps.pwszProxyBypass = (WCHAR *)L"localhost";
    CHECK(pWriteSettings(ses, TRUE, &wps) == 0, "WriteProxySettings ok");
    PROXY_SETTINGS_ rps;
    memset(&rps, 0, sizeof rps);
    DWORD ver = 0; BOOL def_ret = TRUE;
    CHECK(pReadSettings(ses, L"h45conn", FALSE, FALSE, &ver, &def_ret, &rps) == 0, "ReadProxySettings ok");
    CHECK(rps.pwszProxy && wcscmp(rps.pwszProxy, L"http=127.0.0.1:8888") == 0 && !def_ret, "ReadProxySettings data");
    pFreeSettings(&rps);
    CHECK(all_bytes_eq(&rps, sizeof rps, 0), "FreeProxySettings cleared");

    /* WinHttpCreateProxyResolver + WinHttpGetProxySettingsResultEx on RW->RO */
    void *res = NULL;
    CHECK(pCreateRes(ses, (void **)ro_page) == ERROR_INVALID_PARAMETER, "CreateProxyResolver RO out");
    CHECK(pCreateRes(ses, &res) == 0 && res != NULL, "CreateProxyResolver ok");
    if (res) {
        memset(edge8, 0xA5, 8);
        CHECK(pGetSettingsResEx(res, (PROXY_SETTINGS_EX_ *)edge8) == ERROR_INVALID_PARAMETER,
              "GetProxySettingsResultEx RW->RO rejected");
        CHECK(all_bytes_eq(edge8, 8, 0xA5), "GetProxySettingsResultEx RW->RO zero clobber");
        PROXY_SETTINGS_EX_ pse;
        memset(&pse, 0, sizeof pse);
        CHECK(pGetSettingsResEx(res, &pse) == 0, "GetProxySettingsResultEx ok");
        CHECK(pFreeSettingsEx(0, &pse) == 0, "FreeProxySettingsEx ok");
        pClose(res);
    }

    /* WinHttpConnection* round-trip + RW->RO checks + STL lock paths */
    CONN_PROXY_INFO_ cpi;
    memset(&cpi, 0, sizeof cpi);
    cpi.version = 1; cpi.flags = 1; cpi.sw = 0;
    cpi.friendly_name = (WCHAR *)L"h45lan";
    cpi.u.config.server = (WCHAR *)L"127.0.0.1";
    cpi.u.config.port = 8080;
    cpi.u.config.pass = (WCHAR *)L"topsecret";
    CHECK(pConnSetProxy(L"h45lan", 0, &cpi) == 0, "ConnectionSetProxyInfo ok");
    CHECK(pConnSetProxy(L"h45lan", 0, (const CONN_PROXY_INFO_ *)na_page) == ERROR_INVALID_PARAMETER,
          "ConnectionSetProxyInfo NOACCESS");

    memset(edge4, 0xA5, 4);
    CHECK(pConnGetNames((CONN_NAME_LIST_ *)edge4) == ERROR_INVALID_PARAMETER, "ConnectionGetNameList RW->RO");
    CHECK(all_bytes_eq(edge4, 4, 0xA5), "ConnectionGetNameList RW->RO zero clobber");

    CONN_NAME_LIST_ nl = { 0, NULL };
    CHECK(pConnGetNames(&nl) == 0 && nl.count >= 1 && nl.names != NULL, "ConnectionGetNameList ok");
    pConnFreeNames(&nl);

    memset(edge4, 0xA5, 4);
    CHECK(pConnGetProxy(L"h45lan", 0, (CONN_PROXY_INFO_ *)edge4) == ERROR_INVALID_PARAMETER,
          "ConnectionGetProxyInfo RW->RO");
    CHECK(all_bytes_eq(edge4, 4, 0xA5), "ConnectionGetProxyInfo RW->RO zero clobber");

    memset(edge4, 0xA5, 4);
    CHECK(pConnGetList(L"h45lan", (CONN_PROXY_LIST_ *)edge4) == ERROR_INVALID_PARAMETER,
          "ConnectionGetProxyList RW->RO");
    CHECK(all_bytes_eq(edge4, 4, 0xA5), "ConnectionGetProxyList RW->RO zero clobber");

    CONN_PROXY_LIST_ pl = { 0, NULL };
    CHECK(pConnGetList(L"h45lan", &pl) == 0 && pl.count == 1 && pl.proxies != NULL, "ConnectionGetProxyList ok");
    pConnFreeList(&pl);
    CHECK(pl.count == 0 && pl.proxies == NULL, "ConnectionGetProxyList freed & zeroed");

    /* Guarded under-lock map/vector inserts */
    CHECK(pConnSetPolicy(L"h45lan", 0, NULL) == 0, "ConnectionSetPolicyEntries ok");
    CHECK(pSaveCreds(0, L"proxy.local", L"user1", L"pass1") == 0, "SaveProxyCredentials insert");
    CHECK(pSaveCreds(0, L"proxy.local", L"user2", L"pass2") == 0, "SaveProxyCredentials update");
    void *reg = NULL;
    CHECK(pRegProxyChg(1, dummy_proxy_cb, NULL, (void **)ro_page) == ERROR_INVALID_PARAMETER,
          "RegisterProxyChangeNotification RO out");
    CHECK(pRegProxyChg(1, dummy_proxy_cb, NULL, &reg) == 0 && reg != NULL,
          "RegisterProxyChangeNotification ok");
    if (reg) CHECK(pUnregProxyChg(reg) == 0, "UnregisterProxyChangeNotification ok");

    /* WinHttpCreateUiCompatibleProxyString, WinHttpProbeConnectivity */
    WCHAR *uip = NULL;
    CHECK(pUiProxyStr(&wps, (WCHAR **)ro_page) == ERROR_INVALID_PARAMETER, "CreateUiCompatibleProxyString RO out");
    CHECK(pUiProxyStr((const PROXY_SETTINGS_ *)na_page, &uip) == ERROR_INVALID_PARAMETER, "CreateUiCompatibleProxyString NOACCESS");
    CHECK(pUiProxyStr(&wps, &uip) == 0 && uip != NULL, "CreateUiCompatibleProxyString ok");
    if (uip) LocalFree(uip);
    CHECK(pProbeConn(ses, 0, L"http://example.test/", (DWORD *)ro_page, NULL, NULL) == ERROR_INVALID_PARAMETER,
          "ProbeConnectivity RO result");

    /* WinHttpConnect + WinHttpOpenRequest: QueryHeaders, QueryOption, SetOption, GetTunnelSocket, QueryHeadersEx */
    void *con = pConnect(ses, L"example.test", 80, 0);
    void *req = con ? pOpenReq(con, L"GET", L"/path", NULL, NULL, NULL, 0) : NULL;
    CHECK(req != NULL, "WinHttpOpenRequest");
    if (req) {
        CHECK(pAddHdrs(req, L"X-BigNum: 99999999999999999999999999999999\r\n", (DWORD)-1, 0x20000000u),
              "WinHttpAddRequestHeaders X-BigNum");

        /* H45-NFI-12: QueryHeaders FLAG_NUMBER / FLAG_NUMBER64 overflow must preserve errno */
        errno = 42;
        DWORD num32 = 0, nlen = sizeof num32;
        CHECK(pQueryHdrs(req, 0x80000000u | 0x20000000u | 0xFFFFu, L"X-BigNum", &num32, &nlen, NULL),
              "QueryHeaders FLAG_NUMBER overflow");
        CHECK(errno == 42, "errno preserved after QueryHeaders FLAG_NUMBER (got %d)", errno);

        errno = 42;
        uint64_t num64 = 0; nlen = sizeof num64;
        CHECK(pQueryHdrs(req, 0x80000000u | 0x08000000u | 0xFFFFu, L"X-BigNum", &num64, &nlen, NULL),
              "QueryHeaders FLAG_NUMBER64 overflow");
        CHECK(errno == 42, "errno preserved after QueryHeaders FLAG_NUMBER64 (got %d)", errno);

        /* QueryHeaders RW buf + RW len + RO index -> zero clobber */
        unsigned char qbuf[64];
        memset(qbuf, 0xCC, sizeof qbuf);
        DWORD qlen = sizeof qbuf;
        SetLastError(0);
        CHECK(!pQueryHdrs(req, 0x80000000u | 0xFFFFu, L"X-BigNum", qbuf, &qlen, (DWORD *)ro_page) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "QueryHeaders RO index rejected");
        CHECK(all_bytes_eq(qbuf, sizeof qbuf, 0xCC) && qlen == sizeof qbuf, "QueryHeaders RO index zero clobber");

        /* QueryHeaders RW->RO buf -> zero clobber */
        memset(edge4, 0xA5, 4);
        qlen = 128;
        SetLastError(0);
        CHECK(!pQueryHdrs(req, 0x80000000u | 0xFFFFu, L"X-BigNum", edge4, &qlen, NULL) &&
              GetLastError() == ERROR_INVALID_PARAMETER, "QueryHeaders RW->RO buf rejected");
        CHECK(all_bytes_eq(edge4, 4, 0xA5) && qlen == 128, "QueryHeaders RW->RO buf zero clobber");

        /* QueryOption RW->RO buf & RO len */
        memset(edge4, 0xA5, 4);
        qlen = 128;
        SetLastError(0);
        CHECK(!pQueryOpt(ses, 41 /* USER_AGENT */, edge4, &qlen) && GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryOption USER_AGENT RW->RO rejected");
        CHECK(all_bytes_eq(edge4, 4, 0xA5) && qlen == 128, "QueryOption USER_AGENT RW->RO zero clobber");

        memset(edge4, 0xA5, 4);
        qlen = 128;
        SetLastError(0);
        CHECK(!pQueryOpt(ses, 38 /* PROXY */, edge4, &qlen) && GetLastError() == ERROR_INVALID_PARAMETER,
              "QueryOption PROXY RW->RO rejected");
        CHECK(all_bytes_eq(edge4, 4, 0xA5) && qlen == 128, "QueryOption PROXY RW->RO zero clobber");

        /* SetOption NOACCESS buffers */
        SetLastError(0);
        CHECK(!pSetOpt(ses, 38, na_page, sizeof(PROXY_INFO_)) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetOption PROXY NOACCESS");
        SetLastError(0);
        CHECK(!pSetOpt(ses, 45, na_page, sizeof(DWORD_PTR)) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetOption CONTEXT_VALUE NOACCESS");
        SetLastError(0);
        CHECK(!pSetOpt(ses, 99, na_page, sizeof(HANDLE)) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetOption UNLOAD_NOTIFY_EVENT NOACCESS");
        SetLastError(0);
        CHECK(!pSetOpt(ses, 155, na_page, sizeof(BOOL)) && GetLastError() == ERROR_INVALID_PARAMETER,
              "SetOption 155 NOACCESS");

        /* WinHttpGetTunnelSocket: RW out_sock + RO out_buf -> out_sock canary untouched */
        uintptr_t sock_canary = (uintptr_t)0x11223344u;
        CHECK(pGetTunnel(req, &sock_canary, (BYTE **)ro_page, NULL) == ERROR_INVALID_PARAMETER,
              "GetTunnelSocket RO out_buf");
        CHECK(sock_canary == (uintptr_t)0x11223344u, "GetTunnelSocket RO out_buf zero clobber");

        /* WinHttpQueryHeadersEx: RW out_hdrs + RO out_cnt -> out_hdrs canary untouched */
        EXT_HEADER_ *hdrs_canary = (EXT_HEADER_ *)(uintptr_t)0x55667788u;
        DWORD blen = 64;
        CHECK(pQueryHdrsEx(req, 0x80000000u | 45, 0, 0, NULL, NULL, qbuf, &blen, &hdrs_canary, (DWORD *)ro_page) == ERROR_INVALID_PARAMETER,
              "QueryHeadersEx RO out_cnt");
        CHECK(hdrs_canary == (EXT_HEADER_ *)(uintptr_t)0x55667788u, "QueryHeadersEx RO out_cnt zero clobber");

        /* WinHttpQueryConnectionGroup */
        void *cg = NULL;
        CHECK(pQueryConnGrp(req, NULL, 0, (void **)ro_page) == ERROR_INVALID_PARAMETER, "QueryConnectionGroup RO out");
        CHECK(pQueryConnGrp(req, NULL, 0, &cg) == 0 && cg != NULL, "QueryConnectionGroup ok");
        if (cg) pFreeConnGrp(cg);

        pClose(req);
    }
    if (con) pClose(con);
    pClose(ses);

    /* 3. WinHttpTimeFromSystemTime / TimeToSystemTime RW->RO & round-trip */
    {
        SYSTEMTIME st;
        memset(&st, 0, sizeof st);
        st.wYear = 2026; st.wMonth = 6; st.wDay = 15; st.wDayOfWeek = 1;
        st.wHour = 12; st.wMinute = 34; st.wSecond = 56;
        memset(edge8, 0xA5, 8);
        SetLastError(0);
        CHECK(!pTimeFrom(&st, (WCHAR *)edge8) && GetLastError() == ERROR_INVALID_PARAMETER,
              "TimeFromSystemTime RW->RO rejected");
        CHECK(all_bytes_eq(edge8, 8, 0xA5), "TimeFromSystemTime RW->RO zero clobber");

        WCHAR tbuf[64] = { 0 };
        CHECK(pTimeFrom(&st, tbuf), "TimeFromSystemTime ok");
        memset(edge8, 0xA5, 8);
        SetLastError(0);
        CHECK(!pTimeTo(tbuf, (SYSTEMTIME *)edge8) && GetLastError() == ERROR_INVALID_PARAMETER,
              "TimeToSystemTime RW->RO rejected");
        CHECK(all_bytes_eq(edge8, 8, 0xA5), "TimeToSystemTime RW->RO zero clobber");

        SYSTEMTIME st2;
        memset(&st2, 0, sizeof st2);
        CHECK(pTimeTo(tbuf, &st2) && st2.wYear == 2026 && st2.wMonth == 6 && st2.wDay == 15, "TimeToSystemTime ok");
    }

    /* 4. WinHttpCreateUrl / WinHttpCrackUrl RW->RO */
    {
        URL_COMP_W_ uc;
        memset(&uc, 0, sizeof uc);
        uc.dwStructSize = sizeof uc;
        uc.lpszScheme = (WCHAR *)L"https"; uc.dwSchemeLength = 5;
        uc.lpszHostName = (WCHAR *)L"example.test"; uc.dwHostNameLength = 12;
        uc.lpszUrlPath = (WCHAR *)L"/a/b"; uc.dwUrlPathLength = 4;
        memset(edge8, 0xA5, 8);
        DWORD ulen = 64;
        SetLastError(0);
        CHECK(!pCreateUrl(&uc, 0, (WCHAR *)edge8, &ulen) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateUrl RW->RO out rejected");
        CHECK(all_bytes_eq(edge8, 8, 0xA5) && ulen == 64, "CreateUrl RW->RO zero clobber");

        WCHAR url[128] = { 0 };
        ulen = 128;
        CHECK(pCreateUrl(&uc, 0, url, &ulen) && wcscmp(url, L"https://example.test/a/b") == 0, "CreateUrl ok");

        memset(edge8, 0xA5, 8);
        SetLastError(0);
        CHECK(!pCrackUrl(url, 0, 0, (URL_COMP_W_ *)edge8) && GetLastError() == ERROR_INVALID_PARAMETER,
              "CrackUrl RW->RO uc rejected");
        CHECK(all_bytes_eq(edge8, 8, 0xA5), "CrackUrl RW->RO zero clobber");
    }

    /* 5. H45-NFI-12: WinHttpDetectAutoProxyConfigUrl preserves errno across fopen/gethostname/getaddrinfo */
    {
        errno = 42;
        WCHAR *wpad_url = NULL;
        (void)pDetectAuto(2 /* WINHTTP_AUTO_DETECT_TYPE_DNS_A */, &wpad_url);
        if (wpad_url) GlobalFree(wpad_url);
        CHECK(errno == 42, "errno preserved after WinHttpDetectAutoProxyConfigUrl (got %d)", errno);
    }
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--ws-exit-child") == 0)
        return run_ws_exit_child();

    if (!load_winhttp()) return 1;

    /* Prepare RW->RO boundary (2 pages), RO page, and NOACCESS page */
    unsigned char *rw_ro = (unsigned char *)VirtualAlloc(NULL, 8192, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    void *na_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_NOACCESS);
    CHECK(rw_ro != NULL && na_page != NULL, "VirtualAlloc test pages");
    if (!rw_ro || !na_page) return 1;
    DWORD old_prot = 0;
    CHECK(VirtualProtect(rw_ro + 4096, 4096, PAGE_READONLY, &old_prot), "VirtualProtect RO page");
    void *ro_page = rw_ro + 4096;

    test_h45_nfi_01(ro_page, na_page);
    test_h45_nfi_09_12(rw_ro, ro_page, na_page);
    test_h45_dse_01();

    VirtualFree(rw_ro, 0, MEM_RELEASE);
    VirtualFree(na_page, 0, MEM_RELEASE);

    if (g_fail) {
        fprintf(stderr, "TEST_H45_P0_WINHTTP_DSE_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H45_P0_WINHTTP_DSE_1440 OK\n");
    return 0;
}
