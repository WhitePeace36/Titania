/*
 * Regression tests for Hunt-14 P5C web/xml/ldap/http/websocket wave:
 *   - wldap32.cpp: H14L-2, H14L-3, H14L-18, H14L-37
 *   - httpapi.cpp: H14L-4, H14L-38
 *   - webservices_{xml,channel}.cpp: H14L-5, H14L-6, H14L-7, H14L-39, H14L-54, H14L-58
 *   - msxml.cpp: H14L-23, H14L-33, H14L-34, H14L-60
 *   - msxml_http.cpp: H14L-36, LT-C2-05
 *   - xmllite.cpp: H14L-24, H14L-40, H14L-41
 *   - websocket.cpp: H14L-42
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <oleauto.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <setjmp.h>

static int g_fails = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        printf("FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static __thread jmp_buf g_jb;
static __thread volatile int g_catch_av = 0;
static __thread volatile DWORD g_caught_code = 0;

static LONG WINAPI test_veh(PEXCEPTION_POINTERS ep)
{
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_catch_av && (code == EXCEPTION_ACCESS_VIOLATION || code == 0xE0001440u)) {
        g_caught_code = code;
        g_catch_av = 0;
        longjmp(g_jb, 1);
    }
    return EXCEPTION_CONTINUE_SEARCH;
}

#define RUN_NO_FAULT(label, body) do { \
    g_caught_code = 0; \
    g_catch_av = 1; \
    if (setjmp(g_jb) == 0) { \
        body; \
        g_catch_av = 0; \
    } else { \
        printf("FAIL [%s:%d]: %s faulted with 0x%08lx\n", __FILE__, __LINE__, label, (unsigned long)g_caught_code); \
        fflush(stdout); \
        g_fails++; \
    } \
} while (0)

static void *g_nx_page = NULL;

/* =========================================================================
 * 1. wldap32.cpp: H14L-2, H14L-3, H14L-18, H14L-37
 * ========================================================================= */
typedef struct {
    ULONG bv_len;
    char *bv_val;
} TT_BERVAL;

typedef struct {
    WCHAR *ldctl_oid;
    TT_BERVAL ldctl_value;
    BOOLEAN ldctl_iscritical;
} TT_LDAPControlW;

typedef struct TT_LDAPMessage {
    ULONG lm_msgid;
    ULONG lm_msgtype;
    void *lm_ber;
    struct TT_LDAPMessage *lm_chain;
    struct TT_LDAPMessage *lm_next;
    ULONG lm_time;
    void *Connection;
    void *Request;
    ULONG lm_returncode;
    USHORT lm_referral;
    BOOLEAN lm_chased;
    BOOLEAN lm_eom;
    BOOLEAN ConnectionReferenced;
} TT_LDAPMessage;

typedef struct {
    USHORT port;
} LdapCycleSrv;

static DWORD WINAPI ldap_cycle_srv_thread(LPVOID p)
{
    LdapCycleSrv *s = (LdapCycleSrv *)p;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) {
        closesocket(ls);
        return 1;
    }
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    s->port = ntohs(sa.sin_port);
    SOCKET cs = accept(ls, NULL, NULL);
    closesocket(ls);
    if (cs == INVALID_SOCKET) return 1;
    DWORD tv = 2000;
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    unsigned char buf[256];
    int n = recv(cs, (char *)buf, sizeof(buf), 0);
    if (n >= 5) {
        unsigned char msgid = buf[4];
        unsigned char entry[] = { 0x30, 0x0f, 0x02, 0x01, msgid, 0x64, 0x0a, 0x04, 0x06, 'c', 'n', '=', 'a', 'b', 'c', 0x30, 0x00 };
        unsigned char done[]  = { 0x30, 0x0c, 0x02, 0x01, msgid, 0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00 };
        send(cs, (const char *)entry, sizeof(entry), 0);
        send(cs, (const char *)done, sizeof(done), 0);
        recv(cs, (char *)buf, sizeof(buf), 0);
    }
    closesocket(cs);
    return 0;
}

static void test_wldap32(void)
{
    HMODULE mod = LoadLibraryA("wldap32.dll");
    CHECK(mod != NULL, "LoadLibrary(wldap32.dll)");
    if (!mod) return;

    typedef void *(__cdecl *ldap_initW_fn)(WCHAR *, ULONG);
    typedef ULONG (__cdecl *ldap_unbind_fn)(void *);
    typedef ULONG (__cdecl *ldap_set_optionW_fn)(void *, int, void *);
    typedef ULONG (__cdecl *ldap_search_extW_fn)(void *, WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG,
                                                 TT_LDAPControlW **, TT_LDAPControlW **, ULONG, ULONG, ULONG *);
    typedef char *(__cdecl *ldap_get_dnA_fn)(void *, TT_LDAPMessage *);
    typedef WCHAR *(__cdecl *ldap_get_dnW_fn)(void *, TT_LDAPMessage *);
    typedef char *(__cdecl *ldap_first_attributeA_fn)(void *, TT_LDAPMessage *, void **);
    typedef WCHAR *(__cdecl *ldap_first_attributeW_fn)(void *, TT_LDAPMessage *, void **);
    typedef char **(__cdecl *ldap_get_valuesA_fn)(void *, TT_LDAPMessage *, char *);
    typedef WCHAR **(__cdecl *ldap_get_valuesW_fn)(void *, TT_LDAPMessage *, WCHAR *);
    typedef TT_BERVAL **(__cdecl *ldap_get_values_lenA_fn)(void *, TT_LDAPMessage *, char *);
    typedef TT_BERVAL **(__cdecl *ldap_get_values_lenW_fn)(void *, TT_LDAPMessage *, WCHAR *);
    typedef void *(__cdecl *ldap_search_init_pageW_fn)(void *, WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG,
                                                       TT_LDAPControlW **, TT_LDAPControlW **, ULONG, ULONG, void **);
    typedef ULONG (__cdecl *ldap_get_paged_count_fn)(void *, void *, ULONG *, TT_LDAPMessage *);
    typedef ULONG (__cdecl *ldap_search_abandon_page_fn)(void *, void *);

    ldap_initW_fn p_initW = (ldap_initW_fn)GetProcAddress(mod, "ldap_initW");
    ldap_unbind_fn p_unbind = (ldap_unbind_fn)GetProcAddress(mod, "ldap_unbind");
    ldap_set_optionW_fn p_set_optW = (ldap_set_optionW_fn)GetProcAddress(mod, "ldap_set_optionW");
    ldap_search_extW_fn p_search_extW = (ldap_search_extW_fn)GetProcAddress(mod, "ldap_search_extW");
    ldap_get_dnA_fn p_get_dnA = (ldap_get_dnA_fn)GetProcAddress(mod, "ldap_get_dnA");
    ldap_get_dnW_fn p_get_dnW = (ldap_get_dnW_fn)GetProcAddress(mod, "ldap_get_dnW");
    ldap_first_attributeA_fn p_first_attrA = (ldap_first_attributeA_fn)GetProcAddress(mod, "ldap_first_attributeA");
    ldap_first_attributeW_fn p_first_attrW = (ldap_first_attributeW_fn)GetProcAddress(mod, "ldap_first_attributeW");
    ldap_get_valuesA_fn p_get_valsA = (ldap_get_valuesA_fn)GetProcAddress(mod, "ldap_get_valuesA");
    ldap_get_valuesW_fn p_get_valsW = (ldap_get_valuesW_fn)GetProcAddress(mod, "ldap_get_valuesW");
    ldap_get_values_lenA_fn p_get_vlenA = (ldap_get_values_lenA_fn)GetProcAddress(mod, "ldap_get_values_lenA");
    ldap_get_values_lenW_fn p_get_vlenW = (ldap_get_values_lenW_fn)GetProcAddress(mod, "ldap_get_values_lenW");
    ldap_search_init_pageW_fn p_init_pageW = (ldap_search_init_pageW_fn)GetProcAddress(mod, "ldap_search_init_pageW");
    ldap_get_paged_count_fn p_get_paged_cnt = (ldap_get_paged_count_fn)GetProcAddress(mod, "ldap_get_paged_count");
    ldap_search_abandon_page_fn p_abandon_page = (ldap_search_abandon_page_fn)GetProcAddress(mod, "ldap_search_abandon_page");

    void *ld = p_initW(L"127.0.0.1", 1);
    CHECK(ld != NULL, "ldap_initW");
    if (!ld) return;

    /* H14L-18: NX LDAP_OPT_SERVER_CERTIFICATE (0x81) must be rejected with LDAP_PARAM_ERROR (0x59) */
    ULONG rc = p_set_optW(ld, 0x81, g_nx_page);
    CHECK(rc == 0x59u, "H14L-18: NX server_cert_cb expected LDAP_PARAM_ERROR (0x59), got 0x%lx", (unsigned long)rc);
    rc = p_set_optW(ld, 0x81, NULL);
    CHECK(rc == 0u, "H14L-18: NULL server_cert_cb expected LDAP_SUCCESS, got 0x%lx", (unsigned long)rc);

    /* H14L-2: extract_controls must succeed on non-LAA i386 (reaches LDAP_FILTER_ERROR 0x57, not LDAP_PARAM_ERROR 0x59) */
    char ctrl_val[4] = "val";
    TT_LDAPControlW ctrl;
    memset(&ctrl, 0, sizeof(ctrl));
    ctrl.ldctl_oid = L"1.2.3.4";
    ctrl.ldctl_value.bv_len = 3;
    ctrl.ldctl_value.bv_val = ctrl_val;
    TT_LDAPControlW *sctrls[2] = { &ctrl, NULL };
    ULONG msgid = 0;
    rc = p_search_extW(ld, L"dc=test", 2, L"(((bad", NULL, 0, sctrls, NULL, 5, 10, &msgid);
    CHECK(rc == 0x57u, "H14L-2: search_extW with control expected LDAP_FILTER_ERROR (0x57), got 0x%lx", (unsigned long)rc);

    /* H14L-3: forged LDAPMessage with invalid lm_ber must NOT deref host pointer */
    TT_LDAPMessage forged;
    memset(&forged, 0, sizeof(forged));
    forged.lm_ber = (void *)(uintptr_t)0xdead0000u;
    forged.lm_msgtype = 0x64u; /* LDAP_RES_SEARCH_ENTRY */

    RUN_NO_FAULT("H14L-3 ldap_get_dnA", {
        CHECK(p_get_dnA(ld, &forged) == NULL, "H14L-3: ldap_get_dnA forged must return NULL");
    });
    RUN_NO_FAULT("H14L-3 ldap_get_dnW", {
        CHECK(p_get_dnW(ld, &forged) == NULL, "H14L-3: ldap_get_dnW forged must return NULL");
    });
    RUN_NO_FAULT("H14L-3 ldap_first_attributeA", {
        void *ber = NULL;
        CHECK(p_first_attrA(ld, &forged, &ber) == NULL, "H14L-3: ldap_first_attributeA forged must return NULL");
    });
    RUN_NO_FAULT("H14L-3 ldap_first_attributeW", {
        void *ber = NULL;
        CHECK(p_first_attrW(ld, &forged, &ber) == NULL, "H14L-3: ldap_first_attributeW forged must return NULL");
    });
    RUN_NO_FAULT("H14L-3 ldap_get_valuesA", {
        CHECK(p_get_valsA(ld, &forged, "cn") == NULL, "H14L-3: ldap_get_valuesA forged must return NULL");
    });
    RUN_NO_FAULT("H14L-3 ldap_get_valuesW", {
        CHECK(p_get_valsW(ld, &forged, L"cn") == NULL, "H14L-3: ldap_get_valuesW forged must return NULL");
    });
    RUN_NO_FAULT("H14L-3 ldap_get_values_lenA", {
        CHECK(p_get_vlenA(ld, &forged, "cn") == NULL, "H14L-3: ldap_get_values_lenA forged must return NULL");
    });
    RUN_NO_FAULT("H14L-3 ldap_get_values_lenW", {
        CHECK(p_get_vlenW(ld, &forged, L"cn") == NULL, "H14L-3: ldap_get_values_lenW forged must return NULL");
    });

    /* H14L-3 + H14L-37: ldap_get_paged_count with forged results and bad lm_chain */
    void *sb = p_init_pageW(ld, L"dc=test", 2, L"(objectClass=*)", NULL, 0, NULL, NULL, 5, 10, NULL);
    CHECK(sb != NULL, "ldap_search_init_pageW");
    if (sb) {
        forged.lm_chain = (TT_LDAPMessage *)(uintptr_t)0xdead0000u;
        RUN_NO_FAULT("H14L-3 ldap_get_paged_count forged", {
            ULONG tot = 123;
            ULONG prc = p_get_paged_cnt(ld, sb, &tot, &forged);
            CHECK(prc == 0x59u, "H14L-3: ldap_get_paged_count forged expected 0x59, got 0x%lx", (unsigned long)prc);
        });
        p_abandon_page(ld, sb);
    }
    p_unbind(ld);

    /* H14L-3 (R1 #5): self-loop cycle in LDAPMessage::lm_chain must fail with LDAP_DECODING_ERROR (0x54) */
    {
        typedef ULONG (__cdecl *ldap_search_sW_fn)(void *, WCHAR *, ULONG, WCHAR *, WCHAR **, ULONG, TT_LDAPMessage **);
        typedef ULONG (__cdecl *ldap_parse_resultA_fn)(void *, TT_LDAPMessage *, ULONG *, char **, char **, char ***, void ***, BOOLEAN);
        typedef ULONG (__cdecl *ldap_parse_resultW_fn)(void *, TT_LDAPMessage *, ULONG *, WCHAR **, WCHAR **, WCHAR ***, void ***, BOOLEAN);
        typedef ULONG (__cdecl *ldap_msgfree_fn)(TT_LDAPMessage *);
        ldap_search_sW_fn p_search_sW = (ldap_search_sW_fn)GetProcAddress(mod, "ldap_search_sW");
        ldap_parse_resultA_fn p_parseA = (ldap_parse_resultA_fn)GetProcAddress(mod, "ldap_parse_resultA");
        ldap_parse_resultW_fn p_parseW = (ldap_parse_resultW_fn)GetProcAddress(mod, "ldap_parse_resultW");
        ldap_msgfree_fn p_msgfree = (ldap_msgfree_fn)GetProcAddress(mod, "ldap_msgfree");
        LdapCycleSrv lsrv = { 0 };
        HANDLE lth = CreateThread(NULL, 0, ldap_cycle_srv_thread, &lsrv, 0, NULL);
        for (int w = 0; w < 200 && lsrv.port == 0; ++w) Sleep(5);
        if (lsrv.port) {
            void *ld2 = p_initW(L"127.0.0.1", lsrv.port);
            CHECK(ld2 != NULL, "ldap_initW cycle test");
            if (ld2) {
                TT_LDAPMessage *res = NULL;
                ULONG src = p_search_sW(ld2, L"dc=test", 2, L"(objectClass=*)", NULL, 0, &res);
                CHECK(src == 0 && res != NULL && res->lm_msgtype == 0x64u,
                      "H14L-3 cycle: ldap_search_sW expected entry, rc=0x%lx", (unsigned long)src);
                if (src == 0 && res) {
                    TT_LDAPMessage *saved_chain = res->lm_chain;
                    res->lm_chain = res; /* self-loop cycle */
                    ULONG retc = 99;
                    ULONG pa = p_parseA(ld2, res, &retc, NULL, NULL, NULL, NULL, FALSE);
                    ULONG pw = p_parseW(ld2, res, &retc, NULL, NULL, NULL, NULL, FALSE);
                    CHECK(pa == 0x54u, "H14L-3 cycle: ldap_parse_resultA expected 0x54, got 0x%lx", (unsigned long)pa);
                    CHECK(pw == 0x54u, "H14L-3 cycle: ldap_parse_resultW expected 0x54, got 0x%lx", (unsigned long)pw);
                    res->lm_chain = saved_chain;
                    p_msgfree(res);
                }
                p_unbind(ld2);
            }
        }
        WaitForSingleObject(lth, 2000);
        CloseHandle(lth);
    }
}

/* =========================================================================
 * 2. httpapi.cpp: H14L-4, H14L-38
 * ========================================================================= */
typedef struct {
    USHORT MajorVersion;
    USHORT MinorVersion;
} TT_HTTPAPI_VERSION;

typedef struct {
    ULONG Flags;
    uint64_t ConnectionId;
    uint64_t RequestId;
    uint64_t UrlContext;
    TT_HTTPAPI_VERSION Version;
    ULONG Verb;
    USHORT UnknownVerbLength;
    USHORT RawUrlLength;
    const char *pUnknownVerb;
    const char *pRawUrl;
    /* rest omitted for minimal receive buffer */
} TT_HTTP_REQUEST_HDR;

typedef struct {
    USHORT RawValueLength;
    const char *pRawValue;
} TT_HTTP_KNOWN_HEADER;

typedef struct {
    USHORT UnknownHeaderCount;
    void *pUnknownHeaders;
    USHORT TrailerCount;
    void *pTrailers;
    TT_HTTP_KNOWN_HEADER KnownHeaders[30];
} TT_HTTP_RESPONSE_HEADERS;

typedef struct {
    ULONG Flags;
    TT_HTTPAPI_VERSION Version;
    USHORT StatusCode;
    USHORT ReasonLength;
    const char *pReason;
    TT_HTTP_RESPONSE_HEADERS Headers;
    USHORT EntityChunkCount;
    void *pEntityChunks;
} TT_HTTP_RESPONSE_V1;

typedef struct {
    USHORT port;
    char req_buf[2048];
    int req_len;
} SibH14C2Srv;

static DWORD WINAPI sib_h14c2_srv_thread(LPVOID p)
{
    SibH14C2Srv *s = (SibH14C2Srv *)p;
    SOCKET ls = socket(AF_INET, SOCK_STREAM, 0);
    if (ls == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 2) != 0) {
        closesocket(ls);
        return 1;
    }
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    s->port = ntohs(sa.sin_port);
    SOCKET cs = accept(ls, NULL, NULL);
    closesocket(ls);
    if (cs == INVALID_SOCKET) return 1;
    DWORD tv = 2000;
    setsockopt(cs, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    int got = 0;
    while (got < (int)sizeof(s->req_buf) - 1) {
        int n = recv(cs, s->req_buf + got, (int)sizeof(s->req_buf) - 1 - got, 0);
        if (n <= 0) break;
        got += n;
        s->req_buf[got] = '\0';
        if (strstr(s->req_buf, "\r\n\r\n")) break;
    }
    s->req_len = got;
    const char resp[] = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
    send(cs, resp, (int)sizeof(resp) - 1, 0);
    closesocket(cs);
    return 0;
}

typedef struct {
    USHORT port;
    char resp_buf[2048];
    int resp_len;
} SibH14C4Cli;

static DWORD WINAPI sib_h14c4_cli_thread(LPVOID p)
{
    SibH14C4Cli *c = (SibH14C4Cli *)p;
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    if (s == INVALID_SOCKET) return 1;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(c->port);
    if (connect(s, (struct sockaddr *)&sa, sizeof(sa)) != 0) {
        closesocket(s);
        return 1;
    }
    /* Send headers claiming 100-byte body, but do NOT send the body (early 413 response test) */
    const char req[] = "POST /early413/ HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 100\r\nConnection: keep-alive\r\n\r\n";
    send(s, req, (int)sizeof(req) - 1, 0);
    DWORD tv = 2000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (const char *)&tv, sizeof(tv));
    int got = 0;
    while (got < (int)sizeof(c->resp_buf) - 1) {
        int n = recv(s, c->resp_buf + got, (int)sizeof(c->resp_buf) - 1 - got, 0);
        if (n <= 0) break;
        got += n;
        c->resp_buf[got] = '\0';
        if (strstr(c->resp_buf, "\r\n\r\n")) break;
    }
    c->resp_len = got;
    closesocket(s);
    return 0;
}

static void test_httpapi(void)
{
    HMODULE mod = LoadLibraryA("httpapi.dll");
    CHECK(mod != NULL, "LoadLibrary(httpapi.dll)");
    if (!mod) return;

    typedef ULONG (WINAPI *HttpInitialize_fn)(TT_HTTPAPI_VERSION, ULONG, void *);
    typedef ULONG (WINAPI *HttpTerminate_fn)(ULONG, void *);
    typedef ULONG (WINAPI *HttpCreateRequestQueue_fn)(TT_HTTPAPI_VERSION, LPCWSTR, void *, ULONG, HANDLE *);
    typedef ULONG (WINAPI *HttpCloseRequestQueue_fn)(HANDLE);
    typedef ULONG (WINAPI *HttpCreateServerSession_fn)(TT_HTTPAPI_VERSION, uint64_t *, ULONG);
    typedef ULONG (WINAPI *HttpCloseServerSession_fn)(uint64_t);
    typedef ULONG (WINAPI *HttpCreateUrlGroup_fn)(uint64_t, uint64_t *, ULONG);
    typedef ULONG (WINAPI *HttpCloseUrlGroup_fn)(uint64_t);
    typedef ULONG (WINAPI *HttpAddUrlToUrlGroup_fn)(uint64_t, LPCWSTR, uint64_t, ULONG);
    typedef ULONG (WINAPI *HttpFlushResponseCache_fn)(HANDLE, LPCWSTR, ULONG, void *);
    typedef ULONG (WINAPI *HttpReadFragmentFromCache_fn)(HANDLE, LPCWSTR, void *, void *, ULONG, ULONG *, void *);

    HttpInitialize_fn p_init = (HttpInitialize_fn)GetProcAddress(mod, "HttpInitialize");
    HttpTerminate_fn p_term = (HttpTerminate_fn)GetProcAddress(mod, "HttpTerminate");
    HttpCreateRequestQueue_fn p_crq = (HttpCreateRequestQueue_fn)GetProcAddress(mod, "HttpCreateRequestQueue");
    HttpCloseRequestQueue_fn p_closq = (HttpCloseRequestQueue_fn)GetProcAddress(mod, "HttpCloseRequestQueue");
    HttpCreateServerSession_fn p_csess = (HttpCreateServerSession_fn)GetProcAddress(mod, "HttpCreateServerSession");
    HttpCloseServerSession_fn p_closess = (HttpCloseServerSession_fn)GetProcAddress(mod, "HttpCloseServerSession");
    HttpCreateUrlGroup_fn p_cug = (HttpCreateUrlGroup_fn)GetProcAddress(mod, "HttpCreateUrlGroup");
    HttpCloseUrlGroup_fn p_closug = (HttpCloseUrlGroup_fn)GetProcAddress(mod, "HttpCloseUrlGroup");
    HttpAddUrlToUrlGroup_fn p_addu = (HttpAddUrlToUrlGroup_fn)GetProcAddress(mod, "HttpAddUrlToUrlGroup");
    HttpFlushResponseCache_fn p_flush = (HttpFlushResponseCache_fn)GetProcAddress(mod, "HttpFlushResponseCache");
    HttpReadFragmentFromCache_fn p_readf = (HttpReadFragmentFromCache_fn)GetProcAddress(mod, "HttpReadFragmentFromCache");

    TT_HTTPAPI_VERSION ver = { 2, 0 };
    ULONG rc = p_init(ver, 1 /* HTTP_INITIALIZE_SERVER */, NULL);
    CHECK(rc == 0, "HttpInitialize failed: %lu", (unsigned long)rc);
    if (rc != 0) return;

    /* Allocate 10 RW pages (40960 bytes = 20480 WCHARs > MAX_URL_BYTES 16000) + 1 NOACCESS guard page */
    const SIZE_T rw_bytes = 10 * 4096;
    char *mem = (char *)VirtualAlloc(NULL, rw_bytes + 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(mem != NULL, "VirtualAlloc httpapi guard");
    if (mem) {
        DWORD oldp = 0;
        VirtualProtect(mem + rw_bytes, 4096, PAGE_NOACCESS, &oldp);
        WCHAR *unterm = (WCHAR *)mem;
        for (SIZE_T i = 0; i < rw_bytes / sizeof(WCHAR); ++i) unterm[i] = L'a';
        /* Unterminated string of 4096 WCHARs touching guard page for HttpCreateRequestQueue (limit 4096) */
        WCHAR *unterm_4k = (WCHAR *)(mem + rw_bytes - 4096 * sizeof(WCHAR));

        HANDLE hq = NULL;
        RUN_NO_FAULT("H14L-4 HttpCreateRequestQueue unterminated", {
            ULONG e = p_crq(ver, unterm_4k, NULL, 0, &hq);
            CHECK(e != 0, "H14L-4: HttpCreateRequestQueue unterminated must fail");
        });

        rc = p_crq(ver, NULL, NULL, 0, &hq);
        CHECK(rc == 0 && hq != NULL, "HttpCreateRequestQueue valid");
        if (rc == 0 && hq) {
            RUN_NO_FAULT("H14L-4 HttpFlushResponseCache unterminated", {
                ULONG e = p_flush(hq, unterm, 0, NULL);
                CHECK(e != 0, "H14L-4: HttpFlushResponseCache unterminated must fail");
            });
            RUN_NO_FAULT("H14L-4 HttpReadFragmentFromCache unterminated", {
                ULONG rd = 0;
                char buf[16];
                ULONG e = p_readf(hq, unterm, NULL, buf, sizeof(buf), &rd, NULL);
                CHECK(e != 0, "H14L-4: HttpReadFragmentFromCache unterminated must fail");
            });
            p_closq(hq);
        }

        uint64_t sid = 0, ug = 0;
        if (p_csess(ver, &sid, 0) == 0) {
            if (p_cug(sid, &ug, 0) == 0) {
                RUN_NO_FAULT("H14L-4 HttpAddUrlToUrlGroup unterminated", {
                    ULONG e = p_addu(ug, unterm, 0, 0);
                    CHECK(e != 0, "H14L-4: HttpAddUrlToUrlGroup unterminated must fail");
                });
                p_closug(ug);
            }
            p_closess(sid);
        }
        VirtualFree(mem, 0, MEM_RELEASE);
    }

    /* SIB-H14C-4: early response before request body EOF must emit Connection: close */
    {
        typedef ULONG (WINAPI *HttpSetUrlGroupProperty_fn)(uint64_t, ULONG, void *, ULONG);
        typedef ULONG (WINAPI *HttpReceiveHttpRequest_fn)(HANDLE, uint64_t, ULONG, void *, ULONG, ULONG *, void *);
        typedef ULONG (WINAPI *HttpSendHttpResponse_fn)(HANDLE, uint64_t, ULONG, void *, void *, ULONG *, void *, ULONG, void *, void *);
        HttpSetUrlGroupProperty_fn p_setug = (HttpSetUrlGroupProperty_fn)GetProcAddress(mod, "HttpSetUrlGroupProperty");
        HttpReceiveHttpRequest_fn p_recvr = (HttpReceiveHttpRequest_fn)GetProcAddress(mod, "HttpReceiveHttpRequest");
        HttpSendHttpResponse_fn p_sendr = (HttpSendHttpResponse_fn)GetProcAddress(mod, "HttpSendHttpResponse");
        HANDLE hq = NULL;
        uint64_t sid = 0, ug = 0;
        if (p_crq(ver, NULL, NULL, 0, &hq) == 0 && p_csess(ver, &sid, 0) == 0 && p_cug(sid, &ug, 0) == 0) {
            struct { ULONG present; HANDLE q; } bind_info = { 1, hq };
            p_setug(ug, 7 /* HttpServerBindingProperty */, &bind_info, sizeof(bind_info));
            USHORT port = 0;
            for (USHORT cand = 29410; cand < 29460; ++cand) {
                WCHAR url[64];
                swprintf(url, 64, L"http://127.0.0.1:%u/early413/", (unsigned)cand);
                if (p_addu(ug, url, 0, 0) == 0) { port = cand; break; }
            }
            if (port) {
                SibH14C4Cli cli;
                memset(&cli, 0, sizeof(cli));
                cli.port = port;
                HANDLE th = CreateThread(NULL, 0, sib_h14c4_cli_thread, &cli, 0, NULL);
                BYTE rbuf[4096];
                ULONG rbytes = 0;
                ULONG rr = p_recvr(hq, 0, 0, rbuf, sizeof(rbuf), &rbytes, NULL);
                CHECK(rr == 0, "SIB-H14C-4: HttpReceiveHttpRequest rc=%lu", (unsigned long)rr);
                if (rr == 0) {
                    TT_HTTP_REQUEST_HDR *rh = (TT_HTTP_REQUEST_HDR *)rbuf;
                    struct { USHORT NameLength; USHORT RawValueLength; const char *pName; const char *pRawValue; } unk_conn = {
                        10, 10, "Connection", "keep-alive"
                    };
                    TT_HTTP_RESPONSE_V1 resp;
                    memset(&resp, 0, sizeof(resp));
                    resp.StatusCode = 413;
                    resp.pReason = "Payload Too Large";
                    resp.ReasonLength = 17;
                    /* Supply BOTH known HdrConnection=1 and unknown Connection: keep-alive (SIB-H14C-4 R1 #6) */
                    resp.Headers.KnownHeaders[1].RawValueLength = 10;
                    resp.Headers.KnownHeaders[1].pRawValue = "keep-alive";
                    resp.Headers.UnknownHeaderCount = 1;
                    resp.Headers.pUnknownHeaders = &unk_conn;
                    ULONG sent = 0;
                    ULONG sr = p_sendr(hq, rh->RequestId, 0, &resp, NULL, &sent, NULL, 0, NULL, NULL);
                    CHECK(sr == 0, "SIB-H14C-4: HttpSendHttpResponse rc=%lu", (unsigned long)sr);
                }
                WaitForSingleObject(th, 3000);
                CloseHandle(th);
                CHECK(cli.resp_len > 0 && strstr(cli.resp_buf, "413") != NULL &&
                      strstr(cli.resp_buf, "Connection: close") != NULL &&
                      strstr(cli.resp_buf, "keep-alive") == NULL,
                      "SIB-H14C-4: expected Connection: close with all keep-alive stripped, got: %.200s", cli.resp_buf);
            }
            p_closug(ug); p_closess(sid); p_closq(hq);
        }
    }

    p_term(1, NULL);
}

/* =========================================================================
 * 3. webservices: H14L-5, H14L-6, H14L-7, H14L-39
 * ========================================================================= */
typedef struct { ULONG length; BYTE *bytes; } TT_WS_BYTES;
typedef struct { ULONG length; WCHAR *chars; } TT_WS_STRING;
typedef struct { ULONG length; BYTE *bytes; void *dictionary; ULONG id; } TT_WS_XML_STRING;
typedef struct { ULONG encodingType; } TT_WS_XML_READER_ENCODING;
typedef struct { TT_WS_XML_READER_ENCODING enc; ULONG charSet; } TT_WS_XML_READER_TEXT_ENCODING;
typedef struct { ULONG inputType; } TT_WS_XML_READER_INPUT;
typedef struct { TT_WS_XML_READER_INPUT in; void *encodedData; ULONG encodedDataSize; } TT_WS_XML_READER_BUFFER_INPUT;
typedef struct { TT_WS_XML_READER_INPUT in; void *readCallback; void *readCallbackState; } TT_WS_XML_READER_STREAM_INPUT;
typedef struct { ULONG encodingType; } TT_WS_XML_WRITER_ENCODING;
typedef struct { TT_WS_XML_WRITER_ENCODING enc; ULONG charSet; } TT_WS_XML_WRITER_TEXT_ENCODING;
typedef struct { TT_WS_XML_WRITER_ENCODING enc; void *staticDict; void *dynCb; void *dynState; } TT_WS_XML_WRITER_BINARY_ENCODING;
typedef struct { ULONG outputType; } TT_WS_XML_WRITER_OUTPUT;
typedef struct { TT_WS_XML_WRITER_OUTPUT out; void *writeCallback; void *writeCallbackState; } TT_WS_XML_WRITER_STREAM_OUTPUT;
typedef struct { ULONG size; ULONG alignment; void *readCb; void *writeCb; void *descData; void *isDefCb; } TT_WS_CUSTOM_TYPE_DESC;
typedef struct { TT_WS_STRING url; void *headers; void *extensions; void *identity; } TT_WS_ENDPOINT_ADDRESS;
typedef struct { ULONG id; void *value; ULONG valueSize; } TT_WS_PROP;

static HMODULE g_ws_mod = NULL;
typedef void (WINAPI *WsFreeReader_fn)(void *);
typedef void (WINAPI *WsFreeWriter_fn)(void *);
typedef void (WINAPI *WsFreeChannel_fn)(void *);
typedef void (WINAPI *WsFreeListener_fn)(void *);
typedef HRESULT (WINAPI *WsReadNode_fn)(void *, void *);
typedef HRESULT (WINAPI *WsReadCharsUtf8_fn)(void *, BYTE *, ULONG, ULONG *, void *);
typedef HRESULT (WINAPI *WsReadChars_fn)(void *, WCHAR *, ULONG, ULONG *, void *);
typedef HRESULT (WINAPI *WsReadBytes_fn)(void *, void *, ULONG, ULONG *, void *);

static int g_canon_calls = 0;
static HRESULT WINAPI failing_canon_cb(void *state, const TT_WS_BYTES *bufs, ULONG cnt, const void *async, void *err)
{
    (void)state; (void)bufs; (void)cnt; (void)async; (void)err;
    g_canon_calls++;
    if (g_canon_calls >= 3) return E_FAIL;
    return S_OK;
}

typedef struct {
    void *reader;
    int mode; /* 0 = Utf8, 1 = Chars, 2 = Bytes */
    HRESULT hr;
} H14L5Arg;

static DWORD WINAPI h14l5_thread(LPVOID p)
{
    H14L5Arg *a = (H14L5Arg *)p;
    WsReadCharsUtf8_fn p_utf8 = (WsReadCharsUtf8_fn)GetProcAddress(g_ws_mod, "WsReadCharsUtf8");
    WsReadChars_fn p_chars = (WsReadChars_fn)GetProcAddress(g_ws_mod, "WsReadChars");
    WsReadBytes_fn p_bytes = (WsReadBytes_fn)GetProcAddress(g_ws_mod, "WsReadBytes");
    ULONG got = 0;
    if (a->mode == 0) {
        BYTE buf[64];
        a->hr = p_utf8(a->reader, buf, sizeof(buf), &got, NULL);
    } else if (a->mode == 1) {
        WCHAR buf[64];
        a->hr = p_chars(a->reader, buf, 64, &got, NULL);
    } else {
        BYTE buf[64];
        a->hr = p_bytes(a->reader, buf, sizeof(buf), &got, NULL);
    }
    return 0;
}

static HRESULT WINAPI reentrant_free_reader_cb(void *state, void *buf, ULONG maxSz, ULONG *actual, const void *async, void *err)
{
    (void)buf; (void)maxSz; (void)async; (void)err;
    WsFreeReader_fn p_free = (WsFreeReader_fn)GetProcAddress(g_ws_mod, "WsFreeReader");
    p_free(state);
    *actual = 0;
    return S_OK;
}

static HRESULT WINAPI reentrant_free_writer_cb(void *state, const TT_WS_BYTES *bufs, ULONG cnt, const void *async, void *err)
{
    (void)bufs; (void)cnt; (void)async; (void)err;
    WsFreeWriter_fn p_free = (WsFreeWriter_fn)GetProcAddress(g_ws_mod, "WsFreeWriter");
    p_free(state);
    return S_OK;
}

static HRESULT WINAPI reentrant_pull_free_writer_cb(void *state, void *buf, ULONG maxSz, ULONG *actual, const void *async, void *err)
{
    (void)buf; (void)maxSz; (void)async; (void)err;
    WsFreeWriter_fn p_free = (WsFreeWriter_fn)GetProcAddress(g_ws_mod, "WsFreeWriter");
    p_free(state);
    *actual = 0;
    return S_OK;
}

static void *g_reent_ch = NULL;
static HRESULT WINAPI custom_ch_create(ULONG type, const void *params, ULONG sz, void **inst, void *err)
{
    (void)type; (void)params; (void)sz; (void)err;
    *inst = (void *)(uintptr_t)0x12345u;
    return S_OK;
}
static volatile int g_custom_ch_freed = 0;
static void WINAPI custom_ch_free(void *inst) { (void)inst; g_custom_ch_freed++; }
static HRESULT WINAPI custom_ch_getprop_reent(void *inst, ULONG id, void *val, ULONG sz, void *err)
{
    (void)inst; (void)id; (void)val; (void)sz; (void)err;
    WsFreeChannel_fn p_free = (WsFreeChannel_fn)GetProcAddress(g_ws_mod, "WsFreeChannel");
    if (g_reent_ch) p_free(g_reent_ch);
    return S_OK;
}
static HRESULT WINAPI custom_ch_getprop_throw(void *inst, ULONG id, void *val, ULONG sz, void *err)
{
    (void)inst; (void)id; (void)val; (void)sz; (void)err;
    RaiseException(0xE0001440u, 0, 0, NULL);
    return S_OK;
}
static HRESULT WINAPI env_canon_free_writer_cb(void *state, const TT_WS_BYTES *bufs, ULONG count, const void *asyncCtx, void *err)
{
    (void)bufs; (void)count; (void)asyncCtx; (void)err;
    WsFreeWriter_fn p_free = (WsFreeWriter_fn)GetProcAddress(g_ws_mod, "WsFreeWriter");
    void **pw = (void **)state;
    if (pw && *pw) {
        void *w = *pw;
        *pw = NULL;
        p_free(w);
    }
    return S_OK;
}

static void *g_reent_list = NULL;
static HRESULT WINAPI custom_list_create(ULONG type, const void *params, ULONG sz, void **inst, void *err)
{
    (void)type; (void)params; (void)sz; (void)err;
    *inst = (void *)(uintptr_t)0x23456u;
    return S_OK;
}
static void WINAPI custom_list_free(void *inst) { (void)inst; }
static HRESULT WINAPI custom_list_getprop_reent(void *inst, ULONG id, void *val, ULONG sz, void *err)
{
    (void)inst; (void)id; (void)val; (void)sz; (void)err;
    WsFreeListener_fn p_free = (WsFreeListener_fn)GetProcAddress(g_ws_mod, "WsFreeListener");
    if (g_reent_list) p_free(g_reent_list);
    return S_OK;
}

static void test_webservices(void)
{
    HMODULE mod = LoadLibraryA("webservices.dll");
    CHECK(mod != NULL, "LoadLibrary(webservices.dll)");
    if (!mod) return;
    g_ws_mod = mod;

    typedef HRESULT (WINAPI *WsCreateReader_fn)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *WsSetInput_fn)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsFillReader_fn)(void *, ULONG, const void *, void *);
    typedef HRESULT (WINAPI *WsStartReaderCanon_fn)(void *, void *, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsCreateWriter_fn)(const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *WsSetOutput_fn)(void *, const void *, const void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsWriteStartElem_fn)(void *, const TT_WS_XML_STRING *, const TT_WS_XML_STRING *, const TT_WS_XML_STRING *, void *);
    typedef HRESULT (WINAPI *WsWriteEndElem_fn)(void *, void *);
    typedef HRESULT (WINAPI *WsFlushWriter_fn)(void *, ULONG, const void *, void *);
    typedef HRESULT (WINAPI *WsPullBytes_fn)(void *, void *, void *, void *);
    typedef HRESULT (WINAPI *WsPushBytes_fn)(void *, void *, void *, void *);
    typedef HRESULT (WINAPI *WsStartWriterCanon_fn)(void *, void *, void *, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsReadType_fn)(void *, ULONG, ULONG, const void *, ULONG, void *, void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsWriteType_fn)(void *, ULONG, ULONG, const void *, ULONG, const void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsCreateHeap_fn)(SIZE_T, SIZE_T, const void *, ULONG, void **, void *);
    typedef void (WINAPI *WsFreeHeap_fn)(void *);
    typedef HRESULT (WINAPI *WsCreateXmlBuffer_fn)(void *, const void *, ULONG, void **, void *);
    typedef HRESULT (WINAPI *WsReadEndpointAddressExtension_fn)(void *, TT_WS_ENDPOINT_ADDRESS *, ULONG, ULONG, void *, void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsCreateChannel_fn)(ULONG, ULONG, const TT_WS_PROP *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *WsGetChannelProperty_fn)(void *, ULONG, void *, ULONG, void *);
    typedef HRESULT (WINAPI *WsCreateListener_fn)(ULONG, ULONG, const TT_WS_PROP *, ULONG, const void *, void **, void *);
    typedef HRESULT (WINAPI *WsGetListenerProperty_fn)(void *, ULONG, void *, ULONG, void *);

    WsCreateReader_fn p_cr = (WsCreateReader_fn)GetProcAddress(mod, "WsCreateReader");
    WsFreeReader_fn p_fr = (WsFreeReader_fn)GetProcAddress(mod, "WsFreeReader");
    WsSetInput_fn p_si = (WsSetInput_fn)GetProcAddress(mod, "WsSetInput");
    WsFillReader_fn p_fill = (WsFillReader_fn)GetProcAddress(mod, "WsFillReader");
    WsReadNode_fn p_rn = (WsReadNode_fn)GetProcAddress(mod, "WsReadNode");
    WsStartReaderCanon_fn p_src = (WsStartReaderCanon_fn)GetProcAddress(mod, "WsStartReaderCanonicalization");
    WsCreateWriter_fn p_cw = (WsCreateWriter_fn)GetProcAddress(mod, "WsCreateWriter");
    WsFreeWriter_fn p_fw = (WsFreeWriter_fn)GetProcAddress(mod, "WsFreeWriter");
    WsSetOutput_fn p_so = (WsSetOutput_fn)GetProcAddress(mod, "WsSetOutput");
    WsWriteStartElem_fn p_wse = (WsWriteStartElem_fn)GetProcAddress(mod, "WsWriteStartElement");
    WsWriteEndElem_fn p_wee = (WsWriteEndElem_fn)GetProcAddress(mod, "WsWriteEndElement");
    WsFlushWriter_fn p_flw = (WsFlushWriter_fn)GetProcAddress(mod, "WsFlushWriter");
    WsPullBytes_fn p_pull = (WsPullBytes_fn)GetProcAddress(mod, "WsPullBytes");
    WsPushBytes_fn p_push = (WsPushBytes_fn)GetProcAddress(mod, "WsPushBytes");
    WsStartWriterCanon_fn p_swc = (WsStartWriterCanon_fn)GetProcAddress(mod, "WsStartWriterCanonicalization");
    WsReadType_fn p_rt = (WsReadType_fn)GetProcAddress(mod, "WsReadType");
    WsWriteType_fn p_wt = (WsWriteType_fn)GetProcAddress(mod, "WsWriteType");
    WsCreateHeap_fn p_chp = (WsCreateHeap_fn)GetProcAddress(mod, "WsCreateHeap");
    WsFreeHeap_fn p_fhp = (WsFreeHeap_fn)GetProcAddress(mod, "WsFreeHeap");
    WsCreateXmlBuffer_fn p_cxb = (WsCreateXmlBuffer_fn)GetProcAddress(mod, "WsCreateXmlBuffer");
    WsReadEndpointAddressExtension_fn p_rext = (WsReadEndpointAddressExtension_fn)GetProcAddress(mod, "WsReadEndpointAddressExtension");
    WsCreateChannel_fn p_cch = (WsCreateChannel_fn)GetProcAddress(mod, "WsCreateChannel");
    WsGetChannelProperty_fn p_gchp = (WsGetChannelProperty_fn)GetProcAddress(mod, "WsGetChannelProperty");
    WsCreateListener_fn p_cl = (WsCreateListener_fn)GetProcAddress(mod, "WsCreateListener");
    WsGetListenerProperty_fn p_glp = (WsGetListenerProperty_fn)GetProcAddress(mod, "WsGetListenerProperty");

    void *heap = NULL;
    CHECK(SUCCEEDED(p_chp(65536, 0, NULL, 0, &heap, NULL)) && heap, "WsCreateHeap");

    /* H14L-7: NX callbacks rejected with E_INVALIDARG */
    void *r = NULL, *w = NULL;
    CHECK(SUCCEEDED(p_cr(NULL, 0, &r, NULL)) && r, "WsCreateReader");
    CHECK(SUCCEEDED(p_cw(NULL, 0, &w, NULL)) && w, "WsCreateWriter");
    TT_WS_XML_READER_TEXT_ENCODING rtext = { { 1 }, 1 /* UTF8 */ };
    TT_WS_XML_READER_STREAM_INPUT rsin = { { 2 }, g_nx_page, NULL };
    CHECK(p_si(r, &rtext, &rsin, NULL, 0, NULL) == E_INVALIDARG, "H14L-7: NX streamReadCb must return E_INVALIDARG");
    CHECK(p_src(r, g_nx_page, NULL, NULL, 0, NULL) == E_INVALIDARG, "H14L-7: NX reader canonCb must return E_INVALIDARG");

    TT_WS_XML_WRITER_TEXT_ENCODING wtext = { { 1 }, 1 };
    TT_WS_XML_WRITER_STREAM_OUTPUT wsout = { { 2 }, g_nx_page, NULL };
    CHECK(p_so(w, &wtext, &wsout, NULL, 0, NULL) == E_INVALIDARG, "H14L-7: NX streamWriteCb must return E_INVALIDARG");
    TT_WS_XML_WRITER_BINARY_ENCODING wbin = { { 2 }, NULL, g_nx_page, NULL };
    TT_WS_XML_WRITER_OUTPUT wbout = { 1 /* BUFFER */ };
    CHECK(p_so(w, &wbin, &wbout, NULL, 0, NULL) == E_INVALIDARG, "H14L-7: NX dynStringCb must return E_INVALIDARG");
    CHECK(SUCCEEDED(p_so(w, &wtext, &wbout, NULL, 0, NULL)), "WsSetOutput buffer");
    CHECK(p_swc(w, g_nx_page, NULL, NULL, 0, NULL) == E_INVALIDARG, "H14L-7: NX writer canonCb must return E_INVALIDARG");
    CHECK(p_pull(w, g_nx_page, NULL, NULL) == E_INVALIDARG, "H14L-7: NX WsPullBytes must return E_INVALIDARG");
    CHECK(p_push(w, g_nx_page, NULL, NULL) == E_INVALIDARG, "H14L-7: NX WsPushBytes must return E_INVALIDARG");

    /* Custom type read/write callbacks */
    const char xml_doc[] = "<r>abc</r>";
    TT_WS_XML_READER_BUFFER_INPUT rbin = { { 1 }, (void *)xml_doc, (ULONG)(sizeof(xml_doc) - 1) };
    CHECK(SUCCEEDED(p_si(r, &rtext, &rbin, NULL, 0, NULL)), "WsSetInput buffer");
    p_rn(r, NULL); /* <r> */
    TT_WS_CUSTOM_TYPE_DESC ctd = { 4, 4, g_nx_page, g_nx_page, NULL, NULL };
    DWORD dummy_val = 0;
    CHECK(p_rt(r, 1 /* ELEMENT_CONTENT */, 27 /* WS_CUSTOM_TYPE */, &ctd, 1, heap, &dummy_val, 4, NULL) == E_INVALIDARG,
          "H14L-7: NX custom readCallback must return E_INVALIDARG");
    CHECK(p_wt(w, 1 /* ELEMENT_CONTENT */, 27 /* WS_CUSTOM_TYPE */, &ctd, 1, &dummy_val, 4, NULL) == E_INVALIDARG,
          "H14L-7: NX custom writeCallback must return E_INVALIDARG");

    /* Custom channel & listener NX callbacks */
    void *ch_cbs[14];
    memset(ch_cbs, 0, sizeof(ch_cbs));
    ch_cbs[0] = g_nx_page; /* createChannelCallback */
    TT_WS_PROP ch_prop = { 24 /* CUSTOM_CHANNEL_CALLBACKS */, ch_cbs, (ULONG)sizeof(ch_cbs) };
    void *ch = NULL;
    CHECK(p_cch(1, 3 /* CUSTOM */, &ch_prop, 1, NULL, &ch, NULL) == E_INVALIDARG,
          "H14L-7: NX custom channel createCb must return E_INVALIDARG");
    memset(ch_cbs, 0, sizeof(ch_cbs));
    ch_cbs[6] = g_nx_page; /* getChannelPropertyCallback */
    CHECK(p_cch(1, 3 /* CUSTOM */, &ch_prop, 1, NULL, &ch, NULL) == E_INVALIDARG,
          "H14L-7: NX custom channel getPropCb must return E_INVALIDARG");

    void *li_cbs[10];
    memset(li_cbs, 0, sizeof(li_cbs));
    li_cbs[0] = g_nx_page; /* createListenerCallback */
    TT_WS_PROP li_prop = { 13 /* CUSTOM_LISTENER_CALLBACKS */, li_cbs, (ULONG)sizeof(li_cbs) };
    void *li = NULL;
    CHECK(p_cl(1, 3 /* CUSTOM */, &li_prop, 1, NULL, &li, NULL) == E_INVALIDARG,
          "H14L-7: NX custom listener createCb must return E_INVALIDARG");
    memset(li_cbs, 0, sizeof(li_cbs));
    li_cbs[6] = g_nx_page; /* getListenerPropertyCallback */
    CHECK(p_cl(1, 3 /* CUSTOM */, &li_prop, 1, NULL, &li, NULL) == E_INVALIDARG,
          "H14L-7: NX custom listener getPropCb must return E_INVALIDARG");

    /* H14L-39: WsReadEndpointAddressExtension valueSize < sizeof(void*) must not overwrite past valueSize */
    void *xbuf = NULL;
    CHECK(SUCCEEDED(p_cxb(heap, NULL, 0, &xbuf, NULL)) && xbuf, "WsCreateXmlBuffer");
    TT_WS_ENDPOINT_ADDRESS epa;
    memset(&epa, 0, sizeof(epa));
    epa.extensions = xbuf;
    BYTE small_out[16];
    memset(small_out, 0xA5, sizeof(small_out));
    HRESULT hr = p_rext(NULL, &epa, 1 /* METADATA_ADDRESS */, 3 /* OPTIONAL_POINTER */, heap, small_out, 1, NULL);
    CHECK(hr == E_INVALIDARG, "H14L-39: valueSize=1 expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    CHECK(small_out[1] == 0xA5 && small_out[2] == 0xA5 && small_out[3] == 0xA5,
          "H14L-39: buffer corrupted past valueSize=1");

    /* H14L-5: WsReadCharsUtf8 / WsReadChars / WsReadBytes must propagate WsReadNode failure (no infinite hang!) */
    for (int mode = 0; mode < 3; ++mode) {
        const char b64_xml[] = "<r>YWJj</r>";
        TT_WS_XML_READER_BUFFER_INPUT bi = { { 1 }, (void *)b64_xml, (ULONG)(sizeof(b64_xml) - 1) };
        void *r5 = NULL;
        CHECK(SUCCEEDED(p_cr(NULL, 0, &r5, NULL)) && r5, "H14L-5 WsCreateReader");
        CHECK(SUCCEEDED(p_si(r5, &rtext, &bi, NULL, 0, NULL)), "H14L-5 WsSetInput");
        g_canon_calls = 0;
        CHECK(SUCCEEDED(p_src(r5, (void *)failing_canon_cb, NULL, NULL, 0, NULL)), "H14L-5 StartCanon");
        CHECK(SUCCEEDED(p_rn(r5, NULL)), "H14L-5 ReadNode <r>");
        CHECK(SUCCEEDED(p_rn(r5, NULL)), "H14L-5 ReadNode text");
        H14L5Arg arg = { r5, mode, S_OK };
        HANDLE th = CreateThread(NULL, 0, h14l5_thread, &arg, 0, NULL);
        DWORD wr = WaitForSingleObject(th, 500);
        if (wr == WAIT_TIMEOUT) {
            printf("FAIL [H14L-5]: mode=%d hung (infinite loop in WsRead*)\n", mode);
            fflush(stdout);
            g_fails++;
            TerminateThread(th, 1);
            CloseHandle(th);
            break;
        }
        CloseHandle(th);
        CHECK(FAILED(arg.hr), "H14L-5: mode=%d expected FAILED(hr), got 0x%08lx", mode, (unsigned long)arg.hr);
        p_fr(r5);
    }

    /* H14L-6: Re-entrant WsFree* inside callbacks must not UAF */
    {
        void *rr = NULL;
        CHECK(SUCCEEDED(p_cr(NULL, 0, &rr, NULL)) && rr, "H14L-6 WsCreateReader");
        TT_WS_XML_READER_STREAM_INPUT rsi = { { 2 }, (void *)reentrant_free_reader_cb, rr };
        CHECK(SUCCEEDED(p_si(rr, &rtext, &rsi, NULL, 0, NULL)), "H14L-6 WsSetInput");
        RUN_NO_FAULT("H14L-6 re-entrant WsFreeReader", {
            p_fill(rr, 1, NULL, NULL);
        });
    }
    {
        void *rw = NULL;
        CHECK(SUCCEEDED(p_cw(NULL, 0, &rw, NULL)) && rw, "H14L-6 WsCreateWriter");
        TT_WS_XML_WRITER_STREAM_OUTPUT rso = { { 2 }, (void *)reentrant_free_writer_cb, rw };
        CHECK(SUCCEEDED(p_so(rw, &wtext, &rso, NULL, 0, NULL)), "H14L-6 WsSetOutput");
        TT_WS_XML_STRING elem = { 1, (BYTE *)"a", NULL, 0 };
        TT_WS_XML_STRING empty_ns = { 0, (BYTE *)"", NULL, 0 };
        p_wse(rw, NULL, &elem, &empty_ns, NULL);
        p_wee(rw, NULL);
        RUN_NO_FAULT("H14L-6 re-entrant WsFreeWriter Flush", {
            p_flw(rw, 0, NULL, NULL);
        });
    }
    {
        void *rw2 = NULL;
        CHECK(SUCCEEDED(p_cw(NULL, 0, &rw2, NULL)) && rw2, "H14L-6 WsCreateWriter pull");
        CHECK(SUCCEEDED(p_so(rw2, &wtext, &wbout, NULL, 0, NULL)), "H14L-6 WsSetOutput pull");
        TT_WS_XML_STRING elem = { 1, (BYTE *)"a", NULL, 0 };
        TT_WS_XML_STRING empty_ns = { 0, (BYTE *)"", NULL, 0 };
        p_wse(rw2, NULL, &elem, &empty_ns, NULL);
        RUN_NO_FAULT("H14L-6 re-entrant WsFreeWriter PullBytes", {
            p_pull(rw2, (void *)reentrant_pull_free_writer_cb, rw2, NULL);
        });
    }
    {
        memset(ch_cbs, 0, sizeof(ch_cbs));
        ch_cbs[0] = (void *)custom_ch_create;
        ch_cbs[1] = (void *)custom_ch_free;
        ch_cbs[6] = (void *)custom_ch_getprop_reent;
        void *rch = NULL;
        CHECK(SUCCEEDED(p_cch(1, 3, &ch_prop, 1, NULL, &rch, NULL)) && rch, "H14L-6 WsCreateChannel custom");
        g_reent_ch = rch;
        DWORD outv = 0;
        RUN_NO_FAULT("H14L-6 re-entrant WsFreeChannel", {
            p_gchp(rch, 9999, &outv, sizeof(outv), NULL);
        });
        g_reent_ch = NULL;
    }
    {
        memset(li_cbs, 0, sizeof(li_cbs));
        li_cbs[0] = (void *)custom_list_create;
        li_cbs[1] = (void *)custom_list_free;
        li_cbs[6] = (void *)custom_list_getprop_reent;
        void *rli = NULL;
        CHECK(SUCCEEDED(p_cl(1, 3, &li_prop, 1, NULL, &rli, NULL)) && rli, "H14L-6 WsCreateListener custom");
        g_reent_list = rli;
        DWORD outv = 0;
        RUN_NO_FAULT("H14L-6 re-entrant WsFreeListener", {
            p_glp(rli, 9999, &outv, sizeof(outv), NULL);
        });
        g_reent_list = NULL;
    }

    /* H14L-6 (R1 #1): WsObjRef must unwind refcount on SEH exception so subsequent WsFreeChannel runs freeCb */
    {
        memset(ch_cbs, 0, sizeof(ch_cbs));
        ch_cbs[0] = (void *)custom_ch_create;
        ch_cbs[1] = (void *)custom_ch_free;
        ch_cbs[6] = (void *)custom_ch_getprop_throw;
        void *uch = NULL;
        CHECK(SUCCEEDED(p_cch(1, 3, &ch_prop, 1, NULL, &uch, NULL)) && uch, "H14L-6 unwind WsCreateChannel");
        DWORD outv = 0;
        g_caught_code = 0;
        g_catch_av = 1;
        if (setjmp(g_jb) == 0) {
            p_gchp(uch, 9999, &outv, sizeof(outv), NULL);
            g_catch_av = 0;
        }
        CHECK(g_caught_code == 0xE0001440u, "H14L-6 unwind: expected SEH from getChannelPropertyCallback");
        g_custom_ch_freed = 0;
        typedef void (WINAPI *WsFreeChannel_fn2)(void *);
        ((WsFreeChannel_fn2)GetProcAddress(mod, "WsFreeChannel"))(uch);
        CHECK(g_custom_ch_freed == 1, "H14L-6 unwind: WsObjRef leaked refcount (freeCb calls=%d, expected 1)", g_custom_ch_freed);
    }

    /* H14L-6 (R1 #2): WsWriteEnvelopeStart pins writer via WriterRef across re-entrant WsFreeWriter */
    {
        typedef HRESULT (WINAPI *WsCreateMessage_fn)(ULONG, ULONG, const void *, ULONG, void **, void *);
        typedef HRESULT (WINAPI *WsInitMessage_fn)(void *, ULONG, void *, void *);
        typedef HRESULT (WINAPI *WsWriteEnvStart_fn)(void *, void *, void *, void *, void *);
        typedef void (WINAPI *WsFreeMessage_fn)(void *);
        WsCreateMessage_fn p_cm = (WsCreateMessage_fn)GetProcAddress(mod, "WsCreateMessage");
        WsInitMessage_fn p_im = (WsInitMessage_fn)GetProcAddress(mod, "WsInitializeMessage");
        WsWriteEnvStart_fn p_wes = (WsWriteEnvStart_fn)GetProcAddress(mod, "WsWriteEnvelopeStart");
        WsFreeMessage_fn p_fm = (WsFreeMessage_fn)GetProcAddress(mod, "WsFreeMessage");
        void *msg = NULL, *ew = NULL;
        if (SUCCEEDED(p_cm(2 /* SOAP_1_2 */, 2 /* WSA_1_0 */, NULL, 0, &msg, NULL)) &&
            SUCCEEDED(p_im(msg, 1 /* WS_REQUEST_MESSAGE */, NULL, NULL)) &&
            SUCCEEDED(p_cw(NULL, 0, &ew, NULL)) &&
            SUCCEEDED(p_so(ew, &wtext, &wbout, NULL, 0, NULL))) {
            void *ew_box = ew;
            CHECK(SUCCEEDED(p_swc(ew, (void *)env_canon_free_writer_cb, &ew_box, NULL, 0, NULL)), "H14L-6 env StartWriterCanon");
            RUN_NO_FAULT("H14L-6 WsWriteEnvelopeStart re-entrant WsFreeWriter", {
                p_wes(msg, ew, NULL, NULL, NULL);
            });
            CHECK(ew_box == NULL, "H14L-6 env: canon callback did not fire");
            if (ew_box) p_fw(ew_box);
        }
        if (msg) p_fm(msg);
    }

    p_fr(r);
    p_fw(w);
    p_fhp(heap);
}

/* =========================================================================
 * 4 & 5. msxml.cpp & msxml_http.cpp: H14L-23, H14L-34, H14L-36, H14L-60, LT-C2-05
 * ========================================================================= */
static const CLSID TT_CLSID_DOMDocument60 = { 0x88d96a05, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const IID TT_IID_IXMLDOMDocument2  = { 0x2933bf95, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const IID TT_IID_IObjectWithSite   = { 0xfc4801a3, 0x2ba9, 0x11cf, { 0xa2, 0x29, 0x00, 0xaa, 0x00, 0x3d, 0x73, 0x52 } };
static const IID TT_IID_IObjectSafety     = { 0xcb5bdc81, 0x93c1, 0x11cf, { 0x8f, 0x20, 0x00, 0x80, 0x5f, 0x2c, 0xd0, 0x64 } };
static const IID TT_IID_IXMLDOMParseError2 = { 0x3efaa428, 0x272f, 0x11d2, { 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82 } };
static const IID TT_IID_IXMLDOMParseErrorColl = { 0x3efaa429, 0x272f, 0x11d2, { 0x83, 0x6f, 0x00, 0x00, 0xf8, 0x7a, 0x77, 0x82 } };
static const IID TT_IID_IXMLDOMAttribute   = { 0x2933bf85, 0x7b36, 0x11d2, { 0xb2, 0x0e, 0x00, 0xc0, 0x4f, 0x98, 0x3e, 0x60 } };
static const CLSID TT_CLSID_XMLHTTP60     = { 0x88d96a0a, 0xf192, 0x11d4, { 0xa6, 0x5f, 0x00, 0x40, 0x96, 0x32, 0x51, 0xe5 } };
static const IID TT_IID_IServiceProvider  = { 0x6d5140c1, 0x7436, 0x11ce, { 0x80, 0x34, 0x00, 0xaa, 0x00, 0x60, 0x09, 0xfa } };
static const IID TT_IID_IInternetHostSecurityManager = { 0x3af280b6, 0xcb3f, 0x11d0, { 0x89, 0x1e, 0x00, 0xc0, 0x4f, 0xb6, 0xbf, 0xc4 } };

/* Fake NX IInternetHostSecurityManager for LT-C2-05 */
typedef struct {
    void **vtbl;
    LONG refs;
} FakeNxSecMgr;

static HRESULT WINAPI fake_sm_qi(IUnknown *self, REFIID riid, void **out) { (void)self; (void)riid; *out = NULL; return E_NOINTERFACE; }
static ULONG WINAPI fake_sm_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((FakeNxSecMgr *)self)->refs); }
static ULONG WINAPI fake_sm_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((FakeNxSecMgr *)self)->refs); }

static void *g_fake_sm_vtbl[4];
static FakeNxSecMgr g_fake_sm = { g_fake_sm_vtbl, 1 };

/* Fake IServiceProvider returning FakeNxSecMgr for LT-C2-05 */
typedef struct {
    void **vtbl;
    LONG refs;
    int throw_on_qi;
    int throw_on_addref;
} FakeSite;

static HRESULT WINAPI fake_site_qi(IUnknown *self, REFIID riid, void **out)
{
    FakeSite *s = (FakeSite *)self;
    *out = NULL;
    if (s->throw_on_qi) RaiseException(0xE0001440u, 0, 0, NULL);
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &TT_IID_IServiceProvider)) {
        InterlockedIncrement(&s->refs);
        *out = self;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_site_addref(IUnknown *self)
{
    FakeSite *s = (FakeSite *)self;
    if (s->throw_on_addref) RaiseException(0xE0001440u, 0, 0, NULL);
    return (ULONG)InterlockedIncrement(&s->refs);
}
static ULONG WINAPI fake_site_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((FakeSite *)self)->refs); }
static HRESULT WINAPI fake_site_qs(IUnknown *self, REFGUID sid, REFIID riid, void **out)
{
    (void)self; (void)sid;
    *out = NULL;
    if (IsEqualIID(riid, &TT_IID_IInternetHostSecurityManager)) {
        InterlockedIncrement(&g_fake_sm.refs);
        *out = &g_fake_sm;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static void *g_fake_site_vtbl[4] = { (void *)fake_site_qi, (void *)fake_site_addref, (void *)fake_site_release, (void *)fake_site_qs };

/* Fake IXMLDOMNode for AttrMap::setNamedItem R1 #4 (re-entrant Release(AttrMap) + unmapped *out in AddRef) */
typedef struct {
    void **vtbl;
    LONG refs;
    IUnknown *real_attr;
    IUnknown *release_on_qi;
    void *protect_page_on_addref;
} FakeAttrNode;

static HRESULT WINAPI fake_attr_qi(IUnknown *self, REFIID riid, void **out)
{
    FakeAttrNode *n = (FakeAttrNode *)self;
    *out = NULL;
    if (n->release_on_qi) {
        IUnknown *t = n->release_on_qi;
        n->release_on_qi = NULL;
        IUnknown_Release(t);
    }
    if (IsEqualIID(riid, &TT_IID_IXMLDOMAttribute) && n->real_attr) {
        IUnknown_AddRef(n->real_attr);
        *out = n->real_attr;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG WINAPI fake_attr_addref(IUnknown *self)
{
    FakeAttrNode *n = (FakeAttrNode *)self;
    ULONG r = (ULONG)InterlockedIncrement(&n->refs);
    if (n->protect_page_on_addref) {
        DWORD oldp = 0;
        VirtualProtect(n->protect_page_on_addref, 4096, PAGE_NOACCESS, &oldp);
        n->protect_page_on_addref = NULL;
    }
    return r;
}
static ULONG WINAPI fake_attr_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((FakeAttrNode *)self)->refs); }
static void *g_fake_attr_vtbl[3] = { (void *)fake_attr_qi, (void *)fake_attr_addref, (void *)fake_attr_release };

static void test_msxml(void)
{
    IDispatch *doc = NULL;
    HRESULT hr = CoCreateInstance(&TT_CLSID_DOMDocument60, NULL, CLSCTX_INPROC_SERVER, &TT_IID_IXMLDOMDocument2, (void **)&doc);
    CHECK(SUCCEEDED(hr) && doc, "CoCreateInstance(DOMDocument60) hr=0x%08lx", (unsigned long)hr);
    if (FAILED(hr) || !doc) return;

    /* Call loadXML via vtable or IDispatch; loadXML is convenient via IDispatch */
    DISPID dispid = 0;
    LPOLESTR nm_load = L"loadXML";
    hr = IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_load, 1, 0, &dispid);
    CHECK(SUCCEEDED(hr), "GetIDsOfNames(loadXML)");
    if (SUCCEEDED(hr)) {
        VARIANT arg, res;
        VariantInit(&arg); VariantInit(&res);
        arg.vt = VT_BSTR;
        arg.bstrVal = SysAllocString(L"<?xml version=\"1.0\"?><root a=\"1\"/>");
        DISPPARAMS dp = { &arg, NULL, 1, 0 };
        hr = IDispatch_Invoke(doc, dispid, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
        CHECK(SUCCEEDED(hr) && res.vt == VT_BOOL && res.boolVal == VARIANT_TRUE, "loadXML ok");
        VariantClear(&arg); VariantClear(&res);

        /* H14L-23: AttrMap::setNamedItem with bad foreign node & bad out */
        LPOLESTR nm_de = L"documentElement";
        DISPID de_id = 0;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_de, 1, 0, &de_id))) {
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            VARIANT vde; VariantInit(&vde);
            if (SUCCEEDED(IDispatch_Invoke(doc, de_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vde, NULL, NULL)) && vde.vt == VT_DISPATCH && vde.pdispVal) {
                LPOLESTR nm_attrs = L"attributes";
                DISPID at_id = 0;
                if (SUCCEEDED(IDispatch_GetIDsOfNames(vde.pdispVal, &IID_NULL, &nm_attrs, 1, 0, &at_id))) {
                    VARIANT vat; VariantInit(&vat);
                    if (SUCCEEDED(IDispatch_Invoke(vde.pdispVal, at_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vat, NULL, NULL)) && vat.vt == VT_DISPATCH && vat.pdispVal) {
                        /* IXMLDOMNamedNodeMap::setNamedItem is vtable slot 8 (0..2 IUnknown, 3..6 IDispatch, 7 getNamedItem, 8 setNamedItem) */
                        typedef HRESULT (WINAPI *setNamedItem_fn)(void *, void *, void **);
                        void **vt = *(void ***)vat.pdispVal;
                        setNamedItem_fn p_set = (setNamedItem_fn)vt[8];
                        void *bad_vtbl[4] = { g_nx_page, g_nx_page, g_nx_page, g_nx_page };
                        void *bad_node_obj = bad_vtbl;
                        RUN_NO_FAULT("H14L-23 AttrMap::setNamedItem bad foreign node", {
                            void *outp = NULL;
                            HRESULT shr = p_set(vat.pdispVal, &bad_node_obj, &outp);
                            CHECK(FAILED(shr), "H14L-23: bad foreign node must fail, got 0x%08lx", (unsigned long)shr);
                        });
                        RUN_NO_FAULT("H14L-23 AttrMap::setNamedItem bad out ptr", {
                            HRESULT shr = p_set(vat.pdispVal, NULL, (void **)(uintptr_t)0x1234u);
                            CHECK(FAILED(shr), "H14L-23: bad out ptr must fail, got 0x%08lx", (unsigned long)shr);
                        });
                        /* H14L-23 (R1 #4): re-entrant Release(AttrMap) inside n->QI and PAGE_NOACCESS *out in n->AddRef */
                        {
                            LPOLESTR nm_ca = L"createAttribute";
                            DISPID ca_id = 0;
                            if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_ca, 1, 0, &ca_id))) {
                                VARIANT ca_arg, ca_res;
                                VariantInit(&ca_arg); VariantInit(&ca_res);
                                ca_arg.vt = VT_BSTR; ca_arg.bstrVal = SysAllocString(L"b");
                                DISPPARAMS dca = { &ca_arg, NULL, 1, 0 };
                                if (SUCCEEDED(IDispatch_Invoke(doc, ca_id, &IID_NULL, 0, DISPATCH_METHOD, &dca, &ca_res, NULL, NULL)) &&
                                    ca_res.vt == VT_DISPATCH && ca_res.pdispVal) {
                                    void *out_pg = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
                                    if (out_pg) {
                                        FakeAttrNode fn = { g_fake_attr_vtbl, 1, (IUnknown *)ca_res.pdispVal, (IUnknown *)vat.pdispVal, out_pg };
                                        IDispatch *amap = vat.pdispVal;
                                        vat.vt = VT_EMPTY; vat.pdispVal = NULL; /* fn.release_on_qi owns amap ref */
                                        RUN_NO_FAULT("H14L-23 AttrMap::setNamedItem reent Release + unmapped out", {
                                            HRESULT shr = p_set(amap, &fn, (void **)out_pg);
                                            CHECK(shr == E_POINTER, "H14L-23 R1#4: expected E_POINTER, got 0x%08lx", (unsigned long)shr);
                                        });
                                        CHECK(fn.refs == 1, "H14L-23 R1#4: n->AddRef leaked on tt_poke failure (refs=%ld)", (long)fn.refs);
                                        VirtualFree(out_pg, 0, MEM_RELEASE);
                                    }
                                    VariantClear(&ca_res);
                                }
                                VariantClear(&ca_arg);
                            }
                        }
                        VariantClear(&vat);
                    }
                }
                VariantClear(&vde);
            }
        }

        /* H14L-60a: PiAttrMap::getQualifiedItem with unprobed uri */
        LPOLESTR nm_fc = L"firstChild";
        DISPID fc_id = 0;
        if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_fc, 1, 0, &fc_id))) {
            DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
            VARIANT vpi; VariantInit(&vpi);
            if (SUCCEEDED(IDispatch_Invoke(doc, fc_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vpi, NULL, NULL)) && vpi.vt == VT_DISPATCH && vpi.pdispVal) {
                LPOLESTR nm_attrs = L"attributes";
                DISPID at_id = 0;
                if (SUCCEEDED(IDispatch_GetIDsOfNames(vpi.pdispVal, &IID_NULL, &nm_attrs, 1, 0, &at_id))) {
                    VARIANT vat; VariantInit(&vat);
                    if (SUCCEEDED(IDispatch_Invoke(vpi.pdispVal, at_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vat, NULL, NULL)) && vat.vt == VT_DISPATCH && vat.pdispVal) {
                        /* getQualifiedItem is slot 12 (7 getNamedItem, 8 setNamedItem, 9 removeNamedItem, 10 item, 11 get_length, 12 getQualifiedItem) */
                        typedef HRESULT (WINAPI *getQual_fn)(void *, BSTR, BSTR, void **);
                        void **vt = *(void ***)vat.pdispVal;
                        getQual_fn p_gq = (getQual_fn)vt[12];
                        BSTR bn = SysAllocString(L"version");
                        RUN_NO_FAULT("H14L-60 PiAttrMap::getQualifiedItem bad uri", {
                            void *outp = NULL;
                            HRESULT ghr = p_gq(vat.pdispVal, bn, (BSTR)(uintptr_t)0x1234u, &outp);
                            CHECK(ghr == E_INVALIDARG, "H14L-60: bad uri expected E_INVALIDARG, got 0x%08lx", (unsigned long)ghr);
                        });
                        SysFreeString(bn);
                        VariantClear(&vat);
                    }
                }
                VariantClear(&vpi);
            }
        }

        /* H14L-60b: ParseErrorCollection::GetTypeInfo IID parity (via MultipleErrorMessages + DTD validate) */
        {
            LPOLESTR nm_sp = L"setProperty", nm_vonp = L"validateOnParse", nm_val = L"validate";
            DISPID sp_id = 0, vonp_id = 0, val_id = 0;
            if (SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_sp, 1, 0, &sp_id)) &&
                SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_vonp, 1, 0, &vonp_id)) &&
                SUCCEEDED(IDispatch_GetIDsOfNames(doc, &IID_NULL, &nm_val, 1, 0, &val_id))) {
                VARIANT vfalse; VariantInit(&vfalse); vfalse.vt = VT_BOOL; vfalse.boolVal = VARIANT_FALSE;
                DISPID put_id = DISPID_PROPERTYPUT;
                DISPPARAMS dput = { &vfalse, &put_id, 1, 1 };
                IDispatch_Invoke(doc, vonp_id, &IID_NULL, 0, DISPATCH_PROPERTYPUT, &dput, NULL, NULL, NULL);

                VARIANT sp_args[2];
                VariantInit(&sp_args[0]); VariantInit(&sp_args[1]);
                sp_args[0].vt = VT_BOOL; sp_args[0].boolVal = VARIANT_FALSE;
                sp_args[1].vt = VT_BSTR; sp_args[1].bstrVal = SysAllocString(L"ProhibitDTD");
                DISPPARAMS dsp = { sp_args, NULL, 2, 0 };
                IDispatch_Invoke(doc, sp_id, &IID_NULL, 0, DISPATCH_METHOD, &dsp, NULL, NULL, NULL);
                SysFreeString(sp_args[1].bstrVal);

                sp_args[0].vt = VT_BOOL; sp_args[0].boolVal = VARIANT_TRUE;
                sp_args[1].vt = VT_BSTR; sp_args[1].bstrVal = SysAllocString(L"MultipleErrorMessages");
                IDispatch_Invoke(doc, sp_id, &IID_NULL, 0, DISPATCH_METHOD, &dsp, NULL, NULL, NULL);
                SysFreeString(sp_args[1].bstrVal);

                VariantInit(&arg); VariantInit(&res);
                arg.vt = VT_BSTR;
                arg.bstrVal = SysAllocString(L"<!DOCTYPE r [<!ELEMENT r (a)><!ELEMENT a EMPTY>]><r><b/><c/></r>");
                hr = IDispatch_Invoke(doc, dispid, &IID_NULL, 0, DISPATCH_METHOD, &dp, &res, NULL, NULL);
                VariantClear(&arg); VariantClear(&res);

                DISPPARAMS dp0 = { NULL, NULL, 0, 0 };
                VARIANT vpe; VariantInit(&vpe);
                if (SUCCEEDED(IDispatch_Invoke(doc, val_id, &IID_NULL, 0, DISPATCH_METHOD, &dp0, &vpe, NULL, NULL)) &&
                    vpe.vt == VT_DISPATCH && vpe.pdispVal) {
                    IUnknown *pe2 = NULL;
                    if (SUCCEEDED(IUnknown_QueryInterface(vpe.pdispVal, &TT_IID_IXMLDOMParseError2, (void **)&pe2)) && pe2) {
                        IDispatch *pe2d = (IDispatch *)pe2;
                        LPOLESTR nm_ae = L"allErrors";
                        DISPID ae_id = 0;
                        if (SUCCEEDED(IDispatch_GetIDsOfNames(pe2d, &IID_NULL, &nm_ae, 1, 0, &ae_id))) {
                            VARIANT vae; VariantInit(&vae);
                            if (SUCCEEDED(IDispatch_Invoke(pe2d, ae_id, &IID_NULL, 0, DISPATCH_PROPERTYGET, &dp0, &vae, NULL, NULL)) &&
                                vae.vt == VT_DISPATCH && vae.pdispVal) {
                                ITypeInfo *ti = NULL;
                                HRESULT thr = IDispatch_GetTypeInfo(vae.pdispVal, 0, 0, &ti);
                                CHECK(SUCCEEDED(thr) && ti != NULL, "H14L-60: ParseErrorCollection::GetTypeInfo failed 0x%08lx", (unsigned long)thr);
                                if (SUCCEEDED(thr) && ti) {
                                    TYPEATTR *ta = NULL;
                                    if (SUCCEEDED(ITypeInfo_GetTypeAttr(ti, &ta)) && ta) {
                                        CHECK(IsEqualGUID(&ta->guid, &TT_IID_IXMLDOMParseErrorColl),
                                              "H14L-60: ParseErrorCollection::GetTypeInfo wrong GUID (Data1=0x%08lx)", (unsigned long)ta->guid.Data1);
                                        ITypeInfo_ReleaseTypeAttr(ti, ta);
                                    }
                                    ITypeInfo_Release(ti);
                                }
                                VariantClear(&vae);
                            }
                        }
                        IUnknown_Release(pe2);
                    }
                    VariantClear(&vpe);
                }
            }
        }
    }

    /* H14L-34: SetSite & GetSite SEH unwind must not leak SiteBox pin */
    IUnknown *ows = NULL;
    if (SUCCEEDED(IDispatch_QueryInterface(doc, &TT_IID_IObjectWithSite, (void **)&ows)) && ows) {
        typedef HRESULT (WINAPI *SetSite_fn)(void *, IUnknown *);
        typedef HRESULT (WINAPI *GetSite_fn)(void *, REFIID, void **);
        SetSite_fn p_setsite = (SetSite_fn)(*(void ***)ows)[3];
        GetSite_fn p_getsite = (GetSite_fn)(*(void ***)ows)[4];
        FakeSite fs = { g_fake_site_vtbl, 1, 1 /* throw_on_qi */, 0 };
        g_caught_code = 0;
        g_catch_av = 1;
        if (setjmp(g_jb) == 0) {
            p_setsite(ows, (IUnknown *)&fs);
            g_catch_av = 0;
        }
        CHECK(g_caught_code == 0xE0001440u, "H14L-34: expected SEH unwind from SetSite QI");
        p_setsite(ows, NULL);
        CHECK(fs.refs == 1, "H14L-34: SiteBox leaked across SetSite QI unwind (refs=%ld, expected 1)", (long)fs.refs);

        /* R1 #3a: SetSite when s->AddRef() throws SEH must not leak SiteBox */
        FakeSite fs_ar = { g_fake_site_vtbl, 1, 0, 1 /* throw_on_addref */ };
        g_caught_code = 0;
        g_catch_av = 1;
        if (setjmp(g_jb) == 0) {
            p_setsite(ows, (IUnknown *)&fs_ar);
            g_catch_av = 0;
        }
        CHECK(g_caught_code == 0xE0001440u, "H14L-34 R1#3: expected SEH from SetSite AddRef");
        CHECK(fs_ar.refs == 1, "H14L-34 R1#3: AddRef unwind refs=%ld", (long)fs_ar.refs);

        /* R1 #3b: GetSite when b->p->QueryInterface throws SEH must unpin SiteBox */
        FakeSite fs_gs = { g_fake_site_vtbl, 1, 0, 0 };
        CHECK(p_setsite(ows, (IUnknown *)&fs_gs) == S_OK && fs_gs.refs == 2, "H14L-34 R1#3: SetSite install");
        fs_gs.throw_on_qi = 1;
        void *gs_out = NULL;
        g_caught_code = 0;
        g_catch_av = 1;
        if (setjmp(g_jb) == 0) {
            p_getsite(ows, &IID_IUnknown, &gs_out);
            g_catch_av = 0;
        }
        CHECK(g_caught_code == 0xE0001440u, "H14L-34 R1#3: expected SEH from GetSite QI");
        p_setsite(ows, NULL);
        CHECK(fs_gs.refs == 1, "H14L-34 R1#3: GetSite leaked SiteBox pin on SEH unwind (refs=%ld, expected 1)", (long)fs_gs.refs);
        IUnknown_Release(ows);
    }
    IDispatch_Release(doc);

    /* LT-C2-05 & H14L-36: msxml_http SetSite NX IInternetHostSecurityManager slot + GetInterfaceSafetyOptions */
    IUnknown *http = NULL;
    hr = CoCreateInstance(&TT_CLSID_XMLHTTP60, NULL, CLSCTX_INPROC_SERVER, &IID_IUnknown, (void **)&http);
    CHECK(SUCCEEDED(hr) && http, "CoCreateInstance(XMLHTTP60) hr=0x%08lx", (unsigned long)hr);
    if (SUCCEEDED(hr) && http) {
        g_fake_sm_vtbl[0] = (void *)fake_sm_qi;
        g_fake_sm_vtbl[1] = (void *)fake_sm_addref;
        g_fake_sm_vtbl[2] = (void *)fake_sm_release;
        g_fake_sm_vtbl[3] = g_nx_page; /* NX GetSecurityId */
        g_fake_sm.refs = 1;

        IUnknown *hows = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(http, &TT_IID_IObjectWithSite, (void **)&hows)) && hows) {
            typedef HRESULT (WINAPI *SetSite_fn)(void *, IUnknown *);
            SetSite_fn p_setsite = (SetSite_fn)(*(void ***)hows)[3];
            FakeSite fs = { g_fake_site_vtbl, 1, 0, 0 };
            RUN_NO_FAULT("LT-C2-05 XMLHTTP60 SetSite NX SecurityManager", {
                HRESULT shr = p_setsite(hows, (IUnknown *)&fs);
                CHECK(shr == S_OK, "LT-C2-05: SetSite expected S_OK, got 0x%08lx", (unsigned long)shr);
            });
            p_setsite(hows, NULL);
            CHECK(fs.refs == 1 && g_fake_sm.refs == 1, "LT-C2-05: refs leaked (site=%ld sm=%ld)", (long)fs.refs, (long)g_fake_sm.refs);
            IUnknown_Release(hows);
        }

        IUnknown *hsafe = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(http, &TT_IID_IObjectSafety, (void **)&hsafe)) && hsafe) {
            typedef HRESULT (WINAPI *GetSafety_fn)(void *, REFIID, DWORD *, DWORD *);
            GetSafety_fn p_gs = (GetSafety_fn)(*(void ***)hsafe)[3];
            DWORD sup = 0, en = 0;
            CHECK(p_gs(hsafe, &IID_IDispatch, &sup, &en) == S_OK && sup == 0x0bu, "H14L-36: GetInterfaceSafetyOptions");
            IUnknown_Release(hsafe);
        }

        /* SIB-H14C-2: XMLHTTP60 must drop caller-supplied mismatched Content-Length on empty POST */
        IDispatch *hdisp = NULL;
        if (SUCCEEDED(IUnknown_QueryInterface(http, &IID_IDispatch, (void **)&hdisp)) && hdisp) {
            SibH14C2Srv srv;
            memset(&srv, 0, sizeof(srv));
            HANDLE th = CreateThread(NULL, 0, sib_h14c2_srv_thread, &srv, 0, NULL);
            for (int w = 0; w < 200 && srv.port == 0; ++w) Sleep(5);
            if (srv.port) {
                /* IXMLHTTPRequest vtable: 7 open, 8 setRequestHeader, 11 send */
                typedef HRESULT (WINAPI *open_fn)(void *, BSTR, BSTR, VARIANT, VARIANT, VARIANT);
                typedef HRESULT (WINAPI *sethdr_fn)(void *, BSTR, BSTR);
                typedef HRESULT (WINAPI *send_fn)(void *, VARIANT);
                void **vt = *(void ***)hdisp;
                WCHAR url[64];
                swprintf(url, 64, L"http://127.0.0.1:%u/cltest", (unsigned)srv.port);
                BSTR bm = SysAllocString(L"POST"), bu = SysAllocString(url);
                BSTR bcl = SysAllocString(L"Content-Length"), b999 = SysAllocString(L"999");
                VARIANT va, ve; VariantInit(&va); VariantInit(&ve);
                va.vt = VT_BOOL; va.boolVal = VARIANT_FALSE;
                if (SUCCEEDED(((open_fn)vt[7])(hdisp, bm, bu, va, ve, ve))) {
                    ((sethdr_fn)vt[8])(hdisp, bcl, b999);
                    ((send_fn)vt[11])(hdisp, ve);
                }
                SysFreeString(bm); SysFreeString(bu); SysFreeString(bcl); SysFreeString(b999);
            }
            WaitForSingleObject(th, 3000);
            CloseHandle(th);
            CHECK(srv.req_len > 0 && strstr(srv.req_buf, "999") == NULL &&
                  strstr(srv.req_buf, "Content-Length: 0") != NULL,
                  "SIB-H14C-2: caller CL:999 must be replaced by CL:0, got: %.200s", srv.req_buf);
            IDispatch_Release(hdisp);
        }
        IUnknown_Release(http);
    }
}

/* =========================================================================
 * 6. xmllite.cpp: H14L-24, H14L-40, H14L-41
 * ========================================================================= */
static const IID TT_IID_IXmlReader = { 0x7279fc81, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };
static const IID TT_IID_IXmlWriter = { 0x7279fc88, 0x709d, 0x4095, { 0xb6, 0x3d, 0x69, 0xfe, 0x4b, 0x0d, 0x90, 0x30 } };

typedef struct {
    void **vtbl;
    LONG refs;
    int write_calls;
    int oversized_written;
    IUnknown *reent_release_target;
    int read_done;
    int throw_on_write;
} FakeXlStream;

static HRESULT WINAPI xl_stm_qi(IUnknown *self, REFIID riid, void **out)
{
    if (IsEqualIID(riid, &IID_IUnknown) || IsEqualIID(riid, &IID_ISequentialStream)) {
        InterlockedIncrement(&((FakeXlStream *)self)->refs);
        *out = self;
        return S_OK;
    }
    *out = NULL;
    return E_NOINTERFACE;
}
static ULONG WINAPI xl_stm_addref(IUnknown *self) { return (ULONG)InterlockedIncrement(&((FakeXlStream *)self)->refs); }
static ULONG WINAPI xl_stm_release(IUnknown *self) { return (ULONG)InterlockedDecrement(&((FakeXlStream *)self)->refs); }
static HRESULT WINAPI xl_stm_read(IUnknown *self, void *pv, ULONG cb, ULONG *pcbRead)
{
    FakeXlStream *s = (FakeXlStream *)self;
    if (s->reent_release_target) {
        IUnknown *t = s->reent_release_target;
        s->reent_release_target = NULL;
        IUnknown_Release(t);
    }
    if (!s->read_done && cb >= 4) {
        memcpy(pv, "<a/>", 4);
        if (pcbRead) *pcbRead = 4;
        s->read_done = 1;
        return S_OK;
    }
    if (pcbRead) *pcbRead = 0;
    return S_FALSE;
}
static HRESULT WINAPI xl_stm_write(IUnknown *self, const void *pv, ULONG cb, ULONG *pcbWritten)
{
    (void)pv;
    FakeXlStream *s = (FakeXlStream *)self;
    s->write_calls++;
    if (s->throw_on_write) RaiseException(0xE0001440u, 0, 0, NULL);
    if (s->reent_release_target) {
        IUnknown *t = s->reent_release_target;
        s->reent_release_target = NULL;
        IUnknown_Release(t);
    }
    if (pcbWritten) *pcbWritten = s->oversized_written ? 0xFFFFFFFFu : cb;
    if (s->write_calls > 10) return E_FAIL; /* guard against infinite loop on i386 golden */
    return S_OK;
}
static void *g_xl_stm_vtbl[5] = {
    (void *)xl_stm_qi, (void *)xl_stm_addref, (void *)xl_stm_release,
    (void *)xl_stm_read, (void *)xl_stm_write
};

static void test_xmllite(void)
{
    HMODULE mod = LoadLibraryA("xmllite.dll");
    CHECK(mod != NULL, "LoadLibrary(xmllite.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *CreateXmlReader_fn)(REFIID, void **, void *);
    typedef HRESULT (WINAPI *CreateXmlWriter_fn)(REFIID, void **, void *);
    CreateXmlReader_fn p_cr = (CreateXmlReader_fn)GetProcAddress(mod, "CreateXmlReader");
    CreateXmlWriter_fn p_cw = (CreateXmlWriter_fn)GetProcAddress(mod, "CreateXmlWriter");

    /* H14L-24: XmlWriterObj::QueryInterface with unprobed REFIID must return E_POINTER */
    IUnknown *wr = NULL;
    CHECK(SUCCEEDED(p_cw(&TT_IID_IXmlWriter, (void **)&wr, NULL)) && wr, "CreateXmlWriter");
    if (wr) {
        RUN_NO_FAULT("H14L-24 XmlWriterObj::QueryInterface bad REFIID", {
            void *out = NULL;
            HRESULT hr = IUnknown_QueryInterface(wr, (REFIID)(uintptr_t)0x1234u, &out);
            CHECK(hr == E_POINTER, "H14L-24: bad REFIID expected E_POINTER, got 0x%08lx", (unsigned long)hr);
        });

        /* H14L-40: pcbWritten > chunk must clamp to chunk and finish in 1 Write call */
        typedef HRESULT (WINAPI *SetOutput_fn)(void *, IUnknown *);
        typedef HRESULT (WINAPI *WriteStartElem_fn)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *Flush_fn)(void *);
        void **wvt = *(void ***)wr;
        SetOutput_fn p_setout = (SetOutput_fn)wvt[3];
        WriteStartElem_fn p_wse = (WriteStartElem_fn)wvt[27];
        Flush_fn p_flush = (Flush_fn)wvt[31];

        FakeXlStream stm = { g_xl_stm_vtbl, 1, 0, 1 /* oversized */, NULL, 0, 0 };
        CHECK(SUCCEEDED(p_setout(wr, (IUnknown *)&stm)), "XmlWriter SetOutput");
        CHECK(SUCCEEDED(p_wse(wr, NULL, L"root", NULL)), "XmlWriter WriteStartElement");
        HRESULT fhr = p_flush(wr);
        CHECK(fhr == S_OK && stm.write_calls == 1, "H14L-40: oversized pcbWritten expected S_OK & 1 call, got hr=0x%08lx calls=%d",
              (unsigned long)fhr, stm.write_calls);
        p_setout(wr, NULL);
        IUnknown_Release(wr);
    }

    /* H14L-41: Re-entrant Release() of IXmlWriter inside stream::Write */
    IUnknown *wr2 = NULL;
    if (SUCCEEDED(p_cw(&TT_IID_IXmlWriter, (void **)&wr2, NULL)) && wr2) {
        typedef HRESULT (WINAPI *SetOutput_fn)(void *, IUnknown *);
        typedef HRESULT (WINAPI *WriteStartElem_fn)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *Flush_fn)(void *);
        void **wvt = *(void ***)wr2;
        FakeXlStream stm = { g_xl_stm_vtbl, 1, 0, 0, wr2, 0, 0 };
        ((SetOutput_fn)wvt[3])(wr2, (IUnknown *)&stm);
        ((WriteStartElem_fn)wvt[27])(wr2, NULL, L"x", NULL);
        RUN_NO_FAULT("H14L-41 XmlWriter re-entrant Release in Flush", {
            HRESULT fhr = ((Flush_fn)wvt[31])(wr2);
            CHECK(fhr == S_OK, "H14L-41: writer Flush expected S_OK, got 0x%08lx", (unsigned long)fhr);
        });
    }

    /* H14L-41: Re-entrant Release() of IXmlReader inside stream::Read */
    IUnknown *rd = NULL;
    if (SUCCEEDED(p_cr(&TT_IID_IXmlReader, (void **)&rd, NULL)) && rd) {
        typedef HRESULT (WINAPI *SetInput_fn)(void *, IUnknown *);
        typedef HRESULT (WINAPI *Read_fn)(void *, UINT *);
        void **rvt = *(void ***)rd;
        FakeXlStream stm = { g_xl_stm_vtbl, 1, 0, 0, rd, 0, 0 };
        ((SetInput_fn)rvt[3])(rd, (IUnknown *)&stm);
        RUN_NO_FAULT("H14L-41 XmlReader re-entrant Release in Read", {
            UINT nt = 0;
            HRESULT rhr = ((Read_fn)rvt[6])(rd, &nt);
            CHECK(rhr == S_OK, "H14L-41: reader Read expected S_OK, got 0x%08lx", (unsigned long)rhr);
        });
    }

    /* H14L-41 (R1 #1): SelfPin must unwind refcount on SEH exception out of stream::Write */
    IUnknown *wr3 = NULL;
    if (SUCCEEDED(p_cw(&TT_IID_IXmlWriter, (void **)&wr3, NULL)) && wr3) {
        typedef HRESULT (WINAPI *SetOutput_fn)(void *, IUnknown *);
        typedef HRESULT (WINAPI *WriteStartElem_fn)(void *, LPCWSTR, LPCWSTR, LPCWSTR);
        typedef HRESULT (WINAPI *Flush_fn)(void *);
        void **wvt = *(void ***)wr3;
        FakeXlStream stm = { g_xl_stm_vtbl, 1, 0, 0, NULL, 0, 1 /* throw_on_write */ };
        CHECK(SUCCEEDED(((SetOutput_fn)wvt[3])(wr3, (IUnknown *)&stm)), "H14L-41 unwind SetOutput");
        CHECK(SUCCEEDED(((WriteStartElem_fn)wvt[27])(wr3, NULL, L"u", NULL)), "H14L-41 unwind WriteStartElement");
        g_caught_code = 0;
        g_catch_av = 1;
        if (setjmp(g_jb) == 0) {
            ((Flush_fn)wvt[31])(wr3);
            g_catch_av = 0;
        }
        CHECK(g_caught_code == 0xE0001440u, "H14L-41 unwind: expected SEH from stream::Write");
        stm.throw_on_write = 0; /* allow ~XmlWriterObj final flush to complete normally */
        ULONG rem = IUnknown_Release(wr3);
        CHECK(rem == 0 && stm.refs == 1, "H14L-41 unwind: SelfPin leaked refcount (rem=%lu stm.refs=%ld)",
              (unsigned long)rem, (long)stm.refs);
    }
}

/* =========================================================================
 * 7. websocket.cpp: H14L-42
 * ========================================================================= */
typedef struct {
    int32_t Type;
    void *pvValue;
    ULONG ulValueSize;
} TT_WEB_SOCKET_PROPERTY;

static void test_websocket(void)
{
    HMODULE mod = LoadLibraryA("websocket.dll");
    CHECK(mod != NULL, "LoadLibrary(websocket.dll)");
    if (!mod) return;

    typedef HRESULT (WINAPI *CreateClient_fn)(const TT_WEB_SOCKET_PROPERTY *, ULONG, void **);
    CreateClient_fn p_cc = (CreateClient_fn)GetProcAddress(mod, "WebSocketCreateClientHandle");
    CHECK(p_cc != NULL, "GetProcAddress(WebSocketCreateClientHandle)");
    if (!p_cc) return;

    void *h = NULL;
    RUN_NO_FAULT("H14L-42 bad pProperties ptr", {
        HRESULT hr = p_cc((const TT_WEB_SOCKET_PROPERTY *)(uintptr_t)0x1234u, 1, &h);
        CHECK(hr == E_INVALIDARG && h == NULL, "H14L-42: bad pProperties expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    });

    TT_WEB_SOCKET_PROPERTY bad_prop = { 0 /* RECEIVE_BUFFER_SIZE */, (void *)(uintptr_t)0x1234u, sizeof(ULONG) };
    RUN_NO_FAULT("H14L-42 bad pvValue ptr", {
        HRESULT hr = p_cc(&bad_prop, 1, &h);
        CHECK(hr == E_INVALIDARG && h == NULL, "H14L-42: bad pvValue expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    });

    RUN_NO_FAULT("H14L-42 huge ulPropertyCount overflow", {
        HRESULT hr = p_cc(&bad_prop, 0x20000001u, &h);
        CHECK(hr == E_INVALIDARG && h == NULL, "H14L-42: huge count expected E_INVALIDARG, got 0x%08lx", (unsigned long)hr);
    });
}

int main(void)
{
    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);
    PVOID veh = AddVectoredExceptionHandler(1, test_veh);
    g_nx_page = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (!g_nx_page) { printf("FAIL: VirtualAlloc nx_page\n"); return 1; }
    memset(g_nx_page, 0xC3, 4096);

    CoInitializeEx(NULL, COINIT_MULTITHREADED);

    test_wldap32();
    test_httpapi();
    test_webservices();
    test_msxml();
    test_xmllite();
    test_websocket();

    CoUninitialize();
    VirtualFree(g_nx_page, 0, MEM_RELEASE);
    if (veh) RemoveVectoredExceptionHandler(veh);

    if (g_fails == 0) {
        printf("TEST_H14L_WEBXML_1440 OK\n");
        return 0;
    }
    printf("TEST_H14L_WEBXML_1440 FAILED (%d failures)\n", g_fails);
    return 1;
}
