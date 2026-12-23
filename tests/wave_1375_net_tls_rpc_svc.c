/*
 * Wave 1375 regression test: Network, TLS, Crypto, RPC, NDR & Services Pass-3C + Pass-2B.
 * Pins all 18 verified P0/P1/P2 fixes across wldap32, services, ndr, ndr_call, schannel,
 * dnsapi, ws2_32_ws1, ws2_32_ext, ws2_32_dns, websocket, crypt_chain, cryptnet, cryptdlg,
 * wintrust_cat, crypto_ncrypt, rpcrt4, rpc_rt, iphlpapi, wininet, winhttp, webservices_channel.
 */
#define COBJMACROS
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <windns.h>
#include <rpc.h>
#include <rpcndr.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "raises.h"

/* WinHTTP prototypes (winhttp.h clashes with wininet.h in MinGW) */
#define WINHTTP_ACCESS_TYPE_NO_PROXY 1
#define WINHTTP_QUERY_REQUEST_METHOD 45
#define WINHTTP_QUERY_CUSTOM 65535
#define WINHTTP_QUERY_FLAG_REQUEST_HEADERS 0x80000000u
#define WINHTTP_QUERY_FLAG_NUMBER 0x20000000u
HINTERNET WINAPI WinHttpOpen(LPCWSTR, DWORD, LPCWSTR, LPCWSTR, DWORD);
HINTERNET WINAPI WinHttpConnect(HINTERNET, LPCWSTR, INTERNET_PORT, DWORD);
HINTERNET WINAPI WinHttpOpenRequest(HINTERNET, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR *, DWORD);
BOOL WINAPI WinHttpAddRequestHeaders(HINTERNET, LPCWSTR, DWORD, DWORD);
BOOL WINAPI WinHttpQueryHeaders(HINTERNET, DWORD, LPCWSTR, LPVOID, LPDWORD, LPDWORD);
BOOL WINAPI WinHttpCloseHandle(HINTERNET);

static int g_fail = 0;
#define CHECK(cond, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL line %d: ", __LINE__); \
        fprintf(stderr, __VA_ARGS__); \
        fprintf(stderr, "\n"); \
        g_fail++; \
    } \
} while (0)

static void *g_ro_page = NULL;
static void *g_bad_ptr = (void *)(ULONG_PTR)0x10000;

static void init_ro_page(void)
{
    g_ro_page = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    if (g_ro_page) {
        memset(g_ro_page, 0x11, 4096);
        DWORD old = 0;
        VirtualProtect(g_ro_page, 4096, PAGE_READONLY, &old);
    }
}

/* =========================================================================
 * Helper: self-signed cert with IP SAN 127.0.0.1 + DNS SAN localhost
 * ========================================================================= */
static PCCERT_CONTEXT make_loopback_cert(const WCHAR *subj_str)
{
    BYTE subj_buf[512];
    DWORD subj_len = sizeof(subj_buf);
    if (!CertStrToNameW(X509_ASN_ENCODING, subj_str, CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL))
        return NULL;
    CERT_NAME_BLOB subj = { subj_len, subj_buf };

    BYTE ip4[4] = { 127, 0, 0, 1 };
    CERT_ALT_NAME_ENTRY entries[2];
    memset(entries, 0, sizeof(entries));
    entries[0].dwAltNameChoice = CERT_ALT_NAME_IP_ADDRESS;
    entries[0].IPAddress.cbData = 4;
    entries[0].IPAddress.pbData = ip4;
    entries[1].dwAltNameChoice = CERT_ALT_NAME_DNS_NAME;
    entries[1].pwszDNSName = (LPWSTR)L"localhost";
    CERT_ALT_NAME_INFO ani = { 2, entries };
    BYTE san_der[512];
    DWORD san_len = sizeof(san_der);
    if (!CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &ani, san_der, &san_len))
        return NULL;

    CERT_EXTENSION ext;
    memset(&ext, 0, sizeof(ext));
    ext.pszObjId = (LPSTR)"2.5.29.17";
    ext.fCritical = FALSE;
    ext.Value.cbData = san_len;
    ext.Value.pbData = san_der;
    CERT_EXTENSIONS exts = { 1, &ext };

    HCRYPTPROV prov = 0;
    WCHAR cname[64];
    static LONG seq = 0;
    swprintf(cname, 64, L"w1375_cert_%lu_%ld", GetCurrentProcessId(), InterlockedIncrement(&seq));
    if (!CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET))
        return NULL;
    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);

    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = cname;
    kpi.pwszProvName = (LPWSTR)MS_ENH_RSA_AES_PROV_W;
    kpi.dwProvType = PROV_RSA_AES;
    kpi.dwKeySpec = AT_KEYEXCHANGE;
    PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, &exts);
    CryptReleaseContext(prov, 0);
    return cc;
}

static SOCKET make_loopback_listener(WORD *port_out)
{
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (ls == INVALID_SOCKET) return INVALID_SOCKET;
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    if (bind(ls, (struct sockaddr *)&sa, sizeof(sa)) != 0 || listen(ls, 8) != 0) {
        closesocket(ls);
        return INVALID_SOCKET;
    }
    int slen = sizeof(sa);
    getsockname(ls, (struct sockaddr *)&sa, &slen);
    *port_out = ntohs(sa.sin_port);
    return ls;
}

/* =========================================================================
 * Loopback TLS server (used for wldap32 #1/#5 and webservices #18)
 * ========================================================================= */
typedef struct {
    SOCKET ls;
    PCCERT_CONTEXT cert;
    volatile LONG stop;
    volatile LONG mode; /* 0 = idle after handshake (LDAP timeout), 1 = LDAP bind+search reply */
} TlsSrvCtx;

static DWORD WINAPI tls_srv_proc(void *arg)
{
    TlsSrvCtx *sc_arg = (TlsSrvCtx *)arg;
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &sc_arg->cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CredHandle cred;
    TimeStamp ts;
    if (AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &cred, &ts) != SEC_E_OK)
        return 1;

    while (!InterlockedCompareExchange(&sc_arg->stop, 0, 0)) {
        fd_set fds;
        FD_ZERO(&fds);
        FD_SET(sc_arg->ls, &fds);
        struct timeval tv = { 0, 30000 };
        if (select(0, &fds, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(sc_arg->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        DWORD rto = 1500;
        setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, (const char *)&rto, sizeof(rto));

        CtxtHandle ctx;
        int have_ctx = 0;
        BYTE inbuf[16384];
        DWORD inlen = 0;
        SECURITY_STATUS st = SEC_I_CONTINUE_NEEDED;
        while (st == SEC_I_CONTINUE_NEEDED || st == SEC_E_INCOMPLETE_MESSAGE) {
            if (inlen == 0 || st == SEC_E_INCOMPLETE_MESSAGE) {
                int r = recv(c, (char *)inbuf + inlen, (int)(sizeof(inbuf) - inlen), 0);
                if (r <= 0) { st = SEC_E_INTERNAL_ERROR; break; }
                inlen += (DWORD)r;
            }
            SecBuffer ib[2] = { { inlen, SECBUFFER_TOKEN, inbuf }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc ibd = { SECBUFFER_VERSION, 2, ib };
            BYTE obuf[16384];
            SecBuffer ob[1] = { { sizeof(obuf), SECBUFFER_TOKEN, obuf } };
            SecBufferDesc obd = { SECBUFFER_VERSION, 1, ob };
            ULONG attr = 0;
            st = AcceptSecurityContext(&cred, have_ctx ? &ctx : NULL, &ibd, 0, SECURITY_NATIVE_DREP, &ctx, &obd, &attr, &ts);
            if (st == SEC_E_INCOMPLETE_MESSAGE) continue;
            have_ctx = 1;
            if (ob[0].cbBuffer > 0) send(c, (const char *)ob[0].pvBuffer, (int)ob[0].cbBuffer, 0);
            if (ib[1].BufferType == SECBUFFER_EXTRA && ib[1].cbBuffer > 0) {
                memmove(inbuf, inbuf + (inlen - ib[1].cbBuffer), ib[1].cbBuffer);
                inlen = ib[1].cbBuffer;
            } else {
                inlen = 0;
            }
        }
        if (st == SEC_E_OK) {
            /* Keep connection open briefly while client tests timeout + subsequent request */
            SecPkgContext_StreamSizes sz;
            memset(&sz, 0, sizeof(sz));
            QueryContextAttributes(&ctx, SECPKG_ATTR_STREAM_SIZES, &sz);
            int handled = 0;
            while (!InterlockedCompareExchange(&sc_arg->stop, 0, 0) && handled < 4) {
                fd_set rfds;
                FD_ZERO(&rfds);
                FD_SET(c, &rfds);
                struct timeval rtv = { 0, 500000 };
                int pr = select(0, &rfds, NULL, NULL, &rtv);
                if (pr <= 0) break;
                int r = recv(c, (char *)inbuf + inlen, (int)(sizeof(inbuf) - inlen), 0);
                if (r <= 0) break;
                inlen += (DWORD)r;
                SecBuffer db[4] = {
                    { inlen, SECBUFFER_DATA, inbuf },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL },
                    { 0, SECBUFFER_EMPTY, NULL }
                };
                SecBufferDesc dbd = { SECBUFFER_VERSION, 4, db };
                SECURITY_STATUS ds = DecryptMessage(&ctx, &dbd, 0, NULL);
                if (ds == SEC_E_INCOMPLETE_MESSAGE) continue;
                if (ds != SEC_E_OK) break;
                const BYTE *plain = (const BYTE *)db[1].pvBuffer;
                DWORD plen = db[1].cbBuffer;
                if (db[3].BufferType == SECBUFFER_EXTRA && db[3].cbBuffer > 0) {
                    memmove(inbuf, db[3].pvBuffer, db[3].cbBuffer);
                    inlen = db[3].cbBuffer;
                } else {
                    inlen = 0;
                }
                handled++;
                /* Mode 0: hold first LDAP request silently for 250ms so client hits LDAP_TIMEOUT,
                 * then on second request reply with LDAP BindResponse (msgId from request) */
                if (handled == 1 && sc_arg->mode == 0) {
                    Sleep(250);
                    continue;
                }
                if (plen >= 5 && plain[0] == 0x30) {
                    /* Extract msgid (single-byte INTEGER after sequence tag+len) */
                    BYTE msgid = 1;
                    if (plain[2] == 0x02 && plain[3] == 0x01) msgid = plain[4];
                    /* LDAP BindResponse: 30 0c 02 01 <id> 61 07 0a 01 00 04 00 04 00 */
                    BYTE ldap_resp[14] = { 0x30, 0x0c, 0x02, 0x01, msgid, 0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00 };
                    BYTE enc[512];
                    memcpy(enc + sz.cbHeader, ldap_resp, sizeof(ldap_resp));
                    SecBuffer eb[4] = {
                        { sz.cbHeader, SECBUFFER_STREAM_HEADER, enc },
                        { sizeof(ldap_resp), SECBUFFER_DATA, enc + sz.cbHeader },
                        { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, enc + sz.cbHeader + sizeof(ldap_resp) },
                        { 0, SECBUFFER_EMPTY, NULL }
                    };
                    SecBufferDesc ebd = { SECBUFFER_VERSION, 4, eb };
                    if (EncryptMessage(&ctx, 0, &ebd, 0) == SEC_E_OK) {
                        send(c, (const char *)enc, (int)(eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer), 0);
                    }
                }
            }
        }
        if (have_ctx) DeleteSecurityContext(&ctx);
        closesocket(c);
    }
    FreeCredentialsHandle(&cred);
    return 0;
}

/* =========================================================================
 * #1 & #5: wldap32 LDAPS verification + server_cert_cb + SSL_get_error timeout
 * #18: webservices WsOpenChannel HTTPS cert store + Disallowed enforcement
 * ========================================================================= */
typedef void *(__cdecl *fn_ldap_sslinitA)(char *, ULONG, int);
typedef ULONG (__cdecl *fn_ldap_connect)(void *, void *);
typedef ULONG (__cdecl *fn_ldap_unbind)(void *);
typedef ULONG (__cdecl *fn_ldap_set_optionA)(void *, int, const void *);
typedef ULONG (__cdecl *fn_ldap_simple_bind_sA)(void *, char *, char *);
typedef ULONG (__cdecl *fn_ldap_search_stA)(void *, char *, ULONG, char *, char **, ULONG, void *, void **);
typedef ULONG (__cdecl *fn_ldap_msgfree)(void *);

static volatile LONG g_ldap_cb_calls = 0;
static volatile LONG g_ldap_cb_got_cert = 0;
static volatile LONG g_ldap_cb_accept = 0;

static BOOLEAN __cdecl test_ldap_verify_cb(void *ld, PCCERT_CONTEXT *ppCert)
{
    (void)ld;
    InterlockedIncrement(&g_ldap_cb_calls);
    if (ppCert && *ppCert && (*ppCert)->cbCertEncoded > 0) {
        InterlockedIncrement(&g_ldap_cb_got_cert);
        CertFreeCertificateContext(*ppCert);
    }
    return g_ldap_cb_accept ? TRUE : FALSE;
}

static void test_wldap32_and_webservices_tls(PCCERT_CONTEXT cert)
{
    WORD port = 0;
    SOCKET ls = make_loopback_listener(&port);
    CHECK(ls != INVALID_SOCKET, "make_loopback_listener failed");
    if (ls == INVALID_SOCKET) return;

    TlsSrvCtx srv;
    memset(&srv, 0, sizeof(srv));
    srv.ls = ls;
    srv.cert = cert;
    HANDLE th = CreateThread(NULL, 0, tls_srv_proc, &srv, 0, NULL);
    CHECK(th != NULL, "CreateThread tls_srv_proc failed");

    HMODULE hldap = LoadLibraryA("wldap32.dll");
    CHECK(hldap != NULL, "LoadLibrary wldap32 failed");
    if (hldap) {
        fn_ldap_sslinitA p_sslinit = (fn_ldap_sslinitA)GetProcAddress(hldap, "ldap_sslinitA");
        fn_ldap_connect p_connect = (fn_ldap_connect)GetProcAddress(hldap, "ldap_connect");
        fn_ldap_unbind p_unbind = (fn_ldap_unbind)GetProcAddress(hldap, "ldap_unbind");
        fn_ldap_set_optionA p_setopt = (fn_ldap_set_optionA)GetProcAddress(hldap, "ldap_set_optionA");
        fn_ldap_simple_bind_sA p_bind = (fn_ldap_simple_bind_sA)GetProcAddress(hldap, "ldap_simple_bind_sA");
        fn_ldap_search_stA p_search_st = (fn_ldap_search_stA)GetProcAddress(hldap, "ldap_search_stA");
        fn_ldap_msgfree p_msgfree = (fn_ldap_msgfree)GetProcAddress(hldap, "ldap_msgfree");
        CHECK(p_sslinit && p_connect && p_unbind && p_setopt && p_bind && p_search_st && p_msgfree,
              "wldap32 exports missing");

        /* (a) Untrusted self-signed cert MUST fail by default (no SSL_VERIFY_NONE) */
        void *ld = p_sslinit("127.0.0.1", port, 1);
        CHECK(ld != NULL, "ldap_sslinitA failed");
        if (ld) {
            ULONG rc = p_connect(ld, NULL);
            CHECK(rc == 0x51 /* LDAP_SERVER_DOWN */ || rc == 0x5b /* LDAP_CONNECT_ERROR */,
                  "wldap32 untrusted self-signed cert should fail, got 0x%lx", (unsigned long)rc);
            p_unbind(ld);
        }

        /* (b) server_cert_cb returning FALSE MUST fail */
        g_ldap_cb_calls = 0; g_ldap_cb_got_cert = 0; g_ldap_cb_accept = 0;
        ld = p_sslinit("127.0.0.1", port, 1);
        if (ld) {
            p_setopt(ld, 0x81 /* LDAP_OPT_SERVER_CERTIFICATE */, (const void *)test_ldap_verify_cb);
            ULONG rc = p_connect(ld, NULL);
            CHECK(rc != 0, "wldap32 server_cert_cb=FALSE must reject, got 0x%lx", (unsigned long)rc);
            CHECK(g_ldap_cb_calls == 1 && g_ldap_cb_got_cert == 1,
                  "wldap32 server_cert_cb calls=%ld got_cert=%ld", g_ldap_cb_calls, g_ldap_cb_got_cert);
            p_unbind(ld);
        }

        /* (c) server_cert_cb returning TRUE MUST succeed + timeout keeps LDAPS alive (#5) */
        g_ldap_cb_calls = 0; g_ldap_cb_got_cert = 0; g_ldap_cb_accept = 1;
        ld = p_sslinit("127.0.0.1", port, 1);
        if (ld) {
            p_setopt(ld, 0x81 /* LDAP_OPT_SERVER_CERTIFICATE */, (const void *)test_ldap_verify_cb);
            ULONG rc = p_connect(ld, NULL);
            CHECK(rc == 0, "wldap32 server_cert_cb=TRUE connect failed: 0x%lx", (unsigned long)rc);
            CHECK(g_ldap_cb_calls == 1 && g_ldap_cb_got_cert == 1,
                  "wldap32 server_cert_cb accept calls=%ld got_cert=%ld", g_ldap_cb_calls, g_ldap_cb_got_cert);
            if (rc == 0) {
                struct { LONG tv_sec; LONG tv_usec; } tv = { 0, 80000 }; /* 80ms timeout */
                void *res = NULL;
                ULONG src = p_search_st(ld, "", 0, "(objectClass=*)", NULL, 0, &tv, &res);
                if (res) p_msgfree(res);
                CHECK(src == 0x55 /* LDAP_TIMEOUT */,
                      "wldap32 #5 expected LDAP_TIMEOUT on idle LDAPS, got 0x%lx", (unsigned long)src);
                /* Session must STILL be alive after timeout — next op succeeds! */
                Sleep(220);
                ULONG brc = p_bind(ld, "", "");
                CHECK(brc == 0, "wldap32 #5 LDAPS session torn down after timeout! bind=0x%lx", (unsigned long)brc);
            }
            p_unbind(ld);
        }

        /* (d) Disallowed store cert MUST be rejected EVEN with server_cert_cb=TRUE */
        HCERTSTORE dis = CertOpenSystemStoreW(0, L"Disallowed");
        PCCERT_CONTEXT dis_added = NULL;
        if (dis) CertAddCertificateContextToStore(dis, cert, CERT_STORE_ADD_REPLACE_EXISTING, &dis_added);
        g_ldap_cb_calls = 0; g_ldap_cb_accept = 1;
        ld = p_sslinit("127.0.0.1", port, 1);
        if (ld) {
            p_setopt(ld, 0x81, (const void *)test_ldap_verify_cb);
            ULONG rc = p_connect(ld, NULL);
            CHECK(rc != 0, "wldap32 Disallowed cert must be rejected, got 0x%lx", (unsigned long)rc);
            p_unbind(ld);
        }
        if (dis_added) CertDeleteCertificateFromStore(dis_added);
        if (dis) CertCloseStore(dis, 0);
    }

    /* #18: webservices HTTPS channel uses tt_tls_get_x509_store + Disallowed check (connects on WsWriteMessageEnd) */
    HMODULE hws = LoadLibraryA("webservices.dll");
    if (hws) {
        typedef HRESULT (WINAPI *fn_WsCreateChannel)(ULONG, ULONG, const void *, ULONG, const void *, void **, void *);
        typedef HRESULT (WINAPI *fn_WsOpenChannel)(void *, const void *, const void *, void *);
        typedef HRESULT (WINAPI *fn_WsCloseChannel)(void *, const void *, void *);
        typedef void (WINAPI *fn_WsFreeChannel)(void *);
        typedef HRESULT (WINAPI *fn_WsCreateMessageForChannel)(void *, const void *, ULONG, void **, void *);
        typedef HRESULT (WINAPI *fn_WsInitializeMessage)(void *, ULONG, void *, void *);
        typedef HRESULT (WINAPI *fn_WsWriteMessageStart)(void *, void *, const void *, void *);
        typedef HRESULT (WINAPI *fn_WsWriteMessageEnd)(void *, void *, const void *, void *);
        typedef void (WINAPI *fn_WsFreeMessage)(void *);
        fn_WsCreateChannel p_create = (fn_WsCreateChannel)GetProcAddress(hws, "WsCreateChannel");
        fn_WsOpenChannel p_open = (fn_WsOpenChannel)GetProcAddress(hws, "WsOpenChannel");
        fn_WsCloseChannel p_close = (fn_WsCloseChannel)GetProcAddress(hws, "WsCloseChannel");
        fn_WsFreeChannel p_free = (fn_WsFreeChannel)GetProcAddress(hws, "WsFreeChannel");
        fn_WsCreateMessageForChannel p_cm = (fn_WsCreateMessageForChannel)GetProcAddress(hws, "WsCreateMessageForChannel");
        fn_WsInitializeMessage p_im = (fn_WsInitializeMessage)GetProcAddress(hws, "WsInitializeMessage");
        fn_WsWriteMessageStart p_wms = (fn_WsWriteMessageStart)GetProcAddress(hws, "WsWriteMessageStart");
        fn_WsWriteMessageEnd p_wme = (fn_WsWriteMessageEnd)GetProcAddress(hws, "WsWriteMessageEnd");
        fn_WsFreeMessage p_fm = (fn_WsFreeMessage)GetProcAddress(hws, "WsFreeMessage");
        if (p_create && p_open && p_close && p_free && p_cm && p_im && p_wms && p_wme && p_fm) {
            typedef struct { ULONG length; WCHAR *chars; } WS_STRING_;
            typedef struct { WS_STRING_ url; void *headers; void *extensions; ULONG extensionCount; void *identity; } WS_ENDPOINT_ADDRESS_;
            WCHAR url[128];
            swprintf(url, 128, L"https://127.0.0.1:%u/", (unsigned)port);
            WS_ENDPOINT_ADDRESS_ addr;
            memset(&addr, 0, sizeof(addr));
            addr.url.chars = url;
            addr.url.length = (ULONG)wcslen(url);

            /* Helper sequence: open HTTPS channel and trigger TLS handshake via WsWriteMessageStart/End */
            for (int step = 0; step < 3; step++) {
                HCERTSTORE root = NULL, dis = NULL;
                PCCERT_CONTEXT root_added = NULL, dis_added = NULL;
                if (step >= 1) {
                    root = CertOpenSystemStoreW(0, L"ROOT");
                    if (root) CertAddCertificateContextToStore(root, cert, CERT_STORE_ADD_REPLACE_EXISTING, &root_added);
                }
                if (step == 2) {
                    dis = CertOpenSystemStoreW(0, L"Disallowed");
                    if (dis) CertAddCertificateContextToStore(dis, cert, CERT_STORE_ADD_REPLACE_EXISTING, &dis_added);
                }
                void *ch = NULL, *msg = NULL;
                static struct { ULONG type; void *properties; ULONG count; void *credential; } ssl = { 1 /* WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE */ };
                static void *bindings[] = { &ssl };
                static const struct { void *bindings; ULONG count; void *properties; ULONG property_count; } https = { bindings, 1 };   /* (without it Windows takes no https address) */
                HRESULT hr = p_create(8 /* WS_CHANNEL_TYPE_REQUEST */, 0 /* WS_HTTP_CHANNEL_BINDING */, NULL, 0, &https, &ch, NULL);
                CHECK(hr == S_OK && ch != NULL, "WsCreateChannel(step %d) failed: 0x%08lx", step, (unsigned long)hr);
                if (ch) {
                    hr = p_open(ch, &addr, NULL, NULL);
                    CHECK(hr == S_OK, "WsOpenChannel(step %d) failed: 0x%08lx", step, (unsigned long)hr);
                    if (hr == S_OK && p_cm(ch, NULL, 0, &msg, NULL) == S_OK && msg) {
                        p_im(msg, 0 /* WS_BLANK_MESSAGE */, NULL, NULL);
                        hr = p_wms(ch, msg, NULL, NULL);
                        if (hr == S_OK) hr = p_wme(ch, msg, NULL, NULL);
                        if (step == 0)
                            CHECK(hr == (HRESULT)0x800B0109L /* CERT_E_UNTRUSTEDROOT: Windows 11 26100, q1440.client.channel.https.SSL */,
                                  "webservices #18 untrusted expected 0x800B0109, got 0x%08lx", (unsigned long)hr);
                        else if (step == 1)
                            CHECK(hr == S_OK, "webservices #18 trusted ROOT expected S_OK, got 0x%08lx", (unsigned long)hr);
                        else
                            CHECK(hr == (HRESULT)0x803D000AL,
                                  "webservices #18 Disallowed expected 0x803D000A, got 0x%08lx", (unsigned long)hr);
                        p_fm(msg);
                    }
                    p_close(ch, NULL, NULL);
                    p_free(ch);
                }
                if (dis_added) CertDeleteCertificateFromStore(dis_added);
                if (dis) CertCloseStore(dis, 0);
                if (root_added) CertDeleteCertificateFromStore(root_added);
                if (root) CertCloseStore(root, 0);
            }
        }
    }

    InterlockedExchange(&srv.stop, 1);
    closesocket(ls);
    if (th) { WaitForSingleObject(th, 3000); CloseHandle(th); }
}

/* =========================================================================
 * #2: services NotifyServiceStatusChangeW snapshot callback & CloseServiceHandle drain
 * ========================================================================= */
static volatile LONG g_svc_cb_called = 0;
static void CALLBACK svc_notify_cb(void *p)
{
    (void)p;
    InterlockedIncrement(&g_svc_cb_called);
}

static void test_services_notify(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE);
    CHECK(scm != NULL, "OpenSCManagerW failed: %lu", GetLastError());
    if (!scm) return;

    /* Pick any built-in service (e.g. EventLog or LanmanWorkstation) */
    SC_HANDLE svc = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS);
    if (!svc) svc = OpenServiceW(scm, L"Winmgmt", SERVICE_QUERY_STATUS);
    if (!svc) svc = OpenServiceW(scm, L"RpcSs", SERVICE_QUERY_STATUS);
    CHECK(svc != NULL, "OpenServiceW builtin failed: %lu", GetLastError());
    if (svc) {
        /* Immediate fire + overwrite pfnNotifyCallback right after registration */
        SERVICE_NOTIFYW sn;
        memset(&sn, 0, sizeof(sn));
        sn.dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
        sn.pfnNotifyCallback = svc_notify_cb;
        g_svc_cb_called = 0;
        DWORD rc = NotifyServiceStatusChangeW(svc, 0x7Fu, &sn);
        CHECK(rc == ERROR_SUCCESS, "NotifyServiceStatusChangeW(1) failed: %lu", rc);
        sn.pfnNotifyCallback = (PFN_SC_NOTIFY_CALLBACK)(ULONG_PTR)0xDEAD; /* overwrite after queueing */
        SleepEx(50, TRUE);
        CHECK(g_svc_cb_called == 1, "svc_notify_cb expected 1, got %ld", g_svc_cb_called);

        /* Register async watch on a VirtualAlloc'd buffer, then immediately CloseServiceHandle + VirtualFree */
        for (int i = 0; i < 5; i++) {
            SC_HANDLE s2 = OpenServiceW(scm, L"EventLog", SERVICE_QUERY_STATUS);
            if (!s2) s2 = OpenServiceW(scm, L"RpcSs", SERVICE_QUERY_STATUS);
            if (!s2) break;
            SERVICE_NOTIFYW *buf = (SERVICE_NOTIFYW *)VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            memset(buf, 0, sizeof(*buf));
            buf->dwVersion = SERVICE_NOTIFY_STATUS_CHANGE;
            buf->pfnNotifyCallback = svc_notify_cb;
            /* First call fires immediately to record last_notify_state, second registers watcher */
            NotifyServiceStatusChangeW(s2, 0x7Fu, buf);
            SleepEx(0, TRUE);
            DWORD rc2 = NotifyServiceStatusChangeW(s2, 0x7Fu, buf);
            CHECK(rc2 == ERROR_SUCCESS, "NotifyServiceStatusChangeW(watch %d) failed: %lu", i, rc2);
            CloseServiceHandle(s2);
            VirtualFree(buf, 0, MEM_RELEASE);
            Sleep(15);
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

/* =========================================================================
 * #3 & #16: ndr FC_BOGUS_ARRAY of FC_RANGE + ndr_call clear_outs FC_RANGE
 * ========================================================================= */
static void *__RPC_USER test_ndr_alloc(size_t n) { return HeapAlloc(GetProcessHeap(), 0, n); }
static void __RPC_USER test_ndr_free(void *p) { HeapFree(GetProcessHeap(), 0, p); }

static void test_ndr_fc_range(void)
{
    HMODULE hrpc = LoadLibraryA("rpcrt4.dll");
    CHECK(hrpc != NULL, "LoadLibrary rpcrt4 failed");
    if (!hrpc) return;

    typedef unsigned char *(WINAPI *fn_NdrComplexArrayMarshall)(PMIDL_STUB_MESSAGE, unsigned char *, PFORMAT_STRING);
    typedef unsigned char *(WINAPI *fn_NdrComplexArrayUnmarshall)(PMIDL_STUB_MESSAGE, unsigned char **, PFORMAT_STRING, unsigned char);
    typedef unsigned long (WINAPI *fn_NdrComplexArrayMemorySize)(PMIDL_STUB_MESSAGE, PFORMAT_STRING);
    fn_NdrComplexArrayMarshall p_mar = (fn_NdrComplexArrayMarshall)GetProcAddress(hrpc, "NdrComplexArrayMarshall");
    fn_NdrComplexArrayUnmarshall p_unm = (fn_NdrComplexArrayUnmarshall)GetProcAddress(hrpc, "NdrComplexArrayUnmarshall");
    fn_NdrComplexArrayMemorySize p_msz = (fn_NdrComplexArrayMemorySize)GetProcAddress(hrpc, "NdrComplexArrayMemorySize");
    CHECK(p_mar && p_unm && p_msz, "NdrComplexArray* exports missing");
    if (!p_mar || !p_unm || !p_msz) return;

    /* Fixed FC_BOGUS_ARRAY[4] of FC_RANGE(FC_LONG, 0, 1000) */
    static const unsigned char fmt_fixed[] = {
        0x21,       /* FC_BOGUS_ARRAY */
        0x03,       /* align 4 */
        4, 0,       /* 4 elements */
        0xFF, 0xFF, 0xFF, 0xFF, /* no conformance */
        0xFF, 0xFF, 0xFF, 0xFF, /* no variance */
        0xB7, 0x08, /* FC_RANGE(FC_LONG) */
        0, 0, 0, 0,             /* min = 0 */
        0xE8, 0x03, 0x00, 0x00, /* max = 1000 */
        0x5B        /* FC_END */
    };

    MIDL_STUB_DESC desc;
    memset(&desc, 0, sizeof(desc));
    desc.pfnAllocate = test_ndr_alloc;
    desc.pfnFree = test_ndr_free;
    desc.pFormatTypes = fmt_fixed;

    unsigned char wire[128];
    memset(wire, 0xCC, sizeof(wire));
    LONG src[4] = { 11, 22, 33, 44 };

    MIDL_STUB_MESSAGE msg;
    memset(&msg, 0, sizeof(msg));
    msg.StubDesc = &desc;
    msg.pfnAllocate = test_ndr_alloc;
    msg.pfnFree = test_ndr_free;
    msg.Buffer = wire;
    msg.BufferStart = wire;
    msg.BufferEnd = wire + sizeof(wire);

    p_mar(&msg, (unsigned char *)src, fmt_fixed);
    CHECK((size_t)(msg.Buffer - wire) == 16, "FC_BOGUS_ARRAY(FC_RANGE) marshal len=%zu", (size_t)(msg.Buffer - wire));
    LONG wv[4];
    memcpy(wv, wire, 16);
    CHECK(wv[0] == 11 && wv[1] == 22 && wv[2] == 33 && wv[3] == 44,
          "FC_BOGUS_ARRAY(FC_RANGE) wire values={%ld,%ld,%ld,%ld}", wv[0], wv[1], wv[2], wv[3]);

    /* MemorySize + Unmarshall with must_alloc=1 */
    memset(&msg, 0, sizeof(msg));
    msg.StubDesc = &desc;
    msg.pfnAllocate = test_ndr_alloc;
    msg.pfnFree = test_ndr_free;
    msg.Buffer = wire;
    msg.BufferStart = wire;
    msg.BufferEnd = wire + 16;
    unsigned long msz = p_msz(&msg, fmt_fixed);
    CHECK(msz == 16, "FC_BOGUS_ARRAY(FC_RANGE) memsize=%lu expected 16", msz);

    memset(&msg, 0, sizeof(msg));
    msg.StubDesc = &desc;
    msg.pfnAllocate = test_ndr_alloc;
    msg.pfnFree = test_ndr_free;
    msg.Buffer = wire;
    msg.BufferStart = wire;
    msg.BufferEnd = wire + 16;
    unsigned char *dst = NULL;
    p_unm(&msg, &dst, fmt_fixed, 1);
    CHECK(dst != NULL, "FC_BOGUS_ARRAY(FC_RANGE) unmarshal alloc NULL");
    if (dst) {
        LONG dv[4];
        memcpy(dv, dst, 16);
        CHECK(dv[0] == 11 && dv[1] == 22 && dv[2] == 33 && dv[3] == 44,
              "FC_BOGUS_ARRAY(FC_RANGE) unmarshal={%ld,%ld,%ld,%ld}", dv[0], dv[1], dv[2], dv[3]);
        test_ndr_free(dst);
    }

    /* #16: NdrClientCall2 clear_outs zeros [out] FC_RANGE parameter on call failure */
    typedef CLIENT_CALL_RETURN (__cdecl *fn_NdrClientCall2)(PMIDL_STUB_DESC, PFORMAT_STRING, ...);
    fn_NdrClientCall2 p_call2 = (fn_NdrClientCall2)GetProcAddress(hrpc, "NdrClientCall2");
    if (p_call2) {
        /* Explicit primitive handle + [out, simpleref] FC_RANGE(FC_LONG, 0, 100) */
        static const unsigned char types_empty[4] = { 0 };
        static const COMM_FAULT_OFFSETS cf_off = { -2, -2 };
        static const unsigned char proc_fmt[] = {
            0x00,       /* explicit handle */
            0x20,       /* Oi_flags: OI_COMM_FAULT (no OI_RPCFLAGS) */
            0, 0,       /* proc_num = 0 */
            (unsigned char)(2 * sizeof(void *)), 0, /* stack size: 2 pointer args */
            /* explicit handle desc: FC_BIND_PRIMITIVE(0x32), flags=0, stack_off=0 */
            0x32, 0x00, 0x00, 0x00,
            0, 0,       /* client buf size */
            8, 0,       /* server buf size */
            0x00,       /* Oi2 flags */
            1,          /* number of params = 1 */
            /* param 0: attr = P_OUT(0x10) | P_BASE(0x40) | P_SIMPLEREF(0x100) = 0x0150, off = sizeof(void*), fc = FC_RANGE(0xB7), base = FC_LONG(0x08) */
            0x50, 0x01,
            (unsigned char)sizeof(void *), 0x00,
            0xB7, 0x08
        };
        RPC_CLIENT_INTERFACE cif;
        memset(&cif, 0, sizeof(cif));
        cif.Length = sizeof(cif);
        cif.InterfaceId.SyntaxGUID.Data1 = 0x13751375u;
        cif.InterfaceId.SyntaxVersion.MajorVersion = 1;
        MIDL_STUB_DESC cdesc;
        memset(&cdesc, 0, sizeof(cdesc));
        cdesc.RpcInterfaceInformation = &cif;
        cdesc.pfnAllocate = test_ndr_alloc;
        cdesc.pfnFree = test_ndr_free;
        cdesc.pFormatTypes = types_empty;
        cdesc.CommFaultOffsets = &cf_off;

        /* Create a valid binding to a nonexistent endpoint so client_call fails and runs clear_outs */
        RPC_BINDING_HANDLE bh = NULL;
        RPC_STATUS rs = RpcBindingFromStringBindingA((RPC_CSTR)"ncalrpc:[w1375_no_such_ep]", &bh);
        if (rs == RPC_S_OK && bh) {
            LONG out_val = (LONG)0x12345678;
#ifdef _WIN64
            CLIENT_CALL_RETURN ret = p_call2(&cdesc, proc_fmt, bh, &out_val);
#else
            void *args_frame[2] = { bh, &out_val };
            CLIENT_CALL_RETURN ret = p_call2(&cdesc, proc_fmt, args_frame);
#endif
            CHECK(ret.Simple != 0, "NdrClientCall2 expected failure on nonexistent ep");
            CHECK(out_val == 0, "ndr_call #16 clear_outs did not zero [out] FC_RANGE: got 0x%lx", (unsigned long)out_val);
            RpcBindingFree(&bh);
        }
    }
}

/* =========================================================================
 * #4 & #14: schannel AcceptSecurityContext(newctx==NULL) + SecBufferDesc TOCTOU/bad ptr
 * ========================================================================= */
static void test_schannel(PCCERT_CONTEXT cert)
{
    SCHANNEL_CRED sc;
    memset(&sc, 0, sizeof(sc));
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &cert;
    sc.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    CredHandle scred, ccred;
    TimeStamp ts;
    SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &scred, &ts);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW(INBOUND) failed: 0x%08lx", (unsigned long)st);

    SCHANNEL_CRED cc;
    memset(&cc, 0, sizeof(cc));
    cc.dwVersion = SCHANNEL_CRED_VERSION;
    cc.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION;
    st = AcquireCredentialsHandleW(NULL, (LPWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc, NULL, NULL, &ccred, &ts);
    CHECK(st == SEC_E_OK, "AcquireCredentialsHandleW(OUTBOUND) failed: 0x%08lx", (unsigned long)st);

    /* Generate ClientHello */
    BYTE cbuf[16384], sbuf[16384];
    SecBuffer cob[1] = { { sizeof(cbuf), SECBUFFER_TOKEN, cbuf } };
    SecBufferDesc cobd = { SECBUFFER_VERSION, 1, cob };
    CtxtHandle cctx, sctx;
    ULONG attr = 0;
    st = InitializeSecurityContextW(&ccred, NULL, (SEC_WCHAR *)L"localhost", 0, 0, SECURITY_NATIVE_DREP, NULL, 0, &cctx, &cobd, &attr, &ts);
    CHECK(st == SEC_I_CONTINUE_NEEDED && cob[0].cbBuffer > 0, "ISC(1) failed: 0x%08lx", (unsigned long)st);

    /* #14: AcceptSecurityContext with is_new && newctx == NULL MUST return SEC_E_INVALID_HANDLE */
    SecBuffer sib[2] = { { cob[0].cbBuffer, SECBUFFER_TOKEN, cbuf }, { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc sibd = { SECBUFFER_VERSION, 2, sib };
    SecBuffer sob[1] = { { sizeof(sbuf), SECBUFFER_TOKEN, sbuf } };
    SecBufferDesc sobd = { SECBUFFER_VERSION, 1, sob };
    SECURITY_STATUS asc_null = AcceptSecurityContext(&scred, NULL, &sibd, 0, SECURITY_NATIVE_DREP, NULL, &sobd, &attr, &ts);
    CHECK(asc_null == SEC_E_INVALID_HANDLE,
          "schannel #14 AcceptSecurityContext(newctx==NULL) expected SEC_E_INVALID_HANDLE, got 0x%08lx", (unsigned long)asc_null);

    /* Complete in-memory handshake */
    int c_done = 0, s_done = 0, s_started = 0;
    DWORD c2s_len = cob[0].cbBuffer, s2c_len = 0;
    for (int iter = 0; iter < 12 && (!c_done || !s_done); iter++) {
        if (!s_done && c2s_len > 0) {
            SecBuffer ib[2] = { { c2s_len, SECBUFFER_TOKEN, cbuf }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc ibd = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob[1] = { { sizeof(sbuf), SECBUFFER_TOKEN, sbuf } };
            SecBufferDesc obd = { SECBUFFER_VERSION, 1, ob };
            st = AcceptSecurityContext(&scred, s_started ? &sctx : NULL, &ibd, 0, SECURITY_NATIVE_DREP, &sctx, &obd, &attr, &ts);
            s_started = 1;
            s2c_len = ob[0].cbBuffer;
            c2s_len = 0;
            if (st == SEC_E_OK) s_done = 1;
            else CHECK(st == SEC_I_CONTINUE_NEEDED, "ASC iter %d failed: 0x%08lx", iter, (unsigned long)st);
        }
        if (!c_done && s2c_len > 0) {
            SecBuffer ib[2] = { { s2c_len, SECBUFFER_TOKEN, sbuf }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBufferDesc ibd = { SECBUFFER_VERSION, 2, ib };
            SecBuffer ob[1] = { { sizeof(cbuf), SECBUFFER_TOKEN, cbuf } };
            SecBufferDesc obd = { SECBUFFER_VERSION, 1, ob };
            st = InitializeSecurityContextW(&ccred, &cctx, (SEC_WCHAR *)L"localhost", 0, 0, SECURITY_NATIVE_DREP, &ibd, 0, &cctx, &obd, &attr, &ts);
            c2s_len = ob[0].cbBuffer;
            s2c_len = 0;
            if (st == SEC_E_OK) c_done = 1;
            else CHECK(st == SEC_I_CONTINUE_NEEDED, "ISC iter %d failed: 0x%08lx", iter, (unsigned long)st);
        }
    }
    CHECK(c_done && s_done, "in-memory schannel handshake failed");

    if (c_done && s_done) {
        /* #4: EncryptMessage / DecryptMessage valid round-trip + bad/RO pointer checks */
        SecPkgContext_StreamSizes sz;
        memset(&sz, 0, sizeof(sz));
        QueryContextAttributes(&cctx, SECPKG_ATTR_STREAM_SIZES, &sz);

        BYTE msg_buf[256];
        const char *hello = "wave1375-tls-payload";
        DWORD hlen = (DWORD)strlen(hello);
        memcpy(msg_buf + sz.cbHeader, hello, hlen);
        SecBuffer eb[4] = {
            { sz.cbHeader, SECBUFFER_STREAM_HEADER, msg_buf },
            { hlen, SECBUFFER_DATA, msg_buf + sz.cbHeader },
            { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, msg_buf + sz.cbHeader + hlen },
            { 0, SECBUFFER_EMPTY, NULL }
        };
        SecBufferDesc ebd = { SECBUFFER_VERSION, 4, eb };
        st = EncryptMessage(&cctx, 0, &ebd, 0);
        CHECK(st == SEC_E_OK, "EncryptMessage failed: 0x%08lx", (unsigned long)st);
        if (st == SEC_E_OK) {
            DWORD tot = eb[0].cbBuffer + eb[1].cbBuffer + eb[2].cbBuffer;
            SecBuffer db[4] = {
                { tot, SECBUFFER_DATA, msg_buf },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL },
                { 0, SECBUFFER_EMPTY, NULL }
            };
            SecBufferDesc dbd = { SECBUFFER_VERSION, 4, db };
            st = DecryptMessage(&sctx, &dbd, 0, NULL);
            CHECK(st == SEC_E_OK && db[1].cbBuffer == hlen && memcmp(db[1].pvBuffer, hello, hlen) == 0,
                  "DecryptMessage round-trip failed: 0x%08lx len=%lu", (unsigned long)st, db[1].cbBuffer);
        }

        /* A read-only array without the buffers of a message: SEC_E_INVALID_TOKEN; a read-only header raises (Win11 26100, sweep142 q1440.sspi_msg_tls12.EncryptMessage.header.readonly) */
        SecBufferDesc bad_d = { SECBUFFER_VERSION, 4, (SecBuffer *)g_ro_page };
        CHECK(EncryptMessage(&cctx, 0, &bad_d, 0) == SEC_E_INVALID_TOKEN, "EncryptMessage RO pBuffers");
        CHECK(DecryptMessage(&sctx, &bad_d, 0, NULL) == SEC_E_INVALID_TOKEN, "DecryptMessage RO pBuffers");
        SecBuffer eb_ro[3] = {
            { sz.cbHeader, SECBUFFER_STREAM_HEADER, g_ro_page },
            { 4, SECBUFFER_DATA, msg_buf },
            { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, msg_buf + 64 }
        };
        SecBufferDesc ebd_ro = { SECBUFFER_VERSION, 3, eb_ro };
        CHECK(RAISES_AV(EncryptMessage(&cctx, 0, &ebd_ro, 0)), "EncryptMessage RO header pvBuffer");
        DeleteSecurityContext(&sctx);
    }
    DeleteSecurityContext(&cctx);
    FreeCredentialsHandle(&scred);
    FreeCredentialsHandle(&ccred);
}

/* =========================================================================
 * #6: dnsapi DnsRecordCompare / DnsRecordSetCompare Win11 26100 parity & bad-ptr guards
 * (Win11 always interprets records as DNS_RECORDW regardless of Flags.S.CharSet)
 * ========================================================================= */
static void test_dnsapi_charset(void)
{
    DNS_RECORDW rw;
    memset(&rw, 0, sizeof(rw));
    rw.pName = (LPWSTR)L"Example.COM";
    rw.wType = DNS_TYPE_TEXT;
    rw.wDataLength = sizeof(DNS_TXT_DATAW);
    rw.Flags.DW = (1u << 3) | 1u; /* Section=Answer(1), CharSet=Unicode(1) */
    rw.Data.TXT.dwStringCount = 1;
    rw.Data.TXT.pStringArray[0] = (LPWSTR)L"hello-dns";

    DNS_RECORDW ra = rw;
    ra.pName = (LPWSTR)L"example.com";
    ra.Flags.DW = (3u << 3) | 1u; /* CharSet=Ansi(3) on Unicode record (Win11 dnsapi:record parity) */

    DNS_RECORDW ru = rw;
    ru.pName = (LPWSTR)L"EXAMPLE.COM.";
    ru.Flags.DW = (2u << 3) | 1u; /* CharSet=Utf8(2) */

    CHECK(DnsRecordCompare((PDNS_RECORD)&rw, (PDNS_RECORD)&ra) == TRUE,
          "dnsapi #6 Unicode record with CharSet=Ansi should compare equal on Win11");
    CHECK(DnsRecordCompare((PDNS_RECORD)&ra, (PDNS_RECORD)&ru) == TRUE,
          "dnsapi #6 Unicode record with CharSet=Utf8 should compare equal on Win11");
    CHECK(DnsRecordCompare((PDNS_RECORD)g_bad_ptr, (PDNS_RECORD)&rw) == FALSE,
          "dnsapi #6 bad pointer should return FALSE");
    CHECK(DnsRecordSetCompare((PDNS_RECORD)g_bad_ptr, NULL, NULL, NULL) == FALSE,
          "dnsapi #6 DnsRecordSetCompare bad s1 should return FALSE");
    CHECK(DnsRecordSetCompare(NULL, (PDNS_RECORD)g_bad_ptr, NULL, NULL) == FALSE,
          "dnsapi #6 DnsRecordSetCompare bad s2 should return FALSE");
    CHECK(DnsRecordSetCompare((PDNS_RECORD)&rw, (PDNS_RECORD)&ra, (PDNS_RECORD *)g_ro_page, NULL) == FALSE,
          "dnsapi #6 RO diff1 should return FALSE");

    DNS_RECORDW rw_diff = rw;
    rw_diff.Data.TXT.pStringArray[0] = (LPWSTR)L"other-val";
    PDNS_RECORD d1 = NULL, d2 = NULL;
    BOOL eq = DnsRecordSetCompare((PDNS_RECORD)&ra, (PDNS_RECORD)&rw_diff, &d1, &d2);
    CHECK(eq == FALSE && d1 != NULL && d2 != NULL,
          "dnsapi #6 DnsRecordSetCompare diff failed (eq=%d d1=%p d2=%p)", eq, d1, d2);
    if (d1) {
        CHECK(wcscmp((const WCHAR *)d1->pName, L"example.com") == 0,
              "dnsapi #6 diff copy name corrupted");
        DnsRecordListFree(d1, DnsFreeRecordList);
    }
    if (d2) DnsRecordListFree(d2, DnsFreeRecordList);
}

/* =========================================================================
 * #7, #8, #17d: WSASendDisconnect/WSARecvDisconnect, DisconnectEx drain, WSAAddressToString probes
 * ========================================================================= */
static void make_tcp_pair(SOCKET *c_out, SOCKET *s_out)
{
    WORD port = 0;
    SOCKET ls = make_loopback_listener(&port);
    SOCKET c = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = htons(port);
    connect(c, (struct sockaddr *)&sa, sizeof(sa));
    SOCKET s = accept(ls, NULL, NULL);
    closesocket(ls);
    *c_out = c;
    *s_out = s;
}

static void test_winsock_fixes(void)
{
    /* #7: WSARecvDisconnect / WSASendDisconnect */
    SOCKET c = INVALID_SOCKET, s = INVALID_SOCKET;
    make_tcp_pair(&c, &s);
    CHECK(c != INVALID_SOCKET && s != INVALID_SOCKET, "make_tcp_pair(1) failed");
    if (c != INVALID_SOCKET && s != INVALID_SOCKET) {
        CHECK(WSARecvDisconnect(c, (LPWSABUF)g_ro_page) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "ws2_32 #7 WSARecvDisconnect RO buf expected WSAEFAULT, got %d", WSAGetLastError());
        WSABUF dbuf = { 77, NULL };
        CHECK(WSARecvDisconnect(c, &dbuf) == 0 && dbuf.len == 0,
              "ws2_32 #7 WSARecvDisconnect failed: %d len=%lu", WSAGetLastError(), dbuf.len);
        /* getpeername still works after SD_RECEIVE (tt_shutdown parity) */
        struct sockaddr_in peer;
        int plen = sizeof(peer);
        CHECK(getpeername(c, (struct sockaddr *)&peer, &plen) == 0,
              "ws2_32 #7 getpeername broken after WSARecvDisconnect: %d", WSAGetLastError());
        char tmp[8];
        CHECK(recv(c, tmp, sizeof(tmp), 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN,
              "ws2_32 #7 recv after WSARecvDisconnect expected WSAESHUTDOWN, got %d", WSAGetLastError());

        CHECK(WSASendDisconnect(c, NULL) == 0, "ws2_32 #7 WSASendDisconnect failed: %d", WSAGetLastError());
        CHECK(send(c, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAESHUTDOWN,
              "ws2_32 #7 send after WSASendDisconnect expected WSAESHUTDOWN, got %d", WSAGetLastError());
        CHECK(recv(s, tmp, sizeof(tmp), 0) == 0, "ws2_32 #7 peer expected EOF after WSASendDisconnect");
        closesocket(c);
        closesocket(s);
    }

    /* #8: DisconnectEx drains queued overlapped WSASend before SHUT_WR + TF_REUSE_SOCKET */
    make_tcp_pair(&c, &s);
    if (c != INVALID_SOCKET && s != INVALID_SOCKET) {
        GUID guid_dis = WSAID_DISCONNECTEX;
        LPFN_DISCONNECTEX pDisconnectEx = NULL;
        DWORD br = 0;
        WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, &guid_dis, sizeof(guid_dis),
                 &pDisconnectEx, sizeof(pDisconnectEx), &br, NULL, NULL);
        CHECK(pDisconnectEx != NULL, "Get DisconnectEx failed");
        if (pDisconnectEx) {
            int small_buf = 4096;
            setsockopt(c, SOL_SOCKET, SO_SNDBUF, (const char *)&small_buf, sizeof(small_buf));
            setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&small_buf, sizeof(small_buf));

            /* Queue a large overlapped WSASend (512 KiB) so wq/snd_buf is non-empty */
            const DWORD total_sz = 512 * 1024;
            BYTE *big = (BYTE *)malloc(total_sz);
            for (DWORD i = 0; i < total_sz; i++) big[i] = (BYTE)((i * 31u + 7u) & 0xFFu);
            WSABUF wb = { total_sz, (char *)big };
            WSAOVERLAPPED sov, dov;
            memset(&sov, 0, sizeof(sov));
            memset(&dov, 0, sizeof(dov));
            sov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            dov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
            DWORD sent = 0;
            int sr = WSASend(c, &wb, 1, &sent, 0, &sov, NULL);
            CHECK(sr == 0 || WSAGetLastError() == WSA_IO_PENDING, "WSASend big failed: %d", WSAGetLastError());

            BOOL dr = pDisconnectEx(c, &dov, TF_REUSE_SOCKET, 0);
            CHECK(dr || WSAGetLastError() == WSA_IO_PENDING, "DisconnectEx failed: %d", WSAGetLastError());

            /* Drain peer until EOF and verify every single byte arrived in order */
            DWORD got = 0;
            int mismatch = 0;
            BYTE rbuf[16384];
            for (;;) {
                int n = recv(s, (char *)rbuf, sizeof(rbuf), 0);
                if (n <= 0) break;
                for (int i = 0; i < n; i++) {
                    if (got + (DWORD)i < total_sz && rbuf[i] != big[got + (DWORD)i]) mismatch = 1;
                }
                got += (DWORD)n;
            }
            CHECK(got == total_sz && !mismatch,
                  "ws2_32_ext #8 DisconnectEx truncated buffered send: got=%lu expected=%lu mismatch=%d",
                  got, total_sz, mismatch);
            DWORD tr = 0, fl = 0;
            CHECK(WSAGetOverlappedResult(c, &dov, &tr, TRUE, &fl) == TRUE,
                  "ws2_32_ext #8 DisconnectEx overlapped completion failed: %d", WSAGetLastError());
            CloseHandle(sov.hEvent);
            CloseHandle(dov.hEvent);
            free(big);
        }
        closesocket(c);
        closesocket(s);
    }

    /* #17d: WSAAddressToStringA/W probes outlen & out with user_writable */
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    DWORD len = 64;
    CHECK(WSAAddressToStringA((LPSOCKADDR)&sa, sizeof(sa), NULL, (LPSTR)g_ro_page, &len) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "WSAAddressToStringA RO out expected WSAEFAULT");
    CHECK(WSAAddressToStringA((LPSOCKADDR)&sa, sizeof(sa), NULL, (LPSTR)g_bad_ptr, (LPDWORD)g_ro_page) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "WSAAddressToStringA RO outlen expected WSAEFAULT");
    len = 64;
    CHECK(WSAAddressToStringW((LPSOCKADDR)&sa, sizeof(sa), NULL, (LPWSTR)g_ro_page, &len) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "WSAAddressToStringW RO out expected WSAEFAULT");
    CHECK(WSAAddressToStringW((LPSOCKADDR)&sa, sizeof(sa), NULL, (LPWSTR)g_bad_ptr, (LPDWORD)g_ro_page) == SOCKET_ERROR &&
          WSAGetLastError() == WSAEFAULT, "WSAAddressToStringW RO outlen expected WSAEFAULT");
}

/* =========================================================================
 * #9 & #17a: websocket close handshake with ALL_ACTION_QUEUE + bad-pointer lock safety
 * ========================================================================= */
static void test_websocket(void)
{
    HMODULE hws = LoadLibraryA("websocket.dll");
    CHECK(hws != NULL, "LoadLibrary websocket.dll failed");
    if (!hws) return;

    typedef struct { char *pcName; ULONG ulNameLength; char *pcValue; ULONG ulValueLength; } WS_HDR_;
    typedef union {
        struct { BYTE *pbBuffer; ULONG ulBufferLength; } Data;
        struct { BYTE *pbReason; ULONG ulReasonLength; USHORT usStatus; } CloseStatus;
    } WS_BUF_;

    typedef HRESULT (WINAPI *fn_CreateClient)(const void *, ULONG, void **);
    typedef HRESULT (WINAPI *fn_CreateServer)(const void *, ULONG, void **);
    typedef void    (WINAPI *fn_Delete)(void *);
    typedef HRESULT (WINAPI *fn_BeginClient)(void *, const char **, ULONG, const char **, ULONG, const WS_HDR_ *, ULONG, WS_HDR_ **, ULONG *);
    typedef HRESULT (WINAPI *fn_EndClient)(void *, const WS_HDR_ *, ULONG, ULONG *, ULONG *, ULONG *);
    typedef HRESULT (WINAPI *fn_BeginServer)(void *, const char *, const char **, ULONG, const WS_HDR_ *, ULONG, WS_HDR_ **, ULONG *);
    typedef HRESULT (WINAPI *fn_EndServer)(void *);
    typedef HRESULT (WINAPI *fn_Send)(void *, int, WS_BUF_ *, void *);
    typedef HRESULT (WINAPI *fn_Receive)(void *, WS_BUF_ *, void *);
    typedef HRESULT (WINAPI *fn_GetAction)(void *, int, WS_BUF_ *, ULONG *, int *, int *, void **, void **);
    typedef void    (WINAPI *fn_Complete)(void *, void *, ULONG);
    typedef HRESULT (WINAPI *fn_GetGlobal)(int, void *, ULONG *);

    fn_CreateClient p_cc = (fn_CreateClient)GetProcAddress(hws, "WebSocketCreateClientHandle");
    fn_CreateServer p_cs = (fn_CreateServer)GetProcAddress(hws, "WebSocketCreateServerHandle");
    fn_Delete p_del = (fn_Delete)GetProcAddress(hws, "WebSocketDeleteHandle");
    fn_BeginClient p_bc = (fn_BeginClient)GetProcAddress(hws, "WebSocketBeginClientHandshake");
    fn_EndClient p_ec = (fn_EndClient)GetProcAddress(hws, "WebSocketEndClientHandshake");
    fn_BeginServer p_bs = (fn_BeginServer)GetProcAddress(hws, "WebSocketBeginServerHandshake");
    fn_EndServer p_es = (fn_EndServer)GetProcAddress(hws, "WebSocketEndServerHandshake");
    fn_Send p_send = (fn_Send)GetProcAddress(hws, "WebSocketSend");
    fn_Receive p_recv = (fn_Receive)GetProcAddress(hws, "WebSocketReceive");
    fn_GetAction p_ga = (fn_GetAction)GetProcAddress(hws, "WebSocketGetAction");
    fn_Complete p_ca = (fn_Complete)GetProcAddress(hws, "WebSocketCompleteAction");
    fn_GetGlobal p_gg = (fn_GetGlobal)GetProcAddress(hws, "WebSocketGetGlobalProperty");
    CHECK(p_cc && p_cs && p_del && p_bc && p_ec && p_bs && p_es && p_send && p_recv && p_ga && p_ca && p_gg,
          "websocket exports missing");
    if (!p_cc || !p_cs) return;

    /* #17a: Bad/RO pointers must fail with E_INVALIDARG and NEVER leak h->mu */
    ULONG gsz = 4;
    CHECK(p_gg(1, g_ro_page, &gsz) == E_INVALIDARG, "WebSocketGetGlobalProperty RO pvValue");
    CHECK(p_gg(1, &gsz, (ULONG *)g_ro_page) == E_INVALIDARG, "WebSocketGetGlobalProperty RO pulSize");

    void *cli = NULL, *srv = NULL;
    CHECK(p_cc(NULL, 0, &cli) == S_OK && p_cs(NULL, 0, &srv) == S_OK, "WebSocketCreate handles");
    WS_HDR_ *add_hdrs = NULL;
    ULONG add_cnt = 0;
    CHECK(p_bc(cli, (const char **)g_bad_ptr, 1, NULL, 0, NULL, 0, &add_hdrs, &add_cnt) == E_INVALIDARG,
          "websocket #17a BeginClient bad subprotocols");
    /* Handle must still be usable (not deadlocked!) */
    CHECK(p_bc(cli, NULL, 0, NULL, 0, NULL, 0, &add_hdrs, &add_cnt) == S_OK, "BeginClient valid after bad call");

    /* Build server request headers (Host + client headers) */
    WS_HDR_ req_hdrs[16];
    req_hdrs[0].pcName = (char *)"Host"; req_hdrs[0].ulNameLength = 4;
    req_hdrs[0].pcValue = (char *)"localhost"; req_hdrs[0].ulValueLength = 9;
    for (ULONG i = 0; i < add_cnt && i < 15; i++) req_hdrs[i + 1] = add_hdrs[i];
    WS_HDR_ *resp_hdrs = NULL;
    ULONG resp_cnt = 0;
    CHECK(p_bs(srv, NULL, NULL, 0, req_hdrs, add_cnt + 1, &resp_hdrs, &resp_cnt) == S_OK, "BeginServer");
    CHECK(p_ec(cli, (const WS_HDR_ *)g_bad_ptr, 1, NULL, NULL, NULL) == E_INVALIDARG, "EndClient bad ptr");
    CHECK(p_ec(cli, resp_hdrs, resp_cnt, NULL, NULL, NULL) == S_OK, "EndClient valid");
    CHECK(p_es(srv) == S_OK, "EndServer");

    /* Bad pointers on open handle: Send, Receive, GetAction must fail cleanly without leaking h->mu */
    CHECK(p_send(cli, 0x80000000 /* UTF8_MSG */, (WS_BUF_ *)g_bad_ptr, NULL) == E_INVALIDARG, "Send bad ptr");
    CHECK(p_recv(cli, (WS_BUF_ *)g_bad_ptr, NULL) == E_INVALIDARG, "Receive bad ptr");
    int act = 0, bt = 0;
    void *act_ctx = NULL;
    ULONG cnt = 2;
    CHECK(p_ga(cli, 3 /* ALL */, (WS_BUF_ *)g_ro_page, &cnt, &act, &bt, NULL, &act_ctx) == E_INVALIDARG,
          "GetAction RO buffers");

    /* #9: Close handshake with WEB_SOCKET_ALL_ACTION_QUEUE (3):
     * Queue TWO receives on client, deliver server CLOSE frame to first receive,
     * then queue client CLOSE send and call GetAction(WEB_SOCKET_ALL_ACTION_QUEUE).
     * Previously emit_recv_action zeroed *buf_count=0 when rx_close_delivered && !recv_queue.empty(),
     * making emit_send_action spuriously fail with WS_E_INSUFFICIENT_BUFFER (0x8007007A)! */
    CHECK(p_recv(cli, NULL, NULL) == S_OK, "Recv 1");
    CHECK(p_recv(cli, NULL, NULL) == S_OK, "Recv 2");
    WS_BUF_ bufs[2];
    cnt = 2; act = 0; act_ctx = NULL;
    CHECK(p_ga(cli, 2 /* RECEIVE */, bufs, &cnt, &act, &bt, NULL, &act_ctx) == S_OK && act == 3 /* RECEIVE_FROM_NETWORK */,
          "GetAction recv net");
    /* Inject unmasked server CLOSE frame (0x88, 0x02, 0x03, 0xE8 -> status 1000) */
    BYTE close_wire[4] = { 0x88, 0x02, 0x03, 0xE8 };
    memcpy(bufs[0].Data.pbBuffer, close_wire, 4);
    p_ca(cli, act_ctx, 4);
    cnt = 2; act = 0; act_ctx = NULL;
    CHECK(p_ga(cli, 2, bufs, &cnt, &act, &bt, NULL, &act_ctx) == S_OK && act == 4 /* INDICATE_RECEIVE_COMPLETE */,
          "GetAction indicate close");
    p_ca(cli, act_ctx, 0);
    /* Now rx_close_delivered==true AND recv_queue STILL has Recv 2! Queue client CLOSE send: */
    CHECK(p_send(cli, 0x80000004 /* CLOSE */, NULL, NULL) == S_OK, "Send close");
    cnt = 2; act = 0; act_ctx = NULL;
    HRESULT ghr = p_ga(cli, 3 /* WEB_SOCKET_ALL_ACTION_QUEUE */, bufs, &cnt, &act, &bt, NULL, &act_ctx);
    CHECK(ghr == S_OK && act == 1 /* SEND_TO_NETWORK */,
          "websocket #9 ALL_ACTION_QUEUE during close failed: hr=0x%08lx act=%d", (unsigned long)ghr, act);

    p_del(cli);
    p_del(srv);
}

/* =========================================================================
 * #10, #11, #12, #13, #15, #17b, #17c: Crypto, CryptNet, CryptDlg, WinTrust, RPC, IPHlpApi, WinINet/WinHTTP
 * ========================================================================= */
static void test_crypto_rpc_icmp_http(PCCERT_CONTEXT cert)
{
    /* #10: CertVerifyCertificateChainPolicy + CertVerifyRevocation pointer probing */
    CERT_CHAIN_PARA cp;
    memset(&cp, 0, sizeof(cp));
    cp.cbSize = sizeof(cp);
    PCCERT_CHAIN_CONTEXT chain = NULL;
    CHECK(CertGetCertificateChain(NULL, cert, NULL, NULL, &cp, 0, NULL, &chain) && chain != NULL,
          "CertGetCertificateChain failed");
    if (chain) {
        CERT_CHAIN_POLICY_PARA pp;
        memset(&pp, 0, sizeof(pp));
        pp.cbSize = sizeof(pp);
        CERT_CHAIN_POLICY_STATUS ps;
        memset(&ps, 0, sizeof(ps));
        ps.cbSize = sizeof(ps);

        CHECK(!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, chain, (PCERT_CHAIN_POLICY_PARA)g_bad_ptr, &ps),
              "crypt_chain #10 bad para");
        CHECK(!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, chain, &pp, (PCERT_CHAIN_POLICY_STATUS)g_ro_page),
              "crypt_chain #10 RO status");

        pp.pvExtraPolicyPara = g_bad_ptr;
        CHECK(!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pp, &ps),
              "crypt_chain #10 bad SSL_EXTRA");

        SSL_EXTRA_CERT_CHAIN_POLICY_PARA sxl;
        memset(&sxl, 0, sizeof(sxl));
        sxl.cbSize = sizeof(sxl);
        sxl.dwAuthType = AUTHTYPE_SERVER;
        sxl.fdwChecks = 0x100 /* SECURITY_FLAG_IGNORE_UNKNOWN_CA */;
        sxl.pwszServerName = (LPWSTR)g_bad_ptr;
        pp.pvExtraPolicyPara = &sxl;
        CHECK(!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, chain, &pp, &ps),
              "crypt_chain #10 bad SSL_EXTRA.pwszServerName");

        pp.pvExtraPolicyPara = NULL;
        ps.pvExtraPolicyStatus = g_ro_page;
        CHECK(!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_EV, chain, &pp, &ps),
              "crypt_chain #10 RO EV_STATUS");

        CertFreeCertificateChain(chain);
    }

    /* CertVerifyRevocation probing + overflow */
    CERT_REVOCATION_STATUS rs;
    memset(&rs, 0, sizeof(rs));
    rs.cbSize = sizeof(rs);
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (PVOID *)g_bad_ptr, 0, NULL, &rs),
          "crypt_chain #10 CertVerifyRevocation bad contexts");
    PVOID ctx_arr[1] = { (PVOID)cert };
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctx_arr, 0, NULL, (PCERT_REVOCATION_STATUS)g_ro_page),
          "crypt_chain #10 CertVerifyRevocation RO status");
    CERT_REVOCATION_PARA rp;
    memset(&rp, 0, sizeof(rp));
    rp.cbSize = sizeof(rp);
    rp.cCertStore = 0x40000001u;
    rp.rgCertStore = (HCERTSTORE *)g_bad_ptr;
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, ctx_arr, 0, &rp, &rs),
          "crypt_chain #10 CertVerifyRevocation bad/overflow rgCertStore");

    /* #15: build_chain dwPathLenConstraint bit-31 (0x80000000) must NOT wrap negative and disable pathlen check */
    {
        HCRYPTPROV prov = 0;
        WCHAR cname[64];
        swprintf(cname, 64, L"w1375_pl_%lu", GetCurrentProcessId());
        if (CryptAcquireContextW(&prov, cname, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) {
            HCRYPTKEY key = 0;
            if (CryptGenKey(prov, AT_SIGNATURE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) {
                DWORD pk_sz = 0;
                CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &pk_sz);
                PCERT_PUBLIC_KEY_INFO pk = (PCERT_PUBLIC_KEY_INFO)malloc(pk_sz);
                if (pk && CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, pk, &pk_sz)) {
                    BYTE s_root[128], s_sub1[128], s_sub2[128], s_leaf[128];
                    DWORD l_root = sizeof(s_root), l_sub1 = sizeof(s_sub1), l_sub2 = sizeof(s_sub2), l_leaf = sizeof(s_leaf);
                    CertStrToNameW(X509_ASN_ENCODING, L"CN=W1375Root", CERT_X500_NAME_STR, NULL, s_root, &l_root, NULL);
                    CertStrToNameW(X509_ASN_ENCODING, L"CN=W1375Sub1", CERT_X500_NAME_STR, NULL, s_sub1, &l_sub1, NULL);
                    CertStrToNameW(X509_ASN_ENCODING, L"CN=W1375Sub2", CERT_X500_NAME_STR, NULL, s_sub2, &l_sub2, NULL);
                    CertStrToNameW(X509_ASN_ENCODING, L"CN=W1375Leaf", CERT_X500_NAME_STR, NULL, s_leaf, &l_leaf, NULL);

                    SYSTEMTIME st_now;
                    GetSystemTime(&st_now);
                    FILETIME ft_nb, ft_na;
                    st_now.wYear -= 1; SystemTimeToFileTime(&st_now, &ft_nb);
                    st_now.wYear += 3; SystemTimeToFileTime(&st_now, &ft_na);
                    CRYPT_ALGORITHM_IDENTIFIER sig_alg;
                    memset(&sig_alg, 0, sizeof(sig_alg));
                    sig_alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;

                    struct { BYTE *iss; DWORD il; BYTE *sub; DWORD sl; BOOL ca; BOOL has_pl; DWORD pl; BYTE ser; } specs[4] = {
                        { s_root, l_root, s_root, l_root, TRUE,  TRUE,  1u,          1 },
                        { s_root, l_root, s_sub1, l_sub1, TRUE,  TRUE,  0x80000000u, 2 },
                        { s_sub1, l_sub1, s_sub2, l_sub2, TRUE,  FALSE, 0u,          3 },
                        { s_sub2, l_sub2, s_leaf, l_leaf, FALSE, FALSE, 0u,          4 },
                    };
                    HCERTSTORE hmem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                    PCCERT_CONTEXT ccs[4] = { NULL, NULL, NULL, NULL };
                    for (int i = 0; i < 4 && hmem; i++) {
                        CERT_BASIC_CONSTRAINTS2_INFO bc = { specs[i].ca, specs[i].has_pl, specs[i].pl };
                        BYTE bc_der[64];
                        DWORD bc_len = sizeof(bc_der);
                        CryptEncodeObject(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, bc_der, &bc_len);
                        CERT_EXTENSION ext = { (LPSTR)"2.5.29.19", TRUE, { bc_len, bc_der } };
                        CERT_INFO ci;
                        memset(&ci, 0, sizeof(ci));
                        ci.dwVersion = CERT_V3;
                        ci.SerialNumber.cbData = 1; ci.SerialNumber.pbData = &specs[i].ser;
                        ci.SignatureAlgorithm = sig_alg;
                        ci.Issuer.cbData = specs[i].il; ci.Issuer.pbData = specs[i].iss;
                        ci.Subject.cbData = specs[i].sl; ci.Subject.pbData = specs[i].sub;
                        ci.NotBefore = ft_nb; ci.NotAfter = ft_na;
                        ci.SubjectPublicKeyInfo = *pk;
                        ci.cExtension = 1; ci.rgExtension = &ext;
                        BYTE der[2048];
                        DWORD der_len = sizeof(der);
                        if (CryptSignAndEncodeCertificate(prov, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED,
                                                          &ci, &sig_alg, NULL, der, &der_len)) {
                            CertAddEncodedCertificateToStore(hmem, X509_ASN_ENCODING, der, der_len, CERT_STORE_ADD_ALWAYS, &ccs[i]);
                        }
                    }
                    if (ccs[3]) {
                        PCCERT_CHAIN_CONTEXT pl_chain = NULL;
                        if (CertGetCertificateChain(NULL, ccs[3], NULL, hmem, &cp, 0, NULL, &pl_chain) && pl_chain) {
                            CHECK((pl_chain->TrustStatus.dwErrorStatus & CERT_TRUST_INVALID_BASIC_CONSTRAINTS) != 0,
                                  "crypt_chain #15 bit-31 dwPathLenConstraint disabled pathlen check! err=0x%08lx",
                                  pl_chain->TrustStatus.dwErrorStatus);
                            CertFreeCertificateChain(pl_chain);
                        }
                    }
                    for (int i = 0; i < 4; i++) if (ccs[i]) CertFreeCertificateContext(ccs[i]);
                    if (hmem) CertCloseStore(hmem, 0);
                }
                free(pk);
                CryptDestroyKey(key);
            }
            CryptReleaseContext(prov, 0);
        }
    }

    /* #11a: cryptnet tt_mem_writable + pszUrl probe */
    HMODULE hcn = LoadLibraryA("cryptnet.dll");
    if (hcn) {
        typedef BOOL (WINAPI *fn_RetW)(LPCWSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, void *, void *, void *);
        typedef BOOL (WINAPI *fn_RetA)(LPCSTR, LPCSTR, DWORD, DWORD, LPVOID *, HCRYPTASYNC, void *, void *, void *);
        typedef BOOL (WINAPI *fn_TV)(LPCSTR, LPVOID, PCCERT_CONTEXT, LPFILETIME, DWORD, DWORD, LPVOID *, void *, void *);
        fn_RetW p_rw = (fn_RetW)GetProcAddress(hcn, "CryptRetrieveObjectByUrlW");
        fn_RetA p_ra = (fn_RetA)GetProcAddress(hcn, "CryptRetrieveObjectByUrlA");
        fn_TV p_tv = (fn_TV)GetProcAddress(hcn, "CryptGetTimeValidObject");
        if (p_rw) {
            CHECK(!p_rw(L"file:///nonexistent", (LPCSTR)1, 0, 100, (LPVOID *)g_ro_page, NULL, NULL, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "cryptnet #11 RetW RO ppvObject");
        }
        if (p_ra) {
            CHECK(!p_ra((LPCSTR)g_bad_ptr, (LPCSTR)1, 0, 100, (LPVOID *)g_ro_page, NULL, NULL, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "cryptnet #11 RetA bad pszUrl + RO ppvObject");
            void *obj = NULL;
            CHECK(!p_ra((LPCSTR)g_bad_ptr, (LPCSTR)1, 0, 100, &obj, NULL, NULL, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "cryptnet #11 RetA bad pszUrl");
        }
        if (p_tv) {
            CHECK(!p_tv((LPCSTR)2, (LPVOID)cert, NULL, NULL, 0, 100, (LPVOID *)g_ro_page, NULL, NULL) &&
                  GetLastError() == ERROR_INVALID_PARAMETER, "cryptnet #11 GetTimeValid RO ppvObject");
        }
    }

    /* #11b: cryptdlg FormatVerisignExtension RO pcbFormat / pbFormat */
    HMODULE hcd = LoadLibraryA("cryptdlg.dll");
    if (hcd) {
        typedef BOOL (WINAPI *fn_Fmt)(DWORD, DWORD, DWORD, void *, LPCSTR, const BYTE *, DWORD, void *, DWORD *);
        fn_Fmt p_fmt = (fn_Fmt)GetProcAddress(hcd, "FormatVerisignExtension");
        if (p_fmt) {
            /* Minimal valid DER CertificatePolicies: SEQUENCE { SEQUENCE { OID 2.23.140.1.1 } } */
            static const BYTE pol_der[] = { 0x30, 0x09, 0x30, 0x07, 0x06, 0x05, 0x67, 0x81, 0x0C, 0x01, 0x01 };
            CHECK(!p_fmt(X509_ASN_ENCODING, 0, 0, NULL, "2.5.29.32", pol_der, sizeof(pol_der), NULL, (DWORD *)g_ro_page),
                  "cryptdlg #11 RO pcbFormat");
            DWORD cb = 4096;
            CHECK(!p_fmt(X509_ASN_ENCODING, 0, 0, NULL, "2.5.29.32", pol_der, sizeof(pol_der), g_ro_page, &cb),
                  "cryptdlg #11 RO pbFormat");
            WCHAR out_w[256];
            cb = sizeof(out_w);
            CHECK(p_fmt(X509_ASN_ENCODING, 0, 0, NULL, "2.5.29.32", pol_der, sizeof(pol_der), out_w, &cb) == TRUE && cb > 0,
                  "cryptdlg #11 valid FormatVerisignExtension");
        }
    }

    /* #11c: wintrust wt_add_store / wt_add_sgnr / wt_add_privdata RO PROV_DATA */
    HMODULE hwt = LoadLibraryA("wintrust.dll");
    if (hwt) {
        typedef BOOL (WINAPI *fn_LoadFP)(GUID *, void *);
        fn_LoadFP p_lfp = (fn_LoadFP)GetProcAddress(hwt, "WintrustLoadFunctionPointers");
        if (p_lfp) {
            /* WINTRUST_ACTION_GENERIC_VERIFY_V2 */
            GUID g = { 0xaac56b, 0xcd44, 0x11d0, { 0x8c, 0xc2, 0x00, 0xc0, 0x4f, 0xc2, 0x95, 0xee } };
            struct {
                DWORD cbStruct;
                void *pfnAlloc, *pfnFree;
                BOOL (WINAPI *pfnAddStore2Chain)(void *, HCERTSTORE);
                BOOL (WINAPI *pfnAddSgnr2Chain)(void *, BOOL, DWORD, void *);
                BOOL (WINAPI *pfnAddCert2Chain)(void *, DWORD, BOOL, DWORD, PCCERT_CONTEXT);
                BOOL (WINAPI *pfnAddPrivData2Chain)(void *, void *);
                void *rest[16];
            } cpf;
            memset(&cpf, 0, sizeof(cpf));
            cpf.cbStruct = sizeof(cpf);
            if (p_lfp(&g, &cpf)) {
                HCERTSTORE mem = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
                if (cpf.pfnAddStore2Chain && mem) {
                    CHECK(!cpf.pfnAddStore2Chain(g_ro_page, mem) && GetLastError() == ERROR_INVALID_PARAMETER,
                          "wintrust #11 wt_add_store RO PROV_DATA");
                }
                if (cpf.pfnAddSgnr2Chain) {
                    DWORD sgnr[4] = { sizeof(DWORD), 0, 0, 0 };
                    CHECK(!cpf.pfnAddSgnr2Chain(g_ro_page, FALSE, 0, sgnr) && GetLastError() == ERROR_INVALID_PARAMETER,
                          "wintrust #11 wt_add_sgnr RO PROV_DATA");
                }
                if (cpf.pfnAddPrivData2Chain) {
                    DWORD priv[8] = { 0 };
                    CHECK(!cpf.pfnAddPrivData2Chain(g_ro_page, priv) && GetLastError() == ERROR_INVALID_PARAMETER,
                          "wintrust #11 wt_add_privdata RO PROV_DATA");
                }
                if (mem) CertCloseStore(mem, 0);
            }
        }
    }

    /* #12: rpcrt4 UuidCreate + ncrypt key creation exercise getrandom EINTR-safe loops */
    UUID u1, u2;
    CHECK(UuidCreate(&u1) == RPC_S_OK && UuidCreate(&u2) == RPC_S_OK && memcmp(&u1, &u2, sizeof(u1)) != 0,
          "rpcrt4 #12 UuidCreate failed");

    /* #13: iphlpapi IcmpSendEcho bad req/opt/RO reply probing */
    HANDLE ih = IcmpCreateFile();
    CHECK(ih != INVALID_HANDLE_VALUE, "IcmpCreateFile failed");
    if (ih != INVALID_HANDLE_VALUE) {
        BYTE reply[128];
        DWORD dst = htonl(INADDR_LOOPBACK);
        CHECK(IcmpSendEcho(ih, dst, g_bad_ptr, 8, NULL, reply, sizeof(reply), 50) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER, "iphlpapi #13 bad req");
        CHECK(IcmpSendEcho(ih, dst, (void *)"ping", 4, (PIP_OPTION_INFORMATION)g_bad_ptr, reply, sizeof(reply), 50) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER, "iphlpapi #13 bad opt");
        CHECK(IcmpSendEcho(ih, dst, (void *)"ping", 4, NULL, g_ro_page, sizeof(reply), 50) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER, "iphlpapi #13 RO reply");
        IcmpCloseHandle(ih);
    }

    /* #17b: wininet HttpQueryInfo bad/RO pointers */
    HINTERNET hi = InternetOpenW(L"w1375", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    if (hi) {
        HINTERNET hc = InternetConnectW(hi, L"127.0.0.1", 80, NULL, NULL, INTERNET_SERVICE_HTTP, 0, 0);
        if (hc) {
            HINTERNET hr = HttpOpenRequestW(hc, L"GET", L"/", NULL, NULL, NULL, 0, 0);
            if (hr) {
                HttpAddRequestHeadersW(hr, L"X-Num: 42\r\n", (DWORD)-1, HTTP_ADDREQ_FLAG_ADD);
                DWORD len = 4;
                CHECK(!HttpQueryInfoW(hr, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_CONTENT_LENGTH | HTTP_QUERY_FLAG_NUMBER,
                                      g_ro_page, (LPDWORD)g_ro_page, NULL) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "wininet #17b RO len");
                CHECK(!HttpQueryInfoW(hr, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_CUSTOM,
                                      g_bad_ptr, &len, NULL) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "wininet #17b bad custom buf");
                CHECK(!HttpQueryInfoA(hr, HTTP_QUERY_FLAG_REQUEST_HEADERS | HTTP_QUERY_REQUEST_METHOD,
                                      g_ro_page, &len, (LPDWORD)g_ro_page) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "wininet #17b RO index");
                InternetCloseHandle(hr);
            }
            InternetCloseHandle(hc);
        }
        InternetCloseHandle(hi);
    }

    /* #17c: winhttp WinHttpQueryHeaders bad/RO pointers */
    HINTERNET wh = WinHttpOpen(L"w1375", WINHTTP_ACCESS_TYPE_NO_PROXY, NULL, NULL, 0);
    if (wh) {
        HINTERNET wc = WinHttpConnect(wh, L"127.0.0.1", 80, 0);
        if (wc) {
            HINTERNET wr = WinHttpOpenRequest(wc, L"GET", L"/", NULL, NULL, NULL, 0);
            if (wr) {
                WinHttpAddRequestHeaders(wr, L"X-Num: 42\r\n", (DWORD)-1, 0x20000000u /* WINHTTP_ADDREQ_FLAG_ADD */);
                DWORD len = 8;
                CHECK(!WinHttpQueryHeaders(wr, WINHTTP_QUERY_REQUEST_METHOD, NULL, g_ro_page, (LPDWORD)g_ro_page, NULL) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "winhttp #17c RO len");
                CHECK(!WinHttpQueryHeaders(wr, WINHTTP_QUERY_REQUEST_METHOD, NULL, g_ro_page, &len, (LPDWORD)g_ro_page) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "winhttp #17c RO index");
                CHECK(!WinHttpQueryHeaders(wr, WINHTTP_QUERY_FLAG_REQUEST_HEADERS | WINHTTP_QUERY_CUSTOM,
                                           (LPCWSTR)g_bad_ptr, g_ro_page, &len, NULL) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "winhttp #17c bad custom name");
                len = 4;
                CHECK(!WinHttpQueryHeaders(wr, WINHTTP_QUERY_FLAG_REQUEST_HEADERS | WINHTTP_QUERY_CUSTOM | WINHTTP_QUERY_FLAG_NUMBER,
                                           L"X-Num", g_ro_page, &len, NULL) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "winhttp #17c RO NUMBER buf");
                WinHttpCloseHandle(wr);
            }
            WinHttpCloseHandle(wc);
        }
        WinHttpCloseHandle(wh);
    }
}

int main(void)
{
    WSADATA wd;
    if (WSAStartup(MAKEWORD(2, 2), &wd) != 0) {
        fprintf(stderr, "WSAStartup failed\n");
        return 1;
    }
    init_ro_page();
    CHECK(g_ro_page != NULL, "VirtualAlloc RO page failed");

    PCCERT_CONTEXT cert = make_loopback_cert(L"CN=localhost");
    CHECK(cert != NULL, "make_loopback_cert failed");

    if (cert) {
        test_wldap32_and_webservices_tls(cert);
        test_schannel(cert);
        test_crypto_rpc_icmp_http(cert);
        CertFreeCertificateContext(cert);
    }
    test_services_notify();
    test_ndr_fc_range();
    test_dnsapi_charset();
    test_winsock_fixes();
    test_websocket();

    if (g_ro_page) VirtualFree(g_ro_page, 0, MEM_RELEASE);
    WSACleanup();

    if (g_fail == 0) {
        printf("WAVE_1375_NET_TLS_RPC_SVC OK\n");
        return 0;
    }
    printf("WAVE_1375_NET_TLS_RPC_SVC FAILED (%d)\n", g_fail);
    return 1;
}
