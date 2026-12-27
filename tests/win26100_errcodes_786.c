/*
 * Wave 786: Win26100 Error-Code Coverage Suite (Batch 3)
 *
 * Dual-arch (x86_64 + i386) standalone test exercising Windows 11 24H2 /
 * Server 2025 (10.0.26100) error-code paths (NULL/invalid pointers, invalid
 * handles, invalid flags, bad sizes/overflows, buffer-too-small, not-found,
 * boundary cases) across 11 subsystems:
 *   1. ws2_32 (WSAStartup/socket/sockopts/protocol/address/event errors)
 *   2. dnsapi (DnsValidateName/DnsNameCompare/DnsQuery/DnsQueryConfig/Free)
 *   3. secur32 / schannel (Enumerate/QueryPkg/AcquireCred/Context/Encrypt)
 *   4. dinput / dinput8 (DirectInput8Create/CreateDevice/Device methods)
 *   5. msvcrt / ucrtbase (_gmtime64/32 boundaries, fd/stdio/env/str errors)
 *   6. ntdll / kernel32 (virtual memory, named pipes, directories, locale)
 *   7. oleaut32 (variant ops, SafeArray bounds/locks, usrmarshal FADF_STATIC)
 *   8. msi (database/view/record/product/version error paths)
 *   9. ole32 storage (StgOpenStorage/StgCreateDocfile/IStorage/IStream)
 *  10. rsaenh (CALG_MD4, CALG_RC2, CALG_MAC, CALG_HMAC, bad handle/flag/alg)
 *  11. msxml3 / xmllite (IXmlReader/IXmlWriter/IXMLDOMDocument error paths)
 */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <ole2.h>
#include <oleauto.h>
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *gpa(HMODULE m, const char *s) { return (void *)GetProcAddress(m, s); }

static int g_checks = 0;
static int g_fails = 0;

#define CHECK(cond, fmt, ...) do { \
    g_checks++; \
    if (!(cond)) { \
        g_fails++; \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __func__, __LINE__, ##__VA_ARGS__); \
    } \
} while (0)

typedef struct { const void *const *vtbl; } ComObj;

static ULONG com_rel(void *p)
{
    typedef ULONG (WINAPI *fn_t)(void *);
    return ((fn_t)((ComObj *)p)->vtbl[2])(p);
}

/* =========================================================================
 * 1. ws2_32 error codes
 * ========================================================================= */
static void test_ws2_32(void)
{
    WSADATA wd;
    int rc;
    SOCKET s;

    /* Pre-WSAStartup: socket fails with WSANOTINITIALISED */
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s == INVALID_SOCKET && WSAGetLastError() == WSANOTINITIALISED,
          "pre-init socket err=%d", WSAGetLastError());

    /* WSAStartup(NULL) -> WSAEFAULT */
    rc = WSAStartup(MAKEWORD(2, 2), NULL);
    CHECK(rc == WSAEFAULT, "WSAStartup(NULL) rc=%d", rc);

    rc = WSAStartup(MAKEWORD(2, 2), &wd);
    CHECK(rc == 0, "WSAStartup(2.2) rc=%d", rc);
    if (rc != 0) return;

    /* Invalid socket family / type / protocol */
    s = socket(9999, SOCK_STREAM, 0);
    CHECK(s == INVALID_SOCKET && WSAGetLastError() == WSAEAFNOSUPPORT,
          "socket(bad af) err=%d", WSAGetLastError());

    s = socket(AF_INET, 9999, 0);
    CHECK(s == INVALID_SOCKET && WSAGetLastError() == WSAESOCKTNOSUPPORT,
          "socket(bad type) err=%d", WSAGetLastError());

    s = socket(AF_INET, SOCK_STREAM, 250);
    CHECK(s == INVALID_SOCKET && WSAGetLastError() == WSAEPROTONOSUPPORT,
          "socket(bad proto) err=%d", WSAGetLastError());

    /* Operations on INVALID_SOCKET -> WSAENOTSOCK */
    CHECK(closesocket(INVALID_SOCKET) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "closesocket(INVALID) err=%d", WSAGetLastError());
    CHECK(shutdown(INVALID_SOCKET, SD_BOTH) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
          "shutdown(INVALID) err=%d", WSAGetLastError());
    {
        struct sockaddr_in sa;
        int slen = (int)sizeof(sa);
        char buf[8];
        DWORD opt = 0;
        int olen = (int)sizeof(opt);
        u_long arg = 0;
        CHECK(getsockname(INVALID_SOCKET, (struct sockaddr *)&sa, &slen) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "getsockname(INVALID) err=%d", WSAGetLastError());
        CHECK(getpeername(INVALID_SOCKET, (struct sockaddr *)&sa, &slen) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "getpeername(INVALID) err=%d", WSAGetLastError());
        CHECK(getsockopt(INVALID_SOCKET, SOL_SOCKET, SO_TYPE, (char *)&opt, &olen) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "getsockopt(INVALID) err=%d", WSAGetLastError());
        CHECK(setsockopt(INVALID_SOCKET, SOL_SOCKET, SO_REUSEADDR, (const char *)&opt, olen) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "setsockopt(INVALID) err=%d", WSAGetLastError());
        CHECK(listen(INVALID_SOCKET, 1) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "listen(INVALID) err=%d", WSAGetLastError());
        CHECK(accept(INVALID_SOCKET, NULL, NULL) == INVALID_SOCKET && WSAGetLastError() == WSAENOTSOCK,
              "accept(INVALID) err=%d", WSAGetLastError());
        CHECK(recv(INVALID_SOCKET, buf, sizeof(buf), 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "recv(INVALID) err=%d", WSAGetLastError());
        CHECK(send(INVALID_SOCKET, "a", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "send(INVALID) err=%d", WSAGetLastError());
        CHECK(ioctlsocket(INVALID_SOCKET, FIONBIO, &arg) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "ioctlsocket(INVALID) err=%d", WSAGetLastError());
        CHECK(WSAEventSelect(INVALID_SOCKET, NULL, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTSOCK,
              "WSAEventSelect(INVALID) err=%d", WSAGetLastError());
    }

    /* Real unbound TCP socket state/option errors */
    s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s != INVALID_SOCKET, "socket(AF_INET, STREAM) failed err=%d", WSAGetLastError());
    if (s != INVALID_SOCKET) {
        struct sockaddr_in sa;
        int slen = (int)sizeof(sa);
        char buf[8];
        int opt = 1;
        int olen = 1;

        CHECK(listen(s, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEINVAL,
              "listen(unbound) err=%d", WSAGetLastError());
        CHECK(accept(s, NULL, NULL) == INVALID_SOCKET && WSAGetLastError() == WSAEINVAL,
              "accept(not listening) err=%d", WSAGetLastError());
        CHECK(getpeername(s, (struct sockaddr *)&sa, &slen) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,
              "getpeername(unconnected) err=%d", WSAGetLastError());
        CHECK(recv(s, buf, sizeof(buf), 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,
              "recv(unconnected) err=%d", WSAGetLastError());
        CHECK(send(s, "x", 1, 0) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,
              "send(unconnected) err=%d", WSAGetLastError());
        CHECK(shutdown(s, 99) == SOCKET_ERROR && WSAGetLastError() == WSAENOTCONN,   /* the connection first (Win11 26100, :143) */
              "shutdown(bad how) err=%d", WSAGetLastError());
        CHECK(setsockopt(s, SOL_SOCKET, 0x7FFF, (const char *)&opt, sizeof(opt)) == SOCKET_ERROR && WSAGetLastError() == WSAENOPROTOOPT,
              "setsockopt(bad opt) err=%d", WSAGetLastError());
        CHECK(setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&opt, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "setsockopt(SO_SNDBUF short len) err=%d", WSAGetLastError());
        CHECK(getsockopt(s, SOL_SOCKET, SO_TYPE, (char *)&opt, &olen) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "getsockopt(short len) err=%d", WSAGetLastError());
        CHECK(bind(s, (const struct sockaddr *)&sa, 1) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "bind(len=1) err=%d", WSAGetLastError());
        CHECK(bind(s, (const struct sockaddr *)&sa, 2) == SOCKET_ERROR &&
              (WSAGetLastError() == WSAEINVAL || WSAGetLastError() == WSAEFAULT),
              "bind(len=2) err=%d", WSAGetLastError());
        closesocket(s);
    }

    /* Protocol enumeration & address parsing */
    {
        DWORD blen = 0;
        int n = WSAEnumProtocolsW(NULL, NULL, &blen);
        CHECK(n == SOCKET_ERROR && WSAGetLastError() == WSAENOBUFS && blen > 0,
              "WSAEnumProtocolsW(0) n=%d err=%d len=%lu", n, WSAGetLastError(), (unsigned long)blen);
        CHECK(WSAEnumProtocolsA(NULL, NULL, NULL) == SOCKET_ERROR && WSAGetLastError() == WSAEFAULT,
              "WSAEnumProtocolsA(NULL len) err=%d", WSAGetLastError());

        struct sockaddr_in sa;
        int slen = (int)sizeof(sa);
        CHECK(WSAStringToAddressA("not-an-ip-addr", AF_INET, NULL, (struct sockaddr *)&sa, &slen) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEINVAL,
              "WSAStringToAddressA(bad) err=%d", WSAGetLastError());

        memset(&sa, 0, sizeof(sa));
        sa.sin_family = AF_INET;
        sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        DWORD alen = 0;
        CHECK(WSAAddressToStringA((struct sockaddr *)&sa, sizeof(sa), NULL, NULL, &alen) == SOCKET_ERROR &&
              WSAGetLastError() == WSAEFAULT && alen >= 10,
              "WSAAddressToStringA(0) err=%d alen=%lu", WSAGetLastError(), (unsigned long)alen);

        struct in_addr ina;
        CHECK(inet_pton(AF_INET, "999.999.999.999", &ina) == 0, "inet_pton(bad ip)");
        CHECK(inet_pton(9999, "127.0.0.1", &ina) == -1 && WSAGetLastError() == WSAEAFNOSUPPORT,
              "inet_pton(bad af) err=%d", WSAGetLastError());
    }

    CHECK(WSACleanup() == 0, "WSACleanup");
}

/* =========================================================================
 * 2. dnsapi error codes
 * ========================================================================= */
static void test_dnsapi(void)
{
    HMODULE m = LoadLibraryA("dnsapi.dll");
    CHECK(m != NULL, "LoadLibrary(dnsapi.dll)");
    if (!m) return;

    typedef DWORD (WINAPI *valw_t)(const WCHAR *, int);
    typedef DWORD (WINAPI *vala_t)(const char *, int);
    typedef BOOL  (WINAPI *cmpw_t)(const WCHAR *, const WCHAR *);
    typedef BOOL  (WINAPI *cmpa_t)(const char *, const char *);
    typedef DWORD (WINAPI *qry_t)(const WCHAR *, WORD, DWORD, void *, void **, void *);
    typedef DWORD (WINAPI *qcfg_t)(int, DWORD, const WCHAR *, void *, void *, DWORD *);
    typedef void  (WINAPI *free_t)(void *, int);

    valw_t pValW = (valw_t)gpa(m, "DnsValidateName_W");
    vala_t pValA = (vala_t)gpa(m, "DnsValidateName_A");
    cmpw_t pCmpW = (cmpw_t)gpa(m, "DnsNameCompare_W");
    cmpa_t pCmpA = (cmpa_t)gpa(m, "DnsNameCompare_A");
    qry_t  pQryW = (qry_t)gpa(m, "DnsQuery_W");
    qcfg_t pQCfg = (qcfg_t)gpa(m, "DnsQueryConfig");
    free_t pFree = (free_t)gpa(m, "DnsRecordListFree");

    CHECK(pValW && pValA && pCmpW && pCmpA && pQryW && pQCfg && pFree, "dnsapi exports");
    if (pValW) {
        CHECK(pValW(NULL, 0) == ERROR_INVALID_NAME, "DnsValidateName_W(NULL) = %lu", (unsigned long)pValW(NULL, 0));
        CHECK(pValW(L"", 0) == ERROR_INVALID_NAME, "DnsValidateName_W(empty) = %lu", (unsigned long)pValW(L"", 0));
        CHECK(pValW(L"valid.example.com", 0) == ERROR_SUCCESS, "DnsValidateName_W(valid)");
        CHECK(pValW(L"bad..example.com", 0) == ERROR_INVALID_NAME, "DnsValidateName_W(bad..)");
        CHECK(pValW(L"under_score.com", 2 /* DnsNameHostnameFull */) == 9556 /* DNS_ERROR_NON_RFC_NAME */,
              "DnsValidateName_W(underscore) = %lu", (unsigned long)pValW(L"under_score.com", 2));
        CHECK(pValW(L"a.?", 2 /* DnsNameHostnameFull */) == 9560 /* DNS_ERROR_INVALID_NAME_CHAR */,
              "DnsValidateName_W(invalid char) = %lu", (unsigned long)pValW(L"a.?", 2));
        CHECK(pValW(L"a.b", 3 /* DnsNameHostnameLabel */) == ERROR_INVALID_NAME,
              "DnsValidateName_W(dot in label) = %lu", (unsigned long)pValW(L"a.b", 3));
        {
            DWORD nr = pValW(L"12345", 2 /* DnsNameHostnameFull */);
            CHECK(nr == ERROR_SUCCESS || nr == 9557 /* DNS_ERROR_NUMERIC_NAME */,
                  "DnsValidateName_W(numeric) = %lu", (unsigned long)nr);
        }
    }
    if (pValA) {
        CHECK(pValA(NULL, 0) == ERROR_INVALID_NAME, "DnsValidateName_A(NULL)");
        CHECK(pValA("ok.test", 0) == ERROR_SUCCESS, "DnsValidateName_A(ok.test)");
        CHECK(pValA("bad..test", 0) == ERROR_INVALID_NAME, "DnsValidateName_A(bad..)");
    }
    if (pCmpW && pCmpA) {
        CHECK(pCmpW(L"Example.COM.", L"example.com") == TRUE, "DnsNameCompare_W dot/case");
        CHECK(pCmpW(L"a.com", L"b.com") == FALSE, "DnsNameCompare_W mismatch");
        CHECK(pCmpA("Host.Local.", "host.local") == TRUE, "DnsNameCompare_A dot/case");
    }
    if (pQryW) {
        void *res = NULL;
        CHECK(pQryW(NULL, 1, 0, NULL, &res, NULL) == ERROR_INVALID_PARAMETER,
              "DnsQuery_W(NULL name)");
        /* no result pointer: the query runs, its records are dropped (Windows 26100, oracle p14.net.dns.null_out) */
        CHECK(pQryW(L"localhost", 1, 0, NULL, NULL, NULL) == 0, "DnsQuery_W(NULL out)");
    }
    if (pQCfg) {
        DWORD sz = 0;
        DWORD r = pQCfg(999, 0, NULL, NULL, NULL, &sz);
        CHECK(r == ERROR_INVALID_PARAMETER || r == ERROR_NOT_SUPPORTED,
              "DnsQueryConfig(bad cfg) = %lu", (unsigned long)r);
    }
    if (pFree) {
        pFree(NULL, 0);
        CHECK(1, "DnsRecordListFree(NULL) safe");
    }

    FreeLibrary(m);
}

/* =========================================================================
 * 3. secur32 / schannel error codes
 * ========================================================================= */
typedef struct { ULONG_PTR dwLower; ULONG_PTR dwUpper; } SecHandle_;
typedef struct { LONG LowPart; LONG HighPart; } TimeStamp_;

static void test_secur32_schannel(void)
{
    HMODULE m = LoadLibraryA("secur32.dll");
    CHECK(m != NULL, "LoadLibrary(secur32.dll)");
    if (!m) return;

    typedef LONG (WINAPI *enum_t)(ULONG *, void **);
    typedef LONG (WINAPI *qpkgw_t)(const WCHAR *, void **);
    typedef LONG (WINAPI *qpkga_t)(const char *, void **);
    typedef LONG (WINAPI *freec_t)(void *);
    typedef LONG (WINAPI *acqw_t)(const WCHAR *, const WCHAR *, ULONG, void *, void *, void *, void *, SecHandle_ *, TimeStamp_ *);
    typedef LONG (WINAPI *qcred_t)(SecHandle_ *, ULONG, void *);
    typedef LONG (WINAPI *fcred_t)(SecHandle_ *);
    typedef LONG (WINAPI *dctx_t)(SecHandle_ *);
    typedef LONG (WINAPI *qctx_t)(SecHandle_ *, ULONG, void *);
    typedef LONG (WINAPI *enc_t)(SecHandle_ *, ULONG, void *, ULONG);
    typedef LONG (WINAPI *dec_t)(SecHandle_ *, void *, ULONG, ULONG *);
    typedef LONG (WINAPI *act_t)(SecHandle_ *, void *);

    enum_t  pEnum  = (enum_t)gpa(m, "EnumerateSecurityPackagesW");
    qpkgw_t pQPkgW = (qpkgw_t)gpa(m, "QuerySecurityPackageInfoW");
    qpkga_t pQPkgA = (qpkga_t)gpa(m, "QuerySecurityPackageInfoA");
    freec_t pFreeB = (freec_t)gpa(m, "FreeContextBuffer");
    acqw_t  pAcqW  = (acqw_t)gpa(m, "AcquireCredentialsHandleW");
    qcred_t pQCred = (qcred_t)gpa(m, "QueryCredentialsAttributesW");
    fcred_t pFCred = (fcred_t)gpa(m, "FreeCredentialsHandle");
    dctx_t  pDCtx  = (dctx_t)gpa(m, "DeleteSecurityContext");
    qctx_t  pQCtx  = (qctx_t)gpa(m, "QueryContextAttributesW");
    enc_t   pEnc   = (enc_t)gpa(m, "EncryptMessage");
    dec_t   pDec   = (dec_t)gpa(m, "DecryptMessage");
    act_t   pAct   = (act_t)gpa(m, "ApplyControlToken");

    CHECK(pEnum && pQPkgW && pQPkgA && pFreeB && pAcqW && pQCred && pFCred && pDCtx && pQCtx && pEnc && pDec && pAct,
          "secur32 exports");

    if (pEnum && pFreeB) {
        ULONG cnt = 0;
        void *pkgs = NULL;
        CHECK(pEnum(&cnt, &pkgs) == 0 && cnt >= 1 && pkgs != NULL, "EnumerateSecurityPackagesW");
        if (pkgs) CHECK(pFreeB(pkgs) == 0, "FreeContextBuffer(pkgs)");
        CHECK(pFreeB(NULL) == 0, "FreeContextBuffer(NULL)");
    }
    if (pQPkgW && pQPkgA && pFreeB) {
        void *info = NULL;
        CHECK(pQPkgW(L"NoSuchPkg_786", &info) == (LONG)0x80090305,
              "QuerySecurityPackageInfoW(missing) = %#lx", (unsigned long)pQPkgW(L"NoSuchPkg_786", &info));
        CHECK(pQPkgW(L"Schannel", &info) == 0 && info != NULL, "QuerySecurityPackageInfoW(Schannel)");
        if (info) { pFreeB(info); info = NULL; }
        CHECK(pQPkgA("Microsoft Unified Security Protocol Provider", &info) == 0 && info != NULL,
              "QuerySecurityPackageInfoA(MUSPP)");
        if (info) { pFreeB(info); info = NULL; }
    }
    if (pAcqW && pQCred && pFCred) {
        SecHandle_ cred = { ~(ULONG_PTR)0, ~(ULONG_PTR)0 };
        TimeStamp_ ts = { 0, 0 };
        LONG st = pAcqW(NULL, L"NoSuchPkg_786", 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, &cred, &ts);
        CHECK(st == (LONG)0x80090305, "AcquireCredentialsHandleW(missing) = %#lx", (unsigned long)st);

        st = pAcqW(NULL, L"Schannel", 2 /* SECPKG_CRED_OUTBOUND */, NULL, NULL, NULL, NULL, &cred, &ts);
        CHECK(st == 0, "AcquireCredentialsHandleW(Schannel) = %#lx", (unsigned long)st);
        if (st == 0) {
            BYTE dummy[64];
            LONG qst = pQCred(&cred, 0x7FFF, dummy);
            CHECK(qst == (LONG)0x80090302 /* SEC_E_UNSUPPORTED_FUNCTION */,
                  "QueryCredentialsAttributesW(bad attr) = %#lx", (unsigned long)qst);
            CHECK(pFCred(&cred) == 0, "FreeCredentialsHandle(valid)");
            CHECK(pFCred(&cred) == (LONG)0x80090301 /* SEC_E_INVALID_HANDLE */,
                  "FreeCredentialsHandle(double-free)");
        }
    }
    if (pDCtx && pQCtx && pEnc && pDec && pAct) {
        typedef struct { ULONG ulVersion; ULONG cBuffers; void *pBuffers; } SecBufferDesc_;
        SecHandle_ bad = { ~(ULONG_PTR)0, ~(ULONG_PTR)0 };
        SecBufferDesc_ empty_desc = { 0, 0, NULL };
        BYTE buf[64];
        ULONG qop = 0;
        CHECK(pDCtx(&bad) == (LONG)0x80090301, "DeleteSecurityContext(bad)");
        CHECK(pQCtx(&bad, 0, buf) == (LONG)0x80090301, "QueryContextAttributesW(bad)");
        /* Win11 26100 (run16/p8_sweep174 L221-222): handle validated before NULL SecBufferDesc -> SEC_E_INVALID_HANDLE */
        CHECK(pEnc(&bad, 0, NULL, 0) == (LONG)0x80090301 /* SEC_E_INVALID_HANDLE */, "EncryptMessage(NULL desc)");
        CHECK(pEnc(&bad, 0, &empty_desc, 0) == (LONG)0x80090301, "EncryptMessage(bad handle)");
        CHECK(pDec(&bad, NULL, 0, &qop) == (LONG)0x80090301 /* SEC_E_INVALID_HANDLE */, "DecryptMessage(NULL desc)");
        CHECK(pDec(&bad, &empty_desc, 0, &qop) == (LONG)0x80090301, "DecryptMessage(bad handle)");
        CHECK(pAct(&bad, &empty_desc) == (LONG)0x80090301, "ApplyControlToken(bad)");
    }

    FreeLibrary(m);
}

/* =========================================================================
 * 4. dinput8 error codes
 * ========================================================================= */
static void test_dinput8(void)
{
    static const GUID kIID_IDirectInput8W = { 0xBF798031, 0x483A, 0x4DA2, { 0xAA,0x99,0x5D,0x64,0xED,0x36,0x97,0x00 } };
    static const GUID kIID_Unknown        = { 0x11111111, 0x2222, 0x3333, { 0x44,0x55,0x66,0x77,0x88,0x99,0xAA,0xBB } };
    static const GUID kGUID_Zero          = { 0, 0, 0, { 0,0,0,0,0,0,0,0 } };
    static const GUID kGUID_SysKeyboard   = { 0x6F1D2B61, 0xD5A0, 0x11CF, { 0xBF,0xC7,0x44,0x45,0x53,0x54,0x00,0x00 } };

    HMODULE m = LoadLibraryA("dinput8.dll");
    CHECK(m != NULL, "LoadLibrary(dinput8.dll)");
    if (!m) return;

    typedef HRESULT (WINAPI *create8_t)(HINSTANCE, DWORD, const GUID *, void **, void *);
    create8_t pCreate = (create8_t)gpa(m, "DirectInput8Create");
    CHECK(pCreate != NULL, "DirectInput8Create export");
    if (!pCreate) { FreeLibrary(m); return; }

    HINSTANCE hinst = GetModuleHandleA(NULL);
    void *di = NULL;
    HRESULT hr;

    hr = pCreate(hinst, 0x0800, &kIID_IDirectInput8W, NULL, NULL);
    CHECK(hr == E_POINTER, "DirectInput8Create(NULL out) hr=%#lx", (unsigned long)hr);

    hr = pCreate(hinst, 0x0100, &kIID_IDirectInput8W, &di, NULL);
    CHECK(hr == (HRESULT)0x80070481 /* DIERR_BETADIRECTINPUTVERSION */,
          "DirectInput8Create(ver 0x0100) hr=%#lx", (unsigned long)hr);

    hr = pCreate(hinst, 0x0900, &kIID_IDirectInput8W, &di, NULL);
    CHECK(hr == (HRESULT)0x8007047E /* DIERR_OLDDIRECTINPUTVERSION */,
          "DirectInput8Create(ver 0x0900) hr=%#lx", (unsigned long)hr);

    hr = pCreate(hinst, 0x0800, &kIID_Unknown, &di, NULL);
    CHECK(hr == E_NOINTERFACE, "DirectInput8Create(bad iid) hr=%#lx", (unsigned long)hr);

    hr = pCreate(hinst, 0x0800, &kIID_IDirectInput8W, &di, NULL);
    CHECK(hr == S_OK && di != NULL, "DirectInput8Create(valid) hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && di) {
        typedef HRESULT (WINAPI *cdev_t)(void *, const GUID *, void **, void *);
        typedef HRESULT (WINAPI *edev_t)(void *, DWORD, void *, void *, DWORD);
        typedef HRESULT (WINAPI *gstat_t)(void *, const GUID *);
        cdev_t  pCDev  = (cdev_t)((ComObj *)di)->vtbl[3];
        edev_t  pEDev  = (edev_t)((ComObj *)di)->vtbl[4];
        gstat_t pGStat = (gstat_t)((ComObj *)di)->vtbl[5];

        void *dev = NULL;
        CHECK(pCDev(di, &kGUID_Zero, &dev, NULL) == (HRESULT)0x80040154 /* REGDB_E_CLASSNOTREG / DIERR_DEVICENOTREG */,
              "CreateDevice(GUID_Zero)");
        CHECK(pCDev(di, &kGUID_SysKeyboard, NULL, NULL) == E_POINTER,
              "CreateDevice(NULL out)");
        CHECK(pEDev(di, 0, NULL, NULL, 0) == E_INVALIDARG, "EnumDevices(NULL cb)");
        CHECK(pGStat(di, &kGUID_SysKeyboard) == S_OK, "GetDeviceStatus(SysKeyboard)");
        hr = pGStat(di, &kGUID_Zero);
        CHECK(FAILED(hr), "GetDeviceStatus(GUID_Zero) hr=%#lx", (unsigned long)hr);

        hr = pCDev(di, &kGUID_SysKeyboard, &dev, NULL);
        CHECK(hr == S_OK && dev != NULL, "CreateDevice(SysKeyboard) hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && dev) {
            typedef HRESULT (WINAPI *gcaps_t)(void *, void *);
            typedef HRESULT (WINAPI *unacq_t)(void *);
            typedef HRESULT (WINAPI *gstate_t)(void *, DWORD, void *);
            typedef HRESULT (WINAPI *sdf_t)(void *, const void *);
            typedef HRESULT (WINAPI *ginfo_t)(void *, void *);
            gcaps_t  pGCaps  = (gcaps_t)((ComObj *)dev)->vtbl[3];
            unacq_t  pUnacq  = (unacq_t)((ComObj *)dev)->vtbl[8];
            gstate_t pGState = (gstate_t)((ComObj *)dev)->vtbl[9];
            sdf_t    pSDF    = (sdf_t)((ComObj *)dev)->vtbl[11];
            ginfo_t  pGInfo  = (ginfo_t)((ComObj *)dev)->vtbl[15];

            DWORD bad_struct[16];
            memset(bad_struct, 0, sizeof(bad_struct));
            bad_struct[0] = 4; /* wrong dwSize */
            BYTE ks[256];

            CHECK(pGCaps(dev, NULL) == E_POINTER, "GetCapabilities(NULL)");
            CHECK(pGCaps(dev, bad_struct) == E_INVALIDARG, "GetCapabilities(bad dwSize)");
            CHECK(pSDF(dev, NULL) == E_POINTER || pSDF(dev, NULL) == E_INVALIDARG, "SetDataFormat(NULL)");
            CHECK(pGInfo(dev, NULL) == E_POINTER, "GetDeviceInfo(NULL)");
            CHECK(pGInfo(dev, bad_struct) == E_INVALIDARG, "GetDeviceInfo(bad dwSize)");
            CHECK(pUnacq(dev) == S_FALSE /* DI_NOEFFECT */, "Unacquire(not acquired)");
            CHECK(FAILED(pGState(dev, sizeof(ks), ks)), "GetDeviceState(before SetDataFormat)");
            com_rel(dev);
        }
        com_rel(di);
    }

    FreeLibrary(m);
}

/* =========================================================================
 * 5. msvcrt / ucrtbase error codes & time boundaries
 * ========================================================================= */
typedef struct { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; } ms_tm_;

static void test_crt(void)
{
    HMODULE uc = LoadLibraryA("ucrtbase.dll");
    HMODULE ms = LoadLibraryA("msvcrt.dll");
    CHECK(uc != NULL && ms != NULL, "LoadLibrary(ucrtbase, msvcrt)");

    if (uc) {
        typedef ms_tm_ *(__cdecl *gm64_t)(const int64_t *);
        typedef int     (__cdecl *gm64s_t)(ms_tm_ *, const int64_t *);
        typedef ms_tm_ *(__cdecl *gm32_t)(const int32_t *);
        typedef int     (__cdecl *gm32s_t)(ms_tm_ *, const int32_t *);
        gm64_t  pGm64  = (gm64_t)gpa(uc, "_gmtime64");
        gm64s_t pGm64s = (gm64s_t)gpa(uc, "_gmtime64_s");
        gm32_t  pGm32  = (gm32_t)gpa(uc, "_gmtime32");
        gm32s_t pGm32s = (gm32s_t)gpa(uc, "_gmtime32_s");
        CHECK(pGm64 && pGm64s && pGm32 && pGm32s, "ucrtbase gmtime exports");
        if (pGm64 && pGm64s) {
            int64_t t_min = -43200LL, t_under = -43201LL;
            int64_t t_max = 0x793406FFFLL + 1605600LL; /* Win11 24H2 UCRT max: 3001-01-19 21:59:59 */
            int64_t t_over = t_max + 1LL;
            ms_tm_ out;

            CHECK(pGm64(NULL) == NULL, "ucrt _gmtime64(NULL)");
            CHECK(pGm64(&t_min) != NULL, "ucrt _gmtime64(-43200)");
            CHECK(pGm64(&t_under) == NULL, "ucrt _gmtime64(-43201)");
            CHECK(pGm64(&t_max) != NULL, "ucrt _gmtime64(_MAX__TIME64_T + 1605600)");
            CHECK(pGm64(&t_over) == NULL, "ucrt _gmtime64(_MAX__TIME64_T + 1605601)");
            CHECK(pGm64s(NULL, &t_min) == EINVAL, "ucrt _gmtime64_s(NULL out)");
            CHECK(pGm64s(&out, NULL) == EINVAL, "ucrt _gmtime64_s(NULL t)");
            CHECK(pGm64s(&out, &t_max) == 0 && out.tm_year == 1101 && out.tm_mon == 0 && out.tm_mday == 19,
                  "ucrt _gmtime64_s(max) yr=%d mon=%d mday=%d", out.tm_year, out.tm_mon, out.tm_mday);
            CHECK(pGm64s(&out, &t_over) == EINVAL, "ucrt _gmtime64_s(over)");
        }
        if (pGm32 && pGm32s) {
            int32_t t_min = -43200, t_under = -43201, t_max = 0x7FFFFFFF, t_wrap = (int32_t)0x80000000u;
            ms_tm_ out;
            CHECK(pGm32(&t_min) != NULL, "ucrt _gmtime32(-43200)");
            CHECK(pGm32(&t_under) == NULL, "ucrt _gmtime32(-43201)");
            CHECK(pGm32s(&out, &t_max) == 0 && out.tm_year == 138 && out.tm_mon == 0 && out.tm_mday == 19 &&
                  out.tm_hour == 3 && out.tm_min == 14 && out.tm_sec == 7, "ucrt _gmtime32_s(INT32_MAX)");
            CHECK(pGm32s(&out, &t_wrap) == EINVAL && out.tm_year == -1, "ucrt _gmtime32_s(INT32_MIN)");
            CHECK(pGm32s(&out, &t_under) == EINVAL && out.tm_year == -1, "ucrt _gmtime32_s(-43201)");
        }
    }

    if (ms) {
        typedef int      *(__cdecl *err_t)(void);
        typedef int       (__cdecl *close_t)(int);
        typedef int       (__cdecl *read_t)(int, void *, unsigned);
        typedef int       (__cdecl *write_t)(int, const void *, unsigned);
        typedef long      (__cdecl *lseek_t)(int, long, int);
        typedef intptr_t  (__cdecl *osfh_t)(int);
        typedef int       (__cdecl *dup_t)(int);
        typedef int       (__cdecl *dup2_t)(int, int);
        typedef int       (__cdecl *isatty_t)(int);
        typedef int       (__cdecl *putenv_t)(const char *);
        typedef char     *(__cdecl *getenv_t)(const char *);
        typedef int       (__cdecl *strerrs_t)(char *, size_t, int);
        typedef int       (__cdecl *strcpys_t)(char *, size_t, const char *);
        typedef int       (__cdecl *mcps_t)(void *, size_t, const void *, size_t);
        typedef ms_tm_   *(__cdecl *gm64_t)(const int64_t *);

        err_t     pErr   = (err_t)gpa(ms, "_errno");
        close_t   pClose = (close_t)gpa(ms, "_close");
        read_t    pRead  = (read_t)gpa(ms, "_read");
        write_t   pWrite = (write_t)gpa(ms, "_write");
        lseek_t   pLseek = (lseek_t)gpa(ms, "_lseek");
        osfh_t    pOsfh  = (osfh_t)gpa(ms, "_get_osfhandle");
        dup_t     pDup   = (dup_t)gpa(ms, "_dup");
        dup2_t    pDup2  = (dup2_t)gpa(ms, "_dup2");
        isatty_t  pTty   = (isatty_t)gpa(ms, "_isatty");
        putenv_t  pPut   = (putenv_t)gpa(ms, "_putenv");
        getenv_t  pGet   = (getenv_t)gpa(ms, "getenv");
        strerrs_t pStrEs = (strerrs_t)gpa(ms, "strerror_s");
        strcpys_t pCpyS  = (strcpys_t)gpa(ms, "strcpy_s");
        mcps_t    pMcpS  = (mcps_t)gpa(ms, "memcpy_s");
        gm64_t    pMGm64 = (gm64_t)gpa(ms, "_gmtime64");

        if (pErr && pClose && pRead && pWrite && pLseek && pOsfh && pDup && pDup2 && pTty) {
            char b[4];
            *pErr() = 0; CHECK(pClose(-1) == -1 && *pErr() == EBADF, "msvcrt _close(-1)");
            *pErr() = 0; CHECK(pRead(-1, b, 1) == -1 && *pErr() == EBADF, "msvcrt _read(-1)");
            *pErr() = 0; CHECK(pWrite(-1, "a", 1) == -1 && *pErr() == EBADF, "msvcrt _write(-1)");
            *pErr() = 0; CHECK(pLseek(-1, 0, 0) == -1 && *pErr() == EBADF, "msvcrt _lseek(-1)");
            *pErr() = 0; CHECK(pOsfh(-1) == -1 && *pErr() == EBADF, "msvcrt _get_osfhandle(-1)");
            *pErr() = 0; CHECK(pDup(-1) == -1 && *pErr() == EBADF, "msvcrt _dup(-1)");
            *pErr() = 0; CHECK(pDup2(-1, 5) == -1 && *pErr() == EBADF, "msvcrt _dup2(-1, 5)");
            CHECK(pTty(-1) == 0, "msvcrt _isatty(-1)");
        }
        if (pErr && pPut && pGet && pStrEs && pCpyS && pMcpS) {
            char small_b[2];
            *pErr() = 0; CHECK(pPut("NO_EQUALS_786") == -1 && *pErr() == EINVAL, "_putenv(no =)");
            *pErr() = 0; CHECK(pPut("=empty") == -1 && *pErr() == EINVAL, "_putenv(=empty)");
            *pErr() = 0; CHECK(pGet(NULL) == NULL && *pErr() == EINVAL, "getenv(NULL)");
            CHECK(pStrEs(NULL, 0, 0) == EINVAL, "strerror_s(NULL)");
            CHECK(pCpyS(small_b, sizeof(small_b), "toolong") == ERANGE, "strcpy_s(ERANGE)");
            CHECK(pMcpS(NULL, 0, "a", 1) == EINVAL, "memcpy_s(NULL dst)");
        }
        if (pMGm64) {
            int64_t neg = -1, under = -43201, zero = 0;
            CHECK(pMGm64(&neg) != NULL, "msvcrt _gmtime64(-1)");
            CHECK(pMGm64(&under) == NULL, "msvcrt _gmtime64(-43201)");
            CHECK(pMGm64(&zero) != NULL, "msvcrt _gmtime64(0)");
        }
    }

    if (uc) FreeLibrary(uc);
    if (ms) FreeLibrary(ms);
}

/* =========================================================================
 * 6. ntdll / kernel32 (virtual memory, pipe, dir, locale)
 * ========================================================================= */
static void test_ntdll_kernel32(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandle(ntdll)");
    if (nt) {
        typedef LONG (NTAPI *ntqvm_t)(HANDLE, PVOID, ULONG, PVOID, SIZE_T, PSIZE_T);
        typedef LONG (NTAPI *ntavm_t)(HANDLE, PVOID *, ULONG_PTR, PSIZE_T, ULONG, ULONG);
        typedef LONG (NTAPI *ntfvm_t)(HANDLE, PVOID *, PSIZE_T, ULONG);
        ntqvm_t pQVM = (ntqvm_t)gpa(nt, "NtQueryVirtualMemory");
        ntavm_t pAVM = (ntavm_t)gpa(nt, "NtAllocateVirtualMemory");
        ntfvm_t pFVM = (ntfvm_t)gpa(nt, "NtFreeVirtualMemory");

        if (pQVM && pAVM && pFVM) {
            BYTE buf[64];
            SIZE_T retlen = 0;
            LONG st;

            st = pQVM(GetCurrentProcess(), (PVOID)0x10000, 99, buf, sizeof(buf), &retlen);
            CHECK(st == (LONG)0xC0000003 /* STATUS_INVALID_INFO_CLASS */,
                  "NtQueryVirtualMemory(bad class) = %#lx", (unsigned long)st);

            st = pQVM(GetCurrentProcess(), (PVOID)0x10000, 0 /* MemoryBasicInformation */, buf, 4, &retlen);
            CHECK(st == (LONG)0xC0000004 /* STATUS_INFO_LENGTH_MISMATCH */,
                  "NtQueryVirtualMemory(short len) = %#lx", (unsigned long)st);

            PVOID base = NULL;
            SIZE_T rsz = 0;
            st = pAVM(GetCurrentProcess(), &base, 0, &rsz, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
            CHECK(st == (LONG)0xC00000F2 || st == (LONG)0xC000000D,
                  "NtAllocateVirtualMemory(0 size) = %#lx", (unsigned long)st);

            base = NULL; rsz = 0;
            st = pFVM(GetCurrentProcess(), &base, &rsz, MEM_RELEASE);
            CHECK(st < 0, "NtFreeVirtualMemory(NULL) = %#lx", (unsigned long)st);
        }
    }

    /* kernel32 virtual memory */
    {
        DWORD oldp = 0;
        SetLastError(0);
        CHECK(!VirtualProtect((LPVOID)(uintptr_t)0x10000, 4096, PAGE_READWRITE, &oldp) &&
              GetLastError() == ERROR_INVALID_ADDRESS,
              "VirtualProtect(unmapped) err=%lu", (unsigned long)GetLastError());

        SetLastError(0);
        /* bits 0xF000 (graphics protections) on Windows 10.0.26100: ERROR_NOT_SUPPORTED (golden k32.VirtualAlloc.bad_prot) */
        CHECK(VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, 0xFFFF) == NULL &&
              GetLastError() == ERROR_NOT_SUPPORTED,
              "VirtualAlloc(bad protect) err=%lu", (unsigned long)GetLastError());

        void *p = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(p != NULL, "VirtualAlloc(valid)");
        if (p) {
            SetLastError(0);
            CHECK(!VirtualFree(p, 4096, MEM_RELEASE) && GetLastError() == ERROR_INVALID_PARAMETER,
                  "VirtualFree(MEM_RELEASE, sz!=0) err=%lu", (unsigned long)GetLastError());
            CHECK(VirtualFree(p, 0, MEM_RELEASE), "VirtualFree(valid)");
        }
    }

    /* kernel32 pipes */
    {
        DWORD avail = 0, flags = 0, outsz = 0, insz = 0, maxinst = 0, mode = 0;
        SetLastError(0);
        CHECK(CreateNamedPipeW(L"not_a_pipe_name", PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE, 1, 512, 512, 0, NULL) == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_INVALID_NAME,
              "CreateNamedPipeW(bad name) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!PeekNamedPipe(INVALID_HANDLE_VALUE, NULL, 0, NULL, &avail, NULL) &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "PeekNamedPipe(INVALID) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!GetNamedPipeInfo(INVALID_HANDLE_VALUE, &flags, &outsz, &insz, &maxinst) &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "GetNamedPipeInfo(INVALID) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!DisconnectNamedPipe(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
              "DisconnectNamedPipe(INVALID) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!SetNamedPipeHandleState(INVALID_HANDLE_VALUE, &mode, NULL, NULL) &&
              GetLastError() == ERROR_INVALID_HANDLE,
              "SetNamedPipeHandleState(INVALID) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!WaitNamedPipeW(L"\\\\.\\pipe\\no_such_pipe_786", 10) &&
              GetLastError() == ERROR_FILE_NOT_FOUND,
              "WaitNamedPipeW(missing) err=%lu", (unsigned long)GetLastError());
    }

    /* kernel32 directory & find */
    {
        WIN32_FIND_DATAW fd;
        SetLastError(0);
        CHECK(!CreateDirectoryW(L"", NULL) &&
              (GetLastError() == ERROR_PATH_NOT_FOUND || GetLastError() == ERROR_INVALID_NAME),
              "CreateDirectoryW(empty) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!RemoveDirectoryW(L"Z:\\no_such_dir_786_xyz") &&
              (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND),
              "RemoveDirectoryW(missing) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(FindFirstFileW(L"Z:\\no_such_dir_786_xyz\\*", &fd) == INVALID_HANDLE_VALUE &&
              GetLastError() == ERROR_PATH_NOT_FOUND,
              "FindFirstFileW(missing dir) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!FindNextFileW(INVALID_HANDLE_VALUE, &fd) && GetLastError() == ERROR_INVALID_HANDLE,
              "FindNextFileW(INVALID) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!FindClose(INVALID_HANDLE_VALUE) && GetLastError() == ERROR_INVALID_HANDLE,
              "FindClose(INVALID) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(!SetCurrentDirectoryW(L"Z:\\no_such_dir_786_xyz") &&
              (GetLastError() == ERROR_FILE_NOT_FOUND || GetLastError() == ERROR_PATH_NOT_FOUND),
              "SetCurrentDirectoryW(missing) err=%lu", (unsigned long)GetLastError());
    }

    /* kernel32 locale & codepage */
    {
        WCHAR wbuf[64];
        char abuf[8];
        SetLastError(0);
        CHECK(LocaleNameToLCID(L"xx-INVALID-LOCALE-786", 0) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "LocaleNameToLCID(bad) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(LCIDToLocaleName(0xFFFF, wbuf, 64, 0) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "LCIDToLocaleName(0xFFFF) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetLocaleInfoEx(L"xx-INVALID-786", LOCALE_SLOCALIZEDDISPLAYNAME, wbuf, 64) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "GetLocaleInfoEx(bad loc) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(GetLocaleInfoEx(L"en-US", LOCALE_SLOCALIZEDDISPLAYNAME, wbuf, 1) == 0 &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "GetLocaleInfoEx(tiny buf) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(MultiByteToWideChar(CP_UTF8, 0, "abcdef", 6, wbuf, 2) == 0 &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "MultiByteToWideChar(tiny buf) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(MultiByteToWideChar(999999, 0, "a", 1, wbuf, 4) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "MultiByteToWideChar(bad cp) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(WideCharToMultiByte(CP_UTF8, 0, L"abcdef", 6, abuf, 2, NULL, NULL) == 0 &&
              GetLastError() == ERROR_INSUFFICIENT_BUFFER,
              "WideCharToMultiByte(tiny buf) err=%lu", (unsigned long)GetLastError());
        SetLastError(0);
        CHECK(CompareStringEx(L"xx-INVALID-786", 0, L"a", 1, L"a", 1, NULL, NULL, 0) == 0 &&
              GetLastError() == ERROR_INVALID_PARAMETER,
              "CompareStringEx(bad loc) err=%lu", (unsigned long)GetLastError());
    }
}

/* =========================================================================
 * 7. oleaut32 (variant ops + SafeArray + usrmarshal)
 * ========================================================================= */
static void test_oleaut32(void)
{
    VARIANT a, b, r;
    VariantInit(&a); VariantInit(&b); VariantInit(&r);

    CHECK(VariantCopy(NULL, &a) == E_INVALIDARG, "VariantCopy(NULL dst)");
    CHECK(VariantCopy(&a, NULL) == E_INVALIDARG, "VariantCopy(NULL src)");

    a.vt = VT_I4; a.lVal = 42;
    CHECK(VariantChangeType(&r, &a, 0, (VARTYPE)0x1234) == DISP_E_BADVARTYPE,
          "VariantChangeType(bad vt)");

    a.vt = VT_BSTR; a.bstrVal = SysAllocString(L"not_a_number");
    CHECK(VariantChangeType(&r, &a, 0, VT_I4) == DISP_E_TYPEMISMATCH,
          "VariantChangeType(bad str->I4)");
    VariantClear(&a);

    a.vt = VT_R8; a.dblVal = 1e20;
    CHECK(VariantChangeType(&r, &a, 0, VT_I4) == DISP_E_OVERFLOW,
          "VariantChangeType(1e20->I4)");

    /* Arithmetic error codes */
    a.vt = VT_I4; a.lVal = 10;
    b.vt = VT_I4; b.lVal = 0;
#ifdef _WIN64
    CHECK(VarDiv(&a, &b, &r) == DISP_E_DIVBYZERO, "VarDiv(10/0)");
#else
    CHECK(VarDiv(&a, &b, &r) == DISP_E_OVERFLOW, "VarDiv(10/0)");
#endif
    CHECK(VarIdiv(&a, &b, &r) == DISP_E_DIVBYZERO, "VarIdiv(10/0)");
    CHECK(VarMod(&a, &b, &r) == DISP_E_DIVBYZERO, "VarMod(10%%0)");

    a.vt = VT_I4; a.lVal = 2147483647;
    b.vt = VT_I4; b.lVal = 1;
    CHECK(VarAdd(&a, &b, &r) == S_OK && r.vt == VT_R8, "VarAdd(INT_MAX+1 -> R8)");

    a.vt = VT_NULL; b.vt = VT_I4; b.lVal = 1;
    CHECK(VarCmp(&a, &b, LOCALE_USER_DEFAULT, 0) == (HRESULT)VARCMP_NULL, "VarCmp(NULL)");

    /* SafeArray errors */
    {
        void *pdata = NULL;
        LONG lb = 0, ub = 0;
        VARTYPE vt = 0;
        GUID iid;
        SAFEARRAYBOUND sab = { 4, 0 };
        SAFEARRAY *sa = SafeArrayCreate(VT_I4, 1, &sab);

        CHECK(SafeArrayAccessData(NULL, &pdata) == E_INVALIDARG, "SafeArrayAccessData(NULL)");
        CHECK(SafeArrayUnaccessData(NULL) == E_INVALIDARG, "SafeArrayUnaccessData(NULL)");
        CHECK(SafeArrayGetDim(NULL) == 0, "SafeArrayGetDim(NULL)");
        CHECK(SafeArrayGetVartype(NULL, &vt) == E_INVALIDARG, "SafeArrayGetVartype(NULL)");
        CHECK(sa != NULL, "SafeArrayCreate(VT_I4)");
        if (sa) {
            CHECK(SafeArrayGetLBound(sa, 0, &lb) == DISP_E_BADINDEX, "SafeArrayGetLBound(dim 0)");
            CHECK(SafeArrayGetUBound(sa, 2, &ub) == DISP_E_BADINDEX, "SafeArrayGetUBound(dim 2)");
            CHECK(SafeArrayGetIID(sa, &iid) == E_INVALIDARG, "SafeArrayGetIID(non-IID sa)");
            CHECK(SafeArrayLock(sa) == S_OK, "SafeArrayLock");
            CHECK(SafeArrayDestroy(sa) == DISP_E_ARRAYISLOCKED, "SafeArrayDestroy(locked)");
            CHECK(SafeArrayUnlock(sa) == S_OK, "SafeArrayUnlock");
            CHECK(SafeArrayDestroy(sa) == S_OK, "SafeArrayDestroy(valid)");
        }
    }

    /* usrmarshal: BSTR round-trip + FADF_HAVEIID wire VT==0 + FADF_STATIC reuse */
    {
        HMODULE oa = GetModuleHandleA("oleaut32.dll");
        typedef ULONG (WINAPI *bstr_sz_t)(ULONG *, ULONG, BSTR *);
        typedef BYTE *(WINAPI *bstr_mr_t)(ULONG *, BYTE *, BSTR *);
        typedef BYTE *(WINAPI *bstr_um_t)(ULONG *, BYTE *, BSTR *);
        typedef ULONG (WINAPI *sa_sz_t)(ULONG *, ULONG, SAFEARRAY **);
        typedef BYTE *(WINAPI *sa_mr_t)(ULONG *, BYTE *, SAFEARRAY **);
        typedef BYTE *(WINAPI *sa_um_t)(ULONG *, BYTE *, SAFEARRAY **);

        bstr_sz_t pBSz = (bstr_sz_t)gpa(oa, "BSTR_UserSize");
        bstr_mr_t pBMr = (bstr_mr_t)gpa(oa, "BSTR_UserMarshal");
        bstr_um_t pBUm = (bstr_um_t)gpa(oa, "BSTR_UserUnmarshal");
        sa_sz_t   pSSz = (sa_sz_t)gpa(oa, "LPSAFEARRAY_UserSize");
        sa_mr_t   pSMr = (sa_mr_t)gpa(oa, "LPSAFEARRAY_UserMarshal");
        sa_um_t   pSUm = (sa_um_t)gpa(oa, "LPSAFEARRAY_UserUnmarshal");

        if (pBSz && pBMr && pBUm) {
            ULONG fl = 0x0003 /* MSHCTX_INPROC */;
            BSTR src = SysAllocString(L"hello786"), dst = NULL;
            ULONG sz = pBSz(&fl, 0, &src);
            BYTE *buf = (BYTE *)calloc(1, sz + 16);
            CHECK(sz >= 24 && buf != NULL, "BSTR_UserSize=%lu", (unsigned long)sz);
            if (buf) {
                BYTE *end = pBMr(&fl, buf, &src);
                CHECK(end > buf && (ULONG)(end - buf) <= sz, "BSTR_UserMarshal");
                pBUm(&fl, buf, &dst);
                CHECK(dst && wcscmp(dst, L"hello786") == 0, "BSTR_UserUnmarshal round-trip");
                SysFreeString(dst);
                free(buf);
            }
            SysFreeString(src);
        }

        if (pSSz && pSMr && pSUm) {
            ULONG fl = 0x0003;
            SAFEARRAYBOUND sab = { 3, 0 };
            /* FADF_HAVEIID wire VT field at +0x12 (cLocks|vt<<16 DWORD at +0x10) must have vt == 0 */
            GUID iid_unk = { 0x00000000, 0x0000, 0x0000, { 0xC0,0x00,0x00,0x00,0x00,0x00,0x00,0x46 } };
            SAFEARRAY *sa_iid = SafeArrayCreateEx(VT_UNKNOWN, 1, &sab, &iid_unk);
            CHECK(sa_iid != NULL, "SafeArrayCreateEx(VT_UNKNOWN, IID)");
            if (sa_iid) {
                ULONG sz = pSSz(&fl, 0, &sa_iid);
                BYTE *buf = (BYTE *)calloc(1, sz + 16);
                if (buf) {
                    pSMr(&fl, buf, &sa_iid);
                    /* Wire layout: [0]=refid [4]=cDims32 [8]=cDims16|fFeatures16 [12]=cbElements [16]=cLocks16|vt16 */
                    USHORT wire_vt = 0;
                    memcpy(&wire_vt, buf + 18, 2);
                    CHECK(wire_vt == 0, "FADF_HAVEIID wire vt=%#x expected 0", (unsigned)wire_vt);
                    free(buf);
                }
                SafeArrayDestroy(sa_iid);
            }

            /* FADF_STATIC reuse: unmarshaling VT_UI4 into static VT_I8 reuses descriptor and pvData */
            SAFEARRAY *sa_src = SafeArrayCreate(VT_UI4, 1, &sab);
            SAFEARRAY *sa_dst = SafeArrayCreate(VT_I8, 1, &sab);
            if (sa_src && sa_dst) {
                ((DWORD *)sa_src->pvData)[0] = 0x11223344u;
                ((DWORD *)sa_src->pvData)[1] = 0x55667788u;
                ((DWORD *)sa_src->pvData)[2] = 0x99AABBCCu;
                sa_dst->fFeatures |= FADF_STATIC;
                SAFEARRAY *orig_sa = sa_dst;
                void *orig_data = sa_dst->pvData;
                ULONG sz = pSSz(&fl, 0, &sa_src);
                BYTE *buf = (BYTE *)calloc(1, sz + 16);
                if (buf) {
                    pSMr(&fl, buf, &sa_src);
                    pSUm(&fl, buf, &sa_dst);
                    VARTYPE uvt = 0;
                    SafeArrayGetVartype(sa_dst, &uvt);
                    CHECK(sa_dst == orig_sa, "FADF_STATIC SAFEARRAY descriptor reused");
                    CHECK(sa_dst->pvData == orig_data, "FADF_STATIC SAFEARRAY pvData reused");
                    CHECK(uvt == VT_UI4 && ((DWORD *)sa_dst->pvData)[1] == 0x55667788u,
                          "FADF_STATIC unmarshaled vt=%u val=%#lx", (unsigned)uvt, (unsigned long)((DWORD *)sa_dst->pvData)[1]);
                    free(buf);
                }
                sa_dst->fFeatures &= ~FADF_STATIC;
                SafeArrayDestroy(sa_dst);
                SafeArrayDestroy(sa_src);
            }
        }
    }
}

/* =========================================================================
 * 8. msi error codes
 * ========================================================================= */
static void test_msi(void)
{
    HMODULE m = LoadLibraryA("msi.dll");
    CHECK(m != NULL, "LoadLibrary(msi.dll)");
    if (!m) return;

    typedef UINT (WINAPI *open_t)(const WCHAR *, const WCHAR *, ULONG *);
    typedef UINT (WINAPI *close_t)(ULONG);
    typedef UINT (WINAPI *oview_t)(ULONG, const WCHAR *, ULONG *);
    typedef UINT (WINAPI *vexec_t)(ULONG, ULONG);
    typedef UINT (WINAPI *vfetch_t)(ULONG, ULONG *);
    typedef ULONG (WINAPI *crec_t)(UINT);
    typedef UINT (WINAPI *rfcnt_t)(ULONG);
    typedef UINT (WINAPI *rss_t)(ULONG, UINT, const WCHAR *);
    typedef UINT (WINAPI *rgs_t)(ULONG, UINT, WCHAR *, DWORD *);
    typedef UINT (WINAPI *rsi_t)(ULONG, UINT, int);
    typedef UINT (WINAPI *gpinfo_t)(const WCHAR *, const WCHAR *, WCHAR *, DWORD *);
    typedef int  (WINAPI *qpst_t)(const WCHAR *);
    typedef UINT (WINAPI *gfver_t)(const WCHAR *, WCHAR *, DWORD *, WCHAR *, DWORD *);

    open_t   pOpen  = (open_t)gpa(m, "MsiOpenDatabaseW");
    close_t  pClose = (close_t)gpa(m, "MsiCloseHandle");
    oview_t  pOView = (oview_t)gpa(m, "MsiDatabaseOpenViewW");
    vexec_t  pVExec = (vexec_t)gpa(m, "MsiViewExecute");
    vfetch_t pVFet  = (vfetch_t)gpa(m, "MsiViewFetch");
    crec_t   pCRec  = (crec_t)gpa(m, "MsiCreateRecord");
    rfcnt_t  pRFCnt = (rfcnt_t)gpa(m, "MsiRecordGetFieldCount");
    rss_t    pRSS   = (rss_t)gpa(m, "MsiRecordSetStringW");
    rgs_t    pRGS   = (rgs_t)gpa(m, "MsiRecordGetStringW");
    rsi_t    pRSI   = (rsi_t)gpa(m, "MsiRecordSetInteger");
    gpinfo_t pGPInf = (gpinfo_t)gpa(m, "MsiGetProductInfoW");
    qpst_t   pQPSt  = (qpst_t)gpa(m, "MsiQueryProductStateW");
    gfver_t  pGFVer = (gfver_t)gpa(m, "MsiGetFileVersionW");

    CHECK(pOpen && pClose && pOView && pVExec && pVFet && pCRec && pRFCnt && pRSS && pRGS && pRSI && pGPInf && pQPSt && pGFVer,
          "msi exports");

    if (pOpen && pClose) {
        ULONG hdb = 0;
        CHECK(pOpen(NULL, (const WCHAR *)(uintptr_t)0, &hdb) == ERROR_INVALID_PARAMETER,
              "MsiOpenDatabaseW(NULL path)");
        UINT r = pOpen(L"Z:\\no_such_db_786.msi", (const WCHAR *)(uintptr_t)0, &hdb);
        CHECK(r == ERROR_OPEN_FAILED || r == ERROR_FILE_NOT_FOUND, "MsiOpenDatabaseW(missing) = %u", r);
        CHECK(pClose(0) == ERROR_SUCCESS, "MsiCloseHandle(0) = %u", pClose(0));
        CHECK(pClose(0xDEADBEEF) == ERROR_INVALID_HANDLE, "MsiCloseHandle(bad)");
    }
    if (pOView && pVExec && pVFet) {
        ULONG h = 0;
        CHECK(pOView(0, L"SELECT * FROM T", &h) == ERROR_INVALID_HANDLE, "MsiDatabaseOpenViewW(0)");
        CHECK(pVExec(0, 0) == ERROR_INVALID_HANDLE, "MsiViewExecute(0)");
        CHECK(pVFet(0, &h) == ERROR_INVALID_HANDLE, "MsiViewFetch(0)");
    }
    if (pCRec && pRFCnt && pRSS && pRGS && pRSI && pClose) {
        CHECK(pRFCnt(0) == 0xFFFFFFFFu, "MsiRecordGetFieldCount(0)");
        CHECK(pRSS(0, 1, L"x") == ERROR_INVALID_HANDLE, "MsiRecordSetStringW(0)");
        ULONG rec = pCRec(2);
        CHECK(rec != 0, "MsiCreateRecord(2)");
        if (rec) {
            WCHAR tiny[2];
            DWORD sz = 2;
            CHECK(pRSS(rec, 1, L"LongString786") == ERROR_SUCCESS, "MsiRecordSetStringW(valid)");
            CHECK(pRGS(rec, 1, tiny, &sz) == ERROR_MORE_DATA && sz == 13,
                  "MsiRecordGetStringW(tiny) sz=%lu", (unsigned long)sz);
            CHECK(pRSI(rec, 99, 1) == ERROR_INVALID_PARAMETER, "MsiRecordSetInteger(oob field)");
            CHECK(pClose(rec) == ERROR_SUCCESS, "MsiCloseHandle(rec)");
        }
    }
    if (pGPInf && pQPSt && pGFVer) {
        WCHAR buf[64];
        DWORD sz = 64;
        CHECK(pGPInf(L"{00000000-0000-0000-0000-000000000000}", L"ProductName", buf, &sz) == ERROR_UNKNOWN_PRODUCT,
              "MsiGetProductInfoW(unknown)");
        CHECK(pQPSt(L"{00000000-0000-0000-0000-000000000000}") == -1 /* INSTALLSTATE_UNKNOWN */,
              "MsiQueryProductStateW(unknown)");
        DWORD vsz = 64, lsz = 64;
        WCHAR lbuf[64];
        CHECK(pGFVer(L"Z:\\no_such_file_786.dll", buf, &vsz, lbuf, &lsz) == ERROR_FILE_NOT_FOUND,
              "MsiGetFileVersionW(missing)");
    }

    FreeLibrary(m);
}

/* =========================================================================
 * 9. ole32 storage error codes
 * ========================================================================= */
static void test_ole32_storage(void)
{
    IStorage *stg = NULL;
    IStream *stm = NULL;
    HRESULT hr;

    hr = StgOpenStorage(L"Z:\\no_such_stg_786.stg", NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
    CHECK(hr == STG_E_FILENOTFOUND, "StgOpenStorage(missing) hr=%#lx", (unsigned long)hr);

    hr = StgOpenStorage(NULL, NULL, STGM_READ | STGM_SHARE_DENY_WRITE, NULL, 0, &stg);
    CHECK(hr == STG_E_INVALIDNAME || hr == STG_E_INVALIDPOINTER,
          "StgOpenStorage(NULL name) hr=%#lx", (unsigned long)hr);

    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, NULL);
    CHECK(hr == STG_E_INVALIDPOINTER, "StgCreateDocfile(NULL out) hr=%#lx", (unsigned long)hr);

    hr = StgCreateDocfile(NULL, STGM_READ | STGM_CREATE | STGM_SHARE_EXCLUSIVE, 0, &stg);
    CHECK(hr == STG_E_INVALIDFLAG, "StgCreateDocfile(READ|CREATE) hr=%#lx", (unsigned long)hr);

    hr = StgIsStorageFile(L"Z:\\no_such_stg_786.stg");
    CHECK(hr == STG_E_FILENOTFOUND, "StgIsStorageFile(missing) hr=%#lx", (unsigned long)hr);

    hr = CreateStreamOnHGlobal(NULL, TRUE, NULL);
    CHECK(hr == E_INVALIDARG || hr == E_POINTER, "CreateStreamOnHGlobal(NULL out) hr=%#lx", (unsigned long)hr);

    /* Temporary docfile operations */
    hr = StgCreateDocfile(NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE | STGM_DELETEONRELEASE, 0, &stg);
    CHECK(hr == S_OK && stg != NULL, "StgCreateDocfile(temp) hr=%#lx", (unsigned long)hr);
    if (hr == S_OK && stg) {
        STATSTG stat;
        hr = stg->lpVtbl->OpenStream(stg, L"NoSuchStream", NULL, STGM_READ | STGM_SHARE_EXCLUSIVE, 0, &stm);
        CHECK(hr == STG_E_FILENOTFOUND, "IStorage::OpenStream(missing) hr=%#lx", (unsigned long)hr);

        hr = stg->lpVtbl->CreateStream(stg, NULL, STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(hr == STG_E_INVALIDNAME || hr == STG_E_INVALIDPOINTER,
              "IStorage::CreateStream(NULL name) hr=%#lx", (unsigned long)hr);

        hr = stg->lpVtbl->CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 1, 0, &stm);
        CHECK(hr == STG_E_INVALIDPARAMETER, "IStorage::CreateStream(res1!=0) hr=%#lx", (unsigned long)hr);

        hr = stg->lpVtbl->CreateStream(stg, L"S1", STGM_CREATE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(hr == S_OK && stm != NULL, "IStorage::CreateStream(S1) hr=%#lx", (unsigned long)hr);
        if (stm) {
            LARGE_INTEGER zero = { { 0, 0 } };
            ULARGE_INTEGER np = { { 0, 0 } };
            CHECK(stm->lpVtbl->Seek(stm, zero, 99, &np) == STG_E_INVALIDFUNCTION,
                  "IStream::Seek(bad origin)");
            CHECK(stm->lpVtbl->Stat(stm, NULL, 0) == STG_E_INVALIDPOINTER,
                  "IStream::Stat(NULL)");
            stm->lpVtbl->Release(stm);
            stm = NULL;
        }

        hr = stg->lpVtbl->CreateStream(stg, L"S1", STGM_FAILIFTHERE | STGM_READWRITE | STGM_SHARE_EXCLUSIVE, 0, 0, &stm);
        CHECK(hr == STG_E_FILEALREADYEXISTS, "IStorage::CreateStream(dup) hr=%#lx", (unsigned long)hr);

        CHECK(stg->lpVtbl->DestroyElement(stg, L"NoSuchEl") == STG_E_FILENOTFOUND,
              "IStorage::DestroyElement(missing)");
        CHECK(stg->lpVtbl->RenameElement(stg, L"NoSuchEl", L"NewEl") == STG_E_FILENOTFOUND,
              "IStorage::RenameElement(missing)");
        CHECK(stg->lpVtbl->Stat(stg, NULL, 0) == STG_E_INVALIDPOINTER, "IStorage::Stat(NULL)");
        CHECK(stg->lpVtbl->Stat(stg, &stat, 99) == STG_E_INVALIDFLAG, "IStorage::Stat(bad flag)");
        stg->lpVtbl->Release(stg);
    }
}

/* =========================================================================
 * 10. rsaenh (CALG_MD4 / CALG_RC2 / CALG_MAC / CALG_HMAC error codes)
 * ========================================================================= */
static void test_rsaenh(void)
{
    HCRYPTPROV prov = 0;
    HCRYPTHASH h = 0;
    HCRYPTKEY key = 0;
    DWORD len = 0;
    BYTE out[32];

    CHECK(CryptAcquireContextW(&prov, NULL, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextW(ENHANCED) err=%#lx", (unsigned long)GetLastError());
    if (!prov) return;

    /* Bad algid */
    SetLastError(0);
    CHECK(!CryptCreateHash(prov, 0xFFFF, 0, 0, &h) && GetLastError() == (DWORD)NTE_BAD_ALGID,
          "CryptCreateHash(bad alg) err=%#lx", (unsigned long)GetLastError());

    /* CALG_MD4 + size query + ERROR_MORE_DATA + NTE_BAD_HASH_STATE after finish */
    CHECK(CryptCreateHash(prov, CALG_MD4, 0, 0, &h), "CryptCreateHash(CALG_MD4)");
    if (h) {
        static const BYTE md4_abc[16] = {
            0xa4,0x48,0x01,0x7a,0xaf,0x21,0xd8,0x52,0x5f,0xc1,0x0a,0xe8,0x7a,0xa6,0x72,0x9d
        };
        CHECK(CryptHashData(h, (const BYTE *)"abc", 3, 0), "MD4 CryptHashData");
        len = 0;
        CHECK(CryptGetHashParam(h, HP_HASHVAL, NULL, &len, 0) && len == 16,
              "MD4 HP_HASHVAL size query len=%lu", (unsigned long)len);
        len = 4;
        SetLastError(0);
        CHECK(!CryptGetHashParam(h, HP_HASHVAL, out, &len, 0) && GetLastError() == ERROR_MORE_DATA && len == 16,
              "MD4 HP_HASHVAL tiny buf err=%lu len=%lu", (unsigned long)GetLastError(), (unsigned long)len);
        len = sizeof(out);
        CHECK(CryptGetHashParam(h, HP_HASHVAL, out, &len, 0) && len == 16 && memcmp(out, md4_abc, 16) == 0,
              "MD4('abc') digest match");
        SetLastError(0);
        CHECK(!CryptHashData(h, (const BYTE *)"x", 1, 0) &&
              (GetLastError() == (DWORD)NTE_BAD_HASH_STATE || GetLastError() == (DWORD)NTE_BAD_HASH),
              "MD4 CryptHashData(after finish) err=%#lx", (unsigned long)GetLastError());
        CHECK(CryptDestroyHash(h), "CryptDestroyHash(MD4)");
        h = 0;
    }

    /* CALG_MAC / CALG_HMAC without key -> NTE_BAD_KEY */
    SetLastError(0);
    CHECK(!CryptCreateHash(prov, CALG_MAC, 0, 0, &h) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "CryptCreateHash(CALG_MAC, key=0) err=%#lx", (unsigned long)GetLastError());
    SetLastError(0);
    CHECK(!CryptCreateHash(prov, CALG_HMAC, 0, 0, &h) && GetLastError() == (DWORD)NTE_BAD_KEY,
          "CryptCreateHash(CALG_HMAC, key=0) err=%#lx", (unsigned long)GetLastError());

    /* CALG_RC2 key + CALG_MAC + CALG_HMAC */
    CHECK(CryptGenKey(prov, CALG_RC2, CRYPT_EXPORTABLE, &key), "CryptGenKey(CALG_RC2)");
    if (key) {
        ALG_ID alg = 0;
        len = sizeof(alg);
        CHECK(CryptGetKeyParam(key, KP_ALGID, (BYTE *)&alg, &len, 0) && alg == CALG_RC2,
              "RC2 KP_ALGID=%#x", (unsigned)alg);
        SetLastError(0);
        len = sizeof(out);
        CHECK(!CryptGetKeyParam(key, 0xFFFF, out, &len, 0) && GetLastError() == (DWORD)NTE_BAD_TYPE,
              "RC2 KP bad param err=%#lx", (unsigned long)GetLastError());

        /* CALG_MAC with RC2 key */
        CHECK(CryptCreateHash(prov, CALG_MAC, key, 0, &h), "CryptCreateHash(CALG_MAC, RC2)");
        if (h) {
            CHECK(CryptHashData(h, (const BYTE *)"12345678", 8, 0), "CALG_MAC CryptHashData");
            len = sizeof(out);
            CHECK(CryptGetHashParam(h, HP_HASHVAL, out, &len, 0) && len == 8,
                  "CALG_MAC len=%lu", (unsigned long)len);
            CryptDestroyHash(h);
            h = 0;
        }

        /* CALG_HMAC with RC2 key + SHA1 */
        CHECK(CryptCreateHash(prov, CALG_HMAC, key, 0, &h), "CryptCreateHash(CALG_HMAC, RC2)");
        if (h) {
            HMAC_INFO hi;
            memset(&hi, 0, sizeof(hi));
            hi.HashAlgid = CALG_SHA1;
            CHECK(CryptSetHashParam(h, HP_HMAC_INFO, (const BYTE *)&hi, 0), "HP_HMAC_INFO(SHA1)");
            CHECK(CryptHashData(h, (const BYTE *)"test", 4, 0), "CALG_HMAC CryptHashData");
            len = sizeof(out);
            CHECK(CryptGetHashParam(h, HP_HASHVAL, out, &len, 0) && len == 20,
                  "CALG_HMAC(SHA1) len=%lu", (unsigned long)len);
            CryptDestroyHash(h);
            h = 0;
        }

        CHECK(CryptDestroyKey(key), "CryptDestroyKey(RC2)");
    }

    SetLastError(0);
    CHECK(!CryptDestroyKey(0), "CryptDestroyKey(0)");
    CHECK(CryptReleaseContext(prov, 0), "CryptReleaseContext(valid)");
    {
        HCRYPTPROV prov2 = 0;
        if (CryptAcquireContextW(&prov2, NULL, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_VERIFYCONTEXT)) {
            SetLastError(0);
            CHECK(!CryptReleaseContext(prov2, 1) && GetLastError() == (DWORD)NTE_BAD_FLAGS,
                  "CryptReleaseContext(bad flags) err=%#lx", (unsigned long)GetLastError());
            CryptReleaseContext(prov2, 0);
        }
    }
}

/* =========================================================================
 * 11. msxml3 / xmllite error codes
 * ========================================================================= */
static void test_msxml3_xmllite(void)
{
    /* xmllite */
    {
        static const GUID kIID_IXmlReader = { 0x7279FC81, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
        static const GUID kIID_IXmlWriter = { 0x7279FC88, 0x709D, 0x4095, { 0xB6,0x3D,0x69,0xFE,0x4B,0x0D,0x90,0x30 } };
        static const GUID kIID_Bad        = { 0x22222222, 0x3333, 0x4444, { 0x55,0x66,0x77,0x88,0x99,0xAA,0xBB,0xCC } };

        HMODULE xl = LoadLibraryA("xmllite.dll");
        CHECK(xl != NULL, "LoadLibrary(xmllite.dll)");
        if (xl) {
            typedef HRESULT (WINAPI *cxr_t)(const GUID *, void **, void *);
            typedef HRESULT (WINAPI *cxw_t)(const GUID *, void **, void *);
            cxr_t pCR = (cxr_t)gpa(xl, "CreateXmlReader");
            cxw_t pCW = (cxw_t)gpa(xl, "CreateXmlWriter");
            CHECK(pCR && pCW, "xmllite exports");

            if (pCR) {
                void *r = NULL;
                CHECK(pCR(&kIID_IXmlReader, NULL, NULL) == E_INVALIDARG, "CreateXmlReader(NULL out)");
                CHECK(pCR(&kIID_Bad, &r, NULL) == E_NOINTERFACE, "CreateXmlReader(bad iid)");
                HRESULT hr = pCR(&kIID_IXmlReader, &r, NULL);
                CHECK(hr == S_OK && r != NULL, "CreateXmlReader(valid) hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && r) {
                    typedef HRESULT (WINAPI *setin_t)(void *, void *);
                    typedef HRESULT (WINAPI *gprop_t)(void *, UINT, LONG_PTR *);
                    typedef HRESULT (WINAPI *sprop_t)(void *, UINT, LONG_PTR);
                    typedef HRESULT (WINAPI *read_t)(void *, UINT *);
                    typedef HRESULT (WINAPI *mva_t)(void *, const WCHAR *, const WCHAR *);
                    setin_t pSetIn = (setin_t)((ComObj *)r)->vtbl[3];
                    gprop_t pGProp = (gprop_t)((ComObj *)r)->vtbl[4];
                    sprop_t pSProp = (sprop_t)((ComObj *)r)->vtbl[5];
                    read_t  pRead  = (read_t)((ComObj *)r)->vtbl[6];
                    mva_t   pMvA   = (mva_t)((ComObj *)r)->vtbl[10];

                    LONG_PTR pv = 0;
                    UINT nt = 0;
                    CHECK(pSProp(r, 999, 0) == E_NOTIMPL, "IXmlReader::SetProperty(unknown)");
                    CHECK(pGProp(r, 999, &pv) == E_NOTIMPL, "IXmlReader::GetProperty(unknown)");
                    CHECK(pSProp(r, 1 /* ConformanceLevel */, 99) == E_INVALIDARG, "IXmlReader::SetProperty(bad ConformanceLevel)");
                    CHECK(pSProp(r, 4 /* DtdProcessing */, 99) == E_INVALIDARG, "IXmlReader::SetProperty(bad DtdProcessing)");
                    CHECK(pGProp(r, 1, NULL) == E_INVALIDARG, "IXmlReader::GetProperty(NULL out)");
                    CHECK(pMvA(r, NULL, NULL) == E_INVALIDARG, "IXmlReader::MoveToAttributeByName(NULL)");

                    /* Malformed XML stream -> Read fails */
                    IStream *stm = NULL;
                    if (CreateStreamOnHGlobal(NULL, TRUE, &stm) == S_OK && stm) {
                        const char *badxml = "<root><unclosed></root>";
                        ULONG wr = 0;
                        LARGE_INTEGER z = { { 0, 0 } };
                        stm->lpVtbl->Write(stm, badxml, (ULONG)strlen(badxml), &wr);
                        stm->lpVtbl->Seek(stm, z, STREAM_SEEK_SET, NULL);
                        CHECK(pSetIn(r, stm) == S_OK, "IXmlReader::SetInput");
                        HRESULT rhr = S_OK;
                        for (int k = 0; k < 10 && rhr == S_OK; k++) rhr = pRead(r, &nt);
                        CHECK(FAILED(rhr), "IXmlReader::Read(malformed) hr=%#lx", (unsigned long)rhr);
                        stm->lpVtbl->Release(stm);
                    }
                    com_rel(r);
                }
            }
            if (pCW) {
                void *w = NULL;
                CHECK(pCW(&kIID_IXmlWriter, NULL, NULL) == E_INVALIDARG, "CreateXmlWriter(NULL out)");
                CHECK(pCW(&kIID_Bad, &w, NULL) == E_NOINTERFACE, "CreateXmlWriter(bad iid)");
                HRESULT hr = pCW(&kIID_IXmlWriter, &w, NULL);
                CHECK(hr == S_OK && w != NULL, "CreateXmlWriter(valid) hr=%#lx", (unsigned long)hr);
                if (hr == S_OK && w) {
                    typedef HRESULT (WINAPI *sprop_t)(void *, UINT, LONG_PTR);
                    typedef HRESULT (WINAPI *wse_t)(void *, const WCHAR *, const WCHAR *, const WCHAR *);
                    sprop_t pSProp = (sprop_t)((ComObj *)w)->vtbl[5];
                    wse_t   pWSE   = (wse_t)((ComObj *)w)->vtbl[23];
                    CHECK(pSProp(w, 999, 0) == E_NOTIMPL, "IXmlWriter::SetProperty(unknown)");
                    CHECK(FAILED(pWSE(w, NULL, L"a", NULL)), "IXmlWriter::WriteStartElement(no output)");
                    com_rel(w);
                }
            }
            FreeLibrary(xl);
        }
    }

    /* msxml3 DOMDocument30 */
    {
        static const GUID kCLSID_DOMDocument30  = { 0xF5078F32, 0xC551, 0x11D3, { 0x89,0xB9,0x00,0x00,0xF8,0x1F,0xE2,0x21 } };
        static const GUID kIID_IXMLDOMDocument  = { 0x2933BF81, 0x7B36, 0x11D2, { 0xB2,0x0E,0x00,0xC0,0x4F,0x98,0x3E,0x60 } };

        HRESULT cihr = CoInitializeEx(NULL, COINIT_MULTITHREADED);
        void *doc = NULL;
        HRESULT hr = CoCreateInstance(&kCLSID_DOMDocument30, NULL, CLSCTX_INPROC_SERVER, &kIID_IXMLDOMDocument, &doc);
        CHECK(hr == S_OK && doc != NULL, "CoCreateInstance(DOMDocument30) hr=%#lx", (unsigned long)hr);
        if (hr == S_OK && doc) {
            /* IXMLDOMNode/Document vtable indices:
               37=selectSingleNode, 44=get_documentElement, 46=createElement,
               51=createAttribute, 64=get_parseError, 65=loadXML */
            typedef HRESULT (WINAPI *sel1_t)(void *, BSTR, void **);
            typedef HRESULT (WINAPI *gde_t)(void *, void **);
            typedef HRESULT (WINAPI *celem_t)(void *, BSTR, void **);
            typedef HRESULT (WINAPI *cattr_t)(void *, BSTR, void **);
            typedef HRESULT (WINAPI *gpe_t)(void *, void **);
            typedef HRESULT (WINAPI *lxml_t)(void *, BSTR, VARIANT_BOOL *);

            sel1_t  pSel1  = (sel1_t)((ComObj *)doc)->vtbl[37];
            gde_t   pGDE   = (gde_t)((ComObj *)doc)->vtbl[44];
            celem_t pCElem = (celem_t)((ComObj *)doc)->vtbl[46];
            cattr_t pCAttr = (cattr_t)((ComObj *)doc)->vtbl[51];
            gpe_t   pGPE   = (gpe_t)((ComObj *)doc)->vtbl[64];
            lxml_t  pLXML  = (lxml_t)((ComObj *)doc)->vtbl[65];

            VARIANT_BOOL ok = VARIANT_TRUE;
            BSTR bad = SysAllocString(L"<bad><xml>");
            hr = pLXML(doc, bad, &ok);
            SysFreeString(bad);
            CHECK(hr == S_FALSE && ok == VARIANT_FALSE, "DOMDocument30::loadXML(bad) hr=%#lx ok=%d", (unsigned long)hr, (int)ok);

            void *pe = NULL;
            if (pGPE(doc, &pe) == S_OK && pe) {
                typedef HRESULT (WINAPI *gec_t)(void *, LONG *);
                gec_t pGEC = (gec_t)((ComObj *)pe)->vtbl[7];
                LONG ec = 0;
                CHECK(pGEC(pe, &ec) == S_OK && ec != 0, "IXMLDOMParseError::get_errorCode=%#lx", (unsigned long)ec);
                com_rel(pe);
            }

            BSTR good = SysAllocString(L"<ok a='1'/>");
            ok = VARIANT_FALSE;
            hr = pLXML(doc, good, &ok);
            SysFreeString(good);
            CHECK(hr == S_OK && ok == VARIANT_TRUE, "DOMDocument30::loadXML(good)");

            void *node = NULL;
            CHECK(pGDE(doc, NULL) == E_INVALIDARG, "get_documentElement(NULL)");
            CHECK(pCElem(doc, NULL, &node) == E_INVALIDARG, "createElement(NULL)");
            BSTR aname = SysAllocString(L"attr");
            CHECK(pCAttr(doc, aname, NULL) == E_INVALIDARG, "createAttribute(NULL out)");
            SysFreeString(aname);
            CHECK(pSel1(doc, NULL, &node) == E_INVALIDARG, "selectSingleNode(NULL)");
            BSTR badx = SysAllocString(L"///invalid[[[");
            CHECK(FAILED(pSel1(doc, badx, &node)), "selectSingleNode(bad xpath)");
            SysFreeString(badx);

            com_rel(doc);
        }
        if (SUCCEEDED(cihr)) CoUninitialize();
    }
}

int main(void)
{
    test_ws2_32();
    test_dnsapi();
    test_secur32_schannel();
    test_dinput8();
    test_crt();
    test_ntdll_kernel32();
    test_oleaut32();
    test_msi();
    test_ole32_storage();
    test_rsaenh();
    test_msxml3_xmllite();

    if (g_fails) {
        fprintf(stderr, "WIN26100_ERRCODES_786 FAILED: %d/%d checks failed\n", g_fails, g_checks);
        return 1;
    }
    printf("WIN26100_ERRCODES_786 OK (%d checks)\n", g_checks);
    return 0;
}
