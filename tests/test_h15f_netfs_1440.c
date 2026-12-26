/*
 * Regression tests for Hunt-15 Priority #3B Networking & Filesystem/Pipes (H15F-1..11):
 *   H15F-1:  ProcessSocketNotifications on ST_LISTENING TCP sockets (level, edge, CF_DEFER, accept drain)
 *   H15F-2:  WSAPoll on fresh unconnected / bound-only SOCK_STREAM sockets (timeout 0, not spurious POLLHUP)
 *   H15F-3:  Schannel InitializeSecurityContext serialization across unlocked ask_revocation() wait
 *   H15F-4:  FindFirstFileW/A find_literal rejects ':', '|', <0x20 and hides ADS sidecars via tt_dir_hides()
 *   H15F-5:  NtFsControlFile(FSCTL_PIPE_WAIT) Timeout=0 non-blocking and positive absolute FILETIME deadline
 *   H15F-6:  In-process TransactNamedPipe preserves ERROR_NOACCESS instead of clobbering into ERROR_NO_DATA
 *   H15F-7:  In-process sync byte-mode pipe write (action==3) honors FILE_SYNCHRONOUS_IO_ALERT APCs + handle busy
 *   H15F-8:  PathCchAddExtension empty/"." at exact cap; PathCchRenameExtension validates before mutating path
 *   H15F-9:  WinINet InternetWriteFile decrements hp->writes when async post_job fails on concurrent close
 *   H15F-10: setsockopt concurrent rcv_opts RMW (IP_RECVTOS/IP_RECVECN, IPV6_RECVTCLASS/IPV6_RECVECN)
 *   H15F-11: FSCTL_SET_REPARSE_POINT replacing existing symlink preserves reparse_data_map stream data
 */
#define _WIN32_WINNT 0x0A00
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <windows.h>
#include <winternl.h>
#include <winioctl.h>
#include <wininet.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <pathcch.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int g_fails;
#define CHECK(c, ...) do { \
    if (!(c)) { \
        g_fails++; \
        printf("FAIL line %d: ", __LINE__); \
        printf(__VA_ARGS__); \
        printf(" (gle=%lu wsa=%d)\n", GetLastError(), WSAGetLastError()); \
        fflush(stdout); \
    } \
} while (0)

#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((NTSTATUS)0x00000000L)
#endif
#ifndef STATUS_IO_TIMEOUT
#define STATUS_IO_TIMEOUT ((NTSTATUS)0xC00000B5L)
#endif
#ifndef FSCTL_PIPE_WAIT
#define FSCTL_PIPE_WAIT 0x00110018u
#endif
#ifndef FSCTL_SET_REPARSE_POINT
#define FSCTL_SET_REPARSE_POINT 0x000900A4u
#endif
#ifndef FSCTL_DELETE_REPARSE_POINT
#define FSCTL_DELETE_REPARSE_POINT 0x000900ACu
#endif
#ifndef IO_REPARSE_TAG_SYMLINK
#define IO_REPARSE_TAG_SYMLINK 0xA000000Cu
#endif
#ifndef STRSAFE_E_INSUFFICIENT_BUFFER
#define STRSAFE_E_INSUFFICIENT_BUFFER ((HRESULT)0x8007007AL)
#endif
#ifndef IP_RECVTOS
#define IP_RECVTOS 40
#endif
#ifndef IP_RECVECN
#define IP_RECVECN 50
#endif
#ifndef IPV6_RECVTCLASS
#define IPV6_RECVTCLASS 40
#endif
#ifndef IPV6_RECVECN
#define IPV6_RECVECN 50
#endif

typedef NTSTATUS (NTAPI *pNtFsControlFile_t)(HANDLE, HANDLE, void *, void *, IO_STATUS_BLOCK *, ULONG, void *, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *pNtCreateFile_t)(HANDLE *, ACCESS_MASK, OBJECT_ATTRIBUTES *, IO_STATUS_BLOCK *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
typedef NTSTATUS (NTAPI *pNtAlertThread_t)(HANDLE);
typedef void (NTAPI *pRtlInitUnicodeString_t)(UNICODE_STRING *, const WCHAR *);

/* ---- H15F-1: ProcessSocketNotifications on ST_LISTENING TCP sockets ---- */
typedef struct {
    SOCKET socket;
    void *completion_key;
    uint16_t event_filter;
    uint8_t operation;
    uint8_t trigger_flags;
    DWORD registration_result;
} MY_PSN_REG;
typedef DWORD (WINAPI *pfn_PSN)(HANDLE, UINT32, MY_PSN_REG *, UINT32, ULONG, OVERLAPPED_ENTRY *, UINT32 *);

static int CALLBACK defer_cond(LPWSABUF a, LPWSABUF b, LPQOS c, LPQOS d, LPWSABUF e, LPWSABUF f, GROUP *g, DWORD_PTR data)
{
    (void)a; (void)b; (void)c; (void)d; (void)e; (void)f; (void)g; (void)data;
    return CF_DEFER;
}

static void test_h15f1_psn_listen(void)
{
    pfn_PSN psn = (pfn_PSN)(void *)GetProcAddress(GetModuleHandleA("ws2_32.dll"), "ProcessSocketNotifications");
    CHECK(psn != NULL, "H15F-1: ProcessSocketNotifications export");
    if (!psn) return;
#ifdef _WIN64
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    int sl = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(ls, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H15F-1 bind");
    CHECK(listen(ls, 8) == 0, "H15F-1 listen");
    CHECK(getsockname(ls, (struct sockaddr *)&sa, &sl) == 0, "H15F-1 getsockname");
    u_long nb = 1;
    ioctlsocket(ls, FIONBIO, &nb);

    /* 1. Level-triggered persistent IN on listening socket */
    MY_PSN_REG reg = { ls, (void *)0x15F1, 0x01 /* IN */, 0x01 /* ENABLE */, 0x06 /* PERSISTENT|LEVEL */, 0x77 };
    CHECK(psn(port, 1, &reg, 0, 0, NULL, NULL) == 0 && reg.registration_result == 0, "H15F-1 enable level");

    OVERLAPPED_ENTRY ents[4];
    UINT32 got = 0;
    CHECK(psn(port, 0, NULL, 20, 4, ents, &got) == WAIT_TIMEOUT && got == 0, "H15F-1 empty listen timeout");

    SOCKET c1 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c1, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H15F-1 connect c1");

    got = 0;
    DWORD rc = psn(port, 0, NULL, 1000, 4, ents, &got);
    CHECK(rc == 0 && got == 1 && ents[0].lpCompletionKey == 0x15F1 && (ents[0].dwNumberOfBytesTransferred & 0x01u),
          "H15F-1 level IN on listening socket: rc=%lu got=%u ev=%#lx", rc, got, got ? ents[0].dwNumberOfBytesTransferred : 0ul);

    /* 2. Defer via WSAAccept CF_DEFER -> kernel listen queue empty, deferred_fd >= 0 -> level IN still fires! */
    SOCKET dr = WSAAccept(ls, NULL, NULL, defer_cond, 0);
    CHECK(dr == INVALID_SOCKET && WSAGetLastError() == WSATRY_AGAIN, "H15F-1 WSAAccept CF_DEFER");
    got = 0;
    rc = psn(port, 0, NULL, 500, 4, ents, &got);
    CHECK(rc == 0 && got == 1 && (ents[0].dwNumberOfBytesTransferred & 0x01u),
          "H15F-1 level IN with deferred_fd: rc=%lu got=%u ev=%#lx", rc, got, got ? ents[0].dwNumberOfBytesTransferred : 0ul);

    SOCKET a1 = accept(ls, NULL, NULL);
    CHECK(a1 != INVALID_SOCKET, "H15F-1 accept a1");
    closesocket(a1);
    closesocket(c1);

    /* 3. Edge-triggered persistent IN on listening socket: connect -> IN -> accept -> drain -> connect2 -> IN again */
    MY_PSN_REG ereq = { ls, (void *)0x15F2, 0x01 /* IN */, 0x01 /* ENABLE */, 0x0A /* PERSISTENT|EDGE */, 0x77 };
    CHECK(psn(port, 1, &ereq, 0, 0, NULL, NULL) == 0 && ereq.registration_result == 0, "H15F-1 enable edge");

    SOCKET c2 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c2, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H15F-1 connect c2");
    got = 0;
    rc = psn(port, 0, NULL, 1000, 4, ents, &got);
    CHECK(rc == 0 && got == 1 && ents[0].lpCompletionKey == 0x15F2 && (ents[0].dwNumberOfBytesTransferred & 0x01u),
          "H15F-1 edge IN #1: rc=%lu got=%u ev=%#lx", rc, got, got ? ents[0].dwNumberOfBytesTransferred : 0ul);

    SOCKET a2 = accept(ls, NULL, NULL);
    CHECK(a2 != INVALID_SOCKET, "H15F-1 accept a2");
    /* Drain to WSAEWOULDBLOCK so edge_in_high clears */
    SOCKET a2b = accept(ls, NULL, NULL);
    CHECK(a2b == INVALID_SOCKET && WSAGetLastError() == WSAEWOULDBLOCK, "H15F-1 accept drain EWOULDBLOCK");
    closesocket(a2);
    closesocket(c2);

    SOCKET c3 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(connect(c3, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H15F-1 connect c3");
    got = 0;
    rc = psn(port, 0, NULL, 1000, 4, ents, &got);
    CHECK(rc == 0 && got == 1 && ents[0].lpCompletionKey == 0x15F2 && (ents[0].dwNumberOfBytesTransferred & 0x01u),
          "H15F-1 edge IN #2 after accept drain: rc=%lu got=%u ev=%#lx", rc, got, got ? ents[0].dwNumberOfBytesTransferred : 0ul);
    SOCKET a3 = accept(ls, NULL, NULL);
    if (a3 != INVALID_SOCKET) closesocket(a3);
    closesocket(c3);

    closesocket(ls);
    CloseHandle(port);
#else
    /* WoW64: verify ENABLE returns WSAEINVAL as on Win11 */
    HANDLE port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0);
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    MY_PSN_REG reg = { ls, (void *)0x15F1, 0x01, 0x01, 0x06, 0x77 };
    CHECK(psn(port, 1, &reg, 0, 0, NULL, NULL) == 0 && reg.registration_result == WSAEINVAL, "H15F-1 i386 WoW64 WSAEINVAL");
    closesocket(ls);
    CloseHandle(port);
#endif
}

/* ---- H15F-2: WSAPoll on fresh unconnected SOCK_STREAM sockets ---- */
typedef struct { SOCKET s; HANDLE ev; } CloseSoonCtx;
static DWORD WINAPI close_soon_thread(void *arg)
{
    CloseSoonCtx *c = (CloseSoonCtx *)arg;
    WaitForSingleObject(c->ev, 2000);
    Sleep(25);
    closesocket(c->s);
    return 0;
}

static void test_h15f2_wsapoll_fresh(void)
{
    SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET sb = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    CHECK(bind(sb, (struct sockaddr *)&sa, sizeof(sa)) == 0, "H15F-2 bind");

    /* Fresh unconnected + bound-only TCP sockets must time out with revents==0, not immediate POLLHUP/POLLWRNORM */
    WSAPOLLFD pf[2];
    memset(pf, 0, sizeof(pf));
    pf[0].fd = s;  pf[0].events = POLLIN | POLLOUT; pf[0].revents = 0x5555;
    pf[1].fd = sb; pf[1].events = POLLIN | POLLOUT; pf[1].revents = 0x5555;
    DWORD t0 = GetTickCount();
    int r = WSAPoll(pf, 2, 50);
    DWORD dt = GetTickCount() - t0;
    CHECK(r == 0 && pf[0].revents == 0 && pf[1].revents == 0 && dt >= 30,
          "H15F-2 fresh TCP WSAPoll: r=%d rev0=%#x rev1=%#x dt=%lu", r, (unsigned)(USHORT)pf[0].revents, (unsigned)(USHORT)pf[1].revents, dt);

    /* Mixed INVALID_SOCKET + fresh TCP: INVALID_SOCKET gets POLLNVAL (uncounted), fresh gets 0, r==0 */
    WSAPOLLFD mix[2];
    memset(mix, 0, sizeof(mix));
    mix[0].fd = INVALID_SOCKET; mix[0].events = POLLIN;
    mix[1].fd = s;              mix[1].events = POLLIN | POLLOUT;
    r = WSAPoll(mix, 2, 20);
    CHECK(r == 0 && mix[0].revents == POLLNVAL && mix[1].revents == 0,
          "H15F-2 mixed INVALID+fresh: r=%d rev0=%#x rev1=%#x", r, (unsigned)(USHORT)mix[0].revents, (unsigned)(USHORT)mix[1].revents);

    /* Closing fresh TCP mid-WSAPoll must wake with POLLNVAL and r==1 */
    CloseSoonCtx ctx = { s, CreateEventA(NULL, TRUE, FALSE, NULL) };
    HANDLE th = CreateThread(NULL, 0, close_soon_thread, &ctx, 0, NULL);
    WSAPOLLFD cp = { s, POLLIN | POLLOUT, 0 };
    SetEvent(ctx.ev);
    r = WSAPoll(&cp, 1, 1500);
    CHECK(r == 1 && (cp.revents & POLLNVAL), "H15F-2 close mid-poll: r=%d rev=%#x", r, (unsigned)(USHORT)cp.revents);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
    CloseHandle(ctx.ev);
    closesocket(sb);
}

/* ---- H15F-3: Schannel InitializeSecurityContext serialization across ask_revocation ---- */
static SOCKET g_rev_listen;
static CtxtHandle *g_rev_ctx;
static CredHandle *g_rev_cred;
static HANDLE g_rev_in_crl;
static HANDLE g_rev_allow_reply;
static volatile LONG g_rev_replied;
static volatile LONG g_rev_conc_after_reply;
static SECURITY_STATUS g_rev_qca_st;

static DWORD WINAPI rev_crl_server(void *arg)
{
    (void)arg;
    char buf[2048];
    SOCKET s = accept(g_rev_listen, NULL, NULL);
    if (s == INVALID_SOCKET) return 1;
    if (recv(s, buf, sizeof(buf), 0) <= 0) { closesocket(s); return 1; }
    /* Verify read-only QueryContextAttributes still does NOT deadlock during revocation (test_tls_1440 lock parity) */
    SecPkgContext_ConnectionInfo ci;
    g_rev_qca_st = QueryContextAttributesW(g_rev_ctx, SECPKG_ATTR_CONNECTION_INFO, &ci);
    SetEvent(g_rev_in_crl);
    WaitForSingleObject(g_rev_allow_reply, 3000);
    Sleep(40);
    InterlockedExchange(&g_rev_replied, 1);
    send(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 66, 0);
    closesocket(s);
    return 0;
}

static DWORD WINAPI rev_conc_isc_thread(void *arg)
{
    (void)arg;
    BYTE out[1024];
    SecBuffer ob = { sizeof(out), SECBUFFER_TOKEN, out };
    SecBufferDesc od = { SECBUFFER_VERSION, 1, &ob };
    ULONG attr = 0;
    TimeStamp ts;
    WaitForSingleObject(g_rev_in_crl, 3000);
    SetEvent(g_rev_allow_reply);
    /* Concurrent InitializeSecurityContext on same SecHandle while Thread 1 is in ask_revocation() */
    InitializeSecurityContextW(g_rev_cred, g_rev_ctx, (WCHAR *)L"h15f3.leaf", ISC_REQ_STREAM, 0, 0, NULL, 0, g_rev_ctx, &od, &attr, &ts);
    /* Must NOT have returned before the CRL server replied and Thread 1 finished revocation! */
    InterlockedExchange(&g_rev_conc_after_reply, InterlockedCompareExchange(&g_rev_replied, 0, 0));
    return 0;
}

static HCRYPTPROV mk_key(const WCHAR *name, CRYPT_KEY_PROV_INFO *info)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    memset(info, 0, sizeof(*info));
    info->pwszContainerName = (WCHAR *)name;
    info->pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W;
    info->dwProvType = PROV_RSA_AES;
    info->dwKeySpec = AT_KEYEXCHANGE;
    CryptAcquireContextW(&prov, name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return 0;
    if (!CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) { CryptReleaseContext(prov, 0); return 0; }
    CryptDestroyKey(key);
    return prov;
}

static CERT_NAME_BLOB mk_dn(const WCHAR *s, BYTE *buf, DWORD cap)
{
    CERT_NAME_BLOB b = { cap, buf };
    CertStrToNameW(X509_ASN_ENCODING, s, CERT_X500_NAME_STR, NULL, buf, &b.cbData, NULL);
    return b;
}

static void test_h15f3_schannel_revocation_race(void)
{
    struct sockaddr_in a;
    int al = sizeof(a);
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_rev_listen = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(bind(g_rev_listen, (struct sockaddr *)&a, al) == 0 && listen(g_rev_listen, 4) == 0 &&
          getsockname(g_rev_listen, (struct sockaddr *)&a, &al) == 0, "H15F-3 listen");

    BYTE is_ca[] = { 0x30, 3, 1, 1, 0xFF };
    CERT_EXTENSION bc = { (char *)szOID_BASIC_CONSTRAINTS2, TRUE, { sizeof(is_ca), is_ca } };
    CERT_EXTENSIONS bcs = { 1, &bc };
    CRYPT_KEY_PROV_INFO ca_info, leaf_info;
    HCRYPTPROV ca_key = mk_key(L"h15f3_ca", &ca_info);
    HCRYPTPROV leaf_key = mk_key(L"h15f3_leaf", &leaf_info);
    BYTE ca_dn[128];
    CERT_NAME_BLOB ca_nb = mk_dn(L"CN=h15f3 CA", ca_dn, sizeof(ca_dn));
    PCCERT_CONTEXT ca = ca_key ? CertCreateSelfSignCertificate(ca_key, &ca_nb, 0, &ca_info, NULL, NULL, NULL, &bcs) : NULL;
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Root");
    PCCERT_CONTEXT added = NULL;
    CHECK(ca && leaf_key && root && CertAddCertificateContextToStore(root, ca, CERT_STORE_ADD_ALWAYS, &added), "H15F-3 CA setup");
    if (!ca || !leaf_key || !added) {
        if (root) CertCloseStore(root, 0);
        if (ca) CertFreeCertificateContext(ca);
        if (ca_key) CryptReleaseContext(ca_key, 0);
        if (leaf_key) CryptReleaseContext(leaf_key, 0);
        closesocket(g_rev_listen);
        return;
    }

    WCHAR url[64];
    BYTE name[128], cdp[256], san[128], pub[1024], der[2048], null_params[] = { 5, 0 }, serial[] = { 7 };
    DWORD ncdp = sizeof(cdp), nsan = sizeof(san), npub = sizeof(pub), nder = sizeof(der);
    swprintf(url, 64, L"http://127.0.0.1:%d/h15f3.crl", ntohs(a.sin_port));
    CERT_ALT_NAME_ENTRY ue = { .dwAltNameChoice = CERT_ALT_NAME_URL, .pwszURL = url };
    CERT_ALT_NAME_ENTRY de = { .dwAltNameChoice = CERT_ALT_NAME_DNS_NAME, .pwszDNSName = (WCHAR *)L"h15f3.leaf" };
    CRL_DIST_POINT dp = { .DistPointName = { .dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME, .FullName = { 1, &ue } } };
    CRL_DIST_POINTS_INFO dps = { 1, &dp };
    CERT_ALT_NAME_INFO alt = { 1, &de };
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &dps, cdp, &ncdp) &&
          CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &alt, san, &nsan) &&
          CryptExportPublicKeyInfo(leaf_key, AT_KEYEXCHANGE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)pub, &npub), "H15F-3 encode");
    CERT_EXTENSION ext[2] = { { (char *)szOID_CRL_DIST_POINTS, FALSE, { ncdp, cdp } }, { (char *)szOID_SUBJECT_ALT_NAME2, FALSE, { nsan, san } } };
    CRYPT_ALGORITHM_IDENTIFIER alg = { (char *)szOID_RSA_SHA256RSA, { sizeof(null_params), null_params } };
    CERT_INFO ci;
    memset(&ci, 0, sizeof(ci));
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof(serial);
    ci.SerialNumber.pbData = serial;
    ci.SignatureAlgorithm = alg;
    ci.Issuer = ca->pCertInfo->Subject;
    ci.NotBefore = ca->pCertInfo->NotBefore;
    ci.NotAfter = ca->pCertInfo->NotAfter;
    ci.Subject = mk_dn(L"CN=h15f3.leaf", name, sizeof(name));
    ci.SubjectPublicKeyInfo = *(CERT_PUBLIC_KEY_INFO *)pub;
    ci.cExtension = 2;
    ci.rgExtension = ext;
    CHECK(CryptSignAndEncodeCertificate(ca_key, AT_KEYEXCHANGE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &nder), "H15F-3 sign");
    PCCERT_CONTEXT leaf = CertCreateCertificateContext(X509_ASN_ENCODING, der, nder);
    CHECK(leaf && CertSetCertificateContextProperty(leaf, CERT_KEY_PROV_INFO_PROP_ID, 0, &leaf_info), "H15F-3 leaf");

    SCHANNEL_CRED cc_cfg, sc_cfg;
    memset(&cc_cfg, 0, sizeof(cc_cfg));
    cc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    cc_cfg.dwFlags = SCH_CRED_REVOCATION_CHECK_CHAIN | SCH_CRED_NO_DEFAULT_CREDS;
    cc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT;
    memset(&sc_cfg, 0, sizeof(sc_cfg));
    sc_cfg.dwVersion = SCHANNEL_CRED_VERSION;
    sc_cfg.cCreds = 1;
    sc_cfg.paCred = &leaf;
    sc_cfg.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;

    CredHandle cc, sc;
    CtxtHandle cctx, sctx;
    TimeStamp ts;
    SECURITY_STATUS stc = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &cc_cfg, NULL, NULL, &cc, &ts);
    SECURITY_STATUS sts = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc_cfg, NULL, NULL, &sc, &ts);
    CHECK(stc == SEC_E_OK && sts == SEC_E_OK, "H15F-3 creds %#lx %#lx", (unsigned long)stc, (unsigned long)sts);

    g_rev_ctx = &cctx;
    g_rev_cred = &cc;
    g_rev_in_crl = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_rev_allow_reply = CreateEventA(NULL, TRUE, FALSE, NULL);
    InterlockedExchange(&g_rev_replied, 0);
    InterlockedExchange(&g_rev_conc_after_reply, 0);
    g_rev_qca_st = 0;

    HANDLE th_srv = CreateThread(NULL, 0, rev_crl_server, NULL, 0, NULL);
    HANDLE th_conc = CreateThread(NULL, 0, rev_conc_isc_thread, NULL, 0, NULL);

    static BYTE c2s[16384], s2c[16384];
    DWORD c2s_n = 0, s2c_n = 0;
    BOOL cfirst = TRUE, sfirst = TRUE;
    ULONG cattr = 0, sattr = 0;
    for (int step = 0; step < 12; step++) {
        SecBuffer ib = { s2c_n, SECBUFFER_TOKEN, s2c }, ob = { sizeof(c2s), SECBUFFER_TOKEN, c2s };
        SecBufferDesc id = { SECBUFFER_VERSION, 1, &ib }, od = { SECBUFFER_VERSION, 1, &ob };
        stc = InitializeSecurityContextW(&cc, cfirst ? NULL : &cctx, (WCHAR *)L"h15f3.leaf", ISC_REQ_STREAM, 0, 0, cfirst ? NULL : &id, 0, &cctx, &od, &cattr, &ts);
        cfirst = FALSE;
        c2s_n = (stc == SEC_E_OK || stc == SEC_I_CONTINUE_NEEDED) ? ob.cbBuffer : 0;
        if (stc != SEC_I_CONTINUE_NEEDED) break;
        SecBuffer sib = { c2s_n, SECBUFFER_TOKEN, c2s }, sob = { sizeof(s2c), SECBUFFER_TOKEN, s2c };
        SecBufferDesc sid = { SECBUFFER_VERSION, 1, &sib }, sod = { SECBUFFER_VERSION, 1, &sob };
        sts = AcceptSecurityContext(&sc, sfirst ? NULL : &sctx, &sid, ASC_REQ_STREAM, 0, &sctx, &sod, &sattr, &ts);
        sfirst = FALSE;
        s2c_n = (sts == SEC_E_OK || sts == SEC_I_CONTINUE_NEEDED) ? sob.cbBuffer : 0;
        if (sts != SEC_I_CONTINUE_NEEDED && sts != SEC_E_OK) break;
    }

    WaitForSingleObject(th_conc, 5000);
    WaitForSingleObject(th_srv, 5000);
    CHECK(stc == (SECURITY_STATUS)CRYPT_E_REVOCATION_OFFLINE, "H15F-3 handshake status: %#lx", (unsigned long)stc);
    CHECK(g_rev_qca_st == SEC_E_INVALID_HANDLE, "H15F-3 read-only QCA during CRL wait: %#lx", (unsigned long)g_rev_qca_st);
    CHECK(InterlockedCompareExchange(&g_rev_conc_after_reply, 0, 0) == 1,
          "H15F-3 concurrent InitializeSecurityContext must serialize behind ask_revocation (not race before CRL reply)");

    CloseHandle(th_conc);
    CloseHandle(th_srv);
    CloseHandle(g_rev_in_crl);
    CloseHandle(g_rev_allow_reply);
    closesocket(g_rev_listen);
    DeleteSecurityContext(&cctx);
    if (!sfirst) DeleteSecurityContext(&sctx);
    FreeCredentialsHandle(&cc);
    FreeCredentialsHandle(&sc);
    if (leaf) CertFreeCertificateContext(leaf);
    CertDeleteCertificateFromStore(added);
    CertCloseStore(root, 0);
    CertFreeCertificateContext(ca);
    CryptReleaseContext(ca_key, 0);
    CryptReleaseContext(leaf_key, 0);
}

/* ---- H15F-4: FindFirstFileW/A find_literal validation & ADS hiding ---- */
static void test_h15f4_find_literal(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], fpath[MAX_PATH], ads[MAX_PATH], pipe_bad[MAX_PATH], ctrl_bad[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsh15f4_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(fpath, MAX_PATH, L"%ls\\foo.txt", dir);
    swprintf(ads, MAX_PATH, L"%ls\\foo.txt:Zone.Identifier", dir);
    swprintf(pipe_bad, MAX_PATH, L"%ls\\a|b", dir);
    swprintf(ctrl_bad, MAX_PATH, L"%ls\\a\x01" L"b", dir);

    HANDLE hf = CreateFileW(fpath, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(hf != INVALID_HANDLE_VALUE, "H15F-4 create foo.txt");
    DWORD wr = 0;
    if (hf != INVALID_HANDLE_VALUE) { WriteFile(hf, "base", 4, &wr, NULL); CloseHandle(hf); }

    HANDLE ha = CreateFileW(ads, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    CHECK(ha != INVALID_HANDLE_VALUE, "H15F-4 create ADS sidecar");
    if (ha != INVALID_HANDLE_VALUE) { WriteFile(ha, "[ZoneTransfer]", 14, &wr, NULL); CloseHandle(ha); }

    WIN32_FIND_DATAW fdw;
    HANDLE h = FindFirstFileW(fpath, &fdw);
    CHECK(h != INVALID_HANDLE_VALUE && wcscmp(fdw.cFileName, L"foo.txt") == 0, "H15F-4 normal literal foo.txt");
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    /* Literal query for ADS sidecar MUST fail with ERROR_INVALID_NAME (123) */
    SetLastError(0);
    h = FindFirstFileW(ads, &fdw);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "H15F-4 FindFirstFileW ADS sidecar: h=%p err=%lu", h, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    char ads_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, ads, -1, ads_a, MAX_PATH, NULL, NULL);
    WIN32_FIND_DATAA fda;
    SetLastError(0);
    h = FindFirstFileA(ads_a, &fda);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "H15F-4 FindFirstFileA ADS sidecar: h=%p err=%lu", h, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    /* '|' and control char < 0x20 must fail with ERROR_INVALID_NAME (123) */
    SetLastError(0);
    h = FindFirstFileW(pipe_bad, &fdw);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "H15F-4 FindFirstFileW '|': h=%p err=%lu", h, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    SetLastError(0);
    h = FindFirstFileW(ctrl_bad, &fdw);
    CHECK(h == INVALID_HANDLE_VALUE && GetLastError() == ERROR_INVALID_NAME,
          "H15F-4 FindFirstFileW ctrl: h=%p err=%lu", h, GetLastError());
    if (h != INVALID_HANDLE_VALUE) FindClose(h);

    DeleteFileW(ads);
    DeleteFileW(fpath);
    RemoveDirectoryW(dir);
}

/* ---- H15F-5: FSCTL_PIPE_WAIT Timeout==0 & positive absolute FILETIME ---- */
#pragma pack(push, 1)
typedef struct {
    LARGE_INTEGER Timeout;
    ULONG NameLength;
    BOOLEAN TimeoutSpecified;
    BYTE Pad;
    WCHAR Name[64];
} PIPE_WAIT_BUF;
#pragma pack(pop)

static void test_h15f5_fsctl_pipe_wait(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtFsControlFile_t pFS = (pNtFsControlFile_t)(void *)GetProcAddress(nt, "NtFsControlFile");
    CHECK(pFS != NULL, "H15F-5 NtFsControlFile");
    if (!pFS) return;

    WCHAR pname[64], full[96];
    swprintf(pname, 64, L"h15f5_%lu", GetCurrentProcessId());
    swprintf(full, 96, L"\\\\.\\pipe\\%ls", pname);

    /* Create single-instance pipe with 5000ms default timeout */
    HANDLE srv = CreateNamedPipeW(full, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 5000, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H15F-5 CreateNamedPipeW");
    HANDLE dir = CreateFileW(L"\\\\.\\pipe\\", GENERIC_READ | FILE_WRITE_ATTRIBUTES,
                             FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(dir != INVALID_HANDLE_VALUE, "H15F-5 open pipe dir");
    if (srv == INVALID_HANDLE_VALUE || dir == INVALID_HANDLE_VALUE) {
        if (srv != INVALID_HANDLE_VALUE) CloseHandle(srv);
        if (dir != INVALID_HANDLE_VALUE) CloseHandle(dir);
        return;
    }

    PIPE_WAIT_BUF wb;
    memset(&wb, 0, sizeof(wb));
    ULONG nlen = (ULONG)(wcslen(pname) * sizeof(WCHAR));
    wb.NameLength = nlen;
    memcpy(wb.Name, pname, nlen);
    ULONG buf_sz = 14u + nlen;
    IO_STATUS_BLOCK iosb;

    /* 1. Server is listening -> TimeoutSpecified=TRUE, Timeout=0 succeeds immediately */
    wb.Timeout.QuadPart = 0;
    wb.TimeoutSpecified = TRUE;
    NTSTATUS st = pFS(dir, NULL, NULL, NULL, &iosb, FSCTL_PIPE_WAIT, &wb, buf_sz, NULL, 0);
    CHECK(st == STATUS_SUCCESS, "H15F-5 Timeout=0 listening -> 0, got %#lx", (unsigned long)st);

    /* Occupy the single instance so pipe is busy */
    HANDLE cli = CreateFileW(full, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(cli != INVALID_HANDLE_VALUE, "H15F-5 client connect");

    /* 2. TimeoutSpecified=TRUE, Timeout=0 on busy pipe -> immediate STATUS_IO_TIMEOUT (not 5000ms server default!) */
    wb.Timeout.QuadPart = 0;
    wb.TimeoutSpecified = TRUE;
    DWORD t0 = GetTickCount();
    st = pFS(dir, NULL, NULL, NULL, &iosb, FSCTL_PIPE_WAIT, &wb, buf_sz, NULL, 0);
    DWORD dt = GetTickCount() - t0;
    CHECK(st == STATUS_IO_TIMEOUT && dt < 1000, "H15F-5 Timeout=0 busy: st=%#lx dt=%lu", (unsigned long)st, dt);

    /* 3. TimeoutSpecified=TRUE, positive absolute FILETIME in the past -> immediate STATUS_IO_TIMEOUT (not INFINITE hang!) */
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    wb.Timeout.QuadPart = (LONGLONG)(uli.QuadPart - 10000000ULL); /* 1s ago */
    wb.TimeoutSpecified = TRUE;
    t0 = GetTickCount();
    st = pFS(dir, NULL, NULL, NULL, &iosb, FSCTL_PIPE_WAIT, &wb, buf_sz, NULL, 0);
    dt = GetTickCount() - t0;
    CHECK(st == STATUS_IO_TIMEOUT && dt < 1000, "H15F-5 past abs FILETIME: st=%#lx dt=%lu", (unsigned long)st, dt);

    /* 4. TimeoutSpecified=TRUE, positive absolute FILETIME +60ms in future -> waits ~60ms then STATUS_IO_TIMEOUT */
    GetSystemTimeAsFileTime(&ft);
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    wb.Timeout.QuadPart = (LONGLONG)(uli.QuadPart + 600000ULL); /* +60ms */
    wb.TimeoutSpecified = TRUE;
    t0 = GetTickCount();
    st = pFS(dir, NULL, NULL, NULL, &iosb, FSCTL_PIPE_WAIT, &wb, buf_sz, NULL, 0);
    dt = GetTickCount() - t0;
    CHECK(st == STATUS_IO_TIMEOUT && dt >= 30 && dt < 1500, "H15F-5 future abs FILETIME +60ms: st=%#lx dt=%lu", (unsigned long)st, dt);

    CloseHandle(cli);
    CloseHandle(dir);
    CloseHandle(srv);
}

/* ---- H15F-6: In-process TransactNamedPipe exact error codes ---- */
static void test_h15f6_transact_errors(void)
{
    WCHAR full[96];
    swprintf(full, 96, L"\\\\.\\pipe\\h15f6_%lu", GetCurrentProcessId());
    HANDLE srv = CreateNamedPipeW(full, PIPE_ACCESS_DUPLEX, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE cli = CreateFileW(full, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    DWORD mode = PIPE_READMODE_MESSAGE;
    CHECK(srv != INVALID_HANDLE_VALUE && cli != INVALID_HANDLE_VALUE && SetNamedPipeHandleState(cli, &mode, NULL, NULL), "H15F-6 pipe setup");

    void *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    char out[64];
    DWORD rd = 0;
    SetLastError(0);
    BOOL ok = TransactNamedPipe(cli, bad, 16, out, sizeof(out), &rd, NULL);
    CHECK(!ok && GetLastError() == ERROR_NOACCESS,
          "H15F-6 sync TransactNamedPipe bad in -> ERROR_NOACCESS (998), got ok=%d err=%lu", ok, GetLastError());

    /* Also test overlapped in-process TransactNamedPipe */
    WCHAR full2[96];
    swprintf(full2, 96, L"\\\\.\\pipe\\h15f6_ov_%lu", GetCurrentProcessId());
    HANDLE srv2 = CreateNamedPipeW(full2, PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    HANDLE cli2 = CreateFileW(full2, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    CHECK(srv2 != INVALID_HANDLE_VALUE && cli2 != INVALID_HANDLE_VALUE && SetNamedPipeHandleState(cli2, &mode, NULL, NULL), "H15F-6 ov pipe setup");
    OVERLAPPED ov;
    memset(&ov, 0, sizeof(ov));
    ov.hEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    SetLastError(0);
    ok = TransactNamedPipe(cli2, bad, 16, out, sizeof(out), &rd, &ov);
    DWORD oerr = GetLastError();
    if (!ok && oerr == ERROR_IO_PENDING) {
        SetLastError(0);
        ok = GetOverlappedResult(cli2, &ov, &rd, TRUE);
        oerr = GetLastError();
    }
    CHECK(!ok && oerr == ERROR_NOACCESS,
          "H15F-6 ov TransactNamedPipe bad in -> ERROR_NOACCESS (998), got ok=%d err=%lu", ok, oerr);

    CloseHandle(ov.hEvent);
    VirtualFree(bad, 0, MEM_RELEASE);
    CloseHandle(cli2);
    CloseHandle(srv2);
    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---- H15F-7: In-process sync byte-mode pipe write (action==3) APCs + busy ---- */
static volatile LONG g_apc_ran;
static void CALLBACK h15f7_apc(ULONG_PTR p)
{
    (void)p;
    InterlockedIncrement(&g_apc_ran);
}

typedef struct {
    HANDLE pipe;
    HANDLE started;
    BOOL ok;
    DWORD err;
    DWORD written;
} WriteCtx;

static DWORD WINAPI h15f7_writer(void *arg)
{
    WriteCtx *c = (WriteCtx *)arg;
    static char big[128 * 1024];
    memset(big, 'A', sizeof(big));
    SetEvent(c->started);
    SetLastError(0);
    c->ok = WriteFile(c->pipe, big, sizeof(big), &c->written, NULL);
    c->err = GetLastError();
    return 0;
}

static void test_h15f7_pipe_sync_write_alert(void)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pNtCreateFile_t pCF = (pNtCreateFile_t)(void *)GetProcAddress(nt, "NtCreateFile");
    pNtAlertThread_t pAT = (pNtAlertThread_t)(void *)GetProcAddress(nt, "NtAlertThread");
    pRtlInitUnicodeString_t pIUS = (pRtlInitUnicodeString_t)(void *)GetProcAddress(nt, "RtlInitUnicodeString");
    CHECK(pCF && pAT && pIUS, "H15F-7 ntdll imports");
    if (!pCF || !pAT || !pIUS) return;

    WCHAR win_name[96], nt_name[96];
    swprintf(win_name, 96, L"\\\\.\\pipe\\h15f7_%lu", GetCurrentProcessId());
    swprintf(nt_name, 96, L"\\Device\\NamedPipe\\h15f7_%lu", GetCurrentProcessId());

    HANDLE srv = CreateNamedPipeW(win_name, PIPE_ACCESS_DUPLEX, PIPE_TYPE_BYTE | PIPE_WAIT, 1, 4096, 4096, 0, NULL);
    CHECK(srv != INVALID_HANDLE_VALUE, "H15F-7 CreateNamedPipeW");

    UNICODE_STRING us;
    pIUS(&us, nt_name);
    OBJECT_ATTRIBUTES oa;
    InitializeObjectAttributes(&oa, &us, OBJ_CASE_INSENSITIVE, NULL, NULL);
    IO_STATUS_BLOCK iosb;
    HANDLE cli = NULL;
    NTSTATUS st = pCF(&cli, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &iosb, NULL, 0,
                      FILE_SHARE_READ | FILE_SHARE_WRITE, FILE_OPEN,
                      0x00000010u /* FILE_SYNCHRONOUS_IO_ALERT */, NULL, 0);
    CHECK(st == STATUS_SUCCESS && cli != NULL, "H15F-7 NtCreateFile FILE_SYNCHRONOUS_IO_ALERT: %#lx", (unsigned long)st);
    if (st != STATUS_SUCCESS) { CloseHandle(srv); return; }

    /* 1. QueueUserAPC wakes blocked sync byte-mode write (action == 3) + handle is busy (unsignaled) while blocked */
    InterlockedExchange(&g_apc_ran, 0);
    WriteCtx wc = { cli, CreateEventA(NULL, TRUE, FALSE, NULL), TRUE, 0, 0 };
    HANDLE th = CreateThread(NULL, 0, h15f7_writer, &wc, 0, NULL);
    WaitForSingleObject(wc.started, 2000);
    Sleep(30); /* let writer block in action == 3 */

    DWORD wbusy = WaitForSingleObject(cli, 0);
    CHECK(wbusy == WAIT_TIMEOUT, "H15F-7 pipe handle must be busy (WAIT_TIMEOUT) during blocked sync write, got %lu", wbusy);

    CHECK(QueueUserAPC(h15f7_apc, th, 0) != 0, "H15F-7 QueueUserAPC");
    DWORD wr = WaitForSingleObject(th, 1500);
    CHECK(wr == WAIT_OBJECT_0, "H15F-7 QueueUserAPC must wake blocked action==3 write (wr=%lu)", wr);
    if (wr != WAIT_OBJECT_0) {
        CancelSynchronousIo(th);
        WaitForSingleObject(th, 1000);
    }
    CHECK(InterlockedCompareExchange(&g_apc_ran, 0, 0) == 1 && !wc.ok && wc.err == ERROR_OPERATION_ABORTED,
          "H15F-7 APC ran=%ld ok=%d err=%lu", g_apc_ran, wc.ok, wc.err);
    CloseHandle(th);
    CloseHandle(wc.started);

    /* Handle is idle again after write completes */
    CHECK(WaitForSingleObject(cli, 0) == WAIT_OBJECT_0, "H15F-7 pipe handle signaled after write finished");

    /* 2. NtAlertThread wakes blocked sync byte-mode write (action == 3) */
    WriteCtx wc2 = { cli, CreateEventA(NULL, TRUE, FALSE, NULL), TRUE, 0, 0 };
    HANDLE th2 = CreateThread(NULL, 0, h15f7_writer, &wc2, 0, NULL);
    WaitForSingleObject(wc2.started, 2000);
    Sleep(30);
    CHECK(pAT(th2) == STATUS_SUCCESS, "H15F-7 NtAlertThread");
    wr = WaitForSingleObject(th2, 1500);
    CHECK(wr == WAIT_OBJECT_0 && !wc2.ok && wc2.err == ERROR_OPERATION_ABORTED,
          "H15F-7 NtAlertThread wake: wr=%lu ok=%d err=%lu", wr, wc2.ok, wc2.err);
    if (wr != WAIT_OBJECT_0) {
        CancelSynchronousIo(th2);
        WaitForSingleObject(th2, 1000);
    }
    CloseHandle(th2);
    CloseHandle(wc2.started);

    CloseHandle(cli);
    CloseHandle(srv);
}

/* ---- H15F-8: PathCchAddExtension & PathCchRenameExtension ---- */
static void test_h15f8_pathcch(void)
{
    WCHAR buf[16];

    wcscpy(buf, L"file");
    HRESULT hr = PathCchAddExtension(buf, 5, L"");
    CHECK(hr == S_OK && wcscmp(buf, L"file") == 0, "H15F-8 AddExtension empty at exact cap: hr=%#lx buf=%ls", (unsigned long)hr, buf);

    wcscpy(buf, L"file");
    hr = PathCchAddExtension(buf, 5, L".");
    CHECK(hr == S_OK && wcscmp(buf, L"file") == 0, "H15F-8 AddExtension '.' at exact cap: hr=%#lx buf=%ls", (unsigned long)hr, buf);

    /* PathCchRenameExtension must NOT mutate path on E_INVALIDARG or STRSAFE_E_INSUFFICIENT_BUFFER */
    wcscpy(buf, L"file.txt");
    hr = PathCchRenameExtension(buf, 9, L"a.b");
    CHECK(hr == E_INVALIDARG && wcscmp(buf, L"file.txt") == 0, "H15F-8 RenameExtension 'a.b' preserves path: hr=%#lx buf=%ls", (unsigned long)hr, buf);

    wcscpy(buf, L"file.txt");
    hr = PathCchRenameExtension(buf, 9, NULL);
    CHECK(hr == E_INVALIDARG && wcscmp(buf, L"file.txt") == 0, "H15F-8 RenameExtension NULL preserves path: hr=%#lx buf=%ls", (unsigned long)hr, buf);

    wcscpy(buf, L"file.txt");
    hr = PathCchRenameExtension(buf, 9, L" x");
    CHECK(hr == E_INVALIDARG && wcscmp(buf, L"file.txt") == 0, "H15F-8 RenameExtension ' x' preserves path: hr=%#lx buf=%ls", (unsigned long)hr, buf);

    wcscpy(buf, L"file.txt");
    hr = PathCchRenameExtension(buf, 9, L".toolong");
    CHECK(hr == STRSAFE_E_INSUFFICIENT_BUFFER && wcscmp(buf, L"file.txt") == 0,
          "H15F-8 RenameExtension too small preserves path: hr=%#lx buf=%ls", (unsigned long)hr, buf);

    wcscpy(buf, L"a.tar.gz");
    hr = PathCchRenameExtension(buf, 10, L".bz2");
    CHECK(hr == S_OK && wcscmp(buf, L"a.tar.bz2") == 0, "H15F-8 RenameExtension multi-dot: hr=%#lx buf=%ls", (unsigned long)hr, buf);

    wcscpy(buf, L"file.txt");
    hr = PathCchRenameExtension(buf, 9, L"");
    CHECK(hr == S_OK && wcscmp(buf, L"file") == 0, "H15F-8 RenameExtension empty removes ext: hr=%#lx buf=%ls", (unsigned long)hr, buf);
}

/* ---- H15F-9: WinINet InternetWriteFile writes-- on post_job failure ---- */
static SOCKET g_inet_ls;
static DWORD WINAPI inet_sink_srv(void *arg)
{
    (void)arg;
    SOCKET s = accept(g_inet_ls, NULL, NULL);
    if (s == INVALID_SOCKET) return 0;
    char buf[1024];
    /* Read headers briefly then pause so upload buffer fills */
    recv(s, buf, sizeof(buf), 0);
    Sleep(150);
    closesocket(s);
    return 0;
}

static void test_h15f9_wininet_writes_balance(void)
{
    struct sockaddr_in sa;
    int sl = sizeof(sa);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    g_inet_ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(bind(g_inet_ls, (struct sockaddr *)&sa, sl) == 0 && listen(g_inet_ls, 4) == 0 &&
          getsockname(g_inet_ls, (struct sockaddr *)&sa, &sl) == 0, "H15F-9 listen");
    HANDLE th = CreateThread(NULL, 0, inet_sink_srv, NULL, 0, NULL);

    HINTERNET hi = InternetOpenW(L"h15f9", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, INTERNET_FLAG_ASYNC);
    HINTERNET hc = hi ? InternetConnectW(hi, L"127.0.0.1", ntohs(sa.sin_port), NULL, NULL, INTERNET_SERVICE_HTTP, 0, 1) : NULL;
    HINTERNET hr = hc ? HttpOpenRequestW(hc, L"POST", L"/up", NULL, NULL, NULL, INTERNET_FLAG_NO_CACHE_WRITE, 2) : NULL;
    CHECK(hi && hc && hr, "H15F-9 handles");
    if (hr) {
        INTERNET_BUFFERSW ib;
        memset(&ib, 0, sizeof(ib));
        ib.dwStructSize = sizeof(ib);
        ib.dwBufferTotal = 1024 * 1024;
        HttpSendRequestExW(hr, &ib, NULL, 0, 2);
        Sleep(20);
        /* Close handle and invoke InternetWriteFile (exercises post_job failure / closing path cleanly) */
        InternetCloseHandle(hr);
        char data[64] = { 0 };
        DWORD wr = 0;
        BOOL ok = InternetWriteFile(hr, data, sizeof(data), &wr);
        CHECK(!ok && GetLastError() == ERROR_INVALID_HANDLE, "H15F-9 write on closed async handle: ok=%d err=%lu", ok, GetLastError());
    }
    if (hc) InternetCloseHandle(hc);
    if (hi) InternetCloseHandle(hi);
    closesocket(g_inet_ls);
    WaitForSingleObject(th, 2000);
    CloseHandle(th);
}

/* ---- H15F-10: setsockopt rcv_opts concurrent RMW ---- */
typedef struct { SOCKET s; int level; int opt; } OptCtx;
static DWORD WINAPI opt_toggler(void *arg)
{
    OptCtx *c = (OptCtx *)arg;
    for (int i = 0; i < 400; i++) {
        int v = (i & 1);
        setsockopt(c->s, c->level, c->opt, (const char *)&v, sizeof(v));
    }
    int one = 1;
    setsockopt(c->s, c->level, c->opt, (const char *)&one, sizeof(one));
    return 0;
}

static void test_h15f10_rcv_opts_race(void)
{
    SOCKET s4 = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    OptCtx c1 = { s4, IPPROTO_IP, IP_RECVTOS };
    OptCtx c2 = { s4, IPPROTO_IP, IP_RECVECN };
    HANDLE t1 = CreateThread(NULL, 0, opt_toggler, &c1, 0, NULL);
    HANDLE t2 = CreateThread(NULL, 0, opt_toggler, &c2, 0, NULL);
    WaitForSingleObject(t1, 3000);
    WaitForSingleObject(t2, 3000);
    CloseHandle(t1);
    CloseHandle(t2);
    int v1 = 0, v2 = 0, l1 = sizeof(v1), l2 = sizeof(v2);
    CHECK(getsockopt(s4, IPPROTO_IP, IP_RECVTOS, (char *)&v1, &l1) == 0 && v1 == 1, "H15F-10 IP_RECVTOS=%d", v1);
    CHECK(getsockopt(s4, IPPROTO_IP, IP_RECVECN, (char *)&v2, &l2) == 0 && v2 == 1, "H15F-10 IP_RECVECN=%d", v2);
    closesocket(s4);
}

/* ---- H15F-11: set_reparse replacing symlink preserves reparse_data_map ---- */
static void build_rel_symlink(BYTE *buf, DWORD *out_len, const WCHAR *target)
{
    WORD tlen = (WORD)(wcslen(target) * sizeof(WCHAR));
    WORD dlen = (WORD)(12u + tlen * 2u);
    memset(buf, 0, 8u + dlen);
    *(DWORD *)(buf + 0) = IO_REPARSE_TAG_SYMLINK;
    *(WORD *)(buf + 4) = dlen;
    *(WORD *)(buf + 8) = tlen;
    *(WORD *)(buf + 10) = tlen;
    *(WORD *)(buf + 12) = 0;
    *(WORD *)(buf + 14) = tlen;
    *(DWORD *)(buf + 16) = 1u;
    memcpy(buf + 20, target, tlen);
    memcpy(buf + 20 + tlen, target, tlen);
    *out_len = 8u + dlen;
}

static void test_h15f11_reparse_replace_preserves_data(void)
{
    WCHAR tmp[MAX_PATH], dir[MAX_PATH], lnk[MAX_PATH];
    GetTempPathW(MAX_PATH, tmp);
    swprintf(dir, MAX_PATH, L"%lsh15f11_%lu", tmp, GetCurrentProcessId());
    CreateDirectoryW(dir, NULL);
    swprintf(lnk, MAX_PATH, L"%ls\\sym", dir);

    HANDLE h = CreateFileW(lnk, GENERIC_READ | GENERIC_WRITE, 0, NULL, CREATE_ALWAYS,
                           FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT, NULL);
    CHECK(h != INVALID_HANDLE_VALUE, "H15F-11 create file");
    if (h == INVALID_HANDLE_VALUE) { RemoveDirectoryW(dir); return; }

    BYTE rbuf[256];
    DWORD rlen = 0, ret = 0;
    build_rel_symlink(rbuf, &rlen, L"target_one.txt");
    CHECK(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL), "H15F-11 initial set_reparse");

    const char msg[] = "hello-reparse-stream";
    DWORD wr = 0;
    CHECK(WriteFile(h, msg, sizeof(msg) - 1, &wr, NULL) && wr == sizeof(msg) - 1, "H15F-11 write stream data to symlink");

    /* Replace existing symlink with a new target -> stream data MUST be migrated, not leaked/lost! */
    build_rel_symlink(rbuf, &rlen, L"target_two.txt");
    CHECK(DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, rbuf, rlen, NULL, 0, &ret, NULL), "H15F-11 replace set_reparse");

    LARGE_INTEGER sz = { 0 }, z = { 0 };
    CHECK(GetFileSizeEx(h, &sz) && sz.QuadPart == (LONGLONG)(sizeof(msg) - 1),
          "H15F-11 size after replace: %lld", (long long)sz.QuadPart);
    char rd[64] = { 0 };
    DWORD got = 0;
    CHECK(SetFilePointerEx(h, z, NULL, FILE_BEGIN) && ReadFile(h, rd, sizeof(rd), &got, NULL) &&
          got == sizeof(msg) - 1 && memcmp(rd, msg, sizeof(msg) - 1) == 0,
          "H15F-11 data after replace: got=%lu data='%.*s'", got, (int)got, rd);

    /* Delete reparse point -> restored regular file also preserves the stream data */
    BYTE dbuf[8] = { 0 };
    *(DWORD *)dbuf = IO_REPARSE_TAG_SYMLINK;
    CHECK(DeviceIoControl(h, FSCTL_DELETE_REPARSE_POINT, dbuf, sizeof(dbuf), NULL, 0, &ret, NULL), "H15F-11 delete_reparse");
    memset(rd, 0, sizeof(rd));
    got = 0;
    CHECK(SetFilePointerEx(h, z, NULL, FILE_BEGIN) && ReadFile(h, rd, sizeof(rd), &got, NULL) &&
          got == sizeof(msg) - 1 && memcmp(rd, msg, sizeof(msg) - 1) == 0,
          "H15F-11 data after delete_reparse: got=%lu data='%.*s'", got, (int)got, rd);

    CloseHandle(h);
    DeleteFileW(lnk);
    RemoveDirectoryW(dir);
}

int main(void)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);

    test_h15f1_psn_listen();
    test_h15f2_wsapoll_fresh();
    test_h15f3_schannel_revocation_race();
    test_h15f4_find_literal();
    test_h15f5_fsctl_pipe_wait();
    test_h15f6_transact_errors();
    test_h15f7_pipe_sync_write_alert();
    test_h15f8_pathcch();
    test_h15f9_wininet_writes_balance();
    test_h15f10_rcv_opts_race();
    test_h15f11_reparse_replace_preserves_data();

    WSACleanup();
    if (g_fails) {
        printf("TEST_H15F_NETFS_1440 FAILED (%d failures)\n", g_fails);
        return 1;
    }
    printf("TEST_H15F_NETFS_1440 OK\n");
    return 0;
}
