/* Wave 1347: Pass-4C Net/Crypto + Pass-4B Heap/Threadpool + Pass-3C Services Sibling Closure.
 * Pins all 7 verified siblings:
 *  1. SIB4-C3: InternetCloseHandle(hConnect) aborts blocked FTP PASV tcp_connect_host in < 500ms.
 *  2. SIB4-C4: CertFindChainInStore pins prev chain inside holder_of_safe under g_chains_lock (valid, dup, invalid).
 *  3. SIB4-C5: cr::fill_out probes len & buf with tt_mem_writable (CryptMsgGetParam, CryptExportPublicKeyInfo,
 *              CertGetCertificateContextProperty).
 *  4. SIB4-C6: BCryptGetProperty(BCRYPT_HASH_OID_LIST / BCRYPT_ECC_CURVE_NAME_LIST) probes out;
 *              CryptMsgOpenToEncode/Decode (stream, HASHED params) and CryptMsgUpdate probe guest buffers.
 *  5. SIB4-B2: HeapCreate(HEAP_CREATE_ENABLE_EXECUTE) keeps PAGE_EXECUTE_READWRITE past the 18-alloc LFH threshold
 *              and executes code placed in block #25.
 *  6. SIB4-B8: TpAllocWork/Timer/Wait/CleanupGroup validate env priority, check NULL, preserve LastError;
 *              TpSet/QueryPoolStackInformation return STATUS_INVALID_PARAMETER / STATUS_ACCESS_VIOLATION and
 *              preserve LastError.
 *  7. SIB3-C9: services write_atomic (.conf/.state/.args via tt_write_file_atomic) + ControlService EINTR-safe
 *              connect/send end-to-end. */
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wininet.h>
#include <wincrypt.h>
#include <bcrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#ifndef HEAP_CREATE_ENABLE_EXECUTE
#define HEAP_CREATE_ENABLE_EXECUTE 0x00040000
#endif
#ifndef STATUS_SUCCESS
#define STATUS_SUCCESS ((LONG)0x00000000L)
#endif
#ifndef STATUS_ACCESS_VIOLATION
#define STATUS_ACCESS_VIOLATION ((LONG)0xC0000005L)
#endif
#ifndef STATUS_INVALID_PARAMETER
#define STATUS_INVALID_PARAMETER ((LONG)0xC000000DL)
#endif
#ifndef BCRYPT_HASH_OID_LIST
#define BCRYPT_HASH_OID_LIST L"HashOIDList"
#endif
#ifndef BCRYPT_ECC_CURVE_NAME_LIST
#define BCRYPT_ECC_CURVE_NAME_LIST L"ECCCurveNameList"
#endif

static int fails;
#define CHECK(cond, msg) do { \
    if (!(cond)) { \
        printf("FAIL line %d: %s (gle=0x%08lx)\n", __LINE__, (msg), (unsigned long)GetLastError()); \
        fails++; \
    } \
} while (0)

/* ================================================================== 1. SIB4-C3: FTP PASV close abort */
typedef struct {
    SOCKET ctrl_ls;
    WORD pasv_port;
    HANDLE sent_227;
    volatile LONG stop;
} ftp_srv_ctx_t;

static DWORD WINAPI ftp_mock_server(void *arg)
{
    ftp_srv_ctx_t *ctx = (ftp_srv_ctx_t *)arg;
    SOCKET c = accept(ctx->ctrl_ls, NULL, NULL);
    if (c == INVALID_SOCKET) return 0;
    const char *greet = "220 mock-ftp\r\n";
    send(c, greet, (int)strlen(greet), 0);

    char buf[1024];
    int n;
    while (!InterlockedCompareExchange(&ctx->stop, 0, 0) && (n = recv(c, buf, (int)sizeof(buf) - 1, 0)) > 0) {
        buf[n] = '\0';
        if (!strncmp(buf, "USER ", 5)) {
            const char *r = "331 ok\r\n";
            send(c, r, (int)strlen(r), 0);
        } else if (!strncmp(buf, "PASS ", 5)) {
            const char *r = "230 logged in\r\n";
            send(c, r, (int)strlen(r), 0);
        } else if (!strncmp(buf, "PWD", 3)) {
            const char *r = "257 \"/\" is current\r\n";
            send(c, r, (int)strlen(r), 0);
        } else if (!strncmp(buf, "TYPE ", 5)) {
            const char *r = "200 ok\r\n";
            send(c, r, (int)strlen(r), 0);
        } else if (!strncmp(buf, "SIZE ", 5)) {
            const char *r = "550 no size\r\n";
            send(c, r, (int)strlen(r), 0);
        } else if (!strncmp(buf, "PASV", 4)) {
            char r[128];
            snprintf(r, sizeof(r), "227 Entering Passive Mode (127,0,0,1,%u,%u)\r\n",
                     (unsigned)(ctx->pasv_port >> 8), (unsigned)(ctx->pasv_port & 0xFF));
            send(c, r, (int)strlen(r), 0);
            SetEvent(ctx->sent_227);
        } else if (!strncmp(buf, "QUIT", 4)) {
            const char *r = "221 bye\r\n";
            send(c, r, (int)strlen(r), 0);
            break;
        } else {
            const char *r = "500 unknown\r\n";
            send(c, r, (int)strlen(r), 0);
        }
    }
    closesocket(c);
    return 0;
}

typedef struct {
    HINTERNET hConn;
    HINTERNET hFile;
    DWORD err;
} ftp_open_ctx_t;

static DWORD WINAPI ftp_open_worker(void *arg)
{
    ftp_open_ctx_t *o = (ftp_open_ctx_t *)arg;
    o->hFile = FtpOpenFileA(o->hConn, "test.bin", GENERIC_READ, FTP_TRANSFER_TYPE_BINARY, 0);
    o->err = GetLastError();
    return 0;
}

static void test_sib4_c3_ftp_pasv_close_abort(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0, "WSAStartup");

    SOCKET ctrl_ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    SOCKET pasv_ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ctrl_ls != INVALID_SOCKET && pasv_ls != INVALID_SOCKET, "FTP sockets");
    if (ctrl_ls == INVALID_SOCKET || pasv_ls == INVALID_SOCKET) return;

    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;

    int sinlen = (int)sizeof(sin);
    CHECK(bind(ctrl_ls, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(ctrl_ls, 4) == 0, "bind/listen ctrl");
    CHECK(getsockname(ctrl_ls, (struct sockaddr *)&sin, &sinlen) == 0, "getsockname ctrl");
    WORD ctrl_port = ntohs(sin.sin_port);

    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(pasv_ls, (struct sockaddr *)&sin, sizeof(sin)) == 0 && listen(pasv_ls, 1) == 0, "bind/listen pasv");
    sinlen = (int)sizeof(sin);
    CHECK(getsockname(pasv_ls, (struct sockaddr *)&sin, &sinlen) == 0, "getsockname pasv");
    WORD pasv_port = ntohs(sin.sin_port);

    /* Fill pasv_ls's accept queue without calling accept() so subsequent connect() stalls in EINPROGRESS. */
    SOCKET fillers[16];
    int nfill = 0;
    BOOL stalled = FALSE;
    for (int i = 0; i < 16; i++) {
        SOCKET s = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
        if (s == INVALID_SOCKET) break;
        u_long nb = 1;
        ioctlsocket(s, FIONBIO, &nb);
        int rc = connect(s, (struct sockaddr *)&sin, sizeof(sin));
        fillers[nfill++] = s;
        if (rc == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            fd_set wfds;
            FD_ZERO(&wfds);
            FD_SET(s, &wfds);
            struct timeval tv = { 0, 80000 };
            if (select(0, NULL, &wfds, NULL, &tv) == 0) {
                stalled = TRUE;
                /* Close this probe socket so we don't leave an extra SYN, keep the filled backlog. */
                closesocket(fillers[--nfill]);
                break;
            }
        }
    }
    CHECK(stalled, "pasv_ls accept queue saturated (connect stalls in EINPROGRESS)");

    ftp_srv_ctx_t srv = { ctrl_ls, pasv_port, CreateEventA(NULL, TRUE, FALSE, NULL), 0 };
    HANDLE hSrv = CreateThread(NULL, 0, ftp_mock_server, &srv, 0, NULL);
    CHECK(hSrv != NULL, "start mock FTP server");

    HINTERNET hSess = InternetOpenA("wave1347", INTERNET_OPEN_TYPE_DIRECT, NULL, NULL, 0);
    CHECK(hSess != NULL, "InternetOpenA");
    if (hSess) {
        DWORD to_ms = 10000;
        InternetSetOptionA(hSess, INTERNET_OPTION_CONNECT_TIMEOUT, &to_ms, sizeof(to_ms));
        HINTERNET hConn = InternetConnectA(hSess, "127.0.0.1", ctrl_port, "user", "pass",
                                           INTERNET_SERVICE_FTP, INTERNET_FLAG_PASSIVE, 0);
        CHECK(hConn != NULL, "InternetConnectA FTP");
        if (hConn) {
            InternetSetOptionA(hConn, INTERNET_OPTION_CONNECT_TIMEOUT, &to_ms, sizeof(to_ms));
            ftp_open_ctx_t open_ctx = { hConn, NULL, 0 };
            HANDLE hOpen = CreateThread(NULL, 0, ftp_open_worker, &open_ctx, 0, NULL);
            CHECK(hOpen != NULL, "start FtpOpenFileA thread");

            DWORD w227 = WaitForSingleObject(srv.sent_227, 3000);
            CHECK(w227 == WAIT_OBJECT_0, "mock FTP server sent 227 PASV");
            Sleep(100); /* Let tcp_connect_host enter poll() on pasv_port */

            ULONGLONG t0 = GetTickCount64();
            BOOL closed = InternetCloseHandle(hConn);
            DWORD wopen = WaitForSingleObject(hOpen, 5000);
            ULONGLONG dt = GetTickCount64() - t0;

            CHECK(closed, "InternetCloseHandle(hConn) succeeded");
            CHECK(wopen == WAIT_OBJECT_0, "FtpOpenFileA thread exited");
            CHECK(open_ctx.hFile == NULL, "FtpOpenFileA failed on cancel");
            CHECK(dt < 500, "InternetCloseHandle aborted PASV connect in < 500ms");
            if (dt >= 500) printf("  [diag] PASV abort took %llu ms\n", (unsigned long long)dt);
            CloseHandle(hOpen);
        }
        InternetCloseHandle(hSess);
    }

    InterlockedExchange(&srv.stop, 1);
    closesocket(ctrl_ls);
    WaitForSingleObject(hSrv, 3000);
    CloseHandle(hSrv);
    CloseHandle(srv.sent_227);
    for (int i = 0; i < nfill; i++) closesocket(fillers[i]);
    closesocket(pasv_ls);
    WSACleanup();
}

/* ================================================================== 2-4. SIB4-C4, SIB4-C5, SIB4-C6: Crypto */
static PCCERT_CONTEXT make_self_signed_cert(const WCHAR *cn, HCRYPTPROV *out_prov, WCHAR *container_out, size_t cch)
{
    static int seq = 0;
    snprintf((char *)container_out, cch, "wave1347_%lu_%d", (unsigned long)GetCurrentProcessId(), ++seq);
    WCHAR wcont[64];
    for (int i = 0; i < 63; i++) {
        wcont[i] = (WCHAR)((char *)container_out)[i];
        if (!wcont[i]) break;
    }
    wcont[63] = 0;

    HCRYPTPROV prov = 0;
    if (!CryptAcquireContextW(&prov, wcont, MS_ENHANCED_PROV_W, PROV_RSA_FULL, CRYPT_NEWKEYSET)) {
        if (!CryptAcquireContextW(&prov, wcont, MS_ENHANCED_PROV_W, PROV_RSA_FULL, 0))
            return NULL;
    }
    HCRYPTKEY key = 0;
    if (!CryptGenKey(prov, AT_SIGNATURE, 0x04000000u /* 1024-bit */, &key)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CryptDestroyKey(key);

    BYTE name_blob[256];
    DWORD name_cb = sizeof(name_blob);
    if (!CertStrToNameW(X509_ASN_ENCODING, cn, CERT_X500_NAME_STR, NULL, name_blob, &name_cb, NULL)) {
        CryptReleaseContext(prov, 0);
        return NULL;
    }
    CERT_NAME_BLOB subj = { name_cb, name_blob };
    CRYPT_KEY_PROV_INFO kpi;
    memset(&kpi, 0, sizeof(kpi));
    kpi.pwszContainerName = wcont;
    kpi.pwszProvName = (LPWSTR)MS_ENHANCED_PROV_W;
    kpi.dwProvType = PROV_RSA_FULL;
    kpi.dwKeySpec = AT_SIGNATURE;

    PCCERT_CONTEXT cert = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    if (out_prov) *out_prov = prov;
    else CryptReleaseContext(prov, 0);
    return cert;
}

static void test_sib4_c4_c5_c6_crypto(BYTE *noacc, BYTE *ro)
{
    /* --- SIB4-C4: CertFindChainInStore holder_of_safe pin --- */
    HCERTSTORE store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CHECK(store != NULL, "CertOpenStore MEMORY");

    HCRYPTPROV prov1 = 0, prov2 = 0;
    WCHAR cont1[64], cont2[64];
    PCCERT_CONTEXT c1 = make_self_signed_cert(L"CN=Wave1347Cert1", &prov1, cont1, sizeof(cont1));
    PCCERT_CONTEXT c2 = make_self_signed_cert(L"CN=Wave1347Cert2", &prov2, cont2, sizeof(cont2));
    CHECK(c1 != NULL && c2 != NULL, "create 2 self-signed certs");

    if (store && c1 && c2) {
        CHECK(CertAddCertificateContextToStore(store, c1, CERT_STORE_ADD_ALWAYS, NULL), "add c1 to store");
        CHECK(CertAddCertificateContextToStore(store, c2, CERT_STORE_ADD_ALWAYS, NULL), "add c2 to store");

        CERT_CHAIN_FIND_BY_ISSUER_PARA fbi;
        memset(&fbi, 0, sizeof(fbi));
        fbi.cbSize = sizeof(fbi);

        PCCERT_CHAIN_CONTEXT ch1 = CertFindChainInStore(store, X509_ASN_ENCODING,
            CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi, NULL);
        CHECK(ch1 != NULL, "CertFindChainInStore first chain");

        if (ch1) {
            /* Duplicate ch1 so we verify CertFindChainInStore consumes exactly 1 caller ref (temp pin dropped cleanly). */
            PCCERT_CHAIN_CONTEXT dup1 = CertDuplicateCertificateChain(ch1);
            CHECK(dup1 == ch1, "CertDuplicateCertificateChain");

            PCCERT_CHAIN_CONTEXT ch2 = CertFindChainInStore(store, X509_ASN_ENCODING,
                CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi, ch1);
            CHECK(ch2 != NULL, "CertFindChainInStore second chain (consuming ch1)");

            /* dup1 must still be alive and usable after ch1 was consumed! */
            CERT_CHAIN_POLICY_PARA pp = { sizeof(pp), 0, NULL };
            CERT_CHAIN_POLICY_STATUS ps = { sizeof(ps), 0, 0, 0, NULL };
            CHECK(CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_BASE, dup1, &pp, &ps),
                  "dup1 remains valid after CertFindChainInStore consumed ch1");
            CertFreeCertificateChain(dup1);

            if (ch2) {
                PCCERT_CHAIN_CONTEXT ch3 = CertFindChainInStore(store, X509_ASN_ENCODING,
                    CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi, ch2);
                CHECK(ch3 == NULL && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
                      "CertFindChainInStore past end returns CRYPT_E_NOT_FOUND");
            }
        }

        /* Forged/invalid prev pointer -> clean failure, no crash. */
        SetLastError(0);
        PCCERT_CHAIN_CONTEXT bad = CertFindChainInStore(store, X509_ASN_ENCODING,
            CERT_CHAIN_FIND_BY_ISSUER_NO_KEY_FLAG, CERT_CHAIN_FIND_BY_ISSUER, &fbi,
            (PCCERT_CHAIN_CONTEXT)(ULONG_PTR)0x1234);
        CHECK(bad == NULL && GetLastError() == (DWORD)E_INVALIDARG, "CertFindChainInStore forged prev -> E_INVALIDARG");
    }

    /* --- SIB4-C5: cr::fill_out probes (CryptExportPublicKeyInfo, CertGetCertificateContextProperty, CryptMsgGetParam) --- */
    if (prov1) {
        DWORD sz = 0;
        CHECK(CryptExportPublicKeyInfo(prov1, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &sz) && sz > 0,
              "CryptExportPublicKeyInfo size query");
        /* Bad pcb pointer (RO / NOACCESS) -> E_ACCESS_VIOLATION */
        SetLastError(0);
        CHECK(!CryptExportPublicKeyInfo(prov1, AT_SIGNATURE, X509_ASN_ENCODING, NULL, (DWORD *)ro) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptExportPublicKeyInfo RO len -> AV");
        SetLastError(0);
        CHECK(!CryptExportPublicKeyInfo(prov1, AT_SIGNATURE, X509_ASN_ENCODING, NULL, (DWORD *)noacc) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptExportPublicKeyInfo NOACCESS len -> AV");
        /* Bad output buffer (RO / NOACCESS) -> E_ACCESS_VIOLATION */
        DWORD big = sz + 64;
        SetLastError(0);
        CHECK(!CryptExportPublicKeyInfo(prov1, AT_SIGNATURE, X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)ro, &big) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptExportPublicKeyInfo RO buf -> AV");
        big = sz + 64;
        SetLastError(0);
        CHECK(!CryptExportPublicKeyInfo(prov1, AT_SIGNATURE, X509_ASN_ENCODING, (PCERT_PUBLIC_KEY_INFO)noacc, &big) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptExportPublicKeyInfo NOACCESS buf -> AV");
    }

    if (c1) {
        DWORD sz = 0;
        CHECK(CertGetCertificateContextProperty(c1, CERT_KEY_PROV_INFO_PROP_ID, NULL, &sz) && sz > 0,
              "CertGetCertificateContextProperty(KEY_PROV_INFO) size query");
        DWORD big = sz + 64;
        SetLastError(0);
        CHECK(!CertGetCertificateContextProperty(c1, CERT_KEY_PROV_INFO_PROP_ID, ro, &big) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CertGetCertificateContextProperty RO buf -> AV");
        big = sz + 64;
        SetLastError(0);
        CHECK(!CertGetCertificateContextProperty(c1, CERT_KEY_PROV_INFO_PROP_ID, noacc, &big) &&
              GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CertGetCertificateContextProperty NOACCESS buf -> AV");
        SetLastError(0);
        CHECK(!CertGetCertificateContextProperty(c1, CERT_KEY_PROV_INFO_PROP_ID, NULL, (DWORD *)ro) &&
              GetLastError() == (DWORD)E_INVALIDARG, "CertGetCertificateContextProperty RO len -> E_INVALIDARG");
    }

    /* CryptMsgGetParam(CMSG_HASH_ALGORITHM_PARAM) on decoded CMSG_HASHED hits algid_out -> cr::fill_out */
    CMSG_HASHED_ENCODE_INFO hei;
    memset(&hei, 0, sizeof(hei));
    hei.cbSize = sizeof(hei);
    hei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    HCRYPTMSG hHash = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, CMSG_HASHED, &hei, NULL, NULL);
    CHECK(hHash != NULL, "CryptMsgOpenToEncode(CMSG_HASHED)");
    if (hHash) {
        static const BYTE msg_data[] = "hello-wave1347";
        BYTE enc_buf[512];
        DWORD enc_cb = sizeof(enc_buf);
        CHECK(CryptMsgUpdate(hHash, msg_data, sizeof(msg_data) - 1, TRUE), "CryptMsgUpdate valid");
        CHECK(CryptMsgGetParam(hHash, CMSG_CONTENT_PARAM, 0, enc_buf, &enc_cb) && enc_cb > 0, "CryptMsgGetParam encoded CMSG_HASHED");
        HCRYPTMSG hDecH = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING | X509_ASN_ENCODING, 0, 0, 0, NULL, NULL);
        CHECK(hDecH && CryptMsgUpdate(hDecH, enc_buf, enc_cb, TRUE), "decode CMSG_HASHED");
        if (hDecH) {
            DWORD sz = 0;
            CHECK(CryptMsgGetParam(hDecH, CMSG_HASH_ALGORITHM_PARAM, 0, NULL, &sz) && sz > 0,
                  "CryptMsgGetParam(HASH_ALGORITHM) size query");
            DWORD big = sz + 64;
            SetLastError(0);
            CHECK(!CryptMsgGetParam(hDecH, CMSG_HASH_ALGORITHM_PARAM, 0, ro, &big) &&
                  GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptMsgGetParam RO buf -> AV");
            big = sz + 64;
            SetLastError(0);
            CHECK(!CryptMsgGetParam(hDecH, CMSG_HASH_ALGORITHM_PARAM, 0, noacc, &big) &&
                  GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptMsgGetParam NOACCESS buf -> AV");
            CryptMsgClose(hDecH);
        }
        CryptMsgClose(hHash);
    }

    /* --- SIB4-C6: BCryptGetProperty(HASH_OID_LIST / ECC_CURVE_NAME_LIST) + CryptMsg encode/decode/update probes --- */
    BCRYPT_ALG_HANDLE hSha = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&hSha, BCRYPT_SHA256_ALGORITHM, NULL, 0) == 0 && hSha != NULL,
          "BCryptOpenAlgorithmProvider(SHA256)");
    if (hSha) {
        ULONG need = 0, got = 0;
        CHECK(BCryptGetProperty(hSha, BCRYPT_HASH_OID_LIST, NULL, 0, &need, 0) == 0 && need > 0,
              "BCryptGetProperty(HASH_OID_LIST) size query");
        CHECK(BCryptGetProperty(hSha, BCRYPT_HASH_OID_LIST, ro, need, &got, 0) == STATUS_INVALID_PARAMETER,
              "BCryptGetProperty(HASH_OID_LIST) RO out -> STATUS_INVALID_PARAMETER");
        CHECK(BCryptGetProperty(hSha, BCRYPT_HASH_OID_LIST, noacc, need, &got, 0) == STATUS_INVALID_PARAMETER,
              "BCryptGetProperty(HASH_OID_LIST) NOACCESS out -> STATUS_INVALID_PARAMETER");
        BCryptCloseAlgorithmProvider(hSha, 0);
    }

    BCRYPT_ALG_HANDLE hEcc = NULL;
    CHECK(BCryptOpenAlgorithmProvider(&hEcc, BCRYPT_ECDSA_P256_ALGORITHM, NULL, 0) == 0 && hEcc != NULL,
          "BCryptOpenAlgorithmProvider(ECDSA_P256)");
    if (hEcc) {
        ULONG need = 0, got = 0;
        CHECK(BCryptGetProperty(hEcc, BCRYPT_ECC_CURVE_NAME_LIST, NULL, 0, &need, 0) == 0 && need > 0,
              "BCryptGetProperty(ECC_CURVE_NAME_LIST) size query");
        CHECK(BCryptGetProperty(hEcc, BCRYPT_ECC_CURVE_NAME_LIST, ro, need, &got, 0) == STATUS_INVALID_PARAMETER,
              "BCryptGetProperty(ECC_CURVE_NAME_LIST) RO out -> STATUS_INVALID_PARAMETER");
        CHECK(BCryptGetProperty(hEcc, BCRYPT_ECC_CURVE_NAME_LIST, noacc, need, &got, 0) == STATUS_INVALID_PARAMETER,
              "BCryptGetProperty(ECC_CURVE_NAME_LIST) NOACCESS out -> STATUS_INVALID_PARAMETER");
        BCryptCloseAlgorithmProvider(hEcc, 0);
    }

    /* CryptMsgOpenToEncode bad stream */
    SetLastError(0);
    CHECK(CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, (PCMSG_STREAM_INFO)noacc) == NULL &&
          GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode bad stream -> E_INVALIDARG");

    /* CryptMsgOpenToEncode(CMSG_HASHED) bad Parameters.pbData (unreadable & NULL with cbData > 0) */
    CMSG_HASHED_ENCODE_INFO bad_hei;
    memset(&bad_hei, 0, sizeof(bad_hei));
    bad_hei.cbSize = sizeof(bad_hei);
    bad_hei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;
    bad_hei.HashAlgorithm.Parameters.cbData = 16;
    bad_hei.HashAlgorithm.Parameters.pbData = noacc;
    SetLastError(0);
    CHECK(CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_HASHED, &bad_hei, NULL, NULL) == NULL &&
          GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(HASHED) unreadable params -> E_INVALIDARG");

    bad_hei.HashAlgorithm.Parameters.pbData = NULL;
    SetLastError(0);
    CHECK(CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_HASHED, &bad_hei, NULL, NULL) == NULL &&
          GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(HASHED) NULL params w/ cbData -> E_INVALIDARG");

    /* CryptMsgOpenToEncode bad inner OID / M_SIGNED / M_ENVELOPED unreadable info */
    SetLastError(0);
    CHECK(CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_HASHED, &hei, (LPSTR)noacc, NULL) == NULL &&
          GetLastError() == (DWORD)CRYPT_E_OID_FORMAT, "CryptMsgOpenToEncode bad inner OID -> CRYPT_E_OID_FORMAT");
    SetLastError(0);
    CHECK(CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_SIGNED, noacc, NULL, NULL) == NULL &&
          GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(SIGNED) unreadable info -> E_INVALIDARG");
    SetLastError(0);
    CHECK(CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_ENVELOPED, noacc, NULL, NULL) == NULL &&
          GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToEncode(ENVELOPED) unreadable info -> E_INVALIDARG");

    /* CryptMsgOpenToDecode bad stream */
    SetLastError(0);
    CHECK(CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, (PCMSG_STREAM_INFO)noacc) == NULL &&
          GetLastError() == (DWORD)E_INVALIDARG, "CryptMsgOpenToDecode bad stream -> E_INVALIDARG");

    /* CryptMsgUpdate bad data pointer on both encode and decode handles */
    HCRYPTMSG hEnc = CryptMsgOpenToEncode(PKCS_7_ASN_ENCODING, 0, CMSG_DATA, NULL, NULL, NULL);
    CHECK(hEnc != NULL, "CryptMsgOpenToEncode(CMSG_DATA)");
    if (hEnc) {
        SetLastError(0);
        CHECK(!CryptMsgUpdate(hEnc, noacc, 32, TRUE) && GetLastError() == (DWORD)E_INVALIDARG,
              "CryptMsgUpdate(encode) unreadable buffer -> E_INVALIDARG");
        CryptMsgClose(hEnc);
    }
    HCRYPTMSG hDec = CryptMsgOpenToDecode(PKCS_7_ASN_ENCODING, 0, 0, 0, NULL, NULL);
    CHECK(hDec != NULL, "CryptMsgOpenToDecode");
    if (hDec) {
        SetLastError(0);
        CHECK(!CryptMsgUpdate(hDec, noacc, 32, TRUE) && GetLastError() == (DWORD)E_INVALIDARG,
              "CryptMsgUpdate(decode) unreadable buffer -> E_INVALIDARG");
        CryptMsgClose(hDec);
    }

    if (c1) CertFreeCertificateContext(c1);
    if (c2) CertFreeCertificateContext(c2);
    if (prov1) CryptReleaseContext(prov1, 0);
    if (prov2) CryptReleaseContext(prov2, 0);
    if (store) CertCloseStore(store, 0);
}

/* ================================================================== 5. SIB4-B2 + #293: Exec heap LFH & external_base / HeapLock LFH */
typedef HANDLE (WINAPI *pRtlCreateHeap_t)(ULONG, void *, SIZE_T, SIZE_T, void *, void *);
typedef HANDLE (WINAPI *pRtlDestroyHeap_t)(HANDLE);

typedef struct {
    HANDLE heap;
    volatile LONG stop;
    volatile LONG iters;
} lfh_churn_ctx_t;

static DWORD WINAPI lfh_churn_worker(void *arg)
{
    lfh_churn_ctx_t *c = (lfh_churn_ctx_t *)arg;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *b[24];
        for (int i = 0; i < 24; i++) b[i] = HeapAlloc(c->heap, 0, 4096);
        for (int i = 0; i < 24; i++) if (b[i]) HeapFree(c->heap, 0, b[i]);
        InterlockedIncrement(&c->iters);
    }
    return 0;
}

static void test_sib4_b2_exec_heap_lfh(void)
{
    HANDLE h = HeapCreate(HEAP_CREATE_ENABLE_EXECUTE, 0, 0);
    CHECK(h != NULL, "HeapCreate(HEAP_CREATE_ENABLE_EXECUTE)");
    if (!h) return;

    void *ptrs[32];
    memset(ptrs, 0, sizeof(ptrs));
    BOOL all_rwx = TRUE;
    for (int i = 0; i < 32; i++) {
        ptrs[i] = HeapAlloc(h, 0, 32);
        if (!ptrs[i]) { all_rwx = FALSE; break; }
        MEMORY_BASIC_INFORMATION mbi;
        if (!VirtualQuery(ptrs[i], &mbi, sizeof(mbi)) || (mbi.Protect & 0xFF) != PAGE_EXECUTE_READWRITE) {
            printf("  [diag] exec heap block %d (%p) prot=0x%lx (expected PAGE_EXECUTE_READWRITE)\n",
                   i, ptrs[i], (unsigned long)mbi.Protect);
            all_rwx = FALSE;
        }
    }
    CHECK(all_rwx, "all 32x 32B allocs on executable heap (crossing 18-alloc LFH threshold) have PAGE_EXECUTE_READWRITE");

    /* Execute mov eax, 0x1347; ret in block 25 (guaranteed LFH slab). */
    if (ptrs[25] && all_rwx) {
        unsigned char *code = (unsigned char *)ptrs[25];
        int val = 0x1347;
        code[0] = 0xB8; /* mov eax, imm32 */
        memcpy(code + 1, &val, 4);
        code[5] = 0xC3; /* ret */
        FlushInstructionCache(GetCurrentProcess(), code, 6);
        int res = ((int (*)(void))code)();
        CHECK(res == 0x1347, "executed stub inside executable heap LFH block #25");
    }

    for (int i = 0; i < 32; i++) if (ptrs[i]) HeapFree(h, 0, ptrs[i]);
    CHECK(HeapDestroy(h), "HeapDestroy exec heap");

    /* #293 item 1 & 3: RtlCreateHeap(ext_base) stays inside ext_base (no LFH escape) and rejects misaligned ext_base. */
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    pRtlCreateHeap_t pRtlCreateHeap = nt ? (pRtlCreateHeap_t)GetProcAddress(nt, "RtlCreateHeap") : NULL;
    pRtlDestroyHeap_t pRtlDestroyHeap = nt ? (pRtlDestroyHeap_t)GetProcAddress(nt, "RtlDestroyHeap") : NULL;
    CHECK(pRtlCreateHeap && pRtlDestroyHeap, "resolved RtlCreateHeap/RtlDestroyHeap");
    if (pRtlCreateHeap && pRtlDestroyHeap) {
        BYTE *ext = (BYTE *)VirtualAlloc(NULL, 0x20000, MEM_RESERVE, PAGE_READWRITE);
        CHECK(ext != NULL, "VirtualAlloc reserve for RtlCreateHeap ext_base");
        if (ext) {
            /* Misaligned ext_base (+0x1000) must be rejected without clobbering LastError and NEVER linked */
            SetLastError(0x1347C0DEu);
            HANDLE hBad = pRtlCreateHeap(0, ext + 0x1000, 0x10000, 0x4000, NULL, NULL);
            CHECK(hBad == NULL && GetLastError() == 0x1347C0DEu,
                  "RtlCreateHeap rejects non-64KiB-aligned ext_base and preserves LastError");
            HANDLE heaps[256];
            DWORD nh = GetProcessHeaps(256, heaps);
            BOOL leaked = FALSE;
            for (DWORD i = 0; i < nh && i < 256; i++) if (heaps[i] == (HANDLE)(ext + 0x1000)) leaked = TRUE;
            CHECK(!leaked, "misaligned ext_base not linked into GetProcessHeaps");

            /* Aligned ext_base: 24x 32B allocs must NEVER activate LFH or escape [ext, ext + 0x10000) */
            HANDLE hExt = pRtlCreateHeap(0, ext, 0x10000, 0x8000, NULL, NULL);
            CHECK(hExt == (HANDLE)ext, "RtlCreateHeap with 64KiB-aligned ext_base");
            if (hExt) {
                void *ep[24];
                BOOL all_in = TRUE;
                for (int i = 0; i < 24; i++) {
                    ep[i] = HeapAlloc(hExt, 0, 32);
                    if (!ep[i] || (BYTE *)ep[i] < ext || (BYTE *)ep[i] >= ext + 0x10000) all_in = FALSE;
                }
                CHECK(all_in, "all 24x 32B allocs on external_base heap stay inside caller ext_base (no LFH escape)");
                ULONG compat = 99;
                SIZE_T csz = 0;
                CHECK(HeapQueryInformation(hExt, HeapCompatibilityInformation, &compat, sizeof(compat), &csz) && compat == 0,
                      "external_base heap does not auto-enable LFH");
                compat = 2;
                SetLastError(0);
                CHECK(!HeapSetInformation(hExt, HeapCompatibilityInformation, &compat, sizeof(compat)) &&
                      GetLastError() == ERROR_INVALID_PARAMETER, "HeapSetInformation(LFH) rejected on external_base heap");
                for (int i = 0; i < 24; i++) if (ep[i]) HeapFree(hExt, 0, ep[i]);
                CHECK(pRtlDestroyHeap(hExt) == NULL, "RtlDestroyHeap(ext_base)");
            }
            CHECK(VirtualFree(ext, 0, MEM_RELEASE), "VirtualFree ext_base");
        }
    }

    /* #293 item 2: Private LFH heap under HeapLock + HeapWalk while another thread churns/retires LFH slabs. */
    HANDLE hl = HeapCreate(0, 0, 0);
    CHECK(hl != NULL, "HeapCreate private LFH HeapWalk concurrency");
    if (hl) {
        void *seed[20];
        for (int i = 0; i < 20; i++) seed[i] = HeapAlloc(hl, 0, 4096);
        for (int i = 0; i < 20; i++) if (seed[i]) HeapFree(hl, 0, seed[i]);

        lfh_churn_ctx_t ch = { hl, 0, 0 };
        HANDLE wt = CreateThread(NULL, 0, lfh_churn_worker, &ch, 0, NULL);
        CHECK(wt != NULL, "start LFH churn worker");
        if (wt) {
            for (int r = 0; r < 10; r++) {
                CHECK(HeapLock(hl), "HeapLock private LFH during concurrent churn");
                LONG before = InterlockedCompareExchange(&ch.iters, 0, 0);
                PROCESS_HEAP_ENTRY pe;
                memset(&pe, 0, sizeof(pe));
                int walked = 0;
                while (HeapWalk(hl, &pe) && walked < 4096) walked++;
                CHECK(walked >= 1, "HeapWalk succeeded under HeapLock during concurrent LFH slab retirement");
                if (r == 0) {
                    /* Verify Win11 26100 parity: private LFH alloc/free still progresses under HeapLock */
                    for (int k = 0; k < 40 && InterlockedCompareExchange(&ch.iters, 0, 0) == before; k++) Sleep(5);
                    CHECK(InterlockedCompareExchange(&ch.iters, 0, 0) > before,
                          "private LFH alloc/free stays non-blocking under HeapLock (Win11 26100)");
                }
                CHECK(HeapUnlock(hl), "HeapUnlock private LFH");
            }
            InterlockedExchange(&ch.stop, 1);
            WaitForSingleObject(wt, 5000);
            CloseHandle(wt);
        }
        CHECK(HeapDestroy(hl), "HeapDestroy private LFH");
    }
}

/* ================================================================== 6. SIB4-B8: TpAlloc* & Tp*PoolStackInformation */
typedef struct {
    DWORD Version;
    void *Pool;
    void *CleanupGroup;
    void *CancelCallback;
    HMODULE RaceDll;
    void *ActivationContext;
    void *FinalizationCallback;
    DWORD Flags;
    DWORD CallbackPriority;
    DWORD Size;
} my_tp_env3_t;

typedef struct {
    SIZE_T StackReserve;
    SIZE_T StackCommit;
} my_tp_stack_info_t;

typedef void (WINAPI *my_tp_work_cb_t)(void *, void *, void *);
typedef void (WINAPI *my_tp_timer_cb_t)(void *, void *, void *);
typedef void (WINAPI *my_tp_wait_cb_t)(void *, void *, void *, DWORD);

typedef LONG (WINAPI *pTpAllocPool_t)(void **, void *);
typedef void (WINAPI *pTpReleasePool_t)(void *);
typedef LONG (WINAPI *pTpAllocWork_t)(void **, my_tp_work_cb_t, void *, const my_tp_env3_t *);
typedef void (WINAPI *pTpReleaseWork_t)(void *);
typedef LONG (WINAPI *pTpAllocTimer_t)(void **, my_tp_timer_cb_t, void *, const my_tp_env3_t *);
typedef void (WINAPI *pTpReleaseTimer_t)(void *);
typedef LONG (WINAPI *pTpAllocWait_t)(void **, my_tp_wait_cb_t, void *, const my_tp_env3_t *);
typedef void (WINAPI *pTpReleaseWait_t)(void *);
typedef LONG (WINAPI *pTpAllocCleanupGroup_t)(void **);
typedef void (WINAPI *pTpReleaseCleanupGroup_t)(void *);
typedef LONG (WINAPI *pTpSetPoolStackInformation_t)(void *, const my_tp_stack_info_t *);
typedef LONG (WINAPI *pTpQueryPoolStackInformation_t)(void *, my_tp_stack_info_t *);
typedef LONG (WINAPI *pTpSimpleTryPost_t)(void *, void *, const my_tp_env3_t *);
typedef LONG (WINAPI *pTpCallbackMayRunLong_t)(void *);

static void WINAPI dummy_work_cb(void *in, void *ctx, void *w) { (void)in; (void)ctx; (void)w; }
static void WINAPI dummy_timer_cb(void *in, void *ctx, void *t) { (void)in; (void)ctx; (void)t; }
static void WINAPI dummy_wait_cb(void *in, void *ctx, void *w, DWORD r) { (void)in; (void)ctx; (void)w; (void)r; }

static void test_sib4_b8_threadpool_nt(BYTE *noacc, BYTE *ro)
{
    HMODULE nt = GetModuleHandleA("ntdll.dll");
    CHECK(nt != NULL, "GetModuleHandleA(ntdll.dll)");
    if (!nt) return;

    pTpAllocPool_t pAllocPool = (pTpAllocPool_t)GetProcAddress(nt, "TpAllocPool");
    pTpReleasePool_t pReleasePool = (pTpReleasePool_t)GetProcAddress(nt, "TpReleasePool");
    pTpAllocWork_t pAllocWork = (pTpAllocWork_t)GetProcAddress(nt, "TpAllocWork");
    pTpReleaseWork_t pReleaseWork = (pTpReleaseWork_t)GetProcAddress(nt, "TpReleaseWork");
    pTpAllocTimer_t pAllocTimer = (pTpAllocTimer_t)GetProcAddress(nt, "TpAllocTimer");
    pTpReleaseTimer_t pReleaseTimer = (pTpReleaseTimer_t)GetProcAddress(nt, "TpReleaseTimer");
    pTpAllocWait_t pAllocWait = (pTpAllocWait_t)GetProcAddress(nt, "TpAllocWait");
    pTpReleaseWait_t pReleaseWait = (pTpReleaseWait_t)GetProcAddress(nt, "TpReleaseWait");
    pTpAllocCleanupGroup_t pAllocCG = (pTpAllocCleanupGroup_t)GetProcAddress(nt, "TpAllocCleanupGroup");
    pTpReleaseCleanupGroup_t pReleaseCG = (pTpReleaseCleanupGroup_t)GetProcAddress(nt, "TpReleaseCleanupGroup");
    pTpSetPoolStackInformation_t pSetStack = (pTpSetPoolStackInformation_t)GetProcAddress(nt, "TpSetPoolStackInformation");
    pTpQueryPoolStackInformation_t pQueryStack = (pTpQueryPoolStackInformation_t)GetProcAddress(nt, "TpQueryPoolStackInformation");
    pTpSimpleTryPost_t pSimpleTryPost = (pTpSimpleTryPost_t)GetProcAddress(nt, "TpSimpleTryPost");
    pTpCallbackMayRunLong_t pMayRunLong = (pTpCallbackMayRunLong_t)GetProcAddress(nt, "TpCallbackMayRunLong");
    CHECK(pAllocPool && pReleasePool && pAllocWork && pReleaseWork && pAllocTimer && pReleaseTimer &&
          pAllocWait && pReleaseWait && pAllocCG && pReleaseCG && pSetStack && pQueryStack &&
          pSimpleTryPost && pMayRunLong,
          "resolved all ntdll Tp* exports");
    if (!pAllocPool || !pAllocWork || !pAllocTimer || !pAllocWait || !pAllocCG || !pSetStack || !pQueryStack ||
        !pSimpleTryPost || !pMayRunLong) return;

    const DWORD SENTINEL = 0x1347BEEFu;
    my_tp_env3_t bad_env;
    memset(&bad_env, 0, sizeof(bad_env));
    bad_env.Version = 3;
    bad_env.CallbackPriority = 99; /* > TP_CALLBACK_PRIORITY_LOW (2) */
    bad_env.Size = sizeof(bad_env);

    void *obj = (void *)(ULONG_PTR)0xCAFE;
    SetLastError(SENTINEL);
    CHECK(pAllocWork(&obj, dummy_work_cb, NULL, &bad_env) == STATUS_INVALID_PARAMETER &&
          GetLastError() == SENTINEL, "TpAllocWork invalid priority -> STATUS_INVALID_PARAMETER, preserves LastError");

    SetLastError(SENTINEL);
    CHECK(pAllocTimer(&obj, dummy_timer_cb, NULL, &bad_env) == STATUS_INVALID_PARAMETER &&
          GetLastError() == SENTINEL, "TpAllocTimer invalid priority -> STATUS_INVALID_PARAMETER, preserves LastError");

    SetLastError(SENTINEL);
    CHECK(pAllocWait(&obj, dummy_wait_cb, NULL, &bad_env) == STATUS_INVALID_PARAMETER &&
          GetLastError() == SENTINEL, "TpAllocWait invalid priority -> STATUS_INVALID_PARAMETER, preserves LastError");

    /* kernel32 CreateThreadpoolWork/Timer/Wait also reject invalid v3 priority */
    SetLastError(0);
    CHECK(CreateThreadpoolWork((PTP_WORK_CALLBACK)dummy_work_cb, NULL, (PTP_CALLBACK_ENVIRON)&bad_env) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolWork invalid priority -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(CreateThreadpoolTimer((PTP_TIMER_CALLBACK)dummy_timer_cb, NULL, (PTP_CALLBACK_ENVIRON)&bad_env) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolTimer invalid priority -> ERROR_INVALID_PARAMETER");
    SetLastError(0);
    CHECK(CreateThreadpoolWait((PTP_WAIT_CALLBACK)dummy_wait_cb, NULL, (PTP_CALLBACK_ENVIRON)&bad_env) == NULL &&
          GetLastError() == ERROR_INVALID_PARAMETER, "CreateThreadpoolWait invalid priority -> ERROR_INVALID_PARAMETER");

    /* TpSimpleTryPost & TpCallbackMayRunLong return STATUS_INVALID_PARAMETER on unreadable/unwritable ptrs */
    SetLastError(SENTINEL);
    CHECK(pSimpleTryPost(noacc, NULL, NULL) == STATUS_INVALID_PARAMETER && GetLastError() == SENTINEL,
          "TpSimpleTryPost unreadable cb -> STATUS_INVALID_PARAMETER + LastError");
    SetLastError(SENTINEL);
    CHECK(pMayRunLong(noacc) == STATUS_INVALID_PARAMETER && GetLastError() == SENTINEL,
          "TpCallbackMayRunLong unwritable instance -> STATUS_INVALID_PARAMETER + LastError");

    /* Valid allocations also preserve LastError */
    void *w = NULL, *t = NULL, *wt = NULL, *cg = NULL, *pool = NULL;
    SetLastError(SENTINEL);
    CHECK(pAllocWork(&w, dummy_work_cb, NULL, NULL) == STATUS_SUCCESS && w != NULL && GetLastError() == SENTINEL,
          "TpAllocWork valid preserves LastError");
    if (w) pReleaseWork(w);

    SetLastError(SENTINEL);
    CHECK(pAllocTimer(&t, dummy_timer_cb, NULL, NULL) == STATUS_SUCCESS && t != NULL && GetLastError() == SENTINEL,
          "TpAllocTimer valid preserves LastError");
    if (t) pReleaseTimer(t);

    SetLastError(SENTINEL);
    CHECK(pAllocWait(&wt, dummy_wait_cb, NULL, NULL) == STATUS_SUCCESS && wt != NULL && GetLastError() == SENTINEL,
          "TpAllocWait valid preserves LastError");
    if (wt) pReleaseWait(wt);

    SetLastError(SENTINEL);
    CHECK(pAllocCG(&cg) == STATUS_SUCCESS && cg != NULL && GetLastError() == SENTINEL,
          "TpAllocCleanupGroup valid preserves LastError");
    if (cg) pReleaseCG(cg);

    SetLastError(SENTINEL);
    CHECK(pAllocPool(&pool, NULL) == STATUS_SUCCESS && pool != NULL && GetLastError() == SENTINEL,
          "TpAllocPool valid preserves LastError");

    if (pool) {
        my_tp_stack_info_t si = { 0x100000, 0x10000 }, qi = { 0, 0 };

        /* Invalid pool -> STATUS_INVALID_PARAMETER, preserves LastError */
        SetLastError(SENTINEL);
        CHECK(pQueryStack((void *)(ULONG_PTR)0x1234, &qi) == STATUS_INVALID_PARAMETER &&
              GetLastError() == SENTINEL, "TpQueryPoolStackInformation bad pool -> STATUS_INVALID_PARAMETER + LastError");

        SetLastError(SENTINEL);
        CHECK(pSetStack((void *)(ULONG_PTR)0x1234, &si) == STATUS_INVALID_PARAMETER &&
              GetLastError() == SENTINEL, "TpSetPoolStackInformation bad pool -> STATUS_INVALID_PARAMETER + LastError");

        /* Unwritable/unreadable info pointer -> STATUS_ACCESS_VIOLATION, preserves LastError */
        SetLastError(SENTINEL);
        CHECK(pQueryStack(pool, (my_tp_stack_info_t *)ro) == STATUS_ACCESS_VIOLATION &&
              GetLastError() == SENTINEL, "TpQueryPoolStackInformation RO ptr -> STATUS_ACCESS_VIOLATION + LastError");

        SetLastError(SENTINEL);
        CHECK(pQueryStack(pool, (my_tp_stack_info_t *)noacc) == STATUS_ACCESS_VIOLATION &&
              GetLastError() == SENTINEL, "TpQueryPoolStackInformation NOACCESS ptr -> STATUS_ACCESS_VIOLATION + LastError");

        SetLastError(SENTINEL);
        CHECK(pSetStack(pool, (const my_tp_stack_info_t *)noacc) == STATUS_ACCESS_VIOLATION &&
              GetLastError() == SENTINEL, "TpSetPoolStackInformation NOACCESS ptr -> STATUS_ACCESS_VIOLATION + LastError");

        /* Valid set + query round-trip preserves LastError */
        SetLastError(SENTINEL);
        CHECK(pSetStack(pool, &si) == STATUS_SUCCESS && GetLastError() == SENTINEL,
              "TpSetPoolStackInformation valid + LastError");
        SetLastError(SENTINEL);
        CHECK(pQueryStack(pool, &qi) == STATUS_SUCCESS && qi.StackReserve == si.StackReserve &&
              qi.StackCommit == si.StackCommit && GetLastError() == SENTINEL,
              "TpQueryPoolStackInformation round-trip + LastError");

        pReleasePool(pool);
    }
}

/* ================================================================== 7. SIB3-C9: services write_atomic + ControlService */
#define SVC_NAME L"Wave1347TestSvc"
static SERVICE_STATUS_HANDLE g_sh;
static SERVICE_STATUS g_ss;
static HANDLE g_stop_ev;
static volatile LONG g_got_200;

static void svc_report(DWORD state)
{
    g_ss.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    g_ss.dwCurrentState = state;
    g_ss.dwControlsAccepted = (state == SERVICE_RUNNING) ? SERVICE_ACCEPT_STOP : 0;
    SetServiceStatus(g_sh, &g_ss);
}

static DWORD WINAPI svc_handler(DWORD code, DWORD type, void *data, void *ctx)
{
    (void)type; (void)data; (void)ctx;
    if (code == SERVICE_CONTROL_STOP) {
        svc_report(SERVICE_STOP_PENDING);
        SetEvent(g_stop_ev);
        return NO_ERROR;
    }
    if (code == 200) {
        InterlockedIncrement(&g_got_200);
        return NO_ERROR;
    }
    if (code == SERVICE_CONTROL_INTERROGATE) return NO_ERROR;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

static void WINAPI svc_main(DWORD argc, WCHAR **argv)
{
    (void)argc; (void)argv;
    g_sh = RegisterServiceCtrlHandlerExW(SVC_NAME, svc_handler, NULL);
    g_stop_ev = CreateEventW(NULL, TRUE, FALSE, NULL);
    svc_report(SERVICE_RUNNING);
    WaitForSingleObject(g_stop_ev, 15000);
    svc_report(SERVICE_STOPPED);
}

static void test_sib3_c9_services(void)
{
    SC_HANDLE scm = OpenSCManagerW(NULL, NULL, SC_MANAGER_ALL_ACCESS);
    CHECK(scm != NULL, "OpenSCManagerW");
    if (!scm) return;

    /* Clean up any stale registration from an aborted previous run */
    SC_HANDLE old = OpenServiceW(scm, SVC_NAME, SERVICE_ALL_ACCESS);
    if (old) {
        SERVICE_STATUS st;
        ControlService(old, SERVICE_CONTROL_STOP, &st);
        DeleteService(old);
        CloseServiceHandle(old);
    }

    WCHAR self[MAX_PATH] = { 0 };
    GetModuleFileNameW(NULL, self, MAX_PATH);
    WCHAR cmd[MAX_PATH + 32];
    swprintf(cmd, MAX_PATH + 32, L"\"%ls\" --svc", self);

    SC_HANDLE svc = CreateServiceW(scm, SVC_NAME, L"Wave 1347 Test Service",
        SERVICE_ALL_ACCESS, SERVICE_WIN32_OWN_PROCESS, SERVICE_DEMAND_START,
        SERVICE_ERROR_NORMAL, cmd, NULL, NULL, NULL, NULL, NULL);
    CHECK(svc != NULL, "CreateServiceW (write_atomic .conf)");
    if (svc) {
        /* Update config to exercise write_atomic overwrite path */
        CHECK(ChangeServiceConfigW(svc, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE, SERVICE_NO_CHANGE,
              NULL, NULL, NULL, NULL, NULL, NULL, L"Wave 1347 Updated Display"),
              "ChangeServiceConfigW (write_atomic overwrite)");

        DWORD need = 0;
        QueryServiceConfigW(svc, NULL, 0, &need);
        QUERY_SERVICE_CONFIGW *cfg = (QUERY_SERVICE_CONFIGW *)malloc(need ? need : 1024);
        CHECK(cfg && QueryServiceConfigW(svc, cfg, need, &need) &&
              cfg->lpDisplayName && wcscmp(cfg->lpDisplayName, L"Wave 1347 Updated Display") == 0,
              "QueryServiceConfigW persisted updated config");
        free(cfg);

        /* Start service, deliver custom control 200 and STOP via ControlService (ctl_connect + ctl_write) */
        CHECK(StartServiceW(svc, 0, NULL), "StartServiceW");
        SERVICE_STATUS st;
        memset(&st, 0, sizeof(st));
        for (int i = 0; i < 60; i++) {
            if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING) break;
            Sleep(50);
        }
        CHECK(st.dwCurrentState == SERVICE_RUNNING, "service reached SERVICE_RUNNING");
        if (st.dwCurrentState == SERVICE_RUNNING) {
            CHECK(ControlService(svc, 200, &st), "ControlService(200) succeeded");
            CHECK(ControlService(svc, SERVICE_CONTROL_INTERROGATE, &st), "ControlService(INTERROGATE) succeeded");
            CHECK(ControlService(svc, SERVICE_CONTROL_STOP, &st), "ControlService(STOP) succeeded");
            for (int i = 0; i < 60; i++) {
                if (QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_STOPPED) break;
                Sleep(50);
            }
            CHECK(st.dwCurrentState == SERVICE_STOPPED, "service reached SERVICE_STOPPED");
        }
        CHECK(DeleteService(svc), "DeleteService");
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

int main(int argc, char **argv)
{
    if (argc >= 2 && strcmp(argv[1], "--svc") == 0) {
        SERVICE_TABLE_ENTRYW tbl[] = { { (LPWSTR)SVC_NAME, svc_main }, { NULL, NULL } };
        StartServiceCtrlDispatcherW(tbl);
        return 0;
    }

    BYTE *noacc = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    BYTE *ro = (BYTE *)VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    CHECK(noacc != NULL && ro != NULL, "allocate NOACCESS and READONLY guard pages");
    if (!noacc || !ro) return 1;

    test_sib4_c3_ftp_pasv_close_abort();
    test_sib4_c4_c5_c6_crypto(noacc, ro);
    test_sib4_b2_exec_heap_lfh();
    test_sib4_b8_threadpool_nt(noacc, ro);
    test_sib3_c9_services();

    VirtualFree(noacc, 0, MEM_RELEASE);
    VirtualFree(ro, 0, MEM_RELEASE);

    if (fails) {
        printf("WAVE_1347_NET_CRYPTO_HEAP_TP_SIBLINGS FAILED (%d failures)\n", fails);
        return 1;
    }
    printf("WAVE_1347_NET_CRYPTO_HEAP_TP_SIBLINGS OK\n");
    return 0;
}
