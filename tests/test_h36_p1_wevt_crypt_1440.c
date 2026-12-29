/*
 * test_h36_p1_wevt_crypt_1440.c — Bug Hunt 36 P1/P2 Container Leaks & Caps Batch:
 *   1. wevtapi.cpp (H36-SC-05): EvtGetExtendedStatus thread-local isolation &
 *      zero stale TID-reuse collision after thread churn.
 *   2. crypt_chain.cpp (H36-SC-05): auto_failed bounded two-generation negative
 *      cache (evicts old failures after >512 distinct URLs while keeping recent
 *      failures cached instead of freezing or growing unboundedly).
 *   3. crypt_msg.cpp (H36-SC-09): CryptQueryObject(CERT_QUERY_OBJECT_BLOB) on
 *      an embedded-PKCS7 PE blob succeeds when %TEMP% exceeds 512 WCHARs (RH-2),
 *      and still fails when %TEMP% is a non-existent >512-WCHAR path.
 *   4. security_access.cpp (H36-SC-08): CreateRestrictedToken accepts ndis/ndel
 *      > 0x100000u (no artificial ERROR_ARITHMETIC_OVERFLOW cap) while still
 *      rejecting overflow/unreadable arrays with ERROR_NOACCESS and NULL arrays
 *      with ERROR_INVALID_PARAMETER; LogonUserW/A accept >1024-char passwords
 *      and >512-char usernames/domains without artificial ERROR_INVALID_PARAMETER.
 */
#define _WIN32_WINNT 0x0A00
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wchar.h>

static int g_fail = 0;

#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL [%s:%d]: " fmt "\n", __FILE__, __LINE__, ##__VA_ARGS__); \
        g_fail++; \
    } \
} while (0)

/* =========================================================================
 * 1. wevtapi.cpp (H36-SC-05): thread-local EvtGetExtendedStatus
 * ========================================================================= */
typedef HANDLE (WINAPI *pEvtQuery_t)(HANDLE, LPCWSTR, LPCWSTR, DWORD);
typedef HANDLE (WINAPI *pEvtCreateBookmark_t)(LPCWSTR);
typedef DWORD  (WINAPI *pEvtGetExtendedStatus_t)(DWORD, LPWSTR, PDWORD);
typedef BOOL   (WINAPI *pEvtClose_t)(HANDLE);

typedef struct {
    pEvtQuery_t fnQuery;
    pEvtCreateBookmark_t fnBookmark;
    pEvtGetExtendedStatus_t fnExt;
    pEvtClose_t fnClose;
    int set_bookmark;
    int init_empty_ok;
    int after_set_ok;
} EvtThreadCtx;

static DWORD WINAPI evt_status_worker(LPVOID arg)
{
    EvtThreadCtx *c = (EvtThreadCtx *)arg;
    WCHAR buf[256];
    DWORD used = 0;
    buf[0] = L'X';
    DWORD r0 = c->fnExt(256, buf, &used);
    /* Fresh thread must start with an empty extended status (no stale TID collision) */
    c->init_empty_ok = (r0 == ERROR_SUCCESS && used == 1 && buf[0] == 0);
    if (c->set_bookmark) {
        HANDLE h = c->fnBookmark(L"<bad-bookmark");
        if (h) c->fnClose(h);
        buf[0] = 0;
        used = 0;
        DWORD r1 = c->fnExt(256, buf, &used);
        c->after_set_ok = (r1 == ERROR_SUCCESS && wcsstr(buf, L"bookmark") != NULL);
    } else {
        c->after_set_ok = 1;
    }
    return 0;
}

static void test_wevtapi_ext_status_tls(void)
{
    HMODULE hw = LoadLibraryA("wevtapi.dll");
    CHECK(hw != NULL, "LoadLibrary wevtapi.dll");
    if (!hw) return;

    pEvtQuery_t fnQuery = (pEvtQuery_t)(void *)GetProcAddress(hw, "EvtQuery");
    pEvtCreateBookmark_t fnBookmark = (pEvtCreateBookmark_t)(void *)GetProcAddress(hw, "EvtCreateBookmark");
    pEvtGetExtendedStatus_t fnExt = (pEvtGetExtendedStatus_t)(void *)GetProcAddress(hw, "EvtGetExtendedStatus");
    pEvtClose_t fnClose = (pEvtClose_t)(void *)GetProcAddress(hw, "EvtClose");
    CHECK(fnQuery && fnBookmark && fnExt && fnClose, "wevtapi exports");
    if (!fnQuery || !fnBookmark || !fnExt || !fnClose) return;

    /* Trigger malformed query on main thread */
    HANDLE hq = fnQuery(NULL, L"Application", L"<QueryList><malformed", 1 /* EvtQueryChannelPath */);
    CHECK(hq == NULL, "malformed EvtQuery fails");
    if (hq) fnClose(hq);

    WCHAR main_buf[256] = {0};
    DWORD main_used = 0;
    DWORD mr = fnExt(256, main_buf, &main_used);
    CHECK(mr == ERROR_SUCCESS && wcsstr(main_buf, L"query") != NULL,
          "main thread EvtGetExtendedStatus got r=%lu '%ls'", (unsigned long)mr, main_buf);

    /* Churn 64 worker threads: each starts empty, sets bookmark status, exits */
    int empty_ok = 0, set_ok = 0;
    for (int i = 0; i < 64; i++) {
        EvtThreadCtx ctx = { fnQuery, fnBookmark, fnExt, fnClose, 1, 0, 0 };
        HANDLE th = CreateThread(NULL, 0, evt_status_worker, &ctx, 0, NULL);
        CHECK(th != NULL, "CreateThread %d", i);
        if (th) {
            WaitForSingleObject(th, INFINITE);
            CloseHandle(th);
            empty_ok += ctx.init_empty_ok;
            set_ok += ctx.after_set_ok;
        }
    }
    CHECK(empty_ok == 64 && set_ok == 64,
          "wevtapi TLS thread churn: empty_ok=%d set_ok=%d (expected 64/64)", empty_ok, set_ok);

    /* Main thread's own extended status must remain undisturbed */
    WCHAR main_buf2[256] = {0};
    DWORD main_used2 = 0;
    DWORD mr2 = fnExt(256, main_buf2, &main_used2);
    CHECK(mr2 == ERROR_SUCCESS && wcscmp(main_buf, main_buf2) == 0,
          "main thread status preserved: '%ls' vs '%ls'", main_buf, main_buf2);
}

/* =========================================================================
 * Shared RSA/X509 helper for crypt_chain + crypt_msg tests
 * ========================================================================= */
static BOOL make_cert_der(HCRYPTPROV prov, const CERT_PUBLIC_KEY_INFO *pub,
                          const char *subj_str, const char *iss_str,
                          BOOL is_ca, LPCWSTR aia_url, BYTE serial_hi, BYTE serial_lo,
                          BYTE **out_der, DWORD *out_len)
{
    BYTE sub_nb[256], iss_nb[256];
    DWORD sub_nl = sizeof sub_nb, iss_nl = sizeof iss_nb;
    if (!CertStrToNameA(X509_ASN_ENCODING, subj_str, CERT_X500_NAME_STR, NULL, sub_nb, &sub_nl, NULL))
        return FALSE;
    if (!CertStrToNameA(X509_ASN_ENCODING, iss_str, CERT_X500_NAME_STR, NULL, iss_nb, &iss_nl, NULL))
        return FALSE;

    FILETIME ft_now;
    GetSystemTimeAsFileTime(&ft_now);
    ULARGE_INTEGER u;
    u.LowPart = ft_now.dwLowDateTime;
    u.HighPart = ft_now.dwHighDateTime;
    ULARGE_INTEGER nb = { .QuadPart = u.QuadPart - 864000000000ULL };
    ULARGE_INTEGER na = { .QuadPart = u.QuadPart + 864000000000ULL * 30ULL };

    CERT_EXTENSION exts[2];
    DWORD nexts = 0;
    BYTE bc_der[64], aia_der[256];
    DWORD bc_len = sizeof bc_der, aia_len = sizeof aia_der;

    if (is_ca) {
        CERT_BASIC_CONSTRAINTS2_INFO bc = { TRUE, FALSE, 0 };
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_BASIC_CONSTRAINTS2, &bc, 0, NULL, bc_der, &bc_len))
            return FALSE;
        memset(&exts[nexts], 0, sizeof exts[nexts]);
        exts[nexts].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2;
        exts[nexts].fCritical = TRUE;
        exts[nexts].Value.cbData = bc_len;
        exts[nexts].Value.pbData = bc_der;
        nexts++;
    }
    if (aia_url) {
        CERT_ACCESS_DESCRIPTION cad;
        memset(&cad, 0, sizeof cad);
        cad.pszAccessMethod = (LPSTR)"1.3.6.1.5.5.7.48.2"; /* szOID_PKIX_CA_ISSUERS */
        cad.AccessLocation.dwAltNameChoice = CERT_ALT_NAME_URL;
        cad.AccessLocation.pwszURL = (LPWSTR)aia_url;
        CERT_AUTHORITY_INFO_ACCESS aia = { 1, &cad };
        if (!CryptEncodeObjectEx(X509_ASN_ENCODING, X509_AUTHORITY_INFO_ACCESS, &aia, 0, NULL, aia_der, &aia_len))
            return FALSE;
        memset(&exts[nexts], 0, sizeof exts[nexts]);
        exts[nexts].pszObjId = (LPSTR)"1.3.6.1.5.5.7.1.1"; /* szOID_AUTHORITY_INFO_ACCESS */
        exts[nexts].fCritical = FALSE;
        exts[nexts].Value.cbData = aia_len;
        exts[nexts].Value.pbData = aia_der;
        nexts++;
    }

    BYTE sn[4] = { serial_lo, serial_hi, 0x36, 0x14 };
    CERT_INFO ci;
    memset(&ci, 0, sizeof ci);
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = sizeof sn;
    ci.SerialNumber.pbData = sn;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer.cbData = iss_nl;
    ci.Issuer.pbData = iss_nb;
    ci.NotBefore.dwLowDateTime = nb.LowPart;
    ci.NotBefore.dwHighDateTime = nb.HighPart;
    ci.NotAfter.dwLowDateTime = na.LowPart;
    ci.NotAfter.dwHighDateTime = na.HighPart;
    ci.Subject.cbData = sub_nl;
    ci.Subject.pbData = sub_nb;
    ci.SubjectPublicKeyInfo = *pub;
    ci.cExtension = nexts;
    ci.rgExtension = nexts ? exts : NULL;

    CRYPT_ALGORITHM_IDENTIFIER alg;
    memset(&alg, 0, sizeof alg);
    alg.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    DWORD dl = 0;
    if (!CryptSignAndEncodeCertificate(prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                       X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, NULL, &dl) || !dl)
        return FALSE;
    *out_der = (BYTE *)malloc(dl);
    if (!*out_der) return FALSE;
    if (!CryptSignAndEncodeCertificate(prov, AT_SIGNATURE, X509_ASN_ENCODING,
                                       X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, *out_der, &dl)) {
        free(*out_der);
        *out_der = NULL;
        return FALSE;
    }
    *out_len = dl;
    return TRUE;
}

/* =========================================================================
 * 2. crypt_chain.cpp (H36-SC-05): bounded 2-gen auto_failed negative cache
 * ========================================================================= */
#define AIA_URL_COUNT 520

typedef struct {
    SOCKET listen_sock;
    volatile LONG stop;
    LONG hits[AIA_URL_COUNT];
} AiaServer;

static DWORD WINAPI aia_http_server(LPVOID arg)
{
    AiaServer *s = (AiaServer *)arg;
    static const char kResp404[] =
        "HTTP/1.1 404 Not Found\r\n"
        "Content-Length: 0\r\n"
        "Connection: close\r\n\r\n";

    while (!InterlockedCompareExchange(&s->stop, 0, 0)) {
        fd_set rfds;
        FD_ZERO(&rfds);
        FD_SET(s->listen_sock, &rfds);
        struct timeval tv = { 0, 50000 };
        int sel = select(0, &rfds, NULL, NULL, &tv);
        if (sel <= 0) continue;
        SOCKET c = accept(s->listen_sock, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char req[512];
        int n = recv(c, req, sizeof(req) - 1, 0);
        if (n > 0) {
            req[n] = 0;
            const char *p = strstr(req, "/f");
            if (p) {
                int idx = atoi(p + 2);
                if (idx >= 0 && idx < AIA_URL_COUNT)
                    InterlockedIncrement(&s->hits[idx]);
            }
            send(c, kResp404, (int)(sizeof(kResp404) - 1), 0);
        }
        closesocket(c);
    }
    return 0;
}

static void query_aia_leaf(HCRYPTPROV prov, const CERT_PUBLIC_KEY_INFO *pub, WORD port, int idx)
{
    WCHAR url[128];
    _snwprintf(url, 128, L"http://127.0.0.1:%u/f%d.cer", (unsigned)port, idx);
    BYTE *der = NULL;
    DWORD len = 0;
    if (!make_cert_der(prov, pub, "CN=H36Leaf", "CN=H36MissingIssuer", FALSE, url,
                       (BYTE)(idx >> 8), (BYTE)(idx & 0xFF), &der, &len))
        return;
    PCCERT_CONTEXT cc = CertCreateCertificateContext(X509_ASN_ENCODING, der, len);
    free(der);
    if (!cc) return;
    CERT_CHAIN_PARA para;
    memset(&para, 0, sizeof para);
    para.cbSize = sizeof para;
    PCCERT_CHAIN_CONTEXT ch = NULL;
    if (CertGetCertificateChain(NULL, cc, NULL, NULL, &para, 0, NULL, &ch) && ch)
        CertFreeCertificateChain(ch);
    CertFreeCertificateContext(cc);
}

static void test_crypt_chain_auto_failed(HCRYPTPROV prov, const CERT_PUBLIC_KEY_INFO *pub)
{
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        CHECK(0, "WSAStartup failed");
        return;
    }

    AiaServer srv;
    memset(&srv, 0, sizeof srv);
    srv.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(srv.listen_sock != INVALID_SOCKET, "socket");
    if (srv.listen_sock == INVALID_SOCKET) { WSACleanup(); return; }

    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    addr.sin_port = 0;
    CHECK(bind(srv.listen_sock, (struct sockaddr *)&addr, sizeof addr) == 0, "bind");
    CHECK(listen(srv.listen_sock, 32) == 0, "listen");
    int alen = sizeof addr;
    CHECK(getsockname(srv.listen_sock, (struct sockaddr *)&addr, &alen) == 0, "getsockname");
    WORD port = ntohs(addr.sin_port);

    HANDLE th = CreateThread(NULL, 0, aia_http_server, &srv, 0, NULL);
    CHECK(th != NULL, "start AIA server thread");
    if (!th) { closesocket(srv.listen_sock); WSACleanup(); return; }

    /* 1) First failure populates negative cache; immediate retry must hit cache (still 1 HTTP req) */
    query_aia_leaf(prov, pub, port, 0);
    LONG h0_first = InterlockedCompareExchange(&srv.hits[0], 0, 0);
    query_aia_leaf(prov, pub, port, 0);
    LONG h0_second = InterlockedCompareExchange(&srv.hits[0], 0, 0);
    CHECK(h0_first == 1 && h0_second == 1,
          "auto_failed caches failure 0: first=%ld second=%ld", (long)h0_first, (long)h0_second);

    /* 2) Trigger 519 more distinct failing AIA URLs (total 520 > 2*HALF_CAP=512) */
    for (int i = 1; i < AIA_URL_COUNT; i++)
        query_aia_leaf(prov, pub, port, i);

    /* 3) Most recent failure (519) MUST still be cached (old vector froze at 512 and failed this!) */
    LONG hlast_before = InterlockedCompareExchange(&srv.hits[AIA_URL_COUNT - 1], 0, 0);
    query_aia_leaf(prov, pub, port, AIA_URL_COUNT - 1);
    LONG hlast_after = InterlockedCompareExchange(&srv.hits[AIA_URL_COUNT - 1], 0, 0);
    CHECK(hlast_before == 1 && hlast_after == 1,
          "recent failure %d stays cached in hot gen: before=%ld after=%ld",
          AIA_URL_COUNT - 1, (long)hlast_before, (long)hlast_after);

    /* 4) Oldest failure (0) MUST have been evicted after 2-gen rotation (>512 distinct failures) */
    query_aia_leaf(prov, pub, port, 0);
    LONG h0_after_evict = InterlockedCompareExchange(&srv.hits[0], 0, 0);
    CHECK(h0_after_evict == 2,
          "oldest failure 0 evicted by 2-gen rotation: hits=%ld (expected 2)", (long)h0_after_evict);

    InterlockedExchange(&srv.stop, 1);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    closesocket(srv.listen_sock);
    WSACleanup();
}

/* =========================================================================
 * 3. crypt_msg.cpp (H36-SC-09): CryptQueryObject BLOB with >512-WCHAR %TEMP%
 * ========================================================================= */
static BYTE *build_signed_pe_blob(HCRYPTPROV prov, const CERT_PUBLIC_KEY_INFO *pub, DWORD *out_sz)
{
    BYTE *cert_der = NULL;
    DWORD cert_len = 0;
    if (!make_cert_der(prov, pub, "CN=H36BlobSigner", "CN=H36BlobSigner", TRUE, NULL, 0x01, 0x02,
                       &cert_der, &cert_len))
        return NULL;

    PCCERT_CONTEXT cc = CertCreateCertificateContext(X509_ASN_ENCODING, cert_der, cert_len);
    free(cert_der);
    if (!cc) return NULL;

    CMSG_SIGNER_ENCODE_INFO sei;
    memset(&sei, 0, sizeof sei);
    sei.cbSize = sizeof sei;
    sei.pCertInfo = cc->pCertInfo;
    sei.hCryptProv = prov;
    sei.dwKeySpec = AT_SIGNATURE;
    sei.HashAlgorithm.pszObjId = (LPSTR)szOID_NIST_sha256;

    CERT_BLOB cb_arr[1] = { { cc->cbCertEncoded, cc->pbCertEncoded } };
    CMSG_SIGNED_ENCODE_INFO signed_info;
    memset(&signed_info, 0, sizeof signed_info);
    signed_info.cbSize = sizeof signed_info;
    signed_info.cSigners = 1;
    signed_info.rgSigners = &sei;
    signed_info.cCertEncoded = 1;
    signed_info.rgCertEncoded = cb_arr;

    HCRYPTMSG hmsg = CryptMsgOpenToEncode(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, 0,
                                          CMSG_SIGNED, &signed_info, NULL, NULL);
    BYTE *pe = NULL;
    if (hmsg) {
        static const BYTE payload[] = "h36-blob";
        DWORD p7_len = 0;
        if (CryptMsgUpdate(hmsg, payload, sizeof(payload) - 1, TRUE) &&
            CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, NULL, &p7_len) && p7_len > 0) {
            BYTE *p7 = (BYTE *)malloc(p7_len);
            if (p7 && CryptMsgGetParam(hmsg, CMSG_CONTENT_PARAM, 0, p7, &p7_len)) {
                /* Minimal PE32 header (DOS 64 + PE sig 4 + COFF 20 + Opt32 224 = 312 bytes) + WIN_CERTIFICATE */
                const DWORD cert_off = 312;
                const DWORD win_cert_len = 8 + p7_len;
                const DWORD total = cert_off + win_cert_len;
                pe = (BYTE *)calloc(1, total);
                if (pe) {
                    pe[0] = 'M'; pe[1] = 'Z';
                    DWORD lfanew = 64;
                    memcpy(pe + 0x3C, &lfanew, 4);
                    memcpy(pe + 64, "PE\0\0", 4);
                    WORD opt_sz = 224;
                    memcpy(pe + 64 + 4 + 16, &opt_sz, 2);
                    /* IMAGE_OPTIONAL_HEADER32 at 64 + 24 = 88 */
                    WORD magic = 0x010B;
                    memcpy(pe + 88, &magic, 2);
                    DWORD n_rva = 16;
                    memcpy(pe + 88 + 92, &n_rva, 4);
                    /* DataDirectory[4] (SECURITY) at 88 + 96 + 4*8 = 216 */
                    memcpy(pe + 216, &cert_off, 4);
                    memcpy(pe + 220, &win_cert_len, 4);
                    /* WIN_CERTIFICATE at cert_off */
                    WORD rev = 0x0200, wtype = 2; /* WIN_CERT_TYPE_PKCS_SIGNED_DATA */
                    memcpy(pe + cert_off, &win_cert_len, 4);
                    memcpy(pe + cert_off + 4, &rev, 2);
                    memcpy(pe + cert_off + 6, &wtype, 2);
                    memcpy(pe + cert_off + 8, p7, p7_len);
                    *out_sz = total;
                }
            }
            free(p7);
        }
        CryptMsgClose(hmsg);
    }
    CertFreeCertificateContext(cc);
    return pe;
}

static void test_crypt_msg_long_temp(HCRYPTPROV prov, const CERT_PUBLIC_KEY_INFO *pub)
{
    DWORD pe_sz = 0;
    BYTE *pe = build_signed_pe_blob(prov, pub, &pe_sz);
    CHECK(pe != NULL && pe_sz > 320, "build minimal signed PE blob");
    if (!pe) return;

    WCHAR orig_tmp[1024] = {0}, orig_temp[1024] = {0};
    DWORD has_tmp = GetEnvironmentVariableW(L"TMP", orig_tmp, 1024);
    DWORD has_temp = GetEnvironmentVariableW(L"TEMP", orig_temp, 1024);

    WCHAR base[512] = {0};
    DWORD bn = GetTempPathW(512, base);
    CHECK(bn > 0 && bn < 512, "GetTempPathW base bn=%lu", (unsigned long)bn);

    /* Create nested directory whose path exceeds 550 WCHARs (> old 512 stack buffer) */
    WCHAR created[24][1024];
    int ncreated = 0;
    WCHAR cur[1024];
    _snwprintf(cur, 1024, L"%lsh36_t_%lu", base, (unsigned long)GetCurrentProcessId());
    if (CreateDirectoryW(cur, NULL) || GetLastError() == ERROR_ALREADY_EXISTS) {
        wcscpy(created[ncreated++], cur);
    }
    while (wcslen(cur) < 560 && ncreated < 22) {
        WCHAR next[1024];
        _snwprintf(next, 1024, L"%ls\\d%02d_0123456789abcdef0123456789abcdef", cur, ncreated);
        WCHAR ext_path[1040];
        _snwprintf(ext_path, 1040, L"\\\\?\\%ls", next);
        if (!CreateDirectoryW(ext_path, NULL) && GetLastError() != ERROR_ALREADY_EXISTS) {
            CHECK(0, "CreateDirectoryW depth=%d gle=%lu", ncreated, (unsigned long)GetLastError());
            break;
        }
        wcscpy(cur, next);
        wcscpy(created[ncreated++], cur);
    }
    CHECK(wcslen(cur) >= 560, "built long temp dir len=%u", (unsigned)wcslen(cur));

    SetEnvironmentVariableW(L"TMP", cur);
    SetEnvironmentVariableW(L"TEMP", cur);

    WCHAR probe_small[512];
    DWORD need = GetTempPathW(512, probe_small);
    CHECK(need >= 512, "GetTempPathW reports >=512 WCHARs (got %lu)", (unsigned long)need);

    /* Positive case: long existing %TEMP% must allow CryptQueryObject(CERT_QUERY_OBJECT_BLOB) */
    CRYPT_DATA_BLOB blob = { pe_sz, pe };
    DWORD enc = 0, content = 0, fmt = 0;
    HCERTSTORE st = NULL;
    HCRYPTMSG msg = NULL;
    BOOL ok = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob,
                               CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                               CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                               &enc, &content, &fmt, &st, &msg, NULL);
    CHECK(ok && content == CERT_QUERY_CONTENT_PKCS7_SIGNED_EMBED &&
          fmt == CERT_QUERY_FORMAT_BINARY && msg != NULL && st != NULL,
          "CryptQueryObject BLOB with >512-WCHAR TEMP: ok=%d gle=%#lx ct=%lu fmt=%lu",
          ok, (unsigned long)GetLastError(), (unsigned long)content, (unsigned long)fmt);
    if (msg) CryptMsgClose(msg);
    if (st) CertCloseStore(st, 0);

    /* Negative case: long non-existent %TEMP% must still reject embedded BLOB */
    WCHAR missing[1040];
    _snwprintf(missing, 1040, L"%ls\\does_not_exist_h36", cur);
    SetEnvironmentVariableW(L"TMP", missing);
    SetEnvironmentVariableW(L"TEMP", missing);
    st = NULL; msg = NULL;
    BOOL bad_ok = CryptQueryObject(CERT_QUERY_OBJECT_BLOB, &blob,
                                   CERT_QUERY_CONTENT_FLAG_PKCS7_SIGNED_EMBED,
                                   CERT_QUERY_FORMAT_FLAG_BINARY, 0,
                                   &enc, &content, &fmt, &st, &msg, NULL);
    CHECK(!bad_ok, "CryptQueryObject BLOB with missing >512-WCHAR TEMP fails");
    if (msg) CryptMsgClose(msg);
    if (st) CertCloseStore(st, 0);

    /* Restore env and remove nested directories deepest-first */
    SetEnvironmentVariableW(L"TMP", has_tmp ? orig_tmp : NULL);
    SetEnvironmentVariableW(L"TEMP", has_temp ? orig_temp : NULL);
    for (int i = ncreated - 1; i >= 0; i--) {
        WCHAR ext_path[1040];
        _snwprintf(ext_path, 1040, L"\\\\?\\%ls", created[i]);
        RemoveDirectoryW(ext_path);
    }
    free(pe);
}

/* =========================================================================
 * 4. security_access.cpp (H36-SC-08): uncapped CreateRestrictedToken & LogonUser
 * ========================================================================= */
static void test_security_access_uncapped(void)
{
    HANDLE hTok = NULL;
    CHECK(OpenProcessToken(GetCurrentProcess(), TOKEN_DUPLICATE | TOKEN_QUERY, &hTok) && hTok,
          "OpenProcessToken");
    if (!hTok) return;

    /* 4a. CreateRestrictedToken with ndis = 0x100001u (> old 0x100000u cap) */
    SID_IDENTIFIER_AUTHORITY world_auth = SECURITY_WORLD_SID_AUTHORITY;
    PSID world_sid = NULL;
    CHECK(AllocateAndInitializeSid(&world_auth, 1, SECURITY_WORLD_RID, 0, 0, 0, 0, 0, 0, 0, &world_sid),
          "AllocateAndInitializeSid");
    if (world_sid) {
        const DWORD big_cnt = 0x100001u;
        SIZE_T dis_bytes = (SIZE_T)big_cnt * sizeof(SID_AND_ATTRIBUTES);
        SID_AND_ATTRIBUTES *dis = (SID_AND_ATTRIBUTES *)VirtualAlloc(NULL, dis_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(dis != NULL, "VirtualAlloc dis (%lu bytes)", (unsigned long)dis_bytes);
        if (dis) {
            for (DWORD i = 0; i < big_cnt; i++) {
                dis[i].Sid = world_sid;
                dis[i].Attributes = 0;
            }
            HANDLE hRest = NULL;
            SetLastError(0);
            BOOL ok = CreateRestrictedToken(hTok, 0, big_cnt, dis, 0, NULL, 0, NULL, &hRest);
            CHECK(ok && hRest != NULL,
                  "CreateRestrictedToken ndis=0x100001 ok=%d gle=%lu", ok, (unsigned long)GetLastError());
            if (hRest) CloseHandle(hRest);
            VirtualFree(dis, 0, MEM_RELEASE);
        }

        /* ndel = 0x100001u (> old 0x100000u cap) */
        SIZE_T del_bytes = (SIZE_T)big_cnt * sizeof(LUID_AND_ATTRIBUTES);
        LUID_AND_ATTRIBUTES *del = (LUID_AND_ATTRIBUTES *)VirtualAlloc(NULL, del_bytes, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
        CHECK(del != NULL, "VirtualAlloc del (%lu bytes)", (unsigned long)del_bytes);
        if (del) {
            /* Zeroed LUID_AND_ATTRIBUTES (LUID {0,0} not held -> cleanly ignored) */
            HANDLE hRest = NULL;
            SetLastError(0);
            BOOL ok = CreateRestrictedToken(hTok, 0, 0, NULL, big_cnt, del, 0, NULL, &hRest);
            CHECK(ok && hRest != NULL,
                  "CreateRestrictedToken ndel=0x100001 ok=%d gle=%lu", ok, (unsigned long)GetLastError());
            if (hRest) CloseHandle(hRest);
            VirtualFree(del, 0, MEM_RELEASE);
        }

        /* Unaligned LUID_AND_ATTRIBUTES buffer (byte offset +1) must read safely via tt_peek_u32 */
        BYTE unaligned_del[16];
        memset(unaligned_del, 0, sizeof unaligned_del);
        DWORD priv_lo = 23; /* SeChangeNotifyPrivilege */
        memcpy(unaligned_del + 1, &priv_lo, 4);
        HANDLE hUnaligned = NULL;
        SetLastError(0);
        BOOL unal_ok = CreateRestrictedToken(hTok, 0, 0, NULL, 1, (PLUID_AND_ATTRIBUTES)(unaligned_del + 1), 0, NULL, &hUnaligned);
        CHECK(unal_ok && hUnaligned != NULL,
              "CreateRestrictedToken unaligned del ok=%d gle=%lu", unal_ok, (unsigned long)GetLastError());
        if (hUnaligned) CloseHandle(hUnaligned);

        /* Overflow / unreadable array guard must still fail cleanly with ERROR_NOACCESS */
        SID_AND_ATTRIBUTES tiny_dis = { world_sid, 0 };
        HANDLE hBad = NULL;
        SetLastError(0);
        BOOL ovf_ok = CreateRestrictedToken(hTok, 0, 0xFFFFFFFFu, &tiny_dis, 0, NULL, 0, NULL, &hBad);
        CHECK(!ovf_ok && GetLastError() == ERROR_NOACCESS,
              "CreateRestrictedToken ndis=0xFFFFFFFF overflow/unreadable -> ERROR_NOACCESS (got ok=%d gle=%lu)",
              ovf_ok, (unsigned long)GetLastError());

        /* NULL array with large count -> ERROR_INVALID_PARAMETER */
        SetLastError(0);
        BOOL null_ok = CreateRestrictedToken(hTok, 0, big_cnt, NULL, 0, NULL, 0, NULL, &hBad);
        CHECK(!null_ok && GetLastError() == ERROR_INVALID_PARAMETER,
              "CreateRestrictedToken ndis=0x100001 NULL -> ERROR_INVALID_PARAMETER (got ok=%d gle=%lu)",
              null_ok, (unsigned long)GetLastError());

        FreeSid(world_sid);
    }
    CloseHandle(hTok);

    /* 4b. LogonUserW / LogonUserA: >1024-char password & >512-char username/domain */
    WCHAR long_pw_w[2049];
    char long_pw_a[2049];
    for (int i = 0; i < 2048; i++) {
        long_pw_w[i] = L'P';
        long_pw_a[i] = 'P';
    }
    long_pw_w[2048] = 0;
    long_pw_a[2048] = 0;

    HANDLE lt = NULL;
    SetLastError(0);
    BOOL ok_w = LogonUserW(L"System", L"NT AUTHORITY", long_pw_w,
                           LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &lt);
    CHECK(ok_w && lt != NULL && GetLastError() == 0,
          "LogonUserW 2048-char password ok=%d gle=%lu", ok_w, (unsigned long)GetLastError());
    if (lt) CloseHandle(lt);

    lt = NULL;
    SetLastError(0);
    BOOL ok_a = LogonUserA("System", "NT AUTHORITY", long_pw_a,
                           LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &lt);
    CHECK(ok_a && lt != NULL && GetLastError() == 0,
          "LogonUserA 2048-char password ok=%d gle=%lu", ok_a, (unsigned long)GetLastError());
    if (lt) CloseHandle(lt);

    WCHAR long_id_w[601];
    char long_id_a[601];
    for (int i = 0; i < 600; i++) {
        long_id_w[i] = L'u';
        long_id_a[i] = 'u';
    }
    long_id_w[600] = 0;
    long_id_a[600] = 0;

    /* >512-char username / domain must reach auth check -> ERROR_LOGON_FAILURE (not ERROR_INVALID_PARAMETER) */
    lt = NULL;
    SetLastError(0);
    BOOL u_w = LogonUserW(long_id_w, L".", L"pw", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &lt);
    CHECK(!u_w && GetLastError() == ERROR_LOGON_FAILURE,
          "LogonUserW 600-char user -> ERROR_LOGON_FAILURE (got ok=%d gle=%lu)", u_w, (unsigned long)GetLastError());

    lt = NULL;
    SetLastError(0);
    BOOL d_w = LogonUserW(L"System", long_id_w, L"pw", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &lt);
    CHECK(!d_w && GetLastError() == ERROR_LOGON_FAILURE,
          "LogonUserW 600-char domain -> ERROR_LOGON_FAILURE (got ok=%d gle=%lu)", d_w, (unsigned long)GetLastError());

    lt = NULL;
    SetLastError(0);
    BOOL u_a = LogonUserA(long_id_a, ".", "pw", LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &lt);
    CHECK(!u_a && GetLastError() == ERROR_LOGON_FAILURE,
          "LogonUserA 600-char user -> ERROR_LOGON_FAILURE (got ok=%d gle=%lu)", u_a, (unsigned long)GetLastError());

    lt = NULL;
    SetLastError(0);
    BOOL d_a = LogonUserA("System", long_id_a, "pw", LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, &lt);
    CHECK(!d_a && GetLastError() == ERROR_LOGON_FAILURE,
          "LogonUserA 600-char domain -> ERROR_LOGON_FAILURE (got ok=%d gle=%lu)", d_a, (unsigned long)GetLastError());

    /* Empty / NULL / unmapped pointers still fail with ERROR_INVALID_PARAMETER */
    SetLastError(0);
    CHECK(!LogonUserW(L"", L".", NULL, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &lt) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LogonUserW empty user");
    SetLastError(0);
    CHECK(!LogonUserA("", ".", NULL, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &lt) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LogonUserA empty user");
    SetLastError(0);
    CHECK(!LogonUserW((LPCWSTR)(uintptr_t)0x1000, L".", NULL, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &lt) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LogonUserW unmapped user");
    SetLastError(0);
    CHECK(!LogonUserA((LPCSTR)(uintptr_t)0x1000, ".", NULL, LOGON32_LOGON_INTERACTIVE, LOGON32_PROVIDER_DEFAULT, &lt) &&
          GetLastError() == ERROR_INVALID_PARAMETER, "LogonUserA unmapped user");
}

int main(void)
{
    test_wevtapi_ext_status_tls();

    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    CERT_PUBLIC_KEY_INFO *pub = NULL;
    DWORD pub_len = 0;
    CHECK(CryptAcquireContextA(&prov, NULL, MS_ENH_RSA_AES_PROV_A, PROV_RSA_AES, CRYPT_VERIFYCONTEXT),
          "CryptAcquireContextA");
    if (prov) {
        CHECK(CryptGenKey(prov, AT_SIGNATURE, (1024u << 16) | CRYPT_EXPORTABLE, &key), "CryptGenKey");
        if (key && CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &pub_len) && pub_len) {
            pub = (CERT_PUBLIC_KEY_INFO *)malloc(pub_len);
            if (pub && CryptExportPublicKeyInfo(prov, AT_SIGNATURE, X509_ASN_ENCODING, pub, &pub_len)) {
                test_crypt_chain_auto_failed(prov, pub);
                test_crypt_msg_long_temp(prov, pub);
            } else {
                CHECK(0, "CryptExportPublicKeyInfo");
            }
            free(pub);
        }
        if (key) CryptDestroyKey(key);
        CryptReleaseContext(prov, 0);
    }

    test_security_access_uncapped();

    if (g_fail) {
        fprintf(stderr, "TEST_H36_P1_WEVT_CRYPT_1440 FAILED (%d failures)\n", g_fail);
        return 1;
    }
    printf("TEST_H36_P1_WEVT_CRYPT_1440 OK\n");
    return 0;
}
