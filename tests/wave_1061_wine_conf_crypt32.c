/* Wave 1061: Wine conformance crypt32 cert/store/encode/chain (Windows 11 26100 behaviour):
 *   CryptDecodeObjectEx(NULL, n > 0) fails with STATUS_ACCESS_VIOLATION (NULL, 0: CRYPT_E_ASN1_EOD);
 *   CertVerifyRevocation and chain revocation fetch the issuer's CRL from the certificate's distribution points
 *   when no store holds one (cache-only flags keep it off the wire); cryptnet fetches afresh a CRL whose cached
 *   copy has expired;
 *   the SSL policy counts an unknown revocation status on the end certificate only; the Authenticode policy has no
 *   EKU check of its own; the Microsoft root policy does not check the time;
 *   PFXImportCertStore(PKCS12_NO_PERSIST_KEY) gives an RSA key an ephemeral CryptoAPI AT_KEYEXCHANGE key context
 *   (NCrypt with PKCS12_ALWAYS_CNG_KSP);
 *   CurrentUser\My keeps its certificates as files in %APPDATA%\Microsoft\SystemCertificates\My\Certificates
 *   (CERT_STORE_DELETE_FLAG removes them; a read-only open creates no directory); a stale CRL that just came off
 *   the wire is not fetched twice.
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <ncrypt.h>
#include <stdio.h>
#include <string.h>
#include <wchar.h>
#include "crypt32_fixtures.h"

static int g_fail = 0;
#define CHECK(cond, fmt, ...) do { \
    if (!(cond)) { \
        fprintf(stderr, "FAIL %s:%d: " fmt " (gle=%#lx)\n", __FILE__, __LINE__, ##__VA_ARGS__, GetLastError()); \
        g_fail++; \
    } \
} while (0)

/* ---- CryptDecodeObjectEx: a NULL buffer with a length */
static void test_decode_null(void)
{
    BYTE *buf = NULL; DWORD size = 0;
    SetLastError(0xdeadbeef);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, NULL, 0, CRYPT_DECODE_ALLOC_FLAG, NULL, &buf, &size) &&
          GetLastError() == (DWORD)CRYPT_E_ASN1_EOD, "NULL, 0 -> EOD");
    SetLastError(0xdeadbeef);
    CHECK(!CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, NULL, 1, CRYPT_DECODE_ALLOC_FLAG, NULL, &buf, &size) &&
          GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "NULL, 1 -> STATUS_ACCESS_VIOLATION");
    SetLastError(0xdeadbeef);
    CHECK(!CryptDecodeObject(X509_ASN_ENCODING, X509_CERT, NULL, 8, 0, NULL, &size) &&
          GetLastError() == (DWORD)STATUS_ACCESS_VIOLATION, "CryptDecodeObject NULL, 8 -> STATUS_ACCESS_VIOLATION");
    CHECK(CryptDecodeObjectEx(X509_ASN_ENCODING, X509_CERT, fx_leaf_der, sizeof fx_leaf_der, CRYPT_DECODE_ALLOC_FLAG, NULL, &buf, &size) && buf,
          "a real certificate still decodes");
    LocalFree(buf);
}

/* ---- a small PKI: a CA (self-signed), leaves with a CRL distribution point on a loopback server, the CA's CRL */
static HCRYPTPROV g_prov;
static CERT_NAME_BLOB g_ca_name;
static BYTE g_ca_name_buf[128];
static CERT_PUBLIC_KEY_INFO *g_spki;

static BOOL encode_alloc(LPCSTR type, const void *v, BYTE **out, DWORD *n)
{
    return CryptEncodeObjectEx(X509_ASN_ENCODING, type, v, CRYPT_ENCODE_ALLOC_FLAG, NULL, out, n);
}

static PCCERT_CONTEXT make_cert(BOOL ca, BYTE serial, const WCHAR *crl_url)
{
    CERT_INFO ci; memset(&ci, 0, sizeof ci);
    BYTE ser[1] = { serial };
    SYSTEMTIME st; FILETIME now; GetSystemTime(&st); SystemTimeToFileTime(&st, &now);
    ULARGE_INTEGER t; t.LowPart = now.dwLowDateTime; t.HighPart = now.dwHighDateTime;
    ULARGE_INTEGER nb = t, na = t; nb.QuadPart -= 864000000000ull; na.QuadPart += 864000000000ull * 30;
    ci.dwVersion = CERT_V3;
    ci.SerialNumber.cbData = 1; ci.SerialNumber.pbData = ser;
    ci.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ci.Issuer = g_ca_name;
    ci.NotBefore.dwLowDateTime = nb.LowPart; ci.NotBefore.dwHighDateTime = nb.HighPart;
    ci.NotAfter.dwLowDateTime = na.LowPart; ci.NotAfter.dwHighDateTime = na.HighPart;
    ci.SubjectPublicKeyInfo = *g_spki;
    BYTE subj_buf[128]; DWORD subj_len = sizeof subj_buf;
    if (ca) ci.Subject = g_ca_name;
    else {
        if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=leaf.wave1061.test", CERT_X500_NAME_STR, NULL, subj_buf, &subj_len, NULL)) return NULL;
        ci.Subject.cbData = subj_len; ci.Subject.pbData = subj_buf;
    }
    CERT_EXTENSION ext[3]; DWORD next = 0;
    BYTE *bc = NULL, *cdp = NULL, *eku = NULL; DWORD bcl = 0, cdpl = 0, ekul = 0;
    CERT_BASIC_CONSTRAINTS2_INFO bci = { ca, FALSE, 0 };
    if (encode_alloc(X509_BASIC_CONSTRAINTS2, &bci, &bc, &bcl)) { ext[next].pszObjId = (LPSTR)szOID_BASIC_CONSTRAINTS2; ext[next].fCritical = TRUE; ext[next].Value.cbData = bcl; ext[next].Value.pbData = bc; next++; }
    if (crl_url) {
        CERT_ALT_NAME_ENTRY e; memset(&e, 0, sizeof e);
        e.dwAltNameChoice = CERT_ALT_NAME_URL; e.pwszURL = (LPWSTR)crl_url;
        CRL_DIST_POINT dp; memset(&dp, 0, sizeof dp);
        dp.DistPointName.dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME;
        dp.DistPointName.FullName.cAltEntry = 1; dp.DistPointName.FullName.rgAltEntry = &e;
        CRL_DIST_POINTS_INFO dpi = { 1, &dp };
        if (encode_alloc(X509_CRL_DIST_POINTS, &dpi, &cdp, &cdpl)) { ext[next].pszObjId = (LPSTR)szOID_CRL_DIST_POINTS; ext[next].fCritical = FALSE; ext[next].Value.cbData = cdpl; ext[next].Value.pbData = cdp; next++; }
    }
    if (!ca) {   /* server authentication only */
        LPSTR oid = (LPSTR)szOID_PKIX_KP_SERVER_AUTH;
        CERT_ENHKEY_USAGE u = { 1, &oid };
        if (encode_alloc(X509_ENHANCED_KEY_USAGE, &u, &eku, &ekul)) { ext[next].pszObjId = (LPSTR)szOID_ENHANCED_KEY_USAGE; ext[next].fCritical = FALSE; ext[next].Value.cbData = ekul; ext[next].Value.pbData = eku; next++; }
    }
    ci.cExtension = next; ci.rgExtension = ext;
    CRYPT_ALGORITHM_IDENTIFIER alg = { (LPSTR)szOID_RSA_SHA256RSA, { 0, NULL } };
    BYTE der[2048]; DWORD dl = sizeof der;
    PCCERT_CONTEXT c = NULL;
    if (CryptSignAndEncodeCertificate(g_prov, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &dl))
        c = CertCreateCertificateContext(X509_ASN_ENCODING, der, dl);
    LocalFree(bc); LocalFree(cdp); LocalFree(eku);
    return c;
}

static BYTE g_crl[1024], g_stale[1024];
static DWORD g_crl_len, g_stale_len;

/* the CA's CRL listing one serial: current, or stale (its NextUpdate an hour ago) */
static BOOL make_crl(BYTE revoked_serial, BOOL stale, BYTE *out, DWORD *len)
{
    CRL_INFO ri; memset(&ri, 0, sizeof ri);
    SYSTEMTIME st; FILETIME now; GetSystemTime(&st); SystemTimeToFileTime(&st, &now);
    ULARGE_INTEGER t; t.LowPart = now.dwLowDateTime; t.HighPart = now.dwHighDateTime;
    ULARGE_INTEGER tu = t, nu = t; tu.QuadPart -= stale ? 864000000000ull : 36000000000ull;
    if (stale) nu.QuadPart -= 36000000000ull; else nu.QuadPart += 864000000000ull;
    BYTE ser[1] = { revoked_serial };
    CRL_ENTRY e; memset(&e, 0, sizeof e);
    e.SerialNumber.cbData = 1; e.SerialNumber.pbData = ser;
    e.RevocationDate.dwLowDateTime = tu.LowPart; e.RevocationDate.dwHighDateTime = tu.HighPart;
    ri.dwVersion = CRL_V2;
    ri.SignatureAlgorithm.pszObjId = (LPSTR)szOID_RSA_SHA256RSA;
    ri.Issuer = g_ca_name;
    ri.ThisUpdate.dwLowDateTime = tu.LowPart; ri.ThisUpdate.dwHighDateTime = tu.HighPart;
    ri.NextUpdate.dwLowDateTime = nu.LowPart; ri.NextUpdate.dwHighDateTime = nu.HighPart;
    ri.cCRLEntry = 1; ri.rgCRLEntry = &e;
    CRYPT_ALGORITHM_IDENTIFIER alg = { (LPSTR)szOID_RSA_SHA256RSA, { 0, NULL } };
    *len = 1024;
    return CryptSignAndEncodeCertificate(g_prov, AT_SIGNATURE, X509_ASN_ENCODING, X509_CERT_CRL_TO_BE_SIGNED, &ri, &alg, NULL, out, len);
}

/* ---- a loopback HTTP server: /ca.crl is the CA's CRL, /stale.crl a stale or the current one, anything else 404 */
typedef struct { SOCKET ls; WORD port; volatile LONG stop, hits_crl, hits_other, hits_stale, serve_stale; } server;

static DWORD WINAPI server_thread(LPVOID arg)
{
    server *s = arg;
    while (!s->stop) {
        fd_set r; FD_ZERO(&r); FD_SET(s->ls, &r);
        struct timeval tv = { 0, 50000 };
        if (select(0, &r, NULL, NULL, &tv) <= 0) continue;
        SOCKET c = accept(s->ls, NULL, NULL);
        if (c == INVALID_SOCKET) continue;
        char req[1024] = { 0 }; char hdr[160];
        if (recv(c, req, sizeof req - 1, 0) > 0) {
            BOOL st = strstr(req, "GET /stale.crl ") != NULL;
            if (st || strstr(req, "GET /ca.crl ")) {
                InterlockedIncrement(st ? &s->hits_stale : &s->hits_crl);
                const BYTE *b = st && s->serve_stale ? g_stale : g_crl;
                DWORD bl = st && s->serve_stale ? g_stale_len : g_crl_len;
                int hl = snprintf(hdr, sizeof hdr, "HTTP/1.1 200 OK\r\nContent-Length: %lu\r\nConnection: close\r\n\r\n", (unsigned long)bl);
                send(c, hdr, hl, 0); send(c, (const char *)b, (int)bl, 0);
            } else {
                InterlockedIncrement(&s->hits_other);
                int hl = snprintf(hdr, sizeof hdr, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n");
                send(c, hdr, hl, 0);
            }
        }
        closesocket(c);
    }
    return 0;
}

static HANDLE server_start(server *s)
{
    memset(s, 0, sizeof *s);
    s->ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in a; memset(&a, 0, sizeof a);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int al = sizeof a;
    if (s->ls == INVALID_SOCKET || bind(s->ls, (struct sockaddr *)&a, sizeof a) || listen(s->ls, 8) || getsockname(s->ls, (struct sockaddr *)&a, &al)) return NULL;
    s->port = ntohs(a.sin_port);
    return CreateThread(NULL, 0, server_thread, s, 0, NULL);
}

static void set_status(PCCERT_CHAIN_CONTEXT ch, DWORD chain_err, int elem, DWORD elem_err)
{
    /* as Wine's chain.c does: the policies read only these */
    CERT_CHAIN_CONTEXT *c = (CERT_CHAIN_CONTEXT *)ch;
    for (DWORD i = 0; i < c->rgpChain[0]->cElement; i++) c->rgpChain[0]->rgpElement[i]->TrustStatus.dwErrorStatus = 0;
    c->TrustStatus.dwErrorStatus = c->rgpChain[0]->TrustStatus.dwErrorStatus = chain_err;
    if (elem >= 0) c->rgpChain[0]->rgpElement[elem]->TrustStatus.dwErrorStatus = elem_err;
}

static DWORD policy(LPCSTR id, PCCERT_CHAIN_CONTEXT ch, DWORD flags, void *extra, LONG *elem)
{
    CERT_CHAIN_POLICY_PARA pp = { sizeof pp, flags, extra };
    CERT_CHAIN_POLICY_STATUS ps = { sizeof ps };
    if (!CertVerifyCertificateChainPolicy(id, ch, &pp, &ps)) return 0xFFFFFFFF;
    if (elem) *elem = ps.lElementIndex;
    return ps.dwError;
}

static void test_revocation_and_policies(void)
{
    BYTE *spki_buf = NULL; DWORD spki_len = 0;
    g_ca_name.cbData = sizeof g_ca_name_buf; g_ca_name.pbData = g_ca_name_buf;
    HCRYPTKEY key = 0;
    BOOL ok = CryptAcquireContextW(&g_prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) &&
              CryptGenKey(g_prov, AT_SIGNATURE, 2048 << 16, &key) &&
              CertStrToNameW(X509_ASN_ENCODING, L"CN=Wave 1061 CA", CERT_X500_NAME_STR, NULL, g_ca_name_buf, &g_ca_name.cbData, NULL) &&
              CryptExportPublicKeyInfo(g_prov, AT_SIGNATURE, X509_ASN_ENCODING, NULL, &spki_len) &&
              (spki_buf = malloc(spki_len)) && CryptExportPublicKeyInfo(g_prov, AT_SIGNATURE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)spki_buf, &spki_len);
    CHECK(ok, "CA key");
    if (!ok) return;
    g_spki = (CERT_PUBLIC_KEY_INFO *)spki_buf;
    WSADATA wd; WSAStartup(MAKEWORD(2, 2), &wd);
    server srv; HANDLE th = server_start(&srv);
    CHECK(th != NULL, "loopback server");
    if (!th) return;
    WCHAR url[96], url_other[96], url_stale[96];
    swprintf(url, 96, L"http://127.0.0.1:%u/ca.crl", (unsigned)srv.port);
    swprintf(url_other, 96, L"http://127.0.0.1:%u/other.crl", (unsigned)srv.port);
    swprintf(url_stale, 96, L"http://127.0.0.1:%u/stale.crl", (unsigned)srv.port);
    PCCERT_CONTEXT ca = make_cert(TRUE, 1, NULL), good = make_cert(FALSE, 2, url), bad = make_cert(FALSE, 3, url), other = make_cert(FALSE, 4, url_other),
                   aged = make_cert(FALSE, 5, url_stale);
    CHECK(ca && good && bad && other && aged && make_crl(3, FALSE, g_crl, &g_crl_len) && make_crl(3, TRUE, g_stale, &g_stale_len), "PKI");
    if (!ca || !good || !bad || !other || !aged) goto done;

    /* CertVerifyRevocation: no store holds the CA's CRL, the distribution point does */
    CERT_REVOCATION_PARA rp; memset(&rp, 0, sizeof rp);
    rp.cbSize = sizeof rp; rp.pIssuerCert = ca;
    CERT_REVOCATION_STATUS rs; memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    SetLastError(0xdeadbeef);
    CHECK(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&good, 0, &rp, &rs) && !rs.dwError && !rs.dwIndex,
          "good leaf: CRL fetched (err %#lx)", rs.dwError);
    CHECK(srv.hits_crl >= 1, "the CRL was fetched (%ld)", srv.hits_crl);
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    SetLastError(0xdeadbeef);
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&bad, 0, &rp, &rs) &&
          GetLastError() == (DWORD)CRYPT_E_REVOKED && rs.dwError == (DWORD)CRYPT_E_REVOKED && rs.dwIndex == 0, "revoked leaf (err %#lx)", rs.dwError);
    /* cache only: a distribution point never fetched stays off the wire */
    LONG before = srv.hits_other;
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    SetLastError(0xdeadbeef);
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&other, CERT_VERIFY_CACHE_ONLY_BASED_REVOCATION, &rp, &rs) &&
          GetLastError() == (DWORD)CRYPT_E_REVOCATION_OFFLINE && rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE && srv.hits_other == before,
          "cache only: offline, no request (err %#lx, hits %ld -> %ld)", rs.dwError, before, srv.hits_other);
    /* a stale CRL: offline; once the server has a current one, the expired cached copy is fetched afresh */
    rp.pIssuerCert = ca;
    InterlockedExchange(&srv.serve_stale, 1);
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&aged, 0, &rp, &rs) &&
          rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE, "stale CRL: offline (err %#lx)", rs.dwError);
    /* uncached, the stale copy came off the wire just now: not fetched a second time */
    CHECK(srv.hits_stale == 1, "stale CRL fetched once (%ld)", srv.hits_stale);
    InterlockedExchange(&srv.serve_stale, 0);
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    CHECK(CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&aged, 0, &rp, &rs) && !rs.dwError,
          "expired cached CRL fetched afresh (err %#lx)", rs.dwError);
    /* without the issuer nothing can verify a CRL: offline */
    rp.pIssuerCert = NULL;
    memset(&rs, 0, sizeof rs); rs.cbSize = sizeof rs;
    CHECK(!CertVerifyRevocation(X509_ASN_ENCODING, CERT_CONTEXT_REVOCATION_TYPE, 1, (void **)&good, 0, &rp, &rs) &&
          rs.dwError == (DWORD)CRYPT_E_REVOCATION_OFFLINE, "no issuer: offline (err %#lx)", rs.dwError);

    /* chain revocation fetches it too */
    HCERTSTORE extra = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, 0, NULL);
    CertAddCertificateContextToStore(extra, ca, CERT_STORE_ADD_ALWAYS, NULL);
    CERT_CHAIN_PARA cp; memset(&cp, 0, sizeof cp); cp.cbSize = sizeof cp;
    PCCERT_CHAIN_CONTEXT ch = NULL;
    CHECK(CertGetCertificateChain(NULL, bad, NULL, extra, &cp, CERT_CHAIN_REVOCATION_CHECK_END_CERT, NULL, &ch) && ch &&
          ch->rgpChain[0]->cElement == 2 && (ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus & CERT_TRUST_IS_REVOKED),
          "chain: revoked leaf (%#lx)", ch ? ch->rgpChain[0]->rgpElement[0]->TrustStatus.dwErrorStatus : 0);
    if (ch) CertFreeCertificateChain(ch);
    ch = NULL;
    CHECK(CertGetCertificateChain(NULL, good, NULL, extra, &cp, CERT_CHAIN_REVOCATION_CHECK_END_CERT, NULL, &ch) && ch &&
          !(ch->TrustStatus.dwErrorStatus & (CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION | CERT_TRUST_IS_REVOKED)),
          "chain: good leaf has a revocation status (%#lx)", ch ? ch->TrustStatus.dwErrorStatus : 0);
    if (ch) {
        /* SSL: an unknown revocation status counts on the end certificate only (BASE: on every one) */
        SSL_EXTRA_CERT_CHAIN_POLICY_PARA ssl; memset(&ssl, 0, sizeof ssl);
        ssl.cbSize = sizeof ssl; ssl.dwAuthType = AUTHTYPE_SERVER; ssl.fdwChecks = 0x1000 /* SECURITY_FLAG_IGNORE_CERT_CN_INVALID */;
        ssl.pwszServerName = (WCHAR *)L"leaf.wave1061.test";
        DWORD unk = CERT_TRUST_REVOCATION_STATUS_UNKNOWN | CERT_TRUST_IS_OFFLINE_REVOCATION;
        LONG el = -2;
        set_status(ch, unk, 1, unk);
        CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, &el) == 0 && el == -1, "SSL: CA's unknown status ignored (el %ld)", el);
        CHECK(policy(CERT_CHAIN_POLICY_BASE, ch, 0, NULL, &el) == (DWORD)CRYPT_E_REVOCATION_OFFLINE && el == 1, "BASE: CA's unknown status counts (el %ld)", el);
        set_status(ch, unk, 0, unk);
        CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, &el) == (DWORD)CRYPT_E_REVOCATION_OFFLINE && el == 0, "SSL: end's unknown status (el %ld)", el);
        CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, CERT_CHAIN_POLICY_IGNORE_END_REV_UNKNOWN_FLAG, &ssl, &el) == 0, "SSL: end's ignored by flag");
        set_status(ch, CERT_TRUST_IS_REVOKED, 1, CERT_TRUST_IS_REVOKED);
        CHECK(policy(CERT_CHAIN_POLICY_SSL, ch, 0, &ssl, &el) == (DWORD)CRYPT_E_REVOKED && el == 1, "SSL: a revoked CA still counts (el %ld)", el);
        /* Authenticode: no EKU check of its own (the leaf has server authentication only) */
        set_status(ch, 0, -1, 0);
        CHECK(policy(CERT_CHAIN_POLICY_AUTHENTICODE, ch, 0, NULL, NULL) == 0, "AUTHENTICODE: no EKU check");
        CHECK(policy(CERT_CHAIN_POLICY_AUTHENTICODE_TS, ch, 0, NULL, NULL) == 0, "AUTHENTICODE_TS: no EKU check");
        set_status(ch, CERT_TRUST_IS_NOT_TIME_VALID, 0, CERT_TRUST_IS_NOT_TIME_VALID);
        CHECK(policy(CERT_CHAIN_POLICY_AUTHENTICODE, ch, 0, NULL, NULL) == (DWORD)CERT_E_EXPIRED, "AUTHENTICODE: base checks stay");
        /* Microsoft root: the time does not count, the root does */
        CHECK(policy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, 0, NULL, &el) == (DWORD)CERT_E_UNTRUSTEDROOT && el == 1, "MICROSOFT_ROOT: not a Microsoft root (el %ld)", el);
        set_status(ch, CERT_TRUST_IS_NOT_SIGNATURE_VALID, 0, CERT_TRUST_IS_NOT_SIGNATURE_VALID);
        CHECK(policy(CERT_CHAIN_POLICY_MICROSOFT_ROOT, ch, 0, NULL, NULL) == (DWORD)TRUST_E_CERT_SIGNATURE, "MICROSOFT_ROOT: a bad signature counts");
        CertFreeCertificateChain(ch);
    }
    CertCloseStore(extra, 0);
done:
    InterlockedExchange(&srv.stop, 1);
    WaitForSingleObject(th, 3000); CloseHandle(th); closesocket(srv.ls);
    if (ca) CertFreeCertificateContext(ca);
    if (good) CertFreeCertificateContext(good);
    if (bad) CertFreeCertificateContext(bad);
    if (other) CertFreeCertificateContext(other);
    if (aged) CertFreeCertificateContext(aged);
    if (key) CryptDestroyKey(key);
}

/* ---- PFXImportCertStore(PKCS12_NO_PERSIST_KEY): CryptoAPI for RSA, NCrypt when CNG is asked for */
static void test_pfx_no_persist(void)
{
    CRYPT_DATA_BLOB pfx = { sizeof fx_leaf_pfx, (BYTE *)fx_leaf_pfx };
    HCERTSTORE s = PFXImportCertStore(&pfx, L"titania", CRYPT_EXPORTABLE | CRYPT_USER_KEYSET | PKCS12_NO_PERSIST_KEY);
    PCCERT_CONTEXT c = s ? CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    CHECK(c != NULL, "NO_PERSIST: a certificate with its key");
    if (c) {
        CERT_KEY_CONTEXT kc; DWORD n = sizeof kc;
        CHECK(CertGetCertificateContextProperty(c, CERT_KEY_CONTEXT_PROP_ID, &kc, &n) && kc.cbSize == sizeof kc && kc.hCryptProv &&
              kc.dwKeySpec == AT_KEYEXCHANGE, "NO_PERSIST: CryptoAPI AT_KEYEXCHANGE key context (spec %lu)", kc.dwKeySpec);
        BYTE buf[512]; n = sizeof buf;
        SetLastError(0xdeadbeef);
        CHECK(!CertGetCertificateContextProperty(c, CERT_KEY_PROV_INFO_PROP_ID, buf, &n) && GetLastError() == (DWORD)CRYPT_E_NOT_FOUND,
              "NO_PERSIST: no key provider info");
        HCRYPTPROV_OR_NCRYPT_KEY_HANDLE h = 0; DWORD spec = 0; BOOL fr = TRUE;
        CHECK(CryptAcquireCertificatePrivateKey(c, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, NULL, &h, &spec, &fr) && spec == AT_KEYEXCHANGE && !fr && h == kc.hCryptProv,
              "NO_PERSIST: the cached CryptoAPI handle (spec %lu)", spec);
        HCRYPTHASH hh = 0; BYTE sig[512]; DWORD sl = sizeof sig;
        CHECK(CryptCreateHash(h, CALG_SHA_256, 0, 0, &hh) && CryptHashData(hh, (const BYTE *)"abc", 3, 0) &&
              CryptSignHashW(hh, AT_KEYEXCHANGE, NULL, 0, sig, &sl) && sl == sizeof fx_leaf_sig, "NO_PERSIST: the key signs");
        if (hh) CryptDestroyHash(hh);
        CertFreeCertificateContext(c);
    }
    if (s) CertCloseStore(s, 0);
    s = PFXImportCertStore(&pfx, L"titania", PKCS12_NO_PERSIST_KEY | PKCS12_ALWAYS_CNG_KSP);
    c = s ? CertFindCertificateInStore(s, X509_ASN_ENCODING, 0, CERT_FIND_HAS_PRIVATE_KEY, NULL, NULL) : NULL;
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE h = 0; DWORD spec = 0; BOOL fr = TRUE;
    CHECK(c && CryptAcquireCertificatePrivateKey(c, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG, NULL, &h, &spec, &fr) && spec == CERT_NCRYPT_KEY_SPEC && !fr,
          "NO_PERSIST | ALWAYS_CNG_KSP: NCrypt key (spec %#lx)", spec);
    if (c) CertFreeCertificateContext(c);
    if (s) CertCloseStore(s, 0);
    SetLastError(0xdeadbeef);
    CHECK(!PFXImportCertStore(&pfx, L"wrong", PKCS12_NO_PERSIST_KEY) && GetLastError() == ERROR_INVALID_PASSWORD, "wrong password");
}

/* ---- CurrentUser\My: certificates as files in the roaming profile */
static BOOL my_file_path(PCCERT_CONTEXT c, WCHAR *path)
{
    BYTE h[20]; DWORD hl = sizeof h;
    DWORD at = GetEnvironmentVariableW(L"APPDATA", path, MAX_PATH);
    if (!at || at > MAX_PATH - 100 || !CertGetCertificateContextProperty(c, CERT_SHA1_HASH_PROP_ID, h, &hl)) return FALSE;
    at += swprintf(path + at, MAX_PATH - at, L"\\Microsoft\\SystemCertificates\\My\\Certificates\\");
    for (DWORD i = 0; i < 20; i++) at += swprintf(path + at, MAX_PATH - at, L"%02X", h[i]);
    return TRUE;
}

static void test_my_store_files(void)
{
    /* a certificate of its own (fresh key): nothing else has it in My */
    HCRYPTPROV prov = 0; HCRYPTKEY key = 0;
    BYTE nb[64]; CERT_NAME_BLOB name = { sizeof nb, nb };
    PCCERT_CONTEXT c = NULL;
    if (CryptAcquireContextW(&prov, NULL, NULL, PROV_RSA_AES, CRYPT_VERIFYCONTEXT) && CryptGenKey(prov, AT_SIGNATURE, 1024 << 16, &key) &&
        CertStrToNameW(X509_ASN_ENCODING, L"CN=my.wave1061.test", CERT_X500_NAME_STR, NULL, nb, &name.cbData, NULL))
        c = CertCreateSelfSignCertificate(prov, &name, CERT_CREATE_SELFSIGN_NO_KEY_INFO, NULL, NULL, NULL, NULL, NULL);   /* an ephemeral key: no key info */
    CHECK(c != NULL, "self-signed certificate");
    if (!c) return;
    WCHAR path[MAX_PATH], hex[48];
    CHECK(my_file_path(c, path), "path");
    wcscpy(hex, path + wcslen(path) - 40);
    HCERTSTORE my = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
    CHECK(my && CertAddCertificateContextToStore(my, c, CERT_STORE_ADD_REPLACE_EXISTING, NULL), "add to CurrentUser\\My");
    CHECK(GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES, "the certificate is a file in AppData");
    WCHAR rk[160]; HKEY k;
    swprintf(rk, 160, L"Software\\Microsoft\\SystemCertificates\\My\\Certificates\\%ls", hex);
    CHECK(RegOpenKeyExW(HKEY_CURRENT_USER, rk, 0, KEY_READ, &k) != ERROR_SUCCESS, "not in the registry");
    /* read back from the file */
    CHECK(my && CertControlStore(my, 0, CERT_STORE_CTRL_RESYNC, NULL), "resync");
    PCCERT_CONTEXT f = my ? CertFindCertificateInStore(my, X509_ASN_ENCODING, 0, CERT_FIND_EXISTING, c, NULL) : NULL;
    CHECK(f != NULL, "found after resync");
    CHECK(f && CertDeleteCertificateFromStore(f), "delete");
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "the file is gone");
    if (my) CertCloseStore(my, 0);
    /* a read-only open cannot add */
    HCERTSTORE ro = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"My");
    SetLastError(0xdeadbeef);
    CHECK(ro && !CertAddCertificateContextToStore(ro, c, CERT_STORE_ADD_REPLACE_EXISTING, NULL) && GetLastError() == (DWORD)E_ACCESSDENIED &&
          GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "read-only: refused, no file");
    if (ro) CertCloseStore(ro, 0);
    /* CERT_STORE_DELETE_FLAG takes the certificate files with the store */
    my = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
    CHECK(my && CertAddCertificateContextToStore(my, c, CERT_STORE_ADD_REPLACE_EXISTING, NULL) && GetFileAttributesW(path) != INVALID_FILE_ATTRIBUTES,
          "re-added as a file");
    if (my) CertCloseStore(my, 0);
    SetLastError(0xdeadbeef);
    CHECK(!CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_DELETE_FLAG, L"My") && GetLastError() == 0,
          "delete My (err %lu)", GetLastError());
    CHECK(GetFileAttributesW(path) == INVALID_FILE_ATTRIBUTES, "delete: the certificate file is gone");
    my = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
    int n = 0;
    for (PCCERT_CONTEXT e = NULL; my && (e = CertEnumCertificatesInStore(my, e)) != NULL;) n++;
    CHECK(my && n == 0, "reopened after delete: empty (%d)", n);
    if (my) CertCloseStore(my, 0);
    /* a read-only open with no certificate directory yet: opens, and creates nothing; a writable one creates it */
    WCHAR old[MAX_PATH], tmp[MAX_PATH], sub[MAX_PATH];
    DWORD ol = GetEnvironmentVariableW(L"APPDATA", old, MAX_PATH);
    GetTempPathW(MAX_PATH, tmp);
    swprintf(tmp + wcslen(tmp), MAX_PATH - wcslen(tmp), L"wave1061-appdata-%lu", GetCurrentProcessId());
    swprintf(sub, MAX_PATH, L"%ls\\Microsoft", tmp);
    CHECK(CreateDirectoryW(tmp, NULL) && SetEnvironmentVariableW(L"APPDATA", tmp), "fresh APPDATA");
    ro = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER | CERT_STORE_READONLY_FLAG, L"My");
    CHECK(ro != NULL, "read-only open without a certificate directory (err %lu)", GetLastError());
    CHECK(GetFileAttributesW(sub) == INVALID_FILE_ATTRIBUTES, "read-only open created no directory");
    if (ro) CertCloseStore(ro, 0);
    my = CertOpenStore(CERT_STORE_PROV_SYSTEM_REGISTRY_W, 0, 0, CERT_SYSTEM_STORE_CURRENT_USER, L"My");
    WCHAR certs[MAX_PATH];
    swprintf(certs, MAX_PATH, L"%ls\\SystemCertificates\\My\\Certificates", sub);
    CHECK(my && GetFileAttributesW(certs) != INVALID_FILE_ATTRIBUTES, "writable open created the directory");
    if (my) CertCloseStore(my, 0);
    static const WCHAR *const tail[] = { L"\\SystemCertificates\\My\\Certificates", L"\\SystemCertificates\\My", L"\\SystemCertificates", L"" };
    for (int i = 0; i < 4; i++) { swprintf(certs, MAX_PATH, L"%ls%ls", sub, tail[i]); RemoveDirectoryW(certs); }
    RemoveDirectoryW(tmp);
    SetEnvironmentVariableW(L"APPDATA", ol && ol < MAX_PATH ? old : NULL);
    CertFreeCertificateContext(c);
    CryptDestroyKey(key);
    CryptReleaseContext(prov, 0);
}

int main(void)
{
    test_decode_null();
    test_revocation_and_policies();
    test_pfx_no_persist();
    test_my_store_files();
    if (g_fail) { printf("WAVE_1061 FAILED (%d)\n", g_fail); return 1; }
    printf("WAVE_1061 OK\n");
    return 0;
}
