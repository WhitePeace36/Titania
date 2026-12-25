/*
 * Wave 1440, Schannel and NTLM (win-26100-q1440: run 14 sweep142, run 18 sweep232, 245, 247, 248):
 * revoke CA.der PLAIN GOOD REVOKED NONE OFFLINE CHAIN (tests/revocation_server.py): SNU-5, the SCH_CRED_REVOCATION_CHECK_* flags
 * bench <messages> <bytes>: for perf stat, sealed on one side and opened on the other
 * lock: the download of a list holds no lock of the context    pointers: SP-1, what raises    ntlm: W19-17, W19-57    ciphers: SNU-6, W19-8
 */
#define SECURITY_WIN32
#include <winsock2.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include "raises.h"

static int fails;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); fails++; } } while (0)
#define U(x) ((unsigned long)(x))
typedef struct { USHORT len, cap; const WCHAR *str; } NAME;
typedef struct { int usage; NAME alg; DWORD nmodes; NAME *modes; DWORD min_bits, max_bits; } SETTING;
typedef struct { DWORD ids; void *alpn; DWORD disabled, ncrypto; SETTING *crypto; DWORD flags; } PARAMS;
typedef struct { DWORD version, format, creds; PCCERT_CONTEXT *cred; HCERTSTORE root; DWORD mappers; void **map; DWORD life, flags, nparams; PARAMS *params; } CREDS5;

static SECURITY_STATUS client_cred(CredHandle *h, BOOL tls13, DWORD flags, DWORD min_bits, DWORD max_bits, SETTING *forbid, DWORD n)
{
    TimeStamp t;
    PARAMS p = { .ncrypto = n, .crypto = forbid };
    CREDS5 c5 = { .version = 5, .flags = flags | SCH_CRED_NO_DEFAULT_CREDS, .nparams = n ? 1 : 0, .params = n ? &p : NULL };
    SCHANNEL_CRED c4 = { .dwVersion = SCHANNEL_CRED_VERSION, .dwFlags = flags | SCH_CRED_NO_DEFAULT_CREDS, .grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT,
                         .dwMinimumCipherStrength = min_bits, .dwMaximumCipherStrength = max_bits };
    return AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, tls13 ? (void *)&c5 : &c4, NULL, NULL, h, &t);
}

/* ---- revocation ---- */
enum { GOOD, REVOKED, NONE, OFFLINE, CHAIN, SERVERS };
static int port[SERVERS];
static SECURITY_STATUS dial(int to, BOOL tls13, DWORD flags, ULONG req)
{
    static BYTE in[65536], out[16384];
    int have = 0;
    CredHandle cred;
    CtxtHandle ctx;
    ULONG attr;
    TimeStamp t;
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_port = htons(port[to]), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    SOCKET s = socket(AF_INET, SOCK_STREAM, 0);
    DWORD ms = 20000;
    setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, sizeof ms);
    SECURITY_STATUS st = client_cred(&cred, tls13, flags, 0, 0, NULL, 0);
    CHECK(st == SEC_E_OK && !connect(s, (struct sockaddr *)&a, sizeof a), "credentials %#lx, connect %d", U(st), WSAGetLastError());
    for (BOOL first = TRUE;; first = FALSE) {
        SecBuffer ib[2] = { { have, SECBUFFER_TOKEN, in }, { 0, SECBUFFER_EMPTY, NULL } }, ob = { sizeof out, SECBUFFER_TOKEN, out };
        SecBufferDesc id = { SECBUFFER_VERSION, 2, ib }, od = { SECBUFFER_VERSION, 1, &ob };
        st = InitializeSecurityContextW(&cred, first ? NULL : &ctx, (WCHAR *)L"127.0.0.1", ISC_REQ_STREAM | req, 0, 0, first ? NULL : &id, 0, &ctx, &od, &attr, &t);
        if (st == SEC_E_OK || st == SEC_I_CONTINUE_NEEDED) {
            if (ob.cbBuffer) send(s, (char *)out, ob.cbBuffer, 0);
            if (!first) { int left = ib[1].BufferType == SECBUFFER_EXTRA ? ib[1].cbBuffer : 0; memmove(in, in + have - left, left); have = left; }
        }
        if (st != SEC_I_CONTINUE_NEEDED && st != SEC_E_INCOMPLETE_MESSAGE) break;
        int n = recv(s, (char *)in + have, sizeof in - have, 0);
        if (n <= 0) { st = 1; break; }
        have += n;
    }
    DeleteSecurityContext(&ctx);
    FreeCredentialsHandle(&cred);
    closesocket(s);
    return st;
}
static void revoke(char **v)
{
    enum { END = 0x100, WHOLE = 0x200, NO_ROOT = 0x400, NO_LIST_OK = 0x800, OFFLINE_OK = 0x1000, MANUAL = 8 };
    static const struct { int server; DWORD flags, st; } t[] = {   /* q1440.revoke.*.Schannel.* */
        { GOOD, END, 0 }, { GOOD, WHOLE, 0 }, { GOOD, NO_ROOT, 0 }, { GOOD, WHOLE | NO_LIST_OK | OFFLINE_OK, 0 },
        { REVOKED, END, CRYPT_E_REVOKED }, { REVOKED, WHOLE, CRYPT_E_REVOKED }, { REVOKED, NO_ROOT, CRYPT_E_REVOKED }, { REVOKED, WHOLE | NO_LIST_OK | OFFLINE_OK, CRYPT_E_REVOKED },
        { NONE, END, CRYPT_E_NO_REVOCATION_CHECK }, { NONE, WHOLE, CRYPT_E_NO_REVOCATION_CHECK }, { NONE, NO_ROOT, CRYPT_E_NO_REVOCATION_CHECK }, { NONE, WHOLE | NO_LIST_OK | OFFLINE_OK, 0 },
        { OFFLINE, END, CRYPT_E_REVOCATION_OFFLINE }, { OFFLINE, WHOLE, CRYPT_E_REVOCATION_OFFLINE }, { OFFLINE, NO_ROOT, CRYPT_E_REVOCATION_OFFLINE }, { OFFLINE, WHOLE | NO_LIST_OK | OFFLINE_OK, 0 },
        /* as documented: each flag ignores its own error; END looks at the server's own certificate only, whose CA's list is offline here */
        { NONE, WHOLE | NO_LIST_OK, 0 }, { NONE, WHOLE | OFFLINE_OK, CRYPT_E_NO_REVOCATION_CHECK }, { OFFLINE, WHOLE | OFFLINE_OK, 0 }, { OFFLINE, WHOLE | NO_LIST_OK, CRYPT_E_REVOCATION_OFFLINE },
        { CHAIN, END | NO_LIST_OK, 0 }, { CHAIN, WHOLE | NO_LIST_OK, CRYPT_E_REVOCATION_OFFLINE }, { CHAIN, NO_ROOT | NO_LIST_OK, CRYPT_E_REVOCATION_OFFLINE }, { CHAIN, WHOLE | NO_LIST_OK | OFFLINE_OK, 0 },
        /* CHECK_CACHE_ONLY, CACHE_ONLY_URL_RETRIEVAL: nothing may be downloaded; not recorded, so nobody is refused */
        { OFFLINE, WHOLE | 0x4000, 0 }, { OFFLINE, WHOLE | 0x8000, 0 },
        /* a program that validates itself is not disturbed */
        { REVOKED, WHOLE | MANUAL, 0 }, { NONE, WHOLE | MANUAL, 0 } };
    WSADATA w;
    BYTE der[4096];
    DWORD n = 0;
    WSAStartup(MAKEWORD(2, 2), &w);
    for (int i = 0; i < SERVERS; i++) port[i] = atoi(v[2 + i]);
    HANDLE f = CreateFileA(v[0], GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Root");
    PCCERT_CONTEXT added = NULL;
    CHECK(ReadFile(f, der, sizeof der, &n, NULL) && root && CertAddEncodedCertificateToStore(root, X509_ASN_ENCODING, der, n, CERT_STORE_ADD_ALWAYS, &added), "CA: %lu", GetLastError());
    CloseHandle(f);
    for (int tls13 = 0; tls13 < 2; tls13++) {
        /* nobody asked for the check: every server is fine. The sessions of these connections stay behind, a check does not go on with them */
        for (int i = 0; i < SERVERS; i++) { SECURITY_STATUS st = dial(i, tls13, 0, 0); CHECK(st == 0, "TLS 1.%d, server %d, not checked: %#lx", 2 + tls13, i, U(st)); }
        CHECK(dial(REVOKED, tls13, WHOLE, 0) == CRYPT_E_REVOKED, "TLS 1.%d: a session made without the check is resumed", 2 + tls13);
        CHECK(dial(REVOKED, tls13, WHOLE, ISC_REQ_MANUAL_CRED_VALIDATION) == 0, "TLS 1.%d: the call says that the program validates", 2 + tls13);
        for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
            SECURITY_STATUS st = dial(t[i].server, tls13, t[i].flags, 0);
            CHECK((DWORD)st == t[i].st, "TLS 1.%d, server %d, flags %#lx: %#lx, not %#lx", 2 + tls13, t[i].server, t[i].flags, U(st), t[i].st);
        }
    }
    if (added) CHECK(CertDeleteCertificateFromStore(added), "remove CA: %lu", GetLastError());
    if (root) CertCloseStore(root, 0);
}

/* ---- connections in memory ---- */
static PCCERT_CONTEXT g_cert;
static BOOL g_keep_key;
typedef struct { CredHandle cc, sc; CtxtHandle c, s; SecPkgContext_StreamSizes z; ULONG sattr; SECURITY_STATUS cst, sst; } Tls;
static HCRYPTPROV new_key(const WCHAR *name, CRYPT_KEY_PROV_INFO *info)
{
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    *info = (CRYPT_KEY_PROV_INFO){ (WCHAR *)name, (WCHAR *)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    /* the search for the primes takes a different time in every run: bench keeps the key of the run before */
    if (g_keep_key && CryptAcquireContextW(&prov, name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0)) return prov;
    CryptAcquireContextW(&prov, name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_DELETEKEYSET);
    if (!CryptAcquireContextW(&prov, name, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) || !CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) return 0;
    CryptDestroyKey(key);
    return prov;
}
static CERT_NAME_BLOB dn(const WCHAR *s, BYTE *buf, DWORD cap)
{
    CERT_NAME_BLOB b = { cap, buf };
    CertStrToNameW(X509_ASN_ENCODING, s, CERT_X500_NAME_STR, NULL, buf, &b.cbData, NULL);
    return b;
}
static PCCERT_CONTEXT self_signed(const WCHAR *name, HCRYPTPROV *prov, CERT_EXTENSIONS *ext)
{
    BYTE buf[128];
    CRYPT_KEY_PROV_INFO info;
    CERT_NAME_BLOB n = dn(name, buf, sizeof buf);
    *prov = new_key(name + 3, &info);
    return CertCreateSelfSignCertificate(*prov, &n, 0, &info, NULL, NULL, NULL, ext);
}
/* 0: both sides connected */
static SECURITY_STATUS join(Tls *t, const WCHAR *target, ULONG sreq)
{
    static BYTE a[16384], b[16384];
    ULONG al = 0, bl = 0, attr;
    TimeStamp ttl;
    BOOL hs = FALSE;
    t->cst = t->sst = SEC_I_CONTINUE_NEEDED;
    for (int step = 0; step < 12 && (t->cst || t->sst); step++) {
        if (t->cst) {
            SecBuffer in[2] = { { bl, SECBUFFER_TOKEN, b }, { 0, SECBUFFER_EMPTY, NULL } }, out = { sizeof a, SECBUFFER_TOKEN, a };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            t->cst = InitializeSecurityContextW(&t->cc, step ? &t->c : NULL, (WCHAR *)target, ISC_REQ_STREAM, 0, 0, step ? &di : NULL, 0, &t->c, &dn, &attr, &ttl);
            if (FAILED(t->cst)) return t->cst;
            al = out.cbBuffer;
        }
        if (t->sst) {
            SecBuffer in[2] = { { al, SECBUFFER_TOKEN, a }, { 0, SECBUFFER_EMPTY, NULL } }, out = { sizeof b, SECBUFFER_TOKEN, b };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            t->sst = AcceptSecurityContext(&t->sc, hs ? &t->s : NULL, &di, ASC_REQ_STREAM | sreq, 0, &t->s, &dn, &t->sattr, &ttl);
            if (FAILED(t->sst)) return t->sst;
            hs = TRUE;
            bl = out.cbBuffer;
        }
    }
    QueryContextAttributesW(&t->c, SECPKG_ATTR_STREAM_SIZES, &t->z);
    return t->cst ? t->cst : t->sst;
}
static SECURITY_STATUS server_cred(Tls *t, PCCERT_CONTEXT cert, DWORD max_bits)
{
    TimeStamp ttl;
    CREDS5 c5 = { .version = 5, .creds = 1, .cred = &cert };
    SCHANNEL_CRED c4 = { .dwVersion = SCHANNEL_CRED_VERSION, .cCreds = 1, .paCred = &cert, .grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER, .dwMaximumCipherStrength = max_bits };
    return AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, max_bits ? (void *)&c4 : &c5, NULL, NULL, &t->sc, &ttl);
}
static SECURITY_STATUS connect_tls(Tls *t, BOOL tls13)
{
    SECURITY_STATUS st = client_cred(&t->cc, tls13, SCH_CRED_MANUAL_CRED_VALIDATION, 0, 0, NULL, 0);
    if (!st) st = server_cred(t, g_cert, 0);
    if (!st) st = join(t, L"t1440.local", 0);
    CHECK(!st, "TLS 1.%d connection: %#lx", 2 + tls13, U(st));
    return st;
}
static void drop(Tls *t)
{
    DeleteSecurityContext(&t->c); DeleteSecurityContext(&t->s);
    FreeCredentialsHandle(&t->cc); FreeCredentialsHandle(&t->sc);
}

/* ---- the lock ---- */
static CtxtHandle *g_ctx;
static SOCKET g_listen;
static volatile LONG g_asked;
static SECURITY_STATUS g_query;
static DWORD WINAPI list_server(void *arg)
{
    char buf[2048];
    SOCKET s = accept(g_listen, NULL, NULL);
    (void)arg;
    if (recv(s, buf, sizeof buf, 0) <= 0) return 1;
    SecPkgContext_ConnectionInfo ci;
    g_query = QueryContextAttributesW(g_ctx, SECPKG_ATTR_CONNECTION_INFO, &ci);   /* takes the lock of the context; the list waits for it */
    InterlockedExchange(&g_asked, 1);
    send(s, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n", 66, 0);
    closesocket(s);
    return 0;
}
static void lock(void)
{
    WSADATA w;
    WSAStartup(MAKEWORD(2, 2), &w);
    struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    int al = sizeof a;
    g_listen = socket(AF_INET, SOCK_STREAM, 0);
    CHECK(!bind(g_listen, (struct sockaddr *)&a, al) && !listen(g_listen, 4) && !getsockname(g_listen, (struct sockaddr *)&a, &al), "listen");
    HCRYPTPROV ca_key;
    static BYTE is_ca[] = { 0x30, 3, 1, 1, 0xFF };   /* basicConstraints: a CA */
    CERT_EXTENSION bc = { (char *)szOID_BASIC_CONSTRAINTS2, TRUE, { sizeof is_ca, is_ca } };
    CERT_EXTENSIONS bcs = { 1, &bc };
    PCCERT_CONTEXT ca = self_signed(L"CN=t1440 CA", &ca_key, &bcs);
    CRYPT_KEY_PROV_INFO info;
    HCRYPTPROV key = new_key(L"t1440.leaf", &info);
    HCERTSTORE root = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE, L"Root");
    PCCERT_CONTEXT added = NULL;
    CHECK(ca && key && root && CertAddCertificateContextToStore(root, ca, CERT_STORE_ADD_ALWAYS, &added), "CA: %#lx", GetLastError());
    if (fails) {
        if (added) CertDeleteCertificateFromStore(added);
        if (root) CertCloseStore(root, 0);
        if (ca) CertFreeCertificateContext(ca);
        if (key) CryptReleaseContext(key, 0);
        if (ca_key) CryptReleaseContext(ca_key, 0);
        closesocket(g_listen);
        return;
    }
    /* the server's certificate names a list on that port */
    WCHAR url[64];
    BYTE name[128], cdp[256], san[128], pub[1024], der[2048], null_params[] = { 5, 0 }, serial[] = { 2 };
    DWORD ncdp = sizeof cdp, nsan = sizeof san, npub = sizeof pub, nder = sizeof der;
    swprintf(url, 64, L"http://127.0.0.1:%d/x.crl", ntohs(a.sin_port));
    CERT_ALT_NAME_ENTRY ue = { .dwAltNameChoice = CERT_ALT_NAME_URL, .pwszURL = url }, de = { .dwAltNameChoice = CERT_ALT_NAME_DNS_NAME, .pwszDNSName = (WCHAR *)L"t1440.leaf" };
    CRL_DIST_POINT dp = { .DistPointName = { .dwDistPointNameChoice = CRL_DIST_POINT_FULL_NAME, .FullName = { 1, &ue } } };
    CRL_DIST_POINTS_INFO dps = { 1, &dp };
    CERT_ALT_NAME_INFO alt = { 1, &de };
    CHECK(CryptEncodeObject(X509_ASN_ENCODING, X509_CRL_DIST_POINTS, &dps, cdp, &ncdp) && CryptEncodeObject(X509_ASN_ENCODING, X509_ALTERNATE_NAME, &alt, san, &nsan) &&
          CryptExportPublicKeyInfo(key, AT_KEYEXCHANGE, X509_ASN_ENCODING, (CERT_PUBLIC_KEY_INFO *)pub, &npub), "encode: %#lx", GetLastError());
    CERT_EXTENSION ext[2] = { { (char *)szOID_CRL_DIST_POINTS, FALSE, { ncdp, cdp } }, { (char *)szOID_SUBJECT_ALT_NAME2, FALSE, { nsan, san } } };
    CRYPT_ALGORITHM_IDENTIFIER alg = { (char *)szOID_RSA_SHA256RSA, { sizeof null_params, null_params } };
    CERT_INFO ci = { .dwVersion = CERT_V3, .SerialNumber = { sizeof serial, serial }, .SignatureAlgorithm = alg, .Issuer = ca->pCertInfo->Subject, .NotBefore = ca->pCertInfo->NotBefore,
                     .NotAfter = ca->pCertInfo->NotAfter, .Subject = dn(L"CN=t1440.leaf", name, sizeof name), .SubjectPublicKeyInfo = *(CERT_PUBLIC_KEY_INFO *)pub, .cExtension = 2, .rgExtension = ext };
    CHECK(CryptSignAndEncodeCertificate(ca_key, AT_KEYEXCHANGE, X509_ASN_ENCODING, X509_CERT_TO_BE_SIGNED, &ci, &alg, NULL, der, &nder), "sign: %#lx", GetLastError());
    PCCERT_CONTEXT leaf = CertCreateCertificateContext(X509_ASN_ENCODING, der, nder);
    CHECK(leaf && CertSetCertificateContextProperty(leaf, CERT_KEY_PROV_INFO_PROP_ID, 0, &info), "leaf");
    Tls t;
    g_ctx = &t.c;
    HANDLE th = CreateThread(NULL, 0, list_server, NULL, 0, NULL);
    SECURITY_STATUS st = client_cred(&t.cc, FALSE, SCH_CRED_REVOCATION_CHECK_CHAIN, 0, 0, NULL, 0), s2 = server_cred(&t, leaf, 0);
    CHECK(!st && !s2, "credentials %#lx %#lx", U(st), U(s2));
    st = join(&t, L"t1440.leaf", 0);
    LONG asked = g_asked;
    CHECK(st == CRYPT_E_REVOCATION_OFFLINE, "the list is a 404: %#lx", U(st));   /* q1440.revoke.list_is_404.Schannel.CHECK_CHAIN */
    CHECK(asked && g_query == SEC_E_INVALID_HANDLE, "a call on the context waits for the download (%ld, %#lx)", asked, U(g_query));
    closesocket(g_listen);
    WaitForSingleObject(th, 5000);
    CloseHandle(th);
    drop(&t);
    if (leaf) CertFreeCertificateContext(leaf);
    if (added) CHECK(CertDeleteCertificateFromStore(added), "remove CA: %lu", GetLastError());
    if (root) CertCloseStore(root, 0);
    if (ca) CertFreeCertificateContext(ca);
    if (key) CryptReleaseContext(key, 0);
    if (ca_key) CryptReleaseContext(ca_key, 0);
}

/* ---- pointers ---- */
static BYTE *g_none, *g_ro;   /* no access; read-only */
static SECURITY_STATUS seal(CtxtHandle *h, SecBufferDesc *d) { return EncryptMessage(h, 0, d, 0); }
static LONG CALLBACK mend(EXCEPTION_POINTERS *e)
{
    DWORD old;
    if (e->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION || e->ExceptionRecord->ExceptionInformation[1] != (ULONG_PTR)g_none) return EXCEPTION_CONTINUE_SEARCH;
    VirtualProtect(g_none, 4096, PAGE_READWRITE, &old);
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* a message from the client; what the server says to it */
static SECURITY_STATUS message(Tls *t)
{
    BYTE rec[256];
    SecBuffer e[4] = { { t->z.cbHeader, SECBUFFER_STREAM_HEADER, rec }, { 5, SECBUFFER_DATA, rec + t->z.cbHeader }, { t->z.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + t->z.cbHeader + 5 } };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, e };
    memcpy(e[1].pvBuffer, "hello", 5);
    SECURITY_STATUS st = seal(&t->c, &d);
    if (st) return 1;
    SecBuffer b[4] = { { e[0].cbBuffer + 5 + e[2].cbBuffer, SECBUFFER_DATA, rec } };
    d.pBuffers = b;
    st = DecryptMessage(&t->s, &d, 0, (ULONG *)g_none);   /* (one that cannot be written is ignored) */
    return st ? st : b[1].cbBuffer == 5 && !memcmp(b[1].pvBuffer, "hello", 5) ? 0 : 2;
}
static void pointers(void)
{
    DWORD old;
    g_none = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS);
    g_ro = VirtualAlloc(NULL, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READONLY);
    for (int tls13 = 0; tls13 < 2; tls13++) {
        Tls t;
        /* EncryptMessage: the header, the data, the trailer; whether the peer still reads the next message */
        for (int which = 0; which < 3; which++) for (int kind = 0; kind < 4; kind++) {
            static const char *const wn[] = { "header", "data", "trailer" }, *const kn[] = { "null", "1000", "noaccess", "readonly" };
            void *bad[] = { NULL, (void *)0x1000, g_none, g_ro };
            if (connect_tls(&t, tls13)) return;
            BYTE rec[256] = { 0 };
            SecBuffer e[4] = { { t.z.cbHeader, SECBUFFER_STREAM_HEADER, rec }, { 5, SECBUFFER_DATA, rec + 64 }, { t.z.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + 128 } };
            SecBufferDesc d = { SECBUFFER_VERSION, 4, e };
            e[which].pvBuffer = bad[kind];
            CHECK(RAISES_AV(seal(&t.c, &d)), "TLS 1.%d EncryptMessage %s.%s does not raise", 2 + tls13, wn[which], kn[kind]);
            SECURITY_STATUS want = which == 1 && kind < 3 ? 0 : SEC_E_DECRYPT_FAILURE, st = message(&t);
            CHECK(st == want, "TLS 1.%d %s.%s: the next message %#lx, not %#lx", 2 + tls13, wn[which], kn[kind], U(st), U(want));
            drop(&t);
        }
        if (connect_tls(&t, tls13)) return;
        SecBufferDesc none = { SECBUFFER_VERSION, 4, (SecBuffer *)g_none }, null = { SECBUFFER_VERSION, 4, NULL };
        CHECK(RAISES_AV(seal(&t.c, NULL)) && RAISES_AV(seal(&t.c, (SecBufferDesc *)g_none)) && RAISES_AV(seal(&t.c, &none)) && RAISES_AV(seal(&t.c, &null)), "EncryptMessage: a bad description");
        CHECK(seal(NULL, &none) == SEC_E_INVALID_HANDLE && seal((CtxtHandle *)g_none, &none) == SEC_E_INVALID_HANDLE, "EncryptMessage: a bad context");
        CHECK(!message(&t), "after the bad descriptions");
        /* a handler that brings the memory back: the call goes on */
        BYTE rec[256];
        SecBuffer e[4] = { { t.z.cbHeader, SECBUFFER_STREAM_HEADER, rec }, { 5, SECBUFFER_DATA, g_none }, { t.z.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + 64 } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, e };
        void *v = AddVectoredExceptionHandler(1, mend);
        SECURITY_STATUS st = seal(&t.c, &d);
        RemoveVectoredExceptionHandler(v);
        CHECK(!st && memcmp(g_none, "\0\0\0\0", 5), "data that comes back: %#lx", U(st));
        VirtualProtect(g_none, 4096, PAGE_NOACCESS, &old);
        drop(&t);
        /* DecryptMessage: its data; the record was not taken */
        for (int kind = 0; kind < 4; kind++) {
            if (connect_tls(&t, tls13)) return;
            e[0] = (SecBuffer){ t.z.cbHeader, SECBUFFER_STREAM_HEADER, rec }; e[1] = (SecBuffer){ 5, SECBUFFER_DATA, rec + t.z.cbHeader };
            e[2] = (SecBuffer){ t.z.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + t.z.cbHeader + 5 }; e[3] = (SecBuffer){ 0 };
            CHECK(!seal(&t.c, &d), "a record");
            VirtualProtect(g_ro, 4096, PAGE_READWRITE, &old);
            memcpy(g_ro, rec, sizeof rec);
            VirtualProtect(g_ro, 4096, PAGE_READONLY, &old);
            SecBuffer b[4] = { { t.z.cbHeader + 5 + e[2].cbBuffer, SECBUFFER_DATA, kind == 0 ? NULL : kind == 1 ? (void *)0x1000 : kind == 2 ? g_none : g_ro } };
            SecBufferDesc dd = { SECBUFFER_VERSION, 4, b };
            if (!kind) CHECK(DecryptMessage(&t.s, &dd, 0, NULL) == SEC_E_INVALID_TOKEN, "DecryptMessage data.null");
            else CHECK(RAISES_AV(DecryptMessage(&t.s, &dd, 0, NULL)), "TLS 1.%d DecryptMessage data %d does not raise", 2 + tls13, kind);
            CHECK(RAISES_AV(DecryptMessage(&t.s, NULL, 0, NULL)) && RAISES_AV(DecryptMessage(&t.s, &none, 0, NULL)), "DecryptMessage: a bad description");
            CHECK(message(&t) == SEC_E_DECRYPT_FAILURE, "DecryptMessage data %d: the record counted", kind);
            drop(&t);
        }
    }
    /* InitializeSecurityContext, the first and the second call */
    static const WCHAR *const packages[] = { UNISP_NAME_W, L"NTLM", L"Negotiate" };
    for (int p = 0; p < 3; p++) {
        CredHandle cc;
        CtxtHandle c, *ro_handle = (CtxtHandle *)g_ro;
        ULONG attr;
        TimeStamp t;
        BYTE tok[4096];
        SecBuffer o = { sizeof tok, SECBUFFER_TOKEN, tok }, bo = { sizeof tok, SECBUFFER_TOKEN, g_none }, ro = { sizeof tok, SECBUFFER_TOKEN, g_ro }, bi = { 64, SECBUFFER_TOKEN, g_none };
        SecBufferDesc od = { SECBUFFER_VERSION, 1, &o }, none = { SECBUFFER_VERSION, 1, (SecBuffer *)g_none }, bod = { SECBUFFER_VERSION, 1, &bo }, rod = { SECBUFFER_VERSION, 1, &ro }, bid = { SECBUFFER_VERSION, 1, &bi };
        SECURITY_STATUS st = p ? AcquireCredentialsHandleW(NULL, (WCHAR *)packages[p], SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &cc, &t) : client_cred(&cc, FALSE, SCH_CRED_MANUAL_CRED_VALIDATION, 0, 0, NULL, 0);
        CHECK(!st, "credentials %#lx", U(st));
#define ISC(cred, ctx, name, in, nctx, out, attr, exp) InitializeSecurityContextW(cred, ctx, (WCHAR *)(name), 0, 0, 0, in, 0, nctx, out, attr, exp)
        CHECK(ISC((CredHandle *)g_none, NULL, L"x", NULL, &c, &od, &attr, &t) == SEC_E_INVALID_HANDLE, "phCredential");
        CHECK(RAISES_AV(ISC(&cc, NULL, g_none, NULL, &c, &od, &attr, &t)), "%ls: pszTargetName", packages[p]);
        CHECK(RAISES_AV(ISC(&cc, NULL, L"x", (SecBufferDesc *)g_none, &c, &od, &attr, &t)), "%ls: pInput", packages[p]);
        CHECK(RAISES_AV(ISC(&cc, NULL, L"x", NULL, (CtxtHandle *)g_none, &od, &attr, &t)) && RAISES_AV(ISC(&cc, NULL, L"x", NULL, ro_handle, &od, &attr, &t)), "%ls: phNewContext", packages[p]);
        CHECK(RAISES_AV(ISC(&cc, NULL, L"x", NULL, &c, (SecBufferDesc *)g_none, &attr, &t)) && RAISES_AV(ISC(&cc, NULL, L"x", NULL, &c, &none, &attr, &t)), "%ls: pOutput", packages[p]);
        CHECK(RAISES_AV(ISC(&cc, NULL, L"x", NULL, &c, &bod, &attr, &t)) && RAISES_AV(ISC(&cc, NULL, L"x", NULL, &c, &rod, &attr, &t)), "%ls: pOutput.pvBuffer", packages[p]);
        CHECK(RAISES_AV(ISC(&cc, NULL, L"x", NULL, &c, &od, (ULONG *)g_none, &t)) && RAISES_AV(ISC(&cc, NULL, L"x", NULL, &c, &od, &attr, (TimeStamp *)g_none)), "%ls: pfContextAttr, ptsExpiry", packages[p]);
        CHECK(RAISES_AV(ISC(&cc, NULL, L"x", NULL, &c, &od, NULL, &t)), "%ls: pfContextAttr null", packages[p]);
        o.cbBuffer = sizeof tok;
        st = ISC(&cc, NULL, L"x", NULL, &c, &od, &attr, &t);
        CHECK(st == SEC_I_CONTINUE_NEEDED, "%ls: a good call after them %#lx", packages[p], U(st));
        CHECK(RAISES_AV(ISC(&cc, &c, L"x", (SecBufferDesc *)g_none, &c, &od, &attr, &t)) && RAISES_AV(ISC(&cc, &c, L"x", &none, &c, &od, &attr, &t)) && RAISES_AV(ISC(&cc, &c, L"x", &bid, &c, &od, &attr, &t)), "%ls: pInput of the second call", packages[p]);
        CHECK(ISC(&cc, (CtxtHandle *)g_none, L"x", &bid, &c, &od, &attr, &t) == SEC_E_INVALID_HANDLE, "phContext");
        DeleteSecurityContext(&c);
        FreeCredentialsHandle(&cc);
    }
}

/* ---- NTLM ---- */
static ULONG get32(const BYTE *p) { ULONG v; memcpy(&v, p, 4); return v; }
static SECURITY_STATUS crypt(CtxtHandle *h, int what, ULONG qop, BYTE *data, BYTE *sig)   /* 0 Encrypt, 1 Decrypt, 2 Make-, 3 VerifySignature */
{
    SecBuffer b[2] = { { 5, SECBUFFER_DATA, data }, { 16, SECBUFFER_TOKEN, sig } };
    SecBufferDesc d = { SECBUFFER_VERSION, 2, b };
    return what == 0 ? EncryptMessage(h, qop, &d, 0) : what == 1 ? DecryptMessage(h, &d, 0, &qop) : what == 2 ? MakeSignature(h, 0, &d, 0) : VerifySignature(h, &d, 0, &qop);
}
static void ntlm(void)
{
    enum { CI = ISC_REQ_INTEGRITY, CC = ISC_REQ_CONFIDENTIALITY, CR = ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT, SI = ASC_REQ_INTEGRITY, SC = ASC_REQ_CONFIDENTIALITY, SR = ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT };
    /* q1440.ntlm.NTLM.*: what is asked; the attributes of the four calls */
    static const struct { ULONG creq, sreq, c1, s1, c2, s2; } t[] = { { 0, 0, 0, 0xC, 0x1000C, 0x2000C }, { CI, 0, 0x10000, 0xC, 0x1000C, 0x2000C }, { CI, SI, 0x10000, 0x2000C, 0x1000C, 0x2000C },
        { CI, SC, 0x10000, 0x1C, 0x1000C, 0x2000C }, { CR, SR, 0xC, 0xC, 0x1000C, 0x2000C }, { CC, 0, 0x10010, 0x1C, 0x1001C, 0x2001C }, { CC | CI, SC | SI, 0x10010, 0x2001C, 0x1001C, 0x2001C } };
    SEC_WINNT_AUTH_IDENTITY_W id = { (USHORT *)L"testuser", 8, (USHORT *)L"WORKGROUP", 9, (USHORT *)L"testpass", 8, SEC_WINNT_AUTH_IDENTITY_UNICODE };
    TimeStamp ttl;
    CredHandle cc, sc;
    CtxtHandle c, s;
    for (int nego = 0; nego < 2; nego++) for (int own = 0; own < 2 - nego; own++) for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        WCHAR *pkg = (WCHAR *)(nego ? L"Negotiate" : L"NTLM");
        BYTE t1[512], t2[512], t3[512], data[5], sig[16];
        ULONG a1 = 0, a2 = 0, a3 = 0, a4 = 0;
        const BOOL sealing = (t[i].creq & CC) != 0;
        SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 }, b2 = { sizeof t2, SECBUFFER_TOKEN, t2 }, b3 = { sizeof t3, SECBUFFER_TOKEN, t3 };
        SecBufferDesc d1 = { 0, 1, &b1 }, d2 = { 0, 1, &b2 }, d3 = { 0, 1, &b3 };
        AcquireCredentialsHandleW(NULL, pkg, SECPKG_CRED_OUTBOUND, NULL, own ? NULL : &id, NULL, NULL, &cc, &ttl);
        AcquireCredentialsHandleW(NULL, pkg, SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &sc, &ttl);
        SECURITY_STATUS r1 = InitializeSecurityContextW(&cc, NULL, NULL, t[i].creq, 0, 0, NULL, 0, &c, &d1, &a1, &ttl), r2 = AcceptSecurityContext(&sc, NULL, &d1, t[i].sreq, 0, &s, &d2, &a2, &ttl),
                        r3 = InitializeSecurityContextW(&cc, &c, NULL, t[i].creq, 0, 0, &d2, 0, &c, &d3, &a3, &ttl), r4 = AcceptSecurityContext(&sc, &s, &d3, t[i].sreq, 0, &s, NULL, &a4, &ttl);
        CHECK(r1 == SEC_I_CONTINUE_NEEDED && r2 == SEC_I_CONTINUE_NEEDED && !r3 && !r4, "%ls %u: %#lx %#lx %#lx %#lx", pkg, i, U(r1), U(r2), U(r3), U(r4));
        CHECK(get32(t1 + 12) == (sealing ? 0xE20882B7 : 0xE2088297), "%ls %u: type 1 flags %#lx", pkg, i, get32(t1 + 12));
        CHECK(a1 == (nego ? 0x1000 : t[i].c1) && a2 == t[i].s1 && a3 == (nego ? t[i].c2 | 0x1002 : t[i].c2) && a4 == t[i].s2, "%ls %u: attributes %lX %lX %lX %lX", pkg, i, a1, a2, a3, a4);
        SecPkgContext_Sizes z = { 0 }, zs = { 0 };
        SecPkgContext_Flags f = { 0 }, fs = { 0 };
        CHECK(!QueryContextAttributesW(&c, SECPKG_ATTR_SIZES, &z) && !QueryContextAttributesW(&s, SECPKG_ATTR_SIZES, &zs) && z.cbBlockSize == sealing && zs.cbBlockSize == sealing && z.cbSecurityTrailer == 16,
              "%ls %u: cbBlockSize %lu, server %lu", pkg, i, z.cbBlockSize, zs.cbBlockSize);
        r1 = QueryContextAttributesW(&c, SECPKG_ATTR_FLAGS, &f); r2 = QueryContextAttributesW(&s, SECPKG_ATTR_FLAGS, &fs);
        CHECK(!r1 && !r2 && f.Flags == (0x1000C | (sealing ? 0x10 : 0) | (own ? 2 : 0)) && (own || fs.Flags == (0x2000C | (sealing ? 0x10 : 0))), "%ls %u: FLAGS %#lx %lX, server %lX", pkg, i, U(r1), f.Flags, fs.Flags);
        /* one count for EncryptMessage and MakeSignature, from 0; encrypted whatever was asked, also with SECQOP_WRAP_NO_ENCRYPT */
        static const struct { int what; ULONG qop; BOOL server; ULONG number; } m[] = { { 0, 0, FALSE, 0 }, { 0, 0x80000001, FALSE, 1 }, { 0, 0, TRUE, 0 }, { 2, 0, FALSE, 2 }, { 0, 0x40000000, FALSE, 3 } };
        for (unsigned k = 0; k < sizeof m / sizeof *m; k++) {
            CtxtHandle *from = m[k].server ? &s : &c, *to = m[k].server ? &c : &s;
            memcpy(data, "hello", 5);
            r1 = crypt(from, m[k].what, m[k].qop, data, sig);
            const BOOL changed = memcmp(data, "hello", 5) != 0;
            CHECK(!r1 && changed == !m[k].what && get32(sig) == 1 && get32(sig + 12) == m[k].number, "%ls %u, message %u: %#lx, changed %d, number %lu", pkg, i, k, U(r1), changed, get32(sig + 12));
            r2 = crypt(to, m[k].what + 1, 0, data, sig);
            CHECK(!r2 && !memcmp(data, "hello", 5), "%ls %u, message %u, the other side: %#lx", pkg, i, k, U(r2));
        }
        crypt(&c, 0, 0, data, sig);
        data[1] ^= 1;
        CHECK(crypt(&s, 1, 0, data, sig) == SEC_E_MESSAGE_ALTERED, "%ls %u: a changed byte", pkg, i);
        DeleteSecurityContext(&c); DeleteSecurityContext(&s); FreeCredentialsHandle(&cc); FreeCredentialsHandle(&sc);
    }
    /* another machine's server and a program that asks for nothing: with SIGN alone EncryptMessage encrypts too; a server with 40-bit keys only still lets it in */
    for (int old = 0; old < 2; old++) {
        BYTE t1[512], t2[56] = "NTLMSSP\0\2", t3[2048], data[5], sig[16];
        ULONG flags = old ? 0x82088215u : 0xE2088215u, zero = 0, attr;
        memcpy(t2 + 16, &zero, 4); memcpy(t2 + 20, &flags, 4); memcpy(t2 + 24, "\1\2\3\4\5\6\7\10", 8);
        SecBuffer b1 = { sizeof t1, SECBUFFER_TOKEN, t1 }, b2 = { sizeof t2, SECBUFFER_TOKEN, t2 }, b3 = { sizeof t3, SECBUFFER_TOKEN, t3 };
        SecBufferDesc d1 = { 0, 1, &b1 }, d2 = { 0, 1, &b2 }, d3 = { 0, 1, &b3 };
        AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, &id, NULL, NULL, &cc, &ttl);
        InitializeSecurityContextW(&cc, NULL, NULL, 0, 0, 0, NULL, 0, &c, &d1, &attr, &ttl);
        SECURITY_STATUS st = InitializeSecurityContextW(&cc, &c, NULL, 0, 0, 0, &d2, 0, &c, &d3, &attr, &ttl);
        CHECK(!st, "a server of another machine, flags %#lx: %#lx", flags, U(st));
        memcpy(data, "hello", 5);
        st = crypt(&c, 0, 0, data, sig);
        CHECK(old ? st == SEC_E_UNSUPPORTED_FUNCTION : !st && memcmp(data, "hello", 5) && get32(sig + 12) == 0, "EncryptMessage, flags %#lx: %#lx, %.5s", flags, U(st), data);
        DeleteSecurityContext(&c); FreeCredentialsHandle(&cc);
    }
}

/* ---- ciphers, and the attributes of a server that asks for a certificate ---- */
static void ciphers(void)
{
#define N(s) { sizeof s - 2, sizeof s, s }
    static NAME gcm[] = { N(L"ChainingModeGCM") }, cbc[] = { N(L"ChainingModeCBC") };
    enum { ANY = -1, NO_CONNECTION = 0 };
    static struct { const char *what; BOOL tls13; DWORD cmin, cmax, smax, n; SETTING off[2]; int bits, suite; } t[] = {
        { "nothing forbidden", FALSE, .bits = 256, .suite = ANY }, { "nothing forbidden", TRUE, .bits = 256, .suite = 0x1302 },
        { "at most 128 bits", FALSE, 0, 128, .bits = 128, .suite = ANY }, { "at least 256 bits", FALSE, 256, 0, .bits = 256, .suite = ANY }, { "at least 128 bits", FALSE, 128, 0, .bits = 256, .suite = ANY },
        { "at most 128 bits, server", FALSE, 0, 0, 128, .bits = 128, .suite = ANY }, { "at least 256 bits, at most 128 on the server", FALSE, 256, 0, 128, .bits = NO_CONNECTION },
        { "AES-GCM", TRUE, .n = 1, .off = { { 2, N(L"AES"), 1, gcm } }, .bits = 256, .suite = 0x1303 }, { "AES", TRUE, .n = 1, .off = { { 2, N(L"AES") } }, .bits = 256, .suite = 0x1303 },
        { "AES-CBC", TRUE, .n = 1, .off = { { 2, N(L"AES"), 1, cbc } }, .bits = 256, .suite = 0x1302 }, { "CHACHA20", TRUE, .n = 1, .off = { { 2, N(L"CHACHA20_POLY1305") } }, .bits = 256, .suite = 0x1302 },
        /* not documented for certain or not recorded: as before */
        { "everything", TRUE, .n = 2, .off = { { 2, N(L"AES") }, { 2, N(L"CHACHA20_POLY1305") } }, .bits = 256, .suite = 0x1302 }, { "at least 512 bits", FALSE, 512, 0, .bits = 256, .suite = ANY },
        { "AES as a signature", TRUE, .n = 1, .off = { { 1, N(L"AES") } }, .bits = 256, .suite = 0x1302 } };
    for (unsigned i = 0; i < sizeof t / sizeof *t; i++) {
        Tls c;
        SECURITY_STATUS st = client_cred(&c.cc, t[i].tls13, SCH_CRED_MANUAL_CRED_VALIDATION, t[i].cmin, t[i].cmax, t[i].off, t[i].n), s2 = server_cred(&c, g_cert, t[i].smax);
        CHECK(!st && !s2, "%s: credentials %#lx %#lx", t[i].what, U(st), U(s2));
        st = join(&c, L"t1440.local", i ? 0 : ASC_REQ_MUTUAL_AUTH);
        if (t[i].bits == NO_CONNECTION) CHECK(FAILED(st), "%s: connected", t[i].what);
        else {
            SecPkgContext_ConnectionInfo ci = { 0 };
            SecPkgContext_CipherInfo in = { .dwVersion = SECPKGCONTEXT_CIPHERINFO_V1 };
            QueryContextAttributesW(&c.c, SECPKG_ATTR_CONNECTION_INFO, &ci);
            QueryContextAttributesW(&c.c, SECPKG_ATTR_CIPHER_INFO, &in);
            CHECK(!st && (int)ci.dwCipherStrength == t[i].bits && (t[i].suite == ANY || (int)in.dwCipherSuite == t[i].suite), "%s: %#lx, %lu bits, suite %lX", t[i].what, U(st), ci.dwCipherStrength, in.dwCipherSuite);
        }
        if (!i) CHECK(!(c.sattr & ASC_RET_MUTUAL_AUTH), "the server's attributes %lX", c.sattr);   /* q1440.mutual.* */
        drop(&c);
    }
    /* what a server forbids. Its list has the AES-CBC ciphers too, and so has a credential for both directions: without GCM and CHACHA20 its client offers only them */
    static SETTING cbc_only[] = { { 2, N(L"AES"), 1, gcm }, { 2, N(L"CHACHA20_POLY1305") } };
    static struct { const char *what; SETTING off; BOOL cbc_client; int suite; } s[] = {
        { "nothing", { 1, N(L"AES") }, TRUE, ANY }, { "AES", { 2, N(L"AES") }, TRUE, NO_CONNECTION }, { "AES-CBC", { 2, N(L"AES"), 1, cbc }, TRUE, NO_CONNECTION }, { "AES-GCM", { 2, N(L"AES"), 1, gcm }, TRUE, ANY },
        { "AES", { 2, N(L"AES") }, FALSE, 0x1303 }, { "AES-CBC", { 2, N(L"AES"), 1, cbc }, FALSE, 0x1302 } };
    for (unsigned i = 0; i < sizeof s / sizeof *s; i++) {
        Tls c;
        TimeStamp ttl;
        PARAMS cp = { .ncrypto = s[i].cbc_client ? 2 : 0, .crypto = cbc_only }, sp = { .ncrypto = 1, .crypto = &s[i].off };
        CREDS5 cc = { .version = 5, .creds = 1, .cred = &g_cert, .flags = SCH_CRED_MANUAL_CRED_VALIDATION, .nparams = 1, .params = &cp }, sc = { .version = 5, .creds = 1, .cred = &g_cert, .nparams = 1, .params = &sp };
        SECURITY_STATUS st = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_BOTH, NULL, &cc, NULL, NULL, &c.cc, &ttl), s2 = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &sc, NULL, NULL, &c.sc, &ttl);
        CHECK(!st && !s2, "the server forbids %s: credentials %#lx %#lx", s[i].what, U(st), U(s2));
        st = join(&c, L"t1440.local", 0);
        SecPkgContext_CipherInfo in = { .dwVersion = SECPKGCONTEXT_CIPHERINFO_V1 };
        if (!st) QueryContextAttributesW(&c.c, SECPKG_ATTR_CIPHER_INFO, &in);
        CHECK(s[i].suite == NO_CONNECTION ? FAILED(st) : !st && (s[i].suite == ANY || (int)in.dwCipherSuite == s[i].suite), "the server forbids %s, client %u: %#lx, suite %lX", s[i].what, i, U(st), in.dwCipherSuite);
        drop(&c);
    }
}

static void bench(int n, ULONG bytes)
{
    static BYTE rec[32768];
    Tls t;
    if (connect_tls(&t, TRUE)) return;
    for (int i = 0; i < n; i++) {
        SecBuffer e[4] = { { t.z.cbHeader, SECBUFFER_STREAM_HEADER, rec }, { bytes, SECBUFFER_DATA, rec + t.z.cbHeader }, { t.z.cbTrailer, SECBUFFER_STREAM_TRAILER, rec + t.z.cbHeader + bytes } };
        SecBufferDesc d = { SECBUFFER_VERSION, 4, e };
        SECURITY_STATUS st = EncryptMessage(&t.c, 0, &d, 0);
        SecBuffer b[4] = { { e[0].cbBuffer + bytes + e[2].cbBuffer, SECBUFFER_DATA, rec } };
        d.pBuffers = b;
        if (!st) st = DecryptMessage(&t.s, &d, 0, NULL);
        if (st || b[1].cbBuffer != bytes) { CHECK(0, "message %d: %#lx", i, U(st)); break; }
    }
    drop(&t);
}

int main(int argc, char **argv)
{
    HCRYPTPROV prov;
    const char *what = argc > 1 ? argv[1] : "";
    g_keep_key = !strcmp(what, "bench");
    g_cert = self_signed(L"CN=t1440.local", &prov, NULL);
    CHECK(g_cert, "certificate: %#lx", GetLastError());
    if (!strcmp(what, "revoke")) { if (argc < 9) return 2; revoke(argv + 2); }
    else if (!strcmp(what, "lock")) lock();
    else if (!strcmp(what, "pointers")) pointers();
    else if (!strcmp(what, "ntlm")) ntlm();
    else if (!strcmp(what, "ciphers")) ciphers();
    else if (!strcmp(what, "bench")) { if (argc < 4) return 2; bench(atoi(argv[2]), atoi(argv[3])); }
    else return 2;
    printf(fails ? "TEST_TLS_1440: %d failed\n" : "TEST_TLS_1440 OK\n", fails);
    fflush(stdout);
    return fails != 0;
}
