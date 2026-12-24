/* Wave 1440, BRN-3: what happens on a finished SSPI connection of Schannel. Bugs: a TLS 1.2 server that asked for a new handshake
 * (a web server that wants the client's certificate for one folder only) got a refusal and ended the connection;
 * AcceptSecurityContext could not ask for one, and gave no close_notify after ApplyControlToken(SCHANNEL_SHUTDOWN), so the client
 * saw a connection that was cut; DecryptMessage said that the header of a TLS 1.2 record has 5 bytes, not 13.
 * Client and server are in this process, nothing is sent. The answers are those of Windows 11 26100: win-26100-q1440 run14 (sweep142
 * q1440.sspi_reneg.*, sspi_sizes.*) and run16 (sweep174 q1440.reneg.*, late.*, feed.*); what Titania adds is marked "ours". */
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <string.h>

static int fails;
#define CHECK(c, ...) do { if (!(c)) { fails++; printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); } } while (0)
#define NO_RENEGOTIATION ((SECURITY_STATUS)0x00090360)
typedef struct { CredHandle cred[2]; CtxtHandle ctx[2]; DWORD header, trailer; } Tls;   /* [0] the client, [1] the server */
static PCCERT_CONTEXT cert;
static DWORD mutual;   /* ASC_REQ_MUTUAL_AUTH: the server wants a certificate */

static PCCERT_CONTEXT make_cert(void)
{
    BYTE name[64]; DWORD n = sizeof name; HCRYPTPROV p; HCRYPTKEY k;
    if (!CertStrToNameA(X509_ASN_ENCODING, "CN=reneg1440", CERT_X500_NAME_STR, NULL, name, &n, NULL) ||
        !CryptAcquireContextW(&p, L"reneg1440", MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
        !CryptGenKey(p, AT_KEYEXCHANGE, 2048u << 16, &k)) return NULL;
    CRYPT_KEY_PROV_INFO kpi = { (LPWSTR)L"reneg1440", (LPWSTR)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    CERT_NAME_BLOB subject = { n, name };
    PCCERT_CONTEXT c = CertCreateSelfSignCertificate(p, &subject, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptDestroyKey(k); CryptReleaseContext(p, 0);
    return c;
}
/* InitializeSecurityContext or AcceptSecurityContext with n bytes; *extra: of these, what comes back as SECBUFFER_EXTRA */
static SECURITY_STATUS step(Tls *t, int server, void *in, DWORD n, BYTE *out, DWORD *len, DWORD *extra)
{
    SecBuffer i[2] = { { n, SECBUFFER_TOKEN, in }, { 0, SECBUFFER_EMPTY, NULL } }, o = { 0x8000, SECBUFFER_TOKEN, out };
    SecBufferDesc di = { SECBUFFER_VERSION, 2, i }, dn = { SECBUFFER_VERSION, 1, &o };
    CtxtHandle *c = &t->ctx[server]; const BOOL first = !c->dwLower && !c->dwUpper;
    ULONG at; TimeStamp ts;
    SECURITY_STATUS st = server
        ? AcceptSecurityContext(&t->cred[1], first ? NULL : c, &di, ASC_REQ_STREAM | mutual, 0, c, &dn, &at, &ts)
        : InitializeSecurityContextA(&t->cred[0], first ? NULL : c, (char *)"reneg1440.test", ISC_REQ_STREAM, 0, 0, first ? NULL : &di, 0, c, &dn, &at, &ts);
    *len = o.cbBuffer;
    if (extra) *extra = i[1].BufferType == SECBUFFER_EXTRA ? i[1].cbBuffer : 0;
    return st;
}
/* the flights of a handshake go to and fro, the first to `to`; both ends' last answers must be 0 */
static BOOL flights(int line, Tls *t, int to, BYTE *a, DWORD n)
{
    static BYTE b[0x8000];
    SECURITY_STATUS st[2] = { SEC_I_CONTINUE_NEEDED, SEC_I_CONTINUE_NEEDED };
    for (int i = 0; i < 8 && n && st[0] >= 0 && st[1] >= 0; i++, to = !to) {
        DWORD m = 0;
        st[to] = step(t, to, a, n, b, &m, NULL);
        memcpy(a, b, n = m);
    }
    if (st[0] || st[1]) { printf("FAIL line %d: handshake: client %#lx, server %#lx\n", line, st[0], st[1]); fails++; }
    return !st[0] && !st[1];
}
static BOOL connect_(Tls *t, int tls13, BOOL client_cert)
{
    static BYTE a[0x8000]; DWORD n; TimeStamp ts;
    SCHANNEL_CRED c = { SCHANNEL_CRED_VERSION }, s = { SCHANNEL_CRED_VERSION, 1, &cert };
    c.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
    if (client_cert) { c.cCreds = 1; c.paCred = &cert; }
    c.grbitEnabledProtocols = tls13 ? 0x2000 /* SP_PROT_TLS1_3_CLIENT */ : SP_PROT_TLS1_2_CLIENT;
    s.grbitEnabledProtocols = tls13 ? 0x1000 /* SP_PROT_TLS1_3_SERVER */ : SP_PROT_TLS1_2_SERVER;
    memset(t, 0, sizeof *t);
    CHECK(!AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_OUTBOUND, NULL, &c, NULL, NULL, &t->cred[0], &ts), "client credentials");
    CHECK(!AcquireCredentialsHandleA(NULL, (char *)UNISP_NAME_A, SECPKG_CRED_INBOUND, NULL, &s, NULL, NULL, &t->cred[1], &ts), "server credentials");
    SECURITY_STATUS st = step(t, 0, NULL, 0, a, &n, NULL);
    CHECK(st == SEC_I_CONTINUE_NEEDED, "ClientHello %#lx", st);
    /* (TLS 1.3: what the server sends after the client's last flight are tickets, for DecryptMessage) */
    if (tls13) {
        static BYTE b[0x8000]; DWORD m;
        st = step(t, 1, a, n, b, &m, NULL); if (st == SEC_I_CONTINUE_NEEDED) st = step(t, 0, b, m, a, &n, NULL);
        if (st == SEC_E_OK) st = step(t, 1, a, n, b, &m, NULL);
        CHECK(st == SEC_E_OK, "TLS 1.3 handshake %#lx", st);
        SecBuffer d[4] = { { m, SECBUFFER_DATA, b } }; SecBufferDesc dd = { SECBUFFER_VERSION, 4, d };
        while (st == SEC_E_OK && d[0].cbBuffer) {
            st = DecryptMessage(&t->ctx[0], &dd, 0, NULL);
            const SecBuffer rest = d[3];
            memset(d, 0, sizeof d);
            if (rest.BufferType == SECBUFFER_EXTRA) { d[0].cbBuffer = rest.cbBuffer; d[0].pvBuffer = rest.pvBuffer; }
            d[0].BufferType = SECBUFFER_DATA;
        }
    } else if (!flights(__LINE__, t, 1, a, n)) return FALSE;
    SecPkgContext_StreamSizes z = { 0 };
    st = QueryContextAttributesA(&t->ctx[0], SECPKG_ATTR_STREAM_SIZES, &z);
    CHECK(!st, "stream sizes %#lx", st);
    t->header = z.cbHeader; t->trailer = tls13 ? 17 : z.cbTrailer;
    CHECK(z.cbHeader == (tls13 ? 5 : 13), "header of %lu bytes", z.cbHeader);
    return !st;
}
static void drop(Tls *t) { for (int i = 0; i < 2; i++) { DeleteSecurityContext(&t->ctx[i]); FreeCredentialsHandle(&t->cred[i]); } }
/* a record with n bytes `fill`; its length, 0: refused */
static DWORD record(Tls *t, int from, BYTE *at, DWORD n, BYTE fill, SECURITY_STATUS *st)
{
    SecPkgContext_StreamSizes z;
    QueryContextAttributesA(&t->ctx[from], SECPKG_ATTR_STREAM_SIZES, &z);
    memset(at + z.cbHeader, fill, n);
    SecBuffer b[4] = { { z.cbHeader, SECBUFFER_STREAM_HEADER, at }, { n, SECBUFFER_DATA, at + z.cbHeader }, { z.cbTrailer, SECBUFFER_STREAM_TRAILER, at + z.cbHeader + n } };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    *st = EncryptMessage(&t->ctx[from], 0, &d, 0);
    return *st ? 0 : b[0].cbBuffer + n + b[2].cbBuffer;
}
static SECURITY_STATUS dec(Tls *t, int who, void *at, DWORD n, SecBuffer *b)
{
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    memset(b, 0, 4 * sizeof *b);
    b[0].cbBuffer = n; b[0].BufferType = SECBUFFER_DATA; b[0].pvBuffer = at;
    return DecryptMessage(&t->ctx[who], &d, 0, NULL);
}
static BOOL is(const SecBuffer *b, DWORD n, BYTE fill)
{
    if (b->BufferType != SECBUFFER_DATA || b->cbBuffer != n) return FALSE;
    for (DWORD i = 0; i < n; i++) if (((BYTE *)b->pvBuffer)[i] != fill) return FALSE;
    return TRUE;
}
/* a message of the size n arrives */
#define ARRIVES(t, from, n) arrives(__LINE__, t, from, n)
static void arrives(int line, Tls *t, int from, DWORD n)
{
    static BYTE rec[0x5000]; SecBuffer b[4]; SECURITY_STATUS st, ds = 0;
    const DWORD len = record(t, from, rec, n, (BYTE)line, &st);
    if (!st) ds = dec(t, !from, rec, len, b);
    if (st || ds || b[0].cbBuffer != t->header || !is(&b[1], n, (BYTE)line) || b[2].cbBuffer != t->trailer || b[3].BufferType != SECBUFFER_EMPTY) {
        printf("FAIL line %d: a message from the %s: EncryptMessage %#lx, DecryptMessage %#lx", line, from ? "server" : "client", st, ds);
        if (!st) printf(", %lu:%lu %lu:%lu %lu:%lu %lu:%lu", b[0].BufferType, b[0].cbBuffer, b[1].BufferType, b[1].cbBuffer, b[2].BufferType, b[2].cbBuffer, b[3].BufferType, b[3].cbBuffer);
        printf("\n"); fails++;
    }
}
static SECURITY_STATUS client_cert_at_server(Tls *t)
{
    PCCERT_CONTEXT c = NULL;
    SECURITY_STATUS st = QueryContextAttributesA(&t->ctx[1], SECPKG_ATTR_REMOTE_CERT_CONTEXT, &c);
    if (!st) { CHECK(CertCompareCertificate(X509_ASN_ENCODING, c->pCertInfo, cert->pCertInfo), "another certificate"); CertFreeCertificateContext(c); }
    return st;
}
/* whether a new connection of the client's credentials offers the session si */
static BOOL offered(Tls *t, const SecPkgContext_SessionInfo *si)
{
    static BYTE hello[0x8000]; DWORD n;
    Tls other = *t; memset(&other.ctx[0], 0, sizeof other.ctx[0]);
    step(&other, 0, NULL, 0, hello, &n, NULL);
    DeleteSecurityContext(&other.ctx[0]);
    return n > 76 && hello[43] == si->cbSessionId && !memcmp(hello + 44, si->rgbSessionId, si->cbSessionId);
}

/* q1440.reneg.TLS12.(no_)MUTUAL_AUTH.the_server_starts, and what programs do meanwhile */
static void renegotiate(BOOL want_cert, BOOL has_cert)
{
    static BYTE a[0x8000], hello[0x8000], data[0x5000]; DWORD n, m, extra; SecBuffer b[4]; Tls t; SECURITY_STATUS st;
    if (!connect_(&t, 0, has_cert)) return;
    CHECK(client_cert_at_server(&t) == SEC_E_NO_CREDENTIALS, "a certificate before it was asked for");
    mutual = want_cert ? ASC_REQ_MUTUAL_AUTH : 0;
    st = step(&t, 1, NULL, 0, a, &n, NULL);
    CHECK(st == SEC_E_OK && n == 33 && a[0] == 0x16, "the server's request %#lx, %lu bytes", st, n);
    m = record(&t, 1, a + n, 200, 's', &st);   /* the server goes on, in the same packet */
    CHECK(!st, "a message of the server behind its request %#lx", st);
    st = dec(&t, 0, a, n + m, b);
    CHECK(st == SEC_I_RENEGOTIATE && b[0].BufferType == SECBUFFER_STREAM_HEADER && b[0].cbBuffer == 13 && b[1].BufferType == SECBUFFER_DATA && !b[1].cbBuffer &&
          b[2].BufferType == SECBUFFER_STREAM_TRAILER && b[2].cbBuffer == 20 && b[3].BufferType == SECBUFFER_EXTRA && b[3].cbBuffer == m && b[3].pvBuffer == a + n,
          "the request at the client %#lx, %lu:%lu %lu:%lu %lu:%lu %lu:%lu", st, b[0].BufferType, b[0].cbBuffer, b[1].BufferType, b[1].cbBuffer, b[2].BufferType, b[2].cbBuffer, b[3].BufferType, b[3].cbBuffer);
    ARRIVES(&t, 0, 300);   /* recorded: messages before the answer still go out */
    st = dec(&t, 0, a + n, m, b);
    CHECK(!st && is(&b[1], 200, 's'), "the message behind the request %#lx", st);
    ARRIVES(&t, 0, 301);   /* also after that one */
    m = record(&t, 0, data, 1000, 'd', &st); m += record(&t, 0, data + m, 500, 'e', &st);
    st = step(&t, 1, data, m, hello, &n, &extra);   /* ours: data for AcceptSecurityContext comes back whole (Windows ends the connection) */
    CHECK(st == SEC_E_OK && !n && extra == m, "data for AcceptSecurityContext after the request %#lx, %lu bytes, %lu of %lu back", st, n, extra, m);
    st = dec(&t, 1, data, m, b);
    CHECK(!st && is(&b[1], 1000, 'd') && b[3].BufferType == SECBUFFER_EXTRA, "the first of these messages %#lx, %lu bytes", st, b[1].cbBuffer);
    if (b[3].BufferType == SECBUFFER_EXTRA) { st = dec(&t, 1, b[3].pvBuffer, b[3].cbBuffer, b); CHECK(!st && is(&b[1], 500, 'e'), "the second %#lx, %lu bytes", st, b[1].cbBuffer); }

    st = step(&t, 0, NULL, 0, hello, &n, NULL);
    CHECK(st == SEC_I_CONTINUE_NEEDED && n, "the client's answer %#lx, %lu bytes", st, n);
    m = record(&t, 1, a, 400, 'f', &st);   /* the server has not seen the answer: its messages can still be read */
    CHECK(!st, "a message of the server before the answer arrives %#lx", st);
    st = dec(&t, 0, a, m, b);
    CHECK(!st && is(&b[1], 400, 'f'), "it at the client %#lx", st);
    st = dec(&t, 1, hello, n, b);
    CHECK(st == SEC_I_RENEGOTIATE && b[0].cbBuffer == 13 && !b[1].cbBuffer && b[2].cbBuffer == n - 13 && b[3].BufferType == SECBUFFER_EXTRA && b[3].cbBuffer == n,
          "the answer at the server %#lx, %lu:%lu %lu:%lu %lu:%lu %lu:%lu", st, b[0].BufferType, b[0].cbBuffer, b[1].BufferType, b[1].cbBuffer, b[2].BufferType, b[2].cbBuffer, b[3].BufferType, b[3].cbBuffer);
    if (st == SEC_I_RENEGOTIATE && b[3].BufferType == SECBUFFER_EXTRA && flights(__LINE__, &t, 1, memmove(a, b[3].pvBuffer, n), n)) {
        SecPkgContext_SessionInfo si = { 0 };
        st = client_cert_at_server(&t);
        CHECK(st == (want_cert && has_cert ? SEC_E_OK : SEC_E_NO_CREDENTIALS), "the client's certificate at the server %#lx", st);
        QueryContextAttributesA(&t.ctx[0], SECPKG_ATTR_SESSION_INFO, &si);
        if (want_cert) CHECK(si.cbSessionId == 32 && !(si.dwFlags & SSL_SESSION_RECONNECT), "only a whole handshake asks for a certificate: %lu bytes, flags %#lx", si.cbSessionId, si.dwFlags);
        if (want_cert && !has_cert) CHECK(!offered(&t, &si), "ours: a session is used again before the program accepted its certificate");
        ARRIVES(&t, 0, 500); ARRIVES(&t, 1, 16384); ARRIVES(&t, 0, 1);
        if (want_cert && !has_cert) CHECK(offered(&t, &si), "ours: an accepted session is not used again");
        /* and once more */
        mutual = 0;
        st = step(&t, 1, NULL, 0, a, &n, NULL);
        CHECK(st == SEC_E_OK && n == 33 && dec(&t, 0, a, n, b) == SEC_I_RENEGOTIATE && step(&t, 0, NULL, 0, a, &n, NULL) == SEC_I_CONTINUE_NEEDED, "a second request %#lx, %lu bytes", st, n);
        if (flights(__LINE__, &t, 1, a, n)) { ARRIVES(&t, 0, 7); ARRIVES(&t, 1, 7); }   /* (here the program gives the answer to AcceptSecurityContext at once) */
    }
    mutual = 0;
    drop(&t);
}

static void damaged_request(void)
{
    static BYTE a[0x8000]; DWORD n; SecBuffer b[4]; Tls t; SECURITY_STATUS st;
    if (!connect_(&t, 0, FALSE)) return;
    step(&t, 1, NULL, 0, a, &n, NULL);
    CHECK(n == 33, "the request has %lu bytes", n);
    a[20] ^= 1;
    st = dec(&t, 0, a, n, b);
    CHECK(st == SEC_E_DECRYPT_FAILURE, "a damaged request %#lx", st);
    drop(&t);
}
static void data_for_accept(int tls13)
{
    static BYTE a[0x8000], out[0x8000]; DWORD m, n, extra; SecBuffer b[4]; Tls t; SECURITY_STATUS st;
    if (!connect_(&t, tls13, FALSE)) return;
    m = record(&t, 0, a, 1000, 'x', &st); m += record(&t, 0, a + m, 1000, 'y', &st);
    st = step(&t, 1, a, m, out, &n, &extra);
    CHECK(st == SEC_E_OK && !n && extra == m, "TLS 1.%d: data for AcceptSecurityContext %#lx, %lu bytes, %lu of %lu back", 2 + tls13, st, n, extra, m);
    st = dec(&t, 1, a, m, b);
    CHECK(!st && is(&b[1], 1000, 'x') && b[3].BufferType == SECBUFFER_EXTRA, "TLS 1.%d: the first message %#lx, %lu bytes", 2 + tls13, st, b[1].cbBuffer);
    if (b[3].BufferType == SECBUFFER_EXTRA) { st = dec(&t, 1, b[3].pvBuffer, b[3].cbBuffer, b); CHECK(!st && is(&b[1], 1000, 'y'), "TLS 1.%d: the second %#lx, %lu bytes", 2 + tls13, st, b[1].cbBuffer); }
    if (tls13) {
        st = step(&t, 1, NULL, 0, out, &n, NULL);
        CHECK(st == NO_RENEGOTIATION && !n, "a request in TLS 1.3 %#lx, %lu bytes", st, n);
    }
    ARRIVES(&t, 0, 20); ARRIVES(&t, 1, 20);
    /* a header that is not whole: 10 of 13 bytes are missing when 3 are there (recorded for TLS 1.2; TLS 1.3: ours) */
    record(&t, 0, a, 50, 'h', &st);
    for (DWORD have = 1; have < 5; have++) {
        st = dec(&t, 1, a, have, b);
        CHECK(st == SEC_E_INCOMPLETE_MESSAGE && b[1].BufferType == SECBUFFER_MISSING && b[1].cbBuffer == t.header - have, "TLS 1.%d: %lu bytes: %#lx, %lu:%lu", 2 + tls13, have, st, b[1].BufferType, b[1].cbBuffer);
    }
    st = dec(&t, 1, a, 10, b);
    CHECK(st == SEC_E_INCOMPLETE_MESSAGE && b[1].cbBuffer == t.header + 50 + t.trailer - 10, "TLS 1.%d: 10 bytes: %#lx, %lu:%lu", 2 + tls13, st, b[1].BufferType, b[1].cbBuffer);
    drop(&t);
}
/* q1440.late.*: the end, by either side. asked: the server's request for a new handshake came just before */
static void end(int tls13, int who, BOOL asked)
{
    static BYTE a[0x8000]; DWORD n, type = SCHANNEL_SHUTDOWN; SecBuffer b[4], tk = { sizeof type, SECBUFFER_TOKEN, &type }; SecBufferDesc td = { SECBUFFER_VERSION, 1, &tk };
    Tls t; SECURITY_STATUS st;
    if (!connect_(&t, tls13, FALSE)) return;
    if (asked) {
        st = step(&t, 1, NULL, 0, a, &n, NULL);
        CHECK(!st && n == 33 && dec(&t, 0, a, n, b) == SEC_I_RENEGOTIATE, "the request before the end %#lx, %lu bytes", st, n);
    }
    CHECK(ApplyControlToken(&t.ctx[who], &td) == SEC_E_OK, "shutdown");
    st = step(&t, who, NULL, 0, a, &n, NULL);
    CHECK(st == SEC_E_OK && (tls13 ? n == 24 && a[0] == 0x17 : n == 31 && a[0] == 0x15), "TLS 1.%d: the %s's close_notify %#lx, %lu bytes, %02x", 2 + tls13, who ? "server" : "client", st, n, a[0]);
    if (n) { st = dec(&t, !who, a, n, b); CHECK(st == SEC_I_CONTEXT_EXPIRED, "TLS 1.%d: it at the other side %#lx", 2 + tls13, st); }
    st = step(&t, who, NULL, 0, a, &n, NULL);
    if (tls13) CHECK(st == SEC_E_OK && !n, "ours: TLS 1.3, nothing after the %s's close_notify: %#lx, %lu bytes", who ? "server" : "client", st, n);
    else {   /* feed.*.after_its_own_close_notify.nothing */
        CHECK(st == SEC_E_INCOMPLETE_MESSAGE, "nothing comes after the %s's close_notify: %#lx, %lu bytes", who ? "server" : "client", st, n);
    }
    drop(&t);
}
int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    cert = make_cert();
    CHECK(cert != NULL, "a certificate");
    if (!cert) return 1;
    renegotiate(FALSE, FALSE);
    renegotiate(TRUE, TRUE);
    renegotiate(TRUE, FALSE);
    damaged_request();
    for (int v = 0; v < 2; v++) { data_for_accept(v); end(v, 0, FALSE); end(v, 1, FALSE); }
    end(0, 0, TRUE);
    if (fails) { printf("%d failed\n", fails); return 1; }
    printf("SCHANNEL RENEGOTIATE OK\n");
    return 0;
}
