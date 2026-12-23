/* Wave 1440 (CT-4): secur32 worked on the program's message buffers while it held the lock of the context, where an access
 * violation ends the whole process. Here another thread keeps taking the buffer away (as a free would) during the calls: they
 * may fail with SEC_E_INVALID_TOKEN (EncryptMessage and DecryptMessage of TLS raise, as on Windows 11 26100: sweep142
 * q1440.sspi_msg_tls12.EncryptMessage.data.noaccess, .DecryptMessage.data.noaccess), the process and later messages go on.
 * usage: test_schannel_fault_1440.exe [seal | open | ntlm-sign | ntlm-verify | ntlm-seal | ntlm-open | handshake | static | bench] */
#define SECURITY_WIN32
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <stdio.h>
#include <string.h>
#include "raises.h"

static int g_fail;
#define CHECK(c, ...) do { if (!(c)) { printf("FAIL line %d: ", __LINE__); printf(__VA_ARGS__); printf("\n"); fflush(stdout); g_fail++; } } while (0)
#define PIECE 16384u

typedef struct { CredHandle cc, sc; CtxtHandle c, s; } pair;
static PCCERT_CONTEXT g_cert;
static BYTE *g_page;   /* 8 pages that another thread makes inaccessible and accessible again */
static volatile LONG g_stop;

static DWORD WINAPI flipper(void *p)
{
    DWORD old;
    (void)p;
    while (!g_stop) {
        VirtualProtect(g_page, 8 * 4096, PAGE_NOACCESS, &old);
        VirtualProtect(g_page, 8 * 4096, PAGE_READWRITE, &old);
        for (volatile int i = 0; i < 300; i++) { }
    }
    return 0;
}

static PCCERT_CONTEXT make_cert(void)
{
    BYTE name[128];
    DWORD len = sizeof name;
    HCRYPTPROV prov = 0;
    HCRYPTKEY key = 0;
    WCHAR cont[64];
    swprintf(cont, 64, L"t1440_%lu", GetCurrentProcessId());
    if (!CertStrToNameW(X509_ASN_ENCODING, L"CN=t1440.local", CERT_X500_NAME_STR, NULL, name, &len, NULL) ||
        !CryptAcquireContextW(&prov, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET) ||
        !CryptGenKey(prov, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &key)) return NULL;
    CryptDestroyKey(key);
    CERT_NAME_BLOB subj = { len, name };
    CRYPT_KEY_PROV_INFO kpi = { cont, (WCHAR *)MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, 0, 0, NULL, AT_KEYEXCHANGE };
    PCCERT_CONTEXT cc = CertCreateSelfSignCertificate(prov, &subj, 0, &kpi, NULL, NULL, NULL, NULL);
    CryptReleaseContext(prov, 0);
    return cc;
}

/* client and server in this process; first: the program's memory for the first message the server gets (or NULL) */
static BOOL connect_pair(pair *p, BOOL tls, BYTE *first)
{
    BYTE a[16384], b[16384];
    ULONG al = 0, bl = 0, attr;
    TimeStamp ttl;
    BOOL have_c = FALSE, have_s = FALSE;
    SECURITY_STATUS cs, ss;
    if (tls) {
        SCHANNEL_CRED c = { .dwVersion = SCHANNEL_CRED_VERSION, .grbitEnabledProtocols = SP_PROT_TLS1_2_CLIENT,
                            .dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS };
        SCHANNEL_CRED s = { .dwVersion = SCHANNEL_CRED_VERSION, .grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER, .cCreds = 1, .paCred = &g_cert };
        cs = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &c, NULL, NULL, &p->cc, &ttl);
        ss = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &s, NULL, NULL, &p->sc, &ttl);
    } else {
        SEC_WINNT_AUTH_IDENTITY_W id = { (USHORT *)L"testuser", 8, (USHORT *)L"WORKGROUP", 9, (USHORT *)L"testpass", 8, SEC_WINNT_AUTH_IDENTITY_UNICODE };
        cs = AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, &id, NULL, NULL, &p->cc, &ttl);
        ss = AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &p->sc, &ttl);
    }
    CHECK(cs == SEC_E_OK && ss == SEC_E_OK, "credentials %#lx %#lx", (unsigned long)cs, (unsigned long)ss);
    cs = ss = SEC_I_CONTINUE_NEEDED;
    for (int step = 0; step < 12 && (cs == SEC_I_CONTINUE_NEEDED || ss == SEC_I_CONTINUE_NEEDED); step++) {
        if (cs == SEC_I_CONTINUE_NEEDED) {
            SecBuffer in[2] = { { bl, SECBUFFER_TOKEN, b }, { 0, SECBUFFER_EMPTY, NULL } }, out = { sizeof a, SECBUFFER_TOKEN, a };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            cs = InitializeSecurityContextW(&p->cc, have_c ? &p->c : NULL, (WCHAR *)L"t1440.local",
                                            ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_REPLAY_DETECT | ISC_REQ_SEQUENCE_DETECT | (tls ? ISC_REQ_STREAM : 0),
                                            0, SECURITY_NATIVE_DREP, have_c ? &di : NULL, 0, &p->c, &dn, &attr, &ttl);
            if (FAILED(cs)) break;
            have_c = TRUE;
            al = out.cbBuffer;
        }
        if (ss == SEC_I_CONTINUE_NEEDED) {
            if (first && !have_s) memcpy(first, a, al);
            SecBuffer in[2] = { { al, SECBUFFER_TOKEN, first && !have_s ? first : a }, { 0, SECBUFFER_EMPTY, NULL } }, out = { sizeof b, SECBUFFER_TOKEN, b };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            ss = AcceptSecurityContext(&p->sc, have_s ? &p->s : NULL, &di,
                                       ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_REPLAY_DETECT | ASC_REQ_SEQUENCE_DETECT | (tls ? ASC_REQ_STREAM : 0),
                                       SECURITY_NATIVE_DREP, &p->s, &dn, &attr, &ttl);
            if (FAILED(ss)) break;
            have_s = TRUE;
            bl = out.cbBuffer;
        }
    }
    CHECK(cs == SEC_E_OK && ss == SEC_E_OK, "%s handshake %#lx %#lx", tls ? "TLS" : "NTLM", (unsigned long)cs, (unsigned long)ss);
    return cs == SEC_E_OK && ss == SEC_E_OK;
}
static void drop_pair(pair *p)
{
    DeleteSecurityContext(&p->c); DeleteSecurityContext(&p->s);
    FreeCredentialsHandle(&p->cc); FreeCredentialsHandle(&p->sc);
}

/* TLS: data in place; the record goes to head[], data, tail[] */
static SECURITY_STATUS tls_seal(CtxtHandle *h, BYTE *head, BYTE *data, ULONG n, BYTE *tail, ULONG *total)
{
    SecPkgContext_StreamSizes sz;
    QueryContextAttributesW(h, SECPKG_ATTR_STREAM_SIZES, &sz);
    SecBuffer b[4] = { { sz.cbHeader, SECBUFFER_STREAM_HEADER, head }, { n, SECBUFFER_DATA, data }, { sz.cbTrailer, SECBUFFER_STREAM_TRAILER, tail },
                       { 0, SECBUFFER_EMPTY, NULL } };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    SECURITY_STATUS st = EncryptMessage(h, 0, &d, 0);
    *total = b[0].cbBuffer + n + b[2].cbBuffer;
    return st;
}
static SECURITY_STATUS tls_open(CtxtHandle *h, BYTE *rec, ULONG n, BYTE **plain, ULONG *len)
{
    SecBuffer b[4] = { { n, SECBUFFER_DATA, rec } };
    SecBufferDesc d = { SECBUFFER_VERSION, 4, b };
    SECURITY_STATUS st = DecryptMessage(h, &d, 0, NULL);
    *plain = NULL;
    for (int i = 0; i < 4 && st == SEC_E_OK; i++) if (b[i].BufferType == SECBUFFER_DATA) { *plain = b[i].pvBuffer; *len = b[i].cbBuffer; }
    return st;
}
static void tls_round_trip(pair *p, const char *when)
{
    static BYTE rec[PIECE + 512];
    BYTE head[64], tail[256], *plain;
    ULONG total, n = 0;
    memset(rec + 64, 0x5a, PIECE);
    SECURITY_STATUS st = tls_seal(&p->c, head, rec + 64, PIECE, tail, &total);
    SecPkgContext_StreamSizes sz;
    QueryContextAttributesW(&p->c, SECPKG_ATTR_STREAM_SIZES, &sz);
    memcpy(rec + 64 - sz.cbHeader, head, sz.cbHeader);
    memcpy(rec + 64 + PIECE, tail, total - PIECE - sz.cbHeader);
    SECURITY_STATUS s2 = tls_open(&p->s, rec + 64 - sz.cbHeader, total, &plain, &n);
    CHECK(st == SEC_E_OK && s2 == SEC_E_OK && plain && n == PIECE && plain[0] == 0x5a && plain[PIECE - 1] == 0x5a && !memcmp(plain, plain + 1, PIECE - 1),
          "%s: a record %#lx %#lx, %lu bytes", when, (unsigned long)st, (unsigned long)s2, n);
}

enum { SEAL, OPEN, NSIGN, NVERIFY, NSEAL, NOPEN, HANDSHAKE, STATIC, KINDS };
static const char *const names[] = { "seal", "open", "ntlm-sign", "ntlm-verify", "ntlm-seal", "ntlm-open", "handshake", "static" };

static void run(int kind)
{
    pair p;
    BYTE head[64], tail[256] = { 0 }, tok[64] = { 1 }, *plain;
    ULONG n;
    BOOL tls = kind == SEAL || kind == OPEN || kind >= HANDSHAKE;
    if (!connect_pair(&p, tls, NULL)) return;
    if (kind == STATIC) {   /* a buffer that is not there at all: refused, and the connection goes on */
        DWORD old;
        VirtualProtect(g_page, 8 * 4096, PAGE_NOACCESS, &old);
        int a = RAISES_AV(tls_seal(&p.c, head, g_page, PIECE, tail, &n)), b = RAISES_AV(tls_open(&p.s, g_page, PIECE, &plain, &n));
        VirtualProtect(g_page, 8 * 4096, PAGE_READWRITE, &old);
        CHECK(a && b, "inaccessible buffers raise %d %d", a, b);
        tls_round_trip(&p, "after inaccessible buffers");
        drop_pair(&p);
        return;
    }
    memset(g_page, 0x33, 8 * 4096);
    memcpy(g_page, "\x17\x03\x03\x40\x00", 5);   /* "open": a whole record that is not the peer's */
    BYTE hello[4096];
    ULONG hello_len = 0;
    if (kind == HANDSHAKE) {
        SecBuffer out = { sizeof hello, SECBUFFER_TOKEN, hello };
        SecBufferDesc dn = { SECBUFFER_VERSION, 1, &out };
        CtxtHandle c;
        ULONG attr;
        TimeStamp ttl;
        InitializeSecurityContextW(&p.cc, NULL, (WCHAR *)L"t1440.local", ISC_REQ_STREAM, 0, 0, NULL, 0, &c, &dn, &attr, &ttl);
        DeleteSecurityContext(&c);
        hello_len = out.cbBuffer;
        g_page[0] = 0x16;
    }
    g_stop = 0;
    HANDLE t = CreateThread(NULL, 0, flipper, NULL, 0, NULL);
    ULONGLONG end = GetTickCount64() + 300;
    ULONG calls = 0, ok = 0, refused = 0;
    const SECURITY_STATUS gone = kind == SEAL || kind == OPEN ? (SECURITY_STATUS)EXCEPTION_ACCESS_VIOLATION : SEC_E_INVALID_TOKEN;
    SECURITY_STATUS st = SEC_E_OK, other = SEC_E_OK;
    for (; GetTickCount64() < end; calls++) {
        SecBuffer b[2] = { { kind == NSEAL || kind == NOPEN || kind == NVERIFY ? 16 : sizeof tok, SECBUFFER_TOKEN, tok }, { PIECE, SECBUFFER_DATA, g_page } };
        SecBufferDesc d = { SECBUFFER_VERSION, 2, b };
        ULONG q;
        switch (kind) {
        case SEAL: if (RAISES_AV(st = tls_seal(&p.c, head, g_page, PIECE, tail, &n))) st = gone; break;
        case OPEN: if (RAISES_AV(st = tls_open(&p.s, g_page, PIECE + 5, &plain, &n))) st = gone; break;
        case NSIGN: st = MakeSignature(&p.c, 0, &d, 0); break;
        case NVERIFY: st = VerifySignature(&p.s, &d, 0, &q); break;
        case NSEAL: st = EncryptMessage(&p.c, 0, &d, 0); break;
        case NOPEN: st = DecryptMessage(&p.s, &d, 0, &q); break;
        default: {
            /* in turns: a whole record from the page that is no handshake, and a good one whose answer goes to the page */
            BOOL bad = calls & 1;
            SecBuffer in[2] = { { bad ? PIECE + 5 : hello_len, SECBUFFER_TOKEN, bad ? g_page : hello }, { 0, SECBUFFER_EMPTY, NULL } };
            SecBuffer out = { 8192, SECBUFFER_TOKEN, g_page + 5 * 4096 };
            SecBufferDesc di = { SECBUFFER_VERSION, 2, in }, dn = { SECBUFFER_VERSION, 1, &out };
            CtxtHandle s;
            ULONG attr;
            TimeStamp ttl;
            st = AcceptSecurityContext(&p.sc, NULL, &di, ASC_REQ_STREAM, 0, &s, &dn, &attr, &ttl);
            if (st == SEC_I_CONTINUE_NEEDED) { DeleteSecurityContext(&s); st = SEC_E_OK; }
            else if (bad && st != SEC_E_INVALID_TOKEN) { CHECK(FAILED(st), "a record that is no handshake %#lx", (unsigned long)st); continue; }
        }
        }
        if (st == SEC_E_OK) ok++;
        else if (st == gone) refused++;
        else other = st;
    }
    g_stop = 1;
    WaitForSingleObject(t, INFINITE);
    CloseHandle(t);
    printf("%s: %lu calls, %lu done, %lu refused\n", names[kind], calls, ok, refused);
    BOOL opens = kind == OPEN || kind == NVERIFY || kind == NOPEN;   /* (nothing valid to open) */
    CHECK(opens ? ok == 0 && (other == SEC_E_OK || other == SEC_E_DECRYPT_FAILURE || other == SEC_E_MESSAGE_ALTERED) : ok > 0 && other == SEC_E_OK,
          "%s: %lu of %lu calls done, other result %#lx", names[kind], ok, calls, (unsigned long)other);
    CHECK(refused > 0, "%s: no call met the missing buffer", names[kind]);
    drop_pair(&p);
    if (tls && connect_pair(&p, TRUE, NULL)) { tls_round_trip(&p, names[kind]); drop_pair(&p); }
}

static pair g_bench;
static BYTE g_rec[2][PIECE + 512];
static DWORD WINAPI bench_seal(void *arg)
{
    BYTE head[64], tail[256];
    ULONG n;
    ULONGLONG end = GetTickCount64() + 400;
    CtxtHandle *h = arg ? &g_bench.s : &g_bench.c;
    int count = 0;
    while (GetTickCount64() < end) for (int i = 0; i < 64; i++, count++) tls_seal(h, head, g_rec[arg != NULL], PIECE, tail, &n);
    return count;
}
static DWORD WINAPI bench_both(void *arg)   /* seals on one side, opens on the other */
{
    static BYTE rec[2][PIECE + 512];
    BYTE *r = rec[arg != NULL], tail[256], *plain;
    ULONG n, m;
    SecPkgContext_StreamSizes sz;
    CtxtHandle *h = arg ? &g_bench.s : &g_bench.c, *o = arg ? &g_bench.c : &g_bench.s;
    QueryContextAttributesW(h, SECPKG_ATTR_STREAM_SIZES, &sz);
    ULONGLONG end = GetTickCount64() + 400;
    int count = 0;
    while (GetTickCount64() < end) for (int i = 0; i < 32; i++, count++) {
        if (tls_seal(h, r, r + sz.cbHeader, PIECE, tail, &n) != SEC_E_OK) return 0;
        memcpy(r + sz.cbHeader + PIECE, tail, n - PIECE - sz.cbHeader);
        if (tls_open(o, r, n, &plain, &m) != SEC_E_OK) return 0;
    }
    return count;
}

int main(int argc, char **argv)
{
    g_cert = make_cert();
    CHECK(g_cert != NULL, "certificate, error %#lx", GetLastError());
    g_page = VirtualAlloc(NULL, 8 * 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (argc > 1 && !strcmp(argv[1], "bench")) {
        const double mb = PIECE / 1e6 / .4;
        if (!connect_pair(&g_bench, TRUE, NULL)) return 1;
        DWORD seal = bench_seal(NULL), one, x = 0, y;
        drop_pair(&g_bench);
        connect_pair(&g_bench, TRUE, NULL);
        one = bench_both(NULL);
        HANDLE t = CreateThread(NULL, 0, bench_both, (void *)1, 0, NULL);
        y = bench_both(NULL);
        WaitForSingleObject(t, INFINITE);
        GetExitCodeThread(t, &x);
        printf("encrypt %.0f MB/s, encrypt+decrypt one direction %.0f MB/s, both directions %.0f MB/s\n", seal * mb, one * mb, (x + y) * mb);
        return 0;
    }
    for (int k = 0; k < KINDS; k++) if (argc < 2 || !strcmp(argv[1], names[k])) run(k);
    if (!g_fail) printf("test_schannel_fault_1440: all OK\n");
    fflush(stdout);
    return g_fail != 0;
}
