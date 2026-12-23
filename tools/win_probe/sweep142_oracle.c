/*
 * sweep142_oracle.c - suite "q1440sspi": SSPI and certificate calls with bad pointers (question 140).
 *   msg         EncryptMessage and DecryptMessage, TLS 1.2 and TLS 1.3, one bad pointer at a time; does the connection go on
 *   sizes       SECPKG_ATTR_STREAM_SIZES, EncryptMessage with 0, 16384 and 16385 bytes, a record of version 0302
 *   schannel, ntlm, negotiate   every pointer argument of the other calls bad in turn
 *   exact       calls with the arguments of wave_1356 and wave_1363
 *   small       ProcessPrng, CertCompareIntegerBlob, CertCompareCertificateName, CertComparePublicKeyInfo
 *   reneg       AcceptSecurityContext as the server's renegotiation request; EncryptMessage before the answer
 * Pointer kinds: null, 1000, FFF4, noaccess (a PAGE_NOACCESS page), decommitted (still reserved, so nothing else gets the address), readonly (a good object in a PAGE_READONLY page).
 * Every call runs in a thread with a limit of 2 s ("does_not_return"). Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <wincrypt.h>
#include <ncrypt.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <schannel.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "ncrypt.lib")
#pragma comment(lib, "secur32.lib")
#endif

/* ==== bad pointers ==== */
enum { P_NULL, P_1000, P_FFF4, P_NOACCESS, P_DECOMMITTED, P_READONLY, KINDS };
static const char *const pn[] = { "null", "1000", "FFF4", "noaccess", "decommitted", "readonly" };
static void *bad(int k, const void *good, size_t n)
{
    static BYTE *na, *fr;
    DWORD old;
    BYTE *p;
    if (!na) { na = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_NOACCESS); fr = VirtualAlloc(NULL, 0x100000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); VirtualFree(fr, 0x100000, MEM_DECOMMIT); }
    switch (k) {
    case P_NULL: return NULL;
    case P_1000: return (void *)(ULONG_PTR)0x1000;
    case P_FFF4: return (void *)(ULONG_PTR)0xFFF4;
    case P_NOACCESS: return na + 0x100;
    case P_DECOMMITTED: return fr + 0x100;
    }
    p = VirtualAlloc(NULL, 0x11000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    if (good) memcpy(p, good, n);
    VirtualProtect(p, 0x11000, PAGE_READONLY, &old);
    return p;
}

/* ==== a call in a thread with a limit ==== */
static LONG (*g_do)(void);
static DWORD WINAPI caller(void *p) { (void)p; CALL((LONG)g_do()); return 0; }
static int limited(LONG (*f)(void))     /* 0: it did not return */
{
    HANDLE t;
    DWORD w;
    g_do = f;
    t = CreateThread(NULL, 0, caller, NULL, 0, NULL);
    w = WaitForSingleObject(t, 2000);
    CloseHandle(t);
    return w == 0;
}
static void hung(const char *what) { line(g_key, "HANG", "-", "-", what); NEXT_PROCESS(); }

/* ==== credentials and connections ==== */
typedef struct { DWORD cAlpn; void *alpn; DWORD disabled, ncrypto; void *crypto; DWORD flags; } TlsPar;       /* TLS_PARAMETERS */
typedef struct { DWORD ver, fmt, n; PCCERT_CONTEXT *cert; HCERTSTORE root; DWORD nm; void **m; DWORD life, flags, npar; TlsPar *par; } SchCred5;    /* SCH_CREDENTIALS */
static PCCERT_CONTEXT g_cert;
static NCRYPT_KEY_HANDLE g_nk;
static void own_cert(void)
{
    static WCHAR cont[60];
    CRYPT_KEY_PROV_INFO kpi;
    BYTE nm[128];
    CERT_NAME_BLOB sub;
    NCRYPT_PROV_HANDLE pr;
    DWORD bits = 2048;
    sub.cbData = sizeof nm; sub.pbData = nm;
    CertStrToNameW(X509_ASN_ENCODING, L"CN=q1440.test", CERT_X500_NAME_STR, NULL, nm, &sub.cbData, NULL);
    _snwprintf(cont, 60, L"q1440k_%lu", GetCurrentProcessId());
    NCryptOpenStorageProvider(&pr, L"Microsoft Software Key Storage Provider", 0);
    if (NCryptCreatePersistedKey(pr, &g_nk, L"RSA", cont, 0, 0x80 /* overwrite */)) return;
    NCryptSetProperty(g_nk, L"Length", (BYTE *)&bits, 4, 0);
    if (NCryptFinalizeKey(g_nk, 0)) return;
    memset(&kpi, 0, sizeof kpi); kpi.pwszContainerName = cont; kpi.pwszProvName = (WCHAR *)L"Microsoft Software Key Storage Provider";
    g_cert = CertCreateSelfSignCertificate(g_nk, &sub, 0, &kpi, NULL, NULL, NULL, NULL);
}
static void own_cert_done(void) { if (g_nk) NCryptDeleteKey(g_nk, 0); g_nk = 0; }

enum { TLS12, TLS13, DTLS12, NTLM, NEGO };
typedef struct { CredHandle cc, sc; CtxtHandle c, s; LONG cs, ss; int hc, hs, pkg; ULONG ca, sa; SecPkgContext_StreamSizes z; SecPkgContext_Sizes sz; } Conn;
static const WCHAR *const pkgname[] = { UNISP_NAME_W, UNISP_NAME_W, UNISP_NAME_W, L"NTLM", L"Negotiate" };
static const WCHAR g_target[] = L"q1440.test";
static LONG credentials(Conn *t, int pkg)
{
    static const DWORD con[] = { SP_PROT_TLS1_2_CLIENT, 0x2000, 0x80000 }, son[] = { SP_PROT_TLS1_2_SERVER, 0x1000, 0x40000 };
    LONG r;
    memset(t, 0, sizeof *t);
    t->pkg = pkg;
    if (pkg >= NTLM) {
        r = AcquireCredentialsHandleW(NULL, (WCHAR *)pkgname[pkg], SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &t->cc, NULL);
        return r ? r : AcquireCredentialsHandleW(NULL, (WCHAR *)pkgname[pkg], SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &t->sc, NULL);
    }
    if (pkg == TLS13) {
        SchCred5 a;
        TlsPar p;
        memset(&a, 0, sizeof a); memset(&p, 0, sizeof p);
        a.ver = 5; a.flags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS; a.npar = 1; a.par = &p; p.disabled = ~con[pkg];
        r = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &a, NULL, NULL, &t->cc, NULL);
        a.flags = 0; a.n = 1; a.cert = &g_cert; p.disabled = ~son[pkg];
        return r ? r : AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &a, NULL, NULL, &t->sc, NULL);
    } else {
        SCHANNEL_CRED a;
        memset(&a, 0, sizeof a); a.dwVersion = SCHANNEL_CRED_VERSION; a.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS; a.grbitEnabledProtocols = con[pkg];
        r = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &a, NULL, NULL, &t->cc, NULL);
        a.dwFlags = 0; a.cCreds = 1; a.paCred = &g_cert; a.grbitEnabledProtocols = son[pkg];
        return r ? r : AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &a, NULL, NULL, &t->sc, NULL);
    }
}
#define TOK 0x10000
static BYTE g_ct[TOK], g_st[TOK]; static DWORD g_cn, g_sn;      /* the last tokens of client and server */
static ULONG isc_flags(int pkg) { return pkg == DTLS12 ? ISC_REQ_DATAGRAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION : pkg < NTLM ? ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION : ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY | ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT; }
static ULONG asc_flags(int pkg) { return pkg == DTLS12 ? ASC_REQ_DATAGRAM | ASC_REQ_CONFIDENTIALITY : pkg < NTLM ? ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY : ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY | ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT; }
static void step_client(Conn *t)
{
    SecBuffer in[2], out;
    SecBufferDesc id = { SECBUFFER_VERSION, 2, in }, od = { SECBUFFER_VERSION, 1, &out };
    memset(in, 0, sizeof in);
    in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = g_sn; in[0].pvBuffer = g_st;
    out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = TOK - g_cn; out.pvBuffer = g_ct + g_cn;
    t->cs = InitializeSecurityContextW(&t->cc, t->hc ? &t->c : NULL, (WCHAR *)g_target, isc_flags(t->pkg), 0, SECURITY_NATIVE_DREP, g_sn ? &id : NULL, 0, &t->c, &od, &t->ca, NULL);
    t->hc = 1; g_sn = 0; g_cn += out.cbBuffer;
}
static void step_server(Conn *t)
{
    static BYTE addr[16] = { 2, 0, 1, 1, 127, 0, 0, 1 };
    SecBuffer in[3], out;
    SecBufferDesc id = { SECBUFFER_VERSION, 2, in }, od = { SECBUFFER_VERSION, 1, &out };
    memset(in, 0, sizeof in);
    in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = g_cn; in[0].pvBuffer = g_ct;
    if (t->pkg == DTLS12) { in[1].BufferType = SECBUFFER_EXTRA; in[1].cbBuffer = sizeof addr; in[1].pvBuffer = addr; }
    out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = TOK - g_sn; out.pvBuffer = g_st + g_sn;
    t->ss = AcceptSecurityContext(&t->sc, t->hs ? &t->s : NULL, &id, asc_flags(t->pkg), SECURITY_NATIVE_DREP, &t->s, &od, &t->sa, NULL);
    t->hs = 1; g_cn = 0; g_sn += out.cbBuffer;
}
static int connected(Conn *t, int pkg)
{
    int i;
    LONG r = credentials(t, pkg);
    if (r) { t->cs = r; return 0; }
    g_cn = g_sn = 0;
    t->cs = t->ss = SEC_I_CONTINUE_NEEDED;
    for (i = 0; i < 16 && (t->cs || t->ss) && t->cs >= 0 && t->ss >= 0; i++) {
        if (t->cs) { step_client(t); if (t->cs == SEC_I_COMPLETE_NEEDED || t->cs == SEC_I_COMPLETE_AND_CONTINUE) t->cs = SEC_E_INTERNAL_ERROR; while (t->cs == 0x00090364 && i++ < 16) step_client(t); }
        if (g_cn && t->ss && t->cs >= 0) { step_server(t); while (t->ss == 0x00090364 && i++ < 16) { g_cn = 0; step_server(t); } }
    }
    if (t->cs || t->ss) return 0;
    if (pkg < NTLM) return QueryContextAttributesW(&t->c, SECPKG_ATTR_STREAM_SIZES, &t->z) == 0;
    return QueryContextAttributesW(&t->c, SECPKG_ATTR_SIZES, &t->sz) == 0;
}
static void gone(Conn *t) { if (t->hc) DeleteSecurityContext(&t->c); if (t->hs) DeleteSecurityContext(&t->s); FreeCredentialsHandle(&t->cc); FreeCredentialsHandle(&t->sc); }

/* ==== msg ==== */
static Conn C;
static BYTE *g_h, *g_d, *g_t;       /* header, data, trailer */
static SecBuffer *g_b; static SecBufferDesc *g_ds; static CtxtHandle *g_cx; static ULONG *g_qop;
static SecBuffer g_bs[4]; static SecBufferDesc g_dss;
static LONG c_enc(void) { return EncryptMessage(g_cx, 0, g_ds, 0); }
static LONG c_dec(void) { return DecryptMessage(g_cx, g_ds, 0, g_qop); }
static void enc_bufs(void *h, void *d, DWORD n, void *t)
{
    memset(g_bs, 0, sizeof g_bs);
    g_bs[0].BufferType = SECBUFFER_STREAM_HEADER; g_bs[0].cbBuffer = C.z.cbHeader; g_bs[0].pvBuffer = h;
    g_bs[1].BufferType = SECBUFFER_DATA; g_bs[1].cbBuffer = n; g_bs[1].pvBuffer = d;
    g_bs[2].BufferType = SECBUFFER_STREAM_TRAILER; g_bs[2].cbBuffer = C.z.cbTrailer; g_bs[2].pvBuffer = t;
    g_dss.ulVersion = SECBUFFER_VERSION; g_dss.cBuffers = 4; g_dss.pBuffers = g_bs;
    g_b = g_bs; g_ds = &g_dss; g_cx = &C.c; g_qop = NULL;
}
static DWORD whole(BYTE *out)           /* header, data and trailer of the last EncryptMessage in one piece */
{
    memmove(out, g_h, g_bs[0].cbBuffer); memcpy(out + g_bs[0].cbBuffer, g_d, g_bs[1].cbBuffer); memcpy(out + g_bs[0].cbBuffer + g_bs[1].cbBuffer, g_t, g_bs[2].cbBuffer);
    return g_bs[0].cbBuffer + g_bs[1].cbBuffer + g_bs[2].cbBuffer;
}
static void dec_bufs(void *p, DWORD n)
{
    memset(g_bs, 0, sizeof g_bs);
    g_bs[0].BufferType = SECBUFFER_DATA; g_bs[0].cbBuffer = n; g_bs[0].pvBuffer = p;
    g_dss.ulVersion = SECBUFFER_VERSION; g_dss.cBuffers = 4; g_dss.pBuffers = g_bs;
    g_b = g_bs; g_ds = &g_dss; g_cx = &C.s; g_qop = NULL;
}
static void grp_msg(int arg)
{
    static const char *const en[] = { "header", "data", "trailer", "descriptor", "pBuffers", "context" }, *const dn[] = { "data", "descriptor", "pBuffers", "context", "pfQOP" };
    static BYTE msg[0x8000];
    int v = arg, dec, a, k;
    g_h = malloc(0x5000); g_d = malloc(0x5000); g_t = malloc(0x5000);
    own_cert();
    for (dec = 0; dec < 2; dec++) for (a = 0; a < (dec ? 5 : 6); a++) for (k = 0; k < KINDS; k++) {
        void *b;
        DWORD n = 0, x, e;
        LONG r2 = 0x11111111, r3 = 0x11111111;
        LONGLONG r;
        int ok = 0, in_time = 1;
        if (!CASE("%s.%s.%s", dec ? "DecryptMessage" : "EncryptMessage", dec ? dn[a] : en[a], pn[k])) continue;
        if (!connected(&C, v)) { g_ret = C.cs; g_exc = 0; ROWST("no handshake, server=%08lX", C.ss); gone(&C); continue; }
        memset(g_d, 'a', 0x2000);
        enc_bufs(g_h, g_d, 0x2000, g_t);
        if (dec) { c_enc(); n = whole(msg); dec_bufs(msg, n); }
        b = !dec ? (a == 0 ? bad(k, g_h, 64) : a == 1 ? bad(k, g_d, 0x2000) : a == 2 ? bad(k, g_t, 64) : a == 3 ? bad(k, g_ds, sizeof g_dss) : a == 4 ? bad(k, g_b, sizeof g_bs) : bad(k, g_cx, sizeof C.c))
                 : (a == 0 ? bad(k, msg, n) : a == 1 ? bad(k, g_ds, sizeof g_dss) : a == 2 ? bad(k, g_b, sizeof g_bs) : a == 3 ? bad(k, g_cx, sizeof C.s) : bad(k, NULL, 0));
        if (!dec && a < 3) g_bs[a].pvBuffer = b;
        else if (dec && a == 0) g_bs[0].pvBuffer = b;
        else if (dec && a == 4) g_qop = b;
        else switch (dec ? a + 2 : a) { case 3: g_ds = b; break; case 4: g_dss.pBuffers = b; break; default: g_cx = b; }
        if (!limited(dec ? c_dec : c_enc)) hung("the call itself");
        r = g_ret; x = g_exc; e = g_err;
        /* the connection: one more message */
        memset(g_d, 'b', 0x100);
        enc_bufs(g_h, g_d, 0x100, g_t);
        in_time = limited(c_enc); r2 = g_exc ? (LONG)g_exc : (LONG)g_ret;
        if (in_time && !r2) { n = whole(msg); dec_bufs(msg, n); in_time = limited(c_dec); r3 = g_exc ? (LONG)g_exc : (LONG)g_ret; ok = !r3 && g_bs[1].cbBuffer == 0x100 && *(BYTE *)g_bs[1].pvBuffer == 'b'; }
        g_ret = r; g_exc = x; g_err = e;
        if (r3 == 0x11111111) ROWST("next message: %s EncryptMessage=%08lX", in_time ? "" : "HANGS", r2);
        else ROWST("next message: %s EncryptMessage=%08lX DecryptMessage=%08lX text_ok=%d", in_time ? "" : "HANGS", r2, r3, ok);
        if (!in_time) NEXT_PROCESS();
        gone(&C);
    }
    own_cert_done();
}
static void grp_sizes(int arg)
{
    static const char *const vn[] = { "TLS12", "TLS13", "DTLS12" };
    static const DWORD len[] = { 0, 1, 16384, 16385 };
    static BYTE msg[0x9000];
    int v, i;
    (void)arg;
    g_h = malloc(0x9000); g_d = malloc(0x9000); g_t = malloc(0x9000);
    own_cert();
    for (v = 0; v < 3; v++) {
        if (CASE("STREAM_SIZES.%s", vn[v])) {
            int ok = connected(&C, v);
            SecPkgContext_StreamSizes z;
            SecPkgContext_ConnectionInfo ci;
            memset(&z, 0, sizeof z); memset(&ci, 0, sizeof ci);
            QueryContextAttributesW(&C.c, SECPKG_ATTR_CONNECTION_INFO, &ci);
            CALL((LONG)QueryContextAttributesW(&C.c, SECPKG_ATTR_STREAM_SIZES, &z));
            ROWST("handshake=%d client=%08lX server=%08lX protocol=%lX header=%lu trailer=%lu max=%lu buffers=%lu block=%lu", ok, C.cs, C.ss, ci.dwProtocol, z.cbHeader, z.cbTrailer, z.cbMaximumMessage, z.cBuffers, z.cbBlockSize);
            gone(&C);
        }
        for (i = 0; i < 4 && v < 2; i++) {
            char bufs[90], after[200] = "-";
            if (!CASE("EncryptMessage.%s.%lu_bytes", vn[v], len[i])) continue;
            if (!connected(&C, v)) { SKIPROW("handshake"); gone(&C); continue; }
            memset(g_d, 'c', 0x8000);
            enc_bufs(g_h, g_d, len[i], g_t);
            CALL((LONG)c_enc());
            snprintf(bufs, sizeof bufs, "%lu:%lu,%lu:%lu,%lu:%lu", g_bs[0].BufferType, g_bs[0].cbBuffer, g_bs[1].BufferType, g_bs[1].cbBuffer, g_bs[2].BufferType, g_bs[2].cbBuffer);
            if (!g_ret && !g_exc) {
                DWORD n = whole(msg);
                LONG r2;
                int k;
                dec_bufs(msg, n);
                r2 = c_dec();
                k = snprintf(after, sizeof after, "first bytes %02X %02X %02X; DecryptMessage=%08lX buffers=", msg[0], msg[1], msg[2], r2);
                if (r2) strcpy(after + k, "-"); else snprintf(after + k, sizeof after - (size_t)k, "%lu:%lu,%lu:%lu,%lu:%lu,%lu:%lu", g_bs[0].BufferType, g_bs[0].cbBuffer, g_bs[1].BufferType, g_bs[1].cbBuffer, g_bs[2].BufferType, g_bs[2].cbBuffer, g_bs[3].BufferType, g_bs[3].cbBuffer);
            }
            ROWST("buffers=%s; %s", bufs, after);
            gone(&C);
        }
    }
    for (v = 0; v < 2; v++) for (i = 0; i < 2; i++) {       /* another version in the record header */
        DWORD n;
        DWORD old;
        BYTE *p;
        if (!CASE("DecryptMessage.%s.record_version_0302%s", vn[v], i ? ".readonly" : "")) continue;
        if (!connected(&C, v)) { SKIPROW("handshake"); gone(&C); continue; }
        memset(g_d, 'd', 0x100);
        enc_bufs(g_h, g_d, 0x100, g_t); c_enc(); n = whole(msg);
        p = VirtualAlloc(NULL, 0x10000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        memcpy(p, msg, n); p[1] = 3; p[2] = 2;
        if (i) VirtualProtect(p, 0x10000, PAGE_READONLY, &old);
        dec_bufs(p, n);
        CALL((LONG)c_dec());
        ROWST("buffers=%lu:%lu,%lu:%lu", g_bs[0].BufferType, g_bs[0].cbBuffer, g_bs[1].BufferType, g_bs[1].cbBuffer);
        gone(&C);
    }
    own_cert_done();
}

/* ==== the other calls: V[i] are the pointer arguments of a call ==== */
static void *V[12];
static int g_pkg;
static ULONG g_attr, g_what;
static LONG c_isc(void) { return InitializeSecurityContextW(V[0], V[1], V[2], isc_flags(g_pkg), 0, SECURITY_NATIVE_DREP, V[3], 0, V[4], V[5], V[6], V[7]); }
static LONG c_asc(void) { return AcceptSecurityContext(V[0], V[1], V[2], asc_flags(g_pkg), SECURITY_NATIVE_DREP, V[3], V[4], V[5], V[6]); }
static LONG c_ach(void) { return AcquireCredentialsHandleW(V[0], V[1], SECPKG_CRED_OUTBOUND, V[2], V[3], NULL, NULL, V[4], V[5]); }
static LONG c_qca(void) { return QueryContextAttributesW(V[0], g_what, V[1]); }
static LONG c_qcr(void) { return QueryCredentialsAttributesW(V[0], g_what, V[1]); }
static LONG c_mks(void) { return MakeSignature(V[0], 0, V[1], 0); }
static LONG c_vfs(void) { return VerifySignature(V[0], V[1], 0, V[2]); }
static LONG c_cat(void) { return CompleteAuthToken(V[0], V[1]); }
static LONG c_act(void) { return ApplyControlToken(V[0], V[1]); }
static LONG c_del(void) { return DeleteSecurityContext(V[0]); }
static LONG c_free(void) { return FreeCredentialsHandle(V[0]); }

static CredHandle g_cred; static CtxtHandle g_new; static TimeStamp g_exp; static ULONG g_q;
static SecBuffer I[2], O[2]; static SecBufferDesc ID, OD;
static BYTE g_obuf[TOK];
static SCHANNEL_CRED g_auth;
static BYTE g_data[256], g_sig[256];
static void in_out(const void *tok, DWORD n)
{
    memset(I, 0, sizeof I); memset(O, 0, sizeof O);
    I[0].BufferType = SECBUFFER_TOKEN; I[0].cbBuffer = n; I[0].pvBuffer = (void *)tok;
    O[0].BufferType = SECBUFFER_TOKEN; O[0].cbBuffer = TOK; O[0].pvBuffer = g_obuf;
    ID.ulVersion = OD.ulVersion = SECBUFFER_VERSION; ID.cBuffers = 2; OD.cBuffers = 1; ID.pBuffers = I; OD.pBuffers = O;
}
typedef struct { const char *name; int nargs; const char *arg[10]; LONG (*fn)(void); int conn; } Fn;    /* conn 0: first step, 1: connected, 2: client's second step */
/* argument names with a dot are pointers inside a descriptor */
static const Fn fns[] = {
    { "AcquireCredentialsHandleW", 6, { "pszPrincipal", "pszPackage", "pvLogonId", "pAuthData", "phCredential", "ptsExpiry" }, c_ach, 0 },
    { "InitializeSecurityContextW.first", 10, { "phCredential", "phContext", "pszTargetName", "pInput", "phNewContext", "pOutput", "pfContextAttr", "ptsExpiry", "pOutput.pBuffers", "pOutput.pvBuffer" }, c_isc, 0 },
    { "InitializeSecurityContextW.second", 10, { "phCredential", "phContext", "pInput", "phNewContext", "pOutput", "pfContextAttr", "pInput.pBuffers", "pInput.pvBuffer", "pOutput.pBuffers", "pOutput.pvBuffer" }, c_isc, 2 },
    { "AcceptSecurityContext", 10, { "phCredential", "phContext", "pInput", "phNewContext", "pOutput", "pfContextAttr", "pInput.pBuffers", "pInput.pvBuffer", "pOutput.pBuffers", "pOutput.pvBuffer" }, c_asc, 3 },
    { "QueryContextAttributesW.SIZES", 2, { "phContext", "pBuffer" }, c_qca, 1 },
    { "QueryContextAttributesW.NAMES", 2, { "phContext", "pBuffer" }, c_qca, 1 },
    { "QueryContextAttributesW.STREAM_SIZES", 2, { "phContext", "pBuffer" }, c_qca, 1 },
    { "QueryContextAttributesW.PACKAGE_INFO", 2, { "phContext", "pBuffer" }, c_qca, 1 },
    { "QueryCredentialsAttributesW.NAMES", 2, { "phCredential", "pBuffer" }, c_qcr, 0 },
    { "QueryCredentialsAttributesW.SUPPORTED_PROTOCOLS", 2, { "phCredential", "pBuffer" }, c_qcr, 0 },
    { "MakeSignature", 5, { "phContext", "pMessage", "pMessage.pBuffers", "data.pvBuffer", "token.pvBuffer" }, c_mks, 1 },
    { "VerifySignature", 6, { "phContext", "pMessage", "pfQOP", "pMessage.pBuffers", "data.pvBuffer", "token.pvBuffer" }, c_vfs, 1 },
    { "CompleteAuthToken", 4, { "phContext", "pToken", "pToken.pBuffers", "pToken.pvBuffer" }, c_cat, 1 },
    { "ApplyControlToken", 4, { "phContext", "pInput", "pInput.pBuffers", "pInput.pvBuffer" }, c_act, 1 },
    { "DeleteSecurityContext", 1, { "phContext" }, c_del, 1 },
    { "FreeCredentialsHandle", 1, { "phCredential" }, c_free, 0 },
};
static Conn S;
static int prepare(int f)       /* the good call: everything V points at */
{
    LONG r;
    memset(V, 0, sizeof V);
    memset(&g_new, 0, sizeof g_new);
    if (fns[f].conn == 1) { if (!connected(&S, g_pkg)) return 0; }
    else { r = credentials(&S, g_pkg); if (r) { S.cs = r; return 0; } g_cn = g_sn = 0; if (fns[f].conn) { step_client(&S); if (S.cs < 0) return 0; if (fns[f].conn == 2) { step_server(&S); if (S.ss < 0) return 0; } } }
    in_out(NULL, 0);
    switch (f) {
    case 0:
        memset(&g_auth, 0, sizeof g_auth); g_auth.dwVersion = SCHANNEL_CRED_VERSION; g_auth.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS;
        V[1] = (void *)pkgname[g_pkg]; V[3] = g_pkg < NTLM ? &g_auth : NULL; V[4] = &g_cred; V[5] = &g_exp; break;
    case 1: V[0] = &S.cc; V[2] = (void *)g_target; V[4] = &g_new; V[5] = &OD; V[6] = &g_attr; V[7] = &g_exp; break;
    case 2: in_out(g_st, g_sn); V[0] = &S.cc; V[1] = &S.c; V[2] = (void *)g_target; V[3] = &ID; V[4] = &S.c; V[5] = &OD; V[6] = &g_attr; V[7] = &g_exp; break;
    case 3: in_out(g_ct, g_cn); V[0] = &S.sc; V[2] = &ID; V[3] = &g_new; V[4] = &OD; V[5] = &g_attr; V[6] = &g_exp; break;
    case 4: case 5: case 6: case 7: g_what = f == 4 ? SECPKG_ATTR_SIZES : f == 5 ? SECPKG_ATTR_NAMES : f == 6 ? SECPKG_ATTR_STREAM_SIZES : SECPKG_ATTR_PACKAGE_INFO; V[0] = &S.c; V[1] = g_data; break;
    case 8: case 9: g_what = f == 8 ? SECPKG_CRED_ATTR_NAMES : 88; if (f == 9) g_what = 88; V[0] = &S.cc; V[1] = g_data; break;
    case 10: case 11:
        ID.pBuffers = I; I[0].BufferType = SECBUFFER_DATA; I[0].cbBuffer = 100; I[0].pvBuffer = g_data; I[1].BufferType = SECBUFFER_TOKEN; I[1].cbBuffer = g_pkg < NTLM ? 16 : S.sz.cbMaxSignature; I[1].pvBuffer = g_sig;
        memset(g_data, 7, 100);
        if (f == 11) MakeSignature(&S.c, 0, &ID, 0);
        V[0] = f == 10 ? &S.c : &S.s; V[1] = &ID; V[2] = &g_q; break;
    case 12: in_out(g_obuf, 16); ID.cBuffers = 1; V[0] = &S.c; V[1] = &ID; break;
    case 13: { static DWORD sd; sd = SCHANNEL_SHUTDOWN; in_out(&sd, 4); ID.cBuffers = 1; V[0] = &S.c; V[1] = &ID; break; }
    case 14: V[0] = &S.c; break;
    case 15: V[0] = &S.cc; break;
    }
    return 1;
}
static void put_bad(int f, int a, int k)
{
    static const int second[] = { 0, 1, 3, 4, 5, 6 };
    const char *n = fns[f].arg[a];
    if (strstr(n, "pvBuffer")) {
        SecBuffer *b = strstr(n, "pOutput") ? &O[0] : strstr(n, "token.") ? &I[1] : &I[0];
        b->pvBuffer = bad(k, b->pvBuffer, min(b->cbBuffer, 0x10000)); return;
    }
    if (strstr(n, "pBuffers")) { if (strstr(n, "pOutput")) OD.pBuffers = bad(k, O, sizeof O); else ID.pBuffers = bad(k, I, sizeof I); return; }
    if (f == 2) a = second[a];
    V[a] = bad(k, V[a], V[a] ? (V[a] == (void *)g_target || V[a] == (void *)pkgname[g_pkg] ? 60 : 16) : 0);
    if (f == 0 && a == 3 && k == P_READONLY && g_pkg < NTLM) V[3] = bad(k, &g_auth, sizeof g_auth);
}
static void grp_calls(int arg)
{
    int f, a, k;
    g_pkg = arg;
    if (arg < NTLM) own_cert();
    for (f = 0; f < (int)(sizeof fns / sizeof *fns); f++) {
        if (CASE("%s.good", fns[f].name)) {
            if (!prepare(f)) { g_ret = S.cs; g_exc = 0; ROWST("no connection, server=%08lX", S.ss); }
            else { if (!limited(fns[f].fn)) hung("the good call"); ROWST(NULL); if (f != 14 && f != 15) gone(&S); }
        }
        for (a = 0; a < fns[f].nargs; a++) for (k = 0; k < KINDS; k++) {
            int again;
            DWORD x, e;
            LONGLONG r;
            if (!CASE("%s.%s.%s", fns[f].name, fns[f].arg[a], pn[k])) continue;
            if (!prepare(f)) { g_ret = S.cs; g_exc = 0; ROWST("no connection, server=%08lX", S.ss); continue; }
            put_bad(f, a, k);
            if (!limited(fns[f].fn)) hung("the call");
            x = g_exc; r = g_ret; e = g_err;
            if (!prepare(f)) { g_ret = r; g_exc = x; ROWST("the next good call: no connection"); continue; }     /* a lock left behind? */
            again = limited(fns[f].fn);
            { DWORD x2 = g_exc; LONG r2 = (LONG)g_ret; g_exc = x; g_ret = r; g_err = e; if (!again) ROWST("the next good call does not return"); else if (x2 || r2 < 0) ROWST("the next good call=%08lX", x2 ? (LONG)x2 : r2); else ROWST(NULL); }
            if (!again) NEXT_PROCESS();
        }
    }
    own_cert_done();
}

/* ==== exact and small ==== */
static int g_x;
static BYTE g_dummy[8] = { 0x30, 0x06, 0x02, 0x01, 0x03, 0x30, 0x01, 0x00 };
static LONG c_exact(void)
{
    static CRYPT_DATA_BLOB b;
    static HCRYPTPROV_OR_NCRYPT_KEY_HANDLE kh; static DWORD ks; static BOOL cf;
    static CRYPT_ENCRYPT_MESSAGE_PARA emp;
    static DWORD out; static PCCERT_CONTEXT nocert;
    void *z = (void *)(ULONG_PTR)0x1000;
    emp.cbSize = sizeof emp; emp.dwMsgEncodingType = X509_ASN_ENCODING | PKCS_7_ASN_ENCODING;
    out = 0;
    switch (g_x) {
    case 0: b.cbData = 0x80000010u; b.pbData = g_dummy; return PFXIsPFXBlob(&b);
    case 1: b.cbData = (64u << 20) + 1u; b.pbData = g_dummy; return PFXIsPFXBlob(&b);
    case 2: b.cbData = 16; b.pbData = z; return PFXIsPFXBlob(&b);
    case 3: return PFXIsPFXBlob(z);
    case 4: return CryptAcquireCertificatePrivateKey(z, 0, NULL, &kh, &ks, &cf);
    case 5: return CryptAcquireCertificatePrivateKey((PCCERT_CONTEXT)g_dummy, 0, NULL, z, &ks, &cf);
    case 6: return CryptAcquireCertificatePrivateKey((PCCERT_CONTEXT)g_dummy, 0, NULL, &kh, z, &cf);
    case 7: return CryptAcquireCertificatePrivateKey((PCCERT_CONTEXT)g_dummy, 0, NULL, &kh, &ks, z);
    case 8: return CryptEncryptMessage(&emp, 70000, &nocert, (const BYTE *)"a", 1, NULL, &out);
    case 9: return CryptEncryptMessage(&emp, 1, &nocert, (const BYTE *)"a", 1, NULL, &out);
    case 10: return CryptEncryptMessage(z, 0, NULL, NULL, 0, NULL, &out);
    case 11: b.cbData = 0x80000010u; b.pbData = g_dummy; return PFXVerifyPassword(&b, L"", 0);
    case 12: b.cbData = 0x80000010u; b.pbData = g_dummy; return PFXImportCertStore(&b, L"", 0) != NULL;
    case 13: return CryptAcquireCertificatePrivateKey(g_cert, 0, NULL, z, &ks, &cf);
    case 14: return CryptAcquireCertificatePrivateKey(g_cert, 0, NULL, &kh, z, &cf);
    case 15: return CryptAcquireCertificatePrivateKey(g_cert, 0, NULL, &kh, &ks, z);
    case 16: return CryptAcquireCertificatePrivateKey(NULL, 0, NULL, &kh, &ks, &cf);
    }
    return -1;
}
static void grp_exact(int arg)
{
    static const char *const n[] = { "wave_1356_675.PFXIsPFXBlob.80000010_bytes", "wave_1356_680.PFXIsPFXBlob.over_64MiB", "wave_1356_683.PFXIsPFXBlob.pbData_1000", "wave_1356_684.PFXIsPFXBlob.blob_1000",
        "wave_1356_703.CryptAcquireCertificatePrivateKey.cert_1000", "wave_1356_705.CryptAcquireCertificatePrivateKey.dummy_cert.key_out_1000", "wave_1356_707.CryptAcquireCertificatePrivateKey.dummy_cert.spec_out_1000",
        "wave_1356_709.CryptAcquireCertificatePrivateKey.dummy_cert.caller_free_1000", "wave_1363_677.CryptEncryptMessage.70000_certs", "wave_1363_679.CryptEncryptMessage.null_cert", "wave_1363_681.CryptEncryptMessage.para_1000",
        "wave_1356_676.PFXVerifyPassword.80000010_bytes", "wave_1356_677.PFXImportCertStore.80000010_bytes", "good_cert.CryptAcquireCertificatePrivateKey.key_out_1000", "good_cert.CryptAcquireCertificatePrivateKey.spec_out_1000",
        "good_cert.CryptAcquireCertificatePrivateKey.caller_free_1000", "CryptAcquireCertificatePrivateKey.cert_null" };
    (void)arg;
    own_cert();
    for (g_x = 0; g_x < (int)(sizeof n / sizeof *n); g_x++) {
        if (!CASE("%s", n[g_x])) continue;
        if (!limited(c_exact)) hung("the call");
        ROW("params=%lu:%lX,%lX", g_xn, g_exc ? (ULONG)g_xp[0] : 0, g_exc && g_xp[1] < 0x10000 ? (ULONG)g_xp[1] : 0xFFFFFFFF);
    }
    own_cert_done();
}
static void grp_small(int arg)
{
    static const BYTE four[4] = { 1, 2, 3, 4 };
    PF(BOOL, (WINAPI *prng))(void *, SIZE_T) = GET(LoadLibraryW(L"bcryptprimitives.dll"), "ProcessPrng");
    CRYPT_INTEGER_BLOB a = { 4, NULL }, g = { 4, (BYTE *)four }, z = { 0, NULL };
    CERT_PUBLIC_KEY_INFO *pub;
    int k;
    (void)arg;
    own_cert();
    for (k = 0; k < KINDS; k++) if (CASE("ProcessPrng.buffer.%s", pn[k])) { if (!prng) { SKIPROW("missing"); continue; } CALL(prng(bad(k, NULL, 0), 32)); ROW(NULL); }
    if (CASE("ProcessPrng.null.0_bytes")) { CALL(prng ? prng(NULL, 0) : -1); ROW(NULL); }
#define B2(name, x, y) if (CASE("CertCompareIntegerBlob.%s", name)) { CALL(CertCompareIntegerBlob(x, y)); ROW(NULL); } if (CASE("CertCompareCertificateName.%s", name)) { CALL(CertCompareCertificateName(X509_ASN_ENCODING, x, y)); ROW(NULL); }
    B2("4_null_with_4_null", &a, &a)
    B2("4_null_with_good", &a, &g)
    B2("good_with_4_null", &g, &a)
    B2("0_null_with_4_null", &z, &a)
    B2("good_with_good", &g, &g)
    B2("null_with_good", NULL, &g)
    pub = g_cert ? &g_cert->pCertInfo->SubjectPublicKeyInfo : NULL;
    for (k = 0; k < KINDS; k++) {
        if (CASE("CertComparePublicKeyInfo.first_%s", pn[k])) { if (!pub) SKIPROW("certificate"); else { CALL(CertComparePublicKeyInfo(X509_ASN_ENCODING, bad(k, pub, sizeof *pub), pub)); ROW(NULL); } }
        if (CASE("CertComparePublicKeyInfo.second_%s", pn[k])) { if (!pub) SKIPROW("certificate"); else { CALL(CertComparePublicKeyInfo(X509_ASN_ENCODING, pub, bad(k, pub, sizeof *pub))); ROW(NULL); } }
        if (CASE("CertComparePublicKeyInfo.first_key_bits_%s", pn[k])) {
            CERT_PUBLIC_KEY_INFO c;
            if (!pub) { SKIPROW("certificate"); continue; }
            c = *pub; c.PublicKey.pbData = bad(k, pub->PublicKey.pbData, pub->PublicKey.cbData);
            CALL(CertComparePublicKeyInfo(X509_ASN_ENCODING, &c, pub)); ROW(NULL);
        }
    }
    own_cert_done();
}

/* ==== reneg ==== */
static LONG c_reneg(void) { return AcceptSecurityContext(&C.sc, &C.s, V[2], asc_flags(C.pkg), SECURITY_NATIVE_DREP, &C.s, &OD, &g_attr, &g_exp); }
static void grp_reneg(int arg)
{
    static const char *const how[] = { "pInput_null", "pInput_with_an_empty_token" };
    static BYTE msg[0x9000];
    int v, i;
    (void)arg;
    g_h = malloc(0x5000); g_d = malloc(0x5000); g_t = malloc(0x5000);
    own_cert();
    for (v = 0; v < 2; v++) for (i = 0; i < 2; i++) {
        LONG r1, r2 = 0x11111111, r3 = 0x11111111, r4 = 0x11111111, r5 = 0x11111111, r6 = 0x11111111;
        DWORD n, e1, n2 = 0;
        if (!CASE("AcceptSecurityContext.%s.%s", v ? "TLS13" : "TLS12", how[i])) continue;
        if (!connected(&C, v)) { SKIPROW("handshake"); gone(&C); continue; }
        in_out(g_obuf, 0);
        V[2] = i ? &ID : NULL;
        if (!limited(c_reneg)) hung("AcceptSecurityContext");
        r1 = (LONG)g_ret; e1 = g_exc; n = O[0].cbBuffer;
        if (!e1 && r1 >= 0 && n && n < sizeof msg) {
            memcpy(msg, g_obuf, n);
            dec_bufs(msg, n); g_cx = &C.c;
            r2 = c_dec();                               /* the client sees the request */
            memset(g_d, 'e', 64); enc_bufs(g_h, g_d, 64, g_t); r3 = c_enc();     /* and still sends data before it answers */
            if (!r3) { DWORD m = whole(msg); dec_bufs(msg, m); r6 = c_dec(); }
            g_sn = 0; g_cn = 0; step_client(&C); r4 = C.cs; n2 = g_cn;
            if (g_cn) { step_server(&C); r5 = C.ss; }
        }
        g_ret = r1; g_exc = e1;
        ROWST("token=%lu bytes, first %02X %02X %02X; client: DecryptMessage=%08lX, EncryptMessage before the answer=%08lX (server reads it: %08lX), InitializeSecurityContext=%08lX token=%lu; server: AcceptSecurityContext=%08lX", n, n ? g_obuf[0] : 0, n > 1 ? g_obuf[1] : 0, n > 2 ? g_obuf[2] : 0, r2, r3, r6, r4, n2 > 0 ? 1ul : 0ul, r5);
        gone(&C);
    }
    own_cert_done();
}
static void grp_setup(int arg)
{
    int p;
    static const char *const n[] = { "TLS12", "TLS13", "DTLS12", "NTLM", "Negotiate" };
    (void)arg;
    own_cert();
    if (g_from <= 1) INFO("certificate", "made=%d", g_cert != NULL);
    for (p = 0; p < 5; p++) if (CASE("connection.%s", n[p])) { int ok = connected(&C, p); g_ret = C.cs; g_exc = 0; ROWST("ok=%d server=%08lX attributes=%lX,%lX", ok, C.ss, C.ca, C.sa); gone(&C); }
    own_cert_done();
}

static const Group groups[] = {
    { "sspi_env", grp_env, 0, 0, 5000 },
    { "sspi_setup", grp_setup, 0, 0, 15000 },
    { "sspi_exact", grp_exact, 0, 0, 8000 },
    { "sspi_small", grp_small, 0, 0, 5000 },
    { "sspi_msg_tls12", grp_msg, TLS12, 0, 20000 },
    { "sspi_msg_tls13", grp_msg, TLS13, 0, 20000 },
    { "sspi_sizes", grp_sizes, 0, 0, 10000 },
    { "sspi_reneg", grp_reneg, 0, 0, 10000 },
    { "sspi_schannel", grp_calls, TLS12, 0, 30000 },
    { "sspi_ntlm", grp_calls, NTLM, 0, 25000 },
    { "sspi_negotiate", grp_calls, NEGO, 0, 25000 },
};
int main(int argc, char **argv) { return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440sspi"); }
