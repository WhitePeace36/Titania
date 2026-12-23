/*
 * sweep177_oracle.c - suite "q1440dirs" (questions 168 and 180).
 *   ldap    every case is a process of its own with a server of its own, all at the same time. The server speaks TLS (StartTLS and
 *           LDAPS) and notes for every request whether it came in clear; a row lists the client's calls in order and what the server saw
 *   ws      web services: a second call after a refused one, two receives, a second send during a TLS connect, two WsCall on one proxy
 * Web services helpers from sweep150_oracle.c. Frame and output: see q1440.h.
 */
#define main main_150
#define groups groups_150
#include "sweep150_oracle.c"
#undef main
#undef groups
#include <wincrypt.h>
#define SECURITY_WIN32
#include <sspi.h>
#include <schannel.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "secur32.lib")
#endif

/* ==== the server ==== */
enum { X_YES, X_SILENT, X_LATE3, X_LATE7, X_CLOSE, X_HALF, X_YES_THEN_CLOSE, X_REFUSE };
typedef struct { SOCKET l, last; int port, ldaps; volatile LONG mode, hold, noread, conns; volatile LONG lk; char log[700]; } Srv;
typedef struct { SOCKET s; int tls; CtxtHandle x; SecPkgContext_StreamSizes z; BYTE *raw, *pl; DWORD rn, pn, po; } Conn;
typedef struct { Srv *v; SOCKET s; } Start;
static CredHandle y_cred;
static void ynote(Srv *v, const char *f, ...) { va_list a; size_t n; while (InterlockedExchange(&v->lk, 1)) Sleep(1); n = strlen(v->log); if (n < sizeof v->log - 60) { va_start(a, f); vsnprintf(v->log + n, sizeof v->log - n, f, a); va_end(a); } InterlockedExchange(&v->lk, 0); }
static BOOL y_cert(void)
{
    static WCHAR cont[60]; CRYPT_KEY_PROV_INFO kpi; BYTE nm[128]; CERT_NAME_BLOB sub; HCRYPTKEY k; HCRYPTPROV cp; PCCERT_CONTEXT cc; SCHANNEL_CRED a;
    sub.cbData = sizeof nm; sub.pbData = nm; CertStrToNameW(X509_ASN_ENCODING, L"CN=127.0.0.1", CERT_X500_NAME_STR, NULL, nm, &sub.cbData, NULL); _snwprintf(cont, 60, L"q1440d_%lu", GetCurrentProcessId());
    if (!CryptAcquireContextW(&cp, cont, MS_ENH_RSA_AES_PROV_W, PROV_RSA_AES, CRYPT_NEWKEYSET)) return FALSE; CryptGenKey(cp, AT_KEYEXCHANGE, (2048u << 16) | CRYPT_EXPORTABLE, &k); CryptDestroyKey(k);
    memset(&kpi, 0, sizeof kpi); kpi.pwszContainerName = cont; kpi.pwszProvName = (WCHAR *)MS_ENH_RSA_AES_PROV_W; kpi.dwProvType = PROV_RSA_AES; kpi.dwKeySpec = AT_KEYEXCHANGE;
    if (!(cc = CertCreateSelfSignCertificate(cp, &sub, 0, &kpi, NULL, NULL, NULL, NULL))) return FALSE;
    memset(&a, 0, sizeof a); a.dwVersion = SCHANNEL_CRED_VERSION; a.cCreds = 1; a.paCred = &cc; a.grbitEnabledProtocols = SP_PROT_TLS1_2_SERVER;
    return AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &a, NULL, NULL, &y_cred, NULL) == 0;
}
enum { RAW = 0x20000 };
static int tls_on(Conn *c)
{
    LONG e = SEC_I_CONTINUE_NEEDED; int have = 0;
    c->raw = malloc(RAW); c->pl = malloc(RAW); c->rn = c->pn = c->po = 0;
    while (e == SEC_I_CONTINUE_NEEDED || e == SEC_E_INCOMPLETE_MESSAGE) {
        SecBuffer in[2], out; SecBufferDesc id = { SECBUFFER_VERSION, 2, NULL }, od = { SECBUFFER_VERSION, 1, NULL }; ULONG at; int r = recv(c->s, (char *)c->raw + c->rn, RAW - (int)c->rn, 0); static BYTE dummy;
        if (r <= 0) return 0; c->rn += (DWORD)r;
        do {
            id.pBuffers = in; od.pBuffers = &out; in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = c->rn; in[0].pvBuffer = c->rn ? c->raw : &dummy; memset(&in[1], 0, sizeof in[1]); out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = 0; out.pvBuffer = NULL;
            e = AcceptSecurityContext(&y_cred, have ? &c->x : NULL, &id, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY | ASC_REQ_ALLOCATE_MEMORY, 0, &c->x, &od, &at, NULL);
            if (e == SEC_E_INCOMPLETE_MESSAGE) break; if (e < 0) return 0; have = 1;
            if (out.cbBuffer) { send(c->s, out.pvBuffer, (int)out.cbBuffer, 0); FreeContextBuffer(out.pvBuffer); }
            if (in[1].BufferType == SECBUFFER_EXTRA) { memmove(c->raw, c->raw + c->rn - in[1].cbBuffer, in[1].cbBuffer); c->rn = in[1].cbBuffer; } else c->rn = 0;
        } while (e == SEC_I_CONTINUE_NEEDED && c->rn);
    }
    if (QueryContextAttributesW(&c->x, SECPKG_ATTR_STREAM_SIZES, &c->z)) return 0; c->tls = 1; return 1;
}
static int rd(Conn *c, BYTE *b, DWORD n)
{
    if (!c->tls) return full(c->s, b, (int)n);
    while (n) {
        DWORD k = c->pn - c->po; SecBuffer q[4]; SecBufferDesc d = { SECBUFFER_VERSION, 4, NULL }; LONG e = SEC_E_INCOMPLETE_MESSAGE; int i, r;
        if (k) { if (k > n) k = n; memcpy(b, c->pl + c->po, k); c->po += k; b += k; n -= k; continue; }
        if (c->rn) { memset(q, 0, sizeof q); d.pBuffers = q; q[0].BufferType = SECBUFFER_DATA; q[0].cbBuffer = c->rn; q[0].pvBuffer = c->raw; e = DecryptMessage(&c->x, &d, 0, NULL); }
        if (e == SEC_E_INCOMPLETE_MESSAGE) { r = recv(c->s, (char *)c->raw + c->rn, RAW - (int)c->rn, 0); if (r <= 0) return 0; c->rn += (DWORD)r; continue; }
        if (e) return e == SEC_I_CONTEXT_EXPIRED ? -1 : 0;
        c->pn = c->po = 0; for (i = 0; i < 4; i++) if (q[i].BufferType == SECBUFFER_DATA) { memcpy(c->pl, q[i].pvBuffer, q[i].cbBuffer); c->pn = q[i].cbBuffer; }
        for (r = 0, i = 0; i < 4; i++) if (q[i].BufferType == SECBUFFER_EXTRA) { memmove(c->raw, c->raw + c->rn - q[i].cbBuffer, q[i].cbBuffer); c->rn = q[i].cbBuffer; r = 1; } if (!r) c->rn = 0;
    }
    return 1;
}
static void wr(Conn *c, const BYTE *p, DWORD n)
{
    BYTE m[600]; SecBuffer q[4]; SecBufferDesc d = { SECBUFFER_VERSION, 4, NULL };
    if (!c->tls) { send(c->s, (const char *)p, (int)n, 0); return; }
    memset(q, 0, sizeof q); d.pBuffers = q; memcpy(m + c->z.cbHeader, p, n); q[0].BufferType = SECBUFFER_STREAM_HEADER; q[0].cbBuffer = c->z.cbHeader; q[0].pvBuffer = m; q[1].BufferType = SECBUFFER_DATA; q[1].cbBuffer = n; q[1].pvBuffer = m + c->z.cbHeader; q[2].BufferType = SECBUFFER_STREAM_TRAILER; q[2].cbBuffer = c->z.cbTrailer; q[2].pvBuffer = m + c->z.cbHeader + n;
    if (!EncryptMessage(&c->x, 0, &d, 0)) send(c->s, (char *)m, (int)(q[0].cbBuffer + q[1].cbBuffer + q[2].cbBuffer), 0);
}
static void answer(Conn *c, const BYTE *id, int idn, BYTE op, BYTE code, int half)
{
    BYTE m[40]; int n = 0; m[n++] = 0x30; m[n++] = (BYTE)(2 + idn + 9); m[n++] = 2; m[n++] = (BYTE)idn; memcpy(m + n, id, (size_t)idn); n += idn;
    m[n++] = op; m[n++] = 7; m[n++] = 10; m[n++] = 1; m[n++] = code; m[n++] = 4; m[n++] = 0; m[n++] = 4; m[n++] = 0; wr(c, m, half ? 6 : (DWORD)n);
}
static BOOL has_text(const BYTE *m, DWORD n, const char *t) { DWORD k = (DWORD)strlen(t), i; for (i = 0; i + k <= n && i < 400; i++) if (!memcmp(m + i, t, k)) return TRUE; return FALSE; }
static DWORD WINAPI yconn(void *p)
{
    Start *st = p; Srv *v = st->v; Conn c; LONG no = InterlockedIncrement(&v->conns); BOOL nd = TRUE; BYTE h[2], x[4]; int e = 1; static const char oid[] = "1.3.6.1.4.1.1466.20037";
    memset(&c, 0, sizeof c); c.s = st->s; v->last = st->s; setsockopt(c.s, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, sizeof nd);
    if (v->ldaps) { e = tls_on(&c); ynote(v, " %ld:%s", no, e ? "tls" : "tls_fails"); if (!e) { closesocket(c.s); return 0; } }
    for (;;) {
        DWORD len, i; int idn; BYTE *m, op; const char *how = c.tls ? "" : "(clear)";
        while (v->noread) Sleep(20);
        if ((e = rd(&c, h, 2)) != 1) break;
        while (v->noread) Sleep(20);
        if (h[0] != 0x30) { ynote(v, " %ld:%s%s", no, h[0] == 0x16 ? "hello_in_clear" : h[0] == 0x15 ? "tls_alert" : "not_ldap", h[0] == 0x15 || h[0] == 0x16 ? "" : how); break; }
        len = h[1]; if (len & 0x80) { DWORD k = len & 0x7F; if (k > 4 || rd(&c, x, k) != 1) break; for (len = 0, i = 0; i < k; i++) len = len << 8 | x[i]; }
        if (len > (64u << 20) || !(m = malloc(len + 1))) break; if (rd(&c, m, len) != 1) { free(m); ynote(v, " %ld:half_a_request", no); break; }
        idn = m[1]; op = m[2 + idn];
        switch (op) {
        case 0x60: ynote(v, " %ld:bind_%s%s", no, has_text(m, len, "secret") ? "PASSWORD" : has_text(m, len, "first") ? "first" : "anonymous", how); answer(&c, m + 2, idn, 0x61, 0, 0); break;
        case 0x42: ynote(v, " %ld:unbind%s", no, how); break;
        case 0x63: ynote(v, " %ld:search%s", no, how); if (!v->hold) answer(&c, m + 2, idn, 0x65, 0, 0); break;
        case 0x6E: ynote(v, " %ld:compare%s", no, how); answer(&c, m + 2, idn, 0x6F, 6, 0); break;
        case 0x50: ynote(v, " %ld:abandon%s", no, how); break;
        case 0x77: ynote(v, " %ld:%s%s", no, has_text(m, len, oid) ? "StartTLS" : "extended", how);
            if (v->mode == X_SILENT) break; if (v->mode == X_CLOSE) { free(m); goto out; } if (v->mode == X_LATE3) Sleep(3000); if (v->mode == X_LATE7) Sleep(7000);
            answer(&c, m + 2, idn, 0x78, v->mode == X_REFUSE ? 2 : 0, v->mode == X_HALF); if (v->mode == X_YES_THEN_CLOSE) { free(m); goto out; }
            if (v->mode == X_YES || v->mode == X_LATE3 || v->mode == X_LATE7) { e = tls_on(&c); ynote(v, " %ld:%s", no, e ? "tls" : "tls_fails"); if (!e) { free(m); goto out; } } break;
        default: ynote(v, " %ld:op%02X%s", no, op, how);
        }
        free(m);
    }
out:
    ynote(v, " %ld:%s", no, e == -1 ? "tls_end" : "end");
    if (e == -1) { BYTE b[64]; int r = recv(c.s, (char *)b, 64, 0); if (r > 0) ynote(v, " %ld:%s", no, b[0] == 0x30 ? "ldap_in_clear_after_the_end" : "bytes_after_the_end"); }
    closesocket(c.s); return 0;
}
static DWORD WINAPI ysrv(void *p) { Srv *v = p; SOCKET s; while ((s = accept(v->l, NULL, NULL)) != INVALID_SOCKET) { Start *t = malloc(sizeof *t); t->v = v; t->s = s; CloseHandle(CreateThread(NULL, 0, yconn, t, 0, NULL)); } return 0; }

/* ==== the client: one thread per case ==== */
typedef struct Case_ { const char *n; void (*f)(struct Case_ *); int a, b; Srv v; LDAP *ld; volatile LONG done; char o[900]; DWORD exc; } Case_;
typedef BOOLEAN(__cdecl *verify_t)(PLDAP, PCCERT_CONTEXT *);
static BOOLEAN __cdecl any_cert(PLDAP l, PCCERT_CONTEXT *c) { (void)l; if (c && *c) { PCCERT_CONTEXT x = *c; (void)x; } return TRUE; }
static void say(Case_ *c, const char *f, ...) { va_list a; size_t n = strlen(c->o); if (n > sizeof c->o - 100) return; va_start(a, f); vsnprintf(c->o + n, sizeof c->o - n, f, a); va_end(a); }
#define STEP(name, expr) do { DWORD t0_ = GetTickCount(); long r_; say(c, " %s=", name); r_ = (long)(expr); t0_ = GetTickCount() - t0_; if (t0_ >= 700) say(c, "%ld(%lu_s)", r_, (t0_ + 400) / 1000); else say(c, "%ld", r_); } while (0)
static ULONG y_bind(Case_ *c, const WCHAR *pw) { return ldap_simple_bind_sW(c->ld, (PWCHAR)L"cn=q", (PWCHAR)pw); }
static ULONG y_cmp(Case_ *c) { return ldap_compare_sW(c->ld, (PWCHAR)L"cn=x", (PWCHAR)L"cn", (PWCHAR)L"x"); }
static ULONG y_tls(Case_ *c) { ULONG sv = 0; LDAPMessage *res = NULL; return ldap_start_tls_sW(c->ld, &sv, &res, NULL, NULL); }
static ULONG y_search(Case_ *c) { return ldap_searchW(c->ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0); }
static void y_open(Case_ *c, int ssl)
{
    ULONG v = 3; c->ld = ssl ? ldap_sslinitW((PWCHAR)L"127.0.0.1", (ULONG)c->v.port, 1) : ldap_initW((PWCHAR)L"127.0.0.1", (ULONG)c->v.port);
    ldap_set_optionW(c->ld, LDAP_OPT_PROTOCOL_VERSION, &v); ldap_set_optionW(c->ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF); ldap_set_optionW(c->ld, 0x81 /* LDAP_OPT_SERVER_CERTIFICATE */, (void *)any_cert);
}
static void y_auto(Case_ *c, int a) { if (a) { ULONG r = ldap_set_optionW(c->ld, 0x91 /* LDAP_OPT_AUTO_RECONNECT */, a == 1 ? LDAP_OPT_ON : LDAP_OPT_OFF); if (r) say(c, " option=%lu", r); } }
static void lose(Case_ *c) { SOCKET s = c->v.last; struct linger l = { 1, 0 }; setsockopt(s, SOL_SOCKET, SO_LINGER, (char *)&l, sizeof l); shutdown(s, SD_BOTH); closesocket(s); Sleep(300); ynote(&c->v, " |lost|"); }

static void c_tls_then_bind(Case_ *c) { if (c->b == 2) { LONG lim = 2; y_open(c, 0); ldap_set_optionW(c->ld, LDAP_OPT_TIMELIMIT, &lim); } else y_open(c, 0); if (c->b == 1) STEP("bind_first", y_bind(c, L"first")); c->v.mode = c->a; STEP("StartTLS", y_tls(c)); if (c->b == 3) c->v.mode = X_YES; if (c->b == 3) STEP("StartTLS_again", y_tls(c)); STEP("bind", y_bind(c, L"secret")); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"secret")); }
static DWORD WINAPI y_tls_thread(void *p) { y_tls(p); return 0; }
static void c_bind_beside(Case_ *c) { y_open(c, 0); if (c->b) STEP("bind_first", y_bind(c, L"first")); c->v.mode = c->a; CloseHandle(CreateThread(NULL, 0, y_tls_thread, c, 0, NULL)); Sleep(1000); STEP("bind_while_StartTLS_waits", y_bind(c, L"secret")); STEP("compare", y_cmp(c)); }
static void c_lost(Case_ *c) { y_open(c, 0); y_auto(c, c->a); STEP("bind", y_bind(c, L"secret")); lose(c); if (c->b == 0) { STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"secret")); STEP("compare", y_cmp(c)); } else { STEP("bind", y_bind(c, L"secret")); STEP("compare", y_cmp(c)); } }
static void c_lost_waiting(Case_ *c) { ULONG id; LDAPMessage *res = NULL; struct l_timeval t = { 3, 0 }; y_open(c, 0); y_auto(c, c->a); STEP("bind", y_bind(c, L"secret")); c->v.hold = 1; id = y_search(c); Sleep(300); lose(c); c->v.hold = 0; STEP("ldap_result", ldap_result(c->ld, id, LDAP_MSG_ALL, &t, &res)); STEP("LdapGetLastError", LdapGetLastError()); STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); }
static void c_lost_tls(Case_ *c) { y_open(c, 0); y_auto(c, c->a); STEP("StartTLS", y_tls(c)); STEP("bind", y_bind(c, L"secret")); lose(c); if (c->b == 0) { STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"secret")); } else if (c->b == 1) { STEP("StartTLS", y_tls(c)); STEP("bind", y_bind(c, L"secret")); } else { STEP("bind", y_bind(c, L"secret")); STEP("compare", y_cmp(c)); } }
static void c_stop(Case_ *c)
{
    ULONG id = 0; LDAPMessage *res = NULL; struct l_timeval t = { 2, 0 }; c->v.ldaps = c->a == 1; y_open(c, c->a == 1); if (c->a == 0) STEP("StartTLS", y_tls(c)); STEP("bind", y_bind(c, L"first"));
    if (c->b) { c->v.hold = c->b == 1; id = y_search(c); Sleep(300); }
    STEP("ldap_stop_tls_s", ldap_stop_tls_s(c->ld)); if (c->b) { STEP("ldap_result", ldap_result(c->ld, id, LDAP_MSG_ALL, &t, &res)); }
    STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"secret")); if (c->a == 0) STEP("StartTLS", y_tls(c)); STEP("compare", y_cmp(c)); if (!c->b) STEP("ldap_stop_tls_s", ldap_stop_tls_s(c->ld));
}
static void c_ssl_opt(Case_ *c)
{
    ULONG g = 99; c->v.ldaps = c->a == 2; y_open(c, c->a == 2); if (c->a == 1) STEP("ldap_connect", ldap_connect(c->ld, NULL)); if (c->a != 3) STEP("bind", y_bind(c, L"first"));
    STEP("set_LDAP_OPT_SSL", ldap_set_optionW(c->ld, LDAP_OPT_SSL, c->a == 2 ? LDAP_OPT_OFF : LDAP_OPT_ON)); STEP("get", ldap_get_optionW(c->ld, LDAP_OPT_SSL, &g)); say(c, "/%lu", g); if (c->a == 3) c->v.ldaps = 1; STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"secret"));
}
static void c_ids(Case_ *c)
{
    ULONG id; LDAPMessage *res = NULL; struct l_timeval t = { 2, 0 }; y_open(c, 0); STEP("bind", y_bind(c, L"first")); c->v.hold = c->a != 1; id = y_search(c); Sleep(200);
    if (c->a <= 1) STEP("ldap_abandon", ldap_abandon(c->ld, id)); if (c->a == 2) id += 1000; if (c->a == 3) { c->v.hold = 0; id = y_search(c); ldap_result(c->ld, id, LDAP_MSG_ALL, &t, &res); }
    LdapGetLastError(); STEP("ldap_result", ldap_result(c->ld, id, c->b ? LDAP_MSG_ONE : LDAP_MSG_ALL, &t, &res)); STEP("LdapGetLastError", LdapGetLastError()); if (c->a <= 1) STEP("ldap_abandon_again", ldap_abandon(c->ld, id)); STEP("compare", y_cmp(c));
}
static DWORD WINAPI y_big(void *p) { Case_ *c = p; WCHAR *v = malloc(20000002 * 2); wmemset(v, L'x', 20000000); v[20000000] = 0; ldap_compare_sW(c->ld, (PWCHAR)L"cn=x", (PWCHAR)L"cn", v); free(v); return 0; }
static void c_beside(Case_ *c) { HANDLE t; y_open(c, 0); STEP("bind", y_bind(c, L"first")); c->v.noread = 1; t = CreateThread(NULL, 0, y_big, c, 0, NULL); Sleep(700); if (c->a) { STEP(c->a == 1 ? "StartTLS_with_the_server_not_reading" : "compare_with_the_server_not_reading", c->a == 1 ? y_tls(c) : y_cmp(c)); c->v.noread = 0; } else { c->v.noread = 0; STEP("StartTLS_as_the_server_reads_again", y_tls(c)); } WaitForSingleObject(t, 6000); STEP("compare", y_cmp(c)); }

static Case_ cases[] = {
#define T(n, m, b) { "StartTLS_then_bind." n, c_tls_then_bind, m, b }
    T("server_agrees", X_YES, 0), T("no_answer", X_SILENT, 0), T("no_answer.TIMELIMIT_2", X_SILENT, 2), T("yes_after_3_s", X_LATE3, 0), T("yes_after_7_s", X_LATE7, 0), T("server_closes_without_an_answer", X_CLOSE, 0), T("half_an_answer", X_HALF, 0), T("yes_then_closed", X_YES_THEN_CLOSE, 0), T("refused", X_REFUSE, 0),
    T("bound_before.server_closes_without_an_answer", X_CLOSE, 1), T("bound_before.yes_then_closed", X_YES_THEN_CLOSE, 1), T("bound_before.no_answer", X_SILENT, 1), T("bound_before.refused", X_REFUSE, 1), T("StartTLS_twice.server_closes_first", X_CLOSE, 3), T("StartTLS_twice.yes_then_closed_first", X_YES_THEN_CLOSE, 3), T("StartTLS_twice.refused_first", X_REFUSE, 3), T("StartTLS_twice.agreed_both", X_YES, 3),
    { "bind_from_another_thread_while_StartTLS_waits", c_bind_beside, X_SILENT, 0 }, { "bind_from_another_thread_while_StartTLS_waits.bound_before", c_bind_beside, X_SILENT, 1 },
#define L(n, f, b) { "lost." n ".AUTO_RECONNECT_default", f, 0, b }, { "lost." n ".AUTO_RECONNECT_on", f, 1, b }, { "lost." n ".AUTO_RECONNECT_off", f, 2, b }
    L("bound.compare", c_lost, 0), L("bound.bind", c_lost, 1), L("a_search_waits", c_lost_waiting, 0), L("StartTLS.compare", c_lost_tls, 0), L("StartTLS.StartTLS", c_lost_tls, 1), L("StartTLS.bind", c_lost_tls, 2),
    { "ldap_stop_tls_s.after_StartTLS", c_stop, 0, 0 }, { "ldap_stop_tls_s.after_StartTLS.a_search_waits", c_stop, 0, 1 }, { "ldap_stop_tls_s.after_StartTLS.an_answer_not_fetched", c_stop, 0, 2 }, { "ldap_stop_tls_s.on_LDAPS", c_stop, 1, 0 }, { "ldap_stop_tls_s.on_LDAPS.a_search_waits", c_stop, 1, 1 }, { "ldap_stop_tls_s.on_a_plain_connection", c_stop, 2, 0 },
    { "LDAP_OPT_SSL.on.open_plain_connection", c_ssl_opt, 0, 0 }, { "LDAP_OPT_SSL.on.after_ldap_connect", c_ssl_opt, 1, 0 }, { "LDAP_OPT_SSL.off.open_LDAPS_connection", c_ssl_opt, 2, 0 }, { "LDAP_OPT_SSL.on.before_the_connection", c_ssl_opt, 3, 0 },
    { "ldap_result.abandoned_id", c_ids, 0, 0 }, { "ldap_result.abandoned_id.MSG_ONE", c_ids, 0, 1 }, { "ldap_result.abandoned_after_the_answer_came", c_ids, 1, 0 }, { "ldap_result.unknown_id", c_ids, 2, 0 }, { "ldap_result.id_already_fetched", c_ids, 3, 0 },
    { "beside_a_half_sent_request.StartTLS.server_reads_again", c_beside, 0, 0 }, { "beside_a_half_sent_request.StartTLS.server_does_not_read", c_beside, 1, 0 }, { "beside_a_half_sent_request.compare.server_does_not_read", c_beside, 2, 0 },
};
enum { NC = sizeof cases / sizeof *cases };
static DWORD WINAPI y_run(void *p)
{
    Case_ *c = p;
#ifdef _MSC_VER
    __try {
#endif
        c->f(c);
#ifdef _MSC_VER
    } __except (EXCEPTION_EXECUTE_HANDLER) { c->exc = GetExceptionCode(); }
#endif
    InterlockedExchange(&c->done, 1); return 0;
}
/* wldap32 lets a StartTLS that gets no answer hold up every other call of the process, so each case has a process of its own: "ldapcase N" */
static int one_case(int i)
{
    struct sockaddr_in a; int al = sizeof a, rb = 8192, cert; DWORD t0, n; char out[1800]; Case_ *c = &cases[i]; Srv *v = &c->v;
    start(); cert = y_cert(); memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    v->l = socket(AF_INET, SOCK_STREAM, 0); setsockopt(v->l, SOL_SOCKET, SO_RCVBUF, (char *)&rb, sizeof rb); bind(v->l, (struct sockaddr *)&a, sizeof a); listen(v->l, 10); getsockname(v->l, (struct sockaddr *)&a, &al); v->port = ntohs(a.sin_port);
    CloseHandle(CreateThread(NULL, 0x10000, ysrv, v, STACK_SIZE_PARAM_IS_A_RESERVATION, NULL)); CloseHandle(CreateThread(NULL, 0, y_run, c, 0, NULL));
    for (t0 = GetTickCount(); GetTickCount() - t0 < 20000 && !c->done;) Sleep(50);
    Sleep(200);
    snprintf(out, sizeof out, "%ld\t%08lX\t%s%s%s; the server (connection:request):%s\n", (long)c->done, c->exc, cert ? "" : " NO_CERTIFICATE", c->o, c->done ? "" : "(not back)", v->log);
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), out, (DWORD)strlen(out), &n, NULL);
    TerminateProcess(GetCurrentProcess(), 0); return 0;     /* an unbind of a stuck handle would hang */
}
static void grp_ldap(int arg)
{
    static HANDLE rp[NC], pr[NC]; int i; WCHAR me[MAX_PATH], cmd[MAX_PATH + 40]; (void)arg; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (i = 0; i < NC; i++) {      /* all at once; a pipe takes the whole line, nobody has to read it before the end */
        SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE w = NULL; STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si;
        CreatePipe(&rp[i], &w, &sa, 8192); SetHandleInformation(rp[i], HANDLE_FLAG_INHERIT, 0); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = w; si.hStdError = GetStdHandle(STD_ERROR_HANDLE);
        _snwprintf(cmd, MAX_PATH + 40, L"\"%ls\" ldapcase %d", me, i); if (CreateProcessW(me, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { pr[i] = pi.hProcess; CloseHandle(pi.hThread); } CloseHandle(w);
    }
    for (i = 0; i < NC; i++) {
        char b[2000], *e, *t = NULL; DWORD n = 0, code = 0; if (pr[i] && WaitForSingleObject(pr[i], 36000)) TerminateProcess(pr[i], 0xDEAD);
        if (!CASE("%s", cases[i].n)) continue;
        if (pr[i]) { WaitForSingleObject(pr[i], 1000); GetExitCodeProcess(pr[i], &code); } if (!ReadFile(rp[i], b, sizeof b - 1, &n, NULL)) n = 0; b[n] = 0; if ((e = strchr(b, '\n'))) *e = 0;
        g_ret = atoi(b); g_err = SEED; g_exc = 0; if ((e = strchr(b, '\t'))) { g_exc = strtoul(e + 1, NULL, 16); t = strchr(e + 1, '\t'); } if (t) ROW("(1: every call came back)%s", t + 1); else ROW("no line from the case's process, code=%08lX", code);
    }
}

/* ==== web services ==== */
#ifndef _MSC_VER      /* not in the header of MinGW */
typedef struct { WS_SECURITY_BINDING binding; void *localCertCredential; } WS_SSL_TRANSPORT_SECURITY_BINDING;
#endif
static WS_XML_STRING q_req = WS_XML_STRING_VALUE("req"), q_resp = WS_XML_STRING_VALUE("resp"), q_val = WS_XML_STRING_VALUE("val");
static WS_FIELD_DESCRIPTION q_field = { WS_ELEMENT_FIELD_MAPPING, &q_val, &w_ns, WS_INT32_TYPE, NULL, 0, 0, NULL, 0, NULL, NULL, NULL };
static WS_FIELD_DESCRIPTION *q_fields[] = { &q_field };
static WS_STRUCT_DESCRIPTION q_struct = { sizeof(int), sizeof(int), q_fields, 1, NULL, NULL, 0 };
static WS_ELEMENT_DESCRIPTION q_ein = { &q_req, &w_ns, WS_STRUCT_TYPE, &q_struct }, q_eout = { &q_resp, &w_ns, WS_STRUCT_TYPE, &q_struct };
static WS_MESSAGE_DESCRIPTION q_min = { &w_act, &q_ein }, q_mout = { &w_act, &q_eout };
static WS_PARAMETER_DESCRIPTION q_par[] = { { WS_PARAMETER_TYPE_NORMAL, 0, 0xFFFF }, { WS_PARAMETER_TYPE_NORMAL, 0xFFFF, 0 } };
static WS_OPERATION_DESCRIPTION q_op = { 1, &q_min, &q_mout, 0, 0, 2, q_par, NULL, WS_NON_RPC_LITERAL_OPERATION };
static int h_port, h_delay; static volatile LONG h_conns, h_reqs, h_now, h_most;
static DWORD WINAPI hconn(void *p)
{
    SOCKET s = (SOCKET)(ULONG_PTR)p; static const char body[] = "<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><resp xmlns=\"urn:q\"><val>7</val></resp></s:Body></s:Envelope>";
    InterlockedIncrement(&h_conns);
    for (;;) {
        char b[5000]; int n = 0, r; LONG k; char *e, *l; if (h_delay < 0) { Sleep(20000); break; }
        for (;;) { r = recv(s, b + n, (int)sizeof b - 1 - n, 0); if (r <= 0) { closesocket(s); return 0; } n += r; b[n] = 0; e = strstr(b, "\r\n\r\n"); if (!e) continue; for (l = b; *l; l++) if (!_strnicmp(l, "content-length:", 15)) break; if (*l && n < (int)(e + 4 - b) + atoi(l + 15)) { if (strstr(b, "100-continue")) send(s, "HTTP/1.1 100 Continue\r\n\r\n", 25, 0); continue; } if (!*l && strstr(b, "chunked") && !strstr(e + 4, "0\r\n\r\n")) continue; break; }
        InterlockedIncrement(&h_reqs); k = InterlockedIncrement(&h_now); if (k > h_most) h_most = k; Sleep((DWORD)h_delay); InterlockedDecrement(&h_now);
        n = sprintf(b, "HTTP/1.1 200 OK\r\nContent-Type: text/xml; charset=utf-8\r\nContent-Length: %d\r\n\r\n%s", (int)sizeof body - 1, body); send(s, b, n, 0);
    }
    closesocket(s); return 0;
}
static DWORD WINAPI hsrv(void *p) { SOCKET s, l = (SOCKET)(ULONG_PTR)p; while ((s = accept(l, NULL, NULL)) != INVALID_SOCKET) CloseHandle(CreateThread(NULL, 0, hconn, (void *)(ULONG_PTR)s, 0, NULL)); return 0; }
static void h_start(int delay)
{
    struct sockaddr_in a; int al = sizeof a; SOCKET l; start(); h_delay = delay; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&a, sizeof a); listen(l, 10); getsockname(l, (struct sockaddr *)&a, &al); h_port = ntohs(a.sin_port); CloseHandle(CreateThread(NULL, 0, hsrv, (void *)(ULONG_PTR)l, 0, NULL));
}
static WS_SERVICE_PROXY *q_proxy; typedef struct { HRESULT hr; int out; DWORD ms, exc; volatile LONG done; } Call_;
static DWORD WINAPI q_call(void *p)
{
    Call_ *k = p; WS_HEAP *h = NULL; int in = 5, *po = &k->out; const void *args[2]; DWORD t0 = GetTickCount(); args[0] = &in; args[1] = &po; k->hr = 0x7FFFFFFF;
#ifdef _MSC_VER
    __try {
#endif
        WsCreateHeap(1 << 16, 0, NULL, 0, &h, NULL); k->hr = WsCall(q_proxy, &q_op, args, h, NULL, 0, NULL, NULL);
#ifdef _MSC_VER
    } __except (EXCEPTION_EXECUTE_HANDLER) { k->exc = GetExceptionCode(); }
#endif
    k->ms = GetTickCount() - t0; InterlockedExchange(&k->done, 1); return 0;
}
static void grp_ws2(int arg)
{
    static const char *const n[] = { "WsWriteMessageStart.refused_then_again_after_End_of_the_first", "WsWriteMessageStart.refused_then_again_after_Abandon_of_the_first", "WsWriteMessageStart.refused_then_another_message_after_End", "WsReadMessageStart.refused_then_again_after_End_of_the_first", "WsReadMessageStart.refused_then_again_after_Abandon_of_the_first",
        "WsReceiveMessage.two_wait", "WsReceiveMessage.second_with_the_same_message", "WsReceiveMessage.during_a_bare_read", "WsSendMessage.two_with_the_same_message", "WsWriteMessageStart.message_refused_is_used_on_another_channel" };
    int i; (void)arg;
    for (i = 0; i < 10; i++) {
        WS_CHANNEL *c[2] = { NULL, NULL }; WS_MESSAGE *a, *b; Op *k1 = NULL, *k2 = NULL; HRESULT hr; char s[900] = "";
#define O(t, w, ch, me, kp) sprintf(s + strlen(s), " " t "=%s", op(w, ch, me, kp))
#define W(t, k) sprintf(s + strlen(s), " " t "=%s", later(k))
        if (!CASE("ws2.%s", n[i])) continue;
        CALL(hr = ws_open(2, c, 0)); g_err = SEED; if (FAILED(hr)) { ROWST("could_not_open"); NEXT_PROCESS(); }
        a = omsg(c[0]); b = omsg(c[0]);
        switch (i) {
        case 0: O("Start(a)", 0, c[0], a, NULL); O("Start(b)", 0, c[0], b, &k2); O("End(a)", 1, c[0], a, NULL); W("Start(b)_now", k2); O("Start(b)_again", 0, c[0], b, NULL); O("End(b)", 1, c[0], b, NULL); break;
        case 1: O("Start(a)", 0, c[0], a, NULL); O("Start(b)", 0, c[0], b, &k2); O("Abandon(a)", 6, c[0], a, NULL); W("Start(b)_now", k2); O("Start(b)_again", 0, c[0], b, NULL); O("End(b)", 1, c[0], b, NULL); break;
        case 2: O("Start(a)", 0, c[0], a, NULL); O("Start(b)", 0, c[0], b, &k2); O("End(a)", 1, c[0], a, NULL); O("Start(new)", 0, c[0], a = omsg(c[0]), NULL); O("End(new)", 1, c[0], a, NULL); O("peer_receives", 5, w_srv[0], msg(w_srv[0]), NULL); break;
        case 3: case 4: a = msg(c[0]); b = msg(c[0]); O("peer_sends", 4, w_srv[0], msg(w_srv[0]), NULL); O("peer_sends", 4, w_srv[0], msg(w_srv[0]), NULL); O("Start(a)", 2, c[0], a, NULL); O("Start(b)", 2, c[0], b, &k2); if (i == 3) O("End(a)", 3, c[0], a, NULL); else O("Abandon(a)", 6, c[0], a, NULL); W("Start(b)_now", k2); O("Start(b)_again", 2, c[0], b, NULL); O("End(b)", 3, c[0], b, NULL); break;
        case 5: case 6: a = msg(c[0]); b = i == 6 ? a : msg(c[0]); O("first", 5, c[0], a, &k1); O("second", 5, c[0], b, &k2); O("peer_sends", 4, w_srv[0], msg(w_srv[0]), NULL); W("first_now", k1); W("second_now", k2); O("peer_sends", 4, w_srv[0], msg(w_srv[0]), NULL); W("first_now", k1); W("second_now", k2); break;
        case 7: a = msg(c[0]); b = msg(c[0]); O("Start(a)_waits_for_a_message", 2, c[0], a, &k1); O("WsReceiveMessage", 5, c[0], b, &k2); O("peer_sends", 4, w_srv[0], msg(w_srv[0]), NULL); W("Start(a)_now", k1); W("WsReceiveMessage_now", k2); break;
        case 8: a = msg(c[0]); O("first", 4, c[0], a, NULL); O("second", 4, c[0], a, NULL); break;
        case 9: O("Start(a,channel_1)", 0, c[0], a, NULL); O("Start(b,channel_1)", 0, c[0], b, NULL); O("Start(b,channel_2)", 0, c[1], b, NULL); O("End(b,channel_2)", 1, c[1], b, NULL); break;
        }
        CALL(0); g_err = SEED; ROWST("%s; state_afterwards=%d", s, state(c[0])); NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) {
        WS_CHANNEL *c = NULL; WS_SSL_TRANSPORT_SECURITY_BINDING sb; WS_SECURITY_BINDING *sbs[1]; WS_SECURITY_DESCRIPTION sd; WS_ENDPOINT_ADDRESS ep; HRESULT hr; WS_MESSAGE *a, *b; Op *k1 = NULL, *k2 = NULL; char s[500] = "";
        if (!CASE("ws2.http.%s.second_%s", i & 1 ? "https_connect_waits" : "server_silent", i & 2 ? "WsWriteMessageStart" : "WsSendMessage")) continue;
        h_start(-1); memset(&sb, 0, sizeof sb); sb.binding.bindingType = WS_SSL_TRANSPORT_SECURITY_BINDING_TYPE; sbs[0] = &sb.binding; memset(&sd, 0, sizeof sd); sd.securityBindings = sbs; sd.securityBindingCount = 1;
        CALL(hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, i & 1 ? &sd : NULL, &c, NULL)); _snwprintf(w_url, 80, L"%ls://127.0.0.1:%d/q", i & 1 ? L"https" : L"http", h_port); memset(&ep, 0, sizeof ep); ep.url.chars = w_url; ep.url.length = (ULONG)wcslen(w_url);
        if (SUCCEEDED(hr)) hr = WsOpenChannel(c, &ep, NULL, NULL); if (FAILED(hr)) { ROWST("open=%08lX", hr); NEXT_PROCESS(); }
        a = msg(c); b = i & 2 ? omsg(c) : msg(c); O("first_send", 4, c, a, &k1); O("second", i & 2 ? 0 : 4, c, b, &k2); W("first_now", k1); O("receive", 5, c, msg(c), NULL); g_ret = 0; g_err = SEED; ROWST("%s; connections=%ld state=%d", s, h_conns, state(c)); NEXT_PROCESS();
    }
    for (i = 0; i < 4; i++) {
        static const int nk[] = { 1, 2, 3, 2 }; WS_CHANNEL_PROPERTY pr[2]; WS_ENVELOPE_VERSION ev = WS_ENVELOPE_VERSION_SOAP_1_1; WS_ADDRESSING_VERSION av = WS_ADDRESSING_VERSION_TRANSPORT; WS_PROXY_PROPERTY pp[1]; ULONG most = 1; WS_ENDPOINT_ADDRESS ep; HRESULT hr; Call_ k[3]; HANDLE t[3]; int j; char s[500] = "";
        if (!CASE("ws2.WsCall.%d_at_once_on_one_proxy%s", nk[i], i == 3 ? ".MAX_PENDING_CALLS_1" : "")) continue;
        h_start(700); pr[0].id = WS_CHANNEL_PROPERTY_ENVELOPE_VERSION; pr[0].value = &ev; pr[0].valueSize = sizeof ev; pr[1].id = WS_CHANNEL_PROPERTY_ADDRESSING_VERSION; pr[1].value = &av; pr[1].valueSize = sizeof av; pp[0].id = WS_PROXY_PROPERTY_MAX_PENDING_CALLS; pp[0].value = &most; pp[0].valueSize = sizeof most;
        CALL(hr = WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, pp, i == 3, pr, 2, &q_proxy, NULL)); _snwprintf(w_url, 80, L"http://127.0.0.1:%d/q", h_port); memset(&ep, 0, sizeof ep); ep.url.chars = w_url; ep.url.length = (ULONG)wcslen(w_url);
        if (SUCCEEDED(hr)) hr = WsOpenServiceProxy(q_proxy, &ep, NULL, NULL); if (FAILED(hr)) { ROWST("open=%08lX", hr); NEXT_PROCESS(); }
        memset(k, 0, sizeof k); for (j = 0; j < nk[i]; j++) { t[j] = CreateThread(NULL, 0, q_call, &k[j], 0, NULL); Sleep(150); } WaitForMultipleObjects((DWORD)nk[i], t, TRUE, 6000);
        for (j = 0; j < nk[i]; j++) if (!k[j].done) strcat(s, " waits"); else if (k[j].exc) sprintf(s + strlen(s), " raises_%08lX", k[j].exc); else sprintf(s + strlen(s), " %08lX(out=%d,about_%lu.%lu_s)", k[j].hr, k[j].out, (k[j].ms + 150) / 700 * 7 / 10, (k[j].ms + 150) / 700 * 7 % 10);
        memset(&k[0], 0, sizeof *k); t[0] = CreateThread(NULL, 0, q_call, &k[0], 0, NULL); WaitForSingleObject(t[0], 3000); g_ret = 0; g_exc = 0; g_err = SEED; ROWST("calls:%s; one more afterwards=%08lX; requests at the same time at most=%ld, connections=%ld", s, k[0].hr, h_most, h_conns); NEXT_PROCESS();
    }
}
#ifndef Q177_PART
static const Group groups[] = { { "ldap", grp_ldap, 0, 0, 46000 }, { "ws", grp_ws2, 0, 0, 46000 } };
int main(int argc, char **argv) { (void)main_150; if (argc == 3 && !strcmp(argv[1], "ldapcase")) return one_case(atoi(argv[2])); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440dirs"); }
#endif
