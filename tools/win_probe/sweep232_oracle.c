/*
 * sweep232_oracle.c - suite "q1440secsock": question 269.
 *   sock     (a) WSASetSocketSecurity, WSAQuerySocketSecurity, WSASetSocketPeerTargetName, WSAImpersonateSocketPeer on sockets of 127.0.0.1
 *   mutual   (b) a Schannel server that asks for the client's certificate: none or a self-signed one, with and without SCH_CRED_MANUAL_CRED_VALIDATION
 * TLS in memory: helpers from sweep132_oracle.c. Frame and output: see q1440.h.
 */
#define main main_132
#define groups groups_132
#include "sweep132_oracle.c"
#undef main
#undef groups
#include <winsock2.h>
#include <ws2tcpip.h>
#ifdef _MSC_VER
#pragma comment(lib, "ws2_32.lib")
#endif
static char x_o[4000]; static volatile LONG x_waits;
#define SAY(...) snprintf(x_o + strlen(x_o), sizeof x_o - strlen(x_o), __VA_ARGS__)
typedef struct { int protocol; ULONG flags; } QSet; typedef struct { int protocol; ULONG flags; UINT64 app, machine; } QInfo; typedef struct { int protocol; SOCKADDR_STORAGE peer; ULONG mask; } QTempl; typedef struct { int protocol; SOCKADDR_STORAGE peer; ULONG len; WCHAR name[32]; } QTarget;
typedef INT(WSAAPI *set_t)(SOCKET, const void *, ULONG, void *, void *); typedef INT(WSAAPI *query_t)(SOCKET, const void *, ULONG, void *, ULONG *, void *, void *); typedef INT(WSAAPI *imp_t)(SOCKET, const struct sockaddr *, ULONG); typedef INT(WSAAPI *rev_t)(void);
static set_t p_set, p_target; static query_t p_query; static imp_t p_imp; static rev_t p_rev; static struct sockaddr_in to; static int c_when, c_how;
#define SOCKCALL(name, expr) do { WSASetLastError(0x1440); CALL(expr); { int e_ = g_err; if (g_exc) SAY("%s=raised_%08lX ", name, (unsigned long)g_exc); else if (!g_ret) SAY("%s=0 ", name); else SAY("%s=%lld(%d) ", name, (long long)g_ret, e_); } } while (0)
static void query(SOCKET s, const char *n) { QInfo q; ULONG len = sizeof q; char t[60]; memset(&q, 0x55, sizeof q); SOCKCALL(n, p_query(s, NULL, 0, &q, &len, NULL, NULL)); if (!g_exc && !g_ret) SAY("[protocol=%d flags=%lX app_token=%d machine_token=%d length=%lu] ", q.protocol, q.flags, q.app != 0, q.machine != 0, len); len = 0; sprintf(t, "%s(length_0)", n); SOCKCALL(t, p_query(s, NULL, 0, NULL, &len, NULL, NULL)); SAY("[length=%lu] ", len); }
static DWORD WINAPI sock_case(void *p)
{
    static const QSet st[] = { { 0, 0 }, { 0, 0 }, { 0, 1 }, { 0, 2 }, { 1, 0 }, { 1, 1 }, { 2, 0 }, { 99, 0 }, { 0, 0x80 } }; SOCKET s = socket(AF_INET, c_when == 2 ? SOCK_DGRAM : SOCK_STREAM, 0); char b[8] = "data"; QTarget t; (void)p;
#define SETIT if (c_how < 10) SOCKCALL("WSASetSocketSecurity", p_set(s, c_how ? &st[c_how] : NULL, c_how ? (ULONG)sizeof st[0] : 0, NULL, NULL)); else if (c_how == 10) SOCKCALL("WSASetSocketSecurity(length_4)", p_set(s, &st[1], 4, NULL, NULL)); else if (c_how == 11) { memset(&t, 0, sizeof t); memcpy(&t.peer, &to, sizeof to); wcscpy(t.name, L"host/q1440"); t.len = 10; SOCKCALL("WSASetSocketPeerTargetName", p_target(s, &t, sizeof t, NULL, NULL)); }
    if (c_when != 1) { SETIT query(s, "WSAQuerySocketSecurity"); } SOCKCALL("connect", connect(s, (struct sockaddr *)&to, sizeof to)); if (c_when == 1) { query(s, "WSAQuerySocketSecurity_before"); SETIT }
    query(s, "WSAQuerySocketSecurity_connected"); SOCKCALL("WSAImpersonateSocketPeer", p_imp(s, NULL, 0)); if (!g_ret && !g_exc) p_rev(); SOCKCALL("WSAImpersonateSocketPeer(address)", p_imp(s, (struct sockaddr *)&to, sizeof to)); if (!g_ret && !g_exc) p_rev(); SOCKCALL("WSARevertImpersonation", p_rev()); CALL(send(s, b, 4, 0)); SAY("send=%lld ", (long long)g_ret); closesocket(s); return 0;
}
static void grp_sock(int arg)
{
    static const char *const wn[] = { "before_connect", "connected", "udp" }, *const hn[] = { "WSASetSocketSecurity.NULL", "WSASetSocketSecurity.DEFAULT_flags_0", "WSASetSocketSecurity.DEFAULT_GUARANTEE_ENCRYPTION", "WSASetSocketSecurity.DEFAULT_ALLOW_INSECURE", "WSASetSocketSecurity.IPSEC_flags_0", "WSASetSocketSecurity.IPSEC_GUARANTEE_ENCRYPTION", "WSASetSocketSecurity.IPSEC2_flags_0", "WSASetSocketSecurity.protocol_99", "WSASetSocketSecurity.flags_80", "nothing", "WSASetSocketSecurity.length_4", "WSASetSocketPeerTargetName" };
    HMODULE f = LoadLibraryW(L"fwpuclnt.dll"); WSADATA wd; SOCKET l, u; int al = sizeof to; (void)arg; WSAStartup(0x202, &wd); if (!f) { INFO("dll", "missing"); return; } p_set = (set_t)GET(f, "WSASetSocketSecurity"); p_target = (set_t)GET(f, "WSASetSocketPeerTargetName"); p_query = (query_t)GET(f, "WSAQuerySocketSecurity"); p_imp = (imp_t)GET(f, "WSAImpersonateSocketPeer"); p_rev = (rev_t)GET(f, "WSARevertImpersonation");
    if (!p_set || !p_target || !p_query || !p_imp || !p_rev) { INFO("exports", "missing: %d %d %d %d %d", !p_set, !p_target, !p_query, !p_imp, !p_rev); return; }
    memset(&to, 0, sizeof to); to.sin_family = AF_INET; to.sin_addr.s_addr = htonl(INADDR_LOOPBACK); l = socket(AF_INET, SOCK_STREAM, 0); bind(l, (struct sockaddr *)&to, sizeof to); getsockname(l, (struct sockaddr *)&to, &al); listen(l, 50); u = socket(AF_INET, SOCK_DGRAM, 0); bind(u, (struct sockaddr *)&to, sizeof to);
    for (c_when = 0; c_when < 3; c_when++) for (c_how = 0; c_how < 12; c_how++) if (CASE("%s.%s", wn[c_when], hn[c_how])) { HANDLE t; x_o[0] = 0; t = CreateThread(NULL, 0, sock_case, NULL, 0, NULL); x_waits = WaitForSingleObject(t, 5000) != 0; if (x_waits) SAY("WAITS_over_5_s"); g_ret = 0; g_exc = 0; ROWST("%s", x_o); if (x_waits) NEXT_PROCESS(); }
}
static void grp_mutual(int arg)
{
    static const char *const cn[] = { "no_certificate", "self_signed_certificate", "no_certificate.default_credentials_flag" }, *const sn[] = { "server_flags_0", "server_MANUAL_CRED_VALIDATION", "server_NO_SYSTEM_MAPPER" }, *const pn[] = { "TLS_default", "TLS_1.2", "TLS_1.3" }; static BYTE cb[0x10000], sb[0x10000]; int c, s, v, i, asks; (void)arg;
    if (!(g_cert = own_cert())) { INFO("setup", "no certificate"); return; }
    for (v = 0; v < 3; v++) for (c = 0; c < 3; c++) for (s = 0; s < 3; s++) for (asks = 1; asks >= 0; asks--) if (CASE("%s.%s.%s%s", pn[v], cn[c], sn[s], asks ? "" : ".not_asked")) {
        Tls t; SCHANNEL_CRED a; DWORD kn = 0, rn = 0; int hc = 0, hs = 0; PCCERT_CONTEXT pc = NULL; LONG e; ULONG at; SecPkgContext_ConnectionInfo ci; x_o[0] = 0; memset(&t, 0, sizeof t); memset(&a, 0, sizeof a); a.dwVersion = SCHANNEL_CRED_VERSION; a.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | (c == 2 ? 0 : SCH_CRED_NO_DEFAULT_CREDS); a.grbitEnabledProtocols = v == 1 ? SP_PROT_TLS1_2_CLIENT : v == 2 ? 0x2000 : 0; if (c == 1) { a.cCreds = 1; a.paCred = &g_cert; }
        t.cs = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &a, NULL, NULL, &t.cc, NULL); a.dwFlags = s == 1 ? SCH_CRED_MANUAL_CRED_VALIDATION : s == 2 ? SCH_CRED_NO_SYSTEM_MAPPER : 0; a.cCreds = 1; a.paCred = &g_cert; a.grbitEnabledProtocols = v == 1 ? SP_PROT_TLS1_2_SERVER : v == 2 ? 0x1000 : 0;
        t.ss = AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &a, NULL, NULL, &t.sc, NULL); if (t.cs || t.ss) { g_exc = 0; g_ret = t.cs ? t.cs : t.ss; ROWST("AcquireCredentialsHandleW: client=%08lX server=%08lX", t.cs, t.ss); continue; }
        t.cs = t.ss = SEC_I_CONTINUE_NEEDED;
        for (i = 0; i < 12; i++) {
            SecBuffer in[2], out; SecBufferDesc id = { SECBUFFER_VERSION, 2, NULL }, od = { SECBUFFER_VERSION, 1, NULL }; id.pBuffers = in; od.pBuffers = &out;
            if (!hc || kn) { in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = kn; in[0].pvBuffer = sb; memset(&in[1], 0, sizeof in[1]); out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof cb; out.pvBuffer = cb; t.cs = InitializeSecurityContextW(&t.cc, hc ? &t.c : NULL, (WCHAR *)L"q1440.test", ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION, 0, 0, hc ? &id : NULL, 0, &t.c, &od, &at, NULL); SAY("client=%08lX ", t.cs); if (t.cs == SEC_I_INCOMPLETE_CREDENTIALS) { in[0].cbBuffer = kn; in[0].BufferType = SECBUFFER_TOKEN; in[0].pvBuffer = sb; memset(&in[1], 0, sizeof in[1]); out.cbBuffer = sizeof cb; out.pvBuffer = cb; out.BufferType = SECBUFFER_TOKEN; t.cs = InitializeSecurityContextW(&t.cc, &t.c, (WCHAR *)L"q1440.test", ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION, 0, 0, &id, 0, &t.c, &od, &at, NULL); SAY("client_again=%08lX ", t.cs); } hc = 1; kn = 0; rn = t.cs < 0 ? 0 : out.cbBuffer; if (t.cs < 0) break; }
            if (!rn) break; in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = rn; in[0].pvBuffer = cb; memset(&in[1], 0, sizeof in[1]); out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof sb; out.pvBuffer = sb;
            at = 0; t.ss = AcceptSecurityContext(&t.sc, hs ? &t.s : NULL, &id, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY | (asks ? ASC_REQ_MUTUAL_AUTH : 0), 0, &t.s, &od, &at, NULL); hs = 1; rn = 0; SAY("server=%08lX%s ", t.ss, t.ss == 0 ? at & ASC_RET_MUTUAL_AUTH ? "(MUTUAL_AUTH)" : "(no_MUTUAL_AUTH)" : ""); if (t.ss < 0) { SAY("token_with_the_failure=%s ", at & ASC_RET_EXTENDED_ERROR ? "yes(EXTENDED_ERROR)" : out.cbBuffer && out.cbBuffer != sizeof sb ? "yes" : "no"); break; } kn = out.cbBuffer; if (in[1].BufferType == SECBUFFER_EXTRA) { memmove(cb, cb + (in[0].cbBuffer ? in[0].cbBuffer : 0), 0); SAY("extra "); }
        }
        if (hs && t.ss == 0) { e = QueryContextAttributesW(&t.s, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &pc); SAY("REMOTE_CERT_CONTEXT=%08lX(%s) ", e, !pc ? "NULL" : pc->cbCertEncoded == g_cert->cbCertEncoded && !memcmp(pc->pbCertEncoded, g_cert->pbCertEncoded, pc->cbCertEncoded) ? "the_client's" : "another"); memset(&ci, 0, sizeof ci); if (!QueryContextAttributesW(&t.s, SECPKG_ATTR_CONNECTION_INFO, &ci)) SAY("protocol=%lX ", ci.dwProtocol); QUIET(e = (LONG)QueryContextAttributesW(&t.c, SECPKG_ATTR_STREAM_SIZES, &t.z)); if (!t.cs && !e) { SecBuffer b[4]; static BYTE r[1000]; memset(r, 'd', sizeof r); e = enc(&t, r, r + t.z.cbHeader, r + t.z.cbHeader + 50, 50, b); SAY("client_encrypts=%08lX ", e); if (!e) { e = dec(&t, r, b[0].cbBuffer + 50 + b[2].cbBuffer, b); SAY("server_decrypts=%08lX ", e); } } }
        g_exc = 0; g_ret = t.ss; ROWST("%s", x_o); if (hc) DeleteSecurityContext(&t.c); if (hs) DeleteSecurityContext(&t.s); FreeCredentialsHandle(&t.cc); FreeCredentialsHandle(&t.sc); if (pc) CertFreeCertificateContext(pc);
    }
    own_cert_done();
}
static const Group groups[] = { { "sock", grp_sock, 0, 0, 40000 }, { "mutual", grp_mutual, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)main_132; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440secsock"); }
