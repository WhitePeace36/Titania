/*
 * sweep470_oracle.c - suite "q1440tls13end": question 47 (row SCHR-2): TLS 1.3 after the own close_notify: Initialize- and AcceptSecurityContext once more. Connections of sweep142_oracle.c.
 */
#define main main_142
#define groups groups_142
#include "sweep142_oracle.c"
#undef main
#undef groups
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "ncrypt.lib")
#endif
static char r_[3000];
#define ADD(...) snprintf(r_ + strlen(r_), sizeof r_ - strlen(r_), __VA_ARGS__)
static LONG once(Conn *t, int server, const void *in_, DWORD n, int form)
{
    static BYTE o[TOK]; SecBuffer in[2], out; SecBufferDesc id = { SECBUFFER_VERSION, 2, NULL }, od = { SECBUFFER_VERSION, 1, NULL }; ULONG at = 0; LONG e; DWORD k; id.pBuffers = in; od.pBuffers = &out; memset(in, 0, sizeof in); in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = n; in[0].pvBuffer = (void *)in_; out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = TOK; out.pvBuffer = o;
    CALL(server ? AcceptSecurityContext(&t->sc, &t->s, form ? &id : NULL, asc_flags(t->pkg), SECURITY_NATIVE_DREP, &t->s, &od, &at, NULL) : InitializeSecurityContextW(&t->cc, &t->c, (WCHAR *)g_target, isc_flags(t->pkg), 0, SECURITY_NATIVE_DREP, form ? &id : NULL, 0, &t->c, &od, &at, NULL)); e = (LONG)g_ret; k = out.cbBuffer; if (g_exc) ADD(" EXC:%08lX", (unsigned long)g_exc); else ADD(" %08lX,%s%lu", e, k == TOK ? "untouched " : "", k == TOK ? 0 : k); if (k && k < TOK) { ADD("(%02X %02X)", o[0], o[k - 1]); memcpy(g_ct, o, k); g_cn = k; } return e;
}
static LONG down(CtxtHandle *c) { DWORD d = 1; SecBuffer b = { 4, SECBUFFER_TOKEN, NULL }; SecBufferDesc x = { SECBUFFER_VERSION, 1, NULL }; b.pvBuffer = &d; x.pBuffers = &b; return ApplyControlToken(c, &x); }
static void grp_end(int v)
{
    static const char *const wn[] = { "InitializeSecurityContext", "AcceptSecurityContext" }, *const sn[] = { "after_its_own_close_notify", "finished", "after_the_peer's_close_notify", "ApplyControlToken_twice" }, *const fn[] = { "nothing", "an_empty_token" }; int s, k, f; own_cert(); INFO("setup", "certificate=%d", g_cert != NULL); g_h = malloc(0x5000); g_d = malloc(0x5000); g_t = malloc(0x5000);
    for (s = 0; s < 2; s++) for (k = 0; k < 4; k++) for (f = 0; f < 2; f++) if (CASE("%s.%s.%s.%s", wn[s], v ? "TLS13" : "TLS12", sn[k], fn[f])) {
        LONG a; DWORD n; static BYTE m[0x5000]; r_[0] = 0; if (!connected(&C, v)) { SKIPROW("handshake"); gone(&C); continue; }
        if (k == 0 || k == 3) { a = down(s ? &C.s : &C.c); ADD("ApplyControlToken=%08lX", a); if (k == 3) ADD(",%08lX", down(s ? &C.s : &C.c)); g_cn = 0; ADD("; close_notify:"); once(&C, s, NULL, 0, 0); n = g_cn; if (n) { memcpy(m, g_ct, n); dec_bufs(m, n); g_cx = s ? &C.c : &C.s; ADD(" peer's DecryptMessage=%08lX", (LONG)c_dec()); } }
        if (k == 2) { a = down(s ? &C.c : &C.s); g_cn = 0; ADD("peer:"); once(&C, !s, NULL, 0, 0); n = g_cn; if (n) { memcpy(m, g_ct, n); dec_bufs(m, n); g_cx = s ? &C.s : &C.c; ADD(" own DecryptMessage=%08lX", (LONG)c_dec()); } }
        ADD("; again:"); once(&C, s, "", 0, f); once(&C, s, "", 0, f); memset(g_d, 'e', 64); g_cx = s ? &C.s : &C.c; enc_bufs(g_h, g_d, 64, g_t); ADD("; EncryptMessage=%08lX", (LONG)c_enc()); ADD("; again:"); once(&C, s, "", 0, f); g_ret = 0; g_exc = 0; ROWST("%s", r_); gone(&C); }
    own_cert_done();
}
static const Group groups[] = { { "end12", grp_end, 0, 0, 20000 }, { "end13", grp_end, 1, 0, 20000 } };
int main(int argc, char **argv) { (void)main_142; return frame_main(argc, argv, groups, 2, "q1440tls13end"); }
