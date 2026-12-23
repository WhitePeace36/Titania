/*
 * sweep174_oracle.c - suite "q1440tls" (question 167): SSPI calls that a program makes in the wrong order or with odd buffers.
 *   enc     EncryptMessage with a header and trailer buffer of 64 bytes, one byte more, one byte less; pointers valid and NULL
 *   order   MakeSignature, VerifySignature, EncryptMessage, DecryptMessage on unfinished, finished, deleted and wrong handles; the
 *           last two and ApplyControlToken without a descriptor
 *   feed    AcceptSecurityContext and InitializeSecurityContext with a data record on a finished connection, and after its end
 *   reneg   the server asks for a new handshake, with and without MUTUAL_AUTH
 *   ident   AcquireCredentialsHandleW with identities that name nobody
 *   late    close_notify after FreeCredentialsHandle
 *   attr    QueryContextAttributesW of a Schannel context, attribute by attribute
 * TLS in memory: helpers from sweep132_oracle.c. Frame and output: see q1440.h.
 */
#define main main_132
#define groups groups_132
#include "sweep132_oracle.c"
#undef main
#undef groups

static const char *const vn[] = { "default_version", "TLS12" };
static BYTE a_rec[0x8000], a_tok[0x10000];
static BOOL cert(void) { if (!g_cert) g_cert = own_cert(); return g_cert != NULL; }
static void end(Tls *t) { DeleteSecurityContext(&t->c); DeleteSecurityContext(&t->s); FreeCredentialsHandle(&t->cc); FreeCredentialsHandle(&t->sc); }
static void bufs(char *o, SecBuffer *b, int n) { int i; *o = 0; for (i = 0; i < n; i++) sprintf(o + strlen(o), "%s%lu:%lu", i ? "," : "", b[i].BufferType, b[i].cbBuffer); }
/* a whole record from one side to the other in a_rec; its length */
static DWORD record(Tls *t, int from_server, char fill, DWORD n)
{
    SecBuffer b[4]; CtxtHandle k = t->c; BYTE *h = a_rec, *d; DWORD r; LONG e;
    if (from_server) t->c = t->s; d = a_rec + t->z.cbHeader; memset(d, fill, n); e = enc(t, h, d, d + n, n, b); t->c = k; if (e) return 0;
    if (b[0].cbBuffer < t->z.cbHeader) memmove(a_rec + b[0].cbBuffer, d, n + b[2].cbBuffer); r = b[0].cbBuffer + b[1].cbBuffer + b[2].cbBuffer; return r;
}
static void grp_enc(int arg)
{
    static const char *const sn[] = { "exact_sizes", "64_bytes", "one_byte_more", "one_byte_less", "size_0" }, *const pn[] = { "all_valid", "header_NULL", "trailer_NULL", "header_and_trailer_NULL", "data_NULL", "data_NULL_size_0" };
    int v, s, p; (void)arg; if (!cert()) { INFO("setup", "no certificate"); return; }
    for (v = 0; v < 2; v++) for (s = 0; s < 5; s++) for (p = 0; p < 6; p++) {
        Tls t; SecBuffer b[4]; SecBufferDesc d = { SECBUFFER_VERSION, 4, NULL }; static BYTE hd[100], da[1000], tr[100]; char o[100], o2[100]; LONG nx, r2 = -1; DWORD n; LONGLONG r; DWORD x;
        if (!CASE("EncryptMessage.%s.%s.%s", vn[v], sn[s], pn[p])) continue;
        if (!handshake(&t, v)) { g_ret = t.cs; g_exc = 0; ROWST("no handshake"); continue; }
        memset(b, 0, sizeof b); memset(da, 'a', sizeof da); d.pBuffers = b;
        b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].pvBuffer = p == 1 || p == 3 ? NULL : hd; b[1].BufferType = SECBUFFER_DATA; b[1].cbBuffer = p == 5 ? 0 : 1000; b[1].pvBuffer = p >= 4 ? NULL : da; b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].pvBuffer = p == 2 || p == 3 ? NULL : tr;
        b[0].cbBuffer = s == 0 ? t.z.cbHeader : s == 1 ? 64 : s == 2 ? t.z.cbHeader + 1 : s == 3 ? t.z.cbHeader - 1 : 0; b[2].cbBuffer = s == 0 ? t.z.cbTrailer : s == 1 ? 64 : s == 2 ? t.z.cbTrailer + 1 : s == 3 ? t.z.cbTrailer - 1 : 0;
        CALL((LONG)EncryptMessage(&t.c, 0, &d, 0)); r = g_ret; x = g_exc; bufs(o, b, 4); g_exc = 0;
        QUIET(n = record(&t, 0, 'b', 300)); nx = n ? 0 : -1; if (n) QUIET(r2 = dec(&t, a_rec, n, b)); if (n) bufs(o2, b, 4); else strcpy(o2, "-");
        g_ret = r; g_exc = x; ROWST("sizes of the connection=%lu/%lu; buffers=%s; the next message: made=%s DecryptMessage=%08lX buffers=%s", t.z.cbHeader, t.z.cbTrailer, o, nx ? "no" : "yes", r2, o2); end(&t);
    }
}

/* the client's or the server's context after its first call only */
static int half(Tls *t, int v)
{
    SecBuffer in[2], out; SecBufferDesc id = { SECBUFFER_VERSION, 2, NULL }, od = { SECBUFFER_VERSION, 1, NULL }; ULONG at; SCHANNEL_CRED a; DWORD cn;
    memset(t, 0, sizeof *t); memset(&a, 0, sizeof a); a.dwVersion = SCHANNEL_CRED_VERSION; a.dwFlags = SCH_CRED_MANUAL_CRED_VALIDATION | SCH_CRED_NO_DEFAULT_CREDS; a.grbitEnabledProtocols = v ? SP_PROT_TLS1_2_CLIENT : 0;
    AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &a, NULL, NULL, &t->cc, NULL); a.dwFlags = 0; a.cCreds = 1; a.paCred = &g_cert; a.grbitEnabledProtocols = v ? SP_PROT_TLS1_2_SERVER : 0;
    AcquireCredentialsHandleW(NULL, (WCHAR *)UNISP_NAME_W, SECPKG_CRED_INBOUND, NULL, &a, NULL, NULL, &t->sc, NULL);
    id.pBuffers = in; od.pBuffers = &out; out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof a_tok; out.pvBuffer = a_tok;
    t->cs = InitializeSecurityContextW(&t->cc, NULL, (WCHAR *)L"q1440.test", ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION, 0, 0, NULL, 0, &t->c, &od, &at, NULL); cn = out.cbBuffer;
    memcpy(a_rec, a_tok, cn < sizeof a_rec ? cn : sizeof a_rec); in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = cn; in[0].pvBuffer = a_rec; memset(&in[1], 0, sizeof in[1]); out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof a_tok; out.pvBuffer = a_tok;
    t->ss = AcceptSecurityContext(&t->sc, NULL, &id, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY, 0, &t->s, &od, &at, NULL);
    return t->cs == SEC_I_CONTINUE_NEEDED && t->ss == SEC_I_CONTINUE_NEEDED;
}
static int ntlm(Tls *t, int finish)
{
    static BYTE a[8000], b[8000]; SecBuffer i1, o1; SecBufferDesc id = { SECBUFFER_VERSION, 1, NULL }, od = { SECBUFFER_VERSION, 1, NULL }; ULONG at; int k; memset(t, 0, sizeof *t); id.pBuffers = &i1; od.pBuffers = &o1;
    AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_OUTBOUND, NULL, NULL, NULL, NULL, &t->cc, NULL); AcquireCredentialsHandleW(NULL, (WCHAR *)L"NTLM", SECPKG_CRED_INBOUND, NULL, NULL, NULL, NULL, &t->sc, NULL);
    for (k = 0; k < 2; k++) {
        o1.BufferType = SECBUFFER_TOKEN; o1.cbBuffer = sizeof a; o1.pvBuffer = a; t->cs = InitializeSecurityContextW(&t->cc, k ? &t->c : NULL, NULL, ISC_REQ_CONFIDENTIALITY | ISC_REQ_INTEGRITY, 0, SECURITY_NATIVE_DREP, k ? &id : NULL, 0, &t->c, &od, &at, NULL); if (t->cs < 0) return 0;
        i1 = o1; o1.BufferType = SECBUFFER_TOKEN; o1.cbBuffer = sizeof b; o1.pvBuffer = b; t->ss = AcceptSecurityContext(&t->sc, k ? &t->s : NULL, &id, ASC_REQ_CONFIDENTIALITY | ASC_REQ_INTEGRITY, SECURITY_NATIVE_DREP, &t->s, &od, &at, NULL); if (t->ss < 0) return 0; i1 = o1;
        if (!finish) return 1;
    }
    return t->cs == 0 && t->ss == 0;
}
static void grp_order(int arg)
{
    static const char *const hn[] = { "TLS_client_unfinished", "TLS_server_unfinished", "TLS_client_finished", "TLS_server_finished", "TLS_deleted", "NTLM_client_unfinished", "NTLM_server_unfinished", "NTLM_client_finished", "NTLM_deleted", "NULL_pointer", "zero_zero", "ffffffff_ffffffff", "x_zero", "zero_x", "x_x", "a_credential_handle" };
    static const char *const fn[] = { "MakeSignature", "VerifySignature", "EncryptMessage", "DecryptMessage", "EncryptMessage.no_descriptor", "DecryptMessage.no_descriptor", "ApplyControlToken.no_descriptor", "ApplyControlToken.SHUTDOWN", "MakeSignature.no_descriptor", "VerifySignature.no_descriptor", "DeleteSecurityContext", "QueryContextAttributesW.SIZES", "ImpersonateSecurityContext", "CompleteAuthToken.no_descriptor" };
    int h, f; (void)arg; if (!cert()) { INFO("setup", "no certificate"); return; }
    for (h = 0; h < 16; h++) for (f = 0; f < 14; f++) {
        Tls t; CtxtHandle c, *p = &c; int ok = 1; SecBuffer b[4]; SecBufferDesc d = { SECBUFFER_VERSION, 2, NULL }; static BYTE m[2000], sg[200]; ULONG q = 0; char o[100]; DWORD down = 1 /* SCHANNEL_SHUTDOWN */; BYTE at[64];
        if (!CASE("%s.%s", fn[f], hn[h])) continue;
        memset(&t, 0, sizeof t); memset(&c, 0, sizeof c); memset(b, 0, sizeof b); d.pBuffers = b;
        if (h < 2) ok = half(&t, 1); else if (h < 5) ok = handshake(&t, 1); else if (h < 9) ok = ntlm(&t, h >= 7); else if (h == 15) ok = handshake(&t, 1);
        if (!ok) { g_ret = t.cs; g_exc = 0; ROWST("the context could not be made, server=%08lX", t.ss); end(&t); continue; }
        c = h == 1 || h == 3 || h == 6 ? t.s : t.c; if (h == 4 || h == 8) { DeleteSecurityContext(&t.c); } if (h == 9) p = NULL; if (h == 10) c.dwLower = c.dwUpper = 0; if (h == 11) c.dwLower = c.dwUpper = (ULONG_PTR)-1; if (h == 12) { c.dwLower = 0x12345678; c.dwUpper = 0; } if (h == 13) { c.dwLower = 0; c.dwUpper = 0x12345678; } if (h == 14) c.dwLower = c.dwUpper = 0x12345678; if (h == 15) c = t.cc;
        memset(m, 'a', sizeof m); b[0].BufferType = SECBUFFER_DATA; b[0].cbBuffer = 100; b[0].pvBuffer = m; b[1].BufferType = SECBUFFER_TOKEN; b[1].cbBuffer = 100; b[1].pvBuffer = sg;
        if ((f == 2 || f == 3) && h < 5) { d.cBuffers = 4; b[1].cbBuffer = 0; if (f == 2) { b[0].BufferType = SECBUFFER_STREAM_HEADER; b[0].cbBuffer = 13; b[0].pvBuffer = sg; b[1].BufferType = SECBUFFER_DATA; b[1].cbBuffer = 100; b[1].pvBuffer = m; b[2].BufferType = SECBUFFER_STREAM_TRAILER; b[2].cbBuffer = 100; b[2].pvBuffer = sg + 20; } else { b[1].BufferType = SECBUFFER_EMPTY; b[1].pvBuffer = NULL; } }
        if (f == 7) { d.cBuffers = 1; b[0].BufferType = SECBUFFER_TOKEN; b[0].cbBuffer = 4; b[0].pvBuffer = &down; }
        switch (f) {
        case 0: CALL((LONG)MakeSignature(p, 0, &d, 0)); break; case 1: CALL((LONG)VerifySignature(p, &d, 0, &q)); break; case 2: CALL((LONG)EncryptMessage(p, 0, &d, 0)); break; case 3: CALL((LONG)DecryptMessage(p, &d, 0, &q)); break;
        case 4: CALL((LONG)EncryptMessage(p, 0, NULL, 0)); break; case 5: CALL((LONG)DecryptMessage(p, NULL, 0, &q)); break; case 6: CALL((LONG)ApplyControlToken(p, NULL)); break; case 7: CALL((LONG)ApplyControlToken(p, &d)); break;
        case 8: CALL((LONG)MakeSignature(p, 0, NULL, 0)); break; case 9: CALL((LONG)VerifySignature(p, NULL, 0, &q)); break; case 10: CALL((LONG)DeleteSecurityContext(p)); break; case 11: CALL((LONG)QueryContextAttributesW(p, SECPKG_ATTR_SIZES, at)); break;
        case 12: CALL((LONG)ImpersonateSecurityContext(p)); RevertToSelf(); break; default: CALL((LONG)CompleteAuthToken(p, NULL)); break;
        }
        bufs(o, b, (int)d.cBuffers); ROWST("buffers=%s", f < 4 ? o : "-"); if (h != 10 || f != 10) end(&t);
    }
}

/* one call of AcceptSecurityContext (server) or InitializeSecurityContext (client) with n bytes of a_rec */
static LONG feed(Tls *t, int server, DWORD n, SecBuffer *in, DWORD *made, ULONG extra)
{
    SecBuffer out; SecBufferDesc id = { SECBUFFER_VERSION, 2, NULL }, od = { SECBUFFER_VERSION, 1, NULL }; ULONG at = 0; LONG e;
    id.pBuffers = in; od.pBuffers = &out; memset(in, 0, 2 * sizeof *in); in[0].BufferType = SECBUFFER_TOKEN; in[0].cbBuffer = n; in[0].pvBuffer = n ? a_rec : NULL; out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof a_tok; out.pvBuffer = a_tok;
    e = server ? AcceptSecurityContext(&t->sc, &t->s, n ? &id : NULL, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY | extra, 0, &t->s, &od, &at, NULL) : InitializeSecurityContextW(&t->cc, &t->c, (WCHAR *)L"q1440.test", ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY | ISC_REQ_MANUAL_CRED_VALIDATION, 0, 0, n ? &id : NULL, 0, NULL, &od, &at, NULL);
    *made = out.cbBuffer == sizeof a_tok ? 0 : out.cbBuffer; return e;
}
static LONG shut(CtxtHandle *c) { DWORD down = 1; SecBuffer b = { 4, SECBUFFER_TOKEN, NULL }; SecBufferDesc d = { SECBUFFER_VERSION, 1, NULL }; b.pvBuffer = &down; d.pBuffers = &b; return ApplyControlToken(c, &d); }
static LONG dec2(CtxtHandle *c, BYTE *p, DWORD n, SecBuffer *b) { SecBufferDesc d = { SECBUFFER_VERSION, 4, NULL }; memset(b, 0, 4 * sizeof *b); d.pBuffers = b; b[0].BufferType = SECBUFFER_DATA; b[0].cbBuffer = n; b[0].pvBuffer = p; return DecryptMessage(c, &d, 0, NULL); }
static void grp_feed(int arg)
{
    static const char *const sn[] = { "finished", "after_its_own_close_notify", "after_the_peer's_close_notify", "after_its_own_request_for_renegotiation" }, *const wn[] = { "one_data_record", "two_data_records", "half_a_data_record", "5_bytes", "a_new_ClientHello", "garbage", "nothing" };
    int v, sd, s, w; (void)arg; if (!cert()) { INFO("setup", "no certificate"); return; }
    for (v = 0; v < 2; v++) for (sd = 1; sd >= 0; sd--) for (s = 0; s < 4; s++) for (w = 0; w < 7; w++) {
        Tls t, u; SecBuffer in[2], b[4]; DWORD n = 0, made = 0, m2, x; char o[60], o2[60] = "-", o3[60] = "-"; LONG pre = 0, d1 = -1, d2 = -1; LONGLONG r; CtxtHandle *me; BYTE keep[3000];
        if (s == 3 && !sd) continue;
        if (!CASE("%s.%s.%s.%s", sd ? "AcceptSecurityContext" : "InitializeSecurityContext", vn[v], sn[s], wn[w])) continue;
        if (!handshake(&t, v)) { g_ret = t.cs; g_exc = 0; ROWST("no handshake"); continue; }
        me = sd ? &t.s : &t.c;
        if (s == 1) { pre = shut(me); if (!pre) pre = feed(&t, sd, 0, in, &m2, 0); }
        if (s == 2) { pre = shut(sd ? &t.c : &t.s); if (!pre) pre = feed(&t, !sd, 0, in, &m2, 0); memcpy(a_rec, a_tok, m2 < 0x1000 ? m2 : 0); pre = dec2(me, a_rec, m2, b); }
        if (s == 3) pre = feed(&t, sd, 0, in, &m2, 0);
        if (w <= 3) { n = record(&t, !sd, 'x', 1000); if (w == 1) { memcpy(keep, a_rec, n); m2 = n; n = record(&t, !sd, 'y', 500); memmove(a_rec + m2, a_rec, n); memcpy(a_rec, keep, m2); n += m2; } if (w == 2) n /= 2; if (w == 3) n = 5; }
        if (w == 4) { half(&u, v); end(&u); for (n = 5 + a_rec[3] * 256u + a_rec[4]; 0;) {} } if (w == 5) { memset(a_rec, 'g', 300); n = 300; }
        if (w <= 5 && !n) { g_ret = 0; g_exc = 0; ROWST("before=%08lX; the peer cannot make a record any more", pre); end(&t); continue; }
        memcpy(keep, a_rec, n < sizeof keep ? n : 0); CALL(feed(&t, sd, n, in, &made, 0)); r = g_ret; x = g_exc; bufs(o, in, 2);
        if (w <= 2) { memcpy(a_rec, keep, n); QUIET(d1 = dec2(me, a_rec, n, b)); bufs(o2, b, 4); QUIET(m2 = record(&t, !sd, 'z', 700)); if (m2) { QUIET(d2 = dec2(me, a_rec, m2, b)); bufs(o3, b, 4); } }
        g_ret = r; g_exc = x; ROWST("before=%08lX record=%lu input afterwards=%s output=%lu bytes; the same bytes to DecryptMessage=%08lX buffers=%s; the next record=%08lX buffers=%s", pre, n, o, made, d1, o2, d2, o3); end(&t);
    }
}
static void grp_reneg(int arg)
{
    int v, m, w; (void)arg; if (!cert()) { INFO("setup", "no certificate"); return; }
    for (v = 0; v < 2; v++) for (m = 0; m < 2; m++) for (w = 0; w < 2; w++) {
        Tls t; SecBuffer in[2], b[4]; DWORD cn = 0, sn = 0; LONG a, c = 1, s = 1, e = 0; char o[900] = "", q[60]; int i; ULONG ex = m ? ASC_REQ_MUTUAL_AUTH : 0; PCCERT_CONTEXT pc = NULL;
        if (!CASE("%s.%s.%s", vn[v], m ? "MUTUAL_AUTH" : "no_MUTUAL_AUTH", w ? "the_client_starts" : "the_server_starts")) continue;
        if (!handshake(&t, v)) { g_ret = t.cs; g_exc = 0; ROWST("no handshake"); continue; }
        if (!w) { CALL(feed(&t, 1, 0, in, &sn, ex)); a = (LONG)g_ret; sprintf(o, " server: %08lX %lu bytes", a, sn); memcpy(a_rec, a_tok, sn < sizeof a_rec ? sn : 0); if (sn) { e = dec2(&t.c, a_rec, sn, b); bufs(q, b, 4); sprintf(o + strlen(o), "; client's DecryptMessage %08lX %s", e, q); } CALL(feed(&t, 0, 0, in, &cn, 0)); }
        else CALL(feed(&t, 0, 0, in, &cn, 0));
        c = (LONG)g_ret; sprintf(o + strlen(o), "; client: %08lX %lu bytes", c, cn);
        for (i = 0; i < 6 && cn && c >= 0 && s >= 0; i++) {
            memcpy(a_rec, a_tok, cn < sizeof a_rec ? cn : 0); if (a_rec[0] == 0x17 || !i) { memcpy(a_tok, a_rec, cn); e = dec2(&t.s, a_rec, cn, b); bufs(q, b, 4); sprintf(o + strlen(o), "; server's DecryptMessage %08lX %s", e, q); if (e != SEC_I_RENEGOTIATE) break; if (b[1].BufferType == SECBUFFER_EXTRA || b[2].BufferType == SECBUFFER_EXTRA || b[3].BufferType == SECBUFFER_EXTRA) memcpy(a_rec, a_tok, cn); }
            s = feed(&t, 1, cn, in, &sn, ex); sprintf(o + strlen(o), "; server: %08lX %lu", s, sn); if (!sn || s < 0) break; memcpy(a_rec, a_tok, sn < sizeof a_rec ? sn : 0); c = feed(&t, 0, sn, in, &cn, 0); sprintf(o + strlen(o), "; client: %08lX %lu", c, cn);
            if (c == SEC_I_INCOMPLETE_CREDENTIALS) { memcpy(a_rec, a_tok, 0); c = feed(&t, 0, sn, in, &cn, 0); sprintf(o + strlen(o), "; client again: %08lX %lu", c, cn); }
        }
        e = QueryContextAttributesW(&t.s, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &pc); g_ret = s; g_exc = 0; ROWST("(the server's last answer)%s; client certificate at the server: %08lX", o, e); end(&t);
    }
}
static void grp_ident(int arg)
{
    static const char *const pk[] = { "Schannel", "Microsoft Unified Security Protocol Provider", "NTLM", "Negotiate", "WDigest" }, *const in[] = { "none", "all_zero", "only_flag_UNICODE", "only_flag_ANSI", "only_flags_3", "domain_only", "user_only", "user_domain_password", "user_pointer_length_0", "user_length_5_pointer_NULL", "password_only" };
    int p, i, d; (void)arg;
    for (p = 0; p < 5; p++) for (d = 0; d < 2; d++) for (i = 0; i < 11; i++) {
        SEC_WINNT_AUTH_IDENTITY_W a; CredHandle c; WCHAR w[60]; SecPkgCredentials_NamesW nm = { NULL }; LONG q = 0; TimeStamp ts;
        if (!CASE("%s.%s.%s", p == 1 ? "UNISP_NAME" : pk[p], d ? "INBOUND" : "OUTBOUND", in[i])) continue;
        memset(&a, 0, sizeof a); memset(&c, 0, sizeof c); _snwprintf(w, 60, L"%hs", pk[p]);
        if (i == 2 || (i >= 5 && i <= 10)) a.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE; if (i == 3) a.Flags = SEC_WINNT_AUTH_IDENTITY_ANSI; if (i == 4) a.Flags = 3;
        if (i == 5 || i == 7) { a.Domain = (unsigned short *)L"dom"; a.DomainLength = 3; } if (i == 6 || i == 7) { a.User = (unsigned short *)L"user"; a.UserLength = 4; } if (i == 7 || i == 10) { a.Password = (unsigned short *)L"pass"; a.PasswordLength = 4; } if (i == 8) a.User = (unsigned short *)L"user"; if (i == 9) a.UserLength = 5;
        CALL((LONG)AcquireCredentialsHandleW(NULL, w, d ? SECPKG_CRED_INBOUND : SECPKG_CRED_OUTBOUND, NULL, i ? &a : NULL, NULL, NULL, &c, &ts));
        if (!g_ret && !g_exc) { QUIET(q = QueryCredentialsAttributesW(&c, SECPKG_CRED_ATTR_NAMES, &nm)); ROWST("NAMES=%08lX%s", q, q ? "" : !nm.sUserName ? " NULL" : wcsstr(nm.sUserName, L"user") ? " the given user" : *nm.sUserName ? " a name" : " empty"); FreeCredentialsHandle(&c); } else ROWST(NULL);
    }
}
static void grp_late(int arg)
{
    static const char *const wn[] = { "credentials_still_there", "after_FreeCredentialsHandle", "credentials_pointer_NULL", "credentials_zero_zero", "other_credentials" };
    int v, sd, w; (void)arg; if (!cert()) { INFO("setup", "no certificate"); return; }
    for (v = 0; v < 2; v++) for (sd = 0; sd < 2; sd++) for (w = 0; w < 5; w++) {
        Tls t; SecBuffer out, b[4]; SecBufferDesc od = { SECBUFFER_VERSION, 1, NULL }; ULONG at = 0; LONG a, e = -1; CredHandle c, *cp = &c; DWORD n, x; LONGLONG r;
        if (!CASE("%s.close_notify.%s.%s", sd ? "AcceptSecurityContext" : "InitializeSecurityContext", vn[v], wn[w])) continue;
        if (!handshake(&t, v)) { g_ret = t.cs; g_exc = 0; ROWST("no handshake"); continue; }
        a = shut(sd ? &t.s : &t.c); c = sd ? t.sc : t.cc; if (w == 1) FreeCredentialsHandle(sd ? &t.sc : &t.cc); if (w == 2) cp = NULL; if (w == 3) c.dwLower = c.dwUpper = 0; if (w == 4) c = sd ? t.cc : t.sc;
        od.pBuffers = &out; out.BufferType = SECBUFFER_TOKEN; out.cbBuffer = sizeof a_tok; out.pvBuffer = a_tok;
        if (sd) CALL((LONG)AcceptSecurityContext(cp, &t.s, NULL, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY, 0, NULL, &od, &at, NULL)); else CALL((LONG)InitializeSecurityContextW(cp, &t.c, NULL, ISC_REQ_STREAM | ISC_REQ_CONFIDENTIALITY, 0, 0, NULL, 0, NULL, &od, &at, NULL));
        r = g_ret; x = g_exc; n = out.cbBuffer == sizeof a_tok ? 0 : out.cbBuffer; if (n && n < 500) { memcpy(a_rec, a_tok, n); QUIET(e = dec2(sd ? &t.c : &t.s, a_rec, n, b)); }
        g_ret = r; g_exc = x; ROWST("ApplyControlToken=%08lX output=%lu bytes, first byte %02x; the peer's DecryptMessage=%08lX", a, n, n ? a_tok[0] : 0, e); DeleteSecurityContext(&t.c); DeleteSecurityContext(&t.s); if (w != 1 || sd) FreeCredentialsHandle(&t.cc); if (w != 1 || !sd) FreeCredentialsHandle(&t.sc);
    }
}
static void grp_attr(int arg)
{
    static const char *const hn[] = { "client_finished", "server_finished", "client_unfinished", "server_unfinished" }; int h, a, v; (void)arg; if (!cert()) { INFO("setup", "no certificate"); return; }
    for (v = 1; v >= 0; v--) for (h = 0; h < (v ? 4 : 2); h++) for (a = 0; a < 0x28; a++) {
        static Tls t; static int have = -1; static union { BYTE b[1000]; SecPkgContext_NamesW n; ULONG_PTR p[4]; } u, u2; int i, top; LONG ea; char s[80] = "";
        if (!CASE("QueryContextAttributesW.%s.%s.%02x", vn[v], hn[h], a)) continue;
        if (have != h + 4 * v) { if (h < 2 ? !handshake(&t, v) : !half(&t, v)) { g_ret = t.cs; g_exc = 0; ROWST("no context"); continue; } have = h + 4 * v; }
        memset(&u, 0xCC, sizeof u); CALL((LONG)QueryContextAttributesW(h & 1 ? &t.s : &t.c, (ULONG)a, &u)); memset(&u2, 0xCC, sizeof u2); QUIET(ea = QueryContextAttributesA(h & 1 ? &t.s : &t.c, (ULONG)a, &u2)); for (top = sizeof u; top > 0 && u.b[top - 1] == 0xCC; top--) {}
        if (a == 1 && !g_ret && !g_exc) { if (!u.n.sUserName) strcpy(s, " name=NULL"); else { strcpy(s, " name="); for (i = 0; i < 60 && u.n.sUserName[i]; i++) { s[6 + i] = u.n.sUserName[i] < 127 ? (char)u.n.sUserName[i] : '?'; s[7 + i] = 0; } } }
        ROWST("QueryContextAttributesA=%08lX written=%d bytes%s", ea, top, s);
    }
}

static const Group groups[] = {
    { "enc", grp_enc, 0, 0, 15000 }, { "order", grp_order, 0, 0, 20000 }, { "feed", grp_feed, 0, 0, 20000 }, { "reneg", grp_reneg, 0, 0, 10000 }, { "ident", grp_ident, 0, 0, 10000 }, { "late", grp_late, 0, 0, 10000 }, { "attr", grp_attr, 0, 0, 10000 },
};
int main(int argc, char **argv) { int r = frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440tls"); (void)main_132; if (g_cert) own_cert_done(); return r; }
