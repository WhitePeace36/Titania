/*
 * sweep226_oracle.c - suite "q1440ldap3": questions 265, 266, 267 and 296, wldap32 against small servers of its own on 127.0.0.1 and 127.0.0.2.
 *   Every case is a process of its own with its own servers ("ldapcase N"), all at the same time; a row lists the client's calls in order and
 *   what the servers saw. "B" is the server on 127.0.0.2 with the same port, "udp" a datagram to that port on 127.0.0.1.
 * TLS server and client helpers: sweep177_oracle.c. Frame and output: see q1440.h.
 */
#define Q177_PART
#include "sweep177_oracle.c"

/* what the server does: set before the client starts */
static volatile LONG z_bye;       /* close_notify: 0 no answer, 1 answered, connection stays, 2 answered and closed */
static volatile LONG z_refuse;    /* binds from this one on get 49; 0 never */
static volatile LONG z_notice;    /* StartTLS: 1 a notice of disconnection, 2 the notice and the end */
static volatile LONG z_slow;      /* a bind: 1 answered after a second, 2 the end after a second */
static volatile LONG z_drop;      /* so many of the next compares get the end of the connection in place of an answer */
static int z_port2;        /* not 0: B is this port of 127.0.0.1 */
static volatile LONG z_binds; static LONG z_conns[2];
typedef struct { Srv *v; SOCKET s; int b; } ZStart;
static int z_shut(Conn *c)
{
    DWORD t = SCHANNEL_SHUTDOWN; SecBuffer b = { sizeof t, SECBUFFER_TOKEN, &t }, out; SecBufferDesc d = { SECBUFFER_VERSION, 1, &b }, od = { SECBUFFER_VERSION, 1, &out }; ULONG at; if (ApplyControlToken(&c->x, &d)) return 0; memset(&out, 0, sizeof out); out.BufferType = SECBUFFER_TOKEN;
    if (AcceptSecurityContext(&y_cred, &c->x, NULL, ASC_REQ_STREAM | ASC_REQ_CONFIDENTIALITY | ASC_REQ_ALLOCATE_MEMORY, 0, NULL, &od, &at, NULL) < 0 || !out.cbBuffer) return 0; send(c->s, out.pvBuffer, (int)out.cbBuffer, 0); FreeContextBuffer(out.pvBuffer); return 1;
}
static DWORD WINAPI zconn(void *p)
{
    ZStart *st = p; Srv *v = st->v; Conn c; char no[8]; BOOL nd = TRUE; BYTE h[2], x[4]; int e = 1; static const char oid[] = "1.3.6.1.4.1.1466.20037";
    sprintf(no, "%s%ld", st->b ? "B" : "", InterlockedIncrement(&z_conns[st->b])); memset(&c, 0, sizeof c); c.s = st->s; v->last = st->s; setsockopt(c.s, IPPROTO_TCP, TCP_NODELAY, (char *)&nd, sizeof nd); ynote(v, " %s:connected", no);
    if (v->ldaps) { char f0 = 0; if (recv(c.s, &f0, 1, MSG_PEEK) > 0 && f0 != 0x16) ynote(v, " %s:first_byte_%02X", no, (BYTE)f0); e = tls_on(&c); ynote(v, " %s:%s", no, e ? "tls" : "tls_fails"); if (!e) { closesocket(c.s); return 0; } }
again:
    for (;;) {
        DWORD len, i, k; int idn; BYTE *m, op, *q; const char *how = c.tls ? "" : "(clear)";
        if (!c.tls) { char f; int r = recv(c.s, &f, 1, MSG_PEEK); if (r <= 0) { e = 0; break; } if (f == 0x16) { e = tls_on(&c); ynote(v, " %s:%s", no, e ? "tls_without_a_request" : "tls_without_a_request_fails"); if (!e) goto out; continue; } }
        if ((e = rd(&c, h, 2)) != 1) break; if (h[0] != 0x30) { ynote(v, " %s:first_byte_%02X%s", no, h[0], how); break; }
        len = h[1]; if (len & 0x80) { k = len & 0x7F; if (k > 4 || rd(&c, x, k) != 1) break; for (len = 0, i = 0; i < k; i++) len = len << 8 | x[i]; } if (len > (1u << 20) || !(m = malloc(len + 1))) break; if (rd(&c, m, len) != 1) { free(m); ynote(v, " %s:half_a_request", no); break; }
        idn = m[1]; op = m[2 + idn]; q = m + 2;
        switch (op) {
        case 0x60: { LONG n = InterlockedIncrement(&z_binds); int no_ = z_refuse && n >= z_refuse; ynote(v, " %s:bind_%s%s%s", no, has_text(m, len, "secret") ? "PASSWORD" : has_text(m, len, "first") && !has_text(m, len, "SPNEGO") ? "first" : has_text(m, len, "EXTERNAL") ? "EXTERNAL" : has_text(m, len, "SPNEGO") ? "SPNEGO" : has_text(m, len, "NTLM") ? "NTLM" : "anonymous", how, no_ ? "_refused_with_49" : ""); if (z_slow) Sleep(1000); if (z_slow == 2) { ynote(v, " %s:the_server_closes", no); free(m); e = 0; goto out; } answer(&c, q, idn, 0x61, (BYTE)(no_ ? 49 : 0), 0); break; }
        case 0x42: ynote(v, " %s:unbind%s", no, how); break; case 0x63: ynote(v, " %s:search%s", no, how); if (!v->hold) answer(&c, q, idn, 0x65, 0, 0); break; case 0x6E: ynote(v, " %s:compare%s", no, how); if (z_drop > 0) { InterlockedDecrement(&z_drop); ynote(v, " %s:the_server_closes", no); free(m); e = 0; goto out; } answer(&c, q, idn, 0x6F, 6, 0); break; case 0x50: ynote(v, " %s:abandon%s", no, how); break;
        case 0x77: ynote(v, " %s:%s%s", no, has_text(m, len, oid) ? "StartTLS" : "extended", how); if (v->mode == X_SILENT) break;
            if (z_notice) { static const BYTE nt[] = { 0x30, 0x24, 2, 1, 0, 0x78, 0x1F, 10, 1, 52, 4, 0, 4, 0, 0x8A, 0x16, '1', '.', '3', '.', '6', '.', '1', '.', '4', '.', '1', '.', '1', '4', '6', '6', '.', '2', '0', '0', '3', '6' }; wr(&c, nt, sizeof nt); ynote(v, " %s:notice_of_disconnection_sent", no); if (z_notice == 2) { free(m); e = 0; goto out; } break; }
            answer(&c, q, idn, 0x78, v->mode == X_REFUSE ? 2 : 0, 0); if (v->mode == X_REFUSE) break; { char f = 0; int r = recv(c.s, &f, 1, MSG_PEEK); if (r <= 0) { free(m); e = 0; goto out; } if (f != 0x16) { ynote(v, " %s:no_hello_but_byte_%02X", no, (BYTE)f); break; } } e = tls_on(&c); ynote(v, " %s:%s", no, e == 1 ? "tls" : "no_tls_hello"); if (!e) { free(m); goto out; } break;
        default: ynote(v, " %s:op%02X%s", no, op, how); }
        free(m);
    }
out:
    if (e == -1) { ynote(v, " %s:close_notify", no); if (z_bye) { int ok = z_shut(&c); ynote(v, ok ? "(answered)" : "(answer_failed)"); if (z_bye == 1) { c.tls = 0; c.rn = c.pn = c.po = 0; goto again; } } }
    ynote(v, " %s:end", no); closesocket(c.s); return 0;
}
typedef struct { Srv *v; SOCKET l; int b; } ZSrv;
static DWORD WINAPI zsrv(void *p) { ZSrv *z = p; SOCKET s; while ((s = accept(z->l, NULL, NULL)) != INVALID_SOCKET) { ZStart *t = malloc(sizeof *t); t->v = z->v; t->s = s; t->b = z->b; CloseHandle(CreateThread(NULL, 0, zconn, t, 0, NULL)); } return 0; }
static DWORD WINAPI zudp(void *p) { ZSrv *z = p; char b[2000]; struct sockaddr_in f; int fl = sizeof f, r; while ((r = recvfrom(z->l, b, sizeof b, 0, (struct sockaddr *)&f, &fl)) >= 0) { int idn = r > 4 ? b[3] : 0; BYTE op = r > 5 + idn ? (BYTE)b[4 + idn] : 0, m[40]; int n = 0; ynote(z->v, " udp:op%02X%s%s", op, has_text((BYTE *)b, (DWORD)r, "secret") ? "_PASSWORD" : "", (BYTE)b[0] == 0x16 ? "_tls_hello" : ""); if (op == 0x60 || op == 0x77 || op == 0x63) { m[n++] = 0x30; m[n++] = (BYTE)(11 + idn); m[n++] = 2; m[n++] = (BYTE)idn; memcpy(m + n, b + 4, (size_t)idn); n += idn; m[n++] = op == 0x60 ? 0x61 : op == 0x77 ? 0x78 : 0x65; m[n++] = 7; m[n++] = 10; m[n++] = 1; m[n++] = 0; m[n++] = 4; m[n++] = 0; m[n++] = 4; m[n++] = 0; sendto(z->l, (char *)m, n, 0, (struct sockaddr *)&f, fl); } fl = sizeof f; } return 0; }
static void z_listen(Srv *v, int b) { static ZSrv z[3]; struct sockaddr_in a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(b == 1 && !z_port2 ? 0x7F000002 : INADDR_LOOPBACK); a.sin_port = htons((u_short)(b == 1 && z_port2 ? z_port2 : v->port)); z[b].v = v; z[b].b = b; z[b].l = socket(AF_INET, b == 2 ? SOCK_DGRAM : SOCK_STREAM, 0); if (bind(z[b].l, (struct sockaddr *)&a, sizeof a)) ynote(v, " [server_%d_not_there]", b); if (b < 2) listen(z[b].l, 10); if (!b && !v->port) { int al = sizeof a; getsockname(z[b].l, (struct sockaddr *)&a, &al); v->port = ntohs(a.sin_port); } CloseHandle(CreateThread(NULL, 0, b == 2 ? zudp : zsrv, &z[b], 0, NULL)); }

/* ==== the client ==== */
static ULONG y_external(Case_ *c) { PF(ULONG, (__cdecl *f))(LDAP *, PWCHAR, PWCHAR, const BERVAL *, PLDAPControlW *, PLDAPControlW *, PBERVAL *) = GET(GetModuleHandleW(L"wldap32.dll"), "ldap_sasl_bind_sW"); BERVAL b = { 0, (char *)"" }, *r = NULL; return f ? f(c->ld, (PWCHAR)L"", (PWCHAR)L"EXTERNAL", &b, NULL, NULL, &r) : 9999; }
static ULONG y_nego(Case_ *c) { SEC_WINNT_AUTH_IDENTITY_W id; memset(&id, 0, sizeof id); id.User = (unsigned short *)L"first"; id.UserLength = 5; id.Domain = (unsigned short *)L"q"; id.DomainLength = 1; id.Password = (unsigned short *)L"pw"; id.PasswordLength = 2; id.Flags = SEC_WINNT_AUTH_IDENTITY_UNICODE; return ldap_bind_sW(c->ld, NULL, (PWCHAR)&id, LDAP_AUTH_NEGOTIATE); }
static ULONG y_anon(Case_ *c) { return ldap_simple_bind_sW(c->ld, NULL, NULL); }
static ULONG y_any(Case_ *c, int how) { return how == 0 ? y_bind(c, L"secret") : how == 1 ? y_external(c) : how == 2 ? y_nego(c) : how == 3 ? y_anon(c) : ldap_connect(c->ld, NULL); }
static const char *const hn[] = { "bind", "bind_EXTERNAL", "bind_NEGOTIATE", "bind_anonymous", "ldap_connect" };
static void z_lose(Case_ *c) { Sleep(250); lose(c); }     /* the server has seen the connection */
static void y_after(Case_ *c, int what)       /* one call after what the case did */
{
    ULONG g = 99, r; switch (what) { case 0: STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); break; case 1: STEP("bind", y_bind(c, L"secret")); STEP("compare", y_cmp(c)); break; case 2: STEP("StartTLS", y_tls(c)); STEP("bind", y_bind(c, L"secret")); break; case 3: r = ldap_get_optionW(c->ld, LDAP_OPT_SSL, &g); say(c, " get_LDAP_OPT_SSL=%lu/%lu", r, g); break; case 4: STEP("ldap_unbind", ldap_unbind(c->ld)); break; case 6: { LDAPMessage *res = NULL; STEP("search", ldap_search_sW(c->ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, &res)); STEP("search", ldap_search_sW(c->ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, &res)); break; } case 7: { LDAPMessage *res = NULL; STEP("search", ldap_search_sW(c->ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, &res)); STEP("bind", y_bind(c, L"secret")); STEP("search", ldap_search_sW(c->ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, &res)); break; } default: STEP("ldap_connect", ldap_connect(c->ld, NULL)); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"secret")); }
}
/* a: 0/1 StartTLS or LDAPS, b: bye * 10 + what follows */
static void z_stop(Case_ *c) { z_bye = c->b / 10; c->v.ldaps = c->a; y_open(c, c->a); if (!c->a) STEP("StartTLS", y_tls(c)); STEP("bind", y_bind(c, L"first")); STEP("ldap_stop_tls_s", ldap_stop_tls_s(c->ld)); y_after(c, c->b % 10); }
/* a: AUTO_RECONNECT 1 on, 2 off, 0 as it is; b: first bind * 100 + refuse the second * 10 + what follows */
static void z_lost(Case_ *c) { int first = c->b / 100; y_open(c, 0); y_auto(c, c->a); if (c->b / 10 % 10 == 1) z_refuse = 2; STEP(hn[first], y_any(c, first)); if (first == 2) z_binds = 1; z_lose(c); y_after(c, c->b % 10); }
static void z_lost_then(Case_ *c) { int first = c->b / 10, then = c->b % 10; y_open(c, 0); y_auto(c, c->a); STEP(hn[first], y_any(c, first)); z_lose(c); STEP(hn[then], y_any(c, then)); STEP(hn[then], y_any(c, then)); STEP("compare", y_cmp(c)); }
static void z_name(Case_ *c) { WCHAR *n = c->b % 10 ? L"127.0.0.2" : L"localhost", *g = NULL; z_listen(&c->v, 1); y_open(c, 0); y_auto(c, c->a); STEP("bind", y_bind(c, L"secret")); STEP("set_LDAP_OPT_HOST_NAME", ldap_set_optionW(c->ld, LDAP_OPT_HOST_NAME, &n)); if (c->b < 10) z_lose(c); if (c->b >= 20) { STEP("ldap_connect", ldap_connect(c->ld, NULL)); } STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"secret")); ldap_get_optionW(c->ld, LDAP_OPT_HOST_NAME, &g); if (g) say(c, " name_now=%ls", g); }
/* bound at A, the name is set to B, then a bind with other credentials and a search */
static void z_name_bind(Case_ *c) { WCHAR *n = (WCHAR *)L"127.0.0.2"; z_listen(&c->v, 1); y_open(c, 0); y_auto(c, c->a); STEP("bind", y_bind(c, L"first")); STEP("set_LDAP_OPT_HOST_NAME", ldap_set_optionW(c->ld, LDAP_OPT_HOST_NAME, &n)); STEP("bind_with_a_password", c->b ? y_nego(c) : y_bind(c, L"secret")); y_after(c, 6); }
static void z_abandon(Case_ *c) { static const ULONG id[] = { 777, 0, 0xFFFFFFFF, 0x7FFFFFFF }; y_open(c, 0); if (c->b) STEP("bind", y_bind(c, L"first")); LdapGetLastError(); STEP("ldap_abandon", ldap_abandon(c->ld, id[c->a])); STEP("LdapGetLastError", LdapGetLastError()); STEP("compare", y_cmp(c)); }
static volatile LONG z_ret = -1; static DWORD z_ms;
static void z_nobody(Case_ *c) { SOCKET s = c->v.l; (void)s; y_open(c, 0); if (c->a) STEP("LDAP_OPT_AUTO_RECONNECT_off", ldap_set_optionW(c->ld, 0x91, LDAP_OPT_OFF)); STEP("StartTLS_while_nobody_listens", y_tls(c)); z_listen(&c->v, 0); y_after(c, c->b); }
/* StartTLS at a server that never answers it: b is what follows; the limit of the call is as it is (a: 0) or 2 seconds */
static void z_mute(Case_ *c) { ULONG two = 2; y_open(c, 0); if (c->a) STEP("LDAP_OPT_TIMELIMIT_2", ldap_set_optionW(c->ld, LDAP_OPT_TIMELIMIT, &two)); if (c->a) STEP("LDAP_OPT_SEND_TIMEOUT_2", ldap_set_optionW(c->ld, 0x42, &two)); c->v.mode = X_SILENT; STEP("StartTLS_without_an_answer", y_tls(c)); y_after(c, c->b); }
static DWORD WINAPI z_bind_thread(void *p) { DWORD t = GetTickCount(); ULONG r = y_bind(p, L"secret"); z_ms = GetTickCount() - t; InterlockedExchange(&z_ret, (LONG)r); return 0; }
/* the host name changes while a bind waits for its answer (b: 1), or for the end of the connection (2) */
static void z_during(Case_ *c)
{
    WCHAR *n = (WCHAR *)L"127.0.0.2", *g = NULL; HANDLE t; z_listen(&c->v, 1); y_open(c, 0); y_auto(c, c->a); z_slow = c->b; t = CreateThread(NULL, 0, z_bind_thread, c, 0, NULL); Sleep(400); STEP("set_LDAP_OPT_HOST_NAME", ldap_set_optionW(c->ld, LDAP_OPT_HOST_NAME, &n)); ynote(&c->v, " |name_set|");
    if (WaitForSingleObject(t, 8000)) say(c, " bind_still_waits"); else say(c, " bind=%ld_after_%lu_s", z_ret, (z_ms + 400) / 1000); z_slow = 0; STEP("compare", y_cmp(c)); if (c->b == 1) z_lose(c); STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); ldap_get_optionW(c->ld, LDAP_OPT_HOST_NAME, &g); if (g) say(c, " name_now=%ls", g);
}
static void z_note(Case_ *c) { z_notice = c->a; y_open(c, 0); if (c->b >= 10) STEP("bind", y_bind(c, L"first")); STEP("StartTLS", y_tls(c)); say(c, " LdapGetLastError=%lu", LdapGetLastError()); z_notice = 0; y_after(c, c->b % 10); }
static LDAP *z_cldap(Case_ *c) { PF(LDAP *, (__cdecl *f))(PWCHAR, ULONG) = GET(GetModuleHandleW(L"wldap32.dll"), "cldap_openW"); ULONG v = 3; z_listen(&c->v, 2); c->ld = f ? f((PWCHAR)L"127.0.0.1", (ULONG)c->v.port) : NULL; say(c, " cldap_open=%s(%lu)", c->ld ? "handle" : "NULL", c->ld ? 0 : LdapGetLastError()); if (c->ld) { ldap_set_optionW(c->ld, LDAP_OPT_PROTOCOL_VERSION, &v); ldap_set_optionW(c->ld, 0x81, (void *)any_cert); } return c->ld; }
static void z_datagram(Case_ *c)
{
    ULONG g = 99, r; LDAPMessage *res = NULL; struct l_timeval t = { 2, 0 }; if (!z_cldap(c)) return; if (c->a == 0) { STEP("StartTLS", y_tls(c)); STEP("bind", y_bind(c, L"secret")); } if (c->a == 1) { STEP("set_LDAP_OPT_SSL_on", ldap_set_optionW(c->ld, LDAP_OPT_SSL, LDAP_OPT_ON)); r = ldap_get_optionW(c->ld, LDAP_OPT_SSL, &g); say(c, " get=%lu/%lu", r, g); STEP("bind", y_bind(c, L"secret")); } if (c->a == 2) STEP("bind", y_bind(c, L"secret"));
    STEP("search_2_s", ldap_search_stW(c->ld, (PWCHAR)L"", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, &t, &res)); say(c, " LdapGetLastError=%lu", LdapGetLastError());
}
static LDAP *z_ld;
static DWORD WINAPI z_tls_thread(void *p) { DWORD t = GetTickCount(); ULONG r = y_tls(p); z_ms = GetTickCount() - t; InterlockedExchange(&z_ret, (LONG)r); return 0; }
static DWORD WINAPI z_unb_thread(void *p) { (void)p; ldap_unbind(z_ld); return 0; }
static void z_beside(Case_ *c) { HANDLE t; y_open(c, 0); z_ld = c->ld; if (c->b) STEP("bind", y_bind(c, L"first")); c->v.mode = X_SILENT; CloseHandle(CreateThread(NULL, 0, z_tls_thread, c, 0, NULL)); Sleep(1000); if (c->a == 0) { DWORD t0 = GetTickCount(); t = CreateThread(NULL, 0, z_unb_thread, NULL, 0, NULL); if (WaitForSingleObject(t, 6000)) say(c, " ldap_unbind_not_back_after_6_s"); else say(c, " ldap_unbind_back_after_%lu_s", (GetTickCount() - t0 + 400) / 1000); } else STEP("ldap_abandon", ldap_abandon(c->ld, (ULONG)(c->b ? 2 : 1))); Sleep(1500); if (z_ret == -1) say(c, " StartTLS_still_waits"); else say(c, " StartTLS=%ld_after_%lu_s", z_ret, (z_ms + 400) / 1000); }
static void z_byhand(Case_ *c)
{
    PF(ULONG, (__cdecl *f))(LDAP *, PWCHAR, struct berval *, PLDAPControlW *, PLDAPControlW *, PWCHAR *, struct berval **) = GET(GetModuleHandleW(L"wldap32.dll"), "ldap_extended_operation_sW"); PWCHAR ro = NULL; struct berval *rdt = NULL, empty = { 0, (char *)"" }; ULONG g = 99; y_open(c, 0); if (c->a) STEP("bind", y_bind(c, L"first")); if (!f) { say(c, " no_export"); return; } STEP("ldap_extended_operation_s(StartTLS)", f(c->ld, (PWCHAR)L"1.3.6.1.4.1.1466.20037", c->b == 2 ? &empty : NULL, NULL, NULL, &ro, &rdt)); say(c, " answer_name=%s data=%s", ro ? "there" : "NULL", rdt ? "there" : "NULL"); ldap_get_optionW(c->ld, LDAP_OPT_SSL, &g); say(c, " LDAP_OPT_SSL=%lu", g); y_after(c, c->b == 2 ? 1 : c->b == 1 ? 2 : 1);
}
/* ldap_connect, then a bind with EXTERNAL, the end of the connection, a compare: is the bind repeated? */
static void z_connected(Case_ *c) { y_open(c, 0); y_auto(c, c->a); STEP("ldap_connect", ldap_connect(c->ld, NULL)); STEP("bind_EXTERNAL", y_external(c)); z_lose(c); y_after(c, 0); }
/* the name is set before there was a connection, or after a StartTLS that found no server (a: 1) */
static void z_early(Case_ *c) { WCHAR *n = L"127.0.0.2", *g = NULL; y_open(c, 0); if (c->a) { STEP("StartTLS_while_nobody_listens", y_tls(c)); } z_listen(&c->v, 1); STEP("set_LDAP_OPT_HOST_NAME", ldap_set_optionW(c->ld, LDAP_OPT_HOST_NAME, &n)); ldap_get_optionW(c->ld, LDAP_OPT_HOST_NAME, &g); if (g) say(c, " name_now=%ls", g); y_after(c, 1); }
#ifdef Q226_PART
#include "ldap_cases.inc"
#else
static Case_ zcases[] = {
#define S(n, a, w) { "stop." n ".server_does_not_answer", z_stop, a, 0 + w }, { "stop." n ".server_answers_and_stays", z_stop, a, 10 + w }, { "stop." n ".server_answers_and_closes", z_stop, a, 20 + w }
    S("StartTLS.compare", 0, 0), S("StartTLS.bind", 0, 1), S("StartTLS.StartTLS", 0, 2), S("StartTLS.LDAP_OPT_SSL", 0, 3), S("StartTLS.unbind", 0, 4), S("StartTLS.search", 0, 6), S("StartTLS.search_bind_search", 0, 7), S("LDAPS.compare", 1, 0), S("LDAPS.bind", 1, 1), S("LDAPS.StartTLS", 1, 2), S("LDAPS.LDAP_OPT_SSL", 1, 3), S("LDAPS.unbind", 1, 4),
#define R(n, b) { "lost." n ".AUTO_RECONNECT_default", z_lost, 0, b }, { "lost." n ".AUTO_RECONNECT_on", z_lost, 1, b }, { "lost." n ".AUTO_RECONNECT_off", z_lost, 2, b }
    R("bound.ldap_connect", 5), R("bound.the_repeated_bind_is_refused.compare", 10), R("bound_EXTERNAL.compare", 100), R("bound_NEGOTIATE.compare", 200), R("bound_anonymously.compare", 300), R("not_bound.compare", 400), R("bound_EXTERNAL.the_repeated_bind_is_refused.compare", 110),
#define L2(n, b) { "lost_then." n ".AUTO_RECONNECT_default", z_lost_then, 0, b }, { "lost_then." n ".AUTO_RECONNECT_off", z_lost_then, 2, b }
    L2("bound.bind", 0), L2("bound.bind_EXTERNAL", 1), L2("bound.bind_NEGOTIATE", 2), L2("bound.bind_anonymous", 3), L2("bound_EXTERNAL.bind_EXTERNAL", 11), L2("bound_anonymously.bind", 30), L2("not_bound.bind", 40), L2("not_bound.bind_EXTERNAL", 41),
    { "name.another_address.lost.AUTO_RECONNECT_default", z_name, 0, 1 }, { "name.another_address.lost.AUTO_RECONNECT_on", z_name, 1, 1 }, { "name.another_name.lost.AUTO_RECONNECT_on", z_name, 1, 0 }, { "name.another_address.not_lost", z_name, 1, 11 }, { "name.another_address.ldap_connect", z_name, 1, 21 },
    { "name.another_address.bind_then_search", z_name_bind, 0, 0 }, { "name.another_address.bind_then_search.AUTO_RECONNECT_off", z_name_bind, 2, 0 }, { "name.another_address.bind_NEGOTIATE_then_search", z_name_bind, 0, 1 },
    { "abandon.777.bound", z_abandon, 0, 1 }, { "abandon.0.bound", z_abandon, 1, 1 }, { "abandon.FFFFFFFF.bound", z_abandon, 2, 1 }, { "abandon.7FFFFFFF.bound", z_abandon, 3, 1 }, { "abandon.777.not_connected", z_abandon, 0, 0 },
#define N(n, a) { "nobody_listens.StartTLS_then_bind" n, z_nobody, a, 1 }, { "nobody_listens.StartTLS_then_compare" n, z_nobody, a, 0 }, { "nobody_listens.StartTLS_then_ldap_connect" n, z_nobody, a, 5 }, { "nobody_listens.StartTLS_then_StartTLS" n, z_nobody, a, 2 }
    N("", 0), N(".AUTO_RECONNECT_off", 1),
    { "mute.StartTLS_then_bind", z_mute, 0, 1 }, { "mute.StartTLS_then_compare", z_mute, 0, 0 }, { "mute.limit_2_s.StartTLS_then_bind", z_mute, 1, 1 },
    { "name_during_a_bind.answered", z_during, 0, 1 }, { "name_during_a_bind.answered.AUTO_RECONNECT_on", z_during, 1, 1 }, { "name_during_a_bind.connection_ends", z_during, 0, 2 }, { "name_during_a_bind.connection_ends.AUTO_RECONNECT_on", z_during, 1, 2 }, { "name_during_a_bind.connection_ends.AUTO_RECONNECT_off", z_during, 2, 2 },
    { "notice.stays_open.then_bind", z_note, 1, 1 }, { "notice.stays_open.then_compare", z_note, 1, 0 }, { "notice.stays_open.then_StartTLS", z_note, 1, 2 }, { "notice.closes.then_bind", z_note, 2, 1 }, { "notice.closes.then_compare", z_note, 2, 0 }, { "notice.closes.then_StartTLS", z_note, 2, 2 }, { "notice.stays_open.bound.then_compare", z_note, 1, 10 }, { "notice.closes.bound.then_compare", z_note, 2, 10 },
    { "cldap.StartTLS", z_datagram, 0, 0 }, { "cldap.LDAP_OPT_SSL_on", z_datagram, 1, 0 }, { "cldap.bind", z_datagram, 2, 0 }, { "cldap.search_only", z_datagram, 3, 0 },
    { "connected.bind_EXTERNAL.lost.compare", z_connected, 0, 0 }, { "connected.bind_EXTERNAL.lost.compare.AUTO_RECONNECT_off", z_connected, 2, 0 }, { "never_connected.set_LDAP_OPT_HOST_NAME", z_early, 0, 0 }, { "never_connected.set_LDAP_OPT_HOST_NAME.after_a_StartTLS_without_a_server", z_early, 1, 9 },
    { "beside.unbind_while_StartTLS_waits", z_beside, 0, 0 }, { "beside.unbind_while_StartTLS_waits.bound", z_beside, 0, 1 }, { "beside.abandon_while_StartTLS_waits", z_beside, 1, 0 }, { "beside.abandon_while_StartTLS_waits.bound", z_beside, 1, 1 },
    { "by_hand.StartTLS_then_bind", z_byhand, 0, 0 }, { "by_hand.StartTLS_then_StartTLS", z_byhand, 0, 1 }, { "by_hand.empty_data.StartTLS_then_bind", z_byhand, 0, 2 }, { "by_hand.bound.StartTLS_then_bind", z_byhand, 1, 0 },
};
#endif
enum { NZ = sizeof zcases / sizeof *zcases };
static int z_case(int i)
{
    int cert; DWORD t0, n; char out[2600]; Case_ *c = &zcases[i]; Srv *v = &c->v; start(); cert = y_cert(); LoadLibraryW(L"wldap32.dll");
    if (c->f == z_nobody || c->b == 9) { SOCKET s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a; int al = sizeof a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(s, (struct sockaddr *)&a, sizeof a); getsockname(s, (struct sockaddr *)&a, &al); v->port = ntohs(a.sin_port); closesocket(s); } else z_listen(v, 0);
    CloseHandle(CreateThread(NULL, 0, y_run, c, 0, NULL)); for (t0 = GetTickCount(); GetTickCount() - t0 < 21000 && !c->done;) Sleep(50); Sleep(300);
    snprintf(out, sizeof out, "%ld\t%08lX\t%s%s%s; the server (connection:request):%s\n", (long)c->done, c->exc, cert ? "" : " NO_CERTIFICATE", c->o, c->done ? "" : "(not back)", v->log); WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), out, (DWORD)strlen(out), &n, NULL); TerminateProcess(GetCurrentProcess(), 0); return 0;
}
/* push 20: what the time cut off in run 19 */
static int z_in(int i, int part) { static const char *const p[] = { "mute.", "name_during", "notice.", "cldap.", "connected.", "never_", "beside.", "by_hand.", "stop.LDAPS.compare.server_answers_and_closes", "stop.LDAPS.bind.server_answers_and_closes" }; int k; if (part == 3) return 1; if (part < 2) return (i >= NZ / 2) == part; for (k = 0; k < 10; k++) if (!strncmp(zcases[i].n, p[k], strlen(p[k]))) return 1; return 0; }
static void grp_z(int part)
{
    static HANDLE rp[NZ], pr[NZ]; int i; WCHAR me[MAX_PATH], cmd[MAX_PATH + 40]; GetModuleFileNameW(NULL, me, MAX_PATH);
    for (i = 0; i < NZ; i++) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE w = NULL; STARTUPINFOW si; PROCESS_INFORMATION pi; if (!z_in(i, part)) continue; Sleep(120); memset(&si, 0, sizeof si); si.cb = sizeof si; CreatePipe(&rp[i], &w, &sa, 8192); SetHandleInformation(rp[i], HANDLE_FLAG_INHERIT, 0); si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = w; si.hStdError = GetStdHandle(STD_ERROR_HANDLE); _snwprintf(cmd, MAX_PATH + 40, L"\"%ls\" ldapcase %d", me, i); if (CreateProcessW(me, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { pr[i] = pi.hProcess; CloseHandle(pi.hThread); } CloseHandle(w); }
    for (i = 0; i < NZ; i++) { char b[2800], *e, *t = NULL; DWORD n = 0, code = 0; if (!z_in(i, part)) continue; if (pr[i] && WaitForSingleObject(pr[i], 32000)) TerminateProcess(pr[i], 0xDEAD); if (!CASE("%s", zcases[i].n)) continue; if (pr[i]) { WaitForSingleObject(pr[i], 1000); GetExitCodeProcess(pr[i], &code); } if (!PeekNamedPipe(rp[i], NULL, 0, NULL, &n, NULL) || !n || !ReadFile(rp[i], b, sizeof b - 1, &n, NULL)) n = 0; b[n] = 0; if ((e = strchr(b, '\n'))) *e = 0; g_ret = atoi(b); g_err = SEED; g_exc = 0; if ((e = strchr(b, '\t'))) { g_exc = strtoul(e + 1, NULL, 16); t = strchr(e + 1, '\t'); } if (t) ROW("(1: every call came back)%s", t + 1); else ROW("no line from the case's process, code=%08lX", code); }
}
#ifndef Q226_PART
static const Group groups[] = { { "ldap_c", grp_z, 2, 0, 60000 } };
int main(int argc, char **argv) { (void)main_150; (void)grp_env; if (argc == 3 && !strcmp(argv[1], "ldapcase")) return z_case(atoi(argv[2])); return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440ldap3"); }
#endif
