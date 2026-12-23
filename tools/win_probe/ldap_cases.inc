/* the cases of sweep253_oracle.c; sweep226_oracle.c takes them in place of its own table */
static void y_options(Case_ *c) { ULONG v = 3; ldap_set_optionW(c->ld, LDAP_OPT_PROTOCOL_VERSION, &v); ldap_set_optionW(c->ld, LDAP_OPT_REFERRALS, LDAP_OPT_OFF); ldap_set_optionW(c->ld, 0x81 /* LDAP_OPT_SERVER_CERTIFICATE */, (void *)any_cert); }
static void y_name_now(Case_ *c) { WCHAR *g = NULL; ldap_get_optionW(c->ld, LDAP_OPT_HOST_NAME, &g); say(c, " name_now=%ls", g ? g : L"(null)"); }
/* 303: a: AUTO_RECONNECT as y_auto; b: what came before the name is set, * 10 + the call after it (y_after) */
static void z_set_name(Case_ *c)
{
    WCHAR *n = (WCHAR *)L"127.0.0.2"; int how = c->b / 10; z_listen(&c->v, 1); y_open(c, 0); y_auto(c, c->a);
    if (how == 3) STEP("StartTLS", y_tls(c)); if (how == 1) STEP("ldap_connect", ldap_connect(c->ld, NULL)); else if (how) STEP("bind", y_bind(c, L"first")); if (how) z_lose(c);
    if (how == 4) STEP("bind", y_bind(c, L"first")); if (how == 5) STEP("compare", y_cmp(c)); if (how == 5) z_lose(c);
    STEP("set_LDAP_OPT_HOST_NAME", ldap_set_optionW(c->ld, LDAP_OPT_HOST_NAME, &n)); say(c, " LdapGetLastError=%lu", LdapGetLastError()); y_name_now(c); y_after(c, c->b % 10); y_name_now(c);
}
/* 304: a list "B A", B does not listen at first. a: 0 two addresses, 1 two ports; b: 1 StartTLS, 2 ldap_stop_tls_s, 4 the list says "A B", 8 B listens
 * before the first loss, so that the walk through the list can meet it (push 25) */
static void z_list(Case_ *c)
{
    WCHAR l[80]; int p; if (c->a) { SOCKET s = socket(AF_INET, SOCK_STREAM, 0); struct sockaddr_in a; int al = sizeof a; memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK); bind(s, (struct sockaddr *)&a, sizeof a); getsockname(s, (struct sockaddr *)&a, &al); z_port2 = ntohs(a.sin_port); closesocket(s); }
    p = c->v.port; if (c->a) _snwprintf(l, 80, L"127.0.0.1:%d 127.0.0.1:%d", c->b & 4 ? p : z_port2, c->b & 4 ? z_port2 : p); else wcscpy(l, c->b & 4 ? L"127.0.0.1 127.0.0.2" : L"127.0.0.2 127.0.0.1");
    c->ld = ldap_initW(l, (ULONG)(c->a ? 389 : p)); y_options(c); if (c->b & 1) STEP("StartTLS", y_tls(c)); STEP("bind", y_bind(c, L"secret")); if (c->b & 2) STEP("ldap_stop_tls_s", ldap_stop_tls_s(c->ld)); if (!(c->b & 2)) STEP("compare", y_cmp(c)); if (c->b & 8) { z_listen(&c->v, 1); say(c, " |B_listens|"); ynote(&c->v, " |B_listens|"); } z_lose(c); STEP("compare", y_cmp(c)); if (c->b & 8) { STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"first")); STEP("compare", y_cmp(c)); return; }
    z_listen(&c->v, 1); say(c, " |B_listens|"); ynote(&c->v, " |B_listens|"); z_lose(c); STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"first")); STEP("compare", y_cmp(c));
}
/* 303, push 25: a session whose only try failed (nobody listens at its first name), then the name of a server that does. a: 0 bind, 1 StartTLS, 2 ldap_connect */
static void z_failed(Case_ *c)
{
    WCHAR *n = (WCHAR *)L"127.0.0.1"; c->ld = ldap_initW((WCHAR *)L"127.0.0.3", (ULONG)c->v.port); y_options(c); if (c->a == 1) STEP("StartTLS", y_tls(c)); else if (c->a == 2) STEP("ldap_connect", ldap_connect(c->ld, NULL)); else STEP("bind", y_bind(c, L"first"));
    STEP("set_LDAP_OPT_HOST_NAME", ldap_set_optionW(c->ld, LDAP_OPT_HOST_NAME, &n)); say(c, " LdapGetLastError=%lu", LdapGetLastError()); y_name_now(c); y_after(c, c->b); y_name_now(c);
}
/* 327 a: a session without a bind is lost twice. a: how it begins (y_any), b: 0 compare, 1 search */
static ULONG y_find(Case_ *c) { LDAPMessage *res = NULL; return ldap_search_sW(c->ld, (PWCHAR)L"o=q", LDAP_SCOPE_BASE, (PWCHAR)L"(objectClass=*)", NULL, 0, &res); }
static void z_second(Case_ *c)
{
    const char *n = c->b ? "search" : "compare";
#define OP() STEP(n, c->b ? y_find(c) : y_cmp(c))
    y_open(c, 0); STEP(hn[c->a], y_any(c, c->a)); z_lose(c); OP(); z_lose(c); OP(); OP(); STEP("bind", y_bind(c, L"first")); OP();
}
/* 327 b: a second loss behind a bind of the program */
static void z_bound_again(Case_ *c)
{
    y_open(c, 0); y_auto(c, c->a); STEP("bind", y_bind(c, L"secret")); z_lose(c); STEP("bind", y_bind(c, L"secret")); STEP("bind", y_bind(c, L"secret")); z_lose(c);
    STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"first")); STEP("compare", y_cmp(c));
}
/* 327 c: a call hears the loss. b & 1: a waiting ldap_result, else a compare that gets no answer; b & 2: it is the second loss */
static DWORD WINAPI z_lose_soon(void *p) { Sleep(500); lose(p); return 0; }
static void z_heard(Case_ *c)
{
    y_open(c, 0); y_auto(c, c->a); STEP("bind", y_bind(c, L"secret")); if (c->b & 2) { z_lose(c); STEP("compare", y_cmp(c)); }
    if (c->b & 1) { ULONG id; LDAPMessage *res = NULL; struct l_timeval t = { 3, 0 }; HANDLE h; c->v.hold = 1; id = y_search(c); h = CreateThread(NULL, 0, z_lose_soon, c, 0, NULL); STEP("ldap_result", ldap_result(c->ld, id, LDAP_MSG_ALL, &t, &res)); say(c, " LdapGetLastError=%lu", LdapGetLastError()); WaitForSingleObject(h, 5000); c->v.hold = 0; }
    else { z_drop = 1; STEP("compare_without_an_answer", y_cmp(c)); }
    STEP("compare", y_cmp(c)); STEP("compare", y_cmp(c)); STEP("bind", y_bind(c, L"first")); STEP("compare", y_cmp(c));
}
#define F2(n, a) { "set_name.after_a_failed_" n ".bind", z_failed, a, 1 }, { "set_name.after_a_failed_" n ".compare", z_failed, a, 0 }
#define N3(n, b) { "set_name." n ".bind.AUTO_RECONNECT_default", z_set_name, 0, b * 10 + 1 }, { "set_name." n ".compare.AUTO_RECONNECT_default", z_set_name, 0, b * 10 }, { "set_name." n ".bind.AUTO_RECONNECT_off", z_set_name, 2, b * 10 + 1 }
#define L4(n, b) { "list.two_addresses." n, z_list, 0, b }, { "list.two_ports." n, z_list, 1, b }
#define A3(n, f, b) { n ".AUTO_RECONNECT_default", f, 0, b }, { n ".AUTO_RECONNECT_on", f, 1, b }, { n ".AUTO_RECONNECT_off", f, 2, b }
static Case_ zcases[] = {      /* (set_name.*, list.* and set_name.after_a_failed_*: pushes 23 and 25) */
    { "second_loss.not_bound.compare", z_second, 4, 0 }, { "second_loss.not_bound.search", z_second, 4, 1 }, { "second_loss.bound_anonymously.compare", z_second, 3, 0 }, { "second_loss.bound_anonymously.search", z_second, 3, 1 }, { "second_loss.bound_EXTERNAL.compare", z_second, 1, 0 }, { "second_loss.bound_EXTERNAL.search", z_second, 1, 1 },
    A3("second_loss.behind_a_new_bind", z_bound_again, 0), A3("heard.compare.first_loss", z_heard, 0), A3("heard.compare.second_loss", z_heard, 2), A3("heard.ldap_result.first_loss", z_heard, 1), A3("heard.ldap_result.second_loss", z_heard, 3),
    L4("B_listens_before_the_loss.StartTLS_bind", 25 /* 9, but 9 tells z_case that nobody listens at A */), F2("bind", 0),
};
