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
#define F2(n, a) { "set_name.after_a_failed_" n ".bind", z_failed, a, 1 }, { "set_name.after_a_failed_" n ".compare", z_failed, a, 0 }
#define N3(n, b) { "set_name." n ".bind.AUTO_RECONNECT_default", z_set_name, 0, b * 10 + 1 }, { "set_name." n ".compare.AUTO_RECONNECT_default", z_set_name, 0, b * 10 }, { "set_name." n ".bind.AUTO_RECONNECT_off", z_set_name, 2, b * 10 + 1 }
#define L4(n, b) { "list.two_addresses." n, z_list, 0, b }, { "list.two_ports." n, z_list, 1, b }
static Case_ zcases[] = {      /* (push 23 had set_name.* and list.*, here in the comments; push 25 the rest) */
    /* N3("never_connected", 0), N3("ldap_connect_then_lost", 1), N3("bound_then_lost", 2), N3("StartTLS_bound_then_lost", 3), N3("bound_lost_and_a_bind_that_fails", 4), N3("bound_lost_compared_lost_again", 5),
     * L4("bind", 0), L4("StartTLS_bind", 1), L4("StartTLS_bind_stop", 3), L4("A_first.bind", 4), L4("A_first.StartTLS_bind_stop", 7), */
    N3("bound_then_lost", 2), L4("bind", 0), L4("B_listens_before_the_loss.bind", 8), L4("B_listens_before_the_loss.StartTLS_bind", 9), L4("B_listens_before_the_loss.StartTLS_bind_stop", 11), L4("B_listens_before_the_loss.A_first.bind", 12),
    F2("bind", 0), F2("StartTLS", 1), F2("ldap_connect", 2),
};
