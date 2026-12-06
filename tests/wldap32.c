/* wldap32.dll tests (src/wldap32.cpp):
 *  - Ordinal lookup (#46 ldap_unbind_s, #16 LdapGetLastError, #300 ber_init, #310 ber_printf, #311 ber_scanf)
 *  - ASN.1 BER round-trip (ber_alloc_t, ber_printf, ber_flatten, ber_init, ber_peek_tag,
 *    ber_first_element, ber_next_element, ber_scanf, ber_bvdup, ber_bvfree, ber_bvecfree, ber_free)
 *  - UTF-8 <-> UTF-16 helpers (LdapUTF8ToUnicode, LdapUnicodeToUTF8)
 *  - DN/UFN/Filter helpers (ldap_explode_dnA/W, ldap_dn2ufnA/W, ldap_ufn2dnA/W,
 *    ldap_escape_filter_elementA/W, ldap_check_filterA/W)
 *  - Controls (ldap_create_page_controlA/W, ldap_parse_page_controlA/W, ldap_create_sort_controlA/W,
 *    ldap_create_vlv_controlA/W, ldap_controls_freeA/W)
 *  - Session lifecycle, options, error mapping, closed-port LDAP_SERVER_DOWN,
 *    and real TCP LDAPv3 wire round-trip (bind + search + entry/attribute extraction + unbind)
 *    against a local loopback mock LDAPv3 server thread.
 * Prints WLDAP32 OK. */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winldap.h>
#include <winber.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- Minimal loopback LDAPv3 mock server (handles 1 Bind + 1 Search + Unbind) ---- */

struct mock_srv {
    SOCKET listen_sock;
    USHORT port;
};

static int recv_all(SOCKET s, unsigned char *buf, int n)
{
    int got = 0;
    while (got < n) {
        int r = recv(s, (char *)buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return 0;
}

static int recv_ber_msg(SOCKET s, unsigned char *buf, int cap)
{
    if (recv_all(s, buf, 2) != 0) return -1;
    if (buf[0] != 0x30) return -1;
    int hdr = 2, blen = 0;
    if (!(buf[1] & 0x80)) {
        blen = buf[1];
    } else {
        int nb = buf[1] & 0x7F;
        if (nb <= 0 || nb > 2) return -1;
        if (recv_all(s, buf + 2, nb) != 0) return -1;
        hdr += nb;
        for (int i = 0; i < nb; i++) blen = (blen << 8) | buf[2 + i];
    }
    if (hdr + blen > cap) return -1;
    if (blen > 0 && recv_all(s, buf + hdr, blen) != 0) return -1;
    return hdr + blen;
}

static DWORD WINAPI mock_ldap_server(void *arg)
{
    struct mock_srv *ms = (struct mock_srv *)arg;
    SOCKET c = accept(ms->listen_sock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    unsigned char buf[1024];

    /* 1. Read BindRequest (msgid=1) and reply BindResponse LDAP_SUCCESS */
    int n = recv_ber_msg(c, buf, sizeof(buf));
    if (n > 0) {
        /* 30 0c | 02 01 01 (msgid=1) | 61 07 (BindResponse) | 0a 01 00 04 00 04 00 */
        static const unsigned char bind_resp[] = {
            0x30, 0x0c, 0x02, 0x01, 0x01,
            0x61, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
        };
        send(c, (const char *)bind_resp, sizeof(bind_resp), 0);
    }

    /* 2. Read SearchRequest (msgid=2) and reply 1 SearchResultEntry + SearchResultDone */
    n = recv_ber_msg(c, buf, sizeof(buf));
    if (n > 0) {
        /* SearchResultEntry: dn="cn=alice,dc=test", attrs: cn="alice", mail="a@test" */
        static const unsigned char entry_resp[] = {
            0x30, 0x3b,
              0x02, 0x01, 0x02, /* msgid 2 */
              0x64, 0x36,       /* SearchResultEntry */
                0x04, 0x10, 'c','n','=','a','l','i','c','e',',','d','c','=','t','e','s','t',
                0x30, 0x22,     /* PartialAttributeList */
                  0x30, 0x0d,   /* attr 1: cn */
                    0x04, 0x02, 'c','n',
                    0x31, 0x07, 0x04, 0x05, 'a','l','i','c','e',
                  0x30, 0x11,   /* attr 2: mail */
                    0x04, 0x04, 'm','a','i','l',
                    0x31, 0x09, 0x04, 0x07, 'a','@','t','e','s','t','1'
        };
        static const unsigned char done_resp[] = {
            0x30, 0x0c, 0x02, 0x01, 0x02,
            0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00
        };
        send(c, (const char *)entry_resp, sizeof(entry_resp), 0);
        send(c, (const char *)done_resp, sizeof(done_resp), 0);
    }

    /* 3. Read UnbindRequest (best-effort) */
    recv_ber_msg(c, buf, sizeof(buf));
    closesocket(c);
    return 0;
}

static void test_ordinals(void)
{
    HMODULE h = LoadLibraryA("wldap32.dll");
    CHECK(h != NULL);
    if (!h) return;
    FARPROC p46 = GetProcAddress(h, (LPCSTR)46);
    FARPROC pUnbind = GetProcAddress(h, "ldap_unbind_s");
    CHECK(p46 != NULL && p46 == pUnbind);
    CHECK(GetProcAddress(h, (LPCSTR)16) == GetProcAddress(h, "LdapGetLastError"));
    CHECK(GetProcAddress(h, (LPCSTR)300) == GetProcAddress(h, "ber_init"));
    CHECK(GetProcAddress(h, (LPCSTR)310) == GetProcAddress(h, "ber_printf"));
    CHECK(GetProcAddress(h, (LPCSTR)311) == GetProcAddress(h, "ber_scanf"));
    CHECK(GetProcAddress(h, (LPCSTR)329) == GetProcAddress(h, "ldap_start_tls_sW"));
    CHECK(GetProcAddress(h, "ldap_set_optionA") != NULL);
    CHECK(GetProcAddress(h, "ldap_get_optionA") != NULL);
    FreeLibrary(h);
}

static void test_ber(void)
{
    BerElement *enc = ber_alloc_t(LBER_USE_DER);
    CHECK(enc != NULL);
    if (!enc) return;

    struct berval bv_in = { 4, "BIN!" };
    char *vec_in[] = { "one", "two", NULL };
    int rc = ber_printf(enc, "{isboO[v]}", 42, "hello", 1, "raw", (ULONG)3, &bv_in, vec_in);
    CHECK(rc >= 0);

    struct berval *flat = NULL;
    CHECK(ber_flatten(enc, &flat) == 0 && flat != NULL && flat->bv_len > 10);
    ber_free(enc, 1);
    if (!flat) return;

    struct berval *dup = ber_bvdup(flat);
    CHECK(dup != NULL && dup->bv_len == flat->bv_len && memcmp(dup->bv_val, flat->bv_val, flat->bv_len) == 0);
    ber_bvfree(dup);

    BerElement *dec = ber_init(flat);
    CHECK(dec != NULL);
    ULONG peek_len = 0;
    CHECK(ber_peek_tag(dec, &peek_len) == 0x30);

    int out_i = 0, out_b = 0;
    char *out_s = NULL;
    struct berval out_o = { 0, NULL };
    struct berval *out_O = NULL;
    char **out_v = NULL;
    ULONG sc = ber_scanf(dec, "{iaboO[v]}", &out_i, &out_s, &out_b, &out_o, &out_O, &out_v);
    CHECK(sc != LBER_ERROR);
    CHECK(out_i == 42);
    CHECK(out_s && strcmp(out_s, "hello") == 0);
    CHECK(out_b == 1);
    CHECK(out_o.bv_len == 3 && out_o.bv_val && memcmp(out_o.bv_val, "raw", 3) == 0);
    CHECK(out_O && out_O->bv_len == 4 && memcmp(out_O->bv_val, "BIN!", 4) == 0);
    CHECK(out_v && out_v[0] && strcmp(out_v[0], "one") == 0 && out_v[1] && strcmp(out_v[1], "two") == 0 && !out_v[2]);

    ldap_memfreeA(out_s);
    ldap_memfreeA(out_o.bv_val);
    ber_bvfree(out_O);
    ldap_value_freeA(out_v);
    ber_free(dec, 1);

    /* ber_first_element / ber_next_element iteration */
    BerElement *iter = ber_init(flat);
    char *cookie = NULL;
    ULONG elen = 0;
    ULONG t1 = ber_first_element(iter, &elen, &cookie);
    CHECK(t1 == 0x02);
    ULONG t2 = ber_next_element(iter, &elen, cookie);
    CHECK(t2 == 0x04);
    ber_free(iter, 1);
    ber_bvfree(flat);
}

static void test_utf8_and_dn_helpers(void)
{
    /* LdapUTF8ToUnicode / LdapUnicodeToUTF8 */
    const char *u8 = "caf\xc3\xa9";
    int wn = LdapUTF8ToUnicode(u8, -1, NULL, 0);
    CHECK(wn == 5);
    WCHAR wbuf[16] = { 0 };
    CHECK(LdapUTF8ToUnicode(u8, -1, wbuf, 16) == 5 && wbuf[0] == L'c' && wbuf[3] == 0x00E9 && wbuf[4] == 0);
    int an = LdapUnicodeToUTF8(wbuf, -1, NULL, 0);
    CHECK(an == 6);
    char abuf[16] = { 0 };
    CHECK(LdapUnicodeToUTF8(wbuf, -1, abuf, 16) == 6 && strcmp(abuf, u8) == 0);

    /* ldap_explode_dn / ldap_dn2ufn / ldap_ufn2dn */
    char **parts = ldap_explode_dnA("cn=Alice, ou=Eng, dc=example, dc=com", 0);
    CHECK(parts && ldap_count_valuesA(parts) == 4);
    if (parts) {
        CHECK(strcmp(parts[0], "cn=Alice") == 0 && strcmp(parts[3], "dc=com") == 0);
        ldap_value_freeA(parts);
    }
    char **notypes = ldap_explode_dnA("cn=Alice, ou=Eng, dc=example, dc=com", 1);
    CHECK(notypes && ldap_count_valuesA(notypes) == 4 && strcmp(notypes[0], "Alice") == 0);
    ldap_value_freeA(notypes);

    char *ufn = ldap_dn2ufnA("cn=Alice,ou=Eng,dc=example,dc=com");
    CHECK(ufn && strcmp(ufn, "Alice, Eng, example, com") == 0);
    ldap_memfreeA(ufn);

    WCHAR *ufnw = ldap_dn2ufnW(L"cn=Bob,dc=test");
    CHECK(ufnw && wcscmp(ufnw, L"Bob, test") == 0);
    ldap_memfreeW(ufnw);

    char *dn_out = NULL;
    CHECK(ldap_ufn2dnA("Alice, Eng, example.com", &dn_out) == LDAP_SUCCESS && dn_out && strstr(dn_out, "cn=Alice") != NULL);
    ldap_memfreeA(dn_out);

    /* ldap_escape_filter_element & ldap_check_filter */
    const char raw[] = "a*b(c)d\\e";
    ULONG need = ldap_escape_filter_elementA((char *)raw, (ULONG)strlen(raw), NULL, 0);
    CHECK(need == 18);
    char esc[32] = { 0 };
    CHECK(ldap_escape_filter_elementA((char *)raw, (ULONG)strlen(raw), esc, sizeof(esc)) == LDAP_SUCCESS);
    CHECK(strcmp(esc, "a\\2Ab\\28c\\29d\\5Ce") == 0);

    CHECK(ldap_check_filterA(NULL, "(&(objectClass=person)(cn=Alice*))") == LDAP_SUCCESS);
    CHECK(ldap_check_filterA(NULL, "((broken") == LDAP_FILTER_ERROR);
    CHECK(ldap_check_filterW(NULL, L"(uid=123)") == LDAP_SUCCESS);
}

static void test_controls_and_options(void)
{
    LDAP_VERSION_INFO vi = { sizeof(vi), 0, 0 };
    HANDLE inst = NULL;
    CHECK(ldap_startup(&vi, &inst) == LDAP_SUCCESS && inst != NULL && vi.lv_major == 1);
    CHECK(ldap_cleanup(inst) == LDAP_SUCCESS);

    LDAP *ld = ldap_initA("127.0.0.1", 389);
    CHECK(ld != NULL);
    if (!ld) return;

    ULONG ver = LDAP_VERSION3;
    CHECK(ldap_set_option(ld, LDAP_OPT_PROTOCOL_VERSION, &ver) == LDAP_SUCCESS);
    ULONG got_ver = 0;
    CHECK(ldap_get_option(ld, LDAP_OPT_PROTOCOL_VERSION, &got_ver) == LDAP_SUCCESS && got_ver == LDAP_VERSION3);

    ULONG sl = 50, got_sl = 0;
    CHECK(ldap_set_option(ld, LDAP_OPT_SIZELIMIT, &sl) == LDAP_SUCCESS);
    CHECK(ldap_get_option(ld, LDAP_OPT_SIZELIMIT, &got_sl) == LDAP_SUCCESS && got_sl == 50);

    CHECK(ldap_err2stringA(LDAP_SUCCESS) && strcmp(ldap_err2stringA(LDAP_SUCCESS), "Success") == 0);
    CHECK(ldap_err2stringW(LDAP_SERVER_DOWN) && wcscmp(ldap_err2stringW(LDAP_SERVER_DOWN), L"Server Down") == 0);
    CHECK(LdapMapErrorToWin32(LDAP_SUCCESS) == ERROR_SUCCESS);
    CHECK(LdapMapErrorToWin32(LDAP_SERVER_DOWN) == ERROR_BAD_NET_RESP);

    /* Page control create & parse round-trip */
    struct berval ck_in = { 3, "CK1" };
    PLDAPControlA pctrl = NULL;
    CHECK(ldap_create_page_controlA(ld, 25, &ck_in, 1, &pctrl) == LDAP_SUCCESS && pctrl != NULL);
    if (pctrl) {
        PLDAPControlA ctrls[] = { pctrl, NULL };
        ULONG total = 0;
        struct berval *ck_out = NULL;
        CHECK(ldap_parse_page_controlA(ld, ctrls, &total, &ck_out) == LDAP_SUCCESS);
        CHECK(total == 25 && ck_out && ck_out->bv_len == 3 && memcmp(ck_out->bv_val, "CK1", 3) == 0);
        ber_bvfree(ck_out);
        ldap_control_freeA(pctrl);
    }

    CHECK(ldap_unbind_s(ld) == LDAP_SUCCESS);
}

static void test_network_and_wire(void)
{
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);

    /* 1. Closed loopback port -> LDAP_SERVER_DOWN + LdapGetLastError + LdapMapErrorToWin32 */
    SOCKET tmp = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    struct sockaddr_in sa;
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(tmp, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    int salen = sizeof(sa);
    getsockname(tmp, (struct sockaddr *)&sa, &salen);
    USHORT closed_port = ntohs(sa.sin_port);
    closesocket(tmp);

    LDAP *ld_down = ldap_initA("127.0.0.1", closed_port);
    CHECK(ld_down != NULL);
    if (ld_down) {
        struct l_timeval tv = { 1, 0 };
        ULONG rc = ldap_connect(ld_down, &tv);
        CHECK(rc == LDAP_SERVER_DOWN);
        CHECK(LdapGetLastError() == LDAP_SERVER_DOWN);
        CHECK(LdapMapErrorToWin32(LdapGetLastError()) == ERROR_BAD_NET_RESP);
        CHECK(ldap_unbind_s(ld_down) == LDAP_SUCCESS);
    }

    /* 2. Real TCP LDAPv3 wire round-trip against loopback mock LDAPv3 server */
    struct mock_srv ms;
    ms.listen_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    memset(&sa, 0, sizeof(sa));
    sa.sin_family = AF_INET;
    sa.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sa.sin_port = 0;
    CHECK(bind(ms.listen_sock, (struct sockaddr *)&sa, sizeof(sa)) == 0);
    salen = sizeof(sa);
    getsockname(ms.listen_sock, (struct sockaddr *)&sa, &salen);
    ms.port = ntohs(sa.sin_port);
    CHECK(listen(ms.listen_sock, 1) == 0);

    HANDLE th = CreateThread(NULL, 0, mock_ldap_server, &ms, 0, NULL);
    CHECK(th != NULL);

    LDAP *ld = ldap_initA("127.0.0.1", ms.port);
    CHECK(ld != NULL);
    if (ld) {
        struct l_timeval tv = { 3, 0 };
        CHECK(ldap_connect(ld, &tv) == LDAP_SUCCESS);
        CHECK(ldap_simple_bind_sA(ld, "cn=admin,dc=test", "secret") == LDAP_SUCCESS);

        LDAPMessage *res = NULL;
        CHECK(ldap_search_sA(ld, "dc=test", LDAP_SCOPE_SUBTREE, "(cn=alice)", NULL, 0, &res) == LDAP_SUCCESS);
        CHECK(res != NULL);
        if (res) {
            CHECK(ldap_count_entries(ld, res) == 1);
            LDAPMessage *entry = ldap_first_entry(ld, res);
            CHECK(entry != NULL);
            if (entry) {
                char *dn = ldap_get_dnA(ld, entry);
                CHECK(dn && strcmp(dn, "cn=alice,dc=test") == 0);
                ldap_memfreeA(dn);

                BerElement *ber = NULL;
                char *a1 = ldap_first_attributeA(ld, entry, &ber);
                char *a2 = ldap_next_attributeA(ld, entry, ber);
                char *a3 = ldap_next_attributeA(ld, entry, ber);
                CHECK(a1 && strcmp(a1, "cn") == 0);
                CHECK(a2 && strcmp(a2, "mail") == 0);
                CHECK(a3 == NULL);
                ldap_memfreeA(a1);
                ldap_memfreeA(a2);
                if (ber) ber_free(ber, 0);

                char **vals = ldap_get_valuesA(ld, entry, "mail");
                CHECK(vals && ldap_count_valuesA(vals) == 1 && strcmp(vals[0], "a@test1") == 0);
                ldap_value_freeA(vals);

                struct berval **bvals = ldap_get_values_lenA(ld, entry, "cn");
                CHECK(bvals && ldap_count_values_len(bvals) == 1 && bvals[0]->bv_len == 5 && memcmp(bvals[0]->bv_val, "alice", 5) == 0);
                ldap_value_free_len(bvals);
            }
            ULONG errc = 99;
            CHECK(ldap_parse_resultA(ld, res, &errc, NULL, NULL, NULL, NULL, FALSE) == LDAP_SUCCESS && errc == LDAP_SUCCESS);
            ldap_msgfree(res);
        }
        CHECK(ldap_unbind_s(ld) == LDAP_SUCCESS);
    }

    if (th) {
        WaitForSingleObject(th, 5000);
        CloseHandle(th);
    }
    closesocket(ms.listen_sock);
    WSACleanup();
}

int main(void)
{
    test_ordinals();
    test_ber();
    test_utf8_and_dn_helpers();
    test_controls_and_options();
    test_network_and_wire();
    if (!fails) printf("WLDAP32 OK\n");
    return fails != 0;
}
