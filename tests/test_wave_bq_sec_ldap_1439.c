/* Wave BQ 1439 regression tests (src/comdlg.cpp, src/wldap32.cpp):
 *  1. IFileDialogCustomize headless dialog: EditBox EN_UPDATE/EN_CHANGE and RadioButtonList
 *     BN_KILLFOCUS (7) must NOT QI IFileDialogControlEvents on IFileDialogEvents; PushButton
 *     BN_CLICKED (0) DOES lazily QI IFileDialogControlEvents and invoke OnButtonClicked.
 *  2. wldap32 LDAP_OPT_SSL rejects invalid values (2 / &2) with LDAP_PARAM_ERROR while
 *     accepting 0/1/LDAP_OPT_OFF/LDAP_OPT_ON (A & W).
 *  3. wldap32 ldap_parse_resultA/W(ld, NULL, ...) returns LDAP_NO_RESULTS_RETURNED while
 *     NULL ld returns LDAP_PARAM_ERROR.
 *  4. wldap32 ldap_get_next_page_s zeroes *total_count and *results when returning
 *     LDAP_NO_RESULTS_RETURNED, and rejects unwritable total_count without mutating *results.
 *  5. wldap32 TLS initiation on LDAP_OPT_SSL=ON (and on port 636 + LDAP_VERSION3 +
 *     LDAP_OPT_SSL=OFF when port 636 is bindable).
 * Prints TEST_WAVE_BQ_SEC_LDAP_1439 OK. */
#define COBJMACROS
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <objbase.h>
#include <shobjidl.h>
#include <winldap.h>
#include <winber.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)

/* ---- 1. comdlg32 IFileDialog / IFileDialogCustomize event filtering ---- */

typedef struct {
    IFileDialogEvents ev_iface;
    IFileDialogControlEvents ctrl_iface;
    LONG ref;
    LONG qi_calls;
    LONG btn_clicks;
    DWORD last_btn_id;
    BOOL support_ctrl_events;
    BOOL send_spurious_and_close;
    BOOL click_btn_and_close;
    DWORD edit_id;
    DWORD radio_id;
    DWORD btn_id;
} TestEvents;

static TestEvents *ev_from_ev(IFileDialogEvents *i) {
    return (TestEvents *)((char *)i - offsetof(TestEvents, ev_iface));
}
static TestEvents *ev_from_ctrl(IFileDialogControlEvents *i) {
    return (TestEvents *)((char *)i - offsetof(TestEvents, ctrl_iface));
}

static HRESULT STDMETHODCALLTYPE tev_QI(IFileDialogEvents *iface, REFIID riid, void **ppv) {
    TestEvents *t = ev_from_ev(iface);
    t->qi_calls++;
    if (!ppv) return E_POINTER;
    *ppv = NULL;
    if (t->support_ctrl_events && IsEqualIID(riid, &IID_IFileDialogControlEvents)) {
        InterlockedIncrement(&t->ref);
        *ppv = &t->ctrl_iface;
        return S_OK;
    }
    return E_NOINTERFACE;
}
static ULONG STDMETHODCALLTYPE tev_AddRef(IFileDialogEvents *iface) {
    return InterlockedIncrement(&ev_from_ev(iface)->ref);
}
static ULONG STDMETHODCALLTYPE tev_Release(IFileDialogEvents *iface) {
    return InterlockedDecrement(&ev_from_ev(iface)->ref);
}
static HRESULT STDMETHODCALLTYPE tev_OnFileOk(IFileDialogEvents *i, IFileDialog *d) { (void)i; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE tev_OnFolderChanging(IFileDialogEvents *i, IFileDialog *d, IShellItem *s) { (void)i; (void)d; (void)s; return S_OK; }
static HRESULT STDMETHODCALLTYPE tev_OnSelectionChange(IFileDialogEvents *i, IFileDialog *d) { (void)i; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE tev_OnShareViolation(IFileDialogEvents *i, IFileDialog *d, IShellItem *s, FDE_SHAREVIOLATION_RESPONSE *r) { (void)i; (void)d; (void)s; (void)r; return S_OK; }
static HRESULT STDMETHODCALLTYPE tev_OnTypeChange(IFileDialogEvents *i, IFileDialog *d) { (void)i; (void)d; return S_OK; }
static HRESULT STDMETHODCALLTYPE tev_OnOverwrite(IFileDialogEvents *i, IFileDialog *d, IShellItem *s, FDE_OVERWRITE_RESPONSE *r) { (void)i; (void)d; (void)s; (void)r; return S_OK; }

static HRESULT STDMETHODCALLTYPE tev_OnFolderChange(IFileDialogEvents *iface, IFileDialog *pfd) {
    TestEvents *t = ev_from_ev(iface);
    IOleWindow *ow = NULL;
    HWND hwnd = NULL;
    if (SUCCEEDED(IFileDialog_QueryInterface(pfd, &IID_IOleWindow, (void **)&ow)) && ow) {
        IOleWindow_GetWindow(ow, &hwnd);
        IOleWindow_Release(ow);
    }
    if (hwnd) {
        if (t->send_spurious_and_close) {
            /* Spurious notifications that must NOT trigger IFileDialogControlEvents QI */
            SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(t->edit_id, EN_UPDATE), (LPARAM)hwnd);
            SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(t->edit_id, EN_CHANGE), (LPARAM)hwnd);
            SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(t->radio_id, BN_KILLFOCUS /* 7 */), (LPARAM)hwnd);
            PostMessageW(hwnd, WM_COMMAND, IDCANCEL, 0);
        } else if (t->click_btn_and_close) {
            SendMessageW(hwnd, WM_COMMAND, MAKEWPARAM(t->btn_id, BN_CLICKED), (LPARAM)hwnd);
            PostMessageW(hwnd, WM_COMMAND, IDCANCEL, 0);
        }
    }
    return S_OK;
}

static HRESULT STDMETHODCALLTYPE tctrl_QI(IFileDialogControlEvents *i, REFIID r, void **p) {
    return tev_QI(&ev_from_ctrl(i)->ev_iface, r, p);
}
static ULONG STDMETHODCALLTYPE tctrl_AddRef(IFileDialogControlEvents *i) {
    return InterlockedIncrement(&ev_from_ctrl(i)->ref);
}
static ULONG STDMETHODCALLTYPE tctrl_Release(IFileDialogControlEvents *i) {
    return InterlockedDecrement(&ev_from_ctrl(i)->ref);
}
static HRESULT STDMETHODCALLTYPE tctrl_OnItemSelected(IFileDialogControlEvents *i, IFileDialogCustomize *c, DWORD a, DWORD b) { (void)i; (void)c; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE tctrl_OnButtonClicked(IFileDialogControlEvents *i, IFileDialogCustomize *c, DWORD id) {
    TestEvents *t = ev_from_ctrl(i);
    (void)c;
    t->btn_clicks++;
    t->last_btn_id = id;
    return S_OK;
}
static HRESULT STDMETHODCALLTYPE tctrl_OnCheckButtonToggled(IFileDialogControlEvents *i, IFileDialogCustomize *c, DWORD a, BOOL b) { (void)i; (void)c; (void)a; (void)b; return S_OK; }
static HRESULT STDMETHODCALLTYPE tctrl_OnControlActivating(IFileDialogControlEvents *i, IFileDialogCustomize *c, DWORD a) { (void)i; (void)c; (void)a; return S_OK; }

static IFileDialogEventsVtbl g_ev_vtbl = {
    tev_QI, tev_AddRef, tev_Release,
    tev_OnFileOk, tev_OnFolderChanging, tev_OnFolderChange,
    tev_OnSelectionChange, tev_OnShareViolation, tev_OnTypeChange, tev_OnOverwrite
};
static IFileDialogControlEventsVtbl g_ctrl_vtbl = {
    tctrl_QI, tctrl_AddRef, tctrl_Release,
    tctrl_OnItemSelected, tctrl_OnButtonClicked, tctrl_OnCheckButtonToggled, tctrl_OnControlActivating
};

static void test_comdlg_customize_qi(void) {
    IFileDialog *pfd = NULL;
    IFileDialogCustomize *pfdc = NULL;
    HRESULT hr = CoCreateInstance(&CLSID_FileOpenDialog, NULL, CLSCTX_INPROC_SERVER, &IID_IFileDialog, (void **)&pfd);
    CHECK(hr == S_OK && pfd != NULL);
    if (!pfd) return;
    hr = IFileDialog_QueryInterface(pfd, &IID_IFileDialogCustomize, (void **)&pfdc);
    CHECK(hr == S_OK && pfdc != NULL);
    if (!pfdc) { IFileDialog_Release(pfd); return; }

    CHECK(IFileDialogCustomize_AddEditBox(pfdc, 10, L"initial edit text") == S_OK);
    CHECK(IFileDialogCustomize_AddText(pfdc, 11, L"label text") == S_OK);
    CHECK(IFileDialogCustomize_AddRadioButtonList(pfdc, 12) == S_OK);
    CHECK(IFileDialogCustomize_AddControlItem(pfdc, 12, 1, L"radio1") == S_OK);
    CHECK(IFileDialogCustomize_AddCheckButton(pfdc, 13, L"check1", TRUE) == S_OK);
    CHECK(IFileDialogCustomize_AddPushButton(pfdc, 14, L"push1") == S_OK);

    TestEvents ev;
    memset(&ev, 0, sizeof(ev));
    ev.ev_iface.lpVtbl = &g_ev_vtbl;
    ev.ctrl_iface.lpVtbl = &g_ctrl_vtbl;
    ev.ref = 1;
    ev.edit_id = 10;
    ev.radio_id = 12;
    ev.btn_id = 14;
    ev.send_spurious_and_close = TRUE;

    DWORD cookie = 0;
    CHECK(IFileDialog_Advise(pfd, &ev.ev_iface, &cookie) == S_OK);
    hr = IFileDialog_Show(pfd, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED));
    CHECK(ev.qi_calls == 0);
    CHECK(IFileDialog_Unadvise(pfd, cookie) == S_OK);

    /* Now verify genuine PushButton BN_CLICKED DOES lazily QI and fire OnButtonClicked */
    ev.send_spurious_and_close = FALSE;
    ev.click_btn_and_close = TRUE;
    ev.support_ctrl_events = TRUE;
    ev.qi_calls = 0;
    ev.btn_clicks = 0;
    CHECK(IFileDialog_Advise(pfd, &ev.ev_iface, &cookie) == S_OK);
    hr = IFileDialog_Show(pfd, NULL);
    CHECK(hr == HRESULT_FROM_WIN32(ERROR_CANCELLED));
    CHECK(ev.qi_calls == 1);
    CHECK(ev.btn_clicks == 1 && ev.last_btn_id == 14);
    CHECK(IFileDialog_Unadvise(pfd, cookie) == S_OK);
    CHECK(ev.ref == 1);

    IFileDialogCustomize_Release(pfdc);
    IFileDialog_Release(pfd);
}

/* ---- 2-5. wldap32 regression tests ---- */

struct mock_paged_srv {
    SOCKET lsock;
};

static int recv_all(SOCKET s, unsigned char *buf, int n) {
    int got = 0;
    while (got < n) {
        int r = recv(s, (char *)buf + got, n - got, 0);
        if (r <= 0) return -1;
        got += r;
    }
    return 0;
}

static int recv_ber_msg(SOCKET s, unsigned char *buf, int cap) {
    if (recv_all(s, buf, 2) != 0 || buf[0] != 0x30) return -1;
    int hdr = 2, blen = 0;
    if (!(buf[1] & 0x80)) {
        blen = buf[1];
    } else {
        int nb = buf[1] & 0x7F;
        if (nb <= 0 || nb > 2 || recv_all(s, buf + 2, nb) != 0) return -1;
        hdr += nb;
        for (int i = 0; i < nb; i++) blen = (blen << 8) | buf[2 + i];
    }
    if (hdr + blen > cap) return -1;
    if (blen > 0 && recv_all(s, buf + hdr, blen) != 0) return -1;
    return hdr + blen;
}

static DWORD WINAPI mock_paged_server(void *arg) {
    struct mock_paged_srv *ms = (struct mock_paged_srv *)arg;
    SOCKET c = accept(ms->lsock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    unsigned char buf[1024];
    int n = recv_ber_msg(c, buf, (int)sizeof(buf));
    if (n > 0) {
        /* Extract msgid (single-byte INTEGER after outer SEQUENCE header) */
        int p = (buf[1] & 0x80) ? 2 + (buf[1] & 0x7F) : 2;
        unsigned char msgid = (p + 2 < n && buf[p] == 0x02 && buf[p + 1] == 1) ? buf[p + 2] : 1;
        /* SearchResultEntry: DN="", attr objectClass=["top"] */
        unsigned char entry[] = {
            0x30, 0x20, 0x02, 0x01, msgid,
            0x64, 0x1b, 0x04, 0x00,
            0x30, 0x17, 0x30, 0x15,
            0x04, 0x0b, 'o','b','j','e','c','t','C','l','a','s','s',
            0x31, 0x06, 0x04, 0x03, 't','o','p'
        };
        entry[1] = (unsigned char)(sizeof(entry) - 2);
        entry[6] = (unsigned char)(sizeof(entry) - 7);
        send(c, (const char *)entry, (int)sizeof(entry), 0);

        /* SearchResultReference (non-head node in multi-node chain): ldap://ref.example.com/dc=example */
        static const char ref_uri[] = "ldap://ref.example.com/dc=example";
        unsigned char ref_pkt[64];
        int ulen = (int)(sizeof(ref_uri) - 1);
        ref_pkt[0] = 0x30;
        ref_pkt[1] = (unsigned char)(3 + 2 + 2 + ulen);
        ref_pkt[2] = 0x02; ref_pkt[3] = 0x01; ref_pkt[4] = msgid;
        ref_pkt[5] = 0x73; ref_pkt[6] = (unsigned char)(2 + ulen);
        ref_pkt[7] = 0x04; ref_pkt[8] = (unsigned char)ulen;
        memcpy(ref_pkt + 9, ref_uri, (size_t)ulen);
        send(c, (const char *)ref_pkt, 9 + ulen, 0);

        /* SearchResultDone with pagedResultsControl (1.2.840.113556.1.4.319, size=0, cookie="") */
        unsigned char done[] = {
            0x30, 0x30, 0x02, 0x01, msgid,
            0x65, 0x07, 0x0a, 0x01, 0x00, 0x04, 0x00, 0x04, 0x00,
            0xa0, 0x22,
              0x30, 0x20,
                0x04, 0x16, '1','.','2','.','8','4','0','.','1','1','3','5','5','6','.','1','.','4','.','3','1','9',
                0x04, 0x06, 0x30, 0x04, 0x02, 0x01, 0x00, 0x04, 0x00
        };
        done[1] = (unsigned char)(sizeof(done) - 2);
        send(c, (const char *)done, (int)sizeof(done), 0);
    }
    /* Wait briefly for unbind/close */
    recv(c, (char *)buf, sizeof(buf), 0);
    closesocket(c);
    return 0;
}

struct tls_probe_srv {
    SOCKET lsock;
    unsigned char first_byte;
    int got_byte;
};

static DWORD WINAPI tls_probe_server(void *arg) {
    struct tls_probe_srv *ts = (struct tls_probe_srv *)arg;
    SOCKET c = accept(ts->lsock, NULL, NULL);
    if (c == INVALID_SOCKET) return 1;
    unsigned char b = 0;
    int r = recv(c, (char *)&b, 1, 0);
    if (r == 1) {
        ts->first_byte = b;
        ts->got_byte = 1;
    }
    closesocket(c);
    return 0;
}

static void test_wldap32_fixes(void) {
    /* 2. LDAP_OPT_SSL strict 0/1 validation */
    LDAP *ld = ldap_initA((char *)"127.0.0.1", 389);
    CHECK(ld != NULL);
    if (!ld) return;

    ULONG val = 2;
    CHECK(ldap_set_option(ld, LDAP_OPT_SSL, &val) == LDAP_PARAM_ERROR);
    CHECK(ldap_set_optionW(ld, LDAP_OPT_SSL, &val) == LDAP_PARAM_ERROR);
    CHECK(ldap_set_option(ld, LDAP_OPT_SSL, (void *)(ULONG_PTR)2) == LDAP_PARAM_ERROR);

    val = 1;
    CHECK(ldap_set_option(ld, LDAP_OPT_SSL, &val) == LDAP_SUCCESS);
    ULONG out = 0xdeadbeef;
    CHECK(ldap_get_option(ld, LDAP_OPT_SSL, &out) == LDAP_SUCCESS && out == 1);

    val = 0;
    CHECK(ldap_set_optionW(ld, LDAP_OPT_SSL, &val) == LDAP_SUCCESS);
    out = 0xdeadbeef;
    CHECK(ldap_get_optionW(ld, LDAP_OPT_SSL, &out) == LDAP_SUCCESS && out == 0);

    CHECK(ldap_set_option(ld, LDAP_OPT_SSL, LDAP_OPT_ON) == LDAP_SUCCESS);
    CHECK(ldap_set_option(ld, LDAP_OPT_SSL, LDAP_OPT_OFF) == LDAP_SUCCESS);

    /* 3. ldap_parse_resultA/W, ldap_parse_extended_resultA/W, ldap_parse_referenceA/W validation */
    LDAPControlA **sctrls_a = NULL;
    LDAPControlW **sctrls_w = NULL;
    char *ext_oid_a = NULL;
    WCHAR *ext_oid_w = NULL;
    struct berval *ext_data = NULL;
    char **refs_a = NULL;
    WCHAR **refs_w = NULL;
    LDAPMessage forged;
    memset(&forged, 0, sizeof(forged));
    forged.lm_ber = (void *)(ULONG_PTR)0xdeadbeef;

    CHECK(ldap_parse_resultA(NULL, NULL, NULL, NULL, NULL, NULL, &sctrls_a, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_resultW(NULL, NULL, NULL, NULL, NULL, NULL, &sctrls_w, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_resultA(ld, NULL, NULL, NULL, NULL, NULL, &sctrls_a, 0) == LDAP_NO_RESULTS_RETURNED);
    CHECK(LdapGetLastError() == LDAP_NO_RESULTS_RETURNED);
    CHECK(ldap_parse_resultW(ld, NULL, NULL, NULL, NULL, NULL, &sctrls_w, 0) == LDAP_NO_RESULTS_RETURNED);
    CHECK(LdapGetLastError() == LDAP_NO_RESULTS_RETURNED);
    CHECK(ldap_parse_resultA(ld, &forged, NULL, NULL, NULL, NULL, &sctrls_a, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_resultW(ld, &forged, NULL, NULL, NULL, NULL, &sctrls_w, 0) == LDAP_PARAM_ERROR);

    CHECK(ldap_parse_extended_resultA(NULL, NULL, &ext_oid_a, &ext_data, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_extended_resultW(NULL, NULL, &ext_oid_w, &ext_data, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_extended_resultA(ld, NULL, &ext_oid_a, &ext_data, 0) == LDAP_NO_RESULTS_RETURNED);
    CHECK(LdapGetLastError() == LDAP_NO_RESULTS_RETURNED);
    CHECK(ldap_parse_extended_resultW(ld, NULL, &ext_oid_w, &ext_data, 0) == LDAP_NO_RESULTS_RETURNED);
    CHECK(LdapGetLastError() == LDAP_NO_RESULTS_RETURNED);
    CHECK(ldap_parse_extended_resultA(ld, &forged, &ext_oid_a, &ext_data, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_extended_resultW(ld, &forged, &ext_oid_w, &ext_data, 0) == LDAP_PARAM_ERROR);

    CHECK(ldap_parse_referenceA(NULL, &forged, &refs_a) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_referenceW(NULL, &forged, &refs_w) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_referenceA(ld, NULL, &refs_a) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_referenceW(ld, NULL, &refs_w) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_referenceA(ld, &forged, &refs_a) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_referenceW(ld, &forged, &refs_w) == LDAP_PARAM_ERROR);
    ldap_unbind(ld);

    /* 4. ldap_get_next_page_s zeroes *total_count and *results on LDAP_NO_RESULTS_RETURNED */
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(ls != INVALID_SOCKET);
    struct sockaddr_in sin;
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(ls, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    int slen = sizeof(sin);
    CHECK(getsockname(ls, (struct sockaddr *)&sin, &slen) == 0);
    CHECK(listen(ls, 2) == 0);
    USHORT port = ntohs(sin.sin_port);

    struct mock_paged_srv ms = { ls };
    HANDLE hthr = CreateThread(NULL, 0, mock_paged_server, &ms, 0, NULL);
    CHECK(hthr != NULL);

    LDAP *pld = ldap_initA((char *)"127.0.0.1", port);
    CHECK(pld != NULL);
    ULONG ver = LDAP_VERSION3;
    CHECK(ldap_set_optionW(pld, LDAP_OPT_PROTOCOL_VERSION, &ver) == LDAP_SUCCESS);
    PLDAPSearch srch = ldap_search_init_pageW(pld, (WCHAR *)L"", LDAP_SCOPE_BASE,
                                              (WCHAR *)L"(objectclass=*)", NULL, FALSE,
                                              NULL, NULL, 0, 0, NULL);
    CHECK(srch != NULL);

    ULONG count = 0xdeadbeef;
    LDAPMessage *res = (LDAPMessage *)(ULONG_PTR)0xdeadbeef;
    ULONG rc = ldap_get_next_page_s(pld, srch, NULL, 1, &count, &res);
    CHECK(rc == LDAP_SUCCESS);
    CHECK(res != NULL);
    CHECK(count == 0);
    /* Verify non-head SearchResultReference node succeeds in ldap_parse_referenceA/W */
    LDAPMessage *ref_msg = ldap_first_reference(pld, res);
    CHECK(ref_msg != NULL && ref_msg != res);
    if (ref_msg) {
        refs_a = NULL;
        CHECK(ldap_parse_referenceA(pld, ref_msg, &refs_a) == LDAP_SUCCESS);
        CHECK(refs_a != NULL && refs_a[0] != NULL && strcmp(refs_a[0], "ldap://ref.example.com/dc=example") == 0);
        if (refs_a) ldap_value_freeA(refs_a);

        refs_w = NULL;
        CHECK(ldap_parse_referenceW(pld, ref_msg, &refs_w) == LDAP_SUCCESS);
        CHECK(refs_w != NULL && refs_w[0] != NULL && wcscmp(refs_w[0], L"ldap://ref.example.com/dc=example") == 0);
        if (refs_w) ldap_value_freeW(refs_w);

        CHECK(ldap_parse_referenceA(NULL, ref_msg, &refs_a) == LDAP_PARAM_ERROR);
        CHECK(ldap_parse_referenceW(NULL, ref_msg, &refs_w) == LDAP_PARAM_ERROR);
    }

    /* Verify NULL ld rejected even with a real tracked LDAPMessage */
    CHECK(ldap_parse_extended_resultA(NULL, res, &ext_oid_a, &ext_data, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_extended_resultW(NULL, res, &ext_oid_w, &ext_data, 0) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_referenceA(NULL, res, &refs_a) == LDAP_PARAM_ERROR);
    CHECK(ldap_parse_referenceW(NULL, res, &refs_w) == LDAP_PARAM_ERROR);
    if (res) ldap_msgfree(res);

    /* Bad out-pointers in ldap_get_next_page_s must fail with LDAP_PARAM_ERROR, set LdapGetLastError, and not clobber *results */
    res = (LDAPMessage *)(ULONG_PTR)0x12345678;
    CHECK(ldap_get_next_page_s(pld, srch, NULL, 1, (ULONG *)(ULONG_PTR)1, &res) == LDAP_PARAM_ERROR);
    CHECK(LdapGetLastError() == LDAP_PARAM_ERROR);
    CHECK(res == (LDAPMessage *)(ULONG_PTR)0x12345678);
    CHECK(ldap_get_next_page_s(pld, srch, NULL, 1, &count, (LDAPMessage **)(ULONG_PTR)1) == LDAP_PARAM_ERROR);
    CHECK(LdapGetLastError() == LDAP_PARAM_ERROR);

    /* Async ldap_get_next_page rejects NULL / unwritable msgid with LDAP_PARAM_ERROR */
    CHECK(ldap_get_next_page(pld, srch, 1, NULL) == LDAP_PARAM_ERROR);
    CHECK(LdapGetLastError() == LDAP_PARAM_ERROR);
    CHECK(ldap_get_next_page(pld, srch, 1, (ULONG *)(ULONG_PTR)1) == LDAP_PARAM_ERROR);
    CHECK(LdapGetLastError() == LDAP_PARAM_ERROR);

    /* Next page after empty cookie: LDAP_NO_RESULTS_RETURNED with res == NULL and count == 0 */
    count = 0xdeadbeef;
    res = (LDAPMessage *)(ULONG_PTR)0xdeadbeef;
    rc = ldap_get_next_page_s(pld, srch, NULL, 1, &count, &res);
    CHECK(rc == LDAP_NO_RESULTS_RETURNED);
    CHECK(res == NULL);
    CHECK(count == 0);
    CHECK(LdapGetLastError() == LDAP_NO_RESULTS_RETURNED);

    ldap_search_abandon_page(pld, srch);
    ldap_unbind(pld);
    WaitForSingleObject(hthr, 5000);
    CloseHandle(hthr);
    closesocket(ls);

    /* 5a. Ephemeral port with LDAP_OPT_SSL=ON sends TLS ClientHello (0x16) */
    SOCKET tsock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(tsock != INVALID_SOCKET);
    memset(&sin, 0, sizeof(sin));
    sin.sin_family = AF_INET;
    sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    sin.sin_port = 0;
    CHECK(bind(tsock, (struct sockaddr *)&sin, sizeof(sin)) == 0);
    slen = sizeof(sin);
    CHECK(getsockname(tsock, (struct sockaddr *)&sin, &slen) == 0);
    CHECK(listen(tsock, 2) == 0);
    struct tls_probe_srv tp = { tsock, 0, 0 };
    HANDLE tthr = CreateThread(NULL, 0, tls_probe_server, &tp, 0, NULL);
    CHECK(tthr != NULL);

    LDAP *tld = ldap_initA((char *)"127.0.0.1", ntohs(sin.sin_port));
    CHECK(tld != NULL);
    CHECK(ldap_set_option(tld, LDAP_OPT_SSL, LDAP_OPT_ON) == LDAP_SUCCESS);
    (void)ldap_connect(tld, NULL);
    ldap_unbind(tld);
    WaitForSingleObject(tthr, 5000);
    CloseHandle(tthr);
    closesocket(tsock);
    CHECK(tp.got_byte && tp.first_byte == 0x16);

    /* 5b. Unprivileged LDAPS GC port 3269: LDAP_VERSION3 + LDAP_OPT_SSL=OFF auto-enables TLS (0x16),
     * whereas LDAP_VERSION2 + LDAP_OPT_SSL=OFF stays plaintext ASN.1 LDAP (0x30). */
    SOCKET s3269 = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    CHECK(s3269 != INVALID_SOCKET);
    if (s3269 != INVALID_SOCKET) {
        int reuse = 1;
        setsockopt(s3269, SOL_SOCKET, SO_REUSEADDR, (const char *)&reuse, sizeof(reuse));
        memset(&sin, 0, sizeof(sin));
        sin.sin_family = AF_INET;
        sin.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        sin.sin_port = htons(3269);
        CHECK(bind(s3269, (struct sockaddr *)&sin, sizeof(sin)) == 0);
        CHECK(listen(s3269, 4) == 0);

        struct tls_probe_srv tp3269_v3 = { s3269, 0, 0 };
        HANDLE thr3269_v3 = CreateThread(NULL, 0, tls_probe_server, &tp3269_v3, 0, NULL);
        CHECK(thr3269_v3 != NULL);
        LDAP *ld_v3 = ldap_initA((char *)"127.0.0.1", 3269);
        CHECK(ld_v3 != NULL);
        ver = LDAP_VERSION3;
        CHECK(ldap_set_option(ld_v3, LDAP_OPT_PROTOCOL_VERSION, &ver) == LDAP_SUCCESS);
        CHECK(ldap_set_option(ld_v3, LDAP_OPT_SSL, LDAP_OPT_OFF) == LDAP_SUCCESS);
        (void)ldap_connect(ld_v3, NULL);
        ldap_unbind(ld_v3);
        WaitForSingleObject(thr3269_v3, 5000);
        CloseHandle(thr3269_v3);
        CHECK(tp3269_v3.got_byte && tp3269_v3.first_byte == 0x16);

        struct tls_probe_srv tp3269_v2 = { s3269, 0, 0 };
        HANDLE thr3269_v2 = CreateThread(NULL, 0, tls_probe_server, &tp3269_v2, 0, NULL);
        CHECK(thr3269_v2 != NULL);
        LDAP *ld_v2 = ldap_initA((char *)"127.0.0.1", 3269);
        CHECK(ld_v2 != NULL);
        CHECK(ldap_set_option(ld_v2, LDAP_OPT_SSL, LDAP_OPT_OFF) == LDAP_SUCCESS);
        (void)ldap_simple_bind_sA(ld_v2, NULL, NULL);
        ldap_unbind(ld_v2);
        WaitForSingleObject(thr3269_v2, 5000);
        CloseHandle(thr3269_v2);
        CHECK(tp3269_v2.got_byte && tp3269_v2.first_byte == 0x30);

        closesocket(s3269);
    }
}

int main(void) {
    WSADATA wsa;
    CHECK(WSAStartup(MAKEWORD(2, 2), &wsa) == 0);
    CHECK(SUCCEEDED(OleInitialize(NULL)));

    test_comdlg_customize_qi();
    test_wldap32_fixes();

    OleUninitialize();
    WSACleanup();

    if (fails) {
        printf("TEST_WAVE_BQ_SEC_LDAP_1439 FAILED (%d)\n", fails);
        return 1;
    }
    printf("TEST_WAVE_BQ_SEC_LDAP_1439 OK\n");
    return 0;
}
