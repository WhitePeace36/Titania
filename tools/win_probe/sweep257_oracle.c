/*
 * sweep257_oracle.c - suite "q1440revoke3": question 322, webservices.dll and a revocation list that cannot be had, and other bad certificates.
 *   nobody   (a) nobody listens at the address of the list: the first send, by what is set
 *   several  (d) (c) unknown root (1), other name (2), expired (4), revoked (8) together: which code comes, by client; and what is left when some are ignored
 *   address  (e) malformed addresses: WsOpenServiceProxy, the first WsCall, WsOpenChannel, the first WsSendMessage
 *   silent   (b) the server of the list takes the connection and never answers (sweep258_oracle.c, sweep259_oracle.c: it takes Windows 15 seconds)
 * Servers, certificates and clients: sweep247_oracle.c. Only on a throw-away machine. Frame and output: see q1440.h.
 */
#ifndef Q257_NAME
#define Q257_NAME "q1440revoke3"
#define Q257_SET 0
#endif
#define Q247_PART
#include "sweep247_oracle.c"
static void t_row(int waits) { SAY("; the_server:%s; the_list_was_asked_for=%d", r_log[0] ? r_log : " nothing", k_fetched != 0); g_ret = 0; g_exc = 0; ROWST("%s", m_o); if (waits) { k_down(); NEXT_PROCESS(); } }
static int t_up(void) { int l = -1; m_o[0] = r_log[0] = 0; if (!k_up() || (l = k_leaf())) { SAY("set_up_fails(%d,%lu) ", l, GetLastError()); g_ret = 0; g_exc = 0; ROWST("%s", m_o); return 0; } k_fetched = 0; return 1; }
static void t_case(void) { DWORD t0 = GetTickCount(), t; int w; HANDLE h = CreateThread(NULL, 0, k_client, NULL, 0, NULL); w = WaitForSingleObject(h, 13000) != 0; t = GetTickCount() - t0; if (w) SAY("WAITS "); Sleep(20); SAY("time=%s", t < 1500 ? "short" : t < 6000 ? "some_seconds" : "long"); t_row(w); }
static void grp_nobody(int arg) { static const int who[] = { WS_DEFAULT, WS_IGNORE_0, WS_IGNORE_NONE, WS_IGNORE }; int k; (void)arg; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; } k_kind = NOBODY; for (k = 0; k < 4; k++) if (CASE("%s", cn_[who[k]])) { k_who = who[k]; if (t_up()) t_case(); } if (k_root) k_down(); }
static void grp_several(int arg)
{
    static const int who[] = { WS_DEFAULT, WH_REQ1, SC_CHAIN }, ig[] = { 0x01, 0x02, 0x04, 0x08, 0x10, 0x05, 0x09, 0x0C, 0x0D, 0x0F, 0x1F }; int k, b; (void)arg; if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; }
#define WHAT(b) (b) & 1 ? ",unknown_root" : "", (b) & 2 ? ",other_name" : "", (b) & 4 ? ",expired" : "", (b) & 8 ? ",revoked" : ""
    for (b = 1; b < 16; b++) for (k = 0; k < 3; k++) if (CASE("%s%s%s%s.%s", WHAT(b), cn_[who[k]])) { k_who = who[k]; k_bad = b & 7; k_kind = b & 8 ? REVOKED : GOOD; if (t_up()) t_case(); }
    k_who = WS_IGNORE; for (b = 15; b > 6; b -= 8) for (k = 0; k < 11; k++) if (CASE("%s%s%s%s.webservices.ignore_%X", WHAT(b), ig[k])) { k_ignore = ig[k]; k_bad = b & 7; k_kind = b & 8 ? REVOKED : GOOD; if (t_up()) t_case(); }
    k_ignore = -1; k_bad = 0; if (k_root) k_down();
}
static void grp_address(int arg)
{
    static const WCHAR *const u[] = { L"", L"x", L"http", L"http:", L"http:/", L"http://", L"http:///q", L"http:/127.0.0.1/", L"127.0.0.1", L"//127.0.0.1/", L"/q", L"http://127.0.0.1:99999/", L"http://127.0.0.1:/", L"http://127.0.0.1:12x/", L"http://127.0.0.1:-1/", L"http://[::1/", L"http://[x]/", L"http://a b/", L" http://127.0.0.1/", L"http://%zz/", L"ftp://127.0.0.1/", L"net.tcp://127.0.0.1/", L"soap.udp://127.0.0.1/", L"https://127.0.0.1:1/", L"http://?q", L"http://#f", L"http://user@127.0.0.1:1/", L"http://127.0.0.1:1/a b", L"http://127.0.0.1:1/%zz", L"http://127.0.0.1:1/" }; int i; (void)arg;
    for (i = 0; i < (int)(sizeof u / sizeof *u); i++) if (CASE("url_%02d", i)) {
        WS_SERVICE_PROXY *px = NULL; WS_CHANNEL *c = NULL; WS_ENDPOINT_ADDRESS ep; WS_HEAP *h = NULL; int in = 5, out = 0, *po = &out, seven = 7; const void *args[2]; WS_MESSAGE *m; HRESULT hr; DWORD t0 = GetTickCount(); m_o[0] = 0; args[0] = &in; args[1] = &po; memset(&ep, 0, sizeof ep); ep.url.length = (ULONG)wcslen(u[i]); ep.url.chars = (WCHAR *)u[i]; SAY("\"%ls\" ", u[i]);
        hr = WsCreateServiceProxy(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, NULL, 0, NULL, 0, &px, NULL); if (hr) SAY("WsCreateServiceProxy=%08lX ", (DWORD)hr); else { hr = WsOpenServiceProxy(px, &ep, NULL, NULL); SAY("WsOpenServiceProxy=%08lX ", (DWORD)hr); WsCreateHeap(1 << 16, 0, NULL, 0, &h, NULL); hr = WsCall(px, &q_op, args, h, NULL, 0, NULL, NULL); SAY("WsCall=%08lX ", (DWORD)hr); }
        hr = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, NULL, 0, NULL, &c, NULL); if (hr) SAY("WsCreateChannel=%08lX ", (DWORD)hr); else { hr = WsOpenChannel(c, &ep, NULL, NULL); SAY("WsOpenChannel=%08lX ", (DWORD)hr); if (!hr) { m = msg(c); hr = WsSendMessage(c, m, &w_desc, WS_WRITE_REQUIRED_VALUE, &seven, sizeof seven, NULL, NULL); SAY("WsSendMessage=%08lX ", (DWORD)hr); } }
        SAY("time=%s", GetTickCount() - t0 < 1500 ? "short" : "some_seconds"); g_ret = 0; g_exc = 0; ROWST("%s", m_o);
    }
}
/* ==== (b) ==== */
enum { S_NOTHING, S_SEND, S_CONNECT, S_RESPONSE, S_ABORT, S_ASYNC, S_ASYNC_ABORT, S_ALL, S_IGNORE, N_S };
static const char *const sn_[] = { "nothing_set", "SEND_TIMEOUT_2000", "CONNECT_TIMEOUT_2000", "RECEIVE_RESPONSE_TIMEOUT_2000", "WsAbortChannel_after_1_s", "async", "async.WsAbortChannel_after_1_s", "all_timeouts_2000", "ignore_10" };
static WS_CHANNEL *volatile s_chan; static int s_k; static HANDLE s_ev; static volatile DWORD s_done, s_tid, s_t0; static volatile HRESULT s_res;
#define SEC(a) ((GetTickCount() - (a) + 500) / 1000)
static void CALLBACK s_cb(HRESULT hr, WS_CALLBACK_MODEL m, void *st) { (void)m; (void)st; s_res = hr; s_done = GetTickCount(); s_tid = GetCurrentThreadId(); SetEvent(s_ev); }
static HRESULT s_wait(const char *what, HRESULT hr, DWORD t) { SAY("%s=%08lX_after_%lu_s ", what, (DWORD)hr, SEC(t)); if (hr == (HRESULT)0x003D0000) { DWORD w = WaitForSingleObject(s_ev, 22000); ResetEvent(s_ev); if (w) { SAY("no_callback "); return E_FAIL; } SAY("callback=%08lX_after_%lu_s_on_%s ", (DWORD)s_res, (s_done - t + 500) / 1000, s_tid == GetCurrentThreadId() ? "the_calling_thread" : "another_thread"); return s_res; } return hr; }
static DWORD WINAPI s_client(void *p)
{
    WS_SECURITY_DESCRIPTION sd; WS_SSL_TRANSPORT_SECURITY_BINDING b; WS_SECURITY_BINDING *l[1]; WS_SECURITY_BINDING_PROPERTY bp; WS_CHANNEL_PROPERTY cp[3]; ULONG two = 2000, ten = 0x10, n = 0; WS_CHANNEL *c = NULL; WS_ENDPOINT_ADDRESS ep; WCHAR u[60]; WS_ASYNC_CONTEXT ac, *a = s_k == S_ASYNC || s_k == S_ASYNC_ABORT ? &ac : NULL; HRESULT h; int seven = 7; DWORD t; (void)p; ac.callback = s_cb; ac.callbackState = NULL; memset(&sd, 0, sizeof sd); memset(&b, 0, sizeof b); b.binding.bindingType = (WS_SECURITY_BINDING_TYPE)1; l[0] = &b.binding; sd.securityBindings = l; sd.securityBindingCount = 1; if (s_k == S_IGNORE) { bp.id = (WS_SECURITY_BINDING_PROPERTY_ID)20; bp.value = &ten; bp.valueSize = 4; b.binding.properties = &bp; b.binding.propertyCount = 1; }
#define CPROP(i) (cp[n].id = (WS_CHANNEL_PROPERTY_ID)(i), cp[n].value = &two, cp[n].valueSize = 4, n++)
    if (s_k == S_CONNECT || s_k == S_ALL) CPROP(12); if (s_k == S_SEND || s_k == S_ALL) CPROP(13); if (s_k == S_RESPONSE || s_k == S_ALL) CPROP(14);
    h = WsCreateChannel(WS_CHANNEL_TYPE_REQUEST, WS_HTTP_CHANNEL_BINDING, n ? cp : NULL, n, &sd, &c, NULL); if (h) { SAY("WsCreateChannel=%08lX ", (DWORD)h); return 0; } s_chan = c; memset(&ep, 0, sizeof ep); ep.url.length = (ULONG)_snwprintf(u, 60, L"https://127.0.0.1:%d/q", k_port[0]); ep.url.chars = u;
    t = GetTickCount(); h = WsOpenChannel(c, &ep, a, NULL); if (s_wait("WsOpenChannel", h, t)) return 0; t = GetTickCount(); s_t0 = t; h = WsSendMessage(c, msg(c), &w_desc, WS_WRITE_REQUIRED_VALUE, &seven, sizeof seven, a, NULL); s_wait("WsSendMessage", h, t); return 0;
}
static void grp_silent(int arg)
{
    if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; } k_kind = SILENT; for (s_k = arg ? S_ABORT : 0; s_k < (arg ? N_S : S_ABORT); s_k++) if (CASE("%s", sn_[s_k])) {
        HANDLE t; DWORD t0; int w; char ab[80] = ""; if (!t_up()) continue; s_ev = CreateEventW(NULL, TRUE, FALSE, NULL); s_t0 = 0; s_chan = NULL; t0 = GetTickCount(); t = CreateThread(NULL, 0, s_client, NULL, 0, NULL);
        if (s_k == S_ABORT || s_k == S_ASYNC_ABORT) { DWORD ta; HRESULT h; while ((!s_t0 || !k_fetched) && GetTickCount() - t0 < 5000) Sleep(5); Sleep(1000); ta = GetTickCount(); h = ((HRESULT(WINAPI *)(WS_CHANNEL *, WS_ERROR *))GET(GetModuleHandleW(L"webservices.dll"), "WsAbortChannel"))(s_chan, NULL); sprintf(ab, "WsAbortChannel=%08lX_after_%lu_s ", (DWORD)h, SEC(ta)); }
        w = WaitForSingleObject(t, 21000 - (GetTickCount() - t0)) != 0; if (w) SAY("WAITS_LONGER_THAN_21_s "); SAY("%s", ab); t_row(w);
    }
    if (k_root) k_down();
}
#if Q257_SET == 0
static const Group groups[] = { { "address", grp_address, 0, 0, 25000 }, { "several", grp_several, 0, 0, 46000 }, { "nobody", grp_nobody, 0, 0, 46000 } };
#else
static const Group groups[] = { { "silent", grp_silent, Q257_SET - 1, 0, 82000 } };
#endif
int main(int argc, char **argv) { (void)main_150; (void)grp_ldap; (void)grp_ws2; (void)one_case; (void)grp_alg; (void)y_cert; (void)grp_doc; (void)grp_whr; (void)get_opt; (void)grp_winhttp; (void)grp_wininet; (void)grp_cred; (void)grp_encoder; (void)grp_revoke; (void)grp_address; (void)grp_several; (void)grp_nobody; (void)grp_silent; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, Q257_NAME); }
