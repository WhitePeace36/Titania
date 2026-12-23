/*
 * sweep267_oracle.c - suite "q1440core5": question 326, what sweep261_oracle.c left open.
 *   etw      a trace session that was stopped: NtTraceControl(3 = query) by its number and by its name, ControlTrace
 *   ktm      NtGetNotificationResourceManager: a thread waits and another closes the manager, the call after the close, the packet of a joined port
 *   ui       RtlGetUILanguageInfo beside GetUILanguageInfo: the attributes
 *   ssl      SslEnumEccCurves: number, size of the block, its first 1600 bytes
 *   winbio   WinBioGetCredentialState, WinBioSetProperty and WinBioGetProperty
 *   asn      WVTAsn1CatMemberInfo2Encode and Decode
 *   rxact    RtlApplyRXact, RtlApplyRXactNoFlush and RtlAbortRXact without a start, RtlStartRXact twice
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <wmistr.h>
#include <evntrace.h>
#include <wincrypt.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "crypt32.lib")
#endif
static char o_[5000];
#define SAY(...) snprintf(o_ + strlen(o_), sizeof o_ - strlen(o_), __VA_ARGS__)
static void put_row(void) { g_ret = 0; g_exc = 0; ROWST("%s", o_); }
static void hex(const BYTE *p, int n) { int i; for (i = 0; i < n; i++) SAY("%02X", p[i]); }

static void grp_etw(int arg)
{
    static const char *const cn[] = { "by_number", "by_name", "by_both", "ControlTrace.query_by_number", "ControlTrace.query_by_name", "ControlTrace.stop_again", "NtTraceControl.while_it_runs.by_number" }; int i; (void)arg;
    for (i = 0; i < 7; i++) if (CASE("%s.%s", i == 6 ? "session" : "stopped_session", cn[i])) {
        struct { EVENT_TRACE_PROPERTIES p; WCHAR n[130], f[130]; } q; TRACEHANDLE h = 0; ULONG e, id, got = 0; LONG st; PF(LONG, (WINAPI *tc))(ULONG, void *, ULONG, void *, ULONG, ULONG *) = GET(g_nt, "NtTraceControl"); static const WCHAR nm[] = L"q1440stopped"; o_[0] = 0;
#define FRESH() (memset(&q, 0, sizeof q), q.p.Wnode.BufferSize = sizeof q, q.p.Wnode.Flags = WNODE_FLAG_TRACED_GUID, q.p.Wnode.ClientContext = 1, q.p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE, q.p.LoggerNameOffset = (ULONG)((BYTE *)q.n - (BYTE *)&q), q.p.LogFileNameOffset = (ULONG)((BYTE *)q.f - (BYTE *)&q))
        FRESH(); ControlTraceW(0, nm, &q.p, EVENT_TRACE_CONTROL_STOP); FRESH(); e = StartTraceW(&h, nm, &q.p); id = (ULONG)(h & 0xFFFF); SAY("StartTrace=%lu ", e); if (i != 6) { FRESH(); e = ControlTraceW(h, NULL, &q.p, EVENT_TRACE_CONTROL_STOP); SAY("stop=%lu ", e); } FRESH();
        if (i < 3 || i == 6) { if (i != 1) q.p.Wnode.HistoricalContext = id; if (i == 1 || i == 2) wcscpy(q.n, nm); st = tc(3, &q, sizeof q, &q, sizeof q, &got); SAY("NtTraceControl(3)=%08lX returned=%lX", st, got); g_ret = st; }
        else { e = ControlTraceW(i == 4 ? 0 : h, i == 4 ? nm : NULL, &q.p, i == 5 ? EVENT_TRACE_CONTROL_STOP : EVENT_TRACE_CONTROL_QUERY); SAY("ControlTrace=%lu", e); g_ret = e; }
        g_exc = 0; ROWST("%s", o_); if (i == 6) { FRESH(); ControlTraceW(h, NULL, &q.p, EVENT_TRACE_CONTROL_STOP); }
    }
}
typedef LONG(WINAPI *gn_t)(HANDLE, void *, ULONG, LARGE_INTEGER *, ULONG *, ULONG, ULONG_PTR); static gn_t k_get; static HANDLE k_rm; static volatile LONG k_st = 0x1440; static BYTE k_tn[256];
static DWORD WINAPI k_wait(void *p) { ULONG n = 0; (void)p; k_st = k_get(k_rm, k_tn, sizeof k_tn, NULL, &n, 0, 0); return 0; }
static void grp_ktm(int arg)
{
    static const char *const cn[] = { "a_thread_waits_and_the_manager_is_closed", "the_call_after_the_close", "a_joined_port_and_the_manager_is_closed", "a_timeout_of_100_ms", "a_timeout_of_0" }; int i, r; (void)arg;
    for (r = 0; r < 2; r++) for (i = 0; i < 5; i++) if (CASE("%s.%s", r ? "after_NtRecoverResourceManager" : "not_recovered", cn[i])) {
        HANDLE tm = NULL, port, t; LONG st; GUID g = { 0x1440, 1, 2, { 3, 4, 5, 6, 7, 8, 9, 10 } }; LARGE_INTEGER to; ULONG n = 0; o_[0] = 0; g.Data2 = (USHORT)GetTickCount(); g.Data3 = (USHORT)(r * 8 + i); k_get = (gn_t)GET(g_nt, "NtGetNotificationResourceManager"); to.QuadPart = i == 3 ? -1000000 : 0;
        st = ((LONG(WINAPI *)(HANDLE *, DWORD, void *, void *, ULONG, ULONG))GET(g_nt, "NtCreateTransactionManager"))(&tm, 0x1F003F, NULL, NULL, 1 /* VOLATILE */, 0); SAY("transaction_manager=%08lX ", st); st = ((LONG(WINAPI *)(HANDLE *, DWORD, HANDLE, GUID *, void *, ULONG, void *))GET(g_nt, "NtCreateResourceManager"))(&k_rm, 0x1F007F, tm, &g, NULL, 1, NULL); SAY("resource_manager=%08lX ", st); if (st < 0) { put_row(); NEXT_PROCESS(); }
        if (r) { st = ((LONG(WINAPI *)(HANDLE))GET(g_nt, "NtRecoverResourceManager"))(k_rm); SAY("recover=%08lX ", st); }
        if (i == 0) { t = CreateThread(NULL, 0, k_wait, NULL, 0, NULL); Sleep(100); SAY("after_100_ms=%s ", WaitForSingleObject(t, 0) ? "waits" : "back"); SAY("CloseHandle=%d ", CloseHandle(k_rm)); if (WaitForSingleObject(t, 2000)) SAY("still_waits_after_2_s"); else SAY("the_waiting_call=%08lX", (DWORD)k_st); }
        else if (i == 1) { CloseHandle(k_rm); st = k_get(k_rm, k_tn, sizeof k_tn, &to, &n, 0, 0); SAY("status=%08lX", st); }
        else if (i == 2) { struct { HANDLE port; ULONG_PTR key; } in; void *key = NULL, *val = NULL; ULONG_PTR io[2] = { 0x1440, 0x1440 }; port = CreateIoCompletionPort(INVALID_HANDLE_VALUE, NULL, 0, 0); in.port = port; in.key = 0x4321; st = ((LONG(WINAPI *)(HANDLE, ULONG, void *, ULONG))GET(g_nt, "NtSetInformationResourceManager"))(k_rm, 1, &in, sizeof in); SAY("join=%08lX ", st); st = k_get(k_rm, k_tn, sizeof k_tn, NULL, &n, 1, 0x9876); SAY("asynchronous_call=%08lX ", st); SAY("CloseHandle=%d ", CloseHandle(k_rm)); to.QuadPart = -20000000; st = ((LONG(WINAPI *)(HANDLE, void **, void **, void *, LARGE_INTEGER *))GET(g_nt, "NtRemoveIoCompletion"))(port, &key, &val, io, &to); SAY("NtRemoveIoCompletion=%08lX", st); if (!st) SAY(" key=%lX value=%lX status_in_the_packet=%08lX information=%llX", (DWORD)(ULONG_PTR)key, (DWORD)(ULONG_PTR)val, (DWORD)io[0], (unsigned long long)io[1]); }
        else { st = k_get(k_rm, k_tn, sizeof k_tn, &to, &n, 0, 0); SAY("status=%08lX", st); }
        put_row(); NEXT_PROCESS();
    }
}
static void grp_ui(int arg)
{
    static const WCHAR ls[][16] = { L"en-US\0", L"de-DE\0", L"zz-ZZ\0", L"0409\0", L"en-US\0de-DE\0" }; static const DWORD fl[] = { 8, 8, 8, 4, 8 }; int i, k; (void)arg;
    for (i = 0; i < 5; i++) if (CASE("%s", (const char *[]){ "en-US", "de-DE", "zz-ZZ", "0409", "en-US,de-DE" }[i])) { WCHAR fb[200]; DWORD n, a, e; o_[0] = 0; for (k = 0; k < 2; k++) { fb[0] = 0; n = 200; a = 0x1440; SetLastError(0); { BOOL ok = ((BOOL(WINAPI *)(DWORD, const WCHAR *, WCHAR *, DWORD *, DWORD *))GET(g_k32, "GetUILanguageInfo"))(fl[i], ls[i], k ? fb : NULL, k ? &n : NULL, &a); e = GetLastError(); SAY("GetUILanguageInfo%s=%d/%lu attributes=%lX ", k ? "(with_a_buffer)" : "", ok, ok ? 0 : e, a); } n = 200; a = 0x1440; { LONG st = ((LONG(WINAPI *)(DWORD, const WCHAR *, WCHAR *, DWORD *, DWORD *))GET(g_nt, "RtlGetUILanguageInfo"))(fl[i], ls[i], k ? fb : NULL, k ? &n : NULL, &a); SAY("RtlGetUILanguageInfo%s=%08lX attributes=%lX ", k ? "(with_a_buffer)" : "", st, a); } } put_row(); }
}
static void grp_ssl(int arg)
{
    HMODULE m = LoadLibraryW(L"ncrypt.dll"); ULONG_PTR p = 0; DWORD n = 0; BYTE *c = NULL; LONG a, b = 0; SIZE_T room = 0; MEMORY_BASIC_INFORMATION r; int i; (void)arg; a = ((LONG(WINAPI *)(ULONG_PTR *, const WCHAR *, DWORD))GET(m, "SslOpenProvider"))(&p, L"Microsoft SSL Protocol Provider", 0); if (!a) b = ((LONG(WINAPI *)(ULONG_PTR, DWORD *, BYTE **, DWORD))GET(m, "SslEnumEccCurves"))(p, &n, &c, 0);
    if (c && VirtualQuery(c, &r, sizeof r)) room = (BYTE *)r.BaseAddress + r.RegionSize - c; if (room > (SIZE_T)n * 780) room = (SIZE_T)n * 780;      /* 780 = the header's structure; never past n of them */
    if (CASE("SslEnumEccCurves")) { o_[0] = 0; SAY("SslOpenProvider=%08lX SslEnumEccCurves=%08lX curves=%lu block=%d", a, b, n, c != NULL); put_row(); }
    for (i = 0; i < 4; i++) if (CASE("bytes_%d", i * 400)) { o_[0] = 0; if (room < (SIZE_T)(i + 1) * 400) { SKIPROW("no_such_bytes"); continue; } hex(c + i * 400, 400); put_row(); }
    if (CASE("read_as_entries_of_780_bytes")) { DWORD k; o_[0] = 0; for (k = 0; k < n && (k + 1) * 780 <= room; k++) { DWORD v[3]; memcpy(v, c + k * 780 + 768, 12); SAY("%.40ls/%.40s/%lu,%lu,%lu ", (WCHAR *)(c + k * 780), (char *)c + k * 780 + 510, v[0], v[1], v[2]); } put_row(); }
    if (CASE("HeapSize_of_the_block")) { SIZE_T z; o_[0] = 0; z = c ? HeapSize(GetProcessHeap(), 0, c) : 0; SAY("HeapSize=%lld", z == (SIZE_T)-1 ? -1LL : (long long)z); put_row(); }      /* last: it may end the process */
}
typedef struct { ULONG Type; union { ULONG Null; GUID g; struct { ULONG Size; BYTE Data[68]; } sid; } v; } Ident;
static void grp_winbio(int arg)
{
    HMODULE m = LoadLibraryW(L"winbio.dll"); int i; (void)arg; { ULONG s = 0; HRESULT h; BYTE val[8] = { 2, 0, 0, 0, 3, 0, 0, 0 }; void *p; SIZE_T z; static const ULONG pr[][2] = { { 4, 1 }, { 1, 6 }, { 4, 6 }, { 1, 1 }, { 99, 1 } };
    typedef HRESULT(WINAPI *gp_t)(ULONG, ULONG, ULONG, ULONG, Ident *, BYTE, void **, SIZE_T *); typedef HRESULT(WINAPI *sp_t)(ULONG, ULONG, ULONG, ULONG, Ident *, BYTE, void *, SIZE_T); HANDLE tk; static BYTE ub[200]; DWORD n; Ident me; memset(&me, 0, sizeof me); me.Type = 3; OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &tk); if (GetTokenInformation(tk, TokenUser, ub, sizeof ub, &n)) { PSID sd = ((TOKEN_USER *)ub)->User.Sid; me.v.sid.Size = GetLengthSid(sd); memcpy(me.v.sid.Data, sd, me.v.sid.Size); }
    for (i = 0; i < 10; i++) if (CASE("%s.type_%lu_property_%lu", i & 1 ? "WinBioSetProperty" : "WinBioGetProperty", pr[i / 2][0], pr[i / 2][1])) { o_[0] = 0; s = 0; h = m ? ((HRESULT(WINAPI *)(ULONG, ULONG, ULONG, ULONG *, SIZE_T, GUID *, ULONG *))GET(m, "WinBioOpenSession"))(8, 1, 0, NULL, 0, NULL, &s) : -1; SAY("WinBioOpenSession=%08lX ", h); p = NULL; z = 0; { Ident *id = pr[i / 2][0] == 4 ? &me : NULL; CALL(i & 1 ? ((sp_t)GET(m, "WinBioSetProperty"))(s, pr[i / 2][0], pr[i / 2][1], 0, id, 0, val, 8) : ((gp_t)GET(m, "WinBioGetProperty"))(s, pr[i / 2][0], pr[i / 2][1], 0, id, 0, &p, &z)); } SAY("result=%08lX size=%d", (DWORD)g_ret, (int)z); if (p && z && z <= 16) { SAY(" bytes="); hex(p, (int)z); } ROWST("%s", o_); NEXT_PROCESS(); }
    for (i = 0; i < 4; i++) if (CASE("WinBioGetCredentialState.%s.credential_type_%d", i & 1 ? "own_SID" : "wildcard", i / 2 + 1)) { typedef HRESULT(WINAPI *cs_t)(Ident, ULONG, ULONG *); typedef HRESULT(WINAPI *rc_t)(Ident, ULONG); Ident w; ULONG st = 0x1440; BYTE sec[8] = { 1, 2, 3, 4, 5, 6, 7, 8 }; memset(&w, 0, sizeof w); w.Type = 1; if (i & 1) w = me; o_[0] = 0; h = ((cs_t)GET(m, "WinBioGetCredentialState"))(w, (ULONG)(i / 2 + 1), &st); SAY("before=%08lX/%lX ", h, st); h = ((HRESULT(WINAPI *)(ULONG, BYTE *, SIZE_T, ULONG))GET(m, "WinBioSetCredential"))((ULONG)(i / 2 + 1), sec, 8, 1); SAY("WinBioSetCredential=%08lX ", h); st = 0x1440; h = ((cs_t)GET(m, "WinBioGetCredentialState"))(w, (ULONG)(i / 2 + 1), &st); SAY("after=%08lX/%lX ", h, st); h = ((rc_t)GET(m, "WinBioRemoveCredential"))(w, (ULONG)(i / 2 + 1)); SAY("WinBioRemoveCredential=%08lX", h); put_row(); NEXT_PROCESS(); } }
}
static void grp_asn(int arg)
{
    static const BYTE in[20] = { 0x44, 0x33, 0x22, 0x11, 0x66, 0x55, 0x88, 0x77, 0x99, 0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF, 0x00, 0x00, 0x02, 0, 0 }; typedef BOOL(WINAPI *en_t)(DWORD, const char *, const void *, BYTE *, DWORD *); typedef BOOL(WINAPI *de_t)(DWORD, const char *, const BYTE *, DWORD, DWORD, void *, DWORD *); HMODULE m = LoadLibraryW(L"wintrust.dll"); int i; (void)arg;
    for (i = 0; i < 5; i++) if (CASE("CatMemberInfo2.%s", (const char *[]){ "WVTAsn1.type_NULL", "WVTAsn1.type_the_oid", "WVTAsn1.type_2223", "CryptEncodeObject.type_the_oid", "CryptEncodeObject.type_2223" }[i])) { const char *ty = i == 0 ? NULL : i == 1 || i == 3 ? "1.3.6.1.4.1.311.12.2.3" : (const char *)2223; BYTE out[200], back[200]; DWORD n = sizeof out, k = 0, e; BOOL ok; en_t enc = i < 3 ? (en_t)GET(m, "WVTAsn1CatMemberInfo2Encode") : (en_t)CryptEncodeObject; de_t dec = i < 3 ? (de_t)GET(m, "WVTAsn1CatMemberInfo2Decode") : (de_t)CryptDecodeObject; o_[0] = 0; CALL(enc(1, ty, in, NULL, &k)); SAY("size_asked=%lld/%lu,%lu ", g_ret, k, g_ret ? 0 : g_err); CALL(enc(1, ty, in, out, &n)); ok = (BOOL)g_ret; e = g_err; SAY("encode=%d/%lX size=%lu ", ok, ok ? 0 : e, n); if (ok) { hex(out, (int)n); k = 0; CALL(dec(1, ty, out, n, 0, NULL, &k)); SAY(" decode_size=%lu ", k); k = sizeof back; memset(back, 0xCC, sizeof back); CALL(dec(1, ty, out, n, 0, back, &k)); SAY("decode=%lld/%lX size=%lu ", g_ret, g_ret ? 0 : g_err, k); if (g_ret && k <= 200) hex(back, (int)k); } ROWST("%s", o_); }
}
static const char *where_(ULONG_PTR a) { static char b[40]; if (a < 0x10000) snprintf(b, sizeof b, "address_%lX", (unsigned long)a); else snprintf(b, sizeof b, a > (ULONG_PTR)-0x10000 ? "near_the_top" : "elsewhere"); return b; }
static void grp_rxact(int arg)
{
    static const char *const cn[] = { "RtlApplyRXact.not_started", "RtlApplyRXactNoFlush.not_started", "RtlAbortRXact.not_started", "RtlStartRXact.twice", "RtlApplyRXact.started_and_empty", "RtlApplyRXact.twice", "RtlAddActionToRXact.not_started" }; int i; (void)arg;
    for (i = 0; i < 7; i++) if (CASE("%s", cn[i])) {
        typedef LONG(WINAPI *op_t)(void *); HKEY k = NULL; void *c = NULL; LONG st; op_t start = (op_t)GET(g_nt, "RtlStartRXact"), f = (op_t)GET(g_nt, i == 1 ? "RtlApplyRXactNoFlush" : i == 2 ? "RtlAbortRXact" : i == 3 ? "RtlStartRXact" : "RtlApplyRXact"); struct { USHORT n, m; WCHAR *b; } s = { 8, 10, L"SubA" }; DWORD v = 1; o_[0] = 0; RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440rx"); RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440rx", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); st = ((LONG(WINAPI *)(HANDLE, BOOLEAN, void **))GET(g_nt, "RtlInitializeRXact"))(k, FALSE, &c); SAY("RtlInitializeRXact=%08lX ", st); if (!c) { put_row(); NEXT_PROCESS(); }
        if (i > 2 && i < 6) { CALL(start(c)); SAY("RtlStartRXact=%08lX ", (DWORD)g_ret); } if (i == 5) { CALL(f(c)); SAY("first=%08lX ", (DWORD)g_ret); }
        if (i == 6) CALL(((LONG(WINAPI *)(void *, ULONG, void *, ULONG, void *, ULONG))GET(g_nt, "RtlAddActionToRXact"))(c, 2, &s, 4, &v, 4)); else CALL(f(c)); if (g_exc) SAY("exception=%08lX kind=%d %s", g_exc, (int)g_xp[0], where_(g_xp[1])); else SAY("status=%08lX", (DWORD)g_ret); put_row(); RegCloseKey(k); RegDeleteTreeW(HKEY_CURRENT_USER, L"Software\\q1440rx"); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "etw", grp_etw, 0, 0, 8000 }, { "ktm", grp_ktm, 0, 0, 25000 }, { "ui", grp_ui, 0, 0, 6000 }, { "ssl", grp_ssl, 0, 0, 6000 }, { "winbio", grp_winbio, 0, 0, 20000 }, { "asn", grp_asn, 0, 0, 5000 }, { "rxact", grp_rxact, 0, 0, 8000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440core5"); }
