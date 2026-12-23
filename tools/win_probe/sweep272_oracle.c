/*
 * sweep272_oracle.c - suite "q1440core6": what questions 309, 312 and 285 left open.
 *   out2   (312) the output handle of creates that fail for their name, their pointers or their own parameters, and of opens that fail
 *   raise  (309) as in sweep264, the 32-bit program with a frame pointer in the function that captures the context
 *   disc   (285) DisconnectEx without OVERLAPPED while the other side is open: does it wait, and until when
 * Frame and output: see q1440.h.
 */
#define Q264_PART
#include "sweep264_oracle.c"
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")

/* ==== out2 (312) ==== */
typedef LONG(WINAPI *op3_t)(HANDLE *, DWORD, Oa *);
static LONG more(int k, HANDLE *h, int what)
{
    LARGE_INTEGER z; Oa oa = { sizeof oa, NULL, NULL, 0x40, NULL, NULL }; void *f = GET(g_nt, k == SEC_F ? "NtCreateSection" : kn[k]); z.QuadPart = 0x1000; if (!f) return (LONG)0xDEADDEAD;
    if (k == SEC_P) { typedef LONG(WINAPI *s_t)(HANDLE *, DWORD, Oa *, LARGE_INTEGER *, ULONG, ULONG, HANDLE); s_t s = (s_t)f; switch (what) { case 0: return s(h, GENERIC_ALL, &oa, (LARGE_INTEGER *)0x1000, PAGE_READONLY, SEC_COMMIT, NULL); case 1: return s(h, GENERIC_ALL, &oa, NULL, PAGE_READONLY, SEC_COMMIT, NULL); case 2: return s(h, GENERIC_ALL, &oa, &z, 0x1440, SEC_COMMIT, NULL); case 3: return s(h, GENERIC_ALL, &oa, &z, PAGE_READONLY, 0x1440, NULL); case 4: return s(h, GENERIC_ALL, &oa, &z, PAGE_READONLY, SEC_COMMIT, (HANDLE)(ULONG_PTR)0x1440); default: z.QuadPart = 0; return s(h, GENERIC_ALL, &oa, &z, PAGE_READONLY, SEC_COMMIT, NULL); } }
    if (k == EVENT) return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *, LONG, LONG))f)(h, GENERIC_ALL, &oa, 7, 0); if (k == SEMA) return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *, LONG, LONG))f)(h, GENERIC_ALL, &oa, 5, 1);
    return ((LONG(WINAPI *)(HANDLE *, DWORD, Oa *, ULONG))f)(h, GENERIC_ALL, &oa, 0x1440);
}
static void out_row(LONG st, HANDLE h) { SAY("status=%08lX handle=%s", st, h == DEAD ? "kept" : !h ? "zero" : st < 0 ? "something_else" : "a_handle"); if (st < 0 && h && h != DEAD) SAY("(%llX)", (unsigned long long)(ULONG_PTR)h); g_ret = st; ROWST("%s", o_); if (st >= 0 && h && h != DEAD) CloseHandle(h); }
static void grp_out2(int arg)
{
    static const char *const cn[] = { "two_backslashes_in_front", "name_at_an_odd_address", "name_at_1000h", "UNICODE_STRING_at_1000h", "odd_Length", "OBJECT_ATTRIBUTES_at_1000h", "OBJECT_ATTRIBUTES_at_an_odd_address", "RootDirectory_1440h", "RootDirectory_is_an_event", "security_descriptor_at_1000h", "security_descriptor_of_zeros", "Length_greater_than_MaximumLength" };
    static const struct { int k; const char *n; int what; } ow[] = { { SEC_P, "MaximumSize_at_1000h", 0 }, { SEC_P, "no_MaximumSize_and_no_file", 1 }, { SEC_P, "protection_1440h", 2 }, { SEC_P, "attributes_1440h", 3 }, { SEC_P, "file_handle_1440h", 4 }, { SEC_P, "MaximumSize_0", 5 }, { EVENT, "type_7", 0 }, { SEMA, "initial_5_maximum_1", 0 }, { TIMER, "type_1440h", 0 }, { KEYED, "flags_1440h", 0 }, { DBG, "flags_1440h", 0 } };
    static const char *const on[] = { "NtOpenEvent", "NtOpenMutant", "NtOpenSemaphore", "NtOpenTimer", "NtOpenDirectoryObject", "NtOpenSymbolicLinkObject", "NtOpenSection", "NtOpenKeyedEvent", "NtOpenIoCompletion", "NtOpenJobObject", "NtOpenKey" }, *const oc[] = { "name_not_there", "directory_not_there", "name_of_another_type", "denied", "empty_name", "no_name", "two_backslashes_in_front", "name_at_1000h", "RootDirectory_1440h", "Length_0" };
    static WCHAR raw[60]; BYTE *p1 = (BYTE *)raw + 1; WCHAR base[80], nm[160]; DWORD sid = 0; int k, i; SECURITY_DESCRIPTOR sd; ACL acl; HMODULE kb = GetModuleHandleW(L"kernelbase.dll"); (void)arg; ProcessIdToSessionId(GetCurrentProcessId(), &sid); if (sid) _snwprintf(base, 80, L"\\Sessions\\%lu\\BaseNamedObjects", sid); else wcscpy(base, L"\\BaseNamedObjects");
    ((BOOL(WINAPI *)(void *, DWORD))GET(kb, "InitializeSecurityDescriptor"))(&sd, 1); ((BOOL(WINAPI *)(ACL *, DWORD, DWORD))GET(kb, "InitializeAcl"))(&acl, sizeof acl, 2); ((BOOL(WINAPI *)(void *, BOOL, ACL *, BOOL))GET(kb, "SetSecurityDescriptorDacl"))(&sd, TRUE, &acl, FALSE);
    for (k = 0; k < KINDS; k++) for (i = 0; i < 12; i++) if (k != SEC_F && CASE("%s.%s", kn[k], cn[i])) {
        HANDLE h = DEAD, ev = CreateEventW(NULL, TRUE, FALSE, NULL); LONG st = 0; Str s; Oa oa = { sizeof oa, NULL, NULL, 0x40, NULL, NULL }, *po = &oa; static BYTE odd[sizeof(Oa) + 1], zero[64]; oa.name = &s; o_[0] = 0; _snwprintf(nm, 160, L"%ls\\q272_%d_%d", base, k, i); s.b = nm;
        if (i == 0) wcscpy(nm, L"\\\\x"); s.n = s.m = (USHORT)(wcslen(nm) * 2); if (i == 1) { memcpy(p1, nm, s.n + 2); s.b = (WCHAR *)p1; } if (i == 2) s.b = (WCHAR *)0x1000; if (i == 3) oa.name = (Str *)0x1000; if (i == 4) s.n--; if (i == 5) po = (Oa *)0x1000; if (i == 6) { memcpy(odd + 1, &oa, sizeof oa); po = (Oa *)(odd + 1); } if (i == 7) oa.root = (HANDLE)(ULONG_PTR)0x1440; if (i == 8) oa.root = ev; if (i == 7 || i == 8) { s.b = (WCHAR *)L"x"; s.n = s.m = 2; } if (i == 9) oa.sd = (void *)0x1000; if (i == 10) oa.sd = zero; if (i == 11) s.m = 4;
        CALL(make(k, &h, po)); if (g_exc) { ROWST("handle=%s", h == DEAD ? "kept" : !h ? "zero" : "something_else"); } else out_row((LONG)g_ret, h); CloseHandle(ev); (void)st;
    }
    for (i = 0; i < (int)(sizeof ow / sizeof *ow); i++) if (CASE("%s.%s", kn[ow[i].k], ow[i].n)) { HANDLE h = DEAD; o_[0] = 0; CALL(more(ow[i].k, &h, ow[i].what)); if (g_exc) ROWST("handle=%s", h == DEAD ? "kept" : !h ? "zero" : "something_else"); else out_row((LONG)g_ret, h); }
    for (k = 0; k < 11; k++) for (i = 0; i < 10; i++) if (CASE("%s.%s", on[k], oc[i])) {
        static const int mk[] = { EVENT, MUTANT, SEMA, TIMER, DIROBJ, LINK, SEC_P, KEYED, IOC, JOB, EVENT }; HANDLE h = DEAD, h1 = NULL; LONG st; Str s; Oa oa = { sizeof oa, NULL, NULL, 0x40, NULL, NULL }; op3_t f = (op3_t)GET(g_nt, on[k]); if (!f) { SKIPROW("not_exported"); continue; }
        oa.name = &s; o_[0] = 0; if (k == 10) wcscpy(nm, i == 1 ? L"\\Registry\\Machine\\Software\\q272_none\\x" : L"\\Registry\\Machine\\Software\\q272_none"); else _snwprintf(nm, 160, i == 1 ? L"%ls\\q272o_%d_%d\\x" : L"%ls\\q272o_%d_%d", base, k, i); s.b = nm; s.n = s.m = (USHORT)(wcslen(nm) * 2);
        if (k == 10 && (i == 2 || i == 3)) { SKIPROW("no_such_key"); continue; } if (i == 3) oa.sd = &sd; if (i == 2 || i == 3) { st = make(i == 3 ? mk[k] : mk[k] == EVENT ? MUTANT : EVENT, &h1, &oa); SAY("the_object=%08lX ", st); } oa.sd = NULL;
        if (i == 4) { s.n = 0; } if (i == 5) oa.name = NULL; if (i == 6) { wcscpy(nm, L"\\\\x"); s.n = s.m = 6; } if (i == 7) s.b = (WCHAR *)0x1000; if (i == 8) { oa.root = (HANDLE)(ULONG_PTR)0x1440; s.b = (WCHAR *)L"x"; s.n = s.m = 2; } if (i == 9) oa.len = 0;
        CALL(f(&h, GENERIC_READ, &oa)); if (g_exc) ROWST("handle=%s", h == DEAD ? "kept" : !h ? "zero" : "something_else"); else out_row((LONG)g_ret, h); if (h1) CloseHandle(h1);
    }
}

/* ==== disc (285) ==== */
typedef BOOL(PASCAL *dx_t)(SOCKET, OVERLAPPED *, DWORD, DWORD); typedef BOOL(PASCAL *cx_t)(SOCKET, const struct sockaddr *, int, void *, DWORD, DWORD *, OVERLAPPED *);
static dx_t d_dx; static SOCKET d_s; static DWORD d_fl; static volatile LONG d_ok, d_err;
static DWORD WINAPI d_run(void *p) { (void)p; WSASetLastError(0); d_ok = d_dx(d_s, NULL, d_fl, 0); d_err = WSAGetLastError(); return 0; }
static void grp_disc(int arg)
{
    static const char *const side[] = { "client_by_connect", "client_by_ConnectEx", "accepted", "client_of_AF_INET6" }, *const other[] = { "other_side_open", "other_side_sent_its_end", "other_side_closed", "other_side_open_with_unread_data", "this_side_has_unread_data" }; static const GUID cg = { 0x25a207b9, 0xddf3, 0x4660, { 0x8e, 0xe9, 0x76, 0xe5, 0x8c, 0x74, 0x06, 0x3e } }, dg = { 0x7fda2e11, 0x8630, 0x436f, { 0xa0, 0x31, 0xf5, 0x36, 0xa6, 0xee, 0xc1, 0x57 } };
    WSADATA wd; int k, o, r; (void)arg; WSAStartup(MAKEWORD(2, 2), &wd);
    for (r = 1; r >= 0; r--) for (k = 0; k < 4; k++) for (o = 0; o < 5; o++) if ((r || k == 0) && CASE("DisconnectEx.no_OVERLAPPED.%s.%s.%s", r ? "TF_REUSE_SOCKET" : "flags_0", side[k], other[o])) {
        SOCKET l, c, s, x; struct sockaddr_storage a; int n = sizeof a, six = k == 3, w; DWORD got; HANDLE t; char b[16]; cx_t cx = NULL; o_[0] = 0; memset(&a, 0, sizeof a); if (six) { struct sockaddr_in6 *q = (struct sockaddr_in6 *)&a; q->sin6_family = 23; ((BYTE *)&q->sin6_addr)[15] = 1; n = 28; } else { struct sockaddr_in *q = (struct sockaddr_in *)&a; q->sin_family = AF_INET; q->sin_addr.s_addr = htonl(INADDR_LOOPBACK); n = 16; }
        l = socket(six ? 23 : AF_INET, SOCK_STREAM, 0); if (bind(l, (struct sockaddr *)&a, n)) { SKIPROW("no_address"); continue; } listen(l, 2); w = sizeof a; getsockname(l, (struct sockaddr *)&a, &w); c = socket(six ? 23 : AF_INET, SOCK_STREAM, 0); WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&cg, sizeof cg, &cx, sizeof cx, &got, NULL, NULL); WSAIoctl(c, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&dg, sizeof dg, &d_dx, sizeof d_dx, &got, NULL, NULL);
        if (!d_dx || !cx) { SKIPROW("no_DisconnectEx"); continue; } if (k == 1) { struct sockaddr_in me; OVERLAPPED ov; memset(&me, 0, sizeof me); me.sin_family = AF_INET; bind(c, (struct sockaddr *)&me, sizeof me); memset(&ov, 0, sizeof ov); ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL); cx(c, (struct sockaddr *)&a, n, NULL, 0, NULL, &ov); WaitForSingleObject(ov.hEvent, 2000); SAY("update_context=%d ", setsockopt(c, SOL_SOCKET, 0x7010, NULL, 0)); } else if (connect(c, (struct sockaddr *)&a, n)) { SKIPROW("no_connection"); continue; }
        s = accept(l, NULL, NULL); d_s = k == 2 ? s : c; x = k == 2 ? c : s; if (o == 1) shutdown(x, SD_SEND); if (o == 2) closesocket(x); if (o == 3) send(d_s, "0123456789", 10, 0); if (o == 4) send(x, "0123456789", 10, 0); Sleep(50); d_fl = r ? 2 : 0; d_ok = d_err = -1;
        t = CreateThread(NULL, 0, d_run, NULL, 0, NULL); if (!WaitForSingleObject(t, 1500)) SAY("returned at once: %ld/%ld", d_ok, d_err);
        else { SAY("waits"); if (o != 2) { DWORD ms = 300; setsockopt(x, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, 4); WSASetLastError(0); w = recv(x, b, 16, 0); SAY("; the other side receives %d/%d", w, w < 0 ? WSAGetLastError() : 0); if (o == 3) { w = recv(x, b, 16, 0); SAY(",%d/%d", w, w < 0 ? WSAGetLastError() : 0); } if (WaitForSingleObject(t, 100)) { shutdown(x, SD_SEND); w = WaitForSingleObject(t, 700); SAY("; after its shutdown(SD_SEND): %s", w ? "still waits" : "returned"); if (w) { closesocket(x); x = INVALID_SOCKET; w = WaitForSingleObject(t, 700); SAY("; after its closesocket: %s", w ? "still waits" : "returned"); } } else SAY("; returned then"); } if (!WaitForSingleObject(t, 0)) SAY(" %ld/%ld", d_ok, d_err); }
        g_ret = d_ok; g_exc = 0; g_err = SEED; ROW("%s", o_); NEXT_PROCESS();
    }
}
static const Group groups[] = { { "out2", grp_out2, 0, 0, 20000 }, { "raise", grp_raise, 0, 0, 10000 }, { "disc", grp_disc, 0, 0, 60000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; (void)grp_teb; (void)grp_out; (void)grp_phys; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440core6"); }
