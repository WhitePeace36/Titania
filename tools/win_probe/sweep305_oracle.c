/*
 * sweep305_oracle.c - suite "q1440svc": questions 341 and 342.
 *   token    TOKR-Q1: the privileges of a service as LocalSystem, LocalService, NetworkService, and NtCreateToken there
 *   objects  NTC-6, NTC-10, W19-51: creates inside an object directory with an empty DACL, by an administrator and by a service that has SeCreatePermanentPrivilege
 *   out      RRT-9, RRT-10, NTC-5, SD-208: the handle after a refused create; event pairs
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#endif
/* ==== objects ==== */
static const char *const dn[] = { "nothing_special", "empty_DACL", "empty_DACL_set_later", "no_CREATE_OBJECT", "no_CREATE_SUBDIRECTORY", "NULL_DACL" };
#define ND 6
static void drop(HANDLE h, int perm) { if (!h || h == SENT) return; if (perm) NT(LONG, "NtMakeTemporaryObject", HANDLE)(h); CloseHandle(h); }
static void made(const char *n, LONG s, HANDLE h, int perm) { SAY(" %s=%08lX%s", n, (unsigned long)s, h == SENT ? "" : h ? "/handle" : "/0"); if (s >= 0) drop(h, perm); }
static void obj_case(int d)
{
    static const char *const sd[] = { "D:P(A;;GA;;;WD)", "D:P", "D:P(A;;GA;;;WD)", "D:P(A;;0xF000B;;;WD)", "D:P(A;;0xF0007;;;WD)", "D:NO_ACCESS_CONTROL" }; static int no; WCHAR dir[100], n[140], lk[100], lp[160]; HANDLE h = NULL, l = NULL, x; OAttr a; UStr u, t; LONG s; LARGE_INTEGER sz; void *good = sd_of_text("D:P(A;;GA;;;WD)"); LONG64 due = 0; (void)due;
    PF(LONG, (NTAPI *ev))(HANDLE *, DWORD, OAttr *, int, int) = GET(g_nt, "NtCreateEvent"); PF(LONG, (NTAPI *se))(HANDLE *, DWORD, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE) = GET(g_nt, "NtCreateSection"); PF(LONG, (NTAPI *di))(HANDLE *, DWORD, OAttr *) = GET(g_nt, "NtCreateDirectoryObject"); PF(LONG, (NTAPI *sy))(HANDLE *, DWORD, OAttr *, UStr *) = GET(g_nt, "NtCreateSymbolicLinkObject"); PF(LONG, (NTAPI *mu))(HANDLE *, DWORD, OAttr *, int) = GET(g_nt, "NtCreateMutant");
    _snwprintf(dir, 100, L"\\BaseNamedObjects\\q1440o_%lu_%d", GetCurrentProcessId(), ++no); _snwprintf(lk, 100, L"\\BaseNamedObjects\\q1440l_%lu_%d", GetCurrentProcessId(), no); _snwprintf(n, 140, L"%ls\\x", dir); _snwprintf(lp, 160, L"%ls\\x", lk); sz.QuadPart = 0x1000;
    s = di(&h, 0xF000F, oattr(&a, &u, dir, NULL, 0x40, sd_of_text(sd[d]))); SAY("directory=%08lX", (unsigned long)s); if (s < 0) return;
    if (d == 2) SAY(" set=%08lX", (unsigned long)NT(LONG, "NtSetSecurityObject", HANDLE, ULONG, void *)(h, 4, sd_of_text("D:P")));
    ustr(&t, dir); s = sy(&l, 0xF0001, oattr(&a, &u, lk, NULL, 0x40, NULL), &t); SAY(" link=%08lX;", (unsigned long)s);
#define M(nm, perm, call) x = SENT; s = call; made(nm, s, x, perm)
    M("Event", 0, ev(&x, 0x1F0003, oattr(&a, &u, n, NULL, 0x40, NULL), 0, 0)); M("Event.descriptor", 0, ev(&x, 0x1F0003, oattr(&a, &u, n, NULL, 0x40, good), 0, 0)); M("Event.PERMANENT", 1, ev(&x, 0x1F0003, oattr(&a, &u, n, NULL, 0x50, NULL), 0, 0));
    M("Event.descriptor+PERMANENT", 1, ev(&x, 0x1F0003, oattr(&a, &u, n, NULL, 0x50, good), 0, 0)); M("Event.access_01000000", 0, ev(&x, 0x011F0003, oattr(&a, &u, n, NULL, 0x40, NULL), 0, 0)); M("Event.over_the_link", 0, ev(&x, 0x1F0003, oattr(&a, &u, lp, NULL, 0x40, NULL), 0, 0));
    M("Event.over_the_link+PERMANENT", 1, ev(&x, 0x1F0003, oattr(&a, &u, lp, NULL, 0x50, NULL), 0, 0)); M("Event.RootDirectory", 0, ev(&x, 0x1F0003, oattr(&a, &u, L"x", h, 0x40, NULL), 0, 0)); M("Event.RootDirectory+PERMANENT", 1, ev(&x, 0x1F0003, oattr(&a, &u, L"x", h, 0x50, NULL), 0, 0));
    M("Event.descriptor_revision_2", 0, ev(&x, 0x1F0003, oattr(&a, &u, n, NULL, 0x40, (void *)"\2\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0\0"), 0, 0));
    M("Section", 0, se(&x, 0xF001F, oattr(&a, &u, n, NULL, 0x40, NULL), &sz, 4, 0x8000000, NULL)); M("Section.descriptor", 0, se(&x, 0xF001F, oattr(&a, &u, n, NULL, 0x40, good), &sz, 4, 0x8000000, NULL)); M("Section.PERMANENT", 1, se(&x, 0xF001F, oattr(&a, &u, n, NULL, 0x50, NULL), &sz, 4, 0x8000000, NULL)); M("Section.access_01000000", 0, se(&x, 0x010F001F, oattr(&a, &u, n, NULL, 0x40, NULL), &sz, 4, 0x8000000, NULL));
    M("Section.no_name.PERMANENT", 1, se(&x, 0xF001F, oattr(&a, &u, NULL, NULL, 0x10, NULL), &sz, 4, 0x8000000, NULL)); M("Event.no_name.PERMANENT", 1, ev(&x, 0x1F0003, oattr(&a, &u, NULL, NULL, 0x10, NULL), 0, 0));
    M("Mutant.PERMANENT", 1, mu(&x, 0x1F0001, oattr(&a, &u, n, NULL, 0x50, NULL), 0)); M("DirectoryObject", 0, di(&x, 0xF000F, oattr(&a, &u, n, NULL, 0x40, NULL))); M("DirectoryObject.PERMANENT", 1, di(&x, 0xF000F, oattr(&a, &u, n, NULL, 0x50, NULL))); M("DirectoryObject.descriptor", 0, di(&x, 0xF000F, oattr(&a, &u, n, NULL, 0x40, good)));
    ustr(&t, L"\\q1440none"); M("SymbolicLink", 0, sy(&x, 0xF0001, oattr(&a, &u, n, NULL, 0x40, NULL), &t)); M("SymbolicLink.PERMANENT", 1, sy(&x, 0xF0001, oattr(&a, &u, n, NULL, 0x50, NULL), &t));
    { HANDLE k = NULL; s = NT(LONG, "NtOpenDirectoryObject", HANDLE *, DWORD, OAttr *)(&k, 0x2000000, oattr(&a, &u, dir, NULL, 0x40, NULL)); SAY(" open.MAXIMUM_ALLOWED=%08lX", (unsigned long)s); if (s >= 0) { SAY("/%lX", (unsigned long)granted(k)); CloseHandle(k); } }
    CloseHandle(h); CloseHandle(l);
}
static void grp_objects(int arg)
{
    int d; (void)arg; for (d = 0; d < ND; d++) if (CASE("administrator.directory_%s", dn[d])) { o_[0] = 0; SAY("has the privilege=%d;", privilege("SeCreatePermanentPrivilege", 0)); obj_case(d); put_row(); }
    sv_rows("SYSTEM", NULL, 1, NULL);
}
/* ==== token ==== */
static void privs(void)
{
    static BYTE b[4000]; TOKEN_PRIVILEGES *p = (void *)b; HANDLE t; DWORD n, i, v = 9, il[20]; char nm[64]; OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); GetTokenInformation(t, TokenPrivileges, b, sizeof b, &n);
    SAY("%lu:", p->PrivilegeCount); for (i = 0; i < p->PrivilegeCount; i++) { n = 64; if (!LookupPrivilegeNameA(NULL, &p->Privileges[i].Luid, nm, &n)) sprintf(nm, "%lu", p->Privileges[i].Luid.LowPart); SAY(" %s=%lX", nm, p->Privileges[i].Attributes); }
    GetTokenInformation(t, TokenElevationType, &v, 4, &n); SAY("; elevation type=%lu", v); GetTokenInformation(t, TokenIntegrityLevel, il, sizeof il, &n); SAY(" integrity=%lX", *GetSidSubAuthority(((TOKEN_MANDATORY_LABEL *)il)->Label.Sid, 0)); CloseHandle(t);
}
static void create_token(const char *what, int ex, int kind)
{
    static BYTE us[200], gr[4000], pr[4000], ow[200], pg[200], da[4000]; TOKEN_SOURCE src = { "q1440", { 0, 0 } }; TOKEN_STATISTICS ts; SECURITY_QUALITY_OF_SERVICE q = { sizeof q, SecurityImpersonation, 0, 0 }; HANDLE t, x = SENT; OAttr a; LUID id = { 0x3e7, 0 }; LARGE_INTEGER ex_; DWORD n; LONG s; ex_.QuadPart = 0x7FFFFFFFFFFFFFFFLL;
    OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t); GetTokenInformation(t, TokenUser, us, sizeof us, &n); GetTokenInformation(t, TokenGroups, gr, sizeof gr, &n); GetTokenInformation(t, TokenPrivileges, pr, sizeof pr, &n); GetTokenInformation(t, TokenOwner, ow, sizeof ow, &n); GetTokenInformation(t, TokenPrimaryGroup, pg, sizeof pg, &n); GetTokenInformation(t, TokenDefaultDacl, da, sizeof da, &n); GetTokenInformation(t, TokenStatistics, &ts, sizeof ts, &n); id = ts.AuthenticationId; CloseHandle(t);
    memset(&a, 0, sizeof a); a.Length = sizeof a; if (kind == 2) a.Sqos = &q;
    if (ex) s = NT(LONG, "NtCreateTokenEx", HANDLE *, DWORD, OAttr *, int, LUID *, LARGE_INTEGER *, void *, void *, void *, void *, void *, void *, void *, DWORD *, void *, void *, void *, TOKEN_SOURCE *)(&x, TOKEN_ALL_ACCESS, &a, kind, &id, &ex_, us, gr, pr, NULL, NULL, NULL, NULL, NULL, ow, pg, da, &src);
    else s = NT(LONG, "NtCreateToken", HANDLE *, DWORD, OAttr *, int, LUID *, LARGE_INTEGER *, void *, void *, void *, void *, void *, void *, TOKEN_SOURCE *)(&x, TOKEN_ALL_ACCESS, &a, kind, &id, &ex_, us, gr, pr, ow, pg, da, &src);
    SAY(" %s%s%s=%08lX%s", what, ex ? "Ex" : "", kind == 2 ? ".impersonation" : "", (unsigned long)s, x == SENT ? "" : x ? "/handle" : "/0"); if (s >= 0) { BOOL c = SetThreadToken(NULL, x); if (kind == 2) SAY(" SetThreadToken=%d", c); RevertToSelf(); CloseHandle(x); }
}
static void tokens(void) { create_token("NtCreateToken", 0, 1); create_token("NtCreateToken", 0, 2); create_token("NtCreateToken", 1, 1); SAY("; enable=%d", privilege("SeCreateTokenPrivilege", 0)); create_token("NtCreateToken", 0, 1); create_token("NtCreateToken", 0, 2); create_token("NtCreateToken", 1, 1); SAY("; disable=%d", privilege("SeCreateTokenPrivilege", 1)); create_token("NtCreateToken", 0, 1); }
static void sv_work(int mode)
{
    int d, p; if (mode == 1) { for (p = 0; p < 2; p++) for (d = 0; d < ND; d++) { o_[0] = 0; SAY("switched=%d;", privilege("SeCreatePermanentPrivilege", p)); obj_case(d); fprintf(sv_out, "privilege_%s.directory_%s\t%s\n", p ? "disabled" : "enabled", dn[d], o_); fflush(sv_out); } return; }
    o_[0] = 0; privs(); fprintf(sv_out, "privileges\t%s\n", o_); fflush(sv_out); o_[0] = 0; tokens(); fprintf(sv_out, "NtCreateToken\t%s\n", o_); fflush(sv_out);
    if (mode == 2) { /* a program that the service starts */ WCHAR me[MAX_PATH], c[2 * MAX_PATH], f[MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; char l[5000]; FILE *r; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(f, MAX_PATH, L"%ls.child", sv_file); _snwprintf(c, 2 * MAX_PATH, L"\"%ls\" sub \"%ls\"", me, f); memset(&si, 0, sizeof si); si.cb = sizeof si; if (CreateProcessW(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) WaitForSingleObject(pi.hProcess, 8000); r = _wfopen(f, L"rb"); l[0] = 0; if (r) { fgets(l, sizeof l, r); fclose(r); } fprintf(sv_out, "privileges_of_a_program_it_starts\t%s\n", l); }
}
static void grp_token(int arg)
{
    (void)arg; if (CASE("administrator.privileges")) { o_[0] = 0; privs(); put_row(); } if (CASE("administrator.NtCreateToken")) { o_[0] = 0; tokens(); put_row(); }
    sv_rows("LocalSystem", NULL, 2, NULL); sv_rows("LocalService", L"NT AUTHORITY\\LocalService", 3, NULL); sv_rows("NetworkService", L"NT AUTHORITY\\NetworkService", 4, NULL); sv_rows("LocalSystem_that_asks_for_two_privileges", NULL, 5, L"SeCreateTokenPrivilege\0SeChangeNotifyPrivilege\0"); sv_rows("LocalSystem_that_asks_for_SeDebugPrivilege", NULL, 6, L"SeDebugPrivilege\0");
}
/* ==== out ==== */
static void grp_out(int arg)
{
    static const char *const kn[] = { "Event", "Section", "Mutant", "Semaphore", "Timer", "SymbolicLink", "DirectoryObject", "KeyedEvent" }, *const bn[] = { "name_without_backslash", "name_with_two_backslashes", "name_that_is_a_backslash", "name_misaligned", "RootDirectory_1234h", "RootDirectory_an_event", "PERMANENT", "name_Length_odd", "path_missing", "attributes_misaligned", "attributes_Length_0", "attribute_bit_80000000", "MaximumSize_1000h" }; int k, b; (void)arg;
    for (b = 0; b < 13; b++) for (k = 0; k < 8; k++) if ((b < 12 || k == 1) && CASE("%s.%s", bn[b], kn[k])) {
        static ULONGLONG room[40]; OAttr a, *pa = &a; UStr u, t; HANDLE x = SENT, ev = CreateEventW(NULL, 0, 0, NULL); LARGE_INTEGER sz, *ps = &sz; LONG s = 0; o_[0] = 0; sz.QuadPart = 0x1000; ustr(&t, L"\\q1440none");
        oattr(&a, &u, b == 0 ? L"q1440x" : b == 1 ? L"\\\\q1440x" : b == 2 ? L"\\" : b == 4 || b == 5 ? L"q1440x" : b == 8 ? L"\\BaseNamedObjects\\q1440none\\x" : L"\\BaseNamedObjects\\q1440out", b == 4 ? (HANDLE)0x1234 : b == 5 ? ev : NULL, 0x40, NULL);
        if (b == 3) { memcpy((BYTE *)room + 1, u.Buffer, u.Length + 2u); u.Buffer = (WCHAR *)((BYTE *)room + 1); } if (b == 6) a.Attributes = 0x50; if (b == 7) u.Length--; if (b == 9) { pa = (OAttr *)((BYTE *)room + 1); memcpy(pa, &a, sizeof a); } if (b == 10) a.Length = 0; if (b == 11) a.Attributes = 0x80000000; if (b == 12) ps = BAD;
        CALL(k == 0 ? NT(LONG, "NtCreateEvent", HANDLE *, DWORD, OAttr *, int, int)(&x, 0x1F0003, pa, 0, 0) : k == 1 ? NT(LONG, "NtCreateSection", HANDLE *, DWORD, OAttr *, LARGE_INTEGER *, ULONG, ULONG, HANDLE)(&x, 0xF001F, pa, ps, 4, 0x8000000, NULL) : k == 2 ? NT(LONG, "NtCreateMutant", HANDLE *, DWORD, OAttr *, int)(&x, 0x1F0001, pa, 0) : k == 3 ? NT(LONG, "NtCreateSemaphore", HANDLE *, DWORD, OAttr *, LONG, LONG)(&x, 0x1F0003, pa, 0, 1) : k == 4 ? NT(LONG, "NtCreateTimer", HANDLE *, DWORD, OAttr *, int)(&x, 0x1F0003, pa, 0) : k == 5 ? NT(LONG, "NtCreateSymbolicLinkObject", HANDLE *, DWORD, OAttr *, UStr *)(&x, 0xF0001, pa, &t) : k == 6 ? NT(LONG, "NtCreateDirectoryObject", HANDLE *, DWORD, OAttr *)(&x, 0xF000F, pa) : NT(LONG, "NtCreateKeyedEvent", HANDLE *, DWORD, OAttr *, ULONG)(&x, 0x1F0003, pa, 0));
        s = (LONG)g_ret; { LONGLONG r = g_ret; DWORD ex = g_exc; const char *hs = x == SENT ? "kept" : x ? "a handle" : "0"; if (!ex && s >= 0) drop(x, b == 6); CloseHandle(ev); g_ret = r; g_exc = ex; ROWST("handle=%s", hs); }
    }
    for (b = 0; b < 9; b++) if (CASE("NtCreateEventPair.%s", b == 0 ? "name_of_an_event" : b == 1 ? "path_missing" : b == 2 ? "name_without_backslash" : b == 3 ? "attributes_Length_0" : b == 4 ? "attributes_1234h" : b == 5 ? "handle_NULL" : b == 6 ? "no_attributes" : b == 7 ? "access_0" : "handle_1000h")) {
        OAttr a; UStr u; HANDLE x = SENT, e = NULL; NT(LONG, "NtCreateEvent", HANDLE *, DWORD, OAttr *, int, int)(&e, 0x1F0003, oattr(&a, &u, L"\\BaseNamedObjects\\q1440pair", NULL, 0x40, NULL), 0, 0); oattr(&a, &u, b == 1 ? L"\\BaseNamedObjects\\q1440none\\x" : b == 2 ? L"q1440x" : b ? L"\\BaseNamedObjects\\q1440pair2" : L"\\BaseNamedObjects\\q1440pair", NULL, 0x40, NULL); if (b == 3) a.Length = 0;
        CALL(NT(LONG, "NtCreateEventPair", HANDLE *, DWORD, OAttr *)(b == 5 ? NULL : b == 8 ? BAD : &x, b == 7 ? 0 : 0x1F0000, b == 4 ? (OAttr *)0x1234 : b == 6 ? NULL : &a)); { LONGLONG r = g_ret; DWORD ex = g_exc; if (e) CloseHandle(e); g_ret = r; g_exc = ex; ROWST("handle=%s", x == SENT ? "kept" : x ? "a handle" : "0"); } }
    for (b = 0; b < 2; b++) if (CASE("NtOpenEventPair.%s", b ? "name_of_an_event" : "free_name")) { OAttr a; UStr u; HANDLE x = SENT, e = NULL; if (b) NT(LONG, "NtCreateEvent", HANDLE *, DWORD, OAttr *, int, int)(&e, 0x1F0003, oattr(&a, &u, L"\\BaseNamedObjects\\q1440pair", NULL, 0x40, NULL), 0, 0); CALL(NT(LONG, "NtOpenEventPair", HANDLE *, DWORD, OAttr *)(&x, 0x1F0000, oattr(&a, &u, L"\\BaseNamedObjects\\q1440pair", NULL, 0x40, NULL))); { LONGLONG r = g_ret; if (e) CloseHandle(e); g_ret = r; ROWST("handle=%s", x == SENT ? "kept" : x ? "a handle" : "0"); } }
    { static const char *const fn[] = { "NtSetLowEventPair", "NtSetHighEventPair", "NtWaitLowEventPair", "NtWaitHighEventPair", "NtSetLowWaitHighEventPair", "NtSetHighWaitLowEventPair" }; for (k = 0; k < 6; k++) if (CASE("%s", fn[k])) { HANDLE e = CreateEventW(NULL, 1, 1, NULL); PF(LONG, (NTAPI *f))(HANDLE) = GET(g_nt, fn[k]); o_[0] = 0; if (!f) SAY("not exported"); else { ASK("NULL", f(NULL)); ASK("-1", f((HANDLE)-1)); ASK("event", f(e)); ASK("1234h", f((HANDLE)0x1234)); } put_row(); } }
    if (CASE("ObjectTypesInformation")) { static BYTE t[60000]; ULONG n = 0, i, c; BYTE *p = t + sizeof(void *); LONG s = NT(LONG, "NtQueryObject", HANDLE, ULONG, void *, ULONG, ULONG *)(NULL, 3, t, sizeof t, &n); o_[0] = 0; c = *(ULONG *)t; SAY("%08lX types=%lu:", (unsigned long)s, c); for (i = 0; s >= 0 && i < c; i++) { UStr *u = (UStr *)p; SAY(" %.*ls", u->Length / 2, u->Buffer); p = (BYTE *)(((ULONG_PTR)u->Buffer + u->MaximumLength + sizeof(void *) - 1) & ~(ULONG_PTR)(sizeof(void *) - 1)); } put_row(); }
}
static const Group groups[] = { { "token", grp_token, 0, 0, 40000 }, { "objects", grp_objects, 0, 0, 20000 }, { "out", grp_out, 0, 0, 15000 } };
int main(int argc, char **argv)
{
    if (sv_run(argc, argv)) return 0;
    if (argc == 3 && !strcmp(argv[1], "sub")) { FILE *f = fopen(argv[2], "wb"); if (f) { privs(); fprintf(f, "%s\n", o_); fclose(f); } return 0; }
    (void)grp_env; (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440svc");
}
