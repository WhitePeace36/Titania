/*
 * sweep238_oracle.c - suite "q1440handles2": question 298, who may see the handles of the system and of another process.
 *   object   (a) the field Object of the classes 16 and 64 with and without SeDebugPrivilege
 *   who      (b) (c) NtQuerySystemInformation 5, 11, 16, 22, 42, 64, 66, 77 on a thread that impersonates a weak token
 *   process  (d) (e) NtQueryInformationProcess 51 and 58 on another process, running and stopped
 * Helpers: sweep160_oracle.c. Frame and output: see q1440.h.
 */
#define Q160_PART
#include "sweep160_oracle.c"
static void grp_object(int arg)
{
    int w; QSI q = GET(g_nt, "NtQuerySystemInformation"); (void)arg;
    for (w = 0; w < 2; w++) if (CASE("Object.%s", w ? "debug_privilege" : "no_debug_privilege")) {
        NTS s1, s2; ULONG g1, g2; BYTE *b1, *b2; HANDLE mark = CreateEventW(NULL, TRUE, FALSE, NULL); DWORD me = GetCurrentProcessId(); ULONG_PTR i, n1 = 0, n2 = 0, o1 = 0, o2 = 0; void *m1 = NULL, *m2 = NULL; int f1 = 0, f2 = 0, on = priv(L"SeDebugPrivilege", w);
        b1 = query(q, 16, &s1, &g1); b2 = query(q, 64, &s2, &g2); if (!s1) { H16 *h = (H16 *)(b1 + sizeof(void *)); n1 = *(ULONG *)b1; for (i = 0; i < n1; i++) { if (h[i].Object) o1++; if (h[i].Pid == (USHORT)me && h[i].Handle == (USHORT)(ULONG_PTR)mark) { m1 = h[i].Object; f1++; } } }
        if (!s2) { HInfo *h = (HInfo *)b2; n2 = h->Count; for (i = 0; i < n2; i++) { if (h->h[i].Object) o2++; if (h->h[i].Pid == me && h->h[i].Handle == (ULONG_PTR)mark) { m2 = h->h[i].Object; f2++; } } }
        g_ret = s1; g_exc = 0; ROWST("privilege_set=%d class64=%08lX Object_in_class16=%s Object_in_class64=%s own_event_found=%d/%d its_Object:class16=%s class64=%s the_same=%d length_of_class16=%s", on, (unsigned long)s2, !o1 ? "never" : o1 == n1 ? "always" : "sometimes", !o2 ? "never" : o2 == n2 ? "always" : "sometimes", f1, f2, m1 ? "there" : "NULL", m2 ? "there" : "NULL", m1 == m2, g1 == sizeof(void *) + n1 * sizeof(H16) ? "exact" : g1 > n1 * sizeof(H16) ? "more" : "less"); CloseHandle(mark); VirtualFree(b1, 0, MEM_RELEASE); VirtualFree(b2, 0, MEM_RELEASE); }
}
static const char *const wn[] = { "itself", "medium_integrity", "low_integrity", "untrusted_integrity", "identification", "anonymous_level", "anonymous_logon" };
/* the token on this thread; 0: it could not be made */
static int weaken(int w)
{
    HANDLE p, t = NULL; static BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0, 0, 0 }; TOKEN_MANDATORY_LABEL l; if (!w) return 1; if (w == 6) return ImpersonateAnonymousToken(GetCurrentThread()); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p);
    if (!DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, w == 4 ? SecurityIdentification : w == 5 ? SecurityAnonymous : SecurityImpersonation, TokenImpersonation, &t)) return 0; if (w < 4) { sid[9] = w == 1 ? 0x20 : w == 2 ? 0x10 : 0; l.Label.Sid = sid; l.Label.Attributes = SE_GROUP_INTEGRITY; if (!SetTokenInformation(t, TokenIntegrityLevel, &l, sizeof l + sizeof sid)) return 0; } CloseHandle(p); return SetThreadToken(NULL, t);
}
static void grp_who(int arg)
{
    static const ULONG cl[] = { 5, 11, 16, 22, 42, 64, 66, 77, 57, 148 }; int w, c; QSI q = GET(g_nt, "NtQuerySystemInformation"); static BYTE *big; const ULONG BIG = 48u << 20; (void)arg; big = VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); priv(L"SeDebugPrivilege", 0);
    for (w = 0; w < 7; w++) for (c = 0; c < 10; c++) if (CASE("class_%lu.%s", cl[c], wn[w])) { ULONG g0 = 0x1440, g1 = 0x1440, g2 = 0x1440; NTS s0, s1, s2 = 0; int touched, ok = weaken(w); if (!ok) { SetThreadToken(NULL, NULL); SKIPROW("token"); continue; } big[0] = big[1] = 0xCC; g_ret = 0; CALL(q(cl[c], NULL, 0, &g0)); s0 = g_exc ? (NTS)g_exc : (NTS)g_ret; CALL(q(cl[c], big, BIG, &g1)); s1 = g_exc ? (NTS)g_exc : (NTS)g_ret; touched = big[0] != 0xCC || big[1] != 0xCC; CALL(q(cl[c], big, 4, &g2)); s2 = g_exc ? (NTS)g_exc : (NTS)g_ret; SetThreadToken(NULL, NULL);
        g_exc = 0; g_ret = s1; ROWST("large_buffer:ReturnLength=%s buffer_%s NULL_buffer=%08lX ReturnLength=%s 4_bytes=%08lX ReturnLength=%s", g1 == 0x1440 ? "untouched" : g1 ? "set" : "0", touched ? "written" : "untouched", (unsigned long)s0, g0 == 0x1440 ? "untouched" : g0 ? "set" : "0", (unsigned long)s2, g2 == 0x1440 ? "untouched" : g2 ? "set" : "0"); }
}
static void grp_process(int arg)
{
    static const struct { const char *n; DWORD a; } ac[] = { { "QUERY_INFORMATION", 0x400 }, { "QUERY_LIMITED_INFORMATION", 0x1000 }, { "DUP_HANDLE", 0x40 }, { "QUERY_LIMITED_and_DUP_HANDLE", 0x1040 }, { "ALL_ACCESS", 0x1FFFFF }, { "SYNCHRONIZE", 0x100000 } }; PF(NTS, (NTAPI *qi))(HANDLE, ULONG, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationProcess"); PF(NTS, (NTAPI *stop))(HANDLE) = GET(g_nt, "NtSuspendProcess"); int st, a, c; WCHAR cmd[MAX_PATH + 20]; STARTUPINFOW si; PROCESS_INFORMATION pi; static BYTE b[1 << 18]; (void)arg;
    priv(L"SeDebugPrivilege", 0); memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 20, L"\"%ls\" sleep", g_self); if (!CreateProcessW(g_self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) { INFO("setup", "no process %lu", GetLastError()); return; } Sleep(500);
    for (st = 0; st < 2; st++) { if (st) stop(pi.hProcess); for (a = 0; a < 6; a++) for (c = 0; c < 2; c++) if (CASE("class_%d.%s.%s", c ? 58 : 51, ac[a].n, st ? "stopped" : "running")) {
        HANDLE h = OpenProcess(ac[a].a, FALSE, pi.dwProcessId); DWORD count = 0; ULONG got = 0x1440, g0 = 0x1440, g2 = 0x1440, n = 0, want; NTS s1, s0, s2; const ULONG each = c ? 4 : (ULONG)(3 * sizeof(void *) + 16), head = c ? 0 : (ULONG)(2 * sizeof(void *)); if (!h) { SKIPROW("OpenProcess"); continue; } GetProcessHandleCount(pi.hProcess, &count); memset(b, 0xCC, sizeof b); CALL(qi(h, c ? 58 : 51, b, sizeof b, &got)); s1 = (NTS)g_ret; if (!s1) n = c ? got / 4 : (ULONG)*(ULONG_PTR *)b; CALL(qi(h, c ? 58 : 51, NULL, 0, &g0)); s0 = (NTS)g_ret; CALL(qi(h, c ? 58 : 51, b, c ? 4 : 16, &g2)); s2 = (NTS)g_ret; want = head + n * each;
        g_ret = s1; g_exc = 0; ROWST("rows=%s ReturnLength=%s NULL_buffer=%08lX(ReturnLength=%s) %s=%08lX(ReturnLength=%s)", s1 ? "-" : n == count ? "all_of_GetProcessHandleCount" : n ? "another_number" : "0", got == 0x1440 ? "untouched" : got == want ? "exact" : got ? "another" : "0", (unsigned long)s0, g0 == 0x1440 ? "untouched" : g0 == want ? "exact" : g0 ? "another" : "0", c ? "4_bytes" : "16_bytes", (unsigned long)s2, g2 == 0x1440 ? "untouched" : g2 == want ? "exact" : g2 == 16 ? "16" : g2 ? "another" : "0"); CloseHandle(h); } }
    TerminateProcess(pi.hProcess, 0); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
#ifndef Q238_PART
static const Group groups[] = { { "handles2", grp_object, 0, 0, 10000 }, { "who", grp_who, 0, 0, 40000 }, { "process", grp_process, 0, 0, 15000 } };
int main(int argc, char **argv) { GetModuleFileNameW(NULL, g_self, MAX_PATH); if (argc == 2 && !strcmp(argv[1], "sleep")) { Sleep(12000); return 0; } (void)seg_main; (void)forms; (void)grp_cpu; (void)grp_seg; (void)grp_handles; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440handles2"); }
#endif
