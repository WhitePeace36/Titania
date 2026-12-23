/*
 * sweep251_oracle.c - suite "q1440handles3": question 298, addition.
 *   lengths  (a) the exact ReturnLength of NtQueryInformationProcess 51 and 58 and of NtQuerySystemInformation 16 and 64 at low integrity
 *   full     (b) class 148: what lies behind the last thread of a process
 *   filtered (c) classes 148, 16, 64 and 5 with a token that was filtered as UAC does it (LUA_TOKEN)
 *   rights   (d) class 58 and 51 by the rights of the handle
 * Helpers: sweep238_oracle.c. Frame and output: see q1440.h.
 */
#define Q238_PART
#include "sweep238_oracle.c"
typedef NTS (NTAPI *QIP)(HANDLE, ULONG, void *, ULONG, ULONG *);
static PROCESS_INFORMATION s_pi; static int s_child(void) { WCHAR cmd[MAX_PATH + 20]; STARTUPINFOW si; if (s_pi.hProcess) return 1; memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(cmd, MAX_PATH + 20, L"\"%ls\" sleep", g_self); if (!CreateProcessW(g_self, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &s_pi)) return 0; Sleep(400); return 1; }
static void s_end(void) { if (s_pi.hProcess) { TerminateProcess(s_pi.hProcess, 0); CloseHandle(s_pi.hProcess); CloseHandle(s_pi.hThread); s_pi.hProcess = NULL; } }
static void grp_lengths(int arg)
{
    static const ULONG ln_[] = { 0, 4, 8, 15, 16, 20, 35, 36, 40, 55, 56, 64, 1000 }, sl[] = { 0, 4, 8, 16, 24, 32, 35, 36, 37, 38, 39, 40, 47, 48, 56, 64, 1000 }; const ULONG each = (ULONG)(3 * sizeof(void *) + 16), head = (ULONG)(2 * sizeof(void *)); QIP qi = GET(g_nt, "NtQueryInformationProcess"); QSI q = GET(g_nt, "NtQuerySystemInformation"); static BYTE b[1 << 18]; int i, c, w; (void)arg; priv(L"SeDebugPrivilege", 0);
    for (c = 0; c < 2; c++) for (i = 0; i < 13; i++) if (CASE("process_class_%d.length_%lu", c ? 58 : 51, ln_[i])) { ULONG got = 0x1440, full = 0, n; NTS r; ULONG want; char t[60]; if (!s_child()) { SKIPROW("no_child"); continue; } r = qi(s_pi.hProcess, c ? 58 : 51, b, sizeof b, &full); n = r ? 0 : c ? full / 4 : (ULONG)*(ULONG_PTR *)b; memset(b, 0xCC, 16); CALL(qi(s_pi.hProcess, c ? 58 : 51, b, ln_[i], &got)); r = (NTS)g_ret; want = c ? 4 * n : head + n * each; if (got == want) strcpy(t, "the_length_of_all"); else if (got < 2000) sprintf(t, "%lu", got); else sprintf(t, "all%+ld", (long)got - (long)want); g_ret = r; ROWST("ReturnLength=%s of_all=%s buffer_%s", got == 0x1440 ? "untouched" : t, n ? "known" : "unknown", b[0] == 0xCC && b[1] == 0xCC ? "untouched" : "written"); }
    for (w = 0; w < 3; w += 2) for (c = 0; c < 2; c++) for (i = 0; i < 17; i++) if (CASE("system_class_%d.%s.length_%lu", c ? 64 : 16, wn[w], sl[i])) { ULONG got = 0x1440; NTS r; if (!weaken(w)) { SetThreadToken(NULL, NULL); SKIPROW("token"); continue; } memset(b, 0xCC, 16); CALL(q(c ? 64 : 16, b, sl[i], &got)); r = (NTS)g_ret; SetThreadToken(NULL, NULL); g_ret = r; if (got > 5000) ROWST("ReturnLength=a_long_list buffer_%s", b[0] == 0xCC && b[1] == 0xCC ? "untouched" : "written"); else ROWST("ReturnLength=%s%lu buffer_%s", got == 0x1440 ? "untouched_" : "", got, b[0] == 0xCC && b[1] == 0xCC ? "untouched" : "written"); }
    s_end();
}
static const char *kind(ULONG v) { static char t[8][16]; static int k; char *r = t[k++ & 7]; if (v < 0x1000) sprintf(r, "%lX", v); else strcpy(r, "*"); return r; }
static void grp_full(int arg)
{
    QSI q = GET(g_nt, "NtQuerySystemInformation"); static const char *const pn[] = { "own_process", "sleeping_child", "pid_4", "smss.exe", "first_with_a_user_of_its_own" }; const ULONG head = sizeof(void *) == 8 ? 0x100 : 0xB8; int k, c; (void)arg;
    for (c = 0; c < 2; c++) for (k = 0; k < 4; k++) if (CASE("class_%d.%s", c ? 57 : 148, pn[k])) {
        NTS s; ULONG g, off = 0, th; BYTE *b, *p = NULL; char o[1500] = ""; ULONG i, n, behind, next; DWORD pid; const ULONG each = sizeof(void *) == 8 ? 0x88 : 0x60; if (!s_child()) { SKIPROW("no_child"); continue; } b = query(q, c ? 57 : 148, &s, &g); if (s) { g_ret = s; g_exc = 0; ROWST("-"); VirtualFree(b, 0, MEM_RELEASE); continue; } pid = k == 0 ? GetCurrentProcessId() : k == 1 ? s_pi.dwProcessId : 4;
        for (;;) { ULONG_PTR id = *(ULONG_PTR *)(b + off + (sizeof(void *) == 8 ? 0x50 : 0x44)); USHORT nl = *(USHORT *)(b + off + 0x38); WCHAR *nm = *(WCHAR **)(b + off + (sizeof(void *) == 8 ? 0x40 : 0x3C)); if (k == 3 ? nl == 16 && nm && !_wcsnicmp(nm, L"smss.exe", 8) : id == pid) { p = b + off; break; } if (!*(ULONG *)(b + off)) break; off += *(ULONG *)(b + off); }
        if (!p) { SKIPROW("not_in_the_list"); VirtualFree(b, 0, MEM_RELEASE); continue; } th = *(ULONG *)(p + 4); next = *(ULONG *)p; behind = head + th * each; { USHORT nl = *(USHORT *)(p + 0x38), nm = *(USHORT *)(p + 0x3A); BYTE *nb = *(BYTE **)(p + (sizeof(void *) == 8 ? 0x40 : 0x3C)); snprintf(o, sizeof o, "name:length=%u,maximum=%u,at=%s%ld next=%s%ld bytes:", nl, nm, nb >= p && nb < p + 0x10000 ? "threads_end+" : "elsewhere_", nb >= p && nb < p + 0x10000 ? (long)(nb - p) - (long)behind : 0, next ? "threads_end+" : "last_", next ? (long)next - (long)behind : 0); }
        n = next && next > behind ? next - behind : 0x120; if (n > 0x1C0) n = 0x1C0; for (i = 0; i + 4 <= n; i += 4) { ULONG v; memcpy(&v, p + behind + i, 4); snprintf(o + strlen(o), sizeof o - strlen(o), " %s", kind(v)); } g_ret = s; g_exc = 0; ROWST("%s", o); VirtualFree(b, 0, MEM_RELEASE);
    }
    s_end();
}
static void grp_filtered(int arg)
{
    static const ULONG cl[] = { 148, 57, 5, 16, 64, 11, 77 }; static const char *const tn[] = { "as_it_is", "LUA_TOKEN", "LUA_TOKEN.medium_integrity", "administrators_denied", "medium_integrity" }; QSI q = GET(g_nt, "NtQuerySystemInformation"); static BYTE *big; const ULONG BIG = 48u << 20; int k, c; (void)arg; big = VirtualAlloc(NULL, BIG, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE); priv(L"SeDebugPrivilege", 0);
    for (k = 0; k < 5; k++) for (c = 0; c < 7; c++) if (CASE("class_%lu.%s", cl[c], tn[k])) {
        HANDLE p, r = NULL, t = NULL; ULONG g = 0x1440; NTS s; BOOL admin = FALSE; static SID_IDENTIFIER_AUTHORITY nt = { { 0, 0, 0, 0, 0, 5 } }; PSID ad = NULL; static BYTE sid[12] = { 1, 1, 0, 0, 0, 0, 0, 16, 0, 0x20, 0, 0 }; TOKEN_MANDATORY_LABEL l; int ok = 1; AllocateAndInitializeSid(&nt, 2, 32, 544, 0, 0, 0, 0, 0, 0, &ad); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p);
        if (k) { SID_AND_ATTRIBUTES d; d.Sid = ad; d.Attributes = 0; if (k == 4) r = p; else if (!CreateRestrictedToken(p, k == 3 ? 0 : 4 /* LUA_TOKEN */, k == 3, &d, 0, NULL, 0, NULL, &r)) ok = 0; if (ok && !DuplicateTokenEx(r, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &t)) ok = 0; if (ok && (k == 2 || k == 4)) { l.Label.Sid = sid; l.Label.Attributes = SE_GROUP_INTEGRITY; if (!SetTokenInformation(t, TokenIntegrityLevel, &l, sizeof l + sizeof sid)) ok = 0; } if (ok && !SetThreadToken(NULL, t)) ok = 0; }
        if (!ok) { DWORD e = GetLastError(); SetThreadToken(NULL, NULL); g_ret = e; g_exc = 0; ROWST("the token could not be made"); continue; } CheckTokenMembership(NULL, ad, &admin); big[0] = big[1] = 0xCC; CALL(q(cl[c], big, BIG, &g)); s = (NTS)g_ret; SetThreadToken(NULL, NULL); g_ret = s; ROWST("administrator=%d ReturnLength=%s buffer_%s", admin, g == 0x1440 ? "untouched" : g ? "set" : "0", big[0] == 0xCC && big[1] == 0xCC ? "untouched" : "written"); }
}
static void grp_rights(int arg)
{
    static const struct { const char *n; DWORD a; } ac[] = { { "QUERY_INFORMATION_and_DUP_HANDLE", 0x440 }, { "QUERY_INFORMATION_and_VM_READ", 0x410 }, { "QUERY_INFORMATION", 0x400 }, { "DUP_HANDLE_and_VM_READ", 0x50 }, { "QUERY_LIMITED_and_VM_READ", 0x1010 }, { "ALL_ACCESS_without_DUP_HANDLE", 0x1FFFBF }, { "ALL_ACCESS_without_QUERY", 0x1FEBFF } }; QIP qi = GET(g_nt, "NtQueryInformationProcess"); static BYTE b[1 << 18]; int a, c, d; (void)arg;
    for (d = 0; d < 2; d++) for (c = 0; c < 2; c++) for (a = 0; a < 7; a++) if (CASE("class_%d.%s.%s", c ? 58 : 51, ac[a].n, d ? "debug_privilege" : "no_debug_privilege")) { HANDLE h; ULONG g = 0x1440; if (!s_child()) { SKIPROW("no_child"); continue; } priv(L"SeDebugPrivilege", d); h = OpenProcess(ac[a].a, FALSE, s_pi.dwProcessId); if (!h) { SKIPROW("OpenProcess"); continue; } CALL(qi(h, c ? 58 : 51, b, sizeof b, &g)); { LONGLONG r = g_ret; CloseHandle(h); g_ret = r; } ROWST("ReturnLength=%s", g == 0x1440 ? "untouched" : g ? "set" : "0"); }
    s_end();
}
static const Group groups[] = { { "lengths", grp_lengths, 0, 0, 12000 }, { "full", grp_full, 0, 0, 12000 }, { "filtered", grp_filtered, 0, 0, 20000 }, { "rights", grp_rights, 0, 0, 10000 } };
int main(int argc, char **argv) { GetModuleFileNameW(NULL, g_self, MAX_PATH); if (argc == 2 && !strcmp(argv[1], "sleep")) { Sleep(12000); return 0; } (void)seg_main; (void)forms; (void)grp_cpu; (void)grp_seg; (void)grp_handles; (void)grp_object; (void)grp_who; (void)grp_process; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440handles3"); }
