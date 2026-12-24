/* sweep331_oracle.c - suite "q1440left": what pushes 34 and 35 left open: WNET-3 (options 28, 29, 43, 44 of sweep317), the list of processes for a medium program (sweep311).
 * Frame and output: q1440.h, q20.h. */
#ifndef Q331_TWO
#define Q311_PART
#include "sweep311_oracle.c"
#include <winsafer.h>
static void grp_medium(int arg)
{
    static const char *const cn[] = { "safer_normal_user", "restricted_with_a_dacl" }; int i, done = 0; (void)arg;
    for (i = 0; i < 2; i++) { WCHAR p[MAX_PATH], me[MAX_PATH], c[3 * MAX_PATH]; HANDLE t, r = NULL; TOKEN_MANDATORY_LABEL l; PSID s = NULL; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD e = 0, z = 0; BOOL ok; SAFER_LEVEL_HANDLE lv = NULL; BYTE ub[200], ab[600]; TOKEN_DEFAULT_DACL dd; ACL *a = (ACL *)ab; SID_IDENTIFIER_AUTHORITY nt = { { 0, 0, 0, 0, 0, 5 } }; PSID sy = NULL;
        everyone(g_dir); GetModuleFileNameW(NULL, me, MAX_PATH); path_in(p, i ? L"list1.exe" : L"list0.exe"); CopyFileW(me, p, FALSE); wcscpy(me, p); path_in(p, i ? L"medium1.txt" : L"medium0.txt"); OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &t);
        if (!i) ok = SaferCreateLevel(SAFER_SCOPEID_USER, SAFER_LEVELID_NORMALUSER, SAFER_LEVEL_OPEN, &lv, NULL) && SaferComputeTokenFromLevel(lv, t, &r, 0, NULL); else { ok = CreateRestrictedToken(t, 4 | DISABLE_MAX_PRIVILEGE, 0, NULL, 0, NULL, 0, NULL, &r); GetTokenInformation(t, TokenUser, ub, sizeof ub, &z); AllocateAndInitializeSid(&nt, 1, 18, 0, 0, 0, 0, 0, 0, 0, &sy); InitializeAcl(a, sizeof ab, ACL_REVISION); AddAccessAllowedAce(a, ACL_REVISION, GENERIC_ALL, ((TOKEN_USER *)ub)->User.Sid); AddAccessAllowedAce(a, ACL_REVISION, GENERIC_ALL, sy); dd.DefaultDacl = a; ok = ok && SetTokenInformation(r, TokenDefaultDacl, &dd, sizeof dd); }
        e = ok ? 0 : GetLastError(); ConvertStringSidToSidA("S-1-16-8192", &s); l.Label.Sid = s; l.Label.Attributes = SE_GROUP_INTEGRITY; ok = ok && SetTokenInformation(r, TokenIntegrityLevel, &l, sizeof l + GetLengthSid(s)); if (!ok && !e) e = GetLastError();
        memset(&si, 0, sizeof si); si.cb = sizeof si; si.lpDesktop = (WCHAR *)L"winsta0\\default"; _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" list \"%ls\"", me, p); if (ok) { ok = CreateProcessAsUserW(r, NULL, c, NULL, NULL, FALSE, DETACHED_PROCESS, NULL, g_dir, &si, &pi); e = ok ? 0 : GetLastError(); if (ok) { WaitForSingleObject(pi.hProcess, 12000); GetExitCodeProcess(pi.hProcess, &e); } } if (CASE("start.%s", cn[i])) { o_[0] = 0; SAY("started=%d/%lX", ok, e); put_row(); } if (ok && !e && !done) { done = 1; rows_of(cn[i], p); } }
}
static const Group groups[] = { { "medium", grp_medium, 0, 0, 40000 } };
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "list")) { FILE *f = fopen(argv[2], "wb"); g_nt = GetModuleHandleW(L"ntdll.dll"); if (!f) return 3; list_all(f); fclose(f); return 0; }
    (void)grp_env; (void)guarded; (void)sv_run; (void)grp_procs; (void)grp_modules; (void)grp_version; (void)grp_trust; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440left");
}
#endif
