/*
 * sweep351_oracle.c - suite "q1440box": DELR3-1 to 5: what a sandboxed caller may do with files he makes and finds.
 *   box      nine tokens (low, lowbox without and with a capability, restricting SIDs, write-restricted, untrusted) in folders whose DACL has and has not the package SID, a capability, S-1-5-12 or a low label
 *   places   LocalLow, Temp\Low and others: their labels, and the same tokens in LocalLow
 * The caller impersonates. After each call: 0 or the last error. Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
#define PKG "S-1-15-2-1440-2-3-4-5-6-7"
#define CAP "S-1-15-3-1"
static PSID sid(const char *s) { PSID p = NULL; if (!ConvertStringSidToSidA(s, &p)) SAY(" [no SID %s]", s); return p; }
static const char *const tn[] = { "the_process", "low", "lowbox", "lowbox_with_a_capability", "restricting_S-1-5-12.low", "restricting_S-1-5-12", "write_restricted_S-1-5-12.low", "write_restricted_S-1-5-12", "untrusted", "restricting_Everyone_and_the_user.low" };
enum { NT_ = sizeof tn / sizeof *tn };
static int label(HANDLE t, const char *il) { TOKEN_MANDATORY_LABEL l; l.Label.Sid = sid(il); l.Label.Attributes = SE_GROUP_INTEGRITY; if (SetTokenInformation(t, TokenIntegrityLevel, &l, sizeof l + GetLengthSid(l.Label.Sid))) return 1; SAY(" [label %lu]", GetLastError()); return 0; }
static HANDLE token(int k)
{
    HANDLE p, d = NULL, r = NULL, i = NULL; SID_AND_ATTRIBUTES a[2]; BYTE ub[200]; DWORD z; if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ALL_ACCESS, &p)) return NULL; DuplicateTokenEx(p, TOKEN_ALL_ACCESS, NULL, SecurityAnonymous, TokenPrimary, &d); memset(a, 0, sizeof a); a[0].Sid = sid("S-1-5-12");
    if (k == 2 || k == 3) { OAttr o; LONG s; oattr(&o, NULL, NULL, NULL, 0, NULL); a[0].Sid = sid(CAP); a[0].Attributes = SE_GROUP_ENABLED; s = NT(LONG, "NtCreateLowBoxToken", HANDLE *, HANDLE, ULONG, OAttr *, PSID, ULONG, SID_AND_ATTRIBUTES *, ULONG, HANDLE *)(&r, d, TOKEN_ALL_ACCESS, &o, sid(PKG), k == 3, k == 3 ? a : NULL, 0, NULL); if (s) { SAY(" [lowbox %08lX]", s); return NULL; } }
    else if (k >= 4 && k != 8) { int n = 1; if (k == 9) { GetTokenInformation(p, TokenUser, ub, sizeof ub, &z); a[0].Sid = sid("S-1-1-0"); a[1].Sid = ((TOKEN_USER *)ub)->User.Sid; n = 2; } if (!CreateRestrictedToken(d, k == 6 || k == 7 ? WRITE_RESTRICTED : 0, 0, NULL, 0, NULL, (DWORD)n, a, &r)) { SAY(" [restricted %lu]", GetLastError()); return NULL; } } else r = d;
    if (k == 1 || k == 4 || k == 6 || k == 9) label(r, "S-1-16-4096"); if (k == 8) label(r, "S-1-16-0"); if (!DuplicateTokenEx(r, TOKEN_ALL_ACCESS, NULL, SecurityImpersonation, TokenImpersonation, &i)) SAY(" [duplicate %lu]", GetLastError()); return i;
}
static WCHAR *in2(WCHAR *o, const WCHAR *a, const WCHAR *b) { _snwprintf(o, MAX_PATH, L"%ls\\%ls", a, b); return o; }
static DWORD try_open(const WCHAR *f, DWORD acc, DWORD how, void *sd) { SECURITY_ATTRIBUTES sa = { sizeof sa, sd, FALSE }; HANDLE h; DWORD e; h = CreateFileW(f, acc, 7, sd ? &sa : NULL, how, FILE_FLAG_BACKUP_SEMANTICS, NULL); e = h == INVALID_HANDLE_VALUE ? GetLastError() : 0; if (!e) CloseHandle(h); return e; }
static void say_label(const char *n, const WCHAR *f) { BYTE sd[4000]; DWORD z; char *s = NULL; if (!GetFileSecurityW(f, LABEL_SECURITY_INFORMATION, sd, sizeof sd, &z)) { SAY(" %s label: error %lu", n, GetLastError()); return; } ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, 1, LABEL_SECURITY_INFORMATION, &s, NULL); SAY(" %s label=[%s]", n, s ? s : ""); }
/* the calls of one caller below one folder; `old` was made there by the process before */
static void calls(HANDLE t, const WCHAR *d, const WCHAR *old)
{
    WCHAR f[3][MAX_PATH]; int i, made[3] = { 0 }; void *all = sd_of_text("D:P(A;;FA;;;WD)"), *more = sd_of_text("D:P(A;;FA;;;WD)(A;;FA;;;" PKG ")(A;;FA;;;RC)"); static const char *const n[] = { "file", "file_with_a_DACL", "folder" }; DWORD e; in2(f[0], d, L"n"); in2(f[1], d, L"nd"); in2(f[2], d, L"nf");
    if (t && !SetThreadToken(NULL, t)) { SAY("impersonation: %lu", GetLastError()); return; }
    for (i = 0; i < 3; i++) { if (i == 2) e = CreateDirectoryW(f[2], NULL) ? 0 : GetLastError(); else e = try_open(f[i], GENERIC_READ | GENERIC_WRITE, CREATE_NEW, i ? more : NULL); made[i] = !e; SAY("; %s=%lu", n[i], e); if (!e) SAY(" read+write=%lu write=%lu read=%lu DELETE=%lu WRITE_DAC=%lu WRITE_OWNER=%lu", try_open(f[i], GENERIC_READ | GENERIC_WRITE, OPEN_EXISTING, NULL), try_open(f[i], GENERIC_WRITE, OPEN_EXISTING, NULL), try_open(f[i], GENERIC_READ, OPEN_EXISTING, NULL), try_open(f[i], DELETE, OPEN_EXISTING, NULL), try_open(f[i], WRITE_DAC, OPEN_EXISTING, NULL), try_open(f[i], WRITE_OWNER, OPEN_EXISTING, NULL)); }
    SAY("; file_DACL_for_Everyone_only=%lu", try_open(in2(f[2], d, L"ne"), GENERIC_WRITE, CREATE_NEW, all)); SAY(" then DELETE=%lu", try_open(f[2], DELETE, OPEN_EXISTING, NULL)); { void *hi = sd_of_text("D:P(A;;FA;;;WD)S:(ML;;NW;;;HI)"); WCHAR h[MAX_PATH]; SAY("; file_with_a_high_label=%lu", try_open(in2(h, d, L"nh"), GENERIC_WRITE, CREATE_NEW, hi)); SAY(" there afterwards=%s", GetFileAttributesW(h) != INVALID_FILE_ATTRIBUTES ? "yes" : "no"); }
    if (old) SAY("; older_file: read=%lu write=%lu DELETE=%lu WRITE_DAC=%lu", try_open(old, GENERIC_READ, OPEN_EXISTING, NULL), try_open(old, GENERIC_WRITE, OPEN_EXISTING, NULL), try_open(old, DELETE, OPEN_EXISTING, NULL), try_open(old, WRITE_DAC, OPEN_EXISTING, NULL)); if (made[0]) SAY("; DeleteFile=%d", DeleteFileW(f[0])); RevertToSelf(); if (made[1]) say_label("file_with_a_DACL", f[1]); say_label("folder", in2(f[2], d, L"nf"));
}
static void grp_box(int arg)
{
    static const struct { const char *n, *dacl, *lab; } fo[] = { { "Everyone", "D:P(A;OICI;FA;;;WD)", NULL }, { "Everyone_and_package", "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;" PKG ")", NULL }, { "Everyone_and_all_packages", "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;AC)", NULL }, { "Everyone_and_capability", "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;" CAP ")", NULL }, { "Everyone_and_S-1-5-12", "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;RC)", NULL }, { "Everyone.label_low", "D:P(A;OICI;FA;;;WD)", "S:(ML;OICI;NW;;;LW)" }, { "Everyone_and_package.label_low", "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;" PKG ")", "S:(ML;OICI;NW;;;LW)" }, { "Everyone_and_S-1-5-12.label_low", "D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;RC)", "S:(ML;OICI;NW;;;LW)" }, { "Everyone_and_package.nothing_passed_on", "D:P(A;;FA;;;WD)(A;;FA;;;" PKG ")", NULL }, { "Everyone_and_S-1-5-12.nothing_passed_on", "D:P(A;;FA;;;WD)(A;;FA;;;RC)", NULL }, { "Everyone.label_untrusted", "D:P(A;OICI;FA;;;WD)", "S:(ML;OICI;NW;;;S-1-16-0)" }, { "package_reads_only", "D:P(A;OICI;FA;;;WD)(A;OICI;FRFX;;;" PKG ")", NULL } };
    int k, i; (void)arg; privilege("SeBackupPrivilege", 1); privilege("SeRestorePrivilege", 1); privilege("SeTakeOwnershipPrivilege", 1); SetFileSecurityW(g_dir, DACL_SECURITY_INFORMATION, sd_of_text("D:P(A;OICI;FA;;;WD)(A;OICI;FA;;;AC)(A;OICI;FA;;;RC)"));
    for (k = 0; k < NT_; k++) for (i = 0; i < 12; i++) if (CASE("%s.in_%s", tn[k], fo[i].n)) { WCHAR d[MAX_PATH], n[20], old[MAX_PATH]; HANDLE t = NULL; o_[0] = 0; _snwprintf(n, 20, L"b%d_%d", k, i); path_in(d, n); CreateDirectoryW(d, NULL); if (!SetFileSecurityW(d, DACL_SECURITY_INFORMATION, sd_of_text(fo[i].dacl))) SAY(" [dacl %lu]", GetLastError()); if (fo[i].lab && !SetFileSecurityW(d, LABEL_SECURITY_INFORMATION, sd_of_text(fo[i].lab))) SAY(" [folder label %lu]", GetLastError()); in2(old, d, L"old"); try_open(old, GENERIC_WRITE, CREATE_NEW, NULL); if (k && !(t = token(k))) { SAY(" no token"); put_row(); continue; } calls(t, d, old); if (t) CloseHandle(t); put_row(); }
}
static void grp_places(int arg)
{
    static const struct { const char *n; const WCHAR *p; } pl[] = { { "LocalLow", L"%USERPROFILE%\\AppData\\LocalLow" }, { "Local", L"%LOCALAPPDATA%" }, { "Roaming", L"%APPDATA%" }, { "Temp", L"%LOCALAPPDATA%\\Temp" }, { "Temp_Low", L"%LOCALAPPDATA%\\Temp\\Low" }, { "Packages", L"%LOCALAPPDATA%\\Packages" }, { "INetCache_Low", L"%LOCALAPPDATA%\\Microsoft\\Windows\\INetCache\\Low" }, { "INetCookies_Low", L"%LOCALAPPDATA%\\Microsoft\\Windows\\INetCookies\\Low" }, { "History_Low", L"%LOCALAPPDATA%\\Microsoft\\Windows\\History\\Low" }, { "profile", L"%USERPROFILE%" }, { "Public", L"%PUBLIC%" }, { "ProgramData", L"%ProgramData%" }, { "Windows", L"C:\\Windows" }, { "C_root", L"C:\\" }, { "LocalLow_Microsoft", L"%USERPROFILE%\\AppData\\LocalLow\\Microsoft" } };
    int i, k; WCHAR d[MAX_PATH], q[MAX_PATH], old[MAX_PATH]; (void)arg; privilege("SeBackupPrivilege", 1); privilege("SeRestorePrivilege", 1);
    for (i = 0; i < 15; i++) if (CASE("label.%s", pl[i].n)) { o_[0] = 0; ExpandEnvironmentStringsW(pl[i].p, d, MAX_PATH); say_label("its", d); put_row(); }
    for (i = 0; i < 2; i++) if (CASE("label.registry.%s", i ? "Software" : "AppDataLow")) { HKEY h; BYTE sd[2000]; DWORD z = sizeof sd; char *s = NULL; LONG e = RegOpenKeyExA(HKEY_CURRENT_USER, i ? "Software" : "Software\\AppDataLow", 0, KEY_READ, &h); o_[0] = 0; if (!e) e = RegGetKeySecurity(h, LABEL_SECURITY_INFORMATION, sd, &z); if (!e) ConvertSecurityDescriptorToStringSecurityDescriptorA(sd, 1, LABEL_SECURITY_INFORMATION, &s, NULL); SAY("%ld [%s]", e, s ? s : ""); put_row(); }
    for (k = 0; k < NT_; k++) for (i = 0; i < 2; i++) if (CASE("%s.in_%s", tn[k], i ? "a_subfolder_of_LocalLow_made_by_the_process" : "LocalLow")) { HANDLE t = NULL; WCHAR n[30]; o_[0] = 0; ExpandEnvironmentStringsW(pl[0].p, d, MAX_PATH); if (i) { _snwprintf(n, 30, L"q1440_%d", k); in2(q, d, n); CreateDirectoryW(q, NULL); wcscpy(d, q); } in2(old, d, L"q1440old"); try_open(old, GENERIC_WRITE, CREATE_NEW, sd_of_text("D:P(A;;FA;;;WD)")); say_label("older_file", old); if (k && !(t = token(k))) { SAY(" no token"); put_row(); continue; } calls(t, d, old); if (t) CloseHandle(t); DeleteFileW(old); { static const WCHAR *const nn[] = { L"n", L"nd", L"ne", L"nh" }; int j; for (j = 0; j < 4; j++) DeleteFileW(in2(q, d, nn[j])); RemoveDirectoryW(in2(q, d, L"nf")); } if (i) rmtree(d); put_row(); }
}
static const Group groups[] = { { "places", grp_places, 0, 0, 15000 }, { "box", grp_box, 0, 0, 30000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, 2, "q1440box"); }
