/*
 * sweep428_oracle.c - suite "q1440file27": open questions about program files, copies and links.
 *   rights  a program or DLL that the caller may only read or only execute (PCR-1)      loadcfg  subsystem 6.3 or higher without a load configuration directory: C, C#, DLL (W19-120)      dos  MZ files (PCR-4)
 *   guard   SetProcessValidCallTargets in a program with Control Flow Guard (VMX-4)      stack  overflow of a stack that is committed as a whole (WWS3-4)      copy  attributes of the target (FAT-1, FAT-2)      junction  creating onto a junction (KL-9)
 * Every case has files of its own.
 */
#include "q20.h"
#include <winioctl.h>
#include <shellapi.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#endif
#include "run27/one.h"
static void sv_work(int m) { (void)m; }
static int no_; static WCHAR *mine(WCHAR *o, const WCHAR *pre, const WCHAR *ext) { WCHAR n[60]; _snwprintf(n, 60, L"%ls28_%d%ls", pre, no_++, ext); return path_in(o, n), o; }
/* what a program start says; the program's own output goes nowhere */
static void run_it(const WCHAR *f) { WCHAR c[MAX_PATH + 4]; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD x = 9; memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; _snwprintf(c, MAX_PATH + 4, L"\"%ls\"", f); YES("CreateProcessW", CreateProcessW(f, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)); if (!g_ret) return; if (WaitForSingleObject(pi.hProcess, 5000)) TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 1000); GetExitCodeProcess(pi.hProcess, &x); SAY(" exit=%lX", x); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); }
static void load_it(const WCHAR *f, DWORD fl) { HMODULE m = NULL; YES(fl ? "LoadLibrary_as_data" : "LoadLibrary", (m = LoadLibraryExW(f, NULL, fl))); if (m) FreeLibrary(m); }
/* ---- rights ---- */
static void grp_rights(int arg)
{
    static const struct { const char *sd, *n; } r[] = { { "D:P(A;;FA;;;WD)", "all" }, { "D:P(A;;0x120089;;;WD)", "read" }, { "D:P(A;;0x1200A0;;;WD)", "execute" }, { "D:P(A;;0x1200A9;;;WD)", "read_execute" }, { "D:P(A;;0x13019F;;;WD)", "read_write_delete" }, { "D:P(A;;0x100001;;;WD)", "READ_DATA_SYNCHRONIZE" }, { "D:P(A;;0x100020;;;WD)", "EXECUTE_SYNCHRONIZE" }, { "D:P(A;;0x20;;;WD)", "EXECUTE_only" }, { "D:P(A;;0x120088;;;WD)", "attributes_only" }, { "D:P", "nothing" }, { "D:P(D;;0x20;;;WD)(A;;FA;;;WD)", "execute_denied" }, { "D:P(D;;0x1;;;WD)(A;;FA;;;WD)", "read_data_denied" } }; int i; WCHAR p[MAX_PATH], d[MAX_PATH], s[MAX_PATH]; (void)arg;
    privilege("SeBackupPrivilege", 1); privilege("SeRestorePrivilege", 1);
    for (i = 0; i < 12; i++) if (CASE("%s", r[i].n)) { void *all = sd_of_text("D:P(A;;FA;;;WD)"), *sd = sd_of_text(r[i].sd); DWORD e = 0; o_[0] = 0; CopyFileW(beside(s, L"plain27.exe"), mine(p, L"right", L".exe"), FALSE); CopyFileW(beside(s, L"b27.dll"), mine(d, L"right", L".dll"), FALSE); if (!SetFileSecurityW(p, 4, sd) || !SetFileSecurityW(d, 4, sd)) e = GetLastError(); if (e) SAY(" security=%lu", e); run_it(p); load_it(d, 0); load_it(d, 2); SetFileSecurityW(p, 4, all); SetFileSecurityW(d, 4, all); DeleteFileW(p); DeleteFileW(d); put_row(); }
}
/* ---- loadcfg: a copy with another subsystem version ---- */
static void version(const WCHAR *f, int major, int minor) { HANDLE h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); DWORD n, pe; USHORT v[2]; if (h == INVALID_HANDLE_VALUE) return; SetFilePointer(h, 0x3C, NULL, 0); ReadFile(h, &pe, 4, &n, NULL); v[0] = (USHORT)major; v[1] = (USHORT)minor; SetFilePointer(h, pe + 24 + 48, NULL, 0); WriteFile(h, v, 4, &n, NULL); CloseHandle(h); }
static void grp_loadcfg(int arg)
{
    static const int v[][2] = { { 4, 0 }, { 6, 2 }, { 6, 3 }, { 10, 0 } }; static const WCHAR *const il[] = { L"il_4.00.exe", L"il_6.02.exe", L"il_6.03.exe", L"il_10.00.exe" }; int i; WCHAR p[MAX_PATH], s[MAX_PATH]; (void)arg;
    for (i = 0; i < 4; i++) { char k[30]; snprintf(k, 30, "subsystem_%d.%d", v[i][0], v[i][1]);
        if (CASE("%s.C_program", k)) { o_[0] = 0; CopyFileW(beside(s, L"plain27.exe"), mine(p, L"cfg", L".exe"), FALSE); version(p, v[i][0], v[i][1]); run_it(p); put_row(); }
        if (CASE("%s.DLL", k)) { o_[0] = 0; CopyFileW(beside(s, L"b27.dll"), mine(p, L"cfg", L".dll"), FALSE); version(p, v[i][0], v[i][1]); load_it(p, 0); load_it(p, 2); put_row(); }
        if (CASE("%s.NET_program", k)) { o_[0] = 0; run_it(beside(s, il[i])); put_row(); } }
}
/* ---- dos ---- */
static void grp_dos(int arg)
{
    static const struct { int size, lfanew; const char *n; } d[] = { { 0x20, 0, "32_bytes" }, { 0x3F, 0, "63_bytes" }, { 0x40, 0, "64_bytes.offset_0" }, { 0x1000, 0, "4096_bytes.offset_0" }, { 0x1000, 0x80, "4096_bytes.offset_inside_no_signature" }, { 0x1000, 0xFFE, "4096_bytes.offset_at_the_end" }, { 0x1000, 0x1000, "4096_bytes.offset_is_the_size" }, { 0x1000, 0x20000, "4096_bytes.offset_behind" }, { 0x1000, 0x7FFFFFF0, "4096_bytes.offset_7FFFFFF0" }, { 0x1000, (int)0xFFFFFFF0, "4096_bytes.offset_negative" }, { 0x1000, 0x81, "4096_bytes.offset_odd" } }; int i, e; WCHAR p[MAX_PATH]; static BYTE b[0x1000]; (void)arg;
    for (e = 0; e < 2; e++) for (i = 0; i < 11; i++) if (CASE("%s.%s", d[i].n, e ? "dll" : "exe")) { o_[0] = 0; memset(b, 0, sizeof b); memcpy(b, "MZ\x90", 4); b[4] = 8; b[8] = 4; b[0x18] = 0x40; memcpy(b + 0x3C, &d[i].lfanew, 4); drop(mine(p, L"dos", e ? L".dll" : L".exe"), b, d[i].size); if (e) { load_it(p, 0); load_it(p, 2); load_it(p, 0x20); } else run_it(p); DeleteFileW(p); put_row(); }
}
static void grp_guard(int arg) { WCHAR f[MAX_PATH]; (void)arg; beside(f, L"cfg28.exe"); if (CASE("cases")) { o_[0] = 0; one(f, "", 4001, 5000, 2500); put_row(); } if (CASE("call")) { o_[0] = 0; one(f, "x", 4002, 5000, 2500); put_row(); } }
static void grp_stack(int arg)
{
    static const int kb[] = { 0, 64, 1024, 2048 }; int p, c, v, r, id = 4100; (void)arg; for (p = 0; p < 2; p++) for (c = 0; c < 4; c++) for (v = 0; v < 2; v++) for (r = 0; r < 2; r++, id++) if (CASE("%s.CreateThread_%dK.%s%s", p ? "1_MB_committed_in_the_header" : "4_KB_committed_in_the_header", kb[c], v ? "vectored_handler." : "", r ? "resetstkoflw" : "no_resetstkoflw")) { WCHAR f[MAX_PATH]; char a[40]; o_[0] = 0; beside(f, p ? L"stk28_1M.exe" : L"stk28.exe"); snprintf(a, 40, "%d %d %d", kb[c], v, r); one(f, a, id, 4000, 900); put_row(); }
}
/* ---- copy ---- */
static void grp_copy(int arg)
{
    static const DWORD at[] = { 0x80, 0x20, 1, 2, 4, 6, 0x100, 0x2000, 0x2001, 0x21, 0x1000 }, dt[] = { 0, 0x80, 0x20, 1, 2, 4, 6, 0x100, 0x2000 }; static const char *const how[] = { "CopyFileW", "MoveFileExW_replace", "SHFileOperationW", "ReplaceFileW" }; int h, s, d; (void)arg;
    for (h = 0; h < 4; h++) for (s = 0; s < 11; s++) for (d = 0; d < 9; d++) { WCHAR a[MAX_PATH + 1], b[MAX_PATH + 1]; DWORD x; if (h && s != 0 && s != 1 && s != 8) continue; if (!CASE("%s.source_%lX.target_%lX", how[h], at[s], dt[d])) continue;
        o_[0] = 0; memset(a, 0, sizeof a); memset(b, 0, sizeof b); drop(mine(a, L"src", L".txt"), "new", 3); mine(b, L"dst", L".txt"); if (dt[d]) { drop(b, "older", 5); SetFileAttributesW(b, dt[d]); } SetFileAttributesW(a, at[s]);
        if (h == 0) YES("ok", CopyFileW(a, b, FALSE)); else if (h == 1) YES("ok", MoveFileExW(a, b, MOVEFILE_REPLACE_EXISTING)); else if (h == 3) YES("ok", ReplaceFileW(b, a, NULL, 0, NULL, NULL)); else { SHFILEOPSTRUCTW o; memset(&o, 0, sizeof o); o.wFunc = FO_COPY; o.pFrom = a; o.pTo = b; o.fFlags = FOF_NO_UI; SAY(" result=%d", SHFileOperationW(&o)); SAY(" aborted=%d", o.fAnyOperationsAborted); }
        x = GetFileAttributesW(b); SAY(" target=%lX", x); x = GetFileAttributesW(a); if (x != at[s]) SAY(" source=%lX", x); SetFileAttributesW(a, 0x80); SetFileAttributesW(b, 0x80); DeleteFileW(a); DeleteFileW(b); put_row(); }
}
/* ---- junction ---- */
static int junction(const WCHAR *dir, const WCHAR *to) { BYTE b[2000]; WCHAR *p; USHORT n; DWORD got; HANDLE h; BOOL ok; CreateDirectoryW(dir, NULL); h = CreateFileW(dir, GENERIC_WRITE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT, NULL); memset(b, 0, sizeof b); p = (WCHAR *)(b + 16); n = (USHORT)(2 * _snwprintf(p, 400, L"\\??\\%ls", to)); *(DWORD *)b = 0xA0000003; *(USHORT *)(b + 4) = (USHORT)(8 + n + 4); *(USHORT *)(b + 10) = n; *(USHORT *)(b + 12) = (USHORT)(n + 2); ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, 16 + n + 4, NULL, 0, &got, NULL); CloseHandle(h); return ok; }
static void grp_junction(int arg)
{
    static const char *const tn[] = { "missing", "a_file", "a_folder" }, *const dn[] = { "SUPERSEDE", "OPEN", "CREATE", "OPEN_IF", "OVERWRITE", "OVERWRITE_IF" }, *const on[] = { "no_option", "DIRECTORY", "NON_DIRECTORY", "OPEN_REPARSE_POINT" }; static const DWORD op[] = { 0, 1, 0x40, 0x200000 }; int k, t, d, o, sl; (void)arg;
    for (k = 0; k < 2; k++) for (t = 0; t < 3; t++) {
        for (d = 0; d < 6; d++) for (o = 0; o < 4; o++) for (sl = 0; sl < 2; sl++) if (CASE("%s_to_%s.NtCreateFile.%s.%s%s", k ? "directory_link" : "junction", tn[t], dn[d], on[o], sl ? ".backslash" : "")) {
            WCHAR to[MAX_PATH], ln[MAX_PATH], nt[MAX_PATH + 6]; UStr u; OAttr a; HANDLE h = NULL; ULONG_PTR io[2] = { 7, 7 }; LONG s; o_[0] = 0; mine(to, L"to", L""); mine(ln, L"ln", L""); if (t == 1) drop(to, "x", 1); if (t == 2) CreateDirectoryW(to, NULL); if (k) { if (!CreateSymbolicLinkW(ln, to, 1)) SAY(" no link %lu", GetLastError()); } else if (!junction(ln, to)) SAY(" no junction %lu", GetLastError());
            _snwprintf(nt, MAX_PATH + 6, L"\\??\\%ls%ls", ln, sl ? L"\\" : L""); oattr(&a, &u, nt, NULL, 0x40, NULL); s = NT(LONG, "NtCreateFile", HANDLE *, DWORD, OAttr *, void *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG)(&h, 0x100080, &a, io, NULL, 0x80, 7, d, op[o] | 0x20, NULL, 0); SAY(" %lX", (unsigned long)s); if (s >= 0) SAY(" info=%lX", (unsigned long)io[1]); if (h) CloseHandle(h);
            { DWORD x = GetFileAttributesW(to), y = GetFileAttributesW(ln); SAY(" target=%lX link=%lX", x, y); } RemoveDirectoryW(ln); DeleteFileW(ln); DeleteFileW(to); RemoveDirectoryW(to); put_row(); }
        for (d = 1; d < 6; d++) for (o = 0; o < 2; o++) if (CASE("%s_to_%s.CreateFileW_%d%s", k ? "directory_link" : "junction", tn[t], d, o ? ".BACKUP_SEMANTICS" : "")) { WCHAR to[MAX_PATH], ln[MAX_PATH]; HANDLE h; DWORD e; o_[0] = 0; mine(to, L"to", L""); mine(ln, L"ln", L""); if (t == 1) drop(to, "x", 1); if (t == 2) CreateDirectoryW(to, NULL); if (k) CreateSymbolicLinkW(ln, to, 1); else junction(ln, to); SetLastError(99); h = CreateFileW(ln, GENERIC_READ | GENERIC_WRITE, 7, NULL, d, o ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL); e = GetLastError(); SAY(" %s/%lu", h == INVALID_HANDLE_VALUE ? "no" : "yes", e); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); { DWORD x = GetFileAttributesW(to), y = GetFileAttributesW(ln); SAY(" target=%lX link=%lX", x, y); } RemoveDirectoryW(ln); DeleteFileW(ln); DeleteFileW(to); RemoveDirectoryW(to); put_row(); }
    }
}
static const Group groups[] = { { "rights", grp_rights, 0, 0, 15000 }, { "loadcfg", grp_loadcfg, 0, 0, 20000 }, { "dos", grp_dos, 0, 0, 12000 }, { "guard", grp_guard, 0, 0, 9000 }, { "stack", grp_stack, 0, 0, 25000 }, { "copy", grp_copy, 0, 0, 20000 }, { "junction", grp_junction, 0, 0, 25000 } };
int main(int argc, char **argv) { SetEnvironmentVariableA("Q27_quiet", "1"); (void)grp_env; (void)sv_run; (void)run_lines; (void)restart_rows; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440file27"); }
