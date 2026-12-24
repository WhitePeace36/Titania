/*
 * sweep350_oracle.c - suite "q1440shell2": LSTR-6, LST-6: folders that may not be listed (their descriptor denies FILE_LIST_DIRECTORY).
 *   op      SHFileOperation, with and without FOF_NOERRORUI (a window that comes is noted and closed)     ifo   IFileOperation
 *   prog    xcopy, rmdir, robocopy and copy: exit code and what was copied                                bin   SHQueryRecycleBin when the bin may not be read
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include <objbase.h>
#include <shellapi.h>
#include <shlobj.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")
#endif
static void sv_work(int m) { (void)m; }
#define NOLIST "D:P(D;;0x1;;;WD)(A;OICI;FA;;;WD)"
#define ALLOW "D:P(A;OICI;FA;;;WD)"
static WCHAR *in2(WCHAR *o, const WCHAR *a, const WCHAR *b) { _snwprintf(o, MAX_PATH, L"%ls\\%ls", a, b); return o; }
static void acl(const WCHAR *f, const char *s) { SetFileSecurityW(f, DACL_SECURITY_INFORMATION, sd_of_text(s)); }
static void put_file(const WCHAR *f) { DWORD w; HANDLE h = CreateFileW(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "x", 1, &w, NULL); CloseHandle(h); }
static const WCHAR *const nm[] = { L"a.txt", L"m", L"m\\in.txt", L"y.txt", L"z", L"z\\in.txt" };
/* what: 0 subfolder m may not be listed and is empty, 1 the same with a file, 2 the top folder, empty, 3 the top folder with files, 4 nothing is denied, 5 the top folder has only m, empty and denied */
static const char *const what[] = { "subfolder_denied_and_empty", "subfolder_denied_with_a_file", "top_folder_denied_and_empty", "top_folder_denied_with_files", "nothing_denied", "only_a_denied_empty_subfolder" };
static void make(const WCHAR *s, int w) { WCHAR q[MAX_PATH]; int i; CreateDirectoryW(s, NULL); acl(s, ALLOW); for (i = 0; i < 6; i++) { if (w == 2 || ((w == 0 || w == 5) && i == 2) || (w == 5 && i != 1)) continue; in2(q, s, nm[i]); if (i == 1 || i == 4) CreateDirectoryW(q, NULL); else put_file(q); } if (w < 2 || w == 5) acl(in2(q, s, L"m"), NOLIST); if (w == 2 || w == 3) acl(s, NOLIST); }
static void left(const char *n, const WCHAR *s) { WCHAR q[MAX_PATH]; int i; DWORD a = GetFileAttributesW(s); SAY("; %s:", n); if (a == INVALID_FILE_ATTRIBUTES) { SAY(" gone"); return; } for (i = 0; i < 6; i++) if (GetFileAttributesW(in2(q, s, nm[i])) != INVALID_FILE_ATTRIBUTES) SAY(" %ls", nm[i]); if (o_[strlen(o_) - 1] == ':') SAY(" an empty folder"); }
static void undo(const WCHAR *s) { WCHAR q[MAX_PATH]; acl(s, ALLOW); acl(in2(q, s, L"m"), ALLOW); rmtree(s); }
/* ---- a window that comes up: class and title, then it is closed ---- */
static volatile LONG wt_stop; static char wt_text[1200]; static HWND wt_seen[20]; static int wt_n;
static BOOL CALLBACK wt_child(HWND h, LPARAM l) { char t[160] = "", c[60] = ""; (void)l; GetClassNameA(h, c, 60); GetWindowTextA(h, t, 160); if (*t && IsWindowVisible(h) && strlen(wt_text) < 900) snprintf(wt_text + strlen(wt_text), sizeof wt_text - strlen(wt_text), " (%s: %.60s)", c, t); return TRUE; }
static BOOL CALLBACK wt_top(HWND h, LPARAM l) { DWORD p; int i; char t[120] = "", c[60] = ""; (void)l; GetWindowThreadProcessId(h, &p); if (p != GetCurrentProcessId() || !IsWindowVisible(h)) return TRUE; for (i = 0; i < wt_n; i++) if (wt_seen[i] == h) { PostMessageW(h, WM_COMMAND, IDCANCEL, 0); PostMessageW(h, WM_CLOSE, 0, 0); return TRUE; } if (wt_n >= 20) return TRUE; wt_seen[wt_n++] = h; GetClassNameA(h, c, 60); GetWindowTextA(h, t, 120); if (strlen(wt_text) < 900) { snprintf(wt_text + strlen(wt_text), sizeof wt_text - strlen(wt_text), " {window %s \"%s\"", c, t); EnumChildWindows(h, wt_child, 0); strcat(wt_text, "}"); } return TRUE; }
static DWORD WINAPI wt_thread(void *p) { (void)p; while (!wt_stop) { Sleep(300); EnumWindows(wt_top, 0); } return 0; }
static HANDLE wt_begin(void) { wt_stop = 0; wt_text[0] = 0; wt_n = 0; return CreateThread(NULL, 0, wt_thread, NULL, 0, NULL); }
static void wt_end(HANDLE t) { char *p; wt_stop = 1; WaitForSingleObject(t, 2000); CloseHandle(t); for (p = wt_text; *p; p++) if (*p == '\n' || *p == '\r' || *p == '\t') *p = ' '; SAY("%s", wt_text); }
/* another drive with room, or 0 */
static WCHAR other_drive(void) { WCHAR r[] = L"D:\\", f[MAX_PATH]; ULARGE_INTEGER a; HANDLE h; for (; *r <= L'Z'; ++*r) if (*r != (g_dir[0] & ~32) && GetDriveTypeW(r) == DRIVE_FIXED && GetDiskFreeSpaceExW(r, &a, NULL, NULL) && a.QuadPart > 1000000) { _snwprintf(f, MAX_PATH, L"%lsq1440t.tmp", r); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_FLAG_DELETE_ON_CLOSE, NULL); if (h != INVALID_HANDLE_VALUE) { CloseHandle(h); return *r; } } return 0; }
static void grp_op(int arg)
{
    static const char *const op[] = { "COPY", "COPY.star", "DELETE", "DELETE.star", "MOVE", "MOVE.other_drive", "RENAME" }; static const DWORD fo[] = { FO_COPY, FO_COPY, FO_DELETE, FO_DELETE, FO_MOVE, FO_MOVE, FO_RENAME }; int w, k, u; WCHAR od = other_drive(); (void)arg; privilege("SeBackupPrivilege", 1); privilege("SeRestorePrivilege", 1); CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (u = 0; u < 2; u++) for (k = 0; k < 7; k++) for (w = 0; w < 6; w++) if (CASE("%s.%s%s", op[k], what[w], u ? ".error_windows_allowed" : "")) { WCHAR s[MAX_PATH], d[MAX_PATH], n[30], from[MAX_PATH + 4], to[MAX_PATH + 4]; SHFILEOPSTRUCTW o; int r, star = k == 1 || k == 3; HANDLE t; o_[0] = 0; if (k == 5 && !od) { SKIPROW("no other drive"); continue; } memset(from, 0, sizeof from); memset(to, 0, sizeof to); _snwprintf(n, 30, L"s%d%d%d", u, k, w); path_in(s, n); _snwprintf(n, 30, L"d%d%d%d", u, k, w); path_in(d, n); if (k == 5) _snwprintf(d, MAX_PATH, L"%lc:\\q1440_%d%d", od, u, w); make(s, w); if (star) CreateDirectoryW(d, NULL); wcscpy(from, s); if (star) wcscat(from, L"\\*"); wcscpy(to, d);
        memset(&o, 0, sizeof o); o.wFunc = fo[k]; o.pFrom = from; o.pTo = fo[k] == FO_DELETE ? NULL : to; o.fFlags = (FILEOP_FLAGS)(FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOCONFIRMMKDIR | (u ? 0 : FOF_NOERRORUI)); t = u ? wt_begin() : NULL; SetLastError(0); r = SHFileOperationW(&o); SAY("%X aborted=%d", r, o.fAnyOperationsAborted); if (t) wt_end(t); left("source", s); if (fo[k] != FO_DELETE) left("target", d); undo(s); undo(d); put_row(); }
}
static void grp_ifo(int arg)
{
    static const char *const op[] = { "CopyItem", "DeleteItem", "MoveItem", "MoveItem.other_drive" }; int w, k; WCHAR od = other_drive(); (void)arg; privilege("SeBackupPrivilege", 1); privilege("SeRestorePrivilege", 1); CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (k = 0; k < 4; k++) for (w = 0; w < 6; w++) if (CASE("%s.%s", op[k], what[w])) { WCHAR s[MAX_PATH], d[MAX_PATH], n[30], x[MAX_PATH]; IFileOperation *o = NULL; IShellItem *a = NULL, *b = NULL; HRESULT r; BOOL ab = 5; o_[0] = 0; if (k == 3 && !od) { SKIPROW("no other drive"); continue; } _snwprintf(n, 30, L"i%d%d", k, w); path_in(s, n); _snwprintf(d, MAX_PATH, L"%ls_t", s); if (k == 3) _snwprintf(d, MAX_PATH, L"%lc:\\q1440i%d", od, w); make(s, w); CreateDirectoryW(d, NULL); in2(x, d, n);
        r = CoCreateInstance(&CLSID_FileOperation, NULL, CLSCTX_ALL, &IID_IFileOperation, (void **)&o); if (r) { SAY("no object %08lX", r); put_row(); continue; } IFileOperation_SetOperationFlags(o, FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOCONFIRMMKDIR | FOF_NOERRORUI); SHCreateItemFromParsingName(s, NULL, &IID_IShellItem, (void **)&a); SHCreateItemFromParsingName(d, NULL, &IID_IShellItem, (void **)&b);
        r = k == 0 ? IFileOperation_CopyItem(o, a, b, NULL, NULL) : k == 1 ? IFileOperation_DeleteItem(o, a, NULL) : IFileOperation_MoveItem(o, a, b, NULL, NULL); SAY("item=%08lX", r); r = IFileOperation_PerformOperations(o); SAY(" perform=%08lX", r); r = IFileOperation_GetAnyOperationsAborted(o, &ab); SAY(" aborted=%08lX/%d", r, ab); left("source", s); if (k != 1) left("target", x); if (a) IShellItem_Release(a); if (b) IShellItem_Release(b); IFileOperation_Release(o); undo(s); undo(x); undo(d); put_row(); }
}
static void grp_prog(int arg)
{
    static const struct { const char *n; const WCHAR *c; } p[] = { { "xcopy_E_I", L"xcopy.exe \"%ls\" \"%ls\" /E /I /Q" }, { "xcopy_E_I_C", L"xcopy.exe \"%ls\" \"%ls\" /E /I /Q /C" }, { "xcopy_S_I", L"xcopy.exe \"%ls\" \"%ls\" /S /I /Q" }, { "xcopy_E_I_star", L"xcopy.exe \"%ls\\*\" \"%ls\" /E /I /Q" }, { "robocopy_E", L"robocopy.exe \"%ls\" \"%ls\" /E /R:0 /W:0 /NFL /NDL /NJH /NJS /NP" }, { "copy", L"cmd.exe /c copy \"%ls\" \"%ls\"" }, { "rmdir_s_q", L"cmd.exe /c rmdir /s /q \"%ls\"" }, { "del_s_q", L"cmd.exe /c del /s /q \"%ls\"" }, { "dir_s_b", L"cmd.exe /c dir /s /b \"%ls\"" } }; int w, k; (void)arg; privilege("SeBackupPrivilege", 1);
    for (k = 0; k < 9; k++) for (w = 0; w < 6; w++) if (CASE("%s.%s", p[k].n, what[w])) { WCHAR s[MAX_PATH], d[MAX_PATH], n[30], c[3 * MAX_PATH], f[MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE h; DWORD e = 0, g = 0, late; static char b[3000], dir[MAX_PATH]; char *q, *z; o_[0] = 0; _snwprintf(n, 30, L"p%d%d", k, w); path_in(s, n); _snwprintf(d, MAX_PATH, L"%ls_t", s); make(s, w); _snwprintf(c, 3 * MAX_PATH, p[k].c, s, d); h = CreateFileW(path_in(f, L"out.txt"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
        memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = si.hStdError = h; si.hStdInput = CreateFileW(L"NUL", GENERIC_READ, 7, &sa, OPEN_EXISTING, 0, NULL); if (!CreateProcessW(NULL, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { SAY("not started %lu", GetLastError()); put_row(); undo(s); continue; } late = WaitForSingleObject(pi.hProcess, 6000); if (late) TerminateProcess(pi.hProcess, 0xDEAD); GetExitCodeProcess(pi.hProcess, &e); CloseHandle(pi.hThread); CloseHandle(pi.hProcess); CloseHandle(si.hStdInput); SetFilePointer(h, 0, NULL, FILE_BEGIN); memset(b, 0, sizeof b); ReadFile(h, b, sizeof b - 1, &g, NULL); CloseHandle(h);
        SAY("exit code=%lu%s output:", e, late ? " (ended by force)" : ""); snprintf(dir, sizeof dir, "%ls\\", g_dir); for (q = b; *q; q++) if (*q == '\r' || *q == '\n' || *q == '\t') *q = ' '; for (q = b; (z = strstr(q, dir)) != NULL; q = z + strlen(dir)) { *z = 0; SAY("%s", q); } SAY("%s", q); left("source", s); if (k < 6) left("target", d); undo(s); undo(d); put_row(); }
}
static int throwaway(void) { char v[8] = ""; if (GetEnvironmentVariableA("GITHUB_ACTIONS", v, 8) && !strcmp(v, "true")) return 1; return GetEnvironmentVariableA("Q1440_THROWAWAY", v, 8) && !strcmp(v, "1"); }
static void grp_bin(int arg)
{
    static const char *const st[] = { "as_it_is", "with_one_file_in_it", "own_bin_not_listable", "bin_of_the_drive_not_listable", "allowed_again" }; int i; HANDLE t; BYTE ub[200]; DWORD z; WCHAR *sid = NULL, own[MAX_PATH]; (void)arg; if (!throwaway()) { INFO("skipped", "only on a machine that is thrown away"); return; } CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); privilege("SeBackupPrivilege", 1); OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &t); GetTokenInformation(t, TokenUser, ub, sizeof ub, &z); ConvertSidToStringSidW(((TOKEN_USER *)ub)->User.Sid, &sid); _snwprintf(own, MAX_PATH, L"C:\\$Recycle.Bin\\%ls", sid);
    for (i = 0; i < 5; i++) if (CASE("%s", st[i])) { SHQUERYRBINFO q; HRESULT r; int k; o_[0] = 0; if (i == 1) { WCHAR f[MAX_PATH + 2]; SHFILEOPSTRUCTW o; memset(f, 0, sizeof f); path_in(f, L"binned.txt"); put_file(f); memset(&o, 0, sizeof o); o.wFunc = FO_DELETE; o.pFrom = f; o.fFlags = FOF_SILENT | FOF_NOCONFIRMATION | FOF_NOERRORUI | FOF_ALLOWUNDO; SAY("deleted=%X ", SHFileOperationW(&o)); } if (i == 2) SAY("set=%d ", SetFileSecurityW(own, DACL_SECURITY_INFORMATION, sd_of_text(NOLIST))); if (i == 3) { SetFileSecurityW(own, DACL_SECURITY_INFORMATION, sd_of_text(ALLOW)); SAY("set=%d ", SetFileSecurityW(L"C:\\$Recycle.Bin", DACL_SECURITY_INFORMATION, sd_of_text(NOLIST))); } if (i == 4) SAY("set=%d ", SetFileSecurityW(L"C:\\$Recycle.Bin", DACL_SECURITY_INFORMATION, sd_of_text(ALLOW)));
        for (k = 0; k < 3; k++) { memset(&q, 0x55, sizeof q); q.cbSize = sizeof q; r = SHQueryRecycleBinW(k == 0 ? L"C:\\" : k == 1 ? NULL : own, &q); SAY("%s=%08lX size=%lld items=%lld ", k == 0 ? "C:" : k == 1 ? " all" : " own folder", r, q.i64Size, q.i64NumItems); } put_row(); }
}
static const Group groups[] = { { "op", grp_op, 0, 0, 40000 }, { "ifo", grp_ifo, 0, 0, 15000 }, { "prog", grp_prog, 0, 0, 25000 }, { "bin", grp_bin, 0, 0, 8000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, 4, "q1440shell2"); }
