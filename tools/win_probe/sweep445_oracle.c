/*
 * sweep445_oracle.c - suite "q1440copy28": question 31, what is left (FAR-6, FAT-1, FAT-2).
 *   xcopy  xcopy.exe /Y with /H /R /K onto a file with attributes      move  MoveFileExW(COPY_ALLOWED) to another volume: the times      attr  CopyFileW, pairs of attributes that are not recorded yet
 *   item   IFileOperation::CopyItem onto a file with attributes      store  StorageFile.CopyAsync(ReplaceExisting), by PowerShell
 */
#define COBJMACROS
#include "run28/dog.h"
#include <shlobj.h>
#include <shobjidl.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "shell32.lib")
#endif
#include "run27/one.h"
static void sv_work(int m) { (void)m; }
static const DWORD at_[] = { 0x20, 1, 2, 4, 6, 0x22, 0x80, 0x100, 0x2000, 0x2001 };
static void mk(const WCHAR *f, const char *s, DWORD a) { DWORD n; HANDLE h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, s, (DWORD)strlen(s), &n, NULL); CloseHandle(h); if (a) SetFileAttributesW(f, a); }
static void look(const WCHAR *f) { char b[20] = ""; DWORD n = 0, a = GetFileAttributesW(f); HANDLE h = CreateFileW(f, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h != INVALID_HANDLE_VALUE) { ReadFile(h, b, 15, &n, NULL); CloseHandle(h); } b[n] = 0; SAY(" attributes=%lX contents=%s", a, b); }
static void pair(int id, WCHAR *a, WCHAR *b, DWORD sa, DWORD ta) { WCHAR n[40], d[MAX_PATH]; _snwprintf(n, 40, L"s%d", id); path_in(d, n); CreateDirectoryW(d, NULL); _snwprintf(a, MAX_PATH, L"%ls\\f.txt", d); _snwprintf(n, 40, L"d%d", id); path_in(d, n); CreateDirectoryW(d, NULL); _snwprintf(b, MAX_PATH, L"%ls\\f.txt", d); mk(a, "new", sa); if (ta) mk(b, "old", ta); }
/* xcopy.exe writes nothing and ends with 0 when it has no standard input */
static HANDLE xstart(const WCHAR *f, const WCHAR *args, HANDLE out) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE in = CreateFileW(L"NUL", GENERIC_READ, 7, &sa, OPEN_EXISTING, 0, NULL); STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[1200]; BOOL ok; memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdInput = in; si.hStdOutput = si.hStdError = out; _snwprintf(c, 1200, L"\"%ls\" %ls", f, args); ok = CreateProcessW(f, c, NULL, NULL, TRUE, 0, NULL, g_dir, &si, &pi); CloseHandle(in); if (!ok) return NULL; CloseHandle(pi.hThread); return pi.hProcess; }
static void grp_xcopy(int arg)
{
    static const char *const on[] = { "", "/H", "/R", "/K", "/H /R", "/H /R /K", "/U", "/C" }; int o, t, s, id = 0; WCHAR x[MAX_PATH]; (void)arg; GetSystemDirectoryW(x, MAX_PATH - 20); wcscat(x, L"\\xcopy.exe");
    for (s = 0; s < 3; s++) for (o = 0; o < 8; o++) for (t = 0; t < 7; t++, id++) if (CASE("source_%s.%s.target_%lX", s == 0 ? "20" : s == 1 ? "21" : "22", o ? on[o] : "Y_only", t == 6 ? 0ul : (unsigned long)at_[t])) { WCHAR a[MAX_PATH], b[MAX_PATH], d[MAX_PATH], arg_[900], out[MAX_PATH]; HANDLE h, p; DWORD code = 9; char *q, *r; o_[0] = 0; if (s && t > 1 && t < 6) { SAY(" not asked"); put_row(); continue; } pair(id, a, b, 0x20 + (DWORD)s, t == 6 ? 0 : at_[t]); wcscpy(d, b); *wcsrchr(d, L'\\') = 0;
        _snwprintf(arg_, 900, L"\"%ls\" \"%ls\" /Y /Q %hs", a, d, on[o]); h = outfile(out, 5000 + id); p = xstart(x, arg_, h); if (!p) { SAY(" start/%lu", GetLastError()); CloseHandle(h); put_row(); continue; } if (WaitForSingleObject(p, 4000)) TerminateProcess(p, 0xDEAD); WaitForSingleObject(p, 500); GetExitCodeProcess(p, &code); CloseHandle(p); q = slurp(h); for (r = q; *r; r++) if (*r == '\r' || *r == '\n') *r = ' '; r = strstr(q, "f.txt"); SAY(" exit=%lX", code); look(b); SAY(" says:%.90s", r ? r + 5 : q); free(q); put_row(); }
}
static void grp_move(int arg)
{
    static const char *const vn[] = { "D", "other_volume_by_name", "same_volume" }; int v, f; (void)arg; for (v = 0; v < 3; v += 2) for (f = 0; f < 3; f++) if (CASE("to_%s.%s", vn[v], f == 0 ? "new" : f == 1 ? "REPLACE" : "WRITE_THROUGH")) { WCHAR a[MAX_PATH], b[MAX_PATH], d[60]; HANDLE h; FILETIME t[3], u[3]; SYSTEMTIME s = { 2001, 2, 0, 3, 4, 5, 6, 789 }; int i; o_[0] = 0; pair(7000 + v * 10 + f, a, b, 0x20, 0); if (v == 0) { _snwprintf(d, 60, L"D:\\q28_%lu_%d.txt", GetCurrentProcessId(), f); wcscpy(b, d); if (GetDriveTypeW(L"D:\\") != DRIVE_FIXED) { SAY(" no volume D, type %u", GetDriveTypeW(L"D:\\")); put_row(); continue; } } if (f == 1) mk(b, "old", 0);
        for (i = 0; i < 3; i++) { SystemTimeToFileTime(&s, &t[i]); s.wYear++; } h = CreateFileW(a, FILE_WRITE_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); SetFileTime(h, &t[0], &t[1], &t[2]); CloseHandle(h); YES("MoveFileExW", MoveFileExW(a, b, MOVEFILE_COPY_ALLOWED | (f == 1 ? MOVEFILE_REPLACE_EXISTING : f == 2 ? MOVEFILE_WRITE_THROUGH : 0))); h = CreateFileW(b, FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); if (GetFileTime(h, &u[0], &u[1], &u[2])) for (i = 0; i < 3; i++) { LONGLONG x = *(LONGLONG *)&u[i] - *(LONGLONG *)&t[i]; SYSTEMTIME y; FileTimeToSystemTime(&u[i], &y); SAY(" %s=%s", i == 0 ? "creation" : i == 1 ? "access" : "write", !x ? "kept" : y.wYear > 2020 ? "now" : "other"); } CloseHandle(h); look(b); SAY(" source_there=%s", GetFileAttributesW(a) == ~0u ? "no" : "yes"); DeleteFileW(b); put_row(); }
}
static void grp_attr(int arg)
{
    static const DWORD sa[] = { 0x20, 2, 4, 6, 0x22, 0x80, 0x100, 0x2000, 0x2001, 0x102 }, ta[] = { 0x80, 2, 4, 6, 0x22, 0x24, 0x100, 0x2000, 0x102 }; int s, t; (void)arg; for (s = 0; s < 10; s++) for (t = 0; t < 9; t++) if (CASE("source_%lX.target_%lX", sa[s], ta[t])) { WCHAR a[MAX_PATH], b[MAX_PATH]; o_[0] = 0; pair(8000 + s * 10 + t, a, b, sa[s], ta[t]); YES("CopyFileW", CopyFileW(a, b, FALSE)); look(b); put_row(); }
}
static void grp_item(int arg)
{
    static const struct { DWORD f; const char *n; } fl[] = { { 0x614, "FOF_NO_UI" }, { 0x414, "NOCONFIRMATION_SILENT_NOERRORUI" } }; int i, s, t; static const DWORD sa[] = { 0x20, 0x80, 0x2001 }; IFileOperation *op; static const GUID cl = { 0x3AD05575, 0x8857, 0x4850, { 0x92, 0x77, 0x11, 0xB8, 0x5B, 0xDB, 0x8E, 0x09 } }, ii = { 0x947AAB5F, 0x0A5C, 0x4C13, { 0xB4, 0xD6, 0x4B, 0xF7, 0x83, 0x6F, 0xC9, 0xF8 } }, is = { 0x43826D1E, 0xE718, 0x42EE, { 0xBC, 0x55, 0xA1, 0xE2, 0x61, 0xC3, 0x7B, 0xFE } }; (void)arg; CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    for (i = 0; i < 2; i++) for (s = 0; s < 3; s++) for (t = 0; t < 7; t++) if (CASE("%s.source_%lX.target_%lX", fl[i].n, sa[s], t == 6 ? 0ul : (unsigned long)at_[t])) { WCHAR a[MAX_PATH], b[MAX_PATH], d[MAX_PATH]; IShellItem *x = NULL, *y = NULL; HRESULT h; BOOL ab = 9; BEGIN(6000); pair(9000 + i * 100 + s * 10 + t, a, b, sa[s], t == 6 ? 0 : at_[t]); wcscpy(d, b); *wcsrchr(d, L'\\') = 0; h = CoCreateInstance(&cl, NULL, CLSCTX_ALL, &ii, (void **)&op); if (h) { SAY(" make=%lX", (unsigned long)h); END_ROW(); continue; } IFileOperation_SetOperationFlags(op, fl[i].f); SHCreateItemFromParsingName(a, NULL, &is, (void **)&x); SHCreateItemFromParsingName(d, NULL, &is, (void **)&y); h = IFileOperation_CopyItem(op, x, y, NULL, NULL); SAY(" CopyItem=%lX", (unsigned long)h); h = IFileOperation_PerformOperations(op); IFileOperation_GetAnyOperationsAborted(op, &ab); SAY(" Perform=%lX aborted=%d", (unsigned long)h, ab); IFileOperation_Release(op); look(b); END_ROW(); }
}
static void grp_store(int arg)
{
    static const char ps[] = "Add-Type -AssemblyName System.Runtime.WindowsRuntime\r\n$null=[Windows.Storage.StorageFile,Windows.Storage,ContentType=WindowsRuntime]\r\n$m=[System.WindowsRuntimeSystemExtensions].GetMethods()|?{$_.Name -eq 'AsTask' -and $_.GetParameters().Count -eq 1 -and $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1'}|select -First 1\r\nfunction aw($o,$t){$k=$m.MakeGenericMethod($t).Invoke($null,@($o));$null=$k.Wait(5000);$k.Result}\r\n"
        "$r=$args[0]; $sf=[Windows.Storage.StorageFile]; $fo=[Windows.Storage.StorageFolder]\r\nforeach($s in 0x20,0x80,0x2001){foreach($t in 0,0x20,1,2,4,6,0x22,0x80){$a=\"$r\\st_$s`_$t\"; $b=\"$a`_d\"; $null=mkdir $a,$b; [IO.File]::WriteAllText(\"$a\\f.txt\",'new'); [IO.File]::SetAttributes(\"$a\\f.txt\",$s); if($t){[IO.File]::WriteAllText(\"$b\\f.txt\",'old'); [IO.File]::SetAttributes(\"$b\\f.txt\",$t)}\r\n$e='ok'; try{ $x=aw ($sf::GetFileFromPathAsync(\"$a\\f.txt\")) $sf; $y=aw ($fo::GetFolderFromPathAsync($b)) $fo; $null=aw ($x.CopyAsync($y,'f.txt',[Windows.Storage.NameCollisionOption]::ReplaceExisting)) $sf }catch{$z=$_.Exception; while($z.InnerException){$z=$z.InnerException}; $e='{0:X8}' -f $z.HResult}\r\n'{0:X}.{1:X} {2} attributes={3:X} contents={4}' -f $s,$t,$e,[int][IO.File]::GetAttributes(\"$b\\f.txt\"),[IO.File]::ReadAllText(\"$b\\f.txt\")}}\r\n";
    WCHAR f[MAX_PATH], c[900], o[MAX_PATH]; DWORD n; HANDLE h, p; char *b, *q, *e; (void)arg; if (!CASE("CopyAsync")) return; o_[0] = 0; path_in(f, L"store.ps1"); h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, ps, sizeof ps - 1, &n, NULL); CloseHandle(h); GetSystemDirectoryW(o, MAX_PATH - 60); wcscat(o, L"\\WindowsPowerShell\\v1.0\\powershell.exe"); _snwprintf(c, 900, L"-NoProfile -ExecutionPolicy Bypass -File \"%ls\" \"%.*ls\"", f, (int)wcslen(g_dir) - (g_dir[wcslen(g_dir) - 1] == L'\\'), g_dir); { WCHAR ou[MAX_PATH]; h = outfile(ou, 9999); } p = start(o, c, h); if (!p) { SAY(" start/%lu", GetLastError()); put_row(); return; }
    if (WaitForSingleObject(p, 25000)) TerminateProcess(p, 9); CloseHandle(p); b = slurp(h); put_row(); for (q = b; *q; q = e) { char l[300], *sp; e = strchr(q, '\n'); if (!e) e = q + strlen(q); snprintf(l, 300, "%.*s", (int)(e - q), q); while (*l && l[strlen(l) - 1] == '\r') l[strlen(l) - 1] = 0; if (*e) e++; sp = strchr(l, ' '); if (!l[0]) continue; if (sp && strchr(l, '.') && strchr(l, '.') < sp && sp - l < 12) { *sp = 0; { char t[60]; snprintf(t, 60, "CopyAsync.source_%s", l); INFO(t, "%s", sp + 1); } } else INFO("CopyAsync.line", "%s", l); } free(b);
}
static const Group groups[] = { { "xcopy", grp_xcopy, 0, 0, 60000 } };
static void *const unused_[] = { (void *)grp_attr, (void *)grp_move, (void *)grp_item, (void *)grp_store };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)drop; (void)run_lines; (void)restart_rows; (void)beside; (void)one; (void)unused_; return frame_main(argc, argv, groups, 5, "q1440copy28"); }
