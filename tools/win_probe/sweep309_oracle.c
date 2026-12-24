/*
 * sweep309_oracle.c - suite "q1440files": questions 348 and 349.
 *   undo    SHR-1: two handles and FileDispositionInfo(Ex): who takes a deletion back
 *   turn    IW-5: a range that is unlocked and locked again at once while another waits in LockFileEx (a thread, a process)
 *   dangling KL-38: CreateFileW through a link whose folder is not there, with a backslash at the end and a list for auditing
 *   stage   KTM-9: MoveFileTransacted of a file that an open handle is to delete
 *   pipe    PIPE-CPI-1: which rights a pipe client asks for;  space SD-211: the last error of CreatePrivateNamespaceW
 *   verinst IV-3: VerInstallFileW over a read-only file, one in use, a loaded DLL
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "version.lib")
#endif
static const char *yes(BOOL b) { static char t[4][20]; static int n; char *o = t[n++ & 3]; if (b) return "yes"; sprintf(o, "no/%lu", GetLastError()); return o; }
static int there(const WCHAR *p) { return GetFileAttributesW(p) != INVALID_FILE_ATTRIBUTES; }
/* ==== undo ==== */
static BOOL disp(HANDLE h, int how) { DWORD f = how == 1 ? 1 : how == 2 ? 3 : 0; BOOL old = how == 3; if (how == 3 || how == 4) return SetFileInformationByHandle(h, FileDispositionInfo, &old, 1); return SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, &f, 4); }
static void grp_undo(int arg)
{
    static const char *const a[] = { "FileDispositionInfo_TRUE", "Ex_DELETE", "Ex_DELETE_POSIX", "FLAG_DELETE_ON_CLOSE" }, *const b[] = { "nothing", "second_FileDispositionInfo_FALSE", "second_Ex_0", "first_FileDispositionInfo_FALSE", "first_Ex_0", "second_Ex_DELETE_then_FALSE" }, *const o[] = { "first_closes_first", "second_closes_first" }; static const int am[] = { 3, 1, 2, 0 }; int i, k, c, no = 0; (void)arg;
    for (i = 0; i < 4; i++) for (k = 0; k < 6; k++) for (c = 0; c < 2; c++) if (CASE("%s.then_%s.%s", a[i], b[k], o[c])) {
        WCHAR p[MAX_PATH], n[30]; HANDLE x, y, z; BY_HANDLE_FILE_INFORMATION fi; struct { LARGE_INTEGER al, eof; DWORD links; BOOLEAN del, dir; } si; o_[0] = 0; _snwprintf(n, 30, L"u%d%d%d_%d", i, k, c, no++); path_in(p, n); x = CreateFileW(p, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, CREATE_ALWAYS, i == 3 ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL); y = CreateFileW(p, GENERIC_READ | DELETE, 7, NULL, OPEN_EXISTING, 0, NULL);
        if (i < 3) SAY("delete=%s", yes(disp(x, am[i]))); if (k == 1) SAY(" second FALSE=%s", yes(disp(y, 4))); if (k == 2) SAY(" second Ex 0=%s", yes(disp(y, 0))); if (k == 3) SAY(" first FALSE=%s", yes(disp(x, 4))); if (k == 4) SAY(" first Ex 0=%s", yes(disp(x, 0))); if (k == 5) { SAY(" second DELETE=%s", yes(disp(y, 1))); SAY(" FALSE=%s", yes(disp(y, 4))); }
        memset(&si, 9, sizeof si); GetFileInformationByHandleEx(y, FileStandardInfo, &si, sizeof si); GetFileInformationByHandle(y, &fi); SAY("; DeletePending=%d links=%lu", si.del, si.links); z = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); SAY(" a new open=%s", yes(z != INVALID_HANDLE_VALUE)); if (z != INVALID_HANDLE_VALUE) CloseHandle(z);
        CloseHandle(c ? y : x); SAY("; after one closes: there=%d", there(p)); CloseHandle(c ? x : y); SAY(" after both: there=%d", there(p)); put_row(); DeleteFileW(p); }
}
/* ==== turn ==== */
static WCHAR t_p[MAX_PATH]; static volatile LONG *t_got; static HANDLE t_go;
static DWORD WINAPI t_wait(void *x) { HANDLE h = CreateFileW(t_p, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_EXISTING, 0, NULL); OVERLAPPED o; (void)x; memset(&o, 0, sizeof o); InterlockedExchange(&t_got[1], 1); if (LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &o)) InterlockedExchange(&t_got[0], 1); Sleep(30); UnlockFileEx(h, 0, 1, 0, &o); CloseHandle(h); return 0; }
static void grp_turn(int arg)
{
    static const char *const w[] = { "a_thread", "another_process", "two_threads_and_a_shared_one" }, *const l[] = { "LockFile_in_a_loop", "LockFileEx_that_waits", "LockFile_shared_by_LockFileEx" }; int i, k, r; HANDLE m; (void)arg; m = CreateFileMappingW(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 64, L"q1440turn"); t_got = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 64); path_in(t_p, L"turn");
    for (i = 0; i < 2; i++) for (k = 0; k < 2; k++) if (CASE("waiter_%s.%s", w[i], l[k])) { HANDLE h, t = NULL; int n[5], refused[5]; o_[0] = 0; (void)t_go;
        h = CreateFileW(t_p, GENERIC_READ | GENERIC_WRITE, 7, NULL, OPEN_ALWAYS, 0, NULL); for (r = 0; r < 5; r++) { OVERLAPPED o; DWORD t0; PROCESS_INFORMATION pi; memset(&pi, 0, sizeof pi); memset(&o, 0, sizeof o); t_got[0] = t_got[1] = 0; n[r] = refused[r] = 0; LockFile(h, 0, 0, 1, 0);
            if (i) { STARTUPINFOW si; WCHAR me[MAX_PATH], c[3 * MAX_PATH]; memset(&si, 0, sizeof si); si.cb = sizeof si; GetModuleFileNameW(NULL, me, MAX_PATH); _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" waits \"%ls\"", me, t_p); CreateProcessW(NULL, c, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi); t = pi.hProcess; } else t = CreateThread(NULL, 0, t_wait, NULL, 0, NULL);
            for (t0 = GetTickCount(); !t_got[1] && GetTickCount() - t0 < 5000; ) Sleep(1); Sleep(50); while (n[r] < 200) { UnlockFile(h, 0, 0, 1, 0); if (k == 0) { while (!LockFile(h, 0, 0, 1, 0)) { if (t_got[0]) break; refused[r]++; if (refused[r] > 100000) break; } } else LockFileEx(h, LOCKFILE_EXCLUSIVE_LOCK, 0, 1, 0, &o); if (t_got[0]) break; n[r]++; } UnlockFile(h, 0, 0, 1, 0); WaitForSingleObject(t, 3000); CloseHandle(t); if (i) CloseHandle(pi.hThread); }
        SAY("the owner got it again before the waiter (5 rounds):"); for (r = 0; r < 5; r++) SAY(" %s", n[r] == 0 ? "0" : n[r] < 200 ? "some times" : "200 times and more"); CloseHandle(h); put_row(); }
}
/* ==== dangling ==== */
static void grp_dangling(int arg)
{
    static const struct { const char *n; DWORD d; } dp[] = { { "CREATE_NEW", CREATE_NEW }, { "OPEN_ALWAYS", OPEN_ALWAYS }, { "CREATE_ALWAYS", CREATE_ALWAYS }, { "OPEN_EXISTING", OPEN_EXISTING } }; static const char *const tn[] = { "dangling_folder_link", "dangling_file_link", "free_name", "folder", "file" }, *const sn[] = { "no_descriptor", "SACL_without_the_privilege", "descriptor_revision_2" }; int t, d, s, b, f; WCHAR p[MAX_PATH], q[MAX_PATH], r[MAX_PATH]; (void)arg; path_in(q, L"gone");
    for (t = 0; t < 5; t++) for (d = 0; d < 4; d++) for (s = 0; s < 3; s++) if (CASE("%s.%s.%s", tn[t], dp[d].n, sn[s])) { static BYTE rev2[64] = { 2 }; o_[0] = 0; for (b = 0; b < 2; b++) for (f = 0; f < 2; f++) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; HANDLE h; DWORD e; path_in(p, L"dl"); RemoveDirectoryW(p); DeleteFileW(p); if (t < 2) CreateSymbolicLinkW(p, q, t == 0); if (t == 3) CreateDirectoryW(p, NULL); if (t == 4) CloseHandle(CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL)); if (s == 1) sa.lpSecurityDescriptor = sd_of_text("O:BAG:BAD:(A;;FA;;;WD)S:(AU;SA;FA;;;WD)"); if (s == 2) sa.lpSecurityDescriptor = rev2; _snwprintf(r, MAX_PATH, L"%ls%ls", p, b ? L"\\" : L""); SetLastError(0); h = CreateFileW(r, GENERIC_READ, 7, s ? &sa : NULL, dp[d].d, f ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL); e = GetLastError(); SAY(" %s%s=%s/%lu", b ? "backslash" : "plain", f ? "+BACKUP_SEMANTICS" : "", h == INVALID_HANDLE_VALUE ? "no" : "yes", e); if (h != INVALID_HANDLE_VALUE) CloseHandle(h); if (t < 2 && there(q)) { SAY("(target made)"); DeleteFileW(q); RemoveDirectoryW(q); } } put_row(); RemoveDirectoryW(p); DeleteFileW(p); }
}
/* ==== stage ==== */
static void grp_stage(int arg)
{
    static const char *const hn[] = { "nothing_open", "handle_FLAG_DELETE_ON_CLOSE", "handle_FileDispositionInfo", "handle_Ex_POSIX" }, *const cn[] = { "closed_before_the_commit", "closed_after_the_commit", "rolled_back" }, *const mk[] = { "file_made_in_the_transaction", "file_there_before" }; int i, c, m; HMODULE kt = LoadLibraryW(L"ktmw32.dll"); PF(HANDLE, (WINAPI *ct))(void *, void *, DWORD, DWORD, DWORD, DWORD, WCHAR *) = GET(kt, "CreateTransaction"); PF(BOOL, (WINAPI *cm))(HANDLE) = GET(kt, "CommitTransaction"); PF(BOOL, (WINAPI *rb))(HANDLE) = GET(kt, "RollbackTransaction"); PF(HANDLE, (WINAPI *cf))(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *) = GET(g_k32, "CreateFileTransactedW"); PF(BOOL, (WINAPI *mv))(const WCHAR *, const WCHAR *, void *, void *, DWORD, HANDLE) = GET(g_k32, "MoveFileTransactedW"); PF(BOOL, (WINAPI *at))(const WCHAR *, int, void *, HANDLE) = GET(g_k32, "GetFileAttributesTransactedW"); (void)arg;
    for (m = 0; m < 2; m++) for (i = 0; i < 4; i++) for (c = 0; c < 3; c++) if (CASE("%s.%s.%s", mk[m], hn[i], cn[c])) {
        WCHAR a[MAX_PATH], b[MAX_PATH]; HANDLE t, h; WIN32_FILE_ATTRIBUTE_DATA d; o_[0] = 0; path_in(a, L"sa"); path_in(b, L"sb"); DeleteFileW(a); DeleteFileW(b); if (m) CloseHandle(CreateFileW(a, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL)); t = ct(NULL, NULL, 0, 0, 0, 0, NULL); if (t == INVALID_HANDLE_VALUE) { SAY("no transaction %lu", GetLastError()); put_row(); continue; }
        h = cf(a, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, OPEN_ALWAYS, i == 1 ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL, t, NULL, NULL); SAY("open=%s", yes(h != INVALID_HANDLE_VALUE)); if (i == 0) { CloseHandle(h); h = NULL; } if (i == 2) SAY(" dispose=%s", yes(disp(h, 3))); if (i == 3) SAY(" dispose=%s", yes(disp(h, 2)));
        SAY(" move=%s", yes(mv(a, b, NULL, NULL, 0, t))); SAY(" inside: a=%d", at(a, 0, &d, t)); SAY(" b=%d", at(b, 0, &d, t)); if (h && c != 1) { CloseHandle(h); h = NULL; SAY(" after the close: a=%d", at(a, 0, &d, t)); SAY(" b=%d", at(b, 0, &d, t)); } if (c == 2) SAY(" rollback=%s", yes(rb(t))); else SAY(" commit=%s", yes(cm(t))); SAY(" outside: a=%d b=%d", there(a), there(b)); if (h) { CloseHandle(h); SAY(" after the close: a=%d b=%d", there(a), there(b)); } CloseHandle(t); put_row(); DeleteFileW(a); DeleteFileW(b); }
}
/* ==== pipe, space ==== */
static void grp_pipe(int arg)
{
    static const struct { const char *n, *d; } sd[] = { { "12019b", "D:P(A;;0x12019b;;;WD)" }, { "12019f", "D:P(A;;0x12019f;;;WD)" }, { "read_120089", "D:P(A;;0x120089;;;WD)" }, { "100002", "D:P(A;;0x100002;;;WD)" }, { "0", "D:P" }, { "120196_without_READ_ATTRIBUTES", "D:P(A;;0x120116;;;WD)" } }; static const struct { const char *n; DWORD a; } ac[] = { { "GENERIC_READ", GENERIC_READ }, { "GENERIC_WRITE", GENERIC_WRITE }, { "GENERIC_READ|WRITE", GENERIC_READ | GENERIC_WRITE }, { "FILE_WRITE_DATA", 2 }, { "FILE_READ_DATA", 1 }, { "FILE_GENERIC_WRITE", FILE_GENERIC_WRITE }, { "4", 4 }, { "FILE_WRITE_ATTRIBUTES", 0x100 }, { "MAXIMUM_ALLOWED", MAXIMUM_ALLOWED }, { "0", 0 }, { "READ_CONTROL", READ_CONTROL } }; int i, a, w; WCHAR n[64]; (void)arg;
    for (i = 0; i < 6; i++) for (w = 0; w < 2; w++) if (CASE("descriptor_%s.%s", sd[i].n, w ? "NtOpenFile" : "CreateFileW")) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; HANDLE s, h, s2; o_[0] = 0; sa.lpSecurityDescriptor = sd_of_text(sd[i].d); _snwprintf(n, 64, L"\\\\.\\pipe\\q1440c%lu", GetCurrentProcessId());
        for (a = 0; a < 11; a++) { s = CreateNamedPipeW(n, PIPE_ACCESS_DUPLEX, 0, 3, 100, 100, 0, &sa); SetLastError(0); if (w) { OAttr oa; UStr u; Iosb io; WCHAR q[80]; LONG st; _snwprintf(q, 80, L"\\??\\pipe\\q1440c%lu", GetCurrentProcessId()); h = NULL; st = NT(LONG, "NtOpenFile", HANDLE *, DWORD, OAttr *, Iosb *, ULONG, ULONG)(&h, ac[a].a & 0xF2000000 ? ac[a].a | SYNCHRONIZE : ac[a].a, oattr(&oa, &u, q, NULL, 0x40, NULL), &io, 7, 0); if (st < 0) SAY(" %s=%08lX", ac[a].n, (unsigned long)st); } else { h = CreateFileW(n, ac[a].a, 0, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SAY(" %s=no/%lu", ac[a].n, GetLastError()); h = NULL; } } if (h) { SAY(" %s=%lX", ac[a].n, granted(h)); CloseHandle(h); } if (a == 10) { s2 = CreateNamedPipeW(n, PIPE_ACCESS_DUPLEX, 0, 3, 100, 100, 0, &sa); SAY(" next instance=%s", yes(s2 != INVALID_HANDLE_VALUE)); if (s2 != INVALID_HANDLE_VALUE) CloseHandle(s2); } CloseHandle(s); } put_row(); }
}
static void grp_space(int arg)
{
    int k; (void)arg; for (k = 0; k < 5; k++) if (CASE("CreatePrivateNamespaceW.%s", k == 0 ? "no_attributes" : k == 1 ? "attributes_without_descriptor" : k == 2 ? "attributes_with_descriptor" : k == 3 ? "a_second_time" : "OpenPrivateNamespaceW")) { HANDLE b = CreateBoundaryDescriptorW(L"q1440b", 0), s, s2 = NULL; PSID w = NULL; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, FALSE }; ConvertStringSidToSidW(L"S-1-1-0", &w); AddSIDToBoundaryDescriptor(&b, w); if (k == 2) sa.lpSecurityDescriptor = sd_of_text("D:(A;;GA;;;WD)"); if (k >= 3) s2 = CreatePrivateNamespaceW(NULL, b, L"q1440ns"); PCALL(k == 4 ? OpenPrivateNamespaceW(b, L"q1440ns") : CreatePrivateNamespaceW(k == 1 || k == 2 ? &sa : NULL, b, L"q1440ns")); s = (HANDLE)(ULONG_PTR)g_ret; g_ret = g_ret != 0; ROW(NULL); if (s) ClosePrivateNamespace(s, k == 4 ? 0 : PRIVATE_NAMESPACE_FLAG_DESTROY); if (s2) ClosePrivateNamespace(s2, PRIVATE_NAMESPACE_FLAG_DESTROY); DeleteBoundaryDescriptor(b); }
}
/* ==== verinst ==== */
static void grp_verinst(int arg)
{
    static const char *const tn[] = { "nothing_there", "same_file", "read_only", "hidden_and_system", "open_without_sharing", "open_shared_for_reading", "loaded_as_a_DLL", "loaded_as_a_DLL_and_read_only", "folder_of_that_name", "folder_missing" }, *const fl[] = { "0", "FORCEINSTALL", "FORCEINSTALL+DONTDELETEOLD" }; int t, f; WCHAR sys[MAX_PATH], s[MAX_PATH], d[MAX_PATH], p[MAX_PATH]; (void)arg; GetSystemDirectoryW(sys, MAX_PATH); path_in(s, L"vs"); path_in(d, L"vd"); CreateDirectoryW(s, NULL); { WCHAR a[MAX_PATH], b[MAX_PATH]; _snwprintf(a, MAX_PATH, L"%ls\\winver.exe", sys); _snwprintf(b, MAX_PATH, L"%ls\\q.dll", s); CopyFileW(a, b, FALSE); }
    for (t = 0; t < 10; t++) for (f = 0; f < 3; f++) if (CASE("target_%s.flags_%s", tn[t], fl[f])) {
        WCHAR a[MAX_PATH], tmp[MAX_PATH] = L""; UINT tl = MAX_PATH; HANDLE h = NULL; HMODULE m = NULL; DWORD r; WIN32_FIND_DATAW fd; HANDLE ff; o_[0] = 0; rmtree(d); if (t != 9) CreateDirectoryW(d, NULL); _snwprintf(p, MAX_PATH, L"%ls\\q.dll", d); _snwprintf(a, MAX_PATH, L"%ls\\%ls", sys, t == 1 ? L"winver.exe" : L"version.dll");
        if (t > 0 && t < 8) CopyFileW(a, p, FALSE); if (t == 2 || t == 7) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY); if (t == 3) SetFileAttributesW(p, 6); if (t == 4) h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); if (t == 5) h = CreateFileW(p, GENERIC_READ, 1, NULL, OPEN_EXISTING, 0, NULL); if (t == 6 || t == 7) m = LoadLibraryW(p); if (t == 8) CreateDirectoryW(p, NULL);
        r = VerInstallFileW(f == 0 ? 0 : f == 1 ? VIFF_FORCEINSTALL : VIFF_FORCEINSTALL | VIFF_DONTDELETEOLD, L"q.dll", L"q.dll", s, d, d, tmp, &tl); SAY("result=%lX szTmpFile=%s len=%u loaded=%d", r, tmp[0] ? "set" : "empty", tl == MAX_PATH ? 0 : tl, m != NULL); { DWORD hh, n = GetFileVersionInfoSizeW(p, &hh); BYTE *v = calloc(1, n + 1); WCHAR *x = NULL; UINT xl = 0; if (n && GetFileVersionInfoW(p, 0, n, v)) VerQueryValueW(v, L"\\StringFileInfo\\040904B0\\OriginalFilename", (void **)&x, &xl); SAY(" now there: %ls", x && xl ? x : L"-"); free(v); } SAY("; files:"); _snwprintf(a, MAX_PATH, L"%ls\\*", d); ff = FindFirstFileW(a, &fd); if (ff != INVALID_HANDLE_VALUE) { do if (fd.cFileName[0] != '.') SAY(" %ls(%lX)", !_wcsicmp(fd.cFileName, L"q.dll") ? fd.cFileName : tmp[0] && !_wcsicmp(fd.cFileName, tmp) ? L"<szTmpFile>" : L"<another>", fd.dwFileAttributes); while (FindNextFileW(ff, &fd)); FindClose(ff); }
        if (h) CloseHandle(h); if (m) FreeLibrary(m); put_row(); }
    rmtree(d); rmtree(s);
}
static const Group groups[] = { { "undo", grp_undo, 0, 0, 8000 }, { "turn", grp_turn, 0, 0, 20000 }, { "dangling", grp_dangling, 0, 0, 8000 }, { "stage", grp_stage, 0, 0, 10000 }, { "pipe", grp_pipe, 0, 0, 5000 }, { "space", grp_space, 0, 0, 5000 }, { "verinst", grp_verinst, 0, 0, 12000 } };
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "waits")) { HANDLE m = OpenFileMappingW(FILE_MAP_WRITE, FALSE, L"q1440turn"); t_got = MapViewOfFile(m, FILE_MAP_WRITE, 0, 0, 64); MultiByteToWideChar(CP_ACP, 0, argv[2], -1, t_p, MAX_PATH); return (int)t_wait(NULL); }
    (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440files");
}
static void sv_work(int mode) { (void)mode; }
