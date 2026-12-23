/*
 * sweep208_oracle.c - suite "q1440files3": questions 228 and 231, and what scans/hunt7-duplicates.md asks about files.
 *   links    a directory link or a junction whose target is missing or a file, a file link that leads to such a directory link:
 *            NtCreateFile with every disposition, CreateFileW, CopyFileW
 *   txdel    a file opened transacted that its handle marks for deletion or renames, seen from outside before and after the end
 *   disp     FileDispositionInfoEx with ON_CLOSE on handles opened with and without DELETE_ON_CLOSE
 *   paths    names with a backslash or a point at the end, by function
 *   attr     CREATE_ALWAYS on a hidden or system file and with those attributes
 *   nul      a new name NUL in a directory
 *   start    ShellExecuteExW of a full path without its extension and of a .scr file
 *   verinst  VerInstallFileW onto a file that is held, read-only or loaded
 * Frame and output: see q1440.h.
 */
#include "q1440.h"
#include <winver.h>
#include <shellapi.h>
#include <io.h>
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")
#endif
static void put_text(const WCHAR *p, const char *text) { DWORD n; HANDLE h; SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL); h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) { WriteFile(h, text, (DWORD)strlen(text), &n, NULL); CloseHandle(h); } }
/* what is at this name, without following a link: file(size), directory, link, missing */
static const char *what(const WCHAR *p)
{
    static char t[8][40]; static int k; char *s = t[k++ & 7]; WIN32_FILE_ATTRIBUTE_DATA d; DWORD e = GetLastError();
    if (!GetFileAttributesExW(p, GetFileExInfoStandard, &d)) { DWORD x = GetLastError(); if (x == 2 || x == 3) strcpy(s, "missing"); else sprintf(s, "error_%lu", x); }
    else sprintf(s, d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT ? "link" : d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY ? "directory" : "file(%lu)", d.nFileSizeLow);
    SetLastError(e); return s;
}
static BOOL junction(const WCHAR *at, const WCHAR *to)
{
    BYTE b[2048]; DWORD n; USHORT *s = (USHORT *)b; WCHAR w[MAX_PATH]; size_t l, m; BOOL ok; HANDLE h; CreateDirectoryW(at, NULL); h = CreateFileW(at, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    _snwprintf(w, MAX_PATH, L"\\??\\%ls", to); l = 2 * wcslen(w); m = 2 * wcslen(to); memset(b, 0, sizeof b); *(DWORD *)b = IO_REPARSE_TAG_MOUNT_POINT; s[2] = (USHORT)(8 + l + 2 + m + 2); s[4] = 0; s[5] = (USHORT)l; s[6] = (USHORT)(l + 2); s[7] = (USHORT)m; memcpy(b + 16, w, l); memcpy(b + 16 + l + 2, to, m);
    ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, (DWORD)(8 + s[2]), NULL, 0, &n, NULL); CloseHandle(h); return ok;
}

/* ==== 228 ==== */
static PF(NTS, (WINAPI *nt_create))(HANDLE *, ACCESS_MASK, OAttr *, Iosb *, LARGE_INTEGER *, ULONG, ULONG, ULONG, ULONG, void *, ULONG);
static void grp_links(int arg)
{
    static const char *const ln[] = { "directory_link_to_nothing", "directory_link_to_a_file", "directory_link_to_a_directory", "junction_to_nothing", "junction_to_a_file", "file_link_to_a_directory_link_to_a_file", "file_link_to_a_directory_link_to_nothing", "file_link_to_a_directory" };
    static const char *const dn[] = { "SUPERSEDE", "OPEN", "CREATE", "OPEN_IF", "OVERWRITE", "OVERWRITE_IF" }, *const on[] = { "no_option", "DIRECTORY_FILE", "NON_DIRECTORY_FILE" }, *const wn[] = { "CREATE_NEW", "CREATE_ALWAYS", "OPEN_EXISTING", "OPEN_ALWAYS", "TRUNCATE_EXISTING" };
    static const ULONG op[] = { 0x20, 0x21, 0x60 }; int l, i, o, bs; WCHAR lk[MAX_PATH], mid[MAX_PATH], to[MAX_PATH], sr[MAX_PATH], q[MAX_PATH + 8], sub[20]; (void)arg; nt_create = GET(g_nt, "NtCreateFile");
    for (l = 0; l < 8; l++) for (i = 0; i < 6 * 3 * 2 + 5 * 2 + 3; i++) {
        HANDLE h = NULL; const char *name; int made, dir = l == 2 || l == 7; char before[40];
        if (i < 36) { o = i / 6 % 3; bs = i / 18; if (!CASE("NtCreateFile.%s%s.%s.%s", ln[l], bs ? ".with_a_backslash" : "", on[o], dn[i % 6])) continue; }
        else if (i < 46) { if (!CASE("CreateFileW.%s.%s%s", ln[l], wn[(i - 36) % 5], i >= 41 ? ".BACKUP_SEMANTICS" : "")) continue; o = bs = 0; }
        else { name = i == 46 ? "CopyFileW" : i == 47 ? "MoveFileExW.REPLACE_EXISTING" : "DeleteFileW"; if (!CASE("%s.%s", name, ln[l])) continue; o = bs = 0; }
        _snwprintf(sub, 20, L"k%d_%d", l, i); path_in(q, sub); CreateDirectoryW(q, NULL); _snwprintf(lk, MAX_PATH, L"%ls\\link", q); _snwprintf(mid, MAX_PATH, L"%ls\\mid", q); _snwprintf(to, MAX_PATH, L"%ls\\target", q); _snwprintf(sr, MAX_PATH, L"%ls\\source", q);
        if (l == 1 || l == 4 || l == 5) put_text(to, "hello");
        if (dir) CreateDirectoryW(to, NULL);
        made = l < 3 ? CreateSymbolicLinkW(lk, to, 3) : l < 5 ? junction(lk, to) : l == 7 ? CreateSymbolicLinkW(lk, to, 2) : CreateSymbolicLinkW(mid, to, 3) && CreateSymbolicLinkW(lk, mid, 2);
        strcpy(before, what(to)); if (!made || strcmp(what(lk), "link")) { SKIPROW("no_link"); continue; }
        if (i < 36) {
            UStr u; OAttr oa; Iosb io; memset(&io, 0x55, sizeof io); _snwprintf(q, MAX_PATH + 8, L"\\??\\%ls%ls", lk, bs ? L"\\" : L""); u.Buffer = q; u.Length = u.MaximumLength = (USHORT)(2 * wcslen(q)); memset(&oa, 0, sizeof oa); oa.Length = sizeof oa; oa.ObjectName = &u; oa.Attributes = 0x40;
            CALL(nt_create(&h, FILE_READ_ATTRIBUTES | FILE_WRITE_ATTRIBUTES | SYNCHRONIZE, &oa, &io, NULL, FILE_ATTRIBUTE_NORMAL, 7, (ULONG)(i % 6), op[o], NULL, 0)); if (h) CloseHandle(h);
            ROWST("Information=%s target=%s->%s link=%s", (LONG)g_ret < 0 ? "-" : io.Information == 0 ? "SUPERSEDED" : io.Information == 1 ? "OPENED" : io.Information == 2 ? "CREATED" : io.Information == 3 ? "OVERWRITTEN" : "other", before, what(to), what(lk));
        } else if (i < 46) { CALL((h = CreateFileW(lk, GENERIC_READ | GENERIC_WRITE, 7, NULL, (DWORD)((i - 36) % 5 + 1), i >= 41 ? FILE_FLAG_BACKUP_SEMANTICS : 0, NULL)) != INVALID_HANDLE_VALUE); { LONGLONG r = g_ret; DWORD e = g_err, x = g_exc; if (r) CloseHandle(h); g_ret = r; g_err = e; g_exc = x; } ROW("target=%s->%s link=%s", before, what(to), what(lk)); }
        else { put_text(sr, "new text"); if (i == 46) CALL(CopyFileW(sr, lk, FALSE)); else if (i == 47) CALL(MoveFileExW(sr, lk, MOVEFILE_REPLACE_EXISTING)); else CALL(DeleteFileW(lk)); ROW("target=%s->%s link=%s source=%s", before, what(to), what(lk), what(sr)); }
        DeleteFileW(sr); RemoveDirectoryW(lk); DeleteFileW(lk); RemoveDirectoryW(mid); DeleteFileW(mid); RemoveDirectoryW(to); DeleteFileW(to); path_in(q, sub); RemoveDirectoryW(q);
    }
}

/* ==== 231 ==== */
static DWORD WINAPI look(void *p) { WCHAR **w = p; sprintf((char *)w[2], "%s", what(w[0])); if (w[1]) sprintf((char *)w[2] + strlen((char *)w[2]), ",new_name=%s", what(w[1])); return 0; }
static void grp_txdel(int arg)
{
    static const char *const on[] = { "nothing", "FileDispositionInfo", "FileDispositionInfo_TRUE_then_FALSE", "FileDispositionInfoEx.DELETE", "FileDispositionInfoEx.DELETE_POSIX", "NtSetInformationFile_13", "FILE_FLAG_DELETE_ON_CLOSE", "FileRenameInfo", "DeleteFileTransactedW", "DeleteFileW_outside" }, *const en[] = { "CommitTransaction", "RollbackTransaction", "CommitTransaction_with_the_handle_open", "RollbackTransaction_with_the_handle_open" };
    HMODULE k = LoadLibraryW(L"ktmw32.dll"); PF(HANDLE, (WINAPI *ct))(void *, GUID *, DWORD, DWORD, DWORD, DWORD, WCHAR *) = GET(k, "CreateTransaction"); PF(BOOL, (WINAPI *cm))(HANDLE) = GET(k, "CommitTransaction"); PF(BOOL, (WINAPI *rb))(HANDLE) = GET(k, "RollbackTransaction");
    PF(HANDLE, (WINAPI *cf))(LPCWSTR, DWORD, DWORD, void *, DWORD, DWORD, HANDLE, HANDLE, USHORT *, void *) = GET(g_k32, "CreateFileTransactedW"); PF(BOOL, (WINAPI *df))(LPCWSTR, HANDLE) = GET(g_k32, "DeleteFileTransactedW"); PF(BOOL, (WINAPI *ga))(LPCWSTR, int, void *, HANDLE) = GET(g_k32, "GetFileAttributesTransactedW"); PF(NTS, (WINAPI *si))(HANDLE, Iosb *, void *, ULONG, ULONG) = GET(g_nt, "NtSetInformationFile"); int o, e, fresh; (void)arg;
    if (!ct || !cm || !rb || !cf || !df || !ga) { INFO("exports", "missing"); return; }
    for (fresh = 0; fresh < 2; fresh++) for (o = 0; o < 10; o++) for (e = 0; e < 4; e++) if (CASE("%s.%s.%s", fresh ? "a_file_created_in_the_transaction" : "a_file_that_was_there", on[o], en[e])) {
        WCHAR f[MAX_PATH], n[MAX_PATH]; char t[1200] = "", out[120]; WCHAR *w[3]; HANDLE tx, h; BOOL r = TRUE; DWORD er = 0; WIN32_FILE_ATTRIBUTE_DATA ad; int open = e > 1; LONGLONG end; DWORD eend, xend;
#define SAY(...) sprintf(t + strlen(t), __VA_ARGS__)
#define LOOK(when) do { look(w); SAY(" %s:outside=%s,", when, out); if (tx) { BOOL a_ = ga(f, 0, &ad, tx); DWORD x_ = GetLastError(); if (a_) SAY("inside=file(%lu)", ad.nFileSizeLow); else SAY("inside=error_%lu", x_); } } while (0)
        path_in(f, L"txfile"); path_in(n, L"txnew"); SetFileAttributesW(f, 128); DeleteFileW(f); DeleteFileW(n); if (!fresh) put_text(f, "hello"); w[0] = f; w[1] = o == 7 ? n : NULL; w[2] = (WCHAR *)out;
        tx = ct(NULL, NULL, 0, 0, 0, 0, NULL); if (tx == INVALID_HANDLE_VALUE) { SKIPROW("no_transaction"); continue; }
        h = cf(f, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, fresh ? CREATE_NEW : OPEN_EXISTING, o == 6 ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL, tx, NULL, NULL);
        if (h == INVALID_HANDLE_VALUE) { CALL(0); g_err = GetLastError(); ROW("NOT_REACHED: the file did not open"); CloseHandle(tx); continue; }
        if (fresh) { DWORD k2; WriteFile(h, "hello", 5, &k2, NULL); }
        SetLastError(SEED);
        if (o == 1 || o == 2) { FILE_DISPOSITION_INFO d; d.DeleteFile = TRUE; r = SetFileInformationByHandle(h, FileDispositionInfo, &d, sizeof d); if (o == 2) { d.DeleteFile = FALSE; r = r && SetFileInformationByHandle(h, FileDispositionInfo, &d, sizeof d); } }
        else if (o == 3 || o == 4) { DWORD fl = o == 3 ? 1 : 3; r = SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, &fl, sizeof fl); }
        else if (o == 5) { Iosb io; BYTE d = 1; NTS s = si(h, &io, &d, 1, 13); r = s >= 0; SAY(" status=%08lX", (unsigned long)s); }
        else if (o == 7) { ULONGLONG b[80]; FILE_RENAME_INFO *ri = (FILE_RENAME_INFO *)b; memset(b, 0, sizeof b); ri->ReplaceIfExists = TRUE; ri->FileNameLength = (DWORD)(2 * wcslen(n)); wcscpy(ri->FileName, n); r = SetFileInformationByHandle(h, FileRenameInfo, b, sizeof b); }
        else if (o == 8) r = df(f, tx); else if (o == 9) r = DeleteFileW(f);
        er = GetLastError(); SAY(" call=%d", r); if (!r) SAY("(%lu)", er);
        LOOK("then"); if (!open) { SAY(" CloseHandle=%d", CloseHandle(h)); LOOK("closed"); }
        CALL(e & 1 ? rb(tx) : cm(tx)); end = g_ret; eend = g_err; xend = g_exc; LOOK("ended"); if (open) { SAY(" CloseHandle=%d", CloseHandle(h)); LOOK("closed"); } CloseHandle(tx);
        g_ret = end; g_err = eend; g_exc = xend; ROW("%s", t[0] ? t + 1 : t);
    }
}

/* ==== 231, without a transaction ==== */
static void grp_disp(int arg)
{
    static const struct { const char *n; DWORD f; } c[] = { { "9_DELETE_ON_CLOSE", 9 }, { "8_ON_CLOSE", 8 }, { "1_DELETE", 1 }, { "0", 0 }, { "3_DELETE_POSIX", 3 } }; static const char *const an[] = { "nothing_after", "then_FileDispositionInfo_FALSE", "then_FileDispositionInfoEx_0" }; PF(NTS, (WINAPI *si))(HANDLE, Iosb *, void *, ULONG, ULONG) = GET(g_nt, "NtSetInformationFile"); int w, o, i, a; (void)arg;
    for (w = 0; w < 2; w++) for (o = 0; o < 2; o++) for (i = 0; i < 5; i++) for (a = 0; a < 3; a++) if (CASE("%s.%s.flags_%s.%s", w ? "NtSetInformationFile_64" : "FileDispositionInfoEx", o ? "opened_DELETE_ON_CLOSE" : "opened_without", c[i].n, an[a])) {
        WCHAR f[MAX_PATH]; HANDLE h; Iosb io; DWORD fl = c[i].f; LONGLONG r; DWORD e, x; char t[200] = ""; path_in(f, L"disp"); put_text(f, "hello");
        h = CreateFileW(f, GENERIC_READ | GENERIC_WRITE | DELETE, 7, NULL, OPEN_EXISTING, o ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_file"); continue; }
        if (w) { CALL(si(h, &io, &fl, 4, 64)); g_err = SEED; } else CALL(SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, &fl, 4));
        r = g_ret; e = g_err; x = g_exc; if (a) { FILE_DISPOSITION_INFO d; DWORD z = 0; BOOL ok; d.DeleteFile = FALSE; SetLastError(SEED); ok = a == 1 ? SetFileInformationByHandle(h, FileDispositionInfo, &d, sizeof d) : SetFileInformationByHandle(h, (FILE_INFO_BY_HANDLE_CLASS)21, &z, 4); sprintf(t, "second_call=%d(%lX) ", ok, ok ? 0ul : GetLastError()); }
        sprintf(t + strlen(t), "open=%s ", what(f)); CloseHandle(h); sprintf(t + strlen(t), "closed=%s", what(f)); g_ret = r; g_err = e; g_exc = x; if (w) ROWST("%s", t); else ROW("%s", t); SetFileAttributesW(f, 128); DeleteFileW(f);
    }
}

/* ==== names ==== */
static void grp_paths(int arg)
{
    static const WCHAR *const nm[] = { L"f.txt", L"f.txt\\", L"dir\\", L"none.txt\\", L"f.txt.", L"f.txt " }; static const char *const tn[] = { "file", "file_with_backslash", "directory_with_backslash", "missing_with_backslash", "file_with_point", "file_with_blank" };
    static const char *const fn[] = { "MoveFileExW.target.REPLACE", "ReplaceFileW.backup", "ReplaceFileW.replaced", "GetCompressedFileSizeW", "GetFileSecurityW", "GetLongPathNameW", "GetShortPathNameW", "FindFirstFileW", "waccess", "GetFileAttributesW", "GetFileAttributesW.long_path_prefix", "CreateFileW.long_path_prefix", "GetFileAttributesW.long_path_prefix_with_a_point_part", "SetFileAttributesW", "GetBinaryTypeW", "CopyFileW.source", "CopyFileW.target", "CreateHardLinkW.target", "DeleteFileW" }; int f, i; (void)arg;
    for (f = 0; f < 19; f++) for (i = 0; i < 6; i++) if (CASE("%s.%s", fn[f], tn[i])) {
        WCHAR p[MAX_PATH], src[MAX_PATH], old[MAX_PATH], full[MAX_PATH], out[600]; char x[200] = ""; HANDLE h; DWORD n = 0; BYTE sd[2000]; WIN32_FIND_DATAW fd; path_in(p, nm[i]); path_in(src, L"src.txt"); path_in(old, L"old.txt"); path_in(full, L"f.txt"); put_text(src, "source"); put_text(old, "old"); put_text(full, "hello"); path_in(out, L"dir"); CreateDirectoryW(out, NULL); path_in(out, L"none.txt"); SetFileAttributesW(out, 128); DeleteFileW(out);
        switch (f) {
        case 0: CALL(MoveFileExW(src, p, MOVEFILE_REPLACE_EXISTING)); break; case 1: CALL(ReplaceFileW(old, src, p, 0, NULL, NULL)); break; case 2: CALL(ReplaceFileW(p, src, NULL, 0, NULL, NULL)); break;
        case 3: CALL(GetCompressedFileSizeW(p, NULL)); break; case 4: CALL(GetFileSecurityW(p, OWNER_SECURITY_INFORMATION, sd, sizeof sd, &n)); break;
        case 5: case 6: { WCHAR *b; out[0] = 0; CALL(f == 5 ? GetLongPathNameW(p, out, 600) : GetShortPathNameW(p, out, 600)); b = wcsrchr(out, L'\\'); if (b && !b[1]) { while (b > out && b[-1] != L'\\') b--; } else if (b) b++; sprintf(x, "last_part=\"%.60ls\"", b ? b : out); g_ret = g_ret != 0; break; }
        case 7: CALL((h = FindFirstFileW(p, &fd)) != INVALID_HANDLE_VALUE); if (g_ret) sprintf(x, "found=%.60ls", fd.cFileName); break; case 8: CALL(_waccess(p, 0)); g_err = SEED; break; case 9: CALL((LONG)GetFileAttributesW(p)); break;
        case 10: _snwprintf(out, 600, L"\\\\?\\%ls", p); CALL((LONG)GetFileAttributesW(out)); break; case 11: _snwprintf(out, 600, L"\\\\?\\%ls", p); CALL((h = CreateFileW(out, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL)) != INVALID_HANDLE_VALUE); break; case 12: _snwprintf(out, 600, L"\\\\?\\%ls\\.\\%ls", g_dir, nm[i]); CALL((LONG)GetFileAttributesW(out)); break;
        case 13: CALL(SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL)); break; case 14: CALL(GetBinaryTypeW(p, &n)); break; case 15: path_in(out, L"copy.txt"); CALL(CopyFileW(p, out, FALSE)); break; case 16: CALL(CopyFileW(src, p, FALSE)); break; case 17: path_in(out, L"hard.txt"); CALL(CreateHardLinkW(out, p, NULL)); break; default: CALL(DeleteFileW(p)); break;
        }
        ROW("%s f.txt=%s src.txt=%s old.txt=%s", x, what(full), what(src), what(old)); path_in(out, L"hard.txt"); DeleteFileW(out); path_in(out, L"copy.txt"); DeleteFileW(out);
    }
}
static void grp_attr(int arg)
{
    static const DWORD a[] = { 0x80, 0x2, 0x4, 0x6, 0x1, 0x20, 0x100, 0x2000 }; static const char *const n[] = { "NORMAL", "HIDDEN", "SYSTEM", "HIDDEN_SYSTEM", "READONLY", "ARCHIVE", "TEMPORARY", "NOT_CONTENT_INDEXED" }; int i, j, d; (void)arg;
    for (d = 0; d < 3; d++) for (i = 0; i < 5; i++) for (j = 0; j < 8; j++) if (CASE("CreateFileW.%s.on_a_%s_file.with_%s", d == 0 ? "CREATE_ALWAYS" : d == 1 ? "TRUNCATE_EXISTING" : "OPEN_ALWAYS", n[i], n[j])) {
        WCHAR p[MAX_PATH]; HANDLE h; path_in(p, L"attr.txt"); put_text(p, "hello"); SetFileAttributesW(p, a[i]); CALL((h = CreateFileW(p, GENERIC_WRITE, 0, NULL, d == 0 ? CREATE_ALWAYS : d == 1 ? TRUNCATE_EXISTING : OPEN_ALWAYS, a[j], NULL)) != INVALID_HANDLE_VALUE);
        { LONGLONG r = g_ret; DWORD e = g_err; if (r) CloseHandle(h); g_ret = r; g_err = e; } ROW("attributes=%lX->%lX %s", a[i], GetFileAttributesW(p), what(p)); SetFileAttributesW(p, 128);
    }
}
static void grp_nul(int arg)
{
    static const WCHAR *const nm[] = { L"NUL", L"nul.txt", L"CON", L"COM1", L"aux" }; static const char *const fn[] = { "CreateHardLinkW", "CreateSymbolicLinkW", "SHCreateDirectoryExW", "CreateDirectoryW", "CopyFileW", "MoveFileW", "CreateFileW.CREATE_ALWAYS", "RegSaveKeyW", "GetFileAttributesW" }; int f, i; HMODULE sh = LoadLibraryW(L"shell32.dll"); (void)arg;
    for (f = 0; f < 9; f++) for (i = 0; i < 5; i++) if (CASE("%s.%ls", fn[f], nm[i])) {
        WCHAR d[MAX_PATH], p[MAX_PATH], s[MAX_PATH], q[MAX_PATH + 8]; HANDLE h; HKEY k = NULL; WIN32_FIND_DATAW fd; char l[300] = ""; int n = 0; path_in(d, L"nd"); CreateDirectoryW(d, NULL); _snwprintf(p, MAX_PATH, L"%ls\\%ls", d, nm[i]); path_in(s, L"src.txt"); put_text(s, "source");
        switch (f) { case 0: CALL(CreateHardLinkW(p, s, NULL)); break; case 1: CALL(CreateSymbolicLinkW(p, s, 2)); break; case 2: CALL(((int (WINAPI *)(HWND, const WCHAR *, void *))GET(sh, "SHCreateDirectoryExW"))(NULL, p, NULL)); break; case 3: CALL(CreateDirectoryW(p, NULL)); break; case 4: CALL(CopyFileW(s, p, FALSE)); break; case 5: CALL(MoveFileW(s, p)); break;
        case 6: CALL((h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL)) != INVALID_HANDLE_VALUE); if (g_ret) { DWORD e = g_err; CloseHandle(h); g_err = e; } break;
        case 7: { HANDLE t; TOKEN_PRIVILEGES tp; OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t); tp.PrivilegeCount = 1; tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED; LookupPrivilegeValueW(NULL, L"SeBackupPrivilege", &tp.Privileges[0].Luid); AdjustTokenPrivileges(t, FALSE, &tp, 0, NULL, NULL); CloseHandle(t); }
                RegCreateKeyExW(HKEY_CURRENT_USER, L"Software\\q1440nul", 0, NULL, 0, KEY_ALL_ACCESS, NULL, &k, NULL); CALL(RegSaveKeyW(k, p, NULL)); RegCloseKey(k); RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\q1440nul"); break; default: CALL((LONG)GetFileAttributesW(p)); }
        _snwprintf(q, MAX_PATH + 8, L"\\\\?\\%ls\\*", d); h = FindFirstFileW(q, &fd); if (h != INVALID_HANDLE_VALUE) { do if (fd.cFileName[0] != L'.') { sprintf(l + strlen(l), "%s%.40ls(%lX)", n++ ? " " : "", fd.cFileName, fd.dwFileAttributes); _snwprintf(q, MAX_PATH + 8, L"\\\\?\\%ls\\%ls", d, fd.cFileName); SetFileAttributesW(q, 128); DeleteFileW(q); RemoveDirectoryW(q); } while (n < 5 && FindNextFileW(h, &fd)); FindClose(h); }
        ROW("in_the_directory=[%s]", l); RemoveDirectoryW(d);
    }
}
static void grp_start(int arg)
{
    static const WCHAR *const nm[] = { L"ps\\c", L"ps\\c.exe", L"ps\\d.scr", L"ps\\d", L"ps\\none", L"c", L"ps\\two" }; static const char *const tn[] = { "full_path.c_without_extension", "full_path.c.exe", "full_path.d.scr", "full_path.d_without_extension", "full_path.missing", "bare_name.c.lpDirectory", "full_path.two.both_two.com_and_two.exe" }; int i, u; WCHAR p[MAX_PATH], s[MAX_PATH], dir[MAX_PATH]; (void)arg;
    CoInitializeEx(NULL, COINIT_APARTMENTTHREADED); path_in(dir, L"ps"); CreateDirectoryW(dir, NULL); for (i = 0; i < 5; i++) { static const WCHAR *const quiet[] = { L"\\doskey.exe", L"\\attrib.exe", L"\\reg.exe", L"\\where.exe", L"\\ipconfig.exe" }; GetSystemDirectoryW(s, MAX_PATH); wcscat(s, quiet[i]); if (GetFileAttributesW(s) != INVALID_FILE_ATTRIBUTES) break; } INFO("program", "found=%d", i < 5); path_in(p, L"ps\\c.exe"); CopyFileW(s, p, FALSE); path_in(p, L"ps\\d.scr"); CopyFileW(s, p, FALSE); path_in(p, L"ps\\two.com"); CopyFileW(s, p, FALSE); path_in(p, L"ps\\two.exe"); CopyFileW(s, p, FALSE);
    for (i = 0; i < 7; i++) for (u = 0; u < 2; u++) if (CASE("%s.%s", u ? "CreateProcessW" : "ShellExecuteExW", tn[i])) {
        char x[200] = ""; HANDLE pr = NULL; path_in(p, nm[i]);
        if (!u) { SHELLEXECUTEINFOW e; memset(&e, 0, sizeof e); e.cbSize = sizeof e; e.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_FLAG_NO_UI | SEE_MASK_NOASYNC; e.lpFile = i == 5 ? L"c" : p; e.lpDirectory = i == 5 ? dir : NULL; e.nShow = SW_HIDE; CALL(ShellExecuteExW(&e)); pr = e.hProcess; sprintf(x, "hInstApp=%ld", (long)(LONG_PTR)e.hInstApp > 32 ? 33 : (long)(LONG_PTR)e.hInstApp); }
        else { STARTUPINFOW si; PROCESS_INFORMATION pi; WCHAR c[MAX_PATH]; memset(&si, 0, sizeof si); si.cb = sizeof si; memset(&pi, 0, sizeof pi); wcscpy(c, i == 5 ? L"c" : p); CALL(CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, dir, &si, &pi)); pr = pi.hProcess; }
        { LONGLONG r = g_ret; DWORD er = g_err; WCHAR im[MAX_PATH] = L""; DWORD n = MAX_PATH; const WCHAR *b; if (pr) { QueryFullProcessImageNameW(pr, 0, im, &n); if (WaitForSingleObject(pr, 3000)) TerminateProcess(pr, 1); CloseHandle(pr); } b = wcsrchr(im, L'\\'); g_ret = r; g_err = er; ROW("%s started=%ls", x, b ? b + 1 : L"-"); }
    }
}
static void grp_verinst(int arg)
{
    static const char *const sn[] = { "missing", "free", "held_share_none", "held_share_read", "held_share_all", "read_only", "a_loaded_DLL" }; HMODULE v = LoadLibraryW(L"version.dll"); PF(DWORD, (WINAPI *ins))(DWORD, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, const WCHAR *, WCHAR *, UINT *) = GET(v, "VerInstallFileW"); int s, f; (void)arg; if (!ins) return;
    for (s = 0; s < 7; s++) for (f = 0; f < 3; f++) if (CASE("VerInstallFileW.%s.%s", sn[s], f == 0 ? "flags_0" : f == 1 ? "FORCEINSTALL" : "DONTDELETEOLD")) {
        WCHAR a[MAX_PATH], b[MAX_PATH], sys[MAX_PATH], p[MAX_PATH], tmp[MAX_PATH] = L"", q[MAX_PATH]; UINT tl = MAX_PATH; HANDLE h = NULL; HMODULE m = NULL; WIN32_FIND_DATAW fd; HANDLE ff; int n = 0, odd = 0; char keep[40]; path_in(a, L"va"); path_in(b, L"vb"); CreateDirectoryW(a, NULL); CreateDirectoryW(b, NULL); GetSystemDirectoryW(sys, MAX_PATH);
        _snwprintf(q, MAX_PATH, L"%ls\\version.dll", sys); _snwprintf(p, MAX_PATH, L"%ls\\q.dll", a); CopyFileW(q, p, FALSE); { DWORD k2; HANDLE x = CreateFileW(p, FILE_APPEND_DATA, 7, NULL, OPEN_EXISTING, 0, NULL); WriteFile(x, "x", 1, &k2, NULL); CloseHandle(x); } _snwprintf(q, MAX_PATH, L"%ls\\msimg32.dll", sys); _snwprintf(p, MAX_PATH, L"%ls\\q.dll", b); if (s) CopyFileW(q, p, FALSE); strcpy(keep, what(p));
        if (s >= 2 && s <= 4) h = CreateFileW(p, GENERIC_READ, s == 2 ? 0 : s == 3 ? 1 : 7, NULL, OPEN_EXISTING, 0, NULL); else if (s == 5) SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY); else if (s == 6) m = LoadLibraryW(p);
        CALL(ins(f == 1 ? VIFF_FORCEINSTALL : f == 2 ? VIFF_DONTDELETEOLD : 0, L"q.dll", L"q.dll", a, b, b, tmp, &tl)); g_err = SEED; _snwprintf(q, MAX_PATH, L"%ls\\*", b); ff = FindFirstFileW(q, &fd); if (ff != INVALID_HANDLE_VALUE) { do if (fd.cFileName[0] != L'.') { n++; if (_wcsicmp(fd.cFileName, L"q.dll")) odd++; } while (FindNextFileW(ff, &fd)); FindClose(ff); }
        ROW("flags=%08lX temporary_name=%s installed=%s files_there=%d with_another_name=%d", (unsigned long)g_ret, tmp[0] ? "given" : "empty", !strcmp(keep, what(p)) ? "no" : "yes", n, odd);
        if (h && h != INVALID_HANDLE_VALUE) CloseHandle(h);
        if (m) FreeLibrary(m);
        SetFileAttributesW(p, 128); _snwprintf(q, MAX_PATH, L"%ls\\*", b); ff = FindFirstFileW(q, &fd); if (ff != INVALID_HANDLE_VALUE) { do if (fd.cFileName[0] != L'.') { _snwprintf(q, MAX_PATH, L"%ls\\%ls", b, fd.cFileName); DeleteFileW(q); } while (FindNextFileW(ff, &fd)); FindClose(ff); }
    }
}
static const Group groups[] = { { "files3_env", grp_env, 0, 0, 5000 }, { "links", grp_links, 0, 0, 25000 }, { "disp", grp_disp, 0, 0, 8000 }, { "txdel", grp_txdel, 0, 0, 15000 }, { "paths", grp_paths, 0, 0, 10000 }, { "attr", grp_attr, 0, 0, 8000 }, { "nul", grp_nul, 0, 0, 8000 }, { "start", grp_start, 0, 0, 25000 }, { "verinst", grp_verinst, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)guarded; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440files3"); }
