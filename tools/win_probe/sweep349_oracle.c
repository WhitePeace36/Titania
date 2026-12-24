/*
 * sweep349_oracle.c - suite "q1440redir":
 *   root    CBR-3, x86 only: a 32-bit program names a file below a folder handle (RootDirectory) or by its full name: which of System32 and SysWOW64 has it afterwards.
 *           Only files and folders with names of their own (q1440r*), made and removed here
 *   query   CBR-6, LSTR-6: the first calls of NtQueryDirectoryFile on a folder that was removed meanwhile, on a file and on links opened as themselves
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
/* ==== root ==== */
#define SYSN L"C:\\Windows\\sysnative\\"
#define WOWN L"C:\\Windows\\SysWOW64\\"
static WCHAR *cat2(WCHAR *o, const WCHAR *a, const WCHAR *b) { _snwprintf(o, MAX_PATH, L"%ls%ls", a, b); return o; }
static void wr(const WCHAR *f, DWORD n) { DWORD w; HANDLE h = CreateFileW(f, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SAY(" [own file not made %lu]", GetLastError()); return; } WriteFile(h, "0123456789", n, &w, NULL); CloseHandle(h); }
static void clean(const WCHAR *leaf) { WCHAR p[MAX_PATH]; DeleteFileW(cat2(p, SYSN, leaf)); DeleteFileW(cat2(p, WOWN, leaf)); }
static void has(const char *n, const WCHAR *dir, const WCHAR *leaf) { WCHAR p[MAX_PATH]; WIN32_FILE_ATTRIBUTE_DATA a; if (GetFileAttributesExW(cat2(p, dir, leaf), GetFileExInfoStandard, &a)) SAY(" %s=%lu bytes", n, a.nFileSizeLow); else SAY(" %s=-", n); }
static void real_name(const char *n, HANDLE h) { static struct { ULONG len; WCHAR s[600]; } b; Iosb io; LONG r = NT(LONG, "NtQueryInformationFile", HANDLE, void *, void *, ULONG, ULONG)(h, &io, &b, sizeof b - 2, 9); if (r) SAY(" %s:%08lX", n, r); else { WCHAR *t; b.s[b.len / 2] = 0; t = wcsstr(b.s, L"\\q1440_"); SAY(" %s:%s%ls", n, t ? "(temporary folder)" : "", t ? wcsrchr(b.s, 92) : b.s); } }
static void grp_root(int arg)
{
    static const struct { const char *n; const WCHAR *root, *pre; int off; } r[] = {
        { "root_System32", L"\\??\\C:\\Windows\\System32", L"", 0 }, { "root_sysnative", L"\\??\\C:\\Windows\\sysnative", L"", 0 }, { "root_System32_opened_without_redirection", L"\\??\\C:\\Windows\\System32", L"", 1 }, { "root_DosDevices_System32", L"\\DosDevices\\C:\\Windows\\System32", L"", 0 }, { "root_SysWOW64", L"\\??\\C:\\Windows\\SysWOW64", L"", 0 },
        { "root_C.Windows_System32_name", L"\\??\\C:\\", L"Windows\\System32\\", 0 }, { "root_Windows.System32_name", L"\\??\\C:\\Windows", L"System32\\", 0 }, { "root_Windows.sysnative_name", L"\\??\\C:\\Windows", L"sysnative\\", 0 }, { "full_name_System32", NULL, L"\\??\\C:\\Windows\\System32\\", 0 }, { "full_name_DosDevices_System32", NULL, L"\\DosDevices\\C:\\Windows\\System32\\", 0 }, { "full_name_sysnative", NULL, L"\\??\\C:\\Windows\\sysnative\\", 0 },
        { "deeper.root_System32", L"\\??\\C:\\Windows\\System32", L"q1440rd\\", 0 }, { "deeper.root_sysnative", L"\\??\\C:\\Windows\\sysnative", L"q1440rd\\", 0 }, { "deeper.root_System32_opened_without_redirection", L"\\??\\C:\\Windows\\System32", L"q1440rd\\", 1 }, { "deeper.root_is_the_subfolder_of_System32", L"\\??\\C:\\Windows\\System32\\q1440rd", L"", 0 }, { "deeper.root_is_the_subfolder_of_sysnative", L"\\??\\C:\\Windows\\sysnative\\q1440rd", L"", 0 } };
    static const char *const op[] = { "root_itself", "FILE_CREATE", "FILE_OPEN_IF", "FILE_OVERWRITE_IF", "FILE_SUPERSEDE", "FILE_OPEN", "FILE_OVERWRITE", "NtOpenFile.read", "NtOpenFile.write", "NtOpenFile.DELETE", "NtDeleteFile", "NtQueryAttributesFile", "NtQueryFullAttributesFile", "rename_target", "link_target", "FILE_OPEN_IF.both_there", "FILE_CREATE.folder" };
    static const ULONG disp[] = { 0, 2, 3, 5, 0, 1, 4 }; int i, o, d; BOOL (WINAPI *off)(void **) = GET(g_k32, "Wow64DisableWow64FsRedirection"), (WINAPI *on)(void *) = GET(g_k32, "Wow64RevertWow64FsRedirection"); WCHAR p[MAX_PATH]; (void)arg;
    if (sizeof(void *) == 8) return;
    CreateDirectoryW(SYSN L"q1440rd", NULL); CreateDirectoryW(WOWN L"q1440rd", NULL);
    for (d = 0; d < 2; d++) for (i = 0; i < 16; i++) for (o = 0; o < 17; o++) if (CASE("%s.%s.%s", d ? "redirection_disabled" : "redirection_on", r[i].n, op[o])) {
        static WCHAR leaf[40]; WCHAR rel[MAX_PATH], in_dir[MAX_PATH]; UStr u, ru; OAttr oa, ra; Iosb io; HANDLE root = NULL, h = NULL; LONG s = 0; void *was = NULL, *w2 = NULL; int deep = strstr(r[i].n, "deeper") != NULL, both = o >= 5 && o <= 12; o_[0] = 0; if (o == 15) both = 1; _snwprintf(leaf, 40, L"q1440r%d_%d_%d.dat", d, i, o); cat2(in_dir, deep ? L"q1440rd\\" : L"", leaf); clean(in_dir); if (both) { wr(cat2(p, SYSN, in_dir), 3); wr(cat2(p, WOWN, in_dir), 5); }
        if (r[i].root) { if (r[i].off) off(&w2); s = NT(LONG, "NtOpenFile", HANDLE *, ULONG, OAttr *, Iosb *, ULONG, ULONG)(&root, FILE_LIST_DIRECTORY | FILE_TRAVERSE | FILE_ADD_FILE | SYNCHRONIZE, oattr(&ra, &ru, r[i].root, NULL, 0x40, NULL), &io, 7, 0x21); if (r[i].off) on(w2); if (s) { SAY("root=%08lX", s); put_row(); clean(in_dir); continue; } }
        if (o == 0) { if (root) real_name("the root is", root); else SAY("no root"); put_row(); if (root) CloseHandle(root); continue; }
        cat2(rel, r[i].pre, leaf); oattr(&oa, &u, rel, root, 0x40, NULL); memset(&io, 0, sizeof io);
        if (o < 13 || o > 14) { if (d) off(&was);
            if (o < 7 || o > 14) s = NT(LONG, "NtCreateFile", HANDLE *, ULONG, OAttr *, Iosb *, void *, ULONG, ULONG, ULONG, ULONG, void *, ULONG)(&h, GENERIC_READ | GENERIC_WRITE | SYNCHRONIZE, &oa, &io, NULL, 0x80, 7, o == 15 ? 3 : o == 16 ? 2 : disp[o], o == 16 ? 0x21 : 0x60, NULL, 0);
            else if (o < 10) s = NT(LONG, "NtOpenFile", HANDLE *, ULONG, OAttr *, Iosb *, ULONG, ULONG)(&h, o == 7 ? FILE_GENERIC_READ : o == 8 ? FILE_GENERIC_WRITE : DELETE | SYNCHRONIZE, &oa, &io, 7, 0x60);
            else if (o == 10) s = NT(LONG, "NtDeleteFile", OAttr *)(&oa); else if (o == 11) { static LARGE_INTEGER b[5]; s = NT(LONG, "NtQueryAttributesFile", OAttr *, void *)(&oa, b); } else { static LARGE_INTEGER b[8]; memset(b, 0, sizeof b); s = NT(LONG, "NtQueryFullAttributesFile", OAttr *, void *)(&oa, b); SAY("size=%lu ", b[5].LowPart); }
            if (d) on(was); SAY("status=%08lX", s); if (o == 11 && !s) { /* which one it was: ask again without the other */ int z; for (z = 0; z < 2; z++) { LONG t; static LARGE_INTEGER b[5]; clean(in_dir); wr(cat2(p, z ? WOWN : SYSN, in_dir), 3); if (d) off(&was); t = NT(LONG, "NtQueryAttributesFile", OAttr *, void *)(&oa, b); if (d) on(was); SAY(" with only the one in %s=%08lX", z ? "SysWOW64" : "System32", t); } } }
        else { struct { BYTE replace; HANDLE root; ULONG len; WCHAR name[MAX_PATH]; } ri; WCHAR src[MAX_PATH]; path_in(src, leaf); wr(src, 7); h = CreateFileW(src, DELETE | SYNCHRONIZE | GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); memset(&ri, 0, sizeof ri); ri.root = root; ri.len = (ULONG)(2 * wcslen(rel)); wcscpy(ri.name, rel); if (d) off(&was); s = NT(LONG, "NtSetInformationFile", HANDLE, void *, void *, ULONG, ULONG)(h, &io, &ri, (ULONG)((BYTE *)ri.name - (BYTE *)&ri) + ri.len, o == 13 ? 10 : 11); if (d) on(was); SAY("status=%08lX", s); }
        if (h) { real_name("the file is", h); CloseHandle(h); } has("System32", SYSN, in_dir); has("SysWOW64", WOWN, in_dir); if (o == 16) { RemoveDirectoryW(cat2(p, SYSN, in_dir)); RemoveDirectoryW(cat2(p, WOWN, in_dir)); } if (root) CloseHandle(root); clean(in_dir); { WCHAR src[MAX_PATH]; DeleteFileW(path_in(src, leaf)); } put_row(); }
    RemoveDirectoryW(SYSN L"q1440rd"); RemoveDirectoryW(WOWN L"q1440rd"); if (CASE("nothing_left")) { WIN32_FIND_DATAW f; HANDLE a = FindFirstFileW(SYSN L"q1440r*", &f), b = FindFirstFileW(WOWN L"q1440r*", &f); o_[0] = 0; SAY("System32 %s SysWOW64 %s", a == INVALID_HANDLE_VALUE ? "clean" : "NOT CLEAN", b == INVALID_HANDLE_VALUE ? "clean" : "NOT CLEAN"); put_row(); }
}
/* ==== query ==== */
static LONG q_dir(HANDLE h, ULONG cls, int single, UStr *mask, int restart, int show)
{
    static ULONGLONG bb[250]; BYTE *b = (BYTE *)bb; Iosb io; LONG s; ULONG off; memset(bb, 0, sizeof bb); io.Status = 0x5555; io.Information = 0x5555; s = NT(LONG, "NtQueryDirectoryFile", HANDLE, HANDLE, void *, void *, Iosb *, void *, ULONG, ULONG, BOOLEAN, UStr *, BOOLEAN)(h, NULL, NULL, NULL, &io, b, sizeof bb, cls, (BOOLEAN)single, mask, (BOOLEAN)restart); SAY(" %08lX", s); if (s >= 0 && show) { SAY("("); for (off = 0;; ) { ULONG *e = (ULONG *)(b + off); ULONG n = cls == 12 ? e[2] : e[15]; WCHAR *w = (WCHAR *)(cls == 12 ? e + 3 : e + 16); SAY("%s%.*ls", off ? " " : "", (int)(n / 2), w); if (!e[0]) break; off += e[0]; } SAY(")"); } return s;
}
static HANDLE dirh(const WCHAR *p, DWORD more) { return CreateFileW(p, FILE_LIST_DIRECTORY | SYNCHRONIZE | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS | more, NULL); }
static void grp_query(int arg)
{
    static const char *const k[] = { "empty_folder", "folder_removed_before_the_first_call", "folder_removed_after_the_first_call", "folder_removed_after_the_last_name", "folder_deleted_without_POSIX_semantics", "folder_with_files.removed_after_the_first_name", "folder_renamed_after_the_first_name", "a_file", "link_to_a_file.opened_as_itself", "link_to_a_folder.opened_as_itself", "junction.opened_as_itself", "link_to_nothing.opened_as_itself", "folder_with_files.no_match", "folder_with_files.no_match_then_restart" }; static const char *const how[] = { "class_1", "class_12_one_at_a_time", "class_12_with_a_mask" }; int i, m, j; (void)arg; privilege("SeCreateSymbolicLinkPrivilege", 0);
    for (i = 0; i < 14; i++) for (m = 0; m < 3; m++) if (CASE("%s.%s", k[i], how[m])) { WCHAR d[MAX_PATH], n[20], t[MAX_PATH], q[MAX_PATH]; HANDLE h; UStr mask; ULONG c = m ? 12 : 1; int one = m == 1, files = i == 5 || i == 6 || i >= 12; ustr(&mask, i >= 12 ? L"nothing*" : L"*"); o_[0] = 0; _snwprintf(n, 20, L"q%d_%d", i, m); path_in(d, n); _snwprintf(t, MAX_PATH, L"%ls_t", d);
        if (i == 7) { wr(d, 3); } else if (i == 8) { wr(t, 3); if (!CreateSymbolicLinkW(d, t, 2)) SAY("link=%lu", GetLastError()); } else if (i == 9) { CreateDirectoryW(t, NULL); wr(cat2(q, t, L"\\in.txt"), 1); if (!CreateSymbolicLinkW(d, t, 3)) SAY("link=%lu", GetLastError()); } else if (i == 11) { if (!CreateSymbolicLinkW(d, t, 2)) SAY("link=%lu", GetLastError()); }
        else if (i == 10) { WCHAR cm[3 * MAX_PATH]; STARTUPINFOW si; PROCESS_INFORMATION pi; memset(&si, 0, sizeof si); si.cb = sizeof si; CreateDirectoryW(t, NULL); wr(cat2(q, t, L"\\in.txt"), 1); _snwprintf(cm, 3 * MAX_PATH, L"cmd.exe /c mklink /J \"%ls\" \"%ls\" >nul", d, t); if (CreateProcessW(NULL, cm, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { WaitForSingleObject(pi.hProcess, 5000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); } }
        else { CreateDirectoryW(d, NULL); if (files) { wr(cat2(q, d, L"\\f1"), 1); wr(cat2(q, d, L"\\f2"), 1); } }
        h = dirh(d, i >= 8 && i <= 11 ? FILE_FLAG_OPEN_REPARSE_POINT : 0); if (h == INVALID_HANDLE_VALUE) { SAY("not opened %lu", GetLastError()); put_row(); continue; }
        if (i == 1) SAY("removed=%d:", RemoveDirectoryW(d)); for (j = 0; j < (one ? 7 : 5); j++) { q_dir(h, c, one, m == 2 || i >= 12 ? &mask : NULL, 0, 1); if (j == 0 && (i == 2 || i == 5)) { if (files) { DeleteFileW(cat2(q, d, L"\\f1")); DeleteFileW(cat2(q, d, L"\\f2")); } SAY(" {removed=%d}", RemoveDirectoryW(d)); } if (j == 0 && i == 6) { cat2(q, d, L"_new"); SAY(" {renamed=%d}", MoveFileW(d, q)); } if (i == 3 && j == (one ? 2 : 1)) SAY(" {removed=%d}", RemoveDirectoryW(d));
            if (i == 4 && j == 0) { HANDLE x = CreateFileW(d, DELETE, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); Iosb io; BYTE y = 1; LONG s = NT(LONG, "NtSetInformationFile", HANDLE, void *, void *, ULONG, ULONG)(x, &io, &y, 1, 13); CloseHandle(x); SAY(" {deleted=%08lX}", s); } }
        SAY("; restart:"); if (i == 13) ustr(&mask, L"f*"); q_dir(h, c, one, m == 2 || i >= 12 ? &mask : NULL, 1, 1); q_dir(h, c, one, NULL, 0, 1); CloseHandle(h); put_row(); }
    for (i = 0; i < 2; i++) if (CASE("FindNextFile.folder_removed_after_the_first_name%s", i ? ".files_too" : "")) { WCHAR d[MAX_PATH], q[MAX_PATH]; WIN32_FIND_DATAW f; HANDLE h; o_[0] = 0; path_in(d, i ? L"fn1" : L"fn0"); CreateDirectoryW(d, NULL); if (i) { wr(cat2(q, d, L"\\f1"), 1); wr(cat2(q, d, L"\\f2"), 1); } h = FindFirstFileW(cat2(q, d, L"\\*"), &f); SAY("first=%ls", h == INVALID_HANDLE_VALUE ? L"-" : f.cFileName); if (i) { DeleteFileW(cat2(q, d, L"\\f1")); DeleteFileW(cat2(q, d, L"\\f2")); } SAY(" removed=%d", RemoveDirectoryW(d)); for (m = 0; m < 5; m++) { BOOL ok; SetLastError(0); ok = FindNextFileW(h, &f); if (ok) SAY(" %ls", f.cFileName); else SAY(" FALSE/%lu", GetLastError()); } FindClose(h); put_row(); }
}
static const Group groups[] = { { "query", grp_query, 0, 0, 15000 }, { "root", grp_root, 0, 0, 40000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, 2, "q1440redir"); }
