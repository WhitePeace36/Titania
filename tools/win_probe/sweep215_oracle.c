/*
 * sweep215_oracle.c - suite "q1440streams": questions 235, 241 and the additions to 222, 224 and 229.
 *   setname  SetFileInformationByHandle 3 and 22, NtSetInformationFile 10, 65, 11 and 72 with names that hold a colon or a ?
 *   stream   the same from a handle on the stream old:s
 *   names    MoveFileExW, CreateHardLinkW and ReplaceFileW with those names
 *   selfdel  a program that renames its own file to a stream and deletes it
 *   letters  a rename that changes only capital letters
 *   devname  a new name NUL, com7, con ... for CreateSymbolicLinkW, SHCreateDirectoryExW and ReplaceFileW
 *   lzopen   LZOpenFileA while only the packed name is there and while the file is held
 *   overlap  the order in which SafeArrayCopyData works through the cells
 *   cb32     x86: NtSetInformationProcess 40 with a 32-bit callback that counts
 *   decode   CryptDecodeObject with NULL and a length for every type number; DhcpRequestParams by the adapter's friendly name
 * Frame and output: see q1440.h.
 */
#define COBJMACROS
#include "q1440.h"
#include <winsock2.h>
#include <iphlpapi.h>
#include <wincrypt.h>
#include <lzexpand.h>
#include <ole2.h>
#include <oleauto.h>
#ifdef _MSC_VER
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "oleaut32.lib")
#endif
typedef struct { ULONG Flags; HANDLE Root; ULONG Length; WCHAR Name[400]; } SetName;
static PF(NTS, (WINAPI *nt_set))(HANDLE, Iosb *, void *, ULONG, ULONG);
static PF(BOOL, (WINAPI *k_set))(HANDLE, int, void *, DWORD);
static int g_count; static WCHAR g_D[MAX_PATH], g_E[MAX_PATH];   /* a fresh directory and a fresh "elsewhere" for each row */
static void put_text(const WCHAR *p, const char *text) { DWORD n; HANDLE h = CreateFileW(p, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); if (h != INVALID_HANDLE_VALUE) { WriteFile(h, text, (DWORD)strlen(text), &n, NULL); CloseHandle(h); } }
static const char *text_of(const WCHAR *p) { static char b[24]; DWORD n = 0; HANDLE h = CreateFileW(p, GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { sprintf(b, "error_%lu", GetLastError()); return b; } if (!ReadFile(h, b, 16, &n, NULL)) n = 0; b[n] = 0; CloseHandle(h); return b; }
static void narrow(const WCHAR *w, char *c, int max) { int i; for (i = 0; w[i] && i < max - 1; i++) c[i] = w[i] > 31 && w[i] < 127 ? (char)w[i] : '#'; c[i] = 0; }
/* every file in the directory: name=content[stream=content ...]; empty the directory with clear */
static void state_of(const WCHAR *D, char *o, int max, int clear)
{
    WIN32_FIND_DATAW d; WIN32_FIND_STREAM_DATA s; WCHAR q[MAX_PATH * 2], f[MAX_PATH * 2], x[MAX_PATH * 3]; char c[80]; HANDLE h, t; o[0] = 0; _snwprintf(q, MAX_PATH * 2, L"%ls\\*", D); h = FindFirstFileW(q, &d); if (h == INVALID_HANDLE_VALUE) { strcpy(o, "no_directory"); return; }
    do {
        if (d.cFileName[0] == '.') continue; _snwprintf(f, MAX_PATH * 2, L"%ls\\%ls", D, d.cFileName); narrow(d.cFileName, c, 40);
        if (d.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) { snprintf(o + strlen(o), max - strlen(o), "%s=directory ", c); if (clear) RemoveDirectoryW(f); continue; }
        snprintf(o + strlen(o), max - strlen(o), "%s=%s%s", c, d.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT ? "link" : d.nFileSizeLow > 20 ? "long" : text_of(f), d.nFileSizeLow ? "" : "(empty)");
        t = FindFirstStreamW(f, FindStreamInfoStandard, &s, 0); if (t != INVALID_HANDLE_VALUE) { do { if (!wcscmp(s.cStreamName, L"::$DATA")) continue; _snwprintf(x, MAX_PATH * 3, L"%ls%ls", f, s.cStreamName); narrow(s.cStreamName, c, 40); snprintf(o + strlen(o), max - strlen(o), "[%s=%s]", c, text_of(x)); } while (FindNextStreamW(t, &s)); FindClose(t); }
        snprintf(o + strlen(o), max - strlen(o), " "); if (clear) { SetFileAttributesW(f, FILE_ATTRIBUTE_NORMAL); DeleteFileW(f); }
    } while (FindNextFileW(h, &d)); FindClose(h);
}
static void state(char *o, int max, int clear) { int n; state_of(g_D, o, max, clear); n = (int)strlen(o); if (clear) { char b[300]; state_of(g_E, b, sizeof b, 1); return; } strcpy(o + n, "elsewhere: "); state_of(g_E, o + n + 11, max - n - 11, 0); if (!o[n + 11]) o[n] = 0; }
static void in_D(WCHAR *out, const WCHAR *name) { _snwprintf(out, MAX_PATH * 2, L"%ls\\%ls", g_D, name); }
static void fresh(int with_there, int with_stream) { WCHAR p[MAX_PATH * 2], n[20]; char o[600]; if (g_D[0]) { SetCurrentDirectoryW(g_dir); state(o, sizeof o, 1); RemoveDirectoryW(g_D); RemoveDirectoryW(g_E); } _snwprintf(n, 20, L"d%lu_%d", GetCurrentProcessId(), ++g_count); path_in(g_D, n); CreateDirectoryW(g_D, NULL); n[0] = 'e'; path_in(g_E, n); CreateDirectoryW(g_E, NULL); in_D(p, L"old"); put_text(p, "OLD"); if (with_there) { in_D(p, L"there"); put_text(p, "THERE"); } if (with_stream) { in_D(p, L"there:x"); put_text(p, "XX"); } }
static const struct { const char *n; int nt, cls; ULONG fl; } va[] = {
    { "FileRenameInfo", 0, 3, 0 }, { "FileRenameInfo.REPLACE", 0, 3, 1 }, { "FileRenameInfoEx.0", 0, 22, 0 }, { "FileRenameInfoEx.REPLACE", 0, 22, 1 }, { "FileRenameInfoEx.REPLACE_POSIX", 0, 22, 3 },
    { "Nt10", 1, 10, 0 }, { "Nt10.REPLACE", 1, 10, 1 }, { "Nt65.0", 1, 65, 0 }, { "Nt65.REPLACE", 1, 65, 1 }, { "Nt65.REPLACE_POSIX", 1, 65, 3 }, { "Nt11", 1, 11, 0 }, { "Nt11.REPLACE", 1, 11, 1 }, { "Nt72.0", 1, 72, 0 }, { "Nt72.REPLACE", 1, 72, 1 }, { "Nt72.REPLACE_POSIX", 1, 72, 3 } };
static void set_name(HANDLE h, int v, const WCHAR *name, HANDLE root) { static SetName s; Iosb io; memset(&s, 0, sizeof s); s.Flags = va[v].fl; s.Root = root; s.Length = (ULONG)(2 * wcslen(name)); wcscpy(s.Name, name); if (va[v].nt) CALL(nt_set(h, &io, &s, (ULONG)(offsetof(SetName, Name) + s.Length), (ULONG)va[v].cls)); else CALL(k_set(h, va[v].cls, &s, (DWORD)(offsetof(SetName, Name) + s.Length + 2))); }
static void show(int nt, const char *before) { char o[700]; state(o, sizeof o, 0); if (nt) { g_err = SEED; ROWST("%s", strcmp(o, before) ? o : "nothing_changed"); } else ROW("%s", strcmp(o, before) ? o : "nothing_changed"); }
static const struct { const char *n; const WCHAR *w; } nm[] = { { "there-x", L"there:x" }, { "old-x", L"old:x" }, { "new-x", L"new:x" }, { "there-x-DATA", L"there:x:$DATA" }, { "there--DATA", L"there::$DATA" }, { "new--DATA", L"new::$DATA" }, { "n-question-w", L"n?w" }, { "-x", L":x" }, { "-x-DATA", L":x:$DATA" }, { "--DATA", L"::$DATA" } };
/* form 0: the name alone, current directory D; 1: alone, elsewhere (Nt: with RootDirectory); 2: full path (:x becomes D\old:x); 3: D\:x */
static int make_name(WCHAR *out, int form, int nt, const WCHAR *w) { const WCHAR *pre = nt ? L"\\??\\" : L""; if (form < 2) { wcscpy(out, w); return 1; } if (form == 3 && w[0] != ':') return 0; _snwprintf(out, 390, L"%ls%ls\\%ls%ls", pre, g_D, form == 2 && w[0] == ':' ? L"old" : L"", w); return 1; }
static const char *const fo[] = { "alone_in_D", "alone_elsewhere", "full_path", "full_path_without_a_file" };
static void grp_setname(int from_stream)
{
    static const struct { const char *n; const WCHAR *w; } sn[] = { { "-t", L":t" }, { "old-t", L"old:t" }, { "there-t", L"there:t" }, { "new", L"new" }, { "--DATA", L"::$DATA" }, { "-s", L":s" } }; int v, i, f, ex, nn = from_stream ? 6 : 10; nt_set = GET(g_nt, "NtSetInformationFile"); k_set = GET(g_k32, "SetFileInformationByHandle");
    for (ex = 0; ex < (from_stream ? 1 : 2); ex++) for (v = 0; v < 15; v++) for (f = 0; f < 4; f++) for (i = 0; i < nn; i++) {
        const char *n = from_stream ? sn[i].n : nm[i].n; const WCHAR *w = from_stream ? sn[i].w : nm[i].w; WCHAR to[400], p[MAX_PATH * 2]; char before[700]; HANDLE h, root = NULL; if (ex && i != 0 && i != 3) continue; if (from_stream && f == 1 && !va[v].nt) continue; if (f == 3 && w[0] != ':') continue;
        if (!CASE("%s.%s.%s%s", n, va[v].nt && f == 1 ? "RootDirectory" : va[v].nt && f == 0 ? "alone" : fo[f], va[v].n, ex ? ".there-x_exists" : "")) continue;
        fresh(1, ex); in_D(p, L"old"); if (from_stream) { WCHAR q[MAX_PATH * 2]; in_D(q, L"old:s"); put_text(q, "SS"); wcscpy(p, q); } make_name(to, f, va[v].nt, w); SetCurrentDirectoryW(f == 0 ? g_D : g_E); state(before, sizeof before, 0);
        h = CreateFileW(p, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_handle"); continue; } if (f == 1 && va[v].nt) root = CreateFileW(g_D, GENERIC_READ, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL);
        set_name(h, v, to, root); { LONGLONG r = g_ret; DWORD e = g_err; CloseHandle(h); if (root) CloseHandle(root); g_ret = r; g_err = e; } show(va[v].nt, before);
    }
}
static void grp_names(int arg)
{
    static const char *const fn[] = { "MoveFileExW.0", "MoveFileExW.REPLACE", "MoveFileExW.COPY_ALLOWED", "CreateHardLinkW", "ReplaceFileW.replaced", "ReplaceFileW.backup" }; int k, i, f, ex; (void)arg;
    for (ex = 0; ex < 2; ex++) for (k = 0; k < 6; k++) for (f = 0; f < 4; f++) for (i = 0; i < 10; i++) { WCHAR to[400], old[MAX_PATH * 2], th[MAX_PATH * 2]; char before[700]; if (ex && i != 0 && i != 3) continue; if (f == 1 || (f == 3 && nm[i].w[0] != ':')) continue; if (!CASE("%s.%s.%s%s", nm[i].n, fo[f], fn[k], ex ? ".there-x_exists" : "")) continue;
        fresh(1, ex); in_D(old, L"old"); in_D(th, L"there"); make_name(to, f, 0, nm[i].w); SetCurrentDirectoryW(f == 0 ? g_D : g_E); state(before, sizeof before, 0);
        if (k < 3) CALL(MoveFileExW(old, to, k)); else if (k == 3) CALL(CreateHardLinkW(to, old, NULL)); else if (k == 4) CALL(ReplaceFileW(to, old, NULL, 0, NULL, NULL)); else CALL(ReplaceFileW(th, old, to, 0, NULL, NULL)); show(0, before); }
}
static void grp_selfdel(int arg)
{
    static const char *const rn[] = { "FileRenameInfo", "FileRenameInfoEx.REPLACE", "FileRenameInfoEx.REPLACE_POSIX", "no_rename" }, *const dn[] = { "FileDispositionInfo", "FileDispositionInfoEx.DELETE", "FileDispositionInfoEx.DELETE_POSIX" }; int run, r, d; (void)arg; k_set = GET(g_k32, "SetFileInformationByHandle");
    for (run = 0; run < 2; run++) for (r = 0; r < 4; r++) for (d = 0; d < 3; d++) if (CASE("%s.%s.%s", run ? "a_running_program" : "a_file", rn[r], dn[d])) {
        WCHAR p[MAX_PATH * 2], own[MAX_PATH], c[MAX_PATH * 2 + 20]; char o[900] = ""; STARTUPINFOW si; PROCESS_INFORMATION pi; HANDLE h; DWORD fl = d == 1 ? 1 : 3; BOOLEAN yes = TRUE; memset(&pi, 0, sizeof pi); fresh(0, 0); in_D(p, L"old"); if (run) { DeleteFileW(p); in_D(p, L"self.exe"); GetModuleFileNameW(NULL, own, MAX_PATH); CopyFileW(own, p, FALSE); memset(&si, 0, sizeof si); si.cb = sizeof si; _snwprintf(c, MAX_PATH * 2 + 20, L"\"%ls\" sleep", p); sprintf(o, "start=%d ", CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)); Sleep(60); }
        if (r < 3) { h = CreateFileW(p, DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL); set_name(h, r == 0 ? 0 : r == 1 ? 3 : 4, L":x", NULL); sprintf(o + strlen(o), "rename=%lld(%lu) ", g_ret, g_ret ? 0 : g_err); CloseHandle(h); }
        h = CreateFileW(p, DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL); sprintf(o + strlen(o), "open=%s ", h == INVALID_HANDLE_VALUE ? "failed" : "1"); if (d == 0) CALL(k_set(h, 4, &yes, 1)); else CALL(k_set(h, 21, &fl, 4)); { LONGLONG a = g_ret; DWORD e = g_err; CloseHandle(h); state(o + strlen(o), 500, 0); if (run) { TerminateProcess(pi.hProcess, 0); WaitForSingleObject(pi.hProcess, 2000); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); Sleep(20); strcat(o, "| after the end of the program: "); state(o + strlen(o), 200, 0); } g_ret = a; g_err = e; } ROW("%s", o);
    }
}
static void grp_letters(int arg)
{
    static const struct { const char *n; const WCHAR *w; } to[] = { { "OLD", L"OLD" }, { "oLd", L"oLd" }, { "THERE_while_there_exists", L"THERE" } }; int i, v, f; (void)arg; nt_set = GET(g_nt, "NtSetInformationFile"); k_set = GET(g_k32, "SetFileInformationByHandle");
    for (i = 0; i < 3; i++) for (v = 0; v < 15; v++) for (f = 0; f < 3; f += 2) { WCHAR p[MAX_PATH * 2], q[400]; char before[700], a[700], c[40] = "-"; HANDLE h; struct { DWORD n; WCHAR w[MAX_PATH]; } fi; if (!CASE("%s.%s.%s", to[i].n, fo[f], va[v].n)) continue; fresh(1, 0); in_D(p, L"old"); make_name(q, f, va[v].nt, to[i].w); SetCurrentDirectoryW(f ? g_E : g_D); state(before, sizeof before, 0); h = CreateFileW(p, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); set_name(h, v, q, NULL);
        { LONGLONG r = g_ret; DWORD e = g_err; WCHAR *b; memset(&fi, 0, sizeof fi); if (GetFileInformationByHandleEx(h, FileNameInfo, &fi, sizeof fi)) { b = wcsrchr(fi.w, '\\'); narrow(b ? b + 1 : fi.w, c, 40); } CloseHandle(h); state(a, sizeof a, 0); g_ret = r; g_err = e; } if (va[v].nt) { g_err = SEED; ROWST("name_of_the_handle=%s in_D: %s", c, a); } else ROW("name_of_the_handle=%s in_D: %s", c, a); }
}
/* ==== 241 ==== */
static void grp_devname(int arg)
{
    static const struct { const char *n; const WCHAR *w; int full; } dv[] = { { "D-NUL", L"NUL", 1 }, { "NUL", L"NUL", 0 }, { "D-nul.txt", L"nul.txt", 1 }, { "D-com7", L"com7", 1 }, { "D-aux", L"aux", 1 }, { "com7", L"com7", 0 }, { "con", L"con", 0 }, { "conin", L"conin$", 0 }, { "conout", L"conout$", 0 }, { "D-missing-NUL", L"missing\\NUL", 1 }, { "D-NUL-backslash", L"NUL\\", 1 }, { "D-NUL-sub", L"NUL\\sub", 1 }, { "D-conout", L"conout$", 1 }, { "nul.txt", L"nul.txt", 0 }, { "D-NUL-colon", L"NUL:", 1 } };
    static const char *const fn[] = { "CreateSymbolicLinkW.2", "CreateSymbolicLinkW.3", "SHCreateDirectoryExW", "CreateDirectoryW", "ReplaceFileW.backup", "ReplaceFileW.backup.replaced_is_missing", "ReplaceFileW.backup.replacement_is_missing", "CreateHardLinkW", "CreateHardLinkW.existing_is_missing" }; HMODULE sh = LoadLibraryW(L"shell32.dll"); int k, i; (void)arg;
    for (k = 0; k < 9; k++) for (i = 0; i < 15; i++) { WCHAR p[MAX_PATH * 2], old[MAX_PATH * 2], th[MAX_PATH * 2]; char o[700]; if (k == 2 && !dv[i].full) continue; if (!CASE("%s.%s", fn[k], dv[i].n)) continue; fresh(1, 0); SetCurrentDirectoryW(g_D); in_D(old, L"old"); in_D(th, L"there"); if (dv[i].full) in_D(p, dv[i].w); else wcscpy(p, dv[i].w);
        if (k == 5) DeleteFileW(th); if (k == 6 || k == 8) DeleteFileW(old); SetLastError(0);
#define ZERO_CALL(e) do { SetLastError(0); g_ret = (e); g_err = GetLastError(); g_exc = 0; } while (0)
        switch (k) { case 0: ZERO_CALL(CreateSymbolicLinkW(p, old, 2)); break; case 1: ZERO_CALL(CreateSymbolicLinkW(p, g_D, 3)); break; case 2: ZERO_CALL(((int (WINAPI *)(HWND, const WCHAR *, void *))GET(sh, "SHCreateDirectoryExW"))(NULL, p, NULL)); break; case 3: ZERO_CALL(CreateDirectoryW(p, NULL)); break; case 7: case 8: ZERO_CALL(CreateHardLinkW(p, old, NULL)); break; default: ZERO_CALL(ReplaceFileW(th, old, p, 0, NULL, NULL)); }
        state(o, sizeof o, 0); ROW("last_error=%lu in_D: %s", g_err, o); { WCHAR q[MAX_PATH * 2 + 8]; _snwprintf(q, MAX_PATH * 2 + 8, L"\\\\?\\%ls\\%ls", g_D, dv[i].w); SetFileAttributesW(q, FILE_ATTRIBUTE_NORMAL); if (!DeleteFileW(q)) RemoveDirectoryW(q); } }
}
static void grp_lzopen(int arg)
{
    static const struct { const char *n; UINT m; } md[] = { { "OF_READ", OF_READ }, { "OF_WRITE", OF_WRITE }, { "OF_READWRITE", OF_READWRITE }, { "OF_CREATE", OF_CREATE }, { "OF_DELETE", OF_DELETE }, { "OF_EXIST", OF_EXIST } }; static const char *const sn[] = { "only_the_packed_name", "x.txt_held_without_sharing", "both.x.txt_held_without_sharing", "both", "none" }; HMODULE l = LoadLibraryW(L"lz32.dll"); PF(INT, (WINAPI *lz))(char *, OFSTRUCT *, WORD) = GET(l, "LZOpenFileA"); PF(void, (WINAPI *lc))(INT) = GET(l, "LZClose"); int s, i; (void)arg; if (!lz) { INFO("LZOpenFileA", "missing"); return; }
    for (s = 0; s < 5; s++) for (i = 0; i < 6; i++) if (CASE("LZOpenFileA.%s.%s", sn[s], md[i].n)) { WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2]; char a[MAX_PATH * 2], b[700], o[700], *z; HANDLE h = NULL; OFSTRUCT of; fresh(0, 0); in_D(p, L"old"); DeleteFileW(p); in_D(p, L"x.txt"); in_D(q, L"x.tx_"); if (s == 0 || s == 2 || s == 3) put_text(q, "PACKED"); if (s >= 1 && s <= 3) put_text(p, "PLAIN"); state(b, sizeof b, 0); if (s == 1 || s == 2) h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); WideCharToMultiByte(CP_ACP, 0, p, -1, a, sizeof a, NULL, NULL); memset(&of, 0x55, sizeof of);
        CALL(lz(a, &of, (WORD)md[i].m)); if (g_ret >= 0) lc((INT)g_ret); if (h) CloseHandle(h); { DWORD e = g_err; of.szPathName[OFS_MAXPATHNAME - 1] = 0; z = strrchr(of.szPathName, '\\'); state(o, sizeof o, 0); if (g_ret > 0) g_ret = 1; g_err = e; } ROW("cBytes=%u nErrCode=%u szPathName=%s in_D: %s", of.cBytes, of.nErrCode, z ? z + 1 : "without_a_directory", strcmp(o, b) ? o : "nothing_changed"); }
}
/* ==== 229 ==== */
typedef struct { IUnknownVtbl *v; int id; } Unk; static char u_log[400];
static HRESULT WINAPI u_qi(IUnknown *t, REFIID r, void **o) { (void)r; *o = t; return S_OK; }
static ULONG WINAPI u_add(IUnknown *t) { snprintf(u_log + strlen(u_log), sizeof u_log - strlen(u_log), "+%d ", ((Unk *)t)->id); return 5; }
static ULONG WINAPI u_rel(IUnknown *t) { snprintf(u_log + strlen(u_log), sizeof u_log - strlen(u_log), "-%d ", ((Unk *)t)->id); return 5; }
static IUnknownVtbl u_v = { u_qi, u_add, u_rel };
static void grp_overlap(int arg)
{
    static const char *const kn[] = { "BSTR", "VARIANT_of_BSTR", "IUnknown", "VARIANT_of_IUnknown" }, *const dn[] = { "target_one_cell_above", "target_two_cells_above", "target_one_cell_below", "target_two_cells_below", "the_same_cells" }; static const int from[] = { 0, 0, 1, 2, 0 }, at[] = { 1, 2, 0, 0, 0 }; int k, d, i; (void)arg;
    for (k = 0; k < 4; k++) for (d = 0; d < 5; d++) if (CASE("SafeArrayCopyData.%s.%s", kn[k], dn[d])) {
        static Unk un[6]; BSTR b[6]; void *cell[6]; VARIANT vc[6]; SAFEARRAY *s, *t; VARTYPE vt = k == 0 ? VT_BSTR : k == 2 ? VT_UNKNOWN : VT_VARIANT; char o[600] = ""; memset(vc, 0, sizeof vc); u_log[0] = 0;
        for (i = 0; i < 6; i++) { WCHAR w[8]; _snwprintf(w, 8, L"%c%c", L'a' + i, L'a' + i); un[i].v = &u_v; un[i].id = i; if (k < 2) b[i] = SysAllocString(w); if (k == 0) cell[i] = b[i]; if (k == 2) cell[i] = &un[i]; vc[i].vt = k == 1 ? VT_BSTR : VT_UNKNOWN; if (k == 1) vc[i].bstrVal = b[i]; else vc[i].punkVal = (IUnknown *)&un[i]; }
        s = SafeArrayCreateVector(vt, 0, 4); t = SafeArrayCreateVector(vt, 0, 4); if (k & 1) { s->pvData = vc + from[d]; t->pvData = vc + at[d]; } else { s->pvData = cell + from[d]; t->pvData = cell + at[d]; }
        CALL(SafeArrayCopyData(s, t)); for (i = 0; i < 6; i++) { if (k < 2) { BSTR x = k ? vc[i].bstrVal : cell[i]; char c[20] = "NULL"; if (x) narrow(x, c, 6); snprintf(o + strlen(o), sizeof o - strlen(o), "%s%s ", c, x == b[i] ? "" : "(new_pointer)"); } else { Unk *x = k == 2 ? cell[i] : (Unk *)vc[i].punkVal; snprintf(o + strlen(o), sizeof o - strlen(o), "%d ", x ? x->id : -1); } } g_err = SEED; ROWST("cells: %s%s%s", o, u_log[0] ? "calls: " : "", u_log); NEXT_PROCESS();
    }
}
/* ==== 222: the 32-bit callback ==== */
#ifndef _WIN64
typedef struct { LONG count, after_set; ULONG pc, sp, esp_, eax_, ecx_, edx_, disabled; LONG status, status_off, done; ULONG ret_eip; } Cb;
static int cb_child(const char *name, int kind)
{
    HANDLE m = OpenFileMappingA(FILE_MAP_ALL_ACCESS, FALSE, name); Cb *s = m ? MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *s) : NULL; BYTE *c = VirtualAlloc(NULL, 4096, MEM_COMMIT | MEM_RESERVE, PAGE_EXECUTE_READWRITE); int n = 0, i; ULONG in[4] = { 0, 0, 0, 0 }, len; PF(NTS, (WINAPI *sip))(HANDLE, ULONG, void *, ULONG) = GET(GetModuleHandleW(L"ntdll.dll"), "NtSetInformationProcess"); PF(NTS, (WINAPI *cl))(HANDLE) = GET(GetModuleHandleW(L"ntdll.dll"), "NtClose"); if (!s || !c) return 9;
#define B(...) do { static const BYTE b_[] = { __VA_ARGS__ }; memcpy(c + n, b_, sizeof b_); n += sizeof b_; } while (0)
#define A(field) do { ULONG a_ = (ULONG)(ULONG_PTR)&s->field; memcpy(c + n, &a_, 4); n += 4; } while (0)
    B(0x9C, 0x60, 0xFF, 0x05); A(count); B(0x83, 0x3D); A(count); B(0x01, 0x75, 0x4F);                       /* pushfd; pushad; inc count; the first time: */
    i = n; B(0x64, 0xA1, 0xB0, 0x01, 0, 0, 0xA3); A(pc); B(0x64, 0xA1, 0xB4, 0x01, 0, 0, 0xA3); A(sp); B(0x64, 0xA1, 0xB8, 0x01, 0, 0, 0xA3); A(disabled); B(0x8D, 0x44, 0x24, 0x24, 0xA3); A(esp_); B(0x8B, 0x44, 0x24, 0x1C, 0xA3); A(eax_); B(0x8B, 0x44, 0x24, 0x18, 0xA3); A(ecx_); B(0x8B, 0x44, 0x24, 0x14, 0xA3); A(edx_); c[i - 1] = (BYTE)(n - i);
    B(0x61, 0x9D, 0x64, 0xFF, 0x25, 0xB0, 0x01, 0, 0);                                                      /* popad; popfd; jmp fs:[1B0h] (InstrumentationCallbackPreviousPc) */
    len = kind == 0 ? 4 : kind == 3 ? 16 : kind == 4 ? 8 : 12; in[kind == 0 || kind == 2 || kind == 4 ? 0 : 2] = (ULONG)(ULONG_PTR)c; if (kind == 5) in[0] = 1;
    s->status = 0x103; s->status = sip(GetCurrentProcess(), 40, in, len); s->after_set = s->count; for (i = 0; i < 5; i++) cl((HANDLE)(ULONG_PTR)0x13574); memset(in, 0, sizeof in); s->status_off = sip(GetCurrentProcess(), 40, in, len); s->done = 1; return 0;
}
static const char *where(ULONG a) { static char b[4][40]; static int k; char *r = b[k++ & 3]; HMODULE m; WCHAR w[MAX_PATH], *p; if (!a) return "0"; if (!GetModuleHandleExW(6, (WCHAR *)(ULONG_PTR)a, &m) || !GetModuleFileNameW(m, w, MAX_PATH)) return "elsewhere"; p = wcsrchr(w, '\\'); narrow(p ? p + 1 : w, r, 30); if (strlen(r) > 4 && !_stricmp(r + strlen(r) - 4, ".exe")) strcpy(r, "the_program"); return r; }
#endif
static void grp_cb32(int arg)
{
    PF(NTS, (WINAPI *sip))(HANDLE, ULONG, void *, ULONG) = GET(g_nt, "NtSetInformationProcess"); PF(NTS, (WINAPI *qip))(HANDLE, ULONG, void *, ULONG, ULONG *) = GET(g_nt, "NtQueryInformationProcess"); void *z = NULL; char out[16]; ULONG r = 77; (void)arg;
    if (CASE("instrcb_1296.NULL.length_4")) { CALL(sip(GetCurrentProcess(), 40, NULL, 4)); ROWST("-"); } if (CASE("NULL.length_of_a_pointer")) { CALL(sip(GetCurrentProcess(), 40, NULL, sizeof(void *))); ROWST("-"); } if (CASE("NULL.length_2")) { CALL(sip(GetCurrentProcess(), 40, NULL, 2)); ROWST("-"); }
    if (CASE("instrcb_1297.bad_handle")) { CALL(sip((HANDLE)(ULONG_PTR)0x1234, 40, &z, sizeof z)); ROWST("-"); } if (CASE("bad_handle.length_2")) { CALL(sip((HANDLE)(ULONG_PTR)0x1234, 40, &z, 2)); ROWST("-"); } if (CASE("instrcb_1299.NtQueryInformationProcess")) { CALL(qip(GetCurrentProcess(), 40, out, sizeof out, &r)); ROWST("returned_length=%lu", r); }
#ifndef _WIN64
    { static const char *const kn[] = { "instrcb_1290.pointer.length_4", "instrcb_1291.0_0_pointer.length_12", "pointer_0_0.length_12", "instrcb_1293.0_0_pointer_0.length_16", "instrcb_1292.pointer_0.length_8", "1_0_pointer.length_12" }; int k; for (k = 0; k < 6; k++) if (CASE("callback.%s", kn[k])) {
        char nn[60]; WCHAR own[MAX_PATH], c[MAX_PATH + 100]; HANDLE m; Cb *s; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD x = 0; sprintf(nn, "Local\\q1440cb_%lu_%d", GetCurrentProcessId(), k); m = CreateFileMappingA(INVALID_HANDLE_VALUE, NULL, PAGE_READWRITE, 0, 4096, nn); s = MapViewOfFile(m, FILE_MAP_ALL_ACCESS, 0, 0, sizeof *s); memset(s, 0, sizeof *s); GetModuleFileNameW(NULL, own, MAX_PATH); _snwprintf(c, MAX_PATH + 100, L"\"%ls\" cbchild %hs %d", own, nn, k); memset(&si, 0, sizeof si); si.cb = sizeof si;
        if (!CreateProcessW(NULL, c, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { SKIPROW("no_child"); continue; } if (WaitForSingleObject(pi.hProcess, 3000)) TerminateProcess(pi.hProcess, 0x77); WaitForSingleObject(pi.hProcess, 1000); GetExitCodeProcess(pi.hProcess, &x); CloseHandle(pi.hProcess); CloseHandle(pi.hThread); g_ret = s->status; g_exc = 0; g_err = SEED;
        ROWST("exit_code=%lX callback_ran=%s first_in_the_call_itself=%s finished=%ld off=%08lX first: TEB_1B0=%s TEB_1B4=%s TEB_1B8=%lX eax=%lX ecx=%s edx=%s", x, s->count == 0 ? "never" : s->count < 7 ? "up_to_6_times" : "7_times_or_more", s->after_set ? "yes" : "no", s->done, (unsigned long)s->status_off, where(s->pc), s->sp == s->esp_ ? "esp" : s->sp ? "another_value" : "0", s->disabled, s->eax_, where(s->ecx_), where(s->edx_)); UnmapViewOfFile(s); CloseHandle(m); } }
#endif
}
/* ==== 224 ==== */
static void grp_decode(int arg)
{
    HMODULE cr = LoadLibraryW(L"crypt32.dll"), dh = LoadLibraryW(L"dhcpcsvc.dll"), ip = LoadLibraryW(L"iphlpapi.dll"); PF(BOOL, (WINAPI *de))(DWORD, LPCSTR, const BYTE *, DWORD, DWORD, void *, DWORD *) = GET(cr, "CryptDecodeObject"); int i, n; (void)arg;
    for (i = 1; i <= 116; i++) for (n = 1; n < 9; n += 7) { int id = i <= 106 ? i : 499 + (i - 107); DWORD z = 7; if (CASE("CryptDecodeObject.type_%d.NULL.length_%d", id, n)) { CALL(de(X509_ASN_ENCODING | PKCS_7_ASN_ENCODING, (LPCSTR)(ULONG_PTR)id, NULL, (DWORD)n, 0, NULL, &z)); { DWORD e = g_err; g_err = SEED; ROW("last_error=%08lX size=%lu", e, z); } } }
    { typedef struct { ULONG n; void *p; } Arr; PF(DWORD, (WINAPI *rq))(DWORD, void *, WCHAR *, void *, Arr, Arr, BYTE *, DWORD *, WCHAR *) = dh ? GET(dh, "DhcpRequestParams") : NULL; PF(ULONG, (WINAPI *ga))(ULONG, ULONG, void *, IP_ADAPTER_ADDRESSES *, ULONG *) = ip ? GET(ip, "GetAdaptersAddresses") : NULL; IP_ADAPTER_ADDRESSES *aa = malloc(60000), *x; ULONG l = 60000, rc = ga ? ga(AF_INET, 0, NULL, aa, &l) : 1; int k = 0;
      if (!rq || rc) INFO("adapters", "error=%lu", rc); else for (x = aa; x && k < 4; x = x->Next, k++) { int j; Arr no = { 0, NULL }; BYTE out[64]; DWORD z; char t[60]; char a[10] = ""; narrow(x->FriendlyName, t, 60); strncpy(a, t, 8); a[8] = 0; for (j = 0; j < 3; j++) if (CASE("DhcpRequestParams.adapter_%d.%s", k, j == 0 ? "FriendlyName" : j == 1 ? "AdapterName" : "a_name_that_does_not_exist")) { WCHAR nmw[200]; if (j == 0) wcsncpy(nmw, x->FriendlyName, 199); else if (j == 1) MultiByteToWideChar(CP_ACP, 0, x->AdapterName, -1, nmw, 199); else wcscpy(nmw, L"q1440 none"); nmw[199] = 0; z = sizeof out; CALL(rq(2, NULL, nmw, NULL, no, no, out, &z, NULL)); ROW("if_type=%lu up=%d name_begins_with_Ethernet=%d", x->IfType, x->OperStatus == 1, !strcmp(a, "Ethernet")); } } free(aa); }
}
#ifndef Q215_PART
static const Group groups[] = { { "cb32", grp_cb32, 0, 0, 10000 }, { "selfdel", grp_selfdel, 0, 0, 10000 }, { "letters", grp_letters, 0, 0, 10000 }, { "devname", grp_devname, 0, 0, 10000 }, { "lzopen", grp_lzopen, 0, 0, 8000 }, { "overlap", grp_overlap, 0, 0, 10000 }, { "decode", grp_decode, 0, 0, 12000 }, { "names", grp_names, 0, 0, 20000 }, { "stream", grp_setname, 1, 0, 20000 }, { "setname", grp_setname, 0, 0, 30000 } };
int main(int argc, char **argv)
{
    (void)guarded; (void)grp_env; if (argc == 2 && !strcmp(argv[1], "sleep")) { Sleep(4000); return 0; }
#ifndef _WIN64
    if (argc == 4 && !strcmp(argv[1], "cbchild")) return cb_child(argv[2], atoi(argv[3]));
#endif
    return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440streams");
}
#endif
