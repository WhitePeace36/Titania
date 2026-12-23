/*
 * sweep237_oracle.c - suite "q1440names2": question 235, second addition.
 *   from     (a) (d) MoveFileExW, CreateHardLinkW and ReplaceFileW from the stream old:s and into a directory that is missing
 *   colon    (b) a new name ":x" while old:x is there: empty or with 2 bytes, held open or not, from the file and from the stream old:s
 *   after    (c) (e) name and id of the handle behind such a rename; ":x" on the handle of a directory
 * A row shows what is in the directory afterwards. Helpers: sweep215_oracle.c. Frame and output: see q1440.h.
 */
#define Q215_PART
#include "sweep215_oracle.c"
static void init(void) { nt_set = GET(g_nt, "NtSetInformationFile"); k_set = GET(g_k32, "SetFileInformationByHandle"); }
static void old_s(void) { WCHAR p[MAX_PATH * 2]; in_D(p, L"old:s"); put_text(p, "SS"); }
static void grp_from(int arg)
{
    static const struct { const char *n; const WCHAR *w; } to[] = { { "new", L"new" }, { "old-t", L"old:t" }, { "-t", L":t" }, { "there", L"there" }, { "there-t", L"there:t" }, { "missing_there-x", L"missing\\there:x" }, { "missing_there", L"missing\\there" } }; static const char *const fn[] = { "MoveFileExW.0", "MoveFileExW.REPLACE", "MoveFileExW.COPY_ALLOWED", "MoveFileExW.REPLACE_COPY_ALLOWED", "CreateHardLinkW", "ReplaceFileW" }; int s, f, k, i; (void)arg; init();
    for (s = 0; s < 2; s++) for (f = 0; f < 2; f++) for (k = 0; k < 6; k++) for (i = 0; i < 7; i++) { WCHAR a[MAX_PATH * 2], b[MAX_PATH * 2]; char before[700]; if (!s && i < 5) continue; if (!CASE("%s_to_%s.%s.%s", s ? "old-s" : "old", to[i].n, f ? "full_paths" : "alone_in_D", fn[k])) continue;
        fresh(1, 0); old_s(); if (f) { in_D(a, s ? L"old:s" : L"old"); in_D(b, to[i].w); } else { wcscpy(a, s ? L"old:s" : L"old"); wcscpy(b, to[i].w); } SetCurrentDirectoryW(f ? g_E : g_D); state(before, sizeof before, 0); if (k < 4) CALL(MoveFileExW(a, b, k)); else if (k == 4) CALL(CreateHardLinkW(b, a, NULL)); else CALL(ReplaceFileW(b, a, NULL, 0, NULL, NULL)); show(0, before); }
}
static void grp_colon(int arg)
{
    static const char *const xn[] = { "no_old-x", "old-x_empty", "old-x_2_bytes" }, *const hn[] = { "", ".held_open_sharing_all", ".held_open_without_delete_sharing" }; int v, x, o, s; (void)arg; init();
    for (s = 0; s < 2; s++) for (x = 0; x < 3; x++) for (o = 0; o < 3; o++) for (v = 0; v < 10; v++) { WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2]; char before[700]; HANDLE h, k = NULL; if (!x && o) continue; if (!CASE("%s.%s%s.%s", s ? "from_old-s" : "from_old", xn[x], hn[o], va[v].n)) continue;
        fresh(1, 0); if (s) old_s(); in_D(q, L"old:x"); if (x) put_text(q, x == 1 ? "" : "XX"); if (o) k = CreateFileW(q, GENERIC_READ, o == 1 ? 7 : 3, NULL, OPEN_EXISTING, 0, NULL); SetCurrentDirectoryW(g_E); state(before, sizeof before, 0); in_D(p, s ? L"old:s" : L"old"); h = CreateFileW(p, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE || (o && k == INVALID_HANDLE_VALUE)) { SKIPROW("no_handle"); continue; }
        set_name(h, v, L":x", NULL); { LONGLONG r = g_ret; DWORD e = g_err; CloseHandle(h); if (k) CloseHandle(k); g_ret = r; g_err = e; } show(va[v].nt, before); }
}
static ULONGLONG id_of(HANDLE h) { BY_HANDLE_FILE_INFORMATION i; if (!GetFileInformationByHandle(h, &i)) return 0; return (ULONGLONG)i.nFileIndexHigh << 32 | i.nFileIndexLow; }
static const char *name_of(HANDLE h) { static char c[4][80]; static int k; char *r = c[k++ & 3]; static union { FILE_NAME_INFO i; WCHAR room[600]; } u; WCHAR w[500], *t; if (!GetFileInformationByHandleEx(h, FileNameInfo, &u, sizeof u)) { sprintf(r, "error_%lu", GetLastError()); return r; } memcpy(w, u.i.FileName, u.i.FileNameLength < 990 ? u.i.FileNameLength : 990); w[(u.i.FileNameLength < 990 ? u.i.FileNameLength : 990) / 2] = 0; t = wcsrchr(w, '\\'); narrow(t ? t + 1 : w, r, 80); return r; }
static const char *final_of(HANDLE h) { static char c[4][80]; static int k; char *r = c[k++ & 3]; WCHAR w[600], *t; DWORD n = GetFinalPathNameByHandleW(h, w, 600, 0); if (!n || n >= 600) { sprintf(r, "error_%lu", GetLastError()); return r; } t = wcsrchr(w, '\\'); narrow(t ? t + 1 : w, r, 80); return r; }
static void grp_after(int arg)
{
    static const struct { const char *n; const WCHAR *from, *to; } t[] = { { "old_to_-x", L"old", L":x" }, { "old-s_to_-t", L"old:s", L":t" }, { "old-s_to_--DATA", L"old:s", L"::$DATA" }, { "old_to_new", L"old", L"new" } }; static const int vs[] = { 0, 1, 2, 3, 4, 5, 6, 7, 8, 9 }; int i, v; (void)arg; init();
    for (i = 0; i < 4; i++) for (v = 0; v < 10; v++) { WCHAR p[MAX_PATH * 2], to[400]; HANDLE h, h2; ULONGLONG a, b, c; char n0[80], o[700]; LONGLONG r; DWORD e, x; if (!CASE("%s.%s", t[i].n, va[vs[v]].n)) continue; fresh(1, 0); old_s(); SetCurrentDirectoryW(g_E); in_D(p, t[i].from); h = CreateFileW(p, GENERIC_READ | DELETE | SYNCHRONIZE, 7, NULL, OPEN_EXISTING, 0, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_handle"); continue; } a = id_of(h); strcpy(n0, name_of(h));
        if (i == 3) make_name(to, 2, va[vs[v]].nt, t[i].to); else wcscpy(to, t[i].to); set_name(h, vs[v], to, NULL); r = g_ret; e = g_err; x = g_exc; b = id_of(h); in_D(p, L"old"); h2 = CreateFileW(p, 0, 7, NULL, OPEN_EXISTING, 0, NULL); c = h2 == INVALID_HANDLE_VALUE ? 0 : id_of(h2); if (h2 != INVALID_HANDLE_VALUE) CloseHandle(h2);
        { const char *nn = name_of(h), *ff = final_of(h); char bytes[8] = ""; DWORD n = 0; SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, bytes, 6, &n, NULL); bytes[n] = 0; state(o, sizeof o, 0); g_ret = r; g_err = va[vs[v]].nt ? SEED : e; g_exc = x; (va[vs[v]].nt ? ROWST : ROW)("name_before=%s name_after=%s final_path=%s id_of_the_handle=%s id_of_old=%s the_handle_reads=%s; %s", n0, nn, ff, b == a ? "the_same" : b ? "another" : "none", !c ? "no_file" : c == a ? "the_same" : "another", bytes, o); } CloseHandle(h); }
    for (v = 0; v < 10; v++) for (i = 0; i < 2; i++) { WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2]; HANDLE h; LONGLONG r; DWORD e, x; char o[700]; if (!CASE("directory_to_%s.%s", i ? "--INDEX" : "-x", va[v].n)) continue; fresh(1, 0); in_D(p, L"sub"); CreateDirectoryW(p, NULL); SetCurrentDirectoryW(g_E); h = CreateFileW(p, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, 7, NULL, OPEN_EXISTING, FILE_FLAG_BACKUP_SEMANTICS, NULL); if (h == INVALID_HANDLE_VALUE) { SKIPROW("no_handle"); continue; }
        set_name(h, v, i ? L"::$INDEX_ALLOCATION" : L":x", NULL); r = g_ret; e = g_err; x = g_exc; { const char *nn = name_of(h); CloseHandle(h); state(o, sizeof o, 0); in_D(q, L"sub:x"); snprintf(o + strlen(o), sizeof o - strlen(o), "sub-x=%s", text_of(q)); g_ret = r; g_err = va[v].nt ? SEED : e; g_exc = x; (va[v].nt ? ROWST : ROW)("name_after=%s; %s", nn, o); } }
}
#ifndef Q237_PART
static const Group groups[] = { { "from", grp_from, 0, 0, 25000 }, { "colon", grp_colon, 0, 0, 30000 }, { "after", grp_after, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)guarded; (void)grp_env; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440names2"); }
#endif
