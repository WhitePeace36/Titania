/*
 * sweep222_oracle.c - suite "q1440devs2": question 283 and its additions, device names and files under several names.
 *   crt      remove, _unlink, _rmdir, _mkdir, _access, _chmod, rename and the wide forms in ucrtbase.dll and msvcrt.dll with device names
 *   win32    DeleteFileW ... GetFileAttributesW with device names, alone and in a folder
 *   move     MoveFileExW onto NUL, also delayed until the next start
 *   backup   ReplaceFileW with the replacement, the replaced file, or one of their other names as backup
 *   lzopenw  LZOpenFileW and OpenFile: only the packed file, or the plain file held
 * Frame and output: see q1440.h; the directory helpers are those of sweep215_oracle.c.
 */
#define groups groups215
#define main main215
#include "sweep215_oracle.c"
#undef groups
#undef main
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
#define SAY(...) snprintf(o + strlen(o), sizeof o - strlen(o), __VA_ARGS__)
static int throwaway(void) { char v[8] = ""; if (GetEnvironmentVariableA("GITHUB_ACTIONS", v, 8) && !strcmp(v, "true")) return 1; return GetEnvironmentVariableA("Q1440_THROWAWAY", v, 8) && !strcmp(v, "1"); }
static const char *const dn[] = { "ucrtbase", "msvcrt" };
static void to_a(const WCHAR *w, char *a) { WideCharToMultiByte(CP_ACP, 0, w, -1, a, MAX_PATH * 2, NULL, NULL); }
static void grp_crt(int arg)
{
    static const struct { const char *n; int wide, args, mode; } fn[] = { { "remove", 0, 1, 0 }, { "_unlink", 0, 1, 0 }, { "_rmdir", 0, 1, 0 }, { "_mkdir", 0, 1, 0 }, { "_access", 0, 2, 0 }, { "_access", 0, 2, 2 }, { "_access", 0, 2, 4 }, { "_access", 0, 2, 6 }, { "_chmod", 0, 2, 0400 }, { "_chmod", 0, 2, 0600 }, { "_wremove", 1, 1, 0 }, { "_wunlink", 1, 1, 0 }, { "_wrmdir", 1, 1, 0 }, { "_wmkdir", 1, 1, 0 }, { "_waccess", 1, 2, 0 }, { "_waccess", 1, 2, 2 }, { "_waccess", 1, 2, 6 }, { "_wchmod", 1, 2, 0600 }, { "rename.from", 0, 3, 0 }, { "rename.to", 0, 3, 1 }, { "_wrename.from", 1, 3, 0 }, { "_wrename.to", 1, 3, 1 } };
    static const struct { const char *n; const WCHAR *w; int full; } nm[] = { { "NUL", L"NUL", 0 }, { "nul", L"nul", 0 }, { "D-nul", L"nul", 1 }, { "D-missing-nul", L"missing\\nul", 1 }, { "nul.txt", L"nul.txt", 0 }, { "NUL-colon", L"NUL:", 0 }, { "con", L"con", 0 }, { "conin", L"conin$", 0 }, { "conout", L"CONOUT$", 0 }, { "com7", L"com7", 0 }, { "D-con", L"con", 1 }, { "dot-NUL", L"\\\\.\\NUL", 0 } }; HMODULE m[2]; int d, f, i; (void)arg; m[0] = LoadLibraryA("ucrtbase.dll"); m[1] = LoadLibraryA("msvcrt.dll");
    for (d = 0; d < 2; d++) for (f = 0; f < 22; f++) for (i = 0; i < 12; i++) if (CASE("%s.%s%s.%s", dn[d], fn[f].n, fn[f].args == 2 ? (const char *[]){ "(0)", "(2)", "(4)", "(6)", "(0400)", "(0600)" }[fn[f].mode == 0400 ? 4 : fn[f].mode == 0600 ? 5 : fn[f].mode / 2] : "", nm[i].n)) {
        char e[40], a[MAX_PATH * 2], other[MAX_PATH * 2], b[700], o[700]; WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2]; void *x; int en, de; PF(int *, (__cdecl *ge))(void) = GET(m[d], "_errno"); PF(ULONG *, (__cdecl *gd))(void) = GET(m[d], "__doserrno"); strcpy(e, fn[f].n); if (strchr(e, '.')) *strchr(e, '.') = 0; x = GET(m[d], e); if (!x) { SKIPROW("no_export"); continue; }
        fresh(1, 0); SetCurrentDirectoryW(g_D); if (nm[i].full) in_D(p, nm[i].w); else wcscpy(p, nm[i].w); to_a(p, a); in_D(q, L"there"); to_a(q, other); state(b, sizeof b, 0); *ge() = 0; *gd() = 0;
        if (fn[f].args == 1) { if (fn[f].wide) CALL(((int (__cdecl *)(const WCHAR *))x)(p)); else CALL(((int (__cdecl *)(const char *))x)(a)); } else if (fn[f].args == 2) { if (fn[f].wide) CALL(((int (__cdecl *)(const WCHAR *, int))x)(p, fn[f].mode)); else CALL(((int (__cdecl *)(const char *, int))x)(a, fn[f].mode)); }
        else if (fn[f].wide) CALL(((int (__cdecl *)(const WCHAR *, const WCHAR *))x)(fn[f].mode ? q : p, fn[f].mode ? p : q)); else CALL(((int (__cdecl *)(const char *, const char *))x)(fn[f].mode ? other : a, fn[f].mode ? a : other));
        en = *ge(); de = (int)*gd(); state(o, sizeof o, 0); g_err = SEED; ROW("errno=%d _doserrno=%d in_D: %s", en, de, strcmp(o, b) ? o : "nothing_changed"); { WCHAR z[MAX_PATH * 2 + 8]; _snwprintf(z, MAX_PATH * 2 + 8, L"\\\\?\\%ls\\%ls", g_D, nm[i].w); if (!DeleteFileW(z)) RemoveDirectoryW(z); } }
}
static void grp_win32(int arg)
{
    static const WCHAR *const nm[] = { L"CONIN$", L"CONOUT$", L"CON", L"PRN", L"AUX", L"COM7", L"LPT1", L"NUL", L"NUL:", L"nul.txt" }; static const char *const fn[] = { "DeleteFileW", "RemoveDirectoryW", "MoveFileExW.from", "MoveFileExW.from.COPY_ALLOWED", "SetFileAttributesW.NORMAL", "SetFileAttributesW.READONLY", "GetFileAttributesW", "GetFileAttributesExW", "FindFirstFileW", "GetFullPathNameW" }, *const wn[] = { "alone", "in_a_folder", "in_a_missing_folder" }; int f, i, w; (void)arg;
    for (f = 0; f < 10; f++) for (w = 0; w < 3; w++) for (i = 0; i < 10; i++) { char c[20], o[700], b[700], x[80] = ""; WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2]; LONGLONG r; DWORD e, ex; WIN32_FILE_ATTRIBUTE_DATA fa; WIN32_FIND_DATAW fd; narrow(nm[i], c, 20); if (c[strlen(c) - 1] == ':') strcpy(c, "NUL-colon"); if (!CASE("%s.%s.%s", fn[f], wn[w], c)) continue; fresh(1, 0); SetCurrentDirectoryW(g_D); if (w == 0) wcscpy(p, nm[i]); else { WCHAR t[60]; _snwprintf(t, 60, L"%ls%ls", w == 2 ? L"missing\\" : L"", nm[i]); in_D(p, t); } in_D(q, L"moved"); state(b, sizeof b, 0); memset(&fa, 0x55, sizeof fa);
        switch (f) { case 0: CALL(DeleteFileW(p)); break; case 1: CALL(RemoveDirectoryW(p)); break; case 2: CALL(MoveFileExW(p, q, 0)); break; case 3: CALL(MoveFileExW(p, q, MOVEFILE_COPY_ALLOWED | MOVEFILE_REPLACE_EXISTING)); break; case 4: CALL(SetFileAttributesW(p, FILE_ATTRIBUTE_NORMAL)); break; case 5: CALL(SetFileAttributesW(p, FILE_ATTRIBUTE_READONLY)); break; case 6: CALL((LONG)GetFileAttributesW(p)); break; case 7: CALL(GetFileAttributesExW(p, GetFileExInfoStandard, &fa)); break;
        case 8: { HANDLE h; CALL((h = FindFirstFileW(p, &fd)) != INVALID_HANDLE_VALUE); if (g_ret) { char n1[40]; narrow(fd.cFileName, n1, 40); sprintf(x, "name=%s attributes=%lX ", n1, fd.dwFileAttributes); FindClose(h); } break; } default: { WCHAR full[MAX_PATH * 2] = L"", *z; char n1[40]; size_t dl = wcslen(g_D); CALL(GetFullPathNameW(p, MAX_PATH * 2, full, &z) != 0); narrow(!wcsncmp(full, g_D, dl) ? full + dl : full, n1, 40); sprintf(x, "%s%s ", !wcsncmp(full, g_D, dl) ? "D" : "", n1); } }
        r = g_ret; e = g_err; ex = g_exc; if (f == 7 && r) sprintf(x, "attributes=%lX size=%lu ", fa.dwFileAttributes, fa.nFileSizeLow); state(o, sizeof o, 0); g_ret = r; g_err = e; g_exc = ex; ROW("%sin_D: %s", x, strcmp(o, b) ? o : "nothing_changed"); }
}
/* the last two strings of PendingFileRenameOperations, without the directory */
static void pending(char *o, size_t size, DWORD *count) { static WCHAR v[60000]; DWORD n = sizeof v - 4, i, c = 0, at[4] = { 0 }; HKEY k; LONG e; o[0] = 0; *count = 0; if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Control\\Session Manager", 0, KEY_READ, &k)) { strcpy(o, "no_key"); return; } memset(v, 0, sizeof v); e = RegQueryValueExW(k, L"PendingFileRenameOperations", NULL, NULL, (BYTE *)v, &n); RegCloseKey(k); if (e) { sprintf(o, "no_value"); return; }
    for (i = 0; i < n / 2; c++) { at[c & 3] = i; i += (DWORD)wcslen(v + i) + 1; } if (c && !v[at[(c - 1) & 3]] && (c & 1)) c--; *count = c; for (i = c >= 2 ? c - 2 : 0; i < c; i++) { const WCHAR *s = v + at[i & 3], *b = wcsrchr(s, '\\'); char t[60], pre[12]; narrow(s, pre, 6); narrow(b ? b + 1 : s, t, 60); snprintf(o + strlen(o), size - strlen(o), "[%s...%s]", s[0] ? pre : "", s[0] ? t : "empty"); } }
static void grp_move(int arg)
{
    static const struct { const char *n; const WCHAR *w; int full; } to[] = { { "D-NUL", L"NUL", 1 }, { "NUL", L"NUL", 0 }, { "D-nul.txt", L"nul.txt", 1 }, { "D-con", L"con", 1 }, { "com7", L"com7", 0 }, { "NULL", NULL, 0 }, { "D-new", L"new", 1 }, { "D-there", L"there", 1 }, { "D-missing-new", L"missing\\new", 1 } }; static const struct { const char *n; DWORD f; } fl[] = { { "0", 0 }, { "REPLACE", 1 }, { "COPY_ALLOWED", 2 }, { "DELAY", 4 }, { "DELAY_REPLACE", 5 }, { "WRITE_THROUGH", 8 }, { "REPLACE_COPY_WRITE_THROUGH", 11 } }; int f, i, s; (void)arg;
    if (!throwaway()) { if (CASE("all")) SKIPROW("not_on_a_throw_away_machine"); return; }
    for (s = 0; s < 3; s++) for (f = 0; f < 7; f++) for (i = 0; i < 9; i++) { char o[700], b[700], pe[300]; WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2] = L""; LONGLONG r; DWORD e, c0, c1; if (s && !(fl[f].f & 4) && i != 5) continue; if (!CASE("MoveFileExW.%s.%s.%s", s == 0 ? "a_file" : s == 1 ? "from_a_missing_file" : "from_D-NUL", fl[f].n, to[i].n)) continue; fresh(1, 0); SetCurrentDirectoryW(g_D); in_D(p, s == 0 ? L"old" : s == 1 ? L"gone" : L"NUL"); if (to[i].w) { if (to[i].full) in_D(q, to[i].w); else wcscpy(q, to[i].w); } state(b, sizeof b, 0); pending(pe, sizeof pe, &c0);
        CALL(MoveFileExW(p, to[i].w ? q : NULL, fl[f].f)); r = g_ret; e = g_err; state(o, sizeof o, 0); pending(pe, sizeof pe, &c1); g_ret = r; g_err = e; ROW("in_D: %s delayed_strings_added=%ld %s", strcmp(o, b) ? o : "nothing_changed", (long)(c1 - c0), c1 != c0 ? pe : ""); }
}
static BOOL junction(const WCHAR *at, const WCHAR *to)
{
    BYTE b[2048]; DWORD n; USHORT *s = (USHORT *)b; WCHAR w[MAX_PATH]; size_t l, m; BOOL ok; HANDLE h; CreateDirectoryW(at, NULL); h = CreateFileW(at, GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS, NULL);
    _snwprintf(w, MAX_PATH, L"\\??\\%ls", to); l = 2 * wcslen(w); m = 2 * wcslen(to); memset(b, 0, sizeof b); *(DWORD *)b = IO_REPARSE_TAG_MOUNT_POINT; s[2] = (USHORT)(8 + l + 2 + m + 2); s[4] = 0; s[5] = (USHORT)l; s[6] = (USHORT)(l + 2); s[7] = (USHORT)m; memcpy(b + 16, w, l); memcpy(b + 16 + l + 2, to, m);
    ok = DeviceIoControl(h, FSCTL_SET_REPARSE_POINT, b, (DWORD)(8 + s[2]), NULL, 0, &n, NULL); CloseHandle(h); return ok;
}
/* one file in D (old, there) under another name */
static const char *const spell[] = { "the_same_name", "UPPER_CASE", "dot_name", "name-DATA", "through_a_junction", "through_a_directory_link", "long_path_prefix", "hard_link", "file_link", "name_with_a_blank_behind", "name-x" };
static void spelled(WCHAR *out, const WCHAR *name, int how)
{
    WCHAR p[MAX_PATH * 2], t[60]; size_t i; in_D(p, name); switch (how) { case 1: wcscpy(t, name); for (i = 0; t[i]; i++) t[i] = (WCHAR)(t[i] - 32); in_D(out, t); break; case 2: _snwprintf(out, MAX_PATH, L".\\%ls", name); break; case 3: _snwprintf(out, MAX_PATH * 2, L"%ls::$DATA", p); break; case 4: case 5: _snwprintf(t, 60, L"%ls", g_E); (void)t; _snwprintf(out, MAX_PATH * 2, L"%ls\\j", g_E); if (how == 4) junction(out, g_D); else CreateSymbolicLinkW(out, g_D, 3); _snwprintf(out, MAX_PATH * 2, L"%ls\\j\\%ls", g_E, name); break;
    case 6: _snwprintf(out, MAX_PATH * 2, L"\\\\?\\%ls", p); break; case 7: in_D(out, L"other"); CreateHardLinkW(out, p, NULL); break; case 8: in_D(out, L"other"); CreateSymbolicLinkW(out, p, 2); break; case 9: _snwprintf(out, MAX_PATH * 2, L"%ls ", p); break; case 10: _snwprintf(out, MAX_PATH * 2, L"%ls:x", p); break; default: wcscpy(out, p); }
}
static void grp_backup(int arg)
{
    static const char *const kn[] = { "backup_is_the_replacement", "backup_is_the_replaced_file", "replacement_is_the_replaced_file", "replacement_is_the_replaced_file.with_backup" }; int k, s, f; (void)arg;
    for (k = 0; k < 4; k++) for (s = 0; s < 11; s++) for (f = 0; f < 4; f += 2) if (CASE("ReplaceFileW.%s.%s.flags_%d", kn[k], spell[s], f)) { char o[700], b[700]; WCHAR th[MAX_PATH * 2], ol[MAX_PATH * 2], x[MAX_PATH * 2], bk[MAX_PATH * 2]; LONGLONG r; DWORD e; fresh(1, 0); SetCurrentDirectoryW(g_D); in_D(th, L"there"); in_D(ol, L"old"); in_D(bk, L"backup"); spelled(x, k == 0 ? L"old" : L"there", s); state(b, sizeof b, 0);
        CALL(k < 2 ? ReplaceFileW(th, ol, x, f, NULL, NULL) : ReplaceFileW(th, x, k == 3 ? bk : NULL, f, NULL, NULL)); r = g_ret; e = g_err; state(o, sizeof o, 0); g_ret = r; g_err = e; ROW("in_D: %s%s%s", strcmp(o, b) ? o : "nothing_changed", strcmp(o, b) ? " before: " : "", strcmp(o, b) ? b : "");
        if (s == 4 || s == 5) { _snwprintf(x, MAX_PATH * 2, L"%ls\\j", g_E); RemoveDirectoryW(x); } if (s == 9) { WCHAR z[MAX_PATH * 2 + 8]; _snwprintf(z, MAX_PATH * 2 + 8, L"\\\\?\\%ls\\%ls", g_D, k ? L"there " : L"old "); DeleteFileW(z); } }
}
static void grp_lzopenw(int arg)
{
    static const struct { const char *n; UINT m; } md[] = { { "OF_READ", OF_READ }, { "OF_WRITE", OF_WRITE }, { "OF_READWRITE", OF_READWRITE }, { "OF_CREATE", OF_CREATE }, { "OF_DELETE", OF_DELETE }, { "OF_EXIST", OF_EXIST }, { "OF_PARSE", OF_PARSE } }; static const char *const sn[] = { "only_the_packed_name", "x.txt_held_without_sharing", "both.x.txt_held_without_sharing", "both", "none" }, *const fn[] = { "LZOpenFileW", "LZOpenFileA", "OpenFile" }; HMODULE l = LoadLibraryW(L"lz32.dll"); PF(INT, (WINAPI *lz))(WCHAR *, OFSTRUCT *, WORD) = GET(l, "LZOpenFileW"); PF(INT, (WINAPI *la))(char *, OFSTRUCT *, WORD) = GET(l, "LZOpenFileA"); PF(void, (WINAPI *lc))(INT) = GET(l, "LZClose"); int s, i, f; (void)arg; if (!lz || !la) { INFO("LZOpenFileW", "missing"); return; }
    for (f = 0; f < 3; f++) for (s = 0; s < 5; s++) for (i = 0; i < 7; i++) if (CASE("%s.%s.%s", fn[f], sn[s], md[i].n)) { WCHAR p[MAX_PATH * 2], q[MAX_PATH * 2]; char a[MAX_PATH * 2], b[700], o[700], *z; HANDLE h = NULL; OFSTRUCT of; fresh(0, 0); in_D(p, L"old"); DeleteFileW(p); in_D(p, L"x.txt"); in_D(q, L"x.tx_"); if (s == 0 || s == 2 || s == 3) put_text(q, "PACKED"); if (s >= 1 && s <= 3) put_text(p, "PLAIN"); state(b, sizeof b, 0); if (s == 1 || s == 2) h = CreateFileW(p, GENERIC_READ, 0, NULL, OPEN_EXISTING, 0, NULL); to_a(p, a); memset(&of, 0x55, sizeof of);
        if (f == 0) CALL(lz(p, &of, (WORD)md[i].m)); else if (f == 1) CALL(la(a, &of, (WORD)md[i].m)); else CALL(OpenFile(a, &of, md[i].m)); { DWORD e = g_err; LONGLONG r = g_ret; if (r >= 0 && f < 2) lc((INT)r); else if (r > 1) CloseHandle((HANDLE)(ULONG_PTR)r); if (h) CloseHandle(h); of.szPathName[OFS_MAXPATHNAME - 1] = 0; z = strrchr(of.szPathName, '\\'); state(o, sizeof o, 0); g_ret = r > 0 ? 1 : r; g_err = e; } ROW("cBytes=%u nErrCode=%u szPathName=%s in_D: %s", of.cBytes, of.nErrCode, z ? z + 1 : of.szPathName[0] == 0x55 ? "untouched" : of.szPathName[0] ? "without_a_directory" : "empty", strcmp(o, b) ? o : "nothing_changed"); }
}
static const Group groups[] = { { "devs2_env", grp_env, 0, 0, 5000 }, { "crt", grp_crt, 0, 0, 25000 }, { "win32", grp_win32, 0, 0, 15000 }, { "move", grp_move, 0, 0, 10000 }, { "backup", grp_backup, 0, 0, 15000 }, { "lzopenw", grp_lzopenw, 0, 0, 10000 } };
int main(int argc, char **argv) { (void)main215; return frame_main(argc, argv, groups, sizeof groups / sizeof *groups, "q1440devs2"); }
