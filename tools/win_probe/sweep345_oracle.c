/*
 * sweep345_oracle.c - suite "q1440vers": WW7T-1, WW7T-3.
 *   files   the version of every program file of Windows, told to a program with a Windows 10 manifest and to one without: a row for each that is not 10.0.26100 for the first
 *           or not 6.2 for the second; the names of all others in the rows "usual"
 *   trunc   CreateFileW with every disposition and little access on an existing file of 5 bytes
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#include "bytes_run.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "version.lib")
#endif
#include <winver.h>
static void sv_work(int m) { (void)m; }
#define M10 "<?xml version=\"1.0\" encoding=\"UTF-8\" standalone=\"yes\"?><assembly xmlns=\"urn:schemas-microsoft-com:asm.v1\" manifestVersion=\"1.0\"><compatibility xmlns=\"urn:schemas-microsoft-com:compatibility.v1\"><application><supportedOS Id=\"{8e0f7a12-bfb3-4fe8-b9a5-48fd50a15a9a}\"/></application></compatibility></assembly>"
/* the import library of MinGW for x86 lacks both */
#define GetFileVersionInfoSizeExW ((DWORD (WINAPI *)(DWORD, const WCHAR *, DWORD *))GET(LoadLibraryW(L"version.dll"), "GetFileVersionInfoSizeExW"))
#define GetFileVersionInfoExW ((BOOL (WINAPI *)(DWORD, const WCHAR *, DWORD, DWORD, void *))GET(LoadLibraryW(L"version.dll"), "GetFileVersionInfoExW"))
/* ---- the child: a line for each file ---- */
static void told(const WCHAR *dir, const WCHAR *name)
{
    static BYTE b[200000]; WCHAR f[600]; DWORD z, h; VS_FIXEDFILEINFO *i = NULL; UINT l = 0; struct { WORD l, c; } *tr = NULL; WCHAR *t = NULL, q[80]; _snwprintf(f, 600, L"%ls\\%ls", dir, name); printf("%ls=", name);
    z = GetFileVersionInfoSizeExW(2, f, &h); if (!z || z > sizeof b || !GetFileVersionInfoExW(2, f, 0, sizeof b, b) || !VerQueryValueW(b, L"\\", (void **)&i, &l) || !i) { printf("none %lu\n", GetLastError()); return; }
    printf("file %u.%u.%u.%u product %u.%u.%u.%u", HIWORD(i->dwFileVersionMS), LOWORD(i->dwFileVersionMS), HIWORD(i->dwFileVersionLS), LOWORD(i->dwFileVersionLS), HIWORD(i->dwProductVersionMS), LOWORD(i->dwProductVersionMS), HIWORD(i->dwProductVersionLS), LOWORD(i->dwProductVersionLS));
    if (VerQueryValueW(b, L"\\VarFileInfo\\Translation", (void **)&tr, &l) && tr && l >= 4) {
        _snwprintf(q, 80, L"\\StringFileInfo\\%04x%04x\\FileVersion", tr->l, tr->c); if (VerQueryValueW(b, q, (void **)&t, &l) && t) printf(" text %.40ls", t);
        _snwprintf(q, 80, L"\\StringFileInfo\\%04x%04x\\ProductVersion", tr->l, tr->c); if (VerQueryValueW(b, q, (void **)&t, &l) && t) printf(" | %.24ls", t);
    }
    printf("\n");
}
static int child_ver(const char *what)
{
    static const WCHAR *const ext[] = { L".dll", L".exe", L".drv", L".ocx", L".cpl", L".ax", L".acm", L".tsp", L".sys" };
    static const WCHAR *const more[] = { L"C:\\Program Files\\Internet Explorer|iexplore.exe", L"C:\\Program Files\\Internet Explorer|ieproxy.dll", L"C:\\Program Files (x86)\\Internet Explorer|iexplore.exe", L"C:\\Program Files\\Windows Media Player|wmplayer.exe", L"C:\\Program Files\\Common Files\\System\\ado|msado15.dll", L"C:\\Program Files\\Common Files\\System\\Ole DB|oledb32.dll", L"C:\\Windows\\System32\\drivers|ntfs.sys", L"C:\\Windows\\System32\\drivers|http.sys", L"C:\\Windows\\System32\\wbem|wbemcore.dll", L"C:\\Windows\\System32\\WindowsPowerShell\\v1.0|powershell.exe", L"C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319|clr.dll", L"C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319|clr.dll", L"C:\\Windows\\Microsoft.NET\\Framework\\v4.0.30319|mscorlib.dll", L"C:\\Windows|explorer.exe", L"C:\\Windows|notepad.exe", L"C:\\Windows|hh.exe", L"C:\\Windows|winhlp32.exe", L"C:\\Windows|twain_32.dll" };
    static const WCHAR *const sx[] = { L"comctl32.dll", L"GdiPlus.dll", L"msvcr90.dll" };
    static WCHAR n[7000][60]; WCHAR d[MAX_PATH], p[MAX_PATH]; WIN32_FIND_DATAW w; HANDLE h; int c = 0, i, k; static char sb[1 << 16]; setvbuf(stdout, sb, _IOFBF, sizeof sb);
    if (*what == 'm') {
        for (i = 0; i < 18; i++) { WCHAR *bar; wcscpy(d, more[i]); bar = wcschr(d, L'|'); *bar = 0; printf("%ls\\", d); told(d, bar + 1); }
        for (k = 0; k < 2; k++) {
            h = FindFirstFileW(k ? L"C:\\Windows\\WinSxS\\x86_microsoft.windows.*" : L"C:\\Windows\\WinSxS\\amd64_microsoft.windows.*", &w); if (h == INVALID_HANDLE_VALUE) continue;
            do for (i = 0; i < 3; i++) { _snwprintf(p, MAX_PATH, L"C:\\Windows\\WinSxS\\%ls\\%ls", w.cFileName, sx[i]); if (GetFileAttributesW(p) == INVALID_FILE_ATTRIBUTES) continue; _snwprintf(d, MAX_PATH, L"C:\\Windows\\WinSxS\\%ls", w.cFileName); printf("%.60ls ", w.cFileName); told(d, sx[i]); } while (FindNextFileW(h, &w));
            FindClose(h);
        }
        return 0;
    }
    if (*what == 'w') wcscpy(d, L"C:\\Windows\\SysWOW64"); else GetSystemDirectoryW(d, MAX_PATH);
    _snwprintf(p, MAX_PATH, L"%ls\\*", d); h = FindFirstFileW(p, &w); if (h == INVALID_HANDLE_VALUE) return 1;
    do { size_t l = wcslen(w.cFileName); if (w.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY || l > 59) continue; for (i = 0; i < 9; i++) if (l > wcslen(ext[i]) && !_wcsicmp(w.cFileName + l - wcslen(ext[i]), ext[i])) break; if (i < 9 && c < 7000) wcscpy(n[c++], w.cFileName); } while (FindNextFileW(h, &w));
    FindClose(h);
    for (i = 0; i < c; i++) told(d, n[i]);
    return 0;
}
/* ---- the parent ---- */
static HANDLE start_ver(int manifest, const WCHAR *what, HANDLE out)
{
    WCHAR me[MAX_PATH], f[MAX_PATH], a[40]; HANDLE u; path_in(f, manifest ? L"with.exe" : L"without.exe");
    if (GetFileAttributesW(f) == INVALID_FILE_ATTRIBUTES) { GetModuleFileNameW(NULL, me, MAX_PATH); CopyFileW(me, f, FALSE); u = BeginUpdateResourceW(f, TRUE); if (manifest) UpdateResourceA(u, (char *)24, (char *)1, 0x409, (void *)M10, sizeof M10 - 1); if (!EndUpdateResourceW(u, FALSE)) SAY(" resource=%lu", GetLastError()); }
    _snwprintf(a, 40, L"vers %ls", what); return start(f, a, out);
}
static char *nextl(char **p) { char *s = *p, *e; if (!*s) return NULL; e = strchr(s, '\n'); if (e) *e++ = 0; else e = s + strlen(s); s[strcspn(s, "\r")] = 0; *p = e; return s; }
static void grp_files(int arg)
{
    static const WCHAR *const what[] = { L"system", L"wow", L"more" }; static const char *const wn[] = { "System32", "SysWOW64", "more" };
    WCHAR o[MAX_PATH]; HANDLE h[2], p[2]; DWORD c[2]; char *b[2], *x, *y, *vx, *vy; int i, n = 0, usual = 0, letter = 0; static char names[26][5200];
    if (arg == 1 && sizeof(void *) == 4) return;   /* System32 of a 32-bit program is SysWOW64 */
    if (!CASE("%s.run", wn[arg])) return;
    o_[0] = 0; for (i = 0; i < 2; i++) { h[i] = outfile(o, 10 * arg + i); p[i] = start_ver(!i, what[arg], h[i]); }
    for (i = 0; i < 2; i++) { c[i] = 0xFFFF; if (!p[i]) continue; if (WaitForSingleObject(p[i], 14000)) TerminateProcess(p[i], 1); GetExitCodeProcess(p[i], &c[i]); }
    SAY("exit codes=%lX %lX", c[0], c[1]); put_row();
    b[0] = slurp(h[0]); b[1] = slurp(h[1]);
    while ((x = nextl(&b[0])) != NULL && (y = nextl(&b[1])) != NULL) {
        n++; vx = strchr(x, '='); vy = strchr(y, '='); if (!vx || !vy) continue; *vx++ = 0; *vy++ = 0;
        if (arg < 2 && !strncmp(vx, "file 10.0.26100.", 16) && strstr(vx, "product 10.0.26100.") && !strncmp(vy, "file 6.2.26100.", 15) && strstr(vx, " text 10.0.26100.")) { usual++; letter = (*x | 32) - 'a'; if (letter < 0 || letter > 25) letter = 0; if (strlen(names[letter]) < 5100) { strcat(names[letter], " "); strcat(names[letter], x); } continue; }
        if (CASE("%s.%s", wn[arg], x)) { o_[0] = 0; if (!strcmp(vx, vy)) SAY("both: %s", vx); else { char *q = strstr(vy, " product"); if (q) *q = 0; SAY("%s; without: %s", vx, vy); } put_row(); }
    }
    if (CASE("%s.count", wn[arg])) { o_[0] = 0; SAY("files=%d usual=%d", n, usual); put_row(); }
    for (i = 0; i < 26; i++) if (names[i][0] && CASE("%s.usual.%c", wn[arg], 'a' + i)) { o_[0] = 0; SAY("%s", names[i]); put_row(); }
}
static void grp_trunc(int arg)
{
    static const struct { const char *n; DWORD a; } a[] = { { "GENERIC_READ", GENERIC_READ }, { "GENERIC_WRITE", GENERIC_WRITE }, { "FILE_WRITE_DATA", FILE_WRITE_DATA }, { "FILE_APPEND_DATA", FILE_APPEND_DATA }, { "GENERIC_ALL", GENERIC_ALL }, { "DELETE", DELETE }, { "0", 0 }, { "GENERIC_EXECUTE", GENERIC_EXECUTE }, { "READ_and_FILE_WRITE_DATA", GENERIC_READ | FILE_WRITE_DATA }, { "READ_and_WRITE", GENERIC_READ | GENERIC_WRITE }, { "MAXIMUM_ALLOWED", MAXIMUM_ALLOWED }, { "FILE_WRITE_ATTRIBUTES", FILE_WRITE_ATTRIBUTES }, { "FILE_GENERIC_WRITE", FILE_GENERIC_WRITE } };
    static const struct { const char *n; DWORD d; } d[] = { { "TRUNCATE_EXISTING", 5 }, { "CREATE_ALWAYS", 2 }, { "OPEN_ALWAYS", 4 }, { "OPEN_EXISTING", 3 }, { "CREATE_NEW", 1 }, { "0", 0 }, { "6", 6 } }; static const char *const mn[] = { "", ".missing", ".A" };
    int i, k, m; WCHAR f[MAX_PATH]; char fa[1000]; (void)arg; path_in(f, L"t.bin"); snprintf(fa, sizeof fa, "%ls", f);
    for (m = 0; m < 3; m++) for (k = 0; k < (m ? 3 : 7); k++) for (i = 0; i < 13; i++) if (CASE("%s.%s%s", d[k].n, a[i].n, mn[m])) {
        HANDLE h; DWORD w, e; WIN32_FILE_ATTRIBUTE_DATA z; o_[0] = 0; DeleteFileW(f);
        if (m != 1) { h = CreateFileW(f, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "12345", 5, &w, NULL); CloseHandle(h); }
        SetLastError(SEED); h = m == 2 ? CreateFileA(fa, a[i].a, 7, NULL, d[k].d, 0, NULL) : CreateFileW(f, a[i].a, 7, NULL, d[k].d, 0, NULL); e = GetLastError();
        SAY("%s", h == INVALID_HANDLE_VALUE ? "refused" : "opened"); if (e == SEED) SAY(" last error kept"); else SAY(" last error=%lu", e);
        if (h != INVALID_HANDLE_VALUE) { SAY(" granted=%lX", granted(h)); CloseHandle(h); }
        if (GetFileAttributesExW(f, GetFileExInfoStandard, &z)) SAY(" size afterwards=%lu", z.nFileSizeLow); else SAY(" no file afterwards");
        put_row();
    }
}
static const Group groups[] = { { "trunc", grp_trunc, 0, 0, 8000 }, { "files", grp_files, 2, 0, 46000 }, { "files", grp_files, 0, 0, 46000 }, { "files", grp_files, 1, 0, 46000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; (void)run_lines; (void)restart_rows; if (argc > 2 && !strcmp(argv[1], "vers")) return child_ver(argv[2]); return frame_main(argc, argv, groups, 4, "q1440vers"); }
