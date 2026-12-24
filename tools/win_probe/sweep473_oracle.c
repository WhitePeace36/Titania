/*
 * sweep473_oracle.c - suite "q1440twonames": rows MPW-1 to 5, MPV-1, 2, 4, 8: a file with the names "user" and "temp" (hard links): which name goes, in every order of the closes, of taking the request back, and of ends without a close.
 * A case is a list of steps. Handles 1 to 4 are of this program, 5 to 8 of a second one (this file again).
 *   1=uD  open "user" with DELETE_ON_CLOSE   2=t  open "temp" plain   c1  CloseHandle   f1 / x1  FileDispositionInfo FALSE / TRUE   81, 01, 91, 31  FileDispositionInfoEx 8 (ON_CLOSE without DELETE), 0, 9, 3 (DELETE | POSIX) on handle 1
 *   1~5  the handle 1 also in the second program as 5   Dt Du  DeleteFileW   Mt Mu  MoveFileW to "temp2", "user2"   k e r  the second program is ended, calls ExitProcess, returns, without a close
 * After each step the names that the folder lists: capital letter: the attributes can be read, small letter: they cannot (error), - gone.
 */
#include "q20.h"
#include "bytes_run.inc"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#endif
static void sv_work(int m) { (void)m; }
typedef struct { volatile LONG op, a, b, res; volatile DWORD err; volatile unsigned long long h; WCHAR name[MAX_PATH]; } Cmd;
static Cmd *cm; static HANDLE go_, did_; static HANDLE hs[10]; static WCHAR base[MAX_PATH];
static const WCHAR *nm(char c) { static WCHAR b[2][MAX_PATH]; static int i; i ^= 1; _snwprintf(b[i], MAX_PATH, L"%ls\\%ls", base, c == 'u' ? L"user" : c == 't' ? L"temp" : c == 'U' ? L"user2" : L"temp2"); return b[i]; }
static void act(int op, int i, char w, int d)          /* runs in the program that has the handle */
{
    DWORD fl; BOOLEAN b; cm->res = 0; SetLastError(0);
    if (op == '=') { hs[i] = CreateFileW(cm->name, GENERIC_READ | DELETE, 7, NULL, OPEN_EXISTING, d ? FILE_FLAG_DELETE_ON_CLOSE : 0, NULL); cm->res = hs[i] != INVALID_HANDLE_VALUE; }
    if (op == 'c') { cm->res = CloseHandle(hs[i]); hs[i] = NULL; } if (op == 'f' || op == 'x') { b = op == 'x'; cm->res = SetFileInformationByHandle(hs[i], FileDispositionInfo, &b, sizeof b); }
    if (op >= '0' && op <= '9') { fl = (DWORD)op - '0'; cm->res = SetFileInformationByHandle(hs[i], (FILE_INFO_BY_HANDLE_CLASS)21, &fl, 4); } (void)w; cm->err = cm->res ? 0 : GetLastError();
}
static int second(char **v) { cm = MapViewOfFile((HANDLE)(ULONG_PTR)strtoull(v[2], NULL, 10), FILE_MAP_WRITE, 0, 0, 0); go_ = (HANDLE)(ULONG_PTR)strtoull(v[3], NULL, 10); did_ = (HANDLE)(ULONG_PTR)strtoull(v[4], NULL, 10); if (!cm) return 9; for (;;) { SetEvent(did_); if (WaitForSingleObject(go_, 20000)) return 8; if (cm->op == 'e') ExitProcess(0); if (cm->op == 'r') return 0; if (cm->op == '~') hs[cm->a] = (HANDLE)(ULONG_PTR)cm->h; else act(cm->op, cm->a, 0, cm->b); } }
static HANDLE other; static HANDLE map_;
static void start2(void) { SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; WCHAR f[MAX_PATH], a[120]; map_ = CreateFileMappingW(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, sizeof *cm, NULL); cm = MapViewOfFile(map_, FILE_MAP_WRITE, 0, 0, 0); go_ = CreateEventW(&sa, FALSE, FALSE, NULL); did_ = CreateEventW(&sa, FALSE, FALSE, NULL); GetModuleFileNameW(NULL, f, MAX_PATH); _snwprintf(a, 120, L"two %llu %llu %llu", (unsigned long long)(ULONG_PTR)map_, (unsigned long long)(ULONG_PTR)go_, (unsigned long long)(ULONG_PTR)did_); other = start(f, a, NULL); WaitForSingleObject(did_, 5000); }
static void stop2(int how) { if (!other) return; if (how == 'k') TerminateProcess(other, 5); else { cm->op = how; SetEvent(go_); } WaitForSingleObject(other, 5000); CloseHandle(other); other = NULL; UnmapViewOfFile(cm); CloseHandle(map_); CloseHandle(go_); CloseHandle(did_); }
static void state(void) { static const char L[] = "utUT"; int i; SAY("["); for (i = 0; i < 4; i++) { WIN32_FIND_DATAW d; HANDLE h = FindFirstFileW(nm(L[i]), &d); DWORD a; if (h == INVALID_HANDLE_VALUE) { if (i < 2) SAY("-"); continue; } FindClose(h); a = GetFileAttributesW(nm(L[i])); if (a != INVALID_FILE_ATTRIBUTES) SAY("%s%s", i & 1 ? "T" : "U", i > 1 ? "2" : ""); else SAY("%s%s(%lu)", i & 1 ? "t" : "u", i > 1 ? "2" : "", GetLastError()); } SAY("]"); }
static void steps(const char *s)
{
    static int no; HANDLE h; DWORD n; char w[12]; Cmd own; _snwprintf(base, MAX_PATH, L"%ls\\tn%d", g_dir, ++no); CreateDirectoryW(base, NULL); h = CreateFileW(nm('u'), GENERIC_WRITE, 0, NULL, CREATE_NEW, 0, NULL); WriteFile(h, "text", 4, &n, NULL); CloseHandle(h); if (!CreateHardLinkW(nm('t'), nm('u'), NULL)) SAY("link/%lu ", GetLastError()); memset(hs, 0, sizeof hs); memset(&own, 0, sizeof own); if (strpbrk(s, "5678ker")) start2(); else cm = &own;
    while (*s) { int k = 0, i, r = 1, e = 0; while (*s == ' ') s++; while (*s && *s != ' ') { if (k < 11) w[k++] = *s; s++; } w[k] = 0; if (!k) break; SAY(" %s", w);
        if (w[0] == 'k' || w[0] == 'e' || w[0] == 'r') { stop2(w[0]); cm = &own; } else if (w[0] == 'D') { r = DeleteFileW(nm(w[1])); e = GetLastError(); } else if (w[0] == 'M') { r = MoveFileW(nm(w[1]), nm(w[1] == 'u' ? 'U' : 'T')); e = GetLastError(); }
        else if (w[1] == '~') { HANDLE q = NULL; r = DuplicateHandle(GetCurrentProcess(), hs[w[0] - '0'], other, &q, 0, FALSE, DUPLICATE_SAME_ACCESS); e = GetLastError(); cm->op = '~'; cm->a = w[2] - '0'; cm->h = (ULONG_PTR)q; SetEvent(go_); WaitForSingleObject(did_, 5000); }
        else { int op = w[1] == '=' ? '=' : w[0]; i = (w[1] == '=' ? w[0] : w[1]) - '0'; if (op == '=') wcscpy(cm->name, nm(w[2])); cm->op = op; cm->a = i; cm->b = w[1] == '=' && w[3] == 'D'; if (i >= 5) { SetEvent(go_); if (WaitForSingleObject(did_, 5000)) SAY("(no answer)"); } else act(op, i, 0, cm->b); r = cm->res; e = (int)cm->err; }
        if (!r) SAY("/%d", e); state(); }
    for (int i = 1; i < 5; i++) if (hs[i] && hs[i] != INVALID_HANDLE_VALUE) CloseHandle(hs[i]); stop2('k'); SAY(" end"); state(); rmtree(base); cm = NULL;
}
static void one_case(const char *s) { if (CASE("%s", s)) { o_[0] = 0; steps(s); put_row(); } }
/* PRE, then the words of ACT in every order (a word "f2" or the like never before the open) */
static void perms(const char *pre, const char **a, int n, int used, const char *so_far) { int i; if (used == (1 << n) - 1) { one_case(so_far); return; } if (!used) so_far = pre; for (i = 0; i < n; i++) if (!(used & (1 << i))) { char b[200]; snprintf(b, 200, "%s %s", so_far, a[i]); perms(pre, a, n, used | (1 << i), b); } }
#define P(pre, ...) do { const char *a_[] = { __VA_ARGS__ }; perms(pre, a_, (int)(sizeof a_ / sizeof *a_), 0, NULL); } while (0)
static void grp_closes(int arg)
{
    (void)arg; P("1=uD 5=tD", "c1", "c5"); P("1=uD 2=tD", "c1", "c2"); P("1=uD 2=uD", "c1", "c2"); P("1=uD 2=u", "c1", "c2"); P("1=uD 2=t", "c1", "c2"); P("1=u 2=t x1", "c1", "c2"); P("1=u 2=t x1 x2", "c1", "c2"); P("1=u 5=t x5", "c1", "c5"); P("1=uD 2=u 3=t 5=tD", "c1", "c2", "c3", "c5"); P("1=uD 2=t x2", "c1", "c2"); P("1=uD 2=u x2", "c1", "c2"); P("1=u 2=t 31", "c1", "c2"); P("1=u 2=t 11", "c1", "c2"); P("1=uD 2=t c1 3=u 4=t", "c2"); P("1=u 2=t x1 c1 3=u 4=t", "c2"); P("1=u x1", "3=t", "c1");
}
static void grp_back(int arg)
{
    (void)arg; P("1=uD 2=u 3=t 5=tD c1 f2", "c2", "c3", "c5"); P("1=uD 2=u 3=t 5=tD c1 f3", "c2", "c3", "c5"); P("1=uD 2=u 3=t 5=tD c5 f3", "c2", "c3", "c1"); P("1=uD 2=u 3=t c1", "f2", "c2", "c3"); P("1=uD 2=u 3=t c1", "f3", "c2", "c3"); P("1=uD 5=tD", "81", "c1", "c5"); P("1=uD 5=tD 3=t", "81", "c1", "c5", "c3"); P("1=uD 5=tD Dt", "81", "c1", "c5"); P("1=uD 5=tD Dt", "81", "c1", "r"); P("1=uD 5=tD Dt", "81", "c1", "e"); P("1=uD 5=tD Dt", "81", "c1", "k"); P("1=uD 5=tD", "81", "c1", "k"); P("1=uD", "f1", "c1"); P("1=uD", "81", "c1"); P("1=uD", "01", "c1"); P("1=uD", "91", "c1"); P("1=uD 2=t", "f1", "c1", "c2"); P("1=u 2=t x1", "f2", "c1", "c2"); P("1=u 2=t x1", "f1", "c1", "c2"); P("1=u 2=u x1 c1", "f2", "c2");
}
static void grp_shared(int arg)
{
    (void)arg; one_case("1=uD 1~5 85 c5 6=tD c6 c1"); one_case("1=uD 1~5 85 c5 6=tD c1 c6"); one_case("1=uD 1~5 85 6=tD c6 c5 c1"); P("1=uD 1~5", "c1", "c5"); P("1=uD 1~5 2=t", "c1", "c5", "c2"); P("1=uD 1~5 2=t", "c1", "k", "c2"); P("1=uD 1~5 2=t", "c1", "e", "c2"); P("1=uD 1~5 2=t 85", "c1", "c5", "c2"); P("1=uD 1~5 6=t", "c1", "c5", "c6");
}
static void grp_ends(int arg)
{
    static const char *const e[] = { "k", "e", "r" }; int i; char b[60]; (void)arg;
    for (i = 0; i < 3; i++) { snprintf(b, 60, "5=uD %s", e[i]); one_case(b); snprintf(b, 60, "5=uD Mt %s", e[i]); one_case(b); snprintf(b, 60, "5=uD Mu %s", e[i]); one_case(b); snprintf(b, 60, "5=uD Dt %s", e[i]); one_case(b); snprintf(b, 60, "5=uD Du %s", e[i]); one_case(b); P("5=uD 1=t", e[i], "c1"); P("5=uD 1=u", e[i], "c1"); P("5=u 1=t x5", e[i], "c1"); P("5=t 1=u x5", e[i], "c1"); P("5=uD 1=tD", e[i], "c1"); snprintf(b, 60, "5=u 6=tD %s", e[i]); one_case(b); snprintf(b, 60, "5=uD 6=tD %s", e[i]); one_case(b); snprintf(b, 60, "5=u x5 %s", e[i]); one_case(b); } one_case("5=uD Mt c5"); one_case("5=uD Mu c5"); one_case("1=uD Mu c1"); one_case("1=uD Mt c1"); one_case("1=uD Mu 2=t c1 c2"); one_case("1=uD Mt 2=u c1 c2"); one_case("1=uD Du c1"); one_case("1=uD Dt c1"); one_case("1=uD Du 2=t c1 c2");
}
static const Group groups[] = { { "closes", grp_closes, 0, 0, 20000 }, { "back", grp_back, 0, 0, 30000 }, { "shared", grp_shared, 0, 0, 14000 }, { "ends", grp_ends, 0, 0, 20000 } };
int main(int argc, char **argv) { (void)grp_env; (void)sv_run; (void)sv_rows; (void)drop; (void)run_lines; (void)restart_rows; if (argc > 4 && !strcmp(argv[1], "two")) return second(argv); return frame_main(argc, argv, groups, 4, "q1440twonames"); }
