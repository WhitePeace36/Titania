/*
 * sweep344_oracle.c - suite "q1440crtr": questions 1 to 10 of the C runtime scan (CRTR-1 to 24), msvcrt.dll and ucrtbase.dll each.
 *   grow    1: a file that grows after its end was met      state  2: what the two DLLs share
 *   exit    3: exit() on two threads                         calls  4, 6, 9, 10
 *   assert  5: SIGABRT handler and a failed assert            env    7, 8: _environ, _spawnve, _execve
 * Frame and output: q1440.h, q20.h.
 */
#define Q341_PART
#include "sweep341_oracle.c"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "version.lib")
#endif
static void use(int k) { uc_ = k; d_ = LoadLibraryW(k ? L"ucrtbase.dll" : L"msvcrt.dll"); if (k) F(void *, "_set_invalid_parameter_handler", void *)((void *)on_invalid); }
static const char *dn(void) { return uc_ ? "ucrtbase" : "msvcrt"; }
/* rows without the C macro's errno and handler */
#define R(row, ...) if (CASE("%s.%s", dn(), row)) { o_[0] = 0; g_exc = 0; TRY __VA_ARGS__ CATCH if (g_exc) { DWORD x_ = g_exc; g_exc = 0; SAY(" EXC %08lX", x_); } put_row(); }
static WCHAR gf_[MAX_PATH]; static char ga_[1000];
static void fresh(const char *s) { HANDLE h = CreateFileW(gf_, GENERIC_WRITE, 7, NULL, CREATE_ALWAYS, 0, NULL); DWORD w; WriteFile(h, s, (DWORD)strlen(s), &w, NULL); CloseHandle(h); }
static void append(const char *s) { HANDLE h = CreateFileW(gf_, FILE_APPEND_DATA, 7, NULL, OPEN_EXISTING, 0, NULL); DWORD w; if (h == INVALID_HANDLE_VALUE) { SAY(" NOT APPENDED %lu", GetLastError()); return; } WriteFile(h, s, (DWORD)strlen(s), &w, NULL); CloseHandle(h); }
static void show(const char *p, int n) { int i; SAY(" "); for (i = 0; i < n; i++) if ((BYTE)p[i] < 32) SAY("\\%02X", (BYTE)p[i]); else SAY("%c", p[i]); }
#define EOFS SAY(" feof=%d", F(int, "feof", FILE *)(f) != 0)
static void one_read(FILE *f, int how)
{
    char b[40]; WCHAR w[40]; int n; memset(b, 0, sizeof b); memset(w, 0, sizeof w);
    if (how == 0) { char *p = F(char *, "fgets", char *, int, FILE *)(b, 30, f); if (p) show(b, (int)strlen(b)); else SAY(" NULL"); }
    else if (how == 1) { n = (int)F(size_t, "fread", void *, size_t, size_t, FILE *)(b, 1, 3, f); SAY(" %d:", n); show(b, n); }
    else if (how == 2) { n = F(int, "fgetc", FILE *)(f); SAY(" %d", n); }
    else { WCHAR *p = F(WCHAR *, "fgetws", WCHAR *, int, FILE *)(w, 30, f); if (p) SAY(" %d:%c", (int)wcslen(w), (char)w[0]); else SAY(" NULL"); }
    EOFS;
}
static void grp_grow(int arg)
{
    static const char *const hn[] = { "fgets", "fread", "fgetc", "fgetws" }, *const mn[] = { "r", "rb", "r+", "a+" }, *const cn[] = { "plain", "clearerr", "fseek_0_CUR" };
    static const char *const xn[] = { "_read.text", "_read.binary", "_read.text_read_write" }, *const zn[] = { "", ".Ctrl-Z_at_the_end", ".asked_for_more_than_there_is" }; static const int fl[] = { 0x4000, 0x8000, 0x4002 };
    int k, h, m, c; char row[80]; (void)arg; path_in(gf_, L"g.txt"); snprintf(ga_, sizeof ga_, "%ls", gf_);
    for (k = 0; k < 2; k++) { use(k);
        for (h = 0; h < 4; h++) for (m = 0; m < 4; m++) for (c = 0; c < 3; c++) { snprintf(row, sizeof row, "%s.%s.%s", hn[h], mn[m], cn[c]);
            R(row, { FILE *f; int i; fresh("ab\n"); f = F(FILE *, "fopen", const char *, const char *)(ga_, mn[m]); if (m == 3) F(int, "fseek", FILE *, long, int)(f, 0, 0); for (i = 0; i < (h == 2 ? 4 : 2); i++) one_read(f, h); append("cd\n"); SAY(" | appended:"); if (c == 1) F(void, "clearerr", FILE *)(f); if (c == 2) F(int, "fseek", FILE *, long, int)(f, 0, 1); EOFS; one_read(f, h); one_read(f, h); append("ef\n"); SAY(" | appended again:"); one_read(f, h); F(int, "fclose", FILE *)(f); }) }
        for (m = 0; m < 3; m++) for (c = 0; c < 3; c++) { snprintf(row, sizeof row, "%s%s", xn[m], zn[c]);
            R(row, { char b[40]; int d, i, n; fresh(c == 1 ? "ab\x1a" : "ab\n"); d = F(int, "_open", const char *, int, ...)(ga_, fl[m]); for (i = 0; i < 5; i++) { memset(b, 0, sizeof b); if (i == 2 || i == 4) { append(i == 2 ? "cd\n" : "ef\n"); SAY(" | appended:"); } SAY(" eof=%d", F(int, "_eof", int)(d)); n = F(int, "_read", int, void *, unsigned)(d, b, c == 2 ? 20 : 3); SAY(" read=%d:", n); show(b, n < 0 ? 0 : n); } F(int, "_close", int)(d); }) }
    }
}
#define A_(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))GET(a, name))
#define B_(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))GET(b, name))
static const char *txt(const char *s) { return s ? s : "NULL"; }
static void grp_state(int arg)
{
    int k; (void)arg;   /* the row's DLL (a) sets, the other one (b) is asked */
    for (k = 0; k < 2; k++) { HMODULE a = LoadLibraryW(k ? L"ucrtbase.dll" : L"msvcrt.dll"), b = LoadLibraryW(k ? L"msvcrt.dll" : L"ucrtbase.dll"); use(k);
        R("setlocale", { double x, y; SAY("set: %s;", txt(A_(char *, "setlocale", int, const char *)(0, "German_Germany.1252"))); SAY(" other: %s", txt(B_(char *, "setlocale", int, const char *)(0, NULL))); x = A_(double, "atof", const char *)("1,5"); y = B_(double, "atof", const char *)("1,5"); SAY(" atof(1,5) own=%g other=%g", x, y); SAY(" toupper(E4) own=%X", A_(int, "toupper", int)(0xE4)); SAY(" other=%X", B_(int, "toupper", int)(0xE4)); SAY(" decimal point own=%s", *A_(char **, "localeconv", void)()); SAY(" other=%s", *B_(char **, "localeconv", void)()); A_(char *, "setlocale", int, const char *)(0, "C"); })
        R("rand", { int x1, x2, y; A_(void, "srand", unsigned)(1); x1 = A_(int, "rand", void)(); B_(void, "srand", unsigned)(99); y = B_(int, "rand", void)(); x2 = A_(int, "rand", void)(); SAY("own after srand(1): %d %d, other after srand(99): %d", x1, x2, y); })
        R("strtok", { char s[20] = "a b c d"; SAY("own=%s", txt(A_(char *, "strtok", char *, const char *)(s, " "))); SAY(" other=%s", txt(B_(char *, "strtok", char *, const char *)(NULL, " "))); SAY(" own=%s", txt(A_(char *, "strtok", char *, const char *)(NULL, " "))); })
        R("errno", { int *x = A_(int *, "_errno", void)(), *y = B_(int *, "_errno", void)(); *x = 11; *y = 12; SAY("own=%d other=%d same address=%d", *x, *y, x == y); })
        R("_set_fmode", { int x = 9, y = 9; if (GET(a, "_set_fmode")) A_(int, "_set_fmode", int)(0x8000); else SAY("no _set_fmode;"); if (GET(a, "_get_fmode")) A_(int, "_get_fmode", int *)(&x); if (GET(b, "_get_fmode")) B_(int, "_get_fmode", int *)(&y); SAY(" own=%X other=%X", x, y); if (GET(b, "_fmode")) SAY(" variable of the other=%X", *(int *)GET(b, "_fmode")); })
        R("signal", { void *x = A_(void *, "signal", int, void *)(15, (void *)on_invalid), *y; y = B_(void *, "signal", int, void *)(15, (void *)1); SAY("own before=%s, other before=%s", !x ? "SIG_DFL" : "another", !y ? "SIG_DFL" : y == (void *)on_invalid ? "MINE" : "another"); })
        R("_umask", { A_(int, "_umask", int)(0x80); SAY("other=%X", B_(int, "_umask", int)(0)); })
        R("_putenv", { char w[9] = ""; if (GET(d_, "_initialize_narrow_environment")) F(int, "_initialize_narrow_environment", void)(); A_(int, "_putenv", const char *)("Q1440X=5"); SAY("other=%s", txt(B_(char *, "getenv", const char *)("Q1440X"))); SAY(" own=%s", txt(A_(char *, "getenv", const char *)("Q1440X"))); GetEnvironmentVariableA("Q1440X", w, 9); SAY(" process=%s", w); })
        R("descriptor", { HANDLE h = CreateFileW(L"NUL", GENERIC_READ, 3, NULL, OPEN_EXISTING, 0, NULL); int d = A_(int, "_open_osfhandle", intptr_t, int)((intptr_t)h, 0); SAY("own=%d", d); SAY(" other knows it=%d", B_(intptr_t, "_get_osfhandle", int)(d) != -1); })
        if (CASE("%s.next", dn())) { o_[0] = 0; put_row(); NEXT_PROCESS(); }
    }
}
static void __cdecl nothing(int s) { (void)s; }
static void sg(const char *row, int s, intptr_t h)
{
    C(row, "signal", { intptr_t x = (intptr_t)F(void *, "signal", int, void *)(s, (void *)h); SAY("%s", x == -1 ? "SIG_ERR" : x == (intptr_t)nothing ? "my handler" : x == 0 ? "SIG_DFL" : x < 10 ? "a number" : "another address"); })
}
static void grp_calls(int arg)
{
    static const struct { const char *n; int s, h; } sig[] = { { "15,h", 15, -9 }, { "15,2", 15, 2 }, { "15,2.again", 15, 2 }, { "15,3", 15, 3 }, { "15,4", 15, 4 }, { "15,2.after_3_and_4", 15, 2 }, { "15,5", 15, 5 }, { "15,0", 15, 0 }, { "3,h", 3, -9 }, { "22,h", 22, -9 }, { "6,0", 6, 0 }, { "22,0", 22, 0 }, { "6,h", 6, -9 }, { "22,0.after_6,h", 22, 0 }, { "8,h", 8, -9 }, { "8,2", 8, 2 }, { "8,0", 8, 0 }, { "11,h", 11, -9 }, { "11,3", 11, 3 }, { "11,0", 11, 0 }, { "2,h", 2, -9 }, { "2,4", 2, 4 }, { "2,0", 2, 0 }, { "21,h", 21, -9 }, { "21,2", 21, 2 }, { "21,0", 21, 0 }, { "0,h", 0, -9 } };
    static const char *const ln[] = { "C", "German" }, *const wl[] = { ".utf8", "German_Germany.65001", ".1252" }; static const int cp[] = { 1250, 1251, 1252, 1253, 1254, 1257, 28591 };
    static const struct { const char *n; const WCHAR *w; int z; } t[] = { { "20AC", L"\x20AC", 2 }, { "20AC", L"\x20AC", 3 }, { "20AC", L"\x20AC", 9 }, { "61_20AC", L"\x61\x20AC", 2 }, { "61_20AC", L"\x61\x20AC", 3 }, { "D800", L"\xD800", 9 }, { "DC00_61", L"\xDC00\x61", 9 }, { "D83D_DE00", L"\xD83D\xDE00", 3 }, { "D83D_DE00", L"\xD83D\xDE00", 4 }, { "D83D_DE00", L"\xD83D\xDE00", 9 }, { "0416", L"\x0416", 9 } };
    int k, i, q; char row[90]; (void)arg; path_in(gf_, L"c.txt"); snprintf(ga_, sizeof ga_, "%ls", gf_);
    for (k = 0; k < 2; k++) { void *de; use(k); de = F(void *, "_create_locale", int, const char *)(0, "German_Germany.1252");
        for (i = 0; i < 2; i++) { if (i) F(char *, "setlocale", int, const char *)(0, "German_Germany.1252");
#define CMP(n, fn, e) snprintf(row, sizeof row, "%s.locale_%s", n, ln[i]); C(row, fn, { SAY("%d", (int)(e)); })
            CMP("_wcsicmp(C4,E4)", "_wcsicmp", F(int, "_wcsicmp", const WCHAR *, const WCHAR *)(L"\xC4", L"\xE4")) CMP("_wcsnicmp(C4,E4)", "_wcsnicmp", F(int, "_wcsnicmp", const WCHAR *, const WCHAR *, size_t)(L"\xC4", L"\xE4", 1)) CMP("_wcsicmp_l(C4,E4,German)", "_wcsicmp_l", F(int, "_wcsicmp_l", const WCHAR *, const WCHAR *, void *)(L"\xC4", L"\xE4", de)) CMP("_wcsnicmp_l(C4,E4,German)", "_wcsnicmp_l", F(int, "_wcsnicmp_l", const WCHAR *, const WCHAR *, size_t, void *)(L"\xC4", L"\xE4", 1, de)) CMP("_wcsicmp(0416,0436)", "_wcsicmp", F(int, "_wcsicmp", const WCHAR *, const WCHAR *)(L"\x0416", L"\x0436"))
            CMP("_stricmp(C4,E4)", "_stricmp", F(int, "_stricmp", const char *, const char *)("\xC4", "\xE4")) CMP("_stricmp_l(C4,E4,German)", "_stricmp_l", F(int, "_stricmp_l", const char *, const char *, void *)("\xC4", "\xE4", de)) CMP("towupper(E4)", "towupper", F(int, "towupper", int)(0xE4)) CMP("towupper(0436)", "towupper", F(int, "towupper", int)(0x436)) CMP("iswalpha(E4)", "iswalpha", F(int, "iswalpha", int)(0xE4) != 0) CMP("toupper(E4)", "toupper", F(int, "toupper", int)(0xE4))
        }
        F(char *, "setlocale", int, const char *)(0, "C");
        for (i = 0; i < 27; i++) { snprintf(row, sizeof row, "signal.%02d_(%s)", i + 1, sig[i].n); sg(row, sig[i].s, sig[i].h == -9 ? (intptr_t)nothing : sig[i].h); }
        C("raise(99)", "raise", { SAY("%d", F(int, "raise", int)(99)); }) C("raise(15).ignored", "raise", { F(void *, "signal", int, void *)(15, (void *)1); SAY("%d", F(int, "raise", int)(15)); })
        C("_commit.read_only", "_commit", { int d; F(int, "fclose", FILE *)(F(FILE *, "fopen", const char *, const char *)(ga_, "w")); d = F(int, "_open", const char *, int, ...)(ga_, 0); ERRNO = 77; SAY("%d", F(int, "_commit", int)(d)); q = ERRNO; F(int, "_close", int)(d); ERRNO = q; })
        C("_commit.writable", "_commit", { int d = F(int, "_open", const char *, int, ...)(ga_, 1); ERRNO = 77; SAY("%d", F(int, "_commit", int)(d)); q = ERRNO; F(int, "_close", int)(d); ERRNO = q; })
        C("_commit.bad", "_commit", { SAY("%d", F(int, "_commit", int)(77)); })
        C("_open.folder", "_open", { char sd[1000]; snprintf(sd, sizeof sd, "%ls", g_dir); SAY("plain=%d", F(int, "_open", const char *, int, ...)(sd, 0) >= 0); SAY(" errno=%d", ERRNO); SAY(" _O_OBTAIN_DIR=%d", F(int, "_open", const char *, int, ...)(sd, 0x2000) >= 0); })
        C("strtoimax(0b101)", "strtoimax", { const char *s = "0b101"; char *e = NULL; SAY("%d", (int)F(long long, "strtoimax", const char *, char **, int)(s, &e, 0)); SAY(" end=%d", (int)(e - s)); }) C("strtoumax(12)", "strtoumax", { SAY("%d", (int)F(unsigned long long, "strtoumax", const char *, char **, int)("12", NULL, 0)); })
        for (i = 0; i < 3; i++) for (q = 0; q < 11; q++) { snprintf(row, sizeof row, "wcstombs.%s.%s.n_%d", wl[i], t[q].n, t[q].z);
            C(row, "wcstombs", { char b[12]; size_t r; memset(b, 0x55, sizeof b); SAY("locale=%d", F(char *, "setlocale", int, const char *)(0, wl[i]) != NULL); ERRNO = 77; r = F(size_t, "wcstombs", char *, const WCHAR *, size_t)(b, t[q].w, (size_t)t[q].z); SAY(" %d", (int)r); bytes(b, 6); SAY(" errno %d", ERRNO); SAY(" length only=%d", (int)F(size_t, "wcstombs", char *, const WCHAR *, size_t)(NULL, t[q].w, 0)); }) }
        F(char *, "setlocale", int, const char *)(0, "C");
        C("mb.1251._mbsicmp(C0,E0)", "_mbsicmp", { SAY("_setmbcp=%d", F(int, "_setmbcp", int)(1251)); SAY(" _mbsicmp=%d", F(int, "_mbsicmp", const void *, const void *)("\xC0", "\xE0")); SAY(" _ismbcupper(C0)=%d", !!F(int, "_ismbcupper", unsigned)(0xC0)); SAY(" _ismbclower(E0)=%d", !!F(int, "_ismbclower", unsigned)(0xE0)); })
        for (i = 0; i < 7; i++) { snprintf(row, sizeof row, "mb.%d.upper_of_80_to_FF", cp[i]); C(row, "_mbctoupper", { int c, n = 0; SAY("_setmbcp=%d", F(int, "_setmbcp", int)(cp[i])); for (c = 0x80; c < 0x100; c++) { int u = F(int, "_mbctoupper", unsigned)((unsigned)c); if (u != c) { n++; SAY(" %X>%X", c, u); } } SAY(" changed=%d", n); }) }
        F(int, "_setmbcp", int)(-3);
        C("mb._ismbblead_l(81,.932)", "_ismbblead_l", { void *l = F(void *, "_create_locale", int, const char *)(0, ".932"); SAY("locale=%d", l != NULL); SAY(" own=%d", !!F(int, "_ismbblead", unsigned)(0x81)); SAY(" with the locale=%d", !!F(int, "_ismbblead_l", unsigned, void *)(0x81, l)); if (GET(d_, "_mbslen_l")) SAY(" _mbslen_l=%d", (int)F(size_t, "_mbslen_l", const char *, void *)("\x81\x40", l)); })
        C("mb._setmbcp(-4).after_.932", "_setmbcp", { SAY("locale=%d", F(char *, "setlocale", int, const char *)(0, ".932") != NULL); SAY(" before=%d", F(int, "_getmbcp", void)()); SAY(" _setmbcp(-4)=%d", F(int, "_setmbcp", int)(-4)); SAY(" after=%d", F(int, "_getmbcp", void)()); F(char *, "setlocale", int, const char *)(0, "C"); SAY(" after setlocale C=%d", F(int, "_getmbcp", void)()); SAY(" _setmbcp(-4)=%d", F(int, "_setmbcp", int)(-4)); SAY(" after=%d", F(int, "_getmbcp", void)()); F(int, "_setmbcp", int)(-3); })
        C("mb._mbscoll.German", "_mbscoll", { F(char *, "setlocale", int, const char *)(0, "German_Germany.1252"); F(int, "_setmbcp", int)(1252); SAY("E4,b=%d", F(int, "_mbscoll", const void *, const void *)("\xE4", "b")); SAY(" _mbsicoll(C4,E4)=%d", F(int, "_mbsicoll", const void *, const void *)("\xC4", "\xE4")); F(char *, "setlocale", int, const char *)(0, "C"); F(int, "_setmbcp", int)(-3); })
        F(void *, "signal", int, void *)(15, NULL);
    }
}
/* ==== children: exit, assert, env; what they say goes to their standard output with WriteFile ==== */
static void out(const char *s) { DWORD w; WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &w, NULL); }
static int x_how;
static void __cdecl fn_a(void) { out("A("); if (x_how == 4) F(void, "exit", int)(9); if (x_how == 6) F(void, "_exit", int)(9); Sleep(300); out(")A "); }
static void __cdecl fn_b(void) { out("B("); Sleep(300); out(")B "); }
static int __cdecl ia(void) { fn_a(); return 0; }
static int __cdecl ib(void) { fn_b(); return 0; }
static DWORD WINAPI x_second(void *p)
{
    (void)p; Sleep(100); out("second ");
    switch (x_how) { case 0: case 7: F(void, "exit", int)(7); break; case 1: F(void, "_exit", int)(7); break; case 2: ExitProcess(7); break; case 3: F(void, "_cexit", void)(); out("came back "); Sleep(3000); break; case 5: F(void, "quick_exit", int)(7); break; }
    return 0;
}
static void on_exit_(void *a, void *b) { if (GET(d_, "_crt_atexit")) F(int, "_crt_atexit", void *)(a); else F(void *, "_onexit", void *)(b); }
static void NTAPI fls_(void *p) { if (p) out("FLS-callback "); }
static void __cdecl on_abort(int s) { char b[40]; snprintf(b, sizeof b, "handler(%d) ", s); out(b); }
static int x_child(int argc, char **argv)
{
    const char *m = argv[2]; x_how = argc > 4 ? atoi(argv[4]) : 0; use(atoi(argv[3]));
    if (!strcmp(m, "exit")) { on_exit_((void *)fn_b, (void *)ib); on_exit_((void *)fn_a, (void *)ia); CreateThread(NULL, 0, x_second, NULL, 0, NULL); if (x_how == 7) ExitThread(0); F(void, "exit", int)(3); }
    if (!strcmp(m, "assert")) { int app = x_how % 10; const char *f = uc_ ? "_set_app_type" : "__set_app_type"; if (app < 3 && GET(d_, f)) F(void, f, int)(app); if (app == 3) F(int, "_set_error_mode", int)(1); if (app == 4) F(int, "_set_error_mode", int)(2); if (x_how < 10) F(void *, "signal", int, void *)(22, (void *)on_abort); if (x_how >= 20) F(void, "abort", void)(); F(void, "_wassert", const WCHAR *, const WCHAR *, unsigned)(L"a == b", L"f.c", 1); out("came back "); return 1; }
    if (!strcmp(m, "env")) { char *e = GetEnvironmentStringsA(), *p; for (p = e; *p; p += strlen(p) + 1) { char b[60], *q; snprintf(b, sizeof b, "%.40s ", p); q = strchr(b + 1, '='); if (q && _strnicmp(b, "A=", 2)) strcpy(q, " "); out(b); } return 44; }
    if (!strcmp(m, "exec")) { char me[MAX_PATH]; const char *av[5], *ev[2]; DWORD i = FlsAlloc(fls_); FlsSetValue(i, (void *)1); on_exit_((void *)fn_b, (void *)ib); GetModuleFileNameA(NULL, me, MAX_PATH); av[0] = "x"; av[1] = "x_"; av[2] = "env"; av[3] = argv[3]; av[4] = NULL; ev[0] = "A=1"; ev[1] = NULL; F(intptr_t, "_execve", const char *, const char *const *, const char *const *)(me, av, ev); out("came back "); return 1; }
    if (!strcmp(m, "end")) { DWORD i = FlsAlloc(fls_); FlsSetValue(i, (void *)1); if (x_how == 0) F(void, "exit", int)(3); if (x_how == 1) F(void, "_exit", int)(3); if (x_how == 2) F(void, "quick_exit", int)(3); return 1; }
    return 99;
}
/* tells the text of a message box of the child and closes it with Abort */
static BOOL CALLBACK kids(HWND h, LPARAM l)
{
    char b[900], *p, *q; WCHAR c[20]; (void)l; GetClassNameW(h, c, 20); GetWindowTextA(h, b, 900); for (p = b; *p; p++) if ((BYTE)*p < 32) *p = '~';
    if ((p = strstr(b, "Program: ")) != NULL && (q = strstr(p, "~")) != NULL) memmove(p + 9, q, strlen(q) + 1);
    if (*b) SAY(" <%ls: %s>", c, b);
    return TRUE;
}
static BOOL CALLBACK boxes(HWND h, LPARAM pid)
{
    DWORD p; WCHAR c[20]; char t[100]; GetWindowThreadProcessId(h, &p); GetClassNameW(h, c, 20); if (p != (DWORD)pid || wcscmp(c, L"#32770") || !IsWindowVisible(h)) return TRUE;
    GetWindowTextA(h, t, 100); SAY(" BOX title=%s", t); EnumChildWindows(h, kids, 0); PostMessageW(h, WM_COMMAND, 3, 0); PostMessageW(h, WM_COMMAND, 1, 0); return FALSE;
}
static void tell(const char *what, HANDLE h) { char t[1500], *q; DWORD g = 0; SetFilePointer(h, 0, NULL, FILE_BEGIN); ReadFile(h, t, sizeof t - 1, &g, NULL); t[g] = 0; for (q = t; *q; q++) if ((BYTE)*q < 32) *q = '~'; SAY(" %s=[%s]", what, t); CloseHandle(h); }
static void run_x(const char *args, const WCHAR *exe, DWORD ms)
{
    WCHAR o[MAX_PATH], x[MAX_PATH], me[MAX_PATH], c[3 * MAX_PATH]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; HANDLE a, b; STARTUPINFOW si; PROCESS_INFORMATION pi; DWORD e = 0, t0 = GetTickCount(); int seen = 0; size_t l;
    GetModuleFileNameW(NULL, me, MAX_PATH); if (exe) wcscpy(me, exe);
    a = CreateFileW(path_in(o, L"xo.txt"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); b = CreateFileW(path_in(x, L"xe.txt"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL);
    memset(&si, 0, sizeof si); si.cb = sizeof si; si.dwFlags = STARTF_USESTDHANDLES; si.hStdOutput = a; si.hStdError = b; _snwprintf(c, 3 * MAX_PATH, L"\"%ls\" x_ %hs", me, args);
    if (!CreateProcessW(me, c, NULL, NULL, TRUE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi)) { SAY("not started %lu", GetLastError()); return; }
    while (WaitForSingleObject(pi.hProcess, 50)) { l = strlen(o_); if (!seen) EnumWindows(boxes, (LPARAM)pi.dwProcessId); if (strlen(o_) != l) seen = 1; if (GetTickCount() - t0 > ms) { SAY(" ENDED BY FORCE"); TerminateProcess(pi.hProcess, 0xDEAD); WaitForSingleObject(pi.hProcess, 2000); } }
    GetExitCodeProcess(pi.hProcess, &e); if (strstr(args, "exec")) Sleep(700);
    SAY(" exit code=%lX", e); tell("says", a); tell("stderr", b); CloseHandle(pi.hProcess); CloseHandle(pi.hThread);
}
static void grp_exit(int arg)
{
    static const char *const n[] = { "exit(3)_and_exit(7)", "exit(3)_and__exit(7)", "exit(3)_and_ExitProcess(7)", "exit(3)_and__cexit", "exit(3).a_function_calls_exit(9)", "exit(3)_and_quick_exit(7)", "exit(3).a_function_calls__exit(9)", "main_thread_ended_and_exit(7)" }, *const en[] = { "exit", "_exit", "quick_exit" }; int k, i; char a[60]; (void)arg;
    for (k = 0; k < 2; k++) { use(k);
        for (i = 0; i < 8; i++) if ((i != 5 || GET(d_, "quick_exit")) && CASE("%s.%s", dn(), n[i])) { o_[0] = 0; snprintf(a, sizeof a, "exit %d %d", k, i); run_x(a, NULL, 4000); put_row(); }
        for (i = 0; i < 3; i++) if ((i != 2 || GET(d_, "quick_exit")) && CASE("%s.end_by_%s", dn(), en[i])) { o_[0] = 0; snprintf(a, sizeof a, "end %d %d", k, i); run_x(a, NULL, 4000); put_row(); } }
}
static void grp_assert(int arg)
{
    static const struct { const char *n; int h; } c[] = { { "app_type_0.handler", 0 }, { "app_type_1_console.handler", 1 }, { "app_type_2_gui.handler", 2 }, { "error_mode_1_stderr.handler", 3 }, { "error_mode_2_box.handler", 4 }, { "app_type_1_console.no_handler", 11 }, { "app_type_2_gui.no_handler", 12 }, { "abort.app_type_1", 21 }, { "abort.app_type_2", 22 }, { "app_type_not_set.handler", 9 } }; int k, i, g; char a[60]; WCHAR gui[MAX_PATH], me[MAX_PATH]; (void)arg;
    GetModuleFileNameW(NULL, me, MAX_PATH); path_in(gui, L"xgui.exe");
    if (GetFileAttributesW(gui) == INVALID_FILE_ATTRIBUTES) { HANDLE h; DWORD off = 0, n; WORD s = 2; CopyFileW(me, gui, FALSE); h = CreateFileW(gui, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL); SetFilePointer(h, 0x3C, NULL, FILE_BEGIN); ReadFile(h, &off, 4, &n, NULL); SetFilePointer(h, (LONG)off + 92, NULL, FILE_BEGIN); WriteFile(h, &s, 2, &n, NULL); CloseHandle(h); }
    for (k = 0; k < 2; k++) { use(k); for (g = 0; g < 2; g++) for (i = 0; i < 10; i++) if ((!g || i == 9 || i == 2) && CASE("%s.%s%s", dn(), c[i].n, g ? ".gui_program" : "")) { o_[0] = 0; snprintf(a, sizeof a, "assert %d %d", k, c[i].h); run_x(a, g ? gui : NULL, 3000); put_row(); } }
}
static void gv(const char *n) { char *v = F(char *, "getenv", const char *)(n); SAY(" %s=%s", n, !v ? "NULL" : strlen(v) > 9 ? "a long text" : v); }
static void grp_env2(int arg)
{
    static const char *const en[] = { "environ[0]_is_NULL", "environ_is_another_table", "environ_is_another_table.then__putenv_s", "environ_is_NULL" }, *const sn[] = { "_spawnve.without_SystemRoot", "_spawnve.environment_NULL", "_spawnv" }; static char *mine[] = { "PATH=mine", "Q=5", NULL }; int k, i; char a[60]; (void)arg;
    for (k = 0; k < 2; k++) { use(k); if (k) F(int, "_initialize_narrow_environment", void)();
        for (i = 0; i < 4; i++) if (CASE("%s.%s", dn(), en[i])) { char ***pe = GET(d_, "__p__environ") ? F(char ***, "__p__environ", void)() : (char ***)GET(d_, "_environ"); o_[0] = 0; g_exc = 0;
            TRY gv("PATH"); if (i == 0) (*pe)[0] = NULL; else *pe = i == 3 ? NULL : mine; gv("PATH"); gv("Q"); SAY(" |"); if (i != 1) { SAY(" _putenv_s=%d", F(int, "_putenv_s", const char *, const char *)("Q", "6")); gv("Q"); gv("PATH"); } SAY(" my table=%d first=%.9s", *pe == mine, *pe && **pe ? **pe : "NULL"); SAY(" PATH of the process=%lu", GetEnvironmentVariableA("PATH", NULL, 0) ? 1ul : 0ul); CATCH
            if (g_exc) { DWORD x = g_exc; g_exc = 0; SAY(" EXC %08lX", x); } put_row(); NEXT_PROCESS(); }
        for (i = 0; i < 3; i++) R(sn[i], { char me[MAX_PATH]; const char *av[5]; const char *ev[2]; HANDLE h, old = GetStdHandle(STD_OUTPUT_HANDLE); WCHAR o[MAX_PATH]; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE }; h = CreateFileW(path_in(o, L"sp.txt"), GENERIC_READ | GENERIC_WRITE, 7, &sa, CREATE_ALWAYS, 0, NULL); SetStdHandle(STD_OUTPUT_HANDLE, h); GetModuleFileNameA(NULL, me, MAX_PATH); av[0] = "x"; av[1] = "x_"; av[2] = "env"; av[3] = k ? "1" : "0"; av[4] = NULL; ev[0] = "A=1"; ev[1] = NULL; ERRNO = 77; SAY("result=%d", (int)F(intptr_t, i == 2 ? "_spawnv" : "_spawnve", int, const char *, const char *const *, const char *const *)(0, me, av, i ? NULL : ev)); SAY(" errno=%d", ERRNO); SetStdHandle(STD_OUTPUT_HANDLE, old); if (i) { SAY(" the child has %s", GetFileSize(h, NULL) > 60 ? "a full environment" : "little"); CloseHandle(h); } else tell("the child has", h); })
        if (CASE("%s._execve", dn())) { o_[0] = 0; snprintf(a, sizeof a, "exec %d 0", k); run_x(a, NULL, 5000); put_row(); }
    }
}
static const Group groups344[] = { { "grow", grp_grow, 0, 0, 10000 }, { "state", grp_state, 0, 0, 8000 }, { "calls", grp_calls, 0, 0, 10000 }, { "exit", grp_exit, 0, 0, 40000 }, { "assert", grp_assert, 0, 0, 40000 }, { "env", grp_env2, 0, 0, 15000 } };
static const Group groups344e[] = { { "env", grp_env2, 0, 0, 80000 } };
int main(int argc, char **argv)
{
    (void)groups344; (void)groups344e; (void)grp_env; (void)guarded; (void)sv_run; (void)grp_crt; (void)grp_byhandle; (void)grp_strict;
    if (argc > 3 && !strcmp(argv[1], "x_")) { HRESULT (WINAPI *w)(DWORD) = GET(GetModuleHandleW(L"kernel32.dll"), "WerSetFlags"); SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX); if (w) w(0x20); return x_child(argc, argv); }
#ifdef Q344_ENV
    return frame_main(argc, argv, groups344e, 1, "q1440env2");
#else
    return frame_main(argc, argv, groups344, 6, "q1440crtr");
#endif
}
