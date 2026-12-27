/* C runtime conformance: values Windows produces (Microsoft's documentation and Wine's conformance
 * tests in dlls/msvcrt/tests and dlls/ucrtbase/tests, which run on Windows), grouped per function.
 * The UCRT entry points come through the mingw headers; msvcrt.dll's own exports (its legacy printf,
 * its 32-bit time functions on x86) through GetProcAddress. Bugs found by the review are named next
 * to their checks. */
#include <ctype.h>
#include <direct.h>
#include <locale.h>
#include <errno.h>
#include <fenv.h>
#include <float.h>
#include <fpieee.h>
#include <math.h>
#include <setjmp.h>
#include <stdint.h>
#include <winternl.h>
#include <fcntl.h>
#include <io.h>
#include <sys/stat.h>
#include <sys/utime.h>
#include <mbctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <windows.h>

static int fails;
#define CHECK(c) do { if (!(c)) { printf("FAIL line %d: %s\n", __LINE__, #c); fails++; } } while (0)
static HMODULE msvcrt(void) { HMODULE m = GetModuleHandleA("msvcrt.dll"); return m ? m : LoadLibraryA("msvcrt.dll"); }
static void *crt(const char *n)
{
    void *p = (void *)GetProcAddress(msvcrt(), n);
    if (!p) { printf("FAIL missing msvcrt!%s\n", n); fails++; }
    return p;
}
/* type_info's vtable: Windows 11 10.0.26100's msvcrt.dll does not export it (no such row in tests/win_oracle/q1440
 * q1440_exports_*.tsv), but the type_info of one of its exceptions points at it */
static const void *type_info_vt(void)
{
    void *exc[3] = { crt("??_7exception@@6B@") };
    void **(__cdecl *rtti)(void *) = (void **(__cdecl *)(void *))crt("__RTtypeid");
    void **ti = rtti && exc[0] ? rtti(exc) : NULL;
    return ti ? *ti : NULL;
}
/* msvcrt.dll exports no _set_invalid_parameter_handler and never calls ucrtbase.dll's handler (Win11 26100, sweep324 p3.*); Titania's
 * msvcrt.dll still does so for the calls without a recording */
static void *set_ip_fn(void) { return (void *)GetProcAddress(LoadLibraryA("ucrtbase.dll"), "_set_invalid_parameter_handler"); }

/* ---- builtin export tables: each DLL's own table wins over its group host's ---- */
static void test_exports(void)
{
    /* a DLL's own table before its group host's (bug: msvcp140_codecvt_ids got msvcp140's codecvt id, depending on the
     * order the export tables registered in): ucrtbase and msvcrt.dll both export _snprintf, each its own */
    {
        HMODULE u = LoadLibraryA("ucrtbase.dll"), c = msvcrt();
        void *a = u ? (void *)GetProcAddress(u, "_snprintf") : NULL, *b = c ? (void *)GetProcAddress(c, "_snprintf") : NULL;
        CHECK(a && b && a != b);
    }
    /* the VC++ runtime's DLLs are Microsoft's (src/redist.cpp): no builtin (TITANIA_VCREDIST=0: nothing installs them) */
    SetLastError(0xdeadbeef);
    CHECK(!LoadLibraryA("msvcp140.dll") && GetLastError() == ERROR_MOD_NOT_FOUND);
    CHECK(!LoadLibraryA("msvcp140_codecvt_ids.dll") && !LoadLibraryA("concrt140.dll"));
#ifdef _WIN64
    /* type_info's destructor (__std_type_info_name takes the data after the vtable): one owner for the cached name (bug: msvcrt's "??1type_info" freed it with
     * another allocator and left it in vcruntime's list, which __std_type_info_destroy_list freed again) */
    {
        struct { const void *vt; char *name; char mangled[16]; } ti = { NULL, NULL, ".?AVFoo@@" };
        struct { void *next; } list = { NULL };
        HMODULE vc = msvcrt();   /* vcruntime's code, in the msvcrt group */
        const char *(__cdecl *name_fn)(void *, void *) = (const char *(__cdecl *)(void *, void *))GetProcAddress(vc, "__std_type_info_name");
        void (__cdecl *destroy)(void *) = (void (__cdecl *)(void *))GetProcAddress(vc, "__std_type_info_destroy_list");
        void (*dtor)(void *) = (void (*)(void *))crt("??1type_info@@UEAA@XZ");
        ti.vt = type_info_vt();
        CHECK(name_fn && destroy && dtor && ti.vt);
        if (name_fn && destroy && dtor) {
            const char *n = name_fn(&ti.name, &list);
            CHECK(n && !strcmp(n, "class Foo") && ti.name == n);
            dtor(&ti);
            CHECK(ti.name == NULL);
            destroy(&list);                  /* must not free the name a second time */
            CHECK(!strcmp(name_fn(&ti.name, &list), "class Foo"));
            destroy(&list);
            CHECK(ti.name != NULL);
        }
    }
#endif
    SetLastError(0xdeadbeef);
    CHECK(!GetProcAddress(msvcrt(), "no_such_crt_function") && GetLastError() == ERROR_PROC_NOT_FOUND);
}

/* ---- time ---- */
static void test_time(void)
{
    /* bug: msvcrt.cpp and msvcrt_extra.cpp both exported these; the winner (link order) neither set
     * errno nor rejected negative times */
    struct tm tm; __time64_t neg = -1, t0 = 0;
    errno = 0;
    CHECK(_difftime64(-1, 0) == 0 && errno == EINVAL);
    CHECK(_difftime64(10, 4) == 6.0);
    errno = 0;
    memset(&tm, 0, sizeof tm);
    CHECK(_localtime64_s(&tm, &neg) == EINVAL && errno == EINVAL && tm.tm_year == -1 && tm.tm_mday == -1);
    errno = 0;
    CHECK(_localtime64_s(&tm, NULL) == EINVAL && errno == EINVAL);
    CHECK(_localtime64_s(NULL, &t0) == EINVAL);
    CHECK(_localtime64_s(&tm, &t0) == 0 && (tm.tm_year == 70 || tm.tm_year == 69));

    /* bug: msvcrt.dll's time, localtime, gmtime, ctime, mktime and _mkgmtime were the 64-bit functions on
     * x86, where they take 32-bit times: time(&t) wrote 8 bytes into a 4-byte time_t */
    typedef int (__cdecl *time32_fn)(int *);
    int buf[3] = { 0x11111111, 0x22222222, 0x33333333 };
    int now = ((time32_fn)crt("time"))(&buf[0]);
    CHECK(now > 1600000000 && buf[0] == now);
    if (sizeof(void *) == 4) CHECK(buf[1] == 0x22222222);
    else CHECK(buf[1] == 0);
    __time64_t t64 = 0;
    struct tm *(__cdecl *p_gmtime)(const void *) = (struct tm *(__cdecl *)(const void *))crt("gmtime");
    struct tm *g = p_gmtime(&t64);   /* a zero 64-bit time is a zero 32-bit time too */
    CHECK(g && g->tm_year == 70 && g->tm_mday == 1 && g->tm_wday == 4);
    __time64_t t32 = 86400 * 2;           /* read as 4 bytes on x86, 8 on x64 */
    struct tm *(__cdecl *p_localtime)(const void *) = (struct tm *(__cdecl *)(const void *))crt("localtime");
    CHECK(p_localtime(&t32) != NULL);
    if (sizeof(void *) == 4) {
        __time32_t big = 0x7fffffff;      /* Win11 26100 accepts up to INT32_MAX (2038-01-19 03:14:07 UTC) */
        struct tm *gmax = p_gmtime(&big);
        CHECK(gmax && gmax->tm_year == 138 && gmax->tm_mon == 0 && gmax->tm_mday == 19 &&
              gmax->tm_hour == 3 && gmax->tm_min == 14 && gmax->tm_sec == 7);
        __time32_t under = -43201;
        errno = 0;
        CHECK(!p_gmtime(&under) && errno == EINVAL);
        char *(__cdecl *p_ctime)(const __time32_t *) = (char *(__cdecl *)(const __time32_t *))crt("ctime");
        __time32_t day = 86400 * 3 + 12 * 3600;
        CHECK(p_ctime(&day) && !strncmp(p_ctime(&day), "Sun Jan 04 ", 11));
        struct tm in = { 0, 0, 0, 1, 0, 100, 0, 0, 0 };
        CHECK(((int (__cdecl *)(struct tm *))crt("_mkgmtime"))(&in) == 946684800 && in.tm_wday == 6);
        struct tm late = { 0, 0, 0, 1, 0, 140, 0, 0, 0 };    /* 2040: no 32-bit time */
        CHECK(((int (__cdecl *)(struct tm *))crt("mktime"))(&late) == -1);
    }

    /* bug: on x86 (a 32-bit host time_t) times past 2038 failed or wrapped; the calendar is computed */
    __time64_t y2100 = 4102444800LL;         /* 2100-01-01 00:00:00 UTC, a Friday; 2100 is no leap year */
    struct tm *u = _gmtime64(&y2100);
    CHECK(u && u->tm_year == 200 && u->tm_mon == 0 && u->tm_mday == 1 && u->tm_wday == 5 && u->tm_yday == 0 && u->tm_hour == 0);
    struct tm feb = { 0, 0, 12, 29, 1, 200, 0, 0, 0 };   /* Feb 29 2100 carries over to Mar 1 */
    CHECK(_mkgmtime64(&feb) == y2100 + 59 * 86400 + 12 * 3600 && feb.tm_mon == 2 && feb.tm_mday == 1 && feb.tm_yday == 59);
    CHECK(_localtime64(&y2100) != NULL);
    struct tm lt = *_localtime64(&y2100);
    CHECK(_mktime64(&lt) == y2100);
    __time64_t over = 32536850400LL;       /* past UCRT _MAX__TIME64_T (0x793406FFF) + 1605600 */
    errno = 0;
    CHECK(!_gmtime64(&over) && errno == EINVAL);
    struct tm last = { 59, 59, 23, 31, 11, 1100, 0, 0, 0 };
    CHECK(_mkgmtime64(&last) == 32535215999LL);
    struct tm before = { 0, 0, 0, 1, 0, 69, 0, 0, -1 };   /* before 1970: -1 (Wine's mktime test) */
    CHECK(_mktime64(&before) == -1);
    struct tm norm = { 70, 59, 23, 31, 11, 99, 0, 0, 0 };  /* 1999-12-31 23:59:70 carries into 2000 */
    CHECK(_mkgmtime64(&norm) == 946684810 && norm.tm_year == 100 && norm.tm_mon == 0 && norm.tm_mday == 1 && norm.tm_sec == 10);

    /* asctime: Windows' fixed format and its checks (bug: glibc's strftime printed any field, and an
     * invalid weekday or day of the month was not refused) */
    struct tm a = { 41, 58, 2, 26, 10, 79, 1, 0, 0 };
    CHECK(!strcmp(asctime(&a), "Mon Nov 26 02:58:41 1979\n"));
    a.tm_wday = 3; a.tm_yday = 1300;
    CHECK(!strcmp(asctime(&a), "Wed Nov 26 02:58:41 1979\n"));                /* tm_yday is ignored */
    a.tm_mday = 28; a.tm_year = 8100;
    CHECK(!strcmp(asctime(&a), "Wed Nov 28 02:58:41 :000\n"));                 /* year 10000 */
    a.tm_year = 79; a.tm_wday = 7; errno = 0;
    CHECK(!asctime(&a) && errno == EINVAL);
    a.tm_wday = 3; a.tm_mon = 1; a.tm_mday = 30; errno = 0;
    CHECK(!asctime(&a) && errno == EINVAL);                                     /* February 30th */
    a.tm_mday = 28; a.tm_year = -1; errno = 0;
    CHECK(!asctime(&a) && errno == EINVAL);
    a.tm_year = 79;
    char ab[26]; wchar_t wb[26];
    CHECK(asctime_s(ab, sizeof ab, &a) == 0 && !strcmp(ab, "Wed Feb 28 02:58:41 1979\n"));
    errno = 0;
    CHECK(asctime_s(ab, 25, &a) == EINVAL && errno == EINVAL && !ab[0]);        /* (Win11 26100, sweep324 p3.asctime_s short) */
    CHECK(_wasctime_s(wb, 26, &a) == 0 && !wcscmp(wb, L"Wed Feb 28 02:58:41 1979\n"));
    CHECK(!wcscmp(_wasctime(&a), L"Wed Feb 28 02:58:41 1979\n"));
    CHECK(_ctime64_s(ab, sizeof ab, &y2100) == 0 && strlen(ab) == 25 && ab[24] == '\n');
    CHECK(_ctime64_s(ab, sizeof ab, &over) == EINVAL && !ab[0]);
    CHECK(_wctime64(&y2100) && wcslen(_wctime64(&y2100)) == 25);
}

/* ---- strftime: msvcrt.dll refuses C99 conversions, the UCRT has them (Wine's msvcrt time test) ---- */
static void test_strftime(void)
{
    size_t (__cdecl *ms)(char *, size_t, const char *, const struct tm *) = (void *)crt("strftime");
    size_t (__cdecl *u)(char *, size_t, const char *, const struct tm *) = (void *)GetProcAddress(LoadLibraryA("ucrtbase.dll"), "strftime");
    struct tm t = { 5, 4, 3, 2, 0, 103, 4, 1, 0 };   /* Thu 2003-01-02 03:04:05 */
    char b[64];
    static const char *const c99[] = { "%C", "%D", "%e", "%F", "%h", "%n", "%R", "%t", "%T", "%u" };
    for (int i = 0; i < 10; i++) {   /* bug: msvcrt.dll accepted them */
        errno = 0; b[0] = 'x';
        CHECK(ms(b, sizeof b, c99[i], &t) == 0 && errno == EINVAL && !b[0]);
    }
    CHECK(u && u(b, sizeof b, "%F %T %e", &t) == 22 && !strcmp(b, "2003-01-02 03:04:05  2"));
    CHECK(ms(b, sizeof b, "copy", NULL) == 4 && !strcmp(b, "copy"));   /* no struct needed (bug: EINVAL) */
    errno = 0;
    CHECK(ms(b, sizeof b, "%d", NULL) == 0 && errno == EINVAL);
    errno = 0;
    CHECK(ms(b, 2, "copy", &t) == 0 && errno == ERANGE && !b[0]);
    errno = 0;
    CHECK(ms(NULL, 0, "copy", &t) == 0 && errno == EINVAL);
    CHECK(ms(b, sizeof b, "%#d|%x|%X", &t) && !strcmp(b, "2|01/02/03|03:04:05"));
}

/* ---- _stat and _fstat: Windows' modes, drive numbers and path rules; the x86 layouts ---- */
static void test_stat(void)
{
    char tmp[MAX_PATH], dir[MAX_PATH], file[MAX_PATH], exe[MAX_PATH], slash[MAX_PATH];
    struct _stat64 st; int fds[2];
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof dir, "%scrtconf_st", tmp); CreateDirectoryA(dir, NULL);
    snprintf(file, sizeof file, "%s\\f.txt", dir);
    snprintf(exe, sizeof exe, "%s\\p.EXE", dir);
    snprintf(slash, sizeof slash, "%s\\", dir);
    FILE *f = fopen(file, "wb"); fputs("12345", f); fclose(f);
    fclose(fopen(exe, "wb"));
    /* bug: the host's permission bits came through (0644 files, 0755 directories) */
    CHECK(_stat64(file, &st) == 0 && st.st_mode == (_S_IFREG | 0666) && st.st_size == 5 && st.st_nlink == 1);
    CHECK(st.st_dev == 2 && st.st_rdev == 2 && st.st_mtime > 1600000000);
    CHECK(_stat64(exe, &st) == 0 && st.st_mode == (_S_IFREG | 0777));
    CHECK(_stat64(dir, &st) == 0 && st.st_mode == (_S_IFDIR | 0777) && st.st_size == 0);
    SetFileAttributesA(file, FILE_ATTRIBUTE_READONLY);
    CHECK(_stat64(file, &st) == 0 && st.st_mode == (_S_IFREG | 0444));
    SetFileAttributesA(file, FILE_ATTRIBUTE_NORMAL);
    char spaced[MAX_PATH]; snprintf(spaced, sizeof spaced, "%s   ", dir);
    CHECK(_stat64(spaced, &st) == 0 && (st.st_mode & _S_IFDIR));           /* trailing spaces do not count */
    errno = 0;
    CHECK(_stat64("c:", &st) == -1 && errno == ENOENT);
    CHECK(_stat64("c:/", &st) == 0 && st.st_dev == 2 && (st.st_mode & _S_IFDIR));
    errno = 0;
    CHECK(_stat64("c:\\no\\such\\file", &st) == -1 && errno == ENOENT);
    /* a trailing slash on a directory: both the UCRT and Win11 26100 msvcrt.dll accept it */
    CHECK(_stat64(slash, &st) == 0 && (st.st_mode & _S_IFDIR));
    int (__cdecl *ms_stat64)(const char *, struct _stat64 *) = (int (__cdecl *)(const char *, struct _stat64 *))crt("_stat64");
    errno = 0;
    CHECK(ms_stat64(slash, &st) == 0 && (st.st_mode & _S_IFDIR) && errno == 0);
    CHECK(ms_stat64(dir, &st) == 0);
    /* _fstat: pipes are FIFOs with the descriptor as device */
    CHECK(_pipe(fds, 256, _O_BINARY) == 0);
    CHECK(_fstat64(fds[0], &st) == 0 && st.st_mode == _S_IFIFO && st.st_dev == (unsigned)fds[0] && st.st_rdev == (unsigned)fds[0]);
    _close(fds[0]); _close(fds[1]);
    int fd = _open(file, _O_RDONLY);
    CHECK(_fstat64(fd, &st) == 0 && st.st_mode == (_S_IFREG | 0666) && st.st_size == 5);
    errno = 0;
    CHECK(_fstat64(-1, &st) == -1 && errno == EBADF);
    /* msvcrt.dll's _fstat/_stat/_stati64 layouts: x64 _stat64i32/_stat64, x86 _stat32/_stat32i64 (bug:
     * x86 _fstat used the x64 layout) */
    int (__cdecl *ms_fstat)(int, void *) = (int (__cdecl *)(int, void *))crt("_fstat");
    int (__cdecl *ms_stat)(const char *, void *) = (int (__cdecl *)(const char *, void *))crt("_stat");
    int (__cdecl *ms_stati64)(const char *, void *) = (int (__cdecl *)(const char *, void *))crt("_stati64");
    if (sizeof(void *) == 4) {
        struct _stat32 s32; struct _stat32i64 s32i64;
        CHECK(ms_fstat(fd, &s32) == 0 && s32.st_size == 5 && s32.st_mtime > 1600000000);
        CHECK(ms_stat(file, &s32) == 0 && s32.st_size == 5 && s32.st_mtime > 1600000000);
        CHECK(ms_stati64(file, &s32i64) == 0 && s32i64.st_size == 5 && s32i64.st_mtime > 1600000000);
    } else {
        struct _stat64i32 s; struct _stat64 s64;
        CHECK(ms_fstat(fd, &s) == 0 && s.st_size == 5 && s.st_mtime > 1600000000);
        CHECK(ms_stat(file, &s) == 0 && s.st_size == 5);
        CHECK(ms_stati64(file, &s64) == 0 && s64.st_size == 5 && s64.st_mtime > 1600000000);
    }
    _close(fd);
    /* _utime and _futime (bug: the 32-bit and descriptor variants were missing) */
    struct __utimbuf32 u32 = { 1000000000, 1000000000 };
    CHECK(_utime32(file, &u32) == 0 && _stat64(file, &st) == 0 && st.st_mtime == 1000000000);
    fd = _open(file, _O_RDWR);
    struct __utimbuf64 u64 = { 1100000000, 1100000000 };
    CHECK(_futime64(fd, &u64) == 0 && _stat64(file, &st) == 0 && st.st_mtime == 1100000000);
    CHECK(_futime32(fd, &u32) == 0 && _stat64(file, &st) == 0 && st.st_mtime == 1000000000);
    _close(fd);
    errno = 0;
    CHECK(_futime64(-1, &u64) == -1 && errno == EBADF);
    errno = 0;
    CHECK(_utime32("c:\\no\\such\\file", &u32) == -1 && errno == ENOENT);
    /* msvcrt.dll's _findfirst: _finddata32_t on x86, _finddata64i32_t on x64 */
    char pat[MAX_PATH]; snprintf(pat, sizeof pat, "%s\\f.*", dir);
    intptr_t (__cdecl *ms_findfirst)(const char *, void *) = (intptr_t (__cdecl *)(const char *, void *))crt("_findfirst");
    int (__cdecl *ms_findclose)(intptr_t) = (int (__cdecl *)(intptr_t))crt("_findclose");
    if (sizeof(void *) == 4) {
        struct _finddata32_t fd32; intptr_t h = ms_findfirst(pat, &fd32);
        CHECK(h != -1 && !strcmp(fd32.name, "f.txt") && fd32.size == 5 && fd32.time_write == 1000000000);
        if (h != -1) ms_findclose(h);
    } else {
        struct _finddata64i32_t fd64; intptr_t h = ms_findfirst(pat, &fd64);
        CHECK(h != -1 && !strcmp(fd64.name, "f.txt") && fd64.size == 5 && fd64.time_write == 1000000000);
        if (h != -1) ms_findclose(h);
    }
    DeleteFileA(file); DeleteFileA(exe); RemoveDirectoryA(dir);
}

/* ---- printf: msvcrt.dll's legacy rules and the UCRT's options (Wine's printf tests, run on Windows) ---- */
typedef int (__cdecl *sprintf_fn)(char *, const char *, ...);
static int __cdecl ucrt_vs(unsigned __int64 opt, char *b, size_t n, const char *f, ...)
{
    va_list a; va_start(a, f); int r = __stdio_common_vsprintf(opt, b, n, f, NULL, a); va_end(a); return r;
}
static void test_printf(void)
{
    char b[128]; int x = 0;
    sprintf_fn ms = (sprintf_fn)crt("sprintf");
    double ind; unsigned __int64 indbits = 0xFFF8000000000000ull; memcpy(&ind, &indbits, 8);
    /* bug: msvcrt.dll prints three exponent digits, the old formatter two */
    CHECK(ms(b, "%+#23.15e", 789456123.0) == 23 && !strcmp(b, "+7.894561230000000e+008"));
    CHECK(ms(b, "%#1.1g", 789456123.0) && !strcmp(b, "8.e+008"));
    /* bug: invalid characters print as text; a format ending in a conversion prints nothing */
    ms(b, "%_1I64d", 100ull); CHECK(!strcmp(b, "_1I64d"));
    ms(b, "%Iq", 1); CHECK(!strcmp(b, "Iq"));
    ms(b, "%I64D", 1ull); CHECK(!strcmp(b, "D"));
    ms(b, "%b%3h"); CHECK(!strcmp(b, "b"));
    ms(b, "%k%m%q%r%t%v%y%z"); CHECK(!strcmp(b, "kmqrtvyz"));
    ms(b, "%w0s", L"x"); CHECK(!strcmp(b, "0s"));
    ms(b, "%#+ -03whlls", L"wide"); CHECK(!strcmp(b, "wide"));   /* l/w win over h */
    ms(b, "%04s|%04c", "foo", '1'); CHECK(!strcmp(b, "0foo|0001"));
    ms(b, "%#012x|%#.0x|%#o", 1, 0, 0); CHECK(!strcmp(b, "0x0000000001||0"));
    ms(b, "%hhx", 0x12345); CHECK(!strcmp(b, "2345"));              /* msvcrt.dll: hh is h */
    /* bug: specials and halfway rounding */
    ms(b, "%lf|%le|%lg", ind, NAN, INFINITY); CHECK(!strcmp(b, "-1.#IND00|1.#QNAN0e+000|1.#INF"));
    ms(b, "%010.2lf", INFINITY); CHECK(!strcmp(b, "0000001.#J"));
    ms(b, "%.0f %.0f %.0f", 0.5, 1.5, -0.5); CHECK(!strcmp(b, "1 2 -1"));
    ms(b, "%.30f", 1.0 / 3.0); CHECK(!strcmp(b, "0.333333333333333310000000000000"));   /* 17 digits */
    ms(b, "%*1d|%0*0d", 1, 3, 1, 2); CHECK(!strcmp(b, "          3|0000000002"));
    errno = 0;
    CHECK(ms(b, "%wZ", &(UNICODE_STRING){ 5, 8, (wchar_t *)L"wide" }) == -1 && errno == EINVAL);
    errno = 0;
    CHECK(ms(b, "asdf%n", &x) == -1 && errno == EINVAL && x == 0);
    _set_printf_count_output(1);
    CHECK(ms(b, "asdf%n", &x) == 4 && x == 4);
    _set_printf_count_output(0);
    /* the UCRT */
    CHECK(ucrt_vs(0, b, sizeof b, "%E|%.0f|%.0f", 1.23, 0.5, 2.5) && !strcmp(b, "1.230000E+00|1|3"));
    CHECK(ucrt_vs(0x20, b, sizeof b, "%.0f|%.0f", 0.5, 2.5) && !strcmp(b, "0|2"));                 /* STANDARD_ROUNDING */
    CHECK(ucrt_vs(0, b, sizeof b, "%f %F %f", INFINITY, NAN, ind) && !strcmp(b, "inf NAN -nan(ind)"));
    CHECK(ucrt_vs(0x8, b, sizeof b, "%f|%Fd", NAN, 7) && !strcmp(b, "1.#QNAN0|7"));
    CHECK(ucrt_vs(0, b, sizeof b, "%.30f", 1.0 / 3.0) && !strcmp(b, "0.333333333333333314829616256247"));
    /* exact ties need the whole expansion, near-ties must not be taken for ties */
    CHECK(ucrt_vs(0, b, sizeof b, "%.1f|%.2f|%.1f", 0.25, 1.005, 0.35) && !strcmp(b, "0.3|1.00|0.3"));
    CHECK(ucrt_vs(0x20, b, sizeof b, "%.1f|%.1f", 0.25, 0.75) && !strcmp(b, "0.2|0.8"));
    CHECK(ucrt_vs(0, b, sizeof b, "%.3e|%.0e", 9.9995, 5e-324) && !strcmp(b, "9.999e+00|5e-324"));
    { char big[400]; CHECK(ucrt_vs(0, big, sizeof big, "%.0f", 1e300) == 301 && !strncmp(big, "100000000000000005250", 21)); }
    CHECK(ucrt_vs(0, b, sizeof b, "%a|%.0a|%.2a", 0.1, 1.5, 0.1) && !strcmp(b, "0x1.999999999999ap-4|0x2p+0|0x1.9ap-4"));
    CHECK(ucrt_vs(0, b, sizeof b, "%0*2d|%*0d", 1, 3, 1, 2) && !strcmp(b, "03|2"));
    CHECK(ucrt_vs(0, b, sizeof b, "%zx %jd", (size_t)-1, (intmax_t)-5) && !strcmp(b, sizeof(void *) == 8 ? "ffffffffffffffff -5" : "ffffffff -5"));
    CHECK(ucrt_vs(2, b, sizeof b, "Z:\\proc\\self\\task\\%lu\\comm|%llu|%hu", (unsigned long)4242, 1ull << 40, 0x12345) && !strcmp(b, "Z:\\proc\\self\\task\\4242\\comm|1099511627776|9029"));
    /* buffer rules: legacy (no terminator when it just fits), C99, the UCRT default (-2) */
    memset(b, 'X', 8);
    CHECK(ucrt_vs(1, b, 4, "abcd") == 4 && b[4] == 'X');
    CHECK(ucrt_vs(2, b, 4, "abcdef") == 6 && !strcmp(b, "abc"));
    CHECK(ucrt_vs(0, b, 4, "abcdef") == -2 && !strcmp(b, "abc"));
    CHECK(ucrt_vs(0, NULL, 0, "abcdef") == 6 && ucrt_vs(0, b, 0, "") == -1);
    /* bug: %n in the UCRT is an invalid parameter until _set_printf_count_output */
    errno = 0;
    CHECK(ucrt_vs(0, b, sizeof b, "ab%n", &x) == -1 && errno == EINVAL);
    _set_printf_count_output(1);
    CHECK(ucrt_vs(0, b, sizeof b, "ab%n", &x) == 2 && x == 2);
    _set_printf_count_output(0);
    /* positional arguments: only the _p functions */
    CHECK(_sprintf_p(b, sizeof b, "%2$s %1$d", 1234, "test") == 9 && !strcmp(b, "test 1234"));
    CHECK(_sprintf_p(b, sizeof b, "%2$*3$s %2$.*1$s", 2, "test", 3) == 7 && !strcmp(b, "test te"));
    errno = 0;
    CHECK(_sprintf_p(b, sizeof b, "%d %1$d", 1) == -1 && errno == EINVAL);
    /* the _s functions: too small is an invalid parameter, the buffer emptied */
    errno = 0;
    CHECK(sprintf_s(b, 4, "%s", "abcd") == -1 && errno == ERANGE && !b[0]);
    CHECK(_snprintf_s(b, 6, _TRUNCATE, "AB%uC", 123) == -1 && !strcmp(b, "AB123"));
    CHECK(_scprintf("%d-%s", 42, "xy") == 5);
    /* missing before: _get/_set_output_format */
    unsigned (__cdecl *set_of)(unsigned) = (unsigned (__cdecl *)(unsigned))crt("_set_output_format");
    CHECK(set_of(1 /* _TWO_DIGIT_EXPONENT */) == 0);
    ms(b, "%e", 1.0); CHECK(!strcmp(b, "1.000000e+00"));
    set_of(0);
}

/* ---- the floating-point environment (bug: _controlfp/_statusfp/_clearfp/_fpreset were fakes that changed
 * nothing and reported 0x9001F and a clear status; <fenv.h> was missing) ---- */
static volatile double vzero = 0.0, vone = 1.0, vthree = 3.0;
static int fpe_caught;
static LONG CALLBACK on_fpe(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != STATUS_FLOAT_DIVIDE_BY_ZERO && c != STATUS_FLOAT_MULTIPLE_TRAPS) return EXCEPTION_CONTINUE_SEARCH;
    fpe_caught = 1;
    _clearfp();
    _controlfp(_MCW_EM, _MCW_EM);
#ifdef _WIN64
    ep->ContextRecord->MxCsr = (ep->ContextRecord->MxCsr | 0x1f80) & ~0x3fu;   /* the one Windows loads */
#else
    /* the x87 state of the resumed code: mask and clear (FSAVE part and FXSAVE image) */
    ep->ContextRecord->FloatSave.ControlWord |= 0x3f; ep->ContextRecord->FloatSave.StatusWord &= ~0xbfu;
    *(WORD *)&ep->ContextRecord->ExtendedRegisters[0] |= 0x3f; *(WORD *)&ep->ContextRecord->ExtendedRegisters[2] &= ~0xbfu;
    *(DWORD *)&ep->ContextRecord->ExtendedRegisters[24] = (*(DWORD *)&ep->ContextRecord->ExtendedRegisters[24] | 0x1f80) & ~0x3fu;
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
/* ---- _except1 (ucrtbase, api-ms-win-crt-math): masked in the caller's word: the flag and the adjusted result;
 * unmasked: restores cw BEFORE raising STATUS_FLOAT_* with a full _FPIEEE_RECORD whose Result is read back on
 * continue (bug: missing; then Wine bitmask bug swallowed unmasked O/U/Z when inexact was masked) ---- */
_Static_assert(sizeof(_FPIEEE_RECORD) == 112, "_FPIEEE_RECORD size on x86/x64");
static DWORD ex1_code; static DWORD ex1_nparams; static unsigned ex1_cw_in_handler;
static _FPIEEE_RECORD ex1_rec; static int ex1_override_res; static double ex1_new_res;
static LONG CALLBACK on_ex1(EXCEPTION_POINTERS *ep)
{
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c < 0xC000008D || c > 0xC0000093) return EXCEPTION_CONTINUE_SEARCH;
    ex1_code = c; ex1_nparams = ep->ExceptionRecord->NumberParameters;
    ex1_cw_in_handler = _controlfp(0, 0);
    if (ex1_nparams && ep->ExceptionRecord->ExceptionInformation[0]) {
        _FPIEEE_RECORD *rec = (_FPIEEE_RECORD *)ep->ExceptionRecord->ExceptionInformation[0];
        ex1_rec = *rec;
        if (ex1_override_res) {
            rec->Result.Value.Fp64Value = ex1_new_res;
            rec->Result.OperandValid = 1;
        }
    }
    return EXCEPTION_CONTINUE_EXECUTION;   /* a software exception: resumes after RaiseException */
}
static void test_except1(void)
{
    typedef double (__cdecl *except1_fn)(DWORD, int, double, double, DWORD, void *);
    except1_fn ex1 = (except1_fn)GetProcAddress(LoadLibraryA("ucrtbase.dll"), "_except1");
    except1_fn ex1m = (except1_fn)GetProcAddress(LoadLibraryA("api-ms-win-crt-math-l1-1-0.dll"), "_except1");
    CHECK(ex1 && ex1m);
    if (!ex1 || !ex1m) return;
#ifdef _WIN64
    const DWORD all_masked   = 0x1f80,
                no_inexact   = 0x1f80 & ~0x1000u,
                no_underflow = 0x1f80 & ~0x0800u,
                no_overflow  = 0x1f80 & ~0x0400u,
                no_zerodiv   = 0x1f80 & ~0x0200u,
                no_invalid   = 0x1f80 & ~0x0080u,
                round_down   = 0x1f80 | 0x2000u,
                round_up     = 0x1f80 | 0x4000u,
                round_chop   = 0x1f80 | 0x6000u,
                dn_flush     = 0x1f80 | 0x8040u;
#else
    const DWORD all_masked   = 0x27f,
                no_inexact   = 0x27f & ~0x20u,
                no_underflow = 0x27f & ~0x10u,
                no_overflow  = 0x27f & ~0x08u,
                no_zerodiv   = 0x27f & ~0x04u,
                no_invalid   = 0x27f & ~0x01u,
                round_down   = 0x27f | 0x400u,
                round_up     = 0x27f | 0x800u,
                round_chop   = 0x27f | 0xc00u;
#endif
    _clearfp();
    /* masked: the flags, the result (overflow: infinity or DBL_MAX per rounding mode, underflow: zero of its sign) */
    CHECK(ex1(0x10, 2, 1.0, 2.5, all_masked, NULL) == 2.5 && (_statusfp() & _SW_INEXACT));
    _clearfp();
    double r = ex1m(0x11, 2, 1e300, -1e308, all_masked, NULL);
    CHECK(isinf(r) && r < 0 && (_statusfp() & (_SW_OVERFLOW | _SW_INEXACT)) == (_SW_OVERFLOW | _SW_INEXACT));
    _clearfp();
    CHECK(ex1(0x11, 2, 1e300,  1e308, round_chop, NULL) ==  DBL_MAX);
    CHECK(ex1(0x11, 2, 1e300, -1e308, round_chop, NULL) == -DBL_MAX);
    CHECK(ex1(0x11, 2, 1e300,  1e308, round_down, NULL) ==  DBL_MAX);
    CHECK(isinf(ex1(0x11, 2, 1e300, -1e308, round_down, NULL)));
    CHECK(ex1(0x11, 2, 1e300, -1e308, round_up,   NULL) == -DBL_MAX);
    CHECK(isinf(ex1(0x11, 2, 1e300,  1e308, round_up,   NULL)));
    _clearfp();
    r = ex1(0x12, 2, 1e-300, -1e-310, all_masked, NULL);
    CHECK(r == 0.0 && signbit(r) && (_statusfp() & _SW_UNDERFLOW));
    _clearfp();
    CHECK(ex1(0x4, 3, 1.0, 7.0, all_masked, NULL) == 7.0 && (_statusfp() & _SW_ZERODIVIDE));
    _clearfp();
    CHECK(ex1(0x8, 3, 1.0, 9.0, all_masked, NULL) == 9.0 && (_statusfp() & _SW_INVALID));
    _clearfp();
    /* H2: fpe == 0x18 (invalid + inexact) with all masked must NOT spuriously raise */
    CHECK(ex1(0x18, 3, 1.0, 9.0, all_masked, NULL) == 9.0 && (_statusfp() & (_SW_INVALID | _SW_INEXACT)) == (_SW_INVALID | _SW_INEXACT));
    _clearfp();

    /* unmasked: H2 all compound flag combinations, M1 full _FPIEEE_RECORD + Result writeback, M2 cw restored before RaiseException */
    void *h = AddVectoredExceptionHandler(1, on_ex1);
    ex1_override_res = 0;

    /* H2 + M1: fpe = 0x10 (inexact), op = 0x905 (tests 12-bit Operation > 0x7ff, previously truncated in WORD) */
    ex1_code = 0; memset(&ex1_rec, 0, sizeof ex1_rec);
    CHECK(ex1(0x10, 0x905, 1.5, 3.0, no_inexact, NULL) == 3.0);
    CHECK(ex1_code == STATUS_FLOAT_INEXACT_RESULT && ex1_nparams == 1);
    CHECK(ex1_rec.Operation == 0x905 && ex1_rec.RoundingMode == _FpRoundNearest);
    CHECK(ex1_rec.Cause.Inexact && !ex1_rec.Cause.Overflow && ex1_rec.Enable.Inexact && ex1_rec.Status.Inexact);
    CHECK(ex1_rec.Operand1.OperandValid && ex1_rec.Operand1.Format == _FpFormatFp64 && ex1_rec.Operand1.Value.Fp64Value == 1.5);
    CHECK(!ex1_rec.Operand2.OperandValid);
    CHECK(ex1_rec.Result.OperandValid && ex1_rec.Result.Format == _FpFormatFp64 && ex1_rec.Result.Value.Fp64Value == 3.0);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();

    /* H2: fpe = 0x11 (overflow|inexact) with overflow unmasked, inexact masked -> MUST raise STATUS_FLOAT_OVERFLOW */
    ex1_code = 0; memset(&ex1_rec, 0, sizeof ex1_rec);
    r = ex1(0x11, 6, 2.5, 4.0, no_overflow, NULL);
    CHECK(r == 4.0 && ex1_code == STATUS_FLOAT_OVERFLOW && !(_statusfp() & _SW_OVERFLOW));
    CHECK(ex1_rec.Cause.Overflow && !ex1_rec.Cause.Inexact && ex1_rec.Status.Overflow && ex1_rec.Status.Inexact);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();

    /* H2: fpe = 0x11 (overflow|inexact) with overflow masked, inexact unmasked -> MUST raise STATUS_FLOAT_INEXACT_RESULT */
    ex1_code = 0; memset(&ex1_rec, 0, sizeof ex1_rec);
    r = ex1(0x11, 6, 2.5, 1e308, no_inexact, NULL);
    CHECK(isinf(r) && r > 0 && ex1_code == STATUS_FLOAT_INEXACT_RESULT);
    CHECK(ex1_rec.Cause.Inexact && !ex1_rec.Cause.Overflow && ex1_rec.Status.Overflow && ex1_rec.Status.Inexact);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();

    /* H2: fpe = 0x12 (underflow|inexact): unmasked underflow, then unmasked inexact */
    ex1_code = 0;
    CHECK(ex1(0x12, 7, 1e-300, -1e-310, no_underflow, NULL) == -1e-310 && ex1_code == STATUS_FLOAT_UNDERFLOW);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();
    ex1_code = 0;
    r = ex1(0x12, 7, 1e-300, -1e-310, no_inexact, NULL);
    CHECK(r == 0.0 && signbit(r) && ex1_code == STATUS_FLOAT_INEXACT_RESULT);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();

    /* H2: fpe = 0x14 (zerodiv|inexact): unmasked zerodiv, then unmasked inexact */
    ex1_code = 0;
    CHECK(ex1(0x14, 8, 0.0, 7.0, no_zerodiv, NULL) == 7.0 && ex1_code == STATUS_FLOAT_DIVIDE_BY_ZERO);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();
    ex1_code = 0;
    CHECK(ex1(0x14, 8, 0.0, 7.0, no_inexact, NULL) == 7.0 && ex1_code == STATUS_FLOAT_INEXACT_RESULT);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();

    /* H2: fpe = 0x18 (invalid|inexact): unmasked invalid, then unmasked inexact */
    ex1_code = 0;
    CHECK(ex1(0x18, 9, -1.0, 9.0, no_invalid, NULL) == 9.0 && ex1_code == STATUS_FLOAT_INVALID_OPERATION);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();
    ex1_code = 0;
    CHECK(ex1(0x18, 9, -1.0, 9.0, no_inexact, NULL) == 9.0 && ex1_code == STATUS_FLOAT_INEXACT_RESULT);
    _controlfp(_MCW_EM, _MCW_EM); _clearfp();

    /* M1 + M2: handler modifies rec->Result (read back on continue) AND sees cw ALREADY restored before RaiseException */
    _controlfp(_RC_CHOP | _MCW_EM, _MCW_RC | _MCW_EM);   /* simulate math helper's internal temporary cw */
    ex1_code = 0; ex1_cw_in_handler = 0; ex1_override_res = 1; ex1_new_res = 42.5;
    r = ex1(0x11, 10, 3.25, 4.0, (no_overflow | (round_down & ~all_masked)), NULL);
    ex1_override_res = 0;
    CHECK(ex1_code == STATUS_FLOAT_OVERFLOW && r == 42.5);
    CHECK((ex1_cw_in_handler & _MCW_RC) == _RC_DOWN && !(ex1_cw_in_handler & _EM_OVERFLOW));
    CHECK(ex1_rec.RoundingMode == _FpRoundMinusInfinity);
    _controlfp(_MCW_EM | _RC_NEAR, _MCW_EM | _MCW_RC); _clearfp();

    RemoveVectoredExceptionHandler(h);
    /* the caller's word becomes the control word (including x64 denormal control MCW_DN) */
    ex1(0x10, 2, 1.0, 1.0, round_down, NULL);
    CHECK((_controlfp(0, 0) & _MCW_RC) == _RC_DOWN && (_controlfp(0, 0) & (_MCW_EM & ~_EM_DENORMAL)) == (_MCW_EM & ~_EM_DENORMAL));
#ifdef _WIN64
    ex1(0x10, 2, 1.0, 1.0, dn_flush, NULL);
    CHECK((_controlfp(0, 0) & _MCW_DN) == _DN_FLUSH);
#endif
    ex1(0x10, 2, 1.0, 1.0, all_masked, NULL);
    CHECK((_controlfp(0, 0) & _MCW_RC) == _RC_NEAR);
#ifdef _WIN64
    CHECK((_controlfp(0, 0) & _MCW_DN) == _DN_SAVE);
#else
    CHECK((_controlfp(0, 0) & _MCW_PC) == _PC_53);
#endif
    _clearfp();
}
static void test_fenv(void)
{
    /* the UCRT's <fenv.h> by name: mingw's header has its own inline versions */
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    int (__cdecl *p_fegetround)(void) = (void *)GetProcAddress(u, "fegetround");
    int (__cdecl *p_fesetround)(int) = (void *)GetProcAddress(u, "fesetround");
    int (__cdecl *p_fetestexcept)(int) = (void *)GetProcAddress(u, "fetestexcept");
    int (__cdecl *p_feclearexcept)(int) = (void *)GetProcAddress(u, "feclearexcept");
    int (__cdecl *p_feraiseexcept)(int) = (void *)GetProcAddress(u, "feraiseexcept");
    int (__cdecl *p_fegetenv)(void *) = (void *)GetProcAddress(u, "fegetenv");
    int (__cdecl *p_fesetenv)(const void *) = (void *)GetProcAddress(u, "fesetenv");
    void (__cdecl *p_fpreset)(void) = (void (__cdecl *)(void))crt("_fpreset");
    CHECK(p_fegetround && p_fesetround && p_fetestexcept && p_feclearexcept && p_feraiseexcept && p_fegetenv && p_fesetenv);
    enum { UFE_UPWARD = 0x200, UFE_DOWNWARD = 0x100, UFE_TOWARDZERO = 0x300, UFE_DIVBYZERO = 0x8, UFE_INVALID = 0x10 };
    unsigned cw = _controlfp(0, 0), cur;
    CHECK((cw & _MCW_EM) == (_MCW_EM & ~_EM_DENORMAL) || (cw & _MCW_EM) == _MCW_EM);
    CHECK((cw & _MCW_RC) == _RC_NEAR);
    /* rounding mode: really applied (0.1 rounds up to the nearest double, down when chopped) */
    volatile double ten = 10.0, r = vone / ten, nearest = r;
    CHECK((_controlfp(_RC_CHOP, _MCW_RC) & _MCW_RC) == _RC_CHOP && (_controlfp(0, 0) & _MCW_RC) == _RC_CHOP);
    CHECK(p_fegetround() == UFE_TOWARDZERO);
    r = vone / ten; CHECK(r < nearest);
    CHECK(p_fesetround(UFE_DOWNWARD) == 0 && (_controlfp(0, 0) & _MCW_RC) == _RC_DOWN);
    r = vone / ten; CHECK(r < nearest);
    CHECK(p_fesetround(UFE_UPWARD) == 0); r = vone / ten; CHECK(r == nearest);
    CHECK(p_fesetround(12345) != 0);
    _controlfp(_RC_NEAR, _MCW_RC);
    /* status flags */
    _clearfp();
    CHECK(_statusfp() == 0);
    r = vone / vzero;
    CHECK(_statusfp() & _SW_ZERODIVIDE);
    CHECK(p_fetestexcept(UFE_DIVBYZERO) == UFE_DIVBYZERO);
    CHECK(_clearfp() & _SW_ZERODIVIDE);
    CHECK(_statusfp() == 0 && !p_fetestexcept(0x1f));
    CHECK(p_feraiseexcept(UFE_INVALID) == 0 && p_fetestexcept(UFE_INVALID));
    CHECK(p_feclearexcept(UFE_INVALID) == 0 && !p_fetestexcept(UFE_INVALID));
    /* fegetenv / fegetexceptflag must write exactly 8 / 4 bytes on x64 too (sibling LP64 unsigned long bug) */
    struct { fenv_t env; DWORD canary; } ev = { { 0, 0 }, 0xDEADBEEFu };
    CHECK(p_fegetenv(&ev.env) == 0 && ev.canary == 0xDEADBEEFu);
    p_fesetround(UFE_DOWNWARD);
    CHECK(p_fesetenv(&ev.env) == 0 && p_fegetround() == 0);
    int (__cdecl *p_fegetexceptflag)(fexcept_t *, int) = (void *)GetProcAddress(u, "fegetexceptflag");
    if (p_fegetexceptflag) {
        struct { fexcept_t fl; DWORD canary; } ef = { 0, 0xCAFEBABEu };
        CHECK(p_fegetexceptflag(&ef.fl, FE_ALL_EXCEPT) == 0 && ef.canary == 0xCAFEBABEu);
    }
    /* an unmasked exception traps as a STATUS_FLOAT_* exception; the handler masks it and resumes
     * (bug: CONTEXT::MxCsr was overwritten by FltSave's on resume, so the fault repeated forever) */
    void *h = AddVectoredExceptionHandler(1, on_fpe);
    _clearfp();
    _controlfp(_MCW_EM & ~_EM_ZERODIVIDE, _MCW_EM);
    r = vone / vzero;
    _controlfp(_MCW_EM, _MCW_EM);
    RemoveVectoredExceptionHandler(h);
    CHECK(fpe_caught);
    _clearfp();
    /* _controlfp_s: invalid mask bits */
    errno = 0;
    CHECK(_controlfp_s(&cur, 0xf0000000, 0xf0000000) == EINVAL && errno == EINVAL);
    errno = 0;
    CHECK(_controlfp_s(&cur, 0, 0xf0000000) == 0 && errno == 0);   /* invalid bits masked but not set: fine (Windows 26100) */
    CHECK(_controlfp_s(&cur, _RC_DOWN, _MCW_RC) == 0 && (cur & _MCW_RC) == _RC_DOWN);
    CHECK(_controlfp_s(NULL, _RC_UP, _MCW_RC) == 0 && (_controlfp(0, 0) & _MCW_RC) == _RC_UP);   /* the word pointer is optional */
    CHECK(_controlfp_s(&cur, 0, 0) == 0 && (cur & _MCW_RC) == _RC_UP);                          /* mask 0 only reads */
    CHECK((_controlfp(_EM_DENORMAL, _EM_DENORMAL) & _EM_DENORMAL) == (_controlfp(0, 0) & _EM_DENORMAL));   /* _controlfp leaves it */
    p_fpreset();
    CHECK((_controlfp(0, 0) & _MCW_RC) == _RC_NEAR);
#ifndef _WIN64
    CHECK((_controlfp(0, 0) & _MCW_PC) == _PC_53);       /* a Windows thread's x87 precision */
    _controlfp(_PC_24, _MCW_PC);
    CHECK((_controlfp(0, 0) & _MCW_PC) == _PC_24);
    unsigned short fcw; __asm__ __volatile__("fnstcw %0" : "=m"(fcw)); CHECK(((fcw >> 8) & 3) == 0);
    _controlfp(_PC_53, _MCW_PC);
    unsigned x87, sse;
    CHECK(__control87_2(0, 0, &x87, &sse) && (x87 & _MCW_PC) == _PC_53 && (sse & _MCW_RC) == _RC_NEAR);
#else
    CHECK(_controlfp_s(&cur, _PC_24, _MCW_PC) == EINVAL);   /* no precision control on x64 */
#endif
}

/* ---- scanf (Wine's msvcrt/ucrtbase scanf tests, run on Windows) ---- */
typedef int (__cdecl *sscanf_fn)(const char *, const char *, ...);
static int __cdecl ucrt_ss(const char *s, const char *f, ...)
{
    va_list a; va_start(a, f); int r = __stdio_common_vsscanf(0, s, (size_t)-1, f, NULL, a); va_end(a); return r;
}
static void test_scanf(void)
{
    sscanf_fn ms = (sscanf_fn)crt("sscanf"), ms_s = (sscanf_fn)crt("sscanf_s");
    char b1[16] = "", b2[16] = "b"; int r = 0; void *p = (void *)1; double d = 0; char c;
    /* bug: after the end of the input the next conversion read past the terminator */
    CHECK(ms("a", "%s%s", b1, b2) == 1 && !strcmp(b1, "a") && b2[0] == 'b');
    CHECK(ucrt_ss("a", "%s%s", b1, b2) == 1);
    /* bug: widths and sizes in any order; msvcrt.dll's hh is int */
    r = 0xdeadbeef; CHECK(ms("12345678", "%h02d", &r) == 1 && r == (int)0xdead000c);
    r = 0xdeadbeef; CHECK(ms("12345678", "%2h0d", &r) == 1 && r == (int)0xdead614e);
    r = 0xdeadbeef; CHECK(ms("12345678", "%hhd", &r) == 1 && r == 12345678);
    /* bug: msvcrt.dll: %P is %p, %p takes no 0x, '%' and any character match it; the UCRT refuses those */
    CHECK(ms("0x46F173", "%p", &p) == 1 && p == NULL);
    CHECK(ms("1234", "%P", &p) == 1 && p == (void *)0x1234);
    CHECK(ucrt_ss("1234", "%P", &p) == 0);
    CHECK(ms("\"%12@", "%\"%%%d%@", &r) == 1 && r == 12);
    CHECK(ucrt_ss("\"%12@", "%\"%%%d%@", &r) == 0);
    CHECK(ms("\x81\x82test", "\x81%\x82%s", b1) == 1 && !strcmp(b1, "test"));   /* bytes >= 0x80 in the format */
    CHECK(ucrt_ss("123", "%[\x01-\xff]", b1) == 1 && !strcmp(b1, "123"));
    /* bug: incomplete numbers ("1e", "infi") were read as numbers */
    CHECK(ucrt_ss("a0e", "%c%lf", &c, &d) == 1);
    CHECK(ucrt_ss("1e", "%lf", &d) == -1 && ucrt_ss("1e+", "%lf", &d) == -1 && ucrt_ss("infi", "%lf", &d) == -1);
    CHECK(ucrt_ss("infa", "%lf", &d) == 1 && isinf(d) && ucrt_ss("infinity", "%lf", &d) == 1 && isinf(d));
    /* bug: a too-small sscanf_s buffer keeps what fit behind an emptied first character */
    char buf[4] = "aaa";
    CHECK(ms_s("123", "%3c", buf, 2) == 0 && buf[0] == 0 && buf[1] == '2' && buf[2] == 'a');
}

/* ---- paths and the environment: _makepath(_s), _searchenv(_s), _fullpath ---- */
static void test_paths(void)
{
    char b[MAX_PATH], tmp[MAX_PATH], dir[MAX_PATH], file[MAX_PATH], env[2 * MAX_PATH];
    WCHAR w[MAX_PATH];
    /* bug: _makepath and _wmakepath were missing (unimplemented imports, nothing written) */
    memset(b, 'X', sizeof b);
    _makepath(b, "c", "\\dir", "name", "txt"); CHECK(!strcmp(b, "c:\\dir\\name.txt"));
    _makepath(b, NULL, "d/", "f", ".e"); CHECK(!strcmp(b, "d/f.e"));
    _makepath(b, "", "", "", ""); CHECK(!b[0]);
    strcpy(b, "foo"); _makepath(b, NULL, b, "file", NULL); CHECK(!strcmp(b, "foo\\file"));   /* a part may be the buffer */
    _wmakepath(w, L"x", L"y", L"z", L"w"); CHECK(!wcscmp(w, L"x:y\\z.w"));
    /* _makepath_s: what does not fit leaves the parts that did, behind an emptied first character */
    errno = 0; memset(b, 'X', sizeof b);
    CHECK(_makepath_s(b, 7, "c:", "d\\", "file", "ext") == ERANGE && errno == ERANGE && !memcmp(b, "\0:d\\fiXX", 8));
    memset(b, 'X', sizeof b);
    CHECK(_makepath_s(b, 6, "c:", "dir", "f", "ext") == ERANGE && !memcmp(b, "\0:dirXX", 7));
    CHECK(_makepath_s(b, 13, "c:", "d\\", "file", "ext") == 0 && !strcmp(b, "c:d\\file.ext"));
    errno = 0;
    CHECK(_makepath_s(NULL, 0, NULL, NULL, NULL, NULL) == EINVAL && errno == EINVAL);
    CHECK(_wmakepath_s(w, 3, L"c", L"d", NULL, NULL) == ERANGE && !w[0]);

    /* bug: _searchenv, _searchenv_s, _wsearchenv and _wsearchenv_s were missing */
    GetTempPathA(MAX_PATH, tmp);
    snprintf(dir, sizeof dir, "%scrtconf_se", tmp); CreateDirectoryA(dir, NULL);
    snprintf(file, sizeof file, "%s\\found.dat", dir); fclose(fopen(file, "wb"));
    snprintf(env, sizeof env, "CRTCONF_PATH=;%s\\nothere;\"%s\";", tmp, dir); _putenv(env);
    memset(b, 'x', sizeof b);
    _searchenv("found.dat", "CRTCONF_PATH", b); CHECK(!_stricmp(b, file));
    memset(b, 'x', sizeof b); errno = 0;
    _searchenv("missing.dat", "CRTCONF_PATH", b); CHECK(!b[0] && errno == ENOENT);
    memset(b, 'x', sizeof b);
    CHECK(_searchenv_s("missing.dat", "CRTCONF_PATH", b, sizeof b) == ENOENT && !b[0]);
    CHECK(_searchenv_s("found.dat", "CRTCONF_PATH", b, 5) == ERANGE);
    CHECK(_searchenv_s("found.dat", "CRTCONF_NO_SUCH_VAR", b, sizeof b) == ENOENT && !b[0]);
    errno = 0;
    CHECK(_searchenv_s(NULL, "CRTCONF_PATH", b, sizeof b) == EINVAL && errno == EINVAL);
    CHECK(_wsearchenv_s(L"found.dat", L"CRTCONF_PATH", w, MAX_PATH) == 0);
    WideCharToMultiByte(CP_ACP, 0, w, -1, b, sizeof b, NULL, NULL); CHECK(!_stricmp(b, file));
    _wsearchenv(L"missing.dat", L"CRTCONF_PATH", w); CHECK(!w[0]);
    SetCurrentDirectoryA(dir);                       /* the current directory comes first, as a full path */
    CHECK(_searchenv_s("found.dat", "CRTCONF_NO_SUCH_VAR", b, sizeof b) == 0 && !_stricmp(b, file));
    SetCurrentDirectoryA(tmp);
    DeleteFileA(file); RemoveDirectoryA(dir); _putenv("CRTCONF_PATH=");

    /* bug: _fullpath with a buffer too small filled it anyway and returned it */
    errno = 0;
    CHECK(_fullpath(b, "..\\some\\file", 4) == NULL && errno == ERANGE);
    CHECK(_fullpath(b, "x.txt", sizeof b) == b && b[1] == ':' && strstr(b, "x.txt"));
    char *m = _fullpath(NULL, "y.txt", 0); CHECK(m && strstr(m, "y.txt")); free(m);
}

/* ---- small CRT state: _getmbcp/_setmbcp, _get_heap_handle, _wstrdate/_wstrtime ---- */
static void test_misc(void)
{
    /* bug: all of these were missing (unimplemented imports returning 0) */
    int cp = _getmbcp();
    CHECK(_setmbcp(1252) == 0 && _getmbcp() == 1252);
    CHECK(_setmbcp(_MB_CP_ANSI) == 0 && _getmbcp() == (int)GetACP());
    errno = 0;
    CHECK(_setmbcp(12345) == -1 && errno == EINVAL && _getmbcp() == (int)GetACP());
    CHECK(_setmbcp(cp) == 0 && _getmbcp() == cp);
    CHECK(_get_heap_handle() == (intptr_t)GetProcessHeap());
    {
        HMODULE hm = LoadLibraryA("msvcrt.dll");
        intptr_t (*p_msvcrt_heap)(void) = hm ? (void *)GetProcAddress(hm, "_get_heap_handle") : NULL;
        CHECK(p_msvcrt_heap && p_msvcrt_heap() != 0 && p_msvcrt_heap() != (intptr_t)GetProcessHeap());
    }
    WCHAR d[9], t[9], small[4];
    CHECK(_wstrdate(d) == d && wcslen(d) == 8 && d[2] == '/' && d[5] == '/');
    CHECK(_wstrtime(t) == t && wcslen(t) == 8 && t[2] == ':' && t[5] == ':');
    CHECK(_wstrdate_s(d, 9) == 0 && wcslen(d) == 8);
    errno = 0;
    CHECK(_wstrtime_s(small, 4) == ERANGE && errno == ERANGE && !small[0]);
    CHECK(_wstrdate_s(NULL, 9) == EINVAL);
}

/* ---- the CRT's environment tables (topic 587; Wine's msvcrt/ucrtbase environ tests) ---- */
static int ip_calls;
static void __cdecl count_invalid(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; ip_calls++; }
static unsigned env_count(char **e) { unsigned n = 0; while (e && e[n]) n++; return n; }
static void test_env(void)
{
    char ***penv = (void *)crt("_environ");
    WCHAR ***pwenv = (void *)crt("_wenviron");
    char ***initenv = (void *)crt("__initenv");
    int (__cdecl *ms_putenv)(const char *) = (void *)crt("_putenv");
    int (__cdecl *ms_wputenv)(const WCHAR *) = (void *)crt("_wputenv");
    char *(__cdecl *ms_getenv)(const char *) = (void *)crt("getenv");
    WCHAR *(__cdecl *ms_wgetenv)(const WCHAR *) = (void *)crt("_wgetenv");
    int (__cdecl *ms_getenv_s)(size_t *, char *, size_t, const char *) = (void *)crt("getenv_s");
    int (__cdecl *ms_wgetenv_s)(size_t *, WCHAR *, size_t, const WCHAR *) = (void *)crt("_wgetenv_s");
    int (__cdecl *ms_putenv_s)(const char *, const char *) = (void *)crt("_putenv_s");
    int (__cdecl *ms_wputenv_s)(const WCHAR *, const WCHAR *) = (void *)crt("_wputenv_s");
    int (__cdecl *ms_dupenv_s)(char **, size_t *, const char *) = (void *)crt("_dupenv_s");
    void *(__cdecl *set_handler)(void *) = set_ip_fn();
    void (__cdecl *ms_free)(void *) = (void *)crt("free");
    char buf[32], *first, *second, *dup; WCHAR wbuf[8]; size_t len;
    void *old = set_handler(count_invalid);

    CHECK(*penv != NULL && *initenv != NULL);
    CHECK(ms_putenv("tt587_cat=") == 0);                        /* deleting what is not there */
    CHECK(ms_putenv("=") == -1 && ms_putenv("=dog") == -1 && ms_putenv("nodog") == -1);
    ip_calls = 0; errno = 0;
    CHECK(ms_putenv(NULL) == -1 && ms_wputenv(NULL) == -1 && ip_calls == 0 && errno == EINVAL);   /* (sweep324 p3._putenv NULL, p3._wputenv NULL) */   /* bug: strchr(NULL) */
    unsigned n = env_count(*penv);
    CHECK(ms_putenv("tt587_cat=mew") == 0 && *initenv != *penv);   /* the first change copies the table */
    CHECK(env_count(*initenv) <= n);                          /* and leaves the initial one alone */
    CHECK(env_count(*penv) == n + 1 && !strcmp((*penv)[n], "tt587_cat=mew"));
    first = (*penv)[n];
    CHECK(ms_getenv("TT587_CAT") == first + 10);                /* a pointer into the entry, name case-insensitive */
    CHECK(ms_putenv("tt587_dog=bark") == 0 && (*penv)[n] == first && !strcmp((*penv)[n + 1], "tt587_dog=bark"));
    second = (*penv)[n + 1];
    CHECK(ms_putenv("tt587_cat=purr") == 0 && (*penv)[n + 1] == second && !strcmp((*penv)[n], "tt587_cat=purr"));
    CHECK(ms_putenv("tt587_cat=") == 0 && (*penv)[n] == second && env_count(*penv) == n + 1);   /* order kept */
    CHECK(GetEnvironmentVariableA("tt587_dog", buf, sizeof buf) == 4 && !strcmp(buf, "bark"));     /* the process sees it */
    CHECK(SetEnvironmentVariableA("tt587_cat", "meow") && ms_getenv("tt587_cat") == NULL);         /* the table is a snapshot */
    CHECK(ms_putenv("tt587_cat=") == 0);

    /* getenv_s: bug: a NULL name faulted under the environment lock */
    len = 7; buf[0] = 'x'; errno = 0; ip_calls = 0;
    CHECK(ms_getenv_s(&len, buf, sizeof buf, NULL) == 0 && len == 0 && !buf[0] && errno == 0 && ip_calls == 0);
    CHECK(ms_getenv_s(&len, buf, sizeof buf, "tt587_dog") == 0 && len == 5 && !strcmp(buf, "bark"));
    buf[0] = 'x';
    CHECK(ms_getenv_s(&len, buf, 3, "tt587_dog") == ERANGE && len == 5 && !buf[0]);
    CHECK(ms_getenv_s(&len, NULL, 0, "tt587_dog") == 0 && len == 5);
    CHECK(ms_getenv_s(NULL, buf, sizeof buf, "tt587_dog") == EINVAL && ms_getenv_s(&len, NULL, 4, "tt587_dog") == EINVAL && ms_getenv_s(&len, buf, 0, "tt587_dog") == EINVAL && ip_calls == 0);   /* (sweep324 p3.getenv_s NULLlen, NULL,5; sweep368 none.msvcrt.getenv_s(&r,b,0,PATH): 22 errno=22 handler=0) */
    len = 7; wbuf[0] = 'x';
    CHECK(ms_wgetenv_s(&len, wbuf, 8, NULL) == 0 && len == 0 && !wbuf[0]);
    CHECK(ms_wgetenv_s(&len, wbuf, 8, L"tt587_dog") == 0 && len == 5 && !wcscmp(wbuf, L"bark"));
    CHECK(ms_wgetenv_s(&len, wbuf, 2, L"tt587_dog") == ERANGE && len == 5 && !wbuf[0]);
    CHECK(ms_dupenv_s(&dup, &len, "tt587_dog") == 0 && dup && len == 5 && !strcmp(dup, "bark"));
    ms_free(dup);
    CHECK(ms_dupenv_s(&dup, &len, "tt587_none") == 0 && !dup && !len);
    ip_calls = 0;
    CHECK(ms_dupenv_s(&dup, &len, NULL) == EINVAL && ms_dupenv_s(NULL, &len, "x") == EINVAL && ip_calls == 2);
    CHECK(ms_putenv_s("tt587_dog", "") == 0 && ms_getenv("tt587_dog") == NULL);
    ip_calls = 0;
    CHECK(ms_putenv_s(NULL, "x") == EINVAL && ms_putenv_s("x", NULL) == EINVAL && ms_wputenv_s(NULL, L"x") == EINVAL && ms_wputenv_s(L"x", NULL) == EINVAL && ip_calls == 0);   /* (sweep324 p3._putenv_s, p3._wputenv_s NULLn, NULLv) */

    /* the wide table: what the ANSI code page cannot hold survives, both tables follow a change */
    CHECK(ms_wputenv(L"tt587_\x263a=\x03b2") == 0 && *pwenv != NULL);
    CHECK(ms_wgetenv(L"TT587_\x263a") && !wcscmp(ms_wgetenv(L"tt587_\x263a"), L"\x03b2"));
    CHECK(ms_wputenv(L"tt587_\x263a=") == 0 && ms_wgetenv(L"tt587_\x263a") == NULL);
    CHECK(ms_wputenv_s(L"tt587_w", L"1") == 0 && ms_getenv("tt587_w") && !strcmp(ms_getenv("tt587_w"), "1"));
    CHECK(ms_putenv("tt587_w=2") == 0 && !wcscmp(ms_wgetenv(L"tt587_w"), L"2"));
    CHECK(ms_putenv("tt587_w=") == 0 && ms_wgetenv(L"tt587_w") == NULL && env_count(*penv) == n);
    /* the drive entries ("=C:=C:\\dir") stay out of both tables; names compare without case beyond ASCII too */
    for (unsigned i = 0; (*penv)[i]; i++) CHECK((*penv)[i][0] != '=');
    for (unsigned i = 0; (*pwenv)[i]; i++) CHECK((*pwenv)[i][0] != '=');
    CHECK(WideCharToMultiByte(CP_ACP, 0, L"TT587_\xc4", -1, buf, sizeof buf, NULL, NULL) > 0);
    CHECK(ms_wputenv(L"tt587_\xe4=u") == 0 && ms_getenv(buf) && !strcmp(ms_getenv(buf), "u"));
    CHECK(ms_wputenv(L"tt587_\xe4=") == 0 && env_count(*penv) == n);
    set_handler(old);
}
/* _strnset_s/_wcsnset_s fill while they look for the terminator (bug: nothing was filled when it was missing) */
static void test_strnset_s(void)
{
    int (__cdecl *sn)(char *, size_t, int, size_t) = (void *)crt("_strnset_s");
    int (__cdecl *wn)(WCHAR *, size_t, WCHAR, size_t) = (void *)crt("_wcsnset_s");
    void *(__cdecl *set_handler)(void *) = set_ip_fn();
    void *old = set_handler(count_invalid);
    char b[5] = "bbb"; WCHAR w[] = L"text";
    CHECK(sn(NULL, 0, 'a', 0) == 0 && sn(b, sizeof b, 'a', 2) == 0 && !strcmp(b, "aab"));
    ip_calls = 0;
    CHECK(sn(b, 0, 'a', 0) == EINVAL && sn(NULL, 0, 'a', 1) == EINVAL && ip_calls == 2);
    b[3] = 'b';
    CHECK(sn(b, 4, 'c', 2) == EINVAL && !b[0] && b[1] == 'c' && b[2] == 'b');
    CHECK(wn(w, 2, 'a', 3) == EINVAL && !w[0] && w[1] == 'e');
    w[0] = 't';
    CHECK(wn(w, 5, 'a', 1) == 0 && w[0] == 'a' && w[1] == 'e');
    set_handler(old);
}
/* strftime: fields of the struct tm outside their range are invalid parameters (bug: they indexed the name tables
 * or went to the host's strftime); the UCRT's _Strftime reads the block's wide strings */
static void test_strftime_ranges(void)
{
    HMODULE um = LoadLibraryA("ucrtbase.dll");
    size_t (__cdecl *u)(char *, size_t, const char *, const struct tm *) = (void *)GetProcAddress(um, "strftime");
    size_t (__cdecl *uS)(char *, size_t, const char *, const struct tm *, void *) = (void *)GetProcAddress(um, "_Strftime");
    void *(__cdecl *uset)(void *) = (void *)GetProcAddress(um, "_set_invalid_parameter_handler");
    size_t (__cdecl *ms)(char *, size_t, const char *, const struct tm *) = (void *)crt("strftime");
    if (!u || !uS || !uset) { CHECK(!"ucrtbase strftime"); return; }
    void *uold = uset(count_invalid);
    static const struct { const char *f; int field, bad; } bad[] = {
        { "%a", 6, -1 }, { "%A", 6, 7 }, { "%b", 4, 12 }, { "%B", 4, -1 }, { "%d", 3, 0 }, { "%d", 3, 32 }, { "%H", 2, 24 }, { "%I", 2, -1 },
        { "%j", 7, 366 }, { "%m", 4, 12 }, { "%M", 1, 60 }, { "%S", 0, 61 }, { "%w", 6, 7 }, { "%U", 7, 366 }, { "%y", 5, 8100 }, { "%Y", 5, -1901 },
        { "%p", 2, 24 }, { "%x", 3, 0 }, { "%X", 2, 24 }, { "%u", 6, -1 }, { "%C", 5, 8100 }, { "%e", 3, 32 }, { "%q", 0, 0 },
    };
    char b[64];
    for (unsigned i = 0; i < sizeof bad / sizeof bad[0]; i++) {
        struct tm t = { 5, 4, 3, 2, 0, 103, 4, 1, 0 };
        ((int *)&t)[bad[i].field] = bad[i].bad;
        ip_calls = 0; errno = 0; b[0] = 'x';
        /* 2 calls for the letters of sweep396 time.handler.ucrtbase.strftime.%a.wday=-1 and so on (each value above has its row): errno=22 handler=2 */
        int want = strchr("aAbBdHIjmMSwUyYp", bad[i].f[1]) ? 2 : 1;
        if (!(u(b, sizeof b, bad[i].f, &t) == 0 && ip_calls == want && errno == EINVAL && !b[0])) { printf("FAIL strftime range %s field %d: \"%s\" calls %d\n", bad[i].f, bad[i].field, b, ip_calls); fails++; }
    }
    struct tm t = { 5, 4, 14, 2, 0, 103, 4, 1, 0 };   /* Thu 2003-01-02 14:04:05 */
    CHECK(u(b, sizeof b, "%c", &t) && !strcmp(b, "Thu Jan  2 14:04:05 2003"));
    CHECK(u(b, sizeof b, "%r|%#r|%I|%#H|%u|%G-%V|%g|%j|%U|%W|%S", &t) && !strcmp(b, "02:04:05 PM|2:4:5 PM|02|14|4|2003-01|03|002|00|00|05"));
    CHECK(u(b, sizeof b, "%Ey %Od %%", &t) && !strcmp(b, "03 02 %"));
    t.tm_sec = 60;
    CHECK(u(b, sizeof b, "%S", &t) == 2 && !strcmp(b, "60"));          /* the UCRT knows the leap second */
    ip_calls = 0;
    CHECK(ms(b, sizeof b, "%S", &t) == 0 && ip_calls == 0);             /* msvcrt.dll does not (sweep368 none.msvcrt.strftime(%S,tm_sec=60): 0 '' errno=22 handler=0) */
    /* every conversion needs the struct (bug: %%, %n and %t read through NULL); without one it is not looked at */
    static const char *const no_tm[] = { "%%", "%n", "%t", "%Y" };
    for (unsigned i = 0; i < 4; i++) {
        ip_calls = 0; errno = 0; b[0] = 'x';
        CHECK(u(b, sizeof b, no_tm[i], NULL) == 0 && ip_calls == 1 && errno == EINVAL && !b[0]);
        ip_calls = 0; b[0] = 'x';
        CHECK(ms(b, sizeof b, no_tm[i], NULL) == 0 && ip_calls == 0 && !b[0]);   /* (sweep368 none.msvcrt.strftime(b,10,%Y,NULL): 0 errno=22 handler=0) */
    }
    ip_calls = 0; errno = 0; b[0] = 'x';
    CHECK(u(b, sizeof b, "copy", NULL) == 0 && !b[0] && ip_calls == 1 && errno == EINVAL);   /* (sweep368 handler.ucrtbase.strftime(b,10,text,NULL): 0 [006200] errno=22 handler=1) */
    CHECK(ms(b, sizeof b, "copy", NULL) == 4 && !strcmp(b, "copy"));                         /* (sweep368 none.msvcrt.strftime(b,10,text,NULL): 2 [787900] errno=77) */
    ip_calls = 0; errno = 0;
    CHECK(u(NULL, 4, "%Y", &t) == 0 && u(b, 0, "%Y", &t) == 0 && u(b, 4, NULL, &t) == 0 && ip_calls == 3 && errno == EINVAL);
    ip_calls = 0; errno = 0;
    CHECK(ms(NULL, 4, "%Y", &t) == 0 && ip_calls == 0 && errno == EINVAL);
    errno = 0; b[0] = 'x';
    CHECK(u(b, 4, "%Y", &t) == 0 && errno == ERANGE && !b[0]);
    {   /* hostile fields */
        struct tm w = { 0x7fffffff, 0x7fffffff, 0x7fffffff, 0x7fffffff, 0x7fffffff, 0x7fffffff, 0x7fffffff, 0x7fffffff, 0x7fffffff };
        static const char *const all[] = { "%Y", "%y", "%C", "%V", "%G", "%g", "%U", "%W", "%c", "%x", "%X", "%D", "%F", "%T", "%R", "%r", "%h", "%e", "%m", "%j" };
        for (unsigned i = 0; i < sizeof all / sizeof all[0]; i++) { ip_calls = 0; CHECK(u(b, sizeof b, all[i], &w) == 0 && ip_calls == (strchr("YyUWmj", all[i][1]) ? 2 : 1)); }   /* 2: sweep396 time.handler.ucrtbase.strftime.%Y.year=2147483647 and -2147483648, %y, %U, %W, %m, %j: errno=22 handler=2 */
        for (int *p = (int *)&w; p < (int *)&w + 9; p++) *p = (int)0x80000000;
        for (unsigned i = 0; i < sizeof all / sizeof all[0]; i++) { ip_calls = 0; CHECK(u(b, sizeof b, all[i], &w) == 0 && ip_calls == (strchr("YyUWmj", all[i][1]) ? 2 : 1)); }   /* 2: sweep396 time.handler.ucrtbase.strftime.%Y.year=2147483647 and -2147483648, %y, %U, %W, %m, %j: errno=22 handler=2 */
    }
    {   /* a result over 4 KB */
        static char fmt[6001], big[6001];
        memset(fmt, 'a', 6000);
        CHECK(u(big, sizeof big, fmt, &t) == 6000 && !strcmp(big, fmt));
    }
    t.tm_sec = 5; t.tm_year = -1;
    ip_calls = 0;
    CHECK(ms(b, sizeof b, "%y", &t) == 0 && ip_calls == 1 && u(b, sizeof b, "%y", &t) == 2 && !strcmp(b, "99"));
    t.tm_year = 103;
    /* a caller's block: only the wide half is filled (bug: the NULL narrow pictures were dereferenced) */
    struct { char *n[43]; int cal; long ref; const WCHAR *w[43]; const WCHAR *locale; } td;
    memset(&td, 0, sizeof td);
    td.w[0 + 4] = L"D5"; td.w[7 + 4] = L"Day5"; td.w[14] = L"M1"; td.w[26] = L"Mon1"; td.w[38] = L"TAM"; td.w[39] = L"TPM";
    td.w[40] = L"dd|ddd|MMM|yy"; td.w[41] = L"dddd MMMM yyyy"; td.w[42] = L"hhh:mm:s tt t 'x''y'";
    CHECK(uS(b, sizeof b, "%x", &t, &td) && !strcmp(b, "02|D5|M1|03"));
    CHECK(uS(b, sizeof b, "%r", &t, &td) && !strcmp(b, "h02:04:5 TPM T xy"));   /* the block's pictures, also under the "C" locale */
    CHECK(uS(b, sizeof b, "%#x", &t, &td) && !strcmp(b, "Day5 Mon1 2003"));
    CHECK(uS(b, sizeof b, "%X", &t, &td) && !strcmp(b, "h02:04:5 TPM T xy"));
    CHECK(uS(b, sizeof b, "%a %A %b %B %p", &t, &td) && !strcmp(b, "D5 Day5 M1 Mon1 TPM"));
    uset(uold);
}

static DWORD WINAPI own_locale_thread(void *um)
{
    int (__cdecl *uconf)(int) = (void *)GetProcAddress(um, "_configthreadlocale");
    char *(__cdecl *usetlocale)(int, const char *) = (void *)GetProcAddress(um, "setlocale");
    int (__cdecl *ualpha)(int) = (void *)GetProcAddress(um, "isalpha");
    uconf(_ENABLE_PER_THREAD_LOCALE);
    usetlocale(LC_ALL, "C");
    return !ualpha(0xE4) && ualpha('a');
}
/* _isctype reads the locale's table and, like the is* functions, takes any int (bug: values past the table were
 * read from the host's ctype table; UTF-8 lead bytes had no _LEADBYTE) */
static void test_ctype_ranges(void)
{
    HMODULE um = LoadLibraryA("ucrtbase.dll");
    int (__cdecl *isct)(int, int) = (void *)GetProcAddress(um, "_isctype");
    int (__cdecl *isct_l)(int, int, _locale_t) = (void *)GetProcAddress(um, "_isctype_l");
    char *(__cdecl *usetlocale)(int, const char *) = (void *)GetProcAddress(um, "setlocale");
    int (__cdecl *ualpha)(int) = (void *)GetProcAddress(um, "isalpha");
    if (!isct || !isct_l || !usetlocale || !ualpha) { CHECK(!"ucrtbase ctype"); return; }
    static const int wild[] = { -2, -129, 256, 0x7fffffff, (int)0x80000000, 1 << 20 };
    for (unsigned i = 0; i < sizeof wild / sizeof wild[0]; i++)
        CHECK(!isct(wild[i], ~0) && !isct_l(wild[i], ~0, NULL) && !ualpha(wild[i]) && !isspace(wild[i]) && !isdigit(wild[i]) && !ispunct(wild[i]) && !isupper(wild[i]));
    CHECK(isct('a', _ALPHA) && isct('a', _LOWER) == _LOWER && !isct('a', _UPPER) && isct('7', _DIGIT | _HEX) == (_DIGIT | _HEX) && !isct(-1, ~0));
    CHECK(!isct(0xC4, ~0));
    if (usetlocale(LC_ALL, ".utf8")) {
        CHECK(isct(0xC2, ~0) == _LEADBYTE && isct(0xF4, ~0) == _LEADBYTE && !isct(0xC1, ~0) && !isct(0xF5, ~0) && !isct(0x80, ~0) && isct('a', _LOWER));
        CHECK(isct_l(0xC4, _LEADBYTE, NULL) == _LEADBYTE);
        usetlocale(LC_ALL, "C");
    } else CHECK(!"setlocale(.utf8)");
    CHECK(!isct(0xC2, ~0));
    /* the is* functions read the locale's table as well, also in a thread with a locale of its own */
    int (__cdecl *uconf)(int) = (void *)GetProcAddress(um, "_configthreadlocale");
    int (__cdecl *ualpha_l)(int, _locale_t) = (void *)GetProcAddress(um, "_isalpha_l");
    _locale_t (__cdecl *ucreate)(int, const char *) = (void *)GetProcAddress(um, "_create_locale");
    void (__cdecl *ufree)(_locale_t) = (void *)GetProcAddress(um, "_free_locale");
    if (!uconf || !ualpha_l || !ucreate || !ufree) { CHECK(!"ucrtbase locale"); return; }
    CHECK(!ualpha(0xE4));
    _locale_t de = ucreate(LC_ALL, "German_Germany.1252");
    CHECK(de && ualpha_l(0xE4, de) && !ualpha_l(-28, de) && !ualpha_l(0xE4, NULL));
    if (usetlocale(LC_ALL, "German_Germany.1252")) {
        CHECK(ualpha(0xE4) && isct(0xE4, _ALPHA) && !ualpha(-28) && !ualpha(0x80) && ualpha('z') && !ualpha('1'));
        HANDLE th = CreateThread(NULL, 0, own_locale_thread, (void *)(uintptr_t)um, 0, NULL);
        DWORD ok = 0;
        CHECK(th && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &ok) && ok == 1);
        CHECK(ualpha(0xE4));
        usetlocale(LC_ALL, "C");
    }
    CHECK(!ualpha(0xE4));
    if (de) ufree(de);
    /* tolower/toupper, msvcrt.dll's _pctype and __mb_cur_max follow the locale too (bug: "C" throughout) */
    int (__cdecl *lower)(int) = (void *)GetProcAddress(um, "tolower"), (__cdecl *upper)(int) = (void *)GetProcAddress(um, "toupper"), (__cdecl *uprint)(int) = (void *)GetProcAddress(um, "isprint");
    int (__cdecl *lower_l)(int, _locale_t) = (void *)GetProcAddress(um, "_tolower_l"), (__cdecl *upper_l)(int, _locale_t) = (void *)GetProcAddress(um, "_toupper_l");
    const unsigned short **pctype = (void *)crt("_pctype");
    int *mbmax = crt("__mb_cur_max");
    char *(__cdecl *msetlocale)(int, const char *) = (void *)crt("setlocale");
    CHECK(lower('A') == 'a' && upper('z') == 'Z' && lower(0xC4) == 0xC4 && upper(0xE4) == 0xE4 && lower(EOF) == EOF && upper(EOF) == EOF && upper(0x161) == 0x161 && lower(0x7fffffff) == 0x7fffffff);
    CHECK(!(*pctype)[0xE4] && !(*pctype)[-28] && !(*pctype)[-1] && *mbmax == 1);
    de = ucreate(LC_ALL, "German_Germany.1252");
    CHECK(de && lower_l(0xC4, de) == 0xE4 && upper_l(0xE4, de) == 0xC4 && lower_l(0xC4, NULL) == 0xC4);
    if (usetlocale(LC_ALL, "German_Germany.1252")) {
        CHECK(lower(0xC4) == 0xE4 && upper(0xE4) == 0xC4 && upper(0xDF) == 0xDF && lower('A') == 'a' && lower(-60) == 0xE4);
        char word[] = "\xC4-Tag";
        CHECK(!_stricmp("\xC4x", "\xE4X") && !_strnicmp("\xC4x", "\xE4y", 1) && !_memicmp("\xC4x", "\xE4X", 2) && !strcmp(_strlwr(word), "\xE4-tag") && !strcmp(_strupr(word), "\xC4-TAG"));
        CHECK(isct(0xA0, ~0) == (_SPACE | _BLANK) && uprint(0xA0));   /* GetStringType's bits */
        /* Win11 26100 (RUN22 FF 2): ucrtbase!setlocale does not change msvcrt!_pctype; msvcrt!setlocale does */
        CHECK(!(*pctype)[0xE4] && msetlocale && msetlocale(LC_ALL, "German_Germany.1252"));
        CHECK(((*pctype)[0xE4] & _ALPHA) && (*pctype)[-28] == (*pctype)[0xE4] && (*pctype)[-128] == (*pctype)[0x80] && !(*pctype)[-1] && (*pctype)['a'] & _LOWER);
        msetlocale(LC_ALL, "C");
        usetlocale(LC_ALL, "C");
    }
    if (usetlocale(LC_ALL, "Japanese_Japan.932")) {
        char word[] = "\x83\x41" "A\x83";   /* a double-byte character keeps its trail byte */
        CHECK(*mbmax == 1 && !((*pctype)[0x81] & _LEADBYTE) && msetlocale && msetlocale(LC_ALL, "Japanese_Japan.932"));
        CHECK(*mbmax == 2 && ((*pctype)[0x81] & _LEADBYTE) && !strcmp(_strlwr(word), "\x83\x41" "a\x83"));
        msetlocale(LC_ALL, "C");
        char wide[] = "\x82\x60\x82\x61z";   /* full-width A and B have a lower case (bug: double-byte letters kept theirs) */
        CHECK(!strcmp(_strlwr(wide), "\x82\x81\x82\x82z") && !strcmp(_strupr(wide), "\x82\x60\x82\x61Z"));
        char none[] = "\x85" "AB";   /* a pair the page does not map: both bytes stay (bug: the A became an a) */
        CHECK(!strcmp(_strlwr(none), "\x85" "Ab"));
        usetlocale(LC_ALL, "C"); }
    if (usetlocale(LC_ALL, ".UTF8")) {
        char u8[] = "\xC3\x84" "B\xC4\xB1\xFF";   /* A umlaut, B, dotless i (no lower case), an invalid byte */
        CHECK(!strcmp(_strlwr(u8), "\xC3\xA4" "b\xC4\xB1\xFF") && !strcmp(_strupr(u8), "\xC3\x84" "B\xC4\xB1\xFF"));
        usetlocale(LC_ALL, "C");
    }
    CHECK(*mbmax == 1 && !(*pctype)[0x81] && lower(0xC4) == 0xC4);
    if (de) ufree(de);
}
/* parameters the CRT validates: the invalid-parameter handler, then errno */
static void test_invalid_params(void)
{
    void *(__cdecl *set_handler)(void *) = set_ip_fn();
    int (__cdecl *get_errno)(int *) = (void *)crt("_get_errno");
    int (__cdecl *get_tz)(void *) = (void *)crt("_get_timezone"), (__cdecl *get_dl)(void *) = (void *)crt("_get_daylight"), (__cdecl *get_bias)(void *) = (void *)crt("_get_dstbias");
    int (__cdecl *get_name)(size_t *, char *, size_t, int) = (void *)crt("_get_tzname");
    int (__cdecl *strdate_s)(char *, size_t) = (void *)crt("_strdate_s");
    int (__cdecl *asctime_s_)(char *, size_t, const struct tm *) = (void *)crt("asctime_s");
    int (__cdecl *ctime_s_)(char *, size_t, const void *) = (void *)crt("_ctime64_s");
    int (__cdecl *lt_s)(struct tm *, const void *) = (void *)crt("_localtime64_s");
    int (__cdecl *makepath_s)(char *, size_t, const char *, const char *, const char *, const char *) = (void *)crt("_makepath_s");
    void *old = set_handler(count_invalid);
    char b[32]; struct tm t; long long zero = 0, neg = -43201;
    /* msvcrt.dll never calls ucrtbase.dll's handler: 0 calls where Windows was asked (sweep324 p3.*, sweep368), 1 as before where it was not */
    #define REFUSED(call, ret, e) do { ip_calls = 0; errno = 0; CHECK((call) == (ret) && ip_calls == 0 && errno == (e)); } while (0)
    #define INVALID(call, ret, e) do { ip_calls = 0; errno = 0; CHECK((call) == (ret) && ip_calls == 1 && errno == (e)); } while (0)
    ip_calls = 0; errno = 7;
    CHECK(get_errno(NULL) == EINVAL && ip_calls == 0 && errno == 7);   /* errno is kept */
    INVALID(get_tz(NULL), EINVAL, EINVAL); INVALID(get_dl(NULL), EINVAL, EINVAL); INVALID(get_bias(NULL), EINVAL, EINVAL);
    size_t len;
    INVALID(get_name(NULL, b, sizeof b, 0), EINVAL, EINVAL); INVALID(get_name(&len, NULL, 4, 0), EINVAL, EINVAL); INVALID(get_name(&len, b, sizeof b, 2), EINVAL, EINVAL);
    REFUSED(strdate_s(NULL, 9), EINVAL, EINVAL); REFUSED(strdate_s(b, 8), ERANGE, ERANGE);
    REFUSED(asctime_s_(NULL, 26, &t), EINVAL, EINVAL); REFUSED(asctime_s_(b, 25, &t), EINVAL, EINVAL); REFUSED(asctime_s_(b, 26, NULL), EINVAL, EINVAL);
    REFUSED(ctime_s_(NULL, 26, &zero), EINVAL, EINVAL); REFUSED(ctime_s_(b, 26, NULL), EINVAL, EINVAL);
    REFUSED(lt_s(NULL, &zero), EINVAL, EINVAL); REFUSED(lt_s(&t, NULL), EINVAL, EINVAL);   /* (sweep368 none.msvcrt._localtime64_s(NULL,t0) and (&t,NULL): 22 errno=22 handler=0) */
    ip_calls = 0;
    CHECK(lt_s(&t, &neg) == EINVAL && t.tm_year == -1 && ip_calls == 0);   /* a time out of range is no invalid parameter */
    REFUSED(makepath_s(NULL, 9, "c", "x", "y", "z"), EINVAL, EINVAL); REFUSED(makepath_s(b, 4, "c", "x", "y", "z"), ERANGE, ERANGE);   /* (sweep368 none.msvcrt._makepath_s(b,3,C,x,y,z): 34 errno=34 handler=0) */
    char *(__cdecl *itoa_)(int, char *, int) = (void *)crt("_itoa");
    double (__cdecl *difft)(long long, long long) = (void *)crt("_difftime64");
    INVALID((intptr_t)itoa_(1, NULL, 10), 0, EINVAL);
    ip_calls = 0; errno = 0;
    CHECK(difft(-1, 0) == 0 && errno == EINVAL && ip_calls == 0);
    set_handler(old);
}
/* _beginthreadex of the UCRT holds the start routine's module, so a DLL may free itself while its thread runs;
 * msvcrt.dll's does not */
static void test_thread_module(void)
{
    HMODULE um = LoadLibraryA("ucrtbase.dll");
    typedef uintptr_t (__cdecl *begin_t)(void *, unsigned, unsigned (__stdcall *)(void *), void *, unsigned, unsigned *);
    begin_t ubegin = (void *)GetProcAddress(um, "_beginthreadex"), mbegin = (void *)crt("_beginthreadex");
    void *uend = (void *)GetProcAddress(um, "_endthreadex");
    if (!ubegin || !mbegin || !uend) { CHECK(!"_beginthreadex"); return; }
    for (int k = 0; k < 3; k++) {   /* 0: the routine returns, 1: it calls _endthreadex, 2: msvcrt.dll */
        HMODULE h = LoadLibraryA("crtconf_dll.dll");
        unsigned (__stdcall *run)(void *) = h ? (void *)GetProcAddress(h, "run") : NULL;
        if (!run) { CHECK(!"crtconf_dll.dll"); return; }
        struct { HANDLE in, out; void *end; } a = { CreateEventA(NULL, FALSE, FALSE, NULL), CreateEventA(NULL, FALSE, FALSE, NULL), k == 1 ? uend : NULL };
        HANDLE th = (HANDLE)(k == 2 ? mbegin : ubegin)(NULL, 0, run, &a, k == 2 ? CREATE_SUSPENDED : 0, NULL);
        CHECK(th && (k == 2 || WaitForSingleObject(a.in, 10000) == WAIT_OBJECT_0));
        CHECK(FreeLibrary(h));
        CHECK((GetModuleHandleA("crtconf_dll.dll") != NULL) == (k < 2));
        if (k == 2) { TerminateThread(th, 0); WaitForSingleObject(th, 10000); CloseHandle(th); continue; }   /* its code is gone */
        SetEvent(a.out);
        DWORD code = 0;
        CHECK(WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 587);
        CHECK(GetModuleHandleA("crtconf_dll.dll") == NULL);
        CloseHandle(th); CloseHandle(a.in); CloseHandle(a.out);
    }
    /* a start routine outside every module */
    unsigned char *jit = VirtualAlloc(NULL, 4096, MEM_COMMIT, PAGE_EXECUTE_READWRITE);
    static const unsigned char ret5[] = {
#ifdef _WIN64
        0xb8, 5, 0, 0, 0, 0xc3
#else
        0xb8, 5, 0, 0, 0, 0xc2, 4, 0
#endif
    };
    memcpy(jit, ret5, sizeof ret5);
    HANDLE th = (HANDLE)ubegin(NULL, 0, (void *)jit, NULL, 0, NULL);
    DWORD code = 0;
    CHECK(th && WaitForSingleObject(th, 10000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &code) && code == 5);
    CloseHandle(th);
    VirtualFree(jit, 0, MEM_RELEASE);
}
/* a fault in the program's buffer, or a longjmp out of the invalid-parameter handler, leaves no stream locked
 * (bug: the next thread that used the stream waited for good) */
static jmp_buf lock_jb;
static LONG CALLBACK lock_fault(EXCEPTION_POINTERS *ep)
{
    if (ep->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    longjmp(lock_jb, 1);
}
static void __cdecl ignore_invalid(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; }
static void __cdecl jump_invalid(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; longjmp(lock_jb, 2); }
static DWORD WINAPI use_stream(void *f) { return fputc('x', f) == 'x' && fflush(f) == 0 && _lseek(_fileno(f), 0, SEEK_CUR) >= 0; }
static void test_stream_unlock(void)
{
    size_t (__cdecl *rd_s)(void *, size_t, size_t, size_t, FILE *) = (void *)GetProcAddress(LoadLibraryA("ucrtbase.dll"), "fread_s");
    FILE *f = fopen("lock587.txt", "w+b");
    char *bad = VirtualAlloc(NULL, 4096, MEM_RESERVE, PAGE_NOACCESS), small[2];
    if (!f || !bad || !rd_s) { CHECK(!"lock587.txt"); return; }
    fputs("0123456789", f);
    void *veh = AddVectoredExceptionHandler(1, lock_fault);
    for (volatile int k = 0; k < 5; k++) {
        volatile int left = 0;
        if (k != 4) rewind(f);
        if (!setjmp(lock_jb)) {
            switch (k) {
            case 0: fwrite(bad, 1, 100, f); break;
            case 1: fread(bad, 1, 5, f); break;
            case 2: fgets(bad, 100, f); break;
            case 3: _set_invalid_parameter_handler(jump_invalid); rd_s(small, sizeof small, 1, 8, f); break;
            case 4: fputs(bad, f); break;
            }
        } else left = 1;
        if (k == 3) _set_invalid_parameter_handler(NULL);
        CHECK(left);
        rewind(f);
        HANDLE th = CreateThread(NULL, 0, use_stream, f, 0, NULL);
        DWORD ok = 0;
        if (WaitForSingleObject(th, 5000) != WAIT_OBJECT_0) { printf("FAIL stream still locked, case %d\n", k); fails++; return; }
        CHECK(GetExitCodeThread(th, &ok) && ok == 1);
        CloseHandle(th);
    }
    RemoveVectoredExceptionHandler(veh);
    fclose(f);
    VirtualFree(bad, 0, MEM_RELEASE);
    remove("lock587.txt");
}
/* An unwind that a nearer one ends: P { __try { fclose(closed); } __except (1) { } }, whose invalid-parameter handler
 * is Q { __try { raise } __finally { return; } }. Q returns into fclose, which still holds its locks and releases them
 * (bug: the unwind to P had dropped them up front, so that released them twice). Then fclose, left by a jump out of
 * the handler: the stream has no buffer but says so (bug: the next fputc wrote through NULL). The first on i386 only:
 * on x64 an exception does not pass the runtime's frames (docs/arch/process.md, Limitation). */
static FILE *p_stream;
#ifdef __i386__
static int q_ran, p_closed;
static void q_raise(void) { q_ran++; RaiseException(0xE0000589, 0, 0, NULL); }
static void p_body(void) { p_closed = fclose(p_stream); }
struct pq_frame { void *next; void *handler; void *jb[5]; int at_unwind; };
static EXCEPTION_DISPOSITION __cdecl pq_handler(EXCEPTION_RECORD *rec, void *fr, CONTEXT *ctx, void *disp)
{
    struct pq_frame *f = fr;
    (void)ctx; (void)disp;
    if (!!(rec->ExceptionFlags & 6) != f->at_unwind) return ExceptionContinueSearch;
    if (!f->at_unwind && rec->ExceptionCode != 0xE0000589) return ExceptionContinueSearch;
    RtlUnwind(fr, NULL, NULL, NULL);
    __builtin_longjmp(f->jb, 1);
}
static __attribute__((noinline)) int pq_call(void (*fn)(void), int at_unwind)
{
    struct pq_frame f;
    f.handler = (void *)pq_handler; f.at_unwind = at_unwind;
    if (__builtin_setjmp(f.jb)) { __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next)); return 1; }
    __asm__ volatile("movl %%fs:0, %0" : "=r"(f.next));
    __asm__ volatile("movl %0, %%fs:0" : : "r"(&f) : "memory");
    fn();
    __asm__ volatile("movl %0, %%fs:0" : : "r"(f.next) : "memory");
    return 0;
}
static int p_call(void) { return pq_call(p_body, 0); }
static void q_call(void) { pq_call(q_raise, 1); }
static void __cdecl q_invalid(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; q_call(); }
#endif
static DWORD WINAPI open_use_close(void *arg)
{
    (void)arg;
    FILE *f = fopen("lock589.txt", "w+b");
    return f && use_stream(f) && fclose(f) == 0;
}
static void other_thread_uses_stdio(int line)
{
    DWORD ok = 0;
    HANDLE th = CreateThread(NULL, 0, open_use_close, NULL, 0, NULL);
    if (WaitForSingleObject(th, 5000) != WAIT_OBJECT_0 || !GetExitCodeThread(th, &ok) || ok != 1) { printf("FAIL line %d: stdio of another thread (%lu)\n", line, ok); fails++; }
    CloseHandle(th);
}
/* fflush(NULL) with a stream whose setvbuf buffer is gone: the program's access violation (bug: the process ended, the
 * files lock was held), and no lock stays behind */
static void test_flush_fault(void)
{
    FILE *f = fopen("lock589.txt", "w");
    char *buf = VirtualAlloc(NULL, 8192, MEM_COMMIT, PAGE_READWRITE);
    DWORD old;
    volatile int left = 0;
    CHECK(f && buf && !setvbuf(f, buf, _IOFBF, 4096));
    fputs("a line\n", f);
    VirtualProtect(buf, 8192, PAGE_NOACCESS, &old);
    void *veh = AddVectoredExceptionHandler(1, lock_fault);
    if (!setjmp(lock_jb)) fflush(NULL); else left = 1;
    RemoveVectoredExceptionHandler(veh);
    VirtualProtect(buf, 8192, PAGE_READWRITE, &old);
    CHECK(left);
    HANDLE th = CreateThread(NULL, 0, use_stream, f, 0, NULL);
    CHECK(WaitForSingleObject(th, 5000) == WAIT_OBJECT_0);
    CloseHandle(th);
    CHECK(fflush(NULL) == 0);
    fclose(f); remove("lock589.txt"); VirtualFree(buf, 0, MEM_RELEASE);
}
/* the descriptor functions on a closed descriptor call the invalid-parameter handler, as Microsoft documents it
 * (bug: only _read did); errno is set by then, _doserrno is 0 */
static int closed_calls, closed_errno;
static void __cdecl count_closed(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; closed_calls++; closed_errno = errno; }
#define CLOSED(call) do { int calls_ = closed_calls; errno = closed_errno = 0; _doserrno = 77; \
    CHECK((call) == -1 && errno == EBADF && closed_calls == calls_ + 1 && closed_errno == EBADF && _doserrno == 0); } while (0)
#define NO_STREAM(call) do { int calls_ = closed_calls; errno = 0; CHECK((call) == -1 && errno == EBADF && closed_calls == calls_); } while (0)
static void test_closed_descriptor(void)
{
    char c = 0;
    FILE *f = fopen("lock589.txt", "w+b");
    int fd = _dup(_fileno(f));
    fclose(f); remove("lock589.txt");
    _close(fd);
    _set_invalid_parameter_handler(count_closed);
    CHECK(_read(fd, &c, 1) == -1 && errno == EBADF && closed_calls == 1);
    CHECK(_write(fd, &c, 1) == -1 && errno == EBADF && closed_calls == 2);
    CHECK(_lseek(fd, 0, SEEK_CUR) == -1 && errno == EBADF && closed_calls == 3);
    CHECK(_commit(fd) == -1 && errno == EBADF && closed_calls == 4);
    struct _stat64 st;
    struct _stat32 st32;
    int (__cdecl *ms_fstat)(int, void *) = (int (__cdecl *)(int, void *))crt("_fstat");
    int (__cdecl *ms_fstat32)(int, struct _stat32 *) = (int (__cdecl *)(int, struct _stat32 *))crt("_fstat32");
    CHECK(ms_fstat && ms_fstat32);
    CLOSED(_filelength(fd)); CLOSED(_filelengthi64(fd)); CLOSED(_eof(fd)); CLOSED(_dup(fd)); CLOSED(_dup2(fd, 20)); CLOSED(_dup2(fd, fd));
    CLOSED(_dup2(0, -5)); CLOSED(_dup2(0, 100000)); CLOSED(_locking(fd, 2 /* _LK_NBLCK */, 1)); CLOSED(_get_osfhandle(fd)); CLOSED(_fstat64(fd, &st));
    CLOSED(ms_fstat(fd, &st)); CLOSED(ms_fstat(-1, &st)); CLOSED(ms_fstat32(-1, &st32));
    CLOSED(_lseek(-1, 0, SEEK_CUR)); CLOSED(_get_osfhandle(100000)); CLOSED(_filelength(-1)); CLOSED(_chsize(fd, 0)); CLOSED(_chsize(-1, 0));
    /* _isatty: only a number beyond the table */
    closed_calls = 0; errno = 0;
    CHECK(!_isatty(fd) && !closed_calls);
    CHECK(!_isatty(100000) && errno == EBADF && closed_calls == 1);
    /* _fileno(stdout) of a GUI program that has none: no handler (bug: _commit said success) */
    NO_STREAM(_commit(-2)); NO_STREAM(_read(-2, &c, 1)); NO_STREAM(_write(-2, &c, 1)); NO_STREAM(_lseek(-2, 0, SEEK_CUR)); NO_STREAM(_close(-2));
    NO_STREAM(_filelength(-2)); NO_STREAM(_dup(-2)); NO_STREAM(_dup2(-2, 20)); NO_STREAM(_dup2(0, -2)); NO_STREAM(_fstat64(-2, &st));
    NO_STREAM(ms_fstat(-2, &st)); NO_STREAM(ms_fstat32(-2, &st32));
    NO_STREAM(_setmode(-2, _O_BINARY)); NO_STREAM(_chsize(-2, 0)); NO_STREAM(_get_osfhandle(-2));
    closed_calls = 0; errno = 0;
    CHECK(ms_fstat(-1, NULL) == -1 && errno == EINVAL && closed_calls == 1);
    CHECK(ms_fstat32(-1, NULL) == -1 && errno == EINVAL && closed_calls == 2);
    _set_invalid_parameter_handler(NULL);
    /* open ones */
    fd = _open("lock589.txt", _O_CREAT | _O_RDWR | _O_BINARY, _S_IREAD | _S_IWRITE);
    int copy = _dup(fd);
    CHECK(fd >= 0 && copy >= 0 && copy != fd && _write(copy, "abc", 3) == 3 && _filelength(fd) == 3 && _dup2(fd, fd) == 0 && _dup2(fd, copy) == 0);
    CHECK(_get_osfhandle(fd) != -1 && _fstat64(fd, &st) == 0 && st.st_size == 3 && _eof(copy) == 1 && _commit(fd) == 0);
    _close(copy); _close(fd); remove("lock589.txt");
}
static void test_superseded_unwind(void)
{
    static char buf[512];
#ifdef __i386__
    p_stream = fopen("lock589.txt", "w+b");
    CHECK(p_stream != NULL);
    if (!p_stream) return;
    _close(_fileno(p_stream));
    _set_invalid_parameter_handler(q_invalid);
    int caught = p_call();
    _set_invalid_parameter_handler(NULL);
    CHECK(!caught && q_ran == 1 && p_closed == EOF);
    for (int i = 0; i < 3; i++) { other_thread_uses_stdio(__LINE__); CHECK(open_use_close(NULL) == 1); }
#endif
    FILE *f = p_stream = fopen("lock589.txt", "w+b");
    setvbuf(f, buf, _IOFBF, sizeof buf);
    _close(_fileno(f));
    _set_invalid_parameter_handler(jump_invalid);
    volatile int left = 0;
    if (!setjmp(lock_jb)) fclose(f); else left = 1;
    _set_invalid_parameter_handler(ignore_invalid);
    CHECK(left);
    fputc('x', f);     /* fails or is buffered; no fault */
    fclose(f);
    _set_invalid_parameter_handler(NULL);
    other_thread_uses_stdio(__LINE__);
    remove("lock589.txt");
}
/* jumps the runtime does not see (a raw jump out of the invalid-parameter handler, as mingw's SJLJ throw) leave the list of
 * held locks alone; the next one it sees releases them. (Bug: the list lay in the dead stack frames.) */
static int closed_fd, nest_depth, nest_max;
static void *raw_jb[5];
static void __cdecl raw_jump(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r) { (void)e; (void)f; (void)file; (void)line; (void)r; __builtin_longjmp(raw_jb, 1); }
static __attribute__((noinline)) int raw_left(void)
{
    if (__builtin_setjmp(raw_jb)) return 1;
    _close(closed_fd);   /* a bad descriptor: the handler is called with the descriptor locked */
    return 0;
}
static void __cdecl nest_invalid(const wchar_t *e, const wchar_t *f, const wchar_t *file, unsigned line, uintptr_t r)
{
    (void)e; (void)f; (void)file; (void)line; (void)r;
    if (++nest_depth < nest_max) _close(closed_fd);
    else if (nest_max <= 8) longjmp(lock_jb, 3);
    nest_depth--;
}
static DWORD WINAPI close_closed(void *a) { (void)a; return _close(closed_fd) == -1; }
static DWORD WINAPI open_stream(void *a) { (void)a; FILE *f = fopen("lock587.txt", "rb"); return f && !fclose(f); }
static int thread_done(LPTHREAD_START_ROUTINE fn)
{
    DWORD ok = 0;
    HANDLE th = CreateThread(NULL, 0, fn, NULL, 0, NULL);
    int r = WaitForSingleObject(th, 5000) == WAIT_OBJECT_0 && GetExitCodeThread(th, &ok) && ok;
    CloseHandle(th);
    return r;
}
static __attribute__((noinline)) void __cdecl jump_seen(void) { longjmp(lock_jb, 1); }
static void test_unwind_list(void)
{
    closed_fd = _open("lock587.txt", _O_CREAT | _O_RDWR, _S_IREAD | _S_IWRITE);
    CHECK(closed_fd >= 0 && !_close(closed_fd));
    for (volatile int k = 0; k < 12; k++) {
        _set_invalid_parameter_handler(raw_jump);
        CHECK(raw_left());
        _set_invalid_parameter_handler(count_invalid);
        ip_calls = 0;
        CHECK(_close(closed_fd) == -1 && ip_calls == 1);   /* the same lock, at the place of the one left behind */
        if (!setjmp(lock_jb)) jump_seen();
        if (!thread_done(close_closed)) { CHECK(!"descriptor still locked after a raw jump"); return; }
    }
    static const int depth[] = { 1, 8, 9, 30 };   /* up to 8: the innermost handler jumps out of all of them */
    for (volatile int k = 0; k < 4; k++) {
        nest_depth = 0; nest_max = depth[k];
        _set_invalid_parameter_handler(nest_invalid);
        if (!setjmp(lock_jb)) { CHECK(_close(closed_fd) == -1 && nest_max > 8 && !nest_depth); } else CHECK(nest_max <= 8);
        _set_invalid_parameter_handler(count_invalid);
        if (!setjmp(lock_jb)) jump_seen();
        if (!thread_done(close_closed)) { CHECK(!"descriptor still locked after nested calls"); return; }
    }
    /* out of _fcloseall, which holds the stream table's lock as well */
    FILE *f = fopen("lock587.txt", "w");
    CHECK(f && fputs("text", f) >= 0 && !_close(_fileno(f)));
    _set_invalid_parameter_handler(jump_invalid);
    volatile int left = 0;
    if (!setjmp(lock_jb)) _fcloseall(); else left = 1;
    _set_invalid_parameter_handler(count_invalid);
    CHECK(left);
    if (!thread_done(open_stream)) { CHECK(!"fopen hangs after a jump out of _fcloseall"); return; }
    CHECK(fclose(f) == EOF);   /* closed half way: again, without harm (bug: its buffer was freed twice) */
    _set_invalid_parameter_handler(NULL);
    remove("lock587.txt");
}
/* crtdll.dll's data exports in a program of another C runtime (bug: unset on x64) */
static void test_crtdll_data(void)
{
    HMODULE m = LoadLibraryA("crtdll.dll");
    int *argc = (void *)GetProcAddress(m, "__argc_dll");
    char **cmd = (void *)GetProcAddress(m, "_acmdln_dll"), ***argv = (void *)GetProcAddress(m, "__argv_dll"), ***env = (void *)GetProcAddress(m, "_environ_dll");
    if (!m) return;   /* (a build without it) */
    CHECK(argc && *argc >= 1 && argv && *argv && (*argv)[0] && cmd && *cmd && env && *env && (*env)[0]);
}
/* type_info is polymorphic: typeid of one is type_info itself (bug: __non_rtti_object) */
static void test_type_info_rtti(void)
{
    void *(__cdecl *rtti)(void *) = (void *)crt("__RTtypeid");
    void **vt = (void **)type_info_vt();
    struct { void *vt, *name; char mangled[16]; } ti = { vt, NULL, ".?AVx587@@" };
    if (!rtti || !vt) { CHECK(!"__RTtypeid"); return; }
    char *r = rtti(&ti);
    CHECK(r && !strcmp(r + 2 * sizeof(void *), ".?AVtype_info@@"));
    CHECK(rtti(r) == r);
}

/* qsort: Windows' comparisons and its order of equal elements (it is not stable), in both DLLs; a comparator may
 * leave by longjmp */
static int __cdecl cmp_mod(const void *a, const void *b) { return *(const int *)a % 1000 - *(const int *)b % 1000; }
static int __cdecl cmp_int(const void *a, const void *b) { return memcmp(a, b, 12); }
static int __cdecl cmp_jump(const void *a, const void *b) { (void)a; (void)b; longjmp(lock_jb, 1); }
static void test_qsort(void)
{
    static const int expect[9] = { 9000, 8001, 7002, 6003, 1003, 5004, 4005, 3006, 2007 };
    void (__cdecl *ms)(void *, size_t, size_t, int (__cdecl *)(const void *, const void *)) = (void *)crt("qsort");
    int t[9];
    for (int k = 0; k < 2; k++) {
        for (int i = 0; i < 9; i++) t[i] = 8 - i + 1000 * (i + 1);
        t[0] = 1003;
        (k ? ms : qsort)(t, 9, sizeof t[0], cmp_mod);
        CHECK(!memcmp(t, expect, sizeof t));
    }
    static unsigned char big[3000][12];   /* an odd element size, many equal keys, sorted and reversed runs */
    for (int kind = 0; kind < 4; kind++) {
        unsigned seed = 1, sum = 0, sum2 = 0;
        for (int i = 0; i < 3000; i++)
            for (int j = 0; j < 12; j++) sum += big[i][j] = (unsigned char)(kind == 0 ? (seed = seed * 1103515245 + 12345) >> 16 : kind == 1 ? i * 12 / 3000 : kind == 2 ? (3000 - i) >> (j ? 0 : 8) : 7);
        qsort(big, 3000, 12, cmp_int);
        int bad = 0;
        for (int i = 0; i < 3000; i++) { for (int j = 0; j < 12; j++) sum2 += big[i][j]; if (i && memcmp(big[i - 1], big[i], 12) > 0) bad++; }
        CHECK(!bad && sum == sum2);
    }
    volatile int left = 0;
    if (!setjmp(lock_jb)) qsort(t, 9, sizeof t[0], cmp_jump); else left = 1;
    CHECK(left);
    _invalid_parameter_handler old = _set_invalid_parameter_handler(count_invalid);
    ip_calls = 0;
    qsort(NULL, 0, 4, cmp_mod); qsort(t, 1, 4, cmp_mod);
    CHECK(ip_calls == 0);
    qsort(NULL, 2, 4, cmp_mod); qsort(t, 2, 0, cmp_mod); qsort(t, 2, 4, NULL);
    CHECK(ip_calls == 3);
    _set_invalid_parameter_handler(old);
}
/* what iswblank and _isblank_l take, _ecvt/_fcvt of infinity, NaN and values rounded away */
static void test_blank_cvt(void)
{
    static const wchar_t blanks[] = { ' ', 0x3000, 0xfeff }, others[] = { 0xa0, 0x2000, 0x205f, 0x1680, 'a' };
    for (int i = 0; i < 3; i++) CHECK(iswblank(blanks[i]) && iswctype(blanks[i], _BLANK));
    for (int i = 0; i < 5; i++) CHECK(!iswblank(others[i]) && !iswctype(others[i], _BLANK));
    CHECK(isblank('\t') && iswblank('\t') && !_isctype('\t', _BLANK) && isblank(' '));
    char *(__cdecl *e)(double, int, int *, int *) = (void *)crt("_ecvt"), *(__cdecl *f)(double, int, int *, int *) = (void *)crt("_fcvt");
    int d, s;
    CHECK(!strcmp(e(INFINITY, 2, &d, &s), "1$") && d == 1 && !s && !strcmp(e(-INFINITY, 5, &d, &s), "1#INF") && s);
    CHECK(!strcmp(e(NAN, 5, &d, &s), "1#QNB") && !strcmp(e(-NAN, 5, &d, &s), "1#IND") && !strcmp(e(NAN, 0, &d, &s), ""));
    CHECK(!strcmp(f(INFINITY, 5, &d, &s), "1#INF0") && !strcmp(f(NAN, 2, &d, &s), "1#R") && d == 1);
    CHECK(!strcmp(f(0.0001, 1, &d, &s), "") && d == -3 && !strcmp(f(-123.0001, -3, &d, &s), "") && d == 3 && s);
    CHECK(!strcmp(f(0.0, 2, &d, &s), "00") && d == 0 && !strcmp(f(0.6, 0, &d, &s), "1") && d == 1);
}

int main(void)
{
    test_exports();
    test_time();
    test_printf();
    test_fenv();
    test_except1();
    test_scanf();
    test_strftime();
    test_stat();
    test_paths();
    test_misc();
    test_env();
    test_strnset_s();
    test_strftime_ranges();
    test_ctype_ranges();
    test_invalid_params();
    test_thread_module();
    test_stream_unlock();
    test_superseded_unwind();
    test_closed_descriptor();
    test_flush_fault();
    test_unwind_list();
    test_crtdll_data();
    test_type_info_rtti();
    test_qsort();
    test_blank_cvt();
    if (fails) { printf("%d failures\n", fails); return 1; }
    printf("CRTCONF OK\n");
    return 0;
}
