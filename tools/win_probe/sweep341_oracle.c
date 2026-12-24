/*
 * sweep341_oracle.c - suite "q1440crt3":
 *   none, handler   CRT2-2, 4, 5, 6: calls of msvcrt.dll and ucrtbase.dll with forbidden arguments, without a handler (a row CRASH: the call ends the process) and with one that returns
 *   byhandle        WW7S-5: GetFileVersionInfoByHandle beside GetFileVersionInfoW in a program without a manifest
 *   strict          ProcessStrictHandleCheckPolicy with each of the two flags alone
 * Frame and output: q1440.h, q20.h.
 */
#include "q20.h"
#ifdef _MSC_VER
#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "version.lib")
#endif
#include <float.h>
#include <locale.h>
#include <winver.h>
static void sv_work(int m) { (void)m; }
static HMODULE d_; static int uc_; static LONG hn_;
static void __cdecl on_invalid(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; hn_++; }
#define F(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))GET(d_, name))
#define ERRNO (*F(int *, "_errno", void)())
static void bytes(const void *p, int n) { int i; SAY(" ["); for (i = 0; i < n; i++) SAY("%02X", ((const BYTE *)p)[i]); SAY("]"); }
/* C(row, name of the function, call, what to say): no row when the DLL does not have the function */
#define C(row, fn, ...) if (GET(d_, fn) && CASE("%s.%s", uc_ ? "ucrtbase" : "msvcrt", row)) { o_[0] = 0; hn_ = 0; ERRNO = 77; g_exc = 0; TRY __VA_ARGS__ CATCH if (g_exc) { DWORD x_ = g_exc; g_exc = 0; SAY(" EXC %08lX", x_); } SAY(" errno=%d handler=%ld", ERRNO, hn_); put_row(); }
/* the scanf functions: msvcrt.dll has them by name, ucrtbase.dll one for all; a: the arguments behind the format */
static int scan(int wide, int secure, const void *text, const void *fmt, ULONG_PTR *a)
{
    unsigned long long opt = (unsigned)secure | (wide == 2 ? 0 : 2);   /* 2: what the start code of a program built with cl sets */
    if (uc_) { if (wide) return ((int (__cdecl *)(unsigned long long, const WCHAR *, size_t, const WCHAR *, void *, void *))GET(d_, "__stdio_common_vswscanf"))(opt, text, (size_t)-1, fmt, NULL, a); return ((int (__cdecl *)(unsigned long long, const char *, size_t, const char *, void *, void *))GET(d_, "__stdio_common_vsscanf"))(opt, text, (size_t)-1, fmt, NULL, a); }
    return ((int (__cdecl *)(const void *, const void *, ...))GET(d_, wide ? secure ? "swscanf_s" : "swscanf" : secure ? "sscanf_s" : "sscanf"))(text, fmt, a[0], a[1], a[2], a[3]);
}
static void grp_crt(int handler)
{
    static const char *const sf[] = { "%h[a-z]", "%l[a-z]", "%[a-z]", "%hs", "%ls", "%s", "%hS", "%h[^x]", "%5h[a-z]", "%*h[a-z]", "%hc", "%lc", "%c" };
    static const char *const fl[] = { "0", "1e-40", "1e-46", "1e-50", "1e40", "1e-310", "1e-400", "1e400", "1.5x", "x", "" };
    int k, i, w, s, z; WCHAR path[MAX_PATH]; char ap[MAX_PATH]; path_in(path, L"f.txt"); snprintf(ap, sizeof ap, "%ls", path);
    for (k = 0; k < 2; k++) {
        uc_ = k; d_ = LoadLibraryW(k ? L"ucrtbase.dll" : L"msvcrt.dll"); if (!d_) continue;
        if (k) F(void *, "_set_invalid_parameter_handler", void *)(handler ? (void *)on_invalid : NULL); else if (handler) { void *p = GET(d_, "_set_invalid_parameter_handler"); if (CASE("msvcrt.exports_the_setter")) { o_[0] = 0; SAY("%d", p != NULL); put_row(); } if (p) ((void *(__cdecl *)(void *))p)((void *)on_invalid); }
#define ST char b[40]; WCHAR u[40]; FILE *f; memset(b, 0x55, sizeof b); memset(u, 0x55, sizeof u); strcpy(b, "ab"); wcscpy(u, L"ab"); (void)b; (void)u; (void)f;
        /* streams */
        C("fread_from_a_stream_for_writing", "fread", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w"); z = (int)F(size_t, "fread", void *, size_t, size_t, FILE *)(b, 1, 1, f); SAY("%d ferror=%X feof=%X", z, F(int, "ferror", FILE *)(f), F(int, "feof", FILE *)(f)); F(int, "fclose", FILE *)(f); })
        C("fgetc_from_a_stream_for_writing", "fgetc", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w"); z = F(int, "fgetc", FILE *)(f); SAY("%d ferror=%X feof=%X", z, F(int, "ferror", FILE *)(f), F(int, "feof", FILE *)(f)); F(int, "fclose", FILE *)(f); })
        C("fread_size_0_from_a_stream_for_writing", "fread", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w"); z = (int)F(size_t, "fread", void *, size_t, size_t, FILE *)(b, 0, 1, f); SAY("%d ferror=%X feof=%X", z, F(int, "ferror", FILE *)(f), F(int, "feof", FILE *)(f)); F(int, "fclose", FILE *)(f); })
        C("fgets_from_a_stream_for_writing", "fgets", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w"); z = F(char *, "fgets", char *, int, FILE *)(b, 9, f) != NULL; SAY("%d ferror=%X feof=%X", z, F(int, "ferror", FILE *)(f), F(int, "feof", FILE *)(f)); F(int, "fclose", FILE *)(f); })
        C("fread_after_fwrite_w+", "fread", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w+"); F(size_t, "fwrite", const void *, size_t, size_t, FILE *)("abc", 1, 3, f); z = (int)F(size_t, "fread", void *, size_t, size_t, FILE *)(b, 1, 1, f); SAY("%d ferror=%X feof=%X", z, F(int, "ferror", FILE *)(f), F(int, "feof", FILE *)(f)); F(int, "fclose", FILE *)(f); })
        C("fwrite_to_a_stream_for_reading", "fwrite", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w"); F(int, "fclose", FILE *)(f); f = F(FILE *, "fopen", const char *, const char *)(ap, "r"); z = (int)F(size_t, "fwrite", const void *, size_t, size_t, FILE *)("abc", 1, 3, f); SAY("%d ferror=%X feof=%X", z, F(int, "ferror", FILE *)(f), F(int, "feof", FILE *)(f)); F(int, "fclose", FILE *)(f); })
        C("feof_at_the_end", "feof", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w+"); z = F(int, "fgetc", FILE *)(f); SAY("%d ferror=%X feof=%X", z, F(int, "ferror", FILE *)(f), F(int, "feof", FILE *)(f)); F(int, "fclose", FILE *)(f); })
        C("fread_NULL_buffer", "fread", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w+"); z = (int)F(size_t, "fread", void *, size_t, size_t, FILE *)(NULL, 1, 1, f); SAY("%d", z); })
        C("fread_NULL_stream", "fread", { ST z = (int)F(size_t, "fread", void *, size_t, size_t, FILE *)(b, 1, 1, NULL); SAY("%d", z); })
        /* strings and memory */
        C("strcpy_s(NULL)", "strcpy_s", { ST SAY("%d", F(int, "strcpy_s", char *, size_t, const char *)(NULL, 5, "ab")); })
        C("strcpy_s(short)", "strcpy_s", { ST SAY("%d", F(int, "strcpy_s", char *, size_t, const char *)(b, 3, "abcdef")); bytes(b, 5); })
        C("strcpy_s(size_0)", "strcpy_s", { ST SAY("%d", F(int, "strcpy_s", char *, size_t, const char *)(b, 0, "abcdef")); bytes(b, 5); })
        C("strncpy_s(_TRUNCATE)", "strncpy_s", { ST SAY("%d", F(int, "strncpy_s", char *, size_t, const char *, size_t)(b, 4, "abcdef", (size_t)-1)); bytes(b, 6); })
        C("strncat_s(_TRUNCATE)", "strncat_s", { ST SAY("%d", F(int, "strncat_s", char *, size_t, const char *, size_t)(b, 4, "cdef", (size_t)-1)); bytes(b, 6); })
        C("_mbsnbcat_s(_TRUNCATE)", "_mbsnbcat_s", { ST SAY("%d", F(int, "_mbsnbcat_s", char *, size_t, const char *, size_t)(b, 4, "cdef", (size_t)-1)); bytes(b, 6); })
        C("_mbsnbcpy_s(_TRUNCATE)", "_mbsnbcpy_s", { ST SAY("%d", F(int, "_mbsnbcpy_s", char *, size_t, const char *, size_t)(b, 4, "abcdef", (size_t)-1)); bytes(b, 6); })
        C("_mbsncat_s(_TRUNCATE)", "_mbsncat_s", { ST SAY("%d", F(int, "_mbsncat_s", char *, size_t, const char *, size_t)(b, 4, "cdef", (size_t)-1)); bytes(b, 6); })
        C("_mbsncpy_s(_TRUNCATE)", "_mbsncpy_s", { ST SAY("%d", F(int, "_mbsncpy_s", char *, size_t, const char *, size_t)(b, 4, "abcdef", (size_t)-1)); bytes(b, 6); })
        C("_mbsnbcat_s(short)", "_mbsnbcat_s", { ST SAY("%d", F(int, "_mbsnbcat_s", char *, size_t, const char *, size_t)(b, 4, "cdef", 4)); bytes(b, 6); })
        C("_mbsnbcat_s(NULL)", "_mbsnbcat_s", { ST SAY("%d", F(int, "_mbsnbcat_s", char *, size_t, const char *, size_t)(NULL, 4, "cdef", 4)); })
        C("_msize(NULL)", "_msize", { SAY("%ld", (long)F(size_t, "_msize", void *)(NULL)); })
        C("_expand(NULL)", "_expand", { SAY("%d", F(void *, "_expand", void *, size_t)(NULL, 10) != NULL); })
        C("_expand(too_large)", "_expand", { void *p = F(void *, "malloc", size_t)(8); SAY("%d", F(void *, "_expand", void *, size_t)(p, (size_t)-1) != NULL); })
        C("malloc(-1)", "malloc", { SAY("%d", F(void *, "malloc", size_t)((size_t)-1) != NULL); })
        C("calloc(overflow)", "calloc", { SAY("%d", F(void *, "calloc", size_t, size_t)((size_t)-1, 4) != NULL); })
        C("_recalloc(overflow)", "_recalloc", { SAY("%d", F(void *, "_recalloc", void *, size_t, size_t)(NULL, (size_t)-1, 4) != NULL); })
        C("_aligned_malloc(8,3)", "_aligned_malloc", { SAY("%d", F(void *, "_aligned_malloc", size_t, size_t)(8, 3) != NULL); })
        C("_aligned_msize(NULL)", "_aligned_msize", { SAY("%ld", (long)F(size_t, "_aligned_msize", void *, size_t, size_t)(NULL, 8, 0)); })
        /* numbers */
        C("strtof(NULL)", "strtof", { SAY("%g", (double)F(float, "strtof", const char *, char **)(NULL, NULL)); })
        C("strtod(NULL)", "strtod", { SAY("%g", F(double, "strtod", const char *, char **)(NULL, NULL)); })
        C("strtold(NULL)", "strtold", { SAY("%g", F(double, "strtold", const char *, char **)(NULL, NULL)); })
        C("wcstof(NULL)", "wcstof", { SAY("%g", (double)F(float, "wcstof", const WCHAR *, WCHAR **)(NULL, NULL)); })
        C("_strtod_l(NULL)", "_strtod_l", { void *l = F(void *, "_create_locale", int, const char *)(0, "C"); SAY("%g", F(double, "_strtod_l", const char *, char **, void *)(NULL, NULL, l)); })
        C("_strtof_l(NULL)", "_strtof_l", { void *l = F(void *, "_create_locale", int, const char *)(0, "C"); SAY("%g", (double)F(float, "_strtof_l", const char *, char **, void *)(NULL, NULL, l)); })
        C("_wcstod_l(NULL)", "_wcstod_l", { void *l = F(void *, "_create_locale", int, const char *)(0, "C"); SAY("%g", F(double, "_wcstod_l", const WCHAR *, WCHAR **, void *)(NULL, NULL, l)); })
        C("atof(NULL)", "atof", { SAY("%g", F(double, "atof", const char *)(NULL)); })
        C("strtol(NULL)", "strtol", { SAY("%ld", F(long, "strtol", const char *, char **, int)(NULL, NULL, 10)); })
        C("strtol(base_1)", "strtol", { char *e = (char *)5; SAY("%ld", F(long, "strtol", const char *, char **, int)("12", &e, 1)); SAY(" end=%d", e == (char *)5 ? -1 : e ? 1 : 0); })
        C("strtoul(NULL)", "strtoul", { SAY("%lu", F(unsigned long, "strtoul", const char *, char **, int)(NULL, NULL, 10)); })
        C("_strtoi64(NULL)", "_strtoi64", { SAY("%d", (int)F(long long, "_strtoi64", const char *, char **, int)(NULL, NULL, 10)); })
        C("wcstol(NULL)", "wcstol", { SAY("%ld", F(long, "wcstol", const WCHAR *, WCHAR **, int)(NULL, NULL, 10)); })
        C("atoi(NULL)", "atoi", { SAY("%d", F(int, "atoi", const char *)(NULL)); })
        C("_atoi64(NULL)", "_atoi64", { SAY("%d", (int)F(long long, "_atoi64", const char *)(NULL)); })
        C("_wtoi(NULL)", "_wtoi", { SAY("%d", F(int, "_wtoi", const WCHAR *)(NULL)); })
        C("_itoa_s(short)", "_itoa_s", { ST SAY("%d", F(int, "_itoa_s", int, char *, size_t, int)(12345, b, 3, 10)); bytes(b, 4); })
        C("_itoa_s(radix_1)", "_itoa_s", { ST SAY("%d", F(int, "_itoa_s", int, char *, size_t, int)(12345, b, 30, 1)); bytes(b, 4); })
        C("_gcvt_s(short)", "_gcvt_s", { ST SAY("%d", F(int, "_gcvt_s", char *, size_t, double, int)(b, 3, 1.23456, 6)); bytes(b, 4); })
        C("_ecvt_s(short)", "_ecvt_s", { ST int p, q; SAY("%d", F(int, "_ecvt_s", char *, size_t, double, int, int *, int *)(b, 3, 1.23456, 6, &p, &q)); bytes(b, 4); })
        C("_fcvt_s(short)", "_fcvt_s", { ST int p, q; SAY("%d", F(int, "_fcvt_s", char *, size_t, double, int, int *, int *)(b, 3, 1.23456, 6, &p, &q)); bytes(b, 4); })
        C("_controlfp_s(bad)", "_controlfp_s", { unsigned c = 1; SAY("%d", F(int, "_controlfp_s", unsigned *, unsigned, unsigned)(&c, 0xFFFFFFFF, 0xFFFFFFFF)); })
        /* time, files, others */
        C("_difftime32(-1,0)", "_difftime32", { SAY("%g", F(double, "_difftime32", long, long)(-1, 0)); }) C("_difftime32(0,-1)", "_difftime32", { SAY("%g", F(double, "_difftime32", long, long)(0, -1)); }) C("_difftime32(5,3)", "_difftime32", { SAY("%g", F(double, "_difftime32", long, long)(5, 3)); })
        C("_difftime64(-1,0)", "_difftime64", { SAY("%g", F(double, "_difftime64", long long, long long)(-1, 0)); }) C("_difftime64(0,-1)", "_difftime64", { SAY("%g", F(double, "_difftime64", long long, long long)(0, -1)); })
        C("_mktime64(NULL)", "_mktime64", { SAY("%d", (int)F(long long, "_mktime64", void *)(NULL)); }) C("_localtime64(NULL)", "_localtime64", { SAY("%d", F(void *, "_localtime64", void *)(NULL) != NULL); }) C("_localtime64(-1)", "_localtime64", { long long t = -1; SAY("%d", F(void *, "_localtime64", void *)(&t) != NULL); }) C("_gmtime64(-90000)", "_gmtime64", { long long t = -90000; SAY("%d", F(void *, "_gmtime64", void *)(&t) != NULL); }) C("asctime(NULL)", "asctime", { SAY("%d", F(char *, "asctime", void *)(NULL) != NULL); }) C("strftime(NULL)", "strftime", { SAY("%d", (int)F(size_t, "strftime", char *, size_t, const char *, void *)(NULL, 5, "%Y", NULL)); }) C("strftime(bad_letter)", "strftime", { ST int tm[9] = { 0 }; tm[3] = 1; SAY("%d", (int)F(size_t, "strftime", char *, size_t, const char *, void *)(b, 30, "%Q", tm)); })
        C("_close(-1)", "_close", { SAY("%d", F(int, "_close", int)(-1)); }) C("_close(77)", "_close", { SAY("%d", F(int, "_close", int)(77)); }) C("_read(77)", "_read", { ST SAY("%d", F(int, "_read", int, void *, unsigned)(77, b, 1)); }) C("_write(-2)", "_write", { SAY("%d", F(int, "_write", int, const void *, unsigned)(-2, "a", 1)); }) C("_get_osfhandle(77)", "_get_osfhandle", { SAY("%d", (int)F(intptr_t, "_get_osfhandle", int)(77)); }) C("_fileno(NULL)", "_fileno", { SAY("%d", F(int, "_fileno", FILE *)(NULL)); }) C("fclose(NULL)", "fclose", { SAY("%d", F(int, "fclose", FILE *)(NULL)); }) C("fopen(NULL)", "fopen", { SAY("%d", F(FILE *, "fopen", const char *, const char *)(NULL, "r") != NULL); }) C("fopen(mode_q)", "fopen", { SAY("%d", F(FILE *, "fopen", const char *, const char *)(ap, "q") != NULL); }) C("fopen(mode_empty)", "fopen", { SAY("%d", F(FILE *, "fopen", const char *, const char *)(ap, "") != NULL); }) C("_open(NULL)", "_open", { SAY("%d", F(int, "_open", const char *, int, ...)(NULL, 0)); }) C("fseek(whence_9)", "fseek", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w+"); SAY("%d", F(int, "fseek", FILE *, long, int)(f, 0, 9)); }) C("setvbuf(mode_9)", "setvbuf", { ST f = F(FILE *, "fopen", const char *, const char *)(ap, "w+"); SAY("%d", F(int, "setvbuf", FILE *, char *, int, size_t)(f, NULL, 9, 512)); }) C("_stat64(NULL)", "_stat64", { ST SAY("%d", F(int, "_stat64", const char *, void *)(NULL, b)); }) C("getenv(NULL)", "getenv", { SAY("%d", F(char *, "getenv", const char *)(NULL) != NULL); }) C("_putenv(NULL)", "_putenv", { SAY("%d", F(int, "_putenv", const char *)(NULL)); }) C("setlocale(category_9)", "setlocale", { SAY("%d", F(char *, "setlocale", int, const char *)(9, "C") != NULL); }) C("signal(99)", "signal", { SAY("%d", F(intptr_t, "signal", int, void *)(99, NULL) == -1); }) C("qsort(NULL)", "qsort", { F(void, "qsort", void *, size_t, size_t, void *)(NULL, 3, 4, NULL); }) C("bsearch(NULL)", "bsearch", { SAY("%d", F(void *, "bsearch", const void *, const void *, size_t, size_t, void *)("a", NULL, 3, 1, NULL) != NULL); }) C("isalpha(300)", "isalpha", { SAY("%X", F(int, "isalpha", int)(300)); }) C("_splitpath_s(short)", "_splitpath_s", { ST SAY("%d", F(int, "_splitpath_s", const char *, char *, size_t, char *, size_t, char *, size_t, char *, size_t)("c:\\abc\\defghi.txt", NULL, 0, NULL, 0, b, 3, NULL, 0)); }) C("_makepath_s(short)", "_makepath_s", { ST SAY("%d", F(int, "_makepath_s", char *, size_t, const char *, const char *, const char *, const char *)(b, 4, "c", "dir", "file", "txt")); }) C("wcstombs_s(short)", "wcstombs_s", { ST size_t n = 0; SAY("%d", F(int, "wcstombs_s", size_t *, char *, size_t, const WCHAR *, size_t)(&n, b, 3, L"abcdef", 6)); bytes(b, 4); }) C("mbstowcs(NULL)", "mbstowcs", { ST SAY("%d", (int)F(size_t, "mbstowcs", WCHAR *, const char *, size_t)(u, NULL, 3)); }) C("strtok_s(NULL)", "strtok_s", { SAY("%d", F(char *, "strtok_s", char *, const char *, char **)(NULL, ",", NULL) != NULL); }) C("strerror_s(NULL)", "strerror_s", { SAY("%d", F(int, "strerror_s", char *, size_t, int)(NULL, 5, 2)); }) C("tmpnam_s(short)", "tmpnam_s", { ST SAY("%d", F(int, "tmpnam_s", char *, size_t)(b, 3)); }) C("_mktemp_s(no_X)", "_mktemp_s", { ST SAY("%d", F(int, "_mktemp_s", char *, size_t)(b, 10)); }) C("_wfopen_s(NULL)", "_wfopen_s", { SAY("%d", F(int, "_wfopen_s", FILE **, const WCHAR *, const WCHAR *)(NULL, L"a", L"r")); }) C("rand_s(NULL)", "rand_s", { SAY("%d", F(int, "rand_s", unsigned *)(NULL)); })
        /* CRT2-4 */
        for (w = k ? 2 : 1; w >= 0; w--) for (s = 1; s >= 0; s--) for (i = 0; i < 13; i++) for (z = 0; z < (s ? 4 : 1); z++) { static const char *const sz[] = { "size_20", "size_0", "size_2", "size_-1" }; static const ULONG_PTR sv[] = { 20, 0, 2, 0xFFFFFFFF }; char row[80]; if (strchr("*", sf[i][1]) && z) continue; snprintf(row, sizeof row, "%s%s(%s)%s%s", w == 2 ? "iso.sw" : w ? "sw" : "s", s ? "scanf_s" : "scanf", sf[i], s ? "." : "", s ? sz[z] : "");
            C(row, "_errno", { ST ULONG_PTR a[4]; WCHAR wf[20]; memset(b, 0x55, sizeof b); a[0] = (ULONG_PTR)b; a[1] = sv[z]; a[2] = a[3] = 0; for (int q = 0; q < 20; q++) { wf[q] = (WCHAR)(BYTE)sf[i][q]; if (!sf[i][q]) break; } SAY("%d", scan(w, s, w ? (const void *)L"abcdef" : (const void *)"abcdef", w ? (const void *)wf : (const void *)sf[i], a)); bytes(b, 16); }) }
        /* CRT2-3 */
        for (i = 0; i < 11; i++) { char row[60]; snprintf(row, sizeof row, "_atoflt(%s)", fl[i]); C(row, "_atoflt", { DWORD v = 0x55555555; SAY("%d", F(int, "_atoflt", void *, const char *)(&v, fl[i])); SAY(" %08lX", v); }) snprintf(row, sizeof row, "_atodbl(%s)", fl[i]); C(row, "_atodbl", { DWORD v[2] = { 0x55555555, 0x55555555 }; SAY("%d", F(int, "_atodbl", void *, char *)(v, (char *)fl[i])); SAY(" %08lX%08lX", v[1], v[0]); }) snprintf(row, sizeof row, "_atoldbl(%s)", fl[i]); C(row, "_atoldbl", { WORD v[6] = { 0x5555, 0x5555, 0x5555, 0x5555, 0x5555, 0x5555 }; SAY("%d", F(int, "_atoldbl", void *, char *)(v, (char *)fl[i])); SAY(" %04X%04X%04X%04X%04X", v[4], v[3], v[2], v[1], v[0]); }) }
    }
}
/* ==== byhandle ==== */
static void fixed(const void *b) { VS_FIXEDFILEINFO *i = NULL; UINT l = 0; if (VerQueryValueW(b, L"\\", (void **)&i, &l) && i) SAY(" file %u.%u.%u.%u product %u.%u", HIWORD(i->dwFileVersionMS), LOWORD(i->dwFileVersionMS), HIWORD(i->dwFileVersionLS), LOWORD(i->dwFileVersionLS), HIWORD(i->dwProductVersionMS), LOWORD(i->dwProductVersionMS)); else SAY(" no version block"); }
static void grp_byhandle(int arg)
{
    static const WCHAR *const p[] = { L"C:\\Windows\\System32\\kernel32.dll", L"C:\\Windows\\System32\\version.dll", L"copy", L"C:\\Windows\\win.ini" }; static const char *const pn[] = { "kernel32.dll", "version.dll", "copy_of_kernel32.dll", "win.ini" }; int i, k; WCHAR cp[MAX_PATH]; static BYTE *b; HMODULE v = LoadLibraryW(L"version.dll"); FARPROC f = GetProcAddress(v, "GetFileVersionInfoByHandle"); (void)arg;
    b = VirtualAlloc(NULL, 0x100000, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE); path_in(cp, L"kcopy.dll"); CopyFileW(p[0], cp, FALSE);
    if (CASE("exported")) { o_[0] = 0; SAY("version.dll=%d kernelbase.dll=%d", f != NULL, GetProcAddress(GetModuleHandleW(L"kernelbase.dll"), "GetFileVersionInfoByHandle") != NULL); put_row(); }
    if (!f) return;
    for (i = 0; i < 4; i++) { const WCHAR *n = i == 2 ? cp : p[i];
        if (CASE("%s.GetFileVersionInfoW", pn[i])) { o_[0] = 0; memset(b, 0, 0x100000); ASK("result", GetFileVersionInfoW(n, 0, 0x10000, b)); fixed(b); put_row(); }
        for (k = 0; k < 6; k++) { static const char *const kn[] = { "flags,file,&pointer,&length", "2,file,&pointer,&length", "flags,file,length,buffer", "2,file,length,buffer", "file_open_with_access_0", "bad_handle" }; if (!CASE("%s.%s", pn[i], kn[k])) continue; { HANDLE h = CreateFileW(n, k == 4 ? 0 : GENERIC_READ, 7, NULL, OPEN_EXISTING, 0, NULL); void **pp = (void **)b; DWORD *pl = (DWORD *)(b + 0x40000); BOOL (WINAPI *q)(DWORD, HANDLE, ULONG_PTR, void *) = (void *)f; memset(b, 0, 0x100000); o_[0] = 0; if (k == 5) { CloseHandle(h); h = BAD; }
            if (k == 2 || k == 3) { ASK("result", q(k == 3 ? 2 : 0, h, 0x10000, b + 0x40000)); fixed(b + 0x40000); }
            else { ASK("result", q(k == 1 ? 2 : 0, h, (ULONG_PTR)pp, pl)); SAY(" pointer=%s length=%lu", !*pp ? "0" : "set", *pl); if (*pp && *pl > 0x5C) fixed(*pp); }
            put_row(); if (k != 5) CloseHandle(h); } } }
}
/* ==== strict ==== */
static LONG CALLBACK st_veh(EXCEPTION_POINTERS *x) { SAY(" {%08lX flags=%lX n=%lu}", x->ExceptionRecord->ExceptionCode, x->ExceptionRecord->ExceptionFlags, x->ExceptionRecord->NumberParameters); return EXCEPTION_CONTINUE_EXECUTION; }
static void grp_strict(int arg)
{
    static const char *const fn[] = { "policy", "CloseHandle(DEADBEEF)", "CloseHandle(protected)", "NtClose(DEADBEEF)", "NtClose(protected)", "SetEvent(DEADBEEF)", "WaitForSingleObject(DEADBEEF)", "CloseHandle(closed_before)", "policy_0_afterwards" }; int f, i; (void)arg;
    for (f = 0; f < 5; f++) for (i = 0; i < 9; i++) if (CASE("flags_%d.%s", f, fn[i])) { DWORD p = (DWORD)f, q = 0x55; BOOL r; HANDLE h = CreateEventW(NULL, 0, 0, NULL), bad = (HANDLE)(ULONG_PTR)0xDEADBEEF; void *v; o_[0] = 0; SetLastError(0); r = SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &p, 4); SAY("set=%d/%lu", r, r ? 0 : GetLastError()); GetProcessMitigationPolicy(GetCurrentProcess(), ProcessStrictHandleCheckPolicy, &q, 4); SAY(" policy=%lX", q);
        if (i == 2 || i == 4) SetHandleInformation(h, 2, 2); v = AddVectoredExceptionHandler(1, st_veh); SetLastError(0);
        if (i == 1) r = CloseHandle(bad); else if (i == 2) r = CloseHandle(h); else if (i == 3) r = NT(LONG, "NtClose", HANDLE)(bad); else if (i == 4) r = NT(LONG, "NtClose", HANDLE)(h); else if (i == 5) r = SetEvent(bad); else if (i == 6) r = (BOOL)WaitForSingleObject(bad, 0); else if (i == 7) { CloseHandle(h); SetLastError(0); r = CloseHandle(h); } else if (i == 8) { p = 0; r = SetProcessMitigationPolicy(ProcessStrictHandleCheckPolicy, &p, 4); }
        { DWORD e = GetLastError(); RemoveVectoredExceptionHandler(v); if (i) SAY(" result=%lX/%lu", (unsigned long)r, i == 3 || i == 4 ? 0 : e); } if (i == 8) { GetProcessMitigationPolicy(GetCurrentProcess(), ProcessStrictHandleCheckPolicy, &q, 4); SAY(" policy=%lX", q); } put_row(); NEXT_PROCESS(); }
}
#ifndef Q341_PART
static const Group groups[] = { { "none", grp_crt, 0, 0, 40000 }, { "handler", grp_crt, 1, 0, 15000 }, { "byhandle", grp_byhandle, 0, 0, 10000 }, { "strict", grp_strict, 0, 0, 15000 } };
int main(int argc, char **argv) { (void)grp_env; (void)guarded; (void)sv_run; return frame_main(argc, argv, groups, 4, "q1440crt3"); }
#endif
