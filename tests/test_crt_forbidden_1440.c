/*
 * Forbidden arguments and small answers of ucrtbase.dll and msvcrt.dll, as Windows 11 26100 gave them (PAIR-1, PAIR-2,
 * CR3R-1, CR2R-4, W19-124, CRT2-3, CRT2-4, CRFA-1).
 *
 * answers: every call with a handler set in ucrtbase.dll: result, errno, handler calls and the buffer. "m" is msvcrt.dll,
 *          which has no handler of its own and never calls ucrtbase.dll's.
 * bare N:  without a handler, one child for each call: ucrtbase.dll ends the program with C0000409. An eighth of the rows each.
 * small:   the other answers, and msvcrt.dll, which goes on without a handler.
 *
 * Not here: the 66 recorded rows of the printf family (bugs.tsv CRT3-2). More calls: test_crt_refused_1440.
 *
 * The table: win-26100-q1440 run21/p38_sweep324_win26100_{x64,x86}.tsv (q1440.p3.*), the last column (ends) run22/p41_sweep324
 * (q1440.bare.ucrtbase.*). A '*' ends what both architectures agree on.
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include <wchar.h>
#include <stdlib.h>
typedef void (__cdecl *iph)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned, uintptr_t);
static int calls, failures, checks;
static void __cdecl handler(const wchar_t *a, const wchar_t *b, const wchar_t *c, unsigned d, uintptr_t e) { (void)a; (void)b; (void)c; (void)d; (void)e; calls++; }
static HMODULE M[2];                                        /* msvcrt.dll, ucrtbase.dll */
static int *(__cdecl *err[2])(void);
static int first = 0, last = 2;                             /* the DLLs a row calls */
static const char *only;                                    /* the one row to run: "strcpy_s short" */
static void *jb[5];
static volatile int armed;
static DWORD xc;
static LONG CALLBACK veh(EXCEPTION_POINTERS *p)
{
    if (!armed || (p->ExceptionRecord->ExceptionCode & 0xF0000000) != 0xC0000000) return EXCEPTION_CONTINUE_SEARCH;
    xc = p->ExceptionRecord->ExceptionCode;
    armed = 0;
#ifdef _WIN64
    p->ContextRecord->Rip = (DWORD64)jb[1]; p->ContextRecord->Rsp = (DWORD64)jb[2]; p->ContextRecord->Rbp = (DWORD64)jb[0];
#else
    p->ContextRecord->Eip = (DWORD)jb[1]; p->ContextRecord->Esp = (DWORD)jb[2]; p->ContextRecord->Ebp = (DWORD)jb[0];
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
#if __STDC_VERSION__ >= 202311L
typedef intptr_t (__cdecl *F)(...);
#else
typedef intptr_t (__cdecl *F)();
#endif
static const struct { const char *row, *m, *u; int ends; } table[] = {
    { "strcpy_s fit", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "strcpy_s short", "34 e34 h0 \"$bc\"", "34 e34 h1 \"$bc\"", 1 },
    { "strcpy_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "strcpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "strcpy_s sNULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "strcpy_s big", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "strcat_s unterm", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "strcat_s fit", "0 e-1 h0 \"xabc$\"", "0 e-1 h0 \"xabc$\"", 0 },
    { "strcat_s short", "34 e34 h0 \"$abc\"", "34 e34 h1 \"$abc\"", 1 },
    { "strcat_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "strcat_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "wcscpy_s fit", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "wcscpy_s short", "34 e34 h0 \"$bc\"", "34 e34 h1 \"$bc\"", 1 },
    { "wcscpy_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "wcscpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "wcscpy_s sNULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "wcscpy_s big", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "wcscat_s unterm", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "wcscat_s fit", "0 e-1 h0 \"xabc$\"", "0 e-1 h0 \"xabc$\"", 0 },
    { "wcscat_s short", "34 e34 h0 \"$abc\"", "34 e34 h1 \"$abc\"", 1 },
    { "wcscat_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "wcscat_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbscpy_s fit", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "_mbscpy_s short", "34 e34 h0 \"$bc\"", "34 e34 h1 \"$bc\"", 1 },
    { "_mbscpy_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbscpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbscpy_s sNULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbscpy_s big", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "_mbscat_s unterm", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbscat_s fit", "0 e-1 h0 \"xabc$\"", "0 e-1 h0 \"xabc$\"", 0 },
    { "_mbscat_s short", "34 e34 h0 \"$abc\"", "34 e34 h1 \"$abc\"", 1 },
    { "_mbscat_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "_mbscat_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "strncpy_s fit", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "strncpy_s short", "34 e34 h0 \"$bc\"", "34 e34 h1 \"$bc\"", 1 },
    { "strncpy_s trunc", "80 e-1 h0 \"ab$\"", "80 e-1 h0 \"ab$\"", 0 },
    { "strncpy_s truncfit", "0 e-1 h0 \"abcdef$\"", "0 e-1 h0 \"abcdef$\"", 0 },
    { "strncpy_s n0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "strncpy_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "strncpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "strncpy_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "strncpy_s sNULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "strncpy_s sNULLn0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "strncpy_s nbig", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "strncpy_s trunc1", "80 e-1 h0 \"$\"", "80 e-1 h0 \"$\"", 0 },
    { "strncat_s fit", "0 e-1 h0 \"xabc$\"", "0 e-1 h0 \"xabc$\"", 0 },
    { "strncat_s short", "34 e34 h0 \"$abc\"", "34 e34 h1 \"$abc\"", 1 },
    { "strncat_s trunc", "80 e-1 h0 \"xab$\"", "80 e-1 h0 \"xab$\"", 0 },
    { "strncat_s truncfull", "80 e-1 h0 \"xy$\"", "80 e-1 h0 \"xy$\"", 0 },
    { "strncat_s unterm", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "strncat_s n0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "strncat_s untermn0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "strncat_s sNULLn0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "strncat_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "strncat_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "wcsncpy_s fit", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "wcsncpy_s short", "34 e34 h0 \"$bc\"", "34 e34 h1 \"$bc\"", 1 },
    { "wcsncpy_s trunc", "80 e-1 h0 \"ab$\"", "80 e-1 h0 \"ab$\"", 0 },
    { "wcsncpy_s truncfit", "0 e-1 h0 \"abcdef$\"", "0 e-1 h0 \"abcdef$\"", 0 },
    { "wcsncpy_s n0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "wcsncpy_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "wcsncpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "wcsncpy_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "wcsncpy_s sNULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "wcsncpy_s sNULLn0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "wcsncpy_s nbig", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "wcsncpy_s trunc1", "80 e-1 h0 \"$\"", "80 e-1 h0 \"$\"", 0 },
    { "wcsncat_s fit", "0 e-1 h0 \"xabc$\"", "0 e-1 h0 \"xabc$\"", 0 },
    { "wcsncat_s short", "34 e34 h0 \"$abc\"", "34 e34 h1 \"$abc\"", 1 },
    { "wcsncat_s trunc", "80 e-1 h0 \"xab$\"", "80 e-1 h0 \"xab$\"", 0 },
    { "wcsncat_s truncfull", "80 e-1 h0 \"xy$\"", "80 e-1 h0 \"xy$\"", 0 },
    { "wcsncat_s unterm", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "wcsncat_s n0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "wcsncat_s untermn0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "wcsncat_s sNULLn0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "wcsncat_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "wcsncat_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_mbsncpy_s fit", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "_mbsncpy_s short", "34 e34 h0 \"$bc\"", "34 e34 h1 \"$bc\"", 1 },
    { "_mbsncpy_s trunc", "80 e-1 h0 \"ab$\"", "80 e-1 h0 \"ab$\"", 0 },
    { "_mbsncpy_s truncfit", "0 e-1 h0 \"abcdef$\"", "0 e-1 h0 \"abcdef$\"", 0 },
    { "_mbsncpy_s n0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "_mbsncpy_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_mbsncpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsncpy_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsncpy_s sNULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbsncpy_s sNULLn0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "_mbsncpy_s nbig", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "_mbsncpy_s trunc1", "80 e-1 h0 \"$\"", "80 e-1 h0 \"$\"", 0 },
    { "_mbsncat_s fit", "0 e-1 h0 \"xabc$\"", "0 e-1 h0 \"xabc$\"", 0 },
    { "_mbsncat_s short", "34 e34 h0 \"$abc\"", "34 e34 h1 \"$abc\"", 1 },
    { "_mbsncat_s trunc", "80 e-1 h0 \"xab$\"", "80 e-1 h0 \"xab$\"", 0 },
    { "_mbsncat_s truncfull", "80 e-1 h0 \"xy$\"", "80 e-1 h0 \"xy$\"", 0 },
    { "_mbsncat_s unterm", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbsncat_s n0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "_mbsncat_s untermn0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbsncat_s sNULLn0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "_mbsncat_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "_mbsncat_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_mbsnbcpy_s fit", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "_mbsnbcpy_s short", "34 e34 h0 \"$bc\"", "34 e34 h1 \"$bc\"", 1 },
    { "_mbsnbcpy_s trunc", "80 e-1 h0 \"ab$\"", "80 e-1 h0 \"ab$\"", 0 },
    { "_mbsnbcpy_s truncfit", "0 e-1 h0 \"abcdef$\"", "0 e-1 h0 \"abcdef$\"", 0 },
    { "_mbsnbcpy_s n0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "_mbsnbcpy_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_mbsnbcpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsnbcpy_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsnbcpy_s sNULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbsnbcpy_s sNULLn0", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "_mbsnbcpy_s nbig", "0 e-1 h0 \"abc$\"", "0 e-1 h0 \"abc$\"", 0 },
    { "_mbsnbcpy_s trunc1", "80 e-1 h0 \"$\"", "80 e-1 h0 \"$\"", 0 },
    { "_mbsnbcat_s fit", "0 e-1 h0 \"xabc$\"", "0 e-1 h0 \"xabc$\"", 0 },
    { "_mbsnbcat_s short", "34 e34 h0 \"$abc\"", "34 e34 h1 \"$abc\"", 1 },
    { "_mbsnbcat_s trunc", "80 e-1 h0 \"xab$\"", "80 e-1 h0 \"xab$\"", 0 },
    { "_mbsnbcat_s truncfull", "80 e-1 h0 \"xy$\"", "80 e-1 h0 \"xy$\"", 0 },
    { "_mbsnbcat_s unterm", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbsnbcat_s n0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "_mbsnbcat_s untermn0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_mbsnbcat_s sNULLn0", "0 e-1 h0 \"x$\"", "0 e-1 h0 \"x$\"", 0 },
    { "_mbsnbcat_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "_mbsnbcat_s 0,0,0,0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_strlwr_s ok", "0 e-1 h0 \"ab$\"", "0 e-1 h0 \"ab$\"", 0 },
    { "_strlwr_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_strlwr_s size0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_strlwr_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strlwr_s NULL0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strupr_s ok", "0 e-1 h0 \"AB$\"", "0 e-1 h0 \"AB$\"", 0 },
    { "_strupr_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_strupr_s size0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_strupr_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strupr_s NULL0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcslwr_s ok", "0 e-1 h0 \"ab$\"", "0 e-1 h0 \"ab$\"", 0 },
    { "_wcslwr_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_wcslwr_s size0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wcslwr_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcslwr_s NULL0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcsupr_s ok", "0 e-1 h0 \"AB$\"", "0 e-1 h0 \"AB$\"", 0 },
    { "_wcsupr_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_wcsupr_s size0", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wcsupr_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcsupr_s NULL0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbslwr_s ok", "0 e-1 h0 \"ab$\"", "0 e-1 h0 \"ab$\"", 0 },
    { "_mbslwr_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_mbslwr_s size0", "22 e22 h0 \"a\"", "22 e22 h1 \"a\"", 1 },
    { "_mbslwr_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbslwr_s NULL0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_mbsupr_s ok", "0 e-1 h0 \"AB$\"", "0 e-1 h0 \"AB$\"", 0 },
    { "_mbsupr_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_mbsupr_s size0", "22 e22 h0 \"a\"", "22 e22 h1 \"a\"", 1 },
    { "_mbsupr_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsupr_s NULL0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_strset_s ok", "0 e-1 h0 \"qq$\"", "0 e-1 h0 \"qq$\"", 0 },
    { "_strset_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_strset_s size0", "22 e22 h0 \"a\"", "22 e22 h1 \"a\"", 1 },
    { "_strset_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strset_s zero", "0 e-1 h0 \"$$$\"", "0 e-1 h0 \"$$$\"", 0 },
    { "_wcsset_s ok", "0 e-1 h0 \"qq$\"", "0 e-1 h0 \"qq$\"", 0 },
    { "_wcsset_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_wcsset_s size0", "22 e22 h0 \"a\"", "22 e22 h1 \"a\"", 1 },
    { "_wcsset_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcsset_s zero", "0 e-1 h0 \"$$$\"", "0 e-1 h0 \"$$$\"", 0 },
    { "_mbsset_s ok", "0 e-1 h0 \"qq$\"", "0 e-1 h0 \"qq$\"", 0 },
    { "_mbsset_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_mbsset_s size0", "22 e22 h0 \"a\"", "22 e22 h1 \"a\"", 1 },
    { "_mbsset_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsset_s zero", "0 e-1 h0 \"$$$\"", "0 e-1 h0 \"$$$\"", 0 },
    { "_strnset_s ok", "0 e-1 h0 \"qB$\"", "0 e-1 h0 \"qB$\"", 0 },
    { "_strnset_s more", "0 e-1 h0 \"qq$\"", "0 e-1 h0 \"qq$\"", 0 },
    { "_strnset_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_strnset_s untermn1", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_strnset_s 0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_strnset_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strnset_s n0", "0 e-1 h0 \"a$\"", "0 e-1 h0 \"a$\"", 0 },
    { "_wcsnset_s ok", "0 e-1 h0 \"qB$\"", "0 e-1 h0 \"qB$\"", 0 },
    { "_wcsnset_s more", "0 e-1 h0 \"qq$\"", "0 e-1 h0 \"qq$\"", 0 },
    { "_wcsnset_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_wcsnset_s untermn1", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_wcsnset_s 0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_wcsnset_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcsnset_s n0", "0 e-1 h0 \"a$\"", "0 e-1 h0 \"a$\"", 0 },
    { "_mbsnset_s ok", "0 e-1 h0 \"qB$\"", "0 e-1 h0 \"qB$\"", 0 },
    { "_mbsnset_s more", "0 e-1 h0 \"qq$\"", "0 e-1 h0 \"qq$\"", 0 },
    { "_mbsnset_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_mbsnset_s untermn1", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_mbsnset_s 0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_mbsnset_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsnset_s n0", "0 e-1 h0 \"a$\"", "0 e-1 h0 \"a$\"", 0 },
    { "_mbsnbset_s ok", "0 e-1 h0 \"qB$\"", "0 e-1 h0 \"qB$\"", 0 },
    { "_mbsnbset_s more", "0 e-1 h0 \"qq$\"", "0 e-1 h0 \"qq$\"", 0 },
    { "_mbsnbset_s unterm", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_mbsnbset_s untermn1", "22 e22 h0 \"$B\"", "22 e22 h1 \"$B\"", 1 },
    { "_mbsnbset_s 0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_mbsnbset_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_mbsnbset_s n0", "0 e-1 h0 \"a$\"", "0 e-1 h0 \"a$\"", 0 },
    { "_itoa_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_itoa_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_itoa_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_itoa_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_itoa_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_itoa_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_itoa_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_itoa_s neg", "0 e-1 h0 \"-123$\"", "0 e-1 h0 \"-123$\"", 0 },
    { "_itoa_s negshort", "34 e34 h0 \"$321\"", "34 e34 h1 \"$321\"", 1 },
    { "_itoa_s neg16", "0 e-1 h0 \"ffffff85$\"", "0 e-1 h0 \"ffffff85$\"", 0 },
    { "_itoa_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_itow_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_itow_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_itow_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_itow_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_itow_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_itow_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_itow_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_itow_s neg", "0 e-1 h0 \"-123$\"", "0 e-1 h0 \"-123$\"", 0 },
    { "_itow_s negshort", "34 e34 h0 \"$321\"", "34 e34 h1 \"$321\"", 1 },
    { "_itow_s neg16", "0 e-1 h0 \"ffffff85$\"", "0 e-1 h0 \"ffffff85$\"", 0 },
    { "_itow_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_ltoa_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ltoa_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_ltoa_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ltoa_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ltoa_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ltoa_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ltoa_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ltoa_s neg", "0 e-1 h0 \"-123$\"", "0 e-1 h0 \"-123$\"", 0 },
    { "_ltoa_s negshort", "34 e34 h0 \"$321\"", "34 e34 h1 \"$321\"", 1 },
    { "_ltoa_s neg16", "0 e-1 h0 \"ffffff85$\"", "0 e-1 h0 \"ffffff85$\"", 0 },
    { "_ltoa_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_ltow_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ltow_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_ltow_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ltow_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ltow_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ltow_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ltow_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ltow_s neg", "0 e-1 h0 \"-123$\"", "0 e-1 h0 \"-123$\"", 0 },
    { "_ltow_s negshort", "34 e34 h0 \"$321\"", "34 e34 h1 \"$321\"", 1 },
    { "_ltow_s neg16", "0 e-1 h0 \"ffffff85$\"", "0 e-1 h0 \"ffffff85$\"", 0 },
    { "_ltow_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_ultoa_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ultoa_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_ultoa_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ultoa_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ultoa_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ultoa_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ultoa_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ultoa_s neg", "34 e34 h0 \"$71769492\"", "34 e34 h1 \"$71769492\"", 1 },
    { "_ultoa_s negshort", "34 e34 h0 \"$717\"", "34 e34 h1 \"$717\"", 1 },
    { "_ultoa_s neg16", "0 e-1 h0 \"ffffff85$\"", "0 e-1 h0 \"ffffff85$\"", 0 },
    { "_ultoa_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_ultow_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ultow_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_ultow_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ultow_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ultow_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ultow_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ultow_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ultow_s neg", "34 e34 h0 \"$71769492\"", "34 e34 h1 \"$71769492\"", 1 },
    { "_ultow_s negshort", "34 e34 h0 \"$717\"", "34 e34 h1 \"$717\"", 1 },
    { "_ultow_s neg16", "0 e-1 h0 \"ffffff85$\"", "0 e-1 h0 \"ffffff85$\"", 0 },
    { "_ultow_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_i64toa_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_i64toa_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_i64toa_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_i64toa_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_i64toa_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_i64toa_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_i64toa_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_i64toa_s neg", "0 e-1 h0 \"-123$\"", "0 e-1 h0 \"-123$\"", 0 },
    { "_i64toa_s negshort", "34 e34 h0 \"$321\"", "34 e34 h1 \"$321\"", 1 },
    { "_i64toa_s neg16", "0 e-1 h0 \"ffffffffffffff..17\"", "0 e-1 h0 \"ffffffffffffff..17\"", 0 },
    { "_i64toa_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_i64tow_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_i64tow_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_i64tow_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_i64tow_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_i64tow_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_i64tow_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_i64tow_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_i64tow_s neg", "0 e-1 h0 \"-123$\"", "0 e-1 h0 \"-123$\"", 0 },
    { "_i64tow_s negshort", "34 e34 h0 \"$321\"", "34 e34 h1 \"$321\"", 1 },
    { "_i64tow_s neg16", "0 e-1 h0 \"ffffffffffffff..17\"", "0 e-1 h0 \"ffffffffffffff..17\"", 0 },
    { "_i64tow_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_ui64toa_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ui64toa_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_ui64toa_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ui64toa_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ui64toa_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ui64toa_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ui64toa_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ui64toa_s neg", "34 e34 h0 \"$94155907\"", "34 e34 h1 \"$94155907\"", 1 },
    { "_ui64toa_s negshort", "34 e34 h0 \"$941\"", "34 e34 h1 \"$941\"", 1 },
    { "_ui64toa_s neg16", "0 e-1 h0 \"ffffffffffffff..17\"", "0 e-1 h0 \"ffffffffffffff..17\"", 0 },
    { "_ui64toa_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_ui64tow_s ok", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ui64tow_s short", "34 e34 h0 \"$21\"", "34 e34 h1 \"$21\"", 1 },
    { "_ui64tow_s exact", "0 e-1 h0 \"123$\"", "0 e-1 h0 \"123$\"", 0 },
    { "_ui64tow_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ui64tow_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ui64tow_s radix1", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ui64tow_s radix37", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ui64tow_s neg", "34 e34 h0 \"$94155907\"", "34 e34 h1 \"$94155907\"", 1 },
    { "_ui64tow_s negshort", "34 e34 h0 \"$941\"", "34 e34 h1 \"$941\"", 1 },
    { "_ui64tow_s neg16", "0 e-1 h0 \"ffffffffffffff..17\"", "0 e-1 h0 \"ffffffffffffff..17\"", 0 },
    { "_ui64tow_s size1", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "memcpy_s ok", "0 e-1 h0 \"abc\"", "0 e-1 h0 \"abc\"", 0 },
    { "memcpy_s short", "34 e34 h0 \"$$\"", "34 e34 h1 \"$$\"", 1 },
    { "memcpy_s sNULL", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "memcpy_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "memcpy_s n0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "memcpy_s sNULLshort", "22 e22 h0 \"$$\"", "22 e22 h1 \"$$\"", 1 },
    { "memcpy_s size0", "34 e34 h0 \"\"", "34 e34 h1 \"\"", 1 },
    { "memmove_s ok", "0 e-1 h0 \"abc\"", "0 e-1 h0 \"abc\"", 0 },
    { "memmove_s short", "34 e34 h0 \"\"", "34 e34 h1 \"\"", 1 },
    { "memmove_s sNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "memmove_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "memmove_s n0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "memmove_s sNULLshort", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "memmove_s size0", "34 e34 h0 \"\"", "34 e34 h1 \"\"", 1 },
    { "wmemcpy_s ok", "-", "0 e-1 h0 \"abc\"", 0 },
    { "wmemcpy_s short", "-", "34 e34 h1 \"$$\"", 1 },
    { "wmemcpy_s sNULL", "-", "22 e22 h1 \"$$\"", 1 },
    { "wmemcpy_s dNULL", "-", "22 e22 h1 \"\"", 1 },
    { "wmemcpy_s n0", "-", "0 e-1 h0 \"\"", 0 },
    { "wmemcpy_s sNULLshort", "-", "22 e22 h1 \"$$\"", 1 },
    { "wmemcpy_s size0", "-", "34 e34 h1 \"\"", 1 },
    { "wmemmove_s ok", "-", "0 e-1 h0 \"abc\"", 0 },
    { "wmemmove_s short", "-", "34 e34 h1 \"\"", 1 },
    { "wmemmove_s sNULL", "-", "22 e22 h1 \"\"", 1 },
    { "wmemmove_s dNULL", "-", "22 e22 h1 \"\"", 1 },
    { "wmemmove_s n0", "-", "0 e-1 h0 \"\"", 0 },
    { "wmemmove_s sNULLshort", "-", "22 e22 h1 \"\"", 1 },
    { "wmemmove_s size0", "-", "34 e34 h1 \"\"", 1 },
    { "_makepath_s ok", "0 e-1 h0 \"c:d\\f.e$\"", "0 e-1 h0 \"c:d\\f.e$\"", 0 },
    { "_makepath_s exact", "0 e-1 h0 \"c:d\\f.e$\"", "0 e-1 h0 \"c:d\\f.e$\"", 0 },
    { "_makepath_s short", "0 e-1 h0 \"c:d\\f.e$\"", "0 e-1 h0 \"c:d\\f.e$\"", 0 },
    { "_makepath_s allNULL", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "_makepath_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_makepath_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_makepath_s dotext", "0 e-1 h0 \"c:\\d\\f.e$\"", "0 e-1 h0 \"c:\\d\\f.e$\"", 0 },
    { "_wmakepath_s ok", "0 e-1 h0 \"c:d\\f.e$\"", "0 e-1 h0 \"c:d\\f.e$\"", 0 },
    { "_wmakepath_s exact", "0 e-1 h0 \"c:d\\f.e$\"", "0 e-1 h0 \"c:d\\f.e$\"", 0 },
    { "_wmakepath_s short", "0 e-1 h0 \"c:d\\f.e$\"", "0 e-1 h0 \"c:d\\f.e$\"", 0 },
    { "_wmakepath_s allNULL", "0 e-1 h0 \"$\"", "0 e-1 h0 \"$\"", 0 },
    { "_wmakepath_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wmakepath_s dNULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wmakepath_s dotext", "0 e-1 h0 \"c:\\d\\f.e$\"", "0 e-1 h0 \"c:\\d\\f.e$\"", 0 },
    { "_splitpath_s dir", "0 e-1 h0 \"\\dir\\$\"", "0 e-1 h0 \"\\dir\\$\"", 0 },
    { "_splitpath_s dirshort", "34 e34 h0 \"$\"", "34 e34 h0 \"$\"", 0 },
    { "_splitpath_s drvshort", "34 e34 h0 \"$\"", "34 e34 h0 \"$\"", 0 },
    { "_splitpath_s name", "0 e-1 h0 \"file$\" 2:.ext$", "0 e-1 h0 \"file$\" 2:.ext$", 0 },
    { "_splitpath_s extshort", "34 e34 h0 \"$ile$\" 2:$", "34 e34 h0 \"$ile$\" 2:$", 0 },
    { "_splitpath_s NULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_splitpath_s NULL!0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_splitpath_s ptr,0", "22 e22 h0 \"\"", "22 e22 h1 \"$\"", 1 },
    { "_splitpath_s nodrv", "0 e-1 h0 \"$\" 2:a\\$", "0 e-1 h0 \"$\" 2:a\\$", 0 },
    { "_wsplitpath_s dir", "0 e-1 h0 \"\\dir\\$\"", "0 e-1 h0 \"\\dir\\$\"", 0 },
    { "_wsplitpath_s dirshort", "34 e34 h0 \"$\"", "34 e34 h0 \"$\"", 0 },
    { "_wsplitpath_s drvshort", "34 e34 h0 \"$\"", "34 e34 h0 \"$\"", 0 },
    { "_wsplitpath_s name", "0 e-1 h0 \"file$\" 2:.ext$", "0 e-1 h0 \"file$\" 2:.ext$", 0 },
    { "_wsplitpath_s extshort", "34 e34 h0 \"$ile$\" 2:$", "34 e34 h0 \"$ile$\" 2:$", 0 },
    { "_wsplitpath_s NULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wsplitpath_s NULL!0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wsplitpath_s ptr,0", "22 e22 h0 \"\"", "22 e22 h1 \"$\"", 1 },
    { "_wsplitpath_s nodrv", "0 e-1 h0 \"$\" 2:a\\$", "0 e-1 h0 \"$\" 2:a\\$", 0 },
    { "_ctime64_s ok", "0 e-1 h0 \"Fri Jan 02 00:..26\"", "0 e-1 h0 \"Fri Jan  2 00:..26\"", 0 },
    { "_ctime64_s short", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ctime64_s neg", "22 e22 h0 \"$\"", "22 e22 h0 \"$\"", 0 },
    { "_ctime64_s NULLt", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_ctime64_s NULLd", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ctime64_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wctime64_s ok", "0 e-1 h0 \"Fri Jan 02 00:..26\"", "0 e-1 h0 \"Fri Jan  2 00:..26\"", 0 },
    { "_wctime64_s short", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wctime64_s neg", "22 e22 h0 \"$\"", "22 e22 h0 \"$\"", 0 },
    { "_wctime64_s NULLt", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wctime64_s NULLd", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wctime64_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "asctime_s ok", "0 e-1 h0 \"Tue Jun 04 03:..26\"", "0 e-1 h0 \"Tue Jun  4 03:..26\"", 0 },
    { "asctime_s short", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "asctime_s bad", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "asctime_s NULLt", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "asctime_s NULLd", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wasctime_s ok", "0 e-1 h0 \"Tue Jun 04 03:..26\"", "0 e-1 h0 \"Tue Jun  4 03:..26\"", 0 },
    { "_wasctime_s short", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wasctime_s bad", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wasctime_s NULLt", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_wasctime_s NULLd", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strdate_s short", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_strdate_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strdate_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wstrdate_s short", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_wstrdate_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wstrdate_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strtime_s short", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_strtime_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strtime_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wstrtime_s short", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_wstrtime_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wstrtime_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "strerror_s ok", "0 e-1 h0 \"No such file o..26\"", "0 e-1 h0 \"No such file o..26\"", 0 },
    { "strerror_s short", "0 e-1 h0 \"No s$\"", "0 e-1 h0 \"No s$\"", 0 },
    { "strerror_s neg", "0 e-1 h0 \"Unknown error$\"", "0 e-1 h0 \"Unknown error$\"", 0 },
    { "strerror_s big", "0 e-1 h0 \"Unknown error$\"", "0 e-1 h0 \"Unknown error$\"", 0 },
    { "strerror_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "strerror_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcserror_s ok", "0 e-1 h0 \"No such file o..26\"", "0 e-1 h0 \"No such file o..26\"", 0 },
    { "_wcserror_s short", "0 e-1 h0 \"No s$\"", "0 e-1 h0 \"No s$\"", 0 },
    { "_wcserror_s neg", "0 e-1 h0 \"Unknown error$\"", "0 e-1 h0 \"Unknown error$\"", 0 },
    { "_wcserror_s big", "0 e-1 h0 \"Unknown error$\"", "0 e-1 h0 \"Unknown error$\"", 0 },
    { "_wcserror_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wcserror_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strerror_s ok", "0 e-1 h0 \"m: Unknown err..17\"", "0 e-1 h0 \"m: Unknown err..17\"", 0 },
    { "_strerror_s null", "0 e-1 h0 \"Unknown error$\"", "0 e-1 h0 \"Unknown error$\"", 0 },
    { "_strerror_s short", "0 e-1 h0 \"Unknown$\"", "0 e-1 h0 \"Unknown$\"", 0 },
    { "_strerror_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_strerror_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "__wcserror_s ok", "0 e-1 h0 \"m: Unknown err..17\"", "0 e-1 h0 \"m: Unknown err..17\"", 0 },
    { "__wcserror_s null", "0 e-1 h0 \"Unknown error$\"", "0 e-1 h0 \"Unknown error$\"", 0 },
    { "__wcserror_s short", "0 e-1 h0 \"Unknown$\"", "0 e-1 h0 \"Unknown$\"", 0 },
    { "__wcserror_s size0", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "__wcserror_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "getenv_s path", "0 e-1 h0 \"C:\\Windows$\" 2:<b>$$$*", "0 e-1 h0 \"C:\\Windows$\" 2:<b>$$$*", 0 },
    { "getenv_s short", "34 e-1 h0 \"$\" 2:<b>$$$*", "34 e-1 h0 \"$\" 2:<b>$$$*", 0 },
    { "getenv_s none", "0 e-1 h0 \"$\" 2:$$$$*", "0 e-1 h0 \"$\" 2:$$$$*", 0 },
    { "getenv_s NULLlen", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "getenv_s NULLname", "0 e-1 h0 \"$\" 2:$$$$*", "0 e-1 h0 \"$\" 2:$$$$*", 0 },
    { "getenv_s 0,0", "0 e-1 h0 \"\" 2:<b>$$$*", "0 e-1 h0 \"\" 2:<b>$$$*", 0 },
    { "getenv_s NULL,5", "22 e22 h0 \"\" 2:$$$$*", "22 e22 h1 \"\" 2:$$$$*", 1 },
    { "_wgetenv_s path", "0 e-1 h0 \"C:\\Windows$\" 2:<b>$*", "0 e-1 h0 \"C:\\Windows$\" 2:<b>$*", 0 },
    { "_wgetenv_s short", "34 e-1 h0 \"$\" 2:<b>$*", "34 e-1 h0 \"$\" 2:<b>$*", 0 },
    { "_wgetenv_s none", "0 e-1 h0 \"$\" 2:$$*", "0 e-1 h0 \"$\" 2:$$*", 0 },
    { "_wgetenv_s NULLlen", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wgetenv_s NULLname", "0 e-1 h0 \"$\" 2:$$*", "0 e-1 h0 \"$\" 2:$$*", 0 },
    { "_wgetenv_s 0,0", "0 e-1 h0 \"\" 2:<b>$*", "0 e-1 h0 \"\" 2:<b>$*", 0 },
    { "_wgetenv_s NULL,5", "22 e22 h0 \"\" 2:$$*", "22 e22 h1 \"\" 2:$$*", 1 },
    { "_putenv_s ok", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_putenv_s NULLv", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_putenv_s NULLn", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_putenv_s eq", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_putenv_s emptyn", "22 e22 h0 \"\"", "22 e22 h0 \"\"", 0 },
    { "_putenv_s emptyv", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_wputenv_s ok", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_wputenv_s NULLv", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wputenv_s NULLn", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wputenv_s eq", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_wputenv_s emptyn", "22 e22 h0 \"\"", "22 e22 h0 \"\"", 0 },
    { "_wputenv_s emptyv", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_putenv noeq", "-1 e22 h0 \"\"", "-1 e22 h0 \"\"", 0 },
    { "_putenv NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_putenv =x", "-1 e22 h0 \"\"", "-1 e22 h0 \"\"", 0 },
    { "_putenv empty", "-1 e22 h0 \"\"", "-1 e22 h0 \"\"", 0 },
    { "_putenv rm", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_wputenv noeq", "-1 e22 h0 \"\"", "-1 e22 h0 \"\"", 0 },
    { "_wputenv NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_wputenv =x", "-1 e22 h0 \"\"", "-1 e22 h0 \"\"", 0 },
    { "_wputenv empty", "-1 e22 h0 \"\"", "-1 e22 h0 \"\"", 0 },
    { "_wputenv rm", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "mbstowcs_s fit", "0 e-1 h0 \"a$b$c$$$\" 2:<4>$$$*", "0 e-1 h0 \"a$b$c$$$\" 2:<4>$$$*", 0 },
    { "mbstowcs_s short", "34 e34 h0 \"$$b$c$\" 2:$$$$*", "34 e34 h1 \"$$b$c$\" 2:$$$$*", 1 },
    { "mbstowcs_s trunc", "80 e-1 h0 \"a$b$$$\" 2:<3>$$$*", "80 e-1 h0 \"a$b$$$\" 2:<3>$$$*", 0 },
    { "mbstowcs_s n1", "0 e-1 h0 \"a$$$\" 2:<2>$$$*", "0 e-1 h0 \"a$$$\" 2:<2>$$$*", 0 },
    { "mbstowcs_s len", "0 e-1 h0 \"\" 2:<4>$$$*", "0 e-1 h0 \"\" 2:<4>$$$*", 0 },
    { "mbstowcs_s NULL,3", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "mbstowcs_s sNULL", "22 e22 h0 \"$$\" 2:$$$$*", "22 e22 h1 \"$$\" 2:$$$$*", 1 },
    { "wcstombs_s fit", "0 e-1 h0 \"abc$\" 2:<4>$$$*", "0 e-1 h0 \"abc$\" 2:<4>$$$*", 0 },
    { "wcstombs_s short", "34 e34 h0 \"$bc\" 2:$$$$*", "34 e34 h1 \"$bc\" 2:$$$$*", 1 },
    { "wcstombs_s trunc", "80 e-1 h0 \"ab$\" 2:<3>$$$*", "80 e-1 h0 \"ab$\" 2:<3>$$$*", 0 },
    { "wcstombs_s n1", "0 e-1 h0 \"a$\" 2:<2>$$$*", "0 e-1 h0 \"a$\" 2:<2>$$$*", 0 },
    { "wcstombs_s len", "0 e-1 h0 \"\" 2:<4>$$$*", "0 e-1 h0 \"\" 2:<4>$$$*", 0 },
    { "wcstombs_s bad", "42 e42 h0 \"$\" 2:$$$$*", "42 e42 h0 \"$\" 2:$$$$*", 0 },
    { "wcstombs_s badlen", "0 e-1 h0 \"\" 2:<3>$$$*", "42 e42 h0 \"\" 2:$$$$*", 0 },
    { "wcstombs_s sNULL", "22 e22 h0 \"$\" 2:$$$$*", "22 e22 h1 \"$\" 2:$$$$*", 1 },
    { "wcstombs bad", "-1 e42 h0 \"a\"", "-1 e42 h0 \"a\"", 0 },
    { "wcstombs NULLs", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "mbstowcs NULLs", "-1 e22 h0 \"$$\"", "-1 e22 h1 \"$$\"", 1 },
    { "wctomb_s ok", "0 e-1 h0 \"a\" 2:<1>$$$", "0 e-1 h0 \"a\" 2:<1>$$$", 0 },
    { "wctomb_s bad", "42 e42 h0 \"$$$$$\" 2:<ff><ff><ff><ff>", "42 e42 h0 \"$$$$$\" 2:<ff><ff><ff><ff>", 0 },
    { "wctomb_s size0", "34 e34 h0 \"\" 2:<ff><ff><ff><ff>", "34 e34 h1 \"\" 2:<ff><ff><ff><ff>", 1 },
    { "wctomb_s NULL0", "0 e-1 h0 \"\" 2:<1>$$$", "0 e-1 h0 \"\" 2:<1>$$$", 0 },
    { "wctomb_s NULL5", "0 e-1 h0 \"\" 2:$$$$", "0 e-1 h0 \"\" 2:$$$$", 0 },
    { "strtok_s ok", "0 e-1 h0 \"a$b$\" 2:*", "0 e-1 h0 \"a$b$\" 2:*", 0 },
    { "strtok_s ctxNULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "strtok_s delNULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "strtok_s sNULLctx0", "0 e22 h0 \"\" 2:$$$$*", "0 e22 h1 \"\" 2:$$$$*", 1 },
    { "wcstok_s ok", "0 e-1 h0 \"a$b$\" 2:*", "0 e-1 h0 \"a$b$\" 2:*", 0 },
    { "wcstok_s ctxNULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "wcstok_s delNULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "wcstok_s sNULLctx0", "0 e22 h0 \"\" 2:$$*", "0 e22 h1 \"\" 2:$$*", 1 },
    { "_mktemp_s ok", "0 e-1 h0 *", "0 e-1 h0 *", 0 },
    { "_mktemp_s short", "22 e22 h0 \"$XXXXXX$\"", "22 e22 h1 \"$XXXXXX$\"", 1 },
    { "_mktemp_s noX", "22 e22 h0 \"$bcdefg$\"", "22 e22 h1 \"$bcdefg$\"", 1 },
    { "_mktemp_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wmktemp_s short", "22 e22 h0 \"$XXXXXX$\"", "22 e22 h1 \"$XXXXXX$\"", 1 },
    { "_wmktemp_s noX", "22 e22 h0 \"$bcdefg$\"", "22 e22 h1 \"$bcdefg$\"", 1 },
    { "_mktemp noX", "0 e22 h0 \"abcdefg$\"", "0 e22 h1 \"$bcdefg$\"", 1 },
    { "_mktemp shortX", "0 e22 h0 \"aXXX$\"", "0 e22 h1 \"$XXX$\"", 1 },
    { "fopen_s none", "2 e2 h0 \"\" 2:$$$$*", "2 e2 h0 \"\" 2:$$$$*", 0 },
    { "fopen_s badmode", "22 e22 h0 \"\" 2:$$$$*", "22 e22 h1 \"\" 2:$$$$*", 1 },
    { "fopen_s NULLm", "22 e22 h0 \"\" 2:$$$$*", "22 e22 h1 \"\" 2:$$$$*", 1 },
    { "fopen_s NULLf", "22 e22 h0 \"\" 2:$$$$*", "22 e22 h1 \"\" 2:$$$$*", 1 },
    { "fopen_s empty", "22 e22 h0 \"\" 2:$$$$*", "22 e22 h0 \"\" 2:$$$$*", 0 },
    { "fopen_s emptym", "22 e22 h0 \"\" 2:$$$$*", "22 e22 h1 \"\" 2:$$$$*", 1 },
    { "fopen_s NULLp", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wfopen_s none", "2 e2 h0 \"\" 2:$$*", "2 e2 h0 \"\" 2:$$*", 0 },
    { "_wfopen_s badmode", "22 e22 h0 \"\" 2:$$*", "22 e22 h1 \"\" 2:$$*", 1 },
    { "_wfopen_s NULLm", "22 e22 h0 \"\" 2:$$*", "22 e22 h1 \"\" 2:$$*", 1 },
    { "_wfopen_s NULLf", "22 e22 h0 \"\" 2:$$*", "22 e22 h1 \"\" 2:$$*", 1 },
    { "_wfopen_s empty", "22 e22 h0 \"\" 2:$$*", "22 e22 h0 \"\" 2:$$*", 0 },
    { "_wfopen_s emptym", "22 e22 h0 \"\" 2:$$*", "22 e22 h1 \"\" 2:$$*", 1 },
    { "_wfopen_s NULLp", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "fopen none", "0 e2 h0 \"\"", "0 e2 h0 \"\"", 0 },
    { "fopen badmode", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "fopen NULLm", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "fopen NULLf", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "fopen empty", "0 e22 h0 \"\"", "0 e22 h0 \"\"", 0 },
    { "fopen badmode2", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_wfopen none", "0 e2 h0 \"\"", "0 e2 h0 \"\"", 0 },
    { "_wfopen badmode", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_wfopen NULLm", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_wfopen NULLf", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_wfopen empty", "0 e22 h0 \"\"", "0 e22 h0 \"\"", 0 },
    { "_wfopen badmode2", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_access m6", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_access m9", "0 e-1 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_access NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_access_s none", "2 e2 h0 \"\"", "2 e2 h0 \"\"", 0 },
    { "_access_s m9", "0 e-1 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_access_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_open NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_chmod none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_chmod NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_mkdir NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_mkdir none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_rmdir none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_rmdir NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_chdir none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_chdir NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_unlink none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_unlink NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_getcwd 1", "0 e34 h0 \"\"", "0 e34 h0 \"$\"", 0 },
    { "_getcwd 0", "0 e34 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_getcwd 3", "0 e34 h0 \"\"", "0 e34 h0 \"$\"", 0 },
    { "_fullpath short", "0 e34 h0 \"\"", "0 e34 h0 \"\"", 0 },
    { "_fullpath 0", "0 e22 h0 \"\"", "0 e34 h0 \"\"", 0 },
    { "_fullpath ok", "1000 e-1 h0 \"C:\\abc$\"", "1000 e-1 h0 \"C:\\abc$\"", 0 },
    { "_getdcwd 99", "0 e13 h0 \"\"", "0 e13 h2 \"\"", 1 },
    { "_creat none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_findfirst64 NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_findfirst64 none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_stat64 NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"$$$$$$$$$$$$$$..56\"", 1 },
    { "_stat64 none", "-1 e2 h0 \"\"", "-1 e2 h0 \"$$$$$$$$$$$$$$..56\"", 0 },
    { "_stat64 star", "-1 e2 h0 \"\"", "-1 e2 h0 \"$$$$$$$$$$$$$$..56\"", 0 },
    { "_waccess m6", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_waccess m9", "0 e-1 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_waccess NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_waccess_s none", "2 e2 h0 \"\"", "2 e2 h0 \"\"", 0 },
    { "_waccess_s m9", "0 e-1 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_waccess_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_wopen NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_wchmod none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wchmod NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_wmkdir NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wmkdir none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wrmdir none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wrmdir NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wchdir none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wchdir NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_wunlink none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wunlink NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wgetcwd 1", "0 e34 h0 \"\"", "0 e34 h0 \"$\"", 0 },
    { "_wgetcwd 0", "0 e34 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_wgetcwd 3", "0 e34 h0 \"\"", "0 e34 h0 \"$:\\\"", 0 },
    { "_wfullpath short", "0 e34 h0 \"$$$\"", "0 e34 h0 \"$$$\"", 0 },
    { "_wfullpath 0", "0 e22 h0 \"\"", "0 e34 h0 \"\"", 0 },
    { "_wfullpath ok", "1000 e-1 h0 \"C:\\abc$$$$$$$$..30\"", "1000 e-1 h0 \"C:\\abc$$$$$$$$..30\"", 0 },
    { "_wgetdcwd 99", "0 e13 h0 \"\"", "0 e13 h2 \"\"", 1 },
    { "_wcreat none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wfindfirst64 NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_wfindfirst64 none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wstat64 NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"$$$$$$$$$$$$$$..28\"", 1 },
    { "_wstat64 none", "-1 e2 h0 \"\"", "-1 e2 h0 \"$$$$$$$$$$$$$$..28\"", 0 },
    { "_wstat64 star", "-1 e2 h0 \"\"", "-1 e2 h0 \"$$$$$$$$$$$$$$..28\"", 0 },
    { "remove none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wremove none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "rename none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wrename none", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "rename NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_wrename NULL", "-1 e2 h0 \"\"", "-1 e2 h0 \"\"", 0 },
    { "_gcvt_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ecvt_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ecvt_s short", "34 e34 h0 \"$$\"", "34 e34 h1 \"$$\"", 1 },
    { "_fcvt_s short", "34 e34 h0 \"$\"", "34 e34 h1 \"$\"", 1 },
    { "_ecvt_s neg", "0 e-1 h0 \"$$\" 2:<1>$$$$$$$", "0 e-1 h0 \"$$\" 2:<1>$$$$$$$", 0 },
    { "rand_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_get_errno NULL", "22 e-1 h0 \"\"", "22 e-1 h1 \"\"", 1 },
    { "_get_doserrno NULL", "22 e-1 h0 \"\"", "22 e-1 h1 \"\"", 1 },
    { "_get_fmode NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_set_fmode bad", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_umask_s bad", "22 e22 h0 \"\" 2:$$$$", "22 e22 h1 \"\" 2:$$$$", 1 },
    { "_umask_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_umask bad", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_controlfp_s NULL", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_controlfp_s badmask", "22 e22 h0 \"\" 2:<1f>$<8>$", "22 e22 h1 \"\" 2:<1f>$<8>$", 1 },
    { "_ftime64_s NULL", "22 e22 h0 \"\"", "22 e22 h1 \"\"", 1 },
    { "_ftime64 NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_gmtime64_s NULLt", "22 e22 h0 \"<ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff>..36\"", "22 e22 h1 \"<ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff>..36\"", 1 },
    { "_gmtime64_s neg", "0 e-1 h0 \";$$$;$$$<17>$$$<1f>$..36\"", "0 e-1 h0 \";$$$;$$$<17>$$$<1f>$..36\"", 0 },
    { "_localtime64_s neg", "22 e22 h0 \"<ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff>..36\"", "22 e22 h0 \"<ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff><ff>..36\"", 0 },
    { "_localtime64 neg", "0 e22 h0 \"\"", "0 e22 h0 \"\"", 0 },
    { "_gmtime64 neg", "1 e-1 h0 \"\"", "1 e-1 h0 \"\"", 0 },
    { "_mktime64 NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "strncpy n", "1000 e-1 h0 \"ab$$\"", "1000 e-1 h0 \"ab$$\"", 0 },
    { "_strdup NULL", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_wcsdup NULL", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "_stricmp NULL", "9999999 e22 h0 \"\"", "9999999 e22 h1 \"\"", 1 },
    { "_wcsicmp NULL", "9999999 e22 h0 \"\"", "9999999 e22 h1 \"\"", 1 },
    { "_strnicmp NULL", "9999999 e22 h0 \"\"", "9999999 e22 h1 \"\"", 1 },
    { "_strnicmp NULL0", "9999999 e22 h0 \"\"", "9999999 e22 h1 \"\"", 1 },
    { "_strnicmp big", "9999999 e22 h0 \"\"", "9999999 e22 h1 \"\"", 1 },
    { "_stricoll NULL", "9999999 e22 h0 \"\"", "9999999 e22 h1 \"\"", 1 },
    { "strcoll NULL", "9999999 e22 h0 \"\"", "9999999 e22 h1 \"\"", 1 },
    { "strxfrm short", "3 e-1 h0 \"ab\"", "3 e-1 h0 \"ab\"", 0 },
    { "strxfrm NULL0", "3 e-1 h0 \"\"", "3 e-1 h0 \"\"", 0 },
    { "wcsxfrm short", "3 e-1 h0 \"ab\"", "3 e-1 h0 \"ab\"", 0 },
    { "strtol base1", "0 e22 h0 \"\" 2:*", "0 e22 h1 \"\" 2:*", 1 },
    { "strtol range", "9999999 e34 h0 \"\"", "9999999 e34 h0 \"\"", 0 },
    { "wcstol base1", "0 e22 h0 \"\" 2:*", "0 e22 h1 \"\" 2:*", 1 },
    { "wcstol range", "9999999 e34 h0 \"\"", "9999999 e34 h0 \"\"", 0 },
    { "strtoul neg", "-1 e0 h0 \"\"", "-1 e-1 h0 \"\"", 0 },
    { "strtol NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "atoi range", "9999999 e0 h0 \"\"", "9999999 e34 h0 \"\"", 0 },
    { "_wtoi range", "9999999 e0 h0 \"\"", "9999999 e34 h0 \"\"", 0 },
    { "atoi NULL", "0 e-1 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_wtoi NULL", "0 e-1 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "strftime short", "0 e34 h0 \"$\"", "0 e34 h0 \"$\"", 0 },
    { "strftime NULLf", "0 e22 h0 \"$\"", "0 e22 h1 \"$\"", 1 },
    { "strftime bad", "0 e22 h0 \"$\"", "0 e22 h1 \"$\"", 1 },
    { "strftime size0", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "strftime badmon", "0 e22 h0 \"$\"", "0 e22 h2 \"$\"", 1 },
    { "wcsftime short", "0 e34 h0 \"$\"", "0 e34 h0 \"$\"", 0 },
    { "wcsftime bad", "0 e22 h0 \"$\"", "0 e22 h1 \"$\"", 1 },
    { "setlocale badcat", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "setlocale bad", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "signal bad", "-1 e-1 h0 \"\"", "-1 e22 h0 \"\"", 0 },
    { "_close bad", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_close 99", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_read bad", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_write badNULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_lseek bad", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_isatty bad", "0 e9 h0 \"\"", "0 e9 h1 \"\"", 1 },
    { "_get_osfhandle bad", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_get_osfhandle 99", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_dup bad", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_dup2 bad", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_setmode bad", "-1 e9 h0 \"\"", "-1 e9 h1 \"\"", 1 },
    { "_setmode badm", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_fileno NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "fclose NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "fread NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "fread NULLbuffer", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },      /* run22 p41_sweep341 handler.*.fread_NULL_buffer, none.*.fread_NULL_buffer */
    { "fread 0", "0 e-1 h0 \"\"", "0 e-1 h0 \"\"", 0 },
    { "fwrite NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "fgets NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "fseek NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "ftell NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "rewind NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "setvbuf NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "feof NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "ferror NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "fputs NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "malloc huge", "0 e12 h0 \"\"", "0 e12 h0 \"\"", 0 },
    { "calloc ovf", "0 e12 h0 \"\"", "0 e12 h0 \"\"", 0 },
    { "_msize NULL", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
    { "_aligned_malloc badal", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_recalloc ovf", "-", "0 e12 h0 \"\"", 0 },
    { "_expand NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_tempnam x", "1 e-1 h0 \"\"", "1 e-1 h0 \"\"", 0 },
    { "qsort NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "bsearch NULL", "0 e22 h0 \"\"", "0 e22 h1 \"\"", 1 },
    { "_searchenv_s none", "2 e2 h0 \"$\"", "2 e2 h0 \"$\"", 0 },
    { "_searchenv_s NULL", "22 e22 h0 \"$\"", "22 e22 h1 \"$\"", 1 },
    { "_searchenv_s short", "34 e34 h0 \"$\"", "34 e34 h0 \"$\"", 0 },
    { "_get_tzname short", "-", "34 e-1 h0 \"$\" 2:<4>$$$*", 0 },
    { "_get_tzname idx", "-", "22 e22 h1 \"$\"", 1 },
    { "_set_error_mode bad", "-1 e22 h0 \"\"", "-1 e22 h1 \"\"", 1 },
};
static int dll;                                             /* the one a row asks */
static int total;                                           /* goes-on: handler calls and faults of all rows */
static int answered[sizeof table / sizeof *table];
static BYTE b[2][256], b2[2][256];
/* the text units up to the untouched 5A..: '$' is 0, '~' an untouched one between */
static void dump(char *o, const BYTE *p, int size)
{
    unsigned fill = size == 1 ? 0x5A : 0x5A5A;
    int hi = -1, k = 0;
    unsigned v[256];
    for (int i = 0; i < 256 / size; i++) { v[i] = size == 1 ? p[i] : ((const WORD *)p)[i]; if (v[i] != fill) hi = i; }
    for (int i = 0; i <= hi && i < 14; i++) {
        if (v[i] == fill) o[k++] = '~';
        else if (!v[i]) o[k++] = '$';
        else if (v[i] >= 32 && v[i] < 127) o[k++] = (char)v[i];
        else k += sprintf(o + k, "<%x>", v[i]);
    }
    o[k] = 0;
    if (hi >= 14) sprintf(o + k, "..%d", hi + 1);
}
static int same(const char *want, const char *got)
{
    size_t n = strlen(want);
    return n && want[n - 1] == '*' ? !strncmp(want, got, n - 1) : !strcmp(want, got);
}
static void judge(const char *fn, const char *cs, int m, intptr_t r, int size)
{
    char d[200], d2[200], s[500], row[80];
    int e = *err[m]();
    if (last == 1 && xc) calls += 1000;                      /* goes-on counts a fault as well */
    if (last == 1) total += calls;
    if (only || last == 1) return;                          /* a child: whether it ends is all */
    dump(d, b[m], size); dump(d2, b2[m], size);
    if (xc) sprintf(s, "EXC %08lx h%d \"%s\"", xc, calls, d);
    else {
        long long R = r;
        if ((BYTE *)r >= b[m] && (BYTE *)r < b[m] + 256) R = 1000 + ((BYTE *)r - b[m]);
        else if (R > 0x100000 || R < -0x100000) R = (int)r;
        if (R > 0x1000000) R = 9999999;
        sprintf(s, "%lld e%d h%d \"%s\"%s%s", R, e == 77 ? -1 : e, calls, d, d2[0] ? " 2:" : "", d2);
    }
    sprintf(row, "%s %s", fn, cs);
    for (size_t i = 0; i < sizeof table / sizeof *table; i++) {
        if (strcmp(table[i].row, row)) continue;
        const char *want = m ? table[i].u : table[i].m;
        answered[i] |= 1 << m;
        if (!strcmp(want, "-")) return;                     /* Windows' DLL has no such export: the program can ask Titania's */
        checks++;
        if (!same(want, s)) { failures++; printf("FAIL %s %s: %s, Windows %s\n", m ? "ucrtbase" : "msvcrt", row, s, want); }
    }
}
static int wanted(const char *fn, const char *cs)
{
    size_t n = strlen(fn);
    return !only || (!strncmp(only, fn, n) && only[n] == ' ' && !strcmp(only + n + 1, cs));
}
static void run(const char *fn, const char *cs, int size, intptr_t (*call)(F, void *, void *))
{
    if (!wanted(fn, cs)) return;
    for (int m = first; m < last; m++) {
        F f = (F)(void *)GetProcAddress(M[m], fn);
        volatile intptr_t r = 0;
        if (!f) continue;
        dll = m;
        memset(b[m], 0x5A, 256); memset(b2[m], 0x5A, 256); *err[m]() = 77; calls = 0; xc = 0;
        if (!__builtin_setjmp(jb)) { armed = 1; r = call(f, b[m], b2[m]); }
        armed = 0;
        judge(fn, cs, m, r, size);
    }
}
/* f: the function; d, e: the two buffers */
#define R(T, fn, cs, ...) do { intptr_t call(F f, void *d_, void *e_) { T *d = d_, *e = e_; (void)d; (void)e; return (intptr_t)(__VA_ARGS__); } run(fn, cs, (int)sizeof(T), call); } while (0)
#define N ((void *)0)
#define TR ((size_t)-1)
#define STR(T,pre,suf,X) \
 R(T,pre "cpy" suf,"fit",f(d,4,X("abc")));R(T,pre "cpy" suf,"short",f(d,3,X("abc")));R(T,pre "cpy" suf,"size0",f(d,0,X("abc")));R(T,pre "cpy" suf,"dNULL",f(0,3,X("abc")));R(T,pre "cpy" suf,"sNULL",f(d,3,0));R(T,pre "cpy" suf,"big",f(d,20,X("abc")));\
 R(T,pre "cat" suf,"unterm",f(d,3,X("abc")));R(T,pre "cat" suf,"fit",(d[0]='x',d[1]=0,f(d,5,X("abc"))));R(T,pre "cat" suf,"short",(d[0]='x',d[1]=0,f(d,4,X("abc"))));R(T,pre "cat" suf,"sNULL",(d[0]='x',d[1]=0,f(d,4,0)));R(T,pre "cat" suf,"size0",f(d,0,X("abc")));
#define NSTR(T,ncpy,ncat,X) \
 R(T,ncpy,"fit",f(d,4,X("abcdef"),3));R(T,ncpy,"short",f(d,3,X("abcdef"),3));R(T,ncpy,"trunc",f(d,3,X("abcdef"),TR));R(T,ncpy,"truncfit",f(d,7,X("abcdef"),TR));R(T,ncpy,"n0",f(d,3,X("abc"),0));R(T,ncpy,"0,0,0,0",f(0,0,0,0));R(T,ncpy,"dNULL",f(0,3,X("a"),1));R(T,ncpy,"size0",f(d,0,X("a"),1));R(T,ncpy,"sNULL",f(d,3,0,1));R(T,ncpy,"sNULLn0",f(d,3,0,0));R(T,ncpy,"nbig",f(d,5,X("abc"),9));R(T,ncpy,"trunc1",f(d,1,X("abc"),TR));\
 R(T,ncat,"fit",(d[0]='x',d[1]=0,f(d,5,X("abcdef"),3)));R(T,ncat,"short",(d[0]='x',d[1]=0,f(d,4,X("abcdef"),3)));R(T,ncat,"trunc",(d[0]='x',d[1]=0,f(d,4,X("abcdef"),TR)));R(T,ncat,"truncfull",(d[0]='x',d[1]='y',d[2]=0,f(d,3,X("abc"),TR)));R(T,ncat,"unterm",f(d,4,X("abc"),3));R(T,ncat,"n0",(d[0]='x',d[1]=0,f(d,4,X("abc"),0)));R(T,ncat,"untermn0",f(d,4,X("abc"),0));R(T,ncat,"sNULLn0",(d[0]='x',d[1]=0,f(d,4,0,0)));R(T,ncat,"sNULL",(d[0]='x',d[1]=0,f(d,4,0,1)));R(T,ncat,"0,0,0,0",f(0,0,0,0));
#define A(x) x
#define U(x) L##x
#define SETS(T,fn,X) R(T,fn,"ok",(d[0]='a',d[1]='B',d[2]=0,f(d,3)));R(T,fn,"unterm",(d[0]='a',d[1]='B',f(d,2)));R(T,fn,"size0",(d[0]='a',f(d,0)));R(T,fn,"NULL",f(0,3));R(T,fn,"NULL0",f(0,0));
#define ITO(T,fn,V) R(T,fn,"ok",f(V,d,9,10));R(T,fn,"short",f(V,d,3,10));R(T,fn,"exact",f(V,d,4,10));R(T,fn,"size0",f(V,d,0,10));R(T,fn,"NULL",f(V,0,9,10));R(T,fn,"radix1",f(V,d,9,1));R(T,fn,"radix37",f(V,d,9,37));R(T,fn,"neg",f(-V,d,9,10));R(T,fn,"negshort",f(-V,d,4,10));R(T,fn,"neg16",f(-V,d,30,16));R(T,fn,"size1",f(V,d,1,10));
static void rows(void)
{
STR(char,"str","_s",A) STR(WCHAR,"wcs","_s",U) STR(char,"_mbs","_s",A)
NSTR(char,"strncpy_s","strncat_s",A) NSTR(WCHAR,"wcsncpy_s","wcsncat_s",U) NSTR(char,"_mbsncpy_s","_mbsncat_s",A) NSTR(char,"_mbsnbcpy_s","_mbsnbcat_s",A)
SETS(char,"_strlwr_s",A) SETS(char,"_strupr_s",A) SETS(WCHAR,"_wcslwr_s",U) SETS(WCHAR,"_wcsupr_s",U) SETS(char,"_mbslwr_s",A) SETS(char,"_mbsupr_s",A)
#define S3(T,fn) R(T,fn,"ok",(d[0]='a',d[1]='B',d[2]=0,f(d,3,'q')));R(T,fn,"unterm",(d[0]='a',d[1]='B',f(d,2,'q')));R(T,fn,"size0",(d[0]='a',f(d,0,'q')));R(T,fn,"NULL",f(0,3,'q'));R(T,fn,"zero",(d[0]='a',d[1]='B',d[2]=0,f(d,3,0)));
S3(char,"_strset_s") S3(WCHAR,"_wcsset_s") S3(char,"_mbsset_s")
#define S4(T,fn) R(T,fn,"ok",(d[0]='a',d[1]='B',d[2]=0,f(d,3,'q',1)));R(T,fn,"more",(d[0]='a',d[1]='B',d[2]=0,f(d,3,'q',9)));R(T,fn,"unterm",(d[0]='a',d[1]='B',f(d,2,'q',2)));R(T,fn,"untermn1",(d[0]='a',d[1]='B',f(d,2,'q',1)));R(T,fn,"0",f(0,0,'q',0));R(T,fn,"NULL",f(0,3,'q',1));R(T,fn,"n0",(d[0]='a',d[1]=0,f(d,3,'q',0)));
S4(char,"_strnset_s") S4(WCHAR,"_wcsnset_s") S4(char,"_mbsnset_s") S4(char,"_mbsnbset_s")
ITO(char,"_itoa_s",123) ITO(WCHAR,"_itow_s",123) ITO(char,"_ltoa_s",123) ITO(WCHAR,"_ltow_s",123) ITO(char,"_ultoa_s",123) ITO(WCHAR,"_ultow_s",123) ITO(char,"_i64toa_s",123LL) ITO(WCHAR,"_i64tow_s",123LL) ITO(char,"_ui64toa_s",123LL) ITO(WCHAR,"_ui64tow_s",123LL)
#define MEM(T,fn,X) R(T,fn,"ok",f(d,4,X("abcd"),3));R(T,fn,"short",f(d,2,X("abcd"),3));R(T,fn,"sNULL",f(d,2,0,2));R(T,fn,"dNULL",f(0,2,X("abcd"),2));R(T,fn,"n0",f(0,0,0,0));R(T,fn,"sNULLshort",f(d,2,0,3));R(T,fn,"size0",f(d,0,X("a"),1));
MEM(char,"memcpy_s",A) MEM(char,"memmove_s",A) MEM(WCHAR,"wmemcpy_s",U) MEM(WCHAR,"wmemmove_s",U)
#define MK(T,fn,X) R(T,fn,"ok",f(d,(size_t)12,X("c"),X("d"),X("f"),X("e")));R(T,fn,"exact",f(d,(size_t)9,X("c"),X("d"),X("f"),X("e")));R(T,fn,"short",f(d,(size_t)8,X("c"),X("d"),X("f"),X("e")));R(T,fn,"allNULL",f(d,(size_t)8,N,N,N,N));R(T,fn,"size0",f(d,N,X("c"),N,N,N));R(T,fn,"dNULL",f(N,(size_t)8,X("c"),N,N,N));R(T,fn,"dotext",f(d,(size_t)20,X("c:"),X("\\d\\"),X("f"),X(".e")));
MK(char,"_makepath_s",A) MK(WCHAR,"_wmakepath_s",U)
#define SP(T,fn,X) R(T,fn,"dir",f(X("c:\\dir\\file.ext"),N,N,d,(size_t)9,N,N,N,N));R(T,fn,"dirshort",f(X("c:\\dir\\file.ext"),N,N,d,(size_t)5,N,N,N,N));R(T,fn,"drvshort",f(X("c:\\dir\\file.ext"),d,(size_t)2,N,N,N,N,N,N));R(T,fn,"name",f(X("c:\\dir\\file.ext"),N,N,N,N,d,(size_t)5,e,(size_t)5));R(T,fn,"extshort",f(X("c:\\dir\\file.ext"),N,N,N,N,d,(size_t)5,e,(size_t)4));R(T,fn,"NULL",f(N,d,(size_t)9,N,N,N,N,N,N));R(T,fn,"NULL!0",f(X("c:\\a"),N,(size_t)3,N,N,N,N,N,N));R(T,fn,"ptr,0",f(X("c:\\a"),d,N,N,N,N,N,N,N));R(T,fn,"nodrv",f(X("a\\b"),d,(size_t)3,e,(size_t)3,N,N,N,N));
SP(char,"_splitpath_s",A) SP(WCHAR,"_wsplitpath_s",U)
#define TM(T,fn) R(T,fn,"ok",(({static __int64 t=86400;f(d,26,&t);})));R(T,fn,"short",(({static __int64 t=86400;f(d,25,&t);})));R(T,fn,"neg",(({static __int64 t=-1;f(d,26,&t);})));R(T,fn,"NULLt",f(d,26,0));R(T,fn,"NULLd",(({static __int64 t=1;f(0,26,&t);})));R(T,fn,"size0",(({static __int64 t=1;f(d,0,&t);})));
TM(char,"_ctime64_s") TM(WCHAR,"_wctime64_s")
static int tmv[9]={1,2,3,4,5,124,2,3,0},tmb[9]={1,2,3,40,5,124,2,3,0};
#define AT(T,fn) R(T,fn,"ok",f(d,26,tmv));R(T,fn,"short",f(d,25,tmv));R(T,fn,"bad",f(d,26,tmb));R(T,fn,"NULLt",f(d,26,0));R(T,fn,"NULLd",f(0,26,tmv));
AT(char,"asctime_s") AT(WCHAR,"_wasctime_s")
#define SD(T,fn) R(T,fn,"short",f(d,8));R(T,fn,"size0",f(d,0));R(T,fn,"NULL",f(0,9));
SD(char,"_strdate_s") SD(WCHAR,"_wstrdate_s") SD(char,"_strtime_s") SD(WCHAR,"_wstrtime_s")
#define SE(T,fn) R(T,fn,"ok",f(d,40,2));R(T,fn,"short",f(d,5,2));R(T,fn,"neg",f(d,40,-1));R(T,fn,"big",f(d,40,9999));R(T,fn,"size0",f(d,0,2));R(T,fn,"NULL",f(0,40,2));
SE(char,"strerror_s") SE(WCHAR,"_wcserror_s")
#define SE2(T,fn,X) R(T,fn,"ok",f(d,60,X("m")));R(T,fn,"null",f(d,60,0));R(T,fn,"short",f(d,8,X("m")));R(T,fn,"size0",f(d,0,0));R(T,fn,"NULL",f(0,40,0));
SE2(char,"_strerror_s",A) SE2(WCHAR,"__wcserror_s",U)
SetEnvironmentVariableA("TTV","value"); 
#define GE(T,fn,X) R(T,fn,"path",(f((size_t*)e,d,(size_t)200,X("SystemRoot"))));R(T,fn,"short",(f((size_t*)e,d,(size_t)4,X("SystemRoot"))));R(T,fn,"none",(f((size_t*)e,d,(size_t)200,X("TTNONE"))));R(T,fn,"NULLlen",(f(N,d,(size_t)200,X("SystemRoot"))));R(T,fn,"NULLname",(f((size_t*)e,d,(size_t)200,N)));R(T,fn,"0,0",(f((size_t*)e,N,N,X("SystemRoot"))));R(T,fn,"NULL,5",(f((size_t*)e,N,(size_t)5,X("SystemRoot"))));
GE(char,"getenv_s",A) GE(WCHAR,"_wgetenv_s",U)
#define PE(T,fn,X) R(T,fn,"ok",f(X("TTQ"),X("v")));R(T,fn,"NULLv",f(X("TTQ"),0));R(T,fn,"NULLn",f(0,X("v")));R(T,fn,"eq",f(X("a=b"),X("v")));R(T,fn,"emptyn",f(X(""),X("v")));R(T,fn,"emptyv",f(X("TTQ"),X("")));
PE(char,"_putenv_s",A) PE(WCHAR,"_wputenv_s",U)
#define PU(T,fn,X) R(T,fn,"noeq",f(X("TTQ")));R(T,fn,"NULL",f(0));R(T,fn,"=x",f(X("=x")));R(T,fn,"empty",f(X("")));R(T,fn,"rm",f(X("NOPE=")));
PU(char,"_putenv",A) PU(WCHAR,"_wputenv",U)
R(char,"mbstowcs_s","fit",f((size_t*)e,d,(size_t)4,"abc",TR));R(char,"mbstowcs_s","short",f((size_t*)e,d,(size_t)3,"abc",(size_t)3));R(char,"mbstowcs_s","trunc",f((size_t*)e,d,(size_t)3,"abc",TR));R(char,"mbstowcs_s","n1",f((size_t*)e,d,(size_t)3,"abc",(size_t)1));R(char,"mbstowcs_s","len",f((size_t*)e,(size_t)0,(size_t)0,"abc",(size_t)0));R(char,"mbstowcs_s","NULL,3",f((size_t*)e,(size_t)0,(size_t)3,"abc",(size_t)3));R(char,"mbstowcs_s","sNULL",f((size_t*)e,d,(size_t)3,(size_t)0,(size_t)3));
R(char,"wcstombs_s","fit",f((size_t*)e,d,(size_t)4,L"abc",TR));R(char,"wcstombs_s","short",f((size_t*)e,d,(size_t)3,L"abc",(size_t)3));R(char,"wcstombs_s","trunc",f((size_t*)e,d,(size_t)3,L"abc",TR));R(char,"wcstombs_s","n1",f((size_t*)e,d,(size_t)3,L"abc",(size_t)1));R(char,"wcstombs_s","len",f((size_t*)e,(size_t)0,(size_t)0,L"abc",(size_t)0));R(char,"wcstombs_s","bad",f((size_t*)e,d,(size_t)9,L"a\x4e2d",TR));R(char,"wcstombs_s","badlen",f((size_t*)e,(size_t)0,(size_t)0,L"a\x4e2d",(size_t)0));R(char,"wcstombs_s","sNULL",f((size_t*)e,d,(size_t)3,(size_t)0,(size_t)3));
R(char,"wcstombs","bad",f(d,L"a\x4e2d",9));R(char,"wcstombs","NULLs",f(d,0,9));R(char,"mbstowcs","NULLs",f(d,0,9));R(char,"wctomb_s","ok",f((int*)e,d,5,'a'));R(char,"wctomb_s","bad",f((int*)e,d,5,0x4e2d));R(char,"wctomb_s","size0",f((int*)e,d,0,'a'));R(char,"wctomb_s","NULL0",f((int*)e,0,0,'a'));R(char,"wctomb_s","NULL5",f((int*)e,0,5,'a'));
#define TK(T,fn,X) R(T,fn,"ok",({d[0]='a',d[1]=',',d[2]='b',d[3]=0;f(d,X(","),(T**)e)-(intptr_t)d;}));R(T,fn,"ctxNULL",f(d,X(","),0));R(T,fn,"delNULL",f(d,0,(T**)e));R(T,fn,"sNULLctx0",({*(T**)e=0;f(0,X(","),(T**)e);}));
TK(char,"strtok_s",A) TK(WCHAR,"wcstok_s",U)
R(char,"_mktemp_s","ok",(strcpy(d,"aXXXXXX"),f(d,8)));R(char,"_mktemp_s","short",(strcpy(d,"aXXXXXX"),f(d,7)));R(char,"_mktemp_s","noX",(strcpy(d,"abcdefg"),f(d,8)));R(char,"_mktemp_s","NULL",f(0,8));R(WCHAR,"_wmktemp_s","short",(wcscpy(d,L"aXXXXXX"),f(d,7)));R(WCHAR,"_wmktemp_s","noX",(wcscpy(d,L"abcdefg"),f(d,8)));R(char,"_mktemp","noX",(strcpy(d,"abcdefg"),f(d)));R(char,"_mktemp","shortX",(strcpy(d,"aXXX"),f(d)));
#define FO(T,fn,X) R(T,fn,"none",f((void**)e,X("C:\\nono\\x"),X("r")));R(T,fn,"badmode",f((void**)e,X("C:\\x"),X("z")));R(T,fn,"NULLm",f((void**)e,X("C:\\x"),0));R(T,fn,"NULLf",f((void**)e,0,X("r")));R(T,fn,"empty",f((void**)e,X(""),X("r")));R(T,fn,"emptym",f((void**)e,X("C:\\x"),X("")));R(T,fn,"NULLp",f(0,X("C:\\x"),X("r")));
FO(char,"fopen_s",A) FO(WCHAR,"_wfopen_s",U)
#define FP(T,fn,X) R(T,fn,"none",f(X("C:\\nono\\x"),X("r")));R(T,fn,"badmode",f(X("C:\\x"),X("z")));R(T,fn,"NULLm",f(X("C:\\x"),0));R(T,fn,"NULLf",f(0,X("r")));R(T,fn,"empty",f(X(""),X("r")));R(T,fn,"badmode2",f(X("C:\\x"),X("rz")));
FP(char,"fopen",A) FP(WCHAR,"_wfopen",U)
#define AC(T,s,X) R(T,s "access","m6",f(X("C:\\nono\\x"),6));R(T,s "access","m9",f(X("C:\\"),9));R(T,s "access","NULL",f(0,0));R(T,s "access_s","none",f(X("C:\\nono\\x"),6));R(T,s "access_s","m9",f(X("C:\\"),9));R(T,s "access_s","NULL",f(0,0));R(T,s "open","NULL",f(0,0));R(T,s "chmod","none",f(X("C:\\nono"),0x80));R(T,s "chmod","NULL",f(0,0x80));R(T,s "mkdir","NULL",f(0));R(T,s "mkdir","none",f(X("C:\\nono\\x")));R(T,s "rmdir","none",f(X("C:\\nono\\x")));R(T,s "rmdir","NULL",f(0));R(T,s "chdir","none",f(X("C:\\nono\\x")));R(T,s "chdir","NULL",f(0));R(T,s "unlink","none",f(X("C:\\nono\\x")));R(T,s "unlink","NULL",f(0));R(T,s "getcwd","1",f(d,1));R(T,s "getcwd","0",f(d,0));R(T,s "getcwd","3",f(d,3));R(T,s "fullpath","short",f(d,X("C:\\abc"),3));R(T,s "fullpath","0",f(d,X("C:\\abc"),0));R(T,s "fullpath","ok",f(d,X("C:\\abc"),30));R(T,s "getdcwd","99",f(99,d,30));R(T,s "creat","none",f(X("C:\\nono\\x"),0x80));R(T,s "findfirst64","NULL",f(0,d));R(T,s "findfirst64","none",f(X("C:\\nono\\x"),d));R(T,s "stat64","NULL",f(0,d));R(T,s "stat64","none",f(X("C:\\nono\\x"),d));R(T,s "stat64","star",f(X("C:\\*"),d));
AC(char,"_",A) AC(WCHAR,"_w",U) R(char,"remove","none",f("C:\\nono\\x"));R(WCHAR,"_wremove","none",f(L"C:\\nono\\x"));R(char,"rename","none",f("C:\\nono\\x","C:\\y"));R(WCHAR,"_wrename","none",f(L"C:\\nono\\x",L"C:\\y"));R(char,"rename","NULL",f(0,"C:\\y"));R(WCHAR,"_wrename","NULL",f(0,L"C:\\y"));
R(char,"_gcvt_s","NULL",f(0,9,1.5,3));R(char,"_ecvt_s","NULL",f(0,9,1.5,3,e,e));R(char,"_ecvt_s","short",f(d,3,1.5,3,(int*)e,(int*)e+1));R(char,"_fcvt_s","short",f(d,3,1.5,3,(int*)e,(int*)e+1));R(char,"_ecvt_s","neg",f(d,30,1.5,-1,(int*)e,(int*)e+1));
R(char,"rand_s","NULL",f(0));R(char,"_get_errno","NULL",f(0));R(char,"_get_doserrno","NULL",f(0));R(char,"_get_fmode","NULL",f(0));R(char,"_set_fmode","bad",f(5));R(char,"_umask_s","bad",f(0x7777,(int*)e));R(char,"_umask_s","NULL",f(0x80,0));R(char,"_umask","bad",f(0x7777));R(char,"_controlfp_s","NULL",f(0,0,0));R(char,"_controlfp_s","badmask",f((unsigned*)e,0xffffffff,0xffffffff));R(char,"_ftime64_s","NULL",f(0));R(char,"_ftime64","NULL",(f(0),0));R(char,"_gmtime64_s","NULLt",f(d,0));R(char,"_gmtime64_s","neg",({static __int64 t=-1;f(d,&t);}));R(char,"_localtime64_s","neg",({static __int64 t=-1;f(d,&t);}));R(char,"_localtime64","neg",({static __int64 t=-1;f(&t)?1:0;}));R(char,"_gmtime64","neg",({static __int64 t=-1;f(&t)?1:0;}));R(char,"_mktime64","NULL",f(0));
R(char,"strncpy","n",f(d,"ab",4));R(char,"_strdup","NULL",f(0));R(WCHAR,"_wcsdup","NULL",f(0));R(char,"_stricmp","NULL",f(0,"a"));R(WCHAR,"_wcsicmp","NULL",f(0,L"a"));R(char,"_strnicmp","NULL",f(0,"a",1));R(char,"_strnicmp","NULL0",f(0,"a",0));R(char,"_strnicmp","big",f("a","a",TR));R(char,"_stricoll","NULL",f(0,"a"));R(char,"strcoll","NULL",f(0,"a"));R(char,"strxfrm","short",f(d,"abc",2));R(char,"strxfrm","NULL0",f(0,"abc",0));R(WCHAR,"wcsxfrm","short",f(d,L"abc",2));R(char,"strtol","base1",f("12",(char**)e,1));R(char,"strtol","range",f("99999999999",0,10));R(WCHAR,"wcstol","base1",f(L"12",(WCHAR**)e,1));R(WCHAR,"wcstol","range",f(L"99999999999",0,10));R(char,"strtoul","neg",f("-1",0,10));R(char,"strtol","NULL",f(0,0,10));R(char,"atoi","range",f("99999999999"));R(WCHAR,"_wtoi","range",f(L"99999999999"));R(char,"atoi","NULL",f(0));R(WCHAR,"_wtoi","NULL",f(0));R(char,"strftime","short",f(d,2,"%Y",tmv));R(char,"strftime","NULLf",f(d,9,0,tmv));R(char,"strftime","bad",f(d,9,"%Q",tmv));R(char,"strftime","size0",f(d,0,"%Y",tmv));R(char,"strftime","badmon",({static int q[9]={1,2,3,4,55,124,2,3,0};f(d,20,"%B",q);}));R(WCHAR,"wcsftime","short",f(d,2,L"%Y",tmv));R(WCHAR,"wcsftime","bad",f(d,9,L"%Q",tmv));R(char,"setlocale","badcat",f(99,"C"));R(char,"setlocale","bad",f(0,"xx_YY.1"));R(char,"signal","bad",f(99,0));R(char,"_close","bad",f(-1));R(char,"_close","99",f(99));R(char,"_read","bad",f(-1,d,1));R(char,"_write","badNULL",f(1,0,1));R(char,"_lseek","bad",f(-1,0,0));R(char,"_isatty","bad",f(-1));R(char,"_get_osfhandle","bad",f(-1));R(char,"_get_osfhandle","99",f(99));R(char,"_dup","bad",f(-1));R(char,"_dup2","bad",f(-1,5));R(char,"_setmode","bad",f(-1,0x4000));R(char,"_setmode","badm",f(1,7));R(char,"_fileno","NULL",f(0));R(char,"fclose","NULL",f(0));R(char,"fread","NULL",f(d,1,1,0));R(char,"fread","NULLbuffer",f(N,(size_t)1,(size_t)1,((void *(__cdecl *)(const char *, const char *))(void *)GetProcAddress(M[dll], "fopen"))("NUL","r")));R(char,"fread","0",f(d,0,1,0));R(char,"fwrite","NULL",f(d,1,1,0));R(char,"fgets","NULL",f(d,3,0));R(char,"fseek","NULL",f(0,0,0));R(char,"ftell","NULL",f(0));R(char,"rewind","NULL",(f(0),0));R(char,"setvbuf","NULL",f(0,0,0,0));R(char,"feof","NULL",f(0));R(char,"ferror","NULL",f(0));R(char,"fputs","NULL",f("a",0));R(char,"malloc","huge",f(TR));R(char,"calloc","ovf",f(TR,2));R(char,"_msize","NULL",f(0));R(char,"_aligned_malloc","badal",f(8,3));R(char,"_recalloc","ovf",f(0,TR,2));R(char,"_expand","NULL",f(0,3));R(char,"_tempnam","x",f("C:\\","p")?1:0);R(char,"qsort","NULL",(f(0,1,1,0),0));R(char,"bsearch","NULL",f("a",0,1,1,0));R(char,"_searchenv_s","none",f("nono","PATH",d,99));R(char,"_searchenv_s","NULL",f(0,"PATH",d,99));R(char,"_searchenv_s","short",f("kernel32.dll","PATH",d,5));R(char,"_get_tzname","short",f((size_t*)e,d,1,0));R(char,"_get_tzname","idx",f((size_t*)e,d,9,2));R(char,"_set_error_mode","bad",f(9));
}
#define CHECK(c, ...) do { checks++; if (!(c)) { failures++; printf("FAIL line %d: %s: ", __LINE__, #c); printf(__VA_ARGS__); printf("\n"); } } while (0)
static DWORD child(const char *arg, const char *row)
{
    char exe[MAX_PATH], cmd[2 * MAX_PATH];
    STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
    GetModuleFileNameA(NULL, exe, sizeof exe);
    snprintf(cmd, sizeof cmd, "\"%s\" %s \"%s\"", exe, arg, row);
    if (!CreateProcessA(exe, cmd, NULL, NULL, FALSE, 0, NULL, NULL, &si, &pi)) return GetLastError();
    if (WaitForSingleObject(pi.hProcess, 20000)) TerminateProcess(pi.hProcess, 0xDEAD);
    GetExitCodeProcess(pi.hProcess, &code);
    CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
    return code;
}
/* sweep341 (run22/p41_sweep341), sweep327 (run21), the export tables of run1 and run13 */
static void small(void)
{
    static const struct { const char *fmt; int msvcrt; } formats[] = { { "%h[a-z]", 1 }, { "%5h[a-z]", 1 }, { "%*h[a-z]", 0 } };
    for (int m = 0; m < 2; m++) {
        F f = (F)(void *)GetProcAddress(M[m], "_atoflt"); float v = -1; *err[m]() = 77;
        int r = (int)f(&v, "1e-40");
        CHECK(r == (m ? 0 : 4) && *err[m]() == 77, "%d %d", m, r);
        f = (F)(void *)GetProcAddress(M[m], "_expand");
        void *p = (void *)((F)(void *)GetProcAddress(M[m], "malloc"))((size_t)32); *err[m]() = 77; calls = 0;
        CHECK(f(p, (size_t)8) == (intptr_t)p && *err[m]() == 77 && !calls, "%d", m);
        CHECK(((F)(void *)GetProcAddress(M[m], "_msize"))(p) >= 8 && !calls, "%d", m);
        ((F)(void *)GetProcAddress(M[m], "free"))(p);
        /* a time that has no time_t: the entry is found, errno says EINVAL */
        static const int years[] = { 1890, 1969, 3005, 2020 };
        for (size_t i = 0; i < 4; i++) {
            char path[MAX_PATH]; SYSTEMTIME st = { .wYear = (WORD)years[i], .wMonth = 5, .wDay = 6 }; FILETIME ft; __int64 data[64] = { 0 };
            GetTempPathA(sizeof path, path); strcat(path, "crtforb.tmp");
            HANDLE h = CreateFileA(path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL);
            CHECK(SystemTimeToFileTime(&st, &ft) && SetFileTime(h, NULL, NULL, &ft), "%lu", GetLastError());
            CloseHandle(h); *err[m]() = 77; calls = 0;
            intptr_t k = ((F)(void *)GetProcAddress(M[m], "_findfirst64"))(path, data);
            CHECK(k != -1 && !calls && *err[m]() == (i < 3 ? 22 : 77) && (i < 3 ? data[3] == -1 : data[3] > 0), "%d %d: errno %d, %lld", m, years[i], *err[m](), data[3]);
            ((F)(void *)GetProcAddress(M[m], "_findclose"))(k); DeleteFileA(path);
        }
    }
    CHECK(GetProcAddress(M[0], "_fmode") && !GetProcAddress(M[1], "_fmode"), "_fmode");
    /* %h[: msvcrt.dll reads it, ucrtbase.dll has no such format */
    F scan = (F)(void *)GetProcAddress(M[1], "__stdio_common_vsscanf"), old = (F)(void *)GetProcAddress(M[0], "sscanf");
    for (size_t i = 0; i < 3; i++) for (int secure = 0; secure < 2; secure++) {
        char o[16]; memset(o, 0x55, sizeof o); *err[1]() = 77; calls = 0;
        void *args[2] = { o, (void *)16 };
        int r = (int)scan((unsigned __int64)secure, "abcdef", (size_t)-1, formats[i].fmt, NULL, args);
        CHECK(r == 0 && o[0] == 0x55 && *err[1]() == (secure ? 22 : 77) && calls == secure, "%s %d: %d errno %d handler %d", formats[i].fmt, secure, r, *err[1](), calls);
    }
    for (size_t i = 0; i < 3; i++) { char o[16] = ""; CHECK((int)old("abcdef", formats[i].fmt, o) == formats[i].msvcrt, "%s", formats[i].fmt); }
    /* no room for the text before the message: ucrtbase.dll ends the program, with a handler too; little room: it is
     * left out (run23/p47_sweep357 err.*_mess.size_01 to 14, errno 2) */
    CHECK(child("vshort3", "_strerror_s") == 0xC0000409 && child("vshort6", "_strerror_s") == 0xC0000409, "_strerror_s");
    CHECK(child("vshort3", "__wcserror_s") == 0xC0000409 && child("vshort6", "__wcserror_s") == 0xC0000409, "__wcserror_s");
    static const struct { size_t size; const char *text; } room[] = { { 7, "No suc" }, { 11, "No such fi" }, { 12, "mess: No su" }, { 14, "mess: No such" } };
    for (int m = 0; m < 2; m++) for (size_t i = 0; i < 4; i++) {
        char a[16] = "", n[16] = ""; WCHAR w[16] = L"";
        *err[m]() = 2; int ra = (int)((F)(void *)GetProcAddress(M[m], "_strerror_s"))(a, room[i].size, "mess");
        *err[m]() = 2; int rw = (int)((F)(void *)GetProcAddress(M[m], "__wcserror_s"))(w, room[i].size, L"mess");
        for (int k = 0; k < 15; k++) n[k] = (char)w[k];
        CHECK(!ra && !rw && !strcmp(a, room[i].text) && !strcmp(n, room[i].text), "%d size %d: \"%s\" \"%s\"", m, (int)room[i].size, a, n);
    }
    /* _set_fmode: _O_WTEXT is a mode, _O_U16TEXT, _O_U8TEXT and 0 are not (run23/p47_sweep357 fmode.*) */
    static const struct { int mode, r; } fmodes[] = { { 0x10000, 0 }, { 0x20000, 22 }, { 0x40000, 22 }, { 0, 22 }, { 0x8000, 0 }, { 0x4000, 0 } };
    for (int m = 0; m < 2; m++) for (size_t i = 0; i < 6; i++) {
        calls = 0; int r = (int)((F)(void *)GetProcAddress(M[m], "_set_fmode"))(fmodes[i].mode);
        CHECK(r == fmodes[i].r && calls == (m && r), "%d _set_fmode(%x): %d handler %d", m, fmodes[i].mode, r, calls);
    }
    CHECK(child("goes-on", "") == 0, "msvcrt.dll without a handler");
}
int main(int argc, char **argv)
{
    const char *mode = argc > 1 ? argv[1] : "answers", *arg = argc > 2 ? argv[2] : "";
    M[0] = LoadLibraryA("msvcrt.dll"); M[1] = LoadLibraryA("ucrtbase.dll");
    for (int i = 0; i < 2; i++) err[i] = (int *(__cdecl *)(void))(void *)GetProcAddress(M[i], "_errno");
    for (int i = 0; i < 2; i++) { ((F)(void *)GetProcAddress(M[i], "_putenv"))("TZ=UTC0"); ((F)(void *)GetProcAddress(M[i], "_putenv"))("SystemRoot=C:\\Windows"); ((F)(void *)GetProcAddress(M[i], "_tzset"))(); }     /* as where Windows was asked */
    AddVectoredExceptionHandler(1, veh);
    int bare = !strcmp(mode, "one") || !strcmp(mode, "goes-on");
    ((F)(void *)GetProcAddress(M[1], "_set_invalid_parameter_handler"))(bare ? NULL : handler);     /* mingw's start code has set one */
    if (!strcmp(mode, "one")) { first = 1; only = arg; rows(); return 1; }
    if (!strcmp(mode, "goes-on")) { last = 1; rows(); return total; }
    if (!strncmp(mode, "vshort", 6)) {
        size_t n = (size_t)(mode[6] - '0');
        WCHAR w[8]; F f = (F)(void *)GetProcAddress(M[1], arg);
        if (arg[1] == '_') f(w, n, L"mess"); else f(w, n, "mess");
        return 1;
    }
    if (!strcmp(mode, "small")) small();
    else if (!strcmp(mode, "bare")) {
        int k = 0, part = atoi(arg);
        for (size_t i = 0; i < sizeof table / sizeof *table; i++)
            if (table[i].ends && k++ % 8 == part) { DWORD c = child("one", table[i].row); checks++; if (c != 0xC0000409) { failures++; printf("FAIL ucrtbase %s without a handler: %08lx\n", table[i].row, c); } }
    } else {
        rows();
        for (size_t i = 0; i < sizeof table / sizeof *table; i++) { int both = !!strcmp(table[i].m, "-") | !!strcmp(table[i].u, "-") << 1; CHECK((answered[i] & both) == both, "%s was asked in %d of %d", table[i].row, answered[i], both); }
    }
    printf("%d checks, %d failures\n", checks, failures);
    if (failures || !checks) return 1;
    printf("TEST_CRT_FORBIDDEN_1440 OK\n");
    return 0;
}
