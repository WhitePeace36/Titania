/*
 * test_crt_unasked_1440: what ucrtbase.dll and msvcrt.dll must NOT do on their own authority: a forbidden argument Windows 11 was not asked
 * about ends no program (scans CRU-1 to CRU-6), and what it does where Windows was asked later (win-26100-q1440, run 25, sweep396). Every
 * call runs without a handler and gives the answer Titania gave before the recorded endings came in; a program that ends is an error.
 * "ENDS x" in the table: the program ends (C0000409), and with a handler the answer is x.
 *   ucrtbase | msvcrt          the calls of table[] and the lists below, in children that are started again behind a call that ended one
 *   ucrtbase <k> <n> ends     the calls that end the program, part k of n
 *   list <dll> <names...>      prints the lines of table[] for these functions (how it was made)
 */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* the arguments: 0, B a buffer with "a" (narrow and wide), S a constant "a" */
enum { B = -100, S = -101 };
static const int pat[][5] = { { 0, 0, 0, 0, 0 }, { B, 0, S, 1, 0 }, { B, 10, 0, 0, 0 }, { 0, 10, S, 1, 0 }, { -1, S, 1, 0, 0 }, { S, 0, 1, 0, 0 },
                              { B, 1, 1, 0, 0 }, { B, S, 0, 0, 0 }, { 0, S, 1, 0, 0 }, { B, 10, S, -1, 0 } };
enum { PATS = sizeof pat / sizeof *pat };
/* TABLES */
/* an "_o_" name and its answers to pat[], as "result e<errno, 77 before>"; empty: recorded, or not the same twice */
static const struct { const char *name, *text; } table[] = {
    { "_o__access", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__access_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__aligned_malloc", "set|set|0 e22|0 e22|0 e22|set|set|0 e22|0 e22|0 e22" },
    { "_o__aligned_msize", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__aligned_offset_malloc", "set|set|0 e22|0 e22|0 e22|set|set|0 e22|0 e22|0 e22" },
    { "_o__aligned_offset_realloc", "set|||0 e22|||||set" },
    { "_o__aligned_offset_recalloc", "set" },
    { "_o__aligned_realloc", "set|||0 e22|||||set" },
    { "_o__aligned_recalloc", "set" },
    { "_o__atodbl", "22 e22|22 e22|AV|22 e22|AV|AV|AV|0|22 e22|AV" },
    { "_o__atoflt", "22 e22|22 e22|AV|22 e22|AV|AV|AV|0|22 e22|AV" },
    { "_o__atoi64", "0 e22|0|0|0 e22|AV|0|0|0|0 e22|0" },
    { "_o__cgets", "0 e22|||0 e22|||||0 e22" },
    { "_o__cgets_s", "22 e22|AV|22 e22|AV|AV|AV|AV|22 e22|AV|AV" },
    { "_o__cgetws", "0 e22|0 e25|0 e25|0 e22|AV|AV|0 e25|0 e25|0 e22|0 e25" },
    { "_o__cgetws_s", "22 e22|AV|22 e22|AV|AV|AV|AV|22 e22|AV|AV" },
    { "_o__chdir", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__chdrive", "-1 e13|-1 e13|-1 e13|-1 e13|-1 e13|-1 e13|-1 e13|-1 e13|-1 e13|-1 e13" },
    { "_o__chmod", "-1 e2|||-1 e2|||||-1 e2" },
    { "_o__close", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__controlfp_s", "0" },
    { "_o__cputs", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__cputws", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__ctime32_s", "22 e22|22 e22|34 e34|22 e22|AV|AV|AV|22 e22|AV|34 e34" },
    { "_o__ctime64_s", "22 e22|22 e22|34 e34|22 e22|AV|22 e22|34 e34|22 e22|22 e22|34 e34" },
    { "_o__dup", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__dup2", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__dupenv_s", "22 e22|0|AV|AV|AV|AV|AV|AV|AV|AV" },
    { "_o__ecvt", "0 e22||0 e22||0 e22|0 e22|0 e22|0 e22|0 e22" },
    { "_o__ecvt_s", "22 e22|22 e22||22 e22||22 e22|||22 e22" },
    { "_o__expand", "0|||0|||||0" },
    { "_o__fcvt", "0 e22||0 e22||0 e22|0 e22|0 e22|0 e22|0 e22" },
    { "_o__fcvt_s", "22 e22|22 e22||22 e22||22 e22|||22 e22" },
    { "_o__fdopen", "|0 e22|AV||0 e9|0 e22|AV|0 e9||AV" },
    { "_o__fileno", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__findclose", "-1 e2|-1 e2|-1 e2|-1 e2|-1 e2|-1 e2|-1 e2|-1 e2|-1 e2|-1 e2" },
    { "_o__findfirst32", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__findfirst64", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__findnext32", "-1 e22|-1 e22|-1 e22|-1 e22|-1 e2|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22" },
    { "_o__findnext64", "-1 e22|-1 e22|-1 e22|-1 e22|-1 e2|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22" },
    { "_o__fsopen", "0 e22|0 e22|AV|0 e22|AV|0 e22|AV|0 e22|0 e22|AV" },
    { "_o__fstat64", "-1 e22|-1 e22|AV|AV|AV|-1 e22|AV|AV|AV|AV" },
    { "_o__ftime64", "returns e22||returns|returns e22|AV|AV|returns|returns|returns e22|returns" },
    { "_o__ftime64_s", "22 e22|0|0|22 e22|AV|AV|0|0|22 e22|0" },
    { "_o__fullpath", "set|||AV|||||set" },
    { "_o__gcvt_s", "22 e22|22 e22|0|22 e22|AV|22 e22||0|22 e22" },
    { "_o__get_daylight", "22 e22|0|0|22 e22|AV|AV|0|0|22 e22|0" },
    { "_o__get_doserrno", "22|0|0|22|AV|AV|0|0|22|0" },
    { "_o__get_dstbias", "22 e22|0|0|22 e22|AV|AV|0|0|22 e22|0" },
    { "_o__get_errno", "22|0|0|22|AV|AV|0|0|22|0" },
    { "_o__get_fmode", "22 e22|0|0|22 e22|AV|AV|0|0|22 e22|0" },
    { "_o__get_osfhandle", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__get_timezone", "22 e22|0|0|22 e22|AV|AV|0|0|22 e22|0" },
    { "_o__get_tzname", "22 e22|22 e22|22 e22|AV|AV|22 e22|AV|22 e22|AV|AV" },
    { "_o__getcwd", "set|0 e22|0 e34|set|AV|0 e22|0 e34|set|set|0 e34" },
    { "_o__getdcwd", "set|0 e13|0 e13|AV|0 e13|0 e13|0 e13|0 e13|0 e34|0 e13" },
    { "_o__gmtime64", "0 e22|set|set|0 e22|AV|set|set|set|0 e22|set" },
    { "_o__gmtime64_s", "22 e22|22 e22|AV|22 e22|AV|AV|AV|0|22 e22|AV" },
    { "_o__i64toa_s", "22 e22||22 e22|AV||22 e22||22 e22||AV" },
    { "_o__i64tow_s", "22 e22||22 e22|AV||22 e22||22 e22||AV" },
    { "_o__isatty", "|0 e9|0 e9||0 e9|0 e9|0 e9|0 e9||0 e9" },
    { "_o__itoa_s", "22 e22|22 e22|22 e22|AV|AV|22 e22|AV|22 e22|AV|AV" },
    { "_o__itow_s", "22 e22|22 e22|22 e22|AV|AV|22 e22|AV|22 e22|AV|AV" },
    { "_o__lfind", "0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22" },
    { "_o__localtime64", "0 e22|set|set|0 e22|AV|set|set|set|0 e22|set" },
    { "_o__localtime64_s", "22 e22|22 e22|AV|22 e22|AV|AV|AV|0|22 e22|AV" },
    { "_o__lsearch_s", "0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22" },
    { "_o__lseek", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__ltoa_s", "22 e22|22 e22|22 e22|AV|AV|22 e22|AV|22 e22|AV|AV" },
    { "_o__ltow_s", "22 e22|22 e22|22 e22|AV|AV|22 e22|AV|22 e22|AV|AV" },
    { "_o__makepath", "returns|AV|AV||AV|AV|AV|returns||AV" },
    { "_o__makepath_s", "22 e22|22 e22||22 e22|AV|22 e22|AV||22 e22|AV" },
    { "_o__mbscat_s", "22 e22|22 e22|22 e22|22 e22|AV|22 e22|22 e22|22 e22|22 e22|0" },
    { "_o__mbscmp", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__mbscoll", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__mbscpy_s", "22 e22|22 e22|22 e22|22 e22|AV|22 e22|AV|22 e22|22 e22|0" },
    { "_o__mbsicmp", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__mbslwr_s", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsnbcat_s", "0|22 e22|22 e22|22 e22|AV|22 e22|22 e22|22 e22|22 e22|0" },
    { "_o__mbsnbcpy_s", "0|22 e22|0|22 e22|AV|22 e22|0|0|22 e22|0" },
    { "_o__mbsnbset_s", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsnbset_s_l", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsncat_s", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsncat_s_l", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsncpy_s", "0|22 e22|22 e22|22 e22|AV|22 e22|0|22 e22|22 e22|0" },
    { "_o__mbsnset_s", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsnset_s_l", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsset_s", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbsset_s_l", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mbstrnlen", "-1 e22|0|1|-1 e22||0|1||-1 e22|1" },
    { "_o__mbstrnlen_l", "-1 e22|0|1|-1 e22||AV|AV||-1 e22|AV" },
    { "_o__mbsupr_s", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__mkdir", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__mktemp", "0 e22|||0 e22|||||0 e22" },
    { "_o__mktemp_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__mktime64", "-1 e22|-1 e22|-1 e22|-1 e22|AV|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22" },
    { "_o__msize", "0|||0|||||0" },
    { "_o__putenv", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__putenv_s", "22 e22|||AV|||||22 e22" },
    { "_o__read", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__rmdir", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__searchenv_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__set_fmode", "|22 e22|22 e22||22 e22|22 e22|22 e22|22 e22||22 e22" },
    { "_o__setmode", "|-1 e22|-1 e22||-1 e22|-1 e22|-1 e22|-1 e22||-1 e22" },
    { "_o__splitpath", "returns e22|AV|AV|AV|AV|AV|AV|AV|AV|AV" },
    { "_o__stat64", "-1 e22|||AV|||||AV" },
    { "_o__strdate_s", "22 e22|22 e22|0|22 e22|AV|22 e22|34 e34|0|22 e22|0" },
    { "_o__strerror_s", "22 e22|22 e22|0|22 e22|AV|22 e22|AV|0|22 e22|0" },
    { "_o__stricmp", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__stricoll", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__strlwr_s", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__strncoll", "set e22|set e22|0|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__strnicmp", "set e22|set e22|0|set e22|AV|set e22|AV|0|set e22" },
    { "_o__strnicoll", "set e22|set e22|0|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__strnset_s", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__strset_s", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__strtime_s", "22 e22|22 e22|0|22 e22|AV|22 e22|34 e34|0|22 e22|0" },
    { "_o__strtoi64", "0 e22|0 e22|AV|AV|AV|0 e22|AV|AV|AV|AV" },
    { "_o__strtoui64", "0 e22|0 e22|AV|AV|AV|0 e22|AV|AV|AV|AV" },
    { "_o__strupr_s", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__ui64toa_s", "22 e22||22 e22|AV||22 e22||22 e22||AV" },
    { "_o__ui64tow_s", "22 e22||22 e22|AV||22 e22||22 e22||AV" },
    { "_o__ultoa_s", "22 e22|22 e22|22 e22|AV|AV|22 e22|AV|22 e22|AV|AV" },
    { "_o__ultow_s", "22 e22|22 e22|22 e22|AV|AV|22 e22|AV|22 e22|AV|AV" },
    { "_o__umask", "0" },
    { "_o__umask_s", "22 e22" },
    { "_o__unlink", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__waccess", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__waccess_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__wasctime", "0 e22|0 e22|0 e22|0 e22|AV|0 e22|0 e22|0 e22|0 e22|0 e22" },
    { "_o__wasctime_s", "22 e22|22 e22|34 e34|22 e22|AV|22 e22|34 e34|22 e22|22 e22|34 e34" },
    { "_o__wchdir", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wchmod", "-1 e2|||-1 e2|||||-1 e2" },
    { "_o__wcserror_s", "22 e22|22 e22|0|22 e22|AV|22 e22|0|0|22 e22|0" },
    { "_o__wcsicmp", "AV|AV|AV|AV|AV|AV|AV|0|AV|AV" },
    { "_o__wcsicoll", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o__wcslwr_s", "22 e22|22 e22|0|22 e22|AV|AV|22 e22|0|22 e22|0" },
    { "_o__wcsnset_s", "0|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__wcsset_s", "22 e22|22 e22|0|22 e22|AV|22 e22|22 e22|0|22 e22|0" },
    { "_o__wcstoi64", "0 e22|0 e22|AV|AV|AV|0 e22|AV|AV|AV|AV" },
    { "_o__wcsupr_s", "22 e22|22 e22|0|22 e22|AV|AV|22 e22|0|22 e22|0" },
    { "_o__wctime32", "0 e22|set|set|0 e22|AV|set|set|set|0 e22|set" },
    { "_o__wctime64", "0 e22|set|set|0 e22|AV|set|set|set|0 e22|set" },
    { "_o__wctime64_s", "22 e22|22 e22|34 e34|22 e22|AV|22 e22|34 e34|22 e22|22 e22|34 e34" },
    { "_o__wctomb_l", "0|AV|1|0|AV|AV|AV|-1 e42|0|AV" },
    { "_o__wfdopen", "0 e22|0 e22|AV|AV|0 e9|0 e22|AV|0 e9|set|AV" },
    { "_o__wfindfirst32", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wfindfirst64", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wfindnext64", "-1 e22|-1 e22|-1 e22|-1 e22|-1 e2|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22" },
    { "_o__wfopen", "0 e22|||0 e22|||||0 e22" },
    { "_o__wfopen_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__wfullpath", "set|||AV|||||set" },
    { "_o__wgetcwd", "set|0 e22|0 e34|set|AV|0 e22|0 e34|set|set|0 e34" },
    { "_o__wgetdcwd", "set|0 e13|0 e13|AV|0 e13|0 e13|0 e13|0 e13|0 e34|0 e13" },
    { "_o__wgetenv_s", "22 e22|22 e22|22 e22|22 e22|AV|AV|AV|22 e22|22 e22|AV" },
    { "_o__wmakepath", "returns|AV|AV||AV|AV|AV|||AV" },
    { "_o__wmakepath_s", "22 e22|22 e22||22 e22|AV|22 e22|AV||22 e22|AV" },
    { "_o__wmkdir", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wmktemp", "0 e22|||0 e22|||||0 e22" },
    { "_o__wmktemp_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__wputenv", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wputenv_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__wremove", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wrename", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__write", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__wrmdir", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wsearchenv_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__wsplitpath", "returns e22|AV|AV|AV|AV|AV|AV|AV|AV|AV" },
    { "_o__wstat64", "-1 e22|||AV|||||AV" },
    { "_o__wstrdate_s", "22 e22|22 e22|0|22 e22|AV|22 e22|34 e34|0|22 e22|0" },
    { "_o__wstrtime_s", "22 e22|22 e22|0|22 e22|AV|22 e22|34 e34|0|22 e22|0" },
    { "_o__wtoi", "0 e22|0|0|0 e22|AV|0|0|0|0 e22|0" },
    { "_o__wtoi64", "0 e22|0|0|0 e22|AV|0|0|0|0 e22|0" },
    { "_o__wtol", "0 e22|0|0|0 e22|AV|0|0|0|0 e22|0" },
    { "_o__wunlink", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_asctime", "|0 e22|0 e22||AV|0 e22|0 e22|0 e22||0 e22" },
    { "_o_asctime_s", "22 e22|22 e22|34 e34|22 e22|AV|22 e22|34 e34|22 e22|22 e22|34 e34" },
    { "_o_atoi", "0 e22|0|0|0 e22|AV|0|0|0|0 e22|0" },
    { "_o_atol", "0 e22|0|0|0 e22|AV|0|0|0|0 e22|0" },
    { "_o_bsearch", "0|AV|0|AV|AV|AV|AV|0|AV|AV" },
    { "_o_fclose", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_feof", "0 e22|||0 e22|||||0 e22" },
    { "_o_ferror", "0 e22|||0 e22|||||0 e22" },
    { "_o_fgetc", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_fgets", "0 e22||0 e22|||||0 e22" },
    { "_o_fopen", "0 e22|||0 e22|||||0 e22" },
    { "_o_fopen_s", "22 e22|||22 e22|||||22 e22" },
    { "_o_fputs", "-1 e22|-1 e22||||-1 e22" },
    { "_o_fread", "0||0||0 e22|0|0 e22|0|0 e22" },
    { "_o_freopen", "0 e22||0 e22|||||0 e22" },
    { "_o_fseek", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_ftell", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_fwrite", "0||0||0 e22|0|0 e22|0|0 e22" },
    { "_o_getenv", "0 e22|||0 e22|||||0 e22" },
    { "_o_getenv_s", "22 e22|22 e22|22 e22|22 e22|AV|AV|AV|22 e22|22 e22|AV" },
    { "_o_mblen", "0|0|1|0|AV|0|1|1|0|1" },
    { "_o_mbsrtowcs", "-1 e22|-1 e22|AV|AV|AV|-1 e22|AV|AV|AV|AV" },
    { "_o_mbstowcs", "-1 e22|-1 e22|0|AV|AV|-1 e22|AV|0|1|AV" },
    { "_o_mbstowcs_s", "22 e22|22 e22|22 e22|AV|AV|AV|AV|22 e22|AV|AV" },
    { "_o_memcpy_s", "0|34 e34|0|22 e22|0|0|0|0|0|34 e34" },
    { "_o_puts", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_qsort", "returns e22|returns|returns e22|returns e22|returns e22|returns e22|returns e22|returns e22|returns e22|AV" },
    { "_o_qsort_s", "returns e22|returns|returns e22|returns e22|returns e22|returns e22|returns e22|returns e22|returns e22|AV" },
    { "_o_rand_s", "returns e22|returns|returns|returns e22|AV|AV|returns|returns|returns e22|returns" },
    { "_o_remove", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_rename", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_rewind", "returns e22|||returns e22|||||returns e22" },
    { "_o_setvbuf", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o_strcat_s", "22 e22|22 e22|22 e22||AV|22 e22|22 e22|22 e22||0" },
    { "_o_strcoll", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o_strcpy_s", "22 e22|22 e22|22 e22|22 e22|AV|22 e22|AV|22 e22|22 e22|0" },
    { "_o_strerror_s", "22 e22|22 e22|0|22 e22|AV|22 e22|0|0|22 e22|0" },
    { "_o_strftime", "0 e22|0 e22|0 e22|0 e22|AV|0 e22|AV|0 e22|0 e22|AV" },
    { "_o_strncat_s", "22 e22|22 e22|0|22 e22|0|22 e22|0|0|22 e22|0" },
    { "_o_strncpy_s", "0|22 e22|0|22 e22|AV|0|0|0|0|0" },
    { "_o_strtod", "|returns|AV||AV|returns|AV|AV||AV" },
    { "_o_strtof", "returns e22|returns|AV|AV|AV|returns|AV|AV|AV|AV" },
    { "_o_strtok_s", "0 e22|0 e22|0 e22|AV|AV|0 e22|AV|0 e22|AV|AV" },
    { "_o_strtol", "0 e22|0 e22|AV|AV|AV|0 e22|AV|AV|AV|AV" },
    { "_o_strtoul", "0 e22|0 e22|AV|AV|AV|0 e22|AV|AV|AV|AV" },
    { "_o_tmpfile_s", "22 e22|0|0|22 e22|AV|AV|0|0|22 e22|0" },
    { "_o_ungetc", "-1 e22|-1 e22||||-1 e22" },
    { "_o_wcscat_s", "22 e22|22 e22|22 e22|22 e22|AV|22 e22|22 e22|22 e22|22 e22|0" },
    { "_o_wcscoll", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
    { "_o_wcscpy_s", "22 e22|22 e22|22 e22|22 e22|AV|22 e22|AV|22 e22|22 e22|0" },
    { "_o_wcsftime", "0 e22|0 e22|0 e22|0 e22|AV|0 e22|AV|0 e22|0 e22|AV" },
    { "_o_wcsncat_s", "22 e22|22 e22|0|22 e22|0|22 e22|0|0|22 e22|0" },
    { "_o_wcsncpy_s", "0|22 e22|0|22 e22|AV|0|0|0|0|0" },
    { "_o_wcsrtombs", "-1 e22|-1 e22|AV|AV|AV|-1 e22|AV|AV|AV|AV" },
    { "_o_wcstod", "|returns|AV||AV|returns|AV|AV||AV" },
    { "_o_wcstof", "returns e22|returns|AV|AV|AV|returns|AV|AV|AV|AV" },
    { "_o_wcstok_s", "0 e22|0 e22|0 e22|AV|AV|0 e22|AV|0 e22|AV|AV" },
    { "_o_wcstol", "0 e22|0 e22|AV|AV|AV|0 e22|AV|AV|AV|AV" },
    { "_o_wcstombs", "-1 e22|-1 e22|0|AV|AV|-1 e22|AV|0|1|AV" },
    { "_o_wcstombs_s", "22 e22|22 e22|22 e22|AV|AV|AV|AV|22 e22|AV|AV" },
    { "_o_wcstoul", "0 e22|0 e22|AV|AV|AV|0 e22|AV|AV|AV|AV" },
    { "_o_wctomb", "0|1|1|0|-1 e42|AV|1|-1 e42|0|1" },
    { "_o_wctomb_s", "0|22 e22|34 e34||AV|AV|AV|34 e34|AV" },
    { "_o_wmemcpy_s", "0|34 e34|0|22 e22|0|0|0|0|0|34 e34" },
    { "_o_wmemmove_s", "0|34 e34|0|22 e22|0|0|0|0|0|34 e34" },
};
/* the other calls; recorded: Windows was asked, see test_crt_refused_1440 and test_crt_forbidden_1440 */
static const struct { const char *what, *ucrt, *ms; } extra[] = {   /* "ENDS x": x with a handler, without one the end of the program (sweep396 open.*, misc.*, wide.*, time.*) */
    { "fopen \"\"", "recorded", "NULL e22" },
    { "_wfopen \"\"", "NULL e22", "NULL e22" },
    { "fopen_s \"\"", "recorded", "NULL e22" },
    { "_wfopen_s \"\"", "recorded", "NULL e22" },
    { "fopen \"+r\"", "recorded", "NULL e22" },
    { "_wfopen \"+r\"", "NULL e22", "NULL e22" },
    { "fopen_s \"+r\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"+r\"", "NULL e22", "NULL e22" },
    { "fopen \"R\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen \"R\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen_s \"R\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen_s \"R\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen \"ar\"", "recorded", "recorded" },
    { "_wfopen \"ar\"", "NULL e22", "open" },
    { "fopen_s \"ar\"", "NULL e22", "open" },
    { "_wfopen_s \"ar\"", "NULL e22", "open" },
    { "fopen \"ax\"", "recorded", "recorded" },
    { "_wfopen \"ax\"", "NULL e22", "open" },
    { "fopen_s \"ax\"", "NULL e22", "open" },
    { "_wfopen_s \"ax\"", "NULL e22", "open" },
    { "fopen \"q\"", "recorded", "NULL e22" },
    { "_wfopen \"q\"", "NULL e22", "NULL e22" },
    { "fopen_s \"q\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"q\"", "NULL e22", "NULL e22" },
    { "fopen \"z\"", "recorded", "NULL e22" },
    { "_wfopen \"z\"", "recorded", "NULL e22" },
    { "fopen_s \"z\"", "recorded", "NULL e22" },
    { "_wfopen_s \"z\"", "recorded", "NULL e22" },
    { "fopen \"r+b+\"", "recorded", "open" },
    { "_wfopen \"r+b+\"", "open", "open" },
    { "fopen_s \"r+b+\"", "open", "open" },
    { "_wfopen_s \"r+b+\"", "open", "open" },
    { "fopen \"r+w\"", "recorded", "open" },
    { "_wfopen \"r+w\"", "NULL e22", "open" },
    { "fopen_s \"r+w\"", "NULL e22", "open" },
    { "_wfopen_s \"r+w\"", "NULL e22", "open" },
    { "fopen \"r+x\"", "recorded", "recorded" },
    { "_wfopen \"r+x\"", "NULL e22", "open" },
    { "fopen_s \"r+x\"", "NULL e22", "open" },
    { "_wfopen_s \"r+x\"", "NULL e22", "open" },
    { "fopen \"r++\"", "recorded", "open" },
    { "_wfopen \"r++\"", "open", "open" },
    { "fopen_s \"r++\"", "open", "open" },
    { "_wfopen_s \"r++\"", "open", "open" },
    { "fopen \"r,\"", "recorded", "NULL e22" },
    { "_wfopen \"r,\"", "NULL e22", "NULL e22" },
    { "fopen_s \"r,\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"r,\"", "NULL e22", "NULL e22" },
    { "fopen \"r,ccs\"", "recorded", "NULL e22" },
    { "_wfopen \"r,ccs\"", "NULL e22", "NULL e22" },
    { "fopen_s \"r,ccs\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"r,ccs\"", "NULL e22", "NULL e22" },
    { "fopen \"r,ccs=\"", "recorded", "NULL e22" },
    { "_wfopen \"r,ccs=\"", "NULL e22", "NULL e22" },
    { "fopen_s \"r,ccs=\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"r,ccs=\"", "NULL e22", "NULL e22" },
    { "fopen \"r,ccs=UTF-8,x\"", "recorded", "NULL e22" },
    { "_wfopen \"r,ccs=UTF-8,x\"", "NULL e22", "NULL e22" },
    { "fopen_s \"r,ccs=UTF-8,x\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"r,ccs=UTF-8,x\"", "NULL e22", "NULL e22" },
    { "fopen \"r,ccs=UTF-9\"", "recorded", "NULL e22" },
    { "_wfopen \"r,ccs=UTF-9\"", "NULL e22", "NULL e22" },
    { "fopen_s \"r,ccs=UTF-9\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"r,ccs=UTF-9\"", "NULL e22", "NULL e22" },
    { "fopen \"r,xcs=UTF-8\"", "recorded", "NULL e22" },
    { "_wfopen \"r,xcs=UTF-8\"", "NULL e22", "NULL e22" },
    { "fopen_s \"r,xcs=UTF-8\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"r,xcs=UTF-8\"", "NULL e22", "NULL e22" },
    { "fopen \"rSR\"", "recorded", "open" },
    { "_wfopen \"rSR\"", "open", "open" },
    { "fopen_s \"rSR\"", "open", "open" },
    { "_wfopen_s \"rSR\"", "open", "open" },
    { "fopen \"rbb\"", "recorded", "open" },
    { "_wfopen \"rbb\"", "open", "open" },
    { "fopen_s \"rbb\"", "open", "open" },
    { "_wfopen_s \"rbb\"", "open", "open" },
    { "fopen \"rbt\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"rbt\"", "ENDS NULL e22 h1", "open" },
    { "fopen_s \"rbt\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"rbt\"", "ENDS NULL e22 h1", "open" },
    { "fopen \"rcc\"", "recorded", "open" },
    { "_wfopen \"rcc\"", "open", "open" },
    { "fopen_s \"rcc\"", "open", "open" },
    { "_wfopen_s \"rcc\"", "open", "open" },
    { "fopen \"rcn\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"rcn\"", "ENDS NULL e22 h1", "open" },
    { "fopen_s \"rcn\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"rcn\"", "ENDS NULL e22 h1", "open" },
    { "fopen \"rl\"", "recorded", "recorded" },
    { "_wfopen \"rl\"", "NULL e22", "open" },
    { "fopen_s \"rl\"", "NULL e22", "open" },
    { "_wfopen_s \"rl\"", "NULL e22", "open" },
    { "fopen \"rtb\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"rtb\"", "ENDS NULL e22 h1", "open" },
    { "fopen_s \"rtb\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"rtb\"", "ENDS NULL e22 h1", "open" },
    { "fopen \"rtt\"", "recorded", "open" },
    { "_wfopen \"rtt\"", "open", "open" },
    { "fopen_s \"rtt\"", "open", "open" },
    { "_wfopen_s \"rtt\"", "open", "open" },
    { "fopen \"rw\"", "recorded", "open" },
    { "_wfopen \"rw\"", "NULL e22", "open" },
    { "fopen_s \"rw\"", "NULL e22", "open" },
    { "_wfopen_s \"rw\"", "NULL e22", "open" },
    { "fopen \"rwbt\"", "recorded", "open" },
    { "_wfopen \"rwbt\"", "NULL e22", "open" },
    { "fopen_s \"rwbt\"", "NULL e22", "open" },
    { "_wfopen_s \"rwbt\"", "NULL e22", "open" },
    { "fopen \"rx\"", "recorded", "recorded" },
    { "_wfopen \"rx\"", "NULL e22", "open" },
    { "fopen_s \"rx\"", "NULL e22", "open" },
    { "_wfopen_s \"rx\"", "NULL e22", "open" },
    { "fopen \"rz\"", "recorded", "recorded" },
    { "_wfopen \"rz\"", "recorded", "recorded" },
    { "fopen_s \"rz\"", "NULL e22", "open" },
    { "_wfopen_s \"rz\"", "NULL e22", "open" },
    { "fopen \"wl\"", "recorded", "recorded" },
    { "_wfopen \"wl\"", "NULL e22", "open" },
    { "fopen_s \"wl\"", "NULL e22", "open" },
    { "_wfopen_s \"wl\"", "NULL e22", "open" },
    { "fopen \"wr\"", "recorded", "recorded" },
    { "_wfopen \"wr\"", "NULL e22", "open" },
    { "fopen_s \"wr\"", "NULL e22", "open" },
    { "_wfopen_s \"wr\"", "NULL e22", "open" },
    { "fopen \"wx\"", "NULL e17", "recorded" },
    { "_wfopen \"wx\"", "NULL e17", "open" },
    { "fopen_s \"wx\"", "NULL e17", "open" },
    { "_wfopen_s \"wx\"", "NULL e17", "open" },
    { "fopen \"r\"", "open", "open" },
    { "_wfopen \"r\"", "open", "open" },
    { "fopen_s \"r\"", "open", "open" },
    { "_wfopen_s \"r\"", "open", "open" },
    { "fopen \"a\"", "open", "open" },
    { "_wfopen \"a\"", "open", "open" },
    { "fopen_s \"a\"", "open", "open" },
    { "_wfopen_s \"a\"", "open", "open" },
    { "fopen \"r+\"", "open", "open" },
    { "_wfopen \"r+\"", "open", "open" },
    { "fopen_s \"r+\"", "open", "open" },
    { "_wfopen_s \"r+\"", "open", "open" },
    { "fopen \"w++\"", "open e22", "open e22" },
    { "_wfopen \"w++\"", "open e22", "open e22" },
    { "fopen_s \"w++\"", "open e22", "open e22" },
    { "_wfopen_s \"w++\"", "open e22", "open e22" },
    { "fopen \"wbb\"", "open", "open" },
    { "_wfopen \"wbb\"", "open", "open" },
    { "fopen_s \"wbb\"", "open", "open" },
    { "_wfopen_s \"wbb\"", "open", "open" },
    { "fopen \"wtb\"", "open", "open" },
    { "_wfopen \"wtb\"", "open", "open" },
    { "fopen_s \"wtb\"", "open", "open" },
    { "_wfopen_s \"wtb\"", "open", "open" },
    { "fopen \"a+a\"", "NULL e22", "open" },
    { "_wfopen \"a+a\"", "NULL e22", "open" },
    { "fopen_s \"a+a\"", "NULL e22", "open" },
    { "_wfopen_s \"a+a\"", "NULL e22", "open" },
    { "fopen \"Rb\"", "open", "open" },
    { "_wfopen \"Rb\"", "open", "open" },
    { "fopen_s \"Rb\"", "open", "open" },
    { "_wfopen_s \"Rb\"", "open", "open" },
    { "fopen \"W\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen \"W\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen_s \"W\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen_s \"W\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen \"A\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen \"A\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen_s \"A\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen_s \"A\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen \"rt+t\"", "open", "open" },
    { "_wfopen \"rt+t\"", "open", "open" },
    { "fopen_s \"rt+t\"", "open", "open" },
    { "_wfopen_s \"rt+t\"", "open", "open" },
    { "fopen \"r+nc\"", "open", "open" },
    { "_wfopen \"r+nc\"", "open", "open" },
    { "fopen_s \"r+nc\"", "open", "open" },
    { "_wfopen_s \"r+nc\"", "open", "open" },
    { "fopen \"aRS\"", "open", "open" },
    { "_wfopen \"aRS\"", "open", "open" },
    { "fopen_s \"aRS\"", "open", "open" },
    { "_wfopen_s \"aRS\"", "open", "open" },
    { "fopen \"rq\"", "NULL e22", "open" },
    { "_wfopen \"rq\"", "NULL e22", "open" },
    { "fopen_s \"rq\"", "NULL e22", "open" },
    { "_wfopen_s \"rq\"", "NULL e22", "open" },
    { "fopen \"a,ccs\"", "NULL e22", "NULL e22" },
    { "_wfopen \"a,ccs\"", "NULL e22", "NULL e22" },
    { "fopen_s \"a,ccs\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"a,ccs\"", "NULL e22", "NULL e22" },
    { "fopen \"w,ccs=UTF-9\"", "NULL e22", "NULL e22" },
    { "_wfopen \"w,ccs=UTF-9\"", "NULL e22", "NULL e22" },
    { "fopen_s \"w,ccs=UTF-9\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"w,ccs=UTF-9\"", "NULL e22", "NULL e22" },
    { "fopen \"bz\"", "NULL e22", "NULL e22" },
    { "_wfopen \"bz\"", "NULL e22", "NULL e22" },
    { "fopen_s \"bz\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \"bz\"", "NULL e22", "NULL e22" },
    { "fopen \" z\"", "NULL e22", "NULL e22" },
    { "_wfopen \" z\"", "NULL e22", "NULL e22" },
    { "fopen_s \" z\"", "NULL e22", "NULL e22" },
    { "_wfopen_s \" z\"", "NULL e22", "NULL e22" },
    { "fopen \"awx\"", "NULL e22", "open" },
    { "_wfopen \"awx\"", "NULL e22", "open" },
    { "fopen_s \"awx\"", "NULL e22", "open" },
    { "_wfopen_s \"awx\"", "NULL e22", "open" },
    { "fopen \"abb\"", "open", "open" },
    { "_wfopen \"abb\"", "open", "open" },
    { "fopen_s \"abb\"", "open", "open" },
    { "_wfopen_s \"abb\"", "open", "open" },
    { "fgetc after _setmode _O_U8TEXT", "ENDS -1 e22 h1", "-1 e22" },
    { "fputs after _setmode _O_U8TEXT", "ENDS -1 e22 h1", "-1 e22" },
    { "_setmode after _setmode _O_U8TEXT", "40000", "10000" },
    { "fgetc after ccs and _setmode _O_U8TEXT", "97", "97" },
    { "fputs after ccs and _setmode _O_U8TEXT", "0", "0" },
    { "_setmode after ccs and _setmode _O_U8TEXT", "10000", "10000" },
    { "fgetc after _setmode _O_U16TEXT", "ENDS -1 e22 h1", "-1 e22" },
    { "fputs after _setmode _O_U16TEXT", "ENDS -1 e22 h1", "-1 e22" },
    { "_setmode after _setmode _O_U16TEXT", "10000", "10000" },
    { "fgetc after ccs and _setmode _O_U16TEXT", "97", "97" },
    { "fputs after ccs and _setmode _O_U16TEXT", "0", "0" },
    { "_setmode after ccs and _setmode _O_U16TEXT", "10000", "10000" },
    { "fgetc after _setmode _O_WTEXT", "ENDS -1 e22 h1", "-1 e22" },
    { "fputs after _setmode _O_WTEXT", "ENDS -1 e22 h1", "-1 e22" },
    { "_setmode after _setmode _O_WTEXT", "10000", "10000" },
    { "fgetc after ccs and _setmode _O_WTEXT", "97", "97" },
    { "fputs after ccs and _setmode _O_WTEXT", "0", "0" },
    { "_setmode after ccs and _setmode _O_WTEXT", "10000", "10000" },
    { "fgetc after _setmode _O_TEXT", "97", "97" },
    { "fputs after _setmode _O_TEXT", "0", "0" },
    { "_setmode after _setmode _O_TEXT", "4000", "4000" },
    { "fgetc after ccs and _setmode _O_TEXT", "97", "97" },
    { "fputs after ccs and _setmode _O_TEXT", "0", "0" },
    { "_setmode after ccs and _setmode _O_TEXT", "4000", "4000" },
    { "fgetc after _wfopen(ccs)", "97", "97" },
    { "fputs after _wfopen(ccs)", "0", "0" },
    { "fgetc after fopen_s(ccs)", "120", "120" },
    { "getc after fopen(ccs)", "120", "120" },
    { "_access(folder,-2)", "0", "0" },
    { "_waccess(folder,-2)", "0", "0" },
    { "_access_s(folder,-2)", "22 e22", "22 e22" },
    { "_waccess_s(folder,-2)", "22 e22", "22 e22" },
    { "_access(folder,-1)", "recorded", "recorded" },
    { "_waccess(folder,-1)", "0", "0" },
    { "_access_s(folder,-1)", "22 e22", "22 e22" },
    { "_waccess_s(folder,-1)", "22 e22", "22 e22" },
    { "_access(folder,0)", "0", "0" },
    { "_waccess(folder,0)", "0", "0" },
    { "_access_s(folder,0)", "0", "0" },
    { "_waccess_s(folder,0)", "0", "0" },
    { "_access(folder,1)", "ENDS -1 e22 h1", "0" },
    { "_waccess(folder,1)", "ENDS -1 e22 h1", "0" },
    { "_access_s(folder,1)", "ENDS 22 e22 h1", "0" },
    { "_waccess_s(folder,1)", "ENDS 22 e22 h1", "0" },
    { "_access(folder,2)", "0", "0" },
    { "_waccess(folder,2)", "0", "0" },
    { "_access_s(folder,2)", "0", "0" },
    { "_waccess_s(folder,2)", "0", "0" },
    { "_access(folder,3)", "ENDS -1 e22 h1", "0" },
    { "_waccess(folder,3)", "0", "0" },
    { "_access_s(folder,3)", "22 e22", "22 e22" },
    { "_waccess_s(folder,3)", "22 e22", "22 e22" },
    { "_access(folder,4)", "0", "0" },
    { "_waccess(folder,4)", "0", "0" },
    { "_access_s(folder,4)", "0", "0" },
    { "_waccess_s(folder,4)", "0", "0" },
    { "_access(folder,5)", "ENDS -1 e22 h1", "0" },
    { "_waccess(folder,5)", "0", "0" },
    { "_access_s(folder,5)", "22 e22", "22 e22" },
    { "_waccess_s(folder,5)", "22 e22", "22 e22" },
    { "_access(folder,6)", "0", "0" },
    { "_waccess(folder,6)", "0", "0" },
    { "_access_s(folder,6)", "0", "0" },
    { "_waccess_s(folder,6)", "0", "0" },
    { "_access(folder,7)", "ENDS -1 e22 h1", "0" },
    { "_waccess(folder,7)", "0", "0" },
    { "_access_s(folder,7)", "22 e22", "22 e22" },
    { "_waccess_s(folder,7)", "22 e22", "22 e22" },
    { "_access(folder,8)", "recorded", "0" },
    { "_waccess(folder,8)", "ENDS -1 e22 h1", "0" },
    { "_access_s(folder,8)", "ENDS 22 e22 h1", "0" },
    { "_waccess_s(folder,8)", "ENDS 22 e22 h1", "0" },
    { "_access(folder,9)", "recorded", "0" },
    { "_waccess(folder,9)", "recorded", "0" },
    { "_access_s(folder,9)", "recorded", "recorded" },
    { "_waccess_s(folder,9)", "recorded", "recorded" },
    { "_access(folder,10)", "0", "0" },
    { "_waccess(folder,10)", "0", "0" },
    { "_access_s(folder,10)", "22 e22", "22 e22" },
    { "_waccess_s(folder,10)", "22 e22", "22 e22" },
    { "_access(folder,11)", "0", "0" },
    { "_waccess(folder,11)", "0", "0" },
    { "_access_s(folder,11)", "22 e22", "22 e22" },
    { "_waccess_s(folder,11)", "22 e22", "22 e22" },
    { "_access(folder,12)", "0", "0" },
    { "_waccess(folder,12)", "0", "0" },
    { "_access_s(folder,12)", "22 e22", "22 e22" },
    { "_waccess_s(folder,12)", "22 e22", "22 e22" },
    { "_access(folder,13)", "0", "0" },
    { "_waccess(folder,13)", "0", "0" },
    { "_access_s(folder,13)", "22 e22", "22 e22" },
    { "_waccess_s(folder,13)", "22 e22", "22 e22" },
    { "_access(folder,14)", "0", "0" },
    { "_waccess(folder,14)", "0", "0" },
    { "_access_s(folder,14)", "22 e22", "22 e22" },
    { "_waccess_s(folder,14)", "22 e22", "22 e22" },
    { "_access(folder,15)", "0", "0" },
    { "_waccess(folder,15)", "0", "0" },
    { "_access_s(folder,15)", "22 e22", "22 e22" },
    { "_waccess_s(folder,15)", "22 e22", "22 e22" },
    { "_access(folder,16)", "0", "0" },
    { "_waccess(folder,16)", "0", "0" },
    { "_access_s(folder,16)", "22 e22", "22 e22" },
    { "_waccess_s(folder,16)", "22 e22", "22 e22" },
    { "_access(folder,17)", "0", "0" },
    { "_waccess(folder,17)", "0", "0" },
    { "_access_s(folder,17)", "22 e22", "22 e22" },
    { "_waccess_s(folder,17)", "22 e22", "22 e22" },
    { "_wgetenv_s(&r,b,0,PATH)", "ENDS 22 e22 h1", "22 e22" },
    { "_getdcwd(0,NULL,-1)", "ENDS 0 e22 h1", "open" },
    { "_wgetdcwd(0,NULL,-1)", "ENDS 0 e22 h1", "open" },
    { "_wgetcwd(NULL,-1)", "ENDS 0 e22 h1", "open" },
    { "_chdrive(0)", "ENDS -1 e13 h1", "-1 e13" },
    { "strftime(%m) of field 4 = 13", "0 e22", "0 e22" },
    { "strftime(%m) of field 4 = -2", "0 e22", "0 e22" },
    { "strftime(%m) of field 4 = 100", "0 e22", "0 e22" },
    { "strftime(%m) of field 4 = 1000", "0 e22", "0 e22" },
    { "strftime(%b) of field 4 = 13", "0 e22", "0 e22" },
    { "strftime(%b) of field 4 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%b) of field 4 = -2", "0 e22", "0 e22" },
    { "strftime(%b) of field 4 = 100", "0 e22", "0 e22" },
    { "strftime(%B) of field 4 = 13", "0 e22", "0 e22" },
    { "strftime(%B) of field 4 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%B) of field 4 = -2", "0 e22", "0 e22" },
    { "strftime(%B) of field 4 = 100", "0 e22", "0 e22" },
    { "strftime(%d) of field 3 = 33", "0 e22", "0 e22" },
    { "strftime(%d) of field 3 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%d) of field 3 = 100", "0 e22", "0 e22" },
    { "strftime(%d) of field 3 = 1000", "0 e22", "0 e22" },
    { "strftime(%H) of field 2 = 25", "0 e22", "0 e22" },
    { "strftime(%H) of field 2 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%H) of field 2 = 100", "0 e22", "0 e22" },
    { "strftime(%H) of field 2 = 1000", "0 e22", "0 e22" },
    { "strftime(%I) of field 2 = 25", "0 e22", "0 e22" },
    { "strftime(%I) of field 2 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%I) of field 2 = 100", "0 e22", "0 e22" },
    { "strftime(%I) of field 2 = 1000", "0 e22", "0 e22" },
    { "strftime(%p) of field 2 = 25", "0 e22", "0 e22" },
    { "strftime(%p) of field 2 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%p) of field 2 = 100", "0 e22", "0 e22" },
    { "strftime(%p) of field 2 = 1000", "0 e22", "0 e22" },
    { "strftime(%M) of field 1 = 61", "0 e22", "0 e22" },
    { "strftime(%M) of field 1 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%M) of field 1 = 100", "0 e22", "0 e22" },
    { "strftime(%M) of field 1 = 1000", "0 e22", "0 e22" },
    { "strftime(%S) of field 0 = 62", "0 e22", "0 e22" },
    { "strftime(%S) of field 0 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%S) of field 0 = 100", "0 e22", "0 e22" },
    { "strftime(%S) of field 0 = 1000", "0 e22", "0 e22" },
    { "strftime(%a) of field 6 = 8", "0 e22", "0 e22" },
    { "strftime(%a) of field 6 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%a) of field 6 = 100", "0 e22", "0 e22" },
    { "strftime(%a) of field 6 = 1000", "0 e22", "0 e22" },
    { "strftime(%A) of field 6 = 8", "0 e22", "0 e22" },
    { "strftime(%A) of field 6 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%A) of field 6 = 100", "0 e22", "0 e22" },
    { "strftime(%A) of field 6 = 7", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%w) of field 6 = 8", "0 e22", "0 e22" },
    { "strftime(%w) of field 6 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%w) of field 6 = 100", "0 e22", "0 e22" },
    { "strftime(%w) of field 6 = 1000", "0 e22", "0 e22" },
    { "strftime(%j) of field 7 = 367", "0 e22", "0 e22" },
    { "strftime(%j) of field 7 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%j) of field 7 = 1000", "0 e22", "0 e22" },
    { "strftime(%j) of field 7 = 5000", "0 e22", "0 e22" },
    { "strftime(%U) of field 7 = 366", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%U) of field 7 = 367", "0 e22", "0 e22" },
    { "strftime(%U) of field 7 = -2", "0 e22", "0 e22" },
    { "strftime(%U) of field 7 = 1000", "0 e22", "0 e22" },
    { "strftime(%W) of field 7 = 366", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%W) of field 7 = 367", "0 e22", "0 e22" },
    { "strftime(%W) of field 7 = -1", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%W) of field 7 = 1000", "0 e22", "0 e22" },
    { "strftime(%Y) of field 5 = -1902", "0 e22", "0 e22" },
    { "strftime(%Y) of field 5 = 8101", "0 e22", "0 e22" },
    { "strftime(%Y) of field 5 = 10000", "0 e22", "0 e22" },
    { "strftime(%Y) of field 5 = -3000", "0 e22", "0 e22" },
    { "strftime(%y) of field 5 = -1901", "ENDS 0 e22 h2", "open" },
    { "strftime(%y) of field 5 = 8101", "0 e22", "2" },
    { "strftime(%y) of field 5 = 10000", "0 e22", "2" },
    { "strftime(%y) of field 5 = -3000", "0 e22", "0 e22" },
    { "strftime(%c) of field 4 = 13", "0 e22", "0 e22" },
    { "strftime(%c) of field 4 = -1", "0 e22", "0 e22" },
    { "strftime(%c) of field 4 = -2", "0 e22", "0 e22" },
    { "strftime(%c) of field 4 = 100", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = 12", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = 13", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = -1", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = 100", "0 e22", "0 e22" },
    { "fopen \"rnn\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"rnn\"", "ENDS NULL e22 h1", "open" },
    { "fopen_s \"rnn\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"rnn\"", "ENDS NULL e22 h1", "open" },
    { "fopen \"rnc\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"rnc\"", "ENDS NULL e22 h1", "open" },
    { "fopen_s \"rnc\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"rnc\"", "ENDS NULL e22 h1", "open" },
    { "fopen \"rSS\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"rSS\"", "ENDS NULL e22 h1", "open" },
    { "fopen_s \"rSS\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"rSS\"", "ENDS NULL e22 h1", "open" },
    { "fopen \"rRR\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"rRR\"", "ENDS NULL e22 h1", "open" },
    { "fopen_s \"rRR\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"rRR\"", "ENDS NULL e22 h1", "open" },
    { "fopen \"rU\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen \"rU\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen_s \"rU\"", "ENDS NULL e22 h1", "NULL e22" },
    { "_wfopen_s \"rU\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen \"ww\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen \"ww\"", "ENDS NULL e22 h1", "NULL e22" },
    { "fopen_s \"ww\"", "ENDS NULL e22 h1", "open" },
    { "_wfopen_s \"ww\"", "ENDS NULL e22 h1", "NULL e22" },
    { "strftime(%m) of field 4 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%m) of field 4 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%b) of field 4 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%b) of field 4 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%B) of field 4 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%B) of field 4 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%d) of field 3 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%d) of field 3 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%H) of field 2 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%H) of field 2 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%I) of field 2 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%I) of field 2 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%p) of field 2 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%p) of field 2 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%M) of field 1 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%M) of field 1 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%S) of field 0 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%S) of field 0 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%a) of field 6 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%a) of field 6 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%A) of field 6 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%A) of field 6 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%w) of field 6 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%w) of field 6 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%j) of field 7 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%j) of field 7 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%U) of field 7 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%U) of field 7 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%W) of field 7 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%W) of field 7 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%Y) of field 5 = -2147483648", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%Y) of field 5 = 2147483647", "ENDS 0 e22 h2", "0 e22" },
    { "strftime(%y) of field 5 = -2147483648", "ENDS 0 e22 h2", "open" },
    { "strftime(%y) of field 5 = 2147483647", "ENDS 0 e22 h2", "open" },
    { "strftime(%c) of field 4 = -2147483648", "0 e22", "0 e22" },
    { "strftime(%c) of field 4 = 2147483647", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = -2147483648", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = 2147483647", "0 e22", "0 e22" },
};
/* END */

static char out[600];
static int checks, failures, listing, number, first;       /* number: of the call; first: where this child begins */
static volatile LONG *place;                               /* the call a child is at, for its parent */
static HMODULE dll;
static int handled, hits, part, parts;                     /* handled: a handler is set; parts: only the calls that end the program, one of so many parts */
static void __cdecl on_invalid(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; hits++; }
static char dll_name[20];
#define SAY(...) snprintf(out + strlen(out), sizeof out - strlen(out), __VA_ARGS__)
#define FN(ret, name, ...) ((ret (__cdecl *)(__VA_ARGS__))(void *)GetProcAddress(dll, name))
#define ERRNO (*FN(int *, "_errno", void)())
static void *jb[5];
static volatile int armed, fault;
static LONG CALLBACK veh(EXCEPTION_POINTERS *p)
{
    if (!armed || p->ExceptionRecord->ExceptionCode != EXCEPTION_ACCESS_VIOLATION) return EXCEPTION_CONTINUE_SEARCH;
    armed = 0; fault = 1;
#ifdef _WIN64
    p->ContextRecord->Rip = (DWORD64)jb[1]; p->ContextRecord->Rsp = (DWORD64)jb[2]; p->ContextRecord->Rbp = (DWORD64)jb[0];
#else
    p->ContextRecord->Eip = (DWORD)jb[1]; p->ContextRecord->Esp = (DWORD)jb[2]; p->ContextRecord->Ebp = (DWORD)jb[0];
#endif
    return EXCEPTION_CONTINUE_EXECUTION;
}
static int begin(void) { out[0] = 0; fault = 0; if (number++ < first) return 0; *place = number; ERRNO = 77; hits = 0; return armed = 1; }
static void end(void) { armed = 0; if (fault) snprintf(out, sizeof out, "AV"); else if (ERRNO != 77) SAY(" e%d", ERRNO); if (hits) SAY(" h%d", hits); }
static void check(const char *what, const char *want)
{
    checks++;
    if (listing) { printf("%s => %s\n", what, out); fflush(stdout); return; }
    if (strcmp(out, want)) { failures++; printf("FAIL %s %s: %s, wanted %s\n", dll_name, what, out, want); }
}
static const char *wanted(const char *what)
{
    for (int i = 0; i < (int)(sizeof extra / sizeof *extra); i++) if (!strcmp(extra[i].what, what)) return strcmp(dll_name, "msvcrt") ? extra[i].ucrt : extra[i].ms;
    return "a line in extra[]";
}
#define IS_END(w) (!strncmp(w, "ENDS ", 5))
/* recorded: Windows was asked, test_crt_refused_1440 and test_crt_forbidden_1440 have it; open: Windows answers otherwise, not built yet (scans/bugs.tsv CRT3-11) */
static int skipped(const char *w) { return !listing && (!strcmp(w, "recorded") || !strcmp(w, "open") || (parts ? !IS_END(w) || number % parts != part : IS_END(w) != handled)); }
#define CALL(what, ...) if (skipped(wanted(what))) number++; else if (begin()) { if (!__builtin_setjmp(jb)) { __VA_ARGS__ } end(); check(what, wanted(what) + (handled ? 5 : 0)); }
static void say(intptr_t r) { const int n = (int)r; if ((r != n && (uintptr_t)r != (UINT)n) || n > 65536 || n < -65536) SAY("set"); else SAY("%d", n); }

static BYTE buffer[4096];
static const DECLSPEC_ALIGN(16) char constant[16] = "a";
/* which argument is a stream (then 0 in every pattern used), a block of the heap or a text for the console */
static int stream_at(const char *n)
{
    static const char *const at[] = { " fclose feof ferror _fileno ftell rewind fseek setvbuf fgetc _aligned_msize _aligned_realloc _aligned_recalloc _aligned_offset_realloc"
        " _aligned_offset_recalloc _cgets _cputs _cputws puts _controlfp_s _expand _msize ", " ungetc fputs ", " fgets freopen ", " fread fwrite " };
    char key[80];
    snprintf(key, sizeof key, " %s ", strncmp(n, "_o_", 3) ? n : n + 3);
    for (int i = 0; i < 4; i++) if (strstr(at[i], key)) return i;
    return -1;
}
/* those that return a double or nothing */
static int no_answer(const char *n)
{
    char key[80];
    snprintf(key, sizeof key, " %s ", strncmp(n, "_o_", 3) ? n : n + 3);
    return strstr(" _splitpath _wsplitpath _makepath _wmakepath qsort qsort_s _ftime64 rewind strtod strtof wcstod wcstof rand_s ", key) != NULL;
}
static void one(const char *name, int p)
{
    intptr_t a[5];
    void *f = (void *)GetProcAddress(dll, name);
    int at = stream_at(name);
    if (!f || (at >= 0 && pat[p][at]) || (p && strstr(name, "_recalloc"))) { number++; return; }
    memset(buffer, 0, sizeof buffer); buffer[0] = 'a';
    for (int i = 0; i < 5; i++) a[i] = pat[p][i] == B ? (intptr_t)buffer : pat[p][i] == S ? (intptr_t)constant : pat[p][i];
    if (!begin()) return;
    if (!__builtin_setjmp(jb)) { intptr_t r = ((intptr_t (__cdecl *)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t))f)(a[0], a[1], a[2], a[3], a[4]); if (no_answer(name)) SAY("returns"); else say(r); }
    end();
    __asm__ volatile("fninit");                             /* a double that nobody took */
}
static void names(void)
{
    if (strcmp(dll_name, "ucrtbase") || parts) return;
    for (int i = 0; i < (int)(sizeof table / sizeof *table); i++) {
        char want[PATS][24], what[100];
        const char *s = table[i].text;
        for (int p = 0; p < PATS; p++) { int n = 0; while (*s && *s != '|') want[p][n++] = *s++; want[p][n] = 0; if (*s) s++; }
        for (int p = 0; p < PATS; p++) {
            if (!*want[p]) { number++; continue; }
            out[0] = 0; one(table[i].name, p);
            if (*out) { snprintf(what, sizeof what, "%s, arguments %d", table[i].name, p); check(what, want[p]); }
        }
    }
}
static WCHAR file_w[MAX_PATH]; static char file_a[MAX_PATH];
static void make_file(void)
{
    DWORD n; WCHAR t[MAX_PATH];
    GetTempPathW(MAX_PATH, t); swprintf(file_w, MAX_PATH, L"%lscrt_unasked_%lu.txt", t, GetCurrentProcessId()); snprintf(file_a, sizeof file_a, "%ls", file_w);
    HANDLE h = CreateFileW(file_w, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, 0, NULL); WriteFile(h, "ab\r\ncd\r\n", 8, &n, NULL); CloseHandle(h);
}
static void opened(void *f) { SAY("%s", f ? "open" : "NULL"); if (f) FN(int, "fclose", void *)(f); }
static void modes(void)
{
    static const char *const mode[] = { "", "+r", "R", "ar", "ax", "q", "z", "r+b+", "r+w", "r+x", "r++", "r,", "r,ccs", "r,ccs=", "r,ccs=UTF-8,x", "r,ccs=UTF-9", "r,xcs=UTF-8", "rSR", "rbb", "rbt",
        "rcc", "rcn", "rl", "rtb", "rtt", "rw", "rwbt", "rx", "rz", "wl", "wr", "wx", "r", "a", "r+",
        "w++", "wbb", "wtb", "a+a", "Rb", "W", "A", "rt+t", "r+nc", "aRS", "rq", "a,ccs", "w,ccs=UTF-9", "bz", " z", "awx", "abb", "rnn", "rnc", "rSS", "rRR", "rU", "ww" };
    for (int i = 0; i < (int)(sizeof mode / sizeof *mode); i++) {
        char what[80]; WCHAR w[40]; int k = 0;
        do w[k] = (BYTE)mode[i][k]; while (mode[i][k++]);
#define MODE(fn, call) snprintf(what, sizeof what, fn " \"%s\"", mode[i]); make_file(); CALL(what, void *f = NULL; call; opened(f);)
        MODE("fopen", f = FN(void *, "fopen", const char *, const char *)(file_a, mode[i]))
        MODE("_wfopen", f = FN(void *, "_wfopen", const WCHAR *, const WCHAR *)(file_w, w))
        MODE("fopen_s", FN(int, "fopen_s", void **, const char *, const char *)(&f, file_a, mode[i]))
        MODE("_wfopen_s", FN(int, "_wfopen_s", void **, const WCHAR *, const WCHAR *)(&f, file_w, w))
    }
}
static int number_of(void *f) { return FN(int, "_fileno", void *)(f); }
static void streams(void)
{
    static const struct { int mode; const char *name; } to[] = { { 0x40000, "_O_U8TEXT" }, { 0x20000, "_O_U16TEXT" }, { 0x10000, "_O_WTEXT" }, { 0x4000, "_O_TEXT" } };
    char what[80];
#define OPEN(m) void *f = FN(void *, "fopen", const char *, const char *)(file_a, m)
#define TO FN(int, "_setmode", int, int)(number_of(f), to[i].mode)
#define GET1 say(FN(int, "fgetc", void *)(f)); FN(int, "fclose", void *)(f);
#define PUT1 say(FN(int, "fputs", const char *, void *)("xy", f)); FN(int, "fclose", void *)(f);
#define STREAM(name_, ...) make_file(); snprintf(what, sizeof what, name_ " %s", to[i].name); CALL(what, __VA_ARGS__)
    for (int i = 0; i < 4; i++) {
        STREAM("fgetc after _setmode", OPEN("r"); TO; GET1)
        STREAM("fputs after _setmode", OPEN("w"); TO; PUT1)
        STREAM("_setmode after _setmode", OPEN("r"); TO; SAY("%X", FN(int, "_setmode", int, int)(number_of(f), 0x8000)); FN(int, "fclose", void *)(f);)
        STREAM("fgetc after ccs and _setmode", OPEN("r,ccs=UTF-8"); TO; GET1)
        STREAM("fputs after ccs and _setmode", OPEN("w,ccs=UTF-8"); TO; PUT1)
        STREAM("_setmode after ccs and _setmode", OPEN("r,ccs=UTF-8"); TO; SAY("%X", FN(int, "_setmode", int, int)(number_of(f), 0x8000)); FN(int, "fclose", void *)(f);)
    }
    make_file();
    CALL("fgetc after _wfopen(ccs)", void *f = FN(void *, "_wfopen", const WCHAR *, const WCHAR *)(file_w, L"r,ccs=UTF-8"); GET1)
    CALL("fputs after _wfopen(ccs)", void *f = FN(void *, "_wfopen", const WCHAR *, const WCHAR *)(file_w, L"w,ccs=UTF-8"); PUT1)
    CALL("fgetc after fopen_s(ccs)", void *f = NULL; FN(int, "fopen_s", void **, const char *, const char *)(&f, file_a, "r,ccs=UTF-8"); GET1)
    CALL("getc after fopen(ccs)", OPEN("r,ccs=UTF-8"); say(FN(int, "getc", void *)(f)); FN(int, "fclose", void *)(f);)
    DeleteFileW(file_w);
}
static void files(void)
{
    char what[80];
    for (int m = -2; m < 18; m++) {
#define ACCESS(fn, T, path) snprintf(what, sizeof what, fn "(folder,%d)", m); CALL(what, say(FN(int, fn, const T *, int)(path, m));)
        ACCESS("_access", char, "C:\\") ACCESS("_waccess", WCHAR, L"C:\\") ACCESS("_access_s", char, "C:\\") ACCESS("_waccess_s", WCHAR, L"C:\\")
    }
    CALL("_wgetenv_s(&r,b,0,PATH)", size_t r = 5; WCHAR b[4]; say(FN(int, "_wgetenv_s", size_t *, WCHAR *, size_t, const WCHAR *)(&r, b, 0, L"PATH"));)
    CALL("_getdcwd(0,NULL,-1)", say((intptr_t)FN(char *, "_getdcwd", int, char *, int)(0, NULL, -1));)
    CALL("_wgetdcwd(0,NULL,-1)", say((intptr_t)FN(WCHAR *, "_wgetdcwd", int, WCHAR *, int)(0, NULL, -1));)
    CALL("_wgetcwd(NULL,-1)", say((intptr_t)FN(WCHAR *, "_wgetcwd", WCHAR *, int)(NULL, -1));)
    CALL("_chdrive(0)", say(FN(int, "_chdrive", int)(0));)
}
static void dates(void)
{
    static const struct { char letter, field; int value[6]; } date[] = { { 'm', 4, { 13, -2, 100, 1000, INT_MIN, INT_MAX } }, { 'b', 4, { 13, -1, -2, 100, INT_MIN, INT_MAX } }, { 'B', 4, { 13, -1, -2, 100, INT_MIN, INT_MAX } }, { 'd', 3, { 33, -1, 100, 1000, INT_MIN, INT_MAX } },
        { 'H', 2, { 25, -1, 100, 1000, INT_MIN, INT_MAX } }, { 'I', 2, { 25, -1, 100, 1000, INT_MIN, INT_MAX } }, { 'p', 2, { 25, -1, 100, 1000, INT_MIN, INT_MAX } }, { 'M', 1, { 61, -1, 100, 1000, INT_MIN, INT_MAX } }, { 'S', 0, { 62, -1, 100, 1000, INT_MIN, INT_MAX } },
        { 'a', 6, { 8, -1, 100, 1000, INT_MIN, INT_MAX } }, { 'A', 6, { 8, -1, 100, 7, INT_MIN, INT_MAX } }, { 'w', 6, { 8, -1, 100, 1000, INT_MIN, INT_MAX } }, { 'j', 7, { 367, -1, 1000, 5000, INT_MIN, INT_MAX } }, { 'U', 7, { 366, 367, -2, 1000, INT_MIN, INT_MAX } },
        { 'W', 7, { 366, 367, -1, 1000, INT_MIN, INT_MAX } }, { 'Y', 5, { -1902, 8101, 10000, -3000, INT_MIN, INT_MAX } }, { 'y', 5, { -1901, 8101, 10000, -3000, INT_MIN, INT_MAX } }, { 'c', 4, { 13, -1, -2, 100, INT_MIN, INT_MAX } }, { 'x', 4, { 12, 13, -1, 100, INT_MIN, INT_MAX } } };
    for (int i = 0; i < 6 * (int)(sizeof date / sizeof *date); i++) {
        const int field = date[i / 6].field, v = date[i / 6].value[i % 6];
        int t[13] = { 5, 4, 3, 2, 0, 70, 5, 1, 0 }; char what[80], f[3] = { '%', date[i / 6].letter, 0 }, b[40];
        t[field] = v;
        snprintf(what, sizeof what, "strftime(%s) of field %d = %d", f, field, v);
        CALL(what, say((int)FN(size_t, "strftime", char *, size_t, const char *, const void *)(b, 40, f, t));)
    }
}
static void no_handler(void) { if (GetProcAddress(dll, "_set_invalid_parameter_handler")) FN(void *, "_set_invalid_parameter_handler", void *)(NULL); }   /* msvcrt.dll has none */
static int child(int from)
{
    first = from; dll = LoadLibraryA(dll_name);
    AddVectoredExceptionHandler(1, veh);
    no_handler();
    if (!first) SetEnvironmentVariableA("PATH", "C:\\Windows");
    names(); modes(); streams(); files(); dates();
    if (!parts && !strcmp(dll_name, "ucrtbase")) {          /* the calls that end a program, with a handler */
        FN(void *, "_set_invalid_parameter_handler", void *)((void *)on_invalid);
        const LONG at = *place; handled = 1; first = number = 0; modes(); streams(); files(); dates(); *place = at;
    }
    fflush(stdout);
    ExitProcess(failures > 250 ? 250 : failures);
}
int main(int argc, char **argv)
{
    HANDLE map; SECURITY_ATTRIBUTES sa = { sizeof sa, NULL, TRUE };
    if (argc < 2) return 2;
    if (!strcmp(argv[1], "list")) {
        LONG at; place = &at; listing = 1; snprintf(dll_name, sizeof dll_name, "%s", argv[2]); dll = LoadLibraryA(dll_name); AddVectoredExceptionHandler(1, veh);
        no_handler();
        if (argc == 3 || argc == 4) { first = argc == 4 ? atoi(argv[3]) : 0; modes(); streams(); files(); dates(); fflush(stdout); ExitProcess(0); }
        int from = atoi(argv[3]), k = 0;
        for (int i = 4; i < argc; i++) for (int p = 0; p < PATS; p++, k++) if (k >= from) { printf("%d %s %d ", k, argv[i], p); fflush(stdout); out[0] = 0; one(argv[i], p); printf("=> %s\n", out); }
        fflush(stdout); ExitProcess(0);
    }
    snprintf(dll_name, sizeof dll_name, "%s", argv[1]);
    if (!strcmp(argv[argc - 1], "ends")) { part = atoi(argv[argc - 3]); parts = atoi(argv[argc - 2]); argc -= 3; }
    if (argc == 4) { map = (HANDLE)(ULONG_PTR)strtoul(argv[3], NULL, 10); place = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0); return child(atoi(argv[2])); }
    map = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL);
    place = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    int ended = 0;
    for (int from = 0; ; ) {
        char exe[MAX_PATH], cmd[2 * MAX_PATH]; STARTUPINFOA si = { .cb = sizeof si }; PROCESS_INFORMATION pi; DWORD code = 0;
        GetModuleFileNameA(NULL, exe, sizeof exe); snprintf(cmd, sizeof cmd, "\"%s\" %s %d %lu", exe, dll_name, from, (DWORD)(ULONG_PTR)map);
        if (parts) snprintf(cmd + strlen(cmd), 40, " %d %d ends", part, parts); fflush(stdout);
        if (!CreateProcessA(exe, cmd, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi)) { printf("FAIL no process\n"); return 1; }
        WaitForSingleObject(pi.hProcess, INFINITE); GetExitCodeProcess(pi.hProcess, &code); CloseHandle(pi.hThread); CloseHandle(pi.hProcess);
        if (code <= 250) { failures += code; break; }
        if (parts && code == 0xC0000409 && *place > from) { ended++; from = *place; continue; }
        failures++; printf("FAIL %s: call %ld ended the program: %08lX\n", dll_name, *place, code);
        if (*place <= from || ++ended == 40) { printf("... and no further\n"); break; }
        from = *place;
    }
    printf("%ld calls, %d ended, %d failures\n", *place, ended, failures);
    if (failures || (parts ? ended < 20 : *place < 100)) return 1;
    printf("TEST_CRT_UNASKED_1440 OK\n");
    return 0;
}
