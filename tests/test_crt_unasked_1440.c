/*
 * test_crt_unasked_1440: what ucrtbase.dll and msvcrt.dll must NOT do on their own authority: a forbidden argument Windows 11 was not asked
 * about ends no program (scans CRU-1 to CRU-6), and what it does where Windows was asked later (win-26100-q1440, run 25, sweep396). Every
 * call runs without a handler and gives the answer Titania gave before the recorded endings came in; a program that ends is an error.
 * "ENDS x" in the table: the program ends (C0000409), and with a handler the answer is x.
 *   ucrtbase | msvcrt          the calls of table[] and the lists below, in children that are started again behind a call that ended one
 *   ucrtbase <k> <n> ends     the calls that end the program, part k of n
 *   list <dll> <names...>      prints the lines of table[] for these functions (how it was made)
 *   list ucrtbase 0 deep <file with names>   the same for deep_table[]; build it with -DMOVED=74565 too: what differs then hangs on an address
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
    { "_o__findclose", "-1 e2|-1 e2|-1 e2|-1 e2|-1 e22|-1 e2|-1 e2|-1 e2|-1 e2|-1 e2" },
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
    { "_o__mkdir", "-1 e2|||-1 e2|||||-1 e2" },
    { "_o__mktemp", "0 e22|||0 e22|||||0 e22" },
    { "_o__mktemp_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__mktime64", "-1 e22|-1 e22|-1 e22|-1 e22|AV|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22" },
    { "_o__msize", "0|||0|||||0" },
    { "_o__putenv", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__putenv_s", "22 e22|||AV|||||22 e22" },
    { "_o__read", "|-1 e9|-1 e9||-1 e9|-1 e9|-1 e9|-1 e9||-1 e9" },
    { "_o__rmdir", "-1 e2|||-1 e2|||||-1 e2" },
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
    { "_o__unlink", "-1 e2|||-1 e2|||||-1 e2" },
    { "_o__waccess", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__waccess_s", "22 e22|||22 e22|||||22 e22" },
    { "_o__wasctime", "0 e22|0 e22|0 e22|0 e22|AV|0 e22|0 e22|0 e22|0 e22|0 e22" },
    { "_o__wasctime_s", "22 e22|22 e22|34 e34|22 e22|AV|22 e22|34 e34|22 e22|22 e22|34 e34" },
    { "_o__wchdir", "-1 e22|||-1 e22|||||-1 e22" },
    { "_o__wchmod", "-1 e2|||-1 e2|||||-1 e2" },
    { "_o__wcserror_s", "22 e22|22 e22|0|22 e22|AV|22 e22|0|0|22 e22|0" },
    { "_o__wcsicmp", "set e22|set e22|AV|set e22|AV|set e22|AV|0|set e22|AV" },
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
    { "_o_bsearch", "0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22" },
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
    { "_o_remove", "-1 e2|||-1 e2|||||-1 e2" },
    { "_o_rename", "-1 e2|||-1 e2|||||-1 e2" },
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
    { "_o_strtold", "returns e22|returns|AV|AV|AV|returns|AV|AV|AV|AV" },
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
    { "_wfopen \"r++\"", "ENDS NULL e22 h1", "open" },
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
    { "_getdcwd(0,NULL,-1)", "ENDS 0 e22 h1", "set" },
    { "_wgetdcwd(0,NULL,-1)", "ENDS 0 e22 h1", "set" },
    { "_wgetcwd(NULL,-1)", "ENDS 0 e22 h1", "set" },
    { "_write(-2,NULL,1)", "-1 e9", "-1 e9" },
    { "_o__write(-2,NULL,1)", "-1 e9", "" },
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
    { "strftime(%y) of field 5 = -1901", "ENDS 0 e22 h2", "2" },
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
    { "strftime(%y) of field 5 = -2147483648", "ENDS 0 e22 h2", "2" },
    { "strftime(%y) of field 5 = 2147483647", "ENDS 0 e22 h2", "2" },
    { "strftime(%c) of field 4 = -2147483648", "0 e22", "0 e22" },
    { "strftime(%c) of field 4 = 2147483647", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = -2147483648", "0 e22", "0 e22" },
    { "strftime(%x) of field 4 = 2147483647", "0 e22", "0 e22" },
};
/* what the same names leave behind for deep_pat[]: "result e<errno> h<calls of the handler> O=, P=<an out parameter, x: an address or more> B=x #<how many
 * other bytes of the buffer and the out parameters changed>.<hash of them>"; golden a76e23dba. "!": without a handler it ends or answers otherwise;
 * a~b: x64~x86; empty: recorded, or not the same twice (time, folder, descriptors 0 and 3), or a file's name was accepted (_o__chdrive(3) left errno 61 until 704592034 */
/* recorded since: sweep420 o.ucrtbase._o__fcvt_s.*, _o__strerror_s.* (no line end), _o_wcstombs_s.*, _o_mbstowcs_s.*, _o__splitpath_s.*, _o__mktemp*, _o__wmktemp*;
 * sweep394 none.* and handler.* of _mkdir, _rmdir, _unlink, remove, rename with NULL and _findclose(-1) (both tables) */
static const struct { const char *name, *text; } deep_table[] = {
    { "_o__access", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__access_s", "22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1||22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1||22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__aligned_malloc", "0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|set|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o__aligned_msize", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__aligned_offset_malloc", "0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|set|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o__aligned_offset_realloc", "|||||||||||||||||||||0 e22 h1||||||" },
    { "_o__aligned_realloc", "|||||||||||||||||||||0 e22 h1||||||" },
    { "_o__atodbl", "AV|AV|AV|AV|AV|AV|0 O=0~0 O=0 #4.1C18|0 O=0~0 O=0 #4.1C18|0 O=0~0 O=0 #4.1C18|0 O=0~0 O=0 #4.1C18|0 O=0~0 O=0 #4.1C18|AV|AV|AV|AV|0 #7.25BC|0 #7.25BC|AV|AV|AV|22 e22 h1 #7.25BC|22 e22 h1|AV|AV|AV|AV|0 O=0~0 O=0 #4.1C18|AV" },
    { "_o__atoflt", "AV|AV|AV|AV|AV|AV|0 O=0|0 O=0|0 O=0|0 O=0|0 O=0|AV|AV|AV|AV|0 #3.79EF|0 #3.79EF|AV|AV|AV|22 e22 h1 #3.79EF|22 e22 h1|AV|AV|AV|AV|0 O=0|AV" },
    { "_o__atoi64", "0|0|0|0|0|0|0|0|0|0|0|AV|AV|0|0|0|0|0|0|0|0|0 e22 h1|0|0|0|AV|0|0" },
    { "_o__cgets", "|||||||||||||||||||||0 e22 h1||||||" },
    { "_o__cgets_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__cgetws", "|||||||||||AV|AV|AV|AV|||AV|AV|||0 e22 h1||||AV||" },
    { "_o__cgetws_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|AV|AV|22 e22 h1 #2.5C6B|22 e22 h1 #2.5C6B|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__chdir", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__chdrive", "-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1|-1 e13 h1||-1 e13 h1|-1 e13 h1" },
    { "_o__close", "-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1" },
    { "_o__controlfp_s", "|||||||||||||||||||||22 e22 h1||||||" },
    { "_o__cputs", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__cputws", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__ctime32_s", "34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|34 e34 h1 #1.0000|22 e22 h1|22 e22 h1|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__ctime64_s", "34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|34 e34 h1 #1.0000|22 e22 h1|22 e22 h1|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__dup", "-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1" },
    { "_o__dup2", "-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1" },
    { "_o__dupenv_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|0 B=x|22 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o__ecvt_s", "0 O=1 P=0 #4.24D4|0 O=3 P=1 #4.A890|0 O=-3 P=1 #4.3385|0 O=1 P=0 #4.24D4|0 O=3 P=1 #4.A890|0 O=-3 P=1 #4.3385|0 O=1 P=0 #1.0000|0 O=3 P=1 #1.0000|0 O=-3 P=1 #1.0000|0 O=1 P=0 #1.0000|0 O=3 P=1 #1.0000|0 O=-3 P=1 #1.0000|0 O=1 P=0 #1.0000|0 O=3 P=1 #1.0000|0 O=-3 P=1 #1.0000|0 O=1 P=0 #1.0000|0 O=3 P=1 #1.0000|0 O=-3 P=1 #1.0000|0 O=1 P=0 #5.9959|0 O=3 P=1 #5.7191|0 O=-3 P=1 #5.4756|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__expand", "|||||||||||||||||||||0||||||" },
    { "_o__fcvt_s", "0 O=1 P=0 #5.9959|0 O=3 P=1 #7.18CD|0 O=-3 P=1 #2.5C6B|34 e34 h1 #1.0000|34 e34 h1 #1.0000|0 O=-3 P=1 #2.5C6B|0 O=1 P=0 #2.5C6B|0 O=3 P=1 #3.66DF|0 O=-3 P=1 #2.5C6B|0 O=1 P=0 #2.5C6B|0 O=3 P=1 #3.66DF|0 O=-3 P=1 #2.5C6B|0 O=1 P=0 #2.101E|0 O=3 P=1 #4.A890|0 O=-3 P=1 #2.5C6B|0 O=1 P=0 #2.101E|0 O=3 P=1 #4.A890|0 O=-3 P=1 #2.5C6B|0 O=1 P=0 #6.1690|0 O=3 P=1 #8.D7EB|0 O=-3 P=1 #2.32D7|34 e34 h1 #1.0000|34 e34 h1 #1.0000|0 O=-3 P=1 #2.32D7|22 e22 h1|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1" },
    { "_o__fdopen", "|||||||||||||||0 e22 h1||0 e22 h1|0 e22 h1||0 e22 h1||||||0 e22 h1|" },
    { "_o__fileno", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__findfirst32", "||||||||||||||||||||-1 e22 h1|-1 e22 h1||||||" },
    { "_o__findfirst64", "||||||||||||||||||||-1 e22 h1|-1 e22 h1||||||" },
    { "_o__findnext32", "||||||||||||||||||||-1 e22 h1|||||||" },
    { "_o__findnext64", "||||||||||||||||||||-1 e22 h1|||||||" },
    { "_o__fsopen", "||||||0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|||0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1||0 e22 h1|0 e22 h1|||||0 e22 h1|" },
    { "_o__fstat64", "||||||-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|-1 e9 h1 #55.4B2C|||-1 e9 h1 O=0 #48.EEB5~-1 e9 h1 O=0 #52.D238|-1 e9 h1 O=0 #48.EEB5~-1 e9 h1 O=0 #52.D238||-1 e22 h1|||||||" },
    { "_o__ftime64", "|||||||||||AV|AV|AV|AV|||AV|AV|||returns e22 h1||||AV||" },
    { "_o__ftime64_s", "|||||||||||AV|AV|AV|AV|||AV|AV|||22 e22 h1||||AV||" },
    { "_o__fullpath", "AV|AV|AV|AV|AV|AV|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|AV|AV|AV||set|AV|AV|AV|0 e34|0 e34|AV" },
    { "_o__gcvt_s", "0 #5.DF8D|0 #5.9579|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|0 #6.40DB|0 #7.C9E9|0 #7.8CCF|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|0 #6.E3EE|0 #7.1A11|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|!34 e34 h1 #1.0000|22 e22 h1|0 #10.8FF9|0 #10.81C1|22 e22 h1" },
    { "_o__get_daylight", "0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 O=0|0 O=0|0 O=0|0 O=0|0 O=0|AV|AV|AV|AV|0 #3.79EF|0 #3.79EF|AV|AV|0 #3.79EF|0 #3.79EF|22 e22 h1|0 #4.2C47|0 #4.2C47|0 #2.B8D6|AV|0 O=0|0 #3.79EF" },
    { "_o__get_doserrno", "0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 O=0|0 O=0|0 O=0|0 O=0|0 O=0|AV|AV|AV|AV|0 #3.79EF|0 #3.79EF|AV|AV|0 #3.79EF|0 #3.79EF|22 h1|0 #4.2C47|0 #4.2C47|0 #2.B8D6|AV|0 O=0|0 #3.79EF" },
    { "_o__get_dstbias", "0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 O=0|0 O=0|0 O=0|0 O=0|0 O=0|AV|AV|AV|AV|0 #3.79EF|0 #3.79EF|AV|AV|0 #3.79EF|0 #3.79EF|22 e22 h1|0 #4.2C47|0 #4.2C47|0 #2.B8D6|AV|0 O=0|0 #3.79EF" },
    { "_o__get_errno", "0 #3.5414|0 #3.5414|0 #3.5414|0 #3.5414|0 #3.5414|0 #3.5414|0 O=77|0 O=77|0 O=77|0 O=77|0 O=77|AV|AV|AV|AV|0 #3.5414|0 #3.5414|AV|AV|0 #3.5414|0 #3.5414|22 h1|0 #4.639A|0 #4.639A|0 #2.67E3|AV|0 O=77|0 #3.5414" },
    { "_o__get_fmode", "0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 O=0|0 O=0|0 O=0|0 O=0|0 O=0|AV|AV|AV|AV|0 #3.79EF|0 #3.79EF|AV|AV|0 #3.79EF|0 #3.79EF|22 e22 h1|0 #4.2C47|0 #4.2C47|0 #2.B8D6|AV|0 O=0|0 #3.79EF" },
    { "_o__get_osfhandle", "-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1" },
    { "_o__get_timezone", "0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 #3.79EF|0 O=0|0 O=0|0 O=0|0 O=0|0 O=0|AV|AV|AV|AV|0 #3.79EF|0 #3.79EF|AV|AV|0 #3.79EF|0 #3.79EF|22 e22 h1|0 #4.2C47|0 #4.2C47|0 #2.B8D6|AV|0 O=0|0 #3.79EF" },
    { "_o__get_tzname", "AV|AV|AV|AV|AV|AV|22 e22 h1 B=x|22 e22 h1 B=x|22 e22 h1 B=x|22 e22 h1 B=x|22 e22 h1 B=x|22 e22 h1 B=x|22 e22 h1 B=x|22 e22 h1 B=x|22 e22 h1 B=x|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1|22 e22 h1|22 e22 h1 O=x|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__getcwd", "0 e34|0 e34|0 e34|0 e34|0 e34|0 e34||||||AV|AV|AV|AV|||AV|AV|0 e34|0 e22 h1||0 e34|0 e34|0 e34|AV||0 e34" },
    { "_o__getdcwd", "|||||||||||||||||||||||||0 e22 h1||" },
    { "_o__gmtime64", "0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|AV|AV|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22 h1|0 e22|0 e22|0 e22|AV|0 e22|0 e22" },
    { "_o__gmtime64_s", "AV|AV|AV|AV|AV|AV|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|AV|AV|AV|AV|22 e22 #36.2FFD|22 e22 #36.2FFD|AV|AV|AV|22 e22 h1 #36.2FFD|22 e22 h1|AV|AV|AV|AV|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|AV" },
    { "_o__i64toa_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|0 #5.8334~AV|34 e34 h1 #3.6CF4~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|AV|AV|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1|22 e22 h1~AV|0 O=x~AV|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__i64tow_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|0 #8.6DC8~AV|34 e34 h1 #4.DF23~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|AV|AV|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1|22 e22 h1~AV|0 O=48~AV|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__isatty", "0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1|0 e9 h1||0 e9 h1|0 e9 h1|0 e9 h1||0 e9 h1|0 e9 h1" },
    { "_o__itoa_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|0 #5.8334|34 e34 h1 #3.6CF4|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1|22 e22 h1|0 O=x|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__itow_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|0 #8.6DC8|34 e34 h1 #4.DF23|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1|22 e22 h1|0 O=48|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__lfind", "|||||||||||0 e22 h1|0 e22 h1|||0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o__localtime64", "0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|AV|AV|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22 h1|0 e22|0 e22|0 e22|AV|0 e22|0 e22" },
    { "_o__localtime64_s", "AV|AV|AV|AV|AV|AV|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|AV|AV|AV|AV|22 e22 #36.2FFD|22 e22 #36.2FFD|AV|AV|AV|22 e22 h1 #36.2FFD|22 e22 h1|AV|AV|AV|AV|22 e22 O=-1 #28.64E8~22 e22 O=-1 #32.476B|AV" },
    { "_o__lsearch_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|0 e22 h1|0 e22 h1|AV|AV|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o__lseek", "-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1" },
    { "_o__ltoa_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|0 #5.8334|34 e34 h1 #3.6CF4|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1|22 e22 h1|0 O=x|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__ltow_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|0 #8.6DC8|34 e34 h1 #4.DF23|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1|22 e22 h1|0 O=48|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__makepath", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|returns|AV|AV|AV|AV|returns O=x|AV" },
    { "_o__makepath_s", "AV|AV|AV|AV|34 e34 h1 #9.DD37|34 e34 h1 #5.0A99|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|0 #8.4A63|22 e22 h1|22 e22 h1|0 #1.0000|0 #1.0000|0 #1.0000|AV|0 O=x|0 #1.0000" },
    { "_o__mbscat_s", "0 #7.2D8E|34 e34 h1 #3.D09E|0 #2.88D7|0 #2.88D7|0 #7.2D8E|0 #2.88D7|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__mbscmp", "AV|AV|AV|AV|AV|AV|-1|-1|-1|-1|-1|AV|AV|1|0|-1|0|1|1|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|-1|AV" },
    { "_o__mbscoll", "AV|AV|AV|AV|AV|AV|-1|-1|-1|-1|-1|AV|AV|1|0|-1|0|1|1|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|-1|AV" },
    { "_o__mbscpy_s", "0 #6.2D52|34 e34 h1 #3.74AD|0|0|0 #6.2D52|0|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__mbsicmp", "AV|AV|AV|AV|AV|AV|1|1|1|1|1|AV|AV|1|0|-1|0|-1|-1|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|1|AV" },
    { "_o__mbslwr_s", "0|0|0|0|0|0|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|AV|AV|AV|AV|0|0|AV|AV|0|22 e22 h1|22 e22 h1|0 #6.2EE7|22 e22 h1 #1.0000|0|AV|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0" },
    { "_o__mbsnbcat_s", "0 #4.CBD5|34 e34 h1 #3.D09E|0 #2.88D7|0 #2.88D7|0 #7.2D8E|0 #2.88D7|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__mbsnbcpy_s", "0 #3.4DB8|80 #2.0314|0|0|0 #6.2D52|0|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0 #1.0000|0 #1.0000|0 #1.0000|AV|0 O=x|0 #1.0000" },
    { "_o__mbsnbset_s", "0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0|22 e22 h1 #1.0000|0|AV|0|0" },
    { "_o__mbsnbset_s_l", "0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0|22 e22 h1 #1.0000|0|AV|0|0" },
    { "_o__mbsncat_s", "0 #4.CBD5|80 #2.88D7|0 #2.88D7|0 #2.88D7|0 #7.2D8E|0 #2.88D7|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0|22 e22 h1 #1.0000|0|AV|0|0" },
    { "_o__mbsncat_s_l", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0|22 e22 h1 #1.0000|0|AV|0|0" },
    { "_o__mbsncpy_s", "0 #3.4DB8|80 #2.0314|0|0|0 #6.2D52|0|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__mbsnset_s", "0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0|22 e22 h1 #1.0000|0|AV|0|0" },
    { "_o__mbsnset_s_l", "0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0|22 e22 h1 #1.0000|0|AV|0|0" },
    { "_o__mbsset_s", "0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0 #8.7470|22 e22 h1 #1.0000|0 #1.0000|AV|0 O=0 P=0 #112.940D~0 O=0 P=0 #120.04E0|0 #1.0000" },
    { "_o__mbsset_s_l", "0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 #1.1260|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0 #8.7470|22 e22 h1 #1.0000|0 #1.0000|AV|0 O=0 P=0 #112.940D~0 O=0 P=0 #120.04E0|0 #1.0000" },
    { "_o__mbstrnlen", "1|1|1|1|1|1|-1 e22 h1~128|-1 e22 h1~128|-1 e22 h1~128|-1 e22 h1~128|-1 e22 h1~128|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~6|-1 e22 h1~1|-1 e22 h1~1|-1 e22 h1~1|-1 e22 h1~6|-1 e22 h1~1|1|0|-1 e22 h1|8|5|1|-1 e22 h1~AV|-1 e22 h1~128|1" },
    { "_o__mbstrnlen_l", "AV|AV|AV|AV|AV|AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|-1 e22 h1~AV|1|0|-1 e22 h1|8|5|1|-1 e22 h1~AV|-1 e22 h1~128|1" },
    { "_o__mbsupr_s", "0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0|0|0|0|0|AV|AV|AV|AV|0 #1.2753|0 #1.2753|AV|AV|0 #1.2753|22 e22 h1|22 e22 h1|0 #2.7DAD|22 e22 h1 #1.0000|0 #1.2753|AV|0|0 #1.2753" },
    { "_o__mkdir", "|||||||||||||||||||||-1 e2||||||" },
    { "_o__mktemp", "0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 O=x|0 e22 h1 O=x|0 e22 h1 O=x|0 e22 h1 O=x|0 e22 h1 O=x|AV|AV|AV|AV|0 e22 h1 #1.0000|0 e22 h1 #1.0000|AV|AV|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1|set #6.9D8C|set #6.9D8C|0 e22 h1 #1.0000|AV|0 e22 h1 O=x|0 e22 h1 #1.0000" },
    { "_o__mktemp_s", "22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1 O=x|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0 #6.9D8C|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__mktime64", "-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|AV|AV|-1 e22|AV|-1 e22|-1 e22|-1 e22|AV|-1 e22|-1 e22|-1 e22 h1|-1 e22|-1 e22|-1 e22|AV|-1 e22|-1 e22" },
    { "_o__msize", "|||||||||||||||||||||0||||||" },
    { "_o__putenv", "-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|AV|AV|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22 h1|-1 e22|-1 e22|-1 e22|AV|-1 e22|-1 e22" },
    { "_o__putenv_s", "AV|AV|AV|AV|AV|AV|0|0|0|0|0|AV|AV|0|0|0|0|0|0|AV|22 e22 h1|22 e22 h1|AV|AV|AV|AV|0|AV" },
    { "_o__read", "-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1" },
    { "_o__rmdir", "|||||||||||||||||||||-1 e2||||||" },
    { "_o__searchenv_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|2 e2 #1.0000|2 e2 #1.0000|22 e22 h1|AV|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__set_fmode", "22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__setmode", "-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1|-1 e22 h1||-1 e22 h1|-1 e22 h1|-1 e22 h1||-1 e22 h1|-1 e22 h1" },
    { "_o__splitpath", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV" },
    { "_o__stat64", "|||||||||||||||||||||-1 e22 h1 O=0 #48.EEB5~-1 e22 h1 O=0 #52.D238||||||" },
    { "_o__strdate_s", "0 #9.C81A|34 e34 h1 #1.0000|0 #9.C81A|34 e34 h1 #1.0000|0 #9.C81A|34 e34 h1 #1.0000|0 O=x #1.34F2~0 O=x #5.862B|0 O=x #1.34F2~0 O=x #5.862B|0 O=x #1.34F2~0 O=x #5.862B|0 O=x #1.34F2~0 O=x #5.862B|0 O=x #1.34F2~0 O=x #5.862B|AV|AV|AV|AV|0 #9.C81A|0 #9.C81A|AV|AV|0 #9.C81A|22 e22 h1|22 e22 h1|0 #8.B25F|34 e34 h1 #1.0000|0 #9.C81A|AV|0 O=x #1.34F2~0 O=x #5.862B|0 #9.C81A" },
    { "_o__strerror_s", "0 #9.3B1E|0 #2.0314|0 #9.0070|0 #2.D94B|0 #9.3B1E|0 #5.5978|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|0 #10.A84B|22 e22 h1|22 e22 h1|0 #8.1AB3|0 #5.170D|0 #9.0B7E|AV|0 O=x #6.249E~0 O=x #10.0C12|0 #14.FD48" },
    { "_o__stricmp", "AV|AV|AV|AV|AV|AV|25~1|25~1|25~1|25~1|25~1|AV|AV|98~1|0|-98~-1|0|-25~-1|-25~-1|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|25~1|AV" },
    { "_o__stricoll", "AV|AV|AV|AV|AV|AV|25|25|25|25|25|AV|AV|98|0|-98|0|-25|-25|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|25|AV" },
    { "_o__strlwr_s", "0|0|0|0|0|0|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|AV|AV|0|0|0|0|0|0|0|22 e22 h1|22 e22 h1|0 #6.2EE7|22 e22 h1 #1.0000|0|AV|0 O=x P=x #112.C6A3~0 O=x P=x #120.55B6|0" },
    { "_o__strncoll", "AV|AV|AV|AV|AV|AV|-1|-1|-1|-1|-1|AV|AV|1|0|-1|0|1|1|0|set e22 h1|set e22 h1|0|0|0|0|0|0" },
    { "_o__strnicmp", "set e22 h1~AV|set e22 h1~AV|set e22 h1~AV|set e22 h1~AV|set e22 h1~AV|set e22 h1~AV|25~1|25~1|25~1|25~1|25~1|AV|AV|98~1|0|-98~-1|0|set e22 h1~-1|set e22 h1~-1|0|set e22 h1|set e22 h1|0|0|0|0|0|0" },
    { "_o__strnicoll", "AV|AV|AV|AV|AV|AV|25|25|25|25|25|AV|AV|98|0|-98|0|-25|-25|0|set e22 h1|set e22 h1|0|0|0|0|0|0" },
    { "_o__strnset_s", "||||||0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0|22 e22 h1 #1.0000|0|AV|0|0" },
    { "_o__strset_s", "||||||0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.4932~0 O=x P=x #120.E194|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|0 O=x P=x #112.C603~0 O=x P=x #120.8EE4|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|0 #8.7470|22 e22 h1 #1.0000|0 #1.0000|AV|0 O=0 P=0 #112.940D~0 O=0 P=0 #120.04E0|0 #1.0000" },
    { "_o__strtime_s", "0 #9.5615|34 e34 h1 #1.0000|0 #9.5615|34 e34 h1 #1.0000|0 #9.5615|34 e34 h1 #1.0000|0 O=x #1.34F2~0 O=x #5.E8D4|0 O=x #1.34F2~0 O=x #5.E8D4|0 O=x #1.34F2~0 O=x #5.E8D4|0 O=x #1.34F2~0 O=x #5.E8D4|0 O=x #1.34F2~0 O=x #5.E8D4|AV|AV|AV|AV|0 #9.5615|0 #9.5615|AV|AV|0 #9.5615|22 e22 h1|22 e22 h1|0 #8.E4BB|34 e34 h1 #1.0000|0 #9.5615|AV|0 O=x #1.34F2~0 O=x #5.E8D4|0 #9.5615" },
    { "_o__strtoi64", "AV|AV|AV|AV|AV|AV|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|AV|AV|0 e22 h1 O=x|0 e22 h1 O=x|AV|0 e22 h1|0 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o__strtoui64", "AV|AV|AV|AV|AV|AV|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|AV|AV|0 e22 h1 O=x|0 e22 h1 O=x|AV|0 e22 h1|0 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o__strupr_s", "0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0|0|0|0|0|AV|AV|AV|AV|0 #1.2753|0 #1.2753|AV|AV|0 #1.2753|22 e22 h1|22 e22 h1|0 #2.7DAD|22 e22 h1 #1.0000|0 #1.2753|AV|0|0 #1.2753" },
    { "_o__ui64toa_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|0 #5.8334~AV|34 e34 h1 #3.6CF4~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|AV|AV|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1|22 e22 h1~AV|0 O=x~AV|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__ui64tow_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|0 #8.6DC8~AV|34 e34 h1 #4.DF23~AV|22 e22 h1 #1.0000~AV|22 e22 h1 #1.0000~AV|AV|AV|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1 O=x~22 e22 h1 #1.0000|22 e22 h1|22 e22 h1~AV|0 O=48~AV|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__ultoa_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|0 #5.8334|34 e34 h1 #3.6CF4|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1|22 e22 h1|0 O=x|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__ultow_s", "AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|0 #8.6DC8|34 e34 h1 #4.DF23|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1|22 e22 h1|0 O=48|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__umask_s", "22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1||22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__unlink", "|||||||||||||||||||||-1 e2||||||" },
    { "_o__waccess", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__waccess_s", "22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1||22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1||22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__wasctime", "0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|AV|AV|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|AV|0 e22 h1|0 e22 h1" },
    { "_o__wasctime_s", "34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|34 e34 h1 #1.0000|22 e22 h1|22 e22 h1|34 e34 h1 #2.5C6B|34 e34 h1 #2.5C6B|34 e34 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__wchdir", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__wcserror_s", "0 #18.299B|0 #4.430A|0 #18.299B|0 #4.430A|0 #18.299B|0 #10.A475|0 O=x #30.8FBF~0 O=x #34.C0EB|0 O=x #24.DE7A~0 O=x #28.45E3|0 O=x #30.8FBF~0 O=x #34.C0EB|0 O=x #24.DE7A~0 O=x #28.45E3|0 O=x #24.DE7A~0 O=x #28.45E3|AV|AV|AV|AV|0 #30.43DE|0 #30.43DE|AV|AV|0 #16.B691|22 e22 h1|22 e22 h1|0 #18.DAD8|0 #9.CDEE|0 #8.B7A9|AV|0 O=x #10.F05F~0 O=x #14.40A1|0 #16.B691" },
    { "_o__wcsicmp", "AV|AV|AV|AV|AV|AV|23033|23033|23033|23033|23033|AV|AV|25088|98|-25088|-98|2055|-23033|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|-2055|AV" },
    { "_o__wcsicoll", "AV|AV|AV|AV|AV|AV|23033|23033|23033|23033|23033|AV|AV|25088|98|-25088|-98|2055|-23033|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|-2055|AV" },
    { "_o__wcslwr_s", "0|0|0|0|0|0|0|0|0|0|0|AV|AV|AV|AV|0|0|AV|AV|0|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1 #2.5C6B|22 e22 h1 #2.5C6B|0 #6.CD24|AV|0|0" },
    { "_o__wcsnset_s", "||||||0 O=x P=x #112.DBEF~0 O=x P=x #120.1BA7|0 O=x P=x #112.3B0E~0 O=x P=x #120.4103|0 O=x P=x #112.DBEF~0 O=x P=x #120.1BA7|0 O=x P=x #112.3B0E~0 O=x P=x #120.4103|0 O=x P=x #112.3B0E~0 O=x P=x #120.4103|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #2.5C6B|22 e22 h1 #2.5C6B|0|AV|0|0" },
    { "_o__wcsset_s", "||||||0 O=x P=x #112.DBEF~0 O=x P=x #120.1BA7|0 O=x P=x #112.3B0E~0 O=x P=x #120.4103|0 O=x P=x #112.DBEF~0 O=x P=x #120.1BA7|0 O=x P=x #112.3B0E~0 O=x P=x #120.4103|0 O=x P=x #112.3B0E~0 O=x P=x #120.4103|AV|AV|AV|AV|0 #1.07B9|0 #1.07B9|AV|AV|0 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #15.EA9F|22 e22 h1 #8.7470|0 #8.E8E1|AV|0 O=0 P=0 #112.940D~0 O=0 P=0 #120.04E0|0 #1.0000" },
    { "_o__wcstoi64", "AV|AV|AV|AV|AV|AV|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|AV|AV|0 e22 h1 O=x|0 e22 h1 O=x|AV|0 e22 h1|0 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o__wcsupr_s", "0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0 #1.2753|0|0|0|0|0|AV|AV|AV|AV|0 #1.2753|0 #1.2753|AV|AV|0 #1.2753|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1 #2.5C6B|22 e22 h1 #2.5C6B|0 #2.185D|AV|0|0 #1.2753" },
    { "_o__wctime32", "set|set|set|set|set|set|set|set|set|set|set|AV|AV|set|set|set|set|set|set|set|set|0 e22 h1|set|set|set|AV|set|set" },
    { "_o__wctime64", "0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|AV|AV|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22|0 e22 h1|0 e22|0 e22|0 e22|AV|0 e22|0 e22" },
    { "_o__wctime64_s", "34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|34 e34 h1 #1.0000|22 e22 h1|22 e22 h1|34 e34 h1 #2.5C6B|34 e34 h1 #2.5C6B|34 e34 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__wctomb_l", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|1 #1.05BE|AV|0|1 #1.072B|1 #1.02DF|1 #1.072B|-1 e42|-1 e42|1 #1.16F8" },
    { "_o__wfdopen", "|||||||||||||||0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1||0 e22 h1||||||0 e22 h1|" },
    { "_o__wfindfirst32", "||||||||||||||||||||-1 e22 h1|-1 e22 h1||||||" },
    { "_o__wfindfirst64", "||||||||||||||||||||-1 e22 h1|-1 e22 h1||||||" },
    { "_o__wfindnext64", "||||||||||||||||||||-1 e22 h1|||||||" },
    { "_o__wfopen", "|||||||||||||||0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1||0 e22 h1|0 e22 h1||||0 e22 h1|0 e22 h1|" },
    { "_o__wfopen_s", "||||||||||||||||||||22 e22 h1 B=x|22 e22 h1|||||22 e22 h1 O=0|" },
    { "_o__wfullpath", "AV|AV|AV|AV|AV|AV|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|0 e34|AV|AV|AV||set|AV|AV|AV|0 e34|0 e34|AV" },
    { "_o__wgetcwd", "0 e34|0 e34|0 e34|0 e34|0 e34|0 e34||||||AV|AV|AV|AV|||AV|AV|0 e34|0 e22 h1||0 e34|0 e34|0 e34|AV||0 e34" },
    { "_o__wgetdcwd", "|||||||||||||||||||||||||0 e22 h1||" },
    { "_o__wgetenv_s", "AV|AV|AV|AV|AV|AV|||34 O=129 #1.0000|34 O=129 #1.0000|34 O=129 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #5.E15B~22 e22 h1 #1.0000|22 e22 h1 #5.E15B~22 e22 h1 #1.0000|22 e22 h1|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #4.588E~22 e22 h1 #2.B8D6|AV|22 e22 h1 O=0|22 e22 h1 #5.E15B~22 e22 h1 #1.0000" },
    { "_o__wmakepath", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|returns|AV|AV|AV|AV|returns O=x~returns O=x #2.67FD|AV" },
    { "_o__wmakepath_s", "AV|AV|AV|AV|34 e34 h1 #16.526D|34 e34 h1 #8.E911|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|34 e34 h1 #17.D8ED|22 e22 h1|22 e22 h1|0 #2.5C6B|0 #2.5C6B|0 #1.0000|AV|0 O=x|0 #1.0000" },
    { "_o__wmkdir", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__wmktemp", "0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 O=x|0 e22 h1 O=x|0 e22 h1 O=x|0 e22 h1 O=x|0 e22 h1 O=x|AV|AV|AV|AV|0 e22 h1 #1.0000|0 e22 h1 #1.0000|AV|AV|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1|0 e22 h1 #2.5C6B|0 e22 h1 #2.5C6B|set #6.7937|AV|0 e22 h1 O=x|0 e22 h1 #1.0000" },
    { "_o__wmktemp_s", "22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1 O=x|22 e22 h1 O=x|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #2.5C6B|22 e22 h1 #2.5C6B|0 #6.7937|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o__wputenv", "-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|AV|AV|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22|-1 e22 h1|-1 e22|-1 e22|-1 e22|AV|-1 e22|-1 e22" },
    { "_o__wputenv_s", "AV|AV|AV|AV|AV|AV|0|0|0|0|0|AV|AV|0|0|0|0|0|0|AV|22 e22 h1|22 e22 h1|AV|AV|AV|AV|0|AV" },
    { "_o__wremove", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__wrename", "||||||||||||||||||||-1 e22 h1|-1 e22 h1||||||" },
    { "_o__write", "-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1|-1 e9 h1||-1 e9 h1|-1 e9 h1" },
    { "_o__wrmdir", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o__wsearchenv_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|||22 e22 h1|AV|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__wsplitpath", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV" },
    { "_o__wstat64", "||||||||||||||||||||-1 e22 h1|-1 e22 h1 O=0 #48.EEB5~-1 e22 h1 O=0 #52.D238||||||" },
    { "_o__wstrdate_s", "0 #16.27D2|34 e34 h1 #1.0000|0 #16.27D2|34 e34 h1 #1.0000|0 #16.27D2|34 e34 h1 #1.0000|0 O=x #10.72E8~0 O=x #14.92C3|0 O=x #10.72E8~0 O=x #14.92C3|0 O=x #10.72E8~0 O=x #14.92C3|0 O=x #10.72E8~0 O=x #14.92C3|0 O=x #10.72E8~0 O=x #14.92C3|AV|AV|AV|AV|0 #16.27D2|0 #16.27D2|AV|AV|0 #16.27D2|22 e22 h1|22 e22 h1|0 #18.D20F|34 e34 h1 #2.5C6B|0 #8.CF5B|AV|0 O=x #10.72E8~0 O=x #14.92C3|0 #16.27D2" },
    { "_o__wstrtime_s", "0 #16.6B0D|34 e34 h1 #1.0000|0 #16.6B0D|34 e34 h1 #1.0000|0 #16.6B0D|34 e34 h1 #1.0000|0 O=x #10.91CC~0 O=x #14.E50A|0 O=x #10.91CC~0 O=x #14.E50A|0 O=x #10.91CC~0 O=x #14.E50A|0 O=x #10.91CC~0 O=x #14.E50A|0 O=x #10.91CC~0 O=x #14.E50A|AV|AV|AV|AV|0 #16.6B0D|0 #16.6B0D|AV|AV|0 #16.6B0D|22 e22 h1|22 e22 h1|0 #18.1157|34 e34 h1 #2.5C6B|0 #8.8CD5|AV|0 O=x #10.91CC~0 O=x #14.E50A|0 #16.6B0D" },
    { "_o__wtoi", "0|0|0|0|0|0|0|0|0|0|0|AV|AV|0|0|0|0|0|0|0|0|0 e22 h1|0|0|0|AV|0|0" },
    { "_o__wtoi64", "0|0|0|0|0|0|0|0|0|0|0|AV|AV|0|0|0|0|0|0|0|0|0 e22 h1|0|0|0|AV|0|0" },
    { "_o__wtol", "0|0|0|0|0|0|0|0|0|0|0|AV|AV|0|0|0|0|0|0|0|0|0 e22 h1|0|0|0|AV|0|0" },
    { "_o__wunlink", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o_asctime", "0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|AV|AV|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1||0 e22 h1|0 e22 h1|0 e22 h1|AV|0 e22 h1|0 e22 h1" },
    { "_o_asctime_s", "34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|34 e34 h1 #1.0000|22 e22 h1|22 e22 h1|34 e34 h1 #1.0000|34 e34 h1 #1.0000|34 e34 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o_atoi", "0|0|0|0|0|0|0|0|0|0|0|AV|AV|0|0|0|0|0|0|0|0|0 e22 h1|0|0|0|AV|0|0" },
    { "_o_atol", "0|0|0|0|0|0|0|0|0|0|0|AV|AV|0|0|0|0|0|0|0|0|0 e22 h1|0|0|0|AV|0|0" },
    { "_o_bsearch", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|0 e22 h1|0 e22 h1|AV|AV|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o_fclose", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o_feof", "|||||||||||||||||||||0 e22 h1||||||" },
    { "_o_ferror", "|||||||||||||||||||||0 e22 h1||||||" },
    { "_o_fgetc", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o_fgets", "|||||||||||||||||||0 e22 h1|||0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o_fopen", "|||||||||||||||0 e22 h1||0 e22 h1|0 e22 h1||0 e22 h1|0 e22 h1|||||0 e22 h1|" },
    { "_o_fopen_s", "||||||||||||||||||||22 e22 h1 B=x|22 e22 h1|||||22 e22 h1 O=0|" },
    { "_o_fputs", "||||||||||||||||||||-1 e22 h1|||||||" },
    { "_o_fread", "||||||||||||||||||||||0|0|0|0|0|0" },
    { "_o_freopen", "|||||||||||||||||||0 e22 h1|||0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o_fseek", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o_ftell", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o_fwrite", "||||||||||||||||||||||0|0|0|0|0|0" },
    { "_o_getenv", "set|set|set|set|set|set|set|set|set|set|set|AV|AV|set|set|set|set|set|set|set|set|0 e22 h1|0|0|set|AV|set|set" },
    { "_o_getenv_s", "AV|AV|AV|AV|AV|AV|34 O=65 #1.0000|34 O=65 #1.0000|0 O=7 #6.2D52|34 O=7 #1.0000|34 O=7 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #7.25BC~22 e22 h1 #3.79EF|22 e22 h1 #7.25BC~22 e22 h1 #3.79EF|22 e22 h1|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #4.588E~22 e22 h1 #2.B8D6|AV|22 e22 h1 O=0|22 e22 h1 #7.25BC~22 e22 h1 #3.79EF" },
    { "_o_mblen", "1|1|1|1|1|1|1|1|1|1|1|AV|AV|1|1|1|1|1|1|1|0|0|1|1|1|AV|1|1" },
    { "_o_mbsrtowcs", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|-1 e22 h1||AV|AV|AV|0|AV|AV" },
    { "_o_mbstowcs", "AV|AV|AV|AV|AV|AV|1 O=97|1 O=97|1 O=97|1 O=97|1 O=97|AV|AV|AV|AV|3 #3.E510|1|AV|AV|0|-1 e22 h1|128|0|0|0|0|0|0" },
    { "_o_mbstowcs_s", "AV|AV|AV|AV|AV|AV|0 O=7 #11.DB75|34 e34 h1 O=0 #4.E510|0 O=2|0 O=2|0 O=2|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #5.E15B~22 e22 h1 #1.0000|22 e22 h1 #5.E15B~22 e22 h1 #1.0000|0 O=x|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #4.588E~22 e22 h1 #2.B8D6|AV|22 e22 h1 O=0|22 e22 h1 #5.E15B~22 e22 h1 #1.0000" },
    { "_o_memcpy_s", "0 #2.74AD|34 e34 h1 #2.B8D6|34 e34 h1 #9.45C0|0|34 e34 h1 #9.45C0|34 e34 h1 #5.1F91|AV|AV|AV|AV|AV|AV|AV|AV|AV|||AV|AV|22 e22 h1 #9.45C0|34 e34 h1|22 e22 h1|0|0|0|0|0|0" },
    { "_o_puts", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o_qsort", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV||returns|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1" },
    { "_o_qsort_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|returns e22 h1|returns|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1|returns e22 h1" },
    { "_o_rand_s", "|||||||||||AV|AV|AV|AV|||AV|AV|||returns e22 h1||||AV||" },
    { "_o_remove", "|||||||||||||||||||||-1 e2||||||" },
    { "_o_rename", "||||||||||||||||||||-1 e2|-1 e2||||||" },
    { "_o_rewind", "|||||||||||||||||||||returns e22 h1||||||" },
    { "_o_setvbuf", "|||||||||||||||||||||-1 e22 h1||||||" },
    { "_o_strcat_s", "0 #7.2D8E|34 e34 h1 #3.D09E|0 #2.88D7|0 #2.88D7|0 #7.2D8E|0 #2.88D7|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1||22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o_strcoll", "AV|AV|AV|AV|AV|AV|-1|-1|-1|-1|-1|AV|AV|1|0|-1|0|1|1|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|-1|AV" },
    { "_o_strcpy_s", "0 #6.2D52|34 e34 h1 #3.74AD|0|0|0 #6.2D52|0|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #1.0000|22 e22 h1 #1.0000|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o_strerror_s", "0 #10.A84B|0 #3.F77A|0 #10.A84B|0 #3.F77A|0 #10.A84B|0 #6.9A7F|0 O=x #11.C9A1~0 O=x #15.E6AF|0 O=x #8.BE9A~0 O=x #12.3080|0 O=x #11.C9A1~0 O=x #15.E6AF|0 O=x #8.BE9A~0 O=x #12.3080|0 O=x #8.BE9A~0 O=x #12.3080|AV|AV|AV|AV|0 #16.E300|0 #16.E300|AV|AV|0 #9.3D81|22 e22 h1|22 e22 h1|0 #8.AB92|0 #5.876F|0 #9.3D81|AV|0 O=x #1.34F2~0 O=x #5.B5F9|0 #9.3D81" },
    { "_o_strftime", "AV|AV|AV|AV|6 #6.2D52|1|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|0 e22 h1 #1.0000|0 e22 h1|0 e22 h1|0 e22 h1 #1.0000|0 e22 h1 #1.0000|0 e22 h1 #1.0000|AV|0 e22 h1 O=x|0 e22 h1 #1.0000" },
    { "_o_strncat_s", "0 #4.CBD5|80 #2.88D7|0 #2.88D7|0 #2.88D7|0 #7.2D8E|0 #2.88D7|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0|0|0|0|0|0" },
    { "_o_strncpy_s", "0 #3.4DB8|80 #2.0314|0|0|0 #6.2D52|0|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0 #1.0000|0 #1.0000|0 #1.0000|AV|0 O=x|0 #1.0000" },
    { "_o_strtod", "AV|AV|AV|AV|AV|AV|returns B=x|returns B=x|returns B=x|returns B=x|returns B=x|AV|AV|returns B=x|returns B=x|AV|AV|returns O=x|returns O=x|AV|returns|!returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_strtof", "AV|AV|AV|AV|AV|AV|returns B=x|returns B=x|returns B=x|returns B=x|returns B=x|AV|AV|returns B=x|returns B=x|AV|AV|returns O=x|returns O=x|AV|returns|returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_strtok_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|set B=x|set B=x|0 e22 h1|0 e22 h1|AV|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o_strtol", "AV|AV|AV|AV|AV|AV|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|AV|AV|0 e22 h1 O=x|0 e22 h1 O=x|AV|0 e22 h1|0 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_strtoul", "AV|AV|AV|AV|AV|AV|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|AV|AV|0 e22 h1 O=x|0 e22 h1 O=x|AV|0 e22 h1|0 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_tmpfile_s", "0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|0 O=x|0 O=x|0 O=x|0 O=x|0 O=x|AV|AV|AV|AV|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|22 e22 h1|0 B=x|0 B=x|0 B=x|AV|0 O=x|0 B=x" },
    { "_o_ungetc", "||||||||||||||||||||-1 e22 h1|||||||" },
    { "_o_wcscat_s", "0 #8.20BC|34 e34 h1 #5.F5C4|0 #13.1EC8|34 e34 h1 #4.39F8|0 #8.20BC|34 e34 h1 #10.A40F|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #2.5C6B|22 e22 h1 #2.5C6B|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o_wcscoll", "AV|AV|AV|AV|AV|AV|1|1|1|1|1|AV|AV|1|1|-1|-1|1|-1|AV|set e22 h1|set e22 h1|AV|AV|AV|AV|-1|AV" },
    { "_o_wcscpy_s", "0 #7.19CC|34 e34 h1 #5.A65B|0 #11.DB75|34 e34 h1 #4.E510|0 #7.19CC|34 e34 h1 #10.4453|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|22 e22 h1 #2.5C6B|22 e22 h1 #2.5C6B|22 e22 h1 #1.0000|AV|22 e22 h1 O=x|22 e22 h1 #1.0000" },
    { "_o_wcsftime", "AV|AV|AV|AV|3 #7.19CC|0 e34 #1.0000|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|0 e22 h1 #1.0000|0 e22 h1|0 e22 h1|0 e22 h1 #2.5C6B|0 e22 h1 #2.5C6B|0 e22 h1 #1.0000|AV|0 e22 h1 O=x|0 e22 h1 #1.0000" },
    { "_o_wcsncat_s", "0 #8.20BC|80 #4.2424|0 #13.1EC8|34 e34 h1 #4.39F8|0 #8.20BC|34 e34 h1 #10.A40F|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0|0|0|0|0|0" },
    { "_o_wcsncpy_s", "0 #7.19CC|80 #5.4729|0 #11.DB75|0 #3.7D34|0 #7.19CC|34 e34 h1 #10.4453|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1|22 e22 h1|0 #2.5C6B|0 #2.5C6B|0 #1.0000|AV|0 O=x|0 #1.0000" },
    { "_o_wcsrtombs", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|-1 e22 h1|AV|AV|AV|AV|0|AV|AV" },
    { "_o_wcstod", "AV|AV|AV|AV|AV|AV|returns B=x|returns B=x|returns B=x|returns B=x|returns B=x|AV|AV|returns B=x|returns B=x|AV|AV|returns O=x|returns O=x|AV|returns|!returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_wcstof", "AV|AV|AV|AV|AV|AV|returns B=x|returns B=x|returns B=x|returns B=x|returns B=x|AV|AV|returns B=x|returns B=x|AV|AV|returns O=x|returns O=x|AV|returns|returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_wcstok_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|set B=x|set B=x|0 e22 h1|0 e22 h1|AV|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1|0 e22 h1" },
    { "_o_wcstol", "AV|AV|AV|AV|AV|AV|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|AV|AV|0 e22 h1 O=x|0 e22 h1 O=x|AV|0 e22 h1|0 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_wcstombs", "AV|AV|AV|AV|AV|AV|1 O=x|1 O=x|1 O=x|1 O=x|1 O=x|AV|AV|AV|AV|-1 e42|3 #2.74AD|-1 e42|-1 e42|0|-1 e22 h1|-1 e42|0|0|0|0|0|0" },
    { "_o_wcstombs_s", "AV|AV|AV|AV|AV|AV|42 e42 O=0 #1.0000|42 e42 O=0 #1.0000|0 O=5 #4.16D2|34 e34 h1 O=0 #3.74AD|80 O=3 #1.8A60|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #5.E15B~22 e22 h1 #1.0000|22 e22 h1 #5.E15B~22 e22 h1 #1.0000|0 O=x|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #8.7470~22 e22 h1 #4.2C47|22 e22 h1 #4.588E~22 e22 h1 #2.B8D6|AV|22 e22 h1 O=0|22 e22 h1 #5.E15B~22 e22 h1 #1.0000" },
    { "_o_wcstoul", "AV|AV|AV|AV|AV|AV|0 B=x|0 B=x|0 B=x|0 B=x|0 B=x|AV|AV|0 B=x|0 B=x|AV|AV|0 e22 h1 O=x|0 e22 h1 O=x|AV|0 e22 h1|0 e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o_wctomb", "1 #1.05BE|1 #1.07B9|1 #1.05BE|1 #1.07B9|1 #1.05BE|1 #1.0F72|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|-1 e42|1 #1.05BE|1 #1.0000|0|1 #1.072B|1 #1.02DF|1 #1.072B|-1 e42|-1 e42|1 #1.16F8" },
    { "_o_wctomb_s", "22 e22 h1 #4.075E~AV|22 e22 h1 #4.075E~42 e42 #4.075E|22 e22 h1 #4.075E~42 e42 #4.075E|22 e22 h1 #4.075E~AV|22 e22 h1 #4.075E~42 e42 #4.075E|22 e22 h1 #4.075E~42 e42 #4.075E|42 e42 O=-1|42 e42 O=-1|42 e42 O=-1|42 e42 O=-1|42 e42 O=-1|AV|AV|AV|AV|42 e42 #4.075E|42 e42 #4.075E|AV|AV|42 e42 #4.075E|22 e22 h1 #4.075E|22 e22 h1~0 O=x|34 e34 h1 #4.075E|34 e34 h1 #4.075E|34 e34 h1 #4.075E|AV|34 e34 h1 O=-1|34 e34 h1 #4.075E" },
    { "_o_wmemcpy_s", "0 #5.1E36|34 e34 h1 #3.43A0|34 e34 h1 #17.52AF|0 #1.4E09|34 e34 h1 #17.52AF|34 e34 h1 #9.9D44|AV|AV|AV|AV|AV|AV|AV|AV|AV|||AV|AV|22 e22 h1 #17.52AF|34 e34 h1|22 e22 h1|0|0|0|0|0|0" },
    { "_o_wmemmove_s", "0 #5.1E36|34 e34 h1|34 e34 h1|0 #1.4E09|34 e34 h1|34 e34 h1|AV|AV|AV|AV|AV|AV|AV|34 e34 h1|34 e34 h1|34 e34 h1|34 e34 h1|AV|AV|22 e22 h1|34 e34 h1|22 e22 h1|0|0|0|0|0|0" },
    { "_o_strtold", "AV|AV|AV|AV|AV|AV|returns B=x|returns B=x|returns B=x|returns B=x|returns B=x|AV|AV|returns B=x|returns B=x|AV|AV|returns O=x|returns O=x|AV|returns|returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o__splitpath_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|34 e34 O=x P=x #1.0000|0 O=x P=x #1.0000|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|AV|22 e22 h1|22 e22 h1 O=x|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__wsplitpath_s", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|22 e22 h1 #1.0000|22 e22 h1 #1.0000|0 O=x P=x #1.0000~0 O=x P=x #5.2F2C|0 O=x P=x #7.C565~0 O=x P=x #11.5D5C|AV|AV|22 e22 h1 O=x|22 e22 h1 O=x|AV|22 e22 h1|22 e22 h1 O=x|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1|22 e22 h1" },
    { "_o__strtod_l", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o__strtof_l", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
    { "_o__wcstod_l", "AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|AV|returns e22 h1 O=0|AV|AV|AV|AV|AV|AV" },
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
/* an "_o_" name: its errno lies in _o__errno(), and it touches neither the plain one nor the plain handler (sweep406 calls.*, sweep420 o.*) */
static int o_name, plain_hits;
static void *o_quiet;                                      /* what _o__get_invalid_parameter_handler gives at the start */
#define O_ERRNO (*FN(int *, "_o__errno", void)())
static void __cdecl on_plain(const WCHAR *a, const WCHAR *b, const WCHAR *c, unsigned l, uintptr_t r) { (void)a; (void)b; (void)c; (void)l; (void)r; plain_hits++; }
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
static int begin(void) { out[0] = 0; fault = 0; if (number++ < first) return 0; *place = number; ERRNO = 77; if (o_name) O_ERRNO = 77; hits = plain_hits = 0; return armed = 1; }
static void end(void) { armed = 0; if (fault) snprintf(out, sizeof out, "AV"); else if ((o_name ? O_ERRNO : ERRNO) != 77) SAY(" e%d", o_name ? O_ERRNO : ERRNO); if (hits) SAY(" h%d", hits);
    if (o_name && ERRNO != 77) SAY(" and _errno %d", ERRNO); if (plain_hits) SAY(" and the plain handler"); }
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
    return strstr(" _splitpath _wsplitpath _makepath _wmakepath qsort qsort_s _ftime64 rewind strtod strtof strtold wcstod wcstof rand_s _strtod_l _strtof_l _wcstod_l ", key) != NULL;
}
static void one(const char *name, int p)
{
    intptr_t a[5];
    void *f = (void *)GetProcAddress(dll, name);
    int at = stream_at(name);
    if (!f || (at >= 0 && pat[p][at]) || (p && strstr(name, "_recalloc"))) { number++; return; }
    memset(buffer, 0, sizeof buffer); buffer[0] = 'a';
    for (int i = 0; i < 5; i++) a[i] = pat[p][i] == B ? (intptr_t)buffer : pat[p][i] == S ? (intptr_t)constant : pat[p][i];
    o_name = !strncmp(name, "_o_", 3);
    if (!begin()) return;
    if (!__builtin_setjmp(jb)) { intptr_t r = ((intptr_t (__cdecl *)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t))f)(a[0], a[1], a[2], a[3], a[4]); if (no_answer(name)) SAY("returns"); else say(r); }
    end();
    __asm__ volatile("fninit");                             /* a double that nobody took */
}
/* the second round: a buffer and two out parameters filled with a pattern, and every byte the call leaves in them; first without a handler,
 * then with one */
enum { O = -102, P = -103, L = -104, W = -105, T = -106, WT = -107 };   /* the out parameters, "abcdef" narrow and wide, B with "abXXXXXX" */
static const int deep_pat[][9] = { { B, 10, L, 3, O, P }, { B, 3, L, -1, O, P }, { B, 10, W, -1, O, P }, { B, 3, W, 2, O, P }, { B, 10, L, L, L, L }, { B, 6, W, W, W, W },
    { O, B, 10, L, -1 }, { O, B, 3, L, 10 }, { O, B, 10, W, 4 }, { O, B, 3, W, 10 }, { O, B, 3, W, -1 }, { 1234, B, 10, 10 }, { 1234, B, 3, 10 }, { L, B, 3, O, 4, P, 5 },
    { W, B, 3, O, 9, P, 9 }, { B, L, 3, O }, { B, W, 3, O }, { L, O, B, 300 }, { W, O, B, 300 }, { B, 10, 0, L, W }, { B, 0, L, 1 }, { 0, O, W, 3 }, { T, 9 }, { T, 5 }, { WT, 9 }, { 3, O }, { O, L }, { B, 40 } };
enum { DEEPS = sizeof deep_pat / sizeof *deep_pat };
#ifndef MOVED                                              /* -DMOVED=n: every address is another one, to find the answers that hang on one (list ... deep) */
#define MOVED 0
#endif
static char dump[400];
static struct { BYTE room[16 + MOVED], b[4096], out[2][64]; } area, was;
static const struct { char room[16 + MOVED], text[8]; WCHAR wide[8]; } abc = { "", "abcdef", L"abcdef" };
static int masked, address;                                 /* a name or a date in the buffer: any digit is a 9; an address is stored there */
static void fill(int t)                                     /* T, WT, or how many bytes of "a" */
{
    memset(&area, 0x5A, sizeof area); memcpy(area.b, "a\0\0", t > 0 ? t : 0);
    if (t == T) strcpy((char *)area.b, "abXXXXXX"); else if (t == WT) wcscpy((WCHAR *)area.b, L"abXXXXXX");
    was = area;
}
/* an out parameter: the number in it, then the bytes behind it, "x" for an address */
static void left(void)
{
    UINT hash = 0; int n = 0; dump[0] = 0;
    if (address && memcmp(area.b, was.b, sizeof(void *))) { SAY(" B=x"); memcpy(area.b, was.b, sizeof(void *)); }
    for (int i = 0; i < 2; i++) {
        intptr_t v; int low;
        if (!memcmp(area.out[i], was.out[i], sizeof v)) continue;
        memcpy(&v, area.out[i], sizeof v); memcpy(&low, area.out[i], 4);
        if (!memcmp(area.out[i] + 4, was.out[i] + 4, sizeof v - 4) && sizeof v > 4) v = low;
        if ((UINT)((int)v + 65536) > 131072 || (int)v != v) SAY(" %c=x", "OP"[i]); else SAY(" %c=%d", "OP"[i], (int)v);
        memcpy(area.out[i], was.out[i], sizeof v);
    }
    const BYTE *now = (const BYTE *)&area + sizeof area.room, *then = (const BYTE *)&was + sizeof area.room;   /* b, then out */
    for (int i = 0; i < (int)(sizeof area - sizeof area.room); i++) if (now[i] != then[i]) {
        BYTE c = now[i];
        if (masked && c >= '0' && c <= '9') c = '9';
        hash = (hash ^ (UINT)i) * 16777619; hash = (hash ^ c) * 16777619;
        if (n++ < 40) snprintf(dump + strlen(dump), 12, " %X:%02X", i, c);
    }
    if (n) SAY(" #%d.%04X", n, (hash ^ hash >> 16) & 0xFFFF);
}
static WCHAR deep_dir[MAX_PATH];
static void two(const char *name, int p)
{
    void *f = (void *)GetProcAddress(dll, name);
    const int at = stream_at(name), cvt = strstr(name, "cvt_s") != NULL;
    intptr_t a[9];
    if (!f || (at >= 0 && deep_pat[p][at]) || strstr(name, "_recalloc") || (!cvt && strstr(name, "cvt"))) { number++; return; }
    fill(cvt ? 0 : deep_pat[p][0] == T || deep_pat[p][0] == WT ? deep_pat[p][0] : strstr(name, "wcs") || strstr(name, "ws") || strstr(name, "tow") || strstr(name, "_o__w") || strstr(name, "_o_w") ? 4 : 2); masked = strstr(name, "date") || strstr(name, "strtime") || strstr(name, "mktemp");
    address = strstr(name, "_strto") || (strstr(name, "_wcsto") && !strstr(name, "_wcstom")) || strstr(name, "tmpfile_s") || strstr(name, "dupenv") || strstr(name, "tzname") || strstr(name, "fopen_s");
    for (int i = 0; i < 9; i++) { const int v = deep_pat[p][i]; a[i] = v == B || v == T || v == WT ? (intptr_t)area.b : v == O || v == P ? (intptr_t)area.out[v == P] : v == L ? (intptr_t)abc.text : v == W ? (intptr_t)abc.wide : v; }
    o_name = !strncmp(name, "_o_", 3);
    if (!begin()) return;
    ERRNO = 77;
    if (cvt) {                                              /* a number: the last four calls lack one argument */
        static const double value[] = { 1.5, -123.456, -0.0001 };
        void *const b = p == 24 ? NULL : area.b, *const dec = p == 25 ? NULL : area.out[0], *const sign = p == 26 ? NULL : area.out[1];
        const size_t size = p == 27 ? 0 : p % 6 < 3 ? 10 : 4; const int digits = (const int[]) { 3, -1, 0, 4, 2 }[p / 6];
        if (!__builtin_setjmp(jb)) say(strstr(name, "gcvt") ? FN(int, name, void *, size_t, double, int)(b, size, value[p % 3], digits)
                                                         : FN(int, name, void *, size_t, double, int, void *, void *)(b, size, value[p % 3], digits, dec, sign));
    } else if (!__builtin_setjmp(jb)) { intptr_t r = ((intptr_t (__cdecl *)(intptr_t, intptr_t, intptr_t, intptr_t, intptr_t, intptr_t, intptr_t, intptr_t, intptr_t))f)(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7], a[8]); if (no_answer(name)) SAY("returns"); else say(r); }
    end();
    if (!fault) left();
    __asm__ volatile("fninit");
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
static void no_handler(void) { if (GetProcAddress(dll, "_set_invalid_parameter_handler")) FN(void *, "_set_invalid_parameter_handler", void *)(NULL); }   /* msvcrt.dll has none */
static void deep(void)
{
    WCHAR before[MAX_PATH];
    if (strcmp(dll_name, "ucrtbase") || parts) return;
    GetCurrentDirectoryW(MAX_PATH, before); FN(void, "_tzset", void)();
    GetTempPathW(MAX_PATH, deep_dir); swprintf(deep_dir + wcslen(deep_dir), 30, L"unasked_%lu", GetCurrentProcessId()); CreateDirectoryW(deep_dir, NULL); SetCurrentDirectoryW(deep_dir);
    for (int h = 0; h < 2; h++) {
        FN(void *, "_set_invalid_parameter_handler", void *)(h ? (void *)on_plain : NULL);
        FN(void *, "_o__set_invalid_parameter_handler", void *)(h ? (void *)on_invalid : o_quiet);
        for (int i = 0; i < (int)(sizeof deep_table / sizeof *deep_table); i++) {
            const char *s = deep_table[i].text;
            for (int p = 0; p < DEEPS; p++, s += *s == '|') {
                char want[100], what[100], *cut; int n = 0;
                while (*s && *s != '|') want[n++] = *s++;
                want[n] = 0;
                if (!n || (*want == '!' && !h)) { number++; continue; }
                char *w = want + (*want == '!');
                if ((cut = strchr(w, '~'))) { if (sizeof(void *) == 8) *cut = 0; else w = cut + 1; }
                if (!h && (cut = strstr(w, " h"))) memmove(cut, cut + 3, strlen(cut + 3) + 1);
                out[0] = dump[0] = 0; two(deep_table[i].name, p);
                if (!*out) continue;
                snprintf(what, sizeof what, "%s, second round %d, handler %d", deep_table[i].name, p, h);
                n = failures; check(what, w);
                if (failures > n && *dump) printf("    the bytes:%s\n", dump);
            }
        }
    }
    no_handler(); FN(void *, "_o__set_invalid_parameter_handler", void *)(o_quiet); o_name = 0;
    SetCurrentDirectoryW(before); RemoveDirectoryW(deep_dir);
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
    CALL("_write(-2,NULL,1)", say(FN(int, "_write", int, const void *, unsigned)(-2, NULL, 1));)
    o_name = 1;
    if (strcmp(dll_name, "msvcrt")) CALL("_o__write(-2,NULL,1)", say(FN(int, "_o__write", int, const void *, unsigned)(-2, NULL, 1));)
    o_name = 0;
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
static int child(int from)
{
    first = from; dll = LoadLibraryA(dll_name);
    AddVectoredExceptionHandler(1, veh);
    no_handler();
    if (!strcmp(dll_name, "ucrtbase")) o_quiet = FN(void *, "_o__get_invalid_parameter_handler", void)();
    if (!first) SetEnvironmentVariableA("PATH", "C:\\Windows");
    names(); deep(); modes(); streams(); files(); dates();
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
        if (!strcmp(dll_name, "ucrtbase")) o_quiet = FN(void *, "_o__get_invalid_parameter_handler", void)();
        if (argc == 3 || argc == 4) { first = argc == 4 ? atoi(argv[3]) : 0; modes(); streams(); files(); dates(); fflush(stdout); ExitProcess(0); }
        int from = atoi(argv[3]), k = 0;
        if (!strcmp(argv[4], "deep")) {
            GetTempPathW(MAX_PATH, deep_dir); swprintf(deep_dir + wcslen(deep_dir), 30, L"unasked_%lu", GetCurrentProcessId()); CreateDirectoryW(deep_dir, NULL); SetCurrentDirectoryW(deep_dir);
            char name[80]; FN(void, "_tzset", void)(); FILE *in = fopen(argv[5], "r");
            while (fscanf(in, "%79s", name) == 1) for (int p = 0; p < 2 * DEEPS; p++, k++) if (k >= from) {
                if (!(p % DEEPS)) FN(void *, "_o__set_invalid_parameter_handler", void *)(p ? (void *)on_invalid : o_quiet);
                printf("%d %s %d ", k, name, p); fflush(stdout); out[0] = dump[0] = 0; two(name, p % DEEPS); printf("=> %s  {%s }\n", out, dump); }
            fflush(stdout); ExitProcess(0);
        }
        for (int i = 4; i < argc; i++) for (int p = 0; p < PATS; p++, k++) if (k >= from) { printf("%d %s %d ", k, argv[i], p); fflush(stdout); out[0] = 0; one(argv[i], p); printf("=> %s\n", out); }
        fflush(stdout); ExitProcess(0);
    }
    snprintf(dll_name, sizeof dll_name, "%s", argv[1]);
    if (!strcmp(argv[argc - 1], "ends")) { part = atoi(argv[argc - 3]); parts = atoi(argv[argc - 2]); argc -= 3; }
    if (argc == 4) { map = (HANDLE)(ULONG_PTR)strtoul(argv[3], NULL, 10); place = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0); return child(atoi(argv[2])); }
    map = CreateFileMappingA(INVALID_HANDLE_VALUE, &sa, PAGE_READWRITE, 0, 4096, NULL);
    place = MapViewOfFile(map, FILE_MAP_ALL_ACCESS, 0, 0, 0);
    int ended = 0;
    const HANDLE nul = CreateFileA("NUL", GENERIC_READ, 3, &sa, OPEN_EXISTING, 0, NULL);   /* some calls read descriptor 0: they would wait for whatever this process was given */
    for (int from = 0; ; ) {
        char exe[MAX_PATH], cmd[2 * MAX_PATH]; STARTUPINFOA si = { .cb = sizeof si, .dwFlags = STARTF_USESTDHANDLES, .hStdInput = nul, .hStdOutput = GetStdHandle(STD_OUTPUT_HANDLE), .hStdError = GetStdHandle(STD_ERROR_HANDLE) }; PROCESS_INFORMATION pi; DWORD code = 0;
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
