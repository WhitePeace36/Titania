/* msvcrt_internal.h: declarations shared by the msvcrt.cpp group (msvcrt, msvcrt_file, msvcrt_str, msvcrt_time;
 * see msvcrt.cpp) */
#pragma once

#include "titania.h"
#include "fingerprint.h"
#include "codepage.h"
#include "crt_locale.h"
#include <string>
#include <limits>
#include <type_traits>
#include <vector>
#include <math.h>
#include <fenv.h>
#include <errno.h>
#include <time.h>
#include <ctype.h>
#include <wctype.h>
#include <unistd.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <strings.h>
#include <malloc.h>
#include <locale.h>
#include <signal.h>
#include <sys/ioctl.h>

/* MS struct _stat64. MSVC aligns 64-bit members to 8 bytes on i386 too (GCC would use 4). */
typedef int64_t ms_i64 __attribute__((aligned(8)));
typedef struct { uint32_t st_dev; uint16_t st_ino, st_mode; int16_t st_nlink, st_uid, st_gid; uint32_t st_rdev; ms_i64 st_size, st_atime_, st_mtime_, st_ctime_; } ms_stat64;
/* The MSVC struct tm is the 9 int fields (36 bytes); glibc's adds tm_gmtoff and tm_zone, so every
 * function converts (writing the host struct into the caller's would overrun it). */
struct ms_tm { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };
#define CRT_EINVAL 22
static const int64_t MAX_TIME64 = 32535215999LL;       /* _MAX__TIME64_T: 3000-12-31 23:59:59 UTC */
static const int64_t MAX_TIME32 = 0x7fffffffLL;         /* Win11 26100 INT32_MAX: 2038-01-19 03:14:07 UTC */
extern "C" WINAPI void tt_crt_invalid_parameter(void) __attribute__((cold));
extern unsigned crt_abort_flags;   /* _set_abort_behavior (msvcrt_file.cpp) */

namespace tt_crt {
extern __thread int *tls_errno __attribute__((tls_model("local-exec")));   /* &errno of this thread, NULL before the first use (msvcrt.cpp) */
CDECL int *tt__errno(void);
WINAPI int crt_einval(int e = EINVAL);   /* a parameter the CRT validates: the invalid-parameter handler, then errno; returns e */
/* defined in one file of the msvcrt.cpp group and used by the others */
/* errno at the CRT boundary: Windows' values (ENOTEMPTY 41, ENAMETOOLONG 38, EILSEQ 42, ...), never the host's */
int crt_host_errno(int host);                 /* msvcrt.cpp: a host errno as the Windows CRT's */
int crt_dosmaperr(DWORD win);                 /* msvcrt_io.cpp: _doserrno = win, errno = _dosmaperr(win); returns -1 */
WINAPI const char *crt_strerror(int e, bool ucrt = false);   /* msvcrt.cpp: the CRT's message (_sys_errlist; ucrt: + 100-140) */
ms_tm *crt_time_conv(int64_t t, int64_t max, bool local, ms_tm *out);
extern WORD *ctype_ptr;
extern int mb_cur_max_var;
int64_t ft_to_time(const DWORD *ft);
bool is_leap(int64_t y);
extern WORD *pwctype_ptr;
CDECL long long tt_atoll(const char *s);
CDECL int tt__fstat64(int fd, ms_stat64 *m);
CDECL unsigned tt__getdrive(void);
CDECL int tt_isalnum(int c);
CDECL int tt_isalpha(int c);
CDECL int tt_iscntrl(int c);
CDECL int tt_isdigit(int c);
CDECL int tt_isgraph(int c);
CDECL int tt_islower(int c);
CDECL int tt_isprint(int c);
CDECL int tt_isspace(int c);
CDECL int tt_isupper(int c);
CDECL int tt_iswalnum(WCHAR c);
CDECL int tt_iswctype(WCHAR c, WORD m);
CDECL int tt_iswgraph(WCHAR c);
CDECL int tt_isxdigit(int c);
CDECL ms_tm *tt__localtime32(const int32_t *t);
CDECL ms_tm *tt__localtime64(const int64_t *t);
CDECL size_t tt_mbstowcs(WCHAR *d, const char *s, size_t n);
CDECL int tt_mbtowc(WCHAR *d, const char *s, size_t n);
CDECL int64_t tt__strtoi64(const char *s, char **e, int b);
CDECL LONG tt_strtol(const char *s, char **e, int b);
CDECL uint64_t tt__strtoui64(const char *s, char **e, int b);
CDECL ULONG tt_strtoul(const char *s, char **e, int b);
CDECL int tt__wcsicmp(const WCHAR *a, const WCHAR *b);
size_t tt_wcslen_impl(const WCHAR *s);
CDECL int tt__wcsnicmp(const WCHAR *a, const WCHAR *b, size_t n);
CDECL int64_t tt__wcstoi64(const WCHAR *s, WCHAR **e, int b);
CDECL LONG tt_wcstol(const WCHAR *s, WCHAR **e, int b);
CDECL size_t tt_wcstombs(char *d, const WCHAR *s, size_t n);
CDECL uint64_t tt__wcstoui64(const WCHAR *s, WCHAR **e, int b);
CDECL ULONG tt_wcstoul(const WCHAR *s, WCHAR **e, int b);
CDECL int tt_wctomb(char *d, WCHAR c);
CDECL WCHAR *tt__wgetenv(const WCHAR *n);
/* the CRT's environment tables (msvcrt_str.cpp): NULL until env_init made that one */
extern char **crt_environ, **crt_initenv;
extern WCHAR **crt_wenviron, **crt_winitenv;
WINAPI void env_init(bool wide);
char *env_dup_a(const char *n);     /* malloc'd copy of the value, NULL when unset */
WCHAR *env_dup_w(const WCHAR *n);
WCHAR *env_dup_for(const WCHAR *name, bool wide);   /* the runtime's own readers: from the caller's kind of table */
CDECL int u8_chdir(const char *p);
CDECL char *u8_getcwd(char *b, int n);
CDECL int ucrt_atoi(const char *s);
CDECL int ucrt_strncmp(const char *a, const char *b, size_t n);
CDECL ULONG ucrt_strtoul(const char *s, char **e, int b);
CDECL ULONG ucrt_strtoul_l(const char *s, char **e, int b, void *);
CDECL uint64_t ucrt_strtoull(const char *s, char **e, int b);
CDECL uint64_t ucrt_strtoull_l(const char *s, char **e, int b, void *);
CDECL ULONG ucrt_wcstoul(const WCHAR *s, WCHAR **e, int b);
CDECL ULONG ucrt_wcstoul_l(const WCHAR *s, WCHAR **e, int b, void *);
CDECL uint64_t ucrt_wcstoull(const WCHAR *s, WCHAR **e, int b);
CDECL uint64_t ucrt_wcstoull_l(const WCHAR *s, WCHAR **e, int b, void *);
CDECL int ucrt__wtoi(const WCHAR *s);
CDECL int64_t ucrt__wtoi64(const WCHAR *s);
extern int32_t crt_timezone, crt_dstbias, crt_daylight;
extern char *crt_tzname[2];
inline WCHAR *crt_path_to_w(const char *s, bool ucrt = false) { return crt_ctype_cp(nullptr, ucrt) == 65001 ? tt_u2w(s, -1) : tt_acp2w(s, -1); }
inline int crt_w_to_path(const WCHAR *w, char *buf, int cap, bool ucrt = false) { return crt_ctype_cp(nullptr, ucrt) == 65001 ? tt_utf16_to_utf8(w, -1, buf, cap) : tt_utf16_to_acp(w, -1, buf, cap); }
int crt_case_compat(void *loc, const unsigned char *map, int c, bool upper = false, bool ucrt = false);
bool crt_locale_was_changed(bool ucrt = false);
} // namespace tt_crt
using namespace tt_crt;
