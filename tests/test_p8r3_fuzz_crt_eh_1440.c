/*
 * Phase 8 Pass 2 Suite 3 (p8r3): 3-Stage Win11 26100 vs Titania Differential Fuzzer
 * CRT / Locale / MBCS / FEnv / Stdio / Low-level IO / EH & VCRuntime (17 target src/ files).
 *
 * Dynamically invokes real ucrtbase.dll, msvcrt.dll, and optional vcruntime140.dll /
 * msvcirt.dll exports (never relying solely on MinGW's static CRT).
 *
 * Pools:
 *   crt_str - ucrtbase/msvcrt printf/vsnprintf_s/swprintf_s edge formatters, sscanf/swscanf,
 *             strtod/wcstod/strtoull/_strtoi64_l boundaries, crt_c99 & msvcrt_fenv
 *             (fegetround/fesetround/fetestexcept/feclearexcept/fma/remquo/nextafter/lgamma),
 *             msvcrt_mbcs (_setmbcp 932/936, _mbschr/_mbsrchr/_mbscmp/_mbsicmp/_mbsnbcpy/_mbsstr/_ismbblead),
 *             crt_locale (_create_locale/_free_locale/_strcoll_l/_strftime_l/_tolower_l).
 *   crt_io  - ucrtbase/msvcrt _wfopen/fopen_s/fread/fwrite/_fseeki64/_ftelli64/ungetc/setvbuf/fflush/fclose,
 *             _wopen/_pipe/_dup/_dup2/_fdopen/_get_osfhandle/_open_osfhandle/_locking/_chsize_s/
 *             _filelengthi64/_commit/_close, _waccess_s/_wstat64/_fstat64/_wsplitpath_s,
 *             thread-local & global invalid-parameter handler probes.
 *   crt_eh  - vcruntime140/ucrtbase/msvcrt __unDName, __std_exception_*, __std_type_info_*,
 *             _controlfp_s/_clearfp/_statusfp/_fpreset, qsort_s/bsearch_s/_lfind_s/_lsearch_s,
 *             mbrtowc/wcrtomb/c16rtomb/c32rtomb/mbrtoc16/mbrtoc32, _ecvt_s/_fcvt_s/_gcvt_s,
 *             UTC _mkgmtime64/_gmtime64_s/_difftime64 + TZ-independent _mktime64 checks,
 *             _itoa_s/_i64toa_s/_swab/_wcsrev, safe SEH RaiseException + setjmp/longjmp + signal.
 *
 * Stages:
 *   Stage 1 (seed=0):     Deterministic parameter & boundary sweeps.
 *   Stage 2 (seeds=16):   Stateful multi-step lifecycles (24 steps/seed default).
 *   Stage 3A (seeds=16):  Mutated structured blobs via sf_mutate_blob.
 *   Stage 3B (step=9999): 150ms multi-threaded concurrency stress per pool.
 */

#define SF_DEFAULT_SEEDS 16u
#define SF_DEFAULT_STEPS 24u
#define SF_HEAVY_SEEDS   128u

#include "seq_fuzz_common.h"

#include <errno.h>
#include <math.h>
#include <setjmp.h>
#include <signal.h>
#include <time.h>
#include <wchar.h>

/* =========================================================================
 * Explicit Win11 / MSVC UCRT Constants (independent of MinGW header bits)
 * ========================================================================= */

/* UCRT <fenv.h> / <float.h> abstract bit layout */
#define P8_FE_TONEAREST    0x00000000
#define P8_FE_DOWNWARD     0x00000100
#define P8_FE_UPWARD       0x00000200
#define P8_FE_TOWARDZERO   0x00000300
#define P8_FE_INEXACT      0x00000001
#define P8_FE_UNDERFLOW    0x00000002
#define P8_FE_OVERFLOW     0x00000004
#define P8_FE_DIVBYZERO    0x00000008
#define P8_FE_INVALID      0x00000010
#define P8_FE_ALL_EXCEPT   0x0000001F
#define P8_MCW_RC          0x00000300u
#define P8_MCW_EM          0x0008001Fu

/* UCRT __stdio_common_vsprintf option flags */
#define P8_PRINTF_LEGACY_NULL     0x01ULL
#define P8_PRINTF_STD_SNPRINTF    0x02ULL
#define P8_PRINTF_LEGACY_WIDE     0x04ULL
#define P8_PRINTF_STD_ROUNDING    0x20ULL

/* MSVC CRT open/share/locking/locale constants */
#define P8_O_RDONLY        0x0000
#define P8_O_WRONLY        0x0001
#define P8_O_RDWR          0x0002
#define P8_O_APPEND        0x0008
#define P8_O_NOINHERIT     0x0080
#define P8_O_CREAT         0x0100
#define P8_O_TRUNC         0x0200
#define P8_O_EXCL          0x0400
#define P8_O_TEXT          0x4000
#define P8_O_BINARY        0x8000
#define P8_SH_DENYRW       0x0010
#define P8_SH_DENYNO       0x0040
#define P8_S_IREAD         0x0100
#define P8_S_IWRITE        0x0080
#define P8_LK_UNLCK        0
#define P8_LK_NBLCK        2
#define P8_LK_NBRLCK       4
#define P8_LC_ALL          0
#define P8_LC_COLLATE      1
#define P8_LC_CTYPE        2
#define P8_LC_NUMERIC      4
#define P8_LC_TIME         5
#define P8_TRUNCATE        ((size_t)-1)

#define P8_EXC_CUSTOM_1    0xE0000001UL
#define P8_EXC_CUSTOM_2    0xE0000002UL
#define P8_EXC_CUSTOM_3    0xE0000003UL

typedef struct P8_STAT64 {
    uint32_t st_dev;
    uint16_t st_ino;
    uint16_t st_mode;
    int16_t  st_nlink;
    int16_t  st_uid;
    int16_t  st_gid;
    uint32_t st_rdev;
    int64_t  st_size;
    int64_t  st_atime;
    int64_t  st_mtime;
    int64_t  st_ctime;
} P8_STAT64;

typedef char p8_chk_stat64[(sizeof(P8_STAT64) == 56) ? 1 : -1] __attribute__((unused));

typedef struct P8_LLDIV {
    long long quot;
    long long rem;
} P8_LLDIV;

typedef struct P8_EXC_DATA {
    const char *what;
    unsigned char do_free;
} P8_EXC_DATA;

typedef struct P8_TI_DATA {
    char *undecorated;
    char  decorated[64];
} P8_TI_DATA;

typedef struct P8_MBSTATE {
    uint32_t w;
    uint16_t b;
    uint16_t s;
} P8_MBSTATE;

typedef char p8_chk_mbstate[(sizeof(P8_MBSTATE) == 8) ? 1 : -1] __attribute__((unused));

typedef void (__cdecl *p8_iph_fn)(const wchar_t *, const wchar_t *, const wchar_t *, unsigned int, uintptr_t);
typedef int  (__cdecl *p8_cmp_s_fn)(void *, const void *, const void *);
typedef void *(__cdecl *p8_alloc_fn)(size_t);
typedef void  (__cdecl *p8_free_fn)(void *);
typedef void  (__cdecl *p8_sig_fn)(int);

/* =========================================================================
 * Dynamic CRT Export Table (ucrtbase.dll + msvcrt.dll + optional vcruntime140)
 * ========================================================================= */

typedef int *(__cdecl *pfn_errno)(void);
typedef p8_iph_fn (__cdecl *pfn_set_iph)(p8_iph_fn);

/* printf / scanf */
typedef int (__cdecl *pfn_stdio_vsprintf)(uint64_t, char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *pfn_stdio_vsnprintf_s)(uint64_t, char *, size_t, size_t, const char *, void *, va_list);
typedef int (__cdecl *pfn_stdio_vsnwprintf_s)(uint64_t, wchar_t *, size_t, size_t, const wchar_t *, void *, va_list);
typedef int (__cdecl *pfn_stdio_vsscanf)(uint64_t, const char *, size_t, const char *, void *, va_list);
typedef int (__cdecl *pfn_stdio_vswscanf)(uint64_t, const wchar_t *, size_t, const wchar_t *, void *, va_list);
typedef int (__cdecl *pfn_ms_vsnprintf_s)(char *, size_t, size_t, const char *, va_list);
typedef int (__cdecl *pfn_ms_vswprintf_s)(wchar_t *, size_t, const wchar_t *, va_list);
typedef int (__cdecl *pfn_ms_sscanf)(const char *, const char *, ...);
typedef int (__cdecl *pfn_ms_snscanf)(const char *, size_t, const char *, ...);
typedef unsigned int (__cdecl *pfn_get_outfmt)(void);
typedef unsigned int (__cdecl *pfn_set_outfmt)(unsigned int);

/* strto* / numeric */
typedef double (__cdecl *pfn_strtod)(const char *, char **);
typedef double (__cdecl *pfn_strtod_l)(const char *, char **, void *);
typedef double (__cdecl *pfn_wcstod)(const wchar_t *, wchar_t **);
typedef unsigned long long (__cdecl *pfn_strtoull)(const char *, char **, int);
typedef long long (__cdecl *pfn_strtoi64_l)(const char *, char **, int, void *);
typedef unsigned long long (__cdecl *pfn_strtoui64_l)(const char *, char **, int, void *);

/* fenv / math / c99 */
typedef int    (__cdecl *pfn_fegetround)(void);
typedef int    (__cdecl *pfn_fesetround)(int);
typedef int    (__cdecl *pfn_fetestexcept)(int);
typedef int    (__cdecl *pfn_feclearexcept)(int);
typedef int    (__cdecl *pfn_feraiseexcept)(int);
typedef int    (__cdecl *pfn_fegetenv)(void *);
typedef int    (__cdecl *pfn_fesetenv)(const void *);
typedef double (__cdecl *pfn_fma)(double, double, double);
typedef double (__cdecl *pfn_remquo)(double, double, int *);
typedef double (__cdecl *pfn_nextafter)(double, double);
typedef float  (__cdecl *pfn_nextafterf)(float, float);
typedef double (__cdecl *pfn_lgamma)(double);
typedef double (__cdecl *pfn_erfc)(double);
typedef double (__cdecl *pfn_scalbn)(double, int);
typedef int    (__cdecl *pfn_ilogb)(double);
typedef double (__cdecl *pfn_nan)(const char *);
typedef int    (__cdecl *pfn_dbl_cls)(double);
typedef double (__cdecl *pfn_dbl_op2)(double, double);
typedef double (__cdecl *pfn_dbl_op1)(double);
typedef P8_LLDIV (__cdecl *pfn_lldiv)(long long, long long);
typedef void  *(__cdecl *pfn_aligned_malloc)(size_t, size_t);
typedef void  *(__cdecl *pfn_aligned_realloc)(void *, size_t, size_t);
typedef size_t (__cdecl *pfn_aligned_msize)(void *, size_t, size_t);
typedef void   (__cdecl *pfn_aligned_free)(void *);
typedef int    (__cdecl *pfn_wmemcpy_s)(wchar_t *, size_t, const wchar_t *, size_t);
typedef int    (__cdecl *pfn_wcserror_s)(wchar_t *, size_t, int);

/* mbcs */
typedef int    (__cdecl *pfn_setmbcp)(int);
typedef int    (__cdecl *pfn_getmbcp)(void);
typedef int    (__cdecl *pfn_ismbb)(unsigned int);
typedef unsigned char *(__cdecl *pfn_mbschr)(const unsigned char *, unsigned int);
typedef int    (__cdecl *pfn_mbscmp)(const unsigned char *, const unsigned char *);
typedef unsigned char *(__cdecl *pfn_mbsnbcpy)(unsigned char *, const unsigned char *, size_t);
typedef int    (__cdecl *pfn_mbsnbcpy_s)(unsigned char *, size_t, const unsigned char *, size_t);
typedef unsigned char *(__cdecl *pfn_mbsstr)(const unsigned char *, const unsigned char *);
typedef size_t (__cdecl *pfn_mbslen)(const unsigned char *);
typedef int    (__cdecl *pfn_mbsupr_s)(unsigned char *, size_t);
typedef unsigned int (__cdecl *pfn_mbcconv)(unsigned int);

/* locale */
typedef void  *(__cdecl *pfn_create_locale)(int, const char *);
typedef void   (__cdecl *pfn_free_locale)(void *);
typedef int    (__cdecl *pfn_strcoll_l)(const char *, const char *, void *);
typedef size_t (__cdecl *pfn_strftime_l)(char *, size_t, const char *, const struct tm *, void *);
typedef int    (__cdecl *pfn_tolower_l)(int, void *);
typedef wchar_t (__cdecl *pfn_towlower_l)(wchar_t, void *);

/* stdio / low-level io / file */
typedef void  *(__cdecl *pfn_wfopen)(const wchar_t *, const wchar_t *);
typedef int    (__cdecl *pfn_fopen_s)(void **, const char *, const char *);
typedef size_t (__cdecl *pfn_fread)(void *, size_t, size_t, void *);
typedef size_t (__cdecl *pfn_fread_s)(void *, size_t, size_t, size_t, void *);
typedef size_t (__cdecl *pfn_fwrite)(const void *, size_t, size_t, void *);
typedef int    (__cdecl *pfn_fseeki64)(void *, int64_t, int);
typedef int64_t (__cdecl *pfn_ftelli64)(void *);
typedef int    (__cdecl *pfn_fgetpos)(void *, int64_t *);
typedef int    (__cdecl *pfn_ungetc)(int, void *);
typedef int    (__cdecl *pfn_setvbuf)(void *, char *, int, size_t);
typedef int    (__cdecl *pfn_fflush)(void *);
typedef void   (__cdecl *pfn_clearerr)(void *);
typedef int    (__cdecl *pfn_feof)(void *);
typedef int    (__cdecl *pfn_fclose)(void *);
typedef int    (__cdecl *pfn_wopen)(const wchar_t *, int, ...);
typedef int    (__cdecl *pfn_read)(int, void *, unsigned int);
typedef int    (__cdecl *pfn_write)(int, const void *, unsigned int);
typedef int64_t (__cdecl *pfn_lseeki64)(int, int64_t, int);
typedef int    (__cdecl *pfn_pipe)(int *, unsigned int, int);
typedef int    (__cdecl *pfn_dup)(int);
typedef int    (__cdecl *pfn_dup2)(int, int);
typedef void  *(__cdecl *pfn_fdopen)(int, const char *);
typedef intptr_t (__cdecl *pfn_get_osfhandle)(int);
typedef int    (__cdecl *pfn_open_osfhandle)(intptr_t, int);
typedef int    (__cdecl *pfn_locking)(int, int, long);
typedef int    (__cdecl *pfn_chsize_s)(int, int64_t);
typedef int64_t (__cdecl *pfn_filelengthi64)(int);
typedef int    (__cdecl *pfn_commit)(int);
typedef int    (__cdecl *pfn_close)(int);
typedef int    (__cdecl *pfn_waccess_s)(const wchar_t *, int);
typedef int    (__cdecl *pfn_wstat64)(const wchar_t *, P8_STAT64 *);
typedef int    (__cdecl *pfn_fstat64)(int, P8_STAT64 *);
typedef int    (__cdecl *pfn_wmkdir)(const wchar_t *);
typedef int    (__cdecl *pfn_wrmdir)(const wchar_t *);
typedef int    (__cdecl *pfn_splitpath_s)(const char *, char *, size_t, char *, size_t, char *, size_t, char *, size_t);
typedef int    (__cdecl *pfn_wsplitpath_s)(const wchar_t *, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t, wchar_t *, size_t);
typedef int    (__cdecl *pfn_wmakepath_s)(wchar_t *, size_t, const wchar_t *, const wchar_t *, const wchar_t *, const wchar_t *);

/* eh / vcruntime / sort / mb / ecvt / time */
typedef char  *(__cdecl *pfn_unDName)(char *, const char *, int, p8_alloc_fn, p8_free_fn, unsigned short);
typedef void   (__cdecl *pfn_exc_copy)(const P8_EXC_DATA *, P8_EXC_DATA *);
typedef void   (__cdecl *pfn_exc_destroy)(P8_EXC_DATA *);
typedef int    (__cdecl *pfn_ti_compare)(const P8_TI_DATA *, const P8_TI_DATA *);
typedef size_t (__cdecl *pfn_ti_hash)(const P8_TI_DATA *);
typedef int    (__cdecl *pfn_controlfp_s)(unsigned int *, unsigned int, unsigned int);
typedef unsigned int (__cdecl *pfn_statusfp)(void);
typedef void   (__cdecl *pfn_qsort_s)(void *, size_t, size_t, p8_cmp_s_fn, void *);
typedef void  *(__cdecl *pfn_bsearch_s)(const void *, const void *, size_t, size_t, p8_cmp_s_fn, void *);
typedef void  *(__cdecl *pfn_lfind_s)(const void *, const void *, unsigned int *, size_t, p8_cmp_s_fn, void *);
typedef void  *(__cdecl *pfn_lsearch_s)(const void *, void *, unsigned int *, size_t, p8_cmp_s_fn, void *);
typedef size_t (__cdecl *pfn_mbrtowc)(wchar_t *, const char *, size_t, P8_MBSTATE *);
typedef size_t (__cdecl *pfn_wcrtomb)(char *, wchar_t, P8_MBSTATE *);
typedef size_t (__cdecl *pfn_c16rtomb)(char *, uint16_t, P8_MBSTATE *);
typedef size_t (__cdecl *pfn_c32rtomb)(char *, uint32_t, P8_MBSTATE *);
typedef size_t (__cdecl *pfn_mbrtoc16)(uint16_t *, const char *, size_t, P8_MBSTATE *);
typedef size_t (__cdecl *pfn_mbrtoc32)(uint32_t *, const char *, size_t, P8_MBSTATE *);
typedef int    (__cdecl *pfn_ecvt_s)(char *, size_t, double, int, int *, int *);
typedef int    (__cdecl *pfn_gcvt_s)(char *, size_t, double, int);
typedef int64_t (__cdecl *pfn_mktime64)(struct tm *);
typedef int    (__cdecl *pfn_gmtime64_s)(struct tm *, const int64_t *);
typedef double (__cdecl *pfn_difftime64)(int64_t, int64_t);
typedef int    (__cdecl *pfn_itoa_s)(int, char *, size_t, int);
typedef int    (__cdecl *pfn_i64toa_s)(int64_t, char *, size_t, int);
typedef int    (__cdecl *pfn_ui64toa_s)(uint64_t, char *, size_t, int);
typedef void   (__cdecl *pfn_swab)(char *, char *, int);
typedef wchar_t *(__cdecl *pfn_wcsrev)(wchar_t *);
typedef int    (__cdecl *pfn_strset_s)(char *, size_t, int);
typedef p8_sig_fn (__cdecl *pfn_signal)(int, p8_sig_fn);

typedef struct P8_CRT_APIS {
    HMODULE h_msvcirt;

    /* errno & thread-local invalid-parameter handlers */
    pfn_errno   u_errno, m_errno;
    pfn_set_iph u_set_tl_iph, m_set_tl_iph;

    /* printf / scanf */
    pfn_stdio_vsprintf    u_vsprintf;
    pfn_stdio_vsnprintf_s u_vsnprintf_s;
    pfn_stdio_vsnwprintf_s u_vsnwprintf_s;
    pfn_stdio_vsscanf     u_vsscanf;
    pfn_stdio_vswscanf    u_vswscanf;
    pfn_ms_vsnprintf_s    m_vsnprintf_s;
    pfn_ms_vswprintf_s    m_vswprintf_s;
    pfn_ms_sscanf         m_sscanf;
    pfn_ms_snscanf        m_snscanf;
    pfn_get_outfmt        m_get_outfmt;
    pfn_set_outfmt        m_set_outfmt;

    /* strto* */
    pfn_strtod      u_strtod;
    pfn_strtod_l    u_strtod_l;
    pfn_wcstod      u_wcstod;
    pfn_strtoull    u_strtoull;
    pfn_strtoi64_l  u_strtoi64_l;
    pfn_strtoui64_l u_strtoui64_l;

    /* fenv / math / c99 */
    pfn_fegetround    u_fegetround;
    pfn_fesetround    u_fesetround;
    pfn_fetestexcept  u_fetestexcept;
    pfn_feclearexcept u_feclearexcept;
    pfn_feraiseexcept u_feraiseexcept;
    pfn_fegetenv      u_fegetenv;
    pfn_fesetenv      u_fesetenv;
    pfn_fma           u_fma;
    pfn_remquo        u_remquo;
    pfn_nextafter     u_nextafter;
    pfn_nextafterf    u_nextafterf;
    pfn_lgamma        u_lgamma;
    pfn_erfc          u_erfc;
    pfn_scalbn        u_scalbn;
    pfn_ilogb         u_ilogb;
    pfn_nan           u_nan;
    pfn_dbl_cls       m_isnan, m_finite, m_fpclass;
    pfn_dbl_op2       m_copysign;
    pfn_dbl_op1       m_chgsign;
    pfn_lldiv         u_lldiv;
    pfn_aligned_malloc  u_aligned_malloc;
    pfn_aligned_realloc u_aligned_realloc;
    pfn_aligned_msize   u_aligned_msize;
    pfn_aligned_free    u_aligned_free;
    pfn_wmemcpy_s     u_wmemcpy_s;
    pfn_wcserror_s    u_wcserror_s;

    /* mbcs */
    pfn_setmbcp    u_setmbcp;
    pfn_getmbcp    u_getmbcp;
    pfn_ismbb      u_ismbblead, u_ismbbtrail;
    pfn_mbschr     u_mbschr, u_mbsrchr;
    pfn_mbscmp     u_mbscmp, u_mbsicmp;
    pfn_mbsnbcpy   u_mbsnbcpy;
    pfn_mbsnbcpy_s u_mbsnbcpy_s;
    pfn_mbsstr     u_mbsstr;
    pfn_mbslen     u_mbslen;
    pfn_mbsupr_s   u_mbslwr_s, u_mbsupr_s;
    pfn_mbcconv    u_mbcjistojms, u_mbcjmstojis, u_mbctohira, u_mbctokata;

    /* locale */
    pfn_create_locale u_create_locale;
    pfn_free_locale   u_free_locale;
    pfn_strcoll_l     u_strcoll_l, u_stricoll_l;
    pfn_strftime_l    u_strftime_l;
    pfn_tolower_l     u_tolower_l, u_toupper_l;
    pfn_towlower_l    u_towlower_l;

    /* stdio / io */
    pfn_wfopen      u_wfopen, m_wfopen;
    pfn_fopen_s     u_fopen_s;
    pfn_fread       u_fread, m_fread;
    pfn_fread_s     u_fread_s;
    pfn_fwrite      u_fwrite, m_fwrite;
    pfn_fseeki64    u_fseeki64, m_fseeki64;
    pfn_ftelli64    u_ftelli64, m_ftelli64;
    pfn_fgetpos     u_fgetpos;
    pfn_ungetc      u_ungetc, m_ungetc;
    pfn_setvbuf     u_setvbuf;
    pfn_fflush      u_fflush;
    pfn_clearerr    u_clearerr;
    pfn_feof        u_feof;
    pfn_fclose      u_fclose, m_fclose;
    pfn_wopen       u_wopen;
    pfn_read        u_read;
    pfn_write       u_write;
    pfn_lseeki64    u_lseeki64;
    pfn_pipe        u_pipe;
    pfn_dup         u_dup;
    pfn_dup2        u_dup2;
    pfn_fdopen      u_fdopen;
    pfn_get_osfhandle  u_get_osfhandle;
    pfn_open_osfhandle u_open_osfhandle;
    pfn_locking     u_locking;
    pfn_chsize_s    u_chsize_s;
    pfn_filelengthi64 u_filelengthi64;
    pfn_commit      u_commit;
    pfn_close       u_close;
    pfn_waccess_s   u_waccess_s;
    pfn_wstat64     u_wstat64;
    pfn_fstat64     u_fstat64;
    pfn_wmkdir      u_wmkdir;
    pfn_wrmdir      u_wrmdir;
    pfn_splitpath_s u_splitpath_s;
    pfn_wsplitpath_s u_wsplitpath_s;
    pfn_wmakepath_s  u_wmakepath_s;

    /* eh / vcruntime / sort / mb / ecvt / time */
    pfn_unDName     v_unDName, m_unDName;
    pfn_exc_copy    v_exc_copy;
    pfn_exc_destroy v_exc_destroy;
    pfn_ti_compare  v_ti_compare;
    pfn_ti_hash     v_ti_hash;
    pfn_controlfp_s u_controlfp_s;
    pfn_statusfp    u_statusfp, u_clearfp;
    pfn_qsort_s     u_qsort_s;
    pfn_bsearch_s   u_bsearch_s;
    pfn_lfind_s     u_lfind_s;
    pfn_lsearch_s   u_lsearch_s;
    pfn_mbrtowc     u_mbrtowc;
    pfn_wcrtomb     u_wcrtomb;
    pfn_c16rtomb    u_c16rtomb;
    pfn_c32rtomb    u_c32rtomb;
    pfn_mbrtoc16    u_mbrtoc16;
    pfn_mbrtoc32    u_mbrtoc32;
    pfn_ecvt_s      u_ecvt_s;
    pfn_ecvt_s      u_fcvt_s;
    pfn_gcvt_s      u_gcvt_s;
    pfn_mktime64    u_mktime64, u_mkgmtime64;
    pfn_gmtime64_s  u_gmtime64_s;
    pfn_difftime64  u_difftime64;
    pfn_itoa_s      u_itoa_s;
    pfn_i64toa_s    u_i64toa_s;
    pfn_ui64toa_s   u_ui64toa_s;
    pfn_swab        u_swab;
    pfn_wcsrev      u_wcsrev;
    pfn_strset_s    u_strset_s;
    pfn_signal      u_signal;
} P8_CRT_APIS;

static P8_CRT_APIS g_crt;
static volatile LONG g_iph_hits = 0;

static void __cdecl p8_noop_iph(const wchar_t *expr, const wchar_t *func,
                                const wchar_t *file, unsigned int line, uintptr_t res) {
    (void)expr; (void)func; (void)file; (void)line; (void)res;
    InterlockedIncrement(&g_iph_hits);
}

static void *__cdecl p8_heap_alloc(size_t n) {
    return HeapAlloc(GetProcessHeap(), 0, n ? n : 1);
}
static void __cdecl p8_heap_free(void *p) {
    if (p) HeapFree(GetProcessHeap(), 0, p);
}

static int p8_seh_filter(DWORD c) {
    if (sf_exc_catchable(c)) return 1;
    return c == P8_EXC_CUSTOM_1 || c == P8_EXC_CUSTOM_2 || c == P8_EXC_CUSTOM_3;
}

static void *p8_sym(HMODULE m, const char *name) {
    if (!m) return NULL;
    return (void *)(uintptr_t)GetProcAddress(m, name);
}

static void p8_install_thread_iph(void) {
    if (g_crt.u_set_tl_iph) g_crt.u_set_tl_iph(p8_noop_iph);
    if (g_crt.m_set_tl_iph) g_crt.m_set_tl_iph(p8_noop_iph);
}

static void init_crt_apis(void) {
    HMODULE u = LoadLibraryA("ucrtbase.dll");
    HMODULE m = LoadLibraryA("msvcrt.dll");
    HMODULE v = LoadLibraryA("vcruntime140.dll");
    g_crt.h_msvcirt = LoadLibraryA("msvcirt.dll");

    g_crt.u_errno      = (pfn_errno)p8_sym(u, "_errno");
    g_crt.m_errno      = (pfn_errno)p8_sym(m, "_errno");
    pfn_set_iph u_iph  = (pfn_set_iph)p8_sym(u, "_set_invalid_parameter_handler");
    pfn_set_iph m_iph  = (pfn_set_iph)p8_sym(m, "_set_invalid_parameter_handler");
    g_crt.u_set_tl_iph = (pfn_set_iph)p8_sym(u, "_set_thread_local_invalid_parameter_handler");
    g_crt.m_set_tl_iph = (pfn_set_iph)p8_sym(m, "_set_thread_local_invalid_parameter_handler");

    if (u_iph) u_iph(p8_noop_iph);
    if (m_iph) m_iph(p8_noop_iph);
    p8_install_thread_iph();

    /* printf / scanf */
    g_crt.u_vsprintf     = (pfn_stdio_vsprintf)p8_sym(u, "__stdio_common_vsprintf");
    g_crt.u_vsnprintf_s  = (pfn_stdio_vsnprintf_s)p8_sym(u, "__stdio_common_vsnprintf_s");
    g_crt.u_vsnwprintf_s = (pfn_stdio_vsnwprintf_s)p8_sym(u, "__stdio_common_vsnwprintf_s");
    g_crt.u_vsscanf      = (pfn_stdio_vsscanf)p8_sym(u, "__stdio_common_vsscanf");
    g_crt.u_vswscanf     = (pfn_stdio_vswscanf)p8_sym(u, "__stdio_common_vswscanf");
    g_crt.m_vsnprintf_s  = (pfn_ms_vsnprintf_s)p8_sym(m, "_vsnprintf_s");
    g_crt.m_vswprintf_s  = (pfn_ms_vswprintf_s)p8_sym(m, "vswprintf_s");
    g_crt.m_sscanf       = (pfn_ms_sscanf)p8_sym(m, "sscanf");
    g_crt.m_snscanf      = (pfn_ms_snscanf)p8_sym(m, "_snscanf");
    g_crt.m_get_outfmt   = (pfn_get_outfmt)p8_sym(m, "_get_output_format");
    g_crt.m_set_outfmt   = (pfn_set_outfmt)p8_sym(m, "_set_output_format");

    /* strto* */
    g_crt.u_strtod       = (pfn_strtod)p8_sym(u, "strtod");
    g_crt.u_strtod_l     = (pfn_strtod_l)p8_sym(u, "_strtod_l");
    g_crt.u_wcstod       = (pfn_wcstod)p8_sym(u, "wcstod");
    g_crt.u_strtoull     = (pfn_strtoull)p8_sym(u, "strtoull");
    g_crt.u_strtoi64_l   = (pfn_strtoi64_l)p8_sym(u, "_strtoi64_l");
    g_crt.u_strtoui64_l  = (pfn_strtoui64_l)p8_sym(u, "_strtoui64_l");

    /* fenv / math / c99 */
    g_crt.u_fegetround    = (pfn_fegetround)p8_sym(u, "fegetround");
    g_crt.u_fesetround    = (pfn_fesetround)p8_sym(u, "fesetround");
    g_crt.u_fetestexcept  = (pfn_fetestexcept)p8_sym(u, "fetestexcept");
    g_crt.u_feclearexcept = (pfn_feclearexcept)p8_sym(u, "feclearexcept");
    g_crt.u_feraiseexcept = (pfn_feraiseexcept)p8_sym(u, "feraiseexcept");
    g_crt.u_fegetenv      = (pfn_fegetenv)p8_sym(u, "fegetenv");
    g_crt.u_fesetenv      = (pfn_fesetenv)p8_sym(u, "fesetenv");
    g_crt.u_fma           = (pfn_fma)p8_sym(u, "fma");
    g_crt.u_remquo        = (pfn_remquo)p8_sym(u, "remquo");
    g_crt.u_nextafter     = (pfn_nextafter)p8_sym(u, "nextafter");
    g_crt.u_nextafterf    = (pfn_nextafterf)p8_sym(u, "nextafterf");
    g_crt.u_lgamma        = (pfn_lgamma)p8_sym(u, "lgamma");
    g_crt.u_erfc          = (pfn_erfc)p8_sym(u, "erfc");
    g_crt.u_scalbn        = (pfn_scalbn)p8_sym(u, "scalbn");
    g_crt.u_ilogb         = (pfn_ilogb)p8_sym(u, "ilogb");
    g_crt.u_nan           = (pfn_nan)p8_sym(u, "nan");
    g_crt.m_isnan         = (pfn_dbl_cls)p8_sym(m, "_isnan");
    g_crt.m_finite        = (pfn_dbl_cls)p8_sym(m, "_finite");
    g_crt.m_fpclass       = (pfn_dbl_cls)p8_sym(m, "_fpclass");
    g_crt.m_copysign      = (pfn_dbl_op2)p8_sym(m, "_copysign");
    g_crt.m_chgsign       = (pfn_dbl_op1)p8_sym(m, "_chgsign");
    g_crt.u_lldiv         = (pfn_lldiv)p8_sym(u, "lldiv");
    g_crt.u_aligned_malloc  = (pfn_aligned_malloc)p8_sym(u, "_aligned_malloc");
    g_crt.u_aligned_realloc = (pfn_aligned_realloc)p8_sym(u, "_aligned_realloc");
    g_crt.u_aligned_msize   = (pfn_aligned_msize)p8_sym(u, "_aligned_msize");
    g_crt.u_aligned_free    = (pfn_aligned_free)p8_sym(u, "_aligned_free");
    g_crt.u_wmemcpy_s     = (pfn_wmemcpy_s)p8_sym(u, "wmemcpy_s");
    g_crt.u_wcserror_s    = (pfn_wcserror_s)p8_sym(u, "_wcserror_s");

    /* mbcs */
    g_crt.u_setmbcp     = (pfn_setmbcp)p8_sym(u, "_setmbcp");
    g_crt.u_getmbcp     = (pfn_getmbcp)p8_sym(u, "_getmbcp");
    g_crt.u_ismbblead   = (pfn_ismbb)p8_sym(u, "_ismbblead");
    g_crt.u_ismbbtrail  = (pfn_ismbb)p8_sym(u, "_ismbbtrail");
    g_crt.u_mbschr      = (pfn_mbschr)p8_sym(u, "_mbschr");
    g_crt.u_mbsrchr     = (pfn_mbschr)p8_sym(u, "_mbsrchr");
    g_crt.u_mbscmp      = (pfn_mbscmp)p8_sym(u, "_mbscmp");
    g_crt.u_mbsicmp     = (pfn_mbscmp)p8_sym(u, "_mbsicmp");
    g_crt.u_mbsnbcpy    = (pfn_mbsnbcpy)p8_sym(u, "_mbsnbcpy");
    g_crt.u_mbsnbcpy_s  = (pfn_mbsnbcpy_s)p8_sym(u, "_mbsnbcpy_s");
    g_crt.u_mbsstr      = (pfn_mbsstr)p8_sym(u, "_mbsstr");
    g_crt.u_mbslen      = (pfn_mbslen)p8_sym(u, "_mbslen");
    g_crt.u_mbslwr_s    = (pfn_mbsupr_s)p8_sym(u, "_mbslwr_s");
    g_crt.u_mbsupr_s    = (pfn_mbsupr_s)p8_sym(u, "_mbsupr_s");
    g_crt.u_mbcjistojms = (pfn_mbcconv)p8_sym(u, "_mbcjistojms");
    g_crt.u_mbcjmstojis = (pfn_mbcconv)p8_sym(u, "_mbcjmstojis");
    g_crt.u_mbctohira   = (pfn_mbcconv)p8_sym(u, "_mbctohira");
    g_crt.u_mbctokata   = (pfn_mbcconv)p8_sym(u, "_mbctokata");

    /* locale */
    g_crt.u_create_locale = (pfn_create_locale)p8_sym(u, "_create_locale");
    g_crt.u_free_locale   = (pfn_free_locale)p8_sym(u, "_free_locale");
    g_crt.u_strcoll_l     = (pfn_strcoll_l)p8_sym(u, "_strcoll_l");
    g_crt.u_stricoll_l    = (pfn_strcoll_l)p8_sym(u, "_stricoll_l");
    g_crt.u_strftime_l    = (pfn_strftime_l)p8_sym(u, "_strftime_l");
    g_crt.u_tolower_l     = (pfn_tolower_l)p8_sym(u, "_tolower_l");
    g_crt.u_toupper_l     = (pfn_tolower_l)p8_sym(u, "_toupper_l");
    g_crt.u_towlower_l    = (pfn_towlower_l)p8_sym(u, "_towlower_l");

    /* stdio / io */
    g_crt.u_wfopen    = (pfn_wfopen)p8_sym(u, "_wfopen");
    g_crt.m_wfopen    = (pfn_wfopen)p8_sym(m, "_wfopen");
    g_crt.u_fopen_s   = (pfn_fopen_s)p8_sym(u, "fopen_s");
    g_crt.u_fread     = (pfn_fread)p8_sym(u, "fread");
    g_crt.m_fread     = (pfn_fread)p8_sym(m, "fread");
    g_crt.u_fread_s   = (pfn_fread_s)p8_sym(u, "fread_s");
    g_crt.u_fwrite    = (pfn_fwrite)p8_sym(u, "fwrite");
    g_crt.m_fwrite    = (pfn_fwrite)p8_sym(m, "fwrite");
    g_crt.u_fseeki64  = (pfn_fseeki64)p8_sym(u, "_fseeki64");
    g_crt.m_fseeki64  = (pfn_fseeki64)p8_sym(m, "_fseeki64");
    g_crt.u_ftelli64  = (pfn_ftelli64)p8_sym(u, "_ftelli64");
    g_crt.m_ftelli64  = (pfn_ftelli64)p8_sym(m, "_ftelli64");
    g_crt.u_fgetpos   = (pfn_fgetpos)p8_sym(u, "fgetpos");
    g_crt.u_ungetc    = (pfn_ungetc)p8_sym(u, "ungetc");
    g_crt.m_ungetc    = (pfn_ungetc)p8_sym(m, "ungetc");
    g_crt.u_setvbuf   = (pfn_setvbuf)p8_sym(u, "setvbuf");
    g_crt.u_fflush    = (pfn_fflush)p8_sym(u, "fflush");
    g_crt.u_clearerr  = (pfn_clearerr)p8_sym(u, "clearerr");
    g_crt.u_feof      = (pfn_feof)p8_sym(u, "feof");
    g_crt.u_fclose    = (pfn_fclose)p8_sym(u, "fclose");
    g_crt.m_fclose    = (pfn_fclose)p8_sym(m, "fclose");

    g_crt.u_wopen     = (pfn_wopen)p8_sym(u, "_wopen");
    g_crt.u_read      = (pfn_read)p8_sym(u, "_read");
    g_crt.u_write     = (pfn_write)p8_sym(u, "_write");
    g_crt.u_lseeki64  = (pfn_lseeki64)p8_sym(u, "_lseeki64");
    g_crt.u_pipe      = (pfn_pipe)p8_sym(u, "_pipe");
    g_crt.u_dup       = (pfn_dup)p8_sym(u, "_dup");
    g_crt.u_dup2      = (pfn_dup2)p8_sym(u, "_dup2");
    g_crt.u_fdopen    = (pfn_fdopen)p8_sym(u, "_fdopen");
    g_crt.u_get_osfhandle  = (pfn_get_osfhandle)p8_sym(u, "_get_osfhandle");
    g_crt.u_open_osfhandle = (pfn_open_osfhandle)p8_sym(u, "_open_osfhandle");
    g_crt.u_locking   = (pfn_locking)p8_sym(u, "_locking");
    g_crt.u_chsize_s  = (pfn_chsize_s)p8_sym(u, "_chsize_s");
    g_crt.u_filelengthi64 = (pfn_filelengthi64)p8_sym(u, "_filelengthi64");
    g_crt.u_commit    = (pfn_commit)p8_sym(u, "_commit");
    g_crt.u_close     = (pfn_close)p8_sym(u, "_close");
    g_crt.u_waccess_s = (pfn_waccess_s)p8_sym(u, "_waccess_s");
    g_crt.u_wstat64   = (pfn_wstat64)p8_sym(u, "_wstat64");
    g_crt.u_fstat64   = (pfn_fstat64)p8_sym(u, "_fstat64");
    g_crt.u_wmkdir    = (pfn_wmkdir)p8_sym(u, "_wmkdir");
    g_crt.u_wrmdir    = (pfn_wrmdir)p8_sym(u, "_wrmdir");
    g_crt.u_splitpath_s  = (pfn_splitpath_s)p8_sym(u, "_splitpath_s");
    g_crt.u_wsplitpath_s = (pfn_wsplitpath_s)p8_sym(u, "_wsplitpath_s");
    g_crt.u_wmakepath_s  = (pfn_wmakepath_s)p8_sym(u, "_wmakepath_s");

    /* eh / vcruntime / sort / mb / ecvt / time */
    g_crt.v_unDName     = (pfn_unDName)p8_sym(v, "__unDName");
    g_crt.m_unDName     = (pfn_unDName)p8_sym(m, "__unDName");
    g_crt.v_exc_copy    = (pfn_exc_copy)p8_sym(v, "__std_exception_copy");
    g_crt.v_exc_destroy = (pfn_exc_destroy)p8_sym(v, "__std_exception_destroy");
    g_crt.v_ti_compare  = (pfn_ti_compare)p8_sym(v, "__std_type_info_compare");
    g_crt.v_ti_hash     = (pfn_ti_hash)p8_sym(v, "__std_type_info_hash");
    g_crt.u_controlfp_s = (pfn_controlfp_s)p8_sym(u, "_controlfp_s");
    g_crt.u_statusfp    = (pfn_statusfp)p8_sym(u, "_statusfp");
    g_crt.u_clearfp     = (pfn_statusfp)p8_sym(u, "_clearfp");
    g_crt.u_qsort_s     = (pfn_qsort_s)p8_sym(u, "qsort_s");
    g_crt.u_bsearch_s   = (pfn_bsearch_s)p8_sym(u, "bsearch_s");
    g_crt.u_lfind_s     = (pfn_lfind_s)p8_sym(u, "_lfind_s");
    g_crt.u_lsearch_s   = (pfn_lsearch_s)p8_sym(u, "_lsearch_s");
    g_crt.u_mbrtowc     = (pfn_mbrtowc)p8_sym(u, "mbrtowc");
    g_crt.u_wcrtomb     = (pfn_wcrtomb)p8_sym(u, "wcrtomb");
    g_crt.u_c16rtomb    = (pfn_c16rtomb)p8_sym(u, "c16rtomb");
    g_crt.u_c32rtomb    = (pfn_c32rtomb)p8_sym(u, "c32rtomb");
    g_crt.u_mbrtoc16    = (pfn_mbrtoc16)p8_sym(u, "mbrtoc16");
    g_crt.u_mbrtoc32    = (pfn_mbrtoc32)p8_sym(u, "mbrtoc32");
    g_crt.u_ecvt_s      = (pfn_ecvt_s)p8_sym(u, "_ecvt_s");
    g_crt.u_fcvt_s      = (pfn_ecvt_s)p8_sym(u, "_fcvt_s");
    g_crt.u_gcvt_s      = (pfn_gcvt_s)p8_sym(u, "_gcvt_s");
    g_crt.u_mktime64    = (pfn_mktime64)p8_sym(u, "_mktime64");
    g_crt.u_mkgmtime64  = (pfn_mktime64)p8_sym(u, "_mkgmtime64");
    g_crt.u_gmtime64_s  = (pfn_gmtime64_s)p8_sym(u, "_gmtime64_s");
    g_crt.u_difftime64  = (pfn_difftime64)p8_sym(u, "_difftime64");
    g_crt.u_itoa_s      = (pfn_itoa_s)p8_sym(u, "_itoa_s");
    g_crt.u_i64toa_s    = (pfn_i64toa_s)p8_sym(u, "_i64toa_s");
    g_crt.u_ui64toa_s   = (pfn_ui64toa_s)p8_sym(u, "_ui64toa_s");
    g_crt.u_swab        = (pfn_swab)p8_sym(u, "_swab");
    g_crt.u_wcsrev      = (pfn_wcsrev)p8_sym(u, "_wcsrev");
    g_crt.u_strset_s    = (pfn_strset_s)p8_sym(u, "_strset_s");
    g_crt.u_signal      = (pfn_signal)p8_sym(u, "signal");
}

/* =========================================================================
 * Small Deterministic Helpers (errno, IEEE-754 hashing, variadic forwarders)
 * ========================================================================= */

static inline void u_errno_clr(void) { if (g_crt.u_errno) *g_crt.u_errno() = 0; }
static inline int  u_errno_get(void) { return g_crt.u_errno ? *g_crt.u_errno() : 0; }
static inline void m_errno_clr(void) { if (g_crt.m_errno) *g_crt.m_errno() = 0; }
static inline int  m_errno_get(void) { return g_crt.m_errno ? *g_crt.m_errno() : 0; }

static inline uint64_t dbl_bits_canon(double v) {
    if (isnan(v)) return 0x7FF8000000000000ULL;
    uint64_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static inline uint32_t flt_bits_canon(float v) {
    if (isnan(v)) return 0x7FC00000u;
    uint32_t b = 0;
    memcpy(&b, &v, sizeof(b));
    return b;
}

static int u_fmt_a(uint64_t opt, char *buf, size_t n, void *loc, const char *fmt, ...) {
    if (!g_crt.u_vsprintf) return -99;
    va_list ap;
    va_start(ap, fmt);
    int r = g_crt.u_vsprintf(opt, buf, n, fmt, loc, ap);
    va_end(ap);
    return r;
}

static int u_fmt_s_a(uint64_t opt, char *buf, size_t n, size_t cnt, void *loc, const char *fmt, ...) {
    if (!g_crt.u_vsnprintf_s) return -99;
    va_list ap;
    va_start(ap, fmt);
    int r = g_crt.u_vsnprintf_s(opt, buf, n, cnt, fmt, loc, ap);
    va_end(ap);
    return r;
}

static int u_fmt_s_w(uint64_t opt, wchar_t *buf, size_t n, size_t cnt, void *loc, const wchar_t *fmt, ...) {
    if (!g_crt.u_vsnwprintf_s) return -99;
    va_list ap;
    va_start(ap, fmt);
    int r = g_crt.u_vsnwprintf_s(opt, buf, n, cnt, fmt, loc, ap);
    va_end(ap);
    return r;
}

static int m_fmt_s_a(char *buf, size_t n, size_t cnt, const char *fmt, ...) {
    if (!g_crt.m_vsnprintf_s) return -99;
    va_list ap;
    va_start(ap, fmt);
    int r = g_crt.m_vsnprintf_s(buf, n, cnt, fmt, ap);
    va_end(ap);
    return r;
}

static int m_fmt_s_w(wchar_t *buf, size_t n, const wchar_t *fmt, ...) {
    if (!g_crt.m_vswprintf_s) return -99;
    va_list ap;
    va_start(ap, fmt);
    int r = g_crt.m_vswprintf_s(buf, n, fmt, ap);
    va_end(ap);
    return r;
}

static int u_scan_a(const char *s, size_t n, void *loc, const char *fmt, ...) {
    if (!g_crt.u_vsscanf) return -99;
    va_list ap;
    va_start(ap, fmt);
    int r = g_crt.u_vsscanf(0, s, n, fmt, loc, ap);
    va_end(ap);
    return r;
}

static int u_scan_w(const wchar_t *s, size_t n, void *loc, const wchar_t *fmt, ...) {
    if (!g_crt.u_vswscanf) return -99;
    va_list ap;
    va_start(ap, fmt);
    int r = g_crt.u_vswscanf(0, s, n, fmt, loc, ap);
    va_end(ap);
    return r;
}

static void restore_fenv_defaults(void) {
    if (g_crt.u_fesetround) g_crt.u_fesetround(P8_FE_TONEAREST);
    if (g_crt.u_feclearexcept) g_crt.u_feclearexcept(P8_FE_ALL_EXCEPT);
    if (g_crt.u_controlfp_s) {
        unsigned int cur = 0;
        g_crt.u_controlfp_s(&cur, 0, P8_MCW_RC);
        g_crt.u_controlfp_s(&cur, P8_MCW_EM, P8_MCW_EM);
    }
    if (g_crt.u_clearfp) (void)g_crt.u_clearfp();
}

static int __cdecl p8_cmp_i32_s(void *ctx, const void *a, const void *b) {
    int dir = ctx ? *(const int *)ctx : 1;
    int32_t va = *(const int32_t *)a;
    int32_t vb = *(const int32_t *)b;
    int d = (va > vb) - (va < vb);
    return dir < 0 ? -d : d;
}

/* =========================================================================
 * POOL 1: crt_str (printf, scanf, strtod/strtoull, fenv/c99, mbcs, locale)
 * ========================================================================= */

static void crt_str_stage1(sf_config_t *cfg) {
    const char *pool = "crt_str";
    uint32_t step = 0;

    /* 1. ucrtbase & msvcrt printf / vsnprintf_s / swprintf_s edge formatters */
    {
        char abuf[128];
        wchar_t wbuf[128];
        static const double kVals[7] = {
            0.0, -0.0, 3.141592653589793, 1.25e-308, 5e-324, 1.0e100, -42.5
        };
        double pos_inf = HUGE_VAL;
        double neg_inf = -HUGE_VAL;
        double qnan = g_crt.u_nan ? g_crt.u_nan("") : (0.0 / 0.0);

        for (int i = 0; i < 7; i++) {
            memset(abuf, 0xCC, sizeof(abuf));
            u_errno_clr();
            int r = u_fmt_a(P8_PRINTF_STD_SNPRINTF | P8_PRINTF_STD_ROUNDING,
                            abuf, sizeof(abuf), NULL,
                            "a=%a|g=%.6g|e=%.3e|x=%#x|u=%I64u|s=%.*s",
                            kVals[i], kVals[i], kVals[i],
                            (unsigned)(0xBEEF00u + (unsigned)i),
                            (uint64_t)(0xFFFFFFFF00000000ULL + (uint64_t)i),
                            3, "abcdef");
            uint64_t h = (r > 0) ? sf_hash_bytes(abuf, (size_t)r) : 0;
            sf_log_step(cfg, pool, 0, step++, "u_printf_edge", r, (DWORD)u_errno_get(),
                        "h=%016llx", (unsigned long long)h);
        }

        /* Special floats (Inf / -Inf / NaN) across ucrtbase vs msvcrt */
        double specials[3] = { pos_inf, neg_inf, qnan };
        for (int i = 0; i < 3; i++) {
            memset(abuf, 0, sizeof(abuf));
            u_errno_clr();
            int ru = u_fmt_a(P8_PRINTF_STD_SNPRINTF, abuf, sizeof(abuf), NULL,
                             "%f|%e|%g|%a", specials[i], specials[i], specials[i], specials[i]);
            uint64_t hu = (ru > 0) ? sf_hash_bytes(abuf, (size_t)ru) : 0;
            sf_log_step(cfg, pool, 0, step++, "u_printf_spec", ru, (DWORD)u_errno_get(),
                        "h=%016llx", (unsigned long long)hu);

            memset(abuf, 0, sizeof(abuf));
            m_errno_clr();
            int rm = m_fmt_s_a(abuf, sizeof(abuf), P8_TRUNCATE, "%f|%e|%g",
                               specials[i], specials[i], specials[i]);
            uint64_t hm = (rm > 0) ? sf_hash_bytes(abuf, (size_t)rm) : 0;
            sf_log_step(cfg, pool, 0, step++, "m_vsnprintf_spec", rm, (DWORD)m_errno_get(),
                        "h=%016llx", (unsigned long long)hm);
        }

        /* Buffer size & truncation & invalid-parameter boundaries */
        static const size_t kCaps[5] = { 0, 1, 4, 8, 64 };
        for (int i = 0; i < 5; i++) {
            memset(abuf, 0x55, sizeof(abuf));
            u_errno_clr();
            volatile int r = -1;
            volatile DWORD exc = 0;
            SF_TRY {
                r = u_fmt_s_a(0, kCaps[i] ? abuf : NULL, kCaps[i], P8_TRUNCATE, NULL,
                              "%#x:%.*s", 0x1A2Bu, 5, "hello_world");
            } SF_CATCH(exc) {
                r = -2;
            } SF_TRY_END;
            uint64_t h = (r >= 0 && kCaps[i] > 0) ? sf_hash_bytes(abuf, strnlen(abuf, kCaps[i])) : 0;
            sf_log_step(cfg, pool, 0, step++, "u_vsnprintf_s_cap", r, (DWORD)u_errno_get(),
                        "h=%016llx,seh=0x%lx", (unsigned long long)h, (unsigned long)exc);

            memset(wbuf, 0, sizeof(wbuf));
            u_errno_clr();
            int rw = u_fmt_s_w(0, kCaps[i] ? wbuf : NULL, kCaps[i], P8_TRUNCATE, NULL,
                               L"%I64u:%ls", (uint64_t)1234567890123ULL, L"wide");
            uint64_t hw = (rw >= 0 && kCaps[i] > 0) ? sf_hash_bytes(wbuf, wcsnlen(wbuf, kCaps[i]) * 2u) : 0;
            sf_log_step(cfg, pool, 0, step++, "u_vsnwprintf_s_cap", rw, (DWORD)u_errno_get(),
                        "h=%016llx", (unsigned long long)hw);
        }

        /* msvcrt swprintf_s + _set_output_format */
        memset(wbuf, 0, sizeof(wbuf));
        m_errno_clr();
        int rsw = m_fmt_s_w(wbuf, 64, L"%#x|%I64d|%.2f", 0xCAFEu, (int64_t)-9876543210LL, 1.25);
        sf_log_step(cfg, pool, 0, step++, "m_swprintf_s", rsw, (DWORD)m_errno_get(),
                    "h=%016llx", (unsigned long long)(rsw > 0 ? sf_hash_bytes(wbuf, (size_t)rsw * 2u) : 0));

        if (g_crt.m_get_outfmt && g_crt.m_set_outfmt) {
            unsigned int orig_fmt = g_crt.m_get_outfmt();
            unsigned int prev = g_crt.m_set_outfmt(1u); /* _TWO_DIGIT_EXPONENT */
            memset(abuf, 0, sizeof(abuf));
            int re = m_fmt_s_a(abuf, sizeof(abuf), P8_TRUNCATE, "%.2e", 1.5e5);
            g_crt.m_set_outfmt(orig_fmt);
            sf_log_step(cfg, pool, 0, step++, "m_outfmt_2dig", re, prev,
                        "h=%016llx", (unsigned long long)(re > 0 ? sf_hash_bytes(abuf, (size_t)re) : 0));
        } else {
            sf_log_step(cfg, pool, 0, step++, "m_outfmt_2dig", 0, 0, "skip=1");
        }
    }

    /* 2. sscanf / swscanf (scansets, %n, width limits, hex floats) */
    {
        char tok[32];
        int a = 0, b = 0, pos = -1;
        double dv = 0.0;
        uint64_t u64 = 0;

        memset(tok, 0, sizeof(tok));
        u_errno_clr();
        int r1 = u_scan_a("abc123,0x1.8p+2 9999999999999", (size_t)-1, NULL,
                          "%15[a-z]%3d,%la %I64u%n", tok, &a, &dv, &u64, &pos);
        uint64_t h1 = sf_hash_bytes(tok, strlen(tok)) ^ dbl_bits_canon(dv) ^ u64 ^ (uint64_t)(uint32_t)a;
        sf_log_step(cfg, pool, 0, step++, "u_sscanf_combo", r1, (DWORD)u_errno_get(),
                    "n=%d,h=%016llx", pos, (unsigned long long)h1);

        memset(tok, 0, sizeof(tok));
        a = b = pos = 0;
        unsigned int hexv = 0;
        int r2 = u_scan_a("12345 0xff,stop", (size_t)-1, NULL,
                          "%3d%2d %x,%15[^,]%n", &a, &b, &hexv, tok, &pos);
        sf_log_step(cfg, pool, 0, step++, "u_sscanf_width", r2, (DWORD)u_errno_get(),
                    "a=%d,b=%d,x=0x%x,n=%d,h=%016llx", a, b, hexv, pos,
                    (unsigned long long)sf_hash_bytes(tok, strlen(tok)));

        wchar_t wtok[32];
        memset(wtok, 0, sizeof(wtok));
        a = pos = 0; dv = 0.0;
        int r3 = u_scan_w(L"xyz-42 0x1.fp+3", (size_t)-1, NULL,
                          L"%10[a-z]%d %la%n", wtok, &a, &dv, &pos);
        uint64_t h3 = sf_hash_bytes(wtok, wcslen(wtok) * 2u) ^ dbl_bits_canon(dv);
        sf_log_step(cfg, pool, 0, step++, "u_swscanf_hex", r3, (DWORD)u_errno_get(),
                    "a=%d,n=%d,h=%016llx", a, pos, (unsigned long long)h3);

        if (g_crt.m_sscanf && g_crt.m_snscanf) {
            memset(tok, 0, sizeof(tok));
            a = pos = 0;
            m_errno_clr();
            int rm1 = g_crt.m_sscanf("hello,world 42", "%15[^,],%*s %d%n", tok, &a, &pos);
            int rm2 = g_crt.m_snscanf("12345678", 4, "%d", &b);
            sf_log_step(cfg, pool, 0, step++, "m_sscanf_sn", rm1 * 16 + rm2, (DWORD)m_errno_get(),
                        "a=%d,b=%d,n=%d", a, b, pos);
        } else {
            sf_log_step(cfg, pool, 0, step++, "m_sscanf_sn", 0, 0, "skip=1");
        }

        /* Invalid NULL probes under SF_TRY */
        volatile int rn = -9;
        volatile DWORD exc = 0;
        u_errno_clr();
        SF_TRY {
            rn = u_scan_a(NULL, 0, NULL, "%d", &a);
        } SF_CATCH(exc) {
            rn = -8;
        } SF_TRY_END;
        sf_log_step(cfg, pool, 0, step++, "u_sscanf_null", rn, (DWORD)u_errno_get(),
                    "seh=0x%lx", (unsigned long)exc);
    }

    /* 3. strtod / wcstod / strtoull / _strtoi64_l boundary sweep */
    {
        static const char *kDblIn[12] = {
            "0", "-0.0", "NaN", "nan(42)", "+inf", "-Infinity",
            "0x1.fp+3", "0x1p-1074", "1e400", "1e-400", "   +123.456e-2tail", ""
        };
        for (int i = 0; i < 12; i++) {
            char *ep = NULL;
            u_errno_clr();
            double v = g_crt.u_strtod ? g_crt.u_strtod(kDblIn[i], &ep) : 0.0;
            int off = ep ? (int)(ep - kDblIn[i]) : -1;
            sf_log_step(cfg, pool, 0, step++, "u_strtod", off, (DWORD)u_errno_get(),
                        "b=%016llx", (unsigned long long)dbl_bits_canon(v));
        }

        static const wchar_t *kWdblIn[4] = { L"NaN", L"-inf", L"0x1.8p+1", L"1e500" };
        for (int i = 0; i < 4; i++) {
            wchar_t *ep = NULL;
            u_errno_clr();
            double v = g_crt.u_wcstod ? g_crt.u_wcstod(kWdblIn[i], &ep) : 0.0;
            int off = ep ? (int)(ep - kWdblIn[i]) : -1;
            sf_log_step(cfg, pool, 0, step++, "u_wcstod", off, (DWORD)u_errno_get(),
                        "b=%016llx", (unsigned long long)dbl_bits_canon(v));
        }

        static const struct { const char *s; int base; } kIntIn[8] = {
            { "0", 0 }, { "18446744073709551615", 10 }, { "18446744073709551616", 10 },
            { "-1", 10 }, { "0xDEADBEEF", 0 }, { "101101", 2 }, { "zz", 36 }, { "10", 37 }
        };
        for (int i = 0; i < 8; i++) {
            char *ep = NULL;
            u_errno_clr();
            uint64_t uv = g_crt.u_strtoull ? g_crt.u_strtoull(kIntIn[i].s, &ep, kIntIn[i].base) : 0;
            int off = ep ? (int)(ep - kIntIn[i].s) : -1;
            sf_log_step(cfg, pool, 0, step++, "u_strtoull", off, (DWORD)u_errno_get(),
                        "v=%016llx", (unsigned long long)uv);
        }

        if (g_crt.u_strtoi64_l && g_crt.u_strtoui64_l) {
            static const char *kI64[4] = {
                "-9223372036854775808", "-9223372036854775809",
                "9223372036854775807", "9223372036854775808"
            };
            for (int i = 0; i < 4; i++) {
                char *ep = NULL;
                u_errno_clr();
                int64_t sv = g_crt.u_strtoi64_l(kI64[i], &ep, 10, NULL);
                sf_log_step(cfg, pool, 0, step++, "u_strtoi64_l",
                            ep ? (int)(ep - kI64[i]) : -1, (DWORD)u_errno_get(),
                            "v=%016llx", (unsigned long long)(uint64_t)sv);
            }
        }
    }

    /* 4. crt_c99 & msvcrt_fenv & msvcrt_math32 */
    {
        static const int kRnds[5] = {
            P8_FE_TONEAREST, P8_FE_DOWNWARD, P8_FE_UPWARD, P8_FE_TOWARDZERO, 0x500
        };
        if (g_crt.u_fegetround && g_crt.u_fesetround && g_crt.u_fetestexcept && g_crt.u_feclearexcept) {
            uint64_t fenv_saved[16];
            memset(fenv_saved, 0, sizeof(fenv_saved));
            if (g_crt.u_fegetenv) g_crt.u_fegetenv(fenv_saved);

            for (int i = 0; i < 5; i++) {
                int sr = g_crt.u_fesetround(kRnds[i]);
                int gr = g_crt.u_fegetround();
                g_crt.u_feclearexcept(P8_FE_ALL_EXCEPT);
                double f = g_crt.u_fma ? g_crt.u_fma(1.0e16, 1.0, 0.3) : 0.0;
                int ex = g_crt.u_fetestexcept(P8_FE_ALL_EXCEPT);
                sf_log_step(cfg, pool, 0, step++, "u_fenv_round", sr, (DWORD)gr,
                            "ex=0x%x,b=%016llx", ex, (unsigned long long)dbl_bits_canon(f));
            }
            g_crt.u_feclearexcept(P8_FE_ALL_EXCEPT);
            int rf = g_crt.u_feraiseexcept ? g_crt.u_feraiseexcept(P8_FE_INEXACT | P8_FE_OVERFLOW) : -1;
            int ex1 = g_crt.u_fetestexcept(P8_FE_ALL_EXCEPT);
            g_crt.u_feclearexcept(P8_FE_OVERFLOW);
            int ex2 = g_crt.u_fetestexcept(P8_FE_ALL_EXCEPT);
            sf_log_step(cfg, pool, 0, step++, "u_fenv_except", rf, (DWORD)ex1, "after=0x%x", ex2);

            if (g_crt.u_fesetenv) g_crt.u_fesetenv(fenv_saved);
            restore_fenv_defaults();
        } else {
            sf_log_step(cfg, pool, 0, step++, "u_fenv_round", 0, 0, "skip=1");
        }

        /* C99 math: remquo, nextafter, nextafterf, lgamma, erfc, scalbn, ilogb, lldiv */
        if (g_crt.u_remquo && g_crt.u_nextafter && g_crt.u_lgamma) {
            int q = 0;
            double rq = g_crt.u_remquo(10.5, 3.0, &q);
            double na1 = g_crt.u_nextafter(0.0, 1.0);
            double na2 = g_crt.u_nextafter(1.0, 0.0);
            float naf = g_crt.u_nextafterf ? g_crt.u_nextafterf(0.0f, -1.0f) : 0.0f;
            double lg = g_crt.u_lgamma(5.0);
            double er = g_crt.u_erfc ? g_crt.u_erfc(0.5) : 0.0;
            double sc = g_crt.u_scalbn ? g_crt.u_scalbn(1.5, 10) : 0.0;
            int il = g_crt.u_ilogb ? g_crt.u_ilogb(8.0) : 0;
            uint64_t mh = dbl_bits_canon(rq) ^ dbl_bits_canon(na1) ^ dbl_bits_canon(na2) ^
                          (uint64_t)flt_bits_canon(naf) ^ dbl_bits_canon(lg) ^
                          dbl_bits_canon(er) ^ dbl_bits_canon(sc);
            sf_log_step(cfg, pool, 0, step++, "u_c99_math", q, (DWORD)il,
                        "h=%016llx", (unsigned long long)mh);
        } else {
            sf_log_step(cfg, pool, 0, step++, "u_c99_math", 0, 0, "skip=1");
        }

        if (g_crt.m_isnan && g_crt.m_finite && g_crt.m_fpclass && g_crt.m_copysign && g_crt.m_chgsign) {
            int c1 = g_crt.m_isnan(0.0 / 0.0) ? 1 : 0;
            int c2 = g_crt.m_finite(HUGE_VAL) ? 1 : 0;
            int c3 = g_crt.m_fpclass(-0.0);
            double cs = g_crt.m_copysign(3.5, -1.0);
            double ch = g_crt.m_chgsign(cs);
            sf_log_step(cfg, pool, 0, step++, "m_math32_cls", (c1 << 1) | c2, (DWORD)c3,
                        "b=%016llx", (unsigned long long)(dbl_bits_canon(cs) ^ dbl_bits_canon(ch)));
        }

        if (g_crt.u_lldiv) {
            P8_LLDIV d = g_crt.u_lldiv(-1000000000007LL, 1000000LL);
            sf_log_step(cfg, pool, 0, step++, "u_lldiv", d.quot, (DWORD)(uint32_t)(int32_t)d.rem, "");
        }

        /* _aligned_malloc / _aligned_realloc / _aligned_msize / _aligned_free + wmemcpy_s + _wcserror_s */
        if (g_crt.u_aligned_malloc && g_crt.u_aligned_realloc && g_crt.u_aligned_msize && g_crt.u_aligned_free) {
            u_errno_clr();
            void *bad = g_crt.u_aligned_malloc(32, 3); /* invalid non-pow2 alignment */
            int ebad = u_errno_get();
            void *p = g_crt.u_aligned_malloc(48, 64);
            int aligned_ok = (p && (((uintptr_t)p & 63u) == 0)) ? 1 : 0;
            size_t ms1 = p ? g_crt.u_aligned_msize(p, 64, 0) : 0;
            void *p2 = p ? g_crt.u_aligned_realloc(p, 128, 64) : NULL;
            size_t ms2 = p2 ? g_crt.u_aligned_msize(p2, 64, 0) : 0;
            if (p2) g_crt.u_aligned_free(p2);
            else if (p) g_crt.u_aligned_free(p);
            sf_log_step(cfg, pool, 0, step++, "u_aligned_mem", (bad == NULL ? 1 : 0) * 10 + aligned_ok,
                        (DWORD)ebad, "ms=%u,%u", (unsigned)ms1, (unsigned)ms2);
        }
        if (g_crt.u_wmemcpy_s && g_crt.u_wcserror_s) {
            wchar_t dst[8] = {0}, errb[64] = {0};
            u_errno_clr();
            int r1 = g_crt.u_wmemcpy_s(dst, 2, L"abcdef", 6); /* ERANGE */
            int r2 = g_crt.u_wmemcpy_s(dst, 8, L"abcd", 4);
            int r3 = g_crt.u_wcserror_s(errb, 64, EINVAL);
            sf_log_step(cfg, pool, 0, step++, "u_c99_safe_w", r1 * 100 + r2 * 10 + r3,
                        (DWORD)u_errno_get(), "h=%016llx",
                        (unsigned long long)sf_hash_bytes(dst, 8));
        }
    }

    /* 5. msvcrt_mbcs (CP932 Shift-JIS, CP936 GBK, SBCS 0) */
    if (g_crt.u_setmbcp && g_crt.u_getmbcp) {
        int orig_cp = g_crt.u_getmbcp();
        int r_bad = g_crt.u_setmbcp(999999);
        int r_932 = g_crt.u_setmbcp(932);
        int cur_932 = g_crt.u_getmbcp();
        sf_log_step(cfg, pool, 0, step++, "u_setmbcp_932", r_bad * 10 + r_932, (DWORD)cur_932, "");

        /* Shift-JIS string: 0x82 0x5C (lead + '\\' trail byte!), then '\\', then "abc" */
        static const unsigned char kSjis[] = { 0x82, 0x5C, 0x82, 0xA0, '\\', 'A', 'b', 'c', 0x00 };
        static const unsigned char kSjis2[] = { 0x82, 0x5C, 0x82, 0xA0, '\\', 'a', 'B', 'C', 0x00 };
        static const unsigned char kNeedle[] = { 0x82, 0xA0, '\\', 0x00 };

        int l1 = g_crt.u_ismbblead ? (g_crt.u_ismbblead(0x82) ? 1 : 0) : -1;
        int l2 = g_crt.u_ismbblead ? (g_crt.u_ismbblead('A') ? 1 : 0) : -1;
        int t1 = g_crt.u_ismbbtrail ? (g_crt.u_ismbbtrail(0x5C) ? 1 : 0) : -1;
        const unsigned char *p_chr = g_crt.u_mbschr ? g_crt.u_mbschr(kSjis, '\\') : NULL;
        const unsigned char *p_rchr = g_crt.u_mbsrchr ? g_crt.u_mbsrchr(kSjis, '\\') : NULL;
        const unsigned char *p_str = g_crt.u_mbsstr ? g_crt.u_mbsstr(kSjis, kNeedle) : NULL;
        int cmp1 = g_crt.u_mbscmp ? g_crt.u_mbscmp(kSjis, kSjis2) : 0;
        int cmp2 = g_crt.u_mbsicmp ? g_crt.u_mbsicmp(kSjis, kSjis2) : 0;
        size_t mlen = g_crt.u_mbslen ? g_crt.u_mbslen(kSjis) : 0;
        sf_log_step(cfg, pool, 0, step++, "u_mbcs_932_ops",
                    (l1 << 2) | (l2 << 1) | t1,
                    (DWORD)((p_chr ? (p_chr - kSjis) : 99) * 100 +
                            (p_rchr ? (p_rchr - kSjis) : 99)),
                    "str=%d,cmp=%d,%d,len=%u",
                    p_str ? (int)(p_str - kSjis) : -1,
                    cmp1 < 0 ? -1 : (cmp1 > 0 ? 1 : 0),
                    cmp2 < 0 ? -1 : (cmp2 > 0 ? 1 : 0),
                    (unsigned)mlen);

        if (g_crt.u_mbsnbcpy && g_crt.u_mbsnbcpy_s && g_crt.u_mbslwr_s && g_crt.u_mbsupr_s) {
            unsigned char cbuf[16];
            memset(cbuf, 0xAA, sizeof(cbuf));
            g_crt.u_mbsnbcpy(cbuf, kSjis, 3); /* splits 2nd DBCS char -> NUL-padded! */
            uint64_t h1 = sf_hash_bytes(cbuf, 4);
            unsigned char sbuf[16];
            memset(sbuf, 0, sizeof(sbuf));
            u_errno_clr();
            int rs = g_crt.u_mbsnbcpy_s(sbuf, sizeof(sbuf), kSjis, 8);
            int rl = g_crt.u_mbslwr_s(sbuf, sizeof(sbuf));
            uint64_t h2 = sf_hash_bytes(sbuf, 9);
            int ru = g_crt.u_mbsupr_s(sbuf, sizeof(sbuf));
            uint64_t h3 = sf_hash_bytes(sbuf, 9);
            sf_log_step(cfg, pool, 0, step++, "u_mbcs_cpy_case", rs * 100 + rl * 10 + ru,
                        (DWORD)u_errno_get(), "h=%016llx",
                        (unsigned long long)(h1 ^ h2 ^ h3));
        }

        if (g_crt.u_mbcjistojms && g_crt.u_mbcjmstojis && g_crt.u_mbctohira && g_crt.u_mbctokata) {
            unsigned int jms = g_crt.u_mbcjistojms(0x2121u);
            unsigned int jis = g_crt.u_mbcjmstojis(jms);
            unsigned int kat = g_crt.u_mbctokata(0x82A0u);
            unsigned int hir = g_crt.u_mbctohira(kat);
            sf_log_step(cfg, pool, 0, step++, "u_mbcs_jp_conv", (int64_t)jms, (DWORD)jis,
                        "k=0x%x,h=0x%x", kat, hir);
        }

        /* Restore original MBCS code page */
        g_crt.u_setmbcp(orig_cp);
    }

    /* 6. crt_locale (_create_locale, _strcoll_l, _strftime_l, _tolower_l, _free_locale) */
    if (g_crt.u_create_locale && g_crt.u_free_locale) {
        void *loc_c = g_crt.u_create_locale(P8_LC_ALL, "C");
        void *loc_bad = g_crt.u_create_locale(P8_LC_ALL, "nonexistent_locale_xyz_999");
        void *loc_inv = g_crt.u_create_locale(999, "C");
        sf_log_step(cfg, pool, 0, step++, "u_create_locale",
                    (loc_c ? 1 : 0) | ((loc_bad ? 1 : 0) << 1) | ((loc_inv ? 1 : 0) << 2),
                    0, "");

        if (loc_c) {
            int sc = g_crt.u_strcoll_l ? g_crt.u_strcoll_l("Alpha", "beta", loc_c) : 0;
            int sic = g_crt.u_stricoll_l ? g_crt.u_stricoll_l("Alpha", "alpha", loc_c) : 0;
            int tl = g_crt.u_tolower_l ? g_crt.u_tolower_l('Z', loc_c) : 0;
            int tu = g_crt.u_toupper_l ? g_crt.u_toupper_l('a', loc_c) : 0;
            wchar_t twl = g_crt.u_towlower_l ? g_crt.u_towlower_l(L'Q', loc_c) : 0;
            struct tm tm_fix;
            memset(&tm_fix, 0, sizeof(tm_fix));
            tm_fix.tm_year = 124; /* 2024 */
            tm_fix.tm_mon  = 5;   /* June */
            tm_fix.tm_mday = 15;
            tm_fix.tm_hour = 13;
            tm_fix.tm_min  = 45;
            tm_fix.tm_sec  = 30;
            tm_fix.tm_wday = 6;   /* Saturday */
            tm_fix.tm_yday = 166;
            char tbuf[64];
            memset(tbuf, 0, sizeof(tbuf));
            size_t tn = g_crt.u_strftime_l
                ? g_crt.u_strftime_l(tbuf, sizeof(tbuf), "%Y-%m-%d %H:%M:%S %a %b %j", &tm_fix, loc_c)
                : 0;
            sf_log_step(cfg, pool, 0, step++, "u_locale_ops",
                        (sc < 0 ? -1 : (sc > 0 ? 1 : 0)) * 10 + (sic == 0 ? 0 : 1),
                        (DWORD)((tl << 8) | tu),
                        "tw=%u,tn=%u,h=%016llx", (unsigned)twl, (unsigned)tn,
                        (unsigned long long)sf_hash_bytes(tbuf, tn));
            g_crt.u_free_locale(loc_c);
        }
        if (loc_bad) g_crt.u_free_locale(loc_bad);
        if (loc_inv) g_crt.u_free_locale(loc_inv);
        g_crt.u_free_locale(NULL);
    }
}

static void crt_str_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "crt_str";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x57A20001ULL);

    void *locs[4] = { NULL, NULL, NULL, NULL };
    int orig_cp = g_crt.u_getmbcp ? g_crt.u_getmbcp() : 0;
    static const int kCps[3] = { 0, 932, 936 };
    static const int kRnds[4] = { P8_FE_TONEAREST, P8_FE_DOWNWARD, P8_FE_UPWARD, P8_FE_TOWARDZERO };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t act = sf_rng_u32(&r) % 7u;
        uint32_t slot = sf_rng_u32(&r) % 4u;
        sf_set_ctx(cfg, pool, seed, step, "str_walk");

        if (act == 0 && g_crt.u_create_locale && g_crt.u_free_locale) {
            if (locs[slot]) {
                g_crt.u_free_locale(locs[slot]);
                locs[slot] = NULL;
                sf_log_step(cfg, pool, seed, step, "loc_free", 1, 0, "s=%u", slot);
            } else {
                const char *nm = (sf_rng_u32(&r) & 1u) ? "C" : "en-US";
                locs[slot] = g_crt.u_create_locale(P8_LC_ALL, nm);
                sf_log_step(cfg, pool, seed, step, "loc_create", locs[slot] ? 1 : 0, 0, "s=%u", slot);
            }
        } else if (act == 1 && g_crt.u_setmbcp && g_crt.u_getmbcp) {
            int cp = kCps[sf_rng_u32(&r) % 3u];
            int rc = g_crt.u_setmbcp(cp);
            unsigned char s[12];
            for (int k = 0; k < 10; k++) s[k] = (unsigned char)(0x21u + (sf_rng_u32(&r) % 120u));
            s[10] = 0;
            size_t ml = g_crt.u_mbslen ? g_crt.u_mbslen(s) : 0;
            const unsigned char *p = g_crt.u_mbschr ? g_crt.u_mbschr(s, (unsigned int)s[3]) : NULL;
            sf_log_step(cfg, pool, seed, step, "mbcp_ops", rc, (DWORD)g_crt.u_getmbcp(),
                        "ml=%u,off=%d", (unsigned)ml, p ? (int)(p - s) : -1);
        } else if (act == 2 && g_crt.u_fesetround && g_crt.u_fma && g_crt.u_fetestexcept && g_crt.u_feclearexcept) {
            int rm = kRnds[sf_rng_u32(&r) % 4u];
            g_crt.u_fesetround(rm);
            g_crt.u_feclearexcept(P8_FE_ALL_EXCEPT);
            double a = (double)((int32_t)(sf_rng_u32(&r) % 2001u) - 1000) * 0.125;
            double b = (double)((int32_t)(sf_rng_u32(&r) % 201u) - 100) * 0.3;
            double c = 1.0 / 3.0;
            double v = g_crt.u_fma(a, b, c);
            int ex = g_crt.u_fetestexcept(P8_FE_ALL_EXCEPT);
            sf_log_step(cfg, pool, seed, step, "fenv_fma", rm, (DWORD)ex,
                        "b=%016llx", (unsigned long long)dbl_bits_canon(v));
        } else if (act == 3 && g_crt.u_strcoll_l && g_crt.u_strftime_l) {
            char a[8], b[8], tbuf[48];
            for (int k = 0; k < 6; k++) {
                a[k] = (char)('A' + (sf_rng_u32(&r) % 58u));
                b[k] = (char)('A' + (sf_rng_u32(&r) % 58u));
            }
            a[6] = b[6] = 0;
            int sc = g_crt.u_strcoll_l(a, b, locs[slot]);
            struct tm tm_v;
            memset(&tm_v, 0, sizeof(tm_v));
            tm_v.tm_year = 100 + (int)(sf_rng_u32(&r) % 40u);
            tm_v.tm_mon  = (int)(sf_rng_u32(&r) % 12u);
            tm_v.tm_mday = 1 + (int)(sf_rng_u32(&r) % 28u);
            tm_v.tm_hour = (int)(sf_rng_u32(&r) % 24u);
            tm_v.tm_min  = (int)(sf_rng_u32(&r) % 60u);
            tm_v.tm_sec  = (int)(sf_rng_u32(&r) % 60u);
            size_t tn = g_crt.u_strftime_l(tbuf, sizeof(tbuf), "%Y-%m-%dT%H:%M:%S", &tm_v, locs[slot]);
            sf_log_step(cfg, pool, seed, step, "loc_str_time",
                        sc < 0 ? -1 : (sc > 0 ? 1 : 0), (DWORD)tn,
                        "h=%016llx", (unsigned long long)sf_hash_bytes(tbuf, tn));
        } else if (act == 4 && g_crt.u_strtod_l && g_crt.u_strtoi64_l) {
            char nbuf[48];
            int32_t iv = (int32_t)sf_rng_u32(&r);
            snprintf(nbuf, sizeof(nbuf), "%d.%04u", iv / 100, sf_rng_u32(&r) % 10000u);
            char *ep = NULL;
            u_errno_clr();
            double dv = g_crt.u_strtod_l(nbuf, &ep, locs[slot]);
            int e1 = u_errno_get();
            int64_t sv = g_crt.u_strtoi64_l(nbuf, &ep, 10, locs[slot]);
            sf_log_step(cfg, pool, seed, step, "loc_parse", sv, (DWORD)e1,
                        "b=%016llx", (unsigned long long)dbl_bits_canon(dv));
        } else if (act == 5) {
            char obuf[64];
            memset(obuf, 0, sizeof(obuf));
            double dv = (double)((int32_t)(sf_rng_u32(&r) % 10000u) - 5000) / 7.0;
            uint64_t uv = sf_rng_u64(&r);
            int nr = u_fmt_a(P8_PRINTF_STD_SNPRINTF | P8_PRINTF_STD_ROUNDING,
                             obuf, sizeof(obuf), locs[slot], "%.4g|%#llx", dv, (unsigned long long)uv);
            sf_log_step(cfg, pool, seed, step, "u_printf_walk", nr, 0,
                        "h=%016llx", (unsigned long long)(nr > 0 ? sf_hash_bytes(obuf, (size_t)nr) : 0));
        } else {
            char sbuf[48], tok[24];
            int iv = 0, pos = -1;
            double dv = 0.0;
            snprintf(sbuf, sizeof(sbuf), "k%u:%d %.3f",
                     sf_rng_u32(&r) % 100u, (int)(sf_rng_u32(&r) % 500u) - 250,
                     (double)(sf_rng_u32(&r) % 1000u) * 0.25);
            memset(tok, 0, sizeof(tok));
            int nr = u_scan_a(sbuf, (size_t)-1, locs[slot], "%20[^:]:%d %lf%n", tok, &iv, &dv, &pos);
            sf_log_step(cfg, pool, seed, step, "u_sscanf_walk", nr, (DWORD)(uint32_t)pos,
                        "h=%016llx", (unsigned long long)(sf_hash_bytes(tok, strlen(tok)) ^ dbl_bits_canon(dv)));
        }
    }

    /* Teardown: free all locales, restore fenv & mbcp */
    for (int i = 0; i < 4; i++) {
        if (locs[i] && g_crt.u_free_locale) g_crt.u_free_locale(locs[i]);
    }
    restore_fenv_defaults();
    if (g_crt.u_setmbcp) g_crt.u_setmbcp(orig_cp);
}

static void crt_str_stage3a(sf_config_t *cfg) {
    const char *pool = "crt_str";
    static const char kSeedScan[] = "abc_123,-0x1.fp+4 9876543210";
    static const char kSeedNum[]  = "+1.7976931348623157e+308";
    static const uint8_t kSeedMb[] = { 0x82, 0x5C, 0x83, 0x41, 'X', 0x81, 0x40, 'y', 0x82, 0xA0 };
    static const char kSafeFmtChars[] = "aAbBcdHIjmMpSUwWxXyY -:/0123456789";

    int orig_cp = g_crt.u_getmbcp ? g_crt.u_getmbcp() : 0;
    void *loc_c = g_crt.u_create_locale ? g_crt.u_create_locale(P8_LC_ALL, "C") : NULL;
    struct tm tm_fix;
    memset(&tm_fix, 0, sizeof(tm_fix));
    tm_fix.tm_year = 124; tm_fix.tm_mon = 5; tm_fix.tm_mday = 15;
    tm_fix.tm_hour = 13; tm_fix.tm_min = 45; tm_fix.tm_sec = 30;
    tm_fix.tm_wday = 6; tm_fix.tm_yday = 166;

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A01ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;

            /* Mutated sscanf input */
            uint8_t sbuf[64];
            memset(sbuf, 0, sizeof(sbuf));
            memcpy(sbuf, kSeedScan, sizeof(kSeedScan) - 1);
            size_t slen = sf_mutate_blob(&r, sbuf, sizeof(kSeedScan) - 1, sizeof(sbuf) - 1);
            sbuf[slen] = 0;
            char tok[32];
            double dv = 0.0;
            uint64_t u64 = 0;
            int npos = -1;
            memset(tok, 0, sizeof(tok));
            u_errno_clr();
            int rs = u_scan_a((const char *)sbuf, slen, NULL, "%31[^,],%la %I64u%n", tok, &dv, &u64, &npos);
            sf_log_step(cfg, pool, seed, step, "mut_sscanf", rs, (DWORD)u_errno_get(),
                        "n=%d,h=%016llx", npos,
                        (unsigned long long)(sf_hash_bytes(tok, strnlen(tok, 31)) ^ dbl_bits_canon(dv) ^ u64));

            /* Mutated strtod / strtoull input */
            uint8_t nbuf[64];
            memset(nbuf, 0, sizeof(nbuf));
            memcpy(nbuf, kSeedNum, sizeof(kSeedNum) - 1);
            size_t nlen = sf_mutate_blob(&r, nbuf, sizeof(kSeedNum) - 1, sizeof(nbuf) - 1);
            nbuf[nlen] = 0;
            char *ep = NULL;
            u_errno_clr();
            double dval = g_crt.u_strtod ? g_crt.u_strtod((const char *)nbuf, &ep) : 0.0;
            int e_d = u_errno_get();
            u_errno_clr();
            uint64_t uval = g_crt.u_strtoull ? g_crt.u_strtoull((const char *)nbuf, &ep, 0) : 0;
            sf_log_step(cfg, pool, seed, step + 100u, "mut_strtod_ull",
                        ep ? (int)(ep - (char *)nbuf) : -1, (DWORD)((e_d << 8) | u_errno_get()),
                        "h=%016llx", (unsigned long long)(dbl_bits_canon(dval) ^ uval));

            /* Mutated CP932 / CP936 MBCS buffer */
            if (g_crt.u_setmbcp && g_crt.u_mbslen && g_crt.u_mbsnbcpy_s && g_crt.u_mbschr) {
                g_crt.u_setmbcp((m & 1u) ? 936 : 932);
                uint8_t mb[48];
                memset(mb, 0, sizeof(mb));
                memcpy(mb, kSeedMb, sizeof(kSeedMb));
                size_t mblen = sf_mutate_blob(&r, mb, sizeof(kSeedMb), sizeof(mb) - 1);
                mb[mblen] = 0;
                size_t cnt = g_crt.u_mbslen(mb);
                unsigned char out[32];
                memset(out, 0, sizeof(out));
                u_errno_clr();
                int rc = g_crt.u_mbsnbcpy_s(out, sizeof(out), mb, 12);
                const unsigned char *hit = g_crt.u_mbschr(mb, '\\');
                sf_log_step(cfg, pool, seed, step + 200u, "mut_mbcs", rc, (DWORD)cnt,
                            "off=%d,h=%016llx", hit ? (int)(hit - mb) : -1,
                            (unsigned long long)sf_hash_bytes(out, sizeof(out)));
            }

            /* Mutated safe strftime format */
            if (g_crt.u_strftime_l) {
                char fmt[32], out[96];
                size_t flen = 4u + (sf_rng_u32(&r) % 12u);
                size_t p = 0;
                for (size_t k = 0; k < flen && p + 2 < sizeof(fmt); k++) {
                    if (sf_rng_pct(&r, 45)) {
                        fmt[p++] = '%';
                        fmt[p++] = kSafeFmtChars[sf_rng_u32(&r) % 20u];
                    } else {
                        fmt[p++] = kSafeFmtChars[20u + (sf_rng_u32(&r) % 14u)];
                    }
                }
                fmt[p] = 0;
                memset(out, 0, sizeof(out));
                u_errno_clr();
                size_t tn = g_crt.u_strftime_l(out, sizeof(out), fmt, &tm_fix, loc_c);
                sf_log_step(cfg, pool, seed, step + 300u, "mut_strftime", (int64_t)tn,
                            (DWORD)u_errno_get(), "h=%016llx",
                            (unsigned long long)sf_hash_bytes(out, tn));
            }
        }
    }

    if (loc_c && g_crt.u_free_locale) g_crt.u_free_locale(loc_c);
    if (g_crt.u_setmbcp) g_crt.u_setmbcp(orig_cp);
}

typedef struct StrMtCtx {
    volatile LONG stop;
} StrMtCtx;

static DWORD WINAPI crt_str_mt_worker(LPVOID arg) {
    StrMtCtx *c = (StrMtCtx *)arg;
    p8_install_thread_iph();
    sf_rng_t r;
    sf_rng_seed(&r, (uint64_t)GetCurrentThreadId() ^ 0x57B0ULL);
    char buf[96];
    struct tm tm_fix;
    memset(&tm_fix, 0, sizeof(tm_fix));
    tm_fix.tm_year = 124; tm_fix.tm_mon = 5; tm_fix.tm_mday = 15;
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        void *loc = g_crt.u_create_locale ? g_crt.u_create_locale(P8_LC_ALL, "C") : NULL;
        if (loc) {
            if (g_crt.u_strcoll_l) (void)g_crt.u_strcoll_l("abc", "abd", loc);
            if (g_crt.u_strftime_l) (void)g_crt.u_strftime_l(buf, sizeof(buf), "%Y-%m-%d", &tm_fix, loc);
            if (g_crt.u_free_locale) g_crt.u_free_locale(loc);
        }
        (void)u_fmt_a(P8_PRINTF_STD_SNPRINTF, buf, sizeof(buf), NULL, "%.3e|%u", 3.14159, sf_rng_u32(&r));
        int v = 0;
        (void)u_scan_a("42", 2, NULL, "%d", &v);
        if (g_crt.u_strtod) (void)g_crt.u_strtod("0x1.fp+2", NULL);
        if (g_crt.u_fesetround && g_crt.u_fma) {
            g_crt.u_fesetround((sf_rng_u32(&r) & 1u) ? P8_FE_UPWARD : P8_FE_DOWNWARD);
            (void)g_crt.u_fma(1.1, 2.2, 3.3);
            g_crt.u_fesetround(P8_FE_TONEAREST);
        }
    }
    restore_fenv_defaults();
    return 0;
}

static void crt_str_stage3b(sf_config_t *cfg) {
    StrMtCtx ctx = { 0 };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, crt_str_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "crt_str", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 2: crt_io (ucrtbase/msvcrt FILE* stdio + low-level fd + file/path)
 * ========================================================================= */

static void crt_io_stage1(sf_config_t *cfg) {
    const char *pool = "crt_io";
    uint32_t step = 0;
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8r3_io1")) return;

    WCHAR f1[MAX_PATH], f2[MAX_PATH], sub[MAX_PATH];
    _snwprintf(f1, MAX_PATH, L"%ls\\stdio.bin", dir);
    _snwprintf(f2, MAX_PATH, L"%ls\\fdio.bin", dir);
    _snwprintf(sub, MAX_PATH, L"%ls\\subdir", dir);

    char f1_a[MAX_PATH];
    WideCharToMultiByte(CP_ACP, 0, f1, -1, f1_a, MAX_PATH, NULL, NULL);

    /* 1. Invalid-parameter probes (protected by custom IPH + SF_TRY -> clean EINVAL/EBADF) */
    {
        void *fp = (void *)(uintptr_t)0x1;
        u_errno_clr();
        int r_fs = g_crt.u_fopen_s ? g_crt.u_fopen_s(&fp, NULL, "rb") : -1;
        sf_log_step(cfg, pool, 0, step++, "u_fopen_s_null", r_fs, (DWORD)u_errno_get(),
                    "fp=%d", fp == NULL ? 0 : 1);

        u_errno_clr();
        void *f_badm = g_crt.u_wfopen ? g_crt.u_wfopen(f1, L"zzz_bad_mode") : NULL;
        sf_log_step(cfg, pool, 0, step++, "u_wfopen_badmode", f_badm ? 1 : 0, (DWORD)u_errno_get(), "");
        if (f_badm && g_crt.u_fclose) g_crt.u_fclose(f_badm);

        u_errno_clr();
        int r_cl = g_crt.u_close ? g_crt.u_close(-1) : -1;
        int e_cl = u_errno_get();
        u_errno_clr();
        int r_dp = g_crt.u_dup ? g_crt.u_dup(9999) : -1;
        int e_dp = u_errno_get();
        u_errno_clr();
        intptr_t oh = g_crt.u_get_osfhandle ? g_crt.u_get_osfhandle(-1) : -1;
        int e_oh = u_errno_get();
        sf_log_step(cfg, pool, 0, step++, "u_fd_bad_probes", r_cl * 10 + r_dp,
                    (DWORD)((e_cl << 16) | (e_dp << 8) | e_oh),
                    "oh=%d", oh == (intptr_t)-1 ? -1 : 1);
    }

    /* 2. ucrtbase FILE* lifecycle: _wfopen, setvbuf, fwrite, fflush, _fseeki64, _ftelli64, ungetc, fread_s, fclose */
    if (g_crt.u_wfopen && g_crt.u_fwrite && g_crt.u_fread && g_crt.u_fseeki64 && g_crt.u_ftelli64 && g_crt.u_fclose) {
        u_errno_clr();
        void *f = g_crt.u_wfopen(f1, L"wb+");
        sf_log_step(cfg, pool, 0, step++, "u_wfopen_wbp", f ? 1 : 0, (DWORD)u_errno_get(), "");
        if (f) {
            char vbuf[512];
            int r_vb = g_crt.u_setvbuf ? g_crt.u_setvbuf(f, vbuf, _IOFBF, sizeof(vbuf)) : 0;
            const char *msg = "0123456789ABCDEF";
            size_t wn = g_crt.u_fwrite(msg, 1, 16, f);
            int r_fl = g_crt.u_fflush ? g_crt.u_fflush(f) : 0;
            int64_t pos1 = g_crt.u_ftelli64(f);
            int r_sk_bad = g_crt.u_fseeki64(f, -5, SEEK_SET);
            int e_sk_bad = u_errno_get();
            int r_sk0 = g_crt.u_fseeki64(f, 4, SEEK_SET);
            int r_ug = g_crt.u_ungetc ? g_crt.u_ungetc('Z', f) : -1;
            char rbuf[32];
            memset(rbuf, 0, sizeof(rbuf));
            size_t rn = g_crt.u_fread(rbuf, 1, 8, f);
            /* fread_s short-buffer rejection */
            u_errno_clr();
            size_t rns = g_crt.u_fread_s ? g_crt.u_fread_s(rbuf, 2, 1, 8, f) : 0;
            int e_rns = u_errno_get();
            int64_t gp = -1;
            int r_gp = g_crt.u_fgetpos ? g_crt.u_fgetpos(f, &gp) : -1;
            int r_fc = g_crt.u_fclose(f);
            sf_log_step(cfg, pool, 0, step++, "u_stdio_ops",
                        (int64_t)(wn * 100 + rn), (DWORD)e_sk_bad,
                        "vb=%d,fl=%d,p=%lld,sk=%d,%d,ug=%d,rns=%u(%d),gp=%d(%lld),fc=%d,h=%016llx",
                        r_vb, r_fl, (long long)pos1, r_sk_bad, r_sk0, r_ug,
                        (unsigned)rns, e_rns, r_gp, (long long)gp, r_fc,
                        (unsigned long long)sf_hash_bytes(rbuf, rn));
        }

        /* Reopen via fopen_s read-only */
        void *f_ro = NULL;
        u_errno_clr();
        int r_op = g_crt.u_fopen_s ? g_crt.u_fopen_s(&f_ro, f1_a, "rb") : -1;
        char rbuf2[32];
        memset(rbuf2, 0, sizeof(rbuf2));
        size_t rn2 = (f_ro) ? g_crt.u_fread(rbuf2, 1, sizeof(rbuf2), f_ro) : 0;
        int is_eof = (f_ro && g_crt.u_feof) ? (g_crt.u_feof(f_ro) ? 1 : 0) : -1;
        if (f_ro && g_crt.u_clearerr) g_crt.u_clearerr(f_ro);
        int is_eof2 = (f_ro && g_crt.u_feof) ? (g_crt.u_feof(f_ro) ? 1 : 0) : -1;
        if (f_ro) g_crt.u_fclose(f_ro);
        sf_log_step(cfg, pool, 0, step++, "u_fopen_s_ro", r_op, (DWORD)rn2,
                    "eof=%d->%d,h=%016llx", is_eof, is_eof2,
                    (unsigned long long)sf_hash_bytes(rbuf2, rn2));
    }

    /* 3. msvcrt FILE* basic roundtrip (separate CRT instance!) */
    if (g_crt.m_wfopen && g_crt.m_fwrite && g_crt.m_fread && g_crt.m_fseeki64 && g_crt.m_fclose) {
        m_errno_clr();
        void *mf = g_crt.m_wfopen(f1, L"rb+");
        char mbuf[16];
        memset(mbuf, 0, sizeof(mbuf));
        size_t mr = mf ? g_crt.m_fread(mbuf, 1, 6, mf) : 0;
        int mug = (mf && g_crt.m_ungetc) ? g_crt.m_ungetc('Q', mf) : -1;
        int64_t mp = (mf && g_crt.m_ftelli64) ? g_crt.m_ftelli64(mf) : -1;
        int mcl = mf ? g_crt.m_fclose(mf) : -1;
        sf_log_step(cfg, pool, 0, step++, "m_stdio_rt", (int64_t)mr, (DWORD)m_errno_get(),
                    "ug=%d,p=%lld,cl=%d,h=%016llx", mug, (long long)mp, mcl,
                    (unsigned long long)sf_hash_bytes(mbuf, mr));
    }

    /* 4. Low-level FD sweep: _wopen, _write, _lseeki64, _filelengthi64, _chsize_s, _commit, _locking, _dup/_dup2, _fdopen, _get/_open_osfhandle */
    if (g_crt.u_wopen && g_crt.u_write && g_crt.u_read && g_crt.u_close) {
        u_errno_clr();
        int fd = g_crt.u_wopen(f2, P8_O_RDWR | P8_O_CREAT | P8_O_TRUNC | P8_O_BINARY,
                               P8_S_IREAD | P8_S_IWRITE);
        sf_log_step(cfg, pool, 0, step++, "u_wopen_rw", fd >= 0 ? 1 : -1, (DWORD)u_errno_get(), "");
        if (fd >= 0) {
            int wn = g_crt.u_write(fd, "HELLO_LOWIO_DATA", 16);
            int r_cm = g_crt.u_commit ? g_crt.u_commit(fd) : 0;
            int64_t fl1 = g_crt.u_filelengthi64 ? g_crt.u_filelengthi64(fd) : -1;
            int r_ch1 = g_crt.u_chsize_s ? g_crt.u_chsize_s(fd, 64) : -1;
            int64_t fl2 = g_crt.u_filelengthi64 ? g_crt.u_filelengthi64(fd) : -1;
            u_errno_clr();
            int r_ch_neg = g_crt.u_chsize_s ? g_crt.u_chsize_s(fd, -1) : -1;
            int e_ch_neg = u_errno_get();
            int r_ch2 = g_crt.u_chsize_s ? g_crt.u_chsize_s(fd, 10) : -1;
            int64_t fl3 = g_crt.u_filelengthi64 ? g_crt.u_filelengthi64(fd) : -1;
            sf_log_step(cfg, pool, 0, step++, "u_fd_size_commit", wn, (DWORD)e_ch_neg,
                        "cm=%d,fl=%lld,%lld,%lld,ch=%d,%d,%d", r_cm,
                        (long long)fl1, (long long)fl2, (long long)fl3,
                        r_ch1, r_ch_neg, r_ch2);

            /* _locking: lock [0, 8), test non-blocking conflict on a second open fd, unlock */
            if (g_crt.u_locking && g_crt.u_lseeki64) {
                g_crt.u_lseeki64(fd, 0, SEEK_SET);
                u_errno_clr();
                int lk1 = g_crt.u_locking(fd, P8_LK_NBLCK, 8);
                int fd_other = g_crt.u_wopen(f2, P8_O_RDWR | P8_O_BINARY, 0);
                u_errno_clr();
                int lk_conf = (fd_other >= 0) ? g_crt.u_locking(fd_other, P8_LK_NBLCK, 8) : -9;
                int e_conf = u_errno_get();
                if (fd_other >= 0) g_crt.u_close(fd_other);
                int lk_un = g_crt.u_locking(fd, P8_LK_UNLCK, 8);
                u_errno_clr();
                int lk_bad = g_crt.u_locking(fd, 99, 8);
                int e_bad = u_errno_get();
                sf_log_step(cfg, pool, 0, step++, "u_locking",
                            lk1 * 100 + lk_conf * 10 + lk_un,
                            (DWORD)((e_conf << 8) | e_bad), "bad=%d", lk_bad);
            }

            /* _dup / _dup2 / _get_osfhandle / _open_osfhandle / _fdopen */
            int fd_dup = g_crt.u_dup ? g_crt.u_dup(fd) : -1;
            int r_d2_self = (fd_dup >= 0 && g_crt.u_dup2) ? g_crt.u_dup2(fd_dup, fd_dup) : -1;
            intptr_t os_h = g_crt.u_get_osfhandle ? g_crt.u_get_osfhandle(fd) : -1;
            int os_ok = (os_h != (intptr_t)-1 && os_h != 0) ? 1 : 0;
            int fd_from_h = -1;
            if (os_ok && g_crt.u_open_osfhandle) {
                HANDLE hdup = INVALID_HANDLE_VALUE;
                if (DuplicateHandle(GetCurrentProcess(), (HANDLE)os_h, GetCurrentProcess(),
                                    &hdup, 0, FALSE, DUPLICATE_SAME_ACCESS)) {
                    fd_from_h = g_crt.u_open_osfhandle((intptr_t)hdup, P8_O_RDONLY | P8_O_BINARY);
                    if (fd_from_h < 0) CloseHandle(hdup);
                }
            }
            int64_t fl_h = (fd_from_h >= 0 && g_crt.u_filelengthi64) ? g_crt.u_filelengthi64(fd_from_h) : -1;
            void *f_wrap = (fd_dup >= 0 && g_crt.u_fdopen) ? g_crt.u_fdopen(fd_dup, "rb+") : NULL;
            char fdbuf[16];
            memset(fdbuf, 0, sizeof(fdbuf));
            size_t fdrn = 0;
            if (f_wrap) {
                if (g_crt.u_fseeki64) g_crt.u_fseeki64(f_wrap, 0, SEEK_SET);
                fdrn = g_crt.u_fread(fdbuf, 1, 10, f_wrap);
                g_crt.u_fclose(f_wrap); /* closes fd_dup too */
                fd_dup = -1;
            }
            if (fd_dup >= 0) g_crt.u_close(fd_dup);
            if (fd_from_h >= 0) g_crt.u_close(fd_from_h);
            sf_log_step(cfg, pool, 0, step++, "u_fd_dup_osf_fdopen",
                        os_ok * 10 + (f_wrap ? 1 : 0), (DWORD)fdrn,
                        "d2s=%d,flh=%lld,h=%016llx", r_d2_self, (long long)fl_h,
                        (unsigned long long)sf_hash_bytes(fdbuf, fdrn));

            /* _fstat64 */
            if (g_crt.u_fstat64) {
                P8_STAT64 st;
                memset(&st, 0, sizeof(st));
                int r_st = g_crt.u_fstat64(fd, &st);
                sf_log_step(cfg, pool, 0, step++, "u_fstat64", r_st, (DWORD)(st.st_mode & 0xF000u),
                            "sz=%lld", (long long)st.st_size);
            }

            int r_c = g_crt.u_close(fd);
            /* Post-close probe on immediately closed fd (not yet reused) */
            u_errno_clr();
            int r_c2 = g_crt.u_close(fd);
            sf_log_step(cfg, pool, 0, step++, "u_fd_dbl_close", r_c * 10 + r_c2,
                        (DWORD)u_errno_get(), "");
        }

        /* _pipe roundtrip */
        if (g_crt.u_pipe) {
            int pfd[2] = { -1, -1 };
            u_errno_clr();
            int rp = g_crt.u_pipe(pfd, 4096, P8_O_BINARY | P8_O_NOINHERIT);
            int pw = -1, pr = -1;
            char pbuf[16];
            memset(pbuf, 0, sizeof(pbuf));
            if (rp == 0) {
                pw = g_crt.u_write(pfd[1], "PIPE_MSG", 8);
                pr = g_crt.u_read(pfd[0], pbuf, 8);
                g_crt.u_close(pfd[0]);
                g_crt.u_close(pfd[1]);
            }
            sf_log_step(cfg, pool, 0, step++, "u_pipe_rt", rp, (DWORD)(pw * 16 + pr),
                        "h=%016llx", (unsigned long long)sf_hash_bytes(pbuf, pr > 0 ? (size_t)pr : 0));
        }
    }

    /* 5. File / dir / stat / splitpath helpers */
    if (g_crt.u_wmkdir && g_crt.u_waccess_s && g_crt.u_wstat64 && g_crt.u_wrmdir) {
        int r_mk = g_crt.u_wmkdir(sub);
        int r_ac0 = g_crt.u_waccess_s(sub, 0);
        int r_ac_bad = g_crt.u_waccess_s(sub, 99);
        P8_STAT64 st;
        memset(&st, 0, sizeof(st));
        int r_st = g_crt.u_wstat64(sub, &st);
        int r_rm = g_crt.u_wrmdir(sub);
        sf_log_step(cfg, pool, 0, step++, "u_file_dir_ops",
                    r_mk * 1000 + r_ac0 * 100 + r_st * 10 + r_rm,
                    (DWORD)r_ac_bad, "mode=0x%x", (unsigned)(st.st_mode & 0xF000u));
    }

    if (g_crt.u_wsplitpath_s && g_crt.u_wmakepath_s) {
        wchar_t drv[8] = {0}, pdir[64] = {0}, fn[32] = {0}, ext[16] = {0}, joined[128] = {0};
        int r1 = g_crt.u_wsplitpath_s(L"C:\\Alpha\\Beta\\file.name.txt",
                                      drv, 8, pdir, 64, fn, 32, ext, 16);
        int r2 = g_crt.u_wmakepath_s(joined, 128, drv, pdir, fn, ext);
        int r3 = g_crt.u_wsplitpath_s(L"C:\\Alpha\\file.txt", drv, 1, pdir, 64, fn, 32, ext, 16); /* ERANGE */
        sf_log_step(cfg, pool, 0, step++, "u_wsplit_makepath", r1 * 100 + r2 * 10 + r3, 0,
                    "h=%016llx", (unsigned long long)sf_hash_bytes(joined, wcslen(joined) * 2u));
    }

    sf_rm_tree(dir);
}

static int fd_in_table(const int *fds, int n, int cand) {
    if (cand < 3) return 1; /* never touch stdin/stdout/stderr */
    for (int i = 0; i < n; i++) {
        if (fds[i] == cand) return 1;
    }
    return 0;
}

static void crt_io_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "crt_io";
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8r3_io2")) return;

    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0x10570002ULL);

    void *fps[4] = { NULL, NULL, NULL, NULL };
    int   fds[4] = { -1, -1, -1, -1 };
    int   locked[4] = { 0, 0, 0, 0 };
    int   last_closed_fd = -1;

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t act = sf_rng_u32(&r) % 10u;
        uint32_t slot = sf_rng_u32(&r) % 4u;
        sf_set_ctx(cfg, pool, seed, step, "io_walk");

        if (act == 0 && g_crt.u_wfopen && g_crt.u_fclose) {
            if (fps[slot]) {
                int rc = g_crt.u_fclose(fps[slot]);
                fps[slot] = NULL;
                sf_log_step(cfg, pool, seed, step, "fp_close", rc, 0, "s=%u", slot);
            } else {
                WCHAR p[MAX_PATH];
                _snwprintf(p, MAX_PATH, L"%ls\\f%u.bin", dir, slot);
                u_errno_clr();
                fps[slot] = g_crt.u_wfopen(p, (sf_rng_u32(&r) & 1u) ? L"wb+" : L"ab+");
                sf_log_step(cfg, pool, seed, step, "fp_open", fps[slot] ? 1 : 0,
                            (DWORD)u_errno_get(), "s=%u", slot);
            }
        } else if (act == 1 && fps[slot] && g_crt.u_fwrite && g_crt.u_fflush) {
            uint8_t data[16];
            size_t len = 1u + (sf_rng_u32(&r) % 16u);
            for (size_t k = 0; k < len; k++) data[k] = (uint8_t)(sf_rng_u32(&r) & 0xFFu);
            size_t wn = g_crt.u_fwrite(data, 1, len, fps[slot]);
            int fl = g_crt.u_fflush(fps[slot]);
            sf_log_step(cfg, pool, seed, step, "fp_write", (int64_t)wn, (DWORD)(uint32_t)fl, "s=%u", slot);
        } else if (act == 2 && fps[slot] && g_crt.u_fseeki64 && g_crt.u_fread && g_crt.u_ftelli64) {
            int64_t off = (int64_t)(sf_rng_u32(&r) % 8u);
            int rs = g_crt.u_fseeki64(fps[slot], off, SEEK_SET);
            if (sf_rng_pct(&r, 35) && g_crt.u_ungetc) (void)g_crt.u_ungetc('A' + (int)slot, fps[slot]);
            uint8_t rbuf[16];
            memset(rbuf, 0, sizeof(rbuf));
            size_t rn = g_crt.u_fread(rbuf, 1, 12, fps[slot]);
            int64_t pos = g_crt.u_ftelli64(fps[slot]);
            sf_log_step(cfg, pool, seed, step, "fp_seek_read", (int64_t)rn, (DWORD)(uint32_t)rs,
                        "p=%lld,h=%016llx", (long long)pos,
                        (unsigned long long)sf_hash_bytes(rbuf, rn));
        } else if (act == 3 && g_crt.u_wopen && g_crt.u_close) {
            if (fds[slot] >= 0) {
                if (locked[slot] && g_crt.u_locking && g_crt.u_lseeki64) {
                    g_crt.u_lseeki64(fds[slot], 0, SEEK_SET);
                    g_crt.u_locking(fds[slot], P8_LK_UNLCK, 4);
                    locked[slot] = 0;
                }
                int closed_fd = fds[slot];
                int rc = g_crt.u_close(closed_fd);
                fds[slot] = -1;
                last_closed_fd = closed_fd;
                sf_log_step(cfg, pool, seed, step, "fd_close", rc, 0, "s=%u", slot);
            } else {
                WCHAR p[MAX_PATH];
                _snwprintf(p, MAX_PATH, L"%ls\\d%u.bin", dir, slot);
                u_errno_clr();
                fds[slot] = g_crt.u_wopen(p, P8_O_RDWR | P8_O_CREAT | P8_O_BINARY,
                                          P8_S_IREAD | P8_S_IWRITE);
                if (fds[slot] == last_closed_fd) last_closed_fd = -1;
                sf_log_step(cfg, pool, seed, step, "fd_open", fds[slot] >= 0 ? 1 : -1,
                            (DWORD)u_errno_get(), "s=%u", slot);
            }
        } else if (act == 4 && fds[slot] >= 0 && g_crt.u_write && g_crt.u_chsize_s && g_crt.u_filelengthi64) {
            uint8_t d[8];
            for (int k = 0; k < 8; k++) d[k] = (uint8_t)(sf_rng_u32(&r) & 0xFFu);
            int wn = g_crt.u_write(fds[slot], d, 8);
            int64_t newsz = (int64_t)(sf_rng_u32(&r) % 48u);
            int rc = g_crt.u_chsize_s(fds[slot], newsz);
            int64_t fl = g_crt.u_filelengthi64(fds[slot]);
            sf_log_step(cfg, pool, seed, step, "fd_wr_chsize", wn, (DWORD)rc,
                        "fl=%lld", (long long)fl);
        } else if (act == 5 && fds[slot] >= 0 && g_crt.u_locking && g_crt.u_lseeki64) {
            g_crt.u_lseeki64(fds[slot], 0, SEEK_SET);
            u_errno_clr();
            if (!locked[slot]) {
                int rl = g_crt.u_locking(fds[slot], P8_LK_NBLCK, 4);
                if (rl == 0) locked[slot] = 1;
                sf_log_step(cfg, pool, seed, step, "fd_lock", rl, (DWORD)u_errno_get(), "s=%u", slot);
            } else {
                int ru = g_crt.u_locking(fds[slot], P8_LK_UNLCK, 4);
                if (ru == 0) locked[slot] = 0;
                sf_log_step(cfg, pool, seed, step, "fd_unlock", ru, (DWORD)u_errno_get(), "s=%u", slot);
            }
        } else if (act == 6 && fds[slot] >= 0 && !locked[slot] && g_crt.u_dup && g_crt.u_fdopen && g_crt.u_fclose) {
            uint32_t fslot = (slot + 1u) % 4u;
            if (!fps[fslot]) {
                int d2 = g_crt.u_dup(fds[slot]);
                if (d2 == last_closed_fd) last_closed_fd = -1;
                void *nf = (d2 >= 0) ? g_crt.u_fdopen(d2, "rb+") : NULL;
                if (nf) {
                    fps[fslot] = nf;
                } else if (d2 >= 0) {
                    g_crt.u_close(d2);
                }
                sf_log_step(cfg, pool, seed, step, "fd_dup_fdopen", nf ? 1 : 0, 0, "s=%u->%u", slot, fslot);
            } else {
                sf_log_step(cfg, pool, seed, step, "io_noop", 0, 0, "");
            }
        } else if (act == 7 && g_crt.u_pipe && g_crt.u_write && g_crt.u_read && g_crt.u_close) {
            int pfd[2] = { -1, -1 };
            int rp = g_crt.u_pipe(pfd, 512, P8_O_BINARY | P8_O_NOINHERIT);
            int wn = -1, rn = -1;
            char b[8] = {0};
            if (rp == 0) {
                if (pfd[0] == last_closed_fd || pfd[1] == last_closed_fd) last_closed_fd = -1;
                wn = g_crt.u_write(pfd[1], "ABCD", 4);
                rn = g_crt.u_read(pfd[0], b, 4);
                g_crt.u_close(pfd[0]);
                g_crt.u_close(pfd[1]);
            }
            sf_log_step(cfg, pool, seed, step, "fd_pipe_step", rp, (DWORD)(wn * 10 + rn),
                        "h=%016llx", (unsigned long long)sf_hash_bytes(b, rn > 0 ? (size_t)rn : 0));
        } else if (act == 8 && last_closed_fd >= 3 && !fd_in_table(fds, 4, last_closed_fd) && g_crt.u_close) {
            /* Safe post-close / double-close probe on definitely closed fd */
            int probe_fd = last_closed_fd;
            /* Also ensure none of our FILE* slots wrap probe_fd via _fileno? No: we only set
             * last_closed_fd when closing a raw fds[] slot, and reset it on any dup/open/pipe reuse.
             * Still, only probe if no fps[] is open or probe with read-only _filelengthi64 first. */
            int any_fp = (fps[0] || fps[1] || fps[2] || fps[3]) ? 1 : 0;
            if (!any_fp) {
                u_errno_clr();
                int64_t fl = g_crt.u_filelengthi64 ? g_crt.u_filelengthi64(probe_fd) : -1;
                int e1 = u_errno_get();
                u_errno_clr();
                int rc = g_crt.u_close(probe_fd);
                int e2 = u_errno_get();
                sf_log_step(cfg, pool, seed, step, "fd_post_close", rc, (DWORD)((e1 << 8) | e2),
                            "fl=%lld", (long long)fl);
            } else {
                sf_log_step(cfg, pool, seed, step, "io_noop", 0, 0, "");
            }
        } else {
            sf_log_step(cfg, pool, seed, step, "io_noop", 0, 0, "");
        }
    }

    /* Clean teardown: zero leaked FILE* or fds */
    for (int i = 0; i < 4; i++) {
        if (fps[i] && g_crt.u_fclose) g_crt.u_fclose(fps[i]);
    }
    for (int i = 0; i < 4; i++) {
        if (fds[i] >= 0) {
            if (locked[i] && g_crt.u_locking && g_crt.u_lseeki64) {
                g_crt.u_lseeki64(fds[i], 0, SEEK_SET);
                g_crt.u_locking(fds[i], P8_LK_UNLCK, 4);
            }
            if (g_crt.u_close) g_crt.u_close(fds[i]);
        }
    }
    sf_rm_tree(dir);
}

static void crt_io_stage3a(sf_config_t *cfg) {
    const char *pool = "crt_io";
    WCHAR dir[MAX_PATH];
    if (!sf_make_temp_dir(dir, MAX_PATH, L"p8r3_io3a")) return;

    WCHAR fpath[MAX_PATH];
    _snwprintf(fpath, MAX_PATH, L"%ls\\blob.dat", dir);
    static const char kSeedPath[] = "C:\\DirA\\SubB\\sample.tar.gz";
    static const char kSeedMode[] = "rb+";

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        DeleteFileW(fpath); /* isolate every seed for --seed / --shrink replay */
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A02ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;

            /* Mutated _splitpath_s path */
            if (g_crt.u_splitpath_s) {
                uint8_t pbuf[64];
                memset(pbuf, 0, sizeof(pbuf));
                memcpy(pbuf, kSeedPath, sizeof(kSeedPath) - 1);
                size_t plen = sf_mutate_blob(&r, pbuf, sizeof(kSeedPath) - 1, sizeof(pbuf) - 1);
                pbuf[plen] = 0;
                char drv[16] = {0}, pd[64] = {0}, fn[64] = {0}, ex[32] = {0};
                u_errno_clr();
                int rs = g_crt.u_splitpath_s((const char *)pbuf, drv, sizeof(drv),
                                             pd, sizeof(pd), fn, sizeof(fn), ex, sizeof(ex));
                uint64_t h = sf_hash_bytes(drv, strnlen(drv, 15)) ^
                             sf_hash_bytes(pd, strnlen(pd, 63)) ^
                             sf_hash_bytes(fn, strnlen(fn, 63)) ^
                             sf_hash_bytes(ex, strnlen(ex, 31));
                sf_log_step(cfg, pool, seed, step, "mut_splitpath", rs, (DWORD)u_errno_get(),
                            "h=%016llx", (unsigned long long)h);
            }

            /* Mutated fopen mode string (safe: never creates outside temp dir) */
            if (g_crt.u_wfopen && g_crt.u_fclose) {
                uint8_t mbuf[16];
                memset(mbuf, 0, sizeof(mbuf));
                memcpy(mbuf, kSeedMode, sizeof(kSeedMode) - 1);
                size_t mlen = sf_mutate_blob(&r, mbuf, sizeof(kSeedMode) - 1, 10);
                wchar_t wmode[16];
                for (size_t k = 0; k < mlen; k++) wmode[k] = (wchar_t)(mbuf[k] & 0x7Fu);
                wmode[mlen] = 0;
                u_errno_clr();
                void *f = g_crt.u_wfopen(fpath, wmode);
                int e = u_errno_get();
                if (f) g_crt.u_fclose(f);
                sf_log_step(cfg, pool, seed, step + 100u, "mut_fopen_mode", f ? 1 : 0, (DWORD)e, "");
            }

            /* Mutated file payload written & read back through binary/ungetc */
            if (g_crt.u_wfopen && g_crt.u_fwrite && g_crt.u_fread && g_crt.u_fseeki64 && g_crt.u_fclose) {
                uint8_t data[64];
                memset(data, 0x41, sizeof(data));
                size_t dlen = sf_mutate_blob(&r, data, 16, sizeof(data));
                void *f = g_crt.u_wfopen(fpath, L"wb+");
                uint64_t rh = 0;
                size_t rn = 0;
                if (f) {
                    g_crt.u_fwrite(data, 1, dlen, f);
                    g_crt.u_fseeki64(f, 0, SEEK_SET);
                    uint8_t back[64];
                    memset(back, 0, sizeof(back));
                    rn = g_crt.u_fread(back, 1, sizeof(back), f);
                    rh = sf_hash_bytes(back, rn);
                    g_crt.u_fclose(f);
                }
                sf_log_step(cfg, pool, seed, step + 200u, "mut_io_blob",
                            (int64_t)(rn == dlen ? 1 : 0), (DWORD)rn,
                            "h=%016llx", (unsigned long long)rh);
            }
        }
    }

    sf_rm_tree(dir);
}

typedef struct IoMtCtx {
    volatile LONG stop;
    WCHAR dir[MAX_PATH];
} IoMtCtx;

static DWORD WINAPI crt_io_mt_worker(LPVOID arg) {
    IoMtCtx *c = (IoMtCtx *)arg;
    p8_install_thread_iph();
    WCHAR fp[MAX_PATH];
    _snwprintf(fp, MAX_PATH, L"%ls\\t_%lu.bin", c->dir, (unsigned long)GetCurrentThreadId());
    char buf[32];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_crt.u_wfopen && g_crt.u_fwrite && g_crt.u_fread && g_crt.u_fseeki64 && g_crt.u_fclose) {
            void *f = g_crt.u_wfopen(fp, L"wb+");
            if (f) {
                g_crt.u_fwrite("MT_IO_DATA_12345", 1, 16, f);
                g_crt.u_fseeki64(f, 0, SEEK_SET);
                g_crt.u_fread(buf, 1, 16, f);
                g_crt.u_fclose(f);
            }
        }
        if (g_crt.u_pipe && g_crt.u_write && g_crt.u_read && g_crt.u_close) {
            int pfd[2] = { -1, -1 };
            if (g_crt.u_pipe(pfd, 512, P8_O_BINARY | P8_O_NOINHERIT) == 0) {
                g_crt.u_write(pfd[1], "XY", 2);
                g_crt.u_read(pfd[0], buf, 2);
                g_crt.u_close(pfd[0]);
                g_crt.u_close(pfd[1]);
            }
        }
    }
    return 0;
}

static void crt_io_stage3b(sf_config_t *cfg) {
    IoMtCtx ctx;
    memset(&ctx, 0, sizeof(ctx));
    if (!sf_make_temp_dir(ctx.dir, MAX_PATH, L"p8r3_io3b")) {
        sf_log_step(cfg, "crt_io", 0, 9999, "mt_stress", 0, 0, "ok=1");
        return;
    }
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, crt_io_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_rm_tree(ctx.dir);
    sf_log_step(cfg, "crt_io", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * POOL 3: crt_eh (vcruntime/unDName/controlfp/qsort_s/mbr/ecvt/UTC time/SEH)
 * ========================================================================= */

/* Dedicated noinline helper with no SF_TRY frames: MinGW x64 -O2 setjmp/longjmp
 * uses RtlUnwindEx frame pointers that collide with adjacent returns_twice SF_TRY frames. */
#if defined(__GNUC__) || defined(__clang__)
__attribute__((noinline))
#elif defined(_MSC_VER)
__declspec(noinline)
#endif
static int p8_setjmp_longjmp_probe(int *out_val) {
    jmp_buf jb;
    volatile int sj_val = 0;
    int jr = setjmp(jb);
    if (jr == 0) {
        sj_val = 77;
        longjmp(jb, 13);
    }
    if (out_val) *out_val = sj_val;
    return jr;
}

static void crt_eh_stage1(sf_config_t *cfg) {
    const char *pool = "crt_eh";
    uint32_t step = 0;

    /* 1. __unDName (msvcrt always + optional vcruntime140 with fixed skip=1 if absent) */
    {
        static const char *kMangled[8] = {
            "?foo@@YAHH@Z",
            "??1exception@@UEAA@XZ",
            "?bar@Ns@@SAXPEBD_K@Z",
            "??0?$Vec@H@@QEAA@XZ",
            "??_7type_info@@6B@",
            "",
            "plain_symbol",
            "??"
        };
        char out[256];
        for (int i = 0; i < 8; i++) {
            if (g_crt.m_unDName) {
                memset(out, 0, sizeof(out));
                char *r = g_crt.m_unDName(out, kMangled[i], (int)sizeof(out),
                                          p8_heap_alloc, p8_heap_free, 0);
                uint64_t h = r ? sf_hash_bytes(r, strlen(r)) : 0;
                sf_log_step(cfg, pool, 0, step++, "m_unDName", r ? 1 : 0, 0,
                            "h=%016llx", (unsigned long long)h);
            } else {
                sf_log_step(cfg, pool, 0, step++, "m_unDName", 0, 0, "skip=1");
            }
        }
        /* Optional vcruntime140.dll exports (fixed step count via skip=1 if absent on CI) */
        if (g_crt.v_unDName) {
            memset(out, 0, sizeof(out));
            char *r = g_crt.v_unDName(out, "?foo@@YAHH@Z", (int)sizeof(out),
                                      p8_heap_alloc, p8_heap_free, 0);
            sf_log_step(cfg, pool, 0, step++, "v_unDName", r ? 1 : 0, 0,
                        "h=%016llx", (unsigned long long)(r ? sf_hash_bytes(r, strlen(r)) : 0));
        } else {
            sf_log_step(cfg, pool, 0, step++, "v_unDName", 0, 0, "skip=1");
        }
        if (g_crt.v_exc_copy && g_crt.v_exc_destroy) {
            P8_EXC_DATA src = { "err_msg_1", 1 };
            P8_EXC_DATA dst = { NULL, 0 };
            g_crt.v_exc_copy(&src, &dst);
            uint64_t h = dst.what ? sf_hash_bytes(dst.what, strlen(dst.what)) : 0;
            int df = dst.do_free ? 1 : 0;
            g_crt.v_exc_destroy(&dst);
            sf_log_step(cfg, pool, 0, step++, "v_std_exc", df, dst.what == NULL ? 0 : 1,
                        "h=%016llx", (unsigned long long)h);
        } else {
            sf_log_step(cfg, pool, 0, step++, "v_std_exc", 0, 0, "skip=1");
        }
        if (g_crt.v_ti_compare && g_crt.v_ti_hash) {
            P8_TI_DATA t1 = { NULL, ".?AVAlpha@@" };
            P8_TI_DATA t2 = { NULL, ".?AVBeta@@" };
            int c1 = g_crt.v_ti_compare(&t1, &t1);
            int c2 = g_crt.v_ti_compare(&t1, &t2);
            size_t h1 = g_crt.v_ti_hash(&t1);
            sf_log_step(cfg, pool, 0, step++, "v_std_ti",
                        (c1 == 0 ? 0 : 1) * 10 + (c2 < 0 ? -1 : (c2 > 0 ? 1 : 0)),
                        0, "h=%016llx", (unsigned long long)h1);
        } else {
            sf_log_step(cfg, pool, 0, step++, "v_std_ti", 0, 0, "skip=1");
        }
    }

    /* 2. _controlfp_s / _clearfp / _statusfp / _fpreset */
    if (g_crt.u_controlfp_s && g_crt.u_clearfp && g_crt.u_statusfp) {
        unsigned int orig_cw = 0, cur = 0;
        int r0 = g_crt.u_controlfp_s(&orig_cw, 0, 0);
        int r1 = g_crt.u_controlfp_s(&cur, P8_FE_UPWARD, P8_MCW_RC);
        unsigned int rc_up = cur & P8_MCW_RC;
        int r2 = g_crt.u_controlfp_s(&cur, P8_FE_TOWARDZERO, P8_MCW_RC);
        unsigned int rc_tz = cur & P8_MCW_RC;
        (void)g_crt.u_clearfp();
        unsigned int st0 = g_crt.u_statusfp();
        g_crt.u_controlfp_s(&cur, orig_cw, P8_MCW_RC | P8_MCW_EM);
        sf_log_step(cfg, pool, 0, step++, "u_controlfp_s", r0 * 100 + r1 * 10 + r2,
                    (DWORD)(rc_up | (rc_tz << 12)), "st0=0x%x", st0);
    } else {
        sf_log_step(cfg, pool, 0, step++, "u_controlfp_s", 0, 0, "skip=1");
    }

    /* 3. qsort_s / bsearch_s / _lfind_s / _lsearch_s */
    if (g_crt.u_qsort_s && g_crt.u_bsearch_s && g_crt.u_lfind_s && g_crt.u_lsearch_s) {
        int32_t arr[12] = { 42, -5, 17, 0, 17, 99, -100, 8, 0, 0, 0, 0 };
        int dir = 1;
        g_crt.u_qsort_s(arr, 8, sizeof(int32_t), p8_cmp_i32_s, &dir);
        uint64_t h_asc = sf_hash_bytes(arr, 8 * sizeof(int32_t));
        int32_t key_hit = 17, key_miss = 55;
        int32_t *f1 = (int32_t *)g_crt.u_bsearch_s(&key_hit, arr, 8, sizeof(int32_t), p8_cmp_i32_s, &dir);
        int32_t *f2 = (int32_t *)g_crt.u_bsearch_s(&key_miss, arr, 8, sizeof(int32_t), p8_cmp_i32_s, &dir);
        unsigned int num = 8;
        int32_t *lf = (int32_t *)g_crt.u_lfind_s(&key_hit, arr, &num, sizeof(int32_t), p8_cmp_i32_s, &dir);
        int32_t *ls = (int32_t *)g_crt.u_lsearch_s(&key_miss, arr, &num, sizeof(int32_t), p8_cmp_i32_s, &dir);
        /* Invalid NULL comparator probe */
        u_errno_clr();
        g_crt.u_qsort_s(arr, 8, sizeof(int32_t), NULL, NULL);
        int e_bad = u_errno_get();
        sf_log_step(cfg, pool, 0, step++, "u_sort_search_s",
                    (f1 ? (int)(f1 - arr) : -1) * 100 + (f2 ? 1 : 0) * 10 + (lf ? 1 : 0),
                    (DWORD)e_bad, "num=%u,ls=%d,h=%016llx", num,
                    ls ? (int)(ls - arr) : -1, (unsigned long long)h_asc);
    }

    /* 4. mbrtowc / wcrtomb / c16rtomb / c32rtomb / mbrtoc16 / mbrtoc32 */
    if (g_crt.u_mbrtowc && g_crt.u_wcrtomb && g_crt.u_c16rtomb && g_crt.u_c32rtomb) {
        P8_MBSTATE st;
        memset(&st, 0, sizeof(st));
        wchar_t wc = 0;
        u_errno_clr();
        size_t r1 = g_crt.u_mbrtowc(&wc, "A", 1, &st);
        size_t r2 = g_crt.u_mbrtowc(&wc, "", 1, &st);
        size_t r3 = g_crt.u_mbrtowc(NULL, NULL, 0, &st);
        char mb[8];
        memset(mb, 0, sizeof(mb));
        size_t r4 = g_crt.u_wcrtomb(mb, L'Z', &st);
        size_t r5 = g_crt.u_c16rtomb(mb, (uint16_t)'M', &st);
        memset(&st, 0, sizeof(st));
        size_t r6 = g_crt.u_c32rtomb(mb, (uint32_t)'Q', &st);
        u_errno_clr();
        memset(&st, 0, sizeof(st));
        size_t r7 = g_crt.u_c32rtomb(mb, 0x110000u, &st); /* invalid scalar -> (size_t)-1, EILSEQ */
        int e7 = u_errno_get();
        sf_log_step(cfg, pool, 0, step++, "u_mbr_c16_c32",
                    (int64_t)(r1 * 1000 + r2 * 100 + r3 * 10 + r4),
                    (DWORD)e7, "c16=%u,c32=%u,bad=%d",
                    (unsigned)r5, (unsigned)r6, r7 == (size_t)-1 ? -1 : (int)r7);
    }

    /* 5. _ecvt_s / _fcvt_s / _gcvt_s (ucrtbase + msvcrt) */
    if (g_crt.u_ecvt_s && g_crt.u_fcvt_s && g_crt.u_gcvt_s) {
        static const double kNums[5] = { 0.0, -0.0, 1.5, 12345.6789, -0.00012345 };
        for (int i = 0; i < 5; i++) {
            char eb[32], fb[32], gb[32];
            int ed = -99, es = -99, fd = -99, fs = -99;
            memset(eb, 0, sizeof(eb)); memset(fb, 0, sizeof(fb)); memset(gb, 0, sizeof(gb));
            int re = g_crt.u_ecvt_s(eb, sizeof(eb), kNums[i], 6, &ed, &es);
            int rf = g_crt.u_fcvt_s(fb, sizeof(fb), kNums[i], 4, &fd, &fs);
            int rg = g_crt.u_gcvt_s(gb, sizeof(gb), kNums[i], 6);
            uint64_t h = sf_hash_bytes(eb, strlen(eb)) ^ sf_hash_bytes(fb, strlen(fb)) ^
                         sf_hash_bytes(gb, strlen(gb));
            sf_log_step(cfg, pool, 0, step++, "u_efg_cvt_s", re * 100 + rf * 10 + rg,
                        (DWORD)((es << 1) | fs), "d=%d,%d,h=%016llx", ed, fd,
                        (unsigned long long)h);
        }
        /* Short buffer & NULL probes */
        char sb[4] = {0};
        int d = 0, s = 0;
        u_errno_clr();
        int re_s = g_crt.u_ecvt_s(sb, 4, 123.45, 6, &d, &s);
        int rg_s = g_crt.u_gcvt_s(sb, 4, 12345.67, 6);
        int re_n = g_crt.u_ecvt_s(NULL, 10, 1.0, 4, &d, &s);
        sf_log_step(cfg, pool, 0, step++, "u_cvt_s_err", re_s * 10000 + rg_s * 100 + re_n,
                    (DWORD)u_errno_get(), "");
    }

    /* 6. UTC time: _mkgmtime64 / _gmtime64_s / _difftime64 + TZ-independent _mktime64 */
    if (g_crt.u_mkgmtime64 && g_crt.u_gmtime64_s && g_crt.u_difftime64) {
        static const struct { int y, m, d, H, M, S; } kDates[5] = {
            { 70, 0, 1, 0, 0, 0 },      /* 1970-01-01 00:00:00 -> 0 */
            { 100, 1, 29, 12, 34, 56 }, /* 2000-02-29 leap */
            { 138, 0, 19, 3, 14, 7 },   /* 2038-01-19 */
            { 200, 0, 1, 0, 0, 0 },     /* 2100-01-01 */
            { 60, 0, 1, 0, 0, 0 }       /* pre-1970 -> -1 */
        };
        for (int i = 0; i < 5; i++) {
            struct tm t;
            memset(&t, 0, sizeof(t));
            t.tm_year = kDates[i].y; t.tm_mon = kDates[i].m; t.tm_mday = kDates[i].d;
            t.tm_hour = kDates[i].H; t.tm_min = kDates[i].M; t.tm_sec = kDates[i].S;
            u_errno_clr();
            int64_t ts = g_crt.u_mkgmtime64(&t);
            struct tm rt;
            memset(&rt, 0, sizeof(rt));
            int rg = g_crt.u_gmtime64_s(&rt, &ts);
            uint64_t h = (rg == 0) ? sf_hash_bytes(&rt, sizeof(rt)) : 0;
            sf_log_step(cfg, pool, 0, step++, "u_utc_time64", ts, (DWORD)rg,
                        "wd=%d,yd=%d,h=%016llx", t.tm_wday, t.tm_yday, (unsigned long long)h);
        }
        double df = g_crt.u_difftime64(1000000LL, 250000LL);
        /* TZ-independent _mktime64: invalid year & 1-hour summer delta */
        int64_t mk_bad = -99, mk_delta = -99;
        if (g_crt.u_mktime64) {
            struct tm tb = {0};
            tb.tm_year = -100; tb.tm_mday = 1;
            mk_bad = g_crt.u_mktime64(&tb);
            struct tm t1 = {0}, t2 = {0};
            t1.tm_year = 124; t1.tm_mon = 6; t1.tm_mday = 15; t1.tm_hour = 11; t1.tm_isdst = -1;
            t2 = t1; t2.tm_hour = 12;
            int64_t v1 = g_crt.u_mktime64(&t1);
            int64_t v2 = g_crt.u_mktime64(&t2);
            mk_delta = (v1 >= 0 && v2 >= 0) ? (v2 - v1) : -1;
        }
        sf_log_step(cfg, pool, 0, step++, "u_mktime_tzfree", mk_delta,
                    (DWORD)(mk_bad == -1 ? 1 : 0), "df=%016llx",
                    (unsigned long long)dbl_bits_canon(df));
    }

    /* 7. _itoa_s / _i64toa_s / _ui64toa_s / _itow_s / _swab / _wcsrev / _strset_s / _strerror_s */
    if (g_crt.u_itoa_s && g_crt.u_i64toa_s && g_crt.u_ui64toa_s && g_crt.u_swab && g_crt.u_wcsrev) {
        char b1[32] = {0}, b2[32] = {0}, b3[32] = {0}, sw[8] = "ABCDEF", st[8] = "hello";
        wchar_t wb[16] = L"12345";
        int r1 = g_crt.u_itoa_s(-255, b1, sizeof(b1), 16);
        int r2 = g_crt.u_i64toa_s(-9223372036854775807LL - 1LL, b2, sizeof(b2), 10);
        int r3 = g_crt.u_ui64toa_s(0xDEADBEEFCAFEBABEULL, b3, sizeof(b3), 16);
        char sw_out[8] = {0};
        g_crt.u_swab(sw, sw_out, 6);
        g_crt.u_wcsrev(wb);
        int r4 = g_crt.u_strset_s ? g_crt.u_strset_s(st, sizeof(st), 'X') : 0;
        uint64_t h = sf_hash_bytes(b1, strlen(b1)) ^ sf_hash_bytes(b2, strlen(b2)) ^
                     sf_hash_bytes(b3, strlen(b3)) ^ sf_hash_bytes(sw_out, 6) ^
                     sf_hash_bytes(wb, 10) ^ sf_hash_bytes(st, 5);
        sf_log_step(cfg, pool, 0, step++, "u_extra_conv", r1 * 1000 + r2 * 100 + r3 * 10 + r4,
                    0, "h=%016llx", (unsigned long long)h);
    }

    /* 8. Safe SEH RaiseException + nested SF_TRY + setjmp/longjmp + signal restore */
    {
        volatile DWORD c1 = 0, c2 = 0, c_av = 0, c_in = 0, c_out = 0;
        SF_TRY_FILTER(p8_seh_filter) {
            RaiseException(P8_EXC_CUSTOM_1, 0, 0, NULL);
        } SF_CATCH(c1) {
        } SF_TRY_END;

        ULONG_PTR args[2] = { 0x1122u, 0x3344u };
        SF_TRY_FILTER(p8_seh_filter) {
            RaiseException(P8_EXC_CUSTOM_2, EXCEPTION_NONCONTINUABLE, 2, args);
        } SF_CATCH(c2) {
        } SF_TRY_END;

        SF_TRY {
            volatile uintptr_t bad_addr = 0x10;
            volatile int *badp = (volatile int *)bad_addr;
            (void)*badp;
        } SF_CATCH(c_av) {
        } SF_TRY_END;

        /* Nested SF_TRY */
        SF_TRY_FILTER(p8_seh_filter) {
            SF_TRY_FILTER(p8_seh_filter) {
                RaiseException(P8_EXC_CUSTOM_3, 0, 0, NULL);
            } SF_CATCH(c_in) {
                RaiseException(P8_EXC_CUSTOM_1, 0, 0, NULL);
            } SF_TRY_END;
        } SF_CATCH(c_out) {
        } SF_TRY_END;

        sf_log_step(cfg, pool, 0, step++, "seh_raise_nested",
                    (int64_t)(c1 == P8_EXC_CUSTOM_1 && c2 == P8_EXC_CUSTOM_2 &&
                              c_av == EXCEPTION_ACCESS_VIOLATION &&
                              c_in == P8_EXC_CUSTOM_3 && c_out == P8_EXC_CUSTOM_1),
                    (DWORD)c_av, "c1=0x%lx,c2=0x%lx,in=0x%lx,out=0x%lx",
                    (unsigned long)c1, (unsigned long)c2,
                    (unsigned long)c_in, (unsigned long)c_out);

        /* setjmp / longjmp */
        int sj_val = 0;
        int jr = p8_setjmp_longjmp_probe(&sj_val);
        sf_log_step(cfg, pool, 0, step++, "setjmp_longjmp", jr, (DWORD)sj_val, "");

        /* signal(SIGFPE) set + restore (no fatal raise) */
        if (g_crt.u_signal) {
            p8_sig_fn old = g_crt.u_signal(SIGFPE, SIG_IGN);
            p8_sig_fn prev = g_crt.u_signal(SIGFPE, old);
            sf_log_step(cfg, pool, 0, step++, "u_signal_fpe",
                        prev == SIG_IGN ? 1 : 0, 0, "");
        } else {
            sf_log_step(cfg, pool, 0, step++, "u_signal_fpe", 0, 0, "skip=1");
        }

        /* Optional legacy DLL presence probe (always skip=1 if absent so steps never shift) */
        if (g_crt.h_msvcirt) {
#ifdef _WIN64
            void *p_ios = p8_sym(g_crt.h_msvcirt, "??0ios@@IEAA@XZ");
#else
            void *p_ios = p8_sym(g_crt.h_msvcirt, "??0ios@@IAE@XZ");
#endif
            sf_log_step(cfg, pool, 0, step++, "opt_msvcirt", p_ios ? 1 : 0, 0, "");
        } else {
            sf_log_step(cfg, pool, 0, step++, "opt_msvcirt", 0, 0, "skip=1");
        }
    }
}

static void crt_eh_stage2_seed(sf_config_t *cfg, uint64_t seed) {
    const char *pool = "crt_eh";
    sf_rng_t r;
    sf_rng_seed(&r, seed ^ 0xEA570003ULL);

    int32_t arr[24];
    unsigned int num = 6;
    for (unsigned int i = 0; i < num; i++) arr[i] = (int32_t)(sf_rng_u32(&r) % 200u) - 100;
    P8_MBSTATE mb_st;
    memset(&mb_st, 0, sizeof(mb_st));
    P8_EXC_DATA exc_slot = { NULL, 0 };
    static const unsigned int kRnds[4] = { 0x000u, 0x100u, 0x200u, 0x300u };
    static const char *kSyms[4] = {
        "?f@@YAHXZ", "??0A@@QEAA@H@Z", "?g@N@@SAXPEBD@Z", "??1B@@UEAA@XZ"
    };

    for (uint32_t step = 0; step < cfg->steps; step++) {
        uint32_t act = sf_rng_u32(&r) % 7u;
        sf_set_ctx(cfg, pool, seed, step, "eh_walk");

        if (act == 0 && g_crt.u_controlfp_s && g_crt.u_ecvt_s && g_crt.u_gcvt_s) {
            unsigned int cur = 0;
            unsigned int rm = kRnds[sf_rng_u32(&r) % 4u];
            g_crt.u_controlfp_s(&cur, rm, P8_MCW_RC);
            double v = (double)((int32_t)(sf_rng_u32(&r) % 20000u) - 10000) / 13.0;
            char eb[32] = {0}, gb[32] = {0};
            int dec = 0, sgn = 0;
            int re = g_crt.u_ecvt_s(eb, sizeof(eb), v, 6, &dec, &sgn);
            int rg = g_crt.u_gcvt_s(gb, sizeof(gb), v, 6);
            sf_log_step(cfg, pool, seed, step, "eh_fp_cvt", re * 10 + rg, (DWORD)rm,
                        "d=%d,s=%d,h=%016llx", dec, sgn,
                        (unsigned long long)(sf_hash_bytes(eb, strlen(eb)) ^ sf_hash_bytes(gb, strlen(gb))));
        } else if (act == 1 && g_crt.u_qsort_s && g_crt.u_bsearch_s && g_crt.u_lsearch_s) {
            int dir = (sf_rng_u32(&r) & 1u) ? 1 : -1;
            g_crt.u_qsort_s(arr, num, sizeof(int32_t), p8_cmp_i32_s, &dir);
            int32_t key = (int32_t)(sf_rng_u32(&r) % 200u) - 100;
            int32_t *bs = (int32_t *)g_crt.u_bsearch_s(&key, arr, num, sizeof(int32_t), p8_cmp_i32_s, &dir);
            if (!bs && num < 20) {
                (void)g_crt.u_lsearch_s(&key, arr, &num, sizeof(int32_t), p8_cmp_i32_s, &dir);
            }
            sf_log_step(cfg, pool, seed, step, "eh_sort_walk", bs ? 1 : 0, (DWORD)num,
                        "h=%016llx", (unsigned long long)sf_hash_bytes(arr, num * sizeof(int32_t)));
        } else if (act == 2 && g_crt.u_mbrtowc && g_crt.u_c16rtomb) {
            char ch = (char)(0x20u + (sf_rng_u32(&r) % 95u));
            wchar_t wc = 0;
            size_t r1 = g_crt.u_mbrtowc(&wc, &ch, 1, &mb_st);
            char out[8] = {0};
            size_t r2 = g_crt.u_c16rtomb(out, (uint16_t)wc, &mb_st);
            sf_log_step(cfg, pool, seed, step, "eh_mbr_walk", (int64_t)(r1 * 10 + r2),
                        (DWORD)(unsigned char)out[0], "");
        } else if (act == 3 && g_crt.u_mkgmtime64 && g_crt.u_gmtime64_s) {
            struct tm t;
            memset(&t, 0, sizeof(t));
            t.tm_year = 70 + (int)(sf_rng_u32(&r) % 120u);
            t.tm_mon  = (int)(sf_rng_u32(&r) % 12u);
            t.tm_mday = 1 + (int)(sf_rng_u32(&r) % 28u);
            t.tm_hour = (int)(sf_rng_u32(&r) % 24u);
            t.tm_min  = (int)(sf_rng_u32(&r) % 60u);
            t.tm_sec  = (int)(sf_rng_u32(&r) % 60u);
            int64_t ts = g_crt.u_mkgmtime64(&t);
            struct tm rt;
            memset(&rt, 0, sizeof(rt));
            int rg = g_crt.u_gmtime64_s(&rt, &ts);
            sf_log_step(cfg, pool, seed, step, "eh_utc_walk", ts, (DWORD)rg,
                        "h=%016llx", (unsigned long long)(rg == 0 ? sf_hash_bytes(&rt, sizeof(rt)) : 0));
        } else if (act == 4 && g_crt.m_unDName) {
            char out[128] = {0};
            const char *sym = kSyms[sf_rng_u32(&r) % 4u];
            unsigned short fl = (unsigned short)((sf_rng_u32(&r) & 1u) ? 0x1000u : 0u);
            char *res = g_crt.m_unDName(out, sym, (int)sizeof(out), p8_heap_alloc, p8_heap_free, fl);
            sf_log_step(cfg, pool, seed, step, "eh_undname_walk", res ? 1 : 0, fl,
                        "h=%016llx", (unsigned long long)(res ? sf_hash_bytes(res, strlen(res)) : 0));
        } else if (act == 5) {
            uint32_t pick = sf_rng_u32(&r); /* always advance RNG even when optional DLL absent */
            if (g_crt.v_exc_copy && g_crt.v_exc_destroy) {
                if (exc_slot.what) {
                    g_crt.v_exc_destroy(&exc_slot);
                    sf_log_step(cfg, pool, seed, step, "eh_exc_slot", 2, 0, "");
                } else {
                    P8_EXC_DATA src = { (pick & 1u) ? "ex_a" : "ex_beta", 1 };
                    g_crt.v_exc_copy(&src, &exc_slot);
                    sf_log_step(cfg, pool, seed, step, "eh_exc_slot", exc_slot.what ? 1 : 0,
                                exc_slot.do_free, "");
                }
            } else {
                sf_log_step(cfg, pool, seed, step, "eh_exc_slot", 0, 0, "skip=1");
            }
        } else {
            DWORD code = (sf_rng_u32(&r) & 1u) ? P8_EXC_CUSTOM_1 : P8_EXC_CUSTOM_3;
            volatile DWORD caught = 0;
            SF_TRY_FILTER(p8_seh_filter) {
                RaiseException(code, 0, 0, NULL);
            } SF_CATCH(caught) {
            } SF_TRY_END;
            sf_log_step(cfg, pool, seed, step, "eh_seh_walk", caught == code ? 1 : 0,
                        (DWORD)caught, "");
        }
    }

    if (exc_slot.what && g_crt.v_exc_destroy) g_crt.v_exc_destroy(&exc_slot);
    restore_fenv_defaults();
}

static void crt_eh_stage3a(sf_config_t *cfg) {
    const char *pool = "crt_eh";
    static const char kSeedSym[] = "??0?$Map@HV?$Vec@PEBD@std@@@ns@@QEAA@AEBV01@H@Z";

    for (uint32_t si = 0; si < cfg->num_seeds; si++) {
        uint64_t seed = cfg->seed_start + si;
        sf_rng_t r;
        sf_rng_seed(&r, seed ^ 0x3A03ULL);

        for (uint32_t m = 0; m < 4; m++) {
            uint32_t step = 8000u + m;

            /* Mutated __unDName mangled symbol */
            {
                uint8_t mbuf[96];
                memset(mbuf, 0, sizeof(mbuf));
                memcpy(mbuf, kSeedSym, sizeof(kSeedSym) - 1);
                size_t len = sf_mutate_blob(&r, mbuf, sizeof(kSeedSym) - 1, sizeof(mbuf) - 1);
                mbuf[len] = 0;
                if (g_crt.m_unDName) {
                    char out[256];
                    memset(out, 0, sizeof(out));
                    volatile int ok = 0;
                    volatile DWORD exc = 0;
                    SF_TRY {
                        char *res = g_crt.m_unDName(out, (const char *)mbuf, (int)sizeof(out),
                                                    p8_heap_alloc, p8_heap_free, 0);
                        ok = res ? 1 : 0;
                    } SF_CATCH(exc) {
                        ok = -1;
                    } SF_TRY_END;
                    sf_log_step(cfg, pool, seed, step, "mut_undname", ok, (DWORD)exc,
                                "h=%016llx", (unsigned long long)(ok == 1 ? sf_hash_bytes(out, strnlen(out, 255)) : 0));
                } else {
                    sf_log_step(cfg, pool, seed, step, "mut_undname", 0, 0, "skip=1");
                }
            }

            /* Mutated mbrtowc / mbrtoc16 / mbrtoc32 byte stream */
            if (g_crt.u_mbrtowc && g_crt.u_mbrtoc16 && g_crt.u_mbrtoc32) {
                uint8_t b[16] = { 'A', 0xC3, 0xA9, 0xE2, 0x82, 0xAC, 0xF0, 0x9F, 0x98, 0x80 };
                size_t blen = sf_mutate_blob(&r, b, 10, sizeof(b));
                P8_MBSTATE s1, s2, s3;
                memset(&s1, 0, sizeof(s1));
                memset(&s2, 0, sizeof(s2));
                memset(&s3, 0, sizeof(s3));
                wchar_t wc = 0; uint16_t c16 = 0; uint32_t c32 = 0;
                u_errno_clr();
                size_t r1 = g_crt.u_mbrtowc(&wc, (const char *)b, blen, &s1);
                size_t r2 = g_crt.u_mbrtoc16(&c16, (const char *)b, blen, &s2);
                size_t r3 = g_crt.u_mbrtoc32(&c32, (const char *)b, blen, &s3);
                sf_log_step(cfg, pool, seed, step + 100u, "mut_mbr_utf",
                            (int64_t)(r1 == (size_t)-1 ? -1 : (int)r1),
                            (DWORD)u_errno_get(),
                            "c16=%d,c32=%d,v=%u,%u,%u",
                            r2 == (size_t)-1 ? -1 : (int)r2,
                            r3 == (size_t)-1 ? -1 : (int)r3,
                            (unsigned)wc, (unsigned)c16, (unsigned)c32);
            }

            /* Mutated IEEE-754 double -> _ecvt_s / _gcvt_s */
            if (g_crt.u_ecvt_s && g_crt.u_gcvt_s) {
                double v = 3.141592653589793;
                sf_mutate_blob(&r, (uint8_t *)&v, sizeof(v), sizeof(v));
                char eb[48] = {0}, gb[48] = {0};
                int dec = 0, sgn = 0;
                int nd = (int)(sf_rng_u32(&r) % 16u);
                u_errno_clr();
                int re = g_crt.u_ecvt_s(eb, sizeof(eb), v, nd, &dec, &sgn);
                int rg = g_crt.u_gcvt_s(gb, sizeof(gb), v, nd > 0 ? nd : 1);
                sf_log_step(cfg, pool, seed, step + 200u, "mut_cvt_dbl", re * 10 + rg,
                            (DWORD)u_errno_get(), "d=%d,s=%d,h=%016llx", dec, sgn,
                            (unsigned long long)(sf_hash_bytes(eb, strnlen(eb, 47)) ^
                                                 sf_hash_bytes(gb, strnlen(gb, 47))));
            }

            /* Mutated struct tm -> _mkgmtime64 */
            if (g_crt.u_mkgmtime64) {
                struct tm t;
                memset(&t, 0, sizeof(t));
                t.tm_year = 70 + (int)(sf_rng_u32(&r) % 160u) - 10;
                t.tm_mon  = (int)(sf_rng_u32(&r) % 16u) - 2;
                t.tm_mday = (int)(sf_rng_u32(&r) % 36u) - 2;
                t.tm_hour = (int)(sf_rng_u32(&r) % 28u) - 2;
                t.tm_min  = (int)(sf_rng_u32(&r) % 64u) - 2;
                t.tm_sec  = (int)(sf_rng_u32(&r) % 64u) - 2;
                u_errno_clr();
                int64_t ts = g_crt.u_mkgmtime64(&t);
                sf_log_step(cfg, pool, seed, step + 300u, "mut_mkgmtime64", ts,
                            (DWORD)u_errno_get(), "y=%d,m=%d,d=%d",
                            t.tm_year, t.tm_mon, t.tm_mday);
            }
        }
    }
}

typedef struct EhMtCtx {
    volatile LONG stop;
} EhMtCtx;

static DWORD WINAPI crt_eh_mt_worker(LPVOID arg) {
    EhMtCtx *c = (EhMtCtx *)arg;
    p8_install_thread_iph();
    sf_rng_t r;
    sf_rng_seed(&r, (uint64_t)GetCurrentThreadId() ^ 0xEA70ULL);
    char out[128];
    int32_t a[8];
    while (!InterlockedCompareExchange(&c->stop, 0, 0)) {
        if (g_crt.m_unDName) {
            g_crt.m_unDName(out, "?foo@@YAHH@Z", (int)sizeof(out), p8_heap_alloc, p8_heap_free, 0);
        }
        if (g_crt.u_qsort_s && g_crt.u_bsearch_s) {
            for (int i = 0; i < 8; i++) a[i] = (int32_t)sf_rng_u32(&r);
            int dir = 1;
            g_crt.u_qsort_s(a, 8, sizeof(int32_t), p8_cmp_i32_s, &dir);
            int32_t k = a[3];
            (void)g_crt.u_bsearch_s(&k, a, 8, sizeof(int32_t), p8_cmp_i32_s, &dir);
        }
        if (g_crt.u_ecvt_s) {
            int dec = 0, sgn = 0;
            g_crt.u_ecvt_s(out, 32, 123.456, 6, &dec, &sgn);
        }
        if (g_crt.u_mkgmtime64 && g_crt.u_gmtime64_s) {
            struct tm t = {0}, rt = {0};
            t.tm_year = 124; t.tm_mon = 5; t.tm_mday = 15;
            int64_t ts = g_crt.u_mkgmtime64(&t);
            g_crt.u_gmtime64_s(&rt, &ts);
        }
        volatile DWORD caught = 0;
        SF_TRY_FILTER(p8_seh_filter) {
            RaiseException(P8_EXC_CUSTOM_1, 0, 0, NULL);
        } SF_CATCH(caught) {
        } SF_TRY_END;
        (void)caught;
    }
    restore_fenv_defaults();
    return 0;
}

static void crt_eh_stage3b(sf_config_t *cfg) {
    EhMtCtx ctx = { 0 };
    HANDLE th[3] = { NULL, NULL, NULL };
    for (int i = 0; i < 3; i++) th[i] = CreateThread(NULL, 0, crt_eh_mt_worker, &ctx, 0, NULL);
    Sleep(150);
    InterlockedExchange(&ctx.stop, 1);
    for (int i = 0; i < 3; i++) {
        if (th[i]) { WaitForSingleObject(th[i], 5000); CloseHandle(th[i]); }
    }
    sf_log_step(cfg, "crt_eh", 0, 9999, "mt_stress", 0, 0, "ok=1");
}

/* =========================================================================
 * Main Entry
 * ========================================================================= */

int main(int argc, char **argv) {
    sf_config_t cfg;
    int pr = sf_parse_args(&cfg, argc, argv);
    if (pr != 0) return pr > 0 ? 0 : 2;

    sf_veh_begin();
    init_crt_apis();
    HANDLE wd = sf_watchdog_start(&cfg);

    if (sf_pool_enabled(&cfg, "crt_str")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) crt_str_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                crt_str_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            crt_str_stage3a(&cfg);
            crt_str_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "crt_io")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) crt_io_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                crt_io_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            crt_io_stage3a(&cfg);
            crt_io_stage3b(&cfg);
        }
    }

    if (sf_pool_enabled(&cfg, "crt_eh")) {
        if (sf_stage_enabled(&cfg, SF_STAGE_1)) crt_eh_stage1(&cfg);
        if (sf_stage_enabled(&cfg, SF_STAGE_2)) {
            for (uint32_t i = 0; i < cfg.num_seeds; i++) {
                cfg.total_seeds++;
                crt_eh_stage2_seed(&cfg, cfg.seed_start + i);
            }
        }
        if (sf_stage_enabled(&cfg, SF_STAGE_3)) {
            crt_eh_stage3a(&cfg);
            crt_eh_stage3b(&cfg);
        }
    }

    sf_watchdog_stop(wd);
    sf_veh_end();

    if (cfg.failures == 0) {
        if (!cfg.diff_log) {
            printf("TEST_P8R3_FUZZ_CRT_EH_1440 OK (seeds=%llu steps=%llu)\n",
                   (unsigned long long)cfg.total_seeds, (unsigned long long)cfg.total_steps);
        }
        return 0;
    }
    fprintf(stderr, "TEST_P8R3_FUZZ_CRT_EH_1440 FAILED (failures=%u steps=%llu)\n",
            (unsigned)cfg.failures, (unsigned long long)cfg.total_steps);
    return 1;
}
