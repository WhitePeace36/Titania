/*
 * msvcrt40.dll & msvcrt20.dll non-iostream runtime exports:
 *  - __p__amblksiz, _longjmpex
 *  - i386 Pentium FDIV hardware x87 helpers (_adj_fdiv_*, _adj_fdivr_*, _adj_fpatan, _adj_fprem,
 *    _adj_fprem1, _adj_fptan, _safe_fdiv, _safe_fdivr, _safe_fprem, _safe_fprem1)
 *  - msvcrt20-specific __getmainargs / __wgetmainargs (value new_mode), _matherr,
 *    __seh_longjmp_unwind@4, and the 33 _tcs* / _tccpy / _tclen MBCS aliases.
 *
 * Classic iostreams exports for msvcirt/msvcrt40/msvcrt20 live in src/msvcirt.cpp.
 */
#include "titania.h"
#include <stddef.h>
#include <stdint.h>

namespace tt_msvcrt40_20 {

static unsigned int crt_amblksiz = 8192;

static CDECL unsigned int *tt_crt4020__p__amblksiz(void)
{
    return &crt_amblksiz;
}

extern "C" CDECL unsigned int *tt___p__amblksiz(void);   /* crt_legacy.cpp */

static CDECL void tt_crt4020__longjmpex(void *env, int val)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", longjmp, void, void *, int);
    if (fn) fn(env, val);
}

#ifndef __x86_64__
extern "C" {
void tt_crt4020__adj_fdiv_m16i(void);
void tt_crt4020__adj_fdiv_m32(void);
void tt_crt4020__adj_fdiv_m32i(void);
void tt_crt4020__adj_fdiv_m64(void);
void tt_crt4020__adj_fdiv_r(void);
void tt_crt4020__adj_fdivr_m16i(void);
void tt_crt4020__adj_fdivr_m32(void);
void tt_crt4020__adj_fdivr_m32i(void);
void tt_crt4020__adj_fdivr_m64(void);
void tt_crt4020__adj_fpatan(void);
void tt_crt4020__adj_fprem(void);
void tt_crt4020__adj_fprem1(void);
void tt_crt4020__adj_fptan(void);
void tt_crt4020__safe_fdiv(void);
void tt_crt4020__safe_fdivr(void);
void tt_crt4020__safe_fprem(void);
void tt_crt4020__safe_fprem1(void);

__asm__(
    ".text\n"
    ".globl tt_crt4020__adj_fdiv_m16i\n.type tt_crt4020__adj_fdiv_m16i,@function\n"
    "tt_crt4020__adj_fdiv_m16i:\n\tfidivs 4(%esp)\n\tret $4\n"
    ".globl tt_crt4020__adj_fdiv_m32\n.type tt_crt4020__adj_fdiv_m32,@function\n"
    "tt_crt4020__adj_fdiv_m32:\n\tfdivs 4(%esp)\n\tret $4\n"
    ".globl tt_crt4020__adj_fdiv_m32i\n.type tt_crt4020__adj_fdiv_m32i,@function\n"
    "tt_crt4020__adj_fdiv_m32i:\n\tfidivl 4(%esp)\n\tret $4\n"
    ".globl tt_crt4020__adj_fdiv_m64\n.type tt_crt4020__adj_fdiv_m64,@function\n"
    "tt_crt4020__adj_fdiv_m64:\n\tfdivl 4(%esp)\n\tret $8\n"
    ".globl tt_crt4020__adj_fdiv_r\n.type tt_crt4020__adj_fdiv_r,@function\n"
    "tt_crt4020__adj_fdiv_r:\n\t.byte 0xde, 0xf9\n\tret\n"
    ".globl tt_crt4020__adj_fdivr_m16i\n.type tt_crt4020__adj_fdivr_m16i,@function\n"
    "tt_crt4020__adj_fdivr_m16i:\n\tfidivrs 4(%esp)\n\tret $4\n"
    ".globl tt_crt4020__adj_fdivr_m32\n.type tt_crt4020__adj_fdivr_m32,@function\n"
    "tt_crt4020__adj_fdivr_m32:\n\tfdivrs 4(%esp)\n\tret $4\n"
    ".globl tt_crt4020__adj_fdivr_m32i\n.type tt_crt4020__adj_fdivr_m32i,@function\n"
    "tt_crt4020__adj_fdivr_m32i:\n\tfidivrl 4(%esp)\n\tret $4\n"
    ".globl tt_crt4020__adj_fdivr_m64\n.type tt_crt4020__adj_fdivr_m64,@function\n"
    "tt_crt4020__adj_fdivr_m64:\n\tfdivrl 4(%esp)\n\tret $8\n"
    ".globl tt_crt4020__adj_fpatan\n.type tt_crt4020__adj_fpatan,@function\n"
    "tt_crt4020__adj_fpatan:\n\tfpatan\n\tret\n"
    ".globl tt_crt4020__adj_fprem\n.type tt_crt4020__adj_fprem,@function\n"
    "tt_crt4020__adj_fprem:\n\tfprem\n\tret\n"
    ".globl tt_crt4020__adj_fprem1\n.type tt_crt4020__adj_fprem1,@function\n"
    "tt_crt4020__adj_fprem1:\n\tfprem1\n\tret\n"
    ".globl tt_crt4020__adj_fptan\n.type tt_crt4020__adj_fptan,@function\n"
    "tt_crt4020__adj_fptan:\n\tfptan\n\tret\n"
    ".globl tt_crt4020__safe_fdiv\n.type tt_crt4020__safe_fdiv,@function\n"
    "tt_crt4020__safe_fdiv:\n\t.byte 0xde, 0xf9\n\tret\n"
    ".globl tt_crt4020__safe_fdivr\n.type tt_crt4020__safe_fdivr,@function\n"
    "tt_crt4020__safe_fdivr:\n\t.byte 0xde, 0xf1\n\tret\n"
    ".globl tt_crt4020__safe_fprem\n.type tt_crt4020__safe_fprem,@function\n"
    "tt_crt4020__safe_fprem:\n\tfprem\n\tret\n"
    ".globl tt_crt4020__safe_fprem1\n.type tt_crt4020__safe_fprem1,@function\n"
    "tt_crt4020__safe_fprem1:\n\tfprem1\n\tret\n"
);
}

static WINAPI void tt_msvcrt20___seh_longjmp_unwind(void *buf)
{
    auto fn = TT_BUILTIN_FN("msvcrt", _seh_longjmp_unwind, void, void *);
    if (fn && buf) fn(buf);
}
#endif

/* msvcrt20-specific entry points (VC 2.0 passes new_mode by value, not pointer) */
static CDECL void tt_msvcrt20___getmainargs(int *argc, char ***argv, char ***envp, int expand_wildcards, int new_mode)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", __getmainargs, int, int *, char ***, char ***, int, void *);
    if (fn) fn(argc, argv, envp, expand_wildcards, &new_mode);
}

static CDECL void tt_msvcrt20___wgetmainargs(int *argc, WCHAR ***wargv, WCHAR ***wenvp, int expand_wildcards, int new_mode)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", __wgetmainargs, int, int *, WCHAR ***, WCHAR ***, int, void *);
    if (fn) fn(argc, wargv, wenvp, expand_wildcards, &new_mode);
}

struct msvcrt20_exception {
    int type;
    char *name;
    double arg1;
    double arg2;
    double retval;
};

static CDECL int tt_msvcrt20__matherr(msvcrt20_exception *e)
{
    if (!e || !tt_mem_readable(e, sizeof *e)) return 0;
    int type = 0;
    memcpy(&type, &e->type, sizeof type);
    return type < 0 ? 0 : 0;
}

/* msvcrt20 _tcs* / _tccpy / _tclen MBCS exports forwarding to msvcrt _mb* */
static CDECL void tt_msvcrt20__tccpy(unsigned char *d, const unsigned char *s)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbccpy, void, unsigned char *, const unsigned char *);
    if (fn) fn(d, s);
}
static CDECL size_t tt_msvcrt20__tclen(const unsigned char *p)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbclen, size_t, const unsigned char *);
    return fn ? fn(p) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcschr(const unsigned char *s, unsigned c)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbschr, unsigned char *, const unsigned char *, unsigned);
    return fn ? fn(s, c) : nullptr;
}
static CDECL size_t tt_msvcrt20__tcsclen(const unsigned char *s)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbslen, size_t, const unsigned char *);
    return fn ? fn(s) : 0;
}
static CDECL int tt_msvcrt20__tcscmp(const unsigned char *a, const unsigned char *b)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbscmp, int, const unsigned char *, const unsigned char *);
    return fn ? fn(a, b) : 0;
}
static CDECL size_t tt_msvcrt20__tcscspn(const unsigned char *s, const unsigned char *set)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbscspn, size_t, const unsigned char *, const unsigned char *);
    return fn ? fn(s, set) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcsdec(const unsigned char *start, const unsigned char *cur)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsdec, unsigned char *, const unsigned char *, const unsigned char *);
    return fn ? fn(start, cur) : nullptr;
}
static CDECL int tt_msvcrt20__tcsicmp(const unsigned char *a, const unsigned char *b)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsicmp, int, const unsigned char *, const unsigned char *);
    return fn ? fn(a, b) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcsinc(const unsigned char *p)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsinc, unsigned char *, const unsigned char *);
    return fn ? fn(p) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcslwr(unsigned char *s)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbslwr, unsigned char *, unsigned char *);
    return fn ? fn(s) : nullptr;
}
static CDECL size_t tt_msvcrt20__tcsnbcnt(const unsigned char *s, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnbcnt, size_t, const unsigned char *, size_t);
    return fn ? fn(s, n) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcsncat(unsigned char *d, const unsigned char *s, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnbcat, unsigned char *, unsigned char *, const unsigned char *, size_t);
    return fn ? fn(d, s, n) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsnccat(unsigned char *d, const unsigned char *s, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsncat, unsigned char *, unsigned char *, const unsigned char *, size_t);
    return fn ? fn(d, s, n) : nullptr;
}
static CDECL int tt_msvcrt20__tcsnccmp(const unsigned char *a, const unsigned char *b, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsncmp, int, const unsigned char *, const unsigned char *, size_t);
    return fn ? fn(a, b, n) : 0;
}
static CDECL size_t tt_msvcrt20__tcsnccnt(const unsigned char *s, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnccnt, size_t, const unsigned char *, size_t);
    return fn ? fn(s, n) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcsnccpy(unsigned char *d, const unsigned char *s, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsncpy, unsigned char *, unsigned char *, const unsigned char *, size_t);
    return fn ? fn(d, s, n) : nullptr;
}
static CDECL int tt_msvcrt20__tcsncicmp(const unsigned char *a, const unsigned char *b, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnicmp, int, const unsigned char *, const unsigned char *, size_t);
    return fn ? fn(a, b, n) : 0;
}
static CDECL int tt_msvcrt20__tcsncmp(const unsigned char *a, const unsigned char *b, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnbcmp, int, const unsigned char *, const unsigned char *, size_t);
    return fn ? fn(a, b, n) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcsncpy(unsigned char *d, const unsigned char *s, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnbcpy, unsigned char *, unsigned char *, const unsigned char *, size_t);
    return fn ? fn(d, s, n) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsncset(unsigned char *s, unsigned c, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnset, unsigned char *, unsigned char *, unsigned, size_t);
    return fn ? fn(s, c, n) : nullptr;
}
static CDECL unsigned tt_msvcrt20__tcsnextc(const unsigned char *p)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnextc, unsigned, const unsigned char *);
    return fn ? fn(p) : 0;
}
static CDECL int tt_msvcrt20__tcsnicmp(const unsigned char *a, const unsigned char *b, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnbicmp, int, const unsigned char *, const unsigned char *, size_t);
    return fn ? fn(a, b, n) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcsninc(const unsigned char *p, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsninc, unsigned char *, const unsigned char *, size_t);
    return fn ? fn(p, n) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsnset(unsigned char *s, unsigned c, size_t n)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsnbset, unsigned char *, unsigned char *, unsigned, size_t);
    return fn ? fn(s, c, n) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcspbrk(const unsigned char *s, const unsigned char *set)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbspbrk, unsigned char *, const unsigned char *, const unsigned char *);
    return fn ? fn(s, set) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsrchr(const unsigned char *s, unsigned c)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsrchr, unsigned char *, const unsigned char *, unsigned);
    return fn ? fn(s, c) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsrev(unsigned char *s)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsrev, unsigned char *, unsigned char *);
    return fn ? fn(s) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsset(unsigned char *s, unsigned c)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsset, unsigned char *, unsigned char *, unsigned);
    return fn ? fn(s, c) : nullptr;
}
static CDECL size_t tt_msvcrt20__tcsspn(const unsigned char *s, const unsigned char *set)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsspn, size_t, const unsigned char *, const unsigned char *);
    return fn ? fn(s, set) : 0;
}
static CDECL unsigned char *tt_msvcrt20__tcsspnp(const unsigned char *s, const unsigned char *set)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsspnp, unsigned char *, const unsigned char *, const unsigned char *);
    return fn ? fn(s, set) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsstr(const unsigned char *s, const unsigned char *sub)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsstr, unsigned char *, const unsigned char *, const unsigned char *);
    return fn ? fn(s, sub) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcstok(unsigned char *s, const unsigned char *delim)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbstok, unsigned char *, unsigned char *, const unsigned char *);
    return fn ? fn(s, delim) : nullptr;
}
static CDECL unsigned char *tt_msvcrt20__tcsupr(unsigned char *s)
{
    auto fn = TT_BUILTIN_CDECL("msvcrt", _mbsupr, unsigned char *, unsigned char *);
    return fn ? fn(s) : nullptr;
}

} // namespace tt_msvcrt40_20

using namespace tt_msvcrt40_20;

TT_EXPORTS("msvcrt40", msvcrt40_extra,
    { "__p__amblksiz", (void *)tt___p__amblksiz },
    { "_longjmpex", (void *)tt_crt4020__longjmpex }
#ifndef __x86_64__
    ,
    { "_adj_fdiv_m16i", (void *)tt_crt4020__adj_fdiv_m16i },
    { "_adj_fdiv_m32", (void *)tt_crt4020__adj_fdiv_m32 },
    { "_adj_fdiv_m32i", (void *)tt_crt4020__adj_fdiv_m32i },
    { "_adj_fdiv_m64", (void *)tt_crt4020__adj_fdiv_m64 },
    { "_adj_fdiv_r", (void *)tt_crt4020__adj_fdiv_r },
    { "_adj_fdivr_m16i", (void *)tt_crt4020__adj_fdivr_m16i },
    { "_adj_fdivr_m32", (void *)tt_crt4020__adj_fdivr_m32 },
    { "_adj_fdivr_m32i", (void *)tt_crt4020__adj_fdivr_m32i },
    { "_adj_fdivr_m64", (void *)tt_crt4020__adj_fdivr_m64 },
    { "_adj_fpatan", (void *)tt_crt4020__adj_fpatan },
    { "_adj_fprem", (void *)tt_crt4020__adj_fprem },
    { "_adj_fprem1", (void *)tt_crt4020__adj_fprem1 },
    { "_adj_fptan", (void *)tt_crt4020__adj_fptan },
    { "_safe_fdiv", (void *)tt_crt4020__safe_fdiv },
    { "_safe_fdivr", (void *)tt_crt4020__safe_fdivr },
    { "_safe_fprem", (void *)tt_crt4020__safe_fprem },
    { "_safe_fprem1", (void *)tt_crt4020__safe_fprem1 }
#endif
)

TT_EXPORTS("msvcrt20", msvcrt20_extra,
    { "__p__amblksiz", (void *)tt_crt4020__p__amblksiz },
    { "_longjmpex", (void *)tt_crt4020__longjmpex },
    { "__getmainargs", (void *)tt_msvcrt20___getmainargs },
    { "__wgetmainargs", (void *)tt_msvcrt20___wgetmainargs },
    { "_matherr", (void *)tt_msvcrt20__matherr },
    { "_tccpy", (void *)tt_msvcrt20__tccpy },
    { "_tclen", (void *)tt_msvcrt20__tclen },
    { "_tcschr", (void *)tt_msvcrt20__tcschr },
    { "_tcsclen", (void *)tt_msvcrt20__tcsclen },
    { "_tcscmp", (void *)tt_msvcrt20__tcscmp },
    { "_tcscspn", (void *)tt_msvcrt20__tcscspn },
    { "_tcsdec", (void *)tt_msvcrt20__tcsdec },
    { "_tcsicmp", (void *)tt_msvcrt20__tcsicmp },
    { "_tcsinc", (void *)tt_msvcrt20__tcsinc },
    { "_tcslwr", (void *)tt_msvcrt20__tcslwr },
    { "_tcsnbcnt", (void *)tt_msvcrt20__tcsnbcnt },
    { "_tcsncat", (void *)tt_msvcrt20__tcsncat },
    { "_tcsnccat", (void *)tt_msvcrt20__tcsnccat },
    { "_tcsnccmp", (void *)tt_msvcrt20__tcsnccmp },
    { "_tcsnccnt", (void *)tt_msvcrt20__tcsnccnt },
    { "_tcsnccpy", (void *)tt_msvcrt20__tcsnccpy },
    { "_tcsncicmp", (void *)tt_msvcrt20__tcsncicmp },
    { "_tcsncmp", (void *)tt_msvcrt20__tcsncmp },
    { "_tcsncpy", (void *)tt_msvcrt20__tcsncpy },
    { "_tcsncset", (void *)tt_msvcrt20__tcsncset },
    { "_tcsnextc", (void *)tt_msvcrt20__tcsnextc },
    { "_tcsnicmp", (void *)tt_msvcrt20__tcsnicmp },
    { "_tcsninc", (void *)tt_msvcrt20__tcsninc },
    { "_tcsnset", (void *)tt_msvcrt20__tcsnset },
    { "_tcspbrk", (void *)tt_msvcrt20__tcspbrk },
    { "_tcsrchr", (void *)tt_msvcrt20__tcsrchr },
    { "_tcsrev", (void *)tt_msvcrt20__tcsrev },
    { "_tcsset", (void *)tt_msvcrt20__tcsset },
    { "_tcsspn", (void *)tt_msvcrt20__tcsspn },
    { "_tcsspnp", (void *)tt_msvcrt20__tcsspnp },
    { "_tcsstr", (void *)tt_msvcrt20__tcsstr },
    { "_tcstok", (void *)tt_msvcrt20__tcstok },
    { "_tcsupr", (void *)tt_msvcrt20__tcsupr }
#ifndef __x86_64__
    ,
    { "__seh_longjmp_unwind@4", (void *)tt_msvcrt20___seh_longjmp_unwind },
    { "_adj_fdiv_m16i", (void *)tt_crt4020__adj_fdiv_m16i },
    { "_adj_fdiv_m32", (void *)tt_crt4020__adj_fdiv_m32 },
    { "_adj_fdiv_m32i", (void *)tt_crt4020__adj_fdiv_m32i },
    { "_adj_fdiv_m64", (void *)tt_crt4020__adj_fdiv_m64 },
    { "_adj_fdiv_r", (void *)tt_crt4020__adj_fdiv_r },
    { "_adj_fdivr_m16i", (void *)tt_crt4020__adj_fdivr_m16i },
    { "_adj_fdivr_m32", (void *)tt_crt4020__adj_fdivr_m32 },
    { "_adj_fdivr_m32i", (void *)tt_crt4020__adj_fdivr_m32i },
    { "_adj_fdivr_m64", (void *)tt_crt4020__adj_fdivr_m64 },
    { "_adj_fpatan", (void *)tt_crt4020__adj_fpatan },
    { "_adj_fprem", (void *)tt_crt4020__adj_fprem },
    { "_adj_fprem1", (void *)tt_crt4020__adj_fprem1 },
    { "_adj_fptan", (void *)tt_crt4020__adj_fptan },
    { "_safe_fdiv", (void *)tt_crt4020__safe_fdiv },
    { "_safe_fdivr", (void *)tt_crt4020__safe_fdivr },
    { "_safe_fprem", (void *)tt_crt4020__safe_fprem },
    { "_safe_fprem1", (void *)tt_crt4020__safe_fprem1 }
#endif
)
