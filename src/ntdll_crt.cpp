/*
 * ntdll's own character functions. ntdll exports a C-runtime subset and the loader serves most of it from
 * msvcrt, but ntdll has no locale: its classification is a fixed Latin-1 table, its wide case mapping is
 * ASCII (towlower: Latin-1), and its wide compares return the difference of the folded units. Programs that
 * import these from ntdll (native-API tools, drivers' user-mode halves, anti-cheat) see these results on Windows.
 *
 *   wide    iswctype iswalnum iswalpha iswdigit iswgraph iswlower iswprint iswspace iswxdigit towlower towupper
 *           _wcsicmp _wcsnicmp _wcslwr _wcsupr _wcslwr_s _wcsupr_s
 *   narrow  isalnum isalpha iscntrl isdigit isgraph islower isprint ispunct isspace isupper isxdigit
 *           tolower toupper _stricmp _strcmpi _strnicmp _memicmp _strlwr _strupr _strlwr_s _strupr_s
 */
#include "titania.h"
#include "crt_o.h"
#include "util/endian.h"
#include "util/keep_errno.h"
#include "util/leaf.h"
#include "util/page_scan.h"
#include "util/unwind_undo.h"
#include "nls.h"
#include <stdint.h>
#include <string.h>

namespace {

enum : unsigned short { UPPER = 0x1, LOWER = 0x2, DIGIT = 0x4, SPACE = 0x8, PUNCT = 0x10, CNTRL = 0x20, BLANK = 0x40, XDIGIT = 0x80, ALPHA = 0x100 };

/* C1 type of a Latin-1 code point as ntdll reports it; everything above 0xff has no type */
constexpr unsigned short latin1_type(unsigned c)
{
    if (c == '\t') return CNTRL | SPACE | BLANK;
    if (c >= 0x0a && c <= 0x0d) return CNTRL | SPACE;
    if (c < 0x20 || (c >= 0x7f && c <= 0x9f)) return CNTRL;
    if (c == ' ' || c == 0xa0) return SPACE | BLANK;
    if (c >= '0' && c <= '9') return DIGIT | XDIGIT;
    if (c >= 'A' && c <= 'Z') return ALPHA | UPPER | (c <= 'F' ? XDIGIT : 0);
    if (c >= 'a' && c <= 'z') return ALPHA | LOWER | (c <= 'f' ? XDIGIT : 0);
    if (c == 0xb2 || c == 0xb3 || c == 0xb9) return PUNCT | DIGIT;   /* superscript digits */
    if (c == 0xd7 || c == 0xf7 || c < 0xc0) return PUNCT;            /* multiplication and division signs */
    return ALPHA | (c < 0xdf ? UPPER : LOWER);
}

struct TypeTable {
    unsigned short t[256];
    constexpr TypeTable() : t{} { for (unsigned i = 0; i < 256; i++) t[i] = latin1_type(i); }
};
constexpr TypeTable g_types;

inline unsigned short wtype(WCHAR c) { return c < 256 ? g_types.t[c] : 0; }
/* the narrow functions classify ASCII only, and a tab is not a blank there (isprint('\t') is 0) */
inline unsigned short ctype(int c) { return (unsigned)c < 0x80 ? (c == '\t' ? CNTRL | SPACE : g_types.t[c]) : 0; }

inline WCHAR rd16(const WCHAR *p) { return tt_rd16_le(p); }
inline void wr16(WCHAR *p, WCHAR c) { tt_wr16_le(p, c); }

typedef WINAPI WCHAR (*ansi_char_fn)(char **);
typedef WINAPI LONG (*upcase_mb_fn)(char *, DWORD, DWORD *, const WCHAR *, DWORD);

}  // namespace

#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

static CDECL TT_NOSP int tt_iswctype(WCHAR c, WORD mask) { TT_LEAF(); return wtype(c) & mask; }
static CDECL TT_NOSP int tt_iswalpha(WCHAR c) { TT_LEAF(); return wtype(c) & (ALPHA | UPPER | LOWER); }
static CDECL TT_NOSP int tt_iswalnum(WCHAR c) { TT_LEAF(); return wtype(c) & (ALPHA | UPPER | LOWER | DIGIT); }
static CDECL TT_NOSP int tt_iswgraph(WCHAR c) { TT_LEAF(); return wtype(c) & (ALPHA | UPPER | LOWER | DIGIT | PUNCT); }
static CDECL TT_NOSP int tt_iswprint(WCHAR c) { TT_LEAF(); return wtype(c) & (ALPHA | UPPER | LOWER | DIGIT | PUNCT | BLANK); }
static CDECL TT_NOSP int tt_iswdigit(WCHAR c) { TT_LEAF(); return wtype(c) & DIGIT; }
static CDECL TT_NOSP int tt_iswlower(WCHAR c) { TT_LEAF(); return wtype(c) & LOWER; }
static CDECL TT_NOSP int tt_iswspace(WCHAR c) { TT_LEAF(); return wtype(c) & SPACE; }
static CDECL TT_NOSP int tt_iswxdigit(WCHAR c) { TT_LEAF(); return wtype(c) & XDIGIT; }

static CDECL TT_NOSP int tt_isalnum(int c) { TT_LEAF(); return ctype(c) & (DIGIT | UPPER | LOWER); }
static CDECL TT_NOSP int tt_isalpha(int c) { TT_LEAF(); return ctype(c) & (UPPER | LOWER); }
static CDECL TT_NOSP int tt_iscntrl(int c) { TT_LEAF(); return ctype(c) & CNTRL; }
static CDECL TT_NOSP int tt_isdigit(int c) { TT_LEAF(); return ctype(c) & DIGIT; }
static CDECL TT_NOSP int tt_isgraph(int c) { TT_LEAF(); return ctype(c) & (DIGIT | PUNCT | UPPER | LOWER); }
static CDECL TT_NOSP int tt_islower(int c) { TT_LEAF(); return ctype(c) & LOWER; }
static CDECL TT_NOSP int tt_isprint(int c) { TT_LEAF(); return ctype(c) & (DIGIT | BLANK | PUNCT | UPPER | LOWER); }
static CDECL TT_NOSP int tt_ispunct(int c) { TT_LEAF(); return ctype(c) & PUNCT; }
static CDECL TT_NOSP int tt_isspace(int c) { TT_LEAF(); return ctype(c) & SPACE; }
static CDECL TT_NOSP int tt_isupper(int c) { TT_LEAF(); return ctype(c) & UPPER; }
static CDECL TT_NOSP int tt_isxdigit(int c) { TT_LEAF(); return ctype(c) & XDIGIT; }

/* only the low byte decides, the rest of the int is kept (tolower(0x141) is 0x161) */
static CDECL TT_NOSP int tt_tolower(int c) { TT_LEAF(); return (char)c >= 'A' && (char)c <= 'Z' ? c + 32 : c; }

static CDECL __attribute__((noinline, cold)) int toupper_slow_ms(int c)
{
    static void *s_wide, *s_up;
    ansi_char_fn to_wide = (ansi_char_fn)tt_cached_builtin(&s_wide, "ntdll", "RtlAnsiCharToUnicodeChar");
    upcase_mb_fn up_mb = (upcase_mb_fn)tt_cached_builtin(&s_up, "ntdll", "RtlUpcaseUnicodeToMultiByteN");
    if (!to_wide || !up_mb) return c;
    struct sc_t { char in[sizeof(int) + 1]; char out[2]; char *p; WCHAR wc; DWORD len; };
    tt::GuestScratch<sc_t> sc;
    if (!sc) return c;
    memcpy(sc->in, &c, sizeof c);
    sc->p = sc->in;
    sc->wc = to_wide(&sc->p);
    if (up_mb(sc->out, sizeof sc->out, &sc->len, &sc->wc, sizeof sc->wc) < 0 || !sc->len) return c;
    return sc->len == 2 ? ((unsigned char)sc->out[0] << 8) | (unsigned char)sc->out[1] : (unsigned char)sc->out[0];
}

/* The int holds one character of the ANSI code page (lead byte in the low byte, as it lies in memory);
 * the result is its upper case in that code page, two bytes as lead << 8 | trail. */
static CDECL TT_NOSP int tt_toupper(int c)
{
    if (__builtin_expect((unsigned)c < 0x80u, 1)) return c >= 'a' && c <= 'z' ? c - 32 : c;
    return toupper_slow_ms(c);
}

static CDECL TT_NOSP WCHAR tt_towlower(WCHAR c)
{
    TT_LEAF();
    return (c >= 'A' && c <= 'Z') || (c >= 0xc0 && c <= 0xde && c != 0xd7) ? c + 32 : c;
}
static CDECL TT_NOSP WCHAR tt_towupper(WCHAR c)
{
    return tt_upcase16_hot(c);   /* RtlUpcaseUnicodeChar's mapping */
}

static CDECL TT_SCAN_FN int tt__wcsicmp(const WCHAR *a, const WCHAR *b)
{
    return tt_scan_wcsnicmp(a, b, SIZE_MAX);
}
static CDECL TT_SCAN_FN int tt__wcsnicmp(const WCHAR *a, const WCHAR *b, size_t n)
{
    return tt_scan_wcsnicmp(a, b, n);
}
static CDECL TT_NOSP WCHAR *tt__wcslwr(WCHAR *s)
{
    TT_LEAF();
    if (s) for (WCHAR *p = s, c; (c = rd16(p)); p++) if (c >= 'A' && c <= 'Z') wr16(p, c + 32);
    return s;
}
static CDECL TT_NOSP WCHAR *tt__wcsupr(WCHAR *s)
{
    TT_LEAF();
    if (s) for (WCHAR *p = s, c; (c = rd16(p)); p++) if (c >= 'a' && c <= 'z') wr16(p, c - 32);
    return s;
}
/* the _s forms: no terminator within len (0 included) empties the string, EINVAL (22) */
static CDECL TT_NOSP int tt__wcslwr_s(WCHAR *s, size_t len)
{
    TT_LEAF();
    if (!s) return 22;
    size_t n = 0;
    while (n < len && rd16(s + n)) n++;
    if (n == len) { wr16(s, 0); return 22; }
    for (WCHAR *p = s, c; (c = rd16(p)); p++) if (c >= 'A' && c <= 'Z') wr16(p, c + 32);
    return 0;
}
static CDECL TT_NOSP int tt__wcsupr_s(WCHAR *s, size_t len)
{
    TT_LEAF();
    if (!s) return 22;
    size_t n = 0;
    while (n < len && rd16(s + n)) n++;
    if (n == len) { wr16(s, 0); return 22; }
    for (WCHAR *p = s, c; (c = rd16(p)); p++) if (c >= 'a' && c <= 'z') wr16(p, c - 32);
    return 0;
}

/* narrow compares and case mapping: ASCII only, whatever setlocale said (msvcrt's follow the locale) */
static inline int lower8(unsigned char c) { return c >= 'A' && c <= 'Z' ? c + 32 : c; }
static CDECL TT_NOSP int tt__memicmp(const void *a, const void *b, size_t n)
{
    const unsigned char *x = (const unsigned char *)a, *y = (const unsigned char *)b;
    for (; n; n--, x++, y++) if (int d = lower8(*x) - lower8(*y)) return d;
    return 0;
}
/* the difference on 64-bit, its sign on 32-bit (as Windows' ntdll) */
static CDECL TT_NOSP int tt__strnicmp(const char *a, const char *b, size_t n)
{
    for (; n; n--, a++, b++) {
        int x = lower8((unsigned char)*a), y = lower8((unsigned char)*b);
        if (x != y) return sizeof(void *) > sizeof(int) ? x - y : x > y ? 1 : -1;
        if (!x) return 0;
    }
    return 0;
}
static CDECL TT_NOSP int tt__stricmp(const char *a, const char *b) { TT_LEAF(); return tt__strnicmp(a, b, (size_t)-1); }
static CDECL TT_NOSP int tt__strcmpi(const char *a, const char *b) { TT_LEAF(); return tt__strnicmp(a, b, (size_t)-1); }
static CDECL TT_NOSP char *tt__strlwr(char *s)
{
    TT_LEAF();
    for (char *p = s; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
    return s;
}
static CDECL TT_NOSP char *tt__strupr(char *s)
{
    TT_LEAF();
    for (char *p = s; *p; p++) if (*p >= 'a' && *p <= 'z') *p -= 32;
    return s;
}
static CDECL TT_NOSP int tt__strlwr_s(char *s, size_t len)
{
    TT_LEAF();
    if (!s) return 22;
    size_t n = 0;
    while (n < len && s[n]) n++;
    if (n == len) { *s = 0; return 22; }
    for (size_t i = 0; i < n; i++) if (s[i] >= 'A' && s[i] <= 'Z') s[i] += 32;
    return 0;
}
static CDECL TT_NOSP int tt__strupr_s(char *s, size_t len)
{
    TT_LEAF();
    if (!s) return 22;
    size_t n = 0;
    while (n < len && s[n]) n++;
    if (n == len) { *s = 0; return 22; }
    for (size_t i = 0; i < n; i++) if (s[i] >= 'a' && s[i] <= 'z') s[i] -= 32;
    return 0;
}

template <class C>
static int nt_strnset_s(C *s, size_t size, C c, size_t n)
{
    if (!s && !size && !n) return 0;
    if (!s || !size) return 22;
    auto get = [s](size_t k) { C v; memcpy(&v, s + k, sizeof v); return v; };
    size_t i = 0;
    for (; i < size - 1 && i < n; i++) {
        if (!get(i)) return 0;
        memcpy(s + i, &c, sizeof c);
    }
    for (; i < size; i++) if (!get(i)) return 0;
    memset(s, 0, sizeof(C));
    return 22;
}

static CDECL TT_NOSP int tt__strnset_s(char *s, size_t size, int c, size_t n)
{
    TT_LEAF();
    return nt_strnset_s<char>(s, size, (char)c, n);
}
static CDECL TT_NOSP int tt__strset_s(char *s, size_t size, int c)
{
    TT_LEAF();
    return nt_strnset_s<char>(s, size, (char)c, (size_t)-1);
}
static CDECL TT_NOSP int tt__wcsnset_s(WCHAR *s, size_t size, WCHAR c, size_t n)
{
    TT_LEAF();
    return nt_strnset_s<WCHAR>(s, size, c, n);
}
static CDECL TT_NOSP int tt__wcsset_s(WCHAR *s, size_t size, WCHAR c)
{
    TT_LEAF();
    return nt_strnset_s<WCHAR>(s, size, c, (size_t)-1);
}

typedef int (CDECL *vsscanf_common_fn)(uint64_t, const char *, size_t, const char *, void *, const void *);
typedef int (CDECL *vswscanf_common_fn)(uint64_t, const WCHAR *, size_t, const WCHAR *, void *, const void *);
typedef void *(CDECL *set_tl_iph_fn)(void *);
static constexpr uint64_t NT_SCANF_SECURECRT = 1;
static constexpr uint64_t NT_SCANF_LEGACY_WIDE = 2;
static constexpr uint64_t NT_SCANF_MSVCRT = 1ull << 40;
static constexpr uint64_t NT_SCANF_NO_FLOAT = 1ull << 41;

static set_tl_iph_fn crt_set_tl_iph(void)
{
    static void *s_fn;
    return (set_tl_iph_fn)tt_cached_builtin(&s_fn, "msvcrt", "_set_thread_local_invalid_parameter_handler");
}
static void restore_tl_iph(void *prev)
{
    if (auto fn = crt_set_tl_iph()) fn(prev);
}

/* Win11 ntdll's *_s scanf exports never invoke msvcrt/UCRT invalid-parameter handlers or mutate CRT errno. */
struct NtScanfGuard {
    tt_crt_o_pause o_pause;
    tt::KeepErrno keep_errno;
    void *prev_iph;
    tt::UnwindUndo undo_iph;
    __attribute__((always_inline)) NtScanfGuard()
        : prev_iph(nullptr),
          undo_iph([this]() {
              auto fn = crt_set_tl_iph();
              prev_iph = fn ? fn((void *)(uintptr_t)1) : nullptr;
              return prev_iph;
          }, restore_tl_iph)
    {}
    __attribute__((always_inline)) ~NtScanfGuard()
    {
        undo_iph.end();
        restore_tl_iph(prev_iph);
    }
    NtScanfGuard(const NtScanfGuard &) = delete;
    NtScanfGuard &operator=(const NtScanfGuard &) = delete;
};

static CDECL int tt_sscanf_s(const char *s, const char *fmt, ...)
{
    static void *s_fn;
    auto fn = (vsscanf_common_fn)tt_cached_builtin(&s_fn, "msvcrt", "__stdio_common_vsscanf");
    if (!fn || !s || !fmt) return -1;
    NtScanfGuard guard;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = fn(NT_SCANF_SECURECRT | NT_SCANF_MSVCRT | NT_SCANF_NO_FLOAT, s, (size_t)-1, fmt, nullptr, (const void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL int tt__snscanf_s(const char *s, size_t n, const char *fmt, ...)
{
    static void *s_fn;
    auto fn = (vsscanf_common_fn)tt_cached_builtin(&s_fn, "msvcrt", "__stdio_common_vsscanf");
    if (!fn || !s || !fmt) return -1;
    NtScanfGuard guard;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = fn(NT_SCANF_SECURECRT | NT_SCANF_MSVCRT | NT_SCANF_NO_FLOAT, s, n, fmt, nullptr, (const void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL int tt_swscanf_s(const WCHAR *s, const WCHAR *fmt, ...)
{
    static void *s_fn;
    auto fn = (vswscanf_common_fn)tt_cached_builtin(&s_fn, "msvcrt", "__stdio_common_vswscanf");
    if (!fn || !s || !fmt) return -1;
    NtScanfGuard guard;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = fn(NT_SCANF_LEGACY_WIDE | NT_SCANF_SECURECRT | NT_SCANF_MSVCRT | NT_SCANF_NO_FLOAT, s, (size_t)-1, fmt, nullptr, (const void *)ap);
    tt_va_end(ap);
    return r;
}

static CDECL int tt__snwscanf_s(const WCHAR *s, size_t n, const WCHAR *fmt, ...)
{
    static void *s_fn;
    auto fn = (vswscanf_common_fn)tt_cached_builtin(&s_fn, "msvcrt", "__stdio_common_vswscanf");
    if (!fn || !s || !fmt) return -1;
    NtScanfGuard guard;
    tt_va_list ap;
    tt_va_start(ap, fmt);
    int r = fn(NT_SCANF_LEGACY_WIDE | NT_SCANF_SECURECRT | NT_SCANF_MSVCRT | NT_SCANF_NO_FLOAT, s, n, fmt, nullptr, (const void *)ap);
    tt_va_end(ap);
    return r;
}

TT_EXPORTS("ntdll", ntdll_crt,
    TT_X(iswctype), TT_X(iswalpha), TT_X(iswdigit), TT_X(iswlower), TT_X(iswspace), TT_X(iswxdigit),
    TT_X(isalnum), TT_X(isalpha), TT_X(iscntrl), TT_X(isdigit), TT_X(isgraph), TT_X(islower), TT_X(isprint),
    TT_X(ispunct), TT_X(isspace), TT_X(isupper), TT_X(isxdigit), TT_X(tolower), TT_X(toupper),
    TT_X(towlower), TT_X(towupper), TT_X(_wcsicmp), TT_X(_wcsnicmp), TT_X(_wcslwr), TT_X(_wcsupr),
    TT_X(iswalnum), TT_X(iswgraph), TT_X(iswprint), TT_X(_wcslwr_s), TT_X(_wcsupr_s),
    TT_X(_stricmp), TT_X(_strcmpi), TT_X(_strnicmp), TT_X(_memicmp), TT_X(_strlwr), TT_X(_strupr),
    TT_X(_strlwr_s), TT_X(_strupr_s),
    TT_X(_strset_s), TT_X(_strnset_s), TT_X(_wcsset_s), TT_X(_wcsnset_s),
    TT_X(sscanf_s), TT_X(_snscanf_s), TT_X(swscanf_s), TT_X(_snwscanf_s))
