/*
 * msvcp140's iostreams (x86-64): num_put/num_get, ios_base, basic_streambuf, basic_ios,
 * basic_ostream, basic_istream, basic_iostream, the standard streams (cout, cin, cerr, clog and the
 * wide ones, unbuffered on the C runtime's stdin/stdout/stderr like MSVC's sync_with_stdio mode) and
 * _Fiopen for the headers' basic_filebuf. For char, wchar_t (char16_t here) and unsigned short.
 *
 * The STL headers derive their own classes from these (stringstream, fstream, ...): those call the
 * constructors here with MSVC's hidden "construct the virtual base" flag, read the members inline
 * and call the streambuf's virtual functions directly, so every object keeps MSVC's layout:
 * basic_ostream = { vbptr, vtordisp, basic_ios at 16 }, basic_istream = { vbptr, _Chcount, vtordisp,
 * basic_ios at 24 }, basic_iostream = { istream, ostream at 16, vtordisp, basic_ios at 32 }. The
 * virtual base is always found through the object's own vbtable.
 *
 * Exports that can set a stream's state are wrapped (tt_msvcp_guard): when the state matches the
 * exceptions() mask, ios_base::failure is thrown from the program's frame after the call returns.
 * An exception thrown by a program's streambuf through these functions cannot be caught here:
 * builtin frames are not unwound (docs/arch/process.md, "Structured exception handling").
 */
#ifdef __x86_64__
#include "msvcp.h"
#include <errno.h>
#include <limits.h>
#include <math.h>
#include <stdlib.h>

using namespace msvcp;

namespace {
void crt_free(void *p) { tt_heap_free(p); }
template <class T> T *crt_new() { return (T *)tt_heap_alloc(sizeof(T), true); }
inline void lock_stream() { lockit_enter(2 /* _LOCK_STREAM */); }
inline void unlock_stream() { lockit_leave(2); }
struct fpos { int64_t off; int64_t fpos_; mbstate state; };
constexpr int64_t BADOFF = -1;
template <class C> size_t slen(const C *s) { size_t n = 0; while (s[n]) n++; return n; }
template <class C> using eof_t = int_type<C>;
template <class C> inline eof_t<C> eofv() { return chars<C>::eof; }
template <class C> inline bool is_eof(eof_t<C> v) { return v == chars<C>::eof; }
}

/* ================================================================== num_put */
namespace {
template <class C> struct num_put_obj : facet {};
enum { NP_PTR = 3, NP_LDOUBLE, NP_DOUBLE, NP_UINT64, NP_INT64, NP_ULONG, NP_LONG, NP_BOOL };
/* numpunct's vftable slots */
enum { NPU_DP = 3, NPU_SEP, NPU_GROUPING, NPU_FALSE, NPU_TRUE };
typedef int (CDECL *snprintf_t)(char *, size_t, const char *, ...);
inline snprintf_t crt_snprintf() { return MSVCP_API("ucrtbase", "_snprintf", snprintf_t); }

template <class C> void put_char(ostreambuf_iter<C> *it, C c)
{
    if (it->failed) return;
    if (!it->sb || is_eof<C>(sb_sputc(it->sb, c))) it->failed = true;
}
/* writes the formatted number: widened through ctype, grouped, padded to the stream's width */
template <class C> ostreambuf_iter<C> *put_number(ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, const char *buf, size_t n, bool group, bool floating)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    const facet *np = use_numpunct<C>(ios->ploc);
    C out[512]; size_t k = 0;
    size_t prefix = 0;                                      /* sign and base prefix: padding goes after them for "internal" */
    if (n && (buf[0] == '+' || buf[0] == '-')) prefix = 1;
    if (n >= prefix + 2 && buf[prefix] == '0' && (buf[prefix + 1] == 'x' || buf[prefix + 1] == 'X')) prefix += 2;
    /* the integral digits (up to the decimal point or exponent) take the grouping */
    size_t int_end = n;
    if (floating) {
        for (size_t i = prefix; i < n; i++) if (buf[i] == '.' || buf[i] == 'e' || buf[i] == 'E' || buf[i] == 'p' || buf[i] == 'P') { int_end = i; break; }
    }
    basic_string<char> grouping; string_init(&grouping, "", 0);
    if (group) { string_destroy(&grouping); vcall<basic_string<char> *>(np, NPU_GROUPING, &grouping); }
    C sep = vcall<C>(np, NPU_SEP), dp = vcall<C>(np, NPU_DP);
    const char *g = grouping.data();
    for (size_t i = 0; i < prefix && k < 500; i++) out[k++] = ctype_widen<C>(ct, buf[i]);
    /* digit positions that get a separator before them, counted from the right */
    size_t ndig = int_end - prefix;
    bool isdigits = true;
    for (size_t i = prefix; i < int_end; i++) if (!((buf[i] >= '0' && buf[i] <= '9') || (buf[i] >= 'a' && buf[i] <= 'f') || (buf[i] >= 'A' && buf[i] <= 'F'))) isdigits = false;
    bool sep_at[512] = { false };
    if (group && grouping.size && isdigits && *g > 0 && *g != CHAR_MAX) {
        size_t pos = ndig; const char *gp = g; int width = *gp;
        while (width > 0 && width != CHAR_MAX && pos > (size_t)width) {
            pos -= (size_t)width;
            if (pos < 512) sep_at[pos] = true;
            if (gp[1] > 0) width = *++gp;
        }
    }
    for (size_t i = prefix; i < int_end && k < 500; i++) {
        if (sep_at[i - prefix] && i > prefix) out[k++] = sep;
        out[k++] = ctype_widen<C>(ct, buf[i]);
    }
    for (size_t i = int_end; i < n && k < 510; i++) out[k++] = buf[i] == '.' ? dp : ctype_widen<C>(ct, buf[i]);
    string_destroy(&grouping);
    if (k >= 500) k = 500;
    size_t pre = floating || prefix ? prefix : 0;
    int64_t width = ios->wide;
    size_t pad = width > 0 && (size_t)width > k ? (size_t)width - k : 0;
    int adjust = ios->fmtfl & F_ADJUSTFIELD;
    *ret = *dest;
    if (adjust == F_INTERNAL) { for (size_t i = 0; i < pre; i++) put_char(ret, out[i]); for (size_t i = 0; i < pad; i++) put_char(ret, fill); for (size_t i = pre; i < k; i++) put_char(ret, out[i]); }
    else if (adjust == F_LEFT) { for (size_t i = 0; i < k; i++) put_char(ret, out[i]); for (size_t i = 0; i < pad; i++) put_char(ret, fill); }
    else { for (size_t i = 0; i < pad; i++) put_char(ret, fill); for (size_t i = 0; i < k; i++) put_char(ret, out[i]); }
    ios->wide = 0;
    return ret;
}
/* the C runtime formats with its LC_NUMERIC decimal point (as Microsoft's _Fput_v3 expects, it looks
 * the point up in localeconv()): back to '.', which put_number replaces with numpunct's */
size_t c_decimal_point(char *buf, size_t n)
{
    struct lconv_ { const char *decimal_point; };
    const char *dp = MSVCP_API("msvcrt", "localeconv", const lconv_ *(CDECL *)(void))()->decimal_point;
    size_t dl = strlen(dp);
    if (!dl || (dl == 1 && dp[0] == '.')) return n;
    char *at = strstr(buf, dp);
    if (!at) return n;
    *at = '.';
    memmove(at + 1, at + dl, n - (size_t)(at + dl - buf) + 1);
    return n - (dl - 1);
}
/* printf conversion for an integer: base from basefield, '+' for showpos (decimal), '#' for showbase */
void int_format(char *fmt, const char *len, int flags, bool is_signed)
{
    char *p = fmt;
    *p++ = '%';
    int base = flags & F_BASEFIELD;
    if ((flags & F_SHOWPOS) && base != F_OCT && base != F_HEX && is_signed) *p++ = '+';
    if (flags & F_SHOWBASE) *p++ = '#';
    while (*len) *p++ = *len++;
    *p++ = base == F_OCT ? 'o' : base == F_HEX ? (flags & F_UPPERCASE ? 'X' : 'x') : is_signed ? 'd' : 'u';
    *p = 0;
}
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_long(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, int32_t v)
{
    char fmt[16], buf[64];
    int_format(fmt, "l", ios->fmtfl, true);
    int n = crt_snprintf()(buf, sizeof buf, fmt, v);
    return put_number(ret, dest, ios, fill, buf, n > 0 ? (size_t)n : 0, true, false);
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_ulong(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, uint32_t v)
{
    char fmt[16], buf[64];
    int_format(fmt, "l", ios->fmtfl, false);
    int n = crt_snprintf()(buf, sizeof buf, fmt, v);
    return put_number(ret, dest, ios, fill, buf, n > 0 ? (size_t)n : 0, true, false);
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_int64(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, int64_t v)
{
    char fmt[16], buf[64];
    int_format(fmt, "ll", ios->fmtfl, true);
    int n = crt_snprintf()(buf, sizeof buf, fmt, v);
    return put_number(ret, dest, ios, fill, buf, n > 0 ? (size_t)n : 0, true, false);
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_uint64(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, uint64_t v)
{
    char fmt[16], buf[64];
    int_format(fmt, "ll", ios->fmtfl, false);
    int n = crt_snprintf()(buf, sizeof buf, fmt, v);
    return put_number(ret, dest, ios, fill, buf, n > 0 ? (size_t)n : 0, true, false);
}
/* fixed: %f, scientific: %e, both (hexfloat): %a without precision, neither: %g */
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_double(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, double v)
{
    char fmt[16], *p = fmt, buf[400];
    int fl = ios->fmtfl, ff = fl & F_FLOATFIELD;
    *p++ = '%';
    if (fl & F_SHOWPOS) *p++ = '+';
    if (fl & F_SHOWPOINT) *p++ = '#';
    bool up = fl & F_UPPERCASE;
    if (ff != F_FLOATFIELD) { *p++ = '.'; *p++ = '*'; }
    *p++ = ff == F_FIXED ? 'f' : ff == F_SCIENTIFIC ? (up ? 'E' : 'e') : ff == F_FLOATFIELD ? (up ? 'A' : 'a') : (up ? 'G' : 'g');
    *p = 0;
    int prec = ios->prec < 0 ? 6 : ios->prec > 300 ? 300 : (int)ios->prec;
    int n = ff == F_FLOATFIELD ? crt_snprintf()(buf, sizeof buf, fmt, v) : crt_snprintf()(buf, sizeof buf, fmt, prec, v);
    if (n < 0 || n >= (int)sizeof buf) n = (int)strlen(buf);
    n = (int)c_decimal_point(buf, (size_t)n);
    return put_number(ret, dest, ios, fill, buf, (size_t)n, ff == F_FIXED, true);
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_ldouble(const num_put_obj<C> *f, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, double v)
{ return num_put_do_put_double(f, ret, dest, ios, fill, v); }
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_ptr(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, const void *v)
{
    char buf[64];
    int n = crt_snprintf()(buf, sizeof buf, "%p", v);
    return put_number(ret, dest, ios, fill, buf, n > 0 ? (size_t)n : 0, false, false);
}
/* bool: 1/0, or numpunct's truename/falsename with boolalpha */
template <class C> static WINAPI ostreambuf_iter<C> *num_put_do_put_bool(const num_put_obj<C> *f, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, bool v)
{
    if (!(ios->fmtfl & F_BOOLALPHA)) return num_put_do_put_long(f, ret, dest, ios, fill, v ? 1 : 0);
    const facet *np = use_numpunct<C>(ios->ploc);
    basic_string<C> name;
    vcall<basic_string<C> *>(np, v ? NPU_TRUE : NPU_FALSE, &name);
    const C *s = name.data();
    size_t n = name.size;
    int64_t width = ios->wide;
    size_t pad = width > 0 && (size_t)width > n ? (size_t)width - n : 0;
    *ret = *dest;
    if ((ios->fmtfl & F_ADJUSTFIELD) != F_LEFT) for (size_t i = 0; i < pad; i++) put_char(ret, fill);
    for (size_t i = 0; i < n; i++) put_char(ret, s[i]);
    if ((ios->fmtfl & F_ADJUSTFIELD) == F_LEFT) for (size_t i = 0; i < pad; i++) put_char(ret, fill);
    ios->wide = 0;
    string_destroy(&name);
    return ret;
}
template <class C> static WINAPI void *num_put_vdtor(num_put_obj<C> *f, unsigned flags) { if (flags & 1) crt_free(f); return f; }
static WINAPI void facet_incref_call(facet *f) { __atomic_add_fetch(&f->refs, 1, __ATOMIC_RELAXED); }
static WINAPI facet *facet_decref_call(facet *f) { return __atomic_sub_fetch(&f->refs, 1, __ATOMIC_ACQ_REL) == 0 ? f : nullptr; }
namespace msvcp { extern rtti_class rtti_facet; }
template <class C> struct num_put_class {
    static inline const void *vtable[12] = { nullptr, (const void *)num_put_vdtor<C>, (const void *)facet_incref_call, (const void *)facet_decref_call,
        (const void *)num_put_do_put_ptr<C>, (const void *)num_put_do_put_ldouble<C>, (const void *)num_put_do_put_double<C>, (const void *)num_put_do_put_uint64<C>,
        (const void *)num_put_do_put_int64<C>, (const void *)num_put_do_put_ulong<C>, (const void *)num_put_do_put_long<C>, (const void *)num_put_do_put_bool<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$num_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$num_put@_WV?$ostreambuf_iterator@_WU?$char_traits@_W@std@@@std@@@std@@"
        : ".?AV?$num_put@GV?$ostreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@", &rtti_facet, sizeof(facet), nullptr, nullptr, vtable };
    static inline facet *cache;
};
MSVCP_RTTI_T(num_put_c, num_put_class<char>::rtti) MSVCP_RTTI_T(num_put_w, num_put_class<char16_t>::rtti) MSVCP_RTTI_T(num_put_s, num_put_class<uint16_t>::rtti)
namespace msvcp {
template <class C> locale_id num_put_id;
template locale_id num_put_id<char>; template locale_id num_put_id<char16_t>; template locale_id num_put_id<uint16_t>;
}
template <class C> static WINAPI num_put_obj<C> *num_put_ctor(num_put_obj<C> *f, size_t refs)
{
    init();
    f->vptr = vptr_of(num_put_class<C>::rtti);
    f->refs = (uint32_t)refs;
    return f;
}
template <class C> static WINAPI num_put_obj<C> *num_put_ctor_locinfo(num_put_obj<C> *f, const locinfo *, size_t refs) { return num_put_ctor(f, refs); }
template <class C> static WINAPI num_put_obj<C> *num_put_ctor_default(num_put_obj<C> *f) { return num_put_ctor(f, 0); }
template <class C> static WINAPI void num_put_dtor(num_put_obj<C> *) {}
template <class C> static WINAPI void num_put_Init(num_put_obj<C> *, const locinfo *) {}
namespace msvcp {
template <class C> facet *make_num_put(const char *) { num_put_obj<C> *f = crt_new<num_put_obj<C>>(); return f ? num_put_ctor(f, 0) : nullptr; }
template facet *make_num_put<char>(const char *); template facet *make_num_put<char16_t>(const char *); template facet *make_num_put<uint16_t>(const char *);
}
template <class C> static WINAPI size_t num_put_Getcat(const facet **pp, const locale_obj *) { if (pp && !*pp) *pp = make_num_put<C>("C"); return CAT_NUMERIC; }
/* put(): the virtual do_put of the facet's class */
#define NUM_PUT_PUT(name, slot, T) \
    template <class C> static WINAPI ostreambuf_iter<C> *num_put_put_##name(const num_put_obj<C> *f, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, T v) \
    { return vcall<ostreambuf_iter<C> *>(f, slot, ret, dest, ios, fill, v); }
NUM_PUT_PUT(long, NP_LONG, int32_t) NUM_PUT_PUT(ulong, NP_ULONG, uint32_t) NUM_PUT_PUT(int64, NP_INT64, int64_t) NUM_PUT_PUT(uint64, NP_UINT64, uint64_t)
NUM_PUT_PUT(double, NP_DOUBLE, double) NUM_PUT_PUT(ldouble, NP_LDOUBLE, double) NUM_PUT_PUT(ptr, NP_PTR, const void *) NUM_PUT_PUT(bool, NP_BOOL, bool)

/* ================================================================== num_get */
namespace {
template <class C> struct num_get_obj : facet {};
/* istreambuf_iterator, as the headers implement it */
template <class C> void it_peek(istreambuf_iter<C> *it)
{
    eof_t<C> m;
    if (it->sb && !is_eof<C>(m = sb_sgetc(it->sb))) it->val = (C)m;
    else it->sb = nullptr;
    it->got = true;
}
template <class C> C it_get(istreambuf_iter<C> *it) { if (!it->got) it_peek(it); return it->val; }
template <class C> void it_inc(istreambuf_iter<C> *it)
{
    if (!it->sb || is_eof<C>(sb_sbumpc(it->sb))) { it->sb = nullptr; it->got = true; }
    else it->got = false;
}
template <class C> bool it_at_end(istreambuf_iter<C> *it) { if (!it->got) it_peek(it); return !it->sb; }
/* the characters of a number in the "C" form, narrowed: sign, base prefix, digits (separators dropped) */
template <class C> size_t collect_int(istreambuf_iter<C> *it, ios_base_obj *ios, char *buf, size_t cap, int *base)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    const facet *np = use_numpunct<C>(ios->ploc);
    basic_string<char> grouping;
    vcall<basic_string<char> *>(np, NPU_GROUPING, &grouping);
    bool grouped = grouping.size && grouping.data()[0] > 0 && grouping.data()[0] != CHAR_MAX;
    string_destroy(&grouping);
    C sep = vcall<C>(np, NPU_SEP);
    int bf = ios->fmtfl & F_BASEFIELD;
    *base = bf == F_OCT ? 8 : bf == F_HEX ? 16 : bf == F_DEC ? 10 : 0;
    size_t n = 0;
    if (it_at_end(it)) return 0;
    char c = ctype_narrow<C>(ct, it_get(it), 0);
    if (c == '+' || c == '-') { buf[n++] = c; it_inc(it); }
    bool digits = false;
    if ((*base == 0 || *base == 16) && !it_at_end(it) && ctype_narrow<C>(ct, it_get(it), 0) == '0') {
        buf[n++] = '0'; digits = true; it_inc(it);
        if (!it_at_end(it)) {
            char x = ctype_narrow<C>(ct, it_get(it), 0);
            if (x == 'x' || x == 'X') { buf[n++] = x; it_inc(it); digits = false; if (!*base) *base = 16; }
            else if (!*base) *base = 8;
        } else if (!*base) *base = 8;
    }
    if (!*base) *base = 10;
    while (!it_at_end(it) && n + 1 < cap) {
        C w = it_get(it);
        if (grouped && w == sep && digits) { it_inc(it); continue; }
        char d = ctype_narrow<C>(ct, w, 0);
        bool ok = *base == 16 ? ((d >= '0' && d <= '9') || (d >= 'a' && d <= 'f') || (d >= 'A' && d <= 'F')) : *base == 8 ? (d >= '0' && d <= '7') : (d >= '0' && d <= '9');
        if (!ok) break;
        buf[n++] = d; digits = true;
        it_inc(it);
    }
    buf[n] = 0;
    return digits ? n : 0;
}
template <class C> size_t collect_float(istreambuf_iter<C> *it, ios_base_obj *ios, char *buf, size_t cap)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    const facet *np = use_numpunct<C>(ios->ploc);
    C dp = vcall<C>(np, NPU_DP), sep = vcall<C>(np, NPU_SEP);
    basic_string<char> grouping;
    vcall<basic_string<char> *>(np, NPU_GROUPING, &grouping);
    bool grouped = grouping.size && grouping.data()[0] > 0 && grouping.data()[0] != CHAR_MAX;
    string_destroy(&grouping);
    size_t n = 0; bool digits = false, point = false;
    if (it_at_end(it)) return 0;
    char c = ctype_narrow<C>(ct, it_get(it), 0);
    if (c == '+' || c == '-') { buf[n++] = c; it_inc(it); }
    while (!it_at_end(it) && n + 8 < cap) {
        C w = it_get(it);
        if (w == dp && !point) { buf[n++] = '.'; point = true; it_inc(it); continue; }
        if (grouped && !point && w == sep && digits) { it_inc(it); continue; }
        char d = ctype_narrow<C>(ct, w, 0);
        if (d < '0' || d > '9') break;
        buf[n++] = d; digits = true; it_inc(it);
    }
    if (digits && !it_at_end(it)) {
        char e = ctype_narrow<C>(ct, it_get(it), 0);
        if (e == 'e' || e == 'E') {
            buf[n++] = e; it_inc(it);
            if (!it_at_end(it)) { char s = ctype_narrow<C>(ct, it_get(it), 0); if (s == '+' || s == '-') { buf[n++] = s; it_inc(it); } }
            bool ed = false;
            while (!it_at_end(it) && n + 1 < cap) { char d = ctype_narrow<C>(ct, it_get(it), 0); if (d < '0' || d > '9') break; buf[n++] = d; ed = true; it_inc(it); }
            if (!ed) digits = false;
        }
    }
    buf[n] = 0;
    return digits ? n : 0;
}
template <class C> void finish(istreambuf_iter<C> *ret, istreambuf_iter<C> *first, int *state)
{
    if (it_at_end(first)) *state |= S_EOF;
    *ret = *first;
}
/* a signed value in [lo, hi]: failbit and the nearest limit outside it, failbit and 0 without digits */
template <class C> long long get_signed(istreambuf_iter<C> *first, ios_base_obj *ios, int *state, long long lo, long long hi, bool *ok)
{
    char buf[128]; int base;
    size_t n = collect_int(first, ios, buf, sizeof buf, &base);
    *ok = false;
    if (!n) { *state |= S_FAIL; return 0; }
    errno = 0;
    char *end;
    long long v = strtoll(buf, &end, base);
    if (*end) { *state |= S_FAIL; return 0; }
    if (errno == ERANGE || v > hi) { *state |= S_FAIL; return errno == ERANGE && v < 0 ? lo : v < 0 ? lo : hi; }
    if (v < lo) { *state |= S_FAIL; return lo; }
    *ok = true;
    return v;
}
/* unsigned: a leading '-' negates in the unsigned type, as strtoul */
template <class C> unsigned long long get_unsigned(istreambuf_iter<C> *first, ios_base_obj *ios, int *state, unsigned long long hi, bool *ok)
{
    char buf[128]; int base;
    size_t n = collect_int(first, ios, buf, sizeof buf, &base);
    *ok = false;
    if (!n) { *state |= S_FAIL; return 0; }
    bool neg = buf[0] == '-';
    errno = 0;
    char *end;
    unsigned long long v = strtoull(buf + (neg || buf[0] == '+'), &end, base);
    if (*end) { *state |= S_FAIL; return 0; }
    if (errno == ERANGE || v > hi) { *state |= S_FAIL; return hi; }
    *ok = true;
    return neg ? (0 - v) & hi : v;
}
}
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_long(const num_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, int32_t *v)
{ bool ok; long long r = get_signed(first, ios, state, INT_MIN, INT_MAX, &ok); *v = (int32_t)r; finish(ret, first, state); return ret; }
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_int64(const num_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, int64_t *v)
{ bool ok; *v = get_signed(first, ios, state, LLONG_MIN, LLONG_MAX, &ok); finish(ret, first, state); return ret; }
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_ushort(const num_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, uint16_t *v)
{ bool ok; *v = (uint16_t)get_unsigned(first, ios, state, 0xFFFF, &ok); finish(ret, first, state); return ret; }
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_uint(const num_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, uint32_t *v)
{ bool ok; *v = (uint32_t)get_unsigned(first, ios, state, 0xFFFFFFFFu, &ok); finish(ret, first, state); return ret; }
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_ulong(const num_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, uint32_t *v)
{ return num_get_do_get_uint(f, ret, first, last, ios, state, v); }
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_uint64(const num_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, uint64_t *v)
{ bool ok; *v = get_unsigned(first, ios, state, ULLONG_MAX, &ok); finish(ret, first, state); return ret; }
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_void(const num_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, void **v)
{
    int saved = ios->fmtfl;
    ios->fmtfl = (ios->fmtfl & ~F_BASEFIELD) | F_HEX;            /* "%p" is hexadecimal */
    bool ok;
    *v = (void *)(uintptr_t)get_unsigned(first, ios, state, UINTPTR_MAX, &ok);
    ios->fmtfl = saved;
    finish(ret, first, state);
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_double(const num_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, double *v)
{
    char buf[400];
    size_t n = collect_float(first, ios, buf, sizeof buf);
    if (!n) { *state |= S_FAIL; *v = 0; }
    else {
        errno = 0;
        double d = strtod(buf, nullptr);
        if (errno == ERANGE && isinf(d)) *state |= S_FAIL;
        *v = d;
    }
    finish(ret, first, state);
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_ldouble(const num_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, double *v)
{ return num_get_do_get_double(f, ret, first, last, ios, state, v); }
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_float(const num_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, float *v)
{
    double d;
    num_get_do_get_double(f, ret, first, last, ios, state, &d);
    if (!(*state & S_FAIL) && isfinite(d) && fabs(d) > 3.4028234663852886e38) { *state |= S_FAIL; *v = d > 0 ? HUGE_VALF : -HUGE_VALF; }
    else *v = (float)d;
    return ret;
}
/* bool: 0/1, or the longest match of truename/falsename with boolalpha */
template <class C> static WINAPI istreambuf_iter<C> *num_get_do_get_bool(const num_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, bool *v)
{
    if (!(ios->fmtfl & F_BOOLALPHA)) {
        int32_t l = 0; int st = 0;
        num_get_do_get_long(f, ret, first, last, ios, &st, &l);
        if (!(st & S_FAIL) && l != 0 && l != 1) { st |= S_FAIL; *v = true; }
        else if (!(st & S_FAIL)) *v = l != 0;
        else *v = false;
        *state |= st;
        return ret;
    }
    const facet *np = use_numpunct<C>(ios->ploc);
    basic_string<C> t, fn;
    vcall<basic_string<C> *>(np, NPU_TRUE, &t);
    vcall<basic_string<C> *>(np, NPU_FALSE, &fn);
    const C *ts = t.data(), *fs = fn.data();
    bool tok = true, fok = true; size_t i = 0;
    while ((tok || fok) && !it_at_end(first)) {
        C c = it_get(first);
        bool tm = tok && i < t.size && ts[i] == c, fm = fok && i < fn.size && fs[i] == c;
        if (!tm && !fm) break;
        tok = tm; fok = fm; i++;
        it_inc(first);
        if ((tok && i == t.size) || (fok && i == fn.size)) break;
    }
    if (tok && i == t.size && i) *v = true;
    else if (fok && i == fn.size && i) *v = false;
    else { *v = false; *state |= S_FAIL; }
    string_destroy(&t); string_destroy(&fn);
    finish(ret, first, state);
    return ret;
}
template <class C> static WINAPI void *num_get_vdtor(num_get_obj<C> *f, unsigned flags) { if (flags & 1) crt_free(f); return f; }
template <class C> struct num_get_class {
    static inline const void *vtable[15] = { nullptr, (const void *)num_get_vdtor<C>, (const void *)facet_incref_call, (const void *)facet_decref_call,
        (const void *)num_get_do_get_void<C>, (const void *)num_get_do_get_ldouble<C>, (const void *)num_get_do_get_double<C>, (const void *)num_get_do_get_float<C>,
        (const void *)num_get_do_get_uint64<C>, (const void *)num_get_do_get_int64<C>, (const void *)num_get_do_get_ulong<C>, (const void *)num_get_do_get_long<C>,
        (const void *)num_get_do_get_uint<C>, (const void *)num_get_do_get_ushort<C>, (const void *)num_get_do_get_bool<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$num_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$num_get@_WV?$istreambuf_iterator@_WU?$char_traits@_W@std@@@std@@@std@@"
        : ".?AV?$num_get@GV?$istreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@", &rtti_facet, sizeof(facet), nullptr, nullptr, vtable };
};
MSVCP_RTTI_T(num_get_c, num_get_class<char>::rtti) MSVCP_RTTI_T(num_get_w, num_get_class<char16_t>::rtti) MSVCP_RTTI_T(num_get_s, num_get_class<uint16_t>::rtti)
enum { NG_VOID = 3, NG_LDOUBLE, NG_DOUBLE, NG_FLOAT, NG_UINT64, NG_INT64, NG_ULONG, NG_LONG, NG_UINT, NG_USHORT, NG_BOOL };
namespace msvcp {
template <class C> locale_id num_get_id;
template locale_id num_get_id<char>; template locale_id num_get_id<char16_t>; template locale_id num_get_id<uint16_t>;
}
template <class C> static WINAPI num_get_obj<C> *num_get_ctor(num_get_obj<C> *f, size_t refs)
{
    init();
    f->vptr = vptr_of(num_get_class<C>::rtti);
    f->refs = (uint32_t)refs;
    return f;
}
template <class C> static WINAPI num_get_obj<C> *num_get_ctor_locinfo(num_get_obj<C> *f, const locinfo *, size_t refs) { return num_get_ctor(f, refs); }
template <class C> static WINAPI num_get_obj<C> *num_get_ctor_default(num_get_obj<C> *f) { return num_get_ctor(f, 0); }
template <class C> static WINAPI void num_get_dtor(num_get_obj<C> *) {}
template <class C> static WINAPI void num_get_Init(num_get_obj<C> *, const locinfo *) {}
namespace msvcp {
template <class C> facet *make_num_get(const char *) { num_get_obj<C> *f = crt_new<num_get_obj<C>>(); return f ? num_get_ctor(f, 0) : nullptr; }
template facet *make_num_get<char>(const char *); template facet *make_num_get<char16_t>(const char *); template facet *make_num_get<uint16_t>(const char *);
}
template <class C> static WINAPI size_t num_get_Getcat(const facet **pp, const locale_obj *) { if (pp && !*pp) *pp = make_num_get<C>("C"); return CAT_NUMERIC; }
#define NUM_GET_GET(name, slot, T) \
    template <class C> static WINAPI istreambuf_iter<C> *num_get_get_##name(const num_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, T *v) \
    { return vcall<istreambuf_iter<C> *>(f, slot, ret, first, last, ios, state, v); }
NUM_GET_GET(ushort, NG_USHORT, uint16_t) NUM_GET_GET(uint, NG_UINT, uint32_t) NUM_GET_GET(long, NG_LONG, int32_t) NUM_GET_GET(ulong, NG_ULONG, uint32_t)
NUM_GET_GET(float, NG_FLOAT, float) NUM_GET_GET(double, NG_DOUBLE, double) NUM_GET_GET(ldouble, NG_LDOUBLE, double) NUM_GET_GET(void, NG_VOID, void *)
NUM_GET_GET(int64, NG_INT64, int64_t) NUM_GET_GET(uint64, NG_UINT64, uint64_t) NUM_GET_GET(bool, NG_BOOL, bool)

/* use_facet for these two (the locale code makes the classic ones) */
namespace {
template <class C> struct facet_cache { static inline facet *put, *get; };
}
namespace msvcp {
template <class C> const facet *use_num_put(const locale_obj *loc);
template <class C> const facet *use_num_get(const locale_obj *loc);
}
static const facet *find_facet(const locale_obj *loc, locale_id *id, facet **cache, facet *(*make)(const char *))
{
    size_t i = locale_id_index(id);
    lock_stream();
    const locimp *l = loc->ptr;
    const facet *f = i < l->count ? l->vec[i] : nullptr;
    if (!f && l->xparent) {
        const locimp *g = global_locimp_get();
        f = g && i < g->count ? g->vec[i] : nullptr;
    }
    if (!f) {
        if (!*cache) { *cache = make("C"); facet_incref(*cache); }
        f = *cache;
    }
    unlock_stream();
    return f;
}
namespace msvcp {
template <class C> const facet *use_num_put(const locale_obj *loc) { return find_facet(loc, &num_put_id<C>, &facet_cache<C>::put, make_num_put<C>); }
template <class C> const facet *use_num_get(const locale_obj *loc) { return find_facet(loc, &num_get_id<C>, &facet_cache<C>::get, make_num_get<C>); }
}

/* ================================================================== ios_base */
namespace {
struct iosarray { iosarray *next; int index; int32_t lo; void *vp; };
struct fnarray { fnarray *next; int index; void (CDECL *fn)(int, ios_base_obj *, int); };
enum { EV_ERASE, EV_IMBUE, EV_COPYFMT };
constexpr int STATMASK = 0x17;
constexpr int NSTDSTR = 8;
ios_base_obj *stdstr[NSTDSTR];
char stdopens[NSTDSTR];
}
static int tt_ios_base_Index;
static bool tt_ios_base_Sync = true;
static WINAPI void *ios_base_vdtor(ios_base_obj *ios, unsigned flags);
static const void *ios_base_vtable[2] = { nullptr, (const void *)ios_base_vdtor };
namespace msvcp {
rtti_class rtti_iosb = { ".?AV?$_Iosb@H@std@@", nullptr, 1, nullptr, nullptr, nullptr };
rtti_class rtti_ios_base = { ".?AVios_base@std@@", &rtti_iosb, sizeof(ios_base_obj), nullptr, nullptr, ios_base_vtable };
}
MSVCP_RTTI(rtti_iosb) MSVCP_RTTI(rtti_ios_base)

static WINAPI ios_base_obj *tt_ios_base_ctor(ios_base_obj *ios) { init(); ios->vptr = vptr_of(rtti_ios_base); return ios; }
static WINAPI void tt_ios_base_Callfns(ios_base_obj *ios, int ev)
{
    for (fnarray *p = (fnarray *)ios->calls; p; p = p->next) p->fn(ev, ios, p->index);
}
static WINAPI void tt_ios_base_Tidy(ios_base_obj *ios)
{
    tt_ios_base_Callfns(ios, EV_ERASE);
    for (iosarray *p = (iosarray *)ios->arr, *n; p; p = n) { n = p->next; crt_free(p); }
    ios->arr = nullptr;
    for (fnarray *p = (fnarray *)ios->calls, *n; p; p = n) { n = p->next; crt_free(p); }
    ios->calls = nullptr;
}
static WINAPI void tt_ios_base_Ios_base_dtor(ios_base_obj *ios)
{
    if (ios->stdstr > 0 && ios->stdstr < NSTDSTR) {
        lock_stream();
        bool last = --stdopens[ios->stdstr] <= 0;
        unlock_stream();
        if (!last) return;
    }
    tt_ios_base_Tidy(ios);
    locale_free(ios->ploc);
    ios->ploc = nullptr;
}
static WINAPI void tt_ios_base_dtor(ios_base_obj *ios) { tt_ios_base_Ios_base_dtor(ios); }
static WINAPI void *ios_base_vdtor(ios_base_obj *ios, unsigned flags) { tt_ios_base_dtor(ios); if (flags & 1) crt_free(ios); return ios; }
static WINAPI void tt_ios_base_Addstd(ios_base_obj *ios)
{
    lock_stream();
    for (ios->stdstr = 1; ios->stdstr < NSTDSTR && stdstr[ios->stdstr] && stdstr[ios->stdstr] != ios; ios->stdstr++) {}
    if (ios->stdstr < NSTDSTR) { stdstr[ios->stdstr] = ios; stdopens[ios->stdstr]++; }
    unlock_stream();
}
/* clear: throws ios_base::failure when the new state is in the exceptions() mask */
static WINAPI void tt_ios_base_clear_reraise(ios_base_obj *ios, int state, bool reraise)
{
    ios->state = state & STATMASK;
    int hit = ios->state & ios->except;
    if (!hit) return;
    if (reraise) { throw_later(tt_msvcp_build_rethrow, 0, 0); return; }
    const char *msg = hit & S_BAD ? "ios_base::badbit set" : hit & S_FAIL ? "ios_base::failbit set" : "ios_base::eofbit set";
    throw_later(tt_msvcp_build_failure, (ULONG_PTR)msg, 0);
}
static WINAPI void tt_ios_base_clear(ios_base_obj *ios, int state) { tt_ios_base_clear_reraise(ios, state, false); }
static WINAPI void tt_ios_base_clear_old(ios_base_obj *ios, unsigned state) { tt_ios_base_clear_reraise(ios, (int)state, false); }
static WINAPI void tt_ios_base_setstate_reraise(ios_base_obj *ios, int state, bool reraise) { if (state) tt_ios_base_clear_reraise(ios, ios->state | state, reraise); }
static WINAPI void tt_ios_base_setstate(ios_base_obj *ios, int state) { tt_ios_base_setstate_reraise(ios, state, false); }
static WINAPI void tt_ios_base_setstate_old(ios_base_obj *ios, unsigned state) { tt_ios_base_setstate_reraise(ios, (int)state, false); }
static WINAPI void tt_ios_base_Init(ios_base_obj *ios)
{
    ios->ploc = nullptr;
    ios->stdstr = 0;
    ios->except = S_GOOD;
    ios->fmtfl = F_SKIPWS | F_DEC;
    ios->prec = 6;
    ios->wide = 0;
    ios->arr = nullptr;
    ios->calls = nullptr;
    tt_ios_base_clear(ios, S_GOOD);
    ios->ploc = locale_new_global();
}
static WINAPI bool tt_ios_base_bad(const ios_base_obj *ios) { return ios->state & S_BAD; }
static WINAPI bool tt_ios_base_eof(const ios_base_obj *ios) { return ios->state & S_EOF; }
static WINAPI bool tt_ios_base_fail(const ios_base_obj *ios) { return ios->state & (S_BAD | S_FAIL); }
static WINAPI bool tt_ios_base_good(const ios_base_obj *ios) { return ios->state == S_GOOD; }
static WINAPI bool tt_ios_base_not(const ios_base_obj *ios) { return tt_ios_base_fail(ios); }
static WINAPI bool tt_ios_base_bool(const ios_base_obj *ios) { return !tt_ios_base_fail(ios); }
static WINAPI int tt_ios_base_rdstate(const ios_base_obj *ios) { return ios->state; }
static WINAPI int tt_ios_base_exceptions_get(const ios_base_obj *ios) { return ios->except; }
static WINAPI void tt_ios_base_exceptions(ios_base_obj *ios, int mask) { ios->except = mask & STATMASK; tt_ios_base_clear(ios, ios->state); }
static WINAPI void tt_ios_base_exceptions_old(ios_base_obj *ios, unsigned mask) { tt_ios_base_exceptions(ios, (int)mask); }
static WINAPI int tt_ios_base_flags_get(const ios_base_obj *ios) { return ios->fmtfl; }
static WINAPI int tt_ios_base_flags(ios_base_obj *ios, int f) { int o = ios->fmtfl; ios->fmtfl = f & 0xffff; return o; }
static WINAPI int tt_ios_base_setf(ios_base_obj *ios, int f) { int o = ios->fmtfl; ios->fmtfl |= f & 0xffff; return o; }
static WINAPI int tt_ios_base_setf_mask(ios_base_obj *ios, int f, int mask) { int o = ios->fmtfl; ios->fmtfl = (ios->fmtfl & ~mask) | (f & mask & 0xffff); return o; }
static WINAPI void tt_ios_base_unsetf(ios_base_obj *ios, int mask) { ios->fmtfl &= ~mask; }
static WINAPI int64_t tt_ios_base_precision_get(const ios_base_obj *ios) { return ios->prec; }
static WINAPI int64_t tt_ios_base_precision(ios_base_obj *ios, int64_t p) { int64_t o = ios->prec; ios->prec = p; return o; }
static WINAPI int64_t tt_ios_base_width_get(const ios_base_obj *ios) { return ios->wide; }
static WINAPI int64_t tt_ios_base_width(ios_base_obj *ios, int64_t w) { int64_t o = ios->wide; ios->wide = w; return o; }
static WINAPI locale_obj *tt_ios_base_getloc(const ios_base_obj *ios, locale_obj *ret) { locale_copy(ret, ios->ploc); return ret; }
static WINAPI locale_obj *tt_ios_base_imbue(ios_base_obj *ios, locale_obj *ret, const locale_obj *loc)
{
    locale_copy(ret, ios->ploc);
    locale_assign(ios->ploc, loc);
    tt_ios_base_Callfns(ios, EV_IMBUE);
    return ret;
}
static WINAPI iosarray *tt_ios_base_Findarr(ios_base_obj *ios, int idx)
{
    iosarray *free_slot = nullptr;
    for (iosarray *p = (iosarray *)ios->arr; p; p = p->next) {
        if (p->index == idx) return p;
        if (!free_slot && !p->lo && !p->vp) free_slot = p;
    }
    if (free_slot) { free_slot->index = idx; return free_slot; }
    iosarray *n = crt_new<iosarray>();
    n->index = idx; n->next = (iosarray *)ios->arr;
    ios->arr = n;
    return n;
}
static WINAPI int32_t *tt_ios_base_iword(ios_base_obj *ios, int idx) { return &tt_ios_base_Findarr(ios, idx)->lo; }
static WINAPI void **tt_ios_base_pword(ios_base_obj *ios, int idx) { return &tt_ios_base_Findarr(ios, idx)->vp; }
static WINAPI void tt_ios_base_register_callback(ios_base_obj *ios, void (CDECL *fn)(int, ios_base_obj *, int), int idx)
{
    fnarray *n = crt_new<fnarray>();
    n->fn = fn; n->index = idx; n->next = (fnarray *)ios->calls;
    ios->calls = n;
}
static WINAPI int tt_ios_base_xalloc(void) { lock_stream(); int r = tt_ios_base_Index++; unlock_stream(); return r; }
static WINAPI bool tt_ios_base_sync_with_stdio(bool sync) { lock_stream(); bool o = tt_ios_base_Sync; tt_ios_base_Sync = sync; unlock_stream(); return o; }
static WINAPI void tt_ios_base_swap(ios_base_obj *a, ios_base_obj *b)
{
    if (a == b) return;
#define SW(f) { auto t = a->f; a->f = b->f; b->f = t; }
    SW(state) SW(except) SW(fmtfl) SW(prec) SW(wide) SW(arr) SW(calls) SW(ploc)
#undef SW
}
/* copyfmt: everything but the state; callbacks and arrays are copied, then the exceptions mask */
static WINAPI ios_base_obj *tt_ios_base_copyfmt(ios_base_obj *ios, const ios_base_obj *o)
{
    if (ios == o) return ios;
    tt_ios_base_Tidy(ios);
    locale_assign(ios->ploc, o->ploc);
    ios->fmtfl = o->fmtfl; ios->prec = o->prec; ios->wide = o->wide;
    for (iosarray *p = (iosarray *)o->arr; p; p = p->next)
        if (p->lo || p->vp) { iosarray *d = tt_ios_base_Findarr(ios, p->index); d->lo = p->lo; d->vp = p->vp; }
    fnarray **tail = (fnarray **)&ios->calls;
    for (fnarray *p = (fnarray *)o->calls; p; p = p->next) {
        fnarray *n = crt_new<fnarray>();
        n->fn = p->fn; n->index = p->index;
        *tail = n; tail = &n->next;
    }
    tt_ios_base_Callfns(ios, EV_COPYFMT);
    tt_ios_base_exceptions(ios, o->except);
    return ios;
}
static WINAPI void *tt_Iosb_assign(void *self, const void *) { return self; }

/* ios_base::Init, _Winit, _UShinit: the standard streams exist from the start */
static int tt_Init_cnt, tt_Winit_cnt, tt_UShinit_cnt;
static WINAPI int *tt_Init_cnt_func(void) { return &tt_Init_cnt; }
static WINAPI void tt_Init_ctor_static(void *) { __atomic_add_fetch(&tt_Init_cnt, 1, __ATOMIC_RELAXED); }
static WINAPI void tt_Init_dtor_static(void *);
static WINAPI void *tt_Init_ctor(void *self) { tt_Init_ctor_static(self); return self; }
static WINAPI void tt_Init_dtor(void *self) { tt_Init_dtor_static(self); }
static WINAPI void *tt_Init_assign(void *self, const void *) { return self; }
static WINAPI void *tt_Winit_ctor(void *self) { __atomic_add_fetch(&tt_Winit_cnt, 1, __ATOMIC_RELAXED); return self; }
static WINAPI void tt_Winit_dtor(void *) { __atomic_sub_fetch(&tt_Winit_cnt, 1, __ATOMIC_RELAXED); }
static WINAPI void *tt_UShinit_ctor(void *self) { __atomic_add_fetch(&tt_UShinit_cnt, 1, __ATOMIC_RELAXED); return self; }
static WINAPI void tt_UShinit_dtor(void *) { __atomic_sub_fetch(&tt_UShinit_cnt, 1, __ATOMIC_RELAXED); }


/* ================================================================== basic_streambuf */
namespace {
template <class C> using sb_t = streambuf_obj<C>;
template <class C> C *sb_eback(const sb_t<C> *s) { return *s->igfirst; }
template <class C> C *sb_gptr(const sb_t<C> *s) { return *s->ignext; }
template <class C> C *sb_egptr(const sb_t<C> *s) { return *s->ignext + *s->igcount; }
template <class C> C *sb_pbase(const sb_t<C> *s) { return *s->ipfirst; }
template <class C> C *sb_pptr(const sb_t<C> *s) { return *s->ipnext; }
template <class C> C *sb_epptr(const sb_t<C> *s) { return *s->ipnext + *s->ipcount; }
template <class C> int64_t sb_gnavail(const sb_t<C> *s) { return *s->ignext ? *s->igcount : 0; }
template <class C> int64_t sb_pnavail(const sb_t<C> *s) { return *s->ipnext ? *s->ipcount : 0; }
template <class C> void sb_setg(sb_t<C> *s, C *f, C *n, C *l) { *s->igfirst = f; *s->ignext = n; *s->igcount = (int)(l - n); }
template <class C> void sb_setp3(sb_t<C> *s, C *f, C *n, C *l) { *s->ipfirst = f; *s->ipnext = n; *s->ipcount = (int)(l - n); }
template <class C> C *sb_gninc(sb_t<C> *s) { --*s->igcount; return (*s->ignext)++; }
template <class C> C *sb_pninc(sb_t<C> *s) { --*s->ipcount; return (*s->ipnext)++; }
template <class C> void sb_init_ptrs(sb_t<C> *s)
{
    s->igfirst = &s->gfirst; s->ipfirst = &s->pfirst; s->ignext = &s->gnext; s->ipnext = &s->pnext;
    s->igcount = &s->gcount; s->ipcount = &s->pcount;
    sb_setp3<C>(s, nullptr, nullptr, nullptr);
    sb_setg<C>(s, nullptr, nullptr, nullptr);
}
template <class C> int64_t sb_sputn(sb_t<C> *s, const C *p, int64_t n) { return vcall<int64_t>(s, SB_XSPUTN, p, n); }
template <class C> int64_t sb_sgetn(sb_t<C> *s, C *p, int64_t n) { return vcall<int64_t>(s, SB_XSGETN, p, n); }
template <class C> int sb_pubsync(sb_t<C> *s) { return vcall<int>(s, SB_SYNC); }
template <class C> eof_t<C> sb_snextc(sb_t<C> *s)
{
    if (sb_gnavail(s) > 1) { --*s->igcount; return chars<C>::to_int(*++*s->ignext); }
    if (is_eof<C>(sb_sbumpc(s))) return eofv<C>();
    return sb_sgetc(s);
}
fpos badpos() { fpos p = {}; p.off = BADOFF; return p; }
}
template <class C> static WINAPI void *sb_vdtor(sb_t<C> *s, unsigned flags);
template <class C> static WINAPI void sb_Lock(sb_t<C> *) {}
template <class C> static WINAPI void sb_Unlock(sb_t<C> *) {}
template <class C> static WINAPI eof_t<C> sb_overflow(sb_t<C> *, eof_t<C>) { return eofv<C>(); }
template <class C> static WINAPI eof_t<C> sb_pbackfail(sb_t<C> *, eof_t<C>) { return eofv<C>(); }
template <class C> static WINAPI int64_t sb_showmanyc(sb_t<C> *) { return 0; }
template <class C> static WINAPI eof_t<C> sb_underflow(sb_t<C> *) { return eofv<C>(); }
template <class C> static WINAPI eof_t<C> sb_uflow(sb_t<C> *s)
{
    if (is_eof<C>(vcall<eof_t<C>>(s, SB_UNDERFLOW))) return eofv<C>();
    return chars<C>::to_int(*sb_gninc(s));
}
template <class C> static WINAPI int64_t sb_xsgetn(sb_t<C> *s, C *p, int64_t n)
{
    int64_t start = n;
    while (n > 0) {
        int64_t avail = sb_gnavail(s);
        if (avail > 0) {
            if (n < avail) avail = n;
            memcpy(p, sb_gptr(s), (size_t)avail * sizeof(C));
            p += avail; n -= avail;
            *s->igcount -= (int)avail; *s->ignext += avail;
        } else {
            eof_t<C> m = vcall<eof_t<C>>(s, SB_UFLOW);
            if (is_eof<C>(m)) break;
            *p++ = (C)m; n--;
        }
    }
    return start - n;
}
template <class C> static WINAPI int64_t sb_xsputn(sb_t<C> *s, const C *p, int64_t n)
{
    int64_t start = n;
    while (n > 0) {
        int64_t avail = sb_pnavail(s);
        if (avail > 0) {
            if (n < avail) avail = n;
            memcpy(sb_pptr(s), p, (size_t)avail * sizeof(C));
            p += avail; n -= avail;
            *s->ipcount -= (int)avail; *s->ipnext += avail;
        } else if (is_eof<C>(vcall<eof_t<C>>(s, SB_OVERFLOW, chars<C>::to_int(*p)))) break;
        else { p++; n--; }
    }
    return start - n;
}
template <class C> static WINAPI fpos *sb_seekoff(sb_t<C> *, fpos *ret, int64_t, int, int) { *ret = badpos(); return ret; }
template <class C> static WINAPI fpos *sb_seekpos(sb_t<C> *, fpos *ret, const fpos *, int) { *ret = badpos(); return ret; }
template <class C> static WINAPI sb_t<C> *sb_setbuf(sb_t<C> *s, C *, int64_t) { return s; }
template <class C> static WINAPI int sb_sync(sb_t<C> *) { return 0; }
template <class C> static WINAPI void sb_imbue(sb_t<C> *, const locale_obj *) {}
namespace msvcp { extern rtti_class rtti_ios_base; }
template <class C> struct sb_class {
    static inline const void *vtable[16] = { nullptr, (const void *)sb_vdtor<C>, (const void *)sb_Lock<C>, (const void *)sb_Unlock<C>,
        (const void *)sb_overflow<C>, (const void *)sb_pbackfail<C>, (const void *)sb_showmanyc<C>, (const void *)sb_underflow<C>, (const void *)sb_uflow<C>,
        (const void *)sb_xsgetn<C>, (const void *)sb_xsputn<C>, (const void *)sb_seekoff<C>, (const void *)sb_seekpos<C>, (const void *)sb_setbuf<C>,
        (const void *)sb_sync<C>, (const void *)sb_imbue<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$basic_streambuf@DU?$char_traits@D@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@" : ".?AV?$basic_streambuf@GU?$char_traits@G@std@@@std@@",
        nullptr, sizeof(sb_t<C>), nullptr, nullptr, vtable };
};
MSVCP_RTTI_T(sb_c, sb_class<char>::rtti) MSVCP_RTTI_T(sb_w, sb_class<char16_t>::rtti) MSVCP_RTTI_T(sb_s, sb_class<uint16_t>::rtti)
template <class C> static WINAPI void sb_dtor(sb_t<C> *s) { locale_free(s->ploc); s->ploc = nullptr; }
template <class C> static WINAPI void *sb_vdtor(sb_t<C> *s, unsigned flags) { sb_dtor(s); if (flags & 1) crt_free(s); return s; }
template <class C> static WINAPI sb_t<C> *sb_ctor(sb_t<C> *s)
{
    init();
    s->vptr = vptr_of(sb_class<C>::rtti);
    s->ploc = locale_new_global();
    sb_init_ptrs(s);
    return s;
}
template <class C> static WINAPI sb_t<C> *sb_ctor_uninit(sb_t<C> *s, int) { init(); s->vptr = vptr_of(sb_class<C>::rtti); return s; }
template <class C> static WINAPI sb_t<C> *sb_copy(sb_t<C> *s, const sb_t<C> *o)
{
    init();
    s->vptr = vptr_of(sb_class<C>::rtti);
    s->ploc = locale_new_copy(o->ploc);
    sb_init_ptrs(s);
    sb_setp3<C>(s, sb_pbase(o), sb_pptr(o), sb_epptr(o));
    sb_setg<C>(s, sb_eback(o), sb_gptr(o), sb_egptr(o));
    return s;
}
template <class C> static WINAPI sb_t<C> *sb_assign(sb_t<C> *s, const sb_t<C> *o)
{
    if (s != o) {
        sb_setp3<C>(s, sb_pbase(o), sb_pptr(o), sb_epptr(o));
        sb_setg<C>(s, sb_eback(o), sb_gptr(o), sb_egptr(o));
        locale_assign(s->ploc, o->ploc);
    }
    return s;
}
template <class C> static WINAPI void sb_swap(sb_t<C> *s, sb_t<C> *o)
{
    if (s == o) return;
    C *pf = sb_pbase(s), *pn = sb_pptr(s), *pe = sb_epptr(s), *gf = sb_eback(s), *gn = sb_gptr(s), *ge = sb_egptr(s);
    sb_setp3<C>(s, sb_pbase(o), sb_pptr(o), sb_epptr(o)); sb_setp3<C>(o, pf, pn, pe);
    sb_setg<C>(s, sb_eback(o), sb_gptr(o), sb_egptr(o)); sb_setg<C>(o, gf, gn, ge);
    locale_obj *l = s->ploc; s->ploc = o->ploc; o->ploc = l;
}
template <class C> static WINAPI void sb_Init(sb_t<C> *s) { sb_init_ptrs(s); }
template <class C> static WINAPI void sb_Init_ext(sb_t<C> *s, C **gf, C **gn, int *gc, C **pf, C **pn, int *pc)
{ s->igfirst = gf; s->ignext = gn; s->igcount = gc; s->ipfirst = pf; s->ipnext = pn; s->ipcount = pc; }
template <class C> static WINAPI int64_t sb_Gnavail(const sb_t<C> *s) { return sb_gnavail(s); }
template <class C> static WINAPI int64_t sb_Pnavail(const sb_t<C> *s) { return sb_pnavail(s); }
template <class C> static WINAPI C *sb_Gndec(sb_t<C> *s) { ++*s->igcount; return --*s->ignext; }
template <class C> static WINAPI C *sb_Gninc(sb_t<C> *s) { return sb_gninc(s); }
template <class C> static WINAPI C *sb_Gnpreinc(sb_t<C> *s) { --*s->igcount; return ++*s->ignext; }
template <class C> static WINAPI C *sb_Pninc(sb_t<C> *s) { return sb_pninc(s); }
template <class C> static WINAPI C *sb_eback_(const sb_t<C> *s) { return sb_eback(s); }
template <class C> static WINAPI C *sb_gptr_(const sb_t<C> *s) { return sb_gptr(s); }
template <class C> static WINAPI C *sb_egptr_(const sb_t<C> *s) { return sb_egptr(s); }
template <class C> static WINAPI C *sb_pbase_(const sb_t<C> *s) { return sb_pbase(s); }
template <class C> static WINAPI C *sb_pptr_(const sb_t<C> *s) { return sb_pptr(s); }
template <class C> static WINAPI C *sb_epptr_(const sb_t<C> *s) { return sb_epptr(s); }
template <class C> static WINAPI void sb_gbump(sb_t<C> *s, int n) { *s->igcount -= n; *s->ignext += n; }
template <class C> static WINAPI void sb_pbump(sb_t<C> *s, int n) { *s->ipcount -= n; *s->ipnext += n; }
template <class C> static WINAPI void sb_setg_(sb_t<C> *s, C *f, C *n, C *l) { sb_setg<C>(s, f, n, l); }
template <class C> static WINAPI void sb_setp_(sb_t<C> *s, C *f, C *l) { sb_setp3<C>(s, f, f, l); }
template <class C> static WINAPI void sb_setp3_(sb_t<C> *s, C *f, C *n, C *l) { sb_setp3<C>(s, f, n, l); }
template <class C> static WINAPI locale_obj *sb_getloc(const sb_t<C> *s, locale_obj *ret) { locale_copy(ret, s->ploc); return ret; }
template <class C> static WINAPI locale_obj *sb_pubimbue(sb_t<C> *s, locale_obj *ret, const locale_obj *loc)
{
    locale_copy(ret, s->ploc);
    vcall<void>(s, SB_IMBUE, loc);
    locale_assign(s->ploc, loc);
    return ret;
}
template <class C> static WINAPI int64_t sb_in_avail(sb_t<C> *s) { int64_t n = sb_gnavail(s); return n ? n : vcall<int64_t>(s, SB_SHOWMANYC); }
template <class C> static WINAPI fpos *sb_pubseekoff(sb_t<C> *s, fpos *ret, int64_t off, int way, int which) { return vcall<fpos *>(s, SB_SEEKOFF, ret, off, way, which); }
template <class C> static WINAPI fpos *sb_pubseekoff_old(sb_t<C> *s, fpos *ret, int64_t off, unsigned way, unsigned which) { return sb_pubseekoff(s, ret, off, (int)way, (int)which); }
template <class C> static WINAPI fpos *sb_pubseekpos(sb_t<C> *s, fpos *ret, const fpos *pos, int which) { fpos p = *pos; return vcall<fpos *>(s, SB_SEEKPOS, ret, &p, which); }
template <class C> static WINAPI fpos *sb_pubseekpos_old(sb_t<C> *s, fpos *ret, const fpos *pos, unsigned which) { return sb_pubseekpos(s, ret, pos, (int)which); }
template <class C> static WINAPI sb_t<C> *sb_pubsetbuf(sb_t<C> *s, C *p, int64_t n) { return vcall<sb_t<C> *>(s, SB_SETBUF, p, n); }
template <class C> static WINAPI int sb_pubsync_(sb_t<C> *s) { return sb_pubsync(s); }
template <class C> static WINAPI eof_t<C> sb_sbumpc_(sb_t<C> *s) { return sb_sbumpc(s); }
template <class C> static WINAPI eof_t<C> sb_sgetc_(sb_t<C> *s) { return sb_sgetc(s); }
template <class C> static WINAPI int64_t sb_sgetn_(sb_t<C> *s, C *p, int64_t n) { return sb_sgetn(s, p, n); }
template <class C> static WINAPI eof_t<C> sb_snextc_(sb_t<C> *s) { return sb_snextc(s); }
template <class C> static WINAPI eof_t<C> sb_sputbackc(sb_t<C> *s, C c)
{
    if (sb_gptr(s) && sb_eback(s) < sb_gptr(s) && sb_gptr(s)[-1] == c) return chars<C>::to_int(*sb_Gndec(s));
    return vcall<eof_t<C>>(s, SB_PBACKFAIL, chars<C>::to_int(c));
}
template <class C> static WINAPI eof_t<C> sb_sputc_(sb_t<C> *s, C c) { return sb_sputc(s, c); }
template <class C> static WINAPI int64_t sb_sputn_(sb_t<C> *s, const C *p, int64_t n) { return sb_sputn(s, p, n); }
template <class C> static WINAPI void sb_stossc(sb_t<C> *s) { if (sb_gnavail(s)) sb_gninc(s); else vcall<eof_t<C>>(s, SB_UFLOW); }
template <class C> static WINAPI eof_t<C> sb_sungetc(sb_t<C> *s)
{
    if (sb_gptr(s) && sb_eback(s) < sb_gptr(s)) return chars<C>::to_int(*sb_Gndec(s));
    return vcall<eof_t<C>>(s, SB_PBACKFAIL, eofv<C>());
}

/* ================================================================== basic_ios */
namespace {
template <class C> struct bios : ios_base_obj { sb_t<C> *strbuf; void *tie; C fill; };
static_assert(sizeof(bios<char>) == 96 && sizeof(bios<char16_t>) == 96, "basic_ios layout");
}
template <class C> static WINAPI void *bios_vdtor(bios<C> *b, unsigned flags);
template <class C> struct bios_class {
    static inline const void *vtable[2] = { nullptr, (const void *)bios_vdtor<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$basic_ios@DU?$char_traits@D@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$basic_ios@_WU?$char_traits@_W@std@@@std@@" : ".?AV?$basic_ios@GU?$char_traits@G@std@@@std@@",
        &rtti_ios_base, sizeof(bios<C>), nullptr, nullptr, vtable };
};
MSVCP_RTTI_T(bios_c, bios_class<char>::rtti) MSVCP_RTTI_T(bios_w, bios_class<char16_t>::rtti) MSVCP_RTTI_T(bios_s, bios_class<uint16_t>::rtti)
template <class C> static WINAPI void bios_clear_reraise(bios<C> *b, int state, bool reraise) { tt_ios_base_clear_reraise(b, b->strbuf ? state : state | S_BAD, reraise); }
template <class C> static WINAPI void bios_clear_old(bios<C> *b, unsigned state) { bios_clear_reraise(b, (int)state, false); }
template <class C> static WINAPI void bios_setstate_reraise(bios<C> *b, int state, bool reraise) { bios_clear_reraise(b, b->state | state, reraise); }
template <class C> static WINAPI void bios_setstate_old(bios<C> *b, unsigned state) { bios_setstate_reraise(b, (int)state, false); }
template <class C> inline void setstate(bios<C> *b, int state) { if (state) bios_setstate_reraise(b, state, false); }
template <class C> static WINAPI C bios_widen(const bios<C> *b, char c) { return ctype_widen<C>(use_ctype<C>(b->ploc), c); }
template <class C> static WINAPI char bios_narrow(const bios<C> *b, C c, char d) { return ctype_narrow<C>(use_ctype<C>(b->ploc), c, d); }
template <class C> static WINAPI void bios_init(bios<C> *b, sb_t<C> *sb, bool isstd)
{
    tt_ios_base_Init(b);
    b->strbuf = sb;
    b->tie = nullptr;
    b->fill = bios_widen(b, ' ');
    if (!sb) setstate(b, S_BAD);
    if (isstd) tt_ios_base_Addstd(b);
}
template <class C> static WINAPI bios<C> *bios_ctor_default(bios<C> *b) { tt_ios_base_ctor(b); b->vptr = vptr_of(bios_class<C>::rtti); return b; }
template <class C> static WINAPI bios<C> *bios_ctor(bios<C> *b, sb_t<C> *sb) { bios_ctor_default(b); bios_init(b, sb, false); return b; }
template <class C> static WINAPI void bios_dtor(bios<C> *b) { tt_ios_base_dtor(b); }
template <class C> static WINAPI void *bios_vdtor(bios<C> *b, unsigned flags) { bios_dtor(b); if (flags & 1) crt_free(b); return b; }
template <class C> static WINAPI bios<C> *bios_copyfmt(bios<C> *b, const bios<C> *o)
{
    b->tie = o->tie;
    b->fill = o->fill;
    tt_ios_base_copyfmt(b, o);
    return b;
}
template <class C> static WINAPI C bios_fill_get(const bios<C> *b) { return b->fill; }
template <class C> static WINAPI C bios_fill(bios<C> *b, C c) { C o = b->fill; b->fill = c; return o; }
template <class C> static WINAPI locale_obj *bios_imbue(bios<C> *b, locale_obj *ret, const locale_obj *loc)
{
    tt_ios_base_imbue(b, ret, loc);
    if (b->strbuf) { locale_obj old; sb_pubimbue(b->strbuf, &old, loc); locale_destroy(&old); }
    return ret;
}
template <class C> static WINAPI void bios_swap(bios<C> *b, bios<C> *o)
{
    tt_ios_base_swap(b, o);
    C f = b->fill; b->fill = o->fill; o->fill = f;
    void *t = b->tie; b->tie = o->tie; o->tie = t;
}
template <class C> static WINAPI void bios_move(bios<C> *b, bios<C> *o)
{
    if (b == o) return;
    b->strbuf = nullptr; b->tie = nullptr;
    bios_swap(b, o);
}
template <class C> static WINAPI sb_t<C> *bios_rdbuf_get(const bios<C> *b) { return b->strbuf; }
template <class C> static WINAPI sb_t<C> *bios_rdbuf(bios<C> *b, sb_t<C> *sb) { sb_t<C> *o = b->strbuf; b->strbuf = sb; bios_clear_reraise(b, S_GOOD, false); return o; }
template <class C> static WINAPI void bios_set_rdbuf(bios<C> *b, sb_t<C> *sb) { b->strbuf = sb; }
template <class C> static WINAPI void *bios_tie_get(const bios<C> *b) { return b->tie; }
template <class C> static WINAPI void *bios_tie(bios<C> *b, void *os) { void *o = b->tie; b->tie = os; return o; }

/* ================================================================== basic_ostream */
namespace {
template <class C> bios<C> *vbase(const void *obj) { const int *vbt = *(const int *const *)obj; return (bios<C> *)((char *)obj + vbt[1]); }
template <class C> struct ostream_obj { const int *vbtable; int pad, vtordisp; bios<C> ios; };
template <class C> struct istream_obj { const int *vbtable; int64_t count; int pad, vtordisp; bios<C> ios; };
template <class C> struct iostream_obj { const int *vbtable_i; int64_t count; const int *vbtable_o; int pad, vtordisp; bios<C> ios; };
static_assert(sizeof(ostream_obj<char>) == 16 + 96 && sizeof(istream_obj<char>) == 24 + 96 && sizeof(iostream_obj<char>) == 32 + 96, "stream layouts");
const int ostream_vbtable[2] = { 0, 16 }, istream_vbtable[2] = { 0, 24 }, iostream_vbtable_i[2] = { 0, 32 }, iostream_vbtable_o[2] = { 0, 16 };
}
template <class C> static WINAPI void *ostream_vdtor(bios<C> *b, unsigned flags);
template <class C> static WINAPI void *istream_vdtor(bios<C> *b, unsigned flags);
template <class C> static WINAPI void *iostream_vdtor(bios<C> *b, unsigned flags);
template <class C> struct stream_classes {
    static inline const void *os_vtable[2] = { nullptr, (const void *)ostream_vdtor<C> };
    static inline const void *is_vtable[2] = { nullptr, (const void *)istream_vdtor<C> };
    static inline const void *ios_vtable[2] = { nullptr, (const void *)iostream_vdtor<C> };
    static inline rtti_class os_rtti = { kind_of<C>() == 0 ? ".?AV?$basic_ostream@DU?$char_traits@D@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$basic_ostream@_WU?$char_traits@_W@std@@@std@@" : ".?AV?$basic_ostream@GU?$char_traits@G@std@@@std@@",
        &bios_class<C>::rtti, sizeof(ostream_obj<C>), nullptr, nullptr, os_vtable };
    static inline rtti_class is_rtti = { kind_of<C>() == 0 ? ".?AV?$basic_istream@DU?$char_traits@D@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$basic_istream@_WU?$char_traits@_W@std@@@std@@" : ".?AV?$basic_istream@GU?$char_traits@G@std@@@std@@",
        &bios_class<C>::rtti, sizeof(istream_obj<C>), nullptr, nullptr, is_vtable };
    static inline rtti_class ios_rtti = { kind_of<C>() == 0 ? ".?AV?$basic_iostream@DU?$char_traits@D@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$basic_iostream@_WU?$char_traits@_W@std@@@std@@" : ".?AV?$basic_iostream@GU?$char_traits@G@std@@@std@@",
        &is_rtti, sizeof(iostream_obj<C>), nullptr, nullptr, ios_vtable };
};
MSVCP_RTTI_T(os_c, stream_classes<char>::os_rtti) MSVCP_RTTI_T(os_w, stream_classes<char16_t>::os_rtti) MSVCP_RTTI_T(os_s, stream_classes<uint16_t>::os_rtti)
MSVCP_RTTI_T(is_c, stream_classes<char>::is_rtti) MSVCP_RTTI_T(is_w, stream_classes<char16_t>::is_rtti) MSVCP_RTTI_T(is_s, stream_classes<uint16_t>::is_rtti)
MSVCP_RTTI_T(io_c, stream_classes<char>::ios_rtti) MSVCP_RTTI_T(io_w, stream_classes<char16_t>::ios_rtti) MSVCP_RTTI_T(io_s, stream_classes<uint16_t>::ios_rtti)

template <class C> static WINAPI void *os_flush(void *os);
/* sentry: locks the buffer, flushes the tied stream, and is "ok" for a good stream */
template <class C> static bool os_sentry(void *os, bios<C> *b)
{
    if (b->strbuf) vcall<void>(b->strbuf, SB_LOCK);
    if (!b->state && b->tie && b->tie != os) os_flush<C>(b->tie);
    return !b->state;
}
template <class C> static WINAPI void os_Osfx(void *os)
{
    bios<C> *b = vbase<C>(os);
    if (!b->state && (b->fmtfl & F_UNITBUF) && b->strbuf && sb_pubsync(b->strbuf) == -1) setstate(b, S_BAD);
}
template <class C> static void os_sentry_end(void *os, bios<C> *b)
{
    os_Osfx<C>(os);
    if (b->strbuf) vcall<void>(b->strbuf, SB_UNLOCK);
}
template <class C> static WINAPI void *os_flush(void *os)
{
    bios<C> *b = vbase<C>(os);
    if (b->strbuf) {
        bool ok = os_sentry(os, b);
        if (ok && sb_pubsync(b->strbuf) == -1) setstate(b, S_BAD);
        os_sentry_end(os, b);
    }
    return os;
}
template <class C> static WINAPI bool os_opfx(void *os)
{
    bios<C> *b = vbase<C>(os);
    if (!b->state && b->tie && b->tie != os) os_flush<C>(b->tie);
    return !b->state;
}
/* operator<< for numbers: num_put of the stream's locale */
template <class C, int SLOT, class T> static void *os_put_num(void *os, T v)
{
    bios<C> *b = vbase<C>(os);
    int state = 0;
    if (os_sentry(os, b)) {
        const facet *np = use_num_put<C>(b->ploc);
        ostreambuf_iter<C> it = { false, b->strbuf }, ret;
        vcall<ostreambuf_iter<C> *>(np, SLOT, &ret, &it, (ios_base_obj *)b, b->fill, v);
        if (ret.failed) state |= S_BAD;
    }
    setstate(b, state);
    os_sentry_end(os, b);
    return os;
}
template <class C> static WINAPI void *os_shl_short(void *os, short v)
{
    int bf = vbase<C>(os)->fmtfl & F_BASEFIELD;
    if (bf == F_OCT || bf == F_HEX) return os_put_num<C, NP_ULONG, uint32_t>(os, (uint16_t)v);
    return os_put_num<C, NP_LONG, int32_t>(os, v);
}
template <class C> static WINAPI void *os_shl_ushort(void *os, uint16_t v) { return os_put_num<C, NP_ULONG, uint32_t>(os, v); }
template <class C> static WINAPI void *os_shl_int(void *os, int v)
{
    int bf = vbase<C>(os)->fmtfl & F_BASEFIELD;
    if (bf == F_OCT || bf == F_HEX) return os_put_num<C, NP_ULONG, uint32_t>(os, (uint32_t)v);
    return os_put_num<C, NP_LONG, int32_t>(os, v);
}
template <class C> static WINAPI void *os_shl_uint(void *os, uint32_t v) { return os_put_num<C, NP_ULONG, uint32_t>(os, v); }
template <class C> static WINAPI void *os_shl_long(void *os, int32_t v) { return os_put_num<C, NP_LONG, int32_t>(os, v); }
template <class C> static WINAPI void *os_shl_ulong(void *os, uint32_t v) { return os_put_num<C, NP_ULONG, uint32_t>(os, v); }
template <class C> static WINAPI void *os_shl_int64(void *os, int64_t v) { return os_put_num<C, NP_INT64, int64_t>(os, v); }
template <class C> static WINAPI void *os_shl_uint64(void *os, uint64_t v) { return os_put_num<C, NP_UINT64, uint64_t>(os, v); }
template <class C> static WINAPI void *os_shl_float(void *os, float v) { return os_put_num<C, NP_DOUBLE, double>(os, v); }
template <class C> static WINAPI void *os_shl_double(void *os, double v) { return os_put_num<C, NP_DOUBLE, double>(os, v); }
template <class C> static WINAPI void *os_shl_ldouble(void *os, double v) { return os_put_num<C, NP_LDOUBLE, double>(os, v); }
template <class C> static WINAPI void *os_shl_bool(void *os, bool v) { return os_put_num<C, NP_BOOL, bool>(os, v); }
template <class C> static WINAPI void *os_shl_ptr(void *os, const void *v) { return os_put_num<C, NP_PTR, const void *>(os, v); }
template <class C> static WINAPI void *os_shl_func_os(void *os, void *(CDECL *fn)(void *)) { return fn(os); }
template <class C> static WINAPI void *os_shl_func_ios(void *os, void *(CDECL *fn)(void *)) { fn(vbase<C>(os)); return os; }
template <class C> static WINAPI void *os_shl_streambuf(void *os, sb_t<C> *in)
{
    bios<C> *b = vbase<C>(os);
    int state = 0;
    bool copied = false;
    if (os_sentry(os, b) && in) {
        for (eof_t<C> m = eofv<C>();; copied = true) {
            m = is_eof<C>(m) ? sb_sgetc(in) : sb_snextc(in);
            if (is_eof<C>(m)) break;
            if (is_eof<C>(sb_sputc(b->strbuf, (C)m))) { state |= S_BAD; break; }
        }
    }
    b->wide = 0;
    setstate(b, !in ? S_BAD : !copied ? state | S_FAIL : state);
    os_sentry_end(os, b);
    return os;
}
template <class C> static WINAPI void *os_put(void *os, C c)
{
    bios<C> *b = vbase<C>(os);
    int state = 0;
    if (!os_sentry(os, b)) state |= S_BAD;
    else if (is_eof<C>(sb_sputc(b->strbuf, c))) state |= S_BAD;
    setstate(b, state);
    os_sentry_end(os, b);
    return os;
}
template <class C> static WINAPI void *os_write(void *os, const C *s, int64_t n)
{
    bios<C> *b = vbase<C>(os);
    int state = 0;
    if (!os_sentry(os, b)) state |= S_BAD;
    else if (n > 0 && sb_sputn(b->strbuf, s, n) != n) state |= S_BAD;
    setstate(b, state);
    os_sentry_end(os, b);
    return os;
}
template <class C> static WINAPI void *os_seekp_pos(void *os, const fpos *pos)
{
    bios<C> *b = vbase<C>(os);
    if (!tt_ios_base_fail(b)) {
        fpos r, p = *pos;
        vcall<fpos *>(b->strbuf, SB_SEEKPOS, &r, &p, 2 /* out */);
        if (r.off == BADOFF) setstate(b, S_FAIL);
    }
    return os;
}
template <class C> static WINAPI void *os_seekp_off(void *os, int64_t off, int way)
{
    bios<C> *b = vbase<C>(os);
    if (!tt_ios_base_fail(b)) {
        fpos r;
        vcall<fpos *>(b->strbuf, SB_SEEKOFF, &r, off, way, 2);
        if (r.off == BADOFF) setstate(b, S_FAIL);
    }
    return os;
}
template <class C> static WINAPI fpos *os_tellp(void *os, fpos *ret)
{
    bios<C> *b = vbase<C>(os);
    if (tt_ios_base_fail(b)) { *ret = badpos(); return ret; }
    return vcall<fpos *>(b->strbuf, SB_SEEKOFF, ret, (int64_t)0, 1 /* cur */, 2);
}
/* constructors: 'virt' is MSVC's hidden flag, set when this class constructs the virtual base */
template <class C> static WINAPI ostream_obj<C> *os_ctor(ostream_obj<C> *os, sb_t<C> *sb, bool isstd, int virt)
{
    if (virt) { os->vbtable = ostream_vbtable; os->vtordisp = 0; bios_ctor_default(vbase<C>(os)); }
    bios<C> *b = vbase<C>(os);
    b->vptr = vptr_of(stream_classes<C>::os_rtti);
    bios_init(b, sb, isstd);
    return os;
}
template <class C> static WINAPI ostream_obj<C> *os_ctor_uninit(ostream_obj<C> *os, int, bool addstd, int virt)
{
    if (virt) { os->vbtable = ostream_vbtable; os->vtordisp = 0; bios_ctor_default(vbase<C>(os)); }
    bios<C> *b = vbase<C>(os);
    b->vptr = vptr_of(stream_classes<C>::os_rtti);
    if (addstd) tt_ios_base_Addstd(b);
    return os;
}
template <class C> static WINAPI ostream_obj<C> *os_ctor_move(ostream_obj<C> *os, void *other, int virt)
{
    os_ctor(os, (sb_t<C> *)nullptr, false, virt);
    bios_move(vbase<C>(os), vbase<C>(other));
    return os;
}
template <class C> static WINAPI void os_dtor(bios<C> *) {}
template <class C> static WINAPI void os_vbase_dtor(void *os) { bios<C> *b = vbase<C>(os); os_dtor(b); bios_dtor(b); }
template <class C> static WINAPI void *ostream_vdtor(bios<C> *b, unsigned flags)
{
    void *os = (char *)b - 16;
    os_vbase_dtor<C>(os);
    if (flags & 1) crt_free(os);
    return os;
}
template <class C> static WINAPI void os_swap(void *a, void *b) { if (a != b) bios_swap(vbase<C>(a), vbase<C>(b)); }
template <class C> static WINAPI void *os_assign_move(void *a, void *b) { os_swap<C>(a, b); return a; }

/* ================================================================== basic_istream */
template <class C> static WINAPI bool is_Ipfx(istream_obj<C> *is, bool noskip)
{
    bios<C> *b = vbase<C>(is);
    if (!b->state) {
        if (b->tie) os_flush<C>(b->tie);
        if (!noskip && (b->fmtfl & F_SKIPWS)) {
            const facet *ct = use_ctype<C>(b->ploc);
            int state = 0;
            for (eof_t<C> c = sb_sgetc(b->strbuf);; c = sb_snextc(b->strbuf)) {
                if (is_eof<C>(c)) { state |= S_EOF; break; }
                if (!ctype_is<C>(ct, 0x48 /* space */, (C)c)) break;
            }
            setstate(b, state);
        }
        if (!b->state) return true;
    }
    setstate(b, S_FAIL);
    return false;
}
template <class C> static bool is_sentry(istream_obj<C> *is, bios<C> *b, bool noskip)
{
    if (b->strbuf) vcall<void>(b->strbuf, SB_LOCK);
    return is_Ipfx(is, noskip);
}
template <class C> static void is_sentry_end(bios<C> *b) { if (b->strbuf) vcall<void>(b->strbuf, SB_UNLOCK); }
template <class C, int SLOT, class T> static void *is_get_num(istream_obj<C> *is, T *v)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    if (is_sentry(is, b, false)) {
        const facet *ng = use_num_get<C>(b->ploc);
        istreambuf_iter<C> first = { b->strbuf, false, 0 }, last = { nullptr, false, 0 }, ret;
        vcall<istreambuf_iter<C> *>(ng, SLOT, &ret, &first, &last, (ios_base_obj *)b, &state, v);
    }
    setstate(b, state);
    is_sentry_end(b);
    return is;
}
/* short and int come through long, with the range check of the STL */
template <class C, class T> static void *is_get_narrow(istream_obj<C> *is, T *v, long lo, long hi)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    if (is_sentry(is, b, false)) {
        const facet *ng = use_num_get<C>(b->ploc);
        istreambuf_iter<C> first = { b->strbuf, false, 0 }, last = { nullptr, false, 0 }, ret;
        int32_t l = 0;
        vcall<istreambuf_iter<C> *>(ng, NG_LONG, &ret, &first, &last, (ios_base_obj *)b, &state, &l);
        if (state & S_FAIL) *v = (T)l;
        else if (l < lo) { state |= S_FAIL; *v = (T)lo; }
        else if (l > hi) { state |= S_FAIL; *v = (T)hi; }
        else *v = (T)l;
    }
    setstate(b, state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI void *is_shr_short(istream_obj<C> *is, short *v) { return is_get_narrow<C, short>(is, v, SHRT_MIN, SHRT_MAX); }
template <class C> static WINAPI void *is_shr_int(istream_obj<C> *is, int *v) { return is_get_narrow<C, int>(is, v, INT_MIN, INT_MAX); }
template <class C> static WINAPI void *is_shr_ushort(istream_obj<C> *is, uint16_t *v) { return is_get_num<C, NG_USHORT, uint16_t>(is, v); }
template <class C> static WINAPI void *is_shr_uint(istream_obj<C> *is, uint32_t *v) { return is_get_num<C, NG_UINT, uint32_t>(is, v); }
template <class C> static WINAPI void *is_shr_long(istream_obj<C> *is, int32_t *v) { return is_get_num<C, NG_LONG, int32_t>(is, v); }
template <class C> static WINAPI void *is_shr_ulong(istream_obj<C> *is, uint32_t *v) { return is_get_num<C, NG_ULONG, uint32_t>(is, v); }
template <class C> static WINAPI void *is_shr_int64(istream_obj<C> *is, int64_t *v) { return is_get_num<C, NG_INT64, int64_t>(is, v); }
template <class C> static WINAPI void *is_shr_uint64(istream_obj<C> *is, uint64_t *v) { return is_get_num<C, NG_UINT64, uint64_t>(is, v); }
template <class C> static WINAPI void *is_shr_float(istream_obj<C> *is, float *v) { return is_get_num<C, NG_FLOAT, float>(is, v); }
template <class C> static WINAPI void *is_shr_double(istream_obj<C> *is, double *v) { return is_get_num<C, NG_DOUBLE, double>(is, v); }
template <class C> static WINAPI void *is_shr_ldouble(istream_obj<C> *is, double *v) { return is_get_num<C, NG_LDOUBLE, double>(is, v); }
template <class C> static WINAPI void *is_shr_ptr(istream_obj<C> *is, void **v) { return is_get_num<C, NG_VOID, void *>(is, v); }
template <class C> static WINAPI void *is_shr_bool(istream_obj<C> *is, bool *v) { return is_get_num<C, NG_BOOL, bool>(is, v); }
template <class C> static WINAPI void *is_shr_func_is(istream_obj<C> *is, void *(CDECL *fn)(void *)) { return fn(is); }
template <class C> static WINAPI void *is_shr_func_ios(istream_obj<C> *is, void *(CDECL *fn)(void *)) { fn(vbase<C>(is)); return is; }
template <class C> static WINAPI void *is_shr_streambuf(istream_obj<C> *is, sb_t<C> *out)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    bool copied = false;
    if (is_sentry(is, b, false) && out) {
        for (eof_t<C> c = sb_sgetc(b->strbuf);; c = sb_snextc(b->strbuf)) {
            if (is_eof<C>(c)) { state |= S_EOF; break; }
            if (is_eof<C>(sb_sputc(out, (C)c))) break;
            copied = true;
        }
    }
    setstate(b, !copied ? state | S_FAIL : state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI int64_t is_gcount(const istream_obj<C> *is) { return is->count; }
template <class C> static WINAPI eof_t<C> is_get(istream_obj<C> *is)
{
    bios<C> *b = vbase<C>(is);
    eof_t<C> m;
    int state = 0;
    is->count = 0;
    if (!is_sentry(is, b, true)) m = eofv<C>();
    else {
        m = sb_sgetc(b->strbuf);
        if (is_eof<C>(m)) state |= S_EOF | S_FAIL;
        else { sb_sbumpc(b->strbuf); is->count++; }
    }
    setstate(b, state);
    is_sentry_end(b);
    return m;
}
template <class C> static WINAPI void *is_get_ch(istream_obj<C> *is, C *c)
{
    eof_t<C> m = is_get(is);
    if (!is_eof<C>(m)) *c = (C)m;
    return is;
}
template <class C> static WINAPI void *is_get_str_delim(istream_obj<C> *is, C *s, int64_t n, C delim)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    is->count = 0;
    if (is_sentry(is, b, true) && n > 0) {
        eof_t<C> m = sb_sgetc(b->strbuf);
        for (; --n > 0; m = sb_snextc(b->strbuf)) {
            if (is_eof<C>(m)) { state |= S_EOF; break; }
            if ((C)m == delim) break;
            *s++ = (C)m; is->count++;
        }
    }
    if (n >= 0 && s) *s = 0;
    setstate(b, is->count == 0 ? state | S_FAIL : state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI void *is_get_str(istream_obj<C> *is, C *s, int64_t n) { return is_get_str_delim(is, s, n, bios_widen(vbase<C>(is), '\n')); }
template <class C> static WINAPI void *is_get_sb_delim(istream_obj<C> *is, sb_t<C> *out, C delim)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    is->count = 0;
    if (is_sentry(is, b, true)) {
        for (eof_t<C> m = sb_sgetc(b->strbuf);; m = sb_snextc(b->strbuf)) {
            if (is_eof<C>(m)) { state |= S_EOF; break; }
            if ((C)m == delim || is_eof<C>(sb_sputc(out, (C)m))) break;
            is->count++;
        }
    }
    setstate(b, is->count == 0 ? state | S_FAIL : state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI void *is_get_sb(istream_obj<C> *is, sb_t<C> *out) { return is_get_sb_delim(is, out, bios_widen(vbase<C>(is), '\n')); }
template <class C> static WINAPI void *is_getline_delim(istream_obj<C> *is, C *s, int64_t n, C delim)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    is->count = 0;
    bool room = n > 0;
    if (is_sentry(is, b, true) && n > 0) {
        for (eof_t<C> m = sb_sgetc(b->strbuf);; m = sb_snextc(b->strbuf)) {
            if (is_eof<C>(m)) { state |= S_EOF; break; }
            if ((C)m == delim) { is->count++; sb_sbumpc(b->strbuf); break; }
            if (--n <= 0) { state |= S_FAIL; break; }
            *s++ = (C)m; is->count++;
        }
    }
    if (room) *s = 0;
    setstate(b, is->count == 0 ? state | S_FAIL : state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI void *is_getline(istream_obj<C> *is, C *s, int64_t n) { return is_getline_delim(is, s, n, bios_widen(vbase<C>(is), '\n')); }
template <class C> static WINAPI void *is_ignore(istream_obj<C> *is, int64_t n, eof_t<C> delim)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    is->count = 0;
    if (is_sentry(is, b, true) && n > 0) {
        for (;;) {
            eof_t<C> m;
            if (n != INT64_MAX && --n < 0) break;
            if (is_eof<C>(m = sb_sbumpc(b->strbuf))) { state |= S_EOF; break; }
            is->count++;
            if (m == delim) break;
        }
    }
    setstate(b, state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI eof_t<C> is_peek(istream_obj<C> *is)
{
    bios<C> *b = vbase<C>(is);
    eof_t<C> m;
    int state = 0;
    is->count = 0;
    if (!is_sentry(is, b, true)) m = eofv<C>();
    else if (is_eof<C>(m = sb_sgetc(b->strbuf))) state |= S_EOF;
    setstate(b, state);
    is_sentry_end(b);
    return m;
}
template <class C> static WINAPI void *is_read(istream_obj<C> *is, C *s, int64_t n)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    is->count = 0;
    if (is_sentry(is, b, true) && n > 0) {
        int64_t got = sb_sgetn(b->strbuf, s, n);
        is->count += got;
        if (got != n) state |= S_EOF | S_FAIL;
    }
    setstate(b, state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI int64_t is_readsome(istream_obj<C> *is, C *s, int64_t n)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    int64_t avail;
    is->count = 0;
    bool ok = is_sentry(is, b, true);
    is_sentry_end(b);
    if (!ok) state |= S_FAIL;
    else if ((avail = sb_in_avail(b->strbuf)) < 0) state |= S_EOF;
    else if (n > 0 && avail > 0) is_read(is, s, avail < n ? avail : n);
    setstate(b, state);
    return is->count;
}
template <class C> static WINAPI void *is_putback(istream_obj<C> *is, C c)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    is->count = 0;
    bios_clear_reraise(b, b->state & ~S_EOF, false);
    if (is_sentry(is, b, true) && is_eof<C>(sb_sputbackc(b->strbuf, c))) state |= S_BAD;
    setstate(b, state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI void *is_unget(istream_obj<C> *is)
{
    bios<C> *b = vbase<C>(is);
    int state = 0;
    is->count = 0;
    bios_clear_reraise(b, b->state & ~S_EOF, false);
    if (is_sentry(is, b, true) && is_eof<C>(sb_sungetc(b->strbuf))) state |= S_BAD;
    setstate(b, state);
    is_sentry_end(b);
    return is;
}
template <class C> static WINAPI int is_sync(istream_obj<C> *is)
{
    bios<C> *b = vbase<C>(is);
    if (!b->strbuf) return -1;
    int r = -1;
    if (is_sentry(is, b, true)) {
        if (sb_pubsync(b->strbuf) == -1) setstate(b, S_BAD);
        else r = 0;
    }
    is_sentry_end(b);
    return r;
}
template <class C> static WINAPI void *is_seekg_pos(istream_obj<C> *is, const fpos *pos)
{
    bios<C> *b = vbase<C>(is);
    bios_clear_reraise(b, b->state & ~S_EOF, false);
    if (!tt_ios_base_fail(b)) {
        fpos r, p = *pos;
        vcall<fpos *>(b->strbuf, SB_SEEKPOS, &r, &p, 1 /* in */);
        if (r.off == BADOFF) setstate(b, S_FAIL);
    }
    return is;
}
template <class C> static WINAPI void *is_seekg_off(istream_obj<C> *is, int64_t off, int way)
{
    bios<C> *b = vbase<C>(is);
    bios_clear_reraise(b, b->state & ~S_EOF, false);
    if (!tt_ios_base_fail(b)) {
        fpos r;
        vcall<fpos *>(b->strbuf, SB_SEEKOFF, &r, off, way, 1);
        if (r.off == BADOFF) setstate(b, S_FAIL);
    }
    return is;
}
template <class C> static WINAPI fpos *is_tellg(istream_obj<C> *is, fpos *ret)
{
    bios<C> *b = vbase<C>(is);
    if (tt_ios_base_fail(b)) { *ret = badpos(); return ret; }
    return vcall<fpos *>(b->strbuf, SB_SEEKOFF, ret, (int64_t)0, 1, 1);
}
template <class C> static WINAPI bool is_ipfx(istream_obj<C> *is, bool noskip) { return is_Ipfx(is, noskip); }
template <class C> static WINAPI void is_isfx(istream_obj<C> *) {}
template <class C> static WINAPI istream_obj<C> *is_ctor_noinit(istream_obj<C> *is, sb_t<C> *sb, bool isstd, bool noinit, int virt)
{
    if (virt) { is->vbtable = istream_vbtable; is->vtordisp = 0; bios_ctor_default(vbase<C>(is)); }
    bios<C> *b = vbase<C>(is);
    b->vptr = vptr_of(stream_classes<C>::is_rtti);
    is->count = 0;
    if (!noinit) bios_init(b, sb, isstd);
    return is;
}
template <class C> static WINAPI istream_obj<C> *is_ctor(istream_obj<C> *is, sb_t<C> *sb, bool isstd, int virt) { return is_ctor_noinit(is, sb, isstd, false, virt); }
template <class C> static WINAPI istream_obj<C> *is_ctor_uninit(istream_obj<C> *is, int, int virt)
{
    if (virt) { is->vbtable = istream_vbtable; is->vtordisp = 0; bios_ctor_default(vbase<C>(is)); }
    bios<C> *b = vbase<C>(is);
    b->vptr = vptr_of(stream_classes<C>::is_rtti);
    tt_ios_base_Addstd(b);
    return is;
}
template <class C> static WINAPI istream_obj<C> *is_ctor_move(istream_obj<C> *is, istream_obj<C> *o, int virt)
{
    is_ctor(is, (sb_t<C> *)nullptr, false, virt);
    is->count = o->count;
    bios_move(vbase<C>(is), vbase<C>(o));
    o->count = 0;
    return is;
}
template <class C> static WINAPI void is_dtor(bios<C> *) {}
template <class C> static WINAPI void is_vbase_dtor(istream_obj<C> *is) { bios<C> *b = vbase<C>(is); is_dtor(b); bios_dtor(b); }
template <class C> static WINAPI void *istream_vdtor(bios<C> *b, unsigned flags)
{
    istream_obj<C> *is = (istream_obj<C> *)((char *)b - 24);
    is_vbase_dtor(is);
    if (flags & 1) crt_free(is);
    return is;
}
template <class C> static WINAPI void is_swap(istream_obj<C> *a, istream_obj<C> *b)
{
    if (a == b) return;
    bios_swap(vbase<C>(a), vbase<C>(b));
    int64_t t = a->count; a->count = b->count; b->count = t;
}
template <class C> static WINAPI istream_obj<C> *is_assign_move(istream_obj<C> *a, istream_obj<C> *b) { is_swap(a, b); return a; }

/* ================================================================== basic_iostream */
template <class C> static WINAPI iostream_obj<C> *ios_ctor(iostream_obj<C> *io, sb_t<C> *sb, int virt)
{
    if (virt) { io->vbtable_i = iostream_vbtable_i; io->vbtable_o = iostream_vbtable_o; io->vtordisp = 0; bios_ctor_default(vbase<C>(io)); }
    is_ctor((istream_obj<C> *)io, sb, false, 0);
    os_ctor_uninit((ostream_obj<C> *)&io->vbtable_o, 0, false, 0);
    vbase<C>(io)->vptr = vptr_of(stream_classes<C>::ios_rtti);
    return io;
}
template <class C> static WINAPI iostream_obj<C> *ios_ctor_move(iostream_obj<C> *io, iostream_obj<C> *o, int virt)
{
    ios_ctor(io, vbase<C>(o)->strbuf, virt);
    bios_move(vbase<C>(io), vbase<C>(o));
    return io;
}
template <class C> static WINAPI void ios_dtor(bios<C> *) {}
template <class C> static WINAPI void ios_vbase_dtor(iostream_obj<C> *io) { bios<C> *b = vbase<C>(io); ios_dtor(b); bios_dtor(b); }
template <class C> static WINAPI void *iostream_vdtor(bios<C> *b, unsigned flags)
{
    iostream_obj<C> *io = (iostream_obj<C> *)((char *)b - 32);
    ios_vbase_dtor(io);
    if (flags & 1) crt_free(io);
    return io;
}
template <class C> static WINAPI void ios_swap(iostream_obj<C> *a, iostream_obj<C> *b) { is_swap((istream_obj<C> *)a, (istream_obj<C> *)b); }
template <class C> static WINAPI iostream_obj<C> *ios_assign_move(iostream_obj<C> *a, iostream_obj<C> *b) { ios_swap(a, b); return a; }


/* ================================================================== num_put/num_get helpers
 * The private members Microsoft's facets export for binary compatibility (xlocnum: "TRANSITION, ABI"):
 * the format builders, the output steps and the field collectors, on the same code as the facets. */
template <class C> static WINAPI char *num_put_Ffmt(const num_put_obj<C> *, char *fmt, char spec, int flags)
{
    char *p = fmt;
    *p++ = '%';
    if (flags & F_SHOWPOS) *p++ = '+';
    if (flags & F_SHOWPOINT) *p++ = '#';
    *p++ = '.'; *p++ = '*';
    if (spec) *p++ = spec;
    int ff = flags & F_FLOATFIELD;
    bool up = flags & F_UPPERCASE;
    *p++ = ff == F_FIXED ? (up ? 'F' : 'f') : ff == F_FLOATFIELD ? (up ? 'A' : 'a') : ff == F_SCIENTIFIC ? (up ? 'E' : 'e') : (up ? 'G' : 'g');
    *p = 0;
    return fmt;
}
template <class C> static WINAPI char *num_put_Ifmt(const num_put_obj<C> *, char *fmt, const char *spec, int flags)
{
    char *p = fmt;
    *p++ = '%';
    if (flags & F_SHOWPOS) *p++ = '+';
    if (flags & F_SHOWBASE) *p++ = '#';
    if (spec[0] != 'L') *p++ = spec[0];
    else { *p++ = 'I'; *p++ = '6'; *p++ = '4'; }
    int base = flags & F_BASEFIELD;
    *p++ = base == F_OCT ? 'o' : base != F_HEX ? spec[1] : (flags & F_UPPERCASE) ? 'X' : 'x';
    *p = 0;
    return fmt;
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_Fput(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, const char *buf, size_t n)
{
    char tmp[512];
    if (n >= sizeof tmp) n = sizeof tmp - 1;
    memcpy(tmp, buf, n); tmp[n] = 0;
    n = c_decimal_point(tmp, n);
    return put_number(ret, dest, ios, fill, tmp, n, true, true);
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_Iput(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, char *buf, size_t n)
{ return put_number(ret, dest, ios, fill, buf, n, true, false); }
template <class C> static WINAPI ostreambuf_iter<C> *num_put_Put(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, const C *p, size_t n)
{
    *ret = *dest;
    for (size_t i = 0; i < n; i++) put_char(ret, p[i]);
    return ret;
}
template <class C> static WINAPI ostreambuf_iter<C> *num_put_Rep(const num_put_obj<C> *, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, C c, size_t n)
{
    *ret = *dest;
    for (size_t i = 0; i < n; i++) put_char(ret, c);
    return ret;
}
/* the integer field in "C" form; the base (8, 10, 16); an empty field when there is no number */
template <class C> static WINAPI int num_get_Getifld(const num_get_obj<C> *, char *ac, istreambuf_iter<C> *first, istreambuf_iter<C> *, int basefield, const locale_obj *loc)
{
    ios_base_obj ios = {};
    ios.fmtfl = basefield;
    ios.ploc = const_cast<locale_obj *>(loc);
    int base = 10;
    if (!collect_int(first, &ios, ac, 64, &base)) ac[0] = 0;
    return base;
}
/* the floating-point field in "C" form (empty when there is none); the power-of-ten multiplier: 0 */
template <class C> static WINAPI int num_get_Getffld(const num_get_obj<C> *, char *ac, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *hexexp)
{
    if (!collect_float(first, ios, ac, 64)) ac[0] = 0;
    if (hexexp && *hexexp != 1000000000) *hexexp = 0;
    return 0;
}
namespace {
const char src_getifld[] = "0123456789ABCDEFabcdef-+Xx", src_getffld[] = "0123456789-+Ee", src_getffldx[] = "0123456789ABCDEFabcdef-+XxPp";
}

/* ================================================================== time_put */
namespace {
template <class C> struct time_put_obj : facet { void *tnames; };
}
template <class C> static WINAPI void *time_put_vdtor(time_put_obj<C> *f, unsigned flags)
{
    crt_free(f->tnames);
    f->tnames = nullptr;
    if (flags & 1) crt_free(f);
    return f;
}
/* one conversion through the C runtime's _Strftime/_Wcsftime with the facet's time names */
template <class C> static WINAPI ostreambuf_iter<C> *time_put_do_put(const time_put_obj<C> *f, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *, C, const void *tm, char fmt, char mod)
{
    *ret = *dest;
    char spec[4] = { '%', mod ? mod : fmt, mod ? fmt : '\0', '\0' };
    if (kind_of<C>() == 0) {
        char buf[512];
        size_t n = api<size_t (CDECL *)(char *, size_t, const char *, const void *, void *)>("msvcrt", "_Strftime")(buf, sizeof buf, spec, tm, f->tnames);
        for (size_t i = 0; i < n; i++) put_char(ret, (C)buf[i]);
    } else {
        char16_t buf[512], wspec[4] = { (char16_t)spec[0], (char16_t)spec[1], (char16_t)spec[2], 0 };
        size_t n = api<size_t (CDECL *)(char16_t *, size_t, const char16_t *, const void *, void *)>("msvcrt", "_Wcsftime")(buf, 512, wspec, tm, f->tnames);
        for (size_t i = 0; i < n; i++) put_char(ret, (C)buf[i]);
    }
    return ret;
}
template <class C> struct time_put_class {
    static inline const void *vtable[5] = { nullptr, (const void *)time_put_vdtor<C>, (const void *)facet_incref_call, (const void *)facet_decref_call,
        (const void *)time_put_do_put<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$time_put@DV?$ostreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$time_put@_WV?$ostreambuf_iterator@_WU?$char_traits@_W@std@@@std@@@std@@"
        : ".?AV?$time_put@GV?$ostreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@", &rtti_facet, sizeof(time_put_obj<C>), nullptr, nullptr, vtable };
    static inline locale_id id;
};
MSVCP_RTTI_T(time_put_c, time_put_class<char>::rtti) MSVCP_RTTI_T(time_put_w, time_put_class<char16_t>::rtti) MSVCP_RTTI_T(time_put_s, time_put_class<uint16_t>::rtti)
template <class C> static WINAPI void time_put_Init(time_put_obj<C> *f, const locinfo *)
{
    crt_free(f->tnames);
    f->tnames = api<void *(CDECL *)(void)>("msvcrt", kind_of<C>() == 0 ? "_Gettnames" : "_W_Gettnames")();
}
template <class C> static WINAPI time_put_obj<C> *time_put_ctor_locinfo(time_put_obj<C> *f, const locinfo *li, size_t refs)
{
    init();
    f->vptr = vptr_of(time_put_class<C>::rtti);
    f->refs = (uint32_t)refs;
    f->tnames = nullptr;
    time_put_Init(f, li);
    return f;
}
template <class C> static WINAPI time_put_obj<C> *time_put_ctor(time_put_obj<C> *f, size_t refs) { return time_put_ctor_locinfo(f, nullptr, refs); }
template <class C> static WINAPI time_put_obj<C> *time_put_ctor_name(time_put_obj<C> *f, const char *, size_t refs) { return time_put_ctor_locinfo(f, nullptr, refs); }
template <class C> static WINAPI time_put_obj<C> *time_put_ctor_default(time_put_obj<C> *f) { return time_put_ctor(f, 0); }
template <class C> static WINAPI void time_put_dtor(time_put_obj<C> *f) { crt_free(f->tnames); f->tnames = nullptr; }
template <class C> static facet *make_time_put(const char *) { time_put_obj<C> *f = crt_new<time_put_obj<C>>(); return f ? time_put_ctor(f, 0) : nullptr; }
/* the facet of the locale's name (its LC_TIME names), as _Getcat does with _Locinfo(_Ploc->c_str()) */
template <class C> static WINAPI size_t time_put_Getcat(const facet **pp, const locale_obj *loc)
{
    if (pp && !*pp) *pp = make_with_locinfo(loc, make_time_put<C>);
    return CAT_TIME;
}
template <class C> static WINAPI ostreambuf_iter<C> *time_put_put(const time_put_obj<C> *f, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, const void *tm, char fmt, char mod)
{ return vcall<ostreambuf_iter<C> *>(f, 3, ret, dest, ios, fill, tm, fmt, mod); }
/* a pattern: "%" [E|O] conversion goes to do_put, everything else is copied */
template <class C> static WINAPI ostreambuf_iter<C> *time_put_put_pattern(const time_put_obj<C> *f, ostreambuf_iter<C> *ret, ostreambuf_iter<C> *dest, ios_base_obj *ios, C fill, const void *tm, const C *first, const C *last)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    ostreambuf_iter<C> it = *dest;
    for (; first < last; first++) {
        if (ctype_narrow<C>(ct, *first, 0) != '%' || first + 1 >= last) { put_char(&it, *first); continue; }
        char c = ctype_narrow<C>(ct, *++first, 0), mod = 0;
        if ((c == 'E' || c == 'O' || c == '#') && first + 1 < last) { mod = c; c = ctype_narrow<C>(ct, *++first, 0); }
        ostreambuf_iter<C> next;
        vcall<ostreambuf_iter<C> *>(f, 3, &next, &it, ios, fill, tm, c, mod);
        it = next;
    }
    *ret = it;
    return ret;
}

/* ================================================================== time_get */
/* Microsoft's xloctime, with the names of the locale the facet was made for: _Days ":Sun:Sunday:...",
 * _Months, _Ampm ":AM:am:PM:pm", the date order and the conversion data */
namespace {
template <class C> struct time_get_obj : facet { const C *days, *months, *ampm; int dateorder; cvtvec cvt; };
static_assert(sizeof(time_get_obj<char>) == 88, "time_get layout");
struct ms_tm { int tm_sec, tm_min, tm_hour, tm_mday, tm_mon, tm_year, tm_wday, tm_yday, tm_isdst; };
enum { TG_DATE_ORDER = 3, TG_TIME, TG_DATE, TG_WEEKDAY, TG_MONTHNAME, TG_YEAR, TG_GET };
template <class C> C tg_lower(C c)
{
    if (c < 0x80) return c >= 'A' && c <= 'Z' ? (C)(c + 32) : c;
    if (kind_of<C>() == 0) return c;
    WCHAR in = (WCHAR)c, out = (WCHAR)c;
    if (in >= 0xC0 && in <= 0xDE && in != 0xD7) out = (WCHAR)(in + 32);   /* Latin-1; others via towlower */
    else out = (WCHAR)MSVCP_API("msvcrt", "towlower", uint16_t (CDECL *)(uint16_t))(in);
    return (C)out;
}
/* _Getloctxt: the field of fields ("<sep>f0<sep>f1...") that matches the input longest, case-blind; -1 if none */
template <class C> int getloctxt(istreambuf_iter<C> *first, const C *fields)
{
    size_t nf = 0;
    for (size_t i = 0; fields[i]; i++) if (fields[i] == fields[0]) nf++;
    char col[64] = { 0 };
    if (nf > sizeof col) nf = sizeof col;
    int ans = -2;
    for (size_t column = 1;; column++, it_inc(first), ans = -1) {
        bool prefix = false;
        size_t off = 0;
        for (size_t f = 0; f < nf; f++) {
            while (fields[off] && fields[off] != fields[0]) off++;
            if (col[f]) off += (size_t)col[f];
            else if (fields[off += column] == fields[0] || !fields[off]) { col[f] = (char)(column < 127 ? column : 127); ans = (int)f; }
            else if (it_at_end(first) || tg_lower(fields[off]) != tg_lower(it_get(first))) col[f] = (char)(column < 127 ? column : 127);
            else prefix = true;
        }
        if (!prefix || it_at_end(first)) break;
    }
    return ans;
}
/* _Getint_v2: an integer in [lo, hi] of at most as many digits as hi has (spaces count too) */
template <class C> int getint(istreambuf_iter<C> *first, int lo, int hi, int *val, int *digits, const facet *ct)
{
    int hid = hi <= 9 ? 1 : hi <= 99 ? 2 : hi <= 999 ? 3 : 4;
    char buf[32], *p = buf;
    int n = 0;
    while (!it_at_end(first) && n < hid && ctype_is<C>(ct, 0x48 /* space */, it_get(first))) { it_inc(first); n++; }
    if (!it_at_end(first) && n < hid) {
        char ch = ctype_narrow<C>(ct, it_get(first), 0);
        if (ch == '+' || ch == '-') { *p++ = ch; it_inc(first); }
    }
    for (; !it_at_end(first) && n < hid && ctype_narrow<C>(ct, it_get(first), 0) == '0'; it_inc(first)) n++;
    if (n > 0) *p++ = '0';
    char ch;
    for (; !it_at_end(first) && (ch = ctype_narrow<C>(ct, it_get(first), 0)) >= '0' && ch <= '9' && n < hid; n++, it_inc(first)) if (p < buf + sizeof buf - 1) *p++ = ch;
    if (!n) p = buf;
    *p = 0;
    *digits = n;
    char *end; errno = 0;
    long v = strtol(buf, &end, 10);
    int st = it_at_end(first) ? S_EOF : S_GOOD;
    if (end == buf || errno || v < lo || v > hi) st |= S_FAIL;
    else *val = (int)v;
    return st;
}
template <class C> void tg_skip_spaces(istreambuf_iter<C> *it, const facet *ct) { while (!it_at_end(it) && ctype_is<C>(ct, 0x48, it_get(it))) it_inc(it); }
template <class C> C *dup_narrow_names(const char *s)
{
    size_t n = strlen(s) + 1;
    C *d = (C *)tt_heap_alloc(n * sizeof(C), false);
    if (d) for (size_t i = 0; i < n; i++) d[i] = (C)(unsigned char)s[i];
    return d;
}
}
template <class C> static WINAPI void time_get_Tidy(time_get_obj<C> *f)
{
    crt_free((void *)f->days); crt_free((void *)f->months); crt_free((void *)f->ampm);
    f->days = f->months = f->ampm = nullptr;
}
/* the C runtime's current locale is the one a _Locinfo switched to */
template <class C> static WINAPI void time_get_Init(time_get_obj<C> *f, const locinfo *)
{
    f->days = f->months = f->ampm = nullptr;
    MSVCP_API("msvcp140", "_Getcvt", cvtvec *(WINAPI *)(cvtvec *))(&f->cvt);
    if (kind_of<C>() == 0) {
        f->days = (const C *)api<char *(CDECL *)(void)>("msvcrt", "_Getdays")();
        f->months = (const C *)api<char *(CDECL *)(void)>("msvcrt", "_Getmonths")();
    } else {
        f->days = (const C *)api<char16_t *(CDECL *)(void)>("msvcrt", "_W_Getdays")();
        f->months = (const C *)api<char16_t *(CDECL *)(void)>("msvcrt", "_W_Getmonths")();
    }
    f->ampm = dup_narrow_names<C>(":AM:am:PM:pm");
    f->dateorder = MSVCP_API("msvcp140", "_Getdateorder", int (WINAPI *)(void))();
}
template <class C> static WINAPI void *time_get_vdtor(time_get_obj<C> *f, unsigned flags) { time_get_Tidy(f); if (flags & 1) crt_free(f); return f; }
template <class C> static WINAPI int time_get_do_date_order(const time_get_obj<C> *f) { return f->dateorder; }
template <class C> static WINAPI istreambuf_iter<C> *time_get_do_get_time(const time_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, ms_tm *t)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    int d;
    istreambuf_iter<C> it = *first;
    *state |= getint(&it, 0, 23, &t->tm_hour, &d, ct);
    if (*state != S_GOOD || ctype_narrow<C>(ct, it_get(&it), 0) != ':') *state |= S_FAIL;
    else { it_inc(&it); *state |= getint(&it, 0, 59, &t->tm_min, &d, ct); }
    if (*state != S_GOOD || ctype_narrow<C>(ct, it_get(&it), 0) != ':') *state |= S_FAIL;
    else { it_inc(&it); *state |= getint(&it, 0, 60, &t->tm_sec, &d, ct); }
    *ret = it;
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *time_get_do_get_weekday(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *, int *state, ms_tm *t)
{
    istreambuf_iter<C> it = *first;
    int n = getloctxt(&it, f->days);
    if (n < 0) *state |= S_FAIL; else t->tm_wday = n >> 1;
    *ret = it;
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *time_get_do_get_monthname(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *, int *state, ms_tm *t)
{
    istreambuf_iter<C> it = *first;
    int n = getloctxt(&it, f->months);
    if (n < 0) *state |= S_FAIL; else t->tm_mon = n >> 1;
    *ret = it;
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *time_get_do_get_year(const time_get_obj<C> *, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *, ios_base_obj *ios, int *state, ms_tm *t)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    istreambuf_iter<C> it = *first;
    int v = 0, d;
    int r = getint(&it, 0, 9999, &v, &d, ct);
    *state |= r;
    if (!(r & S_FAIL)) {
        if (d <= 2) { if (v < 69) t->tm_year = v + 100; else if (v < 100) t->tm_year = v; }
        else t->tm_year = v - 1900;
    }
    *ret = it;
    return ret;
}
/* the public members call the virtual functions */
#define TG_VCALL(name, slot) \
    template <class C> static WINAPI istreambuf_iter<C> *time_get_##name(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t) \
    { return vcall<istreambuf_iter<C> *>(f, slot, ret, first, last, ios, state, t); }
TG_VCALL(get_time, TG_TIME) TG_VCALL(get_date, TG_DATE) TG_VCALL(get_weekday, TG_WEEKDAY) TG_VCALL(get_monthname, TG_MONTHNAME) TG_VCALL(get_year, TG_YEAR)
template <class C> static void tg_call(const time_get_obj<C> *f, int slot, istreambuf_iter<C> *it, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t)
{
    istreambuf_iter<C> next;
    vcall<istreambuf_iter<C> *>(f, slot, &next, it, last, ios, state, t);
    *it = next;
}
template <class C> static WINAPI istreambuf_iter<C> *time_get_do_get_date(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t)
{
    enum { no_order, dmy, mdy, ymd, ydm };
    const facet *ct = use_ctype<C>(ios->ploc);
    istreambuf_iter<C> it = *first;
    int order = vcall<int>(f, TG_DATE_ORDER), d;
    if (order == no_order) order = mdy;
    auto skip_sep = [&]() {
        tg_skip_spaces(&it, ct);
        if (!it_at_end(&it)) { char ch = ctype_narrow<C>(ct, it_get(&it), 0); if (ch == ':' || ch == ',' || ch == '/') it_inc(&it); }
        tg_skip_spaces(&it, ct);
    };
    if (!it_at_end(&it)) {
        if (!ctype_is<C>(ct, 4 /* digit */, it_get(&it))) { tg_call(f, TG_MONTHNAME, &it, last, ios, state, t); order = mdy; }
        else if (order == mdy) { *state |= getint(&it, 1, 12, &t->tm_mon, &d, ct); t->tm_mon--; }
        else if (order == dmy) *state |= getint(&it, 1, 31, &t->tm_mday, &d, ct);
        else tg_call(f, TG_YEAR, &it, last, ios, state, t);
    }
    skip_sep();
    if (!it_at_end(&it)) {
        if (!ctype_is<C>(ct, 4, it_get(&it))) {
            if (order == mdy) *state |= S_FAIL;
            else { tg_call(f, TG_MONTHNAME, &it, last, ios, state, t); if (order == ydm) order = ymd; }
        } else if (order == dmy || order == ymd) { *state |= getint(&it, 1, 12, &t->tm_mon, &d, ct); t->tm_mon--; }
        else *state |= getint(&it, 1, 31, &t->tm_mday, &d, ct);
    }
    skip_sep();
    if (it_at_end(&it)) *state |= S_FAIL;
    else if (!ctype_is<C>(ct, 4, it_get(&it))) {
        if (order != ydm) *state |= S_FAIL;
        else tg_call(f, TG_MONTHNAME, &it, last, ios, state, t);
    } else if (order == ydm) { *state |= getint(&it, 1, 12, &t->tm_mon, &d, ct); t->tm_mon--; }
    else if (order == ymd) *state |= getint(&it, 1, 31, &t->tm_mday, &d, ct);
    else tg_call(f, TG_YEAR, &it, last, ios, state, t);
    if (it_at_end(&it)) *state |= S_EOF;
    *ret = it;
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *time_get_do_get(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t, char spec, char);
/* _Getfmt: a fixed pattern ("%H : %M : %S"): ' ' skips spaces, '%' converts a field */
template <class C> static WINAPI istreambuf_iter<C> *time_get_Getfmt(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t, const char *fmt)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    istreambuf_iter<C> it = *first;
    for (; *fmt; fmt++) {
        if (it_at_end(&it)) { *state |= S_FAIL; break; }
        if (*fmt == '%') {
            istreambuf_iter<C> next;
            vcall<istreambuf_iter<C> *>(f, TG_GET, &next, &it, last, ios, state, t, *++fmt, (char)0);
            it = next;
        } else if (*fmt == ' ') tg_skip_spaces(&it, ct);
        else if (ctype_narrow<C>(ct, it_get(&it), 0) != *fmt) { *state |= S_FAIL; break; }
        else it_inc(&it);
    }
    if (it_at_end(&it)) *state |= S_EOF;
    *ret = it;
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *time_get_do_get(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t, char spec, char)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    istreambuf_iter<C> it = *first;
    int ans = 0, d;
    *state = S_GOOD;
    auto fmt = [&](const char *p) { istreambuf_iter<C> next; time_get_Getfmt(f, &next, &it, last, ios, state, t, p); it = next; };
    switch (spec) {
    case 'a': case 'A': tg_call(f, TG_WEEKDAY, &it, last, ios, state, t); break;
    case 'b': case 'B': case 'h': tg_call(f, TG_MONTHNAME, &it, last, ios, state, t); break;
    case 'c': fmt("%a %b %e %T %Y"); break;
    case 'C': *state |= getint(&it, 0, 99, &ans, &d, ct); if (!(*state & S_FAIL)) t->tm_year = ans * 100 - 1900; break;
    case 'd': case 'e': *state |= getint(&it, 1, 31, &t->tm_mday, &d, ct); break;
    case 'D': case 'x': fmt("%m / %d / %y"); break;
    case 'H': *state |= getint(&it, 0, 23, &t->tm_hour, &d, ct); break;
    case 'I': *state |= getint(&it, 1, 12, &ans, &d, ct); if (!(*state & S_FAIL)) t->tm_hour = ans == 12 ? 0 : ans; break;
    case 'j': *state |= getint(&it, 1, 366, &t->tm_yday, &d, ct); break;
    case 'm': *state |= getint(&it, 1, 12, &ans, &d, ct); if (!(*state & S_FAIL)) t->tm_mon = ans - 1; break;
    case 'M': *state |= getint(&it, 0, 59, &t->tm_min, &d, ct); break;
    case 'n': case 't': fmt(" "); break;
    case 'p': ans = getloctxt(&it, f->ampm); if (ans < 0) *state |= S_FAIL; else if (ans > 1) t->tm_hour += 12; break;
    case 'r': fmt("%I : %M : %S %p"); break;
    case 'R': fmt("%H : %M"); break;
    case 'S': *state |= getint(&it, 0, 60, &t->tm_sec, &d, ct); break;
    case 'T': case 'X': fmt("%H : %M : %S"); break;
    case 'U': case 'W': *state |= getint(&it, 0, 53, &t->tm_yday, &d, ct); break;
    case 'w': *state |= getint(&it, 0, 6, &t->tm_wday, &d, ct); break;
    case 'y': *state |= getint(&it, 0, 99, &ans, &d, ct); if (!(*state & S_FAIL)) t->tm_year = ans < 69 ? ans + 100 : ans; break;
    case 'Y': *state |= getint(&it, 0, 9999, &ans, &d, ct); if (!(*state & S_FAIL)) t->tm_year = ans - 1900; break;
    case '%': if (it_at_end(&it) || ctype_narrow<C>(ct, it_get(&it), 0) != '%') *state |= S_FAIL; else it_inc(&it); break;
    default: *state |= S_FAIL; break;
    }
    if (it_at_end(&it)) *state |= S_EOF;
    *ret = it;
    return ret;
}
template <class C> static WINAPI istreambuf_iter<C> *time_get_get_spec(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t, char spec, char mod)
{ return vcall<istreambuf_iter<C> *>(f, TG_GET, ret, first, last, ios, state, t, spec, mod); }
/* get with a format string: literals match case-blind, whitespace skips whitespace, %[EOQ#]x converts */
template <class C> static WINAPI istreambuf_iter<C> *time_get_get_format(const time_get_obj<C> *f, istreambuf_iter<C> *ret, istreambuf_iter<C> *first, istreambuf_iter<C> *last, ios_base_obj *ios, int *state, ms_tm *t, const C *fb, const C *fe)
{
    const facet *ct = use_ctype<C>(ios->ploc);
    istreambuf_iter<C> it = *first;
    *state = S_GOOD;
    for (; fb != fe; fb++) {
        if (*state != S_GOOD) break;
        if (it_at_end(&it)) { *state = S_EOF | S_FAIL; break; }
        if (ctype_narrow<C>(ct, *fb, 0) != '%') {
            if (ctype_is<C>(ct, 0x48, *fb)) tg_skip_spaces(&it, ct);
            else if (tg_lower(it_get(&it)) != tg_lower(*fb)) { *state |= S_FAIL; break; }
            else it_inc(&it);
        } else if (++fb == fe) { *state = S_FAIL; break; }
        else {
            char spec = ctype_narrow<C>(ct, *fb, 0), mod = 0;
            if (spec == 'E' || spec == 'O' || spec == 'Q' || spec == '#') {
                if (++fb == fe) { *state = S_FAIL; break; }
                mod = spec; spec = ctype_narrow<C>(ct, *fb, 0);
            }
            istreambuf_iter<C> next;
            vcall<istreambuf_iter<C> *>(f, TG_GET, &next, &it, last, ios, state, t, spec, mod);
            it = next;
        }
    }
    *ret = it;
    return ret;
}
template <class C> static WINAPI int time_get_date_order(const time_get_obj<C> *f) { return vcall<int>(f, TG_DATE_ORDER); }
/* _Getint(_First, _Last, lo, hi, val, ctype) */
template <class C> static WINAPI int time_get_Getint(const time_get_obj<C> *, istreambuf_iter<C> *first, istreambuf_iter<C> *, int lo, int hi, int *val, const facet *ct)
{ int d; return getint(first, lo, hi, val, &d, ct); }
template <class C> struct time_get_class {
    static inline const void *vtable[11] = { nullptr, (const void *)time_get_vdtor<C>, (const void *)facet_incref_call, (const void *)facet_decref_call,
        (const void *)time_get_do_date_order<C>, (const void *)time_get_do_get_time<C>, (const void *)time_get_do_get_date<C>,
        (const void *)time_get_do_get_weekday<C>, (const void *)time_get_do_get_monthname<C>, (const void *)time_get_do_get_year<C>,
        (const void *)time_get_do_get<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$time_get@DV?$istreambuf_iterator@DU?$char_traits@D@std@@@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$time_get@_WV?$istreambuf_iterator@_WU?$char_traits@_W@std@@@std@@@std@@"
        : ".?AV?$time_get@GV?$istreambuf_iterator@GU?$char_traits@G@std@@@std@@@std@@", &rtti_facet, sizeof(time_get_obj<C>), nullptr, nullptr, vtable };
    static inline locale_id id;
};
MSVCP_RTTI_T(time_get_c, time_get_class<char>::rtti) MSVCP_RTTI_T(time_get_w, time_get_class<char16_t>::rtti) MSVCP_RTTI_T(time_get_s, time_get_class<uint16_t>::rtti)
template <class C> static WINAPI time_get_obj<C> *time_get_ctor_locinfo(time_get_obj<C> *f, const locinfo *li, size_t refs)
{
    init();
    f->vptr = vptr_of(time_get_class<C>::rtti);
    f->refs = (uint32_t)refs;
    time_get_Init(f, li);
    return f;
}
/* the "C" locale's names, or the named locale's */
template <class C> static WINAPI time_get_obj<C> *time_get_ctor_name(time_get_obj<C> *f, const char *name, size_t refs)
{
    locinfo li;
    auto ctor = MSVCP_API("msvcp140", "?_Locinfo_ctor@_Locinfo@std@@SAXPEAV12@PEBD@Z", void (WINAPI *)(locinfo *, const char *));
    auto dtor = MSVCP_API("msvcp140", "?_Locinfo_dtor@_Locinfo@std@@SAXPEAV12@@Z", void (WINAPI *)(locinfo *));
    ctor(&li, name ? name : "C");
    time_get_ctor_locinfo(f, &li, refs);
    dtor(&li);
    return f;
}
template <class C> static WINAPI time_get_obj<C> *time_get_ctor(time_get_obj<C> *f, size_t refs) { return time_get_ctor_name(f, "C", refs); }
template <class C> static WINAPI time_get_obj<C> *time_get_ctor_default(time_get_obj<C> *f) { return time_get_ctor(f, 0); }
template <class C> static WINAPI void time_get_dtor(time_get_obj<C> *f) { time_get_Tidy(f); }
template <class C> static facet *make_time_get(const char *)
{
    time_get_obj<C> *f = crt_new<time_get_obj<C>>();
    return f ? time_get_ctor_locinfo(f, nullptr, 0) : nullptr;
}
template <class C> static WINAPI size_t time_get_Getcat(const facet **pp, const locale_obj *loc)
{
    if (pp && !*pp) *pp = make_with_locinfo(loc, make_time_get<C>);
    return CAT_TIME;
}

/* ================================================================== the standard streams */
namespace {
/* unbuffered on the C runtime's FILE, so output interleaves with printf as with sync_with_stdio */
template <class C> struct stdiobuf : sb_t<C> { int fd; int pushback; };
inline void *crt_file(int fd) { return MSVCP_API("msvcrt", "__acrt_iob_func", void *(CDECL *)(unsigned))((unsigned)fd); }
}
template <class C> static WINAPI eof_t<C> stdio_overflow(stdiobuf<C> *s, eof_t<C> c)
{
    if (is_eof<C>(c)) return 0;
    if (kind_of<C>() == 0) return MSVCP_API("msvcrt", "fputc", int (CDECL *)(int, void *))((unsigned char)c, crt_file(s->fd)) == -1 ? eofv<C>() : c;
    return MSVCP_API("msvcrt", "fputwc", uint16_t (CDECL *)(uint16_t, void *))((uint16_t)c, crt_file(s->fd)) == 0xFFFF ? eofv<C>() : c;
}
template <class C> static WINAPI int64_t stdio_xsputn(stdiobuf<C> *s, const C *p, int64_t n)
{
    if (kind_of<C>() == 0) return (int64_t)MSVCP_API("msvcrt", "fwrite", size_t (CDECL *)(const void *, size_t, size_t, void *))(p, 1, (size_t)n, crt_file(s->fd));
    int64_t i = 0;
    for (; i < n; i++) if (is_eof<C>(stdio_overflow(s, chars<C>::to_int(p[i])))) break;
    return i;
}
template <class C> static eof_t<C> stdio_read(stdiobuf<C> *s)
{
    if (kind_of<C>() == 0) { int c = MSVCP_API("msvcrt", "fgetc", int (CDECL *)(void *))(crt_file(s->fd)); return c == -1 ? eofv<C>() : (eof_t<C>)c; }
    uint16_t c = MSVCP_API("msvcrt", "fgetwc", uint16_t (CDECL *)(void *))(crt_file(s->fd));
    return c == 0xFFFF ? eofv<C>() : (eof_t<C>)c;
}
template <class C> static WINAPI eof_t<C> stdio_uflow(stdiobuf<C> *s)
{
    if (s->pushback >= 0) { eof_t<C> c = (eof_t<C>)s->pushback; s->pushback = -1; return c; }
    return stdio_read(s);
}
template <class C> static WINAPI eof_t<C> stdio_underflow(stdiobuf<C> *s)
{
    if (s->pushback < 0) { eof_t<C> c = stdio_read(s); if (is_eof<C>(c)) return c; s->pushback = (int)c; }
    return (eof_t<C>)s->pushback;
}
template <class C> static WINAPI eof_t<C> stdio_pbackfail(stdiobuf<C> *s, eof_t<C> c)
{
    if (is_eof<C>(c) || s->pushback >= 0) return eofv<C>();
    s->pushback = (int)c;
    return c;
}
template <class C> static WINAPI int stdio_sync(stdiobuf<C> *s) { return MSVCP_API("msvcrt", "fflush", int (CDECL *)(void *))(crt_file(s->fd)) ? -1 : 0; }
template <class C> static WINAPI void *stdio_vdtor(stdiobuf<C> *s, unsigned) { return s; }
template <class C> struct stdio_class {
    static inline const void *vtable[16] = { nullptr, (const void *)stdio_vdtor<C>, (const void *)sb_Lock<C>, (const void *)sb_Unlock<C>,
        (const void *)stdio_overflow<C>, (const void *)stdio_pbackfail<C>, (const void *)sb_showmanyc<C>, (const void *)stdio_underflow<C>, (const void *)stdio_uflow<C>,
        (const void *)sb_xsgetn<C>, (const void *)stdio_xsputn<C>, (const void *)sb_seekoff<C>, (const void *)sb_seekpos<C>, (const void *)sb_setbuf<C>,
        (const void *)stdio_sync<C>, (const void *)sb_imbue<C> };
    static inline rtti_class rtti = { kind_of<C>() == 0 ? ".?AV?$basic_filebuf@DU?$char_traits@D@std@@@std@@"
        : kind_of<C>() == 1 ? ".?AV?$basic_filebuf@_WU?$char_traits@_W@std@@@std@@" : ".?AV?$basic_filebuf@GU?$char_traits@G@std@@@std@@",
        &sb_class<C>::rtti, sizeof(stdiobuf<C>), nullptr, nullptr, vtable };
};
MSVCP_RTTI_T(stdio_c, stdio_class<char>::rtti) MSVCP_RTTI_T(stdio_w, stdio_class<char16_t>::rtti) MSVCP_RTTI_T(stdio_s, stdio_class<uint16_t>::rtti)

namespace msvcp { extern locimp classic_locimp; }
#define STD_LOCALE(n) static locale_obj n = { nullptr, &classic_locimp };
#define STDIO_BUF(C, n, fdn) STD_LOCALE(n##_loc) static stdiobuf<C> n = { { &stdio_class<C>::vtable[1], nullptr, nullptr, &n.gfirst, &n.pfirst, nullptr, nullptr, &n.gnext, &n.pnext, 0, 0, &n.gcount, &n.pcount, &n##_loc }, fdn, -1 };
#define STD_IOS(C, buf, os_vt, idx, tiep, flags) { &stream_classes<C>::os_vt[1], idx, 0, 0, flags, 6, 0, nullptr, nullptr, &buf##_sloc }, (sb_t<C> *)&buf, tiep, ' '
#define STD_OSTREAM(C, n, buf, idx, tiep, flags) STD_LOCALE(buf##_sloc) ostream_obj<C> n = { ostream_vbtable, 0, 0, { STD_IOS(C, buf, os_vtable, idx, tiep, flags) } };
#define STD_ISTREAM(C, n, buf, idx, tiep) STD_LOCALE(buf##_sloc) istream_obj<C> n = { istream_vbtable, 0, 0, 0, { STD_IOS(C, buf, is_vtable, idx, tiep, F_SKIPWS | F_DEC) } };
STDIO_BUF(char, cin_buf, 0) STDIO_BUF(char, cout_buf, 1) STDIO_BUF(char, cerr_buf, 2) STDIO_BUF(char, clog_buf, 2)
STDIO_BUF(char16_t, wcin_buf, 0) STDIO_BUF(char16_t, wcout_buf, 1) STDIO_BUF(char16_t, wcerr_buf, 2) STDIO_BUF(char16_t, wclog_buf, 2)
STDIO_BUF(uint16_t, uscin_buf, 0) STDIO_BUF(uint16_t, uscout_buf, 1) STDIO_BUF(uint16_t, uscerr_buf, 2) STDIO_BUF(uint16_t, usclog_buf, 2)
extern ostream_obj<char> tt_cout; extern ostream_obj<char16_t> tt_wcout; extern ostream_obj<uint16_t> tt_uscout;
STD_OSTREAM(char, tt_cout, cout_buf, 1, nullptr, F_SKIPWS | F_DEC)
STD_ISTREAM(char, tt_cin, cin_buf, 2, &tt_cout)
STD_OSTREAM(char, tt_cerr, cerr_buf, 3, &tt_cout, F_SKIPWS | F_DEC | F_UNITBUF)
STD_OSTREAM(char, tt_clog, clog_buf, 4, nullptr, F_SKIPWS | F_DEC)
STD_OSTREAM(char16_t, tt_wcout, wcout_buf, 5, nullptr, F_SKIPWS | F_DEC)
STD_ISTREAM(char16_t, tt_wcin, wcin_buf, 6, &tt_wcout)
STD_OSTREAM(char16_t, tt_wcerr, wcerr_buf, 7, &tt_wcout, F_SKIPWS | F_DEC | F_UNITBUF)
STD_OSTREAM(char16_t, tt_wclog, wclog_buf, 0, nullptr, F_SKIPWS | F_DEC)
STD_OSTREAM(uint16_t, tt_uscout, uscout_buf, 0, nullptr, F_SKIPWS | F_DEC)
STD_ISTREAM(uint16_t, tt_uscin, uscin_buf, 0, &tt_uscout)
STD_OSTREAM(uint16_t, tt_uscerr, uscerr_buf, 0, &tt_uscout, F_SKIPWS | F_DEC | F_UNITBUF)
STD_OSTREAM(uint16_t, tt_usclog, usclog_buf, 0, nullptr, F_SKIPWS | F_DEC)
static void *tt_Ptr_cout = &tt_cout, *tt_Ptr_cin = &tt_cin, *tt_Ptr_cerr = &tt_cerr, *tt_Ptr_clog = &tt_clog;
static void *tt_Ptr_wcout = &tt_wcout, *tt_Ptr_wcin = &tt_wcin, *tt_Ptr_wcerr = &tt_wcerr, *tt_Ptr_wclog = &tt_wclog;
static void *tt_Ptr_uscout = &tt_uscout, *tt_Ptr_uscin = &tt_uscin, *tt_Ptr_uscerr = &tt_uscerr, *tt_Ptr_usclog = &tt_usclog;
/* the last Init flushes the output streams */
static WINAPI void tt_Init_dtor_static(void *)
{
    if (__atomic_sub_fetch(&tt_Init_cnt, 1, __ATOMIC_RELAXED) == 0) { os_flush<char>(&tt_cout); os_flush<char>(&tt_clog); os_flush<char>(&tt_cerr); }
}

/* ================================================================== _Fiopen */
template <class C> static WINAPI void *tt_Fiopen(const C *name, int mode, int prot)
{
    static const int valid[] = { 0x01, 0x21, 0x02, 0x22, 0x12, 0x32, 0x0a, 0x2a, 0x08, 0x28, 0x03, 0x23, 0x13, 0x33, 0x0b, 0x2b, 0x09, 0x29, 0 };
    static const char *const mods[] = { "r", "rb", "w", "wb", "w", "wb", "a", "ab", "a", "ab", "r+", "r+b", "w+", "w+b", "a+", "a+b", "a+", "a+b" };
    auto fs = api<void *(CDECL *)(const char *, const char *, int)>("msvcrt", "_fsopen");
    auto wfs = api<void *(CDECL *)(const char16_t *, const char16_t *, int)>("msvcrt", "_wfsopen");
    auto fclose_ = api<int (CDECL *)(void *)>("msvcrt", "fclose");
    auto fseek_ = api<int (CDECL *)(void *, int32_t, int)>("msvcrt", "fseek");
    auto open = [&](const char *m) -> void * {
        if (kind_of<C>() == 0) return fs((const char *)name, m, prot);
        char16_t wm[8]; size_t i = 0; for (; m[i]; i++) wm[i] = (char16_t)m[i]; wm[i] = 0;
        return wfs((const char16_t *)name, wm, prot);
    };
    if (mode & 0x40 /* _Nocreate */) { void *f = open("r"); if (!f) return nullptr; fclose_(f); }
    if (mode & 0x80 /* _Noreplace */) { void *f = open("r"); if (f) { fclose_(f); return nullptr; } }
    int m = mode & ~(0x04 | 0x40 | 0x80);
    int n = 0;
    while (valid[n] && valid[n] != m) n++;
    if (!valid[n]) return nullptr;
    void *f = open(mods[n]);
    if (f && (mode & 0x04 /* ate */) && fseek_(f, 0, 2) != 0) { fclose_(f); return nullptr; }
    return f;
}

/* ================================================================== exports */
/* guarded entry points: stub i loads its index and enters tt_msvcp_guard, which calls tt_msvcp_guard_fns[i]
 * and raises a requested exception from the export's caller (at most four register arguments) */
#define GUARD_STUBS 512
__asm__(".text\n\t.balign 16\n\t.globl tt_msvcp_guard_stubs\ntt_msvcp_guard_stubs:\n\t"
        ".set .Lgi, 0\n\t.rept " "512" "\n\tmovl $.Lgi, %eax\n\tjmp tt_msvcp_guard\n\t.balign 16\n\t.set .Lgi, .Lgi + 1\n\t.endr\n"
        "tt_msvcp_guard:\n\t"
        "subq $0x28, %rsp\n\tleaq tt_msvcp_guard_fns(%rip), %r11\n\tcall *(%r11,%rax,8)\n\tmovq %rax, 0x20(%rsp)\n\t"
        "call tt_msvcp_take_pending\n\ttestq %rax, %rax\n\tjnz 1f\n\tmovq 0x20(%rsp), %rax\n\taddq $0x28, %rsp\n\tret\n"
        "1:\n\taddq $0x28, %rsp\n\tjmp tt_msvcp_throw_entry\n");
extern "C" const char tt_msvcp_guard_stubs[];

#define SB "?$basic_streambuf@#U?$char_traits@#@std@@@std@@"
#define SB1 "?$basic_streambuf@#U?$char_traits@#@std@@@1@"
#define SB2 "?$basic_streambuf@#U?$char_traits@#@std@@@2@"
#define BI "?$basic_ios@#U?$char_traits@#@std@@@std@@"
#define OS "?$basic_ostream@#U?$char_traits@#@std@@@std@@"
#define IS "?$basic_istream@#U?$char_traits@#@std@@@std@@"
#define IO "?$basic_iostream@#U?$char_traits@#@std@@@std@@"
#define FPOS "?AV?$fpos@U_Mbstatet@@@2@"
#define NP "?$num_put@#V?$ostreambuf_iterator@#U?$char_traits@#@std@@@std@@@std@@"
#define NG "?$num_get@#V?$istreambuf_iterator@#U?$char_traits@#@std@@@std@@@std@@"
#define NPI "?AV?$ostreambuf_iterator@#U?$char_traits@#@std@@@2@V32@AEAVios_base@2@#"
#define NGI "?AV?$istreambuf_iterator@#U?$char_traits@#@std@@@2@V32@0AEAVios_base@2@AEAHAEA"

/* functions that can set a stream state */
#define GUARDED(G3, G1) \
    G1("?clear@ios_base@std@@QEAAXH@Z", tt_ios_base_clear) G1("?clear@ios_base@std@@QEAAXH_N@Z", tt_ios_base_clear_reraise) \
    G1("?clear@ios_base@std@@QEAAXI@Z", tt_ios_base_clear_old) G1("?setstate@ios_base@std@@QEAAXH@Z", tt_ios_base_setstate) \
    G1("?setstate@ios_base@std@@QEAAXH_N@Z", tt_ios_base_setstate_reraise) G1("?setstate@ios_base@std@@QEAAXI@Z", tt_ios_base_setstate_old) \
    G1("?exceptions@ios_base@std@@QEAAXH@Z", tt_ios_base_exceptions) G1("?exceptions@ios_base@std@@QEAAXI@Z", tt_ios_base_exceptions_old) \
    G1("?copyfmt@ios_base@std@@QEAAAEAV12@AEBV12@@Z", tt_ios_base_copyfmt) \
    G3("?clear@" BI "QEAAXH_N@Z", bios_clear_reraise) G3("?clear@" BI "QEAAXI@Z", bios_clear_old) \
    G3("?setstate@" BI "QEAAXH_N@Z", bios_setstate_reraise) G3("?setstate@" BI "QEAAXI@Z", bios_setstate_old) \
    G3("?copyfmt@" BI "QEAAAEAV12@AEBV12@@Z", bios_copyfmt) G3("?rdbuf@" BI "QEAAPEAV" SB2 "PEAV32@@Z", bios_rdbuf) \
    G3("??6" OS "QEAAAEAV01@F@Z", os_shl_short) G3("??6" OS "QEAAAEAV01@H@Z", os_shl_int) G3("??6" OS "QEAAAEAV01@I@Z", os_shl_uint) \
    G3("??6" OS "QEAAAEAV01@J@Z", os_shl_long) G3("??6" OS "QEAAAEAV01@K@Z", os_shl_ulong) G3("??6" OS "QEAAAEAV01@M@Z", os_shl_float) \
    G3("??6" OS "QEAAAEAV01@N@Z", os_shl_double) G3("??6" OS "QEAAAEAV01@O@Z", os_shl_ldouble) G3("??6" OS "QEAAAEAV01@_J@Z", os_shl_int64) \
    G3("??6" OS "QEAAAEAV01@_K@Z", os_shl_uint64) G3("??6" OS "QEAAAEAV01@_N@Z", os_shl_bool) G3("??6" OS "QEAAAEAV01@PEBX@Z", os_shl_ptr) \
    G3("??6" OS "QEAAAEAV01@PEAV" SB1 "@Z", os_shl_streambuf) G3("?flush@" OS "QEAAAEAV12@XZ", os_flush) \
    G3("?put@" OS "QEAAAEAV12@#@Z", os_put) G3("?write@" OS "QEAAAEAV12@PEB#_J@Z", os_write) G3("?_Osfx@" OS "QEAAXXZ", os_Osfx) \
    G3("?osfx@" OS "QEAAXXZ", os_Osfx) G3("?opfx@" OS "QEAA_NXZ", os_opfx) G3("?seekp@" OS "QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z", os_seekp_pos) \
    G3("?seekp@" OS "QEAAAEAV12@_JH@Z", os_seekp_off) G3("?tellp@" OS "QEAA" FPOS "XZ", os_tellp) \
    G3("??5" IS "QEAAAEAV01@AEAF@Z", is_shr_short) G3("??5" IS "QEAAAEAV01@AEAH@Z", is_shr_int) G3("??5" IS "QEAAAEAV01@AEAI@Z", is_shr_uint) \
    G3("??5" IS "QEAAAEAV01@AEAJ@Z", is_shr_long) G3("??5" IS "QEAAAEAV01@AEAK@Z", is_shr_ulong) G3("??5" IS "QEAAAEAV01@AEAM@Z", is_shr_float) \
    G3("??5" IS "QEAAAEAV01@AEAN@Z", is_shr_double) G3("??5" IS "QEAAAEAV01@AEAO@Z", is_shr_ldouble) G3("??5" IS "QEAAAEAV01@AEAPEAX@Z", is_shr_ptr) \
    G3("??5" IS "QEAAAEAV01@AEA_J@Z", is_shr_int64) G3("??5" IS "QEAAAEAV01@AEA_K@Z", is_shr_uint64) G3("??5" IS "QEAAAEAV01@AEA_N@Z", is_shr_bool) \
    G3("??5" IS "QEAAAEAV01@PEAV" SB1 "@Z", is_shr_streambuf) G3("?_Ipfx@" IS "QEAA_N_N@Z", is_Ipfx) G3("?ipfx@" IS "QEAA_N_N@Z", is_ipfx) \
    G3("?get@" IS "QEAAAEAV12@AEA#@Z", is_get_ch) G3("?get@" IS "QEAAAEAV12@AEAV" SB2 "@Z", is_get_sb) \
    G3("?get@" IS "QEAAAEAV12@AEAV" SB2 "#@Z", is_get_sb_delim) G3("?get@" IS "QEAAAEAV12@PEA#_J@Z", is_get_str) \
    G3("?get@" IS "QEAAAEAV12@PEA#_J#@Z", is_get_str_delim) G3("?get@" IS "QEAA%XZ", is_get) \
    G3("?getline@" IS "QEAAAEAV12@PEA#_J@Z", is_getline) G3("?getline@" IS "QEAAAEAV12@PEA#_J#@Z", is_getline_delim) \
    G3("?ignore@" IS "QEAAAEAV12@_J%@Z", is_ignore) G3("?peek@" IS "QEAA%XZ", is_peek) G3("?putback@" IS "QEAAAEAV12@#@Z", is_putback) \
    G3("?read@" IS "QEAAAEAV12@PEA#_J@Z", is_read) G3("?readsome@" IS "QEAA_JPEA#_J@Z", is_readsome) \
    G3("?seekg@" IS "QEAAAEAV12@V?$fpos@U_Mbstatet@@@2@@Z", is_seekg_pos) G3("?seekg@" IS "QEAAAEAV12@_JH@Z", is_seekg_off) \
    G3("?sync@" IS "QEAAHXZ", is_sync) G3("?tellg@" IS "QEAA" FPOS "XZ", is_tellg) G3("?unget@" IS "QEAAAEAV12@XZ", is_unget)
/* unsigned short output exists for char and wchar_t streams; the unsigned short stream's own is the same name */
#define GUARDED_USHORT(G3, G1) G3("??6" OS "QEAAAEAV01@G@Z", os_shl_ushort) G3("??5" IS "QEAAAEAV01@AEAG@Z", is_shr_ushort)

#define GF3(pat, fn) (void *)fn<char>, (void *)fn<char16_t>, (void *)fn<uint16_t>,
#define GF1(name, fn) (void *)fn,
extern "C" void *const tt_msvcp_guard_fns[] __attribute__((used)) = { GUARDED(GF3, GF1) GUARDED_USHORT(GF3, GF1) };
static_assert(sizeof(tt_msvcp_guard_fns) / sizeof(void *) <= GUARD_STUBS, "more guarded exports than stubs");
enum { GUARD_BASE = __COUNTER__ };
#define STUB(n) ((void *)(tt_msvcp_guard_stubs + 16 * ((n) - GUARD_BASE - 1)))
#define GE3(pat, fn) { MSVCP_N(pat, 0), STUB(__COUNTER__) }, { MSVCP_N(pat, 1), STUB(__COUNTER__) }, { MSVCP_N(pat, 2), STUB(__COUNTER__) },
#define GE1(name, fn) { name, STUB(__COUNTER__) },
TT_EXPORTS("msvcp140", msvcp_ios_guarded, GUARDED(GE3, GE1) GUARDED_USHORT(GE3, GE1))

#define X3 MSVCP_X3
TT_EXPORTS("msvcp140", msvcp_ios_base,
    { "??0ios_base@std@@IEAA@XZ", (void *)tt_ios_base_ctor }, { "??1ios_base@std@@UEAA@XZ", (void *)tt_ios_base_dtor },
    { "??_7ios_base@std@@6B@", (void *)&ios_base_vtable[1] }, { "??4?$_Iosb@H@std@@QEAAAEAV01@$$QEAV01@@Z", (void *)tt_Iosb_assign },
    { "??4?$_Iosb@H@std@@QEAAAEAV01@AEBV01@@Z", (void *)tt_Iosb_assign }, { "??7ios_base@std@@QEBA_NXZ", (void *)tt_ios_base_not },
    { "??Bios_base@std@@QEBA_NXZ", (void *)tt_ios_base_bool }, { "?_Addstd@ios_base@std@@SAXPEAV12@@Z", (void *)tt_ios_base_Addstd },
    { "?_Callfns@ios_base@std@@AEAAXW4event@12@@Z", (void *)tt_ios_base_Callfns }, { "?_Findarr@ios_base@std@@AEAAAEAU_Iosarray@12@H@Z", (void *)tt_ios_base_Findarr },
    { "?_Index@ios_base@std@@0HA", (void *)&tt_ios_base_Index }, { "?_Init@ios_base@std@@IEAAXXZ", (void *)tt_ios_base_Init },
    { "?_Ios_base_dtor@ios_base@std@@CAXPEAV12@@Z", (void *)tt_ios_base_Ios_base_dtor }, { "?_Sync@ios_base@std@@0_NA", (void *)&tt_ios_base_Sync },
    { "?_Tidy@ios_base@std@@AEAAXXZ", (void *)tt_ios_base_Tidy }, { "?bad@ios_base@std@@QEBA_NXZ", (void *)tt_ios_base_bad },
    { "?eof@ios_base@std@@QEBA_NXZ", (void *)tt_ios_base_eof }, { "?fail@ios_base@std@@QEBA_NXZ", (void *)tt_ios_base_fail },
    { "?good@ios_base@std@@QEBA_NXZ", (void *)tt_ios_base_good }, { "?rdstate@ios_base@std@@QEBAHXZ", (void *)tt_ios_base_rdstate },
    { "?exceptions@ios_base@std@@QEBAHXZ", (void *)tt_ios_base_exceptions_get }, { "?flags@ios_base@std@@QEBAHXZ", (void *)tt_ios_base_flags_get },
    { "?flags@ios_base@std@@QEAAHH@Z", (void *)tt_ios_base_flags }, { "?setf@ios_base@std@@QEAAHH@Z", (void *)tt_ios_base_setf },
    { "?setf@ios_base@std@@QEAAHHH@Z", (void *)tt_ios_base_setf_mask }, { "?unsetf@ios_base@std@@QEAAXH@Z", (void *)tt_ios_base_unsetf },
    { "?precision@ios_base@std@@QEBA_JXZ", (void *)tt_ios_base_precision_get }, { "?precision@ios_base@std@@QEAA_J_J@Z", (void *)tt_ios_base_precision },
    { "?width@ios_base@std@@QEBA_JXZ", (void *)tt_ios_base_width_get }, { "?width@ios_base@std@@QEAA_J_J@Z", (void *)tt_ios_base_width },
    { "?getloc@ios_base@std@@QEBA?AVlocale@2@XZ", (void *)tt_ios_base_getloc }, { "?imbue@ios_base@std@@QEAA?AVlocale@2@AEBV32@@Z", (void *)tt_ios_base_imbue },
    { "?iword@ios_base@std@@QEAAAEAJH@Z", (void *)tt_ios_base_iword }, { "?pword@ios_base@std@@QEAAAEAPEAXH@Z", (void *)tt_ios_base_pword },
    { "?register_callback@ios_base@std@@QEAAXP6AXW4event@12@AEAV12@H@ZH@Z", (void *)tt_ios_base_register_callback },
    { "?swap@ios_base@std@@QEAAXAEAV12@@Z", (void *)tt_ios_base_swap }, { "?sync_with_stdio@ios_base@std@@SA_N_N@Z", (void *)tt_ios_base_sync_with_stdio },
    { "?xalloc@ios_base@std@@SAHXZ", (void *)tt_ios_base_xalloc },
    { "??0Init@ios_base@std@@QEAA@XZ", (void *)tt_Init_ctor }, { "??1Init@ios_base@std@@QEAA@XZ", (void *)tt_Init_dtor },
    { "??4Init@ios_base@std@@QEAAAEAV012@AEBV012@@Z", (void *)tt_Init_assign }, { "?_Init_cnt@Init@ios_base@std@@0HA", (void *)&tt_Init_cnt },
    { "?_Init_cnt_func@Init@ios_base@std@@CAAEAHXZ", (void *)tt_Init_cnt_func }, { "?_Init_ctor@Init@ios_base@std@@CAXPEAV123@@Z", (void *)tt_Init_ctor_static },
    { "?_Init_dtor@Init@ios_base@std@@CAXPEAV123@@Z", (void *)tt_Init_dtor_static },
    { "??0_Winit@std@@QEAA@XZ", (void *)tt_Winit_ctor }, { "??1_Winit@std@@QEAA@XZ", (void *)tt_Winit_dtor },
    { "??4_Winit@std@@QEAAAEAV01@AEBV01@@Z", (void *)tt_Init_assign }, { "?_Init_cnt@_Winit@std@@0HA", (void *)&tt_Winit_cnt },
    { "??0_UShinit@std@@QEAA@XZ", (void *)tt_UShinit_ctor }, { "??1_UShinit@std@@QEAA@XZ", (void *)tt_UShinit_dtor },
    { "??4_UShinit@std@@QEAAAEAV01@AEBV01@@Z", (void *)tt_Init_assign }, { "?_Init_cnt@_UShinit@std@@0HA", (void *)&tt_UShinit_cnt },
    /* standard streams */
    { "?cout@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", (void *)&tt_cout }, { "?cin@std@@3V?$basic_istream@DU?$char_traits@D@std@@@1@A", (void *)&tt_cin },
    { "?cerr@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", (void *)&tt_cerr }, { "?clog@std@@3V?$basic_ostream@DU?$char_traits@D@std@@@1@A", (void *)&tt_clog },
    { "?wcout@std@@3V?$basic_ostream@_WU?$char_traits@_W@std@@@1@A", (void *)&tt_wcout }, { "?wcin@std@@3V?$basic_istream@_WU?$char_traits@_W@std@@@1@A", (void *)&tt_wcin },
    { "?wcerr@std@@3V?$basic_ostream@_WU?$char_traits@_W@std@@@1@A", (void *)&tt_wcerr }, { "?wclog@std@@3V?$basic_ostream@_WU?$char_traits@_W@std@@@1@A", (void *)&tt_wclog },
    { "?wcout@std@@3V?$basic_ostream@GU?$char_traits@G@std@@@1@A", (void *)&tt_uscout }, { "?wcin@std@@3V?$basic_istream@GU?$char_traits@G@std@@@1@A", (void *)&tt_uscin },
    { "?wcerr@std@@3V?$basic_ostream@GU?$char_traits@G@std@@@1@A", (void *)&tt_uscerr }, { "?wclog@std@@3V?$basic_ostream@GU?$char_traits@G@std@@@1@A", (void *)&tt_usclog },
    { "?_Ptr_cout@std@@3PEAV?$basic_ostream@DU?$char_traits@D@std@@@1@EA", (void *)&tt_Ptr_cout }, { "?_Ptr_cin@std@@3PEAV?$basic_istream@DU?$char_traits@D@std@@@1@EA", (void *)&tt_Ptr_cin },
    { "?_Ptr_cerr@std@@3PEAV?$basic_ostream@DU?$char_traits@D@std@@@1@EA", (void *)&tt_Ptr_cerr }, { "?_Ptr_clog@std@@3PEAV?$basic_ostream@DU?$char_traits@D@std@@@1@EA", (void *)&tt_Ptr_clog },
    { "?_Ptr_wcout@std@@3PEAV?$basic_ostream@_WU?$char_traits@_W@std@@@1@EA", (void *)&tt_Ptr_wcout }, { "?_Ptr_wcin@std@@3PEAV?$basic_istream@_WU?$char_traits@_W@std@@@1@EA", (void *)&tt_Ptr_wcin },
    { "?_Ptr_wcerr@std@@3PEAV?$basic_ostream@_WU?$char_traits@_W@std@@@1@EA", (void *)&tt_Ptr_wcerr }, { "?_Ptr_wclog@std@@3PEAV?$basic_ostream@_WU?$char_traits@_W@std@@@1@EA", (void *)&tt_Ptr_wclog },
    { "?_Ptr_wcout@std@@3PEAV?$basic_ostream@GU?$char_traits@G@std@@@1@EA", (void *)&tt_Ptr_uscout }, { "?_Ptr_wcin@std@@3PEAV?$basic_istream@GU?$char_traits@G@std@@@1@EA", (void *)&tt_Ptr_uscin },
    { "?_Ptr_wcerr@std@@3PEAV?$basic_ostream@GU?$char_traits@G@std@@@1@EA", (void *)&tt_Ptr_uscerr }, { "?_Ptr_wclog@std@@3PEAV?$basic_ostream@GU?$char_traits@G@std@@@1@EA", (void *)&tt_Ptr_usclog },
    { "?_Fiopen@std@@YAPEAU_iobuf@@PEBDHH@Z", (void *)tt_Fiopen<char> }, { "?_Fiopen@std@@YAPEAU_iobuf@@PEB_WHH@Z", (void *)tt_Fiopen<char16_t> },
    { "?_Fiopen@std@@YAPEAU_iobuf@@PEBGHH@Z", (void *)tt_Fiopen<uint16_t> })

TT_EXPORTS("msvcp140", msvcp_streambuf,
    X3("??0" SB "IEAA@XZ", sb_ctor), X3("??0" SB "IEAA@AEBV01@@Z", sb_copy), X3("??0" SB "IEAA@W4_Uninitialized@1@@Z", sb_ctor_uninit),
    X3("??1" SB "UEAA@XZ", sb_dtor), X3("??4" SB "IEAAAEAV01@AEBV01@@Z", sb_assign), X3("?swap@" SB "IEAAXAEAV12@@Z", sb_swap),
    { "??_7?$basic_streambuf@DU?$char_traits@D@std@@@std@@6B@", (void *)&sb_class<char>::vtable[1] },
    { "??_7?$basic_streambuf@_WU?$char_traits@_W@std@@@std@@6B@", (void *)&sb_class<char16_t>::vtable[1] },
    { "??_7?$basic_streambuf@GU?$char_traits@G@std@@@std@@6B@", (void *)&sb_class<uint16_t>::vtable[1] },
    X3("?_Gnavail@" SB "IEBA_JXZ", sb_Gnavail), X3("?_Gndec@" SB "IEAAPEA#XZ", sb_Gndec), X3("?_Gninc@" SB "IEAAPEA#XZ", sb_Gninc),
    X3("?_Gnpreinc@" SB "IEAAPEA#XZ", sb_Gnpreinc), X3("?_Init@" SB "IEAAXPEAPEA#0PEAH001@Z", sb_Init_ext), X3("?_Init@" SB "IEAAXXZ", sb_Init),
    X3("?_Lock@" SB "UEAAXXZ", sb_Lock), X3("?_Unlock@" SB "UEAAXXZ", sb_Unlock), X3("?_Pnavail@" SB "IEBA_JXZ", sb_Pnavail),
    X3("?_Pninc@" SB "IEAAPEA#XZ", sb_Pninc), X3("?eback@" SB "IEBAPEA#XZ", sb_eback_), X3("?egptr@" SB "IEBAPEA#XZ", sb_egptr_),
    X3("?epptr@" SB "IEBAPEA#XZ", sb_epptr_), X3("?gptr@" SB "IEBAPEA#XZ", sb_gptr_), X3("?pbase@" SB "IEBAPEA#XZ", sb_pbase_),
    X3("?pptr@" SB "IEBAPEA#XZ", sb_pptr_), X3("?gbump@" SB "IEAAXH@Z", sb_gbump), X3("?pbump@" SB "IEAAXH@Z", sb_pbump),
    X3("?setg@" SB "IEAAXPEA#00@Z", sb_setg_), X3("?setp@" SB "IEAAXPEA#00@Z", sb_setp3_), X3("?setp@" SB "IEAAXPEA#0@Z", sb_setp_),
    X3("?getloc@" SB "QEBA?AVlocale@2@XZ", sb_getloc), X3("?pubimbue@" SB "QEAA?AVlocale@2@AEBV32@@Z", sb_pubimbue),
    X3("?imbue@" SB "MEAAXAEBVlocale@2@@Z", sb_imbue), X3("?in_avail@" SB "QEAA_JXZ", sb_in_avail),
    X3("?overflow@" SB "MEAA%%@Z", sb_overflow), X3("?pbackfail@" SB "MEAA%%@Z", sb_pbackfail), X3("?showmanyc@" SB "MEAA_JXZ", sb_showmanyc),
    X3("?underflow@" SB "MEAA%XZ", sb_underflow), X3("?uflow@" SB "MEAA%XZ", sb_uflow), X3("?xsgetn@" SB "MEAA_JPEA#_J@Z", sb_xsgetn),
    X3("?xsputn@" SB "MEAA_JPEB#_J@Z", sb_xsputn), X3("?seekoff@" SB "MEAA" FPOS "_JHH@Z", sb_seekoff), X3("?seekpos@" SB "MEAA" FPOS "V32@H@Z", sb_seekpos),
    X3("?setbuf@" SB "MEAAPEAV12@PEA#_J@Z", sb_setbuf), X3("?sync@" SB "MEAAHXZ", sb_sync),
    X3("?pubseekoff@" SB "QEAA" FPOS "_JHH@Z", sb_pubseekoff), X3("?pubseekoff@" SB "QEAA" FPOS "_JII@Z", sb_pubseekoff_old),
    X3("?pubseekpos@" SB "QEAA" FPOS "V32@H@Z", sb_pubseekpos), X3("?pubseekpos@" SB "QEAA" FPOS "V32@I@Z", sb_pubseekpos_old),
    X3("?pubsetbuf@" SB "QEAAPEAV12@PEA#_J@Z", sb_pubsetbuf), X3("?pubsync@" SB "QEAAHXZ", sb_pubsync_), X3("?sbumpc@" SB "QEAA%XZ", sb_sbumpc_),
    X3("?sgetc@" SB "QEAA%XZ", sb_sgetc_), X3("?sgetn@" SB "QEAA_JPEA#_J@Z", sb_sgetn_), X3("?snextc@" SB "QEAA%XZ", sb_snextc_),
    X3("?sputbackc@" SB "QEAA%#@Z", sb_sputbackc), X3("?sputc@" SB "QEAA%#@Z", sb_sputc_), X3("?sputn@" SB "QEAA_JPEB#_J@Z", sb_sputn_),
    X3("?stossc@" SB "QEAAXXZ", sb_stossc), X3("?sungetc@" SB "QEAA%XZ", sb_sungetc))

TT_EXPORTS("msvcp140", msvcp_ios_streams,
    /* basic_ios */
    X3("??0" BI "IEAA@XZ", bios_ctor_default), X3("??0" BI "QEAA@PEAV" SB1 "@Z", bios_ctor), X3("??1" BI "UEAA@XZ", bios_dtor),
    { "??_7?$basic_ios@DU?$char_traits@D@std@@@std@@6B@", (void *)&bios_class<char>::vtable[1] },
    { "??_7?$basic_ios@_WU?$char_traits@_W@std@@@std@@6B@", (void *)&bios_class<char16_t>::vtable[1] },
    { "??_7?$basic_ios@GU?$char_traits@G@std@@@std@@6B@", (void *)&bios_class<uint16_t>::vtable[1] },
    X3("?fill@" BI "QEAA##@Z", bios_fill), X3("?fill@" BI "QEBA#XZ", bios_fill_get), X3("?imbue@" BI "QEAA?AVlocale@2@AEBV32@@Z", bios_imbue),
    X3("?init@" BI "IEAAXPEAV" SB2 "_N@Z", bios_init), X3("?move@" BI "QEAAX$$QEAV12@@Z", bios_move), X3("?move@" BI "QEAAXAEAV12@@Z", bios_move),
    X3("?narrow@" BI "QEBAD#D@Z", bios_narrow), X3("?rdbuf@" BI "QEBAPEAV" SB2 "XZ", bios_rdbuf_get),
    X3("?set_rdbuf@" BI "QEAAXPEAV" SB2 "@Z", bios_set_rdbuf), X3("?swap@" BI "QEAAXAEAV12@@Z", bios_swap),
    X3("?tie@" BI "QEAAPEAV?$basic_ostream@#U?$char_traits@#@std@@@2@PEAV32@@Z", bios_tie), X3("?tie@" BI "QEBAPEAV?$basic_ostream@#U?$char_traits@#@std@@@2@XZ", bios_tie_get),
    X3("?widen@" BI "QEBA#D@Z", bios_widen),
    /* basic_ostream */
    X3("??0" OS "QEAA@PEAV" SB1 "_N@Z", os_ctor), X3("??0" OS "QEAA@W4_Uninitialized@1@_N@Z", os_ctor_uninit), X3("??0" OS "IEAA@$$QEAV01@@Z", os_ctor_move),
    X3("??1" OS "UEAA@XZ", os_dtor), X3("??_D" OS "QEAAXXZ", os_vbase_dtor), X3("??4" OS "IEAAAEAV01@$$QEAV01@@Z", os_assign_move),
    X3("?swap@" OS "IEAAXAEAV12@@Z", os_swap),
    X3("??6" OS "QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z", os_shl_func_os), X3("??6" OS "QEAAAEAV01@P6AAEAV?$basic_ios@#U?$char_traits@#@std@@@1@AEAV21@@Z@Z", os_shl_func_ios),
    X3("??6" OS "QEAAAEAV01@P6AAEAVios_base@1@AEAV21@@Z@Z", os_shl_func_ios),
    { "??_7?$basic_ostream@DU?$char_traits@D@std@@@std@@6B@", (void *)&stream_classes<char>::os_vtable[1] },
    { "??_7?$basic_ostream@_WU?$char_traits@_W@std@@@std@@6B@", (void *)&stream_classes<char16_t>::os_vtable[1] },
    { "??_7?$basic_ostream@GU?$char_traits@G@std@@@std@@6B@", (void *)&stream_classes<uint16_t>::os_vtable[1] },
    { "??_8?$basic_ostream@DU?$char_traits@D@std@@@std@@7B@", (void *)ostream_vbtable }, { "??_8?$basic_ostream@_WU?$char_traits@_W@std@@@std@@7B@", (void *)ostream_vbtable },
    { "??_8?$basic_ostream@GU?$char_traits@G@std@@@std@@7B@", (void *)ostream_vbtable },
    /* basic_istream */
    X3("??0" IS "QEAA@PEAV" SB1 "_N1@Z", is_ctor_noinit), X3("??0" IS "QEAA@PEAV" SB1 "_N@Z", is_ctor), X3("??0" IS "QEAA@W4_Uninitialized@1@@Z", is_ctor_uninit),
    X3("??0" IS "IEAA@$$QEAV01@@Z", is_ctor_move), X3("??1" IS "UEAA@XZ", is_dtor), X3("??_D" IS "QEAAXXZ", is_vbase_dtor),
    X3("??4" IS "IEAAAEAV01@$$QEAV01@@Z", is_assign_move), X3("?swap@" IS "IEAAXAEAV12@@Z", is_swap), X3("?gcount@" IS "QEBA_JXZ", is_gcount),
    X3("?isfx@" IS "QEAAXXZ", is_isfx), X3("??5" IS "QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z", is_shr_func_is),
    X3("??5" IS "QEAAAEAV01@P6AAEAV?$basic_ios@#U?$char_traits@#@std@@@1@AEAV21@@Z@Z", is_shr_func_ios),
    X3("??5" IS "QEAAAEAV01@P6AAEAVios_base@1@AEAV21@@Z@Z", is_shr_func_ios),
    { "??_7?$basic_istream@DU?$char_traits@D@std@@@std@@6B@", (void *)&stream_classes<char>::is_vtable[1] },
    { "??_7?$basic_istream@_WU?$char_traits@_W@std@@@std@@6B@", (void *)&stream_classes<char16_t>::is_vtable[1] },
    { "??_7?$basic_istream@GU?$char_traits@G@std@@@std@@6B@", (void *)&stream_classes<uint16_t>::is_vtable[1] },
    { "??_8?$basic_istream@DU?$char_traits@D@std@@@std@@7B@", (void *)istream_vbtable }, { "??_8?$basic_istream@_WU?$char_traits@_W@std@@@std@@7B@", (void *)istream_vbtable },
    { "??_8?$basic_istream@GU?$char_traits@G@std@@@std@@7B@", (void *)istream_vbtable },
    /* basic_iostream */
    X3("??0" IO "QEAA@PEAV" SB1 "@Z", ios_ctor), X3("??0" IO "IEAA@$$QEAV01@@Z", ios_ctor_move), X3("??1" IO "UEAA@XZ", ios_dtor),
    X3("??_D" IO "QEAAXXZ", ios_vbase_dtor), X3("??4" IO "IEAAAEAV01@$$QEAV01@@Z", ios_assign_move), X3("?swap@" IO "IEAAXAEAV12@@Z", ios_swap),
    { "??_7?$basic_iostream@DU?$char_traits@D@std@@@std@@6B@", (void *)&stream_classes<char>::ios_vtable[1] },
    { "??_7?$basic_iostream@_WU?$char_traits@_W@std@@@std@@6B@", (void *)&stream_classes<char16_t>::ios_vtable[1] },
    { "??_7?$basic_iostream@GU?$char_traits@G@std@@@std@@6B@", (void *)&stream_classes<uint16_t>::ios_vtable[1] },
    { "??_8?$basic_iostream@DU?$char_traits@D@std@@@std@@7B?$basic_istream@DU?$char_traits@D@std@@@1@@", (void *)iostream_vbtable_i },
    { "??_8?$basic_iostream@DU?$char_traits@D@std@@@std@@7B?$basic_ostream@DU?$char_traits@D@std@@@1@@", (void *)iostream_vbtable_o },
    { "??_8?$basic_iostream@_WU?$char_traits@_W@std@@@std@@7B?$basic_istream@_WU?$char_traits@_W@std@@@1@@", (void *)iostream_vbtable_i },
    { "??_8?$basic_iostream@_WU?$char_traits@_W@std@@@std@@7B?$basic_ostream@_WU?$char_traits@_W@std@@@1@@", (void *)iostream_vbtable_o },
    { "??_8?$basic_iostream@GU?$char_traits@G@std@@@std@@7B?$basic_istream@GU?$char_traits@G@std@@@1@@", (void *)iostream_vbtable_i },
    { "??_8?$basic_iostream@GU?$char_traits@G@std@@@std@@7B?$basic_ostream@GU?$char_traits@G@std@@@1@@", (void *)iostream_vbtable_o })

#define TG "?$time_get@#V?$istreambuf_iterator@#U?$char_traits@#@std@@@std@@@std@@"
#define TGI "?AV?$istreambuf_iterator@#U?$char_traits@#@std@@@2@V32@0AEAVios_base@2@AEAHPEAUtm@@"
TT_EXPORTS("msvcp140", msvcp_timeget,
    X3("??0" TG "QEAA@AEBV_Locinfo@1@_K@Z", time_get_ctor_locinfo), X3("??0" TG "QEAA@_K@Z", time_get_ctor), X3("??0" TG "IEAA@PEBD_K@Z", time_get_ctor_name),
    X3("??_F" TG "QEAAXXZ", time_get_ctor_default), X3("??1" TG "MEAA@XZ", time_get_dtor), X3("?_Init@" TG "IEAAXAEBV_Locinfo@2@@Z", time_get_Init),
    X3("?_Tidy@" TG "AEAAXXZ", time_get_Tidy), X3("?_Getcat@" TG "SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", time_get_Getcat),
    { MSVCP_N("??_7" TG "6B@", 0), (void *)&time_get_class<char>::vtable[1] }, { MSVCP_N("??_7" TG "6B@", 1), (void *)&time_get_class<char16_t>::vtable[1] },
    { MSVCP_N("??_7" TG "6B@", 2), (void *)&time_get_class<uint16_t>::vtable[1] },
    { MSVCP_N("?id@" TG "2V0locale@2@A", 0), (void *)&time_get_class<char>::id }, { MSVCP_N("?id@" TG "2V0locale@2@A", 1), (void *)&time_get_class<char16_t>::id },
    { MSVCP_N("?id@" TG "2V0locale@2@A", 2), (void *)&time_get_class<uint16_t>::id },
    X3("?date_order@" TG "QEBA?AW4dateorder@time_base@2@XZ", time_get_date_order), X3("?do_date_order@" TG "MEBA?AW4dateorder@time_base@2@XZ", time_get_do_date_order),
    X3("?do_get@" TG "MEBA" TGI "DD@Z", time_get_do_get), X3("?get@" TG "QEBA" TGI "DD@Z", time_get_get_spec),
    X3("?do_get_date@" TG "MEBA" TGI "@Z", time_get_do_get_date), X3("?do_get_time@" TG "MEBA" TGI "@Z", time_get_do_get_time),
    X3("?do_get_weekday@" TG "MEBA" TGI "@Z", time_get_do_get_weekday), X3("?do_get_monthname@" TG "MEBA" TGI "@Z", time_get_do_get_monthname),
    X3("?do_get_year@" TG "MEBA" TGI "@Z", time_get_do_get_year), X3("?get_date@" TG "QEBA" TGI "@Z", time_get_get_date),
    X3("?get_time@" TG "QEBA" TGI "@Z", time_get_get_time), X3("?get_weekday@" TG "QEBA" TGI "@Z", time_get_get_weekday),
    X3("?get_monthname@" TG "QEBA" TGI "@Z", time_get_get_monthname), X3("?get_year@" TG "QEBA" TGI "@Z", time_get_get_year),
    { MSVCP_N("?get@" TG "QEBA" TGI "PEBD4@Z", 0), (void *)time_get_get_format<char> },
    { MSVCP_N("?get@" TG "QEBA" TGI "PEB_W4@Z", 1), (void *)time_get_get_format<char16_t> },
    { MSVCP_N("?get@" TG "QEBA" TGI "PEBG4@Z", 2), (void *)time_get_get_format<uint16_t> },
    X3("?_Getfmt@" TG "IEBA" TGI "PEBD@Z", time_get_Getfmt),
    X3("?_Getint@" TG "AEBAHAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@2@0HHAEAHAEBV?$ctype@#@2@@Z", time_get_Getint))

#define TP "?$time_put@#V?$ostreambuf_iterator@#U?$char_traits@#@std@@@std@@@std@@"
#define TPI "?AV?$ostreambuf_iterator@#U?$char_traits@#@std@@@2@V32@AEAVios_base@2@#PEBUtm@@"
TT_EXPORTS("msvcp140", msvcp_timeput,
    X3("??0" TP "QEAA@AEBV_Locinfo@1@_K@Z", time_put_ctor_locinfo), X3("??0" TP "QEAA@_K@Z", time_put_ctor), X3("??_F" TP "QEAAXXZ", time_put_ctor_default),
    X3("??1" TP "MEAA@XZ", time_put_dtor), X3("?_Init@" TP "IEAAXAEBV_Locinfo@2@@Z", time_put_Init),
    X3("?_Getcat@" TP "SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", time_put_Getcat),
    { MSVCP_N("??_7" TP "6B@", 0), (void *)&time_put_class<char>::vtable[1] }, { MSVCP_N("??_7" TP "6B@", 1), (void *)&time_put_class<char16_t>::vtable[1] },
    { MSVCP_N("??_7" TP "6B@", 2), (void *)&time_put_class<uint16_t>::vtable[1] },
    { MSVCP_N("?id@" TP "2V0locale@2@A", 0), (void *)&time_put_class<char>::id }, { MSVCP_N("?id@" TP "2V0locale@2@A", 1), (void *)&time_put_class<char16_t>::id },
    { MSVCP_N("?id@" TP "2V0locale@2@A", 2), (void *)&time_put_class<uint16_t>::id },
    X3("?do_put@" TP "MEBA" TPI "DD@Z", time_put_do_put), X3("?put@" TP "QEBA" TPI "DD@Z", time_put_put),
    /* the wide element type is a two-character code: one more back reference before the pattern pointers */
    { MSVCP_N("?put@" TP "QEBA" TPI "PEBD3@Z", 0), (void *)time_put_put_pattern<char> },
    { MSVCP_N("?put@" TP "QEBA" TPI "PEB_W4@Z", 1), (void *)time_put_put_pattern<char16_t> },
    { MSVCP_N("?put@" TP "QEBA" TPI "PEBG3@Z", 2), (void *)time_put_put_pattern<uint16_t> },
    { MSVCP_N("??0" TP "IEAA@PEBD_K@Z", 1), (void *)time_put_ctor_name<char16_t> }, { MSVCP_N("??0" TP "IEAA@PEBD_K@Z", 2), (void *)time_put_ctor_name<uint16_t> })

TT_EXPORTS("msvcp140", msvcp_numfacets,
    X3("?_Ffmt@" NP "AEBAPEADPEADDH@Z", num_put_Ffmt), X3("?_Ifmt@" NP "AEBAPEADPEADPEBDH@Z", num_put_Ifmt),
    X3("?_Fput@" NP "AEBA?AV?$ostreambuf_iterator@#U?$char_traits@#@std@@@2@V32@AEAVios_base@2@#PEBD_K@Z", num_put_Fput),
    X3("?_Iput@" NP "AEBA?AV?$ostreambuf_iterator@#U?$char_traits@#@std@@@2@V32@AEAVios_base@2@#PEAD_K@Z", num_put_Iput),
    X3("?_Put@" NP "AEBA?AV?$ostreambuf_iterator@#U?$char_traits@#@std@@@2@V32@PEB#_K@Z", num_put_Put),
    X3("?_Rep@" NP "AEBA?AV?$ostreambuf_iterator@#U?$char_traits@#@std@@@2@V32@#_K@Z", num_put_Rep),
    X3("?_Getifld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@2@1HAEBVlocale@2@@Z", num_get_Getifld),
    X3("?_Getffld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@2@1AEAVios_base@2@PEAH@Z", num_get_Getffld),
    X3("?_Getffldx@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@2@1AEAVios_base@2@PEAH@Z", num_get_Getffld),
    { MSVCP_N("?_Src@?1??_Getifld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1HAEBVlocale@3@@Z@4QBDB", 0), (void *)src_getifld },
    { MSVCP_N("?_Src@?1??_Getifld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1HAEBVlocale@3@@Z@4QBDB", 1), (void *)src_getifld },
    { MSVCP_N("?_Src@?1??_Getifld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1HAEBVlocale@3@@Z@4QBDB", 2), (void *)src_getifld },
    { MSVCP_N("?_Src@?1??_Getffld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1AEAVios_base@3@PEAH@Z@4QBDB", 0), (void *)src_getffld },
    { MSVCP_N("?_Src@?1??_Getffld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1AEAVios_base@3@PEAH@Z@4QBDB", 1), (void *)src_getffld },
    { MSVCP_N("?_Src@?1??_Getffld@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1AEAVios_base@3@PEAH@Z@4QBDB", 2), (void *)src_getffld },
    { MSVCP_N("?_Src@?1??_Getffldx@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1AEAVios_base@3@PEAH@Z@4QBDB", 0), (void *)src_getffldx },
    { MSVCP_N("?_Src@?1??_Getffldx@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1AEAVios_base@3@PEAH@Z@4QBDB", 1), (void *)src_getffldx },
    { MSVCP_N("?_Src@?1??_Getffldx@" NG "AEBAHPEADAEAV?$istreambuf_iterator@#U?$char_traits@#@std@@@3@1AEAVios_base@3@PEAH@Z@4QBDB", 2), (void *)src_getffldx },
    X3("??0" NP "QEAA@AEBV_Locinfo@1@_K@Z", num_put_ctor_locinfo), X3("??0" NP "QEAA@_K@Z", num_put_ctor), X3("??_F" NP "QEAAXXZ", num_put_ctor_default),
    X3("??1" NP "MEAA@XZ", num_put_dtor), X3("?_Init@" NP "IEAAXAEBV_Locinfo@2@@Z", num_put_Init),
    X3("?_Getcat@" NP "SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", num_put_Getcat),
    { MSVCP_N("??_7" NP "6B@", 0), (void *)&num_put_class<char>::vtable[1] }, { MSVCP_N("??_7" NP "6B@", 1), (void *)&num_put_class<char16_t>::vtable[1] },
    { MSVCP_N("??_7" NP "6B@", 2), (void *)&num_put_class<uint16_t>::vtable[1] },
    { MSVCP_N("?id@" NP "2V0locale@2@A", 0), (void *)&num_put_id<char> }, { MSVCP_N("?id@" NP "2V0locale@2@A", 1), (void *)&num_put_id<char16_t> },
    { MSVCP_N("?id@" NP "2V0locale@2@A", 2), (void *)&num_put_id<uint16_t> },
    X3("?put@" NP "QEBA" NPI "J@Z", num_put_put_long), X3("?put@" NP "QEBA" NPI "K@Z", num_put_put_ulong),
    X3("?put@" NP "QEBA" NPI "_J@Z", num_put_put_int64), X3("?put@" NP "QEBA" NPI "_K@Z", num_put_put_uint64),
    X3("?put@" NP "QEBA" NPI "N@Z", num_put_put_double), X3("?put@" NP "QEBA" NPI "O@Z", num_put_put_ldouble),
    X3("?put@" NP "QEBA" NPI "PEBX@Z", num_put_put_ptr), X3("?put@" NP "QEBA" NPI "_N@Z", num_put_put_bool),
    X3("?do_put@" NP "MEBA" NPI "J@Z", num_put_do_put_long), X3("?do_put@" NP "MEBA" NPI "K@Z", num_put_do_put_ulong),
    X3("?do_put@" NP "MEBA" NPI "_J@Z", num_put_do_put_int64), X3("?do_put@" NP "MEBA" NPI "_K@Z", num_put_do_put_uint64),
    X3("?do_put@" NP "MEBA" NPI "N@Z", num_put_do_put_double), X3("?do_put@" NP "MEBA" NPI "O@Z", num_put_do_put_ldouble),
    X3("?do_put@" NP "MEBA" NPI "PEBX@Z", num_put_do_put_ptr), X3("?do_put@" NP "MEBA" NPI "_N@Z", num_put_do_put_bool),
    X3("??0" NG "QEAA@AEBV_Locinfo@1@_K@Z", num_get_ctor_locinfo), X3("??0" NG "QEAA@_K@Z", num_get_ctor), X3("??_F" NG "QEAAXXZ", num_get_ctor_default),
    X3("??1" NG "MEAA@XZ", num_get_dtor), X3("?_Init@" NG "IEAAXAEBV_Locinfo@2@@Z", num_get_Init),
    X3("?_Getcat@" NG "SA_KPEAPEBVfacet@locale@2@PEBV42@@Z", num_get_Getcat),
    { MSVCP_N("??_7" NG "6B@", 0), (void *)&num_get_class<char>::vtable[1] }, { MSVCP_N("??_7" NG "6B@", 1), (void *)&num_get_class<char16_t>::vtable[1] },
    { MSVCP_N("??_7" NG "6B@", 2), (void *)&num_get_class<uint16_t>::vtable[1] },
    { MSVCP_N("?id@" NG "2V0locale@2@A", 0), (void *)&num_get_id<char> }, { MSVCP_N("?id@" NG "2V0locale@2@A", 1), (void *)&num_get_id<char16_t> },
    { MSVCP_N("?id@" NG "2V0locale@2@A", 2), (void *)&num_get_id<uint16_t> },
    X3("?get@" NG "QEBA" NGI "G@Z", num_get_get_ushort), X3("?get@" NG "QEBA" NGI "I@Z", num_get_get_uint), X3("?get@" NG "QEBA" NGI "J@Z", num_get_get_long),
    X3("?get@" NG "QEBA" NGI "K@Z", num_get_get_ulong), X3("?get@" NG "QEBA" NGI "M@Z", num_get_get_float), X3("?get@" NG "QEBA" NGI "N@Z", num_get_get_double),
    X3("?get@" NG "QEBA" NGI "O@Z", num_get_get_ldouble), X3("?get@" NG "QEBA" NGI "PEAX@Z", num_get_get_void), X3("?get@" NG "QEBA" NGI "_J@Z", num_get_get_int64),
    X3("?get@" NG "QEBA" NGI "_K@Z", num_get_get_uint64), X3("?get@" NG "QEBA" NGI "_N@Z", num_get_get_bool),
    X3("?do_get@" NG "MEBA" NGI "G@Z", num_get_do_get_ushort), X3("?do_get@" NG "MEBA" NGI "I@Z", num_get_do_get_uint), X3("?do_get@" NG "MEBA" NGI "J@Z", num_get_do_get_long),
    X3("?do_get@" NG "MEBA" NGI "K@Z", num_get_do_get_ulong), X3("?do_get@" NG "MEBA" NGI "M@Z", num_get_do_get_float), X3("?do_get@" NG "MEBA" NGI "N@Z", num_get_do_get_double),
    X3("?do_get@" NG "MEBA" NGI "O@Z", num_get_do_get_ldouble), X3("?do_get@" NG "MEBA" NGI "PEAX@Z", num_get_do_get_void), X3("?do_get@" NG "MEBA" NGI "_J@Z", num_get_do_get_int64),
    X3("?do_get@" NG "MEBA" NGI "_K@Z", num_get_do_get_uint64), X3("?do_get@" NG "MEBA" NGI "_N@Z", num_get_do_get_bool))
#endif
