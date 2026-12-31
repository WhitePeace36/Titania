/*
 * oleaut32: complete VARIANT conversion matrix (Var<Dst>From<Src>), exact 96-bit DECIMAL and
 * 64-bit CURRENCY arithmetic, VARIANT arithmetic/bitwise/comparison/concat operations,
 * VarParseNumFromStr / VarNumFromParseNum, BstrFromVector / VectorFromBstr, and SetOaNoCache.
 *
 * Follows Windows Automation semantics:
 *  - Banker's rounding (round half to even) on float/double/CY/DECIMAL -> integer conversions.
 *  - Exact 96-bit / 192-bit limb arithmetic for DECIMAL and 128-bit intermediates for CURRENCY.
 *  - VT_BYREF dereferencing and VT_DISPATCH DISPID_VALUE default-property evaluation.
 *  - Exact VT_NULL propagation and DISP_E_OVERFLOW / DISP_E_DIVBYZERO / DISP_E_TYPEMISMATCH errors.
 */
#include "oaidl.h"
#include "nls.h"
#include "util/oleaut_decl.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/fp_mask.h"
#include "util/decimal_digits.h"
#include "util/unwind_undo.h"
#include "util/unwind_lock.h"
#include <new>
#include <locale.h>
#include <math.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>
#include <algorithm>
#include <string>

#ifndef DISP_E_DIVBYZERO
#define DISP_E_DIVBYZERO ((HRESULT)0x80020012)
#endif
#ifndef VARCMP_LT
#define VARCMP_LT   0
#define VARCMP_EQ   1
#define VARCMP_GT   2
#define VARCMP_NULL 3
#endif
#ifndef VARIANT_ALPHABOOL
#define VARIANT_ALPHABOOL   0x0002
#endif
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif

namespace {
static TT_COLD_FN uintptr_t oa_var_resolve_cold(uintptr_t dll, uintptr_t name)
{
    if (!dll || !name) return 0;
    return (uintptr_t)tt_builtin_lookup((const char *)dll, (const char *)name);
}
template <class F> static inline __attribute__((always_inline)) F oa_var_cached(void **slot, const char *dll, const char *name)
{
    void *p = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (__builtin_expect(!p, 0)) {
        p = (void *)TT_COLD_CALL(oa_var_resolve_cold, (uintptr_t)dll, (uintptr_t)name);
        if (p) __atomic_store_n(slot, p, __ATOMIC_RELEASE);
    }
    return (F)p;
}
static inline __attribute__((always_inline)) bool oa_vt_valid_inline(VARTYPE vt)
{
    VARTYPE b = vt & VT_TYPEMASK;
    if (vt & (VT_VECTOR | VT_RESERVED)) return false;
    if (b == 15 || !(b < VT_VOID || b == VT_RECORD || b == VT_CLSID)) return false;
    return !((vt & (VT_BYREF | VT_ARRAY)) && b <= VT_NULL);
}
static inline __attribute__((always_inline)) double oa_trunc_r8(double x)
{
    if (!(x > -4503599627370496.0 && x < 4503599627370496.0)) return x;
    int64_t i = (int64_t)x;
    return i ? (double)i : (x < 0.0 ? -0.0 : (x == 0.0 ? x : 0.0));
}
static inline __attribute__((always_inline)) double oa_floor_r8(double x)
{
    if (!(x > -4503599627370496.0 && x < 4503599627370496.0)) return x;
    int64_t i = (int64_t)x;
    double d = (double)i;
    return (d > x) ? (double)(i - 1) : (i ? d : (x == 0.0 ? x : 0.0));
}
static inline __attribute__((always_inline)) float oa_trunc_r4(float x)
{
    if (!(x > -8388608.0f && x < 8388608.0f)) return x;
    int32_t i = (int32_t)x;
    return i ? (float)i : (x < 0.0f ? -0.0f : (x == 0.0f ? x : 0.0f));
}
static inline __attribute__((always_inline)) float oa_floor_r4(float x)
{
    if (!(x > -8388608.0f && x < 8388608.0f)) return x;
    int32_t i = (int32_t)x;
    float d = (float)i;
    return (d > x) ? (float)(i - 1) : (i ? d : (x == 0.0f ? x : 0.0f));
}
static WINAPI TT_NOSP bool oa_var_peek_copy(void *dst, const void *src, size_t n)
{
    return tt_peek_copy(dst, src, n);
}
static locale_t oa_var_c_num_loc() noexcept
{
    static const locale_t loc = newlocale(LC_NUMERIC_MASK, "C", (locale_t)0);
    return loc;
}
__attribute__((format(printf, 3, 4)))
static int oa_var_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t c = oa_var_c_num_loc();
    locale_t prev = c ? uselocale(c) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (c && prev) uselocale(prev);
    return n;
}
}
#ifndef VARIANT_LOCALBOOL
#define VARIANT_LOCALBOOL   0x0010
#endif
#ifndef VARIANT_NOUSEROVERRIDE
#define VARIANT_NOUSEROVERRIDE 0x0004
#endif
#ifndef DISPATCH_PROPERTYGET
#define DISPATCH_PROPERTYGET 0x0002
#endif
#ifndef DISPID_VALUE
#define DISPID_VALUE 0
#endif

/* NUMPARSE & NUMPRS_* / VTBIT_* constants (Windows SDK oleauto.h) */
struct NUMPARSE {
    INT cDig;
    ULONG dwInFlags;
    ULONG dwOutFlags;
    INT cchUsed;
    INT nBaseShift;
    INT nPwr10;
};
static_assert(sizeof(NUMPARSE) == 24, "NUMPARSE layout");

enum : ULONG {
    NUMPRS_LEADING_WHITE  = 0x0001,
    NUMPRS_TRAILING_WHITE = 0x0002,
    NUMPRS_LEADING_PLUS   = 0x0004,
    NUMPRS_TRAILING_PLUS  = 0x0008,
    NUMPRS_LEADING_MINUS  = 0x0010,
    NUMPRS_TRAILING_MINUS = 0x0020,
    NUMPRS_HEX_OCT        = 0x0040,
    NUMPRS_PARENS         = 0x0080,
    NUMPRS_DECIMAL        = 0x0100,
    NUMPRS_THOUSANDS      = 0x0200,
    NUMPRS_CURRENCY       = 0x0400,
    NUMPRS_EXPONENT       = 0x0800,
    NUMPRS_USE_ALL        = 0x1000,
    NUMPRS_STD            = 0x1FFF,
    NUMPRS_NEG            = 0x10000,
    NUMPRS_INEXACT        = 0x20000,
};

enum : ULONG {
    VTBIT_I1      = (1u << VT_I1),
    VTBIT_UI1     = (1u << VT_UI1),
    VTBIT_I2      = (1u << VT_I2),
    VTBIT_UI2     = (1u << VT_UI2),
    VTBIT_I4      = (1u << VT_I4),
    VTBIT_UI4     = (1u << VT_UI4),
    VTBIT_I8      = (1u << VT_I8),
    VTBIT_UI8     = (1u << VT_UI8),
    VTBIT_R4      = (1u << VT_R4),
    VTBIT_R8      = (1u << VT_R8),
    VTBIT_CY      = (1u << VT_CY),
    VTBIT_DECIMAL = (1u << VT_DECIMAL),
};

/* Existing oleaut32 entry points declared for direct reuse */
extern "C" {
WINAPI BSTR tt_SysAllocStringByteLen(const char *s, UINT bytes);
WINAPI UINT tt_SysStringByteLen(BSTR s);
WINAPI HRESULT tt_VariantChangeTypeEx(VARIANT *dst, const VARIANT *src, LCID lcid, USHORT flags, VARTYPE vt);
}

WINAPI HRESULT tt_ole_cy_from_r8(double v, CY_ *out);   /* oleaut32_num.cpp */
WINAPI HRESULT tt_ole_dec_from_r8(double v, DECIMAL_ *o);   /* oleaut32_num.cpp */
namespace {

constexpr double DATE_MIN_EXCL = -657435.0;  /* 100-01-01 is -657434.0; -657434.999.. is valid */
constexpr double DATE_MAX_EXCL = 2958466.0;  /* 9999-12-31 23:59:59 is < 2958466.0 */
constexpr int64_t CY_SCALE = 10000;
constexpr double CY_MIN_D = -922337203685477.5808;
constexpr double CY_MAX_D =  922337203685477.5807;

WINAPI TT_NOSP WCHAR get_locale_char(LCID lcid, DWORD lctype, WCHAR fallback)
{
    WCHAR buf[16];
    buf[0] = 0;
    static void *s_gli;
    auto gli = oa_var_cached<int (WINAPI *)(LCID, DWORD, WCHAR *, int)>(&s_gli, "kernel32", "GetLocaleInfoW");
    return (gli && gli(lcid, lctype, buf, 16) > 1) ? buf[0] : fallback;
}

bool is_ws(WCHAR c) { return c == ' ' || c == '\t' || c == '\r' || c == '\n' || c == '\f' || c == '\v' || c == 0x00A0 || c == 0x202F; }

/* Banker's rounding (round half to even) of a finite double */
WINAPI double bank_round(double v)
{
    if (!(v > -4503599627370496.0 && v < 4503599627370496.0)) return v;
    int64_t ip = (int64_t)v;
    double fr = v - (double)ip;
    if (fr > 0.5) return (double)(ip + 1);
    if (fr < -0.5) return (double)(ip - 1);
    if (fr == 0.5) return (ip & 1) ? (double)(ip + 1) : (double)ip;
    if (fr == -0.5) return (ip & 1) ? (double)(ip - 1) : (ip ? (double)ip : -0.0);
    return ip ? (double)ip : (v < 0.0 ? -0.0 : (v == 0.0 ? v : 0.0));
}

/* Safe double -> signed integer [lo, hi] with banker's rounding */
WINAPI HRESULT dbl_to_signed(double v, int64_t lo, int64_t hi, int64_t *out)
{
    if (!isfinite(v)) return DISP_E_OVERFLOW;
    double r = bank_round(v);
    /* For INT64_MAX (9223372036854775807), (double)INT64_MAX rounds up to 2^63 = 9223372036854775808.0 */
    if (hi == INT64_MAX) {
        if (r < -9223372036854775808.0 || r >= 9223372036854775808.0) return DISP_E_OVERFLOW;
        *out = (int64_t)r;
        return S_OK;
    }
    if (r < (double)lo || r > (double)hi) return DISP_E_OVERFLOW;
    *out = (int64_t)r;
    return S_OK;
}

/* Safe double -> unsigned integer [0, hi] with banker's rounding */
WINAPI HRESULT dbl_to_unsigned(double v, uint64_t hi, uint64_t *out)
{
    if (!isfinite(v)) return DISP_E_OVERFLOW;
    double r = bank_round(v);
    if (r < 0.0) return DISP_E_OVERFLOW;
    if (hi == UINT64_MAX) {
        if (r >= 18446744073709551616.0) return DISP_E_OVERFLOW;
        *out = (uint64_t)r;
        return S_OK;
    }
    if (r > (double)hi) return DISP_E_OVERFLOW;
    *out = (uint64_t)r;
    return S_OK;
}

/* ------------------------------------------------------------------ 128-bit & 192-bit unsigned arithmetic */

struct u128 {
    uint64_t hi = 0, lo = 0;
    constexpr u128() = default;
    constexpr explicit u128(uint64_t v) : hi(0), lo(v) {}
    constexpr u128(uint64_t h, uint64_t l) : hi(h), lo(l) {}
    bool zero() const { return hi == 0 && lo == 0; }
    bool odd() const { return (lo & 1u) != 0; }
    bool operator==(const u128 &o) const { return hi == o.hi && lo == o.lo; }
    bool operator!=(const u128 &o) const { return !(*this == o); }
    bool operator<(const u128 &o) const { return hi != o.hi ? hi < o.hi : lo < o.lo; }
    bool operator>(const u128 &o) const { return o < *this; }
    bool operator<=(const u128 &o) const { return !(o < *this); }
    bool operator>=(const u128 &o) const { return !(*this < o); }

    u128 operator+(const u128 &o) const
    {
        uint64_t l = lo + o.lo;
        uint64_t c = (l < lo) ? 1u : 0u;
        return u128(hi + o.hi + c, l);
    }
    u128 operator-(const u128 &o) const
    {
        uint64_t b = (lo < o.lo) ? 1u : 0u;
        return u128(hi - o.hi - b, lo - o.lo);
    }
    u128 operator*(uint32_t k) const
    {
        uint64_t a = (lo & 0xFFFFFFFFu) * k;
        uint64_t b = (lo >> 32) * k + (a >> 32);
        uint64_t c = (hi & 0xFFFFFFFFu) * k + (b >> 32);
        uint64_t d = (hi >> 32) * k + (c >> 32);
        return u128((d << 32) | (c & 0xFFFFFFFFu), (b << 32) | (a & 0xFFFFFFFFu));
    }
    uint32_t divmod(uint32_t k)
    {
        uint64_t rem = 0, cur;
        cur = (uint32_t)(hi >> 32); uint32_t w0 = (uint32_t)(cur / k); rem = cur % k;
        cur = (rem << 32) | (uint32_t)hi; uint32_t w1 = (uint32_t)(cur / k); rem = cur % k;
        cur = (rem << 32) | (uint32_t)(lo >> 32); uint32_t w2 = (uint32_t)(cur / k); rem = cur % k;
        cur = (rem << 32) | (uint32_t)lo; uint32_t w3 = (uint32_t)(cur / k); rem = cur % k;
        hi = ((uint64_t)w0 << 32) | w1;
        lo = ((uint64_t)w2 << 32) | w3;
        return (uint32_t)rem;
    }
    static u128 mul64(uint64_t a, uint64_t b)
    {
        uint64_t a0 = a & 0xFFFFFFFFu, a1 = a >> 32;
        uint64_t b0 = b & 0xFFFFFFFFu, b1 = b >> 32;
        uint64_t p00 = a0 * b0;
        uint64_t p01 = a0 * b1;
        uint64_t p10 = a1 * b0;
        uint64_t p11 = a1 * b1;
        uint64_t mid = (p00 >> 32) + (p01 & 0xFFFFFFFFu) + (p10 & 0xFFFFFFFFu);
        uint64_t lo = (p00 & 0xFFFFFFFFu) | (mid << 32);
        uint64_t hi = p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
        return u128(hi, lo);
    }
};

constexpr u128 MAX96(0xFFFFFFFFu, 0xFFFFFFFFFFFFFFFFull);

/* 192-bit (6 x 32-bit limbs, little-endian) for exact DECIMAL mul/div/add/sub */
struct u192 {
    uint32_t w[6] = {};
    bool zero() const { return !(w[0] | w[1] | w[2] | w[3] | w[4] | w[5]); }
    bool odd() const { return (w[0] & 1u) != 0; }
    bool fits96() const { return !(w[3] | w[4] | w[5]); }
    static u192 from_dec(const DECIMAL_ &d)
    {
        u192 r;
        r.w[0] = (uint32_t)(d.Lo64 & 0xFFFFFFFFu);
        r.w[1] = (uint32_t)(d.Lo64 >> 32);
        r.w[2] = d.Hi32;
        return r;
    }
    static u192 from_u64(uint64_t v)
    {
        u192 r;
        r.w[0] = (uint32_t)(v & 0xFFFFFFFFu);
        r.w[1] = (uint32_t)(v >> 32);
        return r;
    }
    int cmp(const u192 &o) const
    {
        for (int i = 5; i >= 0; i--) {
            if (w[i] != o.w[i]) return w[i] < o.w[i] ? -1 : 1;
        }
        return 0;
    }
    uint32_t add(const u192 &o)
    {
        uint64_t c = 0;
        for (int i = 0; i < 6; i++) {
            uint64_t s = (uint64_t)w[i] + o.w[i] + c;
            w[i] = (uint32_t)s;
            c = s >> 32;
        }
        return (uint32_t)c;
    }
    uint32_t add_u32(uint32_t v)
    {
        uint64_t c = v;
        for (int i = 0; i < 6 && c; i++) {
            uint64_t s = (uint64_t)w[i] + c;
            w[i] = (uint32_t)s;
            c = s >> 32;
        }
        return (uint32_t)c;
    }
    void sub(const u192 &o)
    {
        int64_t b = 0;
        for (int i = 0; i < 6; i++) {
            int64_t d = (int64_t)w[i] - (int64_t)o.w[i] - b;
            if (d < 0) { d += ((int64_t)1 << 32); b = 1; }
            else b = 0;
            w[i] = (uint32_t)d;
        }
    }
    uint32_t mul_u32(uint32_t k)
    {
        uint64_t c = 0;
        for (int i = 0; i < 6; i++) {
            uint64_t p = (uint64_t)w[i] * k + c;
            w[i] = (uint32_t)p;
            c = p >> 32;
        }
        return (uint32_t)c;
    }
    uint32_t divmod_u32(uint32_t k)
    {
        uint64_t rem = 0;
        for (int i = 5; i >= 0; i--) {
            uint64_t cur = (rem << 32) | w[i];
            w[i] = (uint32_t)(cur / k);
            rem = cur % k;
        }
        return (uint32_t)rem;
    }
    static u192 mul96(const DECIMAL_ &a, const DECIMAL_ &b)
    {
        uint32_t x[3] = { (uint32_t)a.Lo64, (uint32_t)(a.Lo64 >> 32), a.Hi32 };
        uint32_t y[3] = { (uint32_t)b.Lo64, (uint32_t)(b.Lo64 >> 32), b.Hi32 };
        u192 r;
        for (int i = 0; i < 3; i++) {
            uint64_t c = 0;
            for (int j = 0; j < 3; j++) {
                uint64_t p = (uint64_t)x[i] * y[j] + r.w[i + j] + c;
                r.w[i + j] = (uint32_t)p;
                c = p >> 32;
            }
            r.w[i + 3] = (uint32_t)c;
        }
        return r;
    }
};

bool dec_valid(const DECIMAL_ *d) { return d && d->scale <= 28 && (d->sign & 0x7F) == 0; }
bool dec_is_zero(const DECIMAL_ *d) { return d->Hi32 == 0 && d->Lo64 == 0; }
bool dec_is_neg(const DECIMAL_ *d) { return (d->sign & 0x80) != 0; }

/* Pack u192 + scale + neg into DECIMAL_, rounding half-to-even if > 96 bits or scale > 28 */
WINAPI TT_NOSP HRESULT dec_pack(u192 m, int scale, bool neg, DECIMAL_ *out)
{
    if (!out) return E_INVALIDARG;
    if (m.zero()) {
        out->wReserved = 0;
        out->scale = (BYTE)(scale < 0 ? 0 : (scale > 28 ? 28 : scale));
        out->sign = neg ? 0x80 : 0;
        out->Hi32 = 0;
        out->Lo64 = 0;
        return S_OK;
    }
    while (scale < 0) {
        if (m.mul_u32(10) != 0 || !m.fits96()) return DISP_E_OVERFLOW;
        scale++;
    }
    bool sticky = false;
    uint32_t last_rem = 0;
    bool dropped = false;
    while (!m.fits96() || scale > 28) {
        if (scale == 0) return DISP_E_OVERFLOW;
        if (dropped && last_rem != 0) sticky = true;
        last_rem = m.divmod_u32(10);
        dropped = true;
        scale--;
    }
    if (dropped) {
        if (last_rem > 5 || (last_rem == 5 && (sticky || m.odd()))) {
            m.add_u32(1);
            if (!m.fits96()) {
                if (scale == 0) return DISP_E_OVERFLOW;
                uint32_t r2 = m.divmod_u32(10);
                scale--;
                if (r2 > 5 || (r2 == 5 && m.odd())) {
                    m.add_u32(1);
                    if (!m.fits96()) return DISP_E_OVERFLOW;
                }
            }
        }
    }
    out->wReserved = 0;
    out->scale = (BYTE)scale;
    out->sign = neg ? 0x80 : 0;
    out->Lo64 = (uint64_t)m.w[0] | ((uint64_t)m.w[1] << 32);
    out->Hi32 = m.w[2];
    return S_OK;
}

/* Convert DECIMAL_ to scaled integer count of 10^-k units with banker's rounding (signed or unsigned) */
[[gnu::noipa]] WINAPI TT_NOSP HRESULT dec_to_u64_scaled(const DECIMAL_ *d, int k, uint64_t *mag_out, bool *neg_out)
{
    if (!dec_valid(d)) return E_INVALIDARG;
    u192 m = u192::from_dec(*d);
    int sc = d->scale;
    bool neg = dec_is_neg(d);
    while (sc < k) {
        if (m.mul_u32(10) != 0) return DISP_E_OVERFLOW;
        sc++;
    }
    if (sc > k) {
        bool sticky = false;
        uint32_t first = 0;
        for (int i = sc; i > k; i--) {
            if (i < sc && first != 0) sticky = true;
            first = m.divmod_u32(10);
        }
        if (first > 5 || (first == 5 && (sticky || m.odd()))) {
            if (m.add_u32(1) != 0) return DISP_E_OVERFLOW;
        }
    }
    if (m.w[2] || m.w[3] || m.w[4] || m.w[5]) return DISP_E_OVERFLOW;
    *mag_out = (uint64_t)m.w[0] | ((uint64_t)m.w[1] << 32);
    *neg_out = (*mag_out != 0) && neg;
    return S_OK;
}

WINAPI TT_NOSP HRESULT dec_to_signed(const DECIMAL_ *d, int64_t lo, int64_t hi, int64_t *out)
{
    uint64_t mag = 0;
    bool neg = false;
    HRESULT hr = dec_to_u64_scaled(d, 0, &mag, &neg);
    if (hr < 0) return hr;
    if (neg) {
        uint64_t max_neg = (uint64_t)(-(lo + 1)) + 1u;
        if (mag > max_neg) return DISP_E_OVERFLOW;
        *out = (int64_t)(0ull - mag);
    } else {
        if (mag > (uint64_t)hi) return DISP_E_OVERFLOW;
        *out = (int64_t)mag;
    }
    return S_OK;
}

WINAPI TT_NOSP HRESULT dec_to_unsigned(const DECIMAL_ *d, uint64_t hi, uint64_t *out)
{
    uint64_t mag = 0;
    bool neg = false;
    HRESULT hr = dec_to_u64_scaled(d, 0, &mag, &neg);
    if (hr < 0) return hr;
    if (neg || mag > hi) return DISP_E_OVERFLOW;
    *out = mag;
    return S_OK;
}

/* Convert CY (10^-4 units) to signed/unsigned integer with banker's rounding */
WINAPI TT_NOSP HRESULT cy_to_signed(CY_ c, int64_t lo, int64_t hi, int64_t *out)
{
    bool neg = c.int64 < 0;
    uint64_t mag = neg ? (0ull - (uint64_t)c.int64) : (uint64_t)c.int64;
    uint64_t q = mag / 10000u;
    uint64_t r = mag % 10000u;
    if (r > 5000u || (r == 5000u && (q & 1u))) q++;
    if (neg) {
        uint64_t max_neg = (uint64_t)(-(lo + 1)) + 1u;
        if (q > max_neg) return DISP_E_OVERFLOW;
        *out = (int64_t)(0ull - q);
    } else {
        if (q > (uint64_t)hi) return DISP_E_OVERFLOW;
        *out = (int64_t)q;
    }
    return S_OK;
}

WINAPI TT_NOSP HRESULT cy_to_unsigned(CY_ c, uint64_t hi, uint64_t *out)
{
    if (c.int64 < 0) {
        /* Note: -0.4999 rounds to 0 */
        int64_t sv = 0;
        HRESULT hr = cy_to_signed(c, INT64_MIN, INT64_MAX, &sv);
        if (hr < 0 || sv < 0) return DISP_E_OVERFLOW;
        *out = (uint64_t)sv;
        return S_OK;
    }
    uint64_t mag = (uint64_t)c.int64;
    uint64_t q = mag / 10000u;
    uint64_t r = mag % 10000u;
    if (r > 5000u || (r == 5000u && (q & 1u))) q++;
    if (q > hi) return DISP_E_OVERFLOW;
    *out = q;
    return S_OK;
}

WINAPI TT_NOSP HRESULT cy_from_i64(int64_t v, CY_ *out)
{
    if (!out) return E_INVALIDARG;
    constexpr int64_t LIM = (INT64_MAX / CY_SCALE) - 1; /* Windows VarCyFromI8 caps at +/-922337203685476 */
    if (v > LIM || v < -LIM) return DISP_E_OVERFLOW;
    out->int64 = v * CY_SCALE;
    return S_OK;
}

WINAPI TT_NOSP HRESULT cy_from_u64(uint64_t v, CY_ *out)
{
    if (!out) return E_INVALIDARG;
    constexpr uint64_t LIM_HI = (uint64_t)INT64_MAX / (uint64_t)CY_SCALE;
    if (v > LIM_HI) return DISP_E_OVERFLOW;
    out->int64 = (int64_t)(v * (uint64_t)CY_SCALE);
    return S_OK;
}

WINAPI HRESULT cy_from_r8(double v, CY_ *out) { return tt_ole_cy_from_r8(v, out); }

/* Extract default property (DISPID_VALUE) from IDispatch into VARIANT */
__attribute__((noinline)) HRESULT disp_get_default(IDispatch *pdisp, LCID lcid, VARIANT *out)
{
    if (!out) return E_INVALIDARG;
    tt_VariantInit(out);
    if (!pdisp || !tt_probe_com_iface(pdisp, 7, true)) return DISP_E_TYPEMISMATCH;
    static const GUID iid_null = {};
    DISPPARAMS dp = {};
    HRESULT hr;
    { tt::AppCall app; hr = pdisp->Invoke(DISPID_VALUE, iid_null, lcid, DISPATCH_PROPERTYGET, &dp, out, nullptr, nullptr); }
    if (hr < 0) return hr == DISP_E_MEMBERNOTFOUND ? DISP_E_TYPEMISMATCH : hr;
    return S_OK;
}

/* Single shared core for all 15 Var<Dst>FromDisp exports (shrink-wrapped past !pdisp/!out) */
WINAPI TT_NOSP __attribute__((noinline)) HRESULT var_from_disp_core(IDispatch *pdisp, LCID lcid, ULONG flags, VARTYPE vt, VARIANT *r)
{
    if (!pdisp) return DISP_E_TYPEMISMATCH;
    VARIANT v;
    HRESULT hr = disp_get_default(pdisp, lcid, &v);
    if (hr < 0) return DISP_E_TYPEMISMATCH;
    tt_VariantInit(r);
    hr = tt_VariantChangeTypeEx(r, &v, lcid, (USHORT)flags, vt);
    tt_VariantClear(&v);
    return hr;
}

template <VARTYPE VT, class T>
static inline __attribute__((always_inline)) HRESULT var_from_disp_impl(IDispatch *pdisp, LCID lcid, ULONG flags, T *out)
{
    if (!pdisp) return DISP_E_TYPEMISMATCH;
    if (!out) return E_INVALIDARG;
    VARIANT r;
    HRESULT hr = var_from_disp_core(pdisp, lcid, flags, VT, &r);
    if (hr < 0) return hr;
    if constexpr (VT == VT_DECIMAL) {
        *out = *(const T *)&r.decVal;
    } else if constexpr (VT == VT_BSTR) {
        *out = *(const T *)&r.bstrVal;
    } else {
        memcpy(out, &r.llVal, sizeof(T));
    }
    return S_OK;
}

/* Format ASCII number string into BSTR, replacing '.' with lcid decimal separator */
WINAPI TT_NOSP BSTR bstr_from_ascii_num(const char *buf, LCID lcid)
{
    WCHAR ds = get_locale_char(lcid, 0x0E /* LOCALE_SDECIMAL */, '.');
    size_t len = 0;
    while (buf[len]) len++;
    BSTR b = tt_alloc_bstr(nullptr, len);
    if (!b) return nullptr;
    for (size_t i = 0; i < len; i++) {
        b[i] = (buf[i] == '.') ? ds : (WCHAR)(unsigned char)buf[i];
    }
    b[len] = 0;
    return b;
}

WINAPI TT_NOSP BSTR bstr_from_u64(uint64_t mag, bool neg)
{
    WCHAR tmp[24], out[24];
    int n = 0, o = 0;
    do { tmp[n++] = (WCHAR)('0' + (mag % 10u)); mag /= 10u; } while (mag);
    if (neg) out[o++] = '-';
    while (n > 0) out[o++] = tmp[--n];
    return tt_alloc_bstr(out, (size_t)o);
}

/* An operator's operand as a plain value in *out: VT_DISPATCH through its default member, arrays and every type flag
 * refused by type before the value is looked at (the Wine tests pass VT_ARRAY|VT_BSTR with a BSTR in the union, which
 * must never be walked as a SAFEARRAY): DISP_E_TYPEMISMATCH for an array, else DISP_E_BADVARTYPE (vartest.c VarSub).
 * Shallow-reads scalars and BSTRs (Windows never calls VariantCopy on VT_BSTR operands, so static WCHAR[] strings
 * without a BSTR length prefix work as in vartest.c VarAbs/VarNot/VarRound); only owns *out when VT_DISPATCH
 * default-property evaluation allocates a fresh VARIANT. */
static void oa_drop_owned_raw(void *p)
{
    if (!p || tt_unwind_ending) return;
    auto *pv = static_cast<VARIANT *>(p);
    VARIANT tmp = *pv;
    delete pv;
    tt_VariantClear(&tmp);
}
static TT_COLD_FN uintptr_t oa_drop_owned_cold(uintptr_t p, uintptr_t)
{
    if (!p) return 0;
    oa_drop_owned_raw((void *)p);
    return 0;
}
struct ResolvedVar {
    VARIANT v;
    VARIANT *owned = nullptr;
    tt::UnwindUndo undo;
    static void drop_owned(void *p) { oa_drop_owned_raw(p); }
    __attribute__((always_inline)) ResolvedVar() : undo(nullptr, drop_owned) { tt_VariantInit(&v); }
    __attribute__((always_inline)) ~ResolvedVar() { clear(); undo.end(); }
    __attribute__((always_inline)) void clear()
    {
        if (__builtin_expect(owned != nullptr, 0)) {
            VARIANT *pv = owned;
            owned = nullptr;
            undo.held(nullptr);
            TT_COLD_CALL(oa_drop_owned_cold, (uintptr_t)pv, 0);
        }
        tt_VariantInit(&v);
    }
    void adopt_raw(VARIANT *pv)
    {
        owned = pv;
        undo.held(pv);
        v = *pv;
    }
    ResolvedVar(const ResolvedVar &) = delete;
    ResolvedVar &operator=(const ResolvedVar &) = delete;
};
static __attribute__((noinline)) HRESULT variant_resolve_disp_sysv(ResolvedVar &out)
{
    for (int depth = 0; depth < 8 && out.v.vt == VT_DISPATCH; depth++) {
        VARIANT next;
        HRESULT hr = disp_get_default(out.v.pdispVal, 0x409, &next);
        if (hr < 0) { out.clear(); return hr; }
        auto *pv = new (std::nothrow) VARIANT;
        if (!pv) { tt_VariantClear(&next); out.clear(); return E_OUTOFMEMORY; }
        *pv = next;
        {
            tt::UnwindUndo next_u(pv, ResolvedVar::drop_owned);
            out.clear();
            next_u.end();
        }
        out.adopt_raw(pv);
    }
    return S_OK;
}
WINAPI TT_NOSP __attribute__((noinline)) HRESULT variant_resolve_disp_slow(ResolvedVar &out)
{
    if (out.v.vt != VT_DISPATCH) return S_OK;
    return variant_resolve_disp_sysv(out);
}
WINAPI TT_NOSP __attribute__((noinline)) HRESULT variant_resolve(const VARIANT *src, ResolvedVar &out, bool deref_byref = false, bool nested = false)
{
    if (!src) return E_INVALIDARG;
    out.clear();
    VARIANT s;
    if (!oa_var_peek_copy(&s, src, sizeof(s))) return E_INVALIDARG;
    if (s.vt & VT_ARRAY) return DISP_E_TYPEMISMATCH;   /* wins over every other flag */
    bool byref = (s.vt & VT_BYREF) != 0;
    if ((byref && !deref_byref) || !oa_vt_valid_inline(s.vt)) return DISP_E_BADVARTYPE;
    VARTYPE b = s.vt & VT_TYPEMASK;
    if (b == VT_CLSID) return DISP_E_BADVARTYPE;
    if (b == VT_UNKNOWN || b == VT_RECORD) { out.v.vt = b; return S_OK; }
    if (byref) {
        if (!s.byref) return E_INVALIDARG;
        if (b == VT_VARIANT) {
            if (nested) return E_INVALIDARG;
            VARIANT inner;
            if (!oa_var_peek_copy(&inner, s.pvarVal, sizeof(inner))) return E_INVALIDARG;
            if (inner.vt == (VT_VARIANT | VT_BYREF)) return E_INVALIDARG;
            return variant_resolve(&inner, out, true, true);
        }
        out.v.vt = b;
        switch (b) {
        case VT_I1: case VT_UI1: if (!oa_var_peek_copy(&out.v.bVal, s.byref, 1)) return E_INVALIDARG; break;
        case VT_I2: case VT_UI2: case VT_BOOL: if (!oa_var_peek_copy(&out.v.iVal, s.byref, 2)) return E_INVALIDARG; break;
        case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: if (!oa_var_peek_copy(&out.v.lVal, s.byref, 4)) return E_INVALIDARG; break;
        case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: if (!oa_var_peek_copy(&out.v.llVal, s.byref, 8)) return E_INVALIDARG; break;
        case VT_BSTR: case VT_DISPATCH: if (!oa_var_peek_copy(&out.v.byref, s.byref, sizeof(void *))) return E_INVALIDARG; break;
        case VT_DECIMAL: if (!oa_var_peek_copy(&out.v.decVal, s.byref, sizeof(DECIMAL_))) return E_INVALIDARG; out.v.vt = VT_DECIMAL; break;
        default: return DISP_E_BADVARTYPE;
        }
    } else {
        out.v = s;
    }
    if (__builtin_expect(out.v.vt == VT_DISPATCH, 0))
        return variant_resolve_disp_slow(out);
    return S_OK;
}

} // namespace

/* ================================================================== VarParseNumFromStr / VarNumFromParseNum */

static WINAPI TT_NOSP HRESULT parse_num_from_str_core(const WCHAR *strIn, LCID lcid, ULONG dwFlags, NUMPARSE *pnumprs, BYTE *rgbDig);
static WINAPI TT_NOSP HRESULT tt_VarParseNumFromStr(const WCHAR *strIn, LCID lcid, ULONG dwFlags, NUMPARSE *pnumprs, BYTE *rgbDig)
{
    if (!pnumprs || !rgbDig) return E_INVALIDARG;
    if (!strIn) return DISP_E_TYPEMISMATCH;
    if (pnumprs->cDig <= 0) { tt_set_last_error(0); return DISP_E_TYPEMISMATCH; }
    HRESULT hr = parse_num_from_str_core(strIn, lcid, dwFlags, pnumprs, rgbDig);
    if (hr == DISP_E_TYPEMISMATCH) tt_set_last_error((dwFlags & ~0xD00003FFu) ? ERROR_INVALID_PARAMETER : 0);
    return hr;
}
static WINAPI TT_NOSP HRESULT parse_num_from_str_core(const WCHAR *strIn, LCID lcid, ULONG dwFlags, NUMPARSE *pnumprs, BYTE *rgbDig)
{
    ULONG inFlags = pnumprs->dwInFlags;
    ULONG outFlags = 0;
    int max_dig = pnumprs->cDig;
    pnumprs->cDig = 0;
    pnumprs->dwOutFlags = 0;
    pnumprs->cchUsed = 0;
    pnumprs->nBaseShift = 0;
    pnumprs->nPwr10 = 0;

    DWORD no_override = (dwFlags & VARIANT_NOUSEROVERRIDE) ? 0x80000000u : 0u;
    /* flags Windows' locale lookup rejects leave the default characters: "123.45" is 123.45 even in German
     * (Win11 26100, the ERROR_INVALID_PARAMETER of tt_VarParseNumFromStr) */
    static void *s_gli;
    auto gli = (dwFlags & ~0xD00003FFu) ? nullptr : oa_var_cached<int (WINAPI *)(LCID, DWORD, WCHAR *, int)>(&s_gli, "kernel32", "GetLocaleInfoW");
    auto loc_char = [&](DWORD lctype, WCHAR fallback) -> WCHAR {
        WCHAR b[16];
        b[0] = 0;
        if (!gli) return fallback;
        int n = gli(lcid, lctype | no_override, b, 16);
        return (n > 1 && b[0]) ? b[0] : fallback;
    };
    WCHAR dec_ch = loc_char(0x0E /* LOCALE_SDECIMAL */, '.');
    WCHAR mon_dec_ch = loc_char(0x16 /* LOCALE_SMONDECIMALSEP */, 0);   /* no default */
    WCHAR thou_ch = loc_char(0x0F /* LOCALE_STHOUSAND */, 0);           /* no default */
    WCHAR mon_thou_ch = loc_char(0x17 /* LOCALE_SMONTHOUSANDSEP */, ',');
    WCHAR curr_buf[16];
    curr_buf[0] = 0;
    int curr_len = 0;
    if (inFlags & NUMPRS_CURRENCY) {
        if (gli) curr_len = gli(lcid, 0x14 /* LOCALE_SCURRENCY */ | no_override, curr_buf, 16) - 1;
        if (curr_len <= 0) { curr_buf[0] = '$'; curr_buf[1] = 0; curr_len = 1; }   /* defaults to '$' */
    }
    auto is_thou = [&](WCHAR c) {
        if (!thou_ch) return false;
        /* Win11 26100: ASCII space aliases NBSP/NNBSP thousands sep, but NBSP does not alias NNBSP (fr-FR) */
        if (thou_ch == 0x00A0 || thou_ch == 0x202F) return c == thou_ch || c == ' ';
        return c == thou_ch;
    };
    auto is_mon_thou = [&](WCHAR c) { return (inFlags & NUMPRS_CURRENCY) && mon_thou_ch && c == mon_thou_ch; };
    auto is_trail_ws = [&](WCHAR c) { return is_ws(c) && !is_thou(c) && !is_mon_thou(c); };

    const WCHAR *p = strIn;

    /* Leading whitespace */
    if (inFlags & NUMPRS_LEADING_WHITE) {
        if (is_ws(*p)) {
            outFlags |= NUMPRS_LEADING_WHITE;
            while (is_ws(*p)) p++;
        }
    }

    auto match_curr = [&]() -> bool {
        if (curr_len <= 0) return false;
        for (int i = 0; i < curr_len; i++) {
            if (tt_downcase16_hot(p[i]) != tt_downcase16_hot(curr_buf[i])) return false;
        }
        p += curr_len;
        outFlags |= NUMPRS_CURRENCY;
        return true;
    };

    bool have_paren = false;
    bool have_sign = false;
    bool have_curr = false;

    /* Optional leading currency before sign/paren */
    if ((inFlags & NUMPRS_CURRENCY) && !have_curr && match_curr()) {
        have_curr = true;
        if ((inFlags & NUMPRS_LEADING_WHITE) && is_ws(*p)) {
            outFlags |= NUMPRS_LEADING_WHITE;
            while (is_ws(*p)) p++;
        }
    }

    /* Leading paren or sign */
    if ((inFlags & NUMPRS_PARENS) && *p == '(') {
        have_paren = true;
        outFlags |= NUMPRS_PARENS | NUMPRS_NEG;
        p++;
        if ((inFlags & NUMPRS_LEADING_WHITE) && is_ws(*p)) {
            outFlags |= NUMPRS_LEADING_WHITE;
            while (is_ws(*p)) p++;
        }
    } else if ((inFlags & NUMPRS_LEADING_MINUS) && *p == '-') {
        have_sign = true;
        outFlags |= NUMPRS_LEADING_MINUS | NUMPRS_NEG;
        p++;
        if ((inFlags & NUMPRS_LEADING_WHITE) && is_ws(*p)) {
            outFlags |= NUMPRS_LEADING_WHITE;
            while (is_ws(*p)) p++;
        }
    } else if ((inFlags & NUMPRS_LEADING_PLUS) && *p == '+') {
        have_sign = true;
        outFlags |= NUMPRS_LEADING_PLUS;
        p++;
        if ((inFlags & NUMPRS_LEADING_WHITE) && is_ws(*p)) {
            outFlags |= NUMPRS_LEADING_WHITE;
            while (is_ws(*p)) p++;
        }
    }

    /* Optional currency after sign/paren */
    if ((inFlags & NUMPRS_CURRENCY) && !have_curr && match_curr()) {
        have_curr = true;
        if ((inFlags & NUMPRS_LEADING_WHITE) && is_ws(*p)) {
            outFlags |= NUMPRS_LEADING_WHITE;
            while (is_ws(*p)) p++;
        }
    }

    /* Hex (&H) or Octal (&O) — disallowed if currency symbol was already seen */
    int base = 10;
    int base_shift = 0;
    if ((inFlags & NUMPRS_HEX_OCT) && !have_curr && *p == '&') {
        if (p[1] == 'h' || p[1] == 'H') {
            base = 16; base_shift = 4; p += 2; outFlags |= NUMPRS_HEX_OCT;
        } else if (p[1] == 'o' || p[1] == 'O') {
            base = 8; base_shift = 3; p += 2; outFlags |= NUMPRS_HEX_OCT;
        }
    }

    int ndig = 0;
    int pwr10 = 0;
    bool seen_digit = false;
    bool seen_nonzero = false;
    bool seen_dec = false;
    bool inexact = false;

    if (base != 10) {
        while (*p) {
            int d = -1;
            if (*p >= '0' && *p <= '9') d = *p - '0';
            else if (base == 16 && *p >= 'a' && *p <= 'f') d = 10 + (*p - 'a');
            else if (base == 16 && *p >= 'A' && *p <= 'F') d = 10 + (*p - 'A');
            if (d < 0 || d >= base) break;
            seen_digit = true;
            if (d != 0 || seen_nonzero) {
                seen_nonzero = true;
                if (ndig < max_dig) rgbDig[ndig++] = (BYTE)d;
                else return DISP_E_OVERFLOW;
            }
            p++;
        }
        if (!seen_digit) return DISP_E_TYPEMISMATCH;
        if (ndig == 0) rgbDig[ndig++] = 0;
        pnumprs->nBaseShift = base_shift;
    } else {
        for (;;) {
            if (*p >= '0' && *p <= '9') {
                int d = *p - '0';
                seen_digit = true;
                if (d != 0 || seen_nonzero) {
                    seen_nonzero = true;
                    if (ndig < max_dig) {
                        rgbDig[ndig++] = (BYTE)d;
                        if (seen_dec) pwr10--;
                    } else {
                        if (d != 0) inexact = true;
                        if (!seen_dec) pwr10++;
                    }
                } else if (seen_dec) {
                    /* Leading fractional zero before any nonzero digit still shifts decimal place */
                    pwr10--;
                }
                p++;
            } else if (dec_ch && *p == dec_ch) {
                /* sDecimal masks sThousand in all positions even without NUMPRS_DECIMAL */
                if ((inFlags & NUMPRS_DECIMAL) && !seen_dec) {
                    seen_dec = true;
                    outFlags |= NUMPRS_DECIMAL;
                    p++;
                } else {
                    break;
                }
            } else if ((inFlags & NUMPRS_THOUSANDS) && seen_digit && is_thou(*p)) {
                outFlags |= NUMPRS_THOUSANDS;
                p++;
            } else if ((inFlags & NUMPRS_THOUSANDS) && seen_digit && is_mon_thou(*p)) {
                outFlags |= NUMPRS_THOUSANDS | NUMPRS_CURRENCY;
                p++;
            } else if ((inFlags & NUMPRS_DECIMAL) && !seen_dec && mon_dec_ch && *p == mon_dec_ch) {
                seen_dec = true;
                outFlags |= NUMPRS_DECIMAL | NUMPRS_CURRENCY;
                p++;
            } else {
                break;
            }
        }
        if (!seen_digit) return DISP_E_TYPEMISMATCH;

        /* Strip trailing zeros in rgbDig, adjusting pwr10 (preserve fractional pwr10 for ".0" / ".000") */
        while (ndig > 0 && rgbDig[ndig - 1] == 0) {
            ndig--;
            pwr10++;
        }
        if (ndig == 0) {
            rgbDig[0] = 0;
            ndig = 1;
        }

        /* Exponent */
        if ((inFlags & NUMPRS_EXPONENT) && (*p == 'e' || *p == 'E' || *p == 'd' || *p == 'D')) {
            const WCHAR *ep = p + 1;
            bool eneg = false;
            if (*ep == '-') { eneg = true; ep++; }
            else if (*ep == '+') { ep++; }
            if (*ep >= '0' && *ep <= '9') {
                outFlags |= NUMPRS_EXPONENT;
                int64_t ev = 0;
                while (*ep >= '0' && *ep <= '9') {
                    if (ev < 1000000) ev = ev * 10 + (*ep - '0');
                    ep++;
                }
                if (eneg) ev = -ev;
                if (ndig > 1 || rgbDig[0] != 0) {
                    int64_t np = (int64_t)pwr10 + ev;
                    if (np > INT32_MAX / 2) np = INT32_MAX / 2;
                    if (np < INT32_MIN / 2) np = INT32_MIN / 2;
                    pwr10 = (INT)np;
                }
                p = ep;
            }
        }
        if (inexact) outFlags |= NUMPRS_INEXACT;
    }

    /* Trailing whitespace/currency/sign/paren (no trailing currency on hex/octal; trailing currency may repeat) */
    if (inFlags & NUMPRS_TRAILING_WHITE) {
        if (is_trail_ws(*p)) {
            outFlags |= NUMPRS_TRAILING_WHITE;
            while (is_trail_ws(*p)) p++;
        }
    }
    if (base == 10 && (inFlags & NUMPRS_CURRENCY)) {
        while (match_curr()) {
            have_curr = true;
            if ((inFlags & NUMPRS_TRAILING_WHITE) && is_trail_ws(*p)) {
                outFlags |= NUMPRS_TRAILING_WHITE;
                while (is_trail_ws(*p)) p++;
            }
        }
    }
    if (have_paren) {
        if (*p != ')') return DISP_E_TYPEMISMATCH;
        p++;
        if (inFlags & NUMPRS_TRAILING_WHITE) {
            if (is_trail_ws(*p)) {
                outFlags |= NUMPRS_TRAILING_WHITE;
                while (is_trail_ws(*p)) p++;
            }
        }
    } else if (!have_sign) {
        if ((inFlags & NUMPRS_TRAILING_MINUS) && *p == '-') {
            outFlags |= NUMPRS_TRAILING_MINUS | NUMPRS_NEG;
            p++;
        } else if ((inFlags & NUMPRS_TRAILING_PLUS) && *p == '+') {
            outFlags |= NUMPRS_TRAILING_PLUS;
            p++;
        }
        if (inFlags & NUMPRS_TRAILING_WHITE) {
            if (is_trail_ws(*p)) {
                outFlags |= NUMPRS_TRAILING_WHITE;
                while (is_trail_ws(*p)) p++;
            }
        }
    }
    if (base == 10 && (inFlags & NUMPRS_CURRENCY)) {
        while (match_curr()) {
            have_curr = true;
            if ((inFlags & NUMPRS_TRAILING_WHITE) && is_trail_ws(*p)) {
                outFlags |= NUMPRS_TRAILING_WHITE;
                while (is_trail_ws(*p)) p++;
            }
        }
    }

    if ((inFlags & NUMPRS_USE_ALL) && *p != 0) return DISP_E_TYPEMISMATCH;

    pnumprs->cDig = ndig;
    pnumprs->dwOutFlags = outFlags;
    pnumprs->cchUsed = (INT)(p - strIn);
    pnumprs->nPwr10 = pwr10;
    return S_OK;
}

static __attribute__((noinline)) double parse_num_to_dbl_sysv(const BYTE *rgbDig, int ndig, int pwr, bool neg, bool is_zero)
{
    if (is_zero) return neg ? -0.0 : 0.0;
    tt_fp_mask mask;
    std::string s;
    if (neg) s += '-';
    int take = ndig < 24 ? ndig : 24;
    int64_t adj_pwr = (int64_t)pwr + (int64_t)(ndig - take);
    double plain = 0;
    bool over9 = false;
    for (int i = 0; i < take; i++) { s += (char)('0' + rgbDig[i]); plain = plain * 10 + rgbDig[i]; over9 |= rgbDig[i] > 9; }
    if (over9) return mask.pin((neg ? -plain : plain) * pow(10, (double)adj_pwr));
    if (adj_pwr > 400) return neg ? -INFINITY : INFINITY;
    if (adj_pwr < -400) return neg ? -0.0 : 0.0;
    if (adj_pwr != 0) {
        char eb[32];
        snprintf(eb, sizeof eb, "e%lld", (long long)adj_pwr);
        s += eb;
    }
    locale_t c = oa_var_c_num_loc();
    return c ? strtod_l(s.c_str(), nullptr, c) : strtod(s.c_str(), nullptr);
}

static WINAPI TT_NOSP __attribute__((noinline)) double parse_num_to_dbl_ms(const BYTE *rgbDig, int ndig, int pwr, bool neg, bool is_zero)
{
    if (is_zero) return neg ? -0.0 : 0.0;
    return parse_num_to_dbl_sysv(rgbDig, ndig, pwr, neg, false);
}

static __attribute__((noinline)) bool parse_num_to_r4_sysv(const BYTE *rgbDig, int ndig, int pwr, bool neg, bool is_zero, float *out_fv)
{
    double dv = parse_num_to_dbl_sysv(rgbDig, ndig, pwr, neg, is_zero);
    tt_fp_mask mask;
    dv = mask.pin(dv);
    bool fits = mask.pin(fabs(dv) <= 3.4028234663852886e+38);
    if (fits) *out_fv = mask.pin((float)dv);
    return fits;
}

static WINAPI TT_NOSP __attribute__((noinline)) bool parse_num_to_r4_ms(const BYTE *rgbDig, int ndig, int pwr, bool neg, bool is_zero, float *out_fv)
{
    if (is_zero) { *out_fv = neg ? -0.0f : 0.0f; return true; }
    return parse_num_to_r4_sysv(rgbDig, ndig, pwr, neg, false, out_fv);
}

static WINAPI TT_NOSP HRESULT parse_num_to_dec(const BYTE *rgbDig, int ndig, int pwr, bool neg, bool is_zero, DECIMAL_ *out)
{
    if (is_zero) {
        out->wReserved = 0; out->scale = 0; out->sign = neg ? 0x80 : 0; out->Hi32 = 0; out->Lo64 = 0;
        return S_OK;
    }
    u192 m;
    int64_t sc64 = -(int64_t)pwr;
    int use = ndig;
    if (use > 30) { sc64 -= (int64_t)(use - 30); use = 30; }
    if (sc64 < -30) return DISP_E_OVERFLOW;
    if (sc64 > 60) {
        out->wReserved = 0; out->scale = 28; out->sign = neg ? 0x80 : 0; out->Hi32 = 0; out->Lo64 = 0;
        return S_OK;
    }
    int sc = (int)sc64;
    for (int i = 0; i < use; i++) {
        if (m.mul_u32(10) != 0) return DISP_E_OVERFLOW;
        if (m.add_u32(rgbDig[i]) != 0) return DISP_E_OVERFLOW;
    }
    if (use < ndig) {
        int first = rgbDig[use];
        bool rest = false;
        for (int i = use + 1; i < ndig; i++) if (rgbDig[i] != 0) { rest = true; break; }
        if (first > 5 || (first == 5 && (rest || m.odd()))) m.add_u32(1);
    }
    return dec_pack(m, sc, neg, out);
}

static WINAPI TT_NOSP HRESULT parse_num_try_int(const BYTE *rgbDig, int ndig, int pwr, bool neg, bool is_zero,
                                                bool fits_u64, uint64_t u64val, ULONG dwVtBits, VARIANT *pvar, bool allow_round)
{
    int64_t sv = 0;
    uint64_t uv = 0;
    bool is_neg_effective = neg && !is_zero;
    if (fits_u64) {
        uv = u64val;
    } else if (allow_round) {
        DECIMAL_ dec;
        if (parse_num_to_dec(rgbDig, ndig, pwr, neg, is_zero, &dec) >= 0) {
            bool dn = false;
            if (dec_to_u64_scaled(&dec, 0, &uv, &dn) < 0) return DISP_E_OVERFLOW;
            is_neg_effective = dn;
        } else {
            double dv = parse_num_to_dbl_ms(rgbDig, ndig, pwr, neg, is_zero);
            if (!isfinite(dv)) return DISP_E_OVERFLOW;
            double rv = bank_round(dv);
            is_neg_effective = rv < 0.0;
            double av = fabs(rv);
            if (av >= 18446744073709551616.0) return DISP_E_OVERFLOW;
            uv = (uint64_t)av;
        }
    } else {
        return DISP_E_OVERFLOW;
    }

    auto fits_s = [&](int64_t lo, int64_t hi) -> bool {
        if (is_neg_effective) {
            uint64_t maxn = (uint64_t)(-(lo + 1)) + 1u;
            if (uv > maxn) return false;
            sv = (int64_t)(0ull - uv);
            return true;
        }
        if (uv > (uint64_t)hi) return false;
        sv = (int64_t)uv;
        return true;
    };

    tt_VariantInit(pvar);
    if ((dwVtBits & VTBIT_I1) && fits_s(-128, 127)) { pvar->vt = VT_I1; pvar->cVal = (char)sv; return S_OK; }
    if ((dwVtBits & VTBIT_UI1) && !is_neg_effective && uv <= 255u) { pvar->vt = VT_UI1; pvar->bVal = (BYTE)uv; return S_OK; }
    if ((dwVtBits & VTBIT_I2) && fits_s(-32768, 32767)) { pvar->vt = VT_I2; pvar->iVal = (SHORT)sv; return S_OK; }
    if ((dwVtBits & VTBIT_UI2) && !is_neg_effective && uv <= 65535u) { pvar->vt = VT_UI2; pvar->uiVal = (USHORT)uv; return S_OK; }
    if ((dwVtBits & VTBIT_I4) && fits_s(INT32_MIN, INT32_MAX)) { pvar->vt = VT_I4; pvar->lVal = (LONG)sv; return S_OK; }
    if ((dwVtBits & VTBIT_UI4) && !is_neg_effective && uv <= UINT32_MAX) { pvar->vt = VT_UI4; pvar->ulVal = (ULONG)uv; return S_OK; }
    if ((dwVtBits & VTBIT_I8) && fits_s(INT64_MIN, INT64_MAX)) { pvar->vt = VT_I8; pvar->llVal = sv; return S_OK; }
    if ((dwVtBits & VTBIT_UI8) && !is_neg_effective) { pvar->vt = VT_UI8; pvar->ullVal = uv; return S_OK; }
    return DISP_E_OVERFLOW;
}

static WINAPI TT_NOSP HRESULT tt_VarNumFromParseNum(NUMPARSE *pnumprs, BYTE *rgbDig, ULONG dwVtBits, VARIANT *pvar)
{
    if (!pnumprs || !rgbDig || !pvar) return E_INVALIDARG;
    if (!tt_mem_readable(pnumprs, sizeof *pnumprs) || !tt_mem_writable(pvar, sizeof *pvar)) return E_INVALIDARG;
    if (pnumprs->cDig <= 0) return E_INVALIDARG;
    if (!tt_mem_readable(rgbDig, (size_t)pnumprs->cDig)) return E_INVALIDARG;
    if (!dwVtBits) return E_INVALIDARG;

    bool neg = (pnumprs->dwOutFlags & NUMPRS_NEG) != 0;
    int ndig = pnumprs->cDig;

    /* a shift that is none overflows; decimal digits are taken as they are, above 9 too (Windows 11) */
    int shift = pnumprs->nBaseShift;
    if (shift < 0 || shift > 4) return DISP_E_OVERFLOW;
    for (int i = 0; shift && i < ndig; i++) {
        if (rgbDig[i] >= 1u << shift) return E_INVALIDARG;
    }

    /* Hex / octal / binary path: assemble unsigned 64-bit integer directly */
    if (shift != 0) {
        uint64_t val = 0;
        for (int i = 0; i < ndig; i++) {
            if (val > (UINT64_MAX >> shift)) return DISP_E_OVERFLOW;
            val = (val << shift) | rgbDig[i];
        }
        bool is_neg_eff = neg && val != 0;
        tt_VariantInit(pvar);
        if ((dwVtBits & VTBIT_I1) && ((!is_neg_eff && val <= 0xFFu) || (is_neg_eff && val <= 128u))) {
            pvar->vt = VT_I1; pvar->cVal = is_neg_eff ? (char)(-(int)val) : (char)(BYTE)val; return S_OK;
        }
        if ((dwVtBits & VTBIT_UI1) && !is_neg_eff && val <= 0xFFu) {
            pvar->vt = VT_UI1; pvar->bVal = (BYTE)val; return S_OK;
        }
        if ((dwVtBits & VTBIT_I2) && ((!is_neg_eff && val <= 0xFFFFu) || (is_neg_eff && val <= 32768u))) {
            pvar->vt = VT_I2; pvar->iVal = is_neg_eff ? (SHORT)(-(int32_t)val) : (SHORT)(USHORT)val; return S_OK;
        }
        if ((dwVtBits & VTBIT_UI2) && !is_neg_eff && val <= 0xFFFFu) {
            pvar->vt = VT_UI2; pvar->uiVal = (USHORT)val; return S_OK;
        }
        if ((dwVtBits & VTBIT_I4) && ((!is_neg_eff && val <= 0xFFFFFFFFu) || (is_neg_eff && val <= 0x80000000ull))) {
            pvar->vt = VT_I4; pvar->lVal = is_neg_eff ? (LONG)(-(int64_t)val) : (LONG)(ULONG)val; return S_OK;
        }
        if ((dwVtBits & VTBIT_UI4) && !is_neg_eff && val <= 0xFFFFFFFFu) {
            pvar->vt = VT_UI4; pvar->ulVal = (ULONG)val; return S_OK;
        }
        if ((dwVtBits & VTBIT_I8) && (!is_neg_eff || val <= (uint64_t)INT64_MAX + 1u)) {
            pvar->vt = VT_I8; pvar->llVal = is_neg_eff ? (LONGLONG)(0ull - val) : (LONGLONG)val; return S_OK;
        }
        if ((dwVtBits & VTBIT_UI8) && !is_neg_eff) {
            pvar->vt = VT_UI8; pvar->ullVal = val; return S_OK;
        }
        if (dwVtBits & VTBIT_CY) {
            uint64_t lim = is_neg_eff ? (((uint64_t)INT64_MAX + 1u) / (uint64_t)CY_SCALE)
                                      : ((uint64_t)INT64_MAX / (uint64_t)CY_SCALE);
            if (val <= lim) {
                uint64_t scaled = val * (uint64_t)CY_SCALE;
                pvar->vt = VT_CY;
                pvar->cyVal.int64 = is_neg_eff ? (LONGLONG)(0ull - scaled) : (LONGLONG)scaled;
                return S_OK;
            }
        }
        if (dwVtBits & VTBIT_DECIMAL) {
            pvar->decVal.wReserved = 0;
            pvar->decVal.scale = 0;
            pvar->decVal.sign = is_neg_eff ? 0x80 : 0;
            pvar->decVal.Hi32 = 0;
            pvar->decVal.Lo64 = val;
            pvar->vt = VT_DECIMAL;
            return S_OK;
        }
        if (dwVtBits & VTBIT_R8) {
            pvar->vt = VT_R8; pvar->dblVal = is_neg_eff ? -(double)val : (double)val; return S_OK;
        }
        if (dwVtBits & VTBIT_R4) {
            pvar->vt = VT_R4; pvar->fltVal = is_neg_eff ? -(float)val : (float)val; return S_OK;
        }
        return DISP_E_OVERFLOW;
    }

    /* Base-10 path: check if integer or fractional */
    bool is_zero = (ndig == 1 && rgbDig[0] == 0);
    int pwr = is_zero ? 0 : pnumprs->nPwr10;
    bool has_frac = !is_zero && (pwr < 0 || (pnumprs->dwOutFlags & NUMPRS_INEXACT));

    /* Build exact 64-bit magnitude if integer and fits */
    bool fits_u64 = false;
    uint64_t u64val = 0;
    if (!has_frac && pwr >= 0 && (int64_t)ndig + (int64_t)pwr <= 20) {
        fits_u64 = true;
        for (int i = 0; i < ndig; i++) {
            if (u64val > (UINT64_MAX - rgbDig[i]) / 10u) { fits_u64 = false; break; }
            u64val = u64val * 10u + rgbDig[i];
        }
        for (int i = 0; fits_u64 && i < pwr; i++) {
            if (u64val > UINT64_MAX / 10u) { fits_u64 = false; break; }
            u64val *= 10u;
        }
    }

    const ULONG INT_BITS = VTBIT_I1 | VTBIT_UI1 | VTBIT_I2 | VTBIT_UI2 | VTBIT_I4 | VTBIT_UI4 | VTBIT_I8 | VTBIT_UI8;
    const ULONG FLT_BITS = VTBIT_R4 | VTBIT_R8 | VTBIT_CY | VTBIT_DECIMAL;

    /* Prefer integer if exact integer and not explicitly decimal/exp/currency */
    if (!has_frac && !(pnumprs->dwOutFlags & (NUMPRS_DECIMAL | NUMPRS_EXPONENT | NUMPRS_CURRENCY)) && (dwVtBits & INT_BITS)) {
        if (parse_num_try_int(rgbDig, ndig, pwr, neg, is_zero, fits_u64, u64val, dwVtBits, pvar, false) == S_OK) return S_OK;
    }

    /* Currency if requested and currency flag or only CY */
    if ((dwVtBits & VTBIT_CY) && ((pnumprs->dwOutFlags & NUMPRS_CURRENCY) || !(dwVtBits & (VTBIT_R4 | VTBIT_R8 | VTBIT_DECIMAL)))) {
        DECIMAL_ dec;
        if (parse_num_to_dec(rgbDig, ndig, pwr, neg, is_zero, &dec) == S_OK) {
            uint64_t mag = 0; bool dn = false;
            if (dec_to_u64_scaled(&dec, 4, &mag, &dn) == S_OK) {
                uint64_t lim = dn ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
                if (mag <= lim) {
                    tt_VariantInit(pvar);
                    pvar->vt = VT_CY;
                    pvar->cyVal.int64 = dn ? (int64_t)(0ull - mag) : (int64_t)mag;
                    return S_OK;
                }
            }
        }
    }

    /* Win11 26100: fractional decimal strings without exponent prefer exact VT_DECIMAL over binary float R4/R8 */
    if (has_frac && !(pnumprs->dwOutFlags & NUMPRS_EXPONENT) && (dwVtBits & VTBIT_DECIMAL)) {
        DECIMAL_ dec;
        if (parse_num_to_dec(rgbDig, ndig, pwr, neg, is_zero, &dec) == S_OK) {
            tt_VariantInit(pvar);
            pvar->decVal = dec;
            pvar->vt = VT_DECIMAL;
            return S_OK;
        }
    }

    if (dwVtBits & VTBIT_R4) {
        float fv = 0;
        if (parse_num_to_r4_ms(rgbDig, ndig, pwr, neg, is_zero, &fv)) {
            tt_VariantInit(pvar);
            pvar->vt = VT_R4;
            pvar->fltVal = fv;
            return S_OK;
        }
    }
    if (dwVtBits & VTBIT_R8) {
        double dv = parse_num_to_dbl_ms(rgbDig, ndig, pwr, neg, is_zero);
        if (tt_fp_finite(dv)) {
            tt_VariantInit(pvar);
            pvar->vt = VT_R8;
            pvar->dblVal = dv;
            return S_OK;
        }
    }
    if (dwVtBits & VTBIT_CY) {
        DECIMAL_ dec;
        if (parse_num_to_dec(rgbDig, ndig, pwr, neg, is_zero, &dec) == S_OK) {
            uint64_t mag = 0; bool dn = false;
            if (dec_to_u64_scaled(&dec, 4, &mag, &dn) == S_OK) {
                uint64_t lim = dn ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
                if (mag <= lim) {
                    tt_VariantInit(pvar);
                    pvar->vt = VT_CY;
                    pvar->cyVal.int64 = dn ? (int64_t)(0ull - mag) : (int64_t)mag;
                    return S_OK;
                }
            }
        }
    }
    if (dwVtBits & VTBIT_DECIMAL) {
        DECIMAL_ dec;
        HRESULT hr = parse_num_to_dec(rgbDig, ndig, pwr, neg, is_zero, &dec);
        if (hr == S_OK) {
            tt_VariantInit(pvar);
            pvar->decVal = dec;
            pvar->vt = VT_DECIMAL;
            return S_OK;
        }
    }
    if ((dwVtBits & INT_BITS) && !(dwVtBits & FLT_BITS)) {
        return parse_num_try_int(rgbDig, ndig, pwr, neg, is_zero, fits_u64, u64val, dwVtBits, pvar, true);
    }
    return DISP_E_OVERFLOW;
}

/* Parse string into a single target VTBIT_* using VarParseNumFromStr + VarNumFromParseNum */
static WINAPI TT_NOSP HRESULT parse_str_to_vt(const WCHAR *s, LCID lcid, ULONG flags, ULONG vtbit, VARIANT *out)
{
    if (!s) return DISP_E_TYPEMISMATCH;   /* no string is no number (Windows) */
    if (!out) return E_INVALIDARG;
    BYTE digs[64];
    NUMPARSE np = {};
    np.cDig = 64;
    np.dwInFlags = NUMPRS_STD;
    HRESULT hr = tt_VarParseNumFromStr(s, lcid, flags, &np, digs);
    if (hr < 0) return hr;
    return tt_VarNumFromParseNum(&np, digs, vtbit, out);
}

/* a string as one numeric VARTYPE (VariantChangeType's BSTR source, oleaut32.cpp); a NULL BSTR is an empty one */
WINAPI TT_NOSP HRESULT tt_ole_num_from_str_ms(const WCHAR *s, LCID lcid, ULONG flags, VARTYPE vt, VARIANT *out)
{
    static const WCHAR empty[1] = {};
    return parse_str_to_vt(s ? s : empty, lcid, flags, 1u << vt, out);
}
HRESULT tt_ole_num_from_str(const WCHAR *s, LCID lcid, ULONG flags, VARTYPE vt, VARIANT *out)
{
    return tt_ole_num_from_str_ms(s, lcid, flags, vt, out);
}

/* ================================================================== VarDec* arithmetic (11 exports) */

static WINAPI HRESULT tt_VarDecNeg(const DECIMAL_ *pdecIn, DECIMAL_ *pdecResult)
{
    DECIMAL_ d;
    if (!pdecIn || !pdecResult || !tt_probe_peek_copy(&d, pdecIn, sizeof(d))) return E_INVALIDARG;
    d.wReserved = 0;
    d.sign ^= 0x80;
    return tt_probe_poke_copy(pdecResult, &d, sizeof(d)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_VarDecAbs(const DECIMAL_ *pdecIn, DECIMAL_ *pdecResult)
{
    DECIMAL_ d;
    if (!pdecIn || !pdecResult || !tt_probe_peek_copy(&d, pdecIn, sizeof(d))) return E_INVALIDARG;
    d.wReserved = 0;
    d.sign &= (BYTE)~0x80;
    return tt_probe_poke_copy(pdecResult, &d, sizeof(d)) ? S_OK : E_INVALIDARG;
}

static WINAPI TT_NOSP HRESULT tt_VarDecFix(const DECIMAL_ *pdecIn, DECIMAL_ *pdecResult)
{
    DECIMAL_ in, out;
    if (!pdecIn || !pdecResult || !tt_probe_peek_copy(&in, pdecIn, sizeof(in)) || !dec_valid(&in)) return E_INVALIDARG;
    u192 m = u192::from_dec(in);
    for (int i = 0; i < in.scale; i++) m.divmod_u32(10);
    bool neg = dec_is_neg(&in) && !m.zero();
    HRESULT hr = dec_pack(m, 0, neg, &out);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(pdecResult, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}

static WINAPI TT_NOSP HRESULT tt_VarDecInt(const DECIMAL_ *pdecIn, DECIMAL_ *pdecResult)
{
    DECIMAL_ in, out;
    if (!pdecIn || !pdecResult || !tt_probe_peek_copy(&in, pdecIn, sizeof(in)) || !dec_valid(&in)) return E_INVALIDARG;
    u192 m = u192::from_dec(in);
    bool had_frac = false;
    for (int i = 0; i < in.scale; i++) {
        if (m.divmod_u32(10) != 0) had_frac = true;
    }
    bool neg = dec_is_neg(&in);
    if (neg && had_frac) {
        if (m.add_u32(1) != 0 || !m.fits96()) return DISP_E_OVERFLOW;
    }
    if (m.zero()) neg = false;
    HRESULT hr = dec_pack(m, 0, neg, &out);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(pdecResult, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}

static WINAPI TT_NOSP HRESULT tt_VarDecRound(const DECIMAL_ *pdecIn, int cDecimals, DECIMAL_ *pdecResult)
{
    DECIMAL_ in, out;
    if (!pdecIn || !pdecResult || cDecimals < 0 || !tt_probe_peek_copy(&in, pdecIn, sizeof(in)) || !dec_valid(&in)) return E_INVALIDARG;
    if (cDecimals >= in.scale) {
        in.wReserved = 0;
        return tt_probe_poke_copy(pdecResult, &in, sizeof(in)) ? S_OK : E_INVALIDARG;
    }
    u192 m = u192::from_dec(in);
    int drop = in.scale - cDecimals;
    bool sticky = false;
    uint32_t first = 0;
    for (int i = 0; i < drop; i++) {
        if (i > 0 && first != 0) sticky = true;
        first = m.divmod_u32(10);
    }
    if (first > 5 || (first == 5 && (sticky || m.odd()))) {
        m.add_u32(1);
    }
    HRESULT hr = dec_pack(m, cDecimals, dec_is_neg(&in), &out);
    if (hr < 0) return hr;
    return tt_probe_poke_copy(pdecResult, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}

static WINAPI TT_NOSP HRESULT dec_add_sub(const DECIMAL_ *a, const DECIMAL_ *b, bool subtract, DECIMAL_ *out)
{
    if (!dec_valid(a) || !dec_valid(b) || !out) return E_INVALIDARG;
    /* zero operands take the general path too: Win11 aligns their scale (0.0000 - -1 = 1.0000) and keeps the signs */
    bool aneg = dec_is_neg(a);
    bool bneg = dec_is_neg(b) ^ subtract;

    u192 ma = u192::from_dec(*a);
    u192 mb = u192::from_dec(*b);
    int sa = a->scale, sb = b->scale;
    int sc = sa > sb ? sa : sb;

    /* Align scales in 192-bit (96 bits * 10^28 <= 96 + 94 = 190 bits, fits in u192!) */
    while (sa < sc) { ma.mul_u32(10); sa++; }
    while (sb < sc) { mb.mul_u32(10); sb++; }

    u192 res;
    bool rneg = false;
    if (aneg == bneg) {
        res = ma;
        if (res.add(mb) != 0) return DISP_E_OVERFLOW;
        rneg = aneg;
    } else {
        int c = ma.cmp(mb);
        if (c == 0) {
            /* a zero sum: the sign of the operand with the smaller scale; with equal scales the left one's (x64)
             * or the right one's (x86) */
            bool zneg = (a->scale != b->scale) ? (a->scale > b->scale ? bneg : aneg)
#if defined(__i386__)
                                               : bneg;
#else
                                               : aneg;
#endif
            return dec_pack(res, sc, zneg, out);
        } else if (c > 0) {
            res = ma; res.sub(mb); rneg = aneg;
        } else {
            res = mb; res.sub(ma); rneg = bneg;
        }
    }
    return dec_pack(res, sc, rneg, out);
}

static WINAPI TT_NOSP HRESULT tt_VarDecAdd(const DECIMAL_ *pdecLeft, const DECIMAL_ *pdecRight, DECIMAL_ *pdecResult)
{
    return dec_add_sub(pdecLeft, pdecRight, false, pdecResult);
}

static WINAPI TT_NOSP HRESULT tt_VarDecSub(const DECIMAL_ *pdecLeft, const DECIMAL_ *pdecRight, DECIMAL_ *pdecResult)
{
    return dec_add_sub(pdecLeft, pdecRight, true, pdecResult);
}

static WINAPI TT_NOSP HRESULT tt_VarDecMul(const DECIMAL_ *pdecLeft, const DECIMAL_ *pdecRight, DECIMAL_ *pdecResult)
{
    if (!dec_valid(pdecLeft) || !dec_valid(pdecRight) || !pdecResult) return E_INVALIDARG;
    bool neg = dec_is_neg(pdecLeft) != dec_is_neg(pdecRight);
    int sc = pdecLeft->scale + pdecRight->scale;
    if (dec_is_zero(pdecLeft) || dec_is_zero(pdecRight)) {
        u192 z;
        return dec_pack(z, sc > 28 ? 28 : sc, neg, pdecResult);   /* Win11 keeps the sign of a zero product */
    }
    u192 prod = u192::mul96(*pdecLeft, *pdecRight);
    return dec_pack(prod, sc, neg, pdecResult);
}

/* Exact 96-bit DECIMAL division using long division producing up to 30 significant digits */
static WINAPI TT_NOSP HRESULT tt_VarDecDiv(const DECIMAL_ *pdecLeft, const DECIMAL_ *pdecRight, DECIMAL_ *pdecResult)
{
    if (!dec_valid(pdecLeft) || !dec_valid(pdecRight) || !pdecResult) return E_INVALIDARG;
    if (dec_is_zero(pdecRight)) return DISP_E_DIVBYZERO;
    if (dec_is_zero(pdecLeft)) {
        memset(pdecResult, 0, sizeof *pdecResult);
        if (dec_is_neg(pdecLeft) != dec_is_neg(pdecRight)) pdecResult->sign = 0x80;   /* signed zero, as Win11 */
        return S_OK;
    }

    bool neg = dec_is_neg(pdecLeft) != dec_is_neg(pdecRight);
    u192 num = u192::from_dec(*pdecLeft);
    u192 den = u192::from_dec(*pdecRight);
    int sc = (int)pdecLeft->scale - (int)pdecRight->scale;

    /* Binary long division helper: q = floor(a / b), rem = a % b (returns false if q > 96 bits) */
    auto div_step = [](const u192 &a, const u192 &b, u192 &q, u192 &rem) {
        q = u192{};
        rem = u192{};
        for (int bit = 191; bit >= 0; bit--) {
            /* rem <<= 1 */
            uint32_t carry = (a.w[bit / 32] >> (bit % 32)) & 1u;
            for (int i = 0; i < 6; i++) {
                uint32_t nc = rem.w[i] >> 31;
                rem.w[i] = (rem.w[i] << 1) | carry;
                carry = nc;
            }
            if (rem.cmp(b) >= 0) {
                rem.sub(b);
                q.w[bit / 32] |= (1u << (bit % 32));
            }
        }
    };

    u192 q, rem;
    div_step(num, den, q, rem);
    bool had_rem = !rem.zero();

    /* Multiply quotient and remainder by 10 until quotient would overflow 96 bits or scale reaches 28 */
    while (!rem.zero() && sc < 28) {
        u192 q10 = q;
        if (q10.mul_u32(10) != 0 || !q10.fits96()) break;
        u192 rem10 = rem;
        if (rem10.mul_u32(10) != 0) break;
        u192 dq, nrem;
        div_step(rem10, den, dq, nrem);
        if (q10.add(dq) != 0 || !q10.fits96()) break;
        q = q10;
        rem = nrem;
        sc++;
    }

    /* Round half to even based on remaining fraction rem / den */
    if (!rem.zero()) {
        /* Compare 2 * rem vs den */
        u192 r2 = rem;
        uint32_t ov = r2.mul_u32(2);
        int cmp2 = ov ? 1 : r2.cmp(den);
        if (cmp2 > 0 || (cmp2 == 0 && q.odd())) {
            q.add_u32(1);
        }
    }

    /* Strip trailing zeros when scale > 0 (x86 oleaut32 preserves initial scale on exact division) */
#if defined(__i386__)
    if (had_rem)
#else
    (void)had_rem;
#endif
    while (sc > 0 && !q.zero()) {
        u192 tmp = q;
        if (tmp.divmod_u32(10) != 0) break;
        q = tmp;
        sc--;
    }

    return dec_pack(q, sc, neg, pdecResult);
}

static WINAPI TT_NOSP HRESULT tt_VarDecCmp(const DECIMAL_ *pdecLeft, const DECIMAL_ *pdecRight)
{
    if (!dec_valid(pdecLeft) || !dec_valid(pdecRight)) return E_INVALIDARG;
    bool lz = dec_is_zero(pdecLeft), rz = dec_is_zero(pdecRight);
    if (lz && rz) return VARCMP_EQ;
    bool lneg = !lz && dec_is_neg(pdecLeft);
    bool rneg = !rz && dec_is_neg(pdecRight);
    if (lneg != rneg) return lneg ? VARCMP_LT : VARCMP_GT;

    u192 ma = u192::from_dec(*pdecLeft);
    u192 mb = u192::from_dec(*pdecRight);
    int sa = pdecLeft->scale, sb = pdecRight->scale;
    while (sa < sb) { ma.mul_u32(10); sa++; }
    while (sb < sa) { mb.mul_u32(10); sb++; }
    int c = ma.cmp(mb);
    if (c == 0) return VARCMP_EQ;
    if (lneg) c = -c;
    return c < 0 ? VARCMP_LT : VARCMP_GT;
}

static WINAPI TT_NOSP HRESULT tt_VarDecCmpR8(const DECIMAL_ *pdecLeft, DOUBLE dblRight)
{
    if (!dec_valid(pdecLeft)) return E_INVALIDARG;
    if (isnan(dblRight)) return VARCMP_LT;
    if (isinf(dblRight)) return dblRight > 0 ? VARCMP_LT : VARCMP_GT;
    DECIMAL_ rdec = {};
    if (tt_ole_dec_from_r8(dblRight, &rdec) == S_OK) {
        return tt_VarDecCmp(pdecLeft, &rdec);
    }
    /* dblRight magnitude exceeds DECIMAL range (> ~7.92e28) */
    return dblRight > 0 ? VARCMP_LT : VARCMP_GT;
}

/* ================================================================== VarCy* arithmetic (12 exports) */

static WINAPI HRESULT tt_VarCyNeg(CY_ cyIn, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    if (cyIn.int64 == INT64_MIN) return DISP_E_OVERFLOW;
    pcyResult->int64 = -cyIn.int64;
    return S_OK;
}

static WINAPI HRESULT tt_VarCyAbs(CY_ cyIn, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    if (cyIn.int64 == INT64_MIN) return DISP_E_OVERFLOW;
    pcyResult->int64 = cyIn.int64 < 0 ? -cyIn.int64 : cyIn.int64;
    return S_OK;
}

static WINAPI HRESULT tt_VarCyAdd(CY_ cyLeft, CY_ cyRight, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    LONGLONG r = 0;
    if (__builtin_add_overflow(cyLeft.int64, cyRight.int64, &r)) return DISP_E_OVERFLOW;
    pcyResult->int64 = r;
    return S_OK;
}

static WINAPI HRESULT tt_VarCySub(CY_ cyLeft, CY_ cyRight, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    LONGLONG r = 0;
    if (__builtin_sub_overflow(cyLeft.int64, cyRight.int64, &r)) return DISP_E_OVERFLOW;
    pcyResult->int64 = r;
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_VarCyMul(CY_ cyLeft, CY_ cyRight, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    bool neg = (cyLeft.int64 < 0) != (cyRight.int64 < 0);
    uint64_t a = cyLeft.int64 < 0 ? (0ull - (uint64_t)cyLeft.int64) : (uint64_t)cyLeft.int64;
    uint64_t b = cyRight.int64 < 0 ? (0ull - (uint64_t)cyRight.int64) : (uint64_t)cyRight.int64;
    u128 prod = u128::mul64(a, b);
    uint32_t rem = prod.divmod(10000u);
    if (rem > 5000u || (rem == 5000u && prod.odd())) prod = prod + u128(1);
    uint64_t lim = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    if (prod.hi != 0 || prod.lo > lim) return DISP_E_OVERFLOW;
    pcyResult->int64 = neg ? (LONGLONG)(0ull - prod.lo) : (LONGLONG)prod.lo;
    return S_OK;
}

static WINAPI HRESULT tt_VarCyMulI4(CY_ cyLeft, LONG lRight, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    LONGLONG r = 0;
    if (__builtin_mul_overflow(cyLeft.int64, (LONGLONG)lRight, &r)) return DISP_E_OVERFLOW;
    pcyResult->int64 = r;
    return S_OK;
}

static WINAPI HRESULT tt_VarCyMulI8(CY_ cyLeft, LONGLONG lRight, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    LONGLONG r = 0;
    if (__builtin_mul_overflow(cyLeft.int64, lRight, &r)) return DISP_E_OVERFLOW;
    pcyResult->int64 = r;
    return S_OK;
}

static WINAPI HRESULT tt_VarCyFix(CY_ cyIn, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    pcyResult->int64 = (cyIn.int64 / CY_SCALE) * CY_SCALE;
    return S_OK;
}

static WINAPI HRESULT tt_VarCyInt(CY_ cyIn, CY_ *pcyResult)
{
    if (!pcyResult) return E_INVALIDARG;
    int64_t rem = cyIn.int64 % CY_SCALE;
    int64_t truncated = cyIn.int64 - rem;
    if (rem < 0) {
        if (__builtin_sub_overflow(truncated, CY_SCALE, &truncated)) return DISP_E_OVERFLOW;
    }
    pcyResult->int64 = truncated;
    return S_OK;
}

static WINAPI HRESULT tt_VarCyRound(CY_ cyIn, INT cDecimals, CY_ *pcyResult)
{
    if (!pcyResult || cDecimals < 0) return E_INVALIDARG;
    if (cDecimals >= 4) {
        return tt_probe_poke_copy(pcyResult, &cyIn, sizeof(cyIn)) ? S_OK : E_INVALIDARG;
    }
    static const uint64_t divs[4] = { 10000u, 1000u, 100u, 10u };
    uint64_t d = divs[cDecimals];
    bool neg = cyIn.int64 < 0;
    uint64_t mag = neg ? (0ull - (uint64_t)cyIn.int64) : (uint64_t)cyIn.int64;
    uint64_t q = mag / d;
    uint64_t r = mag % d;
    uint64_t half = d / 2u;
    if (r > half || (r == half && (q & 1u))) q++;
    u128 scaled = u128::mul64(q, d);
    uint64_t lim = neg ? ((uint64_t)INT64_MAX + 1u) : (uint64_t)INT64_MAX;
    if (scaled.hi != 0 || scaled.lo > lim) return DISP_E_OVERFLOW;
    CY_ out;
    out.int64 = neg ? (LONGLONG)(0ull - scaled.lo) : (LONGLONG)scaled.lo;
    return tt_probe_poke_copy(pcyResult, &out, sizeof(out)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_VarCyCmp(CY_ cyLeft, CY_ cyRight)
{
    if (cyLeft.int64 < cyRight.int64) return VARCMP_LT;
    if (cyLeft.int64 > cyRight.int64) return VARCMP_GT;
    return VARCMP_EQ;
}

static WINAPI TT_NOSP HRESULT tt_VarCyCmpR8(CY_ cyLeft, DOUBLE dblRight)
{
    if (isnan(dblRight)) return VARCMP_LT;
    if (isinf(dblRight)) return dblRight > 0 ? VARCMP_LT : VARCMP_GT;
    /* Exact comparison via DECIMAL (avoids 10-bit precision loss and IEEE-754 CY_MAX_D rounding) */
    DECIMAL_ dl = {};
    dl.scale = 4;
    dl.sign = (cyLeft.int64 < 0) ? 0x80 : 0;
    dl.Lo64 = (cyLeft.int64 < 0) ? (0ull - (uint64_t)cyLeft.int64) : (uint64_t)cyLeft.int64;
    return tt_VarDecCmpR8(&dl, dblRight);
}

/* ================================================================== VarR4CmpR8 / VarR8Pow / VarR8Round (3 exports) */

static WINAPI HRESULT tt_VarR4CmpR8(float fltLeft, double dblRight)
{
    double l = (double)fltLeft;
    bool ln = isnan(l), rn = isnan(dblRight);
    if (ln && rn) return VARCMP_EQ;
    if (ln) return VARCMP_LT;
    if (rn) return VARCMP_GT;
    if (l < dblRight) return VARCMP_LT;
    if (l > dblRight) return VARCMP_GT;
    return VARCMP_EQ;
}

static WINAPI HRESULT tt_VarR8Pow(double dblLeft, double dblRight, double *pdblResult)
{
    if (!pdblResult) return E_INVALIDARG;
    if (isnan(dblLeft) || isnan(dblRight)) return E_INVALIDARG;
    if (dblLeft < 0.0 && trunc(dblRight) != dblRight) return E_INVALIDARG;
    if (dblLeft == 0.0 && dblRight < 0.0) return DISP_E_DIVBYZERO;
    double r = pow(dblLeft, dblRight);
    if (isnan(r)) return E_INVALIDARG;
    if (!isfinite(r)) return DISP_E_OVERFLOW;
    return tt_probe_poke_copy(pdblResult, &r, sizeof(r)) ? S_OK : E_INVALIDARG;
}

static WINAPI HRESULT tt_VarR8Round(double dblIn, int cDecimals, double *pdblResult)
{
    if (!pdblResult || cDecimals < 0) return E_INVALIDARG;
    if (!isfinite(dblIn)) return DISP_E_OVERFLOW;
    double res = dblIn;
    if (cDecimals <= 308) {
        double scale = pow(10.0, cDecimals);
        double scaled = dblIn * scale;
        if (isfinite(scaled)) {
            res = bank_round(scaled) / scale;
#if !defined(__i386__)
            res += 0.0;   /* x64 Win11 rounds -0.0 to +0.0; x86 keeps the sign */
#endif
        }
    }
    return tt_probe_poke_copy(pdblResult, &res, sizeof(res)) ? S_OK : E_INVALIDARG;
}

/* ================================================================== Var<Dst>From<Src> matrix (193 exports) */

/* --- VarBoolFrom* (14) --- */
static WINAPI HRESULT tt_VarBoolFromI1(signed char v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromUI1(BYTE v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromI2(SHORT v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromUI2(USHORT v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromI4(LONG v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromUI4(ULONG v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromI8(LONGLONG v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromUI8(ULONGLONG v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromR4(float v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = (v != 0.0f) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromR8(double v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = (v != 0.0) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromDate(DATE v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = (v != 0.0) ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromCy(CY_ v, VARIANT_BOOL *o) { if (!o) return E_INVALIDARG; *o = v.int64 ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
static WINAPI HRESULT tt_VarBoolFromDec(const DECIMAL_ *v, VARIANT_BOOL *o)
{
    if (!dec_valid(v) || !o) return E_INVALIDARG;
    *o = dec_is_zero(v) ? VARIANT_FALSE : VARIANT_TRUE;
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_VarBoolFromDisp(IDispatch *d, LCID lcid, VARIANT_BOOL *o) { return var_from_disp_impl<VT_BOOL>(d, lcid, 0, o); }

/* --- VarI1From* (15) --- */
static WINAPI HRESULT tt_VarI1FromUI1(BYTE v, signed char *o) { if (!o) return E_INVALIDARG; if (v > 127) return DISP_E_OVERFLOW; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromI2(SHORT v, signed char *o) { if (!o) return E_INVALIDARG; if (v < -128 || v > 127) return DISP_E_OVERFLOW; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromUI2(USHORT v, signed char *o) { if (!o) return E_INVALIDARG; if (v > 127) return DISP_E_OVERFLOW; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromI4(LONG v, signed char *o) { if (!o) return E_INVALIDARG; if (v < -128 || v > 127) return DISP_E_OVERFLOW; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromUI4(ULONG v, signed char *o) { if (!o) return E_INVALIDARG; if (v > 127) return DISP_E_OVERFLOW; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromI8(LONGLONG v, signed char *o) { if (!o) return E_INVALIDARG; if (v < -128 || v > 127) return DISP_E_OVERFLOW; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromUI8(ULONGLONG v, signed char *o) { if (!o) return E_INVALIDARG; if (v > 127) return DISP_E_OVERFLOW; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromBool(VARIANT_BOOL v, signed char *o) { if (!o) return E_INVALIDARG; *o = (signed char)v; return S_OK; }
static WINAPI HRESULT tt_VarI1FromR4(float v, signed char *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, -128, 127, &r); if (hr >= 0) *o = (signed char)r; return hr; }
static WINAPI HRESULT tt_VarI1FromR8(double v, signed char *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, -128, 127, &r); if (hr >= 0) *o = (signed char)r; return hr; }
static WINAPI HRESULT tt_VarI1FromDate(DATE v, signed char *o) { return tt_VarI1FromR8(v, o); }
static WINAPI HRESULT tt_VarI1FromCy(CY_ v, signed char *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = cy_to_signed(v, -128, 127, &r); if (hr >= 0) *o = (signed char)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarI1FromDec(const DECIMAL_ *v, signed char *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dec_to_signed(v, -128, 127, &r); if (hr >= 0) *o = (signed char)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarI1FromDisp(IDispatch *d, LCID lcid, signed char *o) { return var_from_disp_impl<VT_I1>(d, lcid, 0, o); }
static WINAPI TT_NOSP HRESULT tt_VarI1FromStr(const WCHAR *s, LCID lcid, ULONG flags, signed char *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!o) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = parse_str_to_vt(s, lcid, flags, VTBIT_I1, &v);
    if (hr >= 0) *o = (signed char)v.cVal;
    return hr;
}

/* --- VarUI1From* (15) --- */
static WINAPI HRESULT tt_VarUI1FromI1(signed char v, BYTE *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromI2(SHORT v, BYTE *o) { if (!o) return E_INVALIDARG; if (v < 0 || v > 255) return DISP_E_OVERFLOW; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromUI2(USHORT v, BYTE *o) { if (!o) return E_INVALIDARG; if (v > 255) return DISP_E_OVERFLOW; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromI4(LONG v, BYTE *o) { if (!o) return E_INVALIDARG; if (v < 0 || v > 255) return DISP_E_OVERFLOW; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromUI4(ULONG v, BYTE *o) { if (!o) return E_INVALIDARG; if (v > 255) return DISP_E_OVERFLOW; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromI8(LONGLONG v, BYTE *o) { if (!o) return E_INVALIDARG; if (v < 0 || v > 255) return DISP_E_OVERFLOW; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromUI8(ULONGLONG v, BYTE *o) { if (!o) return E_INVALIDARG; if (v > 255) return DISP_E_OVERFLOW; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromBool(VARIANT_BOOL v, BYTE *o) { if (!o) return E_INVALIDARG; *o = (BYTE)v; return S_OK; }
static WINAPI HRESULT tt_VarUI1FromR4(float v, BYTE *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, 255u, &r); if (hr >= 0) *o = (BYTE)r; return hr; }
static WINAPI HRESULT tt_VarUI1FromR8(double v, BYTE *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, 255u, &r); if (hr >= 0) *o = (BYTE)r; return hr; }
static WINAPI HRESULT tt_VarUI1FromDate(DATE v, BYTE *o) { return tt_VarUI1FromR8(v, o); }
static WINAPI HRESULT tt_VarUI1FromCy(CY_ v, BYTE *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = cy_to_unsigned(v, 255u, &r); if (hr >= 0) *o = (BYTE)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI1FromDec(const DECIMAL_ *v, BYTE *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dec_to_unsigned(v, 255u, &r); if (hr >= 0) *o = (BYTE)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI1FromDisp(IDispatch *d, LCID lcid, BYTE *o) { return var_from_disp_impl<VT_UI1>(d, lcid, 0, o); }
static WINAPI TT_NOSP HRESULT tt_VarUI1FromStr(const WCHAR *s, LCID lcid, ULONG flags, BYTE *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!o) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = parse_str_to_vt(s, lcid, flags, VTBIT_UI1, &v);
    if (hr >= 0) *o = v.bVal;
    return hr;
}

/* --- VarI2From* (15) --- */
static WINAPI HRESULT tt_VarI2FromI1(signed char v, SHORT *o) { if (!o) return E_INVALIDARG; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromUI1(BYTE v, SHORT *o) { if (!o) return E_INVALIDARG; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromUI2(USHORT v, SHORT *o) { if (!o) return E_INVALIDARG; if (v > 32767) return DISP_E_OVERFLOW; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromI4(LONG v, SHORT *o) { if (!o) return E_INVALIDARG; if (v < -32768 || v > 32767) return DISP_E_OVERFLOW; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromUI4(ULONG v, SHORT *o) { if (!o) return E_INVALIDARG; if (v > 32767) return DISP_E_OVERFLOW; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromI8(LONGLONG v, SHORT *o) { if (!o) return E_INVALIDARG; if (v < -32768 || v > 32767) return DISP_E_OVERFLOW; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromUI8(ULONGLONG v, SHORT *o) { if (!o) return E_INVALIDARG; if (v > 32767) return DISP_E_OVERFLOW; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromBool(VARIANT_BOOL v, SHORT *o) { if (!o) return E_INVALIDARG; *o = (SHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarI2FromR4(float v, SHORT *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, -32768, 32767, &r); if (hr >= 0) *o = (SHORT)r; return hr; }
static WINAPI HRESULT tt_VarI2FromR8(double v, SHORT *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, -32768, 32767, &r); if (hr >= 0) *o = (SHORT)r; return hr; }
static WINAPI HRESULT tt_VarI2FromDate(DATE v, SHORT *o) { return tt_VarI2FromR8(v, o); }
static WINAPI HRESULT tt_VarI2FromCy(CY_ v, SHORT *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = cy_to_signed(v, -32768, 32767, &r); if (hr >= 0) *o = (SHORT)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarI2FromDec(const DECIMAL_ *v, SHORT *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dec_to_signed(v, -32768, 32767, &r); if (hr >= 0) *o = (SHORT)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarI2FromDisp(IDispatch *d, LCID lcid, SHORT *o) { return var_from_disp_impl<VT_I2>(d, lcid, 0, o); }
static WINAPI TT_NOSP HRESULT tt_VarI2FromStr(const WCHAR *s, LCID lcid, ULONG flags, SHORT *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!o) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = parse_str_to_vt(s, lcid, flags, VTBIT_I2, &v);
    if (hr >= 0) *o = v.iVal;
    return hr;
}

/* --- VarUI2From* (15) --- */
static WINAPI HRESULT tt_VarUI2FromI1(signed char v, USHORT *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromUI1(BYTE v, USHORT *o) { if (!o) return E_INVALIDARG; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromI2(SHORT v, USHORT *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromI4(LONG v, USHORT *o) { if (!o) return E_INVALIDARG; if (v < 0 || v > 65535) return DISP_E_OVERFLOW; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromUI4(ULONG v, USHORT *o) { if (!o) return E_INVALIDARG; if (v > 65535) return DISP_E_OVERFLOW; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromI8(LONGLONG v, USHORT *o) { if (!o) return E_INVALIDARG; if (v < 0 || v > 65535) return DISP_E_OVERFLOW; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromUI8(ULONGLONG v, USHORT *o) { if (!o) return E_INVALIDARG; if (v > 65535) return DISP_E_OVERFLOW; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromBool(VARIANT_BOOL v, USHORT *o) { if (!o) return E_INVALIDARG; *o = (USHORT)v; return S_OK; }
static WINAPI HRESULT tt_VarUI2FromR4(float v, USHORT *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, 65535u, &r); if (hr >= 0) *o = (USHORT)r; return hr; }
static WINAPI HRESULT tt_VarUI2FromR8(double v, USHORT *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, 65535u, &r); if (hr >= 0) *o = (USHORT)r; return hr; }
static WINAPI HRESULT tt_VarUI2FromDate(DATE v, USHORT *o) { return tt_VarUI2FromR8(v, o); }
static WINAPI HRESULT tt_VarUI2FromCy(CY_ v, USHORT *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = cy_to_unsigned(v, 65535u, &r); if (hr >= 0) *o = (USHORT)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI2FromDec(const DECIMAL_ *v, USHORT *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dec_to_unsigned(v, 65535u, &r); if (hr >= 0) *o = (USHORT)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI2FromDisp(IDispatch *d, LCID lcid, USHORT *o) { return var_from_disp_impl<VT_UI2>(d, lcid, 0, o); }
static WINAPI TT_NOSP HRESULT tt_VarUI2FromStr(const WCHAR *s, LCID lcid, ULONG flags, USHORT *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!o) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = parse_str_to_vt(s, lcid, flags, VTBIT_UI2, &v);
    if (hr >= 0) *o = v.uiVal;
    return hr;
}

/* --- VarI4From* (12; Str/R8 in oleaut32.cpp, Dec in oleaut32_num.cpp) --- */
static WINAPI HRESULT tt_VarI4FromI1(signed char v, LONG *o) { if (!o) return E_INVALIDARG; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromUI1(BYTE v, LONG *o) { if (!o) return E_INVALIDARG; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromI2(SHORT v, LONG *o) { if (!o) return E_INVALIDARG; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromUI2(USHORT v, LONG *o) { if (!o) return E_INVALIDARG; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromUI4(ULONG v, LONG *o) { if (!o) return E_INVALIDARG; if (v > (ULONG)INT32_MAX) return DISP_E_OVERFLOW; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromI8(LONGLONG v, LONG *o) { if (!o) return E_INVALIDARG; if (v < INT32_MIN || v > INT32_MAX) return DISP_E_OVERFLOW; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromUI8(ULONGLONG v, LONG *o) { if (!o) return E_INVALIDARG; if (v > (ULONGLONG)INT32_MAX) return DISP_E_OVERFLOW; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromBool(VARIANT_BOOL v, LONG *o) { if (!o) return E_INVALIDARG; *o = (LONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI4FromR4(float v, LONG *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, INT32_MIN, INT32_MAX, &r); if (hr >= 0) *o = (LONG)r; return hr; }
static WINAPI HRESULT tt_VarI4FromDate(DATE v, LONG *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, INT32_MIN, INT32_MAX, &r); if (hr >= 0) *o = (LONG)r; return hr; }
static WINAPI HRESULT tt_VarI4FromCy(CY_ v, LONG *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = cy_to_signed(v, INT32_MIN, INT32_MAX, &r); if (hr >= 0) *o = (LONG)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarI4FromDisp(IDispatch *d, LCID lcid, LONG *o) { return var_from_disp_impl<VT_I4>(d, lcid, 0, o); }

/* --- VarUI4From* (14; Str in oleaut32.cpp) --- */
static WINAPI HRESULT tt_VarUI4FromI1(signed char v, ULONG *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (ULONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI4FromUI1(BYTE v, ULONG *o) { if (!o) return E_INVALIDARG; *o = (ULONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI4FromI2(SHORT v, ULONG *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (ULONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI4FromUI2(USHORT v, ULONG *o) { if (!o) return E_INVALIDARG; *o = (ULONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI4FromI4(LONG v, ULONG *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (ULONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI4FromI8(LONGLONG v, ULONG *o) { if (!o) return E_INVALIDARG; if (v < 0 || v > (LONGLONG)UINT32_MAX) return DISP_E_OVERFLOW; *o = (ULONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI4FromUI8(ULONGLONG v, ULONG *o) { if (!o) return E_INVALIDARG; if (v > (ULONGLONG)UINT32_MAX) return DISP_E_OVERFLOW; *o = (ULONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI4FromBool(VARIANT_BOOL v, ULONG *o) { if (!o) return E_INVALIDARG; *o = (ULONG)(LONG)v; return S_OK; }   /* sign-extended, as Windows (vartype.c:1728) */
static WINAPI HRESULT tt_VarUI4FromR4(float v, ULONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, UINT32_MAX, &r); if (hr >= 0) *o = (ULONG)r; return hr; }
static WINAPI HRESULT tt_VarUI4FromR8(double v, ULONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, UINT32_MAX, &r); if (hr >= 0) *o = (ULONG)r; return hr; }
static WINAPI HRESULT tt_VarUI4FromDate(DATE v, ULONG *o) { return tt_VarUI4FromR8(v, o); }
static WINAPI HRESULT tt_VarUI4FromCy(CY_ v, ULONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = cy_to_unsigned(v, UINT32_MAX, &r); if (hr >= 0) *o = (ULONG)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI4FromDec(const DECIMAL_ *v, ULONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dec_to_unsigned(v, UINT32_MAX, &r); if (hr >= 0) *o = (ULONG)r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI4FromDisp(IDispatch *d, LCID lcid, ULONG *o) { return var_from_disp_impl<VT_UI4>(d, lcid, 0, o); }

/* --- VarI8From* (12; Str in oleaut32.cpp, Dec in oleaut32_num.cpp; note I4 is absent from missing list? Wait: let's check!) --- */
static WINAPI HRESULT tt_VarI8FromI1(signed char v, LONGLONG *o) { if (!o) return E_INVALIDARG; *o = (LONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI8FromUI1(BYTE v, LONGLONG *o) { if (!o) return E_INVALIDARG; *o = (LONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI8FromI2(SHORT v, LONGLONG *o) { if (!o) return E_INVALIDARG; *o = (LONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI8FromUI2(USHORT v, LONGLONG *o) { if (!o) return E_INVALIDARG; *o = (LONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI8FromUI4(ULONG v, LONGLONG *o) { if (!o) return E_INVALIDARG; *o = (LONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI8FromUI8(ULONGLONG v, LONGLONG *o) { if (!o) return E_INVALIDARG; if (v > (ULONGLONG)INT64_MAX) return DISP_E_OVERFLOW; *o = (LONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI8FromBool(VARIANT_BOOL v, LONGLONG *o) { if (!o) return E_INVALIDARG; *o = (LONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarI8FromR4(float v, LONGLONG *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, INT64_MIN, INT64_MAX, &r); if (hr >= 0) *o = r; return hr; }
static WINAPI HRESULT tt_VarI8FromR8(double v, LONGLONG *o) { if (!o) return E_INVALIDARG; int64_t r; HRESULT hr = dbl_to_signed(v, INT64_MIN, INT64_MAX, &r); if (hr >= 0) *o = r; return hr; }
static WINAPI HRESULT tt_VarI8FromDate(DATE v, LONGLONG *o) { return tt_VarI8FromR8(v, o); }
static WINAPI HRESULT tt_VarI8FromCy(CY_ v, LONGLONG *o)
{
    if (!o) return E_INVALIDARG;
    if (v.int64 < 0) {
        /* Windows oleaut32!VarI8FromCy off-by-one for negative CY values (WinXP through Win11 26100) */
        *o = (v.int64 / CY_SCALE) - 1;
        return S_OK;
    }
    int64_t r; HRESULT hr = cy_to_signed(v, INT64_MIN, INT64_MAX, &r); if (hr >= 0) *o = r; return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarI8FromDisp(IDispatch *d, LCID lcid, LONGLONG *o) { return var_from_disp_impl<VT_I8>(d, lcid, 0, o); }

/* --- VarUI8From* (14; I4 is not in oleaut32.spec — Wait: let's check!) --- */
static WINAPI HRESULT tt_VarUI8FromI1(signed char v, ULONGLONG *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (ULONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI8FromUI1(BYTE v, ULONGLONG *o) { if (!o) return E_INVALIDARG; *o = (ULONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI8FromI2(SHORT v, ULONGLONG *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (ULONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI8FromUI2(USHORT v, ULONGLONG *o) { if (!o) return E_INVALIDARG; *o = (ULONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI8FromUI4(ULONG v, ULONGLONG *o) { if (!o) return E_INVALIDARG; *o = (ULONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI8FromI8(LONGLONG v, ULONGLONG *o) { if (!o) return E_INVALIDARG; if (v < 0) return DISP_E_OVERFLOW; *o = (ULONGLONG)v; return S_OK; }
static WINAPI HRESULT tt_VarUI8FromBool(VARIANT_BOOL v, ULONGLONG *o) { if (!o) return E_INVALIDARG; *o = (ULONGLONG)(LONGLONG)v; return S_OK; }   /* vartype.c:2200 */
static WINAPI HRESULT tt_VarUI8FromR4(float v, ULONGLONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, UINT64_MAX, &r); if (hr >= 0) *o = r; return hr; }
static WINAPI HRESULT tt_VarUI8FromR8(double v, ULONGLONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dbl_to_unsigned(v, UINT64_MAX, &r); if (hr >= 0) *o = r; return hr; }
static WINAPI HRESULT tt_VarUI8FromDate(DATE v, ULONGLONG *o) { return tt_VarUI8FromR8(v, o); }
static WINAPI HRESULT tt_VarUI8FromCy(CY_ v, ULONGLONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = cy_to_unsigned(v, UINT64_MAX, &r); if (hr >= 0) *o = r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI8FromDec(const DECIMAL_ *v, ULONGLONG *o) { if (!o) return E_INVALIDARG; uint64_t r; HRESULT hr = dec_to_unsigned(v, UINT64_MAX, &r); if (hr >= 0) *o = r; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarUI8FromDisp(IDispatch *d, LCID lcid, ULONGLONG *o) { return var_from_disp_impl<VT_UI8>(d, lcid, 0, o); }
static WINAPI TT_NOSP HRESULT tt_VarUI8FromStr(const WCHAR *s, LCID lcid, ULONG flags, ULONGLONG *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!o) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = parse_str_to_vt(s, lcid, flags, VTBIT_UI8, &v);
    if (hr >= 0) *o = v.ullVal;
    return hr;
}

/* --- VarR4From* (15) --- */
static WINAPI HRESULT tt_VarR4FromI1(signed char v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromUI1(BYTE v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromI2(SHORT v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromUI2(USHORT v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromI4(LONG v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromUI4(ULONG v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromI8(LONGLONG v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromUI8(ULONGLONG v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromBool(VARIANT_BOOL v, float *o) { if (!o) return E_INVALIDARG; *o = (float)v; return S_OK; }
static WINAPI HRESULT tt_VarR4FromR8(double v, float *o)
{
    if (!o) return E_INVALIDARG;
    if (isfinite(v) && fabs(v) > 3.4028234663852886e+38) return DISP_E_OVERFLOW;
    *o = (float)v;
    return S_OK;
}
static WINAPI HRESULT tt_VarR4FromDate(DATE v, float *o) { return tt_VarR4FromR8(v, o); }
static WINAPI HRESULT tt_VarR4FromCy(CY_ v, float *o) { if (!o) return E_INVALIDARG; *o = (float)((double)v.int64 / 10000.0); return S_OK; }
static WINAPI HRESULT tt_VarR4FromDec(const DECIMAL_ *v, float *o)
{
    if (!dec_valid(v) || !o) return E_INVALIDARG;
    double m = (double)v->Hi32 * 18446744073709551616.0 + (double)v->Lo64;
    double d = (dec_is_neg(v) ? -m : m) / pow(10.0, v->scale);
    return tt_VarR4FromR8(d, o);
}
static WINAPI TT_NOSP HRESULT tt_VarR4FromDisp(IDispatch *d, LCID lcid, float *o) { return var_from_disp_impl<VT_R4>(d, lcid, 0, o); }
static WINAPI TT_NOSP HRESULT tt_VarR4FromStr(const WCHAR *s, LCID lcid, ULONG flags, float *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    if (!o) return E_INVALIDARG;
    VARIANT v;
    HRESULT hr = parse_str_to_vt(s, lcid, flags, VTBIT_R4, &v);
    if (hr >= 0) *o = v.fltVal;
    return hr;
}

/* --- VarR8From* (11; I4/Str in oleaut32.cpp, Cy/Dec in oleaut32_num.cpp) --- */
static WINAPI HRESULT tt_VarR8FromI1(signed char v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromUI1(BYTE v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromI2(SHORT v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromUI2(USHORT v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromUI4(ULONG v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromI8(LONGLONG v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromUI8(ULONGLONG v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromBool(VARIANT_BOOL v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromR4(float v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI HRESULT tt_VarR8FromDate(DATE v, double *o) { if (!o) return E_INVALIDARG; *o = (double)v; return S_OK; }
static WINAPI TT_NOSP HRESULT tt_VarR8FromDisp(IDispatch *d, LCID lcid, double *o) { return var_from_disp_impl<VT_R8>(d, lcid, 0, o); }

/* --- VarCyFrom* (12; Str/Dec/R8 in oleaut32_num.cpp) --- */
static WINAPI HRESULT tt_VarCyFromI1(signed char v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromUI1(BYTE v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromI2(SHORT v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromUI2(USHORT v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromI4(LONG v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromUI4(ULONG v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromI8(LONGLONG v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromUI8(ULONGLONG v, CY_ *o) { return cy_from_u64(v, o); }
static WINAPI HRESULT tt_VarCyFromBool(VARIANT_BOOL v, CY_ *o) { return cy_from_i64(v, o); }
static WINAPI HRESULT tt_VarCyFromR4(float v, CY_ *o) { return cy_from_r8(v, o); }
static WINAPI HRESULT tt_VarCyFromDate(DATE v, CY_ *o) { return cy_from_r8(v, o); }
static WINAPI TT_NOSP HRESULT tt_VarCyFromDisp(IDispatch *d, LCID lcid, CY_ *o) { return var_from_disp_impl<VT_CY>(d, lcid, 0, o); }

/* --- VarDateFrom* (14; Str in oleaut32_num.cpp) --- */
static WINAPI HRESULT tt_VarDateFromR8(double v, DATE *o)
{
    if (!o) return E_INVALIDARG;
    if (!isfinite(v) || v <= DATE_MIN_EXCL || v >= DATE_MAX_EXCL) return DISP_E_OVERFLOW;
    *o = v;
    return S_OK;
}
static WINAPI HRESULT tt_VarDateFromI1(signed char v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromUI1(BYTE v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromI2(SHORT v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromUI2(USHORT v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromI4(LONG v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromUI4(ULONG v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromI8(LONGLONG v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromUI8(ULONGLONG v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromBool(VARIANT_BOOL v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromR4(float v, DATE *o) { return tt_VarDateFromR8((double)v, o); }
static WINAPI HRESULT tt_VarDateFromCy(CY_ v, DATE *o) { return tt_VarDateFromR8((double)v.int64 / 10000.0, o); }
static WINAPI HRESULT tt_VarDateFromDec(const DECIMAL_ *v, DATE *o)
{
    if (!dec_valid(v) || !o) return E_INVALIDARG;
    double m = (double)v->Hi32 * 18446744073709551616.0 + (double)v->Lo64;
    double d = (dec_is_neg(v) ? -m : m) / pow(10.0, v->scale);
    return tt_VarDateFromR8(d, o);
}
static WINAPI TT_NOSP HRESULT tt_VarDateFromDisp(IDispatch *d, LCID lcid, DATE *o) { return var_from_disp_impl<VT_DATE>(d, lcid, 0, o); }

/* --- VarDecFrom* (8; Str/Cy/I4/I8/UI8/R4/R8 in oleaut32_num.cpp) --- */
static WINAPI HRESULT dec_from_i64_helper(int64_t v, DECIMAL_ *o)
{
    if (!o) return E_INVALIDARG;
    o->wReserved = 0; o->scale = 0;
    o->sign = v < 0 ? 0x80 : 0;
    o->Hi32 = 0;
    o->Lo64 = v < 0 ? (0ull - (uint64_t)v) : (uint64_t)v;
    return S_OK;
}
static WINAPI HRESULT dec_from_u64_helper(uint64_t v, DECIMAL_ *o)
{
    if (!o) return E_INVALIDARG;
    o->wReserved = 0; o->scale = 0; o->sign = 0; o->Hi32 = 0; o->Lo64 = v;
    return S_OK;
}
static WINAPI HRESULT tt_VarDecFromI1(signed char v, DECIMAL_ *o) { return dec_from_i64_helper(v, o); }
static WINAPI HRESULT tt_VarDecFromUI1(BYTE v, DECIMAL_ *o) { return dec_from_u64_helper(v, o); }
static WINAPI HRESULT tt_VarDecFromI2(SHORT v, DECIMAL_ *o) { return dec_from_i64_helper(v, o); }
static WINAPI HRESULT tt_VarDecFromUI2(USHORT v, DECIMAL_ *o) { return dec_from_u64_helper(v, o); }
static WINAPI HRESULT tt_VarDecFromUI4(ULONG v, DECIMAL_ *o) { return dec_from_u64_helper(v, o); }
/* any true value is -1 (vartype.c:3748) */
static WINAPI HRESULT tt_VarDecFromBool(VARIANT_BOOL v, DECIMAL_ *o) { return dec_from_i64_helper(v ? -1 : 0, o); }
static WINAPI HRESULT tt_VarDecFromDate(DATE v, DECIMAL_ *o)
{
    return tt_ole_dec_from_r8(v, o);
}
static WINAPI TT_NOSP HRESULT tt_VarDecFromDisp(IDispatch *d, LCID lcid, DECIMAL_ *o) { return var_from_disp_impl<VT_DECIMAL>(d, lcid, 0, o); }

/* --- VarBstrFrom* (7; I4/I8/UI4/R8/Bool in oleaut32.cpp, Date/Dec/Cy in oleaut32_num.cpp) --- */
static inline HRESULT poke_bstr_out(BSTR *o, BSTR b)
{
    if (!b) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(o, &b, sizeof(b))) { tt_SysFreeString(b); return E_POINTER; }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromI1(signed char v, LCID lcid, ULONG flags, BSTR *o)
{
    (void)lcid;
    if (flags & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    if (!o) return E_INVALIDARG;
    return poke_bstr_out(o, bstr_from_u64(v < 0 ? (uint64_t)(-(int)v) : (uint64_t)v, v < 0));
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromUI1(BYTE v, LCID lcid, ULONG flags, BSTR *o)
{
    (void)lcid;
    if (flags & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    if (!o) return E_INVALIDARG;
    return poke_bstr_out(o, bstr_from_u64(v, false));
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromI2(SHORT v, LCID lcid, ULONG flags, BSTR *o)
{
    (void)lcid;
    if (flags & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    if (!o) return E_INVALIDARG;
    return poke_bstr_out(o, bstr_from_u64(v < 0 ? (uint64_t)(-(int)v) : (uint64_t)v, v < 0));
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromUI2(USHORT v, LCID lcid, ULONG flags, BSTR *o)
{
    (void)lcid;
    if (flags & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    if (!o) return E_INVALIDARG;
    return poke_bstr_out(o, bstr_from_u64(v, false));
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromUI8(ULONGLONG v, LCID lcid, ULONG flags, BSTR *o)
{
    (void)lcid;
    if (flags & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; }
    if (!o) return E_INVALIDARG;
    return poke_bstr_out(o, bstr_from_u64(v, false));
}
static __attribute__((noinline)) void r4_to_ascii_slow(float v, char buf[64])
{
    double d = (double)v;
    /* Windows VarBstrFromR4: 7 significant digits, half-away-from-zero (e.g. 654322.25f -> "654322.3"),
     * fixed-point down to 1e-6 when all digits fit in 7 significant digits (0.000005 -> "0.000005"). */
    if (!isfinite(d)) { oa_var_c_snprintf(buf, 64, "%.7g", d); return; }
    bool neg = d < 0.0;
    double ad = fabs(d);
    int exp10 = (int)floor(log10(ad));
    double scaled = ad * pow(10.0, 6 - exp10);
    int64_t sig = (int64_t)floor(scaled + 0.5);
    if (sig >= 10000000) { sig /= 10; exp10++; }
    char digs[16];
    snprintf(digs, sizeof digs, "%07lld", (long long)sig);
    int last = 7;
    while (last > 1 && digs[last - 1] == '0') last--;
    digs[last] = 0;
    char *p = buf;
    if (neg) *p++ = '-';
    if (exp10 >= -6 && exp10 < 7 && (exp10 >= 0 || -exp10 + last - 1 <= 7)) {
        if (exp10 >= 0) {
            for (int i = 0; i <= exp10; i++) *p++ = (i < last) ? digs[i] : '0';
            if (last > exp10 + 1) { *p++ = '.'; memcpy(p, digs + exp10 + 1, (size_t)(last - exp10 - 1)); p += last - exp10 - 1; }
        } else {
            *p++ = '0'; *p++ = '.';
            for (int i = 1; i < -exp10; i++) *p++ = '0';
            memcpy(p, digs, (size_t)last); p += last;
        }
        *p = 0;
    } else {
        *p++ = digs[0];
        if (last > 1) { *p++ = '.'; memcpy(p, digs + 1, (size_t)(last - 1)); p += last - 1; }
        snprintf(p, 64 - (size_t)(p - buf), "E%+03d", exp10);
    }
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromR4(float v, LCID lcid, ULONG flags, BSTR *o)
{
    (void)flags;
    if (!o) return E_INVALIDARG;
    if (v == 0.0f) {
        static const WCHAR zero[1] = { '0' };
        return poke_bstr_out(o, tt_SysAllocStringLen(zero, 1));
    }
    char buf[64];
    r4_to_ascii_slow(v, buf);
    return poke_bstr_out(o, bstr_from_ascii_num(buf, lcid));
}
static WINAPI TT_NOSP HRESULT tt_VarBstrFromDisp(IDispatch *d, LCID lcid, ULONG flags, BSTR *o)
{
    return var_from_disp_impl<VT_BSTR>(d, lcid, flags, o);
}

/* ================================================================== VARIANT operations (20 exports) */

namespace {

bool vt_is_numeric_like(VARTYPE vt)
{
    switch (vt) {
    case VT_EMPTY: case VT_I1: case VT_UI1: case VT_I2: case VT_UI2:
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT:
    case VT_I8: case VT_UI8: case VT_R4: case VT_R8:
    case VT_CY: case VT_DATE: case VT_DECIMAL: case VT_BOOL: case VT_BSTR:
        return true;
    default: return false;
    }
}

WINAPI TT_NOSP HRESULT var_to_r8(const VARIANT *v, double *out, LCID lcid = 0x0400)
{
    VARIANT tmp; tt_VariantInit(&tmp);
    HRESULT hr = (v->vt == VT_BSTR) ? tt_ole_num_from_str_ms(v->bstrVal, lcid, 0, VT_R8, &tmp)
                                    : tt_VariantChangeTypeEx(&tmp, v, lcid, 0, VT_R8);
    if (hr >= 0) *out = tmp.dblVal;
    return hr;
}

WINAPI TT_NOSP HRESULT var_to_i8(const VARIANT *v, int64_t *out)
{
    VARIANT tmp; tt_VariantInit(&tmp);
    HRESULT hr = (v->vt == VT_BSTR) ? tt_ole_num_from_str_ms(v->bstrVal, 0x0400, 0, VT_I8, &tmp)
                                    : tt_VariantChangeTypeEx(&tmp, v, 0x0400, 0, VT_I8);
    if (hr >= 0) *out = tmp.llVal;
    return hr;
}

WINAPI TT_NOSP HRESULT var_to_dec(const VARIANT *v, DECIMAL_ *out)
{
    if (v->vt == VT_DECIMAL) { *out = v->decVal; return S_OK; }
    VARIANT tmp; tt_VariantInit(&tmp);
    HRESULT hr = tt_VariantChangeTypeEx(&tmp, v, 0x409, 0, VT_DECIMAL);
    if (hr >= 0) *out = tmp.decVal;
    return hr;
}

WINAPI TT_NOSP HRESULT var_to_cy(const VARIANT *v, CY_ *out)
{
    if (v->vt == VT_CY) { *out = v->cyVal; return S_OK; }
    VARIANT tmp; tt_VariantInit(&tmp);
    HRESULT hr = tt_VariantChangeTypeEx(&tmp, v, 0x409, 0, VT_CY);
    if (hr >= 0) *out = tmp.cyVal;
    return hr;
}

WINAPI TT_NOSP HRESULT var_commit(VARIANT *dst, VARIANT &res)
{
    HRESULT hr = tt_VariantClear(dst);
    if (hr < 0) {
        tt_VariantClear(&res);
        return hr;
    }
    *dst = res;
    return S_OK;
}

bool vt_is_int_type(VARTYPE vt)
{
    switch (vt) {
    case VT_EMPTY: case VT_BOOL: case VT_I1: case VT_UI1: case VT_I2: case VT_UI2:
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_I8: case VT_UI8:
        return true;
    default: return false;
    }
}

/* Numeric promotion order for binary arithmetic (+, -, *, etc.) */
WINAPI TT_NOSP VARTYPE promote_arith_vt(VARTYPE a, VARTYPE b)
{
    if (a == VT_DECIMAL || b == VT_DECIMAL) return VT_DECIMAL;
    if (a == VT_DATE || b == VT_DATE) return VT_DATE;
    if (a == VT_CY || b == VT_CY) return VT_CY;
    if (a == VT_R8 || b == VT_R8 || a == VT_BSTR || b == VT_BSTR) return VT_R8;
    if (a == VT_R4 || b == VT_R4) {
        VARTYPE o = (a == VT_R4) ? b : a;
        if (o == VT_I4 || o == VT_UI4 || o == VT_INT || o == VT_UINT || o == VT_I8 || o == VT_UI8)
            return VT_R8;
        return VT_R4;
    }
    if (a == VT_I8 || b == VT_I8 || a == VT_UI8 || b == VT_UI8) return VT_I8;
    if (a == VT_I4 || b == VT_I4 || a == VT_UI4 || b == VT_UI4 || a == VT_INT || b == VT_INT || a == VT_UINT || b == VT_UINT)
        return VT_I4;
    if (a == VT_I2 || b == VT_I2 || a == VT_UI2 || b == VT_UI2 || a == VT_BOOL || b == VT_BOOL || a == VT_I1 || b == VT_I1)
        return VT_I2;
    if (a == VT_UI1 || b == VT_UI1) return VT_UI1;
    return VT_I2;
}

/* Narrowing/widening helper for integer arithmetic result (matches Windows: UI1->I2->I4->R8, I8->R8) */
WINAPI TT_NOSP HRESULT store_int_arith(int64_t r, VARTYPE target, VARIANT *out)
{
    tt_VariantInit(out);
    if (target == VT_UI1 && r >= 0 && r <= 255) { out->vt = VT_UI1; out->bVal = (BYTE)r; return S_OK; }
    if ((target == VT_UI1 || target == VT_I2) && r >= INT16_MIN && r <= INT16_MAX) { out->vt = VT_I2; out->iVal = (SHORT)r; return S_OK; }
    if (target != VT_I8 && r >= INT32_MIN && r <= INT32_MAX) { out->vt = VT_I4; out->lVal = (LONG)r; return S_OK; }
    if (target == VT_I8) { out->vt = VT_I8; out->llVal = r; return S_OK; }
    out->vt = VT_R8;
    out->dblVal = (double)r;
    return S_OK;
}

} // namespace

static WINAPI TT_NOSP HRESULT tt_VarCat(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    auto cat_ok = [](VARTYPE v) {
        return v == VT_EMPTY || v == VT_NULL || v == VT_I2 || v == VT_I4 || v == VT_R4 || v == VT_R8 ||
               v == VT_CY || v == VT_DATE || v == VT_BSTR || v == VT_BOOL || v == VT_DECIMAL ||
               v == VT_I1 || v == VT_UI1 || v == VT_UI2 || v == VT_UI4 || v == VT_I8 || v == VT_UI8 ||
               v == VT_INT || v == VT_UINT;
    };
    auto cat_err = [&](VARTYPE lv, VARTYPE rv) -> HRESULT {
        if (lv == VT_VARIANT && (rv == VT_ERROR || rv == VT_DATE || rv == VT_DECIMAL)) return DISP_E_TYPEMISMATCH;
        if (rv == VT_ERROR && lv < 24 /* VT_VOID */) return DISP_E_TYPEMISMATCH;
        if (lv == VT_ERROR && (rv == VT_DATE || rv == VT_ERROR || rv == VT_DECIMAL)) return DISP_E_TYPEMISMATCH;
        if (rv == VT_DATE || rv == VT_ERROR || rv == VT_DECIMAL) return DISP_E_BADVARTYPE;
        if (lv == VT_ERROR || lv == VT_VARIANT) return DISP_E_TYPEMISMATCH;
        if (rv == VT_VARIANT && cat_ok(lv)) return DISP_E_TYPEMISMATCH;
        return DISP_E_BADVARTYPE;
    };
    if (!(pvarLeft->vt & ~VT_TYPEMASK) && !(pvarRight->vt & ~VT_TYPEMASK) &&
        pvarLeft->vt != VT_DISPATCH && pvarRight->vt != VT_DISPATCH &&
        (!cat_ok(pvarLeft->vt) || !cat_ok(pvarRight->vt)))
        return cat_err(pvarLeft->vt, pvarRight->vt);

    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl, true);
    if (hr < 0) return hr;
    hr = variant_resolve(pvarRight, rr, true);
    if (hr < 0) return hr;
    const VARIANT &l = rl.v, &r = rr.v;

    VARIANT res; tt_VariantInit(&res);
    if (!cat_ok(l.vt) || !cat_ok(r.vt)) return cat_err(l.vt, r.vt);
    if (l.vt == VT_NULL && r.vt == VT_NULL) {
        res.vt = VT_NULL;
        return var_commit(pvarResult, res);
    }
    BSTR bl = nullptr, br = nullptr;
    tt::UnwindUndo bl_undo(nullptr, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
    if (l.vt != VT_NULL && l.vt != VT_EMPTY) {
        VARIANT tmp; tt_VariantInit(&tmp);
        USHORT fl = (l.vt == VT_BOOL) ? VARIANT_ALPHABOOL : 0;
        hr = tt_VariantChangeTypeEx(&tmp, &l, 0x409, fl, VT_BSTR);
        if (hr < 0) return hr;
        bl = tmp.bstrVal;
        bl_undo.held(bl);
    }
    if (r.vt != VT_NULL && r.vt != VT_EMPTY) {
        VARIANT tmp; tt_VariantInit(&tmp);
        USHORT fl = (r.vt == VT_BOOL) ? VARIANT_ALPHABOOL : 0;
        hr = tt_VariantChangeTypeEx(&tmp, &r, 0x409, fl, VT_BSTR);
        if (hr < 0) { bl_undo.end(); tt_SysFreeString(bl); return hr; }
        br = tmp.bstrVal;
    }
    bl_undo.end();
    static void *s_vbc;
    auto vbc = oa_var_cached<HRESULT (WINAPI *)(BSTR, BSTR, BSTR *)>(&s_vbc, "oleaut32", "VarBstrCat");
    BSTR out_bstr = nullptr;
    hr = vbc ? vbc(bl, br, &out_bstr) : E_FAIL;
    tt_SysFreeString(bl); tt_SysFreeString(br);
    if (hr < 0) return hr;
    res.vt = VT_BSTR;
    res.bstrVal = out_bstr;
    return var_commit(pvarResult, res);
}

/* Null with an object is Null without asking the object for its value (vartest.c test_VarSub) */
static bool null_beside_object(const VARIANT *l, const VARIANT *r)
{
    return (l->vt == VT_NULL && r->vt == VT_DISPATCH) || (l->vt == VT_DISPATCH && r->vt == VT_NULL);
}

/* VarSub/VarMul/VarDiv validate a BSTR operand as numeric before propagating VT_NULL (Win11 26100) */
static WINAPI TT_NOSP HRESULT null_bstr_check(const VARIANT &l, const VARIANT &r)
{
    const VARIANT *b = l.vt == VT_BSTR ? &l : (r.vt == VT_BSTR ? &r : nullptr);
    if (!b) return S_OK;
    double tmp = 0.0;
    return var_to_r8(b, &tmp);
}

/* VarAdd, VarSub and VarMul refuse Automation's unsigned and machine-sized integers and the object types (vartest.c
 * runs the whole matrix on Windows; the codes are VarSub's, the other two only have to fail). S_OK: no refusal. */
static WINAPI TT_NOSP HRESULT arith_operands(VARTYPE l, VARTYPE r)
{
    if ((l | r) & ~VT_TYPEMASK) return S_OK;   /* by-ref, arrays: variant_resolve answers */
    auto refused = [](VARTYPE v) {
        return v == VT_I1 || v == VT_UI2 || v == VT_UI4 || v == VT_UI8 || v == VT_INT || v == VT_UINT ||
               v == VT_UNKNOWN || v == VT_VARIANT || v == VT_RECORD || v == 15 || v >= 24;
    };
    if (r == VT_RECORD) return DISP_E_TYPEMISMATCH;
    if (l == VT_RECORD) return r <= VT_UI1 || r == VT_I8 ? DISP_E_TYPEMISMATCH : DISP_E_BADVARTYPE;
    return refused(l) || refused(r) ? DISP_E_BADVARTYPE : S_OK;
}

static WINAPI TT_NOSP HRESULT tt_VarAdd(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    if (HRESULT bad = arith_operands(pvarLeft->vt, pvarRight->vt)) return bad;
    if (null_beside_object(pvarLeft, pvarRight)) { VARIANT nv; tt_VariantInit(&nv); nv.vt = VT_NULL; return var_commit(pvarResult, nv); }
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl);
    if (hr < 0) return hr;
    hr = variant_resolve(pvarRight, rr);
    if (hr < 0) return hr;
    const VARIANT &l = rl.v, &r = rr.v;

    VARIANT res; tt_VariantInit(&res);
    if (l.vt == VT_ERROR || r.vt == VT_ERROR) return DISP_E_TYPEMISMATCH;
    if (l.vt == VT_NULL || r.vt == VT_NULL) {
        res.vt = VT_NULL;
        return var_commit(pvarResult, res);
    }
    /* Two strings concatenate in VarAdd; string + EMPTY returns string (reuse already-resolved l/r!) */
    if ((l.vt == VT_BSTR && r.vt == VT_BSTR) ||
        (l.vt == VT_BSTR && r.vt == VT_EMPTY) ||
        (l.vt == VT_EMPTY && r.vt == VT_BSTR)) {
        static void *s_vbc;
        auto vbc = oa_var_cached<HRESULT (WINAPI *)(BSTR, BSTR, BSTR *)>(&s_vbc, "oleaut32", "VarBstrCat");
        BSTR out_bstr = nullptr;
        hr = vbc ? vbc(l.vt == VT_BSTR ? l.bstrVal : nullptr, r.vt == VT_BSTR ? r.bstrVal : nullptr, &out_bstr) : E_FAIL;
        if (hr < 0) return hr;
        res.vt = VT_BSTR;
        res.bstrVal = out_bstr;
        return var_commit(pvarResult, res);
    }
    if (l.vt == VT_EMPTY && r.vt == VT_EMPTY) {
        res.vt = VT_I2; res.iVal = 0;
        return var_commit(pvarResult, res);
    }
    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) return DISP_E_TYPEMISMATCH;

    VARTYPE pt = promote_arith_vt(l.vt, r.vt);
    if (pt == VT_DECIMAL) {
        DECIMAL_ dl, dr, do_;
        hr = var_to_dec(&l, &dl);
        if (hr >= 0) hr = var_to_dec(&r, &dr);
        if (hr >= 0) hr = tt_VarDecAdd(&dl, &dr, &do_);
        if (hr >= 0) { res.decVal = do_; res.vt = VT_DECIMAL; }
    } else if (pt == VT_CY) {
        CY_ cl, cr, co;
        hr = var_to_cy(&l, &cl);
        if (hr >= 0) hr = var_to_cy(&r, &cr);
        if (hr >= 0) hr = tt_VarCyAdd(cl, cr, &co);
        if (hr >= 0) { res.vt = VT_CY; res.cyVal = co; }
    } else if (pt == VT_DATE) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double s = dl + dr;
            if (!isfinite(s) || s <= DATE_MIN_EXCL || s >= DATE_MAX_EXCL) hr = DISP_E_OVERFLOW;
            else { res.vt = VT_DATE; res.date = s; }
        }
    } else if (pt == VT_R4) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double s = dl + dr;
            if (!isfinite(s)) hr = DISP_E_OVERFLOW;
            else if (fabs(s) > 3.4028234663852886e+38) { res.vt = VT_R8; res.dblVal = s; }
            else { res.vt = VT_R4; res.fltVal = (float)s; }
        }
    } else if (pt == VT_R8) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double s = dl + dr;
            if (!isfinite(s)) hr = DISP_E_OVERFLOW;
            else { res.vt = VT_R8; res.dblVal = s; }
        }
    } else {
        /* If either operand is VT_UI8 > INT64_MAX, avoid var_to_i8 overflow (M3) */
        if ((l.vt == VT_UI8 && l.ullVal > (ULONGLONG)INT64_MAX) ||
            (r.vt == VT_UI8 && r.ullVal > (ULONGLONG)INT64_MAX)) {
            double dl = 0.0, dr = 0.0;
            hr = var_to_r8(&l, &dl);
            if (hr >= 0) hr = var_to_r8(&r, &dr);
            if (hr >= 0) {
                if (l.vt == VT_UI8 && r.vt == VT_UI8) {
                    ULONGLONG usum = 0;
                    if (!__builtin_add_overflow(l.ullVal, r.ullVal, &usum)) {
                        res.vt = VT_UI8; res.ullVal = usum;
                    } else {
                        res.vt = VT_R8; res.dblVal = dl + dr;
                    }
                } else {
                    res.vt = VT_R8; res.dblVal = dl + dr;
                }
            }
        } else {
            int64_t il = 0, ir = 0, sum = 0;
            hr = var_to_i8(&l, &il);
            if (hr >= 0) hr = var_to_i8(&r, &ir);
            if (hr >= 0) {
                if (__builtin_add_overflow(il, ir, &sum)) {
                    double s = (double)il + (double)ir;
                    res.vt = VT_R8; res.dblVal = s;
                } else {
                    hr = store_int_arith(sum, pt, &res);
                }
            }
        }
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarSub(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    if (HRESULT bad = arith_operands(pvarLeft->vt, pvarRight->vt)) return bad;
    if (null_beside_object(pvarLeft, pvarRight)) { VARIANT nv; tt_VariantInit(&nv); nv.vt = VT_NULL; return var_commit(pvarResult, nv); }
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl);
    if (hr < 0) return hr;
    hr = variant_resolve(pvarRight, rr);
    if (hr < 0) return hr;
    const VARIANT &l = rl.v, &r = rr.v;

    VARIANT res; tt_VariantInit(&res);
    if (l.vt == VT_ERROR || r.vt == VT_ERROR) return DISP_E_TYPEMISMATCH;
    if (l.vt == VT_NULL || r.vt == VT_NULL) {
        hr = null_bstr_check(l, r);
        if (hr < 0) return hr;
        res.vt = VT_NULL;
        return var_commit(pvarResult, res);
    }
    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) return DISP_E_TYPEMISMATCH;

    VARTYPE pt = promote_arith_vt(l.vt, r.vt);
    /* VarSub precedence: (EMPTY/BSTR, BSTR/EMPTY) or (DATE, DATE) -> R8; otherwise DECIMAL > DATE > CY > R8 */
    if ((l.vt == VT_EMPTY && r.vt == VT_BSTR) || (l.vt == VT_BSTR && r.vt == VT_EMPTY) ||
        (l.vt == VT_BSTR && r.vt == VT_BSTR) || (l.vt == VT_DATE && r.vt == VT_DATE))
        pt = VT_R8;
    else if (l.vt == VT_DECIMAL || r.vt == VT_DECIMAL)
        pt = VT_DECIMAL;
    else if (l.vt == VT_DATE || r.vt == VT_DATE)
        pt = VT_DATE;
    else if (l.vt == VT_CY || r.vt == VT_CY)
        pt = VT_CY;

    if (pt == VT_DECIMAL) {
        DECIMAL_ dl, dr, do_;
        hr = var_to_dec(&l, &dl);
        if (hr >= 0) hr = var_to_dec(&r, &dr);
        if (hr >= 0) hr = tt_VarDecSub(&dl, &dr, &do_);
        if (hr >= 0) { res.decVal = do_; res.vt = VT_DECIMAL; }
    } else if (pt == VT_CY) {
        CY_ cl, cr, co;
        hr = var_to_cy(&l, &cl);
        if (hr >= 0) hr = var_to_cy(&r, &cr);
        if (hr >= 0) hr = tt_VarCySub(cl, cr, &co);
        if (hr >= 0) { res.vt = VT_CY; res.cyVal = co; }
    } else if (pt == VT_DATE) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double s = dl - dr;
            if (!isfinite(s) || s <= DATE_MIN_EXCL || s >= DATE_MAX_EXCL) hr = DISP_E_OVERFLOW;
            else { res.vt = VT_DATE; res.date = s; }
        }
    } else if (pt == VT_R4) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double s = dl - dr;
            if (!isfinite(s)) hr = DISP_E_OVERFLOW;
            else if (fabs(s) > 3.4028234663852886e+38) { res.vt = VT_R8; res.dblVal = s; }
            else { res.vt = VT_R4; res.fltVal = (float)s; }
        }
    } else if (pt == VT_R8) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double s = dl - dr;
            if (!isfinite(s)) hr = DISP_E_OVERFLOW;
            else { res.vt = VT_R8; res.dblVal = s; }
        }
    } else {
        if ((l.vt == VT_UI8 && l.ullVal > (ULONGLONG)INT64_MAX) ||
            (r.vt == VT_UI8 && r.ullVal > (ULONGLONG)INT64_MAX)) {
            double dl = 0.0, dr = 0.0;
            hr = var_to_r8(&l, &dl);
            if (hr >= 0) hr = var_to_r8(&r, &dr);
            if (hr >= 0) {
                if (l.vt == VT_UI8 && r.vt == VT_UI8 && l.ullVal >= r.ullVal) {
                    res.vt = VT_UI8; res.ullVal = l.ullVal - r.ullVal;
                } else {
                    res.vt = VT_R8; res.dblVal = dl - dr;
                }
            }
        } else {
            int64_t il = 0, ir = 0, diff = 0;
            hr = var_to_i8(&l, &il);
            if (hr >= 0) hr = var_to_i8(&r, &ir);
            if (hr >= 0) {
                if (__builtin_sub_overflow(il, ir, &diff)) {
                    res.vt = VT_R8; res.dblVal = (double)il - (double)ir;
                } else {
                    hr = store_int_arith(diff, pt, &res);
                }
            }
        }
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarMul(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    if (HRESULT bad = arith_operands(pvarLeft->vt, pvarRight->vt)) return bad;
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl);
    if (hr < 0) return hr;
    hr = variant_resolve(pvarRight, rr);
    if (hr < 0) return hr;
    const VARIANT &l = rl.v, &r = rr.v;

    VARIANT res; tt_VariantInit(&res);
    if (l.vt == VT_ERROR || r.vt == VT_ERROR) return DISP_E_TYPEMISMATCH;
    if (l.vt == VT_NULL || r.vt == VT_NULL) {
        hr = null_bstr_check(l, r);
        if (hr < 0) return hr;
        res.vt = VT_NULL;
        return var_commit(pvarResult, res);
    }
    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) return DISP_E_TYPEMISMATCH;

    VARTYPE pt = promote_arith_vt(l.vt, r.vt);
    if (l.vt != VT_DECIMAL && r.vt != VT_DECIMAL) {
        if (l.vt == VT_R8 || r.vt == VT_R8 || l.vt == VT_BSTR || r.vt == VT_BSTR || l.vt == VT_DATE || r.vt == VT_DATE)
            pt = VT_R8;
        else if ((l.vt == VT_R4 && r.vt == VT_CY) || (l.vt == VT_CY && r.vt == VT_R4))
            pt = VT_R8;
    }

    if (pt == VT_DECIMAL) {
        DECIMAL_ dl, dr, do_;
        hr = var_to_dec(&l, &dl);
        if (hr >= 0) hr = var_to_dec(&r, &dr);
        if (hr >= 0) hr = tt_VarDecMul(&dl, &dr, &do_);
        if (hr >= 0 && (l.vt == VT_EMPTY || r.vt == VT_EMPTY))
            memset(&do_, 0, sizeof do_);   /* Win11 26100: VT_DECIMAL * VT_EMPTY is positive 0 (not -0) */
        if (hr >= 0) { res.decVal = do_; res.vt = VT_DECIMAL; }
    } else if (pt == VT_CY) {
        CY_ cl, cr, co;
        hr = var_to_cy(&l, &cl);
        if (hr >= 0) hr = var_to_cy(&r, &cr);
        if (hr >= 0) hr = tt_VarCyMul(cl, cr, &co);
        if (hr >= 0) { res.vt = VT_CY; res.cyVal = co; }
    } else if (pt == VT_R4) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double p = dl * dr;
            if (!isfinite(p)) hr = DISP_E_OVERFLOW;
            else if (fabs(p) > 3.4028234663852886e+38) { res.vt = VT_R8; res.dblVal = p; }
            else { res.vt = VT_R4; res.fltVal = (float)p; }
        }
    } else if (pt == VT_R8) {
        double dl, dr;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            double p = dl * dr;
            if (!isfinite(p)) hr = DISP_E_OVERFLOW;
            else { res.vt = VT_R8; res.dblVal = p; }
        }
    } else {
        if ((l.vt == VT_UI8 && l.ullVal > (ULONGLONG)INT64_MAX) ||
            (r.vt == VT_UI8 && r.ullVal > (ULONGLONG)INT64_MAX)) {
            double dl = 0.0, dr = 0.0;
            hr = var_to_r8(&l, &dl);
            if (hr >= 0) hr = var_to_r8(&r, &dr);
            if (hr >= 0) {
                if (l.vt == VT_UI8 && r.vt == VT_UI8) {
                    ULONGLONG uprod = 0;
                    if (!__builtin_mul_overflow(l.ullVal, r.ullVal, &uprod)) {
                        res.vt = VT_UI8; res.ullVal = uprod;
                    } else {
                        res.vt = VT_R8; res.dblVal = dl * dr;
                    }
                } else {
                    res.vt = VT_R8; res.dblVal = dl * dr;
                }
            }
        } else {
            int64_t il = 0, ir = 0, prod = 0;
            hr = var_to_i8(&l, &il);
            if (hr >= 0) hr = var_to_i8(&r, &ir);
            if (hr >= 0) {
                if (__builtin_mul_overflow(il, ir, &prod)) {
                    res.vt = VT_R8; res.dblVal = (double)il * (double)ir;
                } else {
                    hr = store_int_arith(prod, pt, &res);
                }
            }
        }
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarDiv(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl, true);
    if (hr < 0) { pvarResult->vt = VT_EMPTY; return hr; }
    hr = variant_resolve(pvarRight, rr, true);
    if (hr < 0) { pvarResult->vt = VT_EMPTY; return hr; }
    const VARIANT &l = rl.v, &r = rr.v;

    auto div_refused = [](VARTYPE v) {
        return v == VT_I1 || v == VT_UI2 || v == VT_UI4 || v == VT_UI8 || v == VT_UINT ||
               v == VT_UNKNOWN || v == VT_VARIANT || v == VT_RECORD || v == 15 || v >= 24;
    };
    if (div_refused(l.vt) || div_refused(r.vt) ||
        (l.vt == VT_I8 && r.vt == VT_INT) || (l.vt == VT_INT && r.vt == VT_I8)) {
        pvarResult->vt = VT_EMPTY;
        return DISP_E_BADVARTYPE;   /* as Windows */
    }

    VARIANT res; tt_VariantInit(&res);
    if (l.vt == VT_ERROR || r.vt == VT_ERROR) {
        pvarResult->vt = VT_EMPTY;
        return DISP_E_TYPEMISMATCH;
    }
    if (l.vt == VT_NULL || r.vt == VT_NULL) {
        hr = null_bstr_check(l, r);
        if (hr < 0) { pvarResult->vt = VT_EMPTY; return hr; }
        res.vt = VT_NULL;
        *pvarResult = res;
        return S_OK;
    }
    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) {
        pvarResult->vt = VT_EMPTY;
        return DISP_E_TYPEMISMATCH;
    }

    if (l.vt == VT_DECIMAL || r.vt == VT_DECIMAL) {
        DECIMAL_ dl, dr, do_;
        hr = var_to_dec(&l, &dl);
        if (hr >= 0) hr = var_to_dec(&r, &dr);
        if (hr >= 0) hr = tt_VarDecDiv(&dl, &dr, &do_);
        if (hr >= 0) { res.decVal = do_; res.vt = VT_DECIMAL; }
    } else {
        double dl = 0.0, dr = 0.0;
        hr = var_to_r8(&l, &dl);
        if (hr >= 0) hr = var_to_r8(&r, &dr);
        if (hr >= 0) {
            if (dr == 0.0) {
#if defined(__i386__)
                hr = DISP_E_OVERFLOW;   /* Win11 26100 SysWOW64 oleaut32 returns DISP_E_OVERFLOW on x86 float /0 */
#else
                hr = (dl == 0.0) ? DISP_E_OVERFLOW : DISP_E_DIVBYZERO;
#endif
            } else {
                double q = dl / dr;
                if (!isfinite(q)) hr = DISP_E_OVERFLOW;
                else if (promote_arith_vt(l.vt, r.vt) == VT_R4 && fabs(q) <= 3.4028234663852886e+38) {
                    res.vt = VT_R4; res.fltVal = (float)q;
                } else {
                    res.vt = VT_R8; res.dblVal = q;
                }
            }
        }
    }

    if (hr < 0) { pvarResult->vt = VT_EMPTY; return hr; }
    *pvarResult = res;
    return S_OK;
}

static WINAPI TT_NOSP bool bstr_to_bool(const VARIANT *v, int64_t *out)
{
    if (v->vt != VT_BSTR || !v->bstrVal) return false;
    const WCHAR *s = v->bstrVal;
    while (*s == ' ' || *s == '\t' || *s == '\r' || *s == '\n') s++;
    const WCHAR *e = s;
    while (*e) e++;
    while (e > s && (e[-1] == ' ' || e[-1] == '\t' || e[-1] == '\r' || e[-1] == '\n')) e--;
    size_t n = (size_t)(e - s);
    auto eq = [&](const char *lit, size_t ln) {
        if (n != ln) return false;
        for (size_t i = 0; i < ln; i++) {
            WCHAR c = s[i];
            if (c >= 'A' && c <= 'Z') c = (WCHAR)(c + ('a' - 'A'));
            if (c != (WCHAR)(unsigned char)lit[i]) return false;
        }
        return true;
    };
    if (eq("#true#", 6) || eq("true", 4)) { if (out) *out = -1; return true; }
    if (eq("#false#", 7) || eq("false", 5)) { if (out) *out = 0; return true; }
    return false;
}
/* The type an integer operator (And, Or, Xor, Eqv, Imp, \) works in: I8 only for an I8 operand, I4 for everything that
 * is not one of VB's small types (the unsigned ones too: their bits count, 0xFFFFFFFF is -1). */
static WINAPI TT_NOSP VARTYPE int_op_vt(const VARIANT &lv, const VARIANT &rv)
{
    auto eff = [](const VARIANT &v) -> VARTYPE {
        return v.vt == VT_BSTR ? (bstr_to_bool(&v, nullptr) ? (VARTYPE)VT_BOOL : (VARTYPE)VT_I4) : v.vt;
    };
    VARTYPE l = eff(lv), r = eff(rv);
    auto small = [](VARTYPE v) { return v == VT_I2 || v == VT_UI1 || v == VT_BOOL || v == VT_EMPTY || v == VT_NULL; };
    auto is = [&](VARTYPE a, VARTYPE b) { return (l == a && r == b) || (l == b && r == a); };
    if (l == VT_I8 || r == VT_I8) return VT_I8;
    if (is(VT_BOOL, VT_BOOL) || is(VT_BOOL, VT_NULL)) return VT_BOOL;
    if (is(VT_UI1, VT_UI1) || is(VT_UI1, VT_NULL)) return VT_UI1;
    return small(l) && small(r) ? VT_I2 : VT_I4;
}
/* an operand as that type: 32 bits unless it is VT_I8 */
static WINAPI TT_NOSP HRESULT int_op_value(const VARIANT *v, VARTYPE type, int64_t *out)
{
    if (bstr_to_bool(v, out)) return S_OK;
    HRESULT hr = var_to_i8(v, out);
    if (hr < 0 || type == VT_I8) return hr;
    if (v->vt == VT_UI4 || v->vt == VT_UINT) *out = (int32_t)*out;
    return *out < INT32_MIN || *out > INT32_MAX ? DISP_E_OVERFLOW : S_OK;
}
static WINAPI TT_NOSP HRESULT int_op_store(VARIANT *res, VARTYPE type, int64_t v)
{
    if (type == VT_UI1 && (v < 0 || v > 255)) type = VT_I2;
    if (type == VT_I2 && (v < INT16_MIN || v > INT16_MAX)) type = VT_I4;
    if (type == VT_I4 && (v < INT32_MIN || v > INT32_MAX)) return DISP_E_OVERFLOW;
    res->vt = type;
    switch (type) {
    case VT_BOOL: res->boolVal = (VARIANT_BOOL)v; break;
    case VT_UI1:  res->bVal = (BYTE)v; break;
    case VT_I2:   res->iVal = (SHORT)v; break;
    case VT_I4:   res->lVal = (LONG)v; break;
    default:      res->llVal = v; break;
    }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_VarIdiv(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl, true);
    if (hr < 0) { pvarResult->vt = VT_EMPTY; return hr; }
    hr = variant_resolve(pvarRight, rr, true);
    if (hr < 0) { pvarResult->vt = VT_EMPTY; return hr; }
    const VARIANT &l = rl.v, &r = rr.v;

    if ((l.vt == VT_I8 && r.vt == VT_INT) || (l.vt == VT_INT && r.vt == VT_I8)) {
        pvarResult->vt = VT_EMPTY;
        return DISP_E_BADVARTYPE;   /* as Windows */
    }

    VARIANT res; tt_VariantInit(&res);
    if (l.vt == VT_ERROR || r.vt == VT_ERROR) {
        pvarResult->vt = VT_EMPTY;
        return DISP_E_TYPEMISMATCH;
    }
    if (l.vt == VT_NULL || r.vt == VT_NULL) {
        res.vt = VT_NULL;
        *pvarResult = res;
        return S_OK;
    }
    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) {
        pvarResult->vt = VT_EMPTY;
        return DISP_E_TYPEMISMATCH;
    }

    VARTYPE type = int_op_vt(l, r);
    int64_t il = 0, ir = 0;
    hr = int_op_value(&l, type, &il);
    if (hr >= 0) hr = int_op_value(&r, type, &ir);
    if (hr >= 0) {
        if (ir == 0) hr = DISP_E_DIVBYZERO;
        else if (il == INT64_MIN && ir == -1) hr = DISP_E_OVERFLOW;
        else hr = int_op_store(&res, type == VT_BOOL ? (VARTYPE)VT_I2 : type, il / ir);
    }

    if (hr < 0) { pvarResult->vt = VT_EMPTY; return hr; }
    *pvarResult = res;
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_VarMod(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    auto fail = [&](HRESULT e) { pvarResult->vt = VT_EMPTY; return e; };
    if ((pvarLeft->vt & VT_ARRAY) && (pvarLeft->vt & VT_TYPEMASK) <= VT_NULL) return fail(DISP_E_BADVARTYPE);
    if ((pvarRight->vt & VT_ARRAY) && (pvarRight->vt & VT_TYPEMASK) <= VT_NULL) return fail(DISP_E_BADVARTYPE);
    if (!(pvarLeft->vt & ~VT_TYPEMASK) && !(pvarRight->vt & ~VT_TYPEMASK) &&
        pvarLeft->vt != VT_DISPATCH && pvarRight->vt != VT_DISPATCH) {
        VARTYPE lv = pvarLeft->vt, rv = pvarRight->vt;
        auto mod_valid = [](VARTYPE v) {
            return v == VT_EMPTY || v == VT_NULL || v == VT_I2 || v == VT_I4 || v == VT_R4 || v == VT_R8 ||
                   v == VT_CY || v == VT_DATE || v == VT_BSTR || v == VT_BOOL || v == VT_DECIMAL ||
                   v == VT_I1 || v == VT_UI1 || v == VT_UI2 || v == VT_UI4 || v == VT_I8 || v == VT_UI8 ||
                   v == VT_INT || v == VT_UINT;
        };
        auto mod_known = [&](VARTYPE v) {
            return mod_valid(v) || v == VT_ERROR || v == VT_VARIANT || v == VT_UNKNOWN || v == VT_RECORD;
        };
        if ((lv == VT_I8 && rv == VT_INT) || (lv == VT_INT && rv == VT_I8)) return fail(DISP_E_TYPEMISMATCH);
        if (lv == VT_ERROR || (rv == VT_ERROR && mod_valid(lv))) return fail(DISP_E_TYPEMISMATCH);
        if (lv == VT_VARIANT || (rv == VT_VARIANT && mod_valid(lv))) return fail(DISP_E_TYPEMISMATCH);
        if (lv == VT_UNKNOWN || (rv == VT_UNKNOWN && mod_valid(lv))) return fail(DISP_E_TYPEMISMATCH);
        if (lv == VT_RECORD || (rv == VT_RECORD && mod_valid(lv))) return fail(DISP_E_TYPEMISMATCH);
        if (!mod_known(lv) || !mod_known(rv)) return fail(DISP_E_BADVARTYPE);
    }
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl, true);
    if (hr < 0) return fail(hr);
    hr = variant_resolve(pvarRight, rr, true);
    if (hr < 0) return fail(hr);
    const VARIANT &l = rl.v, &r = rr.v;

    VARIANT res; tt_VariantInit(&res);
    if (l.vt == VT_ERROR || r.vt == VT_ERROR || l.vt == VT_VARIANT || r.vt == VT_VARIANT ||
        l.vt == VT_UNKNOWN || r.vt == VT_UNKNOWN || l.vt == VT_RECORD || r.vt == VT_RECORD ||
        (l.vt == VT_I8 && r.vt == VT_INT) || (l.vt == VT_INT && r.vt == VT_I8)) {
        return fail(DISP_E_TYPEMISMATCH);
    }
    if (l.vt == VT_NULL || r.vt == VT_NULL) {
        if ((l.vt != VT_NULL && !vt_is_numeric_like(l.vt)) || (r.vt != VT_NULL && !vt_is_numeric_like(r.vt)))
            return fail(DISP_E_BADVARTYPE);
        res.vt = VT_NULL;
        *pvarResult = res;
        return S_OK;
    }
    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) return fail(DISP_E_TYPEMISMATCH);

    int64_t il = 0, ir = 0;
    hr = var_to_i8(&l, &il);
    if (hr >= 0) hr = var_to_i8(&r, &ir);
    bool use_i8 = (l.vt == VT_I8 || r.vt == VT_I8 || l.vt == VT_UI8 || r.vt == VT_UI8);
    /* without an 8-byte operand both become VT_I4 first: a CY or R8 beyond it overflows, a UI4/UINT gives its bits
     * as an I4 like in VarIdiv (Win11 26100: 2.5 Mod 4000000000UL = 2 as VT_I4) */
    if (!use_i8) {
        if (l.vt == VT_UI4 || l.vt == VT_UINT) il = (int32_t)il;
        if (r.vt == VT_UI4 || r.vt == VT_UINT) ir = (int32_t)ir;
    }
    if (hr >= 0 && !use_i8 && (il < INT32_MIN || il > INT32_MAX || ir < INT32_MIN || ir > INT32_MAX)) hr = DISP_E_OVERFLOW;
    if (hr >= 0) {
        if (ir == 0) hr = DISP_E_DIVBYZERO;
        else {
            int64_t m = (il == INT64_MIN && ir == -1) ? 0 : (il % ir);
            if (use_i8) { res.vt = VT_I8; res.llVal = m; }
            else if (l.vt == VT_UI1 && r.vt == VT_UI1 && m >= 0 && m <= 255) { res.vt = VT_UI1; res.bVal = (BYTE)m; }
            else if ((l.vt == VT_I2 || l.vt == VT_UI1 || l.vt == VT_BOOL || l.vt == VT_EMPTY) &&
                     (r.vt == VT_I2 || r.vt == VT_UI1 || r.vt == VT_BOOL || r.vt == VT_EMPTY) &&
                     m >= INT16_MIN && m <= INT16_MAX) { res.vt = VT_I2; res.iVal = (SHORT)m; }
            else if (m >= INT32_MIN && m <= INT32_MAX) { res.vt = VT_I4; res.lVal = (LONG)m; }
            else hr = DISP_E_OVERFLOW;
        }
    }

    if (hr < 0) return fail(hr);
    *pvarResult = res;
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_VarPow(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl, true);
    if (hr < 0) return hr;
    hr = variant_resolve(pvarRight, rr, true);
    if (hr < 0) return hr;
    const VARIANT &l = rl.v, &r = rr.v;

    VARIANT res; tt_VariantInit(&res);
    if (l.vt == VT_ERROR || r.vt == VT_ERROR) return DISP_E_TYPEMISMATCH;
    if (l.vt == VT_NULL || r.vt == VT_NULL) {
        res.vt = VT_NULL;
        return var_commit(pvarResult, res);
    }
    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) return DISP_E_TYPEMISMATCH;

    double dl = 0.0, dr = 0.0, out = 0.0;
    hr = var_to_r8(&l, &dl);
    if (hr >= 0) hr = var_to_r8(&r, &dr);
    if (hr >= 0) hr = tt_VarR8Pow(dl, dr, &out);
    if (hr >= 0) { res.vt = VT_R8; res.dblVal = out; }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarNeg(VARIANT *pvarIn, VARIANT *pvarResult)
{
    if (!pvarIn || !pvarResult) return E_INVALIDARG;
    ResolvedVar rs;
    HRESULT hr = variant_resolve(pvarIn, rs);
    if (hr < 0) return hr;
    const VARIANT &s = rs.v;

    VARIANT res; tt_VariantInit(&res);
    switch (s.vt) {
    case VT_NULL: res.vt = VT_NULL; break;
    case VT_EMPTY: res.vt = VT_I2; res.iVal = 0; break;
    case VT_BOOL: res.vt = VT_I2; res.iVal = (SHORT)(-s.boolVal); break;
    case VT_I1: case VT_UI2: case VT_UI4: case VT_UI8: case VT_INT: case VT_UINT:
        hr = DISP_E_BADVARTYPE; break;
    case VT_UI1: res.vt = VT_I2; res.iVal = (SHORT)(-(int)s.bVal); break;
    case VT_I2:
        if (s.iVal == INT16_MIN) { res.vt = VT_I4; res.lVal = 32768; }
        else { res.vt = VT_I2; res.iVal = (SHORT)(-s.iVal); }
        break;
    case VT_I4:
        if (s.lVal == INT32_MIN) { res.vt = VT_R8; res.dblVal = 2147483648.0; }
        else { res.vt = VT_I4; res.lVal = -s.lVal; }
        break;
    case VT_I8:
        if (s.llVal == INT64_MIN) { res.vt = VT_R8; res.dblVal = 9223372036854775808.0; }
        else { res.vt = VT_I8; res.llVal = -s.llVal; }
        break;
    case VT_R4: res.vt = VT_R4; res.fltVal = -s.fltVal; break;
    case VT_R8: res.vt = VT_R8; res.dblVal = -s.dblVal; break;
    case VT_DATE: res.vt = VT_DATE; res.date = -s.date; break;
    case VT_CY: hr = tt_VarCyNeg(s.cyVal, &res.cyVal); if (hr >= 0) res.vt = VT_CY; break;
    case VT_DECIMAL: hr = tt_VarDecNeg(&s.decVal, &res.decVal); if (hr >= 0) res.vt = VT_DECIMAL; break;
    case VT_BSTR: {
        double d = 0.0;
        hr = var_to_r8(&s, &d);
        if (hr >= 0) { res.vt = VT_R8; res.dblVal = -d; }
        break;
    }
    default: hr = DISP_E_TYPEMISMATCH; break;
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarAbs(VARIANT *pvarIn, VARIANT *pvarResult)
{
    if (!pvarIn || !pvarResult) return E_INVALIDARG;
    ResolvedVar rs;
    HRESULT hr = variant_resolve(pvarIn, rs);
    if (hr < 0) return hr;
    const VARIANT &s = rs.v;

    VARIANT res; tt_VariantInit(&res);
    switch (s.vt) {
    case VT_NULL: res.vt = VT_NULL; break;
    case VT_EMPTY: res.vt = VT_I2; res.iVal = 0; break;
    case VT_BOOL: res.vt = VT_I2; res.iVal = s.boolVal < 0 ? (SHORT)(-s.boolVal) : s.boolVal; break;
    case VT_UI1: case VT_UI2: case VT_UI4: case VT_UI8: case VT_UINT: res = s; break;
    case VT_I1:
        if (s.cVal == -128) { res.vt = VT_I2; res.iVal = 128; }
        else { res.vt = VT_I1; res.cVal = s.cVal < 0 ? (char)(-s.cVal) : s.cVal; }
        break;
    case VT_I2:
        if (s.iVal == INT16_MIN) { res.vt = VT_I4; res.lVal = 32768; }
        else { res.vt = VT_I2; res.iVal = s.iVal < 0 ? (SHORT)(-s.iVal) : s.iVal; }
        break;
    case VT_I4: case VT_INT:
        if (s.lVal == INT32_MIN) { res.vt = VT_R8; res.dblVal = 2147483648.0; }
        else { res.vt = VT_I4; res.lVal = s.lVal < 0 ? -s.lVal : s.lVal; }
        break;
    case VT_I8:
        if (s.llVal == INT64_MIN) { res.vt = VT_R8; res.dblVal = 9223372036854775808.0; }
        else { res.vt = VT_I8; res.llVal = s.llVal < 0 ? -s.llVal : s.llVal; }
        break;
    case VT_R4: res.vt = VT_R4; res.fltVal = fabsf(s.fltVal); break;
    case VT_R8: res.vt = VT_R8; res.dblVal = fabs(s.dblVal); break;
    case VT_DATE: res.vt = VT_DATE; res.date = fabs(s.date); break;
    case VT_CY: hr = tt_VarCyAbs(s.cyVal, &res.cyVal); if (hr >= 0) res.vt = VT_CY; break;
    case VT_DECIMAL: hr = tt_VarDecAbs(&s.decVal, &res.decVal); if (hr >= 0) res.vt = VT_DECIMAL; break;
    case VT_BSTR: {
        double d = 0.0;
        hr = var_to_r8(&s, &d);
        if (hr >= 0) { res.vt = VT_R8; res.dblVal = fabs(d); }
        break;
    }
    case VT_VARIANT: hr = DISP_E_BADVARTYPE; break;
    default: hr = DISP_E_TYPEMISMATCH; break;
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarFix(VARIANT *pvarIn, VARIANT *pvarResult)
{
    if (!pvarIn || !pvarResult) return E_INVALIDARG;
    ResolvedVar rs;
    HRESULT hr = variant_resolve(pvarIn, rs);
    if (hr < 0) return hr;
    const VARIANT &s = rs.v;

    VARIANT res; tt_VariantInit(&res);
    switch (s.vt) {
    case VT_NULL: res.vt = VT_NULL; break;
    case VT_EMPTY: res.vt = VT_I2; res.iVal = 0; break;
    case VT_BOOL: res.vt = VT_I2; res.iVal = s.boolVal; break;
    case VT_UI1: case VT_I2: case VT_I4: case VT_I8:
        res = s; break;
    case VT_I1: case VT_UI2: case VT_UI4: case VT_UI8: case VT_INT: case VT_UINT:
        hr = DISP_E_BADVARTYPE; break;
    case VT_R4: res.vt = VT_R4; res.fltVal = oa_trunc_r4(s.fltVal); break;
    case VT_R8: res.vt = VT_R8; res.dblVal = oa_trunc_r8(s.dblVal); break;
    case VT_DATE: res.vt = VT_DATE; res.date = oa_trunc_r8(s.date); break;
    case VT_CY: hr = tt_VarCyFix(s.cyVal, &res.cyVal); if (hr >= 0) res.vt = VT_CY; break;
    case VT_DECIMAL: hr = tt_VarDecFix(&s.decVal, &res.decVal); if (hr >= 0) res.vt = VT_DECIMAL; break;
    case VT_BSTR: {
        double d = 0.0;
        hr = var_to_r8(&s, &d);
        if (hr >= 0) { res.vt = VT_R8; res.dblVal = oa_trunc_r8(d); }
        break;
    }
    default: hr = DISP_E_TYPEMISMATCH; break;
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarInt(VARIANT *pvarIn, VARIANT *pvarResult)
{
    if (!pvarIn || !pvarResult) return E_INVALIDARG;
    ResolvedVar rs;
    HRESULT hr = variant_resolve(pvarIn, rs);
    if (hr < 0) return hr;
    const VARIANT &s = rs.v;

    VARIANT res; tt_VariantInit(&res);
    switch (s.vt) {
    case VT_NULL: res.vt = VT_NULL; break;
    case VT_EMPTY: res.vt = VT_I2; res.iVal = 0; break;
    case VT_BOOL: res.vt = VT_I2; res.iVal = s.boolVal; break;
    case VT_UI1: case VT_I2: case VT_I4: case VT_I8:
        res = s; break;
    case VT_I1: case VT_UI2: case VT_UI4: case VT_UI8: case VT_INT: case VT_UINT:
        hr = DISP_E_BADVARTYPE; break;
    case VT_R4: res.vt = VT_R4; res.fltVal = oa_floor_r4(s.fltVal); break;
    case VT_R8: res.vt = VT_R8; res.dblVal = oa_floor_r8(s.dblVal); break;
    case VT_DATE: res.vt = VT_DATE; res.date = oa_floor_r8(s.date); break;
    case VT_CY: hr = tt_VarCyInt(s.cyVal, &res.cyVal); if (hr >= 0) res.vt = VT_CY; break;
    case VT_DECIMAL: hr = tt_VarDecInt(&s.decVal, &res.decVal); if (hr >= 0) res.vt = VT_DECIMAL; break;
    case VT_BSTR: {
        double d = 0.0;
        hr = var_to_r8(&s, &d);
        if (hr >= 0) { res.vt = VT_R8; res.dblVal = oa_floor_r8(d); }
        break;
    }
    default: hr = DISP_E_TYPEMISMATCH; break;
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI TT_NOSP HRESULT tt_VarRound(VARIANT *pvarIn, int cDecimals, VARIANT *pvarResult)
{
    if (!pvarIn || !pvarResult || cDecimals < 0) return E_INVALIDARG;
    ResolvedVar rs;
    HRESULT hr = variant_resolve(pvarIn, rs, true);
    if (hr < 0) return hr;
    const VARIANT &s = rs.v;

    VARIANT res; tt_VariantInit(&res);
    switch (s.vt) {
    case VT_NULL: res.vt = VT_NULL; break;
    case VT_EMPTY: res.vt = VT_I2; res.iVal = 0; break;
    case VT_BOOL: res.vt = VT_I2; res.iVal = s.boolVal; break;
    case VT_I1: case VT_UI1: case VT_I2: case VT_UI2: case VT_I4: case VT_UI4:
    case VT_INT: case VT_UINT: case VT_I8: case VT_UI8:
        res = s; break;
    case VT_R4: {
        double d = 0.0;
        hr = tt_VarR8Round((double)s.fltVal, cDecimals, &d);
        if (hr >= 0) { res.vt = VT_R4; res.fltVal = (float)d; }
        break;
    }
    case VT_R8:
        hr = tt_VarR8Round(s.dblVal, cDecimals, &res.dblVal);
        if (hr >= 0) res.vt = VT_R8;
        break;
    case VT_DATE:
        hr = tt_VarR8Round(s.date, cDecimals, &res.date);
        if (hr >= 0) res.vt = VT_DATE;
        break;
    case VT_CY:
        hr = tt_VarCyRound(s.cyVal, cDecimals, &res.cyVal);
        if (hr >= 0) res.vt = VT_CY;
        break;
    case VT_DECIMAL:
        hr = tt_VarDecRound(&s.decVal, cDecimals, &res.decVal);
        if (hr >= 0) res.vt = VT_DECIMAL;
        break;
    case VT_BSTR: {
        double d = 0.0;
        hr = var_to_r8(&s, &d);
        if (hr >= 0) hr = tt_VarR8Round(d, cDecimals, &res.dblVal);
        if (hr >= 0) res.vt = VT_R8;
        break;
    }
    default: hr = DISP_E_TYPEMISMATCH; break;
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

/* Bitwise / logical VARIANT operations: VarNot, VarAnd, VarOr, VarXor, VarEqv, VarImp */
static WINAPI TT_NOSP HRESULT tt_VarNot(VARIANT *pvarIn, VARIANT *pvarResult)
{
    if (!pvarIn || !pvarResult) return E_INVALIDARG;
    /* a by-reference operand is read; VarNot's own codes for another flagged one, a NULL reference included
     * (vartest.c:3064-3090, review 586 M2) */
    bool by_ref = (pvarIn->vt & ~VT_TYPEMASK) == VT_BYREF && pvarIn->byref && oa_vt_valid_inline(pvarIn->vt);
    if ((pvarIn->vt & ~VT_TYPEMASK) && !by_ref)
        return ((pvarIn->vt & VT_TYPEMASK) == VT_CLSID || !oa_vt_valid_inline(pvarIn->vt)) ? DISP_E_BADVARTYPE : DISP_E_TYPEMISMATCH;
    ResolvedVar rs;
    HRESULT hr = variant_resolve(pvarIn, rs, true);
    if (hr < 0) return hr;
    const VARIANT &s = rs.v;

    VARIANT res; tt_VariantInit(&res);
    switch (s.vt) {
    case VT_NULL: res.vt = VT_NULL; break;
    case VT_EMPTY: res.vt = VT_I2; res.iVal = -1; break;
    case VT_BOOL: res.vt = VT_BOOL; res.boolVal = (VARIANT_BOOL)(~s.boolVal); break;
    case VT_UI1: res.vt = VT_UI1; res.bVal = (BYTE)(~s.bVal); break;
    case VT_I2: res.vt = VT_I2; res.iVal = (SHORT)(~s.iVal); break;
    case VT_I1: res.vt = VT_I4; res.lVal = ~(LONG)s.cVal; break;
    case VT_UI2: res.vt = VT_I4; res.lVal = ~(LONG)s.uiVal; break;
    case VT_I4: case VT_INT: res.vt = VT_I4; res.lVal = ~s.lVal; break;
    case VT_UI4: case VT_UINT: res.vt = VT_I4; res.lVal = ~(LONG)s.ulVal; break;
    case VT_I8: res.vt = VT_I8; res.llVal = ~s.llVal; break;
    case VT_UI8:
        if (s.ullVal > (ULONGLONG)INT32_MAX) hr = DISP_E_OVERFLOW;
        else { res.vt = VT_I4; res.lVal = ~(LONG)s.ullVal; }
        break;
    default: {
        int64_t bv = 0;
        if (s.vt == VT_BSTR && bstr_to_bool(&s, &bv)) {
            res.vt = VT_BOOL; res.boolVal = (VARIANT_BOOL)(~bv);
            break;
        }
        if (!vt_is_numeric_like(s.vt)) { hr = DISP_E_TYPEMISMATCH; break; }
        int64_t v = 0;
        hr = var_to_i8(&s, &v);
        if (hr >= 0) {
            if (v >= INT32_MIN && v <= INT32_MAX) { res.vt = VT_I4; res.lVal = ~(LONG)v; }
            else { res.vt = VT_I8; res.llVal = ~v; }
        }
        break;
    }
    }

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

enum BitOp { BIT_AND, BIT_OR, BIT_XOR, BIT_EQV, BIT_IMP };

static WINAPI TT_NOSP HRESULT var_bit_op(VARIANT *pvarLeft, VARIANT *pvarRight, VARIANT *pvarResult, BitOp op)
{
    if (!pvarLeft || !pvarRight || !pvarResult) return E_INVALIDARG;
    ResolvedVar rl, rr;
    HRESULT hr = variant_resolve(pvarLeft, rl, op == BIT_IMP);
    if (hr < 0) return hr;
    hr = variant_resolve(pvarRight, rr, op == BIT_IMP);
    if (hr < 0) return hr;
    const VARIANT &l = rl.v, &r = rr.v;

    if ((l.vt == VT_I8 && r.vt == VT_INT) || (op != BIT_IMP && l.vt == VT_INT && r.vt == VT_I8))
        return DISP_E_TYPEMISMATCH;   /* as Windows */

    VARIANT res; tt_VariantInit(&res);
    bool lnull = (l.vt == VT_NULL), rnull = (r.vt == VT_NULL);

    /* Three-valued logic with VT_NULL per Windows Automation spec:
     *  - NULL And False -> False; False And NULL -> False
     *  - NULL Or True   -> True;  True Or NULL   -> True
     *  - a Imp NULL     -> ~a if ~a != 0 else NULL;  NULL Imp b -> b if b != 0 else NULL
     *  - All other NULL combinations -> NULL */
    if (lnull || rnull) {
        if (lnull && rnull) {
            res.vt = VT_NULL;
        } else {
            const VARIANT &other = lnull ? r : l;
            if (!vt_is_numeric_like(other.vt)) return DISP_E_TYPEMISMATCH;
            VARTYPE type = int_op_vt(l, r);
            int64_t ov = 0;
            hr = int_op_value(&other, type, &ov);
            if (hr < 0) return hr;
            if (op == BIT_AND && ov == 0) {
                int_op_store(&res, type, 0);
            } else if (op == BIT_OR && ov != 0) {
                int_op_store(&res, type, type == VT_UI1 ? (ov & 0xFF) : ov);
            } else if (op == BIT_IMP && !lnull) {
                int64_t inv = (type == VT_UI1) ? ((~ov) & 0xFF) : ~ov;
                if (inv != 0) int_op_store(&res, type, inv);
                else res.vt = VT_NULL;
            } else if (op == BIT_IMP && lnull && ov != 0) {
                int_op_store(&res, type, type == VT_UI1 ? (ov & 0xFF) : ov);
            } else {
                res.vt = VT_NULL;
            }
        }
        return var_commit(pvarResult, res);
    }

    if (!vt_is_numeric_like(l.vt) || !vt_is_numeric_like(r.vt)) return DISP_E_TYPEMISMATCH;

    VARTYPE type = int_op_vt(l, r);
    int64_t il = 0, ir = 0;
    hr = int_op_value(&l, type, &il);
    if (hr >= 0) hr = int_op_value(&r, type, &ir);
    if (hr < 0) return hr;

    int64_t out = 0;
    switch (op) {
    case BIT_AND: out = il & ir; break;
    case BIT_OR:  out = il | ir; break;
    case BIT_XOR: out = il ^ ir; break;
    case BIT_EQV: out = ~(il ^ ir); break;
    case BIT_IMP: out = (~il) | ir; break;
    }

    hr = int_op_store(&res, type, type == VT_UI1 ? out & 0xFF : out);

    if (hr < 0) return hr;
    return var_commit(pvarResult, res);
}

static WINAPI HRESULT tt_VarAnd(VARIANT *l, VARIANT *r, VARIANT *o) { return var_bit_op(l, r, o, BIT_AND); }
static WINAPI HRESULT tt_VarOr(VARIANT *l, VARIANT *r, VARIANT *o) { return var_bit_op(l, r, o, BIT_OR); }
static WINAPI HRESULT tt_VarXor(VARIANT *l, VARIANT *r, VARIANT *o) { return var_bit_op(l, r, o, BIT_XOR); }
static WINAPI HRESULT tt_VarEqv(VARIANT *l, VARIANT *r, VARIANT *o) { return var_bit_op(l, r, o, BIT_EQV); }
static WINAPI HRESULT tt_VarImp(VARIANT *l, VARIANT *r, VARIANT *o) { return var_bit_op(l, r, o, BIT_IMP); }

/* BSTR against a non-BSTR operand, the BSTR seen as the left one (Windows, vartest.c test_VarCmp): without
 * VT_RESERVED the string is greater and is never read; VT_RESERVED on the string alone compares as strings; on
 * the other operand (or both) a numeric string compares as a number (both: only its sign counts).
 * Returns VARCMP_NULL when the caller has to compare `*num` numerically. */
static WINAPI TT_NOSP HRESULT var_cmp_bstr_other(const VARIANT *bv, const VARIANT *ov, LCID lcid, ULONG flags, double *num)
{
    BSTR b = bv->bstrVal;
    if ((ov->vt & VT_TYPEMASK) == VT_EMPTY) return (!b || !*b) ? VARCMP_EQ : VARCMP_GT;
    bool bres = (bv->vt & VT_RESERVED) != 0, ores = (ov->vt & VT_RESERVED) != 0;
    if (!bres && !ores) return VARCMP_GT;
    if (bres && !ores) {
        VARIANT o = *ov, s;
        o.vt &= VT_TYPEMASK;
        tt_VariantInit(&s);
        HRESULT hr = tt_VariantChangeTypeEx(&s, &o, lcid, 0, VT_BSTR);
        if (hr < 0) return hr;
        static void *s_vbcmp;
        auto vbcmp = oa_var_cached<HRESULT (WINAPI *)(BSTR, BSTR, LCID, ULONG)>(&s_vbcmp, "oleaut32", "VarBstrCmp");
        hr = vbcmp ? vbcmp(b, s.bstrVal, lcid, flags) : VARCMP_EQ;
        tt_VariantClear(&s);
        return hr;
    }
    if (!b || !*b) return VARCMP_GT;
    VARIANT t = *bv;
    t.vt = VT_BSTR;
    if (var_to_r8(&t, num, lcid) != S_OK) return VARCMP_GT;
    if (bres) return *num >= 0 ? VARCMP_GT : VARCMP_LT;
    return VARCMP_NULL;
}

static WINAPI TT_NOSP HRESULT tt_VarCmp(VARIANT *pvarLeft, VARIANT *pvarRight, LCID lcid, ULONG dwFlags)
{
    if (!pvarLeft || !pvarRight) return E_INVALIDARG;
    /* Windows takes plain values only (VT_RESERVED aside), the left one up to VT_INT, the right one up to VT_I8,
     * and refuses the types below; operands are read in place, never copied. */
    VARTYPE lvt = pvarLeft->vt & VT_TYPEMASK, rvt = pvarRight->vt & VT_TYPEMASK;
    if (((pvarLeft->vt | pvarRight->vt) & ~VT_TYPEMASK & ~VT_RESERVED) || lvt > VT_INT || rvt > VT_I8)
        return DISP_E_BADVARTYPE;
    const uint32_t badvt = 1u << VT_I1 | 1u << VT_UI2 | 1u << VT_UI4 | 1u << VT_UI8 | 1u << 15;
    const uint32_t refused = 1u << VT_DISPATCH | 1u << VT_VARIANT | 1u << VT_UNKNOWN;
    uint32_t xmask = 1u << lvt | 1u << rvt;
    if (xmask & badvt) return DISP_E_BADVARTYPE;
    if (rvt == VT_INT || (xmask & refused)) return DISP_E_TYPEMISMATCH;
    if (xmask == 1u << VT_ERROR) return pvarLeft->lVal == pvarRight->lVal ? VARCMP_EQ : pvarLeft->lVal < pvarRight->lVal ? VARCMP_LT : VARCMP_GT;
    if (xmask & 1u << VT_ERROR) return DISP_E_TYPEMISMATCH;
    if (xmask & 1u << VT_NULL) return VARCMP_NULL;

    VARIANT l = *pvarLeft, r = *pvarRight;   /* shallow: nothing below owns or frees operand data */
    l.vt = lvt; r.vt = rvt;
    HRESULT res = DISP_E_TYPEMISMATCH;
    if (lvt == VT_EMPTY && rvt == VT_EMPTY) {
        res = VARCMP_EQ;
    } else if (lvt == VT_BSTR && rvt == VT_BSTR) {
        static void *s_vbcmp;
        auto vbcmp = oa_var_cached<HRESULT (WINAPI *)(BSTR, BSTR, LCID, ULONG)>(&s_vbcmp, "oleaut32", "VarBstrCmp");
        res = vbcmp ? vbcmp(l.bstrVal, r.bstrVal, lcid, dwFlags) : VARCMP_EQ;
    } else if (lvt == VT_BSTR || rvt == VT_BSTR) {
        bool swap = lvt != VT_BSTR;
        double num = 0.0, other = 0.0;
        res = var_cmp_bstr_other(swap ? pvarRight : pvarLeft, swap ? pvarLeft : pvarRight, lcid, dwFlags, &num);
        if (res == VARCMP_NULL) {
            res = var_to_r8(swap ? &l : &r, &other, lcid);
            if (res == S_OK) res = num < other ? VARCMP_LT : (num > other ? VARCMP_GT : VARCMP_EQ);
        }
        if (swap && res == VARCMP_GT) res = VARCMP_LT;
        else if (swap && res == VARCMP_LT) res = VARCMP_GT;
    } else if (l.vt == VT_DECIMAL || r.vt == VT_DECIMAL) {
        DECIMAL_ dl, dr;
        HRESULT hl = var_to_dec(&l, &dl);
        HRESULT hr2 = (hl == S_OK) ? var_to_dec(&r, &dr) : S_OK;
        if (hl == S_OK && hr2 == S_OK) {
            res = tt_VarDecCmp(&dl, &dr);
        } else if (hl == DISP_E_OVERFLOW || hr2 == DISP_E_OVERFLOW) {
            double fl = 0.0, fr = 0.0;
            if (var_to_r8(&l, &fl, lcid) == S_OK && var_to_r8(&r, &fr, lcid) == S_OK)
                res = fl < fr ? VARCMP_LT : (fl > fr ? VARCMP_GT : VARCMP_EQ);
        }
    } else if (l.vt == VT_CY && r.vt == VT_CY) {
        res = tt_VarCyCmp(l.cyVal, r.cyVal);
    } else if (l.vt == VT_UI8 && r.vt == VT_UI8) {
        res = l.ullVal < r.ullVal ? VARCMP_LT : (l.ullVal > r.ullVal ? VARCMP_GT : VARCMP_EQ);
    } else if (vt_is_int_type(l.vt) && vt_is_int_type(r.vt)) {
        if (l.vt == VT_UI8) {
            int64_t ir = 0;
            if (var_to_i8(&r, &ir) == S_OK) {
                if (ir < 0) res = VARCMP_GT;
                else res = l.ullVal < (uint64_t)ir ? VARCMP_LT : (l.ullVal > (uint64_t)ir ? VARCMP_GT : VARCMP_EQ);
            }
        } else if (r.vt == VT_UI8) {
            int64_t il = 0;
            if (var_to_i8(&l, &il) == S_OK) {
                if (il < 0) res = VARCMP_LT;
                else res = (uint64_t)il < r.ullVal ? VARCMP_LT : ((uint64_t)il > r.ullVal ? VARCMP_GT : VARCMP_EQ);
            }
        } else {
            int64_t il = 0, ir = 0;
            if (var_to_i8(&l, &il) == S_OK && var_to_i8(&r, &ir) == S_OK)
                res = il < ir ? VARCMP_LT : (il > ir ? VARCMP_GT : VARCMP_EQ);
        }
    } else if (vt_is_numeric_like(l.vt) && vt_is_numeric_like(r.vt)) {
        double dl = 0.0, dr = 0.0;
        if (var_to_r8(&l, &dl, lcid) == S_OK && var_to_r8(&r, &dr, lcid) == S_OK) {
            bool r4_pair = (l.vt == VT_R4 && (r.vt == VT_R8 || r.vt == VT_DATE)) ||
                           (r.vt == VT_R4 && (l.vt == VT_R8 || l.vt == VT_DATE));
            if (r4_pair && fabs(dl) <= 3.4028234663852886e+38 && fabs(dr) <= 3.4028234663852886e+38) {
                float fl = (float)dl, fr = (float)dr;
                res = fl < fr ? VARCMP_LT : (fl > fr ? VARCMP_GT : VARCMP_EQ);
            } else {
                res = dl < dr ? VARCMP_LT : (dl > dr ? VARCMP_GT : VARCMP_EQ);
            }
        }
    }

    return res;
}

/* ================================================================== VectorFromBstr / BstrFromVector / SetOaNoCache (3 exports) */

static WINAPI TT_NOSP HRESULT tt_VectorFromBstr(BSTR bstr, SAFEARRAY **ppsa)
{
    SAFEARRAY *null_sa = nullptr;
    if (!ppsa || !tt_probe_poke_copy(ppsa, &null_sa, sizeof(null_sa))) return E_INVALIDARG;
    UINT len = 0;
    if (bstr) {
        if ((uintptr_t)bstr < 4 || !tt_probe_peek_copy(&len, (const uint8_t *)bstr - 4, sizeof(len)))
            return E_INVALIDARG;
        if (len && !tt_mem_readable(bstr, len)) return E_INVALIDARG;
    }
    static void *s_sacv, *s_sad;
    auto sacv = oa_var_cached<SAFEARRAY *(WINAPI *)(VARTYPE, LONG, ULONG)>(&s_sacv, "oleaut32", "SafeArrayCreateVector");
    auto sad = oa_var_cached<HRESULT (WINAPI *)(SAFEARRAY *)>(&s_sad, "oleaut32", "SafeArrayDestroy");
    if (!sacv) return E_FAIL;
    SAFEARRAY *psa = sacv(VT_UI1, 0, len);
    if (!psa) return E_OUTOFMEMORY;
    if (len && bstr && !tt_probe_peek_copy(psa->pvData, bstr, len)) {
        if (sad) sad(psa);
        return E_INVALIDARG;
    }
    if (!tt_probe_poke_copy(ppsa, &psa, sizeof(psa))) {
        if (sad) sad(psa);
        return E_INVALIDARG;
    }
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_BstrFromVector(SAFEARRAY *psa, BSTR *pbstr)
{
    if (!pbstr || !tt_mem_writable(pbstr, sizeof(BSTR))) return E_INVALIDARG;
    *pbstr = nullptr;
    if (!psa) return S_OK;
    if (!tt_mem_readable(psa, sizeof(SAFEARRAY))) return E_INVALIDARG;
    if (psa->cDims != 1) return DISP_E_TYPEMISMATCH;
    if (psa->cbElements != 1) return DISP_E_TYPEMISMATCH;
    VARTYPE vt = VT_EMPTY;
    static void *s_sagvt, *s_saad, *s_sauad;
    auto sagvt = oa_var_cached<HRESULT (WINAPI *)(SAFEARRAY *, VARTYPE *)>(&s_sagvt, "oleaut32", "SafeArrayGetVartype");
    if (sagvt && sagvt(psa, &vt) == S_OK) {
        if (vt != VT_UI1 && vt != VT_I1) return DISP_E_TYPEMISMATCH;
    }
    ULONG count = psa->rgsabound[0].cElements;
    if (count == 0) return S_OK;
    auto saad = oa_var_cached<HRESULT (WINAPI *)(SAFEARRAY *, void **)>(&s_saad, "oleaut32", "SafeArrayAccessData");
    auto sauad = oa_var_cached<HRESULT (WINAPI *)(SAFEARRAY *)>(&s_sauad, "oleaut32", "SafeArrayUnaccessData");
    if (!saad || !sauad) return E_FAIL;
    void *data = nullptr;
    HRESULT hr = saad(psa, &data);
    if (hr < 0) return hr;
    if (count > 0 && !data) {
        sauad(psa);
        return E_INVALIDARG;
    }
    BSTR b = tt_SysAllocStringByteLen((const char *)data, count);
    sauad(psa);
    if (!b) return E_OUTOFMEMORY;
    *pbstr = b;
    return S_OK;
}

void tt_oleaut32_disable_bstr_cache(void);
static WINAPI TT_NOSP void tt_SetOaNoCache(void)
{
    static thread_local bool tl_done = false;
    if (__builtin_expect(tl_done, 0)) return;
    tl_done = true;
    tt_oleaut32_disable_bstr_cache();
}

TT_EXPORTS("oleaut32", oleaut32_var,
    /* VarBoolFrom* (14) */
    TT_X(VarBoolFromCy), TT_X(VarBoolFromDate), TT_X(VarBoolFromDec), TT_X(VarBoolFromDisp),
    TT_X(VarBoolFromI1), TT_X(VarBoolFromI2), TT_X(VarBoolFromI4), TT_X(VarBoolFromI8),
    TT_X(VarBoolFromR4), TT_X(VarBoolFromR8), TT_X(VarBoolFromUI1), TT_X(VarBoolFromUI2),
    TT_X(VarBoolFromUI4), TT_X(VarBoolFromUI8),
    /* VarBstrFrom* (7) */
    TT_X(VarBstrFromDisp), TT_X(VarBstrFromI1), TT_X(VarBstrFromI2), TT_X(VarBstrFromR4),
    TT_X(VarBstrFromUI1), TT_X(VarBstrFromUI2), TT_X(VarBstrFromUI8),
    /* VarCyFrom* (12) */
    TT_X(VarCyFromBool), TT_X(VarCyFromDate), TT_X(VarCyFromDisp), TT_X(VarCyFromI1),
    TT_X(VarCyFromI2), TT_X(VarCyFromI4), TT_X(VarCyFromI8), TT_X(VarCyFromR4),
    TT_X(VarCyFromUI1), TT_X(VarCyFromUI2), TT_X(VarCyFromUI4), TT_X(VarCyFromUI8),
    /* VarDateFrom* (14) */
    TT_X(VarDateFromBool), TT_X(VarDateFromCy), TT_X(VarDateFromDec), TT_X(VarDateFromDisp),
    TT_X(VarDateFromI1), TT_X(VarDateFromI2), TT_X(VarDateFromI4), TT_X(VarDateFromI8),
    TT_X(VarDateFromR4), TT_X(VarDateFromR8), TT_X(VarDateFromUI1), TT_X(VarDateFromUI2),
    TT_X(VarDateFromUI4), TT_X(VarDateFromUI8),
    /* VarDecFrom* (8) */
    TT_X(VarDecFromBool), TT_X(VarDecFromDate), TT_X(VarDecFromDisp), TT_X(VarDecFromI1),
    TT_X(VarDecFromI2), TT_X(VarDecFromUI1), TT_X(VarDecFromUI2), TT_X(VarDecFromUI4),
    /* VarI1From* (15) */
    TT_X(VarI1FromBool), TT_X(VarI1FromCy), TT_X(VarI1FromDate), TT_X(VarI1FromDec),
    TT_X(VarI1FromDisp), TT_X(VarI1FromI2), TT_X(VarI1FromI4), TT_X(VarI1FromI8),
    TT_X(VarI1FromR4), TT_X(VarI1FromR8), TT_X(VarI1FromStr), TT_X(VarI1FromUI1),
    TT_X(VarI1FromUI2), TT_X(VarI1FromUI4), TT_X(VarI1FromUI8),
    /* VarI2From* (15) */
    TT_X(VarI2FromBool), TT_X(VarI2FromCy), TT_X(VarI2FromDate), TT_X(VarI2FromDec),
    TT_X(VarI2FromDisp), TT_X(VarI2FromI1), TT_X(VarI2FromI4), TT_X(VarI2FromI8),
    TT_X(VarI2FromR4), TT_X(VarI2FromR8), TT_X(VarI2FromStr), TT_X(VarI2FromUI1),
    TT_X(VarI2FromUI2), TT_X(VarI2FromUI4), TT_X(VarI2FromUI8),
    /* VarI4From* (12) */
    TT_X(VarI4FromBool), TT_X(VarI4FromCy), TT_X(VarI4FromDate), TT_X(VarI4FromDisp),
    TT_X(VarI4FromI1), TT_X(VarI4FromI2), TT_X(VarI4FromI8), TT_X(VarI4FromR4),
    TT_X(VarI4FromUI1), TT_X(VarI4FromUI2), TT_X(VarI4FromUI4), TT_X(VarI4FromUI8),
    /* VarI8From* (12) */
    TT_X(VarI8FromBool), TT_X(VarI8FromCy), TT_X(VarI8FromDate), TT_X(VarI8FromDisp),
    TT_X(VarI8FromI1), TT_X(VarI8FromI2), TT_X(VarI8FromR4), TT_X(VarI8FromR8),
    TT_X(VarI8FromUI1), TT_X(VarI8FromUI2), TT_X(VarI8FromUI4), TT_X(VarI8FromUI8),
    /* VarR4From* (15) */
    TT_X(VarR4FromBool), TT_X(VarR4FromCy), TT_X(VarR4FromDate), TT_X(VarR4FromDec),
    TT_X(VarR4FromDisp), TT_X(VarR4FromI1), TT_X(VarR4FromI2), TT_X(VarR4FromI4),
    TT_X(VarR4FromI8), TT_X(VarR4FromR8), TT_X(VarR4FromStr), TT_X(VarR4FromUI1),
    TT_X(VarR4FromUI2), TT_X(VarR4FromUI4), TT_X(VarR4FromUI8),
    /* VarR8From* (11) */
    TT_X(VarR8FromBool), TT_X(VarR8FromDate), TT_X(VarR8FromDisp), TT_X(VarR8FromI1),
    TT_X(VarR8FromI2), TT_X(VarR8FromI8), TT_X(VarR8FromR4), TT_X(VarR8FromUI1),
    TT_X(VarR8FromUI2), TT_X(VarR8FromUI4), TT_X(VarR8FromUI8),
    /* VarUI1From* (15) */
    TT_X(VarUI1FromBool), TT_X(VarUI1FromCy), TT_X(VarUI1FromDate), TT_X(VarUI1FromDec),
    TT_X(VarUI1FromDisp), TT_X(VarUI1FromI1), TT_X(VarUI1FromI2), TT_X(VarUI1FromI4),
    TT_X(VarUI1FromI8), TT_X(VarUI1FromR4), TT_X(VarUI1FromR8), TT_X(VarUI1FromStr),
    TT_X(VarUI1FromUI2), TT_X(VarUI1FromUI4), TT_X(VarUI1FromUI8),
    /* VarUI2From* (15) */
    TT_X(VarUI2FromBool), TT_X(VarUI2FromCy), TT_X(VarUI2FromDate), TT_X(VarUI2FromDec),
    TT_X(VarUI2FromDisp), TT_X(VarUI2FromI1), TT_X(VarUI2FromI2), TT_X(VarUI2FromI4),
    TT_X(VarUI2FromI8), TT_X(VarUI2FromR4), TT_X(VarUI2FromR8), TT_X(VarUI2FromStr),
    TT_X(VarUI2FromUI1), TT_X(VarUI2FromUI4), TT_X(VarUI2FromUI8),
    /* VarUI4From* (14) */
    TT_X(VarUI4FromBool), TT_X(VarUI4FromCy), TT_X(VarUI4FromDate), TT_X(VarUI4FromDec),
    TT_X(VarUI4FromDisp), TT_X(VarUI4FromI1), TT_X(VarUI4FromI2), TT_X(VarUI4FromI4),
    TT_X(VarUI4FromI8), TT_X(VarUI4FromR4), TT_X(VarUI4FromR8), TT_X(VarUI4FromUI1),
    TT_X(VarUI4FromUI2), TT_X(VarUI4FromUI8),
    /* VarUI8From* (14) */
    TT_X(VarUI8FromBool), TT_X(VarUI8FromCy), TT_X(VarUI8FromDate), TT_X(VarUI8FromDec),
    TT_X(VarUI8FromDisp), TT_X(VarUI8FromI1), TT_X(VarUI8FromI2), TT_X(VarUI8FromI8),
    TT_X(VarUI8FromR4), TT_X(VarUI8FromR8), TT_X(VarUI8FromStr), TT_X(VarUI8FromUI1),
    TT_X(VarUI8FromUI2), TT_X(VarUI8FromUI4),
    /* VarDec* (11) */
    TT_X(VarDecAbs), TT_X(VarDecAdd), TT_X(VarDecCmp), TT_X(VarDecCmpR8), TT_X(VarDecDiv),
    TT_X(VarDecFix), TT_X(VarDecInt), TT_X(VarDecMul), TT_X(VarDecNeg), TT_X(VarDecRound),
    TT_X(VarDecSub),
    /* VarCy* (12) */
    TT_X(VarCyAbs), TT_X(VarCyAdd), TT_X(VarCyCmp), TT_X(VarCyCmpR8), TT_X(VarCyFix),
    TT_X(VarCyInt), TT_X(VarCyMul), TT_X(VarCyMulI4), TT_X(VarCyMulI8), TT_X(VarCyNeg),
    TT_X(VarCyRound), TT_X(VarCySub),
    /* VarR4/R8 helpers (3) */
    TT_X(VarR4CmpR8), TT_X(VarR8Pow), TT_X(VarR8Round),
    /* VARIANT arithmetic, bitwise, comparison, concat (20) */
    TT_X(VarAbs), TT_X(VarAdd), TT_X(VarAnd), TT_X(VarCat), TT_X(VarCmp),
    TT_X(VarDiv), TT_X(VarEqv), TT_X(VarFix), TT_X(VarIdiv), TT_X(VarImp),
    TT_X(VarInt), TT_X(VarMod), TT_X(VarMul), TT_X(VarNeg), TT_X(VarNot),
    TT_X(VarOr), TT_X(VarPow), TT_X(VarRound), TT_X(VarSub), TT_X(VarXor),
    /* VarParseNumFromStr / VarNumFromParseNum (2) */
    TT_X(VarParseNumFromStr), TT_X(VarNumFromParseNum),
    /* Vector/Bstr & cache control (3) */
    TT_X(BstrFromVector), TT_X(VectorFromBstr), TT_X(SetOaNoCache))
