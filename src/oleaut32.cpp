/*
 * oleaut32: BSTR, VARIANT, SAFEARRAY, OLE dates, thread error info.
 *
 * BSTRs are length-prefixed UTF-16 strings on the process heap (4-byte byte count before the
 * characters, two NUL bytes after). VARIANT conversions follow the Automation rules: banker's
 * rounding to integers, DISP_E_OVERFLOW on range errors, VT_NULL converts to nothing but itself.
 * SAFEARRAY descriptors store their bounds last dimension first; the leftmost index varies
 * fastest in memory. Type libraries and IDispatch helpers report "not available". DECIMAL, CY and
 * date text convert exactly in src/oleaut32_num.cpp.
 */
#include "oleauto.h"
#include <math.h>
#include <wchar.h>
#include <wctype.h>

/* ------------------------------------------------------------------ BSTR */

extern "C" WINAPI BSTR tt_SysAllocStringByteLen(const char *s, UINT bytes)
{
    uint8_t *p = (uint8_t *)tt_heap_alloc((size_t)bytes + 4 + 2, false);
    if (!p) return NULL;
    *(DWORD *)p = bytes;
    if (s) memcpy(p + 4, s, bytes); else memset(p + 4, 0, bytes);
    p[4 + bytes] = p[4 + bytes + 1] = 0;
    return (BSTR)(p + 4);
}
extern "C" WINAPI BSTR tt_SysAllocStringLen(const WCHAR *s, UINT n) { return tt_SysAllocStringByteLen((const char *)s, n * 2); }
extern "C" WINAPI BSTR tt_SysAllocString(const WCHAR *s) { return s ? tt_SysAllocStringLen(s, (UINT)tt_wcslen(s)) : NULL; }
extern "C" WINAPI void tt_SysFreeString(BSTR s) { if (s) tt_heap_free((uint8_t *)s - 4); }
extern "C" WINAPI UINT tt_SysStringByteLen(BSTR s) { return s ? *(const DWORD *)((const uint8_t *)s - 4) : 0; }
extern "C" WINAPI UINT tt_SysStringLen(BSTR s) { return tt_SysStringByteLen(s) / 2; }
static WINAPI INT tt_SysReAllocStringLen(BSTR *old, const WCHAR *s, UINT n)
{
    BSTR b = tt_SysAllocStringLen(s, n);   /* s may point into *old */
    if (!b) return FALSE;
    tt_SysFreeString(*old); *old = b;
    return TRUE;
}
static WINAPI INT tt_SysReAllocString(BSTR *old, const WCHAR *s) { return tt_SysReAllocStringLen(old, s, s ? (UINT)tt_wcslen(s) : 0); }
static WINAPI HRESULT tt_SysAddRefString(BSTR s) { (void)s; return S_OK; }
static WINAPI void tt_SysReleaseString(BSTR s) { (void)s; }

static BSTR bstr_from_utf8(const char *s) { WCHAR *w = tt_u2w(s, -1); BSTR b = tt_SysAllocString(w); free(w); return b; }

#define VARCMP_LT 0
#define VARCMP_EQ 1
#define VARCMP_GT 2
#define VARCMP_NULL 3
static WINAPI HRESULT tt_VarBstrCmp(BSTR a, BSTR b, LCID lcid, ULONG flags)
{
    (void)lcid;
    UINT la = tt_SysStringLen(a), lb = tt_SysStringLen(b);
    if (!a && !b) return VARCMP_EQ;
    for (UINT i = 0; i < la && i < lb; i++) {
        WCHAR x = a[i], y = b[i];
        if (flags & 1 /* NORM_IGNORECASE */) { x = (WCHAR)towlower(x); y = (WCHAR)towlower(y); }
        if (x != y) return x < y ? VARCMP_LT : VARCMP_GT;
    }
    return la == lb ? VARCMP_EQ : la < lb ? VARCMP_LT : VARCMP_GT;
}
static WINAPI HRESULT tt_VarBstrCat(BSTR a, BSTR b, BSTR *out)
{
    if (!out) return E_INVALIDARG;
    UINT la = tt_SysStringLen(a), lb = tt_SysStringLen(b);
    BSTR r = tt_SysAllocStringLen(NULL, la + lb);
    if (!r) return E_OUTOFMEMORY;
    if (la) memcpy(r, a, la * 2);
    if (lb) memcpy(r + la, b, lb * 2);
    r[la + lb] = 0;
    *out = r;
    return S_OK;
}

/* ------------------------------------------------------------------ OLE dates */
/* DATE = days since 1899-12-30; for negative dates the fraction still counts forward in time
 * from midnight of the (negative) day, so -1.25 is 1899-12-29 06:00. */
static long days_from_civil(long y, unsigned m, unsigned d)
{
    y -= m <= 2;
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400), doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    return era * 146097 + (long)(yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719468;
}
static void civil_from_days(long z, long *y, unsigned *m, unsigned *d)
{
    z += 719468;
    long era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097), yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100), mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1; *m = mp < 10 ? mp + 3 : mp - 9; *y = (long)yoe + era * 400 + (*m <= 2);
}
static const long OLE_EPOCH = -25569;   /* days_from_civil(1899, 12, 30) relative to 1970-01-01 */
struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };

static WINAPI INT tt_SystemTimeToVariantTime(const SYSTEMTIME_ *st, DATE *out)
{
    if (!st || !out || st->wYear < 100 || st->wYear > 9999 || !st->wMonth || st->wMonth > 12 || !st->wDay || st->wDay > 31 ||
        st->wHour > 23 || st->wMinute > 59 || st->wSecond > 59) return FALSE;
    long days = days_from_civil(st->wYear, st->wMonth, st->wDay) - OLE_EPOCH;
    double frac = (st->wHour * 3600.0 + st->wMinute * 60.0 + st->wSecond) / 86400.0;
    *out = days >= 0 ? days + frac : days - frac;
    return TRUE;
}
static WINAPI INT tt_VariantTimeToSystemTime(DATE v, SYSTEMTIME_ *st)
{
    if (!st || v < -657434.0 || v >= 2958466.0) return FALSE;   /* 100-01-01 .. 9999-12-31 */
    double ip = trunc(v), frac = fabs(v - ip);
    long secs = lround(frac * 86400.0), days = (long)ip;
    if (secs >= 86400) { secs -= 86400; days += v < 0 ? -1 : 1; }
    long y; unsigned m, d;
    civil_from_days(days + OLE_EPOCH, &y, &m, &d);
    st->wYear = (WORD)y; st->wMonth = (WORD)m; st->wDay = (WORD)d;
    st->wDayOfWeek = (WORD)(((days + OLE_EPOCH) % 7 + 11) % 7);   /* 1970-01-01 was a Thursday */
    st->wHour = (WORD)(secs / 3600); st->wMinute = (WORD)(secs / 60 % 60); st->wSecond = (WORD)(secs % 60);
    st->wMilliseconds = 0;
    return TRUE;
}
static WINAPI INT tt_DosDateTimeToVariantTime(USHORT dd, USHORT dt, DATE *out)
{
    SYSTEMTIME_ st = { (WORD)(1980 + (dd >> 9)), (WORD)((dd >> 5) & 15), 0, (WORD)(dd & 31),
                       (WORD)(dt >> 11), (WORD)((dt >> 5) & 63), (WORD)((dt & 31) * 2), 0 };
    return tt_SystemTimeToVariantTime(&st, out);
}
static WINAPI INT tt_VariantTimeToDosDateTime(DATE v, USHORT *dd, USHORT *dt)
{
    SYSTEMTIME_ st;
    if (!tt_VariantTimeToSystemTime(v, &st) || st.wYear < 1980 || st.wYear > 2107) return FALSE;
    *dd = (USHORT)(((st.wYear - 1980) << 9) | (st.wMonth << 5) | st.wDay);
    *dt = (USHORT)((st.wHour << 11) | (st.wMinute << 5) | (st.wSecond / 2));
    return TRUE;
}

/* ------------------------------------------------------------------ VARIANT */

extern "C" WINAPI void tt_VariantInit(VARIANT *v) { if (v) { memset(v, 0, sizeof *v); v->vt = VT_EMPTY; } }
static WINAPI HRESULT tt_SafeArrayDestroy(SAFEARRAY *psa);
static WINAPI HRESULT tt_SafeArrayCopy(SAFEARRAY *psa, SAFEARRAY **out);

#define E_UNEXPECTED_ ((HRESULT)0x8000FFFF)
/* base types a VARIANT may hold (15 is reserved) */
static bool vt_valid(VARTYPE vt)
{
    VARTYPE b = vt & VT_TYPEMASK;
    if (vt & VT_VECTOR) return false;
    if (b == 15) return false;
    return b <= VT_UINT || b == VT_HRESULT || b == VT_RECORD || b == VT_INT_PTR || b == VT_UINT_PTR || b == VT_LPSTR || b == VT_LPWSTR;
}

extern "C" WINAPI HRESULT tt_VariantClear(VARIANT *v)
{
    if (!v) return E_INVALIDARG;
    if (!(v->vt & VT_BYREF)) {
        if (v->vt & VT_ARRAY) { if (v->parray) { HRESULT hr = tt_SafeArrayDestroy(v->parray); if (hr < 0) return hr; } }
        else switch (v->vt) {
        case VT_BSTR: tt_SysFreeString(v->bstrVal); break;
        case VT_UNKNOWN: case VT_DISPATCH: if (v->punkVal) v->punkVal->Release(); break;
        case VT_RECORD: if (v->rec.pRecInfo) v->rec.pRecInfo->Release(); break;
        default: if (!vt_valid(v->vt)) return DISP_E_BADVARTYPE;
        }
    }
    memset(v, 0, sizeof *v);
    v->vt = VT_EMPTY;
    return S_OK;
}

extern "C" WINAPI HRESULT tt_VariantCopy(VARIANT *dst, const VARIANT *src)
{
    if (!dst || !src) return E_INVALIDARG;
    if (dst == src) return S_OK;
    VARIANT tmp = *src;
    if (!(src->vt & VT_BYREF)) {
        if (src->vt & VT_ARRAY) { if (src->parray) { HRESULT hr = tt_SafeArrayCopy(src->parray, &tmp.parray); if (hr < 0) return hr; } }
        else switch (src->vt) {
        case VT_BSTR: if (src->bstrVal && !(tmp.bstrVal = tt_SysAllocStringByteLen((const char *)src->bstrVal, tt_SysStringByteLen(src->bstrVal)))) return E_OUTOFMEMORY; break;
        case VT_UNKNOWN: case VT_DISPATCH: if (src->punkVal) src->punkVal->AddRef(); break;
        case VT_RECORD: if (src->rec.pRecInfo) src->rec.pRecInfo->AddRef(); break;
        default: if (!vt_valid(src->vt)) return DISP_E_BADVARTYPE;
        }
    }
    tt_VariantClear(dst);
    *dst = tmp;
    return S_OK;
}
/* VariantCopyInd: like VariantCopy, but a VT_BYREF source is dereferenced */
static WINAPI HRESULT tt_VariantCopyInd(VARIANT *dst, const VARIANT *src)
{
    if (!src) return E_INVALIDARG;
    if (!(src->vt & VT_BYREF)) return tt_VariantCopy(dst, src);
    VARIANT v; tt_VariantInit(&v);
    VARTYPE vt = src->vt & ~VT_BYREF;
    if (vt == VT_VARIANT) return tt_VariantCopyInd(dst, src->pvarVal);
    v.vt = vt;
    if (vt & VT_ARRAY) v.parray = *(SAFEARRAY **)src->byref;
    else switch (vt) {
    case VT_I1: case VT_UI1: v.bVal = *(BYTE *)src->byref; break;
    case VT_I2: case VT_UI2: case VT_BOOL: v.iVal = *(SHORT *)src->byref; break;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: v.lVal = *(LONG *)src->byref; break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: v.llVal = *(LONGLONG *)src->byref; break;
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: v.byref = *(void **)src->byref; break;
    case VT_DECIMAL: v.decVal = *(DECIMAL_ *)src->byref; v.vt = VT_DECIMAL; break;
    default: return DISP_E_BADVARTYPE;
    }
    return tt_VariantCopy(dst, &v);   /* deep copy of the referenced value */
}

/* numeric view of a variant: integers stay exact in i64, everything else goes through double */
struct num { bool is_int; int64_t i; double d; };
static HRESULT parse_wide_number(const WCHAR *s, num *n)
{
    char buf[128]; size_t k = 0;
    if (!s) return DISP_E_TYPEMISMATCH;
    while (*s == ' ' || *s == '\t') s++;
    for (; *s && k + 1 < sizeof buf; s++) {
        if (*s > 127) return DISP_E_TYPEMISMATCH;
        if (*s == ',') continue;                                 /* thousands separator */
        buf[k++] = (char)*s;
    }
    while (k && (buf[k - 1] == ' ' || buf[k - 1] == '\t')) k--;
    buf[k] = 0;
    if (!k) return DISP_E_TYPEMISMATCH;
    char *end;
    if ((buf[0] == '&' && (buf[1] == 'h' || buf[1] == 'H'))) {   /* VB hex literal */
        n->is_int = true; n->i = (int64_t)strtoull(buf + 2, &end, 16);
        return *end ? DISP_E_TYPEMISMATCH : S_OK;
    }
    long long ll = strtoll(buf, &end, 10);
    if (!*end) { n->is_int = true; n->i = ll; n->d = (double)ll; return S_OK; }
    n->d = strtod(buf, &end);
    if (*end) return DISP_E_TYPEMISMATCH;
    n->is_int = false;
    return S_OK;
}
static HRESULT to_num(const VARIANT *v, num *n)
{
    n->is_int = true; n->i = 0; n->d = 0;
    switch (v->vt) {
    case VT_EMPTY: return S_OK;
    case VT_I1: n->i = v->cVal; break;
    case VT_UI1: n->i = v->bVal; break;
    case VT_I2: n->i = v->iVal; break;
    case VT_UI2: n->i = v->uiVal; break;
    case VT_BOOL: n->i = v->boolVal ? -1 : 0; break;
    case VT_I4: case VT_INT: case VT_ERROR: n->i = v->lVal; break;
    case VT_UI4: case VT_UINT: n->i = v->ulVal; break;
    case VT_I8: n->i = v->llVal; break;
    case VT_UI8: if (v->ullVal > INT64_MAX) { n->is_int = false; n->d = (double)v->ullVal; return S_OK; } n->i = (int64_t)v->ullVal; break;
    case VT_R4: n->is_int = false; n->d = v->fltVal; return S_OK;
    case VT_R8: case VT_DATE: n->is_int = false; n->d = v->dblVal; return S_OK;
    case VT_CY: n->is_int = false; n->d = v->cyVal.int64 / 10000.0; return S_OK;
    case VT_BSTR: {
        /* "True"/"False" are accepted for numbers too */
        WCHAR t[] = { 't', 'r', 'u', 'e', 0 }, f[] = { 'f', 'a', 'l', 's', 'e', 0 };
        auto eq = [](const WCHAR *a, const WCHAR *b) { for (; *a && *b; a++, b++) if (towlower(*a) != *b) return false; return !*a && !*b; };
        if (v->bstrVal && eq(v->bstrVal, t)) { n->i = -1; break; }
        if (v->bstrVal && eq(v->bstrVal, f)) { n->i = 0; break; }
        return parse_wide_number(v->bstrVal, n);
    }
    case VT_DECIMAL: {
        double m = (double)v->decVal.Lo64 + ldexp((double)v->decVal.Hi32, 64);
        n->is_int = false; n->d = (v->decVal.sign & 0x80 ? -m : m) / pow(10.0, v->decVal.scale);
        return S_OK;
    }
    default: return DISP_E_TYPEMISMATCH;
    }
    n->d = (double)n->i;
    return S_OK;
}
/* Automation rounds half to even ("banker's rounding") when converting to integers */
static HRESULT num_to_int(const num &n, int64_t lo, int64_t hi, int64_t *out)
{
    if (n.is_int) { if (n.i < lo || n.i > hi) return DISP_E_OVERFLOW; *out = n.i; return S_OK; }
    if (!isfinite(n.d)) return DISP_E_OVERFLOW;
    double r = nearbyint(n.d);
    if (r < (double)lo || r > (double)hi) return DISP_E_OVERFLOW;
    *out = (int64_t)r;
    return S_OK;
}
static BSTR num_to_bstr(const num &n, VARTYPE src_vt)
{
    char buf[64];
    if (n.is_int) snprintf(buf, sizeof buf, "%lld", (long long)n.i);
    else if (src_vt == VT_R4) snprintf(buf, sizeof buf, "%.7G", n.d);
    else snprintf(buf, sizeof buf, "%.15G", n.d);
    return bstr_from_utf8(buf);
}
static const GUID IID_IUnknown_ = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IDispatch_ = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
#define VARIANT_ALPHABOOL 0x2

extern "C" WINAPI HRESULT tt_VariantChangeTypeEx(VARIANT *dst, const VARIANT *src, LCID lcid, USHORT flags, VARTYPE vt);
extern "C" WINAPI HRESULT tt_VariantChangeType(VARIANT *dst, const VARIANT *src, USHORT flags, VARTYPE vt)
{
    return tt_VariantChangeTypeEx(dst, src, 0x409, flags, vt);
}
/* exact DECIMAL/CY/DATE text paths (src/oleaut32_num.cpp) */
HRESULT tt_ole_dec_from_str(const WCHAR *s, LCID l, DECIMAL_ *o);
HRESULT tt_ole_cy_from_str(const WCHAR *s, LCID l, CY_ *o);
HRESULT tt_ole_date_from_str(const WCHAR *s, LCID l, DATE *o);
HRESULT tt_ole_bstr_from_date(DATE v, LCID l, BSTR *o);
HRESULT tt_ole_bstr_from_dec(const DECIMAL_ *x, LCID l, BSTR *o);
HRESULT tt_ole_bstr_from_cy(CY_ c, LCID l, BSTR *o);
HRESULT tt_ole_dec_from_r8(double v, DECIMAL_ *o);
HRESULT tt_ole_dec_from_i8(LONGLONG v, DECIMAL_ *o);
extern "C" WINAPI HRESULT tt_VariantChangeTypeEx(VARIANT *dst, const VARIANT *src, LCID lcid, USHORT flags, VARTYPE vt)
{
    if (!dst || !src) return E_INVALIDARG;
    VARIANT s; tt_VariantInit(&s);
    HRESULT hr = tt_VariantCopyInd(&s, src);                     /* also makes dst == src safe */
    if (hr < 0) return hr;
    VARIANT r; tt_VariantInit(&r); r.vt = vt;
    if (s.vt == vt) { tt_VariantClear(dst); *dst = s; return S_OK; }
    if (vt & (VT_BYREF | VT_ARRAY | VT_VECTOR)) { tt_VariantClear(&s); return DISP_E_TYPEMISMATCH; }
    if (s.vt == VT_NULL) { tt_VariantClear(&s); return vt == VT_NULL ? S_OK : DISP_E_TYPEMISMATCH; }
    num n; int64_t i = 0;
    switch (vt) {
    case VT_EMPTY: break;
    case VT_NULL: hr = DISP_E_TYPEMISMATCH; break;
    case VT_I1: if ((hr = to_num(&s, &n)) >= 0 && (hr = num_to_int(n, -128, 127, &i)) >= 0) r.cVal = (char)i; break;
    case VT_UI1: if ((hr = to_num(&s, &n)) >= 0 && (hr = num_to_int(n, 0, 255, &i)) >= 0) r.bVal = (BYTE)i; break;
    case VT_I2: if ((hr = to_num(&s, &n)) >= 0 && (hr = num_to_int(n, -32768, 32767, &i)) >= 0) r.iVal = (SHORT)i; break;
    case VT_UI2: if ((hr = to_num(&s, &n)) >= 0 && (hr = num_to_int(n, 0, 65535, &i)) >= 0) r.uiVal = (USHORT)i; break;
    case VT_I4: case VT_INT: if ((hr = to_num(&s, &n)) >= 0 && (hr = num_to_int(n, INT32_MIN, INT32_MAX, &i)) >= 0) r.lVal = (LONG)i; break;
    case VT_UI4: case VT_UINT: if ((hr = to_num(&s, &n)) >= 0 && (hr = num_to_int(n, 0, UINT32_MAX, &i)) >= 0) r.ulVal = (ULONG)i; break;
    case VT_I8: if ((hr = to_num(&s, &n)) >= 0 && (hr = num_to_int(n, INT64_MIN, INT64_MAX, &i)) >= 0) r.llVal = i; break;
    case VT_UI8:
        if ((hr = to_num(&s, &n)) >= 0) {
            if (n.is_int) { if (n.i < 0) hr = DISP_E_OVERFLOW; else r.ullVal = (ULONGLONG)n.i; }
            else if (!(n.d >= 0 && n.d < 18446744073709551616.0)) hr = DISP_E_OVERFLOW;
            else r.ullVal = (ULONGLONG)nearbyint(n.d);
        }
        break;
    case VT_R4: if ((hr = to_num(&s, &n)) >= 0) { if (fabs(n.d) > 3.402823466e38) hr = DISP_E_OVERFLOW; else r.fltVal = (float)n.d; } break;
    case VT_DATE: if (s.vt == VT_BSTR) { hr = tt_ole_date_from_str(s.bstrVal, lcid, &r.date); if (hr == E_INVALIDARG) hr = DISP_E_TYPEMISMATCH; break; }
        if ((hr = to_num(&s, &n)) >= 0) r.dblVal = n.d; break;
    case VT_R8: if ((hr = to_num(&s, &n)) >= 0) r.dblVal = n.d; break;
    case VT_DECIMAL:
        if (s.vt == VT_BSTR) { hr = tt_ole_dec_from_str(s.bstrVal, lcid, &r.decVal); if (hr == E_INVALIDARG) hr = DISP_E_TYPEMISMATCH; }
        else if (s.vt == VT_CY) { BSTR t = nullptr; if ((hr = tt_ole_bstr_from_cy(s.cyVal, 0x409, &t)) >= 0) { hr = tt_ole_dec_from_str(t, 0x409, &r.decVal); tt_SysFreeString(t); } }
        else if ((hr = to_num(&s, &n)) >= 0) hr = n.is_int ? tt_ole_dec_from_i8(n.i, &r.decVal) : tt_ole_dec_from_r8(n.d, &r.decVal);
        r.vt = VT_DECIMAL;
        break;
    case VT_CY:
        if (s.vt == VT_BSTR) { hr = tt_ole_cy_from_str(s.bstrVal, lcid, &r.cyVal); if (hr == E_INVALIDARG) hr = DISP_E_TYPEMISMATCH; break; }
        if (s.vt == VT_DECIMAL) { BSTR t = nullptr; if ((hr = tt_ole_bstr_from_dec(&s.decVal, 0x409, &t)) >= 0) { hr = tt_ole_cy_from_str(t, 0x409, &r.cyVal); tt_SysFreeString(t); } break; }
        if ((hr = to_num(&s, &n)) >= 0) { double c = nearbyint(n.d * 10000.0); if (fabs(c) > 9.2e18) hr = DISP_E_OVERFLOW; else r.cyVal.int64 = (LONGLONG)c; } break;
    case VT_BOOL: if ((hr = to_num(&s, &n)) >= 0) r.boolVal = (n.is_int ? n.i != 0 : n.d != 0) ? VARIANT_TRUE : VARIANT_FALSE; break;
    case VT_ERROR: if (s.vt == VT_I4 || s.vt == VT_UI4) r.scode = s.lVal; else hr = DISP_E_TYPEMISMATCH; break;
    case VT_BSTR:
        if (s.vt == VT_EMPTY) r.bstrVal = tt_SysAllocStringLen(NULL, 0), r.bstrVal[0] = 0;
        else if (s.vt == VT_BOOL)
            r.bstrVal = bstr_from_utf8((flags & VARIANT_ALPHABOOL) ? (s.boolVal ? "True" : "False") : (s.boolVal ? "-1" : "0"));
        else if (s.vt == VT_DATE) { if (tt_ole_bstr_from_date(s.date, lcid, &r.bstrVal) < 0) { hr = DISP_E_OVERFLOW; break; } }
        else if (s.vt == VT_CY) hr = tt_ole_bstr_from_cy(s.cyVal, lcid, &r.bstrVal);
        else if (s.vt == VT_DECIMAL) hr = tt_ole_bstr_from_dec(&s.decVal, lcid, &r.bstrVal);
        else if ((hr = to_num(&s, &n)) >= 0) r.bstrVal = num_to_bstr(n, s.vt);
        if (hr >= 0 && !r.bstrVal) hr = E_OUTOFMEMORY;
        break;
    case VT_UNKNOWN: case VT_DISPATCH:
        if (s.vt == VT_UNKNOWN || s.vt == VT_DISPATCH) {
            if (!s.punkVal) r.punkVal = NULL;
            else hr = s.punkVal->QueryInterface(vt == VT_DISPATCH ? IID_IDispatch_ : IID_IUnknown_, (void **)&r.punkVal);
            if (hr < 0) hr = DISP_E_TYPEMISMATCH;
        } else hr = DISP_E_TYPEMISMATCH;
        break;
    default: hr = vt_valid(vt) ? DISP_E_TYPEMISMATCH : DISP_E_BADVARTYPE;
    }
    tt_VariantClear(&s);
    if (hr < 0) return hr;
    tt_VariantClear(dst);
    *dst = r;
    return S_OK;
}

/* Var*From* helpers games and launchers use, as thin wrappers over VariantChangeType */
template <VARTYPE VT, class T> static HRESULT var_from(const VARIANT &in, T *out, size_t off)
{
    VARIANT r; tt_VariantInit(&r);
    HRESULT hr = tt_VariantChangeType(&r, &in, 0, VT);
    if (hr >= 0) memcpy(out, (uint8_t *)&r + off, sizeof(T));
    return hr;
}
#define VOFF 8
static VARIANT vbstr(const WCHAR *s) { VARIANT v; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = (BSTR)s; return v; }
/* the BSTR in vbstr() is borrowed: VariantChangeType copies its source first, so it is never freed */
static WINAPI HRESULT tt_VarI4FromStr(const WCHAR *s, LCID l, ULONG f, LONG *o) { (void)l; (void)f; BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b); HRESULT hr = var_from<VT_I4>(v, o, VOFF); tt_SysFreeString(b); return hr; }
static WINAPI HRESULT tt_VarI8FromStr(const WCHAR *s, LCID l, ULONG f, LONGLONG *o) { (void)l; (void)f; BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b); HRESULT hr = var_from<VT_I8>(v, o, VOFF); tt_SysFreeString(b); return hr; }
static WINAPI HRESULT tt_VarUI4FromStr(const WCHAR *s, LCID l, ULONG f, ULONG *o) { (void)l; (void)f; BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b); HRESULT hr = var_from<VT_UI4>(v, o, VOFF); tt_SysFreeString(b); return hr; }
static WINAPI HRESULT tt_VarR8FromStr(const WCHAR *s, LCID l, ULONG f, double *o) { (void)l; (void)f; BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b); HRESULT hr = var_from<VT_R8>(v, o, VOFF); tt_SysFreeString(b); return hr; }
static WINAPI HRESULT tt_VarBoolFromStr(const WCHAR *s, LCID l, ULONG f, VARIANT_BOOL *o) { (void)l; (void)f; BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b); HRESULT hr = var_from<VT_BOOL>(v, o, VOFF); tt_SysFreeString(b); return hr; }
static WINAPI HRESULT bstr_from(VARIANT v, BSTR *o) { VARIANT r; tt_VariantInit(&r); HRESULT hr = tt_VariantChangeType(&r, &v, 0, VT_BSTR); if (hr >= 0) *o = r.bstrVal; return hr; }
static WINAPI HRESULT tt_VarBstrFromI4(LONG x, LCID l, ULONG f, BSTR *o) { (void)l; (void)f; VARIANT v; tt_VariantInit(&v); v.vt = VT_I4; v.lVal = x; return bstr_from(v, o); }
static WINAPI HRESULT tt_VarBstrFromI8(LONGLONG x, LCID l, ULONG f, BSTR *o) { (void)l; (void)f; VARIANT v; tt_VariantInit(&v); v.vt = VT_I8; v.llVal = x; return bstr_from(v, o); }
static WINAPI HRESULT tt_VarBstrFromUI4(ULONG x, LCID l, ULONG f, BSTR *o) { (void)l; (void)f; VARIANT v; tt_VariantInit(&v); v.vt = VT_UI4; v.ulVal = x; return bstr_from(v, o); }
static WINAPI HRESULT tt_VarBstrFromR8(double x, LCID l, ULONG f, BSTR *o) { (void)l; (void)f; VARIANT v; tt_VariantInit(&v); v.vt = VT_R8; v.dblVal = x; return bstr_from(v, o); }
static WINAPI HRESULT tt_VarBstrFromBool(VARIANT_BOOL x, LCID l, ULONG f, BSTR *o) { (void)l; VARIANT v; tt_VariantInit(&v); v.vt = VT_BOOL; v.boolVal = x; VARIANT r; tt_VariantInit(&r); HRESULT hr = tt_VariantChangeType(&r, &v, (USHORT)f, VT_BSTR); if (hr >= 0) *o = r.bstrVal; return hr; }
static WINAPI HRESULT tt_VarR8FromI4(LONG x, double *o) { *o = x; return S_OK; }
static WINAPI HRESULT tt_VarI4FromR8(double x, LONG *o) { num n = { false, 0, x }; int64_t i; HRESULT hr = num_to_int(n, INT32_MIN, INT32_MAX, &i); if (hr >= 0) *o = (LONG)i; return hr; }

/* ------------------------------------------------------------------ SAFEARRAY */

static ULONG vt_elemsize(VARTYPE vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: case VT_INT_PTR: case VT_UINT_PTR: return 8;
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: return sizeof(void *);
    case VT_VARIANT: return sizeof(VARIANT);
    case VT_DECIMAL: return sizeof(DECIMAL_);
    default: return 0;
    }
}
static USHORT vt_features(VARTYPE vt)
{
    switch (vt) {
    case VT_BSTR: return FADF_BSTR | FADF_HAVEVARTYPE;
    case VT_UNKNOWN: return FADF_UNKNOWN | FADF_HAVEIID;
    case VT_DISPATCH: return FADF_DISPATCH | FADF_HAVEIID;
    case VT_VARIANT: return FADF_VARIANT | FADF_HAVEVARTYPE;
    case VT_RECORD: return FADF_RECORD;
    default: return FADF_HAVEVARTYPE;
    }
}
static ULONG64 sa_count(const SAFEARRAY *psa)
{
    ULONG64 n = 1;
    for (USHORT i = 0; i < psa->cDims; i++) n *= psa->rgsabound[i].cElements;
    return psa->cDims ? n : 0;
}
/* the data size of psa with `first` cells in its rightmost dimension (the bound stored first), in 64 bits;
 * false when the product overflows or reaches 4 GiB (review 79 F3: in a 32-bit process the size_t product
 * wrapped, so a Redim to 0x20000001 8-byte cells allocated 8 bytes; Windows fails with E_OUTOFMEMORY and keeps
 * its array data under 4 GiB on both architectures) */
static bool sa_bytes(const SAFEARRAY *psa, ULONG first, size_t *out)
{
    ULONG64 n = psa->cDims ? first : 0;
    for (USHORT i = 1; i < psa->cDims; i++) if (__builtin_mul_overflow(n, (ULONG64)psa->rgsabound[i].cElements, &n)) return false;
    if (__builtin_mul_overflow(n, (ULONG64)psa->cbElements, &n) || n > 0xFFFFFFFFull || n > (ULONG64)SIZE_MAX) return false;
    *out = (size_t)n;
    return true;
}
/* 16 bytes in front of the descriptor hold the IID (FADF_HAVEIID) or the VARTYPE at -4 */
static WINAPI HRESULT tt_SafeArrayAllocDescriptor(UINT dims, SAFEARRAY **out)
{
    if (!out || !dims || dims > 65535) return E_INVALIDARG;
    size_t sz = 16 + sizeof(SAFEARRAY) + sizeof(SAFEARRAYBOUND) * (dims - 1);
    uint8_t *p = (uint8_t *)tt_heap_alloc(sz, true);
    if (!p) return E_OUTOFMEMORY;
    *out = (SAFEARRAY *)(p + 16);
    (*out)->cDims = (USHORT)dims;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayAllocDescriptorEx(VARTYPE vt, UINT dims, SAFEARRAY **out)
{
    HRESULT hr = tt_SafeArrayAllocDescriptor(dims, out);
    if (hr < 0) return hr;
    (*out)->fFeatures = vt_features(vt);
    if ((*out)->fFeatures & FADF_HAVEVARTYPE) ((DWORD *)*out)[-1] = vt;
    (*out)->cbElements = vt_elemsize(vt);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayAllocData(SAFEARRAY *psa)
{
    if (!psa) return E_INVALIDARG;
    size_t bytes;
    if (!sa_bytes(psa, psa->rgsabound[0].cElements, &bytes)) return E_OUTOFMEMORY;
    psa->pvData = tt_heap_alloc(bytes ? bytes : 1, true);
    return psa->pvData ? S_OK : E_OUTOFMEMORY;
}
static WINAPI HRESULT tt_SafeArrayDestroyDescriptor(SAFEARRAY *psa)
{
    if (!psa) return S_OK;
    if (psa->cLocks) return DISP_E_ARRAYISLOCKED;
    tt_heap_free((uint8_t *)psa - 16);
    return S_OK;
}
static void sa_clear_elements(SAFEARRAY *psa)
{
    if (!psa->pvData) return;
    ULONG64 n = sa_count(psa);
    if (psa->fFeatures & FADF_BSTR) for (ULONG64 i = 0; i < n; i++) { BSTR *b = (BSTR *)psa->pvData + i; tt_SysFreeString(*b); *b = NULL; }
    else if (psa->fFeatures & (FADF_UNKNOWN | FADF_DISPATCH)) for (ULONG64 i = 0; i < n; i++) { IUnknown **u = (IUnknown **)psa->pvData + i; if (*u) (*u)->Release(); *u = NULL; }
    else if (psa->fFeatures & FADF_VARIANT) for (ULONG64 i = 0; i < n; i++) tt_VariantClear((VARIANT *)psa->pvData + i);
}
static WINAPI HRESULT tt_SafeArrayDestroyData(SAFEARRAY *psa)
{
    if (!psa) return E_INVALIDARG;
    if (psa->cLocks) return DISP_E_ARRAYISLOCKED;
    sa_clear_elements(psa);
    if (!(psa->fFeatures & (FADF_STATIC | FADF_EMBEDDED | FADF_AUTO))) { tt_heap_free(psa->pvData); psa->pvData = NULL; }
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayDestroy(SAFEARRAY *psa)
{
    if (!psa) return S_OK;
    if (psa->cLocks) return DISP_E_ARRAYISLOCKED;
    tt_SafeArrayDestroyData(psa);
    return tt_SafeArrayDestroyDescriptor(psa);
}
static WINAPI SAFEARRAY *tt_SafeArrayCreateEx(VARTYPE vt, UINT dims, const SAFEARRAYBOUND *bounds, void *extra)
{
    if (!bounds || !vt_elemsize(vt)) return NULL;
    SAFEARRAY *psa;
    if (tt_SafeArrayAllocDescriptorEx(vt, dims, &psa) < 0) return NULL;
    for (UINT i = 0; i < dims; i++) psa->rgsabound[i] = bounds[dims - 1 - i];   /* stored reversed */
    if ((psa->fFeatures & FADF_HAVEIID) && extra) memcpy((uint8_t *)psa - 16, extra, 16);
    if (tt_SafeArrayAllocData(psa) < 0) { tt_SafeArrayDestroyDescriptor(psa); return NULL; }
    return psa;
}
static WINAPI SAFEARRAY *tt_SafeArrayCreate(VARTYPE vt, UINT dims, const SAFEARRAYBOUND *bounds) { return tt_SafeArrayCreateEx(vt, dims, bounds, NULL); }
static WINAPI SAFEARRAY *tt_SafeArrayCreateVector(VARTYPE vt, LONG lbound, ULONG n)
{
    SAFEARRAYBOUND b = { n, lbound };
    return tt_SafeArrayCreate(vt, 1, &b);
}
static WINAPI SAFEARRAY *tt_SafeArrayCreateVectorEx(VARTYPE vt, LONG lbound, ULONG n, void *extra)
{
    SAFEARRAYBOUND b = { n, lbound };
    return tt_SafeArrayCreateEx(vt, 1, &b, extra);
}
static WINAPI UINT tt_SafeArrayGetDim(SAFEARRAY *psa) { return psa ? psa->cDims : 0; }
static WINAPI UINT tt_SafeArrayGetElemsize(SAFEARRAY *psa) { return psa ? psa->cbElements : 0; }
static WINAPI HRESULT tt_SafeArrayGetUBound(SAFEARRAY *psa, UINT dim, LONG *out)
{
    if (!psa || !out) return E_INVALIDARG;
    if (!dim || dim > psa->cDims) return DISP_E_BADINDEX;
    const SAFEARRAYBOUND &b = psa->rgsabound[psa->cDims - dim];
    *out = b.lLbound + (LONG)b.cElements - 1;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetLBound(SAFEARRAY *psa, UINT dim, LONG *out)
{
    if (!psa || !out) return E_INVALIDARG;
    if (!dim || dim > psa->cDims) return DISP_E_BADINDEX;
    *out = psa->rgsabound[psa->cDims - dim].lLbound;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetVartype(SAFEARRAY *psa, VARTYPE *vt)
{
    if (!psa || !vt) return E_INVALIDARG;
    if (psa->fFeatures & FADF_RECORD) *vt = VT_RECORD;
    else if (psa->fFeatures & FADF_HAVEIID) *vt = (psa->fFeatures & FADF_DISPATCH) ? VT_DISPATCH : VT_UNKNOWN;
    else if (psa->fFeatures & FADF_HAVEVARTYPE) *vt = (VARTYPE)((DWORD *)psa)[-1];
    else return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetIID(SAFEARRAY *psa, GUID *iid)
{
    if (!psa || !iid || !(psa->fFeatures & FADF_HAVEIID)) return E_INVALIDARG;
    memcpy(iid, (uint8_t *)psa - 16, 16);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArraySetIID(SAFEARRAY *psa, const GUID *iid)
{
    if (!psa || !iid || !(psa->fFeatures & FADF_HAVEIID)) return E_INVALIDARG;
    memcpy((uint8_t *)psa - 16, iid, 16);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayLock(SAFEARRAY *psa)
{
    if (!psa) return E_INVALIDARG;
    if (__atomic_add_fetch(&psa->cLocks, 1, __ATOMIC_ACQ_REL) > 0xffff) { __atomic_sub_fetch(&psa->cLocks, 1, __ATOMIC_ACQ_REL); return E_UNEXPECTED_; }
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayUnlock(SAFEARRAY *psa)
{
    if (!psa) return E_INVALIDARG;
    ULONG cur = __atomic_load_n(&psa->cLocks, __ATOMIC_ACQUIRE);
    if (!cur) return E_UNEXPECTED_;
    __atomic_sub_fetch(&psa->cLocks, 1, __ATOMIC_ACQ_REL);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayAccessData(SAFEARRAY *psa, void **data)
{
    if (!psa || !data) return E_INVALIDARG;
    HRESULT hr = tt_SafeArrayLock(psa);
    *data = hr >= 0 ? psa->pvData : NULL;
    return hr;
}
static WINAPI HRESULT tt_SafeArrayUnaccessData(SAFEARRAY *psa) { return tt_SafeArrayUnlock(psa); }
/* leftmost index varies fastest; its bound is the last stored one */
static HRESULT sa_offset(SAFEARRAY *psa, const LONG *idx, ULONG64 *off)
{
    if (!psa || !idx) return E_INVALIDARG;
    ULONG64 cell = 0, mul = 1;
    for (USHORT d = 0; d < psa->cDims; d++) {
        const SAFEARRAYBOUND &b = psa->rgsabound[psa->cDims - 1 - d];
        /* in 64 bits: idx - lLbound overflows a LONG for far-apart values */
        if (idx[d] < b.lLbound || (ULONG64)((int64_t)idx[d] - b.lLbound) >= b.cElements) return DISP_E_BADINDEX;
        cell += (ULONG64)((int64_t)idx[d] - b.lLbound) * mul;
        mul *= b.cElements;
    }
    *off = cell * psa->cbElements;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayPtrOfIndex(SAFEARRAY *psa, LONG *idx, void **out)
{
    ULONG64 off; HRESULT hr = sa_offset(psa, idx, &off);
    if (hr < 0) return hr;
    if (!out) return E_INVALIDARG;
    *out = (uint8_t *)psa->pvData + off;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayPutElement(SAFEARRAY *psa, LONG *idx, void *val)
{
    ULONG64 off; HRESULT hr = sa_offset(psa, idx, &off);
    if (hr < 0) return hr;
    uint8_t *cell = (uint8_t *)psa->pvData + off;
    if (psa->fFeatures & FADF_VARIANT) return tt_VariantCopy((VARIANT *)cell, (VARIANT *)val);
    if (psa->fFeatures & FADF_BSTR) {
        BSTR s = (BSTR)val, n = s ? tt_SysAllocStringByteLen((const char *)s, tt_SysStringByteLen(s)) : NULL;
        if (s && !n) return E_OUTOFMEMORY;
        tt_SysFreeString(*(BSTR *)cell); *(BSTR *)cell = n;
        return S_OK;
    }
    if (psa->fFeatures & (FADF_UNKNOWN | FADF_DISPATCH)) {
        IUnknown *u = (IUnknown *)val;
        if (u) u->AddRef();
        if (*(IUnknown **)cell) (*(IUnknown **)cell)->Release();
        *(IUnknown **)cell = u;
        return S_OK;
    }
    memcpy(cell, val, psa->cbElements);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetElement(SAFEARRAY *psa, LONG *idx, void *out)
{
    ULONG64 off; HRESULT hr = sa_offset(psa, idx, &off);
    if (hr < 0) return hr;
    if (!out) return E_INVALIDARG;
    uint8_t *cell = (uint8_t *)psa->pvData + off;
    if (psa->fFeatures & FADF_VARIANT) { tt_VariantInit((VARIANT *)out); return tt_VariantCopy((VARIANT *)out, (VARIANT *)cell); }
    if (psa->fFeatures & FADF_BSTR) {
        BSTR s = *(BSTR *)cell;
        *(BSTR *)out = s ? tt_SysAllocStringByteLen((const char *)s, tt_SysStringByteLen(s)) : NULL;
        return s && !*(BSTR *)out ? E_OUTOFMEMORY : S_OK;
    }
    if (psa->fFeatures & (FADF_UNKNOWN | FADF_DISPATCH)) {
        IUnknown *u = *(IUnknown **)cell;
        if (u) u->AddRef();
        *(IUnknown **)out = u;
        return S_OK;
    }
    memcpy(out, cell, psa->cbElements);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayCopyData(SAFEARRAY *src, SAFEARRAY *dst)
{
    if (!src || !dst || src->cDims != dst->cDims || src->cbElements != dst->cbElements) return E_INVALIDARG;
    for (USHORT i = 0; i < src->cDims; i++) if (src->rgsabound[i].cElements != dst->rgsabound[i].cElements) return E_INVALIDARG;
    sa_clear_elements(dst);
    ULONG64 n = sa_count(src);
    if (src->fFeatures & FADF_VARIANT) {
        for (ULONG64 i = 0; i < n; i++) { VARIANT *d = (VARIANT *)dst->pvData + i; tt_VariantInit(d); HRESULT hr = tt_VariantCopy(d, (VARIANT *)src->pvData + i); if (hr < 0) return hr; }
    } else if (src->fFeatures & FADF_BSTR) {
        for (ULONG64 i = 0; i < n; i++) { BSTR s = ((BSTR *)src->pvData)[i]; ((BSTR *)dst->pvData)[i] = s ? tt_SysAllocStringByteLen((const char *)s, tt_SysStringByteLen(s)) : NULL; }
    } else {
        memcpy(dst->pvData, src->pvData, n * src->cbElements);
        if (src->fFeatures & (FADF_UNKNOWN | FADF_DISPATCH))
            for (ULONG64 i = 0; i < n; i++) { IUnknown *u = ((IUnknown **)dst->pvData)[i]; if (u) u->AddRef(); }
    }
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayCopy(SAFEARRAY *psa, SAFEARRAY **out)
{
    if (!out) return E_INVALIDARG;
    *out = NULL;
    if (!psa) return S_OK;
    SAFEARRAY *n;
    HRESULT hr = tt_SafeArrayAllocDescriptor(psa->cDims, &n);
    if (hr < 0) return hr;
    memcpy((uint8_t *)n - 16, (uint8_t *)psa - 16, 16);          /* IID / VARTYPE */
    n->fFeatures = psa->fFeatures & ~(FADF_STATIC | FADF_EMBEDDED | FADF_AUTO);
    n->cbElements = psa->cbElements;
    memcpy(n->rgsabound, psa->rgsabound, sizeof(SAFEARRAYBOUND) * psa->cDims);
    if ((hr = tt_SafeArrayAllocData(n)) < 0 || (hr = tt_SafeArrayCopyData(psa, n)) < 0) { tt_SafeArrayDestroy(n); return hr; }
    *out = n;
    return S_OK;
}
/* only the rightmost (most significant, stored first) bound can change */
static WINAPI HRESULT tt_SafeArrayRedim(SAFEARRAY *psa, SAFEARRAYBOUND *nb)
{
    if (!psa || !nb || !psa->cDims) return E_INVALIDARG;
    if (psa->cLocks) return DISP_E_ARRAYISLOCKED;
    if (psa->fFeatures & FADF_FIXEDSIZE) return E_INVALIDARG;
    /* cells per index of the rightmost dimension: the product of the others (not the total count divided by
     * this one's, which is 0 for an empty array and left its data at 1 byte) */
    ULONG64 per = 1;
    for (USHORT i = 1; i < psa->cDims; i++) per *= psa->rgsabound[i].cElements;
    ULONG old = psa->rgsabound[0].cElements;
    size_t bytes;
    if (!sa_bytes(psa, nb->cElements, &bytes)) return E_OUTOFMEMORY;   /* nothing changed */
    if (nb->cElements < old) {   /* clear the cells that go away */
        SAFEARRAYBOUND keep = psa->rgsabound[0];
        void *data = psa->pvData;
        psa->rgsabound[0].cElements = old - nb->cElements;
        psa->pvData = (uint8_t *)data + per * nb->cElements * psa->cbElements;
        sa_clear_elements(psa);
        psa->rgsabound[0] = keep; psa->pvData = data;
    }
    void *d = tt_heap_realloc(psa->pvData, bytes ? bytes : 1, true);
    if (!d) return E_OUTOFMEMORY;
    psa->pvData = d;
    psa->rgsabound[0] = *nb;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArraySetRecordInfo(SAFEARRAY *psa, IUnknown *ri)
{
    if (!psa || !(psa->fFeatures & FADF_RECORD)) return E_INVALIDARG;
    IUnknown **slot = (IUnknown **)((uint8_t *)psa - 16);
    if (ri) ri->AddRef();
    if (*slot) (*slot)->Release();
    *slot = ri;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetRecordInfo(SAFEARRAY *psa, IUnknown **ri)
{
    if (!psa || !ri || !(psa->fFeatures & FADF_RECORD)) return E_INVALIDARG;
    *ri = *(IUnknown **)((uint8_t *)psa - 16);
    if (*ri) (*ri)->AddRef();
    return S_OK;
}

/* ------------------------------------------------------------------ error info, type libraries */

static thread_local IUnknown *thread_error_info;
static WINAPI HRESULT tt_SetErrorInfo(ULONG reserved, IUnknown *ei)
{
    (void)reserved;
    if (ei) ei->AddRef();
    IUnknown *old = thread_error_info;
    thread_error_info = ei;
    if (old) old->Release();
    return S_OK;
}
/* ownership moves to the caller; S_FALSE when there is none */
static WINAPI HRESULT tt_GetErrorInfo(ULONG reserved, IUnknown **out)
{
    (void)reserved;
    if (!out) return E_INVALIDARG;
    *out = thread_error_info;
    thread_error_info = NULL;
    return *out ? S_OK : S_FALSE;
}
static WINAPI HRESULT tt_CreateErrorInfo(void **out) { if (out) *out = NULL; return E_NOTIMPL; }
static WINAPI HRESULT tt_LoadTypeLib(const WCHAR *f, void **tl) { (void)f; if (tl) *tl = NULL; return TYPE_E_CANTLOADLIBRARY; }
static WINAPI HRESULT tt_LoadTypeLibEx(const WCHAR *f, int k, void **tl) { (void)k; return tt_LoadTypeLib(f, tl); }
static WINAPI HRESULT tt_LoadRegTypeLib(const GUID *g, WORD ma, WORD mi, LCID l, void **tl) { (void)g; (void)ma; (void)mi; (void)l; if (tl) *tl = NULL; return TYPE_E_LIBNOTREGISTERED; }
static WINAPI HRESULT tt_RegisterTypeLib(void *tl, const WCHAR *p, const WCHAR *h) { (void)tl; (void)p; (void)h; return S_OK; }
static WINAPI HRESULT tt_UnRegisterTypeLib(const GUID *g, WORD ma, WORD mi, LCID l, int k) { (void)g; (void)ma; (void)mi; (void)l; (void)k; return S_OK; }
/* HKCR\TypeLib\{guid}\<maj>.<min>\<lcid>\win32|win64: the version is the major one asked for with that minor, else the
 * highest minor of that major, also one below the minor asked (0xFFFF.0xFFFF: the highest of all); the LCID, then its primary
 * language, then 0; this process's platform first, then the other one (Wine's query_typelib_path) */
static HRESULT typelib_path(const GUID *g, WORD ma, WORD mi, LCID lcid, const char *plat, BSTR *path)
{
    typedef LONG (WINAPI *open_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
    typedef LONG (WINAPI *enum_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
    typedef LONG (WINAPI *getv_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
    typedef LONG (WINAPI *close_t)(HANDLE);
    open_t ropen = (open_t)tt_builtin_lookup("advapi32", "RegOpenKeyExW");
    enum_t renum = (enum_t)tt_builtin_lookup("advapi32", "RegEnumKeyExW");
    getv_t rgv = (getv_t)tt_builtin_lookup("advapi32", "RegGetValueW");
    close_t rclose = (close_t)tt_builtin_lookup("advapi32", "RegCloseKey");
    if (!ropen || !renum || !rgv || !rclose) return TYPE_E_LIBNOTREGISTERED;
    char k[80];
    snprintf(k, sizeof k, "TypeLib\\{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", (unsigned)g->d1, g->d2, g->d3,
             g->d4[0], g->d4[1], g->d4[2], g->d4[3], g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
    WCHAR kw[80]; tt_utf8_to_utf16(k, -1, kw, 80);
    HANDLE hk;
    if (ropen((HANDLE)(ULONG_PTR)0x80000000, kw, 0, 0x20019 /* KEY_READ */, &hk)) return TYPE_E_LIBNOTREGISTERED;
    long best_ma = -1, best_mi = -1;
    WCHAR name[64];
    for (DWORD i = 0;; i++) {
        DWORD n = 64;
        if (renum(hk, i, name, &n, nullptr, nullptr, nullptr, nullptr)) break;
        char a[64]; tt_utf16_to_utf8(name, -1, a, sizeof a);
        char *e; unsigned long vma = strtoul(a, &e, 16), vmi;
        if (*e != '.') continue;
        vmi = strtoul(e + 1, &e, 16);
        if (*e || vma > 0xFFFF || vmi > 0xFFFF) continue;
        if (ma == 0xFFFF && mi == 0xFFFF) {
            if ((long)vma > best_ma || ((long)vma == best_ma && (long)vmi > best_mi)) { best_ma = (long)vma; best_mi = (long)vmi; }
        } else if (vma == ma) {
            best_ma = (long)vma;
            if (vmi == mi) { best_mi = (long)vmi; break; }
            if (best_mi != (long)mi && (long)vmi > best_mi) best_mi = (long)vmi;   /* review 110 R3: also below the one asked */
        }
    }
    HRESULT hr = TYPE_E_LIBNOTREGISTERED;
    if (best_ma >= 0 && best_mi >= 0) {
        LCID tries[3] = { lcid, lcid & 0x3FF, 0 };
        for (int t = 0; t < 3 && hr != S_OK; t++) {
            if (t && tries[t] == tries[t - 1]) continue;
            char sub[64]; snprintf(sub, sizeof sub, "%lx.%lx\\%lx\\%s", best_ma, best_mi, (unsigned long)tries[t], plat);
            WCHAR sw[64]; tt_utf8_to_utf16(sub, -1, sw, 64);
            WCHAR val[1024]; DWORD n = sizeof val;
            if (!rgv(hk, sw, nullptr, 0x2 /* RRF_RT_REG_SZ */, nullptr, val, &n) && val[0]) {
                *path = tt_SysAllocString(val);
                hr = *path ? S_OK : E_OUTOFMEMORY;
            }
        }
    }
    rclose(hk);
    return hr;
}
static WINAPI HRESULT tt_QueryPathOfRegTypeLib(const GUID *g, WORD ma, WORD mi, LCID l, BSTR *p)
{
    if (!g || !p) return E_INVALIDARG;
    *p = NULL;
    HRESULT hr = typelib_path(g, ma, mi, l, TT_64 ? "win64" : "win32", p);
    return hr == TYPE_E_LIBNOTREGISTERED ? typelib_path(g, ma, mi, l, TT_64 ? "win32" : "win64", p) : hr;
}
static WINAPI HRESULT tt_DispGetIDsOfNames(void *ti, WCHAR **n, UINT c, DISPID *ids) { (void)ti; (void)n; for (UINT i = 0; i < c; i++) ids[i] = -1; return DISP_E_UNKNOWNNAME; }
static WINAPI HRESULT tt_DispInvoke(void *t, void *ti, DISPID id, WORD f, DISPPARAMS *p, VARIANT *r, EXCEPINFO *e, UINT *a) { (void)t; (void)ti; (void)id; (void)f; (void)p; (void)r; (void)e; (void)a; return DISP_E_MEMBERNOTFOUND; }
static WINAPI HRESULT tt_CreateStdDispatch(IUnknown *o, void *p, void *ti, IUnknown **d) { (void)o; (void)p; (void)ti; if (d) *d = NULL; return E_NOTIMPL; }
static WINAPI ULONG tt_OaBuildVersion(void) { return 0x000A0000 | 22000; }
static WINAPI void tt_OaEnablePerUserTLibRegistration(void) {}

TT_EXPORTS("oleaut32", oleaut32,
    TT_X(SysAllocString), TT_X(SysAllocStringLen), TT_X(SysAllocStringByteLen), TT_X(SysReAllocString),
    TT_X(SysReAllocStringLen), TT_X(SysFreeString), TT_X(SysStringLen), TT_X(SysStringByteLen), TT_X(SysAddRefString),
    TT_X(SysReleaseString), TT_X(VarBstrCmp), TT_X(VarBstrCat),
    TT_X(VariantInit), TT_X(VariantClear), TT_X(VariantCopy), TT_X(VariantCopyInd), TT_X(VariantChangeType),
    TT_X(VariantChangeTypeEx), TT_X(VarI4FromStr), TT_X(VarI8FromStr), TT_X(VarUI4FromStr), TT_X(VarR8FromStr),
    TT_X(VarBoolFromStr), TT_X(VarBstrFromI4), TT_X(VarBstrFromI8), TT_X(VarBstrFromUI4), TT_X(VarBstrFromR8),
    TT_X(VarBstrFromBool), TT_X(VarR8FromI4), TT_X(VarI4FromR8),
    TT_X(SystemTimeToVariantTime), TT_X(VariantTimeToSystemTime), TT_X(DosDateTimeToVariantTime), TT_X(VariantTimeToDosDateTime),
    TT_X(SafeArrayAllocDescriptor), TT_X(SafeArrayAllocDescriptorEx), TT_X(SafeArrayAllocData), TT_X(SafeArrayDestroyDescriptor),
    TT_X(SafeArrayDestroyData), TT_X(SafeArrayDestroy), TT_X(SafeArrayCreate), TT_X(SafeArrayCreateEx), TT_X(SafeArrayCreateVector),
    TT_X(SafeArrayCreateVectorEx), TT_X(SafeArrayGetDim), TT_X(SafeArrayGetElemsize), TT_X(SafeArrayGetUBound),
    TT_X(SafeArrayGetLBound), TT_X(SafeArrayGetVartype), TT_X(SafeArrayGetIID), TT_X(SafeArraySetIID), TT_X(SafeArrayLock),
    TT_X(SafeArrayUnlock), TT_X(SafeArrayAccessData), TT_X(SafeArrayUnaccessData), TT_X(SafeArrayPtrOfIndex),
    TT_X(SafeArrayPutElement), TT_X(SafeArrayGetElement), TT_X(SafeArrayCopy), TT_X(SafeArrayCopyData), TT_X(SafeArrayRedim),
    TT_X(SafeArraySetRecordInfo), TT_X(SafeArrayGetRecordInfo),
    TT_X(CreateErrorInfo), TT_X(LoadTypeLib), TT_X(LoadTypeLibEx), TT_X(LoadRegTypeLib), TT_X(RegisterTypeLib),
    TT_X(UnRegisterTypeLib), TT_X(QueryPathOfRegTypeLib), 
    TT_X(DispGetIDsOfNames), TT_X(DispInvoke), TT_X(CreateStdDispatch), TT_X(OaBuildVersion),
    TT_X(OaEnablePerUserTLibRegistration))
/* ole32 owns the thread error object; oleaut32's exports of the same names resolve through the group */
TT_EXPORTS("ole32", ole32_errorinfo, TT_X(SetErrorInfo), TT_X(GetErrorInfo))
