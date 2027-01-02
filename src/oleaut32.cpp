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
#include <emmintrin.h>
#include "oaidl.h"
#define OLEAUT_CACHED_BUILTIN(dll, name) ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#include "nls.h"
#include "util/c_locale.h"
#include "util/filetime.h"
#include "util/com_alloc.h"
#include "util/com_cold.h"
#include "util/guest_probe.h"
#include "util/guest_copy.h"
#include "util/oleaut_decl.h"
#include "util/disp_table.h"
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <atomic>
#include <locale.h>
#include <math.h>
#include <new>
#include <stdarg.h>
#include <unordered_map>
#include <wchar.h>
#include <wctype.h>
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
extern "C" void tt_com_safe_release(void *);
WINAPI void *tt_heap_alloc_ms(size_t n, bool zero);
WINAPI void tt_heap_free_ms(void *p);
WINAPI size_t tt_heap_size_ms(const void *p);

/* ------------------------------------------------------------------ BSTR */
/* Windows BSTRs are aligned to sizeof(void *) (8 on x64, 4 on x86) with the 4-byte length immediately before
 * the characters, and use a 4-bucket (32/64/128/256 byte, 6-slot lowest-index) cache unless OANOCACHE is set. */
static constexpr size_t BSTR_HDR = sizeof(void *);
static constexpr size_t BSTR_BUCKETS[4] = { 32, 64, 128, 256 };
/* Per-thread 4x6 BSTR cache stored via pthread_key_t (0 static .tbss bloat, freed on thread exit). */
struct BstrTlsCache {
    uint8_t *slots[4][6];
};
static pthread_key_t g_bstr_tls_key;
static pthread_once_t g_bstr_tls_once = PTHREAD_ONCE_INIT;
static bool g_bstr_tls_ok = false;
static __thread BstrTlsCache *g_bstr_tls_cache = nullptr;
static void bstr_tls_dtor(void *p)
{
    if (g_bstr_tls_cache == p) g_bstr_tls_cache = nullptr;
    auto *c = (BstrTlsCache *)p;
    for (int bi = 0; bi < 4; bi++)
        for (int k = 0; k < 6; k++)
            if (c->slots[bi][k]) tt_heap_free(c->slots[bi][k]);
    free(c);
}
static void bstr_tls_init(void)
{
    g_bstr_tls_ok = (pthread_key_create(&g_bstr_tls_key, bstr_tls_dtor) == 0);
}
static WINAPI __attribute__((noinline, cold)) BstrTlsCache *bstr_tls_create_ms()
{
    pthread_once(&g_bstr_tls_once, bstr_tls_init);
    if (__builtin_expect(!g_bstr_tls_ok, 0)) return nullptr;
    BstrTlsCache *c = (BstrTlsCache *)calloc(1, sizeof *c);
    if (c && pthread_setspecific(g_bstr_tls_key, c) != 0) { free(c); c = nullptr; }
    g_bstr_tls_cache = c;
    return c;
}
static inline BstrTlsCache *bstr_tls_get(bool create)
{
    BstrTlsCache *c = g_bstr_tls_cache;
    if (__builtin_expect(!c && create, 0)) return bstr_tls_create_ms();
    return c;
}
static int g_bstr_cache_flag = -1;
static WINAPI __attribute__((noinline, cold)) int bstr_cache_init_ms()
{
    int v = getenv("OANOCACHE") ? 0 : 1;
    __atomic_store_n(&g_bstr_cache_flag, v, __ATOMIC_RELEASE);
    return v;
}
static inline bool bstr_cache_enabled()
{
    int v = __atomic_load_n(&g_bstr_cache_flag, __ATOMIC_ACQUIRE);
    if (__builtin_expect(v < 0, 0)) v = bstr_cache_init_ms();
    return v != 0;
}
void tt_oleaut32_disable_bstr_cache(void)
{
    __atomic_store_n(&g_bstr_cache_flag, 0, __ATOMIC_RELEASE);
    if (BstrTlsCache *c = g_bstr_tls_cache) {
        for (int bi = 0; bi < 4; bi++)
            for (int k = 0; k < 6; k++)
                if (c->slots[bi][k]) {
                    tt_heap_free(c->slots[bi][k]);
                    c->slots[bi][k] = nullptr;
                }
    }
}
static inline __attribute__((always_inline)) void bstr_copy_inline(uint8_t *dst, const char *src, size_t n)
{
    if (!n) return;
    __asm__ volatile("rep movsb" : "+D"(dst), "+S"(src), "+c"(n) : : "memory");
}
static inline __attribute__((always_inline)) void bstr_zero_inline(uint8_t *dst, size_t n)
{
    if (!n) return;
    __asm__ volatile("rep stosb" : "+D"(dst), "+c"(n) : "a"(0) : "memory");
}
static int bstr_bucket_for_alloc(size_t need)
{
    for (int i = 0; i < 4; i++) if (need <= BSTR_BUCKETS[i]) return i;
    return -1;
}
static int bstr_bucket_for_free(size_t hsz)
{
    if (hsz == (size_t)-1 || hsz < BSTR_BUCKETS[0] || hsz > BSTR_BUCKETS[3]) return -1;
    for (int i = 3; i >= 0; i--) if (hsz >= BSTR_BUCKETS[i]) return i;
    return -1;
}

extern "C" WINAPI BSTR tt_SysAllocStringByteLen(const char *s, UINT bytes)
{
    if (bytes >= 0xffffffffu - (UINT)(BSTR_HDR + 3)) return NULL;
    size_t zoff = ((size_t)bytes + 1u) & ~(size_t)1u;   /* WCHAR-aligned NUL terminator (vartype.c:5252) */
    size_t need = zoff + BSTR_HDR + 2;
    uint8_t *p = NULL;
    int bi = bstr_cache_enabled() ? bstr_bucket_for_alloc(need) : -1;
    if (bi >= 0) {
        if (BstrTlsCache *c = bstr_tls_get(false)) {
            for (int k = 0; k < 6; k++) {
                if (c->slots[bi][k]) {
                    p = c->slots[bi][k];
                    c->slots[bi][k] = nullptr;
                    break;
                }
            }
        }
    }
    if (!p) p = (uint8_t *)tt_heap_alloc_ms(bi >= 0 ? BSTR_BUCKETS[bi] : need, false);
    if (!p) return NULL;
    *(DWORD *)(p + BSTR_HDR - 4) = bytes;
    if (s) bstr_copy_inline(p + BSTR_HDR, s, bytes); else bstr_zero_inline(p + BSTR_HDR, bytes);
    p[BSTR_HDR + bytes] = 0;
    p[BSTR_HDR + bytes + 1] = 0;
    if (zoff != bytes) p[BSTR_HDR + bytes + 2] = 0;
    tt_set_last_error(0);
    return (BSTR)(p + BSTR_HDR);
}
extern "C" WINAPI BSTR tt_SysAllocStringLen(const WCHAR *s, UINT n)
{
    if (n > 0x7FFFFFFFu || (size_t)n > (SIZE_MAX - BSTR_HDR - 2) / 2) return NULL;
    return tt_SysAllocStringByteLen((const char *)s, n * 2);
}
extern "C" WINAPI BSTR tt_SysAllocString(const WCHAR *s)
{
    if (!s) return NULL;
    size_t n = 0;
    while (s[n]) n++;
    return tt_alloc_bstr(s, n);
}
/* SysAddRefString pins: a pinned string's SysFreeString is deferred to the SysReleaseString that unpins it
 * (Windows 10+). The count of pinned strings keeps SysFreeString at one load when nothing is pinned. */
struct BstrPin { uint32_t refs; bool freed; };
static pthread_mutex_t g_bstr_pin_lock = PTHREAD_MUTEX_INITIALIZER;
static std::unordered_map<const void *, BstrPin> g_bstr_pins;
static int g_bstr_pinned;
static bool bstr_defer_free(BSTR s)
{
    tt::ScopedLock l(g_bstr_pin_lock);
    auto it = g_bstr_pins.find(s);
    if (it == g_bstr_pins.end()) return false;
    it->second.freed = true;
    return true;
}
static WINAPI __attribute__((noinline, cold)) bool bstr_defer_free_ms(BSTR s)
{
    return bstr_defer_free(s);
}
extern "C" WINAPI __attribute__((noipa)) void tt_SysFreeString(BSTR s)
{
    if (!s) return;
    if (__builtin_expect(__atomic_load_n(&g_bstr_pinned, __ATOMIC_ACQUIRE) != 0, 0) && bstr_defer_free_ms(s)) return;
    uint8_t *base = (uint8_t *)s - BSTR_HDR;
    if (bstr_cache_enabled()) {
        size_t hsz = tt_heap_size_ms(base);
        int bi = bstr_bucket_for_free(hsz);
        if (bi >= 0) {
            if (BstrTlsCache *c = bstr_tls_get(true)) {
                int empty = -1;
                for (int k = 0; k < 6; k++) {
                    if (c->slots[bi][k] == base) return;   /* already cached */
                    if (!c->slots[bi][k] && empty < 0) empty = k;
                }
                if (empty >= 0) {
                    c->slots[bi][empty] = base;
                    return;
                }
            }
        }
    }
    tt_heap_free_ms(base);
}
extern "C" WINAPI UINT tt_SysStringByteLen(BSTR s) { return s ? *(const DWORD *)((const uint8_t *)s - 4) : 0; }
extern "C" WINAPI UINT tt_SysStringLen(BSTR s) { return tt_SysStringByteLen(s) / 2; }
static WINAPI INT tt_SysReAllocStringLen(BSTR *old, const WCHAR *s, UINT n)
{
    if (!old) return FALSE;
    BSTR cur = nullptr;
    if (!tt_mem_writable(old, sizeof *old) || !tt_peek_copy(&cur, old, sizeof cur)) return FALSE;
    if (!s && cur && n <= 0x7FFFFFFFu && (size_t)n <= (SIZE_MAX - BSTR_HDR - 2) / 2) {
        size_t need = (size_t)n * 2 + BSTR_HDR + 2;
        size_t hsz = tt_heap_size((uint8_t *)cur - BSTR_HDR);
        if (hsz != (size_t)-1 && need <= hsz) {
            DWORD old_blen = 0, blen = n * 2;
            WCHAR nul = 0;
            if (!tt_mem_writable((uint8_t *)cur - 4, (size_t)n * 2 + 6) ||
                !tt_peek_copy(&old_blen, (uint8_t *)cur - 4, sizeof old_blen) ||
                !tt_poke_copy((uint8_t *)cur - 4, &blen, sizeof blen))
                return FALSE;
            if (!tt_poke_copy(cur + n, &nul, sizeof nul)) {
                (void)tt_poke_copy((uint8_t *)cur - 4, &old_blen, sizeof old_blen);
                return FALSE;
            }
            return TRUE;
        }
    }
    /* s may point into *old: Windows reallocates in place, so only the old text from s on carries over
     * (SysReAllocStringLen(&b, b, longer) keeps b's text and must not read past it) */
    UINT obytes = 0;
    if (cur && !tt_peek_copy(&obytes, (const uint8_t *)cur - 4, sizeof obytes)) return FALSE;
    uintptr_t off = s ? (uintptr_t)s - (uintptr_t)cur : 0;
    bool keep_old = !s && cur;
    bool inside = s && cur && off <= obytes;
    BSTR b = tt_SysAllocStringLen(nullptr, n);
    if (!b) return FALSE;
    if (inside) {
        size_t avail = obytes - off;
        size_t cp = (size_t)n * 2 < avail ? (size_t)n * 2 : avail;
        if (cp && !tt_peek_copy(b, s, cp)) { tt_SysFreeString(b); return FALSE; }
    } else if (keep_old && obytes) {
        size_t cp = (size_t)n * 2 < obytes ? (size_t)n * 2 : obytes;
        if (cp && !tt_peek_copy(b, cur, cp)) { tt_SysFreeString(b); return FALSE; }
    } else if (s && n) {
        if (!tt_peek_copy(b, s, (size_t)n * 2)) { tt_SysFreeString(b); return FALSE; }
    }
    if (!tt_poke_copy(old, &b, sizeof b)) {
        tt_SysFreeString(b);
        return FALSE;
    }
    tt_SysFreeString(cur);
    return TRUE;
}
static WINAPI TT_NOSP INT tt_SysReAllocString(BSTR *old, const WCHAR *s)
{
    if (!old) return FALSE;
    BSTR cur = nullptr;
    if (!tt_mem_writable(old, sizeof *old) || !tt_peek_copy(&cur, old, sizeof cur)) return FALSE;
    if (!s) {
        BSTR nil = nullptr;
        if (!tt_poke_copy(old, &nil, sizeof nil)) return FALSE;
        tt_SysFreeString(cur);
        return TRUE;
    }
    size_t n = 0;
    if (!tt_safe_cwcsnlen(s, (size_t)0x80000000u, &n) || n > (size_t)0x7FFFFFFFu) return FALSE;
    return tt_SysReAllocStringLen(old, s, (UINT)n);
}
static WINAPI HRESULT tt_SysAddRefString(BSTR s)
{
    if (!s) return E_INVALIDARG;
    tt::SysvScopedLock l(g_bstr_pin_lock);
    auto it = g_bstr_pins.find(s);
    if (it == g_bstr_pins.end()) {
        if (!tt::try_hash_insert_probe(g_bstr_pins)) return E_OUTOFMEMORY;
        it = g_bstr_pins.emplace(s, BstrPin{}).first;
    }
    BstrPin &p = it->second;
    if (p.refs == UINT32_MAX) return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
    if (!p.refs++) __atomic_add_fetch(&g_bstr_pinned, 1, __ATOMIC_RELEASE);
    return S_OK;
}
static WINAPI void tt_SysReleaseString(BSTR s)
{
    if (!s) return;
    bool free_now = false;
    {
        tt::SysvScopedLock l(g_bstr_pin_lock);
        auto it = g_bstr_pins.find(s);
        if (it == g_bstr_pins.end()) return;   /* not pinned: nothing to release */
        if (--it->second.refs) return;
        free_now = it->second.freed;
        g_bstr_pins.erase(it);
        __atomic_sub_fetch(&g_bstr_pinned, 1, __ATOMIC_RELEASE);
    }
    if (free_now) tt_SysFreeString(s);
}

static BSTR bstr_from_utf8(const char *s) { WCHAR *w = tt_u2w(s, -1); BSTR b = tt_SysAllocString(w); free(w); return b; }

#define VARCMP_LT 0
#define VARCMP_EQ 1
#define VARCMP_GT 2
#define VARCMP_NULL 3
static WINAPI HRESULT tt_VarBstrCmp(BSTR a, BSTR b, LCID lcid, ULONG flags)
{
    UINT ba = tt_SysStringByteLen(a), bb = tt_SysStringByteLen(b);
    if (!ba && !bb) return VARCMP_EQ;
    if (!lcid) {
        UINT m = ba < bb ? ba : bb;
        int c = m ? memcmp(a, b, m) : 0;
        if (c) return c < 0 ? VARCMP_LT : VARCMP_GT;
        return ba == bb ? VARCMP_EQ : ba < bb ? VARCMP_LT : VARCMP_GT;
    }
    UINT la = ba / 2, lb = bb / 2;
    if (!la && !lb) return VARCMP_EQ;
    if (!la) return VARCMP_LT;
    if (!lb) return VARCMP_GT;
    using csw_t = int (WINAPI *)(LCID, DWORD, const WCHAR *, int, const WCHAR *, int);
    csw_t csw = (csw_t)OLEAUT_CACHED_BUILTIN("kernel32", "CompareStringW");
    if (csw) {
        int r = csw(lcid, flags, a, (int)la, b, (int)lb);
        if (r == 1) return VARCMP_LT;
        if (r == 2) return VARCMP_EQ;
        if (r == 3) return VARCMP_GT;
    }
    for (UINT i = 0; i < la && i < lb; i++) {
        WCHAR x = a[i], y = b[i];
        if (flags & 1 /* NORM_IGNORECASE */) { x = (WCHAR)tt_downcase16_hot(x); y = (WCHAR)tt_downcase16_hot(y); }
        if (x != y) return x < y ? VARCMP_LT : VARCMP_GT;
    }
    return la == lb ? VARCMP_EQ : la < lb ? VARCMP_LT : VARCMP_GT;
}
static WINAPI TT_NOSP HRESULT tt_VarBstrCat(BSTR a, BSTR b, BSTR *out)
{
    if (!out) return E_INVALIDARG;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return E_POINTER;
    UINT ba = 0, bb = 0;
    if (a && ((uintptr_t)a < 4 || !tt_probe_peek_copy(&ba, (const uint8_t *)a - 4, sizeof ba)))
        return E_POINTER;
    if (b && ((uintptr_t)b < 4 || !tt_probe_peek_copy(&bb, (const uint8_t *)b - 4, sizeof bb)))
        return E_POINTER;
    if (ba > 0xFFFFFFF0u || bb > 0xFFFFFFF0u - ba) return E_OUTOFMEMORY;
    BSTR r = tt_SysAllocStringByteLen(NULL, ba + bb);
    if (!r) return E_OUTOFMEMORY;
    if (ba && !tt_probe_peek_copy(r, a, ba)) { tt_SysFreeString(r); return E_POINTER; }
    if (bb && !tt_probe_peek_copy((uint8_t *)r + ba, b, bb)) { tt_SysFreeString(r); return E_POINTER; }
    if (!tt_probe_poke_copy(out, &r, sizeof r)) { tt_SysFreeString(r); return E_POINTER; }
    return S_OK;
}

/* ------------------------------------------------------------------ OLE dates */
/* DATE = days since 1899-12-30; for negative dates the fraction still counts forward in time
 * from midnight of the (negative) day, so -1.25 is 1899-12-29 06:00. */
static long days_from_civil(long y, unsigned m, unsigned d)
{
    return (long)tt_days_from_civil(y, (int)m, (int)d);
}
static void civil_from_days(long z, long *y, unsigned *m, unsigned *d)
{
    int64_t yr = 0;
    int mo = 0, da = 0;
    tt_civil_from_days(z, &yr, &mo, &da);
    *y = (long)yr; *m = (unsigned)mo; *d = (unsigned)da;
}
static const long OLE_EPOCH = -25569;   /* days_from_civil(1899, 12, 30) relative to 1970-01-01 */
struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };

static WINAPI TT_NOSP INT tt_SystemTimeToVariantTime(const SYSTEMTIME_ *st, DATE *out)
{
    SYSTEMTIME_ s = {};
    if (!st || !out || !tt_peek_copy(&s, st, sizeof s) || !tt_mem_writable(out, sizeof *out)) return FALSE;
    if (s.wYear > 9999 || s.wMonth > 12 || s.wDay > 31 ||
        s.wHour > 23 || s.wMinute > 59 || s.wSecond > 59) return FALSE;
    /* a two-digit year is 1950..2049 (Windows 1903+ cutoff 49, as VarDateFromStr; 26100: year 29 is 2029) */
    long year = s.wYear < 100 ? s.wYear + (s.wYear <= 49 ? 2000 : 1900) : s.wYear;
    unsigned month = s.wMonth;
    if (month == 0) { year--; month = 12; }
    long days = days_from_civil(year, month, 1) + (long)s.wDay - 1 - OLE_EPOCH;
    double frac = (s.wHour * 3600.0 + s.wMinute * 60.0 + s.wSecond) / 86400.0;
    DATE res = days >= 0 ? days + frac : days - frac;
    return tt_poke_copy(out, &res, sizeof res) ? TRUE : FALSE;
}
static WINAPI TT_NOSP INT tt_VariantTimeToSystemTime(DATE v, SYSTEMTIME_ *st)
{
    if (!st || !tt_mem_writable(st, sizeof *st) || !(v >= -657434.0 && v < 2958466.0)) return FALSE;   /* 100-01-01 .. 9999-12-31; rejects NaN/Inf */
    double ip = trunc(v), frac = fabs(v - ip);
    long long ms = (long long)(frac * 86400000.0 + 0.5);
    long secs = (long)(ms / 1000), days = (long)ip;
    if (secs >= 86400) { secs -= 86400; days += v < 0 ? -1 : 1; }
    long y; unsigned m, d;
    civil_from_days(days + OLE_EPOCH, &y, &m, &d);
    if (y < 100 || y > 9999) return FALSE;
    SYSTEMTIME_ out_st = {};
    out_st.wYear = (WORD)y; out_st.wMonth = (WORD)m; out_st.wDay = (WORD)d;
    out_st.wDayOfWeek = (WORD)(((days + OLE_EPOCH) % 7 + 11) % 7);   /* 1970-01-01 was a Thursday */
    out_st.wHour = (WORD)(secs / 3600); out_st.wMinute = (WORD)(secs / 60 % 60); out_st.wSecond = (WORD)(secs % 60);
    out_st.wMilliseconds = 0;
    return tt_poke_copy(st, &out_st, sizeof out_st) ? TRUE : FALSE;
}
static WINAPI TT_NOSP INT tt_DosDateTimeToVariantTime(USHORT dd, USHORT dt, DATE *out)
{
    long year = 1980 + (dd >> 9);
    long month = (dd >> 5) & 15;
    long day = dd & 31;
    long hour = dt >> 11;
    long minute = (dt >> 5) & 63;
    long second = (dt & 31) * 2;
    if (!out || !tt_mem_writable(out, sizeof *out) || year > 2099 || month > 12 || hour > 23 || minute > 59 || second > 59) return FALSE;
    if (month == 0) { year--; month = 12; }
    long days = days_from_civil(year, (unsigned)month, 1) + day - 1 - OLE_EPOCH;
    double frac = (hour * 3600.0 + minute * 60.0 + second) / 86400.0;
    DATE res = days >= 0 ? days + frac : days - frac;
    return tt_poke_copy(out, &res, sizeof res) ? TRUE : FALSE;
}
static WINAPI TT_NOSP INT tt_VariantTimeToDosDateTime(DATE v, USHORT *dd, USHORT *dt)
{
    SYSTEMTIME_ st;
    if (!tt_VariantTimeToSystemTime(v, &st) || st.wYear < 1980 || st.wYear > 2099) return FALSE;
    USHORT dv = (USHORT)(((st.wYear - 1980) << 9) | (st.wMonth << 5) | st.wDay);
    USHORT tv = (USHORT)((st.wHour << 11) | (st.wMinute << 5) | (st.wSecond / 2));
    if (dd && !tt_poke_copy(dd, &dv, sizeof dv)) return FALSE;
    if (dt && !tt_poke_copy(dt, &tv, sizeof tv)) return FALSE;
    return TRUE;
}

/* ------------------------------------------------------------------ VARIANT */

extern "C" WINAPI void tt_VariantInit(VARIANT *v) { if (v) { memset(v, 0, sizeof *v); v->vt = VT_EMPTY; } }
static WINAPI HRESULT tt_SafeArrayDestroy(SAFEARRAY *psa);
static WINAPI HRESULT tt_SafeArrayCopy(SAFEARRAY *psa, SAFEARRAY **out);
static WINAPI SAFEARRAY *tt_SafeArrayCreate(VARTYPE vt, UINT dims, const SAFEARRAYBOUND *bounds);

#define E_UNEXPECTED_ ((HRESULT)0x8000FFFF)
static void *task_alloc(size_t n) { return tt_CoTaskMemAlloc(n); }
static void task_free(void *p) { if (p) tt_CoTaskMemFree(p); }
/* a VT_RECORD's own copy of src's record (Windows: GetSize, CoTaskMemAlloc, RecordCopy; not RecordCreate) */
static HRESULT record_copy(const VARIANT *src, VARIANT *out)
{
    IRecordInfo *ri = (IRecordInfo *)src->rec.pRecInfo;
    void *rec = src->rec.pvRecord;   /* before GetSize, which may change *src */
    out->rec.pvRecord = nullptr; out->rec.pRecInfo = nullptr;
    if (!ri) return rec ? E_INVALIDARG : S_OK;
    if (!tt_probe_com_iface(ri, 9, true)) return E_INVALIDARG;
    ULONG size = 0;
    HRESULT hr;
    { tt::AppCall app; hr = ri->GetSize(&size); }
    if (hr < 0) return hr;
    void *p = task_alloc(size ? size : 1);
    if (!p) return E_OUTOFMEMORY;
    memset(p, 0, size ? size : 1);
    tt::UnwindUndo p_u(p, [](void *x) { task_free(x); });
    { tt::AppCall app; hr = ri->RecordCopy(rec, p); }
    if (hr < 0) { p_u.end(); task_free(p); return hr; }
    { tt::AppCall app; ri->AddRef(); }
    p_u.end();
    out->rec.pvRecord = p; out->rec.pRecInfo = ri;
    return S_OK;
}

/* What VariantClear/VariantCopy accept (Wine's VARIANT_ValidateType, pinned by oleaut32:vartest IsValidVariantClearVT):
 * base types below VT_VOID except 15, VT_RECORD and VT_CLSID; no VT_VECTOR/VT_RESERVED; no by-ref or array of
 * VT_EMPTY/VT_NULL. A few compares, so the clear/copy fast paths stay free of calls. */
static inline __attribute__((always_inline)) bool oa_vt_valid_inline(VARTYPE vt)
{
    VARTYPE b = vt & VT_TYPEMASK;
    if (vt & (VT_VECTOR | VT_RESERVED)) return false;
    if (b == 15 || !(b < VT_VOID || b == VT_RECORD || b == VT_CLSID)) return false;
    return !((vt & (VT_BYREF | VT_ARRAY)) && b <= VT_NULL);
}
bool tt_oa_vt_valid(VARTYPE vt) { return oa_vt_valid_inline(vt); }

static WINAPI __attribute__((noinline, noipa, cold)) void variant_clear_record_ms(IRecordInfo *ri, void *rec)
{
    tt::UnwindUndo ri_u(ri, [](void *p) {
        if (tt_probe_com_iface(p, 3, true)) { tt::AppCall app; ((IRecordInfo *)p)->Release(); }
    });
    tt::UnwindUndo rec_u(rec, [](void *p) { task_free(p); });
    if (tt_probe_com_iface(ri, 5, true)) {
        tt::AppCall app;
        ri->RecordClear(rec);
    }
    rec_u.end();
    task_free(rec);
    ri_u.end();
    if (tt_probe_com_iface(ri, 3, true)) {
        tt::AppCall app;
        ri->Release();
    }
}
static WINAPI __attribute__((noinline, noipa, cold)) HRESULT variant_copy_record_ms(const VARIANT *src, VARIANT *out)
{
    return record_copy(src, out);
}
static WINAPI TT_NOSP __attribute__((noinline, noipa)) HRESULT variant_clear_array_ms(SAFEARRAY *psa)
{
    return tt_SafeArrayDestroy(psa);
}
static WINAPI __attribute__((noinline, noipa)) HRESULT variant_copy_array_ms(SAFEARRAY *src, SAFEARRAY **out)
{
    return tt_SafeArrayCopy(src, out);
}
static WINAPI __attribute__((noinline, noipa)) void variant_bstr_free_ms(BSTR b)
{
    tt_SysFreeString(b);
}
static WINAPI __attribute__((noinline, noipa)) BSTR variant_bstr_dup_ms(BSTR b)
{
    return tt_SysAllocStringByteLen((const char *)b, b ? tt_SysStringByteLen(b) : 0);
}

static WINAPI __attribute__((noinline, noipa)) HRESULT variant_unk_addref_ms(IUnknown *u)
{
    if (!tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;
    { tt::AppCall app; u->AddRef(); }
    return S_OK;
}
static WINAPI __attribute__((noinline, noipa)) void variant_unk_release_ms(IUnknown *u)
{
    if (!tt_probe_com_iface(u, 3, true)) return;
    { tt::AppCall app; u->Release(); }
}

extern "C" WINAPI __attribute__((no_stack_protector)) HRESULT tt_VariantClear(VARIANT *v)
{
    if (!v) return E_INVALIDARG;
    const VARTYPE vt = v->vt;
    if (!oa_vt_valid_inline(vt)) return DISP_E_BADVARTYPE;
    if (!(vt & VT_BYREF)) {
        if (vt & VT_ARRAY) { if (v->parray) { HRESULT hr = variant_clear_array_ms(v->parray); if (hr < 0) return hr; } }
        else switch (vt) {
        case VT_BSTR: { BSTR b = v->bstrVal; v->vt = VT_EMPTY; if (b) variant_bstr_free_ms(b); return S_OK; }
        case VT_UNKNOWN: case VT_DISPATCH: { IUnknown *u = v->punkVal; v->vt = VT_EMPTY; if (u) variant_unk_release_ms(u); return S_OK; }
        case VT_RECORD: {   /* the record's contents, then its memory (CoTaskMem, as VariantCopy and RecordCreate) */
            void *rec = v->rec.pvRecord;
            IRecordInfo *ri = (IRecordInfo *)v->rec.pRecInfo;
            v->vt = VT_EMPTY;
            if (ri) variant_clear_record_ms(ri, rec);
            return S_OK;
        }
        default: break;
        }
    }
    v->vt = VT_EMPTY;
    return S_OK;
}

extern "C" WINAPI __attribute__((no_stack_protector)) HRESULT tt_VariantCopy(VARIANT *dst, const VARIANT *src)
{
    if (!dst || !src) return E_INVALIDARG;
    /* *src is read once: another thread or a method called below may change it */
#ifdef __x86_64__   /* the first 16 bytes in one piece: GCC's two halves cannot be forwarded to the 16-byte load that stores tmp (14 cycles of 30) */
    alignas(16) VARIANT tmp;
    const __m128i head = _mm_loadu_si128((const __m128i *)src);
    _mm_store_si128((__m128i *)&tmp, head);
    memcpy((char *)&tmp + sizeof head, (const char *)src + sizeof head, sizeof tmp - sizeof head);
    const VARTYPE vt = (VARTYPE)_mm_cvtsi128_si32(head);
#else
    VARIANT tmp = *src;
    const VARTYPE vt = tmp.vt;
#endif
    /* Windows checks the source type first, also for src == dst; VT_CLSID can be cleared but not copied */
    if ((vt & VT_TYPEMASK) == VT_CLSID || !oa_vt_valid_inline(vt)) return DISP_E_BADVARTYPE;
    if (dst == src) return S_OK;
    if (!oa_vt_valid_inline(dst->vt)) return DISP_E_BADVARTYPE;   /* a destination that cannot be cleared: before any copy is made */
    if (!(vt & VT_BYREF)) {
        if (vt & VT_ARRAY) { if (tmp.parray) { HRESULT hr = variant_copy_array_ms(tmp.parray, &tmp.parray); if (hr < 0) return hr; } }
        else switch (vt) {
        case VT_BSTR:
            if (!(tmp.bstrVal = variant_bstr_dup_ms(tmp.bstrVal)))
                return E_OUTOFMEMORY;
            break;
        case VT_UNKNOWN: case VT_DISPATCH:
            if (tmp.punkVal) {
                HRESULT hr = variant_unk_addref_ms(tmp.punkVal);
                if (hr < 0) return hr;
            }
            break;
        case VT_RECORD: { HRESULT hr = variant_copy_record_ms(&tmp, &tmp); if (hr < 0) return hr; break; }
        default: break;
        }
    }
    HRESULT hr = tt_VariantClear(dst);   /* e.g. DISP_E_ARRAYISLOCKED: the destination stays */
    if (hr < 0) { if (!(vt & VT_BYREF)) tt_VariantClear(&tmp); return hr; }
    *dst = tmp;
    return S_OK;
}
/* VariantCopyInd: like VariantCopy, but a VT_BYREF source is dereferenced */
static WINAPI HRESULT variant_copy_ind(VARIANT *dst, const VARIANT *src, bool nested = false)
{
    if (!dst || !src) return E_INVALIDARG;
    const VARIANT s = *src;   /* what is checked is what is used */
    if (!(s.vt & VT_BYREF)) return tt_VariantCopy(dst, dst == src ? src : &s);
    VARIANT v; tt_VariantInit(&v);
    VARTYPE vt = s.vt & ~VT_BYREF;
    /* by-ref sources are checked more loosely than VariantCopy's and fail with E_INVALIDARG (vartest IsValidVariantCopyIndVT) */
    VARTYPE b = vt & VT_TYPEMASK;
    if (!(vt & VT_ARRAY) && vt != VT_RECORD && (b <= VT_NULL || b == 15 || b >= VT_VOID || (vt & (VT_VECTOR | VT_RESERVED))))
        return E_INVALIDARG;
    if (!tt_oa_vt_valid(dst->vt)) return DISP_E_BADVARTYPE;
    if (vt == VT_RECORD) { v.vt = VT_RECORD; v.rec = s.rec; return tt_VariantCopy(dst, &v); }
    if (!s.byref) return E_FAIL;   /* Win11 26100 (S121-LU-36): NULL VT_BYREF returns E_FAIL, not E_INVALIDARG */
    if (vt == VT_VARIANT) {   /* one level only: Windows refuses a by-ref variant behind a by-ref variant (vartest.c:1143) */
        VARIANT inner;
        if (nested || !tt_peek_copy(&inner, s.pvarVal, sizeof(inner))) return E_INVALIDARG;
        return variant_copy_ind(dst, &inner, true);
    }
    v.vt = vt;
    if (vt & VT_ARRAY) {   /* any element type: the array describes itself */
        SAFEARRAY *psa = nullptr;
        if (!tt_peek_copy(&psa, s.byref, sizeof(psa))) return E_INVALIDARG;
        SAFEARRAY *copy = nullptr;
        HRESULT hr = tt_SafeArrayCopy(psa, &copy);
        if (hr < 0) return hr;
        hr = tt_VariantClear(dst);
        if (hr < 0) { if (copy) tt_SafeArrayDestroy(copy); return hr; }
        dst->vt = vt; dst->parray = copy;
        return S_OK;
    }
    switch (vt) {
    case VT_I1: case VT_UI1: if (!tt_peek_copy(&v.bVal, s.byref, 1)) return E_INVALIDARG; break;
    case VT_I2: case VT_UI2: case VT_BOOL: if (!tt_peek_copy(&v.iVal, s.byref, 2)) return E_INVALIDARG; break;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: if (!tt_peek_copy(&v.lVal, s.byref, 4)) return E_INVALIDARG; break;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: if (!tt_peek_copy(&v.llVal, s.byref, 8)) return E_INVALIDARG; break;
    case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: if (!tt_peek_copy(&v.byref, s.byref, sizeof(void *))) return E_INVALIDARG; break;
    case VT_DECIMAL: if (!tt_peek_copy(&v.decVal, s.byref, sizeof(DECIMAL_))) return E_INVALIDARG; v.vt = VT_DECIMAL; break;
    default: return E_INVALIDARG;
    }
    return tt_VariantCopy(dst, &v);   /* deep copy of the referenced value */
}
extern "C" WINAPI HRESULT tt_VariantCopyInd(VARIANT *dst, const VARIANT *src) { return variant_copy_ind(dst, src); }

/* numeric view of a variant: i64/u64 stay exact; floating-point & string numbers go through double */
enum class NumKind { I64, U64, F64 };
struct num { NumKind kind; int64_t i; uint64_t u; double d; };
static HRESULT dec_round(const DECIMAL_ &x, bool *neg_out, uint32_t *hi_out, uint64_t *lo_out)
{
    if (x.scale > 28 || (x.sign & 0x7F)) return E_INVALIDARG;
    uint32_t hi = x.Hi32;
    uint64_t lo = x.Lo64;
    unsigned first = 0;
    bool sticky = false;
    for (int s = 0; s < x.scale; s++) {
        sticky |= (first != 0);
        uint32_t limb[3] = { hi, (uint32_t)(lo >> 32), (uint32_t)lo };
        uint64_t rem = 0;
        for (int k = 0; k < 3; k++) {
            uint64_t cur = (rem << 32) | limb[k];
            limb[k] = (uint32_t)(cur / 10);
            rem = cur % 10;
        }
        hi = limb[0];
        lo = ((uint64_t)limb[1] << 32) | limb[2];
        first = (unsigned)rem;
    }
    if (first > 5 || (first == 5 && (sticky || (lo & 1)))) {
        if (++lo == 0) hi++;
    }
    *neg_out = (x.sign & 0x80) != 0;
    *hi_out = hi;
    *lo_out = lo;
    return S_OK;
}
static HRESULT dec_to_int(const DECIMAL_ &x, int64_t lo_lim, int64_t hi_lim, int64_t *out)
{
    bool neg = false; uint32_t hi = 0; uint64_t lo = 0;
    HRESULT hr = dec_round(x, &neg, &hi, &lo);
    if (hr < 0) return hr;
    if (hi) return DISP_E_OVERFLOW;
    if (neg && lo) {
        if (lo_lim >= 0 || lo > 0ULL - (uint64_t)lo_lim) return DISP_E_OVERFLOW;
        *out = (int64_t)(0ULL - lo);
    } else {
        if (hi_lim < 0 || lo > (uint64_t)hi_lim) return DISP_E_OVERFLOW;
        *out = (int64_t)lo;
    }
    return S_OK;
}
static HRESULT dec_to_uint64(const DECIMAL_ &x, uint64_t *out)
{
    bool neg = false; uint32_t hi = 0; uint64_t lo = 0;
    HRESULT hr = dec_round(x, &neg, &hi, &lo);
    if (hr < 0) return hr;
    if (hi || (neg && lo)) return DISP_E_OVERFLOW;
    *out = lo;
    return S_OK;
}
static void locale_num_seps(LCID lcid, WCHAR &dec, WCHAR &th)
{
    dec = '.'; th = ',';
    auto gli = TT_BUILTIN_FN("kernel32", GetLocaleInfoW, int, LCID, DWORD, WCHAR *, int);
    if (!gli) return;
    WCHAR b[16] = {};
    if (gli(lcid, 0x0Eu /* LOCALE_SDECIMAL */, b, 16) > 0 && b[0]) dec = b[0];
    b[0] = 0;
    if (gli(lcid, 0x0Fu /* LOCALE_STHOUSAND */, b, 16) > 0 && b[0]) th = b[0];
}
HRESULT tt_ole_num_from_str(const WCHAR *s, LCID lcid, ULONG flags, VARTYPE vt, VARIANT *out);   /* oleaut32_var.cpp */
static HRESULT to_num(const VARIANT *v, num *n, LCID lcid = 0x409)
{
    n->kind = NumKind::I64; n->i = 0; n->u = 0; n->d = 0;
    switch (v->vt) {
    case VT_EMPTY: return S_OK;
    case VT_I1: n->i = v->cVal; break;
    case VT_UI1: n->i = v->bVal; break;
    case VT_I2: n->i = v->iVal; break;
    case VT_UI2: n->i = v->uiVal; break;
    case VT_BOOL: n->i = v->boolVal; break;   /* the value as it is (1 -> DECIMAL 1, VARIANT_TRUE -> -1); only BSTR normalises it */
    case VT_I4: case VT_INT: n->i = v->lVal; break;   /* VT_ERROR converts to nothing else (Windows 26100, p13.ole.vct.error.*) */
    case VT_UI4: case VT_UINT: n->i = v->ulVal; break;
    case VT_I8: n->i = v->llVal; break;
    case VT_UI8: n->kind = NumKind::U64; n->u = v->ullVal; n->d = (double)v->ullVal; return S_OK;
    case VT_R4: n->kind = NumKind::F64; n->d = v->fltVal; return S_OK;
    case VT_R8: case VT_DATE: n->kind = NumKind::F64; n->d = v->dblVal; return S_OK;
    case VT_CY: n->kind = NumKind::F64; n->d = v->cyVal.int64 / 10000.0; return S_OK;
    case VT_BSTR: {   /* as VarR8FromStr: "True" is no number */
        VARIANT r;
        HRESULT hr = tt_ole_num_from_str(v->bstrVal, lcid, 0, VT_R8, &r);
        if (hr < 0) return hr;
        n->kind = NumKind::F64; n->d = r.dblVal;
        return S_OK;
    }
    case VT_DECIMAL: {
        double m = (double)v->decVal.Lo64 + ldexp((double)v->decVal.Hi32, 64);
        n->kind = NumKind::F64; n->d = (v->decVal.sign & 0x80 ? -m : m) / pow(10.0, v->decVal.scale);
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
    if (n.kind == NumKind::I64) { if (n.i < lo || n.i > hi) return DISP_E_OVERFLOW; *out = n.i; return S_OK; }
    if (n.kind == NumKind::U64) { if (hi < 0 || n.u > (uint64_t)hi) return DISP_E_OVERFLOW; *out = (int64_t)n.u; return S_OK; }
    if (!isfinite(n.d)) return DISP_E_OVERFLOW;
    double r = nearbyint(n.d);
    if (r < (double)lo || (hi == INT64_MAX ? r >= 9223372036854775808.0 : r > (double)hi)) return DISP_E_OVERFLOW;
    *out = (int64_t)r;
    return S_OK;
}
static __attribute__((format(printf, 3, 4))) int oa_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t loc = tt_c_numeric_locale();
    locale_t prev = loc ? uselocale(loc) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (prev) uselocale(prev);
    return n;
}
static BSTR num_to_bstr(const num &n, VARTYPE src_vt, LCID lcid = 0x409)
{
    char buf[64];
    if (n.kind == NumKind::I64) snprintf(buf, sizeof buf, "%lld", (long long)n.i);
    else if (n.kind == NumKind::U64) snprintf(buf, sizeof buf, "%llu", (unsigned long long)n.u);
    else {
        /* VarBstrFromR8/R4: 15 (7) significant digits; an exponent that fits in them is written out
         * (1e-7 is "0.0000001", 1e15 stays "1E+15"); no negative zero */
        int nd = src_vt == VT_R4 ? 7 : 15;
        oa_c_snprintf(buf, sizeof buf, "%.*G", nd, n.d);
        if (const char *e = strchr(buf, 'E')) {
            const char *dot = strchr(buf, '.');
            if (labs(strtol(e + 1, nullptr, 10)) + (dot ? e - dot - 2 : 0) < nd) {
                int len = oa_c_snprintf(buf, sizeof buf, "%.*f", nd, n.d);
                while (len > 0 && len < (int)sizeof buf && buf[len - 1] == '0') buf[--len] = 0;
            }
        }
        if (buf[0] == '-' && strspn(buf + 1, "0.") == strlen(buf + 1)) strcpy(buf, "0");
    }
    if (n.kind == NumKind::F64) {
        WCHAR dec = '.', th = ',';
        locale_num_seps(lcid, dec, th);
        if (dec != '.') {
            WCHAR wbuf[64];
            size_t len = strlen(buf);
            if (len >= 64) len = 63;
            for (size_t i = 0; i < len; i++) wbuf[i] = (buf[i] == '.') ? dec : (WCHAR)(unsigned char)buf[i];
            wbuf[len] = 0;
            return tt_alloc_bstr(wbuf, len);
        }
    }
    return bstr_from_utf8(buf);
}
static const GUID IID_IUnknown_ = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
static const GUID IID_IDispatch_ = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
#define VARIANT_ALPHABOOL 0x2
#define VARIANT_LOCALBOOL 0x10
static void local_bool_words(LCID lcid, const char *&t_word, const char *&f_word)
{
    switch (lcid & 0x3FF) {
    case 0x0C /* LANG_FRENCH */:  t_word = "Vrai"; f_word = "Faux"; return;
    case 0x07 /* LANG_GERMAN */:  t_word = "Wahr"; f_word = "Falsch"; return;
    case 0x0A /* LANG_SPANISH */: t_word = "Verdadero"; f_word = "Falso"; return;
    case 0x10 /* LANG_ITALIAN */: t_word = "Vero"; f_word = "Falso"; return;
    case 0x13 /* LANG_DUTCH */:   t_word = "Waar"; f_word = "Onwaar"; return;
    case 0x16 /* LANG_PORTUGUESE */: t_word = "Verdadeiro"; f_word = "Falso"; return;
    case 0x15 /* LANG_POLISH */:  t_word = "Prawda"; f_word = "Fa\xC5\x82sz"; return;
    default: t_word = "True"; f_word = "False"; return;
    }
}
/* VarBoolFromStr's words: 1 "True"/"#TRUE#", -1 "False"/"#FALSE#" (#...# is case-sensitive!), 0 none */
static int bool_literal(const WCHAR *s, LCID lcid = 0x409, ULONG flags = 0)
{
    if (!s) return 0;
    while (*s == ' ' || *s == '\t') s++;
    size_t n = 0;
    while (s[n]) n++;
    while (n && (s[n - 1] == ' ' || s[n - 1] == '\t')) n--;
    auto is_exact = [&](const char *w) {
        size_t k = 0;
        for (; w[k] && k < n; k++) if (s[k] != (WCHAR)(unsigned char)w[k]) return false;
        return !w[k] && k == n;
    };
    auto is_ci = [&](const char *w) {
        size_t k = 0;
        for (; w[k] && k < n; k++) if (tt_downcase16_hot(s[k]) != tt_downcase16_hot((WCHAR)(unsigned char)w[k])) return false;
        return !w[k] && k == n;
    };
    if (is_exact("#TRUE#")) return 1;
    if (is_exact("#FALSE#")) return -1;
    if (is_ci("true")) return 1;
    if (is_ci("false")) return -1;
    if (flags & VARIANT_LOCALBOOL) {
        const char *tw, *fw;
        local_bool_words(lcid, tw, fw);
        if (is_ci(tw)) return 1;
        if (is_ci(fw)) return -1;
    }
    return 0;
}

extern "C" WINAPI HRESULT tt_VariantChangeTypeEx(VARIANT *dst, const VARIANT *src, LCID lcid, USHORT flags, VARTYPE vt);
extern "C" WINAPI HRESULT tt_VariantChangeType(VARIANT *dst, const VARIANT *src, USHORT flags, VARTYPE vt)
{
    return tt_VariantChangeTypeEx(dst, src, 0x409, flags, vt);
}
/* exact DECIMAL/CY/DATE text paths (src/oleaut32_num.cpp) */
HRESULT tt_ole_dec_from_str(const WCHAR *s, LCID l, DECIMAL_ *o);
HRESULT tt_ole_cy_from_str(const WCHAR *s, LCID l, CY_ *o);
WINAPI HRESULT tt_ole_cy_from_r8(double v, CY_ *o);
HRESULT tt_ole_date_from_str(const WCHAR *s, LCID l, DATE *o);
HRESULT tt_ole_bstr_from_date(DATE v, LCID l, ULONG flags, BSTR *o);
HRESULT tt_ole_bstr_from_dec(const DECIMAL_ *x, LCID l, BSTR *o);
HRESULT tt_ole_bstr_from_cy(CY_ c, LCID l, BSTR *o);
WINAPI HRESULT tt_ole_dec_from_r8(double v, DECIMAL_ *o);
HRESULT tt_ole_dec_from_i8(LONGLONG v, DECIMAL_ *o);
HRESULT tt_ole_dec_from_cy(CY_ c, DECIMAL_ *o);
static bool variant_owns_res(VARTYPE vt)
{
    if (vt & VT_BYREF) return false;
    return (vt & VT_ARRAY) || vt == VT_BSTR || vt == VT_UNKNOWN || vt == VT_DISPATCH || vt == VT_RECORD;
}
static bool variant_may_call_guest(VARTYPE vt)
{
    if (vt & VT_BYREF) return false;
    return (vt & VT_ARRAY) || vt == VT_UNKNOWN || vt == VT_DISPATCH || vt == VT_RECORD;
}
static void variant_heap_clear_delete(void *p)
{
    VARIANT *v = static_cast<VARIANT *>(p);
    VARIANT tmp = *v;
    delete v;
    tt_VariantClear(&tmp);
}
static __attribute__((noinline)) HRESULT variant_replace_dst(VARIANT *dst, VARIANT *val)
{
    if (!variant_owns_res(val->vt) || !variant_may_call_guest(dst->vt)) {
        HRESULT hr = tt_VariantClear(dst);
        if (hr < 0) tt_VariantClear(val);
        else { *dst = *val; val->vt = VT_EMPTY; }
        return hr;
    }
    VARIANT *hv = new (std::nothrow) VARIANT;
    if (!hv) { tt_VariantClear(val); return E_OUTOFMEMORY; }
    *hv = *val;
    val->vt = VT_EMPTY;
    tt::UnwindUndo hv_undo(hv, variant_heap_clear_delete);
    HRESULT hr = tt_VariantClear(dst);
    hv_undo.end();
    if (hr < 0) { variant_heap_clear_delete(hv); return hr; }
    *dst = *hv;
    delete hv;
    return S_OK;
}
extern "C" WINAPI HRESULT tt_VariantChangeTypeEx(VARIANT *dst, const VARIANT *src, LCID lcid, USHORT flags, VARTYPE vt)
{
    if (!dst || !src) return E_INVALIDARG;
    /* Windows validates both types before it copies anything (review 586 M4) */
    if (vt == VT_CLSID || !tt_oa_vt_valid(src->vt) || !tt_oa_vt_valid(vt)) return DISP_E_BADVARTYPE;
    if ((src->vt & VT_BYREF) && !src->byref) return DISP_E_TYPEMISMATCH;
    VARIANT s; tt_VariantInit(&s);
    HRESULT hr = tt_VariantCopyInd(&s, src);                     /* also makes dst == src safe */
    if (hr < 0) return hr;
    VARIANT r; tt_VariantInit(&r); r.vt = vt;
    if (s.vt == vt) return variant_replace_dst(dst, &s);
    if (s.vt == VT_DISPATCH && vt != VT_UNKNOWN) {   /* an object converts through its value property (DISPID_VALUE) */
        VARIANT v; tt_VariantInit(&v);
        DISPPARAMS dp = {};
        GUID iid_null = {};
        IDispatch *disp = s.pdispVal;
        s.pdispVal = nullptr; s.vt = VT_EMPTY;
        bool have_disp = false;
        if (disp && tt_probe_com_iface(disp, 7, true)) {
            have_disp = true;
            tt::UnwindUndo disp_undo(static_cast<void *>(disp), [](void *p) { variant_unk_release_ms(static_cast<IUnknown *>(p)); });
            { tt::AppCall app; hr = disp->Invoke(0 /* DISPID_VALUE */, iid_null, lcid, 2 /* DISPATCH_PROPERTYGET */, &dp, &v, nullptr, nullptr); }
            disp_undo.end();
        } else {
            if (disp) variant_unk_release_ms(disp);
            hr = E_FAIL;
        }
        if (hr < 0) {
            if (have_disp) variant_unk_release_ms(disp);
            return DISP_E_TYPEMISMATCH;
        }
        if (variant_owns_res(v.vt)) {
            VARIANT *hv = new (std::nothrow) VARIANT;
            if (!hv) {
                if (have_disp) {
                    tt::UnwindUndo disp_undo2(static_cast<void *>(disp), [](void *p) { variant_unk_release_ms(static_cast<IUnknown *>(p)); });
                    tt_VariantClear(&v);
                    disp_undo2.end();
                    variant_unk_release_ms(disp);
                } else {
                    tt_VariantClear(&v);
                }
                return E_OUTOFMEMORY;
            }
            *hv = v;
            tt::UnwindUndo hv_undo(hv, variant_heap_clear_delete);
            if (have_disp) variant_unk_release_ms(disp);
            /* one level only: an object whose value is an object again converts to nothing */
            hr = hv->vt == VT_DISPATCH || hv->vt == VT_UNKNOWN ? DISP_E_TYPEMISMATCH : tt_VariantChangeTypeEx(dst, hv, lcid, flags, vt);
            hv_undo.end();
            variant_heap_clear_delete(hv);
            return hr;
        }
        if (have_disp) variant_unk_release_ms(disp);
        hr = tt_VariantChangeTypeEx(dst, &v, lcid, flags, vt);
        tt_VariantClear(&v);
        return hr;
    }
    if (vt == (VT_ARRAY | VT_UI1) && s.vt == VT_BSTR) {
        UINT len = s.bstrVal ? tt_SysStringByteLen(s.bstrVal) : 0;
        SAFEARRAYBOUND b = { len, 0 };
        SAFEARRAY *sa = tt_SafeArrayCreate(VT_UI1, 1, &b);
        if (!sa) { tt_VariantClear(&s); return E_OUTOFMEMORY; }
        if (len && s.bstrVal) memcpy(sa->pvData, s.bstrVal, len);
        r.parray = sa;
        tt_VariantClear(&s);
        return variant_replace_dst(dst, &r);
    }
    if (vt & (VT_BYREF | VT_ARRAY | VT_VECTOR)) { tt_VariantClear(&s); return DISP_E_TYPEMISMATCH; }
    if (s.vt == VT_NULL) { tt_VariantClear(&s); return vt == VT_NULL ? S_OK : DISP_E_TYPEMISMATCH; }
    if ((s.vt & VT_ARRAY) && vt != VT_BSTR) { tt_VariantClear(&s); return DISP_E_TYPEMISMATCH; }
    num n; int64_t i = 0;
    /* a string to a number: VarParseNumFromStr + VarNumFromParseNum for that very type, as Var<type>FromStr
     * ("&HFFFF" is I2 -1, "(5)" is -5, "$5" a number, "0x10" and "true" are none) */
    bool num_target = (vt >= VT_I2 && vt <= VT_R8) || (vt >= VT_I1 && vt <= VT_UINT);
    if (s.vt == VT_BSTR && num_target) {
        /* only the low VARIANT_* bits reach the parser: Windows maps them to VAR_* flags, so an unknown wFlags bit
         * never fails its locale lookup */
        hr = tt_ole_num_from_str(s.bstrVal, lcid, flags & 0x3FFu, vt == VT_INT ? (VARTYPE)VT_I4 : vt == VT_UINT ? (VARTYPE)VT_UI4 : vt, &r);
        r.vt = vt;
        vt = VT_EMPTY;   /* done: skip the switch */
    }
    /* Bool to an integer truncates its 16 bits sign-extended, without a range check (VarUI4FromBool(TRUE) == 0xFFFFFFFF) */
    bool int_target = (vt >= VT_I1 && vt <= VT_UINT) || vt == VT_I2 || vt == VT_I4;
    if (s.vt == VT_BOOL && int_target) { r.llVal = s.boolVal; vt = VT_EMPTY; }
    /* same-size signed and unsigned integers convert bit for bit (-1 as VT_I1 is 255 as VT_UI1) */
    auto pair = [&](VARTYPE a, VARTYPE b) { return (s.vt == a && vt == b) || (s.vt == b && vt == a); };
    auto is32 = [](VARTYPE t) { return t == VT_I4 || t == VT_UI4 || t == VT_INT || t == VT_UINT; };
    if (pair(VT_I1, VT_UI1) || pair(VT_I2, VT_UI2) || (is32(s.vt) && is32(vt)) || pair(VT_I8, VT_UI8)) {
        r.llVal = 0;
        memcpy(&r.llVal, &s.llVal, vt == VT_I1 || vt == VT_UI1 ? 1 : vt == VT_I2 || vt == VT_UI2 ? 2 : vt == VT_I8 || vt == VT_UI8 ? 8 : 4);
        vt = VT_EMPTY;
    }
    auto to_int_range = [&](int64_t lo, int64_t hi, int64_t *out) -> HRESULT {
        if (s.vt == VT_DECIMAL) return dec_to_int(s.decVal, lo, hi, out);
        HRESULT thr = to_num(&s, &n, lcid);
        return thr < 0 ? thr : num_to_int(n, lo, hi, out);
    };
    switch (vt) {
    case VT_EMPTY:
        if (r.vt == VT_EMPTY && s.vt == VT_ERROR) hr = DISP_E_TYPEMISMATCH;
        break;
    case VT_NULL: {   /* numbers, strings, VT_EMPTY, and VT_UNKNOWN can become Null on Win11 */
        static const VARTYPE ok_null[] = { VT_EMPTY, VT_UNKNOWN, VT_BSTR, VT_I2, VT_I4, VT_R4, VT_R8, VT_CY, VT_DATE, VT_BOOL, VT_DECIMAL, VT_I1, VT_UI1, VT_UI2, VT_UI4, VT_I8, VT_UI8, VT_INT, VT_UINT };
        hr = DISP_E_TYPEMISMATCH;
        for (VARTYPE t : ok_null) if (s.vt == t) hr = S_OK;
        break;
    }
    case VT_I1: if ((hr = to_int_range(-128, 127, &i)) >= 0) r.cVal = (char)i; break;
    case VT_UI1: if ((hr = to_int_range(0, 255, &i)) >= 0) r.bVal = (BYTE)i; break;
    case VT_I2: if ((hr = to_int_range(-32768, 32767, &i)) >= 0) r.iVal = (SHORT)i; break;
    case VT_UI2: if ((hr = to_int_range(0, 65535, &i)) >= 0) r.uiVal = (USHORT)i; break;
    case VT_I4: case VT_INT: if ((hr = to_int_range(INT32_MIN, INT32_MAX, &i)) >= 0) r.lVal = (LONG)i; break;
    case VT_UI4: case VT_UINT: if ((hr = to_int_range(0, UINT32_MAX, &i)) >= 0) r.ulVal = (ULONG)i; break;
    case VT_I8: if ((hr = to_int_range(INT64_MIN, INT64_MAX, &i)) >= 0) r.llVal = i; break;
    case VT_UI8:
        if (s.vt == VT_DECIMAL) {
            hr = dec_to_uint64(s.decVal, &r.ullVal);
        } else if ((hr = to_num(&s, &n, lcid)) >= 0) {
            if (n.kind == NumKind::I64) { if (n.i < 0) hr = DISP_E_OVERFLOW; else r.ullVal = (ULONGLONG)n.i; }
            else if (n.kind == NumKind::U64) r.ullVal = n.u;
            else {
                double rv = isfinite(n.d) ? nearbyint(n.d) : -1.0;
                if (!(rv >= 0.0 && rv < 18446744073709551616.0)) hr = DISP_E_OVERFLOW;
                else r.ullVal = (ULONGLONG)rv;
            }
        }
        break;
    case VT_R4: if ((hr = to_num(&s, &n, lcid)) >= 0) { if (fabs(n.d) > 3.402823466e38) hr = DISP_E_OVERFLOW; else r.fltVal = (float)n.d; } break;
    case VT_DATE: if (s.vt == VT_BSTR) { hr = tt_ole_date_from_str(s.bstrVal, lcid, &r.date); if (hr == E_INVALIDARG) hr = DISP_E_TYPEMISMATCH; break; }
        if ((hr = to_num(&s, &n, lcid)) >= 0) r.dblVal = n.d; break;
    case VT_R8: if ((hr = to_num(&s, &n, lcid)) >= 0) r.dblVal = n.d; break;
    case VT_DECIMAL:
        if (s.vt == VT_BSTR) { hr = tt_ole_dec_from_str(s.bstrVal, lcid, &r.decVal); if (hr == E_INVALIDARG) hr = DISP_E_TYPEMISMATCH; }
        else if (s.vt == VT_CY) hr = tt_ole_dec_from_cy(s.cyVal, &r.decVal);
        else if (s.vt == VT_UI8) { r.decVal = {}; r.decVal.Lo64 = s.ullVal; }
        else if ((hr = to_num(&s, &n, lcid)) >= 0) hr = n.kind == NumKind::I64 ? tt_ole_dec_from_i8(n.i, &r.decVal) : tt_ole_dec_from_r8(n.d, &r.decVal);
        r.vt = VT_DECIMAL;
        break;
    case VT_CY:
        if (s.vt == VT_BSTR) { hr = tt_ole_cy_from_str(s.bstrVal, lcid, &r.cyVal); if (hr == E_INVALIDARG) hr = DISP_E_TYPEMISMATCH; break; }
        if (s.vt == VT_DECIMAL) { BSTR t = nullptr; if ((hr = tt_ole_bstr_from_dec(&s.decVal, 0x409, &t)) >= 0) { hr = tt_ole_cy_from_str(t, 0x409, &r.cyVal); tt_SysFreeString(t); } break; }
        if ((hr = to_num(&s, &n, lcid)) >= 0) {
            if (n.kind == NumKind::F64) hr = tt_ole_cy_from_r8(n.d, &r.cyVal);
            else if (n.kind == NumKind::U64) { if (n.u > 922337203685477ULL) hr = DISP_E_OVERFLOW; else r.cyVal.int64 = (int64_t)(n.u * 10000ULL); }
            /* VarCyFromI8 caps at +/-922337203685476; VarCyFromUI8 at +922337203685477 */
            else if (s.vt == VT_I8 && (n.i > 922337203685476LL || n.i < -922337203685476LL)) hr = DISP_E_OVERFLOW;
            else if (__builtin_mul_overflow(n.i, (int64_t)10000, &r.cyVal.int64)) hr = DISP_E_OVERFLOW;
        }
        break;
    case VT_BOOL:
        if (s.vt == VT_BSTR) { if (int b = bool_literal(s.bstrVal, lcid, flags)) { r.boolVal = b > 0 ? VARIANT_TRUE : VARIANT_FALSE; break; } }
        if (s.vt == VT_DECIMAL) {
            if (s.decVal.scale > 28 || (s.decVal.sign & 0x7F)) hr = E_INVALIDARG;
            else r.boolVal = (s.decVal.Hi32 || s.decVal.Lo64) ? VARIANT_TRUE : VARIANT_FALSE;
            break;
        }
        if ((hr = to_num(&s, &n, lcid)) >= 0)
            r.boolVal = (n.kind == NumKind::I64 ? n.i != 0 : n.kind == NumKind::U64 ? n.u != 0 : n.d != 0) ? VARIANT_TRUE : VARIANT_FALSE;
        break;
    case VT_ERROR: hr = DISP_E_TYPEMISMATCH; break;
    case VT_BSTR:
        if (s.vt == (VT_ARRAY | VT_UI1)) {
            if (!s.parray || s.parray->cDims != 1 || s.parray->cbElements != 1) hr = DISP_E_TYPEMISMATCH;
            else {
                ULONG len = s.parray->rgsabound[0].cElements;
                if (len && !s.parray->pvData) hr = DISP_E_TYPEMISMATCH;
                else r.bstrVal = tt_SysAllocStringByteLen(len ? (const char *)s.parray->pvData : "", len);
            }
        }
        else if (s.vt & VT_ARRAY) hr = DISP_E_TYPEMISMATCH;
        else if (s.vt == VT_EMPTY) r.bstrVal = tt_SysAllocStringLen(NULL, 0);   /* (terminated; NULL: E_OUTOFMEMORY below) */
        else if (s.vt == VT_BOOL && (flags & (VARIANT_ALPHABOOL | VARIANT_LOCALBOOL))) {
            const char *tw = "True", *fw = "False";
            if (flags & VARIANT_LOCALBOOL) local_bool_words(lcid, tw, fw);
            r.bstrVal = bstr_from_utf8(s.boolVal ? tw : fw);
        }
        else if (s.vt == VT_DATE) { if (tt_ole_bstr_from_date(s.date, lcid, flags, &r.bstrVal) < 0) { hr = DISP_E_OVERFLOW; break; } }
        else if (s.vt == VT_CY) hr = tt_ole_bstr_from_cy(s.cyVal, lcid, &r.bstrVal);
        else if (s.vt == VT_DECIMAL) hr = tt_ole_bstr_from_dec(&s.decVal, lcid, &r.bstrVal);
        else if ((hr = to_num(&s, &n, lcid)) >= 0) r.bstrVal = num_to_bstr(n, s.vt, lcid);
        if (hr >= 0 && !r.bstrVal) hr = E_OUTOFMEMORY;
        break;
    case VT_UNKNOWN: case VT_DISPATCH:
        if (s.vt == VT_UNKNOWN || s.vt == VT_DISPATCH) {
            if (!s.punkVal) r.punkVal = NULL;
            else if (!tt_probe_com_iface(s.punkVal, 3, true)) hr = DISP_E_TYPEMISMATCH;
            else {
                IUnknown *punk = s.punkVal;
                s.punkVal = nullptr; s.vt = VT_EMPTY;
                {
                    tt::UnwindUndo punk_undo(static_cast<void *>(punk), [](void *p) { variant_unk_release_ms(static_cast<IUnknown *>(p)); });
                    GUID giid = (vt == VT_DISPATCH) ? IID_IDispatch_ : IID_IUnknown_;
                    { tt::AppCall app; hr = punk->QueryInterface(giid, (void **)&r.punkVal); }
                    punk_undo.end();
                }
                if (hr >= 0 && r.punkVal) {
                    tt::UnwindUndo out_undo(static_cast<void *>(r.punkVal), [](void *p) { variant_unk_release_ms(static_cast<IUnknown *>(p)); });
                    variant_unk_release_ms(punk);
                    out_undo.end();
                } else {
                    variant_unk_release_ms(punk);
                }
            }
            if (hr < 0) hr = DISP_E_TYPEMISMATCH;
        } else hr = DISP_E_TYPEMISMATCH;
        break;
    default: hr = tt_oa_vt_valid(vt) ? DISP_E_TYPEMISMATCH : DISP_E_BADVARTYPE;
    }
    tt_VariantClear(&s);
    if (hr < 0) return hr;
    return variant_replace_dst(dst, &r);
}

/* Var*From* helpers games and launchers use, as thin wrappers over VariantChangeType */
template <VARTYPE VT, class T> static HRESULT var_from(const VARIANT &in, T *out, size_t off, LCID lcid = 0x409, USHORT flags = 0)
{
    VARIANT r; tt_VariantInit(&r);
    HRESULT hr = tt_VariantChangeTypeEx(&r, &in, lcid, flags, VT);
    if (hr >= 0) memcpy(out, (uint8_t *)&r + off, sizeof(T));
    return hr;
}
#define VOFF 8
static VARIANT vbstr(const WCHAR *s) { VARIANT v; tt_VariantInit(&v); v.vt = VT_BSTR; v.bstrVal = (BSTR)s; return v; }
/* the BSTR in vbstr() is borrowed: VariantChangeType copies its source first, so it is never freed */
static WINAPI TT_NOSP HRESULT tt_VarI4FromStr(const WCHAR *s, LCID l, ULONG f, LONG *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b);
    HRESULT hr = var_from<VT_I4>(v, o, VOFF, l);
    tt_SysFreeString(b);
    if (hr == DISP_E_TYPEMISMATCH) tt_set_last_error((f & ~0xD00003FFu) ? ERROR_INVALID_PARAMETER : 0);
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarI8FromStr(const WCHAR *s, LCID l, ULONG f, LONGLONG *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b);
    HRESULT hr = var_from<VT_I8>(v, o, VOFF, l);
    tt_SysFreeString(b);
    if (hr == DISP_E_TYPEMISMATCH) tt_set_last_error((f & ~0xD00003FFu) ? ERROR_INVALID_PARAMETER : 0);
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarUI4FromStr(const WCHAR *s, LCID l, ULONG f, ULONG *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b);
    HRESULT hr = var_from<VT_UI4>(v, o, VOFF, l);
    tt_SysFreeString(b);
    if (hr == DISP_E_TYPEMISMATCH) tt_set_last_error((f & ~0xD00003FFu) ? ERROR_INVALID_PARAMETER : 0);
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarR8FromStr(const WCHAR *s, LCID l, ULONG f, double *o)
{
    if (!s) return DISP_E_TYPEMISMATCH;
    BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b);
    HRESULT hr = var_from<VT_R8>(v, o, VOFF, l);
    tt_SysFreeString(b);
    if (hr == DISP_E_TYPEMISMATCH) tt_set_last_error((f & ~0xD00003FFu) ? ERROR_INVALID_PARAMETER : 0);
    return hr;
}
static WINAPI TT_NOSP HRESULT tt_VarBoolFromStr(const WCHAR *s, LCID l, ULONG f, VARIANT_BOOL *o)
{
    if (!o) return E_INVALIDARG;
    if (!s) return DISP_E_TYPEMISMATCH;
    BSTR b = tt_SysAllocString(s); VARIANT v = vbstr(b);
    HRESULT hr = var_from<VT_BOOL>(v, o, VOFF, l, (USHORT)f);
    tt_SysFreeString(b);
    if (hr == DISP_E_TYPEMISMATCH) tt_set_last_error((f & ~0xD00003FFu) ? ERROR_INVALID_PARAMETER : 0);
    return hr;
}
static WINAPI TT_NOSP HRESULT bstr_from(VARIANT v, BSTR *o, LCID lcid = 0x409) { if (!o) return E_INVALIDARG; VARIANT r; tt_VariantInit(&r); HRESULT hr = tt_VariantChangeTypeEx(&r, &v, lcid, 0, VT_BSTR); if (hr >= 0) *o = r.bstrVal; return hr; }
static WINAPI TT_NOSP HRESULT tt_VarBstrFromI4(LONG x, LCID l, ULONG f, BSTR *o) { if (f & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; } VARIANT v; tt_VariantInit(&v); v.vt = VT_I4; v.lVal = x; return bstr_from(v, o, l); }
static WINAPI TT_NOSP HRESULT tt_VarBstrFromI8(LONGLONG x, LCID l, ULONG f, BSTR *o) { if (f & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; } VARIANT v; tt_VariantInit(&v); v.vt = VT_I8; v.llVal = x; return bstr_from(v, o, l); }
static WINAPI TT_NOSP HRESULT tt_VarBstrFromUI4(ULONG x, LCID l, ULONG f, BSTR *o) { if (f & ~0xD00003FFu) { tt_set_last_error(ERROR_INVALID_PARAMETER); return E_INVALIDARG; } VARIANT v; tt_VariantInit(&v); v.vt = VT_UI4; v.ulVal = x; return bstr_from(v, o, l); }
static WINAPI TT_NOSP HRESULT tt_VarBstrFromR8(double x, LCID l, ULONG f, BSTR *o) { (void)f; VARIANT v; tt_VariantInit(&v); v.vt = VT_R8; v.dblVal = x; return bstr_from(v, o, l); }
static WINAPI TT_NOSP HRESULT tt_VarBstrFromBool(VARIANT_BOOL x, LCID l, ULONG f, BSTR *o) { if (!o) return E_INVALIDARG; VARIANT v; tt_VariantInit(&v); v.vt = VT_BOOL; v.boolVal = x; VARIANT r; tt_VariantInit(&r); HRESULT hr = tt_VariantChangeTypeEx(&r, &v, l, (USHORT)(f | VARIANT_ALPHABOOL), VT_BSTR); if (hr >= 0) *o = r.bstrVal; return hr; }
static WINAPI HRESULT tt_VarR8FromI4(LONG x, double *o) { if (!o) return E_INVALIDARG; *o = x; return S_OK; }
static WINAPI HRESULT tt_VarI4FromR8(double x, LONG *o) { num n = { NumKind::F64, 0, 0, x }; int64_t i; HRESULT hr = num_to_int(n, INT32_MIN, INT32_MAX, &i); if (hr >= 0) *o = (LONG)i; return hr; }

/* ------------------------------------------------------------------ SAFEARRAY */

static ULONG vt_elemsize(VARTYPE vt)
{
    switch (vt) {
    case VT_I1: case VT_UI1: return 1;
    case VT_I2: case VT_UI2: case VT_BOOL: return 2;
    case VT_I4: case VT_UI4: case VT_INT: case VT_UINT: case VT_R4: case VT_ERROR: return 4;
    case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: return 8;
    case VT_INT_PTR: case VT_UINT_PTR: case VT_BSTR: case VT_UNKNOWN: case VT_DISPATCH: return sizeof(void *);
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
/* the data size of psa with `first` cells in its rightmost dimension (the bound stored first), in 64 bits;
 * false when the product overflows or reaches 4 GiB (review 79 F3: in a 32-bit process the size_t product
 * wrapped, so a Redim to 0x20000001 8-byte cells allocated 8 bytes; Windows fails with E_OUTOFMEMORY and keeps
 * its array data under 4 GiB on both architectures) */
static bool sa_bytes(const SAFEARRAY *psa, ULONG first, size_t *out)
{
    const USHORT dims = psa->cDims;
    ULONG64 n = dims ? first : 0;
    for (USHORT i = 1; i < dims; i++) if (__builtin_mul_overflow(n, (ULONG64)psa->rgsabound[i].cElements, &n)) return false;
    if (__builtin_mul_overflow(n, (ULONG64)psa->cbElements, &n) || n > 0xFFFFFFFFull || n > (ULONG64)SIZE_MAX) return false;
    *out = (size_t)n;
    return true;
}
/* 16 bytes in front of the descriptor hold the IID (FADF_HAVEIID at -16), the IRecordInfo (FADF_RECORD at -sizeof(void*)) or the VARTYPE at -4 */
static WINAPI bool sa_probe_desc(SAFEARRAY *psa, bool writable = false, USHORT *dims_out = nullptr);
static IRecordInfo *sa_rec(SAFEARRAY *psa)
{
    void *p = nullptr;
    return (uintptr_t)psa >= sizeof(IRecordInfo *) && tt_peek_ptr((IRecordInfo **)psa - 1, &p) ? (IRecordInfo *)p : nullptr;
}
static constexpr USHORT FADF_CREATEVECTOR_ = 0x2000;
static constexpr USHORT FADF_CALLS_ = FADF_RECORD | FADF_VARIANT | FADF_UNKNOWN | FADF_DISPATCH;   /* copying or clearing a cell can call the program */
static bool vt_calls(VARTYPE vt) { return vt == VT_UNKNOWN || vt == VT_DISPATCH || vt == VT_RECORD || (vt & (VT_ARRAY | VT_BYREF)) == VT_ARRAY; }   /* the same for one VARIANT */
/* The cells of an array, read from its descriptor once: the program's AddRef, Release, RecordCopy or RecordClear, or another
 * thread, may change the descriptor while we walk them. */
struct SaCells {
    void *pv;
    IRecordInfo *ri;   /* FADF_RECORD only */
    ULONG64 n;         /* UINT64_MAX: more than 64 bits hold */
    DWORD cb;
    USHORT feat;
    bool bytes(size_t *out) const { return n <= (ULONG64)SIZE_MAX && tt::checked_mul((size_t)n, (size_t)cb, out); }
};
static SaCells sa_cells(SAFEARRAY *psa, USHORT dims)
{
    SaCells c = { psa->pvData, nullptr, dims ? 1u : 0u, psa->cbElements, psa->fFeatures };
    if (c.feat & FADF_RECORD) c.ri = sa_rec(psa);
    for (USHORT i = 0; i < dims; i++) if (__builtin_mul_overflow(c.n, (ULONG64)psa->rgsabound[i].cElements, &c.n)) { c.n = UINT64_MAX; break; }
    return c;
}
static WINAPI HRESULT tt_SafeArrayLock(SAFEARRAY *psa);
static WINAPI HRESULT tt_SafeArrayUnlock(SAFEARRAY *psa);
/* SafeArrayCopy, CopyData, PutElement and GetElement lock the array while they call the program for its cells, so that it
 * cannot free them there; the other calls do not (Win11 26100, sweep166). An exception or a longjmp out of the program's
 * method leaves the lock, as on Windows. full: 65535 locks, the call fails with E_UNEXPECTED. A descriptor that cannot be
 * locked (read-only) goes without. */
struct SaHold {
    SAFEARRAY *psa;
    bool full = false;
    SaHold(SAFEARRAY *p, bool calls) : psa(calls ? p : nullptr)
    {
        if (!psa) return;
        const HRESULT hr = tt_SafeArrayLock(psa);
        if (hr < 0) { psa = nullptr; full = hr == E_UNEXPECTED_; }
    }
    ~SaHold() { if (psa) tt_SafeArrayUnlock(psa); }
    SaHold(const SaHold &) = delete;
    SaHold &operator=(const SaHold &) = delete;
};
namespace {
struct SaRefEntry { uint32_t extra_refs = 0; bool owner_freed = false; };
struct SaRefState {
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::unordered_map<SAFEARRAY *, SaRefEntry> descs;
    std::unordered_map<void *, SaRefEntry> datas;
};
static std::atomic<uint32_t> g_sa_pin_count{0};
static pthread_once_t g_sa_ref_once = PTHREAD_ONCE_INIT;
static SaRefState *g_sa_ref_state = nullptr;
alignas(SaRefState) static unsigned char g_sa_ref_storage[sizeof(SaRefState)];
static void sa_ref_state_construct(void)
{
    SaRefState *s = new (g_sa_ref_storage) SaRefState();
    __atomic_store_n(&g_sa_ref_state, s, __ATOMIC_RELEASE);
}
static WINAPI __attribute__((noinline, cold)) SaRefState *sa_ref_state_init()
{
    pthread_once(&g_sa_ref_once, sa_ref_state_construct);
    return __atomic_load_n(&g_sa_ref_state, __ATOMIC_ACQUIRE);
}
static SaRefState &sa_ref_state()
{
    SaRefState *s = __atomic_load_n(&g_sa_ref_state, __ATOMIC_ACQUIRE);
    return __builtin_expect(s != nullptr, 1) ? *s : *sa_ref_state_init();
}
/* Behind the bounds of a descriptor we allocated for cells that can call the program: which call is releasing them, or the record
 * info, now. The program is called there without a lock and can redim or destroy the array (Win11 26100, sweep166). An inner or
 * later call always takes over the mark (and zeroes already-released interface cells) so a dead mark left by an unreported jump
 * can never stall Destroy or Redim. */
struct SaMark;
static std::atomic<uint64_t> g_sa_desc_gen{1};
static std::atomic<uint64_t> g_sa_mark_seq{1};
constexpr uint64_t SA_MARK_DONE        = 0;
constexpr uint64_t SA_MARK_TAKEN_ALIVE = 1;
constexpr uint64_t SA_MARK_TAKEN_GONE  = 2;
static inline uint64_t sa_next_mark_id()
{
    uint64_t z = (g_sa_mark_seq.fetch_add(1, std::memory_order_relaxed) * 0x9E3779B97F4A7C15ull) ^ 0x53414D4B9E3779B9ull;
    return z < 4ull ? z + 0x53414D4B00000004ull : z;
}
struct SaTail {
    uint64_t key;
    uint64_t gen;
    SaMark *volatile mark;
    uint64_t mark_id;
    void *pv;
    size_t done;   /* so many cells of pv are released; Windows leaves their pointers in place meanwhile (sweep191) */
    uint32_t rec_done; /* SetRecordInfo is already releasing the descriptor's IRecordInfo */
};
static inline __attribute__((always_inline)) bool sa_cas_mark(SaMark *volatile *p, SaMark *expected, SaMark *desired, bool *faulted = nullptr)
{
    __asm__ goto(
        "1: lock cmpxchg %[des], (%[p])\n\t"
        "jnz %l[miss]\n\t"
        ".pushsection tt_peek_table,\"aR\"\n.balign 4\n.long 1b - .\n.long %l[fault] - .\n.popsection\n"
        : "+a"(expected)
        : [p] "r"(p), [des] "r"(desired)
        : "cc", "memory"
        : miss, fault);
    return true;
miss:
    return false;
fault:
    if (faulted) *faulted = true;
    return false;
}
static uint64_t sa_key(const SaTail *t) { return 0x53414D4B5A5A5A5Aull ^ (uintptr_t)t; }
static SaTail *sa_tail(SAFEARRAY *psa)   /* nullptr: no such descriptor */
{
    SaTail *t = (SaTail *)(psa->rgsabound + psa->cDims);
    uint64_t key = 0;
    return !((uintptr_t)t & 7) && tt_peek_copy(&key, &t->key, sizeof(key)) && key == sa_key(t) && tt_mem_writable(t, sizeof(*t)) ? t : nullptr;
}
static bool sa_take(SAFEARRAY *psa, SaTail *t, bool gone, const void *frame);
/* an exception or a longjmp out of the program's method. After a jump nobody reported the descriptor can be gone: its key is, too */
static void sa_unwound(void *psa)
{
    SaTail *t = psa && sa_probe_desc((SAFEARRAY *)psa, true) ? sa_tail((SAFEARRAY *)psa) : nullptr;
    if (!t) return;
    sa_take((SAFEARRAY *)psa, t, false, __builtin_frame_address(0));
}
/* The mark of the call that owns this array's cells. Each mark holds a unique 64-bit token; a taker clears the tail and flips
 * state only where that token still stands, so the outer call checks its own stack first and never reads a freed descriptor. */
struct SaMark {
    struct Entry : tt_unwind_entry {
        using tt_unwind_entry::tt_unwind_entry;
        __attribute__((always_inline)) void pop() { if (at < tt_unwind_locks.n) tt_unwind_locks.n = at; }
    };
    SAFEARRAY *psa; SaTail *t; const void *pv;
    const uint64_t id;
    const uint64_t gen;
    uint64_t state;
    Entry on_unwind;
    __attribute__((always_inline)) SaMark(SAFEARRAY *a, void *p, const void *frame)
        : psa(a), t(sa_tail(a)), pv(p),
          id(t ? sa_next_mark_id() : 0),
          gen(t ? __atomic_load_n(&t->gen, __ATOMIC_ACQUIRE) : 0),
          state(id),
          on_unwind(a, sa_unwound)
    {
        if (!t) return;
        if (__atomic_load_n(&t->mark, __ATOMIC_ACQUIRE)) sa_take(a, t, false, frame);
        __atomic_store_n(&t->pv, p, __ATOMIC_RELAXED);
        __atomic_store_n(&t->done, (size_t)0, __ATOMIC_RELAXED);
        __atomic_store_n(&t->mark_id, id, __ATOMIC_RELAXED);
        __atomic_store_n(&t->mark, this, __ATOMIC_RELEASE);
    }
    bool own() const
    {
        if (t) return __atomic_load_n(&state, __ATOMIC_ACQUIRE) == id;
        void *cur_pv = nullptr;
        return tt_peek_ptr(&psa->pvData, &cur_pv) && cur_pv == pv;
    }
    bool desc_gone() const
    {
        if (!t) return false;
        uint64_t s = __atomic_load_n(&state, __ATOMIC_ACQUIRE);
        if (s == id) return false;
        if (s == SA_MARK_TAKEN_GONE) return true;
        uint64_t k = 0, g = 0;
        return !(tt_peek_copy(&k, &t->key, sizeof(k)) && k == sa_key(t) &&
                 tt_peek_copy(&g, &t->gen, sizeof(g)) && g == gen);
    }
    bool end()   /* true: the descriptor was already freed by an inner call (or tail became unwritable) */
    {
        bool g = false;
        if (t) {
            bool faulted = false;
            if (__atomic_load_n(&state, __ATOMIC_ACQUIRE) == id &&
                sa_cas_mark(&t->mark, this, nullptr, &faulted)) {
                uint64_t z = 0;
                tt_poke_copy(&t->mark_id, &z, sizeof(z));
                tt_poke<true>(&t->done, (size_t)0);
            } else {
                g = faulted || desc_gone();
            }
            __atomic_store_n(&state, SA_MARK_DONE, __ATOMIC_RELEASE);
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        on_unwind.pop();   /* disarm before caller frees descriptor (prevents UAF/double-free on TerminateThread) */
        return g;
    }
    SaMark(const SaMark &) = delete;
    SaMark &operator=(const SaMark &) = delete;
};
/* the call that was releasing the cells is gone or loses them: those it has released are the array's no more.
 * Returns true if the taken call was already releasing the descriptor's IRecordInfo. */
static bool sa_take(SAFEARRAY *psa, SaTail *t, bool gone, const void *frame)
{
    SaMark *m = __atomic_load_n(&t->mark, __ATOMIC_ACQUIRE);
    if (!m) return false;
    uint64_t id = __atomic_load_n(&t->mark_id, __ATOMIC_ACQUIRE);
    void *pv = __atomic_load_n(&t->pv, __ATOMIC_ACQUIRE);
    if (!__atomic_compare_exchange_n(&t->mark, &m, (SaMark *)nullptr, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return false;
    __atomic_store_n(&t->mark_id, (uint64_t)0, __ATOMIC_RELEASE);
    size_t done = __atomic_exchange_n(&t->done, (size_t)0, __ATOMIC_ACQ_REL);
    bool rec_done = gone ? (__atomic_exchange_n(&t->rec_done, 0u, __ATOMIC_ACQ_REL) != 0) : false;
    size_t bytes = 0;
    if (!gone && done && psa && psa->pvData == pv && tt::checked_mul(done, sizeof(IUnknown *), &bytes))
        tt_poke_zero(pv, bytes);
    /* Notify m only if it is not below our own frame on this stack and both m->t and its unique 64-bit token still match. */
    const uintptr_t sp = (uintptr_t)frame;
    const uintptr_t hi = TEB_FIELD(uintptr_t, TEB_StackBase);
    const uintptr_t lo = TEB_FIELD(uintptr_t, TEB_StackLimit);
    const bool below_us = (uintptr_t)m >= lo && (uintptr_t)m <= sp && sp < hi;
    void *mt = nullptr;
    uint64_t cur = 0;
    if (!below_us && id >= 4 &&
        tt_peek_ptr((const void *const *)&m->t, &mt) && mt == t &&
        tt_peek_copy(&cur, &m->state, sizeof(cur)) && cur == id &&
        tt_mem_writable(&m->state, sizeof(cur))) {
        uint64_t next = gone ? SA_MARK_TAKEN_GONE : SA_MARK_TAKEN_ALIVE;
        __atomic_compare_exchange_n(&m->state, &id, next, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED);
    }
    return rec_done;
}
} // namespace
static WINAPI __attribute__((no_stack_protector)) bool sa_probe_desc(SAFEARRAY *psa, bool writable, USHORT *dims_out)
{
    if (!psa) return false;
    if (writable ? !tt_mem_writable(psa, sizeof(SAFEARRAY)) : !tt_mem_readable(psa, sizeof(SAFEARRAY))) return false;
    USHORT dims = psa->cDims;
    if (dims > 1) {
        size_t extra = 0, total = 0;
        if (!tt::checked_mul((size_t)(dims - 1), sizeof(SAFEARRAYBOUND), &extra) ||
            !tt::checked_add(sizeof(SAFEARRAY), extra, &total))
            return false;
        if (writable ? !tt_mem_writable(psa, total) : !tt_mem_readable(psa, total)) return false;
    }
    if (dims_out) *dims_out = dims;
    return true;
}
static WINAPI SAFEARRAY *sa_alloc_desc_raw(UINT dims, bool tail)
{
    size_t sz = 16 + sizeof(SAFEARRAY) + sizeof(SAFEARRAYBOUND) * (dims - 1) + (tail ? sizeof(SaTail) : 0);
    uint8_t *p = (uint8_t *)tt_heap_alloc(sz, true);
    if (!p) return nullptr;
    SAFEARRAY *sa = (SAFEARRAY *)(p + 16);
    sa->cDims = (USHORT)dims;
    if (SaTail *t = tail ? (SaTail *)(sa->rgsabound + dims) : nullptr) {
        t->key = sa_key(t);
        t->gen = g_sa_desc_gen.fetch_add(1, std::memory_order_relaxed);
    }
    return sa;
}
static WINAPI HRESULT sa_alloc_descriptor(UINT dims, SAFEARRAY **out, bool tail = true)
{
    if (!out || !dims || dims > 65535 || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    SAFEARRAY *sa = sa_alloc_desc_raw(dims, tail);
    if (!sa) return E_OUTOFMEMORY;
    if (!tt_poke(out, sa)) { tt_heap_free((uint8_t *)sa - 16); return E_INVALIDARG; }
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayAllocDescriptor(UINT dims, SAFEARRAY **out) { return sa_alloc_descriptor(dims, out); }
static WINAPI HRESULT sa_alloc_descriptor_ex(VARTYPE vt, UINT dims, SAFEARRAY **out)
{
    if (!dims || dims > 65535) return E_INVALIDARG;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    SAFEARRAY *sa = sa_alloc_desc_raw(dims, (vt_features(vt) & FADF_CALLS_) != 0);
    if (!sa) return E_OUTOFMEMORY;
    if (vt == VT_RECORD) sa->fFeatures = FADF_RECORD;
    else if (vt == VT_UNKNOWN || vt == VT_DISPATCH) {
        sa->fFeatures = FADF_HAVEIID;
        memcpy((uint8_t *)sa - 16, vt == VT_DISPATCH ? (const void *)&IID_IDispatch_ : (const void *)&IID_IUnknown_, 16);
    } else {
        sa->fFeatures = FADF_HAVEVARTYPE;
        ((DWORD *)sa)[-1] = vt;
    }
    if (!tt_poke(out, sa)) { tt_heap_free((uint8_t *)sa - 16); return E_POINTER; }
    tt_set_last_error(0);
    /* Win11/MSDN: SafeArrayAllocDescriptorEx leaves cbElements == 0; caller (or SafeArrayCreateEx) sets it. */
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayAllocDescriptorEx(VARTYPE vt, UINT dims, SAFEARRAY **out) { return sa_alloc_descriptor_ex(vt, dims, out); }
static WINAPI HRESULT sa_alloc_data(SAFEARRAY *psa)
{
    if (!sa_probe_desc(psa, true)) return E_INVALIDARG;
    size_t bytes = 0;
    if (psa->cDims && !sa_bytes(psa, psa->rgsabound[0].cElements, &bytes)) return E_OUTOFMEMORY;
    psa->pvData = tt_heap_alloc(bytes ? bytes : 1, true);
    if (!psa->pvData) return E_OUTOFMEMORY;
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayAllocData(SAFEARRAY *psa) { return sa_alloc_data(psa); }
static bool sa_free_record_info(SAFEARRAY *psa)
{
    SaMark m(psa, nullptr, __builtin_frame_address(0));
    if (IRecordInfo *ri = sa_rec(psa)) { tt_poke((IRecordInfo **)psa - 1, (IRecordInfo *)nullptr); variant_unk_release_ms(ri); }
    return m.end();
}
/* nobody else keeps the descriptor */
static void sa_free_descriptor(SAFEARRAY *psa)
{
    SaTail *t = psa->fFeatures & FADF_CALLS_ ? sa_tail(psa) : nullptr;
    bool skip_ri = t ? (sa_take(psa, t, true, __builtin_frame_address(0)) | (__atomic_exchange_n(&t->rec_done, 0u, __ATOMIC_ACQ_REL) != 0)) : false;
    if ((psa->fFeatures & FADF_RECORD) && !skip_ri) {
        if (sa_free_record_info(psa)) return;
    }
    if (t) { t->gen = 0; t->key = 0; }
    tt_heap_free((uint8_t *)psa - 16);
}
static WINAPI HRESULT sa_destroy_descriptor(SAFEARRAY *psa, bool probed = false)
{
    if (!psa) return S_OK;
    if (!probed && !sa_probe_desc(psa, true)) return E_INVALIDARG;
    if (psa->cLocks) return DISP_E_ARRAYISLOCKED;
    if (g_sa_pin_count.load(std::memory_order_acquire) != 0) {
        auto &st = sa_ref_state();
        tt::SysvScopedLock l(st.lock);
        auto it = st.descs.find(psa);
        if (it != st.descs.end() && it->second.extra_refs > 0) {
            it->second.owner_freed = true;
            return S_OK;
        }
        if (it != st.descs.end()) st.descs.erase(it);
    }
    sa_free_descriptor(psa);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayDestroyDescriptor(SAFEARRAY *psa) { return sa_destroy_descriptor(psa); }
static bool sa_cells_ok(const SaCells &c)
{
    size_t bytes = 0;
    return c.pv && c.n && c.cb && c.bytes(&bytes) && tt_mem_writable(c.pv, bytes);
}
static inline __attribute__((always_inline)) void sa_clear_variant(VARIANT *v)
{
    if (v->vt < VT_BSTR) v->vt = VT_EMPTY;   /* a number: what VariantClear does, without the call */
    else if (!vt_calls(v->vt) || (v->vt & VT_ARRAY)) tt_VariantClear(v);   /* in place: the array in it has a mark of its own, and stays when Release does not come back */
    else {
        VARIANT old = *v;
        v->vt = VT_EMPTY;   /* first, as Windows does */
        tt_VariantClear(&old);
    }
}
/* m: the caller's mark; the cells are another call's when it is lost. empty: no cell keeps a released object (the block stays the
 * array's). gone: the block is the array's no more, an object's VARIANT in it stays as it is (Win11 26100, sweep191 SafeArrayRedim) */
static void sa_clear_cells(const SaCells &c, const SaMark *m = nullptr, bool empty = false, bool gone = false)
{
    if (!sa_cells_ok(c)) return;
    if (c.feat & FADF_RECORD) {
        if (c.ri && tt_probe_com_iface(c.ri, 5, true)) {
            tt::AppCall app;
            for (ULONG64 i = 0; i < c.n && !(i && m && !m->own()); i++) c.ri->RecordClear((uint8_t *)c.pv + i * c.cb);
        }
        return;
    }
    if (c.feat & FADF_BSTR) {
        if (c.cb < sizeof(BSTR)) return;
        for (ULONG64 i = 0; i < c.n; i++) if (BSTR *b = (BSTR *)c.pv + i; *b) { tt_SysFreeString(*b); *b = NULL; }
    } else if (c.feat & (FADF_UNKNOWN | FADF_DISPATCH)) {
        if (c.cb < sizeof(IUnknown *)) return;
        for (ULONG64 i = 0; i < c.n; i++) {
            IUnknown *u = ((IUnknown **)c.pv)[i];
            if (!u) continue;
            if (m && m->t) tt_poke<true>(&m->t->done, (size_t)(i + 1));   /* first: Release may not come back */
            if (empty || (m && !m->t)) ((IUnknown **)c.pv)[i] = nullptr;   /* (the program's own descriptor: nobody counts for it) */
            variant_unk_release_ms(u);
            if (m && !m->own()) return;
        }
    } else if (c.feat & FADF_VARIANT) {
        if (c.cb < sizeof(VARIANT)) return;
        for (ULONG64 i = 0; i < c.n; i++) {
            VARIANT *v = (VARIANT *)c.pv + i;
            const bool calls = vt_calls(v->vt);
            if (gone && (v->vt == VT_UNKNOWN || v->vt == VT_DISPATCH)) { if (v->punkVal) variant_unk_release_ms(v->punkVal); }
            else sa_clear_variant(v);
            if (calls && m && !m->own()) return;
        }
    }
}
static void sa_free_data(void *data)
{
    if (data && g_sa_pin_count.load(std::memory_order_acquire) != 0) {
        auto &st = sa_ref_state();
        tt::SysvScopedLock l(st.lock);
        auto it = st.datas.find(data);
        if (it != st.datas.end() && it->second.extra_refs > 0) { it->second.owner_freed = true; return; }
        if (it != st.datas.end()) st.datas.erase(it);
    }
    tt_heap_free(data);
}
/* gone: the program has destroyed the array meanwhile, the caller frees the descriptor */
static WINAPI HRESULT sa_drop_data(SAFEARRAY *psa, bool *gone)
{
    USHORT dims = 0;
    if (!sa_probe_desc(psa, true, &dims)) return E_INVALIDARG;
    if (psa->cLocks) return DISP_E_ARRAYISLOCKED;
    const SaCells c = sa_cells(psa, dims);
    const bool keep = c.feat & (FADF_STATIC | FADF_EMBEDDED | FADF_AUTO);
    if (!(c.feat & FADF_CALLS_)) {
        if (c.feat & FADF_BSTR) sa_clear_cells(c);
        if (!keep) { psa->pvData = NULL; sa_free_data(c.pv); }
    } else {
        SaMark m(psa, c.pv, __builtin_frame_address(0));
        sa_clear_cells(c, &m);
        const bool own = m.own();
        if (!own && m.desc_gone()) {
            *gone = m.end();
            return S_OK;
        }
        USHORT now_dims = 0;
        const bool desc_ok = sa_probe_desc(psa, true, &now_dims);
        void *t_mark = nullptr;
        const bool no_other_mark = !m.t || (tt_peek_ptr((const void *const *)&m.t->mark, &t_mark) && !t_mark);
        if (!keep && (own || (desc_ok && no_other_mark))) {   /* (mark: another thread releases them now) */
            if (desc_ok) {
                const SaCells now = sa_cells(psa, now_dims);   /* from a Redim inside, perhaps with objects */
                tt_poke(&psa->pvData, (void *)NULL);
                if (!own || now.pv != c.pv) { if (!(now.feat & FADF_RECORD)) sa_clear_cells(now); sa_free_data(now.pv); }
            }
            if (own) sa_free_data(c.pv);
        }
        *gone = m.end();
        if (*gone || (keep && !own)) return S_OK;
        if (keep) { if (size_t bytes = 0; c.pv && c.bytes(&bytes)) tt_poke_zero(c.pv, bytes); }
        else {
            USHORT f = 0;
            if (tt_peek_copy(&f, &psa->fFeatures, sizeof(f))) {
                f &= ~FADF_CREATEVECTOR_;
                tt_poke_copy(&psa->fFeatures, &f, sizeof(f));
            }
        }
        return S_OK;
    }
    if (keep) { if (size_t bytes = 0; c.pv && c.bytes(&bytes)) memset(c.pv, 0, bytes); }
    else {
        USHORT f = 0;
        if (tt_peek_copy(&f, &psa->fFeatures, sizeof(f))) {
            f &= ~FADF_CREATEVECTOR_;
            tt_poke_copy(&psa->fFeatures, &f, sizeof(f));
        }
    }
    return S_OK;
}
static WINAPI TT_NOSP HRESULT sa_destroy_data(SAFEARRAY *psa)
{
    if (!psa) return S_OK;
    bool gone = false;
    return sa_drop_data(psa, &gone);
}
static WINAPI TT_NOSP HRESULT tt_SafeArrayDestroyData(SAFEARRAY *psa) { return sa_destroy_data(psa); }
static WINAPI HRESULT tt_SafeArrayAddRef(SAFEARRAY *psa, void **ppDataToRelease)
{
    if (!ppDataToRelease || !tt_mem_writable(ppDataToRelease, sizeof(void *))) return E_INVALIDARG;
    *ppDataToRelease = NULL;
    if (!psa || !tt_mem_readable(psa, sizeof(SAFEARRAY))) return E_INVALIDARG;
    void *data = (psa->pvData && !(psa->fFeatures & (FADF_STATIC | FADF_EMBEDDED | FADF_AUTO))) ? psa->pvData : NULL;
    auto &st = sa_ref_state();
    {
        tt::SysvScopedLock l(st.lock);
        auto di = st.descs.find(psa);
        auto ai = data ? st.datas.find(data) : st.datas.end();
        size_t need_d = 0, need_a = 0, need = 0;
        if ((di == st.descs.end() && !tt::hash_insert_probe_bytes(st.descs, &need_d)) ||
            (data && ai == st.datas.end() && !tt::hash_insert_probe_bytes(st.datas, &need_a)) ||
            !tt::checked_add(need_d, need_a, &need) ||
            (need && !tt::try_alloc_probe(need)))
            return E_OUTOFMEMORY;
        if (di == st.descs.end()) di = st.descs.emplace(psa, SaRefEntry{}).first;
        di->second.extra_refs++;
        if (data) {
            if (ai == st.datas.end()) ai = st.datas.emplace(data, SaRefEntry{}).first;
            ai->second.extra_refs++;
        }
        g_sa_pin_count.fetch_add(data ? 2u : 1u, std::memory_order_release);
    }
    if (data && !tt_poke(ppDataToRelease, data)) {
        bool free_desc = false, free_data = false;
        {
            tt::SysvScopedLock l(st.lock);
            auto di = st.descs.find(psa);
            if (di != st.descs.end() && di->second.extra_refs > 0) {
                g_sa_pin_count.fetch_sub(1u, std::memory_order_release);
                if (--di->second.extra_refs == 0) {
                    free_desc = di->second.owner_freed;
                    st.descs.erase(di);
                }
            }
            auto ai = st.datas.find(data);
            if (ai != st.datas.end() && ai->second.extra_refs > 0) {
                g_sa_pin_count.fetch_sub(1u, std::memory_order_release);
                if (--ai->second.extra_refs == 0) {
                    free_data = ai->second.owner_freed;
                    st.datas.erase(ai);
                }
            }
        }
        if (free_data) tt_heap_free(data);
        if (free_desc) sa_free_descriptor(psa);
        return E_INVALIDARG;
    }
    return S_OK;
}
static WINAPI void tt_SafeArrayReleaseDescriptor(SAFEARRAY *psa)
{
    if (!psa || g_sa_pin_count.load(std::memory_order_acquire) == 0) return;
    bool do_free = false;
    {
        auto &st = sa_ref_state();
        tt::SysvScopedLock l(st.lock);
        auto it = st.descs.find(psa);
        if (it == st.descs.end()) return;
        if (it->second.extra_refs > 0) {
            it->second.extra_refs--;
            g_sa_pin_count.fetch_sub(1u, std::memory_order_release);
        }
        if (it->second.extra_refs == 0) {
            do_free = it->second.owner_freed;
            st.descs.erase(it);
        }
    }
    if (do_free) sa_free_descriptor(psa);
}
static WINAPI void tt_SafeArrayReleaseData(void *pData)
{
    if (!pData || g_sa_pin_count.load(std::memory_order_acquire) == 0) return;
    bool do_free = false;
    {
        auto &st = sa_ref_state();
        tt::SysvScopedLock l(st.lock);
        auto it = st.datas.find(pData);
        if (it == st.datas.end()) return;
        if (it->second.extra_refs > 0) {
            it->second.extra_refs--;
            g_sa_pin_count.fetch_sub(1u, std::memory_order_release);
        }
        if (it->second.extra_refs == 0) {
            do_free = it->second.owner_freed;
            st.datas.erase(it);
        }
    }
    if (do_free) tt_heap_free(pData);
}
static WINAPI TT_NOSP HRESULT sa_destroy(SAFEARRAY *psa)
{
    if (!psa) return S_OK;
    bool gone = false;
    if (const HRESULT hr = sa_drop_data(psa, &gone); hr < 0) return hr;
    if (!gone) return sa_destroy_descriptor(psa, false);
    return S_OK;
}
static WINAPI TT_NOSP HRESULT tt_SafeArrayDestroy(SAFEARRAY *psa) { return sa_destroy(psa); }
static WINAPI SAFEARRAY *sa_create_ex(VARTYPE vt, UINT dims, const SAFEARRAYBOUND *bounds, void *extra)
{
    ULONG rsize = 0;
    if (vt == VT_RECORD) {   /* records: Win32 ignores GetSize's HRESULT and uses the returned size */
        if (!extra || !tt_probe_com_iface(extra, 9, true)) return NULL;
        { tt::AppCall app; ((IRecordInfo *)extra)->GetSize(&rsize); }
        if (!rsize) return NULL;
    }
    size_t bbytes = 0;
    if (!bounds || !dims || dims > 65535 || (!vt_elemsize(vt) && !rsize) ||
        !tt::checked_mul((size_t)dims, sizeof(SAFEARRAYBOUND), &bbytes) ||
        !tt_mem_readable(bounds, bbytes))
        return NULL;
    if ((vt == VT_UNKNOWN || vt == VT_DISPATCH) && extra && !tt_mem_readable(extra, 16)) return NULL;
    DWORD saved_gle = tt_get_last_error();
    SAFEARRAY *psa;
    if (sa_alloc_descriptor_ex(vt, dims, &psa) < 0) return NULL;
    psa->fFeatures |= vt_features(vt);
    psa->cbElements = rsize ? rsize : vt_elemsize(vt);
    for (UINT i = 0; i < dims; i++) psa->rgsabound[i] = bounds[dims - 1 - i];   /* stored reversed; before AddRef, which may change them */
    if (rsize) {
        tt::UnwindUndo psa_u(psa, [](void *p) { sa_free_descriptor(static_cast<SAFEARRAY *>(p)); });
        { tt::AppCall app; ((IRecordInfo *)extra)->AddRef(); }
        psa_u.end();
        ((IRecordInfo **)psa)[-1] = (IRecordInfo *)extra;
    }
    if (psa->fFeatures & FADF_HAVEIID) {
        const void *iid = extra ? extra : (vt == VT_DISPATCH ? (const void *)&IID_IDispatch_ : (const void *)&IID_IUnknown_);
        memcpy((uint8_t *)psa - 16, iid, 16);
    }
    if (sa_alloc_data(psa) < 0) { sa_destroy_descriptor(psa); tt_set_last_error(saved_gle); return NULL; }
    return psa;
}
static WINAPI SAFEARRAY *tt_SafeArrayCreateEx(VARTYPE vt, UINT dims, const SAFEARRAYBOUND *bounds, void *extra) { return sa_create_ex(vt, dims, bounds, extra); }
static WINAPI SAFEARRAY *tt_SafeArrayCreate(VARTYPE vt, UINT dims, const SAFEARRAYBOUND *bounds) { return sa_create_ex(vt, dims, bounds, NULL); }
static WINAPI TT_NOSP SAFEARRAY *tt_SafeArrayCreateVector(VARTYPE vt, LONG lbound, ULONG n)
{
    SAFEARRAYBOUND b = { n, lbound };
    SAFEARRAY *sa = sa_create_ex(vt, 1, &b, NULL);
    if (sa) sa->fFeatures |= FADF_CREATEVECTOR_;
    return sa;
}
static WINAPI TT_NOSP SAFEARRAY *tt_SafeArrayCreateVectorEx(VARTYPE vt, LONG lbound, ULONG n, void *extra)
{
    SAFEARRAYBOUND b = { n, lbound };
    SAFEARRAY *sa = sa_create_ex(vt, 1, &b, extra);
    if (sa) sa->fFeatures |= FADF_CREATEVECTOR_;
    return sa;
}
static WINAPI UINT tt_SafeArrayGetDim(SAFEARRAY *psa)
{
    uint16_t dims = 0, tail = 0;
    if (!psa || !tt_peek_u16(&psa->cDims, &dims) ||
        !tt_peek_u16((const uint8_t *)psa + sizeof(SAFEARRAY) - 2, &tail))
        return 0;
    return dims;
}
static WINAPI UINT tt_SafeArrayGetElemsize(SAFEARRAY *psa)
{
    uint16_t head = 0, tail = 0;
    uint32_t cb = 0;
    if (!psa || !tt_peek_u16(&psa->cDims, &head) || !tt_peek_u32(&psa->cbElements, &cb) ||
        !tt_peek_u16((const uint8_t *)psa + sizeof(SAFEARRAY) - 2, &tail))
        return 0;
    return cb;
}
static inline __attribute__((always_inline)) bool sa_fast_read_ok(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1;
    if (last < a) return false;
#ifdef __x86_64__
    if (last >= (uintptr_t)0xFFFF800000000000ULL) return false;
#endif
    uintptr_t cur = a;
    for (;;) {
        uint8_t b;
        if (!tt_peek_u8((const void *)cur, &b)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
static inline __attribute__((always_inline)) bool sa_fast_write_ok(void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1;
    if (last < a) return false;
#ifdef __x86_64__
    if (last >= (uintptr_t)0xFFFF800000000000ULL) return false;
#endif
    uintptr_t cur = a;
    for (;;) {
        if (!tt_touch_write_byte((void *)cur)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1;
    }
}
static inline __attribute__((always_inline)) bool sa_fast_probe_desc(SAFEARRAY *psa, USHORT *dims_out = nullptr)
{
    if (!sa_fast_read_ok(psa, sizeof(SAFEARRAY))) return false;
    uint16_t dims = 0;
    if (!tt_peek_u16(&psa->cDims, &dims)) return false;
    if (dims > 1) {
        size_t total = sizeof(SAFEARRAY) + (size_t)(dims - 1) * sizeof(SAFEARRAYBOUND);
        if (!sa_fast_read_ok(psa, total)) return false;
    }
    if (dims_out) *dims_out = dims;
    return true;
}
static WINAPI HRESULT tt_SafeArrayGetUBound(SAFEARRAY *psa, UINT dim, LONG *out)
{
    USHORT dims = 0;
    if (!sa_fast_probe_desc(psa, &dims) || !out || !sa_fast_write_ok(out, sizeof(*out))) return E_INVALIDARG;
    if (!dim || dim > dims) return DISP_E_BADINDEX;
    const SAFEARRAYBOUND &b = psa->rgsabound[dims - dim];
    int64_t ub = (int64_t)b.lLbound + b.cElements - 1;
    if (__builtin_expect(ub != (LONG)ub, 0)) return DISP_E_OVERFLOW;
    *out = (LONG)ub;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetLBound(SAFEARRAY *psa, UINT dim, LONG *out)
{
    USHORT dims = 0;
    if (!sa_fast_probe_desc(psa, &dims) || !out || !sa_fast_write_ok(out, sizeof(*out))) return E_INVALIDARG;
    if (!dim || dim > dims) return DISP_E_BADINDEX;
    *out = psa->rgsabound[dims - dim].lLbound;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetVartype(SAFEARRAY *psa, VARTYPE *vt)
{
    if (!sa_probe_desc(psa) || !vt || !tt_mem_writable(vt, sizeof(*vt))) return E_INVALIDARG;
    const USHORT feat = psa->fFeatures;
    if (feat & FADF_RECORD) *vt = VT_RECORD;
    /* Windows (Wine safearray.c:740): FADF_HAVEIID without FADF_DISPATCH reports VT_UNKNOWN even when IID is IID_IDispatch */
    else if (feat & FADF_HAVEIID) *vt = (feat & FADF_DISPATCH) ? VT_DISPATCH : VT_UNKNOWN;
    else if (feat & FADF_HAVEVARTYPE) {
        if ((uintptr_t)psa < 4 || !tt_mem_readable((const uint8_t *)psa - 4, 4)) return E_INVALIDARG;
        *vt = (VARTYPE)((DWORD *)psa)[-1];
    } else return E_INVALIDARG;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayGetIID(SAFEARRAY *psa, GUID *iid)
{
    if (!sa_probe_desc(psa) || !iid || !tt_mem_writable(iid, 16) || !(psa->fFeatures & FADF_HAVEIID)) return E_INVALIDARG;
    if ((uintptr_t)psa < 16 || !tt_mem_readable((const uint8_t *)psa - 16, 16)) return E_INVALIDARG;
    memcpy(iid, (uint8_t *)psa - 16, 16);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArraySetIID(SAFEARRAY *psa, const GUID *iid)
{
    if (!sa_probe_desc(psa) || !iid || !tt_mem_readable(iid, 16) || !(psa->fFeatures & FADF_HAVEIID)) return E_INVALIDARG;
    if ((uintptr_t)psa < 16 || !tt_mem_writable((uint8_t *)psa - 16, 16)) return E_INVALIDARG;
    memcpy((uint8_t *)psa - 16, iid, 16);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayLock(SAFEARRAY *psa)
{
    if (!psa || !sa_fast_write_ok(psa, sizeof(SAFEARRAY))) return E_INVALIDARG;
    ULONG cur = __atomic_load_n(&psa->cLocks, __ATOMIC_RELAXED);
    for (;;) {
        if (cur >= 0xffff) return E_UNEXPECTED_;
        if (__atomic_compare_exchange_n(&psa->cLocks, &cur, cur + 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return S_OK;
    }
}
static WINAPI HRESULT tt_SafeArrayUnlock(SAFEARRAY *psa)
{
    if (!psa || !sa_fast_write_ok(psa, sizeof(SAFEARRAY))) return E_INVALIDARG;
    ULONG cur = __atomic_load_n(&psa->cLocks, __ATOMIC_RELAXED);
    for (;;) {
        if (!cur) return E_UNEXPECTED_;
        if (__atomic_compare_exchange_n(&psa->cLocks, &cur, cur - 1, true, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) return S_OK;
    }
}
static WINAPI TT_NOSP HRESULT tt_SafeArrayAccessData(SAFEARRAY *psa, void **data)
{
    if (!psa || !data || !sa_fast_write_ok(data, sizeof(*data))) return E_INVALIDARG;
    HRESULT hr = tt_SafeArrayLock(psa);
    void *pv = nullptr;
    if (hr >= 0 && !tt_peek_ptr(&psa->pvData, &pv)) {
        tt_SafeArrayUnlock(psa);
        return E_INVALIDARG;
    }
    if (!tt_poke_copy(data, &pv, sizeof(pv))) {
        if (hr >= 0) tt_SafeArrayUnlock(psa);
        return E_INVALIDARG;
    }
    return hr;
}
static WINAPI HRESULT tt_SafeArrayUnaccessData(SAFEARRAY *psa) { return tt_SafeArrayUnlock(psa); }
/* leftmost index varies fastest; its bound is the last stored one */
static HRESULT sa_offset(SAFEARRAY *psa, const LONG *idx, ULONG64 *off,
                         void **pv_out = nullptr, DWORD *cb_out = nullptr, USHORT *feat_out = nullptr)
{
    USHORT dims = 0;
    if (!sa_probe_desc(psa, false, &dims) || !idx) return E_INVALIDARG;
    USHORT feat = psa->fFeatures;
    DWORD cb = psa->cbElements;
    void *pv = psa->pvData;
    if (!dims || !pv || !cb) return E_INVALIDARG;
    size_t ibytes = 0;
    if (!tt::checked_mul((size_t)dims, sizeof(LONG), &ibytes) || !tt_mem_readable(idx, ibytes)) return E_INVALIDARG;
    size_t cell = 0, mul = 1;
    for (USHORT d = 0; d < dims; d++) {
        SAFEARRAYBOUND b;
        memcpy(&b, &psa->rgsabound[dims - 1 - d], sizeof(b));
        /* in 64 bits: idx - lLbound overflows a LONG for far-apart values */
        const LONG iv = idx[d];
        if (iv < b.lLbound || (ULONG64)((int64_t)iv - b.lLbound) >= b.cElements) return DISP_E_BADINDEX;
        ULONG64 rel = (ULONG64)((int64_t)iv - b.lLbound);
        size_t term = 0;
        if (rel > (ULONG64)SIZE_MAX || !tt::checked_mul((size_t)rel, mul, &term) || !tt::checked_add(cell, term, &cell))
            return E_INVALIDARG;
        if (d + 1 < dims) {
            if (!tt::checked_mul(mul, (size_t)b.cElements, &mul))
                return E_INVALIDARG;
        }
    }
    size_t byte_off = 0;
    if (!tt::checked_mul(cell, (size_t)cb, &byte_off)) return E_INVALIDARG;
    *off = (ULONG64)byte_off;
    if (pv_out) *pv_out = pv;
    if (cb_out) *cb_out = cb;
    if (feat_out) *feat_out = feat;
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayPtrOfIndex(SAFEARRAY *psa, LONG *idx, void **out)
{
    USHORT dims = 0;
    if (!sa_fast_probe_desc(psa, &dims) || !idx) return E_INVALIDARG;
    DWORD cb = 0;
    void *pv = nullptr;
    if (!dims || !tt_peek_u32(&psa->cbElements, &cb) || !tt_peek_ptr(&psa->pvData, &pv) || !pv || !cb)
        return E_INVALIDARG;
    size_t ibytes = (size_t)dims * sizeof(LONG);
    if (!sa_fast_read_ok(idx, ibytes)) return E_INVALIDARG;
    size_t cell = 0, mul = 1;
    for (USHORT d = 0; d < dims; d++) {
        SAFEARRAYBOUND b;
        memcpy(&b, &psa->rgsabound[dims - 1 - d], sizeof(b));
        LONG iv = idx[d];
        if (iv < b.lLbound || (ULONG64)((int64_t)iv - b.lLbound) >= b.cElements) return DISP_E_BADINDEX;
        ULONG64 rel = (ULONG64)((int64_t)iv - b.lLbound);
        size_t term = 0;
        if (rel > (ULONG64)SIZE_MAX || !tt::checked_mul((size_t)rel, mul, &term) || !tt::checked_add(cell, term, &cell))
            return E_INVALIDARG;
        if (d + 1 < dims) {
            if (!tt::checked_mul(mul, (size_t)b.cElements, &mul))
                return E_INVALIDARG;
        }
    }
    size_t byte_off = 0;
    if (!tt::checked_mul(cell, (size_t)cb, &byte_off)) return E_INVALIDARG;
    if (!out || !sa_fast_write_ok(out, sizeof(*out))) return E_INVALIDARG;
    *out = (uint8_t *)pv + byte_off;
    return S_OK;
}
/* (out of line: plain cells stay fast) */
static WINAPI TT_NOSP __attribute__((noinline)) HRESULT sa_variant_copy_held(SAFEARRAY *psa, VARIANT *to, const VARIANT *from)
{
    SaHold hold(psa, true);
    if (hold.full) return E_UNEXPECTED_;
    if (to == from || (to->vt != VT_UNKNOWN && to->vt != VT_DISPATCH)) return tt_VariantCopy(to, from);
    VARIANT copy; tt_VariantInit(&copy);
    HRESULT hr = tt_VariantCopy(&copy, from);
    if (hr < 0) return hr;
    sa_clear_variant(to);   /* VT_EMPTY in its Release (Win11 26100, sweep191) */
    if ((hr = tt_VariantClear(to)) < 0) { tt_VariantClear(&copy); return hr; }   /* what that Release has put there */
    if (!tt_poke_copy(to, &copy, sizeof(copy))) { tt_VariantClear(&copy); return E_INVALIDARG; }
    return S_OK;
}
/* an interface cell gets u: the old object's Release while the cell still has it, then the store (Win11 26100, sweep191). What that
 * Release has put into the cell goes, too */
static bool sa_replace(IUnknown **cell, IUnknown *u)
{
    IUnknown *old = *cell;
    if (old) variant_unk_release_ms(old);
    void *put_raw = nullptr;
    bool read_ok = tt_peek_ptr(cell, &put_raw);
    IUnknown *put = (IUnknown *)put_raw;
    bool wrote_ok = tt_poke(cell, u);
    if (read_ok && put && put != old) variant_unk_release_ms(put);
    return wrote_ok;
}
/* SafeArrayGetElement of an array with 65535 locks takes one of them away (Win11 26100) */
static HRESULT sa_get_full(SAFEARRAY *psa) { tt_SafeArrayUnlock(psa); return E_UNEXPECTED_; }
static WINAPI __attribute__((noinline)) HRESULT sa_record_copy_held(SAFEARRAY *psa, IRecordInfo *ri, void *from, void *to)
{
    SaHold hold(psa, true);
    if (hold.full) return E_UNEXPECTED_;
    if (variant_unk_addref_ms(ri) < 0) return E_INVALIDARG;
    tt::UnwindUndo ri_undo(static_cast<void *>(ri), [](void *p) { variant_unk_release_ms(static_cast<IUnknown *>(p)); });
    HRESULT hr;
    { tt::AppCall app; hr = ri->RecordCopy(from, to); }
    ri_undo.end();
    variant_unk_release_ms(ri);
    return hr;
}
static WINAPI HRESULT tt_SafeArrayPutElement(SAFEARRAY *psa, LONG *idx, void *val)
{
    if (!psa) return E_INVALIDARG;
    ULONG64 off; void *pv = nullptr; DWORD cb = 0; USHORT feat = 0;
    HRESULT hr = sa_offset(psa, idx, &off, &pv, &cb, &feat);
    if (hr < 0) return hr;
    uint8_t *cell = (uint8_t *)pv + off;
    /* Win11 26100 (sweep183): cLocks >= 0xFFFF fails with E_UNEXPECTED for all element types without touching cell */
    if (__builtin_expect(psa->cLocks >= 0xFFFF, 0)) return E_UNEXPECTED_;
    /* (Windows documents the lock for both functions) */
    if (feat & FADF_VARIANT) {
        if (!val || !tt_mem_readable(val, sizeof(VARIANT)) || !tt_mem_writable(cell, sizeof(VARIANT))) return E_INVALIDARG;
        const volatile uint8_t *t = cell;   /* two bytes: the probe has just written the first, a 16-bit load would wait for it */
        const VARTYPE from = ((VARIANT *)val)->vt, to = (VARTYPE)(t[0] | t[1] << 8);
        if ((from | to) >= VT_BSTR && (vt_calls(from) || vt_calls(to))) return sa_variant_copy_held(psa, (VARIANT *)cell, (VARIANT *)val);
        return tt_VariantCopy((VARIANT *)cell, (VARIANT *)val);
    }
    if (feat & FADF_RECORD) {
        if (!tt_mem_writable(cell, cb)) return E_INVALIDARG;
        IRecordInfo *ri = sa_rec(psa);
        if (!ri || !tt_probe_com_iface(ri, 6, true)) return E_INVALIDARG;
        return sa_record_copy_held(psa, ri, val, cell);
    }
    if (feat & FADF_BSTR) {
        if (!tt_mem_writable(cell, sizeof(BSTR))) return E_INVALIDARG;
        BSTR s = (BSTR)val, n = s ? tt_SysAllocStringByteLen((const char *)s, tt_SysStringByteLen(s)) : NULL;
        if (s && !n) return E_OUTOFMEMORY;
        tt_SysFreeString(*(BSTR *)cell); *(BSTR *)cell = n;
        return S_OK;
    }
    if (feat & (FADF_UNKNOWN | FADF_DISPATCH)) {
        if (!tt_mem_writable(cell, sizeof(IUnknown *))) return E_INVALIDARG;
        IUnknown *u = (IUnknown *)val;
        SaHold hold(psa, true);
        if (hold.full) return E_UNEXPECTED_;
        if (u && *(IUnknown **)cell && !tt_probe_com_iface(u, 3, true)) return E_INVALIDARG;   /* before the old one goes */
        if (!sa_replace((IUnknown **)cell, u)) return E_INVALIDARG;   /* before the new one's AddRef (Win11 26100) */
        if (u && (hr = variant_unk_addref_ms(u)) < 0) tt_poke((IUnknown **)cell, (IUnknown *)NULL);
        return hr;
    }
    if (!val || !tt_mem_readable(val, cb) || !tt_mem_writable(cell, cb)) return E_INVALIDARG;
    memcpy(cell, val, cb);
    return S_OK;
}
static WINAPI __attribute__((no_stack_protector)) HRESULT tt_SafeArrayGetElement(SAFEARRAY *psa, LONG *idx, void *out)
{
    if (!psa) return E_INVALIDARG;
    ULONG64 off; void *pv = nullptr; DWORD cb = 0; USHORT feat = 0;
    HRESULT hr = sa_offset(psa, idx, &off, &pv, &cb, &feat);
    if (hr < 0) return hr;
    if (!out) return E_INVALIDARG;
    /* Win11 26100 (sweep183): cLocks >= 0xFFFF fails with E_UNEXPECTED and decrements cLocks by 1 for all element types */
    if (__builtin_expect(psa->cLocks >= 0xFFFF, 0)) return sa_get_full(psa);
    uint8_t *cell = (uint8_t *)pv + off;
    if (feat & FADF_VARIANT) {
        if (!tt_mem_writable(out, sizeof(VARIANT)) || !tt_mem_readable(cell, sizeof(VARIANT))) return E_INVALIDARG;
        const VARIANT c = *(VARIANT *)cell, *from = out == cell ? (VARIANT *)cell : &c;   /* read first: out can lie over the cell */
        if (out != cell) tt_VariantInit((VARIANT *)out);
        if (!vt_calls(c.vt)) return tt_VariantCopy((VARIANT *)out, from);
        return sa_variant_copy_held(psa, (VARIANT *)out, from);
    }
    if (feat & FADF_RECORD) {   /* out: the caller's record (initialised by the copy) */
        IRecordInfo *ri = sa_rec(psa);
        if (!ri || !tt_mem_readable(cell, cb) || !tt_probe_com_iface(ri, 6, true)) return E_INVALIDARG;
        return sa_record_copy_held(psa, ri, cell, out);   /* out is the record info's business alone, as on Windows (bug: it was zeroed first, a fault for a pointer only RecordCopy understands) */
    }
    if (feat & FADF_BSTR) {
        if (!tt_mem_writable(out, sizeof(BSTR)) || !tt_mem_readable(cell, sizeof(BSTR))) return E_INVALIDARG;
        BSTR s = *(BSTR *)cell;   /* a NULL cell comes back as an empty BSTR, not NULL (Win11 26100) */
        *(BSTR *)out = tt_SysAllocStringByteLen((const char *)s, tt_SysStringByteLen(s));
        return *(BSTR *)out ? S_OK : E_OUTOFMEMORY;
    }
    if (feat & (FADF_UNKNOWN | FADF_DISPATCH)) {
        if (!tt_mem_writable(out, sizeof(IUnknown *)) || !tt_mem_readable(cell, sizeof(IUnknown *))) return E_INVALIDARG;
        SaHold hold(psa, true);
        if (hold.full) return sa_get_full(psa);
        IUnknown *u = *(IUnknown **)cell;
        if (u) {
            HRESULT ahr = variant_unk_addref_ms(u);
            if (ahr < 0) { tt_poke((IUnknown **)out, (IUnknown *)NULL); return ahr; }
        }
        if (!tt_poke((IUnknown **)out, u)) {
            if (u) variant_unk_release_ms(u);
            return E_INVALIDARG;
        }
        return S_OK;
    }
    if (!tt_mem_writable(out, cb) || !tt_mem_readable(cell, cb)) return E_INVALIDARG;
    memcpy(out, cell, cb);
    return S_OK;
}
/* src's cells to dst (as many, of the same size); fresh: dst has nothing to release yet */
static HRESULT sa_copy_cells(const SaCells &src, const SaCells &dst, bool fresh)
{
    const DWORD cb = src.cb;
    const ULONG64 n = src.n;
    auto feat_min_cb = [](USHORT f) -> size_t {
        if (f & FADF_RECORD) return 1;
        if (f & FADF_VARIANT) return sizeof(VARIANT);
        if (f & FADF_BSTR) return sizeof(BSTR);
        if (f & (FADF_UNKNOWN | FADF_DISPATCH)) return sizeof(IUnknown *);
        return 1;
    };
    if (src.cb < feat_min_cb(src.feat) || dst.cb < feat_min_cb(dst.feat)) return E_INVALIDARG;
    size_t src_bytes = 0, dst_bytes = 0;
    if (!src.bytes(&src_bytes) || !dst.bytes(&dst_bytes) || !dst.pv) return E_INVALIDARG;
    const size_t copy_bytes = src_bytes < dst_bytes ? src_bytes : dst_bytes;
    /* (no source: SafeArrayCopy of records whose AddRef took the cells away. RecordCopy gets NULL, as on Windows) */
    if (copy_bytes && (src.pv || !src.ri) && !tt_mem_readable(src.pv, copy_bytes)) return E_INVALIDARG;
    if (copy_bytes && !tt_mem_writable(dst.pv, copy_bytes)) return E_INVALIDARG;
    constexpr USHORT ifaces = FADF_UNKNOWN | FADF_DISPATCH;
    const USHORT from = src.ri ? 0 : src.feat & FADF_VARIANT ? FADF_VARIANT : src.feat & FADF_BSTR ? FADF_BSTR : src.feat & ifaces ? ifaces : 0;
    const USHORT to = dst.feat & FADF_RECORD ? 0 : dst.feat & FADF_BSTR ? FADF_BSTR : dst.feat & ifaces ? ifaces : dst.feat & FADF_VARIANT;
    const bool swap = !fresh && from && from == to;   /* cell by cell, as Windows: the blocks can overlap */
    if (src.pv == dst.pv && !src.ri && !(swap && from == ifaces)) return S_OK;   /* onto itself: clearing the target would take the source away */
    if (!fresh && !swap && !(src.ri && (dst.feat & FADF_RECORD))) sa_clear_cells(dst, nullptr, true);
    if (!n) return S_OK;
    if (src.ri) {
        if (!tt_probe_com_iface(src.ri, 6, true)) return E_INVALIDARG;
        for (ULONG64 i = 0; i < n; i++) {
            HRESULT hr;
            { tt::AppCall app; hr = src.ri->RecordCopy((uint8_t *)src.pv + i * cb, (uint8_t *)dst.pv + i * cb); }
            if (hr < 0) return hr;
        }
    } else if (src.feat & FADF_VARIANT) {
        for (ULONG64 i = 0; i < n; i++) {
            VARIANT *d = (VARIANT *)dst.pv + i;
            if (swap) sa_clear_variant(d);
            if (!swap || tt_VariantClear(d) < 0) tt_VariantInit(d);   /* again: what that Release has put there. One that cannot be cleared is overwritten */
            HRESULT hr = tt_VariantCopy(d, (VARIANT *)src.pv + i);
            if (hr < 0) return hr;
        }
    } else if (src.feat & FADF_BSTR) {
        for (ULONG64 i = 0; i < n; i++) {
            BSTR s = ((BSTR *)src.pv)[i];
            BSTR *d = (BSTR *)dst.pv + i;
            BSTR copy = s ? tt_SysAllocStringByteLen((const char *)s, tt_SysStringByteLen(s)) : NULL;
            if (s && !copy) {   /* free our partial copy even when dst is not FADF_BSTR (sa_clear_cells skips it) */
                if (swap) sa_clear_cells(dst);
                else while (i) { d = (BSTR *)dst.pv + --i; tt_SysFreeString(*d); *d = NULL; }
                return E_OUTOFMEMORY;
            }
            if (swap) tt_SysFreeString(*d);
            *d = copy;
        }
    } else if (src.feat & (FADF_UNKNOWN | FADF_DISPATCH)) {
        for (ULONG64 i = 0; i < n; i++) {
            void *u_raw = nullptr;
            if (!tt_peek_ptr((IUnknown **)src.pv + i, &u_raw)) {
                if (!swap) while (i) { IUnknown **dp = (IUnknown **)dst.pv + --i; void *oraw = nullptr; if (tt_peek_ptr(dp, &oraw) && oraw) { tt_poke(dp, (IUnknown *)nullptr); variant_unk_release_ms((IUnknown *)oraw); } }
                else if (src.pv != dst.pv) sa_clear_cells(dst, nullptr, true);
                return E_INVALIDARG;
            }
            IUnknown *u = (IUnknown *)u_raw, **d = (IUnknown **)dst.pv + i, *old;
            if (u) {
                HRESULT ahr = variant_unk_addref_ms(u);
                if (ahr < 0) {   /* keep no reference */
                    if (!swap) while (i) { d = (IUnknown **)dst.pv + --i; if ((old = *d)) { *d = nullptr; variant_unk_release_ms(old); } }
                    else if (src.pv != dst.pv) sa_clear_cells(dst, nullptr, true);
                    return ahr;
                }
            }
            bool wrote = swap ? sa_replace(d, u) : tt_poke(d, u);   /* one by one, after the new one's AddRef (Win11 26100) */
            if (!wrote) {
                if (u) variant_unk_release_ms(u);
                if (!swap) while (i) { d = (IUnknown **)dst.pv + --i; void *oraw = nullptr; if (tt_peek_ptr(d, &oraw) && oraw) { tt_poke(d, (IUnknown *)nullptr); variant_unk_release_ms((IUnknown *)oraw); } }
                else if (src.pv != dst.pv) sa_clear_cells(dst, nullptr, true);
                return E_INVALIDARG;
            }
        }
    } else {
        if (copy_bytes) memmove(dst.pv, src.pv, copy_bytes);
    }
    return S_OK;
}
static WINAPI HRESULT tt_SafeArrayCopyData(SAFEARRAY *src, SAFEARRAY *dst)
{
    USHORT dims = 0, dst_dims = 0;
    if (!sa_probe_desc(src, false, &dims) || !sa_probe_desc(dst, true, &dst_dims)) return E_INVALIDARG;
    const SaCells s = sa_cells(src, dims);
    SaCells d = sa_cells(dst, dst_dims);
    const bool non_pod = ((s.feat | d.feat) & (FADF_CALLS_ | FADF_BSTR)) != 0;
    if (!dims || dims != dst_dims || !s.cb || !d.cb || (non_pod && s.cb != d.cb) || s.n != d.n || !s.pv) return E_INVALIDARG;
    for (USHORT i = 0; i < dims; i++) if (src->rgsabound[i].cElements != dst->rgsabound[i].cElements) return E_INVALIDARG;
    /* a target that does not say what its cells are has what the source has (Win11 26100, sweep223: interfaces and VARIANTs) */
    if (!s.ri && !(d.feat & (FADF_CALLS_ | FADF_BSTR))) d.feat |= s.feat & (FADF_UNKNOWN | FADF_DISPATCH | FADF_VARIANT);
    if (__builtin_expect(src->cLocks >= 0xFFFF || dst->cLocks >= 0xFFFF, 0)) return E_UNEXPECTED_;
    const bool calls = (s.feat | d.feat) & FADF_CALLS_;
    SaHold hold_src(src, calls);
    if (hold_src.full) return E_UNEXPECTED_;
    SaHold hold_dst(dst, calls);   /* (inferred: Release and RecordCopy could free its cells under us) */
    if (hold_dst.full) return E_UNEXPECTED_;
    return sa_copy_cells(s, d, false);
}
static WINAPI HRESULT tt_SafeArrayCopy(SAFEARRAY *psa, SAFEARRAY **out)
{
    if (!out || !tt_mem_writable(out, sizeof(*out))) return E_INVALIDARG;
    *out = NULL;
    if (!psa) return S_OK;
    USHORT dims = 0;
    if (!sa_probe_desc(psa, false, &dims)) return E_INVALIDARG;
    SaCells c = sa_cells(psa, dims);
    if (!c.cb) return E_INVALIDARG;
    uint8_t prefix_iid[16] = {};
    uint32_t prefix_vt = 0;
    if ((c.feat & FADF_RECORD) && ((uintptr_t)psa < sizeof(IRecordInfo *) || !tt_mem_readable((IRecordInfo **)psa - 1, sizeof(IRecordInfo *))))
        return E_INVALIDARG;
    if ((c.feat & FADF_HAVEIID) && ((uintptr_t)psa < 16 || !tt_peek_copy(prefix_iid, (uint8_t *)psa - 16, 16)))
        return E_INVALIDARG;
    if (!(c.feat & FADF_RECORD) && !(c.feat & FADF_HAVEIID) && (c.feat & FADF_HAVEVARTYPE) &&
        ((uintptr_t)psa < 4 || !tt_peek_copy(&prefix_vt, (uint8_t *)psa - 4, 4)))
        return E_INVALIDARG;
    /* FADF_RECORD with data proceeds through AddRef -> AllocData -> SaHold -> SafeArrayDestroy (Win11 26100, sweep166) */
    if (!(c.ri && c.pv) && __builtin_expect(psa->cLocks >= 0xFFFF, 0)) return E_UNEXPECTED_;
    SAFEARRAY *n;
    HRESULT hr = tt_SafeArrayAllocDescriptor(dims, &n);
    if (hr < 0) return hr;
    n->fFeatures = c.feat & ~(FADF_STATIC | FADF_EMBEDDED | FADF_AUTO | FADF_FIXEDSIZE | FADF_CREATEVECTOR_);
    n->cbElements = c.cb;
    memcpy(n->rgsabound, psa->rgsabound, sizeof(SAFEARRAYBOUND) * dims);
    if (c.feat & FADF_HAVEIID) memcpy((uint8_t *)n - 16, prefix_iid, 16);
    else if (!(c.feat & FADF_RECORD) && (c.feat & FADF_HAVEVARTYPE)) memcpy((uint8_t *)n - 4, &prefix_vt, 4);
    /* From here on the program is called. The record info's AddRef has no lock and can change the array: after it only the cells
     * are read again, as on Windows; c has the rest. */
    if (c.ri) {
        if (variant_unk_addref_ms(c.ri) < 0) { tt_SafeArrayDestroy(n); return E_INVALIDARG; }
        ((IRecordInfo **)n)[-1] = c.ri;
    }
    if (c.pv) {
        USHORT now_dims = 0;
        if (!sa_probe_desc(psa, false, &now_dims)) { tt_SafeArrayDestroy(n); return E_INVALIDARG; }
        if ((hr = tt_SafeArrayAllocData(n)) >= 0) {
            SaHold hold(psa, c.feat & FADF_CALLS_);
            const SaCells d = sa_cells(n, dims), now = sa_cells(psa, now_dims);
            c.pv = now.pv;
            c.n = now.n < d.n ? now.n : d.n;
            hr = hold.full ? E_UNEXPECTED_ : sa_copy_cells(c, d, true);
        }
        if (hr < 0) { tt_SafeArrayDestroy(n); return hr; }
    }
    if (!tt_poke(out, n)) { tt_SafeArrayDestroy(n); return E_INVALIDARG; }
    return S_OK;
}
/* only the rightmost (most significant, stored first) bound can change */
static WINAPI HRESULT tt_SafeArrayRedim(SAFEARRAY *psa, SAFEARRAYBOUND *nb)
{
    USHORT dims = 0;
    if (!sa_probe_desc(psa, true, &dims) || !nb || !tt_mem_readable(nb, sizeof(*nb)) || !dims) return E_INVALIDARG;
    const SAFEARRAYBOUND b = *nb;
    SaCells c = sa_cells(psa, dims);
    if (psa->cLocks || (c.feat & FADF_FIXEDSIZE)) return DISP_E_ARRAYISLOCKED;
    const ULONG old = psa->rgsabound[0].cElements;
    if (!c.pv && old) return E_INVALIDARG;   /* a descriptor whose data was never allocated */
    size_t bytes, old_bytes = 0;
    if (!sa_bytes(psa, b.cElements, &bytes)) return E_OUTOFMEMORY;   /* nothing changed */
    if (!c.bytes(&old_bytes) || !c.pv) c.n = old_bytes = 0;
    /* a block that is not ours to resize: before any cell goes (bug: they were released, then the call failed) */
    if ((c.feat & (FADF_STATIC | FADF_EMBEDDED | FADF_AUTO)) && c.pv && tt_heap_size(c.pv) == (size_t)-1) return E_OUTOFMEMORY;
    const ULONG64 keep = b.cElements < old ? (dims == 1 ? 1 : c.n / old) * b.cElements : c.n;   /* the cells that stay */
    SaCells gone = c;   /* the others */
    gone.pv = (uint8_t *)c.pv + keep * c.cb;
    gone.n = (c.feat & (FADF_CALLS_ | FADF_BSTR)) && keep < c.n ? c.n - keep : 0;
    bool fresh = false;
    if (c.feat & FADF_CALLS_) {
        if (SaTail *t = sa_tail(psa); t && __atomic_load_n(&t->mark, __ATOMIC_ACQUIRE))
            sa_take(psa, t, false, __builtin_frame_address(0));
        if (gone.n && !sa_cells_ok(gone)) gone.n = 0;
        if ((c.feat & FADF_VARIANT) && c.cb >= sizeof(VARIANT)) while (gone.n && ((VARIANT *)gone.pv)[gone.n - 1].vt < VT_BSTR) gone.n--;   /* numbers just go */
        fresh = gone.n != 0;
    } else if (gone.n) {
        /* FADF_BSTR shrink: keep old BSTRs intact until allocation succeeds, then free them */
        fresh = true;
    }
    if (c.pv && g_sa_pin_count.load(std::memory_order_acquire) != 0) {
        auto &st = sa_ref_state();
        tt::SysvScopedLock l(st.lock);
        auto it = st.datas.find(c.pv);
        if (it != st.datas.end() && it->second.extra_refs > 0) fresh = true;
    }
    void *d = fresh ? tt_heap_alloc(bytes ? bytes : 1, true) : tt_heap_realloc(c.pv, bytes ? bytes : 1, true);
    if (!d) return E_OUTOFMEMORY;
    if (const size_t n = old_bytes < bytes ? old_bytes : bytes; fresh && n) memcpy(d, c.pv, n);
    /* The array has its new block and bounds before the program is called for the cells that go (Win11 26100, sweep191), and nothing
     * of it is used after that: the program can have destroyed it. */
    psa->pvData = d;
    psa->rgsabound[0] = b;
    if (gone.n) sa_clear_cells(gone, nullptr, false, true);
    if (fresh) sa_free_data(c.pv);
    tt_set_last_error(0);
    return S_OK;
}
static WINAPI HRESULT tt_SafeArraySetRecordInfo(SAFEARRAY *psa, IUnknown *ri)
{
    if (!sa_probe_desc(psa) || !(psa->fFeatures & FADF_RECORD) || (uintptr_t)psa < sizeof(IUnknown *) || !tt_mem_writable((IUnknown **)psa - 1, sizeof(IUnknown *))) return E_INVALIDARG;
    IUnknown **slot = (IUnknown **)psa - 1;
    if (ri && !tt_probe_com_iface(ri, 3, true)) return E_INVALIDARG;
    /* Win11 26100: no lock, any lock count, the old one's Release before the new one's AddRef */
    HRESULT hr = S_OK;
    SaMark m(psa, nullptr, __builtin_frame_address(0));
    if (IUnknown *old = *slot) {
        if (m.t) tt_poke<true>(&m.t->rec_done, 1u);
        variant_unk_release_ms(old);
        if (m.desc_gone()) { m.end(); return S_OK; }
    } else if (m.t) {
        tt_poke<true>(&m.t->rec_done, 0u);
    }
    if (ri) hr = variant_unk_addref_ms(ri);
    if (m.desc_gone()) {
        if (hr >= 0 && ri) variant_unk_release_ms(ri);
        m.end();
        return hr;
    }
    IUnknown *next = hr >= 0 ? ri : NULL;
    if (!tt_poke(slot, next)) {
        if (next) variant_unk_release_ms(next);
        hr = E_INVALIDARG;
    } else if (m.t) {
        tt_poke<true>(&m.t->rec_done, 0u);
    }
    m.end();
    return hr;
}
static WINAPI HRESULT tt_SafeArrayGetRecordInfo(SAFEARRAY *psa, IUnknown **ri)
{
    if (!sa_probe_desc(psa) || !ri || !tt_mem_writable(ri, sizeof(*ri)) || !(psa->fFeatures & FADF_RECORD) || (uintptr_t)psa < sizeof(IUnknown *) || !tt_mem_readable((IUnknown **)psa - 1, sizeof(IUnknown *))) return E_INVALIDARG;
    IUnknown *u = ((IUnknown **)psa)[-1];
    if (u) {
        HRESULT ahr = variant_unk_addref_ms(u);
        if (ahr < 0) { tt_poke(ri, (IUnknown *)NULL); return ahr; }
    }
    if (!tt_poke(ri, u)) {
        if (u) variant_unk_release_ms(u);
        return E_INVALIDARG;
    }
    return S_OK;
}

/* ------------------------------------------------------------------ error info, type libraries */

namespace tt_oleaut32_com {
struct ICreateErrorInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI SetGUID(const GUID *rguid) = 0;
    virtual HRESULT WINAPI SetSource(const WCHAR *szSource) = 0;
    virtual HRESULT WINAPI SetDescription(const WCHAR *szDescription) = 0;
    virtual HRESULT WINAPI SetHelpFile(const WCHAR *szHelpFile) = 0;
    virtual HRESULT WINAPI SetHelpContext(DWORD dwHelpContext) = 0;
};
} // namespace tt_oleaut32_com

namespace {
using namespace tt_oleaut32_com;
TT_GUID(IID_IErrorInfo_, 0x1CF2B120, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);
TT_GUID(IID_ICreateErrorInfo_, 0x22F03340, 0x547D, 0x101B, 0x8E, 0x65, 0x08, 0x00, 0x2B, 0x2B, 0xD1, 0x19);

struct ErrorInfoImpl;
struct CreateErrorInfoTearOff final : ICreateErrorInfo_ {
    ErrorInfoImpl *outer;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI SetGUID(const GUID *rguid) override;
    HRESULT WINAPI SetSource(const WCHAR *szSource) override;
    HRESULT WINAPI SetDescription(const WCHAR *szDescription) override;
    HRESULT WINAPI SetHelpFile(const WCHAR *szHelpFile) override;
    HRESULT WINAPI SetHelpContext(DWORD dwHelpContext) override;
};
struct ErrorInfoImpl final : IErrorInfo {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    GUID guid = {};
    BSTR source = NULL;
    BSTR desc = NULL;
    BSTR help_file = NULL;
    DWORD help_ctx = 0;
    CreateErrorInfoTearOff create_tear;

    ErrorInfoImpl()
    {
        create_tear.outer = this;
    }
    ~ErrorInfoImpl()
    {
        tt_SysFreeString(source);
        tt_SysFreeString(desc);
        tt_SysFreeString(help_file);
        pthread_mutex_destroy(&lock);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!out || !tt_mem_writable(out, sizeof(*out)) || !tt_poke(out, (void *)nullptr)) return E_POINTER;
        const GUID *piid = tt_refiid_ptr(iid);
        GUID giid{};
        if (!tt_probe_read_guid(piid, &giid)) return E_POINTER;
        if (giid == IID_IUnknown || giid == IID_IErrorInfo_) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<IErrorInfo *>(this)))) { Release(); return E_POINTER; }
            return S_OK;
        }
        if (giid == IID_ICreateErrorInfo_) {
            AddRef();
            if (!tt_poke(out, static_cast<void *>(static_cast<ICreateErrorInfo_ *>(&create_tear)))) { Release(); return E_POINTER; }
            return S_OK;
        }
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI TT_NOSP Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }

    HRESULT set_bstr(BSTR *slot, const WCHAR *s)
    {
        BSTR copy = NULL;
        if (s) {
            copy = tt_SysAllocString(s);
            if (!copy) return E_OUTOFMEMORY;
        }
        BSTR old;
        {
            tt::ScopedLock l(lock);
            old = *slot;
            *slot = copy;
        }
        tt_SysFreeString(old);
        return S_OK;
    }
    HRESULT get_bstr(BSTR *slot, BSTR *out)
    {
        if (!out || !tt_probe_out_ptr(reinterpret_cast<void **>(out))) return E_POINTER;
        BSTR copy = NULL;
        {
            tt::ScopedLock l(lock);
            if (!*slot) return S_OK;
            copy = tt_SysAllocStringLen(*slot, tt_SysStringLen(*slot));
            if (!copy) return E_OUTOFMEMORY;
        }
        if (!tt_poke(out, copy)) {
            tt_SysFreeString(copy);
            return E_POINTER;
        }
        return S_OK;
    }

    HRESULT WINAPI GetGUID(GUID *pguid) override
    {
        if (!pguid || !tt_mem_writable(pguid, sizeof *pguid)) return E_POINTER;
        uint32_t w0, w1, w2, w3;
        {
            tt::ScopedLock l(lock);
            const uint32_t *src = reinterpret_cast<const uint32_t *>(&guid);
            w0 = src[0]; w1 = src[1]; w2 = src[2]; w3 = src[3];
        }
        uint32_t *dst = reinterpret_cast<uint32_t *>(pguid);
        return (tt_poke(dst, w0) && tt_poke(dst + 1, w1) &&
                tt_poke(dst + 2, w2) && tt_poke(dst + 3, w3))
                   ? S_OK
                   : E_POINTER;
    }
    HRESULT WINAPI GetSource(BSTR *out) override { return get_bstr(&source, out); }
    HRESULT WINAPI GetDescription(BSTR *out) override { return get_bstr(&desc, out); }
    HRESULT WINAPI GetHelpFile(BSTR *out) override { return get_bstr(&help_file, out); }
    HRESULT WINAPI GetHelpContext(DWORD *out) override
    {
        if (!out || !tt_mem_writable(out, sizeof *out)) return E_POINTER;
        DWORD ctx;
        { tt::ScopedLock l(lock); ctx = help_ctx; }
        return tt_poke(out, ctx) ? S_OK : E_POINTER;
    }
};

HRESULT WINAPI TT_NOSP CreateErrorInfoTearOff::QueryInterface(const GUID &iid, void **out) { return outer->QueryInterface(iid, out); }
ULONG WINAPI CreateErrorInfoTearOff::AddRef() { return outer->AddRef(); }
ULONG WINAPI TT_NOSP CreateErrorInfoTearOff::Release() { return outer->Release(); }
HRESULT WINAPI CreateErrorInfoTearOff::SetGUID(const GUID *rguid)
{
    if (!rguid || !tt_mem_readable(rguid, sizeof *rguid)) return E_INVALIDARG;
    GUID g;
    memcpy(&g, rguid, sizeof g);
    tt::ScopedLock l(outer->lock);
    outer->guid = g;
    return S_OK;
}
HRESULT WINAPI CreateErrorInfoTearOff::SetSource(const WCHAR *s) { return outer->set_bstr(&outer->source, s); }
HRESULT WINAPI CreateErrorInfoTearOff::SetDescription(const WCHAR *s) { return outer->set_bstr(&outer->desc, s); }
HRESULT WINAPI CreateErrorInfoTearOff::SetHelpFile(const WCHAR *s) { return outer->set_bstr(&outer->help_file, s); }
HRESULT WINAPI CreateErrorInfoTearOff::SetHelpContext(DWORD ctx)
{
    tt::ScopedLock l(outer->lock);
    outer->help_ctx = ctx;
    return S_OK;
}

static thread_local IUnknown *thread_error_info;
} // namespace

/* Clear the thread's error slot: called with allow_guest=true from CoUninitialize (when com_init hits 0)
 * and normal thread exit (before DLL_THREAD_DETACH), and with allow_guest=false on TerminateThread
 * (START_KILLED) so arbitrary guest Release() is never invoked on a killed or torn-down thread. */
void tt_ole_errorinfo_clear(bool allow_guest)
{
    IUnknown *p = thread_error_info;
    thread_error_info = NULL;
    if (p && allow_guest) {
        tt_com_safe_release(p);
    }
}

static WINAPI HRESULT tt_SetErrorInfo(ULONG reserved, IUnknown *ei)
{
    if (reserved != 0) return E_INVALIDARG;
    if (ei) {
        HRESULT ahr = variant_unk_addref_ms(ei);
        if (ahr < 0) return ahr;
    }
    IUnknown *old = thread_error_info;
    thread_error_info = ei;
    if (old) variant_unk_release_ms(old);
    return S_OK;
}
/* ownership moves to the caller; S_FALSE when there is none */
static WINAPI TT_NOSP HRESULT tt_GetErrorInfo(ULONG reserved, IUnknown **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof *out)) return E_POINTER;
    if (reserved != 0) return E_INVALIDARG;
    IUnknown *ei = thread_error_info;
    if (!tt_probe_poke_copy(out, &ei, sizeof ei)) return E_POINTER;
    thread_error_info = NULL;
    return ei ? S_OK : S_FALSE;
}
static WINAPI HRESULT tt_CreateErrorInfo(void **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof *out)) return E_POINTER;
    ErrorInfoImpl *obj = new (std::nothrow) ErrorInfoImpl();
    if (!obj) return E_OUTOFMEMORY;
    void *iface = NULL;
    HRESULT hr = obj->QueryInterface(IID_ICreateErrorInfo_, &iface);
    obj->Release();
    if (hr < 0) return hr;
    if (!tt_probe_poke_copy(out, &iface, sizeof iface)) {
        if (iface) ((IUnknown *)iface)->Release();
        return E_POINTER;
    }
    return hr;
}
static ULONG g_var_locale_flags;
static WINAPI HRESULT tt_SetVarConversionLocaleSetting(ULONG dwFlags)
{
    if (dwFlags > 2u /* 0 | VAR_LOCALBOOL(1) | VAR_LOCALE_USER_DEFAULT(2) */) return E_INVALIDARG;
    __atomic_store_n(&g_var_locale_flags, dwFlags, __ATOMIC_RELEASE);
    return S_OK;
}
static WINAPI HRESULT tt_GetVarConversionLocaleSetting(ULONG *pdwFlags)
{
    if (!pdwFlags || !tt_mem_writable(pdwFlags, sizeof(ULONG))) return E_INVALIDARG;
    *pdwFlags = __atomic_load_n(&g_var_locale_flags, __ATOMIC_ACQUIRE);
    return S_OK;
}
static WINAPI void tt_OACleanup(void) { }
static WINAPI ULONG tt_OaBuildVersion(void) { return 0x00321396u; }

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
    TT_X(SafeArrayAddRef), TT_X(SafeArrayReleaseData), TT_X(SafeArrayReleaseDescriptor),
    TT_X(SetVarConversionLocaleSetting), TT_X(GetVarConversionLocaleSetting),
    TT_X(CreateErrorInfo), TT_X(OaBuildVersion), TT_X(OACleanup))
/* ole32 owns the thread error object; oleaut32's exports of the same names resolve through the group */
TT_EXPORTS("ole32", ole32_errorinfo, TT_X(SetErrorInfo), TT_X(GetErrorInfo))

namespace tt {

DispVarBox *DispVarBox::alloc(size_t count)
{
    auto *b = static_cast<DispVarBox *>(tt_heap_alloc(offsetof(DispVarBox, v) + count * sizeof(VARIANT), false));
    if (!b) return nullptr;
    b->n = count;
    for (size_t i = 0; i < count; i++) tt_VariantInit(&b->v[i]);
    return b;
}

void DispVarBox::clear_slots(DispVarBox *b, size_t keep)
{
    while (b->n > keep) {
        VARIANT tmp = b->v[--b->n];
        tt_VariantInit(&b->v[b->n]);
        tt_VariantClear(&tmp);
    }
}

void DispVarBox::unwind_drop(void *p)
{
    auto *b = static_cast<DispVarBox *>(p);
    if (!b) return;
    clear_slots(b, 0);
    tt_heap_free(b);
}

bool disp_peek_copy(void *dst, const void *src, size_t n) { return tt_peek_copy(dst, src, n); }

static bool disp_name_is(std::string_view part, const std::u16string &name)
{
    part = part.substr(0, part.find_first_of("?="));
    if (part.size() != name.size()) return false;
    for (size_t i = 0; i < part.size(); i++)
        if (tt_ascii_tolower(name[i]) != tt_ascii_tolower((unsigned char)part[i])) return false;
    return true;
}

HRESULT WINAPI disp_get_ids(const DispTable &t, WCHAR **names, UINT n, DISPID *ids)
{
    if (!n) return S_OK;
    if (!tt_probe_write_array(ids, n, sizeof *ids) || !tt_probe_read_array(names, n, sizeof *names)) return E_POINTER;
    std::u16string name;
    HRESULT hr = S_OK;
    for (UINT k = 0; k < n; k++) {
        ids[k] = DISPID_UNKNOWN_;
        if (!tt_read_guest_wstr(names[k], name)) return E_POINTER;
        for (const DispTable *b = &t; b && ids[k] == DISPID_UNKNOWN_; b = b->base)
            for (size_t i = 0; i < b->n && ids[k] == DISPID_UNKNOWN_; i++) {
                const DispMember &m = b->m[i];
                if (!k) { if (disp_name_is(disp_sig_part(m.sig, 0), name)) ids[0] = m.id; }
                else if (m.id == ids[0])
                    for (size_t a = 0; a < disp_sig_args(m.sig); a++)
                        if (disp_name_is(disp_sig_part(m.sig, a + 1), name)) ids[k] = (DISPID)a;
            }
        if (ids[k] == DISPID_UNKNOWN_) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}

HRESULT WINAPI disp_invoke(const DispTable &t, void *self, DISPID id, LCID lcid, WORD flags, DISPPARAMS *params,
                           VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    if ((res && !tt_probe_write_obj(res)) || (ei && !tt_probe_write_obj(ei)) || (argerr && !tt_probe_write_obj(argerr))) return E_POINTER;
    if (ei) memset(ei, 0, sizeof *ei);
    const DispMember *f = nullptr;
    for (const DispTable *b = &t; b && !f; b = b->base)
        for (size_t i = 0; i < b->n && !f; i++)
            if (b->m[i].id == id && (b->m[i].kind & flags)) f = &b->m[i];
    if (!f) return DISP_E_MEMBERNOTFOUND;
    if (!tt_probe_read_obj(params)) return E_INVALIDARG;
    const DISPPARAMS dp = *params;
    if (dp.cNamedArgs > dp.cArgs || !tt_probe_read_array(dp.rgvarg, dp.cArgs, sizeof *dp.rgvarg) ||
        !tt_probe_read_array(dp.rgdispidNamedArgs, dp.cNamedArgs, sizeof *dp.rgdispidNamedArgs)) return E_INVALIDARG;
    const bool put = f->kind & (DISP_PUT | DISP_PUTREF);
    VARIANT r, def[kDispMaxArgs], *src[kDispMaxArgs] = {};
    size_t bad = kDispMaxArgs;
    tt_VariantInit(&r);

    if (dp.cArgs > f->nargs) {
        if (f->kind != DISP_GET || f->nargs) return DISP_E_BADPARAMCOUNT_;
        /* list(3): the property's object is asked for its default member with these arguments */
        HRESULT hr = f->call(self, src, &r, id, &bad);
        IDispatch *d = hr >= 0 && r.vt == VT_DISPATCH ? r.pdispVal : nullptr;
        if (d) {
            r.vt = VT_EMPTY;
            r.pdispVal = nullptr;
            UnwindUndo d_undo(d, [](void *p) { com_release_safe(static_cast<IDispatch *>(p)); });
            StackGuid sg(GUID{});
            if (!sg) {
                d_undo.end();
                com_release_safe(d);
                return E_OUTOFMEMORY;
            }
            { AppCall app; hr = d->Invoke(0, sg, lcid, flags, params, res, ei, argerr); }
            d_undo.end();
            com_release_safe(d);
        } else if (hr >= 0) hr = DISP_E_NOTACOLLECTION_;
        tt_VariantClear(&r);
        return hr;
    }
    bool has_put = false;
    for (UINT i = 0; i < dp.cNamedArgs; i++) {
        const DISPID nd = dp.rgdispidNamedArgs[i];
        const bool value = put && nd == DISPID_PROPERTYPUT_;
        const size_t a = value ? f->nargs - 1u : (size_t)(DWORD)nd;
        if (a >= f->nargs || src[a]) { if (argerr) *argerr = i; return DISP_E_PARAMNOTFOUND_; }
        src[a] = &dp.rgvarg[i];
        has_put |= value;
    }
    if (put && !has_put) return DISP_E_PARAMNOTFOUND_;
    for (UINT i = dp.cArgs, a = 0; i > dp.cNamedArgs; a++)   /* by position: the last one first */
        if (!src[a]) src[a] = &dp.rgvarg[--i];
    for (size_t a = 0; a < f->nargs; a++) {
        const std::string_view part = put && a + 1u == f->nargs ? std::string_view() : disp_sig_part(f->sig, a + 1);
        const size_t opt = part.find_first_of("?=");
        VARIANT *s = src[a], inner;
        if (s && s->vt == (VT_BYREF | VT_VARIANT) && s->pvarVal && tt_peek_copy(&inner, s->pvarVal, sizeof inner)) s = &inner;
        if (s && (opt == part.npos || s->vt != VT_ERROR || s->scode != DISP_E_PARAMNOTFOUND_)) continue;
        if (opt == part.npos) return DISP_E_BADPARAMCOUNT_;
        tt_VariantInit(&def[a]);
        if (part[opt] == '?') { def[a].vt = VT_ERROR; def[a].scode = DISP_E_PARAMNOTFOUND_; }
        else if (opt + 1 == part.size()) def[a].vt = VT_BSTR;
        else { def[a].vt = VT_I4; def[a].lVal = (LONG)strtol(part.data() + opt + 1, nullptr, 10); }
        src[a] = &def[a];
    }
    HRESULT hr = f->call(self, src, &r, id, &bad);
    if (hr < 0 && bad < f->nargs) {
        if (argerr && src[bad] != &def[bad]) { UINT ae = (UINT)(src[bad] - dp.rgvarg); tt_poke_copy(argerr, &ae, sizeof ae); }
        return hr;
    }
    if (hr < 0 && !t.raw) {
        tt_VariantClear(&r);
        if (ei) tt_poke_copy(&ei->scode, &hr, sizeof hr);
        hr = DISP_E_EXCEPTION_;
    }
    if (res) {
        if (!tt_poke_copy(res, &r, sizeof r)) { tt_VariantClear(&r); return E_POINTER; }
    } else tt_VariantClear(&r);
    return hr < 0 ? hr : S_OK;
}

} // namespace tt
