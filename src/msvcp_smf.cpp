/*
 * msvcp140_2: the C++17 mathematical special functions (std::assoc_laguerre ... std::riemann_zeta,
 * the 3-argument std::hypot) as __std_smf_*; msvcp140_atomic_wait: the <chrono> time zone database
 * (__std_tzdb_*), on ICU like Microsoft's STL.
 *
 * The special functions come from libstdc++'s implementation (bits/specfun.h). Microsoft's STL
 * builds them on Boost.Math with the "errno on error" policy: a domain error gives NaN, a pole
 * gives an infinity. libstdc++ throws for some domain errors instead, so the arguments are checked
 * here first (the runtime is built without exceptions).
 */
#ifdef __x86_64__
#include "msvcp.h"
#include <math.h>
#include <cmath>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#include <unicode/ucal.h>
#include <unicode/uenum.h>
#include <unicode/ustring.h>

using namespace msvcp;

/* ------------------------------------------------------------------ msvcp140_2: special math */
namespace {
const double NaN = __builtin_nan(""), INF = __builtin_inf();
/* each function computes in double (the float exports round the result); noinline so the ms_abi
 * exports do not spill xmm6-15 around every libstdc++ call site */
#define SMF_IMPL(name, params, args) __attribute__((noinline)) double name##_impl params
SMF_IMPL(assoc_laguerre, (unsigned n, unsigned m, double x), ) { return isnan(x) ? x : x < 0 ? NaN : std::assoc_laguerre(n, m, x); }
SMF_IMPL(assoc_legendre, (unsigned l, unsigned m, double x), ) { return isnan(x) ? x : fabs(x) > 1 ? NaN : std::assoc_legendre(l, m, x); }
SMF_IMPL(beta, (double x, double y), ) { return isnan(x) || isnan(y) ? x + y : x <= 0 || y <= 0 ? NaN : std::beta(x, y); }
SMF_IMPL(comp_ellint_1, (double k), ) { return isnan(k) ? k : fabs(k) > 1 ? NaN : fabs(k) == 1 ? INF : std::comp_ellint_1(k); }
SMF_IMPL(comp_ellint_2, (double k), ) { return isnan(k) ? k : fabs(k) > 1 ? NaN : std::comp_ellint_2(k); }
SMF_IMPL(comp_ellint_3, (double k, double nu), )
{
    if (isnan(k) || isnan(nu)) return k + nu;
    if (fabs(k) > 1 || nu > 1) return NaN;
    return nu == 1 || fabs(k) == 1 ? INF : std::comp_ellint_3(k, nu);
}
SMF_IMPL(cyl_bessel_i, (double nu, double x), ) { return isnan(nu) || isnan(x) ? nu + x : nu < 0 || x < 0 ? NaN : std::cyl_bessel_i(nu, x); }
SMF_IMPL(cyl_bessel_j, (double nu, double x), ) { return isnan(nu) || isnan(x) ? nu + x : nu < 0 || x < 0 ? NaN : std::cyl_bessel_j(nu, x); }
SMF_IMPL(cyl_bessel_k, (double nu, double x), ) { return isnan(nu) || isnan(x) ? nu + x : nu < 0 || x < 0 ? NaN : std::cyl_bessel_k(nu, x); }
SMF_IMPL(cyl_neumann, (double nu, double x), ) { return isnan(nu) || isnan(x) ? nu + x : nu < 0 || x < 0 ? NaN : std::cyl_neumann(nu, x); }
/* F(phi, k): at |k| = 1 the integral is asinh(tan phi), infinite from |phi| = pi/2 on */
SMF_IMPL(ellint_1, (double k, double phi), )
{
    if (isnan(k) || isnan(phi)) return k + phi;
    if (fabs(k) > 1) return NaN;
    if (fabs(k) == 1) return fabs(phi) >= M_PI_2 ? copysign(INF, phi) : asinh(tan(phi));
    return std::ellint_1(k, phi);
}
SMF_IMPL(ellint_2, (double k, double phi), ) { return isnan(k) || isnan(phi) ? k + phi : fabs(k) > 1 ? NaN : std::ellint_2(k, phi); }
SMF_IMPL(ellint_3, (double k, double nu, double phi), )
{
    if (isnan(k) || isnan(nu) || isnan(phi)) return k + nu + phi;
    if (fabs(k) > 1 || nu * sin(phi) * sin(phi) > 1) return NaN;
    return std::ellint_3(k, nu, phi);
}
SMF_IMPL(expint, (double x), ) { return isnan(x) ? x : x == 0 ? -INF : std::expint(x); }
SMF_IMPL(hermite, (unsigned n, double x), ) { return isnan(x) ? x : std::hermite(n, x); }
SMF_IMPL(hypot3, (double x, double y, double z), ) { return std::hypot(x, y, z); }
SMF_IMPL(laguerre, (unsigned n, double x), ) { return isnan(x) ? x : x < 0 ? NaN : std::laguerre(n, x); }
SMF_IMPL(legendre, (unsigned l, double x), ) { return isnan(x) ? x : fabs(x) > 1 ? NaN : std::legendre(l, x); }
SMF_IMPL(riemann_zeta, (double s), ) { return isnan(s) ? s : s == 1 ? INF : std::riemann_zeta(s); }
SMF_IMPL(sph_bessel, (unsigned n, double x), ) { return isnan(x) ? x : x < 0 ? NaN : std::sph_bessel(n, x); }
SMF_IMPL(sph_legendre, (unsigned l, unsigned m, double theta), ) { return isnan(theta) ? theta : std::sph_legendre(l, m, theta); }
SMF_IMPL(sph_neumann, (unsigned n, double x), ) { return isnan(x) ? x : x < 0 ? NaN : x == 0 ? -INF : std::sph_neumann(n, x); }
}
#define SMF(name, pd, pf, args) \
    static WINAPI double tt_smf_##name pd { return name##_impl args; } \
    static WINAPI float tt_smf_##name##f pf { return (float)name##_impl args; }
#define SMF_D(name) SMF(name, (double a), (float a), (a))
#define SMF_DD(name) SMF(name, (double a, double b), (float a, float b), (a, b))
#define SMF_UD(name) SMF(name, (unsigned a, double b), (unsigned a, float b), (a, b))
#define SMF_UUD(name) SMF(name, (unsigned a, unsigned b, double c), (unsigned a, unsigned b, float c), (a, b, c))
#define SMF_DDD(name) SMF(name, (double a, double b, double c), (float a, float b, float c), (a, b, c))
SMF_UUD(assoc_laguerre) SMF_UUD(assoc_legendre) SMF_DD(beta) SMF_D(comp_ellint_1) SMF_D(comp_ellint_2) SMF_DD(comp_ellint_3)
SMF_DD(cyl_bessel_i) SMF_DD(cyl_bessel_j) SMF_DD(cyl_bessel_k) SMF_DD(cyl_neumann) SMF_DD(ellint_1) SMF_DD(ellint_2)
SMF_DDD(ellint_3) SMF_D(expint) SMF_UD(hermite) SMF_DDD(hypot3) SMF_UD(laguerre) SMF_UD(legendre) SMF_D(riemann_zeta)
SMF_UD(sph_bessel) SMF_UUD(sph_legendre) SMF_UD(sph_neumann)

#define SMF_X(name) { "__std_smf_" #name, (void *)tt_smf_##name }, { "__std_smf_" #name "f", (void *)tt_smf_##name##f }
TT_EXPORTS("msvcp140_2", msvcp140_2_smf,
    SMF_X(assoc_laguerre), SMF_X(assoc_legendre), SMF_X(beta), SMF_X(comp_ellint_1), SMF_X(comp_ellint_2), SMF_X(comp_ellint_3),
    SMF_X(cyl_bessel_i), SMF_X(cyl_bessel_j), SMF_X(cyl_bessel_k), SMF_X(cyl_neumann), SMF_X(ellint_1), SMF_X(ellint_2),
    SMF_X(ellint_3), SMF_X(expint), SMF_X(hermite), SMF_X(hypot3), SMF_X(laguerre), SMF_X(legendre), SMF_X(riemann_zeta),
    SMF_X(sph_bessel), SMF_X(sph_legendre), SMF_X(sph_neumann))

/* ------------------------------------------------------------------ msvcp140_atomic_wait: tzdb */
namespace {
enum { TZ_OK = 0, TZ_WIN_ERROR = 1, TZ_ICU_ERROR = 2 };
struct tzdb_time_zones_info { int err; const char *version; size_t count; const char **names; const char **links; };
struct tzdb_current_zone_info { int err; const char *name; };
struct tzdb_sys_info { int err; double begin, end; int32_t offset, save; const char *abbrev; };
struct tzdb_leap_info { uint16_t year, month, day, hour, negative, reserved; };

/* one block per result: the structure, then the strings */
struct arena {
    char *base = nullptr; size_t used = 0, cap = 0;
    bool reserve(size_t n)
    {
        if (used + n <= cap) return true;
        size_t nc = cap ? cap * 2 : 4096;
        while (nc < used + n) nc *= 2;
        char *nb = (char *)tt_heap_alloc(nc, false);
        if (!nb) return false;
        if (base) { memcpy(nb, base, used); tt_heap_free(base); }
        base = nb; cap = nc;
        return true;
    }
    size_t add(const void *p, size_t n) { if (!reserve(n)) return (size_t)-1; size_t at = used; memcpy(base + at, p, n); used += n; return at; }
};
/* UTF-16 -> UTF-8 into the arena, returns the offset or -1 */
size_t add_utf8(arena &a, const UChar *s, int32_t n)
{
    char buf[256];
    int32_t len = 0;
    UErrorCode st = U_ZERO_ERROR;
    u_strToUTF8(buf, sizeof buf, &len, s, n, &st);
    if (U_FAILURE(st) || len >= (int32_t)sizeof buf) return (size_t)-1;
    return a.add(buf, (size_t)len + 1);
}

__attribute__((noinline)) tzdb_time_zones_info *get_time_zones()
{
    UErrorCode st = U_ZERO_ERROR;
    arena a;
    if (!a.reserve(sizeof(tzdb_time_zones_info))) return nullptr;
    a.used = sizeof(tzdb_time_zones_info);
    tzdb_time_zones_info *hdr = (tzdb_time_zones_info *)a.base;
    hdr->err = TZ_OK;
    const char *ver = ucal_getTZDataVersion(&st);
    UEnumeration *e = U_SUCCESS(st) ? ucal_openTimeZoneIDEnumeration(UCAL_ZONE_TYPE_ANY, nullptr, nullptr, &st) : nullptr;
    int32_t count = e ? uenum_count(e, &st) : 0;
    if (U_FAILURE(st) || !e) {
        if (e) uenum_close(e);
        ((tzdb_time_zones_info *)a.base)->err = TZ_ICU_ERROR;
        ((tzdb_time_zones_info *)a.base)->count = 0;
        ((tzdb_time_zones_info *)a.base)->names = ((tzdb_time_zones_info *)a.base)->links = nullptr;
        ((tzdb_time_zones_info *)a.base)->version = nullptr;
        return (tzdb_time_zones_info *)a.base;
    }
    /* offsets first (the arena moves while it grows), pointers at the end */
    size_t ptrs = a.used;
    a.reserve((size_t)count * 2 * sizeof(size_t));
    a.used += (size_t)count * 2 * sizeof(size_t);
    size_t voff = a.add(ver, strlen(ver) + 1);
    int32_t n = 0;
    bool ok = voff != (size_t)-1;
    for (int32_t i = 0; ok && i < count; i++) {
        int32_t len = 0;
        const UChar *id = uenum_unext(e, &len, &st);
        if (!id || U_FAILURE(st)) break;
        UChar canon[128];
        UBool sys = 0;
        UErrorCode cst = U_ZERO_ERROR;
        int32_t clen = ucal_getCanonicalTimeZoneID(id, len, canon, 128, &sys, &cst);
        size_t name = add_utf8(a, id, len), link = 0;
        if (name == (size_t)-1) { ok = false; break; }
        if (U_SUCCESS(cst) && clen > 0 && (clen != len || u_strncmp(canon, id, len))) {
            link = add_utf8(a, canon, clen);
            if (link == (size_t)-1) { ok = false; break; }
        }
        ((size_t *)(a.base + ptrs))[2 * n] = name;
        ((size_t *)(a.base + ptrs))[2 * n + 1] = link;
        n++;
    }
    uenum_close(e);
    hdr = (tzdb_time_zones_info *)a.base;
    if (!ok || U_FAILURE(st)) {
        hdr->err = TZ_ICU_ERROR; hdr->count = 0; hdr->names = hdr->links = nullptr; hdr->version = nullptr;
        return hdr;
    }
    /* names and links: two arrays of pointers, laid over the offset pairs (in place, forwards) */
    size_t *pairs = (size_t *)(a.base + ptrs);
    const char **names = (const char **)tt_heap_alloc((size_t)(n ? n : 1) * 2 * sizeof(char *), false);
    if (!names) { tt_heap_free(a.base); return nullptr; }
    for (int32_t i = 0; i < n; i++) {
        names[i] = a.base + pairs[2 * i];
        names[n + i] = pairs[2 * i + 1] ? a.base + pairs[2 * i + 1] : nullptr;
    }
    memcpy(pairs, names, (size_t)n * 2 * sizeof(char *));
    tt_heap_free(names);
    hdr->version = a.base + voff;
    hdr->count = (size_t)n;
    hdr->names = (const char **)pairs;
    hdr->links = (const char **)pairs + n;
    return hdr;
}

__attribute__((noinline)) tzdb_current_zone_info *get_current_zone()
{
    arena a;
    if (!a.reserve(sizeof(tzdb_current_zone_info) + 128)) return nullptr;
    a.used = sizeof(tzdb_current_zone_info);
    UChar id[128];
    UErrorCode st = U_ZERO_ERROR;
    int32_t len = ucal_getDefaultTimeZone(id, 128, &st);
    size_t off = U_SUCCESS(st) ? add_utf8(a, id, len) : (size_t)-1;
    tzdb_current_zone_info *info = (tzdb_current_zone_info *)a.base;
    info->err = off == (size_t)-1 ? TZ_ICU_ERROR : TZ_OK;
    info->name = off == (size_t)-1 ? nullptr : a.base + off;
    return info;
}

/* the offsets in effect at `sys` (ms since 1970) and the transitions around it */
__attribute__((noinline)) tzdb_sys_info *get_sys_info(const char *tz, size_t tzlen, double sys)
{
    arena a;
    if (!a.reserve(sizeof(tzdb_sys_info) + 64)) return nullptr;
    a.used = sizeof(tzdb_sys_info);
    ((tzdb_sys_info *)a.base)->err = TZ_ICU_ERROR;
    ((tzdb_sys_info *)a.base)->abbrev = nullptr;
    UChar zone[128];
    int32_t zlen = 0;
    UErrorCode st = U_ZERO_ERROR;
    u_strFromUTF8(zone, 128, &zlen, tz, (int32_t)tzlen, &st);
    UCalendar *cal = U_SUCCESS(st) ? ucal_open(zone, zlen, "en_US", UCAL_GREGORIAN, &st) : nullptr;
    if (!cal || U_FAILURE(st)) { if (cal) ucal_close(cal); return (tzdb_sys_info *)a.base; }
    ucal_setGregorianChange(cal, U_DATE_MIN, &st);   /* proleptic Gregorian, like <chrono> */
    ucal_setMillis(cal, sys, &st);
    int32_t raw = ucal_get(cal, UCAL_ZONE_OFFSET, &st), save = ucal_get(cal, UCAL_DST_OFFSET, &st);
    UDate prev = U_DATE_MIN, next = U_DATE_MAX;
    UErrorCode tst = U_ZERO_ERROR;
    if (!ucal_getTimeZoneTransitionDate(cal, UCAL_TZ_TRANSITION_PREVIOUS_INCLUSIVE, &prev, &tst) || U_FAILURE(tst)) prev = U_DATE_MIN;
    tst = U_ZERO_ERROR;
    if (!ucal_getTimeZoneTransitionDate(cal, UCAL_TZ_TRANSITION_NEXT, &next, &tst) || U_FAILURE(tst)) next = U_DATE_MAX;
    UChar name[64];
    UErrorCode nst = U_ZERO_ERROR;
    int32_t nlen = ucal_getTimeZoneDisplayName(cal, save ? UCAL_SHORT_DST : UCAL_SHORT_STANDARD, "en_US", name, 64, &nst);
    ucal_close(cal);
    if (U_FAILURE(st)) return (tzdb_sys_info *)a.base;
    size_t off = U_SUCCESS(nst) ? add_utf8(a, name, nlen) : (size_t)-1;
    tzdb_sys_info *info = (tzdb_sys_info *)a.base;
    if (off == (size_t)-1) return info;
    info->err = TZ_OK;
    info->begin = prev; info->end = next;
    info->offset = raw + save; info->save = save;
    info->abbrev = a.base + off;
    return info;
}
} // namespace

static WINAPI tzdb_time_zones_info *tt___std_tzdb_get_time_zones(void) { return get_time_zones(); }
static WINAPI void tt___std_tzdb_delete_time_zones(tzdb_time_zones_info *p) { tt_heap_free(p); }
static WINAPI tzdb_current_zone_info *tt___std_tzdb_get_current_zone(void) { return get_current_zone(); }
static WINAPI void tt___std_tzdb_delete_current_zone(tzdb_current_zone_info *p) { tt_heap_free(p); }
static WINAPI tzdb_sys_info *tt___std_tzdb_get_sys_info(const char *tz, size_t len, double sys) { return get_sys_info(tz, len, sys); }
static WINAPI void tt___std_tzdb_delete_sys_info(tzdb_sys_info *p) { tt_heap_free(p); }

/* leap seconds: like Windows, the LeapSeconds value under HKLM\SYSTEM\CurrentControlSet\Control\
 * LeapSecondInformation (12-byte records). Returns new data only when there are more records than
 * the caller has (prev); a missing key counts as no records. */
static WINAPI tzdb_leap_info *tt___std_tzdb_get_leap_seconds(size_t prev, size_t *current)
{
    static const char16_t key_name[] = u"SYSTEM\\CurrentControlSet\\Control\\LeapSecondInformation";
    static const char16_t value[] = u"LeapSeconds";
    auto open = MSVCP_API("advapi32", "RegOpenKeyExW", LONG (WINAPI *)(void *, const char16_t *, DWORD, DWORD, void **));
    auto query = MSVCP_API("advapi32", "RegQueryValueExW", LONG (WINAPI *)(void *, const char16_t *, DWORD *, DWORD *, BYTE *, DWORD *));
    *current = 0;
    void *key = nullptr;
    if (open((void *)(LONG_PTR)(LONG)0x80000002, key_name, 0, 0x20019 /* KEY_READ */, &key)) return nullptr;
    DWORD size = 0;
    LONG st = query(key, value, nullptr, nullptr, nullptr, &size);
    size_t n = size / sizeof(tzdb_leap_info);
    *current = n;
    tzdb_leap_info *data = nullptr;
    if ((st == 0 || st == 234 /* ERROR_MORE_DATA */) && n > prev) {
        data = (tzdb_leap_info *)tt_heap_alloc(n * sizeof(tzdb_leap_info), false);
        if (data) {
            st = query(key, value, nullptr, nullptr, (BYTE *)data, &size);
            if (st) *current = 0;
        }
    }
    MSVCP_API("advapi32", "RegCloseKey", LONG (WINAPI *)(void *))(key);
    if (st) MSVCP_API("kernel32", "SetLastError", void (WINAPI *)(DWORD))((DWORD)st);
    return data;
}
static WINAPI void tt___std_tzdb_delete_leap_seconds(tzdb_leap_info *p) { tt_heap_free(p); }

TT_EXPORTS("msvcp140_atomic_wait", msvcp140_atomic_wait_tzdb,
    TT_X(__std_tzdb_get_time_zones), TT_X(__std_tzdb_delete_time_zones), TT_X(__std_tzdb_get_current_zone),
    TT_X(__std_tzdb_delete_current_zone), TT_X(__std_tzdb_get_sys_info), TT_X(__std_tzdb_delete_sys_info),
    TT_X(__std_tzdb_get_leap_seconds), TT_X(__std_tzdb_delete_leap_seconds))
#endif
