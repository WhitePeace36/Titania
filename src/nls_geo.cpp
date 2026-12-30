/*
 * Geographical locations (GeoIDs): GetGeoInfo(A/W/Ex), EnumSystemGeoID, GetUserGeoID / SetUserGeoID,
 * GetUserDefaultGeoName / SetUserGeoName. The ids and their codes are a fixed table (nls_geo_table.inc);
 * names and currency symbols come from the host's ICU. The user's location lives where Windows keeps it,
 * HKCU\Control Panel\International\Geo (Nation, Name, Region); src/registry.cpp seeds it from the host
 * locale (LANG / LC_*), so each prefix has its own and SetUserGeoID changes only that prefix.
 */
#include "titania.h"
#include "nls.h"
#include "util/code_ptr.h"
#define U_SHOW_CPLUSPLUS_API 0
#include <unicode/ucurr.h>
#include <unicode/uloc.h>
#include <atomic>
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

namespace {

struct geo { LONG id; BYTE cls; LONG parent; WORD un, dial; char name[4], iso3[4], curr[4]; const char *english; int32_t lat_e3, lon_e3; const char *official; };
const geo geos[] = {
#include "nls_geo_table.inc"
};
constexpr DWORD GEOCLASS_ALL = 0, GEOCLASS_REGION = 14, GEOCLASS_NATION = 16;
constexpr LONG GEOID_NOT_AVAILABLE = -1, WORLD = 39070;
enum { GEO_NATION = 1, GEO_LATITUDE, GEO_LONGITUDE, GEO_ISO2, GEO_ISO3, GEO_RFC1766, GEO_LCID, GEO_FRIENDLYNAME,
       GEO_OFFICIALNAME, GEO_TIMEZONES, GEO_OFFICIALLANGUAGES, GEO_ISO_UN_NUMBER, GEO_PARENT, GEO_DIALINGCODE,
       GEO_CURRENCYCODE, GEO_CURRENCYSYMBOL, GEO_NAME, GEO_ID };
const WCHAR *const geo_key = (const WCHAR *)u"Control Panel\\International\\Geo";
HANDLE const HKCU = (HANDLE)(ULONG_PTR)0x80000001;

const geo *by_id(LONG id)
{
    for (const geo &g : geos) if (g.id == id) return &g;
    return nullptr;
}
/* "US", "039", case-insensitively; "XX" is the world (Windows' unknown region). An id that shares its name
 * with an earlier one (a former name) is never the answer. */
const geo *by_name(const char *n)
{
    if (!strcasecmp(n, "XX")) n = "001";
    for (const geo &g : geos) if (strcmp(g.name, "XX") && !strcasecmp(g.name, n)) return &g;
    return nullptr;
}
bool alpha2(const geo &g) { return g.name[0] >= 'A' && g.name[0] <= 'Z' && strcmp(g.name, "XX"); }

/* Windows' copy: the length with the NUL for a query (len 0); (NULL, len > 0) fails with ERROR_INVALID_PARAMETER
 * and a short buffer stays unchanged with ERROR_INSUFFICIENT_BUFFER (Win11 10.0.26100 p38_sweep323) */
int put(const WCHAR *s, WCHAR *buf, int len, bool guest = true)
{
    int n = (int)tt_wcslen(s) + 1;
    if (!len) return n;
    if (!buf) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (len < n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    size_t bytes = (size_t)n * sizeof(WCHAR);
    if (guest) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(buf, bytes, &pst)) { tt_set_last_nt_error(pst); return 0; }
    }
    memcpy(buf, s, bytes);
    return n;
}
bool read_geo_name(const WCHAR *in, char out[8])
{
    if (!in) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
    for (size_t i = 0; i < 8; i++) {
        WCHAR ch = 0;
        NTSTATUS pst = 0;
        if (!tt_probe_read_val(in + i, &ch, &pst)) { tt_set_last_nt_error(pst); return false; }
        if (!ch) { out[i] = 0; return true; }
        if (ch >= 0x80 || i == 7) { tt_set_last_error(ERROR_INVALID_PARAMETER); return false; }
        out[i] = (char)ch;
    }
    tt_set_last_error(ERROR_INVALID_PARAMETER);
    return false;
}
void widen(const char *s, WCHAR *w, size_t n) { size_t i = 0; for (; s[i] && i + 1 < n; i++) w[i] = (WCHAR)(unsigned char)s[i]; w[i] = 0; }

/* the ICU locale of the display language: immutable for the process lifetime, cached once */
pthread_once_t g_ui_icu_once = PTHREAD_ONCE_INIT;
char g_ui_icu[100] = "en";
bool g_ui_is_en = true;

void init_ui_icu(void)
{
    char tag[90];
    tt_utf16_to_utf8(tt_nls_name(tt_nls_ui()), -1, tag, sizeof tag);
    UErrorCode e = U_ZERO_ERROR; int32_t parsed = 0;
    uloc_forLanguageTag(tag, g_ui_icu, (int32_t)sizeof g_ui_icu, &parsed, &e);
    if (U_FAILURE(e) || !g_ui_icu[0]) snprintf(g_ui_icu, sizeof g_ui_icu, "en");
    g_ui_is_en = !strncmp(g_ui_icu, "en", 2);
}

constexpr size_t NUM_GEOS = sizeof(geos) / sizeof(geos[0]);
std::atomic<WCHAR *> g_friendly_cache[NUM_GEOS];
std::atomic<WCHAR *> g_currsym_cache[NUM_GEOS];

const WCHAR *publish_geo_cache(std::atomic<WCHAR *> &slot, const WCHAR *tmp)
{
    size_t len = tt_wcslen(tmp) + 1;
    WCHAR *copy = (WCHAR *)malloc(len * sizeof(WCHAR));
    if (!copy) return nullptr;
    memcpy(copy, tmp, len * sizeof(WCHAR));
    WCHAR *expected = nullptr;
    if (!slot.compare_exchange_strong(expected, copy, std::memory_order_release, std::memory_order_acquire)) {
        free(copy);
        return expected;
    }
    return copy;
}

/* the friendly name: ICU's in the display language; the table's English one for English and for the places
 * ICU has no name for (Johnston Atoll, ...) */
const WCHAR *friendly(const geo &g, WCHAR *out, size_t n)
{
    size_t idx = (size_t)(&g - geos);
    bool in_table = (&g >= geos && idx < NUM_GEOS);
    if (in_table) {
        if (WCHAR *c = g_friendly_cache[idx].load(std::memory_order_acquire)) return c;
    }
    pthread_once(&g_ui_icu_once, init_ui_icu);
    bool filled = false;
    if (!g_ui_is_en && strcmp(g.name, "XX")) {
        char id[16]; snprintf(id, sizeof id, "und_%s", g.name);
        UErrorCode e = U_ZERO_ERROR;
        int32_t l = uloc_getDisplayCountry(id, g_ui_icu, (UChar *)out, (int32_t)n, &e);
        if (U_SUCCESS(e) && l > 0 && l < (int32_t)n) { out[l] = 0; filled = true; }
    }
    if (!filled) tt_utf8_to_utf16(g.english, -1, out, (int)n);
    if (in_table) {
        if (const WCHAR *c = publish_geo_cache(g_friendly_cache[idx], out)) return c;
    }
    return out;
}
/* the currency symbol as the place's own main locale writes it ("₽" for RU); ¤ for a region (XDR) */
const WCHAR *currency_symbol(const geo &g, WCHAR *out, size_t n)
{
    if (!strcmp(g.curr, "XDR")) { static const WCHAR xdr[2] = { 0x00A4, 0 }; return xdr; }
    size_t idx = (size_t)(&g - geos);
    bool in_table = (&g >= geos && idx < NUM_GEOS);
    if (in_table) {
        if (WCHAR *c = g_currsym_cache[idx].load(std::memory_order_acquire)) return c;
    }
    char und[16], loc[100]; snprintf(und, sizeof und, "und_%s", g.name);
    UErrorCode e = U_ZERO_ERROR;
    uloc_addLikelySubtags(und, loc, sizeof loc, &e);
    if (U_FAILURE(e)) snprintf(loc, sizeof loc, "en");
    UChar code[4]; for (int i = 0; i < 4; i++) code[i] = (UChar)g.curr[i];
    UBool choice; int32_t l = 0; e = U_ZERO_ERROR;
    const UChar *s = ucurr_getName(code, loc, UCURR_SYMBOL_NAME, &choice, &l, &e);
    if (U_FAILURE(e) || !s || l <= 0 || (size_t)l >= n) {
        widen(g.curr, out, n);
    } else {
        memcpy(out, s, (size_t)l * sizeof(WCHAR)); out[l] = 0;
    }
    if (in_table) {
        if (const WCHAR *c = publish_geo_cache(g_currsym_cache[idx], out)) return c;
    }
    return out;
}

void fmt_coord(int32_t e3, char *a, size_t n)
{
    bool neg = e3 < 0;
    uint32_t v = neg ? (uint32_t)(-(int64_t)e3) : (uint32_t)e3;
    uint32_t whole = v / 1000u, frac = v % 1000u;
    snprintf(a, n, "%s%u.%03u", neg ? "-" : "", whole, frac);
}

/* GetGeoInfo for one entry; lang (a LANGID, 0 = the user's) matters for GEO_RFC1766 and GEO_LCID only */
int geo_info(const geo &g, DWORD type, WCHAR *buf, int len, WORD lang, bool guest = true)
{
    WCHAR w[128]; char a[32] = "";
    switch (type) {
    case GEO_NATION: if (g.cls != GEOCLASS_NATION) return 0; [[fallthrough]];   /* no error: Windows sets none */
    case GEO_ID: snprintf(a, sizeof a, "%ld", (long)g.id); break;
    case GEO_LATITUDE:  fmt_coord(g.lat_e3, a, sizeof a); break;
    case GEO_LONGITUDE: fmt_coord(g.lon_e3, a, sizeof a); break;
    case GEO_ISO2: snprintf(a, sizeof a, "%s", alpha2(g) ? g.name : "XX"); break;
    case GEO_ISO3: snprintf(a, sizeof a, "%s", g.iso3); break;
    case GEO_RFC1766: case GEO_LCID: {
        const tt_nls_locale *l = tt_nls_from_lcid(lang);
        if (!l || tt_nls_lcid(l) == 0x1000) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (type == GEO_LCID) { snprintf(a, sizeof a, "%08X", (unsigned)(tt_nls_lcid(l) & 0xFFFF)); break; }
        char iso639[16]; tt_utf16_to_utf8(tt_nls_str(l, 0x59), -1, iso639, sizeof iso639);   /* LOCALE_SISO639LANGNAME */
        snprintf(a, sizeof a, "%s-%s", iso639, alpha2(g) ? g.name : "xx");
        for (char *p = a; *p; p++) if (*p >= 'A' && *p <= 'Z') *p += 32;
        break;
    }
    case GEO_FRIENDLYNAME: return put(friendly(g, w, 128), buf, len, guest);
    case GEO_OFFICIALNAME:
        if (g.official) { tt_utf8_to_utf16(g.official, -1, w, 128); return put(w, buf, len, guest); }
        return put(friendly(g, w, 128), buf, len, guest);
    case GEO_TIMEZONES: case GEO_OFFICIALLANGUAGES: return 0;                     /* not supported on Windows, no error */
    case GEO_ISO_UN_NUMBER: snprintf(a, sizeof a, "%03u", g.un); break;
    case GEO_PARENT: snprintf(a, sizeof a, "%ld", (long)g.parent); break;
    case GEO_DIALINGCODE: snprintf(a, sizeof a, "%u", g.dial); break;
    case GEO_CURRENCYCODE: snprintf(a, sizeof a, "%s", g.curr); break;
    case GEO_CURRENCYSYMBOL: return put(currency_symbol(g, w, 128), buf, len, guest);
    case GEO_NAME:
        if (g.cls == GEOCLASS_NATION) snprintf(a, sizeof a, "%s", g.name);
        else snprintf(a, sizeof a, "%03u", g.un);
        break;
    default: tt_set_last_error(ERROR_INVALID_FLAGS); return 0;
    }
    widen(a, w, 128);
    return put(w, buf, len, guest);
}

/* ---- the user's location (HKCU\Control Panel\International\Geo) */
typedef LONG (WINAPI *RegGetValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *RegSetKeyValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, const void *, DWORD);
bool reg_get(const char16_t *name, WCHAR *out, DWORD chars)
{
    static void *slot;
    auto get = (RegGetValueW_t)tt_cached_builtin(&slot, "advapi32", "RegGetValueW");
    DWORD size = chars * sizeof(WCHAR);
    return get && !get(HKCU, geo_key, (const WCHAR *)name, 2 /* RRF_RT_REG_SZ */, nullptr, out, &size) && out[0];
}
LONG reg_set(const char16_t *name, const char *v)
{
    static void *slot;
    auto set = (RegSetKeyValueW_t)tt_cached_builtin(&slot, "advapi32", "RegSetKeyValueW");
    WCHAR w[16]; widen(v, w, 16);
    return set ? set(HKCU, geo_key, (const WCHAR *)name, 1 /* REG_SZ */, w, (DWORD)(tt_wcslen(w) + 1) * sizeof(WCHAR)) : ERROR_NOT_SUPPORTED;
}
LONG reg_id(const char16_t *name)
{
    WCHAR w[16];
    if (!reg_get(name, w, 16)) return 0;
    long v = 0;
    for (const WCHAR *p = w; *p >= '0' && *p <= '9' && v < 0x7FFFFFFF / 10; p++) v = v * 10 + (*p - '0');
    return (LONG)v;
}
/* the user locale's nation: what the seeded Nation says unless the value is gone */
LONG locale_nation()
{
    char region[8]; tt_utf16_to_utf8(tt_nls_str(tt_nls_user(), 0x5A), -1, region, sizeof region);   /* LOCALE_SISO3166CTRYNAME */
    const geo *g = by_name(region);
    return g && g->cls == GEOCLASS_NATION ? g->id : WORLD;
}
/* Nation or Region; Win11 26100 writes Name only for alpha-2 nations, preserving Name when setting a region */
BOOL set_geo(const geo &g)
{
    char v[16]; snprintf(v, sizeof v, "%ld", (long)g.id);
    LONG r = reg_set(g.cls == GEOCLASS_NATION ? u"Nation" : u"Region", v);
    if (!r && g.cls == GEOCLASS_NATION && alpha2(g)) r = reg_set(u"Name", g.name);
    if (r) { tt_set_last_error((DWORD)r); return FALSE; }
    return TRUE;
}

}   // namespace

/* the GeoID and ICOUNTRY dialing code of an ISO 3166 region (src/nls.cpp: LOCALE_IGEOID / ICOUNTRY); 0 when unknown */
LONG tt_geo_of_region(const char *iso2, int *dial)
{
    const geo *g = iso2[0] ? by_name(iso2) : nullptr;
    if (!g || g->cls != GEOCLASS_NATION) return 0;
    if (dial) *dial = g->dial;
    return g->id;
}

/* Iterate unique non-"XX" geo names for GEOCLASS_NATION / GEOCLASS_REGION / GEOCLASS_ALL (kernelbase_nls_ext.cpp). */
void tt_geo_each_name(DWORD cls, bool (*fn)(const char *name, void *ctx), void *ctx)
{
    constexpr size_t N = sizeof(geos) / sizeof(geos[0]);
    for (size_t i = 0; i < N; i++) {
        const geo &g = geos[i];
        if (cls != GEOCLASS_ALL && g.cls != cls) continue;
        if (!strcmp(g.name, "XX")) continue;
        bool dup = false;
        for (size_t j = 0; j < i; j++) {
            if ((cls == GEOCLASS_ALL || geos[j].cls == cls) && !strcmp(geos[j].name, g.name)) {
                dup = true;
                break;
            }
        }
        if (dup) continue;
        if (!fn(g.name, ctx)) break;
    }
}

namespace {

WINAPI int tt_GetGeoInfoW(LONG id, DWORD type, WCHAR *buf, int len, WORD lang)
{
    if (id == GEOID_NOT_AVAILABLE) return 0;   /* Win11 26100: returns 0 without altering LastError */
    const geo *g = by_id(id);
    if (!g || len < 0 || (len && !buf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return geo_info(*g, type, buf, len, lang);
}
WINAPI int tt_GetGeoInfoA(LONG id, DWORD type, char *buf, int len, WORD lang)
{
    if (id == GEOID_NOT_AVAILABLE) return 0;   /* Win11 26100: returns 0 without altering LastError */
    const geo *g = by_id(id);
    if (!g || len < 0 || (len && !buf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    WCHAR w[128];
    if (!geo_info(*g, type, w, 128, lang, false)) return 0;
    typedef int (WINAPI *w2mb_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    static void *slot;
    auto w2mb = (w2mb_t)tt_cached_builtin(&slot, "kernel32", "WideCharToMultiByte");
    char a[256];
    int n = w2mb ? w2mb(0 /* CP_ACP */, 0, w, -1, a, sizeof a, nullptr, nullptr) : 0;
    if (n <= 0) return 0;
    if (!len) return n;
    /* Win11 10.0.26100 (p38_sweep323): GetGeoInfoA writes len bytes even when len < n before ERROR_INSUFFICIENT_BUFFER. */
    size_t cp = (size_t)(n < len ? n : len);
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(buf, cp, &pst)) { tt_set_last_nt_error(pst); return 0; }
    memcpy(buf, a, cp);
    if (len < n) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    return n;
}
/* by name ("AR", "039"); a nation's numeric code is no name; the types that need a language are refused */
WINAPI int tt_GetGeoInfoEx(const WCHAR *location, DWORD type, WCHAR *buf, int len)
{
    char n[8] = "";
    if (!read_geo_name(location, n)) return 0;
    const geo *g = by_name(n);
    if (g && n[0] >= '0' && n[0] <= '9' && g->cls == GEOCLASS_NATION) g = nullptr;
    if (!g || len < 0 || (len && !buf)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (type == GEO_LCID || type == GEO_NATION || type == GEO_RFC1766) { tt_set_last_error(ERROR_INVALID_FLAGS); return 0; }
    return geo_info(*g, type, buf, len, 0);
}
/* the ids of a class whose parent is parent (0: any); only the direct children, as on Windows */
WINAPI BOOL tt_EnumSystemGeoID(DWORD cls, LONG parent, BOOL (WINAPI *proc)(LONG))
{
    if (!tt_code_callable((const void *)proc)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (cls != GEOCLASS_NATION && cls != GEOCLASS_REGION && cls != GEOCLASS_ALL) { tt_set_last_error(ERROR_INVALID_FLAGS); return FALSE; }
    for (const geo &g : geos) {
        if (cls != GEOCLASS_ALL && g.cls != cls) continue;
        if (parent && g.parent != parent) continue;
        BOOL cont;
        { tt::AppCall app; cont = proc(g.id); }
        if (!cont) break;
    }
    return TRUE;
}
WINAPI LONG tt_GetUserGeoID(DWORD cls)
{
    if (cls == GEOCLASS_NATION) { LONG id = reg_id(u"Nation"); return id && by_id(id) ? id : locale_nation(); }
    if (cls == GEOCLASS_REGION) { LONG id = reg_id(u"Region"); return id && by_id(id) ? id : WORLD; }
    return GEOID_NOT_AVAILABLE;
}
WINAPI BOOL tt_SetUserGeoID(LONG id)
{
    const geo *g = by_id(id);
    if (!g) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_geo(*g);
}
/* Name, else the nation's ISO code, else "001" */
WINAPI int tt_GetUserDefaultGeoName(WCHAR *buf, int len)
{
    if ((len && !buf) || len < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    WCHAR w[16];
    if (!reg_get(u"Name", w, 16)) {
        LONG nid = reg_id(u"Nation");
        const geo *g = nid ? by_id(nid) : nullptr;
        widen(g && g->id != WORLD && alpha2(*g) ? g->name : "001", w, 16);
    }
    return put(w, buf, len);
}
WINAPI BOOL tt_SetUserGeoName(const WCHAR *name)
{
    char n[8] = "";
    if (!read_geo_name(name, n)) return FALSE;
    const geo *g = by_name(n);
    if (!g) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    return set_geo(*g);
}

}   // namespace

TT_EXPORTS("kernel32", nls_geo,
    TT_X(GetGeoInfoW), TT_X(GetGeoInfoA), TT_X(GetGeoInfoEx), TT_X(EnumSystemGeoID), TT_X(GetUserGeoID), TT_X(SetUserGeoID),
    TT_X(GetUserDefaultGeoName), TT_X(SetUserGeoName))
