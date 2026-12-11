/*
 * Windows' time zone list and the zone rules as Windows reads them. The list (every Windows zone with display name,
 * names, TZI and Dynamic DST) is generated at build time (gen/gen_timezones.py: CLDR's Windows zones with the build
 * host's tzdata) and written into HKLM\...\Time Zones by src/registry.cpp (seed_time_zones). The functions here read
 * the registry, as Windows does, so a key a program or the user changed counts: EnumDynamicTimeZoneInformation and the
 * rules of a zone other than the host's for GetTimeZoneInformationForYear / ...EffectiveYears (src/kernel32.cpp).
 */
#include "timezones.h"
#include <stdio.h>
#include <string.h>

namespace {
#include "timezones.inc"

HANDLE const HKLM = (HANDLE)(ULONG_PTR)0x80000002;
const WCHAR *const zones_path = (const WCHAR *)u"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\Time Zones";
constexpr DWORD KEY_READ = 0x20019, RRF_RT_REG_SZ = 2, RRF_RT_REG_BINARY = 8, RRF_RT_REG_DWORD = 0x10;
const WCHAR dyn_dst[] = { 'D', 'y', 'n', 'a', 'm', 'i', 'c', ' ', 'D', 'S', 'T', 0 };

typedef LONG (WINAPI *RegOpenKeyExW_t)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *);
typedef LONG (WINAPI *RegEnumKeyExW_t)(HANDLE, DWORD, WCHAR *, DWORD *, DWORD *, WCHAR *, DWORD *, void *);
typedef LONG (WINAPI *RegGetValueW_t)(HANDLE, const WCHAR *, const WCHAR *, DWORD, DWORD *, void *, DWORD *);
typedef LONG (WINAPI *RegCloseKey_t)(HANDLE);
template <class F> F adv(void **slot, const char *name) { return (F)tt_cached_builtin(slot, "advapi32", name); }
LONG reg_open(const WCHAR *sub, HANDLE *k) { static void *s; auto f = adv<RegOpenKeyExW_t>(&s, "RegOpenKeyExW"); return f ? f(HKLM, sub, 0, KEY_READ, k) : ERROR_FILE_NOT_FOUND; }
LONG reg_get(HANDLE k, const WCHAR *sub, const char16_t *name, DWORD flags, void *out, DWORD size)
{
    static void *s;
    auto f = adv<RegGetValueW_t>(&s, "RegGetValueW");
    return f ? f(k, sub, (const WCHAR *)name, flags, nullptr, out, &size) : ERROR_FILE_NOT_FOUND;
}
void reg_close(HANDLE k) { static void *s; if (auto f = adv<RegCloseKey_t>(&s, "RegCloseKey")) f(k); }

/* Std / Dlt, cut to the 31 characters TIME_ZONE_INFORMATION holds */
void read_names(HANDLE z, WCHAR std_name[32], WCHAR dlt_name[32])
{
    WCHAR b[128];
    memset(std_name, 0, 64); memset(dlt_name, 0, 64);
    if (!reg_get(z, nullptr, u"Std", RRF_RT_REG_SZ, b, sizeof b)) { b[31] = 0; memcpy(std_name, b, (tt_wcslen(b) + 1) * 2); }
    if (!reg_get(z, nullptr, u"Dlt", RRF_RT_REG_SZ, b, sizeof b)) { b[31] = 0; memcpy(dlt_name, b, (tt_wcslen(b) + 1) * 2); }
}
/* the year's REG_TZI_FORMAT of an open zone key: Dynamic DST (years outside FirstEntry..LastEntry take the nearest), else TZI */
bool read_tzi(HANDLE z, int year, uint8_t tzi[44])
{
    DWORD first = 0, last = 0;
    if (!reg_get(z, dyn_dst, u"FirstEntry", RRF_RT_REG_DWORD, &first, 4) && !reg_get(z, dyn_dst, u"LastEntry", RRF_RT_REG_DWORD, &last, 4)
        && first <= last) {
        int y = year < (int)first ? (int)first : year > (int)last ? (int)last : year;
        char16_t name[12]; char a[12]; snprintf(a, sizeof a, "%d", y);
        for (int i = 0; i < 12; i++) name[i] = (char16_t)a[i];
        if (!reg_get(z, dyn_dst, name, RRF_RT_REG_BINARY, tzi, 44)) return true;
    }
    return !reg_get(z, nullptr, u"TZI", RRF_RT_REG_BINARY, tzi, 44);
}
bool open_zone(const WCHAR *key, HANDLE *z)
{
    if (!key || !key[0] || tt_wcslen(key) >= 128) return false;
    WCHAR path[256];
    size_t n = tt_wcslen(zones_path);
    memcpy(path, zones_path, n * 2); path[n] = '\\';
    memcpy(path + n + 1, key, (tt_wcslen(key) + 1) * 2);
    return !reg_open(path, z);
}

struct DTZI { LONG Bias; WCHAR StandardName[32]; WORD StandardDate[8]; LONG StandardBias; WCHAR DaylightName[32]; WORD DaylightDate[8];
              LONG DaylightBias; WCHAR TimeZoneKeyName[128]; BOOLEAN DynamicDaylightTimeDisabled; };
static_assert(sizeof(DTZI) == 432, "DYNAMIC_TIME_ZONE_INFORMATION");
void fill(DTZI *d, const uint8_t tzi[44])
{
    memcpy(&d->Bias, tzi, 4); memcpy(&d->StandardBias, tzi + 4, 4); memcpy(&d->DaylightBias, tzi + 8, 4);
    memcpy(d->StandardDate, tzi + 12, 16); memcpy(d->DaylightDate, tzi + 28, 16);
}

/* the index-th Time Zones key (registry order) with its TZI and names; ERROR_NO_MORE_ITEMS past the end, the
 * structure untouched */
WINAPI DWORD tt_EnumDynamicTimeZoneInformation(DWORD index, DTZI *out)
{
    if (!out) return ERROR_INVALID_PARAMETER;
    HANDLE root;
    if (reg_open(zones_path, &root)) return ERROR_NO_MORE_ITEMS;
    static void *s;
    auto en = adv<RegEnumKeyExW_t>(&s, "RegEnumKeyExW");
    WCHAR name[128]; DWORD len = 128;
    LONG r = en ? en(root, index, name, &len, nullptr, nullptr, nullptr, nullptr) : ERROR_NO_MORE_ITEMS;
    reg_close(root);
    if (r) return ERROR_NO_MORE_ITEMS;
    HANDLE z; uint8_t tzi[44];
    if (!open_zone(name, &z)) return ERROR_FILE_NOT_FOUND;
    bool ok = !reg_get(z, nullptr, u"TZI", RRF_RT_REG_BINARY, tzi, 44);
    DTZI d = {};
    if (ok) { fill(&d, tzi); read_names(z, d.StandardName, d.DaylightName); }
    reg_close(z);
    if (!ok) return ERROR_FILE_NOT_FOUND;
    memcpy(d.TimeZoneKeyName, name, (len + 1) * 2);
    *out = d;
    tt_set_last_error(ERROR_SUCCESS);
    return ERROR_SUCCESS;
}

}   // namespace

const char *const tt_tz_tzdata = tz_zones_tzdata;
const tt_tz_zone *tt_tz_zones(size_t *n, uint64_t *hash)
{
    if (n) *n = sizeof tz_zones / sizeof *tz_zones;
    if (hash) *hash = tz_zones_hash;
    return tz_zones;
}
bool tt_tz_registry_year(const WCHAR *key, int year, uint8_t tzi[44], WCHAR std_name[32], WCHAR dlt_name[32])
{
    HANDLE z;
    if (!open_zone(key, &z)) return false;
    bool ok = read_tzi(z, year, tzi);
    if (ok) read_names(z, std_name, dlt_name);
    reg_close(z);
    return ok;
}
DWORD tt_tz_registry_years(const WCHAR *key, DWORD *first, DWORD *last)
{
    HANDLE z;
    if (!open_zone(key, &z)) return ERROR_FILE_NOT_FOUND;
    DWORD f = 0, l = 0;
    bool ok = !reg_get(z, dyn_dst, u"FirstEntry", RRF_RT_REG_DWORD, &f, 4) && !reg_get(z, dyn_dst, u"LastEntry", RRF_RT_REG_DWORD, &l, 4);
    reg_close(z);
    if (!ok) return ERROR_FILE_NOT_FOUND;
    *first = f; *last = l;
    return ERROR_SUCCESS;
}

TT_EXPORTS("kernel32", timezones, TT_X(EnumDynamicTimeZoneInformation))
TT_EXPORTS("advapi32", timezones_adv, TT_X(EnumDynamicTimeZoneInformation))
