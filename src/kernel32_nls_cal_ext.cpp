/*
 * Topic 551: kernel32.dll Wave K32-2 — 70 kernel32-only exports
 * (plan-kernel-waves.md K32-2).
 *
 * Groups:
 *   1. Documented (3): GetDurationFormat, NotifyUILanguageChange, uaw_wcslen
 *   2. Calendar / NLS / Sort / MUI / Daylight / UAW (40)
 *   3. Heap & VirtualBuffer (10)
 *   4. Alternate Computer Names, LZ, Ini, ComPlus, EventLog (17)
 *
 * All 70 exports are registered exclusively on kernel32.dll via
 * TT_EXPORTS("kernel32", ...).
 */
#include "titania.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include "util/keep_last_error.h"
#include "nt_io.h"
#include "util/filetime.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/str_conv.h"
#include "util/try_alloc.h"
#include "nls.h"
#include "codepage.h"
#include "fingerprint.h"
#include "util/sysv_lock.h"

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstring>
#include <limits.h>
#include <pthread.h>
#include <string>
#include <unordered_map>
#include <vector>
#include <wctype.h>

extern int tt_console_tty_kind(HANDLE h);
extern int tt_console_buffer_kind(HANDLE h);
extern int tt_console_buffer_kind_ref(HANDLE h, tt_object **out_obj);

namespace {

/* Win32 error codes */
constexpr DWORD ERR_SUCCESS_K2              = 0u;
constexpr DWORD ERR_FILE_NOT_FOUND_K2       = 2u;
constexpr DWORD ERR_INVALID_HANDLE_K2       = 6u;
constexpr DWORD ERR_NOT_ENOUGH_MEMORY_K2    = 8u;
constexpr DWORD ERR_OUTOFMEMORY_K2          = 14u;
constexpr DWORD ERR_NOT_SUPPORTED_K2        = 50u;
constexpr DWORD ERR_INVALID_PARAMETER_K2    = 87u;
constexpr DWORD ERR_CALL_NOT_IMPLEMENTED_K2 = 120u;
constexpr DWORD ERR_INSUFFICIENT_BUFFER_K2  = 122u;
constexpr DWORD ERR_ALREADY_EXISTS_K2       = 183u;
constexpr DWORD ERR_MORE_DATA_K2            = 234u;
constexpr DWORD ERR_NOACCESS_K2             = 998u;
constexpr DWORD ERR_INVALID_FLAGS_K2        = 1004u;
constexpr DWORD ERR_NOT_FOUND_K2            = 1168u;
constexpr DWORD ERR_RESOURCE_NOT_FOUND_K2   = 1814u;

/* NTSTATUS codes */
constexpr NTSTATUS ST_SUCCESS_K2           = 0;
constexpr NTSTATUS ST_BUFFER_OVERFLOW_K2   = (NTSTATUS)0x80000005u;
constexpr NTSTATUS ST_ACCESS_VIOLATION_K2  = (NTSTATUS)0xC0000005u;
constexpr NTSTATUS ST_INVALID_PARAM_K2     = (NTSTATUS)0xC000000Du;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL_K2  = (NTSTATUS)0xC0000023u;
constexpr NTSTATUS ST_UNSUCCESSFUL_K2      = (NTSTATUS)0xC0000001u;
constexpr NTSTATUS ST_NO_MEMORY_K2         = (NTSTATUS)0xC0000017u;
constexpr NTSTATUS ST_NOT_SUPPORTED_K2     = (NTSTATUS)0xC00000BBu;

/* Memory flags */
constexpr DWORD MEM_COMMIT_K2    = 0x1000u;
constexpr DWORD MEM_RESERVE_K2   = 0x2000u;
constexpr DWORD MEM_DECOMMIT_K2  = 0x4000u;
constexpr DWORD MEM_RELEASE_K2   = 0x8000u;
constexpr DWORD PAGE_RW_K2       = 0x04u;

/* Exception filter return values */
constexpr DWORD EXC_CONTINUE_SEARCH_K2    = 0u;
constexpr DWORD EXC_CONTINUE_EXECUTION_K2 = 0xFFFFFFFFu;

/* Calendar IDs */
constexpr DWORD CAL_GREGORIAN_K2              = 1u;
constexpr DWORD CAL_GREGORIAN_US_K2           = 2u;
constexpr DWORD CAL_JAPAN_K2                  = 3u;
constexpr DWORD CAL_TAIWAN_K2                 = 4u;
constexpr DWORD CAL_KOREA_K2                  = 5u;
constexpr DWORD CAL_HIJRI_K2                  = 6u;
constexpr DWORD CAL_THAI_K2                   = 7u;
constexpr DWORD CAL_GREGORIAN_ME_FRENCH_K2    = 9u;
constexpr DWORD CAL_GREGORIAN_ARABIC_K2       = 10u;
constexpr DWORD CAL_GREGORIAN_XLIT_ENGLISH_K2 = 11u;
constexpr DWORD CAL_GREGORIAN_XLIT_FRENCH_K2  = 12u;
constexpr DWORD CAL_UMALQURA_K2               = 23u;

/* Locale / Date flags */
constexpr DWORD LOCALE_NOUSEROVERRIDE_K2 = 0x80000000u;
constexpr DWORD LOCALE_USE_CP_ACP_K2     = 0x40000000u;
constexpr DWORD DATE_SHORTDATE_K2        = 0x00000001u;
constexpr DWORD DATE_LONGDATE_K2         = 0x00000002u;
constexpr DWORD DATE_YEARMONTH_K2        = 0x00000008u;
constexpr DWORD DATE_LTRREADING_K2       = 0x00000010u;
constexpr DWORD DATE_RTLREADING_K2       = 0x00000020u;
constexpr DWORD DATE_AUTOLAYOUT_K2       = 0x00000040u;
constexpr DWORD DATE_MONTHDAY_K2         = 0x00000080u;

/* MUI flags */
constexpr DWORD MUI_LANGUAGE_ID_K2   = 0x00000004u;
constexpr DWORD MUI_LANGUAGE_NAME_K2 = 0x00000008u;

/* LZ errors */

/* Structs matching Windows ABI */
struct SYSTEMTIME_K2 {
    WORD wYear;
    WORD wMonth;
    WORD wDayOfWeek;
    WORD wDay;
    WORD wHour;
    WORD wMinute;
    WORD wSecond;
    WORD wMilliseconds;
};
static_assert(sizeof(SYSTEMTIME_K2) == 16, "SYSTEMTIME ABI size");

struct CALDATETIME_K2 {
    DWORD CalId;
    UINT  Era;
    UINT  Year;
    UINT  Month;
    UINT  Day;
    UINT  DayOfWeek;
    UINT  Hour;
    UINT  Minute;
    UINT  Second;
    ULONG Tick;
};
static_assert(sizeof(CALDATETIME_K2) == 40, "CALDATETIME ABI size");

struct VIRTUAL_BUFFER_K2 {
    void *Base;
    ULONG PageSize;
    void *CommitLimit;
    void *ReserveLimit;
};

struct EXCEPTION_POINTERS_K2 {
    EXCEPTION_RECORD *ExceptionRecord;
    void *ContextRecord;
};

struct RTL_HEAP_USAGE_K2 {
    ULONG  Length;
    SIZE_T BytesAllocated;
    SIZE_T BytesCommitted;
    SIZE_T BytesReserved;
    SIZE_T BytesReservedMaximum;
    void  *Entries;
    void  *AddedEntries;
    void  *RemovedEntries;
    ULONG_PTR Reserved[8];
};
static_assert(sizeof(RTL_HEAP_USAGE_K2) == (TT_64 ? 0x80 : 0x40), "RTL_HEAP_USAGE ABI size");

struct RTL_HEAP_TAG_INFO_K2 {
    ULONG  NumberOfAllocations;
    ULONG  NumberOfFrees;
    SIZE_T BytesAllocated;
};
static_assert(sizeof(RTL_HEAP_TAG_INFO_K2) == (TT_64 ? 16 : 12), "RTL_HEAP_TAG_INFO ABI size");

using SaveLastError = tt::KeepLastError;

struct GuestBuf {
    void *ptr = nullptr;
    explicit GuestBuf(size_t n, bool zero = false) {
        if (n) ptr = tt_heap_alloc(n, zero);
    }
    ~GuestBuf() {
        if (ptr) tt_heap_free(ptr);
    }
    GuestBuf(GuestBuf &&o) noexcept : ptr(o.ptr) { o.ptr = nullptr; }
    GuestBuf &operator=(GuestBuf &&o) noexcept {
        if (this != &o) {
            if (ptr) tt_heap_free(ptr);
            ptr = o.ptr;
            o.ptr = nullptr;
        }
        return *this;
    }
    GuestBuf(const GuestBuf &) = delete;
    GuestBuf &operator=(const GuestBuf &) = delete;
};

template <class Fn>
static Fn k32_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "kernel32", name);
}

template <class Fn>
static Fn ntdll_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "ntdll", name);
}

template <class Fn>
static Fn adv32_fn(void **slot, const char *name)
{
    return (Fn)tt_cached_builtin(slot, "advapi32", name);
}

static bool read_guest_wstr(const WCHAR *p, size_t max_chars, std::u16string &out) { return tt_read_guest_wstr(p, out, max_chars); }
static bool read_guest_astr(const char *p, size_t max_chars, std::string &out) { return tt_read_guest_astr(p, out, max_chars); }

static void append_u16_ascii(std::u16string &out, const char *s)
{
    for (; *s; s++) out.push_back((char16_t)(unsigned char)*s);
}

static void append_u16_uint(std::u16string &out, uint64_t val, int min_digits)
{
    char buf[32];
    int n = 0;
    do {
        buf[n++] = (char)('0' + (val % 10));
        val /= 10;
    } while (val > 0 && n < 30);
    while (n < min_digits && n < 30) buf[n++] = '0';
    for (int i = n - 1; i >= 0; i--) out.push_back((char16_t)(unsigned char)buf[i]);
}

static WCHAR fold_lower_u16(WCHAR c)
{
    return tt_downcase16_hot(c);   /* names, not text: no linguistic rule */
}

static bool u16_ieq(const std::u16string &a, const std::u16string &b)
{
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); i++) {
        if (fold_lower_u16((WCHAR)a[i]) != fold_lower_u16((WCHAR)b[i])) return false;
    }
    return true;
}

/* ==================================================================
 * Group 1: Documented — GetDurationFormat & NotifyUILanguageChange
 * ================================================================== */

static int format_duration_impl(const tt_nls_locale *loc, DWORD dwFlags,
                                const SYSTEMTIME_K2 *lpDuration, ULONGLONG ullDuration,
                                const WCHAR *lpFormat, WCHAR *lpDurationStr, int cchDuration)
{
    if (!loc) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0;
    }
    if (dwFlags & ~LOCALE_NOUSEROVERRIDE_K2) {
        tt_set_last_error(ERR_INVALID_FLAGS_K2);
        return 0;
    }
    if (lpFormat && (dwFlags & LOCALE_NOUSEROVERRIDE_K2)) {
        tt_set_last_error(ERR_INVALID_FLAGS_K2);
        return 0;
    }
    if (cchDuration < 0 || (cchDuration > 0 && !lpDurationStr)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0;
    }
    if (cchDuration > 0 && !tt_probe_write(lpDurationStr, (size_t)cchDuration * sizeof(WCHAR))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return 0;
    }

    uint64_t total_100ns = ullDuration;
    if (lpDuration) {
        SYSTEMTIME_K2 st = {};
        if (!tt_probe_read_val(lpDuration, &st)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return 0;
        }
        if (st.wHour > 23 || st.wMinute > 59 || st.wSecond > 59 || st.wMilliseconds > 999) {
            tt_set_last_error(ERR_INVALID_PARAMETER_K2);
            return 0;
        }
        uint64_t secs = (uint64_t)st.wDay * 86400ULL + (uint64_t)st.wHour * 3600ULL
                      + (uint64_t)st.wMinute * 60ULL + (uint64_t)st.wSecond;
        total_100ns = secs * 10000000ULL + (uint64_t)st.wMilliseconds * 10000ULL;
    }

    std::u16string fmt;
    if (lpFormat) {
        if (!tt_peek_guest_wstr(lpFormat, fmt)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return 0;
        }
    } else {
        const WCHAR *def = tt_nls_str(loc, 0x5Du /* LOCALE_SDURATION */);
        if (def && def[0]) {
            fmt.assign((const char16_t *)def);
        } else {
            fmt = u"hh:mm:ss";
        }
    }

    /* Pass 1: discover which units appear outside quoted literals */
    bool has_d = false, has_h = false, has_m = false, has_s = false;
    for (size_t i = 0; i < fmt.size(); ) {
        char16_t c = fmt[i];
        if (c == '\'') {
            i++;
            while (i < fmt.size()) {
                if (fmt[i] == '\'') {
                    i++;
                    if (i < fmt.size() && fmt[i] == '\'') { i++; continue; }
                    break;
                }
                i++;
            }
            continue;
        }
        if (c == 'd') { has_d = true; while (i < fmt.size() && fmt[i] == 'd') i++; }
        else if (c == 'h' || c == 'H') { has_h = true; while (i < fmt.size() && fmt[i] == c) i++; }
        else if (c == 'm') { has_m = true; while (i < fmt.size() && fmt[i] == 'm') i++; }
        else if (c == 's') { has_s = true; while (i < fmt.size() && fmt[i] == 's') i++; }
        else i++;
    }

    uint64_t rem = total_100ns;
    uint64_t days = 0, hours = 0, mins = 0, secs = 0;
    if (has_d) { days  = rem / 864000000000ULL; rem %= 864000000000ULL; }
    if (has_h) { hours = rem / 36000000000ULL;  rem %= 36000000000ULL;  }
    if (has_m) { mins  = rem / 600000000ULL;    rem %= 600000000ULL;    }
    if (has_s) { secs  = rem / 10000000ULL;     rem %= 10000000ULL;     }
    uint64_t frac7 = rem % 10000000ULL; /* 7 decimal digits of fractional second */

    /* Pass 2: emit formatted duration */
    std::u16string out;
    out.reserve(fmt.size() + 32);
    for (size_t i = 0; i < fmt.size(); ) {
        char16_t c = fmt[i];
        if (c == '\'') {
            i++;
            while (i < fmt.size()) {
                if (fmt[i] == '\'') {
                    i++;
                    if (i < fmt.size() && fmt[i] == '\'') {
                        out.push_back('\'');
                        i++;
                        continue;
                    }
                    break;
                }
                out.push_back(fmt[i++]);
            }
            continue;
        }
        if (c == 'd' || c == 'h' || c == 'H' || c == 'm' || c == 's') {
            size_t j = i;
            while (j < fmt.size() && fmt[j] == c) j++;
            int count = (int)(j - i);
            uint64_t v = (c == 'd') ? days : ((c == 'h' || c == 'H') ? hours : (c == 'm' ? mins : secs));
            append_u16_uint(out, v, count);
            i = j;
            continue;
        }
        if (c == 'f' || c == 'F') {
            size_t j = i;
            while (j < fmt.size() && fmt[j] == c) j++;
            int count = (int)(j - i);
            if (count > 9) count = 9;
            char digits[10];
            uint64_t t = frac7;
            for (int k = 6; k >= 0; k--) { digits[k] = (char)('0' + (t % 10)); t /= 10; }
            digits[7] = '0';
            digits[8] = '0';
            int emit = count;
            if (c == 'F') {
                while (emit > 0 && digits[emit - 1] == '0') emit--;
            }
            for (int k = 0; k < emit; k++) out.push_back((char16_t)(unsigned char)digits[k]);
            i = j;
            continue;
        }
        out.push_back(c);
        i++;
    }

    int need = (int)out.size() + 1;
    if (cchDuration == 0) return need;
    if (cchDuration < need) {
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_K2);
        return 0;
    }
    if (!out.empty()) memcpy(lpDurationStr, out.data(), out.size() * sizeof(WCHAR));
    lpDurationStr[out.size()] = 0;
    return need;
}

/* ==================================================================
 * Group 2A: Calendar / CALDATETIME Arithmetic & Formatting (17)
 * ================================================================== */

/* Civil <-> Rata Die (0001-01-01 = day 0, Mon = 1) via util/filetime.h */
static int64_t greg_to_rd(int64_t y, unsigned m, unsigned d)
{
    return tt_days_from_civil(y, (int)m, (int)d) + 719162LL;
}

static void rd_to_greg(int64_t rd, int &y, unsigned &m, unsigned &d)
{
    int64_t yr = 0;
    int mo = 0, da = 0;
    tt_civil_from_days(rd - 719162LL, &yr, &mo, &da);
    y = (int)yr;
    m = (unsigned)mo;
    d = (unsigned)da;
}

static UINT rd_to_dow(int64_t rd)
{
    /* 0001-01-01 (rd=0) is Monday (1). Sun=0..Sat=6 */
    int64_t r = (rd + 1) % 7;
    if (r < 0) r += 7;
    return (UINT)r;
}

static bool is_greg_leap(int y)
{
    return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0);
}

static UINT greg_days_in_month(int y, UINT m)
{
    static const UINT md[12] = { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
    if (m < 1 || m > 12) return 0;
    return md[m - 1] + (m == 2 && is_greg_leap(y) ? 1u : 0u);
}

/* Japanese Imperial eras: 1=Meiji, 2=Taisho, 3=Showa, 4=Heisei, 5=Reiwa */
struct JapanEra {
    UINT era;
    int start_y, start_m, start_d;
    int end_y, end_m, end_d;
    const char *name;
};

static const JapanEra kJapanEras[] = {
    { 1, 1868,  9,  8, 1912,  7, 29, "Meiji"  },
    { 2, 1912,  7, 30, 1926, 12, 24, "Taisho" },
    { 3, 1926, 12, 25, 1989,  1,  7, "Showa"  },
    { 4, 1989,  1,  8, 2019,  4, 30, "Heisei" },
    { 5, 2019,  5,  1, 9999, 12, 31, "Reiwa"  },
};
static constexpr UINT kJapanEraCount = 5;

/* Tabular Hijri (Islamic) calendar arithmetic */
static bool is_hijri_leap(UINT hy)
{
    /* 30-year cycle: years 2,5,7,10,13,16,18,21,24,26,29 are leap */
    static const uint32_t mask = (1u << 2) | (1u << 5) | (1u << 7) | (1u << 10) | (1u << 13)
                               | (1u << 16) | (1u << 18) | (1u << 21) | (1u << 24) | (1u << 26) | (1u << 29);
    UINT r = hy % 30u;
    return (mask & (1u << r)) != 0;
}

static UINT hijri_days_in_month(UINT hy, UINT hm)
{
    if (hm < 1 || hm > 12) return 0;
    if (hm == 12) return is_hijri_leap(hy) ? 30u : 29u;
    return (hm & 1u) ? 30u : 29u;
}

/* Epoch: Hijri 1-01-01 = Gregorian 622-07-18 (Windows Hijri epoch = 0-based RD 227013) */
static constexpr int64_t kHijriEpochRD = 227013; /* greg_to_rd(622, 7, 18) */

static int64_t hijri_to_rd(UINT hy, UINT hm, UINT hd)
{
    int64_t y = (int64_t)hy - 1;
    int64_t cycles = y / 30;
    int64_t rem_y = y % 30;
    int64_t days = cycles * 10631 + rem_y * 354;
    for (UINT i = 1; i <= (UINT)rem_y; i++) {
        if (is_hijri_leap(i)) days++;
    }
    for (UINT m = 1; m < hm; m++) days += hijri_days_in_month(hy, m);
    days += (int64_t)(hd - 1);
    return kHijriEpochRD + days;
}

static bool rd_to_hijri(int64_t rd, UINT &hy, UINT &hm, UINT &hd)
{
    if (rd < kHijriEpochRD) return false;
    int64_t d = rd - kHijriEpochRD;
    int64_t cycles = d / 10631;
    d %= 10631;
    UINT y = (UINT)(cycles * 30 + 1);
    for (;;) {
        int64_t ylen = is_hijri_leap(y) ? 355 : 354;
        if (d < ylen) break;
        d -= ylen;
        y++;
    }
    UINT m = 1;
    while (m <= 12) {
        int64_t mlen = (int64_t)hijri_days_in_month(y, m);
        if (d < mlen) break;
        d -= mlen;
        m++;
    }
    hy = y;
    hm = m;
    hd = (UINT)(d + 1);
    return hy >= 1 && hy <= 9666;
}

static bool is_supported_calid(DWORD calId)
{
    switch (calId) {
    case CAL_GREGORIAN_K2:
    case CAL_GREGORIAN_US_K2:
    case CAL_JAPAN_K2:
    case CAL_TAIWAN_K2:
    case CAL_KOREA_K2:
    case CAL_HIJRI_K2:
    case CAL_THAI_K2:
    case CAL_GREGORIAN_ME_FRENCH_K2:
    case CAL_GREGORIAN_ARABIC_K2:
    case CAL_GREGORIAN_XLIT_ENGLISH_K2:
    case CAL_GREGORIAN_XLIT_FRENCH_K2:
    case CAL_UMALQURA_K2:
        return true;
    default:
        return false;
    }
}

static bool is_greg_like_calid(DWORD calId)
{
    return calId == CAL_GREGORIAN_K2 || calId == CAL_GREGORIAN_US_K2
        || calId == CAL_GREGORIAN_ME_FRENCH_K2 || calId == CAL_GREGORIAN_ARABIC_K2
        || calId == CAL_GREGORIAN_XLIT_ENGLISH_K2 || calId == CAL_GREGORIAN_XLIT_FRENCH_K2;
}

static WINAPI bool cal_to_greg_year(DWORD calId, UINT year, UINT era, int &gy)
{
    if (is_greg_like_calid(calId)) {
        if (era != 1 || year < 1 || year > 9999) return false;
        gy = (int)year;
        return true;
    }
    if (calId == CAL_JAPAN_K2) {
        if (era < 1 || era > kJapanEraCount || year < 1) return false;
        const JapanEra &e = kJapanEras[era - 1];
        UINT max_y = (UINT)(e.end_y - e.start_y + 1);
        if (year > max_y) return false;
        gy = e.start_y + (int)(year - 1u);
        return true;
    }
    if (calId == CAL_TAIWAN_K2) {
        if (era != 1 || year < 1 || year > 8088) return false;
        gy = (int)year + 1911;
        return true;
    }
    if (calId == CAL_KOREA_K2) {
        if (era != 1 || year < 2334 || year > 12332) return false;
        gy = (int)year - 2333;
        return true;
    }
    if (calId == CAL_THAI_K2) {
        if (era != 1 || year < 544 || year > 10542) return false;
        gy = (int)year - 543;
        return true;
    }
    return false;
}

static WINAPI TT_NOSP bool cal_is_leap_year(DWORD calId, UINT year, UINT era, bool &out)
{
    if (!is_supported_calid(calId)) return false;
    if (calId == CAL_HIJRI_K2 || calId == CAL_UMALQURA_K2) {
        if (era != 1 || year < 1 || year > 9666) return false;
        out = is_hijri_leap(year);
        return true;
    }
    int gy = 0;
    if (!cal_to_greg_year(calId, year, era, gy)) return false;
    out = is_greg_leap(gy);
    return true;
}

static UINT cal_months_in_year(DWORD calId, UINT year, UINT era)
{
    bool dummy = false;
    if (!cal_is_leap_year(calId, year, era, dummy)) return 0;
    return 12u;
}

static UINT cal_days_in_month(DWORD calId, UINT month, UINT year, UINT era)
{
    if (!is_supported_calid(calId) || month < 1 || month > 12) return 0;
    if (calId == CAL_HIJRI_K2 || calId == CAL_UMALQURA_K2) {
        if (era != 1 || year < 1 || year > 9666) return 0;
        return hijri_days_in_month(year, month);
    }
    int gy = 0;
    if (!cal_to_greg_year(calId, year, era, gy)) return 0;
    return greg_days_in_month(gy, month);
}

static bool cal_supported_rd_range(DWORD calId, int64_t &min_rd, int64_t &max_rd)
{
    if (!is_supported_calid(calId)) return false;
    max_rd = greg_to_rd(9999, 12, 31);
    if (calId == CAL_JAPAN_K2) {
        min_rd = greg_to_rd(1868, 9, 8);
    } else if (calId == CAL_TAIWAN_K2) {
        min_rd = greg_to_rd(1912, 1, 1);
    } else if (calId == CAL_HIJRI_K2 || calId == CAL_UMALQURA_K2) {
        min_rd = kHijriEpochRD;
        max_rd = hijri_to_rd(9666, 4, 3);
        int64_t gmax = greg_to_rd(9999, 12, 31);
        if (max_rd > gmax) max_rd = gmax;
    } else {
        min_rd = greg_to_rd(1, 1, 1);
    }
    return true;
}

static WINAPI TT_NOSP bool cal_date_to_rd(const CALDATETIME_K2 &dt, int64_t &rd_out)
{
    if (!is_supported_calid(dt.CalId)) return false;
    if (dt.Hour > 23 || dt.Minute > 59 || dt.Second > 59 || dt.Tick > 9999999u) return false;
    UINT dim = cal_days_in_month(dt.CalId, dt.Month, dt.Year, dt.Era);
    if (dim == 0 || dt.Day < 1 || dt.Day > dim) return false;

    int64_t rd = 0;
    if (dt.CalId == CAL_HIJRI_K2 || dt.CalId == CAL_UMALQURA_K2) {
        rd = hijri_to_rd(dt.Year, dt.Month, dt.Day);
    } else {
        int gy = 0;
        if (!cal_to_greg_year(dt.CalId, dt.Year, dt.Era, gy)) return false;
        rd = greg_to_rd(gy, dt.Month, dt.Day);
        if (dt.CalId == CAL_JAPAN_K2) {
            const JapanEra &e = kJapanEras[dt.Era - 1];
            int64_t lo = greg_to_rd(e.start_y, (unsigned)e.start_m, (unsigned)e.start_d);
            int64_t hi = greg_to_rd(e.end_y, (unsigned)e.end_m, (unsigned)e.end_d);
            if (rd < lo || rd > hi) return false;
        }
    }
    int64_t min_rd = 0, max_rd = 0;
    if (!cal_supported_rd_range(dt.CalId, min_rd, max_rd)) return false;
    if (rd < min_rd || rd > max_rd) return false;
    rd_out = rd;
    return true;
}

static bool rd_to_cal_date(int64_t rd, DWORD calId, CALDATETIME_K2 &dt)
{
    int64_t min_rd = 0, max_rd = 0;
    if (!cal_supported_rd_range(calId, min_rd, max_rd)) return false;
    if (rd < min_rd || rd > max_rd) return false;

    dt.CalId = calId;
    dt.DayOfWeek = rd_to_dow(rd);

    if (calId == CAL_HIJRI_K2 || calId == CAL_UMALQURA_K2) {
        UINT hy = 0, hm = 0, hd = 0;
        if (!rd_to_hijri(rd, hy, hm, hd)) return false;
        dt.Era = 1;
        dt.Year = hy;
        dt.Month = hm;
        dt.Day = hd;
        return true;
    }

    int gy = 0;
    unsigned gm = 0, gd = 0;
    rd_to_greg(rd, gy, gm, gd);
    dt.Month = gm;
    dt.Day = gd;

    if (calId == CAL_JAPAN_K2) {
        for (UINT i = kJapanEraCount; i > 0; i--) {
            const JapanEra &e = kJapanEras[i - 1];
            int64_t lo = greg_to_rd(e.start_y, (unsigned)e.start_m, (unsigned)e.start_d);
            if (rd >= lo) {
                dt.Era = e.era;
                dt.Year = (UINT)(gy - e.start_y + 1);
                return true;
            }
        }
        return false;
    }
    dt.Era = 1;
    if (calId == CAL_TAIWAN_K2) dt.Year = (UINT)(gy - 1911);
    else if (calId == CAL_KOREA_K2) dt.Year = (UINT)(gy + 2333);
    else if (calId == CAL_THAI_K2) dt.Year = (UINT)(gy + 543);
    else dt.Year = (UINT)gy;
    return true;
}

static int format_cal_date_impl(const tt_nls_locale *loc, DWORD dwFlags,
                                const CALDATETIME_K2 *lpCalDateTime,
                                const WCHAR *lpFormat, WCHAR *lpDateStr, int cchDate)
{
    if (!loc || !lpCalDateTime) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0;
    }
    constexpr DWORD kStyleFlags = DATE_SHORTDATE_K2 | DATE_LONGDATE_K2 | DATE_YEARMONTH_K2 | DATE_MONTHDAY_K2;
    constexpr DWORD kAllowedFlags = kStyleFlags | DATE_LTRREADING_K2 | DATE_RTLREADING_K2 | DATE_AUTOLAYOUT_K2
                                  | LOCALE_NOUSEROVERRIDE_K2 | LOCALE_USE_CP_ACP_K2;
    if (dwFlags & ~kAllowedFlags) {
        tt_set_last_error(ERR_INVALID_FLAGS_K2);
        return 0;
    }
    if (lpFormat && (dwFlags & kStyleFlags)) {
        tt_set_last_error(ERR_INVALID_FLAGS_K2);
        return 0;
    }
    if (cchDate < 0 || (cchDate > 0 && !lpDateStr)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0;
    }
    if (cchDate > 0 && !tt_probe_write(lpDateStr, (size_t)cchDate * sizeof(WCHAR))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return 0;
    }

    CALDATETIME_K2 dt = {};
    if (!tt_probe_read_val(lpCalDateTime, &dt)) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return 0;
    }
    int64_t rd = 0;
    if (!cal_date_to_rd(dt, rd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0;
    }
    UINT dow = rd_to_dow(rd);

    std::u16string fmt;
    if (lpFormat) {
        if (!tt_peek_guest_wstr(lpFormat, fmt)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return 0;
        }
    } else {
        DWORD lctype = 0x1Fu; /* LOCALE_SSHORTDATE */
        if (dwFlags & DATE_LONGDATE_K2) lctype = 0x20u;
        else if (dwFlags & DATE_YEARMONTH_K2) lctype = 0x1006u;
        else if (dwFlags & DATE_MONTHDAY_K2) lctype = 0x78u;
        const WCHAR *def = tt_nls_str(loc, lctype);
        if (def && def[0]) fmt.assign((const char16_t *)def);
        else fmt = u"M/d/yyyy";
    }

    static const char *const kHijriMonths[12] = {
        "Muharram", "Safar", "Rabi' al-Awwal", "Rabi' al-Thani",
        "Jumada al-Ula", "Jumada al-Akhirah", "Rajab", "Sha'ban",
        "Ramadan", "Shawwal", "Dhu al-Qi'dah", "Dhu al-Hijjah"
    };

    std::u16string out;
    out.reserve(fmt.size() + 32);
    for (size_t i = 0; i < fmt.size(); ) {
        char16_t c = fmt[i];
        if (c == '\'') {
            i++;
            while (i < fmt.size()) {
                if (fmt[i] == '\'') {
                    i++;
                    if (i < fmt.size() && fmt[i] == '\'') { out.push_back('\''); i++; continue; }
                    break;
                }
                out.push_back(fmt[i++]);
            }
            continue;
        }
        size_t j = i;
        while (j < fmt.size() && fmt[j] == c) j++;
        int n = (int)(j - i);

        if (c == 'g') {
            const char *era_name = "A.D.";
            if (dt.CalId == CAL_JAPAN_K2 && dt.Era >= 1 && dt.Era <= kJapanEraCount)
                era_name = kJapanEras[dt.Era - 1].name;
            else if (dt.CalId == CAL_TAIWAN_K2) era_name = "Minguo";
            else if (dt.CalId == CAL_THAI_K2) era_name = "B.E.";
            else if (dt.CalId == CAL_KOREA_K2) era_name = "Tangun";
            else if (dt.CalId == CAL_HIJRI_K2 || dt.CalId == CAL_UMALQURA_K2) era_name = "A.H.";
            append_u16_ascii(out, era_name);
            i = j;
        } else if (c == 'y') {
            if (n == 1) append_u16_uint(out, dt.Year % 100u, 1);
            else if (n == 2) append_u16_uint(out, dt.Year % 100u, 2);
            else append_u16_uint(out, dt.Year, n >= 5 ? 5 : 4);
            i = j;
        } else if (c == 'M') {
            if (n == 1) append_u16_uint(out, dt.Month, 1);
            else if (n == 2) append_u16_uint(out, dt.Month, 2);
            else if (dt.CalId == CAL_HIJRI_K2 || dt.CalId == CAL_UMALQURA_K2) {
                const char *mn = kHijriMonths[(dt.Month - 1) % 12];
                if (n == 3) {
                    for (int k = 0; k < 3 && mn[k]; k++) out.push_back((char16_t)(unsigned char)mn[k]);
                } else {
                    append_u16_ascii(out, mn);
                }
            } else {
                const WCHAR *mn = tt_nls_month(loc, (int)(dt.Month - 1), n == 3);
                if (mn && mn[0]) out.append((const char16_t *)mn);
                else append_u16_uint(out, dt.Month, 2);
            }
            i = j;
        } else if (c == 'd') {
            if (n == 1) append_u16_uint(out, dt.Day, 1);
            else if (n == 2) append_u16_uint(out, dt.Day, 2);
            else {
                const WCHAR *dn = tt_nls_day(loc, (int)dow, n == 3);
                if (dn && dn[0]) out.append((const char16_t *)dn);
                else append_u16_uint(out, dt.Day, 2);
            }
            i = j;
        } else {
            out.push_back(c);
            i++;
        }
    }

    int need = (int)out.size() + 1;
    if (cchDate == 0) return need;
    if (cchDate < need) {
        tt_set_last_error(ERR_INSUFFICIENT_BUFFER_K2);
        return 0;
    }
    if (!out.empty()) memcpy(lpDateStr, out.data(), out.size() * sizeof(WCHAR));
    lpDateStr[out.size()] = 0;
    return need;
}

/* ==================================================================
 * Group 2B: UAW (Unaligned Wide String) helpers
 * ================================================================== */

static bool uaw_read_u16(const uint8_t *p, WCHAR *out)
{
    if (!tt_probe_read(p, 2)) return false;
    memcpy(out, p, 2);
    return true;
}

static inline size_t uaw_max_chars(const void *p)
{
    size_t avail = UINTPTR_MAX - (uintptr_t)p;
    return avail >= 1u ? ((avail - 1u) / 2u + 1u) : 0u;
}

static bool uaw_read_str(const void *p, size_t max_chars, std::u16string &out)
{
    if (!p) return false;
    const uint8_t *b = (const uint8_t *)p;
    size_t lim = std::min(max_chars, uaw_max_chars(b));
    out.clear();
    for (size_t i = 0; i < lim; i++) {
        WCHAR ch = 0;
        if (!uaw_read_u16(b + i * 2u, &ch)) return false;
        if (ch == 0) return true;
        if (out.size() == out.capacity() && !tt::try_str_reserve(out, out.size() + 1u)) return false;
        out.push_back((char16_t)ch);
    }
    return false;
}

/* ==================================================================
 * Group 2C: Sort Handle Table, Console NLS Mode, Daylight Flag
 * ================================================================== */

constexpr uintptr_t SORT_HANDLE_TAG_K2 = 0x53540000u; /* 'ST' */

struct SortHandleSlot {
    HANDLE handle = nullptr;
    const tt_nls_locale *loc = nullptr;
    DWORD flags = 0;
};

pthread_mutex_t g_sort_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, SortHandleSlot> g_sort_slots;
uintptr_t g_next_sort_handle = SORT_HANDLE_TAG_K2 + 1u;

pthread_mutex_t g_console_nls_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<const void *, DWORD> g_console_nls_modes;

extern "C" void tt_console_nls_destroy(const void *key)
{
    if (!key) return;
    tt::SysvScopedLock l(g_console_nls_lock);
    g_console_nls_modes.erase(key);
}

static const void *console_nls_key(HANDLE hConsole, tt::Ref &pin)
{
    tt_object *co = nullptr;
    if (tt_console_buffer_kind_ref(hConsole, &co) != 0 && co) {
        pin = tt::Ref(co);
        return co->u.custom.data ? co->u.custom.data : (const void *)co;
    }
    if (tt_console_tty_kind(hConsole) != 0) {
        pin = tt::handle(hConsole, TT_OBJ_FILE);
        return pin ? (const void *)pin.get() : (const void *)hConsole;
    }
    return nullptr;
}

std::atomic<DWORD> g_daylight_flag{0};

/* ==================================================================
 * Group 3: Heap Tag Table (guest-heap-backed names) & Heap Flags
 * ================================================================== */

/* Genuine Win32 14-bit heap tag index limit: HeapCreateTagsW returns first_index << 18 in DWORD */
constexpr size_t MAX_WIN32_HEAP_TAG_INDEX = 0x3FFFu;

struct HeapTagEntry {
    WCHAR *guest_name = nullptr; /* allocated via tt_heap_alloc(25 * 2) */
    ULONG  allocs = 0;
    ULONG  frees = 0;
    SIZE_T bytes = 0;
};

struct HeapTagState {
    std::vector<HeapTagEntry> tags;
};

pthread_mutex_t g_heap_k2_lock = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t g_vbuf_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<HANDLE, HeapTagState> g_heap_tags_k2;
std::unordered_map<HANDLE, DWORD> g_heap_flags_k2;

static bool validate_heap_handle(HANDLE hHeap)
{
    if (!hHeap) return false;
    static void *s_val;
    auto val = ntdll_fn<BOOLEAN (WINAPI *)(HANDLE, ULONG, const void *)>(&s_val, "RtlValidateHeap");
    return val && val(hHeap, 0, nullptr) != 0;
}

/* ==================================================================
 * Group 4: Alternate Computer Names Store & ComPlus Status
 * ================================================================== */

pthread_mutex_t g_comp_names_lock = PTHREAD_MUTEX_INITIALIZER;
bool g_comp_names_init = false;
std::u16string g_primary_comp_name;
std::vector<std::u16string> g_alt_comp_names;

std::atomic<ULONG> g_complus_status{TT_64 ? 1u : 0u};

static bool ensure_comp_names_init_locked()
{
    if (g_comp_names_init) return true;
    std::string host = tt_fp::dns_host_name();
    if (host.empty()) host = tt_fp::computer_name();
    if (host.empty()) host = "TITANIA";
    g_primary_comp_name.clear();
    if (!tt::try_str_reserve(g_primary_comp_name, host.size())) return false;
    for (char c : host) g_primary_comp_name.push_back((char16_t)(unsigned char)c);
    g_comp_names_init = true;
    return true;
}

static bool valid_computer_name_str(const std::u16string &s)
{
    if (s.empty() || s.size() > 255) return false;
    for (char16_t c : s) {
        if (c < 0x20 || c == ' ' || c == '\\' || c == '/' || c == ':' || c == '*'
            || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            return false;
    }
    return true;
}

static DWORD add_alt_comp_name_impl(const std::u16string &name, ULONG ulFlags)
{
    if (ulFlags != 0 || !valid_computer_name_str(name)) return ERR_INVALID_PARAMETER_K2;
    std::u16string copy;
    if (!tt::try_str_reserve(copy, name.size())) return ERR_NOT_ENOUGH_MEMORY_K2;
    copy.assign(name);
    tt::SysvScopedLock l(g_comp_names_lock);
    if (!ensure_comp_names_init_locked()) return ERR_NOT_ENOUGH_MEMORY_K2;
    if (u16_ieq(g_primary_comp_name, copy)) return ERR_ALREADY_EXISTS_K2;
    for (const auto &e : g_alt_comp_names) {
        if (u16_ieq(e, copy)) return ERR_ALREADY_EXISTS_K2;
    }
    if (!tt::try_vec_grow(g_alt_comp_names, g_alt_comp_names.size() + 1u))
        return ERR_NOT_ENOUGH_MEMORY_K2;
    g_alt_comp_names.push_back(std::move(copy));
    return ERR_SUCCESS_K2;
}

static DWORD remove_alt_comp_name_impl(const std::u16string &name, ULONG ulFlags)
{
    if (ulFlags != 0 || name.empty() || name.size() > 255) return ERR_INVALID_PARAMETER_K2;
    tt::SysvScopedLock l(g_comp_names_lock);
    if (!ensure_comp_names_init_locked()) return ERR_NOT_ENOUGH_MEMORY_K2;
    for (auto it = g_alt_comp_names.begin(); it != g_alt_comp_names.end(); ++it) {
        if (u16_ieq(*it, name)) {
            g_alt_comp_names.erase(it);
            return ERR_SUCCESS_K2;
        }
    }
    return ERR_FILE_NOT_FOUND_K2;
}

static DWORD set_primary_comp_name_impl(const std::u16string &name, ULONG ulFlags)
{
    if (ulFlags != 0 || !valid_computer_name_str(name)) return ERR_INVALID_PARAMETER_K2;
    std::u16string copy;
    if (!tt::try_str_reserve(copy, name.size())) return ERR_NOT_ENOUGH_MEMORY_K2;
    copy.assign(name);
    tt::SysvScopedLock l(g_comp_names_lock);
    if (!ensure_comp_names_init_locked()) return ERR_NOT_ENOUGH_MEMORY_K2;
    if (u16_ieq(g_primary_comp_name, copy)) return ERR_SUCCESS_K2;
    /* Promote existing alternate or replace primary */
    for (auto it = g_alt_comp_names.begin(); it != g_alt_comp_names.end(); ++it) {
        if (u16_ieq(*it, copy)) {
            std::swap(g_primary_comp_name, *it);
            return ERR_SUCCESS_K2;
        }
    }
    g_primary_comp_name = std::move(copy);
    return ERR_SUCCESS_K2;
}

static DWORD collect_comp_names(int nameType, ULONG ulFlags, std::vector<std::u16string> &out)
{
    if (ulFlags != 0 || nameType < 0 || nameType > 2) return ERR_INVALID_PARAMETER_K2;
    tt::SysvScopedLock l(g_comp_names_lock);
    if (!ensure_comp_names_init_locked()) return ERR_NOT_ENOUGH_MEMORY_K2;
    out.clear();
    size_t want = (nameType == 0 || nameType == 2 ? 1u : 0u) +
                  (nameType == 1 || nameType == 2 ? g_alt_comp_names.size() : 0u);
    if (!tt::try_vec_grow(out, want)) return ERR_NOT_ENOUGH_MEMORY_K2;
    auto push_copy = [&](const std::u16string &s) -> bool {
        std::u16string c;
        if (!tt::try_str_reserve(c, s.size())) return false;
        c.assign(s);
        out.push_back(std::move(c));
        return true;
    };
    if ((nameType == 0 || nameType == 2) && !push_copy(g_primary_comp_name)) {
        out.clear();
        return ERR_NOT_ENOUGH_MEMORY_K2;
    }
    if (nameType == 1 || nameType == 2) {
        for (const auto &e : g_alt_comp_names) {
            if (!push_copy(e)) { out.clear(); return ERR_NOT_ENOUGH_MEMORY_K2; }
        }
    }
    return ERR_SUCCESS_K2;
}

} // namespace

/* ==================================================================
 * Exported Functions — Group 1: Documented (3)
 * ================================================================== */

static WINAPI int tt_GetDurationFormat(DWORD Locale, DWORD dwFlags, const SYSTEMTIME_K2 *lpDuration,
                                       ULONGLONG ullDuration, const WCHAR *lpFormat,
                                       WCHAR *lpDurationStr, int cchDuration)
{
    return format_duration_impl(tt_nls_from_lcid(Locale), dwFlags, lpDuration, ullDuration,
                                lpFormat, lpDurationStr, cchDuration);
}

static WINAPI BOOL tt_NotifyUILanguageChange(DWORD dwFlags, const WCHAR *pcwstrNewLanguage,
                                             const WCHAR *pcwstrPreviousLanguage,
                                             DWORD dwReserved, DWORD *pdwStatusRtrn)
{
    if (dwReserved != 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if ((dwFlags & MUI_LANGUAGE_ID_K2) && (dwFlags & MUI_LANGUAGE_NAME_K2)) {
        tt_set_last_error(ERR_INVALID_FLAGS_K2);
        return FALSE;
    }
    constexpr DWORD kAllowedMuiFlags = 0x0FFCu;
    if (dwFlags & ~kAllowedMuiFlags) {
        tt_set_last_error(ERR_INVALID_FLAGS_K2);
        return FALSE;
    }
    if (pcwstrNewLanguage) {
        std::u16string tmp;
        if (!tt_peek_guest_wstr(pcwstrNewLanguage, tmp)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return FALSE;
        }
    }
    if (pcwstrPreviousLanguage) {
        std::u16string tmp;
        if (!tt_peek_guest_wstr(pcwstrPreviousLanguage, tmp)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return FALSE;
        }
    }
    if (pdwStatusRtrn) {
        DWORD zero = 0;
        if (!tt_probe_write_val(pdwStatusRtrn, zero)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return FALSE;
        }
    }
    return TRUE;
}

static CDECL SIZE_T tt_uaw_wcslen(const void *String)
{
    SaveLastError sle;
    if (!String) return 0;
    const uint8_t *b = (const uint8_t *)String;
    SIZE_T lim = (SIZE_T)uaw_max_chars(b);
    SIZE_T len = 0;
    for (; len < lim; len++) {
        WCHAR ch = 0;
        if (!uaw_read_u16(b + len * 2u, &ch)) return 0;
        if (ch == 0) break;
    }
    return len;
}

/* ==================================================================
 * Exported Functions — Group 2: Calendar / NLS / Sort / MUI / Daylight / UAW (40)
 * ================================================================== */

static WINAPI TT_NOSP BOOL tt_IsValidCalDateTime(CALDATETIME_K2 *lpCalDateTime, DWORD calId)
{
    if (!lpCalDateTime) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 dt = {};
    if (!tt_probe_read_val(lpCalDateTime, &dt)) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    if (!is_supported_calid(calId) || dt.CalId != calId) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    int64_t rd = 0;
    if (!cal_date_to_rd(dt, rd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_ConvertCalDateTimeToSystemTime(const CALDATETIME_K2 *lpCalDateTime,
                                                     SYSTEMTIME_K2 *lpSystemTime)
{
    if (!lpCalDateTime || !lpSystemTime) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 dt = {};
    if (!tt_probe_read_val(lpCalDateTime, &dt)) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    if (!tt_probe_write(lpSystemTime, sizeof(SYSTEMTIME_K2))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    int64_t rd = 0;
    if (!cal_date_to_rd(dt, rd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    int gy = 0;
    unsigned gm = 0, gd = 0;
    rd_to_greg(rd, gy, gm, gd);
    SYSTEMTIME_K2 st = {};
    st.wYear         = (WORD)gy;
    st.wMonth        = (WORD)gm;
    st.wDayOfWeek    = (WORD)rd_to_dow(rd);
    st.wDay          = (WORD)gd;
    st.wHour         = (WORD)dt.Hour;
    st.wMinute       = (WORD)dt.Minute;
    st.wSecond       = (WORD)dt.Second;
    st.wMilliseconds = (WORD)(dt.Tick / 10000u);
    memcpy(lpSystemTime, &st, sizeof(st));
    return TRUE;
}

static WINAPI BOOL tt_ConvertSystemTimeToCalDateTime(const SYSTEMTIME_K2 *lpSysTime,
                                                     DWORD calId, CALDATETIME_K2 *lpCalDateTime)
{
    if (!lpSysTime || !lpCalDateTime || !is_supported_calid(calId)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    SYSTEMTIME_K2 st = {};
    if (!tt_probe_read_val(lpSysTime, &st)) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    if (!tt_probe_write(lpCalDateTime, sizeof(CALDATETIME_K2))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    if (st.wYear < 1 || st.wYear > 9999 || st.wMonth < 1 || st.wMonth > 12) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    UINT dim = greg_days_in_month((int)st.wYear, st.wMonth);
    if (st.wDay < 1 || st.wDay > dim || st.wHour > 23 || st.wMinute > 59
        || st.wSecond > 59 || st.wMilliseconds > 999) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    int64_t rd = greg_to_rd((int)st.wYear, st.wMonth, st.wDay);
    CALDATETIME_K2 dt = {};
    if (!rd_to_cal_date(rd, calId, dt)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    dt.Hour   = st.wHour;
    dt.Minute = st.wMinute;
    dt.Second = st.wSecond;
    dt.Tick   = (ULONG)st.wMilliseconds * 10000u;
    memcpy(lpCalDateTime, &dt, sizeof(dt));
    return TRUE;
}

static WINAPI UINT tt_ConvertNLSDayOfWeekToWin32DayOfWeek(UINT nlsDayOfWeek)
{
    if (nlsDayOfWeek > 6u) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0u;
    }
    return (nlsDayOfWeek + 1u) % 7u;
}

static WINAPI TT_NOSP BOOL tt_UpdateCalendarDayOfWeek(CALDATETIME_K2 *lpCalDateTime)
{
    if (!lpCalDateTime) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 dt = {};
    if (!tt_probe_read_val(lpCalDateTime, &dt) || !tt_probe_write(lpCalDateTime, sizeof(dt))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    int64_t rd = 0;
    if (!cal_date_to_rd(dt, rd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    dt.DayOfWeek = rd_to_dow(rd);
    memcpy(lpCalDateTime, &dt, sizeof(dt));
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_CompareCalendarDates(const CALDATETIME_K2 *lpCalDateTime1,
                                           const CALDATETIME_K2 *lpCalDateTime2,
                                           LONG *lpCompareResult)
{
    if (!lpCalDateTime1 || !lpCalDateTime2 || !lpCompareResult) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 dt1 = {}, dt2 = {};
    if (!tt_probe_read_val(lpCalDateTime1, &dt1) || !tt_probe_read_val(lpCalDateTime2, &dt2)
        || !tt_probe_write(lpCompareResult, sizeof(LONG))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    int64_t rd1 = 0, rd2 = 0;
    if (!cal_date_to_rd(dt1, rd1) || !cal_date_to_rd(dt2, rd2)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    int64_t tod1 = (((int64_t)dt1.Hour * 60 + dt1.Minute) * 60 + dt1.Second) * 10000000LL + dt1.Tick;
    int64_t tod2 = (((int64_t)dt2.Hour * 60 + dt2.Minute) * 60 + dt2.Second) * 10000000LL + dt2.Tick;
    LONG cmp = 0;
    if (rd1 < rd2) cmp = -1;
    else if (rd1 > rd2) cmp = 1;
    else if (tod1 < tod2) cmp = -1;
    else if (tod1 > tod2) cmp = 1;
    *lpCompareResult = cmp;
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_GetCalendarDifferenceInDays(const CALDATETIME_K2 *lpCalDateTime1,
                                                  const CALDATETIME_K2 *lpCalDateTime2,
                                                  LONG *lpResult)
{
    if (!lpCalDateTime1 || !lpCalDateTime2 || !lpResult) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 dt1 = {}, dt2 = {};
    if (!tt_probe_read_val(lpCalDateTime1, &dt1) || !tt_probe_read_val(lpCalDateTime2, &dt2)
        || !tt_probe_write(lpResult, sizeof(LONG))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    int64_t rd1 = 0, rd2 = 0;
    if (!cal_date_to_rd(dt1, rd1) || !cal_date_to_rd(dt2, rd2)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    int64_t diff = rd2 - rd1;
    if (diff < INT32_MIN || diff > INT32_MAX) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    *lpResult = (LONG)diff;
    return TRUE;
}

static WINAPI BOOL tt_AdjustCalendarDate(CALDATETIME_K2 *lpCalDateTime, int calUnit, int amount)
{
    if (!lpCalDateTime || calUnit < 0 || calUnit > 8) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 dt = {};
    if (!tt_probe_read_val(lpCalDateTime, &dt) || !tt_probe_write(lpCalDateTime, sizeof(dt))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    int64_t rd = 0;
    if (!cal_date_to_rd(dt, rd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }

    if (amount == 0) {
        dt.DayOfWeek = rd_to_dow(rd);
        memcpy(lpCalDateTime, &dt, sizeof(dt));
        return TRUE;
    }

    if (calUnit == 0) { /* EraUnit */
        int64_t new_era = (int64_t)dt.Era + (int64_t)amount;
        if (dt.CalId != CAL_JAPAN_K2 || new_era < 1 || new_era > (int64_t)kJapanEraCount) {
            tt_set_last_error(ERR_INVALID_PARAMETER_K2);
            return FALSE;
        }
        dt.Era = (UINT)new_era;
        UINT dim = cal_days_in_month(dt.CalId, dt.Month, dt.Year, dt.Era);
        if (dim == 0) { tt_set_last_error(ERR_INVALID_PARAMETER_K2); return FALSE; }
        if (dt.Day > dim) dt.Day = dim;
        if (!cal_date_to_rd(dt, rd)) { tt_set_last_error(ERR_INVALID_PARAMETER_K2); return FALSE; }
        dt.DayOfWeek = rd_to_dow(rd);
        memcpy(lpCalDateTime, &dt, sizeof(dt));
        return TRUE;
    }

    if (calUnit == 1 || calUnit == 2) { /* YearUnit / MonthUnit */
        if (dt.CalId == CAL_JAPAN_K2) {
            /* Convert to Gregorian year/month first so subtracting across era boundaries succeeds */
            int gy = 0;
            if (!cal_to_greg_year(dt.CalId, dt.Year, dt.Era, gy)) {
                tt_set_last_error(ERR_INVALID_PARAMETER_K2);
                return FALSE;
            }
            int64_t gy_new = gy;
            int64_t gm_new = (int64_t)dt.Month;
            if (calUnit == 1) {
                gy_new += (int64_t)amount;
            } else {
                int64_t tm = (gy_new - 1) * 12 + (gm_new - 1) + (int64_t)amount;
                if (tm < 0) { tt_set_last_error(ERR_INVALID_PARAMETER_K2); return FALSE; }
                gy_new = tm / 12 + 1;
                gm_new = tm % 12 + 1;
            }
            if (gy_new < 1 || gy_new > 9999) { tt_set_last_error(ERR_INVALID_PARAMETER_K2); return FALSE; }
            UINT dim = greg_days_in_month((int)gy_new, (UINT)gm_new);
            UINT nd = dt.Day > dim ? dim : dt.Day;
            int64_t new_rd = greg_to_rd(gy_new, (unsigned)gm_new, nd);
            CALDATETIME_K2 res = dt;
            if (!rd_to_cal_date(new_rd, dt.CalId, res)) {
                tt_set_last_error(ERR_INVALID_PARAMETER_K2);
                return FALSE;
            }
            memcpy(lpCalDateTime, &res, sizeof(res));
            return TRUE;
        }
        int64_t new_year = (int64_t)dt.Year;
        int64_t new_month = (int64_t)dt.Month;
        if (calUnit == 1) {
            new_year += (int64_t)amount;
        } else {
            int64_t total_m = (new_year - 1) * 12 + (new_month - 1) + (int64_t)amount;
            if (total_m < 0) { tt_set_last_error(ERR_INVALID_PARAMETER_K2); return FALSE; }
            new_year = total_m / 12 + 1;
            new_month = total_m % 12 + 1;
        }
        if (new_year < 1 || new_year > 100000) {
            tt_set_last_error(ERR_INVALID_PARAMETER_K2);
            return FALSE;
        }
        UINT dim = cal_days_in_month(dt.CalId, (UINT)new_month, (UINT)new_year, dt.Era);
        if (dim == 0) {
            tt_set_last_error(ERR_INVALID_PARAMETER_K2);
            return FALSE;
        }
        dt.Year = (UINT)new_year;
        dt.Month = (UINT)new_month;
        if (dt.Day > dim) dt.Day = dim;
        if (!cal_date_to_rd(dt, rd)) {
            tt_set_last_error(ERR_INVALID_PARAMETER_K2);
            return FALSE;
        }
        dt.DayOfWeek = rd_to_dow(rd);
        memcpy(lpCalDateTime, &dt, sizeof(dt));
        return TRUE;
    }

    /* Week(3), Day(4), Hour(5), Minute(6), Second(7), Tick(8) */
    constexpr int64_t kTicksPerSec  = 10000000LL;
    constexpr int64_t kTicksPerMin  = 60LL * kTicksPerSec;
    constexpr int64_t kTicksPerHour = 60LL * kTicksPerMin;
    constexpr int64_t kTicksPerDay  = 24LL * kTicksPerHour;

    int64_t tod = (int64_t)dt.Hour * kTicksPerHour + (int64_t)dt.Minute * kTicksPerMin
                + (int64_t)dt.Second * kTicksPerSec + (int64_t)dt.Tick;
    int64_t delta_days = 0;
    int64_t delta_ticks = 0;
    switch (calUnit) {
    case 3: delta_days = (int64_t)amount * 7LL; break;
    case 4: delta_days = (int64_t)amount; break;
    case 5: delta_days = (int64_t)amount / 24LL;    delta_ticks = ((int64_t)amount % 24LL) * kTicksPerHour; break;
    case 6: delta_days = (int64_t)amount / 1440LL;  delta_ticks = ((int64_t)amount % 1440LL) * kTicksPerMin; break;
    case 7: delta_days = (int64_t)amount / 86400LL; delta_ticks = ((int64_t)amount % 86400LL) * kTicksPerSec; break;
    case 8: delta_ticks = (int64_t)amount; break;
    default: tt_set_last_error(ERR_INVALID_PARAMETER_K2); return FALSE;
    }

    int64_t new_tod = tod + delta_ticks;
    int64_t carry_days = new_tod / kTicksPerDay;
    new_tod %= kTicksPerDay;
    if (new_tod < 0) { new_tod += kTicksPerDay; carry_days -= 1; }

    int64_t new_rd = rd + delta_days + carry_days;
    CALDATETIME_K2 res = {};
    if (!rd_to_cal_date(new_rd, dt.CalId, res)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    res.Hour   = (UINT)(new_tod / kTicksPerHour); new_tod %= kTicksPerHour;
    res.Minute = (UINT)(new_tod / kTicksPerMin);  new_tod %= kTicksPerMin;
    res.Second = (UINT)(new_tod / kTicksPerSec);  new_tod %= kTicksPerSec;
    res.Tick   = (ULONG)new_tod;
    memcpy(lpCalDateTime, &res, sizeof(res));
    return TRUE;
}

static WINAPI TT_NOSP UINT tt_GetCalendarDaysInMonth(DWORD calId, UINT month, UINT year, UINT era)
{
    UINT d = cal_days_in_month(calId, month, year, era);
    if (d == 0) tt_set_last_error(ERR_INVALID_PARAMETER_K2);
    return d;
}

static WINAPI TT_NOSP UINT tt_GetCalendarMonthsInYear(DWORD calId, UINT year, UINT era)
{
    UINT m = cal_months_in_year(calId, year, era);
    if (m == 0) tt_set_last_error(ERR_INVALID_PARAMETER_K2);
    return m;
}

static WINAPI TT_NOSP BOOL tt_GetCalendarSupportedDateRange(DWORD calId, CALDATETIME_K2 *lpCalMinDateTime,
                                                    CALDATETIME_K2 *lpCalMaxDateTime)
{
    if (!is_supported_calid(calId) || !lpCalMinDateTime || !lpCalMaxDateTime) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if (!tt_probe_write(lpCalMinDateTime, sizeof(CALDATETIME_K2))
        || !tt_probe_write(lpCalMaxDateTime, sizeof(CALDATETIME_K2))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    int64_t min_rd = 0, max_rd = 0;
    if (!cal_supported_rd_range(calId, min_rd, max_rd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 lo = {}, hi = {};
    if (!rd_to_cal_date(min_rd, calId, lo) || !rd_to_cal_date(max_rd, calId, hi)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    hi.Hour = 23; hi.Minute = 59; hi.Second = 59; hi.Tick = 9999999u;
    memcpy(lpCalMinDateTime, &lo, sizeof(lo));
    memcpy(lpCalMaxDateTime, &hi, sizeof(hi));
    return TRUE;
}

static WINAPI BOOL tt_GetCalendarWeekNumber(const CALDATETIME_K2 *lpCalDateTime,
                                            UINT firstDayOfWeek, UINT firstWeekOfYear,
                                            UINT *lpWeekNumber)
{
    if (!lpCalDateTime || !lpWeekNumber || firstDayOfWeek > 6u || firstWeekOfYear > 2u) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    CALDATETIME_K2 dt = {};
    if (!tt_probe_read_val(lpCalDateTime, &dt) || !tt_probe_write(lpWeekNumber, sizeof(UINT))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    int64_t rd = 0;
    if (!cal_date_to_rd(dt, rd)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }

    /* Start of this calendar year */
    auto year_start_rd = [](const CALDATETIME_K2 &d, int64_t &out_rd) -> bool {
        CALDATETIME_K2 j1 = d;
        j1.Month = 1; j1.Day = 1; j1.Hour = 0; j1.Minute = 0; j1.Second = 0; j1.Tick = 0;
        if (cal_date_to_rd(j1, out_rd)) return true;
        if (d.CalId == CAL_JAPAN_K2 && d.Era >= 1 && d.Era <= kJapanEraCount) {
            const JapanEra &e = kJapanEras[d.Era - 1];
            out_rd = greg_to_rd(e.start_y, (unsigned)e.start_m, (unsigned)e.start_d);
            return true;
        }
        int64_t min_rd = 0, max_rd = 0;
        if (!cal_supported_rd_range(d.CalId, min_rd, max_rd)) return false;
        out_rd = min_rd;
        return true;
    };

    int64_t rd_jan1 = 0;
    year_start_rd(dt, rd_jan1);

    int64_t doy = rd - rd_jan1; /* 0-based day of year */
    int jan1_dow = (int)rd_to_dow(rd_jan1);
    int offset = (jan1_dow - (int)firstDayOfWeek + 7) % 7;

    auto prev_year_last_week = [&](bool four_day_rule) -> UINT {
        if (rd_jan1 <= 0) return 52u;
        int64_t prev_end = rd_jan1 - 1;
        CALDATETIME_K2 pe = {};
        if (!rd_to_cal_date(prev_end, dt.CalId, pe)) return 52u;
        int64_t rd_pstart = 0;
        if (!year_start_rd(pe, rd_pstart)) return 52u;
        int64_t pdoy = prev_end - rd_pstart;
        int poff = ((int)rd_to_dow(rd_pstart) - (int)firstDayOfWeek + 7) % 7;
        if (four_day_rule) {
            int dfirst = 7 - poff;
            return (dfirst >= 4) ? (UINT)((pdoy + poff) / 7 + 1)
                                 : (UINT)((pdoy - dfirst) / 7 + 1);
        }
        int pfull = (poff == 0) ? 0 : (7 - poff);
        return (pdoy < pfull) ? 52u : (UINT)((pdoy - pfull) / 7 + 1);
    };

    UINT week = 1;
    if (firstWeekOfYear == 0u) {
        /* FirstDay: week 1 contains Jan 1 */
        week = (UINT)((doy + offset) / 7 + 1);
    } else if (firstWeekOfYear == 1u) {
        /* FirstFullWeek: week 1 begins on first firstDayOfWeek of year */
        int first_full = (offset == 0) ? 0 : (7 - offset);
        if (doy < first_full) {
            week = prev_year_last_week(false);
        } else {
            week = (UINT)((doy - first_full) / 7 + 1);
        }
    } else {
        /* FirstFourDayWeek (ISO 8601 when firstDayOfWeek==1) */
        int days_in_first = 7 - offset;
        if (days_in_first >= 4) {
            week = (UINT)((doy + offset) / 7 + 1);
        } else if (doy < days_in_first) {
            week = prev_year_last_week(true);
        } else {
            week = (UINT)((doy - days_in_first) / 7 + 1);
        }
    }

    *lpWeekNumber = week;
    return TRUE;
}

static WINAPI TT_NOSP BOOL tt_IsCalendarLeapYear(DWORD calId, UINT year, UINT era)
{
    bool leap = false;
    if (!cal_is_leap_year(calId, year, era, leap)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    tt_set_last_error(ERR_SUCCESS_K2);
    return leap ? TRUE : FALSE;
}

static WINAPI TT_NOSP BOOL tt_IsCalendarLeapMonth(DWORD calId, UINT year, UINT month, UINT era)
{
    /* None of the supported solar/lunar calendars here (Gregorian, Japan, Taiwan, Korea, Thai, Hijri)
     * have intercalary leap months, so validate arguments and return FALSE (preserving LastError=0 on valid). */
    UINT months = cal_months_in_year(calId, year, era);
    if (months == 0 || month < 1 || month > months) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    tt_set_last_error(ERR_SUCCESS_K2);
    return FALSE;
}

static WINAPI TT_NOSP BOOL tt_IsCalendarLeapDay(DWORD calId, UINT year, UINT month, UINT day, UINT era)
{
    UINT dim = cal_days_in_month(calId, month, year, era);
    if (dim == 0 || day < 1 || day > dim) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    bool leap = false;
    if (!cal_is_leap_year(calId, year, era, leap)) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    tt_set_last_error(ERR_SUCCESS_K2);
    if (!leap) return FALSE;
    if (calId == CAL_HIJRI_K2 || calId == CAL_UMALQURA_K2) {
        return (month == 12u && day == 30u) ? TRUE : FALSE;
    }
    return (month == 2u && day == 29u) ? TRUE : FALSE;
}

static WINAPI BOOL tt_GetCalendarDateFormat(DWORD Locale, DWORD dwFlags,
                                            const CALDATETIME_K2 *lpCalDateTime,
                                            const WCHAR *lpFormat, WCHAR *lpDateStr, int cchDate)
{
    return format_cal_date_impl(tt_nls_from_lcid(Locale), dwFlags, lpCalDateTime,
                                lpFormat, lpDateStr, cchDate);
}

static WINAPI BOOL tt_GetCalendarDateFormatEx(const WCHAR *lpszLocale, DWORD dwFlags,
                                              const CALDATETIME_K2 *lpCalDateTime,
                                              const WCHAR *lpFormat, WCHAR *lpDateStr, int cchDate)
{
    std::u16string loc_name;
    const tt_nls_locale *loc = nullptr;
    if (lpszLocale) {
        if (!tt_peek_guest_wstr(lpszLocale, loc_name)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return 0;
        }
        loc = tt_nls_from_name((const WCHAR *)loc_name.c_str());
    } else {
        loc = tt_nls_from_name(nullptr);
    }
    return format_cal_date_impl(loc, dwFlags, lpCalDateTime, lpFormat, lpDateStr, cchDate);
}

/* --- NLS / Sort / MUI / Console NLS / Daylight (16) --- */

static WINAPI NTSTATUS tt_CreateNlsSecurityDescriptor(void *pSecurityDescriptor,
                                                     SIZE_T SecurityDescriptorSize,
                                                     ULONG AccessMask)
{
    SaveLastError sle;
    (void)AccessMask;
    constexpr SIZE_T kMinSdSize = TT_64 ? 40u : 20u;
    if (!pSecurityDescriptor) return ST_INVALID_PARAM_K2;
    if (SecurityDescriptorSize < kMinSdSize) return ST_BUFFER_TOO_SMALL_K2;
    if (!tt_probe_write(pSecurityDescriptor, (size_t)SecurityDescriptorSize)) return ST_ACCESS_VIOLATION_K2;
    if (!tt_poke_zero(pSecurityDescriptor, (size_t)SecurityDescriptorSize)) return ST_ACCESS_VIOLATION_K2;
    /* SECURITY_DESCRIPTOR: Revision = 1, Control = 0 (null DACL = full access) */
    uint8_t rev = 1; /* SECURITY_DESCRIPTOR_REVISION */
    if (!tt_poke_copy(pSecurityDescriptor, &rev, sizeof rev)) return ST_ACCESS_VIOLATION_K2;
    return ST_SUCCESS_K2;
}

static WINAPI BOOL tt_GetConsoleNlsMode(HANDLE hConsole, DWORD *lpdwNlsMode)
{
    if (!lpdwNlsMode) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if (!tt_probe_write(lpdwNlsMode, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    tt::Ref pin;
    const void *key = console_nls_key(hConsole, pin);
    if (!key) {
        tt_set_last_error(ERR_INVALID_HANDLE_K2);
        return FALSE;
    }
    DWORD mode = 0u;
    {
        tt::SysvScopedLock l(g_console_nls_lock);
        auto it = g_console_nls_modes.find(key);
        if (it != g_console_nls_modes.end()) mode = it->second;
    }
    *lpdwNlsMode = mode;
    return TRUE;
}

static WINAPI BOOL tt_SetConsoleNlsMode(HANDLE hConsole, DWORD fdwNlsMode)
{
    tt::Ref pin;
    const void *key = console_nls_key(hConsole, pin);
    if (!key) {
        tt_set_last_error(ERR_INVALID_HANDLE_K2);
        return FALSE;
    }
    constexpr DWORD kValidNlsModeMask = 0x001FFFFFu;
    if (fdwNlsMode & ~kValidNlsModeMask) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    {
        tt::SysvScopedLock l(g_console_nls_lock);
        auto it = g_console_nls_modes.find(key);
        if (it != g_console_nls_modes.end()) {
            it->second = fdwNlsMode;
        } else {
            if (!tt::try_hash_insert_probe(g_console_nls_modes)) {
                tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_K2);
                return FALSE;
            }
            g_console_nls_modes.emplace(key, fdwNlsMode);
        }
    }
    return TRUE;
}

static WINAPI DWORD tt_GetDefaultSortkeySize(DWORD *lpDefaultSortkeySize)
{
    SaveLastError sle;
    if (!lpDefaultSortkeySize) return ERR_INVALID_PARAMETER_K2;
    DWORD sz = 0x40000u; /* 65536 * 4 bytes default sortkey table */
    if (!tt_probe_write_val(lpDefaultSortkeySize, sz)) return ERR_NOACCESS_K2;
    return ERR_SUCCESS_K2;
}

static WINAPI DWORD tt_GetLinguistLangSize(DWORD *lpLinguistLangSize)
{
    SaveLastError sle;
    if (!lpLinguistLangSize) return ERR_INVALID_PARAMETER_K2;
    DWORD sz = 0x1000u;
    if (!tt_probe_write_val(lpLinguistLangSize, sz)) return ERR_NOACCESS_K2;
    return ERR_SUCCESS_K2;
}

static WINAPI NTSTATUS tt_GetNlsSectionName(UINT CodePage, UINT Base, ULONG Unknown,
                                            const char *BaseName, char *Result, ULONG ResultSize)
{
    SaveLastError sle;
    (void)Unknown;
    if (!Result || ResultSize == 0) return ST_INVALID_PARAM_K2;
    if (Base == 0) Base = 10u;
    if (Base != 10u && Base != 16u && Base != 8u && Base != 2u) return ST_INVALID_PARAM_K2;

    std::string prefix = "\\NLS\\NlsSectionCP";
    if (BaseName) {
        if (!tt_peek_guest_astr(BaseName, prefix)) return ST_ACCESS_VIOLATION_K2;
    }
    char digits[40];
    int dn = 0;
    UINT v = CodePage;
    do {
        UINT r = v % Base;
        digits[dn++] = (char)(r < 10 ? ('0' + r) : ('A' + (r - 10)));
        v /= Base;
    } while (v > 0 && dn < 36);
    std::string full = prefix;
    for (int i = dn - 1; i >= 0; i--) full.push_back(digits[i]);

    if (full.size() + 1 > (size_t)ResultSize) return ST_BUFFER_TOO_SMALL_K2;
    if (!tt_probe_write(Result, full.size() + 1) ||
        !tt_poke_copy(Result, full.c_str(), full.size() + 1)) return ST_ACCESS_VIOLATION_K2;
    return ST_SUCCESS_K2;
}

static WINAPI BOOL tt_IsValidUILanguage(WORD langid)
{
    if (langid == 0) return FALSE;
    return tt_nls_from_lcid((DWORD)langid) != nullptr ? TRUE : FALSE;
}

static WINAPI int tt_LoadStringBaseW(HINSTANCE hInstance, UINT uID, WCHAR *lpBuffer, int cchBufferMax)
{
    if (!lpBuffer || cchBufferMax < 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0;
    }
    if (cchBufferMax == 0) {
        if (!tt_probe_write(lpBuffer, sizeof(const WCHAR *))) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return 0;
        }
    } else {
        if ((size_t)cchBufferMax > 0x3FFFFFFFu
            || !tt_probe_write(lpBuffer, (size_t)cchBufferMax * sizeof(WCHAR))) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return 0;
        }
    }
    if (uID > 0xFFFFu) {
        if (cchBufferMax > 0) lpBuffer[0] = 0;
        tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
        return 0;
    }

    static void *s_fr, *s_lr, *s_lk, *s_sr;
    auto pFind = k32_fn<HANDLE (WINAPI *)(HMODULE, LPCWSTR, LPCWSTR)>(&s_fr, "FindResourceW");
    auto pLoad = k32_fn<HANDLE (WINAPI *)(HMODULE, HANDLE)>(&s_lr, "LoadResource");
    auto pLock = k32_fn<void *(WINAPI *)(HANDLE)>(&s_lk, "LockResource");
    auto pSize = k32_fn<DWORD (WINAPI *)(HMODULE, HANDLE)>(&s_sr, "SizeofResource");
    if (!pFind || !pLoad || !pLock || !pSize) {
        if (cchBufferMax > 0) lpBuffer[0] = 0;
        tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
        return 0;
    }

    HANDLE hRes = pFind((HMODULE)hInstance, (LPCWSTR)(uintptr_t)((uID >> 4) + 1u), (LPCWSTR)(uintptr_t)6u /* RT_STRING */);
    if (!hRes) {
        if (cchBufferMax > 0) lpBuffer[0] = 0;
        tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
        return 0;
    }
    DWORD res_bytes = pSize((HMODULE)hInstance, hRes);
    HANDLE hData = pLoad((HMODULE)hInstance, hRes);
    const uint8_t *base = hData ? (const uint8_t *)pLock(hData) : nullptr;
    if (!base || res_bytes < 2u || !tt_probe_read(base, res_bytes)) {
        if (cchBufferMax > 0) lpBuffer[0] = 0;
        tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
        return 0;
    }

    /* Walk Pascal length-prefixed UTF-16 entries inside the 16-string block with strict bounds checks */
    size_t off = 0;
    UINT target = uID & 15u;
    WORD slen = 0;
    for (UINT idx = 0; idx <= target; idx++) {
        if (res_bytes - off < 2u) {
            if (cchBufferMax > 0) lpBuffer[0] = 0;
            tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
            return 0;
        }
        memcpy(&slen, base + off, 2u);
        off += 2u;
        size_t entry_bytes = (size_t)slen * 2u;
        if (entry_bytes > res_bytes - off) {
            if (cchBufferMax > 0) lpBuffer[0] = 0;
            tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
            return 0;
        }
        if (idx < target) off += entry_bytes;
    }

    const WCHAR *str_ptr = (const WCHAR *)(base + off);
    if (cchBufferMax == 0) {
        if (slen == 0) {
            const WCHAR *nullp = nullptr;
            memcpy(lpBuffer, &nullp, sizeof(nullp));
            tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
            return 0;
        }
        memcpy(lpBuffer, &str_ptr, sizeof(str_ptr));
        return (int)slen;
    }
    if (slen == 0) {
        lpBuffer[0] = 0;
        tt_set_last_error(ERR_RESOURCE_NOT_FOUND_K2);
        return 0;
    }
    int copy_n = (int)slen;
    if (copy_n > cchBufferMax - 1) copy_n = cchBufferMax - 1;
    if (copy_n > 0) memcpy(lpBuffer, str_ptr, (size_t)copy_n * sizeof(WCHAR));
    lpBuffer[copy_n] = 0;
    return copy_n;
}

static WINAPI NTSTATUS tt_NlsConvertIntegerToString(ULONG Value, ULONG Base, ULONG Paddinglength,
                                                   WCHAR *pResultBuf, ULONG Size)
{
    SaveLastError sle;
    if (!pResultBuf || Size == 0) return ST_INVALID_PARAM_K2;
    if (Base == 0) Base = 10u;
    if (Base != 2u && Base != 8u && Base != 10u && Base != 16u) return ST_INVALID_PARAM_K2;

    char digits[40];
    int dn = 0;
    ULONG v = Value;
    do {
        ULONG r = v % Base;
        digits[dn++] = (char)(r < 10 ? ('0' + r) : ('A' + (r - 10)));
        v /= Base;
    } while (v > 0 && dn < 36);

    ULONG total = (ULONG)dn;
    if (Paddinglength > total) total = Paddinglength;
    if (total >= Size) return ST_BUFFER_TOO_SMALL_K2;
    if ((size_t)total >= SIZE_MAX / sizeof(WCHAR)) return ST_ACCESS_VIOLATION_K2;
    if (!tt_probe_write(pResultBuf, ((size_t)total + 1u) * sizeof(WCHAR))) return ST_ACCESS_VIOLATION_K2;

    ULONG pos = 0;
    while (pos + (ULONG)dn < total) pResultBuf[pos++] = (WCHAR)'0';
    for (int i = dn - 1; i >= 0; i--) pResultBuf[pos++] = (WCHAR)(unsigned char)digits[i];
    pResultBuf[pos] = 0;
    return ST_SUCCESS_K2;
}

static WINAPI BOOL tt_NlsResetProcessLocale(void)
{
    return TRUE;
}

static WINAPI BOOL tt_NotifyNLSUserCache(void)
{
    return TRUE;
}

static WINAPI BOOL tt_SetDaylightFlag(DWORD fDaylight)
{
    g_daylight_flag.store(fDaylight, std::memory_order_release);
    return TRUE;
}

static WINAPI HANDLE tt_SortGetHandle(const WCHAR *lpLocaleName, DWORD dwFlags, void *lpSortVersion)
{
    const tt_nls_locale *loc = nullptr;
    if (lpLocaleName) {
        std::u16string name;
        if (!tt_peek_guest_wstr(lpLocaleName, name)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return nullptr;
        }
        loc = tt_nls_from_name((const WCHAR *)name.c_str());
    } else {
        loc = tt_nls_user();
    }
    if (!loc) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return nullptr;
    }
    if (lpSortVersion) {
        DWORD sz = 0;
        if (!tt_probe_read_val((const DWORD *)lpSortVersion, &sz)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return nullptr;
        }
    }

    tt::SysvScopedLock l(g_sort_lock);
    if (!tt::try_hash_insert_probe(g_sort_slots)) {
        tt_set_last_error(ERR_OUTOFMEMORY_K2);
        return nullptr;
    }
    uintptr_t raw = 0;
    do {
        raw = g_next_sort_handle++;
        if (!raw) raw = g_next_sort_handle++;
    } while (g_sort_slots.count(raw));
    HANDLE h = (HANDLE)raw;
    g_sort_slots.emplace(raw, SortHandleSlot{ h, loc, dwFlags });
    return h;
}

static WINAPI BOOL tt_SortCloseHandle(HANDLE hSortHandle)
{
    uintptr_t raw = (uintptr_t)hSortHandle;
    if (!raw) {
        tt_set_last_error(ERR_INVALID_HANDLE_K2);
        return FALSE;
    }
    tt::SysvScopedLock l(g_sort_lock);
    auto it = g_sort_slots.find(raw);
    if (it == g_sort_slots.end()) {
        tt_set_last_error(ERR_INVALID_HANDLE_K2);
        return FALSE;
    }
    g_sort_slots.erase(it);
    return TRUE;
}

static WINAPI BOOL tt_ValidateLCType(const void *pLocHashNode, DWORD LCType,
                                     WCHAR **ppLCData, WCHAR **ppEnd)
{
    (void)pLocHashNode;
    if (ppLCData && !tt_probe_write_val(ppLCData, (WCHAR *)nullptr)) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    if (ppEnd && !tt_probe_write_val(ppEnd, (WCHAR *)nullptr)) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    DWORD base = LCType & 0xFFFFu;
    bool valid = (base >= 0x0001u && base <= 0x007Fu) || (base >= 0x1001u && base <= 0x101Fu);
    if (!valid) {
        tt_set_last_error(ERR_INVALID_FLAGS_K2);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_ValidateLocale(DWORD Locale)
{
    const tt_nls_locale *loc = tt_nls_from_lcid(Locale);
    if (!loc) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return 0u;
    }
    DWORD resolved = tt_nls_lcid(loc);
    return resolved ? resolved : 0x0409u;
}

/* --- UAW unaligned wide-string APIs (7 more; uaw_wcslen above) --- */

static WINAPI int tt_uaw_lstrcmpW(const void *String1, const void *String2)
{
    SaveLastError sle;
    if (!String1 && !String2) return 0;
    if (!String1) return -1;
    if (!String2) return 1;
    std::u16string a, b;
    if (!uaw_read_str(String1, (size_t)INT_MAX, a) || !uaw_read_str(String2, (size_t)INT_MAX, b)) return 0;
    int r = tt_nls_compare(tt_nls_user(), 0, (const WCHAR *)a.data(), (int)a.size(),
                           (const WCHAR *)b.data(), (int)b.size());
    return r ? (r - 2) : 0;
}

static WINAPI int tt_uaw_lstrcmpiW(const void *String1, const void *String2)
{
    SaveLastError sle;
    if (!String1 && !String2) return 0;
    if (!String1) return -1;
    if (!String2) return 1;
    std::u16string a, b;
    if (!uaw_read_str(String1, (size_t)INT_MAX, a) || !uaw_read_str(String2, (size_t)INT_MAX, b)) return 0;
    int r = tt_nls_compare(tt_nls_user(), 1u /* NORM_IGNORECASE */, (const WCHAR *)a.data(), (int)a.size(),
                           (const WCHAR *)b.data(), (int)b.size());
    return r ? (r - 2) : 0;
}

static WINAPI int tt_uaw_lstrlenW(const void *String)
{
    SaveLastError sle;
    if (!String) return 0;
    const uint8_t *b = (const uint8_t *)String;
    size_t lim = std::min((size_t)INT_MAX, uaw_max_chars(b));
    int len = 0;
    for (; (size_t)len < lim; len++) {
        WCHAR ch = 0;
        if (!uaw_read_u16(b + (size_t)len * 2u, &ch)) return 0;
        if (ch == 0) break;
    }
    return len;
}

static CDECL void *tt_uaw_wcschr(const void *String, WCHAR Character)
{
    SaveLastError sle;
    if (!String) return nullptr;
    const uint8_t *b = (const uint8_t *)String;
    for (size_t i = 0, lim = uaw_max_chars(b); i < lim; i++) {
        WCHAR ch = 0;
        if (!uaw_read_u16(b + i * 2u, &ch)) return nullptr;
        if (ch == Character) return (void *)(b + i * 2u);
        if (ch == 0) break;
    }
    return nullptr;
}

static CDECL void *tt_uaw_wcscpy(void *Destination, const void *Source)
{
    SaveLastError sle;
    if (!Destination || !Source) return nullptr;
    std::u16string src;
    if (!uaw_read_str(Source, SIZE_MAX / 2u - 1u, src)) return nullptr;
    size_t bytes = (src.size() + 1u) * 2u;
    if (!tt_probe_write(Destination, bytes) || !tt_poke_copy(Destination, src.c_str(), bytes)) return nullptr;
    return Destination;
}

static CDECL int tt_uaw_wcsicmp(const void *String1, const void *String2)
{
    SaveLastError sle;
    if (!String1 && !String2) return 0;
    if (!String1) return -1;
    if (!String2) return 1;
    const uint8_t *a = (const uint8_t *)String1;
    const uint8_t *b = (const uint8_t *)String2;
    for (size_t i = 0, lim = std::min(uaw_max_chars(a), uaw_max_chars(b)); i < lim; i++) {
        WCHAR ca = 0, cb = 0;
        if (!uaw_read_u16(a + i * 2u, &ca) || !uaw_read_u16(b + i * 2u, &cb)) return 0;
        WCHAR la = fold_lower_u16(ca);
        WCHAR lb = fold_lower_u16(cb);
        if (la != lb) return (int)la - (int)lb;
        if (ca == 0) return 0;
    }
    return 0;
}

static CDECL void *tt_uaw_wcsrchr(const void *String, WCHAR Character)
{
    SaveLastError sle;
    if (!String) return nullptr;
    const uint8_t *b = (const uint8_t *)String;
    void *last = nullptr;
    for (size_t i = 0, lim = uaw_max_chars(b); i < lim; i++) {
        WCHAR ch = 0;
        if (!uaw_read_u16(b + i * 2u, &ch)) return nullptr;
        if (ch == Character) last = (void *)(b + i * 2u);
        if (ch == 0) break;
    }
    return last;
}

/* ==================================================================
 * Exported Functions — Group 3: Heap & VirtualBuffer (10)
 * ================================================================== */

static WINAPI BOOL tt_CreateVirtualBuffer(VIRTUAL_BUFFER_K2 *Buffer, SIZE_T CommitSize, SIZE_T ReserveSize)
{
    if (!Buffer) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if (!tt_probe_write(Buffer, sizeof(VIRTUAL_BUFFER_K2))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    constexpr SIZE_T kPage = 4096u;
    if (CommitSize > SIZE_MAX - (kPage - 1u) || ReserveSize > SIZE_MAX - (kPage - 1u)) {
        tt_set_last_error(ERR_NOT_ENOUGH_MEMORY_K2);
        return FALSE;
    }
    SIZE_T commit = CommitSize ? ((CommitSize + kPage - 1u) & ~(kPage - 1u)) : 0u;
    SIZE_T reserve = ReserveSize ? ((ReserveSize + kPage - 1u) & ~(kPage - 1u)) : (commit ? commit : 65536u);
    if (reserve < commit) reserve = commit;
    if (reserve == 0) reserve = kPage;

    DWORD err = 0;
    void *base = tt_virtual_alloc(nullptr, reserve, MEM_RESERVE_K2, PAGE_RW_K2, &err);
    if (!base) {
        tt_set_last_error(err ? err : ERR_NOT_ENOUGH_MEMORY_K2);
        return FALSE;
    }
    if (commit > 0) {
        void *c = tt_virtual_alloc(base, commit, MEM_COMMIT_K2, PAGE_RW_K2, &err);
        if (!c) {
            tt_virtual_free(base, 0, MEM_RELEASE_K2);
            tt_set_last_error(err ? err : ERR_NOT_ENOUGH_MEMORY_K2);
            return FALSE;
        }
    }

    VIRTUAL_BUFFER_K2 vb = {};
    vb.Base         = base;
    vb.PageSize     = (ULONG)kPage;
    vb.CommitLimit  = (uint8_t *)base + commit;
    vb.ReserveLimit = (uint8_t *)base + reserve;
    if (!tt_poke_copy(Buffer, &vb, sizeof(vb))) {
        tt_virtual_free(base, 0, MEM_RELEASE_K2);
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_ExtendVirtualBuffer(VIRTUAL_BUFFER_K2 *Buffer, void *Address)
{
    if (!Buffer) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    VIRTUAL_BUFFER_K2 vb = {};
    if (!tt_probe_read_val(Buffer, &vb) || !tt_probe_write(Buffer, sizeof(vb))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    uintptr_t base = (uintptr_t)vb.Base;
    uintptr_t clim = (uintptr_t)vb.CommitLimit;
    uintptr_t rlim = (uintptr_t)vb.ReserveLimit;
    uintptr_t addr = (uintptr_t)Address;
    if (!base || vb.PageSize != 4096u || clim < base || rlim < clim || addr < base || addr >= rlim
        || addr > UINTPTR_MAX - 4096u) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if (addr < clim) return TRUE; /* already committed */

    uintptr_t new_clim = (addr + 1u + 4095u) & ~(uintptr_t)4095u;
    if (new_clim > rlim) new_clim = rlim;
    SIZE_T delta = (SIZE_T)(new_clim - clim);
    DWORD err = 0;
    if (!tt_virtual_alloc((void *)clim, delta, MEM_COMMIT_K2, PAGE_RW_K2, &err)) {
        tt_set_last_error(err ? err : ERR_NOT_ENOUGH_MEMORY_K2);
        return FALSE;
    }
    vb.CommitLimit = (void *)new_clim;
    memcpy(Buffer, &vb, sizeof(vb));
    return TRUE;
}

static WINAPI BOOL tt_TrimVirtualBuffer(VIRTUAL_BUFFER_K2 *Buffer)
{
    if (!Buffer) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    VIRTUAL_BUFFER_K2 vb = {};
    if (!tt_probe_read_val(Buffer, &vb) || !tt_probe_write(Buffer, sizeof(vb))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    uintptr_t base = (uintptr_t)vb.Base;
    uintptr_t clim = (uintptr_t)vb.CommitLimit;
    uintptr_t rlim = (uintptr_t)vb.ReserveLimit;
    if (!base || vb.PageSize != 4096u || clim < base || rlim < clim) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if (clim > base) {
        NTSTATUS st = tt_virtual_free(vb.Base, (SIZE_T)(clim - base), MEM_DECOMMIT_K2);
        if (st < 0) {
            tt_set_last_nt_error(st);
            return FALSE;
        }
        vb.CommitLimit = vb.Base;
        memcpy(Buffer, &vb, sizeof(vb));
    }
    return TRUE;
}

static WINAPI BOOL tt_FreeVirtualBuffer(VIRTUAL_BUFFER_K2 *Buffer)
{
    if (!Buffer) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    VIRTUAL_BUFFER_K2 vb = {};
    bool overlaps = false;
    {
        tt::SysvScopedLock l(g_vbuf_lock);
        if (!tt_peek_copy(&vb, Buffer, sizeof(vb))) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return FALSE;
        }
        if (!vb.Base) {
            tt_set_last_error(ERR_INVALID_PARAMETER_K2);
            return FALSE;
        }
        uintptr_t buf_lo = (uintptr_t)Buffer;
        uintptr_t buf_hi = buf_lo + sizeof(vb);
        uintptr_t reg_lo = (uintptr_t)vb.Base;
        uintptr_t reg_hi = (uintptr_t)vb.ReserveLimit;
        overlaps = (reg_hi > reg_lo) && (buf_lo < reg_hi && buf_hi > reg_lo);
        /* Claim and clear Buffer BEFORE releasing vb.Base to prevent both double-free TOCTOU
         * and post-MEM_RELEASE SIGSEGV when Buffer resides inside [Base, ReserveLimit). */
        VIRTUAL_BUFFER_K2 cleared = {};
        if (!tt_poke_copy(Buffer, &cleared, sizeof(cleared))) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return FALSE;
        }
    }
    NTSTATUS st = tt_virtual_free(vb.Base, 0, MEM_RELEASE_K2);
    if (st < 0) {
        if (!overlaps) {
            tt::SysvScopedLock l(g_vbuf_lock);
            tt_poke_copy(Buffer, &vb, sizeof(vb));
        }
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

static WINAPI DWORD tt_VirtualBufferExceptionHandler(DWORD ExceptionCode,
                                                     EXCEPTION_POINTERS_K2 *ExceptionInfo,
                                                     VIRTUAL_BUFFER_K2 *Buffer)
{
    SaveLastError sle;
    if (ExceptionCode != (DWORD)ST_ACCESS_VIOLATION_K2 || !ExceptionInfo || !Buffer)
        return EXC_CONTINUE_SEARCH_K2;
    EXCEPTION_POINTERS_K2 ep = {};
    if (!tt_probe_read_val(ExceptionInfo, &ep) || !ep.ExceptionRecord)
        return EXC_CONTINUE_SEARCH_K2;
    EXCEPTION_RECORD er = {};
    if (!tt_probe_read_val(ep.ExceptionRecord, &er) || er.NumberParameters < 2)
        return EXC_CONTINUE_SEARCH_K2;
    VIRTUAL_BUFFER_K2 vb = {};
    if (!tt_probe_read_val(Buffer, &vb))
        return EXC_CONTINUE_SEARCH_K2;

    uintptr_t base = (uintptr_t)vb.Base;
    uintptr_t clim = (uintptr_t)vb.CommitLimit;
    uintptr_t rlim = (uintptr_t)vb.ReserveLimit;
    uintptr_t fault_addr = (uintptr_t)er.ExceptionInformation[1];
    /* Only extend uncommitted pages in [CommitLimit, ReserveLimit); faults inside already-committed
     * [Base, CommitLimit) (e.g. PAGE_READONLY/PAGE_NOACCESS) must return EXCEPTION_CONTINUE_SEARCH. */
    if (base && base <= clim && fault_addr >= clim && fault_addr < rlim) {
        if (tt_ExtendVirtualBuffer(Buffer, (void *)fault_addr))
            return EXC_CONTINUE_EXECUTION_K2;
    }
    return EXC_CONTINUE_SEARCH_K2;
}

static WINAPI DWORD tt_HeapCreateTagsW(HANDLE hHeap, DWORD dwFlags, const WCHAR *lpTagPrefix,
                                       const WCHAR *lpTagNames)
{
    (void)dwFlags;
    if (!validate_heap_handle(hHeap)) {
        tt_set_last_error(ERR_INVALID_HANDLE_K2);
        return 0u;
    }
    struct TagName25 { WCHAR buf[25]; };
    auto scan_tag = [](const WCHAR *s, WCHAR *out24, size_t *out_n, const WCHAR **next_out) -> bool {
        size_t n = 0;
        const WCHAR *q = s;
        for (;;) {
            size_t chunk = 0;
            if (!tt_safe_wcsnlen(q, 256, &chunk)) return false;
            if (n < 24u) {
                size_t take = 24u - n;
                if (chunk < take) take = chunk;
                if (take && !tt_peek_copy(out24 + n, q, take * sizeof(WCHAR))) return false;
                n += take;
            }
            if (chunk < 256u) {
                out24[n] = 0;
                *out_n = n;
                if (next_out) *next_out = q + chunk + 1;
                return true;
            }
            q += chunk;
        }
    };
    WCHAR prefix[25] = {};
    size_t pfx_len = 0;
    if (lpTagPrefix && !scan_tag(lpTagPrefix, prefix, &pfx_len, nullptr)) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return 0u;
    }
    std::vector<TagName25> names;
    if (lpTagNames) {
        const WCHAR *p = lpTagNames;
        WCHAR first = 0;
        if (!tt_probe_read_val(p, &first)) {
            tt_set_last_error(ERR_NOACCESS_K2);
            return 0u;
        }
        if (first == '!') {
            if (!scan_tag(p + 1, prefix, &pfx_len, &p)) {
                tt_set_last_error(ERR_NOACCESS_K2);
                return 0u;
            }
        }
        for (;;) {
            WCHAR ch = 0;
            if (!tt_probe_read_val(p, &ch)) {
                tt_set_last_error(ERR_NOACCESS_K2);
                return 0u;
            }
            if (ch == 0) break;
            if (names.size() >= MAX_WIN32_HEAP_TAG_INDEX) {
                tt_set_last_error(ERR_OUTOFMEMORY_K2);
                return 0u;
            }
            WCHAR nm[25] = {};
            size_t nm_len = 0;
            if (!scan_tag(p, nm, &nm_len, &p)) {
                tt_set_last_error(ERR_NOACCESS_K2);
                return 0u;
            }
            if (!tt::try_vec_grow(names, names.size() + 1u)) {
                tt_set_last_error(ERR_OUTOFMEMORY_K2);
                return 0u;
            }
            TagName25 tag = {};
            if (pfx_len) memcpy(tag.buf, prefix, pfx_len * sizeof(WCHAR));
            size_t rem = 24u - pfx_len;
            size_t nm_copy = nm_len > rem ? rem : nm_len;
            if (nm_copy) memcpy(tag.buf + pfx_len, nm, nm_copy * sizeof(WCHAR));
            tag.buf[pfx_len + nm_copy] = 0;
            names.push_back(tag);
        }
    }
    if (names.empty()) {
        if (!tt::try_vec_grow(names, 1u)) {
            tt_set_last_error(ERR_OUTOFMEMORY_K2);
            return 0u;
        }
        TagName25 tag = {};
        if (pfx_len) {
            memcpy(tag.buf, prefix, (pfx_len + 1u) * sizeof(WCHAR));
        } else {
            tag.buf[0] = 'T'; tag.buf[1] = 'a'; tag.buf[2] = 'g'; tag.buf[3] = 0;
        }
        names.push_back(tag);
    }

    /* Pre-allocate guest tag strings outside g_heap_k2_lock (avoids AB-BA with HeapLock(GetProcessHeap())). */
    std::vector<HeapTagEntry> added;
    if (names.size() > MAX_WIN32_HEAP_TAG_INDEX || !tt::try_vec_grow(added, names.size())) {
        tt_set_last_error(ERR_OUTOFMEMORY_K2);
        return 0u;
    }
    for (const auto &nm : names) {
        WCHAR *gstr = (WCHAR *)tt_heap_alloc(25u * sizeof(WCHAR), true);
        if (!gstr) {
            for (auto &a : added) tt_heap_free(a.guest_name);
            tt_set_last_error(ERR_OUTOFMEMORY_K2);
            return 0u;
        }
        memcpy(gstr, nm.buf, sizeof(nm.buf));
        HeapTagEntry e = {};
        e.guest_name = gstr;
        added.push_back(e);
    }

    DWORD first_index = 0;
    bool ok = false;
    {
        tt::SysvScopedLock l(g_heap_k2_lock);
        auto it = g_heap_tags_k2.find(hHeap);
        if (it != g_heap_tags_k2.end()) {
            HeapTagState &st = it->second;
            if (added.size() <= MAX_WIN32_HEAP_TAG_INDEX &&
                st.tags.size() <= MAX_WIN32_HEAP_TAG_INDEX - added.size()) {
                size_t new_n = st.tags.size() + added.size();
                if (tt::try_vec_grow(st.tags, new_n)) {
                    first_index = (DWORD)(st.tags.size() + 1u);
                    for (auto &e : added) st.tags.push_back(e);
                    ok = true;
                }
            }
        } else if (added.size() <= MAX_WIN32_HEAP_TAG_INDEX) {
            HeapTagState fresh;
            if (tt::try_vec_grow(fresh.tags, added.size())) {
                for (auto &e : added) fresh.tags.push_back(e);
                if (tt::try_hash_insert_probe(g_heap_tags_k2)) {
                    g_heap_tags_k2.emplace(hHeap, std::move(fresh));
                    first_index = 1u;
                    ok = true;
                }
            }
        }
    }
    if (!ok) {
        for (auto &a : added) tt_heap_free(a.guest_name);
        tt_set_last_error(ERR_OUTOFMEMORY_K2);
        return 0u;
    }
    return first_index << 18u; /* HEAP_TAG_SHIFT = 18 */
}

void tt_k32_heap_destroy_hook(HANDLE h, std::vector<void *> *to_free)
{
    if (!h) return;
    tt::SysvScopedLock l(g_heap_k2_lock);
    auto it = g_heap_tags_k2.find(h);
    if (it != g_heap_tags_k2.end()) {
        size_t want = 0;
        if (to_free && tt::checked_add(to_free->size(), it->second.tags.size(), &want) &&
            tt::try_vec_grow(*to_free, want)) {
            for (auto &e : it->second.tags)
                if (e.guest_name) to_free->push_back(e.guest_name);
        }
        g_heap_tags_k2.erase(it);
    }
    g_heap_flags_k2.erase(h);
}

static WINAPI WCHAR *tt_HeapQueryTagW(HANDLE hHeap, DWORD dwFlags, WORD wTagIndex,
                                      BOOL bResetCounters, void *lpTagInfo)
{
    (void)dwFlags;
    if (!validate_heap_handle(hHeap)) {
        tt_set_last_error(ERR_INVALID_HANDLE_K2);
        return nullptr;
    }
    if (lpTagInfo && !tt_probe_write(lpTagInfo, sizeof(RTL_HEAP_TAG_INFO_K2))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return nullptr;
    }
    if (wTagIndex == 0) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return nullptr;
    }

    RTL_HEAP_TAG_INFO_K2 info = {};
    WCHAR *guest_name = nullptr;
    {
        tt::ScopedLock l(g_heap_k2_lock);
        auto it = g_heap_tags_k2.find(hHeap);
        if (it == g_heap_tags_k2.end() || wTagIndex > it->second.tags.size()) {
            tt_set_last_error(ERR_INVALID_PARAMETER_K2);
            return nullptr;
        }
        HeapTagEntry &e = it->second.tags[(size_t)wTagIndex - 1u];
        info.NumberOfAllocations = e.allocs;
        info.NumberOfFrees       = e.frees;
        info.BytesAllocated      = e.bytes;
        guest_name = e.guest_name;
        if (bResetCounters) {
            e.allocs = 0;
            e.frees  = 0;
            e.bytes  = 0;
        }
    }
    if (lpTagInfo) memcpy(lpTagInfo, &info, sizeof(info));
    return guest_name;
}

static WINAPI BOOL tt_HeapExtend(HANDLE hHeap, DWORD dwFlags, void *lpBase, SIZE_T dwBytes)
{
    static void *s_ext;
    auto fn = ntdll_fn<NTSTATUS (WINAPI *)(HANDLE, ULONG, void *, SIZE_T)>(&s_ext, "RtlExtendHeap");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_K2);
        return FALSE;
    }
    NTSTATUS st = fn(hHeap, dwFlags, lpBase, dwBytes);
    if (st < 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

static WINAPI BOOL tt_HeapSetFlags(HANDLE hHeap, DWORD dwFlags)
{
    if (!validate_heap_handle(hHeap)) {
        tt_set_last_error(ERR_INVALID_HANDLE_K2);
        return FALSE;
    }
    tt::SysvScopedLock l(g_heap_k2_lock);
    auto it = g_heap_flags_k2.find(hHeap);
    if (it != g_heap_flags_k2.end()) {
        it->second = dwFlags;
        return TRUE;
    }
    if (!tt::try_hash_insert_probe(g_heap_flags_k2)) {
        tt_set_last_error(ERR_OUTOFMEMORY_K2);
        return FALSE;
    }
    g_heap_flags_k2.emplace(hHeap, dwFlags);
    return TRUE;
}

static WINAPI BOOL tt_HeapUsage(HANDLE hHeap, DWORD dwFlags, BOOL bFirstCall, BOOL bNeeded,
                                RTL_HEAP_USAGE_K2 *lpUsage)
{
    static void *s_usage;
    auto fn = ntdll_fn<NTSTATUS (WINAPI *)(HANDLE, ULONG, RTL_HEAP_USAGE_K2 *)>(&s_usage, "RtlUsageHeap");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_K2);
        return FALSE;
    }
    ULONG flags = dwFlags;
    if (bFirstCall) flags |= 0x00000001u; /* HEAP_USAGE_ALLOCATED_BLOCKS */
    if (bNeeded)    flags |= 0x00000002u; /* HEAP_USAGE_FREE_BUFFER */
    NTSTATUS st = fn(hHeap, flags, lpUsage);
    if (st < 0) {
        tt_set_last_nt_error(st);
        return FALSE;
    }
    return TRUE;
}

/* ==================================================================
 * Exported Functions — Group 4: Alternate Computer Names, LZ, Ini,
 *                               ComPlus, EventLog (17)
 * ================================================================== */

static WINAPI DWORD tt_AddLocalAlternateComputerNameW(const WCHAR *lpDnsFQHostname, ULONG ulFlags)
{
    SaveLastError sle;
    if (!lpDnsFQHostname) return ERR_INVALID_PARAMETER_K2;
    std::u16string name;
    if (!read_guest_wstr(lpDnsFQHostname, 260, name)) return ERR_NOACCESS_K2;
    return add_alt_comp_name_impl(name, ulFlags);
}

static WINAPI DWORD tt_AddLocalAlternateComputerNameA(const char *lpDnsFQHostname, ULONG ulFlags)
{
    SaveLastError sle;
    if (!lpDnsFQHostname) return ERR_INVALID_PARAMETER_K2;
    std::string a;
    if (!read_guest_astr(lpDnsFQHostname, 260, a)) return ERR_NOACCESS_K2;
    std::u16string name;
    if (!tt_acp_to_u16(a, name)) return ERR_NOT_ENOUGH_MEMORY_K2;
    return add_alt_comp_name_impl(name, ulFlags);
}

static WINAPI DWORD tt_RemoveLocalAlternateComputerNameW(const WCHAR *lpAltDnsFQHostname, ULONG ulFlags)
{
    SaveLastError sle;
    if (!lpAltDnsFQHostname) return ERR_INVALID_PARAMETER_K2;
    std::u16string name;
    if (!read_guest_wstr(lpAltDnsFQHostname, 260, name)) return ERR_NOACCESS_K2;
    return remove_alt_comp_name_impl(name, ulFlags);
}

static WINAPI DWORD tt_RemoveLocalAlternateComputerNameA(const char *lpAltDnsFQHostname, ULONG ulFlags)
{
    SaveLastError sle;
    if (!lpAltDnsFQHostname) return ERR_INVALID_PARAMETER_K2;
    std::string a;
    if (!read_guest_astr(lpAltDnsFQHostname, 260, a)) return ERR_NOACCESS_K2;
    std::u16string name;
    if (!tt_acp_to_u16(a, name)) return ERR_NOT_ENOUGH_MEMORY_K2;
    return remove_alt_comp_name_impl(name, ulFlags);
}

static WINAPI DWORD tt_SetLocalPrimaryComputerNameW(const WCHAR *lpAltDnsFQHostname, ULONG ulFlags)
{
    SaveLastError sle;
    if (!lpAltDnsFQHostname) return ERR_INVALID_PARAMETER_K2;
    std::u16string name;
    if (!read_guest_wstr(lpAltDnsFQHostname, 260, name)) return ERR_NOACCESS_K2;
    return set_primary_comp_name_impl(name, ulFlags);
}

static WINAPI DWORD tt_SetLocalPrimaryComputerNameA(const char *lpAltDnsFQHostname, ULONG ulFlags)
{
    SaveLastError sle;
    if (!lpAltDnsFQHostname) return ERR_INVALID_PARAMETER_K2;
    std::string a;
    if (!read_guest_astr(lpAltDnsFQHostname, 260, a)) return ERR_NOACCESS_K2;
    std::u16string name;
    if (!tt_acp_to_u16(a, name)) return ERR_NOT_ENOUGH_MEMORY_K2;
    return set_primary_comp_name_impl(name, ulFlags);
}

static WINAPI DWORD tt_EnumerateLocalComputerNamesW(int NameType, ULONG ulFlags,
                                                   WCHAR *lpBuffer, DWORD *lpcchBuffer)
{
    SaveLastError sle;
    if (!lpcchBuffer) return ERR_INVALID_PARAMETER_K2;
    DWORD cap = 0;
    if (!tt_probe_read_val(lpcchBuffer, &cap) || !tt_probe_write(lpcchBuffer, sizeof(DWORD)))
        return ERR_NOACCESS_K2;

    std::vector<std::u16string> list;
    DWORD rc = collect_comp_names(NameType, ulFlags, list);
    if (rc != ERR_SUCCESS_K2) return rc;

    /* Multi-SZ format: each name + NUL, plus final NUL (at least 2 WCHARs if empty) */
    size_t need = 1;
    for (const auto &s : list) need += s.size() + 1;
    if (list.empty()) need = 2;

    if (!lpBuffer || cap < need) {
        DWORD dneed = (DWORD)need;
        if (!tt_poke_copy(lpcchBuffer, &dneed, sizeof dneed)) return ERR_NOACCESS_K2;
        return ERR_MORE_DATA_K2;
    }
    if (!tt_probe_write(lpBuffer, need * sizeof(WCHAR))) return ERR_NOACCESS_K2;

    std::vector<WCHAR> out;
    if (!tt::try_vec_grow(out, need)) return ERR_NOT_ENOUGH_MEMORY_K2;
    for (const auto &s : list) {
        for (char16_t ch : s) out.push_back((WCHAR)ch);
        out.push_back(0);
    }
    if (list.empty()) out.push_back(0);
    out.push_back(0);
    if (!tt_poke_copy(lpBuffer, out.data(), out.size() * sizeof(WCHAR))) return ERR_NOACCESS_K2;
    DWORD dpos = (DWORD)out.size();
    if (!tt_poke_copy(lpcchBuffer, &dpos, sizeof dpos)) return ERR_NOACCESS_K2;
    return ERR_SUCCESS_K2;
}

static WINAPI DWORD tt_EnumerateLocalComputerNamesA(int NameType, ULONG ulFlags,
                                                   char *lpBuffer, DWORD *lpcchBuffer)
{
    SaveLastError sle;
    if (!lpcchBuffer) return ERR_INVALID_PARAMETER_K2;
    DWORD cap = 0;
    if (!tt_probe_read_val(lpcchBuffer, &cap) || !tt_probe_write(lpcchBuffer, sizeof(DWORD)))
        return ERR_NOACCESS_K2;

    std::vector<std::u16string> wlist;
    DWORD rc = collect_comp_names(NameType, ulFlags, wlist);
    if (rc != ERR_SUCCESS_K2) return rc;

    std::vector<std::string> alist;
    if (!tt::try_vec_grow(alist, wlist.size())) return ERR_NOT_ENOUGH_MEMORY_K2;
    size_t need = 1;
    for (const auto &w : wlist) {
        std::string a = tt_u16_to_acp(w);
        need += a.size() + 1;
        alist.push_back(std::move(a));
    }
    if (alist.empty()) need = 2;

    if (!lpBuffer || cap < need) {
        DWORD dneed = (DWORD)need;
        if (!tt_poke_copy(lpcchBuffer, &dneed, sizeof dneed)) return ERR_NOACCESS_K2;
        return ERR_MORE_DATA_K2;
    }
    if (!tt_probe_write(lpBuffer, need)) return ERR_NOACCESS_K2;

    std::string out;
    if (!tt::try_str_reserve(out, need)) return ERR_NOT_ENOUGH_MEMORY_K2;
    for (const auto &a : alist) {
        out.append(a);
        out.push_back('\0');
    }
    if (alist.empty()) out.push_back('\0');
    out.push_back('\0');
    if (!tt_poke_copy(lpBuffer, out.data(), out.size())) return ERR_NOACCESS_K2;
    DWORD dpos = (DWORD)out.size();
    if (!tt_poke_copy(lpcchBuffer, &dpos, sizeof dpos)) return ERR_NOACCESS_K2;
    return ERR_SUCCESS_K2;
}

static WINAPI NTSTATUS tt_BaseDllReadWriteIniFile(BOOLEAN Unicode, BOOLEAN WriteOperation,
                                                  BOOLEAN SectionOperation, const void *FileName,
                                                  const void *ApplicationName, const void *VariableName,
                                                  void *VariableValue, ULONG *VariableValueLength)
{
    SaveLastError sle;
    bool opt_oom = false;
    auto read_opt = [&](const void *p, std::u16string &out, bool &present) -> bool {
        present = (p != nullptr);
        if (!p) return true;
        bool oom = false;
        if (Unicode) {
            if (!tt_peek_guest_wstr((const WCHAR *)p, out, false, &oom)) {
                if (oom) opt_oom = true;
                return false;
            }
            return true;
        }
        std::string a;
        if (!tt_peek_guest_astr((const char *)p, a, false, &oom)) {
            if (oom) opt_oom = true;
            return false;
        }
        if (!tt_acp_to_u16(a, out)) {
            opt_oom = true;
            return false;
        }
        return true;
    };

    std::u16string file_w, app_w, var_w;
    bool has_file = false, has_app = false, has_var = false;
    if (!read_opt(FileName, file_w, has_file)
        || !read_opt(ApplicationName, app_w, has_app)
        || !read_opt(VariableName, var_w, has_var)) {
        return opt_oom ? ST_NO_MEMORY_K2 : ST_ACCESS_VIOLATION_K2;
    }
    if (!has_file || file_w.empty()) file_w = u"win.ini";

    /* Put strings into guest heap buffers before calling public profile APIs */
    auto make_guest_w = [](const std::u16string &s) -> GuestBuf {
        GuestBuf gb((s.size() + 1u) * sizeof(WCHAR), true);
        if (gb.ptr && !s.empty()) memcpy(gb.ptr, s.data(), s.size() * sizeof(WCHAR));
        return gb;
    };
    GuestBuf gf = make_guest_w(file_w);
    GuestBuf ga = has_app ? make_guest_w(app_w) : GuestBuf(0);
    GuestBuf gv = has_var ? make_guest_w(var_w) : GuestBuf(0);
    if (!gf.ptr || (has_app && !ga.ptr) || (has_var && !gv.ptr)) return ST_UNSUCCESSFUL_K2;

    if (WriteOperation) {
        if (SectionOperation) {
            static void *s_wps;
            auto wps = k32_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR)>(&s_wps, "WritePrivateProfileSectionW");
            if (!wps || !has_app) return ST_INVALID_PARAM_K2;
            if (VariableValue) {
                /* Multi-SZ double-NUL terminated section data */
                std::u16string msz;
                if (Unicode) {
                    const WCHAR *p = (const WCHAR *)VariableValue;
                    for (size_t k = 0; ; ) {
                        WCHAR ch = 0;
                        if (!tt_probe_read_val(p + k, &ch)) return ST_ACCESS_VIOLATION_K2;
                        if (!tt::try_str_reserve(msz, msz.size() + 1u)) return ST_NO_MEMORY_K2;
                        msz.push_back((char16_t)ch);
                        k++;
                        if (ch == 0) {
                            WCHAR nxt = 0;
                            if (!tt_probe_read_val(p + k, &nxt)) return ST_ACCESS_VIOLATION_K2;
                            if (nxt == 0) {
                                if (!tt::try_str_reserve(msz, msz.size() + 1u)) return ST_NO_MEMORY_K2;
                                msz.push_back(0);
                                break;
                            }
                        }
                    }
                } else {
                    const char *p = (const char *)VariableValue;
                    for (size_t k = 0; ; ) {
                        std::string item;
                        bool oom = false;
                        if (!tt_peek_guest_astr(p + k, item, false, &oom))
                            return oom ? ST_NO_MEMORY_K2 : ST_ACCESS_VIOLATION_K2;
                        if (item.empty()) {
                            if (!tt::try_str_reserve(msz, msz.size() + 1u)) return ST_NO_MEMORY_K2;
                            msz.push_back(0);
                            break;
                        }
                        std::u16string witem;
                        if (!tt_acp_to_u16(item, witem)) return ST_NO_MEMORY_K2;
                        size_t need = 0;
                        if (!tt::checked_add(msz.size(), witem.size() + 1u, &need) || !tt::try_str_reserve(msz, need))
                            return ST_NO_MEMORY_K2;
                        msz += witem;
                        msz.push_back(0);
                        k += item.size() + 1;
                    }
                    if (!tt::try_str_reserve(msz, msz.size() + 1u)) return ST_NO_MEMORY_K2;
                    msz.push_back(0);
                }
                GuestBuf tmp((msz.size() + 2u) * sizeof(WCHAR), true);
                if (!tmp.ptr) return ST_UNSUCCESSFUL_K2;
                if (!msz.empty()) memcpy(tmp.ptr, msz.data(), msz.size() * sizeof(WCHAR));
                BOOL ok = wps((LPCWSTR)ga.ptr, (LPCWSTR)tmp.ptr, (LPCWSTR)gf.ptr);
                return ok ? ST_SUCCESS_K2 : ST_UNSUCCESSFUL_K2;
            }
            BOOL ok = wps((LPCWSTR)ga.ptr, nullptr, (LPCWSTR)gf.ptr);
            return ok ? ST_SUCCESS_K2 : ST_UNSUCCESSFUL_K2;
        }
        static void *s_wp;
        auto wp = k32_fn<BOOL (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR, LPCWSTR)>(&s_wp, "WritePrivateProfileStringW");
        if (!wp) return ST_INVALID_PARAM_K2;
        if (VariableValue) {
            std::u16string vw;
            bool hv = false;
            if (!read_opt(VariableValue, vw, hv)) return opt_oom ? ST_NO_MEMORY_K2 : ST_ACCESS_VIOLATION_K2;
            GuestBuf gval = make_guest_w(vw);
            if (!gval.ptr) return ST_UNSUCCESSFUL_K2;
            BOOL ok = wp(has_app ? (LPCWSTR)ga.ptr : nullptr,
                         has_var ? (LPCWSTR)gv.ptr : nullptr,
                         (LPCWSTR)gval.ptr, (LPCWSTR)gf.ptr);
            return ok ? ST_SUCCESS_K2 : ST_UNSUCCESSFUL_K2;
        }
        BOOL ok = wp(has_app ? (LPCWSTR)ga.ptr : nullptr,
                     has_var ? (LPCWSTR)gv.ptr : nullptr,
                     nullptr, (LPCWSTR)gf.ptr);
        return ok ? ST_SUCCESS_K2 : ST_UNSUCCESSFUL_K2;
    }

    /* Read operation */
    if (!VariableValueLength) return ST_INVALID_PARAM_K2;
    ULONG out_len = 0;
    if (!tt_probe_read_val(VariableValueLength, &out_len) || !tt_probe_write(VariableValueLength, sizeof(ULONG)))
        return ST_ACCESS_VIOLATION_K2;
    if (out_len > 0 && !VariableValue) return ST_INVALID_PARAM_K2;
    if (out_len > 0) {
        if (Unicode && (size_t)out_len > SIZE_MAX / sizeof(WCHAR)) return ST_ACCESS_VIOLATION_K2;
        size_t out_bytes = Unicode ? (size_t)out_len * sizeof(WCHAR) : (size_t)out_len;
        if (!tt_probe_write(VariableValue, out_bytes)) return ST_ACCESS_VIOLATION_K2;
    }

    constexpr DWORD kTmpCap = 8192u;
    GuestBuf gtmp(kTmpCap * sizeof(WCHAR), true);
    GuestBuf gdef(sizeof(WCHAR), true);
    if (!gtmp.ptr || !gdef.ptr) return ST_UNSUCCESSFUL_K2;

    DWORD got = 0;
    if (SectionOperation) {
        static void *s_gps;
        auto gps = k32_fn<DWORD (WINAPI *)(LPCWSTR, LPWSTR, DWORD, LPCWSTR)>(&s_gps, "GetPrivateProfileSectionW");
        if (!gps || !has_app) return ST_INVALID_PARAM_K2;
        got = gps((LPCWSTR)ga.ptr, (LPWSTR)gtmp.ptr, kTmpCap, (LPCWSTR)gf.ptr);
    } else {
        static void *s_gp;
        auto gp = k32_fn<DWORD (WINAPI *)(LPCWSTR, LPCWSTR, LPCWSTR, LPWSTR, DWORD, LPCWSTR)>(&s_gp, "GetPrivateProfileStringW");
        if (!gp) return ST_INVALID_PARAM_K2;
        got = gp(has_app ? (LPCWSTR)ga.ptr : nullptr,
                 has_var ? (LPCWSTR)gv.ptr : nullptr,
                 (LPCWSTR)gdef.ptr, (LPWSTR)gtmp.ptr, kTmpCap, (LPCWSTR)gf.ptr);
    }

    bool multi_sz = (SectionOperation != 0) || !has_app || !has_var;
    ULONG extra = multi_sz ? 2u : 1u;

    if (Unicode) {
        ULONG need = got + extra;
        if (out_len < need) {
            *VariableValueLength = need;
            return ST_BUFFER_OVERFLOW_K2;
        }
        if (got) memcpy(VariableValue, gtmp.ptr, (size_t)got * sizeof(WCHAR));
        for (ULONG k = 0; k < extra; k++) ((WCHAR *)VariableValue)[got + k] = 0;
        *VariableValueLength = got;
        return ST_SUCCESS_K2;
    }
    std::u16string res_w((const char16_t *)gtmp.ptr, got);
    std::string res_a = tt_u16_to_acp(res_w);
    ULONG need = (ULONG)res_a.size() + extra;
    if (out_len < need) {
        *VariableValueLength = need;
        return ST_BUFFER_OVERFLOW_K2;
    }
    if (!res_a.empty()) memcpy(VariableValue, res_a.data(), res_a.size());
    for (ULONG k = 0; k < extra; k++) ((char *)VariableValue)[res_a.size() + k] = '\0';
    *VariableValueLength = (ULONG)res_a.size();
    return ST_SUCCESS_K2;
}

static WINAPI DWORD tt_QueryWin31IniFilesMappedToRegistry(DWORD dwFlags, WCHAR *lpBuffer,
                                                         DWORD cchBuffer, DWORD *lpcchReturn)
{
    SaveLastError sle;
    (void)dwFlags;
    if (cchBuffer > 0 && !lpBuffer) return ERR_INVALID_PARAMETER_K2;
    if (cchBuffer > 0) {
        if ((size_t)cchBuffer > SIZE_MAX / sizeof(WCHAR)
            || !tt_probe_write(lpBuffer, (size_t)cchBuffer * sizeof(WCHAR)))
            return ERR_NOACCESS_K2;
    }
    if (lpcchReturn && !tt_probe_write(lpcchReturn, sizeof(DWORD)))
        return ERR_NOACCESS_K2;

    /* No legacy Win3.1 INI-to-registry mappings configured */
    if (lpBuffer && cchBuffer >= 2u) {
        lpBuffer[0] = 0;
        lpBuffer[1] = 0;
    } else if (lpBuffer && cchBuffer == 1u) {
        lpBuffer[0] = 0;
    }
    if (lpcchReturn) *lpcchReturn = 0u;
    return ERR_SUCCESS_K2;
}

static WINAPI ULONG tt_GetComPlusPackageInstallStatus(void)
{
    return g_complus_status.load(std::memory_order_acquire);
}

static WINAPI BOOL tt_SetComPlusPackageInstallStatus(ULONG flag)
{
    if (flag & ~1u) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    g_complus_status.store(flag, std::memory_order_release);
    return TRUE;
}

static WINAPI DWORD tt_GetProductName(WCHAR *lpProductName, DWORD *lpcchProductName)
{
    SaveLastError sle;
    if (!lpcchProductName) return ERR_INVALID_PARAMETER_K2;
    DWORD cap = 0;
    if (!tt_probe_read_val(lpcchProductName, &cap) || !tt_probe_write(lpcchProductName, sizeof(DWORD)))
        return ERR_NOACCESS_K2;

    static const char16_t kProd[] = u"Windows 10 Pro";
    constexpr DWORD kLen = (DWORD)(sizeof(kProd) / sizeof(kProd[0]) - 1u);
    constexpr DWORD kNeed = kLen + 1u;

    if (!lpProductName || cap < kNeed) {
        DWORD dneed = kNeed;
        if (!tt_poke_copy(lpcchProductName, &dneed, sizeof dneed)) return ERR_NOACCESS_K2;
        return ERR_INSUFFICIENT_BUFFER_K2;
    }
    if (!tt_probe_write(lpProductName, (size_t)kNeed * sizeof(WCHAR)) ||
        !tt_poke_copy(lpProductName, kProd, (size_t)kNeed * sizeof(WCHAR))) return ERR_NOACCESS_K2;
    DWORD dlen = kLen;
    if (!tt_poke_copy(lpcchProductName, &dlen, sizeof dlen)) return ERR_NOACCESS_K2;
    return ERR_SUCCESS_K2;
}

static WINAPI BOOL tt_QueryNumberOfEventLogRecords(HANDLE hEventLog, DWORD *NumberOfRecords)
{
    if (!NumberOfRecords) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if (!tt_probe_write(NumberOfRecords, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    static void *s_gnr;
    auto fn = adv32_fn<BOOL (WINAPI *)(HANDLE, DWORD *)>(&s_gnr, "GetNumberOfEventLogRecords");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_K2);
        return FALSE;
    }
    return fn(hEventLog, NumberOfRecords);
}

static WINAPI BOOL tt_QueryOldestEventLogRecord(HANDLE hEventLog, DWORD *OldestRecord)
{
    if (!OldestRecord) {
        tt_set_last_error(ERR_INVALID_PARAMETER_K2);
        return FALSE;
    }
    if (!tt_probe_write(OldestRecord, sizeof(DWORD))) {
        tt_set_last_error(ERR_NOACCESS_K2);
        return FALSE;
    }
    static void *s_gor;
    auto fn = adv32_fn<BOOL (WINAPI *)(HANDLE, DWORD *)>(&s_gor, "GetOldestEventLogRecord");
    if (!fn) {
        tt_set_last_error(ERR_CALL_NOT_IMPLEMENTED_K2);
        return FALSE;
    }
    return fn(hEventLog, OldestRecord);
}

/* ==================================================================
 * Export Table — 70 kernel32-only exports (Wave K32-2)
 * ================================================================== */

TT_EXPORTS("kernel32", kernel32_nls_cal_ext,
    /* Documented (3) */
    TT_X(GetDurationFormat),
    TT_X(NotifyUILanguageChange),
    TT_X(uaw_wcslen),

    /* Calendar / NLS / Sort / MUI / Daylight / UAW (40) */
    TT_X(AdjustCalendarDate),
    TT_X(CompareCalendarDates),
    TT_X(ConvertCalDateTimeToSystemTime),
    TT_X(ConvertNLSDayOfWeekToWin32DayOfWeek),
    TT_X(ConvertSystemTimeToCalDateTime),
    TT_X(CreateNlsSecurityDescriptor),
    TT_X(GetCalendarDateFormat),
    TT_X(GetCalendarDateFormatEx),
    TT_X(GetCalendarDaysInMonth),
    TT_X(GetCalendarDifferenceInDays),
    TT_X(GetCalendarMonthsInYear),
    TT_X(GetCalendarSupportedDateRange),
    TT_X(GetCalendarWeekNumber),
    TT_X(GetConsoleNlsMode),
    TT_X(GetDefaultSortkeySize),
    TT_X(GetLinguistLangSize),
    TT_X(GetNlsSectionName),
    TT_X(IsCalendarLeapDay),
    TT_X(IsCalendarLeapMonth),
    TT_X(IsCalendarLeapYear),
    TT_X(IsValidCalDateTime),
    TT_X(IsValidUILanguage),
    TT_X(LoadStringBaseW),
    TT_X(NlsConvertIntegerToString),
    TT_X(NlsResetProcessLocale),
    TT_X(NotifyNLSUserCache),
    TT_X(SetConsoleNlsMode),
    TT_X(SetDaylightFlag),
    TT_X(SortCloseHandle),
    TT_X(SortGetHandle),
    TT_X(UpdateCalendarDayOfWeek),
    TT_X(ValidateLCType),
    TT_X(ValidateLocale),
    TT_X(uaw_lstrcmpW),
    TT_X(uaw_lstrcmpiW),
    TT_X(uaw_lstrlenW),
    TT_X(uaw_wcschr),
    TT_X(uaw_wcscpy),
    TT_X(uaw_wcsicmp),
    TT_X(uaw_wcsrchr),

    /* Heap & VirtualBuffer (10) */
    TT_X(CreateVirtualBuffer),
    TT_X(ExtendVirtualBuffer),
    TT_X(FreeVirtualBuffer),
    TT_X(HeapCreateTagsW),
    TT_X(HeapExtend),
    TT_X(HeapQueryTagW),
    TT_X(HeapSetFlags),
    TT_X(HeapUsage),
    TT_X(TrimVirtualBuffer),
    TT_X(VirtualBufferExceptionHandler),

    /* Alternate Computer Names, LZ, Ini, ComPlus, EventLog (17) */
    TT_X(AddLocalAlternateComputerNameA),
    TT_X(AddLocalAlternateComputerNameW),
    TT_X(BaseDllReadWriteIniFile),
    TT_X(EnumerateLocalComputerNamesA),
    TT_X(EnumerateLocalComputerNamesW),
    TT_X(GetComPlusPackageInstallStatus),
    TT_X(GetProductName),
    TT_X(QueryNumberOfEventLogRecords),
    TT_X(QueryOldestEventLogRecord),
    TT_X(QueryWin31IniFilesMappedToRegistry),
    TT_X(RemoveLocalAlternateComputerNameA),
    TT_X(RemoveLocalAlternateComputerNameW),
    TT_X(SetComPlusPackageInstallStatus),
    TT_X(SetLocalPrimaryComputerNameA),
    TT_X(SetLocalPrimaryComputerNameW)
)

/* ==========================================================================
 * Wave 705: Windows Server 2025 (10.0.26100) kernel32-only additions (17):
 *   - Date/Time Format *Worker (4)
 *   - Termsrv Compatibility Helpers (13)
 * ========================================================================== */
namespace {

using LCID = DWORD;
using SYSTEMTIME = SYSTEMTIME_K2;

static WINAPI int tt_GetDateFormatAWorker(LCID lcid, DWORD flags, const SYSTEMTIME *st,
                                          const char *fmt, char *buf, int cch, DWORD unused)
{
    (void)unused;
    static void *slot_;
    auto fn = (int (WINAPI *)(LCID, DWORD, const SYSTEMTIME *, const char *, char *, int))
        tt_cached_builtin(&slot_, "kernel32", "GetDateFormatA");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
    return fn(lcid, flags, st, fmt, buf, cch);
}

static WINAPI int tt_GetDateFormatWWorker(LCID lcid, DWORD flags, const SYSTEMTIME *st,
                                          const WCHAR *fmt, WCHAR *buf, int cch, DWORD unused)
{
    (void)unused;
    static void *slot_;
    auto fn = (int (WINAPI *)(LCID, DWORD, const SYSTEMTIME *, const WCHAR *, WCHAR *, int))
        tt_cached_builtin(&slot_, "kernel32", "GetDateFormatW");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
    return fn(lcid, flags, st, fmt, buf, cch);
}

static WINAPI int tt_GetTimeFormatAWorker(LCID lcid, DWORD flags, const SYSTEMTIME *st,
                                          const char *fmt, char *buf, int cch, DWORD unused)
{
    (void)unused;
    static void *slot_;
    auto fn = (int (WINAPI *)(LCID, DWORD, const SYSTEMTIME *, const char *, char *, int))
        tt_cached_builtin(&slot_, "kernel32", "GetTimeFormatA");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
    return fn(lcid, flags, st, fmt, buf, cch);
}

static WINAPI int tt_GetTimeFormatWWorker(LCID lcid, DWORD flags, const SYSTEMTIME *st,
                                          const WCHAR *fmt, WCHAR *buf, int cch)
{
    static void *slot_;
    auto fn = (int (WINAPI *)(LCID, DWORD, const SYSTEMTIME *, const WCHAR *, WCHAR *, int))
        tt_cached_builtin(&slot_, "kernel32", "GetTimeFormatW");
    if (!fn) { tt_set_last_error(ERROR_CALL_NOT_IMPLEMENTED); return 0; }
    return fn(lcid, flags, st, fmt, buf, cch);
}

static WINAPI UINT tt_TermsrvGetWindowsDirectoryA(char *buf, UINT size)
{
    static void *slot_;
    auto fn = (UINT (WINAPI *)(char *, UINT))tt_cached_builtin(&slot_, "kernel32", "GetWindowsDirectoryA");
    return fn ? fn(buf, size) : 0;
}

static WINAPI UINT tt_TermsrvGetWindowsDirectoryW(WCHAR *buf, UINT size)
{
    static void *slot_;
    auto fn = (UINT (WINAPI *)(WCHAR *, UINT))tt_cached_builtin(&slot_, "kernel32", "GetWindowsDirectoryW");
    return fn ? fn(buf, size) : 0;
}

static WINAPI BOOL tt_TermsrvConvertSysRootToUserDir(void *srcPath, void *dstPath)
{
    if (!srcPath || !dstPath) return FALSE;
    return FALSE; /* non-RDS/single-session: no per-user Windows dir redirection */
}

static WINAPI NTSTATUS tt_TermsrvCreateRegEntry(HANDLE hKey, void *oa, ULONG titleIdx, void *cls, ULONG opts)
{
    (void)hKey; (void)oa; (void)titleIdx; (void)cls; (void)opts;
    return 0; /* STATUS_SUCCESS */
}

static WINAPI NTSTATUS tt_TermsrvOpenRegEntry(HANDLE *out, DWORD access, void *oa)
{
    (void)access; (void)oa;
    if (!out || !tt_mem_writable(out, sizeof(*out))) return (NTSTATUS)0xC0000005; /* STATUS_ACCESS_VIOLATION */
    *out = nullptr;
    return (NTSTATUS)0xC0000034; /* STATUS_OBJECT_NAME_NOT_FOUND */
}

static WINAPI NTSTATUS tt_TermsrvSetValueKey(HANDLE hKey, void *name, ULONG titleIdx, ULONG type, void *data, ULONG size)
{
    (void)hKey; (void)name; (void)titleIdx; (void)type; (void)data; (void)size;
    return 0;
}

static WINAPI NTSTATUS tt_TermsrvDeleteKey(HANDLE hKey)
{
    (void)hKey;
    return 0;
}

static WINAPI NTSTATUS tt_TermsrvDeleteValue(HANDLE hKey, void *name)
{
    (void)hKey; (void)name;
    return 0;
}

static WINAPI NTSTATUS tt_TermsrvRestoreKey(HANDLE hKey, HANDLE hFile, ULONG flags)
{
    (void)hKey; (void)hFile; (void)flags;
    return 0;
}

static WINAPI NTSTATUS tt_TermsrvSetKeySecurity(HANDLE hKey, DWORD secInfo, void *sd)
{
    (void)hKey; (void)secInfo; (void)sd;
    return 0;
}

static WINAPI NTSTATUS tt_TermsrvGetPreSetValue(HANDLE hKey, void *name, ULONG type, void **out)
{
    (void)hKey; (void)name; (void)type;
    void *nil = nullptr;
    if (!out || !tt_poke_copy(out, &nil, sizeof(nil))) return (NTSTATUS)0xC0000005;
    return (NTSTATUS)0xC0000034;
}

static WINAPI NTSTATUS tt_TermsrvOpenUserClasses(DWORD access, HANDLE *out)
{
    HANDLE nil = nullptr;
    if (!out || !tt_poke_copy(out, &nil, sizeof(nil))) return (NTSTATUS)0xC0000005;
    static void *slot_;
    auto fn = (LONG (WINAPI *)(HANDLE, const WCHAR *, DWORD, DWORD, HANDLE *))
        tt_cached_builtin(&slot_, "advapi32", "RegOpenKeyExW");
    if (!fn) return (NTSTATUS)0xC0000034;
    static const WCHAR sub[] = { 'S','o','f','t','w','a','r','e','\\','C','l','a','s','s','e','s',0 };
    HANDLE hk = nullptr;
    LONG r = fn((HANDLE)(uintptr_t)0x80000001u /* HKEY_CURRENT_USER */, sub, 0, access ? access : 0x20019u, &hk);
    if (r != 0) return (NTSTATUS)0xC0000034;
    if (!tt_poke_copy(out, &hk, sizeof(hk))) {
        static void *close_slot_;
        auto fn_close = (LONG (WINAPI *)(HANDLE))tt_cached_builtin(&close_slot_, "advapi32", "RegCloseKey");
        if (fn_close) fn_close(hk);
        return (NTSTATUS)0xC0000005;
    }
    return 0;
}

static WINAPI BOOL tt_TermsrvSyncUserIniFileExt(const WCHAR *iniFile)
{
    if (iniFile && !tt_mem_readable(iniFile, sizeof(WCHAR))) return FALSE;
    return TRUE;
}

} // namespace

TT_EXPORTS("kernel32", kernel32_win26100_nls_termsrv,
    TT_X(GetDateFormatAWorker),
    TT_X(GetDateFormatWWorker),
    TT_X(GetTimeFormatAWorker),
    TT_X(GetTimeFormatWWorker),
    TT_X(TermsrvConvertSysRootToUserDir),
    TT_X(TermsrvCreateRegEntry),
    TT_X(TermsrvDeleteKey),
    TT_X(TermsrvDeleteValue),
    TT_X(TermsrvGetPreSetValue),
    TT_X(TermsrvGetWindowsDirectoryA),
    TT_X(TermsrvGetWindowsDirectoryW),
    TT_X(TermsrvOpenRegEntry),
    TT_X(TermsrvOpenUserClasses),
    TT_X(TermsrvRestoreKey),
    TT_X(TermsrvSetKeySecurity),
    TT_X(TermsrvSetValueKey),
    TT_X(TermsrvSyncUserIniFileExt)
)
