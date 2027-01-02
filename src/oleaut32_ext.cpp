/*
 * oleaut32: Date/UDATE & locale formatting (VarUdateFromDate, VarDateFromUdate[Ex], VarMonthName,
 * VarWeekdayName, GetAltMonthNames, VarTokenizeFormatString, VarFormatFromTokens, VarFormat,
 * VarFormatNumber/Percent/Currency/DateTime), OLE Font/Picture/Cursor/PropertyFrame
 * (OleCreateFontIndirect, OleCreatePictureIndirect, OleLoadPicture*, OleSavePictureFile,
 * OleIconToCursor, OleCreatePropertyFrame*), CreateDispTypeInfo, and CreateTypeLib/CreateTypeLib2
 * (ICreateTypeLib2 / ICreateTypeInfo2 with MSFT .tlb writer round-tripping through LoadTypeLib).
 */
#include "oaidl.h"
#include "com_server.h"
#include "nls.h"
#include "istream.h"
#include "snap_enum.h"
#include "util/c_locale.h"
#include "util/dib.h"
#include "util/fiber_tls.h"
#include "util/file_save.h"
#include "util/host_io.h"
#include "util/file_url.h"
#include "util/str_conv.h"
#include "util/filetime.h"
#include "util/guest_probe.h"
#include "util/istream_read.h"
#include "util/oleaut_decl.h"
#include "util/com_alloc.h"
#include "util/com_box.h"
#include "util/com_publish.h"
#include "util/com_slots.h"
#include "util/guest_copy.h"
#include "util/poke_rollback.h"
#include "util/peek_len.h"
#include "util/try_alloc.h"
#include "util/k32_alloc.h"
#include "util/call_refs.h"
#include "util/stack_room.h"
#include "util/try_shared.h"
#include "util/box_vec.h"
#include "util/builtin_api.h"
#include "util/unwind_undo.h"
#include "util/com_cold.h"
#include "util/sysv_lock.h"
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
#include <locale.h>
#include <math.h>
#include <pthread.h>
#include <stdarg.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <wctype.h>
#include <algorithm>
#include <deque>
#include <map>
#include <memory>
#include <new>
#include <string>
#include <unordered_set>
#include <vector>

extern "C" {
WINAPI HRESULT tt_VariantChangeTypeEx(VARIANT *dst, const VARIANT *src, LCID lcid, USHORT flags, VARTYPE vt);
}

namespace {

__attribute__((always_inline)) static inline bool oa_poke_u16(void *dst, uint16_t v) noexcept
{
    uintptr_t a = reinterpret_cast<uintptr_t>(dst);
    return a != 0u && a + sizeof(v) - 1u >= a && tt_probe_poke_u16(dst, v);
}
__attribute__((always_inline)) static inline bool oa_poke_u32(void *dst, uint32_t v) noexcept
{
    return tt::com_poke_u32_ms(static_cast<uint32_t *>(dst), v);
}
__attribute__((always_inline)) static inline bool oa_poke_u64(void *dst, uint64_t v) noexcept
{
    uintptr_t a = reinterpret_cast<uintptr_t>(dst);
    return a != 0u && a + sizeof(v) - 1u >= a && tt_probe_poke_u64(dst, v);
}

#define EXT_API(dll, name) ({ static void *tt_slot_ = nullptr; tt_cached_builtin(&tt_slot_, "" dll, "" name); })
TT_DEFINE_CACHED_API(ext_api)

struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
struct UDATE_ { SYSTEMTIME_ st; USHORT wDayOfYear; };
static_assert(sizeof(UDATE_) == 18, "UDATE layout");

constexpr long OLE_EPOCH_DAYS = -25569; /* 1899-12-30 relative to 1970-01-01 */

long days_from_civil(long y, unsigned m, unsigned d)
{
    return (long)tt_days_from_civil(y, (int)m, (int)d);
}

void civil_from_days(long z, long *y, unsigned *m, unsigned *d)
{
    int64_t yr = 0;
    int mo = 0, da = 0;
    tt_civil_from_days(z, &yr, &mo, &da);
    *y = (long)yr;
    *m = (unsigned)mo;
    *d = (unsigned)da;
}

bool is_leap(long y) { return tt_is_leap_year(y); }

unsigned day_of_year(long y, unsigned m, unsigned d)
{
    static const unsigned cum[12] = { 0, 31, 59, 90, 120, 151, 181, 212, 243, 273, 304, 334 };
    unsigned doy = cum[(m - 1) % 12] + d;
    if (m > 2 && is_leap(y)) doy++;
    return doy;
}

std::u16string get_locale_str(LCID lcid, DWORD lctype, const char16_t *fallback)
{
    WCHAR buf[128] = {};
    auto gli = (int (WINAPI *)(LCID, DWORD, WCHAR *, int))EXT_API("kernel32", "GetLocaleInfoW");
    int n = gli ? gli(lcid, lctype, buf, 128) : 0;
    if (n > 1) return std::u16string((const char16_t *)buf, (size_t)(n - 1));
    return fallback ? std::u16string(fallback) : std::u16string();
}

BSTR u16_to_bstr(const std::u16string &s)
{
    return tt_alloc_bstr(s);
}

std::u16string utf8_to_u16(const char *s)
{
    std::u16string r;
    if (!s) return r;
    while (*s) r.push_back((char16_t)(unsigned char)*s++);
    return r;
}

} // namespace

/* ================================================================== UDATE & Month/Weekday Names (6 exports) */

static WINAPI HRESULT tt_VarUdateFromDate(DATE dateIn, ULONG dwFlags, UDATE_ *pudateOut)
{
    (void)dwFlags;
    if (!pudateOut) return E_INVALIDARG;
    if (!isfinite(dateIn) || dateIn <= -657435.0 || dateIn >= 2958466.0) return E_INVALIDARG;

    double ip = trunc(dateIn);
    double frac = fabs(dateIn - ip);
    long secs = lround(frac * 86400.0);
    long days = (long)ip;
    if (secs >= 86400) {
        secs -= 86400;
        days += (dateIn < 0.0) ? -1 : 1;
    }
    long y = 0;
    unsigned m = 0, d = 0;
    civil_from_days(days + OLE_EPOCH_DAYS, &y, &m, &d);
    if (y < 100 || y > 9999) return E_INVALIDARG;

    pudateOut->st.wYear = (WORD)y;
    pudateOut->st.wMonth = (WORD)m;
    pudateOut->st.wDay = (WORD)d;
    pudateOut->st.wDayOfWeek = (WORD)(((days + OLE_EPOCH_DAYS) % 7 + 11) % 7);
    pudateOut->st.wHour = (WORD)(secs / 3600);
    pudateOut->st.wMinute = (WORD)((secs / 60) % 60);
    pudateOut->st.wSecond = (WORD)(secs % 60);
    pudateOut->st.wMilliseconds = 0;
    pudateOut->wDayOfYear = (USHORT)day_of_year(y, m, d);
    return S_OK;
}

static WINAPI HRESULT tt_VarDateFromUdateEx(UDATE_ *pudateIn, LCID lcid, ULONG dwFlags, DATE *pdateOut)
{
    (void)lcid;
    if (!pudateIn || !pdateOut) return E_INVALIDARG;
    const SYSTEMTIME_ &st = pudateIn->st;

    /* VAR_VALIDDATE: no rollover, every field in its range (Win11 26100: day 0 or month 13 is E_INVALIDARG) */
    const bool valid_only = (dwFlags & 4 /* VAR_VALIDDATE */) != 0;
    if (valid_only && (st.wHour > 23 || st.wMinute > 59 || st.wSecond > 59)) return E_INVALIDARG;

    long base_days = 0;
    long extra_days = 0;
    if (!(dwFlags & 1 /* VAR_TIMEVALUEONLY */)) {
        long year = (short)st.wYear;
        if (year > 9999 || year < -9999) return E_INVALIDARG;
        if (year < 100) year += (year <= 49) ? 2000 : 1900;   /* Windows 1903+ two-digit cutoff; negative years roll back from 2000 */
        if (valid_only) {
            static const unsigned char mdays[12] = { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 };
            if (st.wMonth < 1 || st.wMonth > 12 || st.wDay < 1 || st.wDay > mdays[st.wMonth - 1] ||
                (st.wMonth == 2 && st.wDay == 29 && !is_leap(year)))
                return E_INVALIDARG;
        }

        /* Windows allows signed month/day/hour/minute/second rollover in VarDateFromUdate */
        long m0 = (long)(short)st.wMonth - 1;
        long y_adj = m0 >= 0 ? (m0 / 12) : ((m0 - 11) / 12);
        year += y_adj;
        long month = (m0 - y_adj * 12) + 1;

        base_days = days_from_civil(year, (unsigned)month, 1) - OLE_EPOCH_DAYS;
        extra_days = (long)(short)st.wDay - 1;
    }

    long total_secs = (long)(short)st.wHour * 3600L + (long)(short)st.wMinute * 60L + (long)(short)st.wSecond;
    long t_days = total_secs >= 0 ? (total_secs / 86400L) : ((total_secs - 86399L) / 86400L);
    extra_days += t_days;
    total_secs -= t_days * 86400L;

    bool time_only = (dwFlags & 1 /* VAR_TIMEVALUEONLY */) != 0;
    bool date_only = !time_only && (dwFlags & 2 /* VAR_DATEVALUEONLY */) != 0;
    long days = time_only ? 0 : (base_days + extra_days);
    if (!time_only && (days < -657434L || days > 2958465L)) return E_INVALIDARG;
    double frac = date_only ? 0.0 : ((double)total_secs / 86400.0);
    double res = (days >= 0) ? ((double)days + frac) : ((double)days - frac);
    if (res <= -657435.0 || res >= 2958466.0) return E_INVALIDARG;
    *pdateOut = res;
    tt_set_last_error(0);
    return S_OK;
}

static WINAPI HRESULT tt_VarDateFromUdate(UDATE_ *pudateIn, ULONG dwFlags, DATE *pdateOut)
{
    return tt_VarDateFromUdateEx(pudateIn, 0x0409, dwFlags, pdateOut);
}

static HRESULT oa_poke_bstr(BSTR *out, BSTR b, HRESULT fail_hr = E_POINTER)
{
    if (!b) return E_OUTOFMEMORY;
    if (!tt_probe_poke_copy(out, &b, sizeof b)) { tt_SysFreeString(b); return fail_hr; }
    return S_OK;
}

static WINAPI HRESULT tt_VarMonthName(int iMonth, int fAbbrev, ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pbstrOut || iMonth < 1 || iMonth > 12) return E_INVALIDARG;
    BSTR z = nullptr;
    if (!tt_probe_poke_copy(pbstrOut, &z, sizeof z)) return E_POINTER;
    static const char16_t *const full[12] = {
        u"January", u"February", u"March", u"April", u"May", u"June",
        u"July", u"August", u"September", u"October", u"November", u"December"
    };
    static const char16_t *const abbr[12] = {
        u"Jan", u"Feb", u"Mar", u"Apr", u"May", u"Jun",
        u"Jul", u"Aug", u"Sep", u"Oct", u"Nov", u"Dec"
    };
    DWORD no_ov = (dwFlags & 0x0004 /* LOCALE_NOUSEROVERRIDE */) ? 0x80000000u : 0u;
    DWORD lctype = (fAbbrev ? 0x44u : 0x38u) + (DWORD)(iMonth - 1);
    std::u16string s = get_locale_str(0x0400 /* LOCALE_USER_DEFAULT */, lctype | no_ov,
                                      fAbbrev ? abbr[iMonth - 1] : full[iMonth - 1]);
    return oa_poke_bstr(pbstrOut, u16_to_bstr(s), E_POINTER);
}

static WINAPI HRESULT tt_VarWeekdayName(int iWeekday, int fAbbrev, int iFirstDay, ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pbstrOut || iWeekday < 1 || iWeekday > 7 || iFirstDay < 0 || iFirstDay > 7) return E_INVALIDARG;
    BSTR z = nullptr;
    if (!tt_probe_poke_copy(pbstrOut, &z, sizeof z)) return E_POINTER;
    /* LOCALE_SDAYNAME1..7 are Mon..Sun (0x2A..0x30), abbrev 0x31..0x37.
     * In Automation: 1=Sunday, 2=Monday, ..., 7=Saturday; iFirstDay==0 uses LOCALE_IFIRSTDAYOFWEEK. */
    DWORD no_ov = (dwFlags & 0x0004) ? 0x80000000u : 0u;
    int first = iFirstDay;
    if (first == 0) {
        std::u16string fd = get_locale_str(0x0400, 0x100Cu | no_ov, u"6");
        int loc_fd = (!fd.empty() && fd[0] >= u'0' && fd[0] <= u'6') ? (int)(fd[0] - u'0') : 6;
        first = (loc_fd == 6) ? 1 : (loc_fd + 2);
    }
    int sun_idx = ((first - 1) + (iWeekday - 1)) % 7; /* 0=Sun, 1=Mon, ..., 6=Sat */
    int loc_idx = (sun_idx == 0) ? 6 : (sun_idx - 1); /* 0=Mon .. 6=Sun */
    static const char16_t *const full[7] = {
        u"Monday", u"Tuesday", u"Wednesday", u"Thursday", u"Friday", u"Saturday", u"Sunday"
    };
    static const char16_t *const abbr[7] = {
        u"Mon", u"Tue", u"Wed", u"Thu", u"Fri", u"Sat", u"Sun"
    };
    DWORD lctype = (fAbbrev ? 0x31u : 0x2Au) + (DWORD)loc_idx;
    std::u16string s = get_locale_str(0x0400, lctype | no_ov, fAbbrev ? abbr[loc_idx] : full[loc_idx]);
    return oa_poke_bstr(pbstrOut, u16_to_bstr(s), E_POINTER);
}

static WINAPI HRESULT tt_GetAltMonthNames(LCID lcid, WCHAR ***prgp)
{
    if (!prgp) return E_INVALIDARG;
    /* Russian, Polish, and Arabic locales have genitive/alternate month names on Windows;
     * all other locales (e.g. en-US 0x0409) return NULL + S_OK. */
    WORD lang = (WORD)(lcid & 0x3FFu);
    static_assert(sizeof(char16_t) == sizeof(WCHAR), "WCHAR must be 16-bit");
    static char16_t ru_m[12][16] = {
        u"\u044F\u043D\u0432\u0430\u0440\u044F", u"\u0444\u0435\u0432\u0440\u0430\u043B\u044F",
        u"\u043C\u0430\u0440\u0442\u0430", u"\u0430\u043F\u0440\u0435\u043B\u044F",
        u"\u043C\u0430\u044F", u"\u0438\u044E\u043D\u044F",
        u"\u0438\u044E\u043B\u044F", u"\u0430\u0432\u0433\u0443\u0441\u0442\u0430",
        u"\u0441\u0435\u043D\u0442\u044F\u0431\u0440\u044F", u"\u043E\u043A\u0442\u044F\u0431\u0440\u044F",
        u"\u043D\u043E\u044F\u0431\u0440\u044F", u"\u0434\u0435\u043A\u0430\u0431\u0440\u044F"
    };
    static WCHAR *ru_ptrs[13] = {
        reinterpret_cast<WCHAR *>(ru_m[0]), reinterpret_cast<WCHAR *>(ru_m[1]),
        reinterpret_cast<WCHAR *>(ru_m[2]), reinterpret_cast<WCHAR *>(ru_m[3]),
        reinterpret_cast<WCHAR *>(ru_m[4]), reinterpret_cast<WCHAR *>(ru_m[5]),
        reinterpret_cast<WCHAR *>(ru_m[6]), reinterpret_cast<WCHAR *>(ru_m[7]),
        reinterpret_cast<WCHAR *>(ru_m[8]), reinterpret_cast<WCHAR *>(ru_m[9]),
        reinterpret_cast<WCHAR *>(ru_m[10]), reinterpret_cast<WCHAR *>(ru_m[11]), nullptr
    };
    static char16_t pl_m[12][16] = {
        u"stycznia", u"lutego", u"marca", u"kwietnia", u"maja", u"czerwca",
        u"lipca", u"sierpnia", u"wrze\u015Bnia", u"pa\u017Adziernika", u"listopada", u"grudnia"
    };
    static WCHAR *pl_ptrs[13] = {
        reinterpret_cast<WCHAR *>(pl_m[0]), reinterpret_cast<WCHAR *>(pl_m[1]),
        reinterpret_cast<WCHAR *>(pl_m[2]), reinterpret_cast<WCHAR *>(pl_m[3]),
        reinterpret_cast<WCHAR *>(pl_m[4]), reinterpret_cast<WCHAR *>(pl_m[5]),
        reinterpret_cast<WCHAR *>(pl_m[6]), reinterpret_cast<WCHAR *>(pl_m[7]),
        reinterpret_cast<WCHAR *>(pl_m[8]), reinterpret_cast<WCHAR *>(pl_m[9]),
        reinterpret_cast<WCHAR *>(pl_m[10]), reinterpret_cast<WCHAR *>(pl_m[11]), nullptr
    };
    static char16_t ar_m[12][16] = {
        u"\u0645\u062D\u0631\u0645",
        u"\u0635\u0641\u0631",
        u"\u0631\u0628\u064A\u0639 \u0627\u0644\u0623\u0648\u0644",
        u"\u0631\u0628\u064A\u0639 \u0627\u0644\u062B\u0627\u0646\u064A",
        u"\u062C\u0645\u0627\u062F\u0649 \u0627\u0644\u0623\u0648\u0644\u0649",
        u"\u062C\u0645\u0627\u062F\u0649 \u0627\u0644\u062B\u0627\u0646\u064A\u0629",
        u"\u0631\u062C\u0628",
        u"\u0634\u0639\u0628\u0627\u0646",
        u"\u0631\u0645\u0636\u0627\u0646",
        u"\u0634\u0648\u0627\u0644",
        u"\u0630\u0648 \u0627\u0644\u0642\u0639\u062F\u0629",
        u"\u0630\u0648 \u0627\u0644\u062D\u062C\u0629"
    };
    static WCHAR *ar_ptrs[13] = {
        reinterpret_cast<WCHAR *>(ar_m[0]), reinterpret_cast<WCHAR *>(ar_m[1]),
        reinterpret_cast<WCHAR *>(ar_m[2]), reinterpret_cast<WCHAR *>(ar_m[3]),
        reinterpret_cast<WCHAR *>(ar_m[4]), reinterpret_cast<WCHAR *>(ar_m[5]),
        reinterpret_cast<WCHAR *>(ar_m[6]), reinterpret_cast<WCHAR *>(ar_m[7]),
        reinterpret_cast<WCHAR *>(ar_m[8]), reinterpret_cast<WCHAR *>(ar_m[9]),
        reinterpret_cast<WCHAR *>(ar_m[10]), reinterpret_cast<WCHAR *>(ar_m[11]), nullptr
    };
    WCHAR **res = nullptr;
    if (lang == 0x19 /* LANG_RUSSIAN */) res = ru_ptrs;
    else if (lang == 0x15 /* LANG_POLISH */) res = pl_ptrs;
    else if (lang == 0x01 /* LANG_ARABIC */) res = ar_ptrs;
    return tt::com_poke_ptr_ms(reinterpret_cast<void **>(prgp), res) ? S_OK : E_INVALIDARG;
}

/* ================================================================== VarFormat* & Tokenization (7 exports) */

namespace {

__attribute__((format(printf, 3, 4)))
int oa_ext_c_snprintf(char *buf, size_t sz, const char *fmt, ...) noexcept
{
    locale_t loc = tt_c_numeric_locale();
    locale_t prev = loc ? uselocale(loc) : (locale_t)0;
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(buf, sz, fmt, ap);
    va_end(ap);
    if (loc && prev) uselocale(prev);
    return n;
}

/* Dynamic %.*f formatter supporting full IEEE-754 double range without truncation (H2) */
std::string fmt_fixed_double(double v, int prec)
{
    if (prec < 0) prec = 0;
    if (prec > 99) prec = 99;
    int need = oa_ext_c_snprintf(nullptr, 0, "%.*f", prec, v);
    if (need <= 0 || need > 1024) return "0";
    std::string out((size_t)need + 1, '\0');
    oa_ext_c_snprintf(&out[0], out.size(), "%.*f", prec, v);
    out.resize((size_t)need);
    return out;
}

/* v >= 0 with prec fraction digits as VarFormat does: from the 15 significant digits VarBstrFromR8 gives, rounding
 * half away from zero (12.5 -> "13", 1.005 -> "1.01"), not printf's binary round-half-even */
static std::string fmt_fixed_r8(double v, int prec)
{
    if (prec < 0) prec = 0;
    if (prec > 99) prec = 99;
    char e15[40];
    oa_ext_c_snprintf(e15, sizeof e15, "%.14e", v);
    const char *ep = strchr(e15, 'e');
    if (!ep || !isfinite(v)) return fmt_fixed_double(v, prec);
    long ex = strtol(ep + 1, nullptr, 10);   /* the place of d[0]: 10^ex */
    std::string d(1, e15[0]);
    d.append(e15 + 2, (size_t)(ep - e15 - 2));
    long keep = ex + 1 + prec;               /* digits left of the rounding place */
    if (keep < 0) d.clear();
    else if (keep < (long)d.size()) {
        bool up = d[(size_t)keep] >= '5';
        d.resize((size_t)keep);
        for (long i = keep - 1; up && i >= 0; i--) {
            if (d[(size_t)i] == '9') d[(size_t)i] = '0';
            else { d[(size_t)i]++; up = false; }
        }
        if (up) { d.insert(d.begin(), '1'); ex++; }
    }
    auto at = [&](long i) { return i >= 0 && i < (long)d.size() ? d[(size_t)i] : '0'; };
    std::string out;
    for (long i = 0; i <= ex; i++) out.push_back(at(i));
    if (out.empty()) out.push_back('0');
    if (prec) {
        out.push_back('.');
        for (long i = ex + 1; i <= ex + prec; i++) out.push_back(at(i));
    }
    return out;
}

/* Format a floating-point number with precision, leading zero, grouping, negative parens, currency/percent */
HRESULT format_number_core(double val, LCID lcid, int num_dig, int inc_lead, int use_parens, int group_dig,
                           bool is_percent, bool is_currency, BSTR *pbstrOut)
{
    if (!isfinite(val)) return DISP_E_OVERFLOW;
    std::u16string dec_sep = get_locale_str(lcid, is_currency ? 0x16 : 0x0E, u".");
    std::u16string thou_sep = get_locale_str(lcid, is_currency ? 0x17 : 0x0F, u",");
    std::u16string curr_sym = is_currency ? get_locale_str(lcid, 0x14, u"$") : std::u16string();

    if (num_dig < 0) num_dig = 2;
    if (num_dig > 99) return E_INVALIDARG;
    if (is_percent) {
        val *= 100.0;
        if (!isfinite(val)) return DISP_E_OVERFLOW;
    }

    bool neg = val < 0.0;
    double aval = fabs(val);
    double rounded = aval;
    if (num_dig <= 15) {
        double scale = pow(10.0, num_dig);
        double scaled = aval * scale;
        if (isfinite(scaled) && scaled < 4503599627370496.0 /* 2^52 */) {
            rounded = round(scaled) / scale;
        }
    }
    if (rounded == 0.0) neg = false;

    std::string raw = fmt_fixed_double(rounded, num_dig);
    size_t dot = raw.find('.');
    std::string int_part = (dot == std::string::npos) ? raw : raw.substr(0, dot);
    std::string frac_part = (dot == std::string::npos) ? "" : raw.substr(dot + 1);

    /* Leading zero suppression */
    if (inc_lead == 0 && int_part == "0" && !frac_part.empty()) {
        int_part.clear();
    }

    /* Thousands grouping */
    std::u16string out_int;
    if (group_dig != 0 && int_part.size() > 3) {
        size_t len = int_part.size();
        for (size_t i = 0; i < len; i++) {
            if (i > 0 && (len - i) % 3 == 0) out_int += thou_sep;
            out_int.push_back((char16_t)(unsigned char)int_part[i]);
        }
    } else {
        for (char c : int_part) out_int.push_back((char16_t)(unsigned char)c);
    }

    std::u16string body = out_int;
    if (!frac_part.empty()) {
        body += dec_sep;
        for (char c : frac_part) body.push_back((char16_t)(unsigned char)c);
    }
    if (is_percent) body.push_back(u'%');

    std::u16string res;
    if (neg && use_parens == -1) {
        res.push_back(u'(');
        if (is_currency) res += curr_sym;
        res += body;
        res.push_back(u')');
    } else {
        if (neg) res.push_back(u'-');
        if (is_currency) res += curr_sym;
        res += body;
    }
    return oa_poke_bstr(pbstrOut, u16_to_bstr(res), E_INVALIDARG);
}

bool wci_eq(const WCHAR *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (tt_downcase16_hot(*a) != tt_downcase16_hot((WCHAR)(unsigned char)*b)) return false;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

/* Format token header stored in rgbTok by VarTokenizeFormatString */
struct FormatTokHeader {
    uint32_t magic;       /* 'VFMT' */
    int32_t first_day;
    int32_t first_week;
    uint32_t lcid;
    uint32_t fmt_len;     /* in WCHARs (excluding NUL) */
    /* followed by fmt_len + 1 WCHARs of the format string */
};
constexpr uint32_t VFMT_MAGIC = 0x544D4656u;

/* first_day: 1 Sunday .. 7 Saturday, 0 the system's (Sunday), for "w" */
HRESULT format_date_pattern(DATE dt, const WCHAR *fmt, LCID lcid, BSTR *out, int first_day = 0)
{
    UDATE_ ud = {};
    HRESULT hr = tt_VarUdateFromDate(dt, 0, &ud);
    if (hr < 0) return hr;

    std::u16string res;
    bool has_ampm = false;
    for (const WCHAR *q = fmt; *q;) {
        if (*q == '\\' && q[1]) { q += 2; continue; }
        if (*q == '"' || *q == '\'') {
            WCHAR qc = *q++;
            while (*q && *q != qc) q++;
            if (*q == qc) q++;
            continue;
        }
        if ((q[0] == 'a' || q[0] == 'A') && (q[1] == 'm' || q[1] == 'M') && q[2] == '/') { has_ampm = true; break; }
        if ((q[0] == 'a' || q[0] == 'A') && q[1] == '/' && (q[2] == 'p' || q[2] == 'P')) { has_ampm = true; break; }
        q++;
    }

    int hour12 = ud.st.wHour % 12;
    if (hour12 == 0) hour12 = 12;
    bool is_pm = ud.st.wHour >= 12;
    auto app_num = [&](int v, int width) {
        char b[32];
        snprintf(b, sizeof b, "%0*d", width, v);
        res += utf8_to_u16(b);
    };

    char last = 0;   /* the last date token: "m" after an hour is minutes */
    for (const WCHAR *p = fmt; *p;) {
        if (*p == '\\' && p[1]) { res.push_back((char16_t)p[1]); p += 2; continue; }
        if (*p == '"' || *p == '\'') {
            WCHAR q = *p++;
            while (*p && *p != q) res.push_back((char16_t)*p++);
            if (*p == q) p++;
            continue;
        }
        /* AM/PM or A/P */
        if ((p[0] == 'a' || p[0] == 'A') && (p[1] == 'm' || p[1] == 'M') && p[2] == '/' &&
            (p[3] == 'p' || p[3] == 'P') && (p[4] == 'm' || p[4] == 'M')) {
            bool upper = (p[0] == 'A');
            res += is_pm ? (upper ? u"PM" : u"pm") : (upper ? u"AM" : u"am");
            p += 5; continue;
        }
        if ((p[0] == 'a' || p[0] == 'A') && p[1] == '/' && (p[2] == 'p' || p[2] == 'P')) {
            bool upper = (p[0] == 'A');
            res += is_pm ? (upper ? u"P" : u"p") : (upper ? u"A" : u"a");
            p += 3; continue;
        }
        WCHAR c = (WCHAR)tt_downcase16_hot(*p);
        if (c == 'w' && tt_downcase16_hot(p[1]) != 'w') {   /* weekday number from the first day of the week */
            int fd = first_day >= 1 && first_day <= 7 ? first_day - 1 : 0;
            app_num((ud.st.wDayOfWeek - fd + 7) % 7 + 1, 1);
            p++; last = 'w';
            continue;
        }
        if (c == 'w') {   /* ww: week of the year, the first week holding January 1 */
            int fd = first_day >= 1 && first_day <= 7 ? first_day - 1 : 0;
            int jan1 = ((ud.st.wDayOfWeek - (ud.wDayOfYear - 1) % 7) % 7 + 7) % 7;
            app_num((ud.wDayOfYear - 1 + (jan1 - fd + 7) % 7) / 7 + 1, 1);
            p += 2; last = 'w';
            continue;
        }
        if (c == 'q') { app_num((ud.st.wMonth - 1) / 3 + 1, 1); p++; last = 'q'; continue; }
        if (c == 'c') {
            p++;
            auto vbdate = (HRESULT (WINAPI *)(DATE, LCID, ULONG, BSTR *))EXT_API("oleaut32", "VarBstrFromDate");
            BSTR ds = nullptr;
            if (vbdate && vbdate(dt, lcid, 0, &ds) == S_OK && ds) {
                res.append((const char16_t *)ds);
                tt_SysFreeString(ds);
            }
            continue;
        }
        if (c == 'y' || c == 'm' || c == 'd' || c == 'h' || c == 'n' || c == 's') {
            int cnt = 0;
            while (*p && (WCHAR)tt_downcase16_hot(*p) == c) { cnt++; p++; }
            if (c == 'y') {
                if (cnt >= 4) app_num(ud.st.wYear, 4);
                else if (cnt >= 2) { app_num(ud.st.wYear % 100, 2); if (cnt == 3) app_num(ud.wDayOfYear, 1); }   /* yyy: yy y */
                else app_num(ud.wDayOfYear, 1);
            } else if (c == 'm') {
                /* minutes right after an hour (separators between are fine), else the month */
                bool is_min = last == 'h' && cnt <= 2;
                if (is_min) app_num(ud.st.wMinute, cnt >= 2 ? 2 : 1);
                else if (cnt >= 4) {
                    BSTR mn = nullptr;
                    if (tt_VarMonthName(ud.st.wMonth, 0, 0, &mn) == S_OK && mn) { res.append((const char16_t *)mn); tt_SysFreeString(mn); }
                } else if (cnt == 3) {
                    BSTR mn = nullptr;
                    if (tt_VarMonthName(ud.st.wMonth, 1, 0, &mn) == S_OK && mn) { res.append((const char16_t *)mn); tt_SysFreeString(mn); }
                } else {
                    app_num(ud.st.wMonth, cnt == 2 ? 2 : 1);
                }
            } else if (c == 'd') {
                if (cnt >= 4) {
                    BSTR wn = nullptr;
                    if (tt_VarWeekdayName(ud.st.wDayOfWeek + 1, 0, 1, 0, &wn) == S_OK && wn) { res.append((const char16_t *)wn); tt_SysFreeString(wn); }
                } else if (cnt == 3) {
                    BSTR wn = nullptr;
                    if (tt_VarWeekdayName(ud.st.wDayOfWeek + 1, 1, 1, 0, &wn) == S_OK && wn) { res.append((const char16_t *)wn); tt_SysFreeString(wn); }
                } else {
                    app_num(ud.st.wDay, cnt == 2 ? 2 : 1);
                }
            } else if (c == 'h') {
                app_num(has_ampm ? hour12 : ud.st.wHour, cnt >= 2 ? 2 : 1);
            } else if (c == 'n') {
                app_num(ud.st.wMinute, cnt >= 2 ? 2 : 1);
            } else if (c == 's') {
                app_num(ud.st.wSecond, cnt >= 2 ? 2 : 1);
            }
            last = (char)c;
            continue;
        }
        if (*p == '/') { res += get_locale_str(lcid, 0x1D /* LOCALE_SDATE */, u"/"); p++; continue; }
        if (*p == ':') { res += get_locale_str(lcid, 0x1E /* LOCALE_STIME */, u":"); p++; continue; }
        res.push_back((char16_t)*p++);
    }
    return oa_poke_bstr(out, u16_to_bstr(res), E_INVALIDARG);
}

/* the ';'-separated sections of a format, quotes and escapes kept */
std::vector<std::basic_string<WCHAR>> format_sections(const WCHAR *fmt)
{
    std::vector<std::basic_string<WCHAR>> secs(1);
    for (const WCHAR *p = fmt; *p; p++) {
        if (*p == '\\' && p[1]) { secs.back().push_back(*p++); secs.back().push_back(*p); continue; }
        if (*p == '"') {
            secs.back().push_back(*p++);
            while (*p && *p != '"') secs.back().push_back(*p++);
            if (!*p) break;
            secs.back().push_back(*p);
            continue;
        }
        if (*p == ';') { secs.emplace_back(); continue; }
        secs.back().push_back(*p);
    }
    return secs;
}

/* A number by a user format (VB's Format): '0' and '#' digit placeholders, '.' the decimal point, ',' between
 * placeholders the thousands grouping, E+ E- e+ e- scientific, '%' scales by 100; anything else (also "..." and \x)
 * is printed where it stands. Sections: positive;negative;zero. Integer and exponent digits fill their placeholders
 * from the right (surplus digits go to the first one; from the first '0' on every place prints), fraction digits
 * from the left (at least up to the last '0'). */
HRESULT format_num_pattern(double val, const WCHAR *fmt, LCID lcid, BSTR *out)
{
    if (!isfinite(val)) return DISP_E_OVERFLOW;
    std::vector<std::basic_string<WCHAR>> secs = format_sections(fmt);
    const std::basic_string<WCHAR> *sec = &secs[0];
    bool sign = val < 0.0;
    if (val == 0.0 && secs.size() >= 3 && !secs[2].empty()) sec = &secs[2];
    else if (val < 0.0 && secs.size() >= 2 && !secs[1].empty()) { sec = &secs[1]; sign = false; }
    double v = fabs(val);

    struct Tok { char kind; char part; std::u16string text; };   /* kind: 'l' literal, '0', '#', '.', 'E'; part: i/f/e */
    std::vector<Tok> toks;
    bool grouping = false;
    char part = 'i';
    const std::basic_string<WCHAR> &f = *sec;
    for (size_t i = 0; i < f.size(); i++) {
        WCHAR c = f[i];
        if (c == '\\' && i + 1 < f.size()) { toks.push_back({ 'l', part, std::u16string(1, (char16_t)f[++i]) }); continue; }
        if (c == '"') {
            std::u16string t;
            while (++i < f.size() && f[i] != '"') t.push_back((char16_t)f[i]);
            toks.push_back({ 'l', part, t });
            continue;
        }
        if (c == '0' || c == '#') { toks.push_back({ (char)c, part, {} }); continue; }
        if (c == '.' && part == 'i') { toks.push_back({ '.', part, {} }); part = 'f'; continue; }
        if ((c == 'e' || c == 'E') && part != 'e' && i + 1 < f.size() && (f[i + 1] == '+' || f[i + 1] == '-')) {
            toks.push_back({ 'E', part, { (char16_t)c, (char16_t)f[i + 1] } });
            part = 'e'; i++;
            continue;
        }
        if (c == ',' && part == 'i' && !toks.empty() && (toks.back().kind == '0' || toks.back().kind == '#') &&
            i + 1 < f.size() && (f[i + 1] == '0' || f[i + 1] == '#')) { grouping = true; continue; }
        if (c == '%') v *= 100.0;
        toks.push_back({ 'l', part, std::u16string(1, (char16_t)c) });
    }
    if (!isfinite(v)) return DISP_E_OVERFLOW;

    int n_int = 0, int_min = 0, n_frac = 0, frac_min = 0, n_exp = 0, exp_min = 0;
    bool seen_zero = false, has_exp = false;
    for (const Tok &t : toks) {
        if (t.kind == 'E') has_exp = true;
        if (t.kind != '0' && t.kind != '#') continue;
        if (t.part == 'i') { n_int++; if (t.kind == '0') seen_zero = true; if (seen_zero) int_min++; }
        else if (t.part == 'f') { n_frac++; if (t.kind == '0') frac_min = n_frac; }
        else { n_exp++; if (t.kind == '0') exp_min++; }
    }

    /* scientific: n_int integer digits in the mantissa (none: 0.xxx) */
    int expo = 0;
    std::string raw;
    if (has_exp && v != 0.0) {
        expo = (int)floor(log10(v)) + 1 - n_int;
        raw = fmt_fixed_r8(v / pow(10.0, expo), n_frac);
        size_t idig = raw.find('.') == std::string::npos ? raw.size() : raw.find('.');
        if (n_int ? (int)idig > n_int : raw[0] != '0') {   /* rounding carried into one more digit: 9.99 -> 10.0 */
            expo++;
            raw = fmt_fixed_r8(v / pow(10.0, expo), n_frac);
        }
    } else {
        raw = fmt_fixed_r8(v, n_frac);
    }
    size_t dot = raw.find('.');
    std::string ip = dot == std::string::npos ? raw : raw.substr(0, dot);
    std::string fp = dot == std::string::npos ? "" : raw.substr(dot + 1);
    if (ip == "0") ip.clear();
    while ((int)ip.size() < int_min) ip.insert(ip.begin(), '0');
    while ((int)fp.size() > frac_min && fp.back() == '0') fp.pop_back();
    std::string ed = std::to_string(expo < 0 ? -expo : expo);
    while ((int)ed.size() < exp_min) ed.insert(ed.begin(), '0');

    std::u16string group;   /* with grouping all integer digits print at the first integer place */
    if (grouping) {
        std::u16string sep = get_locale_str(lcid, 0x0F /* LOCALE_STHOUSAND */, u",");
        for (size_t i = 0; i < ip.size(); i++) {
            if (i && (ip.size() - i) % 3 == 0) group += sep;
            group.push_back((char16_t)ip[i]);
        }
    }
    /* the digits of a right-aligned field at place k of n */
    auto place = [](std::u16string &res, const std::string &d, int k, int n) {
        int off = n - (int)d.size();   /* the place of the first digit */
        if (k == 0 && off < 0) { for (int j = 0; j <= -off; j++) res.push_back((char16_t)d[j]); return; }
        int j = k - off;
        if (j >= 0 && j < (int)d.size()) res.push_back((char16_t)d[j]);
    };

    std::u16string res;
    if (sign) res.push_back(u'-');
    std::u16string dec = get_locale_str(lcid, 0x0E /* LOCALE_SDECIMAL */, u".");
    int ii = 0, fi = 0, ei = 0;
    for (const Tok &t : toks) {
        switch (t.kind) {
        case 'l': res += t.text; break;
        case '.':
            if (!n_int) for (char ch : ip) res.push_back((char16_t)ch);   /* no integer places: the digits anyway */
            res += dec;
            break;
        case 'E':
            res.push_back(t.text[0]);
            if (t.text[1] == '+' || expo < 0) res.push_back(expo < 0 ? u'-' : u'+');
            if (!n_exp) for (char ch : ed) res.push_back((char16_t)ch);
            break;
        default:
            if (t.part == 'i') { if (grouping) { if (!ii) res += group; } else place(res, ip, ii, n_int); ii++; }
            else if (t.part == 'f') { if (fi < (int)fp.size()) res.push_back((char16_t)fp[fi]); fi++; }
            else place(res, ed, ei++, n_exp);
        }
    }
    return oa_poke_bstr(out, u16_to_bstr(res), E_INVALIDARG);
}

/* A string by a user format: '@' (a character or a space) and '&' (a character or nothing) placeholders filled from
 * the right, so missing characters leave the first places empty and surplus ones follow the last; '!' fills from the
 * left; '<' / '>' lower / upper case (both: neither); anything else is printed where it stands. */
HRESULT format_str_pattern(const WCHAR *str, const WCHAR *fmt, BSTR *out)
{
    std::basic_string<WCHAR> f = format_sections(fmt)[0];
    size_t len = str ? tt_wcslen(str) : 0;
    bool lower = false, upper = false, ltr = false;
    size_t places = 0;
    for (size_t i = 0; i < f.size(); i++) {
        if (f[i] == '\\') { i++; continue; }
        if (f[i] == '"') { while (++i < f.size() && f[i] != '"') {} continue; }
        if (f[i] == '@' || f[i] == '&') places++;
        else if (f[i] == '<') lower = true;
        else if (f[i] == '>') upper = true;
        else if (f[i] == '!') ltr = true;
    }
    if (lower && upper) lower = upper = false;
    auto cs = [&](WCHAR ch) { return (char16_t)(lower ? tt_downcase16_hot(ch) : upper ? tt_upcase16_hot(ch) : ch); };
    size_t empty = places > len ? places - len : 0, pos = 0, k = 0;
    std::u16string res;
    for (size_t i = 0; i < f.size(); i++) {
        WCHAR c = f[i];
        if (c == '\\' && i + 1 < f.size()) { res.push_back((char16_t)f[++i]); continue; }
        if (c == '"') { while (++i < f.size() && f[i] != '"') res.push_back((char16_t)f[i]); continue; }
        if (c == '<' || c == '>' || c == '!') continue;
        if (c != '@' && c != '&') { res.push_back((char16_t)c); continue; }
        bool blank = ltr ? k >= places - empty : k < empty;
        if (blank) { if (c == '@') res.push_back(u' '); }
        else if (pos < len) res.push_back(cs(str[pos++]));
        k++;
    }
    while (pos < len) res.push_back(cs(str[pos++]));
    return oa_poke_bstr(out, u16_to_bstr(res), E_INVALIDARG);
}

} // namespace

static WINAPI HRESULT tt_VarTokenizeFormatString(WCHAR *pstrFormat, BYTE *rgbTok, int cbTok, int iFirstDay,
                                                 int iFirstWeek, LCID lcid, int *pcbActual)
{
    if (!rgbTok || cbTok < 0) return E_INVALIDARG;
    std::u16string fmt;
    if (pstrFormat) {
        bool oom = false;
        if (!tt_peek_guest_wstr(pstrFormat, fmt, false, &oom))
            return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    }
    size_t flen = fmt.size();
    size_t str_chars = 0, str_bytes = 0, needed = 0;
    if (flen > (size_t)UINT32_MAX ||
        !tt::checked_add(flen, (size_t)1u, &str_chars) ||
        !tt::checked_mul(str_chars, sizeof(WCHAR), &str_bytes) ||
        !tt::checked_add(sizeof(FormatTokHeader), str_bytes, &needed) ||
        needed > (size_t)INT_MAX)
        return E_OUTOFMEMORY;
    if (pcbActual) {
        int actual = (int)needed;
        if (!tt_poke_copy(pcbActual, &actual, sizeof(actual))) return E_INVALIDARG;
    }
    if ((size_t)cbTok < needed) return (HRESULT)0x80020013u /* DISP_E_BUFFERTOOSMALL */;
    if (!tt_mem_writable(rgbTok, needed)) return E_INVALIDARG;

    FormatTokHeader hdr = {};
    hdr.magic = VFMT_MAGIC;
    hdr.first_day = iFirstDay;
    hdr.first_week = iFirstWeek;
    hdr.lcid = lcid;
    hdr.fmt_len = (uint32_t)flen;
    if (!tt_poke_copy(rgbTok, &hdr, sizeof(hdr))) return E_INVALIDARG;
    WCHAR *dst = (WCHAR *)(rgbTok + sizeof(hdr));
    if (flen && !tt_poke_copy(dst, fmt.data(), flen * sizeof(WCHAR))) return E_INVALIDARG;
    WCHAR nul = 0;
    if (!tt_poke_copy(dst + flen, &nul, sizeof(nul))) return E_INVALIDARG;
    return S_OK;
}

[[gnu::noinline]] static WINAPI HRESULT var_format_num_common(VARIANT *pvarIn, int iNumDig, int iIncLead, int iUseParens,
                                     int iGroup, ULONG dwFlags, bool as_pct, bool as_cur, BSTR *pbstrOut)
{
    (void)dwFlags;
    if (!pvarIn || !pbstrOut || !tt_mem_readable(pvarIn, sizeof(VARIANT)) || !tt_mem_writable(pbstrOut, sizeof(BSTR)))
        return E_INVALIDARG;
    if (iNumDig < -1 || iNumDig > 99 || iIncLead < -2 || iIncLead > 0 || iUseParens < -2 || iUseParens > 0 || iGroup < -2 || iGroup > 0) {
        tt_set_last_error(0);
        return E_INVALIDARG;
    }
    if (!tt::com_clear(pbstrOut)) return E_INVALIDARG;
    if (pvarIn->vt == VT_EMPTY || pvarIn->vt == VT_NULL) return S_OK;
    VARIANT r; tt_VariantInit(&r);
    HRESULT hr = tt_VariantChangeTypeEx(&r, pvarIn, 0x0400, 0, VT_R8);
    if (hr < 0) return hr;
    return format_number_core(r.dblVal, 0x0400, iNumDig < 0 ? 2 : iNumDig,
                              iIncLead == -2 ? -1 : iIncLead,
                              iUseParens == -2 ? 0 : iUseParens,
                              iGroup == -2 ? -1 : iGroup, as_pct, as_cur, pbstrOut);
}

static WINAPI HRESULT tt_VarFormatNumber(VARIANT *pvarIn, int iNumDig, int iIncLead, int iUseParens,
                                         int iGroup, ULONG dwFlags, BSTR *pbstrOut)
{
    return var_format_num_common(pvarIn, iNumDig, iIncLead, iUseParens, iGroup, dwFlags, false, false, pbstrOut);
}

static WINAPI HRESULT tt_VarFormatPercent(VARIANT *pvarIn, int iNumDig, int iIncLead, int iUseParens,
                                          int iGroup, ULONG dwFlags, BSTR *pbstrOut)
{
    return var_format_num_common(pvarIn, iNumDig, iIncLead, iUseParens, iGroup, dwFlags, true, false, pbstrOut);
}

static WINAPI HRESULT tt_VarFormatCurrency(VARIANT *pvarIn, int iNumDig, int iIncLead, int iUseParens,
                                           int iGroup, ULONG dwFlags, BSTR *pbstrOut)
{
    return var_format_num_common(pvarIn, iNumDig, iIncLead, iUseParens, iGroup, dwFlags, false, true, pbstrOut);
}

static WINAPI HRESULT tt_VarFormatDateTime(VARIANT *pvarIn, int iNamedFormat, ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pvarIn || !pbstrOut || iNamedFormat < 0 || iNamedFormat > 4 ||
        !tt_mem_readable(pvarIn, sizeof(VARIANT)) || !tt_mem_writable(pbstrOut, sizeof(BSTR)))
        return E_INVALIDARG;
    if (!tt_poke(pbstrOut, (BSTR)nullptr)) return E_INVALIDARG;
    if (pvarIn->vt == VT_NULL) return S_OK;
    VARIANT dv; tt_VariantInit(&dv);
    HRESULT hr = tt_VariantChangeTypeEx(&dv, pvarIn, 0x0400, 0, VT_DATE);
    if (hr < 0) return hr;

    BSTR out = nullptr;
    auto vbdate = (HRESULT (WINAPI *)(DATE, LCID, ULONG, BSTR *))EXT_API("oleaut32", "VarBstrFromDate");
    if (iNamedFormat == 0 /* vbGeneralDate */) {
        hr = vbdate ? vbdate(dv.date, 0x0400, dwFlags, &out) : E_FAIL;
    } else if (iNamedFormat == 1 /* vbLongDate */) {
        static const WCHAR pat[] = { 'd','d','d','d',',',' ','m','m','m','m',' ','d',',',' ','y','y','y','y',0 };
        hr = format_date_pattern(dv.date, pat, 0x0400, &out);
    } else if (iNamedFormat == 2 /* vbShortDate */) {
        hr = vbdate ? vbdate(dv.date, 0x0400, dwFlags | 2 /* VAR_DATEVALUEONLY */, &out) : E_FAIL;
    } else if (iNamedFormat == 3 /* vbLongTime */) {
        hr = vbdate ? vbdate(dv.date, 0x0400, dwFlags | 1 /* VAR_TIMEVALUEONLY */, &out) : E_FAIL;
    } else {
        /* 4 = vbShortTime (24-hour HH:MM) */
        static const WCHAR pat[] = { 'h','h',':','n','n',0 };
        hr = format_date_pattern(dv.date, pat, 0x0400, &out);
    }
    if (hr >= 0 && !tt_poke(pbstrOut, out)) {
        if (out) tt_SysFreeString(out);
        return E_INVALIDARG;
    }
    return hr;
}

static WINAPI HRESULT tt_VarFormatFromTokens(VARIANT *pvarIn, WCHAR *pstrFormat, BYTE *pbTokCur,
                                             ULONG dwFlags, BSTR *pbstrOut, LCID lcid)
{
    if (!pvarIn || !pbstrOut || !tt_mem_readable(pvarIn, sizeof(VARIANT)) || !tt_mem_writable(pbstrOut, sizeof(BSTR)))
        return E_INVALIDARG;
    if (!tt_poke(pbstrOut, (BSTR)nullptr)) return E_INVALIDARG;

    const WCHAR *fmt = pstrFormat;
    std::basic_string<WCHAR> fmt_copy;
    if (fmt) {
        size_t flen = 0;
        if (!tt_peek_len(fmt, &flen)) return E_INVALIDARG;
        if (!tt::try_str_reserve(fmt_copy, flen)) return E_OUTOFMEMORY;
        fmt_copy.assign(fmt, flen);
        fmt = fmt_copy.c_str();
    }
    std::basic_string<WCHAR> tok_fmt_copy;
    int first_day = 0;
    if (pbTokCur) {
        if (!tt_mem_readable(pbTokCur, sizeof(FormatTokHeader))) return E_INVALIDARG;
        FormatTokHeader hdr = {};
        memcpy(&hdr, pbTokCur, sizeof hdr);
        if (hdr.magic == VFMT_MAGIC && hdr.fmt_len <= 4096) {
            first_day = hdr.first_day;
            if (!fmt) {
                size_t bytes = (size_t)hdr.fmt_len * sizeof(WCHAR);
                if (bytes && !tt_mem_readable(pbTokCur + sizeof hdr, bytes)) return E_INVALIDARG;
                tok_fmt_copy.resize(hdr.fmt_len);
                if (bytes) memcpy(&tok_fmt_copy[0], pbTokCur + sizeof hdr, bytes);
                fmt = tok_fmt_copy.c_str();
            }
            if (!lcid) lcid = hdr.lcid;
        }
    }
    if (!lcid) lcid = 0x0400;

    if (pvarIn->vt == VT_NULL) return S_OK;   /* Windows: no string for Null */

    if (!fmt || !*fmt) {
        VARIANT s; tt_VariantInit(&s);
        HRESULT hr = tt_VariantChangeTypeEx(&s, pvarIn, lcid, (USHORT)dwFlags, VT_BSTR);
        if (hr < 0) return hr;
        if (!tt_poke(pbstrOut, s.bstrVal)) {
            if (s.bstrVal) tt_SysFreeString(s.bstrVal);
            return E_INVALIDARG;
        }
        return S_OK;
    }

    /* Named formats */
    if (wci_eq(fmt, "General Number")) {
        VARIANT s; tt_VariantInit(&s);
        HRESULT hr = tt_VariantChangeTypeEx(&s, pvarIn, lcid, 0, VT_BSTR);
        if (hr >= 0 && !tt_poke(pbstrOut, s.bstrVal)) {
            if (s.bstrVal) tt_SysFreeString(s.bstrVal);
            return E_INVALIDARG;
        }
        return hr;
    }
    if (wci_eq(fmt, "Currency")) return tt_VarFormatCurrency(pvarIn, 2, -1, 0, -1, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Fixed"))    return tt_VarFormatNumber(pvarIn, 2, -1, 0, 0, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Standard")) return tt_VarFormatNumber(pvarIn, 2, -1, 0, -1, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Percent"))  return tt_VarFormatPercent(pvarIn, 2, -1, 0, 0, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Scientific")) {
        VARIANT rv; tt_VariantInit(&rv);
        HRESULT hr = tt_VariantChangeTypeEx(&rv, pvarIn, lcid, 0, VT_R8);
        static const WCHAR sci[] = { '0','.','0','0','E','+','0','0',0 };
        return hr < 0 ? hr : format_num_pattern(rv.dblVal, sci, lcid, pbstrOut);
    }
    if (wci_eq(fmt, "Yes/No") || wci_eq(fmt, "True/False") || wci_eq(fmt, "On/Off")) {
        if (pvarIn->vt == VT_EMPTY) return S_OK;   /* Win11 26100: Empty -> S_OK, *pbstrOut = NULL */
        VARIANT b; tt_VariantInit(&b);
        HRESULT hr = tt_VariantChangeTypeEx(&b, pvarIn, lcid, 0, VT_BOOL);
        if (hr < 0) return hr;
        bool t = b.boolVal != 0;
        const char16_t *s = wci_eq(fmt, "Yes/No") ? (t ? u"Yes" : u"No")
                          : wci_eq(fmt, "True/False") ? (t ? u"True" : u"False")
                          : (t ? u"On" : u"Off");
        BSTR out = u16_to_bstr(s);
        if (!out) return E_OUTOFMEMORY;
        if (!tt_poke(pbstrOut, out)) { tt_SysFreeString(out); return E_INVALIDARG; }
        return S_OK;
    }
    if (wci_eq(fmt, "General Date")) return tt_VarFormatDateTime(pvarIn, 0, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Long Date"))    return tt_VarFormatDateTime(pvarIn, 1, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Short Date") || wci_eq(fmt, "Medium Date")) return tt_VarFormatDateTime(pvarIn, 2, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Long Time"))    return tt_VarFormatDateTime(pvarIn, 3, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Medium Time")) {   /* 12-hour hours:minutes */
        VARIANT dv; tt_VariantInit(&dv);
        HRESULT hr = tt_VariantChangeTypeEx(&dv, pvarIn, lcid, 0, VT_DATE);
        static const WCHAR mt[] = { 'h','h',':','n','n',' ','A','M','/','P','M',0 };
        return hr < 0 ? hr : format_date_pattern(dv.date, mt, lcid, pbstrOut);
    }
    if (wci_eq(fmt, "Short Time"))   return tt_VarFormatDateTime(pvarIn, 4, dwFlags, pbstrOut);

    /* Detect date pattern vs number pattern vs string pattern (skipping quoted & escaped literals, M5) */
    bool has_num_spec = false, has_date_spec = false, has_str_spec = false;
    for (const WCHAR *q = fmt; *q;) {
        if (*q == '\\' && q[1]) { q += 2; continue; }
        if (*q == '"' || *q == '\'') {
            WCHAR qc = *q++;
            while (*q && *q != qc) q++;
            if (*q == qc) q++;
            continue;
        }
        WCHAR c = (WCHAR)tt_downcase16_hot(*q++);
        if (c == '0' || c == '#') has_num_spec = true;
        else if (c == 'y' || c == 'm' || c == 'd' || c == 'h' || c == 'n' || c == 's' || c == 'c' || c == 'w' || c == 'q')
            has_date_spec = true;
        else if (c == 'a' && (*q == '/' || (tt_downcase16_hot(q[0]) == 'm' && q[1] == '/'))) has_date_spec = true;   /* a/p, am/pm */
        else if (c == '@' || c == '&' || c == '<' || c == '>') has_str_spec = true;
    }

    if (has_date_spec && !has_num_spec) {
        VARIANT dv; tt_VariantInit(&dv);
        HRESULT hr = tt_VariantChangeTypeEx(&dv, pvarIn, lcid, 0, VT_DATE);
        if (hr < 0 && (pvarIn->vt & 0xfff) == VT_BSTR) {   /* a number in a string is a date too ("39697.11") */
            VARIANT rv; tt_VariantInit(&rv);
            if (tt_VariantChangeTypeEx(&rv, pvarIn, lcid, 0, VT_R8) >= 0) { dv.vt = VT_DATE; dv.date = rv.dblVal; hr = S_OK; }
        }
        if (hr < 0) return hr;
        return format_date_pattern(dv.date, fmt, lcid, pbstrOut, first_day);
    }
    /* numbers also take formats of literals only ("pos";"neg") */
    if (has_num_spec || (!has_str_spec && !has_date_spec && (pvarIn->vt & 0xfff) != VT_BSTR)) {
        /* Empty is no number: an empty string, not the zero section (Win11 26100) */
        if (pvarIn->vt == VT_EMPTY) {
            BSTR out = tt_SysAllocStringLen(nullptr, 0);
            if (!out) return E_OUTOFMEMORY;
            if (!tt_poke(pbstrOut, out)) { tt_SysFreeString(out); return E_INVALIDARG; }
            return S_OK;
        }
        VARIANT rv; tt_VariantInit(&rv);
        HRESULT hr = tt_VariantChangeTypeEx(&rv, pvarIn, lcid, 0, VT_R8);
        if (hr < 0) return hr;
        return format_num_pattern(rv.dblVal, fmt, lcid, pbstrOut);
    }
    if (has_str_spec || (pvarIn->vt & 0xfff) == VT_BSTR) {
        VARIANT sv; tt_VariantInit(&sv);
        HRESULT hr = tt_VariantChangeTypeEx(&sv, pvarIn, lcid, 0, VT_BSTR);
        if (hr < 0) return hr;
        hr = format_str_pattern(sv.bstrVal, fmt, pbstrOut);
        tt_VariantClear(&sv);
        return hr;
    }

    VARIANT sv; tt_VariantInit(&sv);
    HRESULT hr = tt_VariantChangeTypeEx(&sv, pvarIn, lcid, 0, VT_BSTR);
    if (hr >= 0 && !tt_poke(pbstrOut, sv.bstrVal)) {
        if (sv.bstrVal) tt_SysFreeString(sv.bstrVal);
        return E_INVALIDARG;
    }
    return hr;
}

static WINAPI HRESULT tt_VarFormat(VARIANT *pvarIn, WCHAR *pstrFormat, int iFirstDay, int iFirstWeek,
                                   ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pvarIn || !pbstrOut) return E_INVALIDARG;
    if (iFirstDay < 0 || iFirstDay > 7 || iFirstWeek < 0 || iFirstWeek > 3) return E_INVALIDARG;
    size_t flen = 0;
    if (pstrFormat && !tt_peek_len(pstrFormat, &flen)) return E_INVALIDARG;
    size_t tok_flen = flen < 32768 ? flen : 32768;
    size_t tok_sz = sizeof(FormatTokHeader) + (tok_flen + 1) * sizeof(WCHAR);
    std::vector<BYTE> tok;
    if (!tt::try_vec_grow(tok, tok_sz)) return E_OUTOFMEMORY;
    tok.resize(tok_sz);
    HRESULT hr = tt_VarTokenizeFormatString(pstrFormat, tok.data(), (int)tok.size(), iFirstDay, iFirstWeek, 0x0400, nullptr);
    if (hr < 0) return hr;
    return tt_VarFormatFromTokens(pvarIn, pstrFormat, tok.data(), dwFlags, pbstrOut, 0x0400);
}

/* ================================================================== OLE Font & Picture Objects (10 exports) */

/* External-linkage COM interfaces so GCC IPA never devirtualizes guest-implemented objects (C1) */
namespace tt_oleaut_com {

struct IFont_ : tt::IUnknown {
    virtual HRESULT WINAPI get_Name(BSTR *pname) = 0;
    virtual HRESULT WINAPI put_Name(BSTR name) = 0;
    virtual HRESULT WINAPI get_Size(CY_ *psize) = 0;
    virtual HRESULT WINAPI put_Size(CY_ size) = 0;
    virtual HRESULT WINAPI get_Bold(BOOL *pbold) = 0;
    virtual HRESULT WINAPI put_Bold(BOOL bold) = 0;
    virtual HRESULT WINAPI get_Italic(BOOL *pitalic) = 0;
    virtual HRESULT WINAPI put_Italic(BOOL italic) = 0;
    virtual HRESULT WINAPI get_Underline(BOOL *punderline) = 0;
    virtual HRESULT WINAPI put_Underline(BOOL underline) = 0;
    virtual HRESULT WINAPI get_Strikethrough(BOOL *pstrikethrough) = 0;
    virtual HRESULT WINAPI put_Strikethrough(BOOL strikethrough) = 0;
    virtual HRESULT WINAPI get_Weight(SHORT *pweight) = 0;
    virtual HRESULT WINAPI put_Weight(SHORT weight) = 0;
    virtual HRESULT WINAPI get_Charset(SHORT *pcharset) = 0;
    virtual HRESULT WINAPI put_Charset(SHORT charset) = 0;
    virtual HRESULT WINAPI get_hFont(HANDLE *phfont) = 0;
    virtual HRESULT WINAPI Clone(IFont_ **ppfont) = 0;
    virtual HRESULT WINAPI IsEqual(IFont_ *pfontOther) = 0;
    virtual HRESULT WINAPI SetRatio(LONG cyLogical, LONG cyHimetric) = 0;
    virtual HRESULT WINAPI QueryTextMetrics(void *pTM) = 0;
    virtual HRESULT WINAPI AddRefHfont(HANDLE hFont) = 0;
    virtual HRESULT WINAPI ReleaseHfont(HANDLE hFont) = 0;
    virtual HRESULT WINAPI SetHdc(HANDLE hDC) = 0;
};

struct IPicture_ : tt::IUnknown {
    virtual HRESULT WINAPI get_Handle(UINT *pHandle) = 0;
    virtual HRESULT WINAPI get_hPal(UINT *phPal) = 0;
    virtual HRESULT WINAPI get_Type(SHORT *pType) = 0;
    virtual HRESULT WINAPI get_Width(LONG *pWidth) = 0;
    virtual HRESULT WINAPI get_Height(LONG *pHeight) = 0;
    virtual HRESULT WINAPI Render(HANDLE hDC, LONG x, LONG y, LONG cx, LONG cy,
                                  LONG xSrc, LONG ySrc, LONG cxSrc, LONG cySrc, const void *pRcWBounds) = 0;
    virtual HRESULT WINAPI set_hPal(UINT hPal) = 0;
    virtual HRESULT WINAPI get_CurDC(HANDLE *phDC) = 0;
    virtual HRESULT WINAPI SelectPicture(HANDLE hDCIn, HANDLE *phDCOut, UINT *phBmpOut) = 0;
    virtual HRESULT WINAPI get_KeepOriginalFormat(BOOL *pKeep) = 0;
    virtual HRESULT WINAPI put_KeepOriginalFormat(BOOL keep) = 0;
    virtual HRESULT WINAPI PictureChanged() = 0;
    virtual HRESULT WINAPI SaveAsFile(IStream_ *pStream, BOOL fSaveMemCopy, LONG *pCbSize) = 0;
    virtual HRESULT WINAPI get_Attributes(DWORD *pDwAttr) = 0;
};

struct IPersistStream_pic : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI IsDirty() = 0;
    virtual HRESULT WINAPI Load(IStream_ *pStm) = 0;
    virtual HRESULT WINAPI Save(IStream_ *pStm, BOOL fClearDirty) = 0;
    virtual HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) = 0;
};

struct IPersistPropertyBag_ : tt::IUnknown {
    virtual HRESULT WINAPI GetClassID(GUID *pClassID) = 0;
    virtual HRESULT WINAPI InitNew() = 0;
    virtual HRESULT WINAPI Load(tt::IUnknown *pPropBag, tt::IUnknown *pErrorLog) = 0;
    virtual HRESULT WINAPI Save(tt::IUnknown *pPropBag, BOOL fClearDirty, BOOL fSaveAllProperties) = 0;
};

struct IPropertyBag_font : tt::IUnknown {
    virtual HRESULT WINAPI Read(const WCHAR *name, VARIANT *v, tt::IUnknown *log) = 0;
    virtual HRESULT WINAPI Write(const WCHAR *name, VARIANT *v) = 0;
};

struct ICreateTypeInfo_ : tt::IUnknown {
    virtual HRESULT WINAPI SetGuid(const GUID &guid) = 0;
    virtual HRESULT WINAPI SetTypeFlags(UINT uTypeFlags) = 0;
    virtual HRESULT WINAPI SetDocString(WCHAR *pStrDoc) = 0;
    virtual HRESULT WINAPI SetHelpContext(DWORD dwHelpContext) = 0;
    virtual HRESULT WINAPI SetVersion(WORD wMajorVerNum, WORD wMinorVerNum) = 0;
    virtual HRESULT WINAPI AddRefTypeInfo(ITypeInfo *pTInfo, HREFTYPE *phRefType) = 0;
    virtual HRESULT WINAPI AddFuncDesc(UINT index, FUNCDESC *pFuncDesc) = 0;
    virtual HRESULT WINAPI AddImplType(UINT index, HREFTYPE hRefType) = 0;
    virtual HRESULT WINAPI SetImplTypeFlags(UINT index, INT implTypeFlags) = 0;
    virtual HRESULT WINAPI SetAlignment(WORD cbAlignment) = 0;
    virtual HRESULT WINAPI SetSchema(WCHAR *pStrSchema) = 0;
    virtual HRESULT WINAPI AddVarDesc(UINT index, VARDESC *pVarDesc) = 0;
    virtual HRESULT WINAPI SetFuncAndParamNames(UINT index, WCHAR **rgszNames, UINT cNames) = 0;
    virtual HRESULT WINAPI SetVarName(UINT index, WCHAR *szName) = 0;
    virtual HRESULT WINAPI SetTypeDescAlias(TYPEDESC *pTDescAlias) = 0;
    virtual HRESULT WINAPI DefineFuncAsDllEntry(UINT index, WCHAR *szDllName, WCHAR *szProcName) = 0;
    virtual HRESULT WINAPI SetFuncDocString(UINT index, WCHAR *szDocString) = 0;
    virtual HRESULT WINAPI SetVarDocString(UINT index, WCHAR *szDocString) = 0;
    virtual HRESULT WINAPI SetFuncHelpContext(UINT index, DWORD dwHelpContext) = 0;
    virtual HRESULT WINAPI SetVarHelpContext(UINT index, DWORD dwHelpContext) = 0;
    virtual HRESULT WINAPI SetMops(UINT index, BSTR bstrMops) = 0;
    virtual HRESULT WINAPI SetTypeIdldesc(IDLDESC *pIdlDesc) = 0;
    virtual HRESULT WINAPI LayOut() = 0;
};

struct ICreateTypeInfo2_ : ICreateTypeInfo_ {
    virtual HRESULT WINAPI DeleteFuncDesc(UINT index) = 0;
    virtual HRESULT WINAPI DeleteFuncDescByMemId(MEMBERID memid, int invKind) = 0;
    virtual HRESULT WINAPI DeleteVarDesc(UINT index) = 0;
    virtual HRESULT WINAPI DeleteVarDescByMemId(MEMBERID memid) = 0;
    virtual HRESULT WINAPI DeleteImplType(UINT index) = 0;
    virtual HRESULT WINAPI SetCustData(const GUID &guid, VARIANT *pVarVal) = 0;
    virtual HRESULT WINAPI SetFuncCustData(UINT index, const GUID &guid, VARIANT *pVarVal) = 0;
    virtual HRESULT WINAPI SetParamCustData(UINT indexFunc, UINT indexParam, const GUID &guid, VARIANT *pVarVal) = 0;
    virtual HRESULT WINAPI SetVarCustData(UINT index, const GUID &guid, VARIANT *pVarVal) = 0;
    virtual HRESULT WINAPI SetImplTypeCustData(UINT index, const GUID &guid, VARIANT *pVarVal) = 0;
    virtual HRESULT WINAPI SetHelpStringContext(ULONG dwHelpStringContext) = 0;
    virtual HRESULT WINAPI SetFuncHelpStringContext(UINT index, ULONG dwHelpStringContext) = 0;
    virtual HRESULT WINAPI SetVarHelpStringContext(UINT index, ULONG dwHelpStringContext) = 0;
    virtual HRESULT WINAPI Invalidate() = 0;
    virtual HRESULT WINAPI SetName(WCHAR *szName) = 0;
};

struct ICreateTypeLib_ : tt::IUnknown {
    virtual HRESULT WINAPI CreateTypeInfo(WCHAR *szName, int tkind, ICreateTypeInfo_ **ppCTInfo) = 0;
    virtual HRESULT WINAPI SetName(WCHAR *szName) = 0;
    virtual HRESULT WINAPI SetVersion(WORD wMajorVerNum, WORD wMinorVerNum) = 0;
    virtual HRESULT WINAPI SetGuid(const GUID &guid) = 0;
    virtual HRESULT WINAPI SetDocString(WCHAR *szDoc) = 0;
    virtual HRESULT WINAPI SetHelpFileName(WCHAR *szHelpFileName) = 0;
    virtual HRESULT WINAPI SetHelpContext(DWORD dwHelpContext) = 0;
    virtual HRESULT WINAPI SetLcid(LCID lcid) = 0;
    virtual HRESULT WINAPI SetLibFlags(UINT uLibFlags) = 0;
    virtual HRESULT WINAPI SaveAllChanges() = 0;
};

struct ICreateTypeLib2_ : ICreateTypeLib_ {
    virtual HRESULT WINAPI DeleteTypeInfo(WCHAR *szName) = 0;
    virtual HRESULT WINAPI SetCustData(const GUID &guid, VARIANT *pVarVal) = 0;
    virtual HRESULT WINAPI SetHelpStringContext(ULONG dwHelpStringContext) = 0;
    virtual HRESULT WINAPI SetHelpStringDll(WCHAR *szFileName) = 0;
};

/* interfaces of a font's event sinks, which the program implements */
struct IPropertyNotifySink_ : tt::IUnknown {
    virtual HRESULT WINAPI OnChanged(LONG dispid) = 0;
    virtual HRESULT WINAPI OnRequestEdit(LONG dispid) = 0;
};
struct IConnectionPoint_ : tt::IUnknown {
    virtual HRESULT WINAPI GetConnectionInterface(GUID *iid) = 0;
    virtual HRESULT WINAPI GetConnectionPointContainer(tt::IUnknown **cpc) = 0;
    virtual HRESULT WINAPI Advise(tt::IUnknown *sink, DWORD *cookie) = 0;
    virtual HRESULT WINAPI Unadvise(DWORD cookie) = 0;
    virtual HRESULT WINAPI EnumConnections(tt::IUnknown **out) = 0;
};
struct IConnectionPointContainer_ : tt::IUnknown {
    virtual HRESULT WINAPI EnumConnectionPoints(tt::IUnknown **out) = 0;
    virtual HRESULT WINAPI FindConnectionPoint(const GUID &iid, IConnectionPoint_ **cp) = 0;
};
} // namespace tt_oleaut_com

using tt_oleaut_com::IFont_;
using tt_oleaut_com::IPicture_;
using tt_oleaut_com::IPersistStream_pic;
using tt_oleaut_com::IPersistPropertyBag_;
using tt_oleaut_com::ICreateTypeInfo_;
using tt_oleaut_com::ICreateTypeInfo2_;
using tt_oleaut_com::ICreateTypeLib_;
using tt_oleaut_com::ICreateTypeLib2_;
using tt_oleaut_com::IPropertyNotifySink_;
using tt_oleaut_com::IConnectionPoint_;
using tt_oleaut_com::IConnectionPointContainer_;

namespace {

static pthread_once_t g_gdip_once = PTHREAD_ONCE_INIT;
static ULONG_PTR g_gdip_tok = 0;
static void init_gdip_once(void)
{
    auto gstart = (int (WINAPI *)(ULONG_PTR *, const void *, void *))EXT_API("gdiplus", "GdiplusStartup");
    if (gstart) {
        struct { UINT32 ver; void *cb; BOOL sup_bg, sup_ext; } inp = { 1, nullptr, FALSE, FALSE };
        gstart(&g_gdip_tok, &inp, nullptr);
    }
}

/* A DIB section of a decoded GDI+ bitmap in the source's depth, as Windows' picture loader keeps it: palette images
   get the smallest of 1/4/8 bpp that holds their palette, 24-bit RGB (JPEG) stays 24 bpp. NULL for other formats
   (the caller converts those to 32 bpp). */
static HANDLE gdip_bitmap_to_dib(void *bmp)
{
    struct LockData { UINT w, h; INT stride; INT fmt; void *scan0; UINT_PTR reserved; };
    struct Rect { INT x, y, w, h; };
    auto gfmt = (int (WINAPI *)(void *, INT *))EXT_API("gdiplus", "GdipGetImagePixelFormat");
    auto gw = (int (WINAPI *)(void *, UINT *))EXT_API("gdiplus", "GdipGetImageWidth");
    auto gh = (int (WINAPI *)(void *, UINT *))EXT_API("gdiplus", "GdipGetImageHeight");
    auto gps = (int (WINAPI *)(void *, INT *))EXT_API("gdiplus", "GdipGetImagePaletteSize");
    auto gp = (int (WINAPI *)(void *, UINT *, INT))EXT_API("gdiplus", "GdipGetImagePalette");
    auto lock = (int (WINAPI *)(void *, const Rect *, UINT, INT, LockData *))EXT_API("gdiplus", "GdipBitmapLockBits");
    auto unlock = (int (WINAPI *)(void *, LockData *))EXT_API("gdiplus", "GdipBitmapUnlockBits");
    auto cds = (HANDLE (WINAPI *)(HANDLE, const void *, UINT, void **, HANDLE, DWORD))EXT_API("gdi32", "CreateDIBSection");
    INT fmt = 0;
    UINT w = 0, h = 0;
    if (!gfmt || !gw || !gh || !gps || !gp || !lock || !unlock || !cds) return nullptr;
    if (gfmt(bmp, &fmt) || gw(bmp, &w) || gh(bmp, &h) || !w || !h) return nullptr;
    UINT sbpp = (fmt >> 8) & 0xff;
    bool indexed = (fmt & 0x10000) && (sbpp == 1 || sbpp == 4 || sbpp == 8);
    if (!indexed && fmt != 0x21808 /* PixelFormat24bppRGB */) return nullptr;
    struct { uint8_t hdr[40]; uint32_t colors[256]; } bi = {};
    UINT ncol = 0, dbpp = 24;
    if (indexed) {
        INT psz = 0;
        std::vector<UINT> pal;
        if (gps(bmp, &psz) || psz < 8 || psz > 8 + 4 * 256) return nullptr;
        pal.resize((size_t)psz / 4 + 1);
        if (gp(bmp, pal.data(), psz)) return nullptr;
        ncol = pal[1] < 256 ? pal[1] : 256;
        if (!ncol) return nullptr;
        dbpp = ncol <= 2 ? 1 : ncol <= 16 ? 4 : 8;
        for (UINT i = 0; i < ncol; i++) bi.colors[i] = pal[2 + i] & 0xffffff;   /* ARGB -> RGBQUAD (BGR0) */
    }
    uint32_t v32;
    uint16_t v16;
    v32 = 40; memcpy(bi.hdr, &v32, 4);
    v32 = w; memcpy(bi.hdr + 4, &v32, 4);
    v32 = h; memcpy(bi.hdr + 8, &v32, 4);          /* bottom-up */
    v16 = 1; memcpy(bi.hdr + 12, &v16, 2);
    v16 = (uint16_t)dbpp; memcpy(bi.hdr + 14, &v16, 2);
    v32 = ncol; memcpy(bi.hdr + 32, &v32, 4);      /* biClrUsed */
    memcpy(bi.hdr + 36, &v32, 4);                  /* biClrImportant */
    uint64_t dstride64 = 0, total64 = 0;
    if (!tt_dib_size(w, h, dbpp, &dstride64, &total64, SIZE_MAX)) return nullptr;
    Rect r = { 0, 0, (INT)w, (INT)h };
    LockData d = {};
    if (lock(bmp, &r, 1 /* ImageLockModeRead */, fmt, &d) || !d.scan0) return nullptr;
    void *bits = nullptr;
    HANDLE hbm = cds(nullptr, &bi, 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0);
    if (hbm && bits) {
        size_t dstride = (size_t)dstride64;
        for (UINT y = 0; y < h; y++) {
            const uint8_t *src = (const uint8_t *)d.scan0 + (intptr_t)y * d.stride;
            uint8_t *dst = (uint8_t *)bits + (size_t)(h - 1 - y) * dstride;
            if (!indexed) { memcpy(dst, src, (size_t)w * 3); continue; }
            for (UINT x = 0; x < w; x++) {
                size_t sb = (size_t)x * sbpp, db = (size_t)x * dbpp;
                UINT idx = (src[sb / 8] >> (8 - sbpp - sb % 8)) & ((1u << sbpp) - 1);
                if (idx >= ncol) idx = 0;
                dst[db / 8] |= (uint8_t)(idx << (8 - dbpp - db % 8));
            }
        }
    }
    unlock(bmp, &d);
    if (hbm && !bits) {
        auto del = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteObject");
        if (del) del(hbm);
        hbm = nullptr;
    }
    return hbm;
}

TT_GUID(IID_IFont_,        0xBEF6E002, 0xA874, 0x101A, 0x8B, 0xBA, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IFontDisp_,    0xBEF6E003, 0xA874, 0x101A, 0x8B, 0xBA, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IPicture_,     0x7BF80980, 0xBF32, 0x101A, 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IPictureDisp_, 0x7BF80981, 0xBF32, 0x101A, 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IDispatch_ext, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_,     0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_,0x00000109,0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistPropertyBag_, 0x37D84F60, 0x42CB, 0x11CE, 0x81, 0x35, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);
TT_GUID(CLSID_StdFont_,    0x0BE35203, 0x8F91, 0x11CE, 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);
TT_GUID(CLSID_StdPicture_, 0x0BE35204, 0x8F91, 0x11CE, 0x9D, 0xE3, 0x00, 0xAA, 0x00, 0x4B, 0xB8, 0x51);

struct FONTDESC_ {
    UINT cbSizeofstruct;
    WCHAR *lpstrName;
    CY_ cySize;
    SHORT sWeight;
    SHORT sCharset;
    BOOL fItalic;
    BOOL fUnderline;
    BOOL fStrikethrough;
};
static_assert(sizeof(FONTDESC_) == (TT_64 ? 40 : 32), "FONTDESC layout");

struct PICTDESC_ {
    UINT cbSizeofstruct;
    UINT picType;
    union {
        struct { HANDLE hbitmap; HANDLE hpal; } bmp;
        struct { HANDLE hmeta; int xExt; int yExt; } wmf;
        struct { HANDLE hicon; } icon;
        struct { HANDLE hemf; } emf;
    };
};

struct OCPFIPARAMS_ {
    ULONG cbStructSize;
    HANDLE hWndOwner;
    INT x, y;
    const WCHAR *lpszCaption;
    ULONG cObjects;
    IUnknown **lplpUnk;
    ULONG cPages;
    GUID *lpPages;
    LCID lcid;
    DISPID dispidInitialProperty;
};

enum : SHORT {
    PICTYPE_UNINITIALIZED = -1,
    PICTYPE_NONE          = 0,
    PICTYPE_BITMAP        = 1,
    PICTYPE_METAFILE      = 2,
    PICTYPE_ICON          = 3,
    PICTYPE_ENHMETAFILE   = 4,
};

struct LOGFONTW_ {
    LONG lfHeight, lfWidth, lfEscapement, lfOrientation, lfWeight;
    BYTE lfItalic, lfUnderline, lfStrikeOut, lfCharSet, lfOutPrecision, lfClipPrecision, lfQuality, lfPitchAndFamily;
    WCHAR lfFaceName[32];
};

/* IFontDisp's / IPictureDisp's type description: the dispinterface of stdole2.tlb (OLE Automation 2.0), as Windows */
static HRESULT stdole_typeinfo(const GUID &iid, UINT index, ITypeInfo **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    if (index) return DISP_E_BADINDEX;
    static const GUID LIBID_StdOle_ = { 0x00020430, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    void ***tl = nullptr;   /* ITypeLib, called through its vtable: Release 2, GetTypeInfoOfGuid 6 */
    auto load = (HRESULT (WINAPI *)(const GUID *, WORD, WORD, LCID, void ****))EXT_API("oleaut32", "LoadRegTypeLib");
    HRESULT hr = load ? load(&LIBID_StdOle_, 2, 0, 0, &tl) : E_FAIL;
    if (hr < 0 || !tl) return hr < 0 ? hr : E_FAIL;
    hr = ((HRESULT (WINAPI *)(void *, const GUID &, ITypeInfo **))(*tl)[6])(tl, iid, out);
    ((ULONG (WINAPI *)(void *))(*tl)[2])(tl);
    return hr;
}

struct OleFontImpl;
struct OleFontDispTearOff final : IDispatch {
    OleFontImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return oa_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { return stdole_typeinfo(IID_IFontDisp_, i, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override;
};

struct OleFontPropBagTearOff final : IPersistPropertyBag_ {
    OleFontImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override
    {
        return (pClassID && tt_probe_poke_copy(pClassID, &CLSID_StdFont_, sizeof(GUID))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI InitNew() override { return S_OK; }
    HRESULT WINAPI Load(tt::IUnknown *pPropBag, tt::IUnknown *pErrorLog) override;
    HRESULT WINAPI Save(tt::IUnknown *pPropBag, BOOL, BOOL) override;
};

struct OleFontPersistTearOff final : IPersistStream_pic {
    OleFontImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override
    {
        return (pClassID && tt_probe_poke_copy(pClassID, &CLSID_StdFont_, sizeof(GUID))) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(IStream_ *pStm) override;
    HRESULT WINAPI Save(IStream_ *pStm, BOOL) override;
    HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override;
    std::string bytes();
};

TT_GUID(IID_IConnectionPointContainer_, 0xB196B284, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IConnectionPoint_,   0xB196B286, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IEnumConnections_, 0xB196B287, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IEnumConnectionPoints_, 0xB196B285, 0xBAB4, 0x101A, 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
TT_GUID(IID_IFontEventsDisp_,    0x4EF6100A, 0xAF88, 0x11D0, 0x98, 0x46, 0x00, 0xC0, 0x4F, 0xC2, 0x99, 0x93);
TT_GUID(IID_IPropertyNotifySink_, 0x9BFBBC02, 0xEFF1, 0x101A, 0x84, 0xED, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07);
/* one connection point of a font (its container's lifetime); sinks are called without the lock held */
struct FontPoint final : IConnectionPoint_ {
    using SinkBox = tt::ComBoxNode<tt::IUnknown>;
    using SinkRef = tt::ComBox<tt::IUnknown>;
    OleFontImpl *o = nullptr;
    const GUID *iid = nullptr;
    std::map<DWORD, SinkRef> sinks;
    DWORD next = 0;
    ~FontPoint() = default;
    void snapshot(std::vector<tt::IUnknown *> &out);   /* appends referenced sinks */
    HRESULT WINAPI QueryInterface(const GUID &id, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetConnectionInterface(GUID *out) override { return (out && tt_probe_poke_copy(out, iid, sizeof(GUID))) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetConnectionPointContainer(tt::IUnknown **cpc) override;
    HRESULT WINAPI Advise(tt::IUnknown *sink, DWORD *cookie) override;
    HRESULT WINAPI Unadvise(DWORD cookie) override;
    HRESULT WINAPI EnumConnections(tt::IUnknown **out) override;
};
struct FontPoints final : IConnectionPointContainer_ {
    OleFontImpl *o = nullptr;
    FontPoint events, notify;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI EnumConnectionPoints(tt::IUnknown **out) override;
    HRESULT WINAPI FindConnectionPoint(const GUID &iid, IConnectionPoint_ **cp) override;
};

/* The process's HFONT cache, as Windows keeps it: fonts with equal attributes share one HFONT. int_refs counts the
   fonts that have it realized, total_refs those plus AddRefHfont - ReleaseHfont (it may go negative). An HFONT is
   deleted when both reach 0, or when the last font object goes; put_* only marks a font dirty, so the old HFONT
   lives until the next realization. Lock order: OleFontImpl::lock, then g_hfont_lock. */
struct HfontItem { HfontItem *next; HANDLE h; LOGFONTW_ lf; LONG int_refs, total_refs; };
static pthread_mutex_t g_hfont_lock = PTHREAD_MUTEX_INITIALIZER;
static HfontItem *g_hfonts;
static LONG g_font_objects;   /* live OleFontImpl objects, under g_hfont_lock */

static HfontItem **hfont_find_locked(HANDLE h)
{
    HfontItem **pp = &g_hfonts;
    while (*pp && (*pp)->h != h) pp = &(*pp)->next;
    return pp;
}
static void hfont_free_locked(HfontItem **pp)
{
    HfontItem *it = *pp;
    *pp = it->next;
    auto del = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteObject");
    if (del) del(it->h);
    delete it;
}
/* an internal reference to the HFONT for lf, created when no equal one is cached */
static HANDLE hfont_acquire(const LOGFONTW_ &lf)
{
    tt::SysvScopedLock l(g_hfont_lock);
    for (HfontItem *it = g_hfonts; it; it = it->next)
        if (!memcmp(&it->lf, &lf, sizeof(lf))) { it->int_refs++; it->total_refs++; return it->h; }
    auto cfi = (HANDLE (WINAPI *)(const LOGFONTW_ *))EXT_API("gdi32", "CreateFontIndirectW");
    HANDLE h = cfi ? cfi(&lf) : nullptr;
    if (!h) return nullptr;
    HfontItem *it = new (std::nothrow) HfontItem{ g_hfonts, h, lf, 1, 1 };
    if (!it) {
        auto del = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteObject");
        if (del) del(h);
        return nullptr;
    }
    g_hfonts = it;
    return h;
}
static void hfont_release_int(HANDLE h)
{
    tt::SysvScopedLock l(g_hfont_lock);
    HfontItem **pp = hfont_find_locked(h);
    if (!*pp) return;
    (*pp)->int_refs--; (*pp)->total_refs--;
    if (!(*pp)->int_refs && !(*pp)->total_refs) hfont_free_locked(pp);
}
/* AddRefHfont / ReleaseHfont: S_FALSE for an HFONT that is not in the cache; a release that takes the count
 * below zero is S_FALSE too, an add-ref of a cached HFONT always S_OK (Windows) */
static HRESULT hfont_ext_ref(HANDLE h, LONG delta)
{
    tt::ScopedLock l(g_hfont_lock);
    HfontItem **pp = hfont_find_locked(h);
    if (!*pp) return S_FALSE;
    (*pp)->total_refs += delta;
    return delta > 0 || (*pp)->total_refs >= 0 ? S_OK : S_FALSE;
}
static void hfont_pin(HANDLE h)
{
    tt::SysvScopedLock l(g_hfont_lock);
    HfontItem *it = *hfont_find_locked(h);
    if (it) { it->int_refs++; it->total_refs++; }
}
static void hfont_font_created() { tt::SysvScopedLock l(g_hfont_lock); g_font_objects++; }
/* a font object is gone: drops its HFONT, or the whole cache with the last font */
static void hfont_font_destroyed(HANDLE h)
{
    {
        tt::SysvScopedLock l(g_hfont_lock);
        if (--g_font_objects == 0) {
            while (g_hfonts) hfont_free_locked(&g_hfonts);
            return;
        }
    }
    if (h) hfont_release_int(h);
}

struct OleFontImpl final : IFont_ {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::basic_string<WCHAR> name;
    CY_ size = { 80000 }; /* 8pt default */
    SHORT weight = 400;
    SHORT charset = 1; /* DEFAULT_CHARSET */
    BOOL italic = FALSE, underline = FALSE, strikethrough = FALSE;
    LONG cy_logical = 96, cy_himetric = 2540;
    HANDLE hfont = nullptr;   /* realized HFONT (one internal cache reference) */
    bool dirty = true;        /* attributes changed since hfont was realized */
    OleFontDispTearOff disp;
    OleFontPersistTearOff persist;
    OleFontPropBagTearOff propbag;
    FontPoints points;
    void WINAPI changed(LONG dispid);   /* tells the sinks, after a property was set; no lock held */

    OleFontImpl() { disp.o = persist.o = propbag.o = points.o = points.events.o = points.notify.o = this; points.events.iid = &IID_IFontEventsDisp_; points.notify.iid = &IID_IPropertyNotifySink_; hfont_font_created(); }
    ~OleFontImpl()
    {
        hfont_font_destroyed(hfont);
        hfont = nullptr;
        pthread_mutex_destroy(&lock);
    }

    void invalidate_hfont_locked() { dirty = true; }

    HANDLE ensure_hfont_locked()
    {
        if (hfont && !dirty) return hfont;
        LOGFONTW_ lf = {};
        double pts = (double)size.int64 / 10000.0;
        double ratio = (cy_himetric > 0) ? ((double)cy_logical / (double)cy_himetric) : (96.0 / 2540.0);
        double h_f = pts * (2540.0 / 72.0) * ratio;
        if (!isfinite(h_f) || h_f > 32767.0) h_f = 32767.0;
        else if (h_f < -32767.0) h_f = -32767.0;
        lf.lfHeight = -(LONG)lround(h_f);
        if (lf.lfHeight == 0) lf.lfHeight = -11;
        lf.lfWeight = weight;
        lf.lfItalic = italic ? 1 : 0;
        lf.lfUnderline = underline ? 1 : 0;
        lf.lfStrikeOut = strikethrough ? 1 : 0;
        lf.lfCharSet = (BYTE)charset;
        size_t cn = name.size() < 31 ? name.size() : 31;
        if (cn) memcpy(lf.lfFaceName, name.c_str(), cn * sizeof(WCHAR));
        HANDLE nf = hfont_acquire(lf);
        if (!nf) return nullptr;
        HANDLE old = hfont;
        hfont = nf;
        dirty = false;
        if (old) hfont_release_int(old);
        return hfont;
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IFont_)
            return tt::com_publish(out, static_cast<IFont_ *>(this), this);
        if (g == IID_IFontDisp_ || g == IID_IDispatch_ext)
            return tt::com_publish(out, static_cast<IDispatch *>(&disp), this);
        if (g == IID_IPersist_ || g == IID_IPersistStream_)
            return tt::com_publish(out, static_cast<IPersistStream_pic *>(&persist), this);
        if (g == IID_IPersistPropertyBag_)
            return tt::com_publish(out, static_cast<IPersistPropertyBag_ *>(&propbag), this);
        if (g == IID_IConnectionPointContainer_)
            return tt::com_publish(out, &points, this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI get_Name(BSTR *pname) override
    {
        if (!pname) return E_POINTER;
        std::basic_string<WCHAR> nm;
        {
            tt::SysvScopedLock l(lock);
            nm = name;
        }
        return oa_poke_bstr(pname, tt_alloc_bstr(nm.data(), nm.size()), E_POINTER);
    }
    HRESULT WINAPI put_Name(BSTR nm) override
    {
        if (!nm) return (HRESULT)0x800A017C;   /* CTL_E_INVALIDPROPERTYVALUE */
        std::basic_string<WCHAR> s(nm, tt_SysStringLen(nm));
        {
            tt::SysvScopedLock l(lock);
            name = std::move(s);
            if (wci_eq(name.c_str(), "Marlett") || wci_eq(name.c_str(), "Symbol") ||
                wci_eq(name.c_str(), "Wingdings") || wci_eq(name.c_str(), "Webdings"))
                charset = 2;   /* SYMBOL_CHARSET: Windows updates charset when switching to a symbol-only face */
            invalidate_hfont_locked();
        }
        changed(0);
        return S_OK;
    }
    template <class Fn>
    __attribute__((always_inline)) HRESULT set_prop_sysv(DISPID d, Fn &&fn) { { tt::SysvScopedLock l(lock); fn(); invalidate_hfont_locked(); } changed(d); return S_OK; }
    HRESULT WINAPI TT_NOSP get_Size(CY_ *psize) override { if (!psize) return E_POINTER; CY_ v; { tt::ScopedLock l(lock); v = size; } return tt_poke_copy(psize, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Size(CY_ sz) override { { tt::ScopedLock l(lock); size = sz; invalidate_hfont_locked(); } changed(2); return S_OK; }
    HRESULT WINAPI TT_NOSP get_Bold(BOOL *p) override { if (!p) return E_POINTER; BOOL v; { tt::ScopedLock l(lock); v = (weight > 550) ? TRUE : FALSE; } return tt_poke_copy(p, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Bold(BOOL b) override { { tt::ScopedLock l(lock); weight = b ? 700 : 400; invalidate_hfont_locked(); } changed(3); return S_OK; }
    HRESULT WINAPI TT_NOSP get_Italic(BOOL *p) override { if (!p) return E_POINTER; BOOL v; { tt::ScopedLock l(lock); v = italic; } return tt_poke_copy(p, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Italic(BOOL b) override { { tt::ScopedLock l(lock); italic = b ? TRUE : FALSE; invalidate_hfont_locked(); } changed(4); return S_OK; }
    HRESULT WINAPI TT_NOSP get_Underline(BOOL *p) override { if (!p) return E_POINTER; BOOL v; { tt::ScopedLock l(lock); v = underline; } return tt_poke_copy(p, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Underline(BOOL b) override { { tt::ScopedLock l(lock); underline = b ? TRUE : FALSE; invalidate_hfont_locked(); } changed(5); return S_OK; }
    HRESULT WINAPI TT_NOSP get_Strikethrough(BOOL *p) override { if (!p) return E_POINTER; BOOL v; { tt::ScopedLock l(lock); v = strikethrough; } return tt_poke_copy(p, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Strikethrough(BOOL b) override { { tt::ScopedLock l(lock); strikethrough = b ? TRUE : FALSE; invalidate_hfont_locked(); } changed(6); return S_OK; }
    HRESULT WINAPI TT_NOSP get_Weight(SHORT *p) override { if (!p) return E_POINTER; SHORT v; { tt::ScopedLock l(lock); v = weight; } return tt_poke_copy(p, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Weight(SHORT w) override { { tt::ScopedLock l(lock); weight = w; invalidate_hfont_locked(); } changed(7); return S_OK; }
    HRESULT WINAPI TT_NOSP get_Charset(SHORT *p) override { if (!p) return E_POINTER; SHORT v; { tt::ScopedLock l(lock); v = charset; } return tt_poke_copy(p, &v, sizeof v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_Charset(SHORT c) override { { tt::ScopedLock l(lock); charset = c; invalidate_hfont_locked(); } changed(8); return S_OK; }
    HRESULT WINAPI get_hFont(HANDLE *phfont) override
    {
        if (!phfont) return E_POINTER;
        HANDLE hf = nullptr;
        {
            tt::SysvScopedLock l(lock);
            hf = ensure_hfont_locked();
        }
        if (!tt_poke_copy(phfont, &hf, sizeof hf)) return E_POINTER;
        return hf ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Clone(IFont_ **ppfont) override
    {
        if (!tt::com_clear(ppfont)) return E_POINTER;
        OleFontImpl *c = new (std::nothrow) OleFontImpl();
        if (!c) return E_OUTOFMEMORY;
        {
            tt::SysvScopedLock l(lock);
            c->name = name; c->size = size; c->weight = weight; c->charset = charset;
            c->italic = italic; c->underline = underline; c->strikethrough = strikethrough;
            c->cy_logical = cy_logical; c->cy_himetric = cy_himetric;
        }
        return tt::com_publish_owned(ppfont, static_cast<IFont_ *>(c), c);
    }
    HRESULT WINAPI IsEqual(IFont_ *other) override
    {
        if (!other) return E_POINTER;
        if (!tt_probe_com_iface(other, 18, true)) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<IFont_ *>(this));
        BSTR oname = nullptr; CY_ osz = {}; SHORT ow = 0, oc = 0; BOOL oi = 0, ou = 0, os = 0;
        HRESULT hr;
        { tt::AppCall app; hr = other->get_Name(&oname); }
        if (hr < 0) return S_FALSE;
        std::u16string oname_u16;
        if (oname) {
            bool ok_name = tt_peek_guest_wstr(oname, oname_u16);
            if ((uintptr_t)oname >= 4 && tt_mem_readable((const uint8_t *)oname - 4, 4))
                tt_SysFreeString(oname);
            if (!ok_name) return S_FALSE;
        }
        {
            tt::AppCall app;
            if (other->get_Size(&osz) < 0 || other->get_Weight(&ow) < 0 || other->get_Charset(&oc) < 0 ||
                other->get_Italic(&oi) < 0 || other->get_Underline(&ou) < 0 || other->get_Strikethrough(&os) < 0) {
                return S_FALSE;
            }
        }
        tt::SysvScopedLock l(lock);
        bool eq = (osz.int64 == size.int64 && ow == weight && oc == charset &&
                   (!!oi) == (!!italic) && (!!ou) == (!!underline) && (!!os) == (!!strikethrough) &&
                   oname_u16.size() == name.size() &&
                   (!name.size() || !memcmp(oname_u16.data(), name.data(), name.size() * sizeof(WCHAR))));
        return eq ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetRatio(LONG cyL, LONG cyH) override
    {
        if (!cyL || !cyH) return E_FAIL;
        if (cyL == 1 && cyH == 1) return S_OK;   /* leaves the scaling alone */
        tt::ScopedLock l(lock);
        cy_logical = cyL; cy_himetric = cyH;
        invalidate_hfont_locked();
        return S_OK;
    }
    HRESULT WINAPI QueryTextMetrics(void *pTM) override
    {
        if (!pTM) return E_POINTER;
        HANDLE hf = nullptr;
        {
            tt::SysvScopedLock l(lock);
            hf = ensure_hfont_locked();
            if (!hf) return E_FAIL;
            hfont_pin(hf);   /* keeps the HFONT while it is used outside the lock (H10) */
        }
        auto cdc = (HANDLE (WINAPI *)(HANDLE))EXT_API("gdi32", "CreateCompatibleDC");
        auto sel = (HANDLE (WINAPI *)(HANDLE, HANDLE))EXT_API("gdi32", "SelectObject");
        auto gtm = (BOOL (WINAPI *)(HANDLE, void *))EXT_API("gdi32", "GetTextMetricsW");
        auto ddc = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteDC");
        BOOL ok = FALSE;
        if (cdc && sel && gtm && ddc) {
            HANDLE dc = cdc(nullptr);
            if (dc) {
                HANDLE old = sel(dc, hf);
                ok = gtm(dc, pTM);
                sel(dc, old);
                ddc(dc);
            }
        }
        hfont_release_int(hf);
        return ok ? S_OK : E_FAIL;
    }
    /* the cache's HFONT, whichever font realized it */
    HRESULT WINAPI AddRefHfont(HANDLE hFont) override { return hFont ? hfont_ext_ref(hFont, 1) : E_INVALIDARG; }
    HRESULT WINAPI ReleaseHfont(HANDLE hFont) override { return hFont ? hfont_ext_ref(hFont, -1) : E_INVALIDARG; }
    HRESULT WINAPI SetHdc(HANDLE hDC) override { (void)hDC; return S_OK; }
};

static void font_drain_sink_boxes(void *p)
{
    auto *v = static_cast<std::vector<FontPoint::SinkBox *> *>(p);
    if (!v || tt_unwind_ending) return;
    tt::UnwindUndo retry(v, font_drain_sink_boxes);
    while (!v->empty()) {
        FontPoint::SinkBox *b = v->back();
        v->pop_back();
        if (b) b->unpin();
    }
    retry.end();
}
static void font_drain_sinks(void *p)
{
    auto *v = static_cast<std::vector<tt::IUnknown *> *>(p);
    if (!v || tt_unwind_ending) return;
    tt::UnwindUndo retry(v, font_drain_sinks);
    while (!v->empty()) {
        tt::IUnknown *u = v->back();
        v->pop_back();
        if (u) tt::com_release_safe(u);
    }
    retry.end();
}
void FontPoint::snapshot(std::vector<tt::IUnknown *> &out)
{
    tt::BoxVec<SinkBox *> boxes;
    if (!boxes.v) return;
    tt::UnwindUndo boxes_drain(boxes.v, font_drain_sink_boxes);
    {
        tt::SysvScopedLock l(o->lock);
        if (!tt::try_vec_grow(*boxes.v, sinks.size())) return;
        for (const auto &s : sinks) {
            SinkBox *b = s.second.node();
            if (!b) continue;
            b->pin();
            boxes.v->push_back(b);
        }
    }
    size_t out_total = 0;
    if (tt::checked_add(out.size(), boxes.v->size(), &out_total) && tt::try_vec_grow(out, out_total)) {
        for (size_t i = 0; i < boxes.v->size(); i++) {
            SinkBox *b = (*boxes.v)[i];
            if (b && tt::com_addref_safe(b->ptr)) out.push_back(b->ptr);
        }
    }
    while (!boxes.v->empty()) {
        SinkBox *b = boxes.v->back();
        boxes.v->pop_back();
        if (b) b->unpin();
    }
    boxes_drain.end();
}
HRESULT WINAPI TT_NOSP FontPoint::QueryInterface(const GUID &id, void **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(id), &g)) return E_INVALIDARG;
    if (g == IID_IUnknown || g == IID_IConnectionPoint_)
        return tt::com_publish(out, static_cast<IConnectionPoint_ *>(this), this);
    return E_NOINTERFACE;
}
ULONG WINAPI FontPoint::AddRef() { return o->AddRef(); }
ULONG WINAPI FontPoint::Release() { return o->Release(); }
HRESULT WINAPI FontPoint::GetConnectionPointContainer(tt::IUnknown **cpc)
{
    return tt::com_publish(cpc, static_cast<tt::IUnknown *>(&o->points), o);
}
HRESULT WINAPI FontPoint::Advise(tt::IUnknown *sink, DWORD *cookie)
{
    if (!sink || !oa_poke_u32(cookie, 0u)) return E_POINTER;
    if (!tt_probe_com_iface(sink, 3, true)) return E_POINTER;
    tt::SelfPin<tt::IUnknown> self_pin(static_cast<IFont_ *>(o));
    tt::IUnknown *s = nullptr;
    HRESULT qhr;
    GUID giid = *iid;
    { tt::AppCall app; qhr = sink->QueryInterface(giid, (void **)&s); }
    if (qhr < 0 || !s) return (HRESULT)0x80040202;   /* CONNECT_E_CANNOTCONNECT */
    const size_t need = (*iid == IID_IPropertyNotifySink_) ? 4 : 7;
    if (!tt_probe_com_iface(s, need, true)) { tt::com_release_safe(s); return (HRESULT)0x80040202; }
    SinkRef box = SinkRef::adopt(s);
    if (!box) return E_OUTOFMEMORY;
    DWORD ck = 0;
    {
        tt::SysvScopedLock l(o->lock);
        DWORD cand = next + 1;
        if (sinks.find(cand) == sinks.end() &&
            !tt::try_alloc_probe(sizeof(std::pair<const DWORD, SinkRef>) + 64u)) {
            l.unlock();
            box.reset();
            return E_OUTOFMEMORY;
        }
        ck = next = cand;
        sinks[ck] = std::move(box);
    }
    if (!oa_poke_u32(cookie, ck)) {
        SinkRef drop;
        {
            tt::SysvScopedLock l(o->lock);
            auto it = sinks.find(ck);
            if (it != sinks.end()) { drop = std::move(it->second); sinks.erase(it); }
        }
        drop.reset();
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI FontPoint::Unadvise(DWORD cookie)
{
    SinkRef drop;
    {
        tt::SysvScopedLock l(o->lock);
        auto it = sinks.find(cookie);
        if (it == sinks.end()) return (HRESULT)0x80040200;   /* CONNECT_E_NOCONNECTION */
        drop = std::move(it->second);
        sinks.erase(it);
    }
    drop.reset();
    return S_OK;
}
/* Safe IEnumConnections over pinned FontPoint::SinkBox entries: zero guest COM calls in
 * EnumConnections/Clone, probed tt::AppCall AddRef/Release, and CallRefs rollback in Next/Release. */
struct FontConnEnum final : tt_snap::IEnumBase<tt_snap::CONNECTDATA_> {
    LONG refs_ = 1;
    std::vector<std::pair<DWORD, FontPoint::SinkRef>> items;
    ULONG at = 0;
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs_, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs_, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD({
            tt::CallRefs refs;
            for (size_t i = items.size(); i--;) {
                if (FontPoint::SinkBox *b = items[i].second.detach())
                    refs.hold(b, [](void *p) { static_cast<FontPoint::SinkBox *>(p)->unpin(); });
            }
            items.clear();
            delete this;
        });
        return (ULONG)r;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &i, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(i), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IEnumConnections_)
            return tt::com_publish(out, this);
        return E_NOINTERFACE;
    }
    HRESULT WINAPI Next(ULONG n, tt_snap::CONNECTDATA_ *out, ULONG *got) override
    {
        if (!out) return E_POINTER;
        if (n != 1 && !got) return E_INVALIDARG;
        const ULONG base = at < (ULONG)items.size() ? at : (ULONG)items.size();
        const ULONG left = (ULONG)items.size() - base, todo = n < left ? n : left;
        if (!tt_probe_write_array(out, todo, sizeof(tt_snap::CONNECTDATA_)) || (got && !tt_mem_writable(got, sizeof *got)))
            return E_POINTER;
        if (got) {
            ULONG zero = 0;
            if (!tt_probe_poke_copy(got, &zero, sizeof zero)) return E_POINTER;
        }
        tt::CallRefs refs;
        this->AddRef();
        refs.hold(this, [](void *p) { static_cast<FontConnEnum *>(p)->Release(); });
        tt::BoxVec<tt_snap::CONNECTDATA_> staged_b;
        if (!staged_b.v || !tt::try_vec_grow(*staged_b.v, todo)) return E_OUTOFMEMORY;
        for (ULONG k = 0; k < todo; k++) {
            const auto &e = items[base + k];
            if (!tt::com_addref_safe(e.second.get()))
                return (HRESULT)0x8000FFFF /* E_UNEXPECTED */;
            refs.hold(e.second.get(), [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
            staged_b.v->push_back(tt_snap::CONNECTDATA_{ e.second.get(), e.first });
        }
        const ULONG done = (ULONG)staged_b.v->size();
        if (got && !tt_probe_poke_copy(got, &done, sizeof done)) return E_POINTER;
        if (done && !tt_probe_poke_copy(out, staged_b.v->data(), (size_t)done * sizeof(tt_snap::CONNECTDATA_))) {
            if (got) { ULONG zero = 0; (void)tt_probe_poke_copy(got, &zero, sizeof zero); }
            tt_poke_zero_rollback(out, (size_t)done * sizeof(tt_snap::CONNECTDATA_));
            return E_POINTER;
        }
        for (ULONG k = 0; k < done; k++) refs.give(items[base + k].second.get());
        const ULONG next_at = base + done;
        at = next_at <= (ULONG)items.size() ? next_at : (ULONG)items.size();
        return done == n ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Skip(ULONG n) override
    {
        const ULONG cur = at < (ULONG)items.size() ? at : (ULONG)items.size();
        const ULONG left = (ULONG)items.size() - cur;
        at = cur + (n < left ? n : left);
        return n <= left ? S_OK : S_FALSE;
    }
    HRESULT WINAPI Reset() override { at = 0; return S_OK; }
    HRESULT WINAPI Clone(tt_snap::IEnumBase<tt_snap::CONNECTDATA_> **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        auto *c = new (std::nothrow) FontConnEnum();
        if (!c) return E_OUTOFMEMORY;
        c->items.reserve(items.size());
        for (const auto &e : items) c->items.push_back(e);
        c->at = at;
        return tt::com_publish_owned(out, static_cast<tt_snap::IEnumBase<tt_snap::CONNECTDATA_> *>(c), c);
    }
};

HRESULT WINAPI FontPoint::EnumConnections(tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *en = new (std::nothrow) FontConnEnum();
    if (!en) return E_OUTOFMEMORY;
    bool oom = false;
    {
        tt::SysvScopedLock l(o->lock);
        if (!tt::try_vec_grow(en->items, sinks.size())) {
            oom = true;
        } else {
            for (const auto &s : sinks) en->items.push_back({ s.first, s.second });
        }
    }
    if (oom) { en->Release(); return E_OUTOFMEMORY; }
    return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(en), en);
}
HRESULT WINAPI FontPoints::EnumConnectionPoints(tt::IUnknown **out)
{
    if (!tt::com_clear(out)) return E_POINTER;
    auto *en = new (std::nothrow) tt_snap::SnapEnum<tt::IUnknown *>({ &events, &notify }, &IID_IEnumConnectionPoints_);
    return tt::com_publish_owned(out, static_cast<tt::IUnknown *>(en), en);
}
HRESULT WINAPI TT_NOSP FontPoints::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI FontPoints::AddRef() { return o->AddRef(); }
ULONG WINAPI FontPoints::Release() { return o->Release(); }
HRESULT WINAPI TT_NOSP FontPoints::FindConnectionPoint(const GUID &iid, IConnectionPoint_ **cp)
{
    if (!tt::com_clear(cp)) return E_POINTER;
    GUID g{};
    if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_POINTER;
    FontPoint *p = g == *events.iid ? &events : g == *notify.iid ? &notify : nullptr;
    if (!p) return (HRESULT)0x80040200;   /* CONNECT_E_NOCONNECTION */
    return tt::com_publish(cp, static_cast<IConnectionPoint_ *>(p), p);
}
void WINAPI OleFontImpl::changed(LONG dispid)
{
    static const char16_t *const names[] = { u"Name", nullptr, u"Size", u"Bold", u"Italic", u"Underline", u"Strikethrough", u"Weight", u"Charset" };
    static const GUID null_iid = {};
    if (dispid < 0 || (size_t)dispid >= sizeof(names) / sizeof(names[0])) return;
    tt::SelfPin<IFont_> self_pin(this);   /* a sink may drop the program's last reference */
    {
        tt::BoxVec<tt::IUnknown *> evs;
        if (evs.v) {
            tt::UnwindUndo evs_drain(evs.v, font_drain_sinks);
            points.events.snapshot(*evs.v);
            std::reverse(evs.v->begin(), evs.v->end());
            while (!evs.v->empty()) {   /* FontChanged(PropertyName) */
                tt::IUnknown *u = evs.v->back();
                if (!u) { evs.v->pop_back(); continue; }
                VARIANT arg; tt_VariantInit(&arg);
                arg.vt = VT_BSTR;
                arg.bstrVal = names[dispid] ? tt_SysAllocString((const WCHAR *)names[dispid]) : nullptr;
                tt::UnwindUndo bstr_u(arg.bstrVal, [](void *p) { if (p) tt_SysFreeString(static_cast<BSTR>(p)); });
                DISPPARAMS dp = { &arg, nullptr, 1, 0 };
                if (tt_probe_com_iface(u, 7, true)) {
                    tt::AppCall app;
                    ((IDispatch *)u)->Invoke(9 /* DISPID_FONT_CHANGED */, null_iid, 0, 1 /* DISPATCH_METHOD */, &dp, nullptr, nullptr, nullptr);
                }
                bstr_u.end();
                if (arg.bstrVal) tt_SysFreeString(arg.bstrVal);
                evs.v->pop_back();
                tt::com_release_safe(u);
            }
            evs_drain.end();
        }
    }
    {
        tt::BoxVec<tt::IUnknown *> nots;
        if (nots.v) {
            tt::UnwindUndo nots_drain(nots.v, font_drain_sinks);
            points.notify.snapshot(*nots.v);
            std::reverse(nots.v->begin(), nots.v->end());
            while (!nots.v->empty()) {
                tt::IUnknown *u = nots.v->back();
                if (!u) { nots.v->pop_back(); continue; }
                if (tt_probe_com_iface(u, 4, true)) { tt::AppCall app; ((IPropertyNotifySink_ *)u)->OnChanged(dispid); }
                nots.v->pop_back();
                tt::com_release_safe(u);
            }
            nots_drain.end();
        }
    }
}
HRESULT WINAPI TT_NOSP OleFontDispTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OleFontDispTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OleFontDispTearOff::Release() { return o->Release(); }
HRESULT WINAPI TT_NOSP OleFontPersistTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OleFontPersistTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OleFontPersistTearOff::Release() { return o->Release(); }
HRESULT WINAPI TT_NOSP OleFontPropBagTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OleFontPropBagTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OleFontPropBagTearOff::Release() { return o->Release(); }
HRESULT WINAPI OleFontDispTearOff::GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids)
{
    if (!names || !ids || !n) return E_INVALIDARG;
    if (!tt_probe_read_array(names, n, sizeof(WCHAR *)) || !tt_probe_write_array(ids, n, sizeof(DISPID)))
        return E_POINTER;
    static const struct { const char *n; DISPID id; } tbl[] = {
        { "Name", 0 }, { "Size", 2 }, { "Bold", 3 }, { "Italic", 4 },
        { "Underline", 5 }, { "Strikethrough", 6 }, { "Weight", 7 }, { "Charset", 8 }
    };
    /* names[0] is the member, the rest name its parameters: the properties have none (DISPID_UNKNOWN, still S_OK) */
    for (UINT i = 0; i < n; i++) {
        if (!oa_poke_u32(&ids[i], (uint32_t)(DISPID)-1)) return E_POINTER;
    }
    WCHAR *name0 = nullptr;
    if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
    std::u16string nm0;
    if (!name0 || !tt_peek_guest_wstr(name0, nm0)) return DISP_E_UNKNOWNNAME;
    for (const auto &e : tbl) {
        if (wci_eq(reinterpret_cast<const WCHAR *>(nm0.c_str()), e.n))
            return oa_poke_u32(&ids[0], (uint32_t)e.id) ? S_OK : E_POINTER;
    }
    return DISP_E_UNKNOWNNAME;
}
HRESULT WINAPI OleFontDispTearOff::Invoke(DISPID id, const GUID &riid, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    static const GUID null_iid = {};
    const GUID *piid = tt_refiid_ptr(riid);
    GUID giid{};
    if (!piid || !tt_peek_copy(&giid, piid, sizeof giid)) return E_POINTER;
    if (giid != null_iid) return (HRESULT)0x80020001;   /* DISP_E_UNKNOWNINTERFACE */
    if (ei && !tt_poke_zero(ei, sizeof *ei)) return E_POINTER;
    if (argerr && !tt_probe_write_obj(argerr)) return E_POINTER;
    if (res && !tt_probe_write_obj(res)) return E_POINTER;
    DISPPARAMS dpl{};
    if (dp) {
        if (!tt_peek_copy(&dpl, dp, sizeof dpl)) return E_INVALIDARG;
        if (dpl.cNamedArgs > dpl.cArgs || (dpl.cArgs && !dpl.rgvarg) || (dpl.cNamedArgs && !dpl.rgdispidNamedArgs))
            return E_INVALIDARG;
        if ((dpl.cArgs && !tt_probe_read_array(dpl.rgvarg, dpl.cArgs, sizeof(VARIANT))) ||
            (dpl.cNamedArgs && !tt_probe_read_array(dpl.rgdispidNamedArgs, dpl.cNamedArgs, sizeof(DISPID))))
            return E_INVALIDARG;
    }
    if (flags & 2 /* DISPATCH_PROPERTYGET */) {
        if (!res) return (HRESULT)0x8002000F;   /* DISP_E_PARAMNOTOPTIONAL */
        VARIANT out; tt_VariantInit(&out);
        if (!tt_poke_copy(res, &out, sizeof out)) return E_POINTER;
        HRESULT hr = DISP_E_MEMBERNOTFOUND;
        switch (id) {
        case 0: { BSTR b = nullptr; hr = o->get_Name(&b); if (hr >= 0) { out.vt = VT_BSTR; out.bstrVal = b; } break; }
        case 2: { tt::SysvScopedLock l(o->lock); out.vt = VT_CY; out.cyVal = o->size; hr = S_OK; break; }
        case 3: { tt::SysvScopedLock l(o->lock); out.vt = VT_BOOL; out.boolVal = (o->weight > 550) ? VARIANT_TRUE : VARIANT_FALSE; hr = S_OK; break; }
        case 4: { tt::SysvScopedLock l(o->lock); out.vt = VT_BOOL; out.boolVal = o->italic ? VARIANT_TRUE : VARIANT_FALSE; hr = S_OK; break; }
        case 5: { tt::SysvScopedLock l(o->lock); out.vt = VT_BOOL; out.boolVal = o->underline ? VARIANT_TRUE : VARIANT_FALSE; hr = S_OK; break; }
        case 6: { tt::SysvScopedLock l(o->lock); out.vt = VT_BOOL; out.boolVal = o->strikethrough ? VARIANT_TRUE : VARIANT_FALSE; hr = S_OK; break; }
        case 7: { tt::SysvScopedLock l(o->lock); out.vt = VT_I2; out.iVal = o->weight; hr = S_OK; break; }
        case 8: { tt::SysvScopedLock l(o->lock); out.vt = VT_I2; out.iVal = o->charset; hr = S_OK; break; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
        if (hr >= 0 && !tt_poke_copy(res, &out, sizeof out)) { tt_VariantClear(&out); return E_POINTER; }
        return hr;
    }
    if (flags & 4 /* DISPATCH_PROPERTYPUT */) {
        if (!dp) return (HRESULT)0x8002000F;   /* DISP_E_PARAMNOTOPTIONAL */
        if (dpl.cArgs != 1) return (HRESULT)0x8002000E;   /* DISP_E_BADPARAMCOUNT */
        VARIANT arg0;
        if (!tt_peek_copy(&arg0, &dpl.rgvarg[0], sizeof arg0)) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        switch (id) {
        case 0: if (tt_VariantChangeType(&v, &arg0, 0, VT_BSTR) < 0) return DISP_E_TYPEMISMATCH;
                {
                    tt::UnwindUndo b_undo(v.bstrVal, [](void *p) { tt_SysFreeString((BSTR)p); });
                    HRESULT hr = o->put_Name(v.bstrVal);
                    b_undo.end();
                    tt_VariantClear(&v);
                    return hr;
                }
        case 2: if (tt_VariantChangeType(&v, &arg0, 0, VT_CY) < 0) return DISP_E_TYPEMISMATCH;
                return o->set_prop_sysv(2, [&] { o->size = v.cyVal; });
        case 3: if (tt_VariantChangeType(&v, &arg0, 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->set_prop_sysv(3, [&] { o->weight = (v.boolVal != 0) ? 700 : 400; });
        case 4: if (tt_VariantChangeType(&v, &arg0, 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->set_prop_sysv(4, [&] { o->italic = (v.boolVal != 0) ? TRUE : FALSE; });
        case 5: if (tt_VariantChangeType(&v, &arg0, 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->set_prop_sysv(5, [&] { o->underline = (v.boolVal != 0) ? TRUE : FALSE; });
        case 6: if (tt_VariantChangeType(&v, &arg0, 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->set_prop_sysv(6, [&] { o->strikethrough = (v.boolVal != 0) ? TRUE : FALSE; });
        case 7: if (tt_VariantChangeType(&v, &arg0, 0, VT_I2) < 0) return DISP_E_TYPEMISMATCH;
                return o->set_prop_sysv(7, [&] { o->weight = v.iVal; });
        case 8: if (tt_VariantChangeType(&v, &arg0, 0, VT_I2) < 0) return DISP_E_TYPEMISMATCH;
                return o->set_prop_sysv(8, [&] { o->charset = v.iVal; });
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    return DISP_E_MEMBERNOTFOUND;
}

/* --- IPicture / IPictureDisp implementation --- */
struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct ICONINFO_ { BOOL fIcon; DWORD xHotspot, yHotspot; HANDLE hbmMask, hbmColor; };

/* The packed DIB of a bitmap (BITMAPINFOHEADER, full colour table, bits) as a picture file stores it: palette depths
   stay, deeper bitmaps become 24 bpp (keep32: 32 bpp stays, for icons' alpha). Empty on failure. */
static std::vector<uint8_t> packed_dib(HANDLE hbm, UINT max_bpp = 0)
{
    BITMAP_ bm = {};
    auto go = (int (WINAPI *)(HANDLE, int, void *))EXT_API("gdi32", "GetObjectW");
    auto cdc = (HANDLE (WINAPI *)(HANDLE))EXT_API("gdi32", "CreateCompatibleDC");
    auto gdb = (int (WINAPI *)(HANDLE, HANDLE, UINT, UINT, void *, void *, UINT))EXT_API("gdi32", "GetDIBits");
    auto ddc = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteDC");
    if (!hbm || !go || !cdc || !gdb || !ddc || go(hbm, (int)sizeof(bm), &bm) <= 0) return {};
    int64_t w = bm.bmWidth, h = bm.bmHeight < 0 ? -(int64_t)bm.bmHeight : bm.bmHeight;
    if (w <= 0 || h <= 0 || w > INT32_MAX || h > INT32_MAX) return {};
    UINT bpp = bm.bmBitsPixel == 1 || bm.bmBitsPixel == 4 || bm.bmBitsPixel == 8 ? bm.bmBitsPixel : 24;
    if (max_bpp && bpp > max_bpp) bpp = max_bpp;
    size_t ncol = bpp <= 8 ? (size_t)1 << bpp : 0;
    uint64_t img = 0;   /* the BMP file's 32-bit size field is the only limit */
    if (!tt_dib_size((uint64_t)w, (uint64_t)h, bpp, nullptr, &img, UINT32_MAX - 14u - 40u - 4u * 256u) || img > SIZE_MAX) return {};
    struct { uint32_t sz; int32_t w, h; uint16_t pl, bpp; uint32_t comp, isz; int32_t xp, yp; uint32_t cu, ci; uint32_t colors[256]; } bih = {
        40, (int32_t)w, (int32_t)h, 1, (uint16_t)bpp, 0, (uint32_t)img, 0, 0, 0, 0, {}
    };
    std::vector<uint8_t> out;
    if (!tt::try_vec_grow(out, 40 + 4 * ncol + (size_t)img)) return {};
    out.resize(40 + 4 * ncol + (size_t)img);
    HANDLE dc = cdc(nullptr);
    if (!dc) return {};
    int lines = gdb(dc, hbm, 0, (UINT)h, out.data() + 40 + 4 * ncol, &bih, 0 /* DIB_RGB_COLORS */);
    ddc(dc);
    if (lines <= 0) return {};
    bih.cu = bih.ci = 0;   /* GetDIBits may fill in the used colours; the file keeps the full table */
    memcpy(out.data(), &bih, 40 + 4 * ncol);
    return out;
}

struct OlePictureImpl;
struct OlePicDispTearOff final : IDispatch {
    OlePictureImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { return oa_poke_u32(n, 1u) ? S_OK : E_POINTER; }
    HRESULT WINAPI GetTypeInfo(UINT i, LCID, ITypeInfo **ti) override { return stdole_typeinfo(IID_IPictureDisp_, i, ti); }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override;
};
struct OlePicPersistTearOff final : IPersistStream_pic {
    OlePictureImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override { return tt_probe_poke_copy(pClassID, &CLSID_StdPicture_, sizeof(CLSID_StdPicture_)) ? S_OK : E_POINTER; }
    HRESULT WINAPI IsDirty() override { return S_FALSE; }
    HRESULT WINAPI Load(IStream_ *pStm) override;
    HRESULT WINAPI Save(IStream_ *pStm, BOOL fClearDirty) override;
    HRESULT WINAPI GetSizeMax(uint64_t *pcbSize) override;
};

struct OlePictureImpl final : IPicture_ {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    PICTDESC_ desc = {};
    BOOL own = FALSE;
    BOOL keep_orig = FALSE;
    LONG himetric_w = 0, himetric_h = 0;
    LONG px_w = 0, px_h = 0;
    HANDLE cur_dc = nullptr;
    std::vector<uint8_t> raw_data;
    OlePicDispTearOff disp;
    OlePicPersistTearOff persist;

    OlePictureImpl() { disp.o = this; persist.o = this; desc.cbSizeofstruct = sizeof(desc); desc.picType = PICTYPE_NONE; }
    ~OlePictureImpl()
    {
        destroy_handle_locked();
        pthread_mutex_destroy(&lock);
    }

    void destroy_handle_locked()
    {
        if (!own) return;
        if (desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
            auto del = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteObject");
            if (del) del(desc.bmp.hbitmap);
            if (desc.bmp.hpal && del) del(desc.bmp.hpal);
        } else if (desc.picType == PICTYPE_ICON && desc.icon.hicon) {
            auto di = (BOOL (WINAPI *)(HANDLE))EXT_API("user32", "DestroyIcon");
            if (di) di(desc.icon.hicon);
        } else if (desc.picType == PICTYPE_METAFILE && desc.wmf.hmeta) {
            auto dmf = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteMetaFile");
            if (dmf) dmf(desc.wmf.hmeta);
        } else if (desc.picType == PICTYPE_ENHMETAFILE && desc.emf.hemf) {
            auto de = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteEnhMetaFile");
            if (de) de(desc.emf.hemf);
        }
        desc.picType = PICTYPE_NONE;
        memset(&desc.bmp, 0, sizeof(desc.bmp));
    }

    void measure_locked()
    {
        himetric_w = himetric_h = px_w = px_h = 0;
        /* 1 pixel at 96 DPI = 2540 / 96 himetric units, rounded as MulDiv */
        if (desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
            BITMAP_ bm = {};
            auto go = (int (WINAPI *)(HANDLE, int, void *))EXT_API("gdi32", "GetObjectW");
            if (go && go(desc.bmp.hbitmap, (int)sizeof(bm), &bm) > 0) {
                px_w = bm.bmWidth;
                px_h = bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight;
                himetric_w = (LONG)(((int64_t)px_w * 2540 + 48) / 96);
                himetric_h = (LONG)(((int64_t)px_h * 2540 + 48) / 96);
            }
        } else if (desc.picType == PICTYPE_ICON && desc.icon.hicon) {
            ICONINFO_ ii = {};
            auto gii = (BOOL (WINAPI *)(HANDLE, ICONINFO_ *))EXT_API("user32", "GetIconInfo");
            auto go = (int (WINAPI *)(HANDLE, int, void *))EXT_API("gdi32", "GetObjectW");
            auto del = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteObject");
            if (gii && gii(desc.icon.hicon, &ii)) {
                BITMAP_ bm = {};
                HANDLE hb = ii.hbmColor ? ii.hbmColor : ii.hbmMask;
                if (hb && go && go(hb, (int)sizeof(bm), &bm) > 0) {
                    px_w = bm.bmWidth;
                    px_h = ii.hbmColor ? abs(bm.bmHeight) : abs(bm.bmHeight) / 2;
                    himetric_w = (LONG)(((int64_t)px_w * 2540 + 48) / 96);
                    himetric_h = (LONG)(((int64_t)px_h * 2540 + 48) / 96);
                }
                if (ii.hbmColor && del) del(ii.hbmColor);
                if (ii.hbmMask && del) del(ii.hbmMask);
            }
        } else if (desc.picType == PICTYPE_METAFILE) {
            himetric_w = desc.wmf.xExt;
            himetric_h = desc.wmf.yExt;
        } else if (desc.picType == PICTYPE_ENHMETAFILE && desc.emf.hemf) {
            /* the header's frame (in himetric already), signed as stored */
            uint8_t hdr[88] = {};
            auto gh = (UINT (WINAPI *)(HANDLE, UINT, void *))EXT_API("gdi32", "GetEnhMetaFileHeader");
            if (gh && gh(desc.emf.hemf, sizeof hdr, hdr) >= 24 + 16) {
                int32_t f[4];
                memcpy(f, hdr + 24, sizeof f);
                himetric_w = f[2] - f[0];
                himetric_h = f[3] - f[1];
            }
        }
    }

    HRESULT load_bytes_locked(const uint8_t *data, size_t sz)
    {
        if (!data || sz < 4) return E_FAIL;
        if (!tt::try_vec_grow(raw_data, sz)) return E_OUTOFMEMORY;
        destroy_handle_locked();
        raw_data.assign(data, data + sz);

        /* 1. BMP ("BM") — validate header/palette/stride bounds with 64-bit math (C5) */
        if (sz >= 54 && data[0] == 'B' && data[1] == 'M') {
            uint32_t bfOffBits = 0, biSize = 0, biCompression = 0, biClrUsed = 0;
            memcpy(&bfOffBits, data + 10, 4);
            memcpy(&biSize, data + 14, 4);
            if (biSize >= 40 && biSize <= sz - 14 && bfOffBits < sz) {
                int32_t w = 0, h = 0;
                uint16_t bpp = 0;
                memcpy(&w, data + 18, 4);
                memcpy(&h, data + 22, 4);
                memcpy(&bpp, data + 28, 2);
                memcpy(&biCompression, data + 30, 4);
                memcpy(&biClrUsed, data + 46, 4);
                int64_t ah = (h < 0) ? -(int64_t)h : (int64_t)h;
                bool valid_bpp = (bpp == 1 || bpp == 4 || bpp == 8 || bpp == 16 || bpp == 24 || bpp == 32);
                uint64_t pal_entries = 0;
                if (bpp <= 8) pal_entries = biClrUsed ? biClrUsed : (1ull << bpp);
                if (pal_entries > 256) pal_entries = 256;
                uint64_t hdr_total = 14ull + (uint64_t)biSize + pal_entries * 4ull;
                if ((biCompression == 0 /* BI_RGB */ || (biCompression == 1 /* BI_RLE8 */ && bpp == 8) || (biCompression == 2 /* BI_RLE4 */ && bpp == 4)) &&
                    valid_bpp && w > 0 && ah > 0 && ah <= INT32_MAX && hdr_total <= (uint64_t)sz) {
                    auto cds = (HANDLE (WINAPI *)(HANDLE, const void *, UINT, void **, HANDLE, DWORD))EXT_API("gdi32", "CreateDIBSection");
                    void *bits = nullptr;
                    HANDLE hbm = nullptr;
                    if (biCompression == 0) {
                        hbm = cds ? cds(nullptr, data + 14, 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0) : nullptr;
                        if (hbm && bits) {
                            uint64_t stride = (((uint64_t)(uint32_t)w * bpp + 31ull) / 32ull) * 4ull;
                            uint64_t img_bytes = stride * (uint64_t)ah;
                            size_t avail = sz - bfOffBits;
                            size_t to_copy = (avail < img_bytes) ? avail : (size_t)img_bytes;
                            if (to_copy) memcpy(bits, data + bfOffBits, to_copy);
                        }
                    } else if (cds) {
                        /* RLE8/RLE4: Windows decompresses to BI_RGB at 4bpp when palette <= 16 colors, else 8bpp */
                        uint16_t dbpp = (biCompression == 2 || pal_entries <= 16) ? 4 : 8;
                        struct { uint8_t hdr[40]; uint32_t colors[256]; } bi = {};
                        memcpy(bi.hdr, data + 14, 40);
                        uint32_t v0 = 0, v40 = 40, nc = (uint32_t)pal_entries;
                        memcpy(bi.hdr, &v40, 4);
                        memcpy(bi.hdr + 14, &dbpp, 2);
                        memcpy(bi.hdr + 16, &v0, 4);   /* BI_RGB */
                        memcpy(bi.hdr + 20, &v0, 4);   /* biSizeImage */
                        memcpy(bi.hdr + 32, &nc, 4);
                        memcpy(bi.hdr + 36, &nc, 4);
                        if (pal_entries) memcpy(bi.colors, data + 14 + biSize, (size_t)pal_entries * 4);
                        hbm = cds(nullptr, &bi, 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0);
                        if (hbm && bits) {
                            uint64_t dstride = (((uint64_t)(uint32_t)w * dbpp + 31ull) / 32ull) * 4ull;
                            auto put_px = [&](int64_t x, int64_t y, uint8_t idx) {
                                if (x < 0 || x >= (int64_t)w || y < 0 || y >= (int64_t)ah) return;
                                uint8_t *row = (uint8_t *)bits + (size_t)y * (size_t)dstride;
                                if (dbpp == 8) row[x] = idx;
                                else if (x & 1) row[x >> 1] = (uint8_t)((row[x >> 1] & 0xF0) | (idx & 0x0F));
                                else row[x >> 1] = (uint8_t)((row[x >> 1] & 0x0F) | ((idx & 0x0F) << 4));
                            };
                            const uint8_t *p = data + bfOffBits, *end = data + sz;
                            int64_t x = 0, y = 0;
                            while (end - p >= 2 && y < (int64_t)ah) {
                                uint8_t c = p[0], v = p[1]; p += 2;
                                if (c == 0) {
                                    if (v == 0) { x = 0; y++; }
                                    else if (v == 1) break;
                                    else if (v == 2) { if (end - p < 2) break; x += p[0]; y += p[1]; p += 2; }
                                    else if (biCompression == 1) {
                                        for (uint8_t k = 0; k < v && p < end; k++) put_px(x++, y, *p++);
                                        if ((v & 1) && p < end) p++;
                                    } else {
                                        size_t nb = (size_t)((v + 1) / 2);
                                        size_t step = nb + (nb & 1);
                                        size_t avail = (size_t)(end - p);
                                        for (uint8_t k = 0; k < v && (size_t)(k / 2) < nb && (size_t)(k / 2) < avail; k++)
                                            put_px(x++, y, (k & 1) ? (p[k / 2] & 0x0F) : (p[k / 2] >> 4));
                                        if (avail < step) break;
                                        p += step;
                                    }
                                } else if (biCompression == 1) {
                                    for (uint8_t k = 0; k < c; k++) put_px(x++, y, v);
                                } else {
                                    for (uint8_t k = 0; k < c; k++) put_px(x++, y, (k & 1) ? (v & 0x0F) : (v >> 4));
                                }
                            }
                        }
                    }
                    if (hbm && bits) {
                        desc.picType = PICTYPE_BITMAP;
                        desc.bmp.hbitmap = hbm;
                        desc.bmp.hpal = nullptr;
                        own = TRUE;
                        measure_locked();
                        return S_OK;
                    }
                    if (hbm) {
                        auto del = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteObject");
                        if (del) del(hbm);
                    }
                }
            }
        }

        /* 2. ICO / CUR (00 00 01 00 or 00 00 02 00) */
        if (sz >= 22 && data[0] == 0 && data[1] == 0 && (data[2] == 1 || data[2] == 2) && data[3] == 0) {
            uint16_t count = 0;
            memcpy(&count, data + 4, 2);
            if (count >= 1 && 6 + (size_t)count * 16 <= sz) {
                uint32_t bytes_in_res = 0, img_off = 0;
                memcpy(&bytes_in_res, data + 6 + 8, 4);
                memcpy(&img_off, data + 6 + 12, 4);
                if (img_off <= sz && bytes_in_res <= sz - img_off && bytes_in_res >= 16) {
                    auto cifr = (HANDLE (WINAPI *)(BYTE *, DWORD, BOOL, DWORD, int, int, UINT))EXT_API("user32", "CreateIconFromResourceEx");
                    if (cifr) {
                        HANDLE hi = cifr((BYTE *)raw_data.data() + img_off, bytes_in_res, data[2] == 1, 0x00030000, 0, 0, 0);
                        if (hi) {
                            desc.picType = PICTYPE_ICON;
                            desc.icon.hicon = hi;
                            own = TRUE;
                            measure_locked();
                            return S_OK;
                        }
                    }
                }
            }
        }

        /* 3. EMF (record type 1, signature " EMF" at offset 40) */
        if (sz >= 88 && data[0] == 1 && data[1] == 0 && data[2] == 0 && data[3] == 0 &&
            memcmp(data + 40, " EMF", 4) == 0) {
            auto semf = (HANDLE (WINAPI *)(UINT, const BYTE *))EXT_API("gdi32", "SetEnhMetaFileBits");
            if (semf) {
                HANDLE he = semf((UINT)sz, data);
                if (he) {
                    desc.picType = PICTYPE_ENHMETAFILE;
                    desc.emf.hemf = he;
                    own = TRUE;
                    measure_locked();
                    return S_OK;
                }
            }
        }

        /* 4. Placeable WMF (Aldus): a 22-byte header with the picture's box in units per inch, then the metafile */
        static const uint8_t apm_key[4] = { 0xD7, 0xCD, 0xC6, 0x9A };
        if (sz > 22 + 18 && memcmp(data, apm_key, 4) == 0) {
            int16_t box[4];
            uint16_t inch;
            memcpy(box, data + 6, sizeof box);
            memcpy(&inch, data + 14, sizeof inch);
            auto smf = (HANDLE (WINAPI *)(UINT, const BYTE *))EXT_API("gdi32", "SetMetaFileBitsEx");
            HANDLE hm = inch && smf ? smf((UINT)(sz - 22), data + 22) : nullptr;
            if (hm) {
                desc.picType = PICTYPE_METAFILE;
                desc.wmf.hmeta = hm;
                auto muldiv = [](int v, int d) { int64_t n = (int64_t)v * 2540; return (LONG)((n + (n < 0 ? -d : d) / 2) / d); };   /* MulDiv rounding */
                desc.wmf.xExt = muldiv(box[2] - box[0], inch);
                desc.wmf.yExt = muldiv(box[3] - box[1], inch);
                own = TRUE;
                measure_locked();
                return S_OK;
            }
        }

        /* 5. Fallback via GDI+ (PNG / JPEG / GIF / TIFF) */
        auto csohg = (HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))EXT_API("ole32", "CreateStreamOnHGlobal");
        auto gcb = (int (WINAPI *)(IStream_ *, void **))EXT_API("gdiplus", "GdipCreateBitmapFromStream");
        auto gch = (int (WINAPI *)(void *, HANDLE *, DWORD))EXT_API("gdiplus", "GdipCreateHBITMAPFromBitmap");
        auto gdi = (int (WINAPI *)(void *))EXT_API("gdiplus", "GdipDisposeImage");
        if (csohg && gcb && gch && gdi) {
            pthread_once(&g_gdip_once, init_gdip_once);
            HANDLE hg = tt_GlobalAlloc(0x0002 /* GMEM_MOVEABLE */, sz);
            if (hg) {
                void *p = tt_GlobalLock(hg);
                if (p) { memcpy(p, data, sz); tt_GlobalUnlock(hg); }
                IStream_ *stm = nullptr;
                if (csohg(hg, TRUE, &stm) == S_OK && stm) {
                    void *bmp = nullptr;
                    if (gcb(stm, &bmp) == 0 && bmp) {
                        HANDLE hbm = gdip_bitmap_to_dib(bmp);
                        int st = hbm ? 0 : gch(bmp, &hbm, 0);
                        gdi(bmp);
                        stm->Release();
                        if (st == 0 && hbm) {
                            desc.picType = PICTYPE_BITMAP;
                            desc.bmp.hbitmap = hbm;
                            desc.bmp.hpal = nullptr;
                            own = TRUE;
                            measure_locked();
                            return S_OK;
                        }
                    } else {
                        stm->Release();
                    }
                } else {
                    tt_GlobalFree(hg);
                }
            }
        }
        return E_FAIL;   /* Windows: a format it does not load (also plain, non-placeable metafiles) */
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_IPicture_)
            return tt::com_publish(out, static_cast<IPicture_ *>(this), this);
        if (g == IID_IPictureDisp_ || g == IID_IDispatch_ext)
            return tt::com_publish(out, static_cast<IDispatch *>(&disp), this);
        if (g == IID_IPersistStream_)
            return tt::com_publish(out, static_cast<IPersistStream_pic *>(&persist), this);
        return tt_com_qi_ftm(this, g, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI get_Handle(UINT *pHandle) override
    {
        if (!pHandle) return E_POINTER;
        UINT v = 0;
        {
            tt::ScopedLock l(lock);
            switch (desc.picType) {
            case PICTYPE_BITMAP:      v = (UINT)(uintptr_t)desc.bmp.hbitmap; break;
            case PICTYPE_METAFILE:    v = (UINT)(uintptr_t)desc.wmf.hmeta; break;
            case PICTYPE_ICON:        v = (UINT)(uintptr_t)desc.icon.hicon; break;
            case PICTYPE_ENHMETAFILE: v = (UINT)(uintptr_t)desc.emf.hemf; break;
            default:                  v = 0; break;
            }
        }
        return oa_poke_u32(pHandle, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_hPal(UINT *phPal) override
    {
        if (!phPal) return E_POINTER;
        UINT v = 0;
        {
            tt::ScopedLock l(lock);
            if (desc.picType != PICTYPE_BITMAP) return E_FAIL;   /* only bitmaps have a palette */
            v = (UINT)(uintptr_t)desc.bmp.hpal;
        }
        return oa_poke_u32(phPal, v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Type(SHORT *pType) override
    {
        if (!pType) return E_POINTER;
        SHORT v = 0;
        {
            tt::ScopedLock l(lock);
            v = (SHORT)desc.picType;
        }
        return oa_poke_u16(pType, (uint16_t)v) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI get_Width(LONG *pWidth) override { if (!pWidth) return E_POINTER; LONG v; { tt::ScopedLock l(lock); v = himetric_w; } return oa_poke_u32(pWidth, (uint32_t)v) ? S_OK : E_POINTER; }
    HRESULT WINAPI get_Height(LONG *pHeight) override { if (!pHeight) return E_POINTER; LONG v; { tt::ScopedLock l(lock); v = himetric_h; } return oa_poke_u32(pHeight, (uint32_t)v) ? S_OK : E_POINTER; }
    inline __attribute__((always_inline)) HRESULT render_locked(HANDLE hDC, LONG x, LONG y, LONG cx, LONG cy, LONG xSrc, LONG ySrc, LONG cxSrc, LONG cySrc)
    {
        if (desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
            auto cdc = (HANDLE (WINAPI *)(HANDLE))EXT_API("gdi32", "CreateCompatibleDC");
            auto sel = (HANDLE (WINAPI *)(HANDLE, HANDLE))EXT_API("gdi32", "SelectObject");
            auto sblt = (BOOL (WINAPI *)(HANDLE, int, int, int, int, HANDLE, int, int, int, int, DWORD))EXT_API("gdi32", "StretchBlt");
            auto ddc = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteDC");
            if (!cdc || !sel || !sblt || !ddc) return E_FAIL;
            HANDLE mdc = cdc(hDC);
            if (!mdc) return E_FAIL;
            HANDLE old = sel(mdc, desc.bmp.hbitmap);
            int sx = (int)((int64_t)xSrc * 96 / 2540);
            int sy = (int)((int64_t)(himetric_h - ySrc) * 96 / 2540);
            int sw = (int)((int64_t)cxSrc * 96 / 2540);
            int sh = (int)((int64_t)(-cySrc) * 96 / 2540);
            if (sw == 0) sw = px_w;
            if (sh == 0) sh = px_h;
            sblt(hDC, (int)x, (int)y, (int)cx, (int)cy, mdc, sx, sy, sw, sh, 0x00CC0020u /* SRCCOPY */);
            sel(mdc, old);
            ddc(mdc);
            return S_OK;
        }
        if (desc.picType == PICTYPE_ICON && desc.icon.hicon) {
            auto di = (BOOL (WINAPI *)(HANDLE, int, int, HANDLE, int, int, UINT, HANDLE, UINT))EXT_API("user32", "DrawIconEx");
            if (di) di(hDC, (int)x, (int)y, desc.icon.hicon, (int)cx, (int)cy, 0, nullptr, 3 /* DI_NORMAL */);
            return S_OK;
        }
        return S_OK;
    }
    template <bool Sysv>
    inline __attribute__((always_inline)) HRESULT render_t(HANDLE hDC, LONG x, LONG y, LONG cx, LONG cy, LONG xSrc, LONG ySrc, LONG cxSrc, LONG cySrc)
    {
        if (!hDC || !cx || !cy || !cxSrc || !cySrc) return (HRESULT)0x800A017C; /* CTL_E_INVALIDPROPERTYVALUE */
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock);
        return render_locked(hDC, x, y, cx, cy, xSrc, ySrc, cxSrc, cySrc);
    }
    HRESULT WINAPI Render(HANDLE hDC, LONG x, LONG y, LONG cx, LONG cy, LONG xSrc, LONG ySrc, LONG cxSrc, LONG cySrc, const void *) override
    {
        return render_t<false>(hDC, x, y, cx, cy, xSrc, ySrc, cxSrc, cySrc);
    }
    HRESULT WINAPI set_hPal(UINT hPal) override
    {
        tt::ScopedLock l(lock);
        if (desc.picType != PICTYPE_BITMAP) return E_FAIL;
        desc.bmp.hpal = (HANDLE)(uintptr_t)hPal;
        return S_OK;
    }
    HRESULT WINAPI get_CurDC(HANDLE *phDC) override { if (!phDC) return E_POINTER; HANDLE v; { tt::ScopedLock l(lock); v = cur_dc; } return tt::com_poke_ptr_ms(reinterpret_cast<void **>(phDC), v) ? S_OK : E_POINTER; }
    HRESULT WINAPI SelectPicture(HANDLE hDCIn, HANDLE *phDCOut, UINT *phBmpOut) override
    {
        if ((phDCOut && !tt_mem_writable(phDCOut, sizeof(*phDCOut))) ||
            (phBmpOut && !tt_mem_writable(phBmpOut, sizeof(*phBmpOut))))
            return E_POINTER;
        HANDLE prev_dc = nullptr;
        UINT bmp = 0;
        {
            tt::ScopedLock l(lock);
            prev_dc = cur_dc;
            bmp = (UINT)(uintptr_t)desc.bmp.hbitmap;
            cur_dc = hDCIn;
            if (hDCIn && desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
                auto sel = (HANDLE (WINAPI *)(HANDLE, HANDLE))EXT_API("gdi32", "SelectObject");
                if (sel) sel(hDCIn, desc.bmp.hbitmap);
            }
        }
        if (phDCOut && !tt::com_poke_ptr_ms(reinterpret_cast<void **>(phDCOut), prev_dc)) return E_POINTER;
        if (phBmpOut && !oa_poke_u32(phBmpOut, bmp)) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI get_KeepOriginalFormat(BOOL *pKeep) override { if (!pKeep) return E_POINTER; BOOL v; { tt::ScopedLock l(lock); v = keep_orig; } return oa_poke_u32(pKeep, (uint32_t)v) ? S_OK : E_POINTER; }
    HRESULT WINAPI put_KeepOriginalFormat(BOOL keep) override { tt::ScopedLock l(lock); keep_orig = keep ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI PictureChanged() override { return S_OK; }
    HRESULT WINAPI SaveAsFile(IStream_ *pStream, BOOL fSaveMemCopy, LONG *pCbSize) override
    {
        if (!pStream || !tt_probe_com_iface(pStream, 5, true)) return E_POINTER;
        if (pCbSize && !tt_mem_writable(pCbSize, sizeof *pCbSize)) return E_POINTER;
        /* Snapshot serialized bytes under lock, then release lock before calling guest pStream->Write (H3, C5) */
        uint8_t *buf = nullptr;
        size_t buf_sz = 0;
        HANDLE emf = nullptr;
        {
            tt::SysvScopedLock l(lock);
            if (desc.picType == PICTYPE_ENHMETAFILE) emf = desc.emf.hemf;
            if (!raw_data.empty() && (fSaveMemCopy || keep_orig)) {
                buf_sz = raw_data.size();
                buf = (uint8_t *)tt_heap_alloc(buf_sz, false);
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, raw_data.data(), buf_sz);
            } else if ((desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) || (desc.picType == PICTYPE_ICON && desc.icon.hicon)) {
                /* a BMP or ICO file of the handle. Only as a memory copy: Windows fails fSaveMemCopy=FALSE for a
                   picture that has no file data */
                if (!fSaveMemCopy) return E_FAIL;
                std::vector<uint8_t> file;
                if (desc.picType == PICTYPE_BITMAP) {
                    std::vector<uint8_t> dib = packed_dib(desc.bmp.hbitmap);
                    if (dib.empty()) return E_FAIL;
                    uint32_t off = 14 + 40, sz32;
                    uint16_t bpp;
                    memcpy(&bpp, dib.data() + 14, 2);
                    if (bpp <= 8) off += 4u << bpp;
                    if (!tt::try_vec_grow(file, 14 + dib.size())) return E_OUTOFMEMORY;
                    file.resize(14 + dib.size());
                    file[0] = 'B'; file[1] = 'M';
                    sz32 = (uint32_t)file.size();
                    memcpy(file.data() + 2, &sz32, 4);
                    memcpy(file.data() + 10, &off, 4);
                    memcpy(file.data() + 14, dib.data(), dib.size());
                } else {
                    /* ICO: one entry. A colour icon's image is its colour DIB (Windows saves 4bpp max) with doubled
                       height followed by the AND mask's bits; a monochrome icon's mask bitmap (2h rows) already is one */
                    ICONINFO_ ii = {};
                    auto gii = (BOOL (WINAPI *)(HANDLE, ICONINFO_ *))EXT_API("user32", "GetIconInfo");
                    auto del = (BOOL (WINAPI *)(HANDLE))EXT_API("gdi32", "DeleteObject");
                    if (!gii || !gii(desc.icon.hicon, &ii)) return E_FAIL;
                    std::vector<uint8_t> image = packed_dib(ii.hbmColor ? ii.hbmColor : ii.hbmMask, ii.hbmColor ? 4 : 0);
                    std::vector<uint8_t> mask = ii.hbmColor ? packed_dib(ii.hbmMask) : std::vector<uint8_t>();
                    if (del) { if (ii.hbmColor) del(ii.hbmColor); if (ii.hbmMask) del(ii.hbmMask); }
                    if (image.empty() || (ii.hbmColor && mask.size() <= 48)) return E_FAIL;
                    int32_t w, h;
                    uint16_t bpp;
                    memcpy(&w, image.data() + 4, 4);
                    memcpy(&h, image.data() + 8, 4);
                    memcpy(&bpp, image.data() + 14, 2);
                    if (ii.hbmColor) {
                        int32_t h2 = h * 2;
                        uint32_t isz = 0;
                        memcpy(image.data() + 8, &h2, 4);
                        memcpy(image.data() + 20, &isz, 4);
                        size_t comb = 0;
                        if (!tt::checked_add(image.size(), mask.size() - 48, &comb) || comb > UINT32_MAX - 22u ||
                            !tt::try_vec_grow(image, comb)) return E_OUTOFMEMORY;
                        image.insert(image.end(), mask.begin() + 48, mask.end());   /* past header + 2 colours */
                    } else {
                        h /= 2;
                    }
                    size_t fsz = 0;
                    if (image.size() > UINT32_MAX - 22u || !tt::checked_add((size_t)22, image.size(), &fsz) ||
                        !tt::try_vec_grow(file, fsz)) return E_OUTOFMEMORY;
                    uint32_t res = (uint32_t)image.size(), off = 22;
                    uint16_t dir[3] = { 0, 1, 1 }, planes = 1;
                    file.resize(fsz);
                    uint8_t *f = file.data();
                    memcpy(f, dir, 6);
                    f[6] = (uint8_t)(w < 256 ? w : 0); f[7] = (uint8_t)(h < 256 ? h : 0);
                    f[8] = bpp <= 4 ? (uint8_t)(1u << bpp) : 0;
                    memcpy(f + 10, &planes, 2); memcpy(f + 12, &bpp, 2);
                    memcpy(f + 14, &res, 4); memcpy(f + 18, &off, 4);
                    memcpy(f + 22, image.data(), image.size());
                }
                buf_sz = file.size();
                buf = (uint8_t *)tt_heap_alloc(buf_sz, false);
                if (!buf) return E_OUTOFMEMORY;
                memcpy(buf, file.data(), buf_sz);
            }
        }
        if (!buf && emf) {
            if (!fSaveMemCopy) return E_FAIL;
            auto gb = (UINT (WINAPI *)(HANDLE, UINT, uint8_t *))EXT_API("gdi32", "GetEnhMetaFileBits");
            buf_sz = gb ? gb(emf, 0, nullptr) : 0;
            if (buf_sz && !(buf = (uint8_t *)tt_heap_alloc(buf_sz, false))) return E_OUTOFMEMORY;
            if (buf_sz) buf_sz = gb(emf, (UINT)buf_sz, buf);
        }
        if (!buf || !buf_sz) {   /* nothing to save (no picture): S_OK, *pCbSize untouched */
            if (buf) tt_heap_free(buf);
            return S_OK;
        }
        size_t written = 0;
        HRESULT hr;
        {
            tt::UnwindUndo buf_undo(buf, tt_heap_free);
            hr = tt_istream_write_exact(pStream, buf, buf_sz, &written, E_FAIL, false, true);
            buf_undo.end();
        }
        tt_heap_free(buf);
        if (pCbSize && !oa_poke_u32(pCbSize, (uint32_t)(LONG)written)) return E_POINTER;
        return hr;
    }
    HRESULT WINAPI get_Attributes(DWORD *pDwAttr) override
    {
        if (!pDwAttr) return E_POINTER;
        DWORD attr;
        {
            tt::ScopedLock l(lock);
            attr = (desc.picType == PICTYPE_ICON) ? 2u /* PICTURE_TRANSPARENT */ : 0u;
        }
        return oa_poke_u32(pDwAttr, attr) ? S_OK : E_POINTER;
    }
};

HRESULT WINAPI TT_NOSP OlePicDispTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OlePicDispTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OlePicDispTearOff::Release() { return o->Release(); }
HRESULT WINAPI OlePicDispTearOff::GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids)
{
    if (!names || !ids || !n) return E_INVALIDARG;
    if (!tt_probe_read_array(names, n, sizeof(WCHAR *)) || !tt_probe_write_array(ids, n, sizeof(DISPID)))
        return E_POINTER;
    static const struct { const char *n; DISPID id; } tbl[] = {
        { "Handle", 0 }, { "hPal", 2 }, { "Type", 3 }, { "Width", 4 }, { "Height", 5 }, { "Render", 6 }
    };
    /* names[0] is the member, the rest name its parameters (DISPID_UNKNOWN) */
    for (UINT i = 0; i < n; i++) {
        if (!oa_poke_u32(&ids[i], (uint32_t)(DISPID)-1)) return E_POINTER;
    }
    WCHAR *name0 = nullptr;
    if (!tt_probe_peek_copy(&name0, &names[0], sizeof name0)) return E_POINTER;
    std::u16string nm0;
    if (!name0 || !tt_peek_guest_wstr(name0, nm0)) return DISP_E_UNKNOWNNAME;
    for (const auto &e : tbl) {
        if (wci_eq(reinterpret_cast<const WCHAR *>(nm0.c_str()), e.n))
            return oa_poke_u32(&ids[0], (uint32_t)e.id) ? S_OK : E_POINTER;
    }
    return DISP_E_UNKNOWNNAME;
}
HRESULT WINAPI OlePicDispTearOff::Invoke(DISPID id, const GUID &riid, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *ei, UINT *argerr)
{
    static const GUID null_iid = {};
    const GUID *piid = tt_refiid_ptr(riid);
    GUID giid{};
    if (!piid || !tt_peek_copy(&giid, piid, sizeof giid)) return E_POINTER;
    if (giid != null_iid) return DISP_E_UNKNOWNNAME;
    if (ei && !tt_poke_zero(ei, sizeof *ei)) return E_POINTER;
    if (argerr && !tt_probe_write_obj(argerr)) return E_POINTER;
    if (res && !tt_probe_write_obj(res)) return E_POINTER;
    if (!dp) return (HRESULT)0x8002000F;   /* DISP_E_PARAMNOTOPTIONAL */
    DISPPARAMS dpl{};
    if (!tt_peek_copy(&dpl, dp, sizeof dpl)) return E_INVALIDARG;
    if (dpl.cNamedArgs > dpl.cArgs || (dpl.cArgs && !dpl.rgvarg) || (dpl.cNamedArgs && !dpl.rgdispidNamedArgs))
        return E_INVALIDARG;
    if ((dpl.cArgs && !tt_probe_read_array(dpl.rgvarg, dpl.cArgs, sizeof(VARIANT))) ||
        (dpl.cNamedArgs && !tt_probe_read_array(dpl.rgdispidNamedArgs, dpl.cNamedArgs, sizeof(DISPID))))
        return E_INVALIDARG;
    if (flags & 2 /* DISPATCH_PROPERTYGET */) {
        if (dpl.cArgs) return (HRESULT)0x8002000E;   /* DISP_E_BADPARAMCOUNT */
        if (!res) return (HRESULT)0x8002000F;
        VARIANT out; tt_VariantInit(&out);
        if (!tt_poke_copy(res, &out, sizeof out)) return E_POINTER;
        HRESULT hr = DISP_E_MEMBERNOTFOUND;
        switch (id) {
        case 0: {
            UINT h = 0;
            {
                tt::SysvScopedLock l(o->lock);
                switch (o->desc.picType) {
                case PICTYPE_BITMAP:      h = (UINT)(uintptr_t)o->desc.bmp.hbitmap; break;
                case PICTYPE_METAFILE:    h = (UINT)(uintptr_t)o->desc.wmf.hmeta; break;
                case PICTYPE_ICON:        h = (UINT)(uintptr_t)o->desc.icon.hicon; break;
                case PICTYPE_ENHMETAFILE: h = (UINT)(uintptr_t)o->desc.emf.hemf; break;
                default:                  h = 0; break;
                }
            }
            hr = S_OK; out.vt = VT_I4; out.lVal = (LONG)h; break;
        }
        case 2: {
            UINT h = 0;
            {
                tt::SysvScopedLock l(o->lock);
                if (o->desc.picType != PICTYPE_BITMAP) { hr = E_FAIL; break; }
                h = (UINT)(uintptr_t)o->desc.bmp.hpal;
            }
            hr = S_OK; out.vt = VT_I4; out.lVal = (LONG)h; break;
        }
        case 3: { tt::SysvScopedLock l(o->lock); hr = S_OK; out.vt = VT_I2; out.iVal = (SHORT)o->desc.picType; break; }
        case 4: { tt::SysvScopedLock l(o->lock); hr = S_OK; out.vt = VT_I4; out.lVal = o->himetric_w; break; }
        case 5: { tt::SysvScopedLock l(o->lock); hr = S_OK; out.vt = VT_I4; out.lVal = o->himetric_h; break; }
        default: return DISP_E_MEMBERNOTFOUND;
        }
        if (hr >= 0 && !tt_poke_copy(res, &out, sizeof out)) return E_POINTER;
        return hr;
    }
    if ((flags & 4 /* DISPATCH_PROPERTYPUT */) && id == 2) {
        if (dpl.cArgs != 1) return (HRESULT)0x8002000E;
        VARIANT arg0;
        if (!tt_peek_copy(&arg0, &dpl.rgvarg[0], sizeof arg0)) return E_INVALIDARG;
        VARIANT v; tt_VariantInit(&v);
        if (tt_VariantChangeType(&v, &arg0, 0, VT_I4) < 0) return DISP_E_TYPEMISMATCH;
        tt::SysvScopedLock l(o->lock);
        if (o->desc.picType != PICTYPE_BITMAP) return E_FAIL;
        o->desc.bmp.hpal = (HANDLE)(uintptr_t)(UINT)v.lVal;
        return S_OK;
    }
    if ((flags & 1 /* DISPATCH_METHOD */) && id == 6 /* DISPID_PICT_RENDER */) {
        /* hdc, x, y, cx, cy, xSrc, ySrc, cxSrc, cySrc, bounds in reverse order, coerced to VT_I4 (on 64-bit too, so
           the bounds pointer cannot be passed: Render gets NULL) */
        if (dpl.cArgs != 10) return (HRESULT)0x8002000E;
        VARIANT a[10];
        if (!tt_peek_copy(a, dpl.rgvarg, sizeof a)) return E_INVALIDARG;
        LONG vals[10];
        for (UINT i = 0; i < 10; i++) {
            VARIANT tmp; tt_VariantInit(&tmp);
            HRESULT chr = tt_VariantChangeType(&tmp, &a[i], 0, VT_I4);
            if (chr < 0) {
                if (argerr) tt_poke(argerr, i);
                return chr;
            }
            vals[i] = tmp.lVal;
        }
        return o->render_t<true>((HANDLE)(intptr_t)vals[9], vals[8], vals[7], vals[6], vals[5],
                                 vals[4], vals[3], vals[2], vals[1]);
    }
    if (flags & 4) {
        if (dpl.cArgs != 1) return (HRESULT)0x8002000E;
    }
    return DISP_E_MEMBERNOTFOUND;
}

HRESULT WINAPI TT_NOSP OlePicPersistTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OlePicPersistTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OlePicPersistTearOff::Release() { return o->Release(); }
static HRESULT stream_read_exact(IStream_ *stm, uint8_t *dst, ULONG len)
{
    if (!stm || !tt_probe_com_iface(stm, 4, true)) return E_POINTER;
    if (!len) return S_OK;
    return tt_istream_read_exact(stm, dst, len, nullptr, E_FAIL, false, true);
}

static HRESULT stream_write_exact(IStream_ *stm, const void *src, ULONG len)
{
    if (!len) return (!stm || !tt_probe_com_slots(stm, { 4 }, true)) ? E_POINTER : S_OK;
    return tt_istream_write_exact(stm, src, len, nullptr, E_FAIL, false, true);
}

/* A font in a stream ([MS-OFORMS] StdFont; VB6, MFC and Delphi store it in the middle of a form's stream): version 1,
 * charset (2 bytes), attributes (2 italic, 4 underline, 8 strikethrough), weight (2), size (4, 1/10000 point), the
 * name's length (1) and the name in the ANSI code page */
std::string OleFontPersistTearOff::bytes()
{
    tt::SysvScopedLock l(o->lock);
    std::string name;
    tt_u16_to_acp((const char16_t *)o->name.data(), o->name.size(), name);
    if (name.size() > 255) name.resize(255);
    uint8_t h[11] = { 1 };
    uint32_t size = (uint32_t)o->size.int64;
    memcpy(h + 1, &o->charset, 2);
    h[3] = (uint8_t)((o->italic ? 2 : 0) | (o->underline ? 4 : 0) | (o->strikethrough ? 8 : 0));
    memcpy(h + 4, &o->weight, 2);
    memcpy(h + 6, &size, 4);
    h[10] = (uint8_t)name.size();
    return std::string((const char *)h, sizeof h) + name;
}
HRESULT WINAPI OleFontPersistTearOff::GetSizeMax(uint64_t *pcbSize)
{
    if (!pcbSize || !tt_mem_writable(pcbSize, sizeof(uint64_t))) return E_POINTER;
    return oa_poke_u64(pcbSize, (uint64_t)bytes().size()) ? S_OK : E_POINTER;
}
HRESULT WINAPI OleFontPersistTearOff::Save(IStream_ *pStm, BOOL)
{
    if (!pStm || !tt_probe_com_iface(pStm, 5, true)) return E_INVALIDARG;
    std::string b = bytes();
    return stream_write_exact(pStm, b.data(), (ULONG)b.size());
}
HRESULT WINAPI OleFontPersistTearOff::Load(IStream_ *pStm)
{
    if (!pStm || !tt_probe_com_iface(pStm, 4, true)) return E_INVALIDARG;
    uint8_t h[11], name[255];
    if (stream_read_exact(pStm, h, 1) < 0 || h[0] != 1 || stream_read_exact(pStm, h + 1, 10) < 0 ||
        stream_read_exact(pStm, name, h[10]) < 0) return E_FAIL;
    std::u16string w = tt_acp_to_u16((const char *)name, h[10]);
    std::basic_string<WCHAR> wname;
    if (!tt::try_str_reserve(wname, w.size())) return E_OUTOFMEMORY;
    wname.assign((const WCHAR *)w.data(), w.size());
    uint32_t size;
    memcpy(&size, h + 6, 4);
    tt::SysvScopedLock l(o->lock);
    memcpy(&o->charset, h + 1, 2);
    o->italic = !!(h[3] & 2); o->underline = !!(h[3] & 4); o->strikethrough = !!(h[3] & 8);
    memcpy(&o->weight, h + 4, 2);
    o->size.int64 = size;
    o->name = std::move(wname);
    o->invalidate_hfont_locked();
    return S_OK;
}
/* the same as named properties (a VB6 .frm: Name, Size, Charset, Weight, Underline, Italic, Strikethrough) */
static const struct { const char16_t *name; VARTYPE vt; } font_props[7] = {
    { u"Name", VT_BSTR }, { u"Size", VT_CY }, { u"Charset", VT_I2 }, { u"Weight", VT_I2 },
    { u"Underline", VT_BOOL }, { u"Italic", VT_BOOL }, { u"Strikethrough", VT_BOOL } };
HRESULT WINAPI OleFontPropBagTearOff::Load(tt::IUnknown *pPropBag, tt::IUnknown *pErrorLog)
{
    if (!pPropBag || !tt_probe_com_iface(pPropBag, 4, true)) return E_POINTER;
    tt::SelfPin<tt::IUnknown> self_pin(static_cast<IFont_ *>(o));
    struct VarPair {
        VARIANT v, t;
        bool v_owned;
        static void drop(void *p)
        {
            auto *x = static_cast<VarPair *>(p);
            if (!x || tt_unwind_ending) return;
            tt::UnwindUndo retry(x, drop);
            if (x->t.vt != VT_EMPTY) {
                VARIANT tmp = x->t;
                tt_VariantInit(&x->t);
                tt_VariantClear(&tmp);
            }
            if (x->v_owned) {
                x->v_owned = false;
                VARIANT tmp = x->v;
                tt_VariantInit(&x->v);
                tt_VariantClear(&tmp);
            }
            retry.end();
            tt_heap_free(x);
        }
    };
    VarPair *vp = static_cast<VarPair *>(tt_heap_alloc(sizeof(VarPair), true));
    if (!vp) return E_OUTOFMEMORY;
    tt_VariantInit(&vp->v);
    tt_VariantInit(&vp->t);
    tt::UnwindUndo vp_undo(vp, VarPair::drop);
    HRESULT ret = S_OK;
    for (int i = 0; i < 7; i++) {
        WCHAR pname[20];
        size_t n = 0;
        while (n < 19 && font_props[i].name[n]) { pname[n] = (WCHAR)font_props[i].name[n]; n++; }
        pname[n] = 0;
        vp->v_owned = false;
        tt_VariantInit(&vp->v);
        HRESULT hr;
        { tt::AppCall app; hr = ((tt_oleaut_com::IPropertyBag_font *)pPropBag)->Read(pname, &vp->v, pErrorLog); }
        if (hr == E_INVALIDARG) { tt_VariantInit(&vp->v); continue; }   /* a property the bag does not have keeps its value */
        if (hr < 0) { tt_VariantInit(&vp->v); ret = hr; break; }
        vp->v_owned = true;
        hr = tt_VariantChangeTypeEx(&vp->t, &vp->v, 0x0409, 0, font_props[i].vt);
        if (hr >= 0) switch (i) {
            case 0: hr = o->put_Name(vp->t.bstrVal); break;
            case 1: hr = o->set_prop_sysv(2, [&] { o->size = vp->t.cyVal; }); break;
            case 2: hr = o->set_prop_sysv(8, [&] { o->charset = vp->t.iVal; }); break;
            case 3: hr = o->set_prop_sysv(7, [&] { o->weight = vp->t.iVal; }); break;
            case 4: hr = o->set_prop_sysv(5, [&] { o->underline = vp->t.boolVal ? TRUE : FALSE; }); break;
            case 5: hr = o->set_prop_sysv(4, [&] { o->italic = vp->t.boolVal ? TRUE : FALSE; }); break;
            case 6: hr = o->set_prop_sysv(6, [&] { o->strikethrough = vp->t.boolVal ? TRUE : FALSE; }); break;
        }
        {
            VARIANT tmp = vp->t;
            tt_VariantInit(&vp->t);
            if (tmp.vt != VT_EMPTY) tt_VariantClear(&tmp);
        }
        vp->v_owned = false;
        {
            VARIANT tmp = vp->v;
            tt_VariantInit(&vp->v);
            if (tmp.vt != VT_EMPTY) tt_VariantClear(&tmp);
        }
        if (hr < 0) { ret = hr; break; }
    }
    vp_undo.end();
    tt_heap_free(vp);
    return ret;
}
HRESULT WINAPI OleFontPropBagTearOff::Save(tt::IUnknown *pPropBag, BOOL, BOOL)
{
    if (!pPropBag || !tt_probe_com_iface(pPropBag, 5, true)) return E_POINTER;
    VARIANT v[7];
    for (int i = 0; i < 7; i++) { tt_VariantInit(&v[i]); v[i].vt = font_props[i].vt; }
    HRESULT hr = S_OK;
    {
        tt::SysvScopedLock l(o->lock);
        v[0].bstrVal = tt_alloc_bstr(o->name.data(), o->name.size());
        if (!v[0].bstrVal) hr = E_OUTOFMEMORY;
        v[1].cyVal = o->size;
        v[2].iVal = o->charset;
        v[3].iVal = o->weight;
        v[4].boolVal = o->underline ? -1 : 0;
        v[5].boolVal = o->italic ? -1 : 0;
        v[6].boolVal = o->strikethrough ? -1 : 0;
    }
    {
        tt::UnwindUndo bstr_undo(static_cast<void *>(v[0].bstrVal), [](void *p) { tt_SysFreeString(static_cast<BSTR>(p)); });
        for (int i = 0; i < 7 && hr >= 0; i++) {
            WCHAR pname[20];
            size_t n = 0;
            while (n < 19 && font_props[i].name[n]) { pname[n] = (WCHAR)font_props[i].name[n]; n++; }
            pname[n] = 0;
            tt::AppCall app;
            hr = ((tt_oleaut_com::IPropertyBag_font *)pPropBag)->Write(pname, &v[i]);
        }
        bstr_undo.end();
    }
    tt_VariantClear(&v[0]);
    return hr < 0 ? hr : S_OK;
}

/* The bytes of a stored picture (IPicture's IPersistStream form, OleLoadPicture): any number of 8-byte "lt\0\0" + size
 * headers, then the picture (oleaut32:olepicture test_pic stacks up to eight headers). The last header's size replaces
 * lSize, and a size of 0 is the empty picture (S_OK, *total 0). lSize <= 0 without a header: to the end of the stream.
 * Headers are only lengths to check, never trusted beyond the limit. After a failure the stream stays where the read
 * ended (Windows' position there is not known; Wine does not restore it either). */
static HRESULT read_picture_stream(IStream_ *stm, LONG lSize, uint8_t **out, size_t *total)
{
    *out = nullptr; *total = 0;
    if (!stm || !tt_probe_com_iface(stm, 4, true)) return E_POINTER;
    bool has_limit = lSize > 0;
    uint64_t limit = has_limit ? (uint64_t)lSize : 0;
    uint8_t first[8];
    size_t nfirst = 0;
    for (;;) {
        /* never past the size the caller named: the stream may hold more objects behind a tiny picture */
        size_t peek = (has_limit && limit < sizeof first) ? (size_t)limit : sizeof first;
        if (peek == 0) { nfirst = 0; break; }
        HRESULT hr = tt_istream_read_exact(stm, first, peek, &nfirst, S_OK, false, true);
        if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr < 0) return E_FAIL;
        if (nfirst != sizeof first || memcmp(first, "lt\0\0", 4) != 0) break;
        uint32_t n = 0;
        memcpy(&n, first + 4, 4);
        if (!n) return S_OK;
        has_limit = true;
        limit = n;
    }
    tt::TryBuf acc;
    if (nfirst && !acc.append(first, nfirst)) return E_OUTOFMEMORY;
    if (!has_limit || limit > nfirst) {
        HRESULT hr = tt_istream_read_all(stm, acc, has_limit ? (limit - nfirst) : ~0ull, true);
        if (hr == E_OUTOFMEMORY) return E_OUTOFMEMORY;
        if (hr < 0) return E_FAIL;
    }
    if (acc.empty()) return E_FAIL;
    uint8_t *buf = (uint8_t *)malloc(acc.size());
    if (!buf) return E_OUTOFMEMORY;
    memcpy(buf, acc.data(), acc.size());
    *out = buf; *total = acc.size();
    return S_OK;
}

HRESULT WINAPI OlePicPersistTearOff::Load(IStream_ *pStm)
{
    if (!pStm || !tt_probe_com_iface(pStm, 4, true)) return E_POINTER;
    tt::SelfPin<tt::IUnknown> self_pin(static_cast<IPicture_ *>(o));
    uint8_t *buf;
    size_t total;
    HRESULT hr = read_picture_stream(pStm, 0, &buf, &total);
    if (hr < 0) return hr;
    tt::SysvScopedLock l(o->lock);
    if (buf) {
        hr = o->load_bytes_locked(buf, total);
        free(buf);
        return hr;
    }
    o->destroy_handle_locked();   /* the empty picture */
    o->raw_data.clear();
    o->measure_locked();
    return S_OK;
}
HRESULT WINAPI OlePicPersistTearOff::Save(IStream_ *pStm, BOOL)
{
    if (!pStm || !tt_probe_com_iface(pStm, 5, true)) return E_POINTER;
    tt::SelfPin<tt::IUnknown> self_pin(static_cast<IPicture_ *>(o));
    auto csohg = (HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))EXT_API("ole32", "CreateStreamOnHGlobal");
    if (!csohg) return E_FAIL;
    IStream_ *mem = nullptr;
    HRESULT hr = csohg(nullptr, TRUE, &mem);
    if (hr < 0) return hr;
    tt::CallRefs refs;
    refs.hold(mem, [](void *p) { tt::com_release_safe(static_cast<IStream_ *>(p)); });
    LONG sz = 0;
    hr = o->SaveAsFile(mem, TRUE, &sz);
    if (hr < 0 || sz < 0) return hr < 0 ? hr : E_FAIL;
    uint32_t hdr[2] = { 0x0000746Cu, (uint32_t)sz };
    hr = stream_write_exact(pStm, hdr, 8);
    if (hr >= 0 && sz > 0) {
        tt_istream_seek(mem, 0, 0, nullptr, true);
        constexpr ULONG CHUNK = 64u * 1024u;
        ULONG stage_sz = (ULONG)std::min<uint64_t>((uint64_t)sz, CHUNK);
        uint8_t *buf = static_cast<uint8_t *>(tt_heap_alloc(stage_sz, false));
        if (!buf) return E_OUTOFMEMORY;
        refs.hold(buf, tt_heap_free);
        ULONG rem = (ULONG)sz;
        while (rem > 0 && hr >= 0) {
            ULONG chunk = rem < stage_sz ? rem : stage_sz;
            hr = stream_read_exact(mem, buf, chunk);
            if (hr >= 0) hr = stream_write_exact(pStm, buf, chunk);
            rem -= chunk;
        }
        refs.undo(buf);
    }
    return hr;
}
HRESULT WINAPI OlePicPersistTearOff::GetSizeMax(uint64_t *pcbSize)
{
    if (!pcbSize) return E_INVALIDARG;
    size_t raw_sz = 0;
    {
        tt::SysvScopedLock l(o->lock);
        raw_sz = o->raw_data.size();
    }
    if (raw_sz) { *pcbSize = 8 + raw_sz; return S_OK; }
    /* no file data: the size of what Save would write */
    auto csohg = (HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))EXT_API("ole32", "CreateStreamOnHGlobal");
    IStream_ *mem = nullptr;
    HRESULT hr = csohg ? csohg(nullptr, TRUE, &mem) : E_FAIL;
    if (hr < 0) return hr;
    LONG sz = 0;
    hr = o->SaveAsFile(mem, TRUE, &sz);
    mem->Release();
    if (hr < 0) return hr;
    *pcbSize = 8 + (uint64_t)(sz > 0 ? sz : 0);
    return S_OK;
}

} // namespace

static WINAPI HRESULT tt_OleCreateFontIndirect(FONTDESC_ *lpFontDesc, const GUID *riid, void **lplpvObj)
{
    if (!riid || !tt::com_clear(lplpvObj)) return E_POINTER;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_POINTER;
    FONTDESC_ fd{};
    std::u16string font_name;
    if (lpFontDesc) {
        if (!tt_probe_peek_copy(&fd, lpFontDesc, sizeof fd)) return E_POINTER;
        if (!fd.lpstrName) return (HRESULT)0x800A017C;   /* CTL_E_INVALIDPROPERTYVALUE */
        if (!tt_peek_guest_wstr(fd.lpstrName, font_name)) return E_POINTER;
    }
    OleFontImpl *f = new (std::nothrow) OleFontImpl();
    if (!f) return E_OUTOFMEMORY;
    if (lpFontDesc) {
        if (!tt::try_str_reserve(f->name, font_name.size())) { f->Release(); return E_OUTOFMEMORY; }
        f->name.assign(reinterpret_cast<const WCHAR *>(font_name.data()), font_name.size());
        if (fd.cySize.int64) f->size = fd.cySize;
        if (fd.sWeight) f->weight = fd.sWeight;
        f->charset = fd.sCharset;
        f->italic = fd.fItalic ? TRUE : FALSE;
        f->underline = fd.fUnderline ? TRUE : FALSE;
        f->strikethrough = fd.fStrikethrough ? TRUE : FALSE;
    } else {
        static const WCHAR def[] = { 'S','y','s','t','e','m',0 };
        f->name = def;
    }
    HRESULT hr = f->QueryInterface(iid, lplpvObj);
    f->Release();
    return hr;
}

static bool ole_picture_supports_iid(const GUID &iid)
{
    static constexpr GUID IID_IMarshal_pic  = { 0x00000003, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    static constexpr GUID IID_IMarshal2_pic = { 0x000001CF, 0x0000, 0x0000, { 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46 } };
    return iid == IID_IUnknown || iid == IID_IPicture_ || iid == IID_IPictureDisp_ ||
           iid == IID_IDispatch_ext || iid == IID_IPersistStream_ ||
           iid == IID_IMarshal_pic || iid == IID_IMarshal2_pic;
}

static WINAPI HRESULT tt_OleCreatePictureIndirect(PICTDESC_ *lpPictDesc, const GUID *riid, BOOL fOwn, void **lplpvObj)
{
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid) || !tt::com_clear(lplpvObj))
        return E_POINTER;
    if (!ole_picture_supports_iid(iid)) return E_NOINTERFACE;
    PICTDESC_ safe_desc = {};
    safe_desc.cbSizeofstruct = sizeof(safe_desc);
    safe_desc.picType = PICTYPE_NONE;
    if (lpPictDesc) {
        struct { UINT cb; UINT type; } hdr{};
        if (!tt_probe_peek_copy(&hdr, lpPictDesc, sizeof hdr)) return E_POINTER;
        if (hdr.cb < 8) return E_INVALIDARG;
        size_t min_sz = 8;
        switch (hdr.type) {
        case PICTYPE_NONE:        min_sz = 8; break;
        case PICTYPE_BITMAP:      min_sz = offsetof(PICTDESC_, bmp) + sizeof(safe_desc.bmp); break;
        case PICTYPE_METAFILE:    min_sz = offsetof(PICTDESC_, wmf) + sizeof(safe_desc.wmf); break;
        case PICTYPE_ICON:        min_sz = offsetof(PICTDESC_, icon) + sizeof(safe_desc.icon); break;
        case PICTYPE_ENHMETAFILE: min_sz = offsetof(PICTDESC_, emf) + sizeof(safe_desc.emf); break;
        default: return (HRESULT)0x8000FFFF; /* E_UNEXPECTED */
        }
        if (hdr.cb < min_sz) return E_INVALIDARG;
        size_t copy_sz = hdr.cb < sizeof(safe_desc) ? hdr.cb : sizeof(safe_desc);
        if (!tt_probe_peek_copy(&safe_desc, lpPictDesc, copy_sz)) return E_POINTER;
        safe_desc.cbSizeofstruct = sizeof(safe_desc);
    }
    OlePictureImpl *p = new (std::nothrow) OlePictureImpl();
    if (!p) return E_OUTOFMEMORY;
    if (!lpPictDesc) p->desc.picType = PICTYPE_UNINITIALIZED;   /* as CoCreateInstance(StdPicture) */
    if (lpPictDesc) {
        p->desc = safe_desc;
        p->own = fOwn ? TRUE : FALSE;
        p->measure_locked();
    }
    HRESULT hr = p->QueryInterface(iid, lplpvObj);
    p->Release();
    return hr;
}

/* the classes themselves: Visual Basic programs create their fonts and pictures with CoCreateInstance */
static HRESULT create_std_font(const GUID &iid, void **out) { return tt_OleCreateFontIndirect(nullptr, &iid, out); }
static HRESULT create_std_picture(const GUID &iid, void **out) { return tt_OleCreatePictureIndirect(nullptr, &iid, TRUE, out); }
TT_COM_CLASS(StdFont, CLSID_StdFont_, create_std_font)
TT_COM_CLASS(StdPicture, CLSID_StdPicture_, create_std_picture)
extern void tt_com_register_progid(const char *progid, const GUID *clsid);   /* misc.cpp */
__attribute__((constructor)) static void std_progids(void)
{
    tt_com_register_progid("StdFont", &CLSID_StdFont_);
    tt_com_register_progid("StdPicture", &CLSID_StdPicture_);
}

static WINAPI HRESULT tt_OleLoadPictureEx(IStream_ *lpstream, LONG lSize, BOOL fRunMode, const GUID *riid,
                                          DWORD xSizeDesired, DWORD ySizeDesired, DWORD dwFlags, void **lplpvObj)
{
    (void)fRunMode; (void)xSizeDesired; (void)ySizeDesired; (void)dwFlags;
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid) || !tt::com_clear(lplpvObj)) return E_POINTER;
    if (!lpstream || !tt_probe_com_iface(lpstream, 4, true)) return E_POINTER;

    uint8_t *buf;
    size_t total;
    HRESULT hr = read_picture_stream(lpstream, lSize, &buf, &total);
    if (hr < 0) return hr;
    OlePictureImpl *p = new (std::nothrow) OlePictureImpl();   /* PICTYPE_NONE: an unset picture as VB programs store it */
    if (!p) { free(buf); return E_OUTOFMEMORY; }
    if (buf) hr = p->load_bytes_locked(buf, total);
    free(buf);
    if (hr >= 0) hr = p->QueryInterface(iid, lplpvObj);
    p->Release();
    return hr;
}

static WINAPI HRESULT tt_OleLoadPicture(IStream_ *lpstream, LONG lSize, BOOL fRunmode, const GUID *riid, void **lplpvObj)
{
    return tt_OleLoadPictureEx(lpstream, lSize, fRunmode, riid, 0, 0, 0, lplpvObj);
}

/* a picture from a file, by Windows path rules (CreateFileW); *err: the Win32 error when it cannot be opened */
static HRESULT load_picture_file(const WCHAR *path, const GUID &iid, void **out, DWORD *err)
{
    *err = 0;
    auto cf = (HANDLE (WINAPI *)(const WCHAR *, DWORD, DWORD, void *, DWORD, DWORD, HANDLE))EXT_API("kernel32", "CreateFileW");
    auto ch = (BOOL (WINAPI *)(HANDLE))EXT_API("kernel32", "CloseHandle");
    auto gle = (DWORD (WINAPI *)(void))EXT_API("kernel32", "GetLastError");
    if (!cf || !ch || !gle) return E_FAIL;
    HANDLE f = cf(path, 0x80000000u /* GENERIC_READ */, 1 /* FILE_SHARE_READ */, nullptr, 3 /* OPEN_EXISTING */, 0, nullptr);
    if (f == (HANDLE)(intptr_t)-1) { *err = gle(); return E_FAIL; }
    std::unique_ptr<uint8_t[]> chunk(new (std::nothrow) uint8_t[65536]);
    if (!chunk) { ch(f); return E_OUTOFMEMORY; }
    tt::TryBuf buf;
    HRESULT hr = E_FAIL;
    bool read_ok = true;
    for (;;) {
        DWORD rd = 0;
        if (!tt_file_read_host(f, chunk.get(), 65536u, &rd, nullptr)) { read_ok = false; break; }
        if (rd == 0) break;
        if (!buf.append(chunk.get(), rd)) { ch(f); return E_OUTOFMEMORY; }
    }
    ch(f);
    if (read_ok && buf.size() > 0) {
        OlePictureImpl *p = new (std::nothrow) OlePictureImpl();
        if (!p) return E_OUTOFMEMORY;
        if (!tt::try_alloc_probe(buf.size())) { p->Release(); return E_OUTOFMEMORY; }
        hr = p->load_bytes_locked(reinterpret_cast<const uint8_t *>(buf.data()), buf.size());
        if (hr >= 0) hr = p->QueryInterface(iid, out);
        p->Release();
    }
    return hr;
}

static WINAPI HRESULT tt_OleLoadPicturePath(WCHAR *szURLorPath, IUnknown *punkCaller, DWORD dwReserved,
                                            DWORD clrReserved, const GUID *riid, void **ppvRet)
{
    (void)punkCaller; (void)dwReserved; (void)clrReserved;
    if (!szURLorPath || !tt::com_clear(ppvRet)) return E_INVALIDARG;
    size_t slen = 0;
    if (!tt_peek_len(szURLorPath, &slen)) return E_INVALIDARG;
    if (slen == 0) return (HRESULT)0x800C000D;   /* INET_E_UNKNOWN_PROTOCOL */
    GUID iid{};
    if (!tt_probe_read_guid(riid, &iid)) return E_INVALIDARG;
    std::u16string url_snap;
    if (!tt::try_str_reserve(url_snap, slen)) return E_OUTOFMEMORY;
    url_snap.assign(reinterpret_cast<const char16_t *>(szURLorPath), slen);
    std::u16string dec, raw;
    bool is_file = false;
    if (!tt_file_url_to_win_path(url_snap, &dec, &raw, &is_file))
        return (HRESULT)0x800C0005;   /* INET_E_RESOURCE_NOT_FOUND */
    const std::u16string &first = is_file ? dec : raw;
    const std::u16string &second = is_file ? raw : dec;
    DWORD err = 0;
    HRESULT hr = first.empty() ? (err = 2, E_FAIL) : load_picture_file(reinterpret_cast<const WCHAR *>(first.c_str()), iid, ppvRet, &err);
    if (err && !second.empty() && second != first)
        hr = load_picture_file(reinterpret_cast<const WCHAR *>(second.c_str()), iid, ppvRet, &err);
    return err ? (HRESULT)0x800C0005 /* INET_E_RESOURCE_NOT_FOUND */ : hr;
}

/* a file name, never a URL: "file:..." is an invalid path */
static WINAPI HRESULT tt_OleLoadPictureFile(VARIANT varFileName, IDispatch **lplpdispPicture)
{
    if (!tt::com_clear(lplpdispPicture)) return E_INVALIDARG;
    VARIANT sv; tt_VariantInit(&sv);
    HRESULT hr = tt_VariantChangeType(&sv, &varFileName, 0, VT_BSTR);
    if (hr < 0) return hr;
    static const WCHAR empty[1] = {};
    DWORD err;
    hr = load_picture_file(sv.bstrVal ? sv.bstrVal : empty, IID_IDispatch_ext, (void **)lplpdispPicture, &err);
    tt_VariantClear(&sv);
    if (err == 2 /* ERROR_FILE_NOT_FOUND */ || err == 3 /* ERROR_PATH_NOT_FOUND */) return (HRESULT)0x800A0035;   /* CTL_E_FILENOTFOUND */
    if (err) return (HRESULT)0x800A004B;   /* CTL_E_PATHFILEACCESSERROR */
    return hr;
}

static WINAPI HRESULT tt_OleSavePictureFile(IDispatch *lpdispPicture, BSTR bstrFileName)
{
    if (!lpdispPicture || !bstrFileName || !tt_probe_com_iface(lpdispPicture, 3, true)) return E_INVALIDARG;
    IPicture_ *pic = nullptr;
    HRESULT hr;
    GUID giid = IID_IPicture_;
    { tt::AppCall app; hr = lpdispPicture->QueryInterface(giid, (void **)&pic); }
    if (hr < 0 || !pic || !tt_probe_com_iface(pic, 16, true)) {
        if (hr >= 0 && pic) tt::com_release_safe(pic);
        return E_NOINTERFACE;
    }

    tt::UnwindUndo pic_u(pic, [](void *p) { tt::com_release_safe(static_cast<IPicture_ *>(p)); });
    auto csohg = (HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **))EXT_API("ole32", "CreateStreamOnHGlobal");
    if (!csohg) { pic_u.end(); { tt::AppCall app; pic->Release(); } return E_FAIL; }
    IStream_ *stm = nullptr;
    hr = csohg(nullptr, TRUE, &stm);
    if (hr < 0 || !stm) { pic_u.end(); { tt::AppCall app; pic->Release(); } return hr < 0 ? hr : E_FAIL; }
    tt::UnwindUndo stm_u(stm, [](void *p) { tt::com_release_safe(static_cast<IStream_ *>(p)); });
    LONG sz = 0;
    { tt::AppCall app; hr = pic->SaveAsFile(stm, TRUE, &sz); }
    pic_u.end();
    { tt::AppCall app; pic->Release(); }
    if (hr < 0) { stm_u.end(); stm->Release(); return hr; }
    if (sz < 0) { stm_u.end(); stm->Release(); return E_FAIL; }

    tt::TryBuf raw;
    if (sz > 0) {
        tt_istream_seek(stm, 0, 0, nullptr, true);
        HRESULT rhr = tt_istream_read_all(stm, raw, (uint64_t)sz);
        if (rhr < 0) { stm_u.end(); stm->Release(); return rhr == E_OUTOFMEMORY ? E_OUTOFMEMORY : E_FAIL; }
    }
    stm_u.end();
    stm->Release();

    DWORD e = tt_save_file(bstrFileName, raw.data(), (ULONG)raw.size());
    return e ? E_FAIL : S_OK;   /* (inferred) */
}

static WINAPI HANDLE tt_OleIconToCursor(HANDLE hinstExe, HANDLE hIcon)
{
    (void)hinstExe;
    if (!hIcon) { tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */); return nullptr; }
    auto ci = (HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT))EXT_API("user32", "CopyImage");
    if (!ci) { tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */); return nullptr; }
    HANDLE r = ci(hIcon, 2 /* IMAGE_CURSOR */, 0, 0, 0);
    if (!r) tt_set_last_error(1402 /* ERROR_INVALID_CURSOR_HANDLE */);
    return r;
}

static WINAPI HRESULT tt_OleCreatePropertyFrameIndirect(OCPFIPARAMS_ *lpParams)
{
    if (!lpParams || !tt_mem_readable(lpParams, sizeof(OCPFIPARAMS_))) return E_POINTER;
    if (lpParams->cbStructSize != sizeof(OCPFIPARAMS_)) return E_FAIL;
    if (lpParams->cObjects && (!lpParams->lplpUnk || !tt_probe_read_array(lpParams->lplpUnk, lpParams->cObjects, sizeof(IUnknown *)))) return E_POINTER;
    if (lpParams->cPages && (!lpParams->lpPages || !tt_probe_read_array(lpParams->lpPages, lpParams->cPages, sizeof(GUID)))) return E_POINTER;
    /* Instantiate and release requested property pages if registered, without blocking on modal UI in headless mode */
    auto cci = (HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const GUID *, void **))EXT_API("ole32", "CoCreateInstance");
    ULONG created = 0;
    if (cci && lpParams->cPages && lpParams->lpPages) {
        static const GUID IID_IPropertyPage_ = { 0xB196B28D, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
        for (ULONG i = 0; i < lpParams->cPages; i++) {
            IUnknown *page = nullptr;
            if (cci(&lpParams->lpPages[i], nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IPropertyPage_, (void **)&page) == S_OK && page) {
                tt::com_release_safe(page);
                created++;
            }
        }
    }
    if (lpParams->cPages && !created) return E_FAIL;
    return S_OK;
}

static WINAPI HRESULT tt_OleCreatePropertyFrame(HANDLE hwndOwner, UINT x, UINT y, const WCHAR *lpszCaption,
                                                ULONG cObjects, IUnknown **ppUnk, ULONG cPages, GUID *pPageClsID,
                                                LCID lcid, DWORD dwReserved, void *pvReserved)
{
    (void)dwReserved; (void)pvReserved;
    if (!cPages || !pPageClsID) return E_FAIL;
    OCPFIPARAMS_ params = {};
    params.cbStructSize = sizeof(params);
    params.hWndOwner = hwndOwner;
    params.x = (INT)x;
    params.y = (INT)y;
    params.lpszCaption = lpszCaption;
    params.cObjects = cObjects;
    params.lplpUnk = ppUnk;
    params.cPages = cPages;
    params.lpPages = pPageClsID;
    params.lcid = lcid;
    params.dispidInitialProperty = 0;
    return tt_OleCreatePropertyFrameIndirect(&params);
}

/* ================================================================== CreateDispTypeInfo (1 export) */

namespace {

TT_GUID(IID_ITypeInfo_ext,      0x00020401, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeInfo2_ext,     0x00020412, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeLib_ext,       0x00020402, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ITypeLib2_ext,      0x00020411, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICreateTypeLib_,    0x00020406, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICreateTypeLib2_,   0x0002040F, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICreateTypeInfo_,   0x00020405, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_ICreateTypeInfo2_,  0x0002040E, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);

struct PARAMDATA_ { WCHAR *szName; VARTYPE vt; };
struct METHODDATA_ {
    WCHAR *szName;
    PARAMDATA_ *ppdata;
    DISPID dispid;
    UINT iMeth;
    int cc;
    UINT cArgs;
    WORD wFlags;
    VARTYPE vtReturn;
};
struct INTERFACEDATA_ { METHODDATA_ *pmethdata; UINT cMembers; };

bool wci_eq_w(const WCHAR *a, const WCHAR *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (tt_downcase16_hot(*a) != tt_downcase16_hot(*b)) return false;
        a++; b++;
    }
    return *a == 0 && *b == 0;
}

struct DispMethodCopy {
    std::basic_string<WCHAR> name;
    struct P { std::basic_string<WCHAR> name; VARTYPE vt; };
    std::vector<P> params;
    DISPID dispid;
    UINT iMeth;
    int cc;
    WORD wFlags;
    VARTYPE vtReturn;
};

static HRESULT make_ti_typecomp(ITypeInfo *ti, ITypeComp **out);

/* Guest-heap (< 2 GiB on non-LAA i386) backing for DispCallFunc args/byref/retval slabs, drained under UnwindUndo. */
struct InvokeSlab {
    UINT n;
    UINT clear_coerced;
    VARIANT retval_store;
    VARIANT call_ret;
    VARIANT *coerced;
    VARIANT *pass;
    VARIANT **argp;
    int *slot_to_varg;
    VARTYPE *vts;

    static InvokeSlab *alloc(UINT count, bool need_slots)
    {
        size_t sz = sizeof(InvokeSlab);
        size_t b_coerced = 0, b_pass = 0, b_argp = 0, b_slot = 0, b_vts = 0;
        size_t off_coerced = sz, off_pass = 0, off_argp = 0, off_slot = 0, off_vts = 0, total = 0;
        if (!tt::checked_mul((size_t)count, sizeof(VARIANT), &b_coerced) ||
            !tt::checked_mul((size_t)count, sizeof(VARIANT), &b_pass) ||
            !tt::checked_mul((size_t)count, sizeof(VARIANT *), &b_argp) ||
            !tt::checked_mul(need_slots ? (size_t)count : (size_t)0, sizeof(int), &b_slot) ||
            !tt::checked_mul((size_t)count, sizeof(VARTYPE), &b_vts) ||
            !tt::checked_add(off_coerced, b_coerced, &off_pass) ||
            !tt::checked_add(off_pass, b_pass, &off_argp) ||
            !tt::checked_add(off_argp, b_argp, &off_slot) ||
            !tt::checked_add(off_slot, b_slot, &off_vts) ||
            !tt::checked_add(off_vts, b_vts, &total))
            return nullptr;
        auto *st = static_cast<InvokeSlab *>(tt_heap_alloc(total, true));
        if (!st) return nullptr;
        st->n = count;
        st->clear_coerced = count;
        tt_VariantInit(&st->retval_store);
        tt_VariantInit(&st->call_ret);
        uint8_t *base = reinterpret_cast<uint8_t *>(st);
        st->coerced = count ? reinterpret_cast<VARIANT *>(base + off_coerced) : nullptr;
        st->pass = count ? reinterpret_cast<VARIANT *>(base + off_pass) : nullptr;
        st->argp = count ? reinterpret_cast<VARIANT **>(base + off_argp) : nullptr;
        st->slot_to_varg = (count && need_slots) ? reinterpret_cast<int *>(base + off_slot) : nullptr;
        st->vts = count ? reinterpret_cast<VARTYPE *>(base + off_vts) : nullptr;
        for (UINT i = 0; i < count; i++) {
            tt_VariantInit(&st->coerced[i]);
            tt_VariantInit(&st->pass[i]);
            if (need_slots) st->slot_to_varg[i] = -1;
        }
        return st;
    }

    static void drain(InvokeSlab *st)
    {
        if (!st) return;
        while (st->clear_coerced > 0) {
            UINT idx = --st->clear_coerced;
            VARIANT tmp = st->coerced[idx];
            tt_VariantInit(&st->coerced[idx]);
            if (tmp.vt != VT_EMPTY) tt_VariantClear(&tmp);
        }
        if (st->retval_store.vt != VT_EMPTY) {
            VARIANT tmp = st->retval_store;
            tt_VariantInit(&st->retval_store);
            tt_VariantClear(&tmp);
        }
        if (st->call_ret.vt != VT_EMPTY) {
            VARIANT tmp = st->call_ret;
            tt_VariantInit(&st->call_ret);
            tt_VariantClear(&tmp);
        }
    }

    static void unwind_drop(void *p)
    {
        auto *st = static_cast<InvokeSlab *>(p);
        if (!st) return;
        tt::UnwindUndo rearm(st, unwind_drop);
        drain(st);
        rearm.end();
        tt_heap_free(st);
    }
};
static_assert(sizeof(InvokeSlab) % alignof(VARIANT) == 0, "InvokeSlab alignment");

struct InvokeSlabGuard {
    InvokeSlab *st = nullptr;
    tt::UnwindUndo u;
    [[gnu::always_inline]] explicit InvokeSlabGuard(InvokeSlab *s = nullptr)
        : st(s), u(s, InvokeSlab::unwind_drop) {}
    void set(InvokeSlab *s) { st = s; u.held(s); }
    [[gnu::always_inline]] ~InvokeSlabGuard()
    {
        if (st) {
            InvokeSlab::drain(st);
            u.end();
            tt_heap_free(st);
            st = nullptr;
        } else {
            u.end();
        }
    }
    InvokeSlabGuard(const InvokeSlabGuard &) = delete;
    InvokeSlabGuard &operator=(const InvokeSlabGuard &) = delete;
};

struct GuestHeapGuard {
    void *p = nullptr;
    tt::UnwindUndo u;
    static void drop(void *q) { if (q) tt_heap_free(q); }
    [[gnu::always_inline]] explicit GuestHeapGuard(void *ptr = nullptr) : p(ptr), u(ptr, drop) {}
    [[gnu::always_inline]] ~GuestHeapGuard()
    {
        u.end();
        if (p) { tt_heap_free(p); p = nullptr; }
    }
    GuestHeapGuard(const GuestHeapGuard &) = delete;
    GuestHeapGuard &operator=(const GuestHeapGuard &) = delete;
};

/* CreateDispTypeInfo gives a coclass whose only interface (HREFTYPE 0) has the methods; names and calls go through to it */
struct DispTypeInfoImpl final : ITypeInfo {
    LONG refs = 1;
    LCID lcid;
    std::vector<DispMethodCopy> methods;
    DispTypeInfoImpl *iface = nullptr;   /* the coclass's interface (a reference); null: this is the interface */
    std::basic_string<WCHAR> mops;

    explicit DispTypeInfoImpl(LCID l) : lcid(l) {}
    ~DispTypeInfoImpl() { if (iface) iface->Release(); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_ITypeInfo_ext)
            return tt::com_publish(out, static_cast<ITypeInfo *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_DELETE_THIS();
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **out) override
    {
        if (!out) return E_INVALIDARG;
        NTSTATUS pst = 0;
        if (!tt_probe_write_val(out, (TYPEATTR *)nullptr, &pst)) return E_POINTER;
        TYPEATTR *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->lcid = lcid;
        ta->typekind = iface ? 5 /* TKIND_COCLASS */ : 3 /* TKIND_INTERFACE */;
        ta->cImplTypes = iface ? 1 : 0;
        ta->cFuncs = (WORD)methods.size();
        if (iface) {
            ta->cbSizeVft = 0xFFFFu;
            ta->cbSizeInstance = 0xFFFFu;
            ta->cbAlignment = 2;
        } else {
            ta->cbAlignment = sizeof(void *);
        }
        ta->memidConstructor = -1;
        ta->memidDestructor = -1;
        if (!tt_probe_poke_copy(out, &ta, sizeof ta)) { tt_heap_free(ta); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **out) override
    {
        /* Win11 26100 (p8s4): CreateDispTypeInfo does not support ITypeComp -> E_NOTIMPL. */
        if (!out) return E_INVALIDARG;
        NTSTATUS pst = 0;
        if (!tt_probe_write_val(out, (ITypeComp *)nullptr, &pst)) return E_POINTER;
        return E_NOTIMPL;
    }
    HRESULT WINAPI GetFuncDesc(UINT idx, FUNCDESC **out) override
    {
        if (!out) return E_INVALIDARG;
        NTSTATUS pst = 0;
        if (!tt_probe_write_val(out, (FUNCDESC *)nullptr, &pst)) return E_POINTER;
        if (iface) return E_FAIL;
        if (idx >= methods.size()) return (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
        const auto &m = methods[idx];
        size_t sz = sizeof(FUNCDESC) + m.params.size() * sizeof(ELEMDESC);
        FUNCDESC *fd = (FUNCDESC *)tt_heap_alloc(sz, true);
        if (!fd) return E_OUTOFMEMORY;
        fd->memid = m.dispid;
        fd->funckind = 0 /* FUNC_VIRTUAL */;
        fd->invkind = m.wFlags;
        fd->callconv = m.cc;
        fd->cParams = (SHORT)m.params.size();
        fd->oVft = (SHORT)(m.iMeth * sizeof(void *));
        fd->elemdescFunc.tdesc.vt = m.vtReturn;
        if (!m.params.empty()) {
            fd->lprgelemdescParam = (ELEMDESC *)(fd + 1);
            for (size_t i = 0; i < m.params.size(); i++) {
                fd->lprgelemdescParam[i].tdesc.vt = m.params[i].vt;
            }
        }
        if (!tt_probe_poke_copy(out, &fd, sizeof fd)) { tt_heap_free(fd); return E_POINTER; }
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetVarDesc(UINT, VARDESC **out) override
    {
        if (out) {
            VARDESC *z = nullptr;
            if (!tt_probe_poke_copy(out, &z, sizeof z)) return E_POINTER;
        }
        return (HRESULT)0x8002802B;
    }
    [[gnu::noinline]] HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rgbstrNames, UINT cMaxNames, UINT *pcNames) override
    {
        if (iface) return iface->GetNames(memid, rgbstrNames, cMaxNames, pcNames);
        if (!rgbstrNames || !pcNames) return E_INVALIDARG;
        UINT z = 0;
        if (!tt_probe_poke_copy(pcNames, &z, sizeof z)) return E_POINTER;
        for (const auto &m : methods) {
            if (m.dispid == memid) {
                size_t want = m.params.size() + 1;
                if (want > cMaxNames) want = cMaxNames;
                std::vector<BSTR> got;
                if (want && !tt::try_vec_grow(got, want)) return E_OUTOFMEMORY;
                for (size_t k = 0; k < want; k++) {
                    BSTR b = tt_SysAllocString(k ? m.params[k - 1].name.c_str() : m.name.c_str());
                    if (!b) {
                        for (BSTR s : got) tt_SysFreeString(s);
                        return E_OUTOFMEMORY;
                    }
                    got.push_back(b);
                }
                UINT n = (UINT)got.size();
                if (!tt_probe_poke_copy(pcNames, &n, sizeof n)) {
                    for (BSTR s : got) tt_SysFreeString(s);
                    return E_POINTER;
                }
                if (n && !tt_probe_poke_copy(rgbstrNames, got.data(), (size_t)n * sizeof(BSTR))) {
                    (void)tt_probe_poke_copy(pcNames, &z, sizeof z);
                    tt_poke_zero_rollback(rgbstrNames, (size_t)n * sizeof(BSTR));
                    for (BSTR s : got) tt_SysFreeString(s);
                    return E_POINTER;
                }
                return S_OK;
            }
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI TT_NOSP GetRefTypeOfImplType(UINT idx, HREFTYPE *ref) override
    {
        if (!ref) return E_INVALIDARG;
        if (!iface || idx) return (HRESULT)0x8002802B;
        HREFTYPE z = 0;
        return tt_probe_poke_copy(ref, &z, sizeof z) ? S_OK : E_POINTER;
    }
    HRESULT WINAPI TT_NOSP GetImplTypeFlags(UINT idx, INT *flags) override
    {
        if (!flags) return E_INVALIDARG;
        INT z = 0;
        if (!tt_probe_poke_copy(flags, &z, sizeof z)) return E_POINTER;
        return iface && !idx ? S_OK : (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, MEMBERID *pMemId) override
    {
        if (iface) return iface->GetIDsOfNames(rgszNames, cNames, pMemId);
        if (!rgszNames || !pMemId || !cNames) return E_INVALIDARG;
        if (!tt_probe_read_array(rgszNames, cNames, sizeof(WCHAR *)) ||
            !tt_probe_write_array(pMemId, cNames, sizeof(MEMBERID)))
            return E_POINTER;
        for (UINT i = 0; i < cNames; i++) {
            if (!oa_poke_u32(&pMemId[i], (uint32_t)(MEMBERID)-1)) return E_POINTER;
        }
        WCHAR *name0 = nullptr;
        if (!tt_probe_peek_copy(&name0, &rgszNames[0], sizeof name0)) return E_POINTER;
        std::u16string nm0;
        if (!name0 || !tt_peek_guest_wstr(name0, nm0)) return DISP_E_UNKNOWNNAME;
        for (const auto &m : methods) {
            if (wci_eq_w(reinterpret_cast<const WCHAR *>(nm0.c_str()), m.name.c_str())) {
                if (!oa_poke_u32(&pMemId[0], (uint32_t)m.dispid)) return E_POINTER;
                HRESULT hr = S_OK;
                for (UINT i = 1; i < cNames; i++) {
                    WCHAR *ni = nullptr;
                    if (!tt_probe_peek_copy(&ni, &rgszNames[i], sizeof ni)) return E_POINTER;
                    std::u16string nmi;
                    MEMBERID pid = -1;
                    if (ni && tt_peek_guest_wstr(ni, nmi)) {
                        for (size_t k = 0; k < m.params.size(); k++) {
                            if (wci_eq_w(reinterpret_cast<const WCHAR *>(nmi.c_str()), m.params[k].name.c_str())) {
                                pid = (MEMBERID)k;
                                break;
                            }
                        }
                    }
                    if (!oa_poke_u32(&pMemId[i], (uint32_t)pid)) return E_POINTER;
                    if (pid == -1) hr = DISP_E_UNKNOWNNAME;
                }
                return hr;
            }
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(void *pvInstance, MEMBERID memid, WORD wFlags, DISPPARAMS *pDispParams,
                          VARIANT *pVarResult, EXCEPINFO *ei, UINT *puArgErr) override
    {
        if (iface) return iface->Invoke(pvInstance, memid, wFlags, pDispParams, pVarResult, ei, puArgErr);
        if (ei && !tt_poke_zero(ei, sizeof *ei)) return E_POINTER;
        if (!pvInstance || !pDispParams) return E_INVALIDARG;
        DISPPARAMS dpl{};
        if (!tt_peek_copy(&dpl, pDispParams, sizeof dpl)) return E_INVALIDARG;
        if (dpl.cNamedArgs > dpl.cArgs || (dpl.cArgs && !dpl.rgvarg) || (dpl.cNamedArgs && !dpl.rgdispidNamedArgs))
            return E_INVALIDARG;
        if ((dpl.cArgs && !tt_probe_read_array(dpl.rgvarg, dpl.cArgs, sizeof(VARIANT))) ||
            (dpl.cNamedArgs && !tt_probe_read_array(dpl.rgdispidNamedArgs, dpl.cNamedArgs, sizeof(DISPID))))
            return E_INVALIDARG;
        if ((pVarResult && !tt_probe_write_obj(pVarResult)) || (puArgErr && !tt_probe_write_obj(puArgErr)))
            return E_POINTER;
        for (const auto &m : methods) {
            if (m.dispid == memid && (m.wFlags & wFlags)) {
                UINT n = (UINT)m.params.size();
                if (dpl.cArgs != n) return (HRESULT)0x8002000E; /* DISP_E_BADPARAMCOUNT */
                tt::SelfPin<ITypeInfo> self_pin(this);
                InvokeSlab *dst = InvokeSlab::alloc(n, false);
                if (!dst) return E_OUTOFMEMORY;
                InvokeSlabGuard dst_guard(dst);
                VARIANT *coerced = dst->coerced;
                VARIANT *pass = dst->pass;
                VARIANT **argp = dst->argp;
                VARTYPE *vts = dst->vts;
                for (UINT i = 0; i < n; i++) {
                    /* DISPPARAMS::rgvarg is in reverse order */
                    VARIANT *src_ptr = &dpl.rgvarg[n - 1 - i];
                    VARIANT src;
                    if (!tt_peek_copy(&src, src_ptr, sizeof src)) {
                        if (puArgErr) tt_poke(puArgErr, (UINT)(n - 1 - i));
                        return E_INVALIDARG;
                    }
                    VARIANT src_deref;
                    const VARIANT *src_eff = &src;
                    VARTYPE target = m.params[i].vt;
                    HRESULT hr = S_OK;
                    if (src.vt == (VT_BYREF | VT_VARIANT)) {
                        if (src.pvarVal) {
                            if (!tt_peek_copy(&src_deref, src.pvarVal, sizeof(VARIANT))) hr = E_INVALIDARG;
                            else src_eff = &src_deref;
                        }
                    }
                    if (hr < 0) {
                        /* unreadable VT_BYREF | VT_VARIANT */
                    } else if (src_eff->vt == VT_ERROR && src_eff->scode == (HRESULT)0x80020004 &&
                        target != VT_VARIANT && target != (VT_BYREF | VT_VARIANT) &&
                        target != VT_ERROR && target != (VT_BYREF | VT_ERROR)) {
                        hr = (HRESULT)0x8002000F; /* DISP_E_PARAMNOTOPTIONAL */
                    } else if (target == VT_VARIANT) {
                        if (src.vt == (VT_BYREF | VT_VARIANT) && (!src.pvarVal || src_deref.vt == (VT_BYREF | VT_VARIANT))) {
                            hr = E_INVALIDARG;
                        } else {
                            hr = tt_VariantCopy(&coerced[i], src_eff);
                            argp[i] = &coerced[i];
                            vts[i] = VT_VARIANT;
                        }
                    } else if (target & VT_BYREF) {
                        VARTYPE base = (VARTYPE)(target & ~VT_BYREF);
                        pass[i].vt = target;
                        if (base == VT_VARIANT) {
                            pass[i].byref = (src.vt == (VT_BYREF | VT_VARIANT)) ? (void *)src.pvarVal : (void *)src_ptr;
                        } else if (src.vt == target) {
                            pass[i].byref = src.byref;
                        } else if (src.vt == (VT_BYREF | VT_VARIANT) && src.pvarVal && src_deref.vt == base) {
                            pass[i].byref = (base == VT_DECIMAL) ? (void *)&src.pvarVal->decVal : (void *)&src.pvarVal->llVal;
                        } else if ((base & VT_ARRAY) && src.vt == base) {
                            pass[i].byref = (void *)&src_ptr->parray;
                        } else if ((base & VT_ARRAY) || base == VT_RECORD || base == VT_CARRAY || base == VT_PTR || base == VT_USERDEFINED) {
                            hr = DISP_E_TYPEMISMATCH;
                        } else {
                            hr = tt_VariantChangeTypeEx(&coerced[i], &src, lcid, 0, base);
                            pass[i].byref = (base == VT_DECIMAL) ? (void *)&coerced[i].decVal : (void *)&coerced[i].llVal;
                        }
                        argp[i] = &pass[i];
                        vts[i] = target;
                    } else if (target & VT_ARRAY) {
                        if (src_eff->vt == target) {
                            pass[i].vt = target;
                            pass[i].parray = src_eff->parray;
                        } else if (src_eff->vt == (VT_BYREF | target) && src_eff->byref) {
                            SAFEARRAY *sa_ptr = nullptr;
                            if (!tt_peek_copy(&sa_ptr, src_eff->byref, sizeof(SAFEARRAY *))) {
                                hr = E_INVALIDARG;
                            } else {
                                pass[i].vt = target;
                                pass[i].parray = sa_ptr;
                            }
                        } else {
                            hr = DISP_E_TYPEMISMATCH;
                        }
                        argp[i] = &pass[i];
                        vts[i] = target;
                    } else {
                        hr = tt_VariantChangeTypeEx(&coerced[i], &src, lcid, 0, target);
                        argp[i] = &coerced[i];
                        vts[i] = target;
                    }
                    if (hr < 0) {
                        if (puArgErr) tt_poke(puArgErr, (UINT)(n - 1 - i));
                        return hr;
                    }
                }
                auto dcf = (HRESULT (WINAPI *)(void *, ULONG_PTR, int, VARTYPE, UINT, VARTYPE *, VARIANT **, VARIANT *))EXT_API("oleaut32", "DispCallFunc");
                HRESULT hr = dcf ? dcf(pvInstance, (ULONG_PTR)(m.iMeth * sizeof(void *)), m.cc, m.vtReturn, n,
                                       n ? vts : nullptr, n ? argp : nullptr, &dst->call_ret) : E_FAIL;
                if (hr >= 0 && pVarResult) {
                    /* pVarResult is [out]: assign directly without calling VariantClear on uninitialized caller memory */
                    if (!tt_poke_copy(pVarResult, &dst->call_ret, sizeof(VARIANT)))
                        return E_POINTER;
                    tt_VariantInit(&dst->call_ret);
                }
                return hr;
            }
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI TT_NOSP GetDocumentation(MEMBERID memid, BSTR *pBstrName, BSTR *pBstrDoc, DWORD *pdwHelp, BSTR *pBstrHelp) override
    {
        if (iface && memid != -1) return iface->GetDocumentation(memid, pBstrName, pBstrDoc, pdwHelp, pBstrHelp);
        BSTR zb = nullptr; DWORD zd = 0;
        if (pBstrName && !tt_probe_poke_copy(pBstrName, &zb, sizeof zb)) return E_POINTER;
        if (pBstrDoc && !tt_probe_poke_copy(pBstrDoc, &zb, sizeof zb)) return E_POINTER;
        if (pdwHelp && !tt_probe_poke_copy(pdwHelp, &zd, sizeof zd)) return E_POINTER;
        if (pBstrHelp && !tt_probe_poke_copy(pBstrHelp, &zb, sizeof zb)) return E_POINTER;
        if (memid == -1) return S_OK;
        for (const auto &m : methods) {
            if (m.dispid == memid) {
                if (pBstrName) return oa_poke_bstr(pBstrName, tt_SysAllocString(m.name.c_str()), E_POINTER);
                return S_OK;
            }
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *, BSTR *, WORD *) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI TT_NOSP GetRefTypeInfo(HREFTYPE ref, ITypeInfo **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        if (!iface || ref) return (HRESULT)0x8002802B;
        return tt::com_publish(out, static_cast<ITypeInfo *>(iface), iface);
    }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *out) override
    {
        if (!out) return E_INVALIDARG;
        BSTR z = nullptr;
        if (!tt_probe_poke_copy(out, &z, sizeof z)) return E_INVALIDARG;
        if (iface) return iface->GetMops(memid, out);
        if (!mops.empty())
            return oa_poke_bstr(out, tt_alloc_bstr(mops.data(), mops.size()), E_POINTER);
        return S_OK;
    }
    HRESULT WINAPI TT_NOSP GetContainingTypeLib(ITypeLib **out, UINT *) override
    {
        /* Win11 26100: standalone CreateDispTypeInfo has no containing ITypeLib -> E_NOTIMPL. */
        if (out) {
            ITypeLib *z = nullptr;
            if (!tt_probe_poke_copy(out, &z, sizeof z)) return E_POINTER;
        }
        return E_NOTIMPL;
    }
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseVarDesc(VARDESC *p) override { if (p) tt_heap_free(p); }
};

} // namespace

static WINAPI HRESULT tt_CreateDispTypeInfo(INTERFACEDATA_ *pidata, LCID lcid, ITypeInfo **pptinfo)
{
    if (!pptinfo) return E_INVALIDARG;
    if (!tt_poke_zero(pptinfo, sizeof(*pptinfo))) return E_POINTER;
    /* Windows stores pidata lazily without dereferencing it at creation time. */
    INTERFACEDATA_ idata = {};
    bool have_data = pidata && tt_peek_copy(&idata, pidata, sizeof(idata));
    if (have_data && idata.cMembers && !idata.pmethdata) return E_INVALIDARG;

    auto read_disp_wstr = [](const WCHAR *src, std::basic_string<WCHAR> &dst, bool &oom) -> bool {
        dst.clear();
        if (!src) return true;
        size_t len = 0;
        if (!tt_peek_len(src, &len)) return false;
        if (!len) return true;
        size_t bytes = 0;
        if (!tt::checked_mul(len, sizeof(WCHAR), &bytes) || !tt::try_str_reset_resize(dst, len)) { oom = true; return false; }
        if (!tt_peek_copy(&dst[0], src, bytes)) { dst.clear(); return false; }
        return true;
    };

    DispTypeInfoImpl *ti = new (std::nothrow) DispTypeInfoImpl(lcid);
    if (!ti) return E_OUTOFMEMORY;

    if (have_data && idata.cMembers) {
        size_t mbytes = 0;
        if (!tt_probe_read_array(idata.pmethdata, idata.cMembers, sizeof(METHODDATA_)) ||
            !tt::checked_mul((size_t)idata.cMembers, sizeof(METHODDATA_), &mbytes)) {
            have_data = false;
        } else {
            std::vector<METHODDATA_> msnap;
            if (!tt::try_vec_grow(msnap, idata.cMembers) || !tt::try_vec_grow(ti->methods, idata.cMembers)) {
                ti->Release();
                return E_OUTOFMEMORY;
            }
            msnap.resize(idata.cMembers);
            if (!tt_peek_copy(msnap.data(), idata.pmethdata, mbytes)) {
                have_data = false;
            } else {
                std::vector<PARAMDATA_> psnap;
                for (UINT i = 0; i < idata.cMembers; i++) {
                    const METHODDATA_ &md = msnap[i];
                    if (md.cArgs && !md.ppdata) { ti->Release(); return E_INVALIDARG; }
                    DispMethodCopy c = {};
                    bool oom = false;
                    if (!read_disp_wstr(md.szName, c.name, oom)) {
                        if (oom) { ti->Release(); return E_OUTOFMEMORY; }
                        have_data = false;
                        break;
                    }
                    c.dispid = md.dispid;
                    c.iMeth = md.iMeth;
                    c.cc = md.cc;
                    c.wFlags = md.wFlags;
                    c.vtReturn = md.vtReturn;
                    if (md.cArgs) {
                        size_t pbytes = 0;
                        if (!tt_probe_read_array(md.ppdata, md.cArgs, sizeof(PARAMDATA_)) ||
                            !tt::checked_mul((size_t)md.cArgs, sizeof(PARAMDATA_), &pbytes)) {
                            have_data = false;
                            break;
                        }
                        if (!tt::try_vec_grow(psnap, md.cArgs) || !tt::try_vec_grow(c.params, md.cArgs)) {
                            ti->Release();
                            return E_OUTOFMEMORY;
                        }
                        psnap.resize(md.cArgs);
                        if (!tt_peek_copy(psnap.data(), md.ppdata, pbytes)) {
                            have_data = false;
                            break;
                        }
                        for (UINT k = 0; k < md.cArgs; k++) {
                            DispMethodCopy::P p = {};
                            if (!read_disp_wstr(psnap[k].szName, p.name, oom)) {
                                if (oom) { ti->Release(); return E_OUTOFMEMORY; }
                                have_data = false;
                                break;
                            }
                            p.vt = psnap[k].vt;
                            c.params.push_back(std::move(p));
                        }
                        if (!have_data) break;
                    }
                    ti->methods.push_back(std::move(c));
                }
            }
        }
        if (!have_data) ti->methods.clear();
    }

    DispTypeInfoImpl *coclass = new (std::nothrow) DispTypeInfoImpl(lcid);
    if (!coclass) { ti->Release(); return E_OUTOFMEMORY; }
    coclass->iface = ti;
    HRESULT hr = tt::com_publish_owned(pptinfo, static_cast<ITypeInfo *>(coclass), coclass);
    if (hr < 0) return hr;
    tt_set_last_error(0);
    return S_OK;
}

/* ================================================================== CreateTypeLib / CreateTypeLib2 (2 exports) */

namespace {

/* Note: ICreateTypeInfo_, ICreateTypeInfo2_, ICreateTypeLib_, ICreateTypeLib2_
 * are declared with external linkage in namespace tt_oleaut_com above (prevents GCC IPA devirtualization). */

struct CtlTypeDesc {
    VARTYPE vt = VT_EMPTY;
    HREFTYPE hreftype = 0;
    std::vector<CtlTypeDesc> inner; /* 1 element for VT_PTR / VT_SAFEARRAY / VT_CARRAY */
    std::vector<SAFEARRAYBOUND> bounds; /* dimensions for VT_CARRAY */

    CtlTypeDesc() = default;
    ~CtlTypeDesc()
    {
        while (!inner.empty()) {
            std::vector<CtlTypeDesc> next = std::move(inner[0].inner);
            inner = std::move(next);
        }
    }
    CtlTypeDesc(CtlTypeDesc &&) noexcept = default;
    CtlTypeDesc &operator=(CtlTypeDesc &&o) noexcept
    {
        if (this != &o) {
            while (!inner.empty()) {
                std::vector<CtlTypeDesc> next = std::move(inner[0].inner);
                inner = std::move(next);
            }
            vt = o.vt;
            hreftype = o.hreftype;
            inner = std::move(o.inner);
            bounds = std::move(o.bounds);
        }
        return *this;
    }
    CtlTypeDesc(const CtlTypeDesc &o) : vt(o.vt), hreftype(o.hreftype), bounds(o.bounds)
    {
        const CtlTypeDesc *src = &o;
        CtlTypeDesc *dst = this;
        while (!src->inner.empty()) {
            const CtlTypeDesc &snext = src->inner[0];
            dst->inner.emplace_back();
            CtlTypeDesc &dnext = dst->inner[0];
            dnext.vt = snext.vt;
            dnext.hreftype = snext.hreftype;
            dnext.bounds = snext.bounds;
            src = &snext;
            dst = &dnext;
        }
    }
    CtlTypeDesc &operator=(const CtlTypeDesc &o)
    {
        if (this != &o) {
            CtlTypeDesc copy(o);
            *this = std::move(copy);
        }
        return *this;
    }

    static bool from_td(const TYPEDESC *td, CtlTypeDesc &out)
    {
        out = CtlTypeDesc{};
        if (!td) {
            out.vt = VT_VOID;
            return true;
        }
        std::vector<CtlTypeDesc> chain;
        std::unordered_set<const TYPEDESC *> seen;
        const TYPEDESC *cur = td;
        for (;;) {
            if (!tt::try_vec_grow(chain, chain.size() + 1)) return false;
            if (!cur) {
                CtlTypeDesc v;
                v.vt = VT_VOID;
                chain.push_back(std::move(v));
                break;
            }
            if (!tt::try_hash_insert_probe(seen)) return false;
            if (!seen.insert(cur).second) {
                CtlTypeDesc v;
                v.vt = VT_VOID;
                chain.push_back(std::move(v));
                break;
            }
            TYPEDESC local{};
            if (!tt_probe_peek_copy(&local, cur, sizeof(local))) return false;
            CtlTypeDesc node;
            node.vt = (VARTYPE)(local.vt & VT_TYPEMASK);
            if (node.vt == VT_PTR || node.vt == VT_SAFEARRAY) {
                chain.push_back(std::move(node));
                cur = local.lptdesc;
                continue;
            }
            if (node.vt == VT_USERDEFINED) {
                node.hreftype = local.hreftype;
                chain.push_back(std::move(node));
                break;
            }
            if (node.vt == VT_CARRAY) {
                if (local.lpadesc) {
                    ARRAYDESC ad{};
                    if (!tt_probe_peek_copy(&ad, local.lpadesc, sizeof(ad))) return false;
                    USHORT cdims = ad.cDims;
                    if (cdims > 0) {
                        size_t bbytes = 0;
                        if (!tt::checked_mul((size_t)cdims, sizeof(SAFEARRAYBOUND), &bbytes)) return false;
                        if (!tt::try_vec_grow(node.bounds, cdims)) return false;
                        node.bounds.resize(cdims);
                        if (!tt_probe_peek_copy(node.bounds.data(), local.lpadesc->rgbounds, bbytes)) return false;
                        chain.push_back(std::move(node));
                        cur = &local.lpadesc->tdescElem;
                        continue;
                    }
                }
                if (!tt::try_vec_grow(node.bounds, node.bounds.size() + 1)) return false;
                node.bounds.push_back(SAFEARRAYBOUND{ 1, 0 });
                chain.push_back(std::move(node));
                cur = nullptr;
                continue;
            }
            chain.push_back(std::move(node));
            break;
        }
        for (size_t i = chain.size(); i-- > 1; ) {
            if (!tt::try_vec_grow(chain[i - 1].inner, chain[i - 1].inner.size() + 1)) return false;
            chain[i - 1].inner.push_back(std::move(chain[i]));
        }
        out = std::move(chain[0]);
        return true;
    }
};

struct CtlOwnedVar {
    VARIANT v = {};
    CtlOwnedVar() { tt_VariantInit(&v); }
    ~CtlOwnedVar() { tt_VariantClear(&v); }
    CtlOwnedVar(const CtlOwnedVar &) = delete;
    CtlOwnedVar &operator=(const CtlOwnedVar &) = delete;
};
struct CtlCustVar {
    VARIANT v;
    CtlCustVar() { tt_VariantInit(&v); }
    ~CtlCustVar() { tt_VariantClear(&v); }
    CtlCustVar(const CtlCustVar &) = delete;
    CtlCustVar &operator=(const CtlCustVar &) = delete;
};
using CtlCustVec = std::vector<std::pair<GUID, std::shared_ptr<CtlCustVar>>>;

struct CtlParam {
    CtlTypeDesc td;
    USHORT flags = 0;
    std::basic_string<WCHAR> name;
    bool has_default = false;
    std::shared_ptr<CtlOwnedVar> defval;
    CtlCustVec custdata;
};
struct CtlFunc {
    MEMBERID memid = 0;
    int funckind = 0, invkind = 1, callconv = 4;
    SHORT cParamsOpt = 0;
    SHORT oVft = 0;
    bool explicit_oVft = false;
    WORD flags = 0;
    CtlTypeDesc ret_td;
    std::basic_string<WCHAR> name, doc, dll_entry;
    DWORD helpctx = 0, helpstrctx = 0;
    std::vector<CtlParam> params;
    CtlCustVec custdata;
};
static bool ctl_ieq_wstr_n(const WCHAR *a, size_t alen, const WCHAR *b)
{
    if (!b) return false;
    size_t i = 0;
    for (; i < alen && b[i]; ++i) {
        WCHAR ca = (a[i] >= 'A' && a[i] <= 'Z') ? (WCHAR)(a[i] + 32) : a[i];
        WCHAR cb = (b[i] >= 'A' && b[i] <= 'Z') ? (WCHAR)(b[i] + 32) : b[i];
        if (ca != cb) return false;
    }
    return i == alen && !b[i];
}
static bool ctl_ieq_wstr(const std::basic_string<WCHAR> &a, const WCHAR *b)
{
    return ctl_ieq_wstr_n(a.data(), a.size(), b);
}
static bool ctl_build_td(const CtlTypeDesc &src, TYPEDESC *dst)
{
    const CtlTypeDesc *cur_src = &src;
    TYPEDESC *cur_dst = dst;
    for (;;) {
        memset(cur_dst, 0, sizeof(*cur_dst));
        cur_dst->vt = cur_src->vt;
        if (cur_src->vt == VT_PTR || cur_src->vt == VT_SAFEARRAY) {
            TYPEDESC *sub = (TYPEDESC *)tt_heap_alloc(sizeof(TYPEDESC), true);
            if (!sub) return false;
            cur_dst->lptdesc = sub;
            if (!cur_src->inner.empty()) {
                cur_src = &cur_src->inner[0];
                cur_dst = sub;
                continue;
            }
            sub->vt = VT_VOID;
            return true;
        }
        if (cur_src->vt == VT_CARRAY) {
            size_t nd = cur_src->bounds.empty() ? 1 : cur_src->bounds.size();
            size_t sz = sizeof(ARRAYDESC) + (nd - 1) * sizeof(SAFEARRAYBOUND);
            ARRAYDESC *ad = (ARRAYDESC *)tt_heap_alloc(sz, true);
            if (!ad) return false;
            cur_dst->lpadesc = ad;
            ad->cDims = (USHORT)nd;
            if (!cur_src->bounds.empty()) memcpy(ad->rgbounds, cur_src->bounds.data(), nd * sizeof(SAFEARRAYBOUND));
            else ad->rgbounds[0] = SAFEARRAYBOUND{ 1, 0 };
            if (!cur_src->inner.empty()) {
                cur_src = &cur_src->inner[0];
                cur_dst = &ad->tdescElem;
                continue;
            }
            ad->tdescElem.vt = VT_VOID;
            return true;
        }
        if (cur_src->vt == VT_USERDEFINED) cur_dst->hreftype = cur_src->hreftype;
        return true;
    }
}
static void ctl_free_td(TYPEDESC *td)
{
    if (!td) return;
    TYPEDESC cur = *td;
    if (td->vt == VT_PTR || td->vt == VT_SAFEARRAY) td->lptdesc = nullptr;
    else if (td->vt == VT_CARRAY) td->lpadesc = nullptr;
    for (;;) {
        if ((cur.vt == VT_PTR || cur.vt == VT_SAFEARRAY) && cur.lptdesc) {
            TYPEDESC *p = cur.lptdesc;
            cur = *p;
            tt_heap_free(p);
        } else if (cur.vt == VT_CARRAY && cur.lpadesc) {
            ARRAYDESC *a = cur.lpadesc;
            cur = a->tdescElem;
            tt_heap_free(a);
        } else {
            break;
        }
    }
}
struct CtlVar {
    MEMBERID memid = 0;
    int varkind = 0;
    CtlTypeDesc td;
    WORD flags = 0;
    ULONG oInst = 0;
    std::shared_ptr<CtlOwnedVar> value;
    std::basic_string<WCHAR> name, doc;
    DWORD helpctx = 0, helpstrctx = 0;
    CtlCustVec custdata;
};

static bool ctl_put32(std::vector<uint8_t> &v, int32_t x, bool *oom = nullptr)
{
    size_t p = v.size(), need = 0;
    if (__builtin_add_overflow(p, (size_t)4u, &need) || !tt::try_vec_grow(v, need)) {
        if (oom) *oom = true;
        return false;
    }
    v.resize(need);
    memcpy(v.data() + p, &x, 4);
    return true;
}
static bool ctl_put16(std::vector<uint8_t> &v, uint16_t x, bool *oom = nullptr)
{
    size_t p = v.size(), need = 0;
    if (__builtin_add_overflow(p, (size_t)2u, &need) || !tt::try_vec_grow(v, need)) {
        if (oom) *oom = true;
        return false;
    }
    v.resize(need);
    memcpy(v.data() + p, &x, 2);
    return true;
}
static int32_t ctl_encode_td(std::vector<uint8_t> &seg_td, std::vector<uint8_t> &seg_arr, const CtlTypeDesc &td)
{
    std::vector<const CtlTypeDesc *> chain;
    const CtlTypeDesc *cur = &td;
    for (;;) {
        if (!tt::try_vec_grow(chain, chain.size() + 1))
            return (int32_t)(0x80000000u | (uint32_t)VT_VOID);
        chain.push_back(cur);
        VARTYPE b = (VARTYPE)(cur->vt & VT_TYPEMASK);
        if ((b == VT_PTR || b == VT_SAFEARRAY || b == VT_CARRAY) && !cur->inner.empty()) {
            cur = &cur->inner[0];
            continue;
        }
        break;
    }
    int32_t cur_enc = (int32_t)(0x80000000u | (uint32_t)VT_VOID);
    for (size_t i = chain.size(); i-- > 0; ) {
        const CtlTypeDesc &n = *chain[i];
        VARTYPE b = (VARTYPE)(n.vt & VT_TYPEMASK);
        if (b == VT_PTR || b == VT_SAFEARRAY) {
            int32_t sub = !n.inner.empty() ? cur_enc : (int32_t)(0x80000000u | (uint32_t)VT_VOID);
            if (!tt::try_vec_grow(seg_td, seg_td.size() + 8u))
                return (int32_t)(0x80000000u | (uint32_t)VT_VOID);
            int32_t off = (int32_t)seg_td.size();
            ctl_put16(seg_td, b);
            ctl_put16(seg_td, 0);
            ctl_put32(seg_td, sub);
            cur_enc = off;
        } else if (b == VT_USERDEFINED) {
            if (!tt::try_vec_grow(seg_td, seg_td.size() + 8u))
                return (int32_t)(0x80000000u | (uint32_t)VT_VOID);
            int32_t off = (int32_t)seg_td.size();
            ctl_put16(seg_td, VT_USERDEFINED);
            ctl_put16(seg_td, 0);
            ctl_put32(seg_td, (int32_t)n.hreftype);
            cur_enc = off;
        } else if (b == VT_CARRAY) {
            int32_t elem = !n.inner.empty() ? cur_enc : (int32_t)(0x80000000u | (uint32_t)VT_VOID);
            constexpr size_t kMaxMsftArrayDims = UINT16_MAX / 8u; /* 8191: uint16_t cbBounds = nd * 8 */
            USHORT nd = n.bounds.empty() ? 1 : (USHORT)(n.bounds.size() > kMaxMsftArrayDims ? kMaxMsftArrayDims : n.bounds.size());
            size_t need_arr = 8u + (size_t)nd * 8u;
            if (!tt::try_vec_grow(seg_arr, seg_arr.size() + need_arr) || !tt::try_vec_grow(seg_td, seg_td.size() + 8u))
                return (int32_t)(0x80000000u | (uint32_t)VT_VOID);
            int32_t aoff = (int32_t)seg_arr.size();
            ctl_put32(seg_arr, elem);
            ctl_put16(seg_arr, nd);
            ctl_put16(seg_arr, (uint16_t)(nd * 8u));
            if (n.bounds.empty()) {
                ctl_put32(seg_arr, 1);
                ctl_put32(seg_arr, 0);
            } else {
                for (USHORT k = 0; k < nd; k++) {
                    ctl_put32(seg_arr, (int32_t)n.bounds[k].cElements);
                    ctl_put32(seg_arr, (int32_t)n.bounds[k].lLbound);
                }
            }
            int32_t off = (int32_t)seg_td.size();
            ctl_put16(seg_td, VT_CARRAY);
            ctl_put16(seg_td, 0);
            ctl_put32(seg_td, aoff);
            cur_enc = off;
        } else {
            cur_enc = (int32_t)(0x80000000u | (uint32_t)b);
        }
    }
    return cur_enc;
}

static bool ctl_read_wstr(const WCHAR *p, std::basic_string<WCHAR> &out, bool allow_null = false)
{
    out.clear();
    if (!p) return allow_null;
    size_t len = 0;
    if (!tt_peek_len(p, &len)) return false;
    size_t bytes = 0;
    if (!tt::checked_mul(len, sizeof(WCHAR), &bytes)) return false;
    if (!tt::try_str_reset_resize(out, len)) return false;
    if (len && !tt_peek_copy(&out[0], p, bytes)) { out.clear(); return false; }
    return true;
}

static bool ctl_copy_wstr(std::basic_string<WCHAR> &dst, const std::basic_string<WCHAR> &src)
{
    if (!tt_probe_try_resize_str(dst, src.size())) return false;
    if (!src.empty()) memcpy(&dst[0], src.data(), src.size() * sizeof(WCHAR));
    return true;
}

struct CreateTypeLib2Impl;
struct CreateTypeInfo2Impl;
static int ctl_lib_syskind(CreateTypeInfo2Impl *ti);

} // namespace
extern void tt_typelib_ctl_register(const WCHAR *path, ITypeLib *tl, bool (*try_addref)(void *), void *ctx);
extern void tt_typelib_ctl_unregister(void *ctx);
extern bool tt_typelib_disk_path_loaded(const WCHAR *path);
namespace {

/* ITypeInfo2 view tear-off for CreateTypeInfo2Impl (supports QI(IID_ITypeInfo/IID_ITypeInfo2), AddRefTypeInfo, and dual TKIND_DISPATCH view) */
struct CreateTypeInfoView final : ITypeInfo2 {
    CreateTypeInfo2Impl *parent;
    bool disp_view;
    explicit CreateTypeInfoView(CreateTypeInfo2Impl *p, bool dv = false) : parent(p), disp_view(dv) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeAttr(TYPEATTR **out) override;
    HRESULT WINAPI GetTypeComp(ITypeComp **out) override;
    HRESULT WINAPI GetFuncDesc(UINT index, FUNCDESC **out) override;
    HRESULT WINAPI GetVarDesc(UINT index, VARDESC **out) override;
    HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rgBstrNames, UINT cMaxNames, UINT *pcNames) override;
    HRESULT WINAPI GetRefTypeOfImplType(UINT index, HREFTYPE *out) override;
    HRESULT WINAPI GetImplTypeFlags(UINT index, INT *out) override;
    HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, MEMBERID *pMemId) override;
    HRESULT WINAPI Invoke(void *pvInstance, MEMBERID memid, WORD wFlags, DISPPARAMS *pDispParams, VARIANT *pVarResult, EXCEPINFO *ei, UINT *puArgErr) override;
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile) override;
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *, BSTR *, WORD *) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE href, ITypeInfo **out) override;
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI GetMops(MEMBERID memid, BSTR *out) override;
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **out, UINT *idx) override;
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override;
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override;
    void WINAPI ReleaseVarDesc(VARDESC *p) override;
    /* ITypeInfo2 */
    HRESULT WINAPI GetTypeKind(int *out) override;
    HRESULT WINAPI GetTypeFlags(ULONG *out) override;
    HRESULT WINAPI GetFuncIndexOfMemId(MEMBERID memid, int invKind, UINT *pFuncIndex) override;
    HRESULT WINAPI GetVarIndexOfMemId(MEMBERID memid, UINT *pVarIndex) override;
    HRESULT WINAPI GetCustData(const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetFuncCustData(UINT index, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetParamCustData(UINT indexFunc, UINT indexParam, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetVarCustData(UINT index, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetImplTypeCustData(UINT index, const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetDocumentation2(MEMBERID, LCID, BSTR *pHelp, DWORD *pCtx, BSTR *pDll) override
    {
        if ((pHelp && !tt_mem_writable(pHelp, sizeof(*pHelp))) ||
            (pCtx && !tt_mem_writable(pCtx, sizeof(*pCtx))) ||
            (pDll && !tt_mem_writable(pDll, sizeof(*pDll))))
            return E_POINTER;
        if (pHelp && !tt_poke_zero(pHelp, sizeof(*pHelp))) return E_POINTER;
        if (pCtx && !tt_poke_zero(pCtx, sizeof(*pCtx))) return E_POINTER;
        if (pDll && !tt_poke_zero(pDll, sizeof(*pDll))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetAllCustData(CUSTDATA *p) override;
    HRESULT WINAPI GetAllFuncCustData(UINT index, CUSTDATA *p) override;
    HRESULT WINAPI GetAllParamCustData(UINT indexFunc, UINT indexParam, CUSTDATA *p) override;
    HRESULT WINAPI GetAllVarCustData(UINT index, CUSTDATA *p) override;
    HRESULT WINAPI GetAllImplTypeCustData(UINT index, CUSTDATA *p) override;
};

/* ITypeLib2 view tear-off for CreateTypeLib2Impl */
struct CreateTypeLibView final : ITypeLib2 {
    CreateTypeLib2Impl *parent;
    explicit CreateTypeLibView(CreateTypeLib2Impl *p) : parent(p) {}
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    UINT WINAPI GetTypeInfoCount() override;
    HRESULT WINAPI GetTypeInfo(UINT index, ITypeInfo **out) override;
    HRESULT WINAPI GetTypeInfoType(UINT index, int *out) override;
    HRESULT WINAPI GetTypeInfoOfGuid(const GUID &g, ITypeInfo **out) override;
    HRESULT WINAPI GetLibAttr(TLIBATTR **out) override;
    HRESULT WINAPI GetTypeComp(ITypeComp **out) override;
    HRESULT WINAPI GetDocumentation(INT index, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile) override;
    HRESULT WINAPI IsName(WCHAR *szNameBuf, ULONG lHashVal, BOOL *pfName) override;
    HRESULT WINAPI FindName(WCHAR *szNameBuf, ULONG lHashVal, ITypeInfo **ppTInfo, MEMBERID *rgMemId, USHORT *pcFound) override;
    void WINAPI ReleaseTLibAttr(TLIBATTR *p) override { if (p) tt_heap_free(p); }
    HRESULT WINAPI GetCustData(const GUID &g, VARIANT *v) override;
    HRESULT WINAPI GetLibStatistics(ULONG *pcUniqueNames, ULONG *pcchUniqueNames) override
    {
        if ((pcUniqueNames && !tt_mem_writable(pcUniqueNames, sizeof(*pcUniqueNames))) ||
            (pcchUniqueNames && !tt_mem_writable(pcchUniqueNames, sizeof(*pcchUniqueNames))))
            return E_POINTER;
        if (pcUniqueNames && !tt_poke_zero(pcUniqueNames, sizeof(*pcUniqueNames))) return E_POINTER;
        if (pcchUniqueNames && !tt_poke_zero(pcchUniqueNames, sizeof(*pcchUniqueNames))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetDocumentation2(INT, LCID, BSTR *pHelp, DWORD *pCtx, BSTR *pDll) override
    {
        if ((pHelp && !tt_mem_writable(pHelp, sizeof(*pHelp))) ||
            (pCtx && !tt_mem_writable(pCtx, sizeof(*pCtx))) ||
            (pDll && !tt_mem_writable(pDll, sizeof(*pDll))))
            return E_POINTER;
        if (pHelp && !tt_poke_zero(pHelp, sizeof(*pHelp))) return E_POINTER;
        if (pCtx && !tt_poke_zero(pCtx, sizeof(*pCtx))) return E_POINTER;
        if (pDll && !tt_poke_zero(pDll, sizeof(*pDll))) return E_POINTER;
        return S_OK;
    }
    HRESULT WINAPI GetAllCustData(CUSTDATA *p) override;
};

template <typename T>
static void ctl_drop_var_holder(void *p)
{
    auto *h = static_cast<T *>(p);
    if (!h || tt_unwind_ending) return;
    VARIANT tmp = h->v;
    tt_VariantInit(&h->v);
    delete h;
    tt_VariantClear(&tmp);
}

static HRESULT ctl_stage_cust(const GUID &g, VARIANT *v, GUID &key_out, std::shared_ptr<CtlCustVar> &entry_out)
{
    const GUID *pg = tt_refiid_ptr(g);
    if (!pg || !v || !tt_mem_readable(pg, sizeof(GUID)) || !tt_mem_readable(v, sizeof(VARIANT))) return E_INVALIDARG;
    key_out = *pg;
    if (v->vt == VT_EMPTY) return (HRESULT)0x80020008; /* DISP_E_BADVARTYPE */
    auto *raw = new (std::nothrow) CtlCustVar();
    if (!raw) return E_OUTOFMEMORY;
    {
        tt::UnwindUndo raw_u(raw, ctl_drop_var_holder<CtlCustVar>);
        HRESULT hr = tt_VariantCopy(&raw->v, v);
        raw_u.end();
        if (hr < 0) { ctl_drop_var_holder<CtlCustVar>(raw); return hr; }
    }
    entry_out = tt::try_wrap_shared<CtlCustVar>(raw);
    return entry_out ? S_OK : E_OUTOFMEMORY;
}
static bool ctl_put_cust_locked(CtlCustVec &vec, const GUID &key, std::shared_ptr<CtlCustVar> &&entry, std::shared_ptr<CtlCustVar> &old_out)
{
    for (auto &cd : vec) {
        if (cd.first == key) { old_out = std::move(cd.second); cd.second = std::move(entry); return true; }
    }
    if (!tt::try_vec_grow(vec, vec.size() + 1)) return false;
    vec.push_back({ key, std::move(entry) });
    return true;
}
static std::shared_ptr<CtlCustVar> ctl_find_cust_locked(const CtlCustVec &vec, const GUID &key)
{
    for (const auto &cd : vec) if (cd.first == key) return cd.second;
    return {};
}
static bool ctl_copy_cust_locked(CtlCustVec &dst, const CtlCustVec &src)
{
    if (!tt::try_vec_grow(dst, src.size())) return false;
    for (const auto &cd : src) dst.push_back(cd);
    return true;
}
struct CustSnapGuard {
    CtlCustVec *v;
    tt::UnwindUndo u;
    static void drain(CtlCustVec *vec)
    {
        if (!vec) return;
        while (!vec->empty()) {
            auto entry = std::move(vec->back());
            vec->pop_back();
            (void)entry;
        }
    }
    static void unwind_drop(void *p)
    {
        auto *vec = static_cast<CtlCustVec *>(p);
        if (!vec) return;
        tt::UnwindUndo rearm(vec, unwind_drop);
        drain(vec);
        rearm.end();
        delete vec;
    }
    [[gnu::always_inline]] CustSnapGuard() : v(new (std::nothrow) CtlCustVec()), u(v, unwind_drop) {}
    [[gnu::always_inline]] ~CustSnapGuard()
    {
        if (v) {
            drain(v);
            u.end();
            delete v;
            v = nullptr;
        } else {
            u.end();
        }
    }
    CustSnapGuard(const CustSnapGuard &) = delete;
    CustSnapGuard &operator=(const CustSnapGuard &) = delete;
};
static HRESULT ctl_deliver_cust(std::shared_ptr<CtlCustVar> &&snap, VARIANT *v)
{
    if (!snap) return S_OK;
    auto *box = new (std::nothrow) std::shared_ptr<CtlCustVar>(std::move(snap));
    if (!box) return E_OUTOFMEMORY;
    auto drop_sp = [](void *q) {
        auto *bp = static_cast<std::shared_ptr<CtlCustVar> *>(q);
        if (!bp) return;
        std::shared_ptr<CtlCustVar> sp = std::move(*bp);
        delete bp;
        (void)sp;
    };
    tt::UnwindUndo box_u(box, drop_sp);
    VARIANT tmp;
    tt_VariantInit(&tmp);
    HRESULT hr = tt_VariantCopy(&tmp, &(*box)->v);
    if (hr < 0) {
        box_u.end();
        drop_sp(box);
        return hr;
    }
    if (!tt_poke_copy(v, &tmp, sizeof(VARIANT))) {
        tt_VariantClear(&tmp);
        tt_raise_av(true, v);
        box_u.end();
        drop_sp(box);
        return E_POINTER;
    }
    box_u.end();
    drop_sp(box);
    return S_OK;
}
static HRESULT ctl_deliver_all_cust(const CtlCustVec &snap, CUSTDATA *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    CUSTDATA zero = { 0, nullptr };
    if (!tt_poke_copy(p, &zero, sizeof(zero))) return E_POINTER;
    if (snap.empty()) return S_OK;
    size_t bytes = 0;
    if (!tt::checked_mul(snap.size(), sizeof(CUSTDATAITEM), &bytes) || bytes > UINT32_MAX) return E_OUTOFMEMORY;
    CUSTDATAITEM *items = (CUSTDATAITEM *)tt_CoTaskMemAlloc((ULONG)bytes);
    if (!items) return E_OUTOFMEMORY;
    memset(items, 0, bytes);
    struct CustAllStage {
        CUSTDATAITEM *items;
        size_t done;
        static void drain(CustAllStage *s)
        {
            while (s->done > 0) {
                size_t j = --s->done;
                VARIANT tmp = s->items[j].varValue;
                tt_VariantInit(&s->items[j].varValue);
                if (tmp.vt != VT_EMPTY) tt_VariantClear(&tmp);
            }
        }
        static void unwind_drop(void *q)
        {
            auto *s = static_cast<CustAllStage *>(q);
            if (!s || tt_unwind_ending) return;
            tt::UnwindUndo rearm(s, unwind_drop);
            drain(s);
            CUSTDATAITEM *it = s->items;
            s->items = nullptr;
            rearm.end();
            delete s;
            if (it) tt_CoTaskMemFree(it);
        }
    };
    auto *stage = new (std::nothrow) CustAllStage{ items, 0 };
    if (!stage) { tt_CoTaskMemFree(items); return E_OUTOFMEMORY; }
    tt::UnwindUndo stage_u(stage, CustAllStage::unwind_drop);
    for (size_t i = 0; i < snap.size(); i++) {
        items[i].guid = snap[i].first;
        tt_VariantInit(&items[i].varValue);
        HRESULT hr = snap[i].second ? tt_VariantCopy(&items[i].varValue, &snap[i].second->v) : S_OK;
        if (hr < 0) {
            CustAllStage::drain(stage);
            stage_u.end();
            delete stage;
            tt_CoTaskMemFree(items);
            return hr;
        }
        stage->done = i + 1;
    }
    CUSTDATA out = { (DWORD)snap.size(), items };
    if (!tt_poke_copy(p, &out, sizeof(out))) {
        CustAllStage::drain(stage);
        stage_u.end();
        delete stage;
        tt_CoTaskMemFree(items);
        return E_POINTER;
    }
    stage_u.end();
    delete stage;
    return S_OK;
}

struct CreateTypeInfo2Impl final : ICreateTypeInfo2_ {
    static constexpr uint32_t TI_OWNED_BIT = 0x80000000u;
    static constexpr uint32_t TI_REF_MASK  = 0x7FFFFFFFu;
    uint32_t state = TI_OWNED_BIT | 1u;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    CreateTypeInfoView ti_view;
    CreateTypeInfoView dual_view;
    CreateTypeLib2Impl *owner = nullptr;
    bool holds_owner = false;
    int tkind = 0;
    GUID guid = {};
    bool has_guid = false;
    WORD flags = 0, major = 0, minor = 0, align = 4, cb_size_vft = 0;
    int inherit_depth = 0;
    uint32_t base_vft_slots = 0;
    bool layout_dirty = true;
    uint64_t layout_gen = 0;
    std::basic_string<WCHAR> name, doc;
    std::map<MEMBERID, std::basic_string<WCHAR>> mops;
    DWORD helpctx = 0, helpstrctx = 0;
    CtlTypeDesc alias_td;
    std::vector<CtlFunc> funcs;
    std::vector<CtlVar> vars;
    std::vector<std::pair<HREFTYPE, INT>> impls;
    std::vector<CtlCustVec> impl_custdata;
    CtlCustVec custdata;
    std::unordered_set<void *> live_typeattrs, live_funcdescs, live_vardescs;
    int32_t next_auto_var_memid = 0;

    CreateTypeInfo2Impl() : ti_view(this, false), dual_view(this, true) { alias_td.vt = VT_I4; }

    ~CreateTypeInfo2Impl()
    {
        vars.clear();
        funcs.clear();
        impl_custdata.clear();
        custdata.clear();
        pthread_mutex_destroy(&lock);
    }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ICreateTypeInfo_ || g == IID_ICreateTypeInfo2_)
            return tt::com_publish(out, static_cast<ICreateTypeInfo2_ *>(this), this);
        if (g == IID_ITypeInfo_ext || g == IID_ITypeInfo2_ext)
            return tt::com_publish(out, static_cast<ITypeInfo2 *>(&ti_view), this);
        return E_NOINTERFACE;
    }
    ULONG pin_ref_locked();
    void pin_ref() { AddRef(); }
    void pin_ref_sysv() { tt::SysvScopedLock l(lock); pin_ref_locked(); }
    [[gnu::noinline, gnu::cold]] void WINAPI destroy_self() { TT_COM_DELETE_THIS(); }
    template <bool Sysv> inline __attribute__((always_inline)) ULONG release_t();
    ULONG release_sysv();
    void disown()
    {
        bool del = false;
        {
            tt::SysvScopedLock l(lock);
            state &= ~TI_OWNED_BIT;
            del = (state == 0u);
        }
        if (del) TT_COM_DELETE_THIS();
    }
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    [[gnu::noinline]] void ensure_layout(int depth = 0);
    HRESULT WINAPI TT_NOSP SetGuid(const GUID &g) override
    {
        GUID gg{};
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &gg)) return E_INVALIDARG;
        tt::ScopedLock l(lock);
        guid = gg;
        has_guid = true;
        return S_OK;
    }
    HRESULT WINAPI SetTypeFlags(UINT f) override
    {
        tt::ScopedLock l(lock);
        if ((f & (0x40u /* TYPEFLAG_FDUAL */ | 0x100u /* TYPEFLAG_FOLEAUTOMATION */)) && tkind != 3 /* TKIND_INTERFACE */)
            return (HRESULT)0x800288BD; /* TYPE_E_BADMODULEKIND */
        flags = (WORD)f;
        return S_OK;
    }
    HRESULT WINAPI SetDocString(WCHAR *s) override
    {
        std::basic_string<WCHAR> v;
        if (!ctl_read_wstr(s, v, true)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        doc = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI SetHelpContext(DWORD h) override { tt::ScopedLock l(lock); helpctx = h; return S_OK; }
    HRESULT WINAPI SetVersion(WORD maj, WORD min) override { tt::ScopedLock l(lock); major = maj; minor = min; return S_OK; }
    HRESULT WINAPI AddRefTypeInfo(ITypeInfo *pTInfo, HREFTYPE *phRefType) override;
    HRESULT WINAPI AddFuncDesc(UINT index, FUNCDESC *fd) override
    {
        if (!fd) return E_INVALIDARG;
        FUNCDESC flocal{};
        if (!tt_probe_peek_copy(&flocal, fd, sizeof(flocal))) return E_POINTER;
        if (flocal.cParams < 0) return E_INVALIDARG;
        if (flocal.cParamsOpt < -1 || flocal.cParamsOpt > flocal.cParams) return E_INVALIDARG;
        if (flocal.cParams > 0 && !flocal.lprgelemdescParam) return E_INVALIDARG;
        if (flocal.cParams > 0 && !tt_probe_read_array(flocal.lprgelemdescParam, (size_t)flocal.cParams, sizeof(ELEMDESC))) return E_POINTER;
        if (flocal.funckind < 0 || flocal.funckind > 4) return E_INVALIDARG;
        int inv = flocal.invkind ? flocal.invkind : 1;
        if (inv != 1 && inv != 2 && inv != 4 && inv != 8) return E_INVALIDARG;
        if ((inv == 4 /* INVOKE_PROPERTYPUT */ || inv == 8 /* INVOKE_PROPERTYPUTREF */) &&
            (flocal.cParams == 0 || (flocal.elemdescFunc.tdesc.vt != VT_VOID && flocal.elemdescFunc.tdesc.vt != VT_HRESULT)))
            return (HRESULT)0x80029C83; /* TYPE_E_INCONSISTENTPROPFUNCS */
        int fk = flocal.funckind;
        {
            tt::SysvScopedLock l(lock);
            bool kind_ok = false;
            if (tkind == 2 /* TKIND_MODULE */) kind_ok = (fk == 3 /* FUNC_STATIC */);
            else if (tkind == 3 /* TKIND_INTERFACE */) kind_ok = (fk == 0 || fk == 1);
            else if (tkind == 4 /* TKIND_DISPATCH */) kind_ok = (fk == 4 /* FUNC_DISPATCH */);
            if (!kind_ok) return (HRESULT)0x800288BD; /* TYPE_E_BADMODULEKIND */
        }
        int sk = ctl_lib_syskind(this);
        uint32_t ptr_sz = (sk == 3 /* SYS_WIN64 */) ? 8u : 4u;
        if (flocal.oVft && (((uint16_t)flocal.oVft) % ptr_sz) != 0) return E_INVALIDARG;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        struct FuncStage {
            CtlFunc f = {};
            std::vector<ELEMDESC> elems;
            static void drop(void *p)
            {
                auto *s = static_cast<FuncStage *>(p);
                if (!s || tt_unwind_ending) return;
                if (!s->f.params.empty()) {
                    tt::UnwindUndo retry(s, drop, false, true);
                    while (!s->f.params.empty()) {
                        CtlParam cur(std::move(s->f.params.back()));
                        s->f.params.pop_back();
                    }
                    retry.end();
                }
                delete s;
            }
        };
        auto *fs = new (std::nothrow) FuncStage();
        if (!fs) return E_OUTOFMEMORY;
        tt::UnwindUndo fs_u(fs, FuncStage::drop);
        CtlFunc &f = fs->f;
        f.memid = flocal.memid;
        f.funckind = flocal.funckind;
        f.invkind = inv;
        f.callconv = flocal.callconv ? flocal.callconv : 4;
        f.cParamsOpt = flocal.cParamsOpt;
        f.oVft = flocal.oVft;
        f.explicit_oVft = (flocal.oVft != 0);
        f.flags = flocal.wFuncFlags;
        if (!CtlTypeDesc::from_td(&flocal.elemdescFunc.tdesc, f.ret_td)) { fs_u.end(); FuncStage::drop(fs); return E_POINTER; }
        if (flocal.cParams > 0) {
            if (!tt::try_vec_grow(fs->elems, (size_t)flocal.cParams)) { fs_u.end(); FuncStage::drop(fs); return E_OUTOFMEMORY; }
            fs->elems.resize((size_t)flocal.cParams);
            if (!tt_peek_copy(fs->elems.data(), flocal.lprgelemdescParam, (size_t)flocal.cParams * sizeof(ELEMDESC))) {
                fs_u.end(); FuncStage::drop(fs); return E_POINTER;
            }
        }
        if (!tt::try_vec_grow(f.params, (size_t)flocal.cParams)) { fs_u.end(); FuncStage::drop(fs); return E_OUTOFMEMORY; }
        for (int i = 0; i < flocal.cParams; i++) {
            CtlParam &p = f.params.emplace_back();
            if (!CtlTypeDesc::from_td(&fs->elems[(size_t)i].tdesc, p.td)) { fs_u.end(); FuncStage::drop(fs); return E_POINTER; }
            p.flags = fs->elems[(size_t)i].paramdesc.wParamFlags;
            if ((p.flags & 0x20 /* PARAMFLAG_FHASDEFAULT */) && fs->elems[(size_t)i].paramdesc.pparamdescex) {
                PARAMDESCEX pdex{};
                if (!tt_peek_copy(&pdex, fs->elems[(size_t)i].paramdesc.pparamdescex, sizeof(pdex))) {
                    fs_u.end(); FuncStage::drop(fs); return E_POINTER;
                }
                auto *ov_raw = new (std::nothrow) CtlOwnedVar();
                if (!ov_raw) { fs_u.end(); FuncStage::drop(fs); return E_OUTOFMEMORY; }
                tt::UnwindUndo ov_u(ov_raw, ctl_drop_var_holder<CtlOwnedVar>);
                HRESULT hr = tt_VariantCopy(&ov_raw->v, &pdex.varDefaultValue);
                ov_u.end();
                if (hr < 0) { ctl_drop_var_holder<CtlOwnedVar>(ov_raw); fs_u.end(); FuncStage::drop(fs); return hr; }
                auto ov = tt::try_wrap_shared<CtlOwnedVar>(ov_raw);
                if (!ov) { fs_u.end(); FuncStage::drop(fs); return E_OUTOFMEMORY; }
                if (p.td.vt == VT_INT && ov->v.vt == VT_INT) ov->v.vt = VT_I4;
                else if (p.td.vt == VT_UINT && ov->v.vt == VT_UINT) ov->v.vt = VT_UI4;
                p.defval = std::move(ov);
                p.has_default = true;
            }
        }
        HRESULT res = S_OK;
        {
            tt::SysvScopedLock l(lock);
            if (index > funcs.size()) res = (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
            else if (funcs.size() >= 0xFFFFu || !tt::try_vec_grow(funcs, funcs.size() + 1)) res = E_OUTOFMEMORY;
            else {
                if (index == funcs.size()) funcs.push_back(std::move(f));
                else funcs.insert(funcs.begin() + index, std::move(f));
                layout_dirty = true;
                layout_gen++;
            }
        }
        fs_u.end();
        FuncStage::drop(fs);
        return res;
    }
    HRESULT WINAPI AddImplType(UINT index, HREFTYPE href) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        bool mark_disp = false;
        int my_kind = 0;
        {
            tt::SysvScopedLock l(lock);
            my_kind = tkind;
        }
        if (my_kind != 3 /* TKIND_INTERFACE */ && my_kind != 4 /* TKIND_DISPATCH */ && my_kind != 5 /* TKIND_COCLASS */)
            return (HRESULT)0x800288BD; /* TYPE_E_BADMODULEKIND */
        {
            ITypeInfo *base_ti = nullptr;
            if (ti_view.GetRefTypeInfo(href, &base_ti) >= 0 && base_ti) {
                tt::UnwindUndo base_u(base_ti, [](void *p) { tt::com_release_safe(static_cast<ITypeInfo *>(p)); });
                if (!tt_probe_com_slots(base_ti, { 3, 19 })) {
                    base_u.end();
                    tt::com_release_safe(base_ti);
                    return E_INVALIDARG;
                }
                TYPEATTR *bta = nullptr;
                HRESULT ghr;
                { tt::AppCall app; ghr = base_ti->GetTypeAttr(&bta); }
                if (ghr >= 0 && bta) {
                    TYPEATTR bta_snap{};
                    bool ok_bta = tt_probe_peek_copy(&bta_snap, bta, sizeof(bta_snap));
                    int btk = ok_bta ? bta_snap.typekind : -1;
                    GUID bguid = ok_bta ? bta_snap.guid : GUID{};
                    WORD bwflags = ok_bta ? bta_snap.wTypeFlags : 0;
                    { tt::AppCall app; base_ti->ReleaseTypeAttr(bta); }
                    if (ok_bta) {
                        if (btk != 3 /* TKIND_INTERFACE */ && btk != 4 /* TKIND_DISPATCH */) {
                            base_u.end();
                            tt::com_release_safe(base_ti);
                            return (HRESULT)0x8002802A; /* TYPE_E_WRONGTYPEKIND */
                        }
                        static const GUID iid_disp = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
                        if (my_kind == 3 /* TKIND_INTERFACE */ &&
                            (bguid == iid_disp || btk == 4 /* TKIND_DISPATCH */ ||
                             (bwflags & 0x1000 /* TYPEFLAG_FDISPATCHABLE */)))
                            mark_disp = true;
                    }
                }
                base_u.end();
                tt::com_release_safe(base_ti);
            }
        }
        tt::SysvScopedLock l(lock);
        if (index != impls.size()) return (HRESULT)0x8002802B;
        if (impls.size() >= 0xFFFFu ||
            !tt::try_vec_grow(impls, impls.size() + 1) ||
            !tt::try_vec_grow(impl_custdata, impl_custdata.size() + 1))
            return E_OUTOFMEMORY;
        HREFTYPE stored = (tkind == 3 /* TKIND_INTERFACE */) ? (href | 2u) : href;
        impls.push_back({ stored, 0 });
        impl_custdata.emplace_back();
        if (mark_disp) flags |= 0x1000 /* TYPEFLAG_FDISPATCHABLE */;
        layout_dirty = true;
        layout_gen++;
        return S_OK;
    }
    HRESULT WINAPI SetImplTypeFlags(UINT index, INT f) override
    {
        tt::ScopedLock l(lock);
        if (tkind != 5 /* TKIND_COCLASS */) return (HRESULT)0x800288BD; /* TYPE_E_BADMODULEKIND */
        if (index >= impls.size()) return (HRESULT)0x8002802B;
        impls[index].second = f;
        return S_OK;
    }
    HRESULT WINAPI SetAlignment(WORD a) override { tt::ScopedLock l(lock); align = a; layout_dirty = true; layout_gen++; return S_OK; }
    HRESULT WINAPI SetSchema(WCHAR *) override { return S_OK; }
    HRESULT WINAPI AddVarDesc(UINT index, VARDESC *vd) override
    {
        if (!vd) return E_INVALIDARG;
        VARDESC vlocal{};
        if (!tt_probe_peek_copy(&vlocal, vd, sizeof(vlocal))) return E_POINTER;
        if (vlocal.varkind < 0 || vlocal.varkind > 3) return E_INVALIDARG;
        int vk = vlocal.varkind;
        {
            tt::SysvScopedLock l(lock);
            bool ok = false;
            if (tkind == 0 /* TKIND_ENUM */) ok = (vk == 2 /* VAR_CONST */);
            else if (tkind == 1 /* TKIND_RECORD */ || tkind == 7 /* TKIND_UNION */) ok = (vk == 0 /* VAR_PERINSTANCE */);
            else if (tkind == 2 /* TKIND_MODULE */) ok = (vk == 1 || vk == 2);
            else if (tkind == 4 /* TKIND_DISPATCH */) ok = (vk == 3 /* VAR_DISPATCH */);
            if (!ok) return (HRESULT)0x800288BD; /* TYPE_E_BADMODULEKIND */
        }
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        CtlOwnedVar *ov_raw = nullptr;
        if (vlocal.varkind == 2 /* VAR_CONST */) {
            ov_raw = new (std::nothrow) CtlOwnedVar();
            if (!ov_raw) return E_OUTOFMEMORY;
            if (vlocal.lpvarValue) {
                VARIANT vcopy{};
                if (!tt_probe_peek_copy(&vcopy, vlocal.lpvarValue, sizeof(vcopy))) { delete ov_raw; return E_POINTER; }
                tt::UnwindUndo ov_u(ov_raw, ctl_drop_var_holder<CtlOwnedVar>);
                HRESULT hr = tt_VariantCopy(&ov_raw->v, &vcopy);
                ov_u.end();
                if (hr < 0) { ctl_drop_var_holder<CtlOwnedVar>(ov_raw); return hr; }
            }
        }
        CtlVar v = {};
        v.memid = vlocal.memid;
        v.varkind = vlocal.varkind;
        if (!CtlTypeDesc::from_td(&vlocal.elemdescVar.tdesc, v.td)) { ctl_drop_var_holder<CtlOwnedVar>(ov_raw); return E_POINTER; }
        v.flags = vlocal.wVarFlags;
        if (ov_raw) {
            v.value = tt::try_wrap_shared<CtlOwnedVar>(ov_raw);
            if (!v.value) return E_OUTOFMEMORY;
        } else {
            v.oInst = vlocal.oInst;
        }
        {
            tt::SysvScopedLock l(lock);
            if (vars.size() >= 0xFFFFu || !tt::try_vec_grow(vars, vars.size() + 1)) return E_OUTOFMEMORY;
            if (v.memid == -1) v.memid = 0x40000000 + next_auto_var_memid++;
            if (index >= vars.size()) vars.push_back(std::move(v));
            else vars.insert(vars.begin() + index, std::move(v));
            layout_dirty = true;
            layout_gen++;
        }
        return S_OK;
    }
    HRESULT WINAPI SetFuncAndParamNames(UINT index, WCHAR **rgszNames, UINT cNames) override
    {
        if (!rgszNames) return E_INVALIDARG;
        if (!cNames) return (HRESULT)0x8002802B;
        {
            tt::SysvScopedLock l(lock);
            if (index >= funcs.size()) return (HRESULT)0x8002802B;
            size_t max_names = 1 + funcs[index].params.size();
            if ((funcs[index].invkind == 4 || funcs[index].invkind == 8) && max_names > 1) max_names--;
            if (cNames > max_names) return (HRESULT)0x8002802B;
        }
        if (!tt_probe_read_array(rgszNames, cNames, sizeof(WCHAR *))) return E_POINTER;
        std::vector<std::pair<bool, std::basic_string<WCHAR>>> names_in;
        if (!tt::try_vec_grow(names_in, cNames)) return E_OUTOFMEMORY;
        for (UINT i = 0; i < cNames; i++) {
            const WCHAR *nm = nullptr;
            if (!tt_probe_peek_copy(&nm, rgszNames + i, sizeof(nm))) return E_POINTER;
            if (nm) {
                std::basic_string<WCHAR> s;
                if (!ctl_read_wstr(nm, s)) return E_INVALIDARG;
                names_in.push_back({ true, std::move(s) });
            } else {
                names_in.push_back({ false, {} });
            }
        }
        tt::SysvScopedLock l(lock);
        if (index >= funcs.size()) return (HRESULT)0x8002802B;
        size_t max_names = 1 + funcs[index].params.size();
        if ((funcs[index].invkind == 4 || funcs[index].invkind == 8) && max_names > 1) max_names--;
        if (cNames > max_names) return (HRESULT)0x8002802B;
        if (names_in[0].first) {
            int my_inv = funcs[index].invkind;
            for (size_t j = 0; j < funcs.size(); ++j) {
                if (j == index || funcs[j].name.empty()) continue;
                if (ctl_ieq_wstr(funcs[j].name, names_in[0].second.c_str())) {
                    if (funcs[j].invkind == my_inv || funcs[j].invkind == 1 || my_inv == 1)
                        return (HRESULT)0x8002802C /* TYPE_E_AMBIGUOUSNAME */;
                }
            }
            funcs[index].name = std::move(names_in[0].second);
        }
        for (UINT i = 1; i < cNames && (i - 1) < funcs[index].params.size(); i++) {
            if (names_in[i].first) funcs[index].params[i - 1].name = std::move(names_in[i].second);
        }
        return S_OK;
    }
    HRESULT WINAPI SetVarName(UINT index, WCHAR *szName) override
    {
        std::basic_string<WCHAR> nm;
        if (!ctl_read_wstr(szName, nm)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        if (index >= vars.size()) return (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
        vars[index].name = std::move(nm);
        return S_OK;
    }
    HRESULT WINAPI SetTypeDescAlias(TYPEDESC *p) override
    {
        if (!p) return E_INVALIDARG;
        CtlTypeDesc td;
        if (!CtlTypeDesc::from_td(p, td)) return E_POINTER;
        tt::SysvScopedLock l(lock);
        if (tkind != 6 /* TKIND_ALIAS */) return (HRESULT)0x800288BD; /* TYPE_E_BADMODULEKIND */
        alias_td = std::move(td);
        return S_OK;
    }
    HRESULT WINAPI DefineFuncAsDllEntry(UINT index, WCHAR *, WCHAR *proc) override
    {
        std::basic_string<WCHAR> pval;
        if (proc && !ctl_read_wstr(proc, pval)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        if (index >= funcs.size()) return (HRESULT)0x8002802B;
        if (proc) funcs[index].dll_entry = std::move(pval);
        return S_OK;
    }
    HRESULT WINAPI SetFuncDocString(UINT index, WCHAR *s) override
    {
        std::basic_string<WCHAR> v;
        if (!ctl_read_wstr(s, v)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        if (index >= funcs.size()) return (HRESULT)0x8002802B;
        funcs[index].doc = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI SetVarDocString(UINT index, WCHAR *s) override
    {
        std::basic_string<WCHAR> v;
        if (!ctl_read_wstr(s, v)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        if (index >= vars.size()) return (HRESULT)0x8002802B;
        vars[index].doc = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI SetFuncHelpContext(UINT index, DWORD h) override
    {
        tt::ScopedLock l(lock);
        if (index >= funcs.size()) return (HRESULT)0x8002802B;
        funcs[index].helpctx = h;
        return S_OK;
    }
    HRESULT WINAPI SetVarHelpContext(UINT index, DWORD h) override
    {
        tt::ScopedLock l(lock);
        if (index >= vars.size()) return (HRESULT)0x8002802B;
        vars[index].helpctx = h;
        return S_OK;
    }
    HRESULT WINAPI SetMops(UINT index, BSTR bstrMops) override
    {
        std::basic_string<WCHAR> val;
        if (bstrMops) {
            std::u16string tmp;
            bool oom = false;
            if (!tt_peek_guest_wstr(bstrMops, tmp, false, &oom))
                return oom ? E_OUTOFMEMORY : E_INVALIDARG;
            if (!tmp.empty()) {
                if (!tt_probe_try_resize_str(val, tmp.size())) return E_OUTOFMEMORY;
                memcpy(&val[0], tmp.data(), tmp.size() * sizeof(WCHAR));
            }
        }
        tt::SysvScopedLock l(lock);
        if (index >= funcs.size()) return (HRESULT)0x8002802B;
        if (!val.empty()) {
            auto it = mops.find(funcs[index].memid);
            if (it != mops.end()) {
                it->second = std::move(val);
            } else {
                if (!tt::try_alloc_probe(sizeof(std::pair<const MEMBERID, std::basic_string<WCHAR>>) + 64u))
                    return E_OUTOFMEMORY;
                mops.emplace(funcs[index].memid, std::move(val));
            }
        } else {
            mops.erase(funcs[index].memid);
        }
        return S_OK;
    }
    HRESULT WINAPI SetTypeIdldesc(IDLDESC *) override { return S_OK; }
    HRESULT WINAPI LayOut() override
    {
        pin_ref_sysv();
        tt::UnwindUndo self_u(this, [](void *p) { if (!tt_unwind_ending) static_cast<CreateTypeInfo2Impl *>(p)->release_sysv(); });
        ensure_layout();
        self_u.back();
        self_u.end();
        release_sysv();
        return S_OK;
    }
    HRESULT WINAPI DeleteFuncDesc(UINT index) override
    {
        CtlFunc dead;
        {
            tt::SysvScopedLock l(lock);
            if (index >= funcs.size()) return (HRESULT)0x8002802B;
            dead = std::move(funcs[index]);
            funcs.erase(funcs.begin() + index);
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteFuncDescByMemId(MEMBERID memid, int invKind) override
    {
        CtlFunc dead;
        bool found = false;
        {
            tt::SysvScopedLock l(lock);
            for (auto it = funcs.begin(); it != funcs.end(); ++it) {
                if (it->memid == memid && it->invkind == invKind) {
                    dead = std::move(*it);
                    funcs.erase(it);
                    found = true;
                    break;
                }
            }
        }
        return found ? S_OK : (HRESULT)0x8002802B;
    }
    HRESULT WINAPI DeleteVarDesc(UINT index) override
    {
        CtlVar dead;
        {
            tt::SysvScopedLock l(lock);
            if (index >= vars.size()) return (HRESULT)0x8002802B;
            dead = std::move(vars[index]);
            vars.erase(vars.begin() + index);
            layout_dirty = true;
            layout_gen++;
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteVarDescByMemId(MEMBERID memid) override
    {
        CtlVar dead;
        bool found = false;
        {
            tt::SysvScopedLock l(lock);
            for (auto it = vars.begin(); it != vars.end(); ++it) {
                if (it->memid == memid) {
                    dead = std::move(*it);
                    vars.erase(it);
                    layout_dirty = true;
                    layout_gen++;
                    found = true;
                    break;
                }
            }
        }
        return found ? S_OK : (HRESULT)0x8002802B;
    }
    HRESULT WINAPI DeleteImplType(UINT index) override
    {
        CtlCustVec dead_cust;
        {
            tt::SysvScopedLock l(lock);
            if (index >= impls.size()) return (HRESULT)0x8002802B;
            impls.erase(impls.begin() + index);
            if (index < impl_custdata.size()) {
                dead_cust = std::move(impl_custdata[index]);
                impl_custdata.erase(impl_custdata.begin() + index);
            }
        }
        return S_OK;
    }
    HRESULT WINAPI SetCustData(const GUID &g, VARIANT *v) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        GUID key{}; std::shared_ptr<CtlCustVar> entry, old;
        HRESULT hr = ctl_stage_cust(g, v, key, entry);
        if (hr < 0) return hr;
        bool ok = false;
        { tt::SysvScopedLock l(lock); ok = ctl_put_cust_locked(custdata, key, std::move(entry), old); }
        return ok ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI SetFuncCustData(UINT index, const GUID &g, VARIANT *v) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        GUID key{}; std::shared_ptr<CtlCustVar> entry, old;
        HRESULT hr = ctl_stage_cust(g, v, key, entry);
        if (hr < 0) return hr;
        HRESULT res = S_OK;
        {
            tt::SysvScopedLock l(lock);
            if (index >= funcs.size()) res = (HRESULT)0x8002802B;
            else if (!ctl_put_cust_locked(funcs[index].custdata, key, std::move(entry), old)) res = E_OUTOFMEMORY;
        }
        return res;
    }
    HRESULT WINAPI SetParamCustData(UINT indexFunc, UINT indexParam, const GUID &g, VARIANT *v) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        GUID key{}; std::shared_ptr<CtlCustVar> entry, old;
        HRESULT hr = ctl_stage_cust(g, v, key, entry);
        if (hr < 0) return hr;
        HRESULT res = S_OK;
        {
            tt::SysvScopedLock l(lock);
            if (indexFunc >= funcs.size() || indexParam >= funcs[indexFunc].params.size()) res = (HRESULT)0x8002802B;
            else if (!ctl_put_cust_locked(funcs[indexFunc].params[indexParam].custdata, key, std::move(entry), old)) res = E_OUTOFMEMORY;
        }
        return res;
    }
    HRESULT WINAPI SetVarCustData(UINT index, const GUID &g, VARIANT *v) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        GUID key{}; std::shared_ptr<CtlCustVar> entry, old;
        HRESULT hr = ctl_stage_cust(g, v, key, entry);
        if (hr < 0) return hr;
        HRESULT res = S_OK;
        {
            tt::SysvScopedLock l(lock);
            if (index >= vars.size()) res = (HRESULT)0x8002802B;
            else if (!ctl_put_cust_locked(vars[index].custdata, key, std::move(entry), old)) res = E_OUTOFMEMORY;
        }
        return res;
    }
    HRESULT WINAPI SetImplTypeCustData(UINT index, const GUID &g, VARIANT *v) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeInfo2_ *>(this));
        GUID key{}; std::shared_ptr<CtlCustVar> entry, old;
        HRESULT hr = ctl_stage_cust(g, v, key, entry);
        if (hr < 0) return hr;
        HRESULT res = S_OK;
        {
            tt::SysvScopedLock l(lock);
            if (index >= impls.size()) res = (HRESULT)0x8002802B;
            else if (impl_custdata.size() < impls.size() && !tt::try_vec_grow(impl_custdata, impls.size())) res = E_OUTOFMEMORY;
            else {
                if (impl_custdata.size() < impls.size()) impl_custdata.resize(impls.size());
                if (!ctl_put_cust_locked(impl_custdata[index], key, std::move(entry), old)) res = E_OUTOFMEMORY;
            }
        }
        return res;
    }
    HRESULT WINAPI SetHelpStringContext(ULONG h) override { tt::ScopedLock l(lock); helpstrctx = h; return S_OK; }
    HRESULT WINAPI SetFuncHelpStringContext(UINT i, ULONG h) override
    {
        tt::ScopedLock l(lock);
        if (i >= funcs.size()) return (HRESULT)0x8002802B;
        funcs[i].helpstrctx = h;
        return S_OK;
    }
    HRESULT WINAPI SetVarHelpStringContext(UINT i, ULONG h) override
    {
        tt::ScopedLock l(lock);
        if (i >= vars.size()) return (HRESULT)0x8002802B;
        vars[i].helpstrctx = h;
        return S_OK;
    }
    HRESULT WINAPI Invalidate() override { return S_OK; }
    HRESULT WINAPI SetName(WCHAR *szName) override
    {
        std::basic_string<WCHAR> nm;
        if (!ctl_read_wstr(szName, nm)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        name = std::move(nm);
        return S_OK;
    }
};

HRESULT WINAPI TT_NOSP CreateTypeInfoView::QueryInterface(const GUID &iid, void **out) { return parent->QueryInterface(iid, out); }
ULONG WINAPI CreateTypeInfoView::AddRef() { return parent->AddRef(); }
ULONG WINAPI CreateTypeInfoView::Release() { return parent->Release(); }
[[gnu::noinline]] static void ctl_td_layout(CreateTypeInfoView *view, int syskind, const CtlTypeDesc &td, ULONG *out_size, WORD *out_align)
{
    ULONG ptr_sz = (syskind == 3 /* SYS_WIN64 */) ? 8u : 4u;
    *out_size = 0; *out_align = 0;
    const CtlTypeDesc *cur = &td;
    uint64_t array_mult = 1;
    bool array_overflow = false;
    while ((cur->vt & VT_TYPEMASK) == VT_CARRAY) {
        for (const SAFEARRAYBOUND &b : cur->bounds) {
            if (b.cElements == 0) { array_mult = 0; break; }
            if (array_mult > 0xFFFFFFFFull / b.cElements) { array_overflow = true; array_mult = 0; break; }
            array_mult *= b.cElements;
        }
        if (cur->inner.empty()) { *out_size = 0; *out_align = 0; return; }
        cur = &cur->inner[0];
    }
    ULONG base_size = 0;
    WORD base_align = 0;
    switch (cur->vt & VT_TYPEMASK) {
    case VT_I1: case VT_UI1: base_size = 1; base_align = 1; break;
    case VT_I2: case VT_UI2: case VT_BOOL: base_size = 2; base_align = 2; break;
    case VT_I4: case VT_UI4: case VT_R4: case VT_ERROR: case VT_INT: case VT_UINT: case VT_HRESULT:
        base_size = 4; base_align = 4; break;
    case VT_R8: case VT_CY: case VT_DATE: case VT_I8: case VT_UI8:
        base_size = 8; base_align = 4; break;
    case VT_DECIMAL: base_size = 16; base_align = 4; break;
    case VT_VARIANT: base_size = (ptr_sz == 8u) ? 24u : 16u; base_align = 4; break;
    case VT_BSTR: case VT_DISPATCH: case VT_UNKNOWN: case VT_PTR: case VT_SAFEARRAY: case VT_LPSTR: case VT_LPWSTR:
        base_size = ptr_sz; base_align = 4; break;
    case VT_VOID: base_size = 0; base_align = 0; break;
    case VT_USERDEFINED: {
        struct LayoutFrame { const void *view; HREFTYPE href; LayoutFrame *prev; };
        static tt::FiberVal<LayoutFrame *> g_layout_top;
        if (view && !tt_stack_ends(65536)) {
            tt_undo_left();
            bool cyclic = false;
            for (LayoutFrame *f = g_layout_top.get(); f; f = f->prev) {
                if (f->view == view && f->href == cur->hreftype) { cyclic = true; break; }
            }
            if (!cyclic) {
                LayoutFrame frame{ view, cur->hreftype, nullptr };
                tt::UnwindUndo frame_undo(
                    [&] { return (void *)(frame.prev = g_layout_top.get()); },
                    [](void *p) { g_layout_top.set(static_cast<LayoutFrame *>(p)); });
                if (g_layout_top.set(&frame)) {
                    ITypeInfo *ref = nullptr;
                    if (view->GetRefTypeInfo(cur->hreftype, &ref) >= 0 && ref) {
                        tt::UnwindUndo ref_undo(static_cast<void *>(ref), [](void *p) { tt::com_release_safe(static_cast<ITypeInfo *>(p)); });
                        if (tt_probe_com_slots(ref, { 3, 19 })) {
                            TYPEATTR *ra = nullptr;
                            HRESULT ghr;
                            { tt::AppCall app; ghr = ref->GetTypeAttr(&ra); }
                            if (ghr >= 0 && ra) {
                                TYPEATTR ra_copy{};
                                if (tt_probe_peek_copy(&ra_copy, ra, sizeof(ra_copy))) {
                                    base_size = ra_copy.cbSizeInstance;
                                    base_align = ra_copy.cbAlignment;
                                }
                                { tt::AppCall app; ref->ReleaseTypeAttr(ra); }
                            }
                        }
                        ref_undo.end();
                        tt::com_release_safe(ref);
                    }
                    frame_undo.back();
                    frame_undo.end();
                    g_layout_top.set(frame.prev);
                } else {
                    frame_undo.end();
                }
            }
        }
        break;
    }
    default: break;
    }
    if (array_overflow || (array_mult > 0 && base_size > 0 && array_mult > 0xFFFFFFFFull / base_size))
        *out_size = 0;
    else
        *out_size = (ULONG)(array_mult * base_size);
    *out_align = base_align;
}
static bool ctl_try_set_insert(std::unordered_set<void *> &s, void *p)
{
    if (!tt::try_hash_insert_probe(s)) return false;
    s.insert(p);
    return true;
}

HRESULT WINAPI CreateTypeInfoView::GetTypeAttr(TYPEATTR **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    tt::SelfPin<CreateTypeInfo2Impl> self_pin(parent);
    parent->ensure_layout();
    TYPEATTR *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
    if (!ta) return E_OUTOFMEMORY;
    tt::UnwindUndo ta_undo(ta, tt_heap_free);
    tt::Box<CtlTypeDesc> alias_b;
    if (!alias_b) { ta_undo.end(); tt_heap_free(ta); return E_OUTOFMEMORY; }
    int tkind = 0;
    uint32_t bslots = 0;
    {
        tt::SysvScopedLock l(parent->lock);
        ta->guid = parent->guid;
        tkind = parent->tkind;
        ta->typekind = disp_view ? 4 /* TKIND_DISPATCH */ : tkind;
        bslots = parent->base_vft_slots;
        ta->cFuncs = (WORD)(disp_view ? (bslots + parent->funcs.size()) : parent->funcs.size());
        ta->cVars = (WORD)parent->vars.size();
        ta->cImplTypes = disp_view ? 1 : (WORD)parent->impls.size();
        ta->wMajorVerNum = parent->major;
        ta->wMinorVerNum = parent->minor;
        ta->wTypeFlags = parent->flags;
        ta->cbAlignment = parent->align;
        ta->cbSizeVft = disp_view ? (WORD)(7 * sizeof(void *)) : parent->cb_size_vft;
        *alias_b = parent->alias_td;
        ta->memidConstructor = -1;
        ta->memidDestructor = -1;
    }
    int sk = ctl_lib_syskind(parent);
    if (tkind == 3 /* TKIND_INTERFACE */ || tkind == 4 /* TKIND_DISPATCH */ || tkind == 5 /* TKIND_COCLASS */) {
        ta->cbSizeInstance = (sk == 3 /* SYS_WIN64 */) ? 8u : 4u;
    } else if (tkind == 1 /* TKIND_RECORD */ || tkind == 7 /* TKIND_UNION */) {
        tt::BoxVec<CtlTypeDesc> var_tds_b;
        if (!var_tds_b.v) { ta_undo.end(); tt_heap_free(ta); return E_OUTOFMEMORY; }
        bool oom = false;
        {
            tt::SysvScopedLock l(parent->lock);
            if (!tt::try_vec_grow(*var_tds_b.v, parent->vars.size())) {
                oom = true;
            } else {
                for (const auto &v : parent->vars) var_tds_b.v->push_back(v.td);
            }
        }
        if (oom) { ta_undo.end(); tt_heap_free(ta); return E_OUTOFMEMORY; }
        ULONG off = 0;
        WORD max_al = 1;
        for (const auto &td : *var_tds_b.v) {
            ULONG fsz = 0; WORD fal = 1;
            ctl_td_layout(this, sk, td, &fsz, &fal);
            if (fal < 1) fal = 1;
            if (ta->cbAlignment > 0 && fal > ta->cbAlignment) fal = ta->cbAlignment;
            if (tkind == 7 /* TKIND_UNION */) {
                if (fsz > off) off = fsz;
            } else {
                off = (off + fal - 1u) & ~(ULONG)(fal - 1u);
                off += fsz;
            }
            if (fal > max_al) max_al = fal;
        }
        if (off > 0) off = (off + max_al - 1u) & ~(ULONG)(max_al - 1u);
        ta->cbSizeInstance = off;
        ta->tdescAlias.vt = alias_b->vt;
    } else if (tkind == 6 /* TKIND_ALIAS */) {
        ctl_td_layout(this, sk, *alias_b, &ta->cbSizeInstance, &ta->cbAlignment);
        if (!ctl_build_td(*alias_b, &ta->tdescAlias)) { ta_undo.end(); ctl_free_td(&ta->tdescAlias); tt_heap_free(ta); return E_OUTOFMEMORY; }
    } else {
        ta->tdescAlias.vt = alias_b->vt;
    }
    ta_undo.end();
    bool tracked = false;
    {
        tt::SysvScopedLock l(parent->lock);
        tracked = ctl_try_set_insert(parent->live_typeattrs, ta);
    }
    if (!tracked) { ctl_free_td(&ta->tdescAlias); tt_heap_free(ta); return E_OUTOFMEMORY; }
    if (!tt_probe_poke_copy(out, &ta, sizeof(ta))) { ReleaseTypeAttr(ta); return E_POINTER; }
    return S_OK;
}
void WINAPI CreateTypeInfoView::ReleaseTypeAttr(TYPEATTR *p)
{
    if (!p) return;
    {
        tt::SysvScopedLock l(parent->lock);
        if (!parent->live_typeattrs.erase(p)) return;
    }
    ctl_free_td(&p->tdescAlias);
    tt_heap_free(p);
}
static void ctl_free_funcdesc(FUNCDESC *p)
{
    if (!p) return;
    ctl_free_td(&p->elemdescFunc.tdesc);
    if (p->lprgelemdescParam) {
        for (int i = 0; i < p->cParams; i++) {
            ctl_free_td(&p->lprgelemdescParam[i].tdesc);
            if (p->lprgelemdescParam[i].paramdesc.pparamdescex) {
                tt_VariantClear(&p->lprgelemdescParam[i].paramdesc.pparamdescex->varDefaultValue);
                tt_heap_free(p->lprgelemdescParam[i].paramdesc.pparamdescex);
            }
        }
        tt_heap_free(p->lprgelemdescParam);
    }
    tt_heap_free(p);
}
HRESULT WINAPI CreateTypeInfoView::GetFuncDesc(UINT index, FUNCDESC **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    tt::SelfPin<CreateTypeInfo2Impl> self_pin(parent);
    parent->ensure_layout();
    struct SnapParam { CtlTypeDesc td; USHORT flags; bool has_default; std::shared_ptr<CtlOwnedVar> defval; };
    tt::Box<CtlTypeDesc> ret_td_b;
    tt::BoxVec<SnapParam> params_b;
    if (!ret_td_b || !params_b.v) return E_OUTOFMEMORY;
    MEMBERID memid = 0;
    int funckind = 0, invkind = 0, callconv = 0;
    SHORT cParamsOpt = 0, oVft = 0;
    WORD flags = 0;
    bool oom = false;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->funcs.size()) return (HRESULT)0x8002802B;
        const CtlFunc &f = parent->funcs[index];
        memid = f.memid;
        funckind = f.funckind;
        invkind = f.invkind;
        callconv = f.callconv;
        cParamsOpt = f.cParamsOpt;
        oVft = f.oVft;
        flags = f.flags;
        *ret_td_b = f.ret_td;
        if (!tt::try_vec_grow(*params_b.v, f.params.size())) {
            oom = true;
        } else {
            for (const CtlParam &p : f.params) {
                params_b.v->push_back(SnapParam{ p.td, p.flags, p.has_default, p.defval });
            }
        }
    }
    if (oom) return E_OUTOFMEMORY;
    FUNCDESC *fd = (FUNCDESC *)tt_heap_alloc(sizeof(FUNCDESC), true);
    if (!fd) return E_OUTOFMEMORY;
    tt::UnwindUndo fd_undo(fd, [](void *p) { ctl_free_funcdesc(static_cast<FUNCDESC *>(p)); });
    fd->memid = memid;
    fd->funckind = funckind;
    fd->invkind = invkind;
    fd->callconv = callconv;
    fd->cParams = (SHORT)params_b.v->size();
    fd->cParamsOpt = cParamsOpt;
    fd->oVft = oVft;
    fd->wFuncFlags = flags;
    if (!ctl_build_td(*ret_td_b, &fd->elemdescFunc.tdesc)) { fd_undo.end(); ctl_free_funcdesc(fd); return E_OUTOFMEMORY; }
    if (!params_b.v->empty()) {
        fd->lprgelemdescParam = (ELEMDESC *)tt_heap_alloc(params_b.v->size() * sizeof(ELEMDESC), true);
        if (!fd->lprgelemdescParam) { fd_undo.end(); ctl_free_funcdesc(fd); return E_OUTOFMEMORY; }
        for (size_t i = 0; i < params_b.v->size(); i++) {
            const auto &p = (*params_b.v)[i];
            if (!ctl_build_td(p.td, &fd->lprgelemdescParam[i].tdesc)) { fd_undo.end(); ctl_free_funcdesc(fd); return E_OUTOFMEMORY; }
            fd->lprgelemdescParam[i].paramdesc.wParamFlags = p.flags;
            if (p.has_default) {
                PARAMDESCEX *pex = (PARAMDESCEX *)tt_heap_alloc(sizeof(PARAMDESCEX), true);
                if (!pex) { fd_undo.end(); ctl_free_funcdesc(fd); return E_OUTOFMEMORY; }
                pex->cBytes = sizeof(PARAMDESCEX);
                tt_VariantInit(&pex->varDefaultValue);
                fd->lprgelemdescParam[i].paramdesc.pparamdescex = pex;
                if (p.defval) {
                    HRESULT hr = tt_VariantCopy(&pex->varDefaultValue, &p.defval->v);
                    if (hr < 0) { fd_undo.end(); ctl_free_funcdesc(fd); return hr; }
                }
            }
        }
    }
    fd_undo.end();
    bool tracked = false;
    {
        tt::SysvScopedLock l(parent->lock);
        tracked = ctl_try_set_insert(parent->live_funcdescs, fd);
    }
    if (!tracked) { ctl_free_funcdesc(fd); return E_OUTOFMEMORY; }
    if (!tt_probe_poke_copy(out, &fd, sizeof(fd))) { ReleaseFuncDesc(fd); return E_POINTER; }
    return S_OK;
}
void WINAPI CreateTypeInfoView::ReleaseFuncDesc(FUNCDESC *p)
{
    if (!p) return;
    {
        tt::SysvScopedLock l(parent->lock);
        if (!parent->live_funcdescs.erase(p)) return;
    }
    ctl_free_funcdesc(p);
}
HRESULT WINAPI TT_NOSP CreateTypeInfoView::GetRefTypeOfImplType(UINT index, HREFTYPE *out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    HREFTYPE res = 0;
    {
        tt::ScopedLock l(parent->lock);
        if (index == (UINT)-1) {
            if (parent->flags & 0x40 /* TYPEFLAG_FDUAL */) res = (HREFTYPE)-2;
            else return (HRESULT)0x8002802B;
        } else if (index >= parent->impls.size()) {
            return (HRESULT)0x8002802B;
        } else {
            res = parent->impls[index].first;
        }
    }
    return tt_probe_poke_copy(out, &res, sizeof(res)) ? S_OK : E_POINTER;
}
static void ctl_free_vardesc(VARDESC *p)
{
    if (!p) return;
    ctl_free_td(&p->elemdescVar.tdesc);
    if (p->varkind == 2 /* VAR_CONST */ && p->lpvarValue) {
        tt_VariantClear(p->lpvarValue);
        tt_heap_free(p->lpvarValue);
    }
    tt_heap_free(p);
}
static void ctl_drop_owned_var_box(std::shared_ptr<CtlOwnedVar> *sp)
{
    if (!sp || !*sp) return;
    std::shared_ptr<CtlOwnedVar> local(std::move(*sp));
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    local.reset();
}
HRESULT WINAPI CreateTypeInfoView::GetVarDesc(UINT index, VARDESC **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    tt::SelfPin<CreateTypeInfo2Impl> self_pin(parent);
    parent->ensure_layout();
    tt::Box<CtlTypeDesc> td_b;
    tt::Box<std::shared_ptr<CtlOwnedVar>, ctl_drop_owned_var_box> val_b;
    if (!td_b || !val_b) return E_OUTOFMEMORY;
    MEMBERID memid = 0;
    int varkind = 0;
    WORD flags = 0;
    ULONG oInst = 0;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->vars.size()) return (HRESULT)0x8002802B;
        const CtlVar &v = parent->vars[index];
        memid = v.memid;
        varkind = v.varkind;
        flags = v.flags;
        oInst = v.oInst;
        *td_b = v.td;
        if (v.varkind == 2 /* VAR_CONST */) *val_b = v.value;
    }
    VARDESC *vd = (VARDESC *)tt_heap_alloc(sizeof(VARDESC), true);
    if (!vd) return E_OUTOFMEMORY;
    tt::UnwindUndo vd_undo(vd, [](void *p) { ctl_free_vardesc(static_cast<VARDESC *>(p)); });
    vd->memid = memid;
    vd->varkind = varkind;
    vd->wVarFlags = flags;
    if (!ctl_build_td(*td_b, &vd->elemdescVar.tdesc)) { vd_undo.end(); ctl_free_vardesc(vd); return E_OUTOFMEMORY; }
    if (varkind == 2 /* VAR_CONST */) {
        VARIANT *pv = (VARIANT *)tt_heap_alloc(sizeof(VARIANT), true);
        if (!pv) { vd_undo.end(); ctl_free_vardesc(vd); return E_OUTOFMEMORY; }
        tt_VariantInit(pv);
        vd->lpvarValue = pv;
        if (*val_b) {
            HRESULT hr = tt_VariantCopy(pv, &(*val_b)->v);
            if (hr < 0) { vd_undo.end(); ctl_free_vardesc(vd); return hr; }
        }
    } else {
        vd->oInst = oInst;
    }
    vd_undo.end();
    bool tracked = false;
    {
        tt::SysvScopedLock l(parent->lock);
        tracked = ctl_try_set_insert(parent->live_vardescs, vd);
    }
    if (!tracked) { ctl_free_vardesc(vd); return E_OUTOFMEMORY; }
    if (!tt_probe_poke_copy(out, &vd, sizeof(vd))) { ReleaseVarDesc(vd); return E_POINTER; }
    return S_OK;
}
void WINAPI CreateTypeInfoView::ReleaseVarDesc(VARDESC *p)
{
    if (!p) return;
    {
        tt::SysvScopedLock l(parent->lock);
        if (!parent->live_vardescs.erase(p)) return;
    }
    ctl_free_vardesc(p);
}
HRESULT WINAPI CreateTypeInfoView::GetIDsOfNames(WCHAR **rgszNames, UINT cNames, MEMBERID *pMemId)
{
    if (!rgszNames || !pMemId || !cNames) return E_INVALIDARG;
    if (!tt_probe_write_array(pMemId, cNames, sizeof(MEMBERID)) ||
        !tt_probe_read_array(rgszNames, cNames, sizeof(WCHAR *)))
        return E_POINTER;
    for (UINT i = 0; i < cNames; i++) {
        if (!tt_poke(&pMemId[i], (MEMBERID)-1)) return E_POINTER;
    }
    WCHAR *name0 = nullptr;
    if (!tt_peek_copy(&name0, &rgszNames[0], sizeof(name0))) return E_POINTER;
    if (!name0) return E_INVALIDARG;

    size_t ids_bytes = 0, offs_bytes = 0;
    if (!tt::checked_mul((size_t)cNames, sizeof(MEMBERID), &ids_bytes) ||
        !tt::checked_mul((size_t)cNames, sizeof(size_t), &offs_bytes))
        return E_OUTOFMEMORY;
    std::unique_ptr<MEMBERID, decltype(&free)> ids((MEMBERID *)malloc(ids_bytes), free);
    std::unique_ptr<size_t, decltype(&free)> offs((size_t *)malloc(offs_bytes), free);
    if (!ids || !offs) return E_OUTOFMEMORY;

    tt::TryBuf pool;
    for (UINT i = 0; i < cNames; i++) {
        ids.get()[i] = -1;
        WCHAR *sp = name0;
        if (i > 0 && !tt_peek_copy(&sp, &rgszNames[i], sizeof(sp))) return E_POINTER;
        if (!sp) { offs.get()[i] = SIZE_MAX; continue; }
        size_t slen = 0, sbytes = 0;
        if (!tt_peek_len(sp, &slen)) return E_POINTER;
        if (!tt::checked_mul(slen + 1, sizeof(WCHAR), &sbytes)) return E_OUTOFMEMORY;
        size_t off = pool.size();
        /* Stage string bytes fallibly in chunks so no throwing STL container runs on guest sizes */
        WCHAR ch_buf[256];
        size_t pos = 0;
        while (pos < slen) {
            size_t chunk = (slen - pos) < 256 ? (slen - pos) : 256;
            if (!tt_peek_copy(ch_buf, sp + pos, chunk * sizeof(WCHAR))) return E_POINTER;
            if (!pool.append(ch_buf, chunk * sizeof(WCHAR))) return E_OUTOFMEMORY;
            pos += chunk;
        }
        WCHAR nul = 0;
        if (!pool.append(&nul, sizeof(nul))) return E_OUTOFMEMORY;
        offs.get()[i] = off;
    }

    auto name_at = [&](UINT i) -> const WCHAR * {
        return offs.get()[i] == SIZE_MAX ? nullptr : reinterpret_cast<const WCHAR *>(pool.data() + offs.get()[i]);
    };
    const WCHAR *n0 = name_at(0);
    HRESULT hr = DISP_E_UNKNOWNNAME;
    {
        tt::SysvScopedLock l(parent->lock);
        for (const auto &f : parent->funcs) {
            if (!f.name.empty() && ctl_ieq_wstr(f.name, n0)) {
                ids.get()[0] = f.memid;
                hr = S_OK;
                for (UINT i = 1; i < cNames; i++) {
                    const WCHAR *ni = name_at(i);
                    if (ni) {
                        for (size_t k = 0; k < f.params.size(); k++) {
                            if (!f.params[k].name.empty() && ctl_ieq_wstr(f.params[k].name, ni)) {
                                ids.get()[i] = (MEMBERID)k;
                                break;
                            }
                        }
                    }
                    if (ids.get()[i] == -1) hr = DISP_E_UNKNOWNNAME;
                }
                goto copy_ids;
            }
        }
        for (const auto &v : parent->vars) {
            if (!v.name.empty() && ctl_ieq_wstr(v.name, n0)) {
                ids.get()[0] = v.memid;
                hr = S_OK;
                goto copy_ids;
            }
        }
    }
copy_ids:
    if (!tt_poke_copy(pMemId, ids.get(), ids_bytes)) return E_POINTER;
    return hr;
}
HRESULT WINAPI TT_NOSP CreateTypeInfoView::GetImplTypeFlags(UINT index, INT *out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    INT fl = 0;
    {
        tt::ScopedLock l(parent->lock);
        if (index >= parent->impls.size()) return (HRESULT)0x8002802B;
        fl = parent->impls[index].second;
    }
    return tt_probe_poke_copy(out, &fl, sizeof(fl)) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP CreateTypeInfoView::GetTypeKind(int *out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    int k;
    { tt::ScopedLock l(parent->lock); k = parent->tkind; }
    return tt_probe_poke_copy(out, &k, sizeof(k)) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP CreateTypeInfoView::GetTypeFlags(ULONG *out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    ULONG fl;
    { tt::ScopedLock l(parent->lock); fl = parent->flags; }
    return tt_probe_poke_copy(out, &fl, sizeof(fl)) ? S_OK : E_POINTER;
}
static HRESULT ctl_begin_cust_get(const GUID &g, VARIANT *v, GUID *key)
{
    const GUID *pg = tt_refiid_ptr(g);
    if (!pg || !v) return E_INVALIDARG;
    if (!tt_probe_peek_copy(key, pg, sizeof(*key))) return E_POINTER;
    VARIANT empty{};
    tt_VariantInit(&empty);
    if (!tt_probe_poke_copy(v, &empty, sizeof(empty))) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI CreateTypeInfoView::GetCustData(const GUID &g, VARIANT *v)
{
    GUID key{};
    HRESULT bhr = ctl_begin_cust_get(g, v, &key);
    if (bhr < 0) return bhr;
    std::shared_ptr<CtlCustVar> snap;
    { tt::SysvScopedLock l(parent->lock); snap = ctl_find_cust_locked(parent->custdata, key); }
    return ctl_deliver_cust(std::move(snap), v);
}
HRESULT WINAPI CreateTypeInfoView::GetFuncCustData(UINT index, const GUID &g, VARIANT *v)
{
    GUID key{};
    HRESULT bhr = ctl_begin_cust_get(g, v, &key);
    if (bhr < 0) return bhr;
    std::shared_ptr<CtlCustVar> snap;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->funcs.size()) return (HRESULT)0x8002802B;
        snap = ctl_find_cust_locked(parent->funcs[index].custdata, key);
    }
    return ctl_deliver_cust(std::move(snap), v);
}
HRESULT WINAPI CreateTypeInfoView::GetParamCustData(UINT indexFunc, UINT indexParam, const GUID &g, VARIANT *v)
{
    GUID key{};
    HRESULT bhr = ctl_begin_cust_get(g, v, &key);
    if (bhr < 0) return bhr;
    std::shared_ptr<CtlCustVar> snap;
    {
        tt::SysvScopedLock l(parent->lock);
        if (indexFunc >= parent->funcs.size() || indexParam >= parent->funcs[indexFunc].params.size())
            return (HRESULT)0x8002802B;
        snap = ctl_find_cust_locked(parent->funcs[indexFunc].params[indexParam].custdata, key);
    }
    return ctl_deliver_cust(std::move(snap), v);
}
HRESULT WINAPI CreateTypeInfoView::GetVarCustData(UINT index, const GUID &g, VARIANT *v)
{
    GUID key{};
    HRESULT bhr = ctl_begin_cust_get(g, v, &key);
    if (bhr < 0) return bhr;
    std::shared_ptr<CtlCustVar> snap;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->vars.size()) return (HRESULT)0x8002802B;
        snap = ctl_find_cust_locked(parent->vars[index].custdata, key);
    }
    return ctl_deliver_cust(std::move(snap), v);
}
HRESULT WINAPI CreateTypeInfoView::GetImplTypeCustData(UINT index, const GUID &g, VARIANT *v)
{
    GUID key{};
    HRESULT bhr = ctl_begin_cust_get(g, v, &key);
    if (bhr < 0) return bhr;
    std::shared_ptr<CtlCustVar> snap;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->impls.size()) return (HRESULT)0x8002802B;
        if (index < parent->impl_custdata.size()) snap = ctl_find_cust_locked(parent->impl_custdata[index], key);
    }
    return ctl_deliver_cust(std::move(snap), v);
}
HRESULT WINAPI CreateTypeInfoView::GetAllCustData(CUSTDATA *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    CustSnapGuard snap;
    if (!snap.v) return E_OUTOFMEMORY;
    bool ok = false;
    { tt::SysvScopedLock l(parent->lock); ok = ctl_copy_cust_locked(*snap.v, parent->custdata); }
    if (!ok) return E_OUTOFMEMORY;
    return ctl_deliver_all_cust(*snap.v, p);
}
HRESULT WINAPI CreateTypeInfoView::GetAllFuncCustData(UINT index, CUSTDATA *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    CustSnapGuard snap;
    if (!snap.v) return E_OUTOFMEMORY;
    HRESULT err = S_OK;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->funcs.size()) err = (HRESULT)0x8002802B;
        else if (!ctl_copy_cust_locked(*snap.v, parent->funcs[index].custdata)) err = E_OUTOFMEMORY;
    }
    if (err < 0) return err;
    return ctl_deliver_all_cust(*snap.v, p);
}
HRESULT WINAPI CreateTypeInfoView::GetAllParamCustData(UINT indexFunc, UINT indexParam, CUSTDATA *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    CustSnapGuard snap;
    if (!snap.v) return E_OUTOFMEMORY;
    HRESULT err = S_OK;
    {
        tt::SysvScopedLock l(parent->lock);
        if (indexFunc >= parent->funcs.size() || indexParam >= parent->funcs[indexFunc].params.size())
            err = (HRESULT)0x8002802B;
        else if (!ctl_copy_cust_locked(*snap.v, parent->funcs[indexFunc].params[indexParam].custdata))
            err = E_OUTOFMEMORY;
    }
    if (err < 0) return err;
    return ctl_deliver_all_cust(*snap.v, p);
}
HRESULT WINAPI CreateTypeInfoView::GetAllVarCustData(UINT index, CUSTDATA *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    CustSnapGuard snap;
    if (!snap.v) return E_OUTOFMEMORY;
    HRESULT err = S_OK;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->vars.size()) err = (HRESULT)0x8002802B;
        else if (!ctl_copy_cust_locked(*snap.v, parent->vars[index].custdata)) err = E_OUTOFMEMORY;
    }
    if (err < 0) return err;
    return ctl_deliver_all_cust(*snap.v, p);
}
HRESULT WINAPI CreateTypeInfoView::GetAllImplTypeCustData(UINT index, CUSTDATA *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    CustSnapGuard snap;
    if (!snap.v) return E_OUTOFMEMORY;
    HRESULT err = S_OK;
    {
        tt::SysvScopedLock l(parent->lock);
        if (index >= parent->impls.size()) err = (HRESULT)0x8002802B;
        else if (index < parent->impl_custdata.size() && !ctl_copy_cust_locked(*snap.v, parent->impl_custdata[index]))
            err = E_OUTOFMEMORY;
    }
    if (err < 0) return err;
    return ctl_deliver_all_cust(*snap.v, p);
}
HRESULT WINAPI CreateTypeInfoView::GetNames(MEMBERID memid, BSTR *rgBstrNames, UINT cMaxNames, UINT *pcNames)
{
    if (!rgBstrNames || !pcNames) return E_INVALIDARG;
    UINT zero = 0;
    if (!tt_probe_poke_copy(pcNames, &zero, sizeof(zero))) return E_POINTER;
    if (cMaxNames && !tt_probe_write_array(rgBstrNames, cMaxNames, sizeof(BSTR))) return E_POINTER;
    tt::SelfPin<CreateTypeInfo2Impl> self_pin(parent);
    parent->ensure_layout();
    std::vector<std::basic_string<WCHAR>> names;
    bool found = false;
    bool oom = false;
    {
        tt::SysvScopedLock l(parent->lock);
        auto push_name = [&](const std::basic_string<WCHAR> &s) -> bool {
            std::basic_string<WCHAR> cp;
            if (!tt::try_str_reserve(cp, s.size()) || !tt::try_vec_grow(names, names.size() + 1u)) {
                oom = true;
                return false;
            }
            cp.assign(s);
            names.push_back(std::move(cp));
            return true;
        };
        for (const auto &f : parent->funcs) {
            if (f.memid != memid) continue;
            found = true;
            if (!push_name(f.name)) break;
            size_t nparams = f.params.size();
            if ((f.invkind == 4 || f.invkind == 8) && nparams > 0 && f.params.back().name.empty()) nparams--;
            for (size_t k = 0; k < nparams && names.size() < cMaxNames; k++)
                if (!push_name(f.params[k].name)) break;
            break;
        }
        if (!found) {
            for (const auto &v : parent->vars) {
                if (v.memid != memid) continue;
                found = true;
                (void)push_name(v.name);
                break;
            }
        }
    }
    if (oom) return E_OUTOFMEMORY;
    if (!found) return (HRESULT)0x8002802B; /* TYPE_E_ELEMENTNOTFOUND */
    UINT limit = (UINT)std::min<size_t>(names.size(), cMaxNames);
    std::vector<BSTR> out;
    if (!tt::try_vec_grow(out, limit)) return E_OUTOFMEMORY;
    for (UINT i = 0; i < limit; i++) {
        BSTR b = tt_alloc_bstr(names[i].data(), names[i].size());
        if (!b) {
            for (BSTR s : out) tt_SysFreeString(s);
            return E_OUTOFMEMORY;
        }
        out.push_back(b);
    }
    if (!tt_probe_poke_copy(pcNames, &limit, sizeof(limit))) {
        for (BSTR s : out) tt_SysFreeString(s);
        return E_POINTER;
    }
    if (limit && !tt_probe_poke_copy(rgBstrNames, out.data(), (size_t)limit * sizeof(BSTR))) {
        (void)tt_probe_poke_copy(pcNames, &zero, sizeof(zero));
        tt_poke_zero_rollback(rgBstrNames, (size_t)limit * sizeof(BSTR));
        for (BSTR s : out) tt_SysFreeString(s);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI CreateTypeInfoView::GetFuncIndexOfMemId(MEMBERID memid, int invKind, UINT *pFuncIndex)
{
    if (!pFuncIndex) return E_INVALIDARG;
    if (!tt_probe_write_obj(pFuncIndex)) return E_POINTER;
    tt::SelfPin<CreateTypeInfo2Impl> self_pin(parent);
    parent->ensure_layout();
    UINT idx = 0;
    bool found = false;
    {
        tt::SysvScopedLock l(parent->lock);
        for (size_t i = 0; i < parent->funcs.size(); i++) {
            if (parent->funcs[i].memid == memid && (invKind == 0 || parent->funcs[i].invkind == invKind)) {
                idx = (UINT)i;
                found = true;
                break;
            }
        }
    }
    if (!found) return (HRESULT)0x8002802B;
    if (!tt_probe_poke_copy(pFuncIndex, &idx, sizeof(idx))) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI TT_NOSP CreateTypeInfoView::GetVarIndexOfMemId(MEMBERID memid, UINT *pVarIndex)
{
    if (!pVarIndex) return E_INVALIDARG;
    if (!tt_probe_write_obj(pVarIndex)) return E_POINTER;
    UINT idx = 0;
    bool found = false;
    {
        tt::ScopedLock l(parent->lock);
        for (size_t i = 0; i < parent->vars.size(); i++) {
            if (parent->vars[i].memid == memid) { idx = (UINT)i; found = true; break; }
        }
    }
    if (!found) return (HRESULT)0x8002802B;
    if (!tt_probe_poke_copy(pVarIndex, &idx, sizeof(idx))) return E_POINTER;
    return S_OK;
}
HRESULT WINAPI CreateTypeInfoView::GetTypeComp(ITypeComp **out)
{
    return make_ti_typecomp(static_cast<ITypeInfo *>(this), out);
}
static void ctl_fill_excepinfo(EXCEPINFO *ei, HRESULT code)
{
    if (!ei) return;
    EXCEPINFO tmp = {};
    tmp.scode = code;
    auto gei = ext_api<HRESULT (WINAPI *)(ULONG, tt::IUnknown **)>("oleaut32", "GetErrorInfo");
    tt::IUnknown *u = nullptr;
    if (gei && gei(0, &u) == S_OK && u) {
        tt::UnwindUndo u_undo(u, [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); });
        IErrorInfo *e = (IErrorInfo *)u;
        if (tt_probe_com_slots(e, { 4, 5, 6, 7 })) {
            tt::AppCall app;
            e->GetSource(&tmp.bstrSource);
            e->GetDescription(&tmp.bstrDescription);
            e->GetHelpFile(&tmp.bstrHelpFile);
            e->GetHelpContext(&tmp.dwHelpContext);
        }
        u_undo.end();
        tt::com_release_safe(u);
    }
    if (!tt_poke_copy(ei, &tmp, sizeof tmp)) {
        tt_SysFreeString(tmp.bstrSource);
        tt_SysFreeString(tmp.bstrDescription);
        tt_SysFreeString(tmp.bstrHelpFile);
    }
}
HRESULT WINAPI CreateTypeInfoView::Invoke(void *pvInstance, MEMBERID memid, WORD wFlags, DISPPARAMS *pDispParams,
                                          VARIANT *pVarResult, EXCEPINFO *ei, UINT *puArgErr)
{
    if (ei && !tt_poke_zero(ei, sizeof *ei)) return E_POINTER;
    if (!pvInstance || !pDispParams) return E_INVALIDARG;
    DISPPARAMS dpl{};
    if (!tt_peek_copy(&dpl, pDispParams, sizeof dpl)) return E_INVALIDARG;
    if (dpl.cNamedArgs > dpl.cArgs || (dpl.cArgs && !dpl.rgvarg) || (dpl.cNamedArgs && !dpl.rgdispidNamedArgs))
        return E_INVALIDARG;
    if ((dpl.cArgs && !tt_probe_read_array(dpl.rgvarg, dpl.cArgs, sizeof(VARIANT))) ||
        (dpl.cNamedArgs && !tt_probe_read_array(dpl.rgdispidNamedArgs, dpl.cNamedArgs, sizeof(DISPID))))
        return E_INVALIDARG;
    if ((pVarResult && !tt_probe_write_obj(pVarResult)) || (puArgErr && !tt_probe_write_obj(puArgErr)))
        return E_POINTER;

    tt::SelfPin<CreateTypeInfo2Impl> self_pin(parent);
    parent->ensure_layout();

    USHORT fn_oVft = 0;
    int fn_callconv = 4;
    VARTYPE fn_ret_vt = VT_VOID;
    bool fn_ret_hresult = false;
    bool has_retval = false;
    VARTYPE rv_vt = VT_EMPTY;
    UINT n_total = 0;
    InvokeSlabGuard st_guard;

    {
        struct InvokeParamMeta {
            VARTYPE vt;
            VARTYPE inner_vt;
            bool has_inner;
            USHORT flags;
        };
        tt::BoxVec<InvokeParamMeta> pmeta;
        if (!pmeta.v) return E_OUTOFMEMORY;
        bool found = false, oom = false;
        int fn_funckind = 0;
        {
            tt::SysvScopedLock l(parent->lock);
            for (const auto &f : parent->funcs) {
                if (f.memid == memid && (f.invkind & wFlags)) {
                    found = true;
                    fn_funckind = f.funckind;
                    fn_oVft = (USHORT)f.oVft;
                    fn_callconv = f.callconv;
                    fn_ret_hresult = (f.ret_td.vt == VT_HRESULT);
                    fn_ret_vt = fn_ret_hresult ? (VARTYPE)VT_ERROR : f.ret_td.vt;
                    if (!tt::try_vec_grow(*pmeta.v, f.params.size())) { oom = true; break; }
                    for (const auto &p : f.params) {
                        pmeta.v->push_back({
                            p.td.vt,
                            p.td.inner.empty() ? (VARTYPE)VT_EMPTY : p.td.inner[0].vt,
                            !p.td.inner.empty(),
                            p.flags
                        });
                    }
                    break;
                }
            }
        }
        if (oom) return E_OUTOFMEMORY;
        if (!found) return DISP_E_MEMBERNOTFOUND;
        if (fn_funckind == 4 /* FUNC_DISPATCH */) return E_NOTIMPL;

        has_retval = !pmeta.v->empty() && (pmeta.v->back().flags & 0x08 /* PARAMFLAG_FRETVAL */) &&
                     pmeta.v->back().vt == VT_PTR && pmeta.v->back().has_inner;
        UINT n_in = (UINT)(has_retval ? pmeta.v->size() - 1 : pmeta.v->size());
        n_total = (UINT)pmeta.v->size();
        if (has_retval) rv_vt = pmeta.v->back().inner_vt;
        if (dpl.cArgs != n_in) return (HRESULT)0x8002000E; /* DISP_E_BADPARAMCOUNT */

        InvokeSlab *st = InvokeSlab::alloc(n_total, true);
        if (!st) return E_OUTOFMEMORY;
        st_guard.set(st);

        bool need_propput = (wFlags & (4 /* INVOKE_PROPERTYPUT */ | 8 /* INVOKE_PROPERTYPUTREF */)) != 0;
        bool saw_propput = false;
        for (UINT k = 0; k < dpl.cNamedArgs; k++) {
            DISPID did = 0;
            if (!tt_peek_copy(&did, &dpl.rgdispidNamedArgs[k], sizeof did)) return E_INVALIDARG;
            int slot = -1;
            if (did == -3 /* DISPID_PROPERTYPUT */) {
                if (!need_propput || n_in == 0) return (HRESULT)0x80020004; /* DISP_E_PARAMNOTFOUND */
                slot = (int)(n_in - 1);
                saw_propput = true;
            } else if (did >= 0 && (UINT)did < n_in) {
                slot = (int)did;
            } else {
                return (HRESULT)0x80020004; /* DISP_E_PARAMNOTFOUND */
            }
            if (st->slot_to_varg[(size_t)slot] != -1) return E_INVALIDARG;
            st->slot_to_varg[(size_t)slot] = (int)k;
        }
        if (need_propput && n_in > 0 && !saw_propput) return (HRESULT)0x80020004; /* DISP_E_PARAMNOTFOUND */

        UINT n_pos = dpl.cArgs - dpl.cNamedArgs;
        for (UINT p = 0; p < n_pos; p++) {
            if (p >= n_in || st->slot_to_varg[p] != -1) return E_INVALIDARG;
            st->slot_to_varg[p] = (int)(dpl.cArgs - 1 - p);
        }

        for (UINT i = 0; i < n_in; i++) {
            int vi = st->slot_to_varg[i];
            if (vi < 0) return (HRESULT)0x8002000E; /* DISP_E_BADPARAMCOUNT */
            VARIANT *src_ptr = &dpl.rgvarg[vi];
            VARIANT src;
            if (!tt_peek_copy(&src, src_ptr, sizeof src)) {
                if (puArgErr) tt_poke(puArgErr, (UINT)vi);
                return E_INVALIDARG;
            }
            const InvokeParamMeta &pm = (*pmeta.v)[i];
            VARTYPE target = pm.vt;
            if (target == VT_PTR && pm.has_inner)
                target = (VARTYPE)(VT_BYREF | pm.inner_vt);
            HRESULT hr = S_OK;
            if (target == VT_VARIANT) {
                hr = tt_VariantCopy(&st->coerced[i], &src);
                st->argp[i] = &st->coerced[i];
                st->vts[i] = VT_VARIANT;
            } else if (target & VT_BYREF) {
                VARTYPE base = (VARTYPE)(target & ~VT_BYREF);
                st->pass[i].vt = target;
                if (base == VT_VARIANT) {
                    st->pass[i].byref = (src.vt == (VT_BYREF | VT_VARIANT)) ? (void *)src.pvarVal : (void *)src_ptr;
                } else if (src.vt == target) {
                    st->pass[i].byref = src.byref;
                } else {
                    hr = tt_VariantChangeTypeEx(&st->coerced[i], &src, 0, 0, base);
                    st->pass[i].byref = (base == VT_DECIMAL) ? (void *)&st->coerced[i].decVal : (void *)&st->coerced[i].llVal;
                }
                st->argp[i] = &st->pass[i];
                st->vts[i] = target;
            } else {
                hr = tt_VariantChangeTypeEx(&st->coerced[i], &src, 0, 0, target);
                st->argp[i] = &st->coerced[i];
                st->vts[i] = target;
            }
            if (hr < 0) {
                if (puArgErr) tt_poke(puArgErr, (UINT)vi);
                return hr;
            }
        }
        if (has_retval) {
            /* Keep retval_store.vt = VT_EMPTY until DispCallFunc succeeds (safe for VT_VARIANT & VT_DECIMAL). */
            st->pass[n_in].vt = (VARTYPE)(VT_BYREF | rv_vt);
            st->pass[n_in].byref = (rv_vt == VT_DECIMAL) ? (void *)&st->retval_store.decVal
                                  : (rv_vt == VT_VARIANT) ? (void *)&st->retval_store
                                  : (void *)&st->retval_store.llVal;
            st->argp[n_in] = &st->pass[n_in];
            st->vts[n_in] = (VARTYPE)(VT_BYREF | rv_vt);
        }
    }

    InvokeSlab *st = st_guard.st;
    auto dcf = ext_api<HRESULT (WINAPI *)(void *, ULONG_PTR, int, VARTYPE, UINT, VARTYPE *, VARIANT **, VARIANT *)>("oleaut32", "DispCallFunc");
    HRESULT hr = dcf ? dcf(pvInstance, (ULONG_PTR)fn_oVft, fn_callconv, fn_ret_vt, n_total,
                           n_total ? st->vts : nullptr, n_total ? st->argp : nullptr, &st->call_ret) : E_FAIL;
    if (hr < 0) return hr;
    if (fn_ret_hresult) {
        if (st->call_ret.vt == VT_ERROR && st->call_ret.scode < 0) {
            HRESULT sc = st->call_ret.scode;
            ctl_fill_excepinfo(ei, sc);
            return (HRESULT)0x80020009; /* DISP_E_EXCEPTION */
        }
        if (has_retval) {
            if (rv_vt != VT_VARIANT) st->retval_store.vt = rv_vt;
            if (pVarResult) {
                if (!tt_poke_copy(pVarResult, &st->retval_store, sizeof(VARIANT))) return E_POINTER;
                tt_VariantInit(&st->retval_store);
            }
        }
        return S_OK;
    }
    if (pVarResult && fn_ret_vt != VT_VOID && fn_ret_vt != VT_EMPTY) {
        if (!tt_poke_copy(pVarResult, &st->call_ret, sizeof(VARIANT))) return E_POINTER;
        tt_VariantInit(&st->call_ret);
    }
    return S_OK;
}
HRESULT WINAPI CreateTypeInfoView::GetMops(MEMBERID memid, BSTR *out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    std::basic_string<WCHAR> s;
    bool oom = false;
    {
        tt::SysvScopedLock l(parent->lock);
        auto it = parent->mops.find(memid);
        if (it != parent->mops.end() && !ctl_copy_wstr(s, it->second)) oom = true;
    }
    if (oom) return E_OUTOFMEMORY;
    if (!s.empty())
        return oa_poke_bstr(out, tt_alloc_bstr(s.data(), s.size()), E_POINTER);
    return S_OK;
}

struct CreateTypeLib2Impl final : ICreateTypeLib2_ {
    struct ImpFile { GUID libid; LCID lcid; WORD maj, min; };
    struct ImpEntry { uint32_t file_idx; GUID type_guid; ITypeInfo *ti; };
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    CreateTypeLibView tl_view;
    int syskind = 1; /* SYS_WIN32 */
    std::basic_string<WCHAR> file_path;
    std::basic_string<WCHAR> name, doc, helpfile, helpdll;
    GUID guid = {};
    bool has_guid = false;
    WORD major = 0, minor = 0, libflags = 0;
    DWORD helpctx = 0, helpstrctx = 0;
    LCID lcid = 0x0409;
    std::vector<CreateTypeInfo2Impl *> types;
    std::vector<std::pair<GUID, std::shared_ptr<CtlCustVar>>> custdata;
    std::vector<ImpFile> imp_files;
    std::vector<ImpEntry> imp_entries;

    static bool ctl_try_addref_cb(void *ctx) { return static_cast<CreateTypeLib2Impl *>(ctx)->try_addref(); }
    bool cache_registered = false;

    CreateTypeLib2Impl(int sk, const WCHAR *fp) : tl_view(this), syskind(sk), file_path(fp ? fp : std::basic_string<WCHAR>())
    {
        if (!file_path.empty() && syskind == (TT_64 ? 3 /* SYS_WIN64 */ : 1 /* SYS_WIN32 */)) {
            tt_typelib_ctl_register(file_path.c_str(), &tl_view, ctl_try_addref_cb, this);
            cache_registered = true;
        }
    }
    ~CreateTypeLib2Impl() { pthread_mutex_destroy(&lock); }
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CreateTypeLib2Impl *>(p);
        if (!self || tt_unwind_ending) return;
        if (self->cache_registered) {
            self->cache_registered = false;
            tt_typelib_ctl_unregister(self);
        }
        tt::UnwindUndo retry(self, destroy, false, true);
        while (!self->types.empty()) {
            auto *t = self->types.back();
            self->types.pop_back();
            {
                tt::SysvScopedLock tl(t->lock);
                t->owner = nullptr;
                t->holds_owner = false;
            }
            t->disown();
        }
        while (!self->custdata.empty()) {
            auto sp = std::move(self->custdata.back().second);
            self->custdata.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            sp.reset();
        }
        while (!self->imp_entries.empty()) {
            auto *ti = self->imp_entries.back().ti;
            self->imp_entries.pop_back();
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (ti) tt::com_release_safe(ti);
        }
        retry.end();
        delete self;
    }
    [[gnu::noinline, gnu::cold]] static void WINAPI destroy_ms(CreateTypeLib2Impl *self) { destroy(self); }

    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ICreateTypeLib_ || g == IID_ICreateTypeLib2_)
            return tt::com_publish(out, static_cast<ICreateTypeLib2_ *>(this), this);
        if (g == IID_ITypeLib_ext || g == IID_ITypeLib2_ext)
            return tt::com_publish(out, static_cast<ITypeLib2 *>(&tl_view), this);
        return E_NOINTERFACE;
    }
    bool try_addref()
    {
        LONG cur = __atomic_load_n(&refs, __ATOMIC_ACQUIRE);
        while (cur > 0) {
            if (__atomic_compare_exchange_n(&refs, &cur, cur + 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
                return true;
        }
        return false;
    }
    void pin_ref() { __atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (__builtin_expect(!r, 0)) destroy_ms(this);
        return (ULONG)r;
    }
    HRESULT WINAPI CreateTypeInfo(WCHAR *szName, int tkind, ICreateTypeInfo_ **ppCTInfo) override
    {
        if (!szName || !ppCTInfo) return E_INVALIDARG;
        if (!tt_poke_zero(ppCTInfo, sizeof(*ppCTInfo))) return E_POINTER;
        if (tkind < 0 || tkind > 7) return E_INVALIDARG;
        std::basic_string<WCHAR> nm;
        if (!ctl_read_wstr(szName, nm)) return E_INVALIDARG;
        CreateTypeInfo2Impl *ti = new (std::nothrow) CreateTypeInfo2Impl();
        if (!ti) return E_OUTOFMEMORY;
        ti->owner = this;
        ti->holds_owner = true;
        ti->tkind = tkind;
        ti->name = std::move(nm);
        bool full = false, dup = false;
        {
            tt::SysvScopedLock l(lock);
            for (auto *et : types) {
                tt::SysvScopedLock tl(et->lock);
                if (wci_eq_w(et->name.c_str(), ti->name.c_str())) { dup = true; break; }
            }
            if (!dup) {
                if (types.size() >= 0xFFFFu || !tt::try_vec_grow(types, types.size() + 1)) full = true;
                else {
                    AddRef();
                    types.push_back(ti);
                }
            }
        }
        if (dup || full) {
            ti->owner = nullptr;
            ti->holds_owner = false;
            ti->disown();
            ti->Release();
            return dup ? (HRESULT)0x8002802D /* TYPE_E_NAMECONFLICT */ : E_OUTOFMEMORY;
        }
        ICreateTypeInfo_ *out_ti = ti;
        if (!tt_probe_poke_copy(ppCTInfo, &out_ti, sizeof(out_ti))) {
            bool removed = false;
            {
                tt::SysvScopedLock l(lock);
                for (auto it = types.begin(); it != types.end(); ++it) {
                    if (*it == ti) {
                        types.erase(it);
                        removed = true;
                        break;
                    }
                }
            }
            if (removed) {
                {
                    tt::SysvScopedLock tl(ti->lock);
                    ti->owner = nullptr;
                    ti->holds_owner = false;
                }
                ti->disown();
                Release();
            }
            ti->Release();
            return E_POINTER;
        }
        return S_OK;
    }
    HRESULT WINAPI SetName(WCHAR *s) override
    {
        std::basic_string<WCHAR> v;
        if (!ctl_read_wstr(s, v)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        name = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI SetVersion(WORD maj, WORD min) override { tt::ScopedLock l(lock); major = maj; minor = min; return S_OK; }
    HRESULT WINAPI TT_NOSP SetGuid(const GUID &g) override
    {
        GUID gg{};
        if (!tt_probe_read_guid(tt_refiid_ptr(g), &gg)) return E_INVALIDARG;
        tt::ScopedLock l(lock);
        guid = gg;
        has_guid = true;
        return S_OK;
    }
    HRESULT WINAPI SetDocString(WCHAR *s) override
    {
        std::basic_string<WCHAR> v;
        if (!ctl_read_wstr(s, v, true)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        doc = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI SetHelpFileName(WCHAR *s) override
    {
        std::basic_string<WCHAR> v;
        if (!ctl_read_wstr(s, v, true)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        helpfile = std::move(v);
        return S_OK;
    }
    HRESULT WINAPI SetHelpContext(DWORD h) override { tt::ScopedLock l(lock); helpctx = h; return S_OK; }
    HRESULT WINAPI SetLcid(LCID l) override { tt::ScopedLock lk(lock); lcid = l; return S_OK; }
    HRESULT WINAPI SetLibFlags(UINT f) override { tt::ScopedLock l(lock); libflags = (WORD)f; return S_OK; }
    HRESULT WINAPI DeleteTypeInfo(WCHAR *szName) override
    {
        std::basic_string<WCHAR> target;
        if (!ctl_read_wstr(szName, target)) return E_INVALIDARG;
        CreateTypeInfo2Impl *victim = nullptr;
        bool had_owner_ref = false;
        {
            tt::SysvScopedLock l(lock);
            for (auto it = types.begin(); it != types.end(); ++it) {
                bool match = false;
                {
                    tt::SysvScopedLock tl((*it)->lock);
                    match = wci_eq_w((*it)->name.c_str(), target.c_str());
                    if (match) {
                        (*it)->owner = nullptr;
                        had_owner_ref = (*it)->holds_owner;
                        (*it)->holds_owner = false;
                    }
                }
                if (match) {
                    victim = *it;
                    types.erase(it);
                    break;
                }
            }
        }
        if (!victim) return (HRESULT)0x8002802B;
        victim->disown();
        if (had_owner_ref) Release();
        return S_OK;
    }
    HRESULT WINAPI SetCustData(const GUID &g, VARIANT *v) override
    {
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ICreateTypeLib2_ *>(this));
        GUID key{}; std::shared_ptr<CtlCustVar> entry, old;
        HRESULT hr = ctl_stage_cust(g, v, key, entry);
        if (hr < 0) return hr;
        bool ok = false;
        { tt::SysvScopedLock l(lock); ok = ctl_put_cust_locked(custdata, key, std::move(entry), old); }
        return ok ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI SetHelpStringContext(ULONG h) override { tt::ScopedLock l(lock); helpstrctx = h; return S_OK; }
    HRESULT WINAPI SetHelpStringDll(WCHAR *s) override
    {
        std::basic_string<WCHAR> v;
        if (!ctl_read_wstr(s, v, true)) return E_INVALIDARG;
        tt::SysvScopedLock l(lock);
        helpdll = std::move(v);
        return S_OK;
    }

    /* Write a complete valid MSFT .tlb file matching oleaut32_typelib.cpp's Reader::parse() */
    HRESULT WINAPI SaveAllChanges() override
    {
        std::vector<CreateTypeInfo2Impl *> snap;
        tt::CallRefs snap_refs;
        {
            tt::SysvScopedLock lib_lk(lock);
            snap = types;
            for (auto *t : snap) t->pin_ref_sysv();
        }
        for (auto *t : snap) snap_refs.hold(t, [](void *p) { static_cast<CreateTypeInfo2Impl *>(p)->release_sysv(); });
        for (auto *t : snap) t->ensure_layout();
        /* Precompute {cbSizeInstance, cbAlignment} off-lock with a real view so nested VT_USERDEFINED records/unions/aliases resolve cleanly */
        std::map<CreateTypeInfo2Impl *, std::pair<ULONG, WORD>> pre_layout;
        for (auto *t : snap) {
            TYPEATTR *ta = nullptr;
            if (t->ti_view.GetTypeAttr(&ta) >= 0 && ta) {
                pre_layout.emplace(t, std::make_pair(ta->cbSizeInstance, ta->cbAlignment));
                t->ti_view.ReleaseTypeAttr(ta);
            }
        }
        std::basic_string<WCHAR> path_copy;
        std::vector<uint8_t> out;
        bool oom = false;
        {
        tt::SysvScopedLock lib_lk(lock);
        if (file_path.empty()) return E_INVALIDARG;
        if (!tt::try_str_reserve(path_copy, file_path.size())) return E_OUTOFMEMORY;
        path_copy.assign(file_path);

        auto put_bytes = [&](std::vector<uint8_t> &v, const void *src, size_t n) -> bool {
            if (!n) return true;
            size_t p = v.size(), need = 0;
            if (__builtin_add_overflow(p, n, &need) || !tt::try_vec_grow(v, need)) { oom = true; return false; }
            v.resize(need);
            memcpy(v.data() + p, src, n);
            return true;
        };
        auto put_u8 = [&](std::vector<uint8_t> &v, uint8_t b) -> bool {
            if (!tt::try_vec_grow(v, v.size() + 1u)) { oom = true; return false; }
            v.push_back(b);
            return true;
        };
        auto pad4 = [&](std::vector<uint8_t> &v) -> bool {
            size_t rem = (4u - (v.size() % 4u)) % 4u;
            if (!rem) return true;
            size_t p = v.size(), need = 0;
            if (__builtin_add_overflow(p, rem, &need) || !tt::try_vec_grow(v, need)) { oom = true; return false; }
            v.resize(need, 0);
            return true;
        };
        auto to_ansi = [&](const WCHAR *wp, size_t wlen, std::string &a, size_t max_n) -> bool {
            size_t n = wlen > max_n ? max_n : wlen;
            a.clear();
            if (!tt::try_str_reserve(a, n)) { oom = true; return false; }
            for (size_t i = 0; i < n; i++) a.push_back(wp[i] < 128 ? (char)wp[i] : '?');
            return true;
        };

        std::vector<uint8_t> seg_impinfo, seg_impfiles, seg_reftab, seg_guid, seg_name, seg_str, seg_td, seg_arr, seg_cd, seg_cdguids;
        uint32_t nnames = 0, nchars = 0;

        auto add_guid = [&](const GUID &g) -> int32_t {
            int32_t off = (int32_t)seg_guid.size();
            size_t p = seg_guid.size(), need = 0;
            if (__builtin_add_overflow(p, (size_t)24u, &need) || !tt::try_vec_grow(seg_guid, need)) { oom = true; return -1; }
            seg_guid.resize(need, 0);
            memcpy(seg_guid.data() + p, &g, 16);
            int32_t neg1 = -1;
            memcpy(seg_guid.data() + p + 16, &neg1, 4);
            memcpy(seg_guid.data() + p + 20, &neg1, 4);
            return off;
        };
        auto add_name_raw = [&](const WCHAR *wp, size_t wlen) -> int32_t {
            if (!wlen) return -1;
            std::string a;
            if (!to_ansi(wp, wlen, a, 255u)) return -1;
            int32_t off = (int32_t)seg_name.size();
            uint16_t hash = (uint16_t)(tt_LHashValOfNameSysA(syskind, lcid, a.c_str()) & 0xFFFFu);
            if (!ctl_put32(seg_name, -1, &oom) || !ctl_put32(seg_name, -1, &oom) ||
                !put_u8(seg_name, (uint8_t)a.size()) || !put_u8(seg_name, 0) ||
                !ctl_put16(seg_name, hash, &oom) || !put_bytes(seg_name, a.data(), a.size()) || !pad4(seg_name))
                return -1;
            nnames++;
            nchars += (uint32_t)a.size();
            return off;
        };
        auto add_name = [&](const std::basic_string<WCHAR> &w) -> int32_t {
            return add_name_raw(w.data(), w.size());
        };
        auto add_str = [&](const std::basic_string<WCHAR> &w) -> int32_t {
            if (w.empty()) return -1;
            std::string a;
            if (!to_ansi(w.data(), w.size(), a, 65535u)) return -1;
            int32_t off = (int32_t)seg_str.size();
            if (!ctl_put16(seg_str, (uint16_t)a.size(), &oom) || !put_bytes(seg_str, a.data(), a.size()) || !pad4(seg_str))
                return -1;
            return off;
        };
        auto encode_const = [&](const VARIANT &vin) -> int32_t {
            VARIANT v = vin;
            VARIANT conv;
            tt_VariantInit(&conv);
            if (v.vt == VT_DECIMAL) {
                if (tt_VariantChangeTypeEx(&conv, &vin, lcid, 0, VT_R8) >= 0) v = conv;
                else { v.vt = VT_EMPTY; }
            }
            if (v.vt == VT_EMPTY || v.vt == VT_NULL) {
                tt_VariantClear(&conv);
                return (int32_t)(0x80000000u | ((uint32_t)v.vt << 26));
            }
            if (v.vt == VT_I4 && v.lVal >= 0 && v.lVal <= 0x3FFFFFF) {
                tt_VariantClear(&conv);
                return (int32_t)(0x80000000u | ((uint32_t)VT_I4 << 26) | (uint32_t)v.lVal);
            }
            int32_t off = (int32_t)seg_cd.size();
            switch (v.vt) {
            case VT_I1: case VT_UI1:
                ctl_put16(seg_cd, v.vt, &oom);
                put_u8(seg_cd, v.bVal);
                break;
            case VT_I2: case VT_UI2: case VT_BOOL:
                ctl_put16(seg_cd, v.vt, &oom);
                ctl_put16(seg_cd, (uint16_t)v.iVal, &oom);
                break;
            case VT_I4: case VT_UI4: case VT_R4: case VT_INT: case VT_UINT: case VT_ERROR: case VT_HRESULT:
                ctl_put16(seg_cd, v.vt, &oom);
                ctl_put32(seg_cd, v.lVal, &oom);
                break;
            case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE:
                ctl_put16(seg_cd, v.vt, &oom);
                put_bytes(seg_cd, &v.llVal, 8);
                break;
            case VT_BSTR: {
                ctl_put16(seg_cd, VT_BSTR, &oom);
                if (!v.bstrVal) {
                    ctl_put32(seg_cd, -1, &oom);
                } else {
                    size_t blen = 0;
                    while (v.bstrVal[blen]) blen++;
                    std::string a;
                    if (to_ansi(v.bstrVal, blen, a, SIZE_MAX)) {
                        ctl_put32(seg_cd, (int32_t)a.size(), &oom);
                        put_bytes(seg_cd, a.data(), a.size());
                    }
                }
                break;
            }
            default:
                /* Unsupported VARIANT type: encode as valid VT_EMPTY so Reader::value() never fails */
                tt_VariantClear(&conv);
                return (int32_t)(0x80000000u | ((uint32_t)VT_EMPTY << 26));
            }
            pad4(seg_cd);
            tt_VariantClear(&conv);
            return off;
        };

        auto emit_cust = [&](const std::vector<std::pair<GUID, std::shared_ptr<CtlCustVar>>> &cds) -> int32_t {
            int32_t head = -1;
            for (size_t k = cds.size(); k-- > 0;) {
                if (!cds[k].second) continue;
                int32_t off = (int32_t)seg_cdguids.size();
                ctl_put32(seg_cdguids, add_guid(cds[k].first), &oom);
                ctl_put32(seg_cdguids, encode_const(cds[k].second->v), &oom);
                ctl_put32(seg_cdguids, head, &oom);
                head = off;
                if (oom) break;
            }
            return head;
        };

        static const WCHAR kDefaultLibName[3] = { 'L','i','b' };
        static const WCHAR kDefaultTypeName[1] = { 'T' };
        int32_t lib_guid_off = has_guid ? add_guid(guid) : -1;
        int32_t lib_name_off = name.empty() ? add_name_raw(kDefaultLibName, 3u) : add_name(name);
        int32_t lib_doc_off  = add_str(doc);
        int32_t lib_help_off = add_str(helpfile);
        int32_t lib_cust_off = emit_cust(custdata);
        if (oom) return E_OUTOFMEMORY;

        /* Snapshot {tkind, align} per type under each type's lock before the main loop */
        std::vector<std::pair<int, WORD>> type_meta;
        if (!tt::try_vec_grow(type_meta, types.size())) return E_OUTOFMEMORY;
        type_meta.resize(types.size());
        for (size_t i = 0; i < types.size(); i++) {
            tt::SysvScopedLock tl(types[i]->lock);
            type_meta[i] = { types[i]->tkind, types[i]->align };
        }

        /* Build typeinfo descriptors (0x64 bytes each) and per-type member blobs */
        size_t ti_bytes = 4u;
        if (!types.empty() && __builtin_mul_overflow(types.size(), (size_t)0x64u, &ti_bytes)) return E_OUTOFMEMORY;
        std::vector<uint8_t> seg_ti;
        std::vector<std::vector<uint8_t>> member_blobs;
        if (!tt::try_vec_grow(seg_ti, ti_bytes) || !tt::try_vec_grow(member_blobs, types.size())) return E_OUTOFMEMORY;
        seg_ti.resize(ti_bytes, 0);
        member_blobs.resize(types.size());
        for (size_t i = 0; i < types.size() && !oom; i++) {
            CreateTypeInfo2Impl *t = types[i];
            tt::SysvScopedLock tl(t->lock);
            int32_t tg = add_guid(t->guid);
            int32_t tn = t->name.empty() ? add_name_raw(kDefaultTypeName, 1u) : add_name(t->name);
            int32_t td_doc = add_str(t->doc);

            /* Build member blob for funcs + vars */
            std::vector<uint8_t> recs;
            std::vector<int32_t> memids, nameoffs, recoffs;
            size_t total_m = 0;
            if (__builtin_add_overflow(t->funcs.size(), t->vars.size(), &total_m) ||
                !tt::try_vec_grow(memids, total_m) || !tt::try_vec_grow(nameoffs, total_m) ||
                !tt::try_vec_grow(recoffs, total_m)) {
                oom = true;
                break;
            }
            for (const auto &f : t->funcs) {
                if (oom) break;
                recoffs.push_back((int32_t)recs.size());
                memids.push_back(f.memid);
                nameoffs.push_back(add_name(f.name));
                uint16_t nargs = (uint16_t)std::min<size_t>(f.params.size(), 1024u);
                bool has_defs = false;
                for (uint16_t pi = 0; pi < nargs; pi++) if (f.params[pi].has_default) { has_defs = true; break; }
                int nopt_dw = 0;
                if (f.helpstrctx != 0) nopt_dw = 6;
                else if (!f.dll_entry.empty()) nopt_dw = 3;
                else if (!f.doc.empty()) nopt_dw = 2;
                else if (f.helpctx != 0) nopt_dw = 1;
                uint16_t rec_len = (uint16_t)(24 + nopt_dw * 4 + (has_defs ? nargs * 4 : 0) + nargs * 12);
                int32_t fk = (f.funckind & 7) | ((f.invkind & 0xF) << 3) | ((f.callconv & 0xF) << 8) | (has_defs ? 0x1000 : 0);
                ctl_put32(recs, (int32_t)rec_len, &oom);
                ctl_put32(recs, ctl_encode_td(seg_td, seg_arr, f.ret_td), &oom);
                ctl_put32(recs, (int32_t)f.flags, &oom);
                ctl_put16(recs, (uint16_t)f.oVft, &oom);
                ctl_put16(recs, 0, &oom);
                ctl_put32(recs, fk, &oom);
                ctl_put16(recs, nargs, &oom);
                ctl_put16(recs, (uint16_t)f.cParamsOpt, &oom); /* nopt */
                if (nopt_dw >= 1) ctl_put32(recs, (int32_t)f.helpctx, &oom);
                if (nopt_dw >= 2) ctl_put32(recs, add_str(f.doc), &oom);
                if (nopt_dw >= 3) ctl_put32(recs, add_str(f.dll_entry), &oom);
                if (nopt_dw >= 4) ctl_put32(recs, -1, &oom);
                if (nopt_dw >= 5) ctl_put32(recs, -1, &oom);
                if (nopt_dw >= 6) ctl_put32(recs, (int32_t)f.helpstrctx, &oom);
                if (has_defs) {
                    VARIANT empty_v = {};
                    tt_VariantInit(&empty_v);
                    for (uint16_t pi = 0; pi < nargs; pi++) {
                        ctl_put32(recs, f.params[pi].has_default ? encode_const(f.params[pi].defval ? f.params[pi].defval->v : empty_v) : -1, &oom);
                    }
                }
                for (uint16_t pi = 0; pi < nargs; pi++) {
                    const auto &p = f.params[pi];
                    ctl_put32(recs, ctl_encode_td(seg_td, seg_arr, p.td), &oom);
                    ctl_put32(recs, add_name(p.name), &oom);
                    ctl_put32(recs, (int32_t)p.flags, &oom);
                }
            }
            for (const auto &v : t->vars) {
                if (oom) break;
                recoffs.push_back((int32_t)recs.size());
                memids.push_back(v.memid);
                nameoffs.push_back(add_name(v.name));
                int nopt_dw = 0;
                if (v.helpstrctx != 0) nopt_dw = 5;
                else if (!v.doc.empty()) nopt_dw = 2;
                else if (v.helpctx != 0) nopt_dw = 1;
                uint16_t rec_len = (uint16_t)(20 + nopt_dw * 4);
                ctl_put32(recs, (int32_t)rec_len, &oom);
                ctl_put32(recs, ctl_encode_td(seg_td, seg_arr, v.td), &oom);
                ctl_put32(recs, (int32_t)v.flags, &oom);
                ctl_put16(recs, (uint16_t)v.varkind, &oom);
                ctl_put16(recs, 0, &oom);
                VARIANT empty_v = {};
                tt_VariantInit(&empty_v);
                ctl_put32(recs, v.varkind == 2 /* VAR_CONST */ ? encode_const(v.value ? v.value->v : empty_v) : (int32_t)v.oInst, &oom);
                if (nopt_dw >= 1) ctl_put32(recs, (int32_t)v.helpctx, &oom);
                if (nopt_dw >= 2) ctl_put32(recs, add_str(v.doc), &oom);
                if (nopt_dw >= 3) ctl_put32(recs, -1, &oom);
                if (nopt_dw >= 4) ctl_put32(recs, -1, &oom);
                if (nopt_dw >= 5) ctl_put32(recs, (int32_t)v.helpstrctx, &oom);
            }
            if (!oom && !memids.empty()) {
                std::vector<uint8_t> &mb = member_blobs[i];
                ctl_put32(mb, (int32_t)recs.size(), &oom);
                put_bytes(mb, recs.data(), recs.size());
                for (int32_t x : memids) ctl_put32(mb, x, &oom);
                for (int32_t x : nameoffs) ctl_put32(mb, x, &oom);
                for (int32_t x : recoffs) ctl_put32(mb, x, &oom);
            }
            if (oom) break;

            uint8_t *ti = seg_ti.data() + i * 0x64;
            ULONG inst_size = 0;
            WORD ti_align = t->align;
            auto pit = pre_layout.find(t);
            if (pit != pre_layout.end()) {
                inst_size = pit->second.first;
                ti_align = pit->second.second;
            } else {
                inst_size = (t->tkind == 3 || t->tkind == 4 || t->tkind == 5) ? ((syskind == 3 /* SYS_WIN64 */) ? 8u : 4u) : 0u;
                if (t->tkind == 1 /* TKIND_RECORD */ || t->tkind == 7 /* TKIND_UNION */) {
                    ULONG off = 0;
                    WORD max_al = 1;
                    for (const auto &v : t->vars) {
                        ULONG fsz = 0; WORD fal = 1;
                        ctl_td_layout(nullptr, syskind, v.td, &fsz, &fal);
                        if (fal < 1) fal = 1;
                        if (ti_align > 0 && fal > ti_align) fal = ti_align;
                        if (t->tkind == 7) { if (fsz > off) off = fsz; }
                        else { off = (off + fal - 1u) & ~(ULONG)(fal - 1u); off += fsz; }
                        if (fal > max_al) max_al = fal;
                    }
                    if (off > 0) off = (off + max_al - 1u) & ~(ULONG)(max_al - 1u);
                    inst_size = off;
                } else if (t->tkind == 6 /* TKIND_ALIAS */) {
                    if (t->alias_td.vt == VT_USERDEFINED) {
                        /* Resolve local hreftype from locked snapshot */
                        HREFTYPE href = t->alias_td.hreftype;
                        if ((href & 1u) == 0 && ((href & ~3u) % 0x64u) == 0) {
                            size_t ref_i = (href & ~3u) / 0x64u;
                            if (ref_i < type_meta.size()) {
                                int rkind = type_meta[ref_i].first;
                                inst_size = (rkind == 3 || rkind == 4 || rkind == 5) ? ((syskind == 3) ? 8u : 4u) : 0u;
                                ti_align = type_meta[ref_i].second;
                            }
                        }
                    } else {
                        ctl_td_layout(nullptr, syskind, t->alias_td, &inst_size, &ti_align);
                    }
                }
            }
            /* Dual interfaces are stored as TKIND_DISPATCH in MSFT (with their interface vtable size) */
            int stored_kind = (t->tkind == 3 /* TKIND_INTERFACE */ && (t->flags & 0x40 /* TYPEFLAG_FDUAL */)) ? 4 /* TKIND_DISPATCH */ : t->tkind;
            int32_t kind_word = (stored_kind & 0xF) | ((ti_align & 0x1F) << 11);
            int32_t cel = (int32_t)((t->funcs.size() & 0xFFFF) | ((t->vars.size() & 0xFFFF) << 16));
            int32_t ver = (int32_t)((uint32_t)t->major | ((uint32_t)t->minor << 16));
            int32_t ti_cust_off = emit_cust(t->custdata);
            int32_t dt1 = -1;
            uint16_t nimpl = 0;
            if (t->tkind == 6 /* TKIND_ALIAS */) {
                dt1 = ctl_encode_td(seg_td, seg_arr, t->alias_td);
            } else if (t->tkind == 5 /* TKIND_COCLASS */ && !t->impls.empty()) {
                dt1 = (int32_t)seg_reftab.size();
                nimpl = (uint16_t)std::min<size_t>(t->impls.size(), 0xFFFFu);
                for (size_t k = 0; k < nimpl; k++) {
                    int32_t next_off = (k + 1 < nimpl) ? (int32_t)(seg_reftab.size() + 16) : -1;
                    ctl_put32(seg_reftab, (int32_t)t->impls[k].first, &oom);
                    ctl_put32(seg_reftab, (int32_t)t->impls[k].second, &oom);
                    ctl_put32(seg_reftab, -1, &oom); /* cust */
                    ctl_put32(seg_reftab, next_off, &oom);
                }
            } else if ((t->tkind == 3 /* TKIND_INTERFACE */ || t->tkind == 4 /* TKIND_DISPATCH */) && !t->impls.empty()) {
                dt1 = (int32_t)t->impls[0].first;
                nimpl = 1;
            }
            memcpy(ti + 0x00, &kind_word, 4);
            /* ti + 0x04 = member blob file offset (patched below) */
            memcpy(ti + 0x18, &cel, 4);
            memcpy(ti + 0x2C, &tg, 4);
            int32_t tf = t->flags;
            memcpy(ti + 0x30, &tf, 4);
            memcpy(ti + 0x34, &tn, 4);
            memcpy(ti + 0x38, &ver, 4);
            memcpy(ti + 0x3C, &td_doc, 4);
            memcpy(ti + 0x40, &t->helpstrctx, 4);
            memcpy(ti + 0x44, &t->helpctx, 4);
            memcpy(ti + 0x48, &ti_cust_off, 4);
            uint16_t vft = t->cb_size_vft;
            memcpy(ti + 0x4C, &nimpl, 2);
            memcpy(ti + 0x4E, &vft, 2);
            int32_t sz32 = (int32_t)inst_size;
            memcpy(ti + 0x50, &sz32, 4);
            memcpy(ti + 0x54, &dt1, 4);
        }

        if (oom) return E_OUTOFMEMORY;

        /* Find IDispatch import href if present */
        static const GUID iid_disp = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
        int32_t disp_href = -1;
        for (size_t i = 0; i < imp_entries.size(); i++) {
            if (imp_entries[i].type_guid == iid_disp) { disp_href = (int32_t)((i * 12u) | 1u); break; }
        }

        /* Assemble final MSFT binary */
        int32_t magic = 0x5446534D; /* "MSFT" */
        int32_t ver_magic = 0x00010002;
        int32_t varflags = (syskind & 0xF) | 0x20;
        int32_t libver = (int32_t)((uint32_t)major | ((uint32_t)minor << 16));
        ctl_put32(out, magic, &oom);          /* 0x00 */
        ctl_put32(out, ver_magic, &oom);      /* 0x04 */
        ctl_put32(out, lib_guid_off, &oom);   /* 0x08 */
        ctl_put32(out, (int32_t)(lcid ? lcid : 0x0409), &oom); /* 0x0C name-hash LCID */
        ctl_put32(out, (int32_t)lcid, &oom);  /* 0x10 lib LCID */
        ctl_put32(out, varflags, &oom);       /* 0x14 */
        ctl_put32(out, libver, &oom);         /* 0x18 */
        ctl_put32(out, (int32_t)libflags, &oom); /* 0x1C */
        ctl_put32(out, (int32_t)types.size(), &oom); /* 0x20 */
        ctl_put32(out, lib_doc_off, &oom);    /* 0x24 */
        ctl_put32(out, (int32_t)helpstrctx, &oom); /* 0x28 */
        ctl_put32(out, (int32_t)helpctx, &oom);    /* 0x2C */
        ctl_put32(out, (int32_t)nnames, &oom);     /* 0x30 */
        ctl_put32(out, (int32_t)nchars, &oom);     /* 0x34 */
        ctl_put32(out, lib_name_off, &oom);        /* 0x38 */
        ctl_put32(out, lib_help_off, &oom);        /* 0x3C */
        ctl_put32(out, lib_cust_off, &oom);        /* 0x40 cust */
        ctl_put32(out, 0x20, &oom);           /* 0x44 */
        ctl_put32(out, 0x200, &oom);          /* 0x48 */
        ctl_put32(out, disp_href, &oom);      /* 0x4C dispatch_href */
        ctl_put32(out, 0, &oom);              /* 0x50 */
        /* TypeInfo index table (ntypes * 4) */
        for (size_t i = 0; i < types.size(); i++) ctl_put32(out, (int32_t)(i * 0x64), &oom);

        /* 15 segment descriptors (16 bytes each) */
        size_t seg_dir_pos = out.size();
        for (int s = 0; s < 15; s++) {
            ctl_put32(out, -1, &oom); ctl_put32(out, 0, &oom); ctl_put32(out, -1, &oom); ctl_put32(out, 0x0F, &oom);
        }

        auto write_seg = [&](int idx, const std::vector<uint8_t> &blob) {
            if (blob.empty() || oom) return;
            int32_t off = (int32_t)out.size();
            int32_t len = (int32_t)blob.size();
            if (!put_bytes(out, blob.data(), blob.size())) return;
            memcpy(out.data() + seg_dir_pos + (size_t)idx * 16, &off, 4);
            memcpy(out.data() + seg_dir_pos + (size_t)idx * 16 + 4, &len, 4);
        };

        /* Emit member blobs first so we know their exact file offsets for seg_ti[i] + 0x04 */
        for (size_t i = 0; i < types.size() && !oom; i++) {
            if (!member_blobs[i].empty()) {
                int32_t moff = (int32_t)out.size();
                memcpy(seg_ti.data() + i * 0x64 + 0x04, &moff, 4);
                put_bytes(out, member_blobs[i].data(), member_blobs[i].size());
            }
        }
        for (const auto &imf : imp_files) {
            ctl_put32(seg_impfiles, add_guid(imf.libid), &oom);
            ctl_put32(seg_impfiles, (int32_t)imf.lcid, &oom);
            ctl_put32(seg_impfiles, (int32_t)((uint32_t)imf.maj | ((uint32_t)imf.min << 16)), &oom);
        }
        for (const auto &ime : imp_entries) {
            ctl_put32(seg_impinfo, 0x10000, &oom); /* oGuid is GUID offset */
            ctl_put32(seg_impinfo, (int32_t)(ime.file_idx * 12u), &oom);
            ctl_put32(seg_impinfo, add_guid(ime.type_guid), &oom);
        }
        write_seg(0 /* S_TYPEINFO */, seg_ti);
        write_seg(1 /* S_IMPINFO */, seg_impinfo);
        write_seg(2 /* S_IMPFILES */, seg_impfiles);
        write_seg(3 /* S_REFTAB */, seg_reftab);
        write_seg(5 /* S_GUID */, seg_guid);
        write_seg(7 /* S_NAME */, seg_name);
        write_seg(8 /* S_STRING */, seg_str);
        write_seg(9 /* S_TYPEDESC */, seg_td);
        write_seg(10 /* S_ARRAYDESC */, seg_arr);
        write_seg(11 /* S_CUSTDATA */, seg_cd);
        write_seg(12 /* S_CDGUIDS */, seg_cdguids);
        if (oom) return E_OUTOFMEMORY;
        }

        if (tt_typelib_disk_path_loaded(path_copy.c_str()))
            return (HRESULT)0x80070005; /* E_ACCESSDENIED */
        return tt_save_file(path_copy.c_str(), out.data(), out.size()) ? (HRESULT)0x80028CA2 /* TYPE_E_IOERROR (documented, inferred) */ : S_OK;
    }
};

ULONG CreateTypeInfo2Impl::pin_ref_locked()
{
    uint32_t ext = (state & TI_REF_MASK) + 1u;
    state = (state & TI_OWNED_BIT) | ext;
    if (ext == 1u && owner && !holds_owner) {
        holds_owner = true;
        owner->pin_ref();
    }
    return ext;
}

ULONG WINAPI CreateTypeInfo2Impl::AddRef()
{
    tt::ScopedLock l(lock);
    return pin_ref_locked();
}

template <bool Sysv>
inline __attribute__((always_inline)) ULONG CreateTypeInfo2Impl::release_t()
{
    ULONG r = 0;
    bool del_self = false;
    CreateTypeLib2Impl *rel_lib = nullptr;
    {
        std::conditional_t<Sysv, tt::SysvScopedLock, tt::ScopedLock> l(lock);
        uint32_t ext = state & TI_REF_MASK;
        if (ext > 0) ext--;
        state = (state & TI_OWNED_BIT) | ext;
        r = ext;
        if (ext == 0u) {
            if (holds_owner) {
                holds_owner = false;
                rel_lib = owner;
            }
            if (!(state & TI_OWNED_BIT)) del_self = true;
        }
    }
    if (rel_lib) rel_lib->Release();
    if (del_self) destroy_self();
    return r;
}

ULONG CreateTypeInfo2Impl::release_sysv() { return release_t<true>(); }

ULONG WINAPI CreateTypeInfo2Impl::Release() { return release_t<false>(); }

[[gnu::noinline]] void CreateTypeInfo2Impl::ensure_layout(int rec_depth)
{
    static tt::FiberVal<int> layout_depth;
    if (rec_depth >= 16 || layout_depth.get() >= 16) return;
    tt_undo_left();
    tt::SelfPin<CreateTypeInfo2Impl> self_pin(this);
    tt::BoxVec<std::pair<int, CtlTypeDesc>> var_snap_b;
    if (!var_snap_b.v) return;
    int my_kind = 0;
    bool have_impl = false;
    HREFTYPE impl0 = 0;
    uint64_t snap_gen = 0;
    WORD ti_align = 4;
    {
        tt::SysvScopedLock l(lock);
        if (!layout_dirty) return;
        snap_gen = layout_gen;
        my_kind = tkind;
        if (!impls.empty()) { have_impl = true; impl0 = impls[0].first; }
        if (my_kind == 1 /* TKIND_RECORD */ || my_kind == 7 /* TKIND_UNION */) {
            ti_align = align;
            if (!tt::try_vec_grow(*var_snap_b.v, vars.size())) return;
            for (const auto &v : vars) var_snap_b.v->emplace_back(v.varkind, v.td);
        }
    }
    int saved_ldepth = 0;
    tt::UnwindUndo ldepth_undo(
        [&] { return (void *)(uintptr_t)(saved_ldepth = layout_depth.get()); },
        [](void *p) { layout_depth.set((int)(uintptr_t)p); });
    struct LayoutDepthGuard {
        int saved; tt::UnwindUndo &u;
        LayoutDepthGuard(int s, tt::UnwindUndo &uu) : saved(s), u(uu) { layout_depth.set(s + 1); }
        ~LayoutDepthGuard() { u.back(); layout_depth.set(saved); }
    } ldg(saved_ldepth, ldepth_undo);
    int sk = ctl_lib_syskind(this);
    uint32_t ptr_sz = (sk == 3 /* SYS_WIN64 */) ? 8u : 4u;
    int depth = 0;
    uint32_t b_vft = 0, b_slots = 0;
    if (have_impl && (my_kind == 3 /* TKIND_INTERFACE */ || my_kind == 4 /* TKIND_DISPATCH */)) {
        ITypeInfo *base_ti = nullptr;
        if (ti_view.GetRefTypeInfo(impl0, &base_ti) >= 0 && base_ti) {
            tt::UnwindUndo bti_undo(static_cast<void *>(base_ti), [](void *p) { tt::com_release_safe(static_cast<ITypeInfo *>(p)); });
            if (tt_probe_com_iface(base_ti, 3, true)) {
                ICreateTypeInfo_ *base_cti = nullptr;
                bool local = false;
                HRESULT qhr;
                GUID giid = IID_ICreateTypeInfo_;
                { tt::AppCall app; qhr = base_ti->QueryInterface(giid, (void **)&base_cti); }
                if (qhr >= 0 && base_cti) {
                    CreateTypeInfo2Impl *bimpl = nullptr;
                    CreateTypeLib2Impl *lib = nullptr;
                    {
                        tt::SysvScopedLock l(lock);
                        lib = owner;
                        if (lib && !lib->try_addref()) lib = nullptr;
                    }
                    if (lib) {
                        {
                            tt::SysvScopedLock ll(lib->lock);
                            for (auto *x : lib->types) {
                                if (static_cast<ICreateTypeInfo_ *>(x) == base_cti) {
                                    local = true;
                                    if (x != this) { bimpl = x; bimpl->pin_ref_sysv(); }
                                    break;
                                }
                            }
                        }
                        lib->Release();
                    }
                    {
                        tt::UnwindUndo bimpl_hold(static_cast<void *>(bimpl), [](void *p) { if (p) static_cast<CreateTypeInfo2Impl *>(p)->release_sysv(); });
                        tt::com_release_safe(base_cti);
                        bimpl_hold.end();
                    }
                    if (bimpl) {
                        local = true;
                        tt::UnwindUndo bimpl_undo(static_cast<void *>(bimpl), [](void *p) { static_cast<CreateTypeInfo2Impl *>(p)->release_sysv(); });
                        bimpl->ensure_layout(rec_depth + 1);
                        {
                            tt::SysvScopedLock bl(bimpl->lock);
                            depth = bimpl->inherit_depth + 1;
                            b_vft = bimpl->cb_size_vft;
                            b_slots = bimpl->base_vft_slots + (uint32_t)bimpl->funcs.size();
                        }
                        bimpl_undo.end();
                        bimpl->release_sysv();
                    }
                }
                if (!local && tt_probe_com_slots(base_ti, { 3, 19 })) {
                    TYPEATTR *bta = nullptr;
                    HRESULT ghr;
                    { tt::AppCall app; ghr = base_ti->GetTypeAttr(&bta); }
                    if (ghr >= 0 && bta) {
                        if (tt_mem_readable(bta, sizeof(TYPEATTR))) {
                            static const GUID iid_unk  = { 0x00000000, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
                            static const GUID iid_disp = { 0x00020400, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };
                            if (bta->guid == iid_unk) { depth = 1; b_slots = 3; b_vft = 3 * ptr_sz; }
                            else if (bta->guid == iid_disp) { depth = 2; b_slots = 7; b_vft = 7 * ptr_sz; }
                            else { depth = 1; b_slots = bta->cbSizeVft / ptr_sz; b_vft = b_slots * ptr_sz; }
                        }
                        { tt::AppCall app; base_ti->ReleaseTypeAttr(bta); }
                    }
                }
            }
            bti_undo.end();
            tt::com_release_safe(base_ti);
        }
    }
    /* Lay out TKIND_RECORD / TKIND_UNION VAR_PERINSTANCE offsets off-lock (ICreateTypeInfo::LayOut ignores caller oInst) */
    tt::BoxVec<ULONG> new_oInst_b;
    bool laid_out_vars = false;
    if (my_kind == 1 /* TKIND_RECORD */ || my_kind == 7 /* TKIND_UNION */) {
        if (!new_oInst_b.v || !tt::try_vec_grow(*new_oInst_b.v, var_snap_b.v->size())) return;
        new_oInst_b.v->assign(var_snap_b.v->size(), 0);
        if (my_kind == 1 /* TKIND_RECORD */) {
            ULONG off = 0;
            for (size_t i = 0; i < var_snap_b.v->size(); i++) {
                if ((*var_snap_b.v)[i].first != 0 /* VAR_PERINSTANCE */) continue;
                ULONG fsz = 0; WORD fal = 1;
                ctl_td_layout(&ti_view, sk, (*var_snap_b.v)[i].second, &fsz, &fal);
                if (fal < 1) fal = 1;
                if (ti_align > 0 && fal > ti_align) fal = ti_align;
                off = (off + fal - 1u) & ~(ULONG)(fal - 1u);
                (*new_oInst_b.v)[i] = off;
                off += fsz;
            }
        }
        laid_out_vars = true;
    }
    tt::SysvScopedLock l(lock);
    if (layout_gen != snap_gen) return; /* concurrent/re-entrant mutation: stay dirty */
    inherit_depth = depth;
    base_vft_slots = b_slots;
    int32_t base_id = 0x60000000 + (depth << 16);
    int32_t next_id = (int32_t)funcs.size();
    for (size_t i = 0; i < funcs.size(); i++) {
        if (funcs[i].memid != -1) continue;
        auto used = [&](int32_t id) {
            for (const auto &g : funcs) if (g.memid == id) return true;
            return false;
        };
        int32_t cand = base_id + (int32_t)i;
        if (used(cand)) {
            while (used(base_id + next_id)) next_id++;
            cand = base_id + next_id++;
        }
        funcs[i].memid = cand;
    }
    uint32_t max_vft = b_vft;
    for (size_t i = 0; i < funcs.size(); i++) {
        if (tkind == 3 /* TKIND_INTERFACE */ && !funcs[i].explicit_oVft)
            funcs[i].oVft = (SHORT)(b_vft + (uint32_t)i * ptr_sz);
        if (tkind == 3 /* TKIND_INTERFACE */) {
            uint32_t end = (uint32_t)(uint16_t)funcs[i].oVft + ptr_sz;
            if (end > max_vft) max_vft = end;
        }
    }
    cb_size_vft = (tkind == 3 /* TKIND_INTERFACE */) ? (WORD)max_vft : 0;
    if (laid_out_vars) {
        for (size_t i = 0; i < vars.size(); i++) {
            if (vars[i].varkind == 0 /* VAR_PERINSTANCE */) vars[i].oInst = (*new_oInst_b.v)[i];
        }
    }
    layout_dirty = false;
}

static int ctl_lib_syskind(CreateTypeInfo2Impl *ti)
{
    CreateTypeLib2Impl *lib = nullptr;
    {
        tt::SysvScopedLock l(ti->lock);
        lib = ti->owner;
        if (lib && !lib->try_addref()) lib = nullptr;
    }
    if (!lib) return 1 /* SYS_WIN32 */;
    int sk = 1;
    { tt::SysvScopedLock ll(lib->lock); sk = lib->syskind; }
    lib->Release();
    return sk;
}

static HRESULT ctl_init_doc_outs(BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile)
{
    if ((pName && !tt_mem_writable(pName, sizeof(*pName))) ||
        (pDoc && !tt_mem_writable(pDoc, sizeof(*pDoc))) ||
        (pHelp && !tt_mem_writable(pHelp, sizeof(*pHelp))) ||
        (pHelpFile && !tt_mem_writable(pHelpFile, sizeof(*pHelpFile))))
        return E_POINTER;
    if (pName && !tt_poke_zero(pName, sizeof(*pName))) return E_POINTER;
    if (pDoc && !tt_poke_zero(pDoc, sizeof(*pDoc))) return E_POINTER;
    if (pHelp && !tt_poke_zero(pHelp, sizeof(*pHelp))) return E_POINTER;
    if (pHelpFile && !tt_poke_zero(pHelpFile, sizeof(*pHelpFile))) return E_POINTER;
    return S_OK;
}
static HRESULT ctl_publish_doc(const std::basic_string<WCHAR> &nm, const std::basic_string<WCHAR> &dc,
                               DWORD hc, const std::basic_string<WCHAR> &hf,
                               BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile)
{
    BSTR bName = nullptr, bDoc = nullptr, bHelpFile = nullptr;
    if (pName && !nm.empty()) {
        bName = tt_SysAllocString(nm.c_str());
        if (!bName) return E_OUTOFMEMORY;
    }
    if (pDoc && !dc.empty()) {
        bDoc = tt_SysAllocString(dc.c_str());
        if (!bDoc) { tt_SysFreeString(bName); return E_OUTOFMEMORY; }
    }
    if (pHelpFile && !hf.empty()) {
        bHelpFile = tt_SysAllocString(hf.c_str());
        if (!bHelpFile) { tt_SysFreeString(bName); tt_SysFreeString(bDoc); return E_OUTOFMEMORY; }
    }
    bool ok = true, wrote_name = false, wrote_doc = false;
    if (pHelp && !tt_probe_poke_copy(pHelp, &hc, sizeof(hc))) ok = false;
    if (ok && pName && bName) {
        if (tt_probe_poke_copy(pName, &bName, sizeof(bName))) wrote_name = true;
        else ok = false;
    }
    if (ok && pDoc && bDoc) {
        if (tt_probe_poke_copy(pDoc, &bDoc, sizeof(bDoc))) wrote_doc = true;
        else ok = false;
    }
    if (ok && pHelpFile && bHelpFile && !tt_probe_poke_copy(pHelpFile, &bHelpFile, sizeof(bHelpFile)))
        ok = false;
    if (!ok) {
        BSTR nb = nullptr;
        DWORD z = 0;
        if (wrote_name) tt_probe_poke_copy(pName, &nb, sizeof(nb));
        if (wrote_doc) tt_probe_poke_copy(pDoc, &nb, sizeof(nb));
        if (pHelp) tt_probe_poke_copy(pHelp, &z, sizeof(z));
        tt_SysFreeString(bName);
        tt_SysFreeString(bDoc);
        tt_SysFreeString(bHelpFile);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI CreateTypeInfoView::GetDocumentation(MEMBERID memid, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile)
{
    HRESULT ihr = ctl_init_doc_outs(pName, pDoc, pHelp, pHelpFile);
    if (ihr < 0) return ihr;
    CreateTypeLib2Impl *lib = nullptr;
    std::basic_string<WCHAR> nm, dc, hf;
    DWORD hc = 0;
    bool found = false, oom = false;
    {
        tt::SysvScopedLock l(parent->lock);
        lib = parent->owner;
        if (lib && !lib->try_addref()) lib = nullptr;
        if (memid == -1) {
            if ((pName && !ctl_copy_wstr(nm, parent->name)) ||
                (pDoc && !ctl_copy_wstr(dc, parent->doc)))
                oom = true;
            else { hc = parent->helpctx; found = true; }
        } else {
            for (const auto &f : parent->funcs) {
                if (f.memid == memid) {
                    if ((pName && !ctl_copy_wstr(nm, f.name)) ||
                        (pDoc && !ctl_copy_wstr(dc, f.doc)))
                        oom = true;
                    else { hc = f.helpctx; found = true; }
                    break;
                }
            }
            if (!found && !oom) {
                for (const auto &v : parent->vars) {
                    if (v.memid == memid) {
                        if ((pName && !ctl_copy_wstr(nm, v.name)) ||
                            (pDoc && !ctl_copy_wstr(dc, v.doc)))
                            oom = true;
                        else { hc = v.helpctx; found = true; }
                        break;
                    }
                }
            }
        }
    }
    if (lib) {
        if (found && !oom && pHelpFile) {
            tt::SysvScopedLock ll(lib->lock);
            if (!ctl_copy_wstr(hf, lib->helpfile)) oom = true;
        }
        lib->Release();
    }
    if (oom) return E_OUTOFMEMORY;
    if (!found) return (HRESULT)0x8002802B;
    return ctl_publish_doc(nm, dc, hc, hf, pName, pDoc, pHelp, pHelpFile);
}
/* Wrapper for external ITypeInfo imported into a cross-bitness CreateTypeLib2 so GetTypeAttr/GetFuncDesc report target syskind pointer layout */
struct CtlScaledTypeInfo final : ITypeInfo {
    LONG refs = 1;
    ITypeInfo *inner;
    int target_syskind;
    CtlScaledTypeInfo(ITypeInfo *ti, int sk) : inner(ti), target_syskind(sk) {}
    ~CtlScaledTypeInfo() = default;
    [[gnu::noinline, gnu::cold]] static void destroy(void *p)
    {
        auto *self = static_cast<CtlScaledTypeInfo *>(p);
        if (!self || tt_unwind_ending) return;
        {
            tt::UnwindUndo rearm(self, destroy);
            if (ITypeInfo *in = self->inner) {
                self->inner = nullptr;
                tt::com_release_safe(in);
            }
            rearm.end();
        }
        delete self;
    }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        if (!tt::com_clear(out)) return E_POINTER;
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (g == IID_IUnknown || g == IID_ITypeInfo_ext)
            return tt::com_publish(out, static_cast<ITypeInfo *>(this), this);
        if (!tt_probe_com_slots(inner, { 0 }, false)) return E_NOINTERFACE;
        tt::AppCall app;
        return inner->QueryInterface(iid, out);
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) TT_COM_COLD(destroy(this));
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ITypeInfo *>(this));
        if (!tt_probe_com_slots(inner, { 3 }, false)) return E_FAIL;
        HRESULT hr;
        { tt::AppCall app; hr = inner->GetTypeAttr(out); }
        if (hr < 0) return hr;
        TYPEATTR *a = nullptr;
        if (!tt_peek_copy(&a, out, sizeof(a)) || !a) return hr;
        if (!tt_mem_readable(a, sizeof(TYPEATTR))) { tt_poke_zero(out, sizeof(*out)); return E_POINTER; }
        ULONG ptr_sz = (target_syskind == 3 /* SYS_WIN64 */) ? 8u : 4u;
        if ((a->typekind == 3 /* TKIND_INTERFACE */ || a->typekind == 4 /* TKIND_DISPATCH */ || a->typekind == 5 /* TKIND_COCLASS */) &&
            tt_mem_writable(a, sizeof(TYPEATTR))) {
            a->cbSizeInstance = ptr_sz;
            if (a->cbSizeVft) a->cbSizeVft = (WORD)((a->cbSizeVft / (WORD)sizeof(void *)) * (WORD)ptr_sz);
        }
        return hr;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **out) override { if (!tt_probe_com_slots(inner, { 4 }, false)) return E_FAIL; tt::AppCall app; return inner->GetTypeComp(out); }
    HRESULT WINAPI GetFuncDesc(UINT i, FUNCDESC **out) override
    {
        if (!out) return E_INVALIDARG;
        if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
        tt::SelfPin<tt::IUnknown> self_pin(static_cast<ITypeInfo *>(this));
        if (!tt_probe_com_slots(inner, { 5 }, false)) return E_FAIL;
        HRESULT hr;
        { tt::AppCall app; hr = inner->GetFuncDesc(i, out); }
        if (hr < 0) return hr;
        FUNCDESC *fd = nullptr;
        if (!tt_peek_copy(&fd, out, sizeof(fd)) || !fd) return hr;
        if (!tt_mem_readable(fd, sizeof(FUNCDESC))) { tt_poke_zero(out, sizeof(*out)); return E_POINTER; }
        if (fd->oVft > 0 && tt_mem_writable(fd, sizeof(FUNCDESC))) {
            USHORT ptr_sz = (target_syskind == 3 /* SYS_WIN64 */) ? 8u : 4u;
            fd->oVft = (SHORT)(((USHORT)fd->oVft / (USHORT)sizeof(void *)) * ptr_sz);
        }
        return hr;
    }
    HRESULT WINAPI TT_NOSP GetVarDesc(UINT i, VARDESC **out) override { if (!tt_probe_com_slots(inner, { 6 }, false)) return E_FAIL; tt::AppCall app; return inner->GetVarDesc(i, out); }
    HRESULT WINAPI TT_NOSP GetNames(MEMBERID id, BSTR *n, UINT m, UINT *c) override { if (!tt_probe_com_slots(inner, { 7 }, false)) return E_FAIL; tt::AppCall app; return inner->GetNames(id, n, m, c); }
    HRESULT WINAPI TT_NOSP GetRefTypeOfImplType(UINT i, HREFTYPE *h) override { if (!tt_probe_com_slots(inner, { 8 }, false)) return E_FAIL; tt::AppCall app; return inner->GetRefTypeOfImplType(i, h); }
    HRESULT WINAPI TT_NOSP GetImplTypeFlags(UINT i, INT *f) override { if (!tt_probe_com_slots(inner, { 9 }, false)) return E_FAIL; tt::AppCall app; return inner->GetImplTypeFlags(i, f); }
    HRESULT WINAPI GetIDsOfNames(WCHAR **n, UINT c, MEMBERID *id) override { if (!tt_probe_com_slots(inner, { 10 }, false)) return E_FAIL; tt::AppCall app; return inner->GetIDsOfNames(n, c, id); }
    HRESULT WINAPI TT_NOSP Invoke(void *p, MEMBERID id, WORD f, DISPPARAMS *dp, VARIANT *r, EXCEPINFO *e, UINT *ae) override { if (!tt_probe_com_slots(inner, { 11 }, false)) return E_FAIL; tt::AppCall app; return inner->Invoke(p, id, f, dp, r, e, ae); }
    HRESULT WINAPI TT_NOSP GetDocumentation(MEMBERID id, BSTR *n, BSTR *d, DWORD *hc, BSTR *hf) override { if (!tt_probe_com_slots(inner, { 12 }, false)) return E_FAIL; tt::AppCall app; return inner->GetDocumentation(id, n, d, hc, hf); }
    HRESULT WINAPI TT_NOSP GetDllEntry(MEMBERID id, int k, BSTR *dn, BSTR *nm, WORD *o) override { if (!tt_probe_com_slots(inner, { 13 }, false)) return E_FAIL; tt::AppCall app; return inner->GetDllEntry(id, k, dn, nm, o); }
    HRESULT WINAPI TT_NOSP GetRefTypeInfo(HREFTYPE h, ITypeInfo **out) override { if (!tt_probe_com_slots(inner, { 14 }, false)) return E_FAIL; tt::AppCall app; return inner->GetRefTypeInfo(h, out); }
    HRESULT WINAPI TT_NOSP AddressOfMember(MEMBERID id, int k, void **p) override { if (!tt_probe_com_slots(inner, { 15 }, false)) return E_FAIL; tt::AppCall app; return inner->AddressOfMember(id, k, p); }
    HRESULT WINAPI TT_NOSP CreateInstance(tt::IUnknown *o, const GUID &iid, void **p) override
    {
        GUID g{};
        if (!tt_probe_read_guid(tt_refiid_ptr(iid), &g)) return E_INVALIDARG;
        if (!tt_probe_com_slots(inner, { 16 }, false)) return E_FAIL;
        tt::AppCall app;
        return inner->CreateInstance(o, iid, p);
    }
    HRESULT WINAPI TT_NOSP GetMops(MEMBERID id, BSTR *s) override { if (!tt_probe_com_slots(inner, { 17 }, false)) return E_FAIL; tt::AppCall app; return inner->GetMops(id, s); }
    HRESULT WINAPI TT_NOSP GetContainingTypeLib(ITypeLib **tl, UINT *i) override { if (!tt_probe_com_slots(inner, { 18 }, false)) return E_FAIL; tt::AppCall app; return inner->GetContainingTypeLib(tl, i); }
    void WINAPI TT_NOSP ReleaseTypeAttr(TYPEATTR *p) override { if (!tt_probe_com_slots(inner, { 19 }, false)) return; tt::AppCall app; inner->ReleaseTypeAttr(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override { if (!tt_probe_com_slots(inner, { 20 }, false)) return; tt::AppCall app; inner->ReleaseFuncDesc(p); }
    void WINAPI ReleaseVarDesc(VARDESC *p) override { if (!tt_probe_com_slots(inner, { 21 }, false)) return; tt::AppCall app; inner->ReleaseVarDesc(p); }
};

HRESULT WINAPI CreateTypeInfoView::GetRefTypeInfo(HREFTYPE href, ITypeInfo **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    CreateTypeLib2Impl *lib = nullptr;
    WORD flags = 0;
    {
        tt::SysvScopedLock l(parent->lock);
        lib = parent->owner;
        if (lib && !lib->try_addref()) lib = nullptr;
        flags = parent->flags;
    }
    if (href == (HREFTYPE)-2 && (flags & 0x40 /* TYPEFLAG_FDUAL */)) {
        if (lib) lib->Release();
        return tt::com_publish(out, static_cast<ITypeInfo *>(disp_view ? &parent->ti_view : &parent->dual_view), parent);
    }
    if (!lib) return (HRESULT)0x8002802B;
    HRESULT hr = (HRESULT)0x8002802B;
    if (!(href & 1u)) {
        HREFTYPE o = href & ~3u;
        CreateTypeInfo2Impl *target = nullptr;
        {
            tt::SysvScopedLock ll(lib->lock);
            if ((o % 0x64u) == 0 && (o / 0x64u) < lib->types.size()) {
                target = lib->types[o / 0x64u];
                target->pin_ref_sysv();
            }
        }
        if (target) {
            hr = target->QueryInterface(IID_ITypeInfo_ext, (void **)out);
            target->release_sysv();
        }
    } else {
        HREFTYPE o = href & ~3u;
        ITypeInfo *ext = nullptr;
        int target_sk = 0;
        {
            tt::SysvScopedLock ll(lib->lock);
            target_sk = lib->syskind;
            if ((o % 12u) == 0 && (o / 12u) < lib->imp_entries.size()) ext = lib->imp_entries[o / 12u].ti;
        }
        if (ext) {
            if (!tt::com_addref_safe(ext)) {
                hr = E_FAIL;
            } else {
                bool cross = (sizeof(void *) == 8 && target_sk == 1 /* SYS_WIN32 */) ||
                             (sizeof(void *) == 4 && target_sk == 3 /* SYS_WIN64 */);
                if (cross) {
                    CtlScaledTypeInfo *w = new (std::nothrow) CtlScaledTypeInfo(ext, target_sk);
                    if (w) {
                        hr = tt::com_publish_owned(out, static_cast<ITypeInfo *>(w), w);
                    } else {
                        tt::com_release_safe(ext);
                        hr = E_OUTOFMEMORY;
                    }
                } else {
                    hr = tt::com_publish_guest_owned(out, ext);
                }
            }
        }
    }
    lib->Release();
    return hr;
}
HRESULT WINAPI TT_NOSP CreateTypeInfoView::GetContainingTypeLib(ITypeLib **out, UINT *idx)
{
    if ((out && !tt_mem_writable(out, sizeof(*out))) || (idx && !tt_mem_writable(idx, sizeof(*idx))))
        return E_POINTER;
    if (out && !tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    if (idx && !oa_poke_u32(idx, 0u)) return E_POINTER;
    CreateTypeLib2Impl *lib = nullptr;
    {
        tt::ScopedLock l(parent->lock);
        lib = parent->owner;
        if (lib && !lib->try_addref()) lib = nullptr;
    }
    if (!lib) return (HRESULT)0x8002802B;
    if (idx) {
        UINT found_idx = 0;
        {
            tt::ScopedLock ll(lib->lock);
            for (size_t i = 0; i < lib->types.size(); i++) {
                if (lib->types[i] == parent) { found_idx = (UINT)i; break; }
            }
        }
        if (!tt_probe_poke_copy(idx, &found_idx, sizeof(found_idx))) {
            lib->Release();
            return E_POINTER;
        }
    }
    HRESULT hr = out ? lib->QueryInterface(IID_ITypeLib_ext, (void **)out) : S_OK;
    lib->Release();
    return hr;
}

HRESULT WINAPI TT_NOSP CreateTypeLibView::QueryInterface(const GUID &iid, void **out) { return parent->QueryInterface(iid, out); }
ULONG WINAPI CreateTypeLibView::AddRef() { return parent->AddRef(); }
ULONG WINAPI CreateTypeLibView::Release() { return parent->Release(); }
UINT WINAPI CreateTypeLibView::GetTypeInfoCount()
{
    tt::ScopedLock l(parent->lock);
    return (UINT)parent->types.size();
}
HRESULT WINAPI TT_NOSP CreateTypeLibView::GetTypeInfo(UINT index, ITypeInfo **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    CreateTypeInfo2Impl *t = nullptr;
    {
        tt::ScopedLock l(parent->lock);
        if (index >= parent->types.size()) return (HRESULT)0x8002802B;
        t = parent->types[index];
        t->pin_ref();
    }
    HRESULT hr = t->QueryInterface(IID_ITypeInfo_ext, (void **)out);
    t->Release();
    return hr;
}
HRESULT WINAPI TT_NOSP CreateTypeLibView::GetTypeInfoType(UINT index, int *out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_mem_writable(out, sizeof(*out))) return E_POINTER;
    int k;
    {
        tt::ScopedLock l(parent->lock);
        if (index >= parent->types.size()) return (HRESULT)0x8002802B;
        k = parent->types[index]->tkind;
    }
    return tt_probe_poke_copy(out, &k, sizeof(k)) ? S_OK : E_POINTER;
}
HRESULT WINAPI TT_NOSP CreateTypeLibView::GetTypeInfoOfGuid(const GUID &g, ITypeInfo **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    const GUID *pg = tt_refiid_ptr(g);
    if (!pg) return E_INVALIDARG;
    GUID key{};
    if (!tt_probe_peek_copy(&key, pg, sizeof(key))) return E_POINTER;
    CreateTypeInfo2Impl *t = nullptr;
    {
        tt::ScopedLock l(parent->lock);
        for (auto *x : parent->types) {
            tt::ScopedLock tl(x->lock);
            if (x->guid == key) { x->pin_ref_locked(); t = x; break; }
        }
    }
    if (!t) return (HRESULT)0x8002802B;
    HRESULT hr = t->QueryInterface(IID_ITypeInfo_ext, (void **)out);
    t->Release();
    return hr;
}
HRESULT WINAPI CreateTypeLibView::GetLibAttr(TLIBATTR **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt_poke_zero(out, sizeof(*out))) return E_POINTER;
    TLIBATTR *la = (TLIBATTR *)tt_heap_alloc(sizeof(TLIBATTR), true);
    if (!la) return E_OUTOFMEMORY;
    {
        tt::SysvScopedLock l(parent->lock);
        la->guid = parent->guid;
        la->lcid = parent->lcid;
        la->syskind = parent->syskind;
        la->wMajorVerNum = parent->major;
        la->wMinorVerNum = parent->minor;
        la->wLibFlags = parent->libflags;
    }
    if (!tt_probe_poke_copy(out, &la, sizeof(la))) {
        tt_heap_free(la);
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI CreateTypeLibView::GetDocumentation(INT index, BSTR *pName, BSTR *pDoc, DWORD *pHelp, BSTR *pHelpFile)
{
    HRESULT ihr = ctl_init_doc_outs(pName, pDoc, pHelp, pHelpFile);
    if (ihr < 0) return ihr;
    std::basic_string<WCHAR> nm, dc, hf;
    DWORD hc = 0;
    bool oom = false;
    {
        tt::SysvScopedLock l(parent->lock);
        if (pHelpFile && !ctl_copy_wstr(hf, parent->helpfile)) {
            oom = true;
        } else if (index == -1) {
            if ((pName && !ctl_copy_wstr(nm, parent->name)) ||
                (pDoc && !ctl_copy_wstr(dc, parent->doc)))
                oom = true;
            else
                hc = parent->helpctx;
        } else if (index >= 0 && (size_t)index < parent->types.size()) {
            CreateTypeInfo2Impl *t = parent->types[(size_t)index];
            tt::SysvScopedLock tl(t->lock);
            if ((pName && !ctl_copy_wstr(nm, t->name)) ||
                (pDoc && !ctl_copy_wstr(dc, t->doc)))
                oom = true;
            else
                hc = t->helpctx;
        } else {
            return (HRESULT)0x8002802B;
        }
    }
    if (oom) return E_OUTOFMEMORY;
    return ctl_publish_doc(nm, dc, hc, hf, pName, pDoc, pHelp, pHelpFile);
}
HRESULT WINAPI CreateTypeLibView::IsName(WCHAR *szNameBuf, ULONG, BOOL *pfName)
{
    if (!pfName) return E_INVALIDARG;
    BOOL no = FALSE;
    if (!tt_probe_poke_copy(pfName, &no, sizeof(no))) return E_POINTER;
    if (!szNameBuf) return E_INVALIDARG;
    std::u16string want;
    bool oom = false;
    if (!tt_peek_guest_wstr(szNameBuf, want, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    const WCHAR *want_p = reinterpret_cast<const WCHAR *>(want.c_str());
    std::basic_string<WCHAR> matched;
    bool found = false;
    {
        tt::SysvScopedLock l(parent->lock);
        if (ctl_ieq_wstr(parent->name, want_p)) {
            if (!ctl_copy_wstr(matched, parent->name)) oom = true;
            else found = true;
        }
        for (size_t i = 0; !found && !oom && i < parent->types.size(); ++i) {
            CreateTypeInfo2Impl *t = parent->types[i];
            tt::SysvScopedLock tl(t->lock);
            const std::basic_string<WCHAR> *hit = nullptr;
            if (ctl_ieq_wstr(t->name, want_p)) hit = &t->name;
            for (const auto &f : t->funcs) {
                if (!hit && ctl_ieq_wstr(f.name, want_p)) { hit = &f.name; break; }
            }
            for (const auto &v : t->vars) {
                if (!hit && ctl_ieq_wstr(v.name, want_p)) { hit = &v.name; break; }
            }
            if (hit) {
                if (!ctl_copy_wstr(matched, *hit)) oom = true;
                else found = true;
            }
        }
    }
    if (oom) return E_OUTOFMEMORY;
    if (found) {
        size_t chars = 0, bytes = 0;
        if (tt::checked_add(matched.size(), (size_t)1, &chars) &&
            tt::checked_mul(chars, sizeof(WCHAR), &bytes)) {
            /* Best-effort canonical-case writeback (caller may pass a read-only literal) */
            (void)tt_probe_poke_copy(szNameBuf, matched.c_str(), bytes);
        }
        BOOL yes = TRUE;
        if (!tt_probe_poke_copy(pfName, &yes, sizeof(yes))) return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI CreateTypeLibView::FindName(WCHAR *szNameBuf, ULONG, ITypeInfo **ppTInfo, MEMBERID *rgMemId, USHORT *pcFound)
{
    if (!szNameBuf || !ppTInfo || !rgMemId || !pcFound) return E_INVALIDARG;
    USHORT cap = 0, zero = 0;
    if (!tt_probe_peek_copy(&cap, pcFound, sizeof(cap)) ||
        !tt_probe_poke_copy(pcFound, &zero, sizeof(zero)))
        return E_POINTER;
    std::u16string want;
    bool oom = false;
    if (!tt_peek_guest_wstr(szNameBuf, want, false, &oom))
        return oom ? E_OUTOFMEMORY : E_INVALIDARG;
    if (cap == 0) return S_OK;
    if (!tt_probe_write_array(ppTInfo, cap, sizeof(ITypeInfo *)) ||
        !tt_probe_write_array(rgMemId, cap, sizeof(MEMBERID)))
        return E_POINTER;
    const WCHAR *want_p = reinterpret_cast<const WCHAR *>(want.c_str());
    std::vector<std::pair<CreateTypeInfo2Impl *, MEMBERID>> hits;
    {
        tt::SysvScopedLock l(parent->lock);
        for (CreateTypeInfo2Impl *t : parent->types) {
            if (hits.size() >= cap) break;
            tt::SysvScopedLock tl(t->lock);
            MEMBERID mid = (MEMBERID)-1;
            bool matched = ctl_ieq_wstr(t->name, want_p);
            if (!matched) {
                for (const auto &f : t->funcs) {
                    if (ctl_ieq_wstr(f.name, want_p)) { mid = f.memid; matched = true; break; }
                }
            }
            if (!matched) {
                for (const auto &v : t->vars) {
                    if (ctl_ieq_wstr(v.name, want_p)) { mid = v.memid; matched = true; break; }
                }
            }
            if (matched) {
                if (!tt::try_vec_grow(hits, hits.size() + 1u)) { oom = true; break; }
                t->pin_ref_locked();
                hits.push_back({ t, mid });
            }
        }
    }
    if (oom) {
        for (auto &h : hits) h.first->Release();
        return E_OUTOFMEMORY;
    }
    std::vector<ITypeInfo *> published;
    if (!tt::try_vec_grow(published, hits.size())) {
        for (auto &h : hits) h.first->Release();
        return E_OUTOFMEMORY;
    }
    USHORT got = 0;
    bool fault = false;
    for (auto &h : hits) {
        if (!fault) {
            ITypeInfo *ti = nullptr;
            if (h.first->QueryInterface(IID_ITypeInfo_ext, (void **)&ti) >= 0 && ti) {
                if (tt_probe_poke_copy(&rgMemId[got], &h.second, sizeof(h.second)) &&
                    tt_probe_poke_copy(&ppTInfo[got], &ti, sizeof(ti))) {
                    published.push_back(ti);
                    got++;
                } else {
                    ti->Release();
                    fault = true;
                }
            }
        }
        h.first->Release();
    }
    if (!fault && !tt_probe_poke_copy(pcFound, &got, sizeof(got)))
        fault = true;
    if (fault) {
        ITypeInfo *null_ti = nullptr;
        for (size_t i = 0; i < published.size(); ++i) {
            tt_probe_poke_copy(&ppTInfo[i], &null_ti, sizeof(null_ti));
            published[i]->Release();
        }
        return E_POINTER;
    }
    return S_OK;
}
HRESULT WINAPI CreateTypeLibView::GetCustData(const GUID &g, VARIANT *v)
{
    GUID key{};
    HRESULT bhr = ctl_begin_cust_get(g, v, &key);
    if (bhr < 0) return bhr;
    std::shared_ptr<CtlCustVar> snap;
    { tt::SysvScopedLock l(parent->lock); snap = ctl_find_cust_locked(parent->custdata, key); }
    return ctl_deliver_cust(std::move(snap), v);
}
HRESULT WINAPI CreateTypeLibView::GetAllCustData(CUSTDATA *p)
{
    if (!p) return E_INVALIDARG;
    if (!tt_mem_writable(p, sizeof(*p))) return E_POINTER;
    CustSnapGuard snap;
    if (!snap.v) return E_OUTOFMEMORY;
    bool ok = false;
    { tt::SysvScopedLock l(parent->lock); ok = ctl_copy_cust_locked(*snap.v, parent->custdata); }
    if (!ok) return E_OUTOFMEMORY;
    return ctl_deliver_all_cust(*snap.v, p);
}

static constexpr GUID IID_ITypeComp_ext = { 0x00020403, 0, 0, { 0xC0, 0, 0, 0, 0, 0, 0, 0x46 } };

struct LiveTypeComp final : ITypeComp {
    LONG refs = 1;
    ITypeInfo *ti = nullptr;
    CreateTypeLib2Impl *lib = nullptr;
    explicit LiveTypeComp(ITypeInfo *t) : ti(t) { if (ti) ti->AddRef(); }
    explicit LiveTypeComp(CreateTypeLib2Impl *l) : lib(l) { if (lib) lib->AddRef(); }
    ~LiveTypeComp() { if (ti) ti->Release(); if (lib) lib->Release(); }
    HRESULT WINAPI TT_NOSP QueryInterface(const GUID &iid, void **out) override
    {
        GUID g{};
        if (!tt_com_qi_begin(tt_refiid_ptr(iid), out, &g)) return E_POINTER;
        if (g == IID_IUnknown || g == IID_ITypeComp_ext)
            return tt::com_publish(out, static_cast<ITypeComp *>(this), this);
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override { LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL); if (!r) TT_COM_DELETE_THIS(); return (ULONG)r; }
    HRESULT WINAPI Bind(WCHAR *szName, ULONG lHashVal, WORD wFlags, ITypeInfo **ppTInfo, int *pDescKind, BINDPTR *pBindPtr) override
    {
        if (!szName || !ppTInfo || !pDescKind || !pBindPtr) return E_INVALIDARG;
        if (!tt_mem_writable(ppTInfo, sizeof(*ppTInfo)) ||
            !tt_mem_writable(pDescKind, sizeof(*pDescKind)) ||
            !tt_mem_writable(pBindPtr, sizeof(*pBindPtr)))
            return E_POINTER;
        if (!tt::com_clear(ppTInfo) || !oa_poke_u32(pDescKind, 0u) || !tt_poke_zero(pBindPtr, sizeof(*pBindPtr)))
            return E_POINTER;
        size_t want_len = 0, want_chars = 0, want_bytes = 0;
        if (!tt_peek_len(szName, &want_len)) return E_INVALIDARG;
        if (!tt::checked_add(want_len, (size_t)1, &want_chars) ||
            !tt::checked_mul(want_chars, sizeof(WCHAR), &want_bytes))
            return E_OUTOFMEMORY;
        WCHAR *want_buf = (WCHAR *)tt_heap_alloc(want_bytes, false);
        if (!want_buf) return E_OUTOFMEMORY;
        GuestHeapGuard want_guard(want_buf);
        if (want_len && !tt_peek_copy(want_buf, szName, want_len * sizeof(WCHAR))) return E_INVALIDARG;
        want_buf[want_len] = 0;
        if (lib) {
            std::vector<CreateTypeInfo2Impl *> mods;
            bool oom = false;
            {
                tt::SysvScopedLock l(lib->lock);
                if (!tt::try_vec_grow(mods, lib->types.size())) {
                    oom = true;
                } else {
                    for (CreateTypeInfo2Impl *t : lib->types) {
                        tt::SysvScopedLock tl(t->lock);
                        if (t->tkind == 0 /* TKIND_ENUM */ || t->tkind == 2 /* TKIND_MODULE */) {
                            t->pin_ref_locked();
                            mods.push_back(t);
                        }
                    }
                }
            }
            if (oom) return E_OUTOFMEMORY;
            HRESULT res = S_OK;
            int dk_cur = 0;
            for (CreateTypeInfo2Impl *t : mods) {
                ITypeComp *tc = nullptr;
                if (t->ti_view.GetTypeComp(&tc) >= 0 && tc) {
                    res = tc->Bind(want_buf, lHashVal, wFlags, ppTInfo, pDescKind, pBindPtr);
                    tc->Release();
                    if (res < 0) break;
                    if (!tt_probe_peek_copy(&dk_cur, pDescKind, sizeof(dk_cur))) { res = E_POINTER; break; }
                    if (dk_cur != 0) break;
                }
            }
            if (res >= 0 && dk_cur == 0) {
                for (CreateTypeInfo2Impl *t : mods) {
                    bool match = false;
                    { tt::SysvScopedLock tl(t->lock); match = !t->name.empty() && ctl_ieq_wstr(t->name, want_buf); }
                    if (match) {
                        ITypeComp *tc = nullptr;
                        if (t->ti_view.GetTypeComp(&tc) >= 0 && tc) {
                            int dk3 = 3; /* DESCKIND_TYPECOMP */
                            BINDPTR bp{};
                            bp.lptcomp = tc;
                            if (!tt_probe_poke_copy(pDescKind, &dk3, sizeof(dk3)) ||
                                !tt_probe_poke_copy(pBindPtr, &bp, sizeof(bp))) {
                                tt_poke_zero(pDescKind, sizeof(*pDescKind));
                                tc->Release();
                                res = E_POINTER;
                            }
                            break;
                        }
                    }
                }
            }
            for (CreateTypeInfo2Impl *t : mods) t->Release();
            return res;
        }
        TYPEATTR *ta = nullptr;
        HRESULT hr = ti->GetTypeAttr(&ta);
        if (hr < 0 || !ta) return hr < 0 ? hr : E_FAIL;
        UINT nf = ta->cFuncs, nv = ta->cVars, nimpl = ta->cImplTypes;
        int tk = ta->typekind;
        ti->ReleaseTypeAttr(ta);
        bool name_seen = false;
        for (UINT i = 0; i < nf; i++) {
            FUNCDESC *fd = nullptr;
            if (ti->GetFuncDesc(i, &fd) < 0 || !fd) continue;
            BSTR nm = nullptr;
            ti->GetDocumentation(fd->memid, &nm, nullptr, nullptr, nullptr);
            bool eq = nm && ctl_ieq_wstr_n(want_buf, want_len, nm);
            if (nm) tt_SysFreeString(nm);
            if (eq) {
                name_seen = true;
                if (!wFlags || (fd->invkind & wFlags)) {
                    int dk1 = 1; /* DESCKIND_FUNCDESC */
                    BINDPTR bp{};
                    bp.lpfuncdesc = fd;
                    ITypeInfo *out_ti = ti;
                    ti->AddRef();
                    if (!tt_probe_poke_copy(pDescKind, &dk1, sizeof(dk1)) ||
                        !tt_probe_poke_copy(pBindPtr, &bp, sizeof(bp)) ||
                        !tt_probe_poke_copy(ppTInfo, &out_ti, sizeof(out_ti))) {
                        tt_poke_zero(pDescKind, sizeof(*pDescKind));
                        tt_poke_zero(pBindPtr, sizeof(*pBindPtr));
                        ti->Release();
                        ti->ReleaseFuncDesc(fd);
                        return E_POINTER;
                    }
                    return S_OK;
                }
            }
            ti->ReleaseFuncDesc(fd);
        }
        for (UINT i = 0; i < nv; i++) {
            VARDESC *vd = nullptr;
            if (ti->GetVarDesc(i, &vd) < 0 || !vd) continue;
            BSTR nm = nullptr;
            ti->GetDocumentation(vd->memid, &nm, nullptr, nullptr, nullptr);
            bool eq = nm && ctl_ieq_wstr_n(want_buf, want_len, nm);
            if (nm) tt_SysFreeString(nm);
            if (eq) {
                int dk2 = 2; /* DESCKIND_VARDESC */
                BINDPTR bp{};
                bp.lpvardesc = vd;
                ITypeInfo *out_ti = ti;
                ti->AddRef();
                if (!tt_probe_poke_copy(pDescKind, &dk2, sizeof(dk2)) ||
                    !tt_probe_poke_copy(pBindPtr, &bp, sizeof(bp)) ||
                    !tt_probe_poke_copy(ppTInfo, &out_ti, sizeof(out_ti))) {
                    tt_poke_zero(pDescKind, sizeof(*pDescKind));
                    tt_poke_zero(pBindPtr, sizeof(*pBindPtr));
                    ti->Release();
                    ti->ReleaseVarDesc(vd);
                    return E_POINTER;
                }
                return S_OK;
            }
            ti->ReleaseVarDesc(vd);
        }
        if (name_seen) return (HRESULT)0x80028CA0; /* TYPE_E_TYPEMISMATCH */
        if (tk == 3 /* TKIND_INTERFACE */ && nimpl > 0) {
            static tt::FiberVal<int> bind_depth;
            tt_undo_left_below();
            if (bind_depth.get() < 16) {
                int saved_depth = 0;
                tt::UnwindUndo depth_undo(
                    [&] { return (void *)(uintptr_t)(saved_depth = bind_depth.get()); },
                    [](void *p) { bind_depth.set((int)(uintptr_t)p); });
                struct BindDepthGuard {
                    int saved; tt::UnwindUndo &u;
                    BindDepthGuard(int s, tt::UnwindUndo &uu) : saved(s), u(uu) { bind_depth.set(s + 1); }
                    ~BindDepthGuard() { u.back(); bind_depth.set(saved); }
                } dg(saved_depth, depth_undo);
                HREFTYPE href = 0;
                ITypeInfo *base_ti = nullptr;
                if (ti->GetRefTypeOfImplType(0, &href) >= 0 && ti->GetRefTypeInfo(href, &base_ti) >= 0 && base_ti) {
                    if (base_ti == ti) {
                        tt::com_release_safe(base_ti);
                    } else {
                        auto rel_unk = [](void *p) { tt::com_release_safe(static_cast<tt::IUnknown *>(p)); };
                        ITypeComp *base_tc = nullptr;
                        HRESULT bhr = E_FAIL;
                        tt::UnwindUndo tc_u(nullptr, rel_unk);
                        {
                            tt::UnwindUndo ti_u(base_ti, rel_unk);
                            if (tt_probe_com_slots(base_ti, { 4 })) { tt::AppCall app; bhr = base_ti->GetTypeComp(&base_tc); }
                            if (bhr >= 0 && base_tc) tc_u.held(base_tc);
                            ti_u.end();
                            tt::com_release_safe(base_ti);
                        }
                        if (bhr >= 0 && base_tc) {
                            if (tt_probe_com_slots(base_tc, { 3 })) {
                                tt::AppCall app;
                                bhr = base_tc->Bind(want_buf, lHashVal, wFlags, ppTInfo, pDescKind, pBindPtr);
                            } else {
                                bhr = E_FAIL;
                            }
                            tc_u.end();
                            tt::com_release_safe(base_tc);
                            return bhr;
                        }
                        tc_u.end();
                    }
                }
            }
        }
        return S_OK;
    }
    HRESULT WINAPI BindType(WCHAR *szName, ULONG, ITypeInfo **ppTInfo, ITypeComp **ppTComp) override
    {
        if (!szName || !ppTInfo || !ppTComp) return E_INVALIDARG;
        if (!tt_mem_writable(ppTInfo, sizeof(*ppTInfo)) || !tt_mem_writable(ppTComp, sizeof(*ppTComp)))
            return E_POINTER;
        if (!tt::com_clear(ppTInfo) || !tt::com_clear(ppTComp))
            return E_POINTER;
        std::basic_string<WCHAR> want;
        if (!ctl_read_wstr(szName, want)) return E_INVALIDARG;
        if (!lib) return S_OK;
        CreateTypeInfo2Impl *hit = nullptr;
        {
            tt::SysvScopedLock l(lib->lock);
            for (CreateTypeInfo2Impl *t : lib->types) {
                tt::SysvScopedLock tl(t->lock);
                if (!t->name.empty() && ctl_ieq_wstr(t->name, want.c_str())) { t->pin_ref_locked(); hit = t; break; }
            }
        }
        if (!hit) return S_OK;
        HRESULT hr = hit->QueryInterface(IID_ITypeInfo_ext, (void **)ppTInfo);
        hit->Release();
        return hr;
    }
};
static HRESULT make_ti_typecomp(ITypeInfo *ti, ITypeComp **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, static_cast<ITypeComp *>(new (std::nothrow) LiveTypeComp(ti)));
}
HRESULT WINAPI CreateTypeLibView::GetTypeComp(ITypeComp **out)
{
    if (!out) return E_INVALIDARG;
    if (!tt::com_clear(out)) return E_POINTER;
    return tt::com_publish_owned(out, static_cast<ITypeComp *>(new (std::nothrow) LiveTypeComp(parent)));
}

HRESULT WINAPI CreateTypeInfo2Impl::AddRefTypeInfo(ITypeInfo *pTInfo, HREFTYPE *phRefType)
{
    if (!pTInfo || !phRefType) return E_INVALIDARG;
    if (!tt_mem_writable(phRefType, sizeof(HREFTYPE))) return E_POINTER;
    if (!tt_probe_com_iface(pTInfo, 3, true)) return E_INVALIDARG;
    if (!tt_poke_zero(phRefType, sizeof(*phRefType))) return E_POINTER;
    CreateTypeLib2Impl *lib = nullptr;
    {
        tt::SysvScopedLock l(lock);
        lib = owner;
        if (lib && !lib->try_addref()) lib = nullptr;
    }
    if (!lib) return S_OK;
    tt::UnwindUndo lib_u(lib, [](void *p) { static_cast<CreateTypeLib2Impl *>(p)->Release(); });
    /* Check if pTInfo belongs to the same CreateTypeLib2 (via IID_ICreateTypeInfo_) */
    bool same_lib = false;
    HREFTYPE out_href = 0;
    ICreateTypeInfo_ *cti = nullptr;
    HRESULT qhr;
    GUID giid = IID_ICreateTypeInfo_;
    { tt::AppCall app; qhr = pTInfo->QueryInterface(giid, (void **)&cti); }
    if (qhr >= 0 && cti) {
        {
            tt::SysvScopedLock ll(lib->lock);
            for (size_t i = 0; i < lib->types.size(); i++) {
                if (static_cast<ICreateTypeInfo_ *>(lib->types[i]) == cti) {
                    out_href = (HREFTYPE)(i * 0x64u);
                    same_lib = true;
                    break;
                }
            }
        }
        tt::com_release_safe(cti);
    }
    if (!same_lib) {
        if (!tt_probe_com_slots(pTInfo, { 3, 18, 19 })) { lib_u.end(); lib->Release(); return E_INVALIDARG; }
        GUID libid = {}, type_guid = {};
        LCID lcid = 0; WORD maj = 0, min = 0;
        ITypeLib *other_tl = nullptr; UINT idx = 0;
        HRESULT gtl_hr;
        { tt::AppCall app; gtl_hr = pTInfo->GetContainingTypeLib(&other_tl, &idx); }
        if (gtl_hr >= 0 && other_tl) {
            tt::UnwindUndo otl_u(other_tl, [](void *p) { tt::com_release_safe(static_cast<ITypeLib *>(p)); });
            if (tt_probe_com_slots(other_tl, { 7, 12 })) {
                TLIBATTR *la = nullptr;
                HRESULT la_hr;
                { tt::AppCall app; la_hr = other_tl->GetLibAttr(&la); }
                if (la_hr >= 0 && la) {
                    if (tt_mem_readable(la, sizeof(TLIBATTR))) {
                        libid = la->guid; lcid = la->lcid; maj = la->wMajorVerNum; min = la->wMinorVerNum;
                    }
                    { tt::AppCall app; other_tl->ReleaseTLibAttr(la); }
                }
            }
            otl_u.end();
            tt::com_release_safe(other_tl);
        }
        TYPEATTR *ta = nullptr;
        HRESULT ta_hr;
        { tt::AppCall app; ta_hr = pTInfo->GetTypeAttr(&ta); }
        if (ta_hr >= 0 && ta) {
            if (tt_mem_readable(ta, sizeof(TYPEATTR))) type_guid = ta->guid;
            { tt::AppCall app; pTInfo->ReleaseTypeAttr(ta); }
        }
        { tt::AppCall app; pTInfo->AddRef(); }
        bool added = false, oom = false;
        {
            tt::SysvScopedLock ll(lib->lock);
            for (size_t i = 0; i < lib->imp_entries.size(); i++) {
                if (lib->imp_entries[i].ti == pTInfo) {
                    out_href = (HREFTYPE)((i * 12u) | 1u);
                    added = false;
                    goto done_imp;
                }
            }
            {
                uint32_t fidx = (uint32_t)lib->imp_files.size();
                for (size_t i = 0; i < lib->imp_files.size(); i++) {
                    if (lib->imp_files[i].libid == libid && lib->imp_files[i].lcid == lcid &&
                        lib->imp_files[i].maj == maj && lib->imp_files[i].min == min) {
                        fidx = (uint32_t)i;
                        break;
                    }
                }
                bool need_file = (fidx == lib->imp_files.size());
                if ((need_file && !tt::try_vec_grow(lib->imp_files, lib->imp_files.size() + 1)) ||
                    !tt::try_vec_grow(lib->imp_entries, lib->imp_entries.size() + 1)) {
                    oom = true;
                    goto done_imp;
                }
                if (need_file) lib->imp_files.push_back({ libid, lcid, maj, min });
                size_t eidx = lib->imp_entries.size();
                lib->imp_entries.push_back({ fidx, type_guid, pTInfo });
                out_href = (HREFTYPE)((eidx * 12u) | 1u);
                added = true;
            }
        done_imp:;
        }
        if (!added) { tt::AppCall app; pTInfo->Release(); }
        if (oom) {
            lib_u.end();
            lib->Release();
            return E_OUTOFMEMORY;
        }
    }
    lib_u.end();
    lib->Release();
    if (!tt_poke(phRefType, out_href)) return E_POINTER;
    return S_OK;
}

} // namespace

/* The desired size and the LP_* colour flags choose among the images of an icon or cursor file.
 * shortcut: the picture decoder takes a file's first image (as OleLoadPictureEx here), upgrade both together
 * when it learns to pick by size and depth. */
static WINAPI HRESULT tt_OleLoadPictureFileEx(VARIANT varFileName, DWORD xSizeDesired, DWORD ySizeDesired, DWORD dwFlags,
                                              IDispatch **lplpdispPicture)
{
    (void)xSizeDesired; (void)ySizeDesired; (void)dwFlags;
    if (!lplpdispPicture) return E_POINTER;
    return tt_OleLoadPictureFile(varFileName, lplpdispPicture);
}

static WINAPI HRESULT tt_CreateTypeLib2(int syskind, const WCHAR *szFile, ICreateTypeLib2_ **ppctlib)
{
    if (!szFile || !ppctlib) return E_INVALIDARG;
    if (!tt::com_clear(ppctlib)) return E_POINTER;
    std::basic_string<WCHAR> path;
    if (!ctl_read_wstr(szFile, path)) return E_INVALIDARG;
    CreateTypeLib2Impl *lib = new (std::nothrow) CreateTypeLib2Impl(syskind, path.c_str());
    HRESULT hr = tt::com_publish_owned(ppctlib, static_cast<ICreateTypeLib2_ *>(lib), lib);
    if (hr < 0) return hr;
    tt_set_last_error(0);
    return S_OK;
}

static WINAPI TT_NOSP HRESULT tt_CreateTypeLib(int syskind, const WCHAR *szFile, ICreateTypeLib_ **ppctlib)
{
    if (!szFile || !ppctlib) return E_INVALIDARG;
    if (!tt::com_clear(ppctlib)) return E_POINTER;
    ICreateTypeLib2_ *lib2 = nullptr;
    HRESULT hr = tt_CreateTypeLib2(syskind, szFile, &lib2);
    if (hr >= 0) hr = tt::com_publish_owned(ppctlib, static_cast<ICreateTypeLib_ *>(lib2), lib2);
    return hr;
}

TT_EXPORTS("oleaut32", oleaut32_ext,
    /* Date / UDATE / Names / Format (13) */
    TT_X(VarUdateFromDate), TT_X(VarDateFromUdate), TT_X(VarDateFromUdateEx),
    TT_X(VarMonthName), TT_X(VarWeekdayName), TT_X(GetAltMonthNames),
    TT_X(VarTokenizeFormatString), TT_X(VarFormatFromTokens), TT_X(VarFormat),
    TT_X(VarFormatNumber), TT_X(VarFormatPercent), TT_X(VarFormatCurrency), TT_X(VarFormatDateTime),
    /* OLE Font / Picture / Cursor / PropertyFrame (10) */
    TT_X(OleCreateFontIndirect), TT_X(OleCreatePictureIndirect),
    TT_X(OleLoadPicture), TT_X(OleLoadPictureEx), TT_X(OleLoadPicturePath),
    TT_X(OleLoadPictureFile), TT_X(OleLoadPictureFileEx), TT_X(OleSavePictureFile),
    TT_X(OleIconToCursor), TT_X(OleCreatePropertyFrame), TT_X(OleCreatePropertyFrameIndirect),
    /* CreateDispTypeInfo / CreateTypeLib[2] (3) */
    TT_X(CreateDispTypeInfo), TT_X(CreateTypeLib), TT_X(CreateTypeLib2),
    { "OACreateTypeLib2", (void *)tt_CreateTypeLib2 })   /* oleaut32's own name for the same entry */
