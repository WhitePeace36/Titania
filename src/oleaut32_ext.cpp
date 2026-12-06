/*
 * oleaut32: Date/UDATE & locale formatting (VarUdateFromDate, VarDateFromUdate[Ex], VarMonthName,
 * VarWeekdayName, GetAltMonthNames, VarTokenizeFormatString, VarFormatFromTokens, VarFormat,
 * VarFormatNumber/Percent/Currency/DateTime), OLE Font/Picture/Cursor/PropertyFrame
 * (OleCreateFontIndirect, OleCreatePictureIndirect, OleLoadPicture*, OleSavePictureFile,
 * OleIconToCursor, OleCreatePropertyFrame*), CreateDispTypeInfo, and CreateTypeLib/CreateTypeLib2
 * (ICreateTypeLib2 / ICreateTypeInfo2 with MSFT .tlb writer round-tripping through LoadTypeLib).
 */
#include "oaidl.h"
#include "istream.h"
#include <math.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <wctype.h>
#include <algorithm>
#include <deque>
#include <new>
#include <string>
#include <vector>

extern "C" {
WINAPI BSTR tt_SysAllocStringByteLen(const char *s, UINT bytes);
WINAPI UINT tt_SysStringByteLen(BSTR s);
WINAPI HRESULT tt_VariantChangeTypeEx(VARIANT *dst, const VARIANT *src, LCID lcid, USHORT flags, VARTYPE vt);
}

namespace {

template <class F> F ext_api(const char *dll, const char *n) { return (F)tt_builtin_lookup(dll, n); }

struct SYSTEMTIME_ { WORD wYear, wMonth, wDayOfWeek, wDay, wHour, wMinute, wSecond, wMilliseconds; };
struct UDATE_ { SYSTEMTIME_ st; USHORT wDayOfYear; };
static_assert(sizeof(UDATE_) == 18, "UDATE layout");

constexpr long OLE_EPOCH_DAYS = -25569; /* 1899-12-30 relative to 1970-01-01 */

long days_from_civil(long y, unsigned m, unsigned d)
{
    y -= m <= 2;
    long era = (y >= 0 ? y : y - 399) / 400;
    unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1;
    return era * 146097 + (long)(yoe * 365 + yoe / 4 - yoe / 100 + doy) - 719468;
}

void civil_from_days(long z, long *y, unsigned *m, unsigned *d)
{
    z += 719468;
    long era = (z >= 0 ? z : z - 146096) / 146097;
    unsigned doe = (unsigned)(z - era * 146097);
    unsigned yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    unsigned doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    unsigned mp = (5 * doy + 2) / 153;
    *d = doy - (153 * mp + 2) / 5 + 1;
    *m = mp < 10 ? mp + 3 : mp - 9;
    *y = (long)yoe + era * 400 + (*m <= 2);
}

bool is_leap(long y) { return (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0); }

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
    auto gli = ext_api<int (WINAPI *)(LCID, DWORD, WCHAR *, int)>("kernel32", "GetLocaleInfoW");
    int n = gli ? gli(lcid, lctype, buf, 128) : 0;
    if (n > 1) return std::u16string((const char16_t *)buf, (size_t)(n - 1));
    return fallback ? std::u16string(fallback) : std::u16string();
}

BSTR u16_to_bstr(const std::u16string &s)
{
    return tt_SysAllocStringLen((const WCHAR *)s.data(), (UINT)s.size());
}

std::u16string utf8_to_u16(const char *s)
{
    std::u16string r;
    if (!s) return r;
    while (*s) r.push_back((char16_t)(unsigned char)*s++);
    return r;
}

double bank_round_ext(double v)
{
    double ip = trunc(v);
    double fr = v - ip;
    if (fr > 0.5) return ip + 1.0;
    if (fr < -0.5) return ip - 1.0;
    if (fr == 0.5) return fmod(ip, 2.0) != 0.0 ? ip + 1.0 : ip;
    if (fr == -0.5) return fmod(ip, 2.0) != 0.0 ? ip - 1.0 : ip;
    return ip;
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

    long year = st.wYear;
    if (year < 100) year += (year <= 29) ? 2000 : 1900;
    if (year < 100 || year > 9999) return E_INVALIDARG;

    /* Windows allows month/day/hour/minute/second rollover in VarDateFromUdate */
    long month = (long)st.wMonth;
    if (month == 0) { year--; month = 12; }
    else if (month > 12) {
        year += (month - 1) / 12;
        month = ((month - 1) % 12) + 1;
    }
    if (year < 100 || year > 9999) return E_INVALIDARG;

    long base_days = days_from_civil(year, (unsigned)month, 1) - OLE_EPOCH_DAYS;
    long extra_days = (long)st.wDay - 1;
    long total_secs = (long)st.wHour * 3600L + (long)st.wMinute * 60L + (long)st.wSecond;
    if (total_secs >= 86400L) {
        extra_days += total_secs / 86400L;
        total_secs %= 86400L;
    }
    long days = (dwFlags & 1 /* VAR_TIMEVALUEONLY */) ? 0 : (base_days + extra_days);
    double frac = (dwFlags & 2 /* VAR_DATEVALUEONLY */) ? 0.0 : ((double)total_secs / 86400.0);
    double res = (days >= 0) ? ((double)days + frac) : ((double)days - frac);
    if (res <= -657435.0 || res >= 2958466.0) return E_INVALIDARG;
    *pdateOut = res;
    return S_OK;
}

static WINAPI HRESULT tt_VarDateFromUdate(UDATE_ *pudateIn, ULONG dwFlags, DATE *pdateOut)
{
    return tt_VarDateFromUdateEx(pudateIn, 0x0409, dwFlags, pdateOut);
}

static WINAPI HRESULT tt_VarMonthName(int iMonth, int fAbbrev, ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pbstrOut) return E_INVALIDARG;
    *pbstrOut = nullptr;
    if (iMonth < 1 || iMonth > 12) return E_INVALIDARG;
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
    *pbstrOut = u16_to_bstr(s);
    return *pbstrOut ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_VarWeekdayName(int iWeekday, int fAbbrev, int iFirstDay, ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pbstrOut) return E_INVALIDARG;
    *pbstrOut = nullptr;
    if (iWeekday < 1 || iWeekday > 7 || iFirstDay < 0 || iFirstDay > 7) return E_INVALIDARG;
    /* LOCALE_SDAYNAME1..7 are Mon..Sun (0x2A..0x30), abbrev 0x31..0x37.
     * In Automation: 1=Sunday, 2=Monday, ..., 7=Saturday; iFirstDay==0 means locale default (Sunday=1). */
    int first = (iFirstDay == 0) ? 1 : iFirstDay;
    int sun_idx = ((first - 1) + (iWeekday - 1)) % 7; /* 0=Sun, 1=Mon, ..., 6=Sat */
    int loc_idx = (sun_idx == 0) ? 6 : (sun_idx - 1); /* 0=Mon .. 6=Sun */
    static const char16_t *const full[7] = {
        u"Monday", u"Tuesday", u"Wednesday", u"Thursday", u"Friday", u"Saturday", u"Sunday"
    };
    static const char16_t *const abbr[7] = {
        u"Mon", u"Tue", u"Wed", u"Thu", u"Fri", u"Sat", u"Sun"
    };
    DWORD no_ov = (dwFlags & 0x0004) ? 0x80000000u : 0u;
    DWORD lctype = (fAbbrev ? 0x31u : 0x2Au) + (DWORD)loc_idx;
    std::u16string s = get_locale_str(0x0400, lctype | no_ov, fAbbrev ? abbr[loc_idx] : full[loc_idx]);
    *pbstrOut = u16_to_bstr(s);
    return *pbstrOut ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_GetAltMonthNames(LCID lcid, WCHAR ***prgp)
{
    (void)lcid;
    if (!prgp) return E_INVALIDARG;
    /* On Windows, GetAltMonthNames returns NULL for locales without genitive/alternate month names
     * (all non-Arabic/Polish/Russian locales). Returning NULL + S_OK matches Windows & Wine. */
    *prgp = nullptr;
    return S_OK;
}

/* ================================================================== VarFormat* & Tokenization (7 exports) */

namespace {

/* Format a floating-point number with precision, leading zero, grouping, negative parens, currency/percent */
std::u16string format_number_core(double val, LCID lcid, int num_dig, int inc_lead, int use_parens, int group_dig,
                                  bool is_percent, bool is_currency)
{
    std::u16string dec_sep = get_locale_str(lcid, is_currency ? 0x16 : 0x0E, u".");
    std::u16string thou_sep = get_locale_str(lcid, is_currency ? 0x17 : 0x0F, u",");
    std::u16string curr_sym = is_currency ? get_locale_str(lcid, 0x14, u"$") : std::u16string();

    if (num_dig < 0) num_dig = 2;
    if (num_dig > 15) num_dig = 15;
    if (is_percent) val *= 100.0;

    bool neg = val < 0.0;
    double aval = fabs(val);
    double scale = pow(10.0, num_dig);
    double rounded = bank_round_ext(aval * scale) / scale;
    if (rounded == 0.0) neg = false;

    char buf[128];
    snprintf(buf, sizeof buf, "%.*f", num_dig, rounded);
    std::string raw(buf);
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
    return res;
}

bool wci_eq(const WCHAR *a, const char *b)
{
    if (!a || !b) return false;
    while (*a && *b) {
        if (towlower(*a) != towlower((WCHAR)(unsigned char)*b)) return false;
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

HRESULT format_date_pattern(DATE dt, const WCHAR *fmt, LCID lcid, BSTR *out)
{
    UDATE_ ud = {};
    HRESULT hr = tt_VarUdateFromDate(dt, 0, &ud);
    if (hr < 0) return hr;

    std::u16string res;
    bool has_ampm = false;
    for (const WCHAR *q = fmt; *q; q++) {
        if ((q[0] == 'a' || q[0] == 'A') && (q[1] == 'm' || q[1] == 'M') && q[2] == '/') { has_ampm = true; break; }
        if ((q[0] == 'a' || q[0] == 'A') && q[1] == '/' && (q[2] == 'p' || q[2] == 'P')) { has_ampm = true; break; }
    }

    int hour12 = ud.st.wHour % 12;
    if (hour12 == 0) hour12 = 12;
    bool is_pm = ud.st.wHour >= 12;
    auto app_num = [&](int v, int width) {
        char b[32];
        snprintf(b, sizeof b, "%0*d", width, v);
        res += utf8_to_u16(b);
    };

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
        WCHAR c = (WCHAR)towlower(*p);
        if (c == 'y' || c == 'm' || c == 'd' || c == 'h' || c == 'n' || c == 's') {
            int cnt = 0;
            while (*p && (WCHAR)towlower(*p) == c) { cnt++; p++; }
            if (c == 'y') {
                if (cnt >= 4) app_num(ud.st.wYear, 4);
                else if (cnt >= 2) app_num(ud.st.wYear % 100, 2);
                else app_num(ud.wDayOfYear, 1);
            } else if (c == 'm') {
                /* Disambiguate minutes vs month: if immediately preceded by ':' or followed by ':' -> minutes */
                bool is_min = (!res.empty() && res.back() == u':') || (*p == ':');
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
            continue;
        }
        if (*p == '/') { res += get_locale_str(lcid, 0x1D /* LOCALE_SDATE */, u"/"); p++; continue; }
        if (*p == ':') { res += get_locale_str(lcid, 0x1E /* LOCALE_STIME */, u":"); p++; continue; }
        res.push_back((char16_t)*p++);
    }
    *out = u16_to_bstr(res);
    return *out ? S_OK : E_OUTOFMEMORY;
}

HRESULT format_num_pattern(double val, const WCHAR *fmt, LCID lcid, BSTR *out)
{
    /* Split optional ';' sections: positive;negative;zero */
    std::vector<std::basic_string<WCHAR>> secs;
    const WCHAR *p = fmt;
    std::basic_string<WCHAR> cur;
    bool in_q = false;
    while (*p) {
        if (*p == '"') { in_q = !in_q; cur.push_back(*p++); }
        else if (*p == ';' && !in_q) { secs.push_back(cur); cur.clear(); p++; }
        else cur.push_back(*p++);
    }
    secs.push_back(cur);

    bool neg = val < 0.0;
    bool explicit_neg_sec = false;
    const std::basic_string<WCHAR> *sec = &secs[0];
    if (val == 0.0 && secs.size() >= 3 && !secs[2].empty()) { sec = &secs[2]; }
    else if (neg && secs.size() >= 2 && !secs[1].empty()) { sec = &secs[1]; explicit_neg_sec = true; }

    double v = explicit_neg_sec ? fabs(val) : val;
    bool has_pct = false, has_comma = false;
    int dec_pos = -1;
    int frac_zero = 0, frac_hash = 0, int_zero = 0;
    for (size_t i = 0; i < sec->size(); i++) {
        WCHAR c = (*sec)[i];
        if (c == '%') has_pct = true;
        else if (c == ',' && dec_pos < 0) has_comma = true;
        else if (c == '.' && dec_pos < 0) dec_pos = (int)i;
        else if (c == '0') { if (dec_pos < 0) int_zero++; else frac_zero++; }
        else if (c == '#') { if (dec_pos >= 0) frac_hash++; }
    }
    if (has_pct) v *= 100.0;
    int max_frac = frac_zero + frac_hash;
    bool neg_out = v < 0.0;
    double av = fabs(v);
    double sc = pow(10.0, max_frac);
    double rnd = bank_round_ext(av * sc) / sc;
    if (rnd == 0.0) neg_out = false;

    char buf[128];
    snprintf(buf, sizeof buf, "%.*f", max_frac, rnd);
    std::string raw(buf);
    size_t dot = raw.find('.');
    std::string ip = (dot == std::string::npos) ? raw : raw.substr(0, dot);
    std::string fp = (dot == std::string::npos) ? "" : raw.substr(dot + 1);

    while ((int)ip.size() < int_zero) ip.insert(ip.begin(), '0');
    if (int_zero == 0 && ip == "0" && !fp.empty()) ip.clear();
    while ((int)fp.size() > frac_zero && !fp.empty() && fp.back() == '0') fp.pop_back();

    std::u16string dec_sep = get_locale_str(lcid, 0x0E, u".");
    std::u16string thou_sep = get_locale_str(lcid, 0x0F, u",");

    std::u16string num_str;
    if (neg_out) num_str.push_back(u'-');
    if (has_comma && ip.size() > 3) {
        for (size_t i = 0; i < ip.size(); i++) {
            if (i > 0 && (ip.size() - i) % 3 == 0) num_str += thou_sep;
            num_str.push_back((char16_t)(unsigned char)ip[i]);
        }
    } else {
        for (char c : ip) num_str.push_back((char16_t)(unsigned char)c);
    }
    if (!fp.empty()) {
        num_str += dec_sep;
        for (char c : fp) num_str.push_back((char16_t)(unsigned char)c);
    }

    /* Emit prefix literals, number, suffix literals */
    std::u16string prefix, suffix;
    bool in_num = false, past_num = false;
    for (size_t i = 0; i < sec->size(); i++) {
        WCHAR c = (*sec)[i];
        if (c == '\\' && i + 1 < sec->size()) {
            (past_num ? suffix : prefix).push_back((char16_t)(*sec)[++i]);
            continue;
        }
        if (c == '"') {
            i++;
            while (i < sec->size() && (*sec)[i] != '"') (past_num ? suffix : prefix).push_back((char16_t)(*sec)[i++]);
            continue;
        }
        if (c == '0' || c == '#' || c == '.' || c == ',') {
            in_num = true;
            continue;
        }
        if (in_num) past_num = true;
        (past_num ? suffix : prefix).push_back((char16_t)c);
    }
    std::u16string final_s = prefix + num_str + suffix;
    *out = u16_to_bstr(final_s);
    return *out ? S_OK : E_OUTOFMEMORY;
}

} // namespace

static WINAPI HRESULT tt_VarTokenizeFormatString(WCHAR *pstrFormat, BYTE *rgbTok, int cbTok, int iFirstDay,
                                                 int iFirstWeek, LCID lcid, int *pcbActual)
{
    if (!rgbTok || cbTok < (int)sizeof(FormatTokHeader)) return E_INVALIDARG;
    size_t flen = pstrFormat ? tt_wcslen(pstrFormat) : 0;
    size_t needed = sizeof(FormatTokHeader) + (flen + 1) * sizeof(WCHAR);
    if (pcbActual) *pcbActual = (int)needed;
    if ((size_t)cbTok < needed) return E_INVALIDARG;

    FormatTokHeader hdr = {};
    hdr.magic = VFMT_MAGIC;
    hdr.first_day = iFirstDay;
    hdr.first_week = iFirstWeek;
    hdr.lcid = lcid;
    hdr.fmt_len = (uint32_t)flen;
    memcpy(rgbTok, &hdr, sizeof hdr);
    WCHAR *dst = (WCHAR *)(rgbTok + sizeof hdr);
    if (flen && pstrFormat) memcpy(dst, pstrFormat, flen * sizeof(WCHAR));
    dst[flen] = 0;
    return S_OK;
}

static WINAPI HRESULT tt_VarFormatNumber(VARIANT *pvarIn, int iNumDig, int iIncLead, int iUseParens,
                                         int iGroup, ULONG dwFlags, BSTR *pbstrOut)
{
    (void)dwFlags;
    if (!pvarIn || !pbstrOut) return E_INVALIDARG;
    *pbstrOut = nullptr;
    if (iNumDig < -1 || iIncLead < -2 || iIncLead > 0 || iUseParens < -2 || iUseParens > 0 || iGroup < -2 || iGroup > 0)
        return E_INVALIDARG;
    VARIANT r; tt_VariantInit(&r);
    HRESULT hr = tt_VariantChangeTypeEx(&r, pvarIn, 0x0400, 0, VT_R8);
    if (hr < 0) return hr;
    std::u16string s = format_number_core(r.dblVal, 0x0400, iNumDig < 0 ? 2 : iNumDig,
                                          iIncLead == -2 ? -1 : iIncLead,
                                          iUseParens == -2 ? 0 : iUseParens,
                                          iGroup == -2 ? -1 : iGroup, false, false);
    *pbstrOut = u16_to_bstr(s);
    return *pbstrOut ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_VarFormatPercent(VARIANT *pvarIn, int iNumDig, int iIncLead, int iUseParens,
                                          int iGroup, ULONG dwFlags, BSTR *pbstrOut)
{
    (void)dwFlags;
    if (!pvarIn || !pbstrOut) return E_INVALIDARG;
    *pbstrOut = nullptr;
    if (iNumDig < -1 || iIncLead < -2 || iIncLead > 0 || iUseParens < -2 || iUseParens > 0 || iGroup < -2 || iGroup > 0)
        return E_INVALIDARG;
    VARIANT r; tt_VariantInit(&r);
    HRESULT hr = tt_VariantChangeTypeEx(&r, pvarIn, 0x0400, 0, VT_R8);
    if (hr < 0) return hr;
    std::u16string s = format_number_core(r.dblVal, 0x0400, iNumDig < 0 ? 2 : iNumDig,
                                          iIncLead == -2 ? -1 : iIncLead,
                                          iUseParens == -2 ? 0 : iUseParens,
                                          iGroup == -2 ? -1 : iGroup, true, false);
    *pbstrOut = u16_to_bstr(s);
    return *pbstrOut ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_VarFormatCurrency(VARIANT *pvarIn, int iNumDig, int iIncLead, int iUseParens,
                                           int iGroup, ULONG dwFlags, BSTR *pbstrOut)
{
    (void)dwFlags;
    if (!pvarIn || !pbstrOut) return E_INVALIDARG;
    *pbstrOut = nullptr;
    if (iNumDig < -1 || iIncLead < -2 || iIncLead > 0 || iUseParens < -2 || iUseParens > 0 || iGroup < -2 || iGroup > 0)
        return E_INVALIDARG;
    VARIANT r; tt_VariantInit(&r);
    HRESULT hr = tt_VariantChangeTypeEx(&r, pvarIn, 0x0400, 0, VT_R8);
    if (hr < 0) return hr;
    std::u16string s = format_number_core(r.dblVal, 0x0400, iNumDig < 0 ? 2 : iNumDig,
                                          iIncLead == -2 ? -1 : iIncLead,
                                          iUseParens == -2 ? 0 : iUseParens,
                                          iGroup == -2 ? -1 : iGroup, false, true);
    *pbstrOut = u16_to_bstr(s);
    return *pbstrOut ? S_OK : E_OUTOFMEMORY;
}

static WINAPI HRESULT tt_VarFormatDateTime(VARIANT *pvarIn, int iNamedFormat, ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pvarIn || !pbstrOut) return E_INVALIDARG;
    *pbstrOut = nullptr;
    if (iNamedFormat < 0 || iNamedFormat > 4) return E_INVALIDARG;
    VARIANT dv; tt_VariantInit(&dv);
    HRESULT hr = tt_VariantChangeTypeEx(&dv, pvarIn, 0x0400, 0, VT_DATE);
    if (hr < 0) return hr;

    auto vbdate = ext_api<HRESULT (WINAPI *)(DATE, LCID, ULONG, BSTR *)>("oleaut32", "VarBstrFromDate");
    if (iNamedFormat == 0 /* vbGeneralDate */) {
        return vbdate ? vbdate(dv.date, 0x0400, dwFlags, pbstrOut) : E_FAIL;
    }
    if (iNamedFormat == 1 /* vbLongDate */) {
        static const WCHAR pat[] = { 'd','d','d','d',',',' ','m','m','m','m',' ','d',',',' ','y','y','y','y',0 };
        return format_date_pattern(dv.date, pat, 0x0400, pbstrOut);
    }
    if (iNamedFormat == 2 /* vbShortDate */) {
        return vbdate ? vbdate(dv.date, 0x0400, dwFlags | 2 /* VAR_DATEVALUEONLY */, pbstrOut) : E_FAIL;
    }
    if (iNamedFormat == 3 /* vbLongTime */) {
        return vbdate ? vbdate(dv.date, 0x0400, dwFlags | 1 /* VAR_TIMEVALUEONLY */, pbstrOut) : E_FAIL;
    }
    /* 4 = vbShortTime (24-hour HH:MM) */
    static const WCHAR pat[] = { 'h','h',':','n','n',0 };
    return format_date_pattern(dv.date, pat, 0x0400, pbstrOut);
}

static WINAPI HRESULT tt_VarFormatFromTokens(VARIANT *pvarIn, WCHAR *pstrFormat, BYTE *pbTokCur,
                                             ULONG dwFlags, BSTR *pbstrOut, LCID lcid)
{
    if (!pvarIn || !pbstrOut) return E_INVALIDARG;
    *pbstrOut = nullptr;

    const WCHAR *fmt = pstrFormat;
    if (pbTokCur) {
        FormatTokHeader hdr = {};
        memcpy(&hdr, pbTokCur, sizeof hdr);
        if (hdr.magic == VFMT_MAGIC) {
            if (!fmt) fmt = (const WCHAR *)(pbTokCur + sizeof hdr);
            if (!lcid) lcid = hdr.lcid;
        }
    }
    if (!lcid) lcid = 0x0400;

    if (pvarIn->vt == VT_NULL) {
        *pbstrOut = tt_SysAllocStringLen(nullptr, 0);
        return *pbstrOut ? S_OK : E_OUTOFMEMORY;
    }

    if (!fmt || !*fmt) {
        VARIANT s; tt_VariantInit(&s);
        HRESULT hr = tt_VariantChangeTypeEx(&s, pvarIn, lcid, (USHORT)dwFlags, VT_BSTR);
        if (hr < 0) return hr;
        *pbstrOut = s.bstrVal;
        return S_OK;
    }

    /* Named formats */
    if (wci_eq(fmt, "General Number")) {
        VARIANT s; tt_VariantInit(&s);
        HRESULT hr = tt_VariantChangeTypeEx(&s, pvarIn, lcid, 0, VT_BSTR);
        if (hr >= 0) *pbstrOut = s.bstrVal;
        return hr;
    }
    if (wci_eq(fmt, "Currency")) return tt_VarFormatCurrency(pvarIn, 2, -1, 0, -1, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Fixed"))    return tt_VarFormatNumber(pvarIn, 2, -1, 0, 0, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Standard")) return tt_VarFormatNumber(pvarIn, 2, -1, 0, -1, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Percent"))  return tt_VarFormatPercent(pvarIn, 2, -1, 0, 0, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Yes/No") || wci_eq(fmt, "True/False") || wci_eq(fmt, "On/Off")) {
        VARIANT b; tt_VariantInit(&b);
        HRESULT hr = tt_VariantChangeTypeEx(&b, pvarIn, lcid, 0, VT_BOOL);
        if (hr < 0) return hr;
        bool t = b.boolVal != 0;
        const char16_t *s = wci_eq(fmt, "Yes/No") ? (t ? u"Yes" : u"No")
                          : wci_eq(fmt, "True/False") ? (t ? u"True" : u"False")
                          : (t ? u"On" : u"Off");
        *pbstrOut = u16_to_bstr(s);
        return *pbstrOut ? S_OK : E_OUTOFMEMORY;
    }
    if (wci_eq(fmt, "General Date")) return tt_VarFormatDateTime(pvarIn, 0, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Long Date"))    return tt_VarFormatDateTime(pvarIn, 1, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Short Date") || wci_eq(fmt, "Medium Date")) return tt_VarFormatDateTime(pvarIn, 2, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Long Time") || wci_eq(fmt, "Medium Time"))  return tt_VarFormatDateTime(pvarIn, 3, dwFlags, pbstrOut);
    if (wci_eq(fmt, "Short Time"))   return tt_VarFormatDateTime(pvarIn, 4, dwFlags, pbstrOut);

    /* Detect date pattern vs number pattern vs string pattern */
    bool has_num_spec = false, has_date_spec = false, has_str_spec = false;
    for (const WCHAR *q = fmt; *q; q++) {
        WCHAR c = (WCHAR)towlower(*q);
        if (c == '0' || c == '#') has_num_spec = true;
        else if (c == 'y' || c == 'm' || c == 'd' || c == 'h' || c == 'n' || c == 's') has_date_spec = true;
        else if (c == '@' || c == '&' || c == '<' || c == '>') has_str_spec = true;
    }

    if (has_date_spec && !has_num_spec) {
        VARIANT dv; tt_VariantInit(&dv);
        HRESULT hr = tt_VariantChangeTypeEx(&dv, pvarIn, lcid, 0, VT_DATE);
        if (hr < 0) return hr;
        return format_date_pattern(dv.date, fmt, lcid, pbstrOut);
    }
    if (has_num_spec) {
        VARIANT rv; tt_VariantInit(&rv);
        HRESULT hr = tt_VariantChangeTypeEx(&rv, pvarIn, lcid, 0, VT_R8);
        if (hr < 0) return hr;
        return format_num_pattern(rv.dblVal, fmt, lcid, pbstrOut);
    }
    if (has_str_spec || pvarIn->vt == VT_BSTR) {
        VARIANT sv; tt_VariantInit(&sv);
        HRESULT hr = tt_VariantChangeTypeEx(&sv, pvarIn, lcid, 0, VT_BSTR);
        if (hr < 0) return hr;
        bool to_lo = false, to_hi = false;
        for (const WCHAR *q = fmt; *q; q++) {
            if (*q == '<') to_lo = true;
            else if (*q == '>') to_hi = true;
        }
        std::u16string res;
        if (sv.bstrVal) {
            for (const WCHAR *s = sv.bstrVal; *s; s++) {
                WCHAR ch = *s;
                if (to_lo) ch = (WCHAR)towlower(ch);
                else if (to_hi) ch = (WCHAR)towupper(ch);
                res.push_back((char16_t)ch);
            }
        }
        tt_VariantClear(&sv);
        *pbstrOut = u16_to_bstr(res);
        return *pbstrOut ? S_OK : E_OUTOFMEMORY;
    }

    VARIANT sv; tt_VariantInit(&sv);
    HRESULT hr = tt_VariantChangeTypeEx(&sv, pvarIn, lcid, 0, VT_BSTR);
    if (hr >= 0) *pbstrOut = sv.bstrVal;
    return hr;
}

static WINAPI HRESULT tt_VarFormat(VARIANT *pvarIn, WCHAR *pstrFormat, int iFirstDay, int iFirstWeek,
                                   ULONG dwFlags, BSTR *pbstrOut)
{
    if (!pvarIn || !pbstrOut) return E_INVALIDARG;
    size_t flen = pstrFormat ? tt_wcslen(pstrFormat) : 0;
    std::vector<BYTE> tok(sizeof(FormatTokHeader) + (flen + 1) * sizeof(WCHAR));
    HRESULT hr = tt_VarTokenizeFormatString(pstrFormat, tok.data(), (int)tok.size(), iFirstDay, iFirstWeek, 0x0400, nullptr);
    if (hr < 0) return hr;
    return tt_VarFormatFromTokens(pvarIn, pstrFormat, tok.data(), dwFlags, pbstrOut, 0x0400);
}

/* ================================================================== OLE Font & Picture Objects (10 exports) */

namespace {

TT_GUID(IID_IFont_,        0xBEF6E002, 0xA874, 0x101A, 0x8B, 0xBA, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IFontDisp_,    0xBEF6E003, 0xA874, 0x101A, 0x8B, 0xBA, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IPicture_,     0x7BF80980, 0xBF32, 0x101A, 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IPictureDisp_, 0x7BF80981, 0xBF32, 0x101A, 0x8B, 0xBB, 0x00, 0xAA, 0x00, 0x30, 0x0C, 0xAB);
TT_GUID(IID_IDispatch_ext, 0x00020400, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersist_,     0x0000010C, 0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
TT_GUID(IID_IPersistStream_,0x00000109,0x0000, 0x0000, 0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x46);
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

struct OleFontImpl;
struct OleFontDispTearOff final : IDispatch {
    OleFontImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override;
};

struct OleFontImpl final : IFont_ {
    LONG refs = 1;
    pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    std::basic_string<WCHAR> name;
    CY_ size = { 80000 }; /* 8pt default */
    SHORT weight = 400;
    SHORT charset = 1; /* DEFAULT_CHARSET */
    BOOL italic = FALSE, underline = FALSE, strikethrough = FALSE;
    LONG cy_logical = 96, cy_himetric = 2540;
    HANDLE hfont = nullptr;
    OleFontDispTearOff disp;

    OleFontImpl() { disp.o = this; }
    ~OleFontImpl()
    {
        if (hfont) {
            auto del = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject");
            if (del) del(hfont);
        }
        pthread_mutex_destroy(&lock);
    }

    void invalidate_hfont_locked()
    {
        if (hfont) {
            auto del = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject");
            if (del) del(hfont);
            hfont = nullptr;
        }
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IFont_) {
            AddRef(); *out = static_cast<IFont_ *>(this); return S_OK;
        }
        if (iid == IID_IFontDisp_ || iid == IID_IDispatch_ext) {
            AddRef(); *out = static_cast<IDispatch *>(&disp); return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI get_Name(BSTR *pname) override
    {
        if (!pname) return E_POINTER;
        tt::ScopedLock l(lock);
        *pname = tt_SysAllocStringLen(name.c_str(), (UINT)name.size());
        return *pname ? S_OK : E_OUTOFMEMORY;
    }
    HRESULT WINAPI put_Name(BSTR nm) override
    {
        if (!nm) return E_INVALIDARG;
        tt::ScopedLock l(lock);
        name.assign(nm, tt_SysStringLen(nm));
        invalidate_hfont_locked();
        return S_OK;
    }
    HRESULT WINAPI get_Size(CY_ *psize) override { if (!psize) return E_POINTER; tt::ScopedLock l(lock); *psize = size; return S_OK; }
    HRESULT WINAPI put_Size(CY_ sz) override { tt::ScopedLock l(lock); size = sz; invalidate_hfont_locked(); return S_OK; }
    HRESULT WINAPI get_Bold(BOOL *p) override { if (!p) return E_POINTER; tt::ScopedLock l(lock); *p = (weight > 550) ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI put_Bold(BOOL b) override { tt::ScopedLock l(lock); weight = b ? 700 : 400; invalidate_hfont_locked(); return S_OK; }
    HRESULT WINAPI get_Italic(BOOL *p) override { if (!p) return E_POINTER; tt::ScopedLock l(lock); *p = italic; return S_OK; }
    HRESULT WINAPI put_Italic(BOOL b) override { tt::ScopedLock l(lock); italic = b ? TRUE : FALSE; invalidate_hfont_locked(); return S_OK; }
    HRESULT WINAPI get_Underline(BOOL *p) override { if (!p) return E_POINTER; tt::ScopedLock l(lock); *p = underline; return S_OK; }
    HRESULT WINAPI put_Underline(BOOL b) override { tt::ScopedLock l(lock); underline = b ? TRUE : FALSE; invalidate_hfont_locked(); return S_OK; }
    HRESULT WINAPI get_Strikethrough(BOOL *p) override { if (!p) return E_POINTER; tt::ScopedLock l(lock); *p = strikethrough; return S_OK; }
    HRESULT WINAPI put_Strikethrough(BOOL b) override { tt::ScopedLock l(lock); strikethrough = b ? TRUE : FALSE; invalidate_hfont_locked(); return S_OK; }
    HRESULT WINAPI get_Weight(SHORT *p) override { if (!p) return E_POINTER; tt::ScopedLock l(lock); *p = weight; return S_OK; }
    HRESULT WINAPI put_Weight(SHORT w) override { tt::ScopedLock l(lock); weight = w; invalidate_hfont_locked(); return S_OK; }
    HRESULT WINAPI get_Charset(SHORT *p) override { if (!p) return E_POINTER; tt::ScopedLock l(lock); *p = charset; return S_OK; }
    HRESULT WINAPI put_Charset(SHORT c) override { tt::ScopedLock l(lock); charset = c; invalidate_hfont_locked(); return S_OK; }
    HRESULT WINAPI get_hFont(HANDLE *phfont) override
    {
        if (!phfont) return E_POINTER;
        tt::ScopedLock l(lock);
        if (!hfont) {
            LOGFONTW_ lf = {};
            double pts = (double)size.int64 / 10000.0;
            double ratio = (cy_himetric > 0) ? ((double)cy_logical / (double)cy_himetric) : (96.0 / 2540.0);
            lf.lfHeight = -(LONG)lround(pts * (2540.0 / 72.0) * ratio);
            if (lf.lfHeight == 0) lf.lfHeight = -11;
            lf.lfWeight = weight;
            lf.lfItalic = italic ? 1 : 0;
            lf.lfUnderline = underline ? 1 : 0;
            lf.lfStrikeOut = strikethrough ? 1 : 0;
            lf.lfCharSet = (BYTE)charset;
            size_t cn = name.size() < 31 ? name.size() : 31;
            if (cn) memcpy(lf.lfFaceName, name.c_str(), cn * sizeof(WCHAR));
            lf.lfFaceName[cn] = 0;
            auto cfi = ext_api<HANDLE (WINAPI *)(const LOGFONTW_ *)>("gdi32", "CreateFontIndirectW");
            if (cfi) hfont = cfi(&lf);
        }
        *phfont = hfont;
        return hfont ? S_OK : E_FAIL;
    }
    HRESULT WINAPI Clone(IFont_ **ppfont) override
    {
        if (!ppfont) return E_POINTER;
        OleFontImpl *c = new (std::nothrow) OleFontImpl();
        if (!c) return E_OUTOFMEMORY;
        {
            tt::ScopedLock l(lock);
            c->name = name; c->size = size; c->weight = weight; c->charset = charset;
            c->italic = italic; c->underline = underline; c->strikethrough = strikethrough;
            c->cy_logical = cy_logical; c->cy_himetric = cy_himetric;
        }
        *ppfont = c;
        return S_OK;
    }
    HRESULT WINAPI IsEqual(IFont_ *other) override
    {
        if (!other) return E_POINTER;
        BSTR oname = nullptr; CY_ osz = {}; SHORT ow = 0, oc = 0; BOOL oi = 0, ou = 0, os = 0;
        if (other->get_Name(&oname) < 0) return S_FALSE;
        other->get_Size(&osz); other->get_Weight(&ow); other->get_Charset(&oc);
        other->get_Italic(&oi); other->get_Underline(&ou); other->get_Strikethrough(&os);
        tt::ScopedLock l(lock);
        bool eq = (osz.int64 == size.int64 && ow == weight && oc == charset &&
                   (!!oi) == (!!italic) && (!!ou) == (!!underline) && (!!os) == (!!strikethrough) &&
                   oname && tt_wcslen(oname) == name.size() &&
                   memcmp(oname, name.c_str(), name.size() * sizeof(WCHAR)) == 0);
        tt_SysFreeString(oname);
        return eq ? S_OK : S_FALSE;
    }
    HRESULT WINAPI SetRatio(LONG cyL, LONG cyH) override
    {
        if (cyL <= 0 || cyH <= 0) return E_INVALIDARG;
        tt::ScopedLock l(lock);
        cy_logical = cyL; cy_himetric = cyH;
        invalidate_hfont_locked();
        return S_OK;
    }
    HRESULT WINAPI QueryTextMetrics(void *pTM) override
    {
        if (!pTM) return E_POINTER;
        HANDLE hf = nullptr;
        HRESULT hr = get_hFont(&hf);
        if (hr < 0) return hr;
        auto cdc = ext_api<HANDLE (WINAPI *)(HANDLE)>("gdi32", "CreateCompatibleDC");
        auto sel = ext_api<HANDLE (WINAPI *)(HANDLE, HANDLE)>("gdi32", "SelectObject");
        auto gtm = ext_api<BOOL (WINAPI *)(HANDLE, void *)>("gdi32", "GetTextMetricsW");
        auto ddc = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteDC");
        if (!cdc || !sel || !gtm || !ddc) return E_FAIL;
        HANDLE dc = cdc(nullptr);
        if (!dc) return E_FAIL;
        HANDLE old = sel(dc, hf);
        BOOL ok = gtm(dc, pTM);
        sel(dc, old);
        ddc(dc);
        return ok ? S_OK : E_FAIL;
    }
    HRESULT WINAPI AddRefHfont(HANDLE hFont) override { (void)hFont; return hFont ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI ReleaseHfont(HANDLE hFont) override { (void)hFont; return hFont ? S_OK : E_INVALIDARG; }
    HRESULT WINAPI SetHdc(HANDLE hDC) override { (void)hDC; return S_OK; }
};

HRESULT WINAPI OleFontDispTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OleFontDispTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OleFontDispTearOff::Release() { return o->Release(); }
HRESULT WINAPI OleFontDispTearOff::GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids)
{
    if (!names || !ids || !n) return E_INVALIDARG;
    static const struct { const char *n; DISPID id; } tbl[] = {
        { "Name", 0 }, { "Size", 2 }, { "Bold", 3 }, { "Italic", 4 },
        { "Underline", 5 }, { "Strikethrough", 6 }, { "Weight", 7 }, { "Charset", 8 }
    };
    HRESULT hr = S_OK;
    for (UINT i = 0; i < n; i++) {
        ids[i] = -1;
        for (const auto &e : tbl) if (wci_eq(names[i], e.n)) { ids[i] = e.id; break; }
        if (ids[i] == -1) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}
HRESULT WINAPI OleFontDispTearOff::Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *)
{
    if (flags & 2 /* DISPATCH_PROPERTYGET */) {
        if (!res) return S_OK;
        tt_VariantInit(res);
        switch (id) {
        case 0: res->vt = VT_BSTR; return o->get_Name(&res->bstrVal);
        case 2: res->vt = VT_CY; return o->get_Size(&res->cyVal);
        case 3: { BOOL b = 0; o->get_Bold(&b); res->vt = VT_BOOL; res->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        case 4: { BOOL b = 0; o->get_Italic(&b); res->vt = VT_BOOL; res->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        case 5: { BOOL b = 0; o->get_Underline(&b); res->vt = VT_BOOL; res->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        case 6: { BOOL b = 0; o->get_Strikethrough(&b); res->vt = VT_BOOL; res->boolVal = b ? VARIANT_TRUE : VARIANT_FALSE; return S_OK; }
        case 7: res->vt = VT_I2; return o->get_Weight(&res->iVal);
        case 8: res->vt = VT_I2; return o->get_Charset(&res->iVal);
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    if ((flags & 4 /* DISPATCH_PROPERTYPUT */) && dp && dp->cArgs >= 1) {
        VARIANT v; tt_VariantInit(&v);
        switch (id) {
        case 0: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_BSTR) < 0) return DISP_E_TYPEMISMATCH;
                { HRESULT hr = o->put_Name(v.bstrVal); tt_VariantClear(&v); return hr; }
        case 2: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_CY) < 0) return DISP_E_TYPEMISMATCH;
                return o->put_Size(v.cyVal);
        case 3: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->put_Bold(v.boolVal != 0);
        case 4: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->put_Italic(v.boolVal != 0);
        case 5: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->put_Underline(v.boolVal != 0);
        case 6: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_BOOL) < 0) return DISP_E_TYPEMISMATCH;
                return o->put_Strikethrough(v.boolVal != 0);
        case 7: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_I2) < 0) return DISP_E_TYPEMISMATCH;
                return o->put_Weight(v.iVal);
        case 8: if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_I2) < 0) return DISP_E_TYPEMISMATCH;
                return o->put_Charset(v.iVal);
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    return DISP_E_MEMBERNOTFOUND;
}

/* --- IPicture / IPictureDisp implementation --- */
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

struct BITMAP_ { LONG bmType, bmWidth, bmHeight, bmWidthBytes; WORD bmPlanes, bmBitsPixel; void *bmBits; };
struct ICONINFO_ { BOOL fIcon; DWORD xHotspot, yHotspot; HANDLE hbmMask, hbmColor; };

struct OlePictureImpl;
struct OlePicDispTearOff final : IDispatch {
    OlePictureImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetTypeInfoCount(UINT *n) override { if (!n) return E_POINTER; *n = 0; return S_OK; }
    HRESULT WINAPI GetTypeInfo(UINT, LCID, ITypeInfo **) override { return E_NOTIMPL; }
    HRESULT WINAPI GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids) override;
    HRESULT WINAPI Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *) override;
};
struct OlePicPersistTearOff final : IPersistStream_pic {
    OlePictureImpl *o;
    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override;
    ULONG WINAPI AddRef() override;
    ULONG WINAPI Release() override;
    HRESULT WINAPI GetClassID(GUID *pClassID) override { if (!pClassID) return E_POINTER; *pClassID = CLSID_StdPicture_; return S_OK; }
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
            auto del = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject");
            if (del) del(desc.bmp.hbitmap);
            if (desc.bmp.hpal && del) del(desc.bmp.hpal);
        } else if (desc.picType == PICTYPE_ICON && desc.icon.hicon) {
            auto di = ext_api<BOOL (WINAPI *)(HANDLE)>("user32", "DestroyIcon");
            if (di) di(desc.icon.hicon);
        } else if (desc.picType == PICTYPE_ENHMETAFILE && desc.emf.hemf) {
            auto de = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteEnhMetaFile");
            if (de) de(desc.emf.hemf);
        }
        desc.picType = PICTYPE_NONE;
        memset(&desc.bmp, 0, sizeof(desc.bmp));
    }

    void measure_locked()
    {
        himetric_w = himetric_h = px_w = px_h = 0;
        /* 1 pixel at 96 DPI = 2540 / 96 himetric units */
        if (desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
            BITMAP_ bm = {};
            auto go = ext_api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW");
            if (go && go(desc.bmp.hbitmap, (int)sizeof(bm), &bm) > 0) {
                px_w = bm.bmWidth;
                px_h = bm.bmHeight < 0 ? -bm.bmHeight : bm.bmHeight;
                himetric_w = (LONG)((int64_t)px_w * 2540 / 96);
                himetric_h = (LONG)((int64_t)px_h * 2540 / 96);
            }
        } else if (desc.picType == PICTYPE_ICON && desc.icon.hicon) {
            ICONINFO_ ii = {};
            auto gii = ext_api<BOOL (WINAPI *)(HANDLE, ICONINFO_ *)>("user32", "GetIconInfo");
            auto go = ext_api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW");
            auto del = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteObject");
            if (gii && gii(desc.icon.hicon, &ii)) {
                BITMAP_ bm = {};
                HANDLE hb = ii.hbmColor ? ii.hbmColor : ii.hbmMask;
                if (hb && go && go(hb, (int)sizeof(bm), &bm) > 0) {
                    px_w = bm.bmWidth;
                    px_h = ii.hbmColor ? abs(bm.bmHeight) : abs(bm.bmHeight) / 2;
                    himetric_w = (LONG)((int64_t)px_w * 2540 / 96);
                    himetric_h = (LONG)((int64_t)px_h * 2540 / 96);
                }
                if (ii.hbmColor && del) del(ii.hbmColor);
                if (ii.hbmMask && del) del(ii.hbmMask);
            }
        } else if (desc.picType == PICTYPE_METAFILE) {
            himetric_w = desc.wmf.xExt;
            himetric_h = desc.wmf.yExt;
        }
    }

    HRESULT load_bytes_locked(const uint8_t *data, size_t sz)
    {
        if (!data || sz < 4) return E_FAIL;
        destroy_handle_locked();
        raw_data.assign(data, data + sz);

        /* 1. BMP ("BM") */
        if (sz >= 54 && data[0] == 'B' && data[1] == 'M') {
            uint32_t bfOffBits = 0, biSize = 0;
            memcpy(&bfOffBits, data + 10, 4);
            memcpy(&biSize, data + 14, 4);
            if (biSize >= 40 && 14 + biSize <= sz && bfOffBits < sz) {
                int32_t w = 0, h = 0;
                uint16_t bpp = 0;
                memcpy(&w, data + 18, 4);
                memcpy(&h, data + 22, 4);
                memcpy(&bpp, data + 28, 2);
                if (w > 0 && h != 0 && w <= 16384 && abs(h) <= 16384) {
                    auto cds = ext_api<HANDLE (WINAPI *)(HANDLE, const void *, UINT, void **, HANDLE, DWORD)>("gdi32", "CreateDIBSection");
                    void *bits = nullptr;
                    HANDLE hbm = cds ? cds(nullptr, data + 14, 0 /* DIB_RGB_COLORS */, &bits, nullptr, 0) : nullptr;
                    if (hbm && bits) {
                        uint32_t stride = (((uint32_t)w * bpp + 31u) / 32u) * 4u;
                        size_t img_bytes = (size_t)stride * (size_t)abs(h);
                        size_t avail = sz - bfOffBits;
                        memcpy(bits, data + bfOffBits, avail < img_bytes ? avail : img_bytes);
                        desc.picType = PICTYPE_BITMAP;
                        desc.bmp.hbitmap = hbm;
                        desc.bmp.hpal = nullptr;
                        own = TRUE;
                        measure_locked();
                        return S_OK;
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
                    auto cifr = ext_api<HANDLE (WINAPI *)(BYTE *, DWORD, BOOL, DWORD, int, int, UINT)>("user32", "CreateIconFromResourceEx");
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
            auto semf = ext_api<HANDLE (WINAPI *)(UINT, const BYTE *)>("gdi32", "SetEnhMetaFileBits");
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

        /* 4. Fallback via GDI+ (PNG / JPEG / GIF / TIFF) */
        auto csohg = ext_api<HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **)>("ole32", "CreateStreamOnHGlobal");
        auto galloc = ext_api<HANDLE (WINAPI *)(UINT, SIZE_T)>("kernel32", "GlobalAlloc");
        auto glock = ext_api<void *(WINAPI *)(HANDLE)>("kernel32", "GlobalLock");
        auto gunlock = ext_api<BOOL (WINAPI *)(HANDLE)>("kernel32", "GlobalUnlock");
        auto gfree = ext_api<HANDLE (WINAPI *)(HANDLE)>("kernel32", "GlobalFree");
        auto gstart = ext_api<int (WINAPI *)(ULONG_PTR *, const void *, void *)>("gdiplus", "GdiplusStartup");
        auto gcb = ext_api<int (WINAPI *)(IStream_ *, void **)>("gdiplus", "GdipCreateBitmapFromStream");
        auto gch = ext_api<int (WINAPI *)(void *, HANDLE *, DWORD)>("gdiplus", "GdipCreateHBITMAPFromBitmap");
        auto gdi = ext_api<int (WINAPI *)(void *)>("gdiplus", "GdipDisposeImage");
        if (csohg && galloc && glock && gunlock && gstart && gcb && gch && gdi) {
            static ULONG_PTR gdip_tok = 0;
            if (!gdip_tok) {
                struct { UINT32 ver; void *cb; BOOL sup_bg, sup_ext; } inp = { 1, nullptr, FALSE, FALSE };
                gstart(&gdip_tok, &inp, nullptr);
            }
            HANDLE hg = galloc(0x0002 /* GMEM_MOVEABLE */, sz);
            if (hg) {
                void *p = glock(hg);
                if (p) { memcpy(p, data, sz); gunlock(hg); }
                IStream_ *stm = nullptr;
                if (csohg(hg, TRUE, &stm) == S_OK && stm) {
                    void *bmp = nullptr;
                    if (gcb(stm, &bmp) == 0 && bmp) {
                        HANDLE hbm = nullptr;
                        int st = gch(bmp, &hbm, 0);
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
                } else if (gfree) {
                    gfree(hg);
                }
            }
        }
        return (HRESULT)0x800A01E1; /* CTL_E_INVALIDPICTURE */
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_IPicture_) {
            AddRef(); *out = static_cast<IPicture_ *>(this); return S_OK;
        }
        if (iid == IID_IPictureDisp_ || iid == IID_IDispatch_ext) {
            AddRef(); *out = static_cast<IDispatch *>(&disp); return S_OK;
        }
        if (iid == IID_IPersist_ || iid == IID_IPersistStream_) {
            AddRef(); *out = static_cast<IPersistStream_pic *>(&persist); return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI get_Handle(UINT *pHandle) override
    {
        if (!pHandle) return E_POINTER;
        tt::ScopedLock l(lock);
        *pHandle = (UINT)(uintptr_t)desc.bmp.hbitmap;
        return S_OK;
    }
    HRESULT WINAPI get_hPal(UINT *phPal) override
    {
        if (!phPal) return E_POINTER;
        tt::ScopedLock l(lock);
        *phPal = (desc.picType == PICTYPE_BITMAP) ? (UINT)(uintptr_t)desc.bmp.hpal : 0;
        return S_OK;
    }
    HRESULT WINAPI get_Type(SHORT *pType) override
    {
        if (!pType) return E_POINTER;
        tt::ScopedLock l(lock);
        *pType = (SHORT)desc.picType;
        return S_OK;
    }
    HRESULT WINAPI get_Width(LONG *pWidth) override { if (!pWidth) return E_POINTER; tt::ScopedLock l(lock); *pWidth = himetric_w; return S_OK; }
    HRESULT WINAPI get_Height(LONG *pHeight) override { if (!pHeight) return E_POINTER; tt::ScopedLock l(lock); *pHeight = himetric_h; return S_OK; }
    HRESULT WINAPI Render(HANDLE hDC, LONG x, LONG y, LONG cx, LONG cy, LONG xSrc, LONG ySrc, LONG cxSrc, LONG cySrc, const void *) override
    {
        if (!hDC || !cx || !cy || !cxSrc || !cySrc) return (HRESULT)0x800A017C; /* CTL_E_INVALIDPROPERTYVALUE */
        tt::ScopedLock l(lock);
        if (desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
            auto cdc = ext_api<HANDLE (WINAPI *)(HANDLE)>("gdi32", "CreateCompatibleDC");
            auto sel = ext_api<HANDLE (WINAPI *)(HANDLE, HANDLE)>("gdi32", "SelectObject");
            auto sblt = ext_api<BOOL (WINAPI *)(HANDLE, int, int, int, int, HANDLE, int, int, int, int, DWORD)>("gdi32", "StretchBlt");
            auto ddc = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteDC");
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
            auto di = ext_api<BOOL (WINAPI *)(HANDLE, int, int, HANDLE, int, int, UINT, HANDLE, UINT)>("user32", "DrawIconEx");
            if (di) di(hDC, (int)x, (int)y, desc.icon.hicon, (int)cx, (int)cy, 0, nullptr, 3 /* DI_NORMAL */);
            return S_OK;
        }
        return S_OK;
    }
    HRESULT WINAPI set_hPal(UINT hPal) override
    {
        tt::ScopedLock l(lock);
        if (desc.picType != PICTYPE_BITMAP) return E_FAIL;
        desc.bmp.hpal = (HANDLE)(uintptr_t)hPal;
        return S_OK;
    }
    HRESULT WINAPI get_CurDC(HANDLE *phDC) override { if (!phDC) return E_POINTER; tt::ScopedLock l(lock); *phDC = cur_dc; return S_OK; }
    HRESULT WINAPI SelectPicture(HANDLE hDCIn, HANDLE *phDCOut, UINT *phBmpOut) override
    {
        tt::ScopedLock l(lock);
        if (phDCOut) *phDCOut = cur_dc;
        if (phBmpOut) *phBmpOut = (UINT)(uintptr_t)desc.bmp.hbitmap;
        cur_dc = hDCIn;
        if (hDCIn && desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
            auto sel = ext_api<HANDLE (WINAPI *)(HANDLE, HANDLE)>("gdi32", "SelectObject");
            if (sel) sel(hDCIn, desc.bmp.hbitmap);
        }
        return S_OK;
    }
    HRESULT WINAPI get_KeepOriginalFormat(BOOL *pKeep) override { if (!pKeep) return E_POINTER; tt::ScopedLock l(lock); *pKeep = keep_orig; return S_OK; }
    HRESULT WINAPI put_KeepOriginalFormat(BOOL keep) override { tt::ScopedLock l(lock); keep_orig = keep ? TRUE : FALSE; return S_OK; }
    HRESULT WINAPI PictureChanged() override { return S_OK; }
    HRESULT WINAPI SaveAsFile(IStream_ *pStream, BOOL fSaveMemCopy, LONG *pCbSize) override
    {
        if (!pStream) return E_POINTER;
        tt::ScopedLock l(lock);
        if (!raw_data.empty() && (fSaveMemCopy || keep_orig)) {
            ULONG written = 0;
            HRESULT hr = pStream->Write(raw_data.data(), (ULONG)raw_data.size(), &written);
            if (pCbSize) *pCbSize = (LONG)written;
            return hr;
        }
        if (desc.picType == PICTYPE_BITMAP && desc.bmp.hbitmap) {
            /* Serialize HBITMAP as 24-bit BMP */
            BITMAP_ bm = {};
            auto go = ext_api<int (WINAPI *)(HANDLE, int, void *)>("gdi32", "GetObjectW");
            auto cdc = ext_api<HANDLE (WINAPI *)(HANDLE)>("gdi32", "CreateCompatibleDC");
            auto gdb = ext_api<int (WINAPI *)(HANDLE, HANDLE, UINT, UINT, void *, void *, UINT)>("gdi32", "GetDIBits");
            auto ddc = ext_api<BOOL (WINAPI *)(HANDLE)>("gdi32", "DeleteDC");
            if (!go || !cdc || !gdb || !ddc || go(desc.bmp.hbitmap, (int)sizeof(bm), &bm) <= 0) return E_FAIL;
            int w = (int)bm.bmWidth, h = abs((int)bm.bmHeight);
            uint32_t stride = (((uint32_t)w * 24u + 31u) / 32u) * 4u;
            uint32_t img_sz = stride * (uint32_t)h;
            uint8_t bfh[14] = {};
            bfh[0] = 'B'; bfh[1] = 'M';
            uint32_t file_sz = 14 + 40 + img_sz, off_bits = 54;
            memcpy(bfh + 2, &file_sz, 4);
            memcpy(bfh + 10, &off_bits, 4);
            struct { uint32_t sz; int32_t w, h; uint16_t pl, bpp; uint32_t comp, isz; int32_t xp, yp; uint32_t cu, ci; } bih = {
                40, w, h, 1, 24, 0, img_sz, 0, 0, 0, 0
            };
            std::vector<uint8_t> pixels(img_sz, 0);
            HANDLE dc = cdc(nullptr);
            if (dc) {
                gdb(dc, desc.bmp.hbitmap, 0, (UINT)h, pixels.data(), &bih, 0 /* DIB_RGB_COLORS */);
                ddc(dc);
            }
            ULONG w1 = 0, w2 = 0, w3 = 0;
            HRESULT hr = pStream->Write(bfh, 14, &w1);
            if (hr >= 0) hr = pStream->Write(&bih, 40, &w2);
            if (hr >= 0 && img_sz) hr = pStream->Write(pixels.data(), img_sz, &w3);
            if (pCbSize) *pCbSize = (LONG)(w1 + w2 + w3);
            return hr;
        }
        if (pCbSize) *pCbSize = 0;
        return S_OK;
    }
    HRESULT WINAPI get_Attributes(DWORD *pDwAttr) override
    {
        if (!pDwAttr) return E_POINTER;
        tt::ScopedLock l(lock);
        *pDwAttr = (desc.picType == PICTYPE_ICON) ? 2u /* PICTURE_TRANSPARENT */ : 0u;
        return S_OK;
    }
};

HRESULT WINAPI OlePicDispTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OlePicDispTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OlePicDispTearOff::Release() { return o->Release(); }
HRESULT WINAPI OlePicDispTearOff::GetIDsOfNames(const GUID &, WCHAR **names, UINT n, LCID, DISPID *ids)
{
    if (!names || !ids || !n) return E_INVALIDARG;
    static const struct { const char *n; DISPID id; } tbl[] = {
        { "Handle", 0 }, { "hPal", 2 }, { "Type", 3 }, { "Width", 4 }, { "Height", 5 }, { "Render", 6 }
    };
    HRESULT hr = S_OK;
    for (UINT i = 0; i < n; i++) {
        ids[i] = -1;
        for (const auto &e : tbl) if (wci_eq(names[i], e.n)) { ids[i] = e.id; break; }
        if (ids[i] == -1) hr = DISP_E_UNKNOWNNAME;
    }
    return hr;
}
HRESULT WINAPI OlePicDispTearOff::Invoke(DISPID id, const GUID &, LCID, WORD flags, DISPPARAMS *dp, VARIANT *res, EXCEPINFO *, UINT *)
{
    if (flags & 2 /* DISPATCH_PROPERTYGET */) {
        if (!res) return S_OK;
        tt_VariantInit(res);
        switch (id) {
        case 0: { UINT h = 0; o->get_Handle(&h); res->vt = VT_I4; res->lVal = (LONG)h; return S_OK; }
        case 2: { UINT h = 0; o->get_hPal(&h); res->vt = VT_I4; res->lVal = (LONG)h; return S_OK; }
        case 3: res->vt = VT_I2; return o->get_Type(&res->iVal);
        case 4: res->vt = VT_I4; return o->get_Width(&res->lVal);
        case 5: res->vt = VT_I4; return o->get_Height(&res->lVal);
        default: return DISP_E_MEMBERNOTFOUND;
        }
    }
    if ((flags & 4 /* DISPATCH_PROPERTYPUT */) && id == 2 && dp && dp->cArgs >= 1) {
        VARIANT v; tt_VariantInit(&v);
        if (tt_VariantChangeType(&v, &dp->rgvarg[0], 0, VT_I4) < 0) return DISP_E_TYPEMISMATCH;
        return o->set_hPal((UINT)v.lVal);
    }
    return DISP_E_MEMBERNOTFOUND;
}

HRESULT WINAPI OlePicPersistTearOff::QueryInterface(const GUID &iid, void **out) { return o->QueryInterface(iid, out); }
ULONG WINAPI OlePicPersistTearOff::AddRef() { return o->AddRef(); }
ULONG WINAPI OlePicPersistTearOff::Release() { return o->Release(); }
HRESULT WINAPI OlePicPersistTearOff::Load(IStream_ *pStm)
{
    if (!pStm) return E_POINTER;
    uint32_t hdr[2] = {};
    ULONG got = 0;
    HRESULT hr = pStm->Read(hdr, 8, &got);
    if (hr < 0 || got < 8 || hdr[0] != 0x0000746Cu || hdr[1] > (64u << 20)) return E_FAIL;
    std::vector<uint8_t> buf(hdr[1]);
    if (hdr[1] > 0) {
        hr = pStm->Read(buf.data(), hdr[1], &got);
        if (hr < 0 || got < hdr[1]) return E_FAIL;
    }
    tt::ScopedLock l(o->lock);
    return o->load_bytes_locked(buf.data(), buf.size());
}
HRESULT WINAPI OlePicPersistTearOff::Save(IStream_ *pStm, BOOL)
{
    if (!pStm) return E_POINTER;
    auto csohg = ext_api<HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **)>("ole32", "CreateStreamOnHGlobal");
    if (!csohg) return E_FAIL;
    IStream_ *mem = nullptr;
    HRESULT hr = csohg(nullptr, TRUE, &mem);
    if (hr < 0) return hr;
    LONG sz = 0;
    hr = o->SaveAsFile(mem, TRUE, &sz);
    if (hr < 0) { mem->Release(); return hr; }
    uint32_t hdr[2] = { 0x0000746Cu, (uint32_t)sz };
    ULONG w = 0;
    hr = pStm->Write(hdr, 8, &w);
    if (hr >= 0 && sz > 0) {
        mem->Seek(0, 0, nullptr);
        std::vector<uint8_t> buf((size_t)sz);
        ULONG got = 0;
        if (mem->Read(buf.data(), (ULONG)sz, &got) >= 0 && got > 0)
            hr = pStm->Write(buf.data(), got, &w);
    }
    mem->Release();
    return hr;
}
HRESULT WINAPI OlePicPersistTearOff::GetSizeMax(uint64_t *pcbSize)
{
    if (!pcbSize) return E_POINTER;
    tt::ScopedLock l(o->lock);
    *pcbSize = 8 + (o->raw_data.empty() ? 4096 : o->raw_data.size());
    return S_OK;
}

} // namespace

static WINAPI HRESULT tt_OleCreateFontIndirect(FONTDESC_ *lpFontDesc, const GUID *riid, void **lplpvObj)
{
    if (!riid || !lplpvObj) return E_POINTER;
    *lplpvObj = nullptr;
    OleFontImpl *f = new (std::nothrow) OleFontImpl();
    if (!f) return E_OUTOFMEMORY;
    if (lpFontDesc) {
        if (lpFontDesc->lpstrName) f->name = lpFontDesc->lpstrName;
        if (lpFontDesc->cySize.int64) f->size = lpFontDesc->cySize;
        if (lpFontDesc->sWeight) f->weight = lpFontDesc->sWeight;
        f->charset = lpFontDesc->sCharset;
        f->italic = lpFontDesc->fItalic ? TRUE : FALSE;
        f->underline = lpFontDesc->fUnderline ? TRUE : FALSE;
        f->strikethrough = lpFontDesc->fStrikethrough ? TRUE : FALSE;
    } else {
        static const WCHAR def[] = { 'S','y','s','t','e','m',0 };
        f->name = def;
    }
    HRESULT hr = f->QueryInterface(*riid, lplpvObj);
    f->Release();
    return hr;
}

static WINAPI HRESULT tt_OleCreatePictureIndirect(PICTDESC_ *lpPictDesc, const GUID *riid, BOOL fOwn, void **lplpvObj)
{
    if (!riid || !lplpvObj) return E_POINTER;
    *lplpvObj = nullptr;
    OlePictureImpl *p = new (std::nothrow) OlePictureImpl();
    if (!p) return E_OUTOFMEMORY;
    if (lpPictDesc) {
        p->desc = *lpPictDesc;
        p->own = fOwn ? TRUE : FALSE;
        p->measure_locked();
    }
    HRESULT hr = p->QueryInterface(*riid, lplpvObj);
    p->Release();
    return hr;
}

static WINAPI HRESULT tt_OleLoadPictureEx(IStream_ *lpstream, LONG lSize, BOOL fRunMode, const GUID *riid,
                                          DWORD xSizeDesired, DWORD ySizeDesired, DWORD dwFlags, void **lplpvObj)
{
    (void)fRunMode; (void)xSizeDesired; (void)ySizeDesired; (void)dwFlags;
    if (!riid || !lplpvObj) return E_POINTER;
    *lplpvObj = nullptr;
    if (!lpstream) return E_POINTER;

    std::vector<uint8_t> data;
    if (lSize > 0) {
        if ((uint64_t)lSize > (64u << 20)) return E_OUTOFMEMORY;
        data.resize((size_t)lSize);
        ULONG total = 0;
        while (total < (ULONG)lSize) {
            ULONG got = 0;
            HRESULT hr = lpstream->Read(data.data() + total, (ULONG)lSize - total, &got);
            if (hr < 0 || got == 0) break;
            total += got;
        }
        data.resize(total);
    } else {
        uint8_t chunk[8192];
        while (data.size() < (64u << 20)) {
            ULONG got = 0;
            HRESULT hr = lpstream->Read(chunk, sizeof chunk, &got);
            if (hr < 0 || got == 0) break;
            data.insert(data.end(), chunk, chunk + got);
        }
    }
    if (data.empty()) return E_FAIL;

    OlePictureImpl *p = new (std::nothrow) OlePictureImpl();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->load_bytes_locked(data.data(), data.size());
    if (hr >= 0) hr = p->QueryInterface(*riid, lplpvObj);
    p->Release();
    return hr;
}

static WINAPI HRESULT tt_OleLoadPicture(IStream_ *lpstream, LONG lSize, BOOL fRunmode, const GUID *riid, void **lplpvObj)
{
    return tt_OleLoadPictureEx(lpstream, lSize, fRunmode, riid, 0, 0, 0, lplpvObj);
}

static WINAPI HRESULT tt_OleLoadPicturePath(WCHAR *szURLorPath, IUnknown *punkCaller, DWORD dwReserved,
                                            DWORD clrReserved, const GUID *riid, void **ppvRet)
{
    (void)punkCaller; (void)dwReserved; (void)clrReserved;
    if (!szURLorPath || !riid || !ppvRet) return E_INVALIDARG;
    *ppvRet = nullptr;
    const WCHAR *path = szURLorPath;
    /* Strip file:// prefix if present */
    static const WCHAR file_pfx[] = { 'f','i','l','e',':','/','/',0 };
    bool is_file_url = true;
    for (int i = 0; i < 7; i++) if (towlower(path[i]) != file_pfx[i]) { is_file_url = false; break; }
    if (is_file_url) {
        path += 7;
        if (*path == '/') path++;
    }
    char *u = tt_w2u(path, -1);
    char *unix_p = u ? tt_win_to_unix(u) : nullptr;
    free(u);
    if (!unix_p) return (HRESULT)0x800C0005; /* INET_E_RESOURCE_NOT_FOUND */
    FILE *fp = fopen(unix_p, "rbe");
    free(unix_p);
    if (!fp) return (HRESULT)0x800C0005;
    fseek(fp, 0, SEEK_END);
    long fsz = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (fsz <= 0 || fsz > (64 << 20)) { fclose(fp); return E_FAIL; }
    std::vector<uint8_t> buf((size_t)fsz);
    size_t rd = fread(buf.data(), 1, buf.size(), fp);
    fclose(fp);
    if (rd == 0) return E_FAIL;
    buf.resize(rd);

    OlePictureImpl *p = new (std::nothrow) OlePictureImpl();
    if (!p) return E_OUTOFMEMORY;
    HRESULT hr = p->load_bytes_locked(buf.data(), buf.size());
    if (hr >= 0) hr = p->QueryInterface(*riid, ppvRet);
    p->Release();
    return hr;
}

static WINAPI HRESULT tt_OleLoadPictureFile(VARIANT varFileName, IDispatch **lplpdispPicture)
{
    if (!lplpdispPicture) return E_INVALIDARG;
    *lplpdispPicture = nullptr;
    VARIANT sv; tt_VariantInit(&sv);
    HRESULT hr = tt_VariantChangeType(&sv, &varFileName, 0, VT_BSTR);
    if (hr < 0) return hr;
    hr = tt_OleLoadPicturePath(sv.bstrVal, nullptr, 0, 0, &IID_IDispatch_ext, (void **)lplpdispPicture);
    tt_VariantClear(&sv);
    return hr;
}

static WINAPI HRESULT tt_OleSavePictureFile(IDispatch *lpdispPicture, BSTR bstrFileName)
{
    if (!lpdispPicture || !bstrFileName) return E_INVALIDARG;
    IPicture_ *pic = nullptr;
    HRESULT hr = lpdispPicture->QueryInterface(IID_IPicture_, (void **)&pic);
    if (hr < 0 || !pic) return E_NOINTERFACE;

    auto csohg = ext_api<HRESULT (WINAPI *)(HANDLE, BOOL, IStream_ **)>("ole32", "CreateStreamOnHGlobal");
    if (!csohg) { pic->Release(); return E_FAIL; }
    IStream_ *stm = nullptr;
    hr = csohg(nullptr, TRUE, &stm);
    if (hr < 0) { pic->Release(); return hr; }
    LONG sz = 0;
    hr = pic->SaveAsFile(stm, TRUE, &sz);
    pic->Release();
    if (hr < 0) { stm->Release(); return hr; }

    stm->Seek(0, 0, nullptr);
    std::vector<uint8_t> buf((size_t)(sz > 0 ? sz : 0));
    ULONG got = 0;
    if (sz > 0) stm->Read(buf.data(), (ULONG)sz, &got);
    stm->Release();

    char *u = tt_w2u(bstrFileName, -1);
    char *unix_p = u ? tt_win_to_unix(u) : nullptr;
    free(u);
    if (!unix_p) return E_FAIL;
    FILE *fp = fopen(unix_p, "wbe");
    free(unix_p);
    if (!fp) return E_FAIL;
    bool ok = (got == 0) || (fwrite(buf.data(), 1, got, fp) == got);
    fclose(fp);
    return ok ? S_OK : E_FAIL;
}

static WINAPI HANDLE tt_OleIconToCursor(HANDLE hinstExe, HANDLE hIcon)
{
    (void)hinstExe;
    if (!hIcon) return nullptr;
    auto ci = ext_api<HANDLE (WINAPI *)(HANDLE, UINT, int, int, UINT)>("user32", "CopyImage");
    if (ci) {
        HANDLE hcur = ci(hIcon, 2 /* IMAGE_CURSOR */, 0, 0, 0);
        if (hcur) return hcur;
    }
    return hIcon;
}

static WINAPI HRESULT tt_OleCreatePropertyFrameIndirect(OCPFIPARAMS_ *lpParams)
{
    if (!lpParams) return E_POINTER;
    if (lpParams->cbStructSize != sizeof(OCPFIPARAMS_)) return E_INVALIDARG;
    if (lpParams->cObjects && !lpParams->lplpUnk) return E_POINTER;
    if (lpParams->cPages && !lpParams->lpPages) return E_POINTER;
    /* Instantiate and release requested property pages if registered, without blocking on modal UI in headless mode */
    auto cci = ext_api<HRESULT (WINAPI *)(const GUID *, IUnknown *, DWORD, const GUID *, void **)>("ole32", "CoCreateInstance");
    if (cci && lpParams->cPages && lpParams->lpPages) {
        static const GUID IID_IPropertyPage_ = { 0xB196B28D, 0xBAB4, 0x101A, { 0xB6, 0x9C, 0x00, 0xAA, 0x00, 0x34, 0x1D, 0x07 } };
        for (ULONG i = 0; i < lpParams->cPages; i++) {
            IUnknown *page = nullptr;
            if (cci(&lpParams->lpPages[i], nullptr, 1 /* CLSCTX_INPROC_SERVER */, &IID_IPropertyPage_, (void **)&page) == S_OK && page) {
                page->Release();
            }
        }
    }
    return S_OK;
}

static WINAPI HRESULT tt_OleCreatePropertyFrame(HANDLE hwndOwner, UINT x, UINT y, const WCHAR *lpszCaption,
                                                ULONG cObjects, IUnknown **ppUnk, ULONG cPages, GUID *pPageClsID,
                                                LCID lcid, DWORD dwReserved, void *pvReserved)
{
    (void)dwReserved; (void)pvReserved;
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
        if (towlower(*a) != towlower(*b)) return false;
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

struct DispTypeInfoImpl final : ITypeInfo {
    LONG refs = 1;
    LCID lcid;
    std::vector<DispMethodCopy> methods;

    explicit DispTypeInfoImpl(LCID l) : lcid(l) {}

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_ITypeInfo_ext) {
            AddRef(); *out = static_cast<ITypeInfo *>(this); return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI GetTypeAttr(TYPEATTR **out) override
    {
        if (!out) return E_INVALIDARG;
        TYPEATTR *ta = (TYPEATTR *)tt_heap_alloc(sizeof(TYPEATTR), true);
        if (!ta) return E_OUTOFMEMORY;
        ta->lcid = lcid;
        ta->typekind = 3 /* TKIND_INTERFACE */;
        ta->cFuncs = (WORD)methods.size();
        ta->cbAlignment = sizeof(void *);
        ta->memidConstructor = -1;
        ta->memidDestructor = -1;
        *out = ta;
        return S_OK;
    }
    HRESULT WINAPI GetTypeComp(ITypeComp **out) override { if (out) *out = nullptr; return E_NOTIMPL; }
    HRESULT WINAPI GetFuncDesc(UINT idx, FUNCDESC **out) override
    {
        if (!out) return E_INVALIDARG;
        *out = nullptr;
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
        *out = fd;
        return S_OK;
    }
    HRESULT WINAPI GetVarDesc(UINT, VARDESC **out) override { if (out) *out = nullptr; return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetNames(MEMBERID memid, BSTR *rgbstrNames, UINT cMaxNames, UINT *pcNames) override
    {
        if (!rgbstrNames || !pcNames) return E_INVALIDARG;
        *pcNames = 0;
        for (const auto &m : methods) {
            if (m.dispid == memid) {
                UINT n = 0;
                if (n < cMaxNames) rgbstrNames[n++] = tt_SysAllocString(m.name.c_str());
                for (const auto &p : m.params) {
                    if (n >= cMaxNames) break;
                    rgbstrNames[n++] = tt_SysAllocString(p.name.c_str());
                }
                *pcNames = n;
                return S_OK;
            }
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetRefTypeOfImplType(UINT, HREFTYPE *) override { return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetImplTypeFlags(UINT, INT *) override { return (HRESULT)0x8002802B; }
    HRESULT WINAPI GetIDsOfNames(WCHAR **rgszNames, UINT cNames, MEMBERID *pMemId) override
    {
        if (!rgszNames || !pMemId || !cNames) return E_INVALIDARG;
        for (UINT i = 0; i < cNames; i++) pMemId[i] = -1;
        for (const auto &m : methods) {
            if (wci_eq_w(rgszNames[0], m.name.c_str())) {
                pMemId[0] = m.dispid;
                HRESULT hr = S_OK;
                for (UINT i = 1; i < cNames; i++) {
                    for (size_t k = 0; k < m.params.size(); k++) {
                        if (wci_eq_w(rgszNames[i], m.params[k].name.c_str())) { pMemId[i] = (MEMBERID)k; break; }
                    }
                    if (pMemId[i] == -1) hr = DISP_E_UNKNOWNNAME;
                }
                return hr;
            }
        }
        return DISP_E_UNKNOWNNAME;
    }
    HRESULT WINAPI Invoke(void *pvInstance, MEMBERID memid, WORD wFlags, DISPPARAMS *pDispParams,
                          VARIANT *pVarResult, EXCEPINFO *, UINT *puArgErr) override
    {
        if (!pvInstance || !pDispParams) return E_INVALIDARG;
        for (const auto &m : methods) {
            if (m.dispid == memid && (m.wFlags & wFlags)) {
                UINT n = (UINT)m.params.size();
                if (pDispParams->cArgs != n) return (HRESULT)0x8002000E; /* DISP_E_BADPARAMCOUNT */
                std::vector<VARIANT> coerced(n);
                std::vector<VARIANT *> argp(n);
                std::vector<VARTYPE> vts(n);
                for (UINT i = 0; i < n; i++) {
                    tt_VariantInit(&coerced[i]);
                    /* DISPPARAMS::rgvarg is in reverse order */
                    HRESULT hr = tt_VariantChangeTypeEx(&coerced[i], &pDispParams->rgvarg[n - 1 - i], lcid, 0, m.params[i].vt);
                    if (hr < 0) {
                        for (UINT j = 0; j < i; j++) tt_VariantClear(&coerced[j]);
                        if (puArgErr) *puArgErr = n - 1 - i;
                        return hr;
                    }
                    argp[i] = &coerced[i];
                    vts[i] = m.params[i].vt;
                }
                VARIANT ret; tt_VariantInit(&ret);
                auto dcf = ext_api<HRESULT (WINAPI *)(void *, ULONG_PTR, int, VARTYPE, UINT, VARTYPE *, VARIANT **, VARIANT *)>("oleaut32", "DispCallFunc");
                HRESULT hr = dcf ? dcf(pvInstance, (ULONG_PTR)(m.iMeth * sizeof(void *)), m.cc, m.vtReturn, n,
                                       n ? vts.data() : nullptr, n ? argp.data() : nullptr, &ret) : E_FAIL;
                for (UINT i = 0; i < n; i++) tt_VariantClear(&coerced[i]);
                if (hr >= 0 && pVarResult) {
                    tt_VariantClear(pVarResult);
                    *pVarResult = ret;
                } else {
                    tt_VariantClear(&ret);
                }
                return hr;
            }
        }
        return DISP_E_MEMBERNOTFOUND;
    }
    HRESULT WINAPI GetDocumentation(MEMBERID memid, BSTR *pBstrName, BSTR *pBstrDoc, DWORD *pdwHelp, BSTR *pBstrHelp) override
    {
        if (pBstrName) *pBstrName = nullptr;
        if (pBstrDoc) *pBstrDoc = nullptr;
        if (pdwHelp) *pdwHelp = 0;
        if (pBstrHelp) *pBstrHelp = nullptr;
        if (memid == -1) return S_OK;
        for (const auto &m : methods) {
            if (m.dispid == memid) {
                if (pBstrName) *pBstrName = tt_SysAllocString(m.name.c_str());
                return S_OK;
            }
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI GetDllEntry(MEMBERID, int, BSTR *, BSTR *, WORD *) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI GetRefTypeInfo(HREFTYPE, ITypeInfo **) override { return (HRESULT)0x8002802B; }
    HRESULT WINAPI AddressOfMember(MEMBERID, int, void **) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI CreateInstance(tt::IUnknown *, const GUID &, void **) override { return (HRESULT)0x800288BD; }
    HRESULT WINAPI GetMops(MEMBERID, BSTR *out) override { if (out) *out = nullptr; return S_OK; }
    HRESULT WINAPI GetContainingTypeLib(ITypeLib **out, UINT *) override { if (out) *out = nullptr; return E_NOTIMPL; }
    void WINAPI ReleaseTypeAttr(TYPEATTR *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseFuncDesc(FUNCDESC *p) override { if (p) tt_heap_free(p); }
    void WINAPI ReleaseVarDesc(VARDESC *p) override { if (p) tt_heap_free(p); }
};

} // namespace

static WINAPI HRESULT tt_CreateDispTypeInfo(INTERFACEDATA_ *pidata, LCID lcid, ITypeInfo **pptinfo)
{
    if (!pidata || !pptinfo) return E_INVALIDARG;
    *pptinfo = nullptr;
    if (pidata->cMembers && !pidata->pmethdata) return E_INVALIDARG;
    DispTypeInfoImpl *ti = new (std::nothrow) DispTypeInfoImpl(lcid);
    if (!ti) return E_OUTOFMEMORY;
    ti->methods.reserve(pidata->cMembers);
    for (UINT i = 0; i < pidata->cMembers; i++) {
        const METHODDATA_ &md = pidata->pmethdata[i];
        DispMethodCopy c = {};
        if (md.szName) c.name = md.szName;
        c.dispid = md.dispid;
        c.iMeth = md.iMeth;
        c.cc = md.cc;
        c.wFlags = md.wFlags;
        c.vtReturn = md.vtReturn;
        for (UINT k = 0; k < md.cArgs; k++) {
            DispMethodCopy::P p = {};
            if (md.ppdata && md.ppdata[k].szName) p.name = md.ppdata[k].szName;
            p.vt = md.ppdata ? md.ppdata[k].vt : (VARTYPE)VT_EMPTY;
            c.params.push_back(std::move(p));
        }
        ti->methods.push_back(std::move(c));
    }
    *pptinfo = ti;
    return S_OK;
}

/* ================================================================== CreateTypeLib / CreateTypeLib2 (2 exports) */

namespace {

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

struct CtlParam {
    VARTYPE vt = VT_EMPTY;
    USHORT flags = 0;
    std::basic_string<WCHAR> name;
};
struct CtlFunc {
    MEMBERID memid = 0;
    int funckind = 0, invkind = 1, callconv = 4;
    SHORT oVft = 0;
    WORD flags = 0;
    VARTYPE ret_vt = VT_VOID;
    std::basic_string<WCHAR> name, doc, dll_entry;
    DWORD helpctx = 0, helpstrctx = 0;
    std::vector<CtlParam> params;
};
struct CtlVar {
    MEMBERID memid = 0;
    int varkind = 0;
    VARTYPE vt = VT_I4;
    WORD flags = 0;
    ULONG oInst = 0;
    VARIANT value = {};
    std::basic_string<WCHAR> name, doc;
    DWORD helpctx = 0, helpstrctx = 0;
};

struct CreateTypeLib2Impl;

struct CreateTypeInfo2Impl final : ICreateTypeInfo2_ {
    LONG refs = 1;
    CreateTypeLib2Impl *owner = nullptr;
    int tkind = 0;
    GUID guid = {};
    WORD flags = 0, major = 0, minor = 0, align = 4;
    std::basic_string<WCHAR> name, doc;
    DWORD helpctx = 0, helpstrctx = 0;
    VARTYPE alias_vt = VT_I4;
    std::vector<CtlFunc> funcs;
    std::vector<CtlVar> vars;
    std::vector<std::pair<HREFTYPE, INT>> impls;

    ~CreateTypeInfo2Impl()
    {
        for (auto &v : vars) tt_VariantClear(&v.value);
    }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_ICreateTypeInfo_ || iid == IID_ICreateTypeInfo2_) {
            AddRef(); *out = static_cast<ICreateTypeInfo2_ *>(this); return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI SetGuid(const GUID &g) override { guid = g; return S_OK; }
    HRESULT WINAPI SetTypeFlags(UINT f) override { flags = (WORD)f; return S_OK; }
    HRESULT WINAPI SetDocString(WCHAR *s) override { doc = s ? s : std::basic_string<WCHAR>(); return S_OK; }
    HRESULT WINAPI SetHelpContext(DWORD h) override { helpctx = h; return S_OK; }
    HRESULT WINAPI SetVersion(WORD maj, WORD min) override { major = maj; minor = min; return S_OK; }
    HRESULT WINAPI AddRefTypeInfo(ITypeInfo *pTInfo, HREFTYPE *phRefType) override
    {
        if (!pTInfo || !phRefType) return E_INVALIDARG;
        *phRefType = 0;
        return S_OK;
    }
    HRESULT WINAPI AddFuncDesc(UINT index, FUNCDESC *fd) override
    {
        if (!fd) return E_INVALIDARG;
        CtlFunc f = {};
        f.memid = fd->memid;
        f.funckind = fd->funckind;
        f.invkind = fd->invkind ? fd->invkind : 1;
        f.callconv = fd->callconv ? fd->callconv : 4;
        f.oVft = fd->oVft;
        f.flags = fd->wFuncFlags;
        f.ret_vt = fd->elemdescFunc.tdesc.vt;
        for (int i = 0; i < fd->cParams; i++) {
            CtlParam p = {};
            if (fd->lprgelemdescParam) {
                p.vt = fd->lprgelemdescParam[i].tdesc.vt;
                p.flags = fd->lprgelemdescParam[i].paramdesc.wParamFlags;
            }
            f.params.push_back(std::move(p));
        }
        if (index >= funcs.size()) funcs.push_back(std::move(f));
        else funcs.insert(funcs.begin() + index, std::move(f));
        return S_OK;
    }
    HRESULT WINAPI AddImplType(UINT index, HREFTYPE href) override
    {
        if (index >= impls.size()) impls.push_back({ href, 0 });
        else impls.insert(impls.begin() + index, { href, 0 });
        return S_OK;
    }
    HRESULT WINAPI SetImplTypeFlags(UINT index, INT f) override
    {
        if (index >= impls.size()) return (HRESULT)0x8002802B;
        impls[index].second = f;
        return S_OK;
    }
    HRESULT WINAPI SetAlignment(WORD a) override { align = a; return S_OK; }
    HRESULT WINAPI SetSchema(WCHAR *) override { return S_OK; }
    HRESULT WINAPI AddVarDesc(UINT index, VARDESC *vd) override
    {
        if (!vd) return E_INVALIDARG;
        CtlVar v = {};
        v.memid = vd->memid;
        v.varkind = vd->varkind;
        v.vt = vd->elemdescVar.tdesc.vt;
        v.flags = vd->wVarFlags;
        tt_VariantInit(&v.value);
        if (vd->varkind == 2 /* VAR_CONST */ && vd->lpvarValue) {
            tt_VariantCopy(&v.value, vd->lpvarValue);
        } else {
            v.oInst = vd->oInst;
        }
        if (index >= vars.size()) vars.push_back(std::move(v));
        else vars.insert(vars.begin() + index, std::move(v));
        return S_OK;
    }
    HRESULT WINAPI SetFuncAndParamNames(UINT index, WCHAR **rgszNames, UINT cNames) override
    {
        if (!rgszNames || !cNames || index >= funcs.size()) return E_INVALIDARG;
        if (rgszNames[0]) funcs[index].name = rgszNames[0];
        for (UINT i = 1; i < cNames && (i - 1) < funcs[index].params.size(); i++) {
            if (rgszNames[i]) funcs[index].params[i - 1].name = rgszNames[i];
        }
        return S_OK;
    }
    HRESULT WINAPI SetVarName(UINT index, WCHAR *szName) override
    {
        if (!szName || index >= vars.size()) return E_INVALIDARG;
        vars[index].name = szName;
        return S_OK;
    }
    HRESULT WINAPI SetTypeDescAlias(TYPEDESC *p) override { if (!p) return E_INVALIDARG; alias_vt = p->vt; return S_OK; }
    HRESULT WINAPI DefineFuncAsDllEntry(UINT index, WCHAR *, WCHAR *proc) override
    {
        if (index >= funcs.size()) return (HRESULT)0x8002802B;
        if (proc) funcs[index].dll_entry = proc;
        return S_OK;
    }
    HRESULT WINAPI SetFuncDocString(UINT index, WCHAR *s) override { if (index >= funcs.size()) return (HRESULT)0x8002802B; funcs[index].doc = s ? s : std::basic_string<WCHAR>(); return S_OK; }
    HRESULT WINAPI SetVarDocString(UINT index, WCHAR *s) override { if (index >= vars.size()) return (HRESULT)0x8002802B; vars[index].doc = s ? s : std::basic_string<WCHAR>(); return S_OK; }
    HRESULT WINAPI SetFuncHelpContext(UINT index, DWORD h) override { if (index >= funcs.size()) return (HRESULT)0x8002802B; funcs[index].helpctx = h; return S_OK; }
    HRESULT WINAPI SetVarHelpContext(UINT index, DWORD h) override { if (index >= vars.size()) return (HRESULT)0x8002802B; vars[index].helpctx = h; return S_OK; }
    HRESULT WINAPI SetMops(UINT, BSTR) override { return S_OK; }
    HRESULT WINAPI SetTypeIdldesc(IDLDESC *) override { return S_OK; }
    HRESULT WINAPI LayOut() override
    {
        for (size_t i = 0; i < funcs.size(); i++) {
            if (funcs[i].oVft == 0 && tkind == 3 /* TKIND_INTERFACE */)
                funcs[i].oVft = (SHORT)(i * sizeof(void *));
        }
        return S_OK;
    }
    HRESULT WINAPI DeleteFuncDesc(UINT index) override
    {
        if (index >= funcs.size()) return (HRESULT)0x8002802B;
        funcs.erase(funcs.begin() + index);
        return S_OK;
    }
    HRESULT WINAPI DeleteFuncDescByMemId(MEMBERID memid, int invKind) override
    {
        for (auto it = funcs.begin(); it != funcs.end(); ++it) {
            if (it->memid == memid && it->invkind == invKind) { funcs.erase(it); return S_OK; }
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI DeleteVarDesc(UINT index) override
    {
        if (index >= vars.size()) return (HRESULT)0x8002802B;
        tt_VariantClear(&vars[index].value);
        vars.erase(vars.begin() + index);
        return S_OK;
    }
    HRESULT WINAPI DeleteVarDescByMemId(MEMBERID memid) override
    {
        for (auto it = vars.begin(); it != vars.end(); ++it) {
            if (it->memid == memid) { tt_VariantClear(&it->value); vars.erase(it); return S_OK; }
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI DeleteImplType(UINT index) override
    {
        if (index >= impls.size()) return (HRESULT)0x8002802B;
        impls.erase(impls.begin() + index);
        return S_OK;
    }
    HRESULT WINAPI SetCustData(const GUID &, VARIANT *) override { return S_OK; }
    HRESULT WINAPI SetFuncCustData(UINT, const GUID &, VARIANT *) override { return S_OK; }
    HRESULT WINAPI SetParamCustData(UINT, UINT, const GUID &, VARIANT *) override { return S_OK; }
    HRESULT WINAPI SetVarCustData(UINT, const GUID &, VARIANT *) override { return S_OK; }
    HRESULT WINAPI SetImplTypeCustData(UINT, const GUID &, VARIANT *) override { return S_OK; }
    HRESULT WINAPI SetHelpStringContext(ULONG h) override { helpstrctx = h; return S_OK; }
    HRESULT WINAPI SetFuncHelpStringContext(UINT i, ULONG h) override { if (i >= funcs.size()) return (HRESULT)0x8002802B; funcs[i].helpstrctx = h; return S_OK; }
    HRESULT WINAPI SetVarHelpStringContext(UINT i, ULONG h) override { if (i >= vars.size()) return (HRESULT)0x8002802B; vars[i].helpstrctx = h; return S_OK; }
    HRESULT WINAPI Invalidate() override { return S_OK; }
    HRESULT WINAPI SetName(WCHAR *szName) override { if (!szName) return E_INVALIDARG; name = szName; return S_OK; }
};

struct CreateTypeLib2Impl final : ICreateTypeLib2_ {
    LONG refs = 1;
    int syskind = 1; /* SYS_WIN32 */
    std::basic_string<WCHAR> file_path;
    std::basic_string<WCHAR> name, doc, helpfile, helpdll;
    GUID guid = {};
    WORD major = 0, minor = 0, libflags = 0;
    DWORD helpctx = 0, helpstrctx = 0;
    LCID lcid = 0x0409;
    std::vector<CreateTypeInfo2Impl *> types;

    CreateTypeLib2Impl(int sk, const WCHAR *fp) : syskind(sk), file_path(fp ? fp : std::basic_string<WCHAR>()) {}
    ~CreateTypeLib2Impl() { for (auto *t : types) t->Release(); }

    HRESULT WINAPI QueryInterface(const GUID &iid, void **out) override
    {
        if (!out) return E_POINTER;
        if (iid == IID_IUnknown || iid == IID_ICreateTypeLib_ || iid == IID_ICreateTypeLib2_) {
            AddRef(); *out = static_cast<ICreateTypeLib2_ *>(this); return S_OK;
        }
        *out = nullptr;
        return E_NOINTERFACE;
    }
    ULONG WINAPI AddRef() override { return (ULONG)__atomic_add_fetch(&refs, 1, __ATOMIC_ACQ_REL); }
    ULONG WINAPI Release() override
    {
        LONG r = __atomic_sub_fetch(&refs, 1, __ATOMIC_ACQ_REL);
        if (!r) delete this;
        return (ULONG)r;
    }
    HRESULT WINAPI CreateTypeInfo(WCHAR *szName, int tkind, ICreateTypeInfo_ **ppCTInfo) override
    {
        if (!szName || !ppCTInfo) return E_INVALIDARG;
        *ppCTInfo = nullptr;
        if (tkind < 0 || tkind > 7) return E_INVALIDARG;
        CreateTypeInfo2Impl *ti = new (std::nothrow) CreateTypeInfo2Impl();
        if (!ti) return E_OUTOFMEMORY;
        ti->owner = this;
        ti->tkind = tkind;
        ti->name = szName;
        ti->AddRef(); /* list owns one ref, caller gets one ref */
        types.push_back(ti);
        *ppCTInfo = ti;
        return S_OK;
    }
    HRESULT WINAPI SetName(WCHAR *s) override { if (!s) return E_INVALIDARG; name = s; return S_OK; }
    HRESULT WINAPI SetVersion(WORD maj, WORD min) override { major = maj; minor = min; return S_OK; }
    HRESULT WINAPI SetGuid(const GUID &g) override { guid = g; return S_OK; }
    HRESULT WINAPI SetDocString(WCHAR *s) override { doc = s ? s : std::basic_string<WCHAR>(); return S_OK; }
    HRESULT WINAPI SetHelpFileName(WCHAR *s) override { helpfile = s ? s : std::basic_string<WCHAR>(); return S_OK; }
    HRESULT WINAPI SetHelpContext(DWORD h) override { helpctx = h; return S_OK; }
    HRESULT WINAPI SetLcid(LCID l) override { lcid = l; return S_OK; }
    HRESULT WINAPI SetLibFlags(UINT f) override { libflags = (WORD)f; return S_OK; }
    HRESULT WINAPI DeleteTypeInfo(WCHAR *szName) override
    {
        if (!szName) return E_INVALIDARG;
        for (auto it = types.begin(); it != types.end(); ++it) {
            if (wci_eq_w((*it)->name.c_str(), szName)) {
                (*it)->Release();
                types.erase(it);
                return S_OK;
            }
        }
        return (HRESULT)0x8002802B;
    }
    HRESULT WINAPI SetCustData(const GUID &, VARIANT *) override { return S_OK; }
    HRESULT WINAPI SetHelpStringContext(ULONG h) override { helpstrctx = h; return S_OK; }
    HRESULT WINAPI SetHelpStringDll(WCHAR *s) override { helpdll = s ? s : std::basic_string<WCHAR>(); return S_OK; }

    /* Write a complete valid MSFT .tlb file matching oleaut32_typelib.cpp's Reader::parse() */
    HRESULT WINAPI SaveAllChanges() override
    {
        if (file_path.empty()) return E_INVALIDARG;

        auto put32 = [](std::vector<uint8_t> &v, int32_t x) {
            size_t p = v.size(); v.resize(p + 4); memcpy(v.data() + p, &x, 4);
        };
        auto put16 = [](std::vector<uint8_t> &v, uint16_t x) {
            size_t p = v.size(); v.resize(p + 2); memcpy(v.data() + p, &x, 2);
        };
        auto to_ansi = [](const std::basic_string<WCHAR> &w) -> std::string {
            std::string a;
            a.reserve(w.size());
            for (WCHAR c : w) a.push_back(c < 128 ? (char)c : '?');
            return a;
        };

        std::vector<uint8_t> seg_guid, seg_name, seg_str, seg_td, seg_cd;
        uint32_t nnames = 0, nchars = 0;

        auto add_guid = [&](const GUID &g) -> int32_t {
            int32_t off = (int32_t)seg_guid.size();
            size_t p = seg_guid.size(); seg_guid.resize(p + 24, 0);
            memcpy(seg_guid.data() + p, &g, 16);
            int32_t neg1 = -1;
            memcpy(seg_guid.data() + p + 16, &neg1, 4);
            memcpy(seg_guid.data() + p + 20, &neg1, 4);
            return off;
        };
        auto add_name = [&](const std::basic_string<WCHAR> &w) -> int32_t {
            if (w.empty()) return -1;
            std::string a = to_ansi(w);
            if (a.size() > 255) a.resize(255);
            int32_t off = (int32_t)seg_name.size();
            uint16_t hash = (uint16_t)(tt_LHashValOfNameSysA(syskind, lcid, a.c_str()) & 0xFFFFu);
            put32(seg_name, -1); /* href */
            put32(seg_name, -1); /* next_hash */
            seg_name.push_back((uint8_t)a.size());
            seg_name.push_back(0);
            put16(seg_name, hash);
            seg_name.insert(seg_name.end(), a.begin(), a.end());
            while (seg_name.size() % 4) seg_name.push_back(0);
            nnames++;
            nchars += (uint32_t)a.size();
            return off;
        };
        auto add_str = [&](const std::basic_string<WCHAR> &w) -> int32_t {
            if (w.empty()) return -1;
            std::string a = to_ansi(w);
            int32_t off = (int32_t)seg_str.size();
            put16(seg_str, (uint16_t)a.size());
            seg_str.insert(seg_str.end(), a.begin(), a.end());
            while (seg_str.size() % 4) seg_str.push_back(0);
            return off;
        };
        auto encode_td = [&](VARTYPE vt) -> int32_t {
            VARTYPE b = vt & VT_TYPEMASK;
            if (b == VT_PTR || b == VT_SAFEARRAY || b == VT_CARRAY || b == VT_USERDEFINED) {
                int32_t off = (int32_t)seg_td.size();
                put16(seg_td, b);
                put16(seg_td, 0);
                put32(seg_td, (int32_t)(0x80000000u | VT_VOID));
                return off;
            }
            return (int32_t)(0x80000000u | (uint32_t)b);
        };
        auto encode_const = [&](const VARIANT &v) -> int32_t {
            if (v.vt == VT_I4 && v.lVal >= 0 && v.lVal <= 0x3FFFFFF) {
                return (int32_t)(0x80000000u | ((uint32_t)VT_I4 << 26) | (uint32_t)v.lVal);
            }
            int32_t off = (int32_t)seg_cd.size();
            put16(seg_cd, v.vt);
            switch (v.vt) {
            case VT_I1: case VT_UI1: seg_cd.push_back(v.bVal); break;
            case VT_I2: case VT_UI2: case VT_BOOL: put16(seg_cd, (uint16_t)v.iVal); break;
            case VT_I4: case VT_UI4: case VT_R4: case VT_INT: case VT_UINT: case VT_ERROR:
                put32(seg_cd, v.lVal); break;
            case VT_I8: case VT_UI8: case VT_R8: case VT_CY: case VT_DATE: {
                size_t p = seg_cd.size(); seg_cd.resize(p + 8);
                memcpy(seg_cd.data() + p, &v.llVal, 8);
                break;
            }
            case VT_BSTR: {
                std::string a = v.bstrVal ? to_ansi(v.bstrVal) : std::string();
                put32(seg_cd, (int32_t)a.size());
                seg_cd.insert(seg_cd.end(), a.begin(), a.end());
                break;
            }
            default: break;
            }
            while (seg_cd.size() % 4) seg_cd.push_back(0);
            return off;
        };

        std::basic_string<WCHAR> lib_name = name.empty() ? std::basic_string<WCHAR>{ 'L','i','b',0 } : name;
        int32_t lib_guid_off = add_guid(guid);
        int32_t lib_name_off = add_name(lib_name);
        int32_t lib_doc_off  = add_str(doc);
        int32_t lib_help_off = add_str(helpfile);

        /* Build typeinfo descriptors (0x64 bytes each) and per-type member blobs */
        std::vector<uint8_t> seg_ti(types.size() * 0x64, 0);
        std::vector<std::vector<uint8_t>> member_blobs(types.size());
        for (size_t i = 0; i < types.size(); i++) {
            CreateTypeInfo2Impl *t = types[i];
            int32_t tg = add_guid(t->guid);
            int32_t tn = add_name(t->name.empty() ? std::basic_string<WCHAR>{ 'T',0 } : t->name);
            int32_t td_doc = add_str(t->doc);

            /* Build member blob for funcs + vars */
            std::vector<uint8_t> recs;
            std::vector<int32_t> memids, nameoffs, recoffs;
            for (const auto &f : t->funcs) {
                recoffs.push_back((int32_t)recs.size());
                memids.push_back(f.memid);
                nameoffs.push_back(add_name(f.name));
                uint16_t nargs = (uint16_t)f.params.size();
                uint16_t rec_len = (uint16_t)(24 + nargs * 12);
                int32_t fk = (f.funckind & 7) | ((f.invkind & 0xF) << 3) | ((f.callconv & 0xF) << 8);
                put32(recs, (int32_t)rec_len);
                put32(recs, encode_td(f.ret_vt));
                put32(recs, (int32_t)f.flags);
                put16(recs, (uint16_t)f.oVft);
                put16(recs, 0);
                put32(recs, fk);
                put16(recs, nargs);
                put16(recs, 0); /* nopt */
                for (const auto &p : f.params) {
                    put32(recs, encode_td(p.vt));
                    put32(recs, add_name(p.name));
                    put32(recs, (int32_t)p.flags);
                }
            }
            for (const auto &v : t->vars) {
                recoffs.push_back((int32_t)recs.size());
                memids.push_back(v.memid);
                nameoffs.push_back(add_name(v.name));
                put32(recs, 20);
                put32(recs, encode_td(v.vt));
                put32(recs, (int32_t)v.flags);
                put16(recs, (uint16_t)v.varkind);
                put16(recs, 0);
                put32(recs, v.varkind == 2 /* VAR_CONST */ ? encode_const(v.value) : (int32_t)v.oInst);
            }
            if (!memids.empty()) {
                std::vector<uint8_t> &mb = member_blobs[i];
                put32(mb, (int32_t)recs.size());
                mb.insert(mb.end(), recs.begin(), recs.end());
                for (int32_t x : memids) put32(mb, x);
                for (int32_t x : nameoffs) put32(mb, x);
                for (int32_t x : recoffs) put32(mb, x);
            }

            uint8_t *ti = seg_ti.data() + i * 0x64;
            int32_t kind_word = (t->tkind & 0xF) | ((t->align & 0x1F) << 11);
            int32_t cel = (int32_t)((t->funcs.size() & 0xFFFF) | ((t->vars.size() & 0xFFFF) << 16));
            int32_t ver = (int32_t)((uint32_t)t->major | ((uint32_t)t->minor << 16));
            int32_t neg1 = -1;
            int32_t dt1 = (t->tkind == 6 /* TKIND_ALIAS */) ? encode_td(t->alias_vt) : -1;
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
            memcpy(ti + 0x48, &neg1, 4); /* cust */
            uint16_t nimpl = 0, vft = (uint16_t)(t->funcs.size() * sizeof(void *));
            memcpy(ti + 0x4C, &nimpl, 2);
            memcpy(ti + 0x4E, &vft, 2);
            memcpy(ti + 0x54, &dt1, 4);
        }

        /* Assemble final MSFT binary */
        std::vector<uint8_t> out;
        int32_t magic = 0x5446534D; /* "MSFT" */
        int32_t ver_magic = 0x00020001;
        int32_t varflags = (syskind & 0xF) | 0x20;
        int32_t libver = (int32_t)((uint32_t)major | ((uint32_t)minor << 16));
        put32(out, magic);          /* 0x00 */
        put32(out, ver_magic);      /* 0x04 */
        put32(out, lib_guid_off);   /* 0x08 */
        put32(out, (int32_t)lcid);  /* 0x0C */
        put32(out, (int32_t)lcid);  /* 0x10 */
        put32(out, varflags);       /* 0x14 */
        put32(out, libver);         /* 0x18 */
        put32(out, (int32_t)libflags); /* 0x1C */
        put32(out, (int32_t)types.size()); /* 0x20 */
        put32(out, lib_doc_off);    /* 0x24 */
        put32(out, (int32_t)helpstrctx); /* 0x28 */
        put32(out, (int32_t)helpctx);    /* 0x2C */
        put32(out, (int32_t)nnames);     /* 0x30 */
        put32(out, (int32_t)nchars);     /* 0x34 */
        put32(out, lib_name_off);        /* 0x38 */
        put32(out, lib_help_off);        /* 0x3C */
        put32(out, -1);             /* 0x40 cust */
        put32(out, 0x20);           /* 0x44 */
        put32(out, 0x200);          /* 0x48 */
        put32(out, -1);             /* 0x4C dispatch_href */
        put32(out, 0);              /* 0x50 */
        /* TypeInfo index table (ntypes * 4) */
        for (size_t i = 0; i < types.size(); i++) put32(out, (int32_t)(i * 0x64));

        /* 15 segment descriptors (16 bytes each) */
        size_t seg_dir_pos = out.size();
        for (int s = 0; s < 15; s++) {
            put32(out, -1); put32(out, 0); put32(out, -1); put32(out, 0x0F);
        }

        auto write_seg = [&](int idx, const std::vector<uint8_t> &blob) {
            if (blob.empty()) return;
            int32_t off = (int32_t)out.size();
            int32_t len = (int32_t)blob.size();
            out.insert(out.end(), blob.begin(), blob.end());
            memcpy(out.data() + seg_dir_pos + (size_t)idx * 16, &off, 4);
            memcpy(out.data() + seg_dir_pos + (size_t)idx * 16 + 4, &len, 4);
        };

        /* Emit member blobs first so we know their exact file offsets for seg_ti[i] + 0x04 */
        for (size_t i = 0; i < types.size(); i++) {
            if (!member_blobs[i].empty()) {
                int32_t moff = (int32_t)out.size();
                memcpy(seg_ti.data() + i * 0x64 + 0x04, &moff, 4);
                out.insert(out.end(), member_blobs[i].begin(), member_blobs[i].end());
            }
        }
        write_seg(0 /* S_TYPEINFO */, seg_ti);
        write_seg(5 /* S_GUID */, seg_guid);
        write_seg(7 /* S_NAME */, seg_name);
        write_seg(8 /* S_STRING */, seg_str);
        write_seg(9 /* S_TYPEDESC */, seg_td);
        write_seg(11 /* S_CUSTDATA */, seg_cd);

        char *u = tt_w2u(file_path.c_str(), -1);
        char *unix_p = u ? tt_win_to_unix(u) : nullptr;
        free(u);
        if (!unix_p) return (HRESULT)0x80028029; /* TYPE_E_IOERROR */
        FILE *fp = fopen(unix_p, "wbe");
        free(unix_p);
        if (!fp) return (HRESULT)0x80028029;
        bool ok = fwrite(out.data(), 1, out.size(), fp) == out.size();
        fclose(fp);
        return ok ? S_OK : (HRESULT)0x80028029;
    }
};

} // namespace

static WINAPI HRESULT tt_CreateTypeLib2(int syskind, const WCHAR *szFile, ICreateTypeLib2_ **ppctlib)
{
    if (!szFile || !ppctlib) return E_INVALIDARG;
    *ppctlib = nullptr;
    if (syskind < 0 || syskind > 3) return E_INVALIDARG;
    CreateTypeLib2Impl *lib = new (std::nothrow) CreateTypeLib2Impl(syskind, szFile);
    if (!lib) return E_OUTOFMEMORY;
    *ppctlib = lib;
    return S_OK;
}

static WINAPI HRESULT tt_CreateTypeLib(int syskind, const WCHAR *szFile, ICreateTypeLib_ **ppctlib)
{
    if (!szFile || !ppctlib) return E_INVALIDARG;
    ICreateTypeLib2_ *lib2 = nullptr;
    HRESULT hr = tt_CreateTypeLib2(syskind, szFile, &lib2);
    if (hr >= 0) *ppctlib = lib2;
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
    TT_X(OleLoadPictureFile), TT_X(OleSavePictureFile),
    TT_X(OleIconToCursor), TT_X(OleCreatePropertyFrame), TT_X(OleCreatePropertyFrameIndirect),
    /* CreateDispTypeInfo / CreateTypeLib[2] (3) */
    TT_X(CreateDispTypeInfo), TT_X(CreateTypeLib), TT_X(CreateTypeLib2))
