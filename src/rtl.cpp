/*
 * ntdll runtime-library helpers and small kernel32 conversions that real programs import:
 * Ldr module/procedure lookup, Rtl strings, CRC32, GUID strings, NT time conversions, PE image
 * directory/section helpers, bitmaps, RtlUniform/RtlRandom, IPv4 text conversion, IsTextUnicode,
 * DOS date/time, code page information, working-set sizes and number/currency formatting.
 *
 * Written from Windows' documented and observed behaviour (tests/rtl.c has the cases).
 */
#include "titania.h"
#include "nt_hook_call.h"

extern WINAPI FARPROC tt_gpa_internal(HMODULE h, LPCSTR name);   /* loader_api.cpp */
extern HMODULE tt_load_library_ex_w_internal(LPCWSTR name, HANDLE f, DWORD flags, const void *caller);
extern WINAPI HMODULE tt_gmh_w_internal(LPCWSTR name);
extern WINAPI BOOL tt_gmh_ex_w_internal(DWORD flags, LPCWSTR name, HMODULE *out);
#include "util/crc32.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/guest_raise.h"
#include "util/try_alloc.h"
#include "util/guid.h"
#include "util/handle_rights.h"
#include "util/filetime.h"
#include "util/utf16.h"
#include "util/pe_view.h"
#include "util/time64.h"
#include "util/unwind_undo.h"
#include "module_lookup.h"
#include "proc_page.h"
#include "com.h"
#include "nls.h"
#include <string>
#include <string_view>
#include <vector>
#include <limits.h>
#include <time.h>

#define TT_NOSP __attribute__((no_stack_protector))

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017,
    ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_DLL_NOT_FOUND = (NTSTATUS)0xC0000135,
    ST_PROCEDURE_NOT_FOUND = (NTSTATUS)0xC0000139, ST_ORDINAL_NOT_FOUND = (NTSTATUS)0xC0000138, ST_INVALID_IMAGE_FORMAT = (NTSTATUS)0xC000007B;
constexpr uint64_t TICKS_PER_SEC = TT_FT_TICKS_PER_SEC, SECS_1601_TO_1970 = TT_FT_EPOCH_SEC, SECS_1601_TO_1980 = 11960006400ull;

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
union LARGE_INTEGER { struct { DWORD LowPart; LONG HighPart; }; int64_t QuadPart; };
struct ANSI_STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };
struct TIME_FIELDS { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; };
struct RTL_BITMAP { ULONG SizeOfBitMap; TT_PAD64(pad) ULONG *Buffer; };


/* ---- civil dates (proleptic Gregorian, days since 1601-01-01; 134774 days before 1970-01-01) ---- */
constexpr int64_t DAYS_1601_TO_1970 = 134774LL;
WINAPI TT_NOSP void time_to_fields(int64_t t, TIME_FIELDS *f)
{
    int64_t ms = t / 10000, days = ms / 86400000, rem = ms % 86400000;
    int64_t y; int m, d;
    tt_civil_from_days(days - DAYS_1601_TO_1970, &y, &m, &d);
    f->Year = (SHORT)y; f->Month = (SHORT)m; f->Day = (SHORT)d;
    f->Hour = (SHORT)(rem / 3600000); f->Minute = (SHORT)(rem / 60000 % 60); f->Second = (SHORT)(rem / 1000 % 60);
    f->Milliseconds = (SHORT)(rem % 1000);
    f->Weekday = (SHORT)((days + 1) % 7);                   /* 1601-01-01 was a Monday */
}
WINAPI TT_NOSP bool fields_to_time(const TIME_FIELDS *f, int64_t *t)
{
    if (f->Year < 1601 || f->Month < 1 || f->Month > 12 || f->Day < 1 || f->Day > tt_days_in_month(f->Year, f->Month) ||
        f->Hour < 0 || f->Hour > 23 || f->Minute < 0 || f->Minute > 59 || f->Second < 0 || f->Second > 59 ||
        f->Milliseconds < 0 || f->Milliseconds > 999)
        return false;
    int64_t days = tt_days_from_civil(f->Year, f->Month, f->Day) + DAYS_1601_TO_1970;
    *t = ((days * 86400 + f->Hour * 3600 + f->Minute * 60 + f->Second) * 1000 + f->Milliseconds) * 10000;
    return true;
}

/* ---- bitmaps (WINAPI + no_stack_protector so x64 callers incur 0 XMM6-15 spills) ---- */
inline __attribute__((always_inline)) bool bit(const RTL_BITMAP *b, ULONG i) { return (b->Buffer[i >> 5] >> (i & 31)) & 1u; }
WINAPI __attribute__((no_stack_protector)) void set_range(RTL_BITMAP *b, ULONG start, ULONG count, bool on)
{
    while (count) {
        ULONG w = start >> 5, s = start & 31, n = count < 32 - s ? count : 32 - s;
        ULONG mask = (n == 32 ? ~0u : ((1u << n) - 1)) << s;
        if (on) b->Buffer[w] |= mask; else b->Buffer[w] &= ~mask;
        start += n; count -= n;
    }
}
WINAPI __attribute__((no_stack_protector)) bool range_is(const RTL_BITMAP *b, ULONG start, ULONG count, bool on)
{
    while (count) {
        ULONG w = start >> 5, s = start & 31, n = count < 32 - s ? count : 32 - s;
        ULONG mask = (n == 32 ? ~0u : ((1u << n) - 1)) << s, v = b->Buffer[w] & mask;
        if (on ? v != mask : v != 0) return false;
        start += n; count -= n;
    }
    return true;
}
/* the first run of count bits equal to on, starting at hint and wrapping; ~0u if none */
WINAPI __attribute__((no_stack_protector)) ULONG find_run(const RTL_BITMAP *b, ULONG count, ULONG hint, bool on)
{
    ULONG size = b->SizeOfBitMap;
    if (!count || count > size) return count ? ~0u : 0;   /* Win11 26100 (S142-WO-20): count==0 returns 0, ignoring hint */
    if (hint >= size) hint = 0;
    auto scan = [&](ULONG from, ULONG to) -> ULONG {   /* run start in [from, to) */
        if (from >= to) return ~0u;
        ULONG limit = to - 1 + count;
        if (limit > size) limit = size;
        ULONG run = 0;
        for (ULONG i = from; i < limit; i++) {
            if ((i & 31) == 0 && run == 0 && size - i >= 32) {
                ULONG w = b->Buffer[i >> 5];
                if (on ? w == 0 : w == ~0u) { i += 31; continue; }   /* a whole word that cannot start or continue a run */
            }
            if (bit(b, i) == on) { if (++run == count) return i - (count - 1); }
            else run = 0;
        }
        return ~0u;
    };
    ULONG r = scan(hint, size - count + 1);
    if (r == ~0u && hint) r = scan(0, hint < size - count + 1 ? hint : size - count + 1);
    return r;
}
inline __attribute__((always_inline)) ULONG popcnt32(ULONG x)
{
    x -= (x >> 1) & 0x55555555u;
    x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
    return (((x + (x >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24;
}
WINAPI __attribute__((no_stack_protector)) ULONG count_set(const RTL_BITMAP *b)
{
    ULONG n = 0, words = b->SizeOfBitMap >> 5, tail = b->SizeOfBitMap & 31;
    for (ULONG i = 0; i < words; i++) n += popcnt32(b->Buffer[i]);
    if (tail) n += popcnt32(b->Buffer[words] & ((1u << tail) - 1));
    return n;
}
WINAPI __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) void fill_all_bits(RTL_BITMAP *b, ULONG val)
{
    if (!b || !b->Buffer) return;
    ULONG *p = b->Buffer;
    size_t words = (size_t)(((uint64_t)b->SizeOfBitMap + 31u) >> 5);
    for (size_t i = 0; i < words; i++) p[i] = val;
}

/* ---- PE images (fault-safe per-header probing via pe_view.h) ---- */
struct section { char name[8]; DWORD vsize, va, rawsize, rawptr, relocs, lines; WORD nrelocs, nlines; DWORD flags; };
WINAPI __attribute__((noinline, no_stack_protector)) const section *rva_section(const uint8_t *nt, DWORD rva)
{
    return (const section *)tt_pe_probe_rva_section(nt, rva);
}

/* ---- number formatting ---- */
struct numfmt { UINT digits, leading, grouping; std::u16string dec, thou; UINT neg, pos; std::u16string sym; std::u16string group_str; };

bool parse_number(const std::u16string &wval, bool *neg, std::string *ip, std::string *fp, bool *oom)
{
    *neg = false; *oom = false; ip->clear(); fp->clear();
    if (wval.empty()) return true;   /* Windows formats "" as 0 */
    size_t i = 0;
    if (wval[0] == u'-') { *neg = true; i = 1; }
    bool dot = false;
    size_t ip_n = 0, fp_n = 0;
    for (size_t k = i; k < wval.size(); k++) {
        char16_t c = wval[k];
        if (c >= u'0' && c <= u'9') { if (dot) fp_n++; else ip_n++; }
        else if (c == u'.' && !dot) dot = true;
        else return false;
    }
    if (!ip_n && !fp_n) return false;
    if (!tt::try_str_reserve(*ip, ip_n) || !tt::try_str_reserve(*fp, fp_n)) { *oom = true; return false; }
    dot = false;
    for (size_t k = i; k < wval.size(); k++) {
        char16_t c = wval[k];
        if (c == u'.') dot = true;
        else (dot ? fp : ip)->push_back((char)c);
    }
    return true;
}
/* digits rounded half up to n fraction digits */
bool round_to(std::string &ip, std::string &fp, UINT n)
{
    if (fp.size() <= n) {
        if (!tt::try_str_reserve(fp, n)) return false;
        fp.append(n - fp.size(), '0');
        return true;
    }
    bool up = fp[n] >= '5';
    fp.resize(n);
    if (!up) return true;
    for (size_t i = fp.size(); i-- > 0; ) {
        if (fp[i] == '9') fp[i] = '0';
        else { fp[i]++; return true; }
    }
    for (size_t i = ip.size(); i-- > 0; ) {
        if (ip[i] == '9') ip[i] = '0';
        else { ip[i]++; return true; }
    }
    if (!tt::try_str_reserve(ip, ip.size() + 1)) return false;
    ip.insert(ip.begin(), '1');
    return true;
}
/* NUMBERFMT.Grouping: group sizes as decimal digits, most significant first, applied from the decimal
 * point outward (23 = 2, then 3s); the last size repeats unless the value ends in 0 (230 = 2, 3, then
 * none). A 0 between sizes is an empty group: another separator at the same place (203 = "1,234,567,,89").
 * (Bug: a 0 in the middle stopped the grouping.) */
bool group_sizes(const std::string &ip, const std::vector<int> &sizes, bool repeat, const std::u16string &sep, std::u16string &out)
{
    out.clear();
    size_t cuts_n = 0;
    if (!tt::checked_add(ip.size(), (size_t)1, &cuts_n)) return false;
    std::vector<int> cuts;
    if (!tt::try_vec_grow(cuts, cuts_n)) return false;
    cuts.assign(cuts_n, 0);
    size_t at = ip.size(), total_cuts = 0;
    bool any = false;
    for (int s : sizes) if (s) any = true;
    for (size_t i = 0; any && !sizes.empty(); ) {
        size_t sz = (size_t)sizes[i];
        if (sz && at <= sz) break;
        at -= sz;
        cuts[at]++;
        if (!tt::checked_add(total_cuts, (size_t)1, &total_cuts)) return false;
        if (i + 1 < sizes.size()) i++;
        else if (!repeat) break;
    }
    size_t sep_chars = 0, total_chars = 0;
    if (!tt::checked_mul(total_cuts, sep.size(), &sep_chars) ||
        !tt::checked_add(ip.size(), sep_chars, &total_chars) ||
        total_chars >= (size_t)INT_MAX ||
        !tt::try_str_reserve(out, total_chars))
        return false;
    for (size_t i = 0; i < ip.size(); i++) { for (int k = 0; k < cuts[i]; k++) out += sep; out += (char16_t)ip[i]; }
    return true;
}
bool group(const std::string &ip, UINT grouping, const std::u16string &sep, std::u16string &out)
{
    std::vector<int> sizes;
    for (UINT v = grouping; v; v /= 10) sizes.insert(sizes.begin(), (int)(v % 10));
    bool repeat = true;
    if (!sizes.empty() && sizes.back() == 0) { sizes.pop_back(); repeat = false; }
    return group_sizes(ip, sizes, repeat, sep, out);
}
bool group_from_str(const std::string &ip, const std::u16string &gstr, const std::u16string &sep, std::u16string &out)
{
    std::vector<int> sizes;
    for (char16_t c : gstr) if (c >= u'0' && c <= u'9') sizes.push_back((int)(c - u'0'));
    while (!sizes.empty() && sizes.front() == 0) sizes.erase(sizes.begin());
    /* Win11 10.0.26100 LOCALE_SGROUPING: a single trailing ";0" repeats the preceding group size
     * ("3;0"), whereas ";0;0" stops repeating and each additional ";0" emits an empty group separator
     * ("2;0;0" -> "12345678,90", "2;0;0;0" -> "12345678,,90", "2;0;0;0;0" -> "12345678,,,90", locale.c:1598-1600). */
    bool repeat = false;
    if (!sizes.empty() && sizes.back() == 0) {
        sizes.pop_back();
        if (!sizes.empty() && sizes.back() == 0) sizes.pop_back();
        else repeat = !sizes.empty();
    }
    return group_sizes(ip, sizes, repeat, sep, out);
}
bool body(const numfmt &f, std::string ip, std::string fp, std::u16string &out)
{
    if (!round_to(ip, fp, f.digits)) return false;
    size_t lz = 0;
    while (lz + 1 < ip.size() && ip[lz] == '0') lz++;
    if (lz) ip.erase(0, lz);
    if (ip == "0" && !f.leading && f.digits) ip.clear();
    if (ip.empty() && (f.leading || !f.digits)) {
        if (!tt::try_str_reserve(ip, 1)) return false;
        ip = "0";
    }
    if (!(f.group_str.empty() ? group(ip, f.grouping, f.thou, out) : group_from_str(ip, f.group_str, f.thou, out)))
        return false;
    if (f.digits) {
        size_t total = 0;
        if (!tt::checked_add(out.size(), f.dec.size(), &total) ||
            !tt::checked_add(total, fp.size(), &total) ||
            total >= (size_t)INT_MAX ||
            !tt::try_str_reserve(out, total))
            return false;
        out += f.dec;
        for (char c : fp) out += (char16_t)c;
    }
    return true;
}
bool concat_u16(std::u16string &dst, std::initializer_list<std::u16string_view> parts)
{
    size_t total = 0;
    for (auto p : parts) {
        if (!tt::checked_add(total, p.size(), &total) || total >= (size_t)INT_MAX) return false;
    }
    dst.clear();
    if (!tt::try_str_reserve(dst, total)) return false;
    for (auto p : parts) dst.append(p.data(), p.size());
    return true;
}
bool is_zero(const std::u16string &s) { for (char16_t c : s) if (c >= u'1' && c <= u'9') return false; return true; }

int give(const std::u16string &s, WCHAR *out, int n)
{
    if (s.size() >= (size_t)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    int need = (int)s.size() + 1;
    if (!n) return need;
    if (n < need || !out) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    if (!tt_probe_poke_copy(out, s.c_str(), (size_t)need * sizeof(WCHAR))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
    }
    return need;
}

struct NUMBERFMTW_ { UINT NumDigits, LeadingZero, Grouping; WCHAR *lpDecimalSep, *lpThousandSep; UINT NegativeOrder; };
struct CURRENCYFMTW_ { UINT NumDigits, LeadingZero, Grouping; WCHAR *lpDecimalSep, *lpThousandSep; UINT NegativeOrder, PositiveOrder; WCHAR *lpCurrencySymbol; };
constexpr DWORD LOCALE_NOUSEROVERRIDE_ = 0x80000000, LOCALE_USE_CP_ACP_ = 0x40000000, ERROR_INVALID_FLAGS_ = 1004;

/* the locale's NUMBERFMT/CURRENCYFMT defaults (honors SetLocaleInfo user overrides unless LOCALE_NOUSEROVERRIDE) */
std::u16string locale_str_opt(const tt_nls_locale *l, DWORD type, DWORD flags)
{
    WCHAR b[64];
    int n = tt_nls_info(l, type | (flags & LOCALE_NOUSEROVERRIDE_), b, 64);
    if (n > 0) return std::u16string((const char16_t *)b, (size_t)(n - 1));
    return (const char16_t *)tt_nls_str(l, type);
}
UINT locale_uint(const tt_nls_locale *l, DWORD type, DWORD flags = 0)
{
    std::u16string ws = locale_str_opt(l, type, flags);
    UINT v = 0;
    size_t i = 0;
    while (i < ws.size() && (ws[i] == u' ' || ws[i] == u'\t')) i++;
    while (i < ws.size() && ws[i] >= u'0' && ws[i] <= u'9') v = v * 10u + (UINT)(ws[i++] - u'0');
    return v;
}

int number_format(const tt_nls_locale *loc, DWORD flags, const WCHAR *value, const NUMBERFMTW_ *fmt, WCHAR *out, int n)
{
    if (!loc || !value || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool oom = false;
    std::u16string wval;
    if (!tt_peek_guest_wstr(value, wval, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
    }
    size_t out_bytes = 0;
    if (n && (!tt::checked_mul((size_t)n, sizeof(WCHAR), &out_bytes) || !tt_mem_writable(out, out_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
    }
    NUMBERFMTW_ fs{};
    std::u16string wdec, wthou;
    if (fmt) {
        if (!tt_peek_copy(&fs, fmt, sizeof(fs))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (fs.lpDecimalSep && !tt_peek_guest_wstr(fs.lpDecimalSep, wdec, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
        if (fs.lpThousandSep && !tt_peek_guest_wstr(fs.lpThousandSep, wthou, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
    }
    if (fmt && flags) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    if (flags & ~LOCALE_NOUSEROVERRIDE_) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    numfmt f = { locale_uint(loc, 0x11, flags), locale_uint(loc, 0x12, flags), 0,
                 locale_str_opt(loc, 0x0E, flags), locale_str_opt(loc, 0x0F, flags),
                 locale_uint(loc, 0x1010, flags), 0, u"", locale_str_opt(loc, 0x10, flags) };
    if (fmt) {
        if (!fs.lpDecimalSep || !fs.lpThousandSep || fs.NegativeOrder > 4 || fs.NumDigits > 9 || fs.LeadingZero > 1) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
        }
        f = { fs.NumDigits, fs.LeadingZero, fs.Grouping, std::move(wdec), std::move(wthou), fs.NegativeOrder, 0, u"", u"" };
    }
    bool neg; std::string ip, fp;
    if (!parse_number(wval, &neg, &ip, &fp, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
    }
    std::u16string b, s;
    if (!body(f, std::move(ip), std::move(fp), b)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    if (!neg || is_zero(b)) s = std::move(b);
    else {
        bool ok = false;
        switch (f.neg) {
        case 0: ok = concat_u16(s, { u"(", b, u")" }); break;
        case 1: ok = concat_u16(s, { u"-", b }); break;
        case 2: ok = concat_u16(s, { u"- ", b }); break;
        case 3: ok = concat_u16(s, { b, u"-" }); break;
        default: ok = concat_u16(s, { b, u" -" }); break;
        }
        if (!ok) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    }
    return give(s, out, n);
}
int currency_format(const tt_nls_locale *loc, DWORD flags, const WCHAR *value, const CURRENCYFMTW_ *fmt, WCHAR *out, int n)
{
    if (!loc || !value || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool oom = false;
    std::u16string wval;
    if (!tt_peek_guest_wstr(value, wval, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
    }
    size_t out_bytes = 0;
    if (n && (!tt::checked_mul((size_t)n, sizeof(WCHAR), &out_bytes) || !tt_mem_writable(out, out_bytes))) {
        tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
    }
    CURRENCYFMTW_ fs{};
    std::u16string wdec, wthou, wsym;
    if (fmt) {
        if (!tt_peek_copy(&fs, fmt, sizeof(fs))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (fs.lpDecimalSep && !tt_peek_guest_wstr(fs.lpDecimalSep, wdec, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
        if (fs.lpThousandSep && !tt_peek_guest_wstr(fs.lpThousandSep, wthou, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
        if (fs.lpCurrencySymbol && !tt_peek_guest_wstr(fs.lpCurrencySymbol, wsym, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
    }
    if (fmt && flags) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    if (flags & ~LOCALE_NOUSEROVERRIDE_) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    numfmt f = { locale_uint(loc, 0x19, flags), locale_uint(loc, 0x12, flags), 0,
                 locale_str_opt(loc, 0x16, flags), locale_str_opt(loc, 0x17, flags),
                 locale_uint(loc, 0x1C, flags), locale_uint(loc, 0x1B, flags),
                 locale_str_opt(loc, 0x14, flags), locale_str_opt(loc, 0x18, flags) };
    if (fmt) {
        if (!fs.lpDecimalSep || !fs.lpThousandSep || !fs.lpCurrencySymbol || fs.NegativeOrder > 15 || fs.PositiveOrder > 3 ||
            fs.NumDigits > 9 || fs.LeadingZero > 1) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
        }
        f = { fs.NumDigits, fs.LeadingZero, fs.Grouping, std::move(wdec), std::move(wthou),
              fs.NegativeOrder, fs.PositiveOrder, std::move(wsym), u"" };
    }
    bool neg; std::string ip, fp;
    if (!parse_number(wval, &neg, &ip, &fp, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
    }
    std::u16string b, s;
    if (!body(f, std::move(ip), std::move(fp), b)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    const std::u16string &sym = f.sym;
    bool ok = false;
    if (!neg || is_zero(b)) {
        switch (f.pos) {
        case 0: ok = concat_u16(s, { sym, b }); break;
        case 1: ok = concat_u16(s, { b, sym }); break;
        case 2: ok = concat_u16(s, { sym, u" ", b }); break;
        default: ok = concat_u16(s, { b, u" ", sym }); break;
        }
    } else switch (f.neg) {
        case 0: ok = concat_u16(s, { u"(", sym, b, u")" }); break;
        case 1: ok = concat_u16(s, { u"-", sym, b }); break;
        case 2: ok = concat_u16(s, { sym, u"-", b }); break;
        case 3: ok = concat_u16(s, { sym, b, u"-" }); break;
        case 4: ok = concat_u16(s, { u"(", b, sym, u")" }); break;
        case 5: ok = concat_u16(s, { u"-", b, sym }); break;
        case 6: ok = concat_u16(s, { b, u"-", sym }); break;
        case 7: ok = concat_u16(s, { b, sym, u"-" }); break;
        case 8: ok = concat_u16(s, { u"-", b, u" ", sym }); break;
        case 9: ok = concat_u16(s, { u"-", sym, u" ", b }); break;
        case 10: ok = concat_u16(s, { b, u" ", sym, u"-" }); break;
        case 11: ok = concat_u16(s, { sym, u" ", b, u"-" }); break;
        case 12: ok = concat_u16(s, { sym, u" -", b }); break;
        case 13: ok = concat_u16(s, { b, u"- ", sym }); break;
        case 14: ok = concat_u16(s, { u"(", sym, u" ", b, u")" }); break;
        default: ok = concat_u16(s, { u"(", b, u" ", sym, u")" }); break;
    }
    if (!ok) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    return give(s, out, n);
}

/* ---- IPv4 and IPv6 text ----
 * Windows' parsers, quirks included, as Wine's Windows-verified ntdll tests (rtl.c test_RtlIpv4*,
 * test_RtlIpv6*) and ws2_32 tests (inet_pton, WSAStringToAddress) pin them down: the address is
 * written as soon as its parts are read (also when trailing text or a bad port fails the call
 * afterwards; IPv6 groups even while the rest is still unparsed), a 32-bit IPv4 part wraps
 * silently ("0x123456789"), a fifth part fails. */
template <class C> int hex_digit(C c)   /* only the characters Windows' table knows: 0-9 A-F a-f */
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}
/* one IPv4 part or port: decimal, or (not strict) 0x hex / 0 octal */
template <class C> inline bool ipv4_component(const C *&p, bool strict, uint32_t *out)
{
    if (*p == '.') { p++; return false; }   /* "1..2": the terminator is after the empty part's dot */
    int base = 10;
    if (p[0] == '0') {
        if (p[1] == 'x' || p[1] == 'X') { p += 2; if (strict) return false; base = 16; }
        else if (p[1] >= '0' && p[1] <= '9') { p++; if (strict) return false; base = 8; }
    }
    uint32_t v = 0, prev = 0; bool any = false;
    for (; *p; p++) {
        int d = hex_digit(*p);
        if (d < 0 || d >= base) break;
        v = v * (uint32_t)base + (uint32_t)d;
        any = true;
        if (v < prev) return false;   /* Windows' overflow check: misses most wraps, on purpose here */
        prev = v;
    }
    if (any) *out = v;
    return any;
}
/* term: null for the Ex forms (then trailing text fails); port: null when no port is wanted */
template <class C> WINAPI TT_NOSP NTSTATUS ipv4_to_addr(const C *p, bool strict, const C **term, BYTE *addr, USHORT *port)
{
    uint32_t f[4]; int n = 0;
    for (;;) {
        if (!ipv4_component(p, strict, &f[n])) goto fail;
        n++;
        if (*p != '.') break;
        if (n == 4) goto fail;
        p++;
    }
    if (strict && n < 4) goto fail;
    switch (n) {
    case 4: if (f[0] > 0xFF || f[1] > 0xFF || f[2] > 0xFF || f[3] > 0xFF) goto fail;
            addr[0] = (BYTE)f[0]; addr[1] = (BYTE)f[1]; addr[2] = (BYTE)f[2]; addr[3] = (BYTE)f[3]; break;
    case 3: if (f[0] > 0xFF || f[1] > 0xFF || f[2] > 0xFFFF) goto fail;
            addr[0] = (BYTE)f[0]; addr[1] = (BYTE)f[1]; addr[2] = (BYTE)(f[2] >> 8); addr[3] = (BYTE)f[2]; break;
    case 2: if (f[0] > 0xFF || f[1] > 0xFFFFFF) goto fail;
            addr[0] = (BYTE)f[0]; addr[1] = (BYTE)(f[1] >> 16); addr[2] = (BYTE)(f[1] >> 8); addr[3] = (BYTE)f[1]; break;
    default: addr[0] = (BYTE)(f[0] >> 24); addr[1] = (BYTE)(f[0] >> 16); addr[2] = (BYTE)(f[0] >> 8); addr[3] = (BYTE)f[0]; break;
    }
    if (term) *term = p;
    if (*p == ':') {
        p++;
        uint32_t v;
        if (!ipv4_component(p, false, &v) || !v || v > 0xFFFF || *p) goto fail;   /* ports may be hex or octal, never 0 */
        if (port) { *port = __builtin_bswap16((uint16_t)v); if (term) *term = p; }
    } else if (port && !*p) *port = 0;   /* no port: 0, as the IPv6 form does */
    if (!term && *p) return ST_INVALID_PARAMETER;
    return ST_SUCCESS;
fail:
    if (term) *term = p;
    return ST_INVALID_PARAMETER;
}
/* what Windows' wcstoul does for an IPv6 group (the first character is a hex digit): base 16 takes a
 * 0x prefix, the value saturates and is capped at 0x7FFFFFFF; "0x" with no digit reads as the 0 */
template <class C> WINAPI TT_NOSP bool ipv6_component(const C *&p, int base, uint32_t *out)
{
    if (hex_digit(*p) < 0) return false;
    const C *q = p;
    if (base == 16 && q[0] == '0' && (q[1] == 'x' || q[1] == 'X')) q += 2;
    uint64_t v = 0; bool any = false;
    for (int d; (d = hex_digit(*q)) >= 0 && d < base; q++) { v = v * (uint64_t)base + (uint64_t)d; if (v > 0xFFFFFFFFull) v = 0xFFFFFFFFull; any = true; }
    *out = v > 0x7FFFFFFF ? 0x7FFFFFFF : (uint32_t)v;
    if (!any) { if (*p != '0') return false; p++; return true; }
    p = q;
    return true;
}
template <class C> WINAPI TT_NOSP __attribute__((optimize("no-tree-loop-distribute-patterns")))
NTSTATUS ipv6_to_addr(const C *p, bool ex, const C **term, BYTE *a, ULONG *scope, USHORT *port)
{
    bool want_port = false, has_0x = false, too_big = false;
    int nb = 0, n4 = 0, gap = -1;
    uint32_t v, sc = 0, pt = 0;
    const C *prev;
    auto word = [&](int i, uint32_t x) { a[2 * i] = (BYTE)(x >> 8); a[2 * i + 1] = (BYTE)x; };
    if (p[0] == '[') { if (!ex) goto fail; want_port = true; p++; }
    if (p[0] == ':') { if (p[1] != ':') goto fail; p++; word(0, 0); }
    for (;;) {
        if (!n4 && *p == ':') {   /* "::" */
            if (gap != -1) goto fail;
            p++; prev = p; gap = nb;
            if (nb == 14 || !ipv6_component(p, 16, &v)) break;
            p = prev;
        } else prev = p;
        if (!n4 && nb <= (gap != -1 ? 10 : 12)) {
            if (ipv6_component(p, 10, &v) && *p == '.') n4 = 1;
            p = prev;
        }
        if (n4) {   /* a dotted IPv4 tail */
            if (!ipv6_component(p, 10, &v)) goto fail;
            if (p - prev > 3 || v > 255) too_big = true;
            else {
                if (*p != '.' && (n4 < 4 || (nb < 15 && gap == -1))) goto fail;
                a[nb++] = (BYTE)v;
            }
            if (n4 == 4 || *p != '.') break;
            n4++;
        } else {
            if (!ipv6_component(p, 16, &v)) goto fail;
            if (prev[0] == '0' && (prev[1] == 'x' || prev[1] == 'X')) {
                /* Windows: the last group may be 0x-prefixed and longer; the terminator is the "x" */
                if (term) *term = prev + 1;
                if (nb < 14 && gap == -1) return ST_INVALID_PARAMETER;
                word(nb / 2, v); nb += 2; has_0x = true;
                goto fill;
            }
            if (*p != ':' && nb < 14 && gap == -1) goto fail;
            if (p - prev > 4) too_big = true; else word(nb / 2, v);
            nb += 2;
            if (*p != ':' || (gap != -1 && p[1] == ':')) break;
        }
        if (nb == (gap != -1 ? 14 : 16)) break;
        if (too_big) return ST_INVALID_PARAMETER;
        p++;
    }
    if (term) *term = p;
    if (too_big) return ST_INVALID_PARAMETER;
fill:
    if (gap == -1) { if (nb < 16) goto fail; }
    else {
        int tail = nb - gap;
        for (int i = tail - 1; i >= 0; i--) a[16 - tail + i] = a[gap + i];
        for (int i = 0; i < 16 - nb; i++) a[gap + i] = 0;
    }
    if (ex) {
        if (has_0x) goto fail;
        if (*p == '%') { p++; if (!ipv4_component(p, true, &sc)) goto fail; }
        if (want_port) {
            if (*p != ']') goto fail;
            p++;
            if (*p == ':') {
                p++;
                /* port 0 too (Win11 26100: "[2001:db8::1]:0"; the IPv4 form refuses it) */
                if (!ipv4_component(p, false, &pt) || pt > 0xFFFF || *p) goto fail;
                pt = __builtin_bswap16((uint16_t)pt);
            }
        }
    }
    if (!term && *p) return ST_INVALID_PARAMETER;
    if (scope) *scope = sc;
    if (port) *port = (USHORT)pt;
    return ST_SUCCESS;
fail:
    if (term) *term = p;
    return ST_INVALID_PARAMETER;
}
/* ISATAP (::0:5efe:a.b.c.d, also with the universal/local bit), IPv4-compatible (::a.b.c.d, not ::0.0.x.y)
 * and IPv4-mapped (::ffff:a.b.c.d) addresses end in dotted IPv4, as Windows prints them (glibc differs
 * for ISATAP and some compatible ones) */
static inline bool ipv4_in_ipv6(const BYTE *a)
{
    auto w = [&](int i) { return (unsigned)(a[2 * i] << 8 | a[2 * i + 1]); };
    if (w(5) == 0x5efe && (w(4) & ~0x0200u) == 0) return true;
    for (int i = 0; i < 4; i++) if (w(i)) return false;
    if (w(4) != 0 && w(4) != 0xffff) return false;
    if (w(4) == 0 && w(5) != 0 && w(5) != 0xffff) return false;
    if (w(4) == 0xffff && w(5) != 0) return false;
    return w(6) != 0;
}
static inline char *append_u32_dec(char *p, uint32_t v)
{
    char rev[10];
    int k = 0;
    do { rev[k++] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
    while (k) *p++ = rev[--k];
    return p;
}
static inline char *append_u16_hex(char *p, unsigned v)
{
    static const char hx[] = "0123456789abcdef";
    char rev[4];
    int k = 0;
    do { rev[k++] = hx[v & 0xFu]; v >>= 4; } while (v);
    while (k) *p++ = rev[--k];
    return p;
}
/* Windows' text for an IPv6 address: the longest run of two or more zero groups (the first of equal
 * runs) becomes "::", lower-case hex without leading zeros, the IPv4 forms above, %scope, [..]:port */
static WINAPI TT_NOSP int ipv6_format(const BYTE *a, ULONG scope, USHORT port, char *out /* >=68 */)
{
    auto w = [&](int i) { return (unsigned)(a[2 * i] << 8 | a[2 * i + 1]); };
    int end = ipv4_in_ipv6(a) ? 6 : 8, gap = -1, gap_len = 1;
    for (int i = 0; i < end; i++) {
        int len = 0;
        while (i < end && !w(i)) { i++; len++; }
        if (len > gap_len) { gap = i - len; gap_len = len; }
    }
    char *p = out;
    if (port) *p++ = '[';
    for (int i = 0; i < end;) {
        if (i == gap) { *p++ = ':'; i += gap_len; if (i == end) *p++ = ':'; continue; }
        if (i > 0) *p++ = ':';
        p = append_u16_hex(p, w(i));
        i++;
    }
    if (end == 6) {
        if (p[-1] != ':') *p++ = ':';
        p = append_u32_dec(p, a[12]); *p++ = '.';
        p = append_u32_dec(p, a[13]); *p++ = '.';
        p = append_u32_dec(p, a[14]); *p++ = '.';
        p = append_u32_dec(p, a[15]);
    }
    if (scope) { *p++ = '%'; p = append_u32_dec(p, scope); }
    if (port) { *p++ = ']'; *p++ = ':'; p = append_u32_dec(p, __builtin_bswap16(port)); }
    *p = 0;
    return (int)(p - out);
}

} // namespace
/* ws2_32's inet_addr: the same parser (Windows' inet_addr is RtlIpv4StringToAddressA, not strict) */
WINAPI NTSTATUS tt_ipv4_parse_a(const char *s, bool strict, const char **term, uint32_t *addr) { return ipv4_to_addr(s, strict, term, (BYTE *)addr, nullptr); }
/* ws2_32's inet_pton, inet_ntop, WSAStringToAddress, WSAAddressToString: Windows builds them on these */
WINAPI NTSTATUS tt_ipv6_parse_a(const char *s, const char **term, void *addr) { return ipv6_to_addr(s, false, term, (BYTE *)addr, nullptr, nullptr); }
NTSTATUS tt_ipv4_parse_ex_a(const char *s, void *addr, USHORT *port) { return ipv4_to_addr(s, false, (const char **)nullptr, (BYTE *)addr, port); }
NTSTATUS tt_ipv6_parse_ex_a(const char *s, void *addr, ULONG *scope, USHORT *port) { return ipv6_to_addr(s, true, (const char **)nullptr, (BYTE *)addr, scope, port); }
WINAPI int tt_ipv6_format(const void *addr, ULONG scope, USHORT port, char *out) { return ipv6_format((const BYTE *)addr, scope, port, out); }

/* ================================================================== Ldr */

static inline NTSTATUS ldr_get_lsv(void) { return tt_thread_has_teb() ? TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) : 0; }
static inline void ldr_set_lsv(NTSTATUS s) { if (tt_thread_has_teb()) TEB_FIELD(NTSTATUS, TT_64 ? 0x1250 : 0xBF4) = s; }

static inline __attribute__((always_inline)) int probe_ustr_sbo(const UNICODE_STRING *us, WCHAR buf[260], NTSTATUS *pst)
{
    UNICODE_STRING u;
    if (__builtin_expect(!tt_probe_read_val(us, &u, pst), 0)) return -1;
    if (u.Length == 0) { buf[0] = 0; return 1; }
    if (__builtin_expect(u.Length > 518u, 0)) return 0; /* cold path for >259 WCHARs */
    uintptr_t a = (uintptr_t)u.Buffer;
    uintptr_t max = tt_probe_user_max();
    uintptr_t last = a + (size_t)u.Length - 1u;
    if (__builtin_expect(!a || a > max || last < a || last > max, 0)) {
        tt_set_probe_fault(a);
        *pst = (NTSTATUS)0xC0000005;
        return -1;
    }
    if (__builtin_expect(!tt_probe_peek_copy(buf, u.Buffer, u.Length), 0)) {
        *pst = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : (NTSTATUS)0xC0000005;
        return -1;
    }
    buf[u.Length / 2u] = 0;
    return 1;
}
[[gnu::noinline, gnu::cold]] static WINAPI NTSTATUS ldr_get_dll_handle_cold(
    const WCHAR *path, ULONG *flags, const UNICODE_STRING *name, HMODULE *out, bool check_hook)
{
    if (check_hook) {
        static void *s_ldhe = nullptr;
        if (void *fn = tt_ntdll_hooked(&s_ldhe, "LdrGetDllHandleEx"))
            return tt_ntdll_call5(fn, (uintptr_t)1u /* UNCHANGED_REFCOUNT */, (uintptr_t)path, (uintptr_t)flags, (uintptr_t)name, (uintptr_t)out);
    }
    (void)path; (void)flags;
    if (!name || !out) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (check_hook && !tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    std::u16string n;
    if (!tt_probe_unicode_string(name, n, &pst)) return pst;
    DWORD saved = tt_get_last_error();
    NTSTATUS saved_lsv = ldr_get_lsv();
    HMODULE m = tt_gmh_w_internal((const WCHAR *)n.c_str());
    tt_set_last_error(saved);
    ldr_set_lsv(saved_lsv);
    *out = m;
    return m ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
static WINAPI TT_NOSP NTSTATUS tt_LdrGetDllHandle(const WCHAR *path, ULONG *flags, const UNICODE_STRING *name, HMODULE *out)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0))
        return ldr_get_dll_handle_cold(path, flags, name, out, true);
    (void)path; (void)flags;
    if (__builtin_expect(!name || !out, 0)) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (__builtin_expect(!tt_probe_write_range(out, sizeof *out, &pst), 0)) return pst;
    WCHAR buf[260];
    int pr = probe_ustr_sbo(name, buf, &pst);
    if (__builtin_expect(pr <= 0, 0))
        return pr < 0 ? pst : ldr_get_dll_handle_cold(path, flags, name, out, false);
    DWORD saved = tt_get_last_error();
    NTSTATUS saved_lsv = ldr_get_lsv();
    HMODULE m = tt_gmh_w_internal(buf);
    tt_set_last_error(saved);
    ldr_set_lsv(saved_lsv);
    *out = m;
    return m ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
[[gnu::noinline, gnu::cold]] static WINAPI NTSTATUS ldr_get_dll_handle_ex_cold(
    ULONG flags, const WCHAR *path, ULONG *chars, const UNICODE_STRING *name, HMODULE *out)
{
    (void)path; (void)chars;
    NTSTATUS pst = 0;
    std::u16string n;
    if (!tt_probe_unicode_string(name, n, &pst)) return pst;
    DWORD saved = tt_get_last_error();
    NTSTATUS saved_lsv = ldr_get_lsv();
    DWORD gmh_flags = ((flags & 2u) ? 1u : 0u) | ((flags & 1u) ? 2u : 0u);
    HMODULE h = nullptr;
    BOOL ok = tt_gmh_ex_w_internal(gmh_flags, (const WCHAR *)n.c_str(), &h);
    tt_set_last_error(saved);
    ldr_set_lsv(saved_lsv);
    if (out) *out = ok ? h : nullptr;
    return ok ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
static WINAPI TT_NOSP NTSTATUS tt_LdrGetDllHandleEx(ULONG flags, const WCHAR *path, ULONG *chars, const UNICODE_STRING *name, HMODULE *out)
{
    (void)path; (void)chars;
    /* LDR_GET_DLL_HANDLE_EX_UNCHANGED_REFCOUNT (0x1) and _PIN (0x2) are mutually exclusive;
     * flags == 0 MUST atomically increment refcount (paired with LdrUnloadDll).
     * DllHandle (out) is optional on Win11 26100 (e.g. existence check / PIN without handle out). */
    if (__builtin_expect((flags & ~0x7u) || (flags & 0x3u) == 0x3u || !name, 0)) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (out && __builtin_expect(!tt_probe_write_range(out, sizeof *out, &pst), 0)) return pst;
    WCHAR buf[260];
    int pr = probe_ustr_sbo(name, buf, &pst);
    if (__builtin_expect(pr <= 0, 0))
        return pr < 0 ? pst : ldr_get_dll_handle_ex_cold(flags, path, chars, name, out);
    DWORD saved = tt_get_last_error();
    NTSTATUS saved_lsv = ldr_get_lsv();
    /* GetModuleHandleExW swaps the bit positions: PIN=0x1, UNCHANGED_REFCOUNT=0x2. */
    DWORD gmh_flags = ((flags & 2u) ? 1u : 0u) | ((flags & 1u) ? 2u : 0u);
    HMODULE h = nullptr;
    BOOL ok = tt_gmh_ex_w_internal(gmh_flags, buf, &h);
    tt_set_last_error(saved);
    ldr_set_lsv(saved_lsv);
    if (out) *out = ok ? h : nullptr;
    return ok ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
DWORD tt_loader_init_status(void);   /* loader_api.cpp */
const char *tt_loader_swap_explicit_path(const char *p);   /* loader.cpp */
static WINAPI NTSTATUS tt_LdrLoadDll(const WCHAR *path, ULONG *flags, const UNICODE_STRING *name, HMODULE *out)
{
    if (!name || !out) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    ULONG fval = 0;
    if (flags && !tt_probe_read_val(flags, &fval, &pst)) return pst;
    if (!tt_probe_write_range(out, sizeof *out, &pst)) return pst;
    std::u16string n;
    if (!tt_probe_unicode_string(name, n, &pst)) return pst;
    DWORD search_flags = 0;
    char *exp_path = nullptr;
    if (path) {
        if ((uintptr_t)path & 1u) {
            search_flags = (DWORD)((uintptr_t)path & ~(uintptr_t)1u);
        } else {
            /* Explicit semicolon-separated search path string (e.g. LdrGetDllPath result or L"."). */
            std::u16string wp;
            for (size_t i = 0; i < 32768; i++) {
                WCHAR ch = 0;
                if (!tt_probe_read_val(path + i, &ch, &pst)) return pst;
                if (!ch) break;
                wp.push_back((char16_t)ch);
            }
            exp_path = tt_w2u((const WCHAR *)wp.c_str(), (int)wp.size());
        }
    }
    /* *flags is IMAGE_FILE_* characteristics, not LOAD_LIBRARY_*: kernelbase passes DONT_RESOLVE_DLL_REFERENCES as
     * IMAGE_FILE_EXECUTABLE_IMAGE (0x2). Always an image module; the caller's last error stays. */
    struct LdrLoadState {
        const char *prev_exp;
        char *exp_path;
        std::u16string name;
        DWORD saved_le;
        NTSTATUS saved_lsv;
        bool has_exp;
    };
    auto *st = new (std::nothrow) LdrLoadState{ nullptr, exp_path, std::move(n), 0, 0, exp_path != nullptr };
    if (!st) { free(exp_path); return ST_NO_MEMORY; }
    DWORD lflags = ((fval & 0x2u) ? 0x1u /* DONT_RESOLVE_DLL_REFERENCES */ : 0) | search_flags;
    tt::UnwindUndo undo([&]() -> void * {
        st->saved_le = tt_get_last_error();
        st->saved_lsv = ldr_get_lsv();
        if (st->has_exp) st->prev_exp = tt_loader_swap_explicit_path(st->exp_path);
        return st;
    }, [](void *p) {
        auto *s = static_cast<LdrLoadState *>(p);
        if (s->has_exp) {
            tt_loader_swap_explicit_path(s->prev_exp);
            free(s->exp_path);
        }
        tt_set_last_error(s->saved_le);
        ldr_set_lsv(s->saved_lsv);
        delete s;
    });
    HMODULE m = tt_load_library_ex_w_internal((const WCHAR *)st->name.c_str(), nullptr, lflags, __builtin_return_address(0));
    undo.back();
    undo.end();
    if (st->has_exp) { tt_loader_swap_explicit_path(st->prev_exp); free(st->exp_path); }
    DWORD e = m ? 0 : tt_get_last_error();
    tt_set_last_error(st->saved_le);
    ldr_set_lsv(st->saved_lsv);
    delete st;
    if (m) return tt_poke(out, m) ? ST_SUCCESS : (NTSTATUS)0xC0000005;
    if (DWORD st = tt_loader_init_status()) return (NTSTATUS)st;   /* STATUS_DLL_INIT_FAILED: a DllMain failed or faulted */
    if (e == ERROR_INVALID_PARAMETER) return ST_INVALID_PARAMETER;
    if (e == 1114 /* ERROR_DLL_INIT_FAILED */) return (NTSTATUS)0xC0000142;   /* STATUS_DLL_INIT_FAILED */
    if (e == 577 /* ERROR_INVALID_IMAGE_HASH */) return (NTSTATUS)0xC0000428;   /* STATUS_INVALID_IMAGE_HASH */
    if (e == ERROR_PROC_NOT_FOUND) return (NTSTATUS)0xC0000139;   /* STATUS_ENTRYPOINT_NOT_FOUND: an import is missing */
    if (e == 182 /* ERROR_INVALID_ORDINAL */) return (NTSTATUS)0xC0000138;   /* STATUS_ORDINAL_NOT_FOUND */
    return e == 193 /* ERROR_BAD_EXE_FORMAT */ ? ST_INVALID_IMAGE_FORMAT : ST_DLL_NOT_FOUND;
}
static NTSTATUS ldr_get_proc_impl(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out, ULONG flags, const void *caller)
{
    (void)flags;
    if (!out) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (!tt_probe_write_range(out, sizeof(*out), &pst)) return pst;
    *out = nullptr;
    ANSI_STRING_ as = {};
    std::string n;
    bool has_name = false;
    if (name) {
        if (!tt_probe_read_val(name, &as, &pst)) return pst;
        if (as.Length) {
            if (!tt_probe_read_range(as.Buffer, as.Length, &pst)) return pst;
            n.assign(as.Buffer, as.Length);
            has_name = true;
        }
    }
    if (!m) return ST_DLL_NOT_FOUND;
    bool mod_ok = tt::with_module_by_addr(m, [m](tt_module *tm) {
        return tm && tm->base == (uint8_t *)m && (tm->refcount > 0 || tm->pinned);
    });
    if (!mod_ok) {
        /* Allow manually mapped PE images (base with valid MZ + PE signature) while rejecting invalid HMODULEs. */
        uint8_t dos[0x40];
        if (!tt_peek_copy(dos, m, sizeof dos)) return ST_DLL_NOT_FOUND;
        if (dos[0] != 'M' || dos[1] != 'Z') return ST_DLL_NOT_FOUND;
        int32_t pe_signed = 0;
        memcpy(&pe_signed, dos + 0x3C, 4);
        if (pe_signed < 0x40) return ST_DLL_NOT_FOUND;
        uintptr_t baddr = (uintptr_t)m, umax = tt_probe_user_max();
        uint64_t pe_off = (uint64_t)(uint32_t)pe_signed;
        if (baddr > umax || pe_off > (uint64_t)(umax - baddr) || (uint64_t)(umax - baddr) - pe_off < 4u)
            return ST_DLL_NOT_FOUND;
        uint8_t sig[4];
        if (!tt_peek_copy(sig, (const uint8_t *)m + (uintptr_t)pe_off, sizeof sig)) return ST_DLL_NOT_FOUND;
        if (memcmp(sig, "PE\0\0", 4) != 0) return ST_DLL_NOT_FOUND;
    }
    DWORD saved = tt_get_last_error();
    NTSTATUS saved_lsv = ldr_get_lsv();
    if (has_name) {
        if (n.empty() || memchr(n.data(), 0, n.size())) {
            tt_set_last_error(saved);
            ldr_set_lsv(saved_lsv);
            return ST_PROCEDURE_NOT_FOUND;
        }
        /* the Wine-named exports only for the callers loader_api.cpp names (DECISIONS 46): the check here, with this
         * caller (GetProcAddress, called from here, sees Titania's code) */
        extern bool tt_is_wine_name(const char *n);
        extern bool tt_wine_name_allowed(const void *caller);
        if (tt_is_wine_name(n.c_str()) && !tt_wine_name_allowed(caller)) {
            if (tt::with_module_by_addr(m, [](tt_module *tm) { return tm && tm->builtin; })) {
                tt_set_last_error(saved);
                ldr_set_lsv(saved_lsv);
                return ST_PROCEDURE_NOT_FOUND;
            }
        }
        *out = (void *)tt_gpa_internal(m, n.c_str());
        DWORD gerr = *out ? 0 : tt_get_last_error();
        tt_set_last_error(saved);
        ldr_set_lsv(saved_lsv);
        return *out ? ST_SUCCESS : (gerr == ERROR_MOD_NOT_FOUND || gerr == ERROR_INVALID_HANDLE) ? ST_DLL_NOT_FOUND : ST_PROCEDURE_NOT_FOUND;
    }
    if (!ord || ord > 0xFFFFu) {
        tt_set_last_error(saved);
        ldr_set_lsv(saved_lsv);
        return ST_ORDINAL_NOT_FOUND;
    }
    *out = (void *)tt_gpa_internal(m, (const char *)(ULONG_PTR)ord);
    DWORD gerr = *out ? 0 : tt_get_last_error();
    tt_set_last_error(saved);
    ldr_set_lsv(saved_lsv);
    return *out ? ST_SUCCESS : (gerr == ERROR_MOD_NOT_FOUND || gerr == ERROR_INVALID_HANDLE) ? ST_DLL_NOT_FOUND : ST_ORDINAL_NOT_FOUND;
}
extern "C" WINAPI FARPROC tt_gpa_builtin_cache_hit(HMODULE h, LPCSTR name);   /* loader_api.cpp: 0-XMM lock-free builtin cache hit */
static WINAPI __attribute__((noinline)) NTSTATUS ldr_get_proc_slow(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out, ULONG flags, const void *caller)
{
    return ldr_get_proc_impl(m, name, ord, out, flags, caller);
}
static inline __attribute__((always_inline)) NTSTATUS ldr_get_proc_fast(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out, ULONG flags, const void *caller)
{
    if (__builtin_expect(!out, 0)) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (__builtin_expect(!tt_probe_write_range(out, sizeof(*out), &pst), 0)) return pst;
    *out = nullptr;
    if (__builtin_expect(flags == 0 && m != nullptr && !tt_trace_syscalls, 1)) {
        if (name) {
            if (__builtin_expect(!tt_probe_read_range(name, sizeof(ANSI_STRING_), &pst), 0)) return pst;
            ANSI_STRING_ as;
            memcpy(&as, name, sizeof as);
            if (as.Length) {
                if (__builtin_expect(!tt_probe_read_range(as.Buffer, as.Length, &pst), 0)) return pst;
                if (__builtin_expect(as.Length < 128, 1)) {
                    char nbuf[128];
                    bool bad = false;
                    for (USHORT i = 0; i < as.Length; i++) {
                        uint8_t c = 0;
                        if (__builtin_expect(!tt_peek_u8(as.Buffer + i, &c) || c == 0, 0)) { bad = true; break; }
                        nbuf[i] = (char)c;
                    }
                    if (__builtin_expect(!bad, 1)) {
                        nbuf[as.Length] = '\0';
                        if (__builtin_expect(!(as.Length >= 2 && nbuf[0] == 'w' && nbuf[1] == 'g'), 1)) {
                            if (FARPROC p = tt_gpa_builtin_cache_hit(m, nbuf)) {
                                *out = (void *)p;
                                return ST_SUCCESS;
                            }
                        }
                    }
                }
                return ldr_get_proc_slow(m, name, ord, out, flags, caller);
            }
        }
        if (__builtin_expect(ord != 0 && ord <= 0xFFFFu, 1)) {
            if (FARPROC p = tt_gpa_builtin_cache_hit(m, (LPCSTR)(ULONG_PTR)ord)) {
                *out = (void *)p;
                return ST_SUCCESS;
            }
        }
    }
    return ldr_get_proc_slow(m, name, ord, out, flags, caller);
}
static TT_COLD_FN NTSTATUS ldr_gpa_chain_ex(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out, const void *caller, bool *handled)
{
    static void *s_ex = nullptr, *s_fc = nullptr;
    if (void *fn = tt_ntdll_hooked(&s_ex, "LdrGetProcedureAddressEx")) {
        *handled = true;
        return tt_ntdll_call5(fn, (uintptr_t)m, (uintptr_t)name, (uintptr_t)ord, (uintptr_t)out, 0);
    }
    if (void *fn = tt_ntdll_hooked(&s_fc, "LdrGetProcedureAddressForCaller")) {
        *handled = true;
        return tt_hooked_nt(fn, m, name, ord, out, (ULONG)0, caller);
    }
    return 0;
}
static TT_COLD_FN NTSTATUS ldr_gpa_chain_fc(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out, ULONG flags, const void *caller, bool *handled)
{
    static void *s_fc = nullptr;
    if (void *fn = tt_ntdll_hooked(&s_fc, "LdrGetProcedureAddressForCaller")) {
        *handled = true;
        return tt_hooked_nt(fn, m, name, ord, out, flags, caller);
    }
    return 0;
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_LdrGetProcedureAddress(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0)) {
        bool handled = false;
        NTSTATUS st = ldr_gpa_chain_ex(m, name, ord, out, __builtin_return_address(0), &handled);
        if (handled) return st;
    }
    return ldr_get_proc_fast(m, name, ord, out, 0, __builtin_return_address(0));
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_LdrGetProcedureAddressEx(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out, ULONG flags)
{
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE), 0)) {
        bool handled = false;
        NTSTATUS st = ldr_gpa_chain_fc(m, name, ord, out, flags, __builtin_return_address(0), &handled);
        if (handled) return st;
    }
    return ldr_get_proc_fast(m, name, ord, out, flags, __builtin_return_address(0));
}
static WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_LdrGetProcedureAddressForCaller(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out, ULONG flags, void *caller)
{
    return ldr_get_proc_fast(m, name, ord, out, flags, caller ? caller : __builtin_return_address(0));
}
static WINAPI __attribute__((noinline, no_stack_protector)) void *rtl_image_dir_to_data_impl(HMODULE base, BOOLEAN image, USHORT dir, ULONG *size, bool probe_size);
/* a module's export by name, without load side effects or LastError clobber (NULL if absent or forwarded) */
static WINAPI void *tt_RtlFindExportedRoutineByName(HMODULE m, const char *name)
{
    void *caller = __builtin_return_address(0);
    std::string name_s;
    if (!m || !name || !tt_peek_guest_astr(name, name_s)) return nullptr;
    extern bool tt_is_wine_name(const char *n);
    extern bool tt_wine_name_allowed(const void *caller);
    if (tt_is_wine_name(name_s.c_str()) && !tt_wine_name_allowed(caller)) {
        if (tt::with_module_by_addr(m, [](tt_module *tm) { return tm && tm->builtin; }))
            return nullptr;
    }
    /* Reject forwarded exports: RtlFindExportedRoutineByName inspects the module's own EAT only. */
    ULONG exp_size = 0;
    const BYTE *base = (const BYTE *)m;
    const BYTE *exp = (const BYTE *)rtl_image_dir_to_data_impl(m, TRUE, 0, &exp_size, false);
    if (exp && exp_size >= 40 && tt_mem_readable(exp, 40)) {
        DWORD num_funcs, num_names, rva_funcs, rva_names, rva_ords;
        memcpy(&num_funcs, exp + 20, 4);
        memcpy(&num_names, exp + 24, 4);
        memcpy(&rva_funcs, exp + 28, 4);
        memcpy(&rva_names, exp + 32, 4);
        memcpy(&rva_ords,  exp + 36, 4);
        if (num_names && num_funcs && rva_funcs && rva_names && rva_ords &&
            num_names <= SIZE_MAX / 4 && num_funcs <= SIZE_MAX / 4 &&
            tt_mem_readable(base + rva_names, (size_t)num_names * 4) &&
            tt_mem_readable(base + rva_ords,  (size_t)num_names * 2) &&
            tt_mem_readable(base + rva_funcs, (size_t)num_funcs * 4)) {
            const DWORD *names = (const DWORD *)(base + rva_names);
            const WORD  *ords  = (const WORD  *)(base + rva_ords);
            const DWORD *funcs = (const DWORD *)(base + rva_funcs);
            uintptr_t exp_rva = (uintptr_t)(exp - base);
            DWORD lo = 0, hi = num_names;
            while (lo < hi) {
                DWORD mid = lo + (hi - lo) / 2;
                DWORD name_rva = 0;
                if (!tt_peek_u32(&names[mid], &name_rva)) break;
                std::string en_s;
                if (!tt_peek_guest_astr((const char *)(base + name_rva), en_s)) break;
                int cmp = strcmp(name_s.c_str(), en_s.c_str());
                if (cmp == 0) {
                    WORD ord = 0;
                    if (!tt_peek_u16(&ords[mid], &ord) || ord >= num_funcs) return nullptr;
                    DWORD fn_rva = 0;
                    if (!tt_peek_u32(&funcs[ord], &fn_rva)) return nullptr;
                    if (fn_rva >= exp_rva && fn_rva < exp_rva + exp_size) return nullptr;
                    break;
                }
                if (cmp < 0) hi = mid; else lo = mid + 1;
            }
        }
    }
    DWORD saved = tt_get_last_error();
    void *fn = (void *)tt_gpa_internal(m, name_s.c_str());
    tt_set_last_error(saved);
    return fn;
}

/* ================================================================== strings */

[[gnu::noinline, gnu::cold]] static WINAPI BOOLEAN rtl_create_ustr_asciiz_slow(UNICODE_STRING *s, const char *src)
{
    size_t n = 0;
    if (!tt_safe_cstrnlen(src, 0xFFFF, &n)) return FALSE;
    int l = tt_mb_to_utf16(tt_acp, src, (int)n + 1, nullptr, 0);
    if (l <= 0 || (size_t)l > 0x7FFF) return FALSE;
    WCHAR *b = (WCHAR *)tt_heap_alloc((size_t)l * 2, false);
    if (!b) return FALSE;
    int got = tt_mb_to_utf16(tt_acp, src, (int)n + 1, b, l);
    if (got <= 0) { tt_heap_free(b); return FALSE; }
    s->Buffer = b; s->Length = (USHORT)((got - 1) * 2); s->MaximumLength = (USHORT)(l * 2);
    return TRUE;
}
static WINAPI TT_NOSP BOOLEAN tt_RtlCreateUnicodeStringFromAsciiz(UNICODE_STRING *s, const char *src)
{
    NTSTATUS pst = 0;
    if (__builtin_expect(!s || !src, 0)) return FALSE;
    if (__builtin_expect(!tt_probe_write_range(s, sizeof(*s), &pst), 0)) return FALSE;
    if (__builtin_expect(!tt_acp_ascii, 0)) return rtl_create_ustr_asciiz_slow(s, src);
    char sbuf[256];
    size_t n = 0;
    for (; n < sizeof(sbuf); n++) {
        uint8_t c = 0;
        if (__builtin_expect(!tt_peek_u8(src + n, &c), 0)) return FALSE;
        if (__builtin_expect(c >= 0x80u, 0)) return rtl_create_ustr_asciiz_slow(s, src);
        sbuf[n] = (char)c;
        if (!c) break;
    }
    if (__builtin_expect(n == sizeof(sbuf), 0)) return rtl_create_ustr_asciiz_slow(s, src);
    WCHAR *b = (WCHAR *)tt_heap_alloc((n + 1u) * 2u, false);
    if (__builtin_expect(!b, 0)) return FALSE;
    for (size_t i = 0; i <= n; i++) b[i] = (WCHAR)(uint8_t)sbuf[i];
    s->Buffer = b; s->Length = (USHORT)(n * 2u); s->MaximumLength = (USHORT)((n + 1u) * 2u);
    return TRUE;
}
static WINAPI __attribute__((noinline)) NTSTATUS rtl_upcase_ustr_alloc(UNICODE_STRING *dst, const WCHAR *sbuf, USHORT len)
{
    if ((ULONG)len + 2u > 0xFFFFu) return ST_BUFFER_OVERFLOW;
    if (len >= 2 && !sbuf) return (NTSTATUS)0xC0000005;
    WCHAR *dbuf = (WCHAR *)tt_heap_alloc(len + 2u, false);
    if (!dbuf) return ST_NO_MEMORY;
    tt::UnwindUndo undo_dbuf((void *)dbuf, tt_heap_free);
    for (USHORT i = 0; i < len / 2; i++) dbuf[i] = tt_upcase16_hot(sbuf[i]);
    dbuf[len / 2] = 0;
    dst->Buffer = dbuf;
    dst->MaximumLength = (USHORT)(len + 2u);
    dst->Length = len;
    undo_dbuf.end();
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlUpcaseUnicodeString(UNICODE_STRING *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    if (!dst || !src) return ST_INVALID_PARAMETER;
    USHORT len = src->Length;
    const WCHAR *sbuf = src->Buffer;
    if (alloc) return rtl_upcase_ustr_alloc(dst, sbuf, len);
    if (dst->MaximumLength < len) return ST_BUFFER_OVERFLOW;
    if (len >= 2 && (!sbuf || !dst->Buffer)) return (NTSTATUS)0xC0000005;
    WCHAR *dbuf = dst->Buffer;
    for (USHORT i = 0; i < len / 2; i++) dbuf[i] = tt_upcase16_hot(sbuf[i]);
    dst->Length = len;
    return ST_SUCCESS;
}
/* HASH_STRING_ALGORITHM_X65599 (0 = default, 1); case-insensitive hashes the upper-case form */
static WINAPI NTSTATUS tt_RtlHashUnicodeString(const UNICODE_STRING *s, BOOLEAN ci, ULONG alg, ULONG *out)
{
    if (out && alg > 1) *out = 0;   /* Windows zeroes the hash for an unknown algorithm */
    if (!s || !out || alg > 1) return ST_INVALID_PARAMETER;
    ULONG h = 0;
    for (USHORT i = 0; i < s->Length / 2; i++) h = h * 65599 + (ci ? tt_upcase16_hot(s->Buffer[i]) : s->Buffer[i]);
    *out = h;
    return ST_SUCCESS;
}
static WINAPI __attribute__((noinline)) NTSTATUS rtl_u2mb_slow(
    char *dst, ULONG dlen, ULONG *written, const WCHAR *src, ULONG wchars, ULONG prefix)
{
    NTSTATUS pst = 0;
    int full = wchars ? tt_utf16_to_mb(tt_acp, src, (int)wchars, nullptr, 0) : 0;
    if (full < 0) return ST_NO_MEMORY;
    if ((ULONG)full <= dlen) {
        if (full) {
            if (!tt_probe_write_range(dst, (size_t)full, &pst)) return pst;
            int got = tt_utf16_to_mb(tt_acp, src, (int)wchars, dst, full);
            if (got < 0) return ST_NO_MEMORY;
        }
        if (written) *written = prefix + (ULONG)full;
        return ST_SUCCESS;
    }
    std::string u;
    if (!tt::try_str_reset_resize(u, (size_t)full)) return ST_NO_MEMORY;
    int got = tt_utf16_to_mb(tt_acp, src, (int)wchars, u.data(), full);
    if (got < 0) return ST_NO_MEMORY;
    size_t n = 0;
    if (tt_acp_table) {
        if (tt_acp_dbcs()) {
            while (n < dlen && n < u.size()) {
                size_t step = (tt_acp_lead((unsigned char)u[n]) && n + 1 < u.size()) ? 2 : 1;
                if (n + step > dlen) break;
                n += step;
            }
        } else {
            n = dlen < u.size() ? dlen : u.size();
        }
    } else {
        /* UTF-8: never split a multi-byte sequence across the output boundary */
        while (n < dlen && n < u.size()) {
            unsigned char b = (unsigned char)u[n];
            size_t step = b < 0x80 ? 1 : (b & 0xE0) == 0xC0 ? 2 : (b & 0xF0) == 0xE0 ? 3 : (b & 0xF8) == 0xF0 ? 4 : 1;
            if (n + step > dlen || n + step > u.size()) break;
            n += step;
        }
    }
    if (n) {
        if (!tt_probe_write_range(dst, n, &pst)) return pst;
        memcpy(dst, u.data(), n);
    }
    if (written) *written = prefix + (ULONG)n;
    return ST_BUFFER_OVERFLOW;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlUnicodeToMultiByteN(char *dst, ULONG dlen, ULONG *written, const WCHAR *src, ULONG slen)
{
    if ((!dst && dlen) || (!src && slen)) return ST_INVALID_PARAMETER;
    ULONG wchars = slen / 2u;
    if (wchars > (ULONG)(INT_MAX / 4)) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (slen && !tt_probe_read_range(src, slen, &pst)) return pst;
    if (written && !tt_probe_write_range(written, sizeof(*written), &pst)) return pst;
    if (!wchars) {
        if (written) *written = 0;
        return ST_SUCCESS;
    }
    if (__builtin_expect(tt_acp_ascii, 1)) {
        if (!dlen) {
            if (written) *written = 0;
            return ST_BUFFER_OVERFLOW;
        }
        ULONG copy = wchars <= dlen ? wchars : dlen;
        if (__builtin_expect((uintptr_t)dst - (uintptr_t)src >= (size_t)slen &&
                             (uintptr_t)src - (uintptr_t)dst >= (size_t)copy, 1)) {
            ULONG i = 0;
            while (i < copy) {
                if (__builtin_expect(src[i] >= 0x80u, 0))
                    return rtl_u2mb_slow(dst + i, dlen - i, written, src + i, wchars - i, i);
                ULONG page_rem = (ULONG)(4096u - ((uintptr_t)(dst + i) & 4095u));
                ULONG chunk = copy - i;
                if (chunk > page_rem) chunk = page_rem;
                if (!tt_probe_write_range(dst + i, (size_t)chunk, &pst)) return pst;
                ULONG end = i + chunk;
                for (; end - i >= 8u && tt_ascii8_narrow(src + i, dst + i); i += 8u) {}
                for (; i < end; i++) {
                    WCHAR c = src[i];
                    if (__builtin_expect(c >= 0x80u, 0))
                        return rtl_u2mb_slow(dst + i, dlen - i, written, src + i, wchars - i, i);
                    dst[i] = (char)c;
                }
            }
            if (written) *written = copy;
            return wchars > dlen ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
        }
    }
    return rtl_u2mb_slow(dst, dlen, written, src, wchars, 0);
}
static WINAPI __attribute__((noinline)) NTSTATUS rtl_mb2u_slow(
    WCHAR *dst, ULONG dlen, ULONG *written, const char *src, ULONG slen, ULONG prefix_bytes)
{
    NTSTATUS pst = 0;
    int n = slen ? tt_mb_to_utf16(tt_acp, src, (int)slen, nullptr, 0) : 0;
    if (n < 0) return ST_NO_MEMORY;
    ULONG bytes = (ULONG)n * 2u;
    ULONG max_bytes = dlen & ~1u;
    ULONG c = bytes < max_bytes ? bytes : max_bytes;
    if (c && !tt_probe_write_range(dst, c, &pst)) return pst;
    if (c) {
        if (c == bytes) {
            int got = tt_mb_to_utf16(tt_acp, src, (int)slen, dst, n);
            if (got < 0) return ST_NO_MEMORY;
        } else {
            std::u16string w;
            if (!tt::try_str_reset_resize(w, (size_t)n)) return ST_NO_MEMORY;
            int got = tt_mb_to_utf16(tt_acp, src, (int)slen, (WCHAR *)w.data(), n);
            if (got < 0) return ST_NO_MEMORY;
            memcpy(dst, w.data(), c);
        }
    }
    if (written) *written = prefix_bytes + c;
    return c < bytes ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlMultiByteToUnicodeN(WCHAR *dst, ULONG dlen, ULONG *written, const char *src, ULONG slen)
{
    if ((!dst && dlen) || (!src && slen)) return ST_INVALID_PARAMETER;
    if (slen > 0x3FFFFFFFu) return ST_INVALID_PARAMETER;
    NTSTATUS pst = 0;
    if (slen && !tt_probe_read_range(src, slen, &pst)) return pst;
    if (written && !tt_probe_write_range(written, sizeof(*written), &pst)) return pst;
    if (!slen) {
        if (written) *written = 0;
        return ST_SUCCESS;
    }
    if (__builtin_expect(tt_acp_ascii, 1)) {
        ULONG max_wchars = dlen / 2u;
        if (!max_wchars) {
            if (written) *written = 0;
            return ST_BUFFER_OVERFLOW;
        }
        ULONG copy = slen <= max_wchars ? slen : max_wchars;
        size_t copy_bytes = (size_t)copy * sizeof(WCHAR);
        if (__builtin_expect((uintptr_t)dst - (uintptr_t)src >= (size_t)slen &&
                             (uintptr_t)src - (uintptr_t)dst >= copy_bytes, 1)) {
            ULONG i = 0;
            while (i < copy) {
                if (__builtin_expect((unsigned char)src[i] >= 0x80u, 0))
                    return rtl_mb2u_slow(dst + i, dlen - i * 2u, written, src + i, slen - i, i * 2u);
                size_t page_rem_bytes = 4096u - ((uintptr_t)(dst + i) & 4095u);
                ULONG page_rem = (ULONG)(page_rem_bytes / sizeof(WCHAR));
                ULONG chunk = copy - i;
                if (!page_rem) chunk = 1u;
                else if (chunk > page_rem) chunk = page_rem;
                if (!tt_probe_write_range(dst + i, (size_t)chunk * sizeof(WCHAR), &pst)) return pst;
                ULONG end = i + chunk;
                for (; end - i >= 8u && tt_ascii8_widen(src + i, dst + i); i += 8u) {}
                for (; i < end; i++) {
                    unsigned char c = (unsigned char)src[i];
                    if (__builtin_expect(c >= 0x80u, 0))
                        return rtl_mb2u_slow(dst + i, dlen - i * 2u, written, src + i, slen - i, i * 2u);
                    dst[i] = (WCHAR)c;
                }
            }
            if (written) *written = copy * 2u;
            return slen > max_wchars ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
        }
    }
    return rtl_mb2u_slow(dst, dlen, written, src, slen, 0);
}

/* ================================================================== CRC32, GUIDs */

static constexpr uint32_t crc32_entry(uint32_t i)
{
    uint32_t c = i;
    for (int k = 0; k < 8; k++) c = (c & 1u) ? (0xEDB88320u ^ (c >> 1)) : (c >> 1);
    return c;
}
#define TT_CRC32_R8(b)  crc32_entry((b)+0), crc32_entry((b)+1), crc32_entry((b)+2), crc32_entry((b)+3), \
                        crc32_entry((b)+4), crc32_entry((b)+5), crc32_entry((b)+6), crc32_entry((b)+7)
#define TT_CRC32_R64(b) TT_CRC32_R8((b)+0),  TT_CRC32_R8((b)+8),  TT_CRC32_R8((b)+16), TT_CRC32_R8((b)+24), \
                        TT_CRC32_R8((b)+32), TT_CRC32_R8((b)+40), TT_CRC32_R8((b)+48), TT_CRC32_R8((b)+56)
extern const uint32_t tt_crc32_table[256] = {
    TT_CRC32_R64(0), TT_CRC32_R64(64), TT_CRC32_R64(128), TT_CRC32_R64(192),
};
#undef TT_CRC32_R64
#undef TT_CRC32_R8

static WINAPI DWORD tt_RtlComputeCrc32(DWORD initial, const BYTE *data, LONG len)
{
    if (!data) return 0;   /* no buffer: 0 whatever the initial value (Win11 26100) */
    return tt_crc32_update(initial, data, len > 0 ? (size_t)len : 0u);
}
static inline int hexv(WCHAR c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
/* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}", braces required */
static WINAPI TT_NOSP NTSTATUS tt_RtlGUIDFromString(const UNICODE_STRING *s, GUID *g)
{
    if (!s || !g || !s->Buffer || s->Length != 38 * 2) return ST_INVALID_PARAMETER;
    const WCHAR *p = s->Buffer;
    if (p[0] != '{' || p[9] != '-' || p[14] != '-' || p[19] != '-' || p[24] != '-' || p[37] != '}')
        return ST_INVALID_PARAMETER;
    auto parse = [&](int pos, int n, uint64_t *out) -> bool {
        uint64_t v = 0;
        for (int i = 0; i < n; i++) {
            int d = hexv(p[pos + i]);
            if (d < 0) return false;
            v = (v << 4) | (uint64_t)d;
        }
        *out = v;
        return true;
    };
    uint64_t v1 = 0, v2 = 0, v3 = 0, v4 = 0, v5 = 0;
    if (!parse(1, 8, &v1) || !parse(10, 4, &v2) || !parse(15, 4, &v3) || !parse(20, 4, &v4) || !parse(25, 12, &v5))
        return ST_INVALID_PARAMETER;
    g->d1 = (uint32_t)v1;
    g->d2 = (uint16_t)v2;
    g->d3 = (uint16_t)v3;
    g->d4[0] = (uint8_t)(v4 >> 8);
    g->d4[1] = (uint8_t)v4;
    for (int i = 0; i < 6; i++) g->d4[2 + i] = (uint8_t)(v5 >> (40 - 8 * i));
    return ST_SUCCESS;
}
[[gnu::noinline, gnu::cold]] static WINAPI NTSTATUS rtl_guid_poke_fail_cold(WCHAR *b, UNICODE_STRING *s, const GUID *gv)
{
    tt_heap_free(b);
    for (;;) {
        tt_raise_guest_fault(true);
        b = (WCHAR *)tt_heap_alloc(39 * 2, false);
        if (!b) return ST_NO_MEMORY;
        tt_guid_format_w(*gv, b, 39, false, true);
        UNICODE_STRING us = {};
        us.Length = 38 * 2; us.MaximumLength = 39 * 2; us.Buffer = b;
        if (tt_poke_copy(s, &us, sizeof(us))) return ST_SUCCESS;
        tt_heap_free(b);
    }
}
static WINAPI TT_NOSP NTSTATUS tt_RtlStringFromGUID(const GUID *g, UNICODE_STRING *s)
{
    if (__builtin_expect(!g || !s, 0)) return ST_INVALID_PARAMETER;
    GUID gv;
    while (__builtin_expect(!tt_peek_copy(&gv, g, sizeof(gv)), 0)) tt_raise_guest_fault(false);
    WCHAR *b = (WCHAR *)tt_heap_alloc(39 * 2, false);
    if (__builtin_expect(!b, 0)) return ST_NO_MEMORY;
    tt_guid_format_w(gv, b, 39, false, true);
    UNICODE_STRING us = {};
    us.Length = 38 * 2; us.MaximumLength = 39 * 2; us.Buffer = b;
    if (__builtin_expect(!tt_poke_copy(s, &us, sizeof(us)), 0))
        return rtl_guid_poke_fail_cold(b, s, &gv);
    return ST_SUCCESS;
}

/* ================================================================== NT time */

static WINAPI TT_NOSP BOOLEAN tt_RtlTimeToSecondsSince1970(const LARGE_INTEGER *t, ULONG *out)
{
    if (!t || !out || t->QuadPart < 0) return FALSE;
    uint64_t s = (uint64_t)t->QuadPart / TICKS_PER_SEC;
    if (s < SECS_1601_TO_1970 || s - SECS_1601_TO_1970 > 0xFFFFFFFFull) return FALSE;
    *out = (ULONG)(s - SECS_1601_TO_1970);
    return TRUE;
}
static WINAPI TT_NOSP BOOLEAN tt_RtlTimeToSecondsSince1980(const LARGE_INTEGER *t, ULONG *out)
{
    if (!t || !out || t->QuadPart < 0) return FALSE;
    uint64_t s = (uint64_t)t->QuadPart / TICKS_PER_SEC;
    if (s < SECS_1601_TO_1980 || s - SECS_1601_TO_1980 > 0xFFFFFFFFull) return FALSE;
    *out = (ULONG)(s - SECS_1601_TO_1980);
    return TRUE;
}
static WINAPI TT_NOSP void tt_RtlSecondsSince1970ToTime(ULONG s, LARGE_INTEGER *t) { if (t) t->QuadPart = (int64_t)((s + SECS_1601_TO_1970) * TICKS_PER_SEC); }
static WINAPI TT_NOSP void tt_RtlSecondsSince1980ToTime(ULONG s, LARGE_INTEGER *t) { if (t) t->QuadPart = (int64_t)((s + SECS_1601_TO_1980) * TICKS_PER_SEC); }
static WINAPI TT_NOSP void tt_RtlTimeToTimeFields(const LARGE_INTEGER *t, TIME_FIELDS *f) { if (t && f) time_to_fields(t->QuadPart < 0 ? 0 : t->QuadPart, f); }
static WINAPI TT_NOSP BOOLEAN tt_RtlTimeFieldsToTime(const TIME_FIELDS *f, LARGE_INTEGER *t)
{
    int64_t v;
    if (!f || !t || !fields_to_time(f, &v)) return FALSE;
    t->QuadPart = v;
    return TRUE;
}

/* ================================================================== PE images */

static WINAPI __attribute__((noinline, no_stack_protector)) void *rtl_image_dir_to_data_impl(HMODULE base, BOOLEAN image, USHORT dir, ULONG *size, bool probe_size)
{
    NTSTATUS pst = 0;
    if (size && probe_size && !tt_probe_write_range(size, sizeof(*size), &pst)) return nullptr;
    const uint8_t *nt = tt_pe_probe_nt(base);
    if (!nt) {
        if (size) *size = 0;
        return nullptr;
    }
    uint32_t rva = 0, sz = 0, hdrs = 0;
    /* Win11 26100 leaves *size untouched when dir >= NumberOfRvaAndSizes (S131-WO-36). */
    if (!tt_pe_probe_dir(nt, dir, &rva, &sz, &hdrs)) return nullptr;
    if (!rva) {
        if (size) *size = 0;
        return nullptr;
    }
    if (size) *size = sz;
    if (image || rva < hdrs) return (uint8_t *)base + rva;
    const section *s = rva_section(nt, rva);                         /* a file mapping: sections at their raw offsets */
    return s ? (uint8_t *)base + (rva - s->va + s->rawptr) : nullptr;
}
static WINAPI TT_NOSP void *tt_RtlImageDirectoryEntryToData(HMODULE base, BOOLEAN image, USHORT dir, ULONG *size)
{
    return rtl_image_dir_to_data_impl(base, image, dir, size, true);
}
static WINAPI TT_NOSP void *tt_RtlImageRvaToSection(const void *nt, HMODULE base, ULONG rva)
{
    (void)base;
    return (void *)rva_section((const uint8_t *)nt, rva);
}
static WINAPI TT_NOSP void *tt_RtlImageRvaToVa(const void *nt, HMODULE base, ULONG rva, const section **cache)
{
    uintptr_t ntaddr = (uintptr_t)nt, umax = tt_probe_user_max();
    uint32_t sig = 0;
    if (!nt || !base || ntaddr > umax || umax - ntaddr < 3u || !tt_peek_u32(nt, &sig) || sig != 0x00004550u) return nullptr;
    NTSTATUS pst = 0;
    const section *s = nullptr;
    if (cache) {
        if (!tt_probe_read_val(cache, &s, &pst) || !tt_probe_write_range(cache, sizeof(*cache), &pst)) return nullptr;
        if (s && !tt_probe_read_range(s, sizeof(*s), &pst)) s = nullptr;
    }
    if (s && ((uint64_t)rva < (uint64_t)s->va || (uint64_t)rva >= (uint64_t)s->va + (uint64_t)s->rawsize)) s = nullptr;
    if (!s) s = rva_section((const uint8_t *)nt, rva);
    if (!s) return nullptr;
    if (cache) *cache = s;
    return (uint8_t *)base + (rva - s->va + s->rawptr);
}

/* ================================================================== bitmaps */

static WINAPI __attribute__((no_stack_protector)) void tt_RtlInitializeBitMap(RTL_BITMAP *b, ULONG *buf, ULONG size) { if (!b) return; b->SizeOfBitMap = size; b->Buffer = buf; }
static WINAPI __attribute__((no_stack_protector)) void tt_RtlSetAllBits(RTL_BITMAP *b) { fill_all_bits(b, ~0u); }
static WINAPI __attribute__((no_stack_protector)) void tt_RtlClearAllBits(RTL_BITMAP *b) { fill_all_bits(b, 0u); }
static inline __attribute__((always_inline)) bool in_range(const RTL_BITMAP *b, ULONG start, ULONG count) { return count && start < b->SizeOfBitMap && count <= b->SizeOfBitMap - start; }
static WINAPI __attribute__((no_stack_protector)) void tt_RtlSetBits(RTL_BITMAP *b, ULONG start, ULONG count) { if (in_range(b, start, count)) set_range(b, start, count, true); }
static WINAPI __attribute__((no_stack_protector)) void tt_RtlClearBits(RTL_BITMAP *b, ULONG start, ULONG count) { if (in_range(b, start, count)) set_range(b, start, count, false); }
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_RtlAreBitsSet(const RTL_BITMAP *b, ULONG start, ULONG count) { return in_range(b, start, count) && range_is(b, start, count, true); }
static WINAPI __attribute__((no_stack_protector)) BOOLEAN tt_RtlAreBitsClear(const RTL_BITMAP *b, ULONG start, ULONG count) { return in_range(b, start, count) && range_is(b, start, count, false); }
static WINAPI __attribute__((no_stack_protector)) ULONG tt_RtlFindSetBits(const RTL_BITMAP *b, ULONG count, ULONG hint) { return find_run(b, count, hint, true); }
static WINAPI __attribute__((no_stack_protector)) ULONG tt_RtlFindClearBits(const RTL_BITMAP *b, ULONG count, ULONG hint) { return find_run(b, count, hint, false); }
static WINAPI __attribute__((no_stack_protector)) ULONG tt_RtlFindSetBitsAndClear(RTL_BITMAP *b, ULONG count, ULONG hint)
{
    ULONG r = find_run(b, count, hint, true);
    if (r != ~0u && count) set_range(b, r, count, false);
    return r;
}
static WINAPI __attribute__((no_stack_protector)) ULONG tt_RtlFindClearBitsAndSet(RTL_BITMAP *b, ULONG count, ULONG hint)
{
    ULONG r = find_run(b, count, hint, false);
    if (r != ~0u && count) set_range(b, r, count, true);
    return r;
}
static WINAPI __attribute__((no_stack_protector)) ULONG tt_RtlNumberOfSetBits(const RTL_BITMAP *b) { return count_set(b); }
static WINAPI __attribute__((no_stack_protector)) ULONG tt_RtlNumberOfClearBits(const RTL_BITMAP *b) { return b ? b->SizeOfBitMap - count_set(b) : 0; }
static WINAPI signed char tt_RtlFindLeastSignificantBit(ULONGLONG v) { return v ? (signed char)__builtin_ctzll(v) : (signed char)-1; }
static WINAPI signed char tt_RtlFindMostSignificantBit(ULONGLONG v) { return v ? (signed char)(63 - __builtin_clzll(v)) : (signed char)-1; }

/* ================================================================== random numbers */

/* Windows' exact generator: seed = (seed * 0x7fffffed + 0x7fffffc3) mod 0x7fffffff */
static WINAPI ULONG tt_RtlUniform(ULONG *seed)
{
    if (!seed) return 0;
    uint64_t v = (uint64_t)*seed * 0x7fffffedULL + 0x7fffffc3ULL;
    uint64_t r1 = (v & 0x7FFFFFFFu) + (v >> 31);
    uint32_t r = (uint32_t)(r1 & 0x7FFFFFFFu) + (uint32_t)(r1 >> 31);
    if (r >= 0x7FFFFFFFu) r -= 0x7FFFFFFFu;
    return *seed = r;
}
/* RtlUniform behind a process-global 128-entry atomic shuffle table (matching Win11 ntdll!RtlRandomEx, 0B static TLS) */
static ULONG g_rtl_rand_table[128];
static pthread_once_t g_rtl_rand_once = PTHREAD_ONCE_INIT;
static int g_rtl_rand_ready = 0;
static void rtl_rand_table_init(void)
{
    ULONG s = 0x2545F491;
    for (auto &v : g_rtl_rand_table) v = tt_RtlUniform(&s);
}
static WINAPI __attribute__((noinline, cold)) void rtl_rand_init_cold(void)
{
    pthread_once(&g_rtl_rand_once, rtl_rand_table_init);
    __atomic_store_n(&g_rtl_rand_ready, 1, __ATOMIC_RELEASE);
}
static WINAPI ULONG tt_RtlRandomEx(ULONG *seed)
{
    if (!seed) return 0;
    if (__builtin_expect(!__atomic_load_n(&g_rtl_rand_ready, __ATOMIC_ACQUIRE), 0))
        rtl_rand_init_cold();
    ULONG r = tt_RtlUniform(seed), pos = *seed & 0x7F;
    return __atomic_exchange_n(&g_rtl_rand_table[pos], r, __ATOMIC_RELAXED);
}
static WINAPI ULONG tt_RtlRandom(ULONG *seed) { return tt_RtlRandomEx(seed); }

/* ================================================================== IPv4 text */

/* NULL strings, addresses or ports fail with STATUS_INVALID_PARAMETER (Windows crashes on some) */
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv4StringToAddressA(const char *s, BOOLEAN strict, const char **term, void *addr)
{
    if (!s || !addr) return ST_INVALID_PARAMETER;
    return ipv4_to_addr(s, strict, term, (BYTE *)addr, nullptr);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv4StringToAddressW(const WCHAR *s, BOOLEAN strict, const WCHAR **term, void *addr)
{
    if (!s || !addr) return ST_INVALID_PARAMETER;
    return ipv4_to_addr(s, strict, term, (BYTE *)addr, nullptr);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv4StringToAddressExA(const char *s, BOOLEAN strict, void *addr, USHORT *port)
{
    if (!s || !addr || !port) return ST_INVALID_PARAMETER;
    return ipv4_to_addr(s, strict, (const char **)nullptr, (BYTE *)addr, port);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv4StringToAddressExW(const WCHAR *s, BOOLEAN strict, void *addr, USHORT *port)
{
    if (!s || !addr || !port) return ST_INVALID_PARAMETER;
    return ipv4_to_addr(s, strict, (const WCHAR **)nullptr, (BYTE *)addr, port);
}
template <class C> static WINAPI __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) NTSTATUS ipv4_to_string_ex(const void *addr, USHORT port, C *buf, ULONG *len)
{
    if (!addr || !len) return ST_INVALID_PARAMETER;
    char t[32];
    const BYTE *a = (const BYTE *)addr;
    char *p = append_u32_dec(t, a[0]); *p++ = '.';
    p = append_u32_dec(p, a[1]); *p++ = '.';
    p = append_u32_dec(p, a[2]); *p++ = '.';
    p = append_u32_dec(p, a[3]);
    if (port) { *p++ = ':'; p = append_u32_dec(p, __builtin_bswap16(port)); }
    *p = 0;
    ULONG need = (ULONG)(p - t) + 1;
    if (!buf || *len < need) { *len = need; return ST_INVALID_PARAMETER; }
    for (ULONG i = 0; i < need; i++) buf[i] = (C)t[i];
    *len = need;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv4AddressToStringExA(const void *a, USHORT port, char *buf, ULONG *len) { return ipv4_to_string_ex(a, port, buf, len); }
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv4AddressToStringExW(const void *a, USHORT port, WCHAR *buf, ULONG *len) { return ipv4_to_string_ex(a, port, buf, len); }
/* the end of the text; a NULL buffer gives buffer - 1 ((char *)~0 as on Windows), a NULL address NULL (Windows crashes).
 * The arithmetic in integers: an offset applied to a NULL pointer is undefined (make ubsan) */
template<class C> static C *text_end(C *buf, ULONG n) { return (C *)((uintptr_t)buf + ((uintptr_t)n - 1) * sizeof(C)); }
static WINAPI TT_NOSP char *tt_RtlIpv4AddressToStringA(const void *addr, char *buf) { if (!addr) return nullptr; ULONG n = 16; if (ipv4_to_string_ex(addr, 0, buf, &n)) n = 0; return text_end(buf, n); }
static WINAPI TT_NOSP WCHAR *tt_RtlIpv4AddressToStringW(const void *addr, WCHAR *buf) { if (!addr) return nullptr; ULONG n = 16; if (ipv4_to_string_ex(addr, 0, buf, &n)) n = 0; return text_end(buf, n); }

static WINAPI NTSTATUS tt_RtlIpv6StringToAddressA(const char *s, const char **term, void *addr)
{
    if (!s || !addr) return ST_INVALID_PARAMETER;
    return ipv6_to_addr(s, false, term, (BYTE *)addr, nullptr, nullptr);
}
static WINAPI NTSTATUS tt_RtlIpv6StringToAddressW(const WCHAR *s, const WCHAR **term, void *addr)
{
    if (!s || !addr) return ST_INVALID_PARAMETER;
    return ipv6_to_addr(s, false, term, (BYTE *)addr, nullptr, nullptr);
}
static WINAPI NTSTATUS tt_RtlIpv6StringToAddressExA(const char *s, void *addr, ULONG *scope, USHORT *port)
{
    if (!s || !addr || !scope || !port) return ST_INVALID_PARAMETER;
    return ipv6_to_addr(s, true, (const char **)nullptr, (BYTE *)addr, scope, port);
}
static WINAPI NTSTATUS tt_RtlIpv6StringToAddressExW(const WCHAR *s, void *addr, ULONG *scope, USHORT *port)
{
    if (!s || !addr || !scope || !port) return ST_INVALID_PARAMETER;
    return ipv6_to_addr(s, true, (const WCHAR **)nullptr, (BYTE *)addr, scope, port);
}
template <class C> static WINAPI __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) NTSTATUS ipv6_to_string_ex(const void *addr, ULONG scope, USHORT port, C *buf, ULONG *len)
{
    if (!addr || !len) return ST_INVALID_PARAMETER;
    char t[80];
    ULONG need = (ULONG)ipv6_format((const BYTE *)addr, scope, port, t) + 1;
    NTSTATUS st = ST_INVALID_PARAMETER;
    if (buf && *len >= need) { for (ULONG i = 0; i < need; i++) buf[i] = (C)t[i]; st = ST_SUCCESS; }
    *len = need;   /* also for a NULL or short buffer: the size needed */
    return st;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv6AddressToStringExA(const void *a, ULONG scope, USHORT port, char *buf, ULONG *len) { return ipv6_to_string_ex(a, scope, port, buf, len); }
static WINAPI TT_NOSP NTSTATUS tt_RtlIpv6AddressToStringExW(const void *a, ULONG scope, USHORT port, WCHAR *buf, ULONG *len) { return ipv6_to_string_ex(a, scope, port, buf, len); }
/* the end of the text; Windows also sets buf[45] (the longest text is 45 characters). One Ipv6 implementation
 * (topics 83 and 91): Wine's full Windows-verified tables pass on it. */
static WINAPI TT_NOSP char *tt_RtlIpv6AddressToStringA(const void *addr, char *buf)
{
    if (!addr) return nullptr;   /* Windows crashes */
    if (!buf) return text_end(buf, 0);    /* Windows: (char *)~0 */
    ULONG n = 46; buf[45] = 0;
    ipv6_to_string_ex(addr, 0, 0, buf, &n);
    return buf + n - 1;
}
static WINAPI TT_NOSP WCHAR *tt_RtlIpv6AddressToStringW(const void *addr, WCHAR *buf)
{
    if (!addr) return nullptr;
    if (!buf) return buf;
    ULONG n = 46; buf[45] = 0;
    if (ipv6_to_string_ex(addr, 0, 0, buf, &n)) return buf;
    return buf + n - 1;
}

/* ================================================================== IsTextUnicode */

enum : int {
    TU_ASCII16 = 0x1, TU_REVERSE_ASCII16 = 0x10, TU_STATISTICS = 0x2, TU_REVERSE_STATISTICS = 0x20, TU_CONTROLS = 0x4,
    TU_REVERSE_CONTROLS = 0x40, TU_SIGNATURE = 0x8, TU_REVERSE_SIGNATURE = 0x80, TU_ILLEGAL_CHARS = 0x100, TU_ODD_LENGTH = 0x200,
    TU_NULL_BYTES = 0x1000, TU_UNICODE_MASK = 0xF, TU_REVERSE_MASK = 0xF0, TU_NOT_UNICODE_MASK = 0xF00, TU_NOT_ASCII_MASK = 0xF000,
};
static WINAPI TT_NOSP BOOLEAN tt_RtlIsTextUnicode(const void *buf, INT len, INT *flags)
{
    NTSTATUS pst = 0;
    if (flags && !tt_probe_write_range(flags, sizeof *flags, &pst)) return FALSE;
    int want = flags ? *flags : ~0, got = 0;
    if (!buf || len < 2) { if (flags) *flags = 0; return FALSE; }
    const BYTE *b = (const BYTE *)buf;
    if (len & 1) got |= TU_ODD_LENGTH;
    int n = len / 2 < 256 ? len / 2 : 256;                       /* Windows looks at the first 256 WCHARs */
    if (n && !tt_probe_read_range(b, (size_t)n * 2, &pst)) { if (flags) *flags = 0; return FALSE; }
    auto ch = [&](int i) { return (WCHAR)(b[2 * i] | b[2 * i + 1] << 8); };
    auto rch = [&](int i) { return (WCHAR)(b[2 * i] << 8 | b[2 * i + 1]); };
    if (n && ch(0) == 0xFEFF) got |= TU_SIGNATURE;
    if (n && ch(0) == 0xFFFE) got |= TU_REVERSE_SIGNATURE;
    int ascii = 0, rascii = 0, lo_diff = 0, hi_diff = 0, prev_lo = 0, prev_hi = 0;
    bool controls = false, rcontrols = false, nulls = false, illegal = false;
    for (int i = 0; i < n; i++) {
        WCHAR c = ch(i), r = rch(i);
        int lo = b[2 * i], hi = b[2 * i + 1];
        if (c > 0 && c < 0x80) ascii++;
        if (r < 0x80) rascii++;
        lo_diff += lo >= prev_lo ? lo - prev_lo : prev_lo - lo;
        hi_diff += hi >= prev_hi ? hi - prev_hi : prev_hi - hi;
        prev_lo = lo; prev_hi = hi;
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ' || c == 0x3000) controls = true;
        if (r == '\r' || r == '\n' || r == '\t' || r == ' ' || r == 0x3000) rcontrols = true;
        if (!lo || (!hi && i < n - 1)) nulls = true;
        if (c == 0xFFFF || c == 0x0A0D || c == 0xFFFE) illegal = true;
    }
    if (n && ascii == n) got |= TU_ASCII16;
    if (n && rascii == n) got |= TU_REVERSE_ASCII16;
    if (n && lo_diff > 3 * hi_diff) got |= TU_STATISTICS;
    if (n && hi_diff > 3 * lo_diff) got |= TU_REVERSE_STATISTICS;
    if (controls) got |= TU_CONTROLS;
    if (rcontrols) got |= TU_REVERSE_CONTROLS;
    if (nulls) got |= TU_NULL_BYTES;
    if (illegal) got |= TU_ILLEGAL_CHARS;
    got &= want;
    if (flags) *flags = got;
    if (got & (TU_REVERSE_MASK | TU_NOT_UNICODE_MASK)) return FALSE;
    return (got & (TU_SIGNATURE | TU_ASCII16 | TU_STATISTICS | TU_CONTROLS | TU_NULL_BYTES)) != 0;
}
static WINAPI TT_NOSP BOOL tt_IsTextUnicode(const void *buf, INT len, INT *flags) { return tt_RtlIsTextUnicode(buf, len, flags); }

/* ================================================================== kernel32: times */

static uint64_t ft64(const FILETIME *f) { return (uint64_t)f->dwHighDateTime << 32 | f->dwLowDateTime; }
static void set_ft(FILETIME *f, uint64_t v) { f->dwLowDateTime = (DWORD)v; f->dwHighDateTime = (DWORD)(v >> 32); }
static WINAPI TT_NOSP BOOL tt_FileTimeToDosDateTime(const FILETIME *ft, WORD *date, WORD *time_)
{
    if (!ft || !date || !time_) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    uint64_t raw = ft64(ft);
    if (raw > UINT64_MAX - 19999999ULL) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    TIME_FIELDS f;
    /* Windows rounds UP to the next even second (2 s - 100 ns) before converting to DOS time. */
    time_to_fields((int64_t)(raw + 19999999ULL), &f);
    if (f.Year < 1980 || f.Year > 2107) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *date = (WORD)((f.Year - 1980) << 9 | f.Month << 5 | f.Day);
    *time_ = (WORD)(f.Hour << 11 | f.Minute << 5 | f.Second / 2);
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_DosDateTimeToFileTime(WORD date, WORD time_, FILETIME *ft)
{
    if (!ft) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    TIME_FIELDS f = { (SHORT)((date >> 9) + 1980), (SHORT)(date >> 5 & 15), (SHORT)(date & 31),
                      (SHORT)(time_ >> 11), (SHORT)(time_ >> 5 & 63), (SHORT)((time_ & 31) * 2), 0, 0 };
    int64_t t;
    if (!fields_to_time(&f, &t)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    set_ft(ft, (uint64_t)t);
    return TRUE;
}
/* ================================================================== kernel32: misc */

static WINAPI __attribute__((noinline)) BOOL get_computer_name_ex_a_slow(int type, char *buf, DWORD *n, DWORD cap)
{
    typedef BOOL (WINAPI *gcne_t)(int, WCHAR *, DWORD *);
    static void *gcne_slot_ = nullptr;
    auto gcne = (gcne_t)tt_cached_builtin(&gcne_slot_, "kernel32", "GetComputerNameExW");
    if (!gcne) return FALSE;
    WCHAR w_stack[256];
    std::vector<WCHAR> w_heap;
    WCHAR *wp = w_stack;
    DWORD wn = 256;
    if (!gcne(type, wp, &wn)) {
        if (tt_get_last_error() != ERROR_MORE_DATA || !wn) return FALSE;
        for (;;) {
            if (!tt::try_vec_grow(w_heap, (size_t)wn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
            w_heap.resize((size_t)wn);
            wp = w_heap.data();
            DWORD req = wn;
            if (gcne(type, wp, &req)) { wn = req; break; }
            if (tt_get_last_error() != ERROR_MORE_DATA || req <= wn) return FALSE;
            wn = req;
        }
    }
    if (wn > (DWORD)INT_MAX) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    int need = wn ? tt_utf16_to_acp(wp, (int)wn, nullptr, 0) : 0;
    if (need < 0) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
    DWORD l = (DWORD)need;
    if (!buf || cap < l + 1u) {
        DWORD out_n = l + 1u;
        if (!tt_poke(n, out_n)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_set_last_error(ERROR_MORE_DATA);
        return FALSE;
    }
    char u_stack[256];
    std::vector<char> u_heap;
    char *up = u_stack;
    if ((size_t)l + 1u > sizeof u_stack) {
        if (!tt::try_vec_grow(u_heap, (size_t)l + 1u)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        u_heap.resize((size_t)l + 1u);
        up = u_heap.data();
    }
    if (l) {
        int got = tt_utf16_to_acp(wp, (int)wn, up, (int)l);
        if (got < 0) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return FALSE; }
        l = (DWORD)got;
    }
    up[l] = '\0';
    if (!tt_mem_writable(buf, (size_t)l + 1u) || !tt_mem_writable(n, sizeof *n)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    if (!tt_poke_copy(buf, up, (size_t)l + 1u) || !tt_poke(n, l)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static WINAPI TT_NOSP BOOL tt_GetComputerNameExA(int type, char *buf, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    DWORD cap = 0;
    if (!tt_peek_u32(n, &cap)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return get_computer_name_ex_a_slow(type, buf, n, cap);
}
static bool process_handle(HANDLE h, tt::Ref &o, DWORD *rights, bool *other)
{
    *rights = 0;
    if (h == (HANDLE)(LONG_PTR)-1) { *other = false; return true; }
    o = tt_ref_rights(h, TT_OBJ_PROCESS, rights);
    if (!o) { *other = false; return false; }
    *other = !tt_process_is_self(o.get());
    return true;
}
/* Working-set limits: Windows' defaults (200 KiB minimum, 1380 KiB maximum, no hard limits) until the process
 * sets its own; they read back. Linux has no per-process working set to size, and trimming (-1, -1) only moves
 * pages to the standby list on Windows, so nothing observable is left out. Another process's are kept there
 * (proc_page.h; PROCESS_SET_QUOTA to set them, as on Windows); one that does not answer:
 * ERROR_ACCESS_DENIED to set, the defaults. */
extern LONG tt_process_info_remote(HANDLE h, bool set, int cls, uint8_t d[24], bool *reached);
static WINAPI BOOL tt_GetProcessWorkingSetSizeEx(HANDLE h, SIZE_T *mn, SIZE_T *mx, DWORD *flags)
{
    if (!mn || !mx || !flags || !tt_mem_writable(mn, sizeof *mn) || !tt_mem_writable(mx, sizeof *mx) ||
        !tt_mem_writable(flags, sizeof *flags)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    tt::Ref o; DWORD rights = 0; bool other = false;
    if (!process_handle(h, o, &rights, &other)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_(LIMITED_)INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    uint64_t v[2] = { 200 * 1024, 1380 * 1024 }; uint32_t f = 0x2 | 0x8;
    uint8_t d[24] = {};
    bool reached = true;
    if (!other) tt_proc_page_info(tt_proc_page_self(), false, 1, d, ~0u);
    else if (tt_process_info_remote(h, false, 1, d, &reached) || !reached) reached = false;
    if (reached) { memcpy(v, d, 16); memcpy(&f, d + 16, 4); }
    /* a 64-bit process's limits beyond what a 32-bit caller can hold: the most it can */
    SIZE_T out_mn = v[0] > (uint64_t)(SIZE_T)-1 ? (SIZE_T)-1 : (SIZE_T)v[0];
    SIZE_T out_mx = v[1] > (uint64_t)(SIZE_T)-1 ? (SIZE_T)-1 : (SIZE_T)v[1];
    DWORD out_f = f;
    if (!tt_poke_copy(mn, &out_mn, sizeof out_mn) || !tt_poke_copy(mx, &out_mx, sizeof out_mx) ||
        !tt_poke_copy(flags, &out_f, sizeof out_f)) {
        tt_set_last_error(ERROR_NOACCESS);
        return FALSE;
    }
    return TRUE;
}
static WINAPI BOOL tt_SetProcessWorkingSetSizeEx(HANDLE h, SIZE_T mn, SIZE_T mx, DWORD flags)
{
    tt::Ref o; DWORD rights = 0; bool other = false;
    if (!process_handle(h, o, &rights, &other)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x100 /* PROCESS_SET_QUOTA */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    bool trim = mn == (SIZE_T)-1 && mx == (SIZE_T)-1;
    if ((flags & ~0xFu) || (flags & 3) == 3 || (flags & 0xC) == 0xC                /* unknown bits, enable and disable together */
        || (!trim && (mn == (SIZE_T)-1 || mx == (SIZE_T)-1 || mn > mx))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (trim) return TRUE;
    uint8_t d[24] = {}; uint64_t v[2] = { mn, mx }; uint32_t f = flags;
    memcpy(d, v, 16); memcpy(d + 16, &f, 4);
    if (!other) { tt_proc_page_info(tt_proc_page_self(), true, 1, d, ~0u); return TRUE; }
    bool reached; LONG st = tt_process_info_remote(h, true, 1, d, &reached);
    if (st) { tt_set_last_error(st == (LONG)0xC000000D ? ERROR_INVALID_PARAMETER : ERROR_ACCESS_DENIED); return FALSE; }
    return TRUE;
}
static WINAPI BOOL tt_SetProcessWorkingSetSize(HANDLE h, SIZE_T mn, SIZE_T mx) { return tt_SetProcessWorkingSetSizeEx(h, mn, mx, 0); }
static WINAPI BOOL tt_GetProcessWorkingSetSize(HANDLE h, SIZE_T *mn, SIZE_T *mx) { DWORD f; return tt_GetProcessWorkingSetSizeEx(h, mn, mx, &f); }

/* ================================================================== number and currency formatting (en-US data) */

static WINAPI int tt_GetNumberFormatW(DWORD lcid, DWORD flags, const WCHAR *v, const NUMBERFMTW_ *f, WCHAR *out, int n)
{ return number_format(tt_nls_from_lcid(lcid), flags, v, f, out, n); }
static WINAPI int tt_GetNumberFormatEx(const WCHAR *loc, DWORD flags, const WCHAR *v, const NUMBERFMTW_ *f, WCHAR *out, int n)
{
    if (loc && !tt_safe_cwcsnlen(loc, 100, nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return number_format(tt_nls_from_name_any(loc), flags, v, f, out, n);
}
static WINAPI int tt_GetCurrencyFormatW(DWORD lcid, DWORD flags, const WCHAR *v, const CURRENCYFMTW_ *f, WCHAR *out, int n)
{ return currency_format(tt_nls_from_lcid(lcid), flags, v, f, out, n); }
static WINAPI int tt_GetCurrencyFormatEx(const WCHAR *loc, DWORD flags, const WCHAR *v, const CURRENCYFMTW_ *f, WCHAR *out, int n)
{
    if (loc && !tt_safe_cwcsnlen(loc, 100, nullptr)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return currency_format(tt_nls_from_name_any(loc), flags, v, f, out, n);
}
/* the A forms: UTF-8 in and out (the ANSI page), separators in the format converted too */
struct NUMBERFMTA_ { UINT NumDigits, LeadingZero, Grouping; char *lpDecimalSep, *lpThousandSep; UINT NegativeOrder; };
struct CURRENCYFMTA_ { UINT NumDigits, LeadingZero, Grouping; char *lpDecimalSep, *lpThousandSep; UINT NegativeOrder, PositiveOrder; char *lpCurrencySymbol; };
extern unsigned tt_nls_ansi_cp(const tt_nls_locale *L, DWORD flags);
int narrow_result(const WCHAR *w, int wn, char *out, int n, unsigned cp)
{
    if (!wn) return 0;
    std::vector<WCHAR> nbsp;
    if (tt_cp_resolve(cp) != 65001) {
        for (int i = 0; i < wn; i++) if (w[i] == 0x202F) {
            if (!tt::try_vec_grow(nbsp, (size_t)wn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
            nbsp.assign(w, w + wn);
            for (WCHAR &c : nbsp) if (c == 0x202F) c = 0x00A0;   /* Win11 ANSI narrow: U+202F (NNBSP) -> NBSP (0xA0 in CP1252) */
            w = nbsp.data();
            break;
        }
    }
    int an = tt_utf16_to_mb(cp, w, wn, nullptr, 0);
    if (an <= 0) return 0;
    if (!n) return an;
    if (!out || n < an) {
        if (out && n > 0 && tt_mem_writable(out, (size_t)n)) {
            std::vector<char> tmp;
            if (tt::try_vec_grow(tmp, (size_t)an)) {
                tmp.resize((size_t)an);
                if (tt_utf16_to_mb(cp, w, wn, tmp.data(), an) > 0)
                    (void)tt_probe_poke_copy(out, tmp.data(), (size_t)n);
            }
        }
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER);
        return 0;
    }
    std::vector<char> tmp;
    if (!tt::try_vec_grow(tmp, (size_t)an)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    tmp.resize((size_t)an);
    int got = tt_utf16_to_mb(cp, w, wn, tmp.data(), an);
    if (got <= 0) return 0;
    if (!tt_probe_poke_copy(out, tmp.data(), (size_t)got)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    return got;
}
static WINAPI int tt_GetNumberFormatA(DWORD lcid, DWORD flags, const char *v, const NUMBERFMTA_ *f, char *out, int n)
{
    const tt_nls_locale *loc = tt_nls_from_lcid(lcid);
    if (!loc || !v || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool oom = false;
    std::string sv;
    if (!tt_peek_guest_astr(v, sv, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
    }
    if (n && !tt_mem_writable(out, (size_t)n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    NUMBERFMTA_ fs{};
    std::string sdec, sthou;
    if (f) {
        if (!tt_peek_copy(&fs, f, sizeof(fs))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (fs.lpDecimalSep && !tt_peek_guest_astr(fs.lpDecimalSep, sdec, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
        if (fs.lpThousandSep && !tt_peek_guest_astr(fs.lpThousandSep, sthou, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
    }
    DWORD wflags = flags & ~LOCALE_USE_CP_ACP_;   /* the A form's own flag: the strings' code page */
    if ((f && wflags) || (wflags & ~LOCALE_NOUSEROVERRIDE_)) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    unsigned cp = tt_nls_ansi_cp(loc, flags);
    tt::A16 wv(sv.c_str(), -1, cp);
    tt::A16 dec(f && fs.lpDecimalSep ? sdec.c_str() : nullptr, -1, cp);
    tt::A16 thou(f && fs.lpThousandSep ? sthou.c_str() : nullptr, -1, cp);
    if (!wv.c_str() || (f && fs.lpDecimalSep && !dec.c_str()) || (f && fs.lpThousandSep && !thou.c_str())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
    }
    NUMBERFMTW_ wf; if (f) wf = { fs.NumDigits, fs.LeadingZero, fs.Grouping, (WCHAR *)dec.c_str(), (WCHAR *)thou.c_str(), fs.NegativeOrder };
    int wn = number_format(loc, wflags, wv.c_str(), f ? &wf : nullptr, nullptr, 0);
    if (wn <= 0) return 0;
    std::vector<WCHAR> w;
    if (!tt::try_vec_grow(w, (size_t)wn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    w.resize((size_t)wn);
    return narrow_result(w.data(), number_format(loc, wflags, wv.c_str(), f ? &wf : nullptr, w.data(), wn), out, n, cp);
}
static WINAPI int tt_GetCurrencyFormatA(DWORD lcid, DWORD flags, const char *v, const CURRENCYFMTA_ *f, char *out, int n)
{
    const tt_nls_locale *loc = tt_nls_from_lcid(lcid);
    if (!loc || !v || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    bool oom = false;
    std::string sv;
    if (!tt_peek_guest_astr(v, sv, false, &oom)) {
        tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
    }
    if (n && !tt_mem_writable(out, (size_t)n)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    CURRENCYFMTA_ fs{};
    std::string sdec, sthou, ssym;
    if (f) {
        if (!tt_peek_copy(&fs, f, sizeof(fs))) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
        if (fs.lpDecimalSep && !tt_peek_guest_astr(fs.lpDecimalSep, sdec, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
        if (fs.lpThousandSep && !tt_peek_guest_astr(fs.lpThousandSep, sthou, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
        if (fs.lpCurrencySymbol && !tt_peek_guest_astr(fs.lpCurrencySymbol, ssym, false, &oom)) {
            tt_set_last_error(oom ? ERROR_NOT_ENOUGH_MEMORY : ERROR_INVALID_PARAMETER); return 0;
        }
    }
    DWORD wflags = flags & ~LOCALE_USE_CP_ACP_;
    if ((f && wflags) || (wflags & ~LOCALE_NOUSEROVERRIDE_)) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    unsigned cp = tt_nls_ansi_cp(loc, flags);
    tt::A16 wv(sv.c_str(), -1, cp);
    tt::A16 dec(f && fs.lpDecimalSep ? sdec.c_str() : nullptr, -1, cp);
    tt::A16 thou(f && fs.lpThousandSep ? sthou.c_str() : nullptr, -1, cp);
    tt::A16 sym(f && fs.lpCurrencySymbol ? ssym.c_str() : nullptr, -1, cp);
    if (!wv.c_str() || (f && fs.lpDecimalSep && !dec.c_str()) ||
        (f && fs.lpThousandSep && !thou.c_str()) || (f && fs.lpCurrencySymbol && !sym.c_str())) {
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0;
    }
    CURRENCYFMTW_ wf; if (f) wf = { fs.NumDigits, fs.LeadingZero, fs.Grouping, (WCHAR *)dec.c_str(), (WCHAR *)thou.c_str(), fs.NegativeOrder, fs.PositiveOrder, (WCHAR *)sym.c_str() };
    int wn = currency_format(loc, wflags, wv.c_str(), f ? &wf : nullptr, nullptr, 0);
    if (wn <= 0) return 0;
    std::vector<WCHAR> w;
    if (!tt::try_vec_grow(w, (size_t)wn)) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return 0; }
    w.resize((size_t)wn);
    return narrow_result(w.data(), currency_format(loc, wflags, wv.c_str(), f ? &wf : nullptr, w.data(), wn), out, n, cp);
}

TT_EXPORTS("ntdll", rtl,
    TT_X(LdrGetDllHandle), TT_X(LdrGetDllHandleEx), TT_X(LdrLoadDll), TT_X(LdrGetProcedureAddress),
    TT_X(LdrGetProcedureAddressEx), TT_X(LdrGetProcedureAddressForCaller), TT_X(RtlFindExportedRoutineByName),
    TT_X(RtlCreateUnicodeStringFromAsciiz), TT_X(RtlUpcaseUnicodeString), TT_X(RtlHashUnicodeString), TT_X(RtlUnicodeToMultiByteN),
    TT_X(RtlMultiByteToUnicodeN), TT_X(RtlComputeCrc32), TT_X(RtlGUIDFromString), TT_X(RtlStringFromGUID),
    TT_X(RtlTimeToSecondsSince1970), TT_X(RtlTimeToSecondsSince1980), TT_X(RtlSecondsSince1970ToTime), TT_X(RtlSecondsSince1980ToTime),
    TT_X(RtlTimeToTimeFields), TT_X(RtlTimeFieldsToTime), TT_X(RtlImageDirectoryEntryToData), TT_X(RtlImageRvaToSection), TT_X(RtlImageRvaToVa),
    TT_X(RtlInitializeBitMap), TT_X(RtlSetAllBits), TT_X(RtlClearAllBits), TT_X(RtlSetBits), TT_X(RtlClearBits), TT_X(RtlAreBitsSet),
    TT_X(RtlAreBitsClear), TT_X(RtlFindSetBits), TT_X(RtlFindClearBits), TT_X(RtlFindSetBitsAndClear), TT_X(RtlFindClearBitsAndSet),
    TT_X(RtlNumberOfSetBits), TT_X(RtlNumberOfClearBits), TT_X(RtlFindLeastSignificantBit), TT_X(RtlFindMostSignificantBit),
    TT_X(RtlUniform), TT_X(RtlRandom), TT_X(RtlRandomEx),
    TT_X(RtlIpv4StringToAddressA), TT_X(RtlIpv4StringToAddressW), TT_X(RtlIpv4StringToAddressExA), TT_X(RtlIpv4StringToAddressExW),
    TT_X(RtlIpv4AddressToStringA), TT_X(RtlIpv4AddressToStringW), TT_X(RtlIpv4AddressToStringExA), TT_X(RtlIpv4AddressToStringExW),
    TT_X(RtlIpv6StringToAddressA), TT_X(RtlIpv6StringToAddressW), TT_X(RtlIpv6StringToAddressExA), TT_X(RtlIpv6StringToAddressExW),
    TT_X(RtlIpv6AddressToStringA), TT_X(RtlIpv6AddressToStringW), TT_X(RtlIpv6AddressToStringExA), TT_X(RtlIpv6AddressToStringExW),
    TT_X(RtlIsTextUnicode))
TT_EXPORTS("advapi32", rtl_advapi, TT_X(IsTextUnicode))
TT_EXPORTS("kernel32", rtl_k32,
    TT_X(FileTimeToDosDateTime), TT_X(DosDateTimeToFileTime), TT_X(GetComputerNameExA),
    TT_X(GetProcessWorkingSetSize), TT_X(GetProcessWorkingSetSizeEx), TT_X(SetProcessWorkingSetSize), TT_X(SetProcessWorkingSetSizeEx),
    TT_X(GetNumberFormatW), TT_X(GetNumberFormatEx), TT_X(GetCurrencyFormatW), TT_X(GetCurrencyFormatEx), TT_X(GetNumberFormatA),
    TT_X(GetCurrencyFormatA))
TT_EXPORTS("ole32", ole32_time,
    { "CoDosDateTimeToFileTime", (void *)tt_DosDateTimeToFileTime },
    { "CoFileTimeToDosDateTime", (void *)tt_FileTimeToDosDateTime })
