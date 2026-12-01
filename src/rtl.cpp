/*
 * ntdll runtime-library helpers and small kernel32 conversions that real programs import:
 * Ldr module/procedure lookup, Rtl strings, CRC32, GUID strings, NT time conversions, PE image
 * directory/section helpers, bitmaps, RtlUniform/RtlRandom, IPv4 text conversion, IsTextUnicode,
 * DOS date/time, code page information, working-set sizes and number/currency formatting.
 *
 * Written from Windows' documented and observed behaviour (tests/rtl.c has the cases).
 */
#include "titania.h"
#include "com.h"
#include "nls.h"
#include <string>
#include <vector>
#include <time.h>

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NO_MEMORY = (NTSTATUS)0xC0000017,
    ST_BUFFER_OVERFLOW = (NTSTATUS)0x80000005, ST_BUFFER_TOO_SMALL = (NTSTATUS)0xC0000023, ST_DLL_NOT_FOUND = (NTSTATUS)0xC0000135,
    ST_PROCEDURE_NOT_FOUND = (NTSTATUS)0xC000007A, ST_ORDINAL_NOT_FOUND = (NTSTATUS)0xC0000138, ST_INVALID_IMAGE_FORMAT = (NTSTATUS)0xC000007B;
constexpr uint64_t TICKS_PER_SEC = 10000000ull, SECS_1601_TO_1970 = 11644473600ull, SECS_1601_TO_1980 = 11960006400ull;

typedef struct { DWORD dwLowDateTime, dwHighDateTime; } FILETIME;
union LARGE_INTEGER { struct { DWORD LowPart; LONG HighPart; }; int64_t QuadPart; };
struct ANSI_STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };
struct TIME_FIELDS { SHORT Year, Month, Day, Hour, Minute, Second, Milliseconds, Weekday; };
struct RTL_BITMAP { ULONG SizeOfBitMap; TT_PAD64(pad) ULONG *Buffer; };

template <class F> F k32(const char *name) { return (F)tt_builtin_lookup("kernel32", name); }

std::u16string from_us(const UNICODE_STRING *s) { return s && s->Buffer ? std::u16string((const char16_t *)s->Buffer, s->Length / 2) : std::u16string(); }

/* ---- civil dates (proleptic Gregorian, days since 1601-01-01) ---- */
bool leap(int y) { return (y % 4 == 0 && y % 100 != 0) || y % 400 == 0; }
const int month_days[2][12] = { { 31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 }, { 31, 29, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31 } };
int64_t days_from_civil(int y, int m, int d)
{
    y -= m <= 2;
    int64_t era = (y >= 0 ? y : y - 399) / 400;
    int64_t yoe = y - era * 400, doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1, doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + doe - 584694;                       /* 584694: days from 0000-03-01 to 1601-01-01 */
}
void civil_from_days(int64_t z, int *y, int *m, int *d)
{
    z += 584694;
    int64_t era = (z >= 0 ? z : z - 146096) / 146097, doe = z - era * 146097;
    int64_t yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365, doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    int64_t mp = (5 * doy + 2) / 153;
    *d = (int)(doy - (153 * mp + 2) / 5 + 1);
    *m = (int)(mp < 10 ? mp + 3 : mp - 9);
    *y = (int)(yoe + era * 400 + (*m <= 2));
}
void time_to_fields(int64_t t, TIME_FIELDS *f)
{
    int64_t ms = t / 10000, days = ms / 86400000, rem = ms % 86400000;
    int y, m, d;
    civil_from_days(days, &y, &m, &d);
    f->Year = (SHORT)y; f->Month = (SHORT)m; f->Day = (SHORT)d;
    f->Hour = (SHORT)(rem / 3600000); f->Minute = (SHORT)(rem / 60000 % 60); f->Second = (SHORT)(rem / 1000 % 60);
    f->Milliseconds = (SHORT)(rem % 1000);
    f->Weekday = (SHORT)((days + 1) % 7);                   /* 1601-01-01 was a Monday */
}
bool fields_to_time(const TIME_FIELDS *f, int64_t *t)
{
    if (f->Year < 1601 || f->Month < 1 || f->Month > 12 || f->Day < 1 || f->Day > month_days[leap(f->Year)][f->Month - 1] ||
        f->Hour < 0 || f->Hour > 23 || f->Minute < 0 || f->Minute > 59 || f->Second < 0 || f->Second > 59 ||
        f->Milliseconds < 0 || f->Milliseconds > 999)
        return false;
    int64_t days = days_from_civil(f->Year, f->Month, f->Day);
    *t = ((days * 86400 + f->Hour * 3600 + f->Minute * 60 + f->Second) * 1000 + f->Milliseconds) * 10000;
    return true;
}

/* ---- bitmaps ---- */
bool bit(const RTL_BITMAP *b, ULONG i) { return b->Buffer[i >> 5] >> (i & 31) & 1; }
void set_range(RTL_BITMAP *b, ULONG start, ULONG count, bool on)
{
    while (count) {
        ULONG w = start >> 5, s = start & 31, n = count < 32 - s ? count : 32 - s;
        ULONG mask = (n == 32 ? ~0u : ((1u << n) - 1)) << s;
        if (on) b->Buffer[w] |= mask; else b->Buffer[w] &= ~mask;
        start += n; count -= n;
    }
}
bool range_is(const RTL_BITMAP *b, ULONG start, ULONG count, bool on)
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
ULONG find_run(const RTL_BITMAP *b, ULONG count, ULONG hint, bool on)
{
    ULONG size = b->SizeOfBitMap;
    if (!count || count > size) return count ? ~0u : (hint < size ? hint : 0);
    if (hint >= size) hint = 0;
    auto scan = [&](ULONG from, ULONG to) -> ULONG {   /* run start in [from, to) */
        ULONG run = 0;
        for (ULONG i = from; i < to + count - 1 && i < size; i++) {
            if ((i & 31) == 0 && run == 0 && i + 32 <= size) {
                ULONG w = b->Buffer[i >> 5];
                if (on ? w == 0 : w == ~0u) { i += 31; continue; }   /* a whole word that cannot start or continue a run */
            }
            if (bit(b, i) == on) { if (++run == count) return i + 1 - count; }
            else run = 0;
        }
        return ~0u;
    };
    ULONG r = scan(hint, size - count + 1);
    if (r == ~0u && hint) r = scan(0, hint < size - count + 1 ? hint : size - count + 1);
    return r;
}
ULONG count_set(const RTL_BITMAP *b)
{
    ULONG n = 0, words = b->SizeOfBitMap >> 5, tail = b->SizeOfBitMap & 31;
    for (ULONG i = 0; i < words; i++) n += (ULONG)__builtin_popcount(b->Buffer[i]);
    if (tail) n += (ULONG)__builtin_popcount(b->Buffer[words] & ((1u << tail) - 1));
    return n;
}

/* ---- PE images ---- */
const uint8_t *nt_hdr(const void *base)
{
    const uint8_t *b = (const uint8_t *)base;
    if (!b || b[0] != 'M' || b[1] != 'Z') return nullptr;
    uint32_t off; memcpy(&off, b + 0x3C, 4);
    if (off > 0x10000000 || memcmp(b + off, "PE\0\0", 4)) return nullptr;
    return b + off;
}
struct section { char name[8]; DWORD vsize, va, rawsize, rawptr, relocs, lines; WORD nrelocs, nlines; DWORD flags; };
const section *sections(const uint8_t *nt, WORD *n)
{
    WORD opt; memcpy(n, nt + 6, 2); memcpy(&opt, nt + 20, 2);
    return (const section *)(nt + 24 + opt);
}
const section *rva_section(const uint8_t *nt, DWORD rva)
{
    WORD n; const section *s = sections(nt, &n);
    for (WORD i = 0; i < n; i++) {
        DWORD size = s[i].vsize ? s[i].vsize : s[i].rawsize;
        if (rva >= s[i].va && rva < s[i].va + size) return &s[i];
    }
    return nullptr;
}

/* ---- number formatting ---- */
struct numfmt { UINT digits, leading, grouping; std::u16string dec, thou; UINT neg, pos; std::u16string sym; };

bool parse_number(const WCHAR *s, bool *neg, std::string *ip, std::string *fp)
{
    *neg = false; ip->clear(); fp->clear();
    if (*s == '-') { *neg = true; s++; }
    bool dot = false;
    for (; *s; s++) {
        if (*s >= '0' && *s <= '9') (dot ? fp : ip)->push_back((char)*s);
        else if (*s == '.' && !dot) dot = true;
        else return false;
    }
    if (ip->empty() && fp->empty()) return false;
    return true;
}
/* digits rounded half up to n fraction digits */
void round_to(std::string &ip, std::string &fp, UINT n)
{
    if (fp.size() <= n) { fp.append(n - fp.size(), '0'); return; }
    bool up = fp[n] >= '5';
    fp.resize(n);
    if (!up) return;
    std::string all = ip + fp;
    int i = (int)all.size() - 1;
    for (; i >= 0; i--) { if (all[i] == '9') all[i] = '0'; else { all[i]++; break; } }
    if (i < 0) all.insert(all.begin(), '1');
    ip = all.substr(0, all.size() - n);
    fp = all.substr(all.size() - n);
}
/* NUMBERFMT.Grouping: group sizes as decimal digits, most significant first, applied from the decimal
 * point outward (23 = 2, then 3s); the last size repeats unless the value ends in 0 (230 = 2, 3, then
 * none). A 0 between sizes is an empty group: another separator at the same place (203 = "1,234,567,,89").
 * (Bug: a 0 in the middle stopped the grouping.) */
std::u16string group(const std::string &ip, UINT grouping, const std::u16string &sep)
{
    std::vector<int> sizes;
    for (UINT v = grouping; v; v /= 10) sizes.insert(sizes.begin(), (int)(v % 10));
    bool repeat = true;
    if (!sizes.empty() && sizes.back() == 0) { sizes.pop_back(); repeat = false; }
    std::vector<int> cuts(ip.size() + 1, 0);
    int at = (int)ip.size();
    bool any = false;
    for (int s : sizes) if (s) any = true;
    for (size_t i = 0; any && !sizes.empty(); ) {
        int sz = sizes[i];
        if (sz && at - sz <= 0) break;
        at -= sz;
        cuts[at]++;
        if (i + 1 < sizes.size()) i++;
        else if (!repeat) break;
    }
    std::u16string out;
    for (size_t i = 0; i < ip.size(); i++) { for (int k = 0; k < cuts[i]; k++) out += sep; out += (char16_t)ip[i]; }
    return out;
}
std::u16string body(const numfmt &f, std::string ip, std::string fp)
{
    round_to(ip, fp, f.digits);
    while (ip.size() > 1 && ip[0] == '0') ip.erase(0, 1);
    if (ip == "0" && !f.leading && f.digits) ip.clear();
    if (ip.empty() && (f.leading || !f.digits)) ip = "0";
    std::u16string s = group(ip, f.grouping, f.thou);
    if (f.digits) { s += f.dec; for (char c : fp) s += (char16_t)c; }
    return s;
}
bool is_zero(const std::u16string &s) { for (char16_t c : s) if (c >= u'1' && c <= u'9') return false; return true; }

int give(const std::u16string &s, WCHAR *out, int n)
{
    int need = (int)s.size() + 1;
    if (!n) return need;
    if (n < need || !out) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    memcpy(out, s.c_str(), need * sizeof(WCHAR));
    return need;
}

struct NUMBERFMTW_ { UINT NumDigits, LeadingZero, Grouping; WCHAR *lpDecimalSep, *lpThousandSep; UINT NegativeOrder; };
struct CURRENCYFMTW_ { UINT NumDigits, LeadingZero, Grouping; WCHAR *lpDecimalSep, *lpThousandSep; UINT NegativeOrder, PositiveOrder; WCHAR *lpCurrencySymbol; };
constexpr DWORD LOCALE_NOUSEROVERRIDE_ = 0x80000000, ERROR_INVALID_FLAGS_ = 1004;

/* the locale's NUMBERFMT/CURRENCYFMT defaults */
UINT locale_uint(const tt_nls_locale *l, DWORD type) { char a[16]; tt_utf16_to_utf8(tt_nls_str(l, type), -1, a, sizeof a); return (UINT)strtoul(a, nullptr, 10); }
UINT locale_grouping(const tt_nls_locale *l, DWORD type)
{
    /* "3;0" -> 3, "3;2;0" -> 32, "3" -> 30 (no repeat) */
    const WCHAR *g = tt_nls_str(l, type); UINT v = 0; bool zero_end = false;
    for (; *g; g++) {
        if (*g >= '0' && *g <= '9') { if (*g == '0' && (!g[1])) { zero_end = true; break; } v = v * 10 + (UINT)(*g - '0'); }
    }
    return zero_end ? v : v * 10;
}

int number_format(const tt_nls_locale *loc, DWORD flags, const WCHAR *value, const NUMBERFMTW_ *fmt, WCHAR *out, int n)
{
    if (!loc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!value || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (fmt && flags) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    if (flags & ~LOCALE_NOUSEROVERRIDE_) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    numfmt f = { locale_uint(loc, 0x11), locale_uint(loc, 0x12), locale_grouping(loc, 0x10), (const char16_t *)tt_nls_str(loc, 0x0E),
                 (const char16_t *)tt_nls_str(loc, 0x0F), locale_uint(loc, 0x1010), 0, u"" };
    if (fmt) {
        if (!fmt->lpDecimalSep || !fmt->lpThousandSep || fmt->NegativeOrder > 4 || fmt->NumDigits > 9 || fmt->LeadingZero > 1) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
        }
        f = { fmt->NumDigits, fmt->LeadingZero, fmt->Grouping, (const char16_t *)fmt->lpDecimalSep, (const char16_t *)fmt->lpThousandSep, fmt->NegativeOrder, 0, u"" };
    }
    bool neg; std::string ip, fp;
    if (!parse_number(value, &neg, &ip, &fp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string b = body(f, ip, fp), s;
    if (!neg || is_zero(b)) s = b;
    else switch (f.neg) {
        case 0: s = u"(" + b + u")"; break;
        case 1: s = u"-" + b; break;
        case 2: s = u"- " + b; break;
        case 3: s = b + u"-"; break;
        default: s = b + u" -"; break;
    }
    return give(s, out, n);
}
int currency_format(const tt_nls_locale *loc, DWORD flags, const WCHAR *value, const CURRENCYFMTW_ *fmt, WCHAR *out, int n)
{
    if (!loc) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (!value || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    if (fmt && flags) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    if (flags & ~LOCALE_NOUSEROVERRIDE_) { tt_set_last_error(ERROR_INVALID_FLAGS_); return 0; }
    numfmt f = { locale_uint(loc, 0x19), locale_uint(loc, 0x12), locale_grouping(loc, 0x18), (const char16_t *)tt_nls_str(loc, 0x16),
                 (const char16_t *)tt_nls_str(loc, 0x17), locale_uint(loc, 0x1C), locale_uint(loc, 0x1B), (const char16_t *)tt_nls_str(loc, 0x14) };
    if (fmt) {
        if (!fmt->lpDecimalSep || !fmt->lpThousandSep || !fmt->lpCurrencySymbol || fmt->NegativeOrder > 15 || fmt->PositiveOrder > 3 ||
            fmt->NumDigits > 9 || fmt->LeadingZero > 1) {
            tt_set_last_error(ERROR_INVALID_PARAMETER); return 0;
        }
        f = { fmt->NumDigits, fmt->LeadingZero, fmt->Grouping, (const char16_t *)fmt->lpDecimalSep, (const char16_t *)fmt->lpThousandSep,
              fmt->NegativeOrder, fmt->PositiveOrder, (const char16_t *)fmt->lpCurrencySymbol };
    }
    bool neg; std::string ip, fp;
    if (!parse_number(value, &neg, &ip, &fp)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    std::u16string b = body(f, ip, fp), sym = f.sym, s;
    if (!neg || is_zero(b)) {
        switch (f.pos) { case 0: s = sym + b; break; case 1: s = b + sym; break; case 2: s = sym + u" " + b; break; default: s = b + u" " + sym; break; }
    } else switch (f.neg) {
        case 0: s = u"(" + sym + b + u")"; break;      case 1: s = u"-" + sym + b; break;
        case 2: s = sym + u"-" + b; break;             case 3: s = sym + b + u"-"; break;
        case 4: s = u"(" + b + sym + u")"; break;      case 5: s = u"-" + b + sym; break;
        case 6: s = b + u"-" + sym; break;             case 7: s = b + sym + u"-"; break;
        case 8: s = u"-" + b + u" " + sym; break;      case 9: s = u"-" + sym + u" " + b; break;
        case 10: s = b + u" " + sym + u"-"; break;     case 11: s = sym + u" " + b + u"-"; break;
        case 12: s = sym + u" -" + b; break;           case 13: s = b + u"- " + sym; break;
        case 14: s = u"(" + sym + u" " + b + u")"; break; default: s = u"(" + b + u" " + sym + u")"; break;
    }
    return give(s, out, n);
}

/* ---- IPv4 text ---- */
/* one number of an IPv4 address or port: decimal, 0x hex or 0 octal (strict: decimal only; a prefix
 * fails with the terminator just after it). An octal number needs a digit after its 0. */
template <class C> int ipv4_number(const C *&p, bool strict, uint64_t *out)   /* 1 ok, 0 nothing read, -1 invalid */
{
    int base = 10;
    if (p[0] == '0' && (p[1] == 'x' || p[1] == 'X')) { p += 2; if (strict) return -1; base = 16; }
    else if (p[0] == '0' && p[1] >= '0' && p[1] <= '9') { p++; if (strict) return -1; base = 8; }
    uint64_t v = 0; int digits = 0;
    for (;; p++, digits++) {
        int d;
        if (*p >= '0' && *p <= '9') d = *p - '0';
        else if (base == 16 && *p >= 'a' && *p <= 'f') d = *p - 'a' + 10;
        else if (base == 16 && *p >= 'A' && *p <= 'F') d = *p - 'A' + 10;
        else break;
        if (d >= base) break;
        v = v * base + d;
        if (v > 0xFFFFFFFFull) return -1;                        /* the terminator stays on the digit that overflowed */
    }
    *out = v;
    return digits ? 1 : base == 10 ? 0 : -1;
}
template <class C> NTSTATUS ipv4_parse(const C *s, bool strict, const C **term, uint32_t *addr /* network order */)
{
    uint64_t parts[4]; int np = 0;
    const C *p = s;
    while (true) {
        int r = ipv4_number(p, strict, &parts[np]);
        if (r <= 0) {
            if (!r && *p == '.') p++;                               /* "1..2": Windows stops after the dot of an empty part */
            *term = p;
            return ST_INVALID_PARAMETER;
        }
        np++;
        if (*p != '.' || np == 4) break;
        p++;
    }
    *term = p;
    if (strict && np != 4) return ST_INVALID_PARAMETER;
    uint32_t a = 0;
    for (int i = 0; i < np - 1; i++) { if (parts[i] > 255) return ST_INVALID_PARAMETER; a |= (uint32_t)parts[i] << (24 - 8 * i); }
    uint64_t last = parts[np - 1], lim = np == 1 ? 0xFFFFFFFFull : (1ull << (8 * (5 - np))) - 1;
    if (last > lim) return ST_INVALID_PARAMETER;
    a |= (uint32_t)last;
    *addr = __builtin_bswap32(a);
    return ST_SUCCESS;
}
template <class C> C *ipv4_format(const BYTE *a, C *buf)
{
    char t[16];
    int n = snprintf(t, sizeof t, "%u.%u.%u.%u", a[0], a[1], a[2], a[3]);
    for (int i = 0; i <= n; i++) buf[i] = (C)t[i];
    return buf + n;
}

} // namespace
/* ws2_32's inet_addr: the same parser (Windows' inet_addr is RtlIpv4StringToAddressA, not strict) */
NTSTATUS tt_ipv4_parse_a(const char *s, bool strict, const char **term, uint32_t *addr) { return ipv4_parse(s, strict, term, addr); }

/* ================================================================== Ldr */

static WINAPI NTSTATUS tt_LdrGetDllHandle(const WCHAR *path, ULONG *flags, const UNICODE_STRING *name, HMODULE *out)
{
    (void)path; (void)flags;
    if (!name || !out) return ST_INVALID_PARAMETER;
    std::u16string n = from_us(name);
    HMODULE m = k32<HMODULE (WINAPI *)(const WCHAR *)>("GetModuleHandleW")((const WCHAR *)n.c_str());
    *out = m;
    return m ? ST_SUCCESS : ST_DLL_NOT_FOUND;
}
static WINAPI NTSTATUS tt_LdrGetDllHandleEx(ULONG flags, const WCHAR *path, ULONG *chars, const UNICODE_STRING *name, HMODULE *out)
{
    (void)chars;
    if (flags & ~0x3u) return ST_INVALID_PARAMETER;                /* LDR_GET_DLL_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT | _PIN */
    NTSTATUS st = tt_LdrGetDllHandle(path, nullptr, name, out);
    if (st == ST_SUCCESS && (flags & 2))                          /* PIN: keep it loaded for good */
        k32<BOOL (WINAPI *)(DWORD, const WCHAR *, HMODULE *)>("GetModuleHandleExW")(1 /* PIN */, (const WCHAR *)from_us(name).c_str(), out);
    return st;
}
static WINAPI NTSTATUS tt_LdrLoadDll(const WCHAR *path, ULONG *flags, const UNICODE_STRING *name, HMODULE *out)
{
    (void)path; (void)flags;
    if (!name || !out) return ST_INVALID_PARAMETER;
    std::u16string n = from_us(name);
    HMODULE m = k32<HMODULE (WINAPI *)(const WCHAR *)>("LoadLibraryW")((const WCHAR *)n.c_str());
    *out = m;
    if (m) return ST_SUCCESS;
    DWORD e = tt_get_last_error();
    return e == 193 /* ERROR_BAD_EXE_FORMAT */ ? ST_INVALID_IMAGE_FORMAT : ST_DLL_NOT_FOUND;
}
static WINAPI NTSTATUS tt_LdrGetProcedureAddress(HMODULE m, const ANSI_STRING_ *name, ULONG ord, void **out)
{
    if (!out) return ST_INVALID_PARAMETER;
    *out = nullptr;
    if (!m) return ST_DLL_NOT_FOUND;
    auto gpa = k32<void *(WINAPI *)(HMODULE, const char *)>("GetProcAddress");
    if (name && name->Buffer) {
        std::string n(name->Buffer, name->Length);
        *out = gpa(m, n.c_str());
        return *out ? ST_SUCCESS : ST_PROCEDURE_NOT_FOUND;
    }
    *out = gpa(m, (const char *)(ULONG_PTR)(ord & 0xFFFF));
    return *out ? ST_SUCCESS : ST_ORDINAL_NOT_FOUND;
}
/* a module's export by name, without forwarders or load side effects (NULL if absent) */
static WINAPI void *tt_RtlFindExportedRoutineByName(HMODULE m, const char *name)
{
    if (!m || !name) return nullptr;
    return k32<void *(WINAPI *)(HMODULE, const char *)>("GetProcAddress")(m, name);
}

/* ================================================================== strings */

static WINAPI BOOLEAN tt_RtlCreateUnicodeStringFromAsciiz(UNICODE_STRING *s, const char *src)
{
    if (!s || !src) return FALSE;
    size_t n = strlen(src);
    if (n > 0x7FFE) return FALSE;
    WCHAR *b = (WCHAR *)tt_heap_alloc((n + 1) * 2, false);
    if (!b) return FALSE;
    int l = tt_utf8_to_utf16(src, (int)n + 1, b, (int)n + 1);
    if (l <= 0) { tt_heap_free(b); return FALSE; }
    s->Buffer = b; s->Length = (USHORT)((l - 1) * 2); s->MaximumLength = (USHORT)((n + 1) * 2);
    return TRUE;
}
/* Unicode upper case of one character: CharUpperW with the character in the low word */
static WCHAR up(WCHAR c)
{
    typedef WCHAR *(WINAPI *cu_t)(WCHAR *);
    static cu_t cu;
    if (!cu) cu = (cu_t)tt_builtin_lookup("user32", "CharUpperW");
    return cu ? (WCHAR)(ULONG_PTR)cu((WCHAR *)(ULONG_PTR)c) : (c >= 'a' && c <= 'z' ? (WCHAR)(c - 32) : c);
}
static WINAPI NTSTATUS tt_RtlUpcaseUnicodeString(UNICODE_STRING *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    if (!dst || !src) return ST_INVALID_PARAMETER;
    USHORT len = src->Length;
    if (alloc) {
        WCHAR *b = (WCHAR *)tt_heap_alloc(len + 2u, false);
        if (!b) return ST_NO_MEMORY;
        dst->Buffer = b; dst->MaximumLength = (USHORT)(len + 2);
    } else if (dst->MaximumLength < len) return ST_BUFFER_OVERFLOW;
    for (USHORT i = 0; i < len / 2; i++) dst->Buffer[i] = up(src->Buffer[i]);
    dst->Length = len;
    return ST_SUCCESS;
}
/* HASH_STRING_ALGORITHM_X65599 (0 = default, 1); case-insensitive hashes the upper-case form */
static WINAPI NTSTATUS tt_RtlHashUnicodeString(const UNICODE_STRING *s, BOOLEAN ci, ULONG alg, ULONG *out)
{
    if (!s || !out || alg > 1) return ST_INVALID_PARAMETER;
    ULONG h = 0;
    for (USHORT i = 0; i < s->Length / 2; i++) h = h * 65599 + (ci ? up(s->Buffer[i]) : s->Buffer[i]);
    *out = h;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlUnicodeToMultiByteN(char *dst, ULONG dlen, ULONG *written, const WCHAR *src, ULONG slen)
{
    if ((!dst && dlen) || (!src && slen)) return ST_INVALID_PARAMETER;
    std::string u;
    {
        int n = tt_utf16_to_utf8(src, (int)(slen / 2), nullptr, 0);
        u.resize(n > 0 ? (size_t)n : 0);
        if (n > 0) tt_utf16_to_utf8(src, (int)(slen / 2), u.data(), n);
    }
    ULONG n = (ULONG)u.size() < dlen ? (ULONG)u.size() : dlen;
    memcpy(dst, u.data(), n);
    if (written) *written = n;
    return n < u.size() ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlMultiByteToUnicodeN(WCHAR *dst, ULONG dlen, ULONG *written, const char *src, ULONG slen)
{
    if ((!dst && dlen) || (!src && slen)) return ST_INVALID_PARAMETER;
    int n = slen ? tt_utf8_to_utf16(src, (int)slen, nullptr, 0) : 0;
    std::u16string w((size_t)(n > 0 ? n : 0), u'\0');
    if (n > 0) tt_utf8_to_utf16(src, (int)slen, (WCHAR *)w.data(), n);
    ULONG bytes = (ULONG)w.size() * 2, c = bytes < (dlen & ~1u) ? bytes : (dlen & ~1u);
    memcpy(dst, w.data(), c);
    if (written) *written = c;
    return c < bytes ? ST_BUFFER_OVERFLOW : ST_SUCCESS;
}

/* ================================================================== CRC32, GUIDs */

static WINAPI DWORD tt_RtlComputeCrc32(DWORD initial, const BYTE *data, LONG len)
{
    static uint32_t table[256];
    static int ready;
    if (!__atomic_load_n(&ready, __ATOMIC_ACQUIRE)) {
        for (uint32_t i = 0; i < 256; i++) { uint32_t c = i; for (int k = 0; k < 8; k++) c = c & 1 ? 0xEDB88320u ^ (c >> 1) : c >> 1; table[i] = c; }
        __atomic_store_n(&ready, 1, __ATOMIC_RELEASE);
    }
    uint32_t crc = ~initial;
    for (LONG i = 0; i < len; i++) crc = table[(crc ^ data[i]) & 0xFF] ^ (crc >> 8);
    return ~crc;
}
static int hexv(WCHAR c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; }
/* "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}", braces required */
static WINAPI NTSTATUS tt_RtlGUIDFromString(const UNICODE_STRING *s, GUID *g)
{
    if (!s || !g || !s->Buffer || s->Length != 38 * 2) return ST_INVALID_PARAMETER;
    const WCHAR *p = s->Buffer;
    static const char tmpl[] = "{xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx}";
    uint8_t nib[32]; int k = 0;
    for (int i = 0; i < 38; i++) {
        if (tmpl[i] != 'x') { if (p[i] != (WCHAR)tmpl[i]) return ST_INVALID_PARAMETER; continue; }
        int v = hexv(p[i]);
        if (v < 0) return ST_INVALID_PARAMETER;
        nib[k++] = (uint8_t)v;
    }
    auto num = [&](int from, int n) { uint64_t v = 0; for (int i = 0; i < n; i++) v = v << 4 | nib[from + i]; return v; };
    GUID r;
    r.d1 = (uint32_t)num(0, 8); r.d2 = (uint16_t)num(8, 4); r.d3 = (uint16_t)num(12, 4);
    for (int i = 0; i < 8; i++) r.d4[i] = (uint8_t)num(16 + 2 * i, 2);
    *g = r;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlStringFromGUID(const GUID *g, UNICODE_STRING *s)
{
    if (!g || !s) return ST_INVALID_PARAMETER;
    char t[40];
    snprintf(t, sizeof t, "{%08X-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", g->d1, g->d2, g->d3,
             g->d4[0], g->d4[1], g->d4[2], g->d4[3], g->d4[4], g->d4[5], g->d4[6], g->d4[7]);
    WCHAR *b = (WCHAR *)tt_heap_alloc(39 * 2, false);
    if (!b) return ST_NO_MEMORY;
    for (int i = 0; i < 39; i++) b[i] = (WCHAR)t[i];
    s->Buffer = b; s->Length = 38 * 2; s->MaximumLength = 39 * 2;
    return ST_SUCCESS;
}

/* ================================================================== NT time */

static WINAPI BOOLEAN tt_RtlTimeToSecondsSince1970(const LARGE_INTEGER *t, ULONG *out)
{
    if (!t || !out || t->QuadPart < 0) return FALSE;
    uint64_t s = (uint64_t)t->QuadPart / TICKS_PER_SEC;
    if (s < SECS_1601_TO_1970 || s - SECS_1601_TO_1970 > 0xFFFFFFFFull) return FALSE;
    *out = (ULONG)(s - SECS_1601_TO_1970);
    return TRUE;
}
static WINAPI BOOLEAN tt_RtlTimeToSecondsSince1980(const LARGE_INTEGER *t, ULONG *out)
{
    if (!t || !out || t->QuadPart < 0) return FALSE;
    uint64_t s = (uint64_t)t->QuadPart / TICKS_PER_SEC;
    if (s < SECS_1601_TO_1980 || s - SECS_1601_TO_1980 > 0xFFFFFFFFull) return FALSE;
    *out = (ULONG)(s - SECS_1601_TO_1980);
    return TRUE;
}
static WINAPI void tt_RtlSecondsSince1970ToTime(ULONG s, LARGE_INTEGER *t) { if (t) t->QuadPart = (int64_t)((s + SECS_1601_TO_1970) * TICKS_PER_SEC); }
static WINAPI void tt_RtlSecondsSince1980ToTime(ULONG s, LARGE_INTEGER *t) { if (t) t->QuadPart = (int64_t)((s + SECS_1601_TO_1980) * TICKS_PER_SEC); }
static WINAPI void tt_RtlTimeToTimeFields(const LARGE_INTEGER *t, TIME_FIELDS *f) { if (t && f) time_to_fields(t->QuadPart < 0 ? 0 : t->QuadPart, f); }
static WINAPI BOOLEAN tt_RtlTimeFieldsToTime(const TIME_FIELDS *f, LARGE_INTEGER *t)
{
    int64_t v;
    if (!f || !t || !fields_to_time(f, &v)) return FALSE;
    t->QuadPart = v;
    return TRUE;
}

/* ================================================================== PE images */

static WINAPI void *tt_RtlImageDirectoryEntryToData(HMODULE base, BOOLEAN image, USHORT dir, ULONG *size)
{
    const uint8_t *nt = nt_hdr(base);
    if (size) *size = 0;
    if (!nt) return nullptr;
    WORD magic; memcpy(&magic, nt + 24, 2);
    const uint8_t *dd; DWORD ndirs;
    if (magic == 0x20B) { memcpy(&ndirs, nt + 24 + 108, 4); dd = nt + 24 + 112; }
    else if (magic == 0x10B) { memcpy(&ndirs, nt + 24 + 92, 4); dd = nt + 24 + 96; }
    else return nullptr;
    if (dir >= ndirs) return nullptr;
    DWORD rva, sz; memcpy(&rva, dd + dir * 8, 4); memcpy(&sz, dd + dir * 8 + 4, 4);
    if (!rva) return nullptr;
    if (size) *size = sz;
    if (image || rva < 0x1000) return (uint8_t *)base + rva;
    const section *s = rva_section(nt, rva);                         /* a file mapping: sections at their raw offsets */
    return s ? (uint8_t *)base + (rva - s->va + s->rawptr) : nullptr;
}
static WINAPI void *tt_RtlImageRvaToSection(const void *nt, HMODULE base, ULONG rva)
{
    (void)base;
    if (!nt || memcmp(nt, "PE\0\0", 4)) return nullptr;
    return (void *)rva_section((const uint8_t *)nt, rva);
}
static WINAPI void *tt_RtlImageRvaToVa(const void *nt, HMODULE base, ULONG rva, const section **cache)
{
    if (!nt || !base || memcmp(nt, "PE\0\0", 4)) return nullptr;
    const section *s = cache && *cache ? *cache : nullptr;
    if (s) { DWORD size = s->vsize ? s->vsize : s->rawsize; if (rva < s->va || rva >= s->va + size) s = nullptr; }
    if (!s) s = rva_section((const uint8_t *)nt, rva);
    if (!s) return nullptr;
    if (cache) *cache = s;
    return (uint8_t *)base + (rva - s->va + s->rawptr);
}

/* ================================================================== bitmaps */

static WINAPI void tt_RtlInitializeBitMap(RTL_BITMAP *b, ULONG *buf, ULONG size) { b->SizeOfBitMap = size; b->Buffer = buf; }
static WINAPI void tt_RtlSetAllBits(RTL_BITMAP *b) { memset(b->Buffer, 0xFF, ((b->SizeOfBitMap + 31) / 32) * 4); }
static WINAPI void tt_RtlClearAllBits(RTL_BITMAP *b) { memset(b->Buffer, 0, ((b->SizeOfBitMap + 31) / 32) * 4); }
static bool in_range(const RTL_BITMAP *b, ULONG start, ULONG count) { return count && start < b->SizeOfBitMap && count <= b->SizeOfBitMap - start; }
static WINAPI void tt_RtlSetBits(RTL_BITMAP *b, ULONG start, ULONG count) { if (in_range(b, start, count)) set_range(b, start, count, true); }
static WINAPI void tt_RtlClearBits(RTL_BITMAP *b, ULONG start, ULONG count) { if (in_range(b, start, count)) set_range(b, start, count, false); }
static WINAPI BOOLEAN tt_RtlAreBitsSet(const RTL_BITMAP *b, ULONG start, ULONG count) { return in_range(b, start, count) && range_is(b, start, count, true); }
static WINAPI BOOLEAN tt_RtlAreBitsClear(const RTL_BITMAP *b, ULONG start, ULONG count) { return in_range(b, start, count) && range_is(b, start, count, false); }
static WINAPI ULONG tt_RtlFindSetBits(const RTL_BITMAP *b, ULONG count, ULONG hint) { return find_run(b, count, hint, true); }
static WINAPI ULONG tt_RtlFindClearBits(const RTL_BITMAP *b, ULONG count, ULONG hint) { return find_run(b, count, hint, false); }
static WINAPI ULONG tt_RtlFindSetBitsAndClear(RTL_BITMAP *b, ULONG count, ULONG hint)
{
    ULONG r = find_run(b, count, hint, true);
    if (r != ~0u && count) set_range(b, r, count, false);
    return r;
}
static WINAPI ULONG tt_RtlFindClearBitsAndSet(RTL_BITMAP *b, ULONG count, ULONG hint)
{
    ULONG r = find_run(b, count, hint, false);
    if (r != ~0u && count) set_range(b, r, count, true);
    return r;
}
static WINAPI ULONG tt_RtlNumberOfSetBits(const RTL_BITMAP *b) { return count_set(b); }
static WINAPI ULONG tt_RtlNumberOfClearBits(const RTL_BITMAP *b) { return b->SizeOfBitMap - count_set(b); }
static WINAPI signed char tt_RtlFindLeastSignificantBit(ULONGLONG v) { return v ? (signed char)__builtin_ctzll(v) : (signed char)-1; }
static WINAPI signed char tt_RtlFindMostSignificantBit(ULONGLONG v) { return v ? (signed char)(63 - __builtin_clzll(v)) : (signed char)-1; }

/* ================================================================== random numbers */

/* Windows' exact generator: seed = (seed * 0x7fffffed + 0x7fffffc3) mod 0x7fffffff */
static WINAPI ULONG tt_RtlUniform(ULONG *seed) { return *seed = (ULONG)(((ULONGLONG)*seed * 0x7fffffed + 0x7fffffc3) % 0x7fffffff); }
/* RtlUniform behind a 128-entry shuffle table (per thread, so concurrent callers cannot corrupt it) */
static WINAPI ULONG tt_RtlRandomEx(ULONG *seed)
{
    static __thread ULONG table[128];
    static __thread bool ready;
    if (!ready) { ULONG s = 0x2545F491; for (auto &v : table) v = tt_RtlUniform(&s); ready = true; }
    ULONG r = tt_RtlUniform(seed), pos = *seed & 0x7F, out = table[pos];
    table[pos] = r;
    return out;
}
static WINAPI ULONG tt_RtlRandom(ULONG *seed) { return tt_RtlRandomEx(seed); }

/* ================================================================== IPv4 text */

static WINAPI NTSTATUS tt_RtlIpv4StringToAddressA(const char *s, BOOLEAN strict, const char **term, void *addr)
{
    if (!s || !term || !addr) return ST_INVALID_PARAMETER;
    return ipv4_parse(s, strict, term, (uint32_t *)addr);
}
static WINAPI NTSTATUS tt_RtlIpv4StringToAddressW(const WCHAR *s, BOOLEAN strict, const WCHAR **term, void *addr)
{
    if (!s || !term || !addr) return ST_INVALID_PARAMETER;
    return ipv4_parse(s, strict, term, (uint32_t *)addr);
}
template <class C> static NTSTATUS ipv4_string_ex(const C *s, BOOLEAN strict, void *addr, USHORT *port)
{
    if (!s || !addr || !port) return ST_INVALID_PARAMETER;
    const C *t;
    uint32_t a;
    NTSTATUS st = ipv4_parse(s, strict, &t, &a);
    if (st) return st;
    USHORT p = 0;
    if (*t == ':') {
        t++;
        uint64_t v;
        if (ipv4_number(t, false, &v) <= 0 || v > 0xFFFF) return ST_INVALID_PARAMETER;   /* ports may be hex or octal */
        p = (USHORT)__builtin_bswap16((uint16_t)v);
    }
    if (*t) return ST_INVALID_PARAMETER;
    memcpy(addr, &a, 4);
    *port = p;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlIpv4StringToAddressExA(const char *s, BOOLEAN strict, void *addr, USHORT *port) { return ipv4_string_ex(s, strict, addr, port); }
static WINAPI NTSTATUS tt_RtlIpv4StringToAddressExW(const WCHAR *s, BOOLEAN strict, void *addr, USHORT *port) { return ipv4_string_ex(s, strict, addr, port); }
static WINAPI char *tt_RtlIpv4AddressToStringA(const void *addr, char *buf) { return addr && buf ? ipv4_format((const BYTE *)addr, buf) : nullptr; }
static WINAPI WCHAR *tt_RtlIpv4AddressToStringW(const void *addr, WCHAR *buf) { return addr && buf ? ipv4_format((const BYTE *)addr, buf) : nullptr; }
template <class C> static NTSTATUS ipv4_to_string_ex(const void *addr, USHORT port, C *buf, ULONG *len)
{
    if (!addr || !len) return ST_INVALID_PARAMETER;
    C t[32];
    C *e = ipv4_format((const BYTE *)addr, t);
    if (port) {
        char p[8]; int n = snprintf(p, sizeof p, ":%u", __builtin_bswap16(port));
        for (int i = 0; i <= n; i++) e[i] = (C)p[i];
        e += n;
    }
    ULONG need = (ULONG)(e - t) + 1;
    if (!buf || *len < need) { *len = need; return ST_INVALID_PARAMETER; }
    memcpy(buf, t, need * sizeof(C));
    *len = need;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlIpv4AddressToStringExA(const void *a, USHORT port, char *buf, ULONG *len) { return ipv4_to_string_ex(a, port, buf, len); }
static WINAPI NTSTATUS tt_RtlIpv4AddressToStringExW(const void *a, USHORT port, WCHAR *buf, ULONG *len) { return ipv4_to_string_ex(a, port, buf, len); }

/* ================================================================== IPv6 text */

/* Windows' format (RtlIpv6AddressToString, also what inet_ntop/WSAAddressToString print): lower-case hex
 * groups without leading zeros, the first longest run of two or more zero groups as "::", and a dotted
 * IPv4 tail for IPv4-compatible (::a.b.c.d, the 7th group not 0), IPv4-mapped (::ffff:a.b.c.d),
 * IPv4-translated (::ffff:0:a.b.c.d) and ISATAP (...:0:5efe:a.b.c.d, also 200:5efe) addresses. */
static int ipv6_format(const BYTE *a, char *out)
{
    WORD w[8];
    for (int i = 0; i < 8; i++) w[i] = (WORD)(a[2 * i] << 8 | a[2 * i + 1]);
    char *p = out;
    auto v4 = [&](void) { p += sprintf(p, "%u.%u.%u.%u", a[12], a[13], a[14], a[15]); };
    if (!w[0] && !w[1] && !w[2] && !w[3]) {
        if (!w[4] && !w[5] && w[6]) { p += sprintf(p, "::"); v4(); return (int)(p - out); }
        /* mapped and translated forms only with a non-zero 7th group, as Windows (Wine's tests): ::ffff:0:102 */
        if (!w[4] && w[5] == 0xFFFF && w[6]) { p += sprintf(p, "::ffff:"); v4(); return (int)(p - out); }
        if (w[4] == 0xFFFF && !w[5] && w[6]) { p += sprintf(p, "::ffff:0:"); v4(); return (int)(p - out); }
    }
    int end = (!w[4] || w[4] == 0x200) && w[5] == 0x5EFE ? 6 : 8;   /* ISATAP: the last 32 bits are an IPv4 address */
    int gap = -1, gap_len = 1;
    for (int i = 0; i < end;) {
        if (w[i]) { i++; continue; }
        int j = i;
        while (j < end && !w[j]) j++;
        if (j - i > gap_len) { gap = i; gap_len = j - i; }
        i = j;
    }
    for (int i = 0; i < end;) {
        if (i == gap) {
            p += sprintf(p, "::");
            i += gap_len;
            if (i == end) break;
            continue;
        }
        if (i && i != gap + gap_len) *p++ = ':';
        p += sprintf(p, "%x", w[i]);
        i++;
    }
    if (end == 6) {
        if (gap + gap_len != 6) *p++ = ':';
        v4();
    }
    *p = 0;
    return (int)(p - out);
}
template <class C> static C *ipv6_to_string(const void *addr, C *buf)
{
    if (!addr || !buf) return nullptr;
    char t[48];
    int n = ipv6_format((const BYTE *)addr, t);
    for (int i = 0; i <= n; i++) buf[i] = (C)t[i];
    return buf + n;
}
/* "addr", "addr%scope", "[addr]:port", "[addr%scope]:port"; *len counts the terminator */
template <class C> static NTSTATUS ipv6_to_string_ex(const void *addr, ULONG scope, USHORT port, C *buf, ULONG *len)
{
    if (!addr || !len) return ST_INVALID_PARAMETER;
    char t[80], *p = t;
    if (port) *p++ = '[';
    p += ipv6_format((const BYTE *)addr, p);
    if (scope) p += sprintf(p, "%%%u", (unsigned)scope);
    if (port) p += sprintf(p, "]:%u", __builtin_bswap16(port));
    ULONG need = (ULONG)(p - t) + 1;
    if (!buf || *len < need) { *len = need; return ST_INVALID_PARAMETER; }
    for (ULONG i = 0; i < need; i++) buf[i] = (C)t[i];
    *len = need;
    return ST_SUCCESS;
}
static WINAPI char *tt_RtlIpv6AddressToStringA(const void *addr, char *buf) { return ipv6_to_string(addr, buf); }
static WINAPI WCHAR *tt_RtlIpv6AddressToStringW(const void *addr, WCHAR *buf) { return ipv6_to_string(addr, buf); }
static WINAPI NTSTATUS tt_RtlIpv6AddressToStringExA(const void *a, ULONG scope, USHORT port, char *buf, ULONG *len) { return ipv6_to_string_ex(a, scope, port, buf, len); }
static WINAPI NTSTATUS tt_RtlIpv6AddressToStringExW(const void *a, ULONG scope, USHORT port, WCHAR *buf, ULONG *len) { return ipv6_to_string_ex(a, scope, port, buf, len); }

/* ================================================================== IsTextUnicode */

enum : int {
    TU_ASCII16 = 0x1, TU_REVERSE_ASCII16 = 0x10, TU_STATISTICS = 0x2, TU_REVERSE_STATISTICS = 0x20, TU_CONTROLS = 0x4,
    TU_REVERSE_CONTROLS = 0x40, TU_SIGNATURE = 0x8, TU_REVERSE_SIGNATURE = 0x80, TU_ILLEGAL_CHARS = 0x100, TU_ODD_LENGTH = 0x200,
    TU_NULL_BYTES = 0x1000, TU_UNICODE_MASK = 0xF, TU_REVERSE_MASK = 0xF0, TU_NOT_UNICODE_MASK = 0xF00, TU_NOT_ASCII_MASK = 0xF000,
};
static WINAPI BOOLEAN tt_RtlIsTextUnicode(const void *buf, INT len, INT *flags)
{
    int want = flags ? *flags : ~0, got = 0;
    if (!buf || len < 2) { if (flags) *flags = 0; return FALSE; }
    const BYTE *b = (const BYTE *)buf;
    if (len & 1) got |= TU_ODD_LENGTH;
    int bytes = len;
    if (!b[bytes - 1]) bytes--;                                   /* a trailing terminator byte is not a NUL inside the text */
    int n = bytes / 2 < 256 ? bytes / 2 : 256;                   /* Windows looks at the first 256 characters */
    auto ch = [&](int i) { return (WCHAR)(b[2 * i] | b[2 * i + 1] << 8); };
    auto rch = [&](int i) { return (WCHAR)(b[2 * i] << 8 | b[2 * i + 1]); };
    if (n && ch(0) == 0xFEFF) got |= TU_SIGNATURE;
    if (n && ch(0) == 0xFFFE) got |= TU_REVERSE_SIGNATURE;
    int ascii = 0, rascii = 0, low = 0, rlow = 0;
    bool controls = false, rcontrols = false, nulls = false, illegal = false;
    for (int i = 0; i < n; i++) {
        WCHAR c = ch(i), r = rch(i);
        if (c < 0x80) ascii++;
        if (r < 0x80) rascii++;
        if (c <= 0xFF) low++;
        if (r <= 0xFF) rlow++;
        if (c == '\r' || c == '\n' || c == '\t' || c == ' ' || c == 0x3000) controls = true;
        if (r == '\r' || r == '\n' || r == '\t' || r == ' ' || r == 0x3000) rcontrols = true;
        if (!(c & 0xFF) || !(c >> 8)) nulls = true;
        if (c == 0xFFFF || c == 0x0A0D || c == 0xFFFE) illegal = true;
    }
    if (n && ascii == n) got |= TU_ASCII16;
    if (n && rascii == n) got |= TU_REVERSE_ASCII16;
    if (n && low > n / 2) got |= TU_STATISTICS;
    if (n && rlow > n / 2 && low <= n / 2) got |= TU_REVERSE_STATISTICS;
    if (controls) got |= TU_CONTROLS;
    if (rcontrols) got |= TU_REVERSE_CONTROLS;
    if (nulls) got |= TU_NULL_BYTES;
    if (illegal) got |= TU_ILLEGAL_CHARS;
    got &= want;
    if (flags) *flags = got;
    if (got & (TU_REVERSE_MASK | TU_NOT_UNICODE_MASK)) return FALSE;
    return (got & (TU_SIGNATURE | TU_ASCII16 | TU_STATISTICS | TU_CONTROLS | TU_NULL_BYTES)) != 0;
}
static WINAPI BOOL tt_IsTextUnicode(const void *buf, INT len, INT *flags) { return tt_RtlIsTextUnicode(buf, len, flags); }

/* ================================================================== kernel32: times */

static uint64_t ft64(const FILETIME *f) { return (uint64_t)f->dwHighDateTime << 32 | f->dwLowDateTime; }
static void set_ft(FILETIME *f, uint64_t v) { f->dwLowDateTime = (DWORD)v; f->dwHighDateTime = (DWORD)(v >> 32); }
static WINAPI BOOL tt_FileTimeToDosDateTime(const FILETIME *ft, WORD *date, WORD *time_)
{
    if (!ft || !date || !time_) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    TIME_FIELDS f;
    time_to_fields((int64_t)ft64(ft), &f);
    if (f.Year < 1980 || f.Year > 2107) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    *date = (WORD)((f.Year - 1980) << 9 | f.Month << 5 | f.Day);
    *time_ = (WORD)(f.Hour << 11 | f.Minute << 5 | f.Second / 2);
    return TRUE;
}
static WINAPI BOOL tt_DosDateTimeToFileTime(WORD date, WORD time_, FILETIME *ft)
{
    if (!ft) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    TIME_FIELDS f = { (SHORT)((date >> 9) + 1980), (SHORT)(date >> 5 & 15), (SHORT)(date & 31),
                      (SHORT)(time_ >> 11), (SHORT)(time_ >> 5 & 63), (SHORT)((time_ & 31) * 2), 0, 0 };
    int64_t t;
    if (!fields_to_time(&f, &t)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    set_ft(ft, (uint64_t)t);
    return TRUE;
}
/* the inverse of FileTimeToLocalFileTime: the current UTC offset */
static WINAPI BOOL tt_LocalFileTimeToFileTime(const FILETIME *in, FILETIME *out)
{
    if (!in || !out) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    time_t now = time(nullptr); struct tm tm; localtime_r(&now, &tm);
    set_ft(out, ft64(in) - (uint64_t)((int64_t)tm.tm_gmtoff * (int64_t)TICKS_PER_SEC));
    return TRUE;
}

/* ================================================================== kernel32: misc */

/* every Windows heap is the one process heap here, which keeps no walkable entry list: a walk ends at once */
struct PROCESS_HEAP_ENTRY_ { void *lpData; DWORD cbData; BYTE cbOverhead, iRegionIndex; WORD wFlags; BYTE rest[24]; };
static WINAPI BOOL tt_HeapWalk(HANDLE heap, PROCESS_HEAP_ENTRY_ *e)
{
    if (!heap || !e) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    tt_set_last_error(ERROR_NO_MORE_ITEMS);
    return FALSE;
}
static WINAPI BOOL tt_GetComputerNameExA(int type, char *buf, DWORD *n)
{
    if (!n) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    WCHAR w[256]; DWORD wn = 256;
    if (!k32<BOOL (WINAPI *)(int, WCHAR *, DWORD *)>("GetComputerNameExW")(type, w, &wn)) return FALSE;
    char u[1024];
    int l = tt_utf16_to_acp(w, (int)wn, u, sizeof u);
    if (l < 0) l = 0;
    if (!buf || *n < (DWORD)l + 1) { *n = (DWORD)l + 1; tt_set_last_error(ERROR_MORE_DATA); return FALSE; }
    memcpy(buf, u, (size_t)l); buf[l] = 0;
    *n = (DWORD)l;
    return TRUE;
}
static bool process_handle(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return true;
    tt::Ref o = tt::handle(h, TT_OBJ_PROCESS);
    return (bool)o;
}
/* Windows' defaults: 200 KiB minimum, 1380 KiB maximum, no hard limits */
static WINAPI BOOL tt_GetProcessWorkingSetSizeEx(HANDLE h, SIZE_T *mn, SIZE_T *mx, DWORD *flags)
{
    if (!mn || !mx || !flags) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    if (!process_handle(h)) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    *mn = 200 * 1024; *mx = 1380 * 1024;
    *flags = 0x2 | 0x8;                                            /* QUOTA_LIMITS_HARDWS_MIN_DISABLE | _MAX_DISABLE */
    return TRUE;
}
static WINAPI BOOL tt_GetProcessWorkingSetSize(HANDLE h, SIZE_T *mn, SIZE_T *mx) { DWORD f; return tt_GetProcessWorkingSetSizeEx(h, mn, mx, &f); }

/* ================================================================== number and currency formatting (en-US data) */

static WINAPI int tt_GetNumberFormatW(DWORD lcid, DWORD flags, const WCHAR *v, const NUMBERFMTW_ *f, WCHAR *out, int n)
{ return number_format(tt_nls_from_lcid(lcid), flags, v, f, out, n); }
static WINAPI int tt_GetNumberFormatEx(const WCHAR *loc, DWORD flags, const WCHAR *v, const NUMBERFMTW_ *f, WCHAR *out, int n)
{ return number_format(tt_nls_from_name(loc), flags, v, f, out, n); }
static WINAPI int tt_GetCurrencyFormatW(DWORD lcid, DWORD flags, const WCHAR *v, const CURRENCYFMTW_ *f, WCHAR *out, int n)
{ return currency_format(tt_nls_from_lcid(lcid), flags, v, f, out, n); }
static WINAPI int tt_GetCurrencyFormatEx(const WCHAR *loc, DWORD flags, const WCHAR *v, const CURRENCYFMTW_ *f, WCHAR *out, int n)
{ return currency_format(tt_nls_from_name(loc), flags, v, f, out, n); }
/* the A forms: UTF-8 in and out (the ANSI page), separators in the format converted too */
struct NUMBERFMTA_ { UINT NumDigits, LeadingZero, Grouping; char *lpDecimalSep, *lpThousandSep; UINT NegativeOrder; };
struct CURRENCYFMTA_ { UINT NumDigits, LeadingZero, Grouping; char *lpDecimalSep, *lpThousandSep; UINT NegativeOrder, PositiveOrder; char *lpCurrencySymbol; };
int narrow_result(const WCHAR *w, int wn, char *out, int n)
{
    if (!wn) return 0;
    int an = tt_utf16_to_utf8(w, wn, nullptr, 0);
    if (!n) return an;
    if (!out || n < an) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER); return 0; }
    return tt_utf16_to_utf8(w, wn, out, n);
}
static WINAPI int tt_GetNumberFormatA(DWORD lcid, DWORD flags, const char *v, const NUMBERFMTA_ *f, char *out, int n)
{
    if (!v || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::A16 wv(v), dec(f ? f->lpDecimalSep : nullptr), thou(f ? f->lpThousandSep : nullptr);
    NUMBERFMTW_ wf; if (f) wf = { f->NumDigits, f->LeadingZero, f->Grouping, (WCHAR *)dec.c_str(), (WCHAR *)thou.c_str(), f->NegativeOrder };
    WCHAR w[256];
    return narrow_result(w, tt_GetNumberFormatW(lcid, flags, wv.c_str(), f ? &wf : nullptr, w, 256), out, n);
}
static WINAPI int tt_GetCurrencyFormatA(DWORD lcid, DWORD flags, const char *v, const CURRENCYFMTA_ *f, char *out, int n)
{
    if (!v || n < 0 || (n && !out)) { tt_set_last_error(ERROR_INVALID_PARAMETER); return 0; }
    tt::A16 wv(v), dec(f ? f->lpDecimalSep : nullptr), thou(f ? f->lpThousandSep : nullptr), sym(f ? f->lpCurrencySymbol : nullptr);
    CURRENCYFMTW_ wf; if (f) wf = { f->NumDigits, f->LeadingZero, f->Grouping, (WCHAR *)dec.c_str(), (WCHAR *)thou.c_str(), f->NegativeOrder, f->PositiveOrder, (WCHAR *)sym.c_str() };
    WCHAR w[256];
    return narrow_result(w, tt_GetCurrencyFormatW(lcid, flags, wv.c_str(), f ? &wf : nullptr, w, 256), out, n);
}

TT_EXPORTS("ntdll", rtl,
    TT_X(LdrGetDllHandle), TT_X(LdrGetDllHandleEx), TT_X(LdrLoadDll), TT_X(LdrGetProcedureAddress), TT_X(RtlFindExportedRoutineByName),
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
    TT_X(RtlIpv6AddressToStringA), TT_X(RtlIpv6AddressToStringW), TT_X(RtlIpv6AddressToStringExA), TT_X(RtlIpv6AddressToStringExW),
    TT_X(RtlIsTextUnicode))
TT_EXPORTS("advapi32", rtl_advapi, TT_X(IsTextUnicode))
TT_EXPORTS("kernel32", rtl_k32,
    TT_X(FileTimeToDosDateTime), TT_X(DosDateTimeToFileTime), TT_X(LocalFileTimeToFileTime), TT_X(HeapWalk), TT_X(GetComputerNameExA),
    TT_X(GetProcessWorkingSetSize), TT_X(GetProcessWorkingSetSizeEx),
    TT_X(GetNumberFormatW), TT_X(GetNumberFormatEx), TT_X(GetCurrencyFormatW), TT_X(GetCurrencyFormatEx), TT_X(GetNumberFormatA),
    TT_X(GetCurrencyFormatA))
