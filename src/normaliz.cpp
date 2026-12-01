/*
 * Unicode normalization and IDN (kernel32; Normaliz.dll forwards here): NormalizeString,
 * IsNormalizedString, IdnToAscii, IdnToUnicode.
 *
 * The host's ICU (libicuuc) does the work: unorm2 for NFC/NFD/NFKC/NFKD and UTS #46 for IDNA.
 * ICU's UChar is UTF-16 like WCHAR. Its exported symbols carry the major version as a suffix
 * (unorm2_normalize_78), found by probing. Without ICU, ASCII input (invariant under every
 * normalization form, and its own IDNA form) is handled exactly; anything else fails with
 * ERROR_NOT_SUPPORTED.
 */
#include "titania.h"
#include <dlfcn.h>
#include <string>
#include <vector>

#define ERROR_INSUFFICIENT_BUFFER_ 122
#define ERROR_INVALID_PARAMETER_ 87
#define ERROR_NOT_SUPPORTED_ 50
#define ERROR_NO_UNICODE_TRANSLATION_ 1113
#define ERROR_INVALID_NAME_ 123

typedef int UErrorCode;   /* <= 0: success; U_BUFFER_OVERFLOW_ERROR = 15 */
struct UIDNAInfo { int16_t size; uint8_t isTransitionalDifferent, reservedB3; uint32_t errors; int32_t reservedI2, reservedI3; };

static struct {
    int state;   /* 0 unknown, 1 loaded, -1 missing */
    const void *(*nfc)(UErrorCode *), *(*nfd)(UErrorCode *), *(*nfkc)(UErrorCode *), *(*nfkd)(UErrorCode *);
    int32_t (*normalize)(const void *, const WCHAR *, int32_t, WCHAR *, int32_t, UErrorCode *);
    int8_t (*is_normalized)(const void *, const WCHAR *, int32_t, UErrorCode *);
    void *(*idna_open)(uint32_t, UErrorCode *);
    void (*idna_close)(void *);
    int32_t (*to_ascii)(const void *, const WCHAR *, int32_t, WCHAR *, int32_t, UIDNAInfo *, UErrorCode *);
    int32_t (*to_unicode)(const void *, const WCHAR *, int32_t, WCHAR *, int32_t, UIDNAInfo *, UErrorCode *);
} icu;
static pthread_mutex_t icu_lock = PTHREAD_MUTEX_INITIALIZER;

static bool icu_load(void)
{
    if (__atomic_load_n(&icu.state, __ATOMIC_ACQUIRE)) return icu.state > 0;
    tt::ScopedLock l(icu_lock);
    if (icu.state) return icu.state > 0;
    void *h = dlopen("libicuuc.so", RTLD_NOW | RTLD_LOCAL);
    for (int v = 90; !h && v >= 50; v--) { char n[32]; snprintf(n, sizeof n, "libicuuc.so.%d", v); h = dlopen(n, RTLD_NOW | RTLD_LOCAL); }
    char suffix[8] = "";
    if (h && !dlsym(h, "unorm2_normalize")) {
        for (int v = 90; v >= 50; v--) {
            char n[48]; snprintf(n, sizeof n, "unorm2_normalize_%d", v);
            if (dlsym(h, n)) { snprintf(suffix, sizeof suffix, "_%d", v); break; }
        }
    }
    auto sym = [&](const char *name) -> void * { char n[64]; snprintf(n, sizeof n, "%s%s", name, suffix); return h ? dlsym(h, n) : nullptr; };
    icu.nfc = (const void *(*)(UErrorCode *))sym("unorm2_getNFCInstance");
    icu.nfd = (const void *(*)(UErrorCode *))sym("unorm2_getNFDInstance");
    icu.nfkc = (const void *(*)(UErrorCode *))sym("unorm2_getNFKCInstance");
    icu.nfkd = (const void *(*)(UErrorCode *))sym("unorm2_getNFKDInstance");
    icu.normalize = (int32_t (*)(const void *, const WCHAR *, int32_t, WCHAR *, int32_t, UErrorCode *))sym("unorm2_normalize");
    icu.is_normalized = (int8_t (*)(const void *, const WCHAR *, int32_t, UErrorCode *))sym("unorm2_isNormalized");
    icu.idna_open = (void *(*)(uint32_t, UErrorCode *))sym("uidna_openUTS46");
    icu.idna_close = (void (*)(void *))sym("uidna_close");
    icu.to_ascii = (int32_t (*)(const void *, const WCHAR *, int32_t, WCHAR *, int32_t, UIDNAInfo *, UErrorCode *))sym("uidna_nameToASCII");
    icu.to_unicode = (int32_t (*)(const void *, const WCHAR *, int32_t, WCHAR *, int32_t, UIDNAInfo *, UErrorCode *))sym("uidna_nameToUnicode");
    bool ok = icu.nfc && icu.nfd && icu.nfkc && icu.nfkd && icu.normalize && icu.is_normalized;
    if (!ok) TT_TRACE("normaliz: ICU not available, ASCII only\n");
    __atomic_store_n(&icu.state, ok ? 1 : -1, __ATOMIC_RELEASE);
    return ok;
}
static const void *form_instance(int form)
{
    UErrorCode e = 0;
    switch (form) {
    case 1: return icu.nfc(&e);    /* NormalizationC */
    case 2: return icu.nfd(&e);    /* NormalizationD */
    case 5: return icu.nfkc(&e);   /* NormalizationKC */
    case 6: return icu.nfkd(&e);   /* NormalizationKD */
    }
    return nullptr;
}
static bool ascii(const WCHAR *s, int n) { for (int i = 0; i < n; i++) if (s[i] >= 0x80) return false; return true; }
static int str_len(const WCHAR *s, int n) { return n < 0 ? (int)tt_wcslen(s) : n; }

/* the size a query returns: Windows does not normalize to find out, it estimates (three code units per
 * source unit for C/D, eighteen for KC/KD; above 64, max(64, n + n/8)) -- programs allocate that much */
static int estimate(int form, int n)
{
    int64_t e = (int64_t)n * (form == 1 || form == 2 ? 3 : 18);
    if (e > 64) e = n + n / 8 > 64 ? n + n / 8 : 64;
    return (int)e;
}
static bool valid_form(int form) { return form == 1 || form == 2 || form == 5 || form == 6 || form == 13; }
/* normalize n units (terminator included when the caller gave -1); > dstlen: the length needed */
static int normalize(int form, const WCHAR *src, int n, WCHAR *dst, int dstlen, DWORD *err)
{
    *err = 0;
    /* an unpaired surrogate: ERROR_NO_UNICODE_TRANSLATION, the result its position (after a lone high
     * surrogate, at a lone low one) */
    for (int i = 0; i < n; i++) {
        if (src[i] >= 0xD800 && src[i] < 0xDC00) { if (i + 1 < n && src[i + 1] >= 0xDC00 && src[i + 1] < 0xE000) { i++; continue; } *err = ERROR_NO_UNICODE_TRANSLATION_; return i + 1; }
        if (src[i] >= 0xDC00 && src[i] < 0xE000) { *err = ERROR_NO_UNICODE_TRANSLATION_; return i; }
    }
    if (ascii(src, n)) { if (n <= dstlen) memmove(dst, src, (size_t)n * 2); return n; }
    if (!icu_load()) { *err = ERROR_NOT_SUPPORTED_; return 0; }
    UErrorCode e = 0;
    int out = icu.normalize(form_instance(form == 13 ? 5 : form), src, n, dst, dstlen, &e);
    if (e > 0 && e != 15 /* U_BUFFER_OVERFLOW_ERROR */) { *err = ERROR_NO_UNICODE_TRANSLATION_; return 0; }
    return out;
}
/* NormalizeString: a query (no buffer) returns the estimate; a buffer too small fails with
 * ERROR_INSUFFICIENT_BUFFER and minus the length needed; success sets ERROR_SUCCESS. The counts include
 * the terminator when the source length is -1. (Bugs: a query returned the exact length and left
 * GetLastError alone; srclen 0 was an error; NormalizationIDNA (13) was refused.) */
static WINAPI int tt_NormalizeString(int form, const WCHAR *src, int srclen, WCHAR *dst, int dstlen)
{
    if (!valid_form(form) || !src || srclen < -1 || dstlen < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    int n = srclen < 0 ? (int)tt_wcslen(src) + 1 : srclen;
    if (!n) { tt_set_last_error(0); return 0; }
    if (!dstlen) { tt_set_last_error(0); return estimate(form, n); }
    if (!dst) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    DWORD err;
    int out = normalize(form, src, n, dst, dstlen, &err);
    if (err) { tt_set_last_error(err); return -out; }
    if (out > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return -out; }
    tt_set_last_error(0);
    return out;
}
/* ntdll's forms: NTSTATUS, *dstlen in and out */
static WINAPI NTSTATUS tt_RtlNormalizeString(ULONG form, const WCHAR *src, int srclen, WCHAR *dst, int *dstlen)
{
    if (!form || !src || !dstlen || srclen < -1 || *dstlen < 0) return (NTSTATUS)0xC000000D;
    if (!valid_form((int)form)) return (NTSTATUS)0xC0000034;   /* STATUS_OBJECT_NAME_NOT_FOUND: no such table */
    int n = srclen < 0 ? (int)tt_wcslen(src) + 1 : srclen;
    if (!n) { *dstlen = 0; return 0; }
    if (!dst || !*dstlen) { *dstlen = estimate((int)form, n); return 0; }
    DWORD err;
    int out = normalize((int)form, src, n, dst, *dstlen, &err);
    if (err == ERROR_NO_UNICODE_TRANSLATION_) { *dstlen = out; return (NTSTATUS)0xC0000512; }   /* STATUS_NO_UNICODE_TRANSLATION */
    if (err) return (NTSTATUS)0xC00000BB;   /* STATUS_NOT_SUPPORTED */
    if (out > *dstlen) { *dstlen = out; return (NTSTATUS)0xC0000023; }
    *dstlen = out;
    return 0;
}
static WINAPI BOOL tt_IsNormalizedString(int form, const WCHAR *src, int srclen)
{
    if (!src || srclen < -1 || !valid_form(form)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    if (form == 13) form = 5;
    int n = str_len(src, srclen);
    tt_set_last_error(0);
    if (ascii(src, n)) return TRUE;
    if (!icu_load()) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return FALSE; }
    UErrorCode e = 0;
    BOOL r = icu.is_normalized(form_instance(form), src, n, &e) != 0;
    if (e > 0) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return FALSE; }
    return r;
}

static WINAPI NTSTATUS tt_RtlIsNormalizedString(ULONG form, const WCHAR *src, int srclen, BOOLEAN *res)
{
    if (!res) return (NTSTATUS)0xC000000D;
    DWORD old = tt_get_last_error();
    BOOL r = tt_IsNormalizedString((int)form, src, srclen);
    DWORD e = tt_get_last_error();
    tt_set_last_error(old);
    if (!r && e) return (NTSTATUS)0xC000000D;
    *res = r ? 1 : 0;
    return 0;
}

/* IDN_ALLOW_UNASSIGNED 1, IDN_USE_STD3_ASCII_RULES 2, IDN_EMAIL_ADDRESS 4, IDN_RAW_PUNYCODE 8 */
static int idn(bool to_ascii, DWORD flags, const WCHAR *src, int srclen, WCHAR *dst, int dstlen)
{
    if (!src || srclen == 0 || srclen < -1 || dstlen < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    int n = str_len(src, srclen), term = srclen < 0 ? 1 : 0, out;
    WCHAR buf[512];
    if (ascii(src, n) && n < 512) {
        /* ASCII: lowercase is not required by Windows; it returns the name unchanged unless it holds xn-- labels to decode */
        bool puny = false;
        for (int i = 0; i + 3 < n; i++) if ((src[i] | 0x20) == 'x' && (src[i + 1] | 0x20) == 'n' && src[i + 2] == '-' && src[i + 3] == '-') puny = true;
        if (to_ascii || !puny || !icu_load() || !icu.idna_open) { memcpy(buf, src, (size_t)n * 2); out = n; goto copy; }
    }
    if (!icu_load() || !icu.idna_open || !icu.to_ascii || !icu.to_unicode) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return 0; }
    {
        UErrorCode e = 0;
        uint32_t opt = 0x10 | 0x20;   /* UIDNA_NONTRANSITIONAL_TO_ASCII | _TO_UNICODE */
        if (flags & 2) opt |= 0x2;    /* UIDNA_USE_STD3_RULES */
        void *h = icu.idna_open(opt, &e);
        if (!h || e > 0) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return 0; }
        UIDNAInfo info = { (int16_t)sizeof info, 0, 0, 0, 0, 0 };
        out = (to_ascii ? icu.to_ascii : icu.to_unicode)(h, src, n, buf, 511, &info, &e);
        icu.idna_close(h);
        if (e > 0 || info.errors) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    }
copy:
    if (!dstlen) return out + term;
    if (out + term > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    memcpy(dst, buf, (size_t)out * 2);
    if (term) dst[out] = 0;
    return out + term;
}
static WINAPI int tt_IdnToAscii(DWORD f, const WCHAR *s, int n, WCHAR *d, int dn) { return idn(true, f, s, n, d, dn); }
static WINAPI int tt_IdnToUnicode(DWORD f, const WCHAR *s, int n, WCHAR *d, int dn) { return idn(false, f, s, n, d, dn); }
/* nameprep (IDNA2003) maps to NFKC for the strings applications pass in practice */
static WINAPI int tt_IdnToNameprepUnicode(DWORD f, const WCHAR *s, int n, WCHAR *d, int dn)
{
    (void)f;
    if (!s || n == 0 || n < -1 || dn < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    int len = n < 0 ? (int)tt_wcslen(s) + 1 : n;
    WCHAR tmp[512];
    DWORD err;
    int out = normalize(5, s, len, tmp, 512, &err);
    if (err) { tt_set_last_error(err); return 0; }
    if (out > 512) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    if (!dn) return out;
    if (out > dn) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    memcpy(d, tmp, (size_t)out * 2);
    return out;
}

/* FoldStringW: MAP_FOLDCZONE (compatibility-zone characters to their standard forms), MAP_PRECOMPOSED /
 * MAP_COMPOSITE (NFC / NFD), MAP_FOLDDIGITS (any decimal digit to ASCII), MAP_EXPAND_LIGATURES */
#define ERROR_INVALID_FLAGS_ 1004
/* MAP_FOLDDIGITS: the characters Windows folds to an ASCII digit -- decimal digits of every script,
 * superscripts and subscripts, circled, parenthesized and full-stop digits, some numerals -- and no
 * others (not Roman numerals or ideographic annotation marks). Ranges: first code point, first and last
 * digit value (as Windows 10/11 report them). Bug: a short list of scripts, BMP only. */
static const struct { uint32_t ch; uint8_t first, last; } fold_digits[] = {
    { 0x0030, 0, 9 }, { 0x00b2, 2, 3 }, { 0x00b9, 1, 1 }, { 0x0660, 0, 9 }, { 0x06f0, 0, 9 }, { 0x07c0, 0, 9 },
    { 0x0966, 0, 9 }, { 0x09e6, 0, 9 }, { 0x0a66, 0, 9 }, { 0x0ae6, 0, 9 }, { 0x0b66, 0, 9 }, { 0x0be6, 0, 9 },
    { 0x0c66, 0, 9 }, { 0x0c78, 0, 3 }, { 0x0c7c, 1, 3 }, { 0x0ce6, 0, 9 }, { 0x0d66, 0, 9 }, { 0x0de6, 0, 9 },
    { 0x0e50, 0, 9 }, { 0x0ed0, 0, 9 }, { 0x0f20, 0, 9 }, { 0x1040, 0, 9 }, { 0x1090, 0, 9 }, { 0x1369, 1, 9 },
    { 0x17e0, 0, 9 }, { 0x1810, 0, 9 }, { 0x1946, 0, 9 }, { 0x19d0, 0, 9 }, { 0x19da, 1, 1 }, { 0x1a80, 0, 9 },
    { 0x1a90, 0, 9 }, { 0x1b50, 0, 9 }, { 0x1bb0, 0, 9 }, { 0x1c40, 0, 9 }, { 0x1c50, 0, 9 }, { 0x2070, 0, 0 },
    { 0x2074, 4, 9 }, { 0x2080, 0, 9 }, { 0x2460, 1, 9 }, { 0x2474, 1, 9 }, { 0x2488, 1, 9 }, { 0x24ea, 0, 0 },
    { 0x24f5, 1, 9 }, { 0x24ff, 0, 0 }, { 0x2776, 1, 9 }, { 0x2780, 1, 9 }, { 0x278a, 1, 9 }, { 0x3007, 0, 0 },
    { 0x3021, 1, 9 }, { 0xa620, 0, 9 }, { 0xa8d0, 0, 9 }, { 0xa8e0, 0, 9 }, { 0xa900, 0, 9 }, { 0xa9d0, 0, 9 },
    { 0xa9f0, 0, 9 }, { 0xaa50, 0, 9 }, { 0xabf0, 0, 9 }, { 0xff10, 0, 9 }, { 0x10107, 1, 9 }, { 0x10320, 1, 1 },
    { 0x10321, 5, 5 }, { 0x104a0, 0, 9 }, { 0x10a40, 1, 4 }, { 0x10d30, 0, 9 }, { 0x10d40, 0, 9 }, { 0x10e60, 1, 9 },
    { 0x11052, 1, 9 }, { 0x11066, 0, 9 }, { 0x110f0, 0, 9 }, { 0x11136, 0, 9 }, { 0x111d0, 0, 9 }, { 0x112f0, 0, 9 },
    { 0x11450, 0, 9 }, { 0x114d0, 0, 9 }, { 0x11650, 0, 9 }, { 0x116c0, 0, 9 }, { 0x116d0, 0, 9 }, { 0x116da, 0, 9 },
    { 0x11730, 0, 9 }, { 0x118e0, 0, 9 }, { 0x11950, 0, 9 }, { 0x11bf0, 0, 9 }, { 0x11c50, 0, 9 }, { 0x11d50, 0, 9 },
    { 0x11da0, 0, 9 }, { 0x11de0, 0, 9 }, { 0x11f50, 0, 9 }, { 0x16130, 0, 9 }, { 0x16a60, 0, 9 }, { 0x16ac0, 0, 9 },
    { 0x16b50, 0, 9 }, { 0x16d70, 0, 9 }, { 0x1ccf0, 0, 9 }, { 0x1d7ce, 0, 9 }, { 0x1d7d8, 0, 9 }, { 0x1d7e2, 0, 9 },
    { 0x1d7ec, 0, 9 }, { 0x1d7f6, 0, 9 }, { 0x1e140, 0, 9 }, { 0x1e2f0, 0, 9 }, { 0x1e4f0, 0, 9 }, { 0x1e5f1, 0, 9 },
    { 0x1e950, 0, 9 }, { 0x1f100, 0, 0 }, { 0x1f101, 0, 9 }, { 0x1fbf0, 0, 9 }
};
static int digit_value(uint32_t c)
{
    for (const auto &r : fold_digits) if (c >= r.ch && c <= r.ch + (uint32_t)(r.last - r.first)) return r.first + (int)(c - r.ch);
    return -1;
}
static bool normalize_into(int form, const std::u16string &in, std::u16string &out)
{
    if (ascii((const WCHAR *)in.data(), (int)in.size())) { out = in; return true; }
    if (!icu_load()) return false;
    UErrorCode e = 0;
    out.assign(in.size() * 4 + 16, 0);
    int32_t n = icu.normalize(form_instance(form), (const WCHAR *)in.data(), (int32_t)in.size(), (WCHAR *)&out[0], (int32_t)out.size(), &e);
    if (e > 0) return false;
    out.resize((size_t)n);
    return true;
}
static WINAPI int tt_FoldStringW(DWORD flags, const WCHAR *src, int srclen, WCHAR *dst, int dstlen)
{
    if (!src || !srclen || srclen < -1 || dstlen < 0 || (dstlen && !dst) || (dst && dst == src)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    const DWORD valid = 0x10 | 0x20 | 0x40 | 0x80 | 0x2000;
    if (!flags || (flags & ~valid) || ((flags & 0x20) && (flags & 0x40)) || ((flags & 0x2000) && (flags & (0x20 | 0x40)))) {
        tt_set_last_error(ERROR_INVALID_FLAGS_); return 0;
    }
    int n = str_len(src, srclen), term = srclen < 0 ? 1 : 0;
    std::u16string s((const char16_t *)src, (size_t)n), t;
    if (flags & 0x10) {                                             /* compatibility zone: NFKC of those characters only */
        t.clear();
        for (char16_t c : s) {
            if ((c >= 0xF900 && c <= 0xFAFF) || (c >= 0xFE30 && c <= 0xFFEF)) { std::u16string one(1, c), r; if (normalize_into(5, one, r)) t += r; else t += c; }
            else t += c;
        }
        s.swap(t);
    }
    if (flags & 0x2000) {                                           /* ligatures: Windows' table (bug: a few, and th, DZ, AE-macron, Hebrew missing) */
        static const struct { char16_t c; const char16_t *to; } lig[] = {
            { 0x00C6, u"AE" }, { 0x00DE, u"TH" }, { 0x00DF, u"ss" }, { 0x00E6, u"ae" }, { 0x00FE, u"th" }, { 0x0132, u"IJ" },
            { 0x0133, u"ij" }, { 0x0152, u"OE" }, { 0x0153, u"oe" }, { 0x01C4, u"D\u017D" }, { 0x01C5, u"D\u017E" }, { 0x01C6, u"d\u017E" },
            { 0x01C7, u"LJ" }, { 0x01C8, u"Lj" }, { 0x01C9, u"lj" }, { 0x01CA, u"NJ" }, { 0x01CB, u"Nj" }, { 0x01CC, u"nj" },
            { 0x01E2, u"\u0100\u0112" }, { 0x01E3, u"\u0101\u0113" }, { 0x01F1, u"DZ" }, { 0x01F2, u"Dz" }, { 0x01F3, u"dz" },
            { 0x01FC, u"\u00C1\u00C9" }, { 0x01FD, u"\u00E1\u00E9" }, { 0x05F0, u"\u05D5\u05D5" }, { 0x05F1, u"\u05D5\u05D9" },
            { 0x05F2, u"\u05D9\u05D9" }, { 0xFB00, u"ff" }, { 0xFB01, u"fi" }, { 0xFB02, u"fl" }, { 0xFB03, u"ffi" }, { 0xFB04, u"ffl" },
            { 0xFB05, u"\u017Ft" }, { 0xFB06, u"st" },
        };
        t.clear();
        for (char16_t c : s) {
            const char16_t *to = nullptr;
            for (const auto &l : lig) if (l.c == c) { to = l.to; break; }
            if (to) t += to; else t += c;
        }
        s.swap(t);
    }
    if (flags & 0x80) {                                             /* by code point: supplementary digits too */
        t.clear();
        for (size_t i = 0; i < s.size(); i++) {
            uint32_t c = s[i]; size_t units = 1;
            if (c >= 0xD800 && c < 0xDC00 && i + 1 < s.size() && s[i + 1] >= 0xDC00 && s[i + 1] < 0xE000) { c = 0x10000 + ((c - 0xD800) << 10) + (s[i + 1] - 0xDC00); units = 2; }
            int d = digit_value(c);
            if (d >= 0) t += (char16_t)('0' + d); else t.append(s, i, units);
            i += units - 1;
        }
        s.swap(t);
    }
    if (flags & (0x20 | 0x40)) {
        if (!normalize_into((flags & 0x20) ? 1 : 2, s, t)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return 0; }
        s.swap(t);
    }
    int need = (int)s.size() + term;
    if (!dstlen) return need;
    if (need > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    memcpy(dst, s.data(), s.size() * 2);
    if (term) dst[s.size()] = 0;
    return need;
}
static WINAPI int tt_FoldStringA(DWORD flags, const char *src, int srclen, char *dst, int dstlen)
{
    if (!src || !srclen || srclen < -1 || dstlen < 0 || (dstlen && !dst) || (dst && dst == src)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    tt::A16 w(src, srclen < 0 ? -1 : srclen);
    int wn = srclen < 0 ? -1 : (int)tt_wcslen(w.c_str());
    int n = tt_FoldStringW(flags, w.c_str(), wn, nullptr, 0);
    if (!n) return 0;
    std::vector<WCHAR> out((size_t)n);
    tt_FoldStringW(flags, w.c_str(), wn, out.data(), n);
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    w2m_t w2m = (w2m_t)tt_builtin_lookup("kernel32", "WideCharToMultiByte");
    int need = w2m(0, 0, out.data(), n, nullptr, 0, nullptr, nullptr);
    if (!dstlen) return need;
    if (need > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    return w2m(0, 0, out.data(), n, dst, dstlen, nullptr, nullptr);
}

TT_EXPORTS("kernel32", normaliz,
    TT_X(NormalizeString), TT_X(IsNormalizedString), TT_X(RtlNormalizeString), TT_X(RtlIsNormalizedString), TT_X(IdnToAscii), TT_X(IdnToUnicode), TT_X(IdnToNameprepUnicode),
    TT_X(FoldStringW), TT_X(FoldStringA))
