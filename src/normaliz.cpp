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

/* the counts include the terminator when the source length is -1, as on Windows */
static WINAPI int tt_NormalizeString(int form, const WCHAR *src, int srclen, WCHAR *dst, int dstlen)
{
    if (!src || srclen == 0 || srclen < -1 || dstlen < 0 || (form != 1 && form != 2 && form != 5 && form != 6)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    int n = str_len(src, srclen), term = srclen < 0 ? 1 : 0, out;
    if (ascii(src, n)) out = n;
    else if (icu_load()) {
        UErrorCode e = 0;
        out = icu.normalize(form_instance(form), src, n, dstlen ? dst : nullptr, dstlen ? dstlen : 0, &e);
        if (e > 0 && e != 15 /* U_BUFFER_OVERFLOW_ERROR */) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return 0; }
        if (!dstlen) return out + term;
        if (out + term > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
        if (term) dst[out] = 0;
        tt_set_last_error(0);
        return out + term;
    } else { tt_set_last_error(ERROR_NOT_SUPPORTED_); return 0; }
    if (!dstlen) return out + term;
    if (out + term > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    memmove(dst, src, (size_t)(out + term) * 2);
    tt_set_last_error(0);
    return out + term;
}
static WINAPI BOOL tt_IsNormalizedString(int form, const WCHAR *src, int srclen)
{
    if (!src || srclen < -1 || (form != 1 && form != 2 && form != 5 && form != 6)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    int n = str_len(src, srclen);
    tt_set_last_error(0);
    if (ascii(src, n)) return TRUE;
    if (!icu_load()) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return FALSE; }
    UErrorCode e = 0;
    BOOL r = icu.is_normalized(form_instance(form), src, n, &e) != 0;
    if (e > 0) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return FALSE; }
    return r;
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
static WINAPI int tt_IdnToNameprepUnicode(DWORD f, const WCHAR *s, int n, WCHAR *d, int dn) { (void)f; return tt_NormalizeString(5, s, n, d, dn); }

/* FoldStringW: MAP_FOLDCZONE (compatibility-zone characters to their standard forms), MAP_PRECOMPOSED /
 * MAP_COMPOSITE (NFC / NFD), MAP_FOLDDIGITS (any decimal digit to ASCII), MAP_EXPAND_LIGATURES */
#define ERROR_INVALID_FLAGS_ 1004
static int digit_value(WCHAR c)
{
    static const WCHAR zeros[] = { 0x0660, 0x06F0, 0x07C0, 0x0966, 0x09E6, 0x0A66, 0x0AE6, 0x0B66, 0x0BE6, 0x0C66, 0x0CE6, 0x0D66, 0x0DE6,
                                   0x0E50, 0x0ED0, 0x0F20, 0x1040, 0x1090, 0x17E0, 0x1810, 0x1946, 0x19D0, 0xA620, 0xA8D0, 0xA900, 0xAA50, 0xFF10 };
    for (WCHAR z : zeros) if (c >= z && c <= z + 9) return c - z;
    if (c == 0x00B9) return 1;                                      /* superscripts and subscripts */
    if (c == 0x00B2 || c == 0x00B3) return c - 0x00B0;
    if (c >= 0x2070 && c <= 0x2079 && c != 0x2071 && c != 0x2072 && c != 0x2073) return c - 0x2070;
    if (c >= 0x2080 && c <= 0x2089) return c - 0x2080;
    if (c >= 0x2460 && c <= 0x2468) return c - 0x2460 + 1;          /* circled 1-9 */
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
    if (flags & 0x2000) {                                           /* ligatures */
        t.clear();
        for (char16_t c : s) {
            switch (c) {
            case 0x00C6: t += u"AE"; break; case 0x00E6: t += u"ae"; break; case 0x0152: t += u"OE"; break; case 0x0153: t += u"oe"; break;
            case 0x0132: t += u"IJ"; break; case 0x0133: t += u"ij"; break; case 0x00DF: t += u"ss"; break;
            default:
                if (c >= 0xFB00 && c <= 0xFB06) { std::u16string one(1, c), r; if (normalize_into(6, one, r)) t += r; else t += c; }
                else t += c;
            }
        }
        s.swap(t);
    }
    if (flags & 0x80) for (char16_t &c : s) { int d = digit_value(c); if (d >= 0) c = (char16_t)('0' + d); }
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
    tt::U16 w(src, srclen < 0 ? -1 : srclen);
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
    TT_X(NormalizeString), TT_X(IsNormalizedString), TT_X(IdnToAscii), TT_X(IdnToUnicode), TT_X(IdnToNameprepUnicode),
    TT_X(FoldStringW), TT_X(FoldStringA))
