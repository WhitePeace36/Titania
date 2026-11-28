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

TT_EXPORTS("kernel32", normaliz,
    TT_X(NormalizeString), TT_X(IsNormalizedString), TT_X(IdnToAscii), TT_X(IdnToUnicode), TT_X(IdnToNameprepUnicode))
