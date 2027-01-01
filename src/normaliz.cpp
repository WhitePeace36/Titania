/*
 * Unicode normalization and IDN (kernel32; Normaliz.dll forwards here): NormalizeString,
 * IsNormalizedString, IdnToAscii, IdnToUnicode.
 *
 * The host's ICU (libicuuc, lazy-bound through gen/gen_hostlibs.py) does the work: unorm2
 * for NFC/NFD/NFKC/NFKD and UTS #46 for IDNA. ICU's UChar is UTF-16 like WCHAR. ASCII input
 * takes a fast path without calling into ICU.
 */
#include "titania.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/try_alloc.h"
#include <unicode/uchar.h>
#include <unicode/uidna.h>
#include <unicode/unorm2.h>
#include <algorithm>
#include <atomic>
#include <limits.h>
#include <string>
#include <vector>

#define ERROR_INSUFFICIENT_BUFFER_ 122
#define ERROR_INVALID_PARAMETER_ 87
#define ERROR_NOT_SUPPORTED_ 50
#define ERROR_NO_UNICODE_TRANSLATION_ 1113
#define ERROR_INVALID_NAME_ 123

static const UNormalizer2 *form_instance(int form)
{
    static std::atomic<const UNormalizer2 *> cache[5]{};
    int slot = form == 1 ? 0 : form == 2 ? 1 : form == 5 ? 2 : form == 6 ? 3 : form == 13 ? 4 : -1;
    if (slot < 0) return nullptr;
    const UNormalizer2 *inst = cache[slot].load(std::memory_order_acquire);
    if (__builtin_expect(inst != nullptr, 1)) return inst;
    UErrorCode e = U_ZERO_ERROR;
    switch (form) {
    case 1: inst = unorm2_getNFCInstance(&e); break;    /* NormalizationC */
    case 2: inst = unorm2_getNFDInstance(&e); break;    /* NormalizationD */
    case 5: inst = unorm2_getNFKCInstance(&e); break;   /* NormalizationKC */
    case 6: inst = unorm2_getNFKDInstance(&e); break;   /* NormalizationKD */
    case 13: inst = unorm2_getNFKCCasefoldInstance(&e); break; /* IDNA Nameprep */
    default: return nullptr;
    }
    if (U_FAILURE(e) || !inst) return nullptr;
    cache[slot].store(inst, std::memory_order_release);
    return inst;
}
/* Immutable, thread-safe ICU UTS #46 singletons (std3 off/on), shared with src/util/idn.h */
UIDNA *tt_uidna_cached(bool std3)
{
    static std::atomic<UIDNA *> cache[2]{};
    int idx = std3 ? 1 : 0;
    UIDNA *h = cache[idx].load(std::memory_order_acquire);
    if (__builtin_expect(h != nullptr, 1)) return h;
    UErrorCode e = U_ZERO_ERROR;
    uint32_t opt = UIDNA_NONTRANSITIONAL_TO_ASCII | UIDNA_NONTRANSITIONAL_TO_UNICODE | UIDNA_CHECK_CONTEXTJ;
    if (std3) opt |= UIDNA_USE_STD3_RULES;
    UIDNA *fresh = uidna_openUTS46(opt, &e);
    if (!fresh || U_FAILURE(e)) {
        if (fresh) uidna_close(fresh);
        return nullptr;
    }
    UIDNA *expected = nullptr;
    if (!cache[idx].compare_exchange_strong(expected, fresh, std::memory_order_acq_rel, std::memory_order_acquire)) {
        uidna_close(fresh);
        return expected;
    }
    return fresh;
}
static bool ascii(const WCHAR *s, int n) { for (int i = 0; i < n; i++) if (s[i] >= 0x80) return false; return true; }

/* the size a query returns: Windows does not normalize to find out, it estimates (three code units per
 * source unit for C/D, eighteen for KC/KD; above 64, max(64, n + n/8)) -- programs allocate that much */
static int estimate(int form, int n)
{
    int64_t e = (int64_t)n * (form == 1 || form == 2 ? 3 : 18);
    if (e > 64) {
        int64_t g = (int64_t)n + (int64_t)n / 8;
        e = g > 64 ? g : 64;
    }
    if (e > INT_MAX) e = INT_MAX;
    return (int)e;
}
static bool valid_form(int form) { return form == 1 || form == 2 || form == 5 || form == 6 || form == 13; }
/* normalize n units (terminator included when the caller gave -1); > dstlen: the length needed */
static int normalize(int form, const WCHAR *src, int n, WCHAR *dst, int dstlen, DWORD *err, bool incl_nul = false)
{
    *err = 0;
    /* Find the first unpaired surrogate (if any). Windows streams output into dst, so if the valid
     * prefix before the bad surrogate already overflows dstlen, it reports ERROR_INSUFFICIENT_BUFFER
     * before ever hitting ERROR_NO_UNICODE_TRANSLATION. */
    int bad_idx = -1, bad_ret = 0;
    for (int i = 0; i < n; i++) {
        if (src[i] >= 0xD800 && src[i] < 0xDC00) {
            if (i + 1 < n && src[i + 1] >= 0xDC00 && src[i + 1] < 0xE000) { i++; continue; }
            bad_idx = i; bad_ret = i + 1 < n ? i + 1 : i; break;
        }
        if (src[i] >= 0xDC00 && src[i] < 0xE000) { bad_idx = i; bad_ret = i; break; }
    }
    if (bad_idx >= 0) {
        const UNormalizer2 *norm = form_instance(form);
        if (!norm) { *err = ERROR_NOT_SUPPORTED_; return 0; }
        int pfx_out = bad_idx;
        if (bad_idx > 0 && !ascii(src, bad_idx)) {
            UErrorCode e = U_ZERO_ERROR;
            pfx_out = unorm2_normalize(norm, (const UChar *)src, bad_idx, (UChar *)dst, dstlen, &e);
        } else if (bad_idx > 0 && bad_idx <= dstlen) {
            memmove(dst, src, (size_t)bad_idx * 2);
        }
        if (pfx_out > dstlen) {
            int mult = (form == 1 || form == 2) ? 3 : 18;
            int lo = std::min(dstlen, bad_idx);
            if (lo > 0 && ascii(src, bad_idx)) memmove(dst, src, (size_t)lo * 2);
            /* Windows estimates overflow on remaining units (excluding implicit NUL when srclen < 0). */
            int rem = n - lo;
            int rem_kc = (incl_nul && rem > 1) ? rem - 1 : rem;
            int64_t est64 = (form == 1 || form == 2) ? ((int64_t)lo + 1 + (int64_t)rem * mult) : ((int64_t)lo + (int64_t)rem_kc * mult);
            int est = est64 > INT_MAX ? INT_MAX : (int)est64;
            return est > pfx_out ? est : pfx_out;
        }
        *err = ERROR_NO_UNICODE_TRANSLATION_;
        return bad_ret;
    }
    if (form == 13) {
        /* IDNA Nameprep (form 13): embedded NULs and bidi isolates (U+2066..U+2069) fail with NO_UNICODE_TRANSLATION. */
        for (int i = 0; i < n; i++) {
            if ((src[i] == 0 && i + 1 < n) || (src[i] >= 0x2066 && src[i] <= 0x2069)) {
                *err = ERROR_NO_UNICODE_TRANSLATION_;
                return i;
            }
        }
    }
    if (ascii(src, n)) { if (n <= dstlen) memmove(dst, src, (size_t)n * 2); return n; }
    const UNormalizer2 *norm = form_instance(form);
    if (!norm) { *err = ERROR_NOT_SUPPORTED_; return 0; }
    UErrorCode e = U_ZERO_ERROR;
    int out = unorm2_normalize(norm, (const UChar *)src, n, (UChar *)dst, dstlen, &e);
    if (U_FAILURE(e) && e != U_BUFFER_OVERFLOW_ERROR) { *err = ERROR_NO_UNICODE_TRANSLATION_; return 0; }
    if (out > dstlen) {
        if (dstlen > 0) {
            std::vector<WCHAR> tmp((size_t)out);
            UErrorCode e2 = U_ZERO_ERROR;
            unorm2_normalize(norm, (const UChar *)src, n, (UChar *)tmp.data(), out, &e2);
            if (U_SUCCESS(e2)) memcpy(dst, tmp.data(), (size_t)dstlen * 2);
        }
        /* Windows estimates overflow size as dstlen + estimate(remaining unconsumed source units). */
        int lo = 0, hi = n;
        while (lo + 1 < hi) {
            int mid = lo + (hi - lo) / 2;
            UErrorCode e2 = U_ZERO_ERROR;
            int m = unorm2_normalize(norm, (const UChar *)src, mid, nullptr, 0, &e2);
            if ((U_SUCCESS(e2) || e2 == U_BUFFER_OVERFLOW_ERROR) && m <= dstlen) lo = mid;
            else hi = mid;
        }
        int64_t est64 = (int64_t)dstlen + (int64_t)estimate(form, n - lo);
        int est = est64 > INT_MAX ? INT_MAX : (int)est64;
        return est > out ? est : out;
    }
    return out;
}
/* NormalizeString: a query (no buffer) returns the estimate; a buffer too small fails with
 * ERROR_INSUFFICIENT_BUFFER and minus the estimated length needed; success sets ERROR_SUCCESS. The
 * counts include the terminator when the source length is -1. */
static WINAPI int tt_NormalizeString(int form, const WCHAR *src, int srclen, WCHAR *dst, int dstlen)
{
    if (!valid_form(form) || !src || srclen < -1 || dstlen < 0) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    int n = 0;
    if (srclen < 0) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &slen)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
        if (slen >= (size_t)INT_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        n = (int)slen + 1;
    } else {
        n = srclen;
    }
    if (!n) { tt_set_last_error(0); return 0; }
    if (!dstlen || !dst) { tt_set_last_error(0); return estimate(form, n); }
    if (srclen > 0) {
        if ((size_t)n > SIZE_MAX / sizeof(WCHAR)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        if (!tt_mem_readable(src, (size_t)n * sizeof(WCHAR))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    }
    if ((size_t)dstlen > SIZE_MAX / sizeof(WCHAR)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    if (!tt_mem_writable(dst, (size_t)dstlen * sizeof(WCHAR))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return 0; }
    DWORD err;
    int out = normalize(form, src, n, dst, dstlen, &err, srclen < 0);
    if (err) { tt_set_last_error(err); return -out; }
    if (out > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return -out; }
    tt_set_last_error(0);
    return out;
}
/* ntdll's forms: NTSTATUS, *dstlen in and out */
static WINAPI NTSTATUS tt_RtlNormalizeString(ULONG form, const WCHAR *src, int srclen, WCHAR *dst, int *dstlen)
{
    NTSTATUS pst = 0;
    if (!form || !src || !dstlen || srclen < -1) return (NTSTATUS)0xC000000D;
    int cap = 0;
    if (!tt_probe_read_val(dstlen, &cap, &pst) || !tt_probe_write_range(dstlen, sizeof(int), &pst)) return pst;
    if (cap < 0) return (NTSTATUS)0xC000000D;
    if (!valid_form((int)form)) return (NTSTATUS)0xC0000034;   /* STATUS_OBJECT_NAME_NOT_FOUND: no such table */
    int n = 0;
    if (srclen < 0) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &slen)) return (NTSTATUS)0xC0000005;
        if (slen >= (size_t)INT_MAX) return (NTSTATUS)0xC000000D;
        n = (int)slen + 1;
    } else {
        n = srclen;
        if (n > 0) {
            if ((size_t)n > SIZE_MAX / sizeof(WCHAR)) return (NTSTATUS)0xC000000D;
            if (!tt_probe_read_range(src, (size_t)n * sizeof(WCHAR), &pst)) return pst;
        }
    }
    if (!n) { *dstlen = 0; return 0; }
    if (!dst || !cap) { *dstlen = estimate((int)form, n); return 0; }
    if ((size_t)cap > SIZE_MAX / sizeof(WCHAR)) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_range(dst, (size_t)cap * sizeof(WCHAR), &pst)) return pst;
    DWORD err;
    int out = normalize((int)form, src, n, dst, cap, &err, false);
    if (err == ERROR_NO_UNICODE_TRANSLATION_) { *dstlen = out; return (NTSTATUS)0xC0000717; }   /* STATUS_NO_UNICODE_TRANSLATION */
    if (err) return (NTSTATUS)0xC00000BB;   /* STATUS_NOT_SUPPORTED */
    if (out > cap) { *dstlen = out; return (NTSTATUS)0xC0000023; }
    *dstlen = out;
    return 0;
}
static WINAPI BOOL tt_IsNormalizedString(int form, const WCHAR *src, int srclen)
{
    if (!src || srclen < -1 || !valid_form(form)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
    int n = 0;
    if (srclen < 0) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &slen)) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        if (slen >= (size_t)INT_MAX) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
        n = (int)slen;
    } else {
        n = srclen;
        if (n > 0) {
            if ((size_t)n > SIZE_MAX / sizeof(WCHAR)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return FALSE; }
            if (!tt_mem_readable(src, (size_t)n * sizeof(WCHAR))) { tt_set_last_error(998 /* ERROR_NOACCESS */); return FALSE; }
        }
    }
    if (ascii(src, n)) return TRUE;
    for (int i = 0; i < n; i++) {
        if (src[i] >= 0xD800 && src[i] < 0xDC00) {
            if (i + 1 < n && src[i + 1] >= 0xDC00 && src[i + 1] < 0xE000) { i++; continue; }
            tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return FALSE;
        }
        if (src[i] >= 0xDC00 && src[i] < 0xE000) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return FALSE; }
    }
    const UNormalizer2 *norm = form_instance(form);
    if (!norm) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return FALSE; }
    UErrorCode e = U_ZERO_ERROR;
    BOOL r = unorm2_isNormalized(norm, (const UChar *)src, n, &e) != 0;
    if (U_FAILURE(e)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return FALSE; }
    return r;
}

static WINAPI NTSTATUS tt_RtlIsNormalizedString(ULONG form, const WCHAR *src, int srclen, BOOLEAN *res)
{
    NTSTATUS pst = 0;
    if (!res) return (NTSTATUS)0xC000000D;
    if (!tt_probe_write_range(res, sizeof(*res), &pst)) return pst;
    if (!src || srclen < -1 || !valid_form((int)form)) return (NTSTATUS)0xC000000D;
    if (srclen < 0) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &slen)) return (NTSTATUS)0xC0000005;
    } else if (srclen > 0) {
        if ((size_t)srclen > SIZE_MAX / sizeof(WCHAR)) return (NTSTATUS)0xC000000D;
        if (!tt_probe_read_range(src, (size_t)srclen * sizeof(WCHAR), &pst)) return pst;
    }
    DWORD old = tt_get_last_error();
    tt_set_last_error(0);
    BOOL r = tt_IsNormalizedString((int)form, src, srclen);
    DWORD e = tt_get_last_error();
    tt_set_last_error(old);
    if (!r && e) return e == ERROR_NO_UNICODE_TRANSLATION_ ? (NTSTATUS)0xC0000717 : (NTSTATUS)0xC000000D;
    *res = r ? 1 : 0;
    return 0;
}

/* IDN_ALLOW_UNASSIGNED 1, IDN_USE_STD3_ASCII_RULES 2, IDN_EMAIL_ADDRESS 4, IDN_RAW_PUNYCODE 8 */
static int idn(bool to_ascii, DWORD flags, const WCHAR *src, int srclen, WCHAR *dst, int dstlen)
{
    if (!src || srclen < -1 || dstlen < 0 || (dstlen && !dst)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    if (flags & ~0xFu) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return 0; }   /* Win11 26100 */
    if (!srclen) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    size_t probed = 0;
    if (srclen < 0) {
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &probed)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    } else {
        size_t sbytes = 0;
        if (!tt::checked_mul((size_t)srclen, sizeof(WCHAR), &sbytes) || !tt_mem_readable(src, sbytes)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        probed = (size_t)srclen;
    }
    size_t dbytes = 0;
    if (dstlen && (!tt::checked_mul((size_t)dstlen, sizeof(WCHAR), &dbytes) || !tt_mem_writable(dst, dbytes))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    int n = (int)probed, term = srclen < 0 ? 1 : 0, out = 0;
    /* a length that counts the terminator keeps it as the result's (Windows; bug: it became part of the last label,
     * "xn--test\0-jib"); a NUL inside the name is invalid */
    if (srclen > 0 && !src[n - 1]) { n--; term = 1; }
    if (!n) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    /* RFC 3454 Table C.2.1 (ASCII control chars 0x00..0x1F and 0x7F DEL) are prohibited even without STD3 rules. */
    for (int i = 0; i < n; i++) if (src[i] <= 0x1Fu || src[i] == 0x7Fu) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    if (!to_ascii && !ascii(src, n)) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    std::vector<WCHAR> buf;
    if (ascii(src, n) && !(flags & 2)) {
        /* ASCII without STD3 checks: unchanged unless it holds xn-- labels to decode */
        bool puny = false;
        for (int i = 0; i + 3 < n; i++) if ((src[i] | 0x20) == 'x' && (src[i + 1] | 0x20) == 'n' && src[i + 2] == '-' && src[i + 3] == '-') { puny = true; break; }
        /* the DNS limit, both ways: a label of at most 63 characters (Win11 26100: ERROR_INVALID_NAME) */
        for (int i = 0, run = 0; i < n; i++) {
            run = src[i] == '.' ? 0 : run + 1;
            if (run > 63) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
        }
        if (to_ascii || !puny) {
            buf.assign(src, src + n);
            out = n;
            goto copy;
        }
    }
    {
        UErrorCode e = U_ZERO_ERROR;
        UIDNA *h = tt_uidna_cached((flags & 2) != 0);
        if (!h) { tt_set_last_error(ERROR_NOT_SUPPORTED_); return 0; }
        buf.resize((size_t)std::max(n + 64, 512));
        UIDNAInfo info = UIDNA_INFO_INITIALIZER;
        out = (to_ascii ? uidna_nameToASCII : uidna_nameToUnicode)(h, (const UChar *)src, n, (UChar *)buf.data(), (int32_t)buf.size(), &info, &e);
        if (e == U_BUFFER_OVERFLOW_ERROR && out > 0) {
            e = U_ZERO_ERROR;
            info = UIDNA_INFO_INITIALIZER;
            buf.resize((size_t)out + 1);
            out = (to_ascii ? uidna_nameToASCII : uidna_nameToUnicode)(h, (const UChar *)src, n, (UChar *)buf.data(), (int32_t)buf.size(), &info, &e);
        }
        uint32_t errs = info.errors;
        if (!(flags & 2)) errs &= ~(UIDNA_ERROR_LEADING_HYPHEN | UIDNA_ERROR_TRAILING_HYPHEN | UIDNA_ERROR_HYPHEN_3_4);
        if ((flags & 1 /* IDN_ALLOW_UNASSIGNED */) && (errs & (UIDNA_ERROR_DISALLOWED | UIDNA_ERROR_INVALID_ACE_LABEL | UIDNA_ERROR_PUNYCODE))) {
            /* UTS#46 replaces unassigned code points with U+FFFD; Win11 allows them with IDN_ALLOW_UNASSIGNED via RFC 3492 Punycode. */
            auto adapt = [](uint32_t delta, uint32_t numpoints, bool first) -> uint32_t {
                delta = first ? delta / 700u : delta / 2u;
                delta += delta / numpoints;
                uint32_t k = 0;
                for (; delta > 455u; k += 36u) delta /= 35u;
                return k + (36u * delta) / (delta + 38u);
            };
            auto std3_char_ok = [](UChar32 c) -> bool {
                return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-';
            };
            auto puny_enc = [&](const std::vector<UChar32> &cps, std::vector<WCHAR> &dst_out) -> bool {
                if (cps.size() > 59u) return false;
                size_t start = dst_out.size();
                dst_out.push_back('x'); dst_out.push_back('n'); dst_out.push_back('-'); dst_out.push_back('-');
                uint32_t h = 0, b = 0;
                for (UChar32 c : cps) if (c < 0x80) { dst_out.push_back((WCHAR)c); h++; b++; }
                if (b) dst_out.push_back('-');
                if (dst_out.size() - start > 63u) return false;
                uint32_t ncp = 128, delta = 0, bias = 72;
                while (h < cps.size()) {
                    uint32_t m = 0x110000u;
                    for (UChar32 c : cps) if ((uint32_t)c >= ncp && (uint32_t)c < m) m = (uint32_t)c;
                    if (m - ncp > (0xFFFFFFFFu - delta) / (h + 1)) return false;
                    delta += (m - ncp) * (h + 1);
                    ncp = m;
                    for (UChar32 c : cps) {
                        if ((uint32_t)c < ncp) { if (++delta == 0) return false; }
                        else if ((uint32_t)c == ncp) {
                            uint32_t q = delta;
                            for (uint32_t k = 36; ; k += 36) {
                                uint32_t t = k <= bias ? 1u : (k >= bias + 26u ? 26u : k - bias);
                                if (q < t) break;
                                uint32_t d = t + ((q - t) % (36u - t));
                                dst_out.push_back((WCHAR)(d < 26 ? 'a' + d : '0' + (d - 26)));
                                if (dst_out.size() - start > 63u) return false;
                                q = (q - t) / (36u - t);
                            }
                            dst_out.push_back((WCHAR)(q < 26 ? 'a' + q : '0' + (q - 26)));
                            if (dst_out.size() - start > 63u) return false;
                            bias = adapt(delta, h + 1, h == b);
                            delta = 0;
                            h++;
                        }
                    }
                    if (++delta == 0) return false;
                    ncp++;
                }
                return (dst_out.size() - start) <= 63u;
            };
            auto puny_dec = [&](const WCHAR *s, int slen, std::vector<WCHAR> &dst_out) -> bool {
                std::vector<UChar32> out_cp;
                int delim = -1;
                for (int i = slen - 1; i >= 0; i--) if (s[i] == '-') { delim = i; break; }
                if (delim == 0 || delim == slen - 1) return false;
                for (int i = 0; i < delim; i++) {
                    if (s[i] >= 0x80) return false;
                    if ((flags & 2) && !std3_char_ok(s[i])) return false;
                    out_cp.push_back(s[i]);
                }
                uint32_t ncp = 128, bias = 72, idx = 0;
                for (int pos = delim + 1; pos < slen; ) {
                    uint32_t oldi = idx, w = 1;
                    for (uint32_t k = 36; ; k += 36) {
                        if (pos >= slen) return false;
                        WCHAR ch = s[pos++];
                        uint32_t d = (ch >= 'a' && ch <= 'z') ? (uint32_t)(ch - 'a')
                                   : (ch >= 'A' && ch <= 'Z') ? (uint32_t)(ch - 'A')
                                   : (ch >= '0' && ch <= '9') ? (uint32_t)(ch - '0' + 26) : 36u;
                        if (d >= 36u || d > (0xFFFFFFFFu - idx) / w) return false;
                        idx += d * w;
                        uint32_t t = k <= bias ? 1u : (k >= bias + 26u ? 26u : k - bias);
                        if (d < t) break;
                        if (w > 0xFFFFFFFFu / (36u - t)) return false;
                        w *= (36u - t);
                    }
                    uint32_t sz = (uint32_t)out_cp.size() + 1;
                    bias = adapt(idx - oldi, sz, oldi == 0);
                    if (idx / sz > 0x10FFFFu - ncp) return false;
                    ncp += idx / sz;
                    idx %= sz;
                    if (u_charType((UChar32)ncp) == U_PRIVATE_USE_CHAR || (ncp >= 0xD800 && ncp <= 0xDFFF)) return false;
                    out_cp.insert(out_cp.begin() + idx, (UChar32)ncp);
                    idx++;
                }
                if ((flags & 2) && !out_cp.empty() && (out_cp.front() == '-' || out_cp.back() == '-')) return false;
                for (UChar32 c : out_cp) {
                    if (c <= 0xFFFF) dst_out.push_back((WCHAR)c);
                    else { dst_out.push_back((WCHAR)U16_LEAD(c)); dst_out.push_back((WCHAR)U16_TRAIL(c)); }
                }
                return true;
            };
            std::vector<WCHAR> fallback;
            bool ok = true;
            for (int i = 0; i <= n && ok; ) {
                int j = i;
                while (j < n && src[j] != '.' && src[j] != 0x3002 && src[j] != 0xFF0E && src[j] != 0xFF61) j++;
                if (i > 0) fallback.push_back('.');
                if (j == i) { if (j < n) ok = false; break; }
                if (to_ascii) {
                    std::vector<UChar32> cps;
                    bool non_ascii = false;
                    for (int k = i; k < j; k++) {
                        UChar32 c = src[k];
                        if (U16_IS_LEAD(c) && k + 1 < j && U16_IS_TRAIL(src[k + 1])) c = U16_GET_SUPPLEMENTARY(c, src[++k]);
                        else if (c >= 0xD800 && c <= 0xDFFF) { ok = false; break; }
                        if (u_charType(c) == U_PRIVATE_USE_CHAR || (c >= 0x2066 && c <= 0x2069)) { ok = false; break; }
                        if (c < 0x80) {
                            if ((flags & 2) && !std3_char_ok(c)) { ok = false; break; }
                            if (c >= 'A' && c <= 'Z') c += 32;
                        } else {
                            non_ascii = true;
                        }
                        cps.push_back(c);
                    }
                    if (!ok) break;
                    if ((flags & 2) && !cps.empty() && (cps.front() == '-' || cps.back() == '-')) { ok = false; break; }
                    if (!non_ascii) {
                        if (cps.size() > 63u) { ok = false; break; }
                        for (UChar32 c : cps) fallback.push_back((WCHAR)c);
                    } else if (!puny_enc(cps, fallback)) { ok = false; break; }
                } else {
                    int llen = j - i;
                    if (llen > 63) { ok = false; break; }
                    if (llen > 4 && (src[i] | 0x20) == 'x' && (src[i + 1] | 0x20) == 'n' && src[i + 2] == '-' && src[i + 3] == '-') {
                        if (!puny_dec(src + i + 4, llen - 4, fallback)) { ok = false; break; }
                    } else {
                        if ((flags & 2) && (src[i] == '-' || src[j - 1] == '-')) { ok = false; break; }
                        for (int k = i; k < j; k++) {
                            if ((flags & 2) && src[k] < 0x80 && !std3_char_ok(src[k])) { ok = false; break; }
                            fallback.push_back(src[k]);
                        }
                        if (!ok) break;
                    }
                }
                i = j + 1;
            }
            if (ok && !fallback.empty()) { buf.swap(fallback); out = (int)buf.size(); errs = 0; e = U_ZERO_ERROR; }
        }
        if (U_FAILURE(e) || errs) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    }
copy:
    if (!dstlen) return out + term;
    if (out + term > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    if (out) memcpy(dst, buf.data(), (size_t)out * 2);
    if (term) dst[out] = 0;
    return out + term;
}
static WINAPI int tt_IdnToAscii(DWORD f, const WCHAR *s, int n, WCHAR *d, int dn) { return idn(true, f, s, n, d, dn); }
static WINAPI int tt_IdnToUnicode(DWORD f, const WCHAR *s, int n, WCHAR *d, int dn) { return idn(false, f, s, n, d, dn); }
/* the labels of a nameprepped name (n units, a final terminator allowed), as Windows checks them: no NUL inside, not
 * empty, no empty label but the last, at most 63 units each, no private-use code point (RFC 3491), no unassigned
 * one unless IDN_ALLOW_UNASSIGNED (1), with IDN_USE_STD3_ASCII_RULES (2) only letters, digits and inner hyphens
 * among the ASCII ones; '.' or U+3002 separates labels.
 * (Bug: none checked, so "a..a", 64-unit labels and "aa-" under STD3 passed.) */
static bool nameprep_labels_ok(const WCHAR *s, int n, DWORD flags)
{
    if (n && !s[n - 1]) n--;
    if (!n) return false;
    for (int i = 0, start = 0; i <= n; i++) {
        if (i < n && s[i] != '.' && s[i] != 0x3002) {   /* U+3002: IDNA label separator */
            UChar32 c = s[i];
            if (c <= 0x1F || c == 0x7F) return false;
            if (U16_IS_LEAD(c) && i + 1 < n && U16_IS_TRAIL(s[i + 1])) c = U16_GET_SUPPLEMENTARY(c, s[++i]);
            if ((flags & 2) && c < 0x80 && !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '-')) return false;
            if (u_charType(c) == U_PRIVATE_USE_CHAR || (!(flags & 1) && !u_isdefined(c))) return false;
            continue;
        }
        int len = i - start;
        if ((!len && i < n) || len > 63) return false;
        if ((flags & 2) && len && (s[start] == '-' || s[i - 1] == '-')) return false;
        start = i + 1;
    }
    return true;
}
/* nameprep (IDNA2003) maps to NFKC for the strings applications pass in practice */
static WINAPI int tt_IdnToNameprepUnicode(DWORD f, const WCHAR *s, int n, WCHAR *d, int dn)
{
    if (f & ~3u) { tt_set_last_error(1004 /* ERROR_INVALID_FLAGS */); return 0; }
    if (!s || n < -1 || dn < 0 || (dn && !d)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    if (!n) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    size_t probed = 0;
    if (n < 0) {
        if (!tt_safe_cwcsnlen(s, (size_t)INT_MAX, &probed)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    } else {
        size_t sbytes = 0;
        if (!tt::checked_mul((size_t)n, sizeof(WCHAR), &sbytes) || !tt_mem_readable(s, sbytes)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        probed = (size_t)n;
    }
    size_t dbytes = 0;
    if (dn && (!tt::checked_mul((size_t)dn, sizeof(WCHAR), &dbytes) || !tt_mem_writable(d, dbytes))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    int len = n < 0 ? (int)probed + 1 : n;
    size_t init_cap = std::max<size_t>(std::min<size_t>((size_t)len * 2u, (size_t)INT_MAX), 64u);
    std::vector<WCHAR> tmp(init_cap);
    DWORD err;
    int out = normalize(13, s, len, tmp.data(), (int)tmp.size(), &err);
    if (!err && out > (int)tmp.size()) {
        tmp.resize((size_t)out);
        out = normalize(13, s, len, tmp.data(), (int)tmp.size(), &err);
    }
    if (err) { tt_set_last_error(err == ERROR_NO_UNICODE_TRANSLATION_ ? ERROR_INVALID_NAME_ : err); return 0; }
    if (!nameprep_labels_ok(tmp.data(), out, f)) { tt_set_last_error(ERROR_INVALID_NAME_); return 0; }
    if (!dn) return out;
    if (out > dn) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    if (out) memcpy(d, tmp.data(), (size_t)out * 2);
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
    if (c < 0x80) return (c >= '0' && c <= '9') ? (int)(c - '0') : -1;
    for (size_t i = 1; i < sizeof(fold_digits) / sizeof(fold_digits[0]); i++) {
        const auto &r = fold_digits[i];
        if (c >= r.ch && c <= r.ch + (uint32_t)(r.last - r.first)) return r.first + (int)(c - r.ch);
    }
    return -1;
}
static bool normalize_into(int form, const std::u16string &in, std::u16string &out)
{
    if (in.size() > (size_t)INT32_MAX) return false;
    if (ascii((const WCHAR *)in.data(), (int)in.size())) { out = in; return true; }
    const UNormalizer2 *norm = form_instance(form);
    if (!norm) return false;
    UErrorCode e = U_ZERO_ERROR;
    size_t init_cap = in.size() > (size_t)INT32_MAX / 2u ? (size_t)INT32_MAX : std::min<size_t>(in.size() * 2u + 16u, (size_t)INT32_MAX);
    out.assign(init_cap, 0);
    int32_t n = unorm2_normalize(norm, (const UChar *)in.data(), (int32_t)in.size(), (UChar *)&out[0], (int32_t)out.size(), &e);
    if (e == U_BUFFER_OVERFLOW_ERROR && n > 0) {
        e = U_ZERO_ERROR;
        out.assign((size_t)n, 0);
        n = unorm2_normalize(norm, (const UChar *)in.data(), (int32_t)in.size(), (UChar *)&out[0], n, &e);
    }
    if (U_FAILURE(e)) return false;
    out.resize((size_t)n);
    return true;
}
static WINAPI int tt_FoldStringW(DWORD flags, const WCHAR *src, int srclen, WCHAR *dst, int dstlen)
{
    if (!src || !srclen || dstlen < 0 || (dstlen && !dst) || (dst && dst == src)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    size_t probed = 0;
    if (srclen < 0) {
        if (!tt_safe_cwcsnlen(src, (size_t)INT_MAX, &probed)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    } else {
        size_t sbytes = 0;
        if (!tt::checked_mul((size_t)srclen, sizeof(WCHAR), &sbytes) || !tt_mem_readable(src, sbytes)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        probed = (size_t)srclen;
    }
    size_t dbytes = 0;
    if (dstlen && (!tt::checked_mul((size_t)dstlen, sizeof(WCHAR), &dbytes) || !tt_mem_writable(dst, dbytes))) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    const DWORD valid = 0x10 | 0x20 | 0x40 | 0x80 | 0x2000;
    if (!flags || (flags & ~valid) || ((flags & 0x20) && (flags & 0x40)) || ((flags & 0x2000) && (flags & (0x20 | 0x40)))) {
        tt_set_last_error(ERROR_INVALID_FLAGS_); return 0;
    }
    int n = (int)probed, term = srclen < 0 ? 1 : 0;
    if (ascii(src, n)) {
        if (n > INT_MAX - term) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
        int need = n + term;
        if (!dstlen) return need;
        if (need > dstlen) {
            int partial = n < dstlen ? n : dstlen;
            if (partial > 0) memcpy(dst, src, (size_t)partial * 2);
            tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
            return 0;
        }
        if (n) memcpy(dst, src, (size_t)n * 2);
        if (term) dst[n] = 0;
        return need;
    }
    std::u16string s((const char16_t *)src, (size_t)n), t;
    if (flags & 0x10) {                                             /* MAP_FOLDCZONE: NFKC (Windows Vista+) */
        if (!normalize_into(5, s, t)) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return 0; }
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
            if (c < 0x00C6) { t += c; continue; }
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
    if (s.size() > (size_t)INT_MAX - (size_t)term) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
    int need = (int)s.size() + term;
    if (!dstlen) return need;
    if (need > dstlen) {
        int partial = (int)s.size() < dstlen ? (int)s.size() : dstlen;
        if (partial > 0) memcpy(dst, s.data(), (size_t)partial * 2);
        tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_);
        return 0;
    }
    memcpy(dst, s.data(), s.size() * 2);
    if (term) dst[s.size()] = 0;
    return need;
}
static WINAPI int tt_FoldStringA(DWORD flags, const char *src, int srclen, char *dst, int dstlen)
{
    if (!src || !srclen || dstlen < 0 || (dstlen && !dst) || (dst && dst == src)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    std::string asnap;
    if (srclen < 0) {
        tt_probe_str_status st = tt_peek_cstr_u8(src, asnap, (size_t)INT_MAX, false);
        if (st == TT_PROBE_STR_OOM) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
        if (st != TT_PROBE_STR_OK) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    } else {
        if (!tt_mem_readable(src, (size_t)srclen)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        if (!tt::try_str_reset_resize(asnap, (size_t)srclen)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
        if (!tt_peek_copy(&asnap[0], src, (size_t)srclen)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    }
    if (dstlen && !tt_mem_writable(dst, (size_t)dstlen)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    size_t slen = asnap.size();
    bool all_ascii = true;
    for (size_t i = 0; i < slen; i++) {
        if ((unsigned char)asnap[i] >= 0x80u) { all_ascii = false; break; }
    }
    if (all_ascii) {
        const DWORD valid = 0x10 | 0x20 | 0x40 | 0x80 | 0x2000;
        if (!flags || (flags & ~valid) || ((flags & 0x20) && (flags & 0x40)) || ((flags & 0x2000) && (flags & (0x20 | 0x40)))) {
            tt_set_last_error(ERROR_INVALID_FLAGS_); return 0;
        }
        int term = srclen < 0 ? 1 : 0;
        if (slen > (size_t)(INT_MAX - term)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
        int need = (int)slen + term;
        if (!dstlen) return need;
        if (need > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
        if (slen && !tt_poke_copy(dst, asnap.data(), slen)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        if (term) {
            char nul = 0;
            if (!tt_poke_copy(dst + slen, &nul, 1)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
        }
        return need;
    }
    /* Preserve explicit lengths including embedded NULs and 1-byte NUL inputs (no tt_wcslen truncation). */
    int alen = srclen < 0 ? -1 : (int)slen;
    int wn = tt_acp_to_utf16(asnap.data(), alen, nullptr, 0);
    if (wn <= 0) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return 0; }
    std::vector<WCHAR> w;
    if (!tt::try_vec_grow(w, (size_t)wn)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
    w.resize((size_t)wn);
    if (tt_acp_to_utf16(asnap.data(), alen, w.data(), wn) <= 0) { tt_set_last_error(ERROR_NO_UNICODE_TRANSLATION_); return 0; }
    int wpass = srclen < 0 ? -1 : wn;
    int n = tt_FoldStringW(flags, w.data(), wpass, nullptr, 0);
    if (!n) return 0;
    std::vector<WCHAR> out;
    if (!tt::try_vec_grow(out, (size_t)n)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
    out.resize((size_t)n);
    if (!tt_FoldStringW(flags, w.data(), wpass, out.data(), n)) return 0;
    typedef int (WINAPI *w2m_t)(UINT, DWORD, const WCHAR *, int, char *, int, const char *, BOOL *);
    static void *w2m_slot;
    w2m_t w2m = (w2m_t)tt_cached_builtin(&w2m_slot, "kernel32", "WideCharToMultiByte");
    int need = w2m(0, 0, out.data(), n, nullptr, 0, nullptr, nullptr);
    if (need <= 0) return 0;
    if (!dstlen) return need;
    if (need > dstlen) { tt_set_last_error(ERROR_INSUFFICIENT_BUFFER_); return 0; }
    std::string out_a;
    if (!tt::try_str_reset_resize(out_a, (size_t)need)) { tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */); return 0; }
    int got = w2m(0, 0, out.data(), n, &out_a[0], need, nullptr, nullptr);
    if (got <= 0) return 0;
    if (!tt_poke_copy(dst, out_a.data(), (size_t)got)) { tt_set_last_error(ERROR_INVALID_PARAMETER_); return 0; }
    return got;
}

static NTSTATUS rtl_idn_wrap(int (WINAPI *fn)(DWORD, const WCHAR *, int, WCHAR *, int),
                             DWORD f, const WCHAR *s, INT n, WCHAR *d, INT *dn)
{
    NTSTATUS pst = 0;
    if (!dn) return (NTSTATUS)0xC000000D; /* STATUS_INVALID_PARAMETER */
    INT cap = 0;
    if (!tt_probe_read_val(dn, &cap, &pst)) return pst;
    if (!s || n == 0 || n < -1 || cap < 0 || (cap > 0 && !d)) return (NTSTATUS)0xC000000D;
    if (n == -1) {
        size_t slen = 0;
        if (!tt_safe_cwcsnlen(s, (size_t)INT_MAX, &slen)) return (NTSTATUS)0xC0000005;
    } else {
        if ((size_t)n > SIZE_MAX / sizeof(WCHAR)) return (NTSTATUS)0xC000000D;
        if (!tt_probe_read_range(s, (size_t)n * sizeof(WCHAR), &pst)) return pst;
    }
    if (cap > 0) {
        if ((size_t)cap > SIZE_MAX / sizeof(WCHAR)) return (NTSTATUS)0xC000000D;
        if (!tt_probe_write_range(d, (size_t)cap * sizeof(WCHAR), &pst)) return pst;
    }
    DWORD saved_err = tt_get_last_error();
    tt_set_last_error(0);
    int res = fn(f, s, n, cap ? d : nullptr, cap);
    DWORD err = tt_get_last_error();
    tt_set_last_error(saved_err);
    if (res > 0) {
        if (!tt_probe_write_val(dn, (INT)res, &pst)) return pst;
        return 0;
    }
    if (err == ERROR_INSUFFICIENT_BUFFER_) {
        int need = fn(f, s, n, nullptr, 0);
        tt_set_last_error(saved_err);
        if (need > 0 && !tt_probe_write_val(dn, (INT)need, &pst)) return pst;
        return (NTSTATUS)0xC0000023; /* STATUS_BUFFER_TOO_SMALL */
    }
    if (err == ERROR_INVALID_PARAMETER_) return (NTSTATUS)0xC000000D;
    return (NTSTATUS)0xC0000161; /* STATUS_ILLEGAL_CHARACTER */
}
static WINAPI NTSTATUS tt_RtlIdnToAscii(DWORD f, const WCHAR *s, INT n, WCHAR *d, INT *dn)
{ return rtl_idn_wrap(tt_IdnToAscii, f, s, n, d, dn); }
static WINAPI NTSTATUS tt_RtlIdnToUnicode(DWORD f, const WCHAR *s, INT n, WCHAR *d, INT *dn)
{ return rtl_idn_wrap(tt_IdnToUnicode, f, s, n, d, dn); }
static WINAPI NTSTATUS tt_RtlIdnToNameprepUnicode(DWORD f, const WCHAR *s, INT n, WCHAR *d, INT *dn)
{ return rtl_idn_wrap(tt_IdnToNameprepUnicode, f, s, n, d, dn); }

TT_EXPORTS("kernel32", normaliz,
    TT_X(NormalizeString), TT_X(IsNormalizedString), TT_X(RtlNormalizeString), TT_X(RtlIsNormalizedString), TT_X(IdnToAscii), TT_X(IdnToUnicode), TT_X(IdnToNameprepUnicode),
    TT_X(FoldStringW), TT_X(FoldStringA))
TT_EXPORTS("ntdll", normaliz_nt,
    TT_X(RtlIdnToAscii), TT_X(RtlIdnToUnicode), TT_X(RtlIdnToNameprepUnicode))
TT_EXPORTS("normaliz", normaliz_dll,
    TT_X(NormalizeString), TT_X(IsNormalizedString), TT_X(IdnToAscii), TT_X(IdnToUnicode), TT_X(IdnToNameprepUnicode))
