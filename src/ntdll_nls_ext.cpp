/*
 * ntdll_nls_ext.cpp: ntdll NLS / codepage / OEM / CustomCP / locale exports and
 * NlsAnsiCodePage / NlsMbCodePageTag / NlsMbOemCodePageTag data exports.
 */
#include "titania.h"
#include "util/keep_last_error.h"
#include "util/wow64_mirror.h"
#include "fingerprint.h"
#include "util/filetime.h"
#include "util/clock_sync.h"
#include "util/dos_wild.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/eos_mprotect.h"
#include "util/peek_len.h"
#include "util/sd_probe.h"
#include "util/sid.h"
#include "nt_internal.h"
#include "codepage.h"
#include "nls.h"
#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/mman.h>
#include <string>
#include <time.h>
#include <vector>

extern "C" WINAPI bool tt_thread_has_teb_ms(void);
#define TT_NOSP __attribute__((no_stack_protector))

namespace {

constexpr NTSTATUS ST_SUCCESS             = 0;
constexpr NTSTATUS ST_BUFFER_OVERFLOW     = (NTSTATUS)0x80000005;
constexpr NTSTATUS ST_ACCESS_VIOLATION    = (NTSTATUS)0xC0000005;
constexpr NTSTATUS ST_INVALID_PARAMETER   = (NTSTATUS)0xC000000D;
constexpr NTSTATUS ST_NO_MEMORY           = (NTSTATUS)0xC0000017;
constexpr NTSTATUS ST_BUFFER_TOO_SMALL    = (NTSTATUS)0xC0000023;
constexpr NTSTATUS ST_INVALID_PARAMETER_1 = (NTSTATUS)0xC00000EF;
constexpr NTSTATUS ST_INVALID_PARAMETER_2 = (NTSTATUS)0xC00000F0;

struct STRING_ { USHORT Length, MaximumLength; TT_PAD64(pad) char *Buffer; };

struct CPTABLEINFO_ {
    USHORT  CodePage;
    USHORT  MaximumCharacterSize;
    USHORT  DefaultChar;
    USHORT  UniDefaultChar;
    USHORT  TransDefaultChar;
    USHORT  TransUniDefaultChar;
    USHORT  DBCSCodePage;
    UCHAR   LeadByte[12];
    TT_PAD64(pad)
    USHORT *MultiByteTable;
    void   *WideCharTable;
    USHORT *DBCSRanges;
    USHORT *DBCSOffsets;
};

struct NLSTABLEINFO_ {
    CPTABLEINFO_ OemTableInfo;
    CPTABLEINFO_ AnsiTableInfo;
    USHORT      *UpperCaseTable;
    USHORT      *LowerCaseTable;
};

/* Exported NLS globals (synced by tt_nls_codepage_sync() from tt_codepage_init() and RtlResetRtlTranslations) */
#ifdef __x86_64__
USHORT  g_NlsAnsiCodePage     = 1252;
BOOLEAN g_NlsMbCodePageTag    = 0;
BOOLEAN g_NlsMbOemCodePageTag = 0;
#else
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
struct NtdllNlsLowData {
    USHORT  ansi_cp;
    BOOLEAN mb_cp;
    BOOLEAN mb_oem_cp;
    int64_t freeze_bias;
};
NtdllNlsLowData *g_nls_low_ptr = nullptr;
NtdllNlsLowData *nls_low_data(void)
{
    NtdllNlsLowData *cur = __atomic_load_n(&g_nls_low_ptr, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<NtdllNlsLowData *>(tt_low_data_alloc(sizeof(NtdllNlsLowData), alignof(NtdllNlsLowData)));
    if (!p) return nullptr;
    p->ansi_cp = 1252;
    p->mb_cp = 0;
    p->mb_oem_cp = 0;
    p->freeze_bias = 0;
    NtdllNlsLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_nls_low_ptr, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

pthread_mutex_t g_nls_lock = PTHREAD_MUTEX_INITIALIZER;

static inline WCHAR upcase_w(WCHAR c)
{
    return tt_upcase16(c);
}

/* A destination that is too small gets the characters that fit whole, as RtlUnicodeToMultiByteN (bug: the bytes were
 * cut at dstlen, which could leave a lone lead byte of a double-byte code page). Returns the bytes written. */
static DWORD cp_wcstombs_whole(const cp_table *t, const WCHAR *src, DWORD src_wchars, char *dst, DWORD dstlen)
{
    DWORD at = 0;
    for (DWORD i = 0; i < src_wchars; i++) {
        char one[8];
        int n = tt_cp_wcstombs(t, 0, src + i, 1, one, (int)sizeof one, nullptr, nullptr);
        if (n <= 0 || at + (DWORD)n > dstlen) break;
        memcpy(dst + at, one, (size_t)n);
        at += (DWORD)n;
    }
    return at;
}

template <typename T, size_t InlineN = 256>
struct NlsScratch {
    T inline_buf[InlineN];
    T *ptr = inline_buf;
    bool heap = false;
    bool alloc(size_t n)
    {
        if (n <= InlineN) { ptr = inline_buf; heap = false; return true; }
        size_t bytes = 0;
        if (__builtin_mul_overflow(n, sizeof(T), &bytes)) { ptr = nullptr; heap = false; return false; }
        ptr = (T *)malloc(bytes);
        heap = (ptr != nullptr);
        return heap;
    }
    ~NlsScratch() { if (heap) free(ptr); }
    NlsScratch() = default;
    NlsScratch(const NlsScratch &) = delete;
    NlsScratch &operator=(const NlsScratch &) = delete;
};

/* Custom CPTABLEINFO conversions (Windows .nls format) */
static WINAPI NTSTATUS custom_mb_to_wc(const CPTABLEINFO_ *info, WCHAR *dst, DWORD dst_wchars,
                                const char *src, DWORD srclen, DWORD *out_n)
{
    *out_n = 0;
    if (!info || !src || !srclen) return ST_SUCCESS;
    if (srclen > (DWORD)INT_MAX) return ST_INVALID_PARAMETER;
    int dlim = dst_wchars > (DWORD)INT_MAX ? INT_MAX : (int)dst_wchars;
    if (info->CodePage == 65001) {
        int n = tt_utf8_to_utf16(src, (int)srclen, dst, dst ? dlim : 0);
        if (n < 0) {
            /* Partial conversion if dst is smaller */
            int full = tt_utf8_to_utf16(src, (int)srclen, nullptr, 0);
            if (full <= 0) return ST_SUCCESS;
            NlsScratch<WCHAR> tmp;
            if (!tmp.alloc((size_t)full)) return ST_NO_MEMORY;
            int got = tt_utf8_to_utf16(src, (int)srclen, tmp.ptr, full);
            if (got <= 0) return ST_SUCCESS;
            DWORD copy = dst_wchars < (DWORD)got ? dst_wchars : (DWORD)got;
            if (dst && copy) memcpy(dst, tmp.ptr, (size_t)copy * sizeof(WCHAR));
            *out_n = copy;
            return ST_SUCCESS;
        }
        *out_n = (DWORD)n;
        return ST_SUCCESS;
    }
    if (!info->MultiByteTable) {
        /* Fallback to Titania's built-in codepage table if known */
        const cp_table *t = tt_cp_find(info->CodePage);
        if (!t) {
            DWORD n = dst ? (srclen < dst_wchars ? srclen : dst_wchars) : srclen;
            if (dst) for (DWORD i = 0; i < n; i++) dst[i] = (WCHAR)(unsigned char)src[i];
            *out_n = n;
            return ST_SUCCESS;
        }
        int full = tt_cp_mbstowcs(t, 0, src, (int)srclen, nullptr, 0);
        if (full <= 0) return ST_SUCCESS;
        if (!dst) { *out_n = (DWORD)full; return ST_SUCCESS; }
        if ((DWORD)full <= dst_wchars) {
            int got = tt_cp_mbstowcs(t, 0, src, (int)srclen, dst, dlim);
            *out_n = got > 0 ? (DWORD)got : 0;
            return ST_SUCCESS;
        }
        NlsScratch<WCHAR> tmp;
        if (!tmp.alloc((size_t)full)) return ST_NO_MEMORY;
        int got = tt_cp_mbstowcs(t, 0, src, (int)srclen, tmp.ptr, full);
        if (got <= 0) return ST_SUCCESS;
        DWORD copy = dst_wchars < (DWORD)got ? dst_wchars : (DWORD)got;
        if (copy) memcpy(dst, tmp.ptr, (size_t)copy * sizeof(WCHAR));
        *out_n = copy;
        return ST_SUCCESS;
    }
    NTSTATUS pst = ST_SUCCESS;
    if (!tt_probe_read_range(info->MultiByteTable, 256u * sizeof(USHORT), &pst)) return pst;
    DWORD out = 0;
    if (info->DBCSCodePage && info->DBCSOffsets) {
        if (!tt_probe_read_range(info->DBCSOffsets, 256u * sizeof(USHORT), &pst)) return pst;
        for (DWORD i = 0; i < srclen && (!dst || out < dst_wchars); i++) {
            unsigned char ch = (unsigned char)src[i];
            USHORT off = info->DBCSOffsets[ch];
            WCHAR wc = 0;
            if (off && i + 1 < srclen) {
                size_t idx = (size_t)off + (unsigned char)src[++i];
                uintptr_t elem_addr = 0;
                if (__builtin_add_overflow((uintptr_t)info->DBCSOffsets, idx * sizeof(USHORT), &elem_addr))
                    return ST_ACCESS_VIOLATION;
                if (!tt_probe_read_val((const USHORT *)elem_addr, &wc, &pst)) return pst;
            } else {
                wc = info->MultiByteTable[ch];
            }
            if (dst) dst[out] = wc;
            out++;
        }
    } else {
        DWORD n = dst ? (srclen < dst_wchars ? srclen : dst_wchars) : srclen;
        if (dst) {
            for (DWORD i = 0; i < n; i++) dst[i] = info->MultiByteTable[(unsigned char)src[i]];
        }
        out = n;
    }
    *out_n = out;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS custom_wc_to_mb(const CPTABLEINFO_ *info, char *dst, DWORD dstlen,
                                const WCHAR *src, DWORD src_wchars, bool upcase, DWORD *out_n)
{
    *out_n = 0;
    if (!info || !src || !src_wchars) return ST_SUCCESS;
    if (src_wchars > (DWORD)INT_MAX) return ST_INVALID_PARAMETER;
    int dlim = dstlen > (DWORD)INT_MAX ? INT_MAX : (int)dstlen;
    NlsScratch<WCHAR> upbuf;
    if (upcase) {
        if (!upbuf.alloc(src_wchars)) return ST_NO_MEMORY;
        for (DWORD i = 0; i < src_wchars; i++) upbuf.ptr[i] = upcase_w(src[i]);
        src = upbuf.ptr;
    }
    if (info->CodePage == 65001) {
        int full = tt_utf16_to_utf8(src, (int)src_wchars, nullptr, 0);
        if (full <= 0) return ST_SUCCESS;
        if (!dst) { *out_n = (DWORD)full; return ST_SUCCESS; }
        if ((DWORD)full <= dstlen) {
            int got = tt_utf16_to_utf8(src, (int)src_wchars, dst, dlim);
            *out_n = got > 0 ? (DWORD)got : 0;
            return ST_SUCCESS;
        }
        NlsScratch<char> tmp;
        if (!tmp.alloc((size_t)full)) return ST_NO_MEMORY;
        int got = tt_utf16_to_utf8(src, (int)src_wchars, tmp.ptr, full);
        if (got <= 0) return ST_SUCCESS;
        DWORD copy = dstlen;
        if ((DWORD)got <= copy) {
            copy = (DWORD)got;
        } else {
            while (copy && ((unsigned char)tmp.ptr[copy] & 0xC0) == 0x80) copy--;   /* whole characters only */
        }
        if (copy) memcpy(dst, tmp.ptr, copy);
        *out_n = copy;
        return ST_SUCCESS;
    }
    if (!info->WideCharTable) {
        const cp_table *t = tt_cp_find(info->CodePage);
        if (!t) {
            DWORD n = dst ? (src_wchars < dstlen ? src_wchars : dstlen) : src_wchars;
            if (dst) for (DWORD i = 0; i < n; i++) dst[i] = src[i] < 0x100 ? (char)src[i] : '?';
            *out_n = n;
            return ST_SUCCESS;
        }
        int full = tt_cp_wcstombs(t, 0, src, (int)src_wchars, nullptr, 0, nullptr, nullptr);
        if (full <= 0) return ST_SUCCESS;
        if (!dst) { *out_n = (DWORD)full; return ST_SUCCESS; }
        if ((DWORD)full <= dstlen) {
            int got = tt_cp_wcstombs(t, 0, src, (int)src_wchars, dst, dlim, nullptr, nullptr);
            *out_n = got > 0 ? (DWORD)got : 0;
            return ST_SUCCESS;
        }
        *out_n = cp_wcstombs_whole(t, src, src_wchars, dst, dstlen);
        return ST_SUCCESS;
    }
    NTSTATUS pst = ST_SUCCESS;
    size_t wc_bytes = info->DBCSCodePage ? 65536u * sizeof(USHORT) : 65536u;
    if (!tt_probe_read_range(info->WideCharTable, wc_bytes, &pst)) return pst;
    DWORD out = 0;
    if (info->DBCSCodePage) {
        const USHORT *wc_tab = (const USHORT *)info->WideCharTable;
        for (DWORD i = 0; i < src_wchars; i++) {
            USHORT v = wc_tab[src[i]];
            if (v > 0xFF) {
                if (dst) {
                    if (out + 2 > dstlen) break;
                    dst[out]     = (char)(v >> 8);
                    dst[out + 1] = (char)(v & 0xFF);
                }
                out += 2;
            } else {
                if (dst) {
                    if (out + 1 > dstlen) break;
                    dst[out] = (char)v;
                }
                out += 1;
            }
        }
    } else {
        const UCHAR *wc_tab = (const UCHAR *)info->WideCharTable;
        DWORD n = dst ? (src_wchars < dstlen ? src_wchars : dstlen) : src_wchars;
        if (dst) {
            for (DWORD i = 0; i < n; i++) dst[i] = (char)wc_tab[src[i]];
        }
        out = n;
    }
    *out_n = out;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS cp_mb_to_wc(UINT cp, WCHAR *dst, DWORD dst_wchars, const char *src, DWORD srclen, DWORD *out_n)
{
    *out_n = 0;
    if (!src || !srclen) return ST_SUCCESS;
    if (srclen > (DWORD)INT_MAX) return ST_INVALID_PARAMETER;
    int dlim = dst_wchars > (DWORD)INT_MAX ? INT_MAX : (int)dst_wchars;
    if (cp == 65001) {
        int full = tt_utf8_to_utf16(src, (int)srclen, nullptr, 0);
        if (full <= 0) return ST_SUCCESS;
        if (!dst) { *out_n = (DWORD)full; return ST_SUCCESS; }
        if ((DWORD)full <= dst_wchars) {
            int got = tt_utf8_to_utf16(src, (int)srclen, dst, dlim);
            *out_n = got > 0 ? (DWORD)got : 0;
            return ST_SUCCESS;
        }
        NlsScratch<WCHAR> tmp;
        if (!tmp.alloc((size_t)full)) return ST_NO_MEMORY;
        int got = tt_utf8_to_utf16(src, (int)srclen, tmp.ptr, full);
        if (got <= 0) return ST_SUCCESS;
        DWORD copy = dst_wchars < (DWORD)got ? dst_wchars : (DWORD)got;
        if (copy) memcpy(dst, tmp.ptr, (size_t)copy * sizeof(WCHAR));
        *out_n = copy;
        return ST_SUCCESS;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) t = tt_cp_find(1252);
    if (!t) {
        DWORD n = dst ? (srclen < dst_wchars ? srclen : dst_wchars) : srclen;
        if (dst) for (DWORD i = 0; i < n; i++) dst[i] = (WCHAR)(unsigned char)src[i];
        *out_n = n;
        return ST_SUCCESS;
    }
    int full = tt_cp_mbstowcs(t, 0, src, (int)srclen, nullptr, 0);
    if (full <= 0) return ST_SUCCESS;
    if (!dst) { *out_n = (DWORD)full; return ST_SUCCESS; }
    if ((DWORD)full <= dst_wchars) {
        int got = tt_cp_mbstowcs(t, 0, src, (int)srclen, dst, dlim);
        *out_n = got > 0 ? (DWORD)got : 0;
        return ST_SUCCESS;
    }
    NlsScratch<WCHAR> tmp;
    if (!tmp.alloc((size_t)full)) return ST_NO_MEMORY;
    int got = tt_cp_mbstowcs(t, 0, src, (int)srclen, tmp.ptr, full);
    if (got <= 0) return ST_SUCCESS;
    DWORD copy = dst_wchars < (DWORD)got ? dst_wchars : (DWORD)got;
    if (copy) memcpy(dst, tmp.ptr, (size_t)copy * sizeof(WCHAR));
    *out_n = copy;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS cp_wc_to_mb(UINT cp, char *dst, DWORD dstlen, const WCHAR *src, DWORD src_wchars, bool upcase, DWORD *out_n)
{
    *out_n = 0;
    if (!src || !src_wchars) return ST_SUCCESS;
    if (src_wchars > (DWORD)INT_MAX) return ST_INVALID_PARAMETER;
    int dlim = dstlen > (DWORD)INT_MAX ? INT_MAX : (int)dstlen;
    NlsScratch<WCHAR> upbuf;
    if (upcase) {
        if (!upbuf.alloc(src_wchars)) return ST_NO_MEMORY;
        for (DWORD i = 0; i < src_wchars; i++) upbuf.ptr[i] = upcase_w(src[i]);
        src = upbuf.ptr;
    }
    if (cp == 65001) {
        int full = tt_utf16_to_utf8(src, (int)src_wchars, nullptr, 0);
        if (full <= 0) return ST_SUCCESS;
        if (!dst) { *out_n = (DWORD)full; return ST_SUCCESS; }
        if ((DWORD)full <= dstlen) {
            int got = tt_utf16_to_utf8(src, (int)src_wchars, dst, dlim);
            *out_n = got > 0 ? (DWORD)got : 0;
            return ST_SUCCESS;
        }
        NlsScratch<char> tmp;
        if (!tmp.alloc((size_t)full)) return ST_NO_MEMORY;
        int got = tt_utf16_to_utf8(src, (int)src_wchars, tmp.ptr, full);
        if (got <= 0) return ST_SUCCESS;
        DWORD copy = dstlen;
        if ((DWORD)got <= copy) {
            copy = (DWORD)got;
        } else {
            while (copy && ((unsigned char)tmp.ptr[copy] & 0xC0) == 0x80) copy--;   /* whole characters only */
        }
        if (copy) memcpy(dst, tmp.ptr, copy);
        *out_n = copy;
        return ST_SUCCESS;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) t = tt_cp_find(1252);
    if (!t) {
        DWORD n = dst ? (src_wchars < dstlen ? src_wchars : dstlen) : src_wchars;
        if (dst) for (DWORD i = 0; i < n; i++) dst[i] = src[i] < 0x100 ? (char)src[i] : '?';
        *out_n = n;
        return ST_SUCCESS;
    }
    int full = tt_cp_wcstombs(t, 0, src, (int)src_wchars, nullptr, 0, nullptr, nullptr);
    if (full <= 0) return ST_SUCCESS;
    if (!dst) { *out_n = (DWORD)full; return ST_SUCCESS; }
    if ((DWORD)full <= dstlen) {
        int got = tt_cp_wcstombs(t, 0, src, (int)src_wchars, dst, dlim, nullptr, nullptr);
        *out_n = got > 0 ? (DWORD)got : 0;
        return ST_SUCCESS;
    }
    *out_n = cp_wcstombs_whole(t, src, src_wchars, dst, dstlen);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS convert_ustr_to_mb_string(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc,
                                          UINT cp, bool upcase, bool nul_terminate, bool probe_dst = true)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dst || !src) return ST_ACCESS_VIOLATION;
    UNICODE_STRING u = {};
    STRING_ d = {};
    if (!tt_probe_read_val(src, &u, &st)) return st;
    if (probe_dst) {
        if (!tt_probe_read_val(dst, &d, &st)) return st;
        if (!tt_probe_write_range(dst, sizeof(*dst), &st)) return st;
    } else {
        memcpy(&d, dst, sizeof(d));
    }
    if (u.Length && (!u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &st))) return st ? st : ST_ACCESS_VIOLATION;
    DWORD raw = 0;
    if (NTSTATUS cst = cp_wc_to_mb(cp, nullptr, 0, u.Buffer, u.Length / 2, upcase, &raw)) return cst;
    DWORD need = raw + (nul_terminate ? 1u : 0u);
    if (need > 0xFFFFu) return ST_BUFFER_OVERFLOW;
    NTSTATUS ret = ST_SUCCESS;
    if (alloc) {
        char *buf = (char *)tt_heap_alloc(need ? need : 1u, false);
        if (!buf) return ST_NO_MEMORY;
        DWORD written = 0;
        if (raw) {
            if (NTSTATUS cst = cp_wc_to_mb(cp, buf, raw, u.Buffer, u.Length / 2, upcase, &written)) {
                tt_heap_free(buf);
                return cst;
            }
        }
        if (nul_terminate) buf[raw] = 0;
        d.Length = (USHORT)raw;
        d.MaximumLength = (USHORT)need;
        d.Buffer = buf;
        if (!tt_poke_copy(dst, &d, sizeof(d))) {
            tt_heap_free(buf);
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    if (d.MaximumLength < need) {
        if (!d.MaximumLength) {
            USHORT rlen = (USHORT)raw;
            if (!tt_poke_copy(&dst->Length, &rlen, sizeof rlen)) return ST_ACCESS_VIOLATION;
            return ST_BUFFER_OVERFLOW;
        }
        ret = ST_BUFFER_OVERFLOW;
        DWORD fit = nul_terminate ? (DWORD)(d.MaximumLength - 1u) : (DWORD)d.MaximumLength;
        if (!d.Buffer) return ST_ACCESS_VIOLATION;
        if (probe_dst && !tt_probe_write_range(d.Buffer, d.MaximumLength, &st)) return st;
        /* Length is what the buffer holds (MaximumLength, less the terminator); a double-byte character that did not
         * fit whole leaves zeros, never a lone lead byte */
        DWORD got = 0;
        if (fit) {
            if (NTSTATUS cst = cp_wc_to_mb(cp, d.Buffer, fit, u.Buffer, u.Length / 2, upcase, &got)) return cst;
        }
        if (fit > got && !tt_poke_zero(d.Buffer + got, fit - got)) return ST_ACCESS_VIOLATION;
        if (nul_terminate) {
            char z = 0;
            if (!tt_poke_copy(d.Buffer + fit, &z, 1)) return ST_ACCESS_VIOLATION;
        }
        USHORT flen = (USHORT)fit;
        if (!tt_poke_copy(&dst->Length, &flen, sizeof flen)) return ST_ACCESS_VIOLATION;
        return ret;
    }
    if (need) {
        if (!d.Buffer) return ST_ACCESS_VIOLATION;
        if (probe_dst && !tt_probe_write_range(d.Buffer, need, &st)) return st;
        DWORD written = 0;
        if (raw) {
            if (NTSTATUS cst = cp_wc_to_mb(cp, d.Buffer, raw, u.Buffer, u.Length / 2, upcase, &written)) return cst;
        }
        if (nul_terminate) {
            char z = 0;
            if (!tt_poke_copy(d.Buffer + raw, &z, 1)) return ST_ACCESS_VIOLATION;
        }
    }
    USHORT rlen = (USHORT)raw;
    if (!tt_poke_copy(&dst->Length, &rlen, sizeof rlen)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static bool locale_is_neutral(const tt_nls_locale *loc)
{
    const WCHAR *name = tt_nls_name(loc);
    if (!name || !name[0]) return false; /* invariant locale is NOT neutral */
    /* Neutral locales have no subtag separator ('-') except script-only neutral tags like zh-Hans / sr-Cyrl */
    bool has_dash = false;
    for (const WCHAR *p = name; *p; p++) if (*p == '-') has_dash = true;
    if (!has_dash) return true;
    /* Check known script-only neutral locales: "xx-Hans", "xx-Hant", "xx-Latn", "xx-Cyrl" (no region after script) */
    int dashes = 0;
    const WCHAR *last_dash = nullptr;
    for (const WCHAR *p = name; *p; p++) { if (*p == '-') { dashes++; last_dash = p; } }
    if (dashes == 1 && last_dash) {
        size_t sublen = 0;
        for (const WCHAR *p = last_dash + 1; *p; p++) sublen++;
        if (sublen == 4) return true; /* ISO 15924 script tag without region -> neutral */
    }
    return false;
}

} // namespace

static uint8_t *g_peb_nls_base = nullptr;

static constexpr size_t NLS_CP_SLOT_BYTES = 0x32000;   /* 200 KiB: fits 126-lead DBCS sub-tables + 128 KiB WideCharTable */
static constexpr size_t NLS_CASE_OFF      = 2 * NLS_CP_SLOT_BYTES;
static constexpr size_t NLS_TOTAL_BYTES   = NLS_CASE_OFF + 0x1000;

static void fill_nls_cp_table(USHORT *ptr, unsigned cp)
{
    const cp_table *t = (cp == 65001) ? nullptr : tt_cp_find(cp);
    bool is_dbcs = (t && t->maxchar > 1 && t->mb != nullptr);
    USHORT dbcs_cnt = 0;
    if (is_dbcs) {
        for (int lb = 0; lb < 256; lb++) if (tt_cp_lead(t, (unsigned char)lb)) dbcs_cnt++;
        if (dbcs_cnt == 0 || (528u + 65536u + (size_t)dbcs_cnt * 256u) * sizeof(USHORT) > NLS_CP_SLOT_BYTES)
            is_dbcs = false;
    }
    memset(ptr, 0, is_dbcs ? NLS_CP_SLOT_BYTES : 0x11000);
    ptr[0] = 13;
    ptr[1] = (USHORT)cp;
    ptr[2] = (cp == 65001) ? 4 : (t ? t->maxchar : 1);
    ptr[3] = (cp == 65001) ? '?' : (t ? t->defmb : '?');
    ptr[4] = (cp == 65001) ? 0xFFFD : (t ? t->defwc : '?');
    ptr[5] = (t && t->mb) ? t->mb[t->defmb & 0xFF] : '?';
    ptr[6] = (cp == 65001) ? '?' : (t ? t->trans_defwc : '?');
    if (t) memcpy(ptr + 7, t->lead, 12);
    USHORT *p = ptr + 13;
    for (int i = 0; i < 256; i++) p[1 + i] = (t && t->mb) ? t->mb[i] : (USHORT)i;
    p[257] = 0;   /* no OEM glyph table */
    if (!is_dbcs) {
        p[0] = 260;   /* WideCharTable at p + 261 = ptr + 274 (byte offset 548) */
        p[258] = 0;
        UCHAR *wc = (UCHAR *)(p + 261);
        UCHAR defb = (UCHAR)(t ? (t->defmb & 0xFF) : '?');
        memset(wc, defb, 65536);
        for (int i = 255; i >= 0; i--) wc[p[1 + i]] = (UCHAR)i;
        if (t && t->over) {
            for (unsigned u = 0; u < t->nover; u++)
                for (unsigned k = 0; k < t->over[u].n; k++)
                    wc[(USHORT)(t->over[u].wc + k)] = (UCHAR)(t->over[u].mb + k);
        }
        return;
    }
    /* DBCS layout: p[258] = dbcs_cnt, p[259..514] = DBCSOffsets[256], p[515..] = dbcs_cnt*256 sub-tables,
     * followed by 65536-USHORT WideCharTable at p + p[0] + 1. */
    p[0] = (USHORT)(514u + (unsigned)dbcs_cnt * 256u);
    p[258] = dbcs_cnt;
    USHORT *dbcs_off = p + 259;
    USHORT k = 0;
    for (int lb = 0; lb < 256; lb++) {
        if (!tt_cp_lead(t, (unsigned char)lb)) continue;
        USHORT off = (USHORT)(256u + (unsigned)k * 256u);
        dbcs_off[lb] = off;
        USHORT *sub = dbcs_off + off;
        sub[0] = t->defwc;
        for (int tb = 1; tb < 256; tb++) {
            char pair[2] = { (char)(unsigned char)lb, (char)(unsigned char)tb };
            WCHAR w = t->defwc;
            tt_cp_mbstowcs(t, 0, pair, 2, &w, 1);
            sub[tb] = (USHORT)w;
        }
        k++;
    }
    USHORT *wc16 = p + p[0] + 1;
    for (unsigned i = 0; i < 65536u; i++) wc16[i] = t->defmb;
    for (int lb = 255; lb >= 0; lb--) {
        if (!dbcs_off[lb]) continue;
        const USHORT *sub = dbcs_off + dbcs_off[lb];
        for (int tb = 255; tb >= 1; tb--) wc16[sub[tb]] = (USHORT)((lb << 8) | tb);
    }
    for (int i = 255; i >= 0; i--)
        if (!tt_cp_lead(t, (unsigned char)i)) wc16[p[1 + i]] = (USHORT)i;
    if (t->over) {
        for (unsigned u = 0; u < t->nover; u++)
            for (unsigned j = 0; j < t->over[u].n; j++)
                wc16[(USHORT)(t->over[u].wc + j)] = (USHORT)(t->over[u].mb + j);
    }
}

static void fill_nls_case_table(USHORT *ct)
{
    memset(ct, 0, 0x1000);
    constexpr USHORT TBL_SZ = 336;
    ct[0] = 1;
    ct[1] = TBL_SZ;
    auto build = [](USHORT *t, int lo, int hi, int delta) {
        for (int i = 0; i < 256; i++) t[i] = 256;
        t[0] = 288;
        for (int i = 0; i < 16; i++) t[256 + i] = 272;
        for (int i = 0; i < 16; i++) t[288 + i] = 272;
        int n1 = (lo >> 4) & 0xF, n2 = (hi >> 4) & 0xF;
        t[288 + n1] = 304;
        t[288 + n2] = 320;
        for (int c = lo; c <= hi; c++) {
            int base = (((c >> 4) & 0xF) == n1) ? 304 : 320;
            t[base + (c & 0xF)] = (USHORT)(SHORT)delta;
        }
    };
    build(ct + 2, 'a', 'z', -32);
    build(ct + 2 + TBL_SZ, 'A', 'Z', +32);
}

void tt_nls_codepage_sync(void)
{
    pthread_mutex_lock(&g_nls_lock);
    const cp_table *at = tt_cp_find(tt_acp);
    const cp_table *ot = tt_cp_find(tt_oemcp);
#ifdef __x86_64__
    g_NlsAnsiCodePage = (USHORT)tt_acp;
    g_NlsMbCodePageTag    = (at && at->maxchar > 1) ? 1 : 0;
    g_NlsMbOemCodePageTag = (ot && ot->maxchar > 1) ? 1 : 0;
#else
    if (NtdllNlsLowData *d = nls_low_data()) {
        d->ansi_cp = (USHORT)tt_acp;
        d->mb_cp = (at && at->maxchar > 1) ? 1 : 0;
        d->mb_oem_cp = (ot && ot->maxchar > 1) ? 1 : 0;
    }
#endif
    if (tt_peb) {
        if (!g_peb_nls_base) {
            uint8_t *p = (uint8_t *)tt_vm_mmap_user(NLS_TOTAL_BYTES, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
            if (p && p != MAP_FAILED) {
                fill_nls_case_table((USHORT *)(p + NLS_CASE_OFF));
                g_peb_nls_base = p;
            }
        }
        if (g_peb_nls_base) {
            tt_eos_mprotect(g_peb_nls_base, NLS_CASE_OFF, PROT_READ | PROT_WRITE);
            fill_nls_cp_table((USHORT *)(g_peb_nls_base + 0), tt_acp);
            fill_nls_cp_table((USHORT *)(g_peb_nls_base + NLS_CP_SLOT_BYTES), tt_oemcp);
            tt_eos_mprotect(g_peb_nls_base, NLS_TOTAL_BYTES, PROT_READ);
            *(void **)(tt_peb + PEB_AnsiCodePageData) = g_peb_nls_base;
            *(void **)(tt_peb + PEB_OemCodePageData) = g_peb_nls_base + NLS_CP_SLOT_BYTES;
            *(void **)(tt_peb + PEB_UnicodeCaseTableData) = g_peb_nls_base + NLS_CASE_OFF;
#if !TT_64
            tt_peb64_store_ptr(PEB64_AnsiCodePageData, g_peb_nls_base);
            tt_peb64_store_ptr(PEB64_OemCodePageData, g_peb_nls_base + NLS_CP_SLOT_BYTES);
            tt_peb64_store_ptr(PEB64_UnicodeCaseTableData, g_peb_nls_base + NLS_CASE_OFF);
#endif
        }
        *(USHORT *)(tt_peb + PEB_ActiveCodePage) = (USHORT)tt_acp;
        *(USHORT *)(tt_peb + PEB_OemCodePage) = (USHORT)tt_oemcp;
#if !TT_64
        tt_peb64_store_u16(PEB64_ActiveCodePage, (USHORT)tt_acp);
        tt_peb64_store_u16(PEB64_OemCodePage, (USHORT)tt_oemcp);
#endif
    }
    pthread_mutex_unlock(&g_nls_lock);
}

/* ================================================================== NLS table init */

static WINAPI TT_NOSP void tt_RtlInitCodePageTable(USHORT *ptr, CPTABLEINFO_ *info)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ptr || !info) return;
    if (!tt_probe_read_range(ptr, 13 * sizeof(USHORT), &st)) return;
    if (!tt_probe_write_range(info, sizeof(CPTABLEINFO_), &st)) return;
    USHORT hdr[13] = {};
    if (!tt_peek_copy(hdr, ptr, sizeof hdr)) return;
    CPTABLEINFO_ local = {};
    if (hdr[1] == 65001) {
        local.CodePage = 65001;
        local.MaximumCharacterSize = 4;
        local.DefaultChar = '?';
        local.UniDefaultChar = 0xFFFD;
        local.TransDefaultChar = '?';
        local.TransUniDefaultChar = '?';
        (void)tt_poke_copy(info, &local, sizeof local);
        return;
    }
    USHORT hdr_size = hdr[0];
    if (hdr_size < 13) { (void)tt_poke_copy(info, &local, sizeof local); return; }
    local.CodePage             = hdr[1];
    local.MaximumCharacterSize = hdr[2];
    local.DefaultChar          = hdr[3];
    local.UniDefaultChar       = hdr[4];
    local.TransDefaultChar     = hdr[5];
    local.TransUniDefaultChar  = hdr[6];
    memcpy(local.LeadByte, hdr + 7, sizeof(local.LeadByte));
    USHORT *p = ptr + hdr_size;
    USHORT p0 = 0;
    if (!tt_probe_read_range(p, 258 * sizeof(USHORT), &st) || !tt_peek_copy(&p0, p, sizeof p0)) {
        (void)tt_poke_copy(info, &local, sizeof local);
        return;
    }
    local.WideCharTable  = p + p0 + 1;
    local.MultiByteTable = ++p;
    p += 256;
    USHORT oem_flag = 0;
    if (!tt_probe_read_range(p, sizeof(USHORT), &st) || !tt_peek_copy(&oem_flag, p, sizeof oem_flag)) {
        (void)tt_poke_copy(info, &local, sizeof local);
        return;
    }
    p++;
    if (oem_flag) {
        if (!tt_probe_read_range(p, 257 * sizeof(USHORT), &st)) {
            (void)tt_poke_copy(info, &local, sizeof local);
            return;
        }
        p += 256; /* optional OEM glyph table */
    }
    USHORT dbcs_cnt = 0;
    if (!tt_probe_read_range(p, sizeof(USHORT), &st) || !tt_peek_copy(&dbcs_cnt, p, sizeof dbcs_cnt)) {
        (void)tt_poke_copy(info, &local, sizeof local);
        return;
    }
    local.DBCSRanges = p;
    if (dbcs_cnt) {
        local.DBCSCodePage = 1;
        local.DBCSOffsets  = p + 1;
    } else {
        local.DBCSCodePage = 0;
        local.DBCSOffsets  = nullptr;
    }
    (void)tt_poke_copy(info, &local, sizeof local);
}

static WINAPI void tt_RtlInitNlsTables(USHORT *ansi, USHORT *oem, USHORT *casetable, NLSTABLEINFO_ *info)
{
    NTSTATUS st = ST_SUCCESS;
    if (!info || !tt_probe_write_range(info, sizeof(NLSTABLEINFO_), &st)) return;
    if (ansi) tt_RtlInitCodePageTable(ansi, &info->AnsiTableInfo);
    if (oem)  tt_RtlInitCodePageTable(oem, &info->OemTableInfo);
    USHORT *upper = nullptr, *lower = nullptr;
    USHORT hdr[2] = {};
    if (casetable && tt_probe_read_range(casetable, sizeof hdr, &st) && tt_peek_copy(hdr, casetable, sizeof hdr)) {
        upper = casetable + 2;
        lower = casetable + hdr[1] + 2;
    }
    (void)tt_poke_copy(&info->UpperCaseTable, &upper, sizeof upper);
    (void)tt_poke_copy(&info->LowerCaseTable, &lower, sizeof lower);
}

static WINAPI void tt_RtlResetRtlTranslations(const NLSTABLEINFO_ *info)
{
    NTSTATUS st = ST_SUCCESS;
    NLSTABLEINFO_ snap = {};
    if (!info || !tt_probe_read_range(info, sizeof(NLSTABLEINFO_), &st) || !tt_peek_copy(&snap, info, sizeof snap)) return;
    USHORT cp = snap.AnsiTableInfo.CodePage;
    BOOLEAN mb_ansi = (BOOLEAN)(snap.AnsiTableInfo.DBCSCodePage != 0);
    BOOLEAN mb_oem = (BOOLEAN)(snap.OemTableInfo.DBCSCodePage != 0);
    pthread_mutex_lock(&g_nls_lock);
#ifdef __x86_64__
    g_NlsAnsiCodePage     = cp;
    g_NlsMbCodePageTag    = mb_ansi;
    g_NlsMbOemCodePageTag = mb_oem;
#else
    if (NtdllNlsLowData *d = nls_low_data()) {
        d->ansi_cp = cp;
        d->mb_cp = mb_ansi;
        d->mb_oem_cp = mb_oem;
    }
#endif
    pthread_mutex_unlock(&g_nls_lock);
}

static WINAPI NTSTATUS tt_RtlGetLocaleFileMappingAddress(void **ptr, DWORD *lcid, LONGLONG *size)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ptr || !lcid) return ST_INVALID_PARAMETER;
    static void *cached_map = nullptr;
    static DWORD cached_lcid = 0;
    static LONGLONG cached_size = 0;
    static pthread_mutex_t map_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&map_lock);
    void *m = cached_map;
    DWORD lc = cached_lcid;
    LONGLONG sz = cached_size;
    pthread_mutex_unlock(&map_lock);
    if (!m) {
        typedef NTSTATUS (WINAPI *init_nls_t)(void **, DWORD *, int64_t *);
        static void *s_inls;
        auto pInit = (init_nls_t)tt_cached_builtin(&s_inls, "ntdll", "NtInitializeNlsFiles");
        struct nls_init_sc_t { void *nb; DWORD nlc; int64_t nsz; };
        tt::GuestScratch<nls_init_sc_t> sc;
        if (!sc) return ST_NO_MEMORY;
        NTSTATUS ist = pInit ? pInit(&sc->nb, &sc->nlc, &sc->nsz) : ST_NO_MEMORY;
        if (ist != ST_SUCCESS || !sc->nb) return ist ? ist : ST_NO_MEMORY;
        void *nb = sc->nb;
        DWORD nlc = sc->nlc;
        int64_t nsz = sc->nsz;
        pthread_mutex_lock(&map_lock);
        if (!cached_map) {
            cached_map = nb;
            cached_lcid = nlc;
            cached_size = nsz;
            nb = nullptr;
        }
        m = cached_map;
        lc = cached_lcid;
        sz = cached_size;
        pthread_mutex_unlock(&map_lock);
        if (nb) {
            typedef NTSTATUS (WINAPI *unmap_t)(HANDLE, void *);
            static void *s_um;
            if (auto pUnmap = (unmap_t)tt_cached_builtin(&s_um, "ntdll", "NtUnmapViewOfSection"))
                pUnmap((HANDLE)(LONG_PTR)-1, nb);
        }
    }
    if (!tt_probe_write_val(ptr, m, &st)) return st;
    if (!tt_probe_write_val(lcid, lc, &st)) return st;
    if (size && !tt_probe_write_val(size, sz, &st)) return st;
    return ST_SUCCESS;
}

/* ================================================================== ANSI / OEM / CustomCP conversions */

static WINAPI TT_NOSP WCHAR tt_RtlAnsiCharToUnicodeChar(char **ansi)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ansi) return 0;
    char *p = nullptr;
    if (!tt_probe_read_val(ansi, &p, &st) || !p) return 0;
    if (!tt_probe_write_range(ansi, sizeof(*ansi), &st)) return 0;
    unsigned char ch = 0;
    if (!tt_probe_read_val((const unsigned char *)p, &ch, &st)) return 0;
    if (tt_acp == 65001) {
        if (ch < 0x80) { *ansi = p + 1; return (WCHAR)ch; }
        /* Determine UTF-8 sequence length */
        int seq = (ch & 0xE0) == 0xC0 ? 2 : (ch & 0xF0) == 0xE0 ? 3 : (ch & 0xF8) == 0xF0 ? 4 : 1;
        WCHAR out[2] = { 0xFFFD, 0 };
        if (tt_probe_read_range(p, (size_t)seq, &st)) {
            int n = tt_utf8_to_utf16(p, seq, out, 2);
            if (n > 0) { *ansi = p + seq; return out[0]; }
        }
        *ansi = p + 1;
        return 0xFFFD;
    }
    const cp_table *t = tt_cp_find(tt_acp);
    if (!t) { *ansi = p + 1; return (WCHAR)ch; }
    if (t->maxchar > 1 && tt_cp_lead(t, ch)) {
        char pair[2] = { (char)ch, 0 };
        if (!tt_probe_read_range(p, 2, &st)) {
            *ansi = p + 1;
            return t->defwc;
        }
        pair[1] = p[1];
        WCHAR out = 0;
        *ansi = p + 2;
        if (tt_cp_mbstowcs(t, 0, pair, 2, &out, 1) > 0) return out;
        return t->defwc;
    }
    *ansi = p + 1;
    return t->mb ? t->mb[ch] : (WCHAR)ch;
}

static WINAPI NTSTATUS rtl_mb_to_unicode_size_impl(DWORD *size, LPCSTR str, ULONG len, bool probe_size)
{
    NTSTATUS st = ST_SUCCESS;
    if (!size) return ST_ACCESS_VIOLATION;
    if (len > (ULONG)INT_MAX) return ST_INVALID_PARAMETER;
    if (len && (!str || !tt_probe_read_range(str, len, &st))) return st ? st : ST_ACCESS_VIOLATION;
    DWORD wchars = 0;
    if (len) {
        if (NTSTATUS cst = cp_mb_to_wc(tt_acp, nullptr, 0, str, len, &wchars)) return cst;
    }
    if (wchars > 0x7FFFFFFFu) return ST_BUFFER_OVERFLOW;
    DWORD bytes = wchars * sizeof(WCHAR);
    if (probe_size) {
        if (!tt_probe_write_val(size, bytes, &st)) return st;
    } else {
        *size = bytes;
    }
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlMultiByteToUnicodeSize(DWORD *size, LPCSTR str, ULONG len)
{
    return rtl_mb_to_unicode_size_impl(size, str, len, true);
}

static WINAPI TT_NOSP DWORD tt_RtlAnsiStringToUnicodeSize(const STRING_ *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return sizeof(WCHAR);
    STRING_ s = {};
    if (!tt_probe_read_val(str, &s, &st)) return sizeof(WCHAR);
    DWORD bytes = 0;
    if (s.Length && s.Buffer) rtl_mb_to_unicode_size_impl(&bytes, s.Buffer, s.Length, false);
    return bytes + sizeof(WCHAR);
}

static WINAPI DWORD tt_RtlUnicodeStringToAnsiSize(const UNICODE_STRING *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return 1;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(str, &u, &st)) return 1;
    if (!u.Length || !u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &st)) return 1;
    DWORD n = 0;
    if (cp_wc_to_mb(tt_acp, nullptr, 0, u.Buffer, u.Length / 2, false, &n) != ST_SUCCESS) return 1;
    return n + 1u;
}

static WINAPI TT_NOSP DWORD tt_RtlOemStringToUnicodeSize(const STRING_ *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return sizeof(WCHAR);
    STRING_ s = {};
    if (!tt_probe_read_val(str, &s, &st)) return sizeof(WCHAR);
    if (!s.Length || !s.Buffer || !tt_probe_read_range(s.Buffer, s.Length, &st)) return sizeof(WCHAR);
    DWORD wchars = 0;
    if (cp_mb_to_wc(tt_oemcp, nullptr, 0, s.Buffer, s.Length, &wchars) != ST_SUCCESS) return sizeof(WCHAR);
    return (wchars + 1u) * sizeof(WCHAR);
}

static WINAPI TT_NOSP DWORD tt_RtlUnicodeStringToOemSize(const UNICODE_STRING *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return 1;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(str, &u, &st)) return 1;
    if (!u.Length || !u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &st)) return 1;
    DWORD n = 0;
    if (cp_wc_to_mb(tt_oemcp, nullptr, 0, u.Buffer, u.Length / 2, false, &n) != ST_SUCCESS) return 1;
    return n + 1u;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlOemToUnicodeN(WCHAR *dst, DWORD dstlen, DWORD *reslen, const char *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen > (DWORD)INT_MAX) return ST_INVALID_PARAMETER;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = 0;
    if (srclen) {
        if (NTSTATUS cst = cp_mb_to_wc(tt_oemcp, dst, dst ? dstlen / sizeof(WCHAR) : 0, src, srclen, &n)) return cst;
    }
    if (n > 0x7FFFFFFFu) return ST_BUFFER_OVERFLOW;
    if (reslen && !tt_probe_write_val(reslen, (DWORD)(n * sizeof(WCHAR)), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUnicodeToOemN(char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = 0;
    if (srclen) {
        if (NTSTATUS cst = cp_wc_to_mb(tt_oemcp, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), false, &n)) return cst;
    }
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUpcaseUnicodeToOemN(char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = 0;
    if (srclen) {
        if (NTSTATUS cst = cp_wc_to_mb(tt_oemcp, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), true, &n)) return cst;
    }
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUpcaseUnicodeToMultiByteN(char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = 0;
    if (srclen) {
        if (NTSTATUS cst = cp_wc_to_mb(tt_acp, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), true, &n)) return cst;
    }
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlCustomCPToUnicodeN(CPTABLEINFO_ *info, WCHAR *dst, DWORD dstlen, DWORD *reslen, const char *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    CPTABLEINFO_ ci = {};
    if (!info || !tt_probe_read_val(info, &ci, &st)) return st ? st : ST_INVALID_PARAMETER;
    if (srclen > (DWORD)INT_MAX) return ST_INVALID_PARAMETER;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = 0;
    if (srclen) {
        if (NTSTATUS cst = custom_mb_to_wc(&ci, dst, dst ? dstlen / sizeof(WCHAR) : 0, src, srclen, &n)) return cst;
    }
    if (n > 0x7FFFFFFFu) return ST_BUFFER_OVERFLOW;
    if (reslen && !tt_probe_write_val(reslen, (DWORD)(n * sizeof(WCHAR)), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUnicodeToCustomCPN(CPTABLEINFO_ *info, char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    CPTABLEINFO_ ci = {};
    if (!info || !tt_probe_read_val(info, &ci, &st)) return st ? st : ST_INVALID_PARAMETER;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = 0;
    if (srclen) {
        if (NTSTATUS cst = custom_wc_to_mb(&ci, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), false, &n)) return cst;
    }
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUpcaseUnicodeToCustomCPN(CPTABLEINFO_ *info, char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    CPTABLEINFO_ ci = {};
    if (!info || !tt_probe_read_val(info, &ci, &st)) return st ? st : ST_INVALID_PARAMETER;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = 0;
    if (srclen) {
        if (NTSTATUS cst = custom_wc_to_mb(&ci, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), true, &n)) return cst;
    }
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUnicodeStringToOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_oemcp, false, true);
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUnicodeStringToCountedOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_oemcp, false, false);
}

static WINAPI TT_NOSP NTSTATUS tt_RtlOemStringToUnicodeString(UNICODE_STRING *dst, const STRING_ *src, BOOLEAN alloc)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dst || !src) return ST_ACCESS_VIOLATION;
    STRING_ s = {};
    UNICODE_STRING d = {};
    if (!tt_probe_read_val(src, &s, &st) || !tt_probe_read_val(dst, &d, &st)) return st;
    if (!tt_probe_write_range(dst, sizeof(*dst), &st)) return st;
    if (s.Length && (!s.Buffer || !tt_probe_read_range(s.Buffer, s.Length, &st))) return st ? st : ST_ACCESS_VIOLATION;
    DWORD wchars = 0;
    if (s.Length) {
        if (NTSTATUS cst = cp_mb_to_wc(tt_oemcp, nullptr, 0, s.Buffer, s.Length, &wchars)) return cst;
    }
    DWORD bytes = wchars * sizeof(WCHAR);
    DWORD need = bytes + sizeof(WCHAR);
    if (need > 0xFFFEu) return ST_BUFFER_OVERFLOW;
    if (alloc) {
        WCHAR *buf = (WCHAR *)tt_heap_alloc(need, false);
        if (!buf) return ST_NO_MEMORY;
        DWORD got = 0;
        if (wchars) {
            if (NTSTATUS cst = cp_mb_to_wc(tt_oemcp, buf, wchars, s.Buffer, s.Length, &got)) {
                tt_heap_free(buf);
                return cst;
            }
        }
        buf[wchars] = 0;
        d.Length = (USHORT)bytes;
        d.MaximumLength = (USHORT)need;
        d.Buffer = buf;
        if (!tt_poke_copy(dst, &d, sizeof(d))) {
            tt_heap_free(buf);
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    if (d.MaximumLength < need) return ST_BUFFER_OVERFLOW;
    if (!d.Buffer) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(d.Buffer, need, &st)) return st;
    DWORD got = 0;
    if (wchars) {
        if (NTSTATUS cst = cp_mb_to_wc(tt_oemcp, d.Buffer, wchars, s.Buffer, s.Length, &got)) return cst;
    }
    WCHAR nul = 0;
    if (!tt_poke_copy(d.Buffer + wchars, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
    USHORT blen = (USHORT)bytes;
    if (!tt_poke_copy(&dst->Length, &blen, sizeof blen)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUpcaseUnicodeStringToAnsiString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_acp, true, true);
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUpcaseUnicodeStringToOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_oemcp, true, true);
}

static WINAPI TT_NOSP NTSTATUS tt_RtlUpcaseUnicodeStringToCountedOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_oemcp, true, false, true);
}

NTSTATUS tt_rtl_upcase_ustr_to_counted_oem_internal(void *dst_oem, const void *src_us, BOOLEAN alloc_buf)
{
    return convert_ustr_to_mb_string((STRING_ *)dst_oem, (const UNICODE_STRING *)src_us, alloc_buf, tt_oemcp, true, false, false);
}

/* ================================================================== Locale */

static WINAPI BOOLEAN tt_RtlIsValidLocaleName(const WCHAR *name, ULONG flags)
{
    if (!name) return FALSE;
    std::u16string snap;
    if (tt_peek_cstr_u16(name, snap, 256, false) != TT_PROBE_STR_OK) return FALSE;
    const WCHAR *wname = reinterpret_cast<const WCHAR *>(snap.c_str());
    size_t len = snap.size();
    static const WCHAR sysdef[] = { '!', 'x', '-', 's', 'y', 's', '-', 'd', 'e', 'f', 'a', 'u', 'l', 't', '-', 'l', 'o', 'c', 'a', 'l', 'e', 0 };
    if (len == 21) {
        bool eq = true;
        for (size_t i = 0; i < 21; i++) {
            WCHAR a = wname[i], b = sysdef[i];
            if (a >= 'A' && a <= 'Z') a += 32;
            if (a != b) { eq = false; break; }
        }
        if (eq) return FALSE;
    }
    const tt_nls_locale *loc = tt_nls_from_name(wname);
    if (!loc && len < 100) {
        WCHAR norm[100]; bool had_us = false;
        for (size_t i = 0; i < len; i++) {
            WCHAR c = wname[i];
            if (c == '_') { c = '-'; had_us = true; }
            norm[i] = c;
        }
        if (had_us) { norm[len] = 0; loc = tt_nls_from_name(norm); }
    }
    if (!loc) return FALSE;
    if (!(flags & 2u /* LOCALE_ALLOW_NEUTRAL_NAMES */) && locale_is_neutral(loc)) return FALSE;
    return TRUE;
}

static NTSTATUS rtl_lcid_to_locale_name_host(DWORD lcid, ULONG flags, const WCHAR **name_out, size_t *chars_out)
{
    if (lcid == 0 /* LOCALE_NEUTRAL */ || lcid == 0x1000 /* LOCALE_CUSTOM_UNSPECIFIED */) return ST_INVALID_PARAMETER_1;
    const tt_nls_locale *loc = nullptr;
    if (lcid == 0x0C00 /* LOCALE_CUSTOM_DEFAULT */ || lcid == 0x0400 /* LOCALE_USER_DEFAULT */) loc = tt_nls_user();
    else if (lcid == 0x1400 /* LOCALE_CUSTOM_UI_DEFAULT */) loc = tt_nls_ui();
    else if (lcid == 0x0800 /* LOCALE_SYSTEM_DEFAULT */) loc = tt_nls_user();
    else loc = tt_nls_from_lcid(lcid);
    if (!loc) return ST_INVALID_PARAMETER_1;
    if (!(flags & 2u) && locale_is_neutral(loc)) return ST_INVALID_PARAMETER_1;
    const WCHAR *name = tt_nls_name(loc);
    size_t n = 0;
    while (name[n]) n++;
    *name_out = name;
    *chars_out = n;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlLcidToLocaleName(DWORD lcid, UNICODE_STRING *str, ULONG flags, BOOLEAN alloc)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return ST_INVALID_PARAMETER_2;
    UNICODE_STRING d = {};
    if (!tt_probe_read_val(str, &d, &st)) return st;
    if (!tt_probe_write_range(str, sizeof(*str), &st)) return st;
    const WCHAR *name = nullptr;
    size_t n = 0;
    NTSTATUS cvt = rtl_lcid_to_locale_name_host(lcid, flags, &name, &n);
    if (cvt != ST_SUCCESS) return cvt;
    DWORD bytes = (DWORD)(n * sizeof(WCHAR));
    DWORD need = bytes + sizeof(WCHAR);
    if (alloc) {
        WCHAR *buf = (WCHAR *)tt_heap_alloc(need, false);
        if (!buf) return ST_NO_MEMORY;
        memcpy(buf, name, need);
        d.Buffer = buf;
        d.MaximumLength = (USHORT)need;
        d.Length = (USHORT)bytes;
        if (!tt_poke_copy(str, &d, sizeof(d))) { tt_heap_free(buf); return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    if (d.MaximumLength < need) return ST_BUFFER_TOO_SMALL;
    if (!d.Buffer) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(d.Buffer, need, &st)) return st;
    if (!tt_poke_copy(d.Buffer, name, need)) return ST_ACCESS_VIOLATION;
    USHORT blen = (USHORT)bytes;
    if (!tt_poke_copy(&str->Length, &blen, sizeof(blen))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static NTSTATUS rtl_locale_name_to_lcid_u16(const WCHAR *wname, size_t len, DWORD *lcid_out, ULONG flags)
{
    /* Reject LOCALE_NAME_SYSTEM_DEFAULT ("!x-sys-default-locale") */
    if (len == 21 && wname[0] == '!' && (wname[1] == 'x' || wname[1] == 'X')) {
        static const char sysdef[] = "!x-sys-default-locale";
        bool match = true;
        for (size_t i = 0; i < 21; i++) {
            WCHAR c = wname[i];
            if (c >= 'A' && c <= 'Z') c += 32;
            if (c != (WCHAR)sysdef[i]) { match = false; break; }
        }
        if (match) return ST_INVALID_PARAMETER_1;
    }
    const tt_nls_locale *loc = tt_nls_from_name(wname);
    if (!loc && len > 0 && len < 128) {
        /* Win11 accepts '_'/'-' interchangeably (e.g. "DE_de-PHONEB" -> "de-DE_phoneb"). */
        WCHAR norm[128];
        bool changed = false;
        int last_sep = -1;
        for (size_t i = 0; i < len; i++) {
            WCHAR c = wname[i];
            if (c == '_') { c = '-'; changed = true; }
            if (c == '-') last_sep = (int)i;
            norm[i] = c;
        }
        norm[len] = 0;
        if (changed) loc = tt_nls_from_name(norm);
        if (!loc && last_sep > 0) {
            norm[last_sep] = '_';
            loc = tt_nls_from_name(norm);
        }
    }
    if (!loc) return ST_INVALID_PARAMETER_1;
    if (!(flags & 2u) && locale_is_neutral(loc)) return ST_INVALID_PARAMETER_1;
    *lcid_out = tt_nls_lcid(loc);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlLocaleNameToLcid(const WCHAR *name, DWORD *lcid, ULONG flags)
{
    NTSTATUS st = ST_SUCCESS;
    if (!lcid) return ST_INVALID_PARAMETER_2;
    if (!name) return ST_INVALID_PARAMETER_1;   /* Win11: RtlLocaleNameToLcid rejects LOCALE_NAME_USER_DEFAULT (NULL) */
    std::u16string snap;
    tt_probe_str_status pst = tt_peek_cstr_u16(name, snap, 256, false);
    if (pst == TT_PROBE_STR_TOO_LONG) return ST_INVALID_PARAMETER_1;
    if (pst == TT_PROBE_STR_OOM) return ST_NO_MEMORY;
    if (pst != TT_PROBE_STR_OK) return ST_ACCESS_VIOLATION;
    DWORD id = 0;
    NTSTATUS cvt = rtl_locale_name_to_lcid_u16(reinterpret_cast<const WCHAR *>(snap.c_str()), snap.size(), &id, flags);
    if (cvt != ST_SUCCESS) return cvt;
    if (!tt_probe_write_val(lcid, id, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlpQueryDefaultUILanguage(USHORT *lang, BOOLEAN system)
{
    NTSTATUS st = ST_SUCCESS;
    if (!lang) return ST_INVALID_PARAMETER;
    (void)system;   /* one display language: GetSystemDefaultUILanguage and GetUserDefaultUILanguage are the same here */
    const tt_nls_locale *loc = tt_nls_ui();
    USHORT id = (USHORT)(tt_nls_lcid(loc) & 0xFFFFu);
    if (!tt_probe_write_val(lang, id, &st)) return st;
    return ST_SUCCESS;
}

/* ================================================================== Win11 / Server 2025 NLS / UTF8 / String / Time / MUI (62 exports) */

namespace {

constexpr NTSTATUS ST_NAME_TOO_LONG_ = (NTSTATUS)0xC0000106;
constexpr NTSTATUS ST_NOT_FOUND_N    = (NTSTATUS)0xC0000225;

#ifdef __x86_64__
static int64_t g_RtlpFreezeTimeBias = 0;
#endif

using tt::KeepLastError;

void *nls_heap_alloc(SIZE_T bytes)
{
    KeepLastError keep;
    static void *gph_s_, *ha_s_;
    auto gph = (HANDLE (WINAPI *)(void))tt_cached_builtin(&gph_s_, "kernel32", "GetProcessHeap");
    auto ha = (void *(WINAPI *)(HANDLE, DWORD, SIZE_T))tt_cached_builtin(&ha_s_, "kernel32", "HeapAlloc");
    return (gph && ha) ? ha(gph(), 0, bytes) : nullptr;
}

void nls_heap_free(void *p)
{
    if (!p) return;
    KeepLastError keep;
    static void *gph_s_, *hf_s_;
    auto gph = (HANDLE (WINAPI *)(void))tt_cached_builtin(&gph_s_, "kernel32", "GetProcessHeap");
    auto hf = (BOOL (WINAPI *)(HANDLE, DWORD, void *))tt_cached_builtin(&hf_s_, "kernel32", "HeapFree");
    if (gph && hf) hf(gph(), 0, p);
}

/* Windows NT/DOS wildcard match (*, ?, <, >, ") */
bool wildcard_match(const WCHAR *expr, size_t elen, const WCHAR *name, size_t nlen, BOOLEAN icase)
{
    return tt_dos_wild_match(expr, elen, name, nlen, icase != 0, false);
}

} // namespace

static WINAPI TT_NOSP NTSTATUS tt_RtlInitStringEx(STRING_ *dst, const char *src)
{
    if (!dst) return ST_INVALID_PARAMETER;
    dst->Length = dst->MaximumLength = 0; dst->Buffer = (char *)src;   /* Windows: an empty string on NAME_TOO_LONG */
    if (!src) return ST_SUCCESS;
    size_t n = 0;
    for (; n < 0xFFFFu; n++) {
        uint8_t c = 0;
        if (!tt_peek_u8(src + n, &c)) return ST_ACCESS_VIOLATION;
        if (!c) break;
    }
    if (n >= 0xFFFFu) return ST_NAME_TOO_LONG_;
    dst->Length = (USHORT)n;
    dst->MaximumLength = (USHORT)(n + 1);
    return ST_SUCCESS;
}

static WINAPI void tt_RtlInitUTF8String(STRING_ *dst, const char *src)
{
    if (!dst) return;
    if (!src) { dst->Length = 0; dst->MaximumLength = 0; dst->Buffer = nullptr; return; }
    size_t n = strnlen(src, 0xFFFEu);
    dst->Length = (USHORT)n;
    dst->MaximumLength = (USHORT)(n + 1);
    dst->Buffer = (char *)src;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlInitUTF8StringEx(STRING_ *dst, const char *src)
{
    return tt_RtlInitStringEx(dst, src);
}

static WINAPI void tt_RtlFreeUTF8String(STRING_ *s)
{
    if (!s) return;
    if (s->Buffer) nls_heap_free(s->Buffer);
    s->Buffer = nullptr;
    s->Length = 0;
    s->MaximumLength = 0;
}

static WINAPI NTSTATUS tt_RtlUTF8StringToUnicodeString(UNICODE_STRING *dst, const STRING_ *src, BOOLEAN alloc_dst)
{
    if (!dst || !src) return ST_INVALID_PARAMETER;
    NTSTATUS pst = ST_SUCCESS;
    STRING_ s = {};
    UNICODE_STRING d = {};
    if (!tt_probe_read_val(src, &s, &pst)) return pst;
    if (!tt_probe_write_range(dst, sizeof(*dst), &pst)) return pst;
    if (!alloc_dst && !tt_probe_read_val(dst, &d, &pst)) return pst;
    if (s.Length && !s.Buffer) return ST_INVALID_PARAMETER;
    if (s.Length && !tt_probe_read_range(s.Buffer, s.Length, &pst)) return pst;

    static void *s_fn;
    auto fn = (NTSTATUS (WINAPI *)(WCHAR *, ULONG, ULONG *, const char *, ULONG))tt_cached_builtin(&s_fn, "ntdll", "RtlUTF8ToUnicodeN");
    if (!fn) return (NTSTATUS)0xC00000BB;
    struct u8_sc_t { ULONG len; char empty[2]; };
    tt::GuestScratch<u8_sc_t> sc;
    if (!sc) return ST_NO_MEMORY;
    const char *sbuf = s.Length ? s.Buffer : sc->empty;
    NTSTATUS st = fn(nullptr, 0, &sc->len, sbuf, s.Length);
    if (st < 0 && st != ST_BUFFER_TOO_SMALL) return st;
    ULONG need = sc->len;
    if (need > 0xFFFDu) return ST_BUFFER_OVERFLOW;
    if (alloc_dst) {
        WCHAR *buf = (WCHAR *)nls_heap_alloc(need + 2u);
        if (!buf) return ST_NO_MEMORY;
        sc->len = 0;
        st = fn(buf, need, &sc->len, sbuf, s.Length);
        if (st < 0) { nls_heap_free(buf); return st; }
        ULONG out = sc->len;
        buf[out / 2] = 0;
        dst->Length = (USHORT)out;
        dst->MaximumLength = (USHORT)(need + 2u);
        dst->Buffer = buf;
        return st;
    }
    if (!d.Buffer || d.MaximumLength < need + 2u) return ST_BUFFER_OVERFLOW;
    if (!tt_probe_write_range(d.Buffer, need + 2u, &pst)) return pst;
    sc->len = 0;
    st = fn(d.Buffer, d.MaximumLength, &sc->len, sbuf, s.Length);
    if (st < 0) return st;
    ULONG out = sc->len;
    dst->Length = (USHORT)out;
    if (out + 2u <= d.MaximumLength) d.Buffer[out / 2] = 0;
    return st;
}

static WINAPI NTSTATUS tt_RtlUnicodeStringToUTF8String(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc_dst)
{
    if (!dst || !src) return ST_INVALID_PARAMETER;
    NTSTATUS pst = ST_SUCCESS;
    UNICODE_STRING s = {};
    STRING_ d = {};
    if (!tt_probe_read_val(src, &s, &pst)) return pst;
    if (!tt_probe_write_range(dst, sizeof(*dst), &pst)) return pst;
    if (!alloc_dst && !tt_probe_read_val(dst, &d, &pst)) return pst;
    if (s.Length && !s.Buffer) return ST_INVALID_PARAMETER;
    if (s.Length && !tt_probe_read_range(s.Buffer, s.Length, &pst)) return pst;

    static void *s_fn;
    auto fn = (NTSTATUS (WINAPI *)(char *, ULONG, ULONG *, const WCHAR *, ULONG))tt_cached_builtin(&s_fn, "ntdll", "RtlUnicodeToUTF8N");
    if (!fn) return (NTSTATUS)0xC00000BB;
    struct u16_sc_t { ULONG len; WCHAR empty[2]; };
    tt::GuestScratch<u16_sc_t> sc;
    if (!sc) return ST_NO_MEMORY;
    const WCHAR *sbuf = s.Length ? s.Buffer : sc->empty;
    NTSTATUS st = fn(nullptr, 0, &sc->len, sbuf, s.Length);
    if (st < 0 && st != ST_BUFFER_TOO_SMALL) return st;
    ULONG need = sc->len;
    if (need > 0xFFFEu) return ST_BUFFER_OVERFLOW;
    if (alloc_dst) {
        char *buf = (char *)nls_heap_alloc(need + 1u);
        if (!buf) return ST_NO_MEMORY;
        sc->len = 0;
        st = fn(buf, need, &sc->len, sbuf, s.Length);
        if (st < 0) { nls_heap_free(buf); return st; }
        ULONG out = sc->len;
        buf[out] = 0;
        dst->Length = (USHORT)out;
        dst->MaximumLength = (USHORT)(need + 1u);
        dst->Buffer = buf;
        return st;
    }
    if (!d.Buffer || d.MaximumLength < need + 1u) return ST_BUFFER_OVERFLOW;
    if (!tt_probe_write_range(d.Buffer, need + 1u, &pst)) return pst;
    sc->len = 0;
    st = fn(d.Buffer, d.MaximumLength, &sc->len, sbuf, s.Length);
    if (st < 0) return st;
    ULONG out = sc->len;
    dst->Length = (USHORT)out;
    if (out + 1u <= d.MaximumLength) d.Buffer[out] = 0;
    return st;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlDoesNameContainWildCards(const UNICODE_STRING *expr)
{
    NTSTATUS pst = ST_SUCCESS;
    UNICODE_STRING e = {};
    if (!expr || !tt_probe_read_val(expr, &e, &pst) || !e.Buffer || !e.Length) return FALSE;
    if (!tt_probe_read_range(e.Buffer, e.Length & ~1u, &pst)) return FALSE;
    size_t n = e.Length / 2;
    for (size_t i = 0; i < n; i++) {
        WCHAR c = e.Buffer[i];
        if (c == u'*' || c == u'?' || c == u'<' || c == u'>' || c == u'"') return TRUE;
    }
    return FALSE;
}

static WINAPI BOOLEAN rtl_name_in_expr_impl(const UNICODE_STRING *expr, const UNICODE_STRING *name,
                                     BOOLEAN ignore_case, const WCHAR *upcase_table, bool upcase_expr)
{
    NTSTATUS pst = ST_SUCCESS;
    UNICODE_STRING e = {}, nm = {};
    if (!expr || !name) return FALSE;
    if (!tt_probe_read_val(expr, &e, &pst) || !tt_probe_read_val(name, &nm, &pst)) return FALSE;
    if (e.Length && (!e.Buffer || !tt_probe_read_range(e.Buffer, e.Length & ~1u, &pst))) return FALSE;
    if (nm.Length && (!nm.Buffer || !tt_probe_read_range(nm.Buffer, nm.Length & ~1u, &pst))) return FALSE;
    size_t elen = e.Length / 2, nlen = nm.Length / 2;
    if (!ignore_case || upcase_expr) {
        (void)upcase_table;
        return wildcard_match(e.Buffer, elen, nm.Buffer, nlen, ignore_case) ? TRUE : FALSE;
    }
    /* Win11 RtlIsNameInExpression(IgnoreCase=TRUE) requires Expression to be already upcased
     * and only upcases Name (S123-NFP-10). */
    WCHAR stack_up[256];
    std::vector<WCHAR> heap_up;
    WCHAR *up = stack_up;
    if (nlen > 256) {
        heap_up.resize(nlen);
        up = heap_up.data();
    }
    if (upcase_table && !tt_probe_read_range(upcase_table, 65536u * sizeof(WCHAR), &pst))
        return FALSE;
    for (size_t i = 0; i < nlen; i++)
        up[i] = upcase_table ? upcase_table[nm.Buffer[i]] : tt_upcase16_hot(nm.Buffer[i]);
    return wildcard_match(e.Buffer, elen, up, nlen, FALSE) ? TRUE : FALSE;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlIsNameInExpression(const UNICODE_STRING *expr, const UNICODE_STRING *name,
                                               BOOLEAN ignore_case, const WCHAR *upcase_table)
{
    return rtl_name_in_expr_impl(expr, name, ignore_case, upcase_table, false);
}

static WINAPI TT_NOSP BOOLEAN tt_RtlIsNameInUnUpcasedExpression(const UNICODE_STRING *expr, const UNICODE_STRING *name,
                                                        BOOLEAN ignore_case, const WCHAR *upcase_table)
{
    return rtl_name_in_expr_impl(expr, name, ignore_case, upcase_table, true);
}

static inline WCHAR upcase_if(WCHAR c, BOOLEAN icase) { return icase ? tt_upcase16(c) : c; }

static WINAPI WCHAR *tt_RtlFindUnicodeSubstring(const UNICODE_STRING *full, const UNICODE_STRING *sub, BOOLEAN icase)
{
    if (!full || !sub || !full->Buffer) return nullptr;
    size_t fl = full->Length / 2, sl = sub->Length / 2;
    if (sl == 0) return full->Buffer;
    if (!sub->Buffer || sl > fl) return nullptr;
    for (size_t i = 0; i <= fl - sl; i++) {
        size_t j = 0;
        for (; j < sl; j++) {
            if (upcase_if(full->Buffer[i + j], icase) != upcase_if(sub->Buffer[j], icase)) break;
        }
        if (j == sl) return full->Buffer + i;
    }
    return nullptr;
}

static WINAPI LONG tt_RtlCompareAltitudes(const UNICODE_STRING *a1, const UNICODE_STRING *a2)
{
    if (!a1 || !a2) return 0;
    auto parse_alt = [](const UNICODE_STRING *u, uint64_t &intp, std::u16string &frac) -> bool {
        if (!u->Buffer || !u->Length) return false;
        size_t n = u->Length / 2, i = 0;
        intp = 0; frac.clear();
        while (i < n && u->Buffer[i] >= u'0' && u->Buffer[i] <= u'9') {
            intp = intp * 10 + (uint64_t)(u->Buffer[i] - u'0');
            i++;
        }
        if (i < n && u->Buffer[i] == u'.') {
            i++;
            while (i < n && u->Buffer[i] >= u'0' && u->Buffer[i] <= u'9') frac.push_back(u->Buffer[i++]);
            while (!frac.empty() && frac.back() == u'0') frac.pop_back();
        }
        return i == n;
    };
    uint64_t i1 = 0, i2 = 0;
    std::u16string f1, f2;
    if (!parse_alt(a1, i1, f1) || !parse_alt(a2, i2, f2)) return 0;
    if (i1 != i2) return (i1 < i2) ? -1 : 1;
    return (f1 < f2) ? -1 : (f1 > f2 ? 1 : 0);
}

template <typename T>
static inline __attribute__((always_inline)) bool nls_peek_val(const T *p, T *out, NTSTATUS *st)
{
    if (!tt_probe_read_range(p, sizeof(T), st)) return false;
    if (!tt_peek_copy(out, p, sizeof(T))) { if (st) *st = ST_ACCESS_VIOLATION; return false; }
    return true;
}

template <typename T>
static inline __attribute__((always_inline)) bool nls_poke_val(T *p, const T &v, NTSTATUS *st)
{
    if (!tt_probe_write_range(p, sizeof(T), st)) return false;
    if (!tt_poke_copy(p, &v, sizeof(T))) { if (st) *st = ST_ACCESS_VIOLATION; return false; }
    return true;
}

static WINAPI NTSTATUS tt_RtlCanonicalizeDomainName(UNICODE_STRING *dst, const UNICODE_STRING *src, ULONG flags)
{
    (void)flags;
    if (!dst || !src) return ST_INVALID_PARAMETER;
    NTSTATUS pst = ST_SUCCESS;
    UNICODE_STRING s_in = {};
    if (!nls_peek_val(src, &s_in, &pst) || !tt_probe_write_range(dst, sizeof(*dst), &pst)) return pst;
    if (s_in.Length && (!s_in.Buffer || !tt_probe_read_range(s_in.Buffer, s_in.Length, &pst)))
        return s_in.Buffer ? pst : ST_INVALID_PARAMETER;
    size_t nchars = s_in.Length / 2;
    std::u16string s;
    if (nchars) {
        s.resize(nchars);
        if (!tt_peek_copy(&s[0], s_in.Buffer, nchars * 2)) return ST_ACCESS_VIOLATION;
    }
    while (!s.empty() && s.back() == u'.') s.pop_back();
    for (auto &c : s) if (c >= u'A' && c <= u'Z') c += 32;
    size_t bytes = (s.size() + 1) * 2;
    if (bytes > 0xFFFEu) return ST_NAME_TOO_LONG_;
    WCHAR *buf = (WCHAR *)nls_heap_alloc(bytes);
    if (!buf) return ST_NO_MEMORY;
    if (!s.empty()) memcpy(buf, s.data(), s.size() * 2);
    buf[s.size()] = 0;
    UNICODE_STRING out_u = {};
    out_u.Length = (USHORT)(s.size() * 2);
    out_u.MaximumLength = (USHORT)bytes;
    out_u.Buffer = buf;
    if (!tt_poke_copy(dst, &out_u, sizeof(out_u))) { nls_heap_free(buf); return ST_ACCESS_VIOLATION; }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlStringFromGUIDEx(const void *guid, UNICODE_STRING *out, BOOLEAN alloc)
{
    if (!guid || !out) return ST_INVALID_PARAMETER;
    NTSTATUS st = ST_SUCCESS;
    uint8_t g[16];
    if (!tt_probe_read_range(guid, sizeof(g), &st) || !tt_peek_copy(g, guid, sizeof(g)))
        return st ? st : ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(out, sizeof(*out), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    uint32_t d1 = 0; uint16_t d2 = 0, d3 = 0;
    memcpy(&d1, g, 4); memcpy(&d2, g + 4, 2); memcpy(&d3, g + 6, 2);
    char tmp[64];
    int n = snprintf(tmp, sizeof tmp, "{%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x}",
                     d1, d2, d3, g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]);
    if (n < 0 || n >= (int)sizeof(tmp)) return ST_INVALID_PARAMETER;
    WCHAR wtmp[64];
    for (int i = 0; i <= n; i++) wtmp[i] = (WCHAR)(unsigned char)tmp[i];
    size_t bytes = (size_t)(n + 1) * 2;
    if (alloc) {
        WCHAR *buf = (WCHAR *)nls_heap_alloc(bytes);
        if (!buf) return ST_NO_MEMORY;
        memcpy(buf, wtmp, bytes);
        UNICODE_STRING out_u = {};
        out_u.Length = (USHORT)(n * 2);
        out_u.MaximumLength = (USHORT)bytes;
        out_u.Buffer = buf;
        if (!tt_poke_copy(out, &out_u, sizeof(out_u))) { nls_heap_free(buf); return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    UNICODE_STRING pu = {};
    if (!nls_peek_val(out, &pu, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (pu.MaximumLength < bytes) return ST_BUFFER_TOO_SMALL;
    if (pu.Buffer) {
        if (!tt_probe_write_range(pu.Buffer, bytes, &st)) return st ? st : ST_ACCESS_VIOLATION;
        if (!tt_poke_copy(pu.Buffer, wtmp, bytes)) return ST_ACCESS_VIOLATION;
    }
    USHORT new_len = (USHORT)(n * 2);
    if (!tt_poke_copy(&out->Length, &new_len, sizeof(new_len))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlLengthSidAsUnicodeString(const void *sid, ULONG *len_bytes)
{
    if (!sid || !len_bytes) return ST_INVALID_PARAMETER;
    DWORD err = 0;
    std::vector<BYTE> copy;
    if (!tt_sid_probe_copy(sid, copy, &err))
        return err == 998u /* ERROR_NOACCESS */ ? ST_ACCESS_VIOLATION : (NTSTATUS)0xC0000078 /* STATUS_INVALID_SID */;
    NTSTATUS st = ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(len_bytes, sizeof *len_bytes, &st)) return st;
    char tmp[256];
    int n = tt_sid_format_a(copy.data(), tmp, sizeof tmp);
    if (n < 0) return (NTSTATUS)0xC0000078;
    ULONG v = (ULONG)(n * 2);
    if (!tt_poke_copy(len_bytes, &v, sizeof(v))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlGetIntegerAtom(const WCHAR *name, USHORT *atom)
{
    if (!name) return FALSE;
    NTSTATUS st = ST_SUCCESS;
    uintptr_t raw = (uintptr_t)name;
    if ((raw >> 16) == 0) {
        if (raw == 0 || raw >= 0xC000u) return FALSE;
        if (atom && !nls_poke_val(atom, (USHORT)raw, &st)) return FALSE;
        return TRUE;
    }
    WCHAR ch = 0;
    if (!nls_peek_val(name, &ch, &st) || ch != u'#') return FALSE;
    uint32_t v = 0;
    const WCHAR *p = name + 1;
    if (!nls_peek_val(p, &ch, &st) || !ch) return FALSE;
    while (ch) {
        if (ch < u'0' || ch > u'9') return FALSE;
        v = v * 10u + (uint32_t)(ch - u'0');
        if (v >= 0xC000u) return FALSE;
        p++;
        if (!nls_peek_val(p, &ch, &st)) return FALSE;
    }
    if (v == 0) return FALSE;
    if (atom && !nls_poke_val(atom, (USHORT)v, &st)) return FALSE;
    return TRUE;
}

static WINAPI __attribute__((noinline, cold)) const WCHAR *rtl_get_nt_sysroot_slow(void)
{
    if (tt_kuser_page()) return (const WCHAR *)(uintptr_t)0x7FFE0030u;
    static const WCHAR kSysRoot[] = { 'C',':','\\','W','i','n','d','o','w','s',0 };
    return kSysRoot;
}
static WINAPI TT_NOSP const WCHAR *tt_RtlGetNtSystemRoot(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_kuser_mapped, __ATOMIC_ACQUIRE), 1))
        return (const WCHAR *)(uintptr_t)0x7FFE0030u;
    return rtl_get_nt_sysroot_slow();
}

static WINAPI NTSTATUS tt_RtlReplaceSystemDirectoryInPath(UNICODE_STRING *path, USHORT machine, USHORT target_machine,
                                                         ULONG include_sep)
{
    NTSTATUS pst = ST_SUCCESS;
    if (!path) return ST_INVALID_PARAMETER;
    UNICODE_STRING u{};
    if (!tt_probe_read_val(path, &u, &pst)) return pst;

    /* Win11 26100 RtlReplaceSystemDirectoryInPath(Destination, Machine, TargetMachine, IncludePathSeparator):
     * Machine selects the source directory to match; TargetMachine selects the replacement directory. */
    static const WCHAR kSys32[] = { 'S','y','s','t','e','m','3','2',0 };
    static const WCHAR kSysWow[] = { 'S','y','s','W','O','W','6','4',0 };
    static const WCHAR kSysArm[] = { 'S','y','s','A','r','m','3','2',0 };
    auto machine_dir = [](USHORT m) -> const WCHAR * {
        switch (m) {
        case 0x014Cu /* IMAGE_FILE_MACHINE_I386 */:        return kSysWow;
        case 0x01C4u /* IMAGE_FILE_MACHINE_ARMNT */:       return kSysArm;
        case 0x8664u /* IMAGE_FILE_MACHINE_AMD64 */:
        case 0xAA64u /* IMAGE_FILE_MACHINE_ARM64 */:
        case 0x0001u /* IMAGE_FILE_MACHINE_TARGET_HOST */:
        case 0x0000u /* IMAGE_FILE_MACHINE_UNKNOWN */:     return kSys32;
        default:                                           return nullptr;
        }
    };
    const WCHAR *src_dir = machine_dir(machine);
    const WCHAR *rep = machine_dir(target_machine);
    if (!src_dir || !rep || src_dir == rep) return ST_SUCCESS;

    auto is_sep = [](WCHAR c) { return c == u'\\' || c == u'/'; };
    const WCHAR *sroot = tt_RtlGetNtSystemRoot();
    size_t sr_len = 0;
    while (sroot[sr_len] && sr_len < 260) sr_len++;
    while (sr_len > 0 && is_sep(sroot[sr_len - 1])) sr_len--;

    constexpr size_t old_len = 8, rep_len = 8;
    bool req_sep = (include_sep & 0xFFu) != 0;
    size_t min_chars = 12u + old_len + (req_sep ? 1u : 0u);
    if (sr_len > 0 && sr_len + 1u + old_len + (req_sep ? 1u : 0u) < min_chars)
        min_chars = sr_len + 1u + old_len + (req_sep ? 1u : 0u);

    /* Win11 26100 returns STATUS_SUCCESS without touching Buffer when Length cannot hold a system-dir prefix. */
    if ((size_t)u.Length < min_chars * sizeof(WCHAR)) return ST_SUCCESS;
    if (!u.Buffer) return ST_INVALID_PARAMETER;

    size_t n = u.Length / 2u;
    if (!tt_probe_read_range(u.Buffer, n * sizeof(WCHAR), &pst)) return pst;
    NlsScratch<WCHAR, 260> cur;
    if (!cur.alloc(n)) return ST_NO_MEMORY;
    if (!tt_peek_copy(cur.ptr, u.Buffer, n * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;

    auto ieq_at = [&](size_t pos, const WCHAR *lit, size_t len) -> bool {
        if (pos > n || len > n - pos) return false;
        for (size_t i = 0; i < len; i++) {
            WCHAR a = cur.ptr[pos + i], b = lit[i];
            if (is_sep(a) && is_sep(b)) continue;
            if (upcase_w(a) != upcase_w(b)) return false;
        }
        return true;
    };

    /* Match prefix before the system subdirectory:
     *   \??\<SystemRoot>\   or \\?\<SystemRoot>\  or <SystemRoot>\  or \SystemRoot\ */
    size_t dir_pos = (size_t)-1;
    static const WCHAR kNtPref[] = { '\\','?','?','\\',0 };
    static const WCHAR kDosPref[] = { '\\','\\','?','\\',0 };
    static const WCHAR kSymRoot[] = { '\\','S','y','s','t','e','m','R','o','o','t',0 };
    if (ieq_at(0, kSymRoot, 11) && n > 11 && is_sep(cur.ptr[11])) {
        dir_pos = 12;
    } else {
        size_t base = 0;
        if (ieq_at(0, kNtPref, 4) || ieq_at(0, kDosPref, 4)) base = 4;
        if (sr_len > 0 && ieq_at(base, sroot, sr_len) && base < n && sr_len < n - base && is_sep(cur.ptr[base + sr_len]))
            dir_pos = base + sr_len + 1;
    }
    if (dir_pos == (size_t)-1) return ST_SUCCESS;

    /* Match only Machine's system directory component at component boundary */
    if (!ieq_at(dir_pos, src_dir, old_len)) return ST_SUCCESS;
    if (req_sep) {
        if (dir_pos >= n || old_len >= n - dir_pos || !is_sep(cur.ptr[dir_pos + old_len])) return ST_SUCCESS;
    } else {
        if (dir_pos < n && old_len < n - dir_pos && !is_sep(cur.ptr[dir_pos + old_len])) return ST_SUCCESS;
    }

    size_t tail_len = n - (dir_pos + old_len);
    size_t new_chars = dir_pos + rep_len + tail_len;
    if (new_chars > 0x7FFFu) return ST_BUFFER_TOO_SMALL;
    USHORT new_bytes = (USHORT)(new_chars * 2u);
    if (new_bytes > u.MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(path, sizeof u, &pst)) return pst;
    if (!tt_probe_write_range(u.Buffer, new_bytes, &pst)) return pst;

    if (rep_len != old_len && tail_len &&
        !tt_poke_copy(u.Buffer + dir_pos + rep_len, cur.ptr + dir_pos + old_len, tail_len * sizeof(WCHAR)))
        return ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(u.Buffer + dir_pos, rep, rep_len * sizeof(WCHAR)))
        return ST_ACCESS_VIOLATION;
    if ((size_t)new_bytes + 2u <= u.MaximumLength && tt_probe_write_range(u.Buffer + new_chars, 2, &pst)) {
        WCHAR nul = 0;
        (void)tt_poke_copy(u.Buffer + new_chars, &nul, sizeof nul);
    }
    u.Length = new_bytes;
    if (!tt_poke_copy(path, &u, sizeof u)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlDosLongPathNameToNtPathName_U_WithStatus(const WCHAR *dos_name, UNICODE_STRING *nt_name,
                                                                      WCHAR **file_part, void *rel_name)
{
    static void *s_fn;
    auto fn = (NTSTATUS (WINAPI *)(const WCHAR *, UNICODE_STRING *, WCHAR **, void *))
        tt_cached_builtin(&s_fn, "ntdll", "RtlDosPathNameToNtPathName_U_WithStatus");
    return fn ? fn(dos_name, nt_name, file_part, rel_name) : ST_INVALID_PARAMETER;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlDosLongPathNameToRelativeNtPathName_U_WithStatus(const WCHAR *dos_name, UNICODE_STRING *nt_name,
                                                                              WCHAR **file_part, void *rel_name)
{
    static void *s_fn;
    auto fn = (NTSTATUS (WINAPI *)(const WCHAR *, UNICODE_STRING *, WCHAR **, void *))
        tt_cached_builtin(&s_fn, "ntdll", "RtlDosPathNameToRelativeNtPathName_U_WithStatus");
    return fn ? fn(dos_name, nt_name, file_part, rel_name) : ST_INVALID_PARAMETER;
}

static WINAPI NTSTATUS tt_RtlGetFullPathName_UstrEx(const UNICODE_STRING *file_name, UNICODE_STRING *static_str,
                                                    UNICODE_STRING *dyn_str, UNICODE_STRING **used_str,
                                                    SIZE_T *file_part_prefix_chars, BOOLEAN *name_invalid,
                                                    ULONG *path_type, SIZE_T *bytes_required)
{
    constexpr NTSTATUS ST_OBJECT_NAME_INVALID_ = (NTSTATUS)0xC0000033;
    NTSTATUS pst = ST_SUCCESS;
    UNICODE_STRING fn_in = {};
    if (!file_name || !tt_probe_read_val(file_name, &fn_in, &pst)) return file_name ? pst : ST_INVALID_PARAMETER;
    if (!fn_in.Buffer) return ST_INVALID_PARAMETER;
    if (fn_in.Length && !tt_probe_read_range(fn_in.Buffer, fn_in.Length, &pst)) return pst;
    if (name_invalid && !tt_probe_write_range(name_invalid, sizeof(*name_invalid), &pst)) return pst;
    if (path_type && !tt_probe_write_range(path_type, sizeof(*path_type), &pst)) return pst;
    if (bytes_required && !tt_probe_write_range(bytes_required, sizeof(*bytes_required), &pst)) return pst;
    if (file_part_prefix_chars && !tt_probe_write_range(file_part_prefix_chars, sizeof(*file_part_prefix_chars), &pst)) return pst;
    if (used_str && !tt_probe_write_range(used_str, sizeof(*used_str), &pst)) return pst;

    if (fn_in.Length < 2u) {
        if (name_invalid && !tt_probe_write_val(name_invalid, (BOOLEAN)TRUE, &pst)) return pst;
        return ST_OBJECT_NAME_INVALID_;
    }
    size_t wlen = fn_in.Length / 2u;
    std::vector<WCHAR> in;
    if (!tt::try_vec_grow(in, wlen + 1u)) return ST_NO_MEMORY;
    in.resize(wlen + 1u);
    if (!tt_peek_copy(in.data(), fn_in.Buffer, wlen * sizeof(WCHAR))) return ST_ACCESS_VIOLATION;
    in[wlen] = 0;

    std::vector<WCHAR> tmp;
    if (!tt::try_vec_grow(tmp, 1024u)) return ST_NO_MEMORY;
    tmp.resize(1024u);
    WCHAR *fp = nullptr;
    static void *s_fn;
    auto fn = (ULONG (WINAPI *)(const WCHAR *, ULONG, WCHAR *, WCHAR **))
        tt_cached_builtin(&s_fn, "ntdll", "RtlGetFullPathName_U");
    ULONG bytes = fn ? fn(in.data(), (ULONG)(tmp.size() * sizeof(WCHAR)), tmp.data(), &fp) : 0;
    if (fn && bytes + 2u > tmp.size() * sizeof(WCHAR)) {
        if (bytes > 0xFFFCu) return ST_NAME_TOO_LONG_;
        size_t want_w = (bytes / 2u) + 2u;
        if (!tt::try_vec_grow(tmp, want_w)) return ST_NO_MEMORY;
        tmp.resize(want_w);
        fp = nullptr;
        bytes = fn(in.data(), (ULONG)(tmp.size() * sizeof(WCHAR)), tmp.data(), &fp);
    }
    if (bytes == 0) {
        if (name_invalid && !tt_probe_write_val(name_invalid, (BOOLEAN)TRUE, &pst)) return pst;
        return ST_OBJECT_NAME_INVALID_;
    }
    if (bytes > 0xFFFCu) return ST_NAME_TOO_LONG_;
    if (bytes + 2u > tmp.size() * sizeof(WCHAR)) return ST_BUFFER_TOO_SMALL;
    if (name_invalid && !tt_probe_write_val(name_invalid, (BOOLEAN)FALSE, &pst)) return pst;
    if (path_type && !tt_probe_write_val(path_type, (ULONG)0, &pst)) return pst;
    if (bytes_required && !tt_probe_write_val(bytes_required, (SIZE_T)(bytes + 2u), &pst)) return pst;
    SIZE_T fpp = (fp && fp >= tmp.data()) ? (SIZE_T)(fp - tmp.data()) : 0;
    if (file_part_prefix_chars && !tt_probe_write_val(file_part_prefix_chars, fpp, &pst)) return pst;
    if (static_str) {
        UNICODE_STRING ss = {};
        if (!tt_probe_read_val(static_str, &ss, &pst) || !tt_probe_write_range(static_str, sizeof(*static_str), &pst)) return pst;
        if (ss.Buffer && ss.MaximumLength >= bytes + 2) {
            if (!tt_probe_write_range(ss.Buffer, bytes + 2, &pst)) return pst;
            if (!tt_poke_copy(ss.Buffer, tmp.data(), bytes + 2)) return ST_ACCESS_VIOLATION;
            USHORT new_len = (USHORT)bytes;
            if (!tt_poke_copy(&static_str->Length, &new_len, sizeof(new_len))) return ST_ACCESS_VIOLATION;
            if (used_str && !tt_poke_copy(used_str, &static_str, sizeof(static_str))) return ST_ACCESS_VIOLATION;
            return ST_SUCCESS;
        }
    }
    if (dyn_str) {
        if (!tt_probe_write_range(dyn_str, sizeof(*dyn_str), &pst)) return pst;
        WCHAR *buf = (WCHAR *)nls_heap_alloc(bytes + 2);
        if (!buf) return ST_NO_MEMORY;
        memcpy(buf, tmp.data(), bytes + 2);
        UNICODE_STRING ds = {};
        ds.Length = (USHORT)bytes;
        ds.MaximumLength = (USHORT)(bytes + 2);
        ds.Buffer = buf;
        if (!tt_poke_copy(dyn_str, &ds, sizeof(ds))) {
            nls_heap_free(buf);
            return ST_ACCESS_VIOLATION;
        }
        if (used_str && !tt_poke_copy(used_str, &dyn_str, sizeof(dyn_str))) {
            UNICODE_STRING empty = {};
            (void)tt_poke_copy(dyn_str, &empty, sizeof(empty));
            nls_heap_free(buf);
            return ST_ACCESS_VIOLATION;
        }
        return ST_SUCCESS;
    }
    return ST_BUFFER_TOO_SMALL;
}

static WINAPI NTSTATUS tt_RtlLoadString(HMODULE mod, ULONG id, const WCHAR *lang, ULONG flags,
                                        const WCHAR **str_out, USHORT *len_out, WCHAR *buf, ULONG *buf_len)
{
    (void)lang; (void)flags;
    NTSTATUS pst = 0;
    if (!mod || !str_out) return ST_INVALID_PARAMETER;
    if (!tt_probe_write_range(str_out, sizeof(*str_out), &pst)) return pst;
    if (len_out && !tt_probe_write_range(len_out, sizeof(*len_out), &pst)) return pst;
    ULONG cap = 0;
    if (buf_len) {
        if (!tt_probe_read_val(buf_len, &cap, &pst) || !tt_probe_write_range(buf_len, sizeof(*buf_len), &pst))
            return pst;
    }
    if (buf) {
        if (!buf_len) return ST_INVALID_PARAMETER;
        size_t buf_bytes = 0;
        if (cap > 0 && (__builtin_mul_overflow((size_t)cap, sizeof(WCHAR), &buf_bytes) ||
                        !tt_probe_write_range(buf, buf_bytes, &pst)))
            return pst ? pst : ST_INVALID_PARAMETER;
    }
    const WCHAR *null_s = nullptr;
    if (!tt_poke_copy(str_out, &null_s, sizeof null_s)) return ST_ACCESS_VIOLATION;
    USHORT zero_len = 0;
    if (len_out && !tt_poke_copy(len_out, &zero_len, sizeof zero_len)) return ST_ACCESS_VIOLATION;
    static void *find_s_, *acc_s_;
    auto pFind = (NTSTATUS (WINAPI *)(HMODULE, const ULONG_PTR *, ULONG, void **))tt_cached_builtin(&find_s_, "ntdll", "LdrFindResource_U");
    auto pAcc = (NTSTATUS (WINAPI *)(HMODULE, const void *, void **, ULONG *))tt_cached_builtin(&acc_s_, "ntdll", "LdrAccessResource");
    if (!pFind || !pAcc) return ST_NOT_FOUND_N;
    struct load_str_sc_t { ULONG_PTR path[3]; void *entry; void *data; ULONG size; };
    tt::GuestScratch<load_str_sc_t> sc;
    if (!sc) return ST_NO_MEMORY;
    sc->path[0] = 6 /* RT_STRING */;
    sc->path[1] = (id >> 4) + 1u;
    sc->path[2] = 0;
    NTSTATUS st = pFind(mod, sc->path, 3, &sc->entry);
    if (st) return st;
    st = pAcc(mod, sc->entry, &sc->data, &sc->size);
    if (st || !sc->data || sc->size < 2 || !tt_mem_readable(sc->data, sc->size)) return st ? st : ST_NOT_FOUND_N;
    const WCHAR *p = (const WCHAR *)sc->data;
    const WCHAR *end = p + (sc->size / 2);
    auto copy_wchars = [](WCHAR *dst, const WCHAR *src, ULONG count) -> bool {
        WCHAR tmp[256];
        ULONG done = 0;
        while (done < count) {
            ULONG n = count - done > 256u ? 256u : (count - done);
            if (!tt_peek_copy(tmp, src + done, (size_t)n * sizeof(WCHAR)) ||
                !tt_poke_copy(dst + done, tmp, (size_t)n * sizeof(WCHAR)))
                return false;
            done += n;
        }
        return true;
    };
    ULONG idx = id & 15u;
    for (ULONG i = 0; i <= idx; i++) {
        if (p >= end) return ST_NOT_FOUND_N;
        USHORT slen = 0;
        if (!tt_peek_copy(&slen, p, sizeof slen)) return ST_ACCESS_VIOLATION;
        p++;
        if ((size_t)(end - p) < (size_t)slen) return ST_NOT_FOUND_N;
        if (i == idx) {
            if (!tt_poke_copy(str_out, &p, sizeof p)) return ST_ACCESS_VIOLATION;
            if (len_out && !tt_poke_copy(len_out, &slen, sizeof slen)) return ST_ACCESS_VIOLATION;
            if (buf && buf_len) {
                WCHAR nul = 0;
                if (cap < (ULONG)slen + 1u) {
                    if (cap > 0) {
                        ULONG copy = cap - 1u;
                        if (copy && !copy_wchars(buf, p, copy)) return ST_ACCESS_VIOLATION;
                        if (!tt_poke_copy(buf + copy, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
                    }
                    ULONG need = (ULONG)slen + 1u;
                    if (!tt_poke_copy(buf_len, &need, sizeof need)) return ST_ACCESS_VIOLATION;
                    return ST_BUFFER_TOO_SMALL;
                }
                if (slen && !copy_wchars(buf, p, slen)) return ST_ACCESS_VIOLATION;
                if (!tt_poke_copy(buf + slen, &nul, sizeof nul)) return ST_ACCESS_VIOLATION;
                ULONG out_n = slen;
                if (!tt_poke_copy(buf_len, &out_n, sizeof out_n)) return ST_ACCESS_VIOLATION;
            }
            return ST_SUCCESS;
        }
        p += slen;
    }
    return ST_NOT_FOUND_N;
}

/* ---- Time / PerfCounter / TimeZone ---- */

static WINAPI TT_NOSP ULONG64 tt_RtlGetInterruptTimePrecise(ULONG64 *perf_counter)
{
    uint64_t qpc = tt_qpc_fast_100ns();
    if (perf_counter) {
        NTSTATUS st = 0;
        (void)tt_probe_write_val(perf_counter, (ULONG64)qpc, &st);
    }
    return qpc + tt_tick_offset_100ns;
}

static WINAPI __attribute__((noinline, cold)) void rtl_clock_sample_slow(uint64_t *qpc, uint64_t *intr, uint64_t *unb)
{
    tt_clock_sample s = tt_clock_sample_now();
    *qpc = s.qpc; *intr = s.intr; *unb = s.unbiased;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetMultiTimePrecise(ULONG64 *ret_buf, ULONG types, ULONG *ret_types)
{
    if (!ret_buf) return ST_INVALID_PARAMETER;
    ULONG out = types & 7u;
    ULONG cnt = ((out & 1u) ? 1u : 0u) + ((out & 2u) ? 1u : 0u) + ((out & 4u) ? 1u : 0u);
    NTSTATUS st = 0;
    if (cnt && !tt_probe_write_range(ret_buf, (size_t)cnt * sizeof(ULONG64), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    if (ret_types && !tt_probe_write_range(ret_types, sizeof(ULONG), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    uint64_t qpc, intr, unb;
    if (__builtin_expect((out & 4u) != 0, 0)) {
        rtl_clock_sample_slow(&qpc, &intr, &unb);
    } else {
        qpc = tt_qpc_fast_100ns();
        intr = qpc + tt_tick_offset_100ns;
        unb = intr;
    }
    const ULONG64 vals[3] = { intr, qpc, unb };
    ULONG64 tmp[3];
    ULONG idx = 0;
    for (ULONG b = 0; b < 3; b++) {
        if (out & (1u << b)) tmp[idx++] = vals[b];
    }
    if (cnt && !tt_poke_copy(ret_buf, tmp, (size_t)cnt * sizeof(ULONG64))) return ST_ACCESS_VIOLATION;
    if (ret_types && !tt_poke_copy(ret_types, &out, sizeof(out))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetSystemTimeAndBias(ULONG64 *sys_time, ULONG64 *bias, ULONG *bias_type)
{
    NTSTATUS st = ST_SUCCESS;
    if (sys_time && !tt_probe_write_range(sys_time, sizeof(*sys_time), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    if (bias && !tt_probe_write_range(bias, sizeof(*bias), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    if (bias_type && !tt_probe_write_range(bias_type, sizeof(*bias_type), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    ULONG64 ft = tt_now_ft100();
    ULONG64 zero64 = 0;
    ULONG zero32 = 0;
    if (sys_time && !tt_poke_copy(sys_time, &ft, sizeof(ft))) return ST_ACCESS_VIOLATION;
    if (bias && !tt_poke_copy(bias, &zero64, sizeof(zero64))) return ST_ACCESS_VIOLATION;
    if (bias_type && !tt_poke_copy(bias_type, &zero32, sizeof(zero32))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlConvertHostPerfCounterToPerfCounter(ULONG64 host_pc, ULONG64 *guest_pc, void *r3, void *r4)
{
    (void)r3; (void)r4;
    if (!guest_pc) return ST_INVALID_PARAMETER;
    NTSTATUS pst = ST_SUCCESS;
    if (!tt_probe_write_val(guest_pc, host_pc, &pst)) return pst;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlSetDynamicTimeZoneInformation(const void *dtzi)
{
    return dtzi ? ST_SUCCESS : ST_INVALID_PARAMETER;
}

static WINAPI NTSTATUS tt_RtlpCheckDynamicTimeZoneInformation(const void *dtzi, ULONG size)
{
    return (dtzi && size >= 172u) ? ST_SUCCESS : ST_INVALID_PARAMETER;
}

static WINAPI TT_NOSP BOOLEAN tt_RtlpTimeFieldsToTime(const void *tf, int64_t *time, void *r3)
{
    (void)r3;
    static void *s_fn;
    auto fn = (BOOLEAN (WINAPI *)(const void *, int64_t *))tt_cached_builtin(&s_fn, "ntdll", "RtlTimeFieldsToTime");
    return fn ? fn(tf, time) : FALSE;
}

static WINAPI TT_NOSP void tt_RtlpTimeToTimeFields(const int64_t *time, void *tf, void *r3)
{
    (void)r3;
    static void *s_fn;
    auto fn = (void (WINAPI *)(const int64_t *, void *))tt_cached_builtin(&s_fn, "ntdll", "RtlTimeToTimeFields");
    if (fn) fn(time, tf);
}

/* ---- Locale / Culture / MUI / Language Lists ---- */

static WINAPI NTSTATUS tt_RtlConvertLCIDToString(ULONG lcid, ULONG base, ULONG pad, WCHAR *out, ULONG out_chars)
{
    if (!out || !out_chars || pad >= 32u) return ST_INVALID_PARAMETER;
    char tmp[32];
    int n = (base == 16) ? snprintf(tmp, sizeof tmp, "%0*X", (int)pad, lcid)
                         : snprintf(tmp, sizeof tmp, "%0*u", (int)pad, lcid);
    if (n < 0 || n >= (int)sizeof(tmp) || (ULONG)n + 1u > out_chars) return ST_BUFFER_TOO_SMALL;
    WCHAR wtmp[32];
    for (int i = 0; i <= n; i++) wtmp[i] = (WCHAR)(unsigned char)tmp[i];
    size_t bytes = (size_t)(n + 1) * sizeof(WCHAR);
    NTSTATUS st = ST_SUCCESS;
    if (!tt_probe_write_range(out, bytes, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(out, wtmp, bytes)) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI BOOLEAN tt_RtlCultureNameToLCID(const UNICODE_STRING *name, ULONG *lcid)
{
    if (!name || !lcid) return FALSE;
    UNICODE_STRING u = {};
    NTSTATUS st = ST_SUCCESS;
    if (!tt_probe_read_val(name, &u, &st) || !u.Buffer) return FALSE;
    if (u.Length && !tt_probe_read_range(u.Buffer, u.Length, &st)) return FALSE;
    size_t chars = u.Length / 2;
    NlsScratch<WCHAR, 256> buf;
    if (!buf.alloc(chars + 1u)) return FALSE;
    if (chars && !tt_peek_copy(buf.ptr, u.Buffer, chars * sizeof(WCHAR))) return FALSE;
    buf.ptr[chars] = 0;
    size_t len = 0;
    while (len < chars && buf.ptr[len] != 0) len++;
    if (len >= 256u) return FALSE;
    DWORD id = 0;
    if (rtl_locale_name_to_lcid_u16(buf.ptr, len, &id, 0) != ST_SUCCESS) return FALSE;
    return tt_probe_write_val(lcid, (ULONG)id, &st) ? TRUE : FALSE;
}

static WINAPI BOOLEAN tt_RtlLCIDToCultureName(ULONG lcid, UNICODE_STRING *name)
{
    return tt_RtlLcidToLocaleName(lcid, name, 2u /* LOCALE_ALLOW_NEUTRAL_NAMES */, FALSE) == ST_SUCCESS ? TRUE : FALSE;
}

static WINAPI NTSTATUS tt_RtlGetParentLocaleName(const WCHAR *locale_name, UNICODE_STRING *parent, ULONG flags, BOOLEAN alloc)
{
    (void)flags;
    if (!locale_name || !parent) return ST_INVALID_PARAMETER;
    NTSTATUS st = ST_SUCCESS;
    WCHAR loc[85];
    size_t loc_len = 0;
    for (; loc_len < 85; loc_len++) {
        WCHAR ch = 0;
        if (!nls_peek_val(locale_name + loc_len, &ch, &st)) return st ? st : ST_ACCESS_VIOLATION;
        if (!ch) break;
        loc[loc_len] = ch;
    }
    size_t dash = (size_t)-1;
    for (size_t i = loc_len; i--;) {
        if (loc[i] == u'-') { dash = i; break; }
    }
    size_t plen = (dash != (size_t)-1) ? dash : 0;
    WCHAR pbuf[86];
    if (plen) memcpy(pbuf, loc, plen * sizeof(WCHAR));
    pbuf[plen] = 0;
    size_t bytes = (plen + 1) * sizeof(WCHAR);
    if (alloc) {
        if (!tt_probe_write_range(parent, sizeof(*parent), &st)) return st ? st : ST_ACCESS_VIOLATION;
        WCHAR *buf = (WCHAR *)nls_heap_alloc(bytes);
        if (!buf) return ST_NO_MEMORY;
        memcpy(buf, pbuf, bytes);
        UNICODE_STRING out_u = {};
        out_u.Length = (USHORT)(plen * 2);
        out_u.MaximumLength = (USHORT)bytes;
        out_u.Buffer = buf;
        if (!tt_poke_copy(parent, &out_u, sizeof(out_u))) { nls_heap_free(buf); return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    UNICODE_STRING pu = {};
    if (!nls_peek_val(parent, &pu, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!pu.Buffer || pu.MaximumLength < bytes) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(parent, sizeof(*parent), &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(pu.Buffer, bytes, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(pu.Buffer, pbuf, bytes)) return ST_ACCESS_VIOLATION;
    USHORT new_len = (USHORT)(plen * 2);
    if (!tt_poke_copy(&parent->Length, &new_len, sizeof(new_len))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

/* the NTSTATUS form of GetFileMUIPath (kernelbase_p3_ext.cpp), which does the lookup; the caller's last error stays */
static WINAPI TT_NOSP NTSTATUS tt_RtlGetFileMUIPath(ULONG flags, const WCHAR *file_path, WCHAR *lang, ULONG *lang_len,
                                            WCHAR *mui_path, ULONG *mui_len, ULONG64 *enumerator)
{
    auto fn = TT_BUILTIN_FN("kernelbase", GetFileMUIPath, BOOL, DWORD, const WCHAR *, WCHAR *, ULONG *, WCHAR *, ULONG *, ULONG64 *);
    if (!fn) return (NTSTATUS)0xC0000002;   /* STATUS_NOT_IMPLEMENTED */
    KeepLastError keep;
    BOOL ok = fn(flags, file_path, lang, lang_len, mui_path, mui_len, enumerator);
    DWORD e = ok ? 0 : (keep.ok ? tt_get_last_error() : ERROR_INVALID_PARAMETER);
    switch (e) {
    case 0: return ST_SUCCESS;
    case ERROR_NO_MORE_FILES: return (NTSTATUS)0x80000006;        /* STATUS_NO_MORE_FILES */
    case ERROR_INSUFFICIENT_BUFFER: return (NTSTATUS)0xC0000023;  /* STATUS_BUFFER_TOO_SMALL */
    case ERROR_NOACCESS: return (NTSTATUS)0xC0000005;             /* STATUS_ACCESS_VIOLATION */
    default: return ST_INVALID_PARAMETER;
    }
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetUILanguageInfo(ULONG flags, const WCHAR *langs, WCHAR *fallback,
                                               ULONG *fallback_chars, ULONG *attrs)
{
    (void)flags; (void)langs; (void)fallback;
    NTSTATUS st = ST_SUCCESS;
    if (fallback_chars && !tt_probe_write_range(fallback_chars, sizeof(*fallback_chars), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    if (attrs && !tt_probe_write_range(attrs, sizeof(*attrs), &st))
        return st ? st : ST_ACCESS_VIOLATION;
    ULONG zero = 0;
    ULONG a = 0x171u; /* recorded for en-US (CONST-174); GetUILanguageInfo gives 0x61 of it */
    if (fallback_chars && !tt_poke_copy(fallback_chars, &zero, sizeof(zero))) return ST_ACCESS_VIOLATION;
    if (attrs && !tt_poke_copy(attrs, &a, sizeof(a))) return ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI TT_NOSP NTSTATUS tt_RtlGetThreadLangIdByIndex(void *teb_lang, USHORT idx, USHORT *lang_id, ULONG flags)
{
    (void)teb_lang; (void)flags;
    if (!lang_id) return ST_INVALID_PARAMETER;
    if (idx > 0) return (NTSTATUS)0x8000001A;
    USHORT id = (USHORT)(tt_nls_lcid(tt_nls_ui()) & 0xFFFFu);
    NTSTATUS st = ST_SUCCESS;
    if (!nls_poke_val(lang_id, id, &st)) return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI void tt_RtlCleanUpTEBLangLists(void) {}
/* RtlSetThreadPreferredUILanguages2 / RtlRestoreThreadPreferredUILanguages: kernel32_ext.cpp */

static WINAPI NTSTATUS tt_RtlpCleanupRegistryKeys(void) { return ST_SUCCESS; }
/* Win11 26100 (S148-RP-04): both RtlpConvertCultureNamesToLCIDs and RtlpConvertLCIDsToCultureNames
 * take (PCUNICODE_STRING in, PUNICODE_STRING out) holding NUL-separated multi-SZ culture names
 * ("en-US\0de-DE\0") <-> 4-hex-digit LCID strings ("0409\00407\0"). Raw non-UNICODE_STRING pointers
 * fail STATUS_INVALID_PARAMETER (0xC000000D) without modifying out. */
static bool validate_us_pair(const UNICODE_STRING *in, UNICODE_STRING *out,
                             UNICODE_STRING *in_snap, UNICODE_STRING *out_snap, NTSTATUS *err)
{
    if (!in || !out) { *err = ST_INVALID_PARAMETER; return false; }
    NTSTATUS st = ST_SUCCESS;
    if (!tt_probe_read_val(in, in_snap, &st)) { *err = st ? st : ST_ACCESS_VIOLATION; return false; }
    if (!tt_probe_read_val(out, out_snap, &st)) { *err = st ? st : ST_ACCESS_VIOLATION; return false; }
    if (in_snap->Length == 0 || (in_snap->Length & 1u) || (in_snap->MaximumLength & 1u) ||
        in_snap->Length > in_snap->MaximumLength || !in_snap->Buffer) {
        *err = ST_INVALID_PARAMETER; return false;
    }
    if ((out_snap->Length & 1u) || (out_snap->MaximumLength & 1u) ||
        out_snap->Length > out_snap->MaximumLength || !out_snap->Buffer || out_snap->MaximumLength == 0) {
        *err = ST_INVALID_PARAMETER; return false;
    }
    if (!tt_probe_write_range(out, sizeof(*out), &st)) { *err = st ? st : ST_ACCESS_VIOLATION; return false; }
    if (!tt_probe_read_range(in_snap->Buffer, in_snap->Length, &st)) { *err = st ? st : ST_ACCESS_VIOLATION; return false; }
    return true;
}

static WINAPI NTSTATUS tt_RtlpConvertCultureNamesToLCIDs(const UNICODE_STRING *names, UNICODE_STRING *lcids)
{
    UNICODE_STRING in_u = {}, out_u = {};
    NTSTATUS st = ST_SUCCESS;
    if (!validate_us_pair(names, lcids, &in_u, &out_u, &st)) return st;

    size_t in_wchars = (size_t)in_u.Length / sizeof(WCHAR);
    NlsScratch<WCHAR, 256> in_buf;
    if (!in_buf.alloc(in_wchars)) return ST_NO_MEMORY;
    if (!tt_peek_copy(in_buf.ptr, in_u.Buffer, in_u.Length)) return ST_ACCESS_VIOLATION;

    std::vector<WCHAR> out_w;
    size_t pos = 0;
    while (pos < in_wchars) {
        if (in_buf.ptr[pos] == 0) break;
        size_t end = pos;
        while (end < in_wchars && in_buf.ptr[end] != 0) end++;
        size_t seg_len = end - pos;
        if (seg_len >= 128u) return ST_INVALID_PARAMETER;
        WCHAR seg[128] = {};
        memcpy(seg, in_buf.ptr + pos, seg_len * sizeof(WCHAR));
        seg[seg_len] = 0;
        DWORD lcid = 0;
        NTSTATUS cvt = rtl_locale_name_to_lcid_u16(seg, seg_len, &lcid, 2u /* LOCALE_ALLOW_NEUTRAL_NAMES */);
        if (cvt != ST_SUCCESS) return cvt;
        char hex[12];
        int hlen = snprintf(hex, sizeof hex, "%04X", (unsigned)(lcid & 0xFFFFu));
        if (hlen < 0) return ST_INVALID_PARAMETER;
        size_t need_out = 0;
        if (__builtin_add_overflow(out_w.size(), (size_t)hlen + 1u, &need_out) ||
            !tt::try_vec_grow(out_w, need_out))
            return ST_NO_MEMORY;
        for (int i = 0; i < hlen; i++) out_w.push_back((WCHAR)(unsigned char)hex[i]);
        out_w.push_back(0);
        pos = end < in_wchars ? end + 1u : end;
    }
    {
        size_t tail = out_w.empty() ? 2u : 1u, need_out = 0;
        if (__builtin_add_overflow(out_w.size(), tail, &need_out) ||
            !tt::try_vec_grow(out_w, need_out))
            return ST_NO_MEMORY;
    }
    if (out_w.empty()) out_w.push_back(0);
    out_w.push_back(0);

    size_t need_bytes = out_w.size() * sizeof(WCHAR);
    if (need_bytes > (size_t)out_u.MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(out_u.Buffer, need_bytes, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(out_u.Buffer, out_w.data(), need_bytes)) return ST_ACCESS_VIOLATION;
    USHORT out_len = (USHORT)need_bytes;
    if (!nls_poke_val(&lcids->Length, out_len, &st)) return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlpConvertLCIDsToCultureNames(const UNICODE_STRING *lcids, UNICODE_STRING *names)
{
    UNICODE_STRING in_u = {}, out_u = {};
    NTSTATUS st = ST_SUCCESS;
    if (!validate_us_pair(lcids, names, &in_u, &out_u, &st)) return st;

    size_t in_wchars = (size_t)in_u.Length / sizeof(WCHAR);
    NlsScratch<WCHAR, 256> in_buf;
    if (!in_buf.alloc(in_wchars)) return ST_NO_MEMORY;
    if (!tt_peek_copy(in_buf.ptr, in_u.Buffer, in_u.Length)) return ST_ACCESS_VIOLATION;

    std::vector<WCHAR> out_w;
    size_t pos = 0;
    while (pos < in_wchars) {
        if (in_buf.ptr[pos] == 0) break;
        size_t end = pos;
        while (end < in_wchars && in_buf.ptr[end] != 0) end++;
        size_t seg_len = end - pos;
        if (seg_len == 0 || seg_len > 8u) return ST_INVALID_PARAMETER;
        DWORD lcid = 0;
        for (size_t i = 0; i < seg_len; i++) {
            WCHAR c = in_buf.ptr[pos + i];
            DWORD d = 0;
            if (c >= u'0' && c <= u'9') d = (DWORD)(c - u'0');
            else if (c >= u'a' && c <= u'f') d = (DWORD)(c - u'a' + 10);
            else if (c >= u'A' && c <= u'F') d = (DWORD)(c - u'A' + 10);
            else return ST_INVALID_PARAMETER;
            lcid = (lcid << 4) | d;
        }
        const WCHAR *loc_name = nullptr;
        size_t nchars = 0;
        NTSTATUS cvt = rtl_lcid_to_locale_name_host(lcid, 2u /* LOCALE_ALLOW_NEUTRAL_NAMES */, &loc_name, &nchars);
        if (cvt != ST_SUCCESS) return cvt;
        size_t need_out = 0;
        if (__builtin_add_overflow(out_w.size(), nchars + 1u, &need_out) ||
            !tt::try_vec_grow(out_w, need_out))
            return ST_NO_MEMORY;
        out_w.insert(out_w.end(), loc_name, loc_name + nchars);
        out_w.push_back(0);
        pos = end < in_wchars ? end + 1u : end;
    }
    {
        size_t tail = out_w.empty() ? 2u : 1u, need_out = 0;
        if (__builtin_add_overflow(out_w.size(), tail, &need_out) ||
            !tt::try_vec_grow(out_w, need_out))
            return ST_NO_MEMORY;
    }
    if (out_w.empty()) out_w.push_back(0);
    out_w.push_back(0);

    size_t need_bytes = out_w.size() * sizeof(WCHAR);
    if (need_bytes > (size_t)out_u.MaximumLength) return ST_BUFFER_TOO_SMALL;
    if (!tt_probe_write_range(out_u.Buffer, need_bytes, &st)) return st ? st : ST_ACCESS_VIOLATION;
    if (!tt_poke_copy(out_u.Buffer, out_w.data(), need_bytes)) return ST_ACCESS_VIOLATION;
    USHORT out_len = (USHORT)need_bytes;
    if (!nls_poke_val(&names->Length, out_len, &st)) return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlpCreateProcessRegistryInfo(void **info)
{
    if (info) {
        void *z = nullptr;
        NTSTATUS st = ST_SUCCESS;
        if (!nls_poke_val(info, z, &st)) return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP void tt_RtlpGetDeviceFamilyInfoEnum(ULONG64 *os_ver, ULONG *dev_family, ULONG *dev_form)
{
    NTSTATUS st = ST_SUCCESS;
    if (os_ver && !tt_probe_write_range(os_ver, sizeof(*os_ver), &st)) return;
    if (dev_family && !tt_probe_write_range(dev_family, sizeof(*dev_family), &st)) return;
    if (dev_form && !tt_probe_write_range(dev_form, sizeof(*dev_form), &st)) return;
    ULONG64 v = ((ULONG64)TT_WIN_MAJOR << 48) | ((ULONG64)TT_WIN_MINOR << 32) | ((ULONG64)TT_WIN_BUILD << 16) | (ULONG64)TT_WIN_UBR;
    ULONG fam = 3; /* DEVICEFAMILYINFOENUM_DESKTOP */
    ULONG form = 0;
    if (os_ver) (void)tt_poke_copy(os_ver, &v, sizeof(v));
    if (dev_family) (void)tt_poke_copy(dev_family, &fam, sizeof(fam));
    if (dev_form) (void)tt_poke_copy(dev_form, &form, sizeof(form));
}
static WINAPI TT_NOSP NTSTATUS tt_RtlpGetLCIDFromLangInfoNode(const void *node, ULONG *lcid, void *r)
{
    (void)node; (void)r;
    if (!lcid) return ST_INVALID_PARAMETER;
    ULONG v = tt_nls_lcid(tt_nls_ui());
    NTSTATUS st = ST_SUCCESS;
    if (!nls_poke_val(lcid, v, &st)) return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlpGetNameFromLangInfoNode(const void *node, const WCHAR *tbl, UNICODE_STRING *name)
{
    (void)node; (void)tbl;
    return tt_RtlLcidToLocaleName(tt_nls_lcid(tt_nls_ui()), name, 0, FALSE);
}
static WINAPI NTSTATUS tt_RtlpGetSystemDefaultUILanguage(USHORT *lang, BOOLEAN machine)
{
    (void)machine;
    return tt_RtlpQueryDefaultUILanguage(lang, TRUE);
}
static WINAPI TT_NOSP NTSTATUS tt_RtlpGetUserOrMachineUILanguage4NLS(BOOLEAN machine, ULONG flags, ULONG *lang)
{
    (void)machine; (void)flags;
    if (!lang) return ST_INVALID_PARAMETER;
    ULONG v = tt_nls_lcid(tt_nls_ui());
    NTSTATUS st = ST_SUCCESS;
    if (!nls_poke_val(lang, v, &st)) return st ? st : ST_ACCESS_VIOLATION;
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlpInitializeLangRegistryInfo(void **info)
{
    if (info) {
        void *z = nullptr;
        NTSTATUS st = ST_SUCCESS;
        if (!nls_poke_val(info, z, &st)) return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP BOOLEAN tt_RtlpIsQualifiedLanguage(const void *reg, const WCHAR *lang, BOOLEAN *qualified)
{
    (void)reg;
    NTSTATUS st = ST_SUCCESS;
    WCHAR c0 = 0;
    if (lang && !nls_peek_val(lang, &c0, &st)) return FALSE;
    BOOLEAN ok = (lang && c0 != 0) ? TRUE : FALSE;
    if (qualified && !nls_poke_val(qualified, ok, &st)) return FALSE;
    return ok;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlpLoadMachineUIByPolicy(void *reg, ULONG flags, void **out)
{
    (void)reg; (void)flags;
    if (out) {
        void *z = nullptr;
        NTSTATUS st = ST_SUCCESS;
        if (!nls_poke_val(out, z, &st)) return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlpLoadUserUIByPolicy(void *reg, ULONG flags, void **out)
{
    (void)reg; (void)flags;
    if (out) {
        void *z = nullptr;
        NTSTATUS st = ST_SUCCESS;
        if (!nls_poke_val(out, z, &st)) return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI void tt_RtlpMuiFreeLangRegistryInfo(void *info) { (void)info; }
static WINAPI void *tt_RtlpMuiRegCreateRegistryInfo(void) { return nullptr; }
static WINAPI void tt_RtlpMuiRegFreeRegistryInfo(void *info, ULONG flags) { (void)info; (void)flags; }
static WINAPI NTSTATUS tt_RtlpMuiRegLoadRegistryInfo(ULONG flags, void *info) { (void)flags; (void)info; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlpRefreshCachedUILanguage(const WCHAR *lang, ULONG flags) { (void)lang; (void)flags; return ST_SUCCESS; }
static WINAPI NTSTATUS tt_RtlpSetInstallLanguage(USHORT lang, ULONG flags) { (void)lang; (void)flags; return ST_SUCCESS; }
static WINAPI TT_NOSP NTSTATUS tt_RtlpSetPreferredUILanguages(ULONG flags, const WCHAR *buf, ULONG *num_langs)
{
    (void)flags; (void)buf;
    if (num_langs) {
        ULONG one = 1;
        NTSTATUS st = ST_SUCCESS;
        if (!nls_poke_val(num_langs, one, &st)) return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI TT_NOSP NTSTATUS tt_RtlpSetUserPreferredUILanguages(ULONG flags, const WCHAR *buf, ULONG *num_langs)
{
    (void)flags; (void)buf;
    if (num_langs) {
        ULONG one = 1;
        NTSTATUS st = ST_SUCCESS;
        if (!nls_poke_val(num_langs, one, &st)) return st ? st : ST_ACCESS_VIOLATION;
    }
    return ST_SUCCESS;
}
static WINAPI NTSTATUS tt_RtlpVerifyAndCommitUILanguageSettings(void *ctx) { (void)ctx; return ST_SUCCESS; }

TT_EXPORTS("ntdll", ntdll_nls_ext,
#ifdef __x86_64__
    { "NlsAnsiCodePage", (void *)&g_NlsAnsiCodePage },
    { "NlsMbCodePageTag", (void *)&g_NlsMbCodePageTag },
    { "NlsMbOemCodePageTag", (void *)&g_NlsMbOemCodePageTag },
    { "RtlpFreezeTimeBias", (void *)&g_RtlpFreezeTimeBias },
#endif
    TT_X(RtlInitCodePageTable), TT_X(RtlInitNlsTables), TT_X(RtlResetRtlTranslations),
    TT_X(RtlGetLocaleFileMappingAddress), TT_X(RtlAnsiCharToUnicodeChar),
    TT_X(RtlMultiByteToUnicodeSize),
    TT_X(RtlAnsiStringToUnicodeSize), { "RtlxAnsiStringToUnicodeSize", (void *)tt_RtlAnsiStringToUnicodeSize },
    TT_X(RtlUnicodeStringToAnsiSize), { "RtlxUnicodeStringToAnsiSize", (void *)tt_RtlUnicodeStringToAnsiSize },
    TT_X(RtlOemStringToUnicodeSize),  { "RtlxOemStringToUnicodeSize",  (void *)tt_RtlOemStringToUnicodeSize },
    TT_X(RtlUnicodeStringToOemSize),  { "RtlxUnicodeStringToOemSize",  (void *)tt_RtlUnicodeStringToOemSize },
    TT_X(RtlOemToUnicodeN), TT_X(RtlUnicodeToOemN),
    TT_X(RtlUpcaseUnicodeToOemN), TT_X(RtlUpcaseUnicodeToMultiByteN),
    TT_X(RtlCustomCPToUnicodeN), TT_X(RtlUnicodeToCustomCPN), TT_X(RtlUpcaseUnicodeToCustomCPN),
    TT_X(RtlUnicodeStringToOemString), TT_X(RtlUnicodeStringToCountedOemString), TT_X(RtlOemStringToUnicodeString),
    TT_X(RtlUpcaseUnicodeStringToAnsiString), TT_X(RtlUpcaseUnicodeStringToOemString),
    TT_X(RtlUpcaseUnicodeStringToCountedOemString),
    TT_X(RtlIsValidLocaleName), TT_X(RtlLcidToLocaleName), TT_X(RtlLocaleNameToLcid),
    TT_X(RtlpQueryDefaultUILanguage),
    /* Win11 / Server 2025 NLS / UTF8 / String / Time / MUI (61 functions + RtlpFreezeTimeBias above) */
    TT_X(RtlInitStringEx), TT_X(RtlInitUTF8String), TT_X(RtlInitUTF8StringEx), TT_X(RtlFreeUTF8String),
    TT_X(RtlUTF8StringToUnicodeString), TT_X(RtlUnicodeStringToUTF8String),
    TT_X(RtlDoesNameContainWildCards), TT_X(RtlIsNameInExpression), TT_X(RtlIsNameInUnUpcasedExpression),
    TT_X(RtlFindUnicodeSubstring), TT_X(RtlCompareAltitudes), TT_X(RtlCanonicalizeDomainName),
    TT_X(RtlStringFromGUIDEx), TT_X(RtlLengthSidAsUnicodeString), TT_X(RtlGetIntegerAtom),
    TT_X(RtlGetNtSystemRoot), TT_X(RtlReplaceSystemDirectoryInPath),
    TT_X(RtlDosLongPathNameToNtPathName_U_WithStatus), TT_X(RtlDosLongPathNameToRelativeNtPathName_U_WithStatus),
    TT_X(RtlGetFullPathName_UstrEx), TT_X(RtlLoadString),
    TT_X(RtlGetInterruptTimePrecise), TT_X(RtlGetMultiTimePrecise), TT_X(RtlGetSystemTimeAndBias),
    TT_X(RtlConvertHostPerfCounterToPerfCounter), TT_X(RtlSetDynamicTimeZoneInformation),
    TT_X(RtlpCheckDynamicTimeZoneInformation), TT_X(RtlpTimeFieldsToTime), TT_X(RtlpTimeToTimeFields),
    TT_X(RtlConvertLCIDToString), TT_X(RtlCultureNameToLCID), TT_X(RtlLCIDToCultureName),
    TT_X(RtlGetParentLocaleName), TT_X(RtlGetFileMUIPath), TT_X(RtlGetUILanguageInfo),
    TT_X(RtlGetThreadLangIdByIndex), TT_X(RtlCleanUpTEBLangLists),
    TT_X(RtlpCleanupRegistryKeys), TT_X(RtlpConvertCultureNamesToLCIDs), TT_X(RtlpConvertLCIDsToCultureNames),
    TT_X(RtlpCreateProcessRegistryInfo), TT_X(RtlpGetDeviceFamilyInfoEnum),
    TT_X(RtlpGetLCIDFromLangInfoNode), TT_X(RtlpGetNameFromLangInfoNode),
    TT_X(RtlpGetSystemDefaultUILanguage), TT_X(RtlpGetUserOrMachineUILanguage4NLS),
    TT_X(RtlpInitializeLangRegistryInfo), TT_X(RtlpIsQualifiedLanguage),
    TT_X(RtlpLoadMachineUIByPolicy), TT_X(RtlpLoadUserUIByPolicy),
    TT_X(RtlpMuiFreeLangRegistryInfo), TT_X(RtlpMuiRegCreateRegistryInfo),
    TT_X(RtlpMuiRegFreeRegistryInfo), TT_X(RtlpMuiRegLoadRegistryInfo),
    TT_X(RtlpRefreshCachedUILanguage), TT_X(RtlpSetInstallLanguage),
    TT_X(RtlpSetPreferredUILanguages), TT_X(RtlpSetUserPreferredUILanguages),
    TT_X(RtlpVerifyAndCommitUILanguageSettings))

#ifndef __x86_64__
static tt_export ntdll_nls_data_exp[4];
static tt_export_table ntdll_nls_data_tab = { "ntdll", ntdll_nls_data_exp, 4, NULL };
__attribute__((constructor)) static void ntdll_nls_data_init(void)
{
    NtdllNlsLowData *d = nls_low_data();
    if (!d) return;
    ntdll_nls_data_exp[0] = { "NlsAnsiCodePage",     (void *)&d->ansi_cp };
    ntdll_nls_data_exp[1] = { "NlsMbCodePageTag",    (void *)&d->mb_cp };
    ntdll_nls_data_exp[2] = { "NlsMbOemCodePageTag", (void *)&d->mb_oem_cp };
    ntdll_nls_data_exp[3] = { "RtlpFreezeTimeBias",  (void *)&d->freeze_bias };
    tt_register_exports(&ntdll_nls_data_tab);
}
#endif
