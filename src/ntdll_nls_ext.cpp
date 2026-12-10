/*
 * ntdll_nls_ext.cpp: ntdll NLS / codepage / OEM / CustomCP / locale exports and
 * NlsAnsiCodePage / NlsMbCodePageTag / NlsMbOemCodePageTag data exports.
 */
#include "titania.h"
#include "nt_internal.h"
#include "codepage.h"
#include "nls.h"
#include <vector>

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
USHORT  g_NlsAnsiCodePage     = 1252;
BOOLEAN g_NlsMbCodePageTag    = 0;
BOOLEAN g_NlsMbOemCodePageTag = 0;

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

/* Custom CPTABLEINFO conversions (Windows .nls format) */
static DWORD custom_mb_to_wc(const CPTABLEINFO_ *info, WCHAR *dst, DWORD dst_wchars,
                             const char *src, DWORD srclen)
{
    if (!info || !src || !srclen) return 0;
    if (info->CodePage == 65001) {
        int n = tt_utf8_to_utf16(src, (int)srclen, dst, (int)dst_wchars);
        if (n < 0) {
            /* Partial conversion if dst is smaller */
            int full = tt_utf8_to_utf16(src, (int)srclen, nullptr, 0);
            if (full <= 0) return 0;
            std::vector<WCHAR> tmp((size_t)full);
            tt_utf8_to_utf16(src, (int)srclen, tmp.data(), full);
            DWORD copy = dst_wchars < (DWORD)full ? dst_wchars : (DWORD)full;
            if (dst && copy) memcpy(dst, tmp.data(), copy * sizeof(WCHAR));
            return copy;
        }
        return (DWORD)n;
    }
    if (!info->MultiByteTable) {
        /* Fallback to Titania's built-in codepage table if known */
        const cp_table *t = tt_cp_find(info->CodePage);
        if (!t) {
            DWORD n = dst ? (srclen < dst_wchars ? srclen : dst_wchars) : srclen;
            if (dst) for (DWORD i = 0; i < n; i++) dst[i] = (WCHAR)(unsigned char)src[i];
            return n;
        }
        int full = tt_cp_mbstowcs(t, 0, src, (int)srclen, nullptr, 0);
        if (full <= 0) return 0;
        if (!dst) return (DWORD)full;
        if ((DWORD)full <= dst_wchars) return (DWORD)tt_cp_mbstowcs(t, 0, src, (int)srclen, dst, (int)dst_wchars);
        std::vector<WCHAR> tmp((size_t)full);
        tt_cp_mbstowcs(t, 0, src, (int)srclen, tmp.data(), full);
        if (dst_wchars) memcpy(dst, tmp.data(), dst_wchars * sizeof(WCHAR));
        return dst_wchars;
    }
    DWORD out = 0;
    if (info->DBCSCodePage && info->DBCSOffsets) {
        for (DWORD i = 0; i < srclen && (!dst || out < dst_wchars); i++) {
            unsigned char ch = (unsigned char)src[i];
            USHORT off = info->DBCSOffsets[ch];
            WCHAR wc;
            if (off && i + 1 < srclen) {
                wc = info->DBCSOffsets[off + (unsigned char)src[++i]];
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
    return out;
}

static DWORD custom_wc_to_mb(const CPTABLEINFO_ *info, char *dst, DWORD dstlen,
                             const WCHAR *src, DWORD src_wchars, bool upcase)
{
    if (!info || !src || !src_wchars) return 0;
    std::vector<WCHAR> upbuf;
    if (upcase) {
        upbuf.resize(src_wchars);
        for (DWORD i = 0; i < src_wchars; i++) upbuf[i] = upcase_w(src[i]);
        src = upbuf.data();
    }
    if (info->CodePage == 65001) {
        int full = tt_utf16_to_utf8(src, (int)src_wchars, nullptr, 0);
        if (full <= 0) return 0;
        if (!dst) return (DWORD)full;
        if ((DWORD)full <= dstlen) return (DWORD)tt_utf16_to_utf8(src, (int)src_wchars, dst, (int)dstlen);
        std::vector<char> tmp((size_t)full);
        tt_utf16_to_utf8(src, (int)src_wchars, tmp.data(), full);
        while (dstlen && ((unsigned char)tmp[dstlen] & 0xC0) == 0x80) dstlen--;   /* whole characters only */
        if (dstlen) memcpy(dst, tmp.data(), dstlen);
        return dstlen;
    }
    if (!info->WideCharTable) {
        const cp_table *t = tt_cp_find(info->CodePage);
        if (!t) {
            DWORD n = dst ? (src_wchars < dstlen ? src_wchars : dstlen) : src_wchars;
            if (dst) for (DWORD i = 0; i < n; i++) dst[i] = src[i] < 0x100 ? (char)src[i] : '?';
            return n;
        }
        int full = tt_cp_wcstombs(t, 0, src, (int)src_wchars, nullptr, 0, nullptr, nullptr);
        if (full <= 0) return 0;
        if (!dst) return (DWORD)full;
        if ((DWORD)full <= dstlen) return (DWORD)tt_cp_wcstombs(t, 0, src, (int)src_wchars, dst, (int)dstlen, nullptr, nullptr);
        return cp_wcstombs_whole(t, src, src_wchars, dst, dstlen);
    }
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
    return out;
}

static DWORD cp_mb_to_wc(UINT cp, WCHAR *dst, DWORD dst_wchars, const char *src, DWORD srclen)
{
    if (!src || !srclen) return 0;
    if (cp == 65001) {
        int full = tt_utf8_to_utf16(src, (int)srclen, nullptr, 0);
        if (full <= 0) return 0;
        if (!dst) return (DWORD)full;
        if ((DWORD)full <= dst_wchars) return (DWORD)tt_utf8_to_utf16(src, (int)srclen, dst, (int)dst_wchars);
        std::vector<WCHAR> tmp((size_t)full);
        tt_utf8_to_utf16(src, (int)srclen, tmp.data(), full);
        if (dst_wchars) memcpy(dst, tmp.data(), dst_wchars * sizeof(WCHAR));
        return dst_wchars;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) t = tt_cp_find(1252);
    if (!t) {
        DWORD n = dst ? (srclen < dst_wchars ? srclen : dst_wchars) : srclen;
        if (dst) for (DWORD i = 0; i < n; i++) dst[i] = (WCHAR)(unsigned char)src[i];
        return n;
    }
    int full = tt_cp_mbstowcs(t, 0, src, (int)srclen, nullptr, 0);
    if (full <= 0) return 0;
    if (!dst) return (DWORD)full;
    if ((DWORD)full <= dst_wchars) return (DWORD)tt_cp_mbstowcs(t, 0, src, (int)srclen, dst, (int)dst_wchars);
    std::vector<WCHAR> tmp((size_t)full);
    tt_cp_mbstowcs(t, 0, src, (int)srclen, tmp.data(), full);
    if (dst_wchars) memcpy(dst, tmp.data(), dst_wchars * sizeof(WCHAR));
    return dst_wchars;
}

static DWORD cp_wc_to_mb(UINT cp, char *dst, DWORD dstlen, const WCHAR *src, DWORD src_wchars, bool upcase)
{
    if (!src || !src_wchars) return 0;
    std::vector<WCHAR> upbuf;
    if (upcase) {
        upbuf.resize(src_wchars);
        for (DWORD i = 0; i < src_wchars; i++) upbuf[i] = upcase_w(src[i]);
        src = upbuf.data();
    }
    if (cp == 65001) {
        int full = tt_utf16_to_utf8(src, (int)src_wchars, nullptr, 0);
        if (full <= 0) return 0;
        if (!dst) return (DWORD)full;
        if ((DWORD)full <= dstlen) return (DWORD)tt_utf16_to_utf8(src, (int)src_wchars, dst, (int)dstlen);
        std::vector<char> tmp((size_t)full);
        tt_utf16_to_utf8(src, (int)src_wchars, tmp.data(), full);
        while (dstlen && ((unsigned char)tmp[dstlen] & 0xC0) == 0x80) dstlen--;   /* whole characters only */
        if (dstlen) memcpy(dst, tmp.data(), dstlen);
        return dstlen;
    }
    const cp_table *t = tt_cp_find(cp);
    if (!t) t = tt_cp_find(1252);
    if (!t) {
        DWORD n = dst ? (src_wchars < dstlen ? src_wchars : dstlen) : src_wchars;
        if (dst) for (DWORD i = 0; i < n; i++) dst[i] = src[i] < 0x100 ? (char)src[i] : '?';
        return n;
    }
    int full = tt_cp_wcstombs(t, 0, src, (int)src_wchars, nullptr, 0, nullptr, nullptr);
    if (full <= 0) return 0;
    if (!dst) return (DWORD)full;
    if ((DWORD)full <= dstlen) return (DWORD)tt_cp_wcstombs(t, 0, src, (int)src_wchars, dst, (int)dstlen, nullptr, nullptr);
    return cp_wcstombs_whole(t, src, src_wchars, dst, dstlen);
}

static NTSTATUS convert_ustr_to_mb_string(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc,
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
    DWORD raw = cp_wc_to_mb(cp, nullptr, 0, u.Buffer, u.Length / 2, upcase);
    DWORD need = raw + (nul_terminate ? 1u : 0u);
    if (need > 0xFFFFu) return ST_BUFFER_OVERFLOW;
    NTSTATUS ret = ST_SUCCESS;
    if (alloc) {
        char *buf = (char *)tt_heap_alloc(need ? need : 1u, false);
        if (!buf) return ST_NO_MEMORY;
        if (raw) cp_wc_to_mb(cp, buf, raw, u.Buffer, u.Length / 2, upcase);
        if (nul_terminate) buf[raw] = 0;
        d.Length = (USHORT)raw;
        d.MaximumLength = (USHORT)need;
        d.Buffer = buf;
        memcpy(dst, &d, sizeof(d));
        return ST_SUCCESS;
    }
    if (d.MaximumLength < need) {
        if (!d.MaximumLength) {
            dst->Length = (USHORT)raw;
            return ST_BUFFER_OVERFLOW;
        }
        ret = ST_BUFFER_OVERFLOW;
        DWORD fit = nul_terminate ? (DWORD)(d.MaximumLength - 1u) : (DWORD)d.MaximumLength;
        if (!d.Buffer) return ST_ACCESS_VIOLATION;
        if (probe_dst && !tt_probe_write_range(d.Buffer, d.MaximumLength, &st)) return st;
        /* Length is what the buffer holds (MaximumLength, less the terminator); a double-byte character that did not
         * fit whole leaves zeros, never a lone lead byte */
        DWORD got = fit ? cp_wc_to_mb(cp, d.Buffer, fit, u.Buffer, u.Length / 2, upcase) : 0;
        memset(d.Buffer + got, 0, fit - got);
        if (nul_terminate) d.Buffer[fit] = 0;
        dst->Length = (USHORT)fit;
        return ret;
    }
    if (need) {
        if (!d.Buffer) return ST_ACCESS_VIOLATION;
        if (probe_dst && !tt_probe_write_range(d.Buffer, need, &st)) return st;
        if (raw) cp_wc_to_mb(cp, d.Buffer, raw, u.Buffer, u.Length / 2, upcase);
        if (nul_terminate) d.Buffer[raw] = 0;
    }
    dst->Length = (USHORT)raw;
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

void tt_nls_codepage_sync(void)
{
    pthread_mutex_lock(&g_nls_lock);
    g_NlsAnsiCodePage = (USHORT)tt_acp;
    const cp_table *at = tt_cp_find(tt_acp);
    const cp_table *ot = tt_cp_find(tt_oemcp);
    g_NlsMbCodePageTag    = (at && at->maxchar > 1) ? 1 : 0;
    g_NlsMbOemCodePageTag = (ot && ot->maxchar > 1) ? 1 : 0;
    pthread_mutex_unlock(&g_nls_lock);
}

/* ================================================================== NLS table init */

static WINAPI void tt_RtlInitCodePageTable(USHORT *ptr, CPTABLEINFO_ *info)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ptr || !info) return;
    if (!tt_probe_read_range(ptr, 13 * sizeof(USHORT), &st)) return;
    if (!tt_probe_write_range(info, sizeof(CPTABLEINFO_), &st)) return;
    memset(info, 0, sizeof(*info));
    if (ptr[1] == 65001) {
        info->CodePage = 65001;
        info->MaximumCharacterSize = 4;
        info->DefaultChar = '?';
        info->UniDefaultChar = 0xFFFD;
        info->TransDefaultChar = '?';
        info->TransUniDefaultChar = '?';
        return;
    }
    USHORT hdr_size = ptr[0];
    if (hdr_size < 13) return;
    info->CodePage             = ptr[1];
    info->MaximumCharacterSize = ptr[2];
    info->DefaultChar          = ptr[3];
    info->UniDefaultChar       = ptr[4];
    info->TransDefaultChar     = ptr[5];
    info->TransUniDefaultChar  = ptr[6];
    memcpy(info->LeadByte, ptr + 7, sizeof(info->LeadByte));
    USHORT *p = ptr + hdr_size;
    if (!tt_probe_read_range(p, 258 * sizeof(USHORT), &st)) return;
    info->WideCharTable  = p + p[0] + 1;
    info->MultiByteTable = ++p;
    p += 256;
    USHORT oem_flag = 0;
    if (!tt_probe_read_val(p, &oem_flag, &st)) return;
    p++;
    if (oem_flag) {
        if (!tt_probe_read_range(p, 257 * sizeof(USHORT), &st)) return;
        p += 256; /* optional OEM glyph table */
    }
    USHORT dbcs_cnt = 0;
    if (!tt_probe_read_val(p, &dbcs_cnt, &st)) return;
    info->DBCSRanges = p;
    if (dbcs_cnt) {
        info->DBCSCodePage = 1;
        info->DBCSOffsets  = p + 1;
    } else {
        info->DBCSCodePage = 0;
        info->DBCSOffsets  = nullptr;
    }
}

static WINAPI void tt_RtlInitNlsTables(USHORT *ansi, USHORT *oem, USHORT *casetable, NLSTABLEINFO_ *info)
{
    NTSTATUS st = ST_SUCCESS;
    if (!info || !tt_probe_write_range(info, sizeof(NLSTABLEINFO_), &st)) return;
    if (ansi) tt_RtlInitCodePageTable(ansi, &info->AnsiTableInfo);
    if (oem)  tt_RtlInitCodePageTable(oem, &info->OemTableInfo);
    if (casetable && tt_probe_read_range(casetable, 2 * sizeof(USHORT), &st)) {
        info->UpperCaseTable = casetable + 2;
        info->LowerCaseTable = casetable + casetable[1] + 2;
    } else {
        info->UpperCaseTable = nullptr;
        info->LowerCaseTable = nullptr;
    }
}

static WINAPI void tt_RtlResetRtlTranslations(const NLSTABLEINFO_ *info)
{
    NTSTATUS st = ST_SUCCESS;
    if (!info || !tt_probe_read_range(info, sizeof(NLSTABLEINFO_), &st)) return;
    pthread_mutex_lock(&g_nls_lock);
    g_NlsAnsiCodePage     = info->AnsiTableInfo.CodePage;
    g_NlsMbCodePageTag    = (BOOLEAN)(info->AnsiTableInfo.DBCSCodePage != 0);
    g_NlsMbOemCodePageTag = (BOOLEAN)(info->OemTableInfo.DBCSCodePage != 0);
    pthread_mutex_unlock(&g_nls_lock);
}

static WINAPI NTSTATUS tt_RtlGetLocaleFileMappingAddress(void **ptr, DWORD *lcid, LONGLONG *size)
{
    NTSTATUS st = ST_SUCCESS;
    if (!ptr || !lcid) return ST_INVALID_PARAMETER;
    /* Synthesize a valid minimal locale.nls mapping header on first call and cache it */
    static void *cached_map = nullptr;
    static DWORD cached_lcid = 0;
    static pthread_mutex_t map_lock = PTHREAD_MUTEX_INITIALIZER;
    pthread_mutex_lock(&map_lock);
    if (!cached_map) {
        cached_map = tt_heap_alloc(4096, true);
        cached_lcid = tt_nls_lcid(tt_nls_user());
        if (cached_map) {
            DWORD *hdr = (DWORD *)cached_map;
            hdr[0] = 0x00010000u; /* FormatVersion */
            hdr[1] = 0x00000040u; /* HeaderSize */
            hdr[2] = 0x00000001u; /* LocaleCount */
            hdr[3] = cached_lcid; /* DefaultLcid */
        }
    }
    void *m = cached_map;
    DWORD lc = cached_lcid;
    pthread_mutex_unlock(&map_lock);
    if (!m) return ST_NO_MEMORY;
    if (!tt_probe_write_val(ptr, m, &st)) return st;
    if (!tt_probe_write_val(lcid, lc, &st)) return st;
    if (size && !tt_probe_write_val(size, (LONGLONG)4096, &st)) return st;
    return ST_SUCCESS;
}

/* ================================================================== ANSI / OEM / CustomCP conversions */

static WINAPI WCHAR tt_RtlAnsiCharToUnicodeChar(char **ansi)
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

static NTSTATUS rtl_mb_to_unicode_size_impl(DWORD *size, LPCSTR str, ULONG len, bool probe_size)
{
    NTSTATUS st = ST_SUCCESS;
    if (!size) return ST_ACCESS_VIOLATION;
    if (len && (!str || !tt_probe_read_range(str, len, &st))) return st ? st : ST_ACCESS_VIOLATION;
    DWORD wchars = len ? cp_mb_to_wc(tt_acp, nullptr, 0, str, len) : 0;
    DWORD bytes = wchars * sizeof(WCHAR);
    if (probe_size) {
        if (!tt_probe_write_val(size, bytes, &st)) return st;
    } else {
        *size = bytes;
    }
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlMultiByteToUnicodeSize(DWORD *size, LPCSTR str, ULONG len)
{
    return rtl_mb_to_unicode_size_impl(size, str, len, true);
}

static WINAPI DWORD tt_RtlAnsiStringToUnicodeSize(const STRING_ *str)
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
    return cp_wc_to_mb(tt_acp, nullptr, 0, u.Buffer, u.Length / 2, false) + 1u;
}

static WINAPI DWORD tt_RtlOemStringToUnicodeSize(const STRING_ *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return sizeof(WCHAR);
    STRING_ s = {};
    if (!tt_probe_read_val(str, &s, &st)) return sizeof(WCHAR);
    if (!s.Length || !s.Buffer || !tt_probe_read_range(s.Buffer, s.Length, &st)) return sizeof(WCHAR);
    DWORD wchars = cp_mb_to_wc(tt_oemcp, nullptr, 0, s.Buffer, s.Length);
    return (wchars + 1u) * sizeof(WCHAR);
}

static WINAPI DWORD tt_RtlUnicodeStringToOemSize(const UNICODE_STRING *str)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return 1;
    UNICODE_STRING u = {};
    if (!tt_probe_read_val(str, &u, &st)) return 1;
    if (!u.Length || !u.Buffer || !tt_probe_read_range(u.Buffer, u.Length, &st)) return 1;
    return cp_wc_to_mb(tt_oemcp, nullptr, 0, u.Buffer, u.Length / 2, false) + 1u;
}

static WINAPI NTSTATUS tt_RtlOemToUnicodeN(WCHAR *dst, DWORD dstlen, DWORD *reslen, const char *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = srclen ? cp_mb_to_wc(tt_oemcp, dst, dst ? dstlen / sizeof(WCHAR) : 0, src, srclen) : 0;
    if (reslen && !tt_probe_write_val(reslen, (DWORD)(n * sizeof(WCHAR)), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUnicodeToOemN(char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = srclen ? cp_wc_to_mb(tt_oemcp, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), false) : 0;
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUpcaseUnicodeToOemN(char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = srclen ? cp_wc_to_mb(tt_oemcp, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), true) : 0;
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUpcaseUnicodeToMultiByteN(char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = srclen ? cp_wc_to_mb(tt_acp, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), true) : 0;
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlCustomCPToUnicodeN(CPTABLEINFO_ *info, WCHAR *dst, DWORD dstlen, DWORD *reslen, const char *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (!info || !tt_probe_read_range(info, sizeof(CPTABLEINFO_), &st)) return st ? st : ST_INVALID_PARAMETER;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = srclen ? custom_mb_to_wc(info, dst, dst ? dstlen / sizeof(WCHAR) : 0, src, srclen) : 0;
    if (reslen && !tt_probe_write_val(reslen, (DWORD)(n * sizeof(WCHAR)), &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUnicodeToCustomCPN(CPTABLEINFO_ *info, char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (!info || !tt_probe_read_range(info, sizeof(CPTABLEINFO_), &st)) return st ? st : ST_INVALID_PARAMETER;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = srclen ? custom_wc_to_mb(info, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), false) : 0;
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUpcaseUnicodeToCustomCPN(CPTABLEINFO_ *info, char *dst, DWORD dstlen, DWORD *reslen, const WCHAR *src, DWORD srclen)
{
    NTSTATUS st = ST_SUCCESS;
    if (!info || !tt_probe_read_range(info, sizeof(CPTABLEINFO_), &st)) return st ? st : ST_INVALID_PARAMETER;
    if (srclen && (!src || !tt_probe_read_range(src, srclen, &st))) return st ? st : ST_ACCESS_VIOLATION;
    if (dst && dstlen && !tt_probe_write_range(dst, dstlen, &st)) return st;
    DWORD n = srclen ? custom_wc_to_mb(info, dst, dst ? dstlen : 0, src, srclen / sizeof(WCHAR), true) : 0;
    if (reslen && !tt_probe_write_val(reslen, n, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUnicodeStringToOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_oemcp, false, true);
}

static WINAPI NTSTATUS tt_RtlUnicodeStringToCountedOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_oemcp, false, false);
}

static WINAPI NTSTATUS tt_RtlOemStringToUnicodeString(UNICODE_STRING *dst, const STRING_ *src, BOOLEAN alloc)
{
    NTSTATUS st = ST_SUCCESS;
    if (!dst || !src) return ST_ACCESS_VIOLATION;
    STRING_ s = {};
    UNICODE_STRING d = {};
    if (!tt_probe_read_val(src, &s, &st) || !tt_probe_read_val(dst, &d, &st)) return st;
    if (!tt_probe_write_range(dst, sizeof(*dst), &st)) return st;
    if (s.Length && (!s.Buffer || !tt_probe_read_range(s.Buffer, s.Length, &st))) return st ? st : ST_ACCESS_VIOLATION;
    DWORD wchars = s.Length ? cp_mb_to_wc(tt_oemcp, nullptr, 0, s.Buffer, s.Length) : 0;
    DWORD bytes = wchars * sizeof(WCHAR);
    DWORD need = bytes + sizeof(WCHAR);
    if (need > 0xFFFEu) return ST_BUFFER_OVERFLOW;
    if (alloc) {
        WCHAR *buf = (WCHAR *)tt_heap_alloc(need, false);
        if (!buf) return ST_NO_MEMORY;
        if (wchars) cp_mb_to_wc(tt_oemcp, buf, wchars, s.Buffer, s.Length);
        buf[wchars] = 0;
        d.Length = (USHORT)bytes;
        d.MaximumLength = (USHORT)need;
        d.Buffer = buf;
        memcpy(dst, &d, sizeof(d));
        return ST_SUCCESS;
    }
    if (d.MaximumLength < need) return ST_BUFFER_OVERFLOW;
    if (!d.Buffer) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(d.Buffer, need, &st)) return st;
    if (wchars) cp_mb_to_wc(tt_oemcp, d.Buffer, wchars, s.Buffer, s.Length);
    d.Buffer[wchars] = 0;
    dst->Length = (USHORT)bytes;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlUpcaseUnicodeStringToAnsiString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_acp, true, true);
}

static WINAPI NTSTATUS tt_RtlUpcaseUnicodeStringToOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
{
    return convert_ustr_to_mb_string(dst, src, alloc, tt_oemcp, true, true);
}

static WINAPI NTSTATUS tt_RtlUpcaseUnicodeStringToCountedOemString(STRING_ *dst, const UNICODE_STRING *src, BOOLEAN alloc)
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
    size_t len = 0;
    if (!tt_safe_wcsnlen(name, 256, &len)) return FALSE;
    const tt_nls_locale *loc = tt_nls_from_name(name);
    if (!loc) return FALSE;
    if (!(flags & 2u /* LOCALE_ALLOW_NEUTRAL_NAMES */) && locale_is_neutral(loc)) return FALSE;
    return TRUE;
}

static WINAPI NTSTATUS tt_RtlLcidToLocaleName(DWORD lcid, UNICODE_STRING *str, ULONG flags, BOOLEAN alloc)
{
    NTSTATUS st = ST_SUCCESS;
    if (!str) return ST_INVALID_PARAMETER_2;
    UNICODE_STRING d = {};
    if (!tt_probe_read_val(str, &d, &st)) return st;
    if (!tt_probe_write_range(str, sizeof(*str), &st)) return st;
    if (lcid == 0x1000 /* LOCALE_CUSTOM_UNSPECIFIED */) return ST_INVALID_PARAMETER_1;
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
    DWORD bytes = (DWORD)(n * sizeof(WCHAR));
    DWORD need = bytes + sizeof(WCHAR);
    if (alloc) {
        WCHAR *buf = (WCHAR *)tt_heap_alloc(need, false);
        if (!buf) return ST_NO_MEMORY;
        memcpy(buf, name, need);
        d.Buffer = buf;
        d.MaximumLength = (USHORT)need;
        d.Length = (USHORT)bytes;
        memcpy(str, &d, sizeof(d));
        return ST_SUCCESS;
    }
    str->Length = (USHORT)bytes;
    if (d.MaximumLength < need) return ST_BUFFER_TOO_SMALL;
    if (!d.Buffer) return ST_ACCESS_VIOLATION;
    if (!tt_probe_write_range(d.Buffer, need, &st)) return st;
    memcpy(d.Buffer, name, need);
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlLocaleNameToLcid(const WCHAR *name, DWORD *lcid, ULONG flags)
{
    NTSTATUS st = ST_SUCCESS;
    if (!lcid) return ST_INVALID_PARAMETER_2;
    size_t len = 0;
    if (name && !tt_safe_wcsnlen(name, 256, &len)) return ST_ACCESS_VIOLATION;
    const tt_nls_locale *loc = tt_nls_from_name(name);
    if (!loc) return ST_INVALID_PARAMETER_1;
    if (!(flags & 2u) && locale_is_neutral(loc)) return ST_INVALID_PARAMETER_1;
    DWORD id = tt_nls_lcid(loc);
    if (!tt_probe_write_val(lcid, id, &st)) return st;
    return ST_SUCCESS;
}

static WINAPI NTSTATUS tt_RtlpQueryDefaultUILanguage(USHORT *lang, BOOLEAN system)
{
    NTSTATUS st = ST_SUCCESS;
    if (!lang) return ST_INVALID_PARAMETER;
    const tt_nls_locale *loc = system ? tt_nls_user() : tt_nls_ui();
    USHORT id = (USHORT)(tt_nls_lcid(loc) & 0xFFFFu);
    if (!tt_probe_write_val(lang, id, &st)) return st;
    return ST_SUCCESS;
}

TT_EXPORTS("ntdll", ntdll_nls_ext,
    { "NlsAnsiCodePage", (void *)&g_NlsAnsiCodePage },
    { "NlsMbCodePageTag", (void *)&g_NlsMbCodePageTag },
    { "NlsMbOemCodePageTag", (void *)&g_NlsMbOemCodePageTag },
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
    TT_X(RtlpQueryDefaultUILanguage))
