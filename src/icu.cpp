/*
 * icu.dll: the ICU C API Windows 10+ ships (unversioned names), forwarded to the host's ICU.
 *
 * .NET uses it for all globalization (cultures, collation, casing, calendars, number and date
 * formats, IDNA, normalization) when it can load icu.dll; without it .NET falls back to the
 * Windows NLS API. Each export is a thunk (ms_abi on x64, cdecl on x86 as U_EXPORT2) generated
 * by the compiler from the real ICU declaration (icu_thunk deduces the exact signature, doubles
 * and struct returns included). The bulk function list (src/icu_exports.inc) comes from
 * gen/gen_icu.py; uppercase UCNV callbacks, deprecated safeClone functions, and variadic
 * formatting/parsing functions are wired explicitly below.
 *
 * UChar is char16_t on both sides and UBool int8_t, so data passes through unchanged.
 */
#include "titania.h"
#include <stdarg.h>
#include <vector>
#include <string>
#define U_SHOW_CPLUSPLUS_API 0
#define U_HIDE_OBSOLETE_UTF_OLD_H 1
#define ICU_HEADERS
#include "icu_exports.inc"
#undef ICU_HEADERS
#include <unicode/ucnv_err.h>

namespace {
template <auto F> struct icu_thunk;
template <class R, class... A, R (*F)(A...)> struct icu_thunk<F> {
    static CDECL R call(A... a) { return F(a...); }   /* U_EXPORT2 is __cdecl: on 32-bit the caller pops the arguments */
};

#if TT_64
/* Bridge from Microsoft x64 __builtin_ms_va_list to SysV x86_64 va_list for ICU's v* functions.
 * Each arg is tagged as either GP (integer/pointer) or FP (double). */
struct SysVVaBridge {
    alignas(16) uint8_t reg_save[48 + 8 * 16];
    std::vector<uint64_t> overflow;
    va_list ap;

    void build(tt_va_list ms_ap, const std::vector<bool> &is_fp)
    {
        memset(reg_save, 0, sizeof(reg_save));
        overflow.clear();
        unsigned gp_idx = 0, fp_idx = 0;
        for (bool fp : is_fp) {
            if (fp) {
                double d = __builtin_va_arg(ms_ap, double);
                if (fp_idx < 8) {
                    memcpy(reg_save + 48 + fp_idx * 16, &d, sizeof(double));
                    fp_idx++;
                } else {
                    uint64_t bits = 0;
                    memcpy(&bits, &d, sizeof(double));
                    overflow.push_back(bits);
                }
            } else {
                uint64_t v = __builtin_va_arg(ms_ap, uint64_t);
                if (gp_idx < 6) {
                    memcpy(reg_save + gp_idx * 8, &v, sizeof(uint64_t));
                    gp_idx++;
                } else {
                    overflow.push_back(v);
                }
            }
        }
        /* Match GCC x86_64 SysV struct __va_list_tag layout */
        struct SysVTag {
            unsigned int gp_offset;
            unsigned int fp_offset;
            void *overflow_arg_area;
            void *reg_save_area;
        };
        static_assert(sizeof(va_list) == sizeof(SysVTag));
        SysVTag tag{};
        tag.gp_offset = 0;
        tag.fp_offset = 48;
        tag.overflow_arg_area = overflow.empty() ? nullptr : overflow.data();
        tag.reg_save_area = reg_save;
        memcpy(&ap, &tag, sizeof(tag));
    }
};

/* Scan an ICU MessageFormat UTF-16 pattern to determine the arg count and whether each
 * positional argument index is a double (true) or integer/pointer (false). */
void analyze_msg_pattern(const UChar *pat, int32_t pat_len, bool all_ptrs, std::vector<bool> &is_fp)
{
    is_fp.clear();
    if (!pat) return;
    int32_t len = pat_len < 0 ? u_strlen(pat) : pat_len;
    bool in_quote = false;
    int depth = 0;
    for (int32_t i = 0; i < len; i++) {
        UChar ch = pat[i];
        if (ch == '\'') {
            if (i + 1 < len && pat[i + 1] == '\'') { i++; continue; }
            in_quote = !in_quote;
            continue;
        }
        if (in_quote) continue;
        if (ch == '}') { if (depth > 0) depth--; continue; }
        if (ch != '{') continue;
        depth++;
        /* Parse argument number after '{' */
        int32_t j = i + 1;
        while (j < len && (pat[j] == ' ' || pat[j] == '\t')) j++;
        if (j >= len || pat[j] < '0' || pat[j] > '9') continue;
        int32_t idx = 0;
        while (j < len && pat[j] >= '0' && pat[j] <= '9') {
            idx = idx * 10 + (pat[j] - '0');
            if (idx > 64) break;
            j++;
        }
        if (idx > 64) continue;
        if ((size_t)(idx + 1) > is_fp.size()) is_fp.resize((size_t)idx + 1, false);
        if (all_ptrs) continue;
        while (j < len && (pat[j] == ' ' || pat[j] == '\t')) j++;
        if (j >= len || pat[j] != ',') continue;
        j++;
        while (j < len && (pat[j] == ' ' || pat[j] == '\t')) j++;
        std::string ftype;
        while (j < len && pat[j] != ',' && pat[j] != '}' && pat[j] != ' ' && pat[j] != '\t') {
            char c = (pat[j] < 128) ? (char)pat[j] : 0;
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (c) ftype.push_back(c);
            j++;
        }
        while (j < len && (pat[j] == ' ' || pat[j] == '\t')) j++;
        std::string fstyle;
        if (j < len && pat[j] == ',') {
            j++;
            while (j < len && (pat[j] == ' ' || pat[j] == '\t')) j++;
            while (j < len && pat[j] != ',' && pat[j] != '}' && pat[j] != ' ' && pat[j] != '\t') {
                char c = (pat[j] < 128) ? (char)pat[j] : 0;
                if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                if (c) fstyle.push_back(c);
                j++;
            }
        }
        if (ftype == "number") {
            is_fp[(size_t)idx] = (fstyle != "integer");
        } else if (ftype == "date" || ftype == "time" || ftype == "choice" ||
                   ftype == "plural" || ftype == "selectordinal" ||
                   ftype == "spellout" || ftype == "ordinal" || ftype == "duration") {
            is_fp[(size_t)idx] = true;
        }
    }
}

void analyze_msg_handle(const UMessageFormat *fmt, bool all_ptrs, std::vector<bool> &is_fp)
{
    is_fp.clear();
    if (!fmt) return;
    UErrorCode st = U_ZERO_ERROR;
    int32_t need = umsg_toPattern(fmt, nullptr, 0, &st);
    if (need <= 0 || (st != U_BUFFER_OVERFLOW_ERROR && U_FAILURE(st))) return;
    std::vector<UChar> pat((size_t)need + 1, 0);
    st = U_ZERO_ERROR;
    int32_t n = umsg_toPattern(fmt, pat.data(), need + 1, &st);
    if (U_SUCCESS(st)) analyze_msg_pattern(pat.data(), n, all_ptrs, is_fp);
}

/* Count GP arguments in an ICU utrace_format string (every utrace_format arg is integer/pointer) */
size_t count_utrace_args(const char *fmt)
{
    if (!fmt) return 0;
    size_t n = 0;
    for (const char *p = fmt; *p; p++) {
        if (*p != '%') continue;
        p++;
        if (!*p) break;
        if (*p == '%') continue;
        bool vec = false;
        if (*p == 'v') { vec = true; p++; if (!*p) break; }
        if (vec || *p == 'S') n += 2; /* vector (ptr, len) or %S (UChar*, len) */
        else n += 1;
    }
    return n;
}
#endif

static CDECL int32_t tt_u_formatMessage(const char *locale, const UChar *pattern, int32_t patternLength,
                                        UChar *result, int32_t resultLength, UErrorCode *status, ...)
{
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pattern, patternLength, false, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    int32_t r = u_vformatMessage(locale, pattern, patternLength, result, resultLength, bridge.ap, status);
#else
    int32_t r = u_vformatMessage(locale, pattern, patternLength, result, resultLength, ap, status);
#endif
    tt_va_end(ap);
    return r;
}

static CDECL int32_t tt_u_formatMessageWithError(const char *locale, const UChar *pattern, int32_t patternLength,
                                                 UChar *result, int32_t resultLength, UParseError *parseError,
                                                 UErrorCode *status, ...)
{
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pattern, patternLength, false, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    int32_t r = u_vformatMessageWithError(locale, pattern, patternLength, result, resultLength, parseError, bridge.ap, status);
#else
    int32_t r = u_vformatMessageWithError(locale, pattern, patternLength, result, resultLength, parseError, ap, status);
#endif
    tt_va_end(ap);
    return r;
}

static CDECL void tt_u_parseMessage(const char *locale, const UChar *pattern, int32_t patternLength,
                                    const UChar *source, int32_t sourceLength, UErrorCode *status, ...)
{
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pattern, patternLength, true, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    u_vparseMessage(locale, pattern, patternLength, source, sourceLength, bridge.ap, status);
#else
    u_vparseMessage(locale, pattern, patternLength, source, sourceLength, ap, status);
#endif
    tt_va_end(ap);
}

static CDECL void tt_u_parseMessageWithError(const char *locale, const UChar *pattern, int32_t patternLength,
                                             const UChar *source, int32_t sourceLength, UParseError *parseError,
                                             UErrorCode *status, ...)
{
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pattern, patternLength, true, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    u_vparseMessageWithError(locale, pattern, patternLength, source, sourceLength, bridge.ap, parseError, status);
#else
    u_vparseMessageWithError(locale, pattern, patternLength, source, sourceLength, ap, parseError, status);
#endif
    tt_va_end(ap);
}

static CDECL int32_t tt_umsg_format(const UMessageFormat *fmt, UChar *result, int32_t resultLength, UErrorCode *status, ...)
{
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_handle(fmt, false, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    int32_t r = umsg_vformat(fmt, result, resultLength, bridge.ap, status);
#else
    int32_t r = umsg_vformat(fmt, result, resultLength, ap, status);
#endif
    tt_va_end(ap);
    return r;
}

static CDECL void tt_umsg_parse(const UMessageFormat *fmt, const UChar *source, int32_t sourceLength,
                                int32_t *count, UErrorCode *status, ...)
{
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_handle(fmt, true, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    umsg_vparse(fmt, source, sourceLength, count, bridge.ap, status);
#else
    umsg_vparse(fmt, source, sourceLength, count, ap, status);
#endif
    tt_va_end(ap);
}

static CDECL int32_t tt_utrace_format(char *outBuf, int32_t capacity, int32_t indent, const char *fmt, ...)
{
    tt_va_list ap;
    tt_va_start(ap, fmt);
#if TT_64
    size_t n = count_utrace_args(fmt);
    std::vector<bool> is_fp(n, false);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    int32_t r = utrace_vformat(outBuf, capacity, indent, fmt, bridge.ap);
#else
    int32_t r = utrace_vformat(outBuf, capacity, indent, fmt, ap);
#endif
    tt_va_end(ap);
    return r;
}

} /* anonymous namespace */

#define ICU_FN(n) { #n, (void *)&icu_thunk<&n>::call },
static const tt_export icu_exports[] = {
#include "icu_exports.inc"
    /* Uppercase UCNV error callbacks (not matched by lowercase gen_icu.py regex) */
    ICU_FN(UCNV_FROM_U_CALLBACK_ESCAPE)
    ICU_FN(UCNV_FROM_U_CALLBACK_SKIP)
    ICU_FN(UCNV_FROM_U_CALLBACK_STOP)
    ICU_FN(UCNV_FROM_U_CALLBACK_SUBSTITUTE)
    ICU_FN(UCNV_TO_U_CALLBACK_ESCAPE)
    ICU_FN(UCNV_TO_U_CALLBACK_SKIP)
    ICU_FN(UCNV_TO_U_CALLBACK_STOP)
    ICU_FN(UCNV_TO_U_CALLBACK_SUBSTITUTE)
    /* Deprecated safeClone functions (declared U_DEPRECATED rather than U_CAPI) */
    ICU_FN(ubrk_safeClone)
    ICU_FN(ucnv_safeClone)
    ICU_FN(ucol_safeClone)
    /* Variadic formatting & parsing functions */
    { "u_formatMessage",          (void *)tt_u_formatMessage },
    { "u_formatMessageWithError", (void *)tt_u_formatMessageWithError },
    { "u_parseMessage",           (void *)tt_u_parseMessage },
    { "u_parseMessageWithError",  (void *)tt_u_parseMessageWithError },
    { "umsg_format",              (void *)tt_umsg_format },
    { "umsg_parse",               (void *)tt_umsg_parse },
    { "utrace_format",            (void *)tt_utrace_format },
};
#undef ICU_FN
/* icu.dll (Windows 10 1903+), and icuuc.dll/icuin.dll (the earlier split) */
static tt_export_table icu_tables[3] = {
    { "icu", icu_exports, sizeof icu_exports / sizeof icu_exports[0], NULL },
    { "icuuc", icu_exports, sizeof icu_exports / sizeof icu_exports[0], NULL },
    { "icuin", icu_exports, sizeof icu_exports / sizeof icu_exports[0], NULL },
};
__attribute__((constructor)) static void icu_register(void) { for (auto &t : icu_tables) tt_register_exports(&t); }
