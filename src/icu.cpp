/*
 * icu.dll: the ICU C API Windows 10+ ships (unversioned names), forwarded to the host's ICU.
 *
 * .NET uses it for all globalization (cultures, collation, casing, calendars, number and date
 * formats, IDNA, normalization) when it can load icu.dll; without it .NET falls back to the
 * Windows NLS API. Each export is a thunk (ms_abi on x64, cdecl on x86 as U_EXPORT2) generated
 * by the compiler from the real ICU declaration (icu_thunk deduces the exact signature, doubles
 * and struct returns included). The bulk function list (src/icu_exports.inc) comes from
 * gen/gen_icu.py; uppercase UCNV callbacks (with x86_64 ms_abi <-> SysV callback bridging),
 * deprecated safeClone functions, and variadic formatting/parsing functions are wired explicitly.
 *
 * UChar is char16_t on both sides and UBool int8_t, so data passes through unchanged.
 */
#include "titania.h"
#include <stdarg.h>
#include <map>
#include <memory>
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

/* Forward declarations for exported UCNV callback thunks (used by x86_64 callback identity bridge) */
static CDECL void tt_UCNV_FROM_U_CALLBACK_ESCAPE(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err);
static CDECL void tt_UCNV_FROM_U_CALLBACK_SKIP(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err);
static CDECL void tt_UCNV_FROM_U_CALLBACK_STOP(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err);
static CDECL void tt_UCNV_FROM_U_CALLBACK_SUBSTITUTE(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err);
static CDECL void tt_UCNV_TO_U_CALLBACK_ESCAPE(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err);
static CDECL void tt_UCNV_TO_U_CALLBACK_SKIP(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err);
static CDECL void tt_UCNV_TO_U_CALLBACK_STOP(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err);
static CDECL void tt_UCNV_TO_U_CALLBACK_SUBSTITUTE(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err);

#if TT_64
/* ------------------------------------------------------------------ x86_64 UCNV callback bridge
 * Host Linux ICU invokes UConverterFromUCallback / UConverterToUCallback using the SysV ABI,
 * whereas Win64 callers register either our exported ms_abi UCNV_*_CALLBACK_* thunks or their
 * own ms_abi callback functions. Map built-in thunks directly to host SysV ICU callbacks and
 * wrap custom Win64 user callbacks with a SysV -> ms_abi trampoline. */
typedef void (CDECL *WinFromUCallback)(const void *, UConverterFromUnicodeArgs *, const UChar *, int32_t, UChar32, UConverterCallbackReason, UErrorCode *);
typedef void (CDECL *WinToUCallback)(const void *, UConverterToUnicodeArgs *, const char *, int32_t, UConverterCallbackReason, UErrorCode *);

struct UcnvCbBridge {
    void *win_fn = nullptr;
    const void *win_ctx = nullptr;
};

pthread_mutex_t g_ucnv_cb_lock = PTHREAD_MUTEX_INITIALIZER;
std::map<const UConverter *, std::unique_ptr<UcnvCbBridge>> g_from_cb_map;
std::map<const UConverter *, std::unique_ptr<UcnvCbBridge>> g_to_cb_map;

static void sysv_from_u_cb_trampoline(const void *context, UConverterFromUnicodeArgs *fromArgs,
                                      const UChar *codeUnits, int32_t length, UChar32 codePoint,
                                      UConverterCallbackReason reason, UErrorCode *err)
{
    const auto *b = (const UcnvCbBridge *)context;
    if (b && b->win_fn) {
        ((WinFromUCallback)b->win_fn)(b->win_ctx, fromArgs, codeUnits, length, codePoint, reason, err);
    }
}

static void sysv_to_u_cb_trampoline(const void *context, UConverterToUnicodeArgs *toArgs,
                                    const char *codeUnits, int32_t length,
                                    UConverterCallbackReason reason, UErrorCode *err)
{
    const auto *b = (const UcnvCbBridge *)context;
    if (b && b->win_fn) {
        ((WinToUCallback)b->win_fn)(b->win_ctx, toArgs, codeUnits, length, reason, err);
    }
}

UConverterFromUCallback map_win_to_sysv_from_cb(UConverterFromUCallback cb)
{
    void *p = (void *)cb;
    if (p == (void *)&tt_UCNV_FROM_U_CALLBACK_STOP)       return &UCNV_FROM_U_CALLBACK_STOP;
    if (p == (void *)&tt_UCNV_FROM_U_CALLBACK_SKIP)       return &UCNV_FROM_U_CALLBACK_SKIP;
    if (p == (void *)&tt_UCNV_FROM_U_CALLBACK_SUBSTITUTE) return &UCNV_FROM_U_CALLBACK_SUBSTITUTE;
    if (p == (void *)&tt_UCNV_FROM_U_CALLBACK_ESCAPE)     return &UCNV_FROM_U_CALLBACK_ESCAPE;
    return nullptr;
}

UConverterFromUCallback map_sysv_to_win_from_cb(UConverterFromUCallback cb)
{
    if (cb == &UCNV_FROM_U_CALLBACK_STOP)       return (UConverterFromUCallback)&tt_UCNV_FROM_U_CALLBACK_STOP;
    if (cb == &UCNV_FROM_U_CALLBACK_SKIP)       return (UConverterFromUCallback)&tt_UCNV_FROM_U_CALLBACK_SKIP;
    if (cb == &UCNV_FROM_U_CALLBACK_SUBSTITUTE) return (UConverterFromUCallback)&tt_UCNV_FROM_U_CALLBACK_SUBSTITUTE;
    if (cb == &UCNV_FROM_U_CALLBACK_ESCAPE)     return (UConverterFromUCallback)&tt_UCNV_FROM_U_CALLBACK_ESCAPE;
    return cb;
}

UConverterToUCallback map_win_to_sysv_to_cb(UConverterToUCallback cb)
{
    void *p = (void *)cb;
    if (p == (void *)&tt_UCNV_TO_U_CALLBACK_STOP)       return &UCNV_TO_U_CALLBACK_STOP;
    if (p == (void *)&tt_UCNV_TO_U_CALLBACK_SKIP)       return &UCNV_TO_U_CALLBACK_SKIP;
    if (p == (void *)&tt_UCNV_TO_U_CALLBACK_SUBSTITUTE) return &UCNV_TO_U_CALLBACK_SUBSTITUTE;
    if (p == (void *)&tt_UCNV_TO_U_CALLBACK_ESCAPE)     return &UCNV_TO_U_CALLBACK_ESCAPE;
    return nullptr;
}

UConverterToUCallback map_sysv_to_win_to_cb(UConverterToUCallback cb)
{
    if (cb == &UCNV_TO_U_CALLBACK_STOP)       return (UConverterToUCallback)&tt_UCNV_TO_U_CALLBACK_STOP;
    if (cb == &UCNV_TO_U_CALLBACK_SKIP)       return (UConverterToUCallback)&tt_UCNV_TO_U_CALLBACK_SKIP;
    if (cb == &UCNV_TO_U_CALLBACK_SUBSTITUTE) return (UConverterToUCallback)&tt_UCNV_TO_U_CALLBACK_SUBSTITUTE;
    if (cb == &UCNV_TO_U_CALLBACK_ESCAPE)     return (UConverterToUCallback)&tt_UCNV_TO_U_CALLBACK_ESCAPE;
    return cb;
}

template <> struct icu_thunk<&ucnv_setFromUCallBack> {
    static CDECL void call(UConverter *converter, UConverterFromUCallback newAction, const void *newContext,
                           UConverterFromUCallback *oldAction, const void **oldContext, UErrorCode *err)
    {
        UConverterFromUCallback host_action = newAction;
        const void *host_ctx = newContext;
        std::unique_ptr<UcnvCbBridge> next_bridge;
        if (newAction) {
            UConverterFromUCallback builtin = map_win_to_sysv_from_cb(newAction);
            if (builtin) {
                host_action = builtin;
            } else {
                next_bridge = std::make_unique<UcnvCbBridge>();
                next_bridge->win_fn = (void *)newAction;
                next_bridge->win_ctx = newContext;
                host_action = &sysv_from_u_cb_trampoline;
                host_ctx = next_bridge.get();
            }
        }
        UConverterFromUCallback prev_host_action = nullptr;
        const void *prev_host_ctx = nullptr;
        ucnv_setFromUCallBack(converter, host_action, host_ctx, &prev_host_action, &prev_host_ctx, err);
        if (err && U_FAILURE(*err)) return;

        UConverterFromUCallback out_old_act = map_sysv_to_win_from_cb(prev_host_action);
        const void *out_old_ctx = prev_host_ctx;
        if (prev_host_action == &sysv_from_u_cb_trampoline && prev_host_ctx) {
            const auto *ob = (const UcnvCbBridge *)prev_host_ctx;
            out_old_act = (UConverterFromUCallback)ob->win_fn;
            out_old_ctx = ob->win_ctx;
        }
        {
            tt::ScopedLock lk(g_ucnv_cb_lock);
            if (next_bridge) g_from_cb_map[converter] = std::move(next_bridge);
            else g_from_cb_map.erase(converter);
        }
        if (oldAction) *oldAction = out_old_act;
        if (oldContext) *oldContext = out_old_ctx;
    }
};

template <> struct icu_thunk<&ucnv_setToUCallBack> {
    static CDECL void call(UConverter *converter, UConverterToUCallback newAction, const void *newContext,
                           UConverterToUCallback *oldAction, const void **oldContext, UErrorCode *err)
    {
        UConverterToUCallback host_action = newAction;
        const void *host_ctx = newContext;
        std::unique_ptr<UcnvCbBridge> next_bridge;
        if (newAction) {
            UConverterToUCallback builtin = map_win_to_sysv_to_cb(newAction);
            if (builtin) {
                host_action = builtin;
            } else {
                next_bridge = std::make_unique<UcnvCbBridge>();
                next_bridge->win_fn = (void *)newAction;
                next_bridge->win_ctx = newContext;
                host_action = &sysv_to_u_cb_trampoline;
                host_ctx = next_bridge.get();
            }
        }
        UConverterToUCallback prev_host_action = nullptr;
        const void *prev_host_ctx = nullptr;
        ucnv_setToUCallBack(converter, host_action, host_ctx, &prev_host_action, &prev_host_ctx, err);
        if (err && U_FAILURE(*err)) return;

        UConverterToUCallback out_old_act = map_sysv_to_win_to_cb(prev_host_action);
        const void *out_old_ctx = prev_host_ctx;
        if (prev_host_action == &sysv_to_u_cb_trampoline && prev_host_ctx) {
            const auto *ob = (const UcnvCbBridge *)prev_host_ctx;
            out_old_act = (UConverterToUCallback)ob->win_fn;
            out_old_ctx = ob->win_ctx;
        }
        {
            tt::ScopedLock lk(g_ucnv_cb_lock);
            if (next_bridge) g_to_cb_map[converter] = std::move(next_bridge);
            else g_to_cb_map.erase(converter);
        }
        if (oldAction) *oldAction = out_old_act;
        if (oldContext) *oldContext = out_old_ctx;
    }
};

template <> struct icu_thunk<&ucnv_getFromUCallBack> {
    static CDECL void call(const UConverter *converter, UConverterFromUCallback *action, const void **context)
    {
        UConverterFromUCallback host_act = nullptr;
        const void *host_ctx = nullptr;
        ucnv_getFromUCallBack(converter, &host_act, &host_ctx);
        if (host_act == &sysv_from_u_cb_trampoline && host_ctx) {
            const auto *b = (const UcnvCbBridge *)host_ctx;
            if (action) *action = (UConverterFromUCallback)b->win_fn;
            if (context) *context = b->win_ctx;
        } else {
            if (action) *action = map_sysv_to_win_from_cb(host_act);
            if (context) *context = host_ctx;
        }
    }
};

template <> struct icu_thunk<&ucnv_getToUCallBack> {
    static CDECL void call(const UConverter *converter, UConverterToUCallback *action, const void **context)
    {
        UConverterToUCallback host_act = nullptr;
        const void *host_ctx = nullptr;
        ucnv_getToUCallBack(converter, &host_act, &host_ctx);
        if (host_act == &sysv_to_u_cb_trampoline && host_ctx) {
            const auto *b = (const UcnvCbBridge *)host_ctx;
            if (action) *action = (UConverterToUCallback)b->win_fn;
            if (context) *context = b->win_ctx;
        } else {
            if (action) *action = map_sysv_to_win_to_cb(host_act);
            if (context) *context = host_ctx;
        }
    }
};

template <> struct icu_thunk<&ucnv_close> {
    static CDECL void call(UConverter *converter)
    {
        ucnv_close(converter);
        if (converter) {
            tt::ScopedLock lk(g_ucnv_cb_lock);
            g_from_cb_map.erase(converter);
            g_to_cb_map.erase(converter);
        }
    }
};

/* ------------------------------------------------------------------ x86_64 variadic bridge
 * Bridge from Microsoft x64 __builtin_ms_va_list to SysV x86_64 va_list for ICU's v* functions.
 * Each arg is tagged as either GP (integer/pointer) or FP (double). */
struct SysVVaBridge {
    alignas(16) uint8_t reg_save[48 + 8 * 16];
    uint64_t zero_overflow[16];
    std::vector<uint64_t> overflow;
    va_list ap;

    void build(tt_va_list ms_ap, const std::vector<bool> &is_fp)
    {
        memset(reg_save, 0, sizeof(reg_save));
        memset(zero_overflow, 0, sizeof(zero_overflow));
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
        /* Pad overflow with trailing zeros so ICU can never read past overflow or deref NULL */
        if (!overflow.empty()) {
            for (int z = 0; z < 8; z++) overflow.push_back(0);
        }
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
        tag.overflow_arg_area = overflow.empty() ? (void *)zero_overflow : (void *)overflow.data();
        tag.reg_save_area = reg_save;
        memcpy(&ap, &tag, sizeof(tag));
    }
};

/* Recursive ICU MessageFormat pattern scanner that properly tracks plural/select/choice
 * submessage brace blocks so branch bodies like `one{1 item}` are NOT mistaken for `{1}`. */
void scan_msg_segment(const UChar *pat, int32_t len, int32_t &pos, bool stop_on_brace,
                      bool all_ptrs, std::vector<bool> &is_fp, std::vector<bool> &has_type, int depth)
{
    if (depth > 32) { pos = len; return; }
    bool in_quote = false;
    while (pos < len) {
        UChar ch = pat[pos];
        if (ch == '\'') {
            if (pos + 1 < len && pat[pos + 1] == '\'') { pos += 2; continue; }
            in_quote = !in_quote;
            pos++;
            continue;
        }
        if (in_quote) { pos++; continue; }
        if (ch == '}') {
            pos++;
            if (stop_on_brace) return;
            continue;
        }
        if (ch != '{') { pos++; continue; }
        /* Entered '{' of a placeholder */
        pos++;
        while (pos < len && (pat[pos] == ' ' || pat[pos] == '\t')) pos++;
        int32_t idx = -1;
        if (pos < len && pat[pos] >= '0' && pat[pos] <= '9') {
            int32_t v = 0;
            int32_t j = pos;
            while (j < len && pat[j] >= '0' && pat[j] <= '9') {
                v = v * 10 + (pat[j] - '0');
                if (v > 64) break;
                j++;
            }
            while (j < len && (pat[j] == ' ' || pat[j] == '\t')) j++;
            /* Only a valid positional arg if immediately followed by '}' or ',' */
            if (v <= 64 && j < len && (pat[j] == '}' || pat[j] == ',')) {
                idx = v;
                pos = j;
            }
        }
        if (idx < 0) {
            /* Not a positional placeholder — skip to matching '}' */
            int nest = 1;
            while (pos < len && nest > 0) {
                if (pat[pos] == '\'') {
                    pos++;
                    while (pos < len && pat[pos] != '\'') pos++;
                    if (pos < len) pos++;
                    continue;
                }
                if (pat[pos] == '{') nest++;
                else if (pat[pos] == '}') nest--;
                pos++;
            }
            continue;
        }
        if ((size_t)(idx + 1) > is_fp.size()) {
            is_fp.resize((size_t)idx + 1, false);
            has_type.resize((size_t)idx + 1, false);
        }
        if (pos < len && pat[pos] == '}') {
            pos++;
            continue;
        }
        /* pos points at ',' */
        pos++;
        while (pos < len && (pat[pos] == ' ' || pat[pos] == '\t')) pos++;
        std::string ftype;
        while (pos < len && pat[pos] != ',' && pat[pos] != '}' && pat[pos] != ' ' && pat[pos] != '\t') {
            char c = (pat[pos] < 128) ? (char)pat[pos] : 0;
            if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
            if (c) ftype.push_back(c);
            pos++;
        }
        while (pos < len && (pat[pos] == ' ' || pat[pos] == '\t')) pos++;

        bool is_submsg_type = (ftype == "plural" || ftype == "selectordinal" || ftype == "select");
        if (is_submsg_type) {
            if (!all_ptrs && !has_type[(size_t)idx]) {
                is_fp[(size_t)idx] = (ftype != "select");
                has_type[(size_t)idx] = true;
            }
            if (pos < len && pat[pos] == ',') pos++;
            /* Parse selector branches: keyword { submessage } ... until outer '}' */
            while (pos < len) {
                while (pos < len && (pat[pos] == ' ' || pat[pos] == '\t' || pat[pos] == '\r' || pat[pos] == '\n')) pos++;
                if (pos >= len) break;
                if (pat[pos] == '}') { pos++; break; }
                /* Skip selector keyword (e.g. "offset:1", "=0", "one", "other") up to '{' or '}' */
                while (pos < len && pat[pos] != '{' && pat[pos] != '}') pos++;
                if (pos < len && pat[pos] == '{') {
                    pos++; /* enter branch body */
                    scan_msg_segment(pat, len, pos, true, all_ptrs, is_fp, has_type, depth + 1);
                }
            }
            continue;
        }

        /* Optional simple style before '}' */
        std::string fstyle;
        if (pos < len && pat[pos] == ',') {
            pos++;
            while (pos < len && (pat[pos] == ' ' || pat[pos] == '\t')) pos++;
            int nest = 0;
            while (pos < len && (nest > 0 || pat[pos] != '}')) {
                if (pat[pos] == '{') nest++;
                else if (pat[pos] == '}') nest--;
                else if (nest == 0 && fstyle.size() < 32 && pat[pos] != ' ' && pat[pos] != '\t') {
                    char c = (pat[pos] < 128) ? (char)pat[pos] : 0;
                    if (c >= 'A' && c <= 'Z') c = (char)(c + 32);
                    if (c) fstyle.push_back(c);
                }
                pos++;
            }
        }
        if (pos < len && pat[pos] == '}') pos++;

        if (!all_ptrs && !has_type[(size_t)idx]) {
            if (ftype == "number") {
                is_fp[(size_t)idx] = (fstyle != "integer");
                has_type[(size_t)idx] = true;
            } else if (ftype == "date" || ftype == "time" || ftype == "choice" ||
                       ftype == "spellout" || ftype == "ordinal" || ftype == "duration") {
                is_fp[(size_t)idx] = true;
                has_type[(size_t)idx] = true;
            }
        }
    }
}

void analyze_msg_pattern(const UChar *pat, int32_t pat_len, bool all_ptrs, std::vector<bool> &is_fp)
{
    is_fp.clear();
    if (!pat) return;
    int32_t len = pat_len < 0 ? u_strlen(pat) : pat_len;
    std::vector<bool> has_type;
    int32_t pos = 0;
    scan_msg_segment(pat, len, pos, false, all_ptrs, is_fp, has_type, 0);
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

static CDECL void tt_UCNV_FROM_U_CALLBACK_ESCAPE(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_FROM_U_CALLBACK_ESCAPE(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_FROM_U_CALLBACK_SKIP(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_FROM_U_CALLBACK_SKIP(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_FROM_U_CALLBACK_STOP(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_FROM_U_CALLBACK_STOP(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_FROM_U_CALLBACK_SUBSTITUTE(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_FROM_U_CALLBACK_SUBSTITUTE(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_ESCAPE(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_TO_U_CALLBACK_ESCAPE(ctx, args, units, len, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_SKIP(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_TO_U_CALLBACK_SKIP(ctx, args, units, len, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_STOP(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_TO_U_CALLBACK_STOP(ctx, args, units, len, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_SUBSTITUTE(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!err || !tt_mem_writable(err, sizeof(*err))) return;
    UCNV_TO_U_CALLBACK_SUBSTITUTE(ctx, args, units, len, reason, err);
}

static CDECL UBreakIterator *tt_ubrk_safeClone(const UBreakIterator *bi, void *stackBuffer, int32_t *pBufferSize, UErrorCode *status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return nullptr;
    if (U_FAILURE(*status)) return nullptr;
    if (pBufferSize && !tt_mem_writable(pBufferSize, sizeof(*pBufferSize))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return nullptr; }
    if (stackBuffer && pBufferSize && *pBufferSize > 0 && !tt_mem_writable(stackBuffer, (size_t)*pBufferSize)) {
        *status = U_ILLEGAL_ARGUMENT_ERROR;
        return nullptr;
    }
    return ubrk_safeClone(bi, stackBuffer, pBufferSize, status);
}

static CDECL UConverter *tt_ucnv_safeClone(const UConverter *cnv, void *stackBuffer, int32_t *pBufferSize, UErrorCode *status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return nullptr;
    if (U_FAILURE(*status)) return nullptr;
    if (pBufferSize && !tt_mem_writable(pBufferSize, sizeof(*pBufferSize))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return nullptr; }
    if (stackBuffer && pBufferSize && *pBufferSize > 0 && !tt_mem_writable(stackBuffer, (size_t)*pBufferSize)) {
        *status = U_ILLEGAL_ARGUMENT_ERROR;
        return nullptr;
    }
    UConverter *cloned = ucnv_safeClone(cnv, stackBuffer, pBufferSize, status);
#if TT_64
    if (cloned && cnv && U_SUCCESS(*status)) {
        void *from_fn = nullptr, *to_fn = nullptr;
        const void *from_ctx = nullptr, *to_ctx = nullptr;
        {
            tt::ScopedLock lk(g_ucnv_cb_lock);
            auto fit = g_from_cb_map.find(cnv);
            if (fit != g_from_cb_map.end() && fit->second) {
                from_fn = fit->second->win_fn;
                from_ctx = fit->second->win_ctx;
            }
            auto tit = g_to_cb_map.find(cnv);
            if (tit != g_to_cb_map.end() && tit->second) {
                to_fn = tit->second->win_fn;
                to_ctx = tit->second->win_ctx;
            }
        }
        if (from_fn) {
            UErrorCode cb_err = U_ZERO_ERROR;
            icu_thunk<&ucnv_setFromUCallBack>::call(cloned, (UConverterFromUCallback)from_fn, from_ctx, nullptr, nullptr, &cb_err);
        }
        if (to_fn) {
            UErrorCode cb_err = U_ZERO_ERROR;
            icu_thunk<&ucnv_setToUCallBack>::call(cloned, (UConverterToUCallback)to_fn, to_ctx, nullptr, nullptr, &cb_err);
        }
    }
#endif
    return cloned;
}

static CDECL UCollator *tt_ucol_safeClone(const UCollator *coll, void *stackBuffer, int32_t *pBufferSize, UErrorCode *status)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return nullptr;
    if (U_FAILURE(*status)) return nullptr;
    if (pBufferSize && !tt_mem_writable(pBufferSize, sizeof(*pBufferSize))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return nullptr; }
    if (stackBuffer && pBufferSize && *pBufferSize > 0 && !tt_mem_writable(stackBuffer, (size_t)*pBufferSize)) {
        *status = U_ILLEGAL_ARGUMENT_ERROR;
        return nullptr;
    }
    return ucol_safeClone(coll, stackBuffer, pBufferSize, status);
}

static CDECL int32_t tt_u_formatMessage(const char *locale, const UChar *pattern, int32_t patternLength,
                                        UChar *result, int32_t resultLength, UErrorCode *status, ...)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
    if (U_FAILURE(*status)) return 0;
    if (pattern && patternLength != 0 && !tt_mem_readable(pattern, sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
    if (result && resultLength > 0 && !tt_mem_writable(result, (size_t)resultLength * sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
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
    if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
    if (U_FAILURE(*status)) return 0;
    if (pattern && patternLength != 0 && !tt_mem_readable(pattern, sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
    if (result && resultLength > 0 && !tt_mem_writable(result, (size_t)resultLength * sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
    if (parseError && !tt_mem_writable(parseError, sizeof(*parseError))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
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
    if (!status || !tt_mem_writable(status, sizeof(*status))) return;
    if (U_FAILURE(*status)) return;
    if (pattern && patternLength != 0 && !tt_mem_readable(pattern, sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
    if (source && sourceLength != 0 && !tt_mem_readable(source, sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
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
    if (!status || !tt_mem_writable(status, sizeof(*status))) return;
    if (U_FAILURE(*status)) return;
    if (pattern && patternLength != 0 && !tt_mem_readable(pattern, sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
    if (source && sourceLength != 0 && !tt_mem_readable(source, sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
    if (parseError && !tt_mem_writable(parseError, sizeof(*parseError))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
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
    if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
    if (U_FAILURE(*status)) return 0;
    if (result && resultLength > 0 && !tt_mem_writable(result, (size_t)resultLength * sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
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
    if (!status || !tt_mem_writable(status, sizeof(*status))) return;
    if (U_FAILURE(*status)) return;
    if (source && sourceLength != 0 && !tt_mem_readable(source, sizeof(UChar))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
    if (count && !tt_mem_writable(count, sizeof(*count))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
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
    if (!fmt || !tt_mem_readable(fmt, 1)) return 0;
    if (outBuf && capacity > 0 && !tt_mem_writable(outBuf, (size_t)capacity)) return 0;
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
};
#undef ICU_FN
/* icu.dll (Windows 10 1903+), and icuuc.dll/icuin.dll (the earlier split) */
static tt_export_table icu_tables[3] = {
    { "icu", icu_exports, sizeof icu_exports / sizeof icu_exports[0], NULL },
    { "icuuc", icu_exports, sizeof icu_exports / sizeof icu_exports[0], NULL },
    { "icuin", icu_exports, sizeof icu_exports / sizeof icu_exports[0], NULL },
};
__attribute__((constructor)) static void icu_register(void) { for (auto &t : icu_tables) tt_register_exports(&t); }

/* Explicit TT_EXPORTS for the 18 uppercase callback, deprecated safeClone, and variadic ICU exports */
TT_EXPORTS("icu", icu_extra,
    TT_X(UCNV_FROM_U_CALLBACK_ESCAPE), TT_X(UCNV_FROM_U_CALLBACK_SKIP),
    TT_X(UCNV_FROM_U_CALLBACK_STOP), TT_X(UCNV_FROM_U_CALLBACK_SUBSTITUTE),
    TT_X(UCNV_TO_U_CALLBACK_ESCAPE), TT_X(UCNV_TO_U_CALLBACK_SKIP),
    TT_X(UCNV_TO_U_CALLBACK_STOP), TT_X(UCNV_TO_U_CALLBACK_SUBSTITUTE),
    TT_X(ubrk_safeClone), TT_X(ucnv_safeClone), TT_X(ucol_safeClone),
    TT_X(u_formatMessage), TT_X(u_formatMessageWithError),
    TT_X(u_parseMessage), TT_X(u_parseMessageWithError),
    TT_X(umsg_format), TT_X(umsg_parse), TT_X(utrace_format))

TT_EXPORTS("icuuc", icuuc_extra,
    TT_X(UCNV_FROM_U_CALLBACK_ESCAPE), TT_X(UCNV_FROM_U_CALLBACK_SKIP),
    TT_X(UCNV_FROM_U_CALLBACK_STOP), TT_X(UCNV_FROM_U_CALLBACK_SUBSTITUTE),
    TT_X(UCNV_TO_U_CALLBACK_ESCAPE), TT_X(UCNV_TO_U_CALLBACK_SKIP),
    TT_X(UCNV_TO_U_CALLBACK_STOP), TT_X(UCNV_TO_U_CALLBACK_SUBSTITUTE),
    TT_X(ubrk_safeClone), TT_X(ucnv_safeClone), TT_X(utrace_format))

TT_EXPORTS("icuin", icuin_extra,
    TT_X(ucol_safeClone),
    TT_X(u_formatMessage), TT_X(u_formatMessageWithError),
    TT_X(u_parseMessage), TT_X(u_parseMessageWithError),
    TT_X(umsg_format), TT_X(umsg_parse))
