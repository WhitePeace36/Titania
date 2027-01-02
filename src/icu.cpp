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
#include "util/code_ptr.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/stack_room.h"
#include "util/sysv_lock.h"
#include "util/try_alloc.h"
#include <stdarg.h>
#include <map>
#include <memory>
#include <new>
#include <vector>
#include <string>
#include <unordered_map>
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
    if (b && tt_code_callable(b->win_fn)) {
        tt::AppCall app;
        ((WinFromUCallback)b->win_fn)(b->win_ctx, fromArgs, codeUnits, length, codePoint, reason, err);
    }
}

static void sysv_to_u_cb_trampoline(const void *context, UConverterToUnicodeArgs *toArgs,
                                    const char *codeUnits, int32_t length,
                                    UConverterCallbackReason reason, UErrorCode *err)
{
    const auto *b = (const UcnvCbBridge *)context;
    if (b && tt_code_callable(b->win_fn)) {
        tt::AppCall app;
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
        UErrorCode local_err = U_ZERO_ERROR;
        if (!err || !tt_peek_copy(&local_err, err, sizeof(local_err))) return;
        if (U_FAILURE(local_err)) return;
        if (!tt_mem_writable(err, sizeof(*err))) return;
        if ((oldAction && !tt_mem_writable(oldAction, sizeof(*oldAction))) ||
            (oldContext && !tt_mem_writable(oldContext, sizeof(*oldContext)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        UConverterFromUCallback host_action = newAction;
        const void *host_ctx = newContext;
        std::unique_ptr<UcnvCbBridge> next_bridge;
        if (newAction) {
            UConverterFromUCallback builtin = map_win_to_sysv_from_cb(newAction);
            if (builtin) {
                host_action = builtin;
            } else {
                next_bridge.reset(new (std::nothrow) UcnvCbBridge());
                if (!next_bridge) {
                    local_err = U_MEMORY_ALLOCATION_ERROR;
                    tt_poke_copy(err, &local_err, sizeof(local_err));
                    return;
                }
                next_bridge->win_fn = (void *)newAction;
                next_bridge->win_ctx = newContext;
                host_action = &sysv_from_u_cb_trampoline;
                host_ctx = next_bridge.get();
            }
        }
        UConverterFromUCallback prev_host_action = nullptr;
        const void *prev_host_ctx = nullptr;
        ucnv_setFromUCallBack(converter, host_action, host_ctx, &prev_host_action, &prev_host_ctx, &local_err);
        if (U_FAILURE(local_err)) {
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }

        UConverterFromUCallback out_old_act = map_sysv_to_win_from_cb(prev_host_action);
        const void *out_old_ctx = prev_host_ctx;
        if (prev_host_action == &sysv_from_u_cb_trampoline && prev_host_ctx) {
            const auto *ob = (const UcnvCbBridge *)prev_host_ctx;
            out_old_act = (UConverterFromUCallback)ob->win_fn;
            out_old_ctx = ob->win_ctx;
        }
        std::unique_ptr<UcnvCbBridge> old_bridge;
        bool map_oom = false;
        {
            tt::SysvScopedLock lk(g_ucnv_cb_lock);
            auto it = g_from_cb_map.find(converter);
            if (next_bridge) {
                if (it != g_from_cb_map.end()) {
                    old_bridge = std::move(it->second);
                    it->second = std::move(next_bridge);
                } else if (tt::try_alloc_probe(sizeof(decltype(g_from_cb_map)::value_type) + sizeof(void *) * 4u + 64u)) {
                    g_from_cb_map.emplace(converter, std::move(next_bridge));
                } else {
                    map_oom = true;
                }
            } else if (it != g_from_cb_map.end()) {
                old_bridge = std::move(it->second);
                g_from_cb_map.erase(it);
            }
        }
        if (map_oom) {
            UErrorCode restore_err = U_ZERO_ERROR;
            ucnv_setFromUCallBack(converter, prev_host_action, prev_host_ctx, nullptr, nullptr, &restore_err);
            local_err = U_MEMORY_ALLOCATION_ERROR;
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        if ((oldAction && !tt_poke_copy(oldAction, &out_old_act, sizeof(out_old_act))) ||
            (oldContext && !tt_poke_copy(oldContext, &out_old_ctx, sizeof(out_old_ctx)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
        }
        tt_poke_copy(err, &local_err, sizeof(local_err));
    }
};

template <> struct icu_thunk<&ucnv_setToUCallBack> {
    static CDECL void call(UConverter *converter, UConverterToUCallback newAction, const void *newContext,
                           UConverterToUCallback *oldAction, const void **oldContext, UErrorCode *err)
    {
        UErrorCode local_err = U_ZERO_ERROR;
        if (!err || !tt_peek_copy(&local_err, err, sizeof(local_err))) return;
        if (U_FAILURE(local_err)) return;
        if (!tt_mem_writable(err, sizeof(*err))) return;
        if ((oldAction && !tt_mem_writable(oldAction, sizeof(*oldAction))) ||
            (oldContext && !tt_mem_writable(oldContext, sizeof(*oldContext)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        UConverterToUCallback host_action = newAction;
        const void *host_ctx = newContext;
        std::unique_ptr<UcnvCbBridge> next_bridge;
        if (newAction) {
            UConverterToUCallback builtin = map_win_to_sysv_to_cb(newAction);
            if (builtin) {
                host_action = builtin;
            } else {
                next_bridge.reset(new (std::nothrow) UcnvCbBridge());
                if (!next_bridge) {
                    local_err = U_MEMORY_ALLOCATION_ERROR;
                    tt_poke_copy(err, &local_err, sizeof(local_err));
                    return;
                }
                next_bridge->win_fn = (void *)newAction;
                next_bridge->win_ctx = newContext;
                host_action = &sysv_to_u_cb_trampoline;
                host_ctx = next_bridge.get();
            }
        }
        UConverterToUCallback prev_host_action = nullptr;
        const void *prev_host_ctx = nullptr;
        ucnv_setToUCallBack(converter, host_action, host_ctx, &prev_host_action, &prev_host_ctx, &local_err);
        if (U_FAILURE(local_err)) {
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }

        UConverterToUCallback out_old_act = map_sysv_to_win_to_cb(prev_host_action);
        const void *out_old_ctx = prev_host_ctx;
        if (prev_host_action == &sysv_to_u_cb_trampoline && prev_host_ctx) {
            const auto *ob = (const UcnvCbBridge *)prev_host_ctx;
            out_old_act = (UConverterToUCallback)ob->win_fn;
            out_old_ctx = ob->win_ctx;
        }
        std::unique_ptr<UcnvCbBridge> old_bridge;
        bool map_oom = false;
        {
            tt::SysvScopedLock lk(g_ucnv_cb_lock);
            auto it = g_to_cb_map.find(converter);
            if (next_bridge) {
                if (it != g_to_cb_map.end()) {
                    old_bridge = std::move(it->second);
                    it->second = std::move(next_bridge);
                } else if (tt::try_alloc_probe(sizeof(decltype(g_to_cb_map)::value_type) + sizeof(void *) * 4u + 64u)) {
                    g_to_cb_map.emplace(converter, std::move(next_bridge));
                } else {
                    map_oom = true;
                }
            } else if (it != g_to_cb_map.end()) {
                old_bridge = std::move(it->second);
                g_to_cb_map.erase(it);
            }
        }
        if (map_oom) {
            UErrorCode restore_err = U_ZERO_ERROR;
            ucnv_setToUCallBack(converter, prev_host_action, prev_host_ctx, nullptr, nullptr, &restore_err);
            local_err = U_MEMORY_ALLOCATION_ERROR;
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        if ((oldAction && !tt_poke_copy(oldAction, &out_old_act, sizeof(out_old_act))) ||
            (oldContext && !tt_poke_copy(oldContext, &out_old_ctx, sizeof(out_old_ctx)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
        }
        tt_poke_copy(err, &local_err, sizeof(local_err));
    }
};

template <> struct icu_thunk<&ucnv_getFromUCallBack> {
    static CDECL void call(const UConverter *converter, UConverterFromUCallback *action, const void **context)
    {
        if (action && !tt_mem_writable(action, sizeof(*action))) return;
        if (context && !tt_mem_writable(context, sizeof(*context))) return;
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
        if (action && !tt_mem_writable(action, sizeof(*action))) return;
        if (context && !tt_mem_writable(context, sizeof(*context))) return;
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

void clone_ucnv_cb_bridges(const UConverter *src, UConverter *dst)
{
    if (!src || !dst) return;
    void *from_fn = nullptr, *to_fn = nullptr;
    const void *from_ctx = nullptr, *to_ctx = nullptr;
    {
        tt::SysvScopedLock lk(g_ucnv_cb_lock);
        auto fit = g_from_cb_map.find(src);
        if (fit != g_from_cb_map.end() && fit->second) {
            from_fn = fit->second->win_fn;
            from_ctx = fit->second->win_ctx;
        }
        auto tit = g_to_cb_map.find(src);
        if (tit != g_to_cb_map.end() && tit->second) {
            to_fn = tit->second->win_fn;
            to_ctx = tit->second->win_ctx;
        }
    }
    if (from_fn) {
        UErrorCode cb_err = U_ZERO_ERROR;
        icu_thunk<&ucnv_setFromUCallBack>::call(dst, (UConverterFromUCallback)from_fn, from_ctx, nullptr, nullptr, &cb_err);
    }
    if (to_fn) {
        UErrorCode cb_err = U_ZERO_ERROR;
        icu_thunk<&ucnv_setToUCallBack>::call(dst, (UConverterToUCallback)to_fn, to_ctx, nullptr, nullptr, &cb_err);
    }
}

template <> struct icu_thunk<&ucnv_clone> {
    static CDECL UConverter *call(const UConverter *cnv, UErrorCode *status)
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return nullptr;
        if (U_FAILURE(*status)) return nullptr;
        UConverter *cloned = ucnv_clone(cnv, status);
        if (cloned && U_SUCCESS(*status)) clone_ucnv_cb_bridges(cnv, cloned);
        return cloned;
    }
};

template <> struct icu_thunk<&ucnv_close> {
    static CDECL void call(UConverter *converter)
    {
        ucnv_close(converter);
        if (converter) {
            tt::SysvScopedLock lk(g_ucnv_cb_lock);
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
                      bool all_ptrs, std::vector<bool> &is_fp, std::vector<bool> &has_type)
{
    if (tt_stack_ends(65536)) { pos = len; return; }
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
                    scan_msg_segment(pat, len, pos, true, all_ptrs, is_fp, has_type);
                }
            }
            continue;
        }

        if (ftype == "choice") {
            if (!all_ptrs && !has_type[(size_t)idx]) {
                is_fp[(size_t)idx] = true;
                has_type[(size_t)idx] = true;
            }
            if (pos < len && pat[pos] == ',') {
                pos++;
                scan_msg_segment(pat, len, pos, true, all_ptrs, is_fp, has_type);
            } else if (pos < len && pat[pos] == '}') {
                pos++;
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
    scan_msg_segment(pat, len, pos, false, all_ptrs, is_fp, has_type);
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
#else
template <> struct icu_thunk<&ucnv_setFromUCallBack> {
    static CDECL void call(UConverter *converter, UConverterFromUCallback newAction, const void *newContext,
                           UConverterFromUCallback *oldAction, const void **oldContext, UErrorCode *err)
    {
        UErrorCode local_err = U_ZERO_ERROR;
        if (!err || !tt_peek_copy(&local_err, err, sizeof(local_err))) return;
        if (U_FAILURE(local_err)) return;
        if (!tt_mem_writable(err, sizeof(*err))) return;
        if ((oldAction && !tt_mem_writable(oldAction, sizeof(*oldAction))) ||
            (oldContext && !tt_mem_writable(oldContext, sizeof(*oldContext)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        UConverterFromUCallback prev_act = nullptr;
        const void *prev_ctx = nullptr;
        ucnv_setFromUCallBack(converter, newAction, newContext, &prev_act, &prev_ctx, &local_err);
        if (U_FAILURE(local_err)) {
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        if ((oldAction && !tt_poke_copy(oldAction, &prev_act, sizeof(prev_act))) ||
            (oldContext && !tt_poke_copy(oldContext, &prev_ctx, sizeof(prev_ctx)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
        }
        tt_poke_copy(err, &local_err, sizeof(local_err));
    }
};

template <> struct icu_thunk<&ucnv_setToUCallBack> {
    static CDECL void call(UConverter *converter, UConverterToUCallback newAction, const void *newContext,
                           UConverterToUCallback *oldAction, const void **oldContext, UErrorCode *err)
    {
        UErrorCode local_err = U_ZERO_ERROR;
        if (!err || !tt_peek_copy(&local_err, err, sizeof(local_err))) return;
        if (U_FAILURE(local_err)) return;
        if (!tt_mem_writable(err, sizeof(*err))) return;
        if ((oldAction && !tt_mem_writable(oldAction, sizeof(*oldAction))) ||
            (oldContext && !tt_mem_writable(oldContext, sizeof(*oldContext)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        UConverterToUCallback prev_act = nullptr;
        const void *prev_ctx = nullptr;
        ucnv_setToUCallBack(converter, newAction, newContext, &prev_act, &prev_ctx, &local_err);
        if (U_FAILURE(local_err)) {
            tt_poke_copy(err, &local_err, sizeof(local_err));
            return;
        }
        if ((oldAction && !tt_poke_copy(oldAction, &prev_act, sizeof(prev_act))) ||
            (oldContext && !tt_poke_copy(oldContext, &prev_ctx, sizeof(prev_ctx)))) {
            local_err = U_ILLEGAL_ARGUMENT_ERROR;
        }
        tt_poke_copy(err, &local_err, sizeof(local_err));
    }
};
#endif

/* Bounded guest string probers for ICU variadic/v* functions */
bool probe_icu_uchar(const UChar *s, int32_t len, tt::TryBuf &copy, const UChar *&out_p, int32_t &out_len, UErrorCode *err)
{
    static const UChar kEmpty = 0;
    if (!s) {
        out_p = nullptr;
        out_len = len;
        if (len == 0 || len == -1) return true;
        *err = U_ILLEGAL_ARGUMENT_ERROR;
        return false;
    }
    if (len == 0) { out_p = &kEmpty; out_len = 0; return true; }
    if (len < -1) { *err = U_ILLEGAL_ARGUMENT_ERROR; return false; }
    size_t n = 0;
    if (len > 0) {
        n = (size_t)len;
        if (!tt_probe_read_array(s, n, sizeof(UChar))) { *err = U_ILLEGAL_ARGUMENT_ERROR; return false; }
    } else {
        if (!tt_safe_cwcsnlen((const WCHAR *)s, (size_t)INT32_MAX, &n)) { *err = U_ILLEGAL_ARGUMENT_ERROR; return false; }
    }
    UChar z = 0;
    if ((n && !copy.append(s, n * sizeof(UChar))) || !copy.append(&z, sizeof(UChar))) {
        *err = U_MEMORY_ALLOCATION_ERROR;
        return false;
    }
    out_p = reinterpret_cast<const UChar *>(copy.data());
    out_len = (int32_t)n;
    return true;
}

bool probe_icu_cstr(const char *s, size_t max_len, std::string &copy, const char *&out_p)
{
    if (!s) { out_p = nullptr; return true; }
    if (!tt_read_guest_astr(s, copy, max_len)) return false;
    out_p = copy.c_str();
    return true;
}

bool probe_icu_out_uchar(UChar *buf, int32_t len)
{
    return len >= 0 && tt_probe_write_array(buf, (size_t)len, sizeof(UChar));
}

#if TT_64
/* x86_64 ms_va_list -> SysV va_list thunks for the 7 ICU v* message/trace functions */
template <> struct icu_thunk<&u_vformatMessage> {
    static CDECL int32_t call(const char *locale, const UChar *pattern, int32_t patternLength,
                              UChar *result, int32_t resultLength, tt_va_list ap, UErrorCode *status)
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
        if (U_FAILURE(*status)) return 0;
        std::string loc_c; const char *loc_p = nullptr;
        tt::TryBuf pat_c; const UChar *pat_p = nullptr; int32_t pat_l = 0;
        if (!probe_icu_cstr(locale, 256, loc_c, loc_p) || !probe_icu_out_uchar(result, resultLength)) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
        if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status)) return 0;
        std::vector<bool> is_fp;
        analyze_msg_pattern(pat_p, pat_l, false, is_fp);
        SysVVaBridge bridge;
        bridge.build(ap, is_fp);
        return u_vformatMessage(loc_p, pat_p, pat_l, result, resultLength, bridge.ap, status);
    }
};

template <> struct icu_thunk<&u_vformatMessageWithError> {
    static CDECL int32_t call(const char *locale, const UChar *pattern, int32_t patternLength,
                              UChar *result, int32_t resultLength, UParseError *parseError,
                              tt_va_list ap, UErrorCode *status)
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
        if (U_FAILURE(*status)) return 0;
        std::string loc_c; const char *loc_p = nullptr;
        tt::TryBuf pat_c; const UChar *pat_p = nullptr; int32_t pat_l = 0;
        if (!probe_icu_cstr(locale, 256, loc_c, loc_p) ||
            !probe_icu_out_uchar(result, resultLength) || (parseError && !tt_mem_writable(parseError, sizeof(*parseError)))) {
            *status = U_ILLEGAL_ARGUMENT_ERROR; return 0;
        }
        if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status)) return 0;
        std::vector<bool> is_fp;
        analyze_msg_pattern(pat_p, pat_l, false, is_fp);
        SysVVaBridge bridge;
        bridge.build(ap, is_fp);
        return u_vformatMessageWithError(loc_p, pat_p, pat_l, result, resultLength, parseError, bridge.ap, status);
    }
};

template <> struct icu_thunk<&u_vparseMessage> {
    static CDECL void call(const char *locale, const UChar *pattern, int32_t patternLength,
                           const UChar *source, int32_t sourceLength, tt_va_list ap, UErrorCode *status)
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return;
        if (U_FAILURE(*status)) return;
        std::string loc_c; const char *loc_p = nullptr;
        tt::TryBuf pat_c, src_c; const UChar *pat_p = nullptr, *src_p = nullptr; int32_t pat_l = 0, src_l = 0;
        if (!probe_icu_cstr(locale, 256, loc_c, loc_p)) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
        if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status) ||
            !probe_icu_uchar(source, sourceLength, src_c, src_p, src_l, status)) return;
        std::vector<bool> is_fp;
        analyze_msg_pattern(pat_p, pat_l, true, is_fp);
        SysVVaBridge bridge;
        bridge.build(ap, is_fp);
        u_vparseMessage(loc_p, pat_p, pat_l, src_p, src_l, bridge.ap, status);
    }
};

template <> struct icu_thunk<&u_vparseMessageWithError> {
    static CDECL void call(const char *locale, const UChar *pattern, int32_t patternLength,
                           const UChar *source, int32_t sourceLength, tt_va_list ap,
                           UParseError *parseError, UErrorCode *status)
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return;
        if (U_FAILURE(*status)) return;
        std::string loc_c; const char *loc_p = nullptr;
        tt::TryBuf pat_c, src_c; const UChar *pat_p = nullptr, *src_p = nullptr; int32_t pat_l = 0, src_l = 0;
        if (!probe_icu_cstr(locale, 256, loc_c, loc_p) ||
            (parseError && !tt_mem_writable(parseError, sizeof(*parseError)))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
        if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status) ||
            !probe_icu_uchar(source, sourceLength, src_c, src_p, src_l, status)) return;
        std::vector<bool> is_fp;
        analyze_msg_pattern(pat_p, pat_l, true, is_fp);
        SysVVaBridge bridge;
        bridge.build(ap, is_fp);
        u_vparseMessageWithError(loc_p, pat_p, pat_l, src_p, src_l, bridge.ap, parseError, status);
    }
};

template <> struct icu_thunk<&umsg_vformat> {
    static CDECL int32_t call(const UMessageFormat *fmt, UChar *result, int32_t resultLength,
                              tt_va_list ap, UErrorCode *status)
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
        if (U_FAILURE(*status)) return 0;
        if (!probe_icu_out_uchar(result, resultLength)) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
        std::vector<bool> is_fp;
        analyze_msg_handle(fmt, false, is_fp);
        SysVVaBridge bridge;
        bridge.build(ap, is_fp);
        return umsg_vformat(fmt, result, resultLength, bridge.ap, status);
    }
};

template <> struct icu_thunk<&umsg_vparse> {
    static CDECL void call(const UMessageFormat *fmt, const UChar *source, int32_t sourceLength,
                           int32_t *count, tt_va_list ap, UErrorCode *status)
    {
        if (!status || !tt_mem_writable(status, sizeof(*status))) return;
        if (U_FAILURE(*status)) return;
        tt::TryBuf src_c; const UChar *src_p = nullptr; int32_t src_l = 0;
        if (count && !tt_mem_writable(count, sizeof(*count))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
        if (!probe_icu_uchar(source, sourceLength, src_c, src_p, src_l, status)) return;
        std::vector<bool> is_fp;
        analyze_msg_handle(fmt, true, is_fp);
        SysVVaBridge bridge;
        bridge.build(ap, is_fp);
        umsg_vparse(fmt, src_p, src_l, count, bridge.ap, status);
    }
};

template <> struct icu_thunk<&utrace_vformat> {
    static CDECL int32_t call(char *outBuf, int32_t capacity, int32_t indent, const char *fmt, tt_va_list ap)
    {
        std::string fmt_c; const char *fmt_p = nullptr;
        if (!fmt || !probe_icu_cstr(fmt, (size_t)INT32_MAX, fmt_c, fmt_p)) return 0;
        if (capacity < 0 || (capacity > 0 && (!outBuf || !tt_mem_writable(outBuf, (size_t)capacity)))) return 0;
        size_t n = count_utrace_args(fmt_p);
        std::vector<bool> is_fp(n, false);
        SysVVaBridge bridge;
        bridge.build(ap, is_fp);
        return utrace_vformat(outBuf, capacity, indent, fmt_p, bridge.ap);
    }
};
#endif

static bool probe_from_u_cb(UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UErrorCode *err)
{
    if (!tt_probe_write_obj(err)) return false;
    if (!tt_probe_read_obj(args)) { *err = U_ILLEGAL_ARGUMENT_ERROR; return false; }
    if (len > 0 && !tt_probe_read_array(units, (size_t)len, sizeof(UChar))) {
        *err = U_ILLEGAL_ARGUMENT_ERROR;
        return false;
    }
    return true;
}

static bool probe_to_u_cb(UConverterToUnicodeArgs *args, const char *units, int32_t len, UErrorCode *err)
{
    if (!tt_probe_write_obj(err)) return false;
    if (!tt_probe_read_obj(args)) { *err = U_ILLEGAL_ARGUMENT_ERROR; return false; }
    if (len > 0 && !tt_probe_read_array(units, (size_t)len, 1)) {
        *err = U_ILLEGAL_ARGUMENT_ERROR;
        return false;
    }
    return true;
}

static CDECL void tt_UCNV_FROM_U_CALLBACK_ESCAPE(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_from_u_cb(args, units, len, err)) return;
    UCNV_FROM_U_CALLBACK_ESCAPE(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_FROM_U_CALLBACK_SKIP(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_from_u_cb(args, units, len, err)) return;
    UCNV_FROM_U_CALLBACK_SKIP(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_FROM_U_CALLBACK_STOP(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_from_u_cb(args, units, len, err)) return;
    UCNV_FROM_U_CALLBACK_STOP(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_FROM_U_CALLBACK_SUBSTITUTE(const void *ctx, UConverterFromUnicodeArgs *args, const UChar *units, int32_t len, UChar32 cp, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_from_u_cb(args, units, len, err)) return;
    UCNV_FROM_U_CALLBACK_SUBSTITUTE(ctx, args, units, len, cp, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_ESCAPE(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_to_u_cb(args, units, len, err)) return;
    UCNV_TO_U_CALLBACK_ESCAPE(ctx, args, units, len, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_SKIP(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_to_u_cb(args, units, len, err)) return;
    UCNV_TO_U_CALLBACK_SKIP(ctx, args, units, len, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_STOP(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_to_u_cb(args, units, len, err)) return;
    UCNV_TO_U_CALLBACK_STOP(ctx, args, units, len, reason, err);
}
static CDECL void tt_UCNV_TO_U_CALLBACK_SUBSTITUTE(const void *ctx, UConverterToUnicodeArgs *args, const char *units, int32_t len, UConverterCallbackReason reason, UErrorCode *err)
{
    if (!probe_to_u_cb(args, units, len, err)) return;
    UCNV_TO_U_CALLBACK_SUBSTITUTE(ctx, args, units, len, reason, err);
}

#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wdeprecated-declarations"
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
    if (cloned && cnv && U_SUCCESS(*status)) clone_ucnv_cb_bridges(cnv, cloned);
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
#pragma GCC diagnostic pop

static CDECL int32_t tt_u_formatMessage(const char *locale, const UChar *pattern, int32_t patternLength,
                                        UChar *result, int32_t resultLength, UErrorCode *status, ...)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
    if (U_FAILURE(*status)) return 0;
    std::string loc_c; const char *loc_p = nullptr;
    tt::TryBuf pat_c; const UChar *pat_p = nullptr; int32_t pat_l = 0;
    if (!probe_icu_cstr(locale, 256, loc_c, loc_p) || !probe_icu_out_uchar(result, resultLength)) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
    if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status)) return 0;
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pat_p, pat_l, false, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    int32_t r = u_vformatMessage(loc_p, pat_p, pat_l, result, resultLength, bridge.ap, status);
#else
    int32_t r = u_vformatMessage(loc_p, pat_p, pat_l, result, resultLength, ap, status);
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
    std::string loc_c; const char *loc_p = nullptr;
    tt::TryBuf pat_c; const UChar *pat_p = nullptr; int32_t pat_l = 0;
    if (!probe_icu_cstr(locale, 256, loc_c, loc_p) ||
        !probe_icu_out_uchar(result, resultLength) || (parseError && !tt_mem_writable(parseError, sizeof(*parseError)))) {
        *status = U_ILLEGAL_ARGUMENT_ERROR; return 0;
    }
    if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status)) return 0;
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pat_p, pat_l, false, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    int32_t r = u_vformatMessageWithError(loc_p, pat_p, pat_l, result, resultLength, parseError, bridge.ap, status);
#else
    int32_t r = u_vformatMessageWithError(loc_p, pat_p, pat_l, result, resultLength, parseError, ap, status);
#endif
    tt_va_end(ap);
    return r;
}

static CDECL void tt_u_parseMessage(const char *locale, const UChar *pattern, int32_t patternLength,
                                    const UChar *source, int32_t sourceLength, UErrorCode *status, ...)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return;
    if (U_FAILURE(*status)) return;
    std::string loc_c; const char *loc_p = nullptr;
    tt::TryBuf pat_c, src_c; const UChar *pat_p = nullptr, *src_p = nullptr; int32_t pat_l = 0, src_l = 0;
    if (!probe_icu_cstr(locale, 256, loc_c, loc_p)) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
    if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status) ||
        !probe_icu_uchar(source, sourceLength, src_c, src_p, src_l, status)) return;
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pat_p, pat_l, true, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    u_vparseMessage(loc_p, pat_p, pat_l, src_p, src_l, bridge.ap, status);
#else
    u_vparseMessage(loc_p, pat_p, pat_l, src_p, src_l, ap, status);
#endif
    tt_va_end(ap);
}

static CDECL void tt_u_parseMessageWithError(const char *locale, const UChar *pattern, int32_t patternLength,
                                             const UChar *source, int32_t sourceLength, UParseError *parseError,
                                             UErrorCode *status, ...)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return;
    if (U_FAILURE(*status)) return;
    std::string loc_c; const char *loc_p = nullptr;
    tt::TryBuf pat_c, src_c; const UChar *pat_p = nullptr, *src_p = nullptr; int32_t pat_l = 0, src_l = 0;
    if (!probe_icu_cstr(locale, 256, loc_c, loc_p) ||
        (parseError && !tt_mem_writable(parseError, sizeof(*parseError)))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
    if (!probe_icu_uchar(pattern, patternLength, pat_c, pat_p, pat_l, status) ||
        !probe_icu_uchar(source, sourceLength, src_c, src_p, src_l, status)) return;
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_pattern(pat_p, pat_l, true, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    u_vparseMessageWithError(loc_p, pat_p, pat_l, src_p, src_l, bridge.ap, parseError, status);
#else
    u_vparseMessageWithError(loc_p, pat_p, pat_l, src_p, src_l, ap, parseError, status);
#endif
    tt_va_end(ap);
}

static CDECL int32_t tt_umsg_format(const UMessageFormat *fmt, UChar *result, int32_t resultLength, UErrorCode *status, ...)
{
    if (!status || !tt_mem_writable(status, sizeof(*status))) return 0;
    if (U_FAILURE(*status)) return 0;
    if (!probe_icu_out_uchar(result, resultLength)) { *status = U_ILLEGAL_ARGUMENT_ERROR; return 0; }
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
    tt::TryBuf src_c; const UChar *src_p = nullptr; int32_t src_l = 0;
    if (count && !tt_mem_writable(count, sizeof(*count))) { *status = U_ILLEGAL_ARGUMENT_ERROR; return; }
    if (!probe_icu_uchar(source, sourceLength, src_c, src_p, src_l, status)) return;
    tt_va_list ap;
    tt_va_start(ap, status);
#if TT_64
    std::vector<bool> is_fp;
    analyze_msg_handle(fmt, true, is_fp);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    umsg_vparse(fmt, src_p, src_l, count, bridge.ap, status);
#else
    umsg_vparse(fmt, src_p, src_l, count, ap, status);
#endif
    tt_va_end(ap);
}

static CDECL int32_t tt_utrace_format(char *outBuf, int32_t capacity, int32_t indent, const char *fmt, ...)
{
    std::string fmt_c; const char *fmt_p = nullptr;
    if (!fmt || !probe_icu_cstr(fmt, (size_t)INT32_MAX, fmt_c, fmt_p)) return 0;
    if (capacity < 0 || (capacity > 0 && (!outBuf || !tt_mem_writable(outBuf, (size_t)capacity)))) return 0;
    tt_va_list ap;
    tt_va_start(ap, fmt);
#if TT_64
    size_t n = count_utrace_args(fmt_p);
    std::vector<bool> is_fp(n, false);
    SysVVaBridge bridge;
    bridge.build(ap, is_fp);
    int32_t r = utrace_vformat(outBuf, capacity, indent, fmt_p, bridge.ap);
#else
    int32_t r = utrace_vformat(outBuf, capacity, indent, fmt_p, ap);
#endif
    tt_va_end(ap);
    return r;
}

/* ------------------------------------------------------------------ Win11 ICU sort & grouping extensions */
extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
constexpr DWORD ICU_ERR_INVALID_HANDLE_     = 6u;
constexpr DWORD ICU_ERR_OUTOFMEMORY_        = 14u;
constexpr DWORD ICU_ERR_INVALID_PARAMETER_  = 87u;
constexpr DWORD ICU_ERR_INSUFFICIENT_BUF_   = 122u;
constexpr DWORD ICU_ERR_NOACCESS_           = 998u;
constexpr DWORD ICU_ERR_INVALID_FLAGS_      = 1004u;
constexpr DWORD ICU_LCMAP_SORTKEY_          = 0x00000400u;

struct IcuSortSlot {
    HANDLE handle = nullptr;
    UCollator *coll = nullptr;
    DWORD flags = 0;
    bool in_use = false;
};

struct IcuGroupSlot {
    HANDLE handle = nullptr;
    std::string locale;
    bool in_use = false;
};

pthread_mutex_t g_icu_ext_lock = PTHREAD_MUTEX_INITIALIZER;
std::unordered_map<uintptr_t, IcuSortSlot> g_icu_sort_slots;
std::unordered_map<uintptr_t, IcuGroupSlot> g_icu_group_slots;
uintptr_t g_icu_next_sort_handle = 0x53490001u;
uintptr_t g_icu_next_group_handle = 0x47490001u;

static bool read_icu_locale_arg(const WCHAR *wloc, std::string &out_ascii, DWORD *err_out)
{
    out_ascii.clear();
    if (!wloc) return true;
    std::u16string w;
    switch (tt_peek_cstr_u16(wloc, w, 128, false)) {
    case TT_PROBE_STR_OK: break;
    case TT_PROBE_STR_FAULT:
        if (err_out) *err_out = ICU_ERR_NOACCESS_;
        return false;
    default:
        if (err_out) *err_out = ICU_ERR_INVALID_PARAMETER_;
        return false;
    }
    out_ascii.reserve(w.size());
    for (char16_t ch : w) {
        if (ch > 0x7Fu) {
            if (err_out) *err_out = ICU_ERR_INVALID_PARAMETER_;
            return false;
        }
        char c = (char)ch;
        if (c == '-') c = '_';
        out_ascii.push_back(c);
    }
    return true;
}

static WINAPI HANDLE icu_SortGetHandle(const WCHAR *lpLocaleName, DWORD dwFlags, void *lpSortVersion)
{
    std::string loc;
    DWORD err = 0;
    if (!read_icu_locale_arg(lpLocaleName, loc, &err)) {
        if (err == ICU_ERR_NOACCESS_) {
            ULONG_PTR info[2] = { 0, (ULONG_PTR)lpLocaleName };
            tt_RaiseException(0xC0000005u, 0, 2, info);
        }
        tt_set_last_error(err);
        return nullptr;
    }
    if (lpSortVersion) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_range(lpSortVersion, sizeof(DWORD), &pst)) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return nullptr;
        }
    }
    UErrorCode status = U_ZERO_ERROR;
    UCollator *coll = ucol_open(loc.empty() ? "" : loc.c_str(), &status);
    if (U_FAILURE(status) || !coll) {
        tt_set_last_error(ICU_ERR_INVALID_PARAMETER_);
        return nullptr;
    }
    if (dwFlags & 0x00000001u /* NORM_IGNORECASE */)
        ucol_setStrength(coll, UCOL_SECONDARY);

    pthread_mutex_lock(&g_icu_ext_lock);
    uintptr_t raw = 0;
    do {
        raw = g_icu_next_sort_handle++;
        if (!raw) raw = g_icu_next_sort_handle++;
    } while (g_icu_sort_slots.count(raw));
    if (!tt::try_hash_insert_probe(g_icu_sort_slots)) {
        pthread_mutex_unlock(&g_icu_ext_lock);
        ucol_close(coll);
        tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return nullptr;
    }
    HANDLE h = (HANDLE)raw;
    IcuSortSlot &s = g_icu_sort_slots.emplace(raw, IcuSortSlot{}).first->second;
    s.handle = h;
    s.coll = coll;
    s.flags = dwFlags;
    s.in_use = true;
    pthread_mutex_unlock(&g_icu_ext_lock);
    return h;
}

static WINAPI BOOL icu_SortCloseHandle(HANDLE hSortHandle)
{
    if (!hSortHandle) return TRUE; /* Win11 26100: NULL handle succeeds without changing LastError */
    uintptr_t raw = (uintptr_t)hSortHandle;
    UCollator *coll = nullptr;
    pthread_mutex_lock(&g_icu_ext_lock);
    auto it = g_icu_sort_slots.find(raw);
    if (it == g_icu_sort_slots.end() || !it->second.in_use) {
        pthread_mutex_unlock(&g_icu_ext_lock);
        tt_set_last_error(ICU_ERR_INVALID_HANDLE_);
        return FALSE;
    }
    coll = it->second.coll;
    g_icu_sort_slots.erase(it);
    pthread_mutex_unlock(&g_icu_ext_lock);
    if (coll) ucol_close(coll);
    return TRUE;
}

static WINAPI int icu_SortGetSearchKey(HANDLE hSortHandle, DWORD dwFlags, const WCHAR *lpSrcStr, int cchSrc,
                                       BYTE *lpDestStr, int cchDest)
{
    if (!lpSrcStr || cchSrc < -1 || cchDest < 0 || (cchDest > 0 && !lpDestStr)) {
        tt_set_last_error(ICU_ERR_INVALID_PARAMETER_);
        return -1;
    }
    /* Win11 26100: LCMAP_SORTKEY is required; dwFlags=0 or bare NORM_IGNORECASE returns -1 with ERROR_INVALID_FLAGS (1004). */
    if ((dwFlags & ICU_LCMAP_SORTKEY_) == 0) {
        tt_set_last_error(ICU_ERR_INVALID_FLAGS_);
        return -1;
    }
    size_t src_len = 0;
    if (cchSrc == -1) {
        if (!tt_safe_cwcsnlen(lpSrcStr, (size_t)INT32_MAX, &src_len)) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return -1;
        }
    } else {
        src_len = (size_t)cchSrc;
        size_t src_bytes = 0;
        NTSTATUS pst = 0;
        if (src_len > 0 && (!tt::checked_mul(src_len, sizeof(WCHAR), &src_bytes) ||
                            !tt_probe_read_range(lpSrcStr, src_bytes, &pst))) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return -1;
        }
    }
    if (cchDest > 0) {
        NTSTATUS pst = 0;
        if (!tt_probe_write_range(lpDestStr, (size_t)cchDest, &pst)) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return -1;
        }
    }

    uintptr_t raw = (uintptr_t)hSortHandle;
    if (!raw) {
        tt_set_last_error(ICU_ERR_INVALID_HANDLE_);
        return -1;
    }
    tt::TryBuf src_copy;
    if (src_len > 0) {
        size_t src_bytes = 0;
        if (!tt::checked_mul(src_len, sizeof(UChar), &src_bytes) || !src_copy.resize(src_bytes)) {
            tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
            return -1;
        }
        if (!tt_peek_copy(src_copy.data(), lpSrcStr, src_bytes)) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return -1;
        }
    }

    pthread_mutex_lock(&g_icu_ext_lock);
    auto it = g_icu_sort_slots.find(raw);
    if (it == g_icu_sort_slots.end() || !it->second.in_use || !it->second.coll) {
        pthread_mutex_unlock(&g_icu_ext_lock);
        tt_set_last_error(ICU_ERR_INVALID_HANDLE_);
        return -1;
    }
    UCollator *coll = it->second.coll;
    UColAttributeValue prev_strength = ucol_getStrength(coll);
    if (dwFlags & 0x00000001u /* NORM_IGNORECASE */)
        ucol_setStrength(coll, UCOL_SECONDARY);
    const UChar *src_ptr = src_copy.size() ? reinterpret_cast<const UChar *>(src_copy.data()) : (const UChar *)u"";
    int32_t needed = ucol_getSortKey(coll, src_ptr, (int32_t)src_len, nullptr, 0);
    uint8_t *tmp = nullptr;
    bool oom = false;
    if (needed > 0 && cchDest > 0 && needed <= cchDest) {
        tmp = (uint8_t *)malloc((size_t)needed);
        if (!tmp) oom = true;
        else needed = ucol_getSortKey(coll, src_ptr, (int32_t)src_len, tmp, needed);
    }
    if (dwFlags & 0x00000001u)
        ucol_setStrength(coll, prev_strength);
    pthread_mutex_unlock(&g_icu_ext_lock);

    if (oom) {
        tt_set_last_error(8 /* ERROR_NOT_ENOUGH_MEMORY */);
        return -1;
    }
    if (needed <= 0) {
        free(tmp);
        tt_set_last_error(ICU_ERR_INVALID_PARAMETER_);
        return -1;
    }
    if (cchDest == 0) { free(tmp); return (int)needed; }
    if (needed > cchDest) {
        free(tmp);
        tt_set_last_error(ICU_ERR_INSUFFICIENT_BUF_);
        return -1;
    }
    bool ok = tt_poke_copy(lpDestStr, tmp, (size_t)needed);
    free(tmp);
    if (!ok) {
        tt_set_last_error(ICU_ERR_NOACCESS_);
        return -1;
    }
    return (int)needed;
}

static WINAPI HANDLE icu_GetDefaultICUGroupingLetters(const WCHAR *lpLocaleName)
{
    std::string loc;
    DWORD err = 0;
    if (!read_icu_locale_arg(lpLocaleName, loc, &err)) {
        tt_set_last_error(err);
        return nullptr;
    }
    if (loc.empty()) loc = "en_US";

    pthread_mutex_lock(&g_icu_ext_lock);
    uintptr_t raw = 0;
    do {
        raw = g_icu_next_group_handle++;
        if (!raw) raw = g_icu_next_group_handle++;
    } while (g_icu_group_slots.count(raw));
    if (!tt::try_hash_insert_probe(g_icu_group_slots)) {
        pthread_mutex_unlock(&g_icu_ext_lock);
        tt_set_last_error(8u /* ERROR_NOT_ENOUGH_MEMORY */);
        return nullptr;
    }
    HANDLE h = (HANDLE)raw;
    IcuGroupSlot &s = g_icu_group_slots.emplace(raw, IcuGroupSlot{}).first->second;
    s.handle = h;
    s.locale = std::move(loc);
    s.in_use = true;
    pthread_mutex_unlock(&g_icu_ext_lock);
    return h;
}

static WINAPI BOOL icu_CloseDefaultICUGroupingLetters(HANDLE hGrouping)
{
    if (!hGrouping) return TRUE; /* Win11 26100: NULL handle succeeds without changing LastError */
    uintptr_t raw = (uintptr_t)hGrouping;
    pthread_mutex_lock(&g_icu_ext_lock);
    auto it = g_icu_group_slots.find(raw);
    if (it == g_icu_group_slots.end() || !it->second.in_use) {
        pthread_mutex_unlock(&g_icu_ext_lock);
        tt_set_last_error(ICU_ERR_INVALID_HANDLE_);
        return FALSE;
    }
    g_icu_group_slots.erase(it);
    pthread_mutex_unlock(&g_icu_ext_lock);
    return TRUE;
}

static WINAPI int icu_GetICUGroupingLetter(HANDLE hGrouping, const WCHAR *lpSrcStr, int cchSrc, WCHAR *lpDestStr, int cchDest)
{
    if (!hGrouping) {
        ULONG_PTR info[2] = { 0, 0 };
        tt_RaiseException(0xC0000005u, 0, 2, info);
        tt_set_last_error(ICU_ERR_INVALID_HANDLE_);
        return 0;
    }
    if (!lpSrcStr || cchSrc < -1 || cchDest < 0 || (cchDest > 0 && !lpDestStr)) {
        tt_set_last_error(ICU_ERR_INVALID_PARAMETER_);
        return 0;
    }
    size_t src_len = 0;
    if (cchSrc == -1) {
        if (!tt_safe_cwcsnlen(lpSrcStr, (size_t)INT32_MAX, &src_len)) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return 0;
        }
    } else {
        src_len = (size_t)cchSrc;
        size_t src_bytes = 0;
        NTSTATUS pst = 0;
        if (src_len > 0 && (!tt::checked_mul(src_len, sizeof(WCHAR), &src_bytes) ||
                            !tt_probe_read_range(lpSrcStr, src_bytes, &pst))) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return 0;
        }
    }
    if (cchDest > 0) {
        size_t cb = 0;
        NTSTATUS pst = 0;
        if (!tt::checked_mul((size_t)cchDest, sizeof(WCHAR), &cb) || !tt_probe_write_range(lpDestStr, cb, &pst)) {
            tt_set_last_error(ICU_ERR_NOACCESS_);
            return 0;
        }
    }

    uintptr_t raw = (uintptr_t)hGrouping;
    pthread_mutex_lock(&g_icu_ext_lock);
    auto it = g_icu_group_slots.find(raw);
    bool valid = it != g_icu_group_slots.end() && it->second.in_use;
    pthread_mutex_unlock(&g_icu_ext_lock);
    if (!valid) {
        tt_set_last_error(ICU_ERR_INVALID_HANDLE_);
        return 0;
    }

    WCHAR bucket = (WCHAR)'#';
    if (src_len > 0) {
        UChar32 cp = (UChar32)lpSrcStr[0];
        if (src_len >= 2 && (cp & 0xFC00u) == 0xD800u && (lpSrcStr[1] & 0xFC00u) == 0xDC00u)
            cp = 0x10000 + (((cp - 0xD800) << 10) | (lpSrcStr[1] - 0xDC00));
        UErrorCode st = U_ZERO_ERROR;
        const UNormalizer2 *nfd = unorm2_getNFDInstance(&st);
        if (U_SUCCESS(st) && nfd) {
            UChar decomp[16] = {};
            int32_t dlen = unorm2_getDecomposition(nfd, cp, decomp, 16, &st);
            if (U_SUCCESS(st) && dlen > 0) cp = (UChar32)decomp[0];
        }
        if (u_isalpha(cp)) {
            UChar32 up = u_toupper(cp);
            bucket = (up <= 0xFFFF) ? (WCHAR)up : (WCHAR)'&';
        } else if (u_isdigit(cp)) {
            bucket = (WCHAR)'#';
        } else {
            bucket = (WCHAR)'&';
        }
    }
    if (cchDest == 0) return 2; /* 1 WCHAR + NUL */
    if (cchDest < 2) {
        tt_set_last_error(ICU_ERR_INSUFFICIENT_BUF_);
        return 0;
    }
    lpDestStr[0] = bucket;
    lpDestStr[1] = 0;
    return 2;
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
    TT_X(umsg_format), TT_X(umsg_parse), TT_X(utrace_format),
    { "SortGetHandle", (void *)icu_SortGetHandle },
    { "SortCloseHandle", (void *)icu_SortCloseHandle },
    { "SortGetSearchKey", (void *)icu_SortGetSearchKey },
    { "GetDefaultICUGroupingLetters", (void *)icu_GetDefaultICUGroupingLetters },
    { "GetICUGroupingLetter", (void *)icu_GetICUGroupingLetter },
    { "CloseDefaultICUGroupingLetters", (void *)icu_CloseDefaultICUGroupingLetters })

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
