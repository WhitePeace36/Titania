/*
 * Lock-free, zero-guard cached builtin lookup wrappers (`TT_DEFINE_CACHED_API` / `TT_DEFINE_CACHED_DLL_API`).
 *
 * - Compile-time string-literal arrays (`tt::BuiltinLit`, enforced via C++20 `consteval`
 *   constructor) get a per-call-site BSS slot (`tt::BuiltinLitSlot`) checked with an
 *   acquire load + pointer equality on `(dll, name)` and populated via a cold `WINAPI`
 *   helper (`tt::builtin_lit_slot_slow`).
 *   - Non-constant expressions of bounded `const char (&)[N]` type (e.g. a same-length
 *     ternary `w ? "FooW" : "FooA"`, local `const char buf[N]`, or forwarding helper
 *     taking `const char (&)[N]`) are rejected at compile time instead of silently aliasing.
 *   - Even if a template non-type parameter instantiates two distinct literals sharing a
 *     lambda tag, the `(dll, name)` key check prevents aliasing and falls back to
 *     `tt_builtin_lookup` cleanly.
 * - Runtime `const char *` / non-const-array arguments dispatch directly to `WINAPI`
 *   `tt_builtin_lookup` with zero global pointer-keyed hash table.
 */
#pragma once
#include "titania.h"
#include <stddef.h>
#include <stdint.h>
#include <type_traits>

namespace tt {

struct BuiltinLit {
    const char *p;
    template <size_t N>
    consteval BuiltinLit(const char (&s)[N]) : p(s) {}
};

template <class T>
constexpr bool builtin_is_const_char_arr_v =
    std::is_bounded_array_v<std::remove_reference_t<T>> &&
    std::is_same_v<std::remove_extent_t<std::remove_reference_t<T>>, const char>;

struct BuiltinLitSlot {
    void *fn;
    const char *dll;
    const char *name;
    uint8_t state;      /* 0 = empty, 1 = writing, 2 = published */
};

template <int = 0>
inline WINAPI __attribute__((noinline, cold)) void *builtin_lit_slot_slow(
    BuiltinLitSlot *s, const char *dll, const char *name)
{
    void *f = tt_builtin_lookup(dll, name);
    if (f && __atomic_load_n(&s->state, __ATOMIC_RELAXED) == 0) {
        uint8_t exp = 0;
        if (__atomic_compare_exchange_n(&s->state, &exp, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
            s->dll = dll;
            s->name = name;
            s->fn = f;
            __atomic_store_n(&s->state, 2, __ATOMIC_RELEASE);
        }
    }
    return f;
}

} // namespace tt

#define TT_DEFINE_CACHED_API(fn_name)                                                                           \
    template <class F, class Tag = decltype([] {})>                                                             \
    __attribute__((always_inline)) static inline F fn_name(tt::BuiltinLit dll, tt::BuiltinLit name)             \
    {                                                                                                           \
        static tt::BuiltinLitSlot slot = {};                                                                    \
        if (__builtin_expect(                                                                                   \
                __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE) == 2 && slot.dll == dll.p && slot.name == name.p,\
                1))                                                                                             \
            return reinterpret_cast<F>(slot.fn);                                                                \
        return reinterpret_cast<F>(tt::builtin_lit_slot_slow(&slot, dll.p, name.p));                            \
    }                                                                                                           \
    template <class F, class D, class N>                                                                        \
    requires (!(tt::builtin_is_const_char_arr_v<D> && tt::builtin_is_const_char_arr_v<N>))                      \
    __attribute__((always_inline)) static inline F fn_name(D &&dll, N &&name)                                   \
    {                                                                                                           \
        return reinterpret_cast<F>(tt_builtin_lookup(dll, name));                                               \
    }

#define TT_DEFINE_CACHED_DLL_API(fn_name, dll_lit)                                                              \
    template <class F, class Tag = decltype([] {})>                                                             \
    __attribute__((always_inline)) static inline F fn_name(tt::BuiltinLit name)                                 \
    {                                                                                                           \
        static tt::BuiltinLitSlot slot = {};                                                                    \
        const char *const dll_p = (dll_lit);                                                                    \
        if (__builtin_expect(                                                                                   \
                __atomic_load_n(&slot.state, __ATOMIC_ACQUIRE) == 2 && slot.dll == dll_p &&                     \
                slot.name == name.p,                                                                            \
                1))                                                                                             \
            return reinterpret_cast<F>(slot.fn);                                                                \
        return reinterpret_cast<F>(tt::builtin_lit_slot_slow(&slot, dll_p, name.p));                            \
    }                                                                                                           \
    template <class F, class N>                                                                                 \
    requires (!tt::builtin_is_const_char_arr_v<N>)                                                              \
    __attribute__((always_inline)) static inline F fn_name(N &&name)                                            \
    {                                                                                                           \
        return reinterpret_cast<F>(tt_builtin_lookup((dll_lit), name));                                         \
    }
