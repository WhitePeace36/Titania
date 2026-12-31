/* Per-fiber host-TLS slots swapped on SwitchToFiber (fiber.cpp) and freed on DeleteFiber / thread exit.
 * Never store &tls_var or T& to OS-thread TLS across guest callbacks: use FiberVal<T> (inline scalars/pointers)
 * or FiberObj<T> (lazily heap-allocated structs/containers with automatic teardown). */
#pragma once
#include "titania.h"
#include <new>
#include <string.h>
#include <type_traits>

struct tt_fiber_tls_slot {
    uintptr_t val;
    void (*dtor)(void *);
};
struct tt_fiber_tls {
    tt_fiber_tls_slot *slots;
    uint32_t cap;
    uint64_t id;
};

extern __attribute__((visibility("hidden"), tls_model("local-exec"))) __thread tt_fiber_tls *tt_cur_fiber_tls;
extern "C" WINAPI __attribute__((visibility("hidden"), noinline, cold)) uint32_t tt_fiber_tls_key_init(uint32_t *slot);
extern "C" WINAPI __attribute__((visibility("hidden"), noinline, cold)) tt_fiber_tls *tt_fiber_tls_ensure(uint32_t key);
extern "C" WINAPI __attribute__((visibility("hidden"), noinline, cold)) void *tt_fiber_tls_get_or_init(
    uint32_t key, void *(*init)(void), void (*dtor)(void *));
extern "C" WINAPI __attribute__((visibility("hidden"), noinline, cold)) uint64_t tt_fiber_id_slow(void);
extern "C" __attribute__((visibility("hidden"))) void tt_fiber_tls_free(void *raw);

/* Stable monotonic per-fiber ID (swapped on SwitchToFiber, preserved across ConvertThreadToFiber/ConvertFiberToThread). */
static inline __attribute__((always_inline)) uint64_t tt_fiber_id(void)
{
    tt_fiber_tls *t = tt_cur_fiber_tls;
    if (__builtin_expect(t != nullptr && t->id != 0, 1)) return t->id;
    return tt_fiber_id_slow();
}

namespace tt {

template <class T>
class FiberVal {
    static_assert(sizeof(T) <= sizeof(uintptr_t) && std::is_trivially_copyable_v<T>,
                  "FiberVal<T> requires a trivially copyable type fitting in uintptr_t");
    uint32_t key_ = 0;

    __attribute__((always_inline)) uint32_t key()
    {
        uint32_t k = __atomic_load_n(&key_, __ATOMIC_ACQUIRE);
        if (__builtin_expect(k != 0, 1)) return k - 1u;
        return tt_fiber_tls_key_init(&key_);
    }

public:
    __attribute__((always_inline)) T get_from(const tt_fiber_tls *t) const
    {
        uint32_t k = __atomic_load_n(&key_, __ATOMIC_ACQUIRE);
        if (__builtin_expect(k != 0 && t != nullptr && (k - 1u) < t->cap, 1)) {
            T v{};
            memcpy(&v, &t->slots[k - 1u].val, sizeof(T));
            return v;
        }
        return T{};
    }

    __attribute__((always_inline)) T get() const { return get_from(tt_cur_fiber_tls); }

    __attribute__((always_inline)) bool set(T v)
    {
        uintptr_t raw = 0;
        memcpy(&raw, &v, sizeof(T));
        uint32_t k = key();
        tt_fiber_tls *t = tt_cur_fiber_tls;
        if (__builtin_expect(!t || k >= t->cap, 0)) {
            if (!raw) return true;
            t = tt_fiber_tls_ensure(k);
            if (__builtin_expect(!t, 0)) return false;
        }
        t->slots[k].val = raw;
        return true;
    }

    template <class U = T, std::enable_if_t<std::is_same_v<U, int>, int> = 0>
    __attribute__((always_inline)) bool inc()
    {
        return set(get() + 1);
    }

    template <class U = T, std::enable_if_t<std::is_same_v<U, int>, int> = 0>
    __attribute__((always_inline)) void dec()
    {
        int v = get();
        if (v > 0) set(v - 1);
    }
};

template <class T>
class FiberObj {
    uint32_t key_ = 0;

    static void *init_obj() { return new (std::nothrow) T(); }
    static void dtor_obj(void *p) { delete static_cast<T *>(p); }

    __attribute__((always_inline)) uint32_t key()
    {
        uint32_t k = __atomic_load_n(&key_, __ATOMIC_ACQUIRE);
        if (__builtin_expect(k != 0, 1)) return k - 1u;
        return tt_fiber_tls_key_init(&key_);
    }

public:
    __attribute__((always_inline)) T *peek_from(const tt_fiber_tls *t) const
    {
        uint32_t k = __atomic_load_n(&key_, __ATOMIC_ACQUIRE);
        if (__builtin_expect(k != 0 && t != nullptr && (k - 1u) < t->cap, 1))
            return static_cast<T *>((void *)t->slots[k - 1u].val);
        return nullptr;
    }

    __attribute__((always_inline)) T *peek() const { return peek_from(tt_cur_fiber_tls); }

    __attribute__((always_inline)) T *get()
    {
        uint32_t k = key();
        tt_fiber_tls *t = tt_cur_fiber_tls;
        if (__builtin_expect(t != nullptr && k < t->cap, 1)) {
            if (void *p = (void *)t->slots[k].val; __builtin_expect(p != nullptr, 1))
                return static_cast<T *>(p);
        }
        return static_cast<T *>(tt_fiber_tls_get_or_init(k, init_obj, dtor_obj));
    }
};

}
