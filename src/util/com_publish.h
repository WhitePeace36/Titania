/*
 * Fault-safe COM / WinRT interface out-parameter publishing (H84-AV-12).
 * Always-inline publish templates over non-COMDAT, no-stack-protector WINAPI
 * by-value poke helpers:
 *   - zero tt_peek_table relocations in COMDAT sections,
 *   - zero address-taken stack locals in callers (no __stack_chk_fail / no 10-XMM spills),
 *   - zero outlined com_publish symbols in nm -C.
 */
#ifndef TT_COM_PUBLISH_H
#define TT_COM_PUBLISH_H

#include "guest_copy.h"
#include "guest_probe.h"
#include <stdint.h>

extern "C" WINAPI void tt_com_release_safe_ms(void *p);

namespace tt {

/* Non-COMDAT, no-stack-protector WINAPI by-value pokes (single mov + tt_peek_table). */
[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool com_poke_ptr_ms(void **dst, void *val)
{
    uintptr_t a = (uintptr_t)dst;
    if (__builtin_expect(!a || a + sizeof(void *) - 1u < a, 0)) return false;
    return tt_poke<false>(dst, val);
}

[[gnu::noinline, gnu::noipa, gnu::used, gnu::section(".text"), gnu::no_stack_protector]]
static WINAPI bool com_poke_u32_ms(uint32_t *dst, uint32_t val)
{
    uintptr_t a = (uintptr_t)dst;
    if (__builtin_expect(!a || a + sizeof(uint32_t) - 1u < a, 0)) return false;
    return tt_poke<false>(dst, val);
}

/* Fault-safe clear of a guest pointer out-parameter (*out = nullptr). */
template <typename T>
static inline __attribute__((always_inline)) bool com_clear(T **out)
{
    return tt_probe_out_ptr_ms(reinterpret_cast<void **>(out));
}

/* Fault-safe publish of an already-referenced (e.g. newly allocated) interface `iface`
 * owned by `owner`. Returns E_OUTOFMEMORY if !owner; rolls back owner->Release() on fault. */
template <typename Out, typename Iface, typename Owner>
static inline __attribute__((always_inline)) HRESULT com_publish_owned(Out **out, Iface *iface, Owner *owner)
{
    if (__builtin_expect(!owner, 0)) return E_OUTOFMEMORY;
    Out *p = static_cast<Out *>(iface);
    if (__builtin_expect(!com_poke_ptr_ms(reinterpret_cast<void **>(out), const_cast<void *>(static_cast<const void *>(p))), 0)) {
        owner->Release();
        return E_POINTER;
    }
    return S_OK;
}

template <typename Out, typename Obj>
static inline __attribute__((always_inline)) HRESULT com_publish_owned(Out **out, Obj *obj)
{
    return com_publish_owned(out, obj, obj);
}

/* Fault-safe AddRef + publish for an existing internal COM object or sub-interface `iface`
 * owned by `owner`. AddRefs before writing *out to avoid concurrent-reader UAF; rolls back
 * owner->Release() and returns E_POINTER if writing *out faults. */
template <typename Out, typename Iface, typename Owner>
static inline __attribute__((always_inline)) HRESULT com_publish(Out **out, Iface *iface, Owner *owner)
{
    if (__builtin_expect(!out, 0)) return E_POINTER;
    Out *p = static_cast<Out *>(iface);
    owner->AddRef();
    if (__builtin_expect(!com_poke_ptr_ms(reinterpret_cast<void **>(out), const_cast<void *>(static_cast<const void *>(p))), 0)) {
        owner->Release();
        return E_POINTER;
    }
    return S_OK;
}

template <typename Out, typename Obj>
static inline __attribute__((always_inline)) HRESULT com_publish(Out **out, Obj *obj)
{
    return com_publish(out, obj, obj);
}

/* Fault-safe publish of a nullable already-referenced guest/foreign COM object.
 * Rolls back via tt_com_release_safe_ms on write fault. */
template <typename Out, typename Obj>
static inline __attribute__((always_inline)) HRESULT com_publish_guest_owned(Out **out, Obj *obj)
{
    Out *p = static_cast<Out *>(obj);
    if (__builtin_expect(!com_poke_ptr_ms(reinterpret_cast<void **>(out), const_cast<void *>(static_cast<const void *>(p))), 0)) {
        if (obj) tt_com_release_safe_ms(obj);
        return E_POINTER;
    }
    return S_OK;
}

} // namespace tt

#endif
