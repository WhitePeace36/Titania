#ifndef TT_UTIL_COM_SLOTS_H
#define TT_UTIL_COM_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include "titania.h"
#include "guest_probe.h"
#include "code_ptr.h"

static inline WINAPI __attribute__((always_inline, no_stack_protector)) bool tt_com_slot_ok(
    const uint8_t *base, size_t idx, void **out)
{
    void *fn = nullptr;
    if (!tt_probe_peek_copy(&fn, base + idx * sizeof(void *), sizeof(void *))) return false;
    if (!tt_code_callable(fn)) return false;
    if (out) *out = fn;
    return true;
}

/* Read and validate a single COM vtable slot in one snapshot (zero double-fetch TOCTOU).
 * Uses out-of-line WINAPI tt_probe_peek_copy (0 COMDAT tt_peek_table relocs, 0 XMM6-15 spills). */
static inline WINAPI __attribute__((no_stack_protector)) bool tt_peek_com_slot(
    const void *obj, size_t slot, void **fn_out, bool check_iunk = true)
{
    uintptr_t oa = (uintptr_t)obj;
    if (!oa || oa + sizeof(void *) - 1u < oa) return false;
    void *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, obj, sizeof(void *)) || !vtbl) return false;
    uintptr_t va = (uintptr_t)vtbl;
    size_t max_slot = (check_iunk && slot < 2u) ? 2u : slot;
    size_t vbytes = 0;
    if (max_slot == SIZE_MAX || !tt::checked_mul(max_slot + 1u, sizeof(void *), &vbytes) || va + vbytes - 1u < va) return false;
    if (!tt_mem_readable(vtbl, vbytes)) return false;
    const uint8_t *base = static_cast<const uint8_t *>(vtbl);
    void *target = nullptr;
    if (check_iunk) {
        for (size_t i = 0; i < 3u; i++) {
            void *tmp = nullptr;
            if (!tt_com_slot_ok(base, i, &tmp)) return false;
            if (i == slot) target = tmp;
        }
        if (slot > 2u && !tt_com_slot_ok(base, slot, &target)) return false;
    } else {
        if (!tt_com_slot_ok(base, slot, &target)) return false;
    }
    if (fn_out) *fn_out = target;
    return true;
}

/* Probe a guest COM object whose vtable may be sparse (e.g. mocks populating
 * only the called slots). Verifies the vtable is readable through max(slots)
 * and that each requested slot (plus IUnknown 0..2 when check_iunk is true)
 * holds a non-null callable function pointer, using a single vtable snapshot. */
static inline WINAPI __attribute__((no_stack_protector)) bool tt_probe_com_slots(const void *obj, std::initializer_list<size_t> slots, bool check_iunk = true)
{
    uintptr_t oa = (uintptr_t)obj;
    if (!oa || oa + sizeof(void *) - 1u < oa) return false;
    size_t max_slot = check_iunk ? 2u : 0u;
    for (size_t s : slots) if (s > max_slot) max_slot = s;
    void *vtbl = nullptr;
    if (!tt_probe_peek_copy(&vtbl, obj, sizeof(void *)) || !vtbl) return false;
    uintptr_t va = (uintptr_t)vtbl;
    size_t vbytes = 0;
    if (max_slot == SIZE_MAX || !tt::checked_mul(max_slot + 1u, sizeof(void *), &vbytes) || va + vbytes - 1u < va) return false;
    if (!tt_mem_readable(vtbl, vbytes)) return false;
    const uint8_t *base = static_cast<const uint8_t *>(vtbl);
    if (check_iunk && (!tt_com_slot_ok(base, 0, nullptr) || !tt_com_slot_ok(base, 1, nullptr) || !tt_com_slot_ok(base, 2, nullptr))) return false;
    for (size_t s : slots) if (!(check_iunk && s <= 2u) && !tt_com_slot_ok(base, s, nullptr)) return false;
    return true;
}

#endif
