#ifndef TT_UTIL_COM_SLOTS_H
#define TT_UTIL_COM_SLOTS_H

#include <cstddef>
#include <cstdint>
#include <cstring>
#include <initializer_list>
#include "titania.h"
#include "guest_probe.h"
#include "code_ptr.h"

/* Probe a guest COM object whose vtable may be sparse (e.g. mocks populating
 * only the called slots). Verifies the vtable is readable through max(slots)
 * and that each requested slot (plus IUnknown 0..2 when check_iunk is true)
 * holds a non-null callable function pointer. */
static inline WINAPI __attribute__((no_stack_protector)) bool tt_probe_com_slots(const void *obj, std::initializer_list<size_t> slots, bool check_iunk = true)
{
    size_t max_slot = check_iunk ? 2 : 0;
    for (size_t s : slots) if (s > max_slot) max_slot = s;
    if (!tt_probe_com_iface(obj, max_slot + 1, false)) return false;
    const void *vtbl = nullptr;
    memcpy(&vtbl, obj, sizeof(void *));
    const uint8_t *base = static_cast<const uint8_t *>(vtbl);
    auto check = [&](size_t idx) -> bool {
        const void *fn = nullptr;
        memcpy(&fn, base + idx * sizeof(void *), sizeof(void *));
        return tt_code_callable(fn);
    };
    if (check_iunk && (!check(0) || !check(1) || !check(2))) return false;
    for (size_t s : slots) if (!(check_iunk && s <= 2) && !check(s)) return false;
    return true;
}

#endif
