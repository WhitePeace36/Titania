#ifndef TT_UTIL_VDSO_H
#define TT_UTIL_VDSO_H

#include <link.h>
#include <stdint.h>
#include <sys/auxv.h>

/* Executable PT_LOAD range of the kernel vDSO (AT_SYSINFO_EHDR).
 * Returns true and writes [*lo, *lo + *len) when a non-empty PF_X range is found. */
static inline bool tt_vdso_exec_range(uintptr_t *lo, uintptr_t *len)
{
    const uint8_t *b = (const uint8_t *)getauxval(AT_SYSINFO_EHDR);
    if (!b) return false;
    const ElfW(Ehdr) *eh = (const ElfW(Ehdr) *)b;
    const ElfW(Phdr) *ph = (const ElfW(Phdr) *)(b + eh->e_phoff);
    uintptr_t load = 0, rlo = 0, rhi = 0;
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type == PT_LOAD) {
            load = (uintptr_t)b - ph[i].p_vaddr + ph[i].p_offset;
            break;
        }
    }
    for (int i = 0; i < eh->e_phnum; i++) {
        if (ph[i].p_type != PT_LOAD || !(ph[i].p_flags & PF_X)) continue;
        uintptr_t l = load + ph[i].p_vaddr, h = l + ph[i].p_memsz;
        if (h <= l) continue;
        if (!rlo || l < rlo) rlo = l;
        if (h > rhi) rhi = h;
    }
    if (rhi <= rlo) return false;
    if (lo) *lo = rlo;
    if (len) *len = rhi - rlo;
    return true;
}

#endif /* TT_UTIL_VDSO_H */
