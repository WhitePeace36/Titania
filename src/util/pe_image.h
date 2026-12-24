#pragma once
#include <stddef.h>
#include <stdint.h>

/* A PE file in memory, as Windows' memory manager lays it out. */

/* Which bytes of the file a section has in memory: their number from its VirtualAddress on, *off: where they are in the file. Pages
 * are mapped whole: what the file has behind VirtualSize is there up to the end of the last page (recorded on Windows 11 26100:
 * probe_images, pi_slack.dll.bytes*). file_size: SIZE_MAX where the caller's read ends with the file. */
static inline size_t tt_pe_section_bytes(uint32_t align, uint32_t vsize, uint32_t va, uint32_t raw, uint32_t ptr,
                                         size_t image_size, size_t file_size, size_t *off)
{
    const uint64_t vs = vsize ? vsize : raw, pages = (vs + 0xFFFu) & ~(uint64_t)0xFFFu;
    uint64_t len = raw < vs ? raw : vs;
    *off = ptr;
    if (!raw) return 0;
    if (align >= 0x1000u && (ptr & 0x1FFu)) {   /* rounded down to a sector, with the file's bytes to the page's end (kernel32:loader) */
        *off = ptr & ~(size_t)0x1FFu;
        len = pages;
    } else if (align < 0x1000u ? ptr == va : !(va & 0xFFFu)) {   /* below a page the file is mapped as it is: the next section's bytes are its own */
        len = align < 0x1000u || raw < pages ? raw : pages;
    }
    if (va >= image_size || *off >= file_size) return 0;
    if (len > image_size - va) len = image_size - va;
    if (len > file_size - *off) len = file_size - *off;
    return (size_t)len;
}

/* whether Windows' memory manager relocates the image itself, one copy for the module and every view of its file: DYNAMIC_BASE */
static inline bool tt_pe_kernel_relocates(uint16_t file_chars, uint16_t dll_chars, uint32_t align, bool has_cor)
{
    return (dll_chars & 0x0040u) && !(file_chars & 0x0001u /* RELOCS_STRIPPED */) && align >= 0x1000u && !(align % 0x1000u) && !has_cor;
}
