/* file_map.cpp: file mappings, SEC_IMAGE sections, views (split from file.cpp) */
#include "file_internal.h"
#include "module_lookup.h"
#include "util/handle_rights.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/sa_copy.h"
#include "util/pe_view.h"
#include "util/pe_image.h"
#include "util/rwlock.h"
#include "util/share_map.h"
#include "util/fd_io.h"
#include "util/open_eintr.h"
#include "util/readlink_str.h"
#include "util/named_object.h"
#include "util/try_alloc.h"
#include "nt_internal.h"
#include "builtin_image.h"
#include <map>
#include <unordered_map>
extern bool tt_fd_path(int fd, std::string *out);

/* ------------------------------------------------------------------ file mappings */

/* ------------------------------------------------------------------ SEC_IMAGE sections
 * CreateFileMapping(file, ... | SEC_IMAGE): views of the PE file laid out as an image (headers, each
 * section at its RVA, the rest zero, unrelocated so user-mode applies local fixups once when
 * NtMapViewOfSection returns STATUS_IMAGE_NOT_AT_BASE), as the Windows memory manager maps them.
 * The .NET runtime reads assemblies this way (mscorlib.dll's metadata through a flat view was
 * garbage: "mscorlib.dll could not be opened"). The views are private copies: nothing writes back
 * to the file. */
namespace tt_loader { bool in_system_dir(const char *unix_path); }   /* loader.cpp */
uintptr_t tt_max_app_address(void);
uintptr_t tt_vm_place_top(void);   /* the highest address for what is placed without one */
void tt_memory_set_alloc_prot(void *alloc_base, DWORD prot);   /* kernel32_vm.cpp */
void *tt_vm_map(void *addr, size_t size, int prot, unsigned flags);   /* kernel32.cpp */
void tt_vm_unmap(void *addr, size_t size);
bool tt_vm_away_drain_sync(void);   /* kernel32_vm.cpp */
uintptr_t tt_vm_find(size_t size, uintptr_t lo, uintptr_t hi, size_t align, bool top_down);   /* kernel32_vm.cpp */
int tt_builtin_image_view_fill(uint8_t *base, size_t size);   /* loader.cpp */
const void *tt_share_image_by_stat(const struct stat &st);   /* share.cpp */
tt_share *tt_share_image_hold(dev_t dev, ino_t ino);         /* share.cpp */
void tt_share_image_drop(tt_share *s);                       /* share.cpp */
struct tt_img_hold {
    tt_share *s;
    explicit tt_img_hold(tt_share *s_ = nullptr) : s(s_) { tt_nosuspend_enter(); }
    ~tt_img_hold() { if (s) tt_share_image_drop(s); tt_nosuspend_leave(); }
    tt_img_hold(const tt_img_hold &) = delete;
    tt_img_hold &operator=(const tt_img_hold &) = delete;
};
void tt_memory_register_flags(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base, uint8_t flags);   /* kernel32_vm.cpp */
void tt_memory_unregister_unmap(void *base, size_t size);   /* kernel32_vm.cpp */
void tt_memory_register_file_view(void *base, size_t size, DWORD prot, tt_share *mark);
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
namespace {
struct pe_layout {
    uint32_t image_size, headers, align;
    uint64_t image_base;
    uint16_t file_chars, dll_chars;
    uint32_t reloc_rva, reloc_size;
    bool pe64, has_cor;
};
/* a valid PE image of either architecture (Windows maps any machine with SEC_IMAGE) */
bool pe_layout_of(int fd, pe_layout *l, tt::TryBuf &hdr)
{
    if (!hdr.resize(4096)) return false;
    ssize_t n = tt_pread_some(fd, hdr.bytes(), hdr.size(), 0);
    if (n < 0x40) return false;
    tt_pe_view pe{};
    size_t need = 0;
    if (!tt_pe_parse(hdr.bytes(), (size_t)n, &pe, false)) {
        if ((uint64_t)n != hdr.size() || hdr.bytes()[0] != 'M' || hdr.bytes()[1] != 'Z') return false;
        uint32_t e_lfanew = tt_pe_rd32(hdr.bytes() + 0x3Cu);
        uint8_t coff[24];
        if (e_lfanew < 0x40u || tt_pread_some(fd, coff, sizeof coff, (off_t)e_lfanew) != (ssize_t)sizeof coff ||
            tt_pe_rd32(coff) != 0x00004550u)
            return false;
        uint16_t num_sec = tt_pe_rd16(coff + 6u);
        uint16_t opt_sz = tt_pe_rd16(coff + 20u);
        if (__builtin_add_overflow((size_t)e_lfanew, (size_t)24u + opt_sz, &need) ||
            __builtin_add_overflow(need, (size_t)num_sec * 40u, &need))
            return false;
    } else if (!pe.sections_in_buf) {
        /* a section table that ends beyond the first 4 KiB (review 75 F4): the headers are read up to its end */
        if ((uint64_t)n != hdr.size() || __builtin_add_overflow(pe.sections_off, (size_t)pe.num_sections * 40u, &need))
            return false;
    }
    if (need) {
        struct stat st{};
        if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && (st.st_size < 0 || (uint64_t)need > (uint64_t)st.st_size))
            return false;
        if (!hdr.resize(need)) return false;
        n = tt_pread_some(fd, hdr.bytes(), need, 0);
        if (n < 0 || !tt_pe_parse(hdr.bytes(), (size_t)n, &pe, true)) return false;
    }
    l->pe64 = pe.is_pe64;
    /* a 32-bit (WOW64) process maps PE32+ images of x86-64 only (Windows 26100: kernel32:loader 1295) */
    if (pe.is_pe64 ? (pe.machine != 0x8664u && (pe.machine != 0xAA64u || !TT_64)) : (pe.machine != 0x014Cu)) return false;
    l->align = pe.section_align;
    l->image_size = pe.size_of_image;
    l->headers = pe.size_of_headers;
    l->image_base = pe.image_base;
    l->file_chars = pe.characteristics;
    l->dll_chars = pe.dll_characteristics;
    tt_pe_dir(&pe, 5 /* DIR_BASERELOC */, &l->reloc_rva, &l->reloc_size);
    uint32_t cor_rva = 0, cor_sz = 0;
    tt_pe_dir(&pe, 14 /* DIR_COM_DESCRIPTOR */, &cor_rva, &cor_sz);
    l->has_cor = (cor_rva != 0 && cor_sz != 0);
    if (!l->image_size || l->image_size > 0x7FFF0000u || l->headers > l->image_size || !l->align) return false;
    return true;
}
/* Returns bitmask: bit0=R, bit1=W, bit2=X */
uint8_t section_rwx_of(uint32_t ch)
{
    uint8_t m = 0;
    if (ch & 0x40000000u) m |= 1u;
    if (ch & 0x80000000u) m |= 2u;
    if (ch & 0x20000000u) m |= 4u;
    return m;
}
DWORD win_prot_of_rwx(uint8_t m)
{
    if (m & 4u) return (m & 2u) ? 0x80 : ((m & 1u) ? 0x20 : 0x10);
    if (m & 2u) return 0x08;
    return (m & 1u) ? 0x02 : 0x01;
}
struct image_view_info { size_t size; bool dbg_reported; tt_share *mark; };
std::map<uintptr_t, image_view_info> image_views;
alignas(64) size_t image_views_n;
alignas(64) pthread_mutex_t image_views_lock = PTHREAD_MUTEX_INITIALIZER;
constexpr size_t SEC_RELOC_SLOTS = 64;
alignas(64) uint32_t sec_reloc_base_count;
alignas(64) uint32_t sec_reloc_slots[SEC_RELOC_SLOTS];
alignas(64) tt::FastRwLock sec_reloc_lock;
std::unordered_map<tt_object *, uint64_t> sec_reloc_base;
inline size_t sec_reloc_slot(const tt_object *o)
{
    return (size_t)(((uint64_t)(uintptr_t)o * 0x9e3779b97f4a7c15ULL) >> 58);
}

/* In-kernel base relocation for DYNAMIC_BASE SEC_IMAGE sections (Win11 MiRelocateImage):
 * two-pass so an invalid relocation block never leaves dst partially mutated. */
bool apply_image_relocations(uint8_t *dst, size_t img_size, uint32_t pe, uint16_t ohsize, uint16_t nsec,
                             uint32_t hdr_size, uint32_t reloc_rva, uint32_t reloc_size, int64_t delta)
{
    if (!delta || !reloc_rva || !reloc_size) return true;
    if (reloc_rva > img_size || reloc_size > img_size - reloc_rva) return false;
    uint64_t sec_end = (uint64_t)pe + 24u + ohsize + 40ull * nsec;
    uint64_t hdr_end = std::max<uint64_t>(0x40u, hdr_size);
    uint64_t reloc_end = (uint64_t)reloc_rva + reloc_size;
    static const uint8_t width[16] = { 0, 2, 2, 4, 2, 0, 0, 0, 0, 0, 8 };
    for (int pass = 0; pass < 2; pass++) {
        const uint8_t *p = dst + reloc_rva, *end = p + reloc_size;
        while ((size_t)(end - p) >= 8u) {
            uint32_t page = 0, blk = 0;
            memcpy(&page, p, 4); memcpy(&blk, p + 4, 4);
            if (!blk) break;
            if (blk < 8u || blk > (size_t)(end - p) || page >= img_size) return false;
            uint32_t count = (blk - 8u) / 2u;
            for (uint32_t k = 0; k < count; k++) {
                uint16_t ent = 0;
                memcpy(&ent, p + 8 + (size_t)k * 2u, 2);
                uint8_t ty = (uint8_t)(ent >> 12);
                uint32_t off = ent & 0xFFFu;
                uint8_t w = width[ty];
                if (ty != 0 && !w) return false;
                if (ty == 4 && k + 1u >= count) return false;
                if (w) {
                    if (off + w > img_size - page) return false;
                    uint64_t lo = (uint64_t)page + off, hi = lo + w;
                    if (lo < hdr_end || (lo < sec_end && hi > pe) || (lo < reloc_end && hi > reloc_rva)) return false;
                    if (pass == 1) {
                        uint8_t *at = dst + page + off;
                        if (ty == 1) { uint16_t v; memcpy(&v, at, 2); v = (uint16_t)(v + (uint16_t)((uint64_t)delta >> 16)); memcpy(at, &v, 2); }
                        else if (ty == 2) { uint16_t v; memcpy(&v, at, 2); v = (uint16_t)(v + (uint16_t)(delta & 0xFFFF)); memcpy(at, &v, 2); }
                        else if (ty == 3) { uint32_t v; memcpy(&v, at, 4); v += (uint32_t)delta; memcpy(at, &v, 4); }
                        else if (ty == 4) {
                            uint16_t hi16, low_adj = 0;
                            memcpy(&hi16, at, 2);
                            memcpy(&low_adj, p + 8 + (size_t)(k + 1u) * 2u, 2);
                            uint32_t v = ((uint32_t)hi16 << 16) + (uint32_t)(int32_t)(int16_t)low_adj + (uint32_t)delta + 0x8000u;
                            hi16 = (uint16_t)(v >> 16);
                            memcpy(at, &hi16, 2);
                        } else if (ty == 10) { uint64_t v; memcpy(&v, at, 8); v += (uint64_t)delta; memcpy(at, &v, 8); }
                    }
                }
                if (ty == 4) k++;
            }
            p += blk;
        }
    }
    return true;
}

/* Where the module of the image file fd lies, 0: not loaded, or not relocated by the memory manager. Windows keeps one
 * relocated copy of a DYNAMIC_BASE image, so every view has the header and the code of the loaded one, wherever it lies:
 * the program and its DLLs (probe_images, *.section.*), found by the file itself, not its name; a built-in DLL's file in
 * the system folder, or its \KnownDlls section (sweep274; a memfd with the DLL's name: open_known_dll_section). */
static uint64_t loaded_module_base(int fd, const pe_layout &l, const tt::TryBuf &hdr, size_t img_size, const struct stat *known_st = nullptr)
{
    if (l.pe64 != (bool)TT_64) return 0;
    if (tt_pe_kernel_relocates(l.file_chars, l.dll_chars, l.align, l.has_cor)) {
        struct stat st;
        const struct stat *pst = known_st;
        if (!pst && !fstat(fd, &st)) pst = &st;
        if (pst)
            if (const void *b = tt_share_image_by_stat(*pst))
                return tt::with_module_by_addr(b, [&](tt_module *m) {
                    return m && m->base == b && m->size == img_size ? (uint64_t)(uintptr_t)b : 0;
                });
    }
    if (!tt_builtin_image_nt_off(hdr.bytes(), hdr.size())) return 0;
    std::string path;
    if (tt_fd_path(fd, &path)) {
        if (!tt_loader::in_system_dir(path.c_str())) return 0;
    } else {
        char link[64];
        std::string name;
        snprintf(link, sizeof link, "/proc/self/fd/%d", fd);
        if (!tt_readlink_str(link, name) || name.size() < 17 ||
            name.compare(0, 7, "/memfd:") || name.compare(name.size() - 10, 10, " (deleted)")) return 0;
        if (!tt::try_str_reserve(path, name.size() - 17)) return 0;
        path.assign(name.data() + 7, name.size() - 17);
    }
    return tt::with_module_by_name(path.c_str(), [&](tt_module *m) {
        return m && m->builtin && m->size == img_size ? (uint64_t)(uintptr_t)m->base : 0;
    });
}

void *map_image_view(int fd, tt_object *sec_obj, void *want, uint64_t off, SIZE_T req_len, uintptr_t hi_limit, bool no_exec, DWORD *err)
{
    struct stat vst;
    const bool have_vst = fd >= 0 && !fstat(fd, &vst);
    tt_img_hold vmark(have_vst && S_ISREG(vst.st_mode) ? tt_share_image_hold(vst.st_dev, vst.st_ino) : nullptr);
    pe_layout l; tt::TryBuf hdr;
    if (!pe_layout_of(fd, &l, hdr)) { *err = 193; return NULL; }
    size_t img_size = ((size_t)l.image_size + 0xFFF) & ~(size_t)0xFFF;
    if ((off & 0xFFFF) || off >= img_size) { *err = (off & 0xFFFF) ? 1132 : ERROR_INVALID_PARAMETER; return NULL; }
    size_t avail = img_size - (size_t)off;
    if (req_len > SIZE_MAX - 0xFFF) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    size_t view_sz = req_len ? std::min(avail, (((size_t)req_len + 0xFFF) & ~(size_t)0xFFF)) : avail;
    if (!view_sz) { *err = ERROR_INVALID_PARAMETER; return NULL; }
    const bool dyn_reloc = !no_exec && tt_pe_kernel_relocates(l.file_chars, l.dll_chars, l.align, l.has_cor);
    uint64_t pref_base = l.image_base;
    bool have_sec_base = false;
    if (dyn_reloc && sec_obj && __atomic_load_n(&sec_reloc_base_count, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&sec_reloc_slots[sec_reloc_slot(sec_obj)], __ATOMIC_ACQUIRE)) {
        tt::ScopedFastRdLock lk(sec_reloc_lock);
        auto it = sec_reloc_base.find(sec_obj);
        if (it != sec_reloc_base.end()) { pref_base = it->second; have_sec_base = true; }
    }
    /* address space from the runtime's allocator (kernel32.cpp): the preferred base when it is free (and off==0),
     * else the next free place on the allocation granularity, honoring hi_limit (zero_bits) if set */
    uint8_t *base = NULL;
    uintptr_t cap = (hi_limit && hi_limit < tt_vm_place_top()) ? hi_limit : tt_vm_place_top();
    const uint64_t loaded_base = loaded_module_base(fd, l, hdr, img_size, have_vst ? &vst : nullptr);
    bool already_loaded = loaded_base != 0;
    if (want) {
        if ((uintptr_t)want & 0xFFFF) { *err = 1132 /* ERROR_MAPPED_ALIGNMENT */; return NULL; }
        base = (uint8_t *)tt_vm_map(want, view_sz, PROT_NONE, 0);
        if (!base) { *err = 487; return NULL; }
    } else {
        /* If this PE image is already loaded in the current process (e.g. ntdll.dll/kernel32.dll whose on-disk
         * ImageBase 0x180000000 differs from its live loaded base), Windows relocates the second view away from
         * its preferred ImageBase so NtMapViewOfSection reports STATUS_IMAGE_NOT_AT_BASE. */
        if (!off && !already_loaded) {
            std::string fpath;
            if (tt_fd_path(fd, &fpath)) {
                const char *bn = strrchr(fpath.c_str(), '/');
                bn = bn ? bn + 1 : fpath.c_str();
                if (*bn) {
                    already_loaded = tt::with_module_by_name(bn, [&](tt_module *m) {
                        if (!m) return false;
                        if (m->unix_path && !strcmp(m->unix_path, fpath.c_str())) return true;
                        return m->builtin;
                    });
                }
            }
        }
        if (!off && !already_loaded && !(pref_base & 0xFFFF) && pref_base >= 0x10000 && pref_base <= cap && view_sz - 1 <= cap - pref_base)
            base = (uint8_t *)tt_vm_map((void *)(uintptr_t)pref_base, view_sz, PROT_NONE, 0);
        if (!base && hi_limit && hi_limit < tt_max_app_address()) {
            for (int tries = 0; tries < 8 && !base; tries++) {
                uintptr_t at = tt_vm_find(view_sz, 0, cap, 0x10000, false);
                if (at == (uintptr_t)-1) break;
                if (!at) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
                base = (uint8_t *)tt_vm_map((void *)at, view_sz, PROT_NONE, 0);
                if (!base && errno != EEXIST) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
            }
        }
        if (!base) {
            base = (uint8_t *)tt_vm_map(NULL, view_sz, PROT_NONE, 0);
            if (base && already_loaded && (uint64_t)(uintptr_t)base == l.image_base) {
                uint8_t *alt = (uint8_t *)tt_vm_map(NULL, view_sz, PROT_NONE, 0);
                if (alt && (!hi_limit || (uintptr_t)alt + view_sz - 1 <= cap)) {
                    tt_vm_unmap(base, view_sz);
                    base = alt;
                } else if (alt) {
                    tt_vm_unmap(alt, view_sz);
                }
            }
            if (base && hi_limit && (uintptr_t)base + view_sz - 1 > cap) {
                tt_vm_unmap(base, view_sz);
                base = NULL;
            }
        }
        if (!base) { *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    }
    uint64_t reloc_target = loaded_base ? loaded_base : pref_base;
    const uint64_t base_u64 = (uint64_t)(uintptr_t)base;
    bool inserted_sec_base = false;
    bool reloc_failed = false;
    if (dyn_reloc && !already_loaded && !want && !off && !have_sec_base &&
        (l.pe64 || base_u64 <= 0xFFFFFFFFull)) {
        if (sec_obj) {
            tt::ScopedFastWrLock lk(sec_reloc_lock);
            auto it = sec_reloc_base.find(sec_obj);
            if (it != sec_reloc_base.end()) {
                reloc_target = it->second;
            } else if (tt::try_hash_insert_probe(sec_reloc_base)) {
                sec_reloc_base.emplace(sec_obj, base_u64);
                __atomic_add_fetch(&sec_reloc_slots[sec_reloc_slot(sec_obj)], 1u, __ATOMIC_RELEASE);
                __atomic_add_fetch(&sec_reloc_base_count, 1u, __ATOMIC_RELEASE);
                inserted_sec_base = true;
                reloc_target = base_u64;
            } else {
                reloc_target = base_u64;
            }
        } else {
            reloc_target = base_u64;
        }
    }
    auto rollback_sec_base = [&]() {
        if (!inserted_sec_base) return;
        tt::ScopedFastWrLock lk(sec_reloc_lock);
        auto it = sec_reloc_base.find(sec_obj);
        if (it != sec_reloc_base.end() && it->second == base_u64) {
            sec_reloc_base.erase(it);
            __atomic_sub_fetch(&sec_reloc_slots[sec_reloc_slot(sec_obj)], 1u, __ATOMIC_RELEASE);
            __atomic_sub_fetch(&sec_reloc_base_count, 1u, __ATOMIC_RELEASE);
        }
        inserted_sec_base = false;
    };
    uint32_t pe; memcpy(&pe, hdr.bytes() + 0x3C, 4);
    uint16_t nsec, ohsize; memcpy(&nsec, hdr.bytes() + pe + 6, 2); memcpy(&ohsize, hdr.bytes() + pe + 20, 2);
    auto fill_image = [&](uint8_t *dst) -> bool {
        size_t hbytes = std::min<size_t>(std::max<size_t>(l.headers, (size_t)pe + 24 + ohsize + (size_t)nsec * 40), img_size);
        if (tt_pread_some(fd, dst, hbytes, 0) < 0) { *err = 30 /* ERROR_READ_FAULT */; return false; }
        const uint8_t *sh = hdr.bytes() + pe + 24 + ohsize;
        for (uint16_t i = 0; i < nsec; i++, sh += 40) {
            uint32_t vsize, va, rsize, rptr;
            memcpy(&vsize, sh + 8, 4); memcpy(&va, sh + 12, 4); memcpy(&rsize, sh + 16, 4); memcpy(&rptr, sh + 20, 4);
            size_t foff, n = rptr ? tt_pe_section_bytes(l.align, vsize, va, rsize, rptr, img_size, SIZE_MAX, &foff) : 0;
            if (!n) continue;
            if (tt_pread_some(fd, dst + va, n, (off_t)foff) < 0) { *err = 30 /* ERROR_READ_FAULT */; return false; }
        }
        if (tt_builtin_image_view_fill(dst, img_size) < 0) { *err = 193 /* ERROR_BAD_EXE_FORMAT */; return false; }
        /* Win11 26100: DYNAMIC_BASE SEC_IMAGE sections relocated away from preferred ImageBase get in-kernel
         * .reloc fixups + updated OptionalHeader.ImageBase (so NtMapViewOfSection returns STATUS_SUCCESS);
         * non-DYNAMIC_BASE or already-loaded images stay unrelocated and return STATUS_IMAGE_NOT_AT_BASE, but for a
         * view of a loaded module (SEC_IMAGE_NO_EXECUTE too): fixed up for where the module lies. */
        if ((dyn_reloc || loaded_base) && reloc_target != l.image_base && (l.pe64 || reloc_target <= 0xFFFFFFFFull)) {
            int64_t delta = (int64_t)(reloc_target - l.image_base);
            if (apply_image_relocations(dst, img_size, pe, ohsize, nsec, l.headers, l.reloc_rva, l.reloc_size, delta)) {
                if (l.pe64) {
                    if ((size_t)pe + 24u + 32u <= img_size) memcpy(dst + pe + 24u + 24u, &reloc_target, 8);
                } else {
                    uint32_t b32 = (uint32_t)reloc_target;
                    if ((size_t)pe + 24u + 32u <= img_size) memcpy(dst + pe + 24u + 28u, &b32, 4);
                }
            } else {
                reloc_failed = true;
            }
        }
        return true;
    };
    /* Stage in a private anonymous mapping and publish onto base via zero-copy mremap: base stays
     * PROT_NONE until regions[] is registered, so concurrent VirtualProtect/UnmapViewOfFile on base
     * cannot fault fill_image() (e.g. on TEB-less tt-hbroker) or pollute hnoacc[]. */
    uint8_t *tmp = (uint8_t *)mmap(NULL, img_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmp == MAP_FAILED && errno == ENOMEM && tt_vm_away_drain_sync())
        tmp = (uint8_t *)mmap(NULL, img_size, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (tmp == MAP_FAILED) { rollback_sec_base(); tt_vm_unmap(base, view_sz); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    tt_vm_hide_range(tmp, img_size);
    if (mprotect(tmp, img_size, PROT_READ | PROT_WRITE) != 0 &&
        (errno != ENOMEM || !tt_vm_away_drain_sync() || mprotect(tmp, img_size, PROT_READ | PROT_WRITE) != 0)) {
        tt_vm_unhide_range(tmp, img_size);
        munmap(tmp, img_size);
        rollback_sec_base();
        tt_vm_unmap(base, view_sz);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    bool ok = fill_image(tmp);
    if (reloc_failed) rollback_sec_base();
    if (!ok) { (void)mprotect(tmp, img_size, PROT_NONE); tt_vm_unhide_range(tmp, img_size); munmap(tmp, img_size); rollback_sec_base(); tt_vm_unmap(base, view_sz); return NULL; }
    size_t off_sz = (size_t)off;
    if (mprotect(tmp, img_size, PROT_NONE) != 0 &&
        (errno != ENOMEM || !tt_vm_away_drain_sync() || mprotect(tmp, img_size, PROT_NONE) != 0)) {
        tt_vm_unhide_range(tmp, img_size);
        munmap(tmp, img_size);
        rollback_sec_base();
        tt_vm_unmap(base, view_sz);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    tt_vm_unhide_range(tmp, img_size);
    if (mremap(tmp + off_sz, view_sz, view_sz, MREMAP_MAYMOVE | MREMAP_FIXED, base) == MAP_FAILED &&
        (errno != ENOMEM || !tt_vm_away_drain_sync() ||
         mremap(tmp + off_sz, view_sz, view_sz, MREMAP_MAYMOVE | MREMAP_FIXED, base) == MAP_FAILED)) {
        munmap(tmp, img_size);
        rollback_sec_base();
        tt_vm_unmap(base, view_sz);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    if (off_sz) munmap(tmp, off_sz);
    if (off_sz + view_sz < img_size) munmap(tmp + off_sz + view_sz, img_size - off_sz - view_sz);
    /* protections: an image with sections below the page size is one copy-on-write executable block, as on Windows.
     * Tag SEC_IMAGE view regions with flags=8 atomically on registration so tt_memory_claim_view never claims them
     * (only image_view_take owns SEC_IMAGE unmapping). */
    if (l.align < 0x1000) {
        /* register_flags_locked arms the PROT_READ[/PROT_EXEC] CoW write-trap atomically under mem_lock. */
        tt_memory_register_flags(base, view_sz, no_exec ? 0x08 : 0x80, 0x1000000 /* MEM_IMAGE */, base, 8);
    } else {
        /* Register as PAGE_WRITECOPY (0x08) first: register_flags_locked atomically transitions base
         * from PROT_NONE to PROT_READ under mem_lock (zero regions[]/PTE desync, no hnoacc[] pollution,
         * and old_prot != PAGE_NOACCESS so ws_evict stays inactive); then apply exact per-slice
         * protections atomically under mem_lock via tt_virtual_protect_nt(). */
        tt_memory_register_flags(base, view_sz, 0x08, 0x1000000 /* MEM_IMAGE */, base, 8);
        DWORD old_p = 0;
        tt_virtual_protect_nt(base, view_sz, 0x02 /* PAGE_READONLY */, &old_p);
        size_t v_lo = (size_t)off, v_hi = v_lo + view_sz;
        auto apply_slice = [&](size_t s_lo, size_t s_hi, uint8_t m) {
            size_t a = std::max(s_lo, v_lo), b = std::min(s_hi, v_hi);
            if (b <= a) return;
            if (no_exec) m &= ~4u;
            DWORD op = 0;
            tt_virtual_protect_nt(base + (a - v_lo), b - a, win_prot_of_rwx(m), &op);
        };
        size_t hsize = ((size_t)l.headers + 0xFFF) & ~(size_t)0xFFF;
        if (!hsize) hsize = 0x1000;
        apply_slice(0, std::min(hsize, img_size), 1u);
        const uint8_t *sh = hdr.bytes() + pe + 24 + ohsize;
        for (uint16_t i = 0; i < nsec; i++, sh += 40) {
            uint32_t vsize, va, rsize, ch;
            memcpy(&vsize, sh + 8, 4); memcpy(&va, sh + 12, 4); memcpy(&rsize, sh + 16, 4); memcpy(&ch, sh + 36, 4);
            size_t len = ((size_t)(vsize ? vsize : rsize) + 0xFFF) & ~(size_t)0xFFF;
            if (va & 0xFFF || va >= img_size || !len) continue;
            if (len > img_size - va) len = img_size - va;
            apply_slice(va, va + len, section_rwx_of(ch));
        }
    }
    if (no_exec) {   /* VirtualQuery's AllocationProtect of such a view (sweep274) */
        tt_memory_set_alloc_prot(base, 0x02 /* PAGE_READONLY */);
    }
    tt::ScopedLock lk(image_views_lock);
    if (image_views.find((uintptr_t)base) == image_views.end() &&
        !tt::try_alloc_probe(sizeof(decltype(image_views)::value_type) + 64u)) {
        lk.unlock();
        rollback_sec_base();
        tt_memory_unregister_unmap(base, view_sz);
        *err = ERROR_NOT_ENOUGH_MEMORY;
        return NULL;
    }
    image_views[(uintptr_t)base] = { view_sz, false, std::exchange(vmark.s, nullptr) };
    __atomic_store_n(&image_views_n, image_views.size(), __ATOMIC_RELEASE);
    return base;
}
void image_view_mark_dbg(void *base)
{
    tt::ScopedLock lk(image_views_lock);
    auto it = image_views.find((uintptr_t)base);
    if (it != image_views.end()) it->second.dbg_reported = true;
}
/* the base and extent of a SEC_IMAGE view containing p (or starting at p when exact_base is true),
 * removed atomically from the map */
bool image_view_take(const void *p, bool exact_base, void **base_out, size_t *size_out, bool *dbg_out = nullptr, tt_share **mark_out = nullptr)
{
    if (!__atomic_load_n(&image_views_n, __ATOMIC_ACQUIRE)) return false;
    tt::ScopedLock lk(image_views_lock);
    if (image_views.empty()) return false;
    uintptr_t a = (uintptr_t)p;
    if (exact_base) {
        auto it = image_views.find(a);
        if (it == image_views.end()) return false;
        *base_out = (void *)it->first;
        *size_out = it->second.size;
        if (dbg_out) *dbg_out = it->second.dbg_reported;
        if (mark_out) *mark_out = it->second.mark;
        image_views.erase(it);
        __atomic_store_n(&image_views_n, image_views.size(), __ATOMIC_RELEASE);
        return true;
    }
    auto it = image_views.upper_bound(a);
    if (it == image_views.begin()) return false;
    --it;
    if (a - it->first >= it->second.size) return false;
    *base_out = (void *)it->first;
    *size_out = it->second.size;
    if (dbg_out) *dbg_out = it->second.dbg_reported;
    if (mark_out) *mark_out = it->second.mark;
    image_views.erase(it);
    __atomic_store_n(&image_views_n, image_views.size(), __ATOMIC_RELEASE);
    return true;
}
} // namespace

uint64_t tt_section_module_base(int fd)
{
    pe_layout l; tt::TryBuf hdr;
    return pe_layout_of(fd, &l, hdr) ? loaded_module_base(fd, l, hdr, ((size_t)l.image_size + 0xFFF) & ~(size_t)0xFFF) : 0;
}

/* named sections: one object per process and name (a second Create or an Open in the process gets it), shared with
 * other processes through the namespace (shobj.cpp), pagefile- and file-backed alike, with the creator's size and
 * protection (bug: file-backed ones stayed private to their process, OpenFileMapping did not find them even there; an
 * opener took PAGE_READWRITE whatever the section's protection, a second creator its own: views the section allows
 * failed, review 240 M1). A name of another type: ERROR_INVALID_HANDLE. */
static constexpr DWORD TT_ACCESS_TRACKED_ = 0x00800000u;   /* matches handle_granted_access() in ntdll.cpp */
static DWORD file_map_to_section_access(DWORD access)
{
    /* Win32 OpenFileMapping* / CreateFileMapping2 translate FILE_MAP_EXECUTE (0x20) -> SECTION_MAP_EXECUTE (0x8)
     * and FILE_MAP_COPY (0x1, when not combined with FILE_MAP_WRITE/READ) -> SECTION_MAP_READ (0x4). */
    if (access & 0x20u /* FILE_MAP_EXECUTE */) access = (access & ~0x20u) | 0x8u /* SECTION_MAP_EXECUTE */;
    if ((access & 0x1u /* FILE_MAP_COPY */) && !(access & 0x6u /* FILE_MAP_WRITE | FILE_MAP_READ */))
        access = (access & ~0x1u) | 0x4u /* SECTION_MAP_READ */;
    return access;
}
static HANDLE alloc_handle_sa_access(tt_object *o, const void *sa, DWORD access)
{
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    return tt_handle_alloc_flags_access(o, tt_sa_inherit(sa) ? 1u : 0u, access);
}
static void file_map_track(tt_object *o, int fd, DWORD prot, const struct stat *known = nullptr, tt_share **early = nullptr);   /* known: the stat of fd; early: its mark, taken over */
/* the caller's handle is counted (util/named_object.h); NULL: the last error is set */
static tt_object *section_object(const tt_named_sec &s, DWORD prot, char *name, const void *sa = nullptr, bool track_file = false)
{
    tt_object *o = tt_object_new(TT_OBJ_MAPPING);
    if (!o) {   /* undo tt_named_section_open as the object's destroy would (file.cpp) */
        extern void tt_named_section_release(int fd, const char *name);
        if (s.hold >= 0) { tt_named_section_unhold(s.hold, s.slot, name); close(s.hold); }
        else if (name) tt_named_section_release(s.fd, name);
        close(s.fd); free(name);
        tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY);
        return NULL;
    }
    o->u.mapping.fd = s.fd; o->u.mapping.size = s.size; o->u.mapping.prot = prot;
    if (s.hold >= 0) { o->u.mapping.hold = s.hold; o->u.mapping.slot = s.slot; o->u.mapping.held = true; }
    (void)track_file;
    if (s.hold >= 0 || (prot & 0x1800000u)) file_map_track(o, s.fd, prot);
    o->name = name;
    if (!(o = tt_named_publish(o))) tt_set_last_error(ERROR_INVALID_HANDLE);   /* the name belongs to another kind of object */
    return o;
}
/* Active file-backed section objects: enforces Win11 CreateFile share/truncate/delete rules while a
 * CreateFileMapping handle stays open (even after the original file handle is closed).
 * Sharded into 16 cache-line-aligned (dev, ino) shards so parallel CreateFile calls don't bounce a global rwlock. */
struct file_map_rec { tt_object *obj; dev_t dev; ino_t ino; DWORD prot; tt_share *mark; uint64_t gen; };
struct fm_dev_ino {
    dev_t dev; ino_t ino;
    bool operator==(const fm_dev_ino &o) const { return dev == o.dev && ino == o.ino; }
};
struct fm_dev_ino_hash {
    size_t operator()(const fm_dev_ino &k) const {
        uint64_t h = (uint64_t)k.ino * 0x9e3779b97f4a7c15ULL ^ ((uint64_t)k.dev * 0xbf58476d1ce4e5b9ULL);
        return (size_t)(h ^ (h >> 32));
    }
};
struct fm_file { fm_dev_ino key; tt_share *mark; uint64_t gen; bool is_image; };   /* mark: cross-process share hold (SEC_FILE: B_MAPPED; SEC_IMAGE: IMAGE_BYTES + B_MAPPED) */
static constexpr size_t FILE_MAP_SHARDS = 16;
struct alignas(64) FileMapInoShard {
    tt::FastRwLock lock;
    uint32_t count = 0;
    std::unordered_map<fm_dev_ino, std::vector<file_map_rec>, fm_dev_ino_hash> by_ino;
};
struct alignas(64) FileMapObjShard {
    tt::FastRwLock lock;
    std::unordered_map<tt_object *, fm_file> by_obj;
};
/* Lock order whenever both are taken: FileMapObjShard::lock before FileMapInoShard::lock. */
static FileMapInoShard file_map_ino_shards[FILE_MAP_SHARDS];
static FileMapObjShard file_map_obj_shards[FILE_MAP_SHARDS];
static inline size_t fm_ino_shard(const fm_dev_ino &k)
{
    return fm_dev_ino_hash{}(k) & (FILE_MAP_SHARDS - 1u);
}
static inline size_t fm_obj_shard(const tt_object *o)
{
    return (size_t)((((uint64_t)(uintptr_t)o * 0x9e3779b97f4a7c15ULL) >> 60) & (FILE_MAP_SHARDS - 1u));
}
static constexpr size_t FILE_MAP_SLOTS = 256;
alignas(64) static uint32_t file_map_count = 0;
static uint64_t file_map_add_gen = 0;
alignas(64) static uint32_t file_map_slots[FILE_MAP_SLOTS];
static inline size_t file_map_slot(const tt_object *o)
{
    return (size_t)(((uint64_t)(uintptr_t)o * 0x9e3779b97f4a7c15ULL) >> 56);
}

static bool data_file(DWORD prot) { return (prot & 0x1800000u) == 0x800000u; }   /* SEC_FILE, not SEC_IMAGE */
static void file_map_track(tt_object *o, int fd, DWORD prot, const struct stat *known, tt_share **early)
{
    struct stat st;
    if (known) st = *known;
    if (!o || fd < 0 || (!known && fstat(fd, &st)) || !S_ISREG(st.st_mode)) return;
    fm_dev_ino key{ st.st_dev, st.st_ino };
    const bool img = (prot & 0x1000000u /* SEC_IMAGE */) != 0;
    tt_map_hold dmark(!data_file(prot) ? nullptr : early ? std::exchange(*early, nullptr) : tt_share_map(st.st_dev, st.st_ino));
    tt_img_hold imark(img ? tt_share_image_hold(st.st_dev, st.st_ino) : nullptr);
    auto &osh = file_map_obj_shards[fm_obj_shard(o)];
    auto &ish = file_map_ino_shards[fm_ino_shard(key)];
    tt::ScopedFastWrLock ol(osh.lock);
    if (osh.by_obj.count(o)) return;
    tt::ScopedFastWrLock il(ish.lock);
    auto bit = ish.by_ino.find(key);
    bool created_ino = false;
    if (bit == ish.by_ino.end()) {
        if (!tt::try_hash_insert_probe(ish.by_ino)) return;
        bit = ish.by_ino.emplace(key, std::vector<file_map_rec>()).first;
        created_ino = true;
    }
    if (!tt::try_vec_grow(bit->second, bit->second.size() + 1u)) {
        if (created_ino) ish.by_ino.erase(bit);
        return;
    }
    if (!tt::try_hash_insert_probe(osh.by_obj)) {
        if (created_ino) ish.by_ino.erase(bit);
        return;
    }
    uint64_t gen = __atomic_add_fetch(&file_map_add_gen, 1u, __ATOMIC_ACQ_REL);
    tt_share *mark = img ? std::exchange(imark.s, nullptr) : std::exchange(dmark.s, nullptr);
    bit->second.push_back({ o, st.st_dev, st.st_ino, prot, mark, gen });
    osh.by_obj.emplace(o, fm_file{ key, mark, gen, img });
    __atomic_add_fetch(&ish.count, 1u, __ATOMIC_RELEASE);
    __atomic_add_fetch(&file_map_slots[file_map_slot(o)], 1u, __ATOMIC_RELEASE);
    __atomic_add_fetch(&file_map_count, 1u, __ATOMIC_RELEASE);
}
void tt_file_map_track(tt_object *o, int fd, DWORD prot) { file_map_track(o, fd, prot); }
void tt_file_map_untrack(tt_object *o)
{
    if (!o) return;
    if ((o->u.mapping.prot & 0x1000000u /* SEC_IMAGE */) &&
        __atomic_load_n(&sec_reloc_base_count, __ATOMIC_ACQUIRE) &&
        __atomic_load_n(&sec_reloc_slots[sec_reloc_slot(o)], __ATOMIC_ACQUIRE)) {
        tt::ScopedFastWrLock rl(sec_reloc_lock);
        if (sec_reloc_base.erase(o)) {
            __atomic_sub_fetch(&sec_reloc_slots[sec_reloc_slot(o)], 1u, __ATOMIC_RELEASE);
            __atomic_sub_fetch(&sec_reloc_base_count, 1u, __ATOMIC_RELEASE);
        }
    }
    if (!((o->u.mapping.prot & 0x1800000u /* SEC_FILE | SEC_IMAGE */) || o->u.mapping.held)) return;
    if (!__atomic_load_n(&file_map_count, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&file_map_slots[file_map_slot(o)], __ATOMIC_ACQUIRE)) return;
    tt_map_hold dmark;
    tt_img_hold imark;
    auto &osh = file_map_obj_shards[fm_obj_shard(o)];
    tt::ScopedFastWrLock ol(osh.lock);
    auto oit = osh.by_obj.find(o);
    if (oit == osh.by_obj.end()) return;
    fm_dev_ino key = oit->second.key;
    if (oit->second.is_image) imark.s = oit->second.mark;
    else dmark.s = oit->second.mark;
    {
        auto &ish = file_map_ino_shards[fm_ino_shard(key)];
        tt::ScopedFastWrLock il(ish.lock);
        auto bit = ish.by_ino.find(key);
        if (bit != ish.by_ino.end()) {
            auto &v = bit->second;
            for (size_t i = 0; i < v.size(); i++) {
                if (v[i].obj == o) {
                    v[i] = v.back();
                    v.pop_back();
                    __atomic_sub_fetch(&ish.count, 1u, __ATOMIC_RELEASE);
                    break;
                }
            }
            if (v.empty()) ish.by_ino.erase(bit);
        }
    }
    osh.by_obj.erase(oit);
    __atomic_sub_fetch(&file_map_slots[file_map_slot(o)], 1u, __ATOMIC_RELEASE);
    __atomic_sub_fetch(&file_map_count, 1u, __ATOMIC_RELEASE);
}
/* for a view of the section (o NULL: only its fd came, from another process) */
static tt_share *view_mark(tt_object *o, int fd)
{
    struct stat st;
    if (!o) return fstat(fd, &st) || !S_ISREG(st.st_mode) ? nullptr : tt_share_map(st.st_dev, st.st_ino);
    if (!__atomic_load_n(&file_map_count, __ATOMIC_ACQUIRE) ||
        !__atomic_load_n(&file_map_slots[file_map_slot(o)], __ATOMIC_ACQUIRE)) return nullptr;
    tt_share *s = nullptr;   /* (stays while the caller has the section) */
    {
        auto &osh = file_map_obj_shards[fm_obj_shard(o)];
        tt::ScopedFastRdLock l(osh.lock);
        if (auto it = osh.by_obj.find(o); it != osh.by_obj.end()) s = it->second.mark;
    }
    return s ? tt_share_map(s) : nullptr;
}
DWORD tt_file_map_check_open(dev_t dev, ino_t ino, DWORD rights, DWORD share, DWORD disp, DWORD flags)
{
    (void)disp;
    if (!__atomic_load_n(&file_map_count, __ATOMIC_ACQUIRE)) return 0;
    fm_dev_ino key{ dev, ino };
    auto &sh = file_map_ino_shards[fm_ino_shard(key)];
    if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) return 0;
    tt::ScopedFastRdLock l(sh.lock);
    auto it = sh.by_ino.find(key);
    if (it == sh.by_ino.end()) return 0;
    for (const auto &m : it->second) {
        if (m.prot & 0x1000000u /* SEC_IMAGE */) {
            if (rights & 2u /* FILE_WRITE_DATA */) return 32 /* ERROR_SHARING_VIOLATION */;
            if (flags & 0x04000000u /* FILE_FLAG_DELETE_ON_CLOSE */) return ERROR_ACCESS_DENIED;
        } else {
            /* Win11 NTFS (verified by kernel32:file.c:2558-2561): an active PAGE_READWRITE /
             * PAGE_EXECUTE_READWRITE section rejects ANY CreateFile lacking FILE_SHARE_WRITE,
             * even for access=0 or FILE_READ_ATTRIBUTES (GetFileAttributes uses NtQueryAttributesFile). */
            DWORD page = m.prot & 0xFFu;
            if ((page == 0x04u || page == 0x40u) && !(share & 2u /* FILE_SHARE_WRITE */))
                return 32 /* ERROR_SHARING_VIOLATION */;
        }
    }
    return 0;
}
bool tt_file_map_has_section(dev_t dev, ino_t ino)
{
    if (!__atomic_load_n(&file_map_count, __ATOMIC_ACQUIRE)) return false;
    fm_dev_ino key{ dev, ino };
    auto &sh = file_map_ino_shards[fm_ino_shard(key)];
    if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) return false;
    tt::ScopedFastRdLock l(sh.lock);
    auto it = sh.by_ino.find(key);
    if (it == sh.by_ino.end()) return false;
    for (const auto &m : it->second) {
        if (!(m.prot & 0x1000000u)) return true;
    }
    return false;
}
bool tt_file_map_has_image_section(dev_t dev, ino_t ino)
{
    if (!__atomic_load_n(&file_map_count, __ATOMIC_ACQUIRE)) return false;
    fm_dev_ino key{ dev, ino };
    auto &sh = file_map_ino_shards[fm_ino_shard(key)];
    if (!__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) return false;
    tt::ScopedFastRdLock l(sh.lock);
    auto it = sh.by_ino.find(key);
    if (it == sh.by_ino.end()) return false;
    for (const auto &m : it->second) {
        if (m.prot & 0x1000000u) return true;
    }
    return false;
}

static DWORD prot_to_section_access(DWORD prot)
{
    DWORD page = prot & 0xFFu;
    DWORD r = 0x000F0005u; /* STANDARD_RIGHTS_REQUIRED | SECTION_QUERY | SECTION_MAP_READ */
    if (page == 0x04u || page == 0x40u) r |= 0x2u; /* SECTION_MAP_WRITE */
    if (page == 0x20u || page == 0x40u || page == 0x80u) r |= 0x8u; /* SECTION_MAP_EXECUTE */
    return r | TT_ACCESS_TRACKED_;
}
static HANDLE named_section(const char *nm, char *pn, int file_fd, uint64_t size, DWORD prot, const void *sa, DWORD access, bool from_cfm, DWORD raw_access, DWORD refused)
{
    extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
    extern bool tt_named_section_open(const char *name, int file_fd, uint64_t size, DWORD prot, bool create, tt_named_sec *out, DWORD *err, const void *sa);
    extern __thread bool tt_nt_create_no_openif;
    const bool inherit = tt_sa_inherit(sa);
    if (tt_object *ex = tt_named_open(nm)) {
        free(pn);
        if (ex->type != TT_OBJ_MAPPING) { tt_object_handle_unpin(ex); tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
        if (tt_nt_create_no_openif) { tt_object_handle_unpin(ex); tt_set_last_error(ERROR_ALREADY_EXISTS); return NULL; }
        DWORD check_acc = from_cfm ? (prot_to_section_access(prot) & ~TT_ACCESS_TRACKED_) : raw_access;
        DWORD granted_sd = 0;
        if (DWORD se = tt_object_access_check(ex, check_acc, false, &granted_sd)) {
            tt_object_handle_unpin(ex); tt_set_last_error(se); return NULL;
        }
        DWORD eff = from_cfm ? prot_to_section_access(ex->u.mapping.prot)
                             : (((raw_access & 0x02000000u) && granted_sd) ? (granted_sd | (raw_access & 0x01000000u) | TT_ACCESS_TRACKED_) : (access | (raw_access & 0x01000000u)));
        HANDLE h = tt_handle_alloc_counted(ex, eff, inherit);   /* (takes the reference) */
        if (h) tt_set_last_error(ERROR_ALREADY_EXISTS);
        else { tt_object_release(ex); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
        return h;
    }
    tt_named_sec s; DWORD err = 0;
    if (!tt_named_section_open(nm, file_fd, size, prot, !refused, &s, &err, sa)) { free(pn); tt_set_last_error(refused && err == ERROR_FILE_NOT_FOUND ? refused : err); return NULL; }
    tt_object *o = section_object(s, s.existed ? s.prot : prot, pn ? pn : strdup(nm), sa, file_fd >= 0);
    if (!o) return NULL;
    DWORD eff = (from_cfm && s.existed) ? prot_to_section_access(o->u.mapping.prot) : (access | (raw_access & 0x01000000u));
    if (s.existed) {
        if (tt_nt_create_no_openif) { tt_object_handle_unpin(o); tt_set_last_error(ERROR_ALREADY_EXISTS); return NULL; }
        DWORD check_acc = from_cfm ? (prot_to_section_access(prot) & ~TT_ACCESS_TRACKED_) : raw_access;
        DWORD granted_sd = 0;
        if (DWORD se = tt_object_access_check(o, check_acc, false, &granted_sd)) {
            tt_object_handle_unpin(o); tt_set_last_error(se); return NULL;
        }
        if (!from_cfm && (raw_access & 0x02000000u) && granted_sd) eff = granted_sd | (raw_access & 0x01000000u) | TT_ACCESS_TRACKED_;
    }
    HANDLE h = tt_handle_alloc_counted(o, eff, inherit);
    if (h) tt_set_last_error(s.existed ? ERROR_ALREADY_EXISTS : 0);
    else { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }
    return h;
}
/* growing a file to size through a section: 0, or the error whatever the disk's free space. Win11 26100, NTFS with 4 KiB
 * clusters (CreateFileMapping, NtCreateSection): from 16 TiB on more than a file holds, above 16 PiB more than a section
 * holds (STATUS_SECTION_TOO_BIG in the native calls). Below, a file that does not fit is ERROR_DISK_FULL (tt_file_grow). */
DWORD tt_file_section_size_error(uint64_t size)
{
    return size > 1ull << 54 ? ERROR_NOT_ENOUGH_MEMORY : size >= 1ull << 44 ? ERROR_INVALID_PARAMETER : 0;
}
static HANDLE create_file_mapping_u8(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name, DWORD access, bool from_cfm = false, DWORD raw_access = 0)
{
    tt_sa_copy sa_own;
    const void *csa = sa;
    const DWORD refused = sa_own.check(csa);   /* not 0 below: only a section that exists is opened */
    if (refused) {
        if (!(name && *name && tt_sa_refuses_new(refused, csa))) { tt_set_last_error(refused); return NULL; }
        if (csa) csa = &sa_own.own;   /* keep snapshotted bInheritHandle; refused SD is never applied to a new object */
    }
    if (!file) file = INVALID_HANDLE_VALUE;   /* Win32 CreateFileMapping(NULL, ...) == pagefile section (NtCreateSection FileHandle=NULL) */
    /* the protection one of the six a section takes, the SEC_ flags in the combinations Windows takes (Wine's
     * kernel32 tables): bug: any value was taken, PAGE_NOACCESS/PAGE_EXECUTE and SEC_FILE, SEC_RESERVE|SEC_COMMIT
     * or SEC_LARGE_PAGES on a file made sections */
    enum : DWORD { S_FILE = 0x800000, S_IMAGE = 0x1000000, S_RESERVE = 0x4000000, S_COMMIT = 0x8000000, S_NOCACHE = 0x10000000,
                   S_WCOMBINE = 0x40000000, S_LARGE = 0x80000000 };
    {
        DWORD page = prot & 0xFFFF, sec = prot & 0xFFFF0000;
        bool bad = page != 0x02 && page != 0x04 && page != 0x08 && page != 0x20 && page != 0x40 && page != 0x80;
        bad |= (sec & S_FILE) || ((sec & S_RESERVE) && (sec & S_COMMIT));
        if (sec & S_IMAGE) bad |= (sec & (S_RESERVE | S_COMMIT | S_LARGE | S_WCOMBINE)) != 0;
        else {
            bad |= (sec & (S_NOCACHE | S_WCOMBINE | S_LARGE)) && !(sec & (S_RESERVE | S_COMMIT));
            bad |= (sec & S_LARGE) && ((sec & S_RESERVE) || file != INVALID_HANDLE_VALUE);
        }
        if (bad) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    }
    if (!from_cfm && (raw_access & ~0xF31F001Fu)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return NULL;
    }
    if (((access | raw_access) & 0x01000000u /* ACCESS_SYSTEM_SECURITY */) && !tt_privilege_enabled(8 /* SeSecurityPrivilege */)) {
        tt_set_last_error(1314 /* ERROR_PRIVILEGE_NOT_HELD */);
        return NULL;
    }
    if (prot & 0x1000000 /* SEC_IMAGE */) {
        /* an image section needs a PE file: its size is the image's, whatever the caller asked; without a file
         * there is no image (ERROR_BAD_EXE_FORMAT, bug: ERROR_INVALID_PARAMETER) */
        if (file == INVALID_HANDLE_VALUE) { tt_set_last_error(!hi && !lo ? ERROR_INVALID_PARAMETER /* no size, checked first */ : 193 /* ERROR_BAD_EXE_FORMAT */); return NULL; }
        DWORD facc; tt::Ref f = tt_ref_rights(file, TT_OBJ_FILE, &facc);
        if (!f) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
        if (!facc) facc = f->u.file.access;
        DWORD ipage = prot & 0xFFu;
        DWORD need = 0x01u; /* FILE_READ_DATA */
        if (!(prot & S_NOCACHE /* SEC_IMAGE_NO_EXECUTE == SEC_IMAGE | SEC_NOCACHE */) && ipage >= 0x10u)
            need |= 0x20u; /* FILE_EXECUTE */
        if (ipage == 0x04u || ipage == 0x40u) need |= 0x02u; /* FILE_WRITE_DATA */
        if ((facc & need) != need) { tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
        pe_layout l; tt::TryBuf hdr;
        if (!pe_layout_of(f->u.file.fd, &l, hdr)) { tt_set_last_error(193 /* ERROR_BAD_EXE_FORMAT */); return NULL; }
        uint64_t req_sz = ((uint64_t)hi << 32) | lo;
        uint64_t img_aligned = ((uint64_t)l.image_size + 0xFFF) & ~(uint64_t)0xFFF;
        if (req_sz > img_aligned) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        int ifd = fcntl(f->u.file.fd, F_DUPFD_CLOEXEC, 0);
        if (ifd < 0) { tt_set_last_error(tt_errno_to_win(errno)); return NULL; }
        if (name && *name) {
            DWORD err = 0;
            char *pn = tt_pns_translate(name, &err);
            if (err) { close(ifd); tt_set_last_error(err); return NULL; }
            HANDLE h = named_section(pn ? pn : name, pn, ifd, req_sz ? req_sz : img_aligned, prot, csa, access, from_cfm, raw_access, refused);
            close(ifd);
            return h;
        }
        tt_object *o = tt_object_new(TT_OBJ_MAPPING);
        if (!o) { close(ifd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
        o->u.mapping.fd = ifd; o->u.mapping.size = req_sz ? req_sz : img_aligned; o->u.mapping.prot = prot;
        file_map_track(o, ifd, prot);
        tt_object_created(o, csa);
        tt_set_last_error(0);
        HANDLE h = alloc_handle_sa_access(o, csa, access);
        if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }   /* handle table full: no leak */
        return h;
    }
    uint64_t size = ((uint64_t)hi << 32) | lo;
    struct early_mark { tt_share *s = nullptr; ~early_mark() { if (s) tt_share_unmap(s); } } early;   /* (no region: the program's sa is read below) */
    struct stat st;
    int fd;
    char *pn = NULL;   /* "alias\\name" in a private namespace: the shared name */
    const char *nm = NULL;
    if (name && *name) {
        DWORD err = 0;
        pn = tt_pns_translate(name, &err);
        if (err) { tt_set_last_error(err); return NULL; }
        nm = pn ? pn : name;
    }
    if (file != INVALID_HANDLE_VALUE) prot |= 0x800000u /* SEC_FILE */;
    /* SEC_RESERVE has no effect on a file's section (its views: all committed). A named section's views come out
     * committed too: its commit state is not shared with the other processes (kernel32_vm.cpp rsec) */
    if (file != INVALID_HANDLE_VALUE && !(prot & S_RESERVE)) prot |= S_COMMIT;   /* kept for a MEM_RESERVE view's VirtualQuery */
    if (file != INVALID_HANDLE_VALUE) prot &= ~(DWORD)S_RESERVE;
    if (file == INVALID_HANDLE_VALUE && nm) return named_section(nm, pn, -1, size, prot, csa, access, from_cfm, raw_access, refused);   /* shared with other processes */
    if (file == INVALID_HANDLE_VALUE) {
        if (!size) { tt_set_last_error(ERROR_INVALID_PARAMETER); free(pn); return NULL; }
        unsigned mfd_flags = MFD_CLOEXEC | ((prot & 0xFFu) >= 0x20u ? MFD_EXEC : MFD_NOEXEC_SEAL);
        fd = memfd_create("titania-mapping", mfd_flags);
        if (fd < 0 && errno == EINVAL) fd = memfd_create("titania-mapping", MFD_CLOEXEC);
        /* Eagerly pre-allocate only small committed sections (<= 4 MiB); larger or SEC_RESERVE
         * sections use sparse ftruncate so they demand-zero like Windows and >= 4 GiB works on i386. */
        constexpr uint64_t SMALL_FILL_MAX = 4u << 20;
        bool ok = fd >= 0 && size <= (uint64_t)INT64_MAX &&
            ((!(prot & S_RESERVE) && size <= SMALL_FILL_MAX)
                ? tt_fd_fill(fd, (size_t)size)
                : tt_ftruncate_eintr(fd, (off_t)size) == 0);
        if (!ok) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); if (fd >= 0) close(fd); free(pn); return NULL; }
    } else {
        DWORD a; tt::Ref f = tt_ref_rights(file, TT_OBJ_FILE, &a);
        if (!f) { tt_set_last_error(ERROR_INVALID_HANDLE); free(pn); return NULL; }
        /* no host file behind the handle (a disk or volume device, diskdev.cpp: opened without data access): as a
         * section on a handle without FILE_READ_DATA (bug, review 136 L2: dup(-1), a mapping whose views failed) */
        if (f->u.file.fd < 0) { tt_set_last_error(ERROR_ACCESS_DENIED); free(pn); return NULL; }
        /* the protection needs the handle's rights: read for all, write for the read-write ones, execute for the
         * executable ones (bug: a read-only handle made a PAGE_READWRITE section whose views then failed) */
        {
            if (!a) a = f->u.file.access;
            DWORD page = prot & 0xFF, need = 0x1 /* FILE_READ_DATA */;
            if (page == 0x04 || page == 0x40) need |= 0x2 /* FILE_WRITE_DATA */;
            if (page >= 0x20) need |= 0x20 /* FILE_EXECUTE */;
            if (a && (a & need) != need) { tt_set_last_error(ERROR_ACCESS_DENIED); free(pn); return NULL; }
            if (need & 0x2) {
                int fl = fcntl(f->u.file.fd, F_GETFL);
                if (fl >= 0 && (fl & O_ACCMODE) == O_RDONLY) { tt_set_last_error(ERROR_ACCESS_DENIED); free(pn); return NULL; }
            }
        }
        /* before the size is read: nobody cuts the file until the section holds it itself */
        uint64_t gen0 = __atomic_load_n(&file_map_add_gen, __ATOMIC_ACQUIRE);
        if (fstat(f->u.file.fd, &st)) { tt_set_last_error(tt_errno_to_win(errno)); free(pn); return NULL; }
        if (S_ISREG(st.st_mode)) {
            bool need_restat = true;
            if (__atomic_load_n(&file_map_count, __ATOMIC_ACQUIRE)) {
                fm_dev_ino key{ st.st_dev, st.st_ino };
                auto &sh = file_map_ino_shards[fm_ino_shard(key)];
                if (__atomic_load_n(&sh.count, __ATOMIC_ACQUIRE)) {
                    tt::ScopedFastRdLock l(sh.lock);
                    auto it = sh.by_ino.find(key);
                    if (it != sh.by_ino.end()) {
                        for (const auto &m : it->second) {
                            if (!data_file(m.prot) || !m.mark) continue;
                            early.s = tt_share_map(m.mark);
                            if (m.gen <= gen0) need_restat = false;
                            break;
                        }
                    }
                }
            }
            if (!early.s) early.s = tt_share_map(st.st_dev, st.st_ino);
            if (early.s && need_restat && fstat(f->u.file.fd, &st)) { tt_set_last_error(tt_errno_to_win(errno)); free(pn); return NULL; }
        }
        /* an empty file without a size: ERROR_FILE_INVALID (STATUS_MAPPED_FILE_SIZE_ZERO); a size beyond the file on a
         * section that cannot grow it (only PAGE_READWRITE/PAGE_EXECUTE_READWRITE do): ERROR_NOT_ENOUGH_MEMORY
         * (STATUS_SECTION_TOO_BIG), as NtCreateSection (ntdll_vm.cpp). Bug: both made a section, the first one whose
         * every view failed, the second one whose views past the end of the file took the program down (SIGBUS)
         * when touched. */
        bool grows = (prot & 0xFF) == 0x04 || (prot & 0xFF) == 0x40;
        if (!size && !st.st_size) { tt_set_last_error(1006 /* ERROR_FILE_INVALID */); free(pn); return NULL; }
        if (size > (uint64_t)st.st_size)
            if (DWORD e = grows ? tt_file_section_size_error(size) : ERROR_NOT_ENOUGH_MEMORY) { tt_set_last_error(e); free(pn); return NULL; }
        fd = fcntl(f->u.file.fd, F_DUPFD_CLOEXEC, 0);
        if (fd < 0) { tt_set_last_error(tt_errno_to_win(errno)); free(pn); return NULL; }
        if (!size) size = st.st_size;
        else if (size > (uint64_t)st.st_size && !refused) {
            /* the new tail's space allocated, as Windows does (tt_file_grow; a full disk: ERROR_DISK_FULL) */
            if (int e = tt_file_grow(fd, (uint64_t)st.st_size, size)) {
                /* growing the file through a handle without write access: ERROR_ACCESS_DENIED, as Windows (bug: the
                 * section kept the size, its views past the end of the file took the program down when touched) */
                close(fd);
                tt_set_last_error(e == EBADF || e == EINVAL ? ERROR_ACCESS_DENIED : tt_errno_to_win(e));
                free(pn);
                return NULL;
            }
        }
    }
    if (nm) {   /* a named section of the file: other processes reach the same file (shobj.cpp) */
        HANDLE h = named_section(nm, pn, fd, size, prot, csa, access, from_cfm, raw_access, refused);
        close(fd);
        return h;
    }
    tt_object *o = tt_object_new(TT_OBJ_MAPPING);
    if (!o) { close(fd); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    o->u.mapping.fd = fd; o->u.mapping.size = size; o->u.mapping.prot = prot;
    if (file != INVALID_HANDLE_VALUE) file_map_track(o, fd, prot, &st, &early.s);
    /* a SEC_RESERVE section's commit state lives as long as the object (kernel32_vm.cpp; no memory for it: views
     * come out committed, as before) */
    if (prot & S_RESERVE) o->u.mapping.rsec = tt_memory_section_new(size);
    tt_object_created(o, csa);
    tt_set_last_error(0);
    HANDLE h = alloc_handle_sa_access(o, csa, access);
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); }   /* handle table full: no leak */
    return h;
}
WINAPI HANDLE tt_file::u8_CreateFileMapping(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCSTR name)
{
    return create_file_mapping_u8(file, sa, prot, hi, lo, name, prot_to_section_access(prot), true);
}
static HANDLE open_section_u8(DWORD raw_access, bool inherit, LPCSTR name)
{
    if (!name || !*name) { tt_set_last_error(ERROR_INVALID_PARAMETER); return NULL; }
    DWORD err = 0;
    char *pn = tt_pns_translate(name, &err);
    if (err) { tt_set_last_error(err); return NULL; }
    const char *nm = pn ? pn : name;
    tt_object *o = tt_named_open(nm);
    if (o) {
        free(pn);
        if (o->type != TT_OBJ_MAPPING) { tt_object_handle_unpin(o); tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    } else {
        tt_named_sec s;
        if (!tt_named_section_open(nm, -1, 0, 0, false, &s, &err)) { free(pn); tt_set_last_error(err); return NULL; }
        o = section_object(s, s.prot, pn ? pn : strdup(name), nullptr, s.hold >= 0);
        if (!o) return NULL;
    }
    if (!raw_access) { tt_object_handle_unpin(o); tt_set_last_error(ERROR_ACCESS_DENIED); return NULL; }
    extern DWORD tt_object_access_check(tt_object *o, DWORD desired, bool thread_only, DWORD *granted_out);
    DWORD granted_sd = 0;
    if (DWORD se = tt_object_access_check(o, raw_access, false, &granted_sd)) {
        tt_object_handle_unpin(o);
        tt_set_last_error(se);
        return NULL;
    }
    DWORD tracked = ((raw_access & 0x02000000u) && granted_sd ? (granted_sd | (raw_access & 0x01000000u)) : (tt_section_access(raw_access) | (raw_access & 0x01000000u))) | TT_ACCESS_TRACKED_;
    HANDLE h = tt_handle_alloc_counted(o, tracked, inherit);   /* (takes the reference; no access=0 publish window) */
    if (!h) { tt_object_release(o); tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    return h;
}
WINAPI HANDLE tt_file::u8_OpenFileMapping(DWORD access, BOOL inherit, LPCSTR name)
{
    return open_section_u8(file_map_to_section_access(access), inherit != 0, name);
}
static __attribute__((noinline)) bool probe_wname_u8(LPCWSTR n, char **out_u8, size_t *out_len, DWORD fault_err)
{
    *out_u8 = NULL;
    *out_len = 0;
    std::u16string tmp;
    tt_probe_str_status st = tt_peek_cstr_u16(n, tmp, 32768 /* UNICODE_STRING max + NUL */, false);
    if (st == TT_PROBE_STR_NULL) return true;
    if (st != TT_PROBE_STR_OK) {
        tt_set_last_error(st == TT_PROBE_STR_OOM ? ERROR_NOT_ENOUGH_MEMORY
                        : st == TT_PROBE_STR_TOO_LONG ? 206 /* ERROR_FILENAME_EXCED_RANGE */
                        : fault_err);
        return false;
    }
    char *u = tt_w2u((const WCHAR *)tmp.c_str(), (int)tmp.size());
    if (!u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return false; }
    *out_u8 = u;
    *out_len = tmp.size();
    return true;
}
/* Internal section creation/open with atomic tracked access rights (ntdll_vm.cpp: NtCreateSection{,Ex},
 * NtOpenSection, CreateFileMapping2). Sets tracked access before handle table publication (B7). */
HANDLE tt_create_section_mapping(HANDLE file, void *sa, DWORD prot, DWORD hi, DWORD lo, LPCWSTR name, DWORD access, bool file_map_mask)
{
    char *a = NULL;
    size_t len = 0;
    if (!probe_wname_u8(name, &a, &len, ERROR_NOACCESS)) return NULL;
    DWORD raw = file_map_mask ? file_map_to_section_access(access) : access;
    DWORD tracked = tt_section_access(raw) | (raw & 0x01000000u) | TT_ACCESS_TRACKED_;
    HANDLE h = create_file_mapping_u8(file, sa, prot, hi, lo, a, tracked, false, raw);
    free(a);
    return h;
}
HANDLE tt_open_section_nt(DWORD access, bool inherit, LPCWSTR name)
{
    char *u = name ? tt_w2u(name, -1) : NULL;
    if (name && !u) { tt_set_last_error(ERROR_NOT_ENOUGH_MEMORY); return NULL; }
    HANDLE h = open_section_u8(access, inherit, u);
    free(u);
    return h;
}
static TT_TRACE_NI WINAPI HANDLE tt_CreateFileMappingW(HANDLE f, void *sa, DWORD p, DWORD hi, DWORD lo, LPCWSTR n)
{
    char *a = NULL;
    size_t len = 0;
    if (!probe_wname_u8(n, &a, &len, ERROR_INVALID_PARAMETER)) return NULL;
    HANDLE h = u8_CreateFileMapping(f, sa, p, hi, lo, a); free(a);
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj("CreateFileMappingW", n, n ? len : (size_t)-1, 0, h, tt_get_last_error(), false, true, __builtin_return_address(0));
    return h;
}
static __attribute__((noinline, cold)) void trace_map_view(void *p, SIZE_T n, uint64_t off, DWORD wp, int fd, bool image, const void *ra)
{
    extern WINAPI void tt_diag_note_activity(const char *kind, const char *path, DWORD access, DWORD disp, uint32_t status);
    extern void tt_code_name(const void *pc, char *out, size_t n);
    char linkp[64], c[96];
    std::string fname;
    snprintf(linkp, sizeof linkp, "/proc/self/fd/%d", fd);
    if (!tt_readlink_str(linkp, fname)) {
        char fallback[32];
        snprintf(fallback, sizeof fallback, "(fd=%d)", fd);
        fname = fallback;
    }
    if (ra) tt_code_name(tt_sud_unwrap_caller(ra), c, sizeof c);
    else snprintf(c, sizeof c, "(internal)");
    char desc[384];
    snprintf(desc, sizeof desc, "%s @%p +%#zx prot=%#x from %s", fname.c_str(), p, (size_t)n, (unsigned)wp, c);
    tt_diag_note_activity("map", desc, wp, image ? 1u : 0u, 0);
    if (tt_debug <= 1) return;
    extern bool tt_trace_budget(unsigned *n, const char *what);
    static unsigned mv_n;
    if (!tt_trace_budget(&mv_n, "MapViewOfFile")) return;
    TT_TRACE("MapViewOfFile%s -> %p (%#zx, off=%#llx, prot=%#x, file=%s) from %s\n",
             image ? "[SEC_IMAGE]" : "", p, (size_t)n, (unsigned long long)off, (unsigned)wp, fname.c_str(), c);
}
/* TEB-free view mapping core (used by MapViewOfFileEx, NtMapViewOfSection, and hbroker TT_VM_MAP_VIEW). */
void *tt_map_view_raw_from(int fd, uint64_t sec_size, DWORD sec_prot, void *rsec, tt_object *sec_obj,
                           DWORD access, uint64_t off, SIZE_T n, void *addr, uintptr_t hi_limit, DWORD *err_out, const void *caller)
{
    auto fail = [&](DWORD e) -> void * { if (err_out) *err_out = e; return NULL; };
    if (err_out) *err_out = 0;
    if (fd < 0) return fail(ERROR_INVALID_HANDLE);
    if (sec_size > UINT64_MAX - 0xFFF) return fail(ERROR_NOT_ENOUGH_MEMORY);
    uint64_t limit = (sec_size + 0xFFF) & ~(uint64_t)0xFFF;
    extern uintptr_t tt_max_app_address(void);
    const uintptr_t max = tt_max_app_address();
    if (!(sec_prot & 0x1000000 /* SEC_IMAGE */)) {
        if (off & 0xFFFF) return fail(1132 /* ERROR_MAPPED_ALIGNMENT */);
        /* Win11 26100 (sweep111 q1440.vm.*.MapViewOfFileEx.*): x64 looks at the end of user space first; then the alignment of the
         * address, the section's size, and last what lies there */
        if (TT_64 ? (uintptr_t)addr > max || n > max - (uintptr_t)addr + 1 : !addr && n > max + 0x10000) return fail(ERROR_INVALID_PARAMETER);
        if ((uintptr_t)addr & 0xFFFF) return fail(1132);
        if (off >= sec_size || (n && ((uint64_t)n > limit - off))) return fail(ERROR_ACCESS_DENIED);
    }
    const bool whole = !n;
    if (!n) {
        if (off >= sec_size) return fail(ERROR_ACCESS_DENIED);
        uint64_t rest = sec_size - off;
        if (rest > (uint64_t)(SIZE_MAX - 0xFFFF)) return fail(ERROR_NOT_ENOUGH_MEMORY);
        n = (SIZE_T)rest;
    }
    if (n > SIZE_MAX - 0xFFF) return fail(ERROR_NOT_ENOUGH_MEMORY);
    {   /* Win11 26100: a view that starts inside and ends beyond: of the whole section (no size given) a conflict on x64 too */
        extern DWORD tt_beyond_limit_error(void);
        if (addr && ((uintptr_t)addr > max || (hi_limit && (uintptr_t)addr > hi_limit && !(sec_prot & 0x1000000 /* SEC_IMAGE */)))) return fail(ERROR_INVALID_PARAMETER);
        if (addr && n > max - (uintptr_t)addr + 1) return fail(whole ? 487 /* ERROR_INVALID_ADDRESS */ : tt_beyond_limit_error());
    }
    auto file_access_to_wp = [](DWORD a) -> DWORD {
        bool ex = (a & 0x20u /* FILE_MAP_EXECUTE */) != 0;
        a &= ~0x20u;
        if (a == 0x1u /* FILE_MAP_COPY */) return ex ? 0x80u /* PAGE_EXECUTE_WRITECOPY */ : 0x08u /* PAGE_WRITECOPY */;
        if (a & 0x2u /* FILE_MAP_WRITE */) return ex ? 0x40u /* PAGE_EXECUTE_READWRITE */ : 0x04u /* PAGE_READWRITE */;
        if (a & 0x4u /* FILE_MAP_READ */)  return ex ? 0x20u /* PAGE_EXECUTE_READ */ : 0x02u /* PAGE_READONLY */;
        return 0x01u /* PAGE_NOACCESS */;
    };
    DWORD wp = file_access_to_wp(access);
    DWORD wp_base = wp & 0xFFu;
    if (!(sec_prot & 0x1000000 /* SEC_IMAGE */)) {
        DWORD sp = sec_prot & 0xFF;
        bool sec_write = sp == 0x04 || sp == 0x40, sec_exec = sp >= 0x20;
        bool need_write = wp_base == 0x04 || wp_base == 0x40;
        bool need_exec = wp_base == 0x20 || wp_base == 0x40 || wp_base == 0x80;
        if ((need_write && !sec_write) || (need_exec && !sec_exec)) return fail(ERROR_ACCESS_DENIED);
        if (wp_base != 0x01u) {
            if (sec_prot & 0x10000000u /* SEC_NOCACHE */) wp |= 0x200u /* PAGE_NOCACHE */;
            else if (sec_prot & 0x40000000u /* SEC_WRITECOMBINE */) wp |= 0x400u /* PAGE_WRITECOMBINE */;
        }
    }
    int flags = (wp_base == 0x08 || wp_base == 0x80) ? MAP_PRIVATE : MAP_SHARED;
    int prot = wp_base == 0x01 ? PROT_NONE : PROT_READ;
    if (wp_base == 0x04 || wp_base == 0x08 || wp_base == 0x40 || wp_base == 0x80) prot |= PROT_WRITE;
    if (wp_base == 0x20 || wp_base == 0x40 || wp_base == 0x80) prot |= PROT_EXEC;
    if (sec_prot & 0x1000000 /* SEC_IMAGE */) {
        if ((off & 0xFFFF) || off >= sec_size || (n && (uint64_t)n > limit - off))
            return fail((off & 0xFFFF) ? 1132 : ERROR_INVALID_PARAMETER);
        DWORD err = 0;
        bool no_exec = (sec_prot & 0x11000000u) == 0x11000000u;   /* SEC_IMAGE_NO_EXECUTE */
        void *v = map_image_view(fd, sec_obj, addr, off, n, hi_limit, no_exec, &err);
        if (!v) return fail(err);
        if (!off) {
            size_t view_sz = (size_t)std::min<uint64_t>(limit - off, ((uint64_t)n + 0xFFF) & ~(uint64_t)0xFFF);
            if (sec_obj) {
                extern void tt_image_view_meta_record(tt_object *sec_obj, void *base, size_t size);
                tt_image_view_meta_record(sec_obj, v, view_sz);
            } else {
                extern void tt_image_view_meta_record_fd(int fd, void *base, size_t size);
                tt_image_view_meta_record_fd(fd, v, view_sz);
            }
        }
        if (sec_prot & 0x400000 /* SEC_NO_CHANGE */) {
            extern void tt_memory_mark_no_change(void *alloc_base);
            tt_memory_mark_no_change(v);
        }
        if (!no_exec && !off && __builtin_expect(tt_dbg_on, 0)) {
            extern bool tt_dbg_sec_image(void *base, int fd, bool load);
            if (tt_dbg_sec_image(v, fd, true)) image_view_mark_dbg(v);
        }
        if (__builtin_expect(tt_debug >= 1, 0)) trace_map_view(v, n, off, wp, fd, true, caller);
        return v;
    }
    extern void *tt_vm_map(void *addr, size_t size, int prot, unsigned flags);
    extern void tt_vm_unmap(void *addr, size_t size);
    void *space = NULL;
    if (!addr && hi_limit && hi_limit < tt_max_app_address()) {
        extern uintptr_t tt_vm_find(size_t size, uintptr_t lo, uintptr_t hi, size_t align, bool top_down);
        for (int tries = 0; tries < 8 && !space; tries++) {
            uintptr_t at = tt_vm_find(n, 0, hi_limit, 0x10000, false);
            if (at == (uintptr_t)-1) break;
            if (!at) return fail(ERROR_NOT_ENOUGH_MEMORY);
            space = tt_vm_map((void *)at, n, PROT_NONE, 0);
            if (!space && errno != EEXIST) return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
    }
    extern void *tt_vm_map_huge(size_t size);
    if (!addr && !hi_limit && flags == MAP_SHARED && !(sec_prot & 0x800000u /* SEC_FILE */) && !(off & 0x1FFFFF)) space = tt_vm_map_huge(n);
    if (!space) {
        space = tt_vm_map(addr, n, PROT_NONE, 0);
        if (space && !addr && hi_limit && (uintptr_t)space + n - 1 > hi_limit) {
            tt_vm_unmap(space, n);
            return fail(ERROR_NOT_ENOUGH_MEMORY);
        }
    }
    if (!space) return fail(errno == EEXIST ? 487 /* ERROR_INVALID_ADDRESS */ : errno == EINVAL ? ERROR_INVALID_PARAMETER : ERROR_NOT_ENOUGH_MEMORY);
    bool reserve = rsec != nullptr;
    /* H80-DLK-01: map pagefile-backed sections via a separate un-flocked OFD so vma->vm_file never
     * pins an in-dir named section's flock(LOCK_SH) OFD past exit_files(). */
    int mfd = -1;
    if (!(sec_prot & 0x1800000u /* SEC_FILE | SEC_IMAGE */) && (!sec_obj || !sec_obj->u.mapping.held)) {
        char pbuf[40];
        snprintf(pbuf, sizeof pbuf, "/proc/self/fd/%d", fd);
        mfd = tt_open_eintr(pbuf, O_RDWR | O_CLOEXEC);
        if (mfd < 0 && !(prot & PROT_WRITE) && !reserve)
            mfd = tt_open_eintr(pbuf, O_RDONLY | O_CLOEXEC);
    }
    int map_fd = mfd >= 0 ? mfd : fd;
    void *p = mmap(space, n, reserve ? PROT_NONE : prot, flags | MAP_FIXED, map_fd, (off_t)off);
    if (p == MAP_FAILED && errno == ENOMEM && tt_vm_away_drain_sync())
        p = mmap(space, n, reserve ? PROT_NONE : prot, flags | MAP_FIXED, map_fd, (off_t)off);
    /* FUSE with direct_io shares no pages: a view that only reads has its own. shortcut: a page once read does not show later writes; and an older
     * kernel may have dropped the reservation, as before the unmap below */
    if (p == MAP_FAILED && errno == ENODEV && !(prot & PROT_WRITE)) {
        p = mmap(space, n, prot, MAP_PRIVATE | MAP_FIXED, map_fd, (off_t)off);
        if (p == MAP_FAILED && errno == ENOMEM && tt_vm_away_drain_sync())
            p = mmap(space, n, prot, MAP_PRIVATE | MAP_FIXED, map_fd, (off_t)off);
    }
    int map_err = p == MAP_FAILED ? errno : 0;
    if (mfd >= 0) close(mfd);
    if (p == MAP_FAILED) { tt_vm_unmap(space, n); return fail(tt_errno_to_win(map_err)); }
    if (reserve) tt_memory_register_reserved(p, (n + 0xFFF) & ~0xFFFul, wp, rsec, off);
    else if (sec_prot & 0x800000u) tt_memory_register_file_view(p, (n + 0xFFF) & ~0xFFFul, wp, view_mark(sec_obj, fd));
    else tt_memory_register_flags(p, (n + 0xFFF) & ~0xFFFul, wp, 0x40000 /* MEM_MAPPED */, p, 0);
    if (sec_prot & 0x400000 /* SEC_NO_CHANGE */) {
        extern void tt_memory_mark_no_change(void *alloc_base);
        tt_memory_mark_no_change(p);
    }
    if (__builtin_expect(tt_debug >= 1, 0)) trace_map_view(p, n, off, wp, fd, false, caller);
    return p;
}
void *tt_map_view_raw(int fd, uint64_t sec_size, DWORD sec_prot, void *rsec, tt_object *sec_obj,
                      DWORD access, uint64_t off, SIZE_T n, void *addr, uintptr_t hi_limit, DWORD *err_out)
{
    return tt_map_view_raw_from(fd, sec_size, sec_prot, rsec, sec_obj, access, off, n, addr, hi_limit, err_out, nullptr);
}
extern uintptr_t tt_vm_place_top(void);   /* kernel32_vm.cpp: no view above it, not even at an address */
static WINAPI __attribute__((noinline)) void *map_view_of_file_ex_ms(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T n, void *addr, const void *ra)
{
    DWORD granted; tt::Ref o = tt_ref_rights(h, TT_OBJ_MAPPING, &granted);   /* a handle opened/duplicated with tracked rights maps only what it may */
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return NULL; }
    uint64_t off = ((uint64_t)hi << 32) | lo;
    if (granted) {
        /* Derive required section rights from the effective view protection (Win11: FILE_MAP_EXECUTE alone or
         * with SECTION_MAP_EXECUTE|FILE_MAP_COPY maps as PAGE_NOACCESS and does NOT require SECTION_MAP_EXECUTE). */
        DWORD a_noex = access & ~0x20u;
        bool ex = (access & 0x20u) != 0;
        DWORD wp = (a_noex == 0x1u) ? (ex ? 0x80u : 0x08u)
                 : (a_noex & 0x2u)  ? (ex ? 0x40u : 0x04u)
                 : (a_noex & 0x4u)  ? (ex ? 0x20u : 0x02u)
                 : 0x01u;
        DWORD need = 0;
        if (wp == 0x04u || wp == 0x40u) { need |= 0x2u; if (access & 0x4u) need |= 0x4u; }
        else need |= 0x4u;   /* PAGE_NOACCESS / READONLY / WRITECOPY / EXECUTE_READ / EXECUTE_WRITECOPY */
        if (wp == 0x20u || wp == 0x40u || wp == 0x80u) need |= 0x8u /* SECTION_MAP_EXECUTE */;
        if ((granted & need) != need) {
            tt_set_last_error(ERROR_ACCESS_DENIED);
            return NULL;
        }
    }
    uint64_t sec_size = __atomic_load_n(&o->u.mapping.size, __ATOMIC_ACQUIRE);
    DWORD err = 0;
    void *p = tt_map_view_raw_from(o->u.mapping.fd, sec_size, o->u.mapping.prot, o->u.mapping.rsec, o.get(), access, off, n, addr, TT_64 && addr ? tt_vm_place_top() : 0, &err, ra);
    if (!p) tt_set_last_error(err);
    return p;
}
static WINAPI __attribute__((noipa, no_stack_protector)) void *tt_MapViewOfFileEx(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T n, void *addr)
{
    const void *ra = __builtin_return_address(0);
    return map_view_of_file_ex_ms(h, access, hi, lo, n, addr, ra);
}
static WINAPI __attribute__((noipa, no_stack_protector)) void *tt_MapViewOfFile(HANDLE h, DWORD access, DWORD hi, DWORD lo, SIZE_T n)
{
    const void *ra = __builtin_return_address(0);
    return map_view_of_file_ex_ms(h, access, hi, lo, n, NULL, ra);
}
/* Unmap any mapped view (SEC_IMAGE, MEM_MAPPED, or loaded native PE MEM_IMAGE — never builtin synthetic
 * DLLs or MEM_PRIVATE) containing p (or starting at p when exact_base is true). */
static WINAPI __attribute__((noipa)) bool unmap_view_local_ms(const void *p, bool exact_base)
{
    if (!p) return false;
    void *base = NULL;
    size_t n = 0;
    bool dbg_rep = false;
    {
        tt_img_hold vmark;
        if (image_view_take(p, exact_base, &base, &n, &dbg_rep, &vmark.s)) {   /* a SEC_IMAGE view */
            if (dbg_rep && __builtin_expect(tt_dbg_on, 0)) {
                extern bool tt_dbg_sec_image(void *base, int fd, bool load);
                tt_dbg_sec_image(base, -1, false);
            }
            extern void tt_image_view_meta_forget(const void *base);
            extern void tt_memory_unregister_unmap(void *base, size_t size);
            tt_image_view_meta_forget(base);   /* before unmap so VA reuse on another thread never races */
            tt_memory_unregister_unmap(base, n);
            return true;
        }
    }
    extern bool tt_memory_claim_view(const void *p, bool exact_base, void **base_out, size_t *size_out, bool *is_image_out);
    bool is_image = false;
    if (!tt_memory_claim_view(p, exact_base, &base, &n, &is_image))
        return false;
    if (is_image) {
        extern void tt_share_image_remove(const void *key);
        tt_share_image_remove(base);   /* before tt_vm_unmap so VA reuse on another thread never races */
        tt_vm_unmap(base, n);
    }
    return true;
}
bool tt_unmap_view_local(const void *p, bool exact_base)
{
    return unmap_view_local_ms(p, exact_base);
}
static WINAPI __attribute__((noinline, cold)) BOOL unmap_view_of_file_fail(const void *p)
{
    extern NTSTATUS tt_memory_unmap_refused(const void *p);   /* kernel32_vm.cpp */
    if (tt_memory_unmap_refused(p) == (NTSTATUS)0xC0000045) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }   /* a DIB section's bits */
    TT_TRACE("UnmapViewOfFile(%p): not a view\n", p);
    { static int n; extern void tt_relay_dump(int); if (getenv("TITANIA_RELAY") && n++ < 2) tt_relay_dump(60); }
    tt_set_last_error(487 /* ERROR_INVALID_ADDRESS */);
    return FALSE;
}
static WINAPI __attribute__((noinline, no_stack_protector)) BOOL unmap_view_of_file_ms(const void *p)
{
    /* only a view/image we mapped, and only its own extent: a stale or wrong address must not take
     * whatever is mapped there now (a thread's TEB, for one) */
    if (__builtin_expect(!unmap_view_local_ms(p, false), 0)) return unmap_view_of_file_fail(p);
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_UnmapViewOfFile(const void *p)
{
    return unmap_view_of_file_ms(p);
}
static WINAPI __attribute__((noinline)) BOOL unmap_view_of_file_ex_ms(const void *p, ULONG f)
{
    if (f & ~3u) { tt_set_last_error(ERROR_INVALID_PARAMETER); return FALSE; }
    if (f & 2u /* MEM_PRESERVE_PLACEHOLDER */) {   /* a view mapped into a placeholder becomes the placeholder again */
        extern NTSTATUS tt_vm_unmap_view_preserve(const void *p);   /* kernel32_vm.cpp */
        NTSTATUS st = tt_vm_unmap_view_preserve(p);
        if (st) tt_set_last_error(st == (NTSTATUS)0xC0000017 ? ERROR_NOT_ENOUGH_MEMORY : 487 /* ERROR_INVALID_ADDRESS */);
        return !st;
    }
    return unmap_view_of_file_ms(p);
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_UnmapViewOfFileEx(const void *p, ULONG f)
{
    if (__builtin_expect(!f, 1)) return unmap_view_of_file_ms(p);
    return unmap_view_of_file_ex_ms(p, f);
}
/* NtFlushVirtualMemory (ntdll_vm.cpp: size 0 = to the end of the view, a free address fails); private memory
 * (STATUS_NOT_MAPPED_DATA) is not an error here, as in kernelbase */
static WINAPI __attribute__((noinline, no_stack_protector)) BOOL flush_view_of_file_ms(const void *p, SIZE_T n)
{
    struct IOSB { union { NTSTATUS Status; void *Pointer; }; ULONG_PTR Information; } io = {};
    void *base = (void *)p; SIZE_T size = n;
    NTSTATUS st = tt_nt_flush_virtual_memory_internal((HANDLE)(LONG_PTR)-1, &base, &size, &io);
    if (st) { tt_set_last_nt_error(st); return FALSE; }
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_FlushViewOfFile(const void *p, SIZE_T n)
{
    return flush_view_of_file_ms(p, n);
}
static TT_TRACE_NI WINAPI HANDLE tt_OpenFileMappingW(DWORD a, BOOL i, LPCWSTR n)
{
    char *u = NULL;
    size_t len = 0;
    if (!probe_wname_u8(n, &u, &len, ERROR_NOACCESS)) return NULL;
    HANDLE h = u8_OpenFileMapping(a, i, u); free(u);
    if (__builtin_expect(tt_debug, 0)) tt_trace_obj("OpenFileMappingW", n, n ? len : (size_t)-1, a, h, tt_get_last_error(), false, false, __builtin_return_address(0));
    return h;
}

/* Create a SEC_IMAGE section object from an open PE file descriptor (takes ownership of fd).
 * Used by NtOpenSection for \KnownDlls and \KnownDlls32 (ntdll_vm.cpp). */
HANDLE tt_section_from_pe_fd(int fd, DWORD access, bool inherit)
{
    if (fd < 0) return NULL;
    pe_layout l; tt::TryBuf hdr;
    if (!pe_layout_of(fd, &l, hdr)) { close(fd); return NULL; }
    tt_object *o = tt_object_new(TT_OBJ_MAPPING);
    if (!o) { close(fd); return NULL; }
    o->u.mapping.fd = fd;
    o->u.mapping.size = l.image_size;
    o->u.mapping.prot = 0x20 /* PAGE_EXECUTE_READ */ | 0x1000000 /* SEC_IMAGE */;
    file_map_track(o, fd, o->u.mapping.prot);
    extern HANDLE tt_handle_alloc_flags_access(tt_object *o, uint8_t flags, DWORD access);
    HANDLE h = tt_handle_alloc_flags_access(o, inherit ? 1u : 0u, access);
    if (!h) { tt_object_release(o); return NULL; }
    return h;
}

TT_EXPORTS("kernel32", file_map, TT_X(CreateFileMappingW), TT_X(MapViewOfFile), TT_X(MapViewOfFileEx), TT_X(UnmapViewOfFile), TT_X(UnmapViewOfFileEx),
    TT_X(FlushViewOfFile), TT_X(OpenFileMappingW))
