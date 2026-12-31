#pragma once
/*
 * Bounds-checked, fault-safe PE resource-directory walker shared by kernel32/ntdll
 * resource APIs (loader_api.cpp, ntdll_ldr.cpp). Handles mapped PE images, manually-mapped
 * images with section gaps, and raw file-backed LOAD_LIBRARY_AS_DATAFILE mappings (RVA ->
 * raw file offset translation), "#N" numeric-string IDs, and single-snapshot guest reads.
 */
#include "titania.h"
#include "nls.h"
#include "pe_view.h"
#include "res_lang.h"
#include <stddef.h>
#include <stdint.h>
#include <string.h>

struct tt_pe_res_dir {
    DWORD Characteristics, TimeDateStamp;
    WORD MajorVersion, MinorVersion, NumberOfNamedEntries, NumberOfIdEntries;
};
struct tt_pe_res_entry { DWORD Name, OffsetToData; };
struct tt_pe_res_data { DWORD OffsetToData, Size, CodePage, Reserved; };
static_assert(sizeof(tt_pe_res_dir) == 16, "IMAGE_RESOURCE_DIRECTORY");
static_assert(sizeof(tt_pe_res_entry) == 8, "IMAGE_RESOURCE_DIRECTORY_ENTRY");
static_assert(sizeof(tt_pe_res_data) == 16, "IMAGE_RESOURCE_DATA_ENTRY");

struct tt_pe_res_ctx {
    uint8_t *base = nullptr;
    uint8_t *root = nullptr;
    size_t size = 0;
    size_t lim = 0;
    bool raw_file = false;
};

struct tt_pe_res_id {
    bool valid = false;
    bool is_str = false;
    LPCWSTR str = nullptr;
    size_t len = 0;
    uint16_t num = 0;
};

inline constexpr NTSTATUS TT_RES_DATA_NOT_FOUND = (NTSTATUS)0xC0000089;
inline constexpr NTSTATUS TT_RES_TYPE_NOT_FOUND = (NTSTATUS)0xC000008A;
inline constexpr NTSTATUS TT_RES_NAME_NOT_FOUND = (NTSTATUS)0xC000008B;
inline constexpr NTSTATUS TT_RES_LANG_NOT_FOUND = (NTSTATUS)0xC0000204;

/* Page-striding fault-safe read probe (zero syscalls). Bounds-check against image size first. */
static inline WINAPI __attribute__((no_stack_protector)) bool tt_pe_res_readable(const void *p, size_t n)
{
    if (!n) return true;
    if (!p) return false;
    uintptr_t a = (uintptr_t)p;
    uintptr_t last = a + n - 1u;
    if (last < a) return false;
    uintptr_t cur = a;
    for (;;) {
        uint8_t b = 0;
        if (!tt_peek_u8((const void *)cur, &b)) return false;
        if ((cur | 4095u) >= last) return true;
        cur = (cur | 4095u) + 1u;
    }
}

static inline bool tt_pe_res_rva_in(size_t img_size, uint64_t off, uint64_t n)
{
    return off <= img_size && n <= img_size - off;
}

/* Translate an RVA to a raw file offset inside a file-backed LOAD_LIBRARY_AS_DATAFILE mapping. */
static inline WINAPI __attribute__((no_stack_protector)) bool tt_pe_res_rva_to_off(const uint8_t *base, size_t size, uint32_t rva, uint32_t need, size_t *off_out)
{
    if (!base || size < 0x40u || !tt_pe_res_readable(base, 0x40u)) return false;
    uint32_t e = 0;
    if (!tt_peek_u32(base + 0x3Cu, &e) || (int32_t)e <= 0 || !tt_pe_res_rva_in(size, e, 24u)) return false;
    if (!tt_pe_res_readable(base + e, 24u)) return false;
    uint16_t nsec = 0, opt_sz = 0;
    if (!tt_peek_u16(base + e + 6u, &nsec) || !tt_peek_u16(base + e + 20u, &opt_sz)) return false;
    uint64_t hdr_end = (uint64_t)e + 24u + (uint64_t)opt_sz + (uint64_t)nsec * 40u;
    if (hdr_end > size || !tt_pe_res_readable(base, (size_t)hdr_end)) return false;
    tt_pe_view pv{};
    if (!tt_pe_parse(base, size, &pv, true)) return false;
    size_t off = tt_pe_rva_to_off(&pv, rva, need);
    if (off == TT_PE_NO_OFF || !tt_pe_res_rva_in(size, off, need)) return false;
    if (off_out) *off_out = off;
    return true;
}

static inline WINAPI __attribute__((no_stack_protector)) bool tt_pe_res_data_off(const tt_pe_res_ctx &c, uint32_t rva, uint32_t need, size_t *off_out)
{
    if (c.raw_file) return tt_pe_res_rva_to_off(c.base, c.size, rva, need, off_out);
    if (!tt_pe_res_rva_in(c.size, rva, need)) return false;
    if (off_out) *off_out = rva;
    return true;
}

static inline WINAPI __attribute__((no_stack_protector)) tt_pe_res_dir *tt_pe_res_dir_at(const tt_pe_res_ctx &c, uint32_t off, uint32_t *count_out)
{
    if (off > c.lim || c.lim - off < sizeof(tt_pe_res_dir)) return nullptr;
    if (!tt_pe_res_readable(c.root + off, sizeof(tt_pe_res_dir))) return nullptr;
    uint16_t named = 0, ids = 0;
    if (!tt_peek_u16(c.root + off + 12u, &named) || !tt_peek_u16(c.root + off + 14u, &ids)) return nullptr;
    uint32_t k = (uint32_t)named + (uint32_t)ids;
    if ((c.lim - off - sizeof(tt_pe_res_dir)) / sizeof(tt_pe_res_entry) < (size_t)k) return nullptr;
    if (k && !tt_pe_res_readable(c.root + off + sizeof(tt_pe_res_dir), (size_t)k * sizeof(tt_pe_res_entry)))
        return nullptr;
    *count_out = k;
    return (tt_pe_res_dir *)(c.root + off);
}

/* Counted UTF-16 resource name at name_field; snapshots length once into *len_out (no guest TOCTOU). */
static inline WINAPI __attribute__((no_stack_protector)) const WORD *tt_pe_res_name_at(const tt_pe_res_ctx &c, uint32_t name_field, uint16_t *len_out = nullptr)
{
    size_t off = name_field & 0x7FFFFFFFu;
    if (off > c.lim || c.lim - off < 2u) return nullptr;
    uint16_t len = 0;
    if (!tt_peek_u16(c.root + off, &len)) return nullptr;
    if ((c.lim - off - 2u) / 2u < len) return nullptr;
    if (len && !tt_pe_res_readable(c.root + off + 2u, (size_t)len * 2u)) return nullptr;
    if (len_out) *len_out = len;
    return (const WORD *)(c.root + off);
}

static inline bool tt_pe_res_wstr_len(LPCWSTR id, size_t *out_len)
{
    for (size_t i = 0; i <= 0xFFFFu; i++) {
        uint16_t ch = 0;
        if (!tt_peek_u16(id + i, &ch)) return false;
        if (!ch) { *out_len = i; return true; }
    }
    return false;
}

static inline bool tt_pe_res_parse_id(LPCWSTR id, tt_pe_res_id *out, bool *faulted = nullptr)
{
    *out = {};
    if (faulted) *faulted = false;
    if (((uintptr_t)id >> 16) == 0) {
        out->valid = true;
        out->is_str = false;
        out->num = (uint16_t)(uintptr_t)id;
        return true;
    }
    size_t len = 0;
    if (!tt_pe_res_wstr_len(id, &len)) {
        if (faulted) *faulted = true;
        return false;
    }
    uint16_t c0 = 0;
    if (len > 1u) {
        if (!tt_peek_u16(id, &c0)) {
            if (faulted) *faulted = true;
            return false;
        }
        if (c0 == '#') {   /* "#16": numeric ID 16, as on Windows */
            uint32_t v = 0;
            for (size_t k = 1; k < len; k++) {
                uint16_t ch = 0;
                if (!tt_peek_u16(id + k, &ch)) {
                    if (faulted) *faulted = true;
                    return false;
                }
                if (ch < '0' || ch > '9' || (v = v * 10u + (ch - '0')) > 0xFFFFu) return false;
            }
            out->valid = true;
            out->is_str = false;
            out->num = (uint16_t)v;
            return true;
        }
    }
    out->valid = true;
    out->is_str = true;
    out->str = id;
    out->len = len;
    return true;
}

static inline bool tt_pe_res_entry_matches(const tt_pe_res_ctx &c, const tt_pe_res_entry &e, const tt_pe_res_id &id, bool *faulted = nullptr)
{
    if (!id.valid) return false;
    if (!id.is_str) return !(e.Name & 0x80000000u) && (e.Name & 0xFFFFu) == id.num;
    if (!(e.Name & 0x80000000u)) return false;
    uint16_t slen = 0;
    const WORD *s = tt_pe_res_name_at(c, e.Name, &slen);
    if (!s || slen != id.len) return false;
    for (size_t k = 0; k < slen; k++) {
        uint16_t ch = 0, rc = 0;
        if (!tt_peek_u16(id.str + k, &ch)) { if (faulted) *faulted = true; return false; }
        if (!tt_peek_u16(s + 1u + k, &rc)) return false;
        if (tt_upcase16(rc) != tt_upcase16(ch)) return false;
    }
    return true;
}

static inline WINAPI __attribute__((no_stack_protector)) tt_pe_res_entry *tt_pe_res_find(const tt_pe_res_ctx &c, uint32_t dir_off, LPCWSTR id, bool *faulted = nullptr)
{
    if (faulted) *faulted = false;
    uint32_t n = 0;
    tt_pe_res_dir *dir = tt_pe_res_dir_at(c, dir_off, &n);
    if (!dir) return nullptr;
    tt_pe_res_id pid{};
    if (!tt_pe_res_parse_id(id, &pid, faulted)) return nullptr;
    tt_pe_res_entry *e = (tt_pe_res_entry *)(dir + 1);
    for (uint32_t i = 0; i < n; i++) {
        if (tt_pe_res_entry_matches(c, e[i], pid, faulted)) return &e[i];
        if (faulted && *faulted) return nullptr;
    }
    return nullptr;
}

static inline WINAPI __attribute__((no_stack_protector)) bool tt_pe_res_root_at(uint8_t *base, size_t size, tt_pe_res_ctx *c, bool raw_file = false)
{
    if (!base || size < 0x40u || !tt_pe_res_readable(base, 0x40u)) return false;
    uint16_t mz = 0;
    uint32_t raw_lfanew = 0;
    if (!tt_peek_u16(base, &mz) || mz != 0x5A4Du) return false;
    if (!tt_peek_u32(base + 0x3Cu, &raw_lfanew)) return false;
    int32_t lfanew = (int32_t)raw_lfanew;
    if (lfanew <= 0 || !tt_pe_res_rva_in(size, (uint32_t)lfanew, 24u + 96u)) return false;
    uint8_t *nt = base + (uint32_t)lfanew;
    uint32_t sig = 0;
    if (!tt_peek_u32(nt, &sig) || sig != 0x00004550u) return false;
    uint16_t opt_sz = 0, opt_magic = 0;
    if (!tt_peek_u16(nt + 20u, &opt_sz) || !tt_peek_u16(nt + 24u, &opt_magic)) return false;
    bool pe64 = (opt_magic == 0x020Bu);
    if (!pe64 && opt_magic != 0x010Bu) return false;
    size_t min_opt = pe64 ? 112u : 96u;
    if (opt_sz < min_opt + 24u || !tt_pe_res_rva_in(size, (uint64_t)(uint32_t)lfanew + 24u, opt_sz)) return false;
    uint8_t *opt = nt + 24u;
    uint32_t ndirs = 0;
    if (!tt_peek_u32(opt + (pe64 ? 108u : 92u), &ndirs) || ndirs <= 2u) return false;
    uint32_t rva = 0, rsz = 0;
    if (!tt_peek_u32(opt + min_opt + 16u, &rva) || !tt_peek_u32(opt + min_opt + 20u, &rsz)) return false;
    if (!rva || !rsz) return false;
    size_t rsrc_off = rva;
    if (raw_file) {
        if (!tt_pe_res_rva_to_off(base, size, rva, sizeof(tt_pe_res_dir), &rsrc_off)) return false;
    } else if (!tt_pe_res_rva_in(size, rva, sizeof(tt_pe_res_dir))) return false;
    *c = { base, base + rsrc_off, size, size - rsrc_off, raw_file };
    uint32_t n = 0;
    return tt_pe_res_dir_at(*c, 0, &n) != nullptr;
}

static inline WINAPI __attribute__((no_stack_protector)) NTSTATUS tt_pe_res_locate(const tt_pe_res_ctx *c, LPCWSTR type, LPCWSTR name, WORD lang,
                                                                                   ULONG level, bool want_dir, bool exact_lang, void **out)
{
    if (!c) return TT_RES_DATA_NOT_FOUND;
    if (level > 3u || (want_dir && level == 3u)) return (NTSTATUS)0xC000000D;
    if (level == 0u) { *out = c->root; return 0; }
    uint32_t n = 0;
    bool faulted = false;
    tt_pe_res_entry *e = tt_pe_res_find(*c, 0, type, &faulted);
    if (faulted) return (NTSTATUS)0xC0000005;
    if (!e || !(e->OffsetToData & 0x80000000u) || !tt_pe_res_dir_at(*c, e->OffsetToData & 0x7FFFFFFFu, &n))
        return TT_RES_TYPE_NOT_FOUND;
    if (level == 1u) { *out = c->root + (e->OffsetToData & 0x7FFFFFFFu); return 0; }
    e = tt_pe_res_find(*c, e->OffsetToData & 0x7FFFFFFFu, name, &faulted);
    if (faulted) return (NTSTATUS)0xC0000005;
    tt_pe_res_dir *ld = e && (e->OffsetToData & 0x80000000u) ? tt_pe_res_dir_at(*c, e->OffsetToData & 0x7FFFFFFFu, &n) : nullptr;
    if (!ld) return TT_RES_NAME_NOT_FOUND;
    if (level == 2u) { *out = ld; return 0; }
    if (!n) return TT_RES_LANG_NOT_FOUND;
    const tt_pe_res_entry *le = (const tt_pe_res_entry *)(ld + 1);
    const tt_pe_res_entry *hit = nullptr;
    if (exact_lang) {
        for (uint32_t i = 0; i < n; i++) {
            if (!(le[i].Name & 0x80000000u) && (WORD)le[i].Name == lang) { hit = &le[i]; break; }
        }
    } else {
        hit = tt::res_pick_language(le, n, lang);
    }
    if (!hit) return TT_RES_LANG_NOT_FOUND;
    if (hit->OffsetToData & 0x80000000u) return TT_RES_DATA_NOT_FOUND;
    if (hit->OffsetToData > c->lim || c->lim - hit->OffsetToData < sizeof(tt_pe_res_data)) return TT_RES_DATA_NOT_FOUND;
    if (!tt_pe_res_readable(c->root + hit->OffsetToData, sizeof(tt_pe_res_data))) return TT_RES_DATA_NOT_FOUND;
    tt_pe_res_data ent = {};
    memcpy(&ent, c->root + hit->OffsetToData, sizeof ent);
    if (!tt_pe_res_data_off(*c, ent.OffsetToData, ent.Size, nullptr)) return TT_RES_DATA_NOT_FOUND;
    *out = c->root + hit->OffsetToData;
    return 0;
}

static inline WCHAR *tt_pe_res_id_copy(const tt_pe_res_ctx &c, const tt_pe_res_entry *e, WCHAR *buf, size_t cap)
{
    if (!(e->Name & 0x80000000u)) return (WCHAR *)(uintptr_t)(e->Name & 0xFFFFu);
    uint16_t slen = 0;
    const WORD *s = tt_pe_res_name_at(c, e->Name, &slen);
    if (!s || !cap) return nullptr;
    size_t len = slen < cap - 1u ? slen : cap - 1u;
    memcpy(buf, s + 1u, len * 2u);
    buf[len] = 0;
    return buf;
}

/* Module/datafile resolution bridge implemented in src/loader_api.cpp (returns false for h == NULL). */
extern "C" bool tt_res_resolve_module(HMODULE h, uint8_t **base_out, size_t *size_out, bool *raw_file_out);
extern "C" bool tt_res_root(HMODULE h, tt_pe_res_ctx *out);
