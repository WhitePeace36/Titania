#pragma once
#include <stddef.h>
#include <stdint.h>
#include <string.h>

/* Bounds-checked PE32 / PE32+ header, data-directory, and section walker. */
inline constexpr size_t TT_PE_NO_OFF = static_cast<size_t>(-1);

struct tt_pe_view {
    const uint8_t *base;
    size_t         len;
    uint32_t       e_lfanew;
    uint16_t       machine;
    uint16_t       num_sections;
    uint32_t       timestamp;
    uint16_t       opt_size;
    uint16_t       characteristics;
    uint16_t       opt_magic;
    uint8_t        linker_major;
    uint8_t        linker_minor;
    bool           is_pe64;
    uint64_t       image_base;
    uint32_t       section_align;
    uint32_t       size_of_image;
    uint32_t       size_of_headers;
    uint32_t       checksum;
    uint16_t       subsystem;
    uint16_t       subsys_major;
    uint16_t       subsys_minor;
    uint16_t       dll_characteristics;
    uint32_t       num_dirs;
    size_t         opt_off;
    size_t         dirs_off;
    size_t         sections_off;
    bool           sections_in_buf;
};

static inline uint16_t tt_pe_rd16(const uint8_t *p) { uint16_t v; memcpy(&v, p, 2); return v; }
static inline uint32_t tt_pe_rd32(const uint8_t *p) { uint32_t v; memcpy(&v, p, 4); return v; }
static inline uint64_t tt_pe_rd64(const uint8_t *p) { uint64_t v; memcpy(&v, p, 8); return v; }

static inline bool tt_pe_parse(const void *base, size_t max_len, tt_pe_view *out, bool require_sections = true)
{
    if (!base || !out || max_len < 0x40u) return false;
    const uint8_t *b = static_cast<const uint8_t *>(base);
    if (tt_pe_rd16(b) != 0x5A4Du) return false;
    uint32_t e = tt_pe_rd32(b + 0x3Cu);
    size_t opt_off = 0;
    if (!e || __builtin_add_overflow(static_cast<size_t>(e), static_cast<size_t>(24u), &opt_off) ||
        opt_off > max_len || max_len - opt_off < 2u)
        return false;
    if (tt_pe_rd32(b + e) != 0x00004550u) return false;

    uint16_t machine = tt_pe_rd16(b + e + 4u);
    uint16_t num_sec = tt_pe_rd16(b + e + 6u);
    uint32_t tstamp  = tt_pe_rd32(b + e + 8u);
    uint16_t opt_sz  = tt_pe_rd16(b + e + 20u);
    uint16_t chars   = tt_pe_rd16(b + e + 22u);
    uint16_t magic   = tt_pe_rd16(b + opt_off);
    bool pe64 = (magic == 0x020Bu);
    if (!pe64 && magic != 0x010Bu) return false;

    size_t min_opt = pe64 ? 112u : 96u;
    if (opt_sz < min_opt || opt_sz > max_len - opt_off) return false;

    size_t sec_off = 0, sec_bytes = 0;
    if (__builtin_add_overflow(opt_off, static_cast<size_t>(opt_sz), &sec_off) ||
        __builtin_mul_overflow(static_cast<size_t>(num_sec), static_cast<size_t>(40u), &sec_bytes))
        return false;
    bool sec_ok = (sec_off <= max_len && sec_bytes <= max_len - sec_off);
    if (require_sections && !sec_ok) return false;

    const uint8_t *opt = b + opt_off;
    uint32_t ndirs = tt_pe_rd32(opt + (pe64 ? 108u : 92u));
    uint32_t max_opt_dirs = static_cast<uint32_t>((static_cast<size_t>(opt_sz) - min_opt) / 8u);
    if (ndirs > 16u) ndirs = 16u;
    if (ndirs > max_opt_dirs) ndirs = max_opt_dirs;
    size_t dd_off = opt_off + min_opt;
    if (dd_off > max_len || static_cast<size_t>(ndirs) * 8u > max_len - dd_off) ndirs = 0;

    tt_pe_view v{};
    v.base                = b;
    v.len                 = max_len;
    v.e_lfanew            = e;
    v.machine             = machine;
    v.num_sections        = num_sec;
    v.timestamp           = tstamp;
    v.opt_size            = opt_sz;
    v.characteristics     = chars;
    v.opt_magic           = magic;
    v.linker_major        = opt[2];
    v.linker_minor        = opt[3];
    v.is_pe64             = pe64;
    v.image_base          = pe64 ? tt_pe_rd64(opt + 24u) : static_cast<uint64_t>(tt_pe_rd32(opt + 28u));
    v.section_align       = tt_pe_rd32(opt + 32u);
    v.subsys_major        = tt_pe_rd16(opt + 48u);
    v.subsys_minor        = tt_pe_rd16(opt + 50u);
    v.size_of_image       = tt_pe_rd32(opt + 56u);
    v.size_of_headers     = tt_pe_rd32(opt + 60u);
    v.checksum            = tt_pe_rd32(opt + 64u);
    v.subsystem           = tt_pe_rd16(opt + 68u);
    v.dll_characteristics = tt_pe_rd16(opt + 70u);
    v.num_dirs            = ndirs;
    v.opt_off             = opt_off;
    v.dirs_off            = dd_off;
    v.sections_off        = sec_off;
    v.sections_in_buf     = sec_ok;
    *out = v;
    return true;
}

static inline bool tt_pe_dir(const tt_pe_view *v, uint32_t idx, uint32_t *rva, uint32_t *sz)
{
    if (rva) *rva = 0;
    if (sz) *sz = 0;
    if (!v || !v->base || idx >= v->num_dirs) return false;
    const uint8_t *d = v->base + v->dirs_off + static_cast<size_t>(idx) * 8u;
    if (rva) *rva = tt_pe_rd32(d);
    if (sz) *sz = tt_pe_rd32(d + 4u);
    return true;
}

static inline size_t tt_pe_rva_to_off(const tt_pe_view *v, uint32_t rva, uint32_t need)
{
    if (!v || !v->base || !v->sections_in_buf) return TT_PE_NO_OFF;
    if (rva < v->size_of_headers) {
        if (rva <= v->len && need <= v->len - rva && (need > 0u || rva < v->len))
            return static_cast<size_t>(rva);
        return TT_PE_NO_OFF;
    }
    for (uint16_t i = 0; i < v->num_sections; i++) {
        const uint8_t *sh = v->base + v->sections_off + static_cast<size_t>(i) * 40u;
        uint32_t vsize   = tt_pe_rd32(sh + 8u);
        uint32_t va      = tt_pe_rd32(sh + 12u);
        uint32_t raw_sz  = tt_pe_rd32(sh + 16u);
        uint32_t raw_ptr = tt_pe_rd32(sh + 20u);
        uint32_t span    = vsize > raw_sz ? vsize : raw_sz;
        if (rva >= va && (rva - va) < span) {
            uint32_t delta = rva - va;
            if (delta >= raw_sz || need > raw_sz - delta) return TT_PE_NO_OFF;
            size_t foff = 0;
            if (__builtin_add_overflow(static_cast<size_t>(raw_ptr), static_cast<size_t>(delta), &foff) ||
                foff > v->len || need > v->len - foff || (need == 0u && foff >= v->len))
                return TT_PE_NO_OFF;
            return foff;
        }
    }
    return TT_PE_NO_OFF;
}

/* Standard Windows PE CheckSum (CheckSumMappedFile): 16-bit one's complement fold-with-carry + file length.
 * Added up 4 bytes at a time and folded at the end: 2^16 is 1 modulo 0xFFFF, so the result is that of folding after every
 * 16-bit word, and only a sum of zeros is 0. (64 bits hold the sum of 16 GB, a PE file has less than 4.) */
static inline uint32_t tt_pe_checksum_update(uint32_t sum, uint64_t off, const void *data, size_t len)
{
    const uint8_t *p = static_cast<const uint8_t *>(data);
    uint64_t s = sum;
    if ((off & 1u) && len) { s += static_cast<uint32_t>(*p++) << 8; len--; }
    for (; len >= 4; p += 4, len -= 4) s += tt_pe_rd32(p);
    if (len >= 2) { s += tt_pe_rd16(p); p += 2; len -= 2; }
    if (len) s += *p;
    while (s >> 16) s = (s & 0xFFFFu) + (s >> 16);
    return static_cast<uint32_t>(s);
}

static inline uint32_t tt_pe_checksum_finalize(uint32_t sum, uint64_t file_size, uint32_t skip_checksum = 0)
{
    sum = (sum & 0xFFFFu) + (sum >> 16);
    sum = (sum & 0xFFFFu) + (sum >> 16);
    if (skip_checksum) {
        for (int w = 0; w < 2; w++) {
            uint32_t v = w ? (skip_checksum >> 16) : (skip_checksum & 0xFFFFu);
            if (sum < v) sum -= 1u;
            sum -= v;
            sum &= 0xFFFFu;
        }
    }
    return (sum & 0xFFFFu) + static_cast<uint32_t>(file_size);
}

static inline uint32_t tt_pe_checksum(const void *data, size_t len, uint32_t skip_checksum = 0)
{
    return tt_pe_checksum_finalize(tt_pe_checksum_update(0u, 0u, data, len), len, skip_checksum);
}

/* Streaming PE checksum update skipping [skip_off, skip_off + skip_len) (treated as zero bytes). */
static inline uint32_t tt_pe_checksum_update_skip(uint32_t sum, uint64_t off, const void *data, size_t len,
                                                  uint64_t skip_off, uint64_t skip_len)
{
    const uint8_t *p = static_cast<const uint8_t *>(data);
    uint64_t end = off + len;
    uint64_t skip_end = skip_off + skip_len;
    if (!skip_len || end <= skip_off || off >= skip_end)
        return tt_pe_checksum_update(sum, off, p, len);
    if (off < skip_off)
        sum = tt_pe_checksum_update(sum, off, p, static_cast<size_t>(skip_off - off));
    if (end > skip_end)
        sum = tt_pe_checksum_update(sum, skip_end, p + static_cast<size_t>(skip_end - off), static_cast<size_t>(end - skip_end));
    return sum;
}

/* Lightweight COFF-only PE header check (does not require an optional header). */
static inline bool tt_pe_parse_coff(const void *base, size_t max_len,
                                    uint32_t *e_lfanew_out = nullptr, uint16_t *machine_out = nullptr,
                                    uint16_t *num_sec_out = nullptr, uint16_t *opt_sz_out = nullptr)
{
    if (!base || max_len < 0x40u) return false;
    const uint8_t *b = static_cast<const uint8_t *>(base);
    if (tt_pe_rd16(b) != 0x5A4Du) return false;
    uint32_t e = tt_pe_rd32(b + 0x3Cu);
    size_t coff_end = 0;
    if (__builtin_add_overflow(static_cast<size_t>(e), static_cast<size_t>(24u), &coff_end) || coff_end > max_len)
        return false;
    if (tt_pe_rd32(b + e) != 0x00004550u) return false;
    if (e_lfanew_out) *e_lfanew_out = e;
    if (machine_out)  *machine_out  = tt_pe_rd16(b + e + 4u);
    if (num_sec_out)  *num_sec_out  = tt_pe_rd16(b + e + 6u);
    if (opt_sz_out)   *opt_sz_out   = tt_pe_rd16(b + e + 20u);
    return true;
}

/* Callback-based overflow-safe PE header + data-directory reader (for pread / safe_read callers). */
template <class ReadFn>
static inline bool tt_pe_read_dir_at(uint64_t max_len, ReadFn &&read_at, uint32_t dir_idx,
                                     uint32_t *rva_out, uint32_t *sz_out,
                                     uint32_t *e_lfanew_out = nullptr, uint16_t *num_sec_out = nullptr,
                                     uint16_t *opt_sz_out = nullptr,
                                     uint32_t min_lfanew = 0u, uint32_t max_lfanew = UINT32_MAX)
{
    if (rva_out) *rva_out = 0;
    if (sz_out) *sz_out = 0;
    if (max_len < 64u || dir_idx >= 16u) return false;
    uint8_t dos[64];
    if (!read_at(0u, dos, sizeof dos) || tt_pe_rd16(dos) != 0x5A4Du) return false;
    uint32_t lfanew = tt_pe_rd32(dos + 0x3Cu);
    if (lfanew < min_lfanew || lfanew > max_lfanew) return false;
    uint64_t pe64 = lfanew;
    if (pe64 > max_len || max_len - pe64 < 26u) return false;
    uint8_t coff[26];
    if (!read_at(pe64, coff, sizeof coff) || tt_pe_rd32(coff) != 0x00004550u) return false;
    uint16_t nsec = tt_pe_rd16(coff + 6u);
    uint16_t opt_sz = tt_pe_rd16(coff + 20u);
    uint16_t magic = tt_pe_rd16(coff + 24u);
    uint64_t dd_rel = (magic == 0x020Bu) ? 112u : (magic == 0x010Bu) ? 96u : 0u;
    uint64_t need_opt = dd_rel + static_cast<uint64_t>(dir_idx + 1u) * 8u;
    if (!dd_rel || opt_sz < need_opt || static_cast<uint64_t>(opt_sz) > max_len - pe64 - 24u)
        return false;
    uint64_t dd_off = pe64 + 24u + dd_rel;
    uint8_t nrva_raw[4];
    if (!read_at(dd_off - 4u, nrva_raw, 4u) || tt_pe_rd32(nrva_raw) <= dir_idx) return false;
    uint8_t dir_raw[8];
    if (!read_at(dd_off + static_cast<uint64_t>(dir_idx) * 8u, dir_raw, 8u)) return false;
    if (rva_out) *rva_out = tt_pe_rd32(dir_raw);
    if (sz_out)  *sz_out  = tt_pe_rd32(dir_raw + 4u);
    if (e_lfanew_out) *e_lfanew_out = lfanew;
    if (num_sec_out)  *num_sec_out  = nsec;
    if (opt_sz_out)   *opt_sz_out   = opt_sz;
    return true;
}

/* Map an RVA to a file offset over a raw 40-byte-per-entry section header table. */
static inline bool tt_pe_rva_to_off_raw_sections(const uint8_t *sec_raw, uint16_t nsec, uint64_t fsize,
                                                 uint32_t rva, uint64_t *off_out)
{
    if (!sec_raw || !off_out) return false;
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = sec_raw + static_cast<size_t>(i) * 40u;
        uint32_t vsize   = tt_pe_rd32(s + 8u);
        uint32_t vaddr   = tt_pe_rd32(s + 12u);
        uint32_t rawsize = tt_pe_rd32(s + 16u);
        uint32_t raw     = tt_pe_rd32(s + 20u);
        uint32_t span    = vsize > rawsize ? vsize : rawsize;
        if (rva >= vaddr && rva - vaddr < span) {
            uint32_t delta = rva - vaddr;
            if (delta >= rawsize) return false;
            uint64_t o = static_cast<uint64_t>(raw) + static_cast<uint64_t>(delta);
            if (o >= fsize) return false;
            *off_out = o;
            return true;
        }
    }
    return false;
}

#ifdef TT_64
/* Fault-safe guest-memory PE header probers (never probe full SizeOfImage). */
static inline const uint8_t *tt_pe_probe_nt(const void *base)
{
    if (!base) return nullptr;
    uintptr_t baddr = reinterpret_cast<uintptr_t>(base);
    uintptr_t umax = tt_probe_user_max();
    if (baddr > umax || umax - baddr < 0x3Fu) return nullptr;
    uint16_t mz = 0;
    if (!tt_peek_u16(base, &mz) || mz != 0x5A4Du) return nullptr;
    uint32_t off = 0;
    if (!tt_peek_u32(static_cast<const uint8_t *>(base) + 0x3Cu, &off) || off == 0u || off > static_cast<uint32_t>(INT32_MAX))
        return nullptr;
    if (static_cast<uint64_t>(off) > static_cast<uint64_t>(umax - baddr) ||
        static_cast<uint64_t>(umax - baddr) - off < 26u)
        return nullptr;
    const uint8_t *nt = static_cast<const uint8_t *>(base) + off;
    uint32_t sig = 0;
    if (!tt_peek_u32(nt, &sig) || sig != 0x00004550u) return nullptr;
    return nt;
}

static inline bool tt_pe_probe_dir(const uint8_t *nt, uint32_t idx, uint32_t *rva_out, uint32_t *sz_out, uint32_t *hdrs_out = nullptr)
{
    if (rva_out) *rva_out = 0;
    if (sz_out) *sz_out = 0;
    if (hdrs_out) *hdrs_out = 0;
    if (!nt) return false;
    uintptr_t ntaddr = reinterpret_cast<uintptr_t>(nt), umax = tt_probe_user_max();
    if (ntaddr > umax || umax - ntaddr < 25u) return false;
    uint16_t magic = 0, opt_sz = 0;
    if (!tt_peek_u16(nt + 24u, &magic) || !tt_peek_u16(nt + 20u, &opt_sz)) return false;
    size_t min_opt = (magic == 0x020Bu) ? 112u : (magic == 0x010Bu) ? 96u : 0u;
    if (!min_opt || opt_sz < min_opt) return false;
    if (static_cast<uint64_t>(24u) + opt_sz > static_cast<uint64_t>(umax - ntaddr)) return false;
    uint32_t ndirs = 0;
    if (!tt_peek_u32(nt + 24u + min_opt - 4u, &ndirs)) return false;
    uint32_t max_dirs = static_cast<uint32_t>((static_cast<size_t>(opt_sz) - min_opt) / 8u);
    if (ndirs > 16u) ndirs = 16u;
    if (ndirs > max_dirs) ndirs = max_dirs;
    if (hdrs_out) tt_peek_u32(nt + 24u + 60u, hdrs_out);
    if (idx >= ndirs) return false;
    const uint8_t *dd = nt + 24u + min_opt + static_cast<size_t>(idx) * 8u;
    uint32_t rva = 0, sz = 0;
    if (!tt_peek_u32(dd, &rva) || !tt_peek_u32(dd + 4u, &sz)) return false;
    if (rva_out) *rva_out = rva;
    if (sz_out) *sz_out = sz;
    return true;
}

static inline const uint8_t *tt_pe_probe_sections(const uint8_t *nt, uint16_t *nsec_out)
{
    if (nsec_out) *nsec_out = 0;
    if (!nt) return nullptr;
    uintptr_t ntaddr = reinterpret_cast<uintptr_t>(nt), umax = tt_probe_user_max();
    if (ntaddr > umax || umax - ntaddr < 23u) return nullptr;
    uint32_t sig = 0;
    uint16_t nsec = 0, opt_sz = 0;
    if (!tt_peek_u32(nt, &sig) || sig != 0x00004550u ||
        !tt_peek_u16(nt + 6u, &nsec) || !tt_peek_u16(nt + 20u, &opt_sz))
        return nullptr;
    if (static_cast<uint64_t>(24u) + opt_sz > static_cast<uint64_t>(umax - ntaddr)) return nullptr;
    const uint8_t *sec = nt + 24u + opt_sz;
    size_t sbytes = static_cast<size_t>(nsec) * 40u;
    NTSTATUS pst = 0;
    if (sbytes && !tt_probe_read_range(sec, sbytes, &pst)) return nullptr;
    if (nsec_out) *nsec_out = nsec;
    return sec;
}

static inline const uint8_t *tt_pe_probe_rva_section(const uint8_t *nt, uint32_t rva)
{
    uint16_t nsec = 0;
    const uint8_t *sec = tt_pe_probe_sections(nt, &nsec);
    if (!sec) return nullptr;
    for (uint16_t i = 0; i < nsec; i++) {
        const uint8_t *s = sec + static_cast<size_t>(i) * 40u;
        uint32_t va = tt_pe_rd32(s + 12u), raw_sz = tt_pe_rd32(s + 16u);
        if (static_cast<uint64_t>(rva) >= va && static_cast<uint64_t>(rva) < static_cast<uint64_t>(va) + raw_sz)
            return s;
    }
    return nullptr;
}
#endif
