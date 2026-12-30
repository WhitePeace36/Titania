/*
 * Windows binary registry hive ("regf") reader and writer.
 *
 * Implements the NT/Win11 regf base block (4096 B, XOR header checksum),
 * hbin cell allocator/validator, key nodes (nk), value nodes (vk) with inline
 * small data and big-data (db) segments, subkey lists (lf, lh, li, ri), and
 * security cells (sk). Header-only, -fno-exceptions -fno-rtti clean, and
 * strictly bounds-checked against malformed/truncated/cyclic input.
 */
#ifndef TT_REGF_H
#define TT_REGF_H

#include "endian.h"
#include "str_conv.h"
#include "try_alloc.h"
#include <algorithm>
#include <limits.h>
#include <memory>
#include <new>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

inline constexpr uint32_t TT_REGF_HDR_SIZE       = 0x1000u;
inline constexpr uint32_t TT_REGF_HBIN_HDR       = 0x20u;
inline constexpr uint32_t TT_REGF_NO_CELL        = 0xFFFFFFFFu;
inline constexpr uint32_t TT_REGF_BIG_DATA_LIMIT = 16344u; /* 0x3FD8: max single vk data cell in v1.4+ */
inline constexpr uint32_t TT_REGF_MAX_DEPTH      = 512u;
inline constexpr uint32_t TT_REGF_MAX_LIST_DEPTH = 8u;
inline constexpr uint32_t TT_REGF_LEAF_CHUNK     = 500u;   /* fits one lh/lf cell comfortably in a 4KB hbin */
inline constexpr uint32_t TT_REGF_MAX_HIVE_BYTES = 0x7FFFF000u;
inline constexpr uint32_t TT_REGF_MAX_SD_BYTES   = 0x20100u; /* TT_SD_MAX: 64 KiB DACL + 64 KiB SACL + SIDs + header */

inline constexpr uint16_t TT_REGF_NK_VOLATILE    = 0x0001u;
inline constexpr uint16_t TT_REGF_NK_HIVE_ENTRY  = 0x0004u;
inline constexpr uint16_t TT_REGF_NK_SYM_LINK    = 0x0010u;
inline constexpr uint16_t TT_REGF_NK_COMP_NAME   = 0x0020u;
inline constexpr uint16_t TT_REGF_VK_COMP_NAME   = 0x0001u;

inline constexpr uint32_t TT_REGF_FMT_STANDARD       = 1u; /* REG_STANDARD_FORMAT (v1.3, lf) */
inline constexpr uint32_t TT_REGF_FMT_LATEST         = 2u; /* REG_LATEST_FORMAT   (v1.5, lh + db) */
inline constexpr uint32_t TT_REGF_FMT_NO_COMPRESSION = 4u; /* REG_NO_COMPRESSION  (v1.5, lh + db) */

static inline bool tt_regf_is_regf(const void *buf, size_t len)
{
    return buf && len >= 4u && memcmp(buf, "regf", 4) == 0;
}

/* Windows HvpHeaderCheckSum: XOR of first 127 DWORDs (0x000..0x1FB), mapping 0->1 and ~0->~1 */
static inline uint32_t tt_regf_checksum(const uint8_t *hdr)
{
    uint32_t sum = 0;
    for (size_t i = 0; i < 127u; i++) sum ^= tt_rd32_le(hdr + i * 4u);
    if (sum == 0xFFFFFFFFu) return 0xFFFFFFFEu;
    if (sum == 0u) return 1u;
    return sum;
}

static inline uint32_t tt_regf_lh_hash(std::u16string_view name)
{
    uint32_t h = 0;
    for (char16_t c : name) {
        if (c >= u'a' && c <= u'z') c = (char16_t)(c - 32u);
        h = h * 37u + (uint32_t)c;
    }
    return h;
}

static inline bool tt_regf_is_ascii(std::u16string_view s)
{
    for (char16_t c : s) if (c >= 0x80u) return false;
    return true;
}

static inline bool tt_regf_upcase_less(std::u16string_view a, std::u16string_view b)
{
    size_t n = a.size() < b.size() ? a.size() : b.size();
    for (size_t i = 0; i < n; i++) {
        char16_t ca = (a[i] >= u'a' && a[i] <= u'z') ? (char16_t)(a[i] - 32u) : a[i];
        char16_t cb = (b[i] >= u'a' && b[i] <= u'z') ? (char16_t)(b[i] - 32u) : b[i];
        if (ca != cb) return ca < cb;
    }
    return a.size() < b.size();
}

static inline bool tt_regf_decode_name(const uint8_t *p, uint32_t byte_len, bool compressed, std::u16string &out)
{
    out.clear();
    if (!byte_len) return true;
    if (!compressed && (byte_len & 1u)) return false;
    const size_t chars = compressed ? (size_t)byte_len : (size_t)(byte_len / 2u);
    if (chars > out.capacity()) {
        std::u16string().swap(out);
        const size_t cap = out.capacity();
        const size_t alloc_chars = (cap <= out.max_size() / 2 && chars < cap * 2) ? cap * 2 : chars;
        size_t n1 = 0, bytes = 0;
        if (chars > out.max_size() || alloc_chars > out.max_size() ||
            __builtin_add_overflow(alloc_chars, (size_t)1, &n1) ||
            __builtin_mul_overflow(n1, sizeof(char16_t), &bytes) ||
            !tt::try_alloc_probe(bytes))
            return false;
    }
    out.resize(chars);
    if (compressed) {
        for (size_t i = 0; i < chars; i++) out[i] = (char16_t)p[i];
    } else {
        for (size_t i = 0; i < chars; i++) out[i] = (char16_t)tt_rd16_le(p + i * 2u);
    }
    return true;
}

namespace tt_regf_detail {

template <typename T>
static inline bool try_vec_reserve_exact(std::vector<T> &v, size_t n)
{
    if (n <= v.capacity()) return true;
    if (n > v.max_size()) return false;
    size_t bytes = 0;
    if (__builtin_mul_overflow(n, sizeof(T), &bytes)) return false;
    if (v.empty()) std::vector<T>().swap(v);
    if (!tt::try_alloc_probe(bytes)) return false;
    v.reserve(n);
    return true;
}

template <typename T>
static inline bool try_vec_push(std::vector<T> &v, const T &val)
{
    if (v.size() == v.capacity()) {
        size_t cap = v.capacity();
        size_t min_cap = v.size() + 1u;
        size_t grow = cap ? (cap <= v.max_size() / 2 ? cap * 2 : min_cap) : 16u;
        if (grow < min_cap) grow = min_cap;
        if (!try_vec_reserve_exact(v, grow) && (grow == min_cap || !try_vec_reserve_exact(v, min_cap)))
            return false;
    }
    v.push_back(val);
    return true;
}

struct BinWriter {
    std::vector<uint8_t> bins;
    uint32_t hbin_start = 0;
    uint32_t hbin_end = 0;
    uint32_t cur = 0;
    uint64_t timestamp = 0;
    bool failed = false;

    uint32_t alloc_cell(uint32_t payload_size)
    {
        if (failed) return TT_REGF_NO_CELL;
        uint32_t raw_sz = 0;
        if (__builtin_add_overflow(payload_size, 11u, &raw_sz)) { failed = true; return TT_REGF_NO_CELL; }
        uint32_t cell_sz = raw_sz & ~7u;
        if (cell_sz < 8u || cell_sz > TT_REGF_MAX_HIVE_BYTES - TT_REGF_HBIN_HDR) {
            failed = true;
            return TT_REGF_NO_CELL;
        }
        if (cur == hbin_end || cell_sz > hbin_end - cur) {
            if (cur < hbin_end) tt_wr32_le(bins.data() + cur, hbin_end - cur);
            uint32_t need = 0;
            if (__builtin_add_overflow(cell_sz, TT_REGF_HBIN_HDR + 0xFFFu, &need)) {
                failed = true;
                return TT_REGF_NO_CELL;
            }
            uint32_t hbin_sz = need & ~0xFFFu;
            if (bins.size() > TT_REGF_MAX_HIVE_BYTES - hbin_sz) {
                failed = true;
                return TT_REGF_NO_CELL;
            }
            hbin_start = (uint32_t)bins.size();
            const size_t new_sz = (size_t)hbin_start + hbin_sz;
            if (new_sz > bins.capacity()) {
                size_t cap = bins.capacity();
                size_t grow = (cap && cap <= bins.max_size() / 2 && cap * 2 > new_sz) ? cap * 2 : new_sz;
                if (grow > TT_REGF_MAX_HIVE_BYTES) grow = TT_REGF_MAX_HIVE_BYTES;
                if (!try_vec_reserve_exact(bins, grow) &&
                    (grow == new_sz || !try_vec_reserve_exact(bins, new_sz))) {
                    failed = true;
                    return TT_REGF_NO_CELL;
                }
            }
            bins.resize(new_sz, 0);
            uint8_t *hp = bins.data() + hbin_start;
            memcpy(hp, "hbin", 4);
            tt_wr32_le(hp + 4, hbin_start);
            tt_wr32_le(hp + 8, hbin_sz);
            tt_wr64_le(hp + 20, timestamp);
            hbin_end = hbin_start + hbin_sz;
            cur = hbin_start + TT_REGF_HBIN_HDR;
        }
        uint32_t off = cur;
        int32_t neg_sz = -(int32_t)cell_sz;
        tt_wr32_le(bins.data() + off, (uint32_t)neg_sz);
        cur += cell_sz;
        return off;
    }

    uint32_t write_data_cell(const void *data, uint32_t len)
    {
        uint32_t off = alloc_cell(len);
        if (off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
        if (len) memcpy(bins.data() + off + 4u, data, len);
        return off;
    }

    void finish()
    {
        if (cur < hbin_end) tt_wr32_le(bins.data() + cur, hbin_end - cur);
    }
};

struct WriterCtx {
    BinWriter bw;
    uint32_t format = TT_REGF_FMT_LATEST;
    bool keep_vol = false;
    std::unordered_map<std::string, uint32_t> sk_map;
    std::vector<uint32_t> sk_order;

    uint32_t get_sk(const uint8_t *sd, size_t sd_len)
    {
        if (!sd || sd_len < 20u || sd_len > TT_REGF_MAX_SD_BYTES) return TT_REGF_NO_CELL;
        if (!tt::try_alloc_probe(sd_len + 1u)) { bw.failed = true; return TT_REGF_NO_CELL; }
        std::string key(reinterpret_cast<const char *>(sd), sd_len);
        auto it = sk_map.find(key);
        if (it != sk_map.end()) {
            uint8_t *sp = bw.bins.data() + it->second + 4u;
            tt_wr32_le(sp + 0x0Cu, tt_rd32_le(sp + 0x0Cu) + 1u);
            return it->second;
        }
        uint32_t off = bw.alloc_cell(0x14u + (uint32_t)sd_len);
        if (off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
        uint8_t *sp = bw.bins.data() + off + 4u;
        sp[0] = 's'; sp[1] = 'k';
        tt_wr16_le(sp + 2, 0);
        tt_wr32_le(sp + 4, off);
        tt_wr32_le(sp + 8, off);
        tt_wr32_le(sp + 12, 1u);
        tt_wr32_le(sp + 16, (uint32_t)sd_len);
        memcpy(sp + 20, sd, sd_len);
        if (!try_vec_push(sk_order, off)) { bw.failed = true; return TT_REGF_NO_CELL; }
        sk_map.emplace(std::move(key), off);
        return off;
    }

    void link_sk_ring()
    {
        size_t n = sk_order.size();
        for (size_t i = 0; i < n; i++) {
            uint32_t off = sk_order[i];
            uint32_t next_off = sk_order[(i + 1u) % n];
            uint32_t prev_off = sk_order[(i + n - 1u) % n];
            uint8_t *sp = bw.bins.data() + off + 4u;
            tt_wr32_le(sp + 4, next_off);
            tt_wr32_le(sp + 8, prev_off);
        }
    }

    uint32_t write_vk(std::u16string_view name, uint32_t type, const uint8_t *data, size_t data_len)
    {
        if (data_len > 0x7FFFFFFFu) { bw.failed = true; return TT_REGF_NO_CELL; }
        bool comp = tt_regf_is_ascii(name);
        if (name.size() > (comp ? 0xFFFFu : 0x7FFFu)) { bw.failed = true; return TT_REGF_NO_CELL; }
        size_t nbytes = comp ? name.size() : name.size() * 2u;

        uint32_t raw_size = 0;
        uint32_t data_off = TT_REGF_NO_CELL;
        if (data_len <= 4u) {
            raw_size = (uint32_t)data_len | 0x80000000u;
            data_off = 0;
            if (data_len) memcpy(&data_off, data, data_len);
        } else if (data_len <= TT_REGF_BIG_DATA_LIMIT || format == TT_REGF_FMT_STANDARD) {
            raw_size = (uint32_t)data_len;
            data_off = bw.write_data_cell(data, (uint32_t)data_len);
            if (data_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
        } else {
            size_t nseg = (data_len + TT_REGF_BIG_DATA_LIMIT - 1u) / TT_REGF_BIG_DATA_LIMIT;
            if (nseg > 0xFFFFu) { bw.failed = true; return TT_REGF_NO_CELL; }
            std::vector<uint32_t> seg_offs;
            if (!try_vec_reserve_exact(seg_offs, nseg)) { bw.failed = true; return TT_REGF_NO_CELL; }
            size_t pos = 0;
            for (size_t i = 0; i < nseg; i++) {
                uint32_t chunk = (uint32_t)std::min<size_t>(TT_REGF_BIG_DATA_LIMIT, data_len - pos);
                uint32_t so = bw.write_data_cell(data + pos, chunk);
                if (so == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
                seg_offs.push_back(so);
                pos += chunk;
            }
            uint32_t list_off = bw.alloc_cell((uint32_t)(nseg * 4u));
            if (list_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
            for (size_t i = 0; i < nseg; i++) tt_wr32_le(bw.bins.data() + list_off + 4u + i * 4u, seg_offs[i]);
            uint32_t db_off = bw.alloc_cell(8u);
            if (db_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
            uint8_t *db = bw.bins.data() + db_off + 4u;
            db[0] = 'd'; db[1] = 'b';
            tt_wr16_le(db + 2, (uint16_t)nseg);
            tt_wr32_le(db + 4, list_off);
            raw_size = (uint32_t)data_len;
            data_off = db_off;
        }

        uint32_t vk_off = bw.alloc_cell(0x14u + (uint32_t)nbytes);
        if (vk_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
        uint8_t *vp = bw.bins.data() + vk_off + 4u;
        vp[0] = 'v'; vp[1] = 'k';
        tt_wr16_le(vp + 0x02, (uint16_t)nbytes);
        tt_wr32_le(vp + 0x04, raw_size);
        tt_wr32_le(vp + 0x08, data_off);
        tt_wr32_le(vp + 0x0C, type);
        tt_wr16_le(vp + 0x10, comp && !name.empty() ? TT_REGF_VK_COMP_NAME : 0u);
        tt_wr16_le(vp + 0x12, 0u);
        if (comp) {
            for (size_t i = 0; i < name.size(); i++) vp[0x14u + i] = (uint8_t)name[i];
        } else {
            for (size_t i = 0; i < name.size(); i++) tt_wr16_le(vp + 0x14u + i * 2u, (uint16_t)name[i]);
        }
        return vk_off;
    }

    uint32_t write_subkey_leaf(const std::vector<std::pair<uint32_t, std::u16string_view>> &items, size_t start, size_t count)
    {
        bool use_lf = (format == TT_REGF_FMT_STANDARD);
        uint32_t off = bw.alloc_cell(4u + (uint32_t)(count * 8u));
        if (off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
        uint8_t *lp = bw.bins.data() + off + 4u;
        lp[0] = 'l'; lp[1] = use_lf ? 'f' : 'h';
        tt_wr16_le(lp + 2, (uint16_t)count);
        for (size_t i = 0; i < count; i++) {
            const auto &it = items[start + i];
            uint8_t *ep = lp + 4u + i * 8u;
            tt_wr32_le(ep, it.first);
            if (use_lf) {
                uint8_t hint[4] = { 0, 0, 0, 0 };
                for (size_t j = 0; j < 4u && j < it.second.size(); j++) {
                    char16_t c = it.second[j];
                    hint[j] = c < 0x80u ? (uint8_t)c : 0u;
                }
                memcpy(ep + 4, hint, 4);
            } else {
                tt_wr32_le(ep + 4, tt_regf_lh_hash(it.second));
            }
        }
        return off;
    }

    uint32_t write_subkey_list(const std::vector<std::pair<uint32_t, std::u16string_view>> &items)
    {
        if (items.empty()) return TT_REGF_NO_CELL;
        if (items.size() <= TT_REGF_LEAF_CHUNK) return write_subkey_leaf(items, 0, items.size());
        const size_t nleaves = (items.size() + TT_REGF_LEAF_CHUNK - 1u) / TT_REGF_LEAF_CHUNK;
        if (nleaves > 0xFFFFu) { bw.failed = true; return TT_REGF_NO_CELL; }
        std::vector<uint32_t> leaves;
        if (!try_vec_reserve_exact(leaves, nleaves)) { bw.failed = true; return TT_REGF_NO_CELL; }
        for (size_t pos = 0; pos < items.size(); pos += TT_REGF_LEAF_CHUNK) {
            size_t cnt = std::min<size_t>(TT_REGF_LEAF_CHUNK, items.size() - pos);
            uint32_t lo = write_subkey_leaf(items, pos, cnt);
            if (lo == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
            leaves.push_back(lo);
        }
        uint32_t ri_off = bw.alloc_cell(4u + (uint32_t)(leaves.size() * 4u));
        if (ri_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
        uint8_t *rp = bw.bins.data() + ri_off + 4u;
        rp[0] = 'r'; rp[1] = 'i';
        tt_wr16_le(rp + 2, (uint16_t)leaves.size());
        for (size_t i = 0; i < leaves.size(); i++) tt_wr32_le(rp + 4u + i * 4u, leaves[i]);
        return ri_off;
    }

    template <typename Adapter>
    uint32_t write_nk(const typename Adapter::Key *k, const Adapter &a, uint32_t parent_off, bool is_root, uint32_t depth)
    {
        if (depth > TT_REGF_MAX_DEPTH) { bw.failed = true; return TT_REGF_NO_CELL; }
        std::u16string_view name = a.name(k);
        if (is_root && name.empty()) name = u"ROOT";
        bool comp = tt_regf_is_ascii(name);
        if (name.size() > (comp ? 0xFFFFu : 0x7FFFu)) { bw.failed = true; return TT_REGF_NO_CELL; }
        size_t nbytes = comp ? name.size() : name.size() * 2u;

        uint32_t nk_off = bw.alloc_cell(0x4Cu + (uint32_t)nbytes);
        if (nk_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;

        bool skip_body = a.skip(k, keep_vol);
        uint16_t flags = (is_root ? TT_REGF_NK_HIVE_ENTRY : 0u)
                       | (!skip_body && a.is_link(k) ? TT_REGF_NK_SYM_LINK : 0u)
                       | (comp ? TT_REGF_NK_COMP_NAME : 0u);
        uint64_t wt = a.write_time(k);

        {
            uint8_t *np = bw.bins.data() + nk_off + 4u;
            np[0] = 'n'; np[1] = 'k';
            tt_wr16_le(np + 0x02, flags);
            tt_wr64_le(np + 0x04, wt);
            tt_wr32_le(np + 0x0C, 0u);
            tt_wr32_le(np + 0x10, parent_off);
            tt_wr32_le(np + 0x1C, TT_REGF_NO_CELL);
            tt_wr32_le(np + 0x20, TT_REGF_NO_CELL);
            tt_wr32_le(np + 0x28, TT_REGF_NO_CELL);
            tt_wr32_le(np + 0x2C, TT_REGF_NO_CELL);
            tt_wr32_le(np + 0x30, TT_REGF_NO_CELL);
            tt_wr16_le(np + 0x48, (uint16_t)nbytes);
            tt_wr16_le(np + 0x4A, 0u);
            if (comp) {
                for (size_t i = 0; i < name.size(); i++) np[0x4Cu + i] = (uint8_t)name[i];
            } else {
                for (size_t i = 0; i < name.size(); i++) tt_wr16_le(np + 0x4Cu + i * 2u, (uint16_t)name[i]);
            }
        }

        if (skip_body) return nk_off;

        /* Class name */
        std::u16string_view cls = a.cls(k);
        uint32_t cls_off = TT_REGF_NO_CELL;
        uint16_t cls_bytes = 0;
        if (!cls.empty()) {
            if (cls.size() > 0x7FFFu) { bw.failed = true; return TT_REGF_NO_CELL; }
            cls_bytes = (uint16_t)(cls.size() * 2u);
            cls_off = bw.alloc_cell(cls_bytes);
            if (cls_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
            uint8_t *cp = bw.bins.data() + cls_off + 4u;
            for (size_t i = 0; i < cls.size(); i++) tt_wr16_le(cp + i * 2u, (uint16_t)cls[i]);
        }

        /* Security descriptor */
        auto sd = a.sd(k);
        uint32_t sk_off = sd.second ? get_sk(sd.first, sd.second) : TT_REGF_NO_CELL;
        if (bw.failed) return TT_REGF_NO_CELL;

        /* Values */
        std::vector<uint32_t> vk_offs;
        uint32_t max_vn = 0, max_vd = 0;
        a.for_each_value(k, [&](std::u16string_view vname, uint32_t vtype, const uint8_t *vdata, size_t vlen) {
            if (bw.failed) return;
            uint32_t vko = write_vk(vname, vtype, vdata, vlen);
            if (vko == TT_REGF_NO_CELL) return;
            if (!try_vec_push(vk_offs, vko)) { bw.failed = true; return; }
            uint32_t vnb = (uint32_t)(vname.size() * 2u);
            if (vnb > max_vn) max_vn = vnb;
            if (vlen > max_vd) max_vd = (uint32_t)vlen;
        });
        if (bw.failed) return TT_REGF_NO_CELL;

        uint32_t vlist_off = TT_REGF_NO_CELL;
        if (!vk_offs.empty()) {
            vlist_off = bw.alloc_cell((uint32_t)(vk_offs.size() * 4u));
            if (vlist_off == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
            for (size_t i = 0; i < vk_offs.size(); i++) tt_wr32_le(bw.bins.data() + vlist_off + 4u + i * 4u, vk_offs[i]);
        }

        /* Subkeys (sorted by uppercase UTF-16 order for Windows binary search compatibility) */
        using KeyPtr = const typename Adapter::Key *;
        std::vector<KeyPtr> kids;
        a.for_each_child(k, [&](KeyPtr ch) {
            if (bw.failed) return;
            if (!a.skip(ch, keep_vol) && !try_vec_push(kids, ch)) bw.failed = true;
        });
        if (bw.failed) return TT_REGF_NO_CELL;
        std::sort(kids.begin(), kids.end(), [&](KeyPtr x, KeyPtr y) {
            return tt_regf_upcase_less(a.name(x), a.name(y));
        });

        std::vector<std::pair<uint32_t, std::u16string_view>> sub_entries;
        if (!try_vec_reserve_exact(sub_entries, kids.size())) { bw.failed = true; return TT_REGF_NO_CELL; }
        uint32_t max_sn = 0, max_sc = 0;
        for (KeyPtr ch : kids) {
            uint32_t co = write_nk(ch, a, nk_off, false, depth + 1u);
            if (co == TT_REGF_NO_CELL) return TT_REGF_NO_CELL;
            std::u16string_view cn = a.name(ch);
            std::u16string_view cc = a.cls(ch);
            if (cn.size() * 2u > max_sn) max_sn = (uint32_t)(cn.size() * 2u);
            if (cc.size() * 2u > max_sc) max_sc = (uint32_t)(cc.size() * 2u);
            sub_entries.push_back({ co, cn });
        }
        uint32_t slist_off = write_subkey_list(sub_entries);
        if (bw.failed) return TT_REGF_NO_CELL;

        /* Patch nk fields (re-index bins.data() since allocations may have grown the vector) */
        uint8_t *np = bw.bins.data() + nk_off + 4u;
        tt_wr32_le(np + 0x14, (uint32_t)sub_entries.size());
        tt_wr32_le(np + 0x1C, slist_off);
        tt_wr32_le(np + 0x24, (uint32_t)vk_offs.size());
        tt_wr32_le(np + 0x28, vlist_off);
        tt_wr32_le(np + 0x2C, sk_off);
        tt_wr32_le(np + 0x30, cls_off);
        tt_wr32_le(np + 0x34, max_sn & 0xFFFFu);
        tt_wr32_le(np + 0x38, max_sc);
        tt_wr32_le(np + 0x3C, max_vn);
        tt_wr32_le(np + 0x40, max_vd);
        tt_wr16_le(np + 0x4A, cls_bytes);
        return nk_off;
    }
};

struct ReaderCtx {
    const uint8_t *bins = nullptr;
    uint32_t bins_size = 0;
    uint32_t minor = 0;
    uint64_t total_val_bytes = 0;
    uint64_t max_val_bytes = 0;
    std::unordered_set<uint32_t> visited_nk;
    std::unordered_set<uint32_t> visited_list;

    bool get_cell(uint32_t off, const uint8_t **ptr, uint32_t *len) const
    {
        if (off == TT_REGF_NO_CELL || (off & 7u) != 0u || off > bins_size || bins_size - off < 8u) return false;
        int32_t raw = (int32_t)tt_rd32_le(bins + off);
        if (raw >= 0 || raw == INT32_MIN) return false;
        uint32_t csz = (uint32_t)(-raw);
        if (csz < 8u || (csz & 7u) != 0u || csz > bins_size - off) return false;
        *ptr = bins + off + 4u;
        *len = csz - 4u;
        return true;
    }

    bool collect_subkeys(uint32_t list_off, std::vector<uint32_t> &out, uint32_t expected, uint32_t ldepth)
    {
        if (ldepth > TT_REGF_MAX_LIST_DEPTH) return false;
        if (!visited_list.insert(list_off).second) return false;
        const uint8_t *lp = nullptr;
        uint32_t llen = 0;
        if (!get_cell(list_off, &lp, &llen) || llen < 4u) return false;
        uint16_t cnt = tt_rd16_le(lp + 2u);
        if (lp[0] == 'l' && (lp[1] == 'f' || lp[1] == 'h')) {
            if ((uint32_t)cnt > (llen - 4u) / 8u || cnt > expected - out.size()) return false;
            for (uint16_t i = 0; i < cnt; i++) out.push_back(tt_rd32_le(lp + 4u + (size_t)i * 8u));
            return true;
        }
        if (lp[0] == 'l' && lp[1] == 'i') {
            if ((uint32_t)cnt > (llen - 4u) / 4u || cnt > expected - out.size()) return false;
            for (uint16_t i = 0; i < cnt; i++) out.push_back(tt_rd32_le(lp + 4u + (size_t)i * 4u));
            return true;
        }
        if (lp[0] == 'r' && lp[1] == 'i') {
            if ((uint32_t)cnt > (llen - 4u) / 4u) return false;
            for (uint16_t i = 0; i < cnt; i++) {
                uint32_t sub_off = tt_rd32_le(lp + 4u + (size_t)i * 4u);
                if (!collect_subkeys(sub_off, out, expected, ldepth + 1u)) return false;
            }
            return true;
        }
        return false;
    }

    template <typename Builder>
    bool read_nk(uint32_t nk_off, typename Builder::Key *parent_or_root, bool is_root, Builder &b, uint32_t depth)
    {
        if (depth > TT_REGF_MAX_DEPTH) return false;
        if (!visited_nk.insert(nk_off).second) return false;

        const uint8_t *np = nullptr;
        uint32_t nlen = 0;
        if (!get_cell(nk_off, &np, &nlen) || nlen < 0x4Cu || np[0] != 'n' || np[1] != 'k') return false;

        uint16_t flags = tt_rd16_le(np + 0x02);
        uint64_t wt = tt_rd64_le(np + 0x04);
        uint32_t num_subs = tt_rd32_le(np + 0x14);
        uint32_t subs_off = tt_rd32_le(np + 0x1C);
        uint32_t num_vals = tt_rd32_le(np + 0x24);
        uint32_t vals_off = tt_rd32_le(np + 0x28);
        uint32_t sk_off   = tt_rd32_le(np + 0x2C);
        uint32_t cls_off  = tt_rd32_le(np + 0x30);
        uint16_t name_len = tt_rd16_le(np + 0x48);
        uint16_t cls_len  = tt_rd16_le(np + 0x4A);
        if ((uint32_t)name_len > nlen - 0x4Cu) return false;

        std::u16string name;
        if (!tt_regf_decode_name(np + 0x4Cu, name_len, (flags & TT_REGF_NK_COMP_NAME) != 0u, name)) return false;

        typename Builder::Key *k = parent_or_root;
        if (!is_root) {
            if (name.empty()) return false;
            k = b.add_child(parent_or_root, name);
            if (!k) return false;
        }

        std::u16string cls;
        if (cls_off != TT_REGF_NO_CELL && cls_len > 0u) {
            const uint8_t *cp = nullptr;
            uint32_t clen = 0;
            if (!get_cell(cls_off, &cp, &clen) || cls_len > clen) return false;
            if (!tt_regf_decode_name(cp, cls_len, false, cls)) return false;
        }

        const uint8_t *sd_ptr = nullptr;
        uint32_t sd_len = 0;
        if (sk_off != TT_REGF_NO_CELL) {
            const uint8_t *sp = nullptr;
            uint32_t slen = 0;
            if (!get_cell(sk_off, &sp, &slen) || slen < 0x14u || sp[0] != 's' || sp[1] != 'k') return false;
            uint32_t dlen = tt_rd32_le(sp + 0x10);
            if (dlen > slen - 0x14u || dlen > TT_REGF_MAX_SD_BYTES) return false;
            if (dlen >= 20u && sp[0x14] == 1u) {
                sd_ptr = sp + 0x14;
                sd_len = dlen;
            }
        }

        b.set_key_meta(k, cls, wt, (flags & TT_REGF_NK_VOLATILE) != 0u, (flags & TT_REGF_NK_SYM_LINK) != 0u, sd_ptr, sd_len);

        if (num_vals > 0u) {
            const uint8_t *vlp = nullptr;
            uint32_t vllen = 0;
            if (!get_cell(vals_off, &vlp, &vllen) || num_vals > vllen / 4u) return false;
            for (uint32_t i = 0; i < num_vals; i++) {
                uint32_t vk_off = tt_rd32_le(vlp + (size_t)i * 4u);
                const uint8_t *vp = nullptr;
                uint32_t vlen = 0;
                if (!get_cell(vk_off, &vp, &vlen) || vlen < 0x14u || vp[0] != 'v' || vp[1] != 'k') return false;
                uint16_t vn_len   = tt_rd16_le(vp + 0x02);
                uint32_t raw_dsz  = tt_rd32_le(vp + 0x04);
                uint32_t doff     = tt_rd32_le(vp + 0x08);
                uint32_t vtype    = tt_rd32_le(vp + 0x0C);
                uint16_t vflags   = tt_rd16_le(vp + 0x10);
                if ((uint32_t)vn_len > vlen - 0x14u) return false;

                std::u16string vname;
                if (!tt_regf_decode_name(vp + 0x14u, vn_len, (vflags & TT_REGF_VK_COMP_NAME) != 0u, vname)) return false;

                if (raw_dsz & 0x80000000u) {
                    uint32_t dsz = raw_dsz & 0x7FFFFFFFu;
                    if (dsz > 4u) return false;
                    b.add_value(k, vname, vtype, vp + 0x08u, dsz);
                } else if (raw_dsz == 0u) {
                    b.add_value(k, vname, vtype, nullptr, 0u);
                } else {
                    if (raw_dsz > max_val_bytes || total_val_bytes > max_val_bytes - raw_dsz) return false;
                    total_val_bytes += raw_dsz;
                    const uint8_t *dp = nullptr;
                    uint32_t dlen = 0;
                    if (!get_cell(doff, &dp, &dlen)) return false;
                    if (raw_dsz > TT_REGF_BIG_DATA_LIMIT && minor >= 4u && dlen >= 8u && dlen < raw_dsz && dp[0] == 'd' && dp[1] == 'b') {
                        uint16_t nseg = tt_rd16_le(dp + 2u);
                        uint32_t seg_list_off = tt_rd32_le(dp + 4u);
                        if (!nseg) return false;
                        const uint8_t *slp = nullptr;
                        uint32_t sllen = 0;
                        if (!get_cell(seg_list_off, &slp, &sllen) || (uint32_t)nseg > sllen / 4u) return false;
                        if (raw_dsz > bins_size || (uint64_t)raw_dsz > (uint64_t)nseg * TT_REGF_BIG_DATA_LIMIT) return false;
                        std::unique_ptr<uint8_t[]> big(new (std::nothrow) uint8_t[raw_dsz]);
                        if (!big) return false;
                        std::unordered_set<uint32_t> seen_segs;
                        uint32_t rem = raw_dsz, written = 0;
                        for (uint16_t si = 0; si < nseg && rem > 0u; si++) {
                            uint32_t seg_off = tt_rd32_le(slp + (size_t)si * 4u);
                            if (!seen_segs.insert(seg_off).second) return false;
                            const uint8_t *segp = nullptr;
                            uint32_t seglen = 0;
                            if (!get_cell(seg_off, &segp, &seglen)) return false;
                            uint32_t take = rem > TT_REGF_BIG_DATA_LIMIT ? TT_REGF_BIG_DATA_LIMIT : rem;
                            if (seglen < take) return false;
                            memcpy(big.get() + written, segp, take);
                            written += take;
                            rem -= take;
                        }
                        if (rem != 0u) return false;
                        b.add_value(k, vname, vtype, big.get(), written);
                    } else {
                        if (raw_dsz > dlen) return false;
                        b.add_value(k, vname, vtype, dp, raw_dsz);
                    }
                }
            }
        }

        if (num_subs > 0u) {
            if (num_subs > bins_size / 8u) return false;
            std::vector<uint32_t> child_offs;
            if (!try_vec_reserve_exact(child_offs, num_subs)) return false;
            if (!collect_subkeys(subs_off, child_offs, num_subs, 0u)) return false;
            if (child_offs.size() != num_subs) return false;
            for (uint32_t co : child_offs) {
                if (!read_nk(co, k, false, b, depth + 1u)) return false;
            }
        }
        return true;
    }
};

} // namespace tt_regf_detail

template <typename Adapter>
static inline bool tt_regf_write(const typename Adapter::Key *root, const Adapter &a, uint32_t format, bool keep_vol, std::vector<uint8_t> &out)
{
    out.clear();
    if (!root) return false;
    tt_regf_detail::WriterCtx ctx;
    ctx.format = (format == TT_REGF_FMT_STANDARD || format == TT_REGF_FMT_LATEST || format == TT_REGF_FMT_NO_COMPRESSION)
               ? format : TT_REGF_FMT_LATEST;
    ctx.keep_vol = keep_vol;
    ctx.bw.timestamp = a.write_time(root);

    uint32_t root_off = ctx.write_nk(root, a, TT_REGF_NO_CELL, true, 0u);
    if (ctx.bw.failed || root_off == TT_REGF_NO_CELL) return false;
    ctx.link_sk_ring();
    ctx.bw.finish();

    size_t total = 0;
    if (__builtin_add_overflow((size_t)TT_REGF_HDR_SIZE, ctx.bw.bins.size(), &total) ||
        !tt_regf_detail::try_vec_reserve_exact(out, total))
        return false;
    out.resize(total);
    uint8_t *hdr = out.data();
    memset(hdr, 0, TT_REGF_HDR_SIZE);
    memcpy(hdr, "regf", 4);
    tt_wr32_le(hdr + 0x04, 1u);
    tt_wr32_le(hdr + 0x08, 1u);
    tt_wr64_le(hdr + 0x0C, ctx.bw.timestamp);
    tt_wr32_le(hdr + 0x14, 1u);
    tt_wr32_le(hdr + 0x18, ctx.format == TT_REGF_FMT_STANDARD ? 3u : 5u);
    tt_wr32_le(hdr + 0x1C, 0u);
    tt_wr32_le(hdr + 0x20, 1u);
    tt_wr32_le(hdr + 0x24, root_off);
    tt_wr32_le(hdr + 0x28, (uint32_t)ctx.bw.bins.size());
    tt_wr32_le(hdr + 0x2C, 1u);

    std::u16string_view rname = a.name(root);
    if (rname.empty()) rname = u"ROOT";
    size_t rchars = rname.size() < 31u ? rname.size() : 31u;
    for (size_t i = 0; i < rchars; i++) tt_wr16_le(hdr + 0x30u + i * 2u, (uint16_t)rname[i]);
    tt_wr32_le(hdr + 0x1FC, tt_regf_checksum(hdr));

    if (!ctx.bw.bins.empty())
        memcpy(out.data() + TT_REGF_HDR_SIZE, ctx.bw.bins.data(), ctx.bw.bins.size());
    return true;
}

template <typename Builder>
static inline bool tt_regf_read(const uint8_t *buf, size_t len, typename Builder::Key *root, Builder &b)
{
    if (!buf || !root || len < TT_REGF_HDR_SIZE + 0x1000u) return false;
    if (memcmp(buf, "regf", 4) != 0) return false;
    uint32_t major = tt_rd32_le(buf + 0x14);
    uint32_t minor = tt_rd32_le(buf + 0x18);
    if (major != 1u || minor < 1u || minor > 6u) return false;
    if (tt_rd32_le(buf + 0x1FC) != tt_regf_checksum(buf)) return false;

    uint32_t root_off  = tt_rd32_le(buf + 0x24);
    uint32_t bins_size = tt_rd32_le(buf + 0x28);
    if (bins_size < 0x1000u || (bins_size & 0xFFFu) != 0u) return false;
    if ((size_t)bins_size > len - TT_REGF_HDR_SIZE) return false;

    const uint8_t *bins = buf + TT_REGF_HDR_SIZE;
    uint32_t pos = 0;
    while (pos < bins_size) {
        if (bins_size - pos < 0x1000u) return false;
        if (memcmp(bins + pos, "hbin", 4) != 0) return false;
        uint32_t hoff = tt_rd32_le(bins + pos + 4u);
        uint32_t hsz  = tt_rd32_le(bins + pos + 8u);
        if (hoff != pos || hsz < 0x1000u || (hsz & 0xFFFu) != 0u || hsz > bins_size - pos) return false;
        pos += hsz;
    }

    tt_regf_detail::ReaderCtx ctx;
    ctx.bins = bins;
    ctx.bins_size = bins_size;
    ctx.minor = minor;
    ctx.max_val_bytes = std::min<uint64_t>((uint64_t)bins_size * 2ULL, 256ULL << 20);
    return ctx.read_nk(root_off, root, true, b, 0u);
}

#endif
