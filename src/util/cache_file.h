#pragma once
/* Results that are slow to work out, kept for the next process in <prefix>/.titania-cache/NAME. Only a file that is whole (length,
 * CRC) and of the asked version is given back, everything else counts as missing. It is replaced as a whole, so of several
 * processes writing at once the last one stays; both architectures read it: contents of fixed-width types, no padding. What
 * depends on something outside (a file, a setting) holds its state too, and the caller compares it. A new version for every
 * change of the contents. Failures only cost the time again. */
#include "titania.h"
#include "crc32.h"
#include "fd_io.h"
#include <string.h>
#include <string>
#include <vector>

struct tt_cache_head { char magic[8]; uint32_t version, crc; uint64_t size; };
static_assert(sizeof(tt_cache_head) == 24, "the same on both architectures");
inline constexpr char TT_CACHE_MAGIC[8] = { 'T', 'T', 'C', 'A', 'C', 'H', 'E', 0 };

/* the contents behind the head (at out.data() + sizeof(tt_cache_head)) */
static inline bool tt_cache_read(const char *name, uint32_t version, std::vector<uint8_t> &out)
{
    tt_cache_head h;
    if (tt_prefix && tt_read_regular_file((std::string(tt_prefix) + "/.titania-cache/" + name).c_str(), out, 64u << 20) && out.size() >= sizeof h) {
        memcpy(&h, out.data(), sizeof h);
        const size_t n = out.size() - sizeof h;
        if (!memcmp(h.magic, TT_CACHE_MAGIC, sizeof h.magic) && h.version == version && h.size == n &&
            h.crc == tt_crc32(out.data() + sizeof h, n)) return true;
    }
    out.clear();
    return false;
}
static inline bool tt_cache_write(const char *name, uint32_t version, const std::string &contents)
{
    if (!tt_prefix) return false;
    const std::string dir = std::string(tt_prefix) + "/.titania-cache";
    if (mkdir(dir.c_str(), 0755) && errno != EEXIST) return false;
    tt_cache_head h = { {}, version, tt_crc32(contents.data(), contents.size()), contents.size() };
    memcpy(h.magic, TT_CACHE_MAGIC, sizeof h.magic);
    const std::string all = std::string((const char *)&h, sizeof h) + contents;
    return tt_write_file_atomic((dir + "/" + name).c_str(), all.data(), all.size(), 0644, false);
}
