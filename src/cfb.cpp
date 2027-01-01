/*
 * Compound file engine ([MS-CFB]); see src/cfb.h for the layers.
 *
 * Layout reminders: the header is sector -1 (512 bytes, padded to 4096 in version 4); sector s
 * starts at (s + 1) << shift. The FAT links sectors; the header's 109 DIFAT slots and the DIFAT
 * chain list the FAT's own sectors. Streams below the cutoff (4096) live in 64-byte mini sectors
 * inside the root entry's stream, linked by the mini FAT. Directory entries are 128 bytes; each
 * storage's children form a red-black tree (left/right) hanging off its `child`.
 */
#include "cfb.h"
#include "util/endian.h"
#include "util/filetime.h"
#include "util/try_alloc.h"
#include "util/try_shared.h"
#include "util/unwind_undo.h"
#include <algorithm>
#include <new>
#include <stdlib.h>
#include <string.h>
#include <sys/sysinfo.h>

namespace cfb {

/* vectors sized from file contents: a sparse file or a program's ILockBytes can claim terabytes */
bool can_alloc(uint64_t n)
{
    if (n > (uint64_t)PTRDIFF_MAX) return false;
    if (n >= (64ull << 20)) {
        /* guard against Linux overcommit letting a crafted header pass malloc() then OOM-kill on fill */
        struct sysinfo si;
        if (!sysinfo(&si) && si.mem_unit) {
            uint64_t units = 0, total_mem = 0;
            if (tt::checked_add((uint64_t)si.totalram, (uint64_t)si.totalswap, &units) &&
                tt::checked_mul(units, (uint64_t)si.mem_unit, &total_mem) &&
                total_mem && n > total_mem)
                return false;
        }
    }
    return tt::try_alloc_probe((size_t)n);
}

static bool try_bvec_grow(std::vector<bool> &v, size_t want) noexcept
{
    if (want <= v.capacity()) return true;
    size_t cap = v.capacity(), grow = want;
    if (cap && cap <= SIZE_MAX / 2 && cap * 2 > grow) grow = cap * 2;
    if (!tt::try_alloc_probe(grow / 8 + 64)) {
        if (grow == want || !tt::try_alloc_probe(want / 8 + 64)) return false;
        grow = want;
    }
    v.reserve(grow);
    return true;
}

static inline uint16_t rd16(const uint8_t *p) { return tt_rd16_le(p); }
static inline uint32_t rd32(const uint8_t *p) { return tt_rd32_le(p); }
static inline uint64_t rd64(const uint8_t *p) { return tt_rd64_le(p); }
static inline void wr16(uint8_t *p, uint16_t v) { tt_wr16_le(p, v); }
static inline void wr32(uint8_t *p, uint32_t v) { tt_wr32_le(p, v); }
static inline void wr64(uint8_t *p, uint64_t v) { tt_wr64_le(p, v); }
static const uint8_t SIG[8] = { 0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1 };
/* the sector that holds file offset 0x7FFFFF00 (Windows' lock bytes) is never allocated */
static constexpr uint64_t LOCK_OFF = 0x7FFFFF00;

/* ------------------------------------------------------------------ buffers, backings */

bool Buf::resize(uint64_t len)
{
    if (len > (uint64_t)PTRDIFF_MAX / 2) return false;
    if (len > cap) {
        size_t nc = std::max<size_t>((size_t)len, cap + cap / 2);
        uint8_t *q = (uint8_t *)realloc(p, nc ? nc : 1);
        if (!q) { nc = (size_t)len; q = (uint8_t *)realloc(p, nc ? nc : 1); }
        if (!q) return false;
        p = q; cap = nc;
    }
    if (len > n) memset(p + n, 0, (size_t)len - n);
    n = (size_t)len;
    return true;
}
HRESULT MemBacking::read(uint64_t off, void *buf, size_t len, size_t *got)
{
    size_t k = off >= n ? 0 : (size_t)std::min<uint64_t>(len, n - off);
    if (k) memcpy(buf, p + off, k);
    *got = k;
    return S_OK;
}
HRESULT VecBacking::read(uint64_t off, void *buf, size_t len, size_t *got)
{
    size_t k = off >= v.n ? 0 : (size_t)std::min<uint64_t>(len, v.n - off);
    if (k) memcpy(buf, v.p + off, k);
    *got = k;
    return S_OK;
}
HRESULT VecBacking::write(uint64_t off, const void *buf, size_t len)
{
    if (off + len < off) return STG_E_MEDIUMFULL;
    if (off + len > v.n && !v.resize(off + len)) return STG_E_MEDIUMFULL;
    if (len) memcpy(v.p + off, buf, len);
    return S_OK;
}
HRESULT VecBacking::set_size(uint64_t len) { return v.resize(len) ? S_OK : STG_E_MEDIUMFULL; }

/* ------------------------------------------------------------------ names */

typedef WCHAR (WINAPI *upcase_t)(WCHAR);
static upcase_t upcase_fn() { static void *slot_ = nullptr; return (upcase_t)tt_cached_builtin(&slot_, "ntdll", "RtlUpcaseUnicodeChar"); }
static char16_t up(char16_t c)
{
    if (c < 0x80) return c >= u'a' && c <= u'z' ? (char16_t)(c - 32) : c;
    upcase_t f = upcase_fn();
    return f ? (char16_t)f((WCHAR)c) : c;
}
int name_cmp(const ustr &a, const ustr &b)
{
    if (a.size() != b.size()) return a.size() < b.size() ? -1 : 1;
    for (size_t i = 0; i < a.size(); i++) {
        char16_t x = up(a[i]), y = up(b[i]);
        if (x != y) return x < y ? -1 : 1;
    }
    return 0;
}
bool name_valid(const ustr &n)
{
    if (n.empty() || n.size() > 31) return false;
    for (char16_t c : n) if (c == u'\\' || c == u'/' || c == u':' || c == u'!' || !c) return false;
    return true;
}
uint64_t filetime_now()
{
    return tt_now_ft100();
}

/* ------------------------------------------------------------------ File: open, create */

static HRESULT follow_chain(const std::vector<uint32_t> &fat, uint32_t s, std::vector<uint32_t> &out,
                            uint64_t max, bool exact_end)
{
    out.clear();
    tt::TryBuf tmp;
    uint64_t lim = std::min<uint64_t>(fat.size(), max);
    uint64_t count = 0;
    uint32_t tort = s, power = 1, lam = 0;
    while (s != ENDOFCHAIN) {
        if (count >= max) { if (exact_end) return STG_E_DOCFILECORRUPT; break; }
        if (s >= fat.size() || count >= lim) return STG_E_DOCFILECORRUPT;
        if (!tmp.append(&s, sizeof(s))) return STG_E_INSUFFICIENTMEMORY;
        count++;
        if (count >= max && !exact_end) break;
        s = fat[s];
        if (s != ENDOFCHAIN) {
            if (s == tort) return STG_E_DOCFILECORRUPT;
            if (++lam == power) { tort = s; power <<= 1; lam = 0; }
        }
    }
    const uint32_t *p = (const uint32_t *)tmp.data();
    if (!exact_end && count >= 2) {
        /* exact_end==true reaching ENDOFCHAIN cannot revisit a vertex in a functional graph;
         * truncated prefixes (!exact_end) still need an exact duplicate check. */
        uint32_t *sorted = (uint32_t *)malloc(tmp.size());
        if (!sorted) return STG_E_INSUFFICIENTMEMORY;
        memcpy(sorted, p, tmp.size());
        std::sort(sorted, sorted + count);
        bool dup = false;
        for (size_t i = 1; i < (size_t)count; i++) if (sorted[i] == sorted[i - 1]) { dup = true; break; }
        free(sorted);
        if (dup) return STG_E_DOCFILECORRUPT;
    }
    if (count) {
        if (!can_alloc(count * sizeof(uint32_t))) return STG_E_INSUFFICIENTMEMORY;
        out.assign(p, p + count);
    }
    return S_OK;
}

HRESULT File::follow(uint32_t s, std::vector<uint32_t> &out, uint64_t max, bool exact_end)
{
    return follow_chain(fat, s, out, max, exact_end);
}

static HRESULT read_full(Backing *b, uint64_t off, void *buf, size_t n)
{
    size_t got = 0;
    HRESULT hr = b->read(off, buf, n, &got);
    if (hr < 0) return hr;
    if (got < n) memset((uint8_t *)buf + got, 0, n - got);   /* a short last sector reads as zeros */
    return S_OK;
}

HRESULT File::open(Backing *b, bool wr)
{
    bk = b; writable = wr;
    uint64_t fsize = 0;
    HRESULT hr = b->size(&fsize);
    if (hr < 0) return hr;
    uint8_t h[512];
    if (fsize < 512) return STG_E_FILEALREADYEXISTS;
    if ((hr = read_full(b, 0, h, 512)) < 0) return hr;
    if (memcmp(h, SIG, 8)) return STG_E_FILEALREADYEXISTS;
    uint16_t major = rd16(h + 0x1A);
    shift = rd16(h + 0x1E);
    if (rd16(h + 0x1C) != 0xFFFE || rd16(h + 0x20) != 6 || !((major == 3 && shift == 9) || (major == 4 && shift == 12)))
        return STG_E_INVALIDHEADER;
    ss = 1u << shift; per = ss / 4;
    memcpy(hdr_clsid, h + 8, 16);
    txsig = rd32(h + 0x34);
    mini_cutoff = rd32(h + 0x38);
    if (mini_cutoff != 4096) return STG_E_INVALIDHEADER;   /* [MS-CFB] 2.2; other readers place streams by it */
    if (fsize <= ss) return STG_E_DOCFILECORRUPT;
    file_secs = (fsize - ss + ss - 1) >> shift;
    if (file_secs > 0xFFFFFFF0ull) return STG_E_DOCFILECORRUPT;
    uint32_t nfat = rd32(h + 0x2C), dir_start = rd32(h + 0x30), mf_start = rd32(h + 0x3C), nmf = rd32(h + 0x40);
    uint32_t difat_start = rd32(h + 0x44);
    (void)nmf;
    /* every FAT sector is a sector of the file: a count the file cannot hold is a lie */
    if (!nfat || nfat > file_secs) return STG_E_DOCFILECORRUPT;
    uint64_t ndifat = nfat > 109 ? ((uint64_t)(nfat - 109) + (per - 2)) / (per - 1) : 0;
    if (ndifat > file_secs) return STG_E_DOCFILECORRUPT;
    /* check FAT + metadata memory budget upfront (fallible OOM only; [MS-CFB] 2.2 limits v3 compound files
     * to 2 GiB (0x400000 512-byte sectors) and v4 sector IDs to 32-bit (< 0xFFFFFFF0, final FAT sector
     * may round fat_entries up to 2^32)) */
    uint64_t max_fat_entries = major == 3 ? (0x80000000ull >> shift) : 0x100000000ull;
    uint64_t fat_entries = (uint64_t)nfat * (uint64_t)per;
    uint64_t fat_bytes = (uint64_t)nfat << shift;
    uint64_t fat_meta = (uint64_t)nfat * 8 + ndifat * 32;
    uint64_t fat_total = 0;
    if (fat_entries > max_fat_entries || !tt::checked_add(fat_bytes, fat_meta, &fat_total) || !can_alloc(fat_total))
        return STG_E_INSUFFICIENTMEMORY;
    std::vector<uint8_t> sec(ss);
    std::vector<uint32_t>().swap(fat);
    fat_secs.clear(); difat_secs.clear();
    fat_secs.reserve(nfat);
    difat_secs.reserve((size_t)ndifat);
    for (int i = 0; i < 109; i++) {
        uint32_t d = rd32(h + 0x4C + i * 4);
        if (fat_secs.size() < nfat) fat_secs.push_back(d);
        else if (d != FREESECT) return STG_E_DOCFILECORRUPT;
    }
    {
        std::unordered_set<uint32_t> difat_seen;
        for (uint32_t d = difat_start; fat_secs.size() < nfat;) {
            if (d >= file_secs || difat_secs.size() >= ndifat) return STG_E_DOCFILECORRUPT;
            if (sec_off(d) + ss > fsize) return STG_E_DOCFILECORRUPT;
            if (!difat_seen.insert(d).second) return STG_E_DOCFILECORRUPT;
            difat_secs.push_back(d);
            if ((hr = read_full(b, sec_off(d), sec.data(), ss)) < 0) return hr;
            for (uint32_t i = 0; i + 1 < per && fat_secs.size() < nfat; i++) fat_secs.push_back(rd32(&sec[i * 4]));
            d = rd32(&sec[(per - 1) * 4]);
        }
    }
    if (!fat_secs.empty()) {
        uint32_t *s = (uint32_t *)malloc(fat_secs.size() * sizeof(uint32_t));
        if (!s) return STG_E_INSUFFICIENTMEMORY;
        memcpy(s, fat_secs.data(), fat_secs.size() * sizeof(uint32_t));
        std::sort(s, s + fat_secs.size());
        bool bad = false;
        for (size_t i = 0; i < fat_secs.size(); i++)
            if (s[i] >= file_secs || (i && s[i] == s[i - 1])) { bad = true; break; }
        free(s);
        if (bad) return STG_E_DOCFILECORRUPT;
    }
    /* the FAT in memory is as large as its sectors (re-check after backing reads) */
    if (!can_alloc(fat_bytes)) return STG_E_INSUFFICIENTMEMORY;
    fat.assign((size_t)nfat * per, FREESECT);
    for (size_t k = 0; k < fat_secs.size(); k++) {
        if (sec_off(fat_secs[k]) + ss > fsize) return STG_E_DOCFILECORRUPT;
        if ((hr = read_full(b, sec_off(fat_secs[k]), sec.data(), ss)) < 0) return hr;
        for (uint32_t i = 0; i < per; i++) fat[k * per + i] = rd32(&sec[i * 4]);
    }
    /* directory */
    uint32_t epp = ss / 128;
    uint64_t dir_entry_cost = (uint64_t)epp * (sizeof(Entry) + 16);
    if ((hr = follow_chain(fat, dir_start, dir_secs, file_secs, true)) < 0) return hr;
    if (dir_secs.empty()) return STG_E_DOCFILECORRUPT;
    uint64_t dir_bytes = 0;
    if (!tt::checked_mul((uint64_t)dir_secs.size(), dir_entry_cost, &dir_bytes) || !can_alloc(dir_bytes))
        return STG_E_INSUFFICIENTMEMORY;
    dir.assign(dir_secs.size() * epp, Entry());
    for (size_t k = 0; k < dir_secs.size(); k++) {
        if (sec_off(dir_secs[k]) + ss > fsize) return STG_E_DOCFILECORRUPT;
        if ((hr = read_full(b, sec_off(dir_secs[k]), sec.data(), ss)) < 0) return hr;
        for (uint32_t e = 0; e < epp; e++) {
            const uint8_t *d = &sec[e * 128];
            Entry &en = dir[k * epp + e];
            en.type = d[66];
            if (en.type != T_STORAGE && en.type != T_STREAM && en.type != T_ROOT) { en.type = T_EMPTY; continue; }
            /* the name up to its terminator; an odd or overlong length is read as far as it goes
             * (as the old MSI reader did and other writers' files need) */
            size_t nl = std::min<size_t>(rd16(d + 64), 64) & ~(size_t)1;
            for (size_t i = 0; i < nl; i += 2) {
                char16_t c = (char16_t)rd16(d + i);
                if (!c) break;
                en.name += c;
            }
            en.color = d[67];
            en.left = rd32(d + 68); en.right = rd32(d + 72); en.child = rd32(d + 76);
            memcpy(en.clsid, d + 80, 16);
            en.state = rd32(d + 96); en.ctime = rd64(d + 100); en.mtime = rd64(d + 108);
            en.start = rd32(d + 116);
            en.size = major == 3 ? rd32(d + 120) : rd64(d + 120);   /* version 3: the high half is not used */
        }
    }
    if (dir[0].type != T_ROOT) return STG_E_DOCFILECORRUPT;
    /* walk the tree from the root: every entry once, a storage's subtree only below it */
    parent.assign(dir.size(), NOSTREAM);
    std::vector<uint8_t> seen(dir.size());
    seen[0] = 1;
    std::vector<uint32_t> storages = { 0 }, stack;
    while (!storages.empty()) {
        uint32_t st = storages.back(); storages.pop_back();
        stack.clear();
        if (dir[st].child != NOSTREAM) stack.push_back(dir[st].child);
        while (!stack.empty()) {
            uint32_t i = stack.back(); stack.pop_back();
            if (i >= dir.size() || seen[i]) return STG_E_DOCFILECORRUPT;
            seen[i] = 1;
            Entry &e = dir[i];
            if ((e.type != T_STORAGE && e.type != T_STREAM) || e.name.size() > 31) return STG_E_DOCFILECORRUPT;
            parent[i] = st;
            if (e.left != NOSTREAM) stack.push_back(e.left);
            if (e.right != NOSTREAM) stack.push_back(e.right);
            if (e.type == T_STORAGE) storages.push_back(i);
            else if (e.child != NOSTREAM) return STG_E_DOCFILECORRUPT;
        }
    }
    for (size_t i = 1; i < dir.size(); i++) if (!seen[i]) dir[i] = Entry();   /* unreachable: free */
    free_entries.clear();
    for (size_t i = dir.size(); i-- > 1;) if (dir[i].type == T_EMPTY) free_entries.push_back((uint32_t)i);
    /* mini FAT and mini stream */
    if ((hr = follow_chain(fat, mf_start, minifat_secs, file_secs, true)) < 0) return hr;
    std::vector<uint32_t>().swap(minifat);
    uint64_t mf_bytes = 0;
    if (!tt::checked_mul((uint64_t)minifat_secs.size(), (uint64_t)ss, &mf_bytes) || !can_alloc(mf_bytes))
        return STG_E_INSUFFICIENTMEMORY;
    minifat.assign(minifat_secs.size() * per, FREESECT);
    for (size_t k = 0; k < minifat_secs.size(); k++) {
        if (sec_off(minifat_secs[k]) + ss > fsize) return STG_E_DOCFILECORRUPT;
        if ((hr = read_full(b, sec_off(minifat_secs[k]), sec.data(), ss)) < 0) return hr;
        for (uint32_t i = 0; i < per; i++) minifat[k * per + i] = rd32(&sec[i * 4]);
    }
    /* no stream is larger than the file (a v4 size near 2^64 must not reach a reader) */
    for (size_t i = 0; i < dir.size(); i++)
        if ((dir[i].type == T_STREAM || dir[i].type == T_ROOT) && dir[i].size > file_secs << shift) return STG_E_DOCFILECORRUPT;
    const std::vector<uint32_t> *c;
    chains.clear();
    if ((hr = get_chain(0, c)) < 0) return hr;
    egen.assign(dir.size(), 0);
    for (auto &g : egen) g = gen_next++;
    fat_dirty.assign(fat_secs.size(), false);
    minifat_dirty.assign(minifat_secs.size(), false);
    dir_dirty.assign(dir_secs.size(), false);
    tree_dirty.clear();
    hdr_dirty = modified = shadow = false;
    disk_used.clear();
    free_hint = mini_free_hint = 0;
    if (wr && (hr = check_writable()) < 0) return hr;
    return S_OK;
}

/* before writing: every sector in use is marked so in the FAT and belongs to one owner, so that
 * allocation never hands out a sector something still uses and flush() can trim the file */
HRESULT File::check_writable()
{
    size_t n = fat.size();
    uint8_t *raw = (uint8_t *)calloc(n ? n : 1, 1);
    if (!raw) return STG_E_INSUFFICIENTMEMORY;
    tt::Malloc<uint8_t> guard(raw);
    auto claim = [&](uint32_t s) { if (s >= n || raw[s] || fat[s] == FREESECT) return false; raw[s] = 1; return true; };
    for (uint32_t s : fat_secs) if (s >= n || fat[s] != FATSECT || !claim(s)) return STG_E_DOCFILECORRUPT;
    for (uint32_t s : difat_secs) if (s >= n || fat[s] != DIFSECT || !claim(s)) return STG_E_DOCFILECORRUPT;
    for (uint32_t s : dir_secs) if (!claim(s)) return STG_E_DOCFILECORRUPT;
    for (uint32_t s : minifat_secs) if (!claim(s)) return STG_E_DOCFILECORRUPT;
    size_t mn = minifat.size();
    uint8_t *mini_raw = (uint8_t *)calloc(mn ? mn : 1, 1);
    if (!mini_raw) return STG_E_INSUFFICIENTMEMORY;
    tt::Malloc<uint8_t> mini_guard(mini_raw);
    for (uint32_t i = 0; i < dir.size(); i++) {
        if (dir[i].type != T_STREAM && dir[i].type != T_ROOT) continue;
        const std::vector<uint32_t> *c;
        if (get_chain(i, c) < 0) return STG_E_DOCFILECORRUPT;
        if (is_mini(i, dir[i].size)) {
            for (uint32_t m : *c) { if (m >= mn || mini_raw[m] || minifat[m] == FREESECT) return STG_E_DOCFILECORRUPT; mini_raw[m] = 1; }
        } else for (uint32_t x : *c) if (!claim(x)) return STG_E_DOCFILECORRUPT;
    }
    return S_OK;
}

HRESULT File::reload(const std::vector<uint32_t> &gens)
{
    uint32_t g = gen_next;
    for (uint32_t x : gens) if (x >= g) g = x + 1;
    /* all or nothing: parsed into a new File, which replaces this one only when it opened. On failure
     * this one is emptied (no entry alive: every element is reverted), never left half reloaded */
    Backing *b = bk;
    bool wr = writable;
    File t;
    HRESULT hr = t.open(b, wr);
    if (hr < 0) { *this = File(); bk = b; return hr; }
    *this = std::move(t);
    for (size_t i = 0; i < egen.size(); i++) egen[i] = i < gens.size() ? gens[i] : g++;
    gen_next = g;
    return S_OK;
}

bool File::changed_on_disk()
{
    uint8_t h[0x3C];
    size_t got = 0;
    if (bk->read(0, h, sizeof h, &got) < 0 || got != sizeof h) return true;
    return rd32(h + 0x34) != txsig;
}

void File::begin_shadow()
{
    disk_used.assign(fat.size(), 0);
    for (size_t i = 0; i < fat.size(); i++) disk_used[i] = fat[i] != FREESECT;
    shadow = true;
}

/* shadow mode: sector k of entry idx's (regular) chain becomes a new sector holding the same bytes */
HRESULT File::fresh(uint32_t idx, size_t k)
{
    std::vector<uint32_t> &c = chains[idx];
    uint32_t old = c[k], s;
    if (!on_disk(old)) return S_OK;
    HRESULT hr = alloc_sector(&s);
    if (hr < 0) return hr;
    std::vector<uint8_t> buf(ss);
    if ((hr = read_full(bk, sec_off(old), buf.data(), ss)) < 0 || (hr = write_sector_data(s, buf.data(), ss)) < 0) { set_fat(s, FREESECT); return hr; }
    set_fat(s, fat[old]);
    if (k) set_fat(c[k - 1], s);
    else { dir[idx].start = s; mark_dir(idx); }
    set_fat(old, FREESECT);
    c[k] = s;
    return S_OK;
}

/* shadow mode: metadata sector secs[k] moves to a new sector; mark: FATSECT, DIFSECT, or 0 for a chained one */
HRESULT File::relocate(std::vector<uint32_t> &secs, size_t k, uint32_t mark)
{
    uint32_t old = secs[k], s;
    HRESULT hr = alloc_sector(&s);
    if (hr < 0) return hr;
    if (mark) set_fat(s, mark);
    else {
        set_fat(s, fat[old]);
        if (k) set_fat(secs[k - 1], s);
    }
    set_fat(old, FREESECT);
    secs[k] = s;
    hdr_dirty = true;
    return S_OK;
}

HRESULT File::create(Backing *b, int version, bool keep_tail)
{
    bk = b; writable = true;
    shift = version == 4 ? 12 : 9; ss = 1u << shift; per = ss / 4; mini_cutoff = 4096;
    HRESULT hr = keep_tail ? S_OK : b->set_size(0);
    if (hr < 0) return hr;
    fat.assign(per, FREESECT); fat[0] = FATSECT;
    fat_secs = { 0 }; difat_secs.clear(); minifat.clear(); minifat_secs.clear();
    fat[1] = ENDOFCHAIN; dir_secs = { 1 };
    file_secs = 2;
    dir.assign(ss / 128, Entry());
    dir[0].type = T_ROOT; dir[0].name = u"Root Entry"; dir[0].color = 1;
    free_entries.clear();
    for (size_t i = dir.size(); i-- > 1;) free_entries.push_back((uint32_t)i);
    parent.assign(dir.size(), NOSTREAM);
    egen.assign(dir.size(), 0);
    for (auto &g : egen) g = gen_next++;
    fat_dirty.assign(1, true); minifat_dirty.clear(); dir_dirty.assign(1, true);
    tree_dirty.clear();
    hdr_dirty = true;
    chains.clear();
    no_trim = keep_tail;
    hr = flush();
    no_trim = false;
    return hr;
}

/* ------------------------------------------------------------------ File: chains, allocation */

HRESULT File::get_chain(uint32_t idx, const std::vector<uint32_t> *&out)
{
    auto it = chains.find(idx);
    if (it != chains.end()) { out = &it->second; return S_OK; }
    const Entry &e = dir[idx];
    std::vector<uint32_t> c;
    if (e.size) {
        bool mini = is_mini(idx, e.size);
        uint64_t unit = mini ? 64 : ss, need = e.size / unit + (e.size % unit != 0);   /* no wrap near 2^64 */
        if (mini) {
            /* the mini sectors the mini stream holds bound the chain */
            uint64_t nmini = std::min<uint64_t>(minifat.size(), dir[0].size / 64);
            if (need > nmini) return STG_E_DOCFILECORRUPT;
            uint32_t s = e.start;
            for (uint64_t k = 0; k < need; k++) {
                if (s >= nmini) return STG_E_DOCFILECORRUPT;
                c.push_back(s);
                s = minifat[s];
            }
            if (c.size() > 1) {
                std::vector<uint32_t> sorted = c;
                std::sort(sorted.begin(), sorted.end());
                for (size_t i = 1; i < sorted.size(); i++) if (sorted[i] == sorted[i - 1]) return STG_E_DOCFILECORRUPT;
            }
        } else {
            if (need > fat.size()) return STG_E_DOCFILECORRUPT;
            HRESULT hr = follow(e.start, c, need, false);
            if (hr < 0) return hr;
            if (c.size() != need) return STG_E_DOCFILECORRUPT;
        }
    }
    out = &(chains[idx] = std::move(c));
    return S_OK;
}

void File::set_fat(uint32_t s, uint32_t v) { fat[s] = v; fat_dirty[s / per] = true; modified = true; }
void File::set_minifat(uint32_t s, uint32_t v) { minifat[s] = v; minifat_dirty[s / per] = true; modified = true; }

HRESULT File::alloc_sector(uint32_t *out)
{
    uint64_t lock = (LOCK_OFF >> shift) - 1;   /* the sector holding the lock bytes */
    for (;;) {
        for (uint32_t s = free_hint; s < fat.size(); s++) {
            if (fat[s] != FREESECT || on_disk(s)) continue;
            if (s == lock) { set_fat(s, ENDOFCHAIN); continue; }
            if (shift == 9 && s > lock) return STG_E_DOCFILETOOLARGE;   /* version 3 stays below 2 GB */
            set_fat(s, ENDOFCHAIN);
            free_hint = s + 1;
            if (s >= file_secs) file_secs = (uint64_t)s + 1;
            *out = s;
            return S_OK;
        }
        /* a new FAT sector covers itself and the entries after it */
        uint32_t f = (uint32_t)fat.size();
        size_t new_fat_sz = 0, new_fs = 0, new_ds = 0;
        if (!tt::checked_add(fat.size(), (size_t)per, &new_fat_sz) || (uint64_t)new_fat_sz > 0xFFFFFFF0ull)
            return STG_E_MEDIUMFULL;
        bool need_difat = fat_secs.size() + 1 > 109 + (uint64_t)difat_secs.size() * (per - 1);
        if (!tt::checked_add(fat_secs.size(), (size_t)1u, &new_fs) ||
            !tt::try_vec_grow(fat, new_fat_sz) ||
            !tt::try_vec_grow(fat_secs, new_fs) ||
            !try_bvec_grow(fat_dirty, new_fs) ||
            (need_difat && (!tt::checked_add(difat_secs.size(), (size_t)1u, &new_ds) || !tt::try_vec_grow(difat_secs, new_ds))))
            return STG_E_INSUFFICIENTMEMORY;
        fat.resize(new_fat_sz, FREESECT);
        fat_secs.push_back(f);
        fat_dirty.push_back(true);
        set_fat(f, FATSECT);
        if (need_difat) {
            uint32_t d = f + 1;
            set_fat(d, DIFSECT);
            difat_secs.push_back(d);
        }
        free_hint = f;
        hdr_dirty = true;
    }
}

HRESULT File::alloc_mini(uint32_t *out)
{
    for (;;) {
        for (uint32_t s = mini_free_hint; s < minifat.size(); s++) {
            if (minifat[s] != FREESECT) continue;
            set_minifat(s, ENDOFCHAIN);
            mini_free_hint = s + 1;
            /* the mini stream covers it */
            uint64_t need = ((uint64_t)s + 1) * 64;
            if (dir[0].size < need) {
                uint64_t old = dir[0].size;
                HRESULT hr = resize(0, need, old, old);
                if (hr < 0) { set_minifat(s, FREESECT); return hr; }
            }
            *out = s;
            return S_OK;
        }
        uint32_t sec;
        HRESULT hr = alloc_sector(&sec);
        if (hr < 0) return hr;
        size_t new_mf_sz = 0, new_mfs = 0;
        if (!tt::checked_add(minifat.size(), (size_t)per, &new_mf_sz) ||
            !tt::checked_add(minifat_secs.size(), (size_t)1u, &new_mfs) ||
            !tt::try_vec_grow(minifat, new_mf_sz) ||
            !tt::try_vec_grow(minifat_secs, new_mfs) ||
            !try_bvec_grow(minifat_dirty, new_mfs)) {
            set_fat(sec, FREESECT);
            if (sec < free_hint) free_hint = sec;
            return STG_E_INSUFFICIENTMEMORY;
        }
        if (!minifat_secs.empty()) set_fat(minifat_secs.back(), sec);
        minifat_secs.push_back(sec);
        minifat.resize(new_mf_sz, FREESECT);
        minifat_dirty.push_back(true);
        hdr_dirty = true;
    }
}

HRESULT File::write_sector_data(uint32_t s, const void *p, size_t n) { return bk->write(sec_off(s), p, n); }

struct TailSnap {
    size_t fat_secs, difat_secs, minifat_secs, dir_secs, root_chain;
    uint64_t root_size;
    unsigned flushes;
    bool hdr_dirty;
};

static TailSnap snap_tail(const std::vector<uint32_t> &fat_secs, const std::vector<uint32_t> &difat_secs,
                          const std::vector<uint32_t> &minifat_secs, const std::vector<uint32_t> &dir_secs,
                          const std::unordered_map<uint32_t, std::vector<uint32_t>> &chains,
                          uint64_t root_size, unsigned flushes, bool hdr_dirty)
{
    auto it0 = chains.find(0);
    return { fat_secs.size(), difat_secs.size(), minifat_secs.size(), dir_secs.size(),
             it0 != chains.end() ? it0->second.size() : 0, root_size, flushes, hdr_dirty };
}

/* Reclaim unused tail growth of root mini-stream, mini FAT, and FAT/DIFAT after a failed grow/write. */
static void trim_tail_meta(const TailSnap &s, uint32_t per, bool shadow, unsigned flushes,
                           std::vector<Entry> &dir, std::vector<bool> &dir_dirty,
                           std::unordered_map<uint32_t, std::vector<uint32_t>> &chains,
                           std::vector<uint32_t> &fat, std::vector<uint32_t> &fat_secs,
                           std::vector<uint32_t> &difat_secs, std::vector<bool> &fat_dirty,
                           std::vector<uint32_t> &minifat, std::vector<uint32_t> &minifat_secs,
                           std::vector<bool> &minifat_dirty, const std::vector<uint32_t> &dir_secs,
                           uint64_t &file_secs, uint32_t &free_hint, uint32_t &mini_free_hint,
                           bool &hdr_dirty, bool &modified)
{
    auto put_fat = [&](uint32_t sec, uint32_t v) {
        fat[sec] = v; fat_dirty[sec / per] = true; modified = true;
        if (v == FREESECT && sec < free_hint) free_hint = sec;
    };
    bool meta_shrank = false;
    if (dir[0].size > s.root_size && std::all_of(minifat.begin() + (ptrdiff_t)std::min<uint64_t>(s.root_size / 64, minifat.size()), minifat.end(), [](uint32_t v) { return v == FREESECT; })) {
        auto it0 = chains.find(0);
        if (it0 != chains.end() && it0->second.size() > s.root_chain) {
            auto &rc = it0->second;
            for (size_t j = s.root_chain; j < rc.size(); j++) if (rc[j] < fat.size()) put_fat(rc[j], FREESECT);
            rc.resize(s.root_chain);
            if (s.root_chain) put_fat(rc.back(), ENDOFCHAIN);
        }
        if (!s.root_chain) dir[0].start = ENDOFCHAIN;
        dir[0].size = s.root_size;
        if (!dir_dirty.empty()) dir_dirty[0] = true;
        modified = true;
    }
    size_t mf_trim = 0;
    if (minifat_secs.size() > s.minifat_secs && tt::checked_mul(s.minifat_secs, (size_t)per, &mf_trim) &&
        mf_trim <= minifat.size() &&
        std::all_of(minifat.begin() + (ptrdiff_t)mf_trim, minifat.end(), [](uint32_t v) { return v == FREESECT; })) {
        for (size_t j = s.minifat_secs; j < minifat_secs.size(); j++) if (minifat_secs[j] < fat.size()) put_fat(minifat_secs[j], FREESECT);
        minifat_secs.resize(s.minifat_secs);
        if (s.minifat_secs) put_fat(minifat_secs.back(), ENDOFCHAIN);
        minifat.resize(mf_trim);
        if (s.minifat_secs < minifat_dirty.size()) minifat_dirty.resize(s.minifat_secs);
        mini_free_hint = 0;
        meta_shrank = true;
    }
    size_t f_trim = 0;
    if (!shadow && fat_secs.size() > s.fat_secs && dir_secs.size() == s.dir_secs &&
        tt::checked_mul(s.fat_secs, (size_t)per, &f_trim) && f_trim <= fat.size() &&
        std::all_of(fat.begin() + (ptrdiff_t)f_trim, fat.end(), [](uint32_t v) { return v == FREESECT || v == FATSECT || v == DIFSECT; })) {
        fat_secs.resize(s.fat_secs); fat.resize(f_trim);
        if (s.fat_secs < fat_dirty.size()) fat_dirty.resize(s.fat_secs);
        if (s.difat_secs < difat_secs.size()) difat_secs.resize(s.difat_secs);
        free_hint = 0;
        meta_shrank = true;
    }
    uint64_t used = 0;
    for (size_t i = fat.size(); i-- > 0;) if (fat[i] != FREESECT) { used = (uint64_t)i + 1; break; }
    file_secs = used;
    if (flushes != s.flushes) {
        if (meta_shrank) { hdr_dirty = true; modified = true; }
    } else if (!s.hdr_dirty && fat_secs.size() == s.fat_secs && difat_secs.size() == s.difat_secs &&
               minifat_secs.size() == s.minifat_secs && dir_secs.size() == s.dir_secs) {
        hdr_dirty = false;
    }
}

/* chain of entry idx to n bytes; bytes in [zero_from, zero_to) are cleared */
HRESULT File::resize(uint32_t idx, uint64_t n, uint64_t zero_from, uint64_t zero_to)
{
    Entry &e0 = dir[idx];
    uint64_t old = e0.size;
    if (n == old) return S_OK;
    if (shift == 9 && n > 0x7FFFFFFF) return STG_E_DOCFILETOOLARGE;
    /* v4: at most MAXREGSECT sectors (a size near 2^64 wrapped the sector count to 0 and freed the stream) */
    if (n > ((uint64_t)MAXREGSECT + 1) << shift) return STG_E_MEDIUMFULL;
    const std::vector<uint32_t> *cp;
    HRESULT hr = get_chain(idx, cp);
    if (hr < 0) return hr;
    const uint32_t old_gen = egen[idx];
    auto trim = [&](const TailSnap &s) {
        trim_tail_meta(s, per, shadow, flushes, dir, dir_dirty, chains, fat, fat_secs, difat_secs, fat_dirty,
                       minifat, minifat_secs, minifat_dirty, dir_secs, file_secs, free_hint, mini_free_hint, hdr_dirty, modified);
    };
    bool omini = is_mini(idx, old), nmini = is_mini(idx, n);
    if (old && n && omini != nmini) {
        /* moving between the mini stream and the FAT: keep old_chain reserved & untouched until copy succeeds */
        uint64_t keep = std::min(old, n);
        uint8_t stack_tmp[4096];
        std::vector<uint8_t> heap_tmp;
        uint8_t *tmp_p = stack_tmp;
        if (keep > sizeof(stack_tmp)) {
            if (keep > (uint64_t)SIZE_MAX || !tt::try_vec_grow(heap_tmp, (size_t)keep)) return STG_E_INSUFFICIENTMEMORY;
            heap_tmp.resize((size_t)keep);
            tmp_p = heap_tmp.data();
        }
        if ((hr = io(idx, 0, tmp_p, (size_t)keep, false)) < 0) return hr;
        if (!alive(idx, old_gen)) return STG_E_FILENOTFOUND;
        std::vector<uint32_t> old_chain = std::move(chains[idx]);
        uint32_t old_start = dir[idx].start;
        TailSnap snap = snap_tail(fat_secs, difat_secs, minifat_secs, dir_secs, chains, dir[0].size, flushes, hdr_dirty);
        auto free_old = [&] {
            for (uint32_t s : old_chain) {
                if (omini) { set_minifat(s, FREESECT); if (s < mini_free_hint) mini_free_hint = s; }
                else { set_fat(s, FREESECT); if (s < free_hint) free_hint = s; }
            }
        };
        chains[idx].clear(); dir[idx].start = ENDOFCHAIN; dir[idx].size = 0;
        hr = resize(idx, n, keep, zero_to > keep ? zero_to : keep);
        if (hr >= 0) hr = io(idx, 0, tmp_p, (size_t)keep, true);
        if (hr < 0) {
            if (alive(idx, old_gen) && (dir[idx].size == 0 || dir[idx].size == n)) {
                (void)resize(idx, 0, 0, 0); trim(snap);
                chains[idx] = std::move(old_chain); dir[idx].start = old_start; dir[idx].size = old; mark_dir(idx);
            } else free_old();
            return hr;
        }
        free_old();
        return S_OK;
    }
    bool mini = old ? omini : nmini;
    uint64_t unit = mini ? 64 : ss;
    uint64_t on = old / unit + (old % unit != 0), nn = n / unit + (n % unit != 0);
    TailSnap snap = {};
    if (nn > on) snap = snap_tail(fat_secs, difat_secs, minifat_secs, dir_secs, chains, dir[0].size, flushes, hdr_dirty);
    std::vector<uint32_t> &c = chains[idx];   /* (alloc_mini resizes entry 0 meanwhile, which moves no other chain) */
    if (nn < on) {
        for (uint64_t k = nn; k < on; k++) {
            if (mini) { set_minifat(c[k], FREESECT); if (c[k] < mini_free_hint) mini_free_hint = c[k]; }
            else { set_fat(c[k], FREESECT); if (c[k] < free_hint) free_hint = c[k]; }
        }
        c.resize((size_t)nn);
        if (nn) { if (mini) set_minifat(c.back(), ENDOFCHAIN); else set_fat(c.back(), ENDOFCHAIN); }
        else dir[idx].start = ENDOFCHAIN;
    } else if (nn > on) {
        if (!mini && nn > 0xFFFFFFF0ull) return STG_E_MEDIUMFULL;
        if (nn > (uint64_t)SIZE_MAX || !tt::try_vec_grow(c, (size_t)nn)) return STG_E_INSUFFICIENTMEMORY;
        for (uint64_t k = on; k < nn; k++) {
            uint32_t s;
            hr = mini ? alloc_mini(&s) : alloc_sector(&s);
            if (hr < 0) {
                /* give back what this call took */
                for (uint64_t j = on; j < c.size(); j++) {
                    if (mini) { set_minifat(c[j], FREESECT); if (c[j] < mini_free_hint) mini_free_hint = c[j]; }
                    else { set_fat(c[j], FREESECT); if (c[j] < free_hint) free_hint = c[j]; }
                }
                c.resize((size_t)on);
                if (on) { if (mini) set_minifat(c.back(), ENDOFCHAIN); else set_fat(c.back(), ENDOFCHAIN); }
                else dir[idx].start = ENDOFCHAIN;
                trim(snap);
                return hr;
            }
            if (c.empty()) dir[idx].start = s;
            else if (mini) set_minifat(c.back(), s);
            else set_fat(c.back(), s);
            c.push_back(s);
        }
    }
    dir[idx].size = n;
    mark_dir(idx);
    if (zero_to > zero_from && zero_from < n) {
        static const uint8_t zeros[4096] = {};
        uint64_t at = zero_from, end = std::min(zero_to, n);
        while (at < end) {
            size_t k = (size_t)std::min<uint64_t>(sizeof zeros, end - at);
            if ((hr = io(idx, at, (void *)zeros, k, true)) < 0) {
                if (n > old && alive(idx, old_gen) && dir[idx].size == n) {
                    (void)resize(idx, old, 0, 0);
                    if (nn > on) trim(snap);
                }
                return hr;
            }
            at += k;
        }
    }
    /* a stream's last sector reads as written: clear the tail of a freshly allocated last sector */
    return S_OK;
}

/* read or write within the current size */
HRESULT File::io(uint32_t idx, uint64_t off, void *buf, size_t len, bool wr)
{
    const std::vector<uint32_t> *cp;
    HRESULT hr = get_chain(idx, cp);
    if (hr < 0) return hr;
    const std::vector<uint32_t> &c = *cp;
    bool mini = is_mini(idx, dir[idx].size);
    uint8_t *p = (uint8_t *)buf;
    const std::vector<uint32_t> *rc = nullptr;
    if (mini && (hr = get_chain(0, rc)) < 0) return hr;
    while (len) {
        uint64_t unit = mini ? 64 : ss, k = off / unit, in = off % unit;
        if (k >= c.size()) return STG_E_DOCFILECORRUPT;
        size_t take = (size_t)std::min<uint64_t>(len, unit - in);
        uint64_t fo;
        if (mini) {
            uint64_t mo = (uint64_t)c[k] * 64 + in, rk = mo >> shift;
            if (rk >= rc->size()) return STG_E_DOCFILECORRUPT;
            if (wr && (hr = fresh(0, (size_t)rk)) < 0) return hr;   /* shadow mode: never over what the file on disk uses */
            fo = sec_off((*rc)[rk]) + (mo & (ss - 1));
        } else {
            if (wr && (hr = fresh(idx, (size_t)k)) < 0) return hr;
            fo = sec_off(c[k]) + in;
        }
        if (wr) { hr = bk->write(fo, p, take); modified = true; }
        else hr = read_full(bk, fo, p, take);
        if (hr < 0) return hr;
        p += take; off += take; len -= take;
    }
    return S_OK;
}

/* ------------------------------------------------------------------ File: directory */

HRESULT File::alloc_entry(uint32_t *out)
{
    while (!free_entries.empty()) {
        uint32_t i = free_entries.back();
        free_entries.pop_back();
        if (i > 0 && i < dir.size() && dir[i].type == T_EMPTY) { *out = i; return S_OK; }
    }
    uint32_t s;
    HRESULT hr = alloc_sector(&s);
    if (hr < 0) return hr;
    uint32_t first = (uint32_t)dir.size(), epp = ss / 128;
    size_t new_dir = 0, new_dsecs = 0, new_free = 0;
    if (!tt::checked_add(dir.size(), (size_t)epp, &new_dir) ||
        !tt::checked_add(dir_secs.size(), (size_t)1u, &new_dsecs) ||
        !tt::checked_add(free_entries.size(), (size_t)(epp ? epp - 1u : 0u), &new_free) ||
        !tt::try_vec_grow(dir_secs, new_dsecs) ||
        !try_bvec_grow(dir_dirty, new_dsecs) ||
        !tt::try_vec_grow(dir, new_dir) ||
        !tt::try_vec_grow(parent, new_dir) ||
        !tt::try_vec_grow(egen, new_dir) ||
        !tt::try_vec_grow(free_entries, new_free)) {
        set_fat(s, FREESECT);
        if (s < free_hint) free_hint = s;
        return STG_E_INSUFFICIENTMEMORY;
    }
    set_fat(dir_secs.back(), s);
    dir_secs.push_back(s);
    dir_dirty.push_back(true);
    dir.resize(new_dir);
    parent.resize(new_dir, NOSTREAM);
    egen.resize(new_dir);
    for (uint32_t i = first; i < dir.size(); i++) egen[i] = gen_next++;
    for (size_t i = dir.size(); i-- > (size_t)first + 1;) free_entries.push_back((uint32_t)i);
    hdr_dirty = true;
    *out = first;
    return S_OK;
}

/* collect children of storage n (unsorted) via left/right links */
void File::collect_kids(uint32_t n, std::vector<uint32_t> &out)
{
    out.clear();
    if (n >= dir.size() || (dir[n].type != T_STORAGE && dir[n].type != T_ROOT)) return;
    std::vector<uint32_t> stack;
    if (dir[n].child != NOSTREAM) stack.push_back(dir[n].child);
    while (!stack.empty() && out.size() < dir.size()) {   /* open() made it a tree; the bound is for safety */
        uint32_t i = stack.back(); stack.pop_back();
        if (i >= dir.size() || dir[i].type == T_EMPTY) continue;
        out.push_back(i);
        if (dir[i].left != NOSTREAM) stack.push_back(dir[i].left);
        if (dir[i].right != NOSTREAM) stack.push_back(dir[i].right);
    }
}

/* build a balanced red-black tree from already-sorted children `k` of storage `st` */
void File::rebuild_from(uint32_t st, const std::vector<uint32_t> &k)
{
    struct B { File *f; const std::vector<uint32_t> &k; int full;
        uint32_t go(int lo, int hi, int depth) {
            if (lo > hi) return NOSTREAM;
            int mid = lo + (hi - lo + 1) / 2;
            uint32_t i = k[(size_t)mid];
            f->dir[i].left = go(lo, mid - 1, depth + 1);
            f->dir[i].right = go(mid + 1, hi, depth + 1);
            f->dir[i].color = depth >= full ? 0 : 1;   /* 0 red, 1 black */
            f->mark_dir(i);
            return i;
        } };
    int n = (int)k.size(), full = 0;
    while ((2 << full) - 1 <= n) full++;   /* levels 0..full-1 are complete */
    B b = { this, k, full };
    dir[st].child = b.go(0, n - 1, 0);
    mark_dir(st);
    tree_dirty.erase(st);
}

/* the children of a storage as a red-black tree again: balanced, the incomplete last level red */
void File::rebuild(uint32_t st)
{
    std::vector<uint32_t> k;
    collect_kids(st, k);
    std::sort(k.begin(), k.end(), [&](uint32_t a, uint32_t b) { return name_cmp(dir[a].name, dir[b].name) < 0; });
    rebuild_from(st, k);
}

void File::flush_trees()
{
    if (tree_dirty.empty()) return;
    std::vector<uint32_t> dirty(tree_dirty.begin(), tree_dirty.end());
    tree_dirty.clear();
    for (uint32_t st : dirty)
        if (st < dir.size() && (dir[st].type == T_STORAGE || dir[st].type == T_ROOT))
            rebuild(st);
}

HRESULT File::info(uint32_t n, Info &out)
{
    if (n >= dir.size() || dir[n].type == T_EMPTY) return STG_E_FILENOTFOUND;
    out = dir[n];
    if (n == 0) { out.size = 0; out.type = T_STORAGE; }
    else if (dir[n].type == T_STORAGE) out.size = 0;
    return S_OK;
}

HRESULT File::kids(uint32_t n, std::vector<uint32_t> &out)
{
    out.clear();
    if (n >= dir.size() || (dir[n].type != T_STORAGE && dir[n].type != T_ROOT)) return STG_E_FILENOTFOUND;
    collect_kids(n, out);
    std::sort(out.begin(), out.end(), [&](uint32_t a, uint32_t b) { return name_cmp(dir[a].name, dir[b].name) < 0; });
    if (tree_dirty.count(n)) rebuild_from(n, out);
    return S_OK;
}

HRESULT File::find(uint32_t p, const ustr &name, uint32_t *out)
{
    /* every node of the sibling tree, unsorted (the file's tree need not be ordered) */
    if (p >= dir.size() || (dir[p].type != T_STORAGE && dir[p].type != T_ROOT)) return STG_E_FILENOTFOUND;
    std::vector<uint32_t> stack;
    size_t visited = 0;
    if (dir[p].child != NOSTREAM) stack.push_back(dir[p].child);
    while (!stack.empty() && visited++ < dir.size()) {
        uint32_t i = stack.back(); stack.pop_back();
        if (i >= dir.size() || dir[i].type == T_EMPTY) continue;
        if (dir[i].name.size() == name.size() && !name_cmp(dir[i].name, name)) { *out = i; return S_OK; }
        if (dir[i].left != NOSTREAM) stack.push_back(dir[i].left);
        if (dir[i].right != NOSTREAM) stack.push_back(dir[i].right);
    }
    return STG_E_FILENOTFOUND;
}

HRESULT File::create(uint32_t p, const ustr &name, uint8_t type, uint32_t *out)
{
    if (!writable) return STG_E_ACCESSDENIED;
    /* the entry holds 31 characters; Win11 26100 names a storage or stream L"" */
    if (name.size() > 31) return STG_E_INVALIDNAME;
    uint32_t x;
    if (find(p, name, &x) >= 0) return STG_E_FILEALREADYEXISTS;
    uint32_t i;
    HRESULT hr = alloc_entry(&i);
    if (hr < 0) return hr;
    Entry &e = dir[i];
    e = Entry();
    e.name = name; e.type = type;
    if (type == T_STORAGE) e.ctime = e.mtime = filetime_now();
    parent[i] = p;
    chains.erase(i);
    /* hang onto p's child chain; rebuild the red-black tree lazily on flush() or kids() */
    e.left = NOSTREAM;
    e.right = dir[p].child;
    dir[p].child = i;
    mark_dir(i);
    mark_dir(p);
    tree_dirty.insert(p);
    *out = i;
    return S_OK;
}

void File::free_entry(uint32_t i)
{
    bool was_used = i > 0 && i < dir.size() && dir[i].type != T_EMPTY;
    if (dir[i].type == T_STREAM && dir[i].size) resize(i, 0, 0, 0);
    chains.erase(i);
    tree_dirty.erase(i);
    dir[i] = Entry();
    parent[i] = NOSTREAM;
    egen[i] = gen_next++;
    if (was_used) free_entries.push_back(i);
    mark_dir(i);
}

HRESULT File::destroy(uint32_t n)
{
    if (!writable) return STG_E_ACCESSDENIED;
    if (n == 0 || n >= dir.size() || dir[n].type == T_EMPTY) return STG_E_FILENOTFOUND;
    uint32_t p = parent[n];
    /* everything below, then the entry */
    std::vector<uint32_t> todo = { n }, all;
    while (!todo.empty()) {
        uint32_t i = todo.back(); todo.pop_back();
        all.push_back(i);
        if (dir[i].type == T_STORAGE) { std::vector<uint32_t> k; collect_kids(i, k); todo.insert(todo.end(), k.begin(), k.end()); }
    }
    /* unlink from the parent's tree; rebuild lazily on flush() or kids() */
    std::vector<uint32_t> sib;
    collect_kids(p, sib);
    for (uint32_t i : all) free_entry(i);
    sib.erase(std::remove(sib.begin(), sib.end(), n), sib.end());
    for (uint32_t i : sib) { dir[i].left = dir[i].right = NOSTREAM; }
    dir[p].child = NOSTREAM;
    for (uint32_t i : sib) { dir[i].right = dir[p].child; dir[p].child = i; }
    if (dir[p].type == T_STORAGE) dir[p].mtime = filetime_now();
    mark_dir(p);
    if (sib.empty()) tree_dirty.erase(p);
    else tree_dirty.insert(p);
    return S_OK;
}

HRESULT File::rename(uint32_t n, const ustr &name)
{
    if (!writable) return STG_E_ACCESSDENIED;
    if (n == 0 || n >= dir.size() || dir[n].type == T_EMPTY) return STG_E_FILENOTFOUND;
    if (name.size() > 31) return STG_E_INVALIDNAME;   /* L"" is a name (Windows 11, sweep166 RenameElement_to_it.empty) */
    uint32_t x;
    if (find(parent[n], name, &x) >= 0 && x != n) return STG_E_FILEALREADYEXISTS;
    dir[n].name = name;
    mark_dir(n);
    tree_dirty.insert(parent[n]);
    return S_OK;
}

HRESULT File::set_info(uint32_t n, const InfoSet &s)
{
    if (!writable) return STG_E_ACCESSDENIED;
    if (n >= dir.size() || dir[n].type == T_EMPTY) return STG_E_FILENOTFOUND;
    Entry &e = dir[n];
    if (s.clsid) memcpy(e.clsid, s.clsid, 16);
    e.state = (e.state & ~s.state_mask) | (s.state_bits & s.state_mask);
    if (s.ctime) e.ctime = *s.ctime;
    if (s.mtime) e.mtime = *s.mtime;
    mark_dir(n);
    return S_OK;
}

HRESULT File::read(uint32_t n, uint64_t off, void *buf, size_t len, size_t *got)
{
    *got = 0;
    if (n == 0 || n >= dir.size() || dir[n].type != T_STREAM) return STG_E_FILENOTFOUND;
    if (off >= dir[n].size) return S_OK;
    size_t k = (size_t)std::min<uint64_t>(len, dir[n].size - off);
    HRESULT hr = io(n, off, buf, k, false);
    if (hr >= 0) *got = k;
    return hr;
}

HRESULT File::write(uint32_t n, uint64_t off, const void *buf, size_t len)
{
    if (!writable) return STG_E_ACCESSDENIED;
    if (n == 0 || n >= dir.size() || dir[n].type != T_STREAM) return STG_E_FILENOTFOUND;
    if (!len) return S_OK;
    if (off + len < off) return STG_E_MEDIUMFULL;
    uint64_t old = dir[n].size;
    if (off + len <= old) return io(n, off, (void *)buf, len, true);
    /* growing the stream: roll back all metadata mutations if backing I/O fails (e.g. STG_E_MEDIUMFULL) */
    const std::vector<uint32_t> *cp;
    HRESULT hr = get_chain(n, cp);
    if (hr < 0) return hr;
    const uint32_t old_gen = egen[n];
    TailSnap snap = snap_tail(fat_secs, difat_secs, minifat_secs, dir_secs, chains, dir[0].size, flushes, hdr_dirty);
    auto trim = [&] {
        trim_tail_meta(snap, per, shadow, flushes, dir, dir_dirty, chains, fat, fat_secs, difat_secs, fat_dirty,
                       minifat, minifat_secs, minifat_dirty, dir_secs, file_secs, free_hint, mini_free_hint, hdr_dirty, modified);
    };
    if (old && is_mini(n, old) && !is_mini(n, off + len)) {
        /* mini -> FAT growth: keep old mini sectors reserved & untouched until the full write succeeds */
        uint64_t keep = std::min(old, off);
        uint8_t stack_tmp[4096];
        std::vector<uint8_t> heap_tmp;
        uint8_t *tmp_p = stack_tmp;
        if (keep > sizeof(stack_tmp)) {
            if (keep > (uint64_t)SIZE_MAX || !tt::try_vec_grow(heap_tmp, (size_t)keep)) return STG_E_INSUFFICIENTMEMORY;
            heap_tmp.resize((size_t)keep);
            tmp_p = heap_tmp.data();
        }
        if (keep && (hr = io(n, 0, tmp_p, (size_t)keep, false)) < 0) return hr;
        if (!alive(n, old_gen)) return STG_E_FILENOTFOUND;
        std::vector<uint32_t> old_chain = std::move(chains[n]);
        uint32_t old_start = dir[n].start;
        chains[n].clear(); dir[n].start = ENDOFCHAIN; dir[n].size = 0;
        hr = resize(n, off + len, keep, off);
        if (hr >= 0) hr = io(n, off, (void *)buf, len, true);
        if (hr >= 0 && keep) hr = io(n, 0, tmp_p, (size_t)keep, true);
        if (hr < 0) {
            if (alive(n, old_gen) && (dir[n].size == 0 || dir[n].size == off + len)) {
                (void)resize(n, 0, 0, 0); trim();
                chains[n] = std::move(old_chain); dir[n].start = old_start; dir[n].size = old; mark_dir(n);
            } else for (uint32_t s : old_chain) { set_minifat(s, FREESECT); if (s < mini_free_hint) mini_free_hint = s; }
            return hr;
        }
        for (uint32_t s : old_chain) { set_minifat(s, FREESECT); if (s < mini_free_hint) mini_free_hint = s; }
        return S_OK;
    }
    if ((hr = resize(n, off + len, old, off)) < 0) return hr;
    /* write the new tail [old, off+len) before overwriting existing [off, old) so full-disk keeps [0, old) intact */
    if (off < old) {
        size_t pre = (size_t)(old - off);
        hr = io(n, old, (uint8_t *)buf + pre, len - pre, true);
        if (hr >= 0) hr = io(n, off, (void *)buf, pre, true);
    } else {
        hr = io(n, off, (void *)buf, len, true);
    }
    if (hr < 0 && alive(n, old_gen) && dir[n].size == off + len) { (void)resize(n, old, 0, 0); trim(); }
    return hr;
}

HRESULT File::set_size(uint32_t n, uint64_t size)
{
    if (!writable) return STG_E_ACCESSDENIED;
    if (n == 0 || n >= dir.size() || dir[n].type != T_STREAM) return STG_E_FILENOTFOUND;
    return resize(n, size, dir[n].size, size);
}

/* ------------------------------------------------------------------ File: flush */

bool File::sectors_dirty() const
{
    auto any = [](const std::vector<bool> &v) { return std::find(v.begin(), v.end(), true) != v.end(); };
    return hdr_dirty || !tree_dirty.empty() || any(fat_dirty) || any(minifat_dirty) || any(dir_dirty);
}

HRESULT File::flush()
{
    if (!writable) return S_OK;
    flush_trees();
    /* nothing changed: the file stays as it is (in a WriteAt of a commit the header is still to be written: until then the version on the disk is protected) */
    if (!modified && !hdr_dirty && !(in_flush && shadow)) { shadow = false; disk_used.clear(); return S_OK; }
    /* A program's ILockBytes may change the document while it is written (a stream made in WriteAt): again until nothing is
     * left. One that never stops: what it changes in the last round stays dirty for the next flush. (4096 sectors after the first
     * round: a stream made in each WriteAt makes more sectors dirty than were written, each round is longer than the one before) */
    HRESULT hr = S_OK;
    const bool outer = std::exchange(in_flush, true);
    tt::UnwindUndo flush_u(
        this,
        outer
            ? [](void *p) { static_cast<File *>(p)->mark_all_dirty(); }
            : [](void *p) {
                  File *f = static_cast<File *>(p);
                  f->in_flush = false;
                  f->todo.clear();
                  f->done = 0;
                  f->mark_all_dirty();
              });
    /* called in a WriteAt of flush_once: what that one has still to write, and the sector of that WriteAt, which may fail */
    for (size_t k = done ? done - 1 : 0; k < todo.size(); k++) dirty_again(todo[k]);
    size_t wrote = 0, first = 0;
    bool last = false;
    for (int round = 0; hr >= 0 && !last && (round == 0 || sectors_dirty()); round++) {
        last = round == 255 || wrote - first > 4096;
        hr = flush_once(last, wrote);
        if (!round) first = wrote;
    }
    in_flush = outer;
    todo.clear();
    done = 0;
    flush_u.end();
    if (hr < 0) mark_all_dirty();
    else flushes++;
    return hr;
}

void File::mark_all_dirty()
{
    std::fill(fat_dirty.begin(), fat_dirty.end(), true);
    std::fill(minifat_dirty.begin(), minifat_dirty.end(), true);
    std::fill(dir_dirty.begin(), dir_dirty.end(), true);
    hdr_dirty = modified = true;
}

void File::dirty_again(const Part &p)
{
    if (!p.flags) hdr_dirty = true;
    else if (p.k < p.flags->size()) (*p.flags)[p.k] = true;
    modified = true;
}

/* One time all that is dirty. The sectors and the header are made before the first WriteAt, so what is written is one version,
 * whatever the program changes meanwhile (that is dirty again). The header comes after all it names, and only when nothing
 * changed, or in the last round */
HRESULT File::flush_once(bool last, size_t &wrote)
{
    HRESULT hr;
    flush_trees();
    if (shadow) {
        /* every metadata sector about to be written moves to a sector the file on disk does not use;
         * moving one changes FAT entries, so repeat until nothing more moves (each moves once) */
        for (bool moved = true; moved;) {
            moved = false;
            for (size_t k = 0; k < fat_secs.size(); k++)
                if (fat_dirty[k] && on_disk(fat_secs[k])) { if ((hr = relocate(fat_secs, k, FATSECT)) < 0) return hr; moved = true; }
            if (hdr_dirty)
                for (size_t k = 0; k < difat_secs.size(); k++)
                    if (on_disk(difat_secs[k])) { if ((hr = relocate(difat_secs, k, DIFSECT)) < 0) return hr; moved = true; }
            for (size_t k = 0; k < minifat_secs.size(); k++)
                if (minifat_dirty[k] && on_disk(minifat_secs[k])) { if ((hr = relocate(minifat_secs, k, 0)) < 0) return hr; moved = true; }
            for (size_t k = 0; k < dir_secs.size(); k++)
                if (dir_dirty[k] && on_disk(dir_secs[k])) { if ((hr = relocate(dir_secs, k, 0)) < 0) return hr; moved = true; }
        }
        txsig++;
        hdr_dirty = true;
    }
    std::vector<uint8_t> out;
    std::vector<Part> at;
    auto add = [&](uint32_t s, std::vector<bool> *flags, size_t k) -> uint8_t * {
        size_t next_out = 0;
        if (!tt::checked_add(out.size(), (size_t)ss, &next_out) ||
            !tt::try_vec_grow(at, at.size() + 1u) ||
            !tt::try_vec_grow(out, next_out))
            return nullptr;
        at.push_back({ s, flags, k });
        out.resize(next_out);
        return &out[next_out - ss];
    };
    /* DIFAT sectors: FAT sector numbers after the header's 109, chained */
    if (hdr_dirty)
        for (size_t k = 0; k < difat_secs.size(); k++) {
            uint8_t *sec = add(difat_secs[k], nullptr, 0);
            if (!sec) return STG_E_INSUFFICIENTMEMORY;
            for (uint32_t i = 0; i + 1 < per; i++) {
                size_t fi = 109 + k * (per - 1) + i;
                wr32(&sec[i * 4], fi < fat_secs.size() ? fat_secs[fi] : FREESECT);
            }
            wr32(&sec[(per - 1) * 4], k + 1 < difat_secs.size() ? difat_secs[k + 1] : ENDOFCHAIN);
        }
    for (size_t k = 0; k < minifat_secs.size(); k++) {
        if (!minifat_dirty[k]) continue;
        uint8_t *sec = add(minifat_secs[k], &minifat_dirty, k);
        if (!sec) return STG_E_INSUFFICIENTMEMORY;
        minifat_dirty[k] = false;
        for (uint32_t i = 0; i < per; i++) wr32(&sec[i * 4], minifat[k * per + i]);
    }
    uint32_t epp = ss / 128;
    for (size_t k = 0; k < dir_secs.size(); k++) {
        if (!dir_dirty[k]) continue;
        uint8_t *sec = add(dir_secs[k], &dir_dirty, k);
        if (!sec) return STG_E_INSUFFICIENTMEMORY;
        dir_dirty[k] = false;
        for (uint32_t e = 0; e < epp; e++) {
            const Entry &en = dir[k * epp + e];
            uint8_t *d = &sec[e * 128];
            if (en.type == T_EMPTY) { wr32(d + 68, NOSTREAM); wr32(d + 72, NOSTREAM); wr32(d + 76, NOSTREAM); continue; }
            size_t nl = std::min<size_t>(en.name.size(), 31);   /* create() refuses longer names */
            for (size_t i = 0; i < nl; i++) wr16(d + i * 2, en.name[i]);
            wr16(d + 64, (uint16_t)((nl + 1) * 2));
            d[66] = en.type; d[67] = en.color;
            wr32(d + 68, en.left); wr32(d + 72, en.right); wr32(d + 76, en.child);
            memcpy(d + 80, en.clsid, 16);
            wr32(d + 96, en.state);
            if (en.type != T_STREAM) { wr64(d + 100, en.ctime); wr64(d + 108, en.mtime); }
            wr32(d + 116, en.size ? en.start : (en.type == T_STORAGE ? 0u : (uint32_t)ENDOFCHAIN));
            if (shift == 9) wr32(d + 120, (uint32_t)en.size); else wr64(d + 120, en.size);
        }
    }
    for (size_t k = 0; k < fat_secs.size(); k++) {
        if (!fat_dirty[k]) continue;
        uint8_t *sec = add(fat_secs[k], &fat_dirty, k);
        if (!sec) return STG_E_INSUFFICIENTMEMORY;
        fat_dirty[k] = false;
        for (uint32_t i = 0; i < per; i++) wr32(&sec[i * 4], fat[k * per + i]);
    }
    std::vector<uint8_t> h;
    if (!tt::try_vec_grow(h, ss)) return STG_E_INSUFFICIENTMEMORY;
    h.assign(ss, 0);
    memcpy(h.data(), SIG, 8);
    memcpy(&h[8], hdr_clsid, 16);
    wr16(&h[0x18], 0x3E); wr16(&h[0x1A], shift == 12 ? 4 : 3); wr16(&h[0x1C], 0xFFFE); wr16(&h[0x1E], (uint16_t)shift); wr16(&h[0x20], 6);
    wr32(&h[0x28], shift == 12 ? (uint32_t)dir_secs.size() : 0);
    wr32(&h[0x2C], (uint32_t)fat_secs.size());
    wr32(&h[0x30], dir_secs[0]);
    wr32(&h[0x34], txsig);
    wr32(&h[0x38], mini_cutoff);
    wr32(&h[0x3C], minifat_secs.empty() ? ENDOFCHAIN : minifat_secs[0]);
    wr32(&h[0x40], (uint32_t)minifat_secs.size());
    wr32(&h[0x44], difat_secs.empty() ? ENDOFCHAIN : difat_secs[0]);
    wr32(&h[0x48], (uint32_t)difat_secs.size());
    for (int i = 0; i < 109; i++) wr32(&h[0x4C + i * 4], (size_t)i < fat_secs.size() ? fat_secs[i] : FREESECT);
    /* whole sectors up to the last used one: pre-extend backing before writing any dirty metadata sector
     * so STG_E_MEDIUMFULL leaves on-disk directory/FAT intact; write higher sectors first for sparse backings */
    auto used = [&] { for (size_t s = fat.size(); s-- > 0;) if (fat[s] != FREESECT) return (uint64_t)s + 1; return (uint64_t)0; };
    uint64_t snap_used = used();
    std::vector<size_t> order;
    if (!tt::try_vec_grow(order, at.size()) || !tt::try_vec_grow(todo, at.size()))
        return STG_E_INSUFFICIENTMEMORY;
    order.resize(at.size());
    for (size_t k = 0; k < at.size(); k++) order[k] = k;
    std::sort(order.begin(), order.end(), [&](size_t a, size_t b) { return at[a].sec > at[b].sec; });
    todo.resize(at.size());
    for (size_t k = 0; k < order.size(); k++) todo[k] = at[order[k]];
    hdr_dirty = modified = false;
    wrote += at.size();
    done = 0;
    /* after a whole flush in a WriteAt (a Commit there) all is written, the header too; only what that WriteAt then put is older */
    const unsigned seen = flushes;
    uint64_t have = 0;
    if ((hr = bk->size(&have)) < 0) return hr;
    if (flushes != seen) return S_OK;
    uint64_t want = (snap_used + 1) << shift;
    if (have < want) {
        if ((hr = bk->set_size(want)) < 0) return hr;
        if (flushes != seen) return S_OK;
        have = want;
    }
    for (size_t k = 0; k < order.size(); k++) {
        const Part &p = at[order[k]];
        done = k + 1;
        if ((hr = write_sector_data(p.sec, &out[order[k] * ss], ss)) < 0) return hr;
        if (flushes != seen) { dirty_again(p); return S_OK; }
    }
    /* everything the header points to is on the medium before the header changes */
    if ((hr = bk->flush()) < 0) return hr;
    if (flushes != seen || (sectors_dirty() && !last)) return S_OK;   /* (flush comes again when something is dirty) */
    if ((hr = bk->write(0, h.data(), ss)) < 0) return hr;
    if (flushes != seen) { hdr_dirty = modified = true; return S_OK; }
    if ((hr = bk->flush()) < 0) return hr;
    /* written: the sectors the old version used are free now */
    shadow = false;
    disk_used.clear();
    free_hint = 0;
    /* the file ends after its last used sector (what the old version used beyond it is free now) */
    if (sectors_dirty()) return S_OK;
    file_secs = used();
    want = (file_secs + 1) << shift;
    if (have > want && !no_trim) bk->set_size(want);
    return S_OK;
}

/* ------------------------------------------------------------------ File: read-only helpers */

bool File::read_stream(uint32_t idx, std::vector<uint8_t> &out) const
{
    File *self = const_cast<File *>(this);
    out.clear();
    if (idx >= dir.size() || dir[idx].type != T_STREAM) return false;
    const std::vector<uint32_t> *c;
    if (self->get_chain(idx, c) < 0) return false;   /* the chain covers the size: the size is bounded by the file */
    if (dir[idx].size > (uint64_t)SIZE_MAX || !can_alloc(dir[idx].size) || !tt::try_vec_grow(out, (size_t)dir[idx].size))
        return false;
    out.resize((size_t)dir[idx].size);
    return !out.size() || self->io(idx, 0, out.data(), out.size(), false) >= 0;
}
bool File::stream_sectors(uint32_t idx, std::vector<uint32_t> &secs) const
{
    File *self = const_cast<File *>(this);
    secs.clear();
    if (idx >= dir.size() || dir[idx].type != T_STREAM || is_mini(idx, dir[idx].size)) return false;
    const std::vector<uint32_t> *c;
    if (self->get_chain(idx, c) < 0) return false;
    if (!tt::try_vec_grow(secs, c->size())) return false;
    secs = *c;
    return true;
}
bool File::read_at(const std::vector<uint32_t> &secs, uint64_t off, void *buf, size_t n) const
{
    uint8_t *o = (uint8_t *)buf;
    while (n) {
        uint64_t k = off >> shift;
        if (k >= secs.size()) return false;
        size_t in = (size_t)(off & (ss - 1)), take = std::min<size_t>(n, ss - in);
        if (read_full(bk, sec_off(secs[k]) + in, o, take) < 0) return false;
        o += take; off += take; n -= take;
    }
    return true;
}

/* ------------------------------------------------------------------ Overlay */

/* STL-6: track which node snapshots apply() actually pushed to base so finish() never drops
 * writes/metadata changes made by guest code inside ILockBytes::WriteAt during Commit. */
static bool info_meta_eq(const Info &a, const Info &b)
{
    return a.name == b.name && a.state == b.state && a.ctime == b.ctime && a.mtime == b.mtime &&
           memcmp(a.clsid, b.clsid, 16) == 0;
}
static bool ov_unshare_buf(std::shared_ptr<Buf> &p)
{
    if (!p || p.use_count() <= 1) return true;
    auto nd = tt::try_make_shared<Buf>();
    if (!nd || !nd->resize(p->size())) return false;
    if (nd->size()) memcpy(nd->data(), p->data(), nd->size());
    p = std::move(nd);
    return true;
}

Overlay::Overlay(Tree *b, uint32_t bn) : base(b), base_root(bn), base_gen(b->gen(bn))
{
    revert();
}

void Overlay::revert()
{
    applied.clear();
    uint32_t root_gen = nodes.empty() ? gen_next++ : nodes[0].gen;
    nodes.clear();
    Node r;
    base->info(base_root, r.inf);
    r.b = base_root;
    r.gen = root_gen;
    nodes.push_back(std::move(r));
}

HRESULT Overlay::load(uint32_t n)
{
    Node &o = nodes[n];
    if (o.loaded) return S_OK;
    std::vector<uint32_t> k;
    HRESULT hr = base->kids(o.b, k);
    if (hr < 0) return hr;
    nodes[n].loaded = true;
    for (uint32_t b : k) {
        Node c;
        if ((hr = base->info(b, c.inf)) < 0) return hr;
        c.b = b; c.up = n; c.gen = gen_next++;
        nodes.push_back(std::move(c));
        nodes[n].kids.push_back((uint32_t)nodes.size() - 1);
    }
    return S_OK;
}

HRESULT Overlay::info(uint32_t n, Info &out)
{
    if (n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
    out = nodes[n].inf;
    return S_OK;
}

HRESULT Overlay::kids(uint32_t n, std::vector<uint32_t> &out)
{
    out.clear();
    if (n >= nodes.size() || nodes[n].dead || nodes[n].inf.type == T_STREAM) return STG_E_FILENOTFOUND;
    HRESULT hr = load(n);
    if (hr < 0) return hr;
    out = nodes[n].kids;
    std::sort(out.begin(), out.end(), [&](uint32_t a, uint32_t b) { return name_cmp(nodes[a].inf.name, nodes[b].inf.name) < 0; });
    return S_OK;
}

HRESULT Overlay::find(uint32_t p, const ustr &name, uint32_t *out)
{
    if (p >= nodes.size() || nodes[p].dead || nodes[p].inf.type == T_STREAM) return STG_E_FILENOTFOUND;
    HRESULT hr = load(p);
    if (hr < 0) return hr;
    for (uint32_t k : nodes[p].kids) if (!name_cmp(nodes[k].inf.name, name)) { *out = k; return S_OK; }
    return STG_E_FILENOTFOUND;
}

HRESULT Overlay::create(uint32_t p, const ustr &name, uint8_t type, uint32_t *out)
{
    uint32_t x;
    if (find(p, name, &x) >= 0) return STG_E_FILEALREADYEXISTS;
    if (p >= nodes.size() || nodes[p].dead) return STG_E_FILENOTFOUND;
    Node c;
    c.inf.name = name; c.inf.type = type;
    if (type == T_STORAGE) c.inf.ctime = c.inf.mtime = filetime_now();
    c.up = p; c.loaded = true; c.dirty = true; c.gen = gen_next++;
    if (type == T_STREAM) {
        c.own = true;
        c.data = tt::try_make_shared<Buf>();
        if (!c.data) return STG_E_INSUFFICIENTMEMORY;
    }
    nodes.push_back(std::move(c));
    *out = (uint32_t)nodes.size() - 1;
    nodes[p].kids.push_back(*out);
    return S_OK;
}

HRESULT Overlay::destroy(uint32_t n)
{
    if (n == 0 || n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
    auto &sib = nodes[nodes[n].up].kids;
    sib.erase(std::remove(sib.begin(), sib.end(), n), sib.end());
    /* below a storage, iteratively: kill() recursion depth is bounded by what load() made (the file's own nesting) */
    std::vector<uint32_t> todo = { n };
    while (!todo.empty()) {
        uint32_t i = todo.back(); todo.pop_back();
        nodes[i].dead = true;
        nodes[i].data.reset();
        todo.insert(todo.end(), nodes[i].kids.begin(), nodes[i].kids.end());
    }
    return S_OK;
}

HRESULT Overlay::rename(uint32_t n, const ustr &name)
{
    if (n == 0 || n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
    uint32_t x;
    if (find(nodes[n].up, name, &x) >= 0 && x != n) return STG_E_FILEALREADYEXISTS;
    nodes[n].inf.name = name;
    nodes[n].dirty = true;
    return S_OK;
}

HRESULT Overlay::set_info(uint32_t n, const InfoSet &s)
{
    if (n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
    Info &e = nodes[n].inf;
    if (s.clsid) memcpy(e.clsid, s.clsid, 16);
    e.state = (e.state & ~s.state_mask) | (s.state_bits & s.state_mask);
    if (s.ctime) e.ctime = *s.ctime;
    if (s.mtime) e.mtime = *s.mtime;
    nodes[n].dirty = true;
    return S_OK;
}

HRESULT Overlay::read(uint32_t n, uint64_t off, void *buf, size_t len, size_t *got)
{
    *got = 0;
    if (n >= nodes.size() || nodes[n].dead || nodes[n].inf.type != T_STREAM) return STG_E_FILENOTFOUND;
    Node &o = nodes[n];
    if (!o.own) return base->read(o.b, off, buf, len, got);
    if (off >= o.data->size()) return S_OK;
    size_t k = (size_t)std::min<uint64_t>(len, o.data->size() - off);
    memcpy(buf, o.data->data() + off, k);
    *got = k;
    return S_OK;
}

HRESULT Overlay::cow(uint32_t n)
{
    if (nodes[n].own) return S_OK;
    const uint64_t sz = nodes[n].inf.size;
    const uint32_t bn = nodes[n].b;
    auto d = tt::try_make_shared<Buf>();
    if (!d || !d->resize(sz)) return STG_E_INSUFFICIENTMEMORY;
    size_t got = 0;
    HRESULT hr = sz ? base->read(bn, 0, d->data(), d->size(), &got) : S_OK;
    if (hr < 0) return hr;
    if (got != d->size()) return STG_E_READFAULT;
    if (n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
    nodes[n].data = std::move(d);
    nodes[n].own = true;
    return S_OK;
}

HRESULT Overlay::write(uint32_t n, uint64_t off, const void *buf, size_t len)
{
    if (n >= nodes.size() || nodes[n].dead || nodes[n].inf.type != T_STREAM) return STG_E_FILENOTFOUND;
    if (!len) return S_OK;
    HRESULT hr = cow(n);
    if (hr < 0) return hr;
    if (n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
    if (!ov_unshare_buf(nodes[n].data)) return STG_E_MEDIUMFULL;
    Node &o = nodes[n];
    if (off + len < off) return STG_E_MEDIUMFULL;
    if (off + len > o.data->size() && !o.data->resize(off + len)) return STG_E_MEDIUMFULL;
    memcpy(o.data->data() + off, buf, len);
    o.inf.size = o.data->size();
    return S_OK;
}

HRESULT Overlay::set_size(uint32_t n, uint64_t size)
{
    if (n >= nodes.size() || nodes[n].dead || nodes[n].inf.type != T_STREAM) return STG_E_FILENOTFOUND;
    if (!nodes[n].own && size == nodes[n].inf.size) return S_OK;
    if (!nodes[n].own && size < nodes[n].inf.size) {
        /* shrinking: copy only what stays */
        const uint32_t bn = nodes[n].b;
        auto d = tt::try_make_shared<Buf>();
        if (!d) return STG_E_INSUFFICIENTMEMORY;
        if (!d->resize(size)) return STG_E_MEDIUMFULL;
        size_t got = 0;
        HRESULT hr = size ? base->read(bn, 0, d->data(), d->size(), &got) : S_OK;
        if (hr < 0) return hr;
        if (n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
        nodes[n].data = std::move(d); nodes[n].own = true; nodes[n].inf.size = size;
        return S_OK;
    }
    HRESULT hr = cow(n);
    if (hr < 0) return hr;
    if (n >= nodes.size() || nodes[n].dead) return STG_E_FILENOTFOUND;
    if (!ov_unshare_buf(nodes[n].data)) return STG_E_MEDIUMFULL;
    Node &o = nodes[n];
    if (!o.data->resize(size)) return STG_E_MEDIUMFULL;
    o.inf.size = size;
    return S_OK;
}

static InfoSet full_set(const Info &i)
{
    InfoSet s;
    s.clsid = i.clsid; s.state_bits = i.state; s.state_mask = ~0u; s.ctime = &i.ctime; s.mtime = &i.mtime;
    return s;
}

/* a new element into storage bparent of the base; a storage's contents go to `work` */
HRESULT Overlay::commit_new(uint32_t on, uint32_t bparent, Work &work)
{
    if (on >= nodes.size() || nodes[on].dead) return S_OK;
    const ustr nm = nodes[on].inf.name;
    const uint8_t tp = nodes[on].inf.type;
    const uint32_t og = nodes[on].gen;
    uint32_t bn;
    HRESULT hr = base->create(bparent, nm, tp, &bn);
    if (hr < 0) return hr;
    if (on >= nodes.size() || nodes[on].dead || nodes[on].gen != og) return S_OK;
    nodes[on].b = bn;
    Info inf_snap = nodes[on].inf;
    if ((hr = base->set_info(bn, full_set(inf_snap))) < 0) return hr;
    { Applied &a = applied[og]; a.inf = inf_snap; a.info_applied = true; }
    if (on >= nodes.size() || nodes[on].dead || nodes[on].gen != og) return S_OK;
    if (tp == T_STREAM) {
        if (nodes[on].own && nodes[on].data) {
            std::shared_ptr<Buf> dsnap = nodes[on].data;
            { Applied &a = applied[og]; a.data = dsnap; a.data_applied = true; }
            if (dsnap->size() && (hr = base->write(bn, 0, dsnap->data(), dsnap->size())) < 0) return hr;
        }
    } else work.push_back({ on, bn });
    return S_OK;
}

/* the changes directly below node on into base storage bn, its storages to `work`; the overlay keeps them until finish() */
HRESULT Overlay::commit_dir(uint32_t on, uint32_t bn, Work &work)
{
    HRESULT hr;
    if (on >= nodes.size() || nodes[on].dead) return S_OK;
    if (nodes[on].dirty) {
        Info inf_snap = nodes[on].inf;
        const uint32_t og = nodes[on].gen;
        if ((hr = base->set_info(bn, full_set(inf_snap))) < 0) return hr;
        Applied &a = applied[og]; a.inf = inf_snap; a.info_applied = true;
    }
    if (on >= nodes.size() || nodes[on].dead || !nodes[on].loaded) return S_OK;
    std::vector<uint32_t> bk, keep;
    if ((hr = base->kids(bn, bk)) < 0) return hr;
    if (on >= nodes.size() || nodes[on].dead) return S_OK;
    std::vector<uint32_t> k = nodes[on].kids;
    keep.reserve(k.size());
    for (uint32_t c : k) if (c < nodes.size() && nodes[c].b != NOSTREAM) keep.push_back(nodes[c].b);
    std::sort(keep.begin(), keep.end());
    for (uint32_t b : bk) if (!std::binary_search(keep.begin(), keep.end(), b) && (hr = base->destroy(b)) < 0) return hr;
    /* renames through unique names first: A->B and B->A must not collide */
    std::vector<uint32_t> ren;
    for (uint32_t c : k) {
        if (c >= nodes.size() || nodes[c].b == NOSTREAM) continue;
        const uint32_t cb = nodes[c].b;
        Info bi;
        if ((hr = base->info(cb, bi)) < 0) return hr;
        if (c < nodes.size() && !nodes[c].dead && bi.name != nodes[c].inf.name) ren.push_back(c);
    }
    for (size_t i = 0; i < ren.size(); i++) {
        uint32_t c = ren[i];
        if (c >= nodes.size() || nodes[c].dead) continue;
        char16_t tmp[16]; int l = 0;
        tmp[l++] = 0x7F; tmp[l++] = u't'; tmp[l++] = u't';
        for (size_t v = i;; v /= 16) { tmp[l++] = (char16_t)(u'a' + v % 16); if (v < 16) break; }
        if ((hr = base->rename(nodes[c].b, ustr(tmp, (size_t)l))) < 0) return hr;
    }
    for (uint32_t c : ren) {
        if (c >= nodes.size() || nodes[c].dead) continue;
        const uint32_t cb = nodes[c].b;
        const ustr nm = nodes[c].inf.name;
        if ((hr = base->rename(cb, nm)) < 0) return hr;
    }
    for (uint32_t c : k) {
        if (c >= nodes.size() || nodes[c].dead) continue;
        if (nodes[c].b == NOSTREAM) { if ((hr = commit_new(c, bn, work)) < 0) return hr; continue; }
        if (nodes[c].inf.type == T_STREAM) {
            const uint32_t cb = nodes[c].b;
            const uint32_t cg = nodes[c].gen;
            if (nodes[c].own && nodes[c].data) {
                std::shared_ptr<Buf> dsnap = nodes[c].data;
                { Applied &a = applied[cg]; a.data = dsnap; a.data_applied = true; }
                if ((hr = base->set_size(cb, dsnap->size())) < 0) return hr;
                if (dsnap->size() && (hr = base->write(cb, 0, dsnap->data(), dsnap->size())) < 0) return hr;
            }
            if (c < nodes.size() && !nodes[c].dead && nodes[c].gen == cg && nodes[c].dirty) {
                Info inf_snap = nodes[c].inf;
                if ((hr = base->set_info(cb, full_set(inf_snap))) < 0) return hr;
                Applied &a = applied[cg]; a.inf = inf_snap; a.info_applied = true;
            }
        } else work.push_back({ c, nodes[c].b });
    }
    return S_OK;
}

HRESULT Overlay::apply()
{
    if (!base_alive()) return STG_E_REVERTED;
    applied.clear();
    /* no recursion: nesting has no limit when the storages are created, so the commit must not have one either */
    Work work = { { 0, base_root } };
    while (!work.empty()) {
        auto [on, bn] = work.back(); work.pop_back();
        HRESULT hr = commit_dir(on, bn, work);
        if (hr < 0) return hr;
    }
    return S_OK;
}

/* committed: the base holds what apply() wrote; keep anything rewritten after apply() took it */
void Overlay::finish()
{
    auto app = std::move(applied);
    applied.clear();
    for (Node &n : nodes) {
        auto it = app.find(n.gen);
        if (n.dirty && it != app.end() && it->second.info_applied && info_meta_eq(n.inf, it->second.inf))
            n.dirty = false;
        if (n.own && !n.dead && n.b != NOSTREAM && it != app.end() && it->second.data_applied && n.data == it->second.data) {
            n.own = false;
            n.data.reset();
        }
    }
    base_gen = base->gen(base_root);
}

void Overlay::undo(const std::vector<uint32_t> &b)
{
    applied.clear();
    for (size_t i = 0; i < nodes.size() && i < b.size(); i++) nodes[i].b = b[i];
    base_gen = base->gen(base_root);
}

HRESULT Overlay::detach()
{
    /* everything in memory: every storage loaded, every stream copied */
    for (size_t i = 0; i < nodes.size(); i++) {
        if (nodes[i].dead) continue;
        HRESULT hr = nodes[i].inf.type == T_STREAM ? cow((uint32_t)i) : load((uint32_t)i);
        if (hr < 0) return hr;
    }
    for (size_t i = 1; i < nodes.size(); i++) { nodes[i].b = NOSTREAM; nodes[i].dirty = true; }
    nodes[0].dirty = true;
    return S_OK;
}

HRESULT Overlay::commit()
{
    std::vector<uint32_t> b = saved();
    HRESULT hr = apply();
    if (hr < 0) { undo(b); return hr; }   /* (an in-memory base: what was applied stays, as in direct mode) */
    finish();
    return S_OK;
}

/* ------------------------------------------------------------------ copying between trees */

static HRESULT copy_stream(Tree *src, uint32_t from, Tree *dst, uint32_t to)
{
    HRESULT hr = dst->set_size(to, 0);
    if (hr < 0) return hr;
    std::vector<uint8_t> buf(65536);
    for (uint64_t off = 0;;) {
        size_t got = 0;
        if ((hr = src->read(from, off, buf.data(), buf.size(), &got)) < 0) return hr;
        if (!got) return S_OK;
        if ((hr = dst->write(to, off, buf.data(), got)) < 0) return hr;
        off += got;
    }
}
HRESULT copy_element(Tree *src, uint32_t from, Tree *dst, uint32_t to, const std::vector<ustr> *skip, bool skip_storages, bool skip_streams)
{
    /* no recursion; in the order of one. Windows 11 copies 4000 levels (sweep169 com.IStorage_CopyTo.*), more is not recorded */
    constexpr int COPY_DEPTH = 4000;
    struct Item { uint32_t from, to; int depth; };   /* depth 0: `to` is the copy itself, else the storage to make it in */
    std::vector<Item> work = { { from, to, 0 } };
    while (!work.empty()) {
        Item it = work.back(); work.pop_back();
        Info si;
        HRESULT hr = src->info(it.from, si);
        if (hr < 0) return hr;
        if (it.depth > COPY_DEPTH && si.type == T_STORAGE) return STG_E_INSUFFICIENTMEMORY;
        uint32_t d = it.to;
        if (it.depth) {
            if (it.depth == 1 && skip) { bool sk = false; for (auto &n : *skip) if (!name_cmp(n, si.name)) sk = true; if (sk) continue; }
            if ((si.type == T_STORAGE && skip_storages) || (si.type == T_STREAM && skip_streams)) continue;
            if (dst->find(it.to, si.name, &d) >= 0) {
                Info di;
                dst->info(d, di);
                if (di.type != si.type) { if ((hr = dst->destroy(d)) < 0) return hr; if ((hr = dst->create(it.to, si.name, si.type, &d)) < 0) return hr; }
            } else if ((hr = dst->create(it.to, si.name, si.type, &d)) < 0) return hr;
        }
        if (si.type == T_STREAM) { if ((hr = copy_stream(src, it.from, dst, d)) < 0) return hr; continue; }
        InfoSet s;
        s.clsid = si.clsid; s.state_bits = si.state; s.state_mask = ~0u;
        if ((hr = dst->set_info(d, s)) < 0) return hr;
        std::vector<uint32_t> k;
        if ((hr = src->kids(it.from, k)) < 0) return hr;
        for (size_t i = k.size(); i-- > 0;) work.push_back({ k[i], d, it.depth + 1 });
    }
    return S_OK;
}

} // namespace cfb
