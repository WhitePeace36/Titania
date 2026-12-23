/* The loader's module list of another process, read while that process loads and frees DLLs.
 * An entry can be unlinked, freed or linked again at the end between two reads: the walk then runs into freed memory, or
 * skips modules and still comes back to the list's head. So an entry counts only when the next one still points back to
 * it, read after its names (they are freed with it), and when all links are still the same afterwards, read at once: an
 * entry that moved to the end behind the reader's back leads past all the others. Otherwise the list is read again. */
#pragma once
#include <algorithm>
#include <stdint.h>
#include <string>
#include <unistd.h>
#include <utility>
#include <vector>

struct tt_ldr_mod { uint64_t base, entry; uint32_t size; std::u16string full, name; };
struct tt_ldr_part { uint64_t at; void *to; size_t n; };   /* one piece of a read */
enum { TT_LDR_PARTS = 256 };   /* a read has at most so many */

/* Entry: LDR_DATA_TABLE_ENTRY of the process's bitness, Link: its LIST_ENTRY. false: it does not come back to head (or
 * cannot be read), out then has what was found; *straight: every entry pointed back to the one before it */
template <class Entry, class Link, class Read>
static bool tt_ldr_walk_once(Read &read, uint64_t head, std::vector<tt_ldr_mod> &out, std::vector<uint64_t> &chain, bool *straight)
{
    auto num = [](auto p) { return (uint64_t)(uintptr_t)p; };
    out.clear(); chain.clear(); *straight = true;
    Link h = {}; Entry e = {};
    tt_ldr_part ph = { head, &h, sizeof h };
    if (!read(&ph, 1)) return false;
    uint64_t cur = num(h.Flink);
    if (cur == head) return true;
    tt_ldr_part pe = { cur, &e, sizeof e };
    if (!cur || !read(&pe, 1)) return false;
    if (num(e.InLoadOrderLinks.Blink) != head) *straight = false;
    for (;;) {
        if (chain.size() >= 4096) return false;
        chain.push_back(cur);
        uint64_t next = num(e.InLoadOrderLinks.Flink), full = num(e.FullDllName.Buffer), name = num(e.BaseDllName.Buffer);
        if (!next || next == cur) return false;
        tt_ldr_mod m = { num(e.DllBase), num(e.EntryPoint), (uint32_t)e.SizeOfImage, {}, {} };
        size_t nfull = full ? e.FullDllName.Length / 2u : 0, nname = name ? e.BaseDllName.Length / 2u : 0;
        bool inside = nname && name >= full && (name - full) % 2 == 0 && (name - full) / 2 + nname <= nfull;   /* (as the loader makes it) */
        m.full.resize(nfull);
        if (!inside) m.name.resize(nname);
        Entry ne = {};
        tt_ldr_part p[3]; int k = 0;
        if (nfull) p[k++] = { full, &m.full[0], nfull * 2 };
        if (nname && !inside) p[k++] = { name, &m.name[0], nname * 2 };
        tt_ldr_part last = next == head ? tt_ldr_part{ next, &h, sizeof h } : tt_ldr_part{ next, &ne, sizeof ne };
        p[k++] = last;
        if (!read(p, k)) {   /* a name the program has spoilt is empty, its module is listed */
            if (nfull && !read(&p[0], 1)) { m.full.clear(); inside = false; }
            if (m.name.size() && !read(&p[k - 2], 1)) m.name.clear();
            if (!read(&last, 1)) return false;
        }
        if (inside) m.name = m.full.substr((name - full) / 2, nname);
        if (num(next == head ? h.Blink : ne.InLoadOrderLinks.Blink) != cur) *straight = false;
        if (m.base) out.push_back(std::move(m));
        if (next == head) return true;
        cur = next; e = ne;
    }
}
/* a module twice: it was unloaded behind us and loaded again in front of us */
static inline bool tt_ldr_twice(const std::vector<tt_ldr_mod> &mods)
{
    std::vector<uint64_t> b;
    b.reserve(mods.size());
    for (const tt_ldr_mod &m : mods) b.push_back(m.base);
    std::sort(b.begin(), b.end());
    return std::adjacent_find(b.begin(), b.end()) != b.end();
}
/* the links of head and of all entries again, at once */
template <class Link, class Read>
static bool tt_ldr_unchanged(Read &read, uint64_t head, const std::vector<uint64_t> &chain)
{
    size_t n = chain.size() + 1;
    std::vector<Link> l(n);
    std::vector<tt_ldr_part> p(n);
    auto at = [&](size_t i) { return i % n ? chain[i % n - 1] : head; };
    for (size_t i = 0; i < n; i++) p[i] = { at(i), &l[i], sizeof l[i] };
    for (size_t i = 0; i < n; i += TT_LDR_PARTS) if (!read(&p[i], (int)std::min<size_t>(n - i, TT_LDR_PARTS))) return false;
    for (size_t i = 0; i < n; i++) if ((uint64_t)(uintptr_t)l[i].Flink != at(i + 1) || (uint64_t)(uintptr_t)l[i].Blink != at(i + n - 1)) return false;
    return true;
}
/* read(const tt_ldr_part *, int n): reads the pieces in their order, false unless all of them whole. false: the list did
 * not hold still in any of 100 readings, or it cannot be read; out: what the last reading found */
template <class Entry, class Link, class Read>
static bool tt_ldr_walk(Read read, uint64_t head, std::vector<tt_ldr_mod> &out)
{
    std::vector<uint64_t> chain, last;
    int same = 0;
    for (int i = 0; i < 100; i++) {
        bool straight, whole = tt_ldr_walk_once<Entry, Link>(read, head, out, chain, &straight);
        if (whole && straight && !tt_ldr_twice(out) && tt_ldr_unchanged<Link>(read, head, chain)) return true;
        same = i && chain == last ? same + 1 : 0;
        if (same == 3) return whole;   /* nobody changes it: the program has linked it differently itself (to hide a module), or it is broken */
        last.swap(chain);
        if (i >= 8) usleep(100);
    }
    return false;
}
