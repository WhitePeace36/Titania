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
/* bytes of long names one walk takes; after them every name ends after 259 characters. (The lengths are the other
 * process's: 4096 entries with two names of 64 KB each took 546 MB) */
enum { TT_LDR_NAMES = 4 << 20 };

/* Entry: LDR_DATA_TABLE_ENTRY of the process's bitness, Link: its LIST_ENTRY. false: it does not come back to head (or
 * cannot be read), out then has what was found; *straight: every entry pointed back to the one before it */
template <class Entry, class Link, class Read>
static bool tt_ldr_walk_once(Read &read, uint64_t head, std::vector<tt_ldr_mod> &out, std::vector<uint64_t> &chain, bool *straight)
{
    auto num = [](auto p) { return (uint64_t)(uintptr_t)p; };
    out.clear(); chain.clear(); *straight = true;
    Link h = {}; Entry e = {}; size_t names = TT_LDR_NAMES;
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
        if (next == cur) return false;
        tt_ldr_mod m = { num(e.DllBase), num(e.EntryPoint), (uint32_t)e.SizeOfImage, {}, {} };
        size_t nfull = full ? e.FullDllName.Length / 2u : 0, nname = name ? e.BaseDllName.Length / 2u : 0;
        for (size_t *n : { &nfull, &nname }) { if (*n * 2 > names) *n = std::min<size_t>(*n, 259); else names -= *n * 2; }
        bool inside = nname && name >= full && (name - full) % 2 == 0 && (name - full) / 2 + nname <= nfull;   /* (as the loader makes it) */
        m.full.resize(nfull);
        if (!inside) m.name.resize(nname);
        Entry ne = {};
        tt_ldr_part p[3]; int k = 0;
        if (nfull) p[k++] = { full, &m.full[0], nfull * 2 };
        if (nname && !inside) p[k++] = { name, &m.name[0], nname * 2 };
        bool more = next != 0;   /* (the list ends without its head: broken) */
        tt_ldr_part last = next == head ? tt_ldr_part{ next, &h, sizeof h } : tt_ldr_part{ next, &ne, sizeof ne };
        if (more) p[k++] = last;
        if (k && !read(p, k)) {   /* a name the program has spoilt is empty, its module is listed */
            if (nfull && !read(&p[0], 1)) { m.full.clear(); inside = false; }
            if (m.name.size() && !read(&p[nfull != 0], 1)) m.name.clear();
            more = more && read(&last, 1);
        }
        if (inside) m.name = m.full.substr((name - full) / 2, nname);
        if (m.base) out.push_back(std::move(m));
        if (!more) return false;
        if (num(next == head ? h.Blink : ne.InLoadOrderLinks.Blink) != cur) *straight = false;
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
/* read(const tt_ldr_part *, int n): reads the pieces in their order, false unless all of them whole. false: the list's
 * head cannot be read, or (*moving) the list did not hold still in any of 100 readings. out: what the last reading found:
 * all modules up to the break of a list that is broken but does not change, asking again would never help */
template <class Entry, class Link, class Read>
static bool tt_ldr_walk(Read read, uint64_t head, std::vector<tt_ldr_mod> &out, bool *moving)
{
    *moving = false;
    std::vector<uint64_t> chain, last;
    int same = 0;
    for (int i = 0; i < 100; i++) {
        bool straight, whole = tt_ldr_walk_once<Entry, Link>(read, head, out, chain, &straight);
        if (whole && straight && !tt_ldr_twice(out) && tt_ldr_unchanged<Link>(read, head, chain)) return true;
        same = i && chain == last ? same + 1 : 0;
        if (same == 3) {   /* nobody changes it: the program has linked it differently itself (to hide a module), or it is broken */
            Link h; tt_ldr_part p = { head, &h, sizeof h };
            return whole || read(&p, 1);
        }
        last.swap(chain);
        if (i >= 8) usleep(100);
    }
    *moving = true;
    return false;
}
