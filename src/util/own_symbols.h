/* Which of this program's own functions are addresses in? From the symbol table in its file, which has the static ones too
 * (dladdr knows only what is exported). A stripped file has none. */
#pragma once
#include <algorithm>
#include <dlfcn.h>
#include <elf.h>
#include <errno.h>
#include <fcntl.h>
#include <link.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "runtime_exe.h"

namespace tt {

/* "_ZL12tt_HeapAllocPvjm" -> "tt_HeapAlloc", "_ZN3foo3barEi.cold" -> "bar"; for a lambda the function it is in; an operator
 * stays as it is */
static inline void short_function_name(const char *symbol, char *out, size_t size)
{
    const char *name = symbol;
    size_t len = strcspn(symbol, ".");
    if (!strncmp(symbol, "_Z", 2)) {
        bool nested = false, found = false;
        for (const char *p = symbol + 2; *p;) {
            if (*p >= '1' && *p <= '9') {
                char *from;
                const size_t n = strtoul(p, &from, 10);
                if (n > strlen(from)) break;
                name = from; len = n; found = true; p = from + n;
                if (!nested) break;
            } else if (strchr(found ? "L" : "ZNKLSt", *p)) nested |= *p++ == 'N';
            else break;
        }
    }
    snprintf(out, size, "%.*s", (int)len, name);
}

struct own_function { uintptr_t start; size_t count; uint32_t symbol; char name[64]; };
/* the `want` functions that have the most of the n sorted addresses, most first. Returns how many there are */
static inline size_t own_functions(const uintptr_t *pc, size_t n, own_function *out, size_t want)
{
    constexpr size_t CHUNK = 2048;
    dl_find_object self;
    ElfW(Ehdr) e;
    size_t have = 0;
    if (!pc || !n || !out || !want || _dl_find_object((void *)own_functions, &self)) return 0;
    auto read_at = [](int fd, void *to, size_t size, uint64_t from) {
        if (from > (uint64_t)INT64_MAX || size > (uint64_t)INT64_MAX - from) return false;
        size_t done = 0;
        while (done < size) {
            ssize_t r = pread64(fd, (char *)to + done, size - done, (off64_t)(from + done));
            if (r < 0) { if (errno == EINTR) continue; return false; }
            if (r == 0) return false;
            done += (size_t)r;
        }
        return true;
    };
    auto open_matching = [&](const char *path) -> int {
        if (!path || !*path) return -1;
        int f;
        do { f = open(path, O_RDONLY | O_CLOEXEC); } while (f < 0 && errno == EINTR);
        if (f < 0) return -1;
        if (!read_at(f, &e, sizeof e, 0) || memcmp(&e, self.dlfo_map_start, sizeof e) != 0) {
            close(f);
            return -1;
        }
        return f;
    };
    /* Try /proc/self/exe first (stays valid on unlinked/replaced running inode); fall back to
     * tt_runtime_binary_path() when running under a static wine*-preloader whose Ehdr differs. */
    int fd = open_matching("/proc/self/exe");
    if (fd < 0) {
        const char *alt = tt_runtime_binary_path();
        if (alt && strcmp(alt, "/proc/self/exe") != 0) fd = open_matching(alt);
    }
    if (fd < 0) return 0;
    uint64_t shnum = e.e_shnum;
    bool ok = e.e_shoff != 0 && e.e_shentsize == sizeof(ElfW(Shdr));
    if (ok && shnum == 0) {
        ElfW(Shdr) sh0 = {};
        ok = read_at(fd, &sh0, sizeof sh0, e.e_shoff);
        shnum = ok ? sh0.sh_size : 0;
    }
    ElfW(Shdr) symtab = {}, dynsym = {};
    bool has_symtab = false, has_dynsym = false;
    for (uint64_t i = 0; ok && i < shnum; i++) {
        ElfW(Shdr) sh = {};
        if (i > (UINT64_MAX - e.e_shoff) / sizeof sh || !read_at(fd, &sh, sizeof sh, e.e_shoff + i * sizeof sh)) { ok = false; break; }
        if (sh.sh_type == SHT_SYMTAB && !has_symtab && sh.sh_size >= sizeof(ElfW(Sym)) && sh.sh_link < shnum) { symtab = sh; has_symtab = true; }
        else if (sh.sh_type == SHT_DYNSYM && !has_dynsym && sh.sh_size >= sizeof(ElfW(Sym)) && sh.sh_link < shnum) { dynsym = sh; has_dynsym = true; }
    }
    auto scan = [&](const ElfW(Shdr) &table) {
        ElfW(Shdr) names = {};
        if ((uint64_t)table.sh_link > (UINT64_MAX - e.e_shoff) / sizeof names ||
            !read_at(fd, &names, sizeof names, e.e_shoff + (uint64_t)table.sh_link * sizeof names) ||
            names.sh_type != SHT_STRTAB || !names.sh_size) return;
        auto *sym = (ElfW(Sym) *)malloc(CHUNK * sizeof(ElfW(Sym)));
        if (!sym) return;
        for (uint64_t at = 0; at < table.sh_size;) {
            const size_t bytes = (size_t)std::min<uint64_t>(table.sh_size - at, CHUNK * sizeof *sym);
            if (at > UINT64_MAX - table.sh_offset || !read_at(fd, sym, bytes, table.sh_offset + at)) break;
            at += bytes;
            for (const ElfW(Sym) *s = sym; s < sym + bytes / sizeof *sym; s++) {
                if (ELF64_ST_TYPE(s->st_info) != STT_FUNC || !s->st_size || s->st_name >= names.sh_size) continue;
                const uintptr_t lo = self.dlfo_link_map->l_addr + s->st_value, hi = lo + s->st_size;
                if (hi <= lo || hi <= pc[0] || lo > pc[n - 1]) continue;
                const size_t count = (size_t)(std::lower_bound(pc, pc + n, hi) - std::lower_bound(pc, pc + n, lo));
                if (!count || std::any_of(out, out + have, [lo](const own_function &o) { return o.start == lo; })) continue;   /* (a second name) */
                if (have < want) have++;
                else if (out[have - 1].count >= count) continue;
                size_t k = have - 1;
                for (; k && out[k - 1].count < count; k--) out[k] = out[k - 1];
                out[k] = { lo, count, s->st_name, "" };
            }
        }
        for (size_t i = 0; i < have; i++) {
            char symbol[256] = "";
            const uint64_t avail = names.sh_size - out[i].symbol;
            const size_t want_bytes = (size_t)std::min<uint64_t>(sizeof symbol - 1, avail);
            if (want_bytes && out[i].symbol <= UINT64_MAX - names.sh_offset) {
                const uint64_t off = names.sh_offset + out[i].symbol;
                if (off <= (uint64_t)INT64_MAX) {
                    ssize_t r;
                    do { r = pread64(fd, symbol, want_bytes, (off64_t)off); } while (r < 0 && errno == EINTR);
                    if (r > 0) symbol[r] = 0;
                    else symbol[0] = 0;
                }
            }
            short_function_name(symbol, out[i].name, sizeof out[i].name);
        }
        free(sym);
    };
    if (ok && has_symtab) scan(symtab);
    if (ok && !have && has_dynsym) scan(dynsym);
    close(fd);
    return have;
}

}
