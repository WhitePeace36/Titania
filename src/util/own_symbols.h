/* Which of this program's own functions are addresses in? From the symbol table in its file, which has the static ones too
 * (dladdr knows only what is exported). A stripped file has none. */
#pragma once
#include <algorithm>
#include <dlfcn.h>
#include <elf.h>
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
    ElfW(Shdr) table = {}, names;
    size_t have = 0;
    const int fd = n && want && !_dl_find_object((void *)own_functions, &self) ? open(tt_runtime_binary_path(), O_RDONLY | O_CLOEXEC) : -1;
    if (fd < 0) return 0;
    auto get = [fd](void *to, size_t size, uint64_t from) { return pread64(fd, to, size, (off64_t)from) == (ssize_t)size; };
    bool ok = get(&e, sizeof e, 0) && !memcmp(&e, self.dlfo_map_start, sizeof e);   /* (another file: started through ld.so) */
    for (unsigned i = 0; ok && i < e.e_shnum && table.sh_type != SHT_SYMTAB; i++) ok = get(&table, sizeof table, e.e_shoff + i * sizeof table);
    ok = ok && table.sh_type == SHT_SYMTAB && get(&names, sizeof names, e.e_shoff + table.sh_link * sizeof names);
    auto *sym = ok ? (ElfW(Sym) *)malloc(CHUNK * sizeof(ElfW(Sym))) : nullptr;
    for (uint64_t at = 0; sym && at < table.sh_size;) {
        const size_t bytes = (size_t)std::min<uint64_t>(table.sh_size - at, CHUNK * sizeof *sym);
        if (!get(sym, bytes, table.sh_offset + at)) break;
        at += bytes;
        for (const ElfW(Sym) *s = sym; s < sym + bytes / sizeof *sym; s++) {
            const uintptr_t lo = self.dlfo_link_map->l_addr + s->st_value, hi = lo + s->st_size;
            if (ELF64_ST_TYPE(s->st_info) != STT_FUNC || hi <= pc[0] || lo > pc[n - 1]) continue;
            const size_t count = (size_t)(std::lower_bound(pc, pc + n, hi) - std::lower_bound(pc, pc + n, lo));
            if (!count || std::any_of(out, out + have, [lo](const own_function &o) { return o.start == lo; })) continue;   /* (a second name) */
            if (have < want) have++;
            else if (out[have - 1].count >= count) continue;
            size_t i = have - 1;
            for (; i && out[i - 1].count < count; i--) out[i] = out[i - 1];
            out[i] = { lo, count, s->st_name, "" };
        }
    }
    for (size_t i = 0; i < have; i++) {
        char symbol[256] = "";
        if (pread64(fd, symbol, sizeof symbol - 1, (off64_t)(names.sh_offset + out[i].symbol)) < 0) symbol[0] = 0;
        short_function_name(symbol, out[i].name, sizeof out[i].name);
    }
    free(sym);
    close(fd);
    return have;
}

}
