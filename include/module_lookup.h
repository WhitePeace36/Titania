/* module_lookup.h: safe module-list lookup helpers (Wave C #1 / Part 1 Arch #1).
 *
 * All lookups into tt_modules must stay strictly inside a read section (tt::ModListRead /
 * tt::ModListSignalRead) or under tt_loader_lock so concurrent FreeLibrary cannot free or
 * unmap a tt_module while a caller reads its fields.
 *
 * Use tt::with_module_by_addr / tt::with_module_by_name to inspect a module strictly inside
 * a single tt::ModListRead section, tt::locate_module_by_addr / tt::snapshot_module_by_* to
 * copy metadata before dropping the read section (for logging, guest memory writes, I/O, or
 * taking other locks), and tt::with_module_by_addr_signal / tt::locate_module_by_addr_signal
 * inside async-signal handlers (no tt_nosuspend_leave_slow).
 */
#pragma once

#include "titania.h"
#include <string>
#include <string.h>

namespace tt {

/* Lowercase base name without trailing ".dll", matching tt_loader::base_name_lower(..., true).
 * Uses ASCII case folding so it is locale-independent, async-signal-safe, and avoids SysV calls. */
static inline void module_lname_normalize(const char *in, char *out, size_t outsz)
{
    if (!outsz) return;
    if (!in) { out[0] = 0; return; }
    const char *p = in;
    for (const char *s = in; *s; s++)
        if (*s == '\\' || *s == '/') p = s + 1;
    size_t i = 0;
    for (; *p && i + 1 < outsz; p++) {
        unsigned char c = (unsigned char)*p;
        out[i++] = (char)((c >= 'A' && c <= 'Z') ? (c | 0x20u) : c);
    }
    out[i] = 0;
    if (i > 4 && out[i - 4] == '.' && out[i - 3] == 'd' && out[i - 2] == 'l' && out[i - 1] == 'l')
        out[i - 4] = 0;
}

/* Raw lookup helpers: caller MUST already hold tt::ModListRead, tt::ModListSignalRead, or tt_loader_lock. */
static inline tt_module *find_module_by_addr_locked(const void *addr)
{
    uintptr_t a = (uintptr_t)addr;
    TT_FOR_EACH_MODULE(m) {
        uintptr_t lo = (uintptr_t)m->base;
        if (a >= lo && a - lo < m->size) return m;
    }
    return NULL;
}

static inline tt_module *find_module_by_lname_locked(const char *want)
{
    char have[64];
    TT_FOR_EACH_MODULE(m) {
        module_lname_normalize(m->name, have, sizeof have);
        if (!strcmp(want, have)) return m;
    }
    return NULL;
}

static inline tt_module *find_module_by_name_locked(const char *name)
{
    char want[64];
    module_lname_normalize(name, want, sizeof want);
    return find_module_by_lname_locked(want);
}

/* Safe address lookup: acquires tt::ModListRead once and invokes fn(tt_module *) inside it.
 * Never let tt_module * escape fn; never run guest callbacks, blocking I/O, or acquire tt_loader_lock in fn. */
template <typename Fn>
static inline decltype(auto) with_module_by_addr(const void *addr, Fn &&fn)
{
    ModListRead rd;
    return fn(find_module_by_addr_locked(addr));
}

/* Safe name lookup: normalizes caller's string outside ModListRead, then invokes fn(tt_module *) inside it. */
template <typename Fn>
static inline decltype(auto) with_module_by_name(const char *name, Fn &&fn)
{
    char want[64];
    module_lname_normalize(name, want, sizeof want);
    ModListRead rd;
    return fn(find_module_by_lname_locked(want));
}

/* Async-signal-safe read guard: bare tt_modlist_read_begin/end without tt_nosuspend_enter/leave
 * (safe inside SIGSEGV/SIG_STACKDUMP/fatal-crash handlers; never invokes tt_nosuspend_leave_slow). */
struct ModListSignalRead {
    unsigned e;
    ModListSignalRead() : e(tt_modlist_read_begin()) {}
    ~ModListSignalRead() { tt_modlist_read_end(e); }
    ModListSignalRead(const ModListSignalRead &) = delete;
    ModListSignalRead &operator=(const ModListSignalRead &) = delete;
};

template <typename Fn>
static inline decltype(auto) with_module_by_addr_signal(const void *addr, Fn &&fn)
{
    ModListSignalRead rd;
    return fn(find_module_by_addr_locked(addr));
}

/* Fixed-size POD snapshot (zero heap allocation, async-signal-safe) for SEH/logging/stack dumps. */
struct module_loc {
    bool found = false;
    bool builtin = false;
    uint8_t *base = nullptr;
    size_t size = 0;
    char name[64] = {};
};
static_assert(sizeof(module_loc::name) == sizeof(tt_module::name), "module_loc::name size mismatch");

static inline module_loc locate_module_locked(const tt_module *m)
{
    module_loc loc;
    if (!m) return loc;
    loc.found = true;
    loc.builtin = m->builtin;
    loc.base = m->base;
    loc.size = m->size;
    memcpy(loc.name, m->name, sizeof loc.name);
    return loc;
}

static inline module_loc locate_module_by_addr(const void *addr)
{
    return with_module_by_addr(addr, [](tt_module *m) { return locate_module_locked(m); });
}

static inline module_loc locate_module_by_addr_signal(const void *addr)
{
    return with_module_by_addr_signal(addr, [](tt_module *m) { return locate_module_locked(m); });
}

/* Full metadata snapshot safe to use after dropping ModListRead (copies paths when requested). */
struct module_snapshot {
    bool found = false;
    bool builtin = false;
    uint8_t *base = nullptr;
    size_t size = 0;
    void *entry = nullptr;
    char name[64] = {};
    std::string unix_path;
    std::u16string win_path;
};
static_assert(sizeof(module_snapshot::name) == sizeof(tt_module::name), "module_snapshot::name size mismatch");

static inline module_snapshot snapshot_module_locked(const tt_module *m, bool copy_paths = false)
{
    module_snapshot s;
    if (!m) return s;
    s.found = true;
    s.builtin = m->builtin;
    s.base = m->base;
    s.size = tt_module_size(m);
    s.entry = tt_module_entry(m);
    memcpy(s.name, m->name, sizeof s.name);
    if (copy_paths) {
        if (m->unix_path) s.unix_path = m->unix_path;
        if (m->win_path) s.win_path.assign((const char16_t *)m->win_path);
    }
    return s;
}

static inline module_snapshot snapshot_module_by_addr(const void *addr, bool copy_paths = false)
{
    return with_module_by_addr(addr, [copy_paths](tt_module *m) {
        return snapshot_module_locked(m, copy_paths);
    });
}

static inline module_snapshot snapshot_module_by_name(const char *name, bool copy_paths = false)
{
    return with_module_by_name(name, [copy_paths](tt_module *m) {
        return snapshot_module_locked(m, copy_paths);
    });
}

} // namespace tt
