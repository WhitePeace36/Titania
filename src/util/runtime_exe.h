#pragma once
/* The program file of a process, out of its /proc/<pid>/exe link. After an update of the runtime the link of a process that
 * runs on names the old file with the mark " (deleted)" behind it. */
#include "readlink_str.h"
#include <limits.h>
#include <string.h>
#include <string>
#include <sys/types.h>
#include <unistd.h>
/* the path without the mark; *replaced: the file that runs is no longer there (another one may be) */
static inline bool tt_exe_link_path(const char *link, std::string &out, bool *replaced = nullptr)
{
    static const char mark[] = " (deleted)";
    constexpr size_t k = sizeof mark - 1;
    if (!tt_readlink_str(link, out)) return false;
    const bool gone = out.size() > k && !out.compare(out.size() - k, k, mark) && access(out.c_str(), F_OK);   /* (a file's own name may end so) */
    if (gone) out.resize(out.size() - k);
    if (replaced) *replaced = gone;
    return true;
}
/* out: PATH_MAX bytes, the path without the mark; *replaced: the file that runs is no longer there (another one may be) */
static inline bool tt_exe_link_path(const char *link, char *out, bool *replaced = nullptr)
{
    std::string s;
    if (!tt_exe_link_path(link, s, replaced) || s.size() >= PATH_MAX) return false;
    memcpy(out, s.data(), s.size() + 1);
    return true;
}
/* this runtime to be started again: the file that runs here, the old one after an update, so that parent and child are one
 * version. By its path while that is right: the kernel names a process after what it was started by. buf: PATH_MAX bytes.
 * (What is written down for later, a menu entry, takes tt_exe_link_path: the new file.) */
static inline const char *tt_runtime_exec(char *buf)
{
    bool replaced;
    return tt_exe_link_path("/proc/self/exe", buf, &replaced) && !replaced ? buf : "/proc/self/exe";
}
/* Shared Titania runtime-executable allowlist (same arch, other arch, preloaders, and upgraded
 * "(deleted)" paths), implemented in src/proclist.cpp (UNF-14). */
void tt_runtime_exe_init(void);
/* 1: /proc/<pid>/exe matches a Titania runtime; 0: readable and not ours (writes link path into
 * out_path[PATH_MAX] if non-null); -1: stat failed (or readlink failed / empty list when out_path != NULL). */
int tt_pid_is_runtime_exe(pid_t pid, char *out_path = nullptr);
/* Path to this runtime's own titania ELF binary (implemented in src/unixlib.cpp): "/proc/self/exe" when not
 * running under a static "*-preloader", else this architecture's canonical titania binary (falling back to
 * wine64/wine or "/proc/self/exe"). Cached once per process; safe for prefix stamps and self-symbolization. */
const char *tt_runtime_binary_path(void);
