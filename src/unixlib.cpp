/*
 * Host for Wine/Proton unix libraries: the Linux half (x86_64-unix/foo.so) of a split PE+Linux DLL
 * such as Proton's lsteamclient (Steam client bridge), vrclient or wineopenxr (Proton's amd_ags_x64 is one too;
 * Titania serves AGS with its own builtin, src/amd_ags.cpp).
 *
 *   PE side   winecrt0's __wine_init_unix_call finds ntdll's "__wine_unix_call_dispatcher" data export
 *             and asks NtQueryVirtualMemory(MemoryWineLoadUnixLib = 1000) for the library handle
 *             (also MemoryWineLoadUnixLibByName = 1002 and MemoryWineUnloadUnixLib = 1004).
 *             The handle is the address of the library's __wine_unix_call_funcs table; a call
 *             runs funcs[code](args) directly on the calling thread (Titania has no separate unix
 *             stack or syscall frame to switch to).
 *   Library   x86_64-windows/foo.dll -> x86_64-unix/foo.so next to it, for an anti-cheat runtime's bridge
 *             (src/anticheat.cpp) foo.so in the DLL's own directory, else the unix directories of
 *             an installed Proton, Titania's own lsteamclient (src/proton.cpp) or TITANIA_WINE_DLLS. The loader
 *             takes an lsteamclient.dll only with its own .so beside it, so the halves never come from
 *             different builds. The .so needs "ntdll.so": Titania's own empty ntdll.so
 *             (built next to the titania binary, soname ntdll.so) is loaded first so the dependency
 *             is satisfied, and the functions Wine's unix ntdll provides are exported by the titania
 *             executable itself (src/unixlib.dynlist). Wine compiles unix libraries with
 *             WINE_UNIX_LIB, where WINAPI/__cdecl mean the Linux calling convention, so these
 *             exports are Linux-ABI wrappers that forward to Titania's implementations. Foreign
 *             threads of the library get a TEB on their first call.
 *   Callbacks KeUserModeCallback runs PEB->KernelCallbackTable[id]; the callback returns through
 *             NtCallbackReturn, whose result buffer is copied before the callback's stack goes away.
 * Both architectures: a 32-bit Titania process is a 32-bit Linux process and loads i386 libraries
 * (i386-unix/foo.so, the 32-bit anti-cheat bridge). The 64-bit .so files of a WoW64 Proton cannot be
 * loaded into it: dlopen refuses them and the call reports STATUS_DLL_NOT_FOUND, as do the WoW64
 * classes (1001, 1003), which have no meaning here.
 */
#include "stack_room.h"
#include "titania.h"
#include "ntdll_bridge.h"
#include "nt_due.h"
#include "seh_diag.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/guest_copy.h"
#include "util/guest_probe.h"
#include "util/host_name.h"
#include "util/keep_errno.h"
#include "util/runtime_exe.h"
#include "util/readlink_str.h"
#include "util/try_alloc.h"
#include "module_lookup.h"
#include "util/unwind_undo.h"
#include "util/wine_frame.h"
#include <dirent.h>
#include <dlfcn.h>
#include <errno.h>
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <string.h>
#include <setjmp.h>
#include <signal.h>
#include <stdarg.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>
#include <memory>
#include <mutex>
#include <new>
#include <string>
#include <climits>
#include <vector>

std::vector<std::string> tt_proton_wine_dirs(void);   /* proton.cpp */
bool tt_anticheat_is_bridge(const char *unix_path);   /* anticheat.cpp */
bool tt_anticheat_eos_game(void);                     /* anticheat.cpp */

namespace {

constexpr NTSTATUS ST_SUCCESS = 0, ST_DLL_NOT_FOUND = (NTSTATUS)0xC0000135, ST_INVALID_INFO_CLASS = (NTSTATUS)0xC0000003,
    ST_INFO_LENGTH_MISMATCH = (NTSTATUS)0xC0000004, ST_INVALID_PARAMETER = (NTSTATUS)0xC000000D, ST_NOT_IMPLEMENTED = (NTSTATUS)0xC0000002,
    ST_NO_CALLBACK_ACTIVE = (NTSTATUS)0xC0000258, ST_NO_MEMORY = (NTSTATUS)0xC0000017, ST_ACCESS_VIOLATION = (NTSTATUS)0xC0000005;

typedef NTSTATUS (*unixlib_entry_t)(void *args);   /* Linux ABI */
struct unixlib { std::string path; void *so; const unixlib_entry_t *funcs; };
pthread_mutex_t libs_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<unixlib> libs;
/* Lock-free fast set of loaded unixlib tables (appended under libs_lock; unixlibs never unload). */
constexpr size_t VALID_TABLES_CAP = 64;
const unixlib_entry_t *valid_tables[VALID_TABLES_CAP];
size_t valid_tables_n;

bool is_valid_unixlib_table(const unixlib_entry_t *t)
{
    size_t n = __atomic_load_n(&valid_tables_n, __ATOMIC_ACQUIRE);
    size_t lim = n < VALID_TABLES_CAP ? n : VALID_TABLES_CAP;
    for (size_t i = 0; i < lim; i++) if (valid_tables[i] == t) return true;
    if (n <= VALID_TABLES_CAP) return false;
    tt::ScopedLock l(libs_lock);
    for (const auto &lib : libs) if (lib.funcs == t) return true;
    return false;
}

bool try_str_append2(std::string &out, const char *a, size_t alen, const char *b, size_t blen)
{
    size_t tot = 0;
    if (!tt::checked_add(alen, blen, &tot) || !tt::try_str_reserve(out, tot)) return false;
    out.assign(a, alen);
    out.append(b, blen);
    return true;
}
bool try_str_append3(std::string &out, const char *a, size_t alen, const char *b, size_t blen, const char *c, size_t clen)
{
    size_t ab = 0, tot = 0;
    if (!tt::checked_add(alen, blen, &ab) || !tt::checked_add(ab, clen, &tot) || !tt::try_str_reserve(out, tot)) return false;
    out.assign(a, alen);
    out.append(b, blen);
    out.append(c, clen);
    return true;
}
bool try_dir_of(const std::string &p, std::string &out)
{
    size_t s = p.find_last_of('/');
    if (s == std::string::npos) {
        if (!tt::try_str_reserve(out, 1)) return false;
        out.assign(".", 1);
        return true;
    }
    if (!tt::try_str_reserve(out, s)) return false;
    out.assign(p.data(), s);
    return true;
}
bool exists(const std::string &p) { struct stat st; return !stat(p.c_str(), &st) && S_ISREG(st.st_mode); }
std::string dir_of(const std::string &p) { std::string r; (void)try_dir_of(p, r); return r; }

/* The directory of this architecture's titania binary: our ntdll.so lives there. Usually that of /proc/self/exe; but
 * the 64-bit runtime also runs as the 32-bit directory's wine64-preloader (a hard link, or a copy where the tool
 * directory was copied without links: a 32-bit EOS bootstrapper starts its 64-bit game as "<its directory>/wine64-preloader",
 * docs/ANTICHEAT.md), where ntdll.so is the 32-bit one (bug: no unix library loaded in that game, "wrong ELF class").
 * So the directory is the one whose "titania" is this file; else (a copy) the first whose ntdll.so is of this
 * runtime's ELF class (review 207 M1). The 32-bit runtime runs only from its own directory. */
static bool elf_class_ok(const std::string &p)
{
    unsigned char id[EI_NIDENT];
    int fd;
    do { fd = open(p.c_str(), O_RDONLY | O_NONBLOCK | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    struct stat st;
    bool ok = !fstat(fd, &st) && S_ISREG(st.st_mode);
    if (ok) {
        ssize_t n;
        do { n = read(fd, id, sizeof id); } while (n < 0 && errno == EINTR);
        ok = n == (ssize_t)sizeof id && !memcmp(id, ELFMAG, SELFMAG) && id[EI_CLASS] == (TT_64 ? ELFCLASS64 : ELFCLASS32);
    }
    close(fd);
    return ok;
}
static std::string ntdll_shim_path(const std::string &dir)
{
    std::string tmp;
    if (TT_64) {
        for (const char *sub : { "/lib/wine/x86_64-unix/ntdll.so", "/wine/x86_64-unix/ntdll.so" }) {
            if (try_str_append2(tmp, dir.data(), dir.size(), sub, strlen(sub)) && elf_class_ok(tmp))
                return tmp;
        }
    }
    const char *arch_sub = TT_64 ? "/x86_64-unix/ntdll.so" : "/i386-unix/ntdll.so";
    if (try_str_append2(tmp, dir.data(), dir.size(), arch_sub, strlen(arch_sub)) && elf_class_ok(tmp))
        return tmp;
    if (!try_str_append2(tmp, dir.data(), dir.size(), "/ntdll.so", sizeof("/ntdll.so") - 1)) tmp.clear();
    return tmp;
}
static bool ntdll_class_ok(const std::string &d) { std::string s = ntdll_shim_path(d); return !s.empty() && elf_class_ok(s); }
} // namespace
std::string tt_runtime_dir()
{
    tt::KeepErrno ke;
    std::string self;
    if (!tt_readlink_str("/proc/self/exe", self)) return "";
    size_t slash = self.rfind('/');
    std::string dir;
    if (slash == std::string::npos) {
        if (!tt::try_str_reserve(dir, 1)) return "";
        dir.assign(".", 1);
    } else {
        if (!tt::try_str_reserve(dir, slash)) return "";
        dir.assign(self.data(), slash);
    }
    if (!TT_64) return dir;
    size_t bpos = dir.find_last_of('/');
    const char *bptr = dir.data() + (bpos == std::string::npos ? 0 : bpos + 1);
    size_t blen = dir.size() - (bpos == std::string::npos ? 0 : bpos + 1);
    std::string cands[3];
    if (tt::try_str_reserve(cands[0], dir.size())) cands[0].assign(dir);
    (void)try_str_append2(cands[1], dir.data(), dir.size(), "/../x86_64", sizeof("/../x86_64") - 1);
    if (blen >= 7 && !memcmp(bptr, "build32", 7))
        (void)try_str_append3(cands[2], dir.data(), dir.size(), "/../build", sizeof("/../build") - 1, bptr + 7, blen - 7);   /* build32 -> build, build32-asan -> build-asan */
    struct stat me, ldr, st;
    bool have_me = !stat("/proc/self/exe", &me);
    std::string ldr_path;
    bool have_ldr = try_str_append2(ldr_path, dir.data(), dir.size(), "/wine64", sizeof("/wine64") - 1) && !stat(ldr_path.c_str(), &ldr);
    if (have_me || have_ldr)
        for (auto &d : cands) {
            std::string tp;
            if (!d.empty() && try_str_append2(tp, d.data(), d.size(), "/titania", sizeof("/titania") - 1) && !stat(tp.c_str(), &st) &&
                ((have_me && st.st_dev == me.st_dev && st.st_ino == me.st_ino) ||
                 (have_ldr && st.st_dev == ldr.st_dev && st.st_ino == ldr.st_ino)))
                return d;
        }
    for (auto &d : cands)
        if (!d.empty() && ntdll_class_ok(d)) return d;
    return dir;
}
const char *tt_runtime_binary_path(void)
{
    static const std::string path = []() -> std::string {
        std::string self;
        if (!tt_exe_link_path("/proc/self/exe", self)) return "/proc/self/exe";
        size_t sl = self.rfind('/');
        const char *base = sl != std::string::npos ? self.c_str() + sl + 1 : self.c_str();
        const size_t blen = strlen(base);
        constexpr size_t plen = sizeof("-preloader") - 1;
        if (blen < plen || strcmp(base + blen - plen, "-preloader")) return "/proc/self/exe";
        auto resolve = [](const std::string &cand) -> std::string {
            if (!elf_class_ok(cand)) return "";
            char *rp = realpath(cand.c_str(), nullptr);
            if (!rp) return cand;
            std::string out(rp);
            free(rp);
            return out;
        };
        std::string rtd = tt_runtime_dir();
        if (!rtd.empty()) {
            std::string p = resolve(rtd + "/titania");
            if (!p.empty()) return p;
        }
        std::string p = resolve(dir_of(self) + (TT_64 ? "/wine64" : "/wine"));
        if (!p.empty()) return p;
        return "/proc/self/exe";
    }();
    return path.c_str();
}
#ifdef __x86_64__
extern "C" char tt_syscall_fast_dispatch[];
extern void tt_syscall_update_dispatcher(void *fn);
extern void tt_syscall_get_dispatch_tables(void *const **, uint32_t *, void *const **, uint32_t *, void **, void *const **, void *const **);
extern void tt_syscall_set_wine_sdt(void *sdt);
extern bool tt_win32u_sdt_registered(void);
#endif
#ifdef __x86_64__
static const uint8_t ntdll_unixlib_sentinel = 0;
static NTSTATUS WINAPI unix_call_dispatcher(UINT64 handle, unsigned int code, void *args);
static void *dispatcher_ptr = (void *)unix_call_dispatcher;                   /* ntdll!__wine_unix_call_dispatcher */
static void *syscall_dispatcher_ptr = (void *)tt_syscall_fast_dispatch;       /* ntdll!__wine_syscall_dispatcher */
static UINT64 unixlib_handle_val = (UINT64)(uintptr_t)&ntdll_unixlib_sentinel; /* ntdll!__wine_unixlib_handle */
#else
static NTSTATUS WINAPI wine_syscall_dispatcher_stub(void) { return ST_NOT_IMPLEMENTED; }
#endif
extern "C" NTSTATUS tt_ntdll_unix_call(unsigned int code, void *args);
extern "C" {
__attribute__((visibility("hidden"))) uintptr_t tt_ntdll_so_rx_lo;
__attribute__((visibility("hidden"))) uintptr_t tt_ntdll_so_rx_hi;
}
namespace {
using ntdll_mmap_fn = void *(*)(void *, size_t, int, int, int, off_t);
using ntdll_mprotect_fn = int (*)(void *, size_t, int);
using ntdll_munmap_fn = int (*)(void *, size_t);
using ntdll_sigprocmask_fn = int (*)(int, const sigset_t *, sigset_t *);
using ntdll_sigaltstack_fn = int (*)(const stack_t *, stack_t *);
using ntdll_prctl_fn = int (*)(int, unsigned long, unsigned long, unsigned long, unsigned long);
using ntdll_arch_prctl_fn = long (*)(int, unsigned long);
using ntdll_rt_sigaction_fn = long (*)(int, const void *, void *, size_t);
using ntdll_sigaction_fn = int (*)(int, const struct sigaction *, struct sigaction *);
using ntdll_set_sigsys_fn = void (*)(void *);
using ntdll_set_sig_fn = void (*)(int, void *);
using ntdll_get_counters_fn = void (*)(uint64_t[4]);
static constexpr int NTDLL_DLOPEN_FLAGS = RTLD_NOW;
int shim_state;                      /* 0 untried, 1 ok, -1 failed (under libs_lock) */
void *shim_handle;                   /* dlopen handle for ntdll.so (under libs_lock) */
struct ntdll_gotplt_entry { uintptr_t slot_addr; void *init_val; void *def_val; };
std::vector<ntdll_gotplt_entry> ntdll_gotplt_snap;
const ntdll_gotplt_entry *ntdll_gotplt_ptr;
size_t ntdll_gotplt_n;
char ntdll_so_path[PATH_MAX];
uintptr_t ntdll_so_base;
uintptr_t ntdll_r_brk_addr;
uint64_t ntdll_dlopen_ns;
uintptr_t ntdll_so_hdr_hi;
uintptr_t ntdll_so_ro_lo, ntdll_so_ro_hi;
uintptr_t ntdll_so_relro_lo, ntdll_so_relro_hi;
uintptr_t ntdll_so_text_lo, ntdll_so_text_hi;
uintptr_t ntdll_so_data_lo, ntdll_so_data_hi;
uintptr_t ntdll_so_rx_foff;
size_t ntdll_so_rx_fsz;
void *ntdll_libc_mmap_addr;
void *ntdll_libc_mprot_addr;
#ifdef __x86_64__
using ntdll_set_eos_map_req_fn = void (*)(struct tt_eos_map_req *);
ntdll_set_eos_map_req_fn shim_set_eos_map_req_fn;
using ntdll_eos_map_image_fn = uint32_t (*)(struct tt_eos_map_req *);
ntdll_eos_map_image_fn shim_eos_map_image_fn;
using ntdll_wp_arm_ext_fn = void (*)(struct tt_eos_map_req *, int8_t, uintptr_t, uintptr_t);
ntdll_wp_arm_ext_fn shim_wp_arm_ext_fn;
using ntdll_wp_disarm_ext_fn = void (*)(struct tt_eos_map_req *);
ntdll_wp_disarm_ext_fn shim_wp_disarm_ext_fn;
struct ntdll_sdt0_snap_t {
    void *sdt;
    void *const *st;
    const uint8_t *at;
    uintptr_t lim;
    std::vector<void *> entries;
} ntdll_sdt0_snap;
size_t ntdll_sdt0_snap_n;
#endif
ntdll_mmap_fn shim_mmap_fn;          /* __tt_ntdll_mmap resolved from shim_handle */
ntdll_mprotect_fn shim_mprotect_fn;  /* __tt_ntdll_mprotect resolved from shim_handle */
ntdll_munmap_fn shim_munmap_fn;      /* __tt_ntdll_munmap resolved from shim_handle */
ntdll_sigprocmask_fn shim_sigprocmask_fn; /* __tt_ntdll_sigprocmask resolved from shim_handle */
ntdll_sigaltstack_fn shim_sigaltstack_fn; /* __tt_ntdll_sigaltstack resolved from shim_handle */
ntdll_prctl_fn shim_prctl_fn;        /* __tt_ntdll_prctl resolved from shim_handle */
ntdll_arch_prctl_fn shim_arch_prctl_fn; /* __tt_ntdll_arch_prctl resolved from shim_handle */
ntdll_rt_sigaction_fn shim_rt_sigaction_fn; /* __tt_ntdll_rt_sigaction resolved from shim_handle */
ntdll_sigaction_fn shim_sigaction_fn;   /* __tt_ntdll_sigaction resolved from shim_handle */
ntdll_set_sigsys_fn shim_set_sigsys_fn; /* __tt_set_sigsys_handler resolved from shim_handle */
ntdll_set_sig_fn shim_set_sig_fn;    /* __tt_set_sig_handler resolved from shim_handle */
ntdll_get_counters_fn shim_get_counters_fn; /* __tt_ntdll_get_counters resolved from shim_handle */
void *shim_sig_trampolines[8];       /* 0:sys 1:fault 2:trap 3:int 4:usr1 5:quit 6:fpe 7:abrt inside ntdll.so */
void *shim_syscall_dispatcher;       /* __wine_syscall_dispatcher inside ntdll.so */
#ifdef __x86_64__
using ntdll_reg_w32_sdt_fn = void (*)(void);
ntdll_reg_w32_sdt_fn shim_reg_w32_sdt_fn; /* __tt_register_win32u_sdt inside ntdll.so */
void *shim_unix_call_dispatcher;     /* __wine_unix_call_dispatcher inside ntdll.so */
void *shim_unix_call_funcs;          /* __wine_unix_call_funcs inside ntdll.so */
void *shim_ucall_sites[3];           /* 0:call_site 1:call_ret 2:fallback inside ntdll.so */
static void unixlib_ensure_teb(void)
{
    if (__builtin_expect(!tt_thread_has_teb(), 0)) {
        if (!tt_anticheat_eos_game() || gettid() != getpid()) tt_ensure_thread();
    }
}
#endif
uint64_t g_ucall_disp_0xd_hits;
void record_shim(void *h)
{
    shim_handle = h;
    tt_ntdll_bridge br = {};
    br.size = sizeof br;
    if (auto wine_main = (void (*)(int, char **, char **))dlsym(h, "__wine_main"))
        wine_main(TT_NTDLL_BRIDGE_MAGIC, (char **)(void *)&br, (char **)TT_NTDLL_BRIDGE_MAGIC2);
    auto fn = br.ok ? br.nt_mmap : nullptr;
    /* Publish ntdll.so RX bounds and .got.plt snapshot BEFORE publishing wrapper pointers so
     * concurrent threads calling sigaction/sigprocmask via ntdll.so always see tt_ntdll_so_rx_lo. */
    if (fn) {
        Dl_info di = {};
        if (dladdr((const void *)fn, &di) && di.dli_fbase) {
            struct phdr_scan {
                uintptr_t fbase, hdr_hi, rx_lo, rx_hi, rx_foff, ro_lo, ro_hi, relro_lo, relro_hi, rw_lo, rw_hi, r_brk;
                size_t rx_fsz;
                char path[PATH_MAX];
                uintptr_t jmprel, symtab, strtab;
                size_t pltrelsz;
                ElfW(Sxword) pltrel;
                uintptr_t libc_base, libc_rx_lo, libc_rx_hi;
                const ElfW(Sym) *libc_syms;
                const char *libc_strtab;
                const uint32_t *libc_gnu;
                const uint16_t *libc_versym;
            } sc = {};
            sc.fbase = (uintptr_t)di.dli_fbase;
            ntdll_gotplt_snap.clear();
            dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
                auto *s = (phdr_scan *)data;
                auto fix_ptr = [&](uintptr_t p) -> uintptr_t {
                    return (p && p < (uintptr_t)info->dlpi_addr) ? (uintptr_t)info->dlpi_addr + p : p;
                };
                if ((uintptr_t)info->dlpi_addr == s->fbase) {
                    if (info->dlpi_name && info->dlpi_name[0])
                        snprintf(s->path, sizeof s->path, "%s", info->dlpi_name);
                    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
                        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X)) {
                            uintptr_t lo = (uintptr_t)(info->dlpi_addr + ph.p_vaddr);
                            uintptr_t hi = lo + (uintptr_t)ph.p_memsz;
                            if (!s->rx_lo || lo < s->rx_lo) {
                                s->rx_lo = lo;
                                s->rx_foff = (uintptr_t)ph.p_offset;
                                s->rx_fsz = (size_t)ph.p_filesz;
                            }
                            if (hi > s->rx_hi) s->rx_hi = hi;
                        } else if (ph.p_type == PT_LOAD && !(ph.p_flags & (PF_X | PF_W)) && (ph.p_flags & PF_R)) {
                            uintptr_t lo = (uintptr_t)(info->dlpi_addr + ph.p_vaddr) & ~(uintptr_t)0xFFFu;
                            uintptr_t hi = ((uintptr_t)(info->dlpi_addr + ph.p_vaddr + ph.p_memsz) + 0xFFFu) & ~(uintptr_t)0xFFFu;
                            if (ph.p_vaddr == 0) {
                                if (hi > s->hdr_hi) s->hdr_hi = hi;
                            } else if (hi > lo && !s->ro_lo) {
                                s->ro_lo = lo;
                                s->ro_hi = hi;
                            }
                        } else if (ph.p_type == PT_LOAD && (ph.p_flags & (PF_R | PF_W)) == (PF_R | PF_W)) {
                            uintptr_t lo = (uintptr_t)(info->dlpi_addr + ph.p_vaddr) & ~(uintptr_t)0xFFFu;
                            uintptr_t hi = ((uintptr_t)(info->dlpi_addr + ph.p_vaddr + ph.p_memsz) + 0xFFFu) & ~(uintptr_t)0xFFFu;
                            if (!s->rw_lo || lo < s->rw_lo) s->rw_lo = lo;
                            if (hi > s->rw_hi) s->rw_hi = hi;
                        } else if (ph.p_type == PT_GNU_RELRO) {
                            /* Truncate end to page boundary matching ld.so _dl_protect_relro so trailing RW .got.plt/.data is never included. */
                            uintptr_t lo = (uintptr_t)(info->dlpi_addr + ph.p_vaddr) & ~(uintptr_t)0xFFFu;
                            uintptr_t hi = (uintptr_t)(info->dlpi_addr + ph.p_vaddr + ph.p_memsz) & ~(uintptr_t)0xFFFu;
                            if (hi > lo && !s->relro_lo) {
                                s->relro_lo = lo;
                                s->relro_hi = hi;
                            }
                        } else if (ph.p_type == PT_DYNAMIC) {
                            const ElfW(Dyn) *dyn = (const ElfW(Dyn) *)(uintptr_t)(info->dlpi_addr + ph.p_vaddr);
                            for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
                                if (d->d_tag == DT_JMPREL) s->jmprel = fix_ptr((uintptr_t)d->d_un.d_ptr);
                                else if (d->d_tag == DT_PLTRELSZ) s->pltrelsz = (size_t)d->d_un.d_val;
                                else if (d->d_tag == DT_PLTREL) s->pltrel = (ElfW(Sxword))d->d_un.d_val;
                                else if (d->d_tag == DT_SYMTAB) s->symtab = fix_ptr((uintptr_t)d->d_un.d_ptr);
                                else if (d->d_tag == DT_STRTAB) s->strtab = fix_ptr((uintptr_t)d->d_un.d_ptr);
                            }
                        }
                    }
                    return 0;
                }
                if ((!info->dlpi_name || !info->dlpi_name[0]) && !s->r_brk) {
                    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
                        if (ph.p_type == PT_DYNAMIC) {
                            const ElfW(Dyn) *dyn = (const ElfW(Dyn) *)(uintptr_t)(info->dlpi_addr + ph.p_vaddr);
                            for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
                                if (d->d_tag == DT_DEBUG && d->d_un.d_ptr) {
                                    struct r_debug rd = {};
                                    if (tt_peek_copy(&rd, (const void *)(uintptr_t)d->d_un.d_ptr, sizeof rd) && rd.r_brk)
                                        s->r_brk = (uintptr_t)rd.r_brk;
                                    break;
                                }
                            }
                            break;
                        }
                    }
                    return 0;
                }
                const char *nm = info->dlpi_name ? info->dlpi_name : "";
                const char *bn = strrchr(nm, '/');
                bn = bn ? bn + 1 : nm;
                if (!s->libc_gnu && !strncmp(bn, "libc.so", 7)) {
                    s->libc_base = (uintptr_t)info->dlpi_addr;
                    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
                        if (ph.p_type == PT_LOAD && (ph.p_flags & PF_X)) {
                            uintptr_t lo = (uintptr_t)(info->dlpi_addr + ph.p_vaddr);
                            uintptr_t hi = lo + (uintptr_t)ph.p_memsz;
                            if (!s->libc_rx_lo || lo < s->libc_rx_lo) s->libc_rx_lo = lo;
                            if (hi > s->libc_rx_hi) s->libc_rx_hi = hi;
                        } else if (ph.p_type == PT_DYNAMIC) {
                            const ElfW(Dyn) *dyn = (const ElfW(Dyn) *)(uintptr_t)(info->dlpi_addr + ph.p_vaddr);
                            for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
                                if (d->d_tag == DT_SYMTAB) s->libc_syms = (const ElfW(Sym) *)fix_ptr((uintptr_t)d->d_un.d_ptr);
                                else if (d->d_tag == DT_STRTAB) s->libc_strtab = (const char *)fix_ptr((uintptr_t)d->d_un.d_ptr);
                                else if (d->d_tag == DT_GNU_HASH) s->libc_gnu = (const uint32_t *)fix_ptr((uintptr_t)d->d_un.d_ptr);
                                else if (d->d_tag == DT_VERSYM) s->libc_versym = (const uint16_t *)fix_ptr((uintptr_t)d->d_un.d_ptr);
                            }
                        }
                    }
                }
                return 0;
            }, &sc);
            auto find_libc_sym = [&](const char *name) -> void * {
                if (!name || !*name || !sc.libc_syms || !sc.libc_strtab || !sc.libc_gnu || !sc.libc_gnu[0]) return nullptr;
                uint32_t nbuckets = sc.libc_gnu[0], symoffset = sc.libc_gnu[1], bloom_size = sc.libc_gnu[2];
                const uint32_t *buckets = (const uint32_t *)((const ElfW(Addr) *)(sc.libc_gnu + 4) + bloom_size);
                const uint32_t *chain = buckets + nbuckets;
                uint32_t hash = 5381u;
                for (const unsigned char *p = (const unsigned char *)name; *p; p++) hash = (hash << 5) + hash + *p;
                uint32_t k = buckets[hash % nbuckets];
                if (k < symoffset) return nullptr;
                for (uint32_t guard = 0; guard < 0x100000u; k++, guard++) {
                    uint32_t ch = chain[k - symoffset];
                    if ((ch | 1u) == (hash | 1u)) {
                        const ElfW(Sym) *sym = &sc.libc_syms[k];
                        if (sym->st_shndx != SHN_UNDEF && !strcmp(sc.libc_strtab + sym->st_name, name) &&
                            (!sc.libc_versym || !(sc.libc_versym[k] & 0x8000u))) {
#ifdef __x86_64__
                            unsigned stt = ELF64_ST_TYPE(sym->st_info);
#else
                            unsigned stt = ELF32_ST_TYPE(sym->st_info);
#endif
                            if (stt == STT_FUNC && sym->st_value)
                                return (void *)(sc.libc_base + sym->st_value);
                            if (stt == STT_GNU_IFUNC && sym->st_value) {
                                uintptr_t res = sc.libc_base + sym->st_value;
                                if (res >= sc.libc_rx_lo && res < sc.libc_rx_hi)
                                    return ((void *(*)(void))res)();
                            }
                            return nullptr;
                        }
                    }
                    if (ch & 1u) break;
                }
                return nullptr;
            };
            uintptr_t min_gotplt_pg = 0, max_gotplt_hi = 0;
            if (sc.jmprel && sc.pltrelsz && sc.symtab && sc.strtab) {
                const ElfW(Sym) *syms = (const ElfW(Sym) *)sc.symtab;
                const char *strs = (const char *)sc.strtab;
                size_t esz = (sc.pltrel == DT_REL) ? sizeof(ElfW(Rel)) : sizeof(ElfW(Rela));
                size_t n = sc.pltrelsz / esz;
                for (size_t k = 0; k < n; k++) {
                    uintptr_t roff = 0;
                    unsigned long rsym = 0;
                    if (sc.pltrel == DT_REL) {
                        const ElfW(Rel) *r = (const ElfW(Rel) *)(sc.jmprel + k * esz);
                        roff = (uintptr_t)r->r_offset;
#ifdef __x86_64__
                        rsym = (unsigned long)ELF64_R_SYM(r->r_info);
#else
                        rsym = (unsigned long)ELF32_R_SYM(r->r_info);
#endif
                    } else {
                        const ElfW(Rela) *r = (const ElfW(Rela) *)(sc.jmprel + k * esz);
                        roff = (uintptr_t)r->r_offset;
#ifdef __x86_64__
                        rsym = (unsigned long)ELF64_R_SYM(r->r_info);
#else
                        rsym = (unsigned long)ELF32_R_SYM(r->r_info);
#endif
                    }
                    uintptr_t slot_a = sc.fbase + roff;
                    uintptr_t slot_pg = slot_a & ~(uintptr_t)0xFFFu;
                    uintptr_t slot_hi = (slot_a + sizeof(void *) + 0xFFFu) & ~(uintptr_t)0xFFFu;
                    if (!min_gotplt_pg || slot_pg < min_gotplt_pg) min_gotplt_pg = slot_pg;
                    if (slot_hi > max_gotplt_hi) max_gotplt_hi = slot_hi;
                    void *init_v = nullptr;
                    if (!tt_peek_copy(&init_v, (const void *)slot_a, sizeof init_v)) continue;
                    const char *nm = strs + syms[rsym].st_name;
                    void *def_v = find_libc_sym(nm);
                    if (def_v) {
                        if (!strcmp(nm, "mmap")) __atomic_store_n(&ntdll_libc_mmap_addr, def_v, __ATOMIC_RELEASE);
                        else if (!strcmp(nm, "mprotect")) __atomic_store_n(&ntdll_libc_mprot_addr, def_v, __ATOMIC_RELEASE);
                    }
                    if (!strcmp(nm, "sigaction") || !strcmp(nm, "sigprocmask") || !strcmp(nm, "__errno_location")) {
                        void *self_v = dlsym(RTLD_DEFAULT, nm);
                        if (self_v && tt_code_is_titania(self_v)) def_v = self_v;
                    }
                    if (tt::try_vec_grow(ntdll_gotplt_snap, ntdll_gotplt_snap.size() + 1))
                        ntdll_gotplt_snap.push_back({ slot_a, init_v, def_v });
                }
            }
            if (!sc.r_brk) {
                struct r_debug rd = {};
                if (tt_peek_copy(&rd, &_r_debug, sizeof rd) && rd.r_brk) sc.r_brk = (uintptr_t)rd.r_brk;
            }
            if (sc.r_brk) __atomic_store_n(&ntdll_r_brk_addr, sc.r_brk, __ATOMIC_RELEASE);
            if (!__atomic_load_n(&ntdll_libc_mmap_addr, __ATOMIC_ACQUIRE))
                __atomic_store_n(&ntdll_libc_mmap_addr, find_libc_sym("mmap"), __ATOMIC_RELEASE);
            if (!__atomic_load_n(&ntdll_libc_mprot_addr, __ATOMIC_ACQUIRE))
                __atomic_store_n(&ntdll_libc_mprot_addr, find_libc_sym("mprotect"), __ATOMIC_RELEASE);
            if (sc.path[0]) snprintf(ntdll_so_path, sizeof ntdll_so_path, "%s", sc.path);
            __atomic_store_n(&ntdll_so_base, sc.fbase, __ATOMIC_RELEASE);
            if (sc.hdr_hi > sc.fbase) {
                uintptr_t h_hi = sc.hdr_hi;
                if (sc.rx_lo && h_hi > (sc.rx_lo & ~(uintptr_t)0xFFFu))
                    h_hi = sc.rx_lo & ~(uintptr_t)0xFFFu;
                if (h_hi > sc.fbase)
                    __atomic_store_n(&ntdll_so_hdr_hi, h_hi, __ATOMIC_RELEASE);
            }
            ntdll_so_rx_foff = sc.rx_foff;
            ntdll_so_rx_fsz = sc.rx_fsz;
            if (sc.rx_lo && sc.rx_hi > sc.rx_lo) {
                __atomic_store_n(&::tt_ntdll_so_rx_hi, sc.rx_hi, __ATOMIC_RELAXED);
                __atomic_store_n(&::tt_ntdll_so_rx_lo, sc.rx_lo, __ATOMIC_RELEASE);
            }
            if (sc.ro_lo && sc.ro_hi > sc.ro_lo && (!sc.rx_hi || sc.ro_lo >= sc.rx_hi)) {
                __atomic_store_n(&ntdll_so_ro_hi, sc.ro_hi, __ATOMIC_RELAXED);
                __atomic_store_n(&ntdll_so_ro_lo, sc.ro_lo, __ATOMIC_RELEASE);
            }
            if (sc.relro_lo && sc.relro_hi > sc.relro_lo) {
                uintptr_t r_hi = sc.relro_hi;
                if (min_gotplt_pg && r_hi > min_gotplt_pg) r_hi = min_gotplt_pg;
                if ((!sc.rx_hi || sc.relro_lo >= sc.rx_hi) &&
                    (!sc.ro_hi || sc.relro_lo >= sc.ro_hi) &&
                    r_hi > sc.relro_lo) {
                    __atomic_store_n(&ntdll_so_relro_hi, r_hi, __ATOMIC_RELAXED);
                    __atomic_store_n(&ntdll_so_relro_lo, sc.relro_lo, __ATOMIC_RELEASE);
                }
            }
#ifdef __x86_64__
            if (br.ok && br.get_wp_ctl_bounds) {
                uintptr_t wpb[4] = {};
                br.get_wp_ctl_bounds(wpb);
                uintptr_t rx_pg0 = sc.rx_lo & ~(uintptr_t)0xFFFu;
                uintptr_t tx_lo = rx_pg0 + 0x1000u; /* skip page 0 (.init + .plt) */
                uintptr_t tx_hi = wpb[0] & ~(uintptr_t)0xFFFu;
                uintptr_t rx_end = (sc.rx_hi + 0xFFFu) & ~(uintptr_t)0xFFFu;
                if (tx_hi > rx_end) tx_hi = rx_end;
                if (rx_pg0 && tx_hi > tx_lo && (wpb[1] > wpb[0])) {
                    __atomic_store_n(&ntdll_so_text_hi, tx_hi, __ATOMIC_RELAXED);
                    __atomic_store_n(&ntdll_so_text_lo, tx_lo, __ATOMIC_RELEASE);
                }
                uintptr_t da_lo = max_gotplt_hi ? max_gotplt_hi : sc.relro_hi;
                if (sc.rw_lo && da_lo < sc.rw_lo) da_lo = sc.rw_lo;
                uintptr_t da_hi = wpb[2] & ~(uintptr_t)0xFFFu;
                if (sc.rw_hi && da_hi > sc.rw_hi) da_hi = sc.rw_hi;
                if (da_lo && da_hi > da_lo && (wpb[3] > wpb[2])) {
                    __atomic_store_n(&ntdll_so_data_hi, da_hi, __ATOMIC_RELAXED);
                    __atomic_store_n(&ntdll_so_data_lo, da_lo, __ATOMIC_RELEASE);
                }
            }
#endif
            if (!ntdll_gotplt_snap.empty()) {
                __atomic_store_n(&ntdll_gotplt_ptr, ntdll_gotplt_snap.data(), __ATOMIC_RELAXED);
                __atomic_store_n(&ntdll_gotplt_n, ntdll_gotplt_snap.size(), __ATOMIC_RELEASE);
            }
        }
    }
    __atomic_store_n(&shim_mmap_fn, fn, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_mprotect_fn, br.ok ? br.nt_mprotect : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_munmap_fn, br.ok ? br.nt_munmap : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_sigprocmask_fn, br.ok ? br.nt_sigprocmask : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_sigaltstack_fn, br.ok ? br.nt_sigaltstack : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_prctl_fn, br.ok ? br.nt_prctl : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_sigaction_fn, br.ok ? br.nt_sigaction : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_get_counters_fn, br.ok ? br.get_counters : nullptr, __ATOMIC_RELEASE);
    if (br.ok && br.set_diag_enabled) br.set_diag_enabled(tt_debug ? 1 : 0);
    if (br.ok && br.set_ntdll_unix_call) br.set_ntdll_unix_call((void *)tt_ntdll_unix_call);
#ifdef __x86_64__
    if (br.ok && br.get_ucall_sites) {
        void *s[3] = {};
        br.get_ucall_sites(s);
        for (int i = 0; i < 3; i++) __atomic_store_n(&shim_ucall_sites[i], s[i], __ATOMIC_RELEASE);
    }
    __atomic_store_n(&shim_arch_prctl_fn, br.ok ? br.nt_arch_prctl : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_rt_sigaction_fn, br.ok ? br.nt_rt_sigaction : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_set_sigsys_fn, br.ok ? br.set_sigsys_handler : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_set_sig_fn, br.ok ? br.set_sig_handler : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_set_eos_map_req_fn, br.ok ? br.set_eos_map_req : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_eos_map_image_fn, br.ok ? br.eos_map_image : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_wp_arm_ext_fn, br.ok ? br.wp_arm_ext : nullptr, __ATOMIC_RELEASE);
    __atomic_store_n(&shim_wp_disarm_ext_fn, br.ok ? br.wp_disarm_ext : nullptr, __ATOMIC_RELEASE);
    for (int i = 0; i < 8; i++)
        __atomic_store_n(&shim_sig_trampolines[i], br.ok ? br.sig_trampolines[i] : nullptr, __ATOMIC_RELEASE);
    if (br.ok && br.init_syscall_tables) {
        void *const *nt_tbl = nullptr, *const *w32_tbl = nullptr, *const *raw_nt = nullptr, *const *raw_w32 = nullptr;
        uint32_t nt_cnt = 0, w32_cnt = 0;
        void *instr_fn = nullptr;
        tt_syscall_get_dispatch_tables(&nt_tbl, &nt_cnt, &w32_tbl, &w32_cnt, &instr_fn, &raw_nt, &raw_w32);
        br.init_syscall_tables(nt_tbl, nt_cnt, w32_tbl, w32_cnt, instr_fn, raw_nt, raw_w32, (void *)unixlib_ensure_teb);
    }
    auto reg_w32 = br.ok ? br.register_win32u_sdt : nullptr;
    __atomic_store_n(&shim_reg_w32_sdt_fn, reg_w32, __ATOMIC_RELEASE);
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (reg_w32 && tt_win32u_sdt_registered()) reg_w32();
    if (br.ok && br.get_syscall_table) {
        if (void *sdt = br.get_syscall_table()) {
            tt_syscall_set_wine_sdt(sdt);
            struct sdt_desc { void *const *st; void *ct; uintptr_t lim; const uint8_t *at; };
            sdt_desc d0 = {};
            if (tt_peek_copy(&d0, sdt, sizeof d0) && d0.st && d0.lim && d0.lim <= 4096u) {
                ntdll_sdt0_snap.entries.clear();
                if (tt::try_vec_grow(ntdll_sdt0_snap.entries, (size_t)d0.lim)) {
                    ntdll_sdt0_snap.entries.resize((size_t)d0.lim, nullptr);
                    if (tt_peek_copy(ntdll_sdt0_snap.entries.data(), d0.st, (size_t)d0.lim * sizeof(void *))) {
                        ntdll_sdt0_snap.sdt = sdt;
                        ntdll_sdt0_snap.st = d0.st;
                        ntdll_sdt0_snap.at = d0.at;
                        ntdll_sdt0_snap.lim = d0.lim;
                        __atomic_store_n(&ntdll_sdt0_snap_n, (size_t)d0.lim, __ATOMIC_RELEASE);
                    }
                }
            }
        }
    }
    if (br.ok && br.set_syscall_dispatcher) {
        br.set_syscall_dispatcher((void *)tt_syscall_fast_dispatch);
        if (void *disp = dlsym(h, "__wine_syscall_dispatcher")) {
            __atomic_store_n(&shim_syscall_dispatcher, disp, __ATOMIC_RELEASE);
            if (tt_anticheat_eos_game()) {
                __atomic_store_n(&syscall_dispatcher_ptr, disp, __ATOMIC_RELEASE);
                tt_syscall_update_dispatcher(disp);
            }
        }
    }
    if (br.ok && br.set_unix_call_dispatcher) {
        br.set_unix_call_dispatcher((void *)unix_call_dispatcher);
        if (void *udisp = dlsym(h, "__wine_unix_call_dispatcher")) {
            __atomic_store_n(&shim_unix_call_dispatcher, udisp, __ATOMIC_RELEASE);
            __atomic_store_n(&dispatcher_ptr, udisp, __ATOMIC_RELEASE);
        }
    }
    if (void *ufuncs = dlsym(h, "__wine_unix_call_funcs")) {
        __atomic_store_n(&shim_unix_call_funcs, ufuncs, __ATOMIC_RELEASE);
        __atomic_store_n(&unixlib_handle_val, (UINT64)(uintptr_t)ufuncs, __ATOMIC_RELEASE);
    }
#endif
    shim_state = 1;
}
void *dlopen_ntdll_timed(const char *path)
{
    if (!tt_debug) return dlopen(path, NTDLL_DLOPEN_FLAGS);
    struct timespec t0{}, t1{};
    int ok0 = (clock_gettime(CLOCK_MONOTONIC, &t0) == 0);
    void *h = dlopen(path, NTDLL_DLOPEN_FLAGS);
    int ok1 = (clock_gettime(CLOCK_MONOTONIC, &t1) == 0);
    if (h && ok0 && ok1) {
        uint64_t n0 = (uint64_t)t0.tv_sec * 1000000000ULL + (uint64_t)t0.tv_nsec;
        uint64_t n1 = (uint64_t)t1.tv_sec * 1000000000ULL + (uint64_t)t1.tv_nsec;
        if (n1 >= n0) __atomic_store_n(&ntdll_dlopen_ns, n1 - n0, __ATOMIC_RELEASE);
    }
    return h;
}
bool load_shim()
{
    if (shim_state) return shim_state > 0;
    std::string dir = tt_runtime_dir();
    if (dir.empty()) return false;
    std::string shim = ntdll_shim_path(dir);
    if (shim.empty()) return false;
    if (void *h = dlopen_ntdll_timed(shim.c_str())) {
        record_shim(h);
    } else {
        shim_state = -1;
        tt_log("unixlib: %s: %s\n", shim.c_str(), dlerror());
    }
    return shim_state > 0;
}
} // namespace
/* Silent ntdll.so preload for EOS games (anticheat.cpp: called in tt_anticheat_name_prepare() after PRCTL #1
 * and before PRCTL #2 / PE DLL mmaps, with an idempotent fallback before PRCTL #3 while %gs is borrowed; no tt_log). */
void tt_unixlib_preload_shim()
{
    tt::KeepErrno ke;
#ifdef __x86_64__
    extern bool tt_eos_wp_active(void);                 /* loader.cpp */
    extern void tt_eos_log_pre_ntso_meta(void);         /* loader.cpp */
    extern void tt_eos_log_post_ntso_meta(void *h);     /* loader.cpp */
    bool wp_diag = tt_eos_wp_active();
    if (wp_diag && __atomic_load_n(&shim_state, __ATOMIC_ACQUIRE) <= 0)
        tt_eos_log_pre_ntso_meta();
    void *loaded_h = nullptr;
#endif
    {
        tt::ScopedLock l(libs_lock);
        if (shim_state <= 0) {
            std::string dir = tt_runtime_dir();
            if (dir.empty()) return;
            std::string shim = ntdll_shim_path(dir);
            if (shim.empty()) return;
            if (void *h = dlopen_ntdll_timed(shim.c_str())) {
                record_shim(h);
#ifdef __x86_64__
                loaded_h = h;
#endif
            }
        }
    }
#ifdef __x86_64__
    if (wp_diag && loaded_h)
        tt_eos_log_post_ntso_meta(loaded_h);
    /* process.cpp preloads ntdll.so before tt_anticheat_name_prepare() sets eos_on;
     * every caller of tt_unixlib_preload_shim() is EOS-only, so publish disp now. */
    if (void *disp = __atomic_load_n(&shim_syscall_dispatcher, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&syscall_dispatcher_ptr, disp, __ATOMIC_RELEASE);
        tt_syscall_update_dispatcher(disp);
    }
#endif
}
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t)
{
    return __atomic_load_n(&shim_mmap_fn, __ATOMIC_ACQUIRE);
}
int (*tt_unixlib_ntdll_mprotect(void))(void *, size_t, int)
{
    return __atomic_load_n(&shim_mprotect_fn, __ATOMIC_ACQUIRE);
}
int (*tt_unixlib_ntdll_munmap(void))(void *, size_t)
{
    return __atomic_load_n(&shim_munmap_fn, __ATOMIC_ACQUIRE);
}
int (*tt_unixlib_ntdll_sigprocmask(void))(int, const sigset_t *, sigset_t *)
{
    return __atomic_load_n(&shim_sigprocmask_fn, __ATOMIC_ACQUIRE);
}
int (*tt_unixlib_ntdll_sigaltstack(void))(const stack_t *, stack_t *)
{
    return __atomic_load_n(&shim_sigaltstack_fn, __ATOMIC_ACQUIRE);
}
int (*tt_unixlib_ntdll_prctl(void))(int, unsigned long, unsigned long, unsigned long, unsigned long)
{
    return __atomic_load_n(&shim_prctl_fn, __ATOMIC_ACQUIRE);
}
long (*tt_unixlib_ntdll_arch_prctl(void))(int, unsigned long)
{
    return __atomic_load_n(&shim_arch_prctl_fn, __ATOMIC_ACQUIRE);
}
long (*tt_unixlib_ntdll_rt_sigaction(void))(int, const void *, void *, size_t)
{
    return __atomic_load_n(&shim_rt_sigaction_fn, __ATOMIC_ACQUIRE);
}
int (*tt_unixlib_ntdll_sigaction(void))(int, const struct sigaction *, struct sigaction *)
{
    return __atomic_load_n(&shim_sigaction_fn, __ATOMIC_ACQUIRE);
}
extern "C" bool tt_unixlib_is_ntdll_code(const void *pc)
{
    uintptr_t lo = __atomic_load_n(&tt_ntdll_so_rx_lo, __ATOMIC_ACQUIRE);
    if (!lo) return false;
    uintptr_t hi = __atomic_load_n(&tt_ntdll_so_rx_hi, __ATOMIC_RELAXED);
    uintptr_t p = (uintptr_t)pc;
    return p >= lo && p < hi;
}
uintptr_t tt_unixlib_ntdll_so_base(void)
{
    return __atomic_load_n(&ntdll_so_base, __ATOMIC_ACQUIRE);
}
void tt_unixlib_ntdll_so_rodata(uintptr_t *lo, uintptr_t *hi)
{
    uintptr_t a = __atomic_load_n(&ntdll_so_ro_lo, __ATOMIC_ACQUIRE);
    uintptr_t b = a ? __atomic_load_n(&ntdll_so_ro_hi, __ATOMIC_RELAXED) : 0;
    if (lo) *lo = a;
    if (hi) *hi = b;
}
uintptr_t tt_unixlib_ntdll_so_hdr_hi(void)
{
    return __atomic_load_n(&ntdll_so_hdr_hi, __ATOMIC_ACQUIRE);
}
void tt_unixlib_ntdll_so_relro(uintptr_t *lo, uintptr_t *hi)
{
    uintptr_t a = __atomic_load_n(&ntdll_so_relro_lo, __ATOMIC_ACQUIRE);
    uintptr_t b = a ? __atomic_load_n(&ntdll_so_relro_hi, __ATOMIC_RELAXED) : 0;
    if (lo) *lo = a;
    if (hi) *hi = b;
}
void tt_unixlib_ntdll_so_text(uintptr_t *lo, uintptr_t *hi)
{
    uintptr_t a = __atomic_load_n(&ntdll_so_text_lo, __ATOMIC_ACQUIRE);
    uintptr_t b = a ? __atomic_load_n(&ntdll_so_text_hi, __ATOMIC_RELAXED) : 0;
    if (lo) *lo = a;
    if (hi) *hi = b;
}
void tt_unixlib_ntdll_so_data(uintptr_t *lo, uintptr_t *hi)
{
    uintptr_t a = __atomic_load_n(&ntdll_so_data_lo, __ATOMIC_ACQUIRE);
    uintptr_t b = a ? __atomic_load_n(&ntdll_so_data_hi, __ATOMIC_RELAXED) : 0;
    if (lo) *lo = a;
    if (hi) *hi = b;
}
void tt_unixlib_libc_mm_addrs(void **libc_mmap, void **libc_mprot)
{
    if (libc_mmap) *libc_mmap = __atomic_load_n(&ntdll_libc_mmap_addr, __ATOMIC_ACQUIRE);
    if (libc_mprot) *libc_mprot = __atomic_load_n(&ntdll_libc_mprot_addr, __ATOMIC_ACQUIRE);
}
void tt_unixlib_ntdll_diag_info(uintptr_t *r_brk, uint64_t *dlopen_ns, uintptr_t *so_base, const char **so_name)
{
    if (r_brk) *r_brk = __atomic_load_n(&ntdll_r_brk_addr, __ATOMIC_ACQUIRE);
    if (dlopen_ns) *dlopen_ns = __atomic_load_n(&ntdll_dlopen_ns, __ATOMIC_ACQUIRE);
    if (so_base) *so_base = __atomic_load_n(&ntdll_so_base, __ATOMIC_ACQUIRE);
    if (so_name) *so_name = ntdll_so_path[0] ? ntdll_so_path : "-";
}
long tt_unixlib_ntdll_gotplt_diff(size_t *total_out)
{
    size_t n = __atomic_load_n(&ntdll_gotplt_n, __ATOMIC_ACQUIRE);
    if (total_out) *total_out = n;
    if (!n) return 0;
    const ntdll_gotplt_entry *p = __atomic_load_n(&ntdll_gotplt_ptr, __ATOMIC_RELAXED);
    long diff = 0;
    for (size_t i = 0; i < n; i++) {
        void *cur = nullptr;
        if (!tt_peek_copy(&cur, (const void *)p[i].slot_addr, sizeof cur)) continue;
        if (cur != p[i].init_val || (p[i].def_val && cur != p[i].def_val)) diff++;
    }
    return diff;
}
long tt_unixlib_ntdll_text_diff(uint32_t *first_off)
{
    if (first_off) *first_off = 0;
    uintptr_t lo = __atomic_load_n(&tt_ntdll_so_rx_lo, __ATOMIC_ACQUIRE);
    size_t fsz = ntdll_so_rx_fsz;
    if (!lo || !fsz || !ntdll_so_path[0]) return -1;
    int fd;
    do { fd = open(ntdll_so_path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    uint8_t dbuf[4096], lbuf[4096];
    long diffs = 0;
    for (size_t off = 0; off < fsz; ) {
        size_t chunk = fsz - off > sizeof dbuf ? sizeof dbuf : (fsz - off);
        ssize_t n;
        do { n = pread(fd, dbuf, chunk, (off_t)(ntdll_so_rx_foff + off)); } while (n < 0 && errno == EINTR);
        if (n <= 0) { close(fd); return -1; }
        if (!tt_peek_copy(lbuf, (const uint8_t *)lo + off, (size_t)n)) { close(fd); return -1; }
        for (ssize_t i = 0; i < n; i++) {
            if (dbuf[i] != lbuf[i]) {
                if (!diffs && first_off) *first_off = (uint32_t)(off + (size_t)i);
                diffs++;
            }
        }
        off += (size_t)n;
    }
    close(fd);
    return diffs;
}
#ifdef __x86_64__
void (*tt_unixlib_set_eos_map_req(void))(struct tt_eos_map_req *)
{
    return __atomic_load_n(&shim_set_eos_map_req_fn, __ATOMIC_ACQUIRE);
}
uint32_t (*tt_unixlib_eos_map_image(void))(struct tt_eos_map_req *)
{
    return __atomic_load_n(&shim_eos_map_image_fn, __ATOMIC_ACQUIRE);
}
void (*tt_unixlib_wp_arm_ext(void))(struct tt_eos_map_req *, int8_t, uintptr_t, uintptr_t)
{
    return __atomic_load_n(&shim_wp_arm_ext_fn, __ATOMIC_ACQUIRE);
}
void (*tt_unixlib_wp_disarm_ext(void))(struct tt_eos_map_req *)
{
    return __atomic_load_n(&shim_wp_disarm_ext_fn, __ATOMIC_ACQUIRE);
}
long tt_unixlib_ntdll_sdt0_diff(const void *teb_or_null, uint32_t *first_idx)
{
    if (first_idx) *first_idx = 0;
    size_t n = __atomic_load_n(&ntdll_sdt0_snap_n, __ATOMIC_ACQUIRE);
    if (!n) return -1;
    void *sdt = ntdll_sdt0_snap.sdt;
    if (teb_or_null) {
        void *t370 = nullptr;
        if (tt_peek_copy(&t370, (const uint8_t *)teb_or_null + 0x370, sizeof t370) && t370)
            sdt = t370;
    }
    if (!sdt) return -1;
    struct sdt_desc { void *const *st; void *ct; uintptr_t lim; const uint8_t *at; };
    sdt_desc cur = {};
    if (!tt_peek_copy(&cur, sdt, sizeof cur)) return -1;
    long diffs = 0;
    if (sdt != ntdll_sdt0_snap.sdt || cur.st != ntdll_sdt0_snap.st ||
        cur.lim != ntdll_sdt0_snap.lim || cur.at != ntdll_sdt0_snap.at)
        diffs++;
    size_t lim = cur.lim < n ? (size_t)cur.lim : n;
    for (size_t i = 0; i < lim; i++) {
        void *live = nullptr;
        if (!cur.st || !tt_peek_copy(&live, cur.st + i, sizeof live)) { diffs++; break; }
        if (live != ntdll_sdt0_snap.entries[i]) {
            if (!diffs && first_idx) *first_idx = (uint32_t)i;
            diffs++;
        }
    }
    return diffs;
}
#endif
void (*tt_unixlib_set_sigsys_handler(void))(void *)
{
    return __atomic_load_n(&shim_set_sigsys_fn, __ATOMIC_ACQUIRE);
}
void (*tt_unixlib_set_sig_handler(void))(int, void *)
{
    return __atomic_load_n(&shim_set_sig_fn, __ATOMIC_ACQUIRE);
}
void *tt_unixlib_sig_trampoline(int slot)
{
    return (slot >= 0 && slot < 8) ? __atomic_load_n(&shim_sig_trampolines[slot], __ATOMIC_ACQUIRE) : nullptr;
}
void *tt_unixlib_sigsys_trampoline(void)
{
    return tt_unixlib_sig_trampoline(0);
}
bool tt_unixlib_is_sig_trampoline(const void *fn)
{
    if (!fn) return false;
    for (int i = 0; i < 8; i++)
        if (__atomic_load_n(&shim_sig_trampolines[i], __ATOMIC_ACQUIRE) == fn) return true;
    return false;
}
void *tt_unixlib_syscall_dispatcher(void)
{
    return __atomic_load_n(&shim_syscall_dispatcher, __ATOMIC_ACQUIRE);
}
#ifdef __x86_64__
void tt_unixlib_register_win32u_sdt(void)
{
    if (auto fn = __atomic_load_n(&shim_reg_w32_sdt_fn, __ATOMIC_ACQUIRE)) fn();
}
#endif
#ifdef __x86_64__
/* Async-signal-safe fallback for seh.cpp when a non-TEB host thread (GS_BASE==0), zeroed TEB+0x378,
 * or invalid/NULL/NX unixcall table/slot faults inside ntdll.so's straight-line dispatchers. */
uintptr_t tt_unixlib_dispatcher_fallback(uintptr_t pc, uintptr_t fault_addr, uintptr_t rsp, uintptr_t r10, uint32_t rdx, int si_code, bool is_exec, bool *fix_rcx)
{
    if (!is_exec && si_code == SEGV_MAPERR) {
        uintptr_t sc = (uintptr_t)__atomic_load_n(&shim_syscall_dispatcher, __ATOMIC_ACQUIRE);
        if (sc) {
            if (pc == sc && fault_addr == 0x378u && *(const uint8_t *)pc == 0x65u) {
                *fix_rcx = false;
                return (uintptr_t)tt_syscall_fast_dispatch;
            }
            if (pc == sc + 9u && fault_addr == 0x70u && *(const uint8_t *)pc == 0x8Fu) {
                *fix_rcx = true;
                return (uintptr_t)tt_syscall_fast_dispatch;
            }
        }
        uintptr_t uc = (uintptr_t)__atomic_load_n(&shim_unix_call_dispatcher, __ATOMIC_ACQUIRE);
        if (uc) {
            if (pc == uc + 3u && fault_addr == 0x378u && *(const uint8_t *)pc == 0x65u) {
                *fix_rcx = false;
                return (uintptr_t)unix_call_dispatcher;
            }
            if (pc == uc + 12u && fault_addr == 0x70u && *(const uint8_t *)pc == 0x8Fu) {
                *fix_rcx = true;
                return (uintptr_t)unix_call_dispatcher;
            }
        }
    }
    uintptr_t call_site = (uintptr_t)__atomic_load_n(&shim_ucall_sites[0], __ATOMIC_ACQUIRE);
    uintptr_t call_ret  = (uintptr_t)__atomic_load_n(&shim_ucall_sites[1], __ATOMIC_ACQUIRE);
    uintptr_t call_fb   = (uintptr_t)__atomic_load_n(&shim_ucall_sites[2], __ATOMIC_ACQUIRE);
    if (call_fb) {
        if (!is_exec && call_site && pc == call_site) {
            *fix_rcx = false;
            return call_fb;
        }
        if (is_exec && call_ret && pc == fault_addr) {
            uintptr_t ret_pc = 0, slot_fn = 0;
            uintptr_t slot_off = (uintptr_t)rdx * 8u;
            if (tt_seh_safe_read(rsp, &ret_pc, sizeof ret_pc) && ret_pc == call_ret &&
                r10 <= UINTPTR_MAX - slot_off &&
                tt_seh_safe_read(r10 + slot_off, &slot_fn, sizeof slot_fn) &&
                slot_fn == pc) {
                *fix_rcx = false;
                return call_fb;
            }
        }
    }
    return 0;
}
#endif
void tt_unixlib_eos_counters(uint64_t out[5])
{
    uint64_t so[4] = {};
    if (auto fn = __atomic_load_n(&shim_get_counters_fn, __ATOMIC_ACQUIRE)) fn(so);
    out[0] = so[0];
    out[1] = so[1];
    out[2] = __atomic_load_n(&g_ucall_disp_0xd_hits, __ATOMIC_RELAXED);
    out[3] = so[2];
    out[4] = so[3];
}
namespace {

std::vector<std::string> unix_dirs(const std::vector<std::string> &proton_dirs)
{
    std::vector<std::string> r;
    auto push_unix_prefix = [&](const char *s, size_t len) {
        static constexpr char kWin[] = "-windows";
        constexpr size_t kWinLen = sizeof(kWin) - 1;
        if (len < kWinLen) return;
        for (size_t i = len - kWinLen + 1; i-- > 0; ) {
            if (!memcmp(s + i, kWin, kWinLen)) {
                std::string u;
                if (try_str_append2(u, s, i, "-unix", 5) && tt::try_vec_grow(r, r.size() + 1))
                    r.push_back(std::move(u));
                return;
            }
        }
    };
    for (const auto &d : proton_dirs)
        push_unix_prefix(d.data(), d.size());
    if (const char *env = getenv("TITANIA_WINE_DLLS")) {
        for (const char *a = env; *a; ) {
            const char *b = strchr(a, ':');
            size_t len = b ? (size_t)(b - a) : strlen(a);
            push_unix_prefix(a, len);
            if (!b) break;
            a = b + 1;
        }
    }
    for (auto &l : libs) {
        std::string d;
        if (try_dir_of(l.path, d) && tt::try_vec_grow(r, r.size() + 1))
            r.push_back(std::move(d));     /* next to libraries already loaded */
    }
    return r;
}

/* load (once) and return the call table; nullptr if it is not a usable unix library */
const unixlib_entry_t *load_lib(const std::string &path)
{
    for (auto &l : libs) if (l.path == path) return l.funcs;
    if (!load_shim()) return nullptr;
    void *so = dlopen(path.c_str(), RTLD_NOW | RTLD_LOCAL);
    if (!so) { tt_log("unixlib: %s\n", dlerror()); return nullptr; }
    auto funcs = (const unixlib_entry_t *)dlsym(so, "__wine_unix_call_funcs");
    if (!funcs) { tt_log("unixlib: %s has no __wine_unix_call_funcs\n", path.c_str()); dlclose(so); return nullptr; }
    std::string path_copy;
    if (!tt::try_str_reserve(path_copy, path.size()) || !tt::try_vec_grow(libs, libs.size() + 1)) {
        dlclose(so);
        return nullptr;
    }
    path_copy.assign(path);
    libs.push_back({ std::move(path_copy), so, funcs });
    size_t idx = __atomic_load_n(&valid_tables_n, __ATOMIC_RELAXED);
    if (idx < VALID_TABLES_CAP) valid_tables[idx] = funcs;
    __atomic_store_n(&valid_tables_n, idx + 1, __ATOMIC_RELEASE);
    TT_TRACE("unixlib: loaded %s\n", libs.back().path.c_str());
    return funcs;
}

bool find_file_ci(const std::string &dir, const std::string &name, std::string &out)
{
    DIR *d = opendir(dir.c_str());
    if (!d) return false;
    bool hit = false;
    while (dirent *e = readdir(d)) {
        if (!strcasecmp(e->d_name, name.c_str())) {
            hit = try_str_append3(out, dir.data(), dir.size(), "/", 1, e->d_name, strlen(e->d_name));
            break;
        }
    }
    closedir(d);
    return hit && exists(out);
}

const unixlib_entry_t *lib_for_module(const void *base, const std::vector<std::string> &proton_dirs)
{
    std::string p;
    bool ok = tt::with_module_by_addr(base, [&](tt_module *m) {
        if (!m || !m->unix_path || m->base != base) return false;
        size_t len = strlen(m->unix_path);
        if (!tt::try_str_reserve(p, len)) return false;
        p.assign(m->unix_path, len);
        return true;
    });
    if (!ok) return nullptr;
    std::string dir;
    if (!try_dir_of(p, dir)) return nullptr;
    size_t sl = p.find_last_of('/');
    const char *fptr = p.data() + (sl == std::string::npos ? 0 : sl + 1);
    size_t flen = p.size() - (sl == std::string::npos ? 0 : sl + 1);
    size_t dot = flen;
    for (size_t i = flen; i-- > 0; ) { if (fptr[i] == '.') { dot = i; break; } }
    std::string so;
    if (!try_str_append2(so, fptr, dot, ".so", 3)) return nullptr;
    for (size_t i = 0; i < dot; i++) so[i] = (char)tolower((unsigned char)so[i]);
    std::vector<std::string> cands;
    auto push_cand = [&](std::string &&c) {
        if (tt::try_vec_grow(cands, cands.size() + 1)) cands.push_back(std::move(c));
    };
    size_t w = dir.rfind("-windows");
    if (w != std::string::npos) {
        std::string c;
        if (try_str_append3(c, dir.data(), w, "-unix/", 6, so.data(), so.size())) push_cand(std::move(c));
    }
    if (tt_anticheat_is_bridge(p.c_str())) {   /* an anti-cheat runtime's bridge: beside the DLL (any case) */
        std::string exact;
        if (try_str_append3(exact, dir.data(), dir.size(), "/", 1, so.data(), so.size())) {
            std::string ci;
            bool have_ci = find_file_ci(dir, so, ci) && ci != exact;
            push_cand(std::move(exact));
            if (have_ci) push_cand(std::move(ci));
        }
    }
    for (auto &d : unix_dirs(proton_dirs)) {
        std::string c;
        if (try_str_append3(c, d.data(), d.size(), "/", 1, so.data(), so.size())) push_cand(std::move(c));
    }
    for (auto &c : cands) if (exists(c)) return load_lib(c);
    return nullptr;
}

/* ---- the dispatcher PE code calls (Windows ABI) ---- */
/* Fixed-size TLS frame stack tracking active __wine_unix_call nesting on this thread so SEH/longjmp
 * (and raw __builtin_longjmp) unwinds never leave dangling stack pointers or leak tt_unix_call_depth.
 * KeUserModeCallback / VEH dispatch push a depth=0 frame so Windows syscalls inside PE callbacks dispatch normally. */
struct ucall_frame {
    uintptr_t sp;
    int depth;
#ifdef __x86_64__
    uintptr_t prev_teb378;     /* TEB+0x378 before tt_unix_call_pause */
    uintptr_t prev_frame_base; /* tt_wine_frame_base before tt_unix_call_pause */
    uintptr_t lowered_teb378;  /* TEB+0x378 after tt_unix_call_pause */
    uintptr_t owner_teb;       /* TEB that paused (0 for non-pause frames) */
    int8_t prev_sel;           /* paused TEB+0x340 SUD selector (-1 for non-pause frames) */
#endif
};
constexpr size_t UCALL_MAX = 32;
__thread ucall_frame ucall_items[UCALL_MAX];

/* ---- KeUserModeCallback / NtCallbackReturn ---- */
struct cb_frame { sigjmp_buf jb; uintptr_t kcb_sp; NTSTATUS status; void *ret; ULONG ret_len; cb_frame *prev; };
tt::FiberVal<cb_frame *> cb_top;
struct cb_buf_tls { void *ptr = nullptr; size_t size = 0; ~cb_buf_tls() { free(ptr); } };
tt::FiberObj<cb_buf_tls> cb_buf;
cb_buf_tls *cb_buf_get(void) { return cb_buf.get(); }

} // namespace

/* Depth of active __wine_unix_call calls on this thread: while > 0, guest-allocated SysV trampolines
 * (such as Proton-aware game/anti-cheat Linux attestation thunks) execute Linux syscalls rather than
 * Windows NT syscalls under SUD (syscall.cpp). */
extern "C" {
__attribute__((visibility("hidden"))) __thread int tt_unix_call_depth;
__attribute__((visibility("hidden"))) __thread size_t tt_unix_call_n;
#ifdef __x86_64__
__attribute__((visibility("hidden"))) __thread uintptr_t tt_wine_frame_root;
__attribute__((visibility("hidden"))) __thread uintptr_t tt_wine_frame_base;
#endif
}

static bool ucall_left_same_stack(uintptr_t fsp, uintptr_t sp)
{
    if (tt_thread_has_teb()) {
        uintptr_t lo = tt_low_in_room(*(uintptr_t *)(tt_teb() + TEB_DeallocationStack)), hi = *(uintptr_t *)(tt_teb() + TEB_StackBase);
        if (lo && hi && sp >= lo && sp <= hi) return fsp >= lo && fsp < hi && fsp <= sp;
    }
    return fsp <= sp && sp - fsp < (16u << 20);
}
#ifdef __x86_64__
extern int tt_syscall_fiber_parked_count(void);
static void wine_frame_unwind_to(uintptr_t sp, bool (*left)(uintptr_t, uintptr_t),
                                 uintptr_t restored_teb378, uintptr_t restored_base, uintptr_t restored_owner, int restored_sel)
{
    if (!tt_wine_frame_root || !tt_thread_has_teb()) return;
    uint8_t *teb = tt_teb();
    uintptr_t fstep = tt_wine_frame_step(teb);
    uintptr_t root = tt_wine_frame_root;
    uintptr_t cur = *(const uintptr_t *)(teb + 0x378);
    uintptr_t slo = 0, shi = 0;
    bool has_sys = tt_syscall_stack_bounds(&slo, &shi);
    uintptr_t wlo = has_sys ? slo : (root - 16u * fstep), whi = root + TT_WINE_FRAME_ROOT_SPAN;
    bool sp_in_wine = (sp >= wlo && sp <= whi);
    bool same_owner = ((uintptr_t)teb == restored_owner);
    if (same_owner && restored_teb378 && restored_teb378 <= root && !tt_syscall_fiber_parked_count()) {
        if (restored_teb378 > cur) {
            cur = restored_teb378;
            *(uintptr_t *)(teb + 0x378) = cur;
        }
        if (restored_base && restored_base <= root && restored_base > tt_wine_frame_base)
            tt_wine_frame_base = restored_base;
    }
    uintptr_t stop = (tt_wine_frame_base && tt_wine_frame_base <= root) ? tt_wine_frame_base : root;
    if (cur < stop && cur >= wlo && (root - cur) % fstep == 0) {
        uintptr_t orig_cur = cur;
        while (cur < stop) {
            uintptr_t outer = cur + fstep;
            uintptr_t saved_rsp = *(const uintptr_t *)(outer + 0x88u);
            uintptr_t call_sp = saved_rsp - 8u; /* entry RSP holding return address (caller's RSP == saved_rsp) */
            bool frame_is_left;
            if (call_sp >= wlo && call_sp <= whi)
                frame_is_left = sp_in_wine ? (call_sp < sp) : (has_sys ? left(slo, sp) : false);
            else
                frame_is_left = sp_in_wine ? false : left(call_sp, sp);
            if (!frame_is_left) break;
            *(uint32_t *)(outer + 0xb4u) &= ~0x10000u;
            cur = outer;
        }
        if (cur != orig_cur) {
            *(uintptr_t *)(teb + 0x378) = cur;
            if (tt_wine_frame_base < cur) tt_wine_frame_base = cur;
            bool in_ucall = tt_wine_frame_in_ucall(cur, tt_wine_frame_base, slo, fstep);
            if (!in_ucall) *(uint8_t *)(teb + 0x340) = 1u;
            else if (restored_sel >= 0 && same_owner) *(uint8_t *)(teb + 0x340) = (uint8_t)restored_sel;
            return;
        }
    }
    uintptr_t glo = *(const uintptr_t *)(teb + TEB_DeallocationStack);
    if (!glo) glo = *(const uintptr_t *)(teb + TEB_StackLimit);
    glo = tt_low_in_room(glo);
    uintptr_t ghi = *(const uintptr_t *)(teb + TEB_StackBase);
    bool has_g = (glo && ghi > glo);
    if (restored_sel >= 0 && same_owner) {
        bool in_ucall = tt_wine_frame_in_ucall(cur, tt_wine_frame_base, slo, fstep);
        if (!in_ucall && restored_sel == 0 && has_g && (sp < glo || sp > ghi)) in_ucall = true;
        *(uint8_t *)(teb + 0x340) = !in_ucall ? 1u : (uint8_t)restored_sel;
    } else if (restored_sel < 0 && *(const uint8_t *)(teb + 0x340) == 0u) {
        bool in_ucall = tt_wine_frame_in_ucall(cur, tt_wine_frame_base, slo, fstep);
        if (!in_ucall && has_g && sp >= glo && sp <= ghi) *(uint8_t *)(teb + 0x340) = 1u;
    }
}
static inline void ucall_push(uintptr_t sp, int depth, uintptr_t prev_teb378 = 0, uintptr_t prev_base = 0, uintptr_t lowered_teb378 = 0, uintptr_t owner_teb = 0, int8_t prev_sel = -1)
{
    uintptr_t rteb378 = 0, rbase = 0, rowner = 0;
    int rsel = -1;
    while (tt_unix_call_n && ucall_left_same_stack(ucall_items[tt_unix_call_n - 1].sp, sp)) {
        if (ucall_items[tt_unix_call_n - 1].owner_teb) {
            rteb378 = ucall_items[tt_unix_call_n - 1].prev_teb378;
            rbase   = ucall_items[tt_unix_call_n - 1].prev_frame_base;
            rowner  = ucall_items[tt_unix_call_n - 1].owner_teb;
            rsel    = ucall_items[tt_unix_call_n - 1].prev_sel;
        }
        tt_unix_call_n--;
    }
    if (rowner) wine_frame_unwind_to(sp, ucall_left_same_stack, rteb378, rbase, rowner, rsel);
    if (tt_unix_call_n < UCALL_MAX) ucall_items[tt_unix_call_n++] = { sp, depth, prev_teb378, prev_base, lowered_teb378, owner_teb, prev_sel };
    tt_unix_call_depth = depth;
}
#else
static inline void ucall_push(uintptr_t sp, int depth)
{
    while (tt_unix_call_n && ucall_left_same_stack(ucall_items[tt_unix_call_n - 1].sp, sp)) tt_unix_call_n--;
    if (tt_unix_call_n < UCALL_MAX) ucall_items[tt_unix_call_n++] = { sp, depth };
    tt_unix_call_depth = depth;
}
#endif
static inline void ucall_pop(uintptr_t sp)
{
    while (tt_unix_call_n && ucall_left_same_stack(ucall_items[tt_unix_call_n - 1].sp, sp)) tt_unix_call_n--;
    tt_unix_call_depth = tt_unix_call_n ? ucall_items[tt_unix_call_n - 1].depth : 0;
}

/* Wine 11 ntdll unixcall parameter structs (verified against Proton 11 ntdll.dll) */
struct dbg_write_params { const char *str; unsigned int len; };
struct wine_get_unix_env_params { const char *name; char *val; unsigned int len; };
struct wine_set_unix_env_params { const char *name; const char *val; };
struct wine_dbg_ftrace_params { char *str; unsigned int size; unsigned int ctx; };
struct nt_to_unix_file_name_params {
    const void *attr;
    char *name;
    ULONG *size;
    UINT disposition;
};
#ifdef __x86_64__
static_assert(offsetof(dbg_write_params, str) == 0x00 && offsetof(dbg_write_params, len) == 0x08, "dbg_write off");
static_assert(offsetof(wine_get_unix_env_params, name) == 0x00 && offsetof(wine_get_unix_env_params, val) == 0x08 && offsetof(wine_get_unix_env_params, len) == 0x10, "get_env off");
static_assert(offsetof(wine_set_unix_env_params, name) == 0x00 && offsetof(wine_set_unix_env_params, val) == 0x08, "set_env off");
static_assert(offsetof(wine_dbg_ftrace_params, str) == 0x00 && offsetof(wine_dbg_ftrace_params, size) == 0x08 && offsetof(wine_dbg_ftrace_params, ctx) == 0x0c, "ftrace off");
static_assert(offsetof(nt_to_unix_file_name_params, attr) == 0x00, "attr off");
static_assert(offsetof(nt_to_unix_file_name_params, name) == 0x08, "name off");
static_assert(offsetof(nt_to_unix_file_name_params, size) == 0x10, "size off");
static_assert(offsetof(nt_to_unix_file_name_params, disposition) == 0x18, "disposition off");
#else
static_assert(offsetof(dbg_write_params, str) == 0x00 && offsetof(dbg_write_params, len) == 0x04, "dbg_write32 off");
static_assert(offsetof(wine_get_unix_env_params, name) == 0x00 && offsetof(wine_get_unix_env_params, val) == 0x04 && offsetof(wine_get_unix_env_params, len) == 0x08, "get_env32 off");
static_assert(offsetof(wine_set_unix_env_params, name) == 0x00 && offsetof(wine_set_unix_env_params, val) == 0x04, "set_env32 off");
static_assert(offsetof(wine_dbg_ftrace_params, str) == 0x00 && offsetof(wine_dbg_ftrace_params, size) == 0x04 && offsetof(wine_dbg_ftrace_params, ctx) == 0x08, "ftrace32 off");
static_assert(offsetof(nt_to_unix_file_name_params, attr) == 0x00 && offsetof(nt_to_unix_file_name_params, name) == 0x04 && offsetof(nt_to_unix_file_name_params, size) == 0x08 && offsetof(nt_to_unix_file_name_params, disposition) == 0x0c, "nt2u32 off");
extern "C" void *tt_low_data_alloc(size_t size, size_t align);
static NTSTATUS WINAPI unix_call_dispatcher(UINT64 handle, unsigned int code, void *args);
struct UnixlibLowData {
    void *dispatcher_ptr;
    void *syscall_dispatcher_ptr;
    UINT64 unixlib_handle_val;
    uint8_t ntdll_unixlib_sentinel;
};
static UnixlibLowData *g_unixlib_low = nullptr;
static UnixlibLowData *unixlib_low_data(void)
{
    UnixlibLowData *cur = __atomic_load_n(&g_unixlib_low, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    auto *p = static_cast<UnixlibLowData *>(tt_low_data_alloc(sizeof(UnixlibLowData), alignof(UnixlibLowData)));
    if (!p) return nullptr;
    p->dispatcher_ptr = (void *)unix_call_dispatcher;
    p->syscall_dispatcher_ptr = (void *)wine_syscall_dispatcher_stub;
    p->ntdll_unixlib_sentinel = 0;
    p->unixlib_handle_val = (UINT64)(uintptr_t)&p->ntdll_unixlib_sentinel;
    UnixlibLowData *expected = nullptr;
    if (!__atomic_compare_exchange_n(&g_unixlib_low, &expected, p, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return expected;
    return p;
}
#endif

static WINAPI int tt___wine_dbg_write(const char *str, unsigned int len);
extern NTSTATUS tt_wine_nt_to_unix_file_name_unix(const void *attr, char *name, ULONG *size, UINT disposition);
extern NTSTATUS tt_wine_get_unix_env_unix(const char *name, char *val, unsigned int len);
extern NTSTATUS tt_wine_set_unix_env_unix(const char *name, const char *val);
extern unsigned int tt_wine_dbg_ftrace_unix(char *str, unsigned int size, unsigned int ctx);

static NTSTATUS ntdll_unix_call_dispatch(unsigned int code, void *args)
{
    NTSTATUS pst = 0;
    switch (code) {
    case 0x2: { /* unix_wine_dbg_write */
        if (!args) return ST_INVALID_PARAMETER;
        dbg_write_params p = {};
        if (!tt_probe_read_val((const dbg_write_params *)args, &p, &pst)) return pst;
        return (NTSTATUS)(unsigned int)tt___wine_dbg_write(p.str, p.len);
    }
    case 0x7: { /* unix_system_time_precise */
        if (!args) return ST_INVALID_PARAMETER;
        int64_t t = (int64_t)tt_now_ft100();
        if (!tt_probe_write_range(args, sizeof t, &pst)) return pst;
        if (!tt_poke_copy(args, &t, sizeof t)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 0x8: { /* unix_wine_get_unix_env */
        if (!args) return ST_INVALID_PARAMETER;
        wine_get_unix_env_params p = {};
        if (!tt_probe_read_val((const wine_get_unix_env_params *)args, &p, &pst)) return pst;
        return tt_wine_get_unix_env_unix(p.name, p.val, p.len);
    }
    case 0x9: { /* unix_wine_set_unix_env */
        if (!args) return ST_INVALID_PARAMETER;
        wine_set_unix_env_params p = {};
        if (!tt_probe_read_val((const wine_set_unix_env_params *)args, &p, &pst)) return pst;
        return tt_wine_set_unix_env_unix(p.name, p.val);
    }
    case 0xa: { /* unix_wine_dbg_ftrace */
        if (!args) return ST_INVALID_PARAMETER;
        wine_dbg_ftrace_params p = {};
        if (!tt_probe_read_val((const wine_dbg_ftrace_params *)args, &p, &pst)) return pst;
        return (NTSTATUS)tt_wine_dbg_ftrace_unix(p.str, p.size, p.ctx);
    }
    case 0xd: { /* unix_compat_wine_nt_to_unix_file_name */
        if (!args) return ST_INVALID_PARAMETER;
        nt_to_unix_file_name_params p = {};
        if (!tt_probe_read_val((const nt_to_unix_file_name_params *)args, &p, &pst)) return pst;
        return tt_wine_nt_to_unix_file_name_unix(p.attr, p.name, p.size, p.disposition);
    }
    default:
        return ST_NOT_IMPLEMENTED;
    }
}

extern "C" __attribute__((visibility("default"), used))
NTSTATUS tt_ntdll_unix_call(unsigned int code, void *args)
{
    if (!tt_thread_has_teb()) {
#ifdef __x86_64__
        /* Keep EOS orig thread (TID==PID, borrowed %gs) host-only so we never overwrite %gs or arm BLOCK-mode SUD. */
        if (!tt_anticheat_eos_game() || gettid() != getpid()) tt_ensure_thread();
#else
        tt_ensure_thread();
#endif
    }
    return ntdll_unix_call_dispatch(code, args);
}

static NTSTATUS WINAPI unix_call_dispatcher(UINT64 handle, unsigned int code, void *args)
{
    if (!handle) return ST_DLL_NOT_FOUND;
#ifdef __x86_64__
    void *shim_funcs = __atomic_load_n(&shim_unix_call_funcs, __ATOMIC_ACQUIRE);
    if (handle == (UINT64)(uintptr_t)&ntdll_unixlib_sentinel) {
        if (code == 0xd) __atomic_fetch_add(&g_ucall_disp_0xd_hits, 1, __ATOMIC_RELAXED);
        return ntdll_unix_call_dispatch(code, args);
    }
    if (shim_funcs && handle == (UINT64)(uintptr_t)shim_funcs) {
        if (code == 0xd) __atomic_fetch_add(&g_ucall_disp_0xd_hits, 1, __ATOMIC_RELAXED);
        if (code >= 14u) return ST_NOT_IMPLEMENTED;
        const unixlib_entry_t *table = (const unixlib_entry_t *)shim_funcs;
        unixlib_entry_t fn = nullptr;
        if (!tt_peek_copy(&fn, &table[code], sizeof fn)) return ST_ACCESS_VIOLATION;
        if (!fn) return ST_NOT_IMPLEMENTED;
        uintptr_t sp = (uintptr_t)&handle;
        ucall_push(sp, tt_unix_call_depth + 1);
        NTSTATUS st = fn(args);
        ucall_pop(sp);
        return st;
    }
#else
    if (UnixlibLowData *d = unixlib_low_data(); d && handle == d->unixlib_handle_val) {
        if (code == 0xd) __atomic_fetch_add(&g_ucall_disp_0xd_hits, 1, __ATOMIC_RELAXED);
        return ntdll_unix_call_dispatch(code, args);
    }
#endif
    if (handle != (UINT64)(ULONG_PTR)handle) return ST_INVALID_PARAMETER;
    const unixlib_entry_t *table = (const unixlib_entry_t *)(ULONG_PTR)handle;
    if ((size_t)code > (UINTPTR_MAX - (uintptr_t)table) / sizeof(unixlib_entry_t)) return ST_INVALID_PARAMETER;
    const bool known = is_valid_unixlib_table(table);
    unixlib_entry_t fn = nullptr;
    NTSTATUS pst = 0;
    /* Known unixlib tables live in dlopen()'d host .so mappings (> 0x7FFEFFFF on non-LAA i386): read unclamped. */
    if (known) {
        if (!tt_peek_copy(&fn, &table[code], sizeof fn)) return ST_ACCESS_VIOLATION;
    } else if (!tt_probe_read_val(&table[code], &fn, &pst)) {
        return ST_INVALID_PARAMETER;
    }
    if (!fn) return known ? ST_NOT_IMPLEMENTED : ST_INVALID_PARAMETER;
    if (!known && !tt_code_executable((const void *)fn)) return ST_INVALID_PARAMETER;
    uintptr_t sp = (uintptr_t)&handle;
    ucall_push(sp, tt_unix_call_depth + 1);
    NTSTATUS st = fn(args);
    ucall_pop(sp);
    return st;
}
void *tt_unix_call_dispatcher_fn(void)
{
#ifdef __x86_64__
    if (void *fn = __atomic_load_n(&shim_unix_call_dispatcher, __ATOMIC_ACQUIRE)) return fn;
#endif
    return (void *)unix_call_dispatcher;
}
void *tt_wine_syscall_dispatcher_fn(void)
{
#ifdef __x86_64__
    return __atomic_load_n(&syscall_dispatcher_ptr, __ATOMIC_ACQUIRE);
#else
    return (void *)wine_syscall_dispatcher_stub;
#endif
}
UINT64 tt_wine_ntdll_unixlib_handle(void)
{
#ifdef __x86_64__
    if (void *uf = __atomic_load_n(&shim_unix_call_funcs, __ATOMIC_ACQUIRE))
        return (UINT64)(uintptr_t)uf;
    return (UINT64)(uintptr_t)&ntdll_unixlib_sentinel;
#else
    UnixlibLowData *d = unixlib_low_data();
    return d ? d->unixlib_handle_val : 0u;
#endif
}
extern "C" {
void tt_unix_call_pause(uintptr_t slot[3], uintptr_t sp, uintptr_t sys_sp)
{
    slot[0] = sp;
#ifdef __x86_64__
    uintptr_t prev_teb378 = 0, prev_base = 0, lowered_teb378 = 0, teb_addr = 0;
    int8_t prev_sel = -1;
    if (tt_wine_frame_root && tt_thread_has_teb()) {
        uint8_t *teb = tt_teb();
        teb_addr = (uintptr_t)teb;
        prev_sel = (int8_t)*(const uint8_t *)(teb + 0x340);
        uintptr_t cur = *(const uintptr_t *)(teb + 0x378);
        prev_teb378 = cur;
        prev_base = tt_wine_frame_base;
        uintptr_t slo = 0, shi = 0, prot_sp = 0;
        if (cur <= tt_wine_frame_root && tt_syscall_stack_bounds(&slo, &shi)) {
            if (sp >= slo && sp < cur) prot_sp = sp;
            if (sys_sp >= slo && sys_sp < cur && (!prot_sp || sys_sp < prot_sp)) prot_sp = sys_sp;
        }
        uintptr_t fstep = tt_wine_frame_step(teb);
        uintptr_t min_pad = fstep + 0x100u;
        if (prot_sp && prot_sp > slo + fstep + min_pad) {
            uintptr_t pad = (prot_sp > slo + fstep + 0x4000u) ? 0x4000u : min_pad;
            uintptr_t target = prot_sp - pad;
            uintptr_t d = ((cur - target + (fstep - 1u)) / fstep) * fstep;
            if (d && cur > slo + fstep + d && (cur - d) + fstep <= prot_sp) {
                cur -= d;
                *(uintptr_t *)(teb + 0x378) = cur;
            }
        }
        lowered_teb378 = cur;
        tt_wine_frame_base = (cur <= tt_wine_frame_root) ? cur : tt_wine_frame_root;
        *(uint8_t *)(teb + 0x340) = 1u;
    }
    ucall_push(sp, 0, prev_teb378, prev_base, lowered_teb378, teb_addr, prev_sel);
#else
    (void)sys_sp;
    ucall_push(sp, 0);
#endif
}
void tt_unix_call_unpause(uintptr_t slot[3])
{
#ifdef __x86_64__
    uintptr_t prev_teb378 = 0, prev_base = 0, lowered_teb378 = 0, owner_teb = 0;
    int8_t prev_sel = -1;
    if (tt_unix_call_n && ucall_items[tt_unix_call_n - 1].sp == slot[0]) {
        prev_teb378    = ucall_items[tt_unix_call_n - 1].prev_teb378;
        prev_base      = ucall_items[tt_unix_call_n - 1].prev_frame_base;
        lowered_teb378 = ucall_items[tt_unix_call_n - 1].lowered_teb378;
        owner_teb      = ucall_items[tt_unix_call_n - 1].owner_teb;
        prev_sel       = ucall_items[tt_unix_call_n - 1].prev_sel;
    }
#endif
    ucall_pop(slot[0]);
#ifdef __x86_64__
    if (owner_teb && tt_wine_frame_root && tt_thread_has_teb() && (uintptr_t)tt_teb() == owner_teb) {
        uint8_t *teb = tt_teb();
        uintptr_t cur = *(const uintptr_t *)(teb + 0x378);
        if (prev_teb378 && cur == lowered_teb378 && prev_teb378 <= tt_wine_frame_root) {
            *(uintptr_t *)(teb + 0x378) = prev_teb378;
            if (prev_base && prev_base <= tt_wine_frame_root) tt_wine_frame_base = prev_base;
        } else if (prev_base && prev_base <= tt_wine_frame_root && prev_base > tt_wine_frame_base && !tt_syscall_fiber_parked_count()) {
            tt_wine_frame_base = prev_base;
        }
        if (prev_sel >= 0) *(uint8_t *)(teb + 0x340) = (uint8_t)prev_sel;
    }
#endif
}
void tt_unix_call_unwind(uintptr_t sp, bool (*left)(uintptr_t, uintptr_t))
{
#ifdef __x86_64__
    uintptr_t rteb378 = 0, rbase = 0, rowner = 0;
    int rsel = -1;
    while (tt_unix_call_n && left(ucall_items[tt_unix_call_n - 1].sp, sp)) {
        if (ucall_items[tt_unix_call_n - 1].owner_teb) {
            rteb378 = ucall_items[tt_unix_call_n - 1].prev_teb378;
            rbase   = ucall_items[tt_unix_call_n - 1].prev_frame_base;
            rowner  = ucall_items[tt_unix_call_n - 1].owner_teb;
            rsel    = ucall_items[tt_unix_call_n - 1].prev_sel;
        }
        tt_unix_call_n--;
    }
    tt_unix_call_depth = tt_unix_call_n ? ucall_items[tt_unix_call_n - 1].depth : 0;
    wine_frame_unwind_to(sp, left, rteb378, rbase, rowner, rsel);
#else
    if (__builtin_expect(!tt_unix_call_n, 1)) return;
    while (tt_unix_call_n && left(ucall_items[tt_unix_call_n - 1].sp, sp)) tt_unix_call_n--;
    tt_unix_call_depth = tt_unix_call_n ? ucall_items[tt_unix_call_n - 1].depth : 0;
#endif
}
}

/* ntdll.cpp: NtQueryVirtualMemory's Wine classes (1000-1004) */
NTSTATUS tt_unixlib_query(int cls, const void *addr, void *buf, SIZE_T len, SIZE_T *ret)
{
    tt::KeepErrno ke;
    /* Probe all guest pointers BEFORE acquiring libs_lock (a guest fault under ScopedLock is fatal). */
    NTSTATUS pst = 0;
    switch (cls) {
    case 1000: {                                                   /* MemoryWineLoadUnixLib: addr is the module */
        if (!buf || len < sizeof(UINT64)) return ST_INFO_LENGTH_MISMATCH;
        std::vector<std::string> proton_dirs = tt_proton_wine_dirs();
        const unixlib_entry_t *f = nullptr;
        {
            tt::ScopedLock l(libs_lock);
            f = lib_for_module(addr, proton_dirs);
        }
        if (!f) return ST_DLL_NOT_FOUND;
        if (!tt_probe_write_range(buf, sizeof(UINT64), &pst)) return pst;
        if (ret && !tt_probe_write_range(ret, sizeof(SIZE_T), &pst)) return pst;
        UINT64 h = (UINT64)(ULONG_PTR)f;
        if (!tt_poke_copy(buf, &h, sizeof h)) return ST_ACCESS_VIOLATION;
        if (ret) { SIZE_T r = sizeof(UINT64); if (!tt_poke_copy(ret, &r, sizeof r)) return ST_ACCESS_VIOLATION; }
        return ST_SUCCESS;
    }
    case 1002: {                                                   /* MemoryWineLoadUnixLibByName: addr is a UNICODE_STRING */
        if (!addr || !buf || (len != sizeof(UINT64) && len != 2 * sizeof(UINT64))) return ST_INVALID_PARAMETER;
        UNICODE_STRING us = {};
        if (!tt_probe_read_val((const UNICODE_STRING *)addr, &us, &pst)) return pst;
        if (!us.Buffer || !us.Length || (us.Length & 1)) return ST_INVALID_PARAMETER;
        USHORT ulen = us.Length;
        if (!tt_probe_read_range(us.Buffer, ulen, &pst)) return pst;
        size_t wlen = ulen / 2;
        std::unique_ptr<WCHAR[]> wbuf(new (std::nothrow) WCHAR[wlen]);
        if (!wbuf) return ST_NO_MEMORY;
        if (!tt_peek_copy(wbuf.get(), us.Buffer, ulen)) return ST_ACCESS_VIOLATION;
        std::string n;
        if (!tt::try_str_reserve(n, wlen + 3)) return ST_NO_MEMORY;
        for (size_t i = 0; i < wlen; i++) {
            WCHAR ch = wbuf[i];
            if (!ch) return ST_INVALID_PARAMETER;
            n += (char)(ch < 0x80 ? ch : '_');
        }
        if (n.empty() || n == "." || n == ".." || n.find('/') != std::string::npos || n.find('\\') != std::string::npos)
            return ST_INVALID_PARAMETER;
        if (n.size() < 3 || n.compare(n.size() - 3, 3, ".so")) n += ".so";
        UINT64 out[2] = { 0, 0 };
        bool found = false;
        std::vector<std::string> proton_dirs = tt_proton_wine_dirs();
        {
            tt::ScopedLock l(libs_lock);
            for (auto &d : unix_dirs(proton_dirs)) {
                std::string p;
                if (!try_str_append3(p, d.data(), d.size(), "/", 1, n.data(), n.size())) continue;
                if (!exists(p)) continue;
                const unixlib_entry_t *f = load_lib(p);
                if (!f) return ST_DLL_NOT_FOUND;
                out[1] = (UINT64)(ULONG_PTR)f;
                for (auto &lib : libs) if (lib.funcs == f) { out[0] = (UINT64)(ULONG_PTR)lib.so; break; }
                found = true;
                break;
            }
        }
        if (!found) return ST_DLL_NOT_FOUND;
        if (!tt_probe_write_range(buf, len, &pst)) return pst;
        if (ret && !tt_probe_write_range(ret, sizeof(SIZE_T), &pst)) return pst;
        if (!tt_poke_copy(buf, out, len)) return ST_ACCESS_VIOLATION;
        if (ret && !tt_poke_copy(ret, &len, sizeof len)) return ST_ACCESS_VIOLATION;
        return ST_SUCCESS;
    }
    case 1004: {                                                   /* MemoryWineUnloadUnixLib: addr points at the module id */
        if (!addr) return ST_INVALID_PARAMETER;
        UINT64 id = 0;
        if (!tt_probe_read_val((const UINT64 *)addr, &id, &pst)) return pst;
        tt::ScopedLock l(libs_lock);
        for (auto &lib : libs) if ((UINT64)(ULONG_PTR)lib.so == id) return ST_SUCCESS;   /* stays mapped: tables may still be referenced */
        return ST_INVALID_PARAMETER;
    }
    case 1001: case 1003: return ST_DLL_NOT_FOUND;                 /* WoW64 variants: the unix side has the process's own architecture */
    }
    return ST_INVALID_INFO_CLASS;
}

static WINAPI NTSTATUS tt___wine_unix_call(UINT64 handle, unsigned int code, void *args) { return unix_call_dispatcher(handle, code, args); }
static WINAPI DWORD tt___wine_ctrl_routine(void *arg) { (void)arg; return (DWORD)ST_NOT_IMPLEMENTED; }
static WINAPI NTSTATUS tt___wine_unix_spawnvp(char *const argv[], int wait) { (void)argv; (void)wait; return ST_NOT_IMPLEMENTED; }
static CDECL unsigned int tt_wine_server_call(void *req) { (void)req; return (unsigned int)ST_NOT_IMPLEMENTED; }
static CDECL NTSTATUS tt_wine_server_fd_to_handle(int fd, unsigned int access, unsigned int attributes, HANDLE *handle)
{
    (void)fd; (void)access; (void)attributes;
    if (handle) {
        HANDLE h = nullptr;
        (void)tt_poke_copy(handle, &h, sizeof h);
    }
    return ST_NOT_IMPLEMENTED;
}
static CDECL NTSTATUS tt_wine_server_handle_to_fd(HANDLE handle, unsigned int access, int *unix_fd, unsigned int *options)
{
    (void)handle; (void)access;
    if (unix_fd) {
        int f = -1;
        (void)tt_poke_copy(unix_fd, &f, sizeof f);
    }
    if (options) {
        unsigned int o = 0;
        (void)tt_poke_copy(options, &o, sizeof o);
    }
    return ST_NOT_IMPLEMENTED;
}
extern "C" void tt_seh_frames_left(uintptr_t sp);
/* the callback's result is copied: its stack is gone once we are back in KeUserModeCallback */
static WINAPI NTSTATUS tt_NtCallbackReturn(void *ret, ULONG ret_len, NTSTATUS status)
{
    tt_undo_left();   /* cb_top of a callback that a jump left */
    cb_frame *f = cb_top.get();
    if (!f) return ST_NO_CALLBACK_ACTIVE;
    void *copy_buf = nullptr;
    if (ret_len) {
        NTSTATUS pst = 0;
        if (!tt_probe_read_range(ret, ret_len, &pst)) return pst;
        cb_buf_tls *tb = cb_buf_get();
        if (!tb) return ST_NO_MEMORY;
        if (ret_len > tb->size) {
            void *n = realloc(tb->ptr, ret_len);
            if (!n) return ST_NO_MEMORY;
            tb->ptr = n;
            tb->size = ret_len;
        }
        if (!tt_peek_copy(tb->ptr, ret, ret_len)) return ST_ACCESS_VIOLATION;
        copy_buf = tb->ptr;
    }
    f->ret = copy_buf;
    f->ret_len = ret_len;
    f->status = status;
    if (f->kcb_sp) tt_seh_frames_left(f->kcb_sp);
    tt_real_siglongjmp(f->jb, 1);
}

/* ================================================================== exports of Wine's unix ntdll (Linux ABI) */

#define HOST extern "C" __attribute__((visibility("default"), used))
#define UNIXLIB_CACHED_BUILTIN_(dll, name) \
    ({ static void *tt_cb_slot_ = nullptr; tt_cached_builtin(&tt_cb_slot_, "" dll, "" name); })
#define FWD(ret, name, params, args, ...) \
    HOST ret name params { tt_ensure_thread(); return ((ret (WINAPI *) params)UNIXLIB_CACHED_BUILTIN_("ntdll", #name)) args; }

FWD(NTSTATUS, NtClose, (HANDLE h), (h))
FWD(NTSTATUS, NtCreateKey, (HANDLE *k, DWORD a, void *oa, ULONG ti, void *cls, ULONG o, ULONG *d), (k, a, oa, ti, cls, o, d))
FWD(NTSTATUS, NtSetValueKey, (HANDLE k, const void *n, ULONG ti, ULONG t, const void *d, ULONG s), (k, n, ti, t, d, s))
FWD(NTSTATUS, NtQuerySystemInformation, (int c, void *b, ULONG l, ULONG *r), (c, b, l, r))
FWD(NTSTATUS, NtAllocateVirtualMemory, (HANDLE p, void **a, ULONG_PTR z, SIZE_T *s, ULONG t, ULONG pr), (p, a, z, s, t, pr))
FWD(NTSTATUS, NtFreeVirtualMemory, (HANDLE p, void **a, SIZE_T *s, ULONG t), (p, a, s, t))
FWD(NTSTATUS, NtWaitForSingleObject, (HANDLE h, BOOLEAN al, const void *t), (h, al, t))
FWD(NTSTATUS, NtQueryPerformanceCounter, (void *c, void *f), (c, f))
FWD(NTSTATUS, NtQueryInformationToken, (HANDLE t, int c, void *b, ULONG l, ULONG *r), (t, c, b, l, r))
FWD(NTSTATUS, NtQueryInformationProcess, (HANDLE p, int c, void *b, ULONG l, ULONG *r), (p, c, b, l, r))
/* host libraries are written against Wine's unix side, which takes NULL attributes: the internal entry does too */
NTSTATUS tt_nt_open_process_internal(HANDLE *out, DWORD access, const void *oa, const void *cid, bool probe_out);
HOST NTSTATUS NtOpenProcess(HANDLE *h, DWORD a, const void *oa, const void *cid) { tt_ensure_thread(); return tt_nt_open_process_internal(h, a, oa, cid, true); }
FWD(NTSTATUS, RtlUTF8ToUnicodeN, (WCHAR *d, ULONG dl, ULONG *r, const char *s, ULONG sl), (d, dl, r, s, sl))
FWD(NTSTATUS, RtlUnicodeToUTF8N, (char *d, ULONG dl, ULONG *r, const WCHAR *s, ULONG sl), (d, dl, r, s, sl))
HOST void *NtCurrentTeb(void) { tt_ensure_thread(); return tt_teb(); }

/* the Linux file system is UTF-8: Wine's unix_cp conversions */
extern NTSTATUS tt_utf8_to_utf16_n(WCHAR *, ULONG, ULONG *, const char *, ULONG);
extern NTSTATUS tt_utf16_to_utf8_n(char *, ULONG, ULONG *, const WCHAR *, ULONG);
extern NTSTATUS tt_nt_to_unix_path(const WCHAR *nt, UINT disposition, std::string &out);
HOST DWORD ntdll_umbstowcs(const char *src, DWORD srclen, WCHAR *dst, DWORD dstlen)
{
    ULONG r = 0;
    tt_utf8_to_utf16_n(dst, dst ? dstlen * 2 : 0, &r, src ? src : "", src ? srclen : 0);
    return r / 2;
}
HOST int ntdll_wcstoumbs(const WCHAR *src, DWORD srclen, char *dst, DWORD dstlen, BOOL strict)
{
    ULONG r = 0;
    static const WCHAR empty[1] = { 0 };
    NTSTATUS st = tt_utf16_to_utf8_n(dst, dst ? dstlen : 0, &r, src ? src : empty, src ? srclen * 2 : 0);
    if (strict && st == 0x00000107 /* STATUS_SOME_NOT_MAPPED */) return -1;
    return (int)r;
}
/* NT path -> malloc'ed Linux path, as Wine's unix ntdll gives it (the caller free()s it) */
HOST NTSTATUS ntdll_get_unix_file_name(const WCHAR *nt, char **unix_name, UINT disposition)
{
    if (!nt || !unix_name) return ST_INVALID_PARAMETER;
    *unix_name = nullptr;
    std::u16string wnt;
    for (size_t i = 0; i < 32768; i++) {
        uint16_t ch = 0;
        if (!tt_peek_u16(nt + i, &ch)) return (NTSTATUS)0xC0000005;
        if (!ch) break;
        wnt.push_back((char16_t)ch);
    }
    std::string out;
    NTSTATUS st = tt_nt_to_unix_path((const WCHAR *)wnt.c_str(), disposition, out);
    if (st && st != (NTSTATUS)0xC000000F /* STATUS_NO_SUCH_FILE */) return st;
    *unix_name = strdup(out.c_str());
    return *unix_name ? st : ST_NO_MEMORY;
}
/* Linux path -> malloc'ed NT path ("\??\C:\..."); unused disposition as in Wine for existing names */
HOST NTSTATUS ntdll_get_dos_file_name(const char *unix_name, WCHAR **dos, UINT disposition)
{
    (void)disposition;
    if (!unix_name || !dos) return ST_INVALID_PARAMETER;
    *dos = nullptr;
    std::string nt = tt_host_to_nt_path(unix_name);
    if (nt.empty()) return (NTSTATUS)0xC000003A;                            /* STATUS_OBJECT_PATH_NOT_FOUND */
    ULONG r = 0;
    tt_utf8_to_utf16_n(nullptr, 0, &r, nt.c_str(), (ULONG)nt.size());
    WCHAR *out = (WCHAR *)malloc(r + 2);
    if (!out) return ST_NO_MEMORY;
    tt_utf8_to_utf16_n(out, r, &r, nt.c_str(), (ULONG)nt.size());
    out[r / 2] = 0;
    *dos = out;
    return ST_SUCCESS;
}

/* Wine's debug channels, driven by WINEDEBUG ("warn+steam,-fixme,+all"): FIXME and ERR on by default */
struct wine_debug_channel { unsigned char flags; char name[15]; };
enum { DBCL_FIXME, DBCL_ERR, DBCL_WARN, DBCL_TRACE, DBCL_INIT = 7 };
static unsigned char channel_flags(const char *name)
{
    unsigned char flags = (1 << DBCL_FIXME) | (1 << DBCL_ERR);
    const char *spec = getenv("WINEDEBUG");
    if (!spec) return flags;
    std::string s = spec;
    for (size_t a = 0; a <= s.size();) {
        size_t b = s.find(',', a);
        std::string opt = s.substr(a, b == std::string::npos ? std::string::npos : b - a);
        a = b == std::string::npos ? s.size() + 1 : b + 1;
        size_t op = opt.find_first_of("+-");
        if (op == std::string::npos) continue;
        std::string cls = opt.substr(0, op), ch = opt.substr(op + 1);
        if (ch != "all" && ch != name) continue;
        unsigned char mask = cls.empty() ? 0xF : cls == "fixme" ? 1 << DBCL_FIXME : cls == "err" ? 1 << DBCL_ERR
                           : cls == "warn" ? 1 << DBCL_WARN : cls == "trace" ? 1 << DBCL_TRACE : 0;
        if (opt[op] == '+') flags |= mask; else flags &= (unsigned char)~mask;
    }
    return flags;
}
HOST unsigned char __wine_dbg_get_channel_flags(wine_debug_channel *ch)
{
    if (!ch) return 0;
    if (ch->flags & (1 << DBCL_INIT)) {                       /* computed once per channel, like Wine */
        char name[16]; memcpy(name, ch->name, 15); name[15] = 0;
        ch->flags = channel_flags(name);
    }
    return ch->flags;
}
struct wine_dbg_tls {
    char ring[4096];
    size_t pos;
    char line[1024];
    size_t len;
    char *pe_ring;    /* < 2 GiB tt_heap_alloc(4096) ring for PE callers (H45-CS-03) */
    size_t pe_pos;
};
static pthread_key_t wine_dbg_key;
static pthread_once_t wine_dbg_key_once = PTHREAD_ONCE_INIT;
static int wine_dbg_key_ready;
static void wine_dbg_dtor(void *p)
{
    auto *t = (wine_dbg_tls *)p;
    if (t->pe_ring) tt_heap_free(t->pe_ring);
    free(t);
}
static void wine_dbg_key_init(void)
{
    if (pthread_key_create(&wine_dbg_key, wine_dbg_dtor) == 0)
        __atomic_store_n(&wine_dbg_key_ready, 1, __ATOMIC_RELEASE);
}
static const char *wine_dbg_pe_null(void)
{
    static char *p = nullptr;
    char *cur = __atomic_load_n(&p, __ATOMIC_ACQUIRE);
    if (__builtin_expect(cur != nullptr, 1)) return cur;
    char *buf = (char *)tt_heap_alloc(7, false);
    if (!buf) return "(null)";
    memcpy(buf, "(null)", 7);
    char *expected = nullptr;
    if (!__atomic_compare_exchange_n(&p, &expected, buf, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        tt_heap_free(buf);
        return expected;
    }
    return buf;
}
static wine_dbg_tls *wine_dbg_get(bool create)
{
    if (!__atomic_load_n(&wine_dbg_key_ready, __ATOMIC_ACQUIRE)) {
        if (!create) return nullptr;
        pthread_once(&wine_dbg_key_once, wine_dbg_key_init);
        if (!__atomic_load_n(&wine_dbg_key_ready, __ATOMIC_ACQUIRE)) return nullptr;
    }
    wine_dbg_tls *t = (wine_dbg_tls *)pthread_getspecific(wine_dbg_key);
    if (!t && create) {
        t = (wine_dbg_tls *)calloc(1, sizeof *t);
        if (t && pthread_setspecific(wine_dbg_key, t) != 0) { free(t); return nullptr; }
    }
    return t;
}
HOST const char *__wine_dbg_strdup(const char *str)
{
    if (!str) return "(null)";
    wine_dbg_tls *t = wine_dbg_get(true);
    if (!t) return str;
    size_t n = strlen(str) + 1;
    if (n > sizeof t->ring) { str += n - sizeof t->ring; n = sizeof t->ring; }
    if (t->pos + n > sizeof t->ring) t->pos = 0;
    char *r = t->ring + t->pos;
    memcpy(r, str, n);
    t->pos += n;
    return r;
}
/* Wine's output is line-buffered per thread, so a header and its message reach the log in one write and lines of
 * threads do not mix; a line longer than the buffer goes out in pieces (Wine hangs on one, DXVK splits for it).
 * The log is TITANIA_LOG when set (as tt_log's: a redirected stderr would lose it), else stderr */
namespace tt_process { void tt_log_write_raw(const char *buf, size_t n); }
static void dbg_write(const char *s, size_t n) { tt_process::tt_log_write_raw(s, n); }
static void dbg_append(const char *s, size_t n)
{
    wine_dbg_tls *t = wine_dbg_get(true);
    if (!t) { dbg_write(s, n); return; }
    size_t len = t->len;   /* read once: a handler logging on this thread meanwhile loses a fragment, never overflows */
    if (len + n > sizeof t->line) { dbg_write(t->line, len); t->len = len = 0; }
    if (n > sizeof t->line) { dbg_write(s, n); return; }
    memcpy(t->line + len, s, n);
    t->len = len + n;
}
/* the thread's unfinished line, ended, before an event the log reports (a message box): a program that fails
 * right after an err: without its '\n' would lose the text that explains why */
void tt_wine_dbg_flush(void)
{
    wine_dbg_tls *t = wine_dbg_get(false);
    if (!t) return;
    size_t len = t->len;
    if (!len) return;
    t->len = 0;
    if (len == sizeof t->line) { dbg_write(t->line, len); len = 0; }
    t->line[len++] = '\n';
    dbg_write(t->line, len);
}
HOST int __wine_dbg_output(const char *str)
{
    if (!str) return 0;
    size_t n = strlen(str), total = n;
    const char *end = (const char *)memrchr(str, '\n', n);
    if (end) {
        size_t l = (size_t)(end + 1 - str);
        dbg_append(str, l);
        if (wine_dbg_tls *t = wine_dbg_get(false); t && t->len) {
            size_t fl = t->len;
            t->len = 0;
            dbg_write(t->line, fl);
        }
        str += l; n -= l;
    }
    if (n) dbg_append(str, n);
    return (int)total;
}
HOST int __wine_dbg_header(int cls, wine_debug_channel *ch, const char *function)
{
    static const char *const names[] = { "fixme", "err", "warn", "trace" };
    if ((unsigned)cls >= 4) return -1;
    if (!(__wine_dbg_get_channel_flags(ch) & (1 << cls))) return -1;
    if (wine_dbg_tls *t = wine_dbg_get(false); t && t->len) return 0;   /* the thread is inside a line: no header, as in Wine */
    char buf[160];
    char name[16] = { 0 };
    if (ch) memcpy(name, ch->name, 15);
    int n = snprintf(buf, sizeof buf, "%04x:%04x:%s:%s:%s ", (unsigned)getpid(), (unsigned)gettid(), names[cls],
                     name, function ? function : "");
    return __wine_dbg_output(buf) ? n : 0;
}

static __attribute__((noinline)) void kcb_invoke(cb_frame *f, void *fn, const void *args, ULONG len, void *seh)
{
    f->kcb_sp = (uintptr_t)__builtin_frame_address(0);
    if (!sigsetjmp(f->jb, 0)) f->status = ((NTSTATUS (WINAPI *)(void *, ULONG))fn)((void *)args, len);   /* plain return: no result buffer */
    else *(void **)tt_teb() = seh;   /* NtCallbackReturn from inside a __try: its frames are gone with the stack (review 88 L6) */
}

/* a call into PE code through the process's kernel callback table */
HOST NTSTATUS KeUserModeCallback(ULONG id, const void *args, ULONG len, void **ret, ULONG *ret_len)
{
    tt_ensure_thread();
    if (ret) *ret = nullptr;
    if (ret_len) *ret_len = 0;
    uint8_t *peb = tt_current_peb();
    void *table_raw = nullptr;
    if (!peb || !tt_peek_ptr(peb + PEB_KernelCallbackTable, &table_raw) || !table_raw)
        return ST_NOT_IMPLEMENTED;
    void **table = (void **)table_raw;
    if (table == __atomic_load_n(&tt_u32_kcb_table, __ATOMIC_ACQUIRE) && id >= TT_U32_KCB_COUNT)
        return ST_NOT_IMPLEMENTED;
    if ((size_t)id > (UINTPTR_MAX - (uintptr_t)table) / sizeof(void *)) return ST_NOT_IMPLEMENTED;
    void *fn = nullptr;
    NTSTATUS pst = 0;
    if (!tt_probe_read_val(&table[id], &fn, &pst) || !fn) return ST_NOT_IMPLEMENTED;
    cb_frame f;
    f.kcb_sp = 0; f.ret = nullptr; f.ret_len = 0;
    tt::UnwindUndo top_unwind([&] { return (void *)(f.prev = cb_top.get()); }, [](void *p) { cb_top.set((cb_frame *)p); });
    if (!cb_top.set(&f)) { top_unwind.end(); return ST_NO_MEMORY; }
    void *seh = *(void **)tt_teb();   /* TEB.NtTib.ExceptionList (fs:[0] on i386) */
    uintptr_t ucall_slot[3];
#ifdef __x86_64__
    uint8_t *kcb_teb = tt_teb();
    uintptr_t kcb_teb378 = tt_wine_frame_base ? *(const uintptr_t *)(kcb_teb + 0x378) : 0u;
    uintptr_t kcb_fstep = tt_wine_frame_step(kcb_teb);
    uintptr_t kcb_slo = 0;
    if (tt_wine_frame_base) tt_syscall_stack_bounds(&kcb_slo, nullptr);
    bool ucall_paused = __builtin_expect(
        tt_unix_call_depth != 0 ||
        (tt_wine_frame_base && (tt_wine_frame_in_ucall(kcb_teb378, tt_wine_frame_base, kcb_slo, kcb_fstep) ||
                                *(const uint8_t *)(kcb_teb + 0x340) == 0u)), 0);
#else
    bool ucall_paused = __builtin_expect(tt_unix_call_depth != 0, 0);
#endif
    if (__builtin_expect(ucall_paused, 0)) tt_unix_call_pause(ucall_slot, (uintptr_t)ucall_slot, (uintptr_t)ucall_slot);
    {
        tt::AppCall app_call;
        kcb_invoke(&f, fn, args, len, seh);
    }
    if (__builtin_expect(ucall_paused, 0)) tt_unix_call_unpause(ucall_slot);
    top_unwind.back();
    cb_top.set(f.prev);
    if (ret) *ret = f.ret;
    if (ret_len) *ret_len = f.ret_len;
    return f.status;
}

/* the same for PE code (ntdll's Wine-named exports: DXVK and VKD3D-Proton log through __wine_dbg_output instead of
 * writing <exe>_d3d11.log files, winecrt0 in Proton's DLLs uses all four; Wine declares them __cdecl) */
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static CDECL __attribute__((noinline, cold)) unsigned char wine_dbg_init_channel_slow(wine_debug_channel *ch)
{
    tt::KeepErrno ke;
    NTSTATUS pst = 0;
    wine_debug_channel snap = {};
    if (!tt_probe_read_range(ch, sizeof *ch, &pst) || !tt_peek_copy(&snap, ch, sizeof snap)) return 0;
    unsigned char fl = snap.flags;
    if (fl & (1 << DBCL_INIT)) {
        char name[16];
        memcpy(name, snap.name, 15);
        name[15] = 0;
        fl = channel_flags(name);
        if (tt_probe_write_range(&ch->flags, 1, &pst)) (void)tt_poke_copy(&ch->flags, &fl, 1);
    }
    return fl;
}
static CDECL TT_NOSP unsigned char tt___wine_dbg_get_channel_flags(wine_debug_channel *ch)
{
    uintptr_t a = (uintptr_t)ch;
    uint8_t fl = 0;
    if (__builtin_expect(!a || a > tt_probe_user_max() || !tt_peek_u8(&ch->flags, &fl), 0)) return 0;
    if (__builtin_expect(fl & (1 << DBCL_INIT), 0)) return wine_dbg_init_channel_slow(ch);
    return fl;
}
static CDECL const char *tt___wine_dbg_strdup(const char *str)
{
    tt::KeepErrno ke;
    std::string s;
    if (!str || !tt_peek_guest_astr(str, s)) return wine_dbg_pe_null();
    wine_dbg_tls *t = wine_dbg_get(true);
    if (!t) return wine_dbg_pe_null();
    if (!t->pe_ring) {
        t->pe_ring = (char *)tt_heap_alloc(sizeof t->ring, false);
        if (!t->pe_ring) return wine_dbg_pe_null();
        t->pe_pos = 0;
    }
    const char *src = s.c_str();
    size_t n = s.size() + 1;
    if (n > sizeof t->ring) { src += n - sizeof t->ring; n = sizeof t->ring; }
    if (t->pe_pos + n > sizeof t->ring) t->pe_pos = 0;
    char *r = t->pe_ring + t->pe_pos;
    memcpy(r, src, n);
    t->pe_pos += n;
    return r;
}
static CDECL int tt___wine_dbg_output(const char *str)
{
    tt::KeepErrno ke;
    size_t n = 0;
    if (!str || !tt_safe_cstrnlen(str, SIZE_MAX, &n) || !n) return 0;
    char sbuf[1024];
    if (n < sizeof sbuf) {
        if (!tt_peek_copy(sbuf, str, n)) return 0;
        sbuf[n] = '\0';
        return __wine_dbg_output(sbuf);
    }
    if (tt::can_alloc_hw(n + 1)) {
        if (char *copy = (char *)malloc(n + 1)) {
            if (!tt_peek_copy(copy, str, n)) { free(copy); return 0; }
            copy[n] = '\0';
            int r = __wine_dbg_output(copy);
            free(copy);
            return r;
        }
    }
    /* OOM fallback: stream via stack buffer so raw guest `str` never reaches dbg_write/log_mu */
    int total = 0;
    for (size_t off = 0; off < n; ) {
        size_t chunk = n - off >= sizeof sbuf ? sizeof sbuf - 1 : n - off;
        if (!tt_peek_copy(sbuf, str + off, chunk)) break;
        sbuf[chunk] = '\0';
        total += __wine_dbg_output(sbuf);
        off += chunk;
    }
    return total;
}
static CDECL int tt___wine_dbg_header(int cls, wine_debug_channel *ch, const char *function)
{
    tt::KeepErrno ke;
    static const char *const names[] = { "fixme", "err", "warn", "trace" };
    if ((unsigned)cls >= 4) return -1;
    if (!(tt___wine_dbg_get_channel_flags(ch) & (1 << cls))) return -1;
    if (wine_dbg_tls *t = wine_dbg_get(false); t && t->len) return 0;
    std::string fn;
    if (function && !tt_peek_guest_astr(function, fn)) fn.clear();
    char buf[160];
    char name[16] = { 0 };
    if (ch) (void)tt_peek_copy(name, ch->name, 15);
    int n = snprintf(buf, sizeof buf, "%04x:%04x:%s:%s:%s ", (unsigned)getpid(), (unsigned)gettid(), names[cls], name, fn.c_str());
    return __wine_dbg_output(buf) ? n : 0;
}
static WINAPI int tt___wine_dbg_write(const char *str, unsigned int len)
{
    tt::KeepErrno ke;
    if (!len) return 0;
    if (!str) return -1;
    if (len > (unsigned int)INT_MAX) len = (unsigned int)INT_MAX;
    NTSTATUS pst = 0;
    if (!tt_probe_read_range(str, len, &pst)) return -1;
    char sbuf[4096];
    if (len <= sizeof sbuf) {
        if (!tt_peek_copy(sbuf, str, len)) return -1;
        tt_process::tt_log_write_raw(sbuf, len);
        return (int)len;
    }
    char *copy = (char *)malloc(len);
    if (!copy) {
        unsigned int off = 0;
        while (off < len) {
            unsigned int chunk = len - off > sizeof sbuf ? (unsigned int)sizeof sbuf : len - off;
            if (!tt_peek_copy(sbuf, str + off, chunk)) return off ? (int)off : -1;
            tt_process::tt_log_write_raw(sbuf, chunk);
            off += chunk;
        }
        return (int)len;
    }
    if (!tt_peek_copy(copy, str, len)) { free(copy); return -1; }
    tt_process::tt_log_write_raw(copy, len);
    free(copy);
    return (int)len;
}

TT_EXPORTS("ntdll", unixlib,
    TT_X(__wine_dbg_get_channel_flags), TT_X(__wine_dbg_strdup), TT_X(__wine_dbg_output), TT_X(__wine_dbg_header),
    TT_X(__wine_dbg_write), TT_X(__wine_unix_call),
#ifdef __x86_64__
    { "__wine_unix_call_dispatcher", (void *)&dispatcher_ptr },
    { "__wine_syscall_dispatcher", (void *)&syscall_dispatcher_ptr },
    { "__wine_unixlib_handle", (void *)&unixlib_handle_val },
#endif
    TT_X(__wine_ctrl_routine), TT_X(__wine_unix_spawnvp),
    TT_X(wine_server_call), TT_X(wine_server_fd_to_handle), TT_X(wine_server_handle_to_fd),
    TT_X(NtCallbackReturn), { "ZwCallbackReturn", (void *)tt_NtCallbackReturn })

#ifndef __x86_64__
static tt_export unixlib_data_exp[3];
static tt_export_table unixlib_data_tab = { "ntdll", unixlib_data_exp, 3, NULL };
__attribute__((constructor)) static void unixlib_data_init(void)
{
    UnixlibLowData *d = unixlib_low_data();
    if (!d) return;
    unixlib_data_exp[0] = { "__wine_unix_call_dispatcher", (void *)&d->dispatcher_ptr };
    unixlib_data_exp[1] = { "__wine_syscall_dispatcher",   (void *)&d->syscall_dispatcher_ptr };
    unixlib_data_exp[2] = { "__wine_unixlib_handle",       (void *)&d->unixlib_handle_val };
    tt_register_exports(&unixlib_data_tab);
}
#endif
