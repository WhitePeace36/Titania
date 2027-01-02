/* process_suspend.cpp: where a thread may be stopped, the suspend signal handler, no-suspend regions and
 * condition variables, SuspendThread/ResumeThread, thread contexts (split from process.cpp) */
#include "remote_thread.h"
#include "handle_table.h"
#include "proclist.h"
#include "nt_hook_call.h"
#include "process_internal.h"
#include "module_lookup.h"
#include "util/call_refs.h"
#include "util/call_site.h"
#include "util/count_lock.h"
#include "util/nested_suspend.h"
#include "util/eos_mprotect.h"
#include "util/unwind_lock.h"
#include "util/sysv_lock.h"
#include "util/unwind_undo.h"
#include "util/plain_lock.h"
#include "util/keep_errno.h"
#include "stack_room.h"
#include "util/sig_entry.h"
#include "util/known_wait.h"
#include "util/parked_stop.h"
#include "util/apc_due.h"
#include "util/rwlock.h"
#include "util/guest_copy.h"
#include "util/handle_rights.h"
#include "util/vdso.h"
#include "util/win_id.h"
#include "util/open_eintr.h"
#include "util/readlink_str.h"
#include <spawn.h>
#include <sys/random.h>
#include <sys/wait.h>
#include <termios.h>
#include <threads.h>

/* SuspendThread on a running thread: a signal stops it in a handler that saves its registers
 * (GetThreadContext reads them, SetThreadContext changes them) and waits on a futex until the
 * count drops to zero. Suspension is synchronous: SuspendThread returns once the thread stopped. */
extern void tt_ucontext_to_context(const void *uc, CONTEXT *c);
extern void tt_context_to_ucontext(const CONTEXT *c, void *uc);
extern void tt_dr_ran(tt_thread *t);   /* debugapi.cpp */
extern WINAPI uint64_t tt_monotonic_100ns_ms(void);
#ifdef __x86_64__
extern "C" void tt_ucontext_force_cs64(void *ucv);
#endif
/* ---- where a thread may be stopped ----
 * Titania's own locks are no-suspend regions (titania.h). libc's are not counted anywhere: instead a thread is
 * not stopped while it executes inside libc, the dynamic linker, libstdc++ or libgcc_s (their arena, stdio,
 * dl, time-zone and unwinder locks are held only while the PC is in there). The handler then answers "busy"
 * and the suspender signals again a few dozen microseconds later. (An earlier version made malloc & co.
 * regions by defining them in the executable: 1-2 ns on every allocation, and stdio, malloc_trim and the dl
 * locks were still open.) One refinement keeps that from starving the suspender:
 *  - A system call is a place to stop: the signal is delivered when the call returns (or is put back to be
 *    restarted), so a thread that does I/O in a loop always shows up on the instruction after it. What it can
 *    hold there is a stream's own lock at most. Not so in the calls malloc makes under its arena locks (mmap,
 *    munmap, mremap, brk, madvise, mprotect): there it is busy.
 * (The string and memory functions cannot be stop points: realloc copies under its arena's lock.) */
struct pc_range { uintptr_t lo, hi; };
struct nostop_tab { pc_range r[128]; int n; };
static nostop_tab nostop_bufs[4];
static nostop_tab *nostop_cur = &nostop_bufs[0];
static unsigned nostop_slot;
static pthread_mutex_t nostop_refresh_lock = PTHREAD_MUTEX_INITIALIZER;
static pc_range memcalls[16], libc_text[4], ldso_text[4], yield_calls[2];
static int nlibc_text, nldso_text, nyield_calls;
static uintptr_t libc_base;
static const ElfW(Dyn) *libc_dyn;
static const ElfW(Sym) *libc_syms;   /* its .dynsym */
static const char *libc_strtab;
static const uint32_t *libc_gnu;
static const uint16_t *libc_versym;
static uint32_t nlibc_syms;
#ifdef __x86_64__
static pc_range self_text[4];
static int nself_text;
#endif
static uintptr_t vdso_lo, vdso_hi;
#ifndef __x86_64__
static uintptr_t vsyscall_stub;   /* __kernel_vsyscall */
#endif
static int nmemcalls;
static inline const nostop_tab *nostop_snapshot(void) { return __atomic_load_n(&nostop_cur, __ATOMIC_ACQUIRE); }
struct nostop_collect_ctx { nostop_tab *tab; bool collect_libc; };
static int nostop_collect(struct dl_phdr_info *info, size_t, void *arg)
{
    nostop_collect_ctx *ctx = (nostop_collect_ctx *)arg;
    nostop_tab *t = ctx->tab;
    const char *n = info->dlpi_name ? info->dlpi_name : "";
#ifdef __x86_64__
    if (ctx->collect_libc && !n[0]) {
        for (int i = 0; i < info->dlpi_phnum && nself_text < (int)(sizeof self_text / sizeof self_text[0]); i++) {
            const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
            if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X))
                self_text[nself_text++] = { info->dlpi_addr + ph->p_vaddr, info->dlpi_addr + ph->p_vaddr + ph->p_memsz };
        }
    }
#endif
    const char *b = strrchr(n, '/'); b = b ? b + 1 : n;
    static const char *const libs[] = {
        "libc.so", "ld-linux", "libstdc++.so", "libgcc_s.so", "libpthread.so",
        "libwayland-client.so", "libwayland-egl.so", "libvulkan.so", "libvulkan_",
        "libdrm.so", "libdrm_", "libEGL.so", "libEGL_mesa", "libGLX_", "libGLdispatch.so",
        "libOpenGL.so", "libnvidia-", "libgallium", "libpipewire-0.3"
    };
    bool take = false;
    for (const char *l : libs) if (!strncmp(b, l, strlen(l))) { take = true; break; }
    if (!take) return 0;
    if (ctx->collect_libc && !libc_dyn && !strncmp(b, "libc.so", 7)) {
        for (int i = 0; i < info->dlpi_phnum; i++)
            if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) {
                libc_base = info->dlpi_addr;
                libc_dyn = (const ElfW(Dyn) *)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
                break;
            }
    }
    for (int i = 0; i < info->dlpi_phnum && t->n < (int)(sizeof t->r / sizeof t->r[0]); i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type != PT_LOAD || !(ph->p_flags & PF_X)) continue;
        t->r[t->n].lo = info->dlpi_addr + ph->p_vaddr; t->r[t->n].hi = t->r[t->n].lo + ph->p_memsz; t->n++;
        if (ctx->collect_libc) {
            if (!strncmp(b, "libc.so", 7) && nlibc_text < (int)(sizeof libc_text / sizeof libc_text[0])) libc_text[nlibc_text++] = t->r[t->n - 1];
            if (!strncmp(b, "ld-linux", 8) && nldso_text < (int)(sizeof ldso_text / sizeof ldso_text[0])) ldso_text[nldso_text++] = t->r[t->n - 1];
        }
    }
    return 0;
}
static void nostop_publish(bool collect_libc)
{
    pthread_mutex_lock(&nostop_refresh_lock);
    nostop_tab tmp = {};
    nostop_collect_ctx ctx = { &tmp, collect_libc };
    dl_iterate_phdr(nostop_collect, &ctx);
    const nostop_tab *cur = __atomic_load_n(&nostop_cur, __ATOMIC_RELAXED);
    if (tmp.n != cur->n || (tmp.n && memcmp(tmp.r, cur->r, (size_t)tmp.n * sizeof(pc_range)) != 0)) {
        nostop_tab *dst = &nostop_bufs[++nostop_slot & 3u];
        *dst = tmp;
        __atomic_store_n(&nostop_cur, dst, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&nostop_refresh_lock);
}
extern "C" void tt_nostop_refresh(void) { nostop_publish(false); }
static inline bool in_ranges(const pc_range *r, int n, uintptr_t pc);
/* a function of libc itself (the executable defines some of these names too: its munmap is a debugging wrapper).
 * Resolved from libc's own PT_DYNAMIC + DT_GNU_HASH collected by dl_iterate_phdr — never dlopen("libc.so.6")
 * during early startup while the original thread has %gs == 0 (EOS EAC hooks dlopen and reads TEB->PEB->Ldr). */
static const ElfW(Sym) *libc_dynsym_find(const char *name)
{
    if (!libc_syms || !libc_strtab || !libc_gnu || !libc_gnu[0]) return NULL;
    uint32_t nbuckets = libc_gnu[0], symoffset = libc_gnu[1], bloom_size = libc_gnu[2];
    const uint32_t *buckets = (const uint32_t *)((const ElfW(Addr) *)(libc_gnu + 4) + bloom_size);
    const uint32_t *chain = buckets + nbuckets;
    uint32_t h = 5381;
    for (const unsigned char *p = (const unsigned char *)name; *p; p++) h = (h << 5) + h + *p;
    uint32_t k = buckets[h % nbuckets];
    if (k < symoffset) return NULL;
    for (; k < nlibc_syms; k++) {
        uint32_t ch = chain[k - symoffset];
        if ((ch | 1u) == (h | 1u)) {
            const ElfW(Sym) *s = &libc_syms[k];
            if (s->st_shndx != SHN_UNDEF && !strcmp(libc_strtab + s->st_name, name) &&
                (!libc_versym || !(libc_versym[k] & 0x8000u)))
                return s;
        }
        if (ch & 1u) break;
    }
    return NULL;
}
static void *libc_sym_addr(const char *name)
{
    if (libc_syms && libc_strtab && libc_gnu) {
        const ElfW(Sym) *s = libc_dynsym_find(name);
        if (!s) return NULL;
        int type = ELF64_ST_TYPE(s->st_info);
        if (type == STT_FUNC && s->st_value) return (void *)(libc_base + s->st_value);
        if (type == STT_GNU_IFUNC && s->st_value) {
            void *a = dlsym(RTLD_NEXT, name);
            if (a && in_ranges(libc_text, nlibc_text, (uintptr_t)a)) return a;
            uintptr_t res = libc_base + s->st_value;
            if (in_ranges(libc_text, nlibc_text, res)) return ((void *(*)(void))res)();
            return NULL;
        }
        return NULL;
    }
    return dlsym(RTLD_NEXT, name);
}
static bool sym_range(const char *name, pc_range *r)
{
    if (const ElfW(Sym) *s = libc_dynsym_find(name)) {
        if (ELF64_ST_TYPE(s->st_info) == STT_FUNC && s->st_value && s->st_size) {
            r->lo = libc_base + s->st_value; r->hi = r->lo + s->st_size;
            return true;
        }
    }
    void *a = libc_sym_addr(name);
    /* (dladdr1 below goes through all symbols too, by hash chains: 140,000 instructions for each name at every program start) */
    if (a) for (const ElfW(Sym) *s = libc_syms, *e = s + nlibc_syms; s < e; s++)
        if (libc_base + s->st_value == (uintptr_t)a && s->st_size && s->st_shndx != SHN_UNDEF && ELF64_ST_TYPE(s->st_info) == STT_FUNC) {
            r->lo = (uintptr_t)a; r->hi = r->lo + s->st_size;
            return true;
        }
    Dl_info di; ElfW(Sym) *sym = NULL;
    if (!a || !dladdr1(a, &di, (void **)&sym, RTLD_DL_SYMENT) || !sym || !sym->st_size) return false;
    r->lo = (uintptr_t)a; r->hi = r->lo + sym->st_size;
    return true;
}
/* suspend_at_return's table: the functions (by the start of their unwind entry) whose return is a place to stop */
static uintptr_t ret_adm[128];
static int nret_adm;
static bool pe_walk_ok;   /* the stop handler may walk host frames (pe_find): the unwinder takes no lock, no shadow stack */
static const uintptr_t *libc_exports;   /* while nostop_init runs: every function libc exports, sorted */
static size_t nlibc_exports;
/* the unwind entry (FDE) that covers pc: the function's start and end. libgcc's lookup (lock-free with glibc
 * >= 2.35: _dl_find_object); glibc's tables are all "pc-relative, 4 bytes", anything else is not understood. */
struct tt_eh_bases { void *tbase, *dbase, *func; };
extern "C" const void *_Unwind_Find_FDE(void *pc, struct tt_eh_bases *bases);
static bool fde_range(uintptr_t pc, pc_range *r)
{
    tt_eh_bases b = {};
    const uint8_t *f = (const uint8_t *)_Unwind_Find_FDE((void *)pc, &b);
    if (!f || !b.func) return false;
    int32_t rel; uint32_t len;
    memcpy(&rel, f + 8, 4); memcpy(&len, f + 12, 4);
    if ((uintptr_t)(f + 8) + (intptr_t)rel != (uintptr_t)b.func || !len) return false;
    r->lo = (uintptr_t)b.func; r->hi = r->lo + len;
    return pc >= r->lo && pc < r->hi;
}
static bool ret_admitted(uintptr_t fn) { for (int i = 0; i < nret_adm; i++) if (ret_adm[i] == fn) return true; return false; }
static bool libc_exported(uintptr_t fn)
{
    size_t lo = 0, hi = nlibc_exports;
    while (lo < hi) { size_t mid = (lo + hi) / 2; if (libc_exports[mid] < fn) lo = mid + 1; else hi = mid; }
    return lo < nlibc_exports && libc_exports[lo] == fn;
}
/* fn (the start of an unwind entry inside libc) is admitted, and so is what it jumps to at its end: glibc's
 * malloc, free, calloc and memalign leave through "jmp" into internal functions (their slow paths), which are
 * then the outermost libc frame. Those are found in the function's own code: a "jmp rel32" (E9) that leaves
 * the function and lands exactly on the start of another unwind entry of libc that is no exported function.
 * (The bytes are scanned, not decoded: an E9 inside another instruction counts only if those four conditions
 * hold for the address it happens to form.) Two levels: the targets' own jumps as well. */
static void ret_admit(uintptr_t fn, int depth)
{
    pc_range r;
    if (ret_admitted(fn) || nret_adm >= (int)(sizeof ret_adm / sizeof ret_adm[0])) return;
    if (!fde_range(fn, &r) || r.lo != fn || r.hi - r.lo > (1u << 16)) return;
    ret_adm[nret_adm++] = fn;
    if (depth <= 0 || !libc_exports) return;
    for (const uint8_t *p = (const uint8_t *)r.lo; (uintptr_t)p + 5 <= r.hi; p++) {
        if (*p != 0xE9) continue;
        int32_t rel; memcpy(&rel, p + 1, 4);
        uintptr_t tgt = (uintptr_t)p + 5 + (intptr_t)rel;
        pc_range tr;
        if ((tgt >= r.lo && tgt < r.hi) || !in_ranges(libc_text, nlibc_text, tgt) || libc_exported(tgt)) continue;
        if (fde_range(tgt, &tr) && tr.lo == tgt) ret_admit(tgt, depth - 1);
    }
}
/* The dynamic linker's own locks. A host library that calls dlopen itself (the Vulkan loader loading an ICD,
 * NSS, gconv; Titania's own calls are no-suspend regions) holds the load lock while the new library's
 * constructors run, and those run with the PC in that library: outside libc and ld.so, a place to stop by the
 * rules above. Stopped there, the thread kept the lock, and the suspender's next dlopen, dlsym or
 * dl_iterate_phdr (a GC that loads a library, an unwinder of an older libgcc) waited until the thread was resumed,
 * which the suspender never got to: a hang that Windows does not have (its loader lock is only held for PE
 * DLLs, whose DllMain a suspension may indeed stop). The same with the lock dl_iterate_phdr holds around its
 * callbacks. So a thread that owns one of them is "busy" like a thread inside libc: the suspender asks again and
 * the thread stops once it has let go (and is out of libc), which is where SuspendThread then returns.
 * The locks are recursive pthread mutexes in ld.so's _rtld_global (the load lock, the write lock dl_iterate_phdr
 * takes, the TLS lock, one per namespace); their owner field is the owning thread's ID. They are found by
 * their initial state (no thread holds one while Titania starts) and the finding is checked: inside a
 * dl_iterate_phdr callback one of them must be ours. (A false match is harmless: its "owner" word is some other
 * field of the structure, which would have to hold this thread's ID.) Anything else (another libc) and the table stays
 * empty: the old behaviour, a thread is stopped wherever its PC allows. */
static pthread_mutex_t *ldso_locks[64];
static int nldso_locks;
static bool ldso_lock_held(pid_t tid)
{
    for (int i = 0; i < nldso_locks; i++) if (__atomic_load_n(&ldso_locks[i]->__data.__owner, __ATOMIC_RELAXED) == tid) return true;
    return false;
}
bool tt_ldso_lock_held(pid_t tid) { return ldso_lock_held(tid); }
static int ldso_locks_check(struct dl_phdr_info *, size_t, void *arg)
{
    pid_t me = (pid_t)syscall(SYS_gettid);
    int *r = (int *)arg;   /* [0] how many of them are ours, [1] the index of the first */
    r[0] = 0;
    for (int i = 0; i < nldso_locks; i++) if (ldso_locks[i]->__data.__owner == me && !r[0]++) r[1] = i;
    return 1;
}
static void ldso_locks_init(void)
{
    void *g = dlsym(RTLD_DEFAULT, "_rtld_global");
    Dl_info di; ElfW(Sym) *sym = NULL;
    if (!g || !dladdr1(g, &di, (void **)&sym, RTLD_DL_SYMENT) || !sym || sym->st_size < sizeof(pthread_mutex_t)) return;
    static const pthread_mutex_t fresh = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
    const size_t al = alignof(pthread_mutex_t);
    uintptr_t lo = ((uintptr_t)g + al - 1) & ~(uintptr_t)(al - 1), hi = (uintptr_t)g + sym->st_size;
    for (uintptr_t p = lo; p + sizeof(pthread_mutex_t) <= hi && nldso_locks < (int)(sizeof ldso_locks / sizeof ldso_locks[0]); p += al)
        if (!memcmp((const void *)p, &fresh, sizeof fresh)) ldso_locks[nldso_locks++] = (pthread_mutex_t *)p;
    /* (every position is looked at, also inside a match: a field that happens to read 1 in front of a lock makes
     * a false match that overlaps the real one; skipping past it lost i386's load lock) */
    int mine[2] = { -1, -1 };
    dl_iterate_phdr(ldso_locks_check, mine);
    if (mine[0] < 1) {
        if (nldso_locks) tt_log("the dynamic linker's locks were not recognised (%d candidates, %d held in dl_iterate_phdr): a thread may be suspended holding one\n", nldso_locks, mine[0]);
        nldso_locks = 0;
        return;
    }
    /* The load lock, the one dlopen holds, is right in front of that write lock (_dl_load_lock, then
     * _dl_load_write_lock in every glibc since 2.3). Held by another thread right now (an LD_PRELOAD's or a
     * driver's dlopen), it did not read as fresh: taken by its place then, a recursive mutex with an owner.
     * (Review 100 F5: only the write lock was validated, and a load lock held at startup left N4 off for dlopen.) */
    pthread_mutex_t *load = (pthread_mutex_t *)((uintptr_t)ldso_locks[mine[1]] - sizeof(pthread_mutex_t));
    bool have = false;
    for (int i = 0; i < nldso_locks; i++) have |= ldso_locks[i] == load;
    if (!have && mine[0] == 1 && (uintptr_t)load >= (uintptr_t)g && nldso_locks < (int)(sizeof ldso_locks / sizeof ldso_locks[0])
        && load->__data.__kind == fresh.__data.__kind && load->__data.__owner) {
        ldso_locks[nldso_locks++] = load;
        have = true;
    }
    if (!have) tt_log("the dynamic linker's load lock was not found in front of its write lock: a thread inside dlopen may be suspended holding it\n");
}
/* Is the unwinder's frame lookup free of locks? libgcc 13 and later keep registered frames (a JIT's, Mesa's LLVM)
 * in a lock-free table; older ones take object_mutex there, and a handler that interrupts its holder would wait
 * for good. The libgcc_s in use is known by the newest version node it defines (GCC_13.0.0 and later); an
 * unwinder linked in statically is the compiler's own. (Review 82 R2: only glibc's side was checked.) */
static int gcc_verdef_max;
static int gcc_verdef_scan(struct dl_phdr_info *info, size_t, void *)
{
    const char *n = info->dlpi_name ? info->dlpi_name : "", *b = strrchr(n, '/'); b = b ? b + 1 : n;
    if (strncmp(b, "libgcc_s.so", 11)) return 0;
    const ElfW(Dyn) *dyn = NULL;
    for (int i = 0; i < info->dlpi_phnum; i++) if (info->dlpi_phdr[i].p_type == PT_DYNAMIC) dyn = (const ElfW(Dyn) *)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr);
    if (!dyn) return 1;
    const char *strtab = NULL; const ElfW(Verdef) *vd = NULL; size_t nvd = 0;
    for (const ElfW(Dyn) *d = dyn; d->d_tag != DT_NULL; d++) {
        uintptr_t v = d->d_un.d_ptr; if (v < info->dlpi_addr) v += info->dlpi_addr;
        if (d->d_tag == DT_STRTAB) strtab = (const char *)v;
        if (d->d_tag == DT_VERDEF) vd = (const ElfW(Verdef) *)v;
        if (d->d_tag == DT_VERDEFNUM) nvd = d->d_un.d_val;
    }
    for (size_t i = 0; vd && strtab && i < nvd && i < 256; i++) {
        const ElfW(Verdaux) *a = (const ElfW(Verdaux) *)((const char *)vd + vd->vd_aux);
        int major = 0;
        if (sscanf(strtab + a->vda_name, "GCC_%d.", &major) == 1 && major > gcc_verdef_max) gcc_verdef_max = major;
        if (!vd->vd_next) break;
        vd = (const ElfW(Verdef) *)((const char *)vd + vd->vd_next);
    }
    return 1;
}
static bool unwinder_lock_free(void)
{
    Dl_info di = {};
    if (!dladdr((void *)_Unwind_Backtrace, &di) || !di.dli_fname) return false;
    const char *b = strrchr(di.dli_fname, '/'); b = b ? b + 1 : di.dli_fname;
    if (strncmp(b, "libgcc_s.so", 11)) return __GNUC__ >= 13;   /* (static libgcc_eh: this compiler's) */
    gcc_verdef_max = 0;
    dl_iterate_phdr(gcc_verdef_scan, NULL);
    return gcc_verdef_max >= 13;
}
static _Unwind_Reason_Code unwind_first(struct _Unwind_Context *, void *) { return _URC_END_OF_STACK; }
/* libc_syms: libc's .dynsym/.dynstr/.gnu.hash/.gnu.version from PT_DYNAMIC (collected by nostop_collect) */
static void libc_syms_init(void)
{
    if (!libc_dyn) return;
    const ElfW(Sym) *symtab = NULL; const char *strtab = NULL;
    const uint32_t *gnu = NULL; const uint16_t *versym = NULL;
    for (const ElfW(Dyn) *d = libc_dyn; d->d_tag != DT_NULL; d++) {
        uintptr_t v = d->d_un.d_ptr; if (v && v < libc_base) v += libc_base;
        if (d->d_tag == DT_SYMTAB) symtab = (const ElfW(Sym) *)v;
        if (d->d_tag == DT_STRTAB) strtab = (const char *)v;
        if (d->d_tag == DT_GNU_HASH) gnu = (const uint32_t *)v;
        if (d->d_tag == DT_VERSYM) versym = (const uint16_t *)v;
    }
    if (!symtab || !gnu || !gnu[0]) return;
    uint32_t nbuckets = gnu[0], symoffset = gnu[1], bloom_size = gnu[2], nsyms = 0;
    const uint32_t *buckets = (const uint32_t *)((const ElfW(Addr) *)(gnu + 4) + bloom_size), *chain = buckets + nbuckets;
    for (uint32_t i = 0; i < nbuckets; i++) {
        uint32_t k = buckets[i];
        if (k < symoffset) continue;
        while (!(chain[k - symoffset] & 1)) k++;
        if (k + 1 > nsyms) nsyms = k + 1;
    }
    libc_syms = symtab; libc_strtab = strtab; libc_gnu = gnu; libc_versym = versym; nlibc_syms = nsyms;
}
static void nostop_init(void)
{
    ldso_locks_init();
    nostop_publish(true);
    uintptr_t vlen = 0;
    if (tt_vdso_exec_range(&vdso_lo, &vlen)) vdso_hi = vdso_lo + vlen;
    libc_syms_init();
#ifndef __x86_64__
    vsyscall_stub = (uintptr_t)getauxval(AT_SYSINFO);
#endif
    for (const char *n : { "mmap", "mmap64", "munmap", "mremap", "brk", "sbrk", "madvise", "mprotect" })
        if (nmemcalls < 15 && sym_range(n, &memcalls[nmemcalls])) nmemcalls++;
    pc_range m = { ~(uintptr_t)0, 0 }, r;   /* the allocator's own code, should it make those calls inline */
    for (const char *n : { "malloc", "free", "calloc", "realloc", "memalign", "aligned_alloc", "posix_memalign", "valloc", "pvalloc",
                           "malloc_trim", "malloc_usable_size", "mallopt", "mallinfo2", "malloc_info", "malloc_stats" })
        if (sym_range(n, &r)) { if (r.lo < m.lo) m.lo = r.lo; if (r.hi > m.hi) m.hi = r.hi; }
    if (m.hi && m.hi - m.lo < (1u << 20)) memcalls[nmemcalls++] = m;
    for (const char *n : { "sched_yield", "__sched_yield" })
        if (nyield_calls < 2 && sym_range(n, &r) && (!nyield_calls || r.lo != yield_calls[0].lo))
            yield_calls[nyield_calls++] = r;
#ifndef __x86_64__
    /* at_syscall knows libc's helper for system calls with six arguments by its code ("call *%gs:0x10; pop %ebp;
     * pop %edi; pop %ebx; ret"). A libc built differently would silently make malloc's mmap2 a place to stop:
     * say so. */
    {
        static const uint8_t helper[] = { 0x65, 0xFF, 0x15, 0x10, 0x00, 0x00, 0x00, 0x5D, 0x5F, 0x5B, 0xC3 };
        bool found = false;
        for (int i = 0; i < nlibc_text && !found; i++)
            found = memmem((const void *)libc_text[i].lo, libc_text[i].hi - libc_text[i].lo, helper, sizeof helper) != NULL;
        if (nlibc_text && !found) tt_log("libc's six-argument system call helper is not the one known: a thread may be suspended inside malloc's mmap\n");
    }
#endif
    /* every function libc exports, sorted */
    uintptr_t *tab = nlibc_syms ? (uintptr_t *)malloc(nlibc_syms * sizeof *tab) : NULL;
    if (!tab) return;
    size_t n = 0;
    for (const ElfW(Sym) *s = libc_syms, *e = s + nlibc_syms; s < e; s++) {
        int type = ELF64_ST_TYPE(s->st_info);   /* (the same macro for both classes) */
        if ((type == STT_FUNC || type == STT_GNU_IFUNC) && s->st_shndx != SHN_UNDEF && s->st_value) tab[n++] = libc_base + s->st_value;
    }
    qsort(tab, n, sizeof *tab, [](const void *x, const void *y) { uintptr_t p = *(const uintptr_t *)x, q = *(const uintptr_t *)y; return p < q ? -1 : p > q; });
    libc_exports = tab; nlibc_exports = n;
    /* The functions whose return is a place to stop (suspend_at_return): the allocator's entry points and the
     * memory and string functions, by name, and nothing else. dlsym gives the implementation the calls really
     * reach (the IFUNC's choice for this CPU); ret_admit adds the internal functions these leave through. */
    bool shadow_stack = false;
#ifdef __x86_64__
    { unsigned long features = 0; shadow_stack = syscall(SYS_arch_prctl, 0x5005 /* ARCH_SHSTK_STATUS */, &features) == 0 && (features & 1); }
#endif
    int glibc_major = 0, glibc_minor = 0;
    sscanf(gnu_get_libc_version(), "%d.%d", &glibc_major, &glibc_minor);
    if (shadow_stack) tt_log("shadow stacks are on: SuspendThread does not stop threads at the return from libc calls\n");
    else if (glibc_major < 2 || (glibc_major == 2 && glibc_minor < 35)) { }   /* its unwinder's lookup takes a lock */
    else if (!unwinder_lock_free()) tt_log("libgcc older than 13: SuspendThread does not stop threads at the return from libc calls\n");
    else if ((pe_walk_ok = true)) for (const char *name : { "malloc", "calloc", "realloc", "free", "reallocarray", "memalign", "aligned_alloc", "posix_memalign", "valloc",
                           "malloc_usable_size", "memset", "memcpy", "memmove", "mempcpy", "memcmp", "bcmp", "memchr", "memrchr",
                           "strlen", "strnlen", "strcmp", "strncmp", "strcpy", "strncpy", "strcat", "strchr", "strrchr", "strstr",
                           "strdup", "wcslen", "wmemset", "wmemcpy", "wmemmove", "wcscmp", "wcscpy", "wcschr",
                           "sched_yield", "__sched_yield" }) {
        void *a = libc_sym_addr(name);
        if (a && in_ranges(libc_text, nlibc_text, (uintptr_t)a)) ret_admit((uintptr_t)a, 2);
    }
    /* libgcc before 14 sets up its register sizes (pthread_once) on the first unwind: not inside a stop handler that
     * interrupted that very setup (review 178 L2) */
    if (pe_walk_ok) _Unwind_Backtrace(unwind_first, NULL);
    libc_exports = NULL; nlibc_exports = 0;
    free(tab);
    /* (review 82 R3: a libc where the table collapses to a handful of entries is noticed; 46 on glibc 2.44 x86-64) */
    if (tt_debug) tt_log("suspend: %d functions whose return is a place to stop, %d dynamic-linker locks\n", nret_adm, nldso_locks);
}
static inline bool in_ranges(const pc_range *r, int n, uintptr_t pc) { for (int i = 0; i < n; i++) if (pc >= r[i].lo && pc < r[i].hi) return true; return false; }
#ifdef __x86_64__
#define UC_PC(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_RIP])
#define UC_SP(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_RSP])
#else
#define UC_PC(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_EIP])
#define UC_SP(uc) ((uintptr_t)((ucontext_t *)(uc))->uc_mcontext.gregs[REG_ESP])
#endif
static inline bool syscall_insn(const uint8_t *p) { return (p[0] == 0x0F && (p[1] == 0x05 || p[1] == 0x34)) || (p[0] == 0xCD && p[1] == 0x80); }
/* The thread is on a system call: about to make it, put back on it to restart it, or just returned from it.
 * *caller: the code that made the call (i386 libc calls through the vDSO: the return address on the stack). */
static bool at_syscall(void *uc, uintptr_t *caller)
{
    const nostop_tab *ns = nostop_snapshot();
    const uint8_t *pc = (const uint8_t *)UC_PC(uc);
    /* Only where system calls are made is the code looked at: libc and its companions, and on i386 the vDSO's
     * stub. Anywhere else the thread is not on one. (Bug: the two bytes before any interrupted PC were read:
     * SuspendThread on a thread running at the first byte of a page with an unreadable page below it, JIT code
     * or a trampoline, crashed the process in the signal handler.) */
    bool lib = in_ranges(ns->r, ns->n, (uintptr_t)pc) && in_ranges(ns->r, ns->n, (uintptr_t)pc + 1);
    bool before = lib && in_ranges(ns->r, ns->n, (uintptr_t)pc - 2);
#ifdef __x86_64__
    if (!lib) return false;
    /* after one: "syscall" leaves its return address in rcx (the bytes alone can be the tail of another instruction) */
    if (before && syscall_insn(pc - 2) && (uintptr_t)((ucontext_t *)uc)->uc_mcontext.gregs[REG_RCX] != (uintptr_t)pc) before = false;
#else
    if (!lib) {
        if ((uintptr_t)pc - vsyscall_stub >= 32) return false;
        before = (uintptr_t)pc - vsyscall_stub >= 2;
    }
#endif
    if (!syscall_insn(pc) && !(before && syscall_insn(pc - 2))) return false;
    *caller = (uintptr_t)pc;
#ifndef __x86_64__
    /* __kernel_vsyscall */
    if (!in_ranges(ns->r, ns->n, (uintptr_t)pc)) {
        const uint8_t *after = syscall_insn(pc) ? pc + 2 : pc;
        if (syscall_insn(after)) after += 2;   /* sysenter followed by the int $0x80 its restart uses */
        const uintptr_t *sp = (const uintptr_t *)UC_SP(uc);
        const int ret = tt::vsyscall_pushed(*after);
        *caller = sp[ret];
        /* libc's helper for calls with six arguments (mmap2 among them): "push %ebx; push %edi; push %ebp; ...; call
         * *%gs:0x10; pop %ebp; pop %edi; pop %ebx; ret": the code that made the call is one frame up. (Found by
         * the suspend test: a thread stopped in malloc's mmap, arena locked.) */
        const uint8_t *c = (const uint8_t *)*caller;
        if (in_ranges(ns->r, ns->n, *caller) && c[0] == 0x5D && c[1] == 0x5F && c[2] == 0x5B && c[3] == 0xC3 && c[-7] == 0x65 && c[-6] == 0xFF && c[-5] == 0x15)
            *caller = sp[ret + 4];
    }
#endif
    return true;
}
#ifdef __x86_64__
extern "C" bool tt_seh_leaving(uintptr_t pc);   /* seh.cpp */
extern bool tt_sud_leaving(uintptr_t pc);   /* syscall.cpp */
#endif
/* true: do not stop here, the suspender asks again */
static int guard_fault_test, guard_faults __attribute__((unused));   /* test hook op 45 (x86-64) */
static unsigned susp_host_entry_stops __attribute__((unused));       /* test hook op 42 arg 1 (x86-64) */
#ifndef __x86_64__
extern "C" {
extern const char raise32[] __asm__("tt_RaiseException"), raise32_end[] __asm__("tt_raise32_end");   /* and RtlRaiseException, RtlUnwind */
extern const char continue32[] __asm__("tt_NtContinue"), continue32_end[] __asm__("tt_NtSetContextThread");   /* and NtContinueEx, RtlRestoreContext */
bool tt_wow64_leaving(uintptr_t pc);
uintptr_t tt_syscall_stack_cur(void);
}
#endif
static bool in_waiting_syscall(void *uc)
{
    uintptr_t caller;
    if (!at_syscall(uc, &caller)) return false;
    const uint8_t *pc = (const uint8_t *)UC_PC(uc);
    /* Post-syscall return (!syscall_insn(pc)) with rv >= 0 means the syscall already succeeded
     * (e.g. acquired a lock or consumed a FUTEX_WAKE) — never park immediately as if still waiting in the kernel. */
#ifdef __x86_64__
    intptr_t rv = (intptr_t)((ucontext_t *)uc)->uc_mcontext.gregs[REG_RAX];
#else
    intptr_t rv = (intptr_t)((ucontext_t *)uc)->uc_mcontext.gregs[REG_EAX];
#endif
    if (!syscall_insn(pc) && rv >= 0) return false;
    return true;
}
#ifdef __x86_64__
/* GCC x86-64 DRAP epilogues (-mincoming-stack-boundary=3) emit `pop %rbp`/`leave` followed by
 * `lea -0x8(%r10), %rsp` (49 8d 62 f8) ... `ret` (c3) without DW_CFA_restore(rbp), so
 * _Unwind_Backtrace dereferences the caller's %rbp if a suspend signal lands in that window (SDT-3). */
static inline bool in_drap_epilogue(uintptr_t pc)
{
    for (int i = 0; i < nself_text; i++) {
        if (pc < self_text[i].lo || pc >= self_text[i].hi) continue;
        uintptr_t lo = pc - self_text[i].lo >= 16 ? pc - 16 : self_text[i].lo;
        uintptr_t hi = self_text[i].hi - pc >= 16 ? pc + 16 : self_text[i].hi;
        if (hi - lo < 4) return false;
        /* At or after `lea -0x8(%r10), %rsp` up to `ret` (never cross an earlier `ret`). */
        for (uintptr_t a = pc; ; a--) {
            if (a + 4 <= self_text[i].hi) {
                const uint8_t *p = (const uint8_t *)a;
                if (p[0] == 0x49 && p[1] == 0x8D && p[2] == 0x62 && p[3] == 0xF8) return true;
            }
            if (a == lo || *(const uint8_t *)(a - 1) == 0xC3) break;
        }
        /* Between `pop %rbp`/`leave` and `lea -0x8(%r10), %rsp` (never cross a `ret`). */
        uintptr_t fhi = self_text[i].hi - pc >= 16 ? pc + 12 : (self_text[i].hi > 4 ? self_text[i].hi - 4 : 0);
        for (uintptr_t a = pc + 1; a <= fhi; a++) {
            if (*(const uint8_t *)(a - 1) == 0xC3) break;
            const uint8_t *p = (const uint8_t *)a;
            if (p[0] == 0x49 && p[1] == 0x8D && p[2] == 0x62 && p[3] == 0xF8) return true;
        }
        return false;
    }
    return false;
}
#endif
extern "C" char tt_susp_ret_tramp[], tt_susp_ret_ready[];
static bool pc_no_stop(void *uc)
{
    const nostop_tab *ns = nostop_snapshot();
    uintptr_t pc = UC_PC(uc), caller;
#ifdef __x86_64__
    /* non-CFI register capture/restore helpers (tt_RtlCaptureContext..tt_restore_context_iret_end) cannot be unwound by pe_find (SAV-1) */
    extern const char cap0[] __asm__("tt_RtlCaptureContext"), cap1[] __asm__("tt_restore_context_iret_end");
    if (tt_seh_leaving(pc) || tt_sud_leaving(pc) || (pc - (uintptr_t)cap0 < (uintptr_t)(cap1 - cap0)) || in_drap_epilogue(pc)) return true;   /* a few instructions: a context set there would come too late (tt_pe_new) */
#endif
    if (pc - (uintptr_t)tt_susp_ret_tramp < (uintptr_t)(tt_susp_ret_ready - tt_susp_ret_tramp)) return true;
    /* busy: the calls malloc makes under its arena lock, and every call of the dynamic linker (it reads and maps
     * files under its load lock when a host library calls dlopen: the Vulkan loader's ICDs, NSS and gconv
     * modules; stopped there, the thread kept that lock and the suspender's next dlopen waited for good).
     * Post-syscall return with rv >= 0 inside libc (!in_waiting_syscall) is also busy (SUSP-FUTEX-1: never park
     * right after FUTEX_WAIT returned 0 before glibc __lll_lock_wait re-executes xchg(&__lock, 2)).
     * Still open: the constructors of the library being loaded run under that lock with the PC in the library. */
    if (at_syscall(uc, &caller)) {
        if (!in_waiting_syscall(uc))
            return in_ranges(ns->r, ns->n, caller) && !in_ranges(yield_calls, nyield_calls, caller);
        return in_ranges(ns->r, ns->n, caller) && (in_ranges(memcalls, nmemcalls, caller) || in_ranges(ldso_text, nldso_text, caller));
    }
    /* host code's system call repeated by tt_sud_host_entry (syscall.cpp), whose selector says ALLOW: on the
     * call itself the same rule for the code that made it (ld.so's); anywhere else in it, a few instructions */
    extern int tt_syscall_host_entry_pc(uintptr_t pc, uintptr_t *caller);
    if (int h = tt_syscall_host_entry_pc(pc, &caller)) return h == 2 || __atomic_load_n(&guard_fault_test, __ATOMIC_RELAXED) || in_ranges(memcalls, nmemcalls, caller) || in_ranges(ldso_text, nldso_text, caller);
#ifndef __x86_64__
    /* in the vDSO's system-call stub, before or after the call itself (its pushes and pops): whoever called it
     * is not known from here. (Found by the suspend test: stopped on the way into malloc's munmap.) */
    if (pc - vsyscall_stub < 32) return true;
    /* non-CFI register capture/restore helpers (tt_RtlCaptureContext..tt_restore_context32_end), a few instructions with some registers loaded */
    extern const char back0[] __asm__("tt_RtlCaptureContext"), back1[] __asm__("tt_restore_context32_end");
    /* the first instructions of a raise, whose stack the unwind information does not follow, its last ones, and what the toolchain's start
     * files bring along without any (gcc's "ebx = pc", 4 bytes each) */
    extern const char kued0[] __asm__("tt_jump_kued32"), kued1[] __asm__("tt_jump_kued32_end");
    extern const char bx[] __asm__("__x86.get_pc_thunk.bx") __attribute__((weak, visibility("hidden"))), dx[] __asm__("__x86.get_pc_thunk.dx") __attribute__((weak, visibility("hidden")));
    auto in = [pc](const char *a, const char *b) { return pc - (uintptr_t)a < (uintptr_t)(b - a); };
    if (tt_wow64_leaving(pc) || in(back0, back1) || in(kued0, kued1) || in(raise32, raise32_end) || pc - (uintptr_t)bx < 4 || pc - (uintptr_t)dx < 4) return true;
#endif
    return in_ranges(ns->r, ns->n, pc);
}
__attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uintptr_t tt_blocked_futex;   /* (uint32_t *)uaddr | pshared_bit while blocked in a FUTEX_WAKE(1) wait */
/* Returns (uaddr | pshared_bit) if the stopped thread was waiting on a futex whose FUTEX_WAKE(1)
 * could be stranded for another waiter if this thread is parked or terminated before re-acquiring (SUSP-FUTEX-1). */
static uintptr_t blocked_futex_from_uc(void *ucv)
{
    if (tt_blocked_futex && (tt_nosuspend == 0 || (tt_nosuspend == 1 && tt_ns_blocked))) return tt_blocked_futex;
    uintptr_t caller;
    if (!at_syscall(ucv, &caller)) return 0;
    const nostop_tab *ns = nostop_snapshot();
    if (!in_ranges(ns->r, ns->n, caller) || in_ranges(yield_calls, nyield_calls, caller)) return 0;
    const uint8_t *pc = (const uint8_t *)UC_PC(ucv);
    const greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
#ifdef __x86_64__
    if (syscall_insn(pc) && g[REG_RAX] != SYS_futex) return 0;
    uintptr_t uaddr = (uintptr_t)g[REG_RDI];
    int op = (int)g[REG_RSI];
    uint32_t val = (uint32_t)g[REG_RDX];
#else
    if (syscall_insn(pc) && g[REG_EAX] != SYS_futex && g[REG_EAX] != 422 /* SYS_futex_time64 */) return 0;
    uintptr_t uaddr = (uintptr_t)g[REG_EBX];
    int op = (int)g[REG_ECX];
    uint32_t val = (uint32_t)g[REG_EDX];
#endif
    if ((op & 127) != FUTEX_WAIT || val != 2) return 0;   /* glibc __lll_lock_wait / __lll_lock_wait_private */
    if (uaddr < 0x10000u || (uaddr & 3u)) return 0;
    return uaddr | ((op & FUTEX_PRIVATE_FLAG) ? 0u : 1u);
}
static void wake_blocked_futex(uintptr_t f)
{
    if (!f) return;
    /* SYS_futex(FUTEX_WAKE) returns -EFAULT cleanly without faulting if uaddr was unmapped. */
    syscall(SYS_futex, (uint32_t *)(f & ~(uintptr_t)1u), (f & 1u) ? FUTEX_WAKE : FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
}
/* A thread that lives inside libc (a loop of large zeroed allocations spends 99 % of its time in calloc's
 * memset) is hardly ever met outside it by asking again: SuspendThread took 11-170 ms at worst there. So the
 * handler, when it answers "busy" from inside libc itself, arranges for the stop to happen when the libc call
 * returns: it walks the libc frames with their unwind tables up to the first frame outside libc and puts a
 * trampoline in place of that return address. Back out of libc no libc lock is held, and the thread stops
 * there before it runs any more of its caller.
 * Only when the function of the outermost libc frame, the one that will return to the caller, is in the table
 * nostop_init builds (ret_adm): the allocator's entry points and the memory and string functions by name, the
 * implementations those names resolve to, and the internal functions they jump to at their end. These return
 * once, do not look at who called them and call nothing back. Everything else is refused and the suspender
 * keeps asking, as before: setjmp, vfork, dlsym, and every function that calls back into the program (qsort,
 * nftw: an unwind from the callback would meet the trampoline). (Bug: the rule was "one of those names, or any
 * function libc does not export". 252 exported functions of glibc 2.44 end in a jump to such an internal
 * function or have .cold/.part fragments, stdio, strtod, pthread_mutex_lock and qsort_r among them, and all of
 * them were stopped at their return.) An exported function outside the table that ends in a jump to one inside
 * (closedir's free) is stopped at that one's return: it has finished by then.
 * A fault inside the unwinder (wrong tables) or in the reads here comes back through tt_unwind_guard.
 * The unwinder runs in the signal handler: _Unwind_Backtrace takes no lock with glibc >= 2.35
 * (_dl_find_object) and libgcc >= 13 (lock-free table of registered frames, which a JIT such as Mesa's LLVM
 * fills). Older ones can take dl_iterate_phdr's or libgcc's object lock; a handler that interrupts their
 * holder would wait for it. Titania's packages build against newer ones; nostop_init refuses the mechanism
 * on an older glibc. The handler needs some 5 KiB of stack for the walk. */
__thread sigjmp_buf *tt_unwind_guard;   /* the fault handlers (seh.cpp, seh32.cpp) jump here when set */
static __thread uintptr_t susp_ret_addr, *susp_ret_slot;
static uint32_t susp_ret_stops, susp_busy_answers;   /* statistics (test hook) */
/* The trampoline. It is entered by the libc function's "ret": the stack pointer is where the caller expects it,
 * and everything a function can return a result in is live and must reach the caller unchanged: rax and rdx,
 * xmm0 and xmm1, st(0) and st(1) (long double, complex) -- eax, edx and st(0) on i386. (Bug: only rax and rdx
 * were kept. The stop's own code cleared xmm0 (stop_signal's memset): strtod, atof and sscanf("%lf") returned
 * 0.0 when the thread was stopped at their return.) The integer pair is pushed, the whole x87/SSE state goes
 * through fxsave/fxrstor, so nothing the stop runs (or a compiler makes of it) can touch a result. A
 * SetThreadContext while it is stopped there changes the registers of the stop's system call; of those the
 * integer and floating-point result registers are put back by the trampoline, as at any stop inside a call.
 * Unwind information: the frame's CFA is the stack pointer at entry and the return address is in the slot it
 * came from once tt_susp_ret_take has put it back, so stack dumps, core files and perf walk on into the caller
 * while a thread is stopped here. Before that (and for a walker that meets the trampoline's address in a
 * swapped slot of a call still running: the real address is in a thread-local then, out of reach of a table)
 * the return address is "undefined": the walk ends cleanly. The nop in front is part of the table's range:
 * walkers look up "return address - 1".
 * Shadow stacks (CET SHSTK): a return to an address the matching call did not push is a control-protection
 * fault. Titania is not built with -fcf-protection and its assembly carries no SHSTK note, so glibc never
 * turns the shadow stack on; should a build or a kernel policy do so, nostop_init sees it and the trampoline
 * is not used (the suspender keeps asking instead). */
extern "C" uintptr_t tt_susp_ret_take(void);
extern "C" void tt_susp_ret_stop(void);
#ifdef __x86_64__
__asm__(".pushsection .text\n.type tt_susp_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %rsp, 0\n    .cfi_undefined %rip\n"
        "    nop\n"
        ".globl tt_susp_ret_tramp\n"
        "tt_susp_ret_tramp:\n"
        "    subq $8, %rsp\n    .cfi_adjust_cfa_offset 8\n"                    /* the return address goes here */
        "    pushq %rax\n    .cfi_adjust_cfa_offset 8\n"                       /* the libc function's result */
        "    pushq %rdx\n    .cfi_adjust_cfa_offset 8\n"
        "    pushq %rbp\n    .cfi_adjust_cfa_offset 8\n    .cfi_offset %rbp, -32\n"
        "    movq %rsp, %rbp\n    .cfi_def_cfa_register %rbp\n"
        "    subq $512, %rsp\n    andq $-16, %rsp\n"
        "    fxsave64 (%rsp)\n"                                                /* xmm0/xmm1, st(0)/st(1), and the rest */
        "    call tt_susp_ret_take\n"
        "    movq %rax, 24(%rbp)\n    .cfi_offset %rip, -8\n"
        ".globl tt_susp_ret_ready\n.hidden tt_susp_ret_ready\n"
        "tt_susp_ret_ready:\n"
        "    call tt_susp_ret_stop\n"
        "    fxrstor64 (%rsp)\n"
        "    movq %rbp, %rsp\n    popq %rbp\n    .cfi_def_cfa %rsp, 24\n    .cfi_restore %rbp\n"
        "    popq %rdx\n    .cfi_adjust_cfa_offset -8\n"
        "    popq %rax\n    .cfi_adjust_cfa_offset -8\n"
        "    ret\n    .cfi_endproc\n.size tt_susp_ret_tramp,.-tt_susp_ret_tramp\n.popsection\n");
#else
__asm__(".pushsection .text\n.type tt_susp_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %esp, 0\n    .cfi_undefined %eip\n"
        "    nop\n"
        ".globl tt_susp_ret_tramp\n"
        "tt_susp_ret_tramp:\n"
        "    subl $4, %esp\n    .cfi_adjust_cfa_offset 4\n"
        "    pushl %eax\n    .cfi_adjust_cfa_offset 4\n"
        "    pushl %edx\n    .cfi_adjust_cfa_offset 4\n"
        "    pushl %ebp\n    .cfi_adjust_cfa_offset 4\n    .cfi_offset %ebp, -16\n"
        "    movl %esp, %ebp\n    .cfi_def_cfa_register %ebp\n"
        "    subl $512, %esp\n    andl $-16, %esp\n"
        "    fxsave (%esp)\n"                                                  /* st(0) (float, double, long double), xmm0 */
        "    call tt_susp_ret_take\n"
        "    movl %eax, 12(%ebp)\n    .cfi_offset %eip, -4\n"
        ".globl tt_susp_ret_ready\n.hidden tt_susp_ret_ready\n"
        "tt_susp_ret_ready:\n"
        "    call tt_susp_ret_stop\n"
        "    fxrstor (%esp)\n"
        "    movl %ebp, %esp\n    popl %ebp\n    .cfi_def_cfa %esp, 12\n    .cfi_restore %ebp\n"
        "    popl %edx\n    .cfi_adjust_cfa_offset -4\n"
        "    popl %eax\n    .cfi_adjust_cfa_offset -4\n"
        "    ret\n    .cfi_endproc\n.size tt_susp_ret_tramp,.-tt_susp_ret_tramp\n.popsection\n");
#endif
static bool stop_signal(tt_thread *t, bool force, bool self = false);
/* a fatal message: into TITANIA_LOG when set (Steam's logs hold no stderr), else stderr; no locks or allocation, and
 * the log is opened here when a constructor gets here before process start opened it */
static void susp_fatal_log(const char *msg, size_t n)
{
    int fd = tt_log_fd();
    if (write(fd >= 0 ? fd : 2, msg, n) < 0) { /* dropped */ }
}
static __thread bool susp_ret_probing;   /* the test hook: take the stop's path without a suspension */
/* the libc call has returned: the address to go on at */
extern "C" uintptr_t tt_susp_ret_take(void)
{
    uintptr_t ra = susp_ret_addr;
    susp_ret_addr = 0; susp_ret_slot = NULL;
    if (!ra) { static const char msg[] = "titania: return trampoline without a return address\n"; susp_fatal_log(msg, sizeof msg - 1); abort(); }
    return ra;
}
/* ... and the stop, if the suspension still stands */
extern "C" void tt_susp_ret_stop(void)
{
    tt_thread *t = tt_current();
    /* returning into code that runs under a dynamic-linker lock (malloc called by a library constructor): not here,
     * the suspender keeps asking until the lock is free */
    if ((__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0 || susp_ret_probing) && !(nldso_locks && ldso_lock_held(t->tid))) {
        int e = errno;   /* the libc function's */
        __atomic_add_fetch(&susp_ret_stops, 1, __ATOMIC_RELAXED);
        if (tt_nosuspend > 0) tt_suspend_pending = 1;   /* (never: the handler defers inside a region itself) */
        else stop_signal(t, true);
        errno = e;
    }
}
static bool pc_inside_libc(uintptr_t pc)
{
#ifndef __x86_64__
    if (pc - vsyscall_stub < 32) return true;
#endif
    return in_ranges(libc_text, nlibc_text, pc);
}
struct ret_walk { uintptr_t pc, fn, ra, *slot; bool started, sigframe; int frames; };
static _Unwind_Reason_Code ret_frame(struct _Unwind_Context *uc, void *arg)
{
    ret_walk *w = (ret_walk *)arg;
    uintptr_t ip = (uintptr_t)_Unwind_GetIP(uc);
    if (++w->frames > 24 || !ip) return _URC_END_OF_STACK;
    if (!w->started) {   /* the handler's own frames, up to the interrupted one */
        if (ip != w->pc) return _URC_NO_REASON;
        w->started = true;
    } else {
        int before = 0;
        _Unwind_GetIPInfo(uc, &before);
        if (before) { w->sigframe = true; return _URC_END_OF_STACK; }   /* a signal handler inside libc: no call to return from */
    }
    if (pc_inside_libc(ip)) { w->fn = (uintptr_t)_Unwind_GetRegionStart(uc); return _URC_NO_REASON; }
    w->ra = ip;
    w->slot = (uintptr_t *)_Unwind_GetCFA(uc) - 1;   /* where the frame below keeps this address */
    return _URC_END_OF_STACK;
}
/* The walk for a thread that holds a dynamic-linker lock (dl: ldso_lock_held): the place to stop is the return
 * from the call that took it, dlopen or dl_iterate_phdr, into its caller. Frames are walked from the interrupted
 * one (a constructor of the library being loaded, a dl_iterate_phdr callback) to the first run of libc and ld.so
 * frames and past it: the first frame after that run is the caller. A constructor that itself calls dlopen
 * (the lock is recursive) gives the inner call's return; still under the lock there, the stop is not taken
 * (tt_susp_ret_stop) and the next request walks again from the constructor. A frame without unwind information
 * (a constructor in hand-written code) ends the walk without a slot: the suspender then keeps asking.
 * Interrupted inside libc (a constructor's malloc or printf, or dl_iterate_phdr itself), the first run may be
 * only that libc call: without an ld.so frame in it (dlopen's run has _dl_open and _dl_init) its return is
 * patched only for a function of the vetted table, like any libc return (libc_only, fn). (Review 100 F6: the
 * return of any libc function was patched, vfork's and a ymm0-returning one's included.) */
struct dl_walk { uintptr_t pc, ra, *slot; bool started, in_run, sigframe; int frames; bool first_run, run_ldso, libc_only; uintptr_t fn; };
static _Unwind_Reason_Code dl_frame(struct _Unwind_Context *uc, void *arg)
{
    dl_walk *w = (dl_walk *)arg;
    uintptr_t ip = (uintptr_t)_Unwind_GetIP(uc);
    if (++w->frames > 64 || !ip) return _URC_END_OF_STACK;
    if (!w->started) {
        if (ip != w->pc) return _URC_NO_REASON;
        w->started = true;
    } else {
        int before = 0;
        _Unwind_GetIPInfo(uc, &before);
        if (before) { w->sigframe = true; return _URC_END_OF_STACK; }
    }
    bool ldso = in_ranges(ldso_text, nldso_text, ip);
    if (ldso || pc_inside_libc(ip)) {
        if (!w->in_run && ip == w->pc) w->first_run = true;
        w->in_run = true; w->run_ldso |= ldso;
        if (!ldso) w->fn = (uintptr_t)_Unwind_GetRegionStart(uc);
        return _URC_NO_REASON;
    }
    if (!w->in_run) return _URC_NO_REASON;
    w->libc_only = w->first_run && !w->run_ldso;
    w->ra = ip;
    w->slot = (uintptr_t *)_Unwind_GetCFA(uc) - 1;
    return _URC_END_OF_STACK;
}
static void suspend_at_return(void *uc, bool dl)
{
    uintptr_t pc = UC_PC(uc), sp = UC_SP(uc);
    if (!nret_adm) return;
    /* Already entered tt_susp_ret_tramp before tt_susp_ret_take ran: at entry sp == susp_ret_slot + sizeof(void *),
     * so do not treat susp_ret_slot as stale and wipe susp_ret_addr before tt_susp_ret_take consumes it. */
    if (pc - (uintptr_t)tt_susp_ret_tramp < (uintptr_t)(tt_susp_ret_ready - tt_susp_ret_tramp)) return;
    /* Interrupted on the signal stack (a fault handler's libc call): nothing is done. Slots are on the thread's
     * stack, and from here a live one looks stale: "below the stack pointer" compares two different stacks.
     * (Bug: its state was dropped and a second trampoline installed; the first return then found no address.) */
    const stack_t *ss = &((ucontext_t *)uc)->uc_stack;
    if (ss->ss_size && sp - (uintptr_t)ss->ss_sp < ss->ss_size) return;
    ret_walk w = { pc, 0, 0, NULL, false, false, 0 };
    sigjmp_buf jb, *outer = tt_unwind_guard;
    /* 1: a trampoline is in place; 2: the walk found a slot to put one in. Every read of memory that may be gone
     * or may not be what the tables say is under the guard. (Bug: the slot left behind by a call that never
     * returned -- a longjmp or an SEH unwind out of it -- was read outside it: on a fiber stack freed since,
     * the handler faulted and the process died.) */
    volatile int state = 0;
    if (sigsetjmp(jb, 1) == 0) {
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        uintptr_t c;
        extern int tt_syscall_host_entry_pc(uintptr_t pc, uintptr_t *caller);
        if (__atomic_load_n(&guard_fault_test, __ATOMIC_RELAXED) && tt_syscall_host_entry_pc(pc, &c)) {
            __atomic_add_fetch(&guard_faults, 1, __ATOMIC_RELAXED);
            volatile uintptr_t *bad = (volatile uintptr_t *)(uintptr_t)16;
            __asm__("" : "+r"(bad));
            (void)*bad;   /* a fault the guard takes, inside the host entry */
        }
        const nostop_tab *ns = nostop_snapshot();
        if (susp_ret_slot && (uintptr_t)susp_ret_slot >= sp && *susp_ret_slot == (uintptr_t)tt_susp_ret_tramp) state = 1;
        else if (dl) {
            dl_walk d = { pc, 0, NULL, false, false, false, 0, false, false, false, 0 };
            _Unwind_Backtrace(dl_frame, &d);
            w.sigframe = d.sigframe; w.slot = d.slot; w.ra = d.ra;
            w.fn = d.libc_only ? d.fn : 1;   /* (1: dlopen's or dl_iterate_phdr's return, no table for these) */
            if (!w.sigframe && w.slot && (uintptr_t)w.slot >= sp && (uintptr_t)w.slot - sp <= (64u << 20)
                && !((uintptr_t)w.slot & (sizeof(void *) - 1)) && *w.slot == w.ra && !in_ranges(ns->r, ns->n, w.ra)
                && w.ra != (uintptr_t)tt_susp_ret_tramp && w.ra > 16 && tt::call_before((const uint8_t *)w.ra))
                state = 2;
        } else if (pc_inside_libc(pc)) {
            _Unwind_Backtrace(ret_frame, &w);
            /* a live slot of this stack; it holds the address the walk reported; that is an address behind a call
             * instruction, in code outside libc and its companions. (The second test alone said nothing: the walk
             * had read the address from that very slot. With an inexact table, hand-written assembly, the "slot"
             * is some word of the caller's.) */
            if (!w.sigframe && w.slot && w.fn && (uintptr_t)w.slot >= sp && (uintptr_t)w.slot - sp <= (64u << 20)
                && !((uintptr_t)w.slot & (sizeof(void *) - 1)) && *w.slot == w.ra && !in_ranges(ns->r, ns->n, w.ra)
                && w.ra != (uintptr_t)tt_susp_ret_tramp && w.ra > 16 && tt::call_before((const uint8_t *)w.ra))
                state = 2;
        }
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;   /* the stopped thread may be in a walk of its own */
    if (state == 1) return;
    susp_ret_slot = NULL; susp_ret_addr = 0;   /* none, or left behind by a call that never returned */
    if (state != 2 || (!(dl && w.fn == 1) && !ret_admitted(w.fn))) return;
    susp_ret_addr = w.ra; susp_ret_slot = w.slot;
    *w.slot = (uintptr_t)tt_susp_ret_tramp;
}
#define SUSP_FORCE 0x5454   /* si_value of a stop that is taken wherever the thread is (its own, or the last resort) */
#define SUSP_SELF  0x5455   /* si_value of SuspendThread(GetCurrentThread()): show ntdll leaf frame above caller */
static bool stop_signal(tt_thread *t, bool force, bool self)
{
    if (!force && !self) return suspend_signal(t);
    pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
    if (!tid) return false;
    if (!self && (__atomic_fetch_or(&t->susp_sig_pending, 2u, __ATOMIC_SEQ_CST) & 2u)) return true;
    siginfo_t si; memset(&si, 0, sizeof si);
    const pid_t pid = getpid();
    si.si_signo = SIG_SUSPEND; si.si_code = SI_QUEUE; si.si_pid = pid; si.si_uid = getuid();
    si.si_value.sival_int = self ? SUSP_SELF : SUSP_FORCE;
    for (int tries = 0; tries < 8; tries++) {
        if (syscall(SYS_rt_tgsigqueueinfo, pid, tid, SIG_SUSPEND, &si) == 0) return true;
        if (errno != EAGAIN || (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && !__atomic_load_n(&t->term_deferred, __ATOMIC_ACQUIRE))) break;
        sched_yield();
    }
    if (!self) __atomic_and_fetch(&t->susp_sig_pending, ~2u, __ATOMIC_RELEASE);
    return false;
}
/* A thread stopped right at a return whose address the stack-overflow code replaced (kernel32.cpp: the overflow
 * pending for the return to the program; the address of a page without access): GetThreadContext shows where the
 * thread really is, the return address, not that page. (A sampling profiler or a garbage collector that looks
 * the program counter up would find no module there.) true: the saved context was changed. */
extern "C" uintptr_t tt_stack_overflow_magic(void);
extern "C" uintptr_t tt_real_return(uintptr_t ret, uintptr_t slot);   /* kernel32_vm.cpp */
#ifdef __x86_64__
#define UC_PC_LV(uc) (((ucontext_t *)(uc))->uc_mcontext.gregs[REG_RIP])
#define CTX_PC(c) ((c)->Rip)
#else
#define UC_PC_LV(uc) (((ucontext_t *)(uc))->uc_mcontext.gregs[REG_EIP])
#define CTX_PC(c) ((c)->Eip)
#endif
static bool so_show_return(tt_thread *t, void *uc)
{
    uintptr_t magic = tt_stack_overflow_magic();
    CONTEXT *sctx = __atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE);
    if (!magic || !t->so_slot || !sctx || UC_PC(uc) != magic) return false;
    CTX_PC(sctx) = (uintptr_t)t->so_ret;
    return true;
}
/* susp_ctx and susp_shown are written by the stopping thread's handler and by context calls on other threads: each
 * side holds this for the copy (the context calls inside a no-suspend region, so a holder is never stopped).
 * 0 free, 1 held, 2 held with a sleeper. A short spin, then the futex (async-signal-safe): a waiter of higher
 * priority (an SCHED_RR thread) on the holder's CPU must not spin forever on a holder it keeps from running. */
void tt_process::susp_ctx_lock(tt_thread *t)
{
    uint32_t c = 0;
    for (int i = 0; i < 100; i++, c = 0) {
        if (__atomic_compare_exchange_n(&t->susp_ctx_busy, &c, 1, false, __ATOMIC_ACQUIRE, __ATOMIC_RELAXED)) return;
        __builtin_ia32_pause();
    }
    while (__atomic_exchange_n(&t->susp_ctx_busy, 2, __ATOMIC_ACQUIRE) != 0) futex_op(&t->susp_ctx_busy, FUTEX_WAIT_PRIVATE, 2, NULL);
}
void tt_process::susp_ctx_unlock(tt_thread *t)
{
    if (__atomic_exchange_n(&t->susp_ctx_busy, 0, __ATOMIC_RELEASE) == 2) futex_op(&t->susp_ctx_busy, FUTEX_WAKE_PRIVATE, 1, NULL);
}
/* A SetThreadContext on a thread whose context was taken inside a no-suspend region takes effect where the thread
 * really stops, when it leaves the region (as Windows applies one made while the thread is in a system call on its
 * return to user mode): only the registers the program changed from what it was shown go into the stop's context.
 * Bug: the whole context taken inside the region was applied there, a GetThreadContext/SetThreadContext round trip
 * sent the thread back into the region with a stack that had moved on and a region count already down: it jumped
 * to a stale return address (i386 process test under load: "execute of address 0") or ran on unprotected. */
/* an FXSAVE image, field by field: the x87 control/status/tag words, the instruction and operand pointers, MXCSR,
 * then each ST and XMM register (16 bytes each). (Bug: compared as one block, changing one XMM register also
 * applied every other floating-point register taken inside the region.) */
static void fx_merge(uint8_t *now, const uint8_t *set, const uint8_t *shown)
{
    static const uint8_t span[][2] = { {0, 2}, {2, 2}, {4, 2}, {6, 2}, {8, 8}, {16, 8}, {24, 4}, {28, 4} };
    for (auto &f : span) if (memcmp(set + f[0], shown + f[0], f[1])) memcpy(now + f[0], set + f[0], f[1]);
    for (unsigned o = 32; o < 416; o += 16) if (memcmp(set + o, shown + o, 16)) memcpy(now + o, set + o, 16);
}
static void context_merge(CONTEXT *now, const CONTEXT *set, const CONTEXT *shown)
{
#define CM_REG(f) if (set->f != shown->f) now->f = set->f
#ifdef __x86_64__
    static_assert(sizeof now->FltSave == 512, "FXSAVE image");
    CM_REG(Rax); CM_REG(Rcx); CM_REG(Rdx); CM_REG(Rbx); CM_REG(Rsp); CM_REG(Rbp); CM_REG(Rsi); CM_REG(Rdi);
    CM_REG(R8); CM_REG(R9); CM_REG(R10); CM_REG(R11); CM_REG(R12); CM_REG(R13); CM_REG(R14); CM_REG(R15);
    CM_REG(Rip); CM_REG(EFlags); CM_REG(MxCsr);
    fx_merge((uint8_t *)&now->FltSave, (const uint8_t *)&set->FltSave, (const uint8_t *)&shown->FltSave);
#else
    CM_REG(Eax); CM_REG(Ecx); CM_REG(Edx); CM_REG(Ebx); CM_REG(Esp); CM_REG(Ebp); CM_REG(Esi); CM_REG(Edi);
    CM_REG(Eip); CM_REG(EFlags);
    CM_REG(FloatSave.ControlWord); CM_REG(FloatSave.StatusWord); CM_REG(FloatSave.TagWord); CM_REG(FloatSave.ErrorOffset);
    CM_REG(FloatSave.ErrorSelector); CM_REG(FloatSave.DataOffset); CM_REG(FloatSave.DataSelector); CM_REG(FloatSave.Cr0NpxState);
    for (unsigned o = 0; o < sizeof now->FloatSave.RegisterArea; o += 10)   /* ST0-7, 10 bytes each */
        if (memcmp(set->FloatSave.RegisterArea + o, shown->FloatSave.RegisterArea + o, 10))
            memcpy(now->FloatSave.RegisterArea + o, set->FloatSave.RegisterArea + o, 10);
    fx_merge(now->ExtendedRegisters, set->ExtendedRegisters, shown->ExtendedRegisters);
#endif
#undef CM_REG
}
/* The program's last frame. A thread stopped inside Titania's code (a wait, a no-suspend region, the return from a
 * libc call) shows, as on Windows for a thread in a system call, its user-mode context: where the call into Titania
 * returns to the program, with the stack pointer after that return and the nonvolatile registers as the program's
 * frame has them (the host frames' unwind tables give them back). Debuggers, crash reporters and anti-cheat walk
 * the program's stack from there. The scratch registers are those of a returned call (rcx the return address and
 * r11 the flags as after "syscall", the rest 0); rax (i386: edx:eax, a 64-bit result) and the volatile
 * floating-point registers are the live ones. x64 xmm6-15 are nonvolatile too: the ms_abi host frames save them, and
 * pe_xmm reads where from their unwind tables (libgcc has no rules for registers past 16).
 * A SetThreadContext that changes it takes effect when the call returns to the program: its return address is
 * replaced by tt_pe_ret_tramp, whose ud2 the fault handlers give to tt_pe_ret_apply. Through the signal frame every
 * register and the trap flag are applied at once, so a single step traps after the first instruction of the
 * program's. The program's own system call (x64: tt_sud_nt_entry; i386: tt_wow64_sys_frame on its host syscall
 * stack, both holding guest_sp and resume_ip) returns to the program the same way: a thread that waits there goes
 * on waiting and takes the new context when the wait is over (recorded on Win11 26100, run29 sweep460 q1440.context.*).
 * Not found (no unwind table on the way, a signal frame in between: a fault's dispatch): the host context, as before.
 * Bug: the context of a thread stopped in host code was Titania's: stack walks met host frames, a SetThreadContext
 * that moved the stack pointer left it in a dead part of the host stack, and the trap flag trapped in host code
 * ("fatal signal 5"). */
extern "C" char tt_pe_ret_tramp[];
#ifdef __x86_64__
__asm__(".pushsection .text\n.type tt_pe_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %rsp, 0\n    .cfi_undefined %rip\n"
        "    nop\n"   /* (walkers look up "return address - 1") */
        ".globl tt_pe_ret_tramp\n"
        "tt_pe_ret_tramp:\n"
        "    ud2\n    .cfi_endproc\n.size tt_pe_ret_tramp,.-tt_pe_ret_tramp\n.popsection\n");
#define CTX_SP(c) ((c)->Rsp)
#else
__asm__(".pushsection .text\n.type tt_pe_ret_tramp,@function\n"
        "    .cfi_startproc\n    .cfi_def_cfa %esp, 0\n    .cfi_undefined %eip\n"
        "    nop\n"
        ".globl tt_pe_ret_tramp\n"
        "tt_pe_ret_tramp:\n"
        "    ud2\n    .cfi_endproc\n.size tt_pe_ret_tramp,.-tt_pe_ret_tramp\n.popsection\n");
#define CTX_SP(c) ((c)->Esp)
#endif
extern "C" int tt_vm_program_prot_signal(const void *addr);   /* kernel32_vm.cpp */
static bool is_host_elf_pc(uintptr_t pc);
static bool is_program_code_addr(uintptr_t addr)
{
    if (!addr || is_host_elf_pc(addr)) return false;
    int kind = tt::with_module_by_addr_signal((const void *)addr, [](tt_module *m) {
        return !m ? 0 : (m->builtin ? -1 : 1);
    });
    if (kind != 0) return kind > 0;
    const int prot = tt_vm_program_prot_signal((const void *)addr);
    return prot > 0 && (prot & 0xF0 /* PAGE_EXECUTE* */) != 0 && !(prot & 0x100 /* PAGE_GUARD */);
}
extern "C" bool tt_fiber_switch_fn(uintptr_t fn);   /* fiber.cpp: SwitchToFiber and the like (they leave the stack) */
#ifdef __x86_64__
static const int pe_gr[] = { 3, 4, 5, 6, 12, 13, 14, 15 };   /* DWARF: rbx rsi rdi rbp r12-r15 */
#define PE_GR_SP 7
#else
static const int pe_gr[] = { 3, 5, 6, 7 };                      /* DWARF: ebx ebp esi edi */
#define PE_GR_SP 4
/* The bytes the outermost host function's "ret N" takes off the stack (stdcall): the program's stack pointer after
 * the return. Its code, as its unwind table bounds it, is searched for a "ret imm16" behind an epilogue (pop,
 * leave, add/lea to esp); none: a cdecl function, 0. (A wrong guess costs only the stack pointer shown: one set is
 * applied relative to the real one.) */
static bool epilogue_before(const uint8_t *s, uint32_t i)
{
    uint8_t p = s[i - 1];
    /* pop r, leave, add imm8/imm32 to esp, lea disp8/disp32(r) to esp (realigned stacks: "lea -4(%ecx),%esp"),
     * a tail without epilogue: "call rel32; ret N" (review 178 L4: most of the 1.2% the epilogue rule missed. The
     * exact source, Wine's argument sizes for every stdcall export looked up by address, is not worth a table
     * in the stop handler for the stack pointer shown alone) */
    return (p >= 0x58 && p <= 0x5F) || p == 0xC9 || (i >= 5 && s[i - 5] == 0xE8) ||
           (i >= 3 && ((s[i - 3] == 0x83 && s[i - 2] == 0xC4) || (s[i - 3] == 0x8D && (s[i - 2] & 0xF8) == 0x60))) ||
           (i >= 6 && ((s[i - 6] == 0x81 && s[i - 5] == 0xC4) || (s[i - 6] == 0x8D && (s[i - 5] & 0xF8) == 0xA0)));
}
/* Returns stdcall pop bytes (>0), 0 if a cdecl ret (0xC3) follows an epilogue, or -1 if no ret is in r. */
static int ret_pop_in(const pc_range &r)
{
    const uint8_t *s = (const uint8_t *)r.lo;
    uint32_t range = (uint32_t)(r.hi - r.lo);
    bool has_cdecl = false;
    for (uint32_t i = 1; i < range; i++) {
        if (s[i] == 0xC2 && i + 3 <= range && !(s[i + 1] & 3) && s[i + 2] <= 1 && epilogue_before(s, i))
            return (int)(s[i + 1] | s[i + 2] << 8);
        if (s[i] == 0xC3 && epilogue_before(s, i))
            has_cdecl = true;
    }
    return has_cdecl ? 0 : -1;
}
static unsigned ret_pop(uintptr_t ip)
{
    pc_range r;
    if (!fde_range(ip, &r) || r.hi - r.lo > (1u << 20)) return 0;
    int pop = ret_pop_in(r);
    if (pop >= 0) return (unsigned)pop;
    /* GCC hot/cold split (.cold sub-FDE in .text.unlikely) has no ret and jumps into its hot parent's interior (tgt > r2.lo). */
    const uint8_t *s = (const uint8_t *)r.lo;
    uint32_t range = (uint32_t)(r.hi - r.lo);
    for (uint32_t i = 0; i + 5 <= range; i++) {
        if (s[i] != 0xE9) continue;
        int32_t disp = 0;
        memcpy(&disp, s + i + 1, 4);
        uintptr_t tgt = (uintptr_t)(r.lo + i + 5) + (intptr_t)disp;
        if (tgt >= r.lo && tgt < r.hi) continue;
        pc_range r2;
        if (fde_range(tgt, &r2) && tgt > r2.lo && r2.hi - r2.lo <= (1u << 20)) {
            int p2 = ret_pop_in(r2);
            if (p2 > 0) return (unsigned)p2;
        }
    }
    return 0;
}
#endif
#ifdef __x86_64__
/* xmm6-15 as the program left them. GCC saves them in the prologue of an ms_abi function that may call SysV code and
 * describes the saves in its unwind table (DWARF registers 23-32); libgcc keeps rules only for 17 registers, so the
 * save rules of these are read here from the frame's FDE: its CIE's and its own instructions up to its pc. */
static uint64_t cfi_uleb(const uint8_t **p, const uint8_t *e)
{
    uint64_t v = 0; unsigned s = 0;
    while (*p < e) { uint8_t b = *(*p)++; if (s < 64) v |= (uint64_t)(b & 0x7F) << s; s += 7; if (!(b & 0x80)) break; }
    return v;
}
static int64_t cfi_sleb(const uint8_t **p, const uint8_t *e)
{
    uint64_t v = 0; unsigned s = 0; uint8_t b = 0;
    while (*p < e) { b = *(*p)++; if (s < 64) v |= (uint64_t)(b & 0x7F) << s; s += 7; if (!(b & 0x80)) break; }
    if (s < 64 && (b & 0x40)) v |= ~(uint64_t)0 << s;
    return (int64_t)v;
}
/* xmm6+i is saved (bit i of saved) at off[i] + the CFA (base[i] -1) or + DWARF register base[i] of the frame */
struct cfi_xmm { uint16_t saved; int32_t off[10]; int8_t base[10]; };
/* DW_CFA_expression's [p, e): a register + offset (DW_OP_breg0-15, DW_OP_bregx), the form GCC gives saves at the
 * realigned stack (-mincoming-stack-boundary=3: ms_abi functions that save xmm6-15). false: any other expression */
static bool cfi_breg(const uint8_t *p, const uint8_t *e, uint64_t *reg, int64_t *off)
{
    if (p == e) return false;
    uint8_t op = *p++;
    if (op >= 0x70 && op <= 0x7F) *reg = op - 0x70u;
    else if (op == 0x92) *reg = cfi_uleb(&p, e);
    else return false;
    *off = cfi_sleb(&p, e);
    return p == e && *reg < 16;
}
/* the instructions [p, e) from loc while loc < limit, keeping only the rules of xmm6-15 (init: the CIE's, for
 * DW_CFA_restore). false: something not understood (DW_CFA_set_loc, an unknown opcode) */
static bool cfi_run(const uint8_t *p, const uint8_t *e, uintptr_t loc, uintptr_t limit, uint64_t caf, int64_t daf,
                    cfi_xmm *st, const cfi_xmm *init)
{
    cfi_xmm stack[4];
    int depth = 0;
    while (p < e && loc < limit) {
        uint8_t op = *p++;
        uint64_t reg = ~(uint64_t)0, n;
        int64_t off = 0;
        int base = -1;
        int rule;   /* 1 saved at off from base, 2 any other rule, 3 back to the CIE's */
        switch (op & 0xC0) {
        case 0x40: loc += (op & 0x3F) * caf; continue;
        case 0x80: reg = op & 0x3F; off = (int64_t)cfi_uleb(&p, e) * daf; rule = 1; break;
        case 0xC0: reg = op & 0x3F; rule = 3; break;
        default:
            switch (op) {
            case 0x00: continue;
            case 0x02: if (e - p < 1) return false; loc += p[0] * caf; p += 1; continue;
            case 0x03: { if (e - p < 2) return false; uint16_t d; memcpy(&d, p, 2); p += 2; loc += d * caf; continue; }
            case 0x04: { if (e - p < 4) return false; uint32_t d; memcpy(&d, p, 4); p += 4; loc += d * caf; continue; }
            case 0x05: reg = cfi_uleb(&p, e); off = (int64_t)cfi_uleb(&p, e) * daf; rule = 1; break;
            case 0x06: reg = cfi_uleb(&p, e); rule = 3; break;
            case 0x07: case 0x08: reg = cfi_uleb(&p, e); rule = 2; break;
            case 0x09: case 0x14: reg = cfi_uleb(&p, e); cfi_uleb(&p, e); rule = 2; break;
            case 0x15: reg = cfi_uleb(&p, e); cfi_sleb(&p, e); rule = 2; break;
            case 0x0A: if (depth == 4) return false; stack[depth++] = *st; continue;
            case 0x0B: if (!depth) return false; *st = stack[--depth]; continue;
            case 0x0C: cfi_uleb(&p, e); cfi_uleb(&p, e); continue;
            case 0x0D: case 0x0E: case 0x2E: cfi_uleb(&p, e); continue;
            case 0x12: cfi_uleb(&p, e); cfi_sleb(&p, e); continue;
            case 0x13: cfi_sleb(&p, e); continue;
            case 0x0F: n = cfi_uleb(&p, e); if (n > (uint64_t)(e - p)) return false; p += n; continue;
            case 0x10: case 0x16: {   /* DW_CFA_expression: where it is saved; DW_CFA_val_expression: the value itself */
                reg = cfi_uleb(&p, e); n = cfi_uleb(&p, e);
                if (n > (uint64_t)(e - p)) return false;
                uint64_t b = 0;
                rule = op == 0x10 && cfi_breg(p, p + n, &b, &off) ? 1 : 2;
                base = (int)b;
                p += n;
                break;
            }
            case 0x11: reg = cfi_uleb(&p, e); off = cfi_sleb(&p, e) * daf; rule = 1; break;
            case 0x2F: reg = cfi_uleb(&p, e); off = -(int64_t)cfi_uleb(&p, e) * daf; rule = 1; break;
            default: return false;
            }
        }
        if (reg < 23 || reg > 32) continue;
        unsigned i = (unsigned)reg - 23;
        uint16_t bit = (uint16_t)(1u << i);
        if (rule == 1) { st->saved |= bit; st->off[i] = (int32_t)off; st->base[i] = (int8_t)base; }
        else if (rule == 3 && init) { st->saved = (uint16_t)((st->saved & ~bit) | (init->saved & bit)); st->off[i] = init->off[i]; st->base[i] = init->base[i]; }
        else st->saved &= (uint16_t)~bit;
    }
    return true;
}
static int cfi_enc_size(uint8_t enc)
{
    if ((enc & 0x70) == 0x50) return -1;   /* DW_EH_PE_aligned */
    switch (enc & 0x0F) { case 0: case 4: case 0xC: return 8; case 2: case 0xA: return 2; case 3: case 0xB: return 4; }
    return -1;
}
#endif
struct pe_walk {
    uintptr_t pc, ra, *slot, host_ip, host_fn, called, gr[16];   /* the start of the function of host_ip (1: stopped in the program's code), and of the one it called */
    bool started, pend, routine, sys, way, susp_ret_hit;   /* routine: inside an APC whose routine is a function of ours; sys: host-stack syscall; way: non-unwindable trampoline prologue; susp_ret_hit: caller return slot holds tt_susp_ret_tramp */
    int frames, rec;
#ifndef __x86_64__
    bool gone;          /* inside a raise, an unwind or a continue: none returns to its caller, so a Set applies at once (x64: tt_pe_new) */
#else
    uintptr_t sp0;      /* the stack pointer where the thread stopped */
    uint16_t x_pend;    /* the last host frame's saves of xmm6-15 at its CFA + x_off[], read at the next frame (which has it) */
    int32_t x_off[10];
    uint16_t xmm_set;   /* the registers of xmm[] found saved */
    M128A xmm[10];      /* xmm6-15: the outermost host frame's save of each, the program's own value */
#endif
};
#ifdef __x86_64__
static void pe_xmm_take(pe_walk *w, unsigned i, uintptr_t at) { memcpy(&w->xmm[i], (const void *)at, 16); w->xmm_set |= (uint16_t)(1u << i); }
/* the host frame uc at pc ip (exact: interrupted there, its stack pointer w->sp0; else a return address): the
 * xmm6-15 it saved go to w->xmm, those at its CFA at the next frame (w->x_pend). Inner frames come first, so the
 * outermost frame's save, the program's value, is what stays. Under the walk's tt_unwind_guard. */
static void pe_xmm_frame(pe_walk *w, struct _Unwind_Context *uc, uintptr_t ip, bool exact)
{
    tt_eh_bases b = {};
    const uint8_t *f = (const uint8_t *)_Unwind_Find_FDE((void *)(exact ? ip : ip - 1), &b);
    uint32_t len, clen;
    int32_t cid;
    if (!f || !b.func) return;
    memcpy(&len, f, 4); memcpy(&cid, f + 4, 4);
    if (len == 0xFFFFFFFFu || len < 8) return;
    const uint8_t *fe = f + 4 + len, *c = f + 4 - cid;
    memcpy(&clen, c, 4);
    if (clen == 0xFFFFFFFFu || clen < 8) return;
    const uint8_t *ce = c + 4 + clen, *p = c + 9;   /* past the length, the CIE id and the version */
    const char *aug = (const char *)p;
    size_t al = strnlen(aug, 8);
    if (al == 8 || (al && aug[0] != 'z')) return;
    p += al + 1;
    uint64_t caf = cfi_uleb(&p, ce);
    int64_t daf = cfi_sleb(&p, ce);
    if (c[8] == 1) p++; else cfi_uleb(&p, ce);   /* the return address column */
    uint8_t enc = 0;
    if (al) {
        uint64_t n = cfi_uleb(&p, ce);
        if (n > (uint64_t)(ce - p)) return;
        const uint8_t *a = p;
        p += n;
        for (const char *s = aug + 1; *s; s++) {
            if (*s == 'R') enc = *a++;
            else if (*s == 'L') a++;
            else if (*s == 'P') { int sz = cfi_enc_size(*a++); if (sz < 0) return; a += sz; }
            else if (*s != 'S' && *s != 'B') return;
        }
    }
    int sz = cfi_enc_size(enc);
    if (sz < 0) return;
    const uint8_t *q = f + 8 + 2 * sz;   /* past the start and the length of the function */
    if (al) { uint64_t n = cfi_uleb(&q, fe); if (n > (uint64_t)(fe - q)) return; q += n; }
    cfi_xmm init = {}, st;
    if (!cfi_run(p, ce, (uintptr_t)b.func, ~(uintptr_t)0, caf, daf, &init, NULL)) return;
    st = init;
    if (!cfi_run(q, fe, (uintptr_t)b.func, exact ? ip + 1 : ip, caf, daf, &st, &init)) return;
    for (unsigned i = 0; i < 10; i++) {
        if (!(st.saved >> i & 1)) continue;
        int r = st.base[i];
        w->x_off[i] = st.off[i];
        if (r < 0) w->x_pend |= (uint16_t)(1u << i);
        /* the frame's stack pointer is the inner frame's CFA (libgcc's GetGR of it faults); other registers: only
         * those libgcc always tracks (SysV callee-saved), GetGR of an untracked one faults */
        else if (r == 7) pe_xmm_take(w, i, (exact ? w->sp0 : (uintptr_t)_Unwind_GetCFA(uc)) + (intptr_t)st.off[i]);
        else if (r == 3 || r == 6 || r >= 12) pe_xmm_take(w, i, (uintptr_t)_Unwind_GetGR(uc, r) + (intptr_t)st.off[i]);
    }
}
#endif
/* SetThreadContexts pending on a return to the program, keyed by the slot of that return address (on the stack of
 * the thread or fiber that runs it): a nested one (a Set while the thread is in a callback inside the call) keeps the
 * outer one, as on Windows, and a fiber that goes on on another thread finds its own. at: the word below the program's stack
 * pointer after the return (the slot; for a system call of its own the slot lies on the system call stack). state: generation << 2 | 0 free,
 * 1 being written or applied, 2 pending. Only the thread that runs the stack arms, shows and applies a record. */
struct alignas(16) pe_ctx16 { CONTEXT c; };
struct pe_rec { pe_ctx16 set, shown; uintptr_t *slot, ra, orig_slot, at; uint32_t state; uint8_t ymm; alignas(16) uint8_t ymmh[256]; };   /* ymm: the Set's YMM upper halves (ymmh) load too */
enum { PE_RECS = 16, PE_ALL = 64 };   /* (behind PE_RECS: the returns at which a special APC runs, so that they take no Set's place) */
static pe_rec *pe_recs;   /* allocated with the first suspension (suspend_begin) */
/* The thread armed a record since it last looked. A raise, an unwind and a longjmp leave the call without a return to its slot:
 * seh.cpp looks before its steps into the program, and in tt_seh_leaving's instructions no thread is stopped. Without a look: the
 * catch blocks and destructors that cxx_eh64.cpp starts (tt_cxx_call_funclet). (Bug: a
 * context set while the thread was inside a raise was never applied, or the search for a handler read the trampoline as a return
 * address and the program ended.) */
__thread uint8_t tt_pe_new;
static bool pe_rec_take(pe_rec *r, uint32_t v, uint32_t to) { return __atomic_compare_exchange_n(&r->state, &v, (v & ~3u) | to, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED); }
/* the record pending at slot (which holds tt_pe_ret_tramp), or -1 */
static int pe_rec_at(const uintptr_t *slot)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    for (int i = 0; tab && i < PE_ALL; i++)
        if ((__atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE) & 3) == 2 && tab[i].slot == slot) return i;
    return -1;
}
/* pe_rec.at of the frame shown (pe_show) with this slot */
static uintptr_t pe_at(const tt_thread *t, const uintptr_t *slot, const CONTEXT *shown)
{
#ifdef __x86_64__
    (void)t;
    return CTX_SP(shown) != (uintptr_t)slot ? CTX_SP(shown) - sizeof(void *) : (uintptr_t)slot;   /* (equal: its own suspension's leaf frame) */
#else
    return t->susp_pe_rec == -2 ? CTX_SP(shown) - sizeof(void *) : (uintptr_t)slot;
#endif
}
/* a record for a new Set pending at slot, taken (state 1; *gen: its state). Records of returns that cannot come any
 * more are freed first: the same slot (its call was left another way), slots of this stack below where it stopped
 * (sp); when none is free, slots that no longer hold tt_pe_ret_tramp or are gone (read under the guard). */
struct live_stack_range { uintptr_t lo, hi; };
static __attribute__((noinline)) live_stack_range thread_live_stack(const tt_thread *t)
{
    uintptr_t lo = 0, hi = 0;
    uint8_t *teb = t ? __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE) : nullptr;
    if (teb) {
        void *v = nullptr;
        if (tt_peek_ptr(teb + TEB_StackLimit, &v)) lo = (uintptr_t)v;
        if (tt_peek_ptr(teb + TEB_StackBase, &v)) hi = (uintptr_t)v;
    }
    if (!lo && t) lo = (uintptr_t)__atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
    if (!hi && t) hi = (uintptr_t)__atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE);
    return { lo, hi };
}

static pe_rec *pe_rec_claim(tt_thread *t, uintptr_t *slot, uintptr_t sp, uint32_t *gen, bool apc = false)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    if (!tab) return NULL;
    const live_stack_range stk = thread_live_stack(t);
    const uintptr_t lo = stk.lo, hi = stk.hi;
    bool own = lo && sp >= lo && sp < hi;
    for (int pass = 0; pass < 2; pass++) {
        for (int i = 0; i < PE_ALL; i++) {
            uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
            uintptr_t s = tab[i].at;
            if ((v & 3) == 2 && (tab[i].slot == slot || (own && s >= lo && s < sp))) pe_rec_take(&tab[i], v, 0);
        }
        for (int i = apc ? PE_RECS : 0; i < (apc ? PE_ALL : PE_RECS); i++) {
            uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
            if ((v & 3) == 0 && __atomic_compare_exchange_n(&tab[i].state, &v, v + 5, false, __ATOMIC_ACQ_REL, __ATOMIC_RELAXED)) {
                *gen = v + 5;
                return &tab[i];
            }
        }
        extern __thread sigjmp_buf *tt_unwind_guard;
        sigjmp_buf jb, *outer = tt_unwind_guard;
        volatile int i = 0;
        volatile uint32_t v = 0;
        if (sigsetjmp(jb, 1)) { pe_rec_take(&tab[i], v, 0); i = i + 1; }   /* its stack is gone */
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        for (; i < PE_ALL; i = i + 1) {
            v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
            if ((v & 3) == 2 && *tab[i].slot != (uintptr_t)tt_pe_ret_tramp && *tab[i].slot != tt_stack_overflow_magic()) pe_rec_take(&tab[i], v, 0);
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_unwind_guard = outer;
    }
    return NULL;
}
/* a Set that changes the program's last frame shown takes its record now (fails when none is free; bug: it was
 * dropped at the arm after SetThreadContext had returned TRUE), from the context call (susp_ctx_lock held) */
static bool pe_reserve(tt_thread *t)
{
    uint32_t gen;
    pe_rec *r = pe_rec_claim(t, t->susp_pe_slot, pe_at(t, t->susp_pe_slot, t->susp_shown), &gen);   /* (below the slot: dead, the walk met no trampoline there) */
    if (!r) return false;
    t->susp_pe_resv = (int)(r - pe_recs) + 1;
    return true;
}
static void pe_unreserve(tt_thread *t)
{
    if (!t->susp_pe_resv) return;
    pe_rec *r = &pe_recs[t->susp_pe_resv - 1];
    __atomic_store_n(&r->state, __atomic_load_n(&r->state, __ATOMIC_ACQUIRE) & ~3u, __ATOMIC_RELEASE);
    t->susp_pe_resv = 0;
}
/* a stack that no program code runs on any more (its thread ended or was terminated, its fiber deleted): its pending
 * records are freed */
extern "C" void tt_pe_stack_gone(const void *lo, const void *hi)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    for (int i = 0; tab && lo && i < PE_ALL; i++) {
        uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
        if ((v & 3) == 2 && (const void *)tab[i].at >= lo && (const void *)tab[i].at < hi) pe_rec_take(&tab[i], v, 0);
    }
}
void tt_process::pe_thread_gone(tt_thread *t)
{
    pe_unreserve(t);
    const live_stack_range stk = thread_live_stack(t);
    if (stk.lo && stk.hi > stk.lo) tt_pe_stack_gone((const void *)stk.lo, (const void *)stk.hi);
    void *slo = __atomic_load_n(&t->stack_limit, __ATOMIC_ACQUIRE);
    void *shi = __atomic_load_n(&t->stack_base, __ATOMIC_ACQUIRE);
    if (slo && shi > slo && ((uintptr_t)slo != stk.lo || (uintptr_t)shi != stk.hi))
        tt_pe_stack_gone(slo, shi);
}
#ifdef __x86_64__
/* syscall.cpp, the program's own way into a system call: it returns to the program, whatever memory that lies in.
 * Its host-stack header: guest_rsp (slot[-1]), resume_rip (slot[0]), guest_rflags, .. */
extern "C" char tt_sud_nt_entry[];
#define PE_SYS_ENTRY tt_sud_nt_entry
#else
/* syscall.cpp, i386 host-stack syscall frame: guest_esp (slot[-1]), resume_eip (slot[0]), on per-thread SYSSTACK
 * so hijackers writing below guest_esp never clobber live wait frames (RWP-29A / SPV-1). */
extern "C" char tt_wow64_sys_frame[], tt_wow64_transition[];
#define PE_SYS_ENTRY tt_wow64_sys_frame
#endif
#ifdef __x86_64__
extern "C" __attribute__((visibility("hidden"))) char tt_apc_code[], tt_apc_again[], tt_apc_look[], tt_apc_end[], tt_instr_kiuser_resume[], tt_instr_apc_called[];   /* below; instrcb.cpp */
#else
extern "C" __attribute__((visibility("hidden"))) char tt_instr_apc_resume[];   /* instrcb.cpp */
#endif
static _Unwind_Reason_Code pe_frame(struct _Unwind_Context *uc, void *arg)
{
    pe_walk *w = (pe_walk *)arg;
    int before = 0;
    uintptr_t ip = (uintptr_t)_Unwind_GetIPInfo(uc, &before);
    if (++w->frames > 128 || !ip) return _URC_END_OF_STACK;
    if (!w->started) {   /* the handler's own frames, up to the interrupted one */
        if (ip != w->pc) return _URC_NO_REASON;
        w->started = true; w->host_ip = ip; w->host_fn = (uintptr_t)_Unwind_GetRegionStart(uc);
        /* SwitchToFiber: the program's frame may be on the stack it leaves; the host context is shown */
        if (tt_fiber_switch_fn((uintptr_t)_Unwind_GetRegionStart(uc))) return _URC_END_OF_STACK;
#ifdef __x86_64__
        pe_xmm_frame(w, uc, ip, true);
#endif
        return _URC_NO_REASON;
    }
#ifdef __x86_64__
    for (unsigned i = 0; w->x_pend && i < 10; i++)
        if (w->x_pend >> i & 1) { pe_xmm_take(w, i, (uintptr_t)_Unwind_GetCFA(uc) + (intptr_t)w->x_off[i]); w->x_pend &= (uint16_t)~(1u << i); }
#endif
    if (ip == (uintptr_t)tt_susp_ret_tramp) { w->susp_ret_hit = true; return _URC_END_OF_STACK; }
    if (ip - (uintptr_t)tt_susp_ret_tramp < (uintptr_t)(tt_susp_ret_ready - tt_susp_ret_tramp)) { w->way = true; return _URC_END_OF_STACK; }
#ifdef __x86_64__
    if (ip == (uintptr_t)tt_instr_apc_called) w->routine = true;
    if (ip == (uintptr_t)tt_apc_look) { w->way = !w->routine; return _URC_END_OF_STACK; }
    if (ip == (uintptr_t)tt_instr_kiuser_resume) before = 0;   /* (KiUserApcDispatcher's CONTEXT: on to who delivers the APC) */
#else
    if (ip == (uintptr_t)tt_instr_apc_resume) before = 0;      /* (i386 KiUserApcDispatcher's CONTEXT: on to tt_instr_apc_call) */
#endif
    if (before) return _URC_END_OF_STACK;   /* a signal handler's code: not a call that returns to the program */
#ifndef __x86_64__
    w->gone |= w->host_fn - (uintptr_t)raise32 < (uintptr_t)(raise32_end - raise32) || w->host_fn - (uintptr_t)continue32 < (uintptr_t)(continue32_end - continue32);
#endif
    uintptr_t *slot = (uintptr_t *)_Unwind_GetCFA(uc) - 1;   /* the callee's CFA: right above this return address */
    ip = tt_real_return(ip, (uintptr_t)slot);   /* (bug: with an overflow pending there the program's frame was not found) */
    w->sys = w->host_fn == (uintptr_t)PE_SYS_ENTRY;
#ifndef __x86_64__
    const bool wow_guest = w->host_fn == (uintptr_t)tt_wow64_transition;
#else
    const bool wow_guest = false;
#endif
    if (ip == (uintptr_t)tt_pe_ret_tramp) { w->slot = slot; w->pend = true; return _URC_END_OF_STACK; }
    if (!w->sys && !wow_guest && !is_program_code_addr(ip)) {
        if (tt_fiber_switch_fn((uintptr_t)_Unwind_GetRegionStart(uc))) return _URC_END_OF_STACK;
        w->host_ip = ip - 1; w->called = w->host_fn; w->host_fn = (uintptr_t)_Unwind_GetRegionStart(uc);
#ifdef __x86_64__
        pe_xmm_frame(w, uc, ip, false);
#endif
        return _URC_NO_REASON;
    }
    w->ra = ip; w->slot = slot;
    for (int r : pe_gr) w->gr[r] = (uintptr_t)_Unwind_GetGR(uc, r);
    w->gr[PE_GR_SP] = w->sys ? slot[-1] : (uintptr_t)(slot + 1);   /* (the stack pointer is the CFA: libgcc's GetGR of it faults here) */
    return _URC_END_OF_STACK;
}
/* the walk from the stop handler (uc: where it stopped); false: stopped in the program's code, or no frame found */
static bool pe_find(tt_thread *t, void *uc, pe_walk *w)
{
    uintptr_t pc = UC_PC(uc), sp = UC_SP(uc);
    w->host_fn = 0;
    w->way = false;
    w->susp_ret_hit = false;
    if (!pe_walk_ok || !__atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE) || !pc) return false;
    if (pc - (uintptr_t)tt_susp_ret_tramp < (uintptr_t)(tt_susp_ret_ready - tt_susp_ret_tramp)) { w->way = true; return false; }
    if (is_program_code_addr(pc)) { w->host_fn = 1; return false; }
    const stack_t *ss = &((ucontext_t *)uc)->uc_stack;   /* interrupted on the signal stack: a handler's code */
    if (ss->ss_size && sp - (uintptr_t)ss->ss_sp < ss->ss_size) return false;
    memset(w, 0, sizeof *w);
    w->pc = pc;
#ifdef __x86_64__
    w->sp0 = sp;
#endif
    int e = errno;
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    volatile bool ok = false;
    if (sigsetjmp(jb, 1) == 0) {   /* a wrong table or a bad read: no frame (the fault handlers jump back) */
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        _Unwind_Backtrace(pe_frame, w);
        uintptr_t s = (uintptr_t)w->slot;
        const live_stack_range stk = thread_live_stack(t);
        if (s && !(s & (sizeof(void *) - 1)) &&
            ((s >= sp && s - sp <= (64u << 20)) || (w->sys && tt_syscall_on_stack(s)) ||
             (stk.lo && s >= stk.lo && s < stk.hi))) {
            const uintptr_t held = tt_real_return(*w->slot, s);
            if (w->pend) ok = held == (uintptr_t)tt_pe_ret_tramp && (w->rec = pe_rec_at(w->slot)) >= 0;
            else ok = held == w->ra && w->ra > 16 && (w->sys || tt::call_before((const uint8_t *)w->ra));
#ifndef __x86_64__
            if (ok && !w->pend && !w->sys) w->gr[4] += ret_pop(w->host_ip);
#endif
        }
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    errno = e;
    return ok;
}
extern void *tt_ntdll_svc_thread_start(void);   /* loader.cpp */
extern "C" void tt_wait_unwound(tt_thread *t, uintptr_t sp);   /* src/sync.cpp */
extern "C" bool tt_vm_is_guest_region_nowait(const void *addr);   /* kernel32_vm.cpp */
/* true: pc is inside a host ELF object (Titania, libc, host libraries) or the Linux vDSO —
 * never a PE module, builtin image (ntdll), or VirtualAlloc JIT buffer (async-signal-safe). */
static bool is_host_elf_pc(uintptr_t pc)
{
    if (!pc) return false;
    extern char __ehdr_start[], _end[];
    if (pc >= (uintptr_t)__ehdr_start && pc < (uintptr_t)_end) return true;
    if (vdso_lo && pc >= vdso_lo && pc < vdso_hi) return true;
    if (tt_vm_is_guest_region_nowait((const void *)pc)) return false;
    struct dl_find_object fo;
    return _dl_find_object((void *)pc, &fo) == 0;
}
struct host_unwrap_walk {
    uintptr_t pc, sp;
    bool on_alt, started, found;
    int frames;
    uintptr_t guest_pc, guest_sp, kued;   /* kued: the stack pointer KiUserExceptionDispatcher was entered with */
    bool back;                            /* the dispatch is over, its CONTEXT is on the way back */
#ifdef __x86_64__
    uintptr_t apc_f;                      /* tt_apc_code's apc_frame when stopped inside tt_apc_run */
#endif
};
#ifdef __x86_64__
static bool show_apc_frame(tt_thread *t, uintptr_t apc_f, CONTEXT *c);
#endif
extern "C" const char stop_kued[] __asm__("tt_KiUserExceptionDispatcher");
#ifdef __x86_64__
extern "C" const char stop_rtl_dispatch[] __asm__("tt_RtlDispatchException"), stop_back[] __asm__("tt_NtContinue");   /* (seh.cpp continue_execution) */
#else
extern "C" const char stop_back[] __asm__("tt_restore_context_cpp32");
#endif
static _Unwind_Reason_Code host_unwrap_frame(struct _Unwind_Context *uc, void *arg)
{
    host_unwrap_walk *w = (host_unwrap_walk *)arg;
    int before = 0;
    uintptr_t ip = (uintptr_t)_Unwind_GetIPInfo(uc, &before);
    if (++w->frames > 128 || !ip) return _URC_END_OF_STACK;
    bool first = !w->started;
    if (first) {
        if (ip != w->pc) return _URC_NO_REASON;
        w->started = true;
    }
    if (const char *fn = w->on_alt ? nullptr : (const char *)_Unwind_GetRegionStart(uc)) {   /* (the CFA here: the stack pointer in this frame) */
        [[maybe_unused]] const uintptr_t in = ip - (uintptr_t)fn;
        if (fn == stop_back) w->back = true;
#ifdef __x86_64__
        if (fn == stop_kued) w->kued = (uintptr_t)_Unwind_GetCFA(uc);
        if (fn == stop_rtl_dispatch) w->kued = (uintptr_t)_Unwind_GetCFA(uc) + (in < 5 ? 8 : 16);   /* (its return address; behind cld and subq: 8 more) */
#else
        if (fn == stop_kued) w->kued = in < 3 ? (uintptr_t)_Unwind_GetCFA(uc) : (uintptr_t)_Unwind_GetGR(uc, 5);   /* (behind cld and movl: ebp) */
#endif
        if (w->kued) return _URC_END_OF_STACK;
    }
    if (first) return _URC_NO_REASON;
#ifdef __x86_64__
    if (!w->on_alt && ip == (uintptr_t)tt_apc_look) {
        w->apc_f = (uintptr_t)_Unwind_GetCFA(uc);
        return _URC_END_OF_STACK;
    }
#endif
    /* Interrupted on the signal altstack (e.g. SUD SIGSYS / SEH signal handler):
     * the first outer signal frame (before != 0) carries the interrupted guest PC and SP. */
    if (w->on_alt && before) {
        if (!is_host_elf_pc(ip)) {
            w->guest_pc = ip; w->guest_sp = (uintptr_t)_Unwind_GetCFA(uc); w->found = true;
        }
        return _URC_END_OF_STACK;
    }
    return _URC_NO_REASON;
}
/* Stopped in the runtime's part of KiUserExceptionDispatcher (w->kued): the registers are those of the CONTEXT there. On the way back the
 * thread is shown where that CONTEXT goes on, before it at the dispatcher's first instruction. (Bug, INT3-1: the thread's start address,
 * with the registers of the runtime.) */
enum stop_view { VIEW_LIVE, VIEW_MASKED, VIEW_KUED, VIEW_BACK };
static stop_view show_dispatch(tt_thread *t, const host_unwrap_walk *w, CONTEXT *c)
{
    extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
    extern void *tt_instr_kued;
    uintptr_t at = w->kued;
    CONTEXT x;
    if ((!TT_64 && !tt_peek_copy(&at, (const void *)(w->kued + 4), sizeof at)) || !tt_peek_copy(&x, (const void *)at, sizeof x)) return VIEW_LIVE;
    tt_context_copy(c, &x, CONTEXT_CONTROL | CONTEXT_INTEGER | CONTEXT_FLOATING_POINT | (TT_64 ? 0 : 0x20u /* CONTEXT_EXTENDED_REGISTERS */));
    NTSTATUS st;
    if (tt_xstate_ymm_in((const CONTEXT *)at, t->susp_ymmh, &st)) t->susp_ymm = 1;
    if (w->back && !is_host_elf_pc(CTX_PC(c))) return VIEW_BACK;
    CTX_PC(c) = (uintptr_t)__atomic_load_n(&tt_instr_kued, __ATOMIC_ACQUIRE);
    CTX_SP(c) = w->kued;
    c->EFlags &= ~0x40500u;   /* TF, DF, AC: as at that entry */
    return VIEW_KUED;
}
/* When pe_find found no returnable PE frame and the thread stopped in raw Linux host-ELF code
 * (internal host-ELF service/threadpool thread, or SUD signal altstack), hide the
 * host-ELF PC and host stack pointer from GetThreadContext without arming pe_arm. Returns what
 * it shows, VIEW_LIVE when c was not masked (caller keeps susp_shown + susp_rgn so SetThreadContext round-trips merge
 * cleanly and never overwrite the live host ucontext with the masked RIP/RSP). */
static stop_view mask_host_context(tt_thread *t, void *ucv, CONTEXT *c)
{
    uintptr_t pc = CTX_PC(c);
    if (!is_host_elf_pc(pc)) return VIEW_LIVE;
    uintptr_t sp = UC_SP(ucv);
    const stack_t *ss = &((ucontext_t *)ucv)->uc_stack;
    bool on_alt = ss->ss_size && sp - (uintptr_t)ss->ss_sp < ss->ss_size;
    if (pe_walk_ok) {
        host_unwrap_walk w = {};
        w.pc = UC_PC(ucv); w.sp = sp; w.on_alt = on_alt;
        int e = errno;
        extern __thread sigjmp_buf *tt_unwind_guard;
        sigjmp_buf jb, *outer = tt_unwind_guard;
        volatile stop_view v = VIEW_LIVE;
        if (sigsetjmp(jb, 1) == 0) {
            tt_unwind_guard = &jb;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            _Unwind_Backtrace(host_unwrap_frame, &w);
            if (w.kued) v = show_dispatch(t, &w, c);
#ifdef __x86_64__
            else if (w.apc_f && show_apc_frame(t, w.apc_f, c)) v = VIEW_MASKED;
#endif
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_unwind_guard = outer;
        errno = e;
        if (v != VIEW_LIVE) return v;
        if (w.found) {
            CTX_PC(c) = w.guest_pc;
            if (w.guest_sp) CTX_SP(c) = w.guest_sp;
        }
    }
    if (is_host_elf_pc(CTX_PC(c))) {
        void *ws = __atomic_load_n(&t->win32_start, __ATOMIC_ACQUIRE);
        uintptr_t mpc = (ws && !is_host_elf_pc((uintptr_t)ws)) ? (uintptr_t)ws : (uintptr_t)tt_ntdll_svc_thread_start();
        if (mpc) CTX_PC(c) = mpc;
    }
    const live_stack_range stk = thread_live_stack(t);
    const uintptr_t lo = stk.lo, hi = stk.hi;
    if (lo && hi > lo && (CTX_SP(c) < lo || CTX_SP(c) >= hi))
        CTX_SP(c) = (hi - lo >= 128) ? ((hi - 64) & ~(uintptr_t)15) : lo;
    return VIEW_MASKED;
}
/* susp_ctx (just taken from the stop) becomes the program's last frame w found; for self-suspend
 * (SuspendThread(GetCurrentThread())), show an ntdll leaf frame at [w->slot] so StackWalk64 sees the caller as frame 1 */
static void pe_show(tt_thread *t, const pe_walk *w, CONTEXT *c, bool self_susp = false)
{
    if (w->pend) {   /* a SetThreadContext is still pending there: what it set */
        const pe_rec *r = &pe_recs[w->rec];
        DWORD f = c->ContextFlags;
        memcpy(c, &r->set.c, sizeof *c);
        c->ContextFlags = f;
        if (r->ymm) { memcpy(t->susp_ymmh, r->ymmh, 256); t->susp_ymm = 1; }
        t->susp_pe_slot = w->slot; t->susp_pe_ra = r->ra; t->susp_pe_rec = w->rec;
    } else {
        uintptr_t svc = self_susp && !w->sys ? (uintptr_t)tt_ntdll_svc_thread_start() : 0;
#ifdef __x86_64__
        c->Rip = svc ? svc : w->ra; c->Rsp = svc ? (uintptr_t)w->slot : w->gr[7];
        c->Rbx = w->gr[3]; c->Rsi = w->gr[4]; c->Rdi = w->gr[5]; c->Rbp = w->gr[6];
        c->R12 = w->gr[12]; c->R13 = w->gr[13]; c->R14 = w->gr[14]; c->R15 = w->gr[15];
        c->EFlags &= ~0x100u;
        c->Rcx = c->Rip; c->R11 = c->EFlags; c->Rdx = c->R8 = c->R9 = c->R10 = 0;
        for (unsigned i = 0; i < 10; i++) if (w->xmm_set >> i & 1) c->FltSave.XmmRegisters[6 + i] = w->xmm[i];
        if (w->sys) {   /* the flags survive a system call; int 0x2e leaves rcx and r11 too */
            const uintptr_t *f = w->slot - 1;
            c->R11 = c->EFlags = (DWORD)f[2];
            if (f[6]) { c->Rcx = f[4]; c->R11 = f[5]; }
        }
#else
        c->Eip = svc ? svc : w->ra; c->Esp = svc ? (uintptr_t)w->slot : w->gr[4];
        c->Ebx = w->gr[3]; c->Ebp = w->gr[5]; c->Esi = w->gr[6]; c->Edi = w->gr[7];
        c->EFlags &= ~0x100u;
        c->Ecx = 0;   /* (edx: the high half of a 64-bit result) */
#endif
        t->susp_pe_slot = w->slot; t->susp_pe_ra = w->ra; t->susp_pe_rec = w->sys ? -2 : -1;
    }
    t->susp_pe = true; t->susp_pe_pend = w->pend;
#ifndef __x86_64__
    if (w->gone && !w->pend) t->susp_pe = false;
#endif
}
/* live: the registers at the return to the program (its program counter already the return address). The call's
 * result (rax; edx:eax), the nonvolatile and the floating-point registers: those the program changed. The call's
 * scratch registers (dead after a return), the program counter and the flags: as set. The stack pointer moves by
 * what the program moved it by. Bug (i386): edx was taken as set, the 0 shown, and a 64-bit result lost its high
 * half. */
static void pe_apply(CONTEXT *live, const CONTEXT *set, const CONTEXT *shown)
{
    uintptr_t sp = CTX_SP(live);
    bool leaf = CTX_PC(live) != CTX_PC(shown);   /* self-suspend showed an ntdll leaf frame at w->slot */
#ifdef __x86_64__
    DWORD64 ret_ax = live->Rax;
#else
    DWORD ret_ax = live->Eax, ret_dx = live->Edx;
#endif
    context_merge(live, set, shown);
    bool same_pc = CTX_PC(set) == CTX_PC(shown);
    if (same_pc) {
#ifdef __x86_64__
        live->Rax = ret_ax;
#else
        live->Eax = ret_ax; live->Edx = ret_dx;
#endif
    } else {
        CTX_PC(live) = CTX_PC(set);
    }
#ifdef __x86_64__
    live->Rcx = set->Rcx; live->Rdx = set->Rdx; live->R8 = set->R8; live->R9 = set->R9; live->R10 = set->R10; live->R11 = set->R11;
#else
    live->Ecx = set->Ecx;
#endif
    live->EFlags = set->EFlags;
    if (!same_pc && (leaf || CTX_SP(set) != CTX_SP(shown)))
        CTX_SP(live) = CTX_SP(set);
    else if (CTX_SP(set) != CTX_SP(shown))
        CTX_SP(live) = sp + (CTX_SP(set) - CTX_SP(shown));
}
static bool pe_changed(const CONTEXT *set, const CONTEXT *shown)
{
    CONTEXT c = *shown;
    context_merge(&c, set, shown);
    return memcmp(&c, shown, sizeof c) != 0;
}
/* At the end of the stop (uc: where it stopped): a SetThreadContext changed the program's last frame shown; it
 * applies on the return. Bug: one record per thread: a Set inside a callback gave up one pending further out, and
 * a fiber that went on on another thread found none there (abort). apc: also without a change, a special APC runs there. true: pending */
static bool pe_arm(tt_thread *t, void *uc, bool apc)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    CONTEXT *sctx = __atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE);
    CONTEXT *sshown = __atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE);
    if (!tab || !sctx || !sshown) return false;
    const bool set = pe_changed(sctx, sshown) || (t->susp_ymm & 2);
    if (!set && !(apc && !t->susp_pe_pend)) return t->susp_pe_pend;   /* a round trip: nothing to do */
    uintptr_t *slot = t->susp_pe_slot;
    if (t->susp_pe_pend) {   /* still pending there: the context set is replaced (it applies against the first view) */
        pe_rec *r = &tab[t->susp_pe_rec];
        uint32_t v = __atomic_load_n(&r->state, __ATOMIC_ACQUIRE);
        if ((v & 3) == 2 && r->slot == slot && pe_rec_take(r, v, 1)) {
            memcpy(&r->set.c, sctx, sizeof r->set.c);
            if (t->susp_ymm & 2) { memcpy(r->ymmh, t->susp_ymmh, 256); r->ymm = 1; }
            __atomic_store_n(&r->state, (v & ~3u) | 2, __ATOMIC_RELEASE);
            tt_pe_new = 1;
        }
        return true;
    }
    uint32_t gen;
    pe_rec *r;
    if (t->susp_pe_resv) { r = &tab[t->susp_pe_resv - 1]; gen = __atomic_load_n(&r->state, __ATOMIC_ACQUIRE); t->susp_pe_resv = 0; }
    else r = pe_rec_claim(t, slot, UC_SP(uc), &gen, !set);
    if (!r && !set) return false;
    if (!r) {
        static const char msg[] = "SetThreadContext: pending return table full, dropping context change\n";
        susp_fatal_log(msg, sizeof msg - 1);
        return false;
    }
    r->slot = slot; r->at = pe_at(t, slot, sshown); r->ra = t->susp_pe_ra; r->orig_slot = tt_real_return(*slot, (uintptr_t)slot);
    memcpy(&r->shown.c, sshown, sizeof r->shown.c);
    memcpy(&r->set.c, sctx, sizeof r->set.c);
    r->ymm = t->susp_ymm & 2 ? 1 : 0;
    if (r->ymm) memcpy(r->ymmh, t->susp_ymmh, 256);
    /* (behind a pending overflow: the return raises that one with the new context, seh.cpp) */
    if (*slot == tt_stack_overflow_magic() && t->so_slot == (void **)slot) t->so_ret = (void *)tt_pe_ret_tramp;
    else *slot = (uintptr_t)tt_pe_ret_tramp;
    __atomic_store_n(&r->state, (gen & ~3u) | 2, __ATOMIC_RELEASE);
    tt_pe_new = 1;
    return true;
}
#ifdef __x86_64__
/* what tt_pe_ret_tramp, read at slot, stands for */
extern "C" uintptr_t tt_pe_real_return(uintptr_t slot)
{
    int i = pe_rec_at((const uintptr_t *)slot);
    return i < 0 ? (uintptr_t)tt_pe_ret_tramp : pe_recs[i].ra;
}
/* The context pending at the return of the call this thread is in, which will not come: into *c (ymmh: *ymm). The slot; 0: none */
extern "C" uintptr_t tt_pe_take(CONTEXT *c, uint8_t *ymmh, bool *ymm)
{
    tt_pe_new = 0;
    pe_walk w = {};
    w.started = true;
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    if (sigsetjmp(jb, 0) == 0) {
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        _Unwind_Backtrace(pe_frame, &w);
    }   /* (the mask: seh.cpp host_raise_caller) */
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    int i = w.pend ? pe_rec_at(w.slot) : -1;
    if (i < 0) return 0;
    pe_rec *r = &pe_recs[i];
    uint32_t v = __atomic_load_n(&r->state, __ATOMIC_ACQUIRE);
    /* (the view stands for a thread inside the call: with its program counter left as shown, the call goes on. Bug: it ended there) */
    if (CTX_PC(&r->set.c) == CTX_PC(&r->shown.c)) return 0;
    if (!pe_rec_take(r, v, 1)) return 0;
    *w.slot = r->orig_slot;   /* restore return address before memcpy so a concurrent stop unwinds cleanly */
    memcpy(c, &r->set.c, sizeof *c);
    if ((*ymm = r->ymm)) memcpy(ymmh, r->ymmh, 256);
    const uintptr_t at = r->at;
    __atomic_store_n(&r->state, v & ~3u, __ATOMIC_RELEASE);
    return at;
}
#endif
/* ---- special APCs (QueueUserAPC2 with QUEUE_USER_APC_FLAGS_SPECIAL_USER_APC) ----
 * The routine runs at once in a thread that computes, and when it is over in one that waits (recorded on Win11 26100, q1440.special.special.*,
 * sweep383). The sender signals the thread (tt_special_apc_lead). In the program's code the handler sends it to tt_apc_code; in a call of the
 * runtime, which may hold locks, the return to the program gets the trampoline above, and tt_pe_ret_apply does the same there. */
bool tt_apc_late;   /* a thread could not be led there: tt_special_apc_tick */
#ifdef __x86_64__
struct apc_frame { uint64_t rip, cs, flags, rsp, ss, ax, cx, dx, bx, bp, si, di, r[8], pad[4]; uint8_t x[2752]; };   /* the first five: iretq's */
static_assert(offsetof(apc_frame, x) == 192 && sizeof(apc_frame) == 2944, "in tt_apc_code");
static __thread struct { uint64_t rip, rsp, flags; } apc_from;   /* where the handler took the thread from, until tt_apc_run reads it */
/* Entered with the program's registers but rip, rsp and the flags; the stack pointer is the same from tt_apc_again to the end, so that the
 * handler can send the thread back there when another one comes after the look at the list. (The vector registers up to AVX-512, 0xE7) */
__asm__(".pushsection .text\n.type tt_apc_code,@function\n"
        "    .cfi_startproc\n    .cfi_undefined %rip\n    nop\n"
        ".globl tt_apc_code, tt_apc_again, tt_apc_look, tt_apc_end\n.hidden tt_apc_code, tt_apc_again, tt_apc_look, tt_apc_end\n"
        "tt_apc_code:\n"
        "    leaq -2944(%rsp), %rsp\n"
        "    movq %rax, 40(%rsp)\n    movq %rcx, 48(%rsp)\n    movq %rdx, 56(%rsp)\n    movq %rbx, 64(%rsp)\n    movq %rbp, 72(%rsp)\n    movq %rsi, 80(%rsp)\n    movq %rdi, 88(%rsp)\n"
        "    movq %r8, 96(%rsp)\n    movq %r9, 104(%rsp)\n    movq %r10, 112(%rsp)\n    movq %r11, 120(%rsp)\n    movq %r12, 128(%rsp)\n    movq %r13, 136(%rsp)\n    movq %r14, 144(%rsp)\n    movq %r15, 152(%rsp)\n"
        "    xorl %eax, %eax\n    movq %rax, (%rsp)\n"
        ".irp o,0,8,16,24,32,40,48,56\n    movq %rax, 192+512+\\o(%rsp)\n.endr\n"   /* (XSAVE's header) */
        "    xorl %edx, %edx\n    movl $0xE7, %eax\n    xsave64 192(%rsp)\n"
        "tt_apc_again:\n"
        "    emms\n"   /* (room for the runtime's x87 code) */
        "    movq %rsp, %rdi\n    call tt_apc_run\n"
        "tt_apc_look:\n"
        "    cmpq $0, (%rax)\n    jne tt_apc_again\n"
        "    xorl %edx, %edx\n    movl $0xE7, %eax\n    xrstor64 192(%rsp)\n"
        "    movq 40(%rsp), %rax\n    movq 48(%rsp), %rcx\n    movq 56(%rsp), %rdx\n    movq 64(%rsp), %rbx\n    movq 72(%rsp), %rbp\n    movq 80(%rsp), %rsi\n    movq 88(%rsp), %rdi\n"
        "    movq 96(%rsp), %r8\n    movq 104(%rsp), %r9\n    movq 112(%rsp), %r10\n    movq 120(%rsp), %r11\n    movq 128(%rsp), %r12\n    movq 136(%rsp), %r13\n    movq 144(%rsp), %r14\n    movq 152(%rsp), %r15\n"
        "    iretq\n"
        "tt_apc_end:\n    .cfi_endproc\n.size tt_apc_code,.-tt_apc_code\n.popsection\n");
extern void tt_special_apcs_at(CONTEXT *c);   /* seh.cpp */
/* the APCs, seen by walks as interruptions of the program at f; the list, for the last look */
extern "C" __attribute__((visibility("hidden"), used)) void *tt_apc_run(apc_frame *f)
{
    if (!f->rip) {
        f->rip = apc_from.rip; f->rsp = apc_from.rsp; f->flags = apc_from.flags & ~0x4000ull;   /* (NT: iretq would fault) */
        __asm__("movl %%cs, %k0\n    movl %%ss, %k1" : "=r"(f->cs), "=r"(f->ss));
    }
    alignas(16) CONTEXT c;
    memset(&c, 0, sizeof c);
    c.ContextFlags = CONTEXT_FULL; c.SegCs = (WORD)f->cs; c.SegSs = (WORD)f->ss; c.EFlags = (DWORD)f->flags;
    c.Rip = f->rip; c.Rsp = f->rsp; c.Rax = f->ax; c.Rcx = f->cx; c.Rdx = f->dx; c.Rbx = f->bx; c.Rbp = f->bp; c.Rsi = f->si; c.Rdi = f->di;
    memcpy(&c.R8, f->r, sizeof f->r);
    memcpy(&c.FltSave, f->x, sizeof c.FltSave); c.MxCsr = c.FltSave.MxCsr;
    tt_special_apcs_at(&c);
    return &tt_current()->special_apcs;   /* (a routine that switches fibers may come back on another thread) */
}
static bool show_apc_frame(tt_thread *t, uintptr_t apc_f, CONTEXT *c)
{
    struct apc_hdr { uint64_t rip, cs, flags, rsp, ss, ax, cx, dx, bx, bp, si, di, r[8]; };
    apc_hdr h;
    if (!tt_peek_copy(&h, (const void *)apc_f, sizeof h)) return false;
    if (!h.rip) { h.rip = apc_from.rip; h.rsp = apc_from.rsp; h.flags = apc_from.flags; }
    if (!h.rip || is_host_elf_pc((uintptr_t)h.rip)) return false;
    c->Rip = h.rip; c->Rsp = h.rsp; c->EFlags = (DWORD)(h.flags & ~0x4000ull);
    c->Rax = h.ax; c->Rcx = h.cx; c->Rdx = h.dx; c->Rbx = h.bx; c->Rbp = h.bp; c->Rsi = h.si; c->Rdi = h.di;
    memcpy(&c->R8, h.r, sizeof h.r);
    if (tt_peek_copy(&c->FltSave, (const uint8_t *)apc_f + offsetof(apc_frame, x), sizeof c->FltSave))
        c->MxCsr = c->FltSave.MxCsr;
    uint64_t xbv = 0;
    if (tt_peek_copy(&xbv, (const uint8_t *)apc_f + offsetof(apc_frame, x) + 512, sizeof xbv) && (xbv & 4) &&
        tt_peek_copy(t->susp_ymmh, (const uint8_t *)apc_f + offsetof(apc_frame, x) + 576, 256))
        t->susp_ymm = 1;
    return true;
}
/* From a signal handler that returns to uc: into the APC, when that is the program's code. true: it runs */
static bool apc_place(tt_thread *t, void *ucv)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    const uintptr_t pc = (uintptr_t)g[REG_RIP], sp = (uintptr_t)g[REG_RSP];
    if (tt_special_apc_busy(sp)) return false;   /* one after the other */
    const stack_t *ss = &((ucontext_t *)ucv)->uc_stack;
    if (tt_nosuspend || (ss->ss_size && sp - (uintptr_t)ss->ss_sp < ss->ss_size) || !is_program_code_addr(pc)) return false;
    if (sp > *(uintptr_t *)(t->teb + TEB_StackBase) || sp < *(uintptr_t *)(t->teb + TEB_StackLimit)) return false;   /* (no stack pointer now) */
    apc_from.rip = pc; apc_from.rsp = sp; apc_from.flags = (uint64_t)g[REG_EFL];
    g[REG_RIP] = (greg_t)(uintptr_t)tt_apc_code;
    g[REG_RSP] = (greg_t)((sp - 128) & ~(uintptr_t)63);
    g[REG_EFL] &= ~(greg_t)0x500;   /* DF and TF */
    return true;
}
/* the processor has XSAVE, and its parts up to AVX-512 lie within apc_frame.x */
static bool xsave_fits(void)
{
    unsigned a, b, c, d;
    __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (!(c >> 27 & 1)) return false;   /* OSXSAVE */
    for (unsigned i = 2; i < 8; i++) {
        if (!(0xE4 >> i & 1)) continue;
        __asm__("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(0xD), "c"(i));
        if (a && b + a > sizeof(apc_frame::x)) return false;
    }
    return true;
}
#endif
/* From the fault handlers (seh.cpp, seh32.cpp): the ud2 of tt_pe_ret_tramp, reached by the return to the program.
 * The pending context goes into the signal frame. false: none is pending for this return. */
extern "C" bool tt_pe_ret_apply(void *uc)
{
    pe_rec *tab = __atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE);
    if (!tab) return false;
    uintptr_t sp = UC_SP(uc);
    tt_thread *t = tt_thread_has_teb() ? tt_current() : NULL;
    const live_stack_range stk = thread_live_stack(t);
    uintptr_t lo = stk.lo ? stk.lo : sp - sizeof(void *);
    int best = -1;
    uint32_t bv = 0;
    for (int i = 0; i < PE_ALL; i++) {
        uint32_t v = __atomic_load_n(&tab[i].state, __ATOMIC_ACQUIRE);
        uintptr_t s = (uintptr_t)tab[i].slot;
        if ((v & 3) != 2) continue;
#ifdef __x86_64__
        if (tab[i].at + 8 != sp) continue;
#else
        /* host-stack syscall return (slot != at): exact match at + 4 == sp; guest-stack "ret N": nearest below sp */
        if (s != tab[i].at) {
            if (tab[i].at + 4 != sp) continue;
        } else {
            if (s < lo || s + 4 > sp || sp - (s + 4) > 0xFFFF) continue;
        }
        if (best >= 0 && (tab[i].at < tab[best].at || (tab[i].at == tab[best].at && s == tab[i].at))) continue;
#endif
        size_t held = 0;
        if (!tt_peek_word((const size_t *)s, &held)) continue;   /* (a stack overflow raised at this return took the slot: kernel32.cpp) */
        if (held != (uintptr_t)tt_pe_ret_tramp && (!held || held != tt_stack_overflow_magic())) continue;
        best = i; bv = v;
    }
    if (best < 0 || !pe_rec_take(&tab[best], bv, 1)) return false;
    pe_rec *r = &tab[best];
    CONTEXT live;
    tt_ucontext_to_context(uc, &live);
    CTX_PC(&live) = r->ra;
    pe_apply(&live, &r->set.c, &r->shown.c);
    uintptr_t *orig_slot_ptr = r->slot;
    uintptr_t orig_slot_val = r->orig_slot;
    uintptr_t orig_at = r->at;
    alignas(16) uint8_t ymmh[256];
    bool ymm = r->ymm;
    if (ymm) memcpy(ymmh, r->ymmh, 256);
    __atomic_store_n(&r->state, bv & ~3u, __ATOMIC_RELEASE);
    /* If SetThreadContext moved SP down within the same stack to or below slot (e.g. pushing a synthetic call
     * frame on i386), restore the word that lived at *slot before pe_arm planted tt_pe_ret_tramp (guest stack only). */
    if (orig_slot_ptr && (uintptr_t)orig_slot_ptr == orig_at && CTX_SP(&live) >= lo && CTX_SP(&live) <= (uintptr_t)orig_slot_ptr && (uintptr_t)orig_slot_ptr < sp)
        *orig_slot_ptr = orig_slot_val;
    tt_context_to_ucontext(&live, uc);
    if (uint8_t *y = ymm ? tt_uc_ymmh(uc, true) : NULL) memcpy(y, ymmh, 256);
    { extern void tt_syscall_pc_set(uintptr_t pc); tt_syscall_pc_set(UC_PC(uc)); }
#ifdef __x86_64__
    if (t && t->special_apcs && !apc_place(t, uc)) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);
#endif
    return true;
}
/* tt_thread.susp_in: 0 running; 1 stopped in the handler, susp_ctx saved; 5 the same, holding locks of an interrupted
 * call (tt_unwind_locks); 2 saw the request inside a no-suspend
 * region and stops when it leaves it; 3 busy inside libc, signal again; 4 counted as stopped while it waits
 * inside a region holding more than what it waits for (it stops itself when it comes out) */
extern bool tt_signal_foreign(int sig, siginfo_t *si, void *ucv);   /* syscall.cpp: a host handler took a delivery from outside */
/* Normal-context teardown trampoline for threads declared terminated while inside a no-suspend region
 * (tt_thread_terminated_at_exit): never run tt_thread_teardown (locks/free) inside SIG_SUSPEND. */
static __thread void *term_deferred_stk;
enum : size_t { TERM_STK = 65536 };
/* What a thread that ends in the middle of a call of the runtime still has to do. Windows' own locks go with the call or
 * stay behind for good; ours protect objects that Windows does not lock (a hash, a document), so they are given back.
 * Only their owner can unlock them: a thread that TerminateThread or ExitProcess stopped does it itself, on a stack of its
 * own (susp_in 5, term_release). tt_thread.term_deferred: 0 none; 1 end and take yourself apart (tt_thread_terminated_at_exit);
 * 2 give the locks back and stop again; 3 as 1, accepted.
 * A call that holds the lock of a tt::CallEntry (cryptography, storage, text layouts) goes on to its end instead, as a
 * no-suspend region does: stopped halfway it would leave a half changed object to its next user, or a lock inside
 * OpenSSL, which nobody could give back. The program's code must not run any more: such a thread ends where the call
 * would run it (tt::CallOut), and where it would wait for another lock. The innermost entry decides: a call that still
 * waits for its lock, and the calls that may run the program without a CallOut, end where they stopped. */
__thread bool tt_unwind_ending;
void tt_unwind_locks_end(void)
{
    if (!tt_unwind_locks.n) return;
    /* (no stop between an entry and its lock: nobody would drop the rest) */
    sigset_t m, old; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
    pthread_sigmask(SIG_BLOCK, &m, &old);
    tt_unwind_ending = true;
    while (tt_unwind_locks.n) {
        const tt_unwind_lock &l = tt_unwind_locks.e[--tt_unwind_locks.n];
        l.drop(l.obj);
    }
    tt_unwind_ending = false;
    pthread_sigmask(SIG_SETMASK, &old, NULL);
}
WINAPI void tt_unwind_list_full(void)
{
    static bool said;
    if (!__atomic_exchange_n(&said, true, __ATOMIC_RELAXED))
        fprintf(stderr, "titania: more than %zu nested locks: one stays held if its call is left by an exception\n", sizeof tt_unwind_locks.e / sizeof *tt_unwind_locks.e);
}
static bool in_call_lock(void) { return tt_unwind_locks.n && (tt_unwind_locks.e[tt_unwind_locks.n - 1].frame & 3) == 1; }   /* (3: in a tt::CallOut) */
extern __thread uint32_t *tt_srw_writer;   /* sync.cpp: the thread waits for a SRW lock as a writer; where its stop counts, NULL: no such wait */
extern __thread uint32_t *tt_srw_writer_lock;   /* sync.cpp: SRWLOCK futex word matching tt_srw_writer */
static void __attribute__((noreturn)) term_deferred_entry(void)
{
    /* Block SIG_SUSPEND first (SIB-SIGFENCE-3) before clearing region/wait TLS state so no queued
     * SIG_SUSPEND or lock unlock inside tt_thread_teardown can re-enter suspend_handler mid-cleanup. */
    sigset_t m; sigemptyset(&m); sigaddset(&m, SIG_SUSPEND);
    pthread_sigmask(SIG_BLOCK, &m, NULL);
    uintptr_t bf = tt_blocked_futex;
    tt_nosuspend = tt_ns_blocked = tt_suspend_pending = 0;
    tt_blocked_futex = 0;
    if (bf) wake_blocked_futex(bf);
    tt_srw_writer = NULL;
    tt_srw_writer_lock = NULL;
    tt_unwind_guard = NULL;
    extern __thread uint32_t *tt_cond_wait_word;
    extern __thread bool tt_look_in_wait;
    extern uint32_t tt_look_waiters;
    if (uint32_t *cw = tt_cond_wait_word) { tt_cond_wait_word = NULL; __atomic_sub_fetch(cw, 1u, __ATOMIC_SEQ_CST); }
    if (tt_look_in_wait) { tt_look_in_wait = false; __atomic_sub_fetch(&tt_look_waiters, 1u, __ATOMIC_SEQ_CST); }
    if (void *s = term_deferred_stk) { term_deferred_stk = NULL; tt_vm_hide_range(s, TERM_STK); }
    tt_thread *t = tt_current();
    tt_unwind_locks_end();
    tt_win_stack_of(t)->idle = false;   /* (this may run on it) */
    __atomic_store_n(&t->susp_in, 1, __ATOMIC_SEQ_CST);
    extern void tt_susp_in_wake(tt_thread *t);
    tt_susp_in_wake(t);
    for (;;) {
        uint32_t v = __atomic_exchange_n(&t->term_deferred, 0, __ATOMIC_SEQ_CST);
        if (v) futex_op(&t->term_deferred, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        if (v & 1) {
            extern void tt_thread_teardown(tt_thread *t);
            tt_thread_teardown(t);
            rundown_terminated(t);
            tt_apc_drain_free(t);
        }
        uint32_t r = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
        __atomic_store_n(&t->susp_ack, r, __ATOMIC_RELEASE);
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        futex_op(&t->susp_req, FUTEX_WAIT_PRIVATE, (int)r, NULL);
    }
}
/* the YMM upper halves where it stopped, with its context (susp_ctx_lock) */
static void susp_ymm_take(tt_thread *t, void *ucv)
{
    const uint8_t *y = tt_uc_ymmh(ucv, false);
    if (y) memcpy(t->susp_ymmh, y, 256);
    t->susp_ymm = y ? 1 : 0;
}
#if !TT_64
[[gnu::noinline, gnu::noipa]] static void save_x64_ext_regs(uint64_t *out)
{
    __asm__ __volatile__(
        "push %%cs\n\t"
        "call 1f\n\t"
        "1: addl $(2f - 1b), (%%esp)\n\t"
        "pushl $0x33\n\t"
        "call 3f\n\t"
        "3: addl $(4f - 3b), (%%esp)\n\t"
        "lret\n\t"
        "4:\n\t"
        ".byte 0x89, 0xc0\n\t"             /* mov %eax, %eax */
        ".byte 0x4c, 0x89, 0x00\n\t"       /* mov %r8,  0x00(%rax) */
        ".byte 0x4c, 0x89, 0x48, 0x08\n\t" /* mov %r9,  0x08(%rax) */
        ".byte 0x4c, 0x89, 0x50, 0x10\n\t" /* mov %r10, 0x10(%rax) */
        ".byte 0x4c, 0x89, 0x58, 0x18\n\t" /* mov %r11, 0x18(%rax) */
        ".byte 0x4c, 0x89, 0x60, 0x20\n\t" /* mov %r12, 0x20(%rax) */
        ".byte 0x4c, 0x89, 0x68, 0x28\n\t" /* mov %r13, 0x28(%rax) */
        ".byte 0x4c, 0x89, 0x70, 0x30\n\t" /* mov %r14, 0x30(%rax) */
        ".byte 0x4c, 0x89, 0x78, 0x38\n\t" /* mov %r15, 0x38(%rax) */
        ".byte 0xcb\n\t"                   /* lret -> 2f */
        "2:\n\t"
        : : "a"(out) : "memory", "cc");
}
[[gnu::noinline, gnu::noipa]] static void restore_x64_ext_regs(const uint64_t *in)
{
    __asm__ __volatile__(
        "push %%cs\n\t"
        "call 1f\n\t"
        "1: addl $(2f - 1b), (%%esp)\n\t"
        "pushl $0x33\n\t"
        "call 3f\n\t"
        "3: addl $(4f - 3b), (%%esp)\n\t"
        "lret\n\t"
        "4:\n\t"
        ".byte 0x89, 0xc0\n\t"             /* mov %eax, %eax */
        ".byte 0x4c, 0x8b, 0x00\n\t"       /* mov 0x00(%rax), %r8  */
        ".byte 0x4c, 0x8b, 0x48, 0x08\n\t" /* mov 0x08(%rax), %r9  */
        ".byte 0x4c, 0x8b, 0x50, 0x10\n\t" /* mov 0x10(%rax), %r10 */
        ".byte 0x4c, 0x8b, 0x58, 0x18\n\t" /* mov 0x18(%rax), %r11 */
        ".byte 0x4c, 0x8b, 0x60, 0x20\n\t" /* mov 0x20(%rax), %r12 */
        ".byte 0x4c, 0x8b, 0x68, 0x28\n\t" /* mov 0x28(%rax), %r13 */
        ".byte 0x4c, 0x8b, 0x70, 0x30\n\t" /* mov 0x30(%rax), %r14 */
        ".byte 0x4c, 0x8b, 0x78, 0x38\n\t" /* mov 0x38(%rax), %r15 */
        ".byte 0xcb\n\t"                   /* lret -> 2f */
        "2:\n\t"
        : : "a"(in) : "memory", "cc");
}
#endif
/* a fault of a thread that counts as ended (its call goes on to the end): no handler of the program runs */
void tt_term_fault(void) { if (__atomic_load_n(&tt_current()->term_deferred, __ATOMIC_RELAXED)) term_deferred_entry(); }
/* Is the thread, stopped here, in a call that finishes first (tt::CallLock), without a handler of the program (for a fault
 * in that call) in between? pw: the program's last frame. NULL: its code was stopped, or no unwind table led there
 * (OpenSSL's i386 assembly has none): then a return address into the program on the stack below the call's frame tells. */
static bool in_finishing_call(void *ucv, const pe_walk *pw)
{
    if (!in_call_lock()) return false;
    uintptr_t sp = UC_SP(ucv), f = tt_unwind_locks.e[tt_unwind_locks.n - 1].frame & ~(uintptr_t)3;
    if (f < sp) return false;
    if (pw) return f < (uintptr_t)pw->slot;
    if (!is_host_elf_pc(UC_PC(ucv)) || f - sp > 65536) return false;
    extern __thread sigjmp_buf *tt_unwind_guard;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    volatile bool program = true;
    if (sigsetjmp(jb, 1) == 0) {
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        const uintptr_t *p = (const uintptr_t *)((sp + sizeof *p - 1) & ~(sizeof *p - 1));
        while ((uintptr_t)p < f && !(*p > 0xFFFF && is_program_code_addr(*p) && tt::call_before((const uint8_t *)*p))) p++;
        program = (uintptr_t)p < f;
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    return !program;
}
extern __thread uint32_t tt_stops;   /* sync.cpp */
/* the calling thread goes on after a stop (susp_in says so already): a wait it is in looks at its objects, sync.cpp wake_locked passed over it */
static void stop_over(tt_thread *t)
{
    __atomic_add_fetch(&tt_stops, 1, __ATOMIC_SEQ_CST);
    __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_SEQ_CST);
}
/* stopped, and told to end or to give back its locks (term_deferred): true, the handler returns */
static bool term_take(tt_thread *t, void *ucv, const pe_walk *pw)
{
    uint32_t v = __atomic_load_n(&t->term_deferred, __ATOMIC_SEQ_CST);
    if (!v || (v == 1 && !__atomic_compare_exchange_n(&t->term_deferred, &v, 3, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST))) return false;
    __atomic_store_n(&t->susp_in, 2, __ATOMIC_SEQ_CST);
    __atomic_store_n(&t->susp_ack, __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
    futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
    if (in_finishing_call(ucv, pw)) { stop_over(t); tt_suspend_pending = 1; return true; }   /* on to its end (tt::CallEntry) */
    if (tt_srw_writer) { __atomic_add_fetch(tt_srw_writer, 1u, __ATOMIC_SEQ_CST); tt_srw_writer = NULL; tt_srw_writer_lock = NULL; }   /* for good: suspend_handler takes only its own back */
    /* out of SIG_SUSPEND to normal context before anything is taken apart */
    ucontext_t *uc = (ucontext_t *)ucv;
    sigaddset(&uc->uc_sigmask, SIG_SUSPEND);
    tt_nosuspend = tt_ns_blocked = tt_suspend_pending = 0;
    tt_blocked_futex = 0;
    { extern void tt_syscall_context_moved(uintptr_t old_pc, uintptr_t new_pc); tt_syscall_context_moved(UC_PC(ucv), (uintptr_t)term_deferred_entry); }
    uintptr_t safe_top = 0;
    /* (a stack of its own before the system-call stack: that one may hold the wait blocks of the call it was stopped in) */
    void *stk = mmap(NULL, TERM_STK, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (stk != MAP_FAILED) { term_deferred_stk = stk; safe_top = (uintptr_t)stk + TERM_STK; }
    uintptr_t slo = 0, stop = 0;
    if (!safe_top && tt_syscall_stack_bounds(&slo, &stop) && stop - slo >= 0x8000u)
        safe_top = stop;
#ifdef __x86_64__
    uintptr_t sp = safe_top ? (((safe_top - 16u) & ~(uintptr_t)15u) - 8u) : (((UC_SP(ucv) - 128u) & ~(uintptr_t)15u) - 8u);
    if (safe_top) *(uintptr_t *)sp = 0;
    else if (tt_touch_write_byte((void *)sp) && tt_touch_write_byte((char *)sp + sizeof(uintptr_t) - 1)) *(uintptr_t *)sp = 0;
    uc->uc_mcontext.gregs[REG_RSP] = (greg_t)sp;
    uc->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)term_deferred_entry;
    tt_ucontext_force_cs64(ucv);
#else
    uintptr_t sp = safe_top ? (((safe_top - 16u) & ~(uintptr_t)15u) - 4u) : (((UC_SP(ucv) - 16u) & ~(uintptr_t)15u) - 4u);
    if (safe_top) *(uintptr_t *)sp = 0;
    else if (tt_touch_write_byte((void *)sp) && tt_touch_write_byte((char *)sp + sizeof(uintptr_t) - 1)) *(uintptr_t *)sp = 0;
    uc->uc_mcontext.gregs[REG_ESP] = (greg_t)sp;
    uc->uc_mcontext.gregs[REG_EIP] = (greg_t)(uintptr_t)term_deferred_entry;
#endif
    uc->uc_mcontext.gregs[REG_EFL] &= ~(greg_t)0x500;   /* clear DF and TF for SysV ABI entry */
    return true;
}
/* If suspend_at_return planted tt_susp_ret_tramp on a libc call's return slot and the thread is now
 * stopping inside that call anyway (e.g. futex wait in free()), restore the real return address before
 * pe_find so _Unwind_Backtrace walks past it instead of stopping at tt_susp_ret_tramp's undefined RIP (SAV-7). */
static bool susp_ret_disarm(void *ucv)
{
    if (!susp_ret_slot) return false;
    const uintptr_t sp = UC_SP(ucv);
    const stack_t *ss = &((ucontext_t *)ucv)->uc_stack;
    if (ss->ss_size && sp - (uintptr_t)ss->ss_sp < ss->ss_size) return false;
    uintptr_t *slot = susp_ret_slot;
    const uintptr_t s = (uintptr_t)slot;
    if (s < sp || s - sp > (64u << 20) || (s & (sizeof(void *) - 1))) return false;
    volatile bool restored = false;
    sigjmp_buf jb, *outer = tt_unwind_guard;
    if (sigsetjmp(jb, 1) == 0) {
        tt_unwind_guard = &jb;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (*slot == (uintptr_t)tt_susp_ret_tramp) {
            *slot = susp_ret_addr;
            susp_ret_slot = NULL;
            susp_ret_addr = 0;
            restored = true;
        }
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_unwind_guard = outer;
    return restored;
}
[[gnu::noinline, gnu::noipa]] static void suspend_handler(int sig, siginfo_t *si, void *ucv)
{
#if !TT_64
    /* Linux compat syscalls inside suspend_handler zero %r8-%r15; preserve them when interrupting 64-bit Heaven's Gate code. */
    struct X64RegsGuard {
        uint64_t r[8];
        bool active;
        X64RegsGuard(void *u) : active((((ucontext_t *)u)->uc_mcontext.gregs[REG_CS] & 0xFFFF) == 0x33) {
            if (active) save_x64_ext_regs(r);
        }
        ~X64RegsGuard() { if (active) restore_x64_ext_regs(r); }
    } x64_guard(ucv);
#endif
#if TT_64
    tt_sig_teb(ucv);
#endif
    tt::KeepErrno keep_errno;
    if (si && tt_signal_foreign(sig, si, ucv)) return;
    if (!tt_thread_has_teb()) return;   /* not a Titania thread */
    tt_thread *t = tt_current();
    bool self_susp = si && si->si_code == SI_QUEUE && si->si_value.sival_int == SUSP_SELF;
    bool force = self_susp || (si && si->si_code == SI_QUEUE && si->si_value.sival_int == SUSP_FORCE);
    if (!self_susp)
        __atomic_and_fetch(&t->susp_sig_pending, ~(force ? 2u : 1u), __ATOMIC_SEQ_CST);
    if (!self_susp && !susp_ret_probing &&
        __atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) <= 0 &&
        !__atomic_load_n(&t->term_deferred, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&t->special_apcs, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&t->susp_dirty, __ATOMIC_ACQUIRE) &&
        !__atomic_load_n(&t->susp_seen, __ATOMIC_ACQUIRE)) {
        uint32_t in = __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE);
        if (in == 2 || in == 3 || in == 4)
            __atomic_compare_exchange_n(&t->susp_in, &in, 0u, false, __ATOMIC_RELEASE, __ATOMIC_RELAXED);
        return;
    }
    if (tt_syscall_eos_sigsys_active()) {
        /* x64 EOS installs fault/SIGSYS handlers with Proton's sa_mask (SIG_SUSPEND unmasked): busy-retry on ALTSTACK to avoid suspending inside their entry windows. */
        if (tt_sig_top *top = tt_sig_top_of(ucv);
            top && UC_SP(ucv) - (uintptr_t)((ucontext_t *)ucv)->uc_stack.ss_sp < TT_SIG_STACK_SIZE) {
            __atomic_add_fetch(&susp_busy_answers, 1, __ATOMIC_RELAXED);
            __atomic_store_n(&t->susp_in, 3, __ATOMIC_RELEASE);
            futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
            if (t->special_apcs) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);
            return;
        }
    }
#ifdef __x86_64__
    if (UC_PC(ucv) == (uintptr_t)tt_apc_code) {   /* on its way into a special APC, nothing done yet: back in the program, and led there again below */
        greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
        g[REG_RIP] = (greg_t)apc_from.rip; g[REG_RSP] = (greg_t)apc_from.rsp; g[REG_EFL] = (greg_t)apc_from.flags;
    }
#endif
    if (tt_nosuspend > 0) {
        /* Waiting in the kernel for the one region lock it has asked for (a contended mutex, a namespace file's
         * flock, the atom lock): it holds nothing and stops right here. Anywhere else in a region it stops when
         * it leaves it. */
        if (!(tt_ns_blocked && tt_nosuspend == 1 && in_waiting_syscall(ucv))) {
            tt_suspend_pending = 1;
            pe_walk pw;   /* (not walked when the view is kept anyway; a racy read, rechecked below) */
            bool pe = !__atomic_load_n(&t->susp_dirty, __ATOMIC_RELAXED) && !__atomic_load_n(&t->susp_seen, __ATOMIC_RELAXED) && pe_find(t, ucv, &pw);
            susp_ctx_lock(t);
            CONTEXT *sctx = __atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE);
            CONTEXT *sshown = __atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE);
            if (sctx && !t->susp_dirty && !t->susp_seen) {   /* what GetThreadContext shows if it never gets out */
                tt_ucontext_to_context(ucv, sctx);
                susp_ymm_take(t, ucv);
                bool at_so = so_show_return(t, ucv);
                t->susp_pe = false;
                if (pe && sshown) pe_show(t, &pw, sctx);
                else if (!at_so && sshown) mask_host_context(t, ucv, sctx);
                if (sshown) { memcpy(sshown, sctx, sizeof *sshown); t->susp_rgn = true; }
            }
            susp_ctx_unlock(t);
            __atomic_store_n(&t->susp_in, tt_ns_blocked ? 4 : 2, __ATOMIC_RELEASE);
            if (tt_ns_blocked)   /* runs none of the program's code before it stops itself; the suspender may hold what it waits for */
                __atomic_store_n(&t->susp_ack, __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE), __ATOMIC_RELEASE);
            futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
            return;
        }
    } else if (!force && (pc_no_stop(ucv) || ldso_lock_held(t->tid))) {
        /* (holding a dynamic-linker lock, the return from a libc call is no place to stop: the constructor that made
         * the call goes on under the lock. The return from the dlopen is.) */
        bool dl = nldso_locks && ldso_lock_held(t->tid);
        suspend_at_return(ucv, dl);
        __atomic_store_n(&t->susp_dl, dl, __ATOMIC_RELAXED);
        __atomic_add_fetch(&susp_busy_answers, 1, __ATOMIC_RELAXED);
        __atomic_store_n(&t->susp_in, 3, __ATOMIC_RELEASE);
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        if (t->special_apcs) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);
        return;
    }
    /* stopped asleep for a count lock: not counted meanwhile, as TerminateThread may leave it here for good */
    struct count_lock_out {
        uint32_t *l;
        count_lock_out() : l(tt_nosuspend == 1 && tt_ns_blocked ? tt_count_lock_wait : NULL) {
            if (l) {
                uint32_t v = __atomic_sub_fetch(l, 2u, __ATOMIC_SEQ_CST);
                if (!tt_blocked_futex && !(v & 1u) && v != 0)
                    syscall(SYS_futex, l, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
            }
        }
        ~count_lock_out() { if (l && tt_nosuspend == 1) __atomic_add_fetch(l, 2u, __ATOMIC_SEQ_CST); }   /* (0: it ends, term_deferred) */
    } count_out;
    /* WT-2b: stopped asleep in tt_cond_clockwait/tt_cond_wait_look: drop waiter counts while stopped so TerminateThread or SuspendThread leaves no stale wake */
    extern __thread uint32_t *tt_cond_wait_word;
    extern __thread bool tt_look_in_wait;
    extern uint32_t tt_look_waiters;
    struct cond_waiter_out {
        uint32_t *w;
        bool look;
        cond_waiter_out() : w(tt_cond_wait_word), look(tt_look_in_wait) {
            if (w) { tt_cond_wait_word = NULL; __atomic_sub_fetch(w, 1u, __ATOMIC_SEQ_CST); }
            if (look) { tt_look_in_wait = false; __atomic_sub_fetch(&tt_look_waiters, 1u, __ATOMIC_SEQ_CST); }
        }
        ~cond_waiter_out() {
            if (w) { __atomic_add_fetch(w, 1u, __ATOMIC_SEQ_CST); tt_cond_wait_word = w; }
            if (look) { __atomic_add_fetch(&tt_look_waiters, 1u, __ATOMIC_SEQ_CST); tt_look_in_wait = true; }
        }
    } cond_out;
    struct writer_out {
        uint32_t *n, *l;
        writer_out() : n(tt_srw_writer), l(n ? tt_srw_writer_lock : NULL) { if (n) __atomic_add_fetch(n, 1u, __ATOMIC_SEQ_CST); }
        ~writer_out() { if (n) __atomic_sub_fetch(n, 1u, __ATOMIC_SEQ_CST); }
    } writer_stopped;
    pe_walk pw;
    bool pe = pe_find(t, ucv, &pw);
    if (!pe && pw.susp_ret_hit && susp_ret_disarm(ucv)) pe = pe_find(t, ucv, &pw);
#ifdef __x86_64__
    /* between the program and the routine of a special APC no registers are the program's: busy for these microseconds, also for a last resort (SAV-1) */
    extern const char cap0[] __asm__("tt_RtlCaptureContext"), cap1[] __asm__("tt_restore_context_iret_end");
    if ((!pe && (pw.way || (UC_PC(ucv) - (uintptr_t)cap0 < (uintptr_t)(cap1 - cap0)))) ||
        (UC_PC(ucv) >= (uintptr_t)tt_apc_code && UC_PC(ucv) < (uintptr_t)tt_apc_end)) {
        if (t->special_apcs && !pw.way && UC_PC(ucv) > (uintptr_t)tt_apc_look && UC_PC(ucv) < (uintptr_t)tt_apc_end) ((ucontext_t *)ucv)->uc_mcontext.gregs[REG_RIP] = (greg_t)(uintptr_t)tt_apc_again;
        if (t->special_apcs) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);   /* (this signal is used up, and the first routine may never return) */
        __atomic_store_n(&t->susp_in, 3, __ATOMIC_RELEASE);
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        return;
    }
#else
    extern const char cap0[] __asm__("tt_RtlCaptureContext"), cap1[] __asm__("tt_restore_context32_end");
    if (!pe && (pw.way || tt_wow64_leaving(UC_PC(ucv)) || (UC_PC(ucv) - (uintptr_t)cap0 < (uintptr_t)(cap1 - cap0)))) {
        __atomic_store_n(&t->susp_in, 3, __ATOMIC_RELEASE);
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        return;
    }
#endif
    susp_ctx_lock(t);
    /* (dirty: SetThreadContext came while it was on its way here. Seen: a GetThreadContext showed the context taken
     * inside the region; it stays what the program sees, and a SetThreadContext is merged against it. Bug: the real
     * stop replaced it but kept the merge, so two GetThreadContext calls returned different contexts and a register
     * set to a value equal to the stale one (often 0) was dropped.) */
    CONTEXT *sctx = __atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE);
    CONTEXT *sshown = __atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE);
    bool fresh = sctx && !t->susp_dirty && !t->susp_seen;
    if (fresh) { tt_ucontext_to_context(ucv, sctx); susp_ymm_take(t, ucv); t->susp_rgn = t->susp_pe = false; }
    bool at_overflow_return = fresh && so_show_return(t, ucv);
    stop_view view = VIEW_LIVE;
    if (fresh && pe && sshown) {
        pe_show(t, &pw, sctx, self_susp);
        memcpy(sshown, sctx, sizeof *sshown);
        if (!t->susp_pe) { t->susp_rgn = true; view = VIEW_KUED; pe = false; }   /* (in a raise) */
    }
    else if (fresh && !at_overflow_return && sshown && (view = mask_host_context(t, ucv, sctx)) != VIEW_LIVE) {
        memcpy(sshown, sctx, sizeof *sshown);
        t->susp_rgn = true;
    }
    susp_ctx_unlock(t);
    if (fresh) {
        uintptr_t hc;
        extern int tt_syscall_host_entry_pc(uintptr_t, uintptr_t *);
        if (tt_syscall_host_entry_pc(UC_PC(ucv), &hc))
            __atomic_add_fetch(&susp_host_entry_stops, 1, __ATOMIC_RELAXED);
    }
    { extern bool tt_wait_called(uintptr_t, uintptr_t); tt_win_stack_of(t)->idle = !tt_unwind_locks.n && !__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED) && (pe ? !pw.routine && tt_wait_called(pw.host_fn, pw.called) : pw.host_fn == 1); }
    if (uintptr_t pf = blocked_futex_from_uc(ucv)) wake_blocked_futex(pf);
    if (uint32_t *srw = writer_stopped.l) {
        if (syscall(SYS_futex, srw, FUTEX_WAKE_BITSET_PRIVATE, 1, NULL, NULL, 1u /* SRW_BIT_EXCL */) == 0)
            syscall(SYS_futex, srw, FUTEX_WAKE_BITSET_PRIVATE, 0x7FFFFFFF, NULL, NULL, 2u /* SRW_BIT_SHARED */);
    }
    __atomic_store_n(&t->susp_in, tt_unwind_locks.n ? 5 : 1, __ATOMIC_SEQ_CST);
    extern void tt_susp_in_wake(tt_thread *t);
    tt_susp_in_wake(t);
    /* acknowledge the newest request each time round: a ResumeThread followed at once by another
     * SuspendThread can find this thread still here, and that suspender waits for its own ack */
    for (;;) {   /* susp_req changes on every SuspendThread and ResumeThread: the one word to wait on */
        uint32_t r = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
        if (term_take(t, ucv, pe ? &pw : NULL)) { if (UC_PC(ucv) == (uintptr_t)term_deferred_entry) { cond_out.w = NULL; cond_out.look = false; } return; }   /* (declared terminated while it was inside a region, or stopped with locks) */
        __atomic_store_n(&t->susp_ack, r, __ATOMIC_RELEASE);
        if (__atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) <= 0) break;   /* (resumed: nobody waits for its stop) */
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
        futex_op(&t->susp_req, FUTEX_WAIT_PRIVATE, (int)r, NULL);
    }
    uintptr_t old_pc = UC_PC(ucv), old_sp = UC_SP(ucv);
    susp_ctx_lock(t);
    sctx = __atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE);
    sshown = __atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE);
    bool dirty = t->susp_dirty, at_pe = dirty && t->susp_pe;
    const bool apc = TT_64 && __atomic_load_n(&t->special_apcs, __ATOMIC_ACQUIRE);
    /* (a wait for objects, tt_wait_q, further in than the program's frame runs it itself, at its end) */
    bool apc_runs = apc && pe && !((uintptr_t)t->wait_q & 3) && (uintptr_t)t->wait_q >= old_sp && (uintptr_t)t->wait_q < (uintptr_t)pw.slot;
    [[maybe_unused]] const bool at_apc = apc && !apc_runs;
    if (at_pe || (at_apc && t->susp_pe)) apc_runs |= pe_arm(t, ucv, at_apc);   /* shown the program's last frame: applies on the return to it */
    else if (dirty && t->susp_rgn && sctx && sshown) {   /* set while it was inside a region: the changes, onto where it stopped */
        CONTEXT now;
        tt_ucontext_to_context(ucv, &now);
        /* (shown an exception's CONTEXT: the runtime's own registers there take no part. It goes on with all that was shown and set; or,
         * at the dispatcher's entry, whose other registers nobody reads, with what it was doing, the trap flag and the control words set) */
        if (view >= VIEW_KUED) {
            if (CTX_PC(sctx) != CTX_PC(sshown) || CTX_SP(sctx) != CTX_SP(sshown) || (view == VIEW_BACK && (pe_changed(sctx, sshown) || (t->susp_ymm & 2)))) {
                const DWORD all = now.ContextFlags;
                now = *sctx; now.ContextFlags = all;
                t->susp_ymm |= t->susp_ymm << 1;
            } else if (view == VIEW_KUED) {
                CONTEXT s = *sshown;
#ifdef __x86_64__
                s.MxCsr = sctx->MxCsr; s.FltSave.MxCsr = sctx->FltSave.MxCsr; s.FltSave.ControlWord = sctx->FltSave.ControlWord;
#else
                s.FloatSave.ControlWord = sctx->FloatSave.ControlWord;
                memcpy(s.ExtendedRegisters, sctx->ExtendedRegisters, 2); memcpy(s.ExtendedRegisters + 24, sctx->ExtendedRegisters + 24, 4);
#endif
                context_merge(&now, &s, sshown);
                now.EFlags ^= (sctx->EFlags ^ sshown->EFlags) & 0x100;   /* (the other flags are the runtime's: its next branch reads them) */
            }
        } else context_merge(&now, sctx, sshown);
        tt_context_to_ucontext(&now, ucv);
    } else if (dirty && sctx) tt_context_to_ucontext(sctx, ucv);
    if (dirty && !at_pe && (t->susp_ymm & 2))   /* a Set's YMM upper halves: the frame it goes on with */
        if (uint8_t *y = tt_uc_ymmh(ucv, true)) memcpy(y, t->susp_ymmh, 256);
    pe_unreserve(t);   /* not armed (a round trip) */
    __atomic_store_n(&t->susp_dirty, false, __ATOMIC_RELEASE);
    __atomic_store_n(&t->susp_seen, false, __ATOMIC_RELAXED);
    t->susp_rgn = t->susp_pe = false;
    t->susp_ymm = 0;
    susp_ctx_unlock(t);
    {
        /* H34-DLK-02: post-resume cleanup runs on SIG_SUSPEND altstack with SIG_SUSPEND masked and t->susp_in != 0;
         * mark tt_in_fault_handler so tt_nosuspend_leave_slow() inside tt_wait_unwound() defers term_deferred_entry()
         * until after rt_sigreturn instead of tearing down on the altstack. tt_kuser_woke() runs off-signal/off-lock in resume_thread()/tt_unfreeze(). */
        extern __thread int tt_in_fault_handler;
        struct SuspCleanupGuard {
            SuspCleanupGuard() { tt_in_fault_handler++; }
            ~SuspCleanupGuard() { tt_in_fault_handler--; }
        } cleanup_guard;
        if (dirty && !at_pe) {
            if (UC_PC(ucv) != old_pc) {
                __atomic_store_n(&t->wake_sleeping, 0, __ATOMIC_SEQ_CST);   /* (before susp_in: it runs, SuspendThread must not take it for asleep) */
                __atomic_exchange_n(tt_wait_mark(t), 0, __ATOMIC_SEQ_CST);
                /* (and it is no longer in the lists of what it waited for: the system call it was in is over wherever the new stack
                 * is, the waits further out by the new stack pointer. Bug: the next wait lay in the same place, its "outer" itself) */
                if (t->wait_q) {
#ifdef __x86_64__
                    if (tt_syscall_on_stack(old_sp)) tt_wait_unwound(t, tt_sys_stack_cur);
#else
                    if (tt_syscall_on_stack(old_sp)) tt_wait_unwound(t, tt_syscall_stack_cur());
#endif
                    tt_syscall_stack_unwind(UC_SP(ucv));
                    tt_wait_unwound(t, UC_SP(ucv));
                } else if (UC_SP(ucv) != old_sp) {
                    tt_syscall_stack_unwind(UC_SP(ucv));
                }
            }
            /* (moved out of tt_sud_host_entry's window: its resume slot is given up, the selector must not stay at ALLOW) */
            { extern void tt_syscall_context_moved(uintptr_t old_pc, uintptr_t new_pc); tt_syscall_context_moved(old_pc, UC_PC(ucv)); }
            /* (taken out of a walk of host frames: its guard is dead, the next fault must not jump there;
             * SDU-3 / WT-2b: also clear region-lock wait and cond waiter state so the moved thread keeps neither) */
            if (UC_PC(ucv) != old_pc || UC_SP(ucv) != old_sp) {
                tt_unwind_guard = NULL;
                cond_out.w = NULL;
                cond_out.look = false;
                tt_blocked_futex = 0;
                if (writer_stopped.n) {
                    writer_stopped.n = NULL;
                    tt_srw_writer = NULL;
                    tt_srw_writer_lock = NULL;
                }
                if (tt_nosuspend == 1 && tt_ns_blocked) {
                    tt_nosuspend = tt_ns_blocked = 0;
                    tt_count_lock_wait = NULL;
                }
            }
            /* a context written back with the program counter it was shown: the overflow is still to come */
            if (at_overflow_return && t->so_slot && UC_PC(ucv) == (uintptr_t)t->so_ret) UC_PC_LV(ucv) = (greg_t)tt_stack_overflow_magic();
        }
#ifdef __x86_64__
        /* (on its way back to the program it may call the program first, a window procedure: asked again until it has returned) */
        if (apc && (apc_runs ? at_apc && !in_waiting_syscall(ucv) : !apc_place(t, ucv))) __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);
#endif
    }
    __atomic_store_n(&t->susp_in, 0, __ATOMIC_RELEASE);
    stop_over(t);
}
__thread int tt_nosuspend, tt_suspend_pending, tt_ns_blocked, tt_in_fault_handler;
__thread uint32_t *tt_count_lock_wait;
__thread uint32_t *tt_cond_wait_word;
WINAPI void tt_nosuspend_leave_slow(void)
{
    tt_thread *t = tt_thread_has_teb() ? tt_current() : NULL;
    if (__builtin_expect(tt_in_fault_handler != 0, 0)) {
        /* Inside SIGSEGV/SIGBUS fault_handler (SIG_SUSPEND is masked in sa_mask): never run
         * term_deferred_entry() on the signal altstack; queue SIG_SUSPEND to fire right after rt_sigreturn. */
        tt_suspend_pending = 0;
        if (t && !stop_signal(t, true)) tt_suspend_pending = 1;
        return;
    }
    tt_suspend_pending = 0;
    if (t && __atomic_load_n(&t->term_deferred, __ATOMIC_SEQ_CST) && !in_call_lock()) term_deferred_entry();   /* (in a call: the handler sees where) */
    if (t && !stop_signal(t, true)) tt_suspend_pending = 1;   /* the deferred suspension */
}
WINAPI void tt_app_call_pending(bool region)
{
    if (!tt_in_fault_handler && tt_thread_has_teb()) tt_term_fault();
    if (region) tt_nosuspend_leave_slow();
}
WINAPI void tt_unwind_leave_ms(void) { tt_nosuspend_leave_slow(); }
WINAPI void tt_unwind_wait_ms(void) { if (!tt_nosuspend) tt_app_call_pending(false); }

/* ---- H63-PRF-02: pooled tt::CallRefs::Refs (TLS cache + bounded global freelist, 0-spill hold_ms) ---- */
namespace tt {
namespace {
constexpr unsigned kCallRefsTlsCap = 8u;
constexpr unsigned kCallRefsGlobalCap = 64u;
__thread void *tls_cr_head;
__thread unsigned tls_cr_cnt;
__thread int tls_cr_state;   /* 0=uninit, 1=dtor armed, -1=exiting/no-key */
pthread_key_t tls_cr_key;
bool tls_cr_key_ready;
pthread_mutex_t g_cr_free_lock = PTHREAD_MUTEX_INITIALIZER;
void *g_cr_free_head;
unsigned g_cr_free_cnt;
void *g_cr_retired_head;
} // namespace

void CallRefs::drain_retired()
{
    if (__builtin_expect(!__atomic_load_n(&g_cr_retired_head, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) {
        tt_retire_drain_mark(&drain_hook_);
        return;
    }
    UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<Refs *>(p);
        if (!rem) return;
        Refs *tail = rem;
        while (tail->next_retired) tail = tail->next_retired;
        void *h = __atomic_load_n(&g_cr_retired_head, __ATOMIC_RELAXED);
        do { tail->next_retired = (Refs *)h; }
        while (!__atomic_compare_exchange_n(&g_cr_retired_head, &h, (void *)rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
        tt_retire_drain_mark(&drain_hook_);
    }, /*at_end=*/true);
    Refs *list = nullptr;
    {
        NoStop ns;
        list = (Refs *)__atomic_exchange_n(&g_cr_retired_head, (void *)nullptr, __ATOMIC_ACQ_REL);
        repush.held(list);
    }
    while (list) {
        Refs *cur = list;
        {
            NoStop ns;
            list = cur->next_retired;
            cur->next_retired = nullptr;
            repush.held(list);
        }
        delete cur;
    }
    repush.end();
}
tt_retire_drain_hook CallRefs::drain_hook_ = { CallRefs::drain_retired, nullptr, 0u, 0u };

void CallRefs::tls_dtor(void *)
{
    Refs *head = nullptr;
    {
        NoStop ns;
        tls_cr_state = -1;
        head = (Refs *)tls_cr_head;
        tls_cr_head = nullptr;
        tls_cr_cnt = 0;
    }
    if (!head) return;
    Refs *excess = nullptr;
    {
        SysvScopedLock l(g_cr_free_lock);
        while (head && g_cr_free_cnt < kCallRefsGlobalCap) {
            Refs *r = head;
            head = r->next_retired;
            r->next_retired = (Refs *)g_cr_free_head;
            g_cr_free_head = r;
            g_cr_free_cnt++;
        }
        excess = head;
    }
    while (excess) {
        Refs *r = excess;
        excess = r->next_retired;
        delete r;
    }
}
void CallRefs::init_tls_key()
{
    if (pthread_key_create(&tls_cr_key, CallRefs::tls_dtor) == 0)
        tls_cr_key_ready = true;
}
__attribute__((constructor)) static void tls_cr_key_init(void) { CallRefs::init_tls_key(); }

void CallRefs::retire(Refs *r)
{
    Refs *h = (Refs *)__atomic_load_n(&g_cr_retired_head, __ATOMIC_RELAXED);
    do { r->next_retired = h; }
    while (!__atomic_compare_exchange_n(&g_cr_retired_head, (void **)&h, (void *)r, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    tt_retire_drain_mark(&drain_hook_);
}

void CallRefs::recycle(Refs *r)
{
    if (!r) return;
    if (__builtin_expect(tt_unwind_ending, 0)) { retire(r); return; }
    if (__builtin_expect(r->heap != nullptr, 0)) {
        free(r->heap);
        r->heap = nullptr;
        r->cap = 0;
    }
    r->n = 0;
    r->next_retired = nullptr;
    if (__builtin_expect(tls_cr_cnt < kCallRefsTlsCap && tls_cr_state >= 0, 1)) {
        NoStop ns;
        if (__builtin_expect(tls_cr_state == 0, 0)) {
            if (tls_cr_key_ready && pthread_setspecific(tls_cr_key, (void *)1) == 0)
                tls_cr_state = 1;
            else
                tls_cr_state = -1;
        }
        if (__builtin_expect(tls_cr_state > 0 && tls_cr_cnt < kCallRefsTlsCap, 1)) {
            r->next_retired = (Refs *)tls_cr_head;
            tls_cr_head = r;
            tls_cr_cnt++;
            return;
        }
    }
    {
        SysvScopedLock l(g_cr_free_lock);
        if (g_cr_free_cnt < kCallRefsGlobalCap) {
            r->next_retired = (Refs *)g_cr_free_head;
            g_cr_free_head = r;
            g_cr_free_cnt++;
            return;
        }
    }
    delete r;
}

void CallRefs::undo_all(void *p)
{
    Refs *r = (Refs *)p;
    if (!r) return;
    if (tt_unwind_ending) {
        retire(r);
        return;
    }
    if (r->n) {
        UnwindUndo retry(r, undo_all, false, true);
        UnwindUndo end_retire(r, [](void *q) { if (q && tt_unwind_ending) retire((Refs *)q); }, true, true);
        while (r->n) {
            Ref x = r->buf()[--r->n];
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            x.undo(x.obj);
        }
        end_retire.end();
        retry.end();
    }
    recycle(r);
}

bool CallRefs::take(void *obj, Ref *out)
{
    if (!refs_) return false;
    Ref *b = refs_->buf();
    for (size_t i = refs_->n; i--;)
        if (b[i].obj == obj) { *out = b[i]; refs_->erase_at(i); return true; }
    return false;
}

WINAPI __attribute__((noinline, cold)) CallRefs::Refs *CallRefs::alloc_slow_ms(CallRefs *self)
{
    Refs *r = nullptr;
    if (!tt_unwind_ending) {
        SysvScopedLock l(g_cr_free_lock);
        if (g_cr_free_head) {
            r = (Refs *)g_cr_free_head;
            g_cr_free_head = r->next_retired;
            g_cr_free_cnt--;
            r->next_retired = nullptr;
            self->refs_ = r;
            self->on_unwind_.held(r);
            return r;
        }
    }
    r = new (std::nothrow) Refs;
    if (!r) return nullptr;
    NoStop s;
    self->refs_ = r;
    self->on_unwind_.held(r);
    return r;
}

WINAPI __attribute__((noinline, cold)) void CallRefs::push_slow_ms(Refs *r, void *obj, void (*undo)(void *obj))
{
    if (r->n >= r->cap) {
        size_t nc = r->cap ? r->cap * 2 : 8;
        if (nc < r->cap || nc > SIZE_MAX / sizeof(Ref)) return;
        Ref *p = (Ref *)malloc(nc * sizeof(Ref));
        if (!p) return;
        Ref *old = r->heap;
        memcpy(p, old ? old : r->inline_buf, r->n * sizeof(Ref));
        {
            NoStop s;
            r->heap = p;
            r->cap = nc;
        }
        free(old);
    }
    r->heap[r->n++] = { obj, undo };
}

WINAPI __attribute__((noinline, no_stack_protector)) void CallRefs::destroy_ms(CallRefs *self)
{
    Refs *r = self->refs_;
    if (!r) return;
    while (r->n) {
        Ref x = r->buf()[--r->n];
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        x.undo(x.obj);
    }
    /* Pop unwind entry and detach Refs atomically w.r.t. SIG_SUSPEND so TerminateThread cannot double-free r. */
    {
        NoStop s;
        self->refs_ = nullptr;
        self->on_unwind_.pop();
    }
    recycle(r);
}

WINAPI __attribute__((noinline, no_stack_protector)) void CallRefs::hold_ms(CallRefs *self, void *obj, void (*undo)(void *obj))
{
    Refs *r = self->refs_;
    if (__builtin_expect(!r, 0)) {
        if (__builtin_expect(tls_cr_head != nullptr && !tt_unwind_ending, 1)) {
            NoStop s;
            r = (Refs *)tls_cr_head;
            if (__builtin_expect(r != nullptr, 1)) {
                tls_cr_head = r->next_retired;
                tls_cr_cnt--;
                r->next_retired = nullptr;
                self->refs_ = r;
                self->on_unwind_.held(r);
            }
        }
        if (__builtin_expect(!r, 0)) {
            r = alloc_slow_ms(self);
            if (!r) return;
        }
    }
    if (__builtin_expect(r->n < 4 && !r->heap, 1)) {
        r->inline_buf[r->n++] = { obj, undo };
    } else {
        push_slow_ms(r, obj, undo);
    }
    __atomic_signal_fence(__ATOMIC_SEQ_CST);   /* it is there before the next load can fault */
}

WINAPI __attribute__((noinline)) void CallRefs::undo_ms(CallRefs *self, void *obj)
{
    Ref x;
    if (self->take(obj, &x)) x.undo(x.obj);
}

WINAPI __attribute__((noinline)) void CallRefs::give_ms(CallRefs *self, void *obj)
{
    Ref x;
    self->take(obj, &x);
}
} // namespace tt
/* Before the wait for a lock, counted as blocked: a stop came first. Not for a thread that was ended and finishes its call:
 * the handler sets tt_suspend_pending again each time, and the lock is part of what it has to finish. */
WINAPI __attribute__((no_stack_protector)) bool tt_stop_due(void)
{
    if (!tt_suspend_pending || tt_nosuspend != 1) return false;
    return !(in_call_lock() && tt_thread_has_teb() && __atomic_load_n(&tt_current()->term_deferred, __ATOMIC_SEQ_CST));
}
/* tt_count_lock_sleep: the stop that came before tt_ns_blocked++ happens here, not after the wait (its sender waited until
 * the lock was free), and not counted as a sleeper: the thread may end in it */
WINAPI bool tt_count_lock_stop(uint32_t *l)
{
    if (!tt_stop_due()) return false;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_count_lock_wait = NULL;
    uint32_t v = __atomic_sub_fetch(l, 2u, __ATOMIC_SEQ_CST);
    if (!(v & 1u) && v != 0)
        syscall(SYS_futex, l, FUTEX_WAKE_PRIVATE, 1, NULL, NULL, 0);
    tt_nosuspend_leave(); tt_nosuspend_enter();
    __atomic_add_fetch(l, 2u, __ATOMIC_RELAXED);
    return true;
}
extern "C" WINAPI __attribute__((noinline, cold)) void tt_promote_nested_suspend_slow(void)
{
    if (!tt_thread_has_teb()) return;
    /* Nested region (tt_nosuspend > 1): SIG_SUSPEND arrived before tt_ns_blocked++ and set susp_in = 2
     * without acking. Promote 2 -> 4 and ack monotonically so a suspender holding a contended lock
     * cannot ABBA-stall 250 ms waiting for us to leave the outer region. */
    tt_thread *t = tt_current();
    uint32_t two = 2;
    if (__atomic_compare_exchange_n(&t->susp_in, &two, 4u, false, __ATOMIC_SEQ_CST, __ATOMIC_RELAXED)) {
        uint32_t req = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
        uint32_t ack = __atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE);
        while ((int32_t)(ack - req) < 0 &&
               !__atomic_compare_exchange_n(&t->susp_ack, &ack, req, false, __ATOMIC_RELEASE, __ATOMIC_ACQUIRE)) { }
        futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, 0x7FFFFFFF, NULL);
    }
}
/* a region lock that is taken: wait for it as a blocked thread (see titania.h). The plain function: the name is
 * redirected to the region wrapper. */
WINAPI int tt_mutex_lock_blocked(pthread_mutex_t *m)
{
    const uintptr_t futex = (uintptr_t)&m->__data.__lock | ((m->__data.__kind & 128) ? 1u : 0u);
    const uintptr_t prev_futex = tt_blocked_futex;
    tt_blocked_futex = futex;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked++;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    while (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {   /* a stop that came before the count: here, not after the wait (its sender waited 250 ms) */
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_blocked_futex = prev_futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_nosuspend_leave(); tt_nosuspend_enter();
        tt_blocked_futex = futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
    }
    tt_promote_nested_suspend();
    int r = (pthread_mutex_lock)(m);
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_ns_blocked--;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_blocked_futex = prev_futex;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    return r;
}
/* Whoever comes first takes a free lock, also ahead of the thread that was woken for it: no switch of threads for each short call.
 * A thread that uses the lock without a pause has it again each time, though, so while one sleeps that has waited for 1 ms it is
 * kept for those that wait (4; bug: measuring a layout that three threads measured in a loop took a fourth hundreds of turns; again
 * when only every second unlock did so: the same thread was woken for the others each time). Never handed to one of
 * them: it may be suspended. Who comes then waits 1 ms at most, and has waited too. */
WINAPI void tt::CallMutex::lock_blocking_slow()
{
    CallEntry e(tt_call_mutex_unlock_unwind);
    for (bool got = false; !got; ) {
        NoStop s;
        if ((got = wait())) e.held(this);
    }
    e.pop();
}
WINAPI bool tt::CallMutex::wait()
{
    static const timespec one_ms = { 0, 1000000 };
    for (uint64_t since = 0;;) {
        if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
            uint32_t cur = state.load(std::memory_order_acquire);
            if (cur == 0 || cur == 4) tt_futex_wake((uint32_t *)&state, 1);
            return false;
        }
        uint32_t c = state.load(std::memory_order_relaxed);
        if (!c || (c == 4 && since)) {
            if (state.compare_exchange_strong(c, 2, std::memory_order_acquire, std::memory_order_relaxed)) break;
            continue;
        }
        const uint64_t now = tt_monotonic_100ns_ms();
        if (c == 1) {
            if (!state.compare_exchange_strong(c, 2, std::memory_order_relaxed)) continue;
            c = 2;
        }
        if (!since) since = now;
        const bool is_late = now - since > 10000;
        if (is_late) { late.fetch_add(2, std::memory_order_relaxed); tt_count_lock_wait = (uint32_t *)&late; }
        const uintptr_t prev_futex = tt_blocked_futex;
        tt_blocked_futex = (uintptr_t)&state;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked++;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        bool stop = tt_stop_due();
        if (!stop) {
            tt_promote_nested_suspend();
            tt_futex_wait((uint32_t *)&state, c, c == 4 ? &one_ms : NULL);
        }
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_ns_blocked--;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        tt_blocked_futex = prev_futex;
        __atomic_signal_fence(__ATOMIC_SEQ_CST);
        if (is_late) { tt_count_lock_wait = NULL; late.fetch_sub(2, std::memory_order_relaxed); }
        if (stop || (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due())) {
            uint32_t cur = state.load(std::memory_order_acquire);
            if (cur == 0 || cur == 4) tt_futex_wake((uint32_t *)&state, 1);
            return false;
        }
    }
    owner.store(tt_cur_fiber_id_get(), std::memory_order_relaxed);
    depth = 1;
    return true;
}
WINAPI bool tt::CallMutex::wait_for_ms(unsigned ms)
{
    if (try_lock()) return true;
    const uint64_t deadline = tt_monotonic_100ns_ms() + (uint64_t)ms * 10000ull;
    for (;;) {
        uint32_t c = state.load(std::memory_order_relaxed);
        if (!c || c == 4) {
            if (state.compare_exchange_strong(c, 2, std::memory_order_acquire, std::memory_order_relaxed)) {
                owner.store(tt_cur_fiber_id_get(), std::memory_order_relaxed);
                depth = 1;
                return true;
            }
            continue;
        }
        uint64_t now = tt_monotonic_100ns_ms();
        if (now >= deadline) return false;
        if (c == 1 && !state.compare_exchange_strong(c, 2, std::memory_order_relaxed)) continue;
        uint64_t rem_ns = (deadline - now) * 100ull;
        struct timespec ts = { (time_t)(rem_ns / 1000000000ull), (long)(rem_ns % 1000000000ull) };
        tt_futex_wait((uint32_t *)&state, 2, &ts);
    }
}
/* (another thread may take the lock and free the object as soon as state says so: only its address is used after that) */
WINAPI void tt::CallMutex::unlock_waited()
{
    state.exchange(late.load(std::memory_order_relaxed) ? 4 : 0, std::memory_order_release);
    tt_futex_wake((uint32_t *)&state, 1);
}
/* Plain contention wait for at_end=true unwind callbacks (never touches tt_nosuspend or tt_stop_due). */
WINAPI void tt::CallMutex::wait_plain()
{
    for (;;) {
        uint32_t c = state.load(std::memory_order_relaxed);
        if (!c || c == 4) {
            if (state.compare_exchange_strong(c, 2, std::memory_order_acquire, std::memory_order_relaxed)) break;
            continue;
        }
        if (c == 1 && !state.compare_exchange_strong(c, 2, std::memory_order_relaxed)) continue;
        tt_futex_wait((uint32_t *)&state, 2, NULL);
    }
    owner.store(tt_cur_fiber_id_get(), std::memory_order_relaxed);
    depth = 1;
}
extern "C" void tt_call_mutex_unlock_unwind(void *v)
{
    auto *m = static_cast<tt::CallMutex *>(v);
    if (m && m->owned_by_self()) m->unlock();
}
extern "C" void tt_call_mutex_ns_unlock_unwind(void *v)
{
    auto *m = static_cast<tt::CallMutex *>(v);
    if (!m || !m->owned_by_self()) return;
    m->unlock();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (tt_nosuspend > 0) tt_nosuspend_leave();
}
extern "C" WINAPI __attribute__((noinline, cold)) void tt_call_mutex_ns_wait_ms(tt::CallMutex *m)
{
    tt_nosuspend_leave();
    tt::may_end();
    for (bool got = false; !got; ) {
        tt::NoStop s;
        if ((got = m->wait())) tt_nosuspend_enter();
    }
}
/* Condition variables: a sequence word and a waiter count in the pthread_cond_t's storage, on futexes
 * (titania.h redirects pthread_cond_wait/timedwait/signal/broadcast). The wait releases the mutex through the
 * region wrapper, so a waiter is outside every region and is stopped like any thread that sleeps in the
 * kernel: an idle worker shows its real context and takes SetThreadContext. (glibc's own condition variables
 * cannot be waited on that way: a waiter parked inside one holds a group reference its signallers wait for.) */
int tt_cond_wait(pthread_cond_t *c, pthread_mutex_t *m, const struct timespec *abs) { return tt_cond_clockwait(c, m, CLOCK_REALTIME, abs); }
/* (pthread_cond_clockwait: CLOCK_MONOTONIC deadlines, which a wall-clock set does not move; audit2 9.12) */
int tt_cond_clockwait(pthread_cond_t *c, pthread_mutex_t *m, clockid_t clock, const struct timespec *abs)
{
    uint32_t *w = (uint32_t *)c;
    uint32_t seq = __atomic_load_n(&w[0], __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(m);
    const uintptr_t prev_futex = tt_blocked_futex;
    tt_nosuspend_enter();
    __atomic_add_fetch(&w[1], 1u, __ATOMIC_SEQ_CST);
    tt_cond_wait_word = &w[1];
    tt_blocked_futex = (uintptr_t)&w[0];
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
    /* the futex knows MONOTONIC and REALTIME only: any other clock is taken as REALTIME (callers pass these two) */
    int op = FUTEX_WAIT_BITSET | FUTEX_PRIVATE_FLAG | (clock == CLOCK_MONOTONIC ? 0 : FUTEX_CLOCK_REALTIME);
    int e;
    { tt_known_wait known; e = syscall(SYS_futex, &w[0], op, seq, abs, NULL, 0xFFFFFFFFu) < 0 ? errno : 0; }
    tt_nosuspend_enter();
    tt_cond_wait_word = NULL;
    __atomic_sub_fetch(&w[1], 1u, __ATOMIC_SEQ_CST);
    tt_blocked_futex = prev_futex;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
    pthread_mutex_lock(m);
    return (e == ETIMEDOUT || e == EINVAL) ? e : 0;
}
WINAPI TT_NOSP void tt_cond_wake(pthread_cond_t *c, bool all)
{
    uint32_t *w = (uint32_t *)c;
    __atomic_add_fetch(&w[0], 1u, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&w[1], __ATOMIC_SEQ_CST)) {
#ifdef __x86_64__
        tt_host_syscall6_ms(SYS_futex, (long)(uintptr_t)&w[0], FUTEX_WAKE_PRIVATE, all ? INT32_MAX : 1, 0, 0, 0);
#else
        syscall(SYS_futex, &w[0], FUTEX_WAKE_PRIVATE, all ? INT32_MAX : 1, NULL, NULL, 0);
#endif
    }
}
/* Event-driven tt_cond_wait_look: sleeps on both c and look_epoch (futex_waitv) with zero 50 ms idle polling.
 * Predicates (tt_thread_tid_stopped, tt_process_only_exiter, etc.) arm tl_look_epoch before reading state;
 * thread exit/termination/suspend and ExitProcess transitions bump look_epoch via tt_look_wake(). */
static uint32_t look_epoch = 1;
uint32_t tt_look_waiters;
static __thread uint32_t tl_look_epoch;
static __thread bool tl_look_armed;
__thread bool tt_look_in_wait;
WINAPI __attribute__((no_stack_protector)) void tt_look_arm(void)
{
    if (!tl_look_armed) {
        tl_look_epoch = __atomic_load_n(&look_epoch, __ATOMIC_ACQUIRE);
        tl_look_armed = true;
    }
}
void tt_look_wake(void)
{
    __atomic_add_fetch(&look_epoch, 1u, __ATOMIC_SEQ_CST);
    if (__atomic_load_n(&tt_look_waiters, __ATOMIC_SEQ_CST))
        syscall(SYS_futex, &look_epoch, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL, NULL, 0);
}
WINAPI bool tt_cond_wait_look(pthread_cond_t *c, pthread_mutex_t *m, int64_t deadline_ns)
{
    const bool armed = tl_look_armed;
    uint32_t epoch = armed ? tl_look_epoch : __atomic_load_n(&look_epoch, __ATOMIC_ACQUIRE);
    tl_look_armed = false;
    if (deadline_ns >= 0) {
        struct timespec now_ts;
        clock_gettime(CLOCK_MONOTONIC, &now_ts);
        int64_t now = (int64_t)now_ts.tv_sec * 1000000000LL + now_ts.tv_nsec;
        if (now >= deadline_ns) return false;
    }
    if (armed && __atomic_load_n(&look_epoch, __ATOMIC_ACQUIRE) != epoch) return true;
    uint32_t *w = (uint32_t *)c;
    uint32_t seq = __atomic_load_n(&w[0], __ATOMIC_ACQUIRE);
    pthread_mutex_unlock(m);
    const uintptr_t prev_futex = tt_blocked_futex;
    tt_nosuspend_enter();
    __atomic_add_fetch(&w[1], 1u, __ATOMIC_SEQ_CST);
    tt_cond_wait_word = &w[1];
    __atomic_add_fetch(&tt_look_waiters, 1u, __ATOMIC_SEQ_CST);
    tt_look_in_wait = true;
    tt_blocked_futex = (uintptr_t)&w[0];
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
    struct { uint64_t val, uaddr; uint32_t flags, reserved; } fv[2] = {
        { seq, (uintptr_t)&w[0], 2 /* FUTEX_32 */ | FUTEX_PRIVATE_FLAG, 0 },
        { epoch, (uintptr_t)&look_epoch, 2 /* FUTEX_32 */ | FUTEX_PRIVATE_FLAG, 0 },
    };
    int64_t end[2] = { deadline_ns / 1000000000LL, deadline_ns % 1000000000LL };   /* __kernel_timespec, 32-bit processes too */
    long r;
    int e = 0;
    { tt_known_wait known; r = syscall(SYS_futex_waitv, fv, 2u, 0u, deadline_ns >= 0 ? end : NULL, CLOCK_MONOTONIC); if (r < 0) e = errno; }
    tt_nosuspend_enter();
    tt_look_in_wait = false;
    __atomic_sub_fetch(&tt_look_waiters, 1u, __ATOMIC_SEQ_CST);
    tt_cond_wait_word = NULL;
    __atomic_sub_fetch(&w[1], 1u, __ATOMIC_SEQ_CST);
    tt_blocked_futex = prev_futex;
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
    pthread_mutex_lock(m);
    if (r < 0 && e != EAGAIN && e != EINTR && e != ETIMEDOUT &&
        __atomic_load_n(&w[0], __ATOMIC_ACQUIRE) == seq &&
        __atomic_load_n(&look_epoch, __ATOMIC_ACQUIRE) == epoch) {
        struct timespec ts;
        clock_gettime(CLOCK_MONOTONIC, &ts);
        int64_t now = (int64_t)ts.tv_sec * 1000000000LL + ts.tv_nsec, until = now + 50000000LL;
        if (deadline_ns >= 0 && deadline_ns < until) until = deadline_ns;
        ts = { (time_t)(until / 1000000000LL), (long)(until % 1000000000LL) };
        pthread_cond_clockwait(c, m, CLOCK_MONOTONIC, &ts);
    }
    return true;
}
void tt_futex_wait_look(uint32_t *word, uint32_t expected)
{
    const bool armed = tl_look_armed;
    uint32_t epoch = armed ? tl_look_epoch : __atomic_load_n(&look_epoch, __ATOMIC_ACQUIRE);
    tl_look_armed = false;
    if (armed && __atomic_load_n(&look_epoch, __ATOMIC_ACQUIRE) != epoch) return;
    if (__atomic_load_n(word, __ATOMIC_ACQUIRE) != expected) return;
    tt_nosuspend_enter();
    __atomic_add_fetch(&tt_look_waiters, 1u, __ATOMIC_SEQ_CST);
    tt_look_in_wait = true;
    tt_nosuspend_leave();
    struct { uint64_t val, uaddr; uint32_t flags, reserved; } fv[2] = {
        { expected, (uintptr_t)word, 2 /* FUTEX_32 */ | FUTEX_PRIVATE_FLAG, 0 },
        { epoch, (uintptr_t)&look_epoch, 2 /* FUTEX_32 */ | FUTEX_PRIVATE_FLAG, 0 },
    };
    long r;
    int e = 0;
    { tt_known_wait known; r = syscall(SYS_futex_waitv, fv, 2u, 0u, NULL, CLOCK_MONOTONIC); if (r < 0) e = errno; }
    tt_nosuspend_enter();
    tt_look_in_wait = false;
    __atomic_sub_fetch(&tt_look_waiters, 1u, __ATOMIC_SEQ_CST);
    tt_nosuspend_leave();
    if (r < 0 && e != EAGAIN && e != EINTR &&
        __atomic_load_n(word, __ATOMIC_ACQUIRE) == expected &&
        __atomic_load_n(&look_epoch, __ATOMIC_ACQUIRE) == epoch) {
        struct timespec ts = { 0, 50000000L };
        syscall(SYS_futex, word, FUTEX_WAIT_PRIVATE, expected, &ts, NULL, 0);
    }
}
/* recursive mutexes that are regions all the same: the loader lock (its calls into the program are tt::AppCall),
 * the function-table lock of the unwinder (a suspender walks its target's stack), the registry, the console */
static const pthread_mutex_t *named_regions[32] = { &tt_loader_lock };
/* every bit set until tt_suspend_init has run: a constructor may lock a mutex before the table is complete */
uint64_t tt_region_filter = ~(uint64_t)0;
static bool region_filter_ready;
static __thread unsigned region_scans;   /* table lookups of this thread (the test hook reads it) */
void tt_mutex_region(pthread_mutex_t *m)
{
    for (auto &slot : named_regions) if (!slot || slot == m) {
        slot = m;
        if (region_filter_ready) tt_region_filter |= (uint64_t)1 << tt_region_bit(m);
        return;
    }
    /* (bug: a registration beyond the table's size was only logged, and that lock was silently no region) */
    static const char msg[] = "titania: tt_mutex_region: table full\n";
    susp_fatal_log(msg, sizeof msg - 1);
    abort();
}
WINAPI bool tt_mutex_region_named(const pthread_mutex_t *m)
{
    region_scans++;
    for (const pthread_mutex_t *r : named_regions) { if (r == m) return true; if (!r) break; }
    return false;
}
void tt_suspend_init(void)
{
    nostop_init();
    uint64_t f = 0;
    for (const pthread_mutex_t *r : named_regions) if (r) f |= (uint64_t)1 << tt_region_bit(r);
    region_filter_ready = true;
    tt_region_filter = f;
    struct sigaction sa; memset(&sa, 0, sizeof sa);
    /* On the thread's signal stack (thread_bind), like the fault handlers. Bug: the frame went onto the thread's
     * own stack, and a thread within a signal frame (1-4 KiB) of the end of its stack (the zone without access
     * below StackLimit, kernel32.cpp) could not take it: the kernel killed the delivery with a SIGSEGV that looked
     * like an access violation of the program, and SuspendThread never got its answer. */
    sa.sa_sigaction = tt_sig_entry<suspend_handler, false, true>; sa.sa_flags = SA_SIGINFO | SA_RESTART | SA_ONSTACK;
    sigemptyset(&sa.sa_mask);
    tt_eos_raw_sigaction(SIG_SUSPEND, &sa, NULL);
}
/* the thread a handle names; ref keeps it (and its tt_thread) while the caller uses it. (Bug: the reference was
 * dropped on return: a handle closed by another thread meanwhile left the caller with a thread that could go.) */
tt_thread *tt_process::thread_from_handle(HANDLE h, tt::Ref &ref)
{
    if (h == (HANDLE)(LONG_PTR)-2) return tt_current();
    ref = tt::handle(h, TT_OBJ_THREAD);
    return ref ? ref->u.thread.t : NULL;
}
static tt_thread *thread_from_handle_rights(HANDLE h, tt::Ref &ref, DWORD *rights)
{
    *rights = 0;
    if (h == (HANDLE)(LONG_PTR)-2) return tt_current();
    ref = tt_ref_rights(h, TT_OBJ_THREAD, rights);
    return ref ? ref->u.thread.t : NULL;
}
bool tt_process::thread_from_handle_ok(HANDLE h) { tt::Ref r; return thread_from_handle(h, r) != NULL; }
/* The threads that are stopped in their sleep (util/parked_stop.h), all under suspend_lock. (Bug, SCALE-4: every SuspendThread woke
 * its thread and slept until that had answered: 48 waiting threads 1.3 ms, each time a garbage collector ran.) */
struct asleep_stop { tt_thread *t; bool signalled; };
static asleep_stop asleep_inline[256];
static asleep_stop *asleep = asleep_inline;
static unsigned nasleep, asleep_cap = 256;
static asleep_stop *asleep_find(const tt_thread *t)
{
    for (unsigned i = 0; i < nasleep; i++) if (asleep[i].t == t) return &asleep[i];
    return NULL;
}
static void asleep_drop(asleep_stop *a) { *a = asleep[nasleep - 1]; __atomic_store_n(&nasleep, nasleep - 1, __ATOMIC_RELAXED); }
/* t's first suspension; false: it does not sleep in such a wait, or is still on its way out of its last stop. susp_in first: from
 * the swap on no signal may be handed to it; if the swap fails, one that passed over it meanwhile is found after the real stop. */
static bool asleep_stop_it(tt_thread *t)
{
    uint32_t none = 0, in = TT_SUSP_IN_SLEEP, sleeps = TT_SLEEP_STOPPABLE;
    if (__atomic_load_n(&t->wake_sleeping, __ATOMIC_RELAXED) != TT_SLEEP_STOPPABLE) return false;
    if (nasleep == asleep_cap) {
        unsigned ncap = asleep_cap <= UINT_MAX / 2 ? asleep_cap * 2 : 0;
        asleep_stop *p = nullptr;
        if (ncap && ncap <= SIZE_MAX / sizeof *p) {
            p = asleep == asleep_inline ? (asleep_stop *)malloc((size_t)ncap * sizeof *p)
                                        : (asleep_stop *)realloc(asleep, (size_t)ncap * sizeof *p);
            if (p && asleep == asleep_inline) memcpy(p, asleep_inline, (size_t)nasleep * sizeof *p);
        }
        if (!p) return false;
        asleep = p;
        asleep_cap = ncap;
    }
    if (!__atomic_compare_exchange_n(&t->susp_in, &none, in, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) return false;
    if (!__atomic_compare_exchange_n(&t->wake_sleeping, &sleeps, (uint32_t)TT_SLEEP_STOPPED, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST)) {
        __atomic_compare_exchange_n(&t->susp_in, &in, 0u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        return false;
    }
    asleep[nasleep] = { t, false };
    __atomic_store_n(&nasleep, nasleep + 1, __ATOMIC_RELAXED);
    return true;
}
/* Waiter count for futex waits on tt_thread::susp_in in thread_context_regs (zero-cost when 0). */
static uint32_t g_susp_in_waiters = 0;
void tt_susp_in_wake(tt_thread *t)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);
    if (__builtin_expect(__atomic_load_n(&g_susp_in_waiters, __ATOMIC_SEQ_CST) != 0, 0))
        futex_op(&t->susp_in, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL);
}
static void susp_in_waiter_undo(void *p)
{
    if (p) __atomic_sub_fetch(&g_susp_in_waiters, 1u, __ATOMIC_SEQ_CST);
}
/* t's registers are asked for, or it is being terminated (under suspend_lock): promote it out of asleep[] so it stops
 * in suspend_handler (susp_in == 1 or 5). broadcast=true (Get/SetThreadContext) signals all asleep threads side by side. */
void tt_asleep_to_handler_locked(tt_thread *t, bool broadcast)
{
    for (;;) {
        asleep_stop *a = asleep_find(t);
        const bool in_sleep = __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) == TT_SUSP_IN_SLEEP;
        if (!a && !in_sleep) return;
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) || __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) {
            if (a) asleep_drop(a);
            return;
        }
        const uint32_t gen = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
        if ((!a || !a->signalled) && (int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - gen) < 0) {   /* (else something woke it, and it stopped itself) */
            const bool sig = suspend_signal(t);
            if (a) a->signalled = sig;
            if (broadcast)
                for (unsigned i = 0; i < nasleep; i++)
                    if (!asleep[i].signalled && asleep[i].t != t) asleep[i].signalled = suspend_signal(asleep[i].t);
        }
        tt_thread_ref(t);
        pthread_mutex_unlock(&suspend_lock);
        suspend_wait(t, gen, tt_monotonic_100ns_ms(), 0);
        pthread_mutex_lock(&suspend_lock);
        tt_thread_unref(t);
        a = asleep_find(t);
        if (a && (__atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE) == gen ||
                  a->signalled || __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != TT_SUSP_IN_SLEEP))
            asleep_drop(a);
    }
}
static void asleep_to_handler(tt_thread *t)
{
    if (!__atomic_load_n(&nasleep, __ATOMIC_RELAXED) &&
        __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != TT_SUSP_IN_SLEEP) return;
    pthread_mutex_lock(&suspend_lock);
    tt_asleep_to_handler_locked(t, true);
    pthread_mutex_unlock(&suspend_lock);
}
void tt_stop_self(void) { if (tt_thread_has_teb()) stop_signal(tt_current(), true); }
/* the stop count fell to 0 (suspend_lock): the thread goes on, from the suspend handler or the freeze gate. The one
 * place for what ends with a suspension (ResumeThread, the end of a debugger's freeze, TerminateThread). */
void tt_process::susp_release(tt_thread *t)
{
    if (t->dr7 && !t->suspended) tt_dr_ran(t);
    t->susp_slow = false;   /* (the next suspension waits for its stop again) */
    const uint32_t prev_req = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
    const bool had_pending = (int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - prev_req) < 0;
    __atomic_add_fetch(&t->susp_req, 1, __ATOMIC_ACQ_REL);
    if (had_pending) futex_op(&t->susp_ack, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL);
    tt_susp_in_wake(t);
    asleep_stop *a = asleep_find(t);
    if (a) asleep_drop(a);
    if (a || __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) == TT_SUSP_IN_SLEEP) {
        uint32_t in = TT_SUSP_IN_SLEEP, stopped = TT_SLEEP_STOPPED;
        bool sleeps = __atomic_compare_exchange_n(&t->susp_in, &in, 0u, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        __atomic_compare_exchange_n(&t->wake_sleeping, &stopped, (uint32_t)TT_SLEEP_RESUMED, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
        if (sleeps) {   /* not in the handler; on its way there it finds the count 0 */
            __atomic_add_fetch(&t->wake_seq, 1, __ATOMIC_SEQ_CST);
            futex_op(&t->wake_seq, FUTEX_WAKE_PRIVATE, 1, NULL);
            return;
        }
    }
    futex_op(&t->susp_req, FUTEX_WAKE_PRIVATE, INT32_MAX, NULL);
}
/* the previous suspend count; no TEB needed (the handle broker resumes our main thread for the parent) */
WINAPI DWORD tt_process::resume_thread(tt_thread *t)
{
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return 0;   /* ended (or terminated by ExitProcess: it stays stopped) */
    /* H34-DLK-02: wake a slowed kuser clock off-signal and outside suspend_lock before releasing a dirty context. */
    if (__atomic_load_n(&t->susp_dirty, __ATOMIC_ACQUIRE)) tt_kuser_woke();
    {   /* SuspendThread on a running thread */
        pthread_mutex_lock(&suspend_lock);
        /* TerminateThread may have ended it while this waited: its stop stays (bug: the ended thread ran on, on a freed stack) */
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&suspend_lock); return 0; }
        int c = __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) - t->dbg_frozen;   /* (a debugger's freeze is no suspension) */
        if (c > 0) {
            DWORD prev_all = (DWORD)c + (t->suspended ? 1 : 0);
            bool wake_kuser = (c == 1 && !t->dbg_frozen && __atomic_load_n(&t->susp_dirty, __ATOMIC_ACQUIRE));
            if (__atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
            pthread_mutex_unlock(&suspend_lock);
            if (wake_kuser) tt_kuser_woke();
            return prev_all;
        }
        /* (still under the lock: a context call on a thread that has not started sees it started or not) */
        DWORD prev = t->suspended ? 1 : 0;
        if (t->suspended) {
            tt_suspended_peb_restore();
            t->suspended = 0;
            if (t->dr7) tt_dr_ran(t);
            uint32_t st = START_SUSPENDED;   /* not over a concurrent TerminateThread's START_KILLED */
            __atomic_compare_exchange_n(&t->resume_futex, &st, START_GO, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            tt_futex_wake(&t->resume_futex, 1);
        }
        pthread_mutex_unlock(&suspend_lock);
        return prev;
    }
}
static WINAPI __attribute__((noinline, cold)) DWORD rthread_suspend_ms(tt_object *o, bool resume)
{
    return tt_rthread_suspend(o, resume);
}
static WINAPI TT_NOSP DWORD tt_ResumeThread(HANDLE h)
{
    tt_temp_resume_drain_retired();
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_THREAD, &rights);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return (DWORD)-1; }
    if (!tt_rights_any(rights, 0x1002 /* THREAD_SUSPEND_RESUME, THREAD_RESUME */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
    if (tt_thread_obj_remote(o.get())) return rthread_suspend_ms(o.get(), true);
    return resume_thread(o->u.thread.t);
}
WINAPI TT_NOSP DWORD tt_SuspendThread(HANDLE h)   /* (ntdll_thread.cpp too) */
{
    tt_temp_resume_drain_retired();
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_from_handle_rights(h, href, &rights);
    if (!t) {
        if (href && tt_thread_obj_remote(href.get())) {   /* a child's primary thread, another process's */
            if (!tt_rights_any(rights, 0x2 /* THREAD_SUSPEND_RESUME */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
            return rthread_suspend_ms(href.get(), false);
        }
        tt_set_last_error(ERROR_INVALID_HANDLE); return (DWORD)-1;
    }
    if (!tt_rights_any(rights, 0x2 /* THREAD_SUSPEND_RESUME */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
    if (t->finished) { tt_set_last_error(ERROR_ACCESS_DENIED); return (DWORD)-1; }
    return suspend_thread(t, false);
}
/* what the stop handler writes to, there before the first signal (suspend_lock) */
static void susp_alloc(tt_thread *t)
{
    if (!__atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE)) {
        if (CONTEXT *c = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15)) {
            memset(c, 0, sizeof(CONTEXT));
            __atomic_store_n(&t->susp_ctx, c, __ATOMIC_RELEASE);
        }
    }
    if (!__atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE)) {
        if (CONTEXT *c = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15)) {
            memset(c, 0, sizeof(CONTEXT));
            __atomic_store_n(&t->susp_shown, c, __ATOMIC_RELEASE);
        }
    }
    if (!__atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE)) {
        void *n = mmap(NULL, PE_ALL * sizeof(pe_rec), PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);   /* (only what is used costs memory) */
        if (n != MAP_FAILED) {
            tt_vm_hide_range(n, PE_ALL * sizeof(pe_rec));
            if (tt_eos_mprotect(n, PE_ALL * sizeof(pe_rec), PROT_READ | PROT_WRITE) == 0)
                __atomic_store_n(&pe_recs, (pe_rec *)n, __ATOMIC_RELEASE);
            else {
                tt_vm_unhide_range(n, PE_ALL * sizeof(pe_rec));
                munmap(n, PE_ALL * sizeof(pe_rec));
            }
        }
    }
}
#ifdef __x86_64__
static int g_xsave_fits_state = 0; /* 0=uninit, 1=false, 2=true */
[[gnu::noinline, gnu::cold]] static bool xsave_fits_slow(void)
{
    bool ok = xsave_fits();
    __atomic_store_n(&g_xsave_fits_state, ok ? 2 : 1, __ATOMIC_RELEASE);
    return ok;
}
/* before a special APC is queued (sync.cpp), outside of its no-suspend region: suspend_lock may be held by who stops the caller */
bool tt_special_apc_ready(tt_thread *t)
{
    int st = __atomic_load_n(&g_xsave_fits_state, __ATOMIC_ACQUIRE);
    bool can = __builtin_expect(st != 0, 1) ? (st == 2) : xsave_fits_slow();
    if (can && (!__atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE) || !__atomic_load_n(&pe_recs, __ATOMIC_ACQUIRE))) { tt::SysvScopedLock l(suspend_lock); susp_alloc(t); }
    return can;   /* (a processor without XSAVE: at the end of its next wait) */
}
/* SAV-4: thread already parked in suspend_handler will check special_apcs on ResumeThread without needing another RT signal */
static inline bool special_apc_parked_stopped(tt_thread *t)
{
    if (__atomic_load_n(&t->susp_count, __ATOMIC_SEQ_CST) <= 0) return false;
    int in = __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE);
    return in == 1 || in == 5;
}
/* t has a special APC to run: it is led there by the signal of SuspendThread, without a stop */
void tt_special_apc_lead(tt_thread *t)
{
    if (__atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) && !t->suspended && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
        !special_apc_parked_stopped(t) && !suspend_signal(t))
        __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);   /* (not started: at its start) */
}
/* kuser.cpp's updater: threads that were met where they could not be led into it (a few instructions, or a call of libc) are asked again */
void tt_special_apc_tick(void)
{
    __atomic_store_n(&tt_apc_late, false, __ATOMIC_SEQ_CST);
    tt::SysvScopedRdLock rlk(tt_threads_lock);
    for (tt_thread *t = tt_threads; t; t = t->next)
        if (__atomic_load_n(&t->special_apcs, __ATOMIC_ACQUIRE) && __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE) &&
            !t->suspended && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && !special_apc_parked_stopped(t) &&
            !suspend_signal(t))
            __atomic_store_n(&tt_apc_late, true, __ATOMIC_RELEASE);
}
#else
bool tt_special_apc_ready(tt_thread *) { return false; }
void tt_special_apc_lead(tt_thread *) {}
void tt_special_apc_tick(void) {}
#endif
/* The three steps of a suspension, under suspend_lock. begin: one more on the count; true if the thread has
 * to be stopped by a signal for it (gen: the request it has to acknowledge). */
bool tt_process::suspend_begin(tt_thread *t, uint32_t *gen)
{
    int prev_susp = __atomic_fetch_add(&t->susp_count, 1, __ATOMIC_ACQ_REL);
    tt_look_wake();
    if (prev_susp != 0 || t->suspended) {
        if (t->suspended) return false;
        asleep_stop *a = asleep_find(t);
        if (!a && __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) != TT_SUSP_IN_SLEEP) {
            /* With suspend_lock dropped across suspend_wait, a prior suspension may still be in flight:
             * callers must wait for its ack before treating t as stopped (e.g., TerminateThread/freeze_others). */
            uint32_t req = __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE);
            if ((int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - req) < 0) {
                *gen = req;
                return true;
            }
            return false;
        }
        if (a) asleep_drop(a);   /* stopped in its sleep: whoever stops it once more may want it in the handler (TerminateThread, ExitProcess) */
        *gen = __atomic_add_fetch(&t->susp_req, 1, __ATOMIC_ACQ_REL);
        futex_op(&t->susp_req, FUTEX_WAKE_PRIVATE, 1, NULL);   /* in the handler already, as its sleep has ended or another one's registers were asked for: it acks again (SDR2-1: it hung) */
        return true;
    }
#if !TT_64
    /* the first suspension of a thread: memset left its own value in the program's xmm0 (exception.c:10866; nothing else on this way writes one) */
    alignas(16) uint8_t fx[512];
    const bool first = !__atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE);
    if (first) __asm__ volatile("fxsave %0" : "=m"(fx));
#endif
    susp_alloc(t);
#if !TT_64
    if (first) __asm__ volatile("fxrstor %0" : : "m"(fx));
#endif
    t->susp_slow = false;
    *gen = __atomic_add_fetch(&t->susp_req, 1, __ATOMIC_ACQ_REL);
    if (__atomic_load_n(&t->susp_in, __ATOMIC_SEQ_CST)) futex_op(&t->susp_req, FUTEX_WAKE_PRIVATE, 1, NULL);   /* a thread still in the handler acks again */
    return true;
}
/* signal: the stop signal for another thread; false if it is gone */
bool tt_process::suspend_signal(tt_thread *t)
{
    unsigned spins = 0;
    pid_t tid;
    while (!(tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE)) && !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
        if (spins < 16) { __builtin_ia32_pause(); }
        else if (spins < 32) { sched_yield(); }
        else { struct timespec ts = { 0, 50000 }; nanosleep(&ts, nullptr); }
        if (spins < 32) spins++;
    }
    if (!tid || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return false;
    if (__atomic_fetch_or(&t->susp_sig_pending, 1u, __ATOMIC_SEQ_CST) & 1u) return true;
    const pid_t pid = getpid();
    for (int tries = 0; tries < 8; tries++) {
        if (syscall(SYS_tgkill, pid, tid, SIG_SUSPEND) == 0) return true;
        if (errno != EAGAIN || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) break;
        sched_yield();
    }
    __atomic_and_fetch(&t->susp_sig_pending, ~1u, __ATOMIC_RELEASE);
    return false;
}
/* wait: until it has stopped. A thread inside libc answers "busy" (susp_in 3) and is signalled again after
 * 30 us (holding a dynamic-linker lock 200 us; after 250 ms: every millisecond); one that never leaves libc is stopped where it is after 5 s. A thread
 * inside one of Titania's no-suspend regions stops when it leaves it; if it stays for 250 ms after it saw the
 * request (blocking I/O under a lock) the suspender goes on: it runs none of the program's code until it stops
 * itself. start: when it was signalled; seen: 0, or since when to count those 250 ms (process shutdown). event: the caller has the lock of
 * the debug events: nobody who waits for that in a region is waited for (bug: 250 ms for each event while another thread loaded DLLs) */
extern bool tt_dbg_waits_for_event(const tt_thread *t);   /* debugapi.cpp */
void tt_process::suspend_wait(tt_thread *t, uint32_t gen, uint64_t start, uint64_t seen, bool event)
{
    uint64_t last_kick = start;
    for (uint32_t a; (int32_t)((a = __atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE)) - gen) < 0 &&
         !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
         __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0; ) {
        uint32_t st = __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE);
        uint64_t now = tt_monotonic_100ns_ms();
        if (st == 3) {
            /* (woken at once when it stops at the return from the libc call it was in) A thread holding a
             * dynamic-linker lock is in a library load (tens of ms): asked every 30 us, its walk to the dlopen
             * return slowed the load down (review 100 F7), so it is asked again after 200 us. */
            struct timespec nap = { 0, now - start > 2500000 ? 1000000 : __atomic_load_n(&t->susp_dl, __ATOMIC_RELAXED) ? 200000 : 30000 };
            futex_op(&t->susp_ack, FUTEX_WAIT_PRIVATE, a, &nap);
            if ((int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - gen) >= 0 ||
                __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) break;
            uint32_t busy = 3;
            __atomic_compare_exchange_n(&t->susp_in, &busy, 0, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            if (now - start > 50000000) stop_signal(t, true);   /* 5 s inside libc: stuck there */
            else suspend_signal(t);
            last_kick = now;
            continue;
        }
        if (st == 2 && event && tt_dbg_waits_for_event(t)) break;
        if (st == 2) { if (!seen) seen = now; else if (now - seen > 2500000) break; }
        if ((st == 0 || st == TT_SUSP_IN_SLEEP) && now - start > 10000) {
            if (!(__atomic_load_n(&t->susp_sig_pending, __ATOMIC_ACQUIRE) & 3u)) {
                suspend_signal(t);
                last_kick = now;
            } else if (now - last_kick > 50000) {
                /* 5 ms without ack: clear potentially stuck susp_sig_pending bit (dropped SIG_SUSPEND or early return) */
                __atomic_and_fetch(&t->susp_sig_pending, ~3u, __ATOMIC_SEQ_CST);
                if (now - start > 50000000) stop_signal(t, true);
                else suspend_signal(t);
                last_kick = now;
            }
        }
        struct timespec ts = { 0, st == 2 ? 5000000 : 100000 };
        futex_op(&t->susp_ack, FUTEX_WAIT_PRIVATE, a, &ts);
    }
    if (__builtin_expect(__atomic_load_n(&t->wake_sleeping, __ATOMIC_RELAXED) == TT_SLEEP_STOPPED, 0) &&
        (int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - gen) >= 0) {
        uint32_t stopped = TT_SLEEP_STOPPED;   /* (the handler holds it from here on. Not there yet, inside a no-suspend region: the word stays) */
        __atomic_compare_exchange_n(&t->wake_sleeping, &stopped, (uint32_t)TT_SLEEP_STOPPABLE, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    }
}
/* locked: the caller holds suspend_lock (never for the calling thread). err: the error goes there instead of the
 * TEB (the handle broker, a native thread, suspends our main thread for the parent) */
WINAPI DWORD tt_process::suspend_thread(tt_thread *t, bool locked, DWORD *err)
{
    auto fail = [err](DWORD e) { if (err) *err = e; else tt_set_last_error(e); return (DWORD)-1; };
    if (!locked) {
        pthread_mutex_lock(&suspend_lock);
        /* under the lock: a TerminateThread that killed it on its way to its start routine (it still runs to
         * its end) must not be followed by a stop that nobody can lift (ResumeThread refuses ended threads) */
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) { pthread_mutex_unlock(&suspend_lock); return fail(ERROR_ACCESS_DENIED); }
    }
    DWORD prev = (DWORD)(t->susp_count - t->dbg_frozen) + (t->suspended ? 1 : 0);   /* (a debugger's freeze is no suspension) */
    if (prev >= 127) { if (!locked) pthread_mutex_unlock(&suspend_lock); return fail(156 /* ERROR_SIGNAL_REFUSED */); }   /* MAXIMUM_SUSPEND_COUNT */
    uint32_t gen;
    if (suspend_begin(t, &gen)) {
        if (t == bound_thread) { pthread_mutex_unlock(&suspend_lock); stop_signal(t, true, true); return prev; }   /* sleeps here until resumed */
        const bool sleeps = !locked && prev == 0 && asleep_stop_it(t);   /* (locked: TerminateThread takes it apart) */
        bool signalled = sleeps || suspend_signal(t);
        if (signalled && !sleeps) {
            tt_thread_ref(t);
            pthread_mutex_unlock(&suspend_lock);
            suspend_wait(t, gen, tt_monotonic_100ns_ms(), 0);
            pthread_mutex_lock(&suspend_lock);
            tt_thread_unref(t);
        }
        if (!signalled || (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
                           (int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - gen) < 0)) {
            if (!signalled || __atomic_load_n(&t->susp_req, __ATOMIC_ACQUIRE) == gen) {
                if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0 &&
                    __atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
            }
            if (!locked) pthread_mutex_unlock(&suspend_lock);
            return fail(ERROR_ACCESS_DENIED);
        }
    }
    if (!locked) pthread_mutex_unlock(&suspend_lock);
    if (t == main_thread && tt_spawn_info)
        __atomic_fetch_or(&tt_spawn_info->flags, TT_SPAWN_EXT_SUSPENDED, __ATOMIC_RELEASE);
    return prev;
}
/* The test hook (TITANIA_TEST_HOOKS=1) for the no-suspend regions; -1: hooks off or unknown op.
 * op 0: the calling thread stays inside a region for arg ms (what blocking I/O under a lock would do); its region count
 *       afterwards: 0.
 * op 1: locks and unlocks a recursive mutex that is no region arg times; the number of lookups in the table of
 *       named regions that took (0: the filter in tt_mutex_is_region kept them all away).
 * op 2: how many stops were taken at the return from a libc call; op 3: how often a thread answered "busy".
 * op 4: loads and unloads a host library with the plain dlopen, and spends arg * 2000 loop rounds inside a
 *       dl_iterate_phdr callback (Titania code under the dynamic linker's write lock); 1, 0: no library.
 * op 5: the same without the spin: returns (1) only once the dynamic linker's locks are free.
 * op 10: sends known values through the return trampoline as a libc function's result, with the stop taken; the
 *       registers that did not arrive: 1 rax, 2 rdx, 4 xmm0, 8 xmm1, 16 st(0), 32 st(1) (i386: eax, edx, xmm0, st(0),
 *       st(1)); -2 on a thread that was never suspended.
 * op 11-14: the calling thread spends arg ms inside libc: 11 in strtod (not in the table of functions whose return
 *       is a place to stop); the number of wrong results. 12 in memset, with the slot of an earlier trampoline left
 *       behind in memory that is gone; 0. 13 in memset on the signal stack, with a trampoline in place on the thread's
 *       stack; 1 when that one's state was lost, else 0. 14 in a memset that was entered by a jump, its return
 *       address pushed by hand (no call instruction in front of it); 0.
 * op 15: the size of that table.
 * op 16: from now on the end of the process stalls after the CRT streams were flushed (a registry save that never
 *       finishes): the watchdog ends it.
 * op 18: an end of the process waits (arg & 0xFFFF) ms at the place arg >> 16 (process_thread.cpp exit_hold); op 19: the
 *       places reached so far, as bits.
 * op 17: the flush of the CRT streams as exit() does it (arg 0) or as TerminateProcess, _exit and abort do (arg 1); 0.
 * op 20: the next thread that starts sleeps arg ms right after publishing its thread id (the window in which a
 *       SuspendThread signal must already find it bound); 0.
 * op 21: the next CreateThread sleeps arg ms after listing the new thread, before starting it; 0.
 * op 22: the next CreateThread's host thread fails to start (as with EAGAIN) and it waits arg ms before cleaning up; 0.
 * op 24: the delay of op 21 that no CreateThread has taken yet; 0: one sleeps in it, or did.
 * op 30: a broker thread call (suspend, then resume) on the main thread of process arg: 0 or the Win32 error.
 * op 65: from now on DirectStorage's SetRequestResults sleeps arg ms for each result, right after it let go of its queue; 0.
 * op 50: sleeps arg ms with xmm6-15 overwritten (x64: in host code, saved by this function's prologue as any ms_abi
 *       export that calls SysV code does); 0x5A5A5A5A00000000 | arg, a 64-bit result (i386: in edx:eax). */
extern "C" unsigned tt_susp_ret_probe(void);
extern "C" void tt_susp_ret_plant(uintptr_t ra) { susp_ret_addr = ra; susp_ret_probing = true; }
extern "C" void tt_susp_ret_planted(void) { susp_ret_probing = false; }
extern "C" void *tt_susp_test_jmp(void *d, int c, size_t n, void *(*fn)(void *, int, size_t));
extern "C" void tt_susp_test_on_stack(void (*fn)(void *), void *arg, uintptr_t sp);
#ifdef __x86_64__
__asm__(".pushsection .text\n.type tt_susp_ret_probe,@function\ntt_susp_ret_probe:\n"
        "    pushq %rbx\n"
        "    leaq 1f(%rip), %rdi\n    call tt_susp_ret_plant\n"
        "    movabsq $0x1111111122222222, %rax\n    movabsq $0x3333333344444444, %rdx\n"
        "    movq %rax, %xmm0\n    punpcklqdq %xmm0, %xmm0\n    movq %rdx, %xmm1\n    punpcklqdq %xmm1, %xmm1\n"
        "    fldpi\n    fld1\n"
        "    jmp tt_susp_ret_tramp\n"            /* as the libc function's ret would arrive there */
        "1:  xorl %ebx, %ebx\n"
        "    movabsq $0x1111111122222222, %rcx\n    cmpq %rcx, %rax\n    je 2f\n    orl $1, %ebx\n"
        "2:  movq %xmm0, %rsi\n    movhlps %xmm0, %xmm2\n    movq %xmm2, %rdi\n    cmpq %rcx, %rsi\n    jne 3f\n    cmpq %rcx, %rdi\n    je 4f\n"
        "3:  orl $4, %ebx\n"
        "4:  movabsq $0x3333333344444444, %rcx\n    cmpq %rcx, %rdx\n    je 5f\n    orl $2, %ebx\n"
        "5:  movq %xmm1, %rsi\n    movhlps %xmm1, %xmm2\n    movq %xmm2, %rdi\n    cmpq %rcx, %rsi\n    jne 6f\n    cmpq %rcx, %rdi\n    je 7f\n"
        "6:  orl $8, %ebx\n"
        "7:  fld1\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 8f\n    je 9f\n"
        "8:  orl $16, %ebx\n"
        "9:  fldpi\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 10f\n    je 11f\n"
        "10: orl $32, %ebx\n"
        "11: call tt_susp_ret_planted\n    movl %ebx, %eax\n    popq %rbx\n    ret\n"
        ".size tt_susp_ret_probe,.-tt_susp_ret_probe\n"
        ".type tt_susp_test_jmp,@function\ntt_susp_test_jmp:\n"
        "    subq $8, %rsp\n    leaq 1f(%rip), %rax\n    pushq %rax\n    jmp *%rcx\n"
        "1:  addq $8, %rsp\n    ret\n.size tt_susp_test_jmp,.-tt_susp_test_jmp\n"
        ".type tt_susp_test_on_stack,@function\ntt_susp_test_on_stack:\n"
        "    pushq %rbp\n    movq %rsp, %rbp\n    movq %rdx, %rsp\n    movq %rdi, %rax\n    movq %rsi, %rdi\n    call *%rax\n"
        "    movq %rbp, %rsp\n    popq %rbp\n    ret\n.size tt_susp_test_on_stack,.-tt_susp_test_on_stack\n.popsection\n");
#else
__asm__(".pushsection .text\n.type tt_susp_ret_probe,@function\ntt_susp_ret_probe:\n"
        "    pushl %ebx\n    subl $8, %esp\n"
        "    call 0f\n0:  popl %eax\n    addl $(1f-0b), %eax\n    subl $12, %esp\n    pushl %eax\n    call tt_susp_ret_plant\n    addl $16, %esp\n"
        "    movl $0x11112222, %eax\n    movl $0x33334444, %edx\n    movd %eax, %xmm0\n"
        "    fldpi\n    fld1\n"
        "    jmp tt_susp_ret_tramp\n"
        "1:  xorl %ebx, %ebx\n"
        "    cmpl $0x11112222, %eax\n    je 2f\n    orl $1, %ebx\n"
        "2:  cmpl $0x33334444, %edx\n    je 3f\n    orl $2, %ebx\n"
        "3:  movd %xmm0, %ecx\n    cmpl $0x11112222, %ecx\n    je 4f\n    orl $4, %ebx\n"
        "4:  fld1\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 5f\n    je 6f\n"
        "5:  orl $16, %ebx\n"
        "6:  fldpi\n    fucomip %st(1), %st\n    fstp %st(0)\n    jp 7f\n    je 8f\n"
        "7:  orl $32, %ebx\n"
        "8:  call tt_susp_ret_planted\n    movl %ebx, %eax\n    addl $8, %esp\n    popl %ebx\n    ret\n"
        ".size tt_susp_ret_probe,.-tt_susp_ret_probe\n"
        ".type tt_susp_test_jmp,@function\ntt_susp_test_jmp:\n"
        "    pushl 12(%esp)\n    pushl 12(%esp)\n    pushl 12(%esp)\n    movl 28(%esp), %ecx\n"
        "    call 2f\n2:  addl $(1f-2b), (%esp)\n    jmp *%ecx\n"
        "1:  addl $12, %esp\n    ret\n.size tt_susp_test_jmp,.-tt_susp_test_jmp\n"
        ".type tt_susp_test_on_stack,@function\ntt_susp_test_on_stack:\n"
        "    pushl %ebp\n    movl %esp, %ebp\n    movl 8(%ebp), %eax\n    movl 12(%ebp), %ecx\n    movl 16(%ebp), %esp\n"
        "    subl $12, %esp\n    pushl %ecx\n    call *%eax\n"
        "    movl %ebp, %esp\n    popl %ebp\n    ret\n.size tt_susp_test_on_stack,.-tt_susp_test_on_stack\n.popsection\n");
#endif
static uint64_t susp_test_until;
static size_t susp_test_len;
static void *(*volatile susp_test_fn)(void *, int, size_t) = memset;   /* libc's, not the compiler's inline one */
static void susp_test_memset(void *buf)
{
    while (tt_monotonic_100ns_ms() < susp_test_until) susp_test_fn(buf, 0x5A, susp_test_len);
}
static LONG susp_test_spin(int op, DWORD ms)
{
    uint64_t until = tt_monotonic_100ns_ms() + (uint64_t)ms * 10000;
    LONG r = 0;
    if (op == 11) {
        static const char num[] = "1234.5";
        while (tt_monotonic_100ns_ms() < until)
            for (int i = 0; i < 64; i++) if (strtod(num, NULL) != 1234.5) r++;
        return r;
    }
    /* (no allocation: the allocator's functions are stopped at their return, which op 14's caller counts) */
    static uint8_t buf[4u << 20];
    susp_test_until = until;
    /* 12: long calls, the thread is met only through the trampoline; 13, 14: short ones, it is met between them too */
    susp_test_len = op == 12 ? sizeof buf : 65536;
    if (op == 12) {
        susp_ret_addr = 0x1234; susp_ret_slot = (uintptr_t *)~(uintptr_t)0xFFF;   /* above every stack, not mapped */
        susp_test_memset(buf);
        if (susp_ret_addr == 0x1234) { susp_ret_addr = 0; susp_ret_slot = NULL; }
    } else if (op == 13) {
        stack_t ss = {};
        uintptr_t fake = (uintptr_t)tt_susp_ret_tramp;   /* what a slot with a trampoline in place holds */
        if (sigaltstack(NULL, &ss) || !ss.ss_size) r = -1;
        else {
            susp_ret_addr = 0x1234; susp_ret_slot = &fake;
            tt_susp_test_on_stack(susp_test_memset, buf, ((uintptr_t)ss.ss_sp + ss.ss_size - 256) & ~(uintptr_t)15);
            r = !(susp_ret_addr == 0x1234 && susp_ret_slot == &fake);
            susp_ret_addr = 0; susp_ret_slot = NULL;
        }
    } else {
        while (tt_monotonic_100ns_ms() < until)
            if (tt_susp_test_jmp(buf, 0x5A, susp_test_len, susp_test_fn) != buf) r++;
    }
    return r;
}
/* ops 4/5: a host library loaded with the plain dlopen (as host libraries do), and work under the dynamic linker's
 * lock with the PC outside libc and ld.so (as a constructor of the loaded library runs) */
static const char *dl_test_lib(void) { return "libanl.so.1"; }
static int dl_test_spin(struct dl_phdr_info *, size_t, void *arg)
{
    for (DWORD k = 0, n = *(DWORD *)arg * 2000; k < n; k++) __asm__ volatile("" ::: "memory");
    return 1;
}
/* op 52: a host function that has every signal blocked for a moment or gives the kernel a buffer in its own frame, or
 * code under a full mask as in a graphics driver.
 * The program calls it from every position of its stack (tests/test_stack_growth_1440.c). 0: done */
static __attribute__((noinline)) void use_stack(void) { volatile char room[6000]; room[0] = 0; (void)room[0]; }
static const pthread_t first_thread = pthread_self();
static __attribute__((noinline)) LONG masked_calls_test(DWORD which)
{
    static char *none[] = { (char *)"/nonexistent", nullptr };
    static pthread_t target;
    static const int tty = tt_open_eintr("/dev/ptmx", O_RDWR | O_NOCTTY | O_CLOEXEC);
    pthread_t th; thrd_t c11; pid_t pid; sigset_t all, old; FILE *f; char c; termios t;
    switch (which) {
    case 0: return pthread_create(&th, nullptr, [](void *) -> void * { return nullptr; }, nullptr) || pthread_join(th, nullptr);
    case 1: return posix_spawn(&pid, none[0], nullptr, nullptr, none, environ) != ENOENT;
    case 2: return posix_spawnp(&pid, none[0], nullptr, nullptr, none, environ) != ENOENT;
    case 3:
        if (!(pid = fork())) _exit(0);
        while (pid > 0 && waitpid(pid, nullptr, 0) < 0) if (errno != EINTR) return -1;
        return pid < 0;
    case 4: return !(f = popen(":", "r")) || pclose(f);
    case 5: return system(":") != 0;
    case 6: return pthread_cancel(target) || pthread_join(target, nullptr);
    case 7: sigfillset(&all); pthread_sigmask(SIG_BLOCK, &all, &old); use_stack(); return pthread_sigmask(SIG_SETMASK, &old, nullptr);
    case 8: sigfillset(&all); sigprocmask(SIG_SETMASK, &all, &old); use_stack(); return sigprocmask(SIG_SETMASK, &old, nullptr);
    case 9: return getrandom(&c, 1, 0) != 1;
    case 10: { char far[6000]; return readlink("/proc/self/exe", far, sizeof far) <= 0; }   /* the kernel writes to the new page first: not EFAULT */
    case 11: return thrd_create(&c11, [](void *) { return 0; }, nullptr) || thrd_join(c11, nullptr);
    case 12: return pthread_kill(first_thread, 0);
    case 13: return isatty(tty) != 1;
    case 14: return tcgetattr(tty, &t);
    case 15: return tcgetattr(tty, &t) || tcsetattr(tty, TCSANOW, &t);
    case 101: return dlsym(RTLD_DEFAULT, "pthread_kill") != dlsym(RTLD_NEXT, "pthread_kill");   /* what the host's libraries get is libc's own */
    case 100: return pthread_create(&target, nullptr, [](void *) -> void * { for (;;) pause(); }, nullptr);   /* for 6 */
    }
    return -1;
}
/* host code that needs n bytes of stack: in small frames, or (n odd) in one that touches its far end first */
static __attribute__((noinline)) int host_deep(DWORD n)
{
    volatile char frame[3000];
    if (n & 1) { volatile char *p = (volatile char *)__builtin_alloca(n); p[0] = 1; return p[0]; }
    frame[0] = 1;
    return n > 3072 ? frame[0] & host_deep(n - 3072) : frame[0];
}
static WINAPI LONGLONG tt_TitaniaRegionTest(int op, DWORD arg)
{
    const char *e = getenv("TITANIA_TEST_HOOKS");
    if (!e || e[0] != '1') return -1;
    if (op == 50) {
#ifdef __x86_64__
        __asm__ volatile("pcmpeqd %%xmm6,%%xmm6\n    pcmpeqd %%xmm7,%%xmm7\n    pcmpeqd %%xmm8,%%xmm8\n    pcmpeqd %%xmm9,%%xmm9\n"
                         "    pcmpeqd %%xmm10,%%xmm10\n    pcmpeqd %%xmm11,%%xmm11\n    pcmpeqd %%xmm12,%%xmm12\n"
                         "    pcmpeqd %%xmm13,%%xmm13\n    pcmpeqd %%xmm14,%%xmm14\n    pcmpeqd %%xmm15,%%xmm15\n"
                         ::: "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
#endif
        struct timespec ts = { (time_t)(arg / 1000), (long)(arg % 1000) * 1000000 };
        while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
        return (LONGLONG)(0x5A5A5A5A00000000ull | arg);
    }
    if (op == 0) {
        tt_nosuspend_enter();
        struct timespec ts = { (time_t)(arg / 1000), (long)(arg % 1000) * 1000000 };
        while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
        tt_nosuspend_leave();
        return tt_nosuspend;   /* 0: the region count came back to where it was */
    }
    if (op == 1) {
        static pthread_mutex_t pool[64];
        static pthread_mutex_t pool_lock = PTHREAD_MUTEX_INITIALIZER;
        pthread_mutex_t *m = NULL;
        for (auto &c : pool) if (!(tt_region_filter >> tt_region_bit(&c) & 1)) { m = &c; break; }
        if (!m) return -1;
        pthread_mutex_lock(&pool_lock);
        if ((m->__data.__kind & 127) != PTHREAD_MUTEX_RECURSIVE_NP) {
            pthread_mutexattr_t at; pthread_mutexattr_init(&at); pthread_mutexattr_settype(&at, PTHREAD_MUTEX_RECURSIVE);
            pthread_mutex_init(m, &at); pthread_mutexattr_destroy(&at);
        }
        pthread_mutex_unlock(&pool_lock);
        unsigned before = region_scans;
        for (DWORD k = 0; k < arg; k++) { pthread_mutex_lock(m); pthread_mutex_lock(m); pthread_mutex_unlock(m); pthread_mutex_unlock(m); }
        return (LONG)(region_scans - before);
    }
    if (op == 4 || op == 5) {
        void *h = (dlopen)(dl_test_lib(), RTLD_NOW | RTLD_LOCAL);   /* (not the region wrapper) */
        if (!h) return 0;
        DWORD spin = op == 4 ? arg : 0;
        dl_iterate_phdr(dl_test_spin, &spin);   /* its callback runs under ld.so's write lock */
        (dlclose)(h);
        return 1;
    }
    if (op == 52) return masked_calls_test(arg);
    if (op == 56) { struct timespec ts = { (time_t)(arg / 1000), (long)(arg % 1000) * 1000000 }; while (nanosleep(&ts, &ts) && errno == EINTR) { } return 0; }   /* a wait that nobody knows (kuser.cpp) */
    if (op == 55) return host_deep(arg);
    if (op == 57 || op == 58) {   /* 57, the start of a thread: a wait until the clock is slow, then for up to 5 s the gap between "no wait any more" and tt_kuser_woke. 58: a wait until it is there */
        static uint32_t gap;
        if (op == 58 && arg) return tt_kuser_mapped;
        uint32_t *mark = tt_wait_mark(tt_current());
        struct timespec nap = { 0, 10000000 }, most = { 3, 0 };   /* (rare looks: the clock slows down for a program that pauses) */
        __atomic_store_n(mark, 1, __ATOMIC_SEQ_CST);
        if (op == 57) for (int i = 0; i < 300 && tt_kuser_mapped; i++) nanosleep(&nap, NULL);
        else futex_op(&gap, FUTEX_WAIT_PRIVATE, 0, &most);
        __atomic_store_n(mark, 0, __ATOMIC_SEQ_CST);
        if (op == 58) return __atomic_exchange_n(&gap, 0, __ATOMIC_ACQUIRE) && !tt_kuser_mapped;
        __atomic_store_n(&gap, 1, __ATOMIC_RELEASE);
        futex_op(&gap, FUTEX_WAKE_PRIVATE, 1, NULL);
        for (uint64_t end = tt_monotonic_100ns_ms() + 50000000; tt_monotonic_100ns_ms() < end; ) __builtin_ia32_pause();
        return 0;
    }
    if (op == 65) { extern int tt_ds_result_pause_ms; __atomic_store_n(&tt_ds_result_pause_ms, (int)arg, __ATOMIC_RELAXED); return 0; }
    if (op == 66) {
        if (!tt_thread_has_teb()) return -1;
        __atomic_fetch_or(&tt_current()->susp_sig_pending, arg & 3u, __ATOMIC_SEQ_CST);
        return 0;
    }
    if (op == 2) return (LONG)__atomic_load_n(&susp_ret_stops, __ATOMIC_RELAXED);
    if (op == 3) return (LONG)__atomic_load_n(&susp_busy_answers, __ATOMIC_RELAXED);
    if (op == 10) return __atomic_load_n(&tt_current()->susp_ctx, __ATOMIC_ACQUIRE) ? (LONG)tt_susp_ret_probe() : -2;   /* (a stop needs the thread's context buffer) */
    if (op >= 11 && op <= 14) return susp_test_spin(op, arg);
    if (op == 15) return nret_adm;
    if (op == 16 || op == 18) { extern void tt_exit_hold_for_test(unsigned place, int ms); op == 16 ? tt_exit_hold_for_test(2, -1) : tt_exit_hold_for_test(arg >> 16, (int)(arg & 0xFFFF)); return 0; }
    if (op == 19) { extern int tt_exit_held_for_test(void); return tt_exit_held_for_test(); }
    if (op == 17 && arg <= 1) { extern void tt_crt_flush_all_exit(int mode); tt_crt_flush_all_exit((int)arg); return 0; }
    if (op == 20) { __atomic_store_n(&bind_delay_ms, (int)(arg > 5000 ? 5000 : arg), __ATOMIC_RELEASE); return 0; }
    if (op == 21) { __atomic_store_n(&create_delay_ms, (int)(arg > 5000 ? 5000 : arg), __ATOMIC_RELEASE); return 0; }
    if (op == 24) return __atomic_load_n(&create_delay_ms, __ATOMIC_ACQUIRE);
    /* op 30: a broker thread call on the main thread of process arg (suspend, then resume): 0 or the Win32 error */
    if (op == 30) {
        DWORD out = 0, e = tt_hbroker_thread_op((pid_t)arg, TT_MT_SUSPEND, 0, NULL, &out);
        if (!e) tt_hbroker_thread_op((pid_t)arg, TT_MT_RESUME, 0, NULL, &out);
        return (LONG)e;
    }
    if (op == 22) { __atomic_store_n(&create_fail_ms, (int)(arg > 5000 ? 5000 : arg ? arg : -1), __ATOMIC_RELEASE); return 0; }
#ifdef __x86_64__
    /* ops 40-42, direct system calls (syscall.cpp, tests/syscall.c). 40: a host thread started with every signal
     * blocked gets a TEB (as a GL/Vulkan debug callback's thread does), then makes system calls outside libc (an
     * inline one, ld.so's in a dlopen): 1 if it lived. 41: arg ms of host system calls outside libc (each one
     * repeated by tt_sud_host_entry). 42: the low 32 bits of tt_sud_host_entry's address. 43: the calling thread's
     * tt_sud_resume slots in use, with arg 1 the low 32 bits of the place of its last caught system call. 44: see below. */
    if (op == 40) {
        pthread_t th; sigset_t all, old; sigfillset(&all);
        pthread_sigmask(SIG_SETMASK, &all, &old);
        int ok = pthread_create(&th, NULL, [](void *) -> void * {
            tt_ensure_thread();
            long r;
            __asm__ volatile("syscall" : "=a"(r) : "a"((long)SYS_getpid) : "rcx", "r11", "memory");
            void *h = (dlopen)(dl_test_lib(), RTLD_NOW | RTLD_LOCAL);
            if (h) (dlclose)(h);
            return (void *)(uintptr_t)(r == getpid() && h);
        }, NULL);
        pthread_sigmask(SIG_SETMASK, &old, NULL);
        void *res = NULL;
        if (ok || pthread_join(th, &res)) return -1;
        return (LONG)(uintptr_t)res;
    }
    if (op == 41) {
        LONG n = 0;
        for (uint64_t end = tt_monotonic_100ns_ms() + (uint64_t)arg * 10000; tt_monotonic_100ns_ms() < end; n++)
            for (int k = 0; k < 64; k++) { long r; __asm__ volatile("syscall" : "=a"(r) : "a"((long)SYS_getppid) : "rcx", "r11", "memory"); }
        return n;
    }
    if (op == 42) {
        if (arg == 1) return (LONG)__atomic_load_n(&susp_host_entry_stops, __ATOMIC_RELAXED);
        extern char tt_sud_host_entry[];
        return (LONG)((uintptr_t)tt_sud_host_entry & 0xFFFFFFFFu);
    }
    if (op == 43 && arg) { extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_resume[]; return (LONGLONG)(uint32_t)tt_sud_resume[0]; }
    if (op == 43) { extern long tt_syscall_resume_depth(void); return (LONG)tt_syscall_resume_depth(); }   /* resume slots in use */
    if (op == 44) { extern uintptr_t tt_syscall_host_syscall_pc(void); return (LONG)(uint32_t)(tt_syscall_host_syscall_pc() >> (arg ? 32 : 0)); }   /* the host entry's syscall (arg 0 low, 1 high half) */
    if (op == 45) {   /* stops in the host entry answer "busy" and fault under tt_unwind_guard (arg 1) or not (0): the faults so far */
        __atomic_store_n(&guard_fault_test, arg ? 1 : 0, __ATOMIC_RELAXED);
        return __atomic_load_n(&guard_faults, __ATOMIC_RELAXED);
    }
#endif
    if (op == 46) {   /* context_merge: one XMM register changed, every other register keeps its live value */
        static CONTEXT now, set, shown, live;
        memset(&shown, 0x11, sizeof shown); memset(&live, 0x22, sizeof live);
        set = shown; now = live;
#ifdef __x86_64__
        memset(&set.FltSave.XmmRegisters[3], 0x33, 16);
        context_merge(&now, &set, &shown);
        CONTEXT want = live; memset(&want.FltSave.XmmRegisters[3], 0x33, 16);
#else
        memset(set.ExtendedRegisters + 160 + 3 * 16, 0x33, 16);
        context_merge(&now, &set, &shown);
        CONTEXT want = live; memset(want.ExtendedRegisters + 160 + 3 * 16, 0x33, 16);
#endif
        return memcmp(&now, &want, sizeof now) ? 1 : 0;
    }
    if (op == 47) {   /* 32-bit non-LAA test hook: punch a 16 MiB hole above user_limit (arg 0), and with arg 1 also poison glibc's stack_cache */
#ifndef __x86_64__
        uintptr_t lim = tt_max_app_address();
        if (lim >= 0xFFFEFFFFu) return 0;
        FILE *f = fopen("/proc/self/maps", "re");
        if (!f) return 0;
        uintptr_t hole = 0;
        std::string line;
        while (tt_getline_str(f, line)) {
            char *end = NULL;
            uintptr_t lo = strtoul(line.c_str(), &end, 16);
            uintptr_t hi = (end && *end == '-') ? strtoul(end + 1, &end, 16) : 0;
            while (end && *end == ' ') end++;
            uintptr_t start = lo > (lim + 1) ? lo : (lim + 1);
            if (hi > start && hi - start >= (24u << 20) && end && !strncmp(end, "---p", 4)) {
                /* Pick near the top of the high seal (just below mmap_base, e.g. ~0xf5xxxxxx),
                 * matching where Vulkan/PipeWire holes open and where Linux top-down mmap lands first. */
                hole = (hi - (18u << 20)) & ~(uintptr_t)0xFFFFu;
                break;
            }
        }
        fclose(f);
        if (!hole) return 0;
        if (syscall(SYS_munmap, (void *)hole, (size_t)(16u << 20)) != 0) return 0;
        if (arg == 0) return (LONGLONG)hole;
        /* Poison glibc's stack_cache with a 2 MiB host-thread stack landing inside the high hole. */
        pthread_attr_t a; pthread_attr_init(&a);
        pthread_attr_setstacksize(&a, 2u << 20);
        pthread_t th;
        uintptr_t sp = 0;
        if (pthread_create(&th, &a, [](void *p) -> void * {
            int local = 0;
            *(uintptr_t *)p = (uintptr_t)&local;
            return NULL;
        }, &sp) == 0) {
            pthread_join(th, NULL);
        }
        pthread_attr_destroy(&a);
        return (LONGLONG)sp;
#else
        (void)arg;
        return 0;
#endif
    }
    static __thread uint64_t cb_addr;
    if (op == 48 || op == 49 || op == 51) {
        /* Region-mutex UnwindLock test hook: 48 sets callback low32, 49 sets high32 and invokes under
         * tt::UnwindLock on a region mutex, 51 checks the mutex is unlocked and returns tt_nosuspend. */
        static pthread_mutex_t rgn_mu = PTHREAD_MUTEX_INITIALIZER;
        if (op == 48) { cb_addr = (uint64_t)arg; return 0; }
        if (op == 49) {
            cb_addr = (cb_addr & 0xFFFFFFFFull) | ((uint64_t)arg << 32);
            tt::UnwindLock l(rgn_mu);
            ((void (WINAPI *)(void))(uintptr_t)cb_addr)();
            return 0;
        }
        if (pthread_mutex_trylock(&rgn_mu) != 0) return -999;
        pthread_mutex_unlock(&rgn_mu);
        return tt_nosuspend;
    }
    static DWORD out_ms;
    if (op == 53) { out_ms = arg; return 0; }
    if (op == 54) {   /* a call that finishes, about to call the program (op 48's address, arg: its high half): sleeps right before, for op 53's ms */
        static pthread_mutex_t call_mu = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
        cb_addr = (cb_addr & 0xFFFFFFFFull) | ((uint64_t)arg << 32);
        tt::CallLock l(&call_mu);
        tt::CallOut app;
        struct timespec ts = { (time_t)(out_ms / 1000), (long)(out_ms % 1000) * 1000000 };
        while (nanosleep(&ts, &ts) < 0 && errno == EINTR) { }
        ((void (WINAPI *)(void))(uintptr_t)cb_addr)();
        return 0;
    }
    return -1;
}
static WINAPI BOOL tt_GetThreadPriorityBoost(HANDLE h, BOOL *disabled)
{
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_from_handle_rights(h, href, &rights);
    const bool remote = !t && href && href->type == TT_OBJ_THREAD && tt_thread_obj_remote(href.get());
    if (!t && !remote) { tt_set_last_error(ERROR_INVALID_HANDLE); return FALSE; }
    if (!tt_rights_any(rights, 0x40u /* THREAD_QUERY_INFORMATION */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return FALSE; }
    if (!disabled || !tt_mem_writable(disabled, sizeof *disabled)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    BOOL val = FALSE;
    if (remote) {   /* bug: ERROR_INVALID_HANDLE for a thread of another process */
        extern bool tt_rthread_boost(tt_object *t, DWORD arg, DWORD *out);
        DWORD v;
        if (!tt_rthread_boost(href.get(), 0, &v)) return FALSE;
        val = (BOOL)v;
    } else {
        extern bool tt_thread_boost_get(const tt_thread *t);
        val = tt_thread_boost_get(t) ? TRUE : FALSE;
    }
    if (!tt_poke(disabled, val)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}
/* GetThreadContext/SetThreadContext for another thread: its saved registers while suspended
 * (a running thread is stopped for the copy, as the registers would be stale anyway) */
/* another thread's context: 0 or a Win32 error (no TEB needed: the handle broker does this for the parent on our
 * main thread) */
static inline DWORD apply_exception_request_flags(DWORD f, DWORD active_bit)
{
    DWORD out = f | CONTEXT_ARCH;
    if (f & 0x40000000u /* CONTEXT_EXCEPTION_REQUEST */) {
        out &= ~(DWORD)0x18000000u; /* clear CONTEXT_SERVICE_ACTIVE | CONTEXT_EXCEPTION_ACTIVE */
        out |= 0x80000000u | active_bit; /* CONTEXT_EXCEPTION_REPORTING | active_bit */
    }
    return out;
}
static DWORD thread_context_regs(tt_thread *t, CONTEXT *c, bool set, tt_ymm *ymm);
/* ... and its debug registers (CONTEXT_DEBUG_REGISTERS: Dr0-3/Dr7 are its hardware breakpoints, debugapi.cpp).
 * ymm: a CONTEXT_XSTATE call's YMM upper halves (tt_ymm) */
#ifdef __x86_64__
static inline void sync_mxcsr_set(CONTEXT *dst, const CONTEXT *src, DWORD prev_mxcsr, DWORD prev_flt_mxcsr)
{
    if (src->MxCsr != prev_mxcsr) dst->FltSave.MxCsr = dst->MxCsr = src->MxCsr;
    else if (src->FltSave.MxCsr != prev_flt_mxcsr) dst->MxCsr = dst->FltSave.MxCsr = src->FltSave.MxCsr;
    else dst->FltSave.MxCsr = dst->MxCsr;
}
#endif
extern bool tt_dbg_thread_context_ex(tt_thread *t, CONTEXT *c, bool set, tt_ymm *ymm);
DWORD tt_process::thread_context(tt_thread *t, CONTEXT *c, bool set, tt_ymm *ymm)
{
    if (!c) return ERROR_NOACCESS;
    if (!set && !tt_mem_writable(c, sizeof *c)) return ERROR_NOACCESS;
    alignas(16) CONTEXT local;
    if (!tt_peek_copy(&local, c, sizeof local)) return ERROR_NOACCESS;
    /* stopped at a debug event: dbg_ctx already carries its own DRs; do NOT clobber with live t->dr[] */
    if (__atomic_load_n(&t->dbg_ctx, __ATOMIC_ACQUIRE)) {
        DWORD req_f = local.ContextFlags;
        if (::tt_dbg_thread_context_ex(t, &local, set, ymm)) {
            if (!set) {
                local.ContextFlags = apply_exception_request_flags(req_f, 0x08000000u /* CONTEXT_EXCEPTION_ACTIVE */);
                if (!tt_mem_writable(c, sizeof *c) || !tt_poke_copy(c, &local, sizeof local)) return ERROR_NOACCESS;
            }
            return 0;
        }
    }
    DWORD err = thread_context_regs(t, &local, set, ymm);
    if (!err && (local.ContextFlags & (CONTEXT_ARCH | 0x10)) == (CONTEXT_ARCH | 0x10)) {
        if (set) tt_dr_set(t, &local);
        else if (TT_64 || !t->suspended) tt_dr_get(t, &local);   /* (x86, a thread that never ran: just what was set, recorded; it is in c already) */
    }
    if (!err && !set && (!tt_mem_writable(c, sizeof *c) || !tt_poke_copy(c, &local, sizeof local)))
        return ERROR_NOACCESS;
    return err;
}
/* a Get's YMM upper halves from the thread's (state 1), a Set's into them (pending: applied where it goes on) */
static void ymm_xfer(tt_thread *t, tt_ymm *ymm, bool set)
{
    if (!ymm) return;
    if (!set) { ymm->state = t->susp_ymm ? 1 : 0; if (ymm->state) memcpy(ymm->h, t->susp_ymmh, 256); }
    else if (ymm->state) { memcpy(t->susp_ymmh, ymm->h, 256); t->susp_ymm = 3; }
}
static void resume_thread_locked(tt_thread *t, bool *wake_kuser_out)
{
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return;
    int c = __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) - t->dbg_frozen;
    if (c > 0) {
        if (wake_kuser_out && c == 1 && !t->dbg_frozen && __atomic_load_n(&t->susp_dirty, __ATOMIC_ACQUIRE))
            *wake_kuser_out = true;
        if (__atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
    }
}
struct TempResumeRetire {
    tt_thread *t;
    bool wake_kuser;
    TempResumeRetire *next;
};
TempResumeRetire *g_temp_resume_retired = nullptr;
static TempResumeRetire *g_temp_resume_free = nullptr;
static uint32_t g_temp_resume_free_cnt = 0;
static pthread_mutex_t g_temp_resume_free_lock = PTHREAD_MUTEX_INITIALIZER;

static TempResumeRetire *temp_resume_node_alloc(void)
{
    TempResumeRetire *n = nullptr;
    {
        tt::SysvScopedLock l(g_temp_resume_free_lock);
        if (g_temp_resume_free) {
            n = g_temp_resume_free;
            g_temp_resume_free = n->next;
            g_temp_resume_free_cnt--;
        }
    }
    if (!n) n = new (std::nothrow) TempResumeRetire();
    if (n) { n->t = nullptr; n->wake_kuser = false; n->next = nullptr; }
    return n;
}
static void temp_resume_node_free(TempResumeRetire *n)
{
    if (!n) return;
    {
        tt::SysvScopedLock l(g_temp_resume_free_lock);
        if (g_temp_resume_free_cnt < 64) {
            n->t = nullptr;
            n->wake_kuser = false;
            n->next = g_temp_resume_free;
            g_temp_resume_free = n;
            g_temp_resume_free_cnt++;
            return;
        }
    }
    delete n;
}
WINAPI __attribute__((noinline, cold)) void tt_temp_resume_drain_retired_slow(void)
{
    if (__builtin_expect(!__atomic_load_n(&g_temp_resume_retired, __ATOMIC_ACQUIRE), 1)) return;
    if (__builtin_expect(tt_nosuspend != 0 || tt_unwind_ending || !tt_thread_has_teb(), 0)) return;
    tt::UnwindUndo repush(nullptr, [](void *p) {
        auto *rem = static_cast<TempResumeRetire *>(p);
        if (!rem) return;
        TempResumeRetire *tail = rem;
        while (tail->next) tail = tail->next;
        TempResumeRetire *h = __atomic_load_n(&g_temp_resume_retired, __ATOMIC_RELAXED);
        do { tail->next = h; }
        while (!__atomic_compare_exchange_n(&g_temp_resume_retired, &h, rem, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
    }, /*at_end=*/true);
    TempResumeRetire *list = nullptr;
    {
        tt::NoStop ns;
        list = __atomic_exchange_n(&g_temp_resume_retired, (TempResumeRetire *)nullptr, __ATOMIC_SEQ_CST);
        repush.held(list);
    }
    while (list) {
        TempResumeRetire *rn = list;
        if (rn->wake_kuser) {
            tt_kuser_woke();
            rn->wake_kuser = false;
        }
        if (tt_thread *t = rn->t) {
            rn->t = nullptr;
            __atomic_signal_fence(__ATOMIC_SEQ_CST);
            tt_thread_unref(t);
        }
        {
            tt::NoStop ns;
            list = rn->next;
            rn->next = nullptr;
            repush.held(list);
        }
        temp_resume_node_free(rn);
    }
    repush.end();
}
/* Runs in at_end=true (tt_undo_thread_ended / TLS teardown): PlainLock-only, deferring tt_kuser_woke and tt_thread_unref. */
static void temp_resume_undo(void *p)
{
    auto *rn = (TempResumeRetire *)p;
    if (!rn) return;
    tt_thread *t = rn->t;
    if (t) {
        bool wake_kuser = false;
        {
            tt::PlainLock pl(suspend_lock);
            resume_thread_locked(t, &wake_kuser);
        }
        rn->wake_kuser = wake_kuser;
    }
    TempResumeRetire *head = __atomic_load_n(&g_temp_resume_retired, __ATOMIC_RELAXED);
    do { rn->next = head; }
    while (!__atomic_compare_exchange_n(&g_temp_resume_retired, &head, rn, true, __ATOMIC_RELEASE, __ATOMIC_RELAXED));
}
/* Sole caller tt_process::thread_context already probed/copied guest CONTEXT into host stack buffer c. */
static DWORD thread_context_regs(tt_thread *t, CONTEXT *c, bool set, tt_ymm *ymm)
{
    struct TempResume {
        tt::UnwindUndo undo;
        TempResumeRetire *held = nullptr;
        [[gnu::always_inline]] TempResume() : undo(nullptr, temp_resume_undo, /*at_end=*/true) {}
        /* Caller holds suspend_lock so suspend_thread + undo arm is atomic w.r.t. TerminateThread. */
        void arm_locked(tt_thread *thr, TempResumeRetire *rn)
        {
            tt_nosuspend_enter();
            tt_thread_ref(thr);
            rn->t = thr;
            rn->wake_kuser = false;
            rn->next = nullptr;
            held = rn;
            undo.held(rn);
            tt_nosuspend_leave();
        }
        void disarm()
        {
            bool wake_kuser = false;
            pthread_mutex_lock(&suspend_lock);
            tt_nosuspend_enter();
            TempResumeRetire *rn = held;
            held = nullptr;
            undo.held(nullptr);
            undo.end();
            tt_nosuspend_leave();
            tt_thread *thr = rn ? rn->t : nullptr;
            if (thr) resume_thread_locked(thr, &wake_kuser);
            pthread_mutex_unlock(&suspend_lock);
            if (wake_kuser) tt_kuser_woke();
            if (thr) tt_thread_unref(thr);
            if (rn) temp_resume_node_free(rn);
            tt_temp_resume_drain_retired();
        }
        [[gnu::always_inline]] ~TempResume() { if (held) disarm(); }
    } temp_guard;
    /* stopped at a debug event: the context of the event (the exception's; what a debugger changes there is where the
     * thread goes on), not the registers of the wait it sits in */
    extern bool tt_dbg_thread_context_ex(tt_thread *t, CONTEXT *c, bool set, tt_ymm *ymm);
    if (__atomic_load_n(&t->dbg_ctx, __ATOMIC_ACQUIRE)) {
        DWORD req_f = c->ContextFlags;
        if (tt_dbg_thread_context_ex(t, c, set, ymm)) {
            if (!set) c->ContextFlags = apply_exception_request_flags(req_f, 0x08000000u /* CONTEXT_EXCEPTION_ACTIVE */);
            return 0;
        }
    }
    /* Created suspended and not started yet: its initial context, which a SetThreadContext changes for the start
     * (thread_trampoline). (Bug: both calls failed with ERROR_NOT_SUPPORTED; before that, with a SuspendThread
     * on top, they waited 250 ms and read a context that was never allocated.) */
    if (t->suspended || t->dbg_gate) {   /* (dbg_gate: held before its start by a debugger's freeze, freeze_gate) */
        tt_thread_id(t);   /* it has bound: its stack is known */
        DWORD f = c->ContextFlags;
        CONTEXT local;
        if (set) local = *c;
        bool oom = false;
        pthread_mutex_lock(&suspend_lock);
        bool unstarted = !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
                         ((t->suspended && __atomic_load_n(&t->resume_futex, __ATOMIC_ACQUIRE) == START_SUSPENDED) || t->dbg_gate);
        if (unstarted) {
            CONTEXT init, *s = t->init_ctx;
            if (!s) { initial_context(t, &init); s = &init; }
            extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
            if (!set) {
                local = *s;
                ymm_xfer(t, ymm, false);
            }
            else if (!t->init_ctx && !(t->init_ctx = (CONTEXT *)aligned_alloc(16, (sizeof(CONTEXT) + 15) & ~(size_t)15))) {
                unstarted = false;
                oom = true;
            }
            else {
                if (s == &init) *t->init_ctx = init;
                DWORD all = t->init_ctx->ContextFlags;
                DWORD sf = (f & CONTEXT_ARCH) == CONTEXT_ARCH ? (f & ~(DWORD)0xF8000040u) : 0;   /* Set without this architecture's bit applies nothing and succeeds */
#ifdef __x86_64__
                DWORD prev_mx = t->init_ctx->MxCsr, prev_fmx = t->init_ctx->FltSave.MxCsr;
#endif
                if (sf) tt_context_copy(t->init_ctx, &local, sf);
#ifdef __x86_64__
                if ((sf & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT)
                    sync_mxcsr_set(t->init_ctx, &local, prev_mx, prev_fmx);
#endif
                if ((f & CONTEXT_ARCH) == CONTEXT_ARCH) ymm_xfer(t, ymm, true);   /* loaded at its start (thread_trampoline) */
                t->init_ctx->ContextFlags = all;
            }
        }
        pthread_mutex_unlock(&suspend_lock);
        if (unstarted) {
            if (!set) {
                extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
                if ((f & CONTEXT_ARCH) == CONTEXT_ARCH) tt_context_copy(c, &local, f & ~(DWORD)0x40 /* the XSTATE part: ymm */);
#ifdef __x86_64__
                if ((f & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) c->FltSave.MxCsr = c->MxCsr;
#endif
                c->ContextFlags = apply_exception_request_flags(f, 0x08000000u /* CONTEXT_EXCEPTION_ACTIVE */);
            }
            return 0;
        }
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) return ERROR_ACCESS_DENIED;   /* terminated before it ran */
        if (oom || t->suspended) return ERROR_NOT_ENOUGH_MEMORY;
    }
    if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) {
        if (t->suspended) return ERROR_NOT_SUPPORTED;   /* not started */
        if (t->finished) return ERROR_ACCESS_DENIED;
        tt_temp_resume_drain_retired();
        TempResumeRetire *rn = temp_resume_node_alloc();
        if (!rn) return ERROR_NOT_ENOUGH_MEMORY;
        pthread_mutex_lock(&suspend_lock);
        if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
            pthread_mutex_unlock(&suspend_lock);
            temp_resume_node_free(rn);
            return ERROR_ACCESS_DENIED;
        }
        DWORD prev = (DWORD)(t->susp_count - t->dbg_frozen) + (t->suspended ? 1 : 0);
        if (prev >= 127) {
            pthread_mutex_unlock(&suspend_lock);
            temp_resume_node_free(rn);
            return 156 /* ERROR_SIGNAL_REFUSED */;
        }
        uint32_t gen = 0;
        bool need_wait = suspend_begin(t, &gen);
        bool signalled = !need_wait || suspend_signal(t);
        if (signalled) temp_guard.arm_locked(t, rn);
        if (need_wait && signalled) {
            tt_thread_ref(t);
            pthread_mutex_unlock(&suspend_lock);
            suspend_wait(t, gen, tt_monotonic_100ns_ms(), 0);
            pthread_mutex_lock(&suspend_lock);
            tt_thread_unref(t);
        }
        if (!signalled || (need_wait && __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) &&
                           (int32_t)(__atomic_load_n(&t->susp_ack, __ATOMIC_ACQUIRE) - gen) < 0)) {
            if (!signalled) {
                if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0 &&
                    __atomic_sub_fetch(&t->susp_count, 1, __ATOMIC_ACQ_REL) == 0) susp_release(t);
                pthread_mutex_unlock(&suspend_lock);
                temp_resume_node_free(rn);
            } else {
                pthread_mutex_unlock(&suspend_lock);
                temp_guard.disarm();
            }
            return ERROR_ACCESS_DENIED;
        }
        pthread_mutex_unlock(&suspend_lock);
        if (t == main_thread && tt_spawn_info)
            __atomic_fetch_or(&tt_spawn_info->flags, TT_SPAWN_EXT_SUSPENDED, __ATOMIC_RELEASE);
    }
    /* Created suspended and not started yet: it has no registers of its own so far. (Bug: with a SuspendThread
     * on top of CREATE_SUSPENDED the call waited 250 ms and then read a context that was never allocated.) */
    if (t->suspended || !__atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE)) return ERROR_NOT_SUPPORTED;
    asleep_to_handler(t);
    /* A suspended thread that has not stopped yet (it saw the request inside a no-suspend region, susp_in 2 or
     * 4): wait for the stop via futex on t->susp_in (zero 50 us nanosleep polling), as Windows' GetThreadContext
     * waits for the thread to leave the kernel. If it stays in there (250 ms), Get returns what it was doing when
     * the request arrived and Set is applied when it stops. */
    if (!t->susp_slow && (__atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) & 3u) != 1u &&
        !__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) && __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) > 0) {
        tt::UnwindUndo wait_u(nullptr, susp_in_waiter_undo, /*at_end=*/true);
        tt_nosuspend_enter();
        __atomic_add_fetch(&g_susp_in_waiters, 1u, __ATOMIC_SEQ_CST);
        wait_u.held((void *)1);
        tt_nosuspend_leave();
        const uint64_t start = tt_monotonic_100ns_ms();
        for (;;) {
            uint32_t st = __atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE);
            if ((st & 3u) == 1u || __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0) break;
            uint64_t now = tt_monotonic_100ns_ms();
            if (now - start >= 2500000) { t->susp_slow = true; break; }   /* later calls on this suspension do not wait again */
            uint64_t rem_100ns = 2500000 - (now - start);
            struct timespec nap = { 0, (long)(rem_100ns * 100) };
            futex_op(&t->susp_in, FUTEX_WAIT_PRIVATE, (int)st, &nap);
        }
        tt_nosuspend_enter();
        wait_u.held(nullptr);
        wait_u.end();
        __atomic_sub_fetch(&g_susp_in_waiters, 1u, __ATOMIC_SEQ_CST);
        tt_nosuspend_leave();
    }
    DWORD f = c->ContextFlags;
    CONTEXT mine;
    if (set) mine = *c;
    DWORD err = 0;
    DWORD exc_active = 0;
    pthread_mutex_lock(&suspend_lock);
    /* H45-SIB-04: re-check TT_SUSP_IN_SLEEP under suspend_lock in case a concurrent SuspendThread parked t after L3745. */
    while (__atomic_load_n(&t->susp_in, __ATOMIC_ACQUIRE) == TT_SUSP_IN_SLEEP)
        tt_asleep_to_handler_locked(t, false);
    susp_ctx_lock(t);
    CONTEXT *sctx = __atomic_load_n(&t->susp_ctx, __ATOMIC_ACQUIRE);
    CONTEXT *sshown = __atomic_load_n(&t->susp_shown, __ATOMIC_ACQUIRE);
    if (__atomic_load_n(&t->finished, __ATOMIC_ACQUIRE)) {
        err = ERROR_ACCESS_DENIED;
    } else if (__atomic_load_n(&t->susp_count, __ATOMIC_ACQUIRE) <= 0 || t->suspended || !sctx) {
        err = ERROR_NOT_SUPPORTED;
    } else if (!set) {
        mine = *sctx;
        if (!TT_64 && (sctx->SegCs & 0xFFFF) == 0x33) exc_active = 0x08000000u; /* CONTEXT_EXCEPTION_ACTIVE */
        else if (t->susp_pe || t->susp_rgn) exc_active = 0x10000000u; /* CONTEXT_SERVICE_ACTIVE */
        ymm_xfer(t, ymm, false);
        if (t->susp_rgn) __atomic_store_n(&t->susp_seen, true, __ATOMIC_RELAXED);
    } else {
        CONTEXT *s = sctx;
        extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
        DWORD had = t->susp_dirty ? s->ContextFlags : 0;
        bool resv = t->susp_pe && !t->susp_pe_pend && !t->susp_pe_resv && sshown;
        CONTEXT keep;
        if (resv) memcpy(&keep, s, sizeof keep);
        if ((f & CONTEXT_ARCH) != CONTEXT_ARCH) f = 0;   /* as for the unstarted thread above: nothing applied, no bad flags kept */
        DWORD sf = f & ~(DWORD)0xF8000044u;   /* (the segment registers, 4, are ignored: recorded q1440.*.SetThreadContext.*) */
#ifdef __x86_64__
        DWORD prev_mx = s->MxCsr, prev_fmx = s->FltSave.MxCsr;
#endif
        if (sf) tt_context_copy(s, &mine, sf);
#ifdef __x86_64__
        if ((sf & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT)
            sync_mxcsr_set(s, &mine, prev_mx, prev_fmx);
#endif
        /* (bug: a second call with other flags replaced the first one's, whose registers were then not applied) */
        s->ContextFlags = had | sf;
        bool ymm_set = f && ymm && ymm->state;
        /* applies on the return to the program: a record for it now, or the Set fails (more than PE_RECS pending) */
        if (resv && (pe_changed(s, sshown) || ymm_set) && !pe_reserve(t)) { memcpy(s, &keep, sizeof keep); err = ERROR_NO_SYSTEM_RESOURCES; }
        else { __atomic_store_n(&t->susp_dirty, true, __ATOMIC_RELEASE); if (ymm_set) ymm_xfer(t, ymm, true); }
    }
    susp_ctx_unlock(t);
    pthread_mutex_unlock(&suspend_lock);
    if (!err && !set) {
        extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
        mine.ContextFlags = CONTEXT_ARCH | (TT_64 ? 0x1Fu : 0x3Fu);
        if ((f & CONTEXT_ARCH) == CONTEXT_ARCH) tt_context_copy(c, &mine, f & ~(DWORD)0x40);
#ifdef __x86_64__
        if ((f & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) c->FltSave.MxCsr = c->MxCsr;
#endif
        c->ContextFlags = apply_exception_request_flags(f, exc_active);
    }
    return err;
}
#ifndef __x86_64__
extern "C" void __attribute__((noreturn)) tt_restore_context_self32(CONTEXT *ctx, const uint8_t *ymmh);
#endif
BOOL tt_thread_context(HANDLE h, CONTEXT *c, bool set, tt_self_context *self, tt_ymm *ymm)
{
    tt_temp_resume_drain_retired();
    tt::Ref href; DWORD rights = 0; tt_thread *t = thread_from_handle_rights(h, href, &rights);
    if (!t && href && tt_thread_obj_remote(href.get()) && c) {   /* a child's primary thread, another process's */
        if (!tt_rights_any(rights, set ? 0x10 : 0x8 /* THREAD_SET/GET_CONTEXT */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022u /* STATUS_ACCESS_DENIED */); return FALSE; }
        if (!set && !tt_mem_writable(c, sizeof *c)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        tt_ctx_ymm<CONTEXT> a;   /* (c is the program's: only the CONTEXT itself) */
        if (!tt_peek_copy(&a.c, c, sizeof a.c)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        const DWORD xs = a.c.ContextFlags & TT_CTX_XSTATE;
        if (!ymm) a.c.ContextFlags &= ~TT_CTX_XSTATE;
        else if (set) a.y = *ymm;
        else a.y.state = 0;
        if (!tt_rthread_context(href.get(), &a.c, set)) return FALSE;
        if (!set) {
            a.c.ContextFlags |= xs;
            if (!tt_mem_writable(c, sizeof *c) || !tt_poke_copy(c, &a.c, sizeof a.c)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
            if (ymm) *ymm = a.y;
        }
        return TRUE;
    }
    if (!t || !c) { tt_set_last_nt_error((NTSTATUS)0xC0000008u /* STATUS_INVALID_HANDLE */); return FALSE; }
    if (!tt_rights_any(rights, set ? 0x10 : 0x8 /* THREAD_SET/GET_CONTEXT */)) { tt_set_last_nt_error((NTSTATUS)0xC0000022u /* STATUS_ACCESS_DENIED */); return FALSE; }
    if (!set && !tt_mem_writable(c, sizeof *c)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    alignas(16) CONTEXT local;
    if (!tt_peek_copy(&local, c, sizeof local)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    /* WOW64 rejects CONTEXT_i386 combined with unsupported/other-arch flags (e.g. 0xFFFFFFFF) */
    if (!TT_64 && (local.ContextFlags & CONTEXT_ARCH) == CONTEXT_ARCH && (local.ContextFlags & ~0xF801007Fu)) {
        tt_set_last_nt_error((NTSTATUS)0xC000000Du /* STATUS_INVALID_PARAMETER */);
        return FALSE;
    }
    if (t == tt_current()) {
        DWORD f = local.ContextFlags;
        if (set) {
            /* By the parts asked for, as Windows: none of them (ContextFlags 0, or the architecture bit alone) changes
             * nothing and succeeds. (Bug: only the debug registers alone were accepted, everything else was
             * ERROR_NOT_SUPPORTED: a packer's call with ContextFlags 0 failed and it gave up.) The debug registers
             * are the thread's hardware breakpoints. The control, integer and floating point parts are what the
             * call returns to the program with: they go into the frame captured at the call's entry (self), which
             * the entry then leaves through. Without one (32-bit; a caller inside the runtime) these stay
             * ERROR_NOT_SUPPORTED, and nothing is applied. Segments are accepted and left as they are. The XSTATE
             * part's YMM upper halves go into the frame (x64: the entry loads them on the way out) or, 32-bit, into
             * the registers. */
            /* the debug registers alone through the pseudo handle: also without this architecture's bit (recorded, q1440.handler.SetThreadContext) */
            DWORD parts = (f & CONTEXT_ARCH) == CONTEXT_ARCH ? f & ~(DWORD)CONTEXT_ARCH : h == (HANDLE)(LONG_PTR)-2 && (f & ~0x00110000u) == 0x10u ? 0x10u : 0;
            DWORD regs = parts & (TT_64 ? 0x0Bu : 0x2Bu);   /* control, integer, floating point (32-bit: + extended registers) */
#ifdef __x86_64__
            if (regs && !self) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
            if (parts & 0x10) tt_dr_set(t, &local);
            if ((parts & 0x40) && ymm && ymm->state) {
                if (self) memcpy(self->ymmh, ymm->h, 256);
                else tt_ymmh_load(ymm->h);
            }
            if (regs) {
                CONTEXT *d = &self->ctx;
                if (regs & 1) { d->Rip = local.Rip; d->Rsp = local.Rsp; d->EFlags = local.EFlags; d->SegCs = local.SegCs; }
                /* a system call's frame has the non-volatile registers only: the volatile ones are the kernel's on
                 * return, rax the status (Windows reports such a frame as CONTEXT_SERVICE_ACTIVE) */
                if (regs & 2) {
                    d->Rbx = local.Rbx; d->Rbp = local.Rbp; d->Rsi = local.Rsi; d->Rdi = local.Rdi;
                    d->R12 = local.R12; d->R13 = local.R13; d->R14 = local.R14; d->R15 = local.R15;
                }
                if (regs & 8) {
                    DWORD prev_mx = d->MxCsr, prev_fmx = d->FltSave.MxCsr;
                    memcpy(&d->FltSave, &local.FltSave, sizeof d->FltSave);
                    d->MxCsr = local.MxCsr;
                    sync_mxcsr_set(d, &local, prev_mx, prev_fmx);
                }
                self->apply = 1;
            }
#else
            if ((regs & 2u) && !(regs & 1u) && !self) { tt_set_last_error(ERROR_NOT_SUPPORTED); return FALSE; }
            if (parts & 0x10) tt_dr_set(t, &local);
            if (regs & 1u) {
                extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
                extern void tt_capture_fp_context32(CONTEXT *ctx);
                alignas(16) CONTEXT sc{};
                tt_capture_context_self(&sc);
                tt_capture_fp_context32(&sc);
                tt_context_copy(&sc, &local, CONTEXT_ARCH | regs);
                /* tt_dr_set(t, &local) already applied parts & 0x10u above; omit 0x10u here because sc.Dr0..Dr7 are zeroed */
                sc.ContextFlags = CONTEXT_ARCH | regs;
                tt_restore_context_self32(&sc, ((parts & 0x40u) && ymm && ymm->state) ? ymm->h : nullptr);
            }
            if (regs & 0x28u) {
                extern void tt_apply_fp_context32(const CONTEXT *ctx, DWORD regs_mask);
                tt_apply_fp_context32(&local, regs);
            }
            if ((parts & 0x40) && ymm && ymm->state) tt_ymmh_load(ymm->h);
#endif
            return TRUE;
        }
        /* through a real handle to itself as through the pseudo handle (bug: ERROR_NOT_SUPPORTED) */
        /* only the parts asked for, as Windows (bug: the capture went into the caller's CONTEXT and replaced
         * all of it, also what the program kept in the parts it did not ask for) */
        extern void tt_context_copy(CONTEXT *d, const CONTEXT *s, DWORD flags);
        CONTEXT now;
        const CONTEXT *src = self ? &self->ctx : &now;
        if (!self) {
            tt_capture_context_self(&now);
#ifndef __x86_64__
            extern void tt_capture_fp_context32(CONTEXT *ctx);
            if ((f & CONTEXT_ARCH) == CONTEXT_ARCH && (f & 0x28u /* CONTEXT_FLOATING_POINT | CONTEXT_EXTENDED_REGISTERS */))
                tt_capture_fp_context32(&now);
#endif
        }
        if ((f & CONTEXT_ARCH) == CONTEXT_ARCH) tt_context_copy(&local, src, f & ~(DWORD)0x50 /* debug: below; no XSTATE part */);
#ifdef __x86_64__
        if ((f & CONTEXT_FLOATING_POINT) == CONTEXT_FLOATING_POINT) local.FltSave.MxCsr = local.MxCsr;
#endif
        local.ContextFlags = apply_exception_request_flags(f, 0x10000000u /* CONTEXT_SERVICE_ACTIVE */);
        if ((f & (CONTEXT_ARCH | 0x10)) == (CONTEXT_ARCH | 0x10)) tt_dr_get(t, &local);
        if (!tt_mem_writable(c, sizeof *c) || !tt_poke_copy(c, &local, sizeof local)) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
        if (ymm) {   /* the YMM upper halves as the call found them (x64: its entry took them), else as they are now */
            if (self) memcpy(ymm->h, self->ymmh, 256);
            else tt_ymmh_save(ymm->h);
            ymm->state = 1;
        }
        return TRUE;
    }
    DWORD err = thread_context(t, &local, set, ymm);
    if (err) { tt_set_last_error(err); return FALSE; }
    if (!set && (!tt_mem_writable(c, sizeof *c) || !tt_poke_copy(c, &local, sizeof local))) { tt_set_last_error(ERROR_NOACCESS); return FALSE; }
    return TRUE;
}

struct tt_fiber_park;
extern "C" void tt_fiber_thread_exiting(tt_thread *t, uintptr_t cur_sp);
extern "C" void tt_call_at_sp(void (*fn)(void *), void *arg, uintptr_t sp);
extern __thread sigjmp_buf *tt_teardown_exit_jmp;
extern __thread uintptr_t tt_exit_sp;
struct main_exit_park_arg { tt_thread *t; DWORD code; };
static void __attribute__((noreturn)) main_thread_finish_and_park(void *p)
{
    main_exit_park_arg a = *(main_exit_park_arg *)p;
    tt_fiber_thread_exiting(a.t, (uintptr_t)__builtin_frame_address(0));
    thread_list_remove(a.t);
    tt_thread_finished(a.t);
    tt_spawn_main_ended(a.code);   /* the parent's handle of it */
    for (;;) pause();   /* main() joins this pthread: it never returns */
}
/* The main thread may end before the others (Windows): it detaches like any thread and stays parked;
 * the process ends with the last thread */
static void __attribute__((noreturn)) main_thread_exit(tt_thread *t, DWORD code)
{
    t->exit_code = code;
    drop_live(t, code);
    sigjmp_buf td_jb;
    tt_teardown_exit_jmp = &td_jb;
    if (!sigsetjmp(td_jb, 0)) {
        { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(true); }
        { extern void tt_thread_shutdown_detach(tt_thread *t); tt_thread_shutdown_detach(t); }
        if (tt_dbg_on) tt_dbg_thread_exit(t, t->exit_code);
        { extern void tt_user_thread_exit(tt_thread *); tt_user_thread_exit(t); }   /* user32: message queue, raw input scratch */
    } else {
        { extern void tt_ole_errorinfo_clear(bool allow_guest); tt_ole_errorinfo_clear(false); }
        { extern void tt_user_thread_terminated(tt_thread *); tt_user_thread_terminated(t); }
    }
    tt_teardown_exit_jmp = nullptr;
    /* the program's code on it is done. (Bug: the parent heard of it only at the end; a process that ended meanwhile
     * gave the thread its own exit code.) */
    tt_nosuspend_enter();   /* (whoever stops the thread finds both or neither: tt_thread_terminated_at_exit keeps the code then) */
    tt_thread_end_self(t);
    tt_spawn_main_ending(t, t->exit_code);
    tt_nosuspend_leave();
    { extern void tt_test_io_pause(int when); tt_test_io_pause(3); }
    thread_let_go(t, THREAD_PARKS);
    DWORD ec = t->exit_code;
    /* If exiting while executing on a CreateFiber (or foreign) stack, pivot onto a dedicated scratch
     * stack before tt_fiber_thread_exiting / tt_thread_finished / pause() so unmapping that fiber stack
     * cannot pull the rug out from under main_thread. */
    uintptr_t cur_sp = (uintptr_t)__builtin_frame_address(0);
    bool off_orig_stack = true;
    pthread_attr_t a;
    if (pthread_getattr_np(pthread_self(), &a) == 0) {
        void *lo = nullptr; size_t sz = 0;
        if (pthread_attr_getstack(&a, &lo, &sz) == 0 && lo && sz &&
            cur_sp >= (uintptr_t)lo && cur_sp < (uintptr_t)lo + sz)
            off_orig_stack = false;
        pthread_attr_destroy(&a);
    }
    if (off_orig_stack) {
        constexpr size_t SCRATCH_SZ = 32768;
        void *scratch = malloc(SCRATCH_SZ);
        if (scratch) {
            auto *arg = (main_exit_park_arg *)(((uintptr_t)scratch + SCRATCH_SZ - sizeof(main_exit_park_arg)) & ~(uintptr_t)15);
            arg->t = t;
            arg->code = ec;
            uintptr_t sp = ((uintptr_t)arg - 16) & ~(uintptr_t)15;
            tt_call_at_sp((void (*)(void *))main_thread_finish_and_park, arg, sp);
            __builtin_unreachable();
        }
    }
    main_exit_park_arg fallback = { t, ec };
    main_thread_finish_and_park(&fallback);
}
extern void tt_loader_unlock_for_thread_exit(void);
extern void tt_run_special_apcs(void);   /* sync.cpp */
extern __thread uintptr_t tt_special_run;
extern "C" void tt_wait_cancel(tt_thread *t);   /* src/sync.cpp */
extern "C" struct tt_fiber_park *tt_fiber_thread_exiting_off_stack(tt_thread *t, uintptr_t cur_sp);
extern "C" void __attribute__((noreturn)) tt_thread_exit_off_stack(tt_thread *t, DWORD code, struct tt_fiber_park *park, void *exit_jmp);
extern "C" void __attribute__((noreturn)) tt_main_thread_end(tt_thread *t, void (*fn)(void *), void *arg);
extern bool tt_process_in_exit_process(void);
extern void __attribute__((noreturn)) tt_process_shutdown(UINT code);
extern void tt_undo_thread_ended(tt_thread *);
extern WINAPI void tt_retire_obj_drain(void);
WINAPI void __attribute__((noreturn)) tt_process::tt_ExitThread(DWORD code)
{
    if (tt_process_in_exit_process()) tt_process_shutdown((UINT)code);
    tt_thread *t = tt_current();
    t->exit_code = code;
    tt_nosuspend = tt_ns_blocked = 0;   /* called from the program: also from a callback made inside a no-suspend region, which ends here */
    tt_unwind_locks_end();   /* the same for the locks of a call it is in (an exception handler, a callback) */
    tt_loader_unlock_for_thread_exit(); /* release tt_loader_lock if ExitThread was called inside DllMain/TLS callback before siglongjmp */
    if (t->sock_pins || t->sock_waiters) tt_sock_thread_gone(t);   /* from an APC or hook inside a Winsock call: no destructor runs */
    if (t->sio & 3) tt_sio_drop(t);   /* the same for a synchronous I/O wait's mark (tt::SyncIo) */
    if (__atomic_load_n(&t->wait_q, __ATOMIC_RELAXED)) tt_wait_cancel(t);   /* from WndProc inside MsgWaitForMultipleObjects: unlink stack wait blocks before siglongjmp */
    ::tt_undo_thread_ended(t);   /* run at_end=true undos while tt_cur_fiber_tls is live, before DLL_THREAD_DETACH / FLS / siglongjmp */
    ::tt_retire_obj_drain();
    tt_special_run = 0;   /* (called by the routine of one: it is over) */
    if (__builtin_expect(t->special_apcs != NULL, 0)) tt_run_special_apcs();   /* (its call does not return, where they would run) */
    tt_seh_thread_exit();   /* drain VEH call refs & top-level filter guard if ExitThread ran inside a VEH/filter */
#ifdef __x86_64__
    /* Abandon any enclosing tt_ntb_bridge frames (e.g. ExitThread from a hooked Nt* export) before siglongjmp
     * so thread teardown (FLS/TLS/DLL_THREAD_DETACH) cannot collide with a stale tt_ntb_host_rec. */
    tt_ntb_frame = nullptr;
    tt_ntb_host_rec = nullptr;
    if (!tt_ntb_fiber_parked && tt_ntb_stack_top) tt_ntb_stack_cur = tt_ntb_stack_top;
#endif
    if (void *ej = t->exit_jmp) {
        t->exit_jmp = nullptr;
        if (struct tt_fiber_park *park = tt_fiber_thread_exiting_off_stack(t, (uintptr_t)__builtin_frame_address(0)))
            tt_thread_exit_off_stack(t, code, park, ej);
        tt_exit_sp = (uintptr_t)__builtin_frame_address(0);
        tt_real_siglongjmp(*(sigjmp_buf *)ej, 1);
    }
    if (sigjmp_buf *td = tt_teardown_exit_jmp) {
        tt_teardown_exit_jmp = nullptr;
        tt_real_siglongjmp(*td, 1);
    }
    if (t == main_thread) {
        main_exit_park_arg a = { t, code };
        tt_main_thread_end(t, [](void *p) { auto *a = (main_exit_park_arg *)p; main_thread_exit(a->t, a->code); }, &a);
    }
    tt_exit_process((int)code);   /* a host thread that was given a TEB */
}
/* The program's ExitThread and RtlExitUserThread: in a thread of a pool they raise C000071C (recorded: RUN16 AY, RUN25 HX 3). A thread
 * of the pool that is done returns, straight to tt_ExitThread. Recorded only for pool objects of the program: a callback that rtworkq calls
 * from the pool ends its thread, as before (bug: the process ended) */
extern void tt_tp_check_terminate(HANDLE h);   /* process_thread.cpp */
extern bool tt_tp_runs_own_callback(void);     /* threadpool.cpp */
static WINAPI void __attribute__((noreturn)) tt_ExitThread_program(DWORD code)
{
    if (!tt_process_in_exit_process() && !tt_tp_runs_own_callback()) tt_tp_check_terminate(NULL);
    tt_ExitThread(code);
}
#ifdef __x86_64__
/* Restore the Win32 caller's guest stack and non-volatile registers from tt_ntb_bridge's guest_rec
 * (matching tt_ntb_bridge_ret) and tail-jump to tt_ExitThread_program(code) on the guest stack. */
extern "C" void __attribute__((noreturn)) tt_ntb_pivot_exit(void *grec, DWORD code, void *exit_fn);
__asm__(".pushsection .text\n\t.globl tt_ntb_pivot_exit\n\t.hidden tt_ntb_pivot_exit\n\t"
        ".type tt_ntb_pivot_exit, @function\ntt_ntb_pivot_exit:\n\t.cfi_startproc\n\t"
        "movq %rdi, %rsp\n\tmovl %esi, %ecx\n\tmovq %rdx, %rax\n\t"
        "movups 0x00(%rsp), %xmm6\n\tmovups 0x10(%rsp), %xmm7\n\tmovups 0x20(%rsp), %xmm8\n\t"
        "movups 0x30(%rsp), %xmm9\n\tmovups 0x40(%rsp), %xmm10\n\tmovups 0x50(%rsp), %xmm11\n\t"
        "movups 0x60(%rsp), %xmm12\n\tmovups 0x70(%rsp), %xmm13\n\tmovups 0x80(%rsp), %xmm14\n\t"
        "movups 0x90(%rsp), %xmm15\n\taddq $0xa8, %rsp\n\t"
        "popq %r15\n\tpopq %r14\n\tpopq %r13\n\tpopq %r12\n\tpopq %rdi\n\tpopq %rsi\n\tpopq %rbx\n\tpopq %rbp\n\t"
        "jmp *%rax\n\t.cfi_endproc\n\t.size tt_ntb_pivot_exit, .-tt_ntb_pivot_exit\n\t.popsection");
#endif
/* Worker threads of a DLL end with this (VKD3D-Proton does): it must never return */
static WINAPI void __attribute__((noreturn)) tt_FreeLibraryAndExitThread(HMODULE h, DWORD code)
{
    if (!((uintptr_t)h & 3)) {
        static void *s_lud = nullptr;
        if (void *fn = tt_ntdll_hooked(&s_lud, "LdrUnloadDll")) {
            (void)tt_hooked_nt(fn, h);
#ifdef __x86_64__
            tt_ntb_host_frame *hf = tt_ntb_host_rec;
            uintptr_t cur_sp = (uintptr_t)__builtin_frame_address(0);
            if (tt_ntb_on_stack(cur_sp) && hf && hf->guest_rec && !((uintptr_t)hf->guest_rec & 1)) {
                void *grec = hf->guest_rec;
                tt_ntb_frame = hf->prev_ntb_frame;
                tt_ntb_host_rec = hf->prev_host;
                if (!tt_ntb_fiber_parked)
                    tt_ntb_stack_cur = hf->prev_host ? hf->prev_stack_cur : tt_ntb_stack_top;
                tt_ntb_pivot_exit(grec, code, (void *)tt_ExitThread_program);
            }
#endif
            tt_ExitThread_program(code);
        }
    }
    tt_free_library(h);
    tt_ExitThread_program(code);
}

extern "C" WINAPI void tt_RaiseException(DWORD, DWORD, DWORD, const ULONG_PTR *);
static tt_object *const *g_ht_handles;
static const DWORD *g_ht_access;
static int g_ht_state;   /* 0 = uninit, 1 = ready, -1 = unavailable */

static WINAPI __attribute__((noinline, cold)) bool ht_peek_init_ms(void)
{
    tt_handle_table t;
    if (tt_proclist_own_handle_table(&t) && t.handles && t.access) {
        __atomic_store_n(&g_ht_handles, (tt_object *const *)(uintptr_t)t.handles, __ATOMIC_RELAXED);
        __atomic_store_n(&g_ht_access, (const DWORD *)(uintptr_t)t.access, __ATOMIC_RELAXED);
        __atomic_store_n(&g_ht_state, 1, __ATOMIC_RELEASE);
        return true;
    }
    if (tt_main_module) __atomic_store_n(&g_ht_state, -1, __ATOMIC_RELEASE);
    return false;
}
static inline __attribute__((always_inline)) bool ht_peek_ready(void)
{
    int st = __atomic_load_n(&g_ht_state, __ATOMIC_ACQUIRE);
    if (__builtin_expect(st == 1, 1)) return true;
    return st == 0 && ht_peek_init_ms();
}

static WINAPI __attribute__((noinline, cold)) BOOL get_exit_code_thread_slow_ms(HANDLE h, DWORD *code)
{
    DWORD out = STILL_ACTIVE;
    if (h != (HANDLE)(LONG_PTR)-2) {
        DWORD rights = 0;
        tt::Ref o = tt_ref_rights(h, TT_OBJ_THREAD, &rights);
        if (!o) { tt_set_last_nt_error((NTSTATUS)0xC0000008); return FALSE; }
        if (!tt_rights_any(rights, 0x0840 /* THREAD_QUERY_LIMITED_INFORMATION | THREAD_QUERY_INFORMATION */)) {
            tt_set_last_nt_error((NTSTATUS)0xC0000022);
            return FALSE;
        }
        if (tt_thread_obj_remote(o.get())) { DWORD c; out = tt_rthread_ended(o.get(), &c) ? c : STILL_ACTIVE; }
        else out = __atomic_load_n(&o->u.thread.t->finished, __ATOMIC_ACQUIRE) ? __atomic_load_n(&o->u.thread.t->exit_code, __ATOMIC_RELAXED) : STILL_ACTIVE;
    }
    if (!code || !tt_poke_copy(code, &out, sizeof out)) {
        ULONG_PTR ei[2] = { 1, (ULONG_PTR)code };
        tt_RaiseException(0xC0000005u, 0, 2, ei);
        return FALSE;
    }
    return TRUE;
}
static WINAPI __attribute__((no_stack_protector)) BOOL tt_GetExitCodeThread(HANDLE h, DWORD *code)
{
    if (h == (HANDLE)(LONG_PTR)-2) {
        if (__builtin_expect(code != nullptr && tt_poke(code, (DWORD)STILL_ACTIVE), 1)) return TRUE;
        return get_exit_code_thread_slow_ms(h, code);
    }
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v >= 4 && v / 4 < TT_HANDLE_BLOCK && ht_peek_ready(), 1)) {
        uint32_t idx = (uint32_t)(v / 4);
        tt_object *const *ht_h = __atomic_load_n(&g_ht_handles, __ATOMIC_RELAXED);
        const DWORD *ht_a = __atomic_load_n(&g_ht_access, __ATOMIC_RELAXED);
        tt_object *o = __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE);
        if (__builtin_expect(o != nullptr, 1)) {
            uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
            DWORD acc = __atomic_load_n(&ht_a[idx], __ATOMIC_ACQUIRE);
            if (__builtin_expect(!(seq0 & 1u) && (!acc || (acc & 0x0840u)) &&
                                 __atomic_load_n(&o->type, __ATOMIC_ACQUIRE) == TT_OBJ_THREAD, 1)) {
                tt_thread *t = __atomic_load_n(&o->u.thread.t, __ATOMIC_ACQUIRE);
                if (__builtin_expect(t != nullptr, 1)) {
                    /* Re-verify life_seq + slot + liveness BEFORE dereferencing type-stable tt_thread* (prevents cross-type union ABA). */
                    __atomic_signal_fence(__ATOMIC_ACQ_REL);
                    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) == seq0 &&
                                         __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE) == o &&
                                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0, 1)) {
                        int fin = __atomic_load_n(&t->finished, __ATOMIC_ACQUIRE);
                        DWORD out = fin ? __atomic_load_n(&t->exit_code, __ATOMIC_RELAXED) : STILL_ACTIVE;
                        __atomic_signal_fence(__ATOMIC_ACQ_REL);
                        if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) == seq0 &&
                                             __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE) == o &&
                                             __atomic_load_n(&ht_a[idx], __ATOMIC_ACQUIRE) == acc &&
                                             __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0, 1)) {
                            if (__builtin_expect(code != nullptr && tt_poke(code, out), 1)) return TRUE;
                        }
                    }
                }
            }
        }
    }
    return get_exit_code_thread_slow_ms(h, code);
}

static WINAPI __attribute__((noinline, cold)) DWORD get_thread_id_slow_ms(HANDLE h)
{
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_THREAD, &rights);
    if (!o) { tt_set_last_error(ERROR_INVALID_HANDLE); return 0; }
    if (!tt_rights_any(rights, 0x0840 /* THREAD_QUERY_LIMITED_INFORMATION | THREAD_QUERY_INFORMATION */)) {
        tt_set_last_error(ERROR_ACCESS_DENIED);
        return 0;
    }
    if (tt_thread_obj_remote(o.get())) return tt_win_id(tt_rthread_tid(o.get()));   /* a child's primary thread */
    return tt_win_id(tt_thread_id(o->u.thread.t));   /* bug: 0 for a thread that had not started running yet */
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetThreadId(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-2) return tt_win_id((DWORD)__atomic_load_n(&tt_current()->tid, __ATOMIC_RELAXED));
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v >= 4 && v / 4 < TT_HANDLE_BLOCK && ht_peek_ready(), 1)) {
        uint32_t idx = (uint32_t)(v / 4);
        tt_object *const *ht_h = __atomic_load_n(&g_ht_handles, __ATOMIC_RELAXED);
        const DWORD *ht_a = __atomic_load_n(&g_ht_access, __ATOMIC_RELAXED);
        tt_object *o = __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE);
        if (__builtin_expect(o != nullptr, 1)) {
            uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
            DWORD acc = __atomic_load_n(&ht_a[idx], __ATOMIC_ACQUIRE);
            if (__builtin_expect(!(seq0 & 1u) && (!acc || (acc & 0x0840u)) &&
                                 __atomic_load_n(&o->type, __ATOMIC_ACQUIRE) == TT_OBJ_THREAD, 1)) {
                tt_thread *t = __atomic_load_n(&o->u.thread.t, __ATOMIC_ACQUIRE);
                if (__builtin_expect(t != nullptr, 1)) {
                    __atomic_signal_fence(__ATOMIC_ACQ_REL);
                    if (__builtin_expect(__atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) == seq0 &&
                                         __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE) == o &&
                                         __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0, 1)) {
                        pid_t tid = __atomic_load_n(&t->tid, __ATOMIC_ACQUIRE);
                        __atomic_signal_fence(__ATOMIC_ACQ_REL);
                        if (__builtin_expect(tid != 0 &&
                                             __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) == seq0 &&
                                             __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE) == o &&
                                             __atomic_load_n(&ht_a[idx], __ATOMIC_ACQUIRE) == acc &&
                                             __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0, 1))
                            return tt_win_id((DWORD)tid);
                    }
                }
            }
        }
    }
    return get_thread_id_slow_ms(h);
}
static WINAPI DWORD tt_GetCurrentThreadId(void) { return (DWORD)*(volatile ULONG_PTR *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR)); }
static WINAPI DWORD tt_GetCurrentProcessId(void) { return (DWORD)*(volatile ULONG_PTR *)(tt_teb() + TEB_ClientId); }
static WINAPI HANDLE tt_GetCurrentThread(void) { return (HANDLE)(LONG_PTR)-2; }
static WINAPI HANDLE tt_GetCurrentProcess(void) { return (HANDLE)(LONG_PTR)-1; }
#ifndef __x86_64__
/* ntdll exports NtCurrentTeb on x86 only. x86-64 has it inline (gs:[0x30]): neither Windows' ntdll nor Wine's
 * (ntdll.spec: -arch=i386) exports it there, and a program can tell by it that this is not Windows' ntdll */
static WINAPI void *tt_NtCurrentTeb(void) { return tt_teb(); }
TT_EXPORTS("kernel32", process_suspend_teb, TT_X(NtCurrentTeb))
#endif
static WINAPI __attribute__((noinline, cold)) DWORD get_process_id_slow_ms(HANDLE h)
{
    DWORD rights = 0;
    tt::Ref o = tt_ref_rights(h, TT_OBJ_PROCESS, &rights);
    DWORD pid = o ? (DWORD)o->u.process.pid : 0;
    if (pid && !tt_rights_any(rights, 0x1400 /* PROCESS_QUERY_INFORMATION, _LIMITED_ */)) { tt_set_last_error(ERROR_ACCESS_DENIED); return 0; }
    if (!pid) tt_set_last_error(ERROR_INVALID_HANDLE);
    return tt_win_id(pid);
}
static WINAPI __attribute__((no_stack_protector)) DWORD tt_GetProcessId(HANDLE h)
{
    if (h == (HANDLE)(LONG_PTR)-1) return tt_win_id(tt_self_pid());
    uintptr_t v = (uintptr_t)h;
    if (__builtin_expect(v >= 4 && v / 4 < TT_HANDLE_BLOCK && ht_peek_ready(), 1)) {
        uint32_t idx = (uint32_t)(v / 4);
        tt_object *const *ht_h = __atomic_load_n(&g_ht_handles, __ATOMIC_RELAXED);
        const DWORD *ht_a = __atomic_load_n(&g_ht_access, __ATOMIC_RELAXED);
        tt_object *o = __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE);
        if (__builtin_expect(o != nullptr, 1)) {
            uint32_t seq0 = __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE);
            DWORD acc = __atomic_load_n(&ht_a[idx], __ATOMIC_ACQUIRE);
            if (__builtin_expect(!(seq0 & 1u) && (!acc || (acc & 0x1400u)) &&
                                 __atomic_load_n(&o->type, __ATOMIC_ACQUIRE) == TT_OBJ_PROCESS, 1)) {
                DWORD pid = (DWORD)__atomic_load_n(&o->u.process.pid, __ATOMIC_RELAXED);
                __atomic_signal_fence(__ATOMIC_ACQ_REL);
                if (__builtin_expect(pid != 0 &&
                                     __atomic_load_n(&o->life_seq, __ATOMIC_ACQUIRE) == seq0 &&
                                     __atomic_load_n(&ht_h[idx], __ATOMIC_ACQUIRE) == o &&
                                     __atomic_load_n(&ht_a[idx], __ATOMIC_ACQUIRE) == acc &&
                                     __atomic_load_n(&o->refs, __ATOMIC_ACQUIRE) > 0, 1))
                    return tt_win_id(pid);
            }
        }
    }
    return get_process_id_slow_ms(h);
}

#ifdef __x86_64__
static WINAPI bool ntb_need_FreeLibraryAndExitThread(HMODULE h, DWORD code)
{
    (void)code;
    static void *s_lud = nullptr;
    return !((uintptr_t)h & 3) && tt_ntdll_hooked(&s_lud, "LdrUnloadDll") != nullptr;
}
extern "C" void *const tt_ntb_FreeLibraryAndExitThread_impl = (void *)tt_FreeLibraryAndExitThread;
extern "C" void *const tt_ntb_FreeLibraryAndExitThread_pred = (void *)ntb_need_FreeLibraryAndExitThread;
extern "C" void tt_ntb_FreeLibraryAndExitThread(void);
__asm__(".pushsection .text\n\t.globl tt_ntb_FreeLibraryAndExitThread\n\t"
        ".type tt_ntb_FreeLibraryAndExitThread, @function\ntt_ntb_FreeLibraryAndExitThread:\n\t"
        ".cfi_startproc\n\tcmpb $0, tt_ntdll_patched(%rip)\n\tjne 1f\n\t"
        "jmp *tt_ntb_FreeLibraryAndExitThread_impl(%rip)\n"
        "1:\tmovq tt_ntb_FreeLibraryAndExitThread_impl(%rip), %rax\n\t"
        "movq tt_ntb_FreeLibraryAndExitThread_pred(%rip), %r10\n\t"
        "jmp tt_ldr_ntb_gate\n\t.cfi_endproc\n\t"
        ".size tt_ntb_FreeLibraryAndExitThread, .-tt_ntb_FreeLibraryAndExitThread\n\t.popsection");
#endif
TT_EXPORTS("kernel32", process_suspend, TT_X(ResumeThread), TT_X(SuspendThread), TT_X(TitaniaRegionTest), TT_X(GetThreadPriorityBoost),
    { "ExitThread", (void *)tt_ExitThread_program }, TT_XNT(FreeLibraryAndExitThread), TT_X(GetExitCodeThread), TT_X(GetThreadId), TT_X(GetCurrentThreadId), TT_X(GetCurrentProcessId),
    TT_X(GetCurrentThread), TT_X(GetCurrentProcess), TT_X(GetProcessId))
