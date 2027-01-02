/*
 * PE32+ loader: maps x86-64 PE images in-process, applies relocations, resolves imports
 * against native PE DLLs or Titania builtins, handles static TLS, exports, forwarders,
 * and maintains PEB->Ldr lists for code that walks them.
 * The rest of the group (shared declarations in loader_internal.h): loader_builtin.cpp (the builtin
 * registry, unimplemented-import stubs), loader_image.cpp (PE headers, mapping images, the image cache),
 * loader_api.cpp (LoadLibrary, GetModuleHandle, GetProcAddress, resources, Ldr*).
 */
#include "loader_internal.h"
#include "ntdll_bridge.h"
#include "util/nested_suspend.h"
#include "amd_gpu.h"
#include "crt_o.h"
#include "util/ascii.h"
#include "util/wow64_mirror.h"
#include "util/rwlock.h"
#include "util/eos_mprotect.h"
#include "fingerprint.h"
#include "nls.h"
#include "builtin_image.h"
#include "util/fd_io.h"
#include "util/fnv1a.h"
#include "util/pe_view.h"
#include "util/pe_image.h"
#include "nt_hook_call.h"
#include "util/random.h"
#include "util/str_is.h"
#include "util/x64_thunk.h"
#include "util/win_id.h"
#include "util/code_ptr.h"
#include "util/fiber_tls.h"
#include "util/diag_ring.h"
#include "util/guest_copy.h"
#include "util/stack_room.h"
#include "util/nosuspend.h"
#include "util/retire_drain.h"
#include "util/try_alloc.h"
#include "util/unwind_lock.h"
#include "util/loader_lock.h"
#include <unordered_map>
#include <unordered_set>
#include "util/unwind_undo.h"
#include "util/sysv_lock.h"
#include <memory>
#include <new>
#include <sys/uio.h>
#include <dlfcn.h>
#include <dirent.h>
#ifdef __x86_64__
#include <asm/prctl.h>
#include <sys/auxv.h>
#endif
#include <elf.h>
#include <link.h>
#include <errno.h>

namespace tt_process { int tt_log_fd_cached(void); }
static size_t relay_append_str(char *buf, size_t cap, size_t pos, const char *s);
static size_t relay_append_u64(char *buf, size_t cap, size_t pos, uint64_t v);
static void relay_write_line(int fd, uint32_t caller_tid, const char *text, size_t n);

static ssize_t pread_eintr(int fd, void *buf, size_t n, off_t off)
{
    if (off < 0) { errno = EINVAL; return -1; }
    return tt_pread_some(fd, buf, n, (uint64_t)off);
}
tt_module *tt_modules, *tt_main_module;
tt_modlist_ro_line tt_modlist_ro;
tt_modlist_stripe tt_modlist_readers[2][TT_MODLIST_STRIPES];
unsigned tt_modlist_stripe_rr;
__attribute__((visibility("hidden"), tls_model("local-exec"))) __thread uint8_t tt_modlist_stripe_tls;
static_assert(sizeof(tt_modlist_ro_line) == 64, "tt_modlist_ro_line cache line");
static_assert(sizeof(tt_modlist_stripe) == 64, "tt_modlist_stripe cache line");
static bool modtab_off;   /* a table could not be allocated: lookups walk the list for good */
static unsigned modtab_name_count;
struct modpath_tab { unsigned cap, n; tt::modname_slot slots[]; };   /* native modules indexed by unix_path FNV-1a */
static modpath_tab *modpath_cur;
static void modtab_insert_name(tt_modtab *t, tt_module *x)
{
    unsigned hcap = t->cap * 2u;
    unsigned mask = hcap - 1u;
    tt::modname_slot *slots = (tt::modname_slot *)(t->r + t->cap);
    char lname[tt::module_name_max];
    tt::module_lname_normalize(tt::module_full_name(x), lname, sizeof lname);
    uint32_t h = tt::module_lname_hash(lname, strlen(lname));
    unsigned idx = h & mask;
    while (slots[idx].mod) idx = (idx + 1u) & mask;
    __atomic_store_n(&slots[idx].hash, h, __ATOMIC_RELAXED);
    __atomic_store_n(&slots[idx].mod, x, __ATOMIC_RELAXED);
    modtab_name_count++;
}
static void modtab_fill_names(tt_modtab *t)
{
    unsigned hcap = t->cap * 2u;
    unsigned mask = hcap - 1u;
    tt::modname_slot *slots = (tt::modname_slot *)(t->r + t->cap);
    for (unsigned k = 0; k < hcap; k++) {
        __atomic_store_n(&slots[k].hash, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&slots[k].mod, (tt_module *)NULL, __ATOMIC_RELAXED);
    }
    unsigned inserted = 0;
    char lname[tt::module_name_max];
    TT_FOR_EACH_MODULE(x) {
        if (inserted + 1u >= hcap) break;   /* always keep at least one empty sentinel slot */
        tt::module_lname_normalize(tt::module_full_name(x), lname, sizeof lname);
        uint32_t h = tt::module_lname_hash(lname, strlen(lname));
        unsigned idx = h & mask;
        while (slots[idx].mod) idx = (idx + 1u) & mask;
        __atomic_store_n(&slots[idx].hash, h, __ATOMIC_RELAXED);
        __atomic_store_n(&slots[idx].mod, x, __ATOMIC_RELAXED);
        inserted++;
    }
    modtab_name_count = inserted;
}
static void modpath_fill(modpath_tab *pt)
{
    unsigned mask = pt->cap - 1u;
    for (unsigned k = 0; k < pt->cap; k++) {
        __atomic_store_n(&pt->slots[k].hash, 0u, __ATOMIC_RELAXED);
        __atomic_store_n(&pt->slots[k].mod, (tt_module *)NULL, __ATOMIC_RELAXED);
    }
    unsigned inserted = 0;
    TT_FOR_EACH_MODULE(x) {
        if (x->builtin || !x->unix_path) continue;
        if (inserted + 1u >= pt->cap) break;
        uint32_t h = tt::module_lname_hash(x->unix_path, strlen(x->unix_path));
        unsigned idx = h & mask;
        while (pt->slots[idx].mod) idx = (idx + 1u) & mask;
        __atomic_store_n(&pt->slots[idx].hash, h, __ATOMIC_RELAXED);
        __atomic_store_n(&pt->slots[idx].mod, x, __ATOMIC_RELAXED);
        inserted++;
    }
    pt->n = inserted;
}
/* adds or removes m's range in tt_modtab_cur (include/titania.h; loader lock held) */
static void modtab_update(tt_module *m, bool add)
{
    if (modtab_off || !m->base || !m->size) return;   /* (no range: never found by address) */
    tt_modtab *t = tt_modtab_cur;
    modpath_tab *old_pt = NULL;
    uintptr_t b = (uintptr_t)m->base;
    unsigned n = t ? t->n : 0;
    unsigned lo = 0, hi = n;
    while (lo < hi) {
        unsigned mid = lo + (hi - lo) / 2;
        if (t->r[mid].base < b) lo = mid + 1; else hi = mid;
    }
    unsigned i = lo;
    bool grew = false;
    if (add && (!t || n == t->cap)) {
        size_t cap = t ? (size_t)t->cap * 2u : 64u;
        size_t range_bytes = 0, name_cnt = 0, name_bytes = 0, bytes = 0;
        if ((t && t->cap > UINT_MAX / 4u) ||
            !tt::checked_mul(cap, sizeof(tt_modrange), &range_bytes) ||
            !tt::checked_mul(cap, (size_t)2u, &name_cnt) ||
            !tt::checked_mul(name_cnt, sizeof(tt::modname_slot), &name_bytes) ||
            !tt::checked_add(sizeof(tt_modtab), range_bytes, &bytes) ||
            !tt::checked_add(bytes, name_bytes, &bytes)) {
            modtab_off = true;
            __atomic_store_n(&tt_modtab_cur, (tt_modtab *)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&modpath_cur, (modpath_tab *)NULL, __ATOMIC_RELEASE);
            return;
        }
        tt_modtab *nt = (tt_modtab *)malloc(bytes);
        if (!nt) {
            modtab_off = true;
            __atomic_store_n(&tt_modtab_cur, (tt_modtab *)NULL, __ATOMIC_RELEASE);
            __atomic_store_n(&modpath_cur, (modpath_tab *)NULL, __ATOMIC_RELEASE);
            return;
        }
        nt->cap = (unsigned)cap; nt->n = n;
        if (n) memcpy(nt->r, t->r, n * sizeof(tt_modrange));
        modtab_fill_names(nt);
        /* Old tt_modtab stays allocated: lockless tt_RtlPcToFileHeader reads tt_modtab_cur outside ModListRead. */
        __atomic_store_n(&tt_modtab_cur, nt, __ATOMIC_RELEASE);
        t = nt;
        grew = true;
    }
    if (!add) {
        while (i < n && t->r[i].base == b && t->r[i].mod != m) i++;
        if (i == n || t->r[i].mod != m) return;
    }
    bool update_path = !m->builtin && m->unix_path != NULL;
    modpath_tab *pt = modpath_cur;
    bool pt_grew = false;
    if (update_path && add && (!pt || (pt->n + 1u) * 2u >= pt->cap)) {
        size_t pcap = pt ? (size_t)pt->cap * 2u : 64u;
        size_t sbytes = 0, pbytes = 0;
        modpath_tab *npt = NULL;
        if (pcap <= (size_t)UINT_MAX / 2u &&
            tt::checked_mul(pcap, sizeof(tt::modname_slot), &sbytes) &&
            tt::checked_add(sizeof(modpath_tab), sbytes, &pbytes)) {
            npt = (modpath_tab *)malloc(pbytes);
        }
        if (npt) {
            npt->cap = (unsigned)pcap;
            modpath_fill(npt);
            old_pt = pt;
            __atomic_store_n(&modpath_cur, npt, __ATOMIC_RELEASE);
            pt = npt;
            pt_grew = true;
        } else if (pt && pt->n + 1u >= pt->cap) {
            /* OOM when full: drop modpath_cur so module_by_file falls back to TT_FOR_EACH_MODULE instead of losing entries. */
            old_pt = pt;
            __atomic_store_n(&modpath_cur, (modpath_tab *)NULL, __ATOMIC_RELEASE);
            pt = NULL;
        }
    }
    unsigned s = tt_modtab_seq;
    __atomic_store_n(&tt_modtab_seq, s + 1, __ATOMIC_RELAXED);
    __atomic_thread_fence(__ATOMIC_RELEASE);
    auto range_store = [](tt_modrange &dst, uintptr_t base, uintptr_t end, tt_module *mod) {
        __atomic_store_n(&dst.base, base, __ATOMIC_RELAXED);
        __atomic_store_n(&dst.end, end, __ATOMIC_RELAXED);
        __atomic_store_n(&dst.mod, mod, __ATOMIC_RELAXED);
    };
    if (add) {
        for (unsigned k = n; k > i; k--)
            range_store(t->r[k], t->r[k - 1].base, t->r[k - 1].end, t->r[k - 1].mod);
        range_store(t->r[i], b, b + m->size, m);
        __atomic_store_n(&t->n, n + 1, __ATOMIC_RELAXED);
    } else {
        for (unsigned k = i; k + 1 < n; k++)
            range_store(t->r[k], t->r[k + 1].base, t->r[k + 1].end, t->r[k + 1].mod);
        __atomic_store_n(&t->n, n - 1, __ATOMIC_RELAXED);
    }
    if (!grew) {
        if (add && modtab_name_count + 1u < t->cap * 2u) modtab_insert_name(t, m);
        else modtab_fill_names(t);
    }
    if (update_path && pt && !pt_grew) {
        if (add && pt->n + 1u < pt->cap) {
            uint32_t h = tt::module_lname_hash(m->unix_path, strlen(m->unix_path));
            unsigned idx = h & (pt->cap - 1u);
            while (pt->slots[idx].mod) idx = (idx + 1u) & (pt->cap - 1u);
            __atomic_store_n(&pt->slots[idx].hash, h, __ATOMIC_RELAXED);
            __atomic_store_n(&pt->slots[idx].mod, m, __ATOMIC_RELAXED);
            pt->n++;
        } else {
            modpath_fill(pt);
        }
    }
    __atomic_store_n(&tt_modtab_seq, s + 2, __ATOMIC_RELEASE);
    if (old_pt) {
        tt_loader::modlist_synchronize();
        free(old_pt);
    }
}
pthread_mutex_t tt_loader_lock = PTHREAD_RECURSIVE_MUTEX_INITIALIZER_NP;
tt::CallMutex tt_loader_cm;
pid_t tt_loader_owner_tid;
extern "C" void tt_loader_unlock_unwind(void *v)
{
    if (!v || !tt_loader_cm.owned_by_self()) return;
    tt::loader_clear_tid_if_last();
    tt_loader_cm.unlock();
    __atomic_signal_fence(__ATOMIC_SEQ_CST);
    if (tt_nosuspend > 0) tt::loader_ns_leave();
}
static bool processes_attached;   /* tt_process_attach_all has run (the program runs) */
static bool dcomp_attach_pending; /* GFX-22: dcomp.dll was imported at load time before processes_attached */
static bool loading_exe_imports;
/* why a DLL cannot be loaded: always while the program starts, later only with TITANIA_DEBUG (a program may try it again and again) */
#define LOAD_LOG(...) do { if (__builtin_expect(tt_debug || !__atomic_load_n(&processes_attached, __ATOMIC_RELAXED), 0)) tt_log(__VA_ARGS__); } while (0)
tt_export_table *tt_loader::export_tables;
static tt_module **dyn_tls_modules;
static int dyn_tls_cap;
static pthread_rwlock_t tls_lock = PTHREAD_RWLOCK_INITIALIZER;
static pthread_mutex_t tls_retired_lock = PTHREAD_MUTEX_INITIALIZER;
static size_t tls_retired_count;
static int tls_module_count;
static uint16_t dyn_tls_align[0xFFFF];   /* by index: the alignment its module had when it was loaded (untouched pages cost nothing) */
struct tls_retired_node {
    tt_thread *t;
    void **arr;
    tls_retired_node *next;
};
static tls_retired_node *tls_retired_head;
static void tls_retire_push(tt_thread *t, void **old_arr)
{
    tls_retired_node *n = (tls_retired_node *)calloc(1, sizeof *n);
    if (!n) return;
    n->t = t;
    n->arr = old_arr;
    pthread_mutex_lock(&tls_retired_lock);
    n->next = tls_retired_head;
    tls_retired_head = n;
    __atomic_add_fetch(&tls_retired_count, 1, __ATOMIC_RELEASE);
    pthread_mutex_unlock(&tls_retired_lock);
}
static PEB_LDR_DATA *ldr_data;
static LIST_ENTRY *ldr_hash_table;
char *tt_dll_path;   /* TITANIA_DLL_PATH */

/* PEB.LoaderLock points at an RTL_CRITICAL_SECTION. The real lock is tt_loader_lock; this mirror
 * shows its owner while DllMain and TLS callbacks run, so "do I hold the loader lock?" checks
 * (Chromium's chrome_elf reads LoaderLock->OwningThread directly) see what they would on Windows. */
struct rtl_cs { void *DebugInfo; LONG LockCount, RecursionCount; HANDLE OwningThread, LockSemaphore; ULONG_PTR SpinCount; };
static_assert(sizeof(rtl_cs) == (TT_64 ? 40 : 24), "RTL_CRITICAL_SECTION");
#if !TT_64
struct list_entry64 { alignas(8) uint64_t Flink, Blink; };
struct ustr64 { USHORT Length, MaximumLength; ULONG _pad; alignas(8) uint64_t Buffer; };
struct peb_ldr_data64 {
    ULONG Length;
    BOOLEAN Initialized;
    uint8_t _pad0[3];
    alignas(8) uint64_t SsHandle;
    list_entry64 InLoadOrderModuleList;
    list_entry64 InMemoryOrderModuleList;
    list_entry64 InInitializationOrderModuleList;
    alignas(8) uint64_t EntryInProgress;
    BOOLEAN ShutdownInProgress;
    uint8_t _pad1[7];
    alignas(8) uint64_t ShutdownThreadId;
};
struct ldr_entry64 {
    list_entry64 InLoadOrderLinks, InMemoryOrderLinks, InInitializationOrderLinks;
    alignas(8) uint64_t DllBase, EntryPoint;
    ULONG SizeOfImage, _pad0;
    ustr64 FullDllName, BaseDllName;
    ULONG Flags; USHORT LoadCount, TlsIndex;
    list_entry64 HashLinks;
    ULONG TimeDateStamp, _pad1;
    alignas(8) uint64_t EntryPointActivationContext, Lock, DdagNode;
    list_entry64 NodeModuleLink;
    alignas(8) uint64_t LoadContext, ParentDllBase, SwitchBackContext;
    alignas(8) uint64_t BaseAddressIndexNode[3], MappingInfoIndexNode[3];
    alignas(8) uint64_t OriginalBase;
    alignas(8) int64_t LoadTime;
    ULONG BaseNameHashValue, LoadReason, ImplicitPathOptions, ReferenceCount, DependentLoadFlags;
    BYTE SigningLevel, _pad2[3];
};
static_assert(sizeof(peb_ldr_data64) == 0x58, "peb_ldr_data64.size");
static_assert(offsetof(peb_ldr_data64, InLoadOrderModuleList) == 0x10, "peb_ldr_data64.InLoadOrderModuleList");
static_assert(offsetof(peb_ldr_data64, InMemoryOrderModuleList) == 0x20, "peb_ldr_data64.InMemoryOrderModuleList");
static_assert(offsetof(peb_ldr_data64, InInitializationOrderModuleList) == 0x30, "peb_ldr_data64.InInitializationOrderModuleList");
static_assert(offsetof(peb_ldr_data64, ShutdownInProgress) == 0x48, "peb_ldr_data64.ShutdownInProgress");
static_assert(offsetof(peb_ldr_data64, ShutdownThreadId) == 0x50, "peb_ldr_data64.ShutdownThreadId");
static_assert(sizeof(ldr_entry64) == 0x120, "ldr_entry64.size");
static_assert(offsetof(ldr_entry64, DllBase) == 0x30, "ldr_entry64.DllBase");
static_assert(offsetof(ldr_entry64, FullDllName) == 0x48, "ldr_entry64.FullDllName");
static_assert(offsetof(ldr_entry64, BaseDllName) == 0x58, "ldr_entry64.BaseDllName");
static_assert(offsetof(ldr_entry64, Flags) == 0x68, "ldr_entry64.Flags");
static_assert(offsetof(ldr_entry64, TimeDateStamp) == 0x80, "ldr_entry64.TimeDateStamp");
static_assert(offsetof(ldr_entry64, OriginalBase) == 0xF8, "ldr_entry64.OriginalBase");
#endif
struct ldr_global_mem {
    PEB_LDR_DATA ldr;
    LIST_ENTRY hash_table[32];
    rtl_cs loader_lock;
#if !TT_64
    peb_ldr_data64 ldr64;
    ldr_entry64 main_ent64;
#endif
};
#if !TT_64
static void ldr64_sync_links(ldr_global_mem *g)
{
    uint64_t l_load = (uint64_t)(uintptr_t)&g->ldr64.InLoadOrderModuleList;
    uint64_t l_mem  = (uint64_t)(uintptr_t)&g->ldr64.InMemoryOrderModuleList;
    uint64_t l_init = (uint64_t)(uintptr_t)&g->ldr64.InInitializationOrderModuleList;
    g->ldr64.InInitializationOrderModuleList = { l_init, l_init };
    if (g->main_ent64.DllBase) {
        uint64_t e_load = (uint64_t)(uintptr_t)&g->main_ent64.InLoadOrderLinks;
        uint64_t e_mem  = (uint64_t)(uintptr_t)&g->main_ent64.InMemoryOrderLinks;
        uint64_t e_init = (uint64_t)(uintptr_t)&g->main_ent64.InInitializationOrderLinks;
        uint64_t e_hash = (uint64_t)(uintptr_t)&g->main_ent64.HashLinks;
        uint64_t e_node = (uint64_t)(uintptr_t)&g->main_ent64.NodeModuleLink;
        g->main_ent64.InLoadOrderLinks = { l_load, l_load };
        g->main_ent64.InMemoryOrderLinks = { l_mem, l_mem };
        g->main_ent64.InInitializationOrderLinks = { e_init, e_init };
        g->main_ent64.HashLinks = { e_hash, e_hash };
        g->main_ent64.NodeModuleLink = { e_node, e_node };
        __atomic_thread_fence(__ATOMIC_RELEASE);
        g->ldr64.InLoadOrderModuleList = { e_load, e_load };
        g->ldr64.InMemoryOrderModuleList = { e_mem, e_mem };
    } else {
        g->ldr64.InLoadOrderModuleList = { l_load, l_load };
        g->ldr64.InMemoryOrderModuleList = { l_mem, l_mem };
    }
}
#endif
static_assert(sizeof(ldr_global_mem) <= 0x1000, "ldr_global_mem fits one page");
static ldr_global_mem *g_ldr_globals;
static ldr_global_mem g_ldr_globals_fallback;
static WINAPI __attribute__((noinline, cold)) ldr_global_mem *ldr_globals_init(void)
{
    void *m = tt_vm_mmap_user(0x1000, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    ldr_global_mem *cand = (m && m != MAP_FAILED) ? (ldr_global_mem *)m : &g_ldr_globals_fallback;
    cand->loader_lock = { NULL, -1, 0, NULL, NULL, 0 };
    ldr_global_mem *exp = NULL;
    if (__atomic_compare_exchange_n(&g_ldr_globals, &exp, cand, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
        return cand;
    if (cand != &g_ldr_globals_fallback) munmap(cand, 0x1000);
    return exp;
}
static inline ldr_global_mem *ldr_globals(void)
{
    ldr_global_mem *p = __atomic_load_n(&g_ldr_globals, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != NULL, 1) ? p : ldr_globals_init();
}
static inline rtl_cs &loader_lock_mirror(void) { return ldr_globals()->loader_lock; }
/* Relocate ldr_global_mem (PEB->Ldr, ldr_hash_table[32], PEB->LoaderLock) into ntdll.dll's
 * .data page (MEM_IMAGE) once ntdll maps, preserving any modules already linked (main EXE). */
extern "C" void tt_fast_peb_lock_relocate(void *dst);
static void relocate_ldr_globals_to_ntdll(ldr_global_mem *dst)
{
    ldr_global_mem *old = __atomic_load_n(&g_ldr_globals, __ATOMIC_ACQUIRE);
    if (old == dst) return;
    memset(dst, 0, sizeof *dst);
    auto move_list = [](LIST_ENTRY *oh, LIST_ENTRY *nh) {
        if (!oh->Flink || oh->Flink == oh) {
            nh->Flink = nh->Blink = nh;
        } else {
            nh->Flink = oh->Flink;
            nh->Blink = oh->Blink;
            nh->Flink->Blink = nh;
            nh->Blink->Flink = nh;
        }
    };
    if (old) {
        dst->ldr.Length = old->ldr.Length;
        dst->ldr.Initialized = old->ldr.Initialized;
        dst->ldr.SsHandle = old->ldr.SsHandle;
        dst->ldr.EntryInProgress = old->ldr.EntryInProgress;
        dst->ldr.ShutdownInProgress = old->ldr.ShutdownInProgress;
        dst->ldr.ShutdownThreadId = old->ldr.ShutdownThreadId;
        move_list(&old->ldr.InLoadOrderModuleList, &dst->ldr.InLoadOrderModuleList);
        move_list(&old->ldr.InMemoryOrderModuleList, &dst->ldr.InMemoryOrderModuleList);
        move_list(&old->ldr.InInitializationOrderModuleList, &dst->ldr.InInitializationOrderModuleList);
        for (int i = 0; i < 32; i++) move_list(&old->hash_table[i], &dst->hash_table[i]);
        dst->loader_lock = old->loader_lock;
#if !TT_64
        dst->ldr64 = old->ldr64;
        dst->main_ent64 = old->main_ent64;
        ldr64_sync_links(dst);
#endif
    } else {
        dst->loader_lock = { NULL, -1, 0, NULL, NULL, 0 };
    }
    __atomic_store_n(&g_ldr_globals, dst, __ATOMIC_RELEASE);
    if (ldr_data) {
        ldr_data = &dst->ldr;
        ldr_hash_table = dst->hash_table;
    }
    if (tt_peb) {
        if (ldr_data) *(PEB_LDR_DATA **)(tt_peb + PEB_Ldr) = &dst->ldr;
        *(rtl_cs **)(tt_peb + PEB_LoaderLock) = &dst->loader_lock;
    }
#if !TT_64
    extern uint8_t *tt_peb64_shadow;
    if (ldr_data && tt_peb64_shadow)
        __atomic_store_n((uint64_t *)(tt_peb64_shadow + 0x18), (uint64_t)(uintptr_t)&dst->ldr64, __ATOMIC_RELEASE);
#endif
    if (old && old != &g_ldr_globals_fallback) munmap(old, 0x1000);
}

WCHAR *tt_ldr_dup_win_path(const char *utf8)
{
    WCHAR *tmp = tt_u2w(utf8, -1);
    if (!tmp) return NULL;
    size_t bytes = (tt_wcslen(tmp) + 1) * sizeof(WCHAR);
    WCHAR *p = (WCHAR *)tt_heap_alloc(bytes, false);
    if (!p) return tmp;
    memcpy(p, tmp, bytes);
    free(tmp);
    return p;
}

/* ------------------------------------------------------------------ module list / PEB ldr */

static void list_append(LIST_ENTRY *head, LIST_ENTRY *e)
{
    e->Flink = head; e->Blink = head->Blink; head->Blink->Flink = e; head->Blink = e;
}

/* e keeps its own links, as after Windows' RemoveEntryList: a thread that walks the list without the lock and stands on
 * e goes on to the rest */
static void list_unlink(LIST_ENTRY *e)
{
    if (!e) return;
    void *fl = NULL, *bl = NULL;
    if (tt_peek_ptr(&e->Flink, &fl) && tt_peek_ptr(&e->Blink, &bl) && fl && bl) {
        LIST_ENTRY *f = (LIST_ENTRY *)fl, *b = (LIST_ENTRY *)bl;
        void *f_bl = NULL, *b_fl = NULL;
        if (tt_peek_ptr(&f->Blink, &f_bl) && tt_peek_ptr(&b->Flink, &b_fl) && f_bl == e && b_fl == e) {
            b->Flink = f;
            f->Blink = b;
        }
    }
}
/* e is on a list (its neighbour points back at it); after list_unlink, or never appended: false */
static bool list_linked(const LIST_ENTRY *e)
{
    void *bl = NULL, *fl = NULL;
    return tt_peek_ptr(&e->Blink, &bl) && bl && tt_peek_ptr(&((LIST_ENTRY *)bl)->Flink, &fl) && fl == (const void *)e;
}

static void ldr_init(void)
{
    if (ldr_data) return;
    ldr_global_mem *g = ldr_globals();
    ldr_data = &g->ldr;
    ldr_hash_table = g->hash_table;
    ldr_data->Length = sizeof *ldr_data; ldr_data->Initialized = 1;
    LIST_ENTRY *l[3] = { &ldr_data->InLoadOrderModuleList, &ldr_data->InMemoryOrderModuleList, &ldr_data->InInitializationOrderModuleList };
    for (int i = 0; i < 3; i++) l[i]->Flink = l[i]->Blink = l[i];
    for (int i = 0; i < 32; i++) ldr_hash_table[i].Flink = ldr_hash_table[i].Blink = &ldr_hash_table[i];
    *(PEB_LDR_DATA **)(tt_peb + PEB_Ldr) = ldr_data;
#if !TT_64
    g->ldr64 = {};
    g->ldr64.Length = sizeof g->ldr64;
    g->ldr64.Initialized = 1;
    g->main_ent64 = {};
    ldr64_sync_links(g);
    extern uint8_t *tt_peb64_shadow;
    if (tt_peb64_shadow)
        __atomic_store_n((uint64_t *)(tt_peb64_shadow + 0x18), (uint64_t)(uintptr_t)&g->ldr64, __ATOMIC_RELEASE);
#endif
}

static ULONG ldr_hash_base_name(const UNICODE_STRING &u)
{
    /* Windows HASH_STRING_ALGORITHM_X65599 (case-insensitive uppercase, matches RtlHashUnicodeString). */
    ULONG h = 0;
    for (USHORT i = 0; i < u.Length / 2; i++) {
        WCHAR c = u.Buffer[i];
        if (c >= 'a' && c <= 'z') c = (WCHAR)(c - 'a' + 'A');
        h = h * 65599u + (ULONG)c;
    }
    return h;
}

static LONGLONG ldr_now_filetime(void)
{
    return (LONGLONG)tt_kuser_system_time();
}

static void make_ustr(UNICODE_STRING *u, const WCHAR *w)
{
    size_t n = tt_wcslen(w);
    u->Buffer = (WCHAR *)w; u->Length = (USHORT)(n * 2); u->MaximumLength = (USHORT)(n * 2 + 2);
}

static RTL_BALANCED_NODE *ldr_addr_root;
static inline RTL_BALANCED_NODE *ldr_node_parent(const RTL_BALANCED_NODE *n)
{
    return (RTL_BALANCED_NODE *)(n->ParentValue & ~(ULONG_PTR)3);
}
static inline void ldr_node_set_parent(RTL_BALANCED_NODE *n, RTL_BALANCED_NODE *p)
{
    n->ParentValue = (ULONG_PTR)p;
}
static inline LDR_DATA_TABLE_ENTRY *ldr_entry_of(RTL_BALANCED_NODE *n)
{
    return (LDR_DATA_TABLE_ENTRY *)((uint8_t *)n - offsetof(LDR_DATA_TABLE_ENTRY, BaseAddressIndexNode));
}
static void ldr_addr_insert(LDR_DATA_TABLE_ENTRY *e)
{
    RTL_BALANCED_NODE *n = &e->BaseAddressIndexNode;
    n->Left = n->Right = nullptr;
    n->ParentValue = 0;
    if (!ldr_addr_root) { ldr_addr_root = n; return; }
    RTL_BALANCED_NODE *cur = ldr_addr_root, *parent = nullptr;
    uintptr_t key = (uintptr_t)e->DllBase;
    bool left = false;
    while (cur) {
        parent = cur;
        uintptr_t ck = (uintptr_t)ldr_entry_of(cur)->DllBase;
        if (key < ck) { cur = cur->Left; left = true; }
        else          { cur = cur->Right; left = false; }
    }
    ldr_node_set_parent(n, parent);
    if (left) parent->Left = n; else parent->Right = n;
}
static void ldr_addr_remove(LDR_DATA_TABLE_ENTRY *e)
{
    RTL_BALANCED_NODE *n = &e->BaseAddressIndexNode;
    if (!ldr_addr_root) return;
    if (n != ldr_addr_root && !ldr_node_parent(n)) return;
    auto transplant = [](RTL_BALANCED_NODE *u, RTL_BALANCED_NODE *v) {
        RTL_BALANCED_NODE *up = ldr_node_parent(u);
        if (!up) ldr_addr_root = v;
        else if (u == up->Left) up->Left = v;
        else up->Right = v;
        if (v) ldr_node_set_parent(v, up);
    };
    if (!n->Left) transplant(n, n->Right);
    else if (!n->Right) transplant(n, n->Left);
    else {
        RTL_BALANCED_NODE *s = n->Right;
        while (s->Left) s = s->Left;
        if (ldr_node_parent(s) != n) {
            transplant(s, s->Right);
            s->Right = n->Right;
            if (s->Right) ldr_node_set_parent(s->Right, s);
        }
        transplant(n, s);
        s->Left = n->Left;
        if (s->Left) ldr_node_set_parent(s->Left, s);
    }
    n->Left = n->Right = nullptr;
    n->ParentValue = 0;
}

static tt_module *comctl32_v5_mod, *comctl32_v6_mod;
static bool is_comctl32_v6_lname(const char *lname) { return !strcmp(lname, "comctl32_v6"); }
static const char *eat_dll_stem(const char *lname) { return is_comctl32_v6_lname(lname) ? "comctl32" : lname; }
typedef BOOL (WINAPI *comctl32_facss_t)(DWORD, const void *, ULONG, LPCWSTR, void *);
static comctl32_facss_t g_comctl32_pfind = nullptr;
static uint8_t g_comctl32_pfind_ready = 0;
static pthread_once_t g_comctl32_pfind_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) comctl32_facss_t comctl32_pfind_init_slow(void)
{
    pthread_once(&g_comctl32_pfind_once, [] {
        __atomic_store_n(&g_comctl32_pfind, (comctl32_facss_t)tt_builtin_lookup("kernel32", "FindActCtxSectionStringW"), __ATOMIC_RELAXED);
        __atomic_store_n(&g_comctl32_pfind_ready, (uint8_t)1, __ATOMIC_RELEASE);
    });
    return __atomic_load_n(&g_comctl32_pfind, __ATOMIC_RELAXED);
}
static bool comctl32_v6_active(void)
{
    extern bool tt_anticheat_eos_game(void);
    extern bool tt_anticheat_game_named(void);
    if (tt_anticheat_eos_game() && !tt_anticheat_game_named()) {
        extern int tt_actctx_eos_pre_comctl32_v6(void);
        int r = tt_actctx_eos_pre_comctl32_v6();
        if (r >= 0) return r != 0;
    }
    comctl32_facss_t pFind = __builtin_expect(__atomic_load_n(&g_comctl32_pfind_ready, __ATOMIC_ACQUIRE) != 0, 1)
        ? __atomic_load_n(&g_comctl32_pfind, __ATOMIC_RELAXED)
        : comctl32_pfind_init_slow();
    if (!pFind) return false;
    struct { ULONG cbSize; DWORD pad[31]; } kd = {};
    kd.cbSize = sizeof kd;
    DWORD saved = tt_get_last_error();
    bool v6 = pFind(0, nullptr, 2 /* ACTIVATION_CONTEXT_SECTION_DLL_REDIRECTION */, (LPCWSTR)u"comctl32.dll", &kd) != 0;
    tt_set_last_error(saved);
    return v6;
}
/* Exports present in Win11 26100 comctl32 v6 (WinSxS) only, absent by name in v5 (system32\comctl32.dll).
 * Note: GetWindowSubclass remains exported by ordinal #411 in v5 (comctl32:subclass). */
static bool comctl32_v6_only_name(const char *n)
{
    static const char *const exact[] = {
        "DPA_GetSize", "DSA_Clone", "DSA_GetSize", "DllInstall", "DrawShadowText",
        "GetWindowSubclass", "HIMAGELIST_QueryInterface", "ImageList_CoCreateInstance",
        "ImageList_ReadEx", "ImageList_WriteEx", "LoadIconMetric", "LoadIconWithScaleDown",
        "TaskDialog", "TaskDialogIndirect",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
static bool not_comctl32_v6_only(const char *n) { return !comctl32_v6_only_name(n); }
static bool comctl32_v6_only_ord(WORD ord) { return ord == 344 || ord == 345 || ord == 380 || ord == 381; }
static LONG comctl32_dll_get_version(void *pdvi, bool v6)
{
    struct DLLVERSIONINFO_ { DWORD cbSize, dwMajorVersion, dwMinorVersion, dwBuildNumber, dwPlatformID; };
    struct DLLVERSIONINFO2_ { DLLVERSIONINFO_ info1; DWORD dwFlags; alignas(8) uint64_t ullVersion; };
    DWORD cb = 0;
    if (!pdvi || !tt_peek_copy(&cb, pdvi, sizeof cb)) return (LONG)0x80070057u /* E_INVALIDARG */;
    if (cb != sizeof(DLLVERSIONINFO_) && cb != sizeof(DLLVERSIONINFO2_)) return (LONG)0x80070057u;
    DLLVERSIONINFO2_ out = {};
    out.info1.cbSize = cb;
    out.info1.dwMajorVersion = v6 ? 6 : 5;
    out.info1.dwMinorVersion = v6 ? 10 : 82;
    out.info1.dwBuildNumber = TT_WIN_BUILD;
    out.info1.dwPlatformID = 2 /* DLLVER_PLATFORM_NT */;
    out.dwFlags = 0;
    out.ullVersion = ((uint64_t)out.info1.dwMajorVersion << 48) | ((uint64_t)out.info1.dwMinorVersion << 32)
                   | ((uint64_t)out.info1.dwBuildNumber << 16) | 1ULL;
    if (!tt_poke_copy(pdvi, &out, cb)) return (LONG)0x80070057u;
    return 0 /* S_OK */;
}
static WINAPI LONG tt_comctl32_v5_DllGetVersion(void *pdvi) { return comctl32_dll_get_version(pdvi, false); }
static WINAPI LONG tt_comctl32_v6_DllGetVersion(void *pdvi) { return comctl32_dll_get_version(pdvi, true); }
static void comctl32_v6_win_path(char *out, size_t outsz)
{
    const char *arch = TT_64 ? "amd64" : "x86";
    char key[160];
    snprintf(key, sizeof key, "%s_microsoft.windows.common-controls_6595b64144ccf1df_6.0.%d.%d_none_",
             arch, TT_WIN_BUILD, TT_WIN_UBR);
    uint64_t h = tt_fnv1a_64(key, strlen(key));
    snprintf(out, outsz, "C:\\windows\\WinSxS\\%s%016llx\\comctl32.dll", key, (unsigned long long)h);
}

/* dependency: loaded because another module needs it, not by LoadLibrary */
static void module_link(tt_module *m, bool redirected = false, bool dependency = false)
{
    ldr_init();
    LDR_DATA_TABLE_ENTRY *e = (LDR_DATA_TABLE_ENTRY *)tt_heap_alloc(sizeof *e, true);
    if (!e) e = (LDR_DATA_TABLE_ENTRY *)calloc(1, sizeof *e);
    if (!e) return;
    e->DllBase = m->base; e->EntryPoint = m->entry; e->SizeOfImage = (ULONG)m->size;
    make_ustr(&e->FullDllName, m->win_path);
    const WCHAR *bn = m->win_path;
    for (const WCHAR *p = m->win_path; *p; p++) if (*p == '\\') bn = p + 1;
    make_ustr(&e->BaseDllName, bn);
    bool is_ntdll = m->builtin && strcasecmp(m->name, "ntdll.dll") == 0;
    const bool is_kernelbase = m->builtin && !strcasecmp(m->name, "kernelbase.dll");   /* kernel32 brings it */
    ULONG flags = LDRP_IN_LEGACY_LISTS | LDRP_IN_INDEXES;
    ULONG stamp = 0;
    bool moved = m->builtin;
    if (m->base) {
        IMAGE_NT_HEADERS_N *nt = nt_headers(m->base);
        moved = moved || tt_pe_kernel_relocates(nt->FileHeader.Characteristics, nt->OptionalHeader.DllCharacteristics, nt->OptionalHeader.SectionAlignment,
                                                pe_dir(m->base, 14 /* COM descriptor */)->Size != 0);
        if (nt->FileHeader.Characteristics & 0x2000 /* IMAGE_FILE_DLL */) flags |= LDRP_IMAGE_DLL;
        stamp = nt->FileHeader.TimeDateStamp;
        if (TT_64 && (m->npdata > 0 || pe_dir(m->base, DIR_EXCEPTION)->Size > 0)) flags |= LDRP_IN_EXCEPTION_TABLE;
    }
    /* Win11 26100 LDR_DATA_TABLE_ENTRY.Flags & 0x000840EC:
     * ntdll=0x0000C4, main EXE=0x0000CC, kernel32/builtins=0x0800CC. LoadReason (sweep274): 4 for the main EXE, kernel32
     * and what LoadLibrary names, 0 for ntdll and what another module imports. */
    if (m == tt_main_module)
        flags |= LDRP_IMAGE_DLL | LDRP_LOAD_NOTIFICATIONS_SENT;
    else if (m->builtin)
        flags |= LDRP_IMAGE_DLL | (is_ntdll ? 0u : (LDRP_LOAD_NOTIFICATIONS_SENT | LDRP_PROCESS_ATTACH_CALLED));
    else if (loading_exe_imports)
        flags |= LDRP_PROCESS_STATIC_IMPORT;
    if (redirected) flags |= LDRP_REDIRECTED;
    e->Flags = flags;
    e->TimeDateStamp = stamp;
    /* the ImageBase of the header as Windows' memory manager maps it: where a system DLL (sweep274) or any DYNAMIC_BASE
     * image lies (probe_images, *.ldr.flags) */
    e->OriginalBase = m->original_base && !moved ? (ULONG_PTR)m->original_base : (ULONG_PTR)m->base;
    e->LoadTime = ldr_now_filetime();
    e->BaseNameHashValue = ldr_hash_base_name(e->BaseDllName);
    e->LoadReason = (is_ntdll || is_kernelbase || dependency || (!m->builtin && m != tt_main_module && loading_exe_imports))
                    ? (ULONG)LoadReasonStaticDependency : (ULONG)LoadReasonDynamicLoad;
    LDR_DDAG_NODE *dag = (LDR_DDAG_NODE *)tt_heap_alloc(sizeof *dag, true);
    if (dag) {
        dag->Modules.Flink = dag->Modules.Blink = &dag->Modules;
        dag->LoadCount = (m == tt_main_module || m->pinned) ? -1 : (LONG)m->refcount;
        dag->State = (m->builtin || m->initialized) ? LdrModulesReadyToRun : LdrModulesMapped;
        list_append(&dag->Modules, &e->NodeModuleLink);
        e->DdagNode = dag;
    }
    list_append(&ldr_hash_table[e->BaseNameHashValue & 31u], &e->HashLinks);
    list_append(&ldr_data->InLoadOrderModuleList, &e->InLoadOrderLinks);
    list_append(&ldr_data->InMemoryOrderModuleList, &e->InMemoryOrderLinks);
#if !TT_64
    if (m == tt_main_module) {
        ldr_global_mem *g = ldr_globals();
        g->main_ent64 = {};
        g->main_ent64.DllBase = (uint64_t)(uintptr_t)e->DllBase;
        g->main_ent64.EntryPoint = (uint64_t)(uintptr_t)e->EntryPoint;
        g->main_ent64.SizeOfImage = e->SizeOfImage;
        g->main_ent64.FullDllName = { e->FullDllName.Length, e->FullDllName.MaximumLength, 0, (uint64_t)(uintptr_t)e->FullDllName.Buffer };
        g->main_ent64.BaseDllName = { e->BaseDllName.Length, e->BaseDllName.MaximumLength, 0, (uint64_t)(uintptr_t)e->BaseDllName.Buffer };
        g->main_ent64.Flags = e->Flags;
        g->main_ent64.LoadCount = 0xFFFF;
        g->main_ent64.TimeDateStamp = e->TimeDateStamp;
        g->main_ent64.OriginalBase = (uint64_t)e->OriginalBase;
        g->main_ent64.LoadTime = e->LoadTime;
        g->main_ent64.BaseNameHashValue = e->BaseNameHashValue;
        g->main_ent64.LoadReason = e->LoadReason;
        ldr64_sync_links(g);
    }
#endif
    ldr_addr_insert(e);
    m->ldr = e;
    ldr_sync_refs(m);
    if (m->builtin) {   /* sweep274: -1 for these three, 6 for every other system DLL, however often it was loaded */
        e->LoadCount = is_ntdll || is_kernelbase || !strcasecmp(m->name, "kernel32.dll") ? 0xFFFF : 6;
        e->ReferenceCount = 1;
    }
    m->next = NULL;
    tt_module **pp = &tt_modules;
    while (*pp) pp = &(*pp)->next;
    __atomic_store_n(pp, m, __ATOMIC_RELEASE);   /* readers walk without the loader lock */
    modtab_update(m, true);
}

void tt_ldr_rehash_module(tt_module *m)
{
    if (!m || !m->ldr) return;
    tt::LoaderScopedLock l;
    list_unlink(&m->ldr->HashLinks);
    m->ldr->BaseNameHashValue = ldr_hash_base_name(m->ldr->BaseDllName);
    list_append(&ldr_hash_table[m->ldr->BaseNameHashValue & 31u], &m->ldr->HashLinks);
#if !TT_64
    if (m == tt_main_module) {
        ldr_global_mem *g = ldr_globals();
        g->main_ent64.FullDllName = { m->ldr->FullDllName.Length, m->ldr->FullDllName.MaximumLength, 0, (uint64_t)(uintptr_t)m->ldr->FullDllName.Buffer };
        g->main_ent64.BaseDllName = { m->ldr->BaseDllName.Length, m->ldr->BaseDllName.MaximumLength, 0, (uint64_t)(uintptr_t)m->ldr->BaseDllName.Buffer };
        g->main_ent64.BaseNameHashValue = m->ldr->BaseNameHashValue;
    }
#endif
}

/* waits until every module list read section that began before the call has ended: a module
 * unlinked before it can be freed after it (include/titania.h; loader lock held).
 * After a short pause spin, back off with bounded FUTEX_WAIT_PRIVATE (50->200 us) so preempted
 * readers get CPU immediately without spinning at 100% under tt_loader_lock (H9P-9). */
void tt_loader::modlist_synchronize(void)
{
    unsigned e = __atomic_fetch_add(&tt_modlist_epoch, 1, __ATOMIC_SEQ_CST) & 1u;
    const int saved_errno = errno;
    for (unsigned s = 0; s < TT_MODLIST_STRIPES; s++) {
        uint32_t v;
        int spins = 0;
        long wait_ns = 50000;
        while ((v = __atomic_load_n(&tt_modlist_readers[e][s].n, __ATOMIC_SEQ_CST)) != 0) {
            if (spins < 100) {
                __builtin_ia32_pause();
                spins++;
            } else {
                struct timespec ts = { 0, wait_ns };
                syscall(SYS_futex, &tt_modlist_readers[e][s].n, FUTEX_WAIT_PRIVATE, v, &ts, NULL, 0);
                if (wait_ns < 200000) wait_ns *= 2;
            }
        }
    }
    errno = saved_errno;
}

/* takes a module out of the lists (also a module whose imports could not be resolved: never found
 * again, never attached, its mapping stays). Its next pointer stays, so a reader on it walks on. */
extern void tt_dbg_dll_gone(const tt_module *m);   /* debugapi.cpp */
void tt_loader::module_unlink(tt_module *m)
{
    for (tt_module **pp = &tt_modules; *pp; pp = &(*pp)->next) if (*pp == m) { __atomic_store_n(pp, m->next, __ATOMIC_RELEASE); modtab_update(m, false); break; }
    if (m->ldr) {
        ldr_addr_remove(m->ldr);
        LIST_ENTRY *ls[5] = { &m->ldr->InLoadOrderLinks, &m->ldr->InMemoryOrderLinks, &m->ldr->InInitializationOrderLinks,
                              &m->ldr->HashLinks, &m->ldr->NodeModuleLink };
        for (LIST_ENTRY *e : ls) list_unlink(e);
    }
    if (tt_dbg_on) tt_dbg_dll_gone(m);
}

/* A builtin whose last reference went (on: false), or that is loaded again. Its image and its entry stay for the next
 * load, but to the program it is unloaded: off the PEB's lists, the hash chain and the address index tree (bug: it stayed
 * on them), then at the end of each as a module loaded anew. Loader lock held. */
void tt_loader::builtin_listed(tt_module *m, bool on)
{
    LDR_DATA_TABLE_ENTRY *e = m->ldr;
    if (!e || on != (m->refcount > 0)) return;   /* (a callback of the unload loaded it again) */
    struct { LIST_ENTRY *head, *link; } ls[4] = {
        { &ldr_hash_table[e->BaseNameHashValue & 31u], &e->HashLinks }, { &ldr_data->InLoadOrderModuleList, &e->InLoadOrderLinks },
        { &ldr_data->InMemoryOrderModuleList, &e->InMemoryOrderLinks }, { &ldr_data->InInitializationOrderModuleList, &e->InInitializationOrderLinks } };
    if (!on) ldr_addr_remove(e);
    else if (!list_linked(&e->InLoadOrderLinks)) { ldr_addr_insert(e); e->LoadTime = ldr_now_filetime(); }
    for (auto &l : ls) {
        if (!on) list_unlink(l.link);
        else if (!list_linked(l.link)) list_append(l.head, l.link);
    }
    if (!on && tt_dbg_on) tt_dbg_dll_gone(m);
}

/* v (modules unloaded together) in reverse InInitializationOrderModuleList order, dependents first; those not on
 * the list after them. The list is the program's to change: read with probes and Floyd cycle detection. */
void tt_loader::reverse_init_order(std::vector<tt_module *> &v)
{
    if (v.size() <= 1) return;
    std::unordered_map<const void *, tt_module *> by_link;
    by_link.reserve(v.size());
    for (tt_module *m : v)
        if (m->ldr) by_link.emplace(&m->ldr->InInitializationOrderLinks, m);
    std::vector<tt_module *> out;
    out.reserve(v.size());
    std::unordered_set<tt_module *> added;
    added.reserve(v.size());
    LIST_ENTRY *head = ldr_data ? &ldr_data->InInitializationOrderModuleList : NULL;
    void *cur = NULL;
    bool ok = head && tt_peek_ptr(&head->Blink, &cur);
    void *slow = cur;
    bool step_slow = false;
    while (ok && cur && cur != head && out.size() < v.size()) {
        auto it = by_link.find(cur);
        if (it != by_link.end() && added.insert(it->second).second)
            out.push_back(it->second);
        ok = tt_peek_ptr(&((LIST_ENTRY *)cur)->Blink, &cur);
        if (!ok || !cur || cur == head) break;
        if (step_slow) {
            if (!tt_peek_ptr(&((LIST_ENTRY *)slow)->Blink, &slow)) break;
        }
        step_slow = !step_slow;
        if (cur == slow) break;
    }
    for (tt_module *m : v)
        if (added.insert(m).second) out.push_back(m);
    v.swap(out);
}

/* Is addr in the image of a module of the program's (not a builtin's)? For the stop handler (process.cpp): a read
 * section without a no-suspend region, async-signal-safe, never blocks. */
bool tt_pe_code_addr(uintptr_t addr)
{
    return tt::with_module_by_addr_signal((const void *)addr, [](tt_module *m) { return m && !m->builtin; });
}
/* The base of the module found, read inside a single ModListRead no-suspend section (the module may be freed by
 * FreeLibrary once the section ends). */
void *tt_loader::module_base_by_name(const char *name, bool *redirected, bool sys_only)
{
    if ((!strcasecmp(name, "comctl32") || !strcasecmp(name, "comctl32.dll")) && comctl32_v6_active()) {
        tt::ModListRead rd;
        tt_module *m = __atomic_load_n(&comctl32_v6_mod, __ATOMIC_ACQUIRE);
        if (m && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) > 0 && !module_dying(m))
            return m->base;
        return NULL;
    }
    size_t wl = strlen(name);
    uint32_t h = tt::module_lname_hash(name, wl);
    tt::ModListRead rd;
    for (int tries = 0; tries < 4; tries++) {
        unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        const tt_modtab *t = __atomic_load_n(&tt_modtab_cur, __ATOMIC_ACQUIRE);
        if (!t || !t->cap) break;
        if (s & 1) { __builtin_ia32_pause(); continue; }
        unsigned mask = t->cap * 2u - 1u;
        const tt::modname_slot *slots = tt::modtab_name_slots(t);
        void *live = NULL, *dying = NULL;
        bool saw_redir = false;
        for (unsigned step = 0, idx = h & mask; step <= mask; step++, idx = (idx + 1u) & mask) {
            tt_module *m = __atomic_load_n(&slots[idx].mod, __ATOMIC_RELAXED);
            if (!m) break;
            if (__atomic_load_n(&slots[idx].hash, __ATOMIC_RELAXED) != h) continue;
            if (!tt::module_lname_eq(tt::module_full_name(m), name, wl)) continue;
            if (tt_module_ldr_flags(m) & LDRP_REDIRECTED) { saw_redir = true; continue; }
            if (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) continue;
            if (sys_only && !m->builtin && !(m->unix_path && in_system_dir(m->unix_path))) continue;
            if (!module_dying(m)) { live = m->base; break; }
            if (!dying) dying = m->base;
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED) == s) {
            if (!live && saw_redir && redirected) *redirected = true;
            return live ? live : dying;
        }
    }
    void *dying = NULL;
    TT_FOR_EACH_MODULE(m) {
        if (!tt::module_lname_eq(tt::module_full_name(m), name, wl)) continue;
        if (tt_module_ldr_flags(m) & LDRP_REDIRECTED) { if (redirected) *redirected = true; continue; }   /* as find_live_module_by_name_locked */
        if (m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) continue;
        if (sys_only && !m->builtin && !(m->unix_path && in_system_dir(m->unix_path))) continue;
        if (!module_dying(m)) return m->base;
        if (!dying) dying = m->base;
    }
    return dying;
}
/* Loads by full path are matched by the file, not the name (bug: a wrapper DLL in the game's directory that
 * loads <system32>\ddraw.dll, dinput8.dll or d3d9.dll by path, as DDrawCompat, dxwrapper and mod loaders do,
 * got itself back and recursed): the native module mapped from that file (real path), or for a path in the
 * system directory without a real file there the builtin of that name. */
/* O(1) live-module name lookup via tt_modtab's existing name hash index (falls back to list scan if off). */
static tt_module *find_live_mod_fast(const char *name, bool sys_only = false)
{
    char want[tt::module_name_max];
    tt::module_lname_normalize(name, want, sizeof want);
    size_t wl = strlen(want);
    uint32_t h = tt::module_lname_hash(want, wl);
    for (int tries = 0; tries < 4; tries++) {
        unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        const tt_modtab *t = __atomic_load_n(&tt_modtab_cur, __ATOMIC_ACQUIRE);
        if (!t || !t->cap) break;
        if (s & 1u) { __builtin_ia32_pause(); continue; }
        unsigned mask = t->cap * 2u - 1u;
        const tt::modname_slot *slots = tt::modtab_name_slots(t);
        tt_module *hit = NULL;
        for (unsigned step = 0, idx = h & mask; step <= mask; step++, idx = (idx + 1u) & mask) {
            tt_module *m = __atomic_load_n(&slots[idx].mod, __ATOMIC_RELAXED);
            if (!m) break;
            if (__atomic_load_n(&slots[idx].hash, __ATOMIC_RELAXED) != h) continue;
            if (module_dying(m) || (tt_module_ldr_flags(m) & LDRP_REDIRECTED)) continue;
            if (m->builtin && !m->pinned && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) continue;
            if (sys_only && !m->builtin && !(m->unix_path && tt_loader::in_system_dir(m->unix_path))) continue;
            if (tt::module_lname_eq(tt::module_full_name(m), want, wl)) { hit = m; break; }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED) == s) return hit;
    }
    return find_live_module_by_name_locked(name, sys_only);
}
tt_module *tt_loader::module_by_file(const char *real)
{
    tt::ModListRead rd;
    uint32_t h = tt::module_lname_hash(real, strlen(real));
    for (int tries = 0; tries < 4; tries++) {
        unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        const modpath_tab *pt = __atomic_load_n(&modpath_cur, __ATOMIC_ACQUIRE);
        if (!pt || !pt->cap) break;
        if (s & 1u) { __builtin_ia32_pause(); continue; }
        unsigned mask = pt->cap - 1u;
        tt_module *hit = NULL;
        for (unsigned step = 0, idx = h & mask; step <= mask; step++, idx = (idx + 1u) & mask) {
            tt_module *m = __atomic_load_n(&pt->slots[idx].mod, __ATOMIC_RELAXED);
            if (!m) break;
            if (__atomic_load_n(&pt->slots[idx].hash, __ATOMIC_RELAXED) == h &&
                !m->builtin && !module_dying(m) && m->unix_path && !strcmp(m->unix_path, real)) {
                hit = m;
                break;
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED) == s) return hit;
    }
    TT_FOR_EACH_MODULE(m) if (!m->builtin && !module_dying(m) && m->unix_path && !strcmp(m->unix_path, real)) return m;
    return NULL;
}
tt_module *tt_loader::module_of_gone_file(const char *path)
{
    tt::ModListRead rd;
    TT_FOR_EACH_MODULE(m) if (!m->builtin && !module_dying(m) && m->unix_path && !strcasecmp(m->unix_path, path)) return m;
    return NULL;
}
static tt_module *builtin_by_lname_locked(const char *lname)
{
    if (!strcmp(lname, "comctl32")) return __atomic_load_n(&comctl32_v5_mod, __ATOMIC_ACQUIRE);
    if (is_comctl32_v6_lname(lname)) return __atomic_load_n(&comctl32_v6_mod, __ATOMIC_ACQUIRE);
    size_t wl = strlen(lname);
    uint32_t h = tt::module_lname_hash(lname, wl);
    for (int tries = 0; tries < 4; tries++) {
        unsigned s = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
        const tt_modtab *t = __atomic_load_n(&tt_modtab_cur, __ATOMIC_ACQUIRE);
        if (!t || !t->cap) break;
        if (s & 1u) { __builtin_ia32_pause(); continue; }
        unsigned mask = t->cap * 2u - 1u;
        const tt::modname_slot *slots = tt::modtab_name_slots(t);
        tt_module *hit = NULL;
        for (unsigned step = 0, idx = h & mask; step <= mask; step++, idx = (idx + 1u) & mask) {
            tt_module *m = __atomic_load_n(&slots[idx].mod, __ATOMIC_RELAXED);
            if (!m) break;
            if (__atomic_load_n(&slots[idx].hash, __ATOMIC_RELAXED) == h &&
                m->builtin && tt::module_lname_eq(tt::module_full_name(m), lname, wl)) {
                hit = m;
                break;
            }
        }
        __atomic_thread_fence(__ATOMIC_ACQUIRE);
        if (__atomic_load_n(&tt_modtab_seq, __ATOMIC_RELAXED) == s) return hit;
    }
    char have[64];
    TT_FOR_EACH_MODULE(m) {
        if (!m->builtin) continue;
        base_name_lower(m->name, have, sizeof have, true);
        if (!strcmp(lname, have)) return m;
    }
    return NULL;
}
static tt_module *builtin_by_lname(const char *lname)
{
    tt::ModListRead rd;
    return builtin_by_lname_locked(lname);
}
static bool other_arch_image(const char *path);
std::string tt_loader::in_program_dir(const char *name, bool load)
{
    std::string at;
    if (!name[0] || name[0] == '\\' || name[0] == '/' || name[1] == ':' || !tt_main_module || !tt_main_module->win_path) return at;
    if (char *exe = tt_w2u(tt_main_module->win_path, -1)) { at = exe; free(exe); }
    at.resize(at.rfind('\\') + 1);
    if (at.empty()) return at;
    at += name;
    char *up = dll_unix_path(at.c_str(), true);
    if (!up || access(up, F_OK) || (load && other_arch_image(up))) at.clear();
    free(up);
    return at;
}
/* the same for the current folder, "C:sub\x.dll" of its drive included: one read of it, another thread may change it at any moment */
static std::string in_current_dir(const char *name)
{
    char *cur = tt_cwd_get();
    std::string at = cur ? cur : "";
    free(cur);
    if (name[1] == ':') {
        if (at[0] == 0 || at[1] != ':' || tt_ascii_tolower(at[0]) != tt_ascii_tolower(name[0])) return "";
        name += 2;
    }
    if (at.empty()) return at;
    if (at.back() != '\\') at += '\\';
    at += name;
    char *up = dll_unix_path(at.c_str(), true);
    if (!up || access(up, F_OK)) at.clear();
    free(up);
    return at;
}
/* the Unix path of a DLL named by path (malloc'd, NULL on failure): a file name without an extension gets ".dll"
 * (Windows; a trailing dot keeps it bare). The program's name decides: the path conversion drops a trailing dot.
 * LoadLibrary and GetModuleHandle both use it. A relative path is looked for in the program's folder before the current
 * one (Windows 26100, RUN23 FW 5) */
char *tt_loader::dll_unix_path(const char *name, bool current_only)
{
    if (!current_only) {
        std::string at = in_program_dir(name);
        if (!at.empty()) return dll_unix_path(at.c_str(), true);
    }
    const char *bn = name;
    for (const char *q = name; *q; q++) if (*q == '\\' || *q == '/') bn = q + 1;
    std::string n = name;
    if (!strchr(bn, '.')) n += ".dll";   /* before the conversion: it finds the file's case on disk */
    return n[0] == '/' ? strdup(n.c_str()) : tt_win_to_unix(n.c_str());
}
/* a Unix path directly in the prefix's system32 or SysWOW64 (where Windows' own DLLs, the builtins, live) */
bool tt_loader::in_system_dir(const char *unix_path)
{
    size_t l = strlen(tt_prefix);
    if (strncmp(unix_path, tt_prefix, l) || strncasecmp(unix_path + l, "/drive_c/windows/", 17)) return false;   /* in any case (Wine-made prefixes) */
    const char *r = unix_path + l + 17;
    if (strncasecmp(r, "system32/", 9) && strncasecmp(r, "syswow64/", 9)) return false;
    const char *sub = r + 9;
    if (!strncasecmp(sub, "wbem/", 5)) sub += 5;
    else if (!strncasecmp(sub, "drivers/", 8)) sub += 8;
    return sub[0] && !strchr(sub, '/');
}
static bool relay_lookup(const void *addr, const char **dll, void **target);
static bool addr_in_titania(const void *p);
static tt_module *builtin_exact_or_family_locked(const char *lname)
{
    if (tt_module *m = builtin_by_lname_locked(lname)) return m;
    /* Table name is itself a builtin_group (e.g. "d3dcompiler" for d3dcompiler_47.dll) */
    if (!builtin_group(lname, false)) {
        TT_FOR_EACH_MODULE(m)
            if (m->builtin && m->builtin_group && !strcmp(m->builtin_group, lname))
                return m;
    }
    return NULL;
}
static void *builtin_module_base_by_dll_locked(const char *dll)
{
    if (!dll || !dll[0]) return NULL;
    char lname[64];
    base_name_lower(dll, lname, sizeof lname, true);
    if (tt_module *m = builtin_exact_or_family_locked(lname)) return m->base;
    const char *group = builtin_group(lname, false);
    if (!group) return NULL;
    if (strcmp(group, lname)) {
        if (tt_module *m = builtin_by_lname_locked(group)) return m->base;
    }
    /* group host itself not loaded (e.g. ucrtbase without msvcrt, or gdi32 without user32) */
    TT_FOR_EACH_MODULE(m)
        if (m->builtin && m->builtin_group && !strcmp(m->builtin_group, group))
            return m->base;
    return NULL;
}
static void *builtin_module_base_by_dll(const char *dll)
{
    tt::ModListRead rd;
    return builtin_module_base_by_dll_locked(dll);
}
static int builtin_dll_priority(const char *dll)
{
    if (!strcmp(dll, "ntdll")) return 4;
    if (!strcmp(dll, "kernel32") || !strcmp(dll, "user32") || !strcmp(dll, "gdi32") || !strcmp(dll, "msvcrt")) return 3;
    if (!strcmp(dll, "win32u")) return 1;
    return 2;
}
/* Lazy sorted reverse export-address index (built once outside ModListRead, rebuilt only if
 * export_tables or win32u's lazily filled count changes) for O(log N) builtin_base_by_addr. */
struct BuiltinAddrEntry { const void *fn; const char *dll; int pri; uint32_t order; };
struct BuiltinAddrIndex {
    tt_export_table *head;
    tt_export_table *w32_tab;
    size_t w32_count;
    std::vector<BuiltinAddrEntry> entries;
};
static BuiltinAddrIndex *g_builtin_addr_idx;
static pthread_mutex_t g_builtin_addr_idx_lock = PTHREAD_MUTEX_INITIALIZER;
static const BuiltinAddrIndex *builtin_addr_index_get()
{
    tt_export_table *head = __atomic_load_n(&export_tables, __ATOMIC_ACQUIRE);
    BuiltinAddrIndex *idx = __atomic_load_n(&g_builtin_addr_idx, __ATOMIC_ACQUIRE);
    if (idx && idx->head == head &&
        (!idx->w32_tab || __atomic_load_n(&idx->w32_tab->count, __ATOMIC_ACQUIRE) == idx->w32_count))
        return idx;
    tt::SysvScopedLock l(g_builtin_addr_idx_lock);
    head = __atomic_load_n(&export_tables, __ATOMIC_ACQUIRE);
    idx = __atomic_load_n(&g_builtin_addr_idx, __ATOMIC_RELAXED);
    if (idx && idx->head == head &&
        (!idx->w32_tab || __atomic_load_n(&idx->w32_tab->count, __ATOMIC_ACQUIRE) == idx->w32_count))
        return idx;
    auto *ni = new (std::nothrow) BuiltinAddrIndex{ head, nullptr, 0, {} };
    if (!ni) return idx;
    uint32_t order = 0;
    for (tt_export_table *t = head; t; t = t->next, order++) {
        bool is_w32 = !strcmp(t->dll, "win32u");
        size_t count = is_w32 ? __atomic_load_n(&t->count, __ATOMIC_ACQUIRE) : t->count;
        if (is_w32 && count == 0) { ni->w32_tab = t; ni->w32_count = 0; }
        int pri = builtin_dll_priority(t->dll);
        for (size_t i = 0; i < count; i++) {
            const void *fn = t->exports[i].fn;
            if (fn && !hidden_export(t->exports[i].name)) {
                if (!tt::try_vec_grow(ni->entries, ni->entries.size() + 1u)) {
                    delete ni;
                    return idx;
                }
                ni->entries.push_back({ fn, t->dll, pri, order });
            }
        }
    }
    std::sort(ni->entries.begin(), ni->entries.end(), [](const BuiltinAddrEntry &a, const BuiltinAddrEntry &b) {
        if (a.fn != b.fn) return (uintptr_t)a.fn < (uintptr_t)b.fn;
        if (a.pri != b.pri) return a.pri > b.pri;
        return a.order < b.order;
    });
    size_t w = 0;
    for (size_t r = 0; r < ni->entries.size(); r++) {
        if (w && ni->entries[w - 1].fn == ni->entries[r].fn && !strcmp(ni->entries[w - 1].dll, ni->entries[r].dll))
            continue;
        ni->entries[w++] = ni->entries[r];
    }
    ni->entries.resize(w);
    __atomic_store_n(&g_builtin_addr_idx, ni, __ATOMIC_RELEASE);
    return ni;
}
/* Resolve a Titania builtin export address against currently loaded builtin modules under ModListRead:
 * prefer any matching export table whose exact module (or family/group-name table like d3dcompiler)
 * is loaded, ordered ntdll > core > other > win32u; otherwise fall back to group resolution. */
static void *builtin_base_by_addr(const void *addr)
{
    if (!addr) return NULL;
    const BuiltinAddrIndex *idx = builtin_addr_index_get();
    if (!idx) return NULL;
    const auto &v = idx->entries;
    auto it = std::lower_bound(v.begin(), v.end(), addr, [](const BuiltinAddrEntry &e, const void *p) {
        return (uintptr_t)e.fn < (uintptr_t)p;
    });
    if (it == v.end() || it->fn != addr) return NULL;
    tt::ModListRead rd;
    const char *unloaded_dll = it->dll;
    for (; it != v.end() && it->fn == addr; ++it) {
        if (tt_module *m = builtin_exact_or_family_locked(it->dll))
            return m->base;
    }
    return builtin_module_base_by_dll_locked(unloaded_dll);
}
void *tt_loader::module_base_by_addr(const void *addr)
{
    if (!addr) return NULL;
    if (void *b = tt::with_module_by_addr(addr, [](tt_module *m) -> void * { return m ? m->base : NULL; }))
        return b;
    /* Builtin exports live in Titania's ELF or TITANIA_RELAY trampolines rather than their PE image.
     * Acquire relay_lock outside ModListRead so lock order stays strictly acyclic. */
    const char *dll = NULL;
    void *target = NULL;
    if (relay_lookup(addr, &dll, &target)) {
        if (void *b = builtin_module_base_by_dll(dll)) return b;
        return target ? builtin_base_by_addr(target) : NULL;
    }
    if (addr_in_titania(addr))
        return builtin_base_by_addr(addr);
    return NULL;
}
/* GetModuleHandleEx(FROM_ADDRESS | UNCHANGED_REFCOUNT) fast path: one read section (the slow path's lookup and recheck
 * in one); NULL: take the full lookup (module_handle_ex_slow) */
WINAPI void *tt_loader::module_base_by_addr_unchanged(const void *addr)
{
    return tt::with_module_by_addr(addr, [](tt_module *m) -> void * {
        return m && !(m->builtin && __atomic_load_n(&m->refcount, __ATOMIC_RELAXED) <= 0) ? m->base : NULL;
    });
}

/* The export directory of the builtin ntdll, kernel32 and kernelbase: the names GetProcAddress
 * resolves for the DLL through the export tables, in the order builtin_lookup_uncached tries them
 * (the DLL's own tables, its group host's, its group's; kernel32 without the kernelbase-only names
 * GetProcAddress refuses; ntdll's C-runtime subset from msvcrt; kernelbase's shlwapi names), sorted as
 * the format wants, each with the address GetProcAddress returns. Programs that walk a base DLL's
 * export table themselves find their way: Microsoft's Layer for Unicode (unicows.lib, linked into
 * installers of the 2000s such as the VC++ 2008 redistributable's install.exe) decides "Windows NT"
 * by finding LdrUnloadDll in ntdll's export directory and otherwise loads unicows.dll (bug: without a
 * directory every W function of such a program failed, its CRT with R6009); packers look
 * LoadLibraryA and GetProcAddress up in kernel32's. Almost no program reads it, so it is built on
 * first access (review 73b M1: built eagerly it cost every 32-bit process ~2.5 ms and 210 KB): the
 * pages are reserved PROT_NONE, and the first read faults into tt_lazy_export_dir (seh32.cpp's fault
 * handler; VirtualQuery, VirtualProtect, IsBadReadPtr and ReadProcessMemory build it first too).
 * The 5 base DLLs (ntdll, kernel32, kernelbase, win32u, user32) keep full fixed spans and body pages;
 * every builtin DLL but an API set has an .rsrc (RT_VERSION); all other builtin DLLs with exportable code
 * symbols expose compact page-rounded PE export directories scanning their own tables (plus explicit
 * Windows table aliases) without group pollution, while API sets and builtins without code exports have
 * no sections but that .rsrc. Each code export's RVA points to a
 * 32-byte hookable in-image .text thunk (14-byte plain prologue + FF 25 indirect jump through the image's
 * .data function table, relocated via .reloc on i386; syscall stubs and ntdll/kernel32 body pages on
 * base DLLs) so manual PE EAT walks, GetProcAddress, and imports return the exact same MEM_IMAGE address.
 * Data exports (e.g. CRT variables; exception: i386 Wow64Transition in .data), ordinal-only exports ("#N"),
 * and "_o_" aliases are left out of the PE directory; GetProcAddress still resolves them. */
static bool is_kernelbase_only(const char *name);
static bool advapi32_lacks(const char *name);
static const char *base_dll_name(const char *lname)
{
    static const char *const names[] = { "ntdll", "kernel32", "kernelbase", "win32u", "user32" };
    for (const char *n : names) if (!strcmp(lname, n)) return n;
    return nullptr;
}
static bool is_base_dll(const char *lname) { return base_dll_name(lname) != nullptr; }
static bool lname_has_ext(const char *lname)
{
    size_t l = strlen(lname);
    return (l > 4 && (!strcmp(lname + l - 4, ".drv") || !strcmp(lname + l - 4, ".acm") || !strcmp(lname + l - 4, ".ocx") || !strcmp(lname + l - 4, ".cpl"))) ||
           (l > 3 && !strcmp(lname + l - 3, ".ax"));
}
#ifdef __x86_64__
/* the DLLs whose Nt exports are system call stubs (syscall.cpp): TT_STUBS_*, -1 for the others */
static int stub_set(const char *lname) { return !strcmp(lname, "ntdll") ? TT_STUBS_NTDLL : !strcmp(lname, "win32u") ? TT_STUBS_WIN32U : -1; }
#endif
/* a return address inside Titania's own code (a registry call of Titania's, not the program's) */
extern "C" char __executable_start[], etext[], _end[];
extern WINAPI bool tt_d3d_native_is_code(const void *p);   /* src/d3d_native.cpp */
static bool is_code(const void *fn) { return ((const char *)fn >= __executable_start && (const char *)fn < etext) || tt_d3d_native_is_code(fn); }
#ifndef __x86_64__
/* Shared < 2 GiB bump arena for i386 non-code TT_EXPORTS data globals (callable during constructors and
 * runtime). Maps 64 KiB aligned slabs descending from 0x7EE00000 (below user32@0x7EF00000) and returns
 * nullptr on OOM — never falls back to >= 2 GiB host ELF .data/.bss. */
extern "C" void *tt_low_data_alloc(size_t size, size_t align)
{
    static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
    static uint8_t *cur = nullptr;
    static size_t rem = 0;
    static uintptr_t next_hint = 0x7EE00000u;
    if (!size) size = 1;
    if (align < sizeof(void *)) align = sizeof(void *);
    if ((align & (align - 1u)) != 0u) return nullptr;
    pthread_mutex_lock(&mu);
    uintptr_t p = (uintptr_t)cur;
    uintptr_t aligned = (p + align - 1u) & ~(uintptr_t)(align - 1u);
    size_t pad = (aligned >= p) ? (size_t)(aligned - p) : SIZE_MAX;
    if (cur && pad <= rem && size <= rem - pad) {
        void *res = (void *)aligned;
        cur = (uint8_t *)aligned + size;
        rem -= pad + size;
        pthread_mutex_unlock(&mu);
        return res;
    }
    size_t want = size;
    if (align > 0x1000u) {
        if (__builtin_add_overflow(want, align, &want)) { pthread_mutex_unlock(&mu); return nullptr; }
    }
    size_t map_sz = (want <= 0x10000u) ? 0x10000u : ((want + 0xFFFFu) & ~(size_t)0xFFFFu);
    if (map_sz < want || map_sz > 0x6EE00000u) { pthread_mutex_unlock(&mu); return nullptr; }
    void *mapped = MAP_FAILED;
    uintptr_t top = next_hint;
    if (top > 0x7EF00000u - map_sz) top = (0x7EF00000u - map_sz) & ~(uintptr_t)0xFFFFu;
    for (uintptr_t hint = top; hint >= 0x10000000u; hint -= 0x10000u) {
        void *m = mmap((void *)hint, map_sz, PROT_READ | PROT_WRITE,
                       MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
        if (m == (void *)hint && (uintptr_t)m + map_sz <= 0x7EF00000u) {
            mapped = m;
            next_hint = (hint >= 0x10010000u) ? (hint - 0x10000u) : 0u;
            break;
        }
        if (m != MAP_FAILED) munmap(m, map_sz);
        if (hint < 0x10010000u) break;
    }
    if (mapped == MAP_FAILED) { pthread_mutex_unlock(&mu); return nullptr; }
    uintptr_t mp = (uintptr_t)mapped;
    uintptr_t ma = (mp + align - 1u) & ~(uintptr_t)(align - 1u);
    size_t mpad = (size_t)(ma - mp);
    if (mpad > map_sz || size > map_sz - mpad) { munmap(mapped, map_sz); pthread_mutex_unlock(&mu); return nullptr; }
    if (map_sz - mpad - size > rem) {
        cur = (uint8_t *)ma + size;
        rem = map_sz - mpad - size;
    }
    pthread_mutex_unlock(&mu);
    return (void *)ma;
}
#endif
WINAPI __attribute__((no_stack_protector)) bool tt_code_is_titania(const void *p)
{
    return (const char *)p >= __executable_start && (const char *)p < etext;
}
/* Lock-free, syscall-free check that p falls inside an executable (PF_X) PT_LOAD segment of a
 * loaded host ELF DSO (e.g. dlopen'd libvkd3d-utils.so.1); rejects .rodata/.data/.bss/gaps. */
static bool code_is_host_exec(const void *p)
{
    uintptr_t a = (uintptr_t)p;
    if (a < 0x10000u) return false;
    if (tt_code_is_titania(p)) return true;
    struct dl_find_object o;
    if (_dl_find_object((void *)a, &o) != 0) return false;
    uintptr_t map_lo = (uintptr_t)o.dlfo_map_start;
    uintptr_t map_hi = (uintptr_t)o.dlfo_map_end;
    if (!map_lo || map_hi <= map_lo || a < map_lo || a >= map_hi) return false;
    size_t map_len = map_hi - map_lo;
    ElfW(Ehdr) eh;
    if (map_len < sizeof(eh) || !tt_peek_copy(&eh, (const void *)map_lo, sizeof(eh))) return false;
    if (memcmp(eh.e_ident, ELFMAG, SELFMAG) != 0) return false;
    if (eh.e_ident[EI_CLASS] != (TT_64 ? ELFCLASS64 : ELFCLASS32)) return false;
    if (eh.e_phentsize != sizeof(ElfW(Phdr)) || !eh.e_phnum || eh.e_phnum > 256) return false;
    if ((uint64_t)eh.e_phoff > (uint64_t)map_len) return false;
    size_t ph_off = (size_t)eh.e_phoff;
    size_t ph_bytes = (size_t)eh.e_phnum * sizeof(ElfW(Phdr));
    if (ph_bytes > map_len - ph_off) return false;
    const uint8_t *ph_base = (const uint8_t *)map_lo + ph_off;
    uintptr_t min_vaddr = ~(uintptr_t)0;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
        ElfW(Phdr) ph;
        if (!tt_peek_copy(&ph, ph_base + (size_t)i * sizeof(ph), sizeof(ph))) return false;
        if (ph.p_type == PT_LOAD && ph.p_memsz) {
            uintptr_t vlo = (uintptr_t)ph.p_vaddr & ~(uintptr_t)0xFFF;
            if (vlo < min_vaddr) min_vaddr = vlo;
        }
    }
    if (min_vaddr == ~(uintptr_t)0) return false;
    for (unsigned i = 0; i < eh.e_phnum; i++) {
        ElfW(Phdr) ph;
        if (!tt_peek_copy(&ph, ph_base + (size_t)i * sizeof(ph), sizeof(ph))) return false;
        if (ph.p_type != PT_LOAD || !(ph.p_flags & PF_X) || !ph.p_memsz) continue;
        if ((uintptr_t)ph.p_vaddr < min_vaddr) continue;
        uintptr_t off = (uintptr_t)ph.p_vaddr - min_vaddr;
        if (off >= map_len) continue;
        uintptr_t slo = map_lo + off;
        uintptr_t avail = map_hi - slo;
        uintptr_t sz = (uintptr_t)ph.p_memsz < avail ? (uintptr_t)ph.p_memsz : avail;
        if (a >= slo && a - slo < sz) return true;
    }
    return false;
}
static WINAPI __attribute__((noinline, cold)) bool code_callable_non_titania(const void *p)
{
    return tt_vm_code_executable(p) || code_is_host_exec(p);
}
WINAPI __attribute__((no_stack_protector)) bool tt_code_callable(const void *p)
{
    if (!p) return false;
    if (((const char *)p >= __executable_start && (const char *)p < etext) || tt_d3d_native_is_code(p)) return true;
    return code_callable_non_titania(p);
}
static bool addr_in_titania(const void *p)
{
    return (const char *)p >= __executable_start && (const char *)p < _end;
}
/* Standard Wine/Proton exports listed in ntdll/kernel32/imm32 export directories; Proton's internal
 * opengl32 wglWine* helpers (and any non-public wine_* names) stay omitted from export directories. */
static bool is_public_wine_export(const char *n)
{
    return tt_str_is(n, "wine_get_version") ||
           tt_str_is(n, "wine_get_build_id") ||
           tt_str_is(n, "wine_get_host_version") ||
           tt_str_is(n, "wine_nt_to_unix_file_name") ||
           tt_str_is(n, "wine_unix_to_nt_file_name") ||
           tt_str_is(n, "wine_get_unix_file_name") ||
           tt_str_is(n, "wine_get_dos_file_name") ||
           tt_str_is(n, "wine_server_call") ||
           tt_str_is(n, "wine_server_fd_to_handle") ||
           tt_str_is(n, "wine_server_handle_to_fd") ||
           tt_str_is(n, "__wine_unix_call") ||
           tt_str_is(n, "__wine_unix_call_dispatcher") ||
           tt_str_is(n, "__wine_syscall_dispatcher") ||
           tt_str_is(n, "__wine_unixlib_handle") ||
           tt_str_is(n, "__wine_ctrl_routine") ||
           tt_str_is(n, "__wine_unix_spawnvp") ||
           tt_str_is(n, "__wine_dbg_get_channel_flags") ||
           tt_str_is(n, "__wine_dbg_strdup") ||
           tt_str_is(n, "__wine_dbg_output") ||
           tt_str_is(n, "__wine_dbg_header") ||
           tt_str_is(n, "__wine_dbg_write") ||
           tt_str_is(n, "__wine_dbg_ftrace") ||
           tt_str_is(n, "__wine_get_unix_env") ||
           tt_str_is(n, "__wine_set_unix_env") ||
           tt_str_is(n, "__wine_ime_wnd_proc");
}
static bool wine_internal_name(const char *n)
{
    if (tt_str_starts(n, "wine_") || tt_str_starts(n, "__wine_")) return !is_public_wine_export(n);
    return tt_str_starts(n, "wglWine");
}
/* The directory is built in the SIGSEGV handler of the thread that first reads it (on the 64 KiB alternate stack):
 * no malloc, no STL, no locks (review 88 L1). Scratch memory comes from mmap. */
struct dir_scratch { const tt_export **ex; size_t n, cap; };
static bool is_ntdll_only(const char *name);
static bool is_k32_satellite_only(const char *n);
static bool not_kernelbase_only(const char *n) { return !is_kernelbase_only(n) && !is_ntdll_only(n); }
static bool not_k32_excluded(const char *n) { return not_kernelbase_only(n) && !is_k32_satellite_only(n); }
static bool not_kb_excluded(const char *n) { return !is_ntdll_only(n) && !is_k32_satellite_only(n); }
static bool not_advapi32_lacks(const char *n) { return !advapi32_lacks(n); }
static bool ntdll_k32_name(const char *n)
{
    if (tt_str_is(n, "NtVdm64CreateProcessInternalW")) return false;   /* kernel32's own export, not ntdll's */
    return (tt_str_starts(n, "Nt") && n[2] >= 'A' && n[2] <= 'Z') ||
           (tt_str_starts(n, "Rtl") && n[3] >= 'A' && n[3] <= 'Z') ||
           (tt_str_starts(n, "Zw") && n[2] >= 'A' && n[2] <= 'Z') ||
           tt_str_is(n, "VerSetConditionMask") ||
           tt_str_is(n, "__C_specific_handler") ||
           tt_str_is(n, "_local_unwind");
}
static bool k32_advapi32_name(const char *n)
{
    static const char *const exact[] = {
        "CreateProcessAsUserA", "CreateProcessAsUserW", "OpenProcessToken", "OpenThreadToken", "SetThreadToken",
        "RegCloseKey", "RegCopyTreeW", "RegCreateKeyExA", "RegCreateKeyExW", "RegDeleteKeyExA", "RegDeleteKeyExW",
        "RegDeleteTreeA", "RegDeleteTreeW", "RegDeleteValueA", "RegDeleteValueW", "RegDisablePredefinedCacheEx",
        "RegEnumKeyExA", "RegEnumKeyExW", "RegEnumValueA", "RegEnumValueW", "RegFlushKey",
        "RegGetKeySecurity", "RegGetValueA", "RegGetValueW", "RegLoadKeyA", "RegLoadKeyW",
        "RegLoadMUIStringA", "RegLoadMUIStringW", "RegNotifyChangeKeyValue",
        "RegOpenCurrentUser", "RegOpenKeyExA", "RegOpenKeyExW", "RegOpenUserClassesRoot",
        "RegQueryInfoKeyA", "RegQueryInfoKeyW", "RegQueryValueExA", "RegQueryValueExW",
        "RegRestoreKeyA", "RegRestoreKeyW", "RegSaveKeyExA", "RegSaveKeyExW",
        "RegSetKeySecurity", "RegSetValueExA", "RegSetValueExW", "RegUnLoadKeyA", "RegUnLoadKeyW",
    };
    if (!not_kernelbase_only(n)) return false;
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
#ifndef __x86_64__
static bool wow64_gate_name(const char *n) { return !strcmp(n, "Wow64Transition"); }
#endif
static bool k32_ntdll_name(const char *n)
{
    if (!TT_64 && !strcmp(n, "Wow64Transition")) return true;
    return !strncmp(n, "Rtl", 3) && n[3] >= 'A' && n[3] <= 'Z' && !is_ntdll_only(n);
}
static bool kernelbase_user32_name(const char *n)
{
    static const char *const exact[] = {
        "CharLowerA", "CharLowerBuffA", "CharLowerBuffW", "CharLowerW",
        "CharNextA", "CharNextExA", "CharNextW", "CharPrevA", "CharPrevExA", "CharPrevW",
        "CharUpperA", "CharUpperBuffA", "CharUpperBuffW", "CharUpperW",
        "IsCharAlphaA", "IsCharAlphaNumericA", "IsCharAlphaNumericW", "IsCharAlphaW",
        "IsCharLowerA", "IsCharLowerW", "IsCharUpperA", "IsCharUpperW",
        "LoadStringA", "LoadStringW",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
static bool kernelbase_ntdll_name(const char *n)
{
    return (tt_str_starts(n, "Etw") && n[3] >= 'A' && n[3] <= 'Z') ||
           tt_str_is(n, "__chkstk") || tt_str_is(n, "__C_specific_handler") || tt_str_is(n, "_local_unwind") ||
           (!TT_64 && tt_str_is(n, "Wow64Transition"));
}
namespace tt_loader {
bool kernelbase_ntdsapi_name(const char *n);
bool kernelbase_wininet_name(const char *n);
bool kernelbase_shell32_name(const char *n);
bool kernelbase_msvcrt_name(const char *n);
bool ntdll_crt_name(const char *n);   /* loader_builtin.cpp */
}
static bool urlmon_propsys_name(const char *n)
{
    return !strcmp(n, "InitPropVariantFromBuffer") || !strcmp(n, "InitVariantFromBuffer") ||
           !strcmp(n, "InitVariantFromGUIDAsString") || !strcmp(n, "PropVariantToGUID") ||
           !strcmp(n, "VariantCompare") || !strcmp(n, "VariantToGUID");
}
/* Base DLLs scan ONLY their own tables plus their explicit Windows cross-table sources (never
 * dumping unrelated group satellites like gdiplus/setupapi/wldap32/softpub into base EATs). */
template <class F>
static void visit_base_sources(const char *lname, F &&fn)
{
    if (!strcmp(lname, "user32")) {
        fn("user32", (bool (*)(const char *))nullptr);
#ifndef __x86_64__
        fn("ntdll", wow64_gate_name);
#endif
    } else if (!strcmp(lname, "win32u")) {
        fn("win32u", (bool (*)(const char *))nullptr);
    } else if (!strcmp(lname, "ntdll")) {
        fn("ntdll", (bool (*)(const char *))nullptr);
        fn("kernel32", ntdll_k32_name);
    } else if (!strcmp(lname, "kernel32")) {
        fn("kernel32", not_k32_excluded);
        fn("kernelbase", not_k32_excluded);
        fn("advapi32", k32_advapi32_name);
        fn("ntdll", k32_ntdll_name);
    } else if (!strcmp(lname, "kernelbase")) {
        fn("kernelbase", (bool (*)(const char *))nullptr);
        fn("kernel32", not_kb_excluded);
        fn("advapi32", (bool (*)(const char *))nullptr);
        fn("psapi", (bool (*)(const char *))nullptr);
        fn("version", (bool (*)(const char *))nullptr);
        fn("wmi", (bool (*)(const char *))nullptr);
        fn("shlwapi", (bool (*)(const char *))nullptr);
        fn("user32", kernelbase_user32_name);
        fn("shell32", tt_loader::kernelbase_shell32_name);
        fn("ntdsapi", tt_loader::kernelbase_ntdsapi_name);
        fn("wininet", tt_loader::kernelbase_wininet_name);
        fn("msvcrt", tt_loader::kernelbase_msvcrt_name);
        fn("ntdll", kernelbase_ntdll_name);
    }
}
static bool shfolder_name(const char *n) { return !strncmp(n, "SHGetFolderPath", 15); }
static bool combase_winrt_name(const char *n)
{
    return (tt_str_starts(n, "Ro") && n[2] >= 'A' && n[2] <= 'Z') ||
           (tt_str_starts(n, "Windows") && (strstr(n, "String") != nullptr || tt_str_is(n, "WindowsIsStringEmpty"))) ||
           tt_str_is(n, "GetRestrictedErrorInfo") || tt_str_is(n, "SetRestrictedErrorInfo");
}
/* cryptsp re-exports advapi32's CryptoAPI and SystemFunction006-035 except the advapi32-only aliases 017/019 */
static bool cryptsp_name(const char *n)
{
    return !strncmp(n, "Crypt", 5) ||
           (!strncmp(n, "SystemFunction", 14) && strcmp(n, "SystemFunction017") && strcmp(n, "SystemFunction019"));
}
static bool cryptbase_name(const char *n) { return tt_str_starts(n, "SystemFunction"); }
static bool advapi32_k32_name(const char *n)
{
    return !strcmp(n, "GetUserNameA") || !strcmp(n, "GetUserNameW") ||
           !strcmp(n, "AllocateLocallyUniqueId") ||
           !strcmp(n, "GetDynamicTimeZoneInformationEffectiveYears");
}
static bool sspi_name(const char *n)
{
    static const char *const exact[] = {
        "InitSecurityInterfaceW", "InitSecurityInterfaceA", "QuerySecurityPackageInfoW", "QuerySecurityPackageInfoA",
        "EnumerateSecurityPackagesW", "EnumerateSecurityPackagesA", "FreeContextBuffer",
        "AcquireCredentialsHandleW", "AcquireCredentialsHandleA", "FreeCredentialsHandle",
        "QueryCredentialsAttributesW", "QueryCredentialsAttributesA",
        "AddCredentialsW", "AddCredentialsA",
        "AddSecurityPackageW", "AddSecurityPackageA", "DeleteSecurityPackageW", "DeleteSecurityPackageA",
        "InitializeSecurityContextW", "InitializeSecurityContextA", "AcceptSecurityContext", "DeleteSecurityContext",
        "ApplyControlToken", "QueryContextAttributesW", "QueryContextAttributesA",
        "SetContextAttributesW", "SetContextAttributesA",
        "EncryptMessage", "DecryptMessage", "SealMessage", "UnsealMessage",
        "CompleteAuthToken", "MakeSignature", "VerifySignature",
        "ImpersonateSecurityContext", "RevertSecurityContext", "QuerySecurityContextToken",
        "ExportSecurityContext", "ImportSecurityContextW", "ImportSecurityContextA",
        "SslEmptyCacheW", "SslEmptyCacheA",
        "GetUserNameExW", "GetUserNameExA", "GetComputerObjectNameW", "GetComputerObjectNameA",
        "TranslateNameW", "TranslateNameA",
    };
    if (tt_str_starts(n, "Lsa") && n[3] >= 'A' && n[3] <= 'Z') return true;
    if (tt_str_starts(n, "Sspi") && n[4] >= 'A' && n[4] <= 'Z') return true;
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
static bool wts_name(const char *n) { return !strncmp(n, "WTS", 3); }
static bool dsrole_name(const char *n) { return tt_str_starts(n, "DsRole"); }
/* the last three inferred: in mingw's libicmp.a, recorded for iphlpapi */
static bool icmp_name(const char *n)
{
    return !strncmp(n, "Icmp", 4) || !strcmp(n, "do_echo_rep") || !strcmp(n, "do_echo_req") || !strcmp(n, "register_icmp");
}
static bool normaliz_name(const char *n)
{
    return !strcmp(n, "NormalizeString") || !strcmp(n, "IsNormalizedString") ||
           !strcmp(n, "IdnToAscii") || !strcmp(n, "IdnToUnicode") || !strcmp(n, "IdnToNameprepUnicode");
}
static bool bcryptprimitives_name(const char *n) { return tt_str_is(n, "ProcessPrng"); }
static bool lz32_name(const char *n)
{
    return !strncmp(n, "LZ", 2) || !strcmp(n, "CopyLZFile") || !strncmp(n, "GetExpandedName", 15);
}
static bool dxva2_name(const char *n)
{
    return tt_str_starts(n, "DXVA2") || tt_str_starts(n, "DXVAHD_") || tt_str_starts(n, "OPM") ||
           tt_str_starts(n, "GetNumberOfPhysicalMonitors") ||
           tt_str_starts(n, "GetPhysicalMonitors") || tt_str_starts(n, "DestroyPhysicalMonitor") ||
           tt_str_is(n, "DegaussMonitor") || tt_str_is(n, "GetCapabilitiesStringLength") ||
           tt_str_is(n, "CapabilitiesRequestAndCapabilitiesReply") || tt_str_starts(n, "GetMonitor") ||
           tt_str_starts(n, "SetMonitor") || tt_str_is(n, "GetTimingReport") ||
           tt_str_is(n, "GetVCPFeatureAndVCPFeatureReply") || tt_str_is(n, "SetVCPFeature") ||
           tt_str_starts(n, "RestoreMonitorFactory") || tt_str_starts(n, "SaveCurrent") ||
           tt_str_is(n, "UABGetCertificate");   /* inferred: in mingw's libdxva2.a */
}
static bool wevtapi_name(const char *n) { return !strncmp(n, "Evt", 3) && n[3] >= 'A' && n[3] <= 'Z'; }
static bool shcore_dpi_name(const char *n)
{
    return !strcmp(n, "GetDpiForMonitor") || !strcmp(n, "GetScaleFactorForMonitor") ||
           !strcmp(n, "SetProcessDpiAwareness") || !strcmp(n, "GetProcessDpiAwareness");
}
/* Windows 8.1+: the code of these is in shcore; shlwapi exports them as forwarders (so both DLLs give one address) */
static bool shlwapi_fwd_shcore_name(const char *n)
{
    static const char *const exact[] = {
        "SHCreateStreamOnFileA", "SHCreateStreamOnFileW", "SHCreateStreamOnFileEx", "SHCreateMemStream",
        "SHOpenRegStreamA", "SHOpenRegStreamW", "SHOpenRegStream2A", "SHOpenRegStream2W",
        "SHUnicodeToUnicode", "SHAnsiToAnsi", "SHCopyKeyA", "SHCopyKeyW", "SHDeleteKeyA", "SHDeleteKeyW",
        "SHEnumKeyExA", "SHEnumKeyExW", "SHEnumValueA", "SHEnumValueW",
        "IStream_Read", "IStream_Write", "IStream_Reset", "IStream_Size",
        "IUnknown_AtomicRelease", "IUnknown_GetSite", "IUnknown_QueryService", "IUnknown_Set", "IUnknown_SetSite",
        "SHCreateThread", "SHCreateThreadRef", "SHGetThreadRef", "SHSetThreadRef", "SHReleaseThreadRef",
        "IsOS", "SHDeleteEmptyKeyA", "SHDeleteEmptyKeyW", "SHRegGetIntW",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
/* shcore's exports whose tables are shlwapi's: the forwarded ones and those both DLLs export as functions of their own */
static bool shcore_shlwapi_name(const char *n)
{
    static const char *const both[] = {
        "SHRegDuplicateHKey", "SHStrDupA", "SHStrDupW", "SHUnicodeToAnsi", "SHAnsiToUnicode",
        "SHDeleteValueA", "SHDeleteValueW", "SHGetValueA", "SHGetValueW", "SHSetValueA", "SHSetValueW",
        "SHQueryValueExA", "SHQueryValueExW", "SHQueryInfoKeyA", "SHQueryInfoKeyW", "IStream_ReadPidl", "IStream_WritePidl",
        "SHRegGetPathA", "SHRegGetPathW", "SHRegGetValueA", "SHRegGetValueW", "SHRegSetPathA", "SHRegSetPathW",
    };
    for (const char *e : both) if (tt_str_is(n, e)) return true;
    return shlwapi_fwd_shcore_name(n);
}
static bool shcore_shell32_name(const char *n)
{
    return !strcmp(n, "CommandLineToArgvW") ||
           !strcmp(n, "GetCurrentProcessExplicitAppUserModelID") ||
           !strcmp(n, "SetCurrentProcessExplicitAppUserModelID");
}
static bool gdi32_usp10_name(const char *n)
{
    return !strncmp(n, "Script", 6) || !strcmp(n, "LpkPresent");
}
/* binary search in a sorted list of names (async-signal-safe) */
template <size_t N>
static bool sorted_has(const char *const (&list)[N], const char *name)
{
    size_t lo = 0, hi = N;
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(name, list[mid]);
        if (!c) return true;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return false;
}
#if TT_64
#define TT_EAT_ONLY64(n) n,
#define TT_EAT_ONLY32(n)
#else
#define TT_EAT_ONLY64(n)
#define TT_EAT_ONLY32(n) n,
#endif
static bool gdi32full_gdi32_name(const char *n)
{
    static const char *const names[] = {
#define TT_EAT_GDI32FULL
#include "eat_shared_names.inc"
#undef TT_EAT_GDI32FULL
    };
    return sorted_has(names, n);
}
static bool winmmbase_name(const char *n)
{
    static const char *const names[] = {
#define TT_EAT_WINMMBASE
#include "eat_shared_names.inc"
#undef TT_EAT_WINMMBASE
    };
    return sorted_has(names, n);
}
/* kernel.appcore hosts the API sets api-ms-win-appmodel-*, ext-ms-win-kernel32-package-*, ext-ms-win-com-psmregister-*.
 * shortcut: inferred from the names of those sets in mingw's libonecoreuap_apiset.a and from the families they belong to;
 * replace by the recorded export list once it is there. The code is in kernel32's and kernelbase's tables. */
static bool kernel_appcore_name(const char *n)
{
    static const char *const starts[] = { "AppPolicyGet", "AppContainer", "AppX", "Psm" };
    for (const char *s : starts) if (!strncmp(n, s, strlen(s))) return true;
    static const char *const parts[] = { "ApplicationUserModelId", "StateAtom", "StateContainer", "StateFolder", "StateRootFolder",
        "StateSettingsFolder", "StateVersion", "StateChangeNotification", "StateLock", "StateSubcontainer", "RoamingLastObserved",
        "TargetPlatformContext", "AppModelVersion", "AppDataFolder", "SystemMetadataPath", "IsDeveloperMode", "IsSideloading" };
    for (const char *p : parts) if (strstr(n, p)) return true;
    static const char *const exact[] = { "OpenState", "CloseState", "ResetState", "OpenStateExplicit", "OpenStateExplicitForUserSid",
        "OpenStateExplicitForUserSidString", "OverrideRoamingDataModificationTimesInRange", "GetSharedLocalFolder", "GetSystemAppDataKey",
        "GetPublisherCacheFolder", "GetPublisherRootFolder", "CreateAppContainerToken", "GetAppContainerAce", "GetAppContainerNamedObjectPath" };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return strstr(n, "Package") && !strstr(n, "Packaged");
}
/* clipc hosts api-ms-win-core-slapi. shortcut: inferred, as kernel_appcore_name */
static bool clipc_name(const char *n)
{
    return !strcmp(n, "SLGetWindowsInformation") || !strcmp(n, "SLGetWindowsInformationDWORD") ||
           !strncmp(n, "SLQueryLicenseValueFromApp", 26);
}
static bool ncrypt_bcrypt_name(const char *n) { return !strncmp(n, "BCrypt", 6); }
static bool comctl32_shlwapi_name(const char *n)
{
    static const char *const exact[] = {
        "IntlStrEqWorkerA", "IntlStrEqWorkerW",
        "StrCSpnA", "StrCSpnIA", "StrCSpnIW", "StrCSpnW",
        "StrChrA", "StrChrIA", "StrChrIW", "StrChrW",
        "StrCmpNA", "StrCmpNIA", "StrCmpNIW", "StrCmpNW",
        "StrCpyNW",
        "StrRChrA", "StrRChrIA", "StrRChrIW", "StrRChrW",
        "StrRStrIA", "StrRStrIW",
        "StrStrA", "StrStrIA", "StrStrIW", "StrStrW",
        "StrToIntA", "StrToIntW",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
static bool wsock32_mswsock_name(const char *n)
{
    static const char *const exact[] = {
        "AcceptEx", "EnumProtocolsA", "EnumProtocolsW", "GetAcceptExSockaddrs",
        "GetAddressByNameA", "GetAddressByNameW", "GetServiceA", "GetServiceW",
        "GetTypeByNameA", "GetTypeByNameW", "SetServiceA", "SetServiceW",
        "TransmitFile", "WSARecvEx", "getnetbyname", "inet_network", "s_perror",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
struct eat_fwd_range;
static const char *export_forwarder(const char *lname, const char *name, char *buf, size_t bufsz, const eat_fwd_range *own = nullptr);
/* what wsock32 has of ws2_32: its forwarders and four functions of its own */
static bool wsock32_ws2_name(const char *n)
{
    char buf[160];
    return !strcmp(n, "getsockopt") || !strcmp(n, "recv") || !strcmp(n, "recvfrom") || !strcmp(n, "setsockopt") ||
           export_forwarder("wsock32", n, buf, sizeof buf);
}
static bool shlwapi_shcore_name(const char *n)
{
    return !strcmp(n, "IStream_Copy") || !strcmp(n, "IStream_ReadStr") || !strcmp(n, "IStream_WriteStr") ||
           !strcmp(n, "SHCreateThreadWithHandle");
}
static bool shell32_shlwapi_name(const char *n)
{
    static const char *const exact[] = {
        "GUIDFromStringW", "SHAllocShared", "SHFreeShared", "SHLockShared", "SHUnlockShared",
        "ShellMessageBoxA", "ShellMessageBoxW", "StrCpyNA", "StrNCpyW",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
static bool d3d10_1_d3d10_name(const char *n)
{
    return !strcmp(n, "D3D10GetInputSignatureBlob") || !strcmp(n, "D3D10GetOutputSignatureBlob") ||
           !strcmp(n, "D3D10GetInputAndOutputSignatureBlob") || !strcmp(n, "D3D10GetShaderDebugInfo") ||
           !strcmp(n, "D3D10PreprocessShader");
}
static bool oleaut32_ole32_name(const char *n) { return !strcmp(n, "GetErrorInfo") || !strcmp(n, "SetErrorInfo"); }
static bool ole32_oleaut32_name(const char *n) { return !strcmp(n, "CreateErrorInfo"); }
static bool mf_mfplat_name(const char *n) { return !strcmp(n, "MFCreateSourceResolver"); }
static bool msftedit_riched20_name(const char *n) { return !strcmp(n, "RichEdit10ANSIWndProc"); }
static bool sechost_advapi_name(const char *n)
{
    static const char *const exact[] = {
        /* SCM */
        "OpenSCManagerW", "OpenSCManagerA", "OpenServiceW", "OpenServiceA", "CreateServiceW", "CreateServiceA",
        "DeleteService", "CloseServiceHandle", "QueryServiceStatus", "QueryServiceStatusEx",
        "QueryServiceConfigW", "QueryServiceConfigA", "QueryServiceConfig2W", "QueryServiceConfig2A",
        "ChangeServiceConfigW", "ChangeServiceConfigA", "ChangeServiceConfig2W", "ChangeServiceConfig2A",
        "StartServiceW", "StartServiceA", "ControlService", "ControlServiceExW", "ControlServiceExA",
        "GetServiceDisplayNameW", "GetServiceDisplayNameA", "GetServiceKeyNameW", "GetServiceKeyNameA",
        "EnumServicesStatusExW", "EnumServicesStatusExA", "EnumServicesStatusW", "EnumServicesStatusA",
        "StartServiceCtrlDispatcherW", "StartServiceCtrlDispatcherA",
        "RegisterServiceCtrlHandlerExW", "RegisterServiceCtrlHandlerExA",
        "RegisterServiceCtrlHandlerW", "RegisterServiceCtrlHandlerA",
        "SetServiceStatus", "SetServiceBits", "QueryServiceObjectSecurity", "SetServiceObjectSecurity",
        "NotifyBootConfigStatus", "EnumDependentServicesW", "NotifyServiceStatusChangeW",
        /* Audit */
        "AuditQuerySystemPolicy", "AuditFree",
        /* Credential Manager */
        "CredWriteW", "CredWriteA", "CredReadW", "CredReadA", "CredDeleteW", "CredDeleteA",
        "CredEnumerateW", "CredEnumerateA", "CredFree", "CredGetSessionTypes",
        "CredIsMarshaledCredentialW", "CredMarshalCredentialA", "CredMarshalCredentialW",
        "CredReadDomainCredentialsA", "CredReadDomainCredentialsW",
        "CredUnmarshalCredentialA", "CredUnmarshalCredentialW",
        /* SDDL / SID / Account Lookup */
        "ConvertSidToStringSidW", "ConvertSidToStringSidA", "ConvertStringSidToSidW", "ConvertStringSidToSidA",
        "ConvertSecurityDescriptorToStringSecurityDescriptorW", "ConvertSecurityDescriptorToStringSecurityDescriptorA",
        "ConvertStringSecurityDescriptorToSecurityDescriptorW", "ConvertStringSecurityDescriptorToSecurityDescriptorA",
        "LookupAccountSidW", "LookupAccountSidA", "LookupAccountNameW", "LookupAccountNameA",
        "LookupAccountSidLocalA", "LookupAccountSidLocalW",
        /* LSA Policy */
        "LsaOpenPolicy", "LsaClose", "LsaFreeMemory", "LsaAddAccountRights", "LsaRemoveAccountRights",
        "LsaEnumerateAccountRights", "LsaNtStatusToWinError",
        "LsaEnumerateAccountsWithUserRight", "LsaLookupNames2", "LsaLookupSids", "LsaQueryInformationPolicy",
        "LsaRetrievePrivateData", "LsaSetInformationPolicy", "LsaSetSecret", "LsaStorePrivateData",
    };
    for (const char *e : exact) if (tt_str_is(n, e)) return true;
    return false;
}
/* advapi32's own exports whose code is in sechost's tables */
static bool advapi32_sechost_name(const char *n)
{
    static const char *const names[] = {
        "AuditComputeEffectivePolicyBySid", "AuditEnumerateCategories", "AuditEnumeratePerUserPolicy",
        "AuditEnumerateSubCategories", "AuditLookupCategoryNameW", "AuditLookupSubCategoryNameW",
        "AuditQueryGlobalSaclW", "AuditQueryPerUserPolicy", "AuditQuerySecurity", "AuditSetGlobalSaclW",
        "AuditSetPerUserPolicy", "AuditSetSecurity", "AuditSetSystemPolicy", "ConvertSDToStringSDRootDomainW",
        "ConvertStringSDToSDDomainA", "ConvertStringSDToSDDomainW", "ConvertStringSDToSDRootDomainW",
        "CreateServiceEx", "CredBackupCredentials", "CredEncryptAndMarshalBinaryBlob", "CredFindBestCredentialA",
        "CredFindBestCredentialW", "CredGetTargetInfoA", "CredGetTargetInfoW", "CredIsProtectedA", "CredIsProtectedW",
        "CredProfileLoaded", "CredProfileLoadedEx", "CredProfileUnloaded", "CredProtectA", "CredProtectW",
        "CredReadByTokenHandle", "CredRestoreCredentials", "CredUnprotectA", "CredUnprotectW",
        "CredWriteDomainCredentialsA", "CredWriteDomainCredentialsW", "CredpConvertCredential",
        "CredpConvertOneCredentialSize", "CredpConvertTargetInfo", "CredpDecodeCredential", "CredpEncodeCredential",
        "CredpEncodeSecret", "I_ScReparseServiceDatabase", "I_ScSetServiceBitsA", "I_ScSetServiceBitsW",
        "LsaCreateSecret", "LsaDelete", "LsaICLookupNames", "LsaICLookupNamesWithCreds", "LsaICLookupSids",
        "LsaICLookupSidsWithCreds", "LsaLookupSids2", "LsaOpenSecret", "LsaQuerySecret", "NotifyServiceStatusChange",
        "NotifyServiceStatusChangeA", "QueryLocalUserServiceName", "QueryServiceDynamicInformation",
        "QueryUserServiceName", "QueryUserServiceNameForContext", "WaitServiceState",
    };
    return sorted_has(names, n);
}
static bool advapi32_sspicli_name(const char *n) { return !strcmp(n, "LogonUserExExW"); }
/* Non-base builtins scan ONLY their own tables plus explicit Windows table-alias mappings (never
 * pulling in unrelated group members such as user32/gdi32 into rpcrt4.dll). */
template <class F>
static void visit_nonbase_sources(const char *lname, F &&fn)
{
    if (is_comctl32_v6_lname(lname)) {
        fn("comctl32", nullptr);
        fn("shlwapi", comctl32_shlwapi_name);
        return;
    }
    fn(lname, !strcmp(lname, "advapi32") ? not_advapi32_lacks :
              !strcmp(lname, "comctl32") ? not_comctl32_v6_only : (bool (*)(const char *))nullptr);
    const char *grp = builtin_group(lname, false);
    if (grp && !strcmp(grp, "msvcrt") && strcmp(lname, "msvcrt") != 0) {
        if (!strcmp(lname, "msvcrtd")) fn("msvcrt", nullptr);
        else fn("msvcrt", [](const char *n) { return !tt_loader::msvcrt_debug_name(n); });
        if (!strcmp(lname, "msvcrt40") || !strcmp(lname, "msvcrt20")) fn("msvcirt", nullptr);
    }
    else if (!strcmp(lname, "d3dcompiler_46") || !strcmp(lname, "d3dcompiler_47")) fn("d3dcompiler", nullptr);
    else if (!strcmp(lname, "ddraw_")) fn("ddraw", nullptr);
    else if (!strcmp(lname, "atiadlxy")) fn("atiadlxx", nullptr);
    else if (!strcmp(lname, "winevulkan")) fn("vulkan-1", nullptr);
    else if (!strcmp(lname, "winspool")) fn("winspool.drv", nullptr);
    else if (!strcmp(lname, "gdi32")) fn("usp10", gdi32_usp10_name);
    else if (!strcmp(lname, "gdi32full")) { fn("gdi32", gdi32full_gdi32_name); fn("usp10", gdi32_usp10_name); }
    else if (!strcmp(lname, "ncrypt")) fn("bcrypt", ncrypt_bcrypt_name);
    else if (!strcmp(lname, "comctl32")) fn("shlwapi", comctl32_shlwapi_name);
    else if (!strcmp(lname, "wsock32")) { fn("ws2_32", wsock32_ws2_name); fn("mswsock", wsock32_mswsock_name); }
    else if (!strcmp(lname, "shlwapi")) fn("shcore", shlwapi_shcore_name);
    else if (!strcmp(lname, "shell32")) fn("shlwapi", shell32_shlwapi_name);
    else if (!strcmp(lname, "shfolder")) fn("shell32", shfolder_name);
    else if (!strcmp(lname, "sfc_os")) fn("sfc", nullptr);
    else if (!strcmp(lname, "ole32")) fn("oleaut32", ole32_oleaut32_name);
    else if (!strcmp(lname, "oleaut32")) fn("ole32", oleaut32_ole32_name);
    else if (!strcmp(lname, "combase")) { fn("ole32", nullptr); fn("oleaut32", ole32_oleaut32_name); fn("kernel32", combase_winrt_name); }
    else if (!strcmp(lname, "d3d10_1")) fn("d3d10", d3d10_1_d3d10_name);
    else if (!strcmp(lname, "mf")) fn("mfplat", mf_mfplat_name);
    else if (!strcmp(lname, "msftedit")) fn("riched20", msftedit_riched20_name);
    else if (!strcmp(lname, "advapi32")) {
        fn("kernel32", advapi32_k32_name);
        fn("sechost", advapi32_sechost_name);
        fn("sspicli", advapi32_sspicli_name);
    }
    else if (!strcmp(lname, "cryptsp")) fn("advapi32", cryptsp_name);
    else if (!strcmp(lname, "cryptbase")) fn("kernel32", cryptbase_name);
    else if (!strcmp(lname, "secur32") || !strcmp(lname, "sspicli") || !strcmp(lname, "security") || !strcmp(lname, "schannel"))
        fn("kernel32", sspi_name);
    else if (!strcmp(lname, "wtsapi32")) fn("kernel32", wts_name);
    else if (!strcmp(lname, "dsrole")) fn("kernel32", dsrole_name);
    else if (!strcmp(lname, "icmp")) fn("iphlpapi", icmp_name);
    else if (!strcmp(lname, "imagehlp")) fn("dbghelp", nullptr);
    else if (!strcmp(lname, "normaliz")) fn("kernel32", normaliz_name);
    else if (!strcmp(lname, "bcryptprimitives")) fn("kernel32", bcryptprimitives_name);
    else if (!strcmp(lname, "lz32")) fn("kernel32", lz32_name);
    else if (!strcmp(lname, "dxva2")) fn("kernel32", dxva2_name);
    else if (!strcmp(lname, "wevtapi")) fn("kernel32", wevtapi_name);
    else if (!strcmp(lname, "shcore")) { fn("user32", shcore_dpi_name); fn("shlwapi", shcore_shlwapi_name); fn("shell32", shcore_shell32_name); }
    else if (!strcmp(lname, "sechost")) fn("advapi32", sechost_advapi_name);
    else if (!strcmp(lname, "urlmon")) fn("propsys", urlmon_propsys_name);
    else if (!strcmp(lname, "winmmbase")) fn("winmm", winmmbase_name);
    else if (!strcmp(lname, "kernel.appcore")) { fn("kernel32", kernel_appcore_name); fn("kernelbase", kernel_appcore_name); }
    else if (!strcmp(lname, "clipc")) fn("slc", clipc_name);
}
/* Satellite exports registered under TT_EXPORTS("kernel32", ...) for non-kernel32 DLLs: keep out of kernel32/kernelbase EATs. */
static bool is_k32_satellite_only(const char *n)
{
    if (tt_str_is(n, "WTSGetActiveConsoleSessionId") ||
        tt_str_is(n, "WTSGetServiceSessionId") ||
        tt_str_is(n, "WTSIsServerContainer"))
        return false;
    return combase_winrt_name(n) || cryptbase_name(n) || sspi_name(n) ||
           wts_name(n) || dsrole_name(n) || bcryptprimitives_name(n) ||
           dxva2_name(n) || tt_str_is(n, "GetUserNameA") || tt_str_is(n, "GetUserNameW");
}
/* Host-only DATA exports kept resolvable via GetProcAddress (tt_builtin_lookup) for existing callers/tests
 * while omitted from the synthetic PE EAT where Win26100 does not export them on this architecture. */
static bool is_non_eat_data_export(const char *lname, const char *name)
{
    if (!strcmp(lname, "avifil32") && !strcmp(name, "CLSID_AVISimpleUnMarshal")) return true;
    if (!strcmp(lname, "gdi32") && (!strcmp(name, "pfnRealizePalette") || !strcmp(name, "pfnSelectPalette"))) return true;
    if (!strcmp(lname, "msvcrt") && !strcmp(name, "??_7type_info@@6B@")) return true;
#ifndef __x86_64__
    if (!strcmp(lname, "kernelbase") && (!strcmp(name, "__argc") || !strcmp(name, "__wargv"))) return true;
    if (!strcmp(lname, "msvcrt20") && !strcmp(name, "?x_lockc@ios@@0U_CRT_CRITICAL_SECTION@@A")) return true;
    if (!strcmp(lname, "ntdll") && (!strcmp(name, "KiUserInvertedFunctionTable") ||
                                    !strcmp(name, "RtlNtdllName") ||
                                    !strcmp(name, "RtlpScpCfgNtdllExports"))) return true;
#endif
    return false;
}
extern bool tt_loader_dll_tables_try(const char *dll, tt_export_table *const **out_tabs, size_t *out_cnt);
extern bool tt_loader_own_export_blocked(const char *dll, const char *sym);
extern const char *tt_loader_find_export_owner(const char *group, const char *skip_dll, const char *sym,
                                               bool (*is_builtin_only_fn)(const char *), bool (*is_code_fn)(const void *));
static void scan_table_only(const char *lname, const char *table_dll, dir_scratch &sc, bool (*keep)(const char *))
{
    const bool crt = !strcmp(lname, "msvcrt");
    bool foreign = strcmp(table_dll, eat_dll_stem(lname)) != 0;
    auto scan_one = [&](tt_export_table *t) {
        for (size_t i = 0; i < t->count && sc.n < sc.cap; i++) {
            const tt_export *e = &t->exports[i];
            /* Keep e->fn == nullptr tombstones (e.g. ucrtbase crt_nls_ucrt) through sorting and
             * deduplication so they suppress fallback-table entries of the same name. */
            if (e->name[0] == '#' || wine_internal_name(e->name) || tt_str_starts(e->name, "Titania")) continue;
            if (foreign && is_per_dll_export(e->name)) continue;
            if (crt && i386_only_export(lname, e->name)) continue;
            if (keep && !keep(e->name)) continue;
            if (e->fn && !is_code(e->fn) && is_non_eat_data_export(lname, e->name)) continue;
            sc.ex[sc.n++] = e;
        }
    };
    tt_export_table *const *tabs = nullptr;
    size_t ntabs = 0;
    if (tt_loader_dll_tables_try(table_dll, &tabs, &ntabs)) {
        for (size_t k = 0; k < ntabs; k++) scan_one(tabs[k]);
        return;
    }
    for (tt_export_table *t = export_tables; t; t = t->next) {
        if (!tt_str_is(t->dll, table_dll)) continue;
        scan_one(t);
    }
}
/* by name; equal names keep their scan order (the first is the one GetProcAddress takes): sorted by (name, position).
 * key: the name's first 8 bytes, the first one highest: decides most comparisons as strcmp would */
struct dir_item { uint64_t key; const tt_export *e; size_t pos; };
static uint64_t dir_key(const char *name)
{
    uint64_t k = 0;
    for (int shift = 56; shift >= 0 && *name; shift -= 8) k |= (uint64_t)(uint8_t)*name++ << shift;
    return k;
}
static bool dir_before(const dir_item &a, const dir_item &b)
{
    if (a.key != b.key) return a.key < b.key;
    int c = a.key & 0xFF ? strcmp(a.e->name + 8, b.e->name + 8) : 0;   /* (a key that ends in 0 is the whole name) */
    return c < 0 || (!c && a.pos < b.pos);
}

/* Builtin PE layout (Windows section order, 100% disk == memory parity for all non-writable sections):
 *   0x0000 .. 0x1000: PE headers (with real PE CheckSum)
 *   .text  (Section[0], RVA 0x1000, BaseOfCode = 0x1000): export thunks, x64 syscall stubs, kernelbase RaiseException,
 *          ntdll nt_body entry thunks, x64 kernel32 GetProcAddress body
 *   .rdata (Section[1]): export directory + strings + x64 4-byte leaf UNWIND_INFO
 *   .pdata (Section[2], x64): sorted RUNTIME_FUNCTION table covering every .text entry
 *   .rsrc  (all but API sets): RT_VERSION, user32's RT_STRING, ntdll/kernelbase/kernel32's RT_MESSAGETABLE
 *   .reloc (i386): HIGHLOW base relocations for .text thunks & nt_body
 *   .data  (last): ntdll/kernel32/win32u body pointer & data page + thunk function pointer table
 * The 5 base DLLs keep full fixed spans; non-base builtins use tight page-rounded spans proportional to export count. */
enum : uint32_t { LAZY_TEXT_AT = 0x1000, LAZY_THUNK = 32, LAZY_THUNK_SPAN = 0x100000, LAZY_DIR_SPAN = 0x100000,
                  LAZY_PDATA_SPAN = TT_64 ? 0x20000 : 0, LAZY_TABLE = TT_64 ? 0x80000 : 0x40000,
                  LAZY_RELOC = TT_64 ? 0 : 0x20000 };
struct builtin_eat_plan;
struct builtin_layout {
    size_t size;
    bool dir, stubs, raise, body, nt_body, w32_data, u32_data;
    uint32_t thunk_rva, thunk_end, stubs_rva, stubs_span;
    uint32_t n_procs;   /* TT_IMAGE_PROCS thunks: the last slots before thunk_end */
    uint32_t raise_rva, nt_body_rva, body_rva, u32_kcb_rva, text_end;
    uint32_t dir_rva, dir_end, unwind_rva, kb_imp_rva, sh_imp_rva, k32_imp_rva;
    uint32_t pdata_rva, pdata_span;
    uint32_t rsrc_rva, rsrc_size, rsrc_span;
    uint32_t reloc_rva, reloc_span;
    uint32_t no_fixups_rva;   /* no_fixups_block, in an image without a .reloc section */
    uint32_t data_rva, table_rva, table_span;
};
/* table: function pointers the thunks jump through (base + layout.table_rva) */
struct lazy_dir {
    uint8_t *base;
    uint8_t *table;
    builtin_layout layout;
    int state;   /* state: 0 reserved, 1 building, 2 built */
    bool file_back_tried;
    char *lname;
    builtin_eat_plan *plan;
};
/* Lock-free exponential slab (64 << b slots/bucket): immutable slot addresses for async-signal-safe readers. */
static constexpr int LAZY_DIR_SHIFT = 6;
static lazy_dir *lazy_dir_buckets[24];
static bool lazy_dir_oom;
static inline lazy_dir &lazy_dir_at(int i)
{
    uint32_t u = (uint32_t)i + (1u << LAZY_DIR_SHIFT);
    int b = 31 - __builtin_clz(u) - LAZY_DIR_SHIFT;
    return __atomic_load_n(&lazy_dir_buckets[b], __ATOMIC_ACQUIRE)[u - (1u << (b + LAZY_DIR_SHIFT))];
}
static lazy_dir *lazy_dir_reserve(int i)
{
    uint32_t u = (uint32_t)i + (1u << LAZY_DIR_SHIFT);
    int b = 31 - __builtin_clz(u) - LAZY_DIR_SHIFT;
    if (b < 0 || b >= (int)(sizeof(lazy_dir_buckets) / sizeof(lazy_dir_buckets[0]))) return nullptr;
    lazy_dir *blk = __atomic_load_n(&lazy_dir_buckets[b], __ATOMIC_ACQUIRE);
    if (!blk) {
        size_t cnt = (size_t)1u << (b + LAZY_DIR_SHIFT);
        blk = (lazy_dir *)calloc(cnt, sizeof(lazy_dir));
        if (!blk) return nullptr;
        __atomic_store_n(&lazy_dir_buckets[b], blk, __ATOMIC_RELEASE);
    }
    return &blk[u - (1u << (b + LAZY_DIR_SHIFT))];
}
extern "C" void *tt_instr_kued;       /* src/seh.cpp / src/seh32.cpp */
extern "C" void tt_KiUserExceptionDispatcher(void);
#ifdef __x86_64__
extern "C" void tt_RtlDispatchException(void);
#endif
extern "C" { uintptr_t tt_ntdll_userbp_pc; uintptr_t tt_ntdll_dbgbp_pc; uintptr_t tt_kb_debugbreak_pc; }   /* src/debugapi.cpp */
#ifdef __x86_64__
/* ntdll's and win32u's system call stubs (base + LAZY_END, syscall.cpp), once their modules have them */
static uint8_t *ntdll_stubs, *win32u_stubs;
static bool is_stub_base(const uint8_t *at) { return at == __atomic_load_n(&ntdll_stubs, __ATOMIC_ACQUIRE) || at == __atomic_load_n(&win32u_stubs, __ATOMIC_ACQUIRE); }
/* instrcb.cpp: ntdll's system call stubs (NULL: none, the Nt exports are the builtins) */
uint8_t *tt_ntdll_stubs(void) { return __atomic_load_n(&ntdll_stubs, __ATOMIC_ACQUIRE); }
extern "C" { uintptr_t tt_raise_return_pc; uintptr_t tt_ntdll_fault_pc; }   /* src/seh.cpp */
extern "C" void *tt_instr_continue;   /* src/instrcb.cpp */
extern "C" void *tt_instr_kuad;       /* src/instrcb.cpp */
extern "C" void *tt_instr_ldr;        /* src/instrcb.cpp */
extern "C" uint8_t *tt_instr_w32_stub_base;   /* src/instrcb.cpp */
extern "C" char tt_KiUserApcDispatcher[], tt_LdrInitializeThunk[];
/* 24-byte plain, universal, register/flag/XMM/memory-preserving prologue shared by all x64 builtin export thunks and
 * ntdll's nt_body entry thunks: keeps FF 25 out of the first 24 bytes (so hook engines scanning bytes 0..19 for an
 * indirect jump or requiring >= 15-16 prologue bytes before FF 25 accept it), hookable by 5/6/9/12/14/15/18/20/24-byte
 * detours without relocating RIP-relative operands or emitting 0F 1F multi-byte NOPs rejected by older hook
 * length-disassemblers (Themida/WinLicense/NEAC), followed by FF 25 disp32 (jmp [rip + disp]) into .data (30 <= 32).
 * Disk bytes match memory. */
extern "C" const uint8_t tt_builtin_thunk_head[TT_BUILTIN_THUNK_HEAD_LEN] = {
    0x48, 0x8B, 0xC9,                               /* mov rcx, rcx */
    0x48, 0x8B, 0xD2,                               /* mov rdx, rdx */
    0x48, 0x8B, 0xC0,                               /* mov rax, rax */
    0x48, 0x8B, 0xDB,                               /* mov rbx, rbx */
    0x48, 0x8B, 0xF6,                               /* mov rsi, rsi */
    0x48, 0x8B, 0xFF,                               /* mov rdi, rdi */
    0x90, 0x90, 0x90, 0x90, 0x90, 0x90,             /* 6x nop (24 bytes through here) */
};
/* 24-byte non-sled Win64 shadow-space prologue for x64 core DLL (ntdll/kernel32/kernelbase) standard Win64
 * export thunks and nt_body entry thunks (Bodycam Pass 22/23): preserves rsp, return address, 5th+ stack args,
 * all arg/non-volatile regs, and leaf unwind; zero RIP-rel, zero branches, zero 0F 1F, clean 5/10/15/20/24B boundaries. */
extern "C" const uint8_t tt_nt_win64_thunk_head[TT_BUILTIN_THUNK_HEAD_LEN] = {
    0x48, 0x89, 0x4C, 0x24, 0x08,                   /*  0: mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,                   /*  5: mov [rsp+0x10], rdx */
    0x4C, 0x89, 0x44, 0x24, 0x18,                   /* 10: mov [rsp+0x18], r8  (15B) */
    0x4C, 0x89, 0x4C, 0x24, 0x20,                   /* 15: mov [rsp+0x20], r9  (20B) */
    0x48, 0x8B, 0x04, 0x24,                         /* 20: mov rax, [rsp]      (24B) */
};
#else
/* 14-byte plain, 80386-universal, register/flag/stack-preserving prologue shared by all i386 base-DLL export
 * thunks and ntdll's nt_body entry thunks (starting with Win32 hotpatch mov edi, edi): hookable by 2/5/6/7/10/12/14-byte
 * detours without touching FF 25 abs32 (jmp dword ptr [abs32]) into .data, relocated cleanly via .reloc. */
extern "C" const uint8_t tt_builtin_thunk_head[TT_BUILTIN_THUNK_HEAD_LEN] = {
    0x8B, 0xFF,                                     /* mov edi, edi (Win32 hotpatch prologue) */
    0x8B, 0xC0,                                     /* mov eax, eax */
    0x8B, 0xC9,                                     /* mov ecx, ecx */
    0x8B, 0xD2,                                     /* mov edx, edx */
    0x8B, 0xDB,                                     /* mov ebx, ebx */
    0x8B, 0xF6,                                     /* mov esi, esi */
    0x90, 0x90,                                     /* nop; nop (14 bytes through here) */
};
#endif
enum : uint32_t { NT_BODY_JMP = TT_BUILTIN_THUNK_HEAD_LEN };
static_assert(NT_BODY_JMP == sizeof tt_builtin_thunk_head && NT_BODY_JMP + 6 <= LAZY_THUNK, "lazy export thunk fits its slot");
static bool is_core_wine_dll(const char *lname)
{
    return !strcmp(lname, "ntdll") || !strcmp(lname, "kernel32") || !strcmp(lname, "kernelbase");
}
#ifndef __x86_64__
/* NtQueryInformationProcess, the stub that works wherever a program copies it to, also out of the file (Windows 11 26100: q1440.stub.*):
 * behind "mov eax, n" it finds itself, and a byte of the image base below says whether it is relocated: 4Bh, it is not, and
 * fs:[0C0h] leads into the system call. Windows' stub is longer than a slot here, so that ours always says 4Bh:
 * a program that replaces the pointer in Wow64Transition does not see this one call (the way through it does not fit the slot). */
static const uint8_t wow64_qip_tail[27] = {
    0xE8, 0, 0, 0, 0, 0x5A,                         /* call +0; pop edx */
    0x80, 0x7A, 0x14, 0x4B, 0x75, 0x0E,             /* cmp byte [edx + 14h], 4Bh; jne */
    0x64, 0xFF, 0x15, 0xC0, 0, 0, 0,                /* call fs:[0C0h] */
    0xC2, 0x14, 0,                                  /* ret 14h */
    0, 0, 0, 0x4B, 0xBA,
};
static_assert(5 + sizeof wow64_qip_tail == LAZY_THUNK);
/* The high half of the numbers that Windows gives these stubs, wow64cpu's short way for the call (the 20 stubs recorded and the
 * neighbours of them; for the others it is not known). Titania's transition takes the low half. */
static const struct { uint16_t num, high; } wow64_ssn_high[] = {
    { 0x04, 0x0D }, { 0x06, 0x1A }, { 0x07, 0x1B }, { 0x0F, 0x03 }, { 0x2C, 0x07 }, { 0x2D, 0x03 }, { 0x31, 0x05 }, { 0x34, 0x06 },
    { 0x44, 0x04 }, { 0x5B, 0x1D }, { 0x19B, 0x0A }, { 0x1D3, 0x02 },
};
/* mov eax, n; mov edx, Wow64SystemServiceCall; call edx; ret */
static inline bool is_wow64_stub(const uint8_t *b)
{
    return b[0] == 0xB8 && b[5] == 0xBA && b[10] == 0xFF && b[11] == 0xD2 && (b[12] == 0xC2 || b[12] == 0xC3);
}
static inline bool is_wow64_qip_stub(const uint8_t *b) { return b[0] == 0xB8 && !memcmp(b + 5, wow64_qip_tail, sizeof wow64_qip_tail); }
#endif
static inline bool is_builtin_thunk_head(const uint8_t *b)
{
    if (!memcmp(b, tt_builtin_thunk_head, NT_BODY_JMP)) return true;
#ifdef __x86_64__
    if (!memcmp(b, tt_nt_win64_thunk_head, NT_BODY_JMP)) return true;
#else
    if (b[0] == 0xB8) {
        for (uint32_t i = 5; i < NT_BODY_JMP; i++) if (b[i] != 0x90) return false;
        return true;
    }
#endif
    return false;
}
bool tt_ntdll_patched = false;
bool tt_kernelbase_patched = false;
/* Once the program (or a remote injector) makes a lower DLL writable, upper DLLs that share host functions with it
 * chain through its in-image thunks (dll_tail_thunk), matching Windows 11; until then direct jumps stay (0 overhead). */
enum : uint32_t {
    CHAIN_NTDLL      = 1u << 0,
    CHAIN_KERNELBASE = 1u << 1,
    CHAIN_SECHOST    = 1u << 2,
    CHAIN_KERNEL32   = 1u << 3,
    CHAIN_COMBASE    = 1u << 4,
    CHAIN_GDI32FULL  = 1u << 5,
    CHAIN_SSPICLI    = 1u << 6,
    CHAIN_ALL        = (1u << 7) - 1u,
};
static constexpr struct { const char *dll; uint32_t bit; } chain_lowers[] = {
    { "ntdll",      CHAIN_NTDLL },
    { "kernelbase", CHAIN_KERNELBASE },
    { "sechost",    CHAIN_SECHOST },
    { "kernel32",   CHAIN_KERNEL32 },
    { "combase",    CHAIN_COMBASE },
    { "gdi32full",  CHAIN_GDI32FULL },
    { "sspicli",    CHAIN_SSPICLI },
};
/* Strict acyclic DAG (upper -> lower): every edge decreases rank so lazy_dir_ensure and thunk walks never cycle. */
static constexpr struct { const char *upper, *lower; uint32_t trigger; } chain_pairs[] = {
    { "kernel32", "kernelbase", CHAIN_NTDLL | CHAIN_KERNELBASE },
    { "advapi32", "sechost",    CHAIN_SECHOST | CHAIN_KERNELBASE },
    { "advapi32", "kernelbase", CHAIN_KERNELBASE },
    { "advapi32", "sspicli",    CHAIN_SSPICLI },
    { "sechost",  "kernelbase", CHAIN_KERNELBASE },
    { "psapi",    "kernelbase", CHAIN_KERNELBASE },
    { "shlwapi",  "kernelbase", CHAIN_KERNELBASE },
    { "version",  "kernelbase", CHAIN_KERNELBASE },
    { "wtsapi32", "kernel32",   CHAIN_KERNEL32 | CHAIN_KERNELBASE },
    { "wtsapi32", "kernelbase", CHAIN_KERNELBASE },
    { "ole32",    "combase",    CHAIN_COMBASE },
    { "gdi32",    "gdi32full",  CHAIN_GDI32FULL },
    { "secur32",  "sspicli",    CHAIN_SSPICLI },
    { "security", "sspicli",    CHAIN_SSPICLI },
};
static struct { uintptr_t lo, hi; } chain_lower_ranges[sizeof chain_lowers / sizeof chain_lowers[0]];
static uint32_t chain_on = 0, chain_done = 0;
static bool dll_has_chain(const char *lname, uint32_t mask)
{
    for (const auto &p : chain_pairs)
        if ((p.trigger & mask) && !strcmp(p.upper, lname)) return true;
    return false;
}
static void chain_built(uint32_t todo, uint32_t active);
void tt_note_ntdll_write(const void *addr, size_t size)
{
    const uint32_t done = __atomic_load_n(&chain_done, __ATOMIC_ACQUIRE);
    if (__builtin_expect(done == CHAIN_ALL, 0)) return;
    if (!addr || !size) return;
    uintptr_t a = (uintptr_t)addr, e = a + size;
    if (e < a) e = ~(uintptr_t)0;
    uint32_t hit = 0;
    for (size_t i = 0; i < sizeof chain_lowers / sizeof chain_lowers[0]; i++) {
        uintptr_t lo = __atomic_load_n(&chain_lower_ranges[i].lo, __ATOMIC_ACQUIRE);
        if (lo && a < chain_lower_ranges[i].hi && e > lo) hit |= chain_lowers[i].bit;
    }
    if (!hit) return;
    if (hit & CHAIN_NTDLL) __atomic_store_n(&tt_ntdll_patched, true, __ATOMIC_RELEASE);
    if (hit & CHAIN_KERNELBASE) __atomic_store_n(&tt_kernelbase_patched, true, __ATOMIC_RELEASE);
    if (!(hit & ~done)) return;
    /* every writer returns only once affected upper DLLs are chained: its hook goes in right after */
    static pthread_mutex_t chain_lock = PTHREAD_MUTEX_INITIALIZER;
    tt_nosuspend_enter();
    pthread_mutex_lock(&chain_lock);
    uint32_t todo = hit & ~__atomic_load_n(&chain_done, __ATOMIC_ACQUIRE);
    if (todo) {
        uint32_t active = __atomic_or_fetch(&chain_on, todo, __ATOMIC_SEQ_CST);
        chain_built(todo, active);
        __atomic_or_fetch(&chain_done, todo, __ATOMIC_RELEASE);
    }
    pthread_mutex_unlock(&chain_lock);
    tt_nosuspend_leave();
}
/* Native Linux modules (EOS EAC, Proton EAC/BattlEye bridges) patch ntdll/kernelbase via raw Linux mprotect(),
 * bypassing Win32 VirtualProtect/WriteProcessMemory: activate upper->lower hook chaining directly. */
void tt_note_native_hooks(void)
{
    for (size_t i = 0; i < sizeof chain_lowers / sizeof chain_lowers[0]; i++) {
        if (!(chain_lowers[i].bit & (CHAIN_NTDLL | CHAIN_KERNELBASE))) continue;
        uintptr_t lo = __atomic_load_n(&chain_lower_ranges[i].lo, __ATOMIC_ACQUIRE);
        if (lo && chain_lower_ranges[i].hi > lo)
            tt_note_ntdll_write((const void *)lo, chain_lower_ranges[i].hi - lo);
    }
}
static void *builtin_export_in_image(void **slot, const char *dll, const char *name)
{
    void *fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    if (fn) return fn;
    tt_module *nt = tt::with_module_by_name(dll, [](tt_module *m) { return m && m->builtin ? m : nullptr; });
    if (nt) {
        fn = tt_get_proc_address(nt, name, 0);
        if (fn) __atomic_store_n(slot, fn, __ATOMIC_RELEASE);
    }
    return fn;
}
static __attribute__((noinline, cold)) WINAPI void *ntdll_export_in_image_slow(void **slot, const char *name)
{
    return builtin_export_in_image(slot, "ntdll", name);
}
__attribute__((noinline, no_stack_protector)) WINAPI void *tt_ntdll_export_in_image(void **slot, const char *name)
{
    void *fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);   /* (no SysV call here: no XMM6-15 spills) */
    return fn ? fn : ntdll_export_in_image_slow(slot, name);
}
/* dll's export as the program sees it (kernel32's: inline hooks on it and on kernelbase's / ntdll's export behind it
 * fire, as for a Windows DLL importing it), or the function itself while dll is not loaded. For calls off hot paths. */
static __attribute__((noinline, cold)) WINAPI void *builtin_export_hookable_slow(void **slot, const char *dll, const char *name)
{
    void *fn = builtin_export_in_image(slot, dll, name);
    return fn ? fn : tt_builtin_lookup(dll, name);
}
__attribute__((noinline)) WINAPI void *tt_builtin_export_hookable(void **slot, const char *dll, const char *name)
{
    void *fn = __atomic_load_n(slot, __ATOMIC_ACQUIRE);   /* (no SysV call here: no XMM6-15 spills) */
    return fn ? fn : builtin_export_hookable_slow(slot, dll, name);
}
/* TITANIA_DEBUG: the first Win32 call of each call site that goes through a program's hook on an ntdll export, with the
 * hook's first bytes and where its jmp goes (ARC Raiders crashed on a jump to a hooking module's base right after
 * a CreateFile, the export unknown). Once per slot (each site has its own), 64 sites. */
static WINAPI __attribute__((noinline, cold)) void trace_hooked_route(void **slot, const char *name, const uint8_t *at)
{
    static void **seen[64];
    for (void **&s : seen) {
        void **v = __atomic_load_n(&s, __ATOMIC_RELAXED);
        if (!v && __atomic_compare_exchange_n(&s, &v, slot, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) break;
        if (v == slot) return;
        if (&s == &seen[63]) return;   /* full */
    }
    uint8_t b[16] = {};   /* (fault-safe: a hook may sit at the end of a thunk) */
    for (size_t i = 0; i < sizeof b; i += sizeof(size_t)) { size_t w = 0; tt_peek_word((const size_t *)(at + i), &w); memcpy(b + i, &w, sizeof w); }
    size_t to = 0, k = 0;
    while (k < 4 && (b[k] == 0x90 || b[k] == 0x66)) k++;   /* nop / operand-size padding: Denuvo's "90 E9 rel32" */
    const uint8_t *c = b + k, *pc = at + k;
    int32_t d; memcpy(&d, c + (c[0] == 0xE9 ? 1 : 2), 4);
    if (c[0] == 0xE9) to = (size_t)(pc + 5 + d);
#ifdef __x86_64__
    else if (c[0] == 0xFF && c[1] == 0x25 && !tt_peek_word((const size_t *)(pc + 6 + d), &to)) to = 0;   /* jmp [rip + d] */
    else if ((c[0] == 0x48 && c[1] == 0xB8) || (c[0] == 0x49 && c[1] == 0xBB)) memcpy(&to, c + 2, 8);   /* mov rax/r11, imm64; jmp */
#else
    else if (c[0] == 0xFF && c[1] == 0x25 && !tt_peek_word((const size_t *)(uintptr_t)(uint32_t)d, &to)) to = 0;   /* jmp [abs32] */
#endif
    tt_log("ntdll!%s is hooked at %p (%02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x %02x, to %p): Win32 calls go "
           "through it\n", name, (const void *)at, b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7], b[8], b[9], b[10], b[11], b[12],
           b[13], (void *)to);
}
extern "C" WINAPI bool tt_thread_has_teb_ms(void);   /* process_thread.cpp: 0-spill ms_abi leaf */
#ifdef __x86_64__
/* Returns 0 if fn is not inside ntdll syscall stubs, 1 if stub is unchanged, 2 if stub is hooked. */
static WINAPI __attribute__((noinline, cold)) int check_ntdll_stub_ms(const void *fn, const char *name)
{
    extern bool tt_syscall_stub_unchanged(const void *fn, const char *name);
    uint8_t *st = tt_ntdll_stubs();
    if (!st || (const uint8_t *)fn < st || (const uint8_t *)fn >= st + tt_syscall_stub_span(TT_STUBS_NTDLL))
        return 0;
    return tt_syscall_stub_unchanged(fn, name) ? 1 : 2;
}
static inline bool eq24_inline(const uint8_t *a, const uint8_t *b)
{
    uint64_t a0, a1, a2, b0, b1, b2;
    memcpy(&a0, a, 8); memcpy(&b0, b, 8);
    memcpy(&a1, a + 8, 8); memcpy(&b1, b + 8, 8);
    memcpy(&a2, a + 16, 8); memcpy(&b2, b + 16, 8);
    return ((a0 ^ b0) | (a1 ^ b1) | (a2 ^ b2)) == 0;
}
static WINAPI __attribute__((noinline, cold)) bool ntdll_thunk_is_titania_slow(const void *fn)
{
    return tt_code_is_titania(tt_builtin_thunk_target(fn));
}
#endif
#ifndef __x86_64__
extern "C" {
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_lo __attribute__((tls_model("local-exec")));
extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sys_stack_top __attribute__((tls_model("local-exec")));
}
#endif
__attribute__((noinline, no_stack_protector)) WINAPI void *tt_ntdll_hooked_slow(void **slot, const char *name)
{
    if (!tt_thread_has_teb_ms()) return nullptr;
    /* Never run guest ntdll hooks on the hidden host syscall stack (SYSSTACK / SUD); inline TLS check keeps 0 XMM spills. */
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0), slo = tt_sys_stack_lo, stop = tt_sys_stack_top;
    if (slo && stop > slo && sp >= slo && sp <= stop) return nullptr;
    void *fn = tt_ntdll_export_in_image(slot, name);
    if (!fn) return nullptr;
#ifdef __x86_64__
    if (__builtin_expect(tt_ntdll_stubs() != nullptr, 0)) {
        int sr = check_ntdll_stub_ms(fn, name);
        if (sr == 1) return nullptr;
        if (sr == 2) {
            if (__builtin_expect(tt_debug, 0)) trace_hooked_route(slot, name, (const uint8_t *)fn);
            return fn;
        }
    }
    const uint8_t *b = (const uint8_t *)fn;
    bool head_ok = eq24_inline(b, tt_builtin_thunk_head) || eq24_inline(b, tt_nt_win64_thunk_head);
    if (__builtin_expect(head_ok && b[NT_BODY_JMP] == 0xFF && b[NT_BODY_JMP + 1] == 0x25, 1)) {
        int32_t disp;
        memcpy(&disp, b + NT_BODY_JMP + 2, 4);
        int64_t target = 0;
        if (tt_peek_i64(b + NT_BODY_JMP + 6 + (intptr_t)disp, &target) &&
            tt_code_is_titania((const void *)(uintptr_t)target))
            return nullptr;
    }
    if (ntdll_thunk_is_titania_slow(fn)) return nullptr;
    if (__builtin_expect(tt_debug, 0)) trace_hooked_route(slot, name, head_ok ? b + NT_BODY_JMP : b);   /* the body's jmp, or the head */
    return fn;
#else
    const uint8_t *b = (const uint8_t *)fn;
    if (is_wow64_qip_stub(b)) return nullptr;
    if (is_wow64_stub(b)) {
        extern void *tt_ntdll_wow64_syscall(void);
        void *sc = tt_ntdll_wow64_syscall();
        uint32_t target = 0;
        memcpy(&target, b + 6, 4);
        if (!sc || target == (uint32_t)(uintptr_t)sc) return nullptr;
    } else if (tt_code_is_titania(tt_builtin_thunk_target(fn))) {
        return nullptr;
    }
    if (__builtin_expect(tt_debug, 0)) trace_hooked_route(slot, name, is_builtin_thunk_head(b) ? b + NT_BODY_JMP : b);   /* the body's jmp, or the head */
    return fn;
#endif
}
__attribute__((noinline, cold, no_stack_protector)) WINAPI void *tt_kb_hooked_slow(void **slot, const char *name)
{
    if (!tt_thread_has_teb_ms()) return nullptr;
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0), slo = tt_sys_stack_lo, stop = tt_sys_stack_top;
    if (slo && stop > slo && sp >= slo && sp <= stop) return nullptr;
    void *fn = builtin_export_in_image(slot, "kernelbase", name);
    if (!fn) return nullptr;
    if (tt_code_is_titania(tt_builtin_thunk_target(fn))) return nullptr;
    return fn;
}
#ifdef __x86_64__
/* Topic 525: the value of every used function-table (.data) slot in an x86-64 builtin's system32 file. A program that
 * maps the file by hand (CreateFile/ReadFile + VirtualAlloc + section copies, never LoadLibrary: Black Ops Cold War's
 * gdi32.dll!GdiDllInitialize) runs a thunk whose jmp [rip + disp] reads it: the value is non-canonical on 4- and 5-level
 * paging (bits 63..56 differ), so the jmp takes a #GP on itself instead of jumping to 0, and the fault handler fills the
 * copy's table from its export directory (tt_manual_builtin_fault). Opaque binary, no text, never a pointer or zero. */
static constexpr uint64_t TT_MANUAL_BUILTIN_SENTINEL = 0x4B7E1D93A5C04B7EULL;
static_assert((TT_MANUAL_BUILTIN_SENTINEL >> 56) != 0 && (TT_MANUAL_BUILTIN_SENTINEL >> 56) != 0xFF, "sentinel is non-canonical on LA57");
#endif
static int lazy_dir_count;
static constexpr size_t LAZY_DIR_HASH_CAP = 1024;   /* power of 2; open-addressed (idx + 1) by base */
static uint32_t lazy_dir_base_idx[LAZY_DIR_HASH_CAP];
static bool lazy_dir_base_overflow;
static inline size_t lazy_dir_base_hash(const uint8_t *base)
{
    uint64_t h = ((uint64_t)(uintptr_t)base >> 12) * 0x9e3779b97f4a7c15ull;
    return (size_t)(h >> 54) & (LAZY_DIR_HASH_CAP - 1);
}
static void lazy_dir_base_register(const uint8_t *base, int idx)
{
    if ((size_t)idx >= LAZY_DIR_HASH_CAP * 3u / 4u) {
        __atomic_store_n(&lazy_dir_base_overflow, true, __ATOMIC_RELEASE);
        return;
    }
    size_t h = lazy_dir_base_hash(base);
    for (size_t i = 0; i < LAZY_DIR_HASH_CAP; i++) {
        uint32_t *slot = &lazy_dir_base_idx[(h + i) & (LAZY_DIR_HASH_CAP - 1)];
        if (!__atomic_load_n(slot, __ATOMIC_RELAXED)) {
            __atomic_store_n(slot, (uint32_t)(idx + 1), __ATOMIC_RELEASE);
            return;
        }
    }
    __atomic_store_n(&lazy_dir_base_overflow, true, __ATOMIC_RELEASE);
}
static inline lazy_dir *lazy_dir_by_base(const uint8_t *base)
{
    size_t h = lazy_dir_base_hash(base);
    for (size_t i = 0; i < LAZY_DIR_HASH_CAP; i++) {
        uint32_t v = __atomic_load_n(&lazy_dir_base_idx[(h + i) & (LAZY_DIR_HASH_CAP - 1)], __ATOMIC_ACQUIRE);
        if (!v) break;
        lazy_dir &d = lazy_dir_at((int)(v - 1));
        if (d.base == base) return &d;
    }
    if (__builtin_expect(__atomic_load_n(&lazy_dir_base_overflow, __ATOMIC_ACQUIRE), 0)) {
        int ldc = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE);
        for (int i = 0; i < ldc; i++) if (lazy_dir_at(i).base == base) return &lazy_dir_at(i);
    }
    return nullptr;
}
static int lazy_unbuilt_count;
static uintptr_t lazy_unbuilt_lo = ~(uintptr_t)0;
static uintptr_t lazy_unbuilt_hi = 0;
static void *relay_wrap(void *target, const char *dll, const char *name, WORD ord);
static bool relay_enabled(void);
static uint8_t *scratch_map(size_t n)
{
    void *p = mmap(NULL, n, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (p == MAP_FAILED) return NULL;
    tt_vm_hide_range(p, n);
    return (uint8_t *)p;
}
static void scratch_unmap(void *p, size_t n)
{
    if (!p) return;
    (void)tt_eos_mprotect(p, n, PROT_NONE);
    tt_vm_unhide_range(p, n);
    munmap(p, n);
}
/* a private mapping p of `span` bytes, filled by the caller, moves over [at, at + span) in one step: a reader on
 * another thread sees the reservation or all of it */
static bool lazy_place(uint8_t *at, uint8_t *p, size_t span, int prot)
{
    (void)tt_eos_mprotect(p, span, PROT_NONE);
    tt_vm_unhide_range(p, span);
    if (mremap(p, span, span, MREMAP_MAYMOVE | MREMAP_FIXED, at) != MAP_FAILED) {
        tt_eos_mprotect(at, span, prot);
        return true;
    }
    munmap(p, span);
    return false;
}
/* Standard Windows PE CheckSum (16-bit one's complement fold-with-carry + file length, matches CheckSumMappedFile). */
static inline void pe_sum_at(uint32_t &sum, size_t off, const void *p, size_t n)
{
    sum = tt_pe_checksum_update(sum, off, p, n);
}
static inline uint32_t pe_checksum_finalize(uint32_t sum, size_t file_size)
{
    return tt_pe_checksum_finalize(sum, file_size);
}
enum : uint32_t {
    NT_BODY_UTS_OFF     = 0x00,   /* RtlUserThreadStart */
    NT_BODY_TPW_OFF     = 0x20,   /* TppWorkerThread */
    NT_BODY_TPWAIT_OFF  = 0x40,   /* TppWaiterpThread */
    NT_BODY_RET_OFF     = 0x60,   /* reserved for ntdll fault PC */
    NT_BODY_KUED_OFF    = 0x80,   /* KiUserExceptionDispatcher (x64: 0x40 bytes with Wow64PrepareForException check) */
    NT_BODY_KUAD_OFF    = 0xC0,   /* KiUserApcDispatcher (x64) */
    NT_BODY_LDR_OFF     = 0xE0,   /* LdrInitializeThunk (x64) */
    NT_BODY_USERBP_OFF  = 0x100,  /* DbgUserBreakPoint (int3; ret) */
    NT_BODY_DBGBP_OFF   = 0x120,  /* DbgBreakPoint (int3; ret) */
    NT_BODY_KFSCRET_OFF = 0x140,  /* KiFastSystemCallRet (i386: ret) */
    NT_BODY_RTLDISP_OFF = 0x160,  /* RtlDispatchException in-image thunk (x64, called by KUED via E8 rel32) */
    NT_BODY_ENTRY_OFF   = 0x180,  /* x64 in-image RtlUserThreadStart-shaped entry trampoline with .pdata/.xdata (49 bytes) */
    NT_BODY_TLS_OFF     = 0x1C0,  /* x64 in-image TLS callback trampoline with .pdata/.xdata (44 bytes) */
    NT_BODY_START32_OFF = 0x1C0,  /* i386: the three stubs of tt_ntdll_start_stub, 16 bytes each */
    NT_BODY_SVC_OFF     = 0x200,  /* in-image Win32StartAddress placeholder for Titania host-ELF service threads */
    NT_BODY_VEH_OFF     = 0x220,  /* x64 in-image VEH call trampoline with .pdata/.xdata (27 bytes) */
    NT_BODY_CALL5_OFF   = 0x240,  /* in-image 5-arg call trampoline into ntdll exports (x64: .pdata/.xdata; i386: stdcall) */
    NT_BODY_WOW64_TRANS_OFF   = 0x280, /* i386 in-image Wow64Transition stub (jmp [ptrs+0x10]) */
    NT_BODY_WOW64_SYSCALL_OFF = 0x2A0, /* i386 in-image Wow64SystemServiceCall (jmp [ntdll!Wow64Transition]) */
    NT_BODY_DLLMAIN_OFF       = 0x2C0, /* 16-byte aligned minimal ntdll DllMain returning TRUE (Proton/EOS AddressOfEntryPoint) */
    NT_BODY_UNIXCALL_OFF      = 0x2D0, /* 16-byte aligned x64 __wine_unix_call: rex.W jmp *[rip + NT_DATA_UNIXCALL_OFF] (Proton 11) */
    NT_BODY_NT2UNIX_OFF       = 0x2E0, /* 16-byte aligned x64 wine_nt_to_unix_file_name: Proton 11 unixcall 0xd wrapper (62 bytes) */
    NT_BODY_SRVCALL_OFF       = 0x320, /* 16-byte aligned x64 wine_server_call: Proton 11 22-byte inline unixcall 0x3 wrapper */
    NT_BODY_KUCB_OFF          = 0x340, /* 32-byte aligned x64 KiUserCallbackDispatcher: PEB/KCB prologue + jmp [ptrs+0x40] */
    NT_BODY_WINE_VER_OFF      = 0x360, /* 16-byte aligned wine_get_version: in-image lea rax,[rip+str]; ret (x64) / mov eax,imm; ret (i386) */
    NT_BODY_WINE_BID_OFF      = 0x370, /* 16-byte aligned wine_get_build_id: in-image lea rax,[rip+str]; ret (x64) / mov eax,imm; ret (i386) */
    NT_BODY_MAPVIEW_OFF       = 0x380, /* 16-byte aligned x64 10-arg NtMapViewOfSection trampoline unwinding via LdrInitializeThunk+0x18 (100 bytes) */
    K32_BODY_BTIT_OFF   = 0x40,   /* x64 in-image kernel32!BaseThreadInitThunk frame trampoline with .pdata/.xdata (K32_BTIT_LEN bytes) */
    K32_BTIT_LEN        = 55,
    K32_BODY_DISP_OFF   = 0x80,   /* x64 in-image kernel32!GetProcAddress shared dispatch stub (12 bytes) */
    KB_RAISE_DBGBRK_OFF = 0x20,   /* kernelbase raise page: DebugBreak (2-byte nop; int3; ret) */
    KB_RAISE_NTCALL_OFF = 0x40,   /* kernelbase raise page: call trampoline to program-hooked ntdll exports (x64: .pdata/.xdata) */
    NT_UNWIND_RESERVE   = 208u,   /* x64 .rdata tail reserved for synthetic UNWIND_INFO records (196 bytes used, 16B aligned) */
    NO_FIXUPS_LEN       = 12u,    /* no_fixups_block */
    RDATA_TAIL          = 16u + (TT_64 ? NT_UNWIND_RESERVE : 0u),   /* the end of .rdata: the UNWIND_INFO records, no_fixups_block */
    EMPTY_IMP_RESERVE   = 32u,    /* .rdata tail reserved for 20-byte zero IMAGE_IMPORT_DESCRIPTOR (non-ntdll, non-x64-kernelbase) */
    K32_IMP_RESERVE     = 128u,   /* kernel32 .rdata tail reserved for ntdll.dll!NtClose import dir + IAT (wine_sig) */
    K32_IMP_IAT_OFF     = 0x00u,
    K32_IMP_ILT_OFF     = 0x10u,
    K32_IMP_DESC_OFF    = 0x20u,
    K32_IMP_DLL_OFF     = 0x48u,
    K32_IMP_BYNAME_OFF  = 0x54u,
    SH_IMP_RESERVE      = 128u,   /* shell32 .rdata tail reserved for user32.dll!WaitForInputIdle import dir + IAT */
    SH_IMP_IAT_OFF      = 0x00u,  /* IMAGE_THUNK_DATA[2] (DIR_IAT) */
    SH_IMP_ILT_OFF      = 0x10u,  /* IMAGE_THUNK_DATA[2] (OriginalFirstThunk) */
    SH_IMP_DESC_OFF     = 0x20u,  /* IMAGE_IMPORT_DESCRIPTOR[2] (DIR_IMPORT) */
    SH_IMP_DLL_OFF      = 0x48u,  /* "user32.dll\0" */
    SH_IMP_BYNAME_OFF   = 0x54u,  /* IMAGE_IMPORT_BY_NAME: hint(2) + "WaitForInputIdle\0" */
    NT_KUED_CALL_OFF      = 0x29, /* x64 KiUserExceptionDispatcher E8 rel32 call offset (Windows 10/11) */
    NT_KUED_LEN           = 0x30, /* x64 KiUserExceptionDispatcher total bytes (fits in 0x40 slot) */
    NT_KUED_WINE_CALL_OFF = 0x25, /* x64 KiUserExceptionDispatcher E8 rel32 call offset (Proton 11 wine_sig) */
    NT_KUED_WINE_LEN      = 0x2B, /* x64 KiUserExceptionDispatcher Proton 11 total bytes (<= NT_KUED_LEN) */
    NT_DATA_WOW64_OFF   = 0x10,   /* i386 ntdll!Wow64Transition pointer in .data page */
    NT_DATA_WOW64_EXC_OFF = 0x20, /* x64 ntdll!Wow64PrepareForException pointer in .data page (NULL) */
    NT_DATA_UNIXCALL_OFF = 0x30,  /* ntdll!__wine_unix_call_dispatcher pointer in .data page */
    NT_DATA_FLTUSED_OFF = 0x40,   /* ntdll!_fltused (int32_t = 1) in .data page */
    NT_DATA_SYSCALL_OFF = 0x50,   /* ntdll!__wine_syscall_dispatcher pointer in .data page */
    NT_DATA_UNIXHANDLE_OFF = 0x60,/* ntdll!__wine_unixlib_handle (uint64_t) in .data page */
    NT_DATA_WINE_VER_OFF = 0x70,  /* ntdll!wine_get_version in-image string ("10.0" / "11.0", 16 bytes) */
    NT_DATA_WINE_BID_OFF = 0x80,  /* ntdll!wine_get_build_id in-image string ("wine-10.0" / "wine-11.0", 16 bytes) */
    NT_DATA_INITBLK_OFF = 0x100,  /* ntdll!LdrSystemDllInitBlock (PS_SYSTEM_DLL_INIT_BLOCK, 0xF0 bytes) */
    NT_DATA_PTRS_OFF    = 0x200,  /* ntdll nt_body_ptrs[] off .data + 0 so blind .data + 0 writes cannot clobber RtlUserThreadStart */
    NT_DATA_LDR_OFF     = 0x400,  /* ntdll in-image ldr_global_mem (PEB->Ldr, LdrpHashTable[32], PEB->LoaderLock) */
    NT_DATA_PEBLOCK_OFF = 0x800,  /* ntdll in-image PEB->FastPebLock (RTL_CRITICAL_SECTION) */
    K32_DATA_PTRS_OFF   = 0x200,  /* kernel32 k32_body_ptrs (GetProcAddress, tt_guest_thread_return) off .data + 0 */
    KB_DATA_PTRS_OFF    = 0x200,  /* kernelbase kb_ntcall tail pointer (tt_kb_ntcall_ret) off .data + 0 */
    U32_DATA_SHAREDINFO_OFF = 0x000, /* user32!gSharedInfo (SHAREDINFO, <= 0x240 bytes) */
    U32_DATA_SC_SENDMSG_OFF = 0x300, /* user32!gapfnScSendMessage (32 dispatch slots, <= 0x100 bytes) */
    U32_DATA_WOW64_OFF      = 0x400, /* i386 user32!Wow64Transition */
    U32_DATA_SERVERINFO_OFF = 0x500, /* user32 in-image SERVERINFO target for gSharedInfo.psi */
    U32_DATA_HANDLELIST_OFF = 0x700, /* user32 in-image HANDLEENTRY table for gSharedInfo.aheList */
    U32_DATA_DISPINFO_OFF   = 0x900, /* user32 in-image DISPLAYINFO target for gSharedInfo.pDispInfo */
    U32_DATA_KCB_OFF        = 0xB00, /* user32 in-image PEB->KernelCallbackTable (0x500 bytes) */
};
#ifndef __x86_64__
/* where in its .data page a DLL has its own Wow64Transition, as on Windows; -1: it has none */
static int wow64_gate_off(const char *lname)
{
    return !strcmp(lname, "ntdll") ? (int)NT_DATA_WOW64_OFF : !strcmp(lname, "user32") ? (int)U32_DATA_WOW64_OFF
         : !strcmp(lname, "win32u") || !strcmp(lname, "kernel32") || !strcmp(lname, "kernelbase") ? 0 : -1;
}
#endif
static_assert(U32_DATA_KCB_OFF + TT_U32_KCB_COUNT * sizeof(void *) == 0x1000u, "user32 KernelCallbackTable fits in .data page");
void **tt_u32_kcb_table = nullptr;
/* WINAPI uintptr_t kb_ntcall(void *fn, const uintptr_t args[11], void *rec, uintptr_t *save_rsp): calls fn(args[0..10])
 * from kernelbase's .text, as Windows' kernelbase calls ntdll: a program's hook on an ntdll export (ARC Raiders'
 * runtime.dll on NtCreateFile) sees a return address in a listed MEM_IMAGE module whose .pdata unwinds to the Win32
 * caller, never Titania's ELF. Always 11 arguments (the most an Nt* takes).
 * x86-64: an MSVC-shaped frame (push rbp..r15, sub 0xa8, xmm6-15 at +0, then rbp) whose UNWIND_INFO (+100) the hook's
 * walker reverses; when rec != NULL (the record seh_asm.S's tt_ntb_bridge pushed on the guest stack right below the
 * Win32 caller's return address), host rsp is saved off-register to *save_rsp (tt_ntb_host_rec->kb_host_rsp), rbp is
 * set to rec, rsp switches to the guest stack right below the zeroed 0x180-byte guest scratch area
 * [(rec & -16) - 0x1e0 .. rec), and all guest non-volatiles (rbx, rsi, rdi, r12-r15, xmm6-15) are reloaded from rec
 * (with r11 cleared) so zero host-stack or host-ELF pointers exist in any register or on the guest stack; after the
 * call returns, KB_NT_DONE jumps via .data+KB_DATA_PTRS_OFF to tt_kb_ntcall_ret to restore host rsp and non-volatiles.
 * The call is Windows' kernelbase import call, "FF 15 rel32" (call [rip + iat_slot]) directly through kernelbase.dll's
 * real read-only .rdata IMAGE_DIRECTORY_ENTRY_IAT (resolved to ntdll.dll's exports before mprotect(PROT_READ)), backed
 * by a real IMAGE_DIRECTORY_ENTRY_IMPORT descriptor for ntdll.dll. */
static_assert(2u * sizeof(uintptr_t) <= SH_IMP_ILT_OFF, "shell32 IAT fits before ILT");
static_assert(SH_IMP_ILT_OFF + 2u * sizeof(uintptr_t) <= SH_IMP_DESC_OFF, "shell32 ILT fits before desc");
static_assert(SH_IMP_DESC_OFF + 2u * sizeof(IMAGE_IMPORT_DESCRIPTOR) <= SH_IMP_DLL_OFF, "shell32 desc fits before dll");
static_assert(SH_IMP_DLL_OFF + sizeof("user32.dll") <= SH_IMP_BYNAME_OFF, "shell32 dll fits before byname");
static_assert(SH_IMP_BYNAME_OFF + 2u + sizeof("WaitForInputIdle") <= SH_IMP_RESERVE, "shell32 byname fits SH_IMP_RESERVE");
static void *sh_wfii_resolved;
/* shell32.dll synthetic IMAGE_DIRECTORY_ENTRY_IMPORT + DIR_IAT for user32.dll!WaitForInputIdle so
 * programs/tests that IAT-hook shell32!WaitForInputIdle (e.g. shell32:shlexec DDE tests) find and patch it. */
static void sh_import_dir_fill(uint8_t *buf, uint32_t base_rva, bool resolve_iat)
{
    memset(buf, 0, SH_IMP_RESERVE);
    static constexpr char dll_name[] = "user32.dll";
    static constexpr char fn_name[] = "WaitForInputIdle";
    memcpy(buf + SH_IMP_DLL_OFF, dll_name, sizeof dll_name);
    memcpy(buf + SH_IMP_BYNAME_OFF + 2u, fn_name, sizeof fn_name);
    uintptr_t ilt = (uintptr_t)(base_rva + SH_IMP_BYNAME_OFF);
    uintptr_t iat = resolve_iat ? (uintptr_t)__atomic_load_n(&sh_wfii_resolved, __ATOMIC_ACQUIRE) : ilt;
    if (resolve_iat && !iat) iat = ilt;
    memcpy(buf + SH_IMP_ILT_OFF, &ilt, sizeof ilt);
    memcpy(buf + SH_IMP_IAT_OFF, &iat, sizeof iat);
    IMAGE_IMPORT_DESCRIPTOR desc = {};
    desc.OriginalFirstThunk = base_rva + SH_IMP_ILT_OFF;
    desc.Name = base_rva + SH_IMP_DLL_OFF;
    desc.FirstThunk = base_rva + SH_IMP_IAT_OFF;
    memcpy(buf + SH_IMP_DESC_OFF, &desc, sizeof desc);
}
static_assert(2u * sizeof(uintptr_t) <= K32_IMP_ILT_OFF, "kernel32 IAT fits before ILT");
static_assert(K32_IMP_ILT_OFF + 2u * sizeof(uintptr_t) <= K32_IMP_DESC_OFF, "kernel32 ILT fits before desc");
static_assert(K32_IMP_DESC_OFF + 2u * sizeof(IMAGE_IMPORT_DESCRIPTOR) <= K32_IMP_DLL_OFF, "kernel32 desc fits before dll");
static_assert(K32_IMP_DLL_OFF + sizeof("ntdll.dll") <= K32_IMP_BYNAME_OFF, "kernel32 dll fits before byname");
static_assert(K32_IMP_BYNAME_OFF + 2u + sizeof("NtClose") <= K32_IMP_RESERVE, "kernel32 byname fits K32_IMP_RESERVE");
static void *k32_ntclose_resolved;
static void *k32_iat_addr(void)
{
    void *fn = __atomic_load_n(&k32_ntclose_resolved, __ATOMIC_ACQUIRE);
    if (fn) return fn;
#ifdef __x86_64__
    if (uint8_t *st = tt_ntdll_stubs()) {
        int sn = tt_syscall_stub_index(TT_STUBS_NTDLL, "NtClose");
        if (sn >= 0) return st + 32u * (unsigned)sn;
    }
#endif
    return nullptr;
}
/* kernel32.dll synthetic IMAGE_DIRECTORY_ENTRY_IMPORT + DIR_IAT importing ntdll.dll!NtClose (wine_sig parity). */
static void k32_import_dir_fill(uint8_t *buf, uint32_t base_rva, bool resolve_iat)
{
    memset(buf, 0, K32_IMP_RESERVE);
    static constexpr char dll_name[] = "ntdll.dll";
    static constexpr char fn_name[] = "NtClose";
    memcpy(buf + K32_IMP_DLL_OFF, dll_name, sizeof dll_name);
    memcpy(buf + K32_IMP_BYNAME_OFF + 2u, fn_name, sizeof fn_name);
    uintptr_t ilt = (uintptr_t)(base_rva + K32_IMP_BYNAME_OFF);
    uintptr_t iat = resolve_iat ? (uintptr_t)k32_iat_addr() : ilt;
    if (resolve_iat && !iat) iat = ilt;
    memcpy(buf + K32_IMP_ILT_OFF, &ilt, sizeof ilt);
    memcpy(buf + K32_IMP_IAT_OFF, &iat, sizeof iat);
    IMAGE_IMPORT_DESCRIPTOR desc = {};
    desc.OriginalFirstThunk = base_rva + K32_IMP_ILT_OFF;
    desc.Name = base_rva + K32_IMP_DLL_OFF;
    desc.FirstThunk = base_rva + K32_IMP_IAT_OFF;
    memcpy(buf + K32_IMP_DESC_OFF, &desc, sizeof desc);
}
#ifdef __x86_64__
static constexpr const char *kb_nt_imports[] = {
    "NtCancelIoFile",
    "NtCancelIoFileEx",
    "NtClose",
    "NtCreateFile",
    "NtFlushBuffersFile",
    "NtFsControlFile",
    "NtLockFile",
    "NtOpenFile",
    "NtQueryDirectoryFile",
    "NtQueryInformationFile",
    "NtQueryInformationProcess",
    "NtQueryInformationThread",
    "NtQueryVolumeInformationFile",
    "NtReadFile",
    "NtReadFileScatter",
    "NtSetInformationFile",
    "NtSetInformationProcess",
    "NtSetInformationThread",
    "NtUnlockFile",
    "NtWaitForSingleObject",
    "NtWriteFile",
    "NtWriteFileGather",
};
enum : uint32_t {
    KB_NT_SLOTS = (uint32_t)(sizeof(kb_nt_imports) / sizeof(kb_nt_imports[0])),
    KB_NT_STUB = 16,                     /* stub i: call [rip + iat slot i]; jmp KB_NT_DONE; int3 x5 */
    KB_NT_SLOTS_LEA = 0x11e,             /* lea r9, [rip + iat]: rel32 at +3 */
    KB_NT_FULL_JMP = 0x14c,              /* jmp KB_NT_DONE: rel32 at +1 */
    KB_NT_STUBS = 0x180, KB_NT_DONE = KB_NT_STUBS + KB_NT_SLOTS * KB_NT_STUB,
    KB_NT_TAIL_LEN = 6,                  /* jmp qword ptr [rip + disp32] -> tt_kb_ntcall_ret */
    KB_IMP_RESERVE = 0x1000,             /* dedicated 4 KiB page in kernelbase .rdata (at L.kb_imp_rva = L.dir_end - 0x2000) */
    KB_IMP_IAT_OFF = 0x000,              /* IMAGE_THUNK_DATA64[KB_NT_SLOTS + 1] (DIR_IAT) */
    KB_IMP_DESC_OFF = 0x140,             /* IMAGE_IMPORT_DESCRIPTOR[2] (DIR_IMPORT) */
    KB_IMP_ILT_OFF = 0x180,              /* IMAGE_THUNK_DATA64[KB_NT_SLOTS + 1] (OriginalFirstThunk) */
    KB_IMP_STR_OFF = 0x2C0,              /* "ntdll.dll\0" + IMAGE_IMPORT_BY_NAME entries */
};
static_assert((KB_NT_SLOTS + 1u) * 8u <= KB_IMP_DESC_OFF, "kernelbase IAT fits before import descriptor");
static_assert(KB_IMP_DESC_OFF + 2u * sizeof(IMAGE_IMPORT_DESCRIPTOR) <= KB_IMP_ILT_OFF, "import descriptor fits before ILT");
static_assert(KB_IMP_ILT_OFF + (KB_NT_SLOTS + 1u) * 8u <= KB_IMP_STR_OFF, "kernelbase ILT fits before strings");
static void *kb_iat_resolved[KB_NT_SLOTS];
static void *kb_iat_addr(uint32_t i)
{
    void *fn = __atomic_load_n(&kb_iat_resolved[i], __ATOMIC_ACQUIRE);
    if (fn) return fn;
    if (uint8_t *st = tt_ntdll_stubs()) {
        int sn = tt_syscall_stub_index(TT_STUBS_NTDLL, kb_nt_imports[i]);
        if (sn >= 0) return st + 32u * (unsigned)sn;
    }
    return nullptr;
}
static void kb_import_dir_fill(uint8_t *buf, uint32_t base_rva, bool resolve_iat)
{
    memset(buf, 0, KB_IMP_RESERVE);
    static constexpr char dll_name[] = "ntdll.dll";
    memcpy(buf + KB_IMP_STR_OFF, dll_name, sizeof dll_name);
    uint32_t str_off = (KB_IMP_STR_OFF + (uint32_t)sizeof dll_name + 1u) & ~1u;
    for (uint32_t i = 0; i < KB_NT_SLOTS; i++) {
        uint64_t ilt = (uint64_t)(base_rva + str_off);
        uint64_t iat = resolve_iat ? (uint64_t)(uintptr_t)kb_iat_addr(i) : ilt;
        memcpy(buf + KB_IMP_ILT_OFF + 8u * i, &ilt, 8);
        memcpy(buf + KB_IMP_IAT_OFF + 8u * i, &iat, 8);
        size_t nl = strlen(kb_nt_imports[i]) + 1u;
        memcpy(buf + str_off + 2u, kb_nt_imports[i], nl);
        str_off = (str_off + 2u + (uint32_t)nl + 1u) & ~1u;
    }
    IMAGE_IMPORT_DESCRIPTOR desc = {};
    desc.OriginalFirstThunk = base_rva + KB_IMP_ILT_OFF;
    desc.Name = base_rva + KB_IMP_STR_OFF;
    desc.FirstThunk = base_rva + KB_IMP_IAT_OFF;
    memcpy(buf + KB_IMP_DESC_OFF, &desc, sizeof desc);
}
#define KB_REGS 0x49, 0x8B, 0x0B, 0x49, 0x8B, 0x53, 0x08, 0x4D, 0x8B, 0x43, 0x10, 0x4D, 0x8B, 0x4B, 0x18   /* rcx, rdx, r8, r9 = args[0..3] (r11) */
static constexpr uint8_t kb_ntcall_code[] = {
    0x55, 0x53, 0x56, 0x57,             /* push rbp; push rbx; push rsi; push rdi (@1..@4) */
    0x41, 0x54, 0x41, 0x55,             /* push r12 (@6); push r13 (@8) */
    0x41, 0x56, 0x41, 0x57,             /* push r14 (@10); push r15 (@12) */
    0x48, 0x81, 0xEC, 0xA8, 0, 0, 0,    /* sub rsp, 0xa8 (@0x13) */
    0x0F, 0x11, 0x34, 0x24,             /* movups [rsp], xmm6 (@0x17) */
    0x0F, 0x11, 0x7C, 0x24, 0x10,       /* movups [rsp + 0x10], xmm7 (@0x1c) */
#define KB_XMM(r, d) 0x44, 0x0F, 0x11, r, 0x24, d   /* movups [rsp + d], xmm8+ */
    KB_XMM(0x44, 0x20), KB_XMM(0x4C, 0x30), KB_XMM(0x54, 0x40), KB_XMM(0x5C, 0x50), KB_XMM(0x64, 0x60), KB_XMM(0x6C, 0x70),
#undef KB_XMM
    0x44, 0x0F, 0x11, 0xB4, 0x24, 0x80, 0, 0, 0,   /* movups [rsp + 0x80], xmm14 (@0x49) */
    0x44, 0x0F, 0x11, 0xBC, 0x24, 0x90, 0, 0, 0,   /* movups [rsp + 0x90], xmm15 (@0x52) */
    0x4D, 0x85, 0xC0,                   /* test r8, r8 */
    0x4C, 0x0F, 0x44, 0xC4,             /* cmovz r8, rsp */
    0x4C, 0x89, 0xC5,                   /* mov rbp, r8 (prolog end: @0x5c, UWOP_SET_FPREG) */
    0x4D, 0x85, 0xC9,                   /* @0x5c: test r9, r9 (save_rsp slot on host bridge frame) */
    0x74, 0x03,                         /* jz +3 (@0x64) */
    0x49, 0x89, 0x21,                   /* mov [r9], rsp (save host rsp off-register) */
    0x48, 0x89, 0xEC,                   /* @0x64: mov rsp, rbp (switches to GUEST stack when rec != NULL) */
    0x48, 0x83, 0xE4, 0xF0,             /* and rsp, -16 (16-byte align) */
    0x48, 0x81, 0xEC, 0xE0, 0x01, 0, 0, /* sub rsp, 0x1e0 (0x180 guest scratch + 0x60 shadow/args) */
    0x49, 0x89, 0xCA,                   /* mov r10, rcx (fn) */
    0x49, 0x89, 0xD3,                   /* mov r11, rdx (args) */
#define KB_ARG(d) 0x49, 0x8B, 0x43, d, 0x48, 0x89, 0x44, 0x24, d   /* mov rax, [r11 + d]; mov [rsp + d], rax */
    KB_ARG(0x20), KB_ARG(0x28), KB_ARG(0x30), KB_ARG(0x38), KB_ARG(0x40), KB_ARG(0x48), KB_ARG(0x50),
#undef KB_ARG
    /* @0xb7: reload guest caller's non-volatile GP + XMM6-15 from [rbp + ...] so zero host pointers enter the hook */
    0x4C, 0x8B, 0xBD, 0xA8, 0, 0, 0,    /* mov r15, [rbp + 0xa8] */
    0x4C, 0x8B, 0xB5, 0xB0, 0, 0, 0,    /* mov r14, [rbp + 0xb0] */
    0x4C, 0x8B, 0xAD, 0xB8, 0, 0, 0,    /* mov r13, [rbp + 0xb8] */
    0x4C, 0x8B, 0xA5, 0xC0, 0, 0, 0,    /* mov r12, [rbp + 0xc0] */
    0x48, 0x8B, 0xBD, 0xC8, 0, 0, 0,    /* mov rdi, [rbp + 0xc8] */
    0x48, 0x8B, 0xB5, 0xD0, 0, 0, 0,    /* mov rsi, [rbp + 0xd0] */
    0x48, 0x8B, 0x9D, 0xD8, 0, 0, 0,    /* mov rbx, [rbp + 0xd8] */
    0x0F, 0x10, 0x75, 0x00,             /* movups xmm6, [rbp + 0x00] */
    0x0F, 0x10, 0x7D, 0x10,             /* movups xmm7, [rbp + 0x10] */
#define KB_XMM_BP(r, d) 0x44, 0x0F, 0x10, r, d   /* movups xmm8+, [rbp + d] */
    KB_XMM_BP(0x45, 0x20), KB_XMM_BP(0x4D, 0x30), KB_XMM_BP(0x55, 0x40), KB_XMM_BP(0x5D, 0x50), KB_XMM_BP(0x65, 0x60), KB_XMM_BP(0x6D, 0x70),
#undef KB_XMM_BP
    0x44, 0x0F, 0x10, 0xB5, 0x80, 0, 0, 0,   /* movups xmm14, [rbp + 0x80] */
    0x44, 0x0F, 0x10, 0xBD, 0x90, 0, 0, 0,   /* movups xmm15, [rbp + 0x90] */
    /* @0x11e: look up fn in kernelbase's read-only .rdata IAT (zero writes!) */
    0x4C, 0x8D, 0x0D, 0, 0, 0, 0,       /* lea r9, [rip + iat] (raise_page_code) */
    0x31, 0xC9,                         /* xor ecx, ecx */
    0x49, 0x8B, 0x04, 0xC9,             /* @0x127: mov rax, [r9 + rcx*8] */
    0x4C, 0x39, 0xD0,                   /* cmp rax, r10 */
    0x74, 0x21,                         /* je found (@0x151) */
    0xFF, 0xC1,                         /* inc ecx */
    0x83, 0xF9, (uint8_t)KB_NT_SLOTS,   /* cmp ecx, KB_NT_SLOTS */
    0x72, 0xF0,                         /* jb @0x127 */
    KB_REGS,                            /* @0x137: fallback if fn is outside fixed IAT */
    0x45, 0x31, 0xDB,                   /* xor r11d, r11d (clear host args ptr) */
    0x41, 0xFF, 0xD2,                   /* call r10 */
    0xE9, 0, 0, 0, 0,                   /* @0x14c: jmp done (raise_page_code) */
    0x48, 0x8D, 0x05, KB_NT_STUBS - 0x158, 0, 0, 0,   /* @0x151 found: lea rax, [rip + stubs] */
    0xC1, 0xE1, 0x04,                   /* shl ecx, 4 (KB_NT_STUB) */
    0x48, 0x01, 0xC8,                   /* add rax, rcx */
    KB_REGS,
    0x45, 0x31, 0xDB,                   /* xor r11d, r11d (clear host args ptr) */
    0xFF, 0xE0,                         /* @0x170: jmp rax (stub i); pad to @0x180 (KB_NT_STUBS) */
    0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
};
#undef KB_REGS
static_assert(sizeof kb_ntcall_code == KB_NT_STUBS && kb_ntcall_code[KB_NT_SLOTS_LEA] == 0x4C && kb_ntcall_code[KB_NT_FULL_JMP] == 0xE9 &&
              kb_ntcall_code[0x127] == 0x49 && kb_ntcall_code[0x151] == 0x48, "kb_ntcall_code's jump offsets");
constexpr uint32_t KB_NTCALL_LEN = KB_NT_DONE + KB_NT_TAIL_LEN;
#else
static const uint8_t kb_ntcall_code[] = {
    0x55,                               /* push ebp */
    0x89, 0xE5,                         /* mov ebp, esp */
    0x8B, 0x55, 0x0C,                   /* mov edx, [ebp + 12] (args) */
    0xB9, 0x0B, 0x00, 0x00, 0x00,       /* mov ecx, 11 */
    0xFF, 0x74, 0x8A, 0xFC,             /* 1: push dword [edx + ecx*4 - 4] */
    0x49,                               /* dec ecx */
    0x75, 0xF9,                         /* jnz 1b */
    0xFF, 0x55, 0x08,                   /* call [ebp + 8] (fn) */
    0xC9,                               /* leave */
    0xC2, 0x08, 0x00,                   /* ret 8 */
};
constexpr uint32_t KB_NTCALL_LEN = sizeof kb_ntcall_code;
#endif
void *tt_kb_nt_call_pc = nullptr;   /* src/nt_hook_call.h: kernelbase's mapped kb_ntcall_code, once placed */
void *tt_ntdll_call5_pc = nullptr;  /* src/nt_hook_call.h: ntdll's mapped NT_BODY_CALL5_OFF trampoline, once placed */
#ifdef __x86_64__
void *tt_ntdll_mapview_pc = nullptr; /* ntdll's mapped NT_BODY_MAPVIEW_OFF 10-arg trampoline, once placed */
#endif
static tt::FiberVal<int> tl_in_ntdll_qip;
static void qip_dec_undo(void *p) { if (p) tl_in_ntdll_qip.dec(); }
NTSTATUS tt_ntdll_call5(void *fn, uintptr_t a0, uintptr_t a1, uintptr_t a2, uintptr_t a3, uintptr_t a4)
{
    const uintptr_t args[5] = { a0, a1, a2, a3, a4 };
    if (void *t = __atomic_load_n(&tt_ntdll_call5_pc, __ATOMIC_ACQUIRE))
        return (NTSTATUS)((uintptr_t (WINAPI *)(void *, const uintptr_t *))t)(fn, args);
    return ((NTSTATUS (WINAPI *)(uintptr_t, uintptr_t, uintptr_t, uintptr_t, uintptr_t))fn)(a0, a1, a2, a3, a4);
}
bool tt_ntdll_hooked_qip_slow(HANDLE h, int cls, void *buf, ULONG len, ULONG *ret, NTSTATUS *out_st)
{
    static void *s_qip;
    void *fn = tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess");
    tt_undo_left();
    if (!fn || tl_in_ntdll_qip.get() || !__atomic_load_n(&tt_ntdll_call5_pc, __ATOMIC_ACQUIRE)) return false;
#ifdef __x86_64__
    if (tt_ntb_on_stack((uintptr_t)__builtin_frame_address(0))) return false;
#endif
    tt::UnwindUndo qip_undo((void *)nullptr, qip_dec_undo);
    bool bumped = tl_in_ntdll_qip.inc();
    if (!bumped) return false;
    qip_undo.held((void *)1);
    NTSTATUS st = tt_ntdll_call5(fn, (uintptr_t)h, (uintptr_t)(ULONG)cls, (uintptr_t)buf, (uintptr_t)len, (uintptr_t)ret);
    qip_undo.back();
    qip_undo.end();
    if (bumped) tl_in_ntdll_qip.dec();
    if (out_st) *out_st = st;
    return true;
}
#ifdef __x86_64__
__attribute__((visibility("hidden"))) __thread void *tt_ntb_frame __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_ntb_stack_lo __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_ntb_stack_top __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread uintptr_t tt_ntb_stack_cur __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread tt_ntb_host_frame *tt_ntb_host_rec __attribute__((tls_model("local-exec")));
__attribute__((visibility("hidden"))) __thread int tt_ntb_fiber_parked __attribute__((tls_model("local-exec")));
extern "C" uintptr_t tt_ntb_stack_ensure(void)
{
    if (tt_ntb_stack_cur) return tt_ntb_stack_cur;
    if (!tt_thread_has_teb()) return 0;
    tt_thread *t = tt_current();
    if (!t) return 0;
    constexpr size_t GUARD = 0x1000, SIZE = 0x40000, TOTAL = GUARD + SIZE;
    uint8_t *base = (uint8_t *)mmap(NULL, TOTAL, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (base == MAP_FAILED) return 0;
    tt_eos_mprotect(base, GUARD, PROT_NONE);
    tt_vm_hide_range(base, TOTAL);
    t->ntb_stack = base;
    t->ntb_stack_size = TOTAL;
    tt_ntb_stack_lo = (uintptr_t)(base + GUARD);
    tt_ntb_stack_top = (uintptr_t)(base + TOTAL);
    tt_ntb_stack_cur = tt_ntb_stack_top;
    return tt_ntb_stack_cur;
}
extern "C" WINAPI bool tt_ntb_on_stack_fn(uintptr_t sp) { return tt_ntb_on_stack(sp); }
extern "C" WINAPI __attribute__((no_stack_protector, optimize("no-tree-loop-distribute-patterns"))) void *tt_ntb_guest_scratch(size_t sz, size_t align)
{
    tt_ntb_host_frame *h = tt_ntb_host_rec;
    if (!h || !h->guest_rec) return nullptr;
    void *cur = tt_ntb_frame;
    if (!cur || ((uintptr_t)cur & 1) || cur != h->guest_rec) return nullptr;
    if (__builtin_expect(tt_syscall_on_stack((uintptr_t)h->guest_rec), 0)) return nullptr;
    uintptr_t rec_aligned = (uintptr_t)h->guest_rec & ~(uintptr_t)15u;
    size_t a = align < 8u ? 8u : align;
    size_t off = (h->scratch_off + a - 1u) & ~(a - 1u);
    if (off + sz > TT_NTB_SCRATCH_SZ) return nullptr;
    h->scratch_off = (uint32_t)(off + sz);
    uint8_t *p = (uint8_t *)(rec_aligned - TT_NTB_SCRATCH_SZ + off);
    size_t i = 0;
    for (; i + 8u <= sz; i += 8u) {
        uint64_t z = 0;
        __builtin_memcpy(p + i, &z, 8u);
    }
    for (; i < sz; i++) p[i] = 0;
    return p;
}
#endif
static_assert(NT_DATA_UNIXCALL_OFF + 8 <= NT_DATA_FLTUSED_OFF, "__wine_unix_call_dispatcher fits before _fltused");
static_assert(NT_DATA_FLTUSED_OFF + 4 <= NT_DATA_SYSCALL_OFF && NT_DATA_SYSCALL_OFF + 8 <= NT_DATA_UNIXHANDLE_OFF &&
              NT_DATA_UNIXHANDLE_OFF + 8 <= NT_DATA_INITBLK_OFF, "wine .data exports fit before LdrSystemDllInitBlock");
static_assert(NT_DATA_INITBLK_OFF + sizeof(PS_SYSTEM_DLL_INIT_BLOCK) <= NT_DATA_PTRS_OFF, "nt_body_ptrs past LdrSystemDllInitBlock");
static_assert(NT_DATA_PTRS_OFF + 0x50 <= NT_DATA_LDR_OFF, "ldr_global_mem past nt_body_ptrs");
static_assert(NT_DATA_LDR_OFF + sizeof(ldr_global_mem) <= NT_DATA_PEBLOCK_OFF, "FastPebLock past ldr_global_mem");
static_assert(NT_DATA_PEBLOCK_OFF + sizeof(rtl_cs) <= 0x1000u, "FastPebLock fits ntdll .data page");
struct TT_USER32_WNDMSG {
    DWORD maxMsgs;
    uint8_t *abMsgs;
};
struct TT_USER32_SHAREDINFO {
    void *psi;
    void *aheList;
    ULONG HeEntrySize;
    void *pDispInfo;
    ULONG_PTR ulSharedDelta;
    TT_USER32_WNDMSG awmControl[31];
    TT_USER32_WNDMSG DefWindowMsgs;
    TT_USER32_WNDMSG DefWindowSpecMsgs;
};
static_assert(U32_DATA_SHAREDINFO_OFF + sizeof(TT_USER32_SHAREDINFO) <= U32_DATA_SC_SENDMSG_OFF, "gSharedInfo fits before gapfnScSendMessage");
static_assert(U32_DATA_SC_SENDMSG_OFF + 32u * sizeof(void *) <= U32_DATA_SERVERINFO_OFF, "gapfnScSendMessage fits before SERVERINFO");
static TT_USER32_SHAREDINFO tt_u32_sharedinfo_fallback = {};
static void *tt_u32_sc_sendmsg_fallback[32] = {};
TT_EXPORTS("user32", user32_wave1_data,
    { "gSharedInfo", (void *)&tt_u32_sharedinfo_fallback },
    { "gapfnScSendMessage", (void *)&tt_u32_sc_sendmsg_fallback })
static void fill_u32_sharedinfo(uint8_t *base, uint32_t data_rva, TT_USER32_SHAREDINFO *si)
{
    memset(si, 0, sizeof *si);
    si->HeEntrySize = TT_64 ? 24u : 12u;
    if (base) {
        si->psi = base + data_rva + U32_DATA_SERVERINFO_OFF;
        si->aheList = base + data_rva + U32_DATA_HANDLELIST_OFF;
        si->pDispInfo = base + data_rva + U32_DATA_DISPINFO_OFF;
    }
}
static PS_SYSTEM_DLL_INIT_BLOCK tt_ntdll_init_block_fallback = { sizeof(PS_SYSTEM_DLL_INIT_BLOCK) };
static int32_t tt_ntdll_fltused_fallback = 1;
TT_EXPORTS("ntdll", ntdll_wave1_data,
    { "LdrSystemDllInitBlock", (void *)&tt_ntdll_init_block_fallback },
    { "_fltused", (void *)&tt_ntdll_fltused_fallback })
static void fill_ntdll_init_block(uint8_t *base, uint32_t nt_body_rva, uint32_t data_rva, PS_SYSTEM_DLL_INIT_BLOCK *blk)
{
    memset(blk, 0, sizeof *blk);
    blk->Size = sizeof(PS_SYSTEM_DLL_INIT_BLOCK);
    static uint32_t proc_rng;
    uint32_t rng = __atomic_load_n(&proc_rng, __ATOMIC_ACQUIRE);
    if (!rng) {
        if (!tt_getrandom_full(&rng, sizeof rng, 0) || !rng) rng = 0x5A17C0DEu;
        uint32_t exp = 0;
        if (!__atomic_compare_exchange_n(&proc_rng, &exp, rng, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE))
            rng = exp;
    }
    blk->RngData = rng;
    if (base) {
        blk->Wow64SharedInformation[1] = (uint64_t)(uintptr_t)(base + nt_body_rva + NT_BODY_KUED_OFF);
        blk->Wow64SharedInformation[4] = (uint64_t)(uintptr_t)(base + nt_body_rva + NT_BODY_UTS_OFF);
        blk->Wow64SharedInformation[6] = (uint64_t)(uintptr_t)base;
        blk->Wow64SharedInformation[7] = (uint64_t)(uintptr_t)(base + data_rva + NT_DATA_INITBLK_OFF);
#ifdef __x86_64__
        blk->Wow64SharedInformation[0] = (uint64_t)(uintptr_t)(base + nt_body_rva + NT_BODY_LDR_OFF);
        blk->Wow64SharedInformation[2] = (uint64_t)(uintptr_t)(base + nt_body_rva + NT_BODY_KUAD_OFF);
#endif
    }
}
extern "C" void tt_RtlUserThreadStart(void);
#ifdef __x86_64__
extern "C" void tt_guest_thread_return(void);
#endif
extern WINAPI DWORD tt_tp_worker_main(void *arg);
extern WINAPI DWORD tt_tp_waiter_main(void *arg);
static uint8_t *nt_body, *nt_body_base, *nt_body_ptrs;   /* ntdll's in-image entry thunks (RtlUserThreadStart, TppWorkerThread, TppWaiterpThread) */
#ifndef __x86_64__
static void *tt_ntdll_wow64_tr;
void *tt_ntdll_wow64_transition(void) { return __atomic_load_n(&tt_ntdll_wow64_tr, __ATOMIC_ACQUIRE); }
/* 0: the handler of a thread's first two exception records (it goes on with the search); where a thread's start routine (1)
 * and the program's entry point (2) return to (process.cpp) */
void *tt_ntdll_start_stub(unsigned i) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_START32_OFF + 16u * i : nullptr; }
extern "C" char tt_thread_entry_ret[], tt_main_entry_ret[];   /* process.cpp */
void *tt_ntdll_wow64_syscall(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_WOW64_SYSCALL_OFF : nullptr; }
#endif
void *tt_ntdll_rtl_user_thread_start(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_UTS_OFF : nullptr; }
void *tt_ntdll_tpp_worker_thread(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_TPW_OFF : nullptr; }
void *tt_ntdll_tpp_waiter_thread(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_TPWAIT_OFF : nullptr; }
void *tt_ntdll_svc_thread_start(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_SVC_OFF : nullptr; }
#ifdef __x86_64__
void *tt_ntdll_entry_thunk(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_ENTRY_OFF : nullptr; }
void *tt_ntdll_veh_call_thunk(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_VEH_OFF : nullptr; }
static void *ntdll_tls_thunk(void) { uint8_t *b = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE); return b ? b + NT_BODY_TLS_OFF : nullptr; }
#endif
/* Async-signal-safe string concatenation (no snprintf in SIGSEGV lazy-fault path). */
static const char *join_str(char *buf, size_t bufsz, const char *a, const char *b)
{
    size_t la = strlen(a), lb = strlen(b);
    if (la + lb >= bufsz) return nullptr;
    memcpy(buf, a, la);
    memcpy(buf + la, b, lb + 1);
    return buf;
}
/* Verified Win26100 PE EAT forwarders (src/eat_forwarders.inc): sorted strictly by (dll, name) / (dll, ord)
 * for O(log N) async-signal-safe binary search (zero locks, zero malloc). */
struct eat_fwd_entry { const char *dll, *name, *fwd; };
struct eat_ord_fwd_entry { const char *dll; WORD ord; const char *fwd; };
static const eat_fwd_entry eat_fwd_named[] = {
#define TT_EAT_FWD_NAMED
#include "eat_forwarders.inc"
#undef TT_EAT_FWD_NAMED
};
static const eat_ord_fwd_entry eat_fwd_ord[] = {
#define TT_EAT_FWD_ORD
#include "eat_forwarders.inc"
#undef TT_EAT_FWD_ORD
};
static const char *export_ord_forwarder(const char *lname, WORD ord)
{
    size_t lo = 0, hi = sizeof eat_fwd_ord / sizeof *eat_fwd_ord;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(eat_fwd_ord[mid].dll, lname);
        if (!c) c = (int)eat_fwd_ord[mid].ord - (int)ord;
        if (!c) return eat_fwd_ord[mid].fwd;
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return nullptr;
}
template <class F>
static void for_each_ord_forwarder(const char *lname, F &&fn)
{
    size_t lo = 0, hi = sizeof eat_fwd_ord / sizeof *eat_fwd_ord;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(eat_fwd_ord[mid].dll, lname) < 0) lo = mid + 1; else hi = mid;
    }
    for (size_t i = lo; i < sizeof eat_fwd_ord / sizeof *eat_fwd_ord && !strcmp(eat_fwd_ord[i].dll, lname); i++)
        fn(eat_fwd_ord[i].ord, eat_fwd_ord[i].fwd);
}
/* the forwarders of the named table: what a DLL only forwards needs no entry in its export tables */
struct eat_fwd_range { size_t lo, hi; };
static eat_fwd_range eat_fwd_of(const char *lname)
{
    size_t lo = 0, hi = sizeof eat_fwd_named / sizeof *eat_fwd_named;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        if (strcmp(eat_fwd_named[mid].dll, lname) < 0) lo = mid + 1; else hi = mid;
    }
    for (hi = lo; hi < sizeof eat_fwd_named / sizeof *eat_fwd_named && !strcmp(eat_fwd_named[hi].dll, lname);) hi++;
    return { lo, hi };
}
static const struct { const char *sym, *fwd; } user32_fwds[] = {
    { "DefWindowProcA", "NTDLL.NtdllDefWindowProc_A" },
    { "DefWindowProcW", "NTDLL.NtdllDefWindowProc_W" },
    { "DefDlgProcA",    "NTDLL.NtdllDialogWndProc_A" },
    { "DefDlgProcW",    "NTDLL.NtdllDialogWndProc_W" },
};
/* own: eat_fwd_of(lname), for who asks for every name of a DLL */
static const char *export_forwarder(const char *lname, const char *name, char *buf, size_t bufsz, const eat_fwd_range *own)
{
    if (!strcmp(lname, "user32")) {
        /* Real Windows user32 -> NTDLL default window/dialog proc forwarders: keeps
         * GetProcAddress(user32, "DefWindowProc*") == GetProcAddress(ntdll, "NtdllDefWindowProc_*").
         * (x86: the file's; the loaded module's are replaced by the address, user32_unforward) */
        for (const auto &e : user32_fwds) if (tt_str_is(name, e.sym)) return e.fwd;
    } else if (!strcmp(lname, "shlwapi")) {
        if (!strcmp(name, "DelayLoadFailureHook")) return "KERNEL32.DelayLoadFailureHook";
        if (!strcmp(name, "_SHGetInstanceExplorer")) return "SHCORE.GetProcessReference";
        if (!strcmp(name, "wvsprintfWrapW")) return "USER32.wvsprintfW";
        if (shlwapi_fwd_shcore_name(name)) return join_str(buf, bufsz, "SHCORE.", name);
    } else if (!strcmp(lname, "shell32")) {
        if (!strcmp(name, "SHGetInstanceExplorer")) return "SHCORE.GetProcessReference";
        if (!strcmp(name, "SHSetInstanceExplorer")) return "SHCORE.SetProcessReference";
        if (shcore_shell32_name(name)) return join_str(buf, bufsz, "SHCORE.", name);
    } else if (!strcmp(lname, "icmp")) {
        return join_str(buf, bufsz, "IPHLPAPI.", name);
    } else if (!strcmp(lname, "imagehlp")) {
        tt_export_table *const *tabs = nullptr;
        size_t ntabs = 0;
        if (tt_loader_dll_tables_try("imagehlp", &tabs, &ntabs)) {
            for (size_t k = 0; k < ntabs; k++)
                for (size_t i = 0; i < tabs[k]->count; i++)
                    if (tabs[k]->exports[i].name && !strcmp(tabs[k]->exports[i].name, name) && tabs[k]->exports[i].fn)
                        return nullptr;
        } else {
            for (tt_export_table *t = export_tables; t; t = t->next) {
                if (!tt_str_is(t->dll, "imagehlp")) continue;
                for (size_t i = 0; i < t->count; i++)
                    if (t->exports[i].name && !strcmp(t->exports[i].name, name) && t->exports[i].fn)
                        return nullptr;
            }
        }
        return join_str(buf, bufsz, "DBGHELP.", name);
    }
    size_t lo = own ? own->lo : 0, hi = own ? own->hi : sizeof eat_fwd_named / sizeof *eat_fwd_named;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = own ? 0 : strcmp(eat_fwd_named[mid].dll, lname);
        if (!c) c = strcmp(eat_fwd_named[mid].name, name);
        if (!c) {
            const char *f = eat_fwd_named[mid].fwd;
            size_t fl = strlen(f);
            return (fl && f[fl - 1] == '.') ? join_str(buf, bufsz, f, name) : f;
        }
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return nullptr;
}
/* Real Windows ordinal mappings (src/ordinals.inc) kept local to loader.cpp so lazy_dir_measure and
 * lazy_dir_fill can assign exact Windows ordinals async-signal-safely (zero locks, zero malloc). */
static constexpr struct { const char *dll; WORD ordinal; const char *name; } eat_ordinals[] = {
#include "ordinals.inc"
};
/* Compile-time sorted run index over eat_ordinals[] (ordinals.inc groups each DLL contiguously,
 * though not all DLLs are lexicographically sorted): O(log D) lookup, 0 static ctors, async-signal-safe. */
struct eat_ord_range { const char *dll; size_t lo, hi; };
static constexpr auto make_eat_ord_index()
{
    constexpr size_t N = sizeof eat_ordinals / sizeof *eat_ordinals;
    constexpr size_t MAX_DLLS = 128;
    struct { eat_ord_range r[MAX_DLLS]; size_t n; bool overflow; } idx = {};
    auto str_eq = [](const char *a, const char *b) constexpr -> bool {
        while (*a && *a == *b) { a++; b++; }
        return *a == *b;
    };
    auto str_lt = [](const char *a, const char *b) constexpr -> bool {
        while (*a && *a == *b) { a++; b++; }
        return (unsigned char)*a < (unsigned char)*b;
    };
    for (size_t i = 0; i < N;) {
        size_t j = i + 1;
        while (j < N && str_eq(eat_ordinals[j].dll, eat_ordinals[i].dll)) j++;
        if (idx.n < MAX_DLLS) idx.r[idx.n++] = { eat_ordinals[i].dll, i, j };
        else idx.overflow = true;
        i = j;
    }
    for (size_t i = 1; i < idx.n; i++) {
        eat_ord_range cur = idx.r[i];
        size_t j = i;
        while (j > 0 && str_lt(cur.dll, idx.r[j - 1].dll)) { idx.r[j] = idx.r[j - 1]; j--; }
        idx.r[j] = cur;
    }
    return idx;
}
static constexpr auto eat_ord_index = make_eat_ord_index();
static constexpr bool eat_ord_index_valid()
{
    if (eat_ord_index.overflow) return false;
    for (size_t i = 1; i < eat_ord_index.n; i++) {
        const char *a = eat_ord_index.r[i - 1].dll, *b = eat_ord_index.r[i].dll;
        while (*a && *a == *b) { a++; b++; }
        if ((unsigned char)*a >= (unsigned char)*b) return false;
    }
    return true;
}
static_assert(eat_ord_index_valid(), "ordinals.inc must group each DLL contiguously (<128 DLLs)");
static inline const eat_ord_range *eat_ord_find(const char *dll)
{
    size_t lo = 0, hi = eat_ord_index.n;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2;
        int c = strcmp(eat_ord_index.r[mid].dll, dll);
        if (!c) return &eat_ord_index.r[mid];
        if (c < 0) lo = mid + 1; else hi = mid;
    }
    return nullptr;
}
/* Build/refresh BuiltinExportIdx from non-signal contexts (cold prefix install, layout_with_rsrc,
 * --check-exports) so collect_builtin_exports/scan_table_only hit O(1) table lookup instead of
 * scanning all ~1,100 export tables — including right after tt_win32u_init() invalidates it. */
static inline void warm_builtin_export_index(void)
{
    tt_export_table *const *tabs = nullptr;
    size_t ntabs = 0;
    if (!tt_loader_dll_tables_try("ntdll", &tabs, &ntabs))
        (void)tt_loader_own_export_blocked("ntdll", "NtClose");
}
static bool parse_ordinal_name(const char *s, WORD *out)
{
    if (!s || s[0] != '#' || s[1] < '1' || s[1] > '9') return false;
    uint32_t v = 0;
    for (const char *p = s + 1; *p; p++) {
        if (*p < '0' || *p > '9') return false;
        v = v * 10u + (uint32_t)(*p - '0');
        if (v > 65535u) return false;
    }
    *out = (WORD)v;
    return true;
}
struct eat_ord_entry {
    WORD ordinal;       /* 1-based Windows ordinal from an explicit "#N" TT_EXPORTS entry */
    int32_t alias_of;   /* index in ex[0..n_names-1] if aliasing a named export, else -1 */
    void *fn;
};
struct builtin_eat_plan {
    uint8_t *mem;
    size_t scratch;
    const tt_export **ex;     /* [0..n_names-1], sorted alphabetically by name, deduplicated */
    uint32_t *slot;           /* [0..n_names-1], 0-based slot in AddressOfFunctions[] (Base = 1) */
    size_t n_names;
    eat_ord_entry *ord_ex;    /* [0..n_ord_ex-1], sorted by ordinal, deduplicated */
    size_t n_ord_ex;
    size_t n_ord_unique;      /* count of ord_ex entries with alias_of < 0 (need own thunk/table slot) */
    uint32_t num_funcs;       /* ed->NumberOfFunctions */
    const char **fwd_to;      /* [0..n_names-1], export_forwarder's answer; "": one it puts together, ask it again */
    size_t strings;           /* bytes of all names, the DLL's too, and forwarders */
    const std::remove_extent_t<decltype(eat_ordinals)> *own, *own_end;   /* from the first to behind the last ordinal of this DLL */
    uint32_t *by_fn;          /* zeroed, by_fn_size (a power of 2) > n_names slots: lazy_dir_fill's ex index + 1 by function */
    uint32_t by_fn_size;
    eat_fwd_range fwd;        /* the DLL's entries in eat_fwd_named */
    const char *forwarder(const char *lname, size_t i, char *buf, size_t bufsz) const   /* of ex[i], or null */
    {
        return fwd_to[i] && !*fwd_to[i] ? export_forwarder(lname, ex[i]->name, buf, bufsz, &fwd) : fwd_to[i];
    }
};
/* Build-time sorted/filtered export tables for the 6 base/core DLLs (ntdll, kernelbase, kernel32, win32u,
 * user32, gdi32), patched read-only into section "tt_base_eat" by gen/gen_base_eat.py. All code/data
 * pointers are 32-bit offsets from __executable_start (PIE-safe, zero relocations, async-signal-safe). */
enum : uint32_t {
    BASE_EAT_MAGIC        = 0x54414542u,   /* "BEAT" */
    BASE_EAT_VERSION      = 1u,
    BASE_EAT_NDLLS        = 6u,
    BASE_EAT_DYN_DATA     = 0xFFFFFFFEu,   /* runtime-mapped (< 2 GiB) data export resolved via tt_builtin_lookup */
    BASE_EAT_NO_FN        = 0xFFFFFFFFu,
    BASE_EAT_CAP          = 896u * 1024u,
    BASE_EAT_F_TABLE_DATA = 1u,            /* host-backed DATA export stored in .data table (dereferenced by find_export) */
};
static constexpr const char *const base_eat_dlls[BASE_EAT_NDLLS] = {
    "ntdll", "kernelbase", "kernel32", "win32u", "user32", "gdi32"
};
struct base_eat_named {
    uint32_t name_off;
    uint32_t fn_off;          /* offset from __executable_start, or BASE_EAT_NO_FN for forwarder */
    uint32_t slot;            /* 0-based slot in AddressOfFunctions[] (Windows ordinal - 1) */
    uint32_t fwd_off;         /* offset into blob string pool, or 0 */
    uint32_t same_fn_slot;    /* slot of earlier alias (ntdll Zw->Nt, gdi32 same-fn), or UINT32_MAX */
    uint32_t rva[2];          /* exact EAT RVA: [0] stubs=false, [1] stubs=true (0 for forwarders) */
    uint32_t flags;           /* BASE_EAT_F_* */
};
struct base_eat_ord {
    uint32_t ordinal;
    int32_t  alias_of;
    uint32_t fn_off;
};
struct base_eat_alias {
    uint32_t dst_slot;
    uint32_t src_slot;
};
struct base_eat_tbl {
    uint32_t idx;
    uint32_t fn_off;
};
struct base_eat_dll {
    uint32_t named_off, n_names;
    uint32_t ord_off, n_ord_ex, n_ord_unique;
    uint32_t sec_ord_off, n_sec_ord;       /* secondary ordinals.inc aliases (dst_slot <- src_slot) */
    uint32_t tbl_off, n_tbl;               /* non-zero .data table entries for active mode (x64 stubs=1, i386 stubs=0) */
    uint32_t num_funcs, strings;
    uint32_t dir_span, thunk_span, pdata_span, table_span, reloc_span;   /* for gdi32's lazy_dir_measure */
    uint32_t dir_rva[2], data_rva[2], table_rva[2];                      /* layout verification guards */
    uint32_t pdata_or_reloc[2], lazy_sum[2];
};
struct base_eat_hdr {
    uint32_t magic, version, total_size, arch_bits;
    base_eat_dll dlls[BASE_EAT_NDLLS];
};
/* Emitted via asm so GCC never constant-folds reads from the zero placeholder before gen/gen_base_eat.py patches it. */
__asm__(".pushsection tt_base_eat,\"aR\",@progbits\n"
        ".balign 8\n"
        ".globl tt_base_eat_blob\n"
        ".hidden tt_base_eat_blob\n"
        "tt_base_eat_blob:\n"
        ".zero 917504\n"
        ".size tt_base_eat_blob, .-tt_base_eat_blob\n"
        ".popsection\n");
extern "C" const uint8_t tt_base_eat_blob[];
static_assert(BASE_EAT_CAP == 917504u, "BASE_EAT_CAP matches .zero in tt_base_eat");
static int base_eat_index(const char *lname)
{
    for (int i = 0; i < (int)BASE_EAT_NDLLS; i++)
        if (!strcmp(lname, base_eat_dlls[i])) return i;
    return -1;
}
static inline const base_eat_hdr *base_eat_header(void)
{
    const base_eat_hdr *h = (const base_eat_hdr *)(const void *)tt_base_eat_blob;
    if (__builtin_expect(h->magic == BASE_EAT_MAGIC && h->version == BASE_EAT_VERSION &&
                         h->arch_bits == (TT_64 ? 64u : 32u), 1))
        return h;
    return nullptr;
}
static inline const base_eat_dll *base_eat_find(const char *lname)
{
    const base_eat_hdr *h = base_eat_header();
    if (!h) return nullptr;
    int idx = base_eat_index(lname);
    return idx >= 0 && h->dlls[idx].n_names ? &h->dlls[idx] : nullptr;
}
static inline const char *base_eat_str(uint32_t off) { return (const char *)(tt_base_eat_blob + off); }
static inline void *base_eat_fn(uint32_t off) { return off >= BASE_EAT_DYN_DATA ? nullptr : (void *)(__executable_start + off); }
static void base_eat_dump(const char *out_path);
#ifdef __x86_64__
static void core_dlls_dump(const char *out_dir);
#endif
static bool base_eat_verify(const char *lname);
/* Collect, sort, deduplicate, and assign real Windows ordinal slots for builtin `lname` into a single
 * mmap'd scratch buffer (`plan.mem`, `plan.scratch`). Async-signal-safe (mmap only, no malloc/STL/locks).
 * Caller munmaps `plan.mem` of size `plan.scratch` on return true. */
static bool collect_builtin_exports(const char *lname, builtin_eat_plan &plan)
{
    plan = {};
    bool base = is_base_dll(lname);
    if (!base && is_apiset_name(lname)) return false;
    plan.fwd = eat_fwd_of(lname);
    bool is_ntdll = !strcmp(lname, "ntdll"), is_ucrt = !strcmp(lname, "ucrtbase");
    const char *ord_table = eat_dll_stem(lname);
    const bool is_cc5 = !strcmp(lname, "comctl32");
    size_t cap = 0, syn_cap = 0, syn_bytes = 0, ord_cap = 0, fwd_cap = plan.fwd.hi - plan.fwd.lo;
    auto count_one = [&](tt_export_table *t) {
        cap += t->count;
        for (size_t i = 0; (is_ntdll || is_ucrt) && i < t->count; i++) {
            const char *nm = t->exports[i].name;
            if (is_ucrt || ntdll_has_zw_alias(nm)) {   /* (tt_crt_o_fn searches a list: once per name is enough) */
                syn_cap++;
                syn_bytes += strlen(nm) + 4;
            }
        }
    };
    auto count_source = [&](const char *table_dll, bool (*)(const char *)) {   /* at most: which names are kept is seen below */
        tt_export_table *const *tabs = nullptr;
        size_t ntabs = 0;
        if (tt_loader_dll_tables_try(table_dll, &tabs, &ntabs)) {
            for (size_t k = 0; k < ntabs; k++) count_one(tabs[k]);
            return;
        }
        for (tt_export_table *t = export_tables; t; t = t->next) {
            if (!tt_str_is(t->dll, table_dll)) continue;
            count_one(t);
        }
    };
    if (base) {
        visit_base_sources(lname, count_source);
        if (is_ntdll) count_source("msvcrt", tt_loader::ntdll_crt_name);
    } else {
        visit_nonbase_sources(lname, count_source);
    }
    {
        tt_export_table *const *tabs = nullptr;
        size_t ntabs = 0;
        if (tt_loader_dll_tables_try(ord_table, &tabs, &ntabs)) {
            for (size_t k = 0; k < ntabs; k++)
                for (size_t i = 0; i < tabs[k]->count; i++)
                    if (tabs[k]->exports[i].name && tabs[k]->exports[i].name[0] == '#') ord_cap++;
        } else {
            for (tt_export_table *t = export_tables; t; t = t->next) {
                if (!tt_str_is(t->dll, ord_table)) continue;
                for (size_t i = 0; i < t->count; i++)
                    if (t->exports[i].name && t->exports[i].name[0] == '#') ord_cap++;
            }
        }
    }
    bool has_ord_fwd = false;
    for_each_ord_forwarder(lname, [&](WORD, const char *) { has_ord_fwd = true; });
    size_t total_cap = cap + syn_cap + fwd_cap;
    if (!total_cap && !ord_cap && !has_ord_fwd) return false;
    auto align8 = [](size_t v) -> size_t { return (v + 7u) & ~(size_t)7u; };
    size_t off_pos = align8(total_cap * sizeof(void *));
    size_t off_slot = align8(off_pos + total_cap * sizeof(dir_item));
    size_t off_fwd = align8(off_slot + total_cap * sizeof(uint32_t));
    size_t off_ord = align8(off_fwd + total_cap * sizeof(char *));
    size_t off_syn_ex = align8(off_ord + ord_cap * sizeof(eat_ord_entry));
    size_t off_syn_str = off_syn_ex + (syn_cap + fwd_cap) * sizeof(tt_export);
    size_t off_by_fn = align8(off_syn_str + syn_bytes);
    size_t scratch = (off_by_fn + (16 + 4 * total_cap) * sizeof(uint32_t) + 0xFFF) & ~(size_t)0xFFF;
    uint8_t *mem = scratch_map(scratch);
    if (!mem) return false;
    dir_scratch sc = { (const tt_export **)mem, 0, total_cap };
    dir_item *item = (dir_item *)(mem + off_pos);
    uint32_t *slot = (uint32_t *)(mem + off_slot);
    eat_ord_entry *ord_ex = (eat_ord_entry *)(mem + off_ord);
    tt_export *syn_ex = (tt_export *)(mem + off_syn_ex);
    char *syn_str = (char *)(mem + off_syn_str);
    size_t si = 0, so = 0;
    if (base) {
        visit_base_sources(lname, [&](const char *table_dll, bool (*keep)(const char *)) {
            scan_table_only(lname, table_dll, sc, keep);
        });
    } else {
        visit_nonbase_sources(lname, [&](const char *table_dll, bool (*keep)(const char *)) {
            scan_table_only(lname, table_dll, sc, keep);
        });
    }
    /* A second name for what the tables hold: ntdll's Zw* for every Nt* export (except NtCurrentTeb / NtGetTickCount),
     * matching builtin_lookup_uncached, and ucrtbase's _o_*; explicit entries have a lower pos and win deduplication */
    for (size_t i = 0; is_ucrt && i < sc.n && si < syn_cap; i++) {   /* first the bodies for an "_o_" name alone: the stub keeps its first one */
        const tt_export *e = sc.ex[i];
        void *fn = strncmp(e->name, "_o_", 3) || !e->fn ? nullptr : tt_crt_o_fn(e->name + 3, e->fn);
        if (!fn) continue;
        syn_ex[si] = (tt_export){ e->name, fn };
        sc.ex[i] = &syn_ex[si++];
    }
    for (size_t i = 0, n_own = is_ntdll || is_ucrt ? sc.n : 0; i < n_own; i++) {
        const tt_export *e = sc.ex[i];
        void *fn = e->fn;
        if (is_ucrt ? !(fn = tt_crt_o_fn(e->name, fn)) : !ntdll_has_zw_alias(e->name)) continue;
        if (!e->fn) fn = nullptr;   /* a name this DLL does not have */
        const char *rest = is_ntdll ? e->name + 2 : e->name;
        size_t l = strlen(rest) + 1, pre = is_ntdll ? 2 : 3;
        if (si >= syn_cap || so + pre + l > syn_bytes || sc.n >= sc.cap) break;
        char *nm = syn_str + so;
        memcpy(nm, is_ntdll ? "Zw" : "_o_", pre);
        memcpy(nm + pre, rest, l);
        so += pre + l;
        syn_ex[si] = (tt_export){ nm, fn };
        sc.ex[sc.n++] = &syn_ex[si++];
    }
    if (is_ntdll) scan_table_only(lname, "msvcrt", sc, tt_loader::ntdll_crt_name);
    for (size_t f = plan.fwd.lo; f < plan.fwd.hi && si < syn_cap + fwd_cap && sc.n < sc.cap; f++) {
        syn_ex[si] = (tt_export){ eat_fwd_named[f].name, (void *)eat_fwd_named };   /* the function is never used: export_forwarder names the target */
        sc.ex[sc.n++] = &syn_ex[si++];
    }
    for (size_t i = 0; i < sc.n; i++) item[i] = { dir_key(sc.ex[i]->name), sc.ex[i], i };
    std::sort(item, item + sc.n, dir_before);   /* (in place: no allocation) */
    size_t n = 0;   /* one entry per name: the first (nullptr own-table tombstone suppresses fallback tables) */
    for (size_t i = 0; i < sc.n; i++) {
        if (i && item[i].key == item[i - 1].key && !strcmp(item[i].e->name, item[i - 1].e->name)) continue;
        if (item[i].e->fn) sc.ex[n++] = item[i].e;
    }
    /* Collect explicit "#N" exports (code or data) from lname's own table (matching builtin_lookup_scan). */
    size_t no = 0;
    auto collect_ords = [&](tt_export_table *t) {
        for (size_t i = 0; i < t->count && no < ord_cap; i++) {
            const tt_export *e = &t->exports[i];
            WORD ord = 0;
            if (!e->name || !parse_ordinal_name(e->name, &ord) || !e->fn) continue;
            if (is_cc5 && comctl32_v6_only_ord(ord)) continue;
            if (export_ord_forwarder(lname, ord)) continue;
            bool dup = false;
            for (size_t k = 0; k < no; k++) if (ord_ex[k].ordinal == ord) { dup = true; break; }
            if (!dup) ord_ex[no++] = { ord, -1, e->fn };
        }
    };
    {
        tt_export_table *const *tabs = nullptr;
        size_t ntabs = 0;
        if (tt_loader_dll_tables_try(ord_table, &tabs, &ntabs)) {
            for (size_t k = 0; k < ntabs; k++) collect_ords(tabs[k]);
        } else {
            for (tt_export_table *t = export_tables; t; t = t->next) {
                if (!tt_str_is(t->dll, ord_table)) continue;
                collect_ords(t);
            }
        }
    }
    for (size_t i = 1; i < no; i++) {
        eat_ord_entry cur = ord_ex[i];
        size_t j = i;
        while (j > 0 && ord_ex[j - 1].ordinal > cur.ordinal) { ord_ex[j] = ord_ex[j - 1]; j--; }
        ord_ex[j] = cur;
    }
    if (!n && !no && !has_ord_fwd) { scratch_unmap(mem, scratch); return false; }

    /* Assign exact 1-based Windows ordinal slots (ed->Base = 1): pinned exports from src/ordinals.inc and
     * explicit "#N" entries get funcs[win_ord - 1]; unpinned named exports are placed sequentially starting
     * at max_pinned so they never collide with reserved/unimplemented Windows ordinal holes. */
    for (size_t i = 0; i < n; i++) slot[i] = UINT32_MAX;
    auto find_named = [&](const char *nm) -> int32_t {
        size_t lo = 0, hi = n;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            int c = strcmp(sc.ex[mid]->name, nm);
            if (!c) return (int32_t)mid;
            if (c < 0) lo = mid + 1; else hi = mid;
        }
        return -1;
    };
    uint32_t max_pinned = 0;
    const auto *own = std::end(eat_ordinals), *own_end = own;   /* from the first to behind the last ordinal of this DLL */
    if (const eat_ord_range *orng = eat_ord_find(ord_table)) {
        own = eat_ordinals + orng->lo;
        own_end = eat_ordinals + orng->hi;
        for (const auto *p = own; p != own_end; p++) {
            const auto &o = *p;
            if (is_cc5 && comctl32_v6_only_ord(o.ordinal)) continue;
            if (o.ordinal > max_pinned) max_pinned = o.ordinal;
            int32_t idx = find_named(o.name);
            if (idx >= 0 && slot[idx] == UINT32_MAX) slot[idx] = (uint32_t)(o.ordinal - 1);
        }
    }
    for_each_ord_forwarder(lname, [&](WORD ord, const char *) {
        if (ord > max_pinned) max_pinned = ord;
    });
    size_t n_ord_unique = 0;
    for (size_t k = 0; k < no; k++) {
        WORD ord = ord_ex[k].ordinal;
        if (ord > max_pinned) max_pinned = ord;
        int32_t match = -1;
        for (size_t j = 0; j < n; j++) {
            if (slot[j] == (uint32_t)(ord - 1)) { match = (int32_t)j; break; }
        }
        if (match < 0) {
            for (const auto *p = own; p != own_end; p++) {
                const auto &o = *p;
                if (o.ordinal == ord && !strcmp(o.dll, ord_table)) {
                    int32_t idx = find_named(o.name);
                    if (idx >= 0 && sc.ex[idx]->fn == ord_ex[k].fn) match = idx;
                    break;
                }
            }
        }
        if (match < 0) {
            for (size_t j = 0; j < n; j++) {
                if (sc.ex[j]->fn == ord_ex[k].fn) {
                    match = (int32_t)j;
                    break;
                }
            }
        }
        ord_ex[k].alias_of = match;
        if (match >= 0) {
            if (slot[match] == UINT32_MAX) {
                bool taken = false;
                for (size_t j = 0; j < n; j++) if (slot[j] == (uint32_t)(ord - 1)) { taken = true; break; }
                if (!taken) slot[match] = (uint32_t)(ord - 1);
            }
        } else {
            n_ord_unique++;
        }
    }
    uint32_t next_slot = max_pinned;
    for (size_t i = 0; i < n; i++) {
        if (slot[i] == UINT32_MAX) slot[i] = next_slot++;
    }
    plan.mem = mem;
    plan.scratch = scratch;
    plan.ex = sc.ex;
    plan.slot = slot;
    plan.n_names = n;
    plan.ord_ex = ord_ex;
    plan.n_ord_ex = no;
    plan.n_ord_unique = n_ord_unique;
    plan.num_funcs = next_slot;
    plan.own = own;
    plan.own_end = own_end;
    plan.fwd_to = (const char **)(mem + off_fwd);
    plan.strings = strlen(ord_table) + (lname_has_ext(ord_table) ? 1u : 5u);
    char fbuf[160];
    bool own_fwds = false;   /* export_forwarder has rules of its own for these */
    for (const char *d : { "user32", "shlwapi", "shell32", "icmp", "imagehlp" }) own_fwds |= !strcmp(lname, d);
    size_t f = plan.fwd.lo;
    for (size_t i = 0; i < n; i++) {
        plan.strings += strlen(sc.ex[i]->name) + 1;
        const char *fwd = nullptr;
        if (own_fwds) {
            fwd = export_forwarder(lname, sc.ex[i]->name, fbuf, sizeof fbuf, &plan.fwd);
        } else {   /* only the table's, sorted like ex: one step on for each name */
            int c = -1;
            while (f < plan.fwd.hi && (c = strcmp(eat_fwd_named[f].name, sc.ex[i]->name)) < 0) f++;
            if (f < plan.fwd.hi && !c) fwd = export_forwarder(lname, sc.ex[i]->name, fbuf, sizeof fbuf, &plan.fwd);
        }
        if (!fwd) continue;
        plan.strings += strlen(fwd) + 1;
        plan.fwd_to[i] = fwd == fbuf ? "" : fwd;
    }
    for_each_ord_forwarder(lname, [&](WORD, const char *fwd) { plan.strings += strlen(fwd) + 1; });
    plan.by_fn = (uint32_t *)(mem + off_by_fn);
    plan.by_fn_size = 16;
    while (plan.by_fn_size < 2 * n) plan.by_fn_size *= 2;
    return true;
}
/* A base DLL's plan from builtin_module (sizes and CheckSum) for lazy_dir_build (stored in d.plan): a program's start
 * needs both. Only until the program runs: it sees the same memory as without them. */
static bool lazy_dir_plans_on = true;
/* test hook TITANIA_TEST_DIR_RACE=<a base DLL>, in a process that CreateProcess started: the directory is built by another
 * thread than the one that loaded the DLL (the broker, for another process), which has the plan when tt_lazy_dir_plans_end
 * comes. Copied before the other constructors: no getenv in a fault handler */
static char dir_race[16];
static int dir_race_tid, dir_race_step;   /* step: 1 a builder has the plan, 2 tt_lazy_dir_plans_end is through */
__attribute__((constructor(101))) static void dir_race_read(void)
{
    const char *e = getenv("TITANIA_TEST_HOOKS") && getenv("TITANIA_SPAWN_FD") ? getenv("TITANIA_TEST_DIR_RACE") : nullptr;
    if (e) snprintf(dir_race, sizeof dir_race, "%s", e);
}
static void dir_race_wait(int step, int ms) { while (__atomic_load_n(&dir_race_step, __ATOMIC_ACQUIRE) < step && ms-- > 0) usleep(1000); }
void tt_lazy_dir_plans_end(void)   /* the main thread, its program loaded and nothing of it run yet */
{
    lazy_dir_plans_on = false;
    if (__builtin_expect(dir_race[0], 0))
        for (int i = 0; i < lazy_dir_count; i++)
            if (!strcmp(lazy_dir_at(i).lname, dir_race) && __atomic_load_n(&lazy_dir_at(i).state, __ATOMIC_ACQUIRE) != 2) dir_race_wait(1, 3000);
    for (int i = 0; i < lazy_dir_count; i++) {
        builtin_eat_plan *p = __atomic_load_n(&lazy_dir_at(i).plan, __ATOMIC_ACQUIRE);
        if (p)
            if (uint8_t *mem = __atomic_exchange_n(&p->mem, nullptr, __ATOMIC_ACQ_REL)) scratch_unmap(mem, p->scratch);   /* else its builder's */
    }
    if (__builtin_expect(dir_race[0], 0)) __atomic_store_n(&dir_race_step, 2, __ATOMIC_RELEASE);
}
/* `titania --check-exports`: GetProcAddress finds nothing at all in this builtin.
 * Also drives build-time tt_base_eat generation (TITANIA_GEN_BASE_EAT) and parity verification. */
bool tt_builtin_exports_nothing(const char *lname)
{
    if (const char *dump = getenv("TITANIA_GEN_BASE_EAT"))
        base_eat_dump(dump);   /* writes blob and _exit(0) */
#ifdef __x86_64__
    if (const char *wdir = getenv("TITANIA_GEN_CORE_DLLS"))
        core_dlls_dump(wdir);   /* writes x86_64-windows/{ntdll,kernel32,kernelbase}.dll and _exit(0) */
#endif
    if (base_eat_index(lname) >= 0 && !base_eat_verify(lname))
        return true;   /* fails --check-exports */
    warm_builtin_export_index();
    builtin_eat_plan plan;
    if (!collect_builtin_exports(lname, plan)) return true;
    scratch_unmap(plan.mem, plan.scratch);
    return false;
}
/* TT_IMAGE_PROCS of builtin lname: f(k, fn) for each, k counting up (the order is fixed once the constructors ran).
 * Their thunks are the last image_proc_count slots of the thunk span, behind every export's, with no directory
 * entry. Async-signal-safe. */
template <class F>
static size_t image_procs_visit(const char *lname, F &&f)
{
    const char *dll = eat_dll_stem(lname);
    size_t k = 0;
    for (tt_image_proc_table *t = image_proc_tables; t; t = t->next) {
        if (strcmp(t->dll, dll)) continue;
        for (size_t i = 0; i < t->count; i++) f(k++, t->fn[i]);
    }
    return k;
}
static size_t image_proc_count(const char *lname) { return image_procs_visit(lname, [](size_t, void *) {}); }
/* Measure compact page-aligned section spans for a non-base builtin DLL. Returns false if it has no
 * exportable code symbols (stays header-only, 4 KiB).
 * keep: gets the collected exports, for lazy_dir_fill; the caller unmaps them. */
static bool lazy_dir_measure(const char *lname, uint32_t *dir_span, uint32_t *thunk_span,
                             uint32_t *pdata_span, uint32_t *table_span, uint32_t *reloc_span, builtin_eat_plan *keep,
                             bool skip_pre = false)
{
    if (!skip_pre) {
        if (const base_eat_dll *pre = base_eat_find(lname)) {
            if (pre->dir_span) {
                *dir_span = pre->dir_span;
                *thunk_span = pre->thunk_span;
                *pdata_span = pre->pdata_span;
                *table_span = pre->table_span;
                *reloc_span = pre->reloc_span;
                return true;
            }
        }
    }
    builtin_eat_plan plan;
    if (!collect_builtin_exports(lname, plan)) return false;
    size_t n = plan.n_names, n_procs = image_proc_count(lname);
    size_t n_thunks = n + plan.n_ord_unique + n_procs;
    uint32_t num_funcs = plan.num_funcs;
    const size_t strings = plan.strings;
    size_t non_fwd = n_procs;
    for (size_t k = 0; k < plan.n_ord_ex; k++)
        if (plan.ord_ex[k].alias_of < 0 && is_code(plan.ord_ex[k].fn)) non_fwd++;
    for (size_t i = 0; i < n; i++) if (!plan.fwd_to[i] && is_code(plan.ex[i]->fn)) non_fwd++;
    if (keep) *keep = plan;
    else scratch_unmap(plan.mem, plan.scratch);
    constexpr size_t PTR = sizeof(void *);
    const size_t imp_res = !strcmp(lname, "shell32") ? SH_IMP_RESERVE : EMPTY_IMP_RESERVE;
    size_t dir_bytes = sizeof(IMAGE_EXPORT_DIRECTORY) + 4u * (size_t)num_funcs + 6u * n + strings + RDATA_TAIL + imp_res;
    uint32_t ds = (uint32_t)((dir_bytes + 0xFFFu) & ~(size_t)0xFFFu);
#ifdef __x86_64__
    /* Reserve 2 extra 32-byte slots at thunk_end: shared in-image dispatcher (-64) and DllMain stub (-32). */
    size_t n_slots = n_thunks + 2u;
    uint32_t ts = (uint32_t)((n_slots * LAZY_THUNK + 0xFFFu) & ~(size_t)0xFFFu);
    uint32_t ps = (uint32_t)(((non_fwd + 3u) * sizeof(RUNTIME_FUNCTION) + 0xFFFu) & ~(size_t)0xFFFu);
    size_t tbl_slots = n_procs ? (ts / LAZY_THUNK) : n_thunks;
    uint32_t tbs = tbl_slots ? (uint32_t)((tbl_slots * PTR + 0xFFFu) & ~(size_t)0xFFFu) : 0x1000u;
    uint32_t rs = 0;
#else
    /* Reserve 1 extra 32-byte slot at thunk_end - LAZY_THUNK for the DllMain stub. */
    size_t n_slots = n_thunks + 1u;
    uint32_t ts = (uint32_t)((n_slots * LAZY_THUNK + 0xFFFu) & ~(size_t)0xFFFu);
    uint32_t ps = 0;
    size_t tbl_slots = n_procs ? (ts / LAZY_THUNK) : n_thunks;
    uint32_t tbs = tbl_slots ? (uint32_t)((tbl_slots * PTR + 0xFFFu) & ~(size_t)0xFFFu) : 0x1000u;
    uint32_t rs = 0;
    if (non_fwd > 0) {
        uint32_t pages = ts / 0x1000u;
        size_t rb = (size_t)pages * 12u + non_fwd * 2u + 32u;
        rs = (uint32_t)((rb + 0xFFFu) & ~(size_t)0xFFFu);
    }
#endif
    *dir_span = ds;
    *thunk_span = ts;
    *pdata_span = ps;
    *table_span = tbs;
    *reloc_span = rs;
    return true;
}
#ifdef __x86_64__
static bool relay_norelay(void *target, const char *name);
/* Exports that must preserve r10/r11, cannot dip RSP by 8 bytes, or are ultra-hot CRT / ntdll /
 * kernel32 / kernelbase synchronization & sleep paths keep direct FF 25 [rip+disp] (24-byte prologue, 32-byte slot). */
static bool thunk_needs_direct_jmp(const char *lname, void *fn, const char *en)
{
    if (relay_norelay(fn, en)) return true;
    if (lname && (tt_str_starts(lname, "ucrtbase") || tt_str_starts(lname, "msvcrt") ||
                  tt_str_is(lname, "msvcr70") || tt_str_is(lname, "msvcr71")))
        return true;
    if (en) {
        if (tt_str_is(en, "RtlCaptureContext2") ||
            tt_str_is(en, "KiUserCallbackDispatcher") ||
            tt_str_is(en, "KiRaiseUserExceptionDispatcher"))
            return true;
        if (lname && tt_str_is(lname, "ntdll") &&
            (tt_str_is(en, "RtlAcquireSRWLockExclusive") ||
             tt_str_is(en, "RtlAcquireSRWLockShared") ||
             tt_str_is(en, "RtlReleaseSRWLockExclusive") ||
             tt_str_is(en, "RtlReleaseSRWLockShared") ||
             tt_str_is(en, "RtlTryAcquireSRWLockExclusive") ||
             tt_str_is(en, "RtlTryAcquireSRWLockShared") ||
             tt_str_is(en, "RtlInitializeSRWLock") ||
             tt_str_is(en, "RtlEnterCriticalSection") ||
             tt_str_is(en, "RtlLeaveCriticalSection") ||
             tt_str_is(en, "RtlTryEnterCriticalSection")))
            return true;
        if (lname && (tt_str_is(lname, "kernel32") || tt_str_is(lname, "kernelbase")) &&
            (tt_str_is(en, "WaitForSingleObject") ||
             tt_str_is(en, "WaitForSingleObjectEx") ||
             tt_str_is(en, "WaitForMultipleObjects") ||
             tt_str_is(en, "WaitForMultipleObjectsEx") ||
             tt_str_is(en, "SetEvent") ||
             tt_str_is(en, "ResetEvent") ||
             tt_str_is(en, "ReleaseSemaphore") ||
             tt_str_is(en, "Sleep") ||
             tt_str_is(en, "SleepEx")))
            return true;
    }
    return false;
}
/* The shared thunk dispatcher (util/x64_thunk.h) at disp_rva (thunk_end - 2 * LAZY_THUNK, ahead of the DllMain stub) */
static_assert(sizeof tt::x64_thunk_disp == LAZY_THUNK && NT_BODY_JMP + 5 + sizeof tt::x64_jmp_r11 == LAZY_THUNK, "x64 export thunk and dispatcher fill a slot each");
static void build_x64_disp_stub(uint8_t out[LAZY_THUNK], uint32_t disp_rva, uint32_t thunk_rva, uint32_t table_rva)
{
    memcpy(out, tt::x64_thunk_disp, LAZY_THUNK);
    int32_t d1 = (int32_t)((int64_t)(thunk_rva + NT_BODY_JMP + 5u) - ((int64_t)disp_rva + 9));
    int32_t d2 = (int32_t)((int64_t)table_rva - ((int64_t)disp_rva + 23));
    memcpy(out + 5, &d1, 4);
    memcpy(out + 19, &d2, 4);
}
static bool decode_x64_call_thunk(const uint8_t *base, size_t size, uint32_t call_rva, int64_t *slot_out)
{
    if (call_rva > size || size - call_rva < 5 || base[call_rva] != 0xE8) return false;
    int32_t rel = 0;
    memcpy(&rel, base + call_rva + 1, 4);
    int64_t target = (int64_t)call_rva + 5 + (int64_t)rel;
    if (target < 0 || (uint64_t)target > size || size - (size_t)target < LAZY_THUNK) return false;
    return tt::x64_thunk_slot(base + target, target, (int64_t)call_rva + 5, slot_out);
}
#endif
/* The relocation directory of an image that needs no fix-up (x86-64: everything is RIP-relative and .data's pointers are
 * the loader's; an image of resources): one block for the page page_rva with two IMAGE_REL_BASED_ABSOLUTE entries, the
 * padding a linker writes. DYNAMIC_BASE without a directory says the image cannot move; on Windows every system DLL has one. */
static void no_fixups_block(uint8_t out[NO_FIXUPS_LEN], uint32_t page_rva)
{
    const uint32_t block[3] = { page_rva, NO_FIXUPS_LEN, 0 };
    memcpy(out, block, sizeof block);
}
static inline uint32_t rdata_empty_imp_rva(const builtin_layout &L)
{
    return (L.dir && !L.nt_body && !L.kb_imp_rva && !L.sh_imp_rva)
         ? (L.dir_end - RDATA_TAIL - EMPTY_IMP_RESERVE) : 0u;
}
static inline uint32_t rdata_export_end(const builtin_layout &L)
{
    if (L.kb_imp_rva) return L.kb_imp_rva;
    if (L.sh_imp_rva) return L.sh_imp_rva;
    if (L.k32_imp_rva) return L.k32_imp_rva;
    if (uint32_t imp = rdata_empty_imp_rva(L)) return imp;
    return L.dir_end - RDATA_TAIL;
}
static void lazy_dir_ensure(lazy_dir &d, bool relay);
/* Non-forwarded kernel32 -> ntdll pass-through stubs (Windows 11 26100 EAT layout): on Windows kernel32's
 * stub tail-jumps into ntdll's export (kernelbase forwards the last five there), so inline hooks on ntdll (e.g.
 * BlackDesert64 hooking ntdll!RtlPcToFileHeader) still fire when called via kernel32. Keep kernel32's non-forwarded
 * EAT intact and point these .data thunk slots at ntdll's in-image thunk (k32_tail_thunk, once k32_chain_on). */
struct k32_ntdll_tail { const char *k32, *nt; };
static constexpr k32_ntdll_tail k32_ntdll_tails[] = {
    { "RtlCaptureContext", "RtlCaptureContext" },
    { "RtlFillMemory", "RtlFillMemory" },
    { "RtlPcToFileHeader", "RtlPcToFileHeader" },
    { "RtlUnwind", "RtlUnwind" },
    { "SetLastError", "RtlSetLastWin32Error" },
    { "ExitProcess", "RtlExitUserProcess" },
    { "HeapFree", "RtlFreeHeap" },
    { "QueryPerformanceCounter", "RtlQueryPerformanceCounter" },
    { "QueryPerformanceFrequency", "RtlQueryPerformanceFrequency" },
    { "QueryUnbiasedInterruptTime", "RtlQueryUnbiasedInterruptTime" },
#ifdef __x86_64__
    { "RtlAddFunctionTable", "RtlAddFunctionTable" },
    { "RtlCompareMemory", "RtlCompareMemory" },
    { "RtlCopyMemory", "RtlCopyMemory" },
    { "RtlDeleteFunctionTable", "RtlDeleteFunctionTable" },
    { "RtlInstallFunctionTableCallback", "RtlInstallFunctionTableCallback" },
    { "RtlLookupFunctionEntry", "RtlLookupFunctionEntry" },
    { "RtlMoveMemory", "RtlMoveMemory" },
    { "RtlRaiseException", "RtlRaiseException" },
    { "RtlRestoreContext", "RtlRestoreContext" },
    { "RtlUnwindEx", "RtlUnwindEx" },
    { "RtlVirtualUnwind", "RtlVirtualUnwind" },
    { "RtlVirtualUnwind2", "RtlVirtualUnwind2" },
#endif
};
static const char *k32_ntdll_tail_target(const char *en)
{
    if (!en || !en[0] || !strchr("EHQRS", en[0])) return nullptr;
    for (const auto &e : k32_ntdll_tails) if (tt_str_is(en, e.k32)) return e.nt;
    return nullptr;
}
static const base_eat_named *base_eat_find_named(const base_eat_dll *pre, const char *name)
{
    const base_eat_named *en = (const base_eat_named *)(const void *)(tt_base_eat_blob + pre->named_off);
    int lo = 0, hi = (int)pre->n_names - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        int c = strcmp(name, base_eat_str(en[mid].name_off));
        if (!c) return &en[mid];
        if (c < 0) hi = mid - 1; else lo = mid + 1;
    }
    return nullptr;
}
/* Recover the underlying host function pointer from a .data table slot (unwrapping relay wrappers and already-chained
 * lower-DLL in-image thunks, even if the lower thunk's .text was already inline-patched). Async-signal-safe without relay. */
static const void *slot_host_fn(const void *p, bool relay)
{
    for (int hop = 0; p && hop < 4; hop++) {
        if (relay) {
            const char *dll = nullptr;
            void *real = nullptr;
            if (relay_lookup(p, &dll, &real) && real) p = real;
        }
        const void *next = nullptr;
        const uintptr_t addr = (uintptr_t)p;
        for (int i = 0, ldc = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE); i < ldc; i++) {
            lazy_dir &d = lazy_dir_at(i);
            const uintptr_t base = (uintptr_t)d.base;
            if (addr < base + d.layout.thunk_rva || addr >= base + d.layout.thunk_end) continue;
            const uintptr_t off = addr - (base + d.layout.thunk_rva);
            if (off % LAZY_THUNK) break;
            const size_t ti = off / LAZY_THUNK;
            if (ti * sizeof(void *) + sizeof(void *) <= d.layout.table_span) {
                if (__atomic_load_n(&d.state, __ATOMIC_ACQUIRE) != 2) lazy_dir_ensure(d, relay);
                next = __atomic_load_n((void *const *)(const void *)(d.table + ti * sizeof(void *)), __ATOMIC_ACQUIRE);
            }
            break;
        }
        if (!next || next == p) break;
        p = next;
    }
    return p;
}
/* Async-signal-safe: builtin DLL lname's in-image export address of nt_name (nullptr if lname is not loaded yet, e.g.
 * gen_base_eat). want: only an export thunk whose host function is want (shared with the upper DLL). */
static void *base_in_image_thunk(const char *lname, const char *nt_name, bool relay, const void *want = nullptr)
{
    lazy_dir *nt = nullptr;
    for (int i = 0, ldc = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE); i < ldc; i++)
        if (!strcmp(lazy_dir_at(i).lname, lname)) { nt = &lazy_dir_at(i); break; }
    if (!nt) return nullptr;
    auto thunk_ok = [&](uint32_t f) {
        return !want || (f >= nt->layout.thunk_rva && f < nt->layout.thunk_end && (f - nt->layout.thunk_rva) % LAZY_THUNK == 0 &&
                         (f - nt->layout.thunk_rva) / LAZY_THUNK * sizeof(void *) + sizeof(void *) <= nt->layout.table_span);
    };
    if (!relay && __atomic_load_n(&nt->state, __ATOMIC_ACQUIRE) != 2 &&
        (!dir_race[0] || strcmp(dir_race, lname))) {
        if (const base_eat_dll *pre = base_eat_find(lname)) {
            const int sidx =
#ifdef __x86_64__
                (nt->layout.stubs && is_stub_base(nt->base + nt->layout.stubs_rva)) ? 1 : 0;
#else
                0;
#endif
            if (nt->layout.dir_rva == pre->dir_rva[sidx] &&
                nt->layout.data_rva == pre->data_rva[sidx] &&
                nt->layout.table_rva == pre->table_rva[sidx]) {
                const base_eat_named *e = base_eat_find_named(pre, nt_name);
                return (e && !e->fwd_off && !(e->flags & BASE_EAT_F_TABLE_DATA) && thunk_ok(e->rva[sidx]) &&
                        (!want || base_eat_fn(e->fn_off) == want)) ? (void *)(nt->base + e->rva[sidx]) : nullptr;
            }
        }
    }
    lazy_dir_ensure(*nt, relay);
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)(nt->base + nt->layout.dir_rva);
    if (!ed->NumberOfNames) return nullptr;
    const DWORD *funcs = (const DWORD *)(const void *)(nt->base + ed->AddressOfFunctions);
    const DWORD *names = (const DWORD *)(const void *)(nt->base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(const void *)(nt->base + ed->AddressOfNameOrdinals);
    int lo = 0, hi = (int)ed->NumberOfNames - 1;
    while (lo <= hi) {
        int mid = (lo + hi) / 2;
        int c = strcmp(nt_name, (const char *)(nt->base + names[mid]));
        if (!c) {
            WORD oi = ords[mid];
            if (oi >= ed->NumberOfFunctions) return nullptr;
            DWORD f = funcs[oi];
            if (f >= nt->layout.dir_rva && f < nt->layout.dir_end) return nullptr;
            if (f >= nt->layout.table_rva && f < nt->layout.table_rva + nt->layout.table_span) return nullptr;
            if (!thunk_ok(f)) return nullptr;
            if (want) {   /* the thunk's host function (unwrapping relay wrappers and lower chains) */
                const void *t = __atomic_load_n((void *const *)(const void *)(nt->table + (f - nt->layout.thunk_rva) / LAZY_THUNK * sizeof(void *)), __ATOMIC_ACQUIRE);
                if (slot_host_fn(t, relay) != want) return nullptr;
            }
            return nt->base + f;
        }
        if (c < 0) hi = mid - 1; else lo = mid + 1;
    }
    return nullptr;
}
/* upper's .data slot of en (host function fn) once an edge in chain_pairs[] is active: the lower DLL's in-image thunk
 * so inline hooks there fire through upper's exports too. nullptr: keep fn directly. */
static void *dll_tail_thunk(const char *upper, const char *en, const void *fn, bool relay, uint32_t active)
{
    if (!strcmp(upper, "kernel32")) {
        if (const char *nt_name = k32_ntdll_tail_target(en)) return base_in_image_thunk("ntdll", nt_name, relay);
    }
    for (const auto &p : chain_pairs) {
        if ((p.trigger & active) && !strcmp(p.upper, upper)) {
            if (void *to = base_in_image_thunk(p.lower, en, relay, fn)) return to;
        }
    }
    return nullptr;
}
/* Fill .rdata export directory (at L.dir_rva), .text export thunks (at L.thunk_rva), x64 .pdata (at L.pdata_rva),
 * i386 .reloc (at L.reloc_rva), and .data function table (at L.table_rva). Any output buffer may be null (for
 * size measurement / disk checksum folding). kept: the exports collected before (the caller's).
 * Async-signal-safe (mmap only). */
static bool lazy_dir_fill(const char *lname, const builtin_layout &L, bool use_stubs, uint8_t *dir, uint8_t *thunks,
                          uint8_t *pdata, uint32_t *pdata_used, uint8_t *table, bool relay = false, uint32_t image_base = 0,
                          uint8_t *reloc = nullptr, uint32_t *reloc_used = nullptr, bool sentinel_table = false,
                          uint32_t *disk_sum = nullptr, const builtin_eat_plan *kept = nullptr, bool skip_pre = false,
                          bool wine_lower_name = false, uint32_t *eat_used = nullptr)
{
    if (pdata_used) *pdata_used = 0;
    if (reloc_used) *reloc_used = 0;
    if (disk_sum) *disk_sum = 0;
    if (eat_used) *eat_used = 0;
    const base_eat_dll *pre = (!kept && !skip_pre && (!dir_race[0] || strcmp(dir_race, lname))) ? base_eat_find(lname) : nullptr;
    builtin_eat_plan plan = {};
    if (kept) {
        plan = *kept;
        if (__builtin_expect(dir_race[0], 0) && !strcmp(lname, dir_race) && (int)gettid() != dir_race_tid) {
            int none = 0;
            __atomic_compare_exchange_n(&dir_race_step, &none, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE);
            dir_race_wait(2, 1000);
        }
    }
    else if (!pre && !collect_builtin_exports(lname, plan)) return false;
    const base_eat_named *p_named = pre ? (const base_eat_named *)(const void *)(tt_base_eat_blob + pre->named_off) : nullptr;
    const base_eat_ord *p_ord = pre ? (const base_eat_ord *)(const void *)(tt_base_eat_blob + pre->ord_off) : nullptr;
    auto ex_name = [&](size_t i) -> const char * { return pre ? base_eat_str(p_named[i].name_off) : plan.ex[i]->name; };
    auto ex_fn = [&](size_t i) -> void * {
        if (!pre) return plan.ex[i]->fn;
        return p_named[i].fn_off == BASE_EAT_DYN_DATA
            ? tt_builtin_lookup(lname, base_eat_str(p_named[i].name_off))
            : base_eat_fn(p_named[i].fn_off);
    };
    auto ex_slot = [&](size_t i) -> uint32_t { return pre ? p_named[i].slot : plan.slot[i]; };
    auto ex_has_fwd = [&](size_t i) -> bool { return pre ? (p_named[i].fwd_off != 0) : (plan.fwd_to[i] != nullptr); };
    const size_t n = pre ? (size_t)pre->n_names : plan.n_names;
    const size_t n_procs = image_proc_count(lname);
    const size_t n_ord_ex = pre ? (size_t)pre->n_ord_ex : plan.n_ord_ex;
    const size_t n_thunks = n + (pre ? (size_t)pre->n_ord_unique : plan.n_ord_unique) + n_procs;
    const uint32_t num_funcs = pre ? pre->num_funcs : plan.num_funcs;
    const size_t plan_strings = pre ? (size_t)pre->strings : plan.strings;
    const bool is_base = is_base_dll(lname);
    const bool is_ntdll = !strcmp(lname, "ntdll"), is_user32 = !strcmp(lname, "user32");
    const uint32_t active_chain = __atomic_load_n(&chain_on, __ATOMIC_ACQUIRE);
    const bool do_chain = active_chain && dll_has_chain(lname, active_chain);
    const char *dll_stem = eat_dll_stem(lname);
    char label[104];   /* the relay's "kernel32.dll!Name" */
    if (!join_str(label, sizeof label, dll_stem, lname_has_ext(dll_stem) ? "" : ".dll")) label[0] = 0;
    const uint32_t at = L.dir_rva;
    const uint32_t dir_limit = rdata_export_end(L);
    const size_t span = dir_limit - at;
#ifdef __x86_64__
    const uint32_t body_rva = L.body ? L.body_rva : 0;
#else
    (void)use_stubs; (void)pdata;
#endif
    const uint32_t ntb_rva = L.nt_body ? L.nt_body_rva : 0;
    const bool has_ext = lname_has_ext(dll_stem);
    char fbuf[160];
    auto ex_fwd = [&](size_t i) -> const char * { return pre ? (p_named[i].fwd_off ? base_eat_str(p_named[i].fwd_off) : nullptr) : plan.forwarder(lname, i, fbuf, sizeof fbuf); };
    (void)ex_has_fwd;
    constexpr size_t PTR = sizeof(void *);
    uint32_t funcs = at + sizeof(IMAGE_EXPORT_DIRECTORY);
    uint32_t names = funcs + 4u * num_funcs;
    uint32_t ords = names + 4u * (uint32_t)n;
    uint32_t str = ords + 2u * (uint32_t)n;
    /* the base DLLs' full thunk span has a table slot each, so the procedure thunks in its last slots always fit */
    static_assert(LAZY_THUNK_SPAN / LAZY_THUNK * sizeof(void *) <= LAZY_TABLE);
    bool ok = num_funcs && num_funcs <= 65536u && str - at + plan_strings <= span &&
              (n_thunks + (TT_64 ? 2u : 1u)) * LAZY_THUNK <= L.thunk_end - L.thunk_rva && n_thunks * PTR <= L.table_span &&
              (!n_procs || (L.thunk_end - L.thunk_rva) / LAZY_THUNK * PTR <= L.table_span);
    if (num_funcs && !ok) {
        char buf[256];
        size_t p = relay_append_str(buf, sizeof buf, 0, label);
        p = relay_append_str(buf, sizeof buf, p, ": export directory of ");
        p = relay_append_u64(buf, sizeof buf, p, num_funcs);
        p = relay_append_str(buf, sizeof buf, p, " funcs / ");
        p = relay_append_u64(buf, sizeof buf, p, (uint64_t)n);
        p = relay_append_str(buf, sizeof buf, p, " names does not fit its reservation");
        int fd = tt_process::tt_log_fd_cached();
        relay_write_line(fd >= 0 ? fd : 2, (uint32_t)syscall(SYS_gettid), buf, p);
    }
    size_t funcs_map_sz = ok ? (((size_t)num_funcs * 4u + 0xFFFu) & ~(size_t)0xFFFu) : 0;
    uint32_t *funcs_arr = funcs_map_sz ? (uint32_t *)scratch_map(funcs_map_sz) : nullptr;
    if (ok && !funcs_arr) ok = false;
#ifndef __x86_64__
    size_t ssn_map_sz = 0;
    int *ssn_ex_idx = nullptr;
#endif
    uint32_t sum = 0;
    if (ok) {
        size_t so = str - at, l = strlen(dll_stem);
        IMAGE_EXPORT_DIRECTORY ed_val = {};
        ed_val.Name = str; ed_val.Base = 1; ed_val.NumberOfFunctions = (DWORD)num_funcs; ed_val.NumberOfNames = (DWORD)n;
        ed_val.AddressOfFunctions = funcs; ed_val.AddressOfNames = names; ed_val.AddressOfNameOrdinals = ords;
        if (dir) memcpy(dir, &ed_val, sizeof ed_val);
        if (disk_sum) pe_sum_at(sum, at, &ed_val, sizeof ed_val);
        char dll_str[104];
        size_t dll_len = l + (has_ext ? 1u : 5u);
        if (dll_len <= sizeof dll_str) {
            memcpy(dll_str, dll_stem, l);
            if (has_ext) dll_str[l] = 0; else memcpy(dll_str + l, ".dll", 5);
            static const char *const as_windows[] = {   /* "KERNEL32.dll"; recorded on Win11 26100 (incl. comctl32 v5 & v6) */
#define TT_EAT_DIR_NAME
#include "eat_shared_names.inc"
#undef TT_EAT_DIR_NAME
            };
            if (!wine_lower_name || tt_ascii_ieq(dll_str, "kernel32.dll")) {
                for (const char *w : as_windows)
                    if (tt_ascii_ieq(w, dll_str)) { memcpy(dll_str, w, dll_len); break; }
            }
            if (dir) memcpy(dir + so, dll_str, dll_len);
            if (disk_sum) pe_sum_at(sum, at + so, dll_str, dll_len);
        }
        so += dll_len;
#ifdef __x86_64__
        const bool want_pdata = (pdata || pdata_used || disk_sum) && L.pdata_span != 0;
        uint32_t poff = 0;
        bool pdata_ok = true;
        auto pdata_add = [&](uint32_t beg, uint32_t end, uint32_t uw_rva = 0) {
            if (!want_pdata || !pdata_ok) return;
            if (poff + sizeof(RUNTIME_FUNCTION) > L.pdata_span) { pdata_ok = false; return; }
            RUNTIME_FUNCTION rf = { beg, end, uw_rva ? uw_rva : L.unwind_rva };
            if (pdata) memcpy(pdata + poff, &rf, sizeof rf);
            if (disk_sum) pe_sum_at(sum, L.pdata_rva + poff, &rf, sizeof rf);
            poff += (uint32_t)sizeof(RUNTIME_FUNCTION);
        };
        (void)image_base;
#else
        const bool want_reloc = (reloc || reloc_used || disk_sum) && L.reloc_span != 0;
        uint32_t cur_page = 0, blk_off = 0, roff = 0;
        bool reloc_ok = true;
        auto reloc_flush = [&]() {
            if (!want_reloc || !cur_page) return;
            if ((roff - blk_off) & 2u) {
                if (roff + 2u > L.reloc_span) { reloc_ok = false; cur_page = 0; return; }
                uint16_t pad = 0;
                if (reloc) memcpy(reloc + roff, &pad, 2);
                roff += 2u;
            }
            uint32_t bsz = roff - blk_off;
            if (reloc) memcpy(reloc + blk_off + 4u, &bsz, 4);
            if (disk_sum) pe_sum_at(sum, L.reloc_rva + blk_off + 4u, &bsz, 4);
            cur_page = 0;
        };
        auto reloc_add = [&](uint32_t rva) {
            if (!want_reloc || !reloc_ok) return;
            uint32_t page = rva & ~0xFFFu;
            uint16_t entry = (uint16_t)(0x3000u | (rva & 0xFFFu));   /* IMAGE_REL_BASED_HIGHLOW */
            if (page != cur_page) {
                reloc_flush();
                if (!reloc_ok || roff + 12u > L.reloc_span) { reloc_ok = false; return; }
                blk_off = roff; cur_page = page;
                uint32_t zero = 0;
                if (reloc) {
                    memcpy(reloc + roff, &page, 4);
                    memcpy(reloc + roff + 4u, &zero, 4);
                }
                if (disk_sum) pe_sum_at(sum, L.reloc_rva + roff, &page, 4);
                roff += 8u;
            }
            if (roff + 2u > L.reloc_span) { reloc_ok = false; return; }
            if (reloc) memcpy(reloc + roff, &entry, 2);
            if (disk_sum) pe_sum_at(sum, L.reloc_rva + roff, &entry, 2);
            roff += 2u;
        };
#endif
        static const uint8_t cc_slot[LAZY_THUNK] = {
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC,
            0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC, 0xCC
        };
        auto emit_pad = [&](size_t ti) {
            if (thunks) memcpy(thunks + ti * LAZY_THUNK, cc_slot, LAZY_THUNK);
            if (disk_sum) pe_sum_at(sum, L.thunk_rva + ti * LAZY_THUNK, cc_slot, LAZY_THUNK);
        };
#ifdef __x86_64__
        /* Emit .pdata RUNTIME_FUNCTION entries in strictly ascending RVA order: syscall stubs first
         * (at LAZY_TEXT_AT, before export thunks), then export thunks (at L.thunk_rva), then raise/nt_body/body. */
        if (L.stubs) {
            uint32_t nstubs = tt_syscall_stub_count(stub_set(lname));
            for (uint32_t sn = 0; sn < nstubs; sn++)
                pdata_add(L.stubs_rva + 32u * sn, L.stubs_rva + 32u * sn + 32u);
        }
#endif
#ifdef __x86_64__
        const uint32_t disp_rva = L.thunk_end - 2u * LAZY_THUNK;
        const size_t disp_ti = (L.thunk_end - L.thunk_rva) / LAZY_THUNK - 2u;
#endif
        auto emit_thunk = [&](size_t ti, void *fn, const char *en, WORD relay_ord, bool relayed = true) -> uint32_t {
            if (sentinel_table) {
#ifdef __x86_64__
                /* the system32 file (tt_builtin_image_file): a used slot holds the sentinel, never a host address */
                if (table) memcpy(table + PTR * ti, &TT_MANUAL_BUILTIN_SENTINEL, PTR);
                if (disk_sum) pe_sum_at(sum, L.table_rva + PTR * ti, &TT_MANUAL_BUILTIN_SENTINEL, PTR);
#endif
            } else if (table) {
                /* TITANIA_RELAY=1 (built at load by builtin_module): a program that walks the directory by hand (a
                 * protector resolving kernel32 and ntdll itself) calls through the relay as GetProcAddress's do */
                void *to = do_chain && en ? dll_tail_thunk(lname, en, fn, relay, active_chain) : nullptr;
                if (!to) to = relay && relayed ? relay_wrap(fn, label, en, relay_ord) : fn;
                memcpy(table + PTR * ti, &to, PTR);
            }
            uint32_t thunk_rva = L.thunk_rva + (uint32_t)(ti * LAZY_THUNK);
            uint8_t jmp[LAZY_THUNK];
#ifdef __x86_64__
            const bool direct = thunk_needs_direct_jmp(lname, fn, en);
            if (thunks || disk_sum) {
                memset(jmp, 0xCC, sizeof jmp);
                const uint8_t *head = (is_core_wine_dll(lname) && !relay_norelay(fn, en)) ? tt_nt_win64_thunk_head : tt_builtin_thunk_head;
                memcpy(jmp, head, NT_BODY_JMP);
                if (direct) {
                    jmp[NT_BODY_JMP] = 0xFF; jmp[NT_BODY_JMP + 1] = 0x25;
                    int32_t disp = (int32_t)((int64_t)L.table_rva + 8 * (int64_t)ti - ((int64_t)thunk_rva + NT_BODY_JMP + 6));
                    memcpy(jmp + NT_BODY_JMP + 2, &disp, 4);
                } else {
                    /* In-module call to shared dispatcher: zero FF 25 / E9 to host ELF in exported thunks. */
                    jmp[NT_BODY_JMP] = 0xE8;
                    int32_t rel = (int32_t)((int64_t)disp_rva - ((int64_t)thunk_rva + NT_BODY_JMP + 5));
                    memcpy(jmp + NT_BODY_JMP + 1, &rel, 4);
                    memcpy(jmp + NT_BODY_JMP + 5, tt::x64_jmp_r11, sizeof tt::x64_jmp_r11);
                }
            }
            uint32_t thunk_uw = 0;
            if (is_ntdll && en) {
                if (tt_str_is(en, "KiUserCallbackDispatcher")) thunk_uw = L.unwind_rva + 52u;
                else if (tt_str_is(en, "KiRaiseUserExceptionDispatcher")) thunk_uw = L.unwind_rva + 12u;
            }
            pdata_add(thunk_rva, thunk_rva + NT_BODY_JMP + (direct ? 6u : 8u), thunk_uw);
#else
            bool wow64_stub = false, qip = false;
            int w64_ssn = -1, w64_nargs = 0;
            if (is_ntdll && en && !relay && L.nt_body) {
                extern int tt_syscall_stub_info32(const char *name, int *nargs_out);
                w64_ssn = tt_syscall_stub_info32(en, &w64_nargs);
                wow64_stub = w64_ssn >= 0;
                qip = wow64_stub && !strcmp(en, "NtQueryInformationProcess");
            }
            if (thunks || disk_sum) {
                memset(jmp, 0xCC, sizeof jmp);
                if (wow64_stub) {
                    /* Win11 WOW64 syscall stub: mov eax, ssn; mov edx, Wow64SystemServiceCall; call edx; ret nargs*4 */
                    uint32_t ssn32 = (uint32_t)w64_ssn;
                    for (auto &s : wow64_ssn_high) if (s.num == ssn32) { ssn32 |= (uint32_t)s.high << 16; break; }
                    uint32_t sc_va = image_base + L.nt_body_rva + NT_BODY_WOW64_SYSCALL_OFF;
                    jmp[0] = 0xB8; memcpy(jmp + 1, &ssn32, 4);
                    jmp[5] = 0xBA; memcpy(jmp + 6, &sc_va, 4);
                    jmp[10] = 0xFF; jmp[11] = 0xD2;
                    if (w64_nargs == 0) {
                        jmp[12] = 0xC3; jmp[13] = 0x8D; jmp[14] = 0x49; jmp[15] = 0;   /* ret; Windows' padding: lea ecx, [ecx] */
                    } else {
                        uint16_t pop = (uint16_t)(w64_nargs * 4);
                        jmp[12] = 0xC2; memcpy(jmp + 13, &pop, 2); jmp[15] = 0x90;
                    }
                    if (qip) memcpy(jmp + 5, wow64_qip_tail, sizeof wow64_qip_tail);
                } else {
                    memcpy(jmp, tt_builtin_thunk_head, NT_BODY_JMP);
                    if (is_ntdll && en) {
                        int ssn = tt_syscall_stub_index(TT_STUBS_NTDLL, en);
                        if (ssn >= 0) {
                            uint32_t ssn32 = (uint32_t)ssn;
                            jmp[0] = 0xB8;                  /* mov eax, imm32 (Windows WOW64 SSN prologue) */
                            memcpy(jmp + 1, &ssn32, 4);
                            memset(jmp + 5, 0x90, NT_BODY_JMP - 5);
                        }
                    }
                    jmp[NT_BODY_JMP] = 0xFF; jmp[NT_BODY_JMP + 1] = 0x25;
                    uint32_t abs_slot = image_base + L.table_rva + 4u * (uint32_t)ti;
                    memcpy(jmp + NT_BODY_JMP + 2, &abs_slot, 4);
                }
            }
            if (!qip) reloc_add(thunk_rva + (wow64_stub ? 6u : (NT_BODY_JMP + 2u)));
#endif
            if (thunks) memcpy(thunks + ti * LAZY_THUNK, jmp, LAZY_THUNK);
            if (disk_sum) pe_sum_at(sum, thunk_rva, jmp, LAZY_THUNK);
            return thunk_rva;
        };
#ifndef __x86_64__
        extern uint32_t tt_syscall_stub_count32(void);
        extern int tt_syscall_stub_info32(const char *name, int *nargs_out);
        bool nt_ssn_layout = is_ntdll && !relay && L.nt_body;
        uint32_t nt_nstubs = nt_ssn_layout ? tt_syscall_stub_count32() : 0;
        if (!nt_nstubs || nt_nstubs >= n) nt_ssn_layout = false;
        if (nt_ssn_layout) {
            ssn_map_sz = ((size_t)nt_nstubs * sizeof(int) + 0xFFFu) & ~(size_t)0xFFFu;
            ssn_ex_idx = (int *)scratch_map(ssn_map_sz);
            if (!ssn_ex_idx) { ssn_map_sz = 0; nt_ssn_layout = false; }
        }
        if (nt_ssn_layout) {
            for (uint32_t k = 0; k < nt_nstubs; k++) ssn_ex_idx[k] = -1;
            size_t ssn_matched = 0;
            for (size_t i = 0; i < n; i++) {
                const char *en = ex_name(i);
                if (en[0] == 'N' && en[1] == 't' && is_code(ex_fn(i)) && !ex_has_fwd(i)) {
                    int nargs = 0;
                    int ssn = tt_syscall_stub_info32(en, &nargs);
                    if (ssn < 0 && tt_str_is(en, "NtQuerySystemTime")) ssn = 0x005a;
                    if (ssn >= 0 && (uint32_t)ssn < nt_nstubs && ssn_ex_idx[ssn] < 0) {
                        ssn_ex_idx[ssn] = (int)i;
                        ssn_matched++;
                    }
                }
            }
            /* Count extra slots needed after 0..nt_nstubs-1 and verify total <= n before emitting. */
            size_t extra_slots = 0;
            for (size_t i = 0; i < n; i++) {
                const char *en = ex_name(i);
                if (ex_has_fwd(i)) continue;
                if (tt_str_is(en, "LdrSystemDllInitBlock") || tt_str_is(en, "__wine_unix_call_dispatcher") ||
                    tt_str_is(en, "__wine_syscall_dispatcher") || tt_str_is(en, "__wine_unixlib_handle") ||
                    tt_str_is(en, "_fltused") || tt_str_is(en, "Wow64Transition")) continue;
                if (!is_code(ex_fn(i))) { extra_slots++; continue; }
                if (tt_str_is(en, "KiUserExceptionDispatcher") || tt_str_is(en, "KiFastSystemCallRet") ||
                    tt_str_is(en, "RtlUserThreadStart") || tt_str_is(en, "DbgBreakPoint") || tt_str_is(en, "DbgUserBreakPoint"))
                    continue;
                if (en[0] == 'Z' && en[1] == 'w') {
                    char nt_alias[128];
                    if (strlen(en) < sizeof nt_alias) {
                        nt_alias[0] = 'N'; nt_alias[1] = 't'; strcpy(nt_alias + 2, en + 2);
                        size_t lo = 0, hi = n;
                        bool found = false;
                        while (lo < hi) {
                            size_t mid = (lo + hi) / 2;
                            int c = strcmp(ex_name(mid), nt_alias);
                            if (!c) { found = is_code(ex_fn(mid)); break; }
                            if (c < 0) lo = mid + 1; else hi = mid;
                        }
                        if (found) continue;
                    }
                }
                int ssn = (en[0] == 'N' && en[1] == 't') ? tt_syscall_stub_info32(en, nullptr) : -1;
                if (ssn < 0 && tt_str_is(en, "NtQuerySystemTime")) ssn = 0x005a;
                if (ssn >= 0 && (uint32_t)ssn < nt_nstubs && ssn_ex_idx[ssn] == (int)i) continue;
                extra_slots++;
            }
            if ((size_t)nt_nstubs + extra_slots > n || !ssn_matched) {
                nt_ssn_layout = false;
            } else {
                for (uint32_t k = 0; k < nt_nstubs; k++) {
                    if (ssn_ex_idx[k] >= 0) {
                        size_t idx = (size_t)ssn_ex_idx[k];
                        emit_thunk(k, ex_fn(idx), ex_name(idx), 0);
                    } else {
                        emit_pad(k);
                    }
                }
            }
        }
        size_t nt_next_ti = nt_nstubs;
#else
        constexpr bool nt_ssn_layout = false;
#endif
        for (size_t i = 0; i < n; i++) {
            uint32_t name_rva = at + (uint32_t)so, f = 0;
            const char *en = ex_name(i);
            size_t nl = strlen(en) + 1;
            if (dir) memcpy(dir + so, en, nl);
            if (disk_sum) pe_sum_at(sum, at + so, en, nl);
            so += nl;
            uint32_t s = ex_slot(i);
            uint16_t ord = (uint16_t)s;
            void *fn = ex_fn(i);
            if (tt_str_is(en, "DllGetVersion")) {
                if (!strcmp(lname, "comctl32")) fn = (void *)tt_comctl32_v5_DllGetVersion;
                else if (is_comctl32_v6_lname(lname)) fn = (void *)tt_comctl32_v6_DllGetVersion;
            }
            const char *fwd = ex_fwd(i);
            if (fwd) {
                if (!nt_ssn_layout) emit_pad(i);
                f = at + (uint32_t)so;
                size_t fl = strlen(fwd) + 1;
                if (dir) memcpy(dir + so, fwd, fl);
                if (disk_sum) pe_sum_at(sum, at + so, fwd, fl);
                so += fl;
            } else if (is_ntdll && tt_str_is(en, "LdrSystemDllInitBlock")) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + NT_DATA_INITBLK_OFF;
            } else if (is_ntdll && tt_str_is(en, "__wine_unix_call_dispatcher")) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + NT_DATA_UNIXCALL_OFF;
            } else if (is_ntdll && tt_str_is(en, "__wine_syscall_dispatcher")) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + NT_DATA_SYSCALL_OFF;
            } else if (is_ntdll && tt_str_is(en, "__wine_unixlib_handle")) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + NT_DATA_UNIXHANDLE_OFF;
            } else if (is_ntdll && tt_str_is(en, "_fltused")) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + NT_DATA_FLTUSED_OFF;
            } else if (is_user32 && tt_str_is(en, "gSharedInfo")) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + U32_DATA_SHAREDINFO_OFF;
            } else if (is_user32 && tt_str_is(en, "gapfnScSendMessage")) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + U32_DATA_SC_SENDMSG_OFF;
#ifndef __x86_64__
            } else if (wow64_gate_off(lname) >= 0 && wow64_gate_name(en)) {
                if (!nt_ssn_layout) emit_pad(i);
                f = L.data_rva + (uint32_t)wow64_gate_off(lname);
#endif
            } else if (!is_code(fn)) {
                /* shortcut: host-backed DATA exports store the host pointer at L.table_rva + slot * PTR
                 * (dereferenced by find_export for GetProcAddress/IAT; 0 on disk); promote specific globals
                 * to true in-image .data pages if a caller walks the PE EAT directly to read/write raw bytes. */
#ifndef __x86_64__
                size_t dslot = nt_ssn_layout ? nt_next_ti++ : i;
#else
                size_t dslot = i;
#endif
                emit_pad(dslot);
                if (table && !sentinel_table) memcpy(table + PTR * dslot, &fn, PTR);
                f = L.table_rva + (uint32_t)(dslot * PTR);
            } else {
                f = L.thunk_rva + (uint32_t)(i * LAZY_THUNK);
                bool has_special = false;
#ifdef __x86_64__
                int sn = use_stubs ? tt_syscall_stub_index(stub_set(lname), en) : -1;
                if (sn >= 0) { f = L.stubs_rva + 32u * (uint32_t)sn; has_special = true; }   /* the system call stub, the address GetProcAddress gives */
                if (body_rva && tt_str_is(en, "GetProcAddress")) { f = body_rva; has_special = true; }   /* kernel32's in-image body */
                if (body_rva && tt_str_is(en, "BaseThreadInitThunk")) { f = body_rva + K32_BODY_BTIT_OFF; has_special = true; }
#endif
                if (L.raise && tt_str_is(en, "DebugBreak")) { f = L.raise_rva + KB_RAISE_DBGBRK_OFF; has_special = true; }
                if (ntb_rva) {
                    if (tt_str_is(en, "RtlUserThreadStart")) { f = ntb_rva + NT_BODY_UTS_OFF; has_special = true; }
                    else if (tt_str_is(en, "KiUserExceptionDispatcher")) { f = ntb_rva + NT_BODY_KUED_OFF; has_special = true; }
#ifdef __x86_64__
                    else if (tt_str_is(en, "KiUserApcDispatcher")) { f = ntb_rva + NT_BODY_KUAD_OFF; has_special = true; }
                    else if (tt_str_is(en, "LdrInitializeThunk")) { f = ntb_rva + NT_BODY_LDR_OFF; has_special = true; }
                    else if (tt_str_is(en, "__wine_unix_call") && !relay) { f = ntb_rva + NT_BODY_UNIXCALL_OFF; has_special = true; }
                    else if (tt_str_is(en, "wine_nt_to_unix_file_name") && !relay) { f = ntb_rva + NT_BODY_NT2UNIX_OFF; has_special = true; }
                    else if (tt_str_is(en, "wine_server_call") && !relay) { f = ntb_rva + NT_BODY_SRVCALL_OFF; has_special = true; }
                    else if (tt_str_is(en, "KiUserCallbackDispatcher") && !relay) { f = ntb_rva + NT_BODY_KUCB_OFF; has_special = true; }
#else
                    else if (tt_str_is(en, "KiFastSystemCallRet")) { f = ntb_rva + NT_BODY_KFSCRET_OFF; has_special = true; }
#endif
                    else if (tt_str_is(en, "wine_get_version") && !relay) { f = ntb_rva + NT_BODY_WINE_VER_OFF; has_special = true; }
                    else if (tt_str_is(en, "wine_get_build_id") && !relay) { f = ntb_rva + NT_BODY_WINE_BID_OFF; has_special = true; }
                    else if (tt_str_is(en, "DbgUserBreakPoint")) { f = ntb_rva + NT_BODY_USERBP_OFF; has_special = true; }
                    else if (tt_str_is(en, "DbgBreakPoint")) { f = ntb_rva + NT_BODY_DBGBP_OFF; has_special = true; }
                }
                if (pre) {
                    if (!has_special && p_named[i].same_fn_slot != UINT32_MAX) {
                        f = funcs_arr[p_named[i].same_fn_slot];
                        has_special = true;
                    }
                } else {
                    /* Real Windows ntdll aliases Zw* directly to the exact same EAT RVA as Nt*. Since exports are sorted
                     * alphabetically ('N' < 'Z'), Nt* is already in ex[0..i-1] and its RVA is already in funcs_arr. */
                    if (!has_special && is_ntdll && en[0] == 'Z' && en[1] == 'w' && en[2] >= 'A' && en[2] <= 'Z') {
                        size_t lo = 0, hi = i;
                        while (lo < hi) {
                            size_t mid = (lo + hi) / 2;
                            const char *m = plan.ex[mid]->name;
                            int c = m[0] != 'N' ? (int)(unsigned char)m[0] - 'N'
                                  : m[1] != 't' ? (int)(unsigned char)m[1] - 't'
                                  : strcmp(m + 2, en + 2);
                            if (!c) {
                                if (plan.ex[mid]->fn == fn) {
                                    f = funcs_arr[plan.slot[mid]];
                                    has_special = true;
                                }
                                break;
                            }
                            if (c < 0) lo = mid + 1; else hi = mid;
                        }
                    }
                    /* Non-base builtins: alias identical same-DLL code exports (e.g. winmm PlaySound == PlaySoundA)
                     * to the exact same EAT RVA so GetProcAddress and EAT walks preserve Windows pointer identity. */
                    if (!is_base) {
                        uint32_t h = (uint32_t)((uintptr_t)fn >> 4) * 0x9E3779B1u >> 7 & (plan.by_fn_size - 1);
                        while (plan.by_fn[h] && plan.ex[plan.by_fn[h] - 1]->fn != fn) h = (h + 1) & (plan.by_fn_size - 1);
                        if (!plan.by_fn[h]) plan.by_fn[h] = (uint32_t)i + 1;
                        else if (!has_special) {
                            f = funcs_arr[plan.slot[plan.by_fn[h] - 1]];
                            has_special = true;
                        }
                    }
                }
                if (has_special) {
                    if (!nt_ssn_layout) {
                        if (table && !sentinel_table) {   /* the file: no thunk jumps through this slot, it stays zero */
                            void *to = relay ? relay_wrap(fn, label, en, 0) : fn;
                            memcpy(table + PTR * i, &to, PTR);
                        }
                        emit_pad(i);
                    }
                } else {
#ifndef __x86_64__
                    if (nt_ssn_layout) {
                        int ssn = (en[0] == 'N' && en[1] == 't') ? tt_syscall_stub_info32(en, nullptr) : -1;
                        if (ssn < 0 && tt_str_is(en, "NtQuerySystemTime")) ssn = 0x005a;
                        if (ssn >= 0 && (uint32_t)ssn < nt_nstubs && ssn_ex_idx[ssn] == (int)i)
                            f = L.thunk_rva + (uint32_t)ssn * LAZY_THUNK;
                        else
                            f = emit_thunk(nt_next_ti++, fn, en, 0);
                    } else {
                        f = emit_thunk(i, fn, en, 0);
                    }
#else
                    f = emit_thunk(i, fn, en, 0);
#endif
                }
            }
            funcs_arr[s] = f;
            if (dir) {
                memcpy(dir + (names - at) + 4u * i, &name_rva, 4);
                memcpy(dir + (ords - at) + 2u * i, &ord, 2);
            }
            if (disk_sum) {
                pe_sum_at(sum, names + 4u * i, &name_rva, 4);
                pe_sum_at(sum, ords + 2u * i, &ord, 2);
            }
        }
#ifndef __x86_64__
        if (nt_ssn_layout) {
            while (nt_next_ti < n) emit_pad(nt_next_ti++);
        }
#endif
        /* Secondary ordinals.inc aliases for the same named export (e.g. shell32!ReadCabinetState at #651 and #654). */
        if (pre) {
            const base_eat_alias *sa = (const base_eat_alias *)(const void *)(tt_base_eat_blob + pre->sec_ord_off);
            for (uint32_t k = 0; k < pre->n_sec_ord; k++)
                if (sa[k].dst_slot < num_funcs && sa[k].src_slot < num_funcs)
                    funcs_arr[sa[k].dst_slot] = funcs_arr[sa[k].src_slot];
        } else {
            for (const auto *p = plan.own; p != plan.own_end; p++) {
                const auto &o = *p;
                if (!tt_str_is(o.dll, dll_stem)) continue;
                size_t lo = 0, hi = n;
                while (lo < hi) {
                    size_t mid = (lo + hi) / 2;
                    int c = strcmp(plan.ex[mid]->name, o.name);
                    if (!c) {
                        uint32_t s = (uint32_t)(o.ordinal - 1);
                        if (s != plan.slot[mid] && s < num_funcs)
                            funcs_arr[s] = funcs_arr[plan.slot[mid]];
                        break;
                    }
                    if (c < 0) lo = mid + 1; else hi = mid;
                }
            }
        }
        /* Explicit "#N" TT_EXPORTS entries: alias matched named exports or emit ordinal-only thunks. */
        size_t ti = n;
        for (size_t k = 0; k < n_ord_ex; k++) {
            uint32_t ord_num = pre ? p_ord[k].ordinal : (uint32_t)plan.ord_ex[k].ordinal;
            int32_t alias_of = pre ? p_ord[k].alias_of : plan.ord_ex[k].alias_of;
            void *ofn = nullptr;
            if (!pre) {
                ofn = plan.ord_ex[k].fn;
            } else if (p_ord[k].fn_off == BASE_EAT_DYN_DATA) {
                char obuf[16];
                size_t op = 0;
                obuf[op++] = '#';
                char rev[12];
                size_t rn = 0;
                uint32_t v = ord_num;
                do { rev[rn++] = (char)('0' + (v % 10u)); v /= 10u; } while (v);
                while (rn) obuf[op++] = rev[--rn];
                obuf[op] = '\0';
                ofn = tt_builtin_lookup(lname, obuf);
            } else {
                ofn = base_eat_fn(p_ord[k].fn_off);
            }
            uint32_t s = ord_num - 1u;
            if (s >= num_funcs) continue;
            if (alias_of >= 0) {
                size_t j = (size_t)alias_of;
                uint32_t js = ex_slot(j);
                if (s != js) funcs_arr[s] = funcs_arr[js];
            } else if (!is_code(ofn)) {
                emit_pad(ti);
                if (table && !sentinel_table) memcpy(table + PTR * ti, &ofn, PTR);
                funcs_arr[s] = L.table_rva + (uint32_t)(ti * PTR);
                ti++;
            } else {
                funcs_arr[s] = emit_thunk(ti, ofn, nullptr, (WORD)ord_num);
                ti++;
            }
        }
        /* Ordinal-only PE EAT forwarders (e.g. shlwapi#100 -> user32.LoadAcceleratorsW, shell32#145 -> shlwapi.PathFindOnPathW). */
        for_each_ord_forwarder(lname, [&](WORD ord, const char *fwd) {
            uint32_t s = (uint32_t)(ord - 1);
            if (s >= num_funcs) return;
            uint32_t frva = at + (uint32_t)so;
            size_t fl = strlen(fwd) + 1;
            if (dir) memcpy(dir + so, fwd, fl);
            if (disk_sum) pe_sum_at(sum, at + so, fwd, fl);
            so += fl;
            funcs_arr[s] = frva;
        });
        /* TT_IMAGE_PROCS: unnamed thunks right before the x64 shared dispatcher slot (ascending: .pdata/.reloc stay sorted).
         * They have no export name, so the relay has nothing to log them under: straight to the procedure. */
        const size_t proc_ti = (L.thunk_end - L.thunk_rva) / LAZY_THUNK - (TT_64 ? 2u : 1u) - n_procs;
        image_procs_visit(lname, [&](size_t k, void *fn) { emit_thunk(proc_ti + k, fn, nullptr, 0, false); });
#ifdef __x86_64__
        {
            uint8_t dcode[LAZY_THUNK];
            if (thunks || disk_sum) {
                build_x64_disp_stub(dcode, disp_rva, L.thunk_rva, L.table_rva);
                if (thunks) memcpy(thunks + disp_ti * LAZY_THUNK, dcode, LAZY_THUNK);
                if (disk_sum) pe_sum_at(sum, disp_rva, dcode, LAZY_THUNK);
            }
            pdata_add(disp_rva, disp_rva + LAZY_THUNK);
        }
#endif
        if (!L.nt_body) {
            /* Minimal DllMain (returns TRUE) in .text for AddressOfEntryPoint parity (ImageRvaToSection/Va). */
            const uint32_t dm_rva = L.thunk_end - LAZY_THUNK;
            const size_t dm_ti = (L.thunk_end - L.thunk_rva) / LAZY_THUNK - 1u;
#ifdef __x86_64__
            static const uint8_t dm_code[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };               /* mov eax, 1; ret */
#else
            static const uint8_t dm_code[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };   /* mov eax, 1; ret 12 */
#endif
            if (thunks || disk_sum) {
                uint8_t dm[LAZY_THUNK];
                memset(dm, 0xCC, sizeof dm);
                memcpy(dm, dm_code, sizeof dm_code);
                if (thunks) memcpy(thunks + dm_ti * LAZY_THUNK, dm, LAZY_THUNK);
                if (disk_sum) pe_sum_at(sum, dm_rva, dm, LAZY_THUNK);
            }
#ifdef __x86_64__
            pdata_add(dm_rva, dm_rva + (uint32_t)sizeof dm_code);
#endif
        }
        if (dir) memcpy(dir + (funcs - at), funcs_arr, 4u * num_funcs);
        if (disk_sum) pe_sum_at(sum, funcs, funcs_arr, 4u * num_funcs);
        if (L.no_fixups_rva) {
            uint8_t block[NO_FIXUPS_LEN];
            no_fixups_block(block, L.dir_rva);
            if (dir) memcpy(dir + (L.no_fixups_rva - at), block, sizeof block);
            if (disk_sum) pe_sum_at(sum, L.no_fixups_rva, block, sizeof block);
        }
#ifdef __x86_64__
        if (L.reloc_rva) {
            uint8_t block[NO_FIXUPS_LEN];
            no_fixups_block(block, L.dir_rva);
            if (reloc) memcpy(reloc, block, sizeof block);
            if (disk_sum) pe_sum_at(sum, L.reloc_rva, block, sizeof block);
            if (reloc_used) *reloc_used = NO_FIXUPS_LEN;
        }
#endif
        if (L.sh_imp_rva) {
            if (dir) sh_import_dir_fill(dir + (L.sh_imp_rva - at), L.sh_imp_rva, !sentinel_table);
            if (disk_sum) {
                uint8_t sbuf[SH_IMP_RESERVE];
                sh_import_dir_fill(sbuf, L.sh_imp_rva, false);
                pe_sum_at(sum, L.sh_imp_rva, sbuf, sizeof sbuf);
            }
        }
        if (L.k32_imp_rva) {
            if (dir) k32_import_dir_fill(dir + (L.k32_imp_rva - at), L.k32_imp_rva, !sentinel_table && wine_lower_name);
            if (disk_sum) {
                uint8_t kbuf[K32_IMP_RESERVE];
                k32_import_dir_fill(kbuf, L.k32_imp_rva, false);
                pe_sum_at(sum, L.k32_imp_rva, kbuf, sizeof kbuf);
            }
        }
#ifdef __x86_64__
        /* Synthetic x64 UNWIND_INFO records at L.unwind_rva (176 bytes <= NT_UNWIND_RESERVE):
         *  +0  (4B): leaf (no stack alloc)
         *  +4  (8B): NT_BODY_TLS_OFF (PrologSize=19: UWOP_ALLOC_SMALL 0x20 @19, UWOP_PUSH_NONVOL RBX @1)
         *  +12 (8B): NT_BODY_ENTRY_OFF / RtlUserThreadStart / KiRaiseUserExceptionDispatcher (PrologSize=4: UWOP_ALLOC_SMALL 0x48 @4)
         *  +20 (8B): K32_BODY_BTIT_OFF (PrologSize=4: UWOP_ALLOC_SMALL 0x28 @4 -> unwinds to NT_BODY_ENTRY_OFF)
         *  +28 (12B): NT_BODY_KUED_OFF (Windows': UWOP_ALLOC_LARGE 0x590, UWOP_PUSH_MACHFRAME -> the faulting Rip/Rsp
         *             from the kernel's MACHINE_FRAME, seh.cpp fault_frame)
         *  +40 (12B): NT_BODY_KUAD_OFF (Win11 26100: UWOP_ALLOC_LARGE 0x530, UWOP_PUSH_MACHFRAME -> the MACHINE_FRAME behind
         *             CONTEXT + CONTEXT_EX + KCONTINUE_ARGUMENT + APC_CALLBACK_DATA, instrcb.cpp tt_instr_apc_setup)
         *  +52 (8B): KiUserCallbackDispatcher (Windows': UWOP_ALLOC_SMALL 0x28, UWOP_PUSH_MACHFRAME)
         *  +60 (40B): NT_BODY_VEH_OFF (PrologSize=12: FrameRegister=RBP, UWOP_SET_FPREG + 8x UWOP_SAVE_NONVOL
         *             restoring RBX/RSI/RDI/R12-R15/RBP from fault_frame.ctx at frame + 8)
         *  +100 (68B): KB_RAISE_NTCALL_OFF (PrologSize=0x5c, FrameRegister=RBP: UWOP_SET_FPREG, 10x UWOP_SAVE_XMM128,
         *             UWOP_ALLOC_LARGE 0xa8, 8x UWOP_PUSH_NONVOL: kb_ntcall_code's prolog, MSVC's shape)
         *  +168 (8B): NT_BODY_CALL5_OFF (PrologSize=19: UWOP_ALLOC_SMALL 0x30 @19, UWOP_PUSH_NONVOL RBX @1)
         *  +176 (12B): NT_BODY_NT2UNIX_OFF (PrologSize=8, FrameRegister=RBP: UWOP_ALLOC_SMALL 0x40 @8, UWOP_SET_FPREG @4, UWOP_PUSH_NONVOL RBP @1)
         *  +188 (8B): NT_BODY_MAPVIEW_OFF (PrologSize=0x04: UWOP_ALLOC_SMALL 0x58 @4) */
        static const uint8_t unwind_tbl[196] = {
            0x01, 0x00, 0x00, 0x00,
            0x01, 0x13, 0x02, 0x00, 0x13, 0x32, 0x01, 0x30,
            0x01, 0x04, 0x01, 0x00, 0x04, 0x82, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x00, 0x04, 0x42, 0x00, 0x00,
            0x01, 0x00, 0x03, 0x00, 0x00, 0x01, 0x590 / 8, 0x00, 0x00, 0x0A, 0x00, 0x00,
            0x01, 0x00, 0x03, 0x00, 0x00, 0x01, 0x530 / 8, 0x00, 0x00, 0x0A, 0x00, 0x00,
            0x01, 0x00, 0x02, 0x00, 0x00, 0x42, 0x00, 0x0A,
            0x01, 0x0C, 0x11, 0x05,
            0x08, 0x03,
            0x08, 0x34, 19, 0x00,   /* RBX: (8 + 0x90) / 8 */
            0x08, 0x64, 22, 0x00,   /* RSI: (8 + 0xA8) / 8 */
            0x08, 0x74, 23, 0x00,   /* RDI: (8 + 0xB0) / 8 */
            0x08, 0xC4, 28, 0x00,   /* R12: (8 + 0xD8) / 8 */
            0x08, 0xD4, 29, 0x00,   /* R13: (8 + 0xE0) / 8 */
            0x08, 0xE4, 30, 0x00,   /* R14: (8 + 0xE8) / 8 */
            0x08, 0xF4, 31, 0x00,   /* R15: (8 + 0xF0) / 8 */
            0x08, 0x54, 21, 0x00,   /* RBP: (8 + 0xA0) / 8 */
            0x00, 0x00,
            0x01, 0x5C, 31, 0x05,
            0x5C, 0x03,                                     /* SET_FPREG (rbp: this frame, or tt_ntb_bridge's record) */
            0x52, 0xF8, 9, 0,  0x49, 0xE8, 8, 0,  0x40, 0xD8, 7, 0,  0x3A, 0xC8, 6, 0,  0x34, 0xB8, 5, 0,   /* SAVE_XMM128 xmm15..xmm11 */
            0x2E, 0xA8, 4, 0,  0x28, 0x98, 3, 0,  0x22, 0x88, 2, 0,  0x1C, 0x78, 1, 0,  0x17, 0x68, 0, 0,   /* SAVE_XMM128 xmm10..xmm6 */
            0x13, 0x01, 0xA8 / 8, 0,                        /* ALLOC_LARGE 0xa8 */
            0x0C, 0xF0, 0x0A, 0xE0, 0x08, 0xD0, 0x06, 0xC0,   /* PUSH_NONVOL r15, r14, r13, r12 */
            0x04, 0x70, 0x03, 0x60, 0x02, 0x30, 0x01, 0x50,   /* PUSH_NONVOL rdi, rsi, rbx, rbp */
            0x00, 0x00,
            0x01, 0x13, 0x02, 0x00, 0x13, 0x52, 0x01, 0x30,
            0x01, 0x08, 0x03, 0x05, 0x08, 0x72, 0x04, 0x03, 0x01, 0x50, 0x00, 0x00,
            0x01, 0x04, 0x01, 0x00, 0x04, 0xA2, 0x00, 0x00,
        };
        static_assert(sizeof unwind_tbl <= NT_UNWIND_RESERVE, "unwind_tbl fits NT_UNWIND_RESERVE");
        if (L.unwind_rva) {
            if (dir) memcpy(dir + (L.unwind_rva - at), unwind_tbl, sizeof unwind_tbl);
            if (disk_sum) pe_sum_at(sum, L.unwind_rva, unwind_tbl, sizeof unwind_tbl);
        }
        if (L.kb_imp_rva) {
            if (dir) kb_import_dir_fill(dir + (L.kb_imp_rva - at), L.kb_imp_rva, !sentinel_table);
            if (disk_sum) {
                if (dir && sentinel_table) {
                    pe_sum_at(sum, L.kb_imp_rva, dir + (L.kb_imp_rva - at), KB_IMP_RESERVE);
                } else if (uint8_t *kbuf = scratch_map(KB_IMP_RESERVE)) {
                    kb_import_dir_fill(kbuf, L.kb_imp_rva, false);
                    pe_sum_at(sum, L.kb_imp_rva, kbuf, KB_IMP_RESERVE);
                    scratch_unmap(kbuf, KB_IMP_RESERVE);
                } else {
                    ok = false;
                }
            }
        }
        /* Remaining .text code regions in strictly ascending RVA order: raise, nt_body, kernel32 body. */
        if (L.raise) {
            pdata_add(L.raise_rva, L.raise_rva + 1u);
            pdata_add(L.raise_rva + KB_RAISE_DBGBRK_OFF, L.raise_rva + KB_RAISE_DBGBRK_OFF + 4u);
            pdata_add(L.raise_rva + KB_RAISE_NTCALL_OFF, L.raise_rva + KB_RAISE_NTCALL_OFF + KB_NTCALL_LEN, L.unwind_rva + 100u);
        }
        if (L.nt_body) {
            pdata_add(L.nt_body_rva + NT_BODY_UTS_OFF,    L.nt_body_rva + NT_BODY_UTS_OFF + NT_BODY_JMP + 6u, L.unwind_rva + 12u);
            pdata_add(L.nt_body_rva + NT_BODY_TPW_OFF,    L.nt_body_rva + NT_BODY_TPW_OFF + NT_BODY_JMP + 6u);
            pdata_add(L.nt_body_rva + NT_BODY_TPWAIT_OFF, L.nt_body_rva + NT_BODY_TPWAIT_OFF + NT_BODY_JMP + 6u);
            pdata_add(L.nt_body_rva + NT_BODY_RET_OFF,    L.nt_body_rva + NT_BODY_RET_OFF + 1u);
            pdata_add(L.nt_body_rva + NT_BODY_KUED_OFF,    L.nt_body_rva + NT_BODY_KUED_OFF + NT_KUED_LEN, L.unwind_rva + 28u);
            pdata_add(L.nt_body_rva + NT_BODY_KUAD_OFF,    L.nt_body_rva + NT_BODY_KUAD_OFF + NT_BODY_JMP + 6u, L.unwind_rva + 40u);
            pdata_add(L.nt_body_rva + NT_BODY_LDR_OFF,     L.nt_body_rva + NT_BODY_LDR_OFF + NT_BODY_JMP + 6u, L.unwind_rva + 20u);
            pdata_add(L.nt_body_rva + NT_BODY_USERBP_OFF,  L.nt_body_rva + NT_BODY_USERBP_OFF + 2u);
            pdata_add(L.nt_body_rva + NT_BODY_DBGBP_OFF,   L.nt_body_rva + NT_BODY_DBGBP_OFF + 2u);
            pdata_add(L.nt_body_rva + NT_BODY_RTLDISP_OFF, L.nt_body_rva + NT_BODY_RTLDISP_OFF + NT_BODY_JMP + 6u);
            pdata_add(L.nt_body_rva + NT_BODY_ENTRY_OFF,   L.nt_body_rva + NT_BODY_ENTRY_OFF + 47u, L.unwind_rva + 12u);
            pdata_add(L.nt_body_rva + NT_BODY_TLS_OFF,     L.nt_body_rva + NT_BODY_TLS_OFF + 44u,   L.unwind_rva + 4u);
            pdata_add(L.nt_body_rva + NT_BODY_SVC_OFF,     L.nt_body_rva + NT_BODY_SVC_OFF + 1u);
            pdata_add(L.nt_body_rva + NT_BODY_VEH_OFF,     L.nt_body_rva + NT_BODY_VEH_OFF + 27u,   L.unwind_rva + 60u);
            pdata_add(L.nt_body_rva + NT_BODY_CALL5_OFF,   L.nt_body_rva + NT_BODY_CALL5_OFF + 59u, L.unwind_rva + 168u);
            pdata_add(L.nt_body_rva + NT_BODY_DLLMAIN_OFF, L.nt_body_rva + NT_BODY_DLLMAIN_OFF + 6u);
            pdata_add(L.nt_body_rva + NT_BODY_UNIXCALL_OFF, L.nt_body_rva + NT_BODY_UNIXCALL_OFF + 7u);
            pdata_add(L.nt_body_rva + NT_BODY_NT2UNIX_OFF,  L.nt_body_rva + NT_BODY_NT2UNIX_OFF + 62u, L.unwind_rva + 176u);
            pdata_add(L.nt_body_rva + NT_BODY_SRVCALL_OFF,  L.nt_body_rva + NT_BODY_SRVCALL_OFF + 22u);
            pdata_add(L.nt_body_rva + NT_BODY_KUCB_OFF,     L.nt_body_rva + NT_BODY_KUCB_OFF + NT_BODY_JMP + 6u, L.unwind_rva + 52u);
            pdata_add(L.nt_body_rva + NT_BODY_WINE_VER_OFF, L.nt_body_rva + NT_BODY_WINE_VER_OFF + 8u);
            pdata_add(L.nt_body_rva + NT_BODY_WINE_BID_OFF, L.nt_body_rva + NT_BODY_WINE_BID_OFF + 8u);
            pdata_add(L.nt_body_rva + NT_BODY_MAPVIEW_OFF,  L.nt_body_rva + NT_BODY_MAPVIEW_OFF + 100u, L.unwind_rva + 188u);
        }
        if (L.u32_data) pdata_add(L.u32_kcb_rva, L.u32_kcb_rva + 6u);
        if (L.body) {
            pdata_add(L.body_rva, L.body_rva + NT_BODY_JMP + 5u);
            pdata_add(L.body_rva + K32_BODY_BTIT_OFF, L.body_rva + K32_BODY_BTIT_OFF + K32_BTIT_LEN, L.unwind_rva + 20u);
            pdata_add(L.body_rva + K32_BODY_DISP_OFF, L.body_rva + K32_BODY_DISP_OFF + 12u);
        }
        if (!pdata_ok) ok = false;
        if (pdata_used) *pdata_used = ok ? poff : 0;
#else
        if (ntb_rva) {
            reloc_add(ntb_rva + NT_BODY_UTS_OFF + NT_BODY_JMP + 2);
            reloc_add(ntb_rva + NT_BODY_TPW_OFF + NT_BODY_JMP + 2);
            reloc_add(ntb_rva + NT_BODY_TPWAIT_OFF + NT_BODY_JMP + 2);
            reloc_add(ntb_rva + NT_BODY_KUED_OFF + NT_BODY_JMP + 2);
            for (uint32_t i = 1; i <= 2; i++) reloc_add(ntb_rva + NT_BODY_START32_OFF + 16u * i + 2);
            reloc_add(ntb_rva + NT_BODY_WOW64_TRANS_OFF + 2);
            reloc_add(ntb_rva + NT_BODY_WOW64_SYSCALL_OFF + 2);
            reloc_add(ntb_rva + NT_BODY_WINE_VER_OFF + 1);
            reloc_add(ntb_rva + NT_BODY_WINE_BID_OFF + 1);
        }
        reloc_flush();
        if (!reloc_ok) ok = false;
        if (reloc_used) *reloc_used = ok ? roff : 0;
#endif
        if (disk_sum) *disk_sum = ok ? sum : 0;
        if (eat_used) *eat_used = ok ? (uint32_t)so : 0;
    }
#ifndef __x86_64__
    if (ssn_ex_idx) scratch_unmap(ssn_ex_idx, ssn_map_sz);
#endif
    if (funcs_arr) scratch_unmap(funcs_arr, funcs_map_sz);
    if (!kept && !pre) scratch_unmap(plan.mem, plan.scratch);
    return ok;
}
/* The NT headers of a builtin's header page (in memory or the file's buffer): always at TT_BUILTIN_NT_OFF_WINE (0x80)
 * or TT_BUILTIN_NT_OFF (0xF8), never an arbitrary guest-controlled offset (Topic 578). */
static inline uint32_t builtin_nt_off(const uint8_t *page0)
{
    uint32_t lf = 0;
    memcpy(&lf, page0 + 0x3C, 4);
    return lf == TT_BUILTIN_NT_OFF_WINE ? TT_BUILTIN_NT_OFF_WINE : TT_BUILTIN_NT_OFF;
}
static inline IMAGE_NT_HEADERS_N *builtin_nt(uint8_t *page0) { return (IMAGE_NT_HEADERS_N *)(void *)(page0 + builtin_nt_off(page0)); }
enum { BUILTIN_MAX_SECTIONS = 8 };   /* builtin_headers writes at most six */
static_assert(TT_BUILTIN_NT_OFF + sizeof(IMAGE_NT_HEADERS_N) + BUILTIN_MAX_SECTIONS * sizeof(IMAGE_SECTION_HEADER) <= 0x400,
              "a builtin's headers fit the first 0x400 bytes of its header page");
#ifdef __x86_64__
/* Update DataDirectory[DIR_EXCEPTION].Size and the .pdata section VirtualSize to the exact generated
 * RUNTIME_FUNCTION byte count (keeping SizeOfRawData = pdata_span) so binary-search unwinders never
 * see trailing zero entries inside the exception directory bounds. */
static void patch_pdata_header(uint8_t *page0, uint32_t pdata_bytes)
{
    IMAGE_NT_HEADERS_N *nt = builtin_nt(page0);
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(void *)((uint8_t *)&nt->OptionalHeader + sizeof(IMAGE_OPTIONAL_HEADER_N));
    __atomic_store_n(&nt->OptionalHeader.DataDirectory[DIR_EXCEPTION].Size, pdata_bytes, __ATOMIC_RELEASE);
    for (int i = 0; i < nt->FileHeader.NumberOfSections && i < BUILTIN_MAX_SECTIONS; i++)
        if (!memcmp(sec[i].Name, ".pdata", 7))
            __atomic_store_n(&sec[i].VirtualSize, pdata_bytes, __ATOMIC_RELEASE);
}
#else
/* Update DataDirectory[DIR_BASERELOC].Size and the .reloc section VirtualSize to the exact generated
 * relocation block byte count (keeping SizeOfRawData = LAZY_RELOC) so strict PE relocation walkers never
 * encounter trailing SizeOfBlock == 0 padding inside the relocation directory bounds. */
static void patch_reloc_header(uint8_t *page0, uint32_t reloc_bytes)
{
    IMAGE_NT_HEADERS_N *nt = builtin_nt(page0);
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(void *)((uint8_t *)&nt->OptionalHeader + sizeof(IMAGE_OPTIONAL_HEADER_N));
    __atomic_store_n(&nt->OptionalHeader.DataDirectory[DIR_BASERELOC].Size, reloc_bytes, __ATOMIC_RELEASE);
    for (int i = 0; i < nt->FileHeader.NumberOfSections && i < BUILTIN_MAX_SECTIONS; i++)
        if (!memcmp(sec[i].Name, ".reloc", 7))
            __atomic_store_n(&sec[i].VirtualSize, reloc_bytes, __ATOMIC_RELEASE);
}
#endif
#ifndef __x86_64__
/* the slot of `name` in the export directory at `dir` (mapped at `dir_rva`) */
static uint32_t *eat_slot(uint8_t *dir, uint32_t dir_rva, const char *name)
{
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)dir;
    uint8_t *base = dir - dir_rva;
    const uint32_t *names = (const uint32_t *)(const void *)(base + ed->AddressOfNames);
    for (DWORD i = 0; i < ed->NumberOfNames; i++)
        if (!strcmp((const char *)(base + names[i]), name))
            return (uint32_t *)(void *)(base + ed->AddressOfFunctions) + ((const uint16_t *)(const void *)(base + ed->AddressOfNameOrdinals))[i];
    return nullptr;
}
/* The loaded 32-bit user32 has no forwarders, unlike its file: ntdll's addresses stand there (Wine's user32:class
 * test_wndproc_forwards; GetProcAddress of both names is equal on 26100 x86, own-tests export_parity:174) */
static void user32_unforward(lazy_dir &d, uint8_t *dir, bool relay)
{
    for (int i = 0, ldc = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE); i < ldc; i++) {
        lazy_dir &nt = lazy_dir_at(i);
        if (strcmp(nt.lname, "ntdll")) continue;
        lazy_dir_ensure(nt, relay);
        for (const auto &e : user32_fwds) {
            uint32_t *slot = eat_slot(dir, d.layout.dir_rva, e.sym);
            const uint32_t *to = eat_slot(nt.base + nt.layout.dir_rva, nt.layout.dir_rva, e.fwd + strlen("NTDLL."));
            if (slot && to) *slot = (uint32_t)(uintptr_t)(nt.base + *to) - (uint32_t)(uintptr_t)d.base;
        }
        return;
    }
}
#endif
static void lazy_dir_build(lazy_dir &d, bool relay = false)
{
    const builtin_layout &L = d.layout;
    /* the plan is its taker's alone: tt_lazy_dir_plans_end may come meanwhile. Without one lazy_dir_fill collects anew */
    builtin_eat_plan kept = {};
    if (builtin_eat_plan *slot = __atomic_load_n(&d.plan, __ATOMIC_ACQUIRE)) {
        kept = *slot;
        kept.mem = __atomic_exchange_n(&slot->mem, nullptr, __ATOMIC_ACQ_REL);
    }
    size_t span = L.dir_end - L.dir_rva, tspan = L.thunk_end - L.thunk_rva;
    uint8_t *dir = scratch_map(span), *thunks = scratch_map(tspan), *table = scratch_map(L.table_span);
    uint8_t *pdata = L.pdata_span != 0 ? scratch_map(L.pdata_span) : NULL;
    uint8_t *reloc = L.reloc_span != 0 ? scratch_map(L.reloc_span) : NULL;
    bool stubs = false;
#ifdef __x86_64__
    stubs = L.stubs && is_stub_base(d.base + L.stubs_rva);
    uint32_t pdata_bytes = 0;
#else
    uint32_t reloc_bytes = 0;
#endif
    extern bool tt_anticheat_eos_game(void);
    const bool wine_lower = tt_anticheat_eos_game() && (!strcmp(d.lname, "kernel32") || !strcmp(d.lname, "kernelbase"));
    bool ok = dir && thunks && table && (L.pdata_span == 0 || pdata) && (L.reloc_span == 0 || reloc) &&
              lazy_dir_fill(d.lname, L, stubs, dir, thunks, pdata,
#ifdef __x86_64__
                            &pdata_bytes,
#else
                            nullptr,
#endif
                            table, relay,
#ifdef __x86_64__
                            0u,
#else
                            (uint32_t)(uintptr_t)d.base,
#endif
                            reloc,
#ifndef __x86_64__
                            &reloc_bytes,
#else
                            nullptr,
#endif
                            false, nullptr, kept.mem ? &kept : nullptr, /*skip_pre=*/false, wine_lower);
    if (kept.mem) scratch_unmap(kept.mem, kept.scratch);
#ifndef __x86_64__
    if (ok && !strcmp(d.lname, "user32")) user32_unforward(d, dir, relay);
#endif
    /* the table, then .pdata/.reloc, then the thunks: whoever reads an RVA finds its thunk in place, and the thunk its function.
     * Both x86-64 and i386 .data sections are declared writable (IMAGE_SCN_MEM_WRITE), so keep d.table PROT_READ | PROT_WRITE. */
    constexpr int table_prot = PROT_READ | PROT_WRITE;
    if (ok) { ok = lazy_place(d.table, table, L.table_span, table_prot); table = NULL; }
    if (ok && L.pdata_span != 0) { ok = lazy_place(d.base + L.pdata_rva, pdata, L.pdata_span, PROT_READ); pdata = NULL; }
    if (ok && L.reloc_span != 0) { ok = lazy_place(d.base + L.reloc_rva, reloc, L.reloc_span, PROT_READ); reloc = NULL; }
    if (ok) { ok = lazy_place(d.base + L.thunk_rva, thunks, tspan, PROT_READ | PROT_EXEC); thunks = NULL; }
    /* No late fix-up of the header page (it is the program's by now: Topic 578, review 578 F4): the .pdata / .reloc
     * size it got at load is lazy_dir_fill's measurement of this very build (layout and export plan only; neither relay
     * nor the stubs change it). A failed build (no memory) leaves that size over tables of zeros. */
    if (!ok && dir) memset(dir, 0, span);   /* an empty directory */
    if (!dir || !lazy_place(d.base + L.dir_rva, dir, span, PROT_READ)) tt_eos_mprotect(d.base + L.dir_rva, span, PROT_READ);
    if (thunks) scratch_unmap(thunks, tspan);
    if (pdata) scratch_unmap(pdata, L.pdata_span);
    if (table) scratch_unmap(table, L.table_span);
    if (reloc) scratch_unmap(reloc, L.reloc_span);
    if (!ok) {
        tt_eos_mprotect(d.base + L.thunk_rva, tspan, PROT_READ);
        tt_eos_mprotect(d.table, L.table_span, table_prot);
        if (L.pdata_span != 0) tt_eos_mprotect(d.base + L.pdata_rva, L.pdata_span, PROT_READ);
        if (L.reloc_span != 0) tt_eos_mprotect(d.base + L.reloc_rva, L.reloc_span, PROT_READ);
    }
}
static void chain_table(lazy_dir &d, bool relay, uint32_t active);
/* d is built, its state not 2 yet: when chain_on gained bits meanwhile, chain what emit_thunk did not */
static void chain_late(lazy_dir &d)
{
    __atomic_thread_fence(__ATOMIC_SEQ_CST);   /* against tt_note_ntdll_write: its bits, then this state */
    uint32_t active = __atomic_load_n(&chain_on, __ATOMIC_RELAXED);
    if (__builtin_expect(active && dll_has_chain(d.lname, active), 0)) chain_table(d, relay_enabled(), active);
}
static void lazy_dir_ensure(lazy_dir &d, bool relay)
{
    int st = __atomic_load_n(&d.state, __ATOMIC_ACQUIRE);
    if (st == 2) return;
    int zero = 0;
    tt_nosuspend_enter();   /* before the exchange: no suspend between winning it and building (re-check N6) */
    if (__atomic_compare_exchange_n(&d.state, &zero, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
        lazy_dir_build(d, relay);
        chain_late(d);
        __atomic_store_n(&d.state, 2, __ATOMIC_RELEASE);
        __atomic_sub_fetch(&lazy_unbuilt_count, 1, __ATOMIC_ACQ_REL);
        syscall(SYS_futex, &d.state, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
        tt_nosuspend_leave();
    } else {
        tt_nosuspend_leave();
        while ((st = __atomic_load_n(&d.state, __ATOMIC_ACQUIRE)) != 2) {
            tt_nosuspend_enter(); tt_ns_blocked++; __atomic_signal_fence(__ATOMIC_SEQ_CST);
            if (__builtin_expect(tt_suspend_pending != 0, 0) && tt_stop_due()) {
                tt_ns_blocked--; tt_nosuspend_leave();
                continue;
            }
            tt_promote_nested_suspend();
            syscall(SYS_futex, &d.state, FUTEX_WAIT_PRIVATE, st, NULL, NULL, 0);
            __atomic_signal_fence(__ATOMIC_SEQ_CST); tt_ns_blocked--; tt_nosuspend_leave();
        }
    }
}
/* test hook: the first thread that finds two images with the same bits writes 1 to *image_gate and waits for the 2 (10 s) */
static volatile LONG *image_gate;
static WINAPI BOOL tt_TitaniaImageGate(volatile LONG *gate) { __atomic_store_n(&image_gate, gate, __ATOMIC_RELEASE); return TRUE; }
TT_EXPORTS("kernel32", loader_image_gate, TT_X(TitaniaImageGate))
static void image_gate_wait(void)
{
    volatile LONG *gate = __atomic_exchange_n(&image_gate, nullptr, __ATOMIC_ACQ_REL);
    if (!gate) return;
    __atomic_store_n(gate, 1, __ATOMIC_RELEASE);
    for (int ms = 0; ms < 10000 && __atomic_load_n(gate, __ATOMIC_ACQUIRE) != 2; ms++) usleep(1000);
}
/* [addr, addr + len) touches a directory/thunk/pdata/reloc/table page not built yet: build it (true: the caller may
 * retry the access). Runs in the fault handler of a thread that read the directory: no locks, the export tables are
 * fixed. The builder cannot be suspended halfway (SuspendThread waits for it); another thread that reads meanwhile
 * sleeps on the state (futex), it does not spin. */
extern "C" bool tt_lazy_export_dir(const void *addr, size_t len)
{
    if (__builtin_expect(__atomic_load_n(&lazy_unbuilt_count, __ATOMIC_ACQUIRE) <= 0, 1)) return false;
    uintptr_t a = (uintptr_t)addr;
    uintptr_t e = a + (len ? len : 1);
    if (e <= a) return false;   /* wraparound (e.g. addr == (void *)-1, len == 0) */
    if (e <= __atomic_load_n(&lazy_unbuilt_lo, __ATOMIC_ACQUIRE) ||
        a >= __atomic_load_n(&lazy_unbuilt_hi, __ATOMIC_ACQUIRE))
        return false;
    int n = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE);
    /* VirtualProtect and VirtualQuery ask for every address of a program, and the program's own memory lies between the
     * builtins: one look tells which image is there, however many are loaded (bug: each was compared, 45 instructions a DLL).
     * Whoever comes first after a load enters it here; two at once enter the same. An entry stays for good: another thread
     * may be reading that image while a second one with the same bits comes in. */
    static uint32_t image_at[0x10000];   /* by bits 16 to 31 of the address: the image's place in lazy_dirs + 1 */
    static int entered;
    static bool ambiguous;   /* (x64) two images with the same bits: all are compared */
    for (int i = __atomic_load_n(&entered, __ATOMIC_ACQUIRE); i < n; i++) {
        uintptr_t base = (uintptr_t)lazy_dir_at(i).base, last = (base + lazy_dir_at(i).layout.size - 1) >> 16;
        for (uintptr_t g = base >> 16; g <= last; g++) {
            uint32_t was = 0;
            if (!__atomic_compare_exchange_n(&image_at[g & 0xFFFF], &was, (uint32_t)(i + 1), false, __ATOMIC_RELEASE, __ATOMIC_RELAXED) && was != (uint32_t)(i + 1)) {
                image_gate_wait();
                __atomic_store_n(&ambiguous, true, __ATOMIC_RELAXED);
            }
        }
        __atomic_store_n(&entered, i + 1, __ATOMIC_RELEASE);
    }
    auto build = [&](lazy_dir &d) {
        if (__atomic_load_n(&d.state, __ATOMIC_ACQUIRE) == 2) return false;   /* built: a fault there is a real one (a write) */
        const builtin_layout &L = d.layout;
        auto touches = [&](uintptr_t lo, size_t span) { return span != 0 && a < lo + span && e > lo; };
        uintptr_t base = (uintptr_t)d.base;
        if (!touches(base + L.thunk_rva, L.thunk_end - L.thunk_rva) && !touches(base + L.dir_rva, L.dir_end - L.dir_rva) &&
            !(L.pdata_rva && touches(base + L.pdata_rva, L.pdata_span)) && !touches((uintptr_t)d.table, L.table_span) &&
            !(L.reloc_rva && touches(base + L.reloc_rva, L.reloc_span)))
            return false;
        lazy_dir_ensure(d, false);
        return true;
    };
    bool hit = false;
    uintptr_t g = a >> 16, last = (e - 1) >> 16;
    /* a large range: comparing every image costs less than a look at each 64 KB */
    if (__builtin_expect(last - g > 10u * n || __atomic_load_n(&ambiguous, __ATOMIC_RELAXED), 0)) {
        for (int i = 0; i < n; i++) hit |= build(lazy_dir_at(i));
        return hit;
    }
    for (; g <= last; g++)
        if (uint32_t i = __atomic_load_n(&image_at[g & 0xFFFF], __ATOMIC_ACQUIRE)) hit |= build(lazy_dir_at((int)(i - 1)));
    return hit;
}

/* user32's string bundle 1 (ids 0-15): id 2 = "Error", id 13 = "&More Windows..." (Wine user32:resource) */
static std::vector<uint8_t> user32_core_strings()
{
    std::vector<uint8_t> b;
    for (int i = 0; i < 16; i++) {
        const char16_t *t = i == 2 ? u"Error" : i == 13 ? u"&More Windows..." : nullptr;
        uint16_t n = t ? (uint16_t)std::char_traits<char16_t>::length(t) : 0;
        b.insert(b.end(), (const uint8_t *)&n, (const uint8_t *)&n + 2);
        if (n) b.insert(b.end(), (const uint8_t *)t, (const uint8_t *)(t + n));
    }
    return b;
}
/* user32's string bundle 51 (ids 800-815): the MessageBox button texts programs load with LoadString(user32, 800..810) */
static std::vector<uint8_t> user32_button_strings()
{
    std::vector<uint8_t> b;
    for (int i = 0; i < 16; i++) {
        const char16_t *t = i < 11 ? tt_mb_button_text[i] : nullptr;
        uint16_t n = t ? (uint16_t)std::char_traits<char16_t>::length(t) : 0;
        b.insert(b.end(), (const uint8_t *)&n, (const uint8_t *)&n + 2);
        if (n) b.insert(b.end(), (const uint8_t *)t, (const uint8_t *)(t + n));
    }
    return b;
}
/* Build a real PE .rsrc section for a builtin DLL (RT_STRING for user32, RT_MESSAGETABLE for ntdll/kernelbase/kernel32,
 * RT_VERSION for every one: protectors read VS_VERSION_INFO of system DLLs mapped AS_IMAGE_RESOURCE, AION 2's NCGuard),
 * identical in memory and tt_builtin_image_file.
 * Types and names in ascending id order, as the resource directory needs. Never called in a signal handler. */
extern const uint8_t *tt_builtin_taskschd_tlb(size_t *len);
static std::vector<uint8_t> builtin_rsrc_build(const char *lname, uint32_t rsrc_rva)
{
    struct rsrc_item { const char *type_name; uint16_t type_id, name_id; std::vector<uint8_t> data; };
    std::vector<rsrc_item> items;
    /* Named resource types precede numeric ID types in PE .rsrc root directories. */
    if (!strcmp(lname, "taskschd")) {
        size_t tlb_len = 0;
        const uint8_t *tlb = tt_builtin_taskschd_tlb(&tlb_len);
        if (tlb && tlb_len) items.push_back({ "TYPELIB", 0, 1, std::vector<uint8_t>(tlb, tlb + tlb_len) });
    }
    if (!strcmp(lname, "user32")) {
        /* Minimal valid 16x16 32bpp DIB RT_ICON (id 1) + RT_GROUP_ICON (id 100) for EnumResourceNames/LookupIconIdFromDirectory */
        std::vector<uint8_t> ico(40 + 16 * 16 * 4 + 16 * 4, 0);
        auto p16 = [](uint8_t *p, uint16_t v) { memcpy(p, &v, 2); };
        auto p32 = [](uint8_t *p, uint32_t v) { memcpy(p, &v, 4); };
        p32(&ico[0], 40); p32(&ico[4], 16); p32(&ico[8], 32);
        p16(&ico[12], 1); p16(&ico[14], 32); p32(&ico[20], 16 * 16 * 4 + 16 * 4);
        items.push_back({ nullptr, 3 /* RT_ICON */, 1, std::move(ico) });
        items.push_back({ nullptr, 6 /* RT_STRING */, 1, user32_core_strings() });
        items.push_back({ nullptr, 6 /* RT_STRING */, 800 / 16 + 1, user32_button_strings() });
    }
    const char *dll_stem = eat_dll_stem(lname);
    if (!strcmp(dll_stem, "comctl32")) {
        /* IDD_PROPSHEET (1006) RT_DIALOG resource (propsheet.c:87, 92; <= 512 bytes so 2*size <= HeapSize(1024)) */
        static const uint16_t idd_propsheet[] = {
            0x00C8, 0x80C8, /* style: WS_POPUP|WS_CAPTION|WS_SYSMENU|DS_MODALFRAME|DS_SETFONT|DS_3DLOOK */
            0x0000, 0x0001, /* exstyle: WS_EX_CONTROLPARENT */
            0, 0, 0, 200, 150, /* cdit, x, y, cx, cy */
            0, 0, 0,        /* menu, class, title */
            8, 'M','S',' ','S','h','e','l','l',' ','D','l','g', 0, /* pointsize, font */
        };
        const uint8_t *p = (const uint8_t *)idd_propsheet;
        items.push_back({ nullptr, 5 /* RT_DIALOG */, 1006, std::vector<uint8_t>(p, p + sizeof idd_propsheet) });
    }
    std::vector<uint8_t> mt = tt_builtin_messagetable(dll_stem);
    if (!mt.empty()) items.push_back({ nullptr, 11 /* RT_MESSAGETABLE */, 1, std::move(mt) });
    if (!strcmp(lname, "user32")) {
        std::vector<uint8_t> grp(6 + 14, 0);
        uint16_t one = 1, bpp = 32;
        uint32_t sz = 40 + 16 * 16 * 4 + 16 * 4;
        memcpy(&grp[2], &one, 2); memcpy(&grp[4], &one, 2);
        grp[6] = 16; grp[7] = 16;
        memcpy(&grp[10], &one, 2); memcpy(&grp[12], &bpp, 2);
        memcpy(&grp[14], &sz, 4); memcpy(&grp[18], &one, 2);
        items.push_back({ nullptr, 14 /* RT_GROUP_ICON */, 100, std::move(grp) });
    }
    std::string dll = std::string(dll_stem) + (lname_has_ext(dll_stem) ? "" : ".dll");
    std::vector<uint8_t> ver = tt_version_synth(is_comctl32_v6_lname(lname) ? "comctl32_v6.dll" : dll.c_str());
    if (!ver.empty()) items.push_back({ nullptr, 16 /* RT_VERSION */, 1, std::move(ver) });
    if (items.empty()) return {};

    /* Group consecutive items by type (named types first, then ascending type_id / name_id). */
    struct type_grp { const char *type_name; uint16_t type_id; uint32_t first, count; uint32_t dir_off, str_off; };
    std::vector<type_grp> groups;
    uint32_t n_named = 0;
    for (uint32_t i = 0; i < items.size(); i++) {
        bool same = !groups.empty() &&
                    (!groups.back().type_name == !items[i].type_name) &&
                    (items[i].type_name ? !strcmp(groups.back().type_name, items[i].type_name)
                                        : groups.back().type_id == items[i].type_id);
        if (!same) {
            groups.push_back({ items[i].type_name, items[i].type_id, i, 1, 0, 0 });
            if (items[i].type_name) n_named++;
        } else groups.back().count++;
    }
    const uint32_t nt = (uint32_t)groups.size();
    const uint32_t ni = (uint32_t)items.size();
    uint32_t at = 16u + 8u * nt;   /* past root directory */
    for (auto &g : groups) { g.dir_off = at; at += 16u + 8u * g.count; }
    std::vector<uint32_t> name_dir(ni), entry(ni), data_off(ni);
    for (uint32_t i = 0; i < ni; i++) { name_dir[i] = at; at += 24; }
    for (uint32_t i = 0; i < ni; i++) { entry[i] = at; at += 16; }
    for (auto &g : groups) if (g.type_name) { g.str_off = at; at += 2u + 2u * (uint32_t)strlen(g.type_name); }
    for (uint32_t i = 0; i < ni; i++) { at = (at + 15u) & ~15u; data_off[i] = at; at += (uint32_t)items[i].data.size(); }
    std::vector<uint8_t> rs(at, 0);
    auto w16 = [&](uint32_t off, uint16_t v) { memcpy(&rs[off], &v, 2); };
    auto w32 = [&](uint32_t off, uint32_t v) { memcpy(&rs[off], &v, 4); };
    w16(12, (uint16_t)n_named);        /* root NumberOfNamedEntries */
    w16(14, (uint16_t)(nt - n_named)); /* root NumberOfIdEntries */
    for (uint32_t gi = 0; gi < nt; gi++) {
        const auto &g = groups[gi];
        if (g.type_name) {
            w32(16u + 8u * gi, g.str_off | 0x80000000u);
            size_t sl = strlen(g.type_name);
            w16(g.str_off, (uint16_t)sl);
            for (size_t c = 0; c < sl; c++) w16(g.str_off + 2u + 2u * (uint32_t)c, (uint8_t)g.type_name[c]);
        } else {
            w32(16u + 8u * gi, g.type_id);
        }
        w32(16u + 8u * gi + 4u, g.dir_off | 0x80000000u);
        w16(g.dir_off + 14u, (uint16_t)g.count);
        for (uint32_t k = 0; k < g.count; k++) {
            uint32_t i = g.first + k;
            w32(g.dir_off + 16u + 8u * k, items[i].name_id);
            w32(g.dir_off + 20u + 8u * k, name_dir[i] | 0x80000000u);
            w16(name_dir[i] + 14u, 1);
            w32(name_dir[i] + 16u, 0x0409);   /* en-US */
            w32(name_dir[i] + 20u, entry[i]);
            w32(entry[i], rsrc_rva + data_off[i]);
            w32(entry[i] + 4u, (uint32_t)items[i].data.size());
            if (!items[i].data.empty()) memcpy(rs.data() + data_off[i], items[i].data.data(), items[i].data.size());
        }
    }
    return rs;
}

/* an .rsrc of rsrc_size bytes at L.rsrc_rva, then (export directory) .reloc, .data and its table */
static void layout_rsrc(builtin_layout &L, uint32_t rsrc_size)
{
    L.rsrc_size = rsrc_size;
    L.rsrc_span = (rsrc_size + 0xFFFu) & ~0xFFFu;
    L.size = (size_t)L.rsrc_rva + L.rsrc_span;
    if (!L.dir) return;
    if (L.reloc_span != 0) {
        L.reloc_rva = (uint32_t)L.size;
        L.size += L.reloc_span;
    } else {
        L.no_fixups_rva = L.dir_end - 16u;
    }
    L.data_rva = (uint32_t)L.size;
    L.table_rva = L.data_rva + ((L.body || L.nt_body || L.w32_data || L.u32_data || (TT_64 && L.raise)) ? 0x1000u : 0u);
    L.size = (size_t)L.table_rva + L.table_span;
}
/* The layout of a builtin's image, the same in memory and in its system32/SysWOW64 file (tt_builtin_image_file).
 * API sets stay header-only (4 KiB); builtins without exportable code symbols are their header page and an .rsrc
 * (RT_VERSION) at 0x1000. All other builtins follow real
 * Windows PE section order:
 *   .text  (Section[0], RVA 0x1000, BaseOfCode = 0x1000): export thunks, x64 syscall stubs, kernelbase RaiseException,
 *          ntdll nt_body, x64 kernel32 GetProcAddress body
 *   .rdata (Section[1]): export directory + strings + x64 leaf UNWIND_INFO
 *   .pdata (Section[2], x64): sorted RUNTIME_FUNCTION table
 *   .rsrc  (all but API sets): RT_VERSION, user32's RT_STRING, ntdll/kernelbase/kernel32's RT_MESSAGETABLE
 *   .reloc (i386): HIGHLOW relocations for .text thunks & nt_body
 *   .data  (last): ntdll/kernel32/win32u body pointer/data page + thunk function pointer table */
static builtin_layout layout_of(const char *lname, bool dir_slot, uint32_t rsrc_size = 0, builtin_eat_plan *keep = nullptr,
                                int stubs_override = -1, bool skip_pre = false)
{
    builtin_layout L = {};
    uint32_t thunk_span = 0, dir_span = 0, pdata_span = 0;
    if (dir_slot && is_base_dll(lname)) {
        L.dir = true;
        thunk_span = LAZY_THUNK_SPAN;
        dir_span = LAZY_DIR_SPAN;
        pdata_span = LAZY_PDATA_SPAN;
        L.table_span = LAZY_TABLE;
        L.reloc_span = (TT_64 && is_core_wine_dll(lname)) ? 0x1000u : LAZY_RELOC;
    } else if (dir_slot) {
        if (lazy_dir_measure(lname, &dir_span, &thunk_span, &pdata_span, &L.table_span, &L.reloc_span, keep, skip_pre))
            L.dir = true;
    }
    if (!L.dir) { L.rsrc_rva = 0x1000; layout_rsrc(L, rsrc_size); return L; }   /* the header page [+ .rsrc] */
    L.size = LAZY_TEXT_AT;
    L.raise = !strcmp(lname, "kernelbase");
    L.nt_body = !strcmp(lname, "ntdll");
    L.u32_data = !strcmp(lname, "user32");
#ifdef __x86_64__
    extern bool tt_syscall_stubs_active(void);
    L.stubs = stub_set(lname) >= 0 && (stubs_override >= 0 ? stubs_override != 0 : tt_syscall_stubs_active());
#else
    (void)stubs_override;
#endif
#ifdef __x86_64__
    if (L.stubs) {
        /* Place syscall stubs FIRST in .text (at LAZY_TEXT_AT, before export thunks) so all
         * Nt* / Zw* syscall stubs 0..NSYS-1 sit contiguously in ascending SSN order ahead of
         * non-syscall Nt* / Ntdll* exports (RVA-sorted SSN resolver parity). */
        L.stubs_rva = (uint32_t)L.size;
        L.stubs_span = (uint32_t)tt_syscall_stub_span(stub_set(lname));
        L.size += L.stubs_span;
    }
#else
    L.w32_data = wow64_gate_off(lname) == 0;
#endif
    L.thunk_rva = (uint32_t)L.size;
    L.thunk_end = L.thunk_rva + thunk_span;
    L.n_procs = (uint32_t)image_proc_count(lname);
    L.size = L.thunk_end;
    if (L.raise) { L.raise_rva = (uint32_t)L.size; L.size += 0x1000; }
    if (L.nt_body) { L.nt_body_rva = (uint32_t)L.size; L.size += 0x1000; }
    if (L.u32_data) { L.u32_kcb_rva = (uint32_t)L.size; L.size += 0x1000; }
#ifdef __x86_64__
    L.body = !strcmp(lname, "kernel32");
    if (L.body) { L.body_rva = (uint32_t)L.size; L.size += 0x1000; }
#endif
    L.text_end = (uint32_t)L.size;
    L.dir_rva = L.text_end;
    L.dir_end = L.dir_rva + dir_span;
    L.unwind_rva = TT_64 ? (L.dir_end - RDATA_TAIL) : 0u;
    L.kb_imp_rva = (TT_64 && L.raise) ? (L.dir_end - 0x2000u) : 0u;
    L.sh_imp_rva = !strcmp(lname, "shell32") ? (L.dir_end - RDATA_TAIL - SH_IMP_RESERVE) : 0u;
    L.k32_imp_rva = !strcmp(lname, "kernel32") ? (L.dir_end - RDATA_TAIL - EMPTY_IMP_RESERVE - K32_IMP_RESERVE) : 0u;
    L.size = L.dir_end;
    if (pdata_span) {
        L.pdata_rva = (uint32_t)L.size;
        L.pdata_span = pdata_span;
        L.size += L.pdata_span;
    }
    L.rsrc_rva = (uint32_t)L.size;
    layout_rsrc(L, rsrc_size);
    return L;
}
/* the layout and .rsrc of a builtin (every one but an API set): built at its RVA, then the sections after it placed */
static builtin_layout layout_with_rsrc(const char *lname, bool dir_slot, std::vector<uint8_t> &rsrc,
                                       builtin_eat_plan *keep = nullptr, int stubs_override = -1)
{
    if (dir_slot) warm_builtin_export_index();
    builtin_layout L = layout_of(lname, dir_slot, 0, keep, stubs_override);
    if (!is_apiset_name(lname)) {
        rsrc = builtin_rsrc_build(lname, L.rsrc_rva);
        if (!L.dir && !rsrc.empty()) {   /* no .rdata: no_fixups_block follows the resources */
            const size_t at = (rsrc.size() + 3) & ~(size_t)3;
            rsrc.resize(at + NO_FIXUPS_LEN);
            no_fixups_block(rsrc.data() + at, L.rsrc_rva);
            L.no_fixups_rva = L.rsrc_rva + (uint32_t)at;
        }
        layout_rsrc(L, (uint32_t)rsrc.size());
    }
    return L;
}
/* Build-time serialization (gen/gen_base_eat.py) and --check-exports verification of tt_base_eat_blob. */
static uint32_t base_eat_ptr_off(const void *fn, const char *ctx)
{
    if (!fn) return BASE_EAT_NO_FN;
    if (!addr_in_titania(fn)) {
        if (!is_code(fn)) return BASE_EAT_DYN_DATA;
        fprintf(stderr, "gen_base_eat: %s pointer %p outside Titania image [%p, %p)\n", ctx, fn, (void *)__executable_start, (void *)_end);
        _exit(1);
    }
    uintptr_t off = (uintptr_t)fn - (uintptr_t)__executable_start;
    if (off >= (uintptr_t)BASE_EAT_DYN_DATA) {
        fprintf(stderr, "gen_base_eat: %s pointer %p offset out of range\n", ctx, fn);
        _exit(1);
    }
    return (uint32_t)off;
}
static void base_eat_init_syscalls(void)
{
    static bool done;
    if (done) return;
    done = true;
    setenv("TITANIA_SYSCALL_DISPATCH", "0", 1);
    extern void tt_syscall_init(const char *exe);
    tt_syscall_init(nullptr);
}
static void base_eat_dump(const char *out_path)
{
    base_eat_init_syscalls();
    const uint64_t preferred_base = TT_64 ? 0x180000000ull : 0x10000000ull;
    std::vector<uint8_t> blob(sizeof(base_eat_hdr), 0);
    base_eat_hdr hdr = {};
    hdr.magic = BASE_EAT_MAGIC;
    hdr.version = BASE_EAT_VERSION;
    hdr.arch_bits = TT_64 ? 64u : 32u;
    auto add_str = [&](const char *s) -> uint32_t {
        uint32_t off = (uint32_t)blob.size();
        size_t len = strlen(s) + 1u;
        blob.insert(blob.end(), (const uint8_t *)s, (const uint8_t *)s + len);
        return off;
    };
    auto add_vec = [&](const void *data, size_t bytes) -> uint32_t {
        if (!bytes) return 0u;
        while (blob.size() & 3u) blob.push_back(0);
        uint32_t off = (uint32_t)blob.size();
        blob.insert(blob.end(), (const uint8_t *)data, (const uint8_t *)data + bytes);
        return off;
    };
    for (uint32_t d = 0; d < BASE_EAT_NDLLS; d++) {
        const char *lname = base_eat_dlls[d];
        base_eat_dll &dh = hdr.dlls[d];
        builtin_eat_plan plan;
        if (!collect_builtin_exports(lname, plan)) {
            fprintf(stderr, "gen_base_eat: collect_builtin_exports(%s) failed\n", lname);
            _exit(1);
        }
        const bool is_ntdll = !strcmp(lname, "ntdll");
        const bool is_base = is_base_dll(lname);
        dh.n_names = (uint32_t)plan.n_names;
        dh.n_ord_ex = (uint32_t)plan.n_ord_ex;
        dh.n_ord_unique = (uint32_t)plan.n_ord_unique;
        dh.num_funcs = plan.num_funcs;
        dh.strings = (uint32_t)plan.strings;

        std::vector<base_eat_named> named(plan.n_names);
        std::unordered_map<void *, uint32_t> first_fn;
        char fbuf[160];
        for (size_t i = 0; i < plan.n_names; i++) {
            const char *en = plan.ex[i]->name;
            void *fn = plan.ex[i]->fn;
            const char *fwd = plan.forwarder(lname, i, fbuf, sizeof fbuf);
            named[i].name_off = add_str(en);
            named[i].fn_off = fwd ? BASE_EAT_NO_FN : base_eat_ptr_off(fn, en);
            named[i].slot = plan.slot[i];
            named[i].fwd_off = fwd ? add_str(fwd) : 0u;
            named[i].same_fn_slot = UINT32_MAX;
            named[i].rva[0] = named[i].rva[1] = 0u;
            named[i].flags = 0u;
            if (!fwd && is_code(fn)) {
                if (is_ntdll && en[0] == 'Z' && en[1] == 'w' && en[2] >= 'A' && en[2] <= 'Z') {
                    size_t lo = 0, hi = i;
                    while (lo < hi) {
                        size_t mid = (lo + hi) / 2;
                        const char *m = plan.ex[mid]->name;
                        int c = m[0] != 'N' ? (int)(unsigned char)m[0] - 'N'
                              : m[1] != 't' ? (int)(unsigned char)m[1] - 't'
                              : strcmp(m + 2, en + 2);
                        if (!c) {
                            if (plan.ex[mid]->fn == fn) named[i].same_fn_slot = plan.slot[mid];
                            break;
                        }
                        if (c < 0) lo = mid + 1; else hi = mid;
                    }
                } else if (!is_base) {
                    auto it = first_fn.find(fn);
                    if (it == first_fn.end()) first_fn.emplace(fn, plan.slot[i]);
                    else named[i].same_fn_slot = it->second;
                }
            }
        }
        std::vector<base_eat_ord> ords(plan.n_ord_ex);
        for (size_t k = 0; k < plan.n_ord_ex; k++) {
            ords[k].ordinal = plan.ord_ex[k].ordinal;
            ords[k].alias_of = plan.ord_ex[k].alias_of;
            ords[k].fn_off = base_eat_ptr_off(plan.ord_ex[k].fn, lname);
        }
        std::vector<base_eat_alias> sec_ords;
        const char *dll_stem = eat_dll_stem(lname);
        for (const auto *p = plan.own; p != plan.own_end; p++) {
            if (!tt_str_is(p->dll, dll_stem)) continue;
            size_t lo = 0, hi = plan.n_names;
            while (lo < hi) {
                size_t mid = (lo + hi) / 2;
                int c = strcmp(plan.ex[mid]->name, p->name);
                if (!c) {
                    uint32_t s = (uint32_t)(p->ordinal - 1);
                    if (s != plan.slot[mid] && s < plan.num_funcs) sec_ords.push_back({ s, plan.slot[mid] });
                    break;
                }
                if (c < 0) lo = mid + 1; else hi = mid;
            }
        }
        std::vector<uint8_t> rsrc = builtin_rsrc_build(lname, 0);
#ifdef __x86_64__
        const int max_s = stub_set(lname) >= 0 ? 2 : 1;
#else
        const int max_s = 1;
#endif
        const int active_s = max_s - 1;
        std::vector<base_eat_tbl> tbl;
        for (int s = 0; s < max_s; s++) {
            builtin_layout L = layout_of(lname, true, (uint32_t)rsrc.size(), nullptr, s, /*skip_pre=*/true);
            if (s == 0 && !is_base) {
                dh.dir_span = L.dir_end - L.dir_rva;
                dh.thunk_span = L.thunk_end - L.thunk_rva;
                dh.pdata_span = L.pdata_span;
                dh.table_span = L.table_span;
                dh.reloc_span = L.reloc_span;
            }
            dh.dir_rva[s] = L.dir_rva;
            dh.data_rva[s] = L.data_rva;
            dh.table_rva[s] = L.table_rva;
            std::vector<uint8_t> dir(L.dir_end - L.dir_rva, 0);
            uint32_t pdata_bytes = 0, reloc_bytes = 0, lazy_sum = 0;
            if (!lazy_dir_fill(lname, L, L.stubs, dir.data(), nullptr, nullptr, &pdata_bytes, nullptr, false,
                               (uint32_t)preferred_base, nullptr, &reloc_bytes, /*sentinel_table=*/true, &lazy_sum,
                               &plan, /*skip_pre=*/true)) {
                fprintf(stderr, "gen_base_eat: lazy_dir_fill(%s, s=%d) failed\n", lname, s);
                _exit(1);
            }
            dh.pdata_or_reloc[s] = TT_64 ? pdata_bytes : reloc_bytes;
            dh.lazy_sum[s] = lazy_sum;
            const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)dir.data();
            const uint32_t *funcs = (const uint32_t *)(const void *)(dir.data() + (ed->AddressOfFunctions - L.dir_rva));
            for (size_t i = 0; i < plan.n_names; i++) {
                if (named[i].fwd_off) continue;
                uint32_t f = funcs[plan.slot[i]];
                named[i].rva[s] = f;
                if (f >= L.table_rva && f < L.table_rva + L.table_span) named[i].flags |= BASE_EAT_F_TABLE_DATA;
            }
            if (s == active_s) {
                std::vector<uint8_t> tbuf(L.table_span, 0);
                if (!lazy_dir_fill(lname, L, L.stubs, nullptr, nullptr, nullptr, nullptr, tbuf.data(), false,
                                   (uint32_t)preferred_base, nullptr, nullptr, /*sentinel_table=*/false, nullptr,
                                   &plan, /*skip_pre=*/true)) {
                    fprintf(stderr, "gen_base_eat: lazy_dir_fill table(%s) failed\n", lname);
                    _exit(1);
                }
                constexpr size_t PTR = sizeof(void *);
                for (size_t k = 0; k * PTR + PTR <= tbuf.size(); k++) {
                    void *p = nullptr;
                    memcpy(&p, tbuf.data() + k * PTR, PTR);
                    if (p) {
                        uint32_t off = base_eat_ptr_off(p, lname);
                        if (off != BASE_EAT_DYN_DATA) tbl.push_back({ (uint32_t)k, off });
                    }
                }
            }
        }
        dh.named_off = add_vec(named.data(), named.size() * sizeof(base_eat_named));
        dh.ord_off = add_vec(ords.data(), ords.size() * sizeof(base_eat_ord));
        dh.sec_ord_off = add_vec(sec_ords.data(), sec_ords.size() * sizeof(base_eat_alias));
        dh.n_sec_ord = (uint32_t)sec_ords.size();
        dh.tbl_off = add_vec(tbl.data(), tbl.size() * sizeof(base_eat_tbl));
        dh.n_tbl = (uint32_t)tbl.size();
        scratch_unmap(plan.mem, plan.scratch);
    }
    hdr.total_size = (uint32_t)blob.size();
    memcpy(blob.data(), &hdr, sizeof hdr);
    if (blob.size() > BASE_EAT_CAP) {
        fprintf(stderr, "gen_base_eat: blob size %zu exceeds BASE_EAT_CAP %u\n", blob.size(), BASE_EAT_CAP);
        _exit(1);
    }
    int fd;
    do { fd = open(out_path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644); } while (fd < 0 && errno == EINTR);
    if (fd < 0 || !tt_write_all_fd(fd, blob.data(), blob.size())) {
        fprintf(stderr, "gen_base_eat: write %s failed: %s\n", out_path, strerror(errno));
        if (fd >= 0) close(fd);
        _exit(1);
    }
    close(fd);
    _exit(0);
}
static bool base_eat_verify(const char *lname)
{
    base_eat_init_syscalls();
    const base_eat_dll *pre = base_eat_find(lname);
    if (!pre) { printf("tt_base_eat not populated for %s (gen/gen_base_eat.py did not run)\n", lname); return false; }
    builtin_eat_plan plan;
    if (!collect_builtin_exports(lname, plan)) { printf("tt_base_eat: dynamic collect failed for %s\n", lname); return false; }
    bool ok = pre->n_names == plan.n_names && pre->n_ord_ex == plan.n_ord_ex &&
              pre->n_ord_unique == plan.n_ord_unique && pre->num_funcs == plan.num_funcs &&
              pre->strings == plan.strings;
    const base_eat_named *en = (const base_eat_named *)(const void *)(tt_base_eat_blob + pre->named_off);
    char fbuf[160];
    for (size_t i = 0; ok && i < plan.n_names; i++) {
        const char *fwd = plan.forwarder(lname, i, fbuf, sizeof fbuf);
        const char *pfwd = en[i].fwd_off ? base_eat_str(en[i].fwd_off) : nullptr;
        if (strcmp(base_eat_str(en[i].name_off), plan.ex[i]->name) || en[i].slot != plan.slot[i] ||
            (!fwd != !pfwd) || (fwd && strcmp(fwd, pfwd)) ||
            (!fwd && (en[i].fn_off == BASE_EAT_DYN_DATA
                ? (!plan.ex[i]->fn || is_code(plan.ex[i]->fn) || addr_in_titania(plan.ex[i]->fn))
                : base_eat_fn(en[i].fn_off) != plan.ex[i]->fn))) {
            printf("tt_base_eat entry mismatch in %s at %zu (%s)\n", lname, i, plan.ex[i]->name);
            ok = false;
        }
    }
    const uint64_t preferred_base = TT_64 ? 0x180000000ull : 0x10000000ull;
    std::vector<uint8_t> rsrc = builtin_rsrc_build(lname, 0);
#ifdef __x86_64__
    const int max_s = stub_set(lname) >= 0 ? 2 : 1;
#else
    const int max_s = 1;
#endif
    for (int s = 0; ok && s < max_s; s++) {
        builtin_layout L = layout_of(lname, true, (uint32_t)rsrc.size(), nullptr, s, /*skip_pre=*/true);
        uint32_t pdata_bytes = 0, reloc_bytes = 0, lazy_sum = 0;
        if (!lazy_dir_fill(lname, L, L.stubs, nullptr, nullptr, nullptr, &pdata_bytes, nullptr, false,
                           (uint32_t)preferred_base, nullptr, &reloc_bytes, /*sentinel_table=*/true, &lazy_sum,
                           &plan, /*skip_pre=*/true) ||
            pre->dir_rva[s] != L.dir_rva || pre->data_rva[s] != L.data_rva || pre->table_rva[s] != L.table_rva ||
            pre->pdata_or_reloc[s] != (TT_64 ? pdata_bytes : reloc_bytes) || pre->lazy_sum[s] != lazy_sum) {
            printf("tt_base_eat layout/checksum mismatch in %s (s=%d)\n", lname, s);
            ok = false;
        }
    }
    scratch_unmap(plan.mem, plan.scratch);
    return ok;
}
#ifdef __x86_64__
/* kernel32!GetProcAddress on x86-64 is code inside kernel32's image, as on Windows and in Wine, and imports, GetProcAddress
 * and the export directory all give that address: a hook patched over its start (EOS Easy Anti-Cheat's module writes a
 * 14-byte push/mov/ret detour there under Proton) is the GetProcAddress every caller runs. At least 14 bytes of plain,
 * position-independent Win64 prologue instructions precede the tail jump so a hooker that copies the overwritten bytes
 * verbatim into a trampoline and jumps back to gpa + len never hits a RIP-relative operand or int3: mov r8,[rsp] (the
 * caller), Win64 shadow-space saves of rcx/rdx (the ABI gives every caller 32 bytes at [rsp+8]) and reloads that are
 * only padding (a hooker copying up to 24 bytes still copies whole plain instructions), then the
 * indirect tail jump through the pointer at .data + 0x200 (K32_DATA_PTRS_OFF) to the builtin, which still sees the
 * caller at [rsp]. rsp never moves, so the leaf unwind rule is exact at every instruction (no .pdata needed). int3 after it. */
static const uint8_t k32_body_head[] = {
    0x4C, 0x8B, 0x04, 0x24,         /* mov r8, [rsp] */
    0x48, 0x89, 0x4C, 0x24, 0x08,   /* mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,   /* mov [rsp+0x10], rdx (14 bytes through here) */
    0x48, 0x8B, 0x4C, 0x24, 0x08,   /* mov rcx, [rsp+0x08] */
    0x48, 0x8B, 0x54, 0x24, 0x10,   /* mov rdx, [rsp+0x10] */
};
enum : uint32_t { K32_BODY_JMP = sizeof k32_body_head };   /* E8 rel32 here, to K32_BODY_DISP_OFF */
static void k32_body_code(uint8_t *at, uint32_t code_rva, uint32_t ptr_rva)
{
    memset(at, 0xCC, 0x1000);
    memcpy(at, k32_body_head, sizeof k32_body_head);
    /* In-page call to K32_BODY_DISP_OFF so GetProcAddress has zero FF 25 / E9 to host ELF. */
    at[K32_BODY_JMP] = 0xE8;
    int32_t rel = (int32_t)((int64_t)K32_BODY_DISP_OFF - ((int64_t)K32_BODY_JMP + 5));
    memcpy(at + K32_BODY_JMP + 1, &rel, 4);
    uint8_t *dp = at + K32_BODY_DISP_OFF;
    int32_t disp = (int32_t)((int64_t)ptr_rva - ((int64_t)code_rva + K32_BODY_DISP_OFF + 9));
    dp[0] = 0x41; dp[1] = 0x5B;                               /* pop r11 */
    dp[2] = 0x4C; dp[3] = 0x8D; dp[4] = 0x15;                 /* lea r10, [rip + disp] */
    memcpy(dp + 5, &disp, 4);
    dp[9] = 0x41; dp[10] = 0xFF; dp[11] = 0x22;               /* jmp qword ptr [r10] */
    /* Windows-shaped kernel32!BaseThreadInitThunk(ecx=0, rdx=start, r8=arg) frame (sub rsp, 0x28):
     * >=21B straight-line branch-free/RIP-rel-free/0F-1F-free prologue, scrubs rax/r8, calls rdx with rcx=arg,
     * then ends the thread without returning to ntdll's entry frame. */
    uint8_t k32_btit[K32_BTIT_LEN] = {
        0x48, 0x83, 0xEC, 0x28,             /*  0: sub rsp, 0x28 */
        0x48, 0x89, 0x4C, 0x24, 0x08,       /*  4: mov [rsp+0x08], rcx */
        0x48, 0x89, 0x54, 0x24, 0x10,       /*  9: mov [rsp+0x10], rdx (14B) */
        0x4C, 0x89, 0x44, 0x24, 0x18,       /* 14: mov [rsp+0x18], r8  (19B) */
        0x85, 0xC9,                         /* 19: test ecx, ecx       (21B) */
        0x75, 0x16,                         /* 21: jnz +22 (-> 45) */
        0x4C, 0x89, 0xC1,                   /* 23: mov rcx, r8 (arg) */
        0x31, 0xC0,                         /* 26: xor eax, eax */
        0x45, 0x31, 0xC0,                   /* 28: xor r8d, r8d */
        0xFF, 0xD2,                         /* 31: call rdx (start) */
        0x89, 0xC1,                         /* 33: mov ecx, eax */
        0x48, 0x83, 0xC4, 0x28,             /* 35: add rsp, 0x28 */
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, /* 39: jmp [rip + k32_body_ptrs[8]] (tt_guest_thread_return) */
        0xB8, 0x57, 0x00, 0x00, 0x00,       /* 45: mov eax, ERROR_INVALID_PARAMETER */
        0x48, 0x83, 0xC4, 0x28,             /* 50: add rsp, 0x28 */
        0xC3,                               /* 54: ret */
    };
    int32_t gret_disp = (int32_t)((int64_t)ptr_rva + 8 - ((int64_t)code_rva + K32_BODY_BTIT_OFF + 45));
    memcpy(k32_btit + 41, &gret_disp, 4);
    static_assert(K32_BODY_JMP + 5 <= K32_BODY_BTIT_OFF, "k32_btit past GetProcAddress");
    static_assert(K32_BODY_BTIT_OFF + sizeof k32_btit <= K32_BODY_DISP_OFF, "k32_disp past k32_btit");
    memcpy(at + K32_BODY_BTIT_OFF, k32_btit, sizeof k32_btit);
}
/* the body's pointer when kernel32 has no GetProcAddress function (cannot happen in a complete build): fail like a
 * missing export instead of jumping to 0 */
static WINAPI FARPROC k32_body_missing(HMODULE, LPCSTR) { tt_set_last_error(ERROR_PROC_NOT_FOUND); return nullptr; }
static uint8_t *k32_body, *k32_body_base, *k32_body_ptrs;   /* the body, kernel32's module base and pointer page (find_export) */
void *tt_k32_btit_thunk(void) { uint8_t *b = __atomic_load_n(&k32_body, __ATOMIC_ACQUIRE); return b ? b + K32_BODY_BTIT_OFF : nullptr; }
/* ntdll's in-image entry thunks on x86-64: 24 bytes of plain, register/flag/memory-preserving instructions
 * (hookable without relocating a RIP-relative jmp, matching k32_body_code), then jmp [rip + disp] through the
 * pointer slots at ptr_rva (.data + 0x200, NT_DATA_PTRS_OFF: slot 0 RtlUserThreadStart, 1 TppWorkerThread,
 * 2 TppWaiterpThread, 3 KiUserExceptionDispatcher, 4 KiUserApcDispatcher, 5 LdrInitializeThunk), plus in-image
 * int3;ret stubs for DbgUserBreakPoint and DbgBreakPoint. Disk bytes match memory. */
static_assert(NT_BODY_JMP + 6 <= NT_BODY_TPW_OFF - NT_BODY_UTS_OFF, "nt_body thunk fits its slot");
static constexpr uint8_t nt_kuad_head[NT_BODY_JMP] = {
    0x48, 0x8B, 0x0C, 0x24,                   /*  0: mov rcx, [rsp] */
    0x48, 0x8B, 0x54, 0x24, 0x08,             /*  4: mov rdx, [rsp+0x8] */
    0x4C, 0x8B, 0x44, 0x24, 0x10,             /*  9: mov r8, [rsp+0x10] */
    0x48, 0x8B, 0x44, 0x24, 0x18,             /* 14: mov rax, [rsp+0x18] */
    0x49, 0x89, 0xE1,                         /* 19: mov r9, rsp */
    0xFC,                                     /* 22: cld */
    0x90,                                     /* 23: nop */
};
static constexpr uint8_t nt_kucb_head[NT_BODY_JMP] = {
    0x48, 0x89, 0x4C, 0x24, 0x08,             /*  0: mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,             /*  5: mov [rsp+0x10], rdx */
    0x4C, 0x89, 0x44, 0x24, 0x18,             /* 10: mov [rsp+0x18], r8  (15B) */
    0x48, 0x8B, 0x44, 0x24, 0x08,             /* 15: mov rax, [rsp+0x08] (20B) */
    0x48, 0x85, 0xC0,                         /* 20: test rax, rax */
    0xFC,                                     /* 23: cld (24B straight-line) */
};
static constexpr uint8_t nt_ldr_head[NT_BODY_JMP] = {
    0x48, 0x83, 0xEC, 0x28,                   /*  0: sub rsp, 0x28 (matches L.unwind_rva+20; below CONTEXT) */
    0x48, 0x89, 0x4C, 0x24, 0x08,             /*  4: mov [rsp+0x08], rcx */
    0x48, 0x89, 0x54, 0x24, 0x10,             /*  9: mov [rsp+0x10], rdx (14B) */
    0x4C, 0x89, 0x44, 0x24, 0x18,             /* 14: mov [rsp+0x18], r8  (19B) */
    0x48, 0x85, 0xC9,                         /* 19: test rcx, rcx */
    0xFC,                                     /* 22: cld */
    0x90,                                     /* 23: nop (24B straight-line) */
};
static void nt_body_code(uint8_t *at, uint32_t code_rva, uint32_t ptr_rva, bool wine_sig = false)
{
    memset(at, 0xCC, 0x1000);
    auto emit = [&](uint32_t off, uint32_t slot_off) {
        memcpy(at + off, tt_nt_win64_thunk_head, NT_BODY_JMP);
        at[off + NT_BODY_JMP] = 0xFF; at[off + NT_BODY_JMP + 1] = 0x25;
        int32_t d = (int32_t)((int64_t)ptr_rva + (int64_t)slot_off - ((int64_t)code_rva + off + NT_BODY_JMP + 6));
        memcpy(at + off + NT_BODY_JMP + 2, &d, 4);
    };
    /* RtlUserThreadStart (x64): 24B straight-line Win64 prologue (sub rsp, 0x48 matches L.unwind_rva+12,
     * zero RIP-rel/branch/0F 1F), keeping FF 25 [rip + nt_body_ptrs[0x00]] at +24 -> NT_BODY_ENTRY_OFF + 13. */
    {
        uint8_t uts[30] = {
            0x48, 0x83, 0xEC, 0x48,                   /*  0: sub rsp, 0x48 */
            0x48, 0x89, 0x4C, 0x24, 0x20,             /*  4: mov [rsp+0x20], rcx (start) */
            0x48, 0x89, 0x54, 0x24, 0x28,             /*  9: mov [rsp+0x28], rdx (arg; 14B) */
            0x49, 0x89, 0xD0,                         /* 14: mov r8, rdx (arg) */
            0x48, 0x89, 0xCA,                         /* 17: mov rdx, rcx (start) */
            0x48, 0x31, 0xC9,                         /* 20: xor rcx, rcx */
            0x90,                                     /* 23: nop */
            0xFF, 0x25, 0, 0, 0, 0,                   /* 24: jmp [rip + nt_body_ptrs[0x00]] */
        };
        int32_t uts_jmp_disp  = (int32_t)((int64_t)ptr_rva + 0x00 - ((int64_t)code_rva + NT_BODY_UTS_OFF + 30));
        memcpy(uts + 26, &uts_jmp_disp, 4);
        memcpy(at + NT_BODY_UTS_OFF, uts, sizeof uts);
    }
    emit(NT_BODY_TPW_OFF, 0x08);
    emit(NT_BODY_TPWAIT_OFF, 0x10);
    at[NT_BODY_RET_OFF] = 0xC3;   /* ret: MD5* fault PC inside ntdll.dll */
    /* KiUserExceptionDispatcher (x64): exact Windows 10/11 sequence:
     *   cld; mov rax, [rip+Wow64PrepareForException]; test rax, rax; jz +0x0F;
     *   mov rcx, rsp; add rcx, 0x4f0; mov rdx, rsp; call rax;
     *   mov rcx, rsp; add rcx, 0x4f0; mov rdx, rsp; call <in-image RtlDispatchException thunk>; ud2
     * No sub rsp, 0x20 around call rax: CONTEXT starts at [rsp] and its P1Home..P6Home (0x30 bytes)
     * serve as the Win64 shadow space so [rsp+8] == &CONTEXT inside Wow64PrepareForException. */
    {
        static_assert(NT_DATA_WOW64_EXC_OFF + 8 <= NT_DATA_FLTUSED_OFF, "Wow64PrepareForException fits before _fltused");
        static_assert(NT_KUED_LEN <= NT_BODY_KUAD_OFF - NT_BODY_KUED_OFF, "KiUserExceptionDispatcher fits its slot");
        static_assert(NT_KUED_WINE_LEN <= NT_KUED_LEN, "Proton KiUserExceptionDispatcher fits KUED pdata span");
        uint8_t *k = at + NT_BODY_KUED_OFF;
        uint32_t wow_rva = ptr_rva - NT_DATA_PTRS_OFF + NT_DATA_WOW64_EXC_OFF;
        int32_t wow_disp = (int32_t)((int64_t)wow_rva - ((int64_t)code_rva + NT_BODY_KUED_OFF + 8));
        k[0] = 0xFC; k[1] = 0x48; k[2] = 0x8B; k[3] = 0x05;
        memcpy(k + 4, &wow_disp, 4);
        if (wine_sig) {
            /* Proton 11 sequence: lea rcx, [rsp+0x4f0]; mov rdx, rsp; ...; call RtlDispatchException; int3 */
            static const uint8_t mid_wine[] = {
                0x48, 0x85, 0xC0,                               /* +08: test rax, rax */
                0x74, 0x0D,                                     /* +0B: jz +13 -> +1A */
                0x48, 0x8D, 0x8C, 0x24, 0xF0, 0x04, 0x00, 0x00, /* +0D: lea rcx, [rsp+0x4f0] */
                0x48, 0x89, 0xE2,                               /* +15: mov rdx, rsp */
                0xFF, 0xD0,                                     /* +18: call rax */
                0x48, 0x8D, 0x8C, 0x24, 0xF0, 0x04, 0x00, 0x00, /* +1A: lea rcx, [rsp+0x4f0] */
                0x48, 0x89, 0xE2,                               /* +22: mov rdx, rsp */
            };
            static_assert(8 + sizeof mid_wine == NT_KUED_WINE_CALL_OFF, "Proton KUED call offset");
            static_assert(NT_KUED_WINE_CALL_OFF + 6 == NT_KUED_WINE_LEN, "Proton KUED length");
            int32_t call_rel = (int32_t)((int64_t)NT_BODY_RTLDISP_OFF - ((int64_t)NT_BODY_KUED_OFF + NT_KUED_WINE_CALL_OFF + 5));
            memcpy(k + 8, mid_wine, sizeof mid_wine);
            k[NT_KUED_WINE_CALL_OFF] = 0xE8;
            memcpy(k + NT_KUED_WINE_CALL_OFF + 1, &call_rel, 4);
            k[NT_KUED_WINE_CALL_OFF + 5] = 0xCC; /* int3 */
        } else {
            static const uint8_t mid[] = {
                0x48, 0x85, 0xC0,                               /* +08: test rax, rax */
                0x74, 0x0F,                                     /* +0B: jz +15 -> +1C */
                0x48, 0x8B, 0xCC,                               /* +0D: mov rcx, rsp (Windows encoding) */
                0x48, 0x81, 0xC1, 0xF0, 0x04, 0x00, 0x00,       /* +10: add rcx, 0x4f0 (ExceptionRecord) */
                0x48, 0x8B, 0xD4,                               /* +17: mov rdx, rsp (Context, Windows encoding) */
                0xFF, 0xD0,                                     /* +1A: call rax */
                0x48, 0x8B, 0xCC,                               /* +1C: mov rcx, rsp (Windows encoding) */
                0x48, 0x81, 0xC1, 0xF0, 0x04, 0x00, 0x00,       /* +1F: add rcx, 0x4f0 (ExceptionRecord) */
                0x48, 0x8B, 0xD4,                               /* +26: mov rdx, rsp (Context, Windows encoding) */
            };
            static_assert(8 + sizeof mid == NT_KUED_CALL_OFF, "KiUserExceptionDispatcher call offset");
            static_assert(NT_KUED_CALL_OFF + 7 == NT_KUED_LEN, "KiUserExceptionDispatcher length");
            int32_t call_rel = (int32_t)((int64_t)NT_BODY_RTLDISP_OFF - ((int64_t)NT_BODY_KUED_OFF + NT_KUED_CALL_OFF + 5));
            memcpy(k + 8, mid, sizeof mid);
            k[NT_KUED_CALL_OFF] = 0xE8;
            memcpy(k + NT_KUED_CALL_OFF + 1, &call_rel, 4);
            k[NT_KUED_CALL_OFF + 5] = 0x0F; k[NT_KUED_CALL_OFF + 6] = 0x0B; /* ud2 */
        }
    }
    /* KiUserApcDispatcher (x64): Proton 11 22-byte prologue + cld; nop; jmp [rip + nt_body_ptrs[0x20]] at +24. */
    {
        uint8_t kuad[NT_BODY_JMP + 6];
        memcpy(kuad, nt_kuad_head, NT_BODY_JMP);
        kuad[NT_BODY_JMP] = 0xFF; kuad[NT_BODY_JMP + 1] = 0x25;
        int32_t kuad_disp = (int32_t)((int64_t)ptr_rva + 0x20 - ((int64_t)code_rva + NT_BODY_KUAD_OFF + 30));
        memcpy(kuad + NT_BODY_JMP + 2, &kuad_disp, 4);
        memcpy(at + NT_BODY_KUAD_OFF, kuad, sizeof kuad);
    }
    /* LdrInitializeThunk (x64): non-sled Proton-shaped TEB/PEB prologue preserving CONTEXT* (rcx) & rsp + jmp [rip + nt_body_ptrs[0x28]]. */
    {
        uint8_t ldr[NT_BODY_JMP + 6];
        memcpy(ldr, nt_ldr_head, NT_BODY_JMP);
        ldr[NT_BODY_JMP] = 0xFF; ldr[NT_BODY_JMP + 1] = 0x25;
        int32_t ldr_disp = (int32_t)((int64_t)ptr_rva + 0x28 - ((int64_t)code_rva + NT_BODY_LDR_OFF + 30));
        memcpy(ldr + NT_BODY_JMP + 2, &ldr_disp, 4);
        memcpy(at + NT_BODY_LDR_OFF, ldr, sizeof ldr);
    }
    at[NT_BODY_USERBP_OFF] = 0xCC; at[NT_BODY_USERBP_OFF + 1] = 0xC3;   /* int3; ret */
    at[NT_BODY_DBGBP_OFF]  = 0xCC; at[NT_BODY_DBGBP_OFF + 1]  = 0xC3;   /* int3; ret */
    emit(NT_BODY_RTLDISP_OFF, 0x18);
    /* In-image x64 Windows-shaped thread/EXE entry frame (sub rsp, 0x48, matching ntdll!RtlUserThreadStart):
     * entered via RtlUserThreadStart (jumps to +13 with rcx=0, rdx=start, r8=arg)
     * or directly at +0 via tt_ntdll_entry_thunk() with rcx=start, rdx=arg. Unwinds cleanly through
     * kernel32 -> ntdll -> RIP=0, then tail-jumps via nt_body_ptrs[0x30] to tt_guest_thread_return(ecx=exit_code). */
    uint8_t entry_wrap[47] = {
        0x48, 0x83, 0xEC, 0x48,             /*  0: sub rsp, 0x48 */
        0x49, 0x89, 0xD0,                   /*  4: mov r8, rdx (arg) */
        0x48, 0x89, 0xCA,                   /*  7: mov rdx, rcx (start) */
        0x48, 0x31, 0xC9,                   /* 10: xor rcx, rcx */
        0x4C, 0x8B, 0x0D, 0, 0, 0, 0,       /* 13: mov r9, [rip + nt_body_ptrs[0x38]] [NT_BODY_UTS_OFF jumps here] */
        0x4D, 0x85, 0xC9,                   /* 20: test r9, r9 */
        0x74, 0x05,                         /* 23: jz +5 (-> 30) */
        0x41, 0xFF, 0xD1,                   /* 25: call r9 (BaseThreadInitThunk) */
        0xEB, 0x05,                         /* 28: jmp +5 (-> 35) */
        0x4C, 0x89, 0xC1,                   /* 30: mov rcx, r8 (arg) */
        0xFF, 0xD2,                         /* 33: call rdx (start) */
        0x89, 0xC1,                         /* 35: mov ecx, eax */
        0x48, 0x83, 0xC4, 0x48,             /* 37: add rsp, 0x48 */
        0xFF, 0x25, 0x00, 0x00, 0x00, 0x00, /* 41: jmp [rip + nt_body_ptrs[0x30]] */
    };
    int32_t btit_disp = (int32_t)((int64_t)ptr_rva + 0x38 - ((int64_t)code_rva + NT_BODY_ENTRY_OFF + 20));
    memcpy(entry_wrap + 16, &btit_disp, 4);
    int32_t gret_disp = (int32_t)((int64_t)ptr_rva + 0x30 - ((int64_t)code_rva + NT_BODY_ENTRY_OFF + (int64_t)sizeof entry_wrap));
    memcpy(entry_wrap + 43, &gret_disp, 4);
    static const uint8_t tls_wrap[44] = {
        0x53,                                               /*  0: push rbx */
        0x48, 0x8B, 0x5C, 0x24, 0x08,                       /*  1: mov rbx, [rsp+8] */
        0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,/* 6: mov qword [rsp+8], 0 */
        0x48, 0x83, 0xEC, 0x20,                             /* 15: sub rsp, 0x20 */
        0x48, 0x89, 0xC8,                                   /* 19: mov rax, rcx (fn) */
        0x48, 0x89, 0xD1,                                   /* 22: mov rcx, rdx (base) */
        0x4C, 0x89, 0xC2,                                   /* 25: mov rdx, r8  (reason) */
        0x4D, 0x89, 0xC8,                                   /* 28: mov r8, r9   (reserved) */
        0xFF, 0xD0,                                         /* 31: call rax */
        0x48, 0x83, 0xC4, 0x20,                             /* 33: add rsp, 0x20 */
        0x48, 0x89, 0x5C, 0x24, 0x08,                       /* 37: mov [rsp+8], rbx */
        0x5B,                                               /* 42: pop rbx */
        0xC3,                                               /* 43: ret */
    };
    static const uint8_t veh_wrap[27] = {
        0x55,                               /*  0: push rbp */
        0x53,                               /*  1: push rbx */
        0x48, 0x89, 0xE3,                   /*  2: mov rbx, rsp */
        0x4C, 0x89, 0xC5,                   /*  5: mov rbp, r8 (KUED ret slot) */
        0x48, 0x83, 0xEC, 0x28,             /*  8: sub rsp, 0x28 */
        0x48, 0x89, 0xC8,                   /* 12: mov rax, rcx (fn) */
        0x48, 0x89, 0xD1,                   /* 15: mov rcx, rdx (ep) */
        0xFF, 0xD0,                         /* 18: call rax */
        0x90,                               /* 20: nop (prevents epilog match at return pc) */
        0x48, 0x89, 0xDC,                   /* 21: mov rsp, rbx */
        0x5B,                               /* 24: pop rbx */
        0x5D,                               /* 25: pop rbp */
        0xC3,                               /* 26: ret */
    };
    static const uint8_t call5_wrap[59] = {
        0x53,                                               /*  0: push rbx */
        0x48, 0x8B, 0x5C, 0x24, 0x08,                       /*  1: mov rbx, [rsp+8] */
        0x48, 0xC7, 0x44, 0x24, 0x08, 0x00, 0x00, 0x00, 0x00,/* 6: mov qword [rsp+8], 0 */
        0x48, 0x83, 0xEC, 0x30,                             /* 15: sub rsp, 0x30 */
        0x48, 0x89, 0xC8,                                   /* 19: mov rax, rcx (fn) */
        0x4C, 0x8B, 0x52, 0x20,                             /* 22: mov r10, [rdx+0x20] (args[4]) */
        0x4C, 0x89, 0x54, 0x24, 0x20,                       /* 26: mov [rsp+0x20], r10 */
        0x48, 0x8B, 0x0A,                                   /* 31: mov rcx, [rdx+0x00] (args[0]) */
        0x4C, 0x8B, 0x42, 0x10,                             /* 34: mov r8,  [rdx+0x10] (args[2]) */
        0x4C, 0x8B, 0x4A, 0x18,                             /* 38: mov r9,  [rdx+0x18] (args[3]) */
        0x48, 0x8B, 0x52, 0x08,                             /* 42: mov rdx, [rdx+0x08] (args[1]) */
        0xFF, 0xD0,                                         /* 46: call rax */
        0x48, 0x83, 0xC4, 0x30,                             /* 48: add rsp, 0x30 */
        0x48, 0x89, 0x5C, 0x24, 0x08,                       /* 52: mov [rsp+8], rbx */
        0x5B,                                               /* 57: pop rbx */
        0xC3,                                               /* 58: ret */
    };
    static const uint8_t ntdll_dm[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };   /* mov eax, 1; ret */
    static_assert(NT_BODY_ENTRY_OFF + sizeof entry_wrap <= NT_BODY_TLS_OFF, "entry_wrap fits slot");
    static_assert(NT_BODY_TLS_OFF + sizeof tls_wrap <= NT_BODY_SVC_OFF, "tls_wrap fits slot");
    static_assert(NT_BODY_VEH_OFF + sizeof veh_wrap <= NT_BODY_CALL5_OFF, "veh_wrap fits slot");
    static_assert(NT_BODY_CALL5_OFF + sizeof call5_wrap <= NT_BODY_DLLMAIN_OFF, "call5_wrap fits before dllmain");
    static_assert((NT_BODY_DLLMAIN_OFF & 15u) == 0 && NT_BODY_DLLMAIN_OFF + sizeof ntdll_dm <= NT_BODY_UNIXCALL_OFF, "ntdll_dm fits before unixcall");
    static_assert((NT_BODY_UNIXCALL_OFF & 15u) == 0 && NT_BODY_UNIXCALL_OFF + 7u <= NT_BODY_NT2UNIX_OFF, "unixcall_jmp fits before nt2unix");
    static_assert((NT_BODY_NT2UNIX_OFF & 15u) == 0 && NT_BODY_NT2UNIX_OFF + 62u <= NT_BODY_SRVCALL_OFF, "nt2unix_stub fits before srvcall");
    static_assert((NT_BODY_SRVCALL_OFF & 15u) == 0 && NT_BODY_SRVCALL_OFF + 22u <= NT_BODY_KUCB_OFF, "srvcall fits before kucb");
    static_assert((NT_BODY_KUCB_OFF & 31u) == 0 && NT_BODY_KUCB_OFF + 30u <= 0x1000, "kucb fits page");
    memcpy(at + NT_BODY_ENTRY_OFF, entry_wrap, sizeof entry_wrap);
    memcpy(at + NT_BODY_TLS_OFF, tls_wrap, sizeof tls_wrap);
    at[NT_BODY_SVC_OFF] = 0xC3;   /* ret: in-image Win32StartAddress for internal service threads */
    memcpy(at + NT_BODY_VEH_OFF, veh_wrap, sizeof veh_wrap);
    memcpy(at + NT_BODY_CALL5_OFF, call5_wrap, sizeof call5_wrap);
    memcpy(at + NT_BODY_DLLMAIN_OFF, ntdll_dm, sizeof ntdll_dm);
    const uint32_t data_rva = ptr_rva - NT_DATA_PTRS_OFF;
    uint8_t ucall_jmp[7] = { 0x48, 0xFF, 0x25, 0, 0, 0, 0 };   /* rex.W jmp *[rip + NT_DATA_UNIXCALL_OFF] */
    int32_t ucall_disp = (int32_t)((data_rva + NT_DATA_UNIXCALL_OFF) - (code_rva + NT_BODY_UNIXCALL_OFF + 7u));
    memcpy(ucall_jmp + 3, &ucall_disp, 4);
    memcpy(at + NT_BODY_UNIXCALL_OFF, ucall_jmp, sizeof ucall_jmp);
    /* Proton 11 compat_wine_nt_to_unix_file_name: packs (rcx,rdx,r8,r9d) into [rbp-0x20..rbp-0x04] and calls unixcall 0xd. */
    uint8_t nt2unix[62] = {
        0x55,                                           /* +0x00: push rbp */
        0x48, 0x89, 0xE5,                               /* +0x01: mov rbp, rsp */
        0x48, 0x83, 0xEC, 0x40,                         /* +0x04: sub rsp, 0x40 */
        0x66, 0x48, 0x0F, 0x6E, 0xCA,                   /* +0x08: movq xmm1, rdx */
        0x66, 0x48, 0x0F, 0x6E, 0xC1,                   /* +0x0d: movq xmm0, rcx */
        0x48, 0x8B, 0x0D, 0, 0, 0, 0,                   /* +0x12: mov rcx, [rip + NT_DATA_UNIXHANDLE_OFF] */
        0x4C, 0x89, 0x45, 0xF0,                         /* +0x19: mov [rbp-0x10], r8 */
        0x66, 0x0F, 0x6C, 0xC1,                         /* +0x1d: punpcklqdq xmm0, xmm1 */
        0x44, 0x89, 0x4D, 0xF8,                         /* +0x21: mov [rbp-0x08], r9d */
        0x4C, 0x8D, 0x45, 0xE0,                         /* +0x25: lea r8, [rbp-0x20] */
        0xBA, 0x0D, 0x00, 0x00, 0x00,                   /* +0x29: mov edx, 0xd */
        0x0F, 0x11, 0x45, 0xE0,                         /* +0x2e: movups [rbp-0x20], xmm0 */
        0xFF, 0x15, 0, 0, 0, 0,                         /* +0x32: call *[rip + NT_DATA_UNIXCALL_OFF] */
        0x48, 0x83, 0xC4, 0x40,                         /* +0x38: add rsp, 0x40 */
        0x5D,                                           /* +0x3c: pop rbp */
        0xC3,                                           /* +0x3d: ret */
    };
    int32_t nt2u_uh_disp = (int32_t)((data_rva + NT_DATA_UNIXHANDLE_OFF) - (code_rva + NT_BODY_NT2UNIX_OFF + 0x19u));
    int32_t nt2u_uc_disp = (int32_t)((data_rva + NT_DATA_UNIXCALL_OFF) - (code_rva + NT_BODY_NT2UNIX_OFF + 0x38u));
    memcpy(nt2unix + 0x15, &nt2u_uh_disp, 4);
    memcpy(nt2unix + 0x34, &nt2u_uc_disp, 4);
    memcpy(at + NT_BODY_NT2UNIX_OFF, nt2unix, sizeof nt2unix);
    /* Proton 11 wine_server_call: 22-byte inline unixcall 0x3 tail-wrapper. */
    uint8_t srvcall[22] = {
        0xBA, 0x03, 0x00, 0x00, 0x00,                   /*  0: mov edx, 3 */
        0x49, 0x89, 0xC8,                               /*  5: mov r8, rcx */
        0x48, 0x8B, 0x0D, 0, 0, 0, 0,                   /*  8: mov rcx, [rip + NT_DATA_UNIXHANDLE_OFF] */
        0x48, 0xFF, 0x25, 0, 0, 0, 0,                   /* 15: rex.W jmp *[rip + NT_DATA_UNIXCALL_OFF] */
    };
    int32_t sc_uh_disp = (int32_t)((int64_t)(data_rva + NT_DATA_UNIXHANDLE_OFF) - ((int64_t)code_rva + NT_BODY_SRVCALL_OFF + 15));
    int32_t sc_uc_disp = (int32_t)((int64_t)(data_rva + NT_DATA_UNIXCALL_OFF)   - ((int64_t)code_rva + NT_BODY_SRVCALL_OFF + 22));
    memcpy(srvcall + 11, &sc_uh_disp, 4);
    memcpy(srvcall + 18, &sc_uc_disp, 4);
    memcpy(at + NT_BODY_SRVCALL_OFF, srvcall, sizeof srvcall);
    /* KiUserCallbackDispatcher (x64): non-sled Proton-shaped PEB/KCB prologue preserving Win64 register args (rcx,rdx,r8). */
    uint8_t kucb[NT_BODY_JMP + 6];
    memcpy(kucb, nt_kucb_head, NT_BODY_JMP);
    kucb[NT_BODY_JMP] = 0xFF; kucb[NT_BODY_JMP + 1] = 0x25;
    int32_t kucb_disp = (int32_t)((int64_t)ptr_rva + 0x40 - ((int64_t)code_rva + NT_BODY_KUCB_OFF + 30));
    memcpy(kucb + NT_BODY_JMP + 2, &kucb_disp, 4);
    memcpy(at + NT_BODY_KUCB_OFF, kucb, sizeof kucb);
    /* Wine 11 in-image wine_get_version / wine_get_build_id: lea rax, [rip+str]; ret (zero host calls / %gs safe). */
    static_assert((NT_BODY_WINE_VER_OFF & 15u) == 0 && NT_BODY_WINE_VER_OFF + 8u <= NT_BODY_WINE_BID_OFF, "wine_ver fits");
    static_assert((NT_BODY_WINE_BID_OFF & 15u) == 0 && NT_BODY_WINE_BID_OFF + 8u <= 0x1000u, "wine_bid fits");
    uint8_t wver[8] = { 0x48, 0x8D, 0x05, 0, 0, 0, 0, 0xC3 };
    int32_t wver_disp = (int32_t)((int64_t)(data_rva + NT_DATA_WINE_VER_OFF) - ((int64_t)code_rva + NT_BODY_WINE_VER_OFF + 7));
    memcpy(wver + 3, &wver_disp, 4);
    memcpy(at + NT_BODY_WINE_VER_OFF, wver, sizeof wver);
    uint8_t wbid[8] = { 0x48, 0x8D, 0x05, 0, 0, 0, 0, 0xC3 };
    int32_t wbid_disp = (int32_t)((int64_t)(data_rva + NT_DATA_WINE_BID_OFF) - ((int64_t)code_rva + NT_BODY_WINE_BID_OFF + 7));
    memcpy(wbid + 3, &wbid_disp, 4);
    memcpy(at + NT_BODY_WINE_BID_OFF, wbid, sizeof wbid);
    /* 10-arg NtMapViewOfSection trampoline: allocates 0x58B (16B aligned), writes LdrInitializeThunk+0x18 into [rsp+0x58]
     * (zero host ptrs on Windows stack & rbx==0 across call into NtMapViewOfSection), and tail-jumps via ptrs+0x48. */
    uint8_t mapview_wrap[100] = {
        0x48, 0x83, 0xEC, 0x58,                             /* 0x00: sub rsp, 0x58 */
        0x48, 0x8D, 0x05, 0, 0, 0, 0,                       /* 0x04: lea rax, [rip + LdrInitializeThunk+0x18] */
        0x48, 0x89, 0x44, 0x24, 0x58,                       /* 0x0B: mov [rsp+0x58], rax */
        0x48, 0x89, 0xC8,                                   /* 0x10: mov rax, rcx (fn) */
        0x4C, 0x8B, 0x52, 0x20,                             /* 0x13: mov r10, [rdx+0x20] (args[4]) */
        0x4C, 0x89, 0x54, 0x24, 0x20,                       /* 0x17: mov [rsp+0x20], r10 */
        0x4C, 0x8B, 0x52, 0x28,                             /* 0x1C: mov r10, [rdx+0x28] (args[5]) */
        0x4C, 0x89, 0x54, 0x24, 0x28,                       /* 0x20: mov [rsp+0x28], r10 */
        0x4C, 0x8B, 0x52, 0x30,                             /* 0x25: mov r10, [rdx+0x30] (args[6]) */
        0x4C, 0x89, 0x54, 0x24, 0x30,                       /* 0x29: mov [rsp+0x30], r10 */
        0x4C, 0x8B, 0x52, 0x38,                             /* 0x2E: mov r10, [rdx+0x38] (args[7]) */
        0x4C, 0x89, 0x54, 0x24, 0x38,                       /* 0x32: mov [rsp+0x38], r10 */
        0x4C, 0x8B, 0x52, 0x40,                             /* 0x37: mov r10, [rdx+0x40] (args[8]) */
        0x4C, 0x89, 0x54, 0x24, 0x40,                       /* 0x3B: mov [rsp+0x40], r10 */
        0x4C, 0x8B, 0x52, 0x48,                             /* 0x40: mov r10, [rdx+0x48] (args[9]) */
        0x4C, 0x89, 0x54, 0x24, 0x48,                       /* 0x44: mov [rsp+0x48], r10 */
        0x48, 0x8B, 0x0A,                                   /* 0x49: mov rcx, [rdx+0x00] (args[0]) */
        0x4C, 0x8B, 0x42, 0x10,                             /* 0x4C: mov r8,  [rdx+0x10] (args[2]) */
        0x4C, 0x8B, 0x4A, 0x18,                             /* 0x50: mov r9,  [rdx+0x18] (args[3]) */
        0x48, 0x8B, 0x52, 0x08,                             /* 0x54: mov rdx, [rdx+0x08] (args[1]) */
        0xFF, 0xD0,                                         /* 0x58: call rax */
        0x48, 0x83, 0xC4, 0x58,                             /* 0x5A: add rsp, 0x58 (exact x64 tail-call epilog matching prolog) */
        0xFF, 0x25, 0, 0, 0, 0,                             /* 0x5E: jmp qword ptr [rip + ptrs+0x48] */
    };
    static_assert((NT_BODY_MAPVIEW_OFF & 15u) == 0 && NT_BODY_MAPVIEW_OFF + sizeof mapview_wrap <= 0x1000u, "mapview_wrap fits");
    int32_t mv_ldr_disp = (int32_t)((int64_t)(NT_BODY_LDR_OFF + 0x18) - (int64_t)(NT_BODY_MAPVIEW_OFF + 0x0B));
    int32_t mv_ret_disp = (int32_t)((int64_t)(ptr_rva + 0x48u) - (int64_t)(code_rva + NT_BODY_MAPVIEW_OFF + 0x64u));
    memcpy(mapview_wrap + 7, &mv_ldr_disp, 4);
    memcpy(mapview_wrap + 0x60, &mv_ret_disp, 4);
    memcpy(at + NT_BODY_MAPVIEW_OFF, mapview_wrap, sizeof mapview_wrap);
}
#else
static_assert(NT_BODY_JMP + 6 <= NT_BODY_TPW_OFF - NT_BODY_UTS_OFF, "nt_body thunk fits its slot");
static void nt_body_code32(uint8_t *at, uint32_t image_base, uint32_t ptr_rva, uint32_t data_rva)
{
    memset(at, 0xCC, 0x1000);
    auto emit = [&](uint32_t off, uint32_t slot_off) {
        memcpy(at + off, tt_builtin_thunk_head, NT_BODY_JMP);
        at[off + NT_BODY_JMP] = 0xFF; at[off + NT_BODY_JMP + 1] = 0x25;
        uint32_t abs_slot = image_base + ptr_rva + slot_off;
        memcpy(at + off + NT_BODY_JMP + 2, &abs_slot, 4);
    };
    emit(NT_BODY_UTS_OFF, 0x00);
    emit(NT_BODY_TPW_OFF, 0x04);
    emit(NT_BODY_TPWAIT_OFF, 0x08);
    static const uint8_t ret_code[] = { 0x55, 0x89, 0xE5, 0xC9, 0xC2, 0x10, 0x00 };   /* push ebp; mov ebp,esp; leave; ret $16 */
    memcpy(at + NT_BODY_RET_OFF, ret_code, sizeof ret_code);
    emit(NT_BODY_KUED_OFF, 0x0C);
    at[NT_BODY_USERBP_OFF] = 0xCC; at[NT_BODY_USERBP_OFF + 1] = 0xC3;   /* int3; ret */
    at[NT_BODY_DBGBP_OFF]  = 0xCC; at[NT_BODY_DBGBP_OFF + 1]  = 0xC3;   /* int3; ret */
    at[NT_BODY_KFSCRET_OFF] = 0xC3;                                      /* KiFastSystemCallRet: ret */
    static const uint8_t go_on_searching[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3 };   /* mov eax, ExceptionContinueSearch; ret */
    memcpy(at + NT_BODY_START32_OFF, go_on_searching, sizeof go_on_searching);
    for (uint32_t i = 1; i <= 2; i++) {   /* jmp dword ptr [nt_body_ptrs[0x10 + 4 * i]] */
        uint8_t *stub = at + NT_BODY_START32_OFF + 16u * i;
        const uint32_t slot = image_base + ptr_rva + 0x10u + 4u * i;
        stub[0] = 0xFF; stub[1] = 0x25;
        memcpy(stub + 2, &slot, 4);
    }
    at[NT_BODY_SVC_OFF] = 0xC2; at[NT_BODY_SVC_OFF + 1] = 0x04; at[NT_BODY_SVC_OFF + 2] = 0x00; /* ret 4 */
    static const uint8_t call5_wrap32[] = {
        0x55,                               /* push ebp */
        0x89, 0xE5,                         /* mov ebp, esp */
        0x8B, 0x55, 0x0C,                   /* mov edx, [ebp+12] (args) */
        0xFF, 0x72, 0x10,                   /* push dword [edx+16] (args[4]) */
        0xFF, 0x72, 0x0C,                   /* push dword [edx+12] (args[3]) */
        0xFF, 0x72, 0x08,                   /* push dword [edx+8]  (args[2]) */
        0xFF, 0x72, 0x04,                   /* push dword [edx+4]  (args[1]) */
        0xFF, 0x32,                         /* push dword [edx]    (args[0]) */
        0xFF, 0x55, 0x08,                   /* call [ebp+8] (fn) */
        0xC9,                               /* leave */
        0xC2, 0x08, 0x00,                   /* ret 8 */
    };
    static_assert(NT_BODY_CALL5_OFF + sizeof call5_wrap32 <= NT_BODY_WOW64_TRANS_OFF, "call5_wrap32 fits slot");
    memcpy(at + NT_BODY_CALL5_OFF, call5_wrap32, sizeof call5_wrap32);
    /* In-image Wow64Transition stub (MEM_IMAGE | PAGE_EXECUTE_READ): tail-jump to host tt_wow64_transition */
    at[NT_BODY_WOW64_TRANS_OFF] = 0xFF; at[NT_BODY_WOW64_TRANS_OFF + 1] = 0x25;
    uint32_t w64_slot = image_base + ptr_rva + 0x10u;
    memcpy(at + NT_BODY_WOW64_TRANS_OFF + 2, &w64_slot, 4);
    /* In-image Wow64SystemServiceCall: jmp dword ptr [ntdll!Wow64Transition] */
    at[NT_BODY_WOW64_SYSCALL_OFF] = 0xFF; at[NT_BODY_WOW64_SYSCALL_OFF + 1] = 0x25;
    uint32_t sc_slot = image_base + data_rva + NT_DATA_WOW64_OFF;
    memcpy(at + NT_BODY_WOW64_SYSCALL_OFF + 2, &sc_slot, 4);
    static const uint8_t ntdll_dm32[] = { 0xB8, 0x01, 0x00, 0x00, 0x00, 0xC2, 0x0C, 0x00 };   /* mov eax, 1; ret 12 */
    static_assert((NT_BODY_DLLMAIN_OFF & 15u) == 0 && NT_BODY_DLLMAIN_OFF + sizeof ntdll_dm32 <= NT_BODY_WINE_VER_OFF, "ntdll_dm32 fits");
    static_assert((NT_BODY_WINE_VER_OFF & 15u) == 0 && NT_BODY_WINE_VER_OFF + 6u <= NT_BODY_WINE_BID_OFF, "wine_ver32 fits");
    static_assert((NT_BODY_WINE_BID_OFF & 15u) == 0 && NT_BODY_WINE_BID_OFF + 6u <= 0x1000u, "wine_bid32 fits");
    memcpy(at + NT_BODY_DLLMAIN_OFF, ntdll_dm32, sizeof ntdll_dm32);
    uint8_t wver32[6] = { 0xB8, 0, 0, 0, 0, 0xC3 };
    uint32_t wver_va = image_base + data_rva + NT_DATA_WINE_VER_OFF;
    memcpy(wver32 + 1, &wver_va, 4);
    memcpy(at + NT_BODY_WINE_VER_OFF, wver32, sizeof wver32);
    uint8_t wbid32[6] = { 0xB8, 0, 0, 0, 0, 0xC3 };
    uint32_t wbid_va = image_base + data_rva + NT_DATA_WINE_BID_OFF;
    memcpy(wbid32 + 1, &wbid_va, 4);
    memcpy(at + NT_BODY_WINE_BID_OFF, wbid32, sizeof wbid32);
}
#endif
/* Lock-free (when relay is off) unwrap of any in-image builtin .text thunk (both x64 and i386:
 * regular lazy_dir export thunks, ntdll nt_body thunks, and x64 kernel32 GetProcAddress body) and
 * TITANIA_RELAY trampolines back to the host ELF function pointer. Returns p unchanged if p is NULL,
 * hooked, or not an in-image builtin thunk / relay trampoline. */
#ifndef __x86_64__
bool tt_addr_in_builtin_stub32(const void *p)
{
    uintptr_t a = (uintptr_t)p;
    int n = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE);
    for (int i = 0; i < n; i++) {
        const lazy_dir &d = lazy_dir_at(i);
        if (a >= (uintptr_t)d.base + d.layout.thunk_rva && a < (uintptr_t)d.base + d.layout.thunk_end)
            return true;
    }
    return false;
}
#endif
/* one level of tt_builtin_thunk_target: what an unpatched thunk, ntdll entry thunk or kernel32 body jumps to; p otherwise */
static const void *thunk_target_once(const void *p)
{
    auto unwrap_relay = [](const void *fn) -> const void * {
        const char *dll = nullptr;
        void *real = nullptr;
        return fn && relay_lookup(fn, &dll, &real) && real ? real : fn;
    };
    int n = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE);
    uintptr_t a = (uintptr_t)p;
    for (int i = 0; i < n; i++) {
        lazy_dir &d = lazy_dir_at(i);
        uintptr_t lo = (uintptr_t)d.base + d.layout.thunk_rva;
        uintptr_t hi = (uintptr_t)d.base + d.layout.thunk_end;
        if (a < lo || a >= hi) continue;
        if ((a - lo) % LAZY_THUNK != 0 || hi - a < NT_BODY_JMP + 6) return p;
        if (__atomic_load_n(&d.state, __ATOMIC_ACQUIRE) != 2) lazy_dir_ensure(d, relay_enabled());
        const uint8_t *b = (const uint8_t *)p;
        uintptr_t slot = 0;
#ifdef __x86_64__
        if (!is_builtin_thunk_head(b)) return p;
        if (b[NT_BODY_JMP] == 0xE8) {
            int32_t rel = 0;
            memcpy(&rel, b + NT_BODY_JMP + 1, 4);
            if (a + NT_BODY_JMP + 5 + (intptr_t)rel != hi - 2u * LAZY_THUNK) return p;
            slot = (uintptr_t)d.table + ((a - lo) / LAZY_THUNK) * sizeof(void *);
        } else if (b[NT_BODY_JMP] == 0xFF && b[NT_BODY_JMP + 1] == 0x25) {
            int32_t disp;
            memcpy(&disp, b + NT_BODY_JMP + 2, 4);
            slot = a + NT_BODY_JMP + 6 + (intptr_t)disp;
        } else {
            return p;
        }
#else
        if (is_wow64_stub(b) || is_wow64_qip_stub(b)) {
            slot = (uintptr_t)d.table + ((a - lo) / LAZY_THUNK) * sizeof(void *);
        } else {
            if (!is_builtin_thunk_head(b) || b[NT_BODY_JMP] != 0xFF || b[NT_BODY_JMP + 1] != 0x25) return p;
            uint32_t abs_slot;
            memcpy(&abs_slot, b + NT_BODY_JMP + 2, 4);
            slot = (uintptr_t)abs_slot;
        }
#endif
        uintptr_t tbl_lo = (uintptr_t)d.table, tbl_hi = tbl_lo + d.layout.table_span;
        if (slot < tbl_lo || slot >= tbl_hi || tbl_hi - slot < sizeof(void *) || (slot - tbl_lo) % sizeof(void *) != 0)
            return p;
        const void *target = nullptr;
        memcpy(&target, (const void *)slot, sizeof target);
        return target ? unwrap_relay(target) : p;
    }
    uint8_t *nb = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE);
    if (nb && a >= (uintptr_t)nb && a < (uintptr_t)nb + 0x1000u) {
        const uint8_t *b = (const uint8_t *)p;
#ifdef __x86_64__
        if (a == (uintptr_t)nb + NT_BODY_KUED_OFF &&
            b[0] == 0xFC && b[1] == 0x48 && b[2] == 0x8B && b[3] == 0x05) {
            uint32_t coff = b[NT_KUED_CALL_OFF] == 0xE8 ? NT_KUED_CALL_OFF
                          : b[NT_KUED_WINE_CALL_OFF] == 0xE8 ? NT_KUED_WINE_CALL_OFF : 0u;
            if (coff) {
                int32_t rel;
                memcpy(&rel, b + coff + 1, 4);
                uintptr_t callee = a + coff + 5 + (intptr_t)rel;
                uint8_t *ptrs = __atomic_load_n(&nt_body_ptrs, __ATOMIC_RELAXED);
                if (ptrs && callee == (uintptr_t)nb + NT_BODY_RTLDISP_OFF) {
                    const void *target = nullptr;
                    memcpy(&target, ptrs + 0x18u, sizeof target);
                    return target ? unwrap_relay(target) : p;
                }
            }
            return p;
        }
#endif
        const bool body_head_ok = !memcmp(b, tt_builtin_thunk_head, NT_BODY_JMP)
#ifdef __x86_64__
            || !memcmp(b, tt_nt_win64_thunk_head, NT_BODY_JMP)
            || (a == (uintptr_t)nb + NT_BODY_KUAD_OFF && !memcmp(b, nt_kuad_head, NT_BODY_JMP))
            || (a == (uintptr_t)nb + NT_BODY_LDR_OFF && !memcmp(b, nt_ldr_head, NT_BODY_JMP))
            || (a == (uintptr_t)nb + NT_BODY_KUCB_OFF && !memcmp(b, nt_kucb_head, NT_BODY_JMP))
#endif
            ;
        if ((a - (uintptr_t)nb) % 0x20u == 0 && (uintptr_t)nb + 0x1000u - a >= NT_BODY_JMP + 6 &&
            body_head_ok && b[NT_BODY_JMP] == 0xFF && b[NT_BODY_JMP + 1] == 0x25) {
#ifdef __x86_64__
            int32_t disp;
            memcpy(&disp, b + NT_BODY_JMP + 2, 4);
            uintptr_t slot = a + NT_BODY_JMP + 6 + (intptr_t)disp;
#else
            uint32_t abs_slot;
            memcpy(&abs_slot, b + NT_BODY_JMP + 2, 4);
            uintptr_t slot = (uintptr_t)abs_slot;
#endif
            uint8_t *ptrs = __atomic_load_n(&nt_body_ptrs, __ATOMIC_RELAXED);
            uintptr_t plo = (uintptr_t)ptrs, phi = plo + (TT_64 ? 0x48u : 0x10u);
            if (!ptrs || slot < plo || slot >= phi || phi - slot < sizeof(void *) || (slot - plo) % sizeof(void *) != 0)
                return p;
            const void *target = nullptr;
            memcpy(&target, (const void *)slot, sizeof target);
            return target ? unwrap_relay(target) : p;
        }
    }
#ifdef __x86_64__
    uint8_t *kb = __atomic_load_n(&k32_body, __ATOMIC_ACQUIRE);
    if (kb && a == (uintptr_t)kb) {
        const uint8_t *b = (const uint8_t *)p;
        if (!memcmp(b, k32_body_head, K32_BODY_JMP) && b[K32_BODY_JMP] == 0xE8) {
            int32_t rel = 0;
            memcpy(&rel, b + K32_BODY_JMP + 1, 4);
            if (a + K32_BODY_JMP + 5 + (intptr_t)rel != (uintptr_t)kb + K32_BODY_DISP_OFF) return p;
            uint8_t *ptrs = __atomic_load_n(&k32_body_ptrs, __ATOMIC_RELAXED);
            if (!ptrs) return p;
            const void *target = nullptr;
            memcpy(&target, ptrs, sizeof target);
            return target ? unwrap_relay(target) : p;
        }
    }
#endif
    return unwrap_relay(p);
}
extern "C" const void *tt_builtin_thunk_target(const void *p)
{
    /* upper -> lower in-image pass-through thunks (dll_tail_thunk): follow at most 4 hops while each
     * thunk is unpatched; a patched one is the answer itself */
    for (int hop = 0; p && hop < 4; hop++) {
        const void *t = thunk_target_once(p);
        if (t == p || tt_code_is_titania(t)) return t;
        p = t;
    }
    return p;
}
extern "C" bool tt_image_proc_is_versioned(const void *fn)
{
    if (!is_code(fn)) return false;
    for (tt_image_proc_table *t = image_proc_tables; t; t = t->next) {
        if (strcmp(t->dll, "comctl32")) continue;
        for (size_t i = 0; i < t->count; i++) if (t->fn[i] == fn) return true;
    }
    return false;
}
extern "C" const void *tt_image_proc(const void *fn)
{
    if (!is_code(fn)) return fn;
    for (tt_image_proc_table *t = image_proc_tables; t; t = t->next) {
        size_t i = 0;
        while (i < t->count && t->fn[i] != fn) i++;
        if (i == t->count) continue;
        size_t k = 0;   /* its number among the DLL's, as image_procs_visit counts */
        image_procs_visit(t->dll, [&](size_t n, void *f) { if (f == fn && !k) k = n + 1; });
        int nd = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE);
        const char *want = !strcmp(t->dll, "comctl32") && comctl32_v6_active() ? "comctl32_v6" : t->dll;
        const lazy_dir *fallback = nullptr;
        for (int j = 0; j < nd; j++) {
            const lazy_dir &d = lazy_dir_at(j);
            if (!k || k > d.layout.n_procs || strcmp(eat_dll_stem(d.lname), t->dll)) continue;
            if (!strcmp(d.lname, want))
                return d.base + d.layout.thunk_end - (TT_64 ? 2u * LAZY_THUNK : LAZY_THUNK) - (d.layout.n_procs - (k - 1)) * LAZY_THUNK;
            if (!fallback) fallback = &d;
        }
        if (fallback)
            return fallback->base + fallback->layout.thunk_end - (TT_64 ? 2u * LAZY_THUNK : LAZY_THUNK) - (fallback->layout.n_procs - (k - 1)) * LAZY_THUNK;
        /* that DLL is not loaded: a later table may name a loaded one (the apartment window: ole32 and combase) */
    }
    return fn;
}
extern "C" const void *tt_image_proc_host(const void *p)
{
    uintptr_t a = (uintptr_t)p;
    int nd = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE);
    for (int j = 0; j < nd; j++) {
        const lazy_dir &d = lazy_dir_at(j);
        uintptr_t hi = (uintptr_t)d.base + d.layout.thunk_end - (TT_64 ? 2u * LAZY_THUNK : LAZY_THUNK);
        if (a < hi && a >= hi - (uintptr_t)d.layout.n_procs * LAZY_THUNK) return tt_builtin_thunk_target(p);
    }
    return p;
}
/* the headers of a builtin image into the zeroed page b. Every section's file data lies at its RVA (PointerToRawData ==
 * VirtualAddress), so the system32 file is the image as memory has it; the table is zeros on disk (i386: no raw data)
 * or the sentinels of its used slots (x86-64: Topic 525). */
static void builtin_headers(uint8_t *b, const char *lname, const builtin_layout &L, uint64_t image_base, bool wine_sig = false)
{
    if (wine_sig && is_core_wine_dll(lname)) {
        tt_builtin_dos_header_wine(b);
        memset(b + 0x50, 0, TT_BUILTIN_NT_OFF_WINE - 0x50);
    } else tt_builtin_dos_header(b);
    IMAGE_NT_HEADERS_N *nt = builtin_nt(b);
    nt->Signature = 0x4550; nt->FileHeader.Machine = PE_MACHINE;
    nt->FileHeader.TimeDateStamp = TT_BUILTIN_TIMESTAMP;   /* part of the file recognition, see image_nt_off */
    nt->FileHeader.Characteristics = TT_64 ? 0x2022 : 0x2102;
    nt->FileHeader.SizeOfOptionalHeader = sizeof(IMAGE_OPTIONAL_HEADER_N);
    nt->OptionalHeader.Magic = PE_MAGIC;
    nt->OptionalHeader.MajorLinkerVersion = 14; nt->OptionalHeader.MinorLinkerVersion = 20;
    nt->OptionalHeader.ImageBase = (PE_ULONG_PTR)image_base;
    nt->OptionalHeader.SizeOfImage = (DWORD)L.size;
    nt->OptionalHeader.MajorOperatingSystemVersion = 10;
    nt->OptionalHeader.MajorImageVersion = 10; nt->OptionalHeader.MinorImageVersion = 0;
    nt->OptionalHeader.MajorSubsystemVersion = 10; nt->OptionalHeader.MinorSubsystemVersion = 0;
    nt->OptionalHeader.Subsystem = 3 /* IMAGE_SUBSYSTEM_WINDOWS_CUI */;
    for (const char *gui : { "user32", "win32u", "shlwapi", "crypt32", "wintrust", "msvcrt" })   /* as recorded (RUN18 CE b 5) */
        if (!strcmp(lname, gui)) nt->OptionalHeader.Subsystem = 2 /* IMAGE_SUBSYSTEM_WINDOWS_GUI */;
    nt->OptionalHeader.DllCharacteristics = TT_64 ? 0x0160 /* HIGH_ENTROPY_VA | DYNAMIC_BASE | NX_COMPAT */
                                                  : 0x0140 /* DYNAMIC_BASE | NX_COMPAT */;
    nt->OptionalHeader.SectionAlignment = 0x1000;
    /* both part of the file recognition, see image_nt_off */
    nt->OptionalHeader.FileAlignment = (wine_sig && is_core_wine_dll(lname)) ? TT_BUILTIN_FILE_ALIGN_WINE : TT_BUILTIN_FILE_ALIGN;
    nt->OptionalHeader.SizeOfHeaders = TT_BUILTIN_HEADERS_SIZE;
    /* what the DLLs of Windows 26100 say (sweep274); a loader reads an EXE's only */
    nt->OptionalHeader.SizeOfStackReserve = 0x40000; nt->OptionalHeader.SizeOfStackCommit = 0x1000;
    nt->OptionalHeader.SizeOfHeapReserve = 0x100000; nt->OptionalHeader.SizeOfHeapCommit = 0x1000;
    nt->OptionalHeader.NumberOfRvaAndSizes = 16;
    if (L.no_fixups_rva) {
        nt->OptionalHeader.DataDirectory[DIR_BASERELOC].VirtualAddress = L.no_fixups_rva;
        nt->OptionalHeader.DataDirectory[DIR_BASERELOC].Size = NO_FIXUPS_LEN;
    }
    IMAGE_SECTION_HEADER *sec = (IMAGE_SECTION_HEADER *)(void *)((uint8_t *)&nt->OptionalHeader + sizeof(IMAGE_OPTIONAL_HEADER_N));
    auto add = [&](const char *name, uint32_t rva, uint32_t vsize, uint32_t raw_size, uint32_t chars, bool raw) {
        IMAGE_SECTION_HEADER &h = sec[nt->FileHeader.NumberOfSections++];
        memcpy(h.Name, name, strlen(name));
        h.VirtualAddress = rva; h.VirtualSize = vsize; h.Characteristics = chars;
        if (raw) { h.PointerToRawData = rva; h.SizeOfRawData = raw_size; }
    };
    if (L.rsrc_size) {
        nt->OptionalHeader.DataDirectory[DIR_RESOURCE].VirtualAddress = L.rsrc_rva;
        nt->OptionalHeader.DataDirectory[DIR_RESOURCE].Size = L.dir || !L.no_fixups_rva ? L.rsrc_size : L.no_fixups_rva - L.rsrc_rva;
    }
    if (!L.dir) {   /* a header page, and a DLL's .rsrc */
        if (L.rsrc_span) add(".rsrc", L.rsrc_rva, L.rsrc_size, L.rsrc_span, 0x40000040 /* initialized data, read */, true);
        nt->OptionalHeader.SizeOfInitializedData = L.rsrc_span;
        return;
    }
    /* Windows PE section order: .text (Section[0] at 0x1000, BaseOfCode=0x1000), .rdata, .pdata (x64),
     * .rsrc, .reloc (i386), .data. */
    uint32_t code_at = LAZY_TEXT_AT;
    uint32_t code_span = L.text_end - code_at;
    add(".text", code_at, code_span, code_span, 0x60000020 /* code, execute, read */, true);
    nt->OptionalHeader.BaseOfCode = code_at; nt->OptionalHeader.SizeOfCode = code_span;
    if (!L.nt_body) nt->OptionalHeader.AddressOfEntryPoint = L.thunk_end - LAZY_THUNK;
    else if (wine_sig) nt->OptionalHeader.AddressOfEntryPoint = L.nt_body_rva + NT_BODY_DLLMAIN_OFF;
    uint32_t rdata_span = L.dir_end - L.dir_rva;
    add(".rdata", L.dir_rva, rdata_span, rdata_span, 0x40000040 /* initialized data, read */, true);
    nt->OptionalHeader.SizeOfInitializedData = rdata_span + L.pdata_span + L.rsrc_span + (L.reloc_rva ? L.reloc_span : 0u);
    if (L.pdata_span) add(".pdata", L.pdata_rva, L.pdata_span, L.pdata_span, 0x40000040 /* initialized data, read */, true);
#ifndef __x86_64__
    nt->OptionalHeader.BaseOfData = L.dir_rva;
#endif
    if (L.rsrc_span) add(".rsrc", L.rsrc_rva, L.rsrc_size, L.rsrc_span, 0x40000040 /* initialized data, read */, true);
    if (L.reloc_rva) add(".reloc", L.reloc_rva, TT_64 ? NO_FIXUPS_LEN : L.reloc_span, L.reloc_span, 0x42000040 /* initialized data, discardable, read */, true);
    if (L.data_rva) {
        const uint32_t data_span = L.table_rva + L.table_span - L.data_rva;
#ifdef __x86_64__
        /* x86-64: .data has file data (the sentinels of tt_builtin_image_file) and is initialized, read/write data as
         * Windows' .data, so a hand-mapped copy gets its table and section scanners skip it as the writable section
         * it is; .text, .rdata, .pdata and .rsrc stay identical on disk and in memory */
        add(".data", L.data_rva, data_span, data_span, 0xC0000040 /* initialized data, read, write */, true);
        nt->OptionalHeader.SizeOfInitializedData += data_span;
#else
        add(".data", L.data_rva, data_span, 0, 0xC0000080 /* uninitialized data, read, write */, false);
        nt->OptionalHeader.SizeOfUninitializedData = data_span;
#endif
    }
    nt->OptionalHeader.DataDirectory[DIR_EXPORT].VirtualAddress = L.dir_rva;
    nt->OptionalHeader.DataDirectory[DIR_EXPORT].Size = rdata_export_end(L) - L.dir_rva;
#ifdef __x86_64__
    if (L.kb_imp_rva) {
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].VirtualAddress = L.kb_imp_rva + KB_IMP_DESC_OFF;
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].Size = 2u * (uint32_t)sizeof(IMAGE_IMPORT_DESCRIPTOR);
        nt->OptionalHeader.DataDirectory[DIR_IAT].VirtualAddress = L.kb_imp_rva + KB_IMP_IAT_OFF;
        nt->OptionalHeader.DataDirectory[DIR_IAT].Size = (KB_NT_SLOTS + 1u) * 8u;
    }
#endif
    if (L.sh_imp_rva) {
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].VirtualAddress = L.sh_imp_rva + SH_IMP_DESC_OFF;
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].Size = 2u * (uint32_t)sizeof(IMAGE_IMPORT_DESCRIPTOR);
        nt->OptionalHeader.DataDirectory[DIR_IAT].VirtualAddress = L.sh_imp_rva + SH_IMP_IAT_OFF;
        nt->OptionalHeader.DataDirectory[DIR_IAT].Size = 2u * (uint32_t)sizeof(uintptr_t);
    }
    if (uint32_t empty_imp = rdata_empty_imp_rva(L)) {
        /* 20-byte zero terminator inside .rdata so ImageRvaToSection / ImageDirectoryEntryToDataEx resolve .rdata. */
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].VirtualAddress = empty_imp;
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].Size = 20;
    }
    if (wine_sig && L.k32_imp_rva) {
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].VirtualAddress = L.k32_imp_rva + K32_IMP_DESC_OFF;
        nt->OptionalHeader.DataDirectory[DIR_IMPORT].Size = 2u * (uint32_t)sizeof(IMAGE_IMPORT_DESCRIPTOR);
        nt->OptionalHeader.DataDirectory[DIR_IAT].VirtualAddress = L.k32_imp_rva + K32_IMP_IAT_OFF;
        nt->OptionalHeader.DataDirectory[DIR_IAT].Size = 2u * (uint32_t)sizeof(uintptr_t);
    }
    if (L.pdata_span) {
        nt->OptionalHeader.DataDirectory[DIR_EXCEPTION].VirtualAddress = L.pdata_rva;
        nt->OptionalHeader.DataDirectory[DIR_EXCEPTION].Size = L.pdata_span;
    }
    if (L.reloc_rva) {
        nt->OptionalHeader.DataDirectory[DIR_BASERELOC].VirtualAddress = L.reloc_rva;
        nt->OptionalHeader.DataDirectory[DIR_BASERELOC].Size = TT_64 ? NO_FIXUPS_LEN : L.reloc_span;
    }
}
static void u32_kcb_code(uint8_t *at)
{
    memset(at, 0xCC, 0x1000);
#ifdef __x86_64__
    static const uint8_t code[] = { 0xB8, 0x02, 0x00, 0x00, 0xC0, 0xC3 };               /* mov eax, STATUS_NOT_IMPLEMENTED; ret */
#else
    static const uint8_t code[] = { 0xB8, 0x02, 0x00, 0x00, 0xC0, 0xC2, 0x08, 0x00 };   /* mov eax, STATUS_NOT_IMPLEMENTED; ret $8 */
#endif
    memcpy(at, code, sizeof code);
}
/* the code of the page after kernelbase's thunks: where RaiseException raises from, DebugBreak, and (KB_RAISE_NTCALL_OFF)
 * kb_ntcall_code. x86-64: raise_rva and iat_rva place its read-only .rdata IAT slots (L.kb_imp_rva + KB_IMP_IAT_OFF). */
static void raise_page_code(uint8_t *at, uint32_t raise_rva, uint32_t iat_rva, uint32_t ret_ptr_rva)
{
    memset(at, 0xCC, 0x1000);
    static_assert(KB_RAISE_NTCALL_OFF + KB_NTCALL_LEN <= 0x1000, "kb_ntcall_code fits the raise page");
    /* DebugBreak: the breakpoint lies at +2, then ret (recorded on 26100, x64 and x86; which two bytes stand before it is not: a nop) */
    static const uint8_t debug_break[] = { 0x66, 0x90, 0xCC, 0xC3 };
    memcpy(at + KB_RAISE_DBGBRK_OFF, debug_break, sizeof debug_break);
#ifdef __x86_64__
    at[0] = 0xC3;   /* ret */
    uint8_t *k = at + KB_RAISE_NTCALL_OFF;
    const int64_t code = (int64_t)raise_rva + KB_RAISE_NTCALL_OFF, slots = (int64_t)iat_rva;
    auto rel32 = [&](uint32_t field, int64_t to) { int32_t d = (int32_t)(to - (code + field + 4)); memcpy(k + field, &d, 4); };
    memcpy(k, kb_ntcall_code, sizeof kb_ntcall_code);
    rel32(KB_NT_SLOTS_LEA + 3, slots);
    rel32(KB_NT_FULL_JMP + 1, code + KB_NT_DONE);
    for (uint32_t i = 0; i < KB_NT_SLOTS; i++) {
        uint32_t s = KB_NT_STUBS + i * KB_NT_STUB;
        k[s] = 0xFF; k[s + 1] = 0x15;   /* call [rip + iat slot i] */
        rel32(s + 2, slots + 8 * i);
        k[s + 6] = 0xE9;                /* jmp done: inside the function, so no unwinder takes it for an epilog */
        rel32(s + 7, code + KB_NT_DONE);
    }
    k[KB_NT_DONE] = 0xFF; k[KB_NT_DONE + 1] = 0x25;   /* jmp [rip + .data+KB_DATA_PTRS_OFF] -> tt_kb_ntcall_ret */
    rel32(KB_NT_DONE + 2, (int64_t)ret_ptr_rva);
#else
    (void)raise_rva; (void)iat_rva; (void)ret_ptr_rva;
    static const uint8_t code[] = { 0x55, 0x89, 0xE5, 0xC9, 0xC2, 0x10, 0x00 };   /* push ebp; mov ebp,esp; leave; ret $16 */
    memcpy(at, code, sizeof(code));
    memcpy(at + KB_RAISE_NTCALL_OFF, kb_ntcall_code, KB_NTCALL_LEN);
#endif
}
/* The system32 (x86: SysWOW64) file of a builtin of this architecture (src/builtin_programs.cpp writes it): the
 * module's image as memory has it, headers and sections at their RVAs, ImageBase the usual preferred one. Programs
 * read a system DLL from disk: protectors take ntdll's system call numbers from its file when they find no Wine
 * (AION 2's), integrity checks compare disk and memory. On both x86-64 and i386 the headers, export directory,
 * .text thunks (relocated via .reloc on i386), ntdll's stubs/body, .rsrc and kernelbase's page match memory;
 * the thunks' table (.data) is not on disk on i386; on x86-64 it is, with TT_MANUAL_BUILTIN_SENTINEL in each slot a thunk
 * or ntdll's/kernel32's body jumps through and zeros (sparse) elsewhere, so a copy mapped by hand faults into
 * tt_manual_builtin_fault instead of jumping to 0. Other builtins: their header page (and .rsrc). */
static bool builtin_image_file_ex(const char *lname, std::vector<uint8_t> &out, int stubs_override, bool wine_sig = false)
{
    if (!strcmp(lname, "win32u")) tt_win32u_init();
    std::vector<uint8_t> rsrc;
    builtin_eat_plan kept = {};   /* (a base DLL's fixed sections are not measured: nothing kept) */
    builtin_layout L = layout_with_rsrc(lname, true, rsrc, &kept, stubs_override);
#ifdef __x86_64__
    size_t fsize = L.size;
#else
    size_t fsize = L.data_rva ? L.data_rva : L.size;
#endif
    out.assign(fsize, 0);
    const uint64_t image_base = TT_64 ? 0x180000000ull : 0x10000000ull;
    builtin_headers(out.data(), lname, L, image_base, wine_sig);
    uint8_t *b = out.data();
    if (L.dir) {
        uint32_t pdata_bytes = 0, reloc_bytes = 0, eat_bytes = 0;
        if (!lazy_dir_fill(lname, L, L.stubs, b + L.dir_rva, b + L.thunk_rva,
                           L.pdata_span ? b + L.pdata_rva : nullptr, &pdata_bytes,
                           TT_64 ? b + L.table_rva : nullptr, false, (uint32_t)image_base,
                           L.reloc_rva ? b + L.reloc_rva : nullptr, &reloc_bytes, /*sentinel_table=*/true, nullptr,
                           kept.mem ? &kept : nullptr, /*skip_pre=*/false, /*wine_lower_name=*/wine_sig, &eat_bytes)) {
            memset(b + L.thunk_rva, 0, L.thunk_end - L.thunk_rva);
            memset(b + L.dir_rva, 0, L.dir_end - L.dir_rva);
            if (L.pdata_span) memset(b + L.pdata_rva, 0, L.pdata_span);
            if (L.reloc_rva) memset(b + L.reloc_rva, 0, L.reloc_span);
            if (TT_64) memset(b + L.table_rva, 0, L.table_span);
            pdata_bytes = 0;
            reloc_bytes = 0;
            eat_bytes = 0;
        }
        if (kept.mem) scratch_unmap(kept.mem, kept.scratch);
        if (eat_bytes) builtin_nt(b)->OptionalHeader.DataDirectory[DIR_EXPORT].Size = eat_bytes;
#ifdef __x86_64__
        (void)reloc_bytes;
        if (L.pdata_rva) patch_pdata_header(b, pdata_bytes);
        if (L.stubs) tt_syscall_write_stubs(stub_set(lname), b + L.stubs_rva);
        /* the body pages' pointers (.data + 0x200): RtlUserThreadStart, TppWorkerThread, TppWaiterpThread,
         * KiUserExceptionDispatcher, KiUserApcDispatcher, LdrInitializeThunk / kernel32's GetProcAddress,
         * plus deterministic on-disk _fltused = 1 and LdrSystemDllInitBlock.Size = 0xF0. */
        if (L.nt_body) {
            nt_body_code(b + L.nt_body_rva, L.nt_body_rva, L.data_rva + NT_DATA_PTRS_OFF, wine_sig);
            for (uint32_t off = 0; off <= 0x40; off += 8) memcpy(b + L.data_rva + NT_DATA_PTRS_OFF + off, &TT_MANUAL_BUILTIN_SENTINEL, 8);
            int32_t flt = 1;
            memcpy(b + L.data_rva + NT_DATA_FLTUSED_OFF, &flt, sizeof flt);
            const char *wv = wine_sig ? "11.0" : "10.0";
            const char *wb = wine_sig ? "wine-11.0" : "wine-10.0";
            memcpy(b + L.data_rva + NT_DATA_WINE_VER_OFF, wv, strlen(wv) + 1u);
            memcpy(b + L.data_rva + NT_DATA_WINE_BID_OFF, wb, strlen(wb) + 1u);
            uint32_t blk_sz = sizeof(PS_SYSTEM_DLL_INIT_BLOCK);
            memcpy(b + L.data_rva + NT_DATA_INITBLK_OFF, &blk_sz, sizeof blk_sz);
        }
        if (L.body) {
            k32_body_code(b + L.body_rva, L.body_rva, L.data_rva + K32_DATA_PTRS_OFF);
            for (uint32_t off = 0; off <= 8; off += 8) memcpy(b + L.data_rva + K32_DATA_PTRS_OFF + off, &TT_MANUAL_BUILTIN_SENTINEL, 8);
        }
        if (L.u32_data) {
            ULONG he_sz = 24u;
            memcpy(b + L.data_rva + U32_DATA_SHAREDINFO_OFF + offsetof(TT_USER32_SHAREDINFO, HeEntrySize), &he_sz, sizeof he_sz);
        }
#else
        (void)pdata_bytes;
        if (L.reloc_rva) patch_reloc_header(b, reloc_bytes);
        if (L.nt_body) nt_body_code32(b + L.nt_body_rva, (uint32_t)image_base, L.data_rva + NT_DATA_PTRS_OFF, L.data_rva);
#endif
#ifdef __x86_64__
        if (L.raise) {
            raise_page_code(b + L.raise_rva, L.raise_rva, L.kb_imp_rva + KB_IMP_IAT_OFF, L.data_rva + KB_DATA_PTRS_OFF);
            memcpy(b + L.data_rva + KB_DATA_PTRS_OFF, &TT_MANUAL_BUILTIN_SENTINEL, 8);
        }
#else
        if (L.raise) raise_page_code(b + L.raise_rva, L.raise_rva, 0u, 0u);
#endif
        if (L.u32_data) u32_kcb_code(b + L.u32_kcb_rva);
    }
    if (!rsrc.empty()) memcpy(b + L.rsrc_rva, rsrc.data(), rsrc.size());
    /* Standard Windows PE CheckSum (16-bit fold-with-carry + file size; CheckSum field is 0 while summing). */
    uint32_t sum = 0;
    pe_sum_at(sum, 0, b, fsize);
    builtin_nt(b)->OptionalHeader.CheckSum = pe_checksum_finalize(sum, fsize);
    return true;
}
bool tt_builtin_image_file(const char *lname, std::vector<uint8_t> &out)
{
    return builtin_image_file_ex(lname, out, -1, false);
}
bool tt_builtin_image_file_wine(const char *lname, std::vector<uint8_t> &out)
{
    return builtin_image_file_ex(lname, out, -1, true);
}
#ifdef __x86_64__
/* Build-time generator (TITANIA_GEN_CORE_DLLS=<dir>, invoked by Makefile): writes deterministic
 * x86_64-windows/{kernel32,kernelbase,ntdll}.dll alongside x86_64-unix/ntdll.so (Wine/Proton layout
 * for EOS EAC v1.9.0's readlink("/proc/self/fd/<fd>") check). Writes ntdll.dll last so its mtime
 * guarantees all three exist and match this runtime binary. */
static void core_dlls_dump(const char *out_dir)
{
    base_eat_init_syscalls();
    if (!out_dir || !*out_dir) _exit(1);
    mkdir(out_dir, 0755);
    std::string dir(out_dir);
    while (dir.size() > 1 && dir.back() == '/') dir.pop_back();
    static const uint8_t zero[0x1000] = {};
    std::vector<uint8_t> img;
    for (const char *n : { "kernel32", "kernelbase", "ntdll" }) {
        if (!builtin_image_file_ex(n, img, /*stubs_override=*/1, /*wine_sig=*/true)) {
            fprintf(stderr, "core_dlls_dump: builtin_image_file_ex(%s) failed\n", n);
            _exit(1);
        }
        std::string dst = dir + "/" + n + ".dll";
        char tmp_tmpl[PATH_MAX];
        int tn = snprintf(tmp_tmpl, sizeof tmp_tmpl, "%s/.tt-%s-XXXXXX", dir.c_str(), n);
        if (tn < 0 || (size_t)tn >= sizeof tmp_tmpl) _exit(1);
        int fd = mkostemp(tmp_tmpl, O_CLOEXEC);
        if (fd < 0) {
            fprintf(stderr, "core_dlls_dump: mkostemp(%s) failed: %s\n", tmp_tmpl, strerror(errno));
            _exit(1);
        }
        int ft;
        do { ft = ftruncate(fd, (off_t)img.size()); } while (ft < 0 && errno == EINTR);
        bool ok = fchmod(fd, 0644) == 0 && ft == 0;
        for (size_t at = 0; ok && at < img.size(); at += sizeof zero) {
            size_t len = std::min(sizeof zero, img.size() - at);
            if (memcmp(img.data() + at, zero, len) && !tt_pwrite_all(fd, img.data() + at, len, (off_t)at))
                ok = false;
        }
        if (close(fd) != 0) ok = false;
        if (!ok || rename(tmp_tmpl, dst.c_str()) != 0) {
            fprintf(stderr, "core_dlls_dump: write %s failed: %s\n", dst.c_str(), strerror(errno));
            unlink(tmp_tmpl);
            _exit(1);
        }
    }
    _exit(0);
}
#endif

#ifdef __x86_64__
struct saved_text_page {
    uint32_t rva;
    uint8_t bytes[0x1000];
};
/* Snapshot any 4 KiB .text page in [rva_lo, rva_hi) that already differs from the on-disk system32 image
 * (e.g. early inline hooks written by an injected native Linux module) so MAP_FIXED never clobbers them. */
static bool save_modified_text_pages(const uint8_t *base, int fd, uint32_t rva_lo, uint32_t rva_hi,
                                     std::vector<saved_text_page> &saved)
{
    std::unique_ptr<uint8_t[]> disk_pg(new (std::nothrow) uint8_t[0x1000]);
    if (!disk_pg) return false;
    for (uint32_t pg = rva_lo & ~0xFFFu; pg < rva_hi; pg += 0x1000u) {
        if (pread_eintr(fd, disk_pg.get(), 0x1000u, (off_t)pg) != 0x1000) return false;
        if (memcmp(disk_pg.get(), base + pg, 0x1000u) != 0) {
            if (saved.size() == saved.capacity()) {
                size_t nc = saved.capacity() ? saved.capacity() * 2u : 1u;
                if (nc > saved.max_size() || !tt::try_alloc_probe(nc * sizeof(saved_text_page))) return false;
            }
            saved.emplace_back();
            saved.back().rva = pg;
            memcpy(saved.back().bytes, base + pg, 0x1000u);
        }
    }
    return true;
}
static bool save_prebuilt_text_pages(const uint8_t *base, int fd, const builtin_layout &L,
                                     std::vector<saved_text_page> &saved)
{
    if (L.body && !save_modified_text_pages(base, fd, L.body_rva, L.body_rva + 0x1000u, saved)) return false;
    if (L.stubs && L.stubs_span && !save_modified_text_pages(base, fd, L.stubs_rva, L.stubs_rva + L.stubs_span, saved)) return false;
    if (L.nt_body && !save_modified_text_pages(base, fd, L.nt_body_rva, L.nt_body_rva + 0x1000u, saved)) return false;
    if (L.raise && !save_modified_text_pages(base, fd, L.raise_rva, L.raise_rva + 0x1000u, saved)) return false;
    if (L.u32_data && !save_modified_text_pages(base, fd, L.u32_kcb_rva, L.u32_kcb_rva + 0x1000u, saved)) return false;
    return true;
}
static void restore_saved_text_pages(uint8_t *base, const std::vector<saved_text_page> &saved)
{
    for (const saved_text_page &p : saved) {
        uint8_t *at = base + p.rva;
        if (tt_eos_mprotect(at, sizeof p.bytes, PROT_READ | PROT_WRITE) == 0) {
            memcpy(at, p.bytes, sizeof p.bytes);
            __builtin___clear_cache((char *)at, (char *)at + sizeof p.bytes);
            tt_eos_mprotect(at, sizeof p.bytes, PROT_READ | PROT_EXEC);
        }
    }
}
static __attribute__((noinline, cold)) void log_file_back_skip(const char *n, const char *path, const char *why)
{
    extern bool tt_anticheat_eos_game(void);
    if (tt_debug || tt_anticheat_eos_game())
        tt_log("file-back %s.dll from %s skipped: %s\n", n, path[0] ? path : "(no prefix)", why);
}
struct core_fb_record { const char *name; char path[PATH_MAX]; const uint8_t *base; uint32_t text_rva; uint32_t text_len; };
static core_fb_record core_fb_paths[3] = { { "ntdll", "", nullptr, 0, 0 }, { "kernel32", "", nullptr, 0, 0 }, { "kernelbase", "", nullptr, 0, 0 } };
static void record_core_fb_path(const char *n, const char *p, const uint8_t *base, uint32_t text_rva, uint32_t text_len)
{
    for (auto &r : core_fb_paths) {
        if (!strcmp(r.name, n)) {
            if (__atomic_load_n(&r.text_len, __ATOMIC_ACQUIRE) != 0) return;
            snprintf(r.path, sizeof r.path, "%s", p ? p : "");
            r.base = base;
            r.text_rva = text_rva;
            __atomic_store_n(&r.text_len, text_len, __ATOMIC_RELEASE);
            return;
        }
    }
}
void tt_builtin_log_core_file_back_paths(void)
{
    static bool logged;
    if (!tt_debug || __atomic_exchange_n(&logged, true, __ATOMIC_RELAXED)) return;
    for (const auto &r : core_fb_paths)
        if (r.path[0]) tt_log("file-back: %s.dll -> %s\n", r.name, r.path);
}
extern "C" int tt_vm_program_prot(const void *addr);
static long diff_core_text(const core_fb_record &r, uint32_t *first_rva)
{
    *first_rva = 0;
    uint32_t text_len = __atomic_load_n(&r.text_len, __ATOMIC_ACQUIRE);
    if (!text_len || !r.path[0] || !r.base) return -1;
    int fd;
    do { fd = open(r.path, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return -1;
    uint8_t dbuf[4096], lbuf[4096];
    long diffs = 0;
    for (uint32_t off = 0; off < text_len; ) {
        size_t chunk = text_len - off > sizeof dbuf ? sizeof dbuf : (size_t)(text_len - off);
        ssize_t n;
        do { n = pread(fd, dbuf, chunk, (off_t)(r.text_rva + off)); } while (n < 0 && errno == EINTR);
        if (n <= 0) { close(fd); return -1; }
        int prot = tt_vm_program_prot(r.base + r.text_rva + off);
        if (prot >= 0 && ((prot & 0x100) || (prot & 0xFF) == 1)) { close(fd); return -1; }
        if (!tt_peek_copy(lbuf, r.base + r.text_rva + off, (size_t)n)) { close(fd); return -1; }
        for (ssize_t i = 0; i < n; i++) {
            if (dbuf[i] != lbuf[i]) {
                if (!diffs) *first_rva = r.text_rva + off + (uint32_t)i;
                diffs++;
            }
        }
        off += (uint32_t)n;
    }
    close(fd);
    return diffs;
}
extern "C" void *(*tt_unixlib_ntdll_mmap(void))(void *, size_t, int, int, int, off_t);   /* unixlib.cpp */
extern int (*tt_unixlib_ntdll_mprotect(void))(void *, size_t, int);                      /* unixlib.cpp */
#ifdef __x86_64__
extern void (*tt_unixlib_set_eos_map_req(void))(struct tt_eos_map_req *);                /* unixlib.cpp */
extern uint32_t (*tt_unixlib_eos_map_image(void))(struct tt_eos_map_req *);              /* unixlib.cpp */
extern bool tt_syscall_stubs_active(void);                                               /* syscall.cpp */
extern bool tt_syscall_stubs_native(void);                                               /* syscall.cpp */
static uintptr_t tt_ntdll_eat_addr(const char *sym);
static void *g_eos_mapview_teb;
static void (*g_eos_mapview_diag)(void *);
void tt_eos_mapview_begin(void *teb, void (*pre_diag)(void *))
{
    g_eos_mapview_teb = teb;
    g_eos_mapview_diag = pre_diag;
}
void tt_eos_mapview_end(void)
{
    g_eos_mapview_teb = nullptr;
    g_eos_mapview_diag = nullptr;
}
extern "C" LONG tt_eos_invoke_mapview(void *win_rsp, void *win_rbp, void *tramp, void *nt_fn, const uint64_t args[10]);
extern "C" void tt_eos_invoke_mapview_ret(void);
extern "C" bool tt_unixlib_is_ntdll_code(const void *);
__asm__(
    ".pushsection .text\n"
    ".p2align 4\n"
    ".globl tt_eos_invoke_mapview\n.hidden tt_eos_invoke_mapview\n.type tt_eos_invoke_mapview,@function\n"
    ".globl tt_eos_invoke_mapview_ret\n.hidden tt_eos_invoke_mapview_ret\n"
    "tt_eos_invoke_mapview:\n"
    "    .cfi_startproc\n"
    "    pushq %rbp\n"
    "    .cfi_def_cfa_offset 16\n"
    "    .cfi_offset %rbp, -16\n"
    "    pushq %rbx\n"
    "    .cfi_def_cfa_offset 24\n"
    "    .cfi_offset %rbx, -24\n"
    "    pushq %r12\n"
    "    .cfi_def_cfa_offset 32\n"
    "    .cfi_offset %r12, -32\n"
    "    pushq %r13\n"
    "    .cfi_def_cfa_offset 40\n"
    "    .cfi_offset %r13, -40\n"
    "    pushq %r14\n"
    "    .cfi_def_cfa_offset 48\n"
    "    .cfi_offset %r14, -48\n"
    "    pushq %r15\n"
    "    .cfi_def_cfa_offset 56\n"
    "    .cfi_offset %r15, -56\n"
    "    movq %rsp, %r12\n"
    "    .cfi_def_cfa_register %r12\n"
    "    movq %rdx, %rax\n"
    "    movq %r8,  %rdx\n"
    "    leaq -8(%rdi), %rsp\n"
    "    movq %rsi, %rbp\n"
    "    xorl %ebx, %ebx\n"
    "    xorl %edi, %edi\n"
    "    xorl %esi, %esi\n"
    "    xorl %r13d, %r13d\n"
    "    xorl %r14d, %r14d\n"
    "    xorl %r15d, %r15d\n"
    "    jmpq *%rax\n"
    "tt_eos_invoke_mapview_ret:\n"
    "    movq %gs:0x30, %rcx\n"
    "    movb $0, 0x340(%rcx)\n"
    "    movq %r12, %rsp\n"
    "    .cfi_def_cfa_register %rsp\n"
    "    popq %r15\n"
    "    .cfi_def_cfa_offset 48\n"
    "    popq %r14\n"
    "    .cfi_def_cfa_offset 40\n"
    "    popq %r13\n"
    "    .cfi_def_cfa_offset 32\n"
    "    popq %r12\n"
    "    .cfi_def_cfa_offset 24\n"
    "    popq %rbx\n"
    "    .cfi_def_cfa_offset 16\n"
    "    popq %rbp\n"
    "    .cfi_def_cfa_offset 8\n"
    "    ret\n"
    "    .cfi_endproc\n"
    ".size tt_eos_invoke_mapview, . - tt_eos_invoke_mapview\n"
    ".popsection\n"
);
static int eos_diag_level(void)
{
    const char *v = getenv("TITANIA_EOS_DIAG");
    return (v && *v) ? atoi(v) : 0;
}
static const char *const eos_wp_tags[16] = {
    "ntdll", "peb", "peb_ldr", "ntdll.so", "kuser", "kuser_disp", "ntdll.so.rodata",
    "teb", "sysframe", "so_hdr_sym", "so_relro", "self_pe", "so_text", "so_data", "ctrl_so", "titania"
};
static void eos_wp_build_ranges(tt_eos_wp_range *wp_ranges, int *wp_n_out, uint32_t *wp_pages_out,
                                const void *teb_in, bool include_ntdll,
                                uintptr_t self_base, const tt_eos_map_sec *self_secs, int self_nsecs,
                                const uint8_t *self_pe_img,
                                uintptr_t excl1_lo, uintptr_t excl1_hi,
                                uintptr_t excl2_lo, uintptr_t excl2_hi,
                                uintptr_t *sud_lo, uintptr_t *sud_len, void **sud_sel,
                                void *ctrl_so = nullptr, bool watch_titania_hdr = false)
{
    int wp_n = 0;
    uint32_t wp_total_pages = 0;
    const uint8_t *wp_teb = (const uint8_t *)teb_in;
    if (!wp_teb) {
        unsigned long gs = 0;
        if (syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) == 0 && gs) wp_teb = (const uint8_t *)(uintptr_t)gs;
    }
    uintptr_t teb_pg = (uintptr_t)wp_teb & ~(uintptr_t)0xFFFull;
    auto add_wp = [&](uintptr_t lo, uintptr_t hi, uintptr_t tag_base, int orig_prot, uint8_t tag_id) {
        lo &= ~(uintptr_t)0xFFFull;
        hi = (hi + 0xFFFu) & ~(uintptr_t)0xFFFull;
        if (hi <= lo || wp_n >= TT_EOS_WP_MAX_RANGES) return;
        struct seg { uintptr_t a, b; } pend[8] = { { lo, hi } };
        int np = 1;
        for (int j = 0; j < wp_n && np > 0; j++) {
            uintptr_t rlo = wp_ranges[j].lo, rhi = wp_ranges[j].hi;
            for (int k = 0; k < np; ) {
                if (pend[k].a < rhi && pend[k].b > rlo) {
                    uintptr_t a = pend[k].a, b = pend[k].b;
                    if (a < rlo && b > rhi && np < 8) {
                        pend[k] = { a, rlo };
                        pend[np++] = { rhi, b };
                        k++;
                    } else if (a < rlo) {
                        pend[k].b = rlo;
                        k++;
                    } else if (b > rhi) {
                        pend[k].a = rhi;
                        k++;
                    } else {
                        pend[k] = pend[--np];
                    }
                } else {
                    k++;
                }
            }
        }
        for (int k = 0; k < np && wp_n < TT_EOS_WP_MAX_RANGES; k++) {
            if (pend[k].b <= pend[k].a) continue;
            uint32_t npg = (uint32_t)((pend[k].b - pend[k].a) >> 12);
            if (npg > UINT32_MAX - wp_total_pages) continue;
            wp_ranges[wp_n++] = { pend[k].a, pend[k].b, tag_base, orig_prot, wp_total_pages, tag_id };
            wp_total_pages += npg;
        }
    };
    if (include_ntdll) {
        uint8_t *nt_b = __atomic_load_n(&nt_body_base, __ATOMIC_ACQUIRE);
        if (nt_b) {
            const IMAGE_NT_HEADERS_N *nth = builtin_nt(nt_b);
            uintptr_t ntb = (uintptr_t)nt_b;
            size_t ntsz = nth->OptionalHeader.SizeOfImage;
            add_wp(ntb, ntb + 0x1000u, ntb, PROT_READ, 0u);
            const IMAGE_SECTION_HEADER *sh = (const IMAGE_SECTION_HEADER *)(const void *)((const uint8_t *)&nth->OptionalHeader + nth->FileHeader.SizeOfOptionalHeader);
            for (uint16_t si = 0; si < nth->FileHeader.NumberOfSections; si++) {
                size_t slen = sh[si].VirtualSize > sh[si].SizeOfRawData ? sh[si].VirtualSize : sh[si].SizeOfRawData;
                if (!slen || sh[si].VirtualAddress >= ntsz) continue;
                if (slen > ntsz - sh[si].VirtualAddress) slen = ntsz - sh[si].VirtualAddress;
                int pr = PROT_READ;
                if (sh[si].Characteristics & 0x20000000u) pr |= PROT_EXEC;
                if (sh[si].Characteristics & 0x80000000u) pr |= PROT_WRITE;
                add_wp(ntb + sh[si].VirtualAddress, ntb + sh[si].VirtualAddress + slen, ntb, pr, 0u);
            }
        }
    }
    uintptr_t peb_a = 0, ldr_a = 0;
    if (wp_teb && tt_peek_copy(&peb_a, wp_teb + 0x60, sizeof peb_a) && peb_a) {
        uintptr_t peb_pg = peb_a & ~(uintptr_t)0xFFFull;
        add_wp(peb_pg, peb_pg + 0x1000u, peb_a, PROT_READ | PROT_WRITE, 1u);
        if (tt_peek_copy(&ldr_a, (const uint8_t *)peb_a + 0x18, sizeof ldr_a) && ldr_a) {
            uintptr_t ldr_pg = ldr_a & ~(uintptr_t)0xFFFull;
            add_wp(ldr_pg, ldr_pg + 0x1000u, ldr_a, PROT_READ | PROT_WRITE, 2u);
        }
    }
    extern uintptr_t tt_unixlib_ntdll_so_base(void);
    extern uintptr_t tt_unixlib_ntdll_so_hdr_hi(void);
    extern void tt_unixlib_ntdll_so_rodata(uintptr_t *lo, uintptr_t *hi);
    extern void tt_unixlib_ntdll_so_relro(uintptr_t *lo, uintptr_t *hi);
    extern void tt_unixlib_ntdll_so_text(uintptr_t *lo, uintptr_t *hi);
    extern void tt_unixlib_ntdll_so_data(uintptr_t *lo, uintptr_t *hi);
    uintptr_t so_b = tt_unixlib_ntdll_so_base();
    if (so_b && (so_b & 0xFFFu) == 0 && !tt_unixlib_is_ntdll_code((const void *)so_b))
        add_wp(so_b, so_b + 0x1000u, so_b, PROT_READ, 3u);
    uint32_t kprobe = 0;
    if (tt_peek_copy(&kprobe, (const void *)(uintptr_t)0x7FFE0000ull, sizeof kprobe))
        add_wp(0x7FFE0000ull, 0x7FFE1000ull, 0x7FFE0000ull, PROT_READ, 4u);
    uintptr_t dprobe = 0;
    if (tt_peek_copy(&dprobe, (const void *)(uintptr_t)0x7FFE1000ull, sizeof dprobe))
        add_wp(0x7FFE1000ull, 0x7FFE2000ull, 0x7FFE1000ull,
               tt_anticheat_eos_game() ? (PROT_READ | PROT_WRITE) : PROT_READ, 5u);
    uintptr_t ro_lo = 0, ro_hi = 0;
    tt_unixlib_ntdll_so_rodata(&ro_lo, &ro_hi);
    if (ro_lo && ro_hi > ro_lo && (ro_lo & 0xFFFu) == 0 && !tt_unixlib_is_ntdll_code((const void *)ro_lo))
        add_wp(ro_lo, ro_hi, so_b ? so_b : ro_lo, PROT_READ, 6u);
    uintptr_t teb_self = 0;
    if (wp_teb && teb_pg && tt_peek_copy(&teb_self, wp_teb + 0x30, sizeof teb_self)) {
        add_wp(teb_pg, teb_pg + 0x1000u, (uintptr_t)wp_teb, PROT_READ | PROT_WRITE, 7u);
        extern bool tt_syscall_eos_orig_sud(const void *teb, uintptr_t *lo, uintptr_t *len, void **sel);
        tt_syscall_eos_orig_sud(wp_teb, sud_lo, sud_len, sud_sel);
    }
    uintptr_t teb378 = 0;
    if (wp_teb && tt_peek_copy(&teb378, wp_teb + 0x378, sizeof teb378) && teb378) {
        uintptr_t sf_pg = teb378 & ~(uintptr_t)0xFFFull;
        uintptr_t sf_probe = 0;
        if (sf_pg && !(sf_pg < excl1_hi && sf_pg + 0x1000u > excl1_lo) &&
            !(sf_pg < excl2_hi && sf_pg + 0x1000u > excl2_lo) &&
            tt_peek_copy(&sf_probe, (const void *)sf_pg, sizeof sf_probe))
            add_wp(sf_pg, sf_pg + 0x1000u, (teb378 & 0xFFFu) == 0 ? teb378 : sf_pg, PROT_READ | PROT_WRITE, 8u);
    }
    uintptr_t so_hdr_hi = tt_unixlib_ntdll_so_hdr_hi();
    if (so_b && (so_b & 0xFFFu) == 0 && so_hdr_hi > so_b + 0x1000u &&
        !tt_unixlib_is_ntdll_code((const void *)(so_b + 0x1000u)))
        add_wp(so_b + 0x1000u, so_hdr_hi, so_b, PROT_READ, 9u);
    uintptr_t relro_lo = 0, relro_hi = 0;
    tt_unixlib_ntdll_so_relro(&relro_lo, &relro_hi);
    if (relro_lo && relro_hi > relro_lo && (relro_lo & 0xFFFu) == 0 &&
        !tt_unixlib_is_ntdll_code((const void *)relro_lo))
        add_wp(relro_lo, relro_hi, so_b ? so_b : relro_lo, PROT_READ, 10u);
    if (self_base && self_secs && self_nsecs > 0) {
        add_wp(self_base, self_base + 0x1000u, self_base, PROT_READ | PROT_WRITE, 11u);
        for (int si = 0; si < self_nsecs; si++) {
            if (self_secs[si].rva == LAZY_TEXT_AT || !self_secs[si].len) continue;
            add_wp(self_base + self_secs[si].rva, self_base + self_secs[si].rva + self_secs[si].len,
                   self_base, PROT_READ | PROT_WRITE, 11u);
        }
    } else if (self_pe_img) {
        const IMAGE_NT_HEADERS_N *nth = builtin_nt(const_cast<uint8_t *>(self_pe_img));
        uintptr_t sb = (uintptr_t)self_pe_img;
        size_t ssz = nth->OptionalHeader.SizeOfImage;
        add_wp(sb, sb + 0x1000u, sb, PROT_READ, 11u);
        const IMAGE_SECTION_HEADER *sh = (const IMAGE_SECTION_HEADER *)(const void *)((const uint8_t *)&nth->OptionalHeader + nth->FileHeader.SizeOfOptionalHeader);
        for (uint16_t si = 0; si < nth->FileHeader.NumberOfSections; si++) {
            if (sh[si].Characteristics & 0x20000000u) continue; /* non-.text */
            size_t slen = sh[si].VirtualSize > sh[si].SizeOfRawData ? sh[si].VirtualSize : sh[si].SizeOfRawData;
            if (!slen || sh[si].VirtualAddress >= ssz) continue;
            if (slen > ssz - sh[si].VirtualAddress) slen = ssz - sh[si].VirtualAddress;
            int pr = PROT_READ | ((sh[si].Characteristics & 0x80000000u) ? PROT_WRITE : 0);
            add_wp(sb + sh[si].VirtualAddress, sb + sh[si].VirtualAddress + slen, sb, pr, 11u);
        }
    }
    uintptr_t tx_lo = 0, tx_hi = 0;
    tt_unixlib_ntdll_so_text(&tx_lo, &tx_hi);
    if (tx_lo && tx_hi > tx_lo && (tx_lo & 0xFFFu) == 0)
        add_wp(tx_lo, tx_hi, so_b ? so_b : tx_lo, PROT_READ | PROT_EXEC, 12u);
    uintptr_t da_lo = 0, da_hi = 0;
    tt_unixlib_ntdll_so_data(&da_lo, &da_hi);
    if (da_lo && da_hi > da_lo && (da_lo & 0xFFFu) == 0)
        add_wp(da_lo, da_hi, so_b ? so_b : da_lo, PROT_READ | PROT_WRITE, 13u);
    if (ctrl_so) {
        struct link_map *lm = nullptr;
        if (dlinfo(ctrl_so, RTLD_DI_LINKMAP, &lm) == 0 && lm && lm->l_addr) {
            struct ctrl_scan {
                uintptr_t want_addr, want_ld;
                uintptr_t lo[8], hi[8], base;
                int prot[8];
                int n;
            } cs{};
            cs.want_addr = (uintptr_t)lm->l_addr;
            cs.want_ld = (uintptr_t)lm->l_ld;
            dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
                auto *c = (ctrl_scan *)data;
                if ((uintptr_t)info->dlpi_addr != c->want_addr) return 0;
                if (c->want_ld) {
                    bool dyn_match = false;
                    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                        if (info->dlpi_phdr[i].p_type == PT_DYNAMIC &&
                            (uintptr_t)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr) == c->want_ld) {
                            dyn_match = true;
                            break;
                        }
                    }
                    if (!dyn_match) return 0;
                }
                uintptr_t relro_lo = 0, relro_hi = 0;
                for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                    if (info->dlpi_phdr[i].p_type == PT_GNU_RELRO && info->dlpi_phdr[i].p_memsz) {
                        relro_lo = (uintptr_t)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr) & ~(uintptr_t)0xFFFull;
                        relro_hi = (uintptr_t)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr + info->dlpi_phdr[i].p_memsz) & ~(uintptr_t)0xFFFull;
                    }
                }
                c->base = (uintptr_t)info->dlpi_addr;
                auto push = [&](uintptr_t a, uintptr_t b, int pr) {
                    if (b > a && c->n < 8) { c->lo[c->n] = a; c->hi[c->n] = b; c->prot[c->n] = pr; c->n++; }
                };
                for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                    const ElfW(Phdr) &ph = info->dlpi_phdr[i];
                    if (ph.p_type != PT_LOAD || !ph.p_memsz) continue;
                    uintptr_t slo = (uintptr_t)(info->dlpi_addr + ph.p_vaddr) & ~(uintptr_t)0xFFFull;
                    uintptr_t shi = ((uintptr_t)(info->dlpi_addr + ph.p_vaddr + ph.p_memsz) + 0xFFFu) & ~(uintptr_t)0xFFFull;
                    int pr = ((ph.p_flags & PF_R) ? PROT_READ : 0) |
                             ((ph.p_flags & PF_W) ? PROT_WRITE : 0) |
                             ((ph.p_flags & PF_X) ? PROT_EXEC : 0);
                    uintptr_t ra = slo > relro_lo ? slo : relro_lo;
                    uintptr_t rb = shi < relro_hi ? shi : relro_hi;
                    if ((pr & PROT_WRITE) && rb > ra) {
                        push(slo, ra, pr);
                        push(ra, rb, pr & ~PROT_WRITE);
                        push(rb, shi, pr);
                    } else {
                        push(slo, shi, pr);
                    }
                }
                return 1;
            }, &cs);
            for (int i = 0; i < cs.n; i++)
                add_wp(cs.lo[i], cs.hi[i], cs.base, cs.prot[i], 14u);
        }
    }
    if (watch_titania_hdr) {
        Dl_info di{};
        if (dladdr((const void *)&eos_wp_build_ranges, &di) && di.dli_fbase) {
            uintptr_t tb = (uintptr_t)di.dli_fbase;
            uint32_t magic = 0;
            if ((tb & 0xFFFu) == 0 && tb != so_b && !tt_unixlib_is_ntdll_code((const void *)tb) &&
                tt_peek_copy(&magic, (const void *)tb, sizeof magic) && magic == 0x464c457fu) {
                struct tt_hdr_chk { uintptr_t want; bool ro_only; } chk{ tb, false };
                dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
                    auto *c = (tt_hdr_chk *)data;
                    if ((uintptr_t)info->dlpi_addr != c->want) return 0;
                    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                        const ElfW(Phdr) &ph = info->dlpi_phdr[i];
                        if (ph.p_type == PT_LOAD && ph.p_vaddr == 0 && ph.p_memsz >= 0x1000u) {
                            c->ro_only = (ph.p_flags == PF_R);
                            break;
                        }
                    }
                    return 1;
                }, &chk);
                if (chk.ro_only)
                    add_wp(tb, tb + 0x1000u, tb, PROT_READ, 15u);
            }
        }
    }
    *wp_n_out = wp_n;
    *wp_pages_out = wp_total_pages;
}
static const char *eos_wp_hit_obj(uint8_t tag_id, const char *ctrl_name)
{
    switch (tag_id) {
    case 3u: case 6u: case 9u: case 10u: case 12u: case 13u: return "ntdll.so";
    case 14u: return (ctrl_name && ctrl_name[0]) ? ctrl_name : "ctrl_so";
    case 15u: return "titania";
    default: return tag_id < 16u ? eos_wp_tags[tag_id] : "?";
    }
}
static void eos_wp_log_phase(const char *phase, const tt_eos_map_req &req, int8_t want_sec, int pidx,
                             int extra_secs = -1, const char *ctrl_name = nullptr)
{
    uint32_t ptot = req.wp_phase_hits[pidx];
    uint32_t total = req.wp_total_hits;
    uint32_t rec = total < req.wp_max_hits ? total : req.wp_max_hits;
    bool step_mode = (req.wp_step_budget > 0);
    if (extra_secs >= 0) {
        if (req.wp_phase_fails[pidx])
            tt_log("eos-diag(watchpoint:%s): total=%u secs=%d ranges=%d armed_mask=0x%llx tags=0x%x dur_ns=%llu arm_fail=%u\n",
                   phase, ptot, extra_secs, req.wp_n_ranges,
                   (unsigned long long)req.wp_phase_armed[pidx], req.wp_phase_tags[pidx],
                   (unsigned long long)req.wp_phase_dur_ns[pidx], req.wp_phase_fails[pidx]);
        else
            tt_log("eos-diag(watchpoint:%s): total=%u secs=%d ranges=%d armed_mask=0x%llx tags=0x%x dur_ns=%llu\n",
                   phase, ptot, extra_secs, req.wp_n_ranges,
                   (unsigned long long)req.wp_phase_armed[pidx], req.wp_phase_tags[pidx],
                   (unsigned long long)req.wp_phase_dur_ns[pidx]);
    } else if (step_mode) {
        char extra_tail[96];
        if (ctrl_name && ctrl_name[0] && req.wp_phase_fails[pidx])
            snprintf(extra_tail, sizeof extra_tail, " steps=%u/%u ctrl=%s arm_fail=%u",
                     req.wp_steps_used, req.wp_step_budget, ctrl_name, req.wp_phase_fails[pidx]);
        else if (ctrl_name && ctrl_name[0])
            snprintf(extra_tail, sizeof extra_tail, " steps=%u/%u ctrl=%s",
                     req.wp_steps_used, req.wp_step_budget, ctrl_name);
        else if (req.wp_phase_fails[pidx])
            snprintf(extra_tail, sizeof extra_tail, " steps=%u/%u arm_fail=%u",
                     req.wp_steps_used, req.wp_step_budget, req.wp_phase_fails[pidx]);
        else
            snprintf(extra_tail, sizeof extra_tail, " steps=%u/%u",
                     req.wp_steps_used, req.wp_step_budget);
        tt_log("eos-diag(watchpoint:%s): total=%u ranges=%d armed_mask=0x%llx tags=0x%x dur_ns=%llu%s\n",
               phase, ptot, req.wp_n_ranges,
               (unsigned long long)req.wp_phase_armed[pidx], req.wp_phase_tags[pidx],
               (unsigned long long)req.wp_phase_dur_ns[pidx], extra_tail);
    } else {
        if (req.wp_phase_fails[pidx])
            tt_log("eos-diag(watchpoint:%s): total=%u ranges=%d armed_mask=0x%llx tags=0x%x dur_ns=%llu arm_fail=%u\n",
                   phase, ptot, req.wp_n_ranges,
                   (unsigned long long)req.wp_phase_armed[pidx], req.wp_phase_tags[pidx],
                   (unsigned long long)req.wp_phase_dur_ns[pidx], req.wp_phase_fails[pidx]);
        else
            tt_log("eos-diag(watchpoint:%s): total=%u ranges=%d armed_mask=0x%llx tags=0x%x dur_ns=%llu\n",
                   phase, ptot, req.wp_n_ranges,
                   (unsigned long long)req.wp_phase_armed[pidx], req.wp_phase_tags[pidx],
                   (unsigned long long)req.wp_phase_dur_ns[pidx]);
    }
    uint32_t max_show = step_mode ? req.wp_max_hits : 64u;
    uint32_t shown = 0;
    for (uint32_t hi = 0; hi < rec; hi++) {
        const tt_eos_wp_hit &h = req.wp_hits[hi];
        if (extra_secs >= 0 ? (h.sec_idx < 0) : (h.sec_idx != want_sec)) continue;
        if (shown < max_show) {
            const char *tg = h.tag_id < 16u ? eos_wp_tags[h.tag_id] : "?";
            if (extra_secs >= 0)
                tt_log("eos-diag(watchpoint:%s): [%u] sec=%d %s+0x%lx fault=0x%lx rip=0x%lx w=%u\n",
                       phase, shown, (int)h.sec_idx, tg, (unsigned long)h.offset, (unsigned long)h.fault_addr,
                       (unsigned long)h.rip, (unsigned)((h.err_code & 2u) != 0));
            else if (step_mode)
                tt_log("eos-diag(watchpoint:%s): [%u] %s+0x%lx obj=%s fault=0x%lx rip=0x%lx w=%u step=%u\n",
                       phase, shown, tg, (unsigned long)h.offset, eos_wp_hit_obj(h.tag_id, ctrl_name),
                       (unsigned long)h.fault_addr, (unsigned long)h.rip,
                       (unsigned)((h.err_code & 2u) != 0), h.step_idx);
            else
                tt_log("eos-diag(watchpoint:%s): [%u] %s+0x%lx fault=0x%lx rip=0x%lx w=%u\n",
                       phase, shown, tg, (unsigned long)h.offset, (unsigned long)h.fault_addr,
                       (unsigned long)h.rip, (unsigned)((h.err_code & 2u) != 0));
        }
        shown++;
    }
    if (ptot > max_show)
        tt_log("eos-diag(watchpoint:%s): ... (%u more hits omitted, total=%u)\n", phase, ptot - max_show, ptot);
}
bool tt_eos_wp_active(void) { return eos_diag_level() >= 2; }
uint32_t tt_eos_wp_dlprobe_steps(void)
{
    const char *v = getenv("TITANIA_EOS_WP_STEPS");
    if (v && *v) {
        char *end = nullptr;
        unsigned long n = strtoul(v, &end, 0);
        if (end != v && *end == '\0')
            return n > UINT32_MAX ? UINT32_MAX : (uint32_t)n;
    }
    return 128u;
}
static void eos_wp_run_call_impl(const char *phase, void *teb, const char *self_dll,
                                 uintptr_t skip_lo, uintptr_t skip_hi,
                                 uint32_t step_budget, void *ctrl_so, const char *ctrl_name,
                                 bool watch_titania_hdr,
                                 void (*fn)(void *), void *ctx)
{
    if (!fn) return;
    if (eos_diag_level() < 2) { fn(ctx); return; }
    extern void (*tt_unixlib_wp_arm_ext(void))(struct tt_eos_map_req *, int8_t, uintptr_t, uintptr_t);
    extern void (*tt_unixlib_wp_disarm_ext(void))(struct tt_eos_map_req *);
    auto arm_fn = tt_unixlib_wp_arm_ext();
    auto disarm_fn = tt_unixlib_wp_disarm_ext();
    if (!arm_fn || !disarm_fn) { fn(ctx); return; }
    const uint8_t *self_img = nullptr;
    if (self_dll && self_dll[0]) {
        tt::module_loc loc = tt::with_module_by_name(self_dll, [](tt_module *m) {
            return (m && m->builtin) ? tt::locate_module_locked(m) : tt::module_loc{};
        });
        if (loc.found) self_img = (const uint8_t *)loc.base;
    }
    tt_eos_map_req req{};
    tt_eos_wp_range wp_ranges[TT_EOS_WP_MAX_RANGES];
    int wp_n = 0;
    uint32_t wp_total_pages = 0;
    uintptr_t req_lo = (uintptr_t)&req & ~(uintptr_t)0xFFFull;
    uintptr_t req_hi = ((uintptr_t)&req + sizeof req + 0xFFFu) & ~(uintptr_t)0xFFFull;
    uintptr_t wpr_lo = (uintptr_t)wp_ranges & ~(uintptr_t)0xFFFull;
    uintptr_t wpr_hi = ((uintptr_t)wp_ranges + sizeof wp_ranges + 0xFFFu) & ~(uintptr_t)0xFFFull;
    eos_wp_build_ranges(wp_ranges, &wp_n, &wp_total_pages, teb, /*include_ntdll=*/true,
                        0u, nullptr, 0, self_img, req_lo, req_hi, wpr_lo, wpr_hi,
                        &req.wp_sud_lo, &req.wp_sud_len, &req.wp_sud_sel, ctrl_so, watch_titania_hdr);
    size_t nwords = ((size_t)wp_total_pages + 63u) / 64u;
    uint32_t max_hits = TT_EOS_WP_MAX_HITS;
    if (step_budget > 0 && step_budget <= UINT32_MAX - 64u && step_budget + 64u > max_hits)
        max_hits = step_budget + 64u;
    std::vector<uint64_t> wp_bits;
    std::vector<tt_eos_wp_hit> wp_hits;
    if (wp_n <= 0 || nwords == 0 ||
        !tt::try_vec_grow(wp_bits, nwords) ||
        !tt::try_vec_grow(wp_hits, max_hits)) {
        fn(ctx);
        return;
    }
    wp_bits.assign(nwords, ~0ULL);
    if (wp_total_pages & 63u)
        wp_bits[nwords - 1u] = (1ULL << (wp_total_pages & 63u)) - 1ULL;
    wp_hits.resize(max_hits);
    req.watchpoint_diag = 1;
    req.wp_ranges = wp_ranges;
    req.wp_n_ranges = wp_n;
    req.wp_total_pages = wp_total_pages;
    req.wp_armed_bits = wp_bits.data();
    req.wp_armed_words = nwords;
    req.wp_hits = wp_hits.data();
    req.wp_max_hits = max_hits;
    req.wp_step_budget = step_budget;
    arm_fn(&req, -1, skip_lo, skip_hi);
    struct timespec ts0{}, ts1{};
    int t0_ok = (clock_gettime(CLOCK_MONOTONIC, &ts0) == 0);
    fn(ctx);
    int t1_ok = (clock_gettime(CLOCK_MONOTONIC, &ts1) == 0);
    disarm_fn(&req);
    if (t0_ok && t1_ok) {
        uint64_t n0 = (uint64_t)ts0.tv_sec * 1000000000ULL + (uint64_t)ts0.tv_nsec;
        uint64_t n1 = (uint64_t)ts1.tv_sec * 1000000000ULL + (uint64_t)ts1.tv_nsec;
        if (n1 >= n0) req.wp_phase_dur_ns[0] = n1 - n0;
    }
    eos_wp_log_phase(phase, req, -1, 0, -1, ctrl_name);
}
void tt_eos_wp_run_call(const char *phase, void *teb, const char *self_dll,
                        uintptr_t skip_lo, uintptr_t skip_hi,
                        void (*fn)(void *), void *ctx)
{
    eos_wp_run_call_impl(phase, teb, self_dll, skip_lo, skip_hi, 0u, nullptr, nullptr, false, fn, ctx);
}
void tt_eos_wp_run_dlprobe(const char *phase, void *teb, uint32_t step_budget,
                           void *ctrl_so, const char *ctrl_name,
                           void (*fn)(void *), void *ctx)
{
    eos_wp_run_call_impl(phase, teb, nullptr, 0u, 0u, step_budget, ctrl_so, ctrl_name, ctrl_so != nullptr, fn, ctx);
}
void *tt_eos_wp_run_mmap(const char *phase, void *teb, void *addr, size_t len, int prot, int flags, int fd, off_t off, int *err_out)
{
    extern uint32_t (*tt_unixlib_eos_map_image(void))(struct tt_eos_map_req *);
    auto eos_map = tt_unixlib_eos_map_image();
    if (!eos_map) { if (err_out) *err_out = ENOSYS; return MAP_FAILED; }
    tt_eos_map_req req{};
    req.op = 1;
    req.op_addr = addr;
    req.op_len = len;
    req.op_prot = prot;
    req.op_flags = flags;
    req.fd = fd;
    req.op_off = off;
    req.mmap_ret = MAP_FAILED;
    tt_eos_wp_range wp_ranges[TT_EOS_WP_MAX_RANGES];
    std::vector<uint64_t> wp_bits;
    std::vector<tt_eos_wp_hit> wp_hits;
    if (eos_diag_level() >= 2) {
        int wp_n = 0;
        uint32_t wp_total_pages = 0;
        uintptr_t req_lo = (uintptr_t)&req & ~(uintptr_t)0xFFFull;
        uintptr_t req_hi = ((uintptr_t)&req + sizeof req + 0xFFFu) & ~(uintptr_t)0xFFFull;
        uintptr_t wpr_lo = (uintptr_t)wp_ranges & ~(uintptr_t)0xFFFull;
        uintptr_t wpr_hi = ((uintptr_t)wp_ranges + sizeof wp_ranges + 0xFFFu) & ~(uintptr_t)0xFFFull;
        eos_wp_build_ranges(wp_ranges, &wp_n, &wp_total_pages, teb, /*include_ntdll=*/true,
                            0u, nullptr, 0, nullptr, req_lo, req_hi, wpr_lo, wpr_hi,
                            &req.wp_sud_lo, &req.wp_sud_len, &req.wp_sud_sel);
        size_t nwords = ((size_t)wp_total_pages + 63u) / 64u;
        if (wp_n > 0 && nwords > 0 &&
            tt::try_vec_grow(wp_bits, nwords) &&
            tt::try_vec_grow(wp_hits, TT_EOS_WP_MAX_HITS)) {
            wp_bits.assign(nwords, ~0ULL);
            if (wp_total_pages & 63u)
                wp_bits[nwords - 1u] = (1ULL << (wp_total_pages & 63u)) - 1ULL;
            wp_hits.resize(TT_EOS_WP_MAX_HITS);
            req.watchpoint_diag = 1;
            req.wp_ranges = wp_ranges;
            req.wp_n_ranges = wp_n;
            req.wp_total_pages = wp_total_pages;
            req.wp_armed_bits = wp_bits.data();
            req.wp_armed_words = nwords;
            req.wp_hits = wp_hits.data();
            req.wp_max_hits = TT_EOS_WP_MAX_HITS;
        }
    }
    eos_map(&req);
    if (req.watchpoint_diag) eos_wp_log_phase(phase, req, -1, 0);
    if (err_out) *err_out = req.ok ? 0 : (req.err_out ? req.err_out : EIO);
    return req.mmap_ret;
}
/* Probe 2: libc!mmap Hook #2 matrix probe (anon RW/RX + FD(ntdll.dll) RO/RX from BOTH ntdll.so and titania). */
[[gnu::noinline]] static void *eos_wp_titania_mmap_call(int prot, int flags, int fd)
{
    void *r = mmap(nullptr, 0x1000u, prot, flags, fd, 0);
    __asm__ __volatile__("" : "+r"(r) :: "memory");
    return r;
}
void tt_eos_wp_run_mmap_matrix(void *teb)
{
    if (eos_diag_level() < 2) return;
    extern uint32_t (*tt_unixlib_eos_map_image(void))(struct tt_eos_map_req *);
    extern void (*tt_unixlib_wp_arm_ext(void))(struct tt_eos_map_req *, int8_t, uintptr_t, uintptr_t);
    extern void (*tt_unixlib_wp_disarm_ext(void))(struct tt_eos_map_req *);
    auto eos_map = tt_unixlib_eos_map_image();
    auto arm_fn = tt_unixlib_wp_arm_ext();
    auto disarm_fn = tt_unixlib_wp_disarm_ext();
    if (!eos_map || !arm_fn || !disarm_fn) return;
    int nt_fd = -1;
    if (core_fb_paths[0].path[0]) {
        do { nt_fd = open(core_fb_paths[0].path, O_RDONLY | O_CLOEXEC); } while (nt_fd < 0 && errno == EINTR);
    }
    struct mmap_case { const char *name; int prot; int flags; int fd; };
    const mmap_case cases[4] = {
        { "anon-rw",  PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1 },
        { "anon-rx",  PROT_READ | PROT_EXEC,  MAP_PRIVATE | MAP_ANONYMOUS, -1 },
        { "ntdll-ro", PROT_READ,              MAP_PRIVATE,                 nt_fd },
        { "ntdll-rx", PROT_READ | PROT_EXEC,  MAP_PRIVATE,                 nt_fd },
    };
    tt_eos_wp_range wp_ranges[TT_EOS_WP_MAX_RANGES];
    std::vector<uint64_t> wp_bits;
    std::vector<tt_eos_wp_hit> wp_hits;
    for (const mmap_case &c : cases) {
        if ((c.flags & MAP_ANONYMOUS) == 0 && c.fd < 0) {
            tt_log("eos-diag(mmap-probe): case=%s caller=ntdll.so ok=0 dur_ns=0 wp_hits=0\n", c.name);
            tt_log("eos-diag(mmap-probe): case=%s caller=titania ok=0 dur_ns=0 wp_hits=0\n", c.name);
            continue;
        }
        for (int from_ntso = 1; from_ntso >= 0; from_ntso--) {
            tt_eos_map_req req{};
            req.op = 1;
            req.op_addr = nullptr;
            req.op_len = 0x1000u;
            req.op_prot = c.prot;
            req.op_flags = c.flags;
            req.fd = c.fd;
            req.op_off = 0;
            req.mmap_ret = MAP_FAILED;
            int wp_n = 0;
            uint32_t wp_total_pages = 0;
            uintptr_t req_lo = (uintptr_t)&req & ~(uintptr_t)0xFFFull;
            uintptr_t req_hi = ((uintptr_t)&req + sizeof req + 0xFFFu) & ~(uintptr_t)0xFFFull;
            uintptr_t wpr_lo = (uintptr_t)wp_ranges & ~(uintptr_t)0xFFFull;
            uintptr_t wpr_hi = ((uintptr_t)wp_ranges + sizeof wp_ranges + 0xFFFu) & ~(uintptr_t)0xFFFull;
            eos_wp_build_ranges(wp_ranges, &wp_n, &wp_total_pages, teb, /*include_ntdll=*/true,
                                0u, nullptr, 0, nullptr, req_lo, req_hi, wpr_lo, wpr_hi,
                                &req.wp_sud_lo, &req.wp_sud_len, &req.wp_sud_sel);
            size_t nwords = ((size_t)wp_total_pages + 63u) / 64u;
            if (wp_n > 0 && nwords > 0 &&
                tt::try_vec_grow(wp_bits, nwords) &&
                tt::try_vec_grow(wp_hits, TT_EOS_WP_MAX_HITS)) {
                wp_bits.assign(nwords, ~0ULL);
                if (wp_total_pages & 63u)
                    wp_bits[nwords - 1u] = (1ULL << (wp_total_pages & 63u)) - 1ULL;
                wp_hits.resize(TT_EOS_WP_MAX_HITS);
                req.watchpoint_diag = 1;
                req.wp_ranges = wp_ranges;
                req.wp_n_ranges = wp_n;
                req.wp_total_pages = wp_total_pages;
                req.wp_armed_bits = wp_bits.data();
                req.wp_armed_words = nwords;
                req.wp_hits = wp_hits.data();
                req.wp_max_hits = TT_EOS_WP_MAX_HITS;
            }
            void *p = MAP_FAILED;
            if (from_ntso) {
                eos_map(&req);
                p = req.mmap_ret;
            } else {
                if (req.watchpoint_diag) arm_fn(&req, -1, 0u, 0u);
                struct timespec ts0{}, ts1{};
                int t0_ok = (clock_gettime(CLOCK_MONOTONIC, &ts0) == 0);
                p = eos_wp_titania_mmap_call(c.prot, c.flags, c.fd);
                int t1_ok = (clock_gettime(CLOCK_MONOTONIC, &ts1) == 0);
                if (req.watchpoint_diag) disarm_fn(&req);
                if (t0_ok && t1_ok) {
                    uint64_t n0 = (uint64_t)ts0.tv_sec * 1000000000ULL + (uint64_t)ts0.tv_nsec;
                    uint64_t n1 = (uint64_t)ts1.tv_sec * 1000000000ULL + (uint64_t)ts1.tv_nsec;
                    if (n1 >= n0) req.wp_phase_dur_ns[0] = n1 - n0;
                }
            }
            if (p != MAP_FAILED) syscall(SYS_munmap, p, 0x1000u);
            const char *caller = from_ntso ? "ntdll.so" : "titania";
            tt_log("eos-diag(mmap-probe): case=%s caller=%s ok=%d dur_ns=%llu wp_hits=%u\n",
                   c.name, caller, (p != MAP_FAILED) ? 1 : 0,
                   (unsigned long long)req.wp_phase_dur_ns[0], req.wp_total_hits);
            if (req.watchpoint_diag && req.wp_total_hits > 0) {
                char ph[48];
                snprintf(ph, sizeof ph, "mmap-probe:%s:%s", c.name, caller);
                eos_wp_log_phase(ph, req, -1, 0);
            }
        }
    }
    if (nt_fd >= 0) close(nt_fd);
}
/* Probe 3: /proc/self/task thread snapshot, DSO link_map/phdr metadata, and pre-ntso exe/auxv snapshot. */
void tt_eos_log_threads(const char *phase)
{
    if (eos_diag_level() < 2) return;
    DIR *d = opendir("/proc/self/task");
    if (!d) return;
    std::string out;
    size_t count = 0;
    while (struct dirent *de = readdir(d)) {
        if (de->d_name[0] < '0' || de->d_name[0] > '9') continue;
        char cpath[96], comm[64];
        snprintf(cpath, sizeof cpath, "/proc/self/task/%s/comm", de->d_name);
        int fd;
        do { fd = open(cpath, O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
        ssize_t n = 0;
        if (fd >= 0) {
            do { n = read(fd, comm, sizeof comm - 1); } while (n < 0 && errno == EINTR);
            close(fd);
        }
        if (n < 0) n = 0;
        while (n > 0 && (comm[n - 1] == '\n' || comm[n - 1] == '\r')) n--;
        comm[n] = '\0';
        if (count) out.push_back(',');
        out.append(de->d_name);
        out.push_back(':');
        out.append(comm[0] ? comm : "?");
        count++;
    }
    closedir(d);
    tt_log("eos-diag(threads:%s): n=%zu [%s]\n", phase ? phase : "", count, out.c_str());
}
void tt_eos_log_dso_meta(const char *label, void *dl_handle, uintptr_t fallback_base)
{
    if (eos_diag_level() < 2) return;
    uintptr_t want_addr = fallback_base, want_ld = 0;
    const char *lm_name = nullptr;
    if (dl_handle) {
        struct link_map *lm = nullptr;
        if (dlinfo(dl_handle, RTLD_DI_LINKMAP, &lm) == 0 && lm) {
            want_addr = (uintptr_t)lm->l_addr;
            want_ld = (uintptr_t)lm->l_ld;
            lm_name = lm->l_name;
        }
    }
    if (!want_addr) return;
    struct dso_dump {
        uintptr_t want_addr, want_ld, dyn_va;
        uint16_t phnum;
        bool found;
        char name[PATH_MAX];
        char loads[512];
        size_t lpos;
    } dd{};
    dd.want_addr = want_addr;
    dd.want_ld = want_ld;
    dl_iterate_phdr([](struct dl_phdr_info *info, size_t, void *data) -> int {
        auto *c = (dso_dump *)data;
        if ((uintptr_t)info->dlpi_addr != c->want_addr) return 0;
        if (c->want_ld) {
            bool dyn_ok = false;
            for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
                if (info->dlpi_phdr[i].p_type == PT_DYNAMIC &&
                    (uintptr_t)(info->dlpi_addr + info->dlpi_phdr[i].p_vaddr) == c->want_ld) {
                    dyn_ok = true;
                    break;
                }
            }
            if (!dyn_ok) return 0;
        }
        c->found = true;
        c->phnum = (uint16_t)info->dlpi_phnum;
        if (info->dlpi_name && info->dlpi_name[0])
            snprintf(c->name, sizeof c->name, "%s", info->dlpi_name);
        for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
            const ElfW(Phdr) &ph = info->dlpi_phdr[i];
            if (ph.p_type == PT_DYNAMIC) c->dyn_va = (uintptr_t)ph.p_vaddr;
            if (ph.p_type != PT_LOAD) continue;
            char fl[4] = { (char)((ph.p_flags & PF_R) ? 'R' : '-'),
                           (char)((ph.p_flags & PF_W) ? 'W' : '-'),
                           (char)((ph.p_flags & PF_X) ? 'X' : '-'), '\0' };
            int w = snprintf(c->loads + c->lpos, sizeof(c->loads) - c->lpos, "%s0x%lx+0x%lx:%s",
                             c->lpos ? "," : "", (unsigned long)ph.p_vaddr, (unsigned long)ph.p_memsz, fl);
            if (w > 0 && c->lpos + (size_t)w < sizeof c->loads) c->lpos += (size_t)w;
        }
        return 1;
    }, &dd);
    const char *nm = dd.name[0] ? dd.name : (lm_name && lm_name[0] ? lm_name : "-");
    tt_log("eos-diag(dso:%s): found=%d l_addr=0x%lx l_name=%s phnum=%u dyn=0x%lx loads=[%s]\n",
           label ? label : "?", dd.found ? 1 : 0, (unsigned long)want_addr, nm,
           (unsigned)dd.phnum, (unsigned long)dd.dyn_va, dd.loads);
}
void tt_eos_log_pre_ntso_meta(void)
{
    if (eos_diag_level() < 2) return;
    static int once = 0;
    if (__atomic_exchange_n(&once, 1, __ATOMIC_ACQ_REL)) return;
    char exe[PATH_MAX];
    ssize_t rl = readlink("/proc/self/exe", exe, sizeof exe - 1);
    if (rl > 0) exe[rl] = '\0'; else { exe[0] = '-'; exe[1] = '\0'; }
    unsigned long phdr = getauxval(AT_PHDR);
    unsigned long phnum = getauxval(AT_PHNUM);
    const char *execfn = (const char *)(uintptr_t)getauxval(AT_EXECFN);
    tt_log("eos-diag(meta:pre-ntso): exe=%s at_phdr=0x%lx at_phnum=%lu at_execfn=%s\n",
           exe, phdr, phnum, (execfn && execfn[0]) ? execfn : "-");
    tt_eos_log_threads("pre-ntso");
}
void tt_eos_log_post_ntso_meta(void *ntso_handle)
{
    if (eos_diag_level() < 2) return;
    extern uintptr_t tt_unixlib_ntdll_so_base(void);
    tt_eos_log_threads("post-ntso");
    tt_eos_log_dso_meta("ntdll.so", ntso_handle, tt_unixlib_ntdll_so_base());
}
/* Probe 4: /proc/self/maps snapshot at pre-k32 and late-state diff at fr-fail / exit. */
struct eos_map_ent {
    uintptr_t lo, hi;
    char perms[5];
    std::string path;
    bool operator<(const eos_map_ent &o) const {
        if (lo != o.lo) return lo < o.lo;
        if (hi != o.hi) return hi < o.hi;
        int pc = memcmp(perms, o.perms, 4);
        if (pc != 0) return pc < 0;
        return path < o.path;
    }
    bool operator==(const eos_map_ent &o) const {
        return lo == o.lo && hi == o.hi && memcmp(perms, o.perms, 4) == 0 && path == o.path;
    }
};
static pthread_mutex_t eos_maps_mu = PTHREAD_MUTEX_INITIALIZER;
static std::vector<eos_map_ent> eos_maps_pre_k32;
static int eos_maps_snap_done;
static int eos_fr_fail_logged;
static int eos_map_kind(const std::string &path)
{
    if (path.empty() || path[0] == '[') return 0; /* anon/special */
    if (path.rfind("/memfd:", 0) == 0) return 1;  /* memfd */
    if (path.find(".so") != std::string::npos) return 2; /* shared object */
    return 3; /* other file */
}
static bool eos_read_proc_maps(std::vector<eos_map_ent> &out)
{
    int fd;
    do { fd = open("/proc/self/maps", O_RDONLY | O_CLOEXEC); } while (fd < 0 && errno == EINTR);
    if (fd < 0) return false;
    std::string cur;
    char buf[8192];
    auto flush_line = [&](const std::string &ln) {
        if (ln.empty()) return;
        const char *s = ln.c_str();
        char *e1 = nullptr, *e2 = nullptr;
        unsigned long lo = strtoul(s, &e1, 16);
        if (!e1 || *e1 != '-') return;
        unsigned long hi = strtoul(e1 + 1, &e2, 16);
        if (!e2 || *e2 != ' ') return;
        const char *p = e2 + 1;
        if (!p[0] || !p[1] || !p[2] || !p[3]) return;
        eos_map_ent ent{};
        ent.lo = (uintptr_t)lo;
        ent.hi = (uintptr_t)hi;
        memcpy(ent.perms, p, 4);
        ent.perms[4] = '\0';
        /* Skip perms, offset, dev, inode (4 whitespace-separated fields). */
        int fields = 0;
        while (*p && fields < 4) {
            while (*p && *p != ' ' && *p != '\t') p++;
            while (*p == ' ' || *p == '\t') p++;
            fields++;
        }
        if (*p) ent.path.assign(p);
        if (tt::try_vec_grow(out, out.size() + 1u))
            out.push_back(std::move(ent));
    };
    for (;;) {
        ssize_t n;
        do { n = read(fd, buf, sizeof buf); } while (n < 0 && errno == EINTR);
        if (n <= 0) break;
        for (ssize_t i = 0; i < n; i++) {
            if (buf[i] == '\n') { flush_line(cur); cur.clear(); }
            else cur.push_back(buf[i]);
        }
    }
    if (!cur.empty()) flush_line(cur);
    close(fd);
    return true;
}
static void eos_maps_snapshot_pre_k32(void)
{
    if (eos_diag_level() < 2) return;
    if (__atomic_load_n(&eos_maps_snap_done, __ATOMIC_ACQUIRE)) return;
    std::vector<eos_map_ent> snap;
    if (!eos_read_proc_maps(snap)) return;
    size_t cnt[4] = {};
    for (const auto &e : snap) cnt[eos_map_kind(e.path)]++;
    std::sort(snap.begin(), snap.end());
    {
        tt::ScopedLock l(eos_maps_mu);
        if (!eos_maps_snap_done) {
            eos_maps_pre_k32 = std::move(snap);
            __atomic_store_n(&eos_maps_snap_done, 1, __ATOMIC_RELEASE);
        }
    }
    tt_log("eos-diag(maps:pre-k32): total=%zu anon=%zu memfd=%zu so=%zu other=%zu\n",
           cnt[0] + cnt[1] + cnt[2] + cnt[3], cnt[0], cnt[1], cnt[2], cnt[3]);
}
static void eos_maps_log_late_diff(const char *phase)
{
    if (eos_diag_level() < 2) return;
    extern void tt_unixlib_libc_mm_addrs(void **libc_mmap, void **libc_mprot);
    extern void tt_unixlib_ntdll_diag_info(uintptr_t *r_brk, uint64_t *dlopen_ns, uintptr_t *so_base, const char **so_name);
    void *libc_mmap = nullptr, *libc_mprot = nullptr;
    tt_unixlib_libc_mm_addrs(&libc_mmap, &libc_mprot);
    uintptr_t r_brk = 0;
    tt_unixlib_ntdll_diag_info(&r_brk, nullptr, nullptr, nullptr);
    auto hex8 = [](uintptr_t addr, char out[17]) {
        uint8_t b[8];
        if (!addr || !tt_peek_copy(b, (const void *)addr, sizeof b)) { out[0] = '-'; out[1] = '\0'; return; }
        static const char hx[] = "0123456789abcdef";
        for (size_t i = 0; i < 8; i++) { out[2 * i] = hx[b[i] >> 4]; out[2 * i + 1] = hx[b[i] & 0xf]; }
        out[16] = '\0';
    };
    char rbrk8[17], lmmap8[17], lmprot8[17];
    hex8(r_brk, rbrk8);
    hex8((uintptr_t)libc_mmap, lmmap8);
    hex8((uintptr_t)libc_mprot, lmprot8);
    tt_log("eos-diag(late:%s): r_brk=0x%lx(%s) libc_mmap=%s libc_mprot=%s\n",
           phase ? phase : "", (unsigned long)r_brk, rbrk8, lmmap8, lmprot8);
    if (!__atomic_load_n(&eos_maps_snap_done, __ATOMIC_ACQUIRE)) return;
    std::vector<eos_map_ent> cur;
    if (!eos_read_proc_maps(cur)) return;
    std::vector<eos_map_ent> added;
    size_t pre_total = 0;
    size_t new_cnt[4] = {};
    {
        tt::ScopedLock l(eos_maps_mu);
        pre_total = eos_maps_pre_k32.size();
        for (const auto &e : cur) {
            if (!std::binary_search(eos_maps_pre_k32.begin(), eos_maps_pre_k32.end(), e)) {
                int k = eos_map_kind(e.path);
                new_cnt[k]++;
                if (tt::try_vec_grow(added, added.size() + 1u))
                    added.push_back(e);
            }
        }
    }
    tt_log("eos-diag(maps-diff:%s): pre=%zu cur=%zu new=%zu anon=%zu memfd=%zu so=%zu other=%zu\n",
           phase ? phase : "", pre_total, cur.size(), added.size(),
           new_cnt[0], new_cnt[1], new_cnt[2], new_cnt[3]);
    size_t logged = 0;
    for (size_t i = 0; i < added.size(); i++) {
        const auto &e = added[i];
        int k = eos_map_kind(e.path);
        bool interesting = (k == 1 || k == 2 || e.perms[2] == 'x');
        if (!interesting && logged >= 64u) continue;
        tt_log("eos-diag(maps-new:%s): [%zu] %012lx-%012lx %s %s\n",
               phase ? phase : "", logged, (unsigned long)e.lo, (unsigned long)e.hi,
               e.perms, e.path.empty() ? "[anon]" : e.path.c_str());
        logged++;
    }
}
static WINAPI __attribute__((noinline, cold)) void eos_diag_on_fr_fail_cold(const char *kind, const char *detail, uint32_t status)
{
    if (eos_diag_level() < 2 || status != 0x7eu || !kind || strcmp(kind, "sym") != 0 || !detail) return;
    size_t len = strlen(detail);
    if (!len || detail[len - 1] != '!') return;
    if (__atomic_exchange_n(&eos_fr_fail_logged, 1, __ATOMIC_ACQ_REL)) return;
    extern void tt_eos_log_diag(const char *phase);
    tt_eos_log_diag("fr-fail");
}
#endif
/* When ntdll.so is preloaded (EOS EAC), reserve [0, SizeOfImage) with PROT_READ|PROT_WRITE + MAP_FIXED_NOREPLACE
 * (matching Proton 11.0 virtual_map_image/map_view/anon_mmap_tryfixed, preserving live .data); map header and each
 * declared PE section (.text, .rdata, .pdata, .rsrc, .reloc, .data) individually from fd with RW|MAP_FIXED, restore
 * live .data/header/IAT/saved .text pages, then tighten RO/RX sections via mprotect(). */
static bool file_back_map_sections(uint8_t *base, const builtin_layout &L, size_t map_len, int fd,
                                   const uint8_t hdr[0x1000], uint32_t iat_lo, const uint64_t *iat_vals,
                                   size_t iat_bytes, const std::vector<saved_text_page> &saved_text, int *err_out,
                                   const char *restore_eat_name = nullptr, const char *dll_short = nullptr)
{
#ifndef __x86_64__
    (void)dll_short;
#endif
    if ((LAZY_TEXT_AT & 0xFFFu) != 0 || (L.text_end & 0xFFFu) != 0 ||
        (L.dir_rva & 0xFFFu) != 0 || (L.dir_end & 0xFFFu) != 0 ||
        (map_len & 0xFFFu) != 0 || (L.size & 0xFFFu) != 0 ||
        L.text_end <= LAZY_TEXT_AT || L.dir_rva != L.text_end || L.dir_end <= L.dir_rva ||
        map_len < L.dir_end || L.size < map_len) {
        if (err_out) *err_out = EINVAL;
        return false;
    }
    struct fb_sec { uint32_t rva, len; int prot; bool is_data; };
    fb_sec secs[8];
    int nsecs = 0;
    secs[nsecs++] = { LAZY_TEXT_AT, L.text_end - LAZY_TEXT_AT, PROT_READ | PROT_EXEC, false };
    secs[nsecs++] = { L.dir_rva, L.dir_end - L.dir_rva, PROT_READ, false };
    uint32_t cur_end = L.dir_end;
    if (L.pdata_span) {
        if ((L.pdata_rva & 0xFFFu) != 0 || (L.pdata_span & 0xFFFu) != 0 || L.pdata_rva != cur_end) {
            if (err_out) *err_out = EINVAL;
            return false;
        }
        secs[nsecs++] = { L.pdata_rva, L.pdata_span, PROT_READ, false };
        cur_end += L.pdata_span;
    }
    if (L.rsrc_span) {
        if ((L.rsrc_rva & 0xFFFu) != 0 || (L.rsrc_span & 0xFFFu) != 0 || L.rsrc_rva != cur_end) {
            if (err_out) *err_out = EINVAL;
            return false;
        }
        secs[nsecs++] = { L.rsrc_rva, L.rsrc_span, PROT_READ, false };
        cur_end += L.rsrc_span;
    }
    if (L.reloc_rva && L.reloc_span) {
        if ((L.reloc_rva & 0xFFFu) != 0 || (L.reloc_span & 0xFFFu) != 0 || L.reloc_rva != cur_end) {
            if (err_out) *err_out = EINVAL;
            return false;
        }
        secs[nsecs++] = { L.reloc_rva, L.reloc_span, PROT_READ, false };
        cur_end += L.reloc_span;
    }
    if (cur_end != map_len) {
        if (err_out) *err_out = EINVAL;
        return false;
    }
    uint8_t *const p_hdr = base;
    uint8_t *const p_txt = base + LAZY_TEXT_AT;
    uint8_t *const p_ro  = base + L.dir_rva;
    const size_t txt_len = (size_t)(L.text_end - LAZY_TEXT_AT);
    const size_t ro_len  = map_len - L.dir_rva;
    const size_t data_len = L.size - map_len;
    if (data_len && L.data_rva != map_len) {
        if (err_out) *err_out = EINVAL;
        return false;
    }
    /* Route through ntdll.so's __tt_ntdll_mmap/__tt_ntdll_mprotect when preloaded so return addresses stay inside ntdll.so (EOS EAC). */
    auto nt_mmap = tt_unixlib_ntdll_mmap();
    auto map_fn = nt_mmap ? nt_mmap : mmap;
    auto nt_mprotect = tt_unixlib_ntdll_mprotect();
    auto prot_fn = nt_mprotect ? nt_mprotect : mprotect;
    const bool do_reserve = (nt_mmap != nullptr);

    /* Snapshot live .data so both do_reserve and per-section .data file-backing preserve thunk tables & body pointers. */
    std::unique_ptr<uint8_t[]> saved_data;
    if (data_len) {
        saved_data.reset(new (std::nothrow) uint8_t[data_len]);
        if (saved_data) memcpy(saved_data.get(), base + map_len, data_len);
    }
    if (data_len && saved_data)
        secs[nsecs++] = { (uint32_t)map_len, (uint32_t)data_len, PROT_READ | PROT_WRITE, true };

#ifdef __x86_64__
    /* EOS Phase 2 (kernel32.dll / kernelbase.dll): enter real ntdll.dll!NtMapViewOfSection -> 0x7FFE1000 ->
     * ntdll.so!__wine_syscall_dispatcher -> ntdll.so!NtMapViewOfSection -> map_image_into_view -> map_pe_header -> mmap
     * on SYSSTACK with a genuine Windows user-stack frame unwinding through LdrInitializeThunk -> 0.
     * EOS Phase 1 (ntdll.dll) & Phase 3 GUI DLLs: call ntdll.so!map_image_into_view -> map_pe_header directly so
     * libc!mmap / libc!mprotect still see ntdll.so!map_pe_header -> ntdll.so!map_image_into_view above them. */
    auto eos_map_fn = tt_anticheat_eos_game() ? tt_unixlib_eos_map_image() : nullptr;
    if (g_eos_mapview_teb || eos_map_fn) {
        auto set_req = g_eos_mapview_teb ? tt_unixlib_set_eos_map_req() : nullptr;
        void *mv_tramp = g_eos_mapview_teb ? __atomic_load_n(&tt_ntdll_mapview_pc, __ATOMIC_ACQUIRE) : nullptr;
        void *mv_stub = g_eos_mapview_teb ? (void *)tt_ntdll_eat_addr("NtMapViewOfSection") : nullptr;
        uint8_t *teb = (uint8_t *)g_eos_mapview_teb;
        ULONG_PTR win_sb = teb ? *(ULONG_PTR *)(teb + TEB_StackBase) : 0;
        ULONG_PTR win_sl = teb ? *(ULONG_PTR *)(teb + TEB_StackLimit) : 0;
        const bool use_syscall_path = g_eos_mapview_teb && set_req && mv_tramp && mv_stub &&
            tt_syscall_stubs_active() && !tt_syscall_stubs_native() &&
            win_sb > win_sl && win_sb - win_sl >= 0x200u;
        if (use_syscall_path || eos_map_fn) {
            tt_eos_map_req req{};
            req.base = base;
            req.map_len = map_len;
            req.total_size = L.size;
            req.txt_rva = LAZY_TEXT_AT;
            req.txt_len = txt_len;
            req.ro_rva = L.dir_rva;
            req.ro_len = ro_len;
            req.data_len = data_len;
            req.fd = fd;
            req.do_reserve = do_reserve ? 1 : 0;
            req.hdr = hdr;
            req.saved_data = saved_data.get();
            req.iat_lo = iat_lo;
            req.iat_vals = iat_vals;
            req.iat_bytes = iat_bytes;
            req.dir_rva = L.dir_rva;
            req.dir_end = L.dir_end;
            req.restore_eat_name = restore_eat_name;
            req.nsecs = nsecs;
            for (int i = 0; i < nsecs; i++) {
                req.secs[i].rva = secs[i].rva;
                req.secs[i].len = secs[i].len;
                req.secs[i].prot = secs[i].prot;
                req.secs[i].is_data = secs[i].is_data ? 1 : 0;
            }
            std::vector<tt_eos_saved_page> spages;
            bool spages_ok = saved_text.empty();
            if (!saved_text.empty() && tt::try_vec_grow(spages, saved_text.size())) {
                for (const auto &sp : saved_text) spages.push_back({ sp.rva, sp.bytes });
                req.saved_pages = spages.data();
                req.n_saved_pages = spages.size();
                spages_ok = true;
            }
            if (spages_ok) {
                if (use_syscall_path && g_eos_mapview_diag) {
                    req.pre_mmap_diag = g_eos_mapview_diag;
                    req.diag_teb = teb;
                    g_eos_mapview_diag = nullptr;
                }
                const bool is_ntdll_d = dll_short && !strcmp(dll_short, "ntdll");
                const bool is_k32_d   = dll_short && !strcmp(dll_short, "kernel32");
                const bool is_kb_d    = dll_short && !strcmp(dll_short, "kernelbase");
                const int wp_mode = (eos_diag_level() >= 2) ? (is_k32_d ? 2 : ((is_ntdll_d || is_kb_d) ? 1 : 0)) : 0;
                tt_eos_wp_range wp_ranges[TT_EOS_WP_MAX_RANGES];
                int wp_n = 0;
                uint32_t wp_total_pages = 0;
                std::vector<uint64_t> wp_bits;
                std::vector<tt_eos_wp_hit> wp_hits;
                if (wp_mode) {
                    uintptr_t req_lo = (uintptr_t)&req & ~(uintptr_t)0xFFFull;
                    uintptr_t req_hi = ((uintptr_t)&req + sizeof req + 0xFFFu) & ~(uintptr_t)0xFFFull;
                    uintptr_t wpr_lo = (uintptr_t)wp_ranges & ~(uintptr_t)0xFFFull;
                    uintptr_t wpr_hi = ((uintptr_t)wp_ranges + sizeof wp_ranges + 0xFFFu) & ~(uintptr_t)0xFFFull;
                    eos_wp_build_ranges(wp_ranges, &wp_n, &wp_total_pages, teb, /*include_ntdll=*/!is_ntdll_d,
                                        (uintptr_t)base, req.secs, req.nsecs, nullptr,
                                        req_lo, req_hi, wpr_lo, wpr_hi,
                                        &req.wp_sud_lo, &req.wp_sud_len, &req.wp_sud_sel);
                    size_t nwords = ((size_t)wp_total_pages + 63u) / 64u;
                    if (wp_n > 0 && nwords > 0 &&
                        tt::try_vec_grow(wp_bits, nwords) &&
                        tt::try_vec_grow(wp_hits, TT_EOS_WP_MAX_HITS)) {
                        wp_bits.assign(nwords, ~0ULL);
                        if (wp_total_pages & 63u)
                            wp_bits[nwords - 1u] = (1ULL << (wp_total_pages & 63u)) - 1ULL;
                        wp_hits.resize(TT_EOS_WP_MAX_HITS);
                        req.watchpoint_diag = wp_mode;
                        req.wp_ranges = wp_ranges;
                        req.wp_n_ranges = wp_n;
                        req.wp_total_pages = wp_total_pages;
                        req.wp_armed_bits = wp_bits.data();
                        req.wp_armed_words = nwords;
                        req.wp_hits = wp_hits.data();
                        req.wp_max_hits = TT_EOS_WP_MAX_HITS;
                    }
                }
                if (use_syscall_path) {
                    uint8_t *win_buf = (uint8_t *)((uintptr_t)(win_sb - 0x200u) & ~(uintptr_t)15u);
                    uint8_t saved_win[0x200];
                    memcpy(saved_win, win_buf, sizeof saved_win);
                    memset(win_buf, 0, sizeof saved_win);
                    void **win_view_base = (void **)(win_buf + 0x1E0);
                    SIZE_T *win_view_size = (SIZE_T *)(win_buf + 0x1E8);
                    *win_view_base = base;
                    *win_view_size = L.size;
                    uint64_t mv_args[10] = {
                        (uint64_t)(uintptr_t)TT_EOS_MAP_MAGIC_HANDLE,
                        ~0ull,
                        (uint64_t)(uintptr_t)win_view_base,
                        0ull, 0ull, 0ull,
                        (uint64_t)(uintptr_t)win_view_size,
                        1ull, 0ull, 0x40ull
                    };
                    set_req(&req);
                    (void)tt_eos_invoke_mapview(win_buf + 0x180, win_buf + 0x1B0, mv_tramp, mv_stub, mv_args);
                    set_req(nullptr);
                    memcpy(win_buf, saved_win, sizeof saved_win);
                } else {
                    (void)eos_map_fn(&req);
                }
                if (req.watchpoint_diag) {
                    if (req.watchpoint_diag == 1) {
                        eos_wp_log_phase(is_ntdll_d ? "ntdll-hdr" : "kb-hdr", req, -1, 0);
                        eos_wp_log_phase(is_ntdll_d ? "ntdll-mprot-hdr" : "kb-mprot-hdr", req, -3, 3);
                        eos_wp_log_phase(is_ntdll_d ? "ntdll-mprot" : "kb-mprot", req, -2, 2);
                        eos_wp_log_phase(is_ntdll_d ? "ntdll-mprot-sec" : "kb-mprot-sec", req, -4, 4);
                    } else {
                        eos_wp_log_phase("k32-hdr", req, -1, 0);
                        eos_wp_log_phase("k32-sec", req, 0, 1, req.nsecs);
                        eos_wp_log_phase("k32-mprot-hdr", req, -3, 3);
                        eos_wp_log_phase("k32-mprot", req, -2, 2);
                        eos_wp_log_phase("k32-mprot-sec", req, -4, 4);
                    }
                }
                if (req.executed) {
                    if (!req.ok && err_out) *err_out = req.err_out ? req.err_out : EIO;
                    return req.ok != 0;
                }
            }
        }
        if (g_eos_mapview_diag) {
            auto diag_fn = g_eos_mapview_diag;
            g_eos_mapview_diag = nullptr;
            diag_fn(teb);
        }
    }
#endif

    auto restore_anon = [&](size_t rva, size_t len, bool force_anon) -> bool {
        if (!len) return false;
        uint8_t *dst = base + rva;
        bool rw_ok = !force_anon && tt_eos_mprotect(dst, len, PROT_READ | PROT_WRITE) == 0;
        if (!rw_ok)
            rw_ok = (void *)syscall(SYS_mmap, dst, len, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, (off_t)0) == (void *)dst;
        if (!rw_ok) return false;
        size_t done = 0;
        while (done < len) {
            ssize_t r = pread_eintr(fd, dst + done, len - done, (off_t)(rva + done));
            if (r <= 0) break;
            done += (size_t)r;
        }
        return done == len;
    };

    auto restore_eat = [&]() {
        if (!restore_eat_name) return;
        uint32_t name_rva = 0;
        memcpy(&name_rva, base + L.dir_rva + offsetof(IMAGE_EXPORT_DIRECTORY, Name), sizeof name_rva);
        size_t nlen = strlen(restore_eat_name) + 1u;
        if (name_rva >= L.dir_rva && name_rva <= L.dir_end && nlen <= (size_t)(L.dir_end - name_rva) &&
            memcmp(base + name_rva, restore_eat_name, nlen) != 0 &&
            tt_ascii_ieq((const char *)(base + name_rva), restore_eat_name))
            memcpy(base + name_rva, restore_eat_name, nlen);
    };
    if (do_reserve) {
        /* Match Proton 11.0 map_view/anon_mmap_tryfixed RW|MAP_FIXED_NOREPLACE reservation before map_pe_header(). */
        size_t res_len = saved_data ? L.size : map_len;
        bool unmapped = (syscall(SYS_munmap, base, res_len) == 0);
        void *res_p = map_fn(base, res_len, PROT_READ | PROT_WRITE,
                             MAP_PRIVATE | MAP_ANONYMOUS | (unmapped ? MAP_FIXED_NOREPLACE : MAP_FIXED), -1, 0);
        if (res_p != base) {
            int e = (res_p == MAP_FAILED) ? errno : EEXIST;
            if (res_p != MAP_FAILED) syscall(SYS_munmap, res_p, res_len);
            if (unmapped && e == EEXIST) {
                res_p = map_fn(base, res_len, PROT_READ | PROT_WRITE,
                               MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
                if (res_p != base) {
                    e = (res_p == MAP_FAILED) ? errno : EEXIST;
                    if (res_p != MAP_FAILED) syscall(SYS_munmap, res_p, res_len);
                }
            }
            if (res_p != base) {
                if (err_out) *err_out = e;
                if ((void *)syscall(SYS_mmap, base, res_len, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, (off_t)0) == (void *)base) {
                    if (saved_data) memcpy(base + map_len, saved_data.get(), data_len);
                    memcpy(p_hdr, hdr, 0x1000u);
                    tt_eos_mprotect(p_hdr, 0x1000u, PROT_READ);
                    if (restore_anon(LAZY_TEXT_AT, map_len - LAZY_TEXT_AT, /*force_anon=*/false)) {
                        if (iat_lo && iat_vals && iat_bytes) memcpy(base + iat_lo, iat_vals, iat_bytes);
                        restore_eat();
                        if (!saved_text.empty()) restore_saved_text_pages(base, saved_text);
                        tt_eos_mprotect(p_ro, ro_len, PROT_READ);
                        tt_eos_mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
                    }
                }
                return false;
            }
        }
        if (saved_data) memcpy(base + map_len, saved_data.get(), data_len);
    }

    auto map_sec = [&](uint8_t *dst, size_t len, off_t off) -> bool {
        void *p = map_fn(dst, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_FIXED, fd, off);
        if (p == dst) return true;
        int e = errno;
        if (p != MAP_FAILED) syscall(SYS_munmap, p, len);
        errno = e;
        return false;
    };
    auto tighten_or_rollback_txt = [&](bool set_err) -> bool {
        if (prot_fn(p_txt, txt_len, PROT_READ | PROT_EXEC) == 0) return true;
        if (set_err && err_out) *err_out = errno;
        if (restore_anon(LAZY_TEXT_AT, txt_len, /*force_anon=*/true)) {
            if (!saved_text.empty()) restore_saved_text_pages(base, saved_text);
            prot_fn(p_txt, txt_len, PROT_READ | PROT_EXEC);
        }
        return false;
    };

    if (!map_sec(p_hdr, 0x1000u, 0)) {
        if (err_out) *err_out = errno;
        bool hdr_ok = (do_reserve && tt_eos_mprotect(p_hdr, 0x1000u, PROT_READ | PROT_WRITE) == 0) ||
                      (void *)syscall(SYS_mmap, p_hdr, 0x1000u, PROT_READ | PROT_WRITE,
                                      MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, (off_t)0) == (void *)p_hdr;
        if (hdr_ok) {
            memcpy(p_hdr, hdr, 0x1000u);
            tt_eos_mprotect(p_hdr, 0x1000u, PROT_READ);
        }
        if (do_reserve && restore_anon(LAZY_TEXT_AT, map_len - LAZY_TEXT_AT, /*force_anon=*/false)) {
            if (iat_lo && iat_vals && iat_bytes) memcpy(base + iat_lo, iat_vals, iat_bytes);
            restore_eat();
            if (!saved_text.empty()) restore_saved_text_pages(base, saved_text);
            tt_eos_mprotect(p_ro, ro_len, PROT_READ);
            tt_eos_mprotect(p_txt, txt_len, PROT_READ | PROT_EXEC);
        }
        return false;
    }

    for (int i = 0; i < nsecs; i++) {
        const fb_sec &s = secs[i];
        if (!map_sec(base + s.rva, s.len, (off_t)s.rva)) {
            if (err_out) *err_out = errno;
            if (s.is_data) {
                if ((void *)syscall(SYS_mmap, base + map_len, data_len, PROT_READ | PROT_WRITE,
                                    MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, (off_t)0) == (void *)(base + map_len))
                    memcpy(base + map_len, saved_data.get(), data_len);
                if (iat_lo && iat_vals && iat_bytes) memcpy(base + iat_lo, iat_vals, iat_bytes);
                restore_eat();
                memcpy(p_hdr, hdr, 0x1000u);
                if (!saved_text.empty()) restore_saved_text_pages(base, saved_text);
                tt_eos_mprotect(p_hdr, 0x1000u, PROT_READ);
                tt_eos_mprotect(p_ro, ro_len, PROT_READ);
                (void)tighten_or_rollback_txt(/*set_err=*/false);
                return false;
            }
            memcpy(p_hdr, hdr, 0x1000u);
            tt_eos_mprotect(p_hdr, 0x1000u, PROT_READ);
            bool cur_ok = restore_anon(s.rva, s.len, /*force_anon=*/true);
            size_t tail_rva = (size_t)s.rva + s.len;
            bool has_tail = do_reserve && tail_rva < map_len;
            bool tail_ok = has_tail && restore_anon(tail_rva, map_len - tail_rva, /*force_anon=*/false);
            bool rdata_rw = (i >= 2) || (i == 1 && cur_ok) || (i == 0 && tail_ok);
            if (rdata_rw && iat_lo && iat_vals && iat_bytes)
                memcpy(base + iat_lo, iat_vals, iat_bytes);
            if (rdata_rw) restore_eat();
            for (int j = 1; j < i; j++) tt_eos_mprotect(base + secs[j].rva, secs[j].len, PROT_READ);
            if (i >= 1 && cur_ok) tt_eos_mprotect(base + s.rva, s.len, PROT_READ);
            if (tail_ok) tt_eos_mprotect(base + tail_rva, map_len - tail_rva, PROT_READ);
            if (i > 0 || cur_ok) {
                if (!saved_text.empty()) restore_saved_text_pages(base, saved_text);
                (void)tighten_or_rollback_txt(/*set_err=*/false);
            }
            return false;
        }
        if (s.is_data) memcpy(base + map_len, saved_data.get(), data_len);
    }

    if (iat_lo && iat_vals && iat_bytes) memcpy(base + iat_lo, iat_vals, iat_bytes);
    restore_eat();
    if (memcmp(p_hdr, hdr, 0x1000u) != 0) memcpy(p_hdr, hdr, 0x1000u);
    if (!saved_text.empty()) restore_saved_text_pages(base, saved_text);
    /* Match Proton's exact section mprotect order: PE header (R) -> .text (RX) -> .data (RW) -> remaining RO sections (R). */
    prot_fn(p_hdr, 0x1000u, PROT_READ);
    bool txt_ok = tighten_or_rollback_txt(/*set_err=*/true);
    if (data_len) prot_fn(base + map_len, data_len, PROT_READ | PROT_WRITE);
    for (int i = 0; i < nsecs; i++) {
        if (secs[i].prot == PROT_READ) prot_fn(base + secs[i].rva, secs[i].len, PROT_READ);
    }
    return txt_ok;
}
static void file_back_one_dll(lazy_dir &d, const char *mod_name, size_t mod_size, bool published)
{
    if (__atomic_exchange_n(&d.file_back_tried, true, __ATOMIC_ACQ_REL)) return;
    if (!d.layout.dir) return;
    const char *n = d.lname;
    const builtin_layout L = d.layout;
    const size_t map_len = L.data_rva ? L.data_rva : L.size;
    struct FbScratch { char path[PATH_MAX]; uint8_t hdr[0x1000]; };
    struct FbGuard { FbScratch *p; ~FbGuard() { free(p); } } fb{(FbScratch *)calloc(1, sizeof(FbScratch))};
    if (!fb.p) { tt_lazy_export_dir(d.base + L.dir_rva, 1); return; }
    int fd = -1;
    struct stat st = {};
    char (&path)[PATH_MAX] = fb.p->path;
    uint8_t (&hdr)[0x1000] = fb.p->hdr;
    const bool is_core = !strcmp(n, "ntdll") || !strcmp(n, "kernel32") || !strcmp(n, "kernelbase");
    if (map_len > L.text_end && mod_size >= map_len) {
        auto try_open = [&](const char *cand, bool fallback_on_missing) -> bool {
            struct stat cst = {};
            int cfd = tt_open_regular_ro(cand, &cst);
            if (cfd < 0) {
                int e = errno;
                if (fallback_on_missing && (e == ENOENT || e == ENOTDIR)) return false;
                snprintf(path, sizeof path, "%s", cand);
                log_file_back_skip(n, path, "file not openable");
                return true;
            }
            snprintf(path, sizeof path, "%s", cand);
            /* the file holds the whole image (.data's sentinels last, Topic 525); only [0, map_len) is compared and mapped,
             * .data stays this module's filled table */
            if (cst.st_size < 0 || (uint64_t)cst.st_size != (uint64_t)L.size) {
                log_file_back_skip(n, path, "size mismatch");
                close(cfd);
                return true;
            }
            /* Check mount exec capability via fstatvfs (never a throwaway PROT_EXEC mmap, which trips EAC's mmap hook). */
            struct statvfs sv;
            if (fstatvfs(cfd, &sv) != 0 || (sv.f_flag & ST_NOEXEC)) {
                log_file_back_skip(n, path, "noexec mount or fstatvfs failed");
                close(cfd);
                return false;
            }
            fd = cfd;
            st = cst;
            return true;
        };
        bool decided = false;
        if (is_core) {
            extern bool tt_syscall_stubs_native(void);
            if (!tt_syscall_stubs_native() || strcmp(n, "ntdll")) {
                extern std::string tt_runtime_dir();
                std::string rtd = tt_runtime_dir();
                if (!rtd.empty()) {
                    char cand[PATH_MAX];
                    for (const char *sub : { "lib/wine/x86_64-windows", "wine/x86_64-windows", "x86_64-windows" }) {
                        int cn = snprintf(cand, sizeof cand, "%s/%s/%s.dll", rtd.c_str(), sub, n);
                        if (cn > 0 && (size_t)cn < sizeof cand &&
                            (decided = try_open(cand, /*fallback_on_missing=*/true)))
                            break;
                    }
                }
            }
            if (!decided && tt_prefix && *tt_prefix) {
                char cand[PATH_MAX];
                for (const char *sub : { "lib/wine/x86_64-windows", "wine/x86_64-windows", "x86_64-windows" }) {
                    int cn = snprintf(cand, sizeof cand, "%s/%s/%s.dll", tt_prefix, sub, n);
                    if (cn > 0 && (size_t)cn < sizeof cand &&
                        (decided = try_open(cand, /*fallback_on_missing=*/true)))
                        break;
                }
            }
        }
        if (!decided && tt_prefix && *tt_prefix) {
            char rel[64], cand[PATH_MAX];
            snprintf(rel, sizeof rel, "drive_c/windows/system32/%s.dll", n);
            if (*tt_prefix_path(cand, sizeof cand, NULL, rel))
                (void)try_open(cand, /*fallback_on_missing=*/false);
        }
    }
    extern bool tt_anticheat_eos_game(void);
    const char *restore_eat_name = nullptr;
    if (!strcmp(n, "kernel32")) restore_eat_name = "KERNEL32.dll";
    else if (!strcmp(n, "kernelbase")) restore_eat_name = tt_anticheat_eos_game() ? "kernelbase.dll" : "KERNELBASE.dll";
    extern int tt_builtin_image_proof(const char *lname, int fd, const struct stat &st, bool store);   /* builtin_programs.cpp */
    const int proof = (fd >= 0 && !(relay_enabled() && !strcmp(n, "ntdll"))) ? tt_builtin_image_proof(n, fd, st, false) : -1;   /* 1: compared before, not changed since */
    /* Fast path: verified system32 image on disk + unbuilt lazy dir + pre-built table -> fill ONLY .data table
     * and mmap [0, map_len) directly from fd (skips building & discarding ~2 MiB of .text/.rdata/.pdata). */
    const base_eat_dll *pre = (proof == 1 && !relay_enabled() && (!dir_race[0] || strcmp(dir_race, n)))
                              ? base_eat_find(n) : nullptr;
    const int sidx = L.stubs ? 1 : 0;
    if (pre && L.stubs == (stub_set(n) >= 0) &&
        L.dir_rva == pre->dir_rva[sidx] && L.data_rva == pre->data_rva[sidx] && L.table_rva == pre->table_rva[sidx] &&
        __atomic_load_n(&d.state, __ATOMIC_ACQUIRE) == 0) {
        tt_nosuspend_enter();
        int zero = 0;
        if (__atomic_compare_exchange_n(&d.state, &zero, 1, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
            memcpy(hdr, d.base, sizeof hdr);
            std::vector<saved_text_page> saved_text;
            const bool kued_diff = L.nt_body && !tt_anticheat_eos_game();
            bool read_ok = (!published && !kued_diff) || save_prebuilt_text_pages(d.base, fd, L, saved_text);
            if (!read_ok) log_file_back_skip(n, path, "failed to read disk image");
            bool ok = read_ok && tt_eos_mprotect(d.table, L.table_span, PROT_READ | PROT_WRITE) == 0;
            if (ok) {
                const base_eat_tbl *te = (const base_eat_tbl *)(const void *)(tt_base_eat_blob + pre->tbl_off);
                for (uint32_t k = 0; k < pre->n_tbl; k++) {
                    void *fn = base_eat_fn(te[k].fn_off);
                    memcpy(d.table + sizeof(void *) * te[k].idx, &fn, sizeof fn);
                }
                const base_eat_named *en = (const base_eat_named *)(const void *)(tt_base_eat_blob + pre->named_off);
                for (uint32_t i = 0; i < pre->n_names; i++) {
                    if ((en[i].flags & BASE_EAT_F_TABLE_DATA) && en[i].fn_off == BASE_EAT_DYN_DATA) {
                        uint32_t f = en[i].rva[sidx];
                        if (f >= L.table_rva && f - L.table_rva + sizeof(void *) <= L.table_span) {
                            void *fn = tt_builtin_lookup(n, base_eat_str(en[i].name_off));
                            memcpy(d.table + (f - L.table_rva), &fn, sizeof fn);
                        }
                    }
                }
                uint32_t iat_lo = 0;
                size_t iat_bytes = 0;
                uint64_t iat[KB_NT_SLOTS + 1] = {};
                if (L.kb_imp_rva) {
                    iat_lo = L.kb_imp_rva + KB_IMP_IAT_OFF;
                    iat_bytes = (KB_NT_SLOTS + 1u) * sizeof(uint64_t);
                    for (uint32_t i = 0; i < KB_NT_SLOTS; i++) iat[i] = (uint64_t)(uintptr_t)kb_iat_addr(i);
                } else if (L.k32_imp_rva && tt_anticheat_eos_game()) {
                    iat_lo = L.k32_imp_rva + K32_IMP_IAT_OFF;
                    iat_bytes = 2u * sizeof(uint64_t);
                    iat[0] = (uint64_t)(uintptr_t)k32_iat_addr();
                }
                int e = 0;
                ok = file_back_map_sections(d.base, L, map_len, fd, hdr, iat_lo, iat_lo ? iat : nullptr, iat_bytes, saved_text, &e, restore_eat_name, n);
                close(fd);
                fd = -1;
                if (ok) { if (is_core) record_core_fb_path(n, path, d.base, LAZY_TEXT_AT, L.text_end - LAZY_TEXT_AT); }
                else tt_log("file-back %s from %s failed: %s\n", mod_name, path, strerror(e));
            }
            if (!ok) lazy_dir_build(d, false);
            chain_late(d);
            __atomic_store_n(&d.state, 2, __ATOMIC_RELEASE);
            __atomic_sub_fetch(&lazy_unbuilt_count, 1, __ATOMIC_ACQ_REL);
            syscall(SYS_futex, &d.state, FUTEX_WAKE_PRIVATE, INT_MAX, NULL, NULL, 0);
            tt_nosuspend_leave();
            if (fd >= 0) close(fd);
            return;
        }
        tt_nosuspend_leave();
    }
    tt_lazy_export_dir(d.base + L.dir_rva, 1);
    if (fd < 0) return;
    /* The file may be another runtime's or stale (write_image failed, kept or renamed one in between): its thunks
     * would jump through this table's wrong slots. Compare everything mapped but page 0 (restored from memory below)
     * and kernelbase's snapped read-only .rdata IAT slots (disk holds ILT RVAs, memory holds resolved ntdll VAs),
     * then map this same fd: write_image only renames, so what was compared is what gets mapped. */
    uint64_t saved_iat[KB_NT_SLOTS + 1] = {};
    uint32_t iat_lo = 0;
    size_t iat_bytes = 0;
    if (L.kb_imp_rva) {
        iat_lo = L.kb_imp_rva + KB_IMP_IAT_OFF;
        iat_bytes = (KB_NT_SLOTS + 1u) * sizeof(uint64_t);
    } else if (L.k32_imp_rva && tt_anticheat_eos_game()) {
        iat_lo = L.k32_imp_rva + K32_IMP_IAT_OFF;
        iat_bytes = 2u * sizeof(uint64_t);
    }
    const uint32_t iat_hi = iat_lo ? (iat_lo + (uint32_t)iat_bytes) : 0u;
    if (iat_lo) memcpy(saved_iat, d.base + iat_lo, iat_bytes);
    uint32_t eat_name_rva = 0;
    size_t eat_name_len = restore_eat_name ? (strlen(restore_eat_name) + 1u) : 0u;
    if (restore_eat_name) {
        memcpy(&eat_name_rva, d.base + L.dir_rva + offsetof(IMAGE_EXPORT_DIRECTORY, Name), sizeof eat_name_rva);
        if (eat_name_rva < L.dir_rva || eat_name_rva > L.dir_end || eat_name_len > (size_t)(L.dir_end - eat_name_rva)) eat_name_len = 0;
    }
    bool same = true;
    bool restore_nt_kued = false;
    const uint32_t kued_lo = (L.nt_body && !tt_anticheat_eos_game()) ? (L.nt_body_rva + NT_BODY_KUED_OFF) : 0u;
    const uint32_t kued_hi = kued_lo ? (kued_lo + NT_KUED_LEN) : 0u;
    static uint8_t buf[0x10000];   /* main PE thread only, once per process */
    for (size_t at = LAZY_TEXT_AT; proof <= 0 && same && at < map_len; at += sizeof buf) {
        size_t len = std::min(sizeof buf, map_len - at);
        if (pread_eintr(fd, buf, len, (off_t)at) != (ssize_t)len) { same = false; break; }
        if (kued_lo && at <= kued_lo && at + len >= kued_hi) {
            uint8_t *kp = buf + (kued_lo - at);
            if (kp[0] == 0xFC && kp[1] == 0x48 && kp[2] == 0x8B && kp[3] == 0x05 &&
                kp[NT_KUED_WINE_CALL_OFF] == 0xE8 && kp[NT_KUED_WINE_CALL_OFF + 5] == 0xCC) {
                memcpy(kp, d.base + kued_lo, NT_KUED_LEN);
                restore_nt_kued = true;
            }
        }
        if (eat_name_len && at < eat_name_rva + eat_name_len && at + len > eat_name_rva) {
            size_t lo = std::max(at, (size_t)eat_name_rva);
            size_t hi = std::min(at + len, (size_t)(eat_name_rva + eat_name_len));
            for (size_t k = lo; k < hi; k++) {
                uint8_t &b = buf[k - at];
                uint8_t m = d.base[k];
                if (b != m && tt_ascii_tolower(b) == tt_ascii_tolower(m)) b = m;
            }
        }
        if (iat_lo && at < iat_hi && at + len > iat_lo) {
            size_t s0 = std::max(at, (size_t)iat_lo) - at;
            size_t s1 = std::min(at + len, (size_t)iat_hi) - at;
            same = (!s0 || !memcmp(buf, d.base + at, s0)) &&
                   (s1 == len || !memcmp(buf + s1, d.base + at + s1, len - s1));
        } else {
            same = !memcmp(buf, d.base + at, len);
        }
    }
    if (!same) {
        static bool told;
        extern bool tt_anticheat_eos_game(void);
        if (!told && (tt_debug || tt_anticheat_eos_game()))
            tt_log("%s differs from this runtime's %s.dll: not mapped from it\n", path, n);
        told = true;
        close(fd);
        return;
    }
    if (!proof) tt_builtin_image_proof(n, fd, st, true);
    /* When proof==1 skipped the full memcmp and the DLL was already published, preserve any patched
     * .text pages (e.g. early inline hooks) across MAP_FIXED so they stay intact and file-backed. */
    std::vector<saved_text_page> saved_text;
    const bool kued_diff = L.nt_body && !tt_anticheat_eos_game();
    if (proof == 1 && (published || kued_diff)) {
        bool read_ok = (__atomic_load_n(&d.state, __ATOMIC_ACQUIRE) == 2 && L.text_end <= map_len)
                       ? save_modified_text_pages(d.base, fd, LAZY_TEXT_AT, L.text_end, saved_text)
                       : save_prebuilt_text_pages(d.base, fd, L, saved_text);
        if (!read_ok) {
            log_file_back_skip(n, path, "failed to read disk image");
            close(fd);
            return;
        }
    } else if (restore_nt_kued) {
        saved_text_page sp{};
        sp.rva = L.nt_body_rva;
        memcpy(sp.bytes, d.base + L.nt_body_rva, sizeof sp.bytes);
        saved_text.push_back(sp);
    }
    memcpy(hdr, d.base, sizeof hdr);
    int e = 0;
    bool ok = file_back_map_sections(d.base, L, map_len, fd, hdr, iat_lo, iat_lo ? saved_iat : nullptr, iat_bytes, saved_text, &e, restore_eat_name, n);
    close(fd);
    if (ok) { if (is_core) record_core_fb_path(n, path, d.base, LAZY_TEXT_AT, L.text_end - LAZY_TEXT_AT); }
    else tt_log("file-back %s from %s failed: %s\n", mod_name, path, strerror(e));
}
/* Materialise loaded core/GUI builtin DLLs' (ntdll, kernel32, kernelbase, win32u, user32, gdi32) export directories
 * and back their headers, .text, .rdata, .pdata, and .rsrc with their system32 files (byte-for-byte identical except
 * ImageBase on page 0; .data's function table stays in memory untouched) so /proc/self/maps shows file-backed system
 * DLLs instead of anonymous r-xp regions (needed by EOS EAC, Denuvo Anti-Cheat, and other memory-map scanners).
 * Non-EOS processes file-back ntdll/kernelbase/kernel32 eagerly in builtin_module(); EOS EAC games defer all of them
 * to tt_anticheat_name_process() on TID==PID after PRCTL #3 in Wine/Proton order (ntdll -> kernel32 -> kernelbase),
 * where EAC v1.9.0 patches ntdll inside kernel32.dll's header mmap and kernel32!GetProcAddress inside kernelbase.dll's. */
/* Transient Proton-ordered PEB->Ldr staging for EOS EAC while GameThread is parked on game_named
 * (anticheat.cpp): saves the 3 list heads and up to 3 LDR entries (main_exe, ntdll, kernel32), exposes
 * [main_exe] -> [main_exe, ntdll] -> [main_exe, ntdll, kernel32] across core DLL file-back, then restores
 * every link unconditionally before dlopen(kernel32.so)/GameThread wakeup. */
struct eos_ldr_snapshot {
    bool active;
    LIST_ENTRY heads[3];
    LDR_DATA_TABLE_ENTRY *ent[3];
    LIST_ENTRY links[3][3];
};
static eos_ldr_snapshot g_eos_ldr_snap;
static void eos_ldr_set_stage(int count)
{
    if (!g_eos_ldr_snap.active || !ldr_data) return;
    LIST_ENTRY *hl[3] = {
        &ldr_data->InLoadOrderModuleList,
        &ldr_data->InMemoryOrderModuleList,
        &ldr_data->InInitializationOrderModuleList
    };
    for (int j = 0; j < 3; j++) hl[j]->Flink = hl[j]->Blink = hl[j];
    for (int i = 0; i < count && i < 3; i++) {
        LDR_DATA_TABLE_ENTRY *e = g_eos_ldr_snap.ent[i];
        if (!e) continue;
        list_append(hl[0], &e->InLoadOrderLinks);
        list_append(hl[1], &e->InMemoryOrderLinks);
        if (i > 0) list_append(hl[2], &e->InInitializationOrderLinks);
    }
}
void tt_ldr_eos_begin(void)
{
    if (g_eos_ldr_snap.active || !ldr_data) return;
    g_eos_ldr_snap = {};
    g_eos_ldr_snap.heads[0] = ldr_data->InLoadOrderModuleList;
    g_eos_ldr_snap.heads[1] = ldr_data->InMemoryOrderModuleList;
    g_eos_ldr_snap.heads[2] = ldr_data->InInitializationOrderModuleList;
    g_eos_ldr_snap.ent[0] = tt_main_module ? tt_main_module->ldr : nullptr;
    g_eos_ldr_snap.ent[1] = tt::with_module_by_name("ntdll", [](tt_module *m) { return m ? m->ldr : nullptr; });
    g_eos_ldr_snap.ent[2] = tt::with_module_by_name("kernel32", [](tt_module *m) { return m ? m->ldr : nullptr; });
    for (int i = 0; i < 3; i++) {
        LDR_DATA_TABLE_ENTRY *e = g_eos_ldr_snap.ent[i];
        if (!e) continue;
        g_eos_ldr_snap.links[i][0] = e->InLoadOrderLinks;
        g_eos_ldr_snap.links[i][1] = e->InMemoryOrderLinks;
        g_eos_ldr_snap.links[i][2] = e->InInitializationOrderLinks;
    }
    g_eos_ldr_snap.active = true;
    eos_ldr_set_stage(1);
}
void tt_ldr_eos_restore(void)
{
    if (!g_eos_ldr_snap.active || !ldr_data) return;
    ldr_data->InLoadOrderModuleList = g_eos_ldr_snap.heads[0];
    ldr_data->InMemoryOrderModuleList = g_eos_ldr_snap.heads[1];
    ldr_data->InInitializationOrderModuleList = g_eos_ldr_snap.heads[2];
    for (int i = 0; i < 3; i++) {
        LDR_DATA_TABLE_ENTRY *e = g_eos_ldr_snap.ent[i];
        if (!e) continue;
        e->InLoadOrderLinks = g_eos_ldr_snap.links[i][0];
        e->InMemoryOrderLinks = g_eos_ldr_snap.links[i][1];
        e->InInitializationOrderLinks = g_eos_ldr_snap.links[i][2];
    }
    g_eos_ldr_snap.active = false;
}
static void file_back_base_dll_one(const char *n, void (*after_dll)(const char *, void *), void *ctx)
{
    if (g_eos_ldr_snap.active) {
        if (!strcmp(n, "ntdll")) eos_ldr_set_stage(1);
        else if (!strcmp(n, "kernel32")) eos_ldr_set_stage(2);
        else if (!strcmp(n, "kernelbase")) eos_ldr_set_stage(3);
        else tt_ldr_eos_restore();
    }
    tt::module_loc loc = tt::with_module_by_name(n, [](tt_module *m) {
        return (m && m->builtin) ? tt::locate_module_locked(m) : tt::module_loc{};
    });
    if (loc.found) {
        /* the layout the module was built with, never re-read from its header page (the program's to change) */
        lazy_dir *ld = lazy_dir_by_base((const uint8_t *)loc.base);
        if (ld) file_back_one_dll(*ld, loc.name, loc.size, /*published=*/true);
    }
    if (after_dll && (!strcmp(n, "ntdll") || !strcmp(n, "kernel32") || !strcmp(n, "kernelbase"))) {
        if (g_eos_ldr_snap.active) {
            if (!strcmp(n, "ntdll")) eos_ldr_set_stage(2);
            else if (!strcmp(n, "kernel32")) eos_ldr_set_stage(3);
            else tt_ldr_eos_restore();
        }
        after_dll(n, ctx);
    }
}
void tt_builtin_file_back_dlls_cb(const char *const *dlls, size_t n, void (*after_dll)(const char *, void *), void *ctx)
{
    for (size_t i = 0; i < n; i++)
        file_back_base_dll_one(dlls[i], after_dll, ctx);
}
void tt_builtin_file_back_base_dlls_cb(void (*after_dll)(const char *, void *), void *ctx)
{
    struct EosRestoreGuard { ~EosRestoreGuard() { tt_ldr_eos_restore(); } } restore_guard;
    static const char *const base[] = { "ntdll", "kernel32", "kernelbase", "win32u", "user32", "gdi32" };
    tt_builtin_file_back_dlls_cb(base, sizeof base / sizeof base[0], after_dll, ctx);
}
void tt_builtin_file_back_base_dlls(void) { tt_builtin_file_back_base_dlls_cb(nullptr, nullptr); }
#endif

namespace tt_process { void tt_log_write_raw(const char *buf, size_t len); }
#ifdef __x86_64__
uintptr_t tt_ntdll_eat_addr(const char *sym)
{
    uint8_t *nt_base = __atomic_load_n(&nt_body_base, __ATOMIC_ACQUIRE);
    if (!nt_base || !sym) return 0;
    /* Zero-fault fast path before ntdll's lazy EAT is built (preserves file_back_one_dll fast path). */
    if (!relay_enabled() && (!dir_race[0] || strcmp(dir_race, "ntdll"))) {
        for (int i = 0, ldc = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE); i < ldc; i++) {
            lazy_dir &d = lazy_dir_at(i);
            if (d.base != nt_base || strcmp(d.lname, "ntdll")) continue;
            if (__atomic_load_n(&d.state, __ATOMIC_ACQUIRE) != 2) {
                if (const base_eat_dll *pre = base_eat_find("ntdll")) {
                    const int sidx = (d.layout.stubs && is_stub_base(d.base + d.layout.stubs_rva)) ? 1 : 0;
                    if (d.layout.dir_rva == pre->dir_rva[sidx] &&
                        d.layout.data_rva == pre->data_rva[sidx] &&
                        d.layout.table_rva == pre->table_rva[sidx]) {
                        const base_eat_named *e = base_eat_find_named(pre, sym);
                        return (e && !e->fwd_off && !(e->flags & BASE_EAT_F_TABLE_DATA) && e->rva[sidx])
                               ? (uintptr_t)(nt_base + e->rva[sidx]) : 0;
                    }
                }
            }
            break;
        }
    }
    uint32_t lfa = 0;
    if (!tt_peek_copy(&lfa, nt_base + 0x3C, sizeof lfa) || lfa < sizeof(IMAGE_DOS_HEADER) || lfa > 0x100000u)
        return 0;
    IMAGE_NT_HEADERS_N nth{};
    if (!tt_peek_copy(&nth, nt_base + (size_t)lfa, sizeof nth) || nth.Signature != 0x00004550u)
        return 0;
    const size_t soi = nth.OptionalHeader.SizeOfImage;
    if (soi < (size_t)lfa + sizeof nth) return 0;
    const IMAGE_DATA_DIRECTORY &dd = nth.OptionalHeader.DataDirectory[DIR_EXPORT];
    const size_t dd_va = dd.VirtualAddress, dd_sz = dd.Size;
    if (!dd_va || dd_sz < sizeof(IMAGE_EXPORT_DIRECTORY) || dd_va > soi || dd_sz > soi - dd_va)
        return 0;
    IMAGE_EXPORT_DIRECTORY ed{};
    if (!tt_peek_copy(&ed, nt_base + dd_va, sizeof ed) || !ed.NumberOfNames || !ed.NumberOfFunctions)
        return 0;
    const size_t n_names = ed.NumberOfNames, n_funcs = ed.NumberOfFunctions;
    const size_t names_va = ed.AddressOfNames, ords_va = ed.AddressOfNameOrdinals, funcs_va = ed.AddressOfFunctions;
    if (names_va > soi || n_names > (soi - names_va) / 4u ||
        ords_va  > soi || n_names > (soi - ords_va)  / 2u ||
        funcs_va > soi || n_funcs > (soi - funcs_va) / 4u)
        return 0;
    auto cmp_guest_name = [&](size_t nrva, int *out_cmp) -> bool {
        if (nrva >= soi) return false;
        size_t rem = soi - nrva, off = 0;
        const uint8_t *p = nt_base + nrva;
        while (rem) {
            uint8_t chunk[64];
            size_t want = rem < sizeof chunk ? rem : sizeof chunk;
            size_t to_pg = 0x1000u - ((uintptr_t)(p + off) & 0xFFFu);
            if (want > to_pg) want = to_pg;
            if (!tt_peek_copy(chunk, p + off, want)) return false;
            for (size_t i = 0; i < want; i++) {
                unsigned char a = chunk[i], b = (unsigned char)sym[off + i];
                if (a != b) { *out_cmp = (int)a - (int)b; return true; }
                if (!a) { *out_cmp = 0; return true; }
            }
            off += want;
            rem -= want;
        }
        return false;
    };
    size_t lo = 0, hi = n_names;
    while (lo < hi) {
        size_t mid = lo + (hi - lo) / 2u;
        uint32_t nrva = 0;
        int c = 0;
        if (!tt_peek_copy(&nrva, nt_base + names_va + mid * 4u, 4) || !cmp_guest_name((size_t)nrva, &c))
            break;
        if (!c) {
            uint16_t ord = 0;
            uint32_t frva = 0;
            if (tt_peek_copy(&ord, nt_base + ords_va + mid * 2u, 2) &&
                (size_t)ord < n_funcs &&
                tt_peek_copy(&frva, nt_base + funcs_va + (size_t)ord * 4u, 4) &&
                frva && (size_t)frva < soi &&
                !((size_t)frva >= dd_va && (size_t)frva < dd_va + dd_sz))
                return (uintptr_t)(nt_base + (size_t)frva);
            break;
        }
        if (c < 0) lo = mid + 1u; else hi = mid;
    }
    return 0;
}
#endif
void tt_eos_log_pre_k32(void *teb)
{
#ifdef __x86_64__
    extern bool tt_anticheat_eos_game(void);
    if (!tt_debug || !tt_anticheat_eos_game()) return;
    unsigned long kuser_disp = 0, nt_sys = 0, nt_udisp = 0, nt_uh = 0, teb370 = 0, teb378 = 0;
    unsigned int nt_fa = 0, nt_lfa = 0, teb33c = 0;
    int ldr_n = 0;
    uint8_t *nt_base = __atomic_load_n(&nt_body_base, __ATOMIC_ACQUIRE);
    uint8_t *ptrs = __atomic_load_n(&nt_body_ptrs, __ATOMIC_ACQUIRE);
    (void)tt_peek_copy(&kuser_disp, (const void *)(uintptr_t)0x7FFE1000ull, sizeof kuser_disp);
    if (nt_base) {
        memcpy(&nt_lfa, nt_base + 0x3C, sizeof nt_lfa);
        nt_fa = builtin_nt(nt_base)->OptionalHeader.FileAlignment;
    }
    if (ptrs) {
        const uint8_t *data_pg = ptrs - NT_DATA_PTRS_OFF;
        memcpy(&nt_sys, data_pg + NT_DATA_SYSCALL_OFF, sizeof nt_sys);
        memcpy(&nt_udisp, data_pg + NT_DATA_UNIXCALL_OFF, sizeof nt_udisp);
        memcpy(&nt_uh, data_pg + NT_DATA_UNIXHANDLE_OFF, sizeof nt_uh);
    }
    uintptr_t peb_addr = 0, peb_imgbase = 0, peb_ldr_addr = 0;
    if (teb) {
        __asm__ volatile("movq %%gs:0x60, %0" : "=r"(peb_addr));
        if (peb_addr) {
            (void)tt_peek_copy(&peb_imgbase, (const uint8_t *)peb_addr + 0x10, sizeof peb_imgbase);
            (void)tt_peek_copy(&peb_ldr_addr, (const uint8_t *)peb_addr + 0x18, sizeof peb_ldr_addr);
        }
    }
    const PEB_LDR_DATA *live_ldr = peb_ldr_addr ? (const PEB_LDR_DATA *)peb_ldr_addr : ldr_data;
    if (live_ldr) {
        const LIST_ENTRY *h = &live_ldr->InLoadOrderModuleList;
        LIST_ENTRY head{};
        if (tt_peek_copy(&head, h, sizeof head)) {
            for (const LIST_ENTRY *c = head.Flink; c && c != h && ldr_n < 64; ) {
                LIST_ENTRY link{};
                if (!tt_peek_copy(&link, c, sizeof link)) break;
                ldr_n++;
                c = link.Flink;
            }
        }
    }
    if (teb) {
        memcpy(&teb370, (const uint8_t *)teb + 0x370, sizeof teb370);
        memcpy(&teb378, (const uint8_t *)teb + 0x378, sizeof teb378);
        memcpy(&teb33c, (const uint8_t *)teb + 0x33c, sizeof teb33c);
    }
    auto hex_n = [](uintptr_t addr, size_t len, char *out) {
        uint8_t b[32];
        if (!addr || len > sizeof b || !tt_peek_copy(b, (const void *)addr, len)) {
            out[0] = '-'; out[1] = '\0';
            return;
        }
        static const char hx[] = "0123456789abcdef";
        for (size_t i = 0; i < len; i++) {
            out[2 * i]     = hx[b[i] >> 4];
            out[2 * i + 1] = hx[b[i] & 0xf];
        }
        out[2 * len] = '\0';
    };
    uint8_t *nb = __atomic_load_n(&nt_body, __ATOMIC_ACQUIRE);
    uint8_t *kb = __atomic_load_n(&k32_body, __ATOMIC_ACQUIRE);
    uint32_t nt_soi = 0, nt_exp_va = 0, nt_exp_sz = 0, nt_imp_va = 0, nt_imp_sz = 0, nt_rel_va = 0, nt_rel_sz = 0, kuser_sc = 0;
    uint16_t nt_nsec = 0;
    uint8_t teb340 = 0;
    (void)tt_peek_copy(&kuser_sc, (const void *)(uintptr_t)0x7FFE0308ull, sizeof kuser_sc);
    if (teb) (void)tt_peek_copy(&teb340, (const uint8_t *)teb + 0x340, 1);
    uint64_t f_rip = 0, f_rsp = 0, f_ret = 0;
    uint16_t f_ins = 0;
    if (teb378) {
        (void)tt_peek_copy(&f_rip, (const uint8_t *)(uintptr_t)teb378 + 0x70, sizeof f_rip);
        (void)tt_peek_copy(&f_rsp, (const uint8_t *)(uintptr_t)teb378 + 0x88, sizeof f_rsp);
        if (f_rip >= 2u) (void)tt_peek_copy(&f_ins, (const void *)(uintptr_t)(f_rip - 2u), sizeof f_ins);
        if (f_rsp) (void)tt_peek_copy(&f_ret, (const void *)(uintptr_t)f_rsp, sizeof f_ret);
    }
    if (nt_base) {
        const IMAGE_NT_HEADERS_N *nt = builtin_nt(nt_base);
        nt_soi = nt->OptionalHeader.SizeOfImage;
        nt_nsec = nt->FileHeader.NumberOfSections;
        const IMAGE_DATA_DIRECTORY &dd = nt->OptionalHeader.DataDirectory[DIR_EXPORT];
        const IMAGE_DATA_DIRECTORY &id = nt->OptionalHeader.DataDirectory[DIR_IMPORT];
        const IMAGE_DATA_DIRECTORY &rd = nt->OptionalHeader.DataDirectory[DIR_BASERELOC];
        nt_exp_va = dd.VirtualAddress; nt_exp_sz = dd.Size;
        nt_imp_va = id.VirtualAddress; nt_imp_sz = id.Size;
        nt_rel_va = rd.VirtualAddress; nt_rel_sz = rd.Size;
    }
    uintptr_t ldrload_addr = tt_ntdll_eat_addr("LdrLoadDll");
    uintptr_t addveh_addr  = tt_ntdll_eat_addr("RtlAddVectoredExceptionHandler");
    uintptr_t ntmap_addr   = tt_ntdll_eat_addr("NtMapViewOfSection");
    char sys16[33], udisp16[33], ldr16[33], gpa16[33], ldrload16[33], ruts16[33], rtldisp16[33], addveh16[33], kued16[33], ntmap32[65];
    hex_n((uintptr_t)nt_sys, 16, sys16);
    hex_n((uintptr_t)nt_udisp, 16, udisp16);
    hex_n(nb ? (uintptr_t)(nb + NT_BODY_LDR_OFF) : 0, 16, ldr16);
    hex_n((uintptr_t)kb, 16, gpa16);
    hex_n(ldrload_addr, 16, ldrload16);
    hex_n(nb ? (uintptr_t)(nb + NT_BODY_UTS_OFF) : 0, 16, ruts16);
    hex_n(nb ? (uintptr_t)(nb + NT_BODY_RTLDISP_OFF) : 0, 16, rtldisp16);
    hex_n(addveh_addr, 16, addveh16);
    hex_n(nb ? (uintptr_t)(nb + NT_BODY_KUED_OFF) : 0, 16, kued16);
    hex_n(ntmap_addr, 32, ntmap32);
    extern void tt_unixlib_libc_mm_addrs(void **libc_mmap, void **libc_mprot);
    extern void tt_unixlib_ntdll_diag_info(uintptr_t *r_brk, uint64_t *dlopen_ns, uintptr_t *so_base, const char **so_name);
    void *libc_mmap = nullptr, *libc_mprot = nullptr;
    tt_unixlib_libc_mm_addrs(&libc_mmap, &libc_mprot);
    uintptr_t r_brk = 0, ntso_base = 0;
    uint64_t ntso_dl_ns = 0;
    const char *ntso_name = "-";
    tt_unixlib_ntdll_diag_info(&r_brk, &ntso_dl_ns, &ntso_base, &ntso_name);
    char lmmap8[17], lmprot8[17], rbrk8[17];
    hex_n((uintptr_t)libc_mmap, 8, lmmap8);
    hex_n((uintptr_t)libc_mprot, 8, lmprot8);
    hex_n(r_brk, 8, rbrk8);
    char line[1536];
    unsigned long live_rsp = (unsigned long)(uintptr_t)&line;
    int n = snprintf(line, sizeof line,
        "eos-diag(pre-k32): kuser_disp=0x%lx nt_sys=0x%lx nt_udisp=0x%lx nt_uh=0x%lx nt_fa=0x%x nt_lfa=0x%x ldr_n=%d nt_base=0x%lx teb370=0x%lx teb378=0x%lx live_rsp=0x%lx teb33c=0x%x f_rip=0x%lx f_ins=0x%04x f_rsp=0x%lx f_ret=0x%lx sys16=%s udisp16=%s ldr16=%s gpa16=%s ldrload16=%s ruts16=%s libc_mmap=%s libc_mprot=%s r_brk=0x%lx(%s) ntso_dl_ns=%llu ntso_base=0x%lx ntso_name=%s\n",
        kuser_disp, nt_sys, nt_udisp, nt_uh, nt_fa, nt_lfa, ldr_n, (unsigned long)(uintptr_t)nt_base, teb370, teb378, live_rsp, teb33c,
        (unsigned long)f_rip, (unsigned)f_ins, (unsigned long)f_rsp, (unsigned long)f_ret,
        sys16, udisp16, ldr16, gpa16, ldrload16, ruts16, lmmap8, lmprot8,
        (unsigned long)r_brk, rbrk8, (unsigned long long)ntso_dl_ns, (unsigned long)ntso_base, ntso_name ? ntso_name : "-");
    if (n > 0) {
        size_t len = (size_t)n < sizeof line ? (size_t)n : sizeof line - 1;
        if ((size_t)n >= sizeof line) line[sizeof line - 2] = '\n';
        tt_process::tt_log_write_raw(line, len);
    }
    unsigned long ldr_base[2] = { 0, 0 };
    char ldr_name[2][48] = { "-", "-" };
    if (live_ldr) {
        const LIST_ENTRY *h = &live_ldr->InLoadOrderModuleList;
        LIST_ENTRY head{};
        if (tt_peek_copy(&head, h, sizeof head)) {
            const LIST_ENTRY *c = head.Flink;
            for (int idx = 0; idx < 2 && c && c != h; idx++) {
                LDR_DATA_TABLE_ENTRY ent{};
                const uint8_t *ep = (const uint8_t *)c - offsetof(LDR_DATA_TABLE_ENTRY, InLoadOrderLinks);
                if (!tt_peek_copy(&ent, ep, sizeof ent)) break;
                ldr_base[idx] = (unsigned long)(uintptr_t)ent.DllBase;
                uint16_t chars = (uint16_t)(ent.BaseDllName.Length / 2u);
                if (chars > 47u) chars = 47u;
                uint16_t wbuf[48] = {};
                if (chars && ent.BaseDllName.Buffer && tt_peek_copy(wbuf, ent.BaseDllName.Buffer, 2u * chars)) {
                    for (uint16_t j = 0; j < chars; j++)
                        ldr_name[idx][j] = (wbuf[j] >= 0x20 && wbuf[j] < 0x7f) ? (char)wbuf[j] : '?';
                    ldr_name[idx][chars] = '\0';
                }
                c = ent.InLoadOrderLinks.Flink;
            }
        }
    }
    char k32_path[PATH_MAX] = "-";
    if (core_fb_paths[1].path[0]) {
        snprintf(k32_path, sizeof k32_path, "%s", core_fb_paths[1].path);
    } else {
        auto probe_k32 = [&](const char *cand) -> bool {
            struct stat st{};
            if (stat(cand, &st) == 0 && S_ISREG(st.st_mode)) { snprintf(k32_path, sizeof k32_path, "%s", cand); return true; }
            return false;
        };
        bool found = false;
        extern std::string tt_runtime_dir();
        std::string rtd = tt_runtime_dir();
        char cand[PATH_MAX];
        if (!rtd.empty()) {
            for (const char *sub : { "lib/wine/x86_64-windows", "wine/x86_64-windows", "x86_64-windows" }) {
                int cn = snprintf(cand, sizeof cand, "%s/%s/kernel32.dll", rtd.c_str(), sub);
                if (cn > 0 && (size_t)cn < sizeof cand && (found = probe_k32(cand))) break;
            }
        }
        if (!found && tt_prefix && *tt_prefix) {
            for (const char *sub : { "lib/wine/x86_64-windows", "wine/x86_64-windows", "x86_64-windows" }) {
                int cn = snprintf(cand, sizeof cand, "%s/%s/kernel32.dll", tt_prefix, sub);
                if (cn > 0 && (size_t)cn < sizeof cand && (found = probe_k32(cand))) break;
            }
        }
        if (!found && tt_prefix && *tt_prefix && *tt_prefix_path(cand, sizeof cand, NULL, "drive_c/windows/system32/kernel32.dll"))
            (void)probe_k32(cand);
    }
    char line2[1024];
    int n2 = snprintf(line2, sizeof line2,
        "eos-diag(pre-k32-2): nt_soi=0x%x nt_nsec=%u nt_exp=0x%x/0x%x nt_imp=0x%x/0x%x nt_reloc=0x%x/0x%x kuser_sc=0x%x teb340=0x%x peb=0x%lx peb_img=0x%lx peb_ldr=0x%lx rtldisp16=%s addveh16=%s kued16=%s ntmap32=%s ldr0=0x%lx(%s) ldr1=0x%lx(%s) k32_path=%s\n",
        nt_soi, (unsigned)nt_nsec, nt_exp_va, nt_exp_sz, nt_imp_va, nt_imp_sz, nt_rel_va, nt_rel_sz, kuser_sc, (unsigned)teb340,
        (unsigned long)peb_addr, (unsigned long)peb_imgbase, (unsigned long)peb_ldr_addr,
        rtldisp16, addveh16, kued16, ntmap32, ldr_base[0], ldr_name[0], ldr_base[1], ldr_name[1], k32_path);
    if (n2 > 0) {
        size_t len2 = (size_t)n2 < sizeof line2 ? (size_t)n2 : sizeof line2 - 1;
        if ((size_t)n2 >= sizeof line2) line2[sizeof line2 - 2] = '\n';
        tt_process::tt_log_write_raw(line2, len2);
    }
    uintptr_t sdt0_st = 0, sdt0_lim = 0, sdt0_at = 0, sdt1_lim = 0;
    unsigned int sdt0_at_mv = 0xffu;
    int mv_ssn = tt_syscall_stub_index(TT_STUBS_NTDLL, "NtMapViewOfSection");
    if (mv_ssn < 0) mv_ssn = 0x28;
    if (teb370) {
        (void)tt_peek_copy(&sdt0_st, (const uint8_t *)(uintptr_t)teb370 + 0x00, sizeof sdt0_st);
        (void)tt_peek_copy(&sdt0_lim, (const uint8_t *)(uintptr_t)teb370 + 0x10, sizeof sdt0_lim);
        (void)tt_peek_copy(&sdt0_at, (const uint8_t *)(uintptr_t)teb370 + 0x18, sizeof sdt0_at);
        (void)tt_peek_copy(&sdt1_lim, (const uint8_t *)(uintptr_t)teb370 + 0x30, sizeof sdt1_lim);
        uint8_t mv_b = 0xffu;
        if (sdt0_at && (uintptr_t)mv_ssn < sdt0_lim &&
            tt_peek_copy(&mv_b, (const uint8_t *)sdt0_at + (unsigned)mv_ssn, 1))
            sdt0_at_mv = mv_b;
    }
    uintptr_t teb08 = 0, teb10 = 0, teb3a0 = 0, teb3a8 = 0;
    uint32_t teb328 = 0;
    if (teb) {
        (void)tt_peek_copy(&teb08, (const uint8_t *)teb + 0x08, sizeof teb08);
        (void)tt_peek_copy(&teb10, (const uint8_t *)teb + 0x10, sizeof teb10);
        (void)tt_peek_copy(&teb328, (const uint8_t *)teb + 0x328, sizeof teb328);
        (void)tt_peek_copy(&teb3a0, (const uint8_t *)teb + 0x3A0, sizeof teb3a0);
        (void)tt_peek_copy(&teb3a8, (const uint8_t *)teb + 0x3A8, sizeof teb3a8);
    }
    uint64_t nt_imgb = 0;
    uint32_t nt_ep = 0;
    if (nt_base) {
        const IMAGE_NT_HEADERS_N *nt = builtin_nt(nt_base);
        nt_imgb = nt->OptionalHeader.ImageBase;
        nt_ep = nt->OptionalHeader.AddressOfEntryPoint;
    }
    char wver[32] = "-";
    uintptr_t wv_addr = tt_ntdll_eat_addr("wine_get_version");
    if (wv_addr) {
        uint8_t wb[8] = {};
        if (tt_peek_copy(wb, (const void *)wv_addr, sizeof wb) &&
            wb[0] == 0x48 && wb[1] == 0x8D && wb[2] == 0x05 && wb[7] == 0xC3) {
            int32_t disp = 0;
            memcpy(&disp, wb + 3, 4);
            uintptr_t saddr = (uintptr_t)((intptr_t)(wv_addr + 7u) + (intptr_t)disp);
            char sb[32] = {};
            if (tt_peek_copy(sb, (const void *)saddr, sizeof sb - 1)) {
                size_t k = 0;
                while (k < sizeof sb - 1 && sb[k] >= 0x20 && sb[k] < 0x7f) { wver[k] = sb[k]; k++; }
                if (k) wver[k] = '\0';
            }
        }
    }
    char nt2u16[33];
    hex_n(tt_ntdll_eat_addr("wine_nt_to_unix_file_name"), 16, nt2u16);
    char line3[768];
    int n3 = snprintf(line3, sizeof line3,
        "eos-diag(pre-k32-3): sdt0[st=0x%lx lim=0x%lx at=0x%lx at[0x%x]=%u] sdt1_lim=0x%lx teb[08=0x%lx 10=0x%lx 328=0x%x 3a0=0x%lx 3a8=0x%lx] nt_imgb=0x%llx nt_ep=0x%x wver=%s nt2u16=%s\n",
        (unsigned long)sdt0_st, (unsigned long)sdt0_lim, (unsigned long)sdt0_at, (unsigned)mv_ssn, sdt0_at_mv,
        (unsigned long)sdt1_lim, (unsigned long)teb08, (unsigned long)teb10, (unsigned)teb328,
        (unsigned long)teb3a0, (unsigned long)teb3a8, (unsigned long long)nt_imgb, (unsigned)nt_ep, wver, nt2u16);
    if (n3 > 0) {
        size_t len3 = (size_t)n3 < sizeof line3 ? (size_t)n3 : sizeof line3 - 1;
        if ((size_t)n3 >= sizeof line3) line3[sizeof line3 - 2] = '\n';
        tt_process::tt_log_write_raw(line3, len3);
    }
    if (eos_diag_level() >= 2) {
        tt_eos_log_threads("pre-k32");
        eos_maps_snapshot_pre_k32();
    }
#else
    (void)teb;
#endif
}

void tt_eos_log_diag(const char *phase)
{
    if (!tt_debug) return;
    extern void tt_unixlib_eos_counters(uint64_t out[5]);   /* unixlib.cpp */
    uint64_t c[5] = {};
    tt_unixlib_eos_counters(c);
    uint32_t cd = __atomic_load_n(&chain_done, __ATOMIC_ACQUIRE);
    int nt_p = __atomic_load_n(&tt_ntdll_patched, __ATOMIC_ACQUIRE) ? 1 : 0;
    int kb_p = __atomic_load_n(&tt_kernelbase_patched, __ATOMIC_ACQUIRE) ? 1 : 0;
    extern long tt_unixlib_ntdll_gotplt_diff(size_t *total_out);   /* unixlib.cpp */
    extern long tt_unixlib_ntdll_text_diff(uint32_t *first_off);   /* unixlib.cpp */
    size_t gp_tot = 0;
    long gp_diff = tt_unixlib_ntdll_gotplt_diff(&gp_tot);
    uint32_t so_tx_off = 0;
    long so_tx_diff = tt_unixlib_ntdll_text_diff(&so_tx_off);
#ifdef __x86_64__
    uint32_t r_nt = 0, r_k32 = 0, r_kb = 0;
    long d_nt = diff_core_text(core_fb_paths[0], &r_nt);
    long d_k32 = diff_core_text(core_fb_paths[1], &r_k32);
    long d_kb = diff_core_text(core_fb_paths[2], &r_kb);
    extern void *tt_unixlib_syscall_dispatcher(void);              /* unixlib.cpp */
    extern long tt_unixlib_ntdll_sdt0_diff(const void *teb_or_null, uint32_t *first_idx); /* unixlib.cpp */
    extern void *tt_unixlib_sig_trampoline(int slot);              /* unixlib.cpp */
    void *want_disp = tt_unixlib_syscall_dispatcher();
    void *live_disp = nullptr;
    int kuser_disp_diff = (want_disp && tt_peek_copy(&live_disp, (const void *)(uintptr_t)0x7FFE1000ull, sizeof live_disp) && live_disp != want_disp) ? 1 : 0;
    unsigned long cur_gs = 0;
    const void *cur_teb = (syscall(SYS_arch_prctl, ARCH_GET_GS, &cur_gs) == 0 && cur_gs) ? (const void *)(uintptr_t)cur_gs : nullptr;
    uint32_t sdt0_idx = 0;
    long sdt0_diff = tt_unixlib_ntdll_sdt0_diff(cur_teb, &sdt0_idx);
    struct { void *handler; unsigned long flags; void *restorer; uint64_t mask; } ka_sys = {}, ka_segv = {};
    void *tr_sys = tt_unixlib_sig_trampoline(0);
    void *tr_segv = tt_unixlib_sig_trampoline(1);
    int sig_sys_diff = (tr_sys && syscall(SYS_rt_sigaction, SIGSYS, NULL, &ka_sys, (size_t)8) == 0 && ka_sys.handler != tr_sys) ? 1 : 0;
    int sig_segv_diff = (tr_segv && syscall(SYS_rt_sigaction, SIGSEGV, NULL, &ka_segv, (size_t)8) == 0 && ka_segv.handler != tr_segv) ? 1 : 0;
    tt_log("eos-diag(%s): chain=0x%x(nt=%d kb=%d) text_diff[nt=%ld@0x%x k32=%ld@0x%x kb=%ld@0x%x] so_gotplt_diff=%ld/%zu so_ucall[0xd=%llu all=%llu] disp_0xd=%llu so_sys=%llu so_udisp=%llu so_text_diff=%ld@0x%x kuser_disp_diff=%d sdt0_diff=%ld@0x%x sig_diff[sys=%d segv=%d]\n",
           phase ? phase : "", cd, nt_p, kb_p, d_nt, r_nt, d_k32, r_k32, d_kb, r_kb, gp_diff, gp_tot,
           (unsigned long long)c[0], (unsigned long long)c[1], (unsigned long long)c[2],
           (unsigned long long)c[3], (unsigned long long)c[4],
           so_tx_diff, so_tx_off, kuser_disp_diff, sdt0_diff, sdt0_idx, sig_sys_diff, sig_segv_diff);
    if (eos_diag_level() >= 2 && phase) {
        if (!strcmp(phase, "post-hooks"))
            tt_eos_log_threads("post-hooks");
        else if (!strcmp(phase, "exit") || !strcmp(phase, "fr-fail"))
            eos_maps_log_late_diff(phase);
    }
#else
    tt_log("eos-diag(%s): chain=0x%x(nt=%d kb=%d) so_gotplt_diff=%ld/%zu so_ucall[0xd=%llu all=%llu] disp_0xd=%llu so_sys=%llu so_udisp=%llu so_text_diff=%ld@0x%x\n",
           phase ? phase : "", cd, nt_p, kb_p, gp_diff, gp_tot,
           (unsigned long long)c[0], (unsigned long long)c[1], (unsigned long long)c[2],
           (unsigned long long)c[3], (unsigned long long)c[4], so_tx_diff, so_tx_off);
#endif
}

#ifdef __x86_64__
extern "C" int tt_vm_program_prot(const void *addr);   /* kernel32_vm.cpp: the program's memory, or -1 */
/* Topic 525: the table pages of a copy mapped by hand, writable while tt_fill_manual_builtin fills them. Read/write
 * pages are written as they are (an RWX VirtualAlloc stays PAGE_EXECUTE_READWRITE); read-only and execute-read ones
 * get write access through VirtualProtect's path (its bookkeeping stays right) and their protection back afterwards;
 * no-access, guard and other memory stays untouched (the wanted slot's function is still returned). */
struct manual_table_unlock {
    enum { SBO_PAGES = 160 };   /* a base DLL's .data: 0x1000 + LAZY_TABLE = 129 pages */
    uintptr_t lo = 0;
    size_t pages = 0;
    int8_t st[SBO_PAGES] = {};   /* 0 not looked at, 1 writable, 2 made writable (old[] restores it), -1 not writable */
    DWORD old[SBO_PAGES] = {};
    std::vector<int8_t> st_ext;
    std::vector<DWORD> old_ext;
    manual_table_unlock(const uint8_t *table, size_t size)
        : lo((uintptr_t)table & ~(uintptr_t)0xFFF),
          pages(size ? (((((uintptr_t)table & 0xFFFu) + size - 1u) >> 12) + 1u) : 0) {}
    manual_table_unlock(const manual_table_unlock &) = delete;
    manual_table_unlock &operator=(const manual_table_unlock &) = delete;
    bool writable(const void *at)
    {
        if ((uintptr_t)at < lo) return false;
        size_t i = ((uintptr_t)at - lo) >> 12;
        if (i >= pages) return false;
        int8_t *stp = nullptr;
        DWORD *oldp = nullptr;
        if (i < SBO_PAGES) {
            stp = &st[i];
            oldp = &old[i];
        } else {
            size_t ei = i - SBO_PAGES;
            if (ei >= st_ext.size()) {
                size_t need = ei + 1u;
                if (!tt::try_vec_grow(st_ext, need) || !tt::try_vec_grow(old_ext, need)) return false;
                st_ext.resize(need, 0);
                old_ext.resize(need, 0);
            }
            stp = &st_ext[ei];
            oldp = &old_ext[ei];
        }
        if (!*stp) {
            void *pg = (void *)(lo + (i << 12));
            int p = tt_vm_program_prot(pg);
            *stp = -1;
            if (p >= 0 && !(p & 0x100)) {
                switch (p & 0xFF) {
                case 0x04: case 0x08: case 0x40: case 0x80: *stp = 1; break;
                case 0x02: case 0x20: {
                    DWORD o = 0;
                    if (tt_virtual_protect_nt(pg, 0x1000, (p & 0xFF) == 0x02 ? 0x04 : 0x40, &o) == 0) { *oldp = o; *stp = 2; }
                    break;
                }
                default: break;
                }
            }
        }
        return *stp > 0;
    }
    ~manual_table_unlock()
    {
        for (size_t i = 0; i < pages && i < SBO_PAGES; i++) {
            DWORD o = 0;
            if (st[i] == 2) tt_virtual_protect_nt((void *)(lo + (i << 12)), 0x1000, old[i], &o);
        }
        for (size_t ei = 0; ei < st_ext.size(); ei++) {
            DWORD o = 0;
            if (st_ext[ei] == 2) tt_virtual_protect_nt((void *)(lo + ((SBO_PAGES + ei) << 12)), 0x1000, old_ext[ei], &o);
        }
    }
};
#endif

/* Review 216 M2: another mapping of a builtin's system32 file than its module (a SEC_IMAGE view of it, a renamed copy
 * loaded with LoadLibrary: "a clean copy of ntdll") has the file's thunks, which jump through the file's table (zeros on
 * i386, sentinels on x86-64). Its table is filled here from its own directory, as the module's is: the thunk of each name
 * jumps to the builtin function of that name (the directory's Name, "ntdll.dll", names the builtin). base: the laid-out
 * view of size bytes, writable, before the sections get their protection. 1: filled, 0: not a builtin's image file
 * (nothing to do), -1: one that cannot be filled cleanly (the caller refuses it: ERROR_BAD_EXE_FORMAT, never code
 * jumping to 0).
 * manual (x86-64, Topic 525, tt_fill_manual_builtin): a copy the program mapped by hand and runs already: only slots
 * still holding the sentinel are written (atomically; a slot the program changed stays), page protections are kept
 * (manual_table_unlock), an entry that cannot be resolved is skipped instead of refusing the image, and *want_fn gets
 * the function of the slot at address want_slot. */
static int builtin_view_fill(uint8_t *base, size_t size, bool manual, uintptr_t want_slot, void **want_fn)
{
    /* the view of a file: one a runtime before Topic 578 wrote (a copy a program kept) has its NT headers at 0x40 */
    const uint32_t nt_off = size < 0x1000 ? 0 : tt_builtin_image_nt_off(base, size);
    if (!nt_off) return 0;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(const void *)(base + nt_off);
    if (nt->FileHeader.Machine != PE_MACHINE || nt->OptionalHeader.Magic != PE_MAGIC) return 0;   /* the loader refuses it */
    if (nt->OptionalHeader.NumberOfRvaAndSizes <= DIR_EXPORT || !nt->OptionalHeader.DataDirectory[DIR_EXPORT].VirtualAddress)
        return 0;   /* a header page: no thunks */
    /* a builtin's file: a "Name" of a builtin DLL with an export directory and a table (.data without file data, or on
     * x86-64 with the file data of its sentinels). Anything else with such a bare DOS header (programs and tests write
     * minimal PE files too) is no business of this */
    size_t sec_at = nt_off + 24 + nt->FileHeader.SizeOfOptionalHeader;
    if (sec_at + 40ull * nt->FileHeader.NumberOfSections > 0x1000) return 0;
    const IMAGE_SECTION_HEADER *sec = (const IMAGE_SECTION_HEADER *)(const void *)(base + sec_at);
    uint32_t table_rva = 0, table_size = 0, text_rva = 0, text_size = 0;
    for (int i = 0; i < nt->FileHeader.NumberOfSections; i++) {
        if (!memcmp(sec[i].Name, ".data", 6) && sec[i].SizeOfRawData <= sec[i].VirtualSize) { table_rva = sec[i].VirtualAddress; table_size = sec[i].VirtualSize; }
        if (!memcmp(sec[i].Name, ".text", 6)) { text_rva = sec[i].VirtualAddress; text_size = sec[i].VirtualSize; }
    }
    uint32_t dir_rva = nt->OptionalHeader.DataDirectory[DIR_EXPORT].VirtualAddress;
    uint32_t dir_size = nt->OptionalHeader.DataDirectory[DIR_EXPORT].Size;
    if (!table_rva || !text_rva || dir_rva > size - sizeof(IMAGE_EXPORT_DIRECTORY)) return 0;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)(base + dir_rva);
    auto str_at = [&](uint32_t rva) -> const char * { return rva && rva < size && memchr(base + rva, 0, size - rva) ? (const char *)base + rva : nullptr; };
    const char *dll = str_at(ed->Name);
    char lname[96] = "";
    size_t dl = dll ? strlen(dll) : 0;
    if (dl > 4 && dl - 4 < sizeof lname && !strcasecmp(dll + dl - 4, ".dll"))
        for (size_t i = 0; i < dl - 4; i++) lname[i] = (char)tt_ascii_tolower((unsigned char)dll[i]);
    else if ((dl > 4 && dl < sizeof lname &&
              (!strcasecmp(dll + dl - 4, ".drv") || !strcasecmp(dll + dl - 4, ".acm") || !strcasecmp(dll + dl - 4, ".ocx") || !strcasecmp(dll + dl - 4, ".cpl"))) ||
             (dl > 3 && dl < sizeof lname && !strcasecmp(dll + dl - 3, ".ax")))
        for (size_t i = 0; i < dl; i++) lname[i] = (char)tt_ascii_tolower((unsigned char)dll[i]);
    if (!lname[0]) return 0;
    if (!strcmp(lname, "win32u")) {
        tt_win32u_init();
#ifdef __x86_64__
        extern void tt_win32u_register_sdt(void);
        tt_win32u_register_sdt();
#endif
    }
    uint32_t rsrc_sz = (nt->OptionalHeader.NumberOfRvaAndSizes > DIR_RESOURCE &&
                        nt->OptionalHeader.DataDirectory[DIR_RESOURCE].Size <= size)
                       ? nt->OptionalHeader.DataDirectory[DIR_RESOURCE].Size : 0;
    builtin_layout L = layout_of(lname, true, rsrc_sz);
    if (!L.dir) return 0;
    /* from here it is one: filled cleanly or refused */
    if ((table_rva & 0xFFF) || table_rva > size || table_size > size - table_rva) return -1;
    size_t n = ed->NumberOfNames;
    if (!ed->NumberOfFunctions) return 1;   /* an empty directory: nothing jumps */
    if (n > ed->NumberOfFunctions || (uint64_t)ed->AddressOfNames + 4 * n > size || (uint64_t)ed->AddressOfNameOrdinals + 2 * n > size ||
        (uint64_t)ed->AddressOfFunctions + 4ull * ed->NumberOfFunctions > size) return -1;
    /* this process's directory and table of that builtin, in scratch memory (sorted by name) */
    size_t span = L.dir_end - L.dir_rva, tspan = L.thunk_end - L.thunk_rva;
    uint8_t *dir = scratch_map(span), *thunks = scratch_map(tspan), *table = scratch_map(L.table_span);
    int ret = dir && thunks && table &&
              lazy_dir_fill(lname, L, false, dir, thunks, nullptr, nullptr, table) ? 1 : -1;
    const IMAGE_EXPORT_DIRECTORY *fed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)dir;
    uint8_t *view_table = base + table_rva;
    if (ret > 0 && !manual) tt_eos_mprotect(view_table, (table_size + 0xFFF) & ~(size_t)0xFFF, PROT_READ | PROT_WRITE);
    constexpr size_t PTR = sizeof(void *);
#ifdef __x86_64__
    manual_table_unlock unlock(manual ? view_table : nullptr, manual ? table_size : 0);
#else
    (void)manual;
#endif
    /* f is where this layout puts an export thunk, one of ntdll's entry thunks or kernel32's GetProcAddress body */
    auto entry_at = [&](uint32_t f) -> bool {
        if (f >= L.thunk_rva && f < L.thunk_end) return (f - L.thunk_rva) % LAZY_THUNK == 0;
        if (L.nt_body && f >= L.nt_body_rva && f - L.nt_body_rva < 0x1000) return (f - L.nt_body_rva) % 0x20 == 0;
#ifdef __x86_64__
        if (L.body && f == L.body_rva) return true;
#endif
        return false;
    };
    /* where the FF 25 of the thunk or body at f is: after its head, also when a detour replaced the head before the first
     * call (a hook engine patching up to 24 bytes, Topic 525); f itself for anything else (the caller checks FF 25) */
    auto jmp_at = [&](uint32_t f) -> uint32_t {
#ifdef __x86_64__
        static_assert((uint32_t)K32_BODY_JMP == (uint32_t)NT_BODY_JMP, "one head length for thunks and kernel32's body");
        if (f <= size - (K32_BODY_JMP + 6) && !memcmp(base + f, k32_body_head, K32_BODY_JMP)) return f + K32_BODY_JMP;
#endif
        if (f <= size - (NT_BODY_JMP + 6) && (is_builtin_thunk_head(base + f) || entry_at(f))) return f + NT_BODY_JMP;
        return f;
    };
    /* the function of the table slot at RVA slot */
    auto put = [&](int64_t slot, void *fn) {
        uint8_t *at = view_table + (slot - table_rva);
        if (want_fn && (uintptr_t)at == want_slot) *want_fn = fn;
#ifdef __x86_64__
        if (manual) {
            int64_t cur;
            if (!tt_peek_i64(at, &cur) || (uint64_t)cur != TT_MANUAL_BUILTIN_SENTINEL) return;   /* filled, or the program's */
            if (unlock.writable(at)) __atomic_store_n((uint64_t *)(void *)at, (uint64_t)(uintptr_t)fn, __ATOMIC_RELEASE);
            return;
        }
#endif
        memcpy(at, &fn, PTR);
    };
    for (size_t i = 0; ret > 0 && i < n; i++) {
        uint32_t name_rva, f;
        uint16_t ord;
        memcpy(&name_rva, base + ed->AddressOfNames + 4 * i, 4);
        memcpy(&ord, base + ed->AddressOfNameOrdinals + 2 * i, 2);
        const char *name = str_at(name_rva);
        if (!name || ord >= ed->NumberOfFunctions) { if (manual) continue; ret = -1; break; }
        memcpy(&f, base + ed->AddressOfFunctions + 4 * (size_t)ord, 4);
#ifndef __x86_64__
        if (wow64_gate_off(lname) >= 0 && wow64_gate_name(name)) {
            if (f < table_rva || table_size < 4 || f - table_rva > table_size - 4) { ret = -1; break; }
            extern void *tt_syscall_wow64_transition(void);
            void *wt = tt_syscall_wow64_transition();
            memcpy(base + f, &wt, 4);
            continue;
        }
#endif
        /* only a thunk (24-byte x64 / 14-byte i386 head + E8 shared dispatch or FF 25 into the table) or
         * kernel32's GetProcAddress body / ntdll's nt_body thunks need their entry; forwarders, syscall stubs
         * and DbgBreakPoint/DbgUserBreakPoint are self-contained */
        if (f >= dir_rva && f - dir_rva < dir_size) continue;
        if (f < text_rva || f - text_rva >= text_size) continue;
        uint32_t j = jmp_at(f);
        int64_t slot = -1;
#ifdef __x86_64__
        if (j <= size - 5 && base[j] == 0xE8) {
            if (!decode_x64_call_thunk(base, size, j, &slot)) continue;
        } else if (j <= size - 6 && base[j] == 0xFF && base[j + 1] == 0x25) {
            int32_t disp; memcpy(&disp, base + j + 2, 4);
            slot = (int64_t)j + 6 + disp;
        } else continue;
#else
        if (j > size - 6 || base[j] != 0xFF || base[j + 1] != 0x25) continue;
        uint32_t abs_slot; memcpy(&abs_slot, base + j + 2, 4);
        uint32_t ref_base = (uint32_t)nt->OptionalHeader.ImageBase;
        if (abs_slot < ref_base) { ret = -1; break; }
        slot = (int64_t)(abs_slot - ref_base);
#endif
        if (slot < table_rva || slot + (int64_t)PTR > (int64_t)table_rva + table_size || (slot - table_rva) % (int64_t)PTR) { if (manual) continue; ret = -1; break; }
        size_t lo = 0, hi = fed->NumberOfNames;   /* the name in this process's directory */
        void *fn = nullptr;
        while (lo < hi) {
            size_t mid = (lo + hi) / 2;
            uint32_t r; memcpy(&r, dir + (fed->AddressOfNames - L.dir_rva) + 4 * mid, 4);
            int c = strcmp((const char *)dir + (r - L.dir_rva), name);
            if (!c) {
                uint16_t ford = 0;
                memcpy(&ford, dir + (fed->AddressOfNameOrdinals - L.dir_rva) + 2u * mid, 2);
                uint32_t ff = 0;
                if (ford < fed->NumberOfFunctions)
                    memcpy(&ff, dir + (fed->AddressOfFunctions - L.dir_rva) + 4u * ford, 4);
                if (ff >= L.thunk_rva && ff < L.thunk_end && (ff - L.thunk_rva) % LAZY_THUNK == 0) {
                    size_t ti = (size_t)(ff - L.thunk_rva) / LAZY_THUNK;
                    if (ti * PTR + PTR <= L.table_span) memcpy(&fn, table + PTR * ti, PTR);
                } else {
#ifdef __x86_64__
                    if (L.nt_body && tt_str_is(name, "RtlUserThreadStart"))
                        fn = base + L.nt_body_rva + NT_BODY_ENTRY_OFF + 13;
                    else
#endif
                        fn = tt_builtin_lookup(lname, name);
                }
                break;
            }
            if (c < 0) lo = mid + 1; else hi = mid;
        }
        if (!fn) { if (manual) continue; ret = -1; break; }   /* a name this runtime has no function for (a file of another runtime) */
        put(slot, fn);
    }
    /* Fill any remaining ordinal-only export thunks (e.g. xinput1_4!#101..#104) not covered by names. */
    for (size_t oi = 0; ret > 0 && oi < ed->NumberOfFunctions; oi++) {
        uint32_t f = 0;
        memcpy(&f, base + ed->AddressOfFunctions + 4 * oi, 4);
        if (!f || (f >= dir_rva && f - dir_rva < dir_size)) continue;
        if (f < text_rva || f - text_rva >= text_size) continue;
        uint32_t j = jmp_at(f);
        int64_t slot = -1;
#ifdef __x86_64__
        if (j <= size - 5 && base[j] == 0xE8) {
            if (!decode_x64_call_thunk(base, size, j, &slot)) continue;
        } else if (j <= size - 6 && base[j] == 0xFF && base[j + 1] == 0x25) {
            int32_t disp; memcpy(&disp, base + j + 2, 4);
            slot = (int64_t)j + 6 + disp;
        } else continue;
#else
        if (j > size - 6 || base[j] != 0xFF || base[j + 1] != 0x25) continue;
        uint32_t abs_slot; memcpy(&abs_slot, base + j + 2, 4);
        uint32_t ref_base = (uint32_t)nt->OptionalHeader.ImageBase;
        if (abs_slot < ref_base) { ret = -1; break; }
        slot = (int64_t)(abs_slot - ref_base);
#endif
        if (slot < table_rva || slot + (int64_t)PTR > (int64_t)table_rva + table_size || (slot - table_rva) % (int64_t)PTR) { if (manual) continue; ret = -1; break; }
        void *existing = nullptr;
        memcpy(&existing, view_table + (slot - table_rva), PTR);
#ifdef __x86_64__
        if (existing && (uint64_t)(uintptr_t)existing != TT_MANUAL_BUILTIN_SENTINEL) continue;   /* filled by its name */
#else
        if (existing) continue;
#endif
        uint64_t ord_num = (uint64_t)ed->Base + oi;
        if (ord_num < fed->Base || ord_num - fed->Base >= fed->NumberOfFunctions) { if (manual) continue; ret = -1; break; }
        uint32_t ff = 0;
        memcpy(&ff, dir + (fed->AddressOfFunctions - L.dir_rva) + 4u * (size_t)(ord_num - fed->Base), 4);
        if (ff < L.thunk_rva || ff >= L.thunk_end || (ff - L.thunk_rva) % LAZY_THUNK != 0) { if (manual) continue; ret = -1; break; }
        size_t ti = (size_t)(ff - L.thunk_rva) / LAZY_THUNK;
        if (ti * PTR + PTR > L.table_span) { if (manual) continue; ret = -1; break; }
        void *fn = nullptr;
        memcpy(&fn, table + PTR * ti, PTR);
        if (!fn) { if (manual) continue; ret = -1; break; }
        put(slot, fn);
    }
    /* ntdll's thread pool entry thunks and in-image data exports (_fltused, LdrSystemDllInitBlock) */
    if (ret > 0 && L.nt_body && table_rva == L.data_rva && table_size >= NT_DATA_PTRS_OFF + 0x30u) {
#ifdef __x86_64__
        put((int64_t)table_rva + NT_DATA_PTRS_OFF + 0x08, (void *)tt_tp_worker_main);
        put((int64_t)table_rva + NT_DATA_PTRS_OFF + 0x10, (void *)tt_tp_waiter_main);
        put((int64_t)table_rva + NT_DATA_PTRS_OFF + 0x18, (void *)tt_RtlDispatchException);
        if (table_size >= NT_DATA_PTRS_OFF + 0x48u) {
            put((int64_t)table_rva + NT_DATA_PTRS_OFF + 0x30, (void *)tt_guest_thread_return);
            put((int64_t)table_rva + NT_DATA_PTRS_OFF + 0x38, tt_k32_btit_thunk());
        }
#endif
        if (!manual) {
            extern void *tt_unix_call_dispatcher_fn(void);
            extern void *tt_wine_syscall_dispatcher_fn(void);
            extern UINT64 tt_wine_ntdll_unixlib_handle(void);
            void *fn_ucall = tt_unix_call_dispatcher_fn();
            void *fn_sc = tt_wine_syscall_dispatcher_fn();
            UINT64 uh = tt_wine_ntdll_unixlib_handle();
            memcpy(base + table_rva + NT_DATA_UNIXCALL_OFF, &fn_ucall, sizeof fn_ucall);
            memcpy(base + table_rva + NT_DATA_SYSCALL_OFF, &fn_sc, sizeof fn_sc);
            memcpy(base + table_rva + NT_DATA_UNIXHANDLE_OFF, &uh, sizeof uh);
            int32_t flt = 1;
            memcpy(base + table_rva + NT_DATA_FLTUSED_OFF, &flt, sizeof flt);
            PS_SYSTEM_DLL_INIT_BLOCK blk;
            const bool wine_sig = (nt_off == TT_BUILTIN_NT_OFF_WINE) || !memcmp(base + 0x40, "Wine builtin DLL", 17);
            fill_ntdll_init_block(wine_sig ? base : (uint8_t *)(uintptr_t)nt->OptionalHeader.ImageBase, L.nt_body_rva, L.data_rva, &blk);
            memcpy(base + table_rva + NT_DATA_INITBLK_OFF, &blk, sizeof blk);
        }
    }
    if (ret > 0 && L.u32_data && table_rva == L.data_rva && table_size >= 0x1000u && !manual) {
        TT_USER32_SHAREDINFO si;
        fill_u32_sharedinfo((uint8_t *)(uintptr_t)nt->OptionalHeader.ImageBase, L.data_rva, &si);
        memcpy(base + table_rva + U32_DATA_SHAREDINFO_OFF, &si, sizeof si);
        uint32_t c_handles = 16u;
        memcpy(base + table_rva + U32_DATA_SERVERINFO_OFF + (TT_64 ? 8u : 4u), &c_handles, sizeof c_handles);
    }
#ifdef __x86_64__
    if (ret > 0 && L.raise && table_rva == L.data_rva && table_size >= KB_DATA_PTRS_OFF + 8u)
        put((int64_t)table_rva + KB_DATA_PTRS_OFF, (void *)tt_kb_ntcall_ret);
#endif
    if (dir) scratch_unmap(dir, span);
    if (thunks) scratch_unmap(thunks, tspan);
    if (table) scratch_unmap(table, L.table_span);
    return ret;
}
int tt_builtin_image_view_fill(uint8_t *base, size_t size) { return builtin_view_fill(base, size, false, 0, nullptr); }

#ifdef __x86_64__
/* Topic 525: a copy of a builtin's system32 file the program mapped by hand ran a thunk (or ntdll's/kernel32's body)
 * whose jmp got its target from a slot still holding TT_MANUAL_BUILTIN_SENTINEL and took a #GP on itself. The fault
 * handler (tt_manual_builtin_fault, async-signal-safe) moves the thread onto its host syscall stack into
 * tt_manual_builtin_tramp (seh_asm.S), which saves the program's volatile registers and FPU/SSE state and calls
 * tt_fill_manual_builtin outside the signal handler: the copy's table is filled from its own export directory and the
 * thread goes on at the slot's function with every register as the jmp left it (no byte of the program's stack is
 * written). A slot that cannot be filled: the jmp runs once more and its #GP goes to the program's handlers. */
struct manual_builtin_frame {   /* on the host syscall stack; the layout is tt_manual_builtin_tramp's */
    uint64_t slot;     /* 0x00: the slot the jmp read */
    uint64_t pad0;     /* 0x08 */
    uint64_t rip;      /* 0x10: iretq frame: the jmp (in), where the thread goes on (out) */
    uint64_t cs;       /* 0x18 */
    uint64_t rflags;   /* 0x20: the program's flags */
    uint64_t rsp;      /* 0x28 */
    uint64_t ss;       /* 0x30 */
    uint64_t pad1;     /* 0x38 */
};
static_assert(sizeof(manual_builtin_frame) == 64 && offsetof(manual_builtin_frame, rip) == 0x10, "seh_asm.S frame layout");
extern "C" void tt_manual_builtin_tramp(void);   /* seh_asm.S */
extern "C" void tt_ucontext_force_cs64(void *ucv);   /* seh.cpp */
static __thread uintptr_t manual_skip_rip;   /* a jmp whose slot could not be filled: its next #GP is the program's */
static bool manual_target_ok(uint64_t v)
{
    uint8_t b;
    return v >= 0x10000 && tt_peek_u8((const void *)(uintptr_t)v, &b);
}

/* the image of a hand-mapped builtin copy holding the table slot: a builtin's header page at most 4 MiB below it (a
 * base DLL's image is about 3 MiB) whose .data covers the slot, every page of the image readable. Null: none */
static uint8_t *manual_builtin_image(uintptr_t slot, size_t *size)
{
    const uintptr_t top = slot & ~(uintptr_t)0xFFF;
    for (uintptr_t p = top; p >= 0x10000 && top - p <= ((uintptr_t)4 << 20); p -= 0x1000) {
        uint8_t b0;
        if (!tt_peek_u8((const void *)p, &b0)) return nullptr;   /* the copy is contiguous: no header below a hole */
        const uint8_t *b = (const uint8_t *)p;
        const uint32_t nt_off = b0 != 'M' ? 0 : tt_builtin_image_nt_off(b, 0x1000);
        if (!nt_off) continue;
        const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(const void *)(b + nt_off);
        if (nt->FileHeader.Machine != PE_MACHINE || nt->OptionalHeader.Magic != PE_MAGIC) continue;
        size_t img = nt->OptionalHeader.SizeOfImage;
        if (img < 0x2000 || img > ((size_t)8 << 20) || slot - p > img - 8) continue;
        size_t sec_at = nt_off + 24 + nt->FileHeader.SizeOfOptionalHeader;
        if (sec_at + 40ull * nt->FileHeader.NumberOfSections > 0x1000) continue;
        const IMAGE_SECTION_HEADER *sec = (const IMAGE_SECTION_HEADER *)(const void *)(b + sec_at);
        bool in_data = false;
        for (int i = 0; i < nt->FileHeader.NumberOfSections && !in_data; i++)
            in_data = !memcmp(sec[i].Name, ".data", 6) && slot - p >= sec[i].VirtualAddress && slot - p + 8 <= (uint64_t)sec[i].VirtualAddress + sec[i].VirtualSize;
        if (!in_data) continue;
        bool readable = true;
        for (size_t at = 0x1000; at < img; at += 0x1000)   /* builtin_view_fill reads anywhere in [p, p + img) */
            if (!tt_peek_u8(b + at, &b0)) { readable = false; break; }
        if (!readable) continue;
        *size = img;
        return (uint8_t *)p;
    }
    return nullptr;
}
/* the function the slot gets: the slot's value when another thread filled it meanwhile, else what filling the copy's
 * table gives it. One thread fills at a time; null: none (not a builtin copy, an unknown name, unreadable) */
static void *manual_builtin_resolve(uintptr_t slot)
{
    static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
    void *fn = nullptr;
    tt_nosuspend_enter();   /* a suspended filler would stall every thread that faults on a copy */
    pthread_mutex_lock(&lock);
    int64_t v = 0;
    if (!tt_peek_i64((const void *)slot, &v)) {
        /* unmapped meanwhile: the jmp's #GP (or its access violation) is the program's */
    } else if ((uint64_t)v != TT_MANUAL_BUILTIN_SENTINEL) {
        fn = manual_target_ok((uint64_t)v) ? (void *)(uintptr_t)v : nullptr;
    } else {
        size_t size = 0;
        uint8_t *base = manual_builtin_image(slot, &size);
        int r = base ? builtin_view_fill(base, size, true, slot, &fn) : 0;
        if (fn && !manual_target_ok((uint64_t)(uintptr_t)fn)) fn = nullptr;
        TT_TRACE("loader: hand-mapped builtin at %p (fill %d): slot %p -> %p\n", (void *)base, r, (void *)slot, fn);
    }
    pthread_mutex_unlock(&lock);
    tt_nosuspend_leave();
    return fn;
}
/* tt_manual_builtin_tramp's call (normal thread context on the host syscall stack, SysV): the program's last error and
 * errno stay as they were, so the function the jmp reaches (kernel32!GetLastError too) sees the caller's state */
extern "C" void tt_fill_manual_builtin(manual_builtin_frame *f)
{
    int saved_errno = errno;
    DWORD saved_error = tt_get_last_error();
    if (void *fn = manual_builtin_resolve((uintptr_t)f->slot)) {
        f->rip = (uint64_t)(uintptr_t)fn;
        f->rflags = (f->rflags & 0x250ED5u) | 0x202u;   /* CF PF AF ZF SF DF OF RF AC ID, IF; no TF in host code */
    } else {
        manual_skip_rip = (uintptr_t)f->rip;   /* back to the jmp: its #GP goes to the program's handlers */
        f->rflags = (f->rflags & 0x250FD5u) | 0x202u;   /* preserve TF too for the program's SEH CONTEXT */
    }
    tt_set_last_error(saved_error);
    errno = saved_errno;
}
/* seh.cpp fault_handler, async-signal-safe (no locks, no allocation, no byte of the program's stack): a #GP (error code
 * 0) of a 64-bit program thread at pc. true: it was a hand-mapped builtin's jmp through a sentinel slot and
 * the thread now runs tt_manual_builtin_tramp on its syscall stack, or the slot was filled meanwhile and the jmp runs
 * again; false: a #GP for the program's handlers. */
extern "C" bool tt_manual_builtin_fault(void *ucv, uintptr_t pc)
{
    greg_t *g = ((ucontext_t *)ucv)->uc_mcontext.gregs;
    uintptr_t skip = manual_skip_rip;
    manual_skip_rip = 0;
    if (skip == pc) return false;
    uint32_t op32 = 0;
    int64_t v;
    uintptr_t slot = 0;
    bool r11 = false;   /* the jmp goes to r11, not through the slot */
    if (!tt_peek_u32((const void *)pc, &op32)) return false;
    if ((op32 & 0xFFFFu) == 0x25FFu) {
        uint32_t disp = 0;
        if (!tt_peek_u32((const void *)(pc + 2), &disp)) return false;
        slot = pc + 6 + (uintptr_t)(intptr_t)(int32_t)disp;
    } else if (op32 == 0x1A24FF43u) {
        /* shared <dll_dispatch>: jmp qword ptr [r10 + r11] */
        uint64_t off = (uint64_t)g[REG_R11];
        if (off >= 0x1000000u || (off & 7u)) return false;
        slot = (uintptr_t)g[REG_R10] + (uintptr_t)off;
    } else if ((op32 & 0xFFFFFFu) == 0x22FF41u) {
        /* kernel32 GetProcAddress dispatch: jmp qword ptr [r10] */
        slot = (uintptr_t)g[REG_R10];
    } else if ((op32 & 0xFFFFFFu) == 0xE3FF41u && (uint64_t)g[REG_R11] == TT_MANUAL_BUILTIN_SENTINEL) {
        /* an export thunk's jmp r11, behind its call of the image's dispatcher */
        uint8_t op, d[32];
        uint32_t rel = 0;
        int64_t at, w;
        if (!tt_peek_u8((const void *)(pc - 5), &op) || op != 0xE8 || !tt_peek_u32((const void *)(pc - 4), &rel)) return false;
        const uintptr_t disp = pc + (uintptr_t)(intptr_t)(int32_t)rel;
        for (size_t i = 0; i < sizeof d; i += 8) {
            if (!tt_peek_i64((const void *)(disp + i), &w)) return false;
            memcpy(d + i, &w, 8);
        }
        if (!tt::x64_thunk_slot(d, (int64_t)disp, (int64_t)pc, &at)) return false;
        slot = (uintptr_t)at;
        r11 = true;
    } else {
        return false;
    }
    if (!tt_peek_i64((const void *)slot, &v)) return false;
    static __thread uintptr_t again_pc;
    static __thread int again;
    if ((uint64_t)v != TT_MANUAL_BUILTIN_SENTINEL) {
        /* another thread filled the slot between this jmp's read and here (a jmp to a canonical address never takes a
         * #GP): run it again, a few times at most */
        if (!manual_target_ok((uint64_t)v)) return false;
        if (again_pc != pc) { again_pc = pc; again = 0; }
        if (r11) g[REG_R11] = (greg_t)v;
        return ++again <= 3;
    }
    again_pc = 0;
    uintptr_t sys_sp = tt_sys_stack_cur, guest_rsp = (uintptr_t)g[REG_RSP];
    if (!sys_sp) return false;   /* no syscall stack to fill on: the program's access violation, never its stack */
    if (guest_rsp >= tt_sys_stack_lo && guest_rsp <= tt_sys_stack_top) {   /* the program runs on it (a callback) */
        uintptr_t cand = (guest_rsp - 256u) & ~(uintptr_t)15u;
        if (cand < sys_sp) sys_sp = cand;
    }
    if (sys_sp < tt_sys_stack_lo || sys_sp - tt_sys_stack_lo < 0x10000) return false;   /* room for the fill */
    manual_builtin_frame *f = (manual_builtin_frame *)((sys_sp - sizeof(manual_builtin_frame)) & ~(uintptr_t)15u);
    uint16_t cs, ss;
    __asm__("movw %%cs, %0; movw %%ss, %1" : "=r"(cs), "=r"(ss));
    f->slot = slot;
    f->pad0 = 0;
    f->rip = pc;
    f->cs = cs;
    f->rflags = (uint64_t)g[REG_EFL];
    f->rsp = guest_rsp;
    f->ss = ss;
    f->pad1 = 0;
    g[REG_RSP] = (greg_t)(uintptr_t)f;
    g[REG_RIP] = (greg_t)(uintptr_t)tt_manual_builtin_tramp;
    g[REG_EFL] &= ~(greg_t)(0x100 | 0x400 | 0x40000);   /* the runtime's code: no single step, DF clear, no alignment check */
    tt_ucontext_force_cs64(ucv);
    return true;
}
#endif

/* upper's slot (export en) through dll_tail_thunk, from the runtime's host function behind it */
static void chain_slot(const char *upper, void **slot, const char *en, bool relay, uint32_t active)
{
    void *cur = __atomic_load_n(slot, __ATOMIC_ACQUIRE);
    const void *fn = slot_host_fn(cur, relay);
    if (void *to = dll_tail_thunk(upper, en, fn, relay, active); to && to != cur)
        __atomic_store_n(slot, to, __ATOMIC_RELEASE);
}
/* every export slot of upper's built table d (async-signal-safe without relay: chain_late) */
static void chain_table(lazy_dir &d, bool relay, uint32_t active)
{
    const builtin_layout &L = d.layout;
    const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)(d.base + L.dir_rva);
    const DWORD *funcs = (const DWORD *)(const void *)(d.base + ed->AddressOfFunctions);
    const DWORD *names = (const DWORD *)(const void *)(d.base + ed->AddressOfNames);
    const WORD *ords = (const WORD *)(const void *)(d.base + ed->AddressOfNameOrdinals);
    for (DWORD i = 0; i < ed->NumberOfNames; i++) {
        if (ords[i] >= ed->NumberOfFunctions) continue;
        DWORD f = funcs[ords[i]];
        if (f < L.thunk_rva || f >= L.thunk_end || (f - L.thunk_rva) % LAZY_THUNK) continue;
        size_t ti = (f - L.thunk_rva) / LAZY_THUNK;
        if (ti * sizeof(void *) + sizeof(void *) <= L.table_span)
            chain_slot(d.lname, (void **)(void *)(d.table + ti * sizeof(void *)), (const char *)(d.base + names[i]), relay, active);
    }
}
/* chain_on just gained todo: update kernel32's x64 GetProcAddress body (when ntdll/kernelbase) and every built upper
 * DLL whose trigger overlaps todo (one being built is waited for); unbuilt tables chain at build (emit_thunk/chain_late). */
static void chain_built(uint32_t todo, uint32_t active)
{
    /* test hook: a second writer meanwhile (it must wait for the chaining, not hook a slot not yet chained) */
    if ((todo & (CHAIN_NTDLL | CHAIN_KERNELBASE)) && getenv("TITANIA_TEST_HOOKS") && getenv("TITANIA_TEST_SLOW_K32_CHAIN"))
        usleep(300000);
    const bool relay = relay_enabled();
#ifdef __x86_64__
    if (todo & (CHAIN_NTDLL | CHAIN_KERNELBASE)) {
        if (uint8_t *ptrs = __atomic_load_n(&k32_body_ptrs, __ATOMIC_ACQUIRE))
            chain_slot("kernel32", (void **)(void *)ptrs, "GetProcAddress", relay, active);
    }
#endif
    for (int i = 0, ldc = __atomic_load_n(&lazy_dir_count, __ATOMIC_ACQUIRE); i < ldc; i++) {
        lazy_dir &d = lazy_dir_at(i);
        if (!dll_has_chain(d.lname, todo)) continue;
        int st = __atomic_load_n(&d.state, __ATOMIC_SEQ_CST);
        if (st == 1) { lazy_dir_ensure(d, relay); st = 2; }   /* its builder may have passed emit_thunk already */
        if (st == 2) chain_table(d, relay, active);
    }
}

/* A builtin module gets a small fake image (valid MZ/PE headers; the base DLLs an export
 * directory) so that HMODULE-based APIs and code that peeks at headers behave. GetProcAddress and imports are
 * served from the registry. */
static tt_module *builtin_module(const char *lname_noext, const char *stands_for = nullptr, bool dependency = true, const char *spelling = nullptr)
{
    if (!strcmp(lname_noext, "win32u")) {
        tt_win32u_init();
#ifdef __x86_64__
        extern void tt_win32u_register_sdt(void);
        tt_win32u_register_sdt();
#endif
    }
    if (!strcmp(lname_noext, "winsqlite3")) { extern void tt_winsqlite3_init(void); tt_winsqlite3_init(); }
    const bool cc6 = is_comctl32_v6_lname(lname_noext);
    const char *mod_stem = eat_dll_stem(lname_noext);
    char mod_name[tt::module_name_max];
    snprintf(mod_name, sizeof mod_name, "%s%s", mod_stem, lname_has_ext(mod_stem) ? "" : ".dll");
    tt_module *m = module_alloc(mod_name);
    m->builtin = true;
    m->builtin_group = builtin_group(mod_stem);
    lazy_dir *ld_slot = lazy_dir_reserve(lazy_dir_count);
    char *ld_lname = ld_slot ? strdup(lname_noext) : nullptr;
    if (!ld_slot || !ld_lname) __atomic_store_n(&lazy_dir_oom, true, __ATOMIC_RELEASE);
    bool dir_slot = (ld_slot != nullptr && ld_lname != nullptr);
    std::vector<uint8_t> rsrc;
    builtin_eat_plan kept = {};   /* only with L.dir */
    builtin_layout L = layout_with_rsrc(lname_noext, dir_slot, rsrc, &kept);
    bool dir = L.dir;
    m->size = L.size;
    const uint64_t preferred_base = TT_64 ? 0x180000000ull : 0x10000000ull;
    m->original_base = (uintptr_t)preferred_base;
    /* the header page (and the reservation for the directory): a module handle like any other (64 KiB boundary,
     * high, where Windows loads its system DLLs, with >= 64 MiB free above ntdll.dll and 1 MiB gaps between builtins
     * on x64 so hook engines searching for ±2 GB trampoline pages succeed immediately) and an image to VirtualQuery */
#ifndef __x86_64__
    { extern void *tt_vm_claim_core_builtin(const char *lname, size_t size, int prot);
      m->base = (uint8_t *)tt_vm_claim_core_builtin(lname_noext, m->size, dir ? PROT_NONE : PROT_READ | PROT_WRITE); }
#endif
    if (!m->base)
        m->base = (uint8_t *)tt_vm_map(NULL, m->size, dir ? PROT_NONE : PROT_READ | PROT_WRITE,
                                       TT_VM_TOP_DOWN | TT_VM_HEADROOM | TT_VM_BUILTIN_GAP);
    if (!m->base) { tt_log("out of address space for %s\n", m->name); abort(); }
#ifdef __x86_64__
    /* Reserve a 64 KiB trampoline window immediately below ntdll.dll and kernel32.dll inside BUILTIN_GAP
     * for EOS EAC processes so MAP_FIXED_NOREPLACE succeeds after tt_vm_release_eos_windows(). */
    if ((!strcmp(lname_noext, "ntdll") || !strcmp(lname_noext, "kernel32")) && (uintptr_t)m->base >= 0x10000u) {
        extern bool tt_anticheat_eos_process(void);
        if (tt_anticheat_eos_process()) {
            extern void tt_vm_reserve_eos_window(uintptr_t lo, size_t size);
            tt_vm_reserve_eos_window((uintptr_t)m->base - 0x10000u, 0x10000u);
        }
    }
#endif
    if (dir) tt_eos_mprotect(m->base, 0x1000, PROT_READ | PROT_WRITE);
    extern bool tt_anticheat_eos_game(void);
    const bool wine_sig = tt_anticheat_eos_game() && is_core_wine_dll(lname_noext);
    /* Wine leaves OptionalHeader.ImageBase == 0x180000000 untouched from disk for core DLLs (matching virtual.c). */
    builtin_headers(m->base, lname_noext, L, (TT_64 && wine_sig) ? preferred_base : (uintptr_t)m->base, wine_sig);
    if (dir) {
        if (!L.nt_body) m->entry = m->base + (L.thunk_end - LAZY_THUNK);
        else if (wine_sig) m->entry = m->base + (L.nt_body_rva + NT_BODY_DLLMAIN_OFF);
    }
    m->relocated = ((uintptr_t)m->base != m->original_base);
    /* image memory of the module, as every DLL on Windows: VirtualQuery says MEM_IMAGE with the module as
     * AllocationBase (review 88 M2: the directory and the thunks were private allocations of their own).
     * Tag builtin regions with flags=4 atomically on registration so UnmapViewOfFile/NtUnmapViewOfSection
     * can never unmap host-backed builtin synthetic DLLs. */
    extern void tt_memory_register_flags(void *base, size_t size, DWORD prot, DWORD type, void *alloc_base, uint8_t flags);
    tt_memory_register_flags(m->base, m->size, 0x02 /* PAGE_READONLY */, 0x1000000 /* MEM_IMAGE */, m->base, 4);
    uint32_t disk_sum = 0;
    if (L.rsrc_span) {
        uint8_t *rs = m->base + L.rsrc_rva;
        tt_eos_mprotect(rs, L.rsrc_span, PROT_READ | PROT_WRITE);
        memcpy(rs, rsrc.data(), rsrc.size());
        pe_sum_at(disk_sum, L.rsrc_rva, rsrc.data(), rsrc.size());
        tt_eos_mprotect(rs, L.rsrc_span, PROT_READ);
    }
    if (dir) {   /* .text [0x1000, L.text_end) is executable; .data [L.data_rva, end) is read/write on both x64 and i386 */
        tt_memory_register_flags(m->base + LAZY_TEXT_AT, L.text_end - LAZY_TEXT_AT, 0x20 /* PAGE_EXECUTE_READ */, 0x1000000, m->base, 4);
        if (L.data_rva) {
            const uint32_t data_span = L.table_rva + L.table_span - L.data_rva;
            tt_memory_register_flags(m->base + L.data_rva, data_span, 0x04 /* PAGE_READWRITE */, 0x1000000, m->base, 4);
        }
#ifdef __x86_64__
        if (L.stubs) {
            /* ntdll's (win32u's) system call stubs at the start of .text before the thunks (syscall.cpp):
             * built now, they are what Nt and Zw (win32u's Nt names) resolve to */
            int set = stub_set(lname_noext);
            size_t span = L.stubs_span;
            uint8_t *at = m->base + L.stubs_rva;
            tt_eos_mprotect(at, span, PROT_READ | PROT_WRITE);
            tt_syscall_write_stubs(set, at);
            pe_sum_at(disk_sum, L.stubs_rva, at, span);
            tt_eos_mprotect(at, span, PROT_READ | PROT_EXEC);
            if (set == TT_STUBS_WIN32U) __atomic_store_n(&tt_instr_w32_stub_base, at, __ATOMIC_RELEASE);
            __atomic_store_n(set == TT_STUBS_NTDLL ? &ntdll_stubs : &win32u_stubs, at, __ATOMIC_RELEASE);
            /* the APC and thread start dispatchers' NtContinue: through its stub from now on (instrcb.cpp) */
            if (set == TT_STUBS_NTDLL)
                if (int sn = tt_syscall_stub_index(TT_STUBS_NTDLL, "NtContinue"); sn >= 0)
                    __atomic_store_n(&tt_instr_continue, (void *)(at + 32u * (unsigned)sn), __ATOMIC_RELEASE);
        }
#endif
        if (L.raise) {
            /* RaiseException's exceptions come from inside kernelbase on Windows (ExceptionAddress and the context's
             * Rip/Eip), never from the caller: the .NET Framework's clr.dll re-raises a managed fault from its own code
             * and takes an exception at an address of its own for a fault of the runtime (fail fast). x86-64: a "ret"
             * stands for the inside of RaiseException, a frame without unwind data, a leaf, whose return address is
             * the caller's; continuing the exception returns to the caller. x86: "leave; ret 16" with the caller's
             * return address and its ebp pushed by an ebp frame as Windows': ebp stack walks see the caller (bug:
             * they skipped it). */
            uint8_t *at = m->base + L.raise_rva;
            tt_eos_mprotect(at, 0x1000, PROT_READ | PROT_WRITE);
#ifdef __x86_64__
            /* Resolve kernelbase's ntdll.dll IAT targets now (locks allowed; ntdll is loaded first) so
             * lazy_dir_build can snap the read-only .rdata IAT lock-free even inside a page-fault handler. */
            if (tt_module *nt = tt::with_module_by_name("ntdll", [](tt_module *nm) { return nm && nm->builtin ? nm : nullptr; })) {
                for (uint32_t i = 0; i < KB_NT_SLOTS; i++) {
                    if (void *fn = tt_get_proc_address(nt, kb_nt_imports[i], 0))
                        __atomic_store_n(&kb_iat_resolved[i], fn, __ATOMIC_RELEASE);
                }
            }
            uint8_t *data_pg = m->base + L.data_rva;
            tt_eos_mprotect(data_pg, 0x1000, PROT_READ | PROT_WRITE);
            raise_page_code(at, L.raise_rva, L.kb_imp_rva + KB_IMP_IAT_OFF, L.data_rva + KB_DATA_PTRS_OFF);
            pe_sum_at(disk_sum, L.data_rva + KB_DATA_PTRS_OFF, &TT_MANUAL_BUILTIN_SENTINEL, 8);
            void *fn_kbret = (void *)tt_kb_ntcall_ret;
            memcpy(data_pg + KB_DATA_PTRS_OFF, &fn_kbret, sizeof fn_kbret);
#else
            raise_page_code(at, L.raise_rva, 0u, 0u);
#endif
            pe_sum_at(disk_sum, L.raise_rva, at, 0x1000);
            tt_eos_mprotect(at, 0x1000, PROT_READ | PROT_EXEC);
#ifdef __x86_64__
            __atomic_store_n(&tt_raise_return_pc, (uintptr_t)at, __ATOMIC_RELEASE);
#else
            extern uintptr_t tt_raise_return_pc32;   /* src/seh32.cpp */
            __atomic_store_n(&tt_raise_return_pc32, (uintptr_t)at + 3, __ATOMIC_RELEASE);
#endif
            __atomic_store_n(&tt_kb_nt_call_pc, (void *)(at + KB_RAISE_NTCALL_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_kb_debugbreak_pc, (uintptr_t)(at + KB_RAISE_DBGBRK_OFF), __ATOMIC_RELEASE);
        }
        if (L.nt_body) {   /* ntdll's in-image entry thunks + .data exports (_fltused, LdrSystemDllInitBlock) */
            uint8_t *at = m->base + L.nt_body_rva;
            uint8_t *data_pg = m->base + L.data_rva;
            uint8_t *ptrs = data_pg + NT_DATA_PTRS_OFF;
            int32_t flt = 1;
            PS_SYSTEM_DLL_INIT_BLOCK init_blk;
            fill_ntdll_init_block(m->base, L.nt_body_rva, L.data_rva, &init_blk);
#ifdef __x86_64__
            void *fn_uts = (void *)(at + NT_BODY_ENTRY_OFF + 13), *fn_tpw = (void *)tt_tp_worker_main, *fn_tpwait = (void *)tt_tp_waiter_main;
            void *fn_rtldisp = (void *)tt_RtlDispatchException, *fn_kuad = (void *)tt_KiUserApcDispatcher, *fn_ldr = (void *)tt_LdrInitializeThunk;
            void *fn_gret = (void *)tt_guest_thread_return, *fn_btit = tt_k32_btit_thunk();
            void *fn_kucb = tt_builtin_lookup("ntdll", "KiUserCallbackDispatcher");
            tt_eos_mprotect(at, 0x1000, PROT_READ | PROT_WRITE);
            tt_eos_mprotect(data_pg, 0x1000, PROT_READ | PROT_WRITE);
            nt_body_code(at, L.nt_body_rva, L.data_rva + NT_DATA_PTRS_OFF, wine_sig);
            pe_sum_at(disk_sum, L.nt_body_rva, at, 0x1000);
            for (uint32_t off = 0; off <= 0x40; off += 8) pe_sum_at(disk_sum, L.data_rva + NT_DATA_PTRS_OFF + off, &TT_MANUAL_BUILTIN_SENTINEL, 8);
            pe_sum_at(disk_sum, L.data_rva + NT_DATA_FLTUSED_OFF, &flt, sizeof flt);
            const char *wv_disk = wine_sig ? "11.0" : "10.0";
            const char *wb_disk = wine_sig ? "wine-11.0" : "wine-10.0";
            pe_sum_at(disk_sum, L.data_rva + NT_DATA_WINE_VER_OFF, wv_disk, strlen(wv_disk) + 1u);
            pe_sum_at(disk_sum, L.data_rva + NT_DATA_WINE_BID_OFF, wb_disk, strlen(wb_disk) + 1u);
            uint32_t blk_sz = sizeof(PS_SYSTEM_DLL_INIT_BLOCK);
            pe_sum_at(disk_sum, L.data_rva + NT_DATA_INITBLK_OFF, &blk_sz, sizeof blk_sz);
            extern void *tt_unix_call_dispatcher_fn(void);
            extern void *tt_wine_syscall_dispatcher_fn(void);
            extern UINT64 tt_wine_ntdll_unixlib_handle(void);
            extern bool tt_anticheat_eos_process(void);
            void *fn_ucall = tt_unix_call_dispatcher_fn();
            void *fn_sc = tt_wine_syscall_dispatcher_fn();
            UINT64 uh = tt_wine_ntdll_unixlib_handle();
            const char *wv_live = tt_anticheat_eos_process() ? "11.0" : "10.0";
            const char *wb_live = tt_anticheat_eos_process() ? "wine-11.0" : "wine-10.0";
            memcpy(ptrs + 0x00, &fn_uts, sizeof fn_uts);
            memcpy(ptrs + 0x08, &fn_tpw, sizeof fn_tpw);
            memcpy(ptrs + 0x10, &fn_tpwait, sizeof fn_tpwait);
            memcpy(ptrs + 0x18, &fn_rtldisp, sizeof fn_rtldisp);
            memcpy(ptrs + 0x20, &fn_kuad, sizeof fn_kuad);
            memcpy(ptrs + 0x28, &fn_ldr, sizeof fn_ldr);
            memcpy(ptrs + 0x30, &fn_gret, sizeof fn_gret);
            memcpy(ptrs + 0x38, &fn_btit, sizeof fn_btit);
            memcpy(ptrs + 0x40, &fn_kucb, sizeof fn_kucb);
            void *fn_mvret = (void *)tt_eos_invoke_mapview_ret;
            memcpy(ptrs + 0x48, &fn_mvret, sizeof fn_mvret);
            memcpy(data_pg + NT_DATA_UNIXCALL_OFF, &fn_ucall, sizeof fn_ucall);
            memcpy(data_pg + NT_DATA_FLTUSED_OFF, &flt, sizeof flt);
            memcpy(data_pg + NT_DATA_SYSCALL_OFF, &fn_sc, sizeof fn_sc);
            memcpy(data_pg + NT_DATA_UNIXHANDLE_OFF, &uh, sizeof uh);
            memcpy(data_pg + NT_DATA_WINE_VER_OFF, wv_live, strlen(wv_live) + 1u);
            memcpy(data_pg + NT_DATA_WINE_BID_OFF, wb_live, strlen(wb_live) + 1u);
            memcpy(data_pg + NT_DATA_INITBLK_OFF, &init_blk, sizeof init_blk);
            tt_eos_mprotect(at, 0x1000, PROT_READ | PROT_EXEC);
            /* x86-64 .data stays PROT_READ | PROT_WRITE matching Characteristics 0xC0000040 & PAGE_READWRITE */
            __atomic_store_n(&tt_ntdll_fault_pc, (uintptr_t)(at + NT_BODY_RET_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_ntdll_userbp_pc, (uintptr_t)(at + NT_BODY_USERBP_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_ntdll_dbgbp_pc, (uintptr_t)(at + NT_BODY_DBGBP_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_instr_kued, (void *)(at + NT_BODY_KUED_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_instr_kuad, (void *)(at + NT_BODY_KUAD_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_instr_ldr, (void *)(at + NT_BODY_LDR_OFF), __ATOMIC_RELEASE);
#else
            extern void *tt_syscall_wow64_transition_raw(void);
            void *fn_uts = (void *)tt_RtlUserThreadStart, *fn_tpw = (void *)tt_tp_worker_main, *fn_tpwait = (void *)tt_tp_waiter_main;
            void *fn_kued = (void *)tt_KiUserExceptionDispatcher, *fn_w64_raw = tt_syscall_wow64_transition_raw();
            void *fn_w64 = (void *)(at + NT_BODY_WOW64_TRANS_OFF);
            mprotect(at, 0x1000, PROT_READ | PROT_WRITE);
            mprotect(data_pg, 0x1000, PROT_READ | PROT_WRITE);
            nt_body_code32(at, (uint32_t)preferred_base, L.data_rva + NT_DATA_PTRS_OFF, L.data_rva);
            pe_sum_at(disk_sum, L.nt_body_rva, at, 0x1000);
            nt_body_code32(at, (uint32_t)(uintptr_t)m->base, L.data_rva + NT_DATA_PTRS_OFF, L.data_rva);
            memcpy(ptrs + 0x00, &fn_uts, sizeof fn_uts);
            memcpy(ptrs + 0x04, &fn_tpw, sizeof fn_tpw);
            memcpy(ptrs + 0x08, &fn_tpwait, sizeof fn_tpwait);
            memcpy(ptrs + 0x0C, &fn_kued, sizeof fn_kued);
            memcpy(ptrs + 0x10, &fn_w64_raw, sizeof fn_w64_raw);
            void *const fn_rets[2] = { tt_thread_entry_ret, tt_main_entry_ret };
            memcpy(ptrs + 0x14, fn_rets, sizeof fn_rets);
            extern void *tt_unix_call_dispatcher_fn(void);
            extern void *tt_wine_syscall_dispatcher_fn(void);
            extern UINT64 tt_wine_ntdll_unixlib_handle(void);
            void *fn_ucall = tt_unix_call_dispatcher_fn();
            void *fn_sc = tt_wine_syscall_dispatcher_fn();
            UINT64 uh = tt_wine_ntdll_unixlib_handle();
            extern bool tt_anticheat_eos_process(void);
            const char *wv_live = tt_anticheat_eos_process() ? "11.0" : "10.0";
            const char *wb_live = tt_anticheat_eos_process() ? "wine-11.0" : "wine-10.0";
            memcpy(data_pg + NT_DATA_WOW64_OFF, &fn_w64, sizeof fn_w64);
            memcpy(data_pg + NT_DATA_UNIXCALL_OFF, &fn_ucall, sizeof fn_ucall);
            memcpy(data_pg + NT_DATA_FLTUSED_OFF, &flt, sizeof flt);
            memcpy(data_pg + NT_DATA_SYSCALL_OFF, &fn_sc, sizeof fn_sc);
            memcpy(data_pg + NT_DATA_UNIXHANDLE_OFF, &uh, sizeof uh);
            memcpy(data_pg + NT_DATA_WINE_VER_OFF, wv_live, strlen(wv_live) + 1u);
            memcpy(data_pg + NT_DATA_WINE_BID_OFF, wb_live, strlen(wb_live) + 1u);
            memcpy(data_pg + NT_DATA_INITBLK_OFF, &init_blk, sizeof init_blk);
            mprotect(at, 0x1000, PROT_READ | PROT_EXEC);
            __atomic_store_n(&tt_ntdll_wow64_tr, fn_w64, __ATOMIC_RELEASE);
            { extern void tt_process_update_wow64_transition(void *fn); tt_process_update_wow64_transition(fn_w64); }
            /* .data stays PROT_READ | PROT_WRITE matching Characteristics 0xC0000080 & PAGE_READWRITE */
            extern uintptr_t tt_ntdll_fault_pc32;   /* src/seh32.cpp */
            __atomic_store_n(&tt_ntdll_fault_pc32, (uintptr_t)(at + NT_BODY_RET_OFF + 3), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_ntdll_userbp_pc, (uintptr_t)(at + NT_BODY_USERBP_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_ntdll_dbgbp_pc, (uintptr_t)(at + NT_BODY_DBGBP_OFF), __ATOMIC_RELEASE);
            __atomic_store_n(&tt_instr_kued, (void *)(at + NT_BODY_KUED_OFF), __ATOMIC_RELEASE);
#endif
            if (!__atomic_load_n(&nt_body_base, __ATOMIC_ACQUIRE)) {
                relocate_ldr_globals_to_ntdll((ldr_global_mem *)(data_pg + NT_DATA_LDR_OFF));
                tt_fast_peb_lock_relocate(data_pg + NT_DATA_PEBLOCK_OFF);
            }
            __atomic_store_n(&tt_ntdll_call5_pc, (void *)(at + NT_BODY_CALL5_OFF), __ATOMIC_RELEASE);
#ifdef __x86_64__
            __atomic_store_n(&tt_ntdll_mapview_pc, (void *)(at + NT_BODY_MAPVIEW_OFF), __ATOMIC_RELEASE);
#endif
            __atomic_store_n(&nt_body_ptrs, ptrs, __ATOMIC_RELAXED);
            __atomic_store_n(&nt_body, at, __ATOMIC_RELEASE);
            __atomic_store_n(&nt_body_base, m->base, __ATOMIC_RELEASE);
        }
        if (L.u32_data) {   /* user32's in-image .data exports (gSharedInfo, gapfnScSendMessage) & PEB->KernelCallbackTable */
            uint8_t *kcb_code = m->base + L.u32_kcb_rva;
            tt_eos_mprotect(kcb_code, 0x1000, PROT_READ | PROT_WRITE);
            u32_kcb_code(kcb_code);
            pe_sum_at(disk_sum, L.u32_kcb_rva, kcb_code, 0x1000);
            tt_eos_mprotect(kcb_code, 0x1000, PROT_READ | PROT_EXEC);
            uint8_t *data_pg = m->base + L.data_rva;
            TT_USER32_SHAREDINFO si;
            fill_u32_sharedinfo(m->base, L.data_rva, &si);
            tt_eos_mprotect(data_pg, 0x1000, PROT_READ | PROT_WRITE);
#ifdef __x86_64__
            ULONG he_sz = 24u;
            pe_sum_at(disk_sum, L.data_rva + U32_DATA_SHAREDINFO_OFF + offsetof(TT_USER32_SHAREDINFO, HeEntrySize), &he_sz, sizeof he_sz);
#endif
            memcpy(data_pg + U32_DATA_SHAREDINFO_OFF, &si, sizeof si);
            uint32_t c_handles = 16u;
            memcpy(data_pg + U32_DATA_SERVERINFO_OFF + (TT_64 ? 8u : 4u), &c_handles, sizeof c_handles);
            void **kcb = (void **)(data_pg + U32_DATA_KCB_OFF);
            for (size_t i = 0; i < TT_U32_KCB_COUNT; i++) kcb[i] = kcb_code;
            __atomic_store_n(&tt_u32_kcb_table, kcb, __ATOMIC_RELEASE);
            if (tt_peb && !*(void **)(tt_peb + PEB_KernelCallbackTable))
                *(void **)(tt_peb + PEB_KernelCallbackTable) = kcb;
        }
#ifndef __x86_64__
        if (L.w32_data || L.u32_data) {
            extern void *tt_syscall_wow64_transition(void);
            uint8_t *ptrs = m->base + L.data_rva;
            void *fn_w64 = tt_syscall_wow64_transition();
            mprotect(ptrs, 0x1000, PROT_READ | PROT_WRITE);
            memcpy(ptrs + (L.u32_data ? (uint32_t)U32_DATA_WOW64_OFF : 0u), &fn_w64, sizeof fn_w64);
        }
#endif
        if (L.k32_imp_rva && !__atomic_load_n(&k32_ntclose_resolved, __ATOMIC_ACQUIRE)) {
            if (tt_module *nt = tt::with_module_by_name("ntdll", [](tt_module *nm) { return nm && nm->builtin ? nm : nullptr; }))
                if (void *fn = tt_get_proc_address(nt, "NtClose", 0))
                    __atomic_store_n(&k32_ntclose_resolved, fn, __ATOMIC_RELEASE);
        }
#ifdef __x86_64__
        if (L.body) {   /* kernel32's GetProcAddress (k32_body_code): built now, imports bind to it */
            uint8_t *at = m->base + L.body_rva;
            uint8_t *data_pg = m->base + L.data_rva;
            uint8_t *ptrs = data_pg + K32_DATA_PTRS_OFF;
            void *fn = relay_wrap(tt_builtin_lookup("kernel32", "GetProcAddress"), "kernel32.dll", "GetProcAddress", 0);
            if (!fn) fn = (void *)k32_body_missing;
            tt_eos_mprotect(at, 0x1000, PROT_READ | PROT_WRITE);
            tt_eos_mprotect(data_pg, 0x1000, PROT_READ | PROT_WRITE);
            k32_body_code(at, L.body_rva, L.data_rva + K32_DATA_PTRS_OFF);
            pe_sum_at(disk_sum, L.body_rva, at, 0x1000);
            for (uint32_t off = 0; off <= 8; off += 8) pe_sum_at(disk_sum, L.data_rva + K32_DATA_PTRS_OFF + off, &TT_MANUAL_BUILTIN_SENTINEL, 8);
            void *fn_gret = (void *)tt_guest_thread_return;
            memcpy(ptrs, &fn, sizeof fn);
            memcpy(ptrs + 8, &fn_gret, sizeof fn_gret);
            tt_eos_mprotect(at, 0x1000, PROT_READ | PROT_EXEC);
            /* x86-64 .data stays PROT_READ | PROT_WRITE matching Characteristics 0xC0000040 & PAGE_READWRITE */
            k32_body_base = m->base;
            __atomic_store_n(&k32_body_ptrs, ptrs, __ATOMIC_RELAXED);
            __atomic_store_n(&k32_body, at, __ATOMIC_RELEASE);
            if (uint8_t *np = __atomic_load_n(&nt_body_ptrs, __ATOMIC_ACQUIRE)) {
                void *fn_btit = (void *)(at + K32_BODY_BTIT_OFF);
                __atomic_store_n((void **)(np + 0x38), fn_btit, __ATOMIC_RELEASE);
            }
        }
#endif
        lazy_dir &d = *ld_slot;
        d.base = m->base;
        d.table = m->base + L.table_rva;
        d.layout = L;
        d.lname = ld_lname;
        /* Measure exact .pdata (x64) / .reloc (i386) size and fold the on-disk bytes of the lazy sections into
         * disk_sum so page 0 carries exact DataDirectory sizes and exact Windows PE CheckSum matching disk. */
        uint32_t pdata_bytes = 0, reloc_bytes = 0, eat_bytes = 0, lazy_sum = 0;
        extern bool tt_anticheat_eos_game(void);
        const bool wine_lower = tt_anticheat_eos_game() && (!strcmp(d.lname, "kernel32") || !strcmp(d.lname, "kernelbase"));
        const base_eat_dll *pre = (!wine_lower && (!dir_race[0] || strcmp(dir_race, d.lname))) ? base_eat_find(d.lname) : nullptr;
        const int sidx = (TT_64 && L.stubs) ? 1 : 0;
        if (pre && L.dir_rva == pre->dir_rva[sidx] && L.data_rva == pre->data_rva[sidx] && L.table_rva == pre->table_rva[sidx]) {
            if (TT_64) pdata_bytes = pre->pdata_or_reloc[sidx];
            else reloc_bytes = pre->pdata_or_reloc[sidx];
            eat_bytes = (uint32_t)(sizeof(IMAGE_EXPORT_DIRECTORY) + 4u * pre->num_funcs + 6u * pre->n_names + pre->strings);
            lazy_sum = pre->lazy_sum[sidx];
        } else {
            const bool keep = lazy_dir_plans_on && is_base_dll(d.lname);
            if (keep) collect_builtin_exports(d.lname, kept);
            if (__builtin_expect(dir_race[0], 0) && !strcmp(d.lname, dir_race)) dir_race_tid = (int)gettid();
            if (!lazy_dir_fill(d.lname, L, L.stubs, nullptr, nullptr, nullptr, &pdata_bytes, nullptr, false,
                               (uint32_t)preferred_base, nullptr, &reloc_bytes, /*sentinel_table=*/true, &lazy_sum,
                               kept.mem ? &kept : nullptr, /*skip_pre=*/false, wine_lower, &eat_bytes)) {
                pdata_bytes = 0; reloc_bytes = 0; eat_bytes = 0; lazy_sum = 0;
            }
            if (keep && kept.mem) {
                builtin_eat_plan *p = new (std::nothrow) builtin_eat_plan(kept);
                if (p) __atomic_store_n(&d.plan, p, __ATOMIC_RELEASE);
                else scratch_unmap(kept.mem, kept.scratch);
            } else if (kept.mem) scratch_unmap(kept.mem, kept.scratch);
        }
        if (eat_bytes) builtin_nt(m->base)->OptionalHeader.DataDirectory[DIR_EXPORT].Size = eat_bytes;
#ifdef __x86_64__
        (void)reloc_bytes;
        if (L.pdata_rva) {
            if (L.nt_body && relay_enabled() && pdata_bytes) pdata_bytes += 4u * (uint32_t)sizeof(RUNTIME_FUNCTION);
            patch_pdata_header(m->base, pdata_bytes);
            /* the module's record of its function table: seh.cpp's module_pdata falls back to it when a program
             * overwrote the header page (Topic 578), as Windows keeps unwinding through ntdll then */
            m->pdata = (RUNTIME_FUNCTION *)(m->base + L.pdata_rva);
            m->npdata = pdata_bytes / (DWORD)sizeof(RUNTIME_FUNCTION);
        }
#else
        (void)pdata_bytes;
        if (L.reloc_rva) patch_reloc_header(m->base, reloc_bytes);
#endif
        {
            IMAGE_NT_HEADERS_N *nt = builtin_nt(m->base);
            PE_ULONG_PTR saved_base = nt->OptionalHeader.ImageBase;
            nt->OptionalHeader.ImageBase = (PE_ULONG_PTR)preferred_base;
            nt->OptionalHeader.CheckSum = 0;
            pe_sum_at(disk_sum, 0, m->base, 0x1000);
            nt->OptionalHeader.ImageBase = saved_base;
        }
        disk_sum += lazy_sum;
        disk_sum = (disk_sum & 0xFFFFu) + (disk_sum >> 16);
        size_t fsize = TT_64 ? L.size : (L.data_rva ? L.data_rva : L.size);
        builtin_nt(m->base)->OptionalHeader.CheckSum = pe_checksum_finalize(disk_sum, fsize);
        /* test hook: this DLL is mapped, but its export directory is not known yet (what another process sees meanwhile) */
        static const char *const slow = getenv("TITANIA_TEST_HOOKS") ? getenv("TITANIA_TEST_SLOW_DLL") : nullptr;
        if (slow && !strcmp(slow, m->name)) usleep(600000);
        /* TITANIA_RELAY=1: built now, outside a fault handler and before the directory is published, so the thunks can
         * go through the relay (relay_wrap locks and allocates) and no fault handler builds it meanwhile (review 258 L4) */
        if (relay_enabled()) {
            lazy_dir_build(d, true);
            d.state = 2;
        } else {
            auto expand_unbuilt = [](uintptr_t lo, uintptr_t hi) {
                if (hi <= lo) return;
                uintptr_t clo = __atomic_load_n(&lazy_unbuilt_lo, __ATOMIC_ACQUIRE);
                while (lo < clo && !__atomic_compare_exchange_n(&lazy_unbuilt_lo, &clo, lo, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
                uintptr_t chi = __atomic_load_n(&lazy_unbuilt_hi, __ATOMIC_ACQUIRE);
                while (hi > chi && !__atomic_compare_exchange_n(&lazy_unbuilt_hi, &chi, hi, true, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {}
            };
            expand_unbuilt((uintptr_t)d.base + L.thunk_rva, (uintptr_t)d.base + L.thunk_end);
            expand_unbuilt((uintptr_t)d.base + L.dir_rva, (uintptr_t)d.base + L.dir_end);
            if (L.pdata_span && L.pdata_rva) expand_unbuilt((uintptr_t)d.base + L.pdata_rva, (uintptr_t)d.base + L.pdata_rva + L.pdata_span);
            expand_unbuilt((uintptr_t)d.table, (uintptr_t)d.table + L.table_span);
            if (L.reloc_span && L.reloc_rva) expand_unbuilt((uintptr_t)d.base + L.reloc_rva, (uintptr_t)d.base + L.reloc_rva + L.reloc_span);
            __atomic_add_fetch(&lazy_unbuilt_count, 1, __ATOMIC_RELEASE);
        }
        lazy_dir_base_register(d.base, lazy_dir_count);
        __atomic_store_n(&lazy_dir_count, lazy_dir_count + 1, __ATOMIC_RELEASE);
        for (size_t i = 0; i < sizeof chain_lowers / sizeof chain_lowers[0]; i++) {
            if (!strcmp(lname_noext, chain_lowers[i].dll)) {
                chain_lower_ranges[i].hi = (uintptr_t)m->base + L.size;
                __atomic_store_n(&chain_lower_ranges[i].lo, (uintptr_t)m->base, __ATOMIC_RELEASE);
                break;
            }
        }
        if (relay_enabled()) chain_late(d);
    } else {
        free(ld_lname);
        {
            IMAGE_NT_HEADERS_N *nt = builtin_nt(m->base);
            PE_ULONG_PTR saved_base = nt->OptionalHeader.ImageBase;
            nt->OptionalHeader.ImageBase = (PE_ULONG_PTR)preferred_base;
            nt->OptionalHeader.CheckSum = 0;
            pe_sum_at(disk_sum, 0, m->base, 0x1000);
            nt->OptionalHeader.ImageBase = saved_base;
        }
        builtin_nt(m->base)->OptionalHeader.CheckSum = pe_checksum_finalize(disk_sum, L.size);
    }
    tt_eos_mprotect(m->base, 0x1000, PROT_READ);
#ifdef __x86_64__
    /* File-back core base DLLs before module_link() publishes them in PEB->Ldr so early-injected native threads
     * see file-backed images immediately and later file-backing never clobbers early inline hooks.
     * EOS EAC games defer this to tt_anticheat_name_process() on TID==PID after PRCTL #3 (matching Wine/Proton). */
    extern bool tt_anticheat_eos_game(void);
    if (dir && !tt_anticheat_eos_game() &&
        (!strcmp(lname_noext, "ntdll") || !strcmp(lname_noext, "kernelbase") || !strcmp(lname_noext, "kernel32")))
        file_back_one_dll(lazy_dir_at(lazy_dir_count - 1), m->name, m->size, /*published=*/false);
#endif
    char wp[MAX_PATH];
    /* Win11 26100 reports C:\windows\system32\... for system DLLs even in WoW64 processes (kernel32:module/loader/toolhelp). */
    extern bool tt_builtin_in_wbem(const char *lname);   /* builtin_programs.cpp: WMI's in system32\wbem, as on Windows */
    /* upper case on Windows (GetModuleBaseName, the PEB's loader list); Wine/Proton keeps lowercase on EOS */
    if (!spelling) {
        extern bool tt_anticheat_eos_game(void);
        if (tt_anticheat_eos_game()) spelling = m->name;
        else spelling = !strcmp(m->name, "kernel32.dll") ? "KERNEL32.DLL" : !strcmp(m->name, "kernelbase.dll") ? "KERNELBASE.dll" : m->name;
    }
    if (cc6) comctl32_v6_win_path(wp, sizeof wp);
    else snprintf(wp, sizeof wp, "C:\\windows\\system32\\%s%s",
                  tt_builtin_in_wbem(mod_stem) ? "wbem\\" : "", spelling);
    char *sf = stands_for ? tt_unix_to_win(stands_for) : nullptr;   /* the game's file it replaces: GetModuleFileName names that */
    m->win_path = tt_ldr_dup_win_path(sf ? sf : wp);
    free(sf);
    m->tls_index = -1;
    m->refcount = 1;
    m->initialized = true;
    module_link(m, cc6, dependency);
    if (cc6) __atomic_store_n(&comctl32_v6_mod, m, __ATOMIC_RELEASE);
    else if (!strcmp(lname_noext, "comctl32")) __atomic_store_n(&comctl32_v5_mod, m, __ATOMIC_RELEASE);
    /* initialised as it is loaded: on the initialisation order list now, KERNELBASE before kernel32 as on Windows
     * (ntdll, KERNELBASE, KERNEL32, ...; walkers of the list index it). Bug: builtins were never on it. */
    if (m->ldr) {
        LIST_ENTRY *at = &ldr_data->InInitializationOrderModuleList;
        if (!strcmp(m->name, "kernelbase.dll"))
            TT_FOR_EACH_MODULE(k) if (k->builtin && k->ldr && !strcmp(k->name, "kernel32.dll")) { at = &k->ldr->InInitializationOrderLinks; break; }
        list_append(at, &m->ldr->InInitializationOrderLinks);   /* before 'at' */
    }
    return m;
}
static void builtin_load_deps(tt_module *m, const char *lname);
static void builtin_richedit_attach(const char *lname)
{
    if (!strcmp(lname, "riched20") || !strcmp(lname, "riched32") || !strcmp(lname, "msftedit")) {
        extern void tt_richedit_attach(const char *lname);
        tt_richedit_attach(lname);
    }
}
tt::FiberVal<int> tt_loader::tl_loader_callout_depth;
void tt_loader::loader_callout_dec_undo(void *p) { if (p) tl_loader_callout_depth.dec(); }
WINAPI __attribute__((no_stack_protector)) bool tt_loader_in_callout(void)
{
    tt_undo_left();
    return tt_loader::tl_loader_callout_depth.get() > 0;
}

/* one reference more to a builtin; from 0 it is loaded anew */
static void builtin_ref(tt_module *m, bool dependency)
{
    const bool again = m->refcount <= 0;   /* (from 0 only under the lock) */
    if (!again) {
        module_ref(m);
        ldr_sync_refs(m);
        return;
    }
    uintptr_t ru_id = tt_loader_refs_unsettled_inc();
    module_ref(m);
    ldr_sync_refs(m);
    /* released by its last user before: a new load, with its own reason (LoadTime: builtin_listed) */
    if (m->ldr) m->ldr->LoadReason = (ULONG)(dependency ? LoadReasonStaticDependency : LoadReasonDynamicLoad);
    builtin_listed(m, true);
    notify_dll(m, 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */);
    char lname[64];
    base_name_lower(m->name, lname, sizeof lname, true);
    if (m != __atomic_load_n(&comctl32_v6_mod, __ATOMIC_ACQUIRE)) builtin_load_deps(m, lname);
    builtin_richedit_attach(lname);
    tt_loader_refs_unsettled_dec(ru_id);
}
/* The DLLs that Windows loads with the builtin m (builtin_deps), in that order; m holds one reference to each until its own
 * last one goes (builtin_release_deps). A module the program has under such a name serves, as for an import. Loader lock
 * held, in refs_unsettled. */
static void builtin_load_deps(tt_module *m, const char *lname)
{
    const char *const *names = builtin_deps(lname);
    if (!names || m->nimport_deps) return;
    int n = 0;
    while (names[n]) n++;
    tt_module **deps = (tt_module **)calloc((size_t)n, sizeof *deps);
    if (!deps) return;
    std::vector<tt_module *> made;
    bool came = false;   /* one was made, or loaded again from 0 */
    for (int i = 0; i < n; i++) {
        char dl[64];
        base_name_lower(names[i], dl, sizeof dl, true);
        tt_module *t = find_live_mod_fast(names[i]);
        if (!t || module_dying(t)) t = builtin_by_lname(dl);
        came |= !t || t->refcount <= 0;
        if (t && t->builtin) builtin_ref(t, true);
        else if (t) { module_ref(t); ldr_sync_refs(t); }
        else {
            t = builtin_module(dl, nullptr, true, names[i]);
            notify_dll(t, 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */);
            made.push_back(t);
        }
        deps[i] = t;
    }
    m->import_deps = deps;
    m->nimport_deps = n;
    for (tt_module *t : made) {
        char dl[64];
        base_name_lower(t->name, dl, sizeof dl, true);
        builtin_load_deps(t, dl);
        builtin_richedit_attach(dl);
    }
    if (!strcmp(lname, "shell32")) {   /* its import of user32.dll!WaitForInputIdle: sh_import_dir_fill may run in a fault handler */
        if (tt_module *u32 = builtin_by_lname("user32"))
            if (void *fn = tt_get_proc_address(u32, "WaitForInputIdle", 0)) __atomic_store_n(&sh_wfii_resolved, fn, __ATOMIC_RELEASE);
    }
    if (!came || !m->ldr) return;
    list_unlink(&m->ldr->InInitializationOrderLinks);   /* what a DLL needs is initialised before it */
    list_append(&ldr_data->InInitializationOrderModuleList, &m->ldr->InInitializationOrderLinks);
}

/* ------------------------------------------------------------------ file search */

bool tt_resolve_comp_in_dir(const char *dir_path, const char *comp, size_t cl, char out[NAME_MAX + 1]);   /* process_env.cpp */
/* the file name (or sub\\name) in dir, spelt as it is on disk. The list of a folder is read once and again when the folder has changed; what it
 * does not have is asked for by its exact name too: some file systems do not tell of a change */
static bool file_exists_ci_str(const char *dir, const char *name, std::string &out)
{
    if (!*dir) return false;
    std::string cur(dir);
    struct stat st;
    for (const char *p = name; *p;) {
        const size_t len = strcspn(p, "\\/");
        const std::string seg(p, len);
        p += len;
        if (*p) p++;
        if (seg.empty() || seg == ".") continue;
        char real[NAME_MAX + 1];
        const bool listed = seg != ".." && tt_resolve_comp_in_dir(cur.c_str(), seg.c_str(), len, real);
        cur += '/'; cur += listed ? real : seg.c_str();
        if (!listed && lstat(cur.c_str(), &st)) return false;
    }
    if (strpbrk(name, "\\/") && !(stat(cur.c_str(), &st) == 0 && S_ISREG(st.st_mode) && access(cur.c_str(), R_OK) == 0))
        return false;
    out = std::move(cur);
    return true;
}
static bool file_exists_ci(const char *dir, const char *name, char *out, size_t outsz)
{
    std::string cur;
    if (!file_exists_ci_str(dir, name, cur) || cur.size() >= outsz) return false;
    memcpy(out, cur.c_str(), cur.size() + 1);
    return true;
}

/* AddDllDirectory's and SetDllDirectory's directories (host paths, loader lock): searched right after the application
 * directory (search_dll), AddDllDirectory's newest first, then SetDllDirectory's (Windows; Wine's module tests) */
struct user_dll_dir { user_dll_dir *older; std::string path; };   /* its address is the program's cookie */
static user_dll_dir *user_dll_dirs;                               /* the newest */
static char *set_dll_dir;
DWORD tt_default_dll_dirs(void);   /* kernel32_ext.cpp: SetDefaultDllDirectories' flags */
void tt_dll_dir_set(const char *unix_dir)   /* NULL: none */
{
    char *d = unix_dir ? strdup(unix_dir) : nullptr;
    tt::LoaderScopedLock l;
    free(set_dll_dir);
    set_dll_dir = d;
}
void *tt_dll_dir_add(const char *unix_dir)
{
    if (!unix_dir) return NULL;
    tt::LoaderScopedLock l;
    user_dll_dir *d = new (std::nothrow) user_dll_dir{ user_dll_dirs, unix_dir };
    if (!d) return NULL;
    return user_dll_dirs = d;
}
bool tt_dll_dir_remove(void *cookie)
{
    tt::LoaderScopedLock l;
    for (user_dll_dir **p = &user_dll_dirs; *p; p = &(*p)->older)
        if (*p == cookie) {
            user_dll_dir *d = *p;
            *p = d->older;
            delete d;
            return true;
        }
    return false;
}
std::vector<std::string> tt_dll_dirs_copy(void)
{
    tt::LoaderScopedLock l;
    std::vector<std::string> out;
    for (const user_dll_dir *d = user_dll_dirs; d; d = d->older) {
        std::string s;
        if (d->path.size() && !tt::try_str_reserve(s, d->path.size())) break;
        s.assign(d->path);
        if (!tt::try_vec_grow(out, out.size() + 1u)) break;
        out.push_back(std::move(s));
    }
    return out;
}
bool tt_set_dll_dir_copy(std::string &out)
{
    out.clear();
    tt::LoaderScopedLock l;
    if (!set_dll_dir) return false;
    size_t len = strlen(set_dll_dir);
    if (len && tt::try_str_reserve(out, len)) out.assign(set_dll_dir, len);
    return true;
}

/* Fallback for system DLLs Titania does not provide: Wine's PE builds of DLLs that work without
 * Wine's Unix side (pure Windows code on top of APIs Titania implements). Directories: the
 * colon-separated TITANIA_WINE_DLLS, else Titania's own lsteamclient and an installed Proton's (tt_proton_wine_dirs),
 * else a system Wine (/usr/lib/wine/<arch>-windows, lib64, /opt/wine*). Only the listed DLLs are taken from there. */
int tt_proton_search(const char *fname, char *out, size_t n);
std::vector<std::string> tt_proton_wine_dirs(void);
static bool wine_dll_allowed(const char *fname)
{
    static const char *const ok[] = {
        "gdiplus.dll", "lsteamclient.dll",   /* mfplat, mfreadwrite, rtworkq and mlang are builtin */
        "libvkd3d-1.dll", "libvkd3d-shader-1.dll", "libvkd3d-utils-1.dll", NULL };
    /* OS components only. Never wined3d or what imports it (Wine's d3dcompiler_47, d3d8/9, dxgi, ddraw): Titania's
     * d3dcompiler (vkd3d-shader), DXVK, VKD3D-Proton and d7vk serve those. Never what a Microsoft redistributable
     * has (d3dx9_*, d3dx10_*, d3dx11_*, xactengine*: the DirectX runtime, src/redist.cpp installs Microsoft's) */
    char l[128]; size_t i = 0;
    for (; fname[i] && i < sizeof l - 1; i++) l[i] = (char)tt_ascii_tolower((unsigned char)fname[i]);
    l[i] = 0;
    /* gdiplus: the builtin (src/gdiplus*.cpp, every Windows 10 export) by default; TITANIA_GDIPLUS=proton prefers
     * Wine's/Proton's PE build where one is found (=builtin, the default, never takes it) */
    if (!strcmp(l, "gdiplus.dll")) {
        const char *g = getenv("TITANIA_GDIPLUS");
        if (g && !strcasecmp(g, "proton")) return true;
        static bool warned;   /* a typo silently meaning the default would hide why =proton did not apply */
        if (g && *g && strcasecmp(g, "builtin") && !__atomic_exchange_n(&warned, true, __ATOMIC_RELAXED))
            tt_log("TITANIA_GDIPLUS=%s: unknown value (builtin or proton), using builtin\n", g);
        return false;
    }
    for (int k = 0; ok[k]; k++) if (!strcmp(l, ok[k])) return true;
    return false;
}
static bool search_wine_dll(const char *fname, char *out, size_t outsz)
{
    if (!wine_dll_allowed(fname)) return false;
    const char *arch = TT_64 ? "x86_64-windows" : "i386-windows";
    const char *env = getenv("TITANIA_WINE_DLLS");
    if (env && *env) {
        if (char *copy = strdup(env)) {
            char *save = NULL;
            for (char *d = strtok_r(copy, ":", &save); d; d = strtok_r(NULL, ":", &save))
                if (file_exists_ci(d, fname, out, outsz)) { free(copy); TT_TRACE("using Wine's %s\n", out); return true; }
            free(copy);
        }
        return false;
    }
    for (const std::string &d : tt_proton_wine_dirs())   /* Titania's own lsteamclient, then an installed Proton's Wine */
        if (file_exists_ci(d.c_str(), fname, out, outsz)) {
            /* lsteamclient only with its own Linux half beside it: else unixlib.cpp would pair it with another build's
             * (a WoW64-only Proton has no i386-unix one); the next directory serves it */
            std::string so = d.substr(0, d.rfind("-windows")) + "-unix/lsteamclient.so";
            if (!strcasecmp(fname, "lsteamclient.dll") && access(so.c_str(), F_OK)) { TT_TRACE("skipping %s: no %s\n", out, so.c_str()); continue; }
            TT_TRACE("using Proton's or Titania's %s\n", out);
            return true;
        }
    const char *roots[] = { "/usr/lib/wine", "/usr/lib64/wine", "/usr/local/lib/wine", "/opt/wine-staging/lib/wine",
                            "/opt/wine-stable/lib/wine", "/opt/wine-devel/lib/wine", NULL };
    for (int i = 0; roots[i]; i++) {
        char d[512]; snprintf(d, sizeof d, "%s/%s", roots[i], arch);
        if (file_exists_ci(d, fname, out, outsz)) { TT_TRACE("using Wine's %s\n", out); return true; }
    }
    return false;
}
/* a DLL the search found, unless it is one of Wine's own builtin files (a Wine-made prefix's system directories, and
 * C:\windows\system32 in PATH) that Titania does not take from Wine (wine_dll_allowed): those are no native DLLs,
 * Titania's builtins or the redistributable (src/redist.cpp) serve them, and the search takes one only when nothing
 * else has it (wine_fallback_ok). Bug: Wine's syswow64\d3dx9_43.dll or msvcp140.dll would have shadowed Microsoft's
 * and Titania's (audit 6.6). */
static bool native_hit(const char *fname, const char *path)
{
    if (!tt_wine_builtin_file(path) || wine_dll_allowed(fname)) return true;
    TT_TRACE("skipping Wine's builtin %s\n", path);
    return false;
}
static void file_scan(const char *path, std::vector<std::string> &imports, std::string &manifest);
extern bool tt_redist_automatic(void);            /* src/redist.cpp */
extern int tt_redist_is_trigger(const char *lname);
/* a skipped Wine builtin file (native_hit) the search takes when nothing else has that name: Wine's PE builds of what
 * Titania has no builtin for (xaudio2_*, msxml*, jscript ...) run on Titania's APIs, as they did before the skip
 * (review 220 M1). Not what a Microsoft redistributable installs while it can (msvcp*, d3dx*, xactengine*: the
 * redist's trigger, src/redist.cpp), and never wined3d or what imports it (DXVK, VKD3D-Proton and d7vk serve those) */
/* Full WINEDLLOVERRIDES / TITANIA_DLLOVERRIDES parser (n,b / b,n / n / b / d, prefix *, .dll optional).
 * TITANIA_DLLOVERRIDES overrides WINEDLLOVERRIDES when both specify the same DLL. */
enum DllOverride : uint8_t {
    OVR_NONE = 0,
    OVR_NATIVE_ONLY,     /* n / native */
    OVR_BUILTIN_ONLY,    /* b / builtin */
    OVR_NATIVE_BUILTIN,  /* n,b / native,builtin */
    OVR_BUILTIN_NATIVE,  /* b,n / builtin,native */
    OVR_DISABLED,        /* d / disabled / empty */
};
struct DllOvrRule {
    std::string pattern;   /* lowercase pattern (without trailing '*' for spec==2; empty for spec==1) */
    DllOverride mode;
    uint8_t spec;          /* 1 = "*", 2 = "prefix*", 3 = exact */
};
static void collect_dll_override_rules(const char *env, std::vector<DllOvrRule> &out)
{
    if (!env || !*env) return;
    for (const char *g = env; *g;) {
        const char *ge = strchr(g, ';'); if (!ge) ge = g + strlen(g);
        const char *eq = (const char *)memchr(g, '=', (size_t)(ge - g));
        if (eq) {
            const char *vs = eq + 1, *ve = ge;
            while (vs < ve && (*vs == ' ' || *vs == '\t')) vs++;
            while (ve > vs && (ve[-1] == ' ' || ve[-1] == '\t')) ve--;
            DllOverride parsed = OVR_NONE;
            auto ovr_tok = [](const char *s, const char *e) -> char {
                while (s < e && (*s == ' ' || *s == '\t')) s++;
                while (e > s && (e[-1] == ' ' || e[-1] == '\t')) e--;
                size_t n = (size_t)(e - s);
                if (n == 1) {
                    char c = (char)tt_ascii_tolower((unsigned char)s[0]);
                    return (c == 'n' || c == 'b' || c == 'd') ? c : 0;
                }
                if (n == 6 && !strncasecmp(s, "native", 6)) return 'n';
                if (n == 7 && !strncasecmp(s, "builtin", 7)) return 'b';
                if (n == 8 && !strncasecmp(s, "disabled", 8)) return 'd';
                return 0;
            };
            if (vs == ve) {
                parsed = OVR_DISABLED;
            } else {
                const char *comma = (const char *)memchr(vs, ',', (size_t)(ve - vs));
                char c1 = ovr_tok(vs, comma ? comma : ve);
                if (!comma) {
                    if (c1 == 'd') parsed = OVR_DISABLED;
                    else if (c1 == 'n') parsed = OVR_NATIVE_ONLY;
                    else if (c1 == 'b') parsed = OVR_BUILTIN_ONLY;
                } else if (!memchr(comma + 1, ',', (size_t)(ve - (comma + 1)))) {
                    char c2 = ovr_tok(comma + 1, ve);
                    if (c1 == 'n' && c2 == 'b') parsed = OVR_NATIVE_BUILTIN;
                    else if (c1 == 'b' && c2 == 'n') parsed = OVR_BUILTIN_NATIVE;
                }
            }
            if (parsed != OVR_NONE) {
                for (const char *n = g; n < eq;) {
                    const char *ne = (const char *)memchr(n, ',', (size_t)(eq - n)); if (!ne) ne = eq;
                    const char *ns = n, *ne_trim = ne;
                    while (ns < ne_trim && (*ns == ' ' || *ns == '\t')) ns++;
                    while (ne_trim > ns && (ne_trim[-1] == ' ' || ne_trim[-1] == '\t')) ne_trim--;
                    size_t l = (size_t)(ne_trim - ns);
                    /* Wine/Proton canonical leading '*' (e.g. "*version=n,b"); standalone "*" is catch-all. */
                    if (l > 1 && ns[0] == '*') { ns++; l--; }
                    if (l > 4 && !strncasecmp(ns + l - 4, ".dll", 4)) l -= 4;
                    bool star = l && ns[l - 1] == '*';
                    DllOvrRule rule{};
                    rule.mode = parsed;
                    if (star) {
                        if (l == 1) {
                            rule.spec = 1;
                        } else {
                            rule.spec = 2;
                            rule.pattern.assign(ns, l - 1);
                            for (char &ch : rule.pattern) ch = (char)tt_ascii_tolower((unsigned char)ch);
                        }
                    } else if (l) {
                        rule.spec = 3;
                        rule.pattern.assign(ns, l);
                        for (char &ch : rule.pattern) ch = (char)tt_ascii_tolower((unsigned char)ch);
                    }
                    if (rule.spec) out.push_back(std::move(rule));
                    n = ne + 1;
                }
            }
        }
        g = *ge ? ge + 1 : ge;
    }
}
static DllOverride eval_dll_override_rules(const std::vector<DllOvrRule> &rules, const char *lname)
{
    if (rules.empty()) return OVR_NONE;
    DllOverride mode = OVR_NONE;
    uint8_t best_spec = 0;
    size_t llen = strlen(lname);
    for (const DllOvrRule &r : rules) {
        if (r.spec < best_spec) continue;
        bool hit = (r.spec == 1) ||
                   (r.spec == 2 && llen >= r.pattern.size() && !strncasecmp(lname, r.pattern.data(), r.pattern.size())) ||
                   (r.spec == 3 && llen == r.pattern.size() && !strncasecmp(lname, r.pattern.data(), llen));
        if (hit) { mode = r.mode; best_spec = r.spec; }
    }
    return mode;
}
extern uint64_t tt_env_generation(void);   /* process_env.cpp */
struct DllOvrKey {
    uint64_t gen;
    void *peb, *pp, *env;
    uintptr_t env_sz, env_ver;
    bool operator==(const DllOvrKey &o) const
    {
        return gen == o.gen && peb == o.peb && pp == o.pp && env == o.env && env_sz == o.env_sz && env_ver == o.env_ver;
    }
};
static DllOvrKey dll_ovr_env_key(void)
{
    uint8_t *peb = tt_thread_has_teb() ? *(uint8_t *volatile *)(tt_teb() + TEB_Peb) : tt_peb;
    DllOvrKey k{ tt_env_generation(), peb, nullptr, nullptr, 0, 0 };
    if (peb && tt_peek_ptr(peb + PEB_ProcessParameters, &k.pp) && k.pp) {
        auto *pp = (RTL_USER_PROCESS_PARAMETERS *)k.pp;
        void *sz = nullptr, *ver = nullptr;
        tt_peek_ptr(&pp->Environment, &k.env);
        if (tt_peek_ptr(&pp->EnvironmentSize, &sz)) k.env_sz = (uintptr_t)sz;
        if (tt_peek_ptr(&pp->EnvironmentVersion, &ver)) k.env_ver = (uintptr_t)ver;
    }
    return k;
}
struct DllOvrHostEnv { const char *wine; const char *tt; };
static DllOvrHostEnv g_dll_ovr_host = { nullptr, nullptr };
static uint8_t g_dll_ovr_host_ready = 0;
static pthread_once_t g_dll_ovr_host_once = PTHREAD_ONCE_INIT;
static __attribute__((noinline, cold)) void dll_ovr_host_init_slow(void)
{
    pthread_once(&g_dll_ovr_host_once, [] {
        const char *ew = getenv("WINEDLLOVERRIDES");
        const char *et = getenv("TITANIA_DLLOVERRIDES");
        const char *dw = (ew && *ew) ? strdup(ew) : nullptr;
        const char *dt = (et && *et) ? strdup(et) : nullptr;
        g_dll_ovr_host.wine = dw ? dw : "";
        g_dll_ovr_host.tt = dt ? dt : "";
        __atomic_store_n(&g_dll_ovr_host_ready, (uint8_t)1, __ATOMIC_RELEASE);
    });
}
static DllOverride dll_override_mode(const char *lname)
{
    /* H8HP-7: cache parsed override rules keyed by guest env generation + live PEB environment state. */
    static pthread_mutex_t ovr_lock = PTHREAD_MUTEX_INITIALIZER;
    static bool ovr_valid = false;
    static DllOvrKey ovr_key{};
    static std::vector<DllOvrRule> *ovr_rules = nullptr;

    DllOvrKey k = dll_ovr_env_key();
    {
        tt::SysvScopedLock l(ovr_lock);
        if (ovr_valid && ovr_rules && ovr_key == k) return eval_dll_override_rules(*ovr_rules, lname);
    }

    if (__builtin_expect(!__atomic_load_n(&g_dll_ovr_host_ready, __ATOMIC_ACQUIRE), 0))
        dll_ovr_host_init_slow();
    std::vector<DllOvrRule> rules;
    collect_dll_override_rules(g_dll_ovr_host.wine, rules);
    if (k.peb) {
        if (char *peb_w = tt_env_get("WINEDLLOVERRIDES")) {
            collect_dll_override_rules(peb_w, rules);
            free(peb_w);
        }
    }
    collect_dll_override_rules(g_dll_ovr_host.tt, rules);
    if (k.peb) {
        if (char *peb_t = tt_env_get("TITANIA_DLLOVERRIDES")) {
            collect_dll_override_rules(peb_t, rules);
            free(peb_t);
        }
    }
    DllOverride res = eval_dll_override_rules(rules, lname);
    if (dll_ovr_env_key() == k) {
        tt::SysvScopedLock l(ovr_lock);
        if (!ovr_rules) ovr_rules = new (std::nothrow) std::vector<DllOvrRule>();
        if (ovr_rules) {
            ovr_key = k;
            *ovr_rules = std::move(rules);
            ovr_valid = true;
        }
    }
    return res;
}

bool tt_d3d_native_override_is_native_only(const char *lname)
{
    DllOverride ovr = dll_override_mode(lname);
    return ovr == OVR_NATIVE_ONLY || ovr == OVR_NATIVE_BUILTIN;
}
/* Mod-loader proxy-eligible builtins: native copy placed next to the game (outside system32) wins by default;
 * an explicit system32 path resolves to Titania's builtin so proxies can forward without infinite recursion. */
static bool is_proxy_eligible_builtin(const char *lname)
{
    static const char *const proxy[] = {
        "version", "winmm", "dsound", "xinput1_1", "xinput1_2", "xinput1_3", "xinput1_4",
        "xinput9_1_0", "dbghelp", "winhttp", "opengl32", "d3d10", "d3d10_1",
    };
    for (const char *p : proxy) if (!strcmp(lname, p)) return true;
    return false;
}
/* Win11 KnownDLLs: resolved from system32 regardless of LOAD_LIBRARY_SEARCH_* flags. */
static bool is_known_dll(const char *lname)
{
    static const char *const known[] = {
        "advapi32", "bcrypt", "cfgmgr32", "clbcatq", "combase", "comctl32", "comdlg32", "crypt32",
        "difxapi", "gdi32", "gdiplus", "imagehlp", "imm32", "kernel32", "kernelbase", "msctf",
        "msvcrt", "ncrypt", "normaliz", "nsi", "ntdll", "ntmarta", "ole32", "oleaut32", "profapi",
        "psapi", "rpcrt4", "sechost", "setupapi", "shcore", "shell32", "shlwapi", "ucrtbase",
        "user32", "win32u", "wldap32", "ws2_32",
    };
    for (const char *k : known) if (!strcmp(lname, k)) return true;
    return false;
}
static bool is_direct3d_name(const char *lname)
{
    static const char *const d3d[] = { "wined3d", "d3d8", "d3d9", "d3d10", "d3d10_1", "d3d10core", "d3d11", "d3d12", "d3d12core",
                                       "dxgi", "ddraw", NULL };
    for (int i = 0; d3d[i]; i++) if (!strcmp(lname, d3d[i])) return true;
    return false;
}
static bool wine_fallback_ok(const char *fname, const char *path)
{
    char lname[128];
    base_name_lower(fname, lname, sizeof lname, true);
    if (tt_redist_automatic() && tt_redist_is_trigger(lname)) return false;
    /* never over a builtin unless the user said native only (=n): bug, Wine's gdiplus.dll in a Wine-made prefix won
     * over the builtin default (review 261 M1); wine_dll_allowed names those Wine's file may serve */
    if (builtin_group(lname) && dll_override_mode(lname) != OVR_NATIVE_ONLY) return false;
    if (is_direct3d_name(lname)) return false;
    std::vector<std::string> imports;
    std::string manifest;
    file_scan(path, imports, manifest);
    for (const std::string &i : imports) if (!strcasecmp(i.c_str(), "wined3d.dll")) return false;
    return true;
}
/* the prefix's system directory of this process's bitness (system32, a 32-bit process SysWOW64), in the case the
 * prefix has it: resolved once per process and again when it is gone (review 220 L3: in a Wine-made prefix SysWOW64
 * misses the exact-case lstat, and the resolution cost a readdir at every search). "": none */
static const char *prefix_sys_dir(char *out, size_t n)
{
    static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
    static std::string cached, for_prefix;
    static bool valid;
    std::string cur_prefix;
    {
        pthread_mutex_lock(&lk);
        if (valid && tt_prefix && for_prefix == tt_prefix) {
            snprintf(out, n, "%s", cached.c_str());
            pthread_mutex_unlock(&lk);
            return out;
        }
        cur_prefix = tt_prefix ? tt_prefix : "";
        pthread_mutex_unlock(&lk);
    }
    std::string resolved;
    bool ok = false;
    bool computed = false;
    if (char *b = (char *)malloc(4096)) {
        resolved = tt_prefix_path(b, 4096, cur_prefix.empty() ? nullptr : cur_prefix.c_str(),
                                  TT_64 ? "drive_c/windows/system32" : "drive_c/windows/SysWOW64");
        free(b);
        struct stat st;
        ok = !resolved.empty() && lstat(resolved.c_str(), &st) == 0;
        computed = true;
    }
    pthread_mutex_lock(&lk);
    const char *live = tt_prefix ? tt_prefix : "";
    const bool same_prefix = (cur_prefix == live);
    if (computed && same_prefix && (!valid || for_prefix != cur_prefix)) {
        cached = std::move(resolved);
        for_prefix = std::move(cur_prefix);
        valid = ok;
    }
    snprintf(out, n, "%s", (computed && !same_prefix) ? resolved.c_str() : cached.c_str());
    pthread_mutex_unlock(&lk);
    return out;
}
/* a 32-bit process loading C:\windows\system32\x.dll by path gets SysWOW64's x.dll, as WOW64 redirects it */
static void wow64_dll_redirect(char *path, size_t n)
{
    size_t l = strlen(tt_prefix);
    if (strncmp(path, tt_prefix, l) || strncasecmp(path + l, "/drive_c/windows/system32/", 26) || strchr(path + l + 26, '/')) return;
    char *buf = (char *)malloc(8192);
    if (!buf) return;
    char *alt = buf, *found = buf + 4096;
    prefix_sys_dir(alt, 4096);   /* SysWOW64; Wine-made: syswow64 */
    if (*alt && file_exists_ci(alt, path + l + 26, found, 4096)) snprintf(path, n, "%s", found);
    free(buf);
}
extern "C" bool tt_sxs_find_dll(tt_module *importer, const char *name, char *out, size_t outsz, bool *missing);   /* src/actctx.cpp */
extern "C" void tt_sxs_flush(void);
static __thread tt_module *sxs_importer;   /* the module whose imports are being resolved (its manifest names assemblies) */
/* a bare DLL name: the assembly file an activation context redirects it to, else the search order */
static bool find_dll(const char *name, char *out, size_t outsz);
bool tt_anticheat_bridge(const char *lname, const char *found, char *out, size_t n);   /* src/anticheat.cpp */
/* the program's static imports are being resolved (tt_load_exe): an install that failed recently is shown
 * with Retry then (review 73b M2); a running program's LoadLibrary of it fails at once (declared near top) */
/* The search of one LoadLibraryEx, for the DLL and every DLL loaded for it (thread-local, for the length of the load;
 * a DllMain's own loads come after it and search as usual). load_flags 0: the standard search.
 * LOAD_WITH_ALTERED_SEARCH_PATH (8): load_dir, the DLL's directory (host path), in place of the program's directory.
 * LOAD_LIBRARY_SEARCH_* (0x100 DLL_LOAD_DIR: load_dir; 0x200 APPLICATION_DIR; 0x400 USER_DIRS: AddDllDirectory's;
 * 0x800 SYSTEM32; 0x1000 DEFAULT_DIRS: the three): only those directories, not the current directory or PATH. System
 * DLLs that are builtins are found whatever the flags, as Windows' KnownDLLs are; TITANIA_DLL_PATH and Proton's DXVK
 * stand for system32. Bug: the flags were ignored, so .NET's WPF (wpfgfx_cor3.dll, loaded with ALTERED from the
 * WindowsDesktop runtime's directory) did not find D3DCompiler_47_cor3.dll beside it (review N3). */
__thread const char *tt_loader::load_dir;
__thread DWORD tt_loader::load_flags;
static tt::FiberVal<const char *> explicit_search_path;
const char *tt_loader_swap_explicit_path(const char *p) { const char *old = explicit_search_path.get(); explicit_search_path.set(p); return old; }
/* system: a path into the system directory; only where Titania keeps what Windows has there (TITANIA_DLL_PATH,
 * its own and Proton's DXVK etc., the prefix's system directory), never load_dir or the program's directories, and
 * whatever the LoadLibraryEx flags */
/* an image of the other architecture: the search passes over it to the next directory (Windows 26100: kernel32:loader 710,
 * RUN25 HX 2); found nowhere else, it still loads and fails as such (ERROR_BAD_EXE_FORMAT). Not a 32-bit .NET one: a
 * 64-bit process loads it */
static bool other_arch_image(const char *path)
{
    int fd = tt_open_regular_ro(path);
    if (fd < 0) return false;
    struct FreeU8 { uint8_t *p; ~FreeU8() { free(p); } } hb{(uint8_t *)malloc(4096)};
    if (!hb.p) { close(fd); return false; }
    uint8_t *h = hb.p;
    ssize_t n = tt_pread_some(fd, h, 4096, 0);
    close(fd);
    uint32_t pe = 0, clr = 0; uint16_t mach = 0;
    if (n <= 0 || !tt_pe_parse_coff(h, (size_t)n, &pe, &mach) || mach != (TT_64 ? 0x14C : 0x8664) || (uint64_t)pe + 26 > (uint64_t)n ||
        tt_pe_rd16(h + pe + 24) != (TT_64 ? 0x10B : 0x20B)) return false;
    if (!TT_64) return true;
    tt_pe_view pv{};
    if (!tt_pe_parse(h, (size_t)n, &pv, true)) return false;
    tt_pe_dir(&pv, 14u, &clr, nullptr);
    return !clr;
}
extern "C" bool tt_dos_device_lookup_drive(char drive_lower, char *out, size_t cap);
struct SearchScratch {
    char other_hit[4096];
    char fname[4096];
    char dir[4096];
    char sys[4096];
    char wine_hit[4096];
    char dos_tmp[PATH_MAX];
};
static bool search_order(const char *name, char *out, size_t outsz, bool system, bool skip_stub, SearchScratch &sc)
{
    char (&other_hit)[4096] = sc.other_hit;
    char (&fname)[4096] = sc.fname;
    snprintf(fname, sizeof fname, "%s", name);
    const char *base = fname;
    for (const char *s = fname; *s; s++) if (*s == '\\' || *s == '/') base = s + 1;
    if (!strchr(base, '.')) strncat(fname, ".dll", sizeof fname - strlen(fname) - 1);
    auto real_hit = [&](bool found) {
        if (!found) return false;
        if (skip_stub) {
            if (in_system_dir(out)) {
                if (tt_builtin_stub_file(out)) return false;
            } else if (out[0] != '/') {
                char *rp = realpath(out, NULL);
                bool stub = rp && in_system_dir(rp) && tt_builtin_stub_file(rp);
                free(rp);
                if (stub) return false;
            }
            if (other_arch_image(out)) {
                if (!*other_hit) snprintf(other_hit, sizeof other_hit, "%s", out);
                return false;
            }
        }
        return true;
    };
    const char *exp_path = explicit_search_path.get();
    if (!system && exp_path && *exp_path) {
        if (char *copy = strdup(exp_path)) {
            char *save = NULL;
            for (char *d = strtok_r(copy, ";", &save); d; d = strtok_r(NULL, ";", &save)) {
                if (!*d) continue;
                char *u = !strcmp(d, ".") ? strdup(".") : tt_win_to_unix(d);
                bool hit = u && real_hit(file_exists_ci(u, fname, out, outsz));
                free(u);
                if (hit) { free(copy); return true; }
            }
            free(copy);
        }
        return false;
    }
    DWORD lf = load_flags & 0x1f00;
    /* no LOAD_LIBRARY_SEARCH_* flags: SetDefaultDllDirectories' choice, for all three kinds of directory (Windows) */
    if (!lf && !(load_flags & 8)) lf = tt_default_dll_dirs() & 0x1e00;
    if (lf & 0x1000) lf |= 0xe00;
    /* AddDllDirectory's directories only with USER_DIRS; SetDllDirectory's also in the standard search (Windows;
     * bug: a plain LoadLibrary searched AddDllDirectory's too) */
    bool app_dir = lf ? (lf & 0x200) : !(load_flags & 8), user_dirs = lf & 0x400,
         set_dir = !lf || user_dirs, sys_dirs = !lf || (lf & 0x800);
    if (system) app_dir = user_dirs = set_dir = false, sys_dirs = true;
    if (!system && load_dir && real_hit(file_exists_ci(load_dir, fname, out, outsz))) return true;
    if (tt_main_module && tt_main_module->unix_path && app_dir) {
        snprintf(sc.dir, sizeof sc.dir, "%s", tt_main_module->unix_path);
        char *sl = strrchr(sc.dir, '/'); if (sl) *sl = 0;
        if (real_hit(file_exists_ci(sc.dir, fname, out, outsz))) return true;
    }
    if (user_dirs)
        for (const user_dll_dir *d = user_dll_dirs; d; d = d->older)
            if (real_hit(file_exists_ci(d->path.c_str(), fname, out, outsz))) return true;
    if (set_dir && set_dll_dir && *set_dll_dir && real_hit(file_exists_ci(set_dll_dir, fname, out, outsz))) return true;
    if (!sys_dirs) return false;
    if (tt_dll_path) {
        if (char *copy = strdup(tt_dll_path)) {
            char *save = NULL;
            for (char *d = strtok_r(copy, ":", &save); d; d = strtok_r(NULL, ":", &save))
                if (real_hit(file_exists_ci(d, fname, out, outsz))) { free(copy); return true; }
            free(copy);
        }
    }
    switch (tt_proton_search(fname, out, outsz)) {   /* DXVK, VKD3D-Proton, dxvk-nvapi, d7vk of an installed Proton */
    case 1: return true;
    case -1: return false;   /* disabled by a PROTON_* switch */
    }
    /* 32-bit processes see SysWOW64 as system32 (WOW64 redirection): native 32-bit DLLs such as the
     * x86 VC++ runtime live there, the 64-bit ones in system32 */
    /* in the case the prefix has it: a Wine-made one has windows/syswow64, where winetricks and Proton put the x86
     * runtimes (audit 6.6). Wine's own builtin files there are not native DLLs (Titania's builtins serve them). */
    char (&sys)[4096] = sc.sys; prefix_sys_dir(sys, sizeof sys);
    char (&wine_hit)[4096] = sc.wine_hit;   /* the first Wine builtin file skipped: the last resort (wine_fallback_ok) */
    auto take = [&](bool found) {
        if (!real_hit(found)) return false;
        if (native_hit(fname, out)) return true;
        if (!*wine_hit) snprintf(wine_hit, sizeof wine_hit, "%s", out);
        return false;
    };
    auto last = [&](bool found) {
        if (found) return true;
        if (!*wine_hit || !wine_fallback_ok(fname, wine_hit)) return false;
        snprintf(out, outsz, "%s", wine_hit);
        TT_TRACE("using Wine's builtin %s: nothing else has it\n", out);
        return true;
    };
    if (*sys && take(file_exists_ci(sys, fname, out, outsz))) return true;
    if (system || lf) return last(search_wine_dll(fname, out, outsz));   /* no current directory, no PATH */
    if (!set_dll_dir && take(file_exists_ci(".", fname, out, outsz))) return true;
    /* the standard search order ends with the directories in PATH (programs put their own bin there).
     * Cache converted Unix dirs while PATH and prefix stay unchanged (LSE-1); re-resolve relative entries,
     * i386 WOW64-disabled lookups, non-existent entries, and any cached dir whose stat() misses. */
    if (char *path = tt_env_get("PATH")) {
        size_t sys_len = strlen(sys);
        while (sys_len > 1 && sys[sys_len - 1] == '/') sys_len--;
        auto trim_slash = [](std::string &s) {
            while (s.size() > 1 && s.back() == '/') s.pop_back();
        };
        auto is_sys = [&](const char *u, size_t ul) {
            return sys_len && ul == sys_len && !memcmp(u, sys, sys_len);
        };
        auto probe_uncached = [&](const char *d) -> bool {
            char *u = tt_win_to_unix(d);
            bool hit = false;
            if (u) {
                size_t ul = strlen(u);
                while (ul > 1 && u[ul - 1] == '/') ul--;
                if (!is_sys(u, ul)) hit = take(file_exists_ci(u, fname, out, outsz));
                free(u);
            }
            return hit;
        };
#if !TT_64
        if (tt_wow64_fsredir_off) {
            char *save = NULL;
            for (char *d = strtok_r(path, ";", &save); d; d = strtok_r(NULL, ";", &save)) {
                if (!*d) continue;
                if (probe_uncached(d)) { free(path); return true; }
            }
            free(path);
            return last(search_wine_dll(fname, out, outsz));
        }
#endif
        struct path_dir_entry {
            std::string win, unix_dir;
            bool fixed, exists;
        };
        struct path_dir_cache {
            std::string raw, prefix;
            std::vector<path_dir_entry> dirs;
        };
        static pthread_mutex_t path_cache_lk = PTHREAD_MUTEX_INITIALIZER;
        static path_dir_cache *g_path_cache;
        extern uint32_t tt_dos_device_drive_mask_cpp(void);
        auto is_dos_mapped = [&](char drv) -> bool {
            char lo = (char)(drv | 0x20);
            return lo >= 'a' && lo <= 'z' && (tt_dos_device_drive_mask_cpp() & (1u << (lo - 'a'))) != 0;
        };
        const char *pfx = tt_prefix ? tt_prefix : "";
        std::string raw_key(path);
        std::vector<path_dir_entry> dirs;
        bool rebuilt = false;
        {
            pthread_mutex_lock(&path_cache_lk);
            rebuilt = !g_path_cache || g_path_cache->raw != raw_key || g_path_cache->prefix != pfx;
            if (!rebuilt) dirs = g_path_cache->dirs;
            pthread_mutex_unlock(&path_cache_lk);
            if (rebuilt) {
                char *save = NULL;
                for (char *d = strtok_r(path, ";", &save); d; d = strtok_r(NULL, ";", &save)) {
                    if (!*d) continue;
                    bool fixed = (((d[0] >= 'A' && d[0] <= 'Z') || (d[0] >= 'a' && d[0] <= 'z')) &&
                                  d[1] == ':' && (d[2] == '\\' || d[2] == '/') && !is_dos_mapped(d[0]));
                    path_dir_entry e = { d, {}, fixed, false };
                    if (fixed) {
                        if (char *u = tt_win_to_unix(d)) {
                            e.unix_dir = u;
                            free(u);
                            trim_slash(e.unix_dir);
                            struct stat st;
                            e.exists = !e.unix_dir.empty() && stat(e.unix_dir.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
                        }
                    }
                    dirs.push_back(std::move(e));
                }
                pthread_mutex_lock(&path_cache_lk);
                if (!g_path_cache) g_path_cache = new (std::nothrow) path_dir_cache();
                if (g_path_cache) {
                    g_path_cache->raw = raw_key;
                    g_path_cache->prefix = pfx;
                    g_path_cache->dirs = dirs;
                }
                pthread_mutex_unlock(&path_cache_lk);
            }
        }
        for (size_t idx = 0; idx < dirs.size(); idx++) {
            const path_dir_entry &e = dirs[idx];
            if (!e.fixed || is_dos_mapped(e.win[0])) {
                if (probe_uncached(e.win.c_str())) { free(path); return true; }
                continue;
            }
            if (e.exists) {
                /* Skip duplicate probe of system32/SysWOW64 already checked right above (H9P-6). */
                if (is_sys(e.unix_dir.c_str(), e.unix_dir.size())) continue;
                if (take(file_exists_ci(e.unix_dir.c_str(), fname, out, outsz))) { free(path); return true; }
                extern bool tt_ci_last_dir_missing(void);
                if (!tt_ci_last_dir_missing()) continue;
            } else if (rebuilt) {
                continue;
            }
            /* Unresolved, newly created, or deleted/case-renamed dir: re-resolve and refresh cache entry. */
            std::string nu;
            bool now_exists = false;
            if (char *u = tt_win_to_unix(e.win.c_str())) {
                nu = u;
                free(u);
                trim_slash(nu);
                struct stat st;
                now_exists = !nu.empty() && stat(nu.c_str(), &st) == 0 && S_ISDIR(st.st_mode);
            }
            if (now_exists != e.exists || nu != e.unix_dir) {
                pthread_mutex_lock(&path_cache_lk);
                if (g_path_cache && g_path_cache->raw == raw_key && g_path_cache->prefix == pfx &&
                    idx < g_path_cache->dirs.size() && g_path_cache->dirs[idx].win == e.win) {
                    g_path_cache->dirs[idx].unix_dir = nu;
                    g_path_cache->dirs[idx].exists = now_exists;
                }
                pthread_mutex_unlock(&path_cache_lk);
            }
            if (now_exists && !is_sys(nu.c_str(), nu.size()) &&
                take(file_exists_ci(nu.c_str(), fname, out, outsz))) {
                free(path);
                return true;
            }
        }
        free(path);
    }
    return last(search_wine_dll(fname, out, outsz));
}
bool tt_loader::search_dll(const char *name, char *out, size_t outsz, bool system, bool skip_stub)
{
    struct Drop { SearchScratch *p; ~Drop() { free(p); } } sc{(SearchScratch *)calloc(1, sizeof(SearchScratch))};
    if (!sc.p) return false;
    if (search_order(name, out, outsz, system, skip_stub, *sc.p)) return true;
    if (!*sc.p->other_hit) return false;
    snprintf(out, outsz, "%s", sc.p->other_hit);
    return true;
}

static bool find_dll(const char *name, char *out, size_t outsz)
{
    if (!strchr(name, '\\') && !strchr(name, '/') && tt_sxs_find_dll(sxs_importer, name, out, outsz, nullptr)) return true;
    return search_dll(name, out, outsz);
}

/* ------------------------------------------------------------------ redistributables: the import scan */

/* Microsoft's redistributables (src/redist.cpp) have no builtins: a program or DLL importing one of their DLLs waits
 * for the install. Before a load maps anything (the program's start, a LoadLibrary), the scan reads the import tables
 * of the files it would map, from the files, and installs what is missing in one run, with the loader lock free
 * (review 120 H1: other threads' loads, thread starts and exits go on meanwhile). Its search results then serve that
 * load (review 120 M3): each (importer, name) pair is searched once. */
extern int tt_redist_dll_missing(const char *lname, int at_start);   /* src/redist.cpp */
extern int tt_redist_start(const char *const *names, int n, int at_start);
void tt_dotnet_missing(const char *exe, const void *image, std::vector<std::string> &missing);   /* src/redist_dotnet.cpp */
extern "C" bool tt_sxs_find_dll_xml(const char *xml, size_t len, const char *unix_path, const char *name, char *out, size_t outsz);
static bool import_dir_ok(const tt_module *m, const IMAGE_DATA_DIRECTORY *id);
namespace {
struct scan_hit_key {
    std::string importer, name;   /* name: lowercase as imported */
    bool operator==(const scan_hit_key &o) const { return name == o.name && importer == o.importer; }
};
struct scan_hit_key_hash {
    size_t operator()(const scan_hit_key &k) const {
        size_t h1 = std::hash<std::string>{}(k.importer);
        size_t h2 = std::hash<std::string>{}(k.name);
        return h1 ^ (h2 + 0x9e3779b9u + (h1 << 6) + (h1 >> 2));
    }
};
struct scan_hit { std::string path; bool cached; };                  /* path "": not found */
using scan_hit_map = std::unordered_map<scan_hit_key, scan_hit, scan_hit_key_hash>;
struct scan_file { std::string path, manifest; };                    /* path: its realpath (the module's unix_path) */
}
/* this thread's scan while its load runs (loaded and read under the loader lock); null: none */
static __thread scan_hit_map *scan_hits;
static void scan_clear(void) { delete scan_hits; scan_hits = nullptr; }
/* how often this thread holds the loader lock (glibc's recursive mutex: the owner's TID and the count) */
namespace tt_process { extern __thread tt_thread *bound_thread; }
static int loader_lock_depth(void)
{
    return (int)tt_loader_cm.self_depth();
}
bool tt_loader_lock_held(void) { return loader_lock_depth() > 0; }   /* src/redist.cpp: an install must not wait under it */

/* a PE file's imported DLL names and its manifest of resource 2 (how its own imports bind side-by-side assemblies),
 * read from the file */
static void file_scan(const char *path, std::vector<std::string> &imports, std::string &manifest)
{
    int fd = tt_open_regular_ro(path);
    if (fd < 0) return;
    auto rd = [&](uint64_t off, void *b, size_t n) { return tt_pread_all(fd, b, n, off); };
    struct FreeU8 { uint8_t *p; ~FreeU8() { free(p); } } hb{(uint8_t *)malloc(4096)};
    if (!hb.p) { close(fd); return; }
    uint8_t *h = hb.p;
    ssize_t hn = tt_pread_some(fd, h, 4096, 0);
    tt_pe_view pv{};
    if (hn < 0x40 || !tt_pe_parse(h, (size_t)hn, &pv, true)) { close(fd); return; }
    uint32_t imp = 0, rsrc = 0;
    tt_pe_dir(&pv, DIR_IMPORT, &imp, nullptr);
    tt_pe_dir(&pv, 2u, &rsrc, nullptr);
    auto file_off = [&](uint32_t r, uint64_t &off) {
        for (uint16_t i = 0; i < pv.num_sections; i++) {
            const uint8_t *sh = h + pv.sections_off + 40u * i;
            uint32_t va = tt_pe_rd32(sh + 12u), raw = tt_pe_rd32(sh + 20u), rs = tt_pe_rd32(sh + 16u);
            if (r >= va && r - va < rs) { off = (uint64_t)raw + (r - va); return true; }
        }
        return false;
    };
    uint64_t off;
    /* up to the first descriptor without a name or IAT, as the loader (review 120 L6) */
    for (int i = 0; imp && i < 512 && file_off(imp + 20u * i, off); i++) {
        uint32_t d[5];
        if (!rd(off, d, sizeof d) || !d[3] || !d[4]) break;
        uint64_t noff; char name[128] = "";
        if (!file_off(d[3], noff) || pread_eintr(fd, name, sizeof name - 1, (off_t)noff) <= 0) continue;
        imports.push_back(name);
    }
    /* RT_MANIFEST (24) / 2 / the first language: IMAGE_RESOURCE_DIRECTORY entries (id, data; the high bit of data: a
     * subdirectory), offsets from the resource section's start */
    auto entry = [&](uint32_t dir, int id, uint32_t &data) {
        uint64_t o;
        uint16_t cnt[2];
        if (!file_off(rsrc + dir, o) || !rd(o + 12, cnt, sizeof cnt)) return false;
        for (unsigned k = cnt[0]; k < (unsigned)cnt[0] + cnt[1] && k < 4096; k++) {   /* the id entries follow the named */
            uint32_t e[2];
            if (!rd(o + 16 + 8ull * k, e, sizeof e)) return false;
            if (id < 0 || e[0] == (uint32_t)id) { data = e[1]; return true; }
        }
        return false;
    };
    uint32_t d1, d2, d3, de[2];
    if (rsrc && entry(0, 24, d1) && (d1 >> 31) && entry(d1 & 0x7FFFFFFF, 2, d2) && (d2 >> 31) && entry(d2 & 0x7FFFFFFF, -1, d3) &&
        !(d3 >> 31) && file_off(rsrc + d3, off) && rd(off, de, sizeof de) && de[1] && de[1] <= 65536 && file_off(de[0], off)) {
        manifest.resize(de[1]);
        if (!rd(off, &manifest[0], de[1])) manifest.clear();
    }
    close(fd);
}

/* the DLLs a mapped program imports, with its delay-loaded ones (ImgDelayDescr: Attributes, DllNameRVA, ...; Attributes
 * without bit 0: VC6's virtual addresses) */
static void image_imports(tt_module *m, std::vector<std::string> &out)
{
    const IMAGE_DATA_DIRECTORY *id = pe_dir(m->base, DIR_IMPORT);
    if (id->Size && import_dir_ok(m, id))   /* a bad directory: resolve_imports refuses the program */
        for (IMAGE_IMPORT_DESCRIPTOR *d = (IMAGE_IMPORT_DESCRIPTOR *)rva(m, id->VirtualAddress); d->Name && d->FirstThunk; d++)
            out.push_back((const char *)rva(m, d->Name));
    const IMAGE_DATA_DIRECTORY *dl = pe_dir(m->base, 13);
    for (uint64_t r = dl->VirtualAddress; dl->VirtualAddress && dl->Size && rva_in(m->size, r, 32); r += 32) {
        const DWORD *d = (const DWORD *)(m->base + r);
        if (!d[1]) break;
        uint64_t n = d[0] & 1 ? d[1] : (uint64_t)(DWORD)(d[1] - (DWORD)((uintptr_t)m->base & 0xFFFFFFFFu));
        if (!rva_str(m->base, m->size, n)) break;
        out.push_back((const char *)m->base + n);
    }
}

/* The trigger DLLs (lowercase, no extension) the import closure lacks. `todo`: names and the index in `files` of the
 * file importing them (-1: the program `exe`, whose manifest binds through sxs_importer). Each DLL's imports bind
 * through that DLL's own manifest (review 120 M2: a private Microsoft.VC90.CRT beside a DLL is no missing runtime). */
static void scan_closure(tt_module *exe, std::vector<std::pair<std::string, int>> &todo, std::vector<scan_file> &files,
                         std::vector<std::string> &missing)
{
    if (!scan_hits) scan_hits = new (std::nothrow) scan_hit_map;
    if (!scan_hits) return;
    std::unordered_set<std::string> seen_files;
    seen_files.reserve(files.size() + 16);
    for (const scan_file &f : files) seen_files.insert(f.path);
    std::unordered_set<std::string> missing_set(missing.begin(), missing.end());
    struct FreeChar { char *p; ~FreeChar() { free(p); } } fb{(char *)malloc(4096)};
    if (!fb.p) return;
    char (&found)[4096] = *(char (*)[4096])fb.p;
    for (size_t i = 0; i < todo.size(); i++) {
        const std::string name = todo[i].first;
        const int from = todo[i].second;
        char lname[64], low[tt::module_name_max];
        base_name_lower(name.c_str(), lname, sizeof lname, true);
        if (!strncmp(lname, "api-ms-", 7) || !strncmp(lname, "ext-ms-", 7)) continue;
        DllOverride ovr = dll_override_mode(lname);
        if (is_builtin_only(lname) && !is_proxy_eligible_builtin(lname) &&
            (is_known_dll(lname) || (ovr != OVR_NATIVE_BUILTIN && ovr != OVR_NATIVE_ONLY))) continue;
        if (is_known_dll(lname) && ovr == OVR_NONE && builtin_group(lname)) continue;
        if (ovr == OVR_DISABLED) continue;
        if ((ovr == OVR_BUILTIN_ONLY || ovr == OVR_BUILTIN_NATIVE) && builtin_group(lname)) continue;
        if (tt::with_module_by_name(name.c_str(), [](tt_module *m) { return m != nullptr; })) continue;   /* loaded already: the load takes that module, no search */
        snprintf(low, sizeof low, "%s", name.c_str());
        for (char *c = low; *c; c++) *c = (char)tt_ascii_tolower((unsigned char)*c);
        std::string imp = from < 0 ? (exe->unix_path ? exe->unix_path : "") : files[from].path;
        scan_hit_key hkey{ imp, low };
        if (scan_hits->find(hkey) != scan_hits->end()) continue;
        /* found through the DLL's own manifest: not served from here, the load's own search records the binding for
         * FindActCtxSectionString (msvcr90's initialisation asks) */
        bool there = from >= 0 && !files[from].manifest.empty() &&
                     tt_sxs_find_dll_xml(files[from].manifest.data(), files[from].manifest.size(), files[from].path.c_str(), name.c_str(), found, sizeof found);
        bool cached = !there;
        if (!there) {
            tt_module *prev = sxs_importer;
            sxs_importer = from < 0 ? exe : nullptr;
            there = find_dll(name.c_str(), found, sizeof found);
            sxs_importer = prev;
            if (there && builtin_group(lname) && ovr != OVR_NATIVE_ONLY && other_arch_image(found)) there = false;   /* the load takes the builtin (LSR-1) */
        }
        if (there && in_system_dir(found) && tt_builtin_stub_file(found)) there = false;
        scan_hits->emplace(std::move(hkey), scan_hit{ there ? found : "", cached });
        if (there) {
            char *rp = realpath(found, nullptr);
            std::string key = rp ? rp : found;
            free(rp);
            if (!seen_files.insert(key).second) continue;
            std::vector<std::string> imps;
            std::string man;
            file_scan(found, imps, man);
            files.push_back({ key, man });
            for (const std::string &n : imps) todo.push_back({ n, (int)files.size() - 1 });
            continue;
        }
        if (builtin_group(lname) && ovr != OVR_NATIVE_ONLY) continue;
        if (tt_redist_is_trigger(lname) && missing_set.insert(lname).second) missing.push_back(lname);
    }
}

/* what the scan found for `name` imported by the module whose imports are being resolved: 1 found (path), 0 not
 * found, -1 not scanned */
static int scan_cached(const char *name, char *path, size_t n)
{
    if (!scan_hits || !sxs_importer || !sxs_importer->unix_path) return -1;
    char low[tt::module_name_max];
    snprintf(low, sizeof low, "%s", name);
    for (char *c = low; *c; c++) *c = (char)tt_ascii_tolower((unsigned char)*c);
    auto it = scan_hits->find(scan_hit_key{ sxs_importer->unix_path, low });
    if (it != scan_hits->end() && it->second.cached) {
        if (it->second.path.empty()) return 0;
        snprintf(path, n, "%s", it->second.path.c_str());
        return 1;
    }
    return -1;
}

/* install what a scan found missing, with the loader lock free when this thread holds it once; held deeper (a DllMain's
 * LoadLibrary, a forwarder) the install goes to the background and the load fails as on Windows (review 120 H1).
 * Called with no names as well: the prefix hook's held-back installs go to the background. true: something was installed. */
static bool scan_install(const std::vector<std::string> &missing, bool at_start)
{
    std::vector<const char *> names;
    for (const std::string &n : missing) names.push_back(n.c_str());
    int depth = loader_lock_depth();
    if (depth == 1) tt::loader_unlock();
    int r = tt_redist_start(names.data(), (int)names.size(), at_start);
    if (depth == 1) tt::loader_lock();
    if (r) { tt_sxs_flush(); if (scan_hits) scan_hits->clear(); }   /* the install changed what the searches find */
    return r;
}

/* Before the program's imports load (tt_load_exe): the redistributables it cannot start without (trigger DLLs without a
 * builtin that no search finds, in its imports, its delay-loaded imports and, through the files found, those of its
 * DLLs; the .NET Framework for a .NET program, the .NET runtimes a .NET 5+ program's runtimeconfig.json names) install together, in one window (src/redist.cpp, tt_redist_start). */
static void redist_start_scan(tt_module *exe)
{
    std::vector<std::string> missing;
    if (!tt_list_imports && tt_redist_automatic()) {
        std::vector<std::string> imps;
        image_imports(exe, imps);
        std::vector<std::pair<std::string, int>> todo;
        for (const std::string &n : imps) todo.push_back({ n, -1 });
        if (pe_dir(exe->base, 14)->VirtualAddress && !builtin_group("mscoree")) missing.push_back("mscoree");   /* a .NET program */
        tt_dotnet_missing(exe->unix_path, exe->base, missing);   /* a .NET (Core) program's runtimes (src/redist_dotnet.cpp) */
        std::vector<scan_file> files;
        scan_closure(exe, todo, files, missing);
    }
    scan_install(missing, true);
}

/* the game's amd_ags file the builtin last stood in for (under the loader lock) */
static char *ags_replaced;
bool tt_loader_replaced_native(const char *lname, char *out, size_t n)
{
    tt::LoaderScopedLock l;
    if (strcmp(lname, TT_64 ? "amd_ags_x64" : "amd_ags_x86") || !ags_replaced) return false;
    snprintf(out, n, "%s", ags_replaced);
    return true;
}

/* An IL-only .NET assembly (CLR header, COMIMAGE_FLAGS_ILONLY) that .NET (Core)'s runtime maps with LoadLibrary in a
 * 32-bit process: CoreCLR only reads it, as a 64-bit process gets such images (map_il_only), so its mscoree.dll import
 * and entry point (_CorDllMain, the .NET Framework's) are left alone. Bug: a 32-bit .NET 8 program in a prefix without
 * the .NET Framework failed to load mscorlib.dll ("cannot load dependency mscoree.dll"), review N3. */
static bool coreclr_il_image(tt_module *m)
{
    if (TT_64) return false;   /* 64-bit: map_il_only already, or a PE32+ image whose imports are real */
    const IMAGE_DATA_DIRECTORY *clr = pe_dir(m->base, 14);
    if (!clr->Size || !rva_in(m->size, clr->VirtualAddress, 72)) return false;
    DWORD flags = tt_pe_rd32(m->base + clr->VirtualAddress + 16);
    if (!(flags & 1 /* ILONLY */)) return false;
    return tt::find_module_by_name_locked("coreclr.dll") != nullptr;
}

/* an image that map_pe made and no list has (any more) */
static void drop_image(tt_module *m)
{
    extern void tt_share_image_remove(const void *key);
    tt_share_image_remove(m->base);   /* the file is free again */
    tt_memory_unregister(m->base);
    tt_vm_unmap(m->base, m->size);
    free(m->unix_path);
    tt_heap_free(m->win_path);
    module_free(m);
}
/* map_pe with the loader lock (held once) free: reading the file, its entry in the image cache and the relocations take
 * milliseconds, and every thread that starts or ends waits for that lock (LONG-9). Nobody knows the image before module_link;
 * the caller looks again whether the file was loaded meanwhile. NULL without an error: it has been loaded meanwhile, or it can
 * only be mapped under the lock (no relocations). Lock order: map_lock before the loader lock, never taken under it. */
static tt_module *map_pe_unlocked(const char *path, DWORD *err)
{
    static pthread_mutex_t map_lock = PTHREAD_MUTEX_INITIALIZER;
    tt_module *m = nullptr;
    *err = 0;
    tt::loader_unlock();
    {
        tt::SysvScopedLock l(map_lock);
        if (!::tt_share_image_by_inode(path)) m = map_pe(path, err);
    }
    tt::loader_lock();
    return m;
}
/* x64: a 32-bit file named by its path in SysWOW64 is not the builtin of that name (Windows 26100, RUN17 X: 193, GetModuleHandle NULL),
 * also while a new prefix does not have the file yet: the first 32-bit program writes it */
extern bool tt_builtin_in_syswow64(const char *rel);   /* builtin_programs.cpp */
bool tt_loader::wow64_system_dll(const char *name)
{
    if (!TT_64 || !strcasestr(name, "syswow64")) return false;
    char *up = dll_unix_path(name, true);
    const char *rel = up && in_system_dir(up) ? up + strlen(tt_prefix) + strlen("/drive_c/windows") : "";
    const bool r = !strncasecmp(rel, "/syswow64/", 10) && (access(up, F_OK) ? tt_builtin_in_syswow64(rel + 10) : other_arch_image(up));
    free(up);
    return r;
}
/* A native image for Windows 8.1 or newer without a load configuration: Windows 11 26100 ends such a program with C000007B and refuses
 * such a DLL with 193 (recorded: sweep329 q1440.subsys.no_load_configuration, sweep428 q1440.loadcfg; .NET programs start). Not
 * Titania's own files, which have none, nor DLLs without code of their own (not recorded: they only name others) */
static bool lacks_load_config(tt_module *m)
{
    const auto &nt = *nt_headers(m->base); const auto &oh = nt.OptionalHeader;
    if (oh.MajorSubsystemVersion * 256 + oh.MinorSubsystemVersion < 0x603 || !oh.AddressOfEntryPoint || oh.NumberOfRvaAndSizes <= 10 ||
        nt.FileHeader.TimeDateStamp == TT_BUILTIN_TIMESTAMP) return false;
    const IMAGE_DATA_DIRECTORY &config = oh.DataDirectory[10 /* IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG */];   /* (pe_dir gives no size without an address) */
    return !config.VirtualAddress && !config.Size && !pe_dir(m->base, 14)->VirtualAddress;
}

/* ACX-12 (Win11 26100 RUN27 JD 4): <program>.exe.local (file or folder), active ONLY when the main program
 * has no manifest. Redirects non-KnownDLL loads (including full paths & version.dll) to <exe>.local\<base>
 * (when directory) else <exe_dir>\<base>. Probed once after tt_main_module is set; 0-cost flag check when absent. */
static int g_exe_local_mode = -1; /* -1 unprobed, 0 off, 1 file, 2 dir */
static pthread_mutex_t g_exe_local_lock = PTHREAD_MUTEX_INITIALIZER;
static std::string g_exe_local_dir;
static std::string g_exe_app_dir;
static bool check_exe_local_redirect(const char *name, bool known, bool from_apiset, char *out, size_t outsz)
{
    if (known || from_apiset || !tt_main_module || !tt_main_module->unix_path) return false;
    int mode = __atomic_load_n(&g_exe_local_mode, __ATOMIC_ACQUIRE);
    if (__builtin_expect(mode == 0, 1)) return false;
    if (mode < 0) {
        int m = 0;
        std::string app_dir, local_dir;
        extern bool tt_main_has_manifest(void);   /* src/actctx.cpp */
        if (!tt_main_has_manifest()) {
            const char *up = tt_main_module->unix_path;
            const char *sl = strrchr(up, '/');
            if (sl && sl > up) {
                size_t dlen = (size_t)(sl - up);
                size_t blen = strlen(sl + 1);
                std::string want;
                if (tt::try_str_reserve(app_dir, dlen) && tt::try_str_reserve(want, blen + 6u)) {
                    app_dir.assign(up, dlen);
                    want.assign(sl + 1, blen);
                    want.append(".local", 6u);
                    std::string found;
                    if (file_exists_ci_str(app_dir.c_str(), want.c_str(), found)) {
                        struct stat st;
                        if (stat(found.c_str(), &st) == 0) {
                            if (S_ISDIR(st.st_mode)) {
                                local_dir = std::move(found);
                                m = 2;
                            } else {
                                m = 1;
                            }
                        }
                    }
                }
            }
        }
        {
            tt::SysvScopedLock lk(g_exe_local_lock);
            mode = __atomic_load_n(&g_exe_local_mode, __ATOMIC_RELAXED);
            if (mode < 0) {
                if (m > 0) {
                    g_exe_app_dir = std::move(app_dir);
                    g_exe_local_dir = std::move(local_dir);
                }
                __atomic_store_n(&g_exe_local_mode, m, __ATOMIC_RELEASE);
                mode = m;
            }
        }
        if (!mode) return false;
    }
    char bn[tt::module_name_max];
    base_name_lower(name, bn, sizeof bn, false);
    if (!bn[0]) return false;
    size_t bl = strlen(bn);
    if (bn[bl - 1] == '.') bn[--bl] = 0;
    else if (!strchr(bn, '.') && bl + 4 < sizeof bn) memcpy(bn + bl, ".dll", 5);
    if (!bn[0]) return false;
    auto is_reg = [](const char *p) {
        struct stat st;
        return stat(p, &st) == 0 && S_ISREG(st.st_mode) && access(p, R_OK) == 0;
    };
    if (mode == 2 && file_exists_ci(g_exe_local_dir.c_str(), bn, out, outsz) && is_reg(out)) return true;
    return file_exists_ci(g_exe_app_dir.c_str(), bn, out, outsz) && is_reg(out);
}

static void d3d_without_device(tt_module *m, bool need_mprotect = false);   /* below, at steam_redirect */
tt_module *tt_load_library_impl(const char *name, DWORD *err, bool *keep_locked, bool dependency, tt::UnwindUndo *keep_locked_undo)
{
    DWORD dummy; if (!err) err = &dummy;
    if (!name) { *err = ERROR_MOD_NOT_FOUND; return NULL; }
    /* Strip trailing ASCII spaces, plus trailing '.' when it follows an explicit extension
     * (Win11 26100 S121-LC-41: "kernel32.dll." loads kernel32.dll while "kernel32." fails 126). */
    std::string trimmed_name;
    size_t nlen = strlen(name), orig_len = nlen;
    while (nlen && name[nlen - 1] == ' ') nlen--;
    if (nlen && name[nlen - 1] == '.') {
        size_t base = nlen;
        while (base && name[base - 1] != '\\' && name[base - 1] != '/') base--;
        size_t end = nlen;
        while (end > base && name[end - 1] == '.') end--;
        for (size_t k = base + 1; k < end; k++) {
            if (name[k] == '.') { nlen = end; break; }
        }
    }
    if (nlen != orig_len) {
        trimmed_name.assign(name, nlen);
        name = trimmed_name.c_str();
    }
    /* LoadLibraryEx's DONT_RESOLVE_DLL_REFERENCES (1) and REQUIRE_SIGNED_TARGET (0x80): this DLL only, not the DLLs it
     * imports (the caller, u8_LoadLibrary, restores load_flags) */
    const bool no_resolve = load_flags & 1, require_signed = load_flags & 0x80, current_first = load_flags & LOAD_CURRENT_FIRST;
    load_flags &= ~(0x81u | LOAD_CURRENT_FIRST);
    /* Windows 10/11 API-Set redirection: api-ms-win-* / ext-ms-win-* resolve directly to their real
     * host DLL (e.g. ucrtbase.dll, kernelbase.dll, combase.dll, sechost.dll, user32.dll) from system32/builtin
     * so callers and manual PE EAT walkers receive a real populated PE module. */
    bool from_apiset = false;
    char apiset_lname[128];
    base_name_lower(name, apiset_lname, sizeof apiset_lname, true);
    if (is_apiset_name(apiset_lname)) {
        const char *host_dll = apiset_resolve_host_dll(apiset_lname);
        if (!host_dll) {
            *err = ERROR_MOD_NOT_FOUND;
            if (__builtin_expect(tt_debug, 0)) {
                static unsigned apiset_unhosted_n;
                extern bool tt_trace_budget(unsigned *n, const char *what);
                if (tt_trace_budget(&apiset_unhosted_n, "api-set not hosted"))
                    TT_TRACE("api-set %s not hosted\n", name);
            }
            return NULL;
        }
        name = host_dll;
        from_apiset = true;
    }
    bool by_path = strchr(name, '\\') || strchr(name, '/');   /* by path: matched by the file below */
    bool rel_subpath = by_path && name[0] != '\\' && name[0] != '/' && !(isalpha((unsigned char)name[0]) && name[1] == ':');
    const char *exp_path = explicit_search_path.get();
    bool restrict_rel = rel_subpath && ((exp_path && *exp_path) ||
                        (load_flags & 0x1f00) || (!(load_flags & 8) && (tt_default_dll_dirs() & 0x1e00)));
    std::string full_name;   /* a relative path becomes a full one here, once: the file and the module's name come from the same */
    if (by_path && !restrict_rel && name[0] != '\\' && name[0] != '/' && (rel_subpath || (name[2] != '\\' && name[2] != '/'))) {
        if (rel_subpath && !current_first) full_name = in_program_dir(name, true);
        if (full_name.empty()) full_name = in_current_dir(name);
        if (!full_name.empty()) name = full_name.c_str();
    }
    if (by_path && wow64_system_dll(name)) { *err = 193 /* ERROR_BAD_EXE_FORMAT */; image_status = (NTSTATUS)0xC000007B; return NULL; }
    char lname[64];
    if (!from_apiset && strlen(name) < sizeof lname && strlen(apiset_lname) < sizeof lname - 4) strcpy(lname, apiset_lname);   /* (neither was cut) */
    else base_name_lower(name, lname, sizeof lname, true);
    bool known = is_known_dll(lname);
    bool builtin_only_dll = is_builtin_only(lname);
    /* A DLL the program has loaded is found before the overrides are read (Wine's order, too): they are in the program's
     * environment, which would be scanned on every LoadLibrary */
    struct LoadPaths {
        char sxs_path[4096];
        char path[4096];
        char bridge[4096];
    };
    struct LoadPathsGuard {
        LoadPaths *p = nullptr;
        bool ensure() { return p || (p = (LoadPaths *)calloc(1, sizeof(LoadPaths))) != nullptr; }
        ~LoadPathsGuard() { free(p); }
    } lp;
    bool sxs_missing = false;
    bool sxs_found = !by_path && !from_apiset && !(builtin_only_dll && known) && lp.ensure() && tt_sxs_find_dll(sxs_importer, name, lp.p->sxs_path, sizeof lp.p->sxs_path, sxs_importer ? nullptr : &sxs_missing);   /* (an import takes the loaded one: not recorded, as before) */
    const bool by_name = !by_path && !sxs_found && strcmp(lname, "comctl32");
    tt_module *m = NULL;
    if (by_name) {   /* loaded and initialised: no wait for another thread's load */
        {
            tt::ModListRead rd;
            m = find_live_mod_fast(name, from_apiset);
            if (m && !ref_unlocked(m, 1)) m = NULL;
        }
        if (m) { refs_settle(); return m; }
    }
    struct LoadLockGuard {
        tt::LoaderUnwindGuard guard;
        tt::CallEntry entry{ tt_loader_unlock_unwind };
        bool held = true;
        __attribute__((always_inline)) explicit LoadLockGuard(bool enable_guard) : guard(enable_guard)
        {
            tt_nosuspend_enter();
            if (__builtin_expect(!tt_loader_cm.try_lock(), 0))
                tt::loader_wait_ms(true);
            tt::loader_note_tid();
            entry.held(&tt_loader_cm);
            entry.set_region(true);
            entry.mark();
            guard.enter_ru();
        }
        __attribute__((always_inline)) void unlock()
        {
            if (!held) return;
            held = false;
            guard.leave_ru();
            entry.pop();
            tt::loader_unlock();
        }
        __attribute__((always_inline)) void handoff(tt::UnwindUndo *dst)
        {
            if (!held) return;
            held = false;
            if (dst) dst->held(&tt_loader_cm);
            entry.pop();
        }
        __attribute__((always_inline)) ~LoadLockGuard()
        {
            if (!held) return;
            held = false;
            guard.leave_ru();
            entry.pop();
            tt::loader_unlock();
        }
    } lk_guard(!keep_locked);
    uintptr_t nb_ru_id = 0;
    bool nb_unsettled = false;
    if (keep_locked) *keep_locked = true;
    DWORD eff_lf = load_flags & 0x1f00;
    if (!eff_lf && !(load_flags & 8)) eff_lf = tt_default_dll_dirs() & 0x1e00;
    if (eff_lf & 0x1000) eff_lf |= 0xe00;
    bool allow_sys_builtin = !eff_lf || (eff_lf & 0x800) || known;
    bool proxy_builtin = builtin_only_dll && is_proxy_eligible_builtin(lname);
    auto add_ref = [&](tt_module *m) {
        if (m->builtin) return builtin_ref(m, dependency);
        module_ref(m);
        ldr_sync_refs(m);
    };
    auto take = [&](tt_module *m) {
        add_ref(m);
        if (keep_locked && !m->builtin) lk_guard.handoff(keep_locked_undo);
        else lk_guard.unlock();
        return m;
    };
    m = by_name ? find_live_mod_fast(name, from_apiset) : NULL;
    if (m && m->refcount > 0) return take(m);
    DllOverride ovr = (builtin_only_dll && known) ? OVR_NONE : dll_override_mode(lname);
    if (ovr == OVR_DISABLED) {
        lk_guard.unlock();
        *err = ERROR_MOD_NOT_FOUND;
        return NULL;
    }
    bool only_builtin = false;
    if (builtin_only_dll) {
        if (by_path && !strcmp(lname, "psapi")) {
            char *up = dll_unix_path(name, true);
            bool local_real = up && !in_system_dir(up) && access(up, R_OK) == 0;
            free(up);
            if (!local_real) only_builtin = true;
        } else if (proxy_builtin || (!known && (ovr == OVR_NATIVE_BUILTIN || ovr == OVR_NATIVE_ONLY))) {
            if (ovr == OVR_BUILTIN_ONLY || ovr == OVR_BUILTIN_NATIVE) only_builtin = true;
        } else if (by_path || allow_sys_builtin) {
            only_builtin = true;
        }
    }
    /* =b / =b,n: the builtin without a search, except AGS, whose builtin needs the game's file to know its interface version
     * (bug: amd_ags_x64=b, Proton's habit, made a 5.0-5.4.0 game run on the 5.4.1 layouts); the builtin wins below */
    bool ags = !strcmp(lname, TT_64 ? "amd_ags_x64" : "amd_ags_x86");
    if ((ovr == OVR_BUILTIN_ONLY || ovr == OVR_BUILTIN_NATIVE) && builtin_group(lname) && !ags) only_builtin = true;

    const bool sxs_gone = sxs_missing && !only_builtin;   /* the module loaded from there, else only the search decides, not one of that name from elsewhere */
    bool sxs_redirect = sxs_found && !sxs_missing && !only_builtin;
    bool comctl32_v6 = !strcmp(lname, "comctl32") &&
                       ((!by_path && comctl32_v6_active()) || (by_path && strcasestr(name, "winsxs") != nullptr));
    if (comctl32_v6) {
        m = __atomic_load_n(&comctl32_v6_mod, __ATOMIC_ACQUIRE);
    } else if (sxs_redirect) {
        if (char *rp = realpath(lp.p->sxs_path, NULL)) { m = module_by_file(rp); free(rp); }
    } else if (sxs_gone) {
        m = module_of_gone_file(lp.p->sxs_path);
    } else if (!by_path && !by_name) {
        m = find_live_mod_fast(name, from_apiset);
    }
    if (m && !module_dying(m)) return take(m);
    m = NULL;
    if (sxs_redirect) { name = lp.p->sxs_path; by_path = true; }
    /* API-set redirects and bare KnownDLLs (e.g. ucrtbase.dll, clbcatq.dll) resolve from system32/builtin only. */
    bool sys_only_disk = from_apiset || (known && !by_path && ovr == OVR_NONE);

    if (!lp.ensure()) { lk_guard.unlock(); *err = ERROR_NOT_ENOUGH_MEMORY; return NULL; }
    char (&path)[4096] = lp.p->path;
    bool have_file = false, new_builtin = false;
    struct ScanOwner { bool on = false; ~ScanOwner() { if (on) scan_clear(); } } scan_owner;   /* this load's scan */
    bool direct_by_path = false;
    /* the module this file is loaded as (under any name or hardlink/8.3 alias) */
    auto from_file = [&]() -> tt_module * {
        char *rp = realpath(path, NULL);
        if (!rp) return NULL;
        tt_module *o = module_by_file(rp);
        if (!o)
            if (const void *ib = ::tt_share_image_by_inode(rp)) o = tt::find_module_by_addr_locked(ib);
        free(rp);
        return o && !o->builtin && !module_dying(o) ? o : NULL;
    };
    if (!only_builtin) {
        bool sys_path = false;
        /* ACX-12: <program>.exe.local overrides both full paths and bare names (non-KnownDLLs, no manifest) */
        if (check_exe_local_redirect(name, known, from_apiset, path, sizeof path)) {
            have_file = true;
            if (tt_module *o = from_file()) return take(o);
        }
        if (!have_file && by_path && !restrict_rel) {
            char *up = dll_unix_path(name, true);
            sys_path = up && in_system_dir(up);
            if (up && (access(up, R_OK) == 0 || (errno == EACCES && !sys_path))) { snprintf(path, sizeof path, "%s", up); have_file = true; }   /* (map_pe says why one that may not be read fails) */
            if (have_file && !TT_64) wow64_dll_redirect(path, sizeof path);
            free(up);
            if (have_file && sys_path && tt_builtin_stub_file(path)) have_file = false;
            /* Wine's builtin file named by its system-directory path: as the bare name (review 220 L4), the search
             * decides, which takes Wine's file only where nothing else has it (wine_fallback_ok). A path outside the
             * system directories loads whatever is there, as the program said (DECISIONS 46). */
            if (have_file && sys_path && tt_wine_builtin_file(path) && !wine_dll_allowed(strrchr(path, '/') ? strrchr(path, '/') + 1 : path))
                have_file = false;
            direct_by_path = have_file;
            /* this file is loaded already: an in-memory hit, before the redist scan and its PE parsing (review 138 F1) */
            if (have_file)
                if (tt_module *o = from_file()) return take(o);
        }
        if (!have_file) {   /* the scan's result where it searched this already (review 120 M3) */
            char bn[tt::module_name_max]; base_name_lower(name, bn, sizeof bn, false);
            if (sys_only_disk) {
                have_file = allow_sys_builtin && search_dll(bn, path, sizeof path, true);
            } else {
                int c = by_path ? -1 : scan_cached(name, path, sizeof path);
                /* a system-directory path without a file there: what Titania has in its place (DXVK for d3d9, else
                 * the builtin), never the program's own copy of that name */
                have_file = c < 0 ? (sys_path ? search_dll(bn, path, sizeof path, true) : find_dll(name, path, sizeof path)) : c == 1;
            }
        }
        /* the stub file of a builtin (system32\mscoree.dll, src/builtin_programs.cpp) is not a native DLL;
         * default proxy-eligible builtins only load native proxies placed outside system32/SysWOW64. */
        if (have_file && in_system_dir(path) && (tt_builtin_stub_file(path) || (builtin_only_dll && ovr == OVR_NONE))) have_file = false;
        bool has_builtin = builtin_group(lname) && ovr != OVR_NATIVE_ONLY;
        if (have_file && has_builtin && !by_path && allow_sys_builtin && other_arch_image(path)) have_file = false;   /* the builtin is what system32 has */
        /* a load from outside a scan (a LoadLibrary; the program's start has its own, redist_start_scan): the import
         * closure of the file found, or the name itself (a bare name or system-directory path; a non-system full path
         * that does not exist is a missing file, not a missing runtime, review 73b L6), installed before anything maps,
         * without the loader lock */
        /* (not for a game's amd_ags DLL: the builtin stands in, the file never maps) */
        if (!tt_list_imports && !scan_hits && !loading_exe_imports && loader_lock_depth() == 1 && !(ags && ovr != OVR_NATIVE_ONLY) && tt_redist_automatic()) {
            std::vector<std::string> missing;
            std::vector<scan_file> files;
            std::vector<std::pair<std::string, int>> todo;
            scan_hits = new (std::nothrow) scan_hit_map;
            if (scan_hits) {
                scan_owner.on = true;
                if (have_file) {
                    char *rp = realpath(path, nullptr);
                    files.push_back({ rp ? rp : path, "" });
                    free(rp);
                    std::vector<std::string> imps;
                    file_scan(path, imps, files[0].manifest);
                    for (const std::string &n : imps) todo.push_back({ n, 0 });
                    scan_closure(nullptr, todo, files, missing);
                } else if ((!by_path || sys_path) && !has_builtin && tt_redist_is_trigger(lname)) missing.push_back(lname);
                if (!missing.empty()) {
                    bool installed = scan_install(missing, false);
                    /* the lock was free: another thread may have loaded it meanwhile, also when nothing was installed (a
                     * cancel, or another thread's window owns the entry; review 120 R1: looked up only after an install) */
                    if (!by_path) m = find_live_mod_fast(name, from_apiset);
                    else if (char *rp = have_file ? realpath(path, NULL) : NULL) { m = module_by_file(rp); free(rp); }
                    if (m && !module_dying(m)) return take(m);
                    m = NULL;
                    if (installed && !have_file) {
                        has_builtin = builtin_group(lname) && ovr != OVR_NATIVE_ONLY;
                        char bn[tt::module_name_max]; base_name_lower(name, bn, sizeof bn, false);
                        have_file = (sys_only_disk ? (allow_sys_builtin && search_dll(bn, path, sizeof path, true))
                                                   : sys_path ? search_dll(bn, path, sizeof path, true)
                                                              : find_dll(name, path, sizeof path)) &&
                                    !(in_system_dir(path) && tt_builtin_stub_file(path));
                    }
                }
            }
        }
        /* not found: the runtime that has it installs in the background (a nested load must not wait under the loader
         * lock), or an install this process did not wait for put it on the Path (1: search again) */
        if (!have_file && (!by_path || sys_path) && !has_builtin && !tt_list_imports && tt_redist_dll_missing(lname, loading_exe_imports)) {
            char bn[tt::module_name_max]; base_name_lower(name, bn, sizeof bn, false);
            have_file = (sys_only_disk ? (allow_sys_builtin && search_dll(bn, path, sizeof path, true))
                                       : sys_path ? search_dll(bn, path, sizeof path, true)
                                                  : find_dll(name, path, sizeof path)) &&
                        !(in_system_dir(path) && tt_builtin_stub_file(path));
        }
    }
    /* AMD GPU Services: games ship AMD's amd_ags DLL, which needs AMD's Windows driver; the builtin replaces it
     * (TITANIA_DLLOVERRIDES=amd_ags_x64=n keeps it), as Proton does. The game's file stays the module's name and
     * tells the builtin which AGS interface version the game was built with (src/amd_ags.cpp). */
    char *ags_file = NULL;
    if (!only_builtin && ovr != OVR_NATIVE_ONLY && ags) {
        if (have_file) {
            ags_file = strdup(path);
            free(ags_replaced);
            ags_replaced = strdup(path);
            TT_TRACE("%s: the builtin stands in for %s\n", lname, path);
        }
        have_file = false;
    }
    /* an anti-cheat client DLL the Proton runtime's bridge stands in for (src/anticheat.cpp; TITANIA_EAC, TITANIA_BATTLEYE) */
    char *stands_for = NULL;   /* the game's DLL a bridge is loaded for */
    if (!only_builtin && ovr != OVR_NATIVE_ONLY && (lname[0] == 'e' || lname[0] == 'b')) {
        char (&bridge)[4096] = lp.p->bridge;
        if (tt_anticheat_bridge(lname, have_file ? path : NULL, bridge, sizeof bridge)) {
            if (have_file) stands_for = strdup(path);
            snprintf(path, sizeof path, "%s", bridge);
            have_file = true;
        }
    }
    if (have_file) {
        if (tt_module *o = from_file()) { free(stands_for); return take(o); }
        TT_TRACE("loading native %s from %s\n", name, path);
        /* Microsoft's 64-bit XAudio2 2.0-2.7 keeps heap pointers in 43 bits (Windows 7's 8 TB user space): it runs on the
         * low address-space layout only (src/kernel32.cpp; review 120 L4) */
        extern bool tt_vm_low;
        static bool xa_said;
        if (TT_64 && !tt_vm_low && !strncmp(lname, "xaudio2_", 8) && lname[8] >= '0' && lname[8] <= '7' && !lname[9] && !xa_said) {
            xa_said = true;
            tt_log("%s: Microsoft's 64-bit XAudio2 2.0-2.7 needs program memory below 8 TB, which this process does not have "
                   "(TITANIA_VM_LAYOUT=legacy, an RLIMIT_AS limit or the kernel's legacy layout): it may crash\n", name);
        }
        /* a DLL that LoadLibrary names by its path: read and execute (recorded, sweep428 q1440.rights; other ways are not) */
        const DWORD denied = direct_by_path && !dependency && !sxs_redirect && !no_resolve && !stands_for
                             ? tt_file_own_dacl_denies(path, 0x100021 /* FILE_READ_DATA | FILE_EXECUTE | SYNCHRONIZE */) : 0;
        if (denied) *err = denied;
        else if (loader_lock_depth() == 1) {
            tt_module *mine = map_pe_unlocked(path, err);
            m = by_path ? NULL : find_live_mod_fast(name, from_apiset);   /* another thread was first: its module */
            if (!m) m = from_file();
            if (m) {
                if (mine) drop_image(mine);
                free(stands_for);
                return take(m);
            }
            m = mine || *err ? mine : map_pe(path, err);
        } else m = map_pe(path, err);
        if (m && !strcmp(m->name, "lsteamclient.dll")) {
            extern bool tt_stage_is_owned(const char *unix_path, const char *dst_name, const char *manifest_rel);
            if (tt_stage_is_owned(path, "lsteamclient.dll", TT_64 ? ".titania-proton-dlls-64" : ".titania-proton-dlls-32"))
                m->wine_names = 1;   /* staged into system32/SysWOW64: still Proton's/Titania's bridge */
        }
        if (m && stands_for) {
            /* the module is the game's DLL to the program (GetModuleFileName / GetModuleHandle: the bridge finds the
             * game's Linux library next to that name); its file, and with it its Linux half, is the runtime's */
            if (char *wp = tt_unix_to_win(stands_for)) { tt_heap_free(m->win_path); m->win_path = tt_ldr_dup_win_path(wp); free(wp); }
            const char *sb = strrchr(stands_for, '/');
            sb = sb ? sb + 1 : stands_for;
            if (*sb) {
                size_t i = 0;
                for (; sb[i] && i + 1 < sizeof m->name; i++) m->name[i] = (char)tt_ascii_tolower((unsigned char)sb[i]);
                m->name[i] = 0;
            }
            /* (written in place: these names are short, tt::module_full_name) */
            m->wine_names = 1;   /* a Proton runtime's module: GetProcAddress resolves the wine_* names for it (loader_api.cpp) */
        }
        bool had_stands_for = stands_for != nullptr;
        free(stands_for);
        if (m && direct_by_path && !sxs_redirect && !had_stands_for && name[0] != '/') {
            /* Preserve caller's 8.3 short name or hardlink name in FullDllName (Win11 GetModuleFileName parity).
             * If caller omitted ".dll" on a path whose basename has no '.', append ".dll" before normalizing. */
            const char *sep = strrchr(name, '\\'), *sep2 = strrchr(name, '/');
            if (sep2 && (!sep || sep2 > sep)) sep = sep2;
            const char *base = sep ? sep + 1 : name;
            std::string caller_name(name);
            if (*base && !strchr(base, '.')) caller_name += ".dll";
            WCHAR *wn = tt_u2w(caller_name.c_str(), -1);
            if (wn) {
                typedef DWORD (WINAPI *gfpn_t)(LPCWSTR, DWORD, LPWSTR, LPWSTR *);
                auto gfpn = (gfpn_t)tt_builtin_lookup("kernel32", "GetFullPathNameW");
                if (gfpn) {
                    WCHAR full[256];
                    DWORD fn = gfpn(wn, 256, full, nullptr);
                    if (fn > 0 && fn < 256) {
                        WCHAR *nw = (WCHAR *)tt_heap_alloc((fn + 1) * sizeof(WCHAR), false);
                        if (nw) {
                            memcpy(nw, full, (fn + 1) * sizeof(WCHAR));
                            tt_heap_free(m->win_path);
                            m->win_path = nw;
                        }
                    } else if (fn >= 256) {
                        WCHAR *nw = (WCHAR *)tt_heap_alloc((size_t)fn * sizeof(WCHAR), false);
                        if (nw) {
                            DWORD fn2 = gfpn(wn, fn, nw, nullptr);
                            if (fn2 > 0 && fn2 < fn) {
                                tt_heap_free(m->win_path);
                                m->win_path = nw;
                            } else {
                                tt_heap_free(nw);
                            }
                        }
                    }
                }
                free(wn);
            }
        }
        if (m) {
            /* a program file loaded as a library: as on Windows, decided once here from the header as mapped (a DLL may
             * wipe its header later, review 76 F1), its entry point is not the program's start (bug: LoadLibrary ran the
             * program, whose exit ended the caller), and its imports and TLS are left alone (review 76 F2: no dependency
             * loads or DllMains, no TLS callbacks or slot, a missing import does not fail the load) */
            const IMAGE_NT_HEADERS_N *nth = nt_headers(m->base);
            /* DONT_RESOLVE_DLL_REFERENCES: no imports, TLS or DllMain, also not when it is loaded again later (Windows) */
            m->exe_as_library = !(nth->FileHeader.Characteristics & 0x2000 /* IMAGE_FILE_DLL */) || coreclr_il_image(m) || no_resolve;
            if (m->exe_as_library) m->entry = NULL;
            /* nothing to initialise, ever: init_module_rec leaves it off InInitializationOrderModuleList and without
             * LDRP_PROCESS_ATTACH_CALLED (Windows; bug: it joined the list with no DllMain run) */
            if (no_resolve) m->initialized = true;
            module_link(m, false, dependency);
            /* Win11 26100 keeps LoadReason == LoadReasonDynamicLoad (4) for DONT_RESOLVE_DLL_REFERENCES. */
            if (sxs_redirect && m->ldr) __atomic_fetch_or(&m->ldr->Flags, LDRP_REDIRECTED, __ATOMIC_RELEASE);
            bool skip_imports = m->exe_as_library || steam_redirect(m, path);   /* Proton's lsteamclient bridge for the Windows Steam client */
            if (!skip_imports) d3d_without_device(m);
            DWORD ierr = ERROR_MOD_NOT_FOUND, pre = 0;
            /* the TLS directory only where it will be used (review 116 F5): a program loaded as a library and the
             * redirected Steam client never register theirs, and Windows does not look at it for them either */
            if (!skip_imports && !tls_dir_ok(m->base, m->size, pe_dir(m->base, DIR_TLS))) {
                LOAD_LOG("%s: TLS directory outside the image\n", m->name);
                pre = 193;   /* ERROR_BAD_EXE_FORMAT */
            }
            /* FORCE_INTEGRITY or LOAD_LIBRARY_REQUIRE_SIGNED_TARGET on an image without a certificate:
             * ERROR_INVALID_IMAGE_HASH (Windows; a signed one loads, its signature is not verified here) */
            if (((nth->OptionalHeader.DllCharacteristics & 0x80) || require_signed) && !pe_dir(m->base, 4 /* SECURITY */)->Size) {
                LOAD_LOG("%s: an image that must be signed has no certificate\n", m->name);
                pre = 577;
            }
            /* a subsystem newer than Windows 10 (not for DONT_RESOLVE_DLL_REFERENCES, as on Windows) */
            if (!no_resolve && nth->OptionalHeader.MajorSubsystemVersion > 10) {
                LOAD_LOG("%s: subsystem version %u is newer than this Windows\n", m->name, nth->OptionalHeader.MajorSubsystemVersion);
                pre = 193;
            }
            if (!m->exe_as_library && !dependency && !loading_exe_imports && lacks_load_config(m)) {
                LOAD_LOG("%s: subsystem version 6.3 or newer and no load configuration\n", m->name);
                pre = 193;
            }
            if (pre) ierr = pre;
            bool failed = pre || (!skip_imports && !resolve_imports(m, &ierr));
            /* before protect_sections: AddressOfIndex may lie in a read-only section; unresolved imports: no TLS
             * callbacks either. No static TLS slot left: the load fails, its TLS would alias the program's block */
            if (!failed && !skip_imports && !tls_register(m)) { ierr = 8 /* ERROR_NOT_ENOUGH_MEMORY */; failed = true; }
            if (failed) {
                if (tt_dbg_on) tt_dbg_dll(m, false);   /* (a debugger that attached meanwhile was told of it) */
                module_unlink(m);
                modlist_synchronize();
                drop_refs_to(m);   /* a cycle member it loaded (B in A->B->A) recorded m in its import_deps */
                for (int i = 0; i < m->nfwd_deps; i++) release_and_collect(m->fwd_deps[i]);
                free(m->fwd_deps); m->fwd_deps = NULL; m->nfwd_deps = 0;
                for (int i = 0; i < m->nimport_deps; i++) release_and_collect(m->import_deps[i]);   /* (resolve_imports succeeded) */
                free(m->import_deps); m->import_deps = NULL; m->nimport_deps = 0;
                if (m->ldr) ddag_unlink_and_free(m->ldr->DdagNode);
                tt_heap_free(m->ldr);
                drop_image(m);
                lk_guard.unlock(); *err = ierr; return NULL;
            }
            /* Initialize MSVC /GS SecurityCookie from IMAGE_LOAD_CONFIG_DIRECTORY before sections become read-only. */
            if (!no_resolve) {
                const IMAGE_DATA_DIRECTORY *lcd = pe_dir(m->base, 10 /* IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG */);
                constexpr size_t lc_off = TT_64 ? 0x58u : 0x3Cu;
                if (lcd && lcd->VirtualAddress && lcd->Size >= lc_off + sizeof(uintptr_t) &&
                    lcd->VirtualAddress <= m->size && lc_off + sizeof(uintptr_t) <= m->size - lcd->VirtualAddress) {
                    uint32_t lc_sz = 0;
                    memcpy(&lc_sz, m->base + lcd->VirtualAddress, 4);
                    if (lc_sz >= lc_off + sizeof(uintptr_t)) {
                        uintptr_t cva = 0;
                        memcpy(&cva, m->base + lcd->VirtualAddress + lc_off, sizeof cva);
                        uintptr_t b = (uintptr_t)m->base;
                        if (cva >= b && cva - b <= m->size - sizeof(uintptr_t)) {
                            uintptr_t cur = 0;
                            memcpy(&cur, (const void *)cva, sizeof cur);
                            constexpr uintptr_t def_cookie = TT_64 ? (uintptr_t)0x00002B992DDFA232ULL : (uintptr_t)0xBB40E64Eu;
                            if (cur == def_cookie) {
                                uintptr_t fresh = def_cookie ^ b ^ (uintptr_t)getpid() ^ ((uintptr_t)clock() << 12) ^ 0x5A3C9E17u;
                                if (fresh == def_cookie || !fresh) fresh = def_cookie ^ 0x12345678u;
                                memcpy((void *)cva, &fresh, sizeof fresh);
                            }
                        }
                    }
                }
            }
            protect_sections(m);
            if (!m->initialized && m->ldr && m->ldr->DdagNode)
                __atomic_store_n(&m->ldr->DdagNode->State, LdrModulesReadyToInit, __ATOMIC_RELEASE);
            if (!no_resolve) notify_dll(m, 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */);
        }
    } else if (((builtin_group(lname) && ovr != OVR_NATIVE_ONLY) && (by_path || allow_sys_builtin)) || only_builtin) {
        const char *blname = comctl32_v6 ? "comctl32_v6" : lname;
        if ((m = builtin_by_lname(blname))) add_ref(m);   /* by path: loaded already */
        else {
            nb_ru_id = tt_loader_refs_unsettled_inc();   /* until new_builtin's DLLs are complete, below */
            nb_unsettled = true;
            m = builtin_module(blname, ags_file, dependency);
            bool had_ags = ags_file != nullptr;
            free(ags_file);
            ags_file = nullptr;
            new_builtin = true;
            if (m) notify_dll(m, 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */);
            if (m) builtin_load_deps(m, blname);
            if (m) builtin_richedit_attach(blname);
            if (had_ags) comctl32_v6 = true;   /* sys_file = false below */
        }
    } else {
        *err = ERROR_MOD_NOT_FOUND;
        TT_TRACE("module %s not found\n", name);
    }
    bool sys_file = new_builtin && m && !ags_file && !comctl32_v6;   /* its FullDllName a system32 file, not the game's it replaces */
    free(ags_file);
    /* Ensure pure builtin forwarder targets referenced in synthetic PE EAT forwarder strings are loaded
     * so manual EAT forwarder resolvers calling GetModuleHandle("SHCORE"/"DBGHELP"/"IPHLPAPI"/"USER32")
     * succeed immediately without needing a prior GetProcAddress. */
    if (new_builtin && m) {
        auto ensure_fwd_target = [](const char *target) {
            if (!builtin_by_lname(target)) {
                tt_module *tm = builtin_module(target);
                if (tm) notify_dll(tm, 1 /* LDR_DLL_NOTIFICATION_REASON_LOADED */);
                if (tm) builtin_load_deps(tm, target);
            }
        };
        if (!strcmp(lname, "shlwapi")) { ensure_fwd_target("shcore"); ensure_fwd_target("user32"); }
        else if (!strcmp(lname, "shell32")) { ensure_fwd_target("shcore"); ensure_fwd_target("windows.storage"); }
        else if (!strcmp(lname, "icmp")) { ensure_fwd_target("iphlpapi"); }
        else if (!strcmp(lname, "imagehlp")) { ensure_fwd_target("dbghelp"); }
        /* gdi32 imports win32u (its system calls) on Windows 10+. Fills win32u's system-call table (tt_win32u_init):
         * ~0.8 ms (x64), ~0.65 ms (x86) at start (rev-829) */
        else if (!strcmp(lname, "gdi32")) ensure_fwd_target("win32u");
    }
    if (nb_unsettled) {
        nb_unsettled = false;
        tt_loader_refs_unsettled_dec(nb_ru_id);
    }
    if (keep_locked && m && !m->builtin) lk_guard.handoff(keep_locked_undo);
    else lk_guard.unlock();
    /* dcomp.dll loaded by a running program: composition swapchains are ours from now on (Godot makes its swapchain
     * before its DComp device: review 107 R-L7). For a load-time import (before processes_attached), defer until
     * tt_process_attach_all finishes and releases tt_loader_lock (GFX-22). */
    if (new_builtin && !strcmp(lname, "dcomp")) {
        extern void tt_dcomp_attach(void);
        if (__atomic_load_n(&processes_attached, __ATOMIC_SEQ_CST)) {
            tt_dcomp_attach();
        } else {
            __atomic_store_n(&dcomp_attach_pending, true, __ATOMIC_SEQ_CST);
            if (__atomic_load_n(&processes_attached, __ATOMIC_SEQ_CST) &&
                __atomic_exchange_n(&dcomp_attach_pending, false, __ATOMIC_SEQ_CST))
                tt_dcomp_attach();
        }
    }
    /* builtin_programs.cpp. After this load's unlock, but tt_loader_lock is recursive: a nested load (an import) still
     * runs this under the outer load's lock; a fast check for nearly every builtin (image_dlls, the cached stamp) */
    if (sys_file) { extern void tt_builtin_image_ensure(const char *lname); tt_builtin_image_ensure(lname); }
    return m;
}
tt_module *tt_load_library(const char *name, DWORD *err) { return tt_load_library_impl(name, err, nullptr); }

/* ------------------------------------------------------------------ exports */

static void *find_export(tt_module *m, const char *name, WORD ordinal, int depth, bool program = false, int hint = -1);

/* "dll.name" / "dll.#ord" exported by m. As on Windows the target DLL becomes a dependency of m: loaded
 * (one reference) the first time one of m's forwarders names it, released when m unloads. */
static bool init_module(tt_module *m, void *attach_reserved = nullptr);
struct FwdEntry { tt_module *owner; tt_module *target; bool owned_ref; };
static __thread std::vector<FwdEntry> *fwd_sink;   /* active tt_get_proc_address: targets newly loaded by forwarders */
struct FwdAttachGuard {
    std::vector<FwdEntry> targets;
    std::vector<FwdEntry> *prev;
    bool active;
    FwdAttachGuard() : prev(fwd_sink), active(true) { fwd_sink = &targets; }
    ~FwdAttachGuard() { attach(); }
    bool attach()
    {
        if (active) { fwd_sink = prev; active = false; }
        if (targets.empty()) return true;
        std::vector<FwdEntry> local;
        local.swap(targets);
        bool ok = true;
        tt::LoaderUnwindLock l;
        loader_mirror_enter();
        for (const FwdEntry &e : local) {
            if (!init_module(e.target) || e.target->init_failed) ok = false;
        }
        loader_mirror_leave();
        for (const FwdEntry &e : local) {
            if (e.target->init_failed && e.owned_ref && e.owner) {
                int k = 0;
                bool removed = false;
                for (int i = 0; i < e.owner->nfwd_deps; i++) {
                    if (!removed && e.owner->fwd_deps[i] == e.target) { removed = true; continue; }
                    e.owner->fwd_deps[k++] = e.owner->fwd_deps[i];
                }
                e.owner->nfwd_deps = k;
                if (removed) release_and_collect(e.target);
            }
            release_and_collect(e.target);   /* a DllMain may have dropped the last outside ref on a cycle */
        }
        return ok;
    }
};

/* the module a chain of forwarders started at (a -> b.f -> c.g): it holds every target of the chain, b holds no
 * reference to c (Windows: freeing a unloads a, then c, then b; bug: b held c, so c went last) */
static tt::FiberVal<tt_module *> fwd_owner;
__thread bool tt_fwd_loop_err;
struct fwd_visit {
    tt_module *m;
    const char *name;
    WORD ord;
    const fwd_visit *prev;
};
static tt::FiberVal<const fwd_visit *> fwd_visited;
static void *resolve_forwarder_target(tt_module *m, const char *dll, const char *name, WORD ordinal, int depth)
{
    if (tt_stack_ends(65536)) { tt_fwd_loop_err = true; return NULL; }
    tt_module *cur_owner = fwd_owner.get();
    tt_module *const owner = depth && cur_owner ? cur_owner : m;
    const char *orig_dll = dll;
    bool from_apiset = false;
    char apiset_lname[128];
    base_name_lower(dll, apiset_lname, sizeof apiset_lname, true);
    if (is_apiset_name(apiset_lname)) {
        const char *host_dll = apiset_resolve_host_dll(apiset_lname);
        if (!host_dll) return NULL;
        /* Windows' schema: a set that kernel32 hosts is kernelbase's when kernel32 itself asks */
        const bool own = m->builtin && !strcmp(m->name, "kernel32.dll") && !strcmp(host_dll, "kernel32.dll");
        dll = own ? "kernelbase.dll" : host_dll;
        from_apiset = !own;
    }
    tt_module *t;
    {
        tt::LoaderUnwindLock l;
        t = find_live_mod_fast(dll, from_apiset);
        bool have = t == m || t == owner;
        for (int i = 0; t && !have && i < owner->nfwd_deps; i++) have = owner->fwd_deps[i] == t;
        if (!have && (t = tt_load_library(from_apiset ? orig_dll : dll, NULL))) {
            bool dup = (t == m || t == owner);
            for (int i = 0; !dup && i < owner->nfwd_deps; i++) dup = owner->fwd_deps[i] == t;
            if (dup) {
                release_module(t);
                if (t != m && fwd_sink && !t->initialized) { module_ref(t); fwd_sink->push_back({ owner, t, false }); }
            } else {
                tt_module **n = (tt_module **)realloc(owner->fwd_deps, (size_t)(owner->nfwd_deps + 1) * sizeof *n);
                if (n) {
                    if (!t->initialized) __atomic_store_n(&forwarder_unattached, true, __ATOMIC_RELEASE);
                    forwarder_edge(owner, t);
                    owner->fwd_deps = n; n[owner->nfwd_deps++] = t;
                    if (fwd_sink) { module_ref(t); fwd_sink->push_back({ owner, t, true }); }
                } else { release_module(t); t = NULL; }
            }
        } else if (t && t != m && fwd_sink && !t->initialized) {
            module_ref(t);
            ldr_sync_refs(t);
            fwd_sink->push_back({ owner, t, false });
        }
    }
    if (!t) return NULL;
    for (const fwd_visit *v = fwd_visited.get(); v; v = v->prev) {
        if (v->m == t && ((name && v->name && !strcmp(v->name, name)) || (!name && !v->name && v->ord == ordinal))) {
            tt_fwd_loop_err = true;
            return NULL;
        }
    }
    const fwd_visit *prev_v = fwd_visited.get();
    fwd_visit cur{ t, name, ordinal, prev_v };
    if (!fwd_visited.set(&cur)) return NULL;
    tt_module *prev = fwd_owner.get();
    fwd_owner.set(owner);
    void *r = find_export(t, name, ordinal, depth + 1);
    fwd_owner.set(prev);
    fwd_visited.set(prev_v);
    return r;
}
static void *resolve_forwarder(tt_module *m, const char *fwd, int depth)
{
    const char *dot = strrchr(fwd, '.');
    if (!dot || dot == fwd) return NULL;
    if (tt_stack_ends(65536)) { tt_fwd_loop_err = true; return NULL; }
    size_t dlen = (size_t)(dot - fwd);
    std::string dll(fwd, dlen);
    /* Dotted forwarder DLL names (e.g. foo.bar.Export) omit ".dll", while search_dll only appends
     * ".dll" when the base name contains no dot. Append ".dll" unless it already ends in ".dll". */
    if (dll.find('.') != std::string::npos && (dlen < 4 || strcasecmp(dll.c_str() + dlen - 4, ".dll") != 0))
        dll += ".dll";
    if (dot[1] == '#') {
        const char *p = dot + 2;
        if (*p < '0' || *p > '9') return NULL;
        unsigned long ord = 0;
        for (; *p; p++) {
            if (*p < '0' || *p > '9') return NULL;
            ord = ord * 10u + (unsigned long)(*p - '0');
            if (ord > 0xFFFFu) return NULL;
        }
        if (!ord) return NULL;
        return resolve_forwarder_target(m, dll.c_str(), NULL, (WORD)ord, depth);
    }
    return resolve_forwarder_target(m, dll.c_str(), dot + 1, 0, depth);
}

/* TITANIA_RELAY=1: builtin functions handed to PE code go through a trampoline that records
 * their name in a ring buffer (no call, only r10/r11/rax and flags, which the Windows x64
 * convention lets a callee clobber); tt_relay_dump prints the most recent calls. */
extern int tt_relay_ring_on;
namespace {
struct relay_ring { uint64_t idx; const char *names[4096]; uint32_t tids[4096]; };
relay_ring *relay;
/* the thread's own last calls as well, which busy siblings cannot evict from the shared ring (BO4: spinning network
 * threads overwrote all 4096 slots within 25 ms before the guard thread's exit). Initial-exec TLS of the executable:
 * the trampolines reach it at a fixed offset from the host thread pointer (%fs x64, %gs i386), no call, no lock. */
/* 1024: AoE3:DE's D3D11 teardown pushed the cause of its "Initialization Failed" out of 128. A call that repeats the
 * newest entry only counts it up (reps: further calls), so a loop (anti-tamper's NtReadVirtualMemory) takes one slot */
enum { RELAY_MINE = 1024, RELAY_TRAMP = 176 /* relay_wrap's trampoline: x64 <= 165 B, i386 <= 145 B */ };
struct relay_tring { uint32_t idx; const char *names[RELAY_MINE]; uint32_t reps[RELAY_MINE]; };
thread_local relay_tring *relay_mine_ptr __attribute__((tls_model("initial-exec")));
pthread_key_t relay_mine_key;
pthread_once_t relay_mine_key_once = PTHREAD_ONCE_INIT;
static void relay_mine_dtor(void *p) { __atomic_store_n(&relay_mine_ptr, nullptr, __ATOMIC_RELEASE); free(p); }
void relay_mine_key_init(void) { pthread_key_create(&relay_mine_key, relay_mine_dtor); }
relay_tring *relay_mine_ensure(void)
{
    relay_tring *rm = relay_mine_ptr;
    if (__builtin_expect(rm != nullptr, 1)) return rm;
    pthread_once(&relay_mine_key_once, relay_mine_key_init);
    rm = (relay_tring *)calloc(1, sizeof *rm);
    if (!rm) return nullptr;
    pthread_setspecific(relay_mine_key, rm);
    relay_mine_ptr = rm;
    return rm;
}
intptr_t relay_mine_ptr_off()
{
    uintptr_t tp;
#ifdef __x86_64__
    __asm__("mov %%fs:0, %0" : "=r"(tp));
#else
    __asm__("mov %%gs:0, %0" : "=r"(tp));
#endif
    return (intptr_t)((uintptr_t)&relay_mine_ptr - tp);
}
int relay_on = -1;
/* a DLL name for relay_entry, kept for the process: one copy per name */
const char *relay_intern(const char *dll)
{
    static std::vector<const char *> names;
    if (!dll) dll = "";
    for (const char *n : names) if (!strcasecmp(n, dll)) return n;
    const char *n = strdup(dll);
    if (!n) return "";
    names.push_back(n);
    return n;
}
pthread_mutex_t relay_lock = PTHREAD_MUTEX_INITIALIZER;
/* one trampoline per function and DLL name (the label); dll interned whole (review 258 M2: a char[24] cut api-set names,
 * so they never matched again and every lookup made a new trampoline) */
struct relay_entry { void *target; void *tramp; const char *dll; uint8_t size; };
std::vector<relay_entry> relay_cache;
uint8_t *relay_pool; size_t relay_used, relay_cap;
}
static unsigned ordinal_or(WORD o) { return o; }
/* the relay's trampoline pools (lock-free, async-signal-safe; sized for no_memfd per-page fallback too):
 * tt_code_name says "relay" for an address in one */
static constexpr int RELAY_MAX_POOLS = 4096;
static struct { uintptr_t at; size_t n; } relay_pools[RELAY_MAX_POOLS]; static int relay_npools;
static int relay_pool_fd = -1;
static size_t relay_filled;
static bool relay_no_memfd;
#ifndef MFD_NOEXEC_SEAL
#define MFD_NOEXEC_SEAL 0x0008U
#endif
static void relay_pool_note(uint8_t *p, size_t n)
{
    if (relay_npools < RELAY_MAX_POOLS) { relay_pools[relay_npools] = { (uintptr_t)p, n }; __atomic_store_n(&relay_npools, relay_npools + 1, __ATOMIC_RELEASE); }
    tt_vm_hide_range(p, n);
}
/* W^X relay slot allocation (under relay_lock): pools live in an RX memfd mapping; each trampoline is written
 * through a temporary RW alias of just its page(s) and unmapped right after, so Titania never leaves anonymous
 * RWX pages mapped. Fallback without memfd: one page per trampoline, written RW then mprotect'd RX. */
struct relay_slot { uint8_t *rx, *w, *wmap; size_t wlen; bool is_memfd; };
static bool relay_alloc_slot(size_t slot_size, relay_slot *out)
{
    size_t page = (size_t)sysconf(_SC_PAGESIZE);
    if (!relay_no_memfd && (!relay_pool || relay_used + slot_size > relay_cap)) {
        size_t cap = 1 << 20;
#ifndef MFD_EXEC
#define MFD_EXEC 0x0010U
#endif
        int fd = memfd_create("titania-relay", MFD_CLOEXEC | MFD_EXEC);
        if (fd < 0 && errno == EINVAL) fd = memfd_create("titania-relay", MFD_CLOEXEC);
        void *x = MAP_FAILED;
        /* Reserve 1 MiB virtual pool with ftruncate; commit pages lazily via tt_fd_fill below. */
        int ft = -1;
        if (fd >= 0) { do { ft = ftruncate(fd, (off_t)cap); } while (ft < 0 && errno == EINTR); }
        if (fd >= 0 && ft == 0) x = tt_vm_mmap_user(cap, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
        if (x == MAP_FAILED) { if (fd >= 0) close(fd); relay_no_memfd = true; }
        else {
            if (relay_pool_fd >= 0) close(relay_pool_fd);   /* full pool stays mapped RX: its trampolines are live */
            relay_pool = (uint8_t *)x; relay_pool_fd = fd; relay_cap = cap; relay_used = 0; relay_filled = 0;
            relay_pool_note(relay_pool, relay_cap);
        }
    }
    if (!relay_no_memfd) {
        size_t off = relay_used & ~(page - 1);
        size_t delta = relay_used - off;
        size_t wlen = (delta + slot_size + page - 1) & ~(page - 1);
        if (off + wlen > relay_filled) {
            if (!tt_fd_fill(relay_pool_fd, off + wlen)) return false;
            relay_filled = off + wlen;
        }
#ifdef __x86_64__
        extern bool tt_anticheat_eos_game(void);
        void *m = tt_anticheat_eos_game()
            ? (void *)syscall(SYS_mmap, (void *)nullptr, wlen, PROT_READ | PROT_WRITE, MAP_SHARED, relay_pool_fd, (off_t)off)
            : mmap(NULL, wlen, PROT_READ | PROT_WRITE, MAP_SHARED, relay_pool_fd, (off_t)off);
#else
        void *m = mmap(NULL, wlen, PROT_READ | PROT_WRITE, MAP_SHARED, relay_pool_fd, (off_t)off);
#endif
        if (m == MAP_FAILED) return false;
        out->rx = relay_pool + relay_used;
        out->w = (uint8_t *)m + delta;
        out->wmap = (uint8_t *)m;
        out->wlen = wlen;
        out->is_memfd = true;
        relay_used += slot_size;
        return true;
    }
    void *m = tt_vm_mmap_user(page, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
    if (m == MAP_FAILED) return false;
    out->rx = out->w = out->wmap = (uint8_t *)m;
    out->wlen = page;
    out->is_memfd = false;
    return true;
}
static bool relay_commit_slot(const relay_slot &s)
{
    if (s.is_memfd) { munmap(s.wmap, s.wlen); return true; }
    if (tt_eos_mprotect(s.wmap, s.wlen, PROT_READ | PROT_EXEC) != 0) { munmap(s.wmap, s.wlen); return false; }
    relay_pool_note(s.wmap, s.wlen);
    return true;
}
static bool in_relay_pool(const void *a, uintptr_t *off)
{
    int n = __atomic_load_n(&relay_npools, __ATOMIC_ACQUIRE);
    for (int i = 0; i < n; i++)
        if ((uintptr_t)a - relay_pools[i].at < relay_pools[i].n) { *off = (uintptr_t)a - relay_pools[i].at; return true; }
    return false;
}
/* pc is in a trampoline: host code to the fault handlers, it reads the host's thread data. Right in a signal handler, also one that
 * stops relay_pool_note: a pool is in the table before a trampoline in it is handed out, its entry is written before the count
 * that shows it and never again, and no pool in the table is ever unmapped. */
bool tt_relay_code(uintptr_t pc) { uintptr_t off; return in_relay_pool((const void *)pc, &off); }
static void relay_cache_add(relay_entry e)
{
    if (relay_cache.empty() || (uintptr_t)relay_cache.back().tramp < (uintptr_t)e.tramp) {
        relay_cache.push_back(e);
        return;
    }
    auto it = std::lower_bound(relay_cache.begin(), relay_cache.end(), (uintptr_t)e.tramp,
        [](const relay_entry &a, uintptr_t k) { return (uintptr_t)a.tramp < k; });
    relay_cache.insert(it, e);
}
static bool relay_lookup(const void *addr, const char **dll, void **target)
{
    uintptr_t off;
    if (!in_relay_pool(addr, &off)) return false;
    tt::SysvScopedLock l(relay_lock);
    uintptr_t a = (uintptr_t)addr;
    auto it = std::upper_bound(relay_cache.begin(), relay_cache.end(), a,
        [](uintptr_t k, const relay_entry &e) { return k < (uintptr_t)e.tramp; });
    if (it == relay_cache.begin()) return false;
    --it;
    if (a - (uintptr_t)it->tramp < it->size) {
        *dll = it->dll;
        *target = it->target;
        return true;
    }
    return false;
}
/* TITANIA_RELAY=count: a call counter per function instead of the ring; tt_relay_counts_dump
 * prints the busiest ones at exit (profiling without perf) */
struct relay_counter { const char *name; uint64_t n; };
static std::vector<relay_counter *> relay_counters;
static void *relay_count_wrap(void *target, const char *dll, const char *name, WORD ord)
{
    relay_slot sl;
    if (!relay_alloc_slot(32, &sl)) return target;
    char label[160];
    if (name) snprintf(label, sizeof label, "%s!%s", dll, name); else snprintf(label, sizeof label, "%s!#%u", dll, ordinal_or(ord));
    char *dup = strdup(label);
    relay_counter *rc = dup ? new (std::nothrow) relay_counter{ dup, 0 } : nullptr;
    if (!rc) { free(dup); munmap(sl.wmap, sl.wlen); return target; }
    relay_counters.push_back(rc);
    uint8_t *t = sl.rx;
    uint8_t *c = sl.w;
#ifdef __x86_64__
    auto imm64 = [&](uint64_t v) { memcpy(c, &v, 8); c += 8; };
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)&rc->n);               /* mov r11, &counter */
    *c++ = 0xF0; *c++ = 0x49; *c++ = 0xFF; *c++ = 0x03;                         /* lock inc qword [r11] */
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)target);               /* mov r11, target */
    *c++ = 0x41; *c++ = 0xFF; *c++ = 0xE3;                                       /* jmp r11 */
#else
    auto imm32 = [&](uint32_t v) { memcpy(c, &v, 4); c += 4; };
    uint32_t lo = (uint32_t)(uintptr_t)&rc->n;
    *c++ = 0xF0; *c++ = 0x83; *c++ = 0x05; imm32(lo); *c++ = 1;                 /* lock add dword [counter], 1 */
    *c++ = 0xF0; *c++ = 0x83; *c++ = 0x15; imm32(lo + 4); *c++ = 0;             /* lock adc dword [counter+4], 0 */
    *c++ = 0xE9; imm32((uint32_t)((uintptr_t)target - ((uintptr_t)t + (size_t)(c - sl.w) + 4))); /* jmp target */
#endif
    if (!relay_commit_slot(sl)) return target;
    relay_cache_add(relay_entry{ target, t, relay_intern(dll), 32 });
    return t;
}
void tt_relay_counts_dump(void)
{
    if (relay_on != 2) return;
    tt::SysvScopedLock l(relay_lock);
    std::vector<relay_counter *> v = relay_counters;
    std::sort(v.begin(), v.end(), [](relay_counter *a, relay_counter *b) { return a->n > b->n; });
    uint64_t total = 0; for (auto *r : v) total += r->n;
    tt_log("relay counts: %llu calls\n", (unsigned long long)total);
    const char *lim = getenv("TITANIA_RELAY_DUMP_N");
    size_t max = lim ? (size_t)atoi(lim) : 40;
    for (size_t i = 0; i < v.size() && i < max && v[i]->n; i++) tt_log("  %12llu  %s\n", (unsigned long long)v[i]->n, v[i]->name);
}
/* TITANIA_RELAY_DUMP_SECS=N: dump the counts after N seconds too (for programs killed, not exited) */
static void *relay_dump_timer(void *arg) { sleep((unsigned)(uintptr_t)arg); tt_relay_counts_dump(); return NULL; }
static void relay_start_timer(void)
{
    const char *s = getenv("TITANIA_RELAY_DUMP_SECS");
    if (!s || atoi(s) <= 0) return;
    pthread_t t; pthread_attr_t a; pthread_attr_init(&a); pthread_attr_setdetachstate(&a, PTHREAD_CREATE_DETACHED);
    pthread_create(&t, &a, relay_dump_timer, (void *)(uintptr_t)atoi(s));
    pthread_attr_destroy(&a);
}
static bool relay_enabled(void)
{
    if (relay_on < 0) { const char *r = getenv("TITANIA_RELAY"); relay_on = (!r || !*r || !strcmp(r, "0")) ? 0 : !strcmp(r, "count") ? 2 : 1; if (relay_on == 2) relay_start_timer(); }
    return relay_on > 0;
}
/* Custom-ABI / context-sensitive exports (-norelay in Wine): relay trampolines clobber
 * R10/R11/RAX/RFLAGS (x64) or EFLAGS (i386), which breaks __chkstk/_chkstk/_alloca_probe,
 * RtlCaptureContext, and KiUserExceptionDispatcher. */
extern "C" void tt_RtlCaptureContext(void *);
extern "C" void tt_KiUserExceptionDispatcher(void);
#ifdef __x86_64__
extern "C" void tt___chkstk(void);
#else
extern "C" void tt__chkstk(void);
extern "C" void tt__alloca_probe(void);
#endif
#ifndef __x86_64__
static bool is_i386_fpconv_name(const char *n)
{
    return !strcmp(n, "_ftol") || !strcmp(n, "_ftol2") || !strcmp(n, "_ftol2_sse") || !strcmp(n, "_ftol2_sse_excpt");
}
#endif
static bool relay_norelay(void *target, const char *name)
{
    if (name && (tt_str_is(name, "__chkstk") || tt_str_is(name, "_chkstk") ||
                 tt_str_is(name, "_alloca_probe") || tt_str_is(name, "_alloca_probe_16") ||
                 tt_str_is(name, "_alloca_probe_8") || tt_str_is(name, "RtlCaptureContext") ||
                 tt_str_is(name, "KiUserExceptionDispatcher") || tt_str_is(name, "KiUserApcDispatcher") ||
                 tt_str_is(name, "LdrInitializeThunk") || tt_str_is(name, "RtlUserThreadStart") ||
                 tt_str_is(name, "DbgUserBreakPoint") || tt_str_is(name, "DbgBreakPoint")))
        return true;
#ifndef __x86_64__
    if (name && is_i386_fpconv_name(name)) return true;
#endif
    if (target == (void *)tt_RtlCaptureContext || target == (void *)tt_RtlUserThreadStart ||
        target == (void *)tt_KiUserExceptionDispatcher) return true;
#ifdef __x86_64__
    if (target == (void *)tt___chkstk || target == (void *)tt_RtlDispatchException) return true;
#else
    if (target == (void *)tt__chkstk || target == (void *)tt__alloca_probe) return true;
#endif
    return false;
}
/* very frequent calls that say nothing about what a program checks: kept out of the shared 4096-slot ring at record
 * time (TITANIA_RELAY=1; count mode still counts them), else threads spinning in the CRT allocator evict every other
 * thread's history before a crash dump (BO4 guard thread); the dump filters the syscall notes the same way.
 * Async-signal-safe: label is "dll!name" or a system call name */
static bool relay_noise(const char *label)
{
    static const char *const sub[] = { "!GetLastError", "!SetLastError", "SRWLock", "!timeGetTime", "!FlsGetValue", "!TlsGetValue", "!TlsSetValue",
        "!GetCurrentThreadId", "!GetCurrentProcessId", "!InitOnceExecuteOnce", "CriticalSection", "!QueryPerformanceCounter", "ConditionVariable",
        "!GetTickCount", "!HeapAlloc", "!HeapFree", "!HeapReAlloc", "!HeapSize", "!GetProcessHeap", "!RtlCaptureStackBackTrace", "!FlsSetValue",
        "!RtlAllocateHeap", "!RtlFreeHeap", "!RtlReAllocateHeap", "!RtlSizeHeap", "!RtlSetLastWin32Error", "!RtlGetLastWin32Error" };
    static const char *const crt[] = { "malloc", "free", "calloc", "realloc", "_malloc_crt", "_free_base", "memset", "memcpy",
        "memmove", "memcmp", "strlen", "wcslen", "_aligned_malloc", "_aligned_free" };   /* whole names: "free" is not ws2_32's freeaddrinfo */
    for (const char *z : sub) if (strstr(label, z)) return true;
    const char *fn = strrchr(label, '!');
    if (!fn) return false;
    for (const char *z : crt) if (!strcmp(fn + 1, z)) return true;
    return false;
}
static void *relay_wrap(void *target, const char *dll, const char *name, WORD ord)
{
    /* code only: a data export (ntdll's __wine_unix_call_dispatcher, the CRT's variables) is read, not called; a
     * trampoline in its place reads as a garbage pointer (topic 268: winecrt0's jmp through it faulted) */
    if (!relay_enabled() || !tt_code_is_titania(target) || relay_norelay(target, name)) return target;
    tt::SysvScopedLock l(relay_lock);
    /* per DLL: a function ntdll, kernel32 and kernelbase all list (their export directories, built at load under
     * TITANIA_RELAY=1) is named after the DLL the program took it from */
    for (relay_entry &e : relay_cache) if (e.target == target && !strcasecmp(e.dll, dll ? dll : "")) return e.tramp;
    if (relay_on == 2) return relay_count_wrap(target, dll, name, ord);
    relay_ring *r = __atomic_load_n(&relay, __ATOMIC_RELAXED);
    if (!r) {
        r = (relay_ring *)calloc(1, sizeof *r);
        __atomic_store_n(&relay, r, __ATOMIC_RELEASE);
        __atomic_store_n(&tt_relay_ring_on, r != nullptr, __ATOMIC_RELEASE);   /* syscall.cpp records into it from now */
    }
    if (!r) return target;
    char label[160];
    if (name) snprintf(label, sizeof label, "%s!%s", dll, name); else snprintf(label, sizeof label, "%s!#%u", dll, ordinal_or(ord));
    if (relay_noise(label)) return target;
    relay_slot sl;
    if (!relay_alloc_slot(RELAY_TRAMP, &sl)) return target;
    const char *n = strdup(label);
    relay_mine_ensure();
    const int32_t mine_ptr = (int32_t)relay_mine_ptr_off();
    const int32_t mine_names = (int32_t)offsetof(relay_tring, names), mine_reps = (int32_t)offsetof(relay_tring, reps);
    uint8_t *t = sl.rx;
    uint8_t *c = sl.w;
#ifndef __x86_64__   /* x86: ring { u64 idx; names[4096] at 8; tids[4096] at 0x4008 } */
    auto imm32 = [&](uint32_t v) { memcpy(c, &v, 4); c += 4; };
    uint32_t ring = (uint32_t)(uintptr_t)r;
    *c++ = 0x50; *c++ = 0x51;                                                   /* push eax; push ecx */
    *c++ = 0xB8; imm32(1);                                                       /* mov eax, 1 */
    *c++ = 0xF0; *c++ = 0x0F; *c++ = 0xC1; *c++ = 0x05; imm32(ring);            /* lock xadd [ring], eax */
    *c++ = 0x25; imm32(0xFFF);                                                   /* and eax, 0xfff */
    /* write tid before name (TSO store order), matching tt_relay_note */
    *c++ = 0x64; *c++ = 0x8B; *c++ = 0x0D; imm32(0x24);                         /* mov ecx, fs:[0x24] (TEB thread id) */
    *c++ = 0x89; *c++ = 0x0C; *c++ = 0x85; imm32(ring + 0x4008);                /* mov [eax*4+tids], ecx */
    *c++ = 0xC7; *c++ = 0x04; *c++ = 0x85; imm32(ring + 8); imm32((uint32_t)(uintptr_t)n);   /* mov [eax*4+names], name */
    *c++ = 0x65; *c++ = 0x8B; *c++ = 0x0D; imm32((uint32_t)mine_ptr);           /* mov ecx, gs:[mine_ptr] (gs:[0] may be the program's: util/sig_entry.h) */
    *c++ = 0x85; *c++ = 0xC9;                                                    /* test ecx, ecx */
    *c++ = 0x74; uint8_t *jnull32 = c++;                                         /* jz done */
    *c++ = 0x8B; *c++ = 0x01;                                                    /* mov eax, [ecx] (idx) */
    *c++ = 0x48;                                                                 /* dec eax */
    *c++ = 0x25; imm32(RELAY_MINE - 1);                                          /* and eax, RELAY_MINE - 1 (the newest) */
    *c++ = 0x81; *c++ = 0xBC; *c++ = 0x81; imm32((uint32_t)mine_names); imm32((uint32_t)(uintptr_t)n);   /* cmp [ecx+eax*4+names], name */
    *c++ = 0x75; uint8_t *jnew32 = c++;                                          /* jne new */
    *c++ = 0xFF; *c++ = 0x84; *c++ = 0x81; imm32((uint32_t)mine_reps);          /* inc dword [ecx+eax*4+reps] */
    *c++ = 0xEB; uint8_t *jdone32 = c++;                                         /* jmp done */
    *jnew32 = (uint8_t)(c - jnew32 - 1);
    *c++ = 0xB8; imm32(1);                                                       /* new: mov eax, 1 */
    *c++ = 0x0F; *c++ = 0xC1; *c++ = 0x01;                                      /* xadd [ecx], eax */
    *c++ = 0x25; imm32(RELAY_MINE - 1);                                          /* and eax, RELAY_MINE - 1 */
    *c++ = 0xC7; *c++ = 0x84; *c++ = 0x81; imm32((uint32_t)mine_reps); imm32(0);   /* mov dword [ecx+eax*4+reps], 0 */
    *c++ = 0xC7; *c++ = 0x84; *c++ = 0x81; imm32((uint32_t)mine_names); imm32((uint32_t)(uintptr_t)n);   /* mov [ecx+eax*4+names], name */
    *jnull32 = (uint8_t)(c - jnull32 - 1);
    *jdone32 = (uint8_t)(c - jdone32 - 1);
    *c++ = 0x59; *c++ = 0x58;                                                   /* done: pop ecx; pop eax */
    *c++ = 0xE9; imm32((uint32_t)((uintptr_t)target - ((uintptr_t)t + (size_t)(c - sl.w) + 4))); /* jmp target */
    if (!relay_commit_slot(sl)) return target;
    relay_cache_add(relay_entry{ target, t, relay_intern(dll), RELAY_TRAMP });
    return t;
#endif
    auto imm64 = [&](uint64_t v) { memcpy(c, &v, 8); c += 8; };
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)r);                     /* mov r11, ring */
    *c++ = 0xB8; *c++ = 1; *c++ = 0; *c++ = 0; *c++ = 0;                         /* mov eax, 1 */
    *c++ = 0xF0; *c++ = 0x49; *c++ = 0x0F; *c++ = 0xC1; *c++ = 0x03;             /* lock xadd [r11], rax */
    *c++ = 0x25; *c++ = 0xFF; *c++ = 0x0F; *c++ = 0; *c++ = 0;                   /* and eax, 0xfff */
    /* write tid before name (TSO store order), matching tt_relay_note */
    *c++ = 0x65; *c++ = 0x44; *c++ = 0x8B; *c++ = 0x14; *c++ = 0x25; *c++ = 0x48; *c++ = 0; *c++ = 0; *c++ = 0;   /* mov r10d, gs:[0x48] (TEB thread id) */
    *c++ = 0x45; *c++ = 0x89; *c++ = 0x94; *c++ = 0x83; *c++ = 0x08; *c++ = 0x80; *c++ = 0; *c++ = 0;              /* mov [r11 + rax*4 + 0x8008], r10d */
    *c++ = 0x49; *c++ = 0xBA; imm64((uint64_t)(uintptr_t)n);                     /* mov r10, name */
    *c++ = 0x4D; *c++ = 0x89; *c++ = 0x54; *c++ = 0xC3; *c++ = 0x08;             /* mov [r11 + rax*8 + 8], r10 */
    auto disp32 = [&](int32_t v) { memcpy(c, &v, 4); c += 4; };
    *c++ = 0x64; *c++ = 0x4C; *c++ = 0x8B; *c++ = 0x1C; *c++ = 0x25; disp32(mine_ptr);   /* mov r11, fs:[mine_ptr] (fs:[0] may be the program's: util/sig_entry.h) */
    *c++ = 0x4D; *c++ = 0x85; *c++ = 0xDB;                                       /* test r11, r11 */
    *c++ = 0x74; uint8_t *jnull = c++;                                           /* jz done */
    *c++ = 0x41; *c++ = 0x8B; *c++ = 0x03;                                       /* mov eax, [r11] (idx) */
    *c++ = 0xFF; *c++ = 0xC8;                                                    /* dec eax */
    *c++ = 0x25; disp32(RELAY_MINE - 1);                                         /* and eax, RELAY_MINE - 1 (the newest) */
    *c++ = 0x4D; *c++ = 0x39; *c++ = 0x94; *c++ = 0xC3; disp32(mine_names);       /* cmp [r11 + rax*8 + names], r10 */
    *c++ = 0x75; uint8_t *jnew = c++;                                            /* jne new */
    *c++ = 0x41; *c++ = 0xFF; *c++ = 0x84; *c++ = 0x83; disp32(mine_reps);        /* inc dword [r11 + rax*4 + reps] */
    *c++ = 0xEB; uint8_t *jdone = c++;                                           /* jmp done */
    *jnew = (uint8_t)(c - jnew - 1);
    *c++ = 0xB8; *c++ = 1; *c++ = 0; *c++ = 0; *c++ = 0;                         /* new: mov eax, 1 */
    *c++ = 0x41; *c++ = 0x0F; *c++ = 0xC1; *c++ = 0x03;                          /* xadd [r11], eax */
    *c++ = 0x25; disp32(RELAY_MINE - 1);                                         /* and eax, RELAY_MINE - 1 */
    *c++ = 0x41; *c++ = 0xC7; *c++ = 0x84; *c++ = 0x83; disp32(mine_reps); disp32(0);   /* mov dword [r11 + rax*4 + reps], 0 */
    *c++ = 0x4D; *c++ = 0x89; *c++ = 0x94; *c++ = 0xC3; disp32(mine_names);       /* mov [r11 + rax*8 + names], r10 */
    *jnull = (uint8_t)(c - jnull - 1);
    *jdone = (uint8_t)(c - jdone - 1);
    *c++ = 0x49; *c++ = 0xBB; imm64((uint64_t)(uintptr_t)target);               /* mov r11, target */
    *c++ = 0x41; *c++ = 0xFF; *c++ = 0xE3;                                       /* jmp r11 */
    if (!relay_commit_slot(sl)) return target;
    relay_cache_add(relay_entry{ target, t, relay_intern(dll), RELAY_TRAMP });
    return t;
}
/* Allocate per-thread relay_mine only when TITANIA_RELAY=1 (called from process.cpp thread_bind). */
void tt_relay_thread_init(void)
{
    if (__builtin_expect(__atomic_load_n(&tt_relay_ring_on, __ATOMIC_ACQUIRE), 0)) relay_mine_ensure();
}
/* TITANIA_RELAY=1 for ntdll's system call table (syscall.cpp stubs_init): the stubs' builtins through the relay */
void *tt_relay_wrap_export(void *fn, const char *dll, const char *name)
{
    if (!relay_enabled()) return fn;
    return relay_wrap(fn, dll, name, 0);
}
/* a system call the program made with its own syscall instruction (syscall.cpp, in the SIGSYS handler: no locks, no
 * allocation): name, a static string, goes into the ring as a relayed call would */
int tt_relay_ring_on;   /* the ring exists: syscall.cpp tests it inline before calling tt_relay_note (review 258 M1) */
/* name into this thread's ring as relay_wrap's trampolines put it: a repeat of the newest entry counts it up */
static void relay_mine_add(const char *name)
{
    relay_tring *rm = relay_mine_ptr;
    if (!rm) return;
    uint32_t last = (__atomic_load_n(&rm->idx, __ATOMIC_RELAXED) - 1) & (RELAY_MINE - 1);
    if (__atomic_load_n(&rm->names[last], __ATOMIC_RELAXED) == name) { __atomic_fetch_add(&rm->reps[last], 1, __ATOMIC_RELAXED); return; }
    uint32_t j = __atomic_fetch_add(&rm->idx, 1, __ATOMIC_RELAXED) & (RELAY_MINE - 1);
    __atomic_store_n(&rm->reps[j], 0, __ATOMIC_RELAXED);
    __atomic_store_n(&rm->names[j], name, __ATOMIC_RELAXED);
}
void tt_relay_note(const char *name)
{
    relay_ring *r = __atomic_load_n(&relay, __ATOMIC_ACQUIRE);
    if (!r || !name) return;
    uint64_t k = __atomic_fetch_add(&r->idx, 1, __ATOMIC_ACQ_REL) & 4095;
    /* the owner first, then the name with release: a dump that sees the name sees its thread */
    __atomic_store_n(&r->tids[k], (uint32_t)syscall(SYS_gettid), __ATOMIC_RELAXED);
    __atomic_store_n(&r->names[k], name, __ATOMIC_RELEASE);
    relay_mine_add(name);
}
static size_t relay_append_str(char *buf, size_t cap, size_t pos, const char *s)
{
    if (!s) return pos;
    while (*s && pos + 1 < cap) buf[pos++] = *s++;
    return pos;
}
static size_t relay_append_u64(char *buf, size_t cap, size_t pos, uint64_t v)
{
    char d[24];
    int k = 0;
    do { d[k++] = (char)('0' + v % 10); v /= 10; } while (v);
    while (k > 0 && pos + 1 < cap) buf[pos++] = d[--k];
    return pos;
}
static void relay_write_line(int fd, uint32_t caller_tid, const char *text, size_t n)
{
    char out[1100];
    size_t p = tt_log_stamp(out);
    p = relay_append_str(out, sizeof out, p, "[titania:");
    p = relay_append_u64(out, sizeof out, p, caller_tid);
    p = relay_append_str(out, sizeof out, p, "] ");
    size_t room = sizeof out - p - 1;
    if (n > room) n = room;
    if (n) { memcpy(out + p, text, n); p += n; }
    out[p++] = '\n';
    if (write(fd, out, p) < 0) {}
}
/* picked (newest first) as lines after head, oldest first; a run of one name as "name (xN)", N its calls (reps:
 * further calls of each entry, or null). Async-signal-safe (fixed stack buffers, write(2) only):
 * called from fatal crash / __fastfail handlers where glibc malloc/heap may already be corrupted. */
static void relay_print(const char *const *picked, const uint32_t *reps, int npicked, const char *head)
{
    int fd = tt_process::tt_log_fd_cached();
    if (fd < 0) fd = 2;
    uint32_t caller_tid = (uint32_t)syscall(SYS_gettid);
    char line[1024];
    size_t len = relay_append_str(line, sizeof line, 0, head);
    bool wrote_any = false;
    for (int i = npicked; i > 0; i--) {
        const char *nm = picked[i - 1];
        uint64_t calls = 1ULL + (reps ? reps[i - 1] : 0);
        while (i > 1 && picked[i - 2] == nm) { i--; calls += 1ULL + (reps ? reps[i - 1] : 0); }
        size_t nlen = strlen(nm) + 24;   /* (and " (x<calls>)") */
        if (len > 2 && len + 1 + nlen >= sizeof line) {
            relay_write_line(fd, caller_tid, line, len);
            wrote_any = true;
            len = relay_append_str(line, sizeof line, 0, "  ");
        }
        len = relay_append_str(line, sizeof line, len, " ");
        len = relay_append_str(line, sizeof line, len, nm);
        if (calls > 1) {
            len = relay_append_str(line, sizeof line, len, " (x");
            len = relay_append_u64(line, sizeof line, len, calls);
            len = relay_append_str(line, sizeof line, len, ")");
        }
        if (len > 900) {
            relay_write_line(fd, caller_tid, line, len);
            wrote_any = true;
            len = relay_append_str(line, sizeof line, 0, "  ");
        }
    }
    if (!wrote_any || len > 2) relay_write_line(fd, caller_tid, line, len);
}
/* thread tid's most recent relayed calls (at most n) in the shared ring, without the very frequent ones */
enum { RELAY_MAX_PICK = 300 };
static void relay_dump_tid(uint32_t tid, int n, const char *head)
{
    relay_ring *r = __atomic_load_n(&relay, __ATOMIC_ACQUIRE);
    if (!r || n <= 0) return;
    if (n > RELAY_MAX_PICK) n = RELAY_MAX_PICK;
    uint64_t end = __atomic_load_n(&r->idx, __ATOMIC_ACQUIRE);
    const char *picked[RELAY_MAX_PICK];
    int npicked = 0;
    for (uint64_t i = end; i > 0 && end - i < 4096 && npicked < n; i--) {
        uint64_t k = (i - 1) & 4095;
        const char *nm = __atomic_load_n(&r->names[k], __ATOMIC_ACQUIRE);
        if (!nm || __atomic_load_n(&r->tids[k], __ATOMIC_RELAXED) != tid) continue;
        if (!relay_noise(nm)) picked[npicked++] = nm;
    }
    relay_print(picked, nullptr, npicked, head);
}
/* the calling thread's most recent relayed calls, without the very frequent ones, from its own ring: other threads
 * cannot have pushed them out (async-signal-safe: crash and __fastfail handlers) */
void tt_relay_dump(int n)
{
    if (!__atomic_load_n(&relay, __ATOMIC_ACQUIRE) || n <= 0) return;
    if (n > RELAY_MAX_PICK) n = RELAY_MAX_PICK;   /* (2.4 + 1.2 KiB of stack: crash handlers run on the signal stack) */
    const char *picked[RELAY_MAX_PICK];
    uint32_t reps[RELAY_MAX_PICK];
    int npicked = 0;
    relay_tring *rm = relay_mine_ptr;
    if (!rm) return;
    uint32_t end = __atomic_load_n(&rm->idx, __ATOMIC_RELAXED);
    for (uint32_t k = 1; k <= RELAY_MINE && npicked < n; k++) {   /* never-written slots are null */
        uint32_t j = (end - k) & (RELAY_MINE - 1);
        const char *nm = __atomic_load_n(&rm->names[j], __ATOMIC_RELAXED);
        if (nm && !relay_noise(nm)) { reps[npicked] = __atomic_load_n(&rm->reps[j], __ATOMIC_RELAXED); picked[npicked++] = nm; }
    }
    relay_print(picked, reps, npicked, "relay, this thread (oldest first):");
}
/* the same for every thread in the ring, the most recently active first (at most 32 threads) */
void tt_relay_dump_all(int n)
{
    relay_ring *r = __atomic_load_n(&relay, __ATOMIC_ACQUIRE);
    if (!r) return;
    uint32_t me = (uint32_t)syscall(SYS_gettid), tids[32];
    int nt = 0;
    uint64_t end = __atomic_load_n(&r->idx, __ATOMIC_ACQUIRE);
    for (uint64_t i = end; i > 0 && end - i < 4096 && nt < 32; i--) {
        uint64_t k = (i - 1) & 4095;
        const char *nm = __atomic_load_n(&r->names[k], __ATOMIC_ACQUIRE);
        uint32_t t = __atomic_load_n(&r->tids[k], __ATOMIC_RELAXED);
        if (!nm || t == me) continue;
        int j = 0;
        while (j < nt && tids[j] != t) j++;
        if (j == nt) tids[nt++] = t;
    }
    for (int j = 0; j < nt; j++) {
        char head[80];
        size_t hp = relay_append_str(head, sizeof head, 0, "relay, thread ");
        hp = relay_append_u64(head, sizeof head, hp, tids[j]);
        hp = relay_append_str(head, sizeof head, hp, " (oldest first):");
        head[hp] = '\0';
        relay_dump_tid(tids[j], n, head);
    }
}

/* "module+0xoffset" for a code address ("titania+0x..." for Titania's own code, the bare address outside any module) */
void tt_code_name(const void *pc, char *out, size_t n)
{
    if (tt_code_is_titania(pc)) { snprintf(out, n, "titania+%#lx", (unsigned long)((const char *)pc - __executable_start)); return; }
    uintptr_t off;
    if (in_relay_pool(pc, &off)) { snprintf(out, n, "relay+%#lx", (unsigned long)off); return; }   /* TITANIA_RELAY's trampoline */
    tt::module_loc loc = tt::locate_module_by_addr(pc);
    if (loc.found) snprintf(out, n, "%s+%#lx", loc.name, (unsigned long)((const uint8_t *)pc - loc.base));
    else snprintf(out, n, "%p", pc);
}
/* TITANIA_DEBUG=1: a program asked about the address of a builtin function (Titania's own code: what GetProcAddress
 * and imports give for every builtin DLL but ntdll's and kernel32's walked exports), with VirtualQuery,
 * NtQueryVirtualMemory, or an unresolved GetModuleHandleEx(FROM_ADDRESS) / RtlPcToFileHeader. On Windows that address
 * lies in its DLL's image; a protector that checks its imports that way sees the difference here. The detector for a
 * host pointer that still leaks to a program (topic 575: window procedures are covered by TT_IMAGE_PROCS). */
__attribute__((noinline, cold)) void tt_trace_builtin_probe(const char *api, const void *addr, const void *caller)
{
    extern const void *tt_sud_unwrap_caller(const void *ra);
    caller = tt_sud_unwrap_caller(caller);
    static unsigned n;
    uintptr_t off;
    extern bool tt_trace_budget_of(unsigned *n, const char *what, unsigned first);
    if (!tt_debug || (!tt_code_is_titania(addr) && !in_relay_pool(addr, &off)) || tt_code_is_titania(caller) ||
        !tt_trace_budget_of(&n, "questions about builtin functions' addresses", 1000)) return;
    char c[96], a[96];
    tt_code_name(caller, c, sizeof c);
    tt_code_name(addr, a, sizeof a);
    tt_log("%s(%s) from %s: an address of a builtin function, outside every module image\n", api, a, c);
}
/* the executable sections of a PE module, from a copy of its headers (process_vm_readv: never faults). Protectors zero
 * their headers or make them PAGE_NOACCESS (review 258 M3: the exit trace read them live and crashed); headers that cannot
 * be read or make no sense leave `known` false and every address in the module counts as code. */
struct exec_ranges { const uint8_t *base; bool known; unsigned n; uint32_t lo[96], hi[96]; };
static bool self_read(const void *src, void *dst, size_t n)
{
    struct iovec l = { dst, n }, r = { const_cast<void *>(src), n };
    return process_vm_readv(getpid(), &l, 1, &r, 1, 0) == (ssize_t)n;
}
static void exec_ranges_of(tt_module *m, exec_ranges &x)
{
    x.base = m->base; x.known = false; x.n = 0;
    uint32_t lfanew;
    uint8_t fh[24];   /* Signature and IMAGE_FILE_HEADER */
    if (!self_read(m->base + 0x3c, &lfanew, 4) || lfanew > m->size || m->size - lfanew < sizeof fh ||
        !self_read(m->base + lfanew, fh, sizeof fh) || memcmp(fh, "PE\0\0", 4)) return;
    WORD nsec, opt;
    memcpy(&nsec, fh + 6, 2); memcpy(&opt, fh + 20, 2);
    size_t at = (size_t)lfanew + sizeof fh + opt;
    if (nsec > 96 || at > m->size || (m->size - at) / sizeof(IMAGE_SECTION_HEADER) < nsec) return;
    IMAGE_SECTION_HEADER sec[96];
    if (nsec && !self_read(m->base + at, sec, nsec * sizeof *sec)) return;
    for (unsigned i = 0; i < nsec; i++)
        if (sec[i].Characteristics & 0x20000000 /* IMAGE_SCN_MEM_EXECUTE */) {
            x.lo[x.n] = sec[i].VirtualAddress; x.hi[x.n] = sec[i].VirtualAddress + sec[i].VirtualSize; x.n++;
        }
    x.known = true;
}
/* v lies in an executable section of PE module m (a return address, not data); x caches the last module's sections */
static bool in_exec_section(tt_module *m, const void *v, exec_ranges &x)
{
    if (x.base != m->base) exec_ranges_of(m, x);
    if (!x.known) return true;
    size_t rva = (size_t)((const uint8_t *)v - m->base);
    for (unsigned i = 0; i < x.n; i++) if (rva >= x.lo[i] && rva < x.hi[i]) return true;
    return false;
}
static bool is_exec_page(const void *v)
{
    struct { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; SIZE_T RegionSize; DWORD State, Protect, Type; } mbi;
    DWORD err;
    return (uintptr_t)v >= 0x10000 && tt_virtual_query(v, &mbi, sizeof mbi, &err) &&
           mbi.State == 0x1000 /* MEM_COMMIT */ && (mbi.Protect & 0xF0 /* PAGE_EXECUTE* */) != 0;
}
/* the return addresses into program modules (and executable memory of no module: BO4's trampolines on the heap, with
 * its region) among the stack words w[0..nw), innermost first, at most 24, appended to line; x caches sections */
static void stack_callers(const void *const *w, size_t nw, exec_ranges &x, std::string &line,
                          const void **top_addrs = nullptr, size_t max_top = 0, size_t *n_top = nullptr, int max_found = 24)
{
    char c[96];
    int found = 0;
    const void *prev_v = nullptr;
    x.base = nullptr;
    if (n_top) *n_top = 0;
    for (size_t i = 0; i < nw && found < max_found; i++) {
        const void *v = w[i];
        if (v == prev_v) continue;
        bool mod = false, non_builtin = false, in_hdr = false;
        bool pe = tt::with_module_by_addr(v, [&](tt_module *m) {
            mod = (m != nullptr);
            in_hdr = m && (size_t)((const uint8_t *)v - m->base) < 0x1000u;
            non_builtin = m && !m->builtin && !in_hdr;
            return non_builtin && in_exec_section(m, v, x);
        });
        if (in_hdr) continue;
        if (!pe && non_builtin && is_exec_page(v)) pe = true;
        if (pe) tt_code_name(v, c, sizeof c);
        else {
            struct dl_find_object o;
            struct { void *BaseAddress, *AllocationBase; DWORD AllocationProtect; SIZE_T RegionSize; DWORD State, Protect, Type; } mbi;   /* MEMORY_BASIC_INFORMATION */
            DWORD err;
            if (mod || (uintptr_t)v < 0x10000 || !_dl_find_object((void *)v, &o)) continue;
            if (!tt_virtual_query(v, &mbi, sizeof mbi, &err) || mbi.State != 0x1000 /* MEM_COMMIT */ || !(mbi.Protect & 0xF0 /* PAGE_EXECUTE* */)) continue;
            snprintf(c, sizeof c, "%p[region %p+%#zx prot %#x]", v, mbi.BaseAddress, (size_t)mbi.RegionSize, (unsigned)mbi.Protect);
        }
        prev_v = v;
        if (top_addrs && n_top && *n_top < max_top && v) {
            bool dup = false;
            for (size_t j = 0; j < *n_top; j++) if (top_addrs[j] == v) { dup = true; break; }
            if (!dup) top_addrs[(*n_top)++] = v;
        }
        line += ' '; line += c;
        found++;
    }
}
static void dump_code_hex(uintptr_t base, const uint8_t *p, size_t got)
{
    static const char hex[] = "0123456789abcdef";
    for (size_t off = 0; off < got; off += 32) {
        size_t n = got - off < 32 ? got - off : 32;
        char row[65];
        for (size_t i = 0; i < n; i++) { row[i * 2] = hex[p[off + i] >> 4]; row[i * 2 + 1] = hex[p[off + i] & 0xF]; }
        row[n * 2] = '\0';
        tt_log("    0x%lx: %s\n", (unsigned long)(base + off), row);
    }
}
#ifdef __x86_64__
static size_t read_fwd_code(uintptr_t t, uint8_t *buf, size_t cap)
{
    size_t want = UINTPTR_MAX - t >= cap ? cap : (size_t)(UINTPTR_MAX - t);
    size_t first = 0x1000 - (size_t)(t & 0xFFF);
    if (first > want) first = want;
    size_t second = want - first;
    if (!first || !self_read((const void *)t, buf, first)) return 0;
    bool ok1 = second && self_read((const void *)(t + first), buf + first, second);
    return first + (ok1 ? second : 0);
}
static size_t scan_bool_callees(uintptr_t base, const uint8_t *p, size_t got, exec_ranges &x,
                                uintptr_t *seen, size_t &n_seen, size_t seen_cap,
                                uintptr_t *out, size_t max_out)
{
    size_t n_out = 0;
    for (size_t i = 0; i + 8 <= got && n_out < max_out; i++) {
        if (p[i] != 0xE8 || p[i + 5] != 0x84 || p[i + 6] != 0xC0) continue;
        bool jcc = (p[i + 7] == 0x74 || p[i + 7] == 0x75) ||
                   (i + 9 <= got && p[i + 7] == 0x0F && (p[i + 8] == 0x84 || p[i + 8] == 0x85));
        if (!jcc) continue;
        int32_t rel = 0;
        memcpy(&rel, p + i + 1, 4);
        uintptr_t target = (base + i + 5) + (uintptr_t)(intptr_t)rel;
        if (target < 0x10000 || tt_code_is_titania((const void *)target)) continue;
        bool dup = false;
        for (size_t j = 0; j < n_seen; j++) if (seen[j] == target) { dup = true; break; }
        if (dup) { i += 7; continue; }
        bool builtin = false;
        bool pe = tt::with_module_by_addr((const void *)target, [&](tt_module *m) {
            if (!m) return false;
            builtin = m->builtin;
            return !builtin && in_exec_section(m, (const void *)target, x);
        });
        if (builtin || (!pe && !is_exec_page((const void *)target))) continue;
        uint8_t probe = 0;
        if (!self_read((const void *)target, &probe, 1)) continue;
        out[n_out++] = target;
        if (n_seen < seen_cap) seen[n_seen++] = target;
        i += 7;
    }
    return n_out;
}
static void log_indirect_bool_calls(uintptr_t base, const uint8_t *p, size_t got)
{
    static const char *const r64[16] = {
        "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi",
        "r8",  "r9",  "r10", "r11", "r12", "r13", "r14", "r15"
    };
    int logged = 0;
    for (size_t i = 2; i + 3 <= got && logged < 4; i++) {
        if (p[i] != 0x84 || p[i + 1] != 0xC0) continue;
        bool jcc = (p[i + 2] == 0x74 || p[i + 2] == 0x75) ||
                   (i + 4 <= got && p[i + 2] == 0x0F && (p[i + 3] == 0x84 || p[i + 3] == 0x85));
        if (!jcc) continue;
        auto match_at = [&](size_t ff_off, uint8_t mod_want, bool is_rip, int32_t &disp_out, uint8_t &reg_out) -> bool {
            if (ff_off >= i || p[ff_off] != 0xFF) return false;
            uint8_t m = p[ff_off + 1];
            if ((m & 0x38u) != 0x10u || (m >> 6) != mod_want) return false;
            uint8_t rm = m & 7u;
            if (is_rip) { if (rm != 5u) return false; }
            else if (rm == 4u || (mod_want == 0 && rm == 5u)) return false;
            bool rex_b = ff_off >= 1 && (p[ff_off - 1] == 0x41u || p[ff_off - 1] == 0x49u);
            reg_out = (uint8_t)(rm | (rex_b ? 8u : 0u));
            if (mod_want == 2u || is_rip) memcpy(&disp_out, p + ff_off + 2, 4);
            else if (mod_want == 1u) disp_out = (int8_t)p[ff_off + 2];
            else disp_out = 0;
            return true;
        };
        int32_t disp = 0;
        uint8_t reg = 0;
        size_t site_off = 0;
        bool hit = false, is_rip = false;
        if (i >= 6 && match_at(i - 6, 2u, false, disp, reg)) { site_off = i - 6; hit = true; }
        else if (i >= 6 && match_at(i - 6, 0u, true, disp, reg)) { site_off = i - 6; hit = true; is_rip = true; }
        else if (i >= 3 && match_at(i - 3, 1u, false, disp, reg)) { site_off = i - 3; hit = true; }
        else if (i >= 2 && match_at(i - 2, 0u, false, disp, reg)) { site_off = i - 2; hit = true; }
        if (!hit) continue;
        if (site_off >= 1 && (p[site_off - 1] == 0x41u || p[site_off - 1] == 0x49u)) site_off--;
        uintptr_t site = base + site_off;
        char nm[96];
        tt_code_name((const void *)site, nm, sizeof nm);
        int64_t adisp = disp < 0 ? -(int64_t)disp : (int64_t)disp;
        if (is_rip) {
            uintptr_t slot_addr = base + i + (uintptr_t)(intptr_t)disp;
            uintptr_t target_ptr = 0;
            if (self_read((const void *)slot_addr, &target_ptr, sizeof target_ptr) && target_ptr >= 0x10000u) {
                char tnm[96];
                tt_code_name((const void *)target_ptr, tnm, sizeof tnm);
                tt_log("  caller indirect-bool-call %s [@0x%lx]: call [rip%s0x%lx] (slot 0x%lx -> 0x%lx %s)\n",
                       nm, (unsigned long)site, disp < 0 ? "-" : "+", (unsigned long)adisp,
                       (unsigned long)slot_addr, (unsigned long)target_ptr, tnm);
            } else {
                tt_log("  caller indirect-bool-call %s [@0x%lx]: call [rip%s0x%lx] (slot 0x%lx)\n",
                       nm, (unsigned long)site, disp < 0 ? "-" : "+", (unsigned long)adisp,
                       (unsigned long)slot_addr);
            }
        } else if (disp == 0)
            tt_log("  caller indirect-bool-call %s [@0x%lx]: call [%s]\n", nm, (unsigned long)site, r64[reg]);
        else
            tt_log("  caller indirect-bool-call %s [@0x%lx]: call [%s%s0x%lx]\n",
                   nm, (unsigned long)site, r64[reg], disp < 0 ? "-" : "+", (unsigned long)adisp);
        logged++;
        i += 2;
    }
}
static void dump_bool_callees(uintptr_t parent_base, const uint8_t *parent_p, size_t parent_got,
                              int depth, exec_ranges &x, uintptr_t *seen, size_t &n_seen, size_t seen_cap,
                              size_t &total_dumped, size_t max_dumps, uint8_t *scratch)
{
    static const char *const tags[5] = { "", "bool-callee", "bool-callee2", "bool-callee3", "bool-callee4" };
    uintptr_t callees[4];
    size_t n = scan_bool_callees(parent_base, parent_p, parent_got, x, seen, n_seen, seen_cap, callees, 4);
    char name[96];
    for (size_t i = 0; i < n && total_dumped < max_dumps; i++) {
        uintptr_t t = callees[i];
        size_t cgot = read_fwd_code(t, scratch, 0x800);
        if (!cgot) continue;
        total_dumped++;
        tt_code_name((const void *)t, name, sizeof name);
        tt_log("  caller %s %s [@0x%lx +0..+0x800]:\n", tags[depth], name, (unsigned long)t);
        dump_code_hex(t, scratch, cgot);
        log_indirect_bool_calls(t, scratch, cgot);
        if (depth < 4 && total_dumped < max_dumps)
            dump_bool_callees(t, scratch, cgot, depth + 1, x, seen, n_seen, seen_cap, total_dumped, max_dumps, scratch);
    }
}
#endif
/* Fault-safe hex dump of live bytes around a caller PC (reveals code decrypted in RAM by Arxan etc. without
 * faulting or consuming PAGE_GUARD: each 4 KiB page chunk is read via process_vm_readv).
 * When addr is preceded by 0xCC (INT3 function padding), treat it as a spilled function entry and dump forward. */
static void dump_caller_code(const void *addr)
{
    if (tt::with_module_by_addr(addr, [&](tt_module *m) {
            return m && (size_t)((const uint8_t *)addr - m->base) < 0x1000u;
        })) return;
    uintptr_t a = (uintptr_t)addr;
    uint8_t prev = 0;
    bool fwd = a >= 1 && self_read((const void *)(a - 1), &prev, 1) && prev == 0xCC;
    uintptr_t start = fwd ? a : (a > 0x180 ? a - 0x180 : 0);
    uintptr_t span_hi = fwd ? 0x600 : 0x40;
    uintptr_t end = UINTPTR_MAX - a >= span_hi ? a + span_hi : UINTPTR_MAX;
    size_t want = (size_t)(end - start);
    uint8_t buf[0x800];
    if (want > 0x600) want = 0x600;
    size_t first = 0x1000 - (size_t)(start & 0xFFF);
    if (first > want) first = want;
    size_t second = want - first;
    bool ok0 = self_read((const void *)start, buf, first);
    bool ok1 = second && self_read((const void *)(start + first), buf + first, second);
    uintptr_t base;
    const uint8_t *p;
    size_t got;
    if (ok0) { base = start; p = buf; got = first + (ok1 ? second : 0); }
    else if (ok1) { base = start + first; p = buf + first; got = second; }
    else return;
    char name[96];
    tt_code_name(addr, name, sizeof name);
    tt_log("  caller code %s [@0x%lx %s]:\n", name, (unsigned long)a, fwd ? "+0..+0x600" : "-0x180..+0x40");
    dump_code_hex(base, p, got);
#ifdef __x86_64__
    log_indirect_bool_calls(base, p, got);
    /* In a forward 0xCC-preceded function dump, dump up to 4 unique boolean-init callees (+0x800) and recurse to depth 4. */
    if (!fwd) return;
    uintptr_t seen[128];
    size_t n_seen = 0, total_dumped = 0;
    static constexpr size_t MAX_BOOL_DUMPS = 64;
    seen[n_seen++] = a;
    exec_ranges x{};
    dump_bool_callees(base, p, got, 1, x, seen, n_seen, 128, total_dumped, MAX_BOOL_DUMPS, buf);
#endif
}
static void dump_stack_window(const char *label, uintptr_t sp)
{
    if (sp < 0x10000u) return;
    uint8_t sbuf[32 * sizeof(uintptr_t)];
    size_t want = sizeof sbuf;
    size_t first = 0x1000u - (size_t)(sp & 0xFFFu);
    if (first > want) first = want;
    size_t second = want - first;
    bool ok0 = self_read((const void *)sp, sbuf, first);
    if (!ok0) return;
    bool ok1 = second && self_read((const void *)(sp + first), sbuf + first, second);
    size_t got = first + (ok1 ? second : 0);
    tt_log("  stack-hex %s [@0x%lx +0..+0x%zx]:\n", label, (unsigned long)sp, got);
    dump_code_hex(sp, sbuf, got);
}
/* TITANIA_DEBUG=1 multi-thread flight recorder: 32 recent high-signal failures + 64 recent direct syscalls per thread.
 * Static lock-free slot table (128 slots + per-thread overflow), zero heap allocation, async-signal-safe & tear-free dump. */
extern uint32_t tt_diag_syscall_slot_count(void);
extern const tt_diag_sc_rec *tt_diag_syscall_slot_peek(uint32_t idx, uint32_t *tid_out,
    uint32_t *start, uint32_t *count, uint32_t *snap_total,
    const volatile sig_atomic_t **writing_ptr, const uint32_t **seq_ptr);
static constexpr uint32_t DIAG_SLOT_MAX = 256;
struct diag_fail_rec {
    uint32_t seq;
    uint32_t status;
    uintptr_t caller;
    char msg[96];
};
using diag_fail_table = tt::DiagRing<diag_fail_rec, 32, DIAG_SLOT_MAX>;
using diag_fail_ring = diag_fail_table::Slot;
static diag_fail_table diag_fail_slots;

WINAPI __attribute__((noinline, cold))
void tt_diag_note_fail_slow(const char *kind, const char *detail, uint32_t status, const void *caller)
{
    if (__builtin_expect(!tt_debug, 1)) return;
    diag_fail_slots.record([&](diag_fail_rec &e, uint32_t seq) {
        e.seq = seq;
        e.status = status;
        e.caller = (uintptr_t)caller;
        size_t p = 0;
        if (kind && *kind) {
            p = relay_append_str(e.msg, sizeof e.msg, p, kind);
            p = relay_append_str(e.msg, sizeof e.msg, p, ":");
        }
        if (detail && *detail) {
            for (const char *s = detail; *s && p + 1 < sizeof e.msg; s++) {
                unsigned char ch = (unsigned char)*s;
                e.msg[p++] = (ch >= 0x20 && ch != 0x7f) ? (char)ch : ' ';
            }
        }
        e.msg[p] = '\0';
    });
#ifdef __x86_64__
    if (__builtin_expect(status == 0x7eu && __atomic_load_n(&eos_maps_snap_done, __ATOMIC_ACQUIRE), 0))
        eos_diag_on_fr_fail_cold(kind, detail, status);
#endif
}
/* Deduplicated flight-recorder entry for repeated cached GetProcAddress misses under TITANIA_DEBUG=1:
 * skips re-recording the exact same (caller, tag) while it is still present in the 32-slot ring,
 * preventing tight polling loops from flooding out earlier failures or slowing down GetProcAddress. */
WINAPI __attribute__((noinline, cold))
void tt_diag_note_gpa_miss_slow(const char *mod_name, const char *sym_name, uint16_t ord, const void *tag, uint32_t err, const void *caller)
{
    if (__builtin_expect(!tt_debug, 1) || tt_code_is_titania(caller)) return;
    diag_fail_ring *r = diag_fail_slots.claim();
    if (!r) return;
    struct GpaDedup { const void *caller, *tag; uint32_t seq; };
    static __thread GpaDedup dedup[4];
    static __thread uint8_t dedup_next;
    uint32_t cur_seq = r->seq;
    for (int i = 0; i < 4; i++) {
        if (dedup[i].caller == caller && dedup[i].tag == tag && (uint32_t)(cur_seq - dedup[i].seq) < 32u)
            return;
    }
    char detail[96];
    size_t p = relay_append_str(detail, sizeof detail, 0, mod_name ? mod_name : "");
    p = relay_append_str(detail, sizeof detail, p, "!");
    if (sym_name) p = relay_append_str(detail, sizeof detail, p, sym_name);
    else {
        p = relay_append_str(detail, sizeof detail, p, "#");
        p = relay_append_u64(detail, sizeof detail, p, ord);
    }
    detail[p] = '\0';
    tt_diag_note_fail_slow("sym", detail, err, caller);
    dedup[dedup_next++ & 3u] = { caller, tag, r->seq };
}
static size_t diag_append_hex(char *buf, size_t cap, size_t pos, uint64_t v)
{
    static const char hx[] = "0123456789abcdef";
    char d[16];
    int k = 0;
    do { d[k++] = hx[v & 0xFu]; v >>= 4; } while (v);
    while (k > 0 && pos + 1 < cap) buf[pos++] = d[--k];
    return pos;
}
static size_t diag_append_code_name(char *buf, size_t cap, size_t pos, const void *pc)
{
    if (!pc) return relay_append_str(buf, cap, pos, "0x0");
    if (tt_code_is_titania(pc)) {
        pos = relay_append_str(buf, cap, pos, "titania+0x");
        return diag_append_hex(buf, cap, pos, (uint64_t)((const char *)pc - __executable_start));
    }
    uintptr_t off;
    if (in_relay_pool(pc, &off)) {
        pos = relay_append_str(buf, cap, pos, "relay+0x");
        return diag_append_hex(buf, cap, pos, (uint64_t)off);
    }
    tt::module_loc loc = tt::locate_module_by_addr_signal(pc);
    if (loc.found) {
        pos = relay_append_str(buf, cap, pos, loc.name);
        pos = relay_append_str(buf, cap, pos, "+0x");
        return diag_append_hex(buf, cap, pos, (uint64_t)((const uint8_t *)pc - loc.base));
    }
    pos = relay_append_str(buf, cap, pos, "0x");
    return diag_append_hex(buf, cap, pos, (uint64_t)(uintptr_t)pc);
}
static const char *diag_status_name(uint32_t st)
{
    switch (st) {
    case 0x80040154u: return "REGDB_E_CLASSNOTREG";
    case 0x80040111u: return "CLASS_E_CLASSNOTAVAILABLE";
    case 0x80004002u: return "E_NOINTERFACE";
    case 0x80004001u: return "E_NOTIMPL";
    case 0xC0000002u: return "STATUS_NOT_IMPLEMENTED";
    case 0xC0000003u: return "STATUS_INVALID_INFO_CLASS";
    case 0xC000000Du: return "STATUS_INVALID_PARAMETER";
    case 0xC0000022u: return "STATUS_ACCESS_DENIED";
    case 0xC0000034u: return "STATUS_OBJECT_NAME_NOT_FOUND";
    case 0xC000003Au: return "STATUS_OBJECT_PATH_NOT_FOUND";
    case 0xC0000135u: return "STATUS_DLL_NOT_FOUND";
    case 0xC0000139u: return "STATUS_ENTRYPOINT_NOT_FOUND";
    case 0xC0000142u: return "STATUS_DLL_INIT_FAILED";
    default: return nullptr;
    }
}
static void diag_write_fail_rec(int fd, uint32_t log_tid, char *line, size_t cap, const char *pfx, const diag_fail_rec &e)
{
    size_t p = relay_append_str(line, cap, 0, pfx);
    p = relay_append_u64(line, cap, p, e.seq);
    p = relay_append_str(line, cap, p, ": ");
    p = relay_append_str(line, cap, p, e.msg);
    p = relay_append_str(line, cap, p, " -> 0x");
    p = diag_append_hex(line, cap, p, e.status);
    if (const char *sn = diag_status_name(e.status)) {
        p = relay_append_str(line, cap, p, " (");
        p = relay_append_str(line, cap, p, sn);
        p = relay_append_str(line, cap, p, ")");
    }
    p = relay_append_str(line, cap, p, " from ");
    p = diag_append_code_name(line, cap, p, (const void *)e.caller);
    relay_write_line(fd, log_tid, line, p);
}
static void diag_write_sc_rec(int fd, uint32_t log_tid, char *line, size_t cap, const char *pfx, const tt_diag_sc_rec &e)
{
    size_t p = relay_append_str(line, cap, 0, pfx);
    p = relay_append_u64(line, cap, p, e.seq);
    p = relay_append_str(line, cap, p, ": 0x");
    p = diag_append_hex(line, cap, p, e.num);
    p = relay_append_str(line, cap, p, " (");
    p = relay_append_str(line, cap, p, tt_syscall_name_by_num(e.num));
    p = relay_append_str(line, cap, p, ") args=(0x");
    p = diag_append_hex(line, cap, p, (uint64_t)e.a0);
    p = relay_append_str(line, cap, p, ",0x");
    p = diag_append_hex(line, cap, p, (uint64_t)e.a1);
    p = relay_append_str(line, cap, p, ",0x");
    p = diag_append_hex(line, cap, p, (uint64_t)e.a2);
    p = relay_append_str(line, cap, p, ") -> 0x");
    p = diag_append_hex(line, cap, p, (uint64_t)e.ret);
    p = relay_append_str(line, cap, p, " from ");
    p = diag_append_code_name(line, cap, p, (const void *)e.caller);
    relay_write_line(fd, log_tid, line, p);
}
void tt_diag_dump_flight_recorder(const char *reason)
{
    if (__builtin_expect(!tt_debug, 1)) return;
    uint32_t f_start = 0, f_n = 0;
    const diag_fail_rec *f_ent = diag_fail_slots.peek_cur(&f_start, &f_n);

    uint32_t s_start = 0, s_n = 0;
    const tt_diag_sc_rec *s_ent = tt_diag_syscall_ring_peek(&s_start, &s_n);

    uint32_t tid = (uint32_t)syscall(SYS_gettid);
    uint32_t ns_slots = tt_diag_syscall_slot_count();
    uint32_t nf_slots = diag_fail_slots.slot_count();
    int cur_f_slot = diag_fail_slots.cur_slot();

    bool has_other = false;
    for (uint32_t i = 0; !has_other && i < ns_slots; i++) {
        uint32_t otid = 0, os_start = 0, os_n = 0, os_total = 0;
        const volatile sig_atomic_t *sw = nullptr;
        const uint32_t *sq = nullptr;
        const tt_diag_sc_rec *sc = tt_diag_syscall_slot_peek(i, &otid, &os_start, &os_n, &os_total, &sw, &sq);
        if (sc && otid != tid) has_other = true;
    }
    for (uint32_t i = 0; !has_other && i < nf_slots; i++) {
        if ((int)i == cur_f_slot) continue;
        const diag_fail_ring *r = &diag_fail_slots.slot(i);
        uint32_t otid = __atomic_load_n(&r->tid, __ATOMIC_ACQUIRE);
        if (otid && otid != tid && !__atomic_load_n(&r->writing, __ATOMIC_ACQUIRE) &&
            __atomic_load_n(&r->seq, __ATOMIC_ACQUIRE))
            has_other = true;
    }
    if (!f_n && !s_n && !has_other) return;

    int fd = tt_process::tt_log_fd_cached();
    if (fd < 0) fd = 2;
    char line[512];
    size_t p = relay_append_str(line, sizeof line, 0, "flight-recorder (");
    p = relay_append_str(line, sizeof line, p, reason ? reason : "?");
    p = relay_append_str(line, sizeof line, p, ", tid=");
    p = relay_append_u64(line, sizeof line, p, tid);
    p = relay_append_str(line, sizeof line, p, ", fails=");
    p = relay_append_u64(line, sizeof line, p, f_n);
    p = relay_append_str(line, sizeof line, p, ", syscalls=");
    p = relay_append_u64(line, sizeof line, p, s_n);
    p = relay_append_str(line, sizeof line, p, "):");
    relay_write_line(fd, tid, line, p);

    for (uint32_t i = 0; i < f_n; i++)
        diag_write_fail_rec(fd, tid, line, sizeof line, "  fr-fail #", f_ent[(f_start + i) & 31u]);
    for (uint32_t i = 0; i < s_n; i++)
        diag_write_sc_rec(fd, tid, line, sizeof line, "  fr-sys #", s_ent[(s_start + i) & 63u]);

    struct other_slot {
        uint32_t tid;
        const diag_fail_ring *fr;
        uint32_t f_start, f_n, f_total;
        const tt_diag_sc_rec *sc;
        uint32_t s_start, s_n, s_total;
        const volatile sig_atomic_t *s_writing;
        const uint32_t *s_seq;
    };
    auto dump_other = [&](const other_slot &o) {
        size_t lp2 = relay_append_str(line, sizeof line, 0, "  flight-recorder (other tid=");
        lp2 = relay_append_u64(line, sizeof line, lp2, o.tid);
        lp2 = relay_append_str(line, sizeof line, lp2, ", fails=");
        lp2 = relay_append_u64(line, sizeof line, lp2, o.f_n);
        lp2 = relay_append_str(line, sizeof line, lp2, ", syscalls=");
        lp2 = relay_append_u64(line, sizeof line, lp2, o.s_n);
        lp2 = relay_append_str(line, sizeof line, lp2, "):");
        relay_write_line(fd, tid, line, lp2);
        for (uint32_t i = 0; i < o.f_n; i++) {
            diag_fail_rec copy;
            memcpy(&copy, &o.fr->ent[(o.f_start + i) & 31u], sizeof copy);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            if (__atomic_load_n(&o.fr->writing, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(&o.fr->seq, __ATOMIC_ACQUIRE) != o.f_total)
                break;
            copy.msg[sizeof(copy.msg) - 1] = '\0';
            diag_write_fail_rec(fd, tid, line, sizeof line, "    fr-fail #", copy);
        }
        for (uint32_t i = 0; i < o.s_n; i++) {
            tt_diag_sc_rec copy;
            memcpy(&copy, &o.sc[(o.s_start + i) & 63u], sizeof copy);
            __atomic_thread_fence(__ATOMIC_SEQ_CST);
            if (__atomic_load_n(o.s_writing, __ATOMIC_ACQUIRE) ||
                __atomic_load_n(o.s_seq, __ATOMIC_ACQUIRE) != o.s_total)
                break;
            diag_write_sc_rec(fd, tid, line, sizeof line, "    fr-sys #", copy);
        }
    };

    /* Stream other threads directly without a large stack table (async-signal-safe, < 1 KiB frame). */
    uint64_t fail_dumped[(DIAG_SLOT_MAX + 63u) / 64u] = {};
    /* Pass 1: direct-syscall slots first (paired with any matching fail ring). */
    for (uint32_t i = 0; i < ns_slots; i++) {
        other_slot o{};
        o.sc = tt_diag_syscall_slot_peek(i, &o.tid, &o.s_start, &o.s_n, &o.s_total, &o.s_writing, &o.s_seq);
        if (!o.sc || o.tid == tid) continue;
        for (uint32_t fi = 0; fi < nf_slots; fi++) {
            if ((int)fi == cur_f_slot) continue;
            const diag_fail_ring *r = &diag_fail_slots.slot(fi);
            if (__atomic_load_n(&r->tid, __ATOMIC_ACQUIRE) != o.tid) continue;
            fail_dumped[fi >> 6] |= 1ull << (fi & 63u);
            if (!__atomic_load_n(&r->writing, __ATOMIC_ACQUIRE)) {
                uint32_t total = __atomic_load_n(&r->seq, __ATOMIC_ACQUIRE);
                if (total) {
                    uint32_t n = total < 32u ? total : 32u;
                    o.fr = r; o.f_total = total; o.f_n = n; o.f_start = total - n;
                }
            }
            break;
        }
        dump_other(o);
    }
    /* Pass 2: threads with non-cls=17 failures first; Pass 3: cls=17-only noise threads last. */
    auto slot_only_cls17 = [](const diag_fail_ring *r, uint32_t total) -> bool {
        uint32_t n = total < 32u ? total : 32u;
        uint32_t st = total - n;
        for (uint32_t j = 0; j < n; j++) {
            const char *m = r->ent[(st + j) & 31u].msg;
            bool is17 = !strncmp(m, "thdinfo:cls=17", 14) || !strncmp(m, "procinfo:cls=17", 15);
            if (!is17) return false;
        }
        return n > 0;
    };
    for (int pass = 0; pass < 2; pass++) {
        for (uint32_t i = 0; i < nf_slots; i++) {
            if ((int)i == cur_f_slot || (fail_dumped[i >> 6] & (1ull << (i & 63u)))) continue;
            const diag_fail_ring *r = &diag_fail_slots.slot(i);
            uint32_t otid = __atomic_load_n(&r->tid, __ATOMIC_ACQUIRE);
            if (!otid || otid == tid || __atomic_load_n(&r->writing, __ATOMIC_ACQUIRE)) continue;
            uint32_t total = __atomic_load_n(&r->seq, __ATOMIC_ACQUIRE);
            if (!total) continue;
            bool noise = slot_only_cls17(r, total);
            if ((pass == 0 && noise) || (pass == 1 && !noise)) continue;
            fail_dumped[i >> 6] |= 1ull << (i & 63u);
            other_slot o{};
            uint32_t n = total < 32u ? total : 32u;
            o.tid = otid; o.fr = r; o.f_total = total; o.f_n = n; o.f_start = total - n;
            dump_other(o);
        }
    }
}

/* Format up to max_frames compact guest return addresses from the current TEB stack into out. */
void tt_format_stack_callers(char *out, size_t cap, int max_frames)
{
    if (!out || !cap) return;
    out[0] = '\0';
    if (!tt_thread_has_teb() || max_frames <= 0) return;
    uintptr_t lo = TEB_FIELD(uintptr_t, TEB_StackLimit), hi = TEB_FIELD(uintptr_t, TEB_StackBase);
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0) & ~(uintptr_t)(sizeof(void *) - 1);
    if (!lo || sp < lo || sp >= hi) return;
    size_t words = (hi - sp) / sizeof(void *);
    if (words > 2048) words = 2048;
    exec_ranges x;
    std::string line;
    stack_callers((const void *const *)sp, words, x, line, nullptr, 0, nullptr, max_frames);
    if (!line.empty()) snprintf(out, cap, "%s", line.c_str() + (line[0] == ' ' ? 1 : 0));
}
/* TITANIA_DEBUG (msgbox.cpp): this thread's caller chain from a scan of its TEB stack above this frame, as
 * tt_trace_exit's: complete where the .pdata walk of SIG_STACKDUMP ends early (AoE3:DE's "Initialization Failed") */
void tt_log_stack_callers(const char *what)
{
    if (!tt_thread_has_teb()) return;
    uintptr_t lo = TEB_FIELD(uintptr_t, TEB_StackLimit), hi = TEB_FIELD(uintptr_t, TEB_StackBase);
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0) & ~(uintptr_t)(sizeof(void *) - 1);
    if (!lo || sp < lo || sp >= hi) return;   /* not on the TEB's stack (a signal or system call stack) */
    exec_ranges x;
    std::string line = what;
    const void *top_addrs[4];
    size_t n_top = 0;
    stack_callers((const void *const *)sp, (hi - sp) / sizeof(void *), x, line, top_addrs, 4, &n_top);
    tt_log("%s\n", line.c_str());
    dump_stack_window("rsp", sp);
    for (size_t i = 0; i < n_top; i++) dump_caller_code(top_addrs[i]);
}
/* TITANIA_DEBUG=1: who ends the process (ExitProcess, TerminateProcess or NtTerminateProcess on itself, RtlExitUserProcess):
 * the caller as module+offset, the return addresses into program modules found on the calling thread's stack (a scan,
 * so frames of functions that already returned can show up), and with TITANIA_RELAY=1 the recent calls of this thread and
 * of every other one. Once per process: the outer function (NtTerminateProcess) reports, not the kernel32 one it calls.
 * A protector that ends the process silently leaves only this. */
static const void *trace_exit_off_teb[4096 / sizeof(void *)];   /* tt_trace_exit's copy of an off-TEB stack (once) */
static const void *trace_exit_teb_copy[4096 / sizeof(void *)];  /* page chunk buffer for real TEB stack scan */
__attribute__((noinline, cold)) void tt_trace_exit(const char *what, const void *caller, const void *h, unsigned code)
{
    static int done;
    if (!tt_debug || __atomic_exchange_n(&done, 1, __ATOMIC_ACQ_REL)) return;
    char c[96];
    if (caller) tt_code_name(caller, c, sizeof c);
    else snprintf(c, sizeof c, "a null return address (a jump)");
    tt_log("%s(%p, %u) from %s, thread %u\n", what, h, code, c, (unsigned)syscall(SYS_gettid));
    /* the stack's bounds from the TEB: a thread without one (Titania's own) has no program frames (review 258 L5) */
    uintptr_t lo = 0, hi = 0;
    if (tt_thread_has_teb()) { lo = TEB_FIELD(uintptr_t, TEB_StackLimit); hi = TEB_FIELD(uintptr_t, TEB_StackBase); }
    uintptr_t sp = (uintptr_t)__builtin_frame_address(0) & ~(uintptr_t)(sizeof(void *) - 1);
#ifdef __x86_64__
    extern __attribute__((visibility("hidden"))) __thread uintptr_t tt_sud_last_guest_rsp __attribute__((tls_model("local-exec")));
    if (tt_syscall_on_stack(sp)) {
        uintptr_t gsp = tt_sud_last_guest_rsp & ~(uintptr_t)(sizeof(void *) - 1);
        if (gsp && !tt_syscall_on_stack(gsp)) sp = gsp;
    }
#endif
    const void *const *w = (const void *const *)sp;
    size_t nw = lo && hi > lo && sp >= lo && sp < hi ? (hi - sp) / sizeof(void *) : 0;
    stack_t alt = {};
    bool host_stack = tt_syscall_on_stack(sp) || (!sigaltstack(nullptr, &alt) && (alt.ss_flags & SS_ONSTACK));
    if (lo && !nw && !host_stack) {
        /* a stack of the program's own outside the TEB's bounds (BO4's trampoline on a heap stack): 4 KiB from sp,
         * copied without a fault or using up a PAGE_GUARD, up to the first page that is not readable. Not the
         * runtime's system call or signal stack (a direct "syscall"): no program frames there */
        const void **off_teb = trace_exit_off_teb;
        struct iovec l = { off_teb, sizeof trace_exit_off_teb }, r[2];
        size_t first = 0x1000 - (sp & 0xFFF);
        r[0] = { (void *)sp, first };
        r[1] = { (void *)(sp + first), sizeof trace_exit_off_teb - first };
        ssize_t got = process_vm_readv(getpid(), &l, 1, r, first < sizeof trace_exit_off_teb ? 2 : 1, 0);
        if (got > 0) { w = off_teb; nw = (size_t)got / sizeof(void *); }
    }
    tt_log("  stack scanned: %s, sp %p, %zu words\n", !nw ? "none (no program stack)" : w == trace_exit_off_teb ? "a copy from sp off the TEB's stack" : "the TEB's stack", (void *)sp, nw);
    bool off_teb_stack = (w == trace_exit_off_teb);
    bool forged_ra = !caller || (!tt_code_is_titania(caller) && !tt::with_module_by_addr(caller, [](tt_module *m) { return m != nullptr; }));
    bool dump_diag = (code != 0) || off_teb_stack || forged_ra || !strcmp(what, "NtTerminateProcess");
    const void *top_addrs[4];
    size_t n_top = 0;
    const void *teb_top_addrs[4];
    size_t n_teb_top = 0;
    uintptr_t teb_saved_sp = 0;
    if (nw) {
        std::string line = "  stack (return addresses into program modules, innermost first):";   /* (and executable heap memory: [region]) */
        static exec_ranges x;   /* once per process (done): not on the stack being scanned, no 800 bytes more of it */
        stack_callers(w, nw, x, line, dump_diag ? top_addrs : nullptr, dump_diag ? 4 : 0, dump_diag ? &n_top : nullptr);
        tt_log("%s\n", line.c_str());
        if (off_teb_stack) {
            /* Also scan up to 128 KiB of the thread's real TEB stack (preferring a saved RSP in [lo, hi), else top 128 KiB) */
            const size_t MAX_TEB_SCAN = 128 * 1024;
            uintptr_t saved_sp = 0, scanned_lo = 0, scanned_hi = 0;
            int tfound = 0;
            std::string teb_line;
            if (lo && hi > lo) {
                for (size_t i = 0; i < nw; i++) {
                    uintptr_t a = (uintptr_t)w[i];
                    if (a >= lo && a < hi && !(a & (sizeof(void *) - 1)) && (!saved_sp || a < saved_sp)) saved_sp = a;
                }
                teb_saved_sp = saved_sp;
                auto scan_range = [&](uintptr_t start, uintptr_t end, std::string &out_line, uintptr_t &out_hi) -> int {
                    int n = 0;
                    uintptr_t cur = start;
                    while (cur < end && n < 24) {
                        size_t chunk = std::min<size_t>(sizeof trace_exit_teb_copy, end - cur);
                        size_t to_page = 0x1000 - (cur & 0xFFF);
                        if (chunk > to_page) chunk = to_page;
                        struct iovec lv = { trace_exit_teb_copy, chunk }, rv = { (void *)cur, chunk };
                        ssize_t tgot = process_vm_readv(getpid(), &lv, 1, &rv, 1, 0);
                        if (tgot <= 0) break;
                        size_t tnw = (size_t)tgot / sizeof(void *);
                        const void *prev_v = nullptr;
                        for (size_t i = 0; i < tnw && n < 24; i++) {
                            const void *v = trace_exit_teb_copy[i];
                            if (v == prev_v) continue;
                            bool non_builtin = false, in_hdr = false;
                            bool pe = tt::with_module_by_addr(v, [&](tt_module *m) {
                                in_hdr = m && (size_t)((const uint8_t *)v - m->base) < 0x1000u;
                                non_builtin = m && !m->builtin && !in_hdr;
                                return non_builtin && in_exec_section(m, v, x);
                            });
                            if (in_hdr) continue;
                            if (!pe && non_builtin && is_exec_page(v)) pe = true;
                            if (!pe) continue;
                            prev_v = v;
                            if (n_teb_top < 4) {
                                bool tdup = false;
                                for (size_t j = 0; j < n_teb_top; j++) if (teb_top_addrs[j] == v) { tdup = true; break; }
                                if (!tdup) teb_top_addrs[n_teb_top++] = v;
                            }
                            tt_code_name(v, c, sizeof c);
                            out_line += ' '; out_line += c;
                            n++;
                        }
                        cur += (size_t)tgot;
                        if ((size_t)tgot < chunk) break;
                    }
                    out_hi = cur;
                    return n;
                };
                if (saved_sp) {
                    scanned_lo = saved_sp;
                    uintptr_t end = (hi - saved_sp > MAX_TEB_SCAN) ? (saved_sp + MAX_TEB_SCAN) : hi;
                    tfound = scan_range(saved_sp, end, teb_line, scanned_hi);
                }
                if (!tfound) {
                    uintptr_t limit = (hi - lo > MAX_TEB_SCAN) ? (hi - MAX_TEB_SCAN) : lo;
                    uintptr_t top_lo = hi;
                    uintptr_t p = (hi - 1) & ~(uintptr_t)0xFFF;
                    for (;;) {
                        uintptr_t probe = p < limit ? limit : p;
                        uint8_t b;
                        if (!self_read((const void *)probe, &b, 1)) break;
                        top_lo = probe;
                        if (probe <= limit || p < 0x1000) break;
                        p -= 0x1000;
                    }
                    top_lo = (top_lo + sizeof(void *) - 1) & ~(uintptr_t)(sizeof(void *) - 1);
                    if (top_lo < hi && top_lo != saved_sp) {
                        scanned_lo = top_lo;
                        tfound = scan_range(top_lo, hi, teb_line, scanned_hi);
                    }
                }
            }
            tt_log("  real TEB stack (lo=%p hi=%p saved_sp=%p scanned=%p..%p, %d frames):%s\n",
                   (void *)lo, (void *)hi, (void *)saved_sp, (void *)scanned_lo, (void *)scanned_hi,
                   tfound, tfound ? teb_line.c_str() : " (none)");
        }
    }
    if (dump_diag) {
        if (nw) dump_stack_window(off_teb_stack ? "off-teb-sp" : "rsp", sp);
        if (off_teb_stack && teb_saved_sp) dump_stack_window("saved-teb-sp", teb_saved_sp);
        bool caller_dumped = false;
        for (size_t i = 0; i < n_top; i++) {
            if (top_addrs[i] == caller) caller_dumped = true;
            dump_caller_code(top_addrs[i]);
        }
        for (size_t i = 0; i < n_teb_top; i++) {
            bool dup = false;
            for (size_t j = 0; j < n_top; j++) if (top_addrs[j] == teb_top_addrs[i]) { dup = true; break; }
            if (!dup) {
                if (teb_top_addrs[i] == caller) caller_dumped = true;
                dump_caller_code(teb_top_addrs[i]);
            }
        }
        if (!caller_dumped && caller && !tt_code_is_titania(caller)) {
            bool builtin = tt::with_module_by_addr(caller, [](tt_module *m) { return m && m->builtin; });
            if (!builtin) dump_caller_code(caller);
        }
    }
    if (relay) { tt_relay_dump(80); tt_relay_dump_all(40); }
    tt_diag_dump_flight_recorder(what);
    if (dump_diag) { extern void tt_diag_dump_open_files(const char *reason); tt_diag_dump_open_files(what); }
}

/* makes the function at `at` (12 bytes) another one, before the module's pages get their protection */
static void jump_to(uint8_t *at, void *to)
{
#ifdef __x86_64__
    at[0] = 0x48; at[1] = 0xB8; memcpy(at + 2, &to, 8); at[10] = 0xFF; at[11] = 0xE0;   /* movabs rax, to; jmp rax */
#else
    at[0] = 0xB8; memcpy(at + 1, &to, 4); at[5] = 0xFF; at[6] = 0xE0;                   /* mov eax, to; jmp eax */
#endif
}

/* Without a Vulkan device DXVK ends the program in Direct3DCreate9 and faults in the second CreateDXGIFactory1, which D3D11CreateDevice
 * and D3D12CreateDevice call too. Then, and only then, these functions fail before DXVK begins. */
static WINAPI void *no_d3d(UINT) { return nullptr; }
static WINAPI LONG no_d3d9ex(UINT, void **out) { if (out) *out = nullptr; return (LONG)0x8876086A; }   /* D3DERR_NOTAVAILABLE */
static WINAPI LONG no_dxgi(const void */*riid*/, void **out) { if (out) *out = nullptr; return (LONG)0x80004005; }   /* what DXVK's first call says */
static WINAPI LONG no_dxgi2(UINT, const void */*riid*/, void **out) { if (out) *out = nullptr; return (LONG)0x80004005; }
static bool deferred_d3d_vk_check;
static void d3d_without_device(tt_module *m, bool need_mprotect)
{
    /* needs: DXVK goes to Vulkan, its d3d8.dll to d3d9.dll. A DLL without that text (SwiftShader) can do without a card */
    static const struct { const char *dll, *name; void *fn; const char *needs; } entry[] = {
        { "d3d8.dll", "Direct3DCreate8", (void *)no_d3d, "Direct3DCreate9" },
        { "d3d9.dll", "Direct3DCreate9", (void *)no_d3d, "winevulkan.dll" }, { "d3d9.dll", "Direct3DCreate9Ex", (void *)no_d3d9ex, "winevulkan.dll" },
        { "dxgi.dll", "CreateDXGIFactory", (void *)no_dxgi, "winevulkan.dll" }, { "dxgi.dll", "CreateDXGIFactory1", (void *)no_dxgi, "winevulkan.dll" },
        { "dxgi.dll", "CreateDXGIFactory2", (void *)no_dxgi2, "winevulkan.dll" },
    };
    extern bool tt_anticheat_eos_game(void);
    extern bool tt_anticheat_game_named(void);
    for (const auto &e : entry) {
        if (strcmp(m->name, e.dll)) continue;
        if (tt_vk_seen_device() || !memmem(m->base, m->size, e.needs, strlen(e.needs))) return;
        if (!need_mprotect && tt_anticheat_eos_game() && !tt_anticheat_game_named()) {
            __atomic_store_n(&deferred_d3d_vk_check, true, __ATOMIC_RELEASE);
            return;
        }
        if (tt_vk_has_device()) return;
        static int said;
        if (!__atomic_exchange_n(&said, 1, __ATOMIC_RELAXED))
            tt_log("Direct3D is not available: the %s-bit Vulkan driver of your graphics card is missing or finds no card\n", TT_64 ? "64" : "32");
        uint8_t *at = (uint8_t *)find_export(m, e.name, 0, 0);
        if (at && rva_in(m->size, (uint64_t)(at - m->base), 12)) {
            if (need_mprotect) {
                uintptr_t pg = (uintptr_t)at & ~(uintptr_t)0xFFF;
                size_t span = (((uintptr_t)at + 12 + 0xFFF) & ~(uintptr_t)0xFFF) - pg;
                if (mprotect((void *)pg, span, PROT_READ | PROT_WRITE) == 0) {
                    jump_to(at, e.fn);
                    __builtin___clear_cache((char *)at, (char *)at + 12);
                    mprotect((void *)pg, span, PROT_READ | PROT_EXEC);
                }
            } else {
                jump_to(at, e.fn);
            }
        }
    }
}
static bool deferred_exe_os_ver;
static WORD deferred_exe_os_args[4];
void tt_loader_finish_d3d_vk_check(void)
{
    if (__atomic_exchange_n(&deferred_exe_os_ver, false, __ATOMIC_ACQ_REL)) {
        extern void tt_actctx_apply_exe_os_version(WORD os_major, WORD os_minor, WORD sub_major, WORD sub_minor);
        tt_actctx_apply_exe_os_version(deferred_exe_os_args[0], deferred_exe_os_args[1],
                                       deferred_exe_os_args[2], deferred_exe_os_args[3]);
    }
    if (!__atomic_exchange_n(&deferred_d3d_vk_check, false, __ATOMIC_ACQ_REL)) return;
    if (tt_vk_seen_device() || tt_vk_has_device()) return;
    for (const char *dll : { "d3d8.dll", "d3d9.dll", "dxgi.dll" }) {
        tt::with_module_by_name(dll, [](tt_module *m) {
            if (m && !m->builtin && !m->exe_as_library) d3d_without_device(m, /*need_mprotect=*/true);
        });
    }
}

/* Proton's Steam integration: a Windows steamclient(64).dll or gameoverlayrenderer(64).dll gets a jump
 * at every export lsteamclient.dll also has (and at its entry point), so games talk to the Linux Steam
 * client through lsteamclient (src/unixlib.cpp hosts its Linux half). 64-bit: DllMain is not run;
 * 32-bit steamclient.dll: its imports are not resolved either and the header keeps the file's
 * ImageBase, as in Proton. Returns true if imports must not be resolved. PROTON_DISABLE_LSTEAMCLIENT=1
 * turns it off. */
bool tt_loader::steam_redirect(tt_module *m, const char *path)
{
    char base[64];
    snprintf(base, sizeof base, "%s", m->name);
    size_t bl = strlen(base);
    if (bl > 4 && !strcmp(base + bl - 4, ".dll")) base[bl - 4] = 0;
    bool is32 = !strcmp(base, "steamclient");
    if (!lsteamclient_enabled() || !(is32 || !strcmp(base, "steamclient64") || !strcmp(base, "gameoverlayrenderer") || !strcmp(base, "gameoverlayrenderer64")))
        return false;
    DWORD err = 0;
    const char *prev_dir = load_dir;
    DWORD prev_flags = load_flags;
    load_dir = nullptr;
    load_flags = 0;
    tt_module *ls = tt_load_library("lsteamclient.dll", &err);
    load_dir = prev_dir;
    load_flags = prev_flags;
    if (!ls || ls == m) {
        if (ls == m) release_module(ls);
        tt_log("%s: lsteamclient.dll not found; the Windows Steam client runs unredirected\n", m->name);
        return false;
    }
    /* Record lsteamclient as a dependency of m so tt_process_attach_module(m) runs its DllMain
     * (loading lsteamclient.so) and unload_module(m) releases our reference on FreeLibrary. */
    bool have = false;
    for (int i = 0; !have && i < m->nfwd_deps; i++) have = m->fwd_deps[i] == ls;
    if (have) {
        release_module(ls);
    } else {
        tt_module **deps = (tt_module **)realloc(m->fwd_deps, (size_t)(m->nfwd_deps + 1) * sizeof *deps);
        if (!deps) { release_module(ls); return false; }
        forwarder_edge(m, ls);
        m->fwd_deps = deps;
        m->fwd_deps[m->nfwd_deps++] = ls;
    }
    const IMAGE_DATA_DIRECTORY *dd = pe_dir(m->base, DIR_EXPORT);
    int n = 0;
    if (dd->Size && export_dir_ok(m->base, m->size, dd)) {
        IMAGE_EXPORT_DIRECTORY *ed = (IMAGE_EXPORT_DIRECTORY *)rva(m, dd->VirtualAddress);
        DWORD *names = (DWORD *)rva(m, ed->AddressOfNames), *funcs = (DWORD *)rva(m, ed->AddressOfFunctions);
        WORD *ords = (WORD *)rva(m, ed->AddressOfNameOrdinals);
        for (DWORD i = 0; i < ed->NumberOfNames; i++) {
            if (ords[i] >= ed->NumberOfFunctions || !rva_str(m->base, m->size, names[i])) continue;
            DWORD f = funcs[ords[i]];
            if (f >= dd->VirtualAddress && f < dd->VirtualAddress + dd->Size) continue;      /* a forwarder, not code */
            if (!rva_in(m->size, f, 12)) continue;
            void *to = find_export(ls, (const char *)rva(m, names[i]), 0, 0);
            if (to) { jump_to(m->base + f, to); n++; }
        }
    }
    void *m_ep = tt_module_entry(m), *ls_ep = tt_module_entry(ls);
    if (m_ep && ls_ep) jump_to((uint8_t *)m_ep, ls_ep);
    m->entry = NULL;                                       /* DllMain is not run */
    if (m->ldr) __atomic_store_n(&m->ldr->EntryPoint, (PVOID)NULL, __ATOMIC_RELEASE);
    m->steam_redirected = true;
    if (is32) {                                            /* the header shows the preferred base from the file */
        int fd = tt_open_regular_ro(path);
        IMAGE_DOS_HEADER *dos = (IMAGE_DOS_HEADER *)m->base;
        PE_ULONG_PTR *ib = &nt_headers(m->base)->OptionalHeader.ImageBase;
        if (fd >= 0) { (void)pread_eintr(fd, ib, sizeof *ib, (off_t)((uint8_t *)ib - m->base)); close(fd); }
        (void)dos;
    }
    tt_log("%s: %d exports redirected to lsteamclient.dll\n", m->name, n);
    return is32;
}
/* shlwapi's ...WrapW / ...WrapA / ...Wrap exports forward on Windows NT to the plain function in its
 * owning DLL (user32, kernel32, advapi32, ...). */
static const char *shlwapi_wrap_target(const char *func, char *out, size_t outsz)
{
    size_t n = strlen(func);
    if (n < 6 || n >= outsz) return nullptr;
    if (!strcmp(func + n - 5, "WrapW") || !strcmp(func + n - 5, "WrapA")) {
        memcpy(out, func, n - 5);
        out[n - 5] = func[n - 1];
        out[n - 4] = 0;
        return out;
    }
    if (!strcmp(func + n - 4, "Wrap")) {
        memcpy(out, func, n - 4);
        out[n - 4] = 0;
        return out;
    }
    return nullptr;
}
/* True if `dll`'s own export tables explicitly tombstone `sym` with fn == nullptr (e.g. ucrtbase
 * crt_nls_ucrt suppressing msvcrt's LCID-signature __crt* NLS wrappers). */
static bool own_export_blocked(const char *dll, const char *sym)
{
    return tt_loader_own_export_blocked(dll, sym);
}
/* Find the owning builtin DLL name for code export `sym` within `group` (skipping `skip_dll`,
 * win32u, and synthetic table names). Returns nullptr for data exports or hidden/internal names. */
static const char *find_export_owner(const char *group, const char *skip_dll, const char *sym)
{
    if (!group || !sym || sym[0] == '#' || hidden_export(sym) || wine_internal_name(sym) || !strncmp(sym, "Titania", 7) || is_per_dll_export(sym))
        return nullptr;
    return tt_loader_find_export_owner(group, skip_dll, sym, is_builtin_only, is_code);
}
extern "C" void *tt_crtdll_data_lookup(const char *func);
/* program: GetProcAddress asks, so a builtin has what its export directory holds, as on Windows; imports and forwarders
 * also find what MinGW's import libraries and Titania's group tables put elsewhere. hint: native_export's */
static void *find_export(tt_module *m, const char *name, WORD ordinal, int depth, bool program, int hint)
{
    if (m->builtin) {   /* builtin ordinal exports are registered as "#N" */
        char ord[8] = "";
        if (!name) {
            char *c = ord + sizeof ord; *--c = 0;   /* "#N" without snprintf */
            unsigned v = ordinal; do { *--c = (char)('0' + v % 10); v /= 10; } while (v);
            *--c = '#';
            memmove(ord, c, (size_t)(ord + sizeof ord - c));
        }
        /* Builtins with a lazy PE export directory return their in-image MEM_IMAGE PAGE_EXECUTE_READ
         * thunks/stubs (and i386 .data Wow64Transition) matching PE EAT & \KnownDlls; under
         * TITANIA_RELAY=1 the .data table slots hold relay_wrap(...) so relay tracing keeps working. */
        lazy_dir *ld = lazy_dir_by_base(m->base);
        char mlname_buf[96];
        const char *mlname = ld ? ld->lname : nullptr;
        if (!mlname) { base_name_lower(m->name, mlname_buf, sizeof mlname_buf, true); mlname = mlname_buf; }
        const char *lookup = name;
        if (!lookup) lookup = ordinal_name(eat_dll_stem(mlname), ord);
#ifdef __x86_64__
        if (lookup && ld && ld->layout.stubs && is_stub_base(m->base + ld->layout.stubs_rva)) {
            int set = m->base + ld->layout.stubs_rva == __atomic_load_n(&win32u_stubs, __ATOMIC_ACQUIRE) ? TT_STUBS_WIN32U : TT_STUBS_NTDLL;
            int i = tt_syscall_stub_index(set, lookup);
            if (i >= 0) return m->base + ld->layout.stubs_rva + 32 * i;
        }
        if (lookup && m->base == k32_body_base) {
            uint8_t *kb = __atomic_load_n(&k32_body, __ATOMIC_ACQUIRE);
            if (!strcmp(lookup, "GetProcAddress")) return kb;
            if (!strcmp(lookup, "BaseThreadInitThunk")) return kb + K32_BODY_BTIT_OFF;
        }
#endif
        if (lookup && m->base == __atomic_load_n(&nt_body_base, __ATOMIC_ACQUIRE)) {
            uint8_t *nb = __atomic_load_n(&nt_body, __ATOMIC_RELAXED);
            if (!strcmp(lookup, "RtlUserThreadStart")) return nb + NT_BODY_UTS_OFF;
            if (!strcmp(lookup, "KiUserExceptionDispatcher")) return nb + NT_BODY_KUED_OFF;
#ifdef __x86_64__
            if (!strcmp(lookup, "KiUserApcDispatcher")) return nb + NT_BODY_KUAD_OFF;
            if (!strcmp(lookup, "LdrInitializeThunk")) return nb + NT_BODY_LDR_OFF;
            if (!strcmp(lookup, "__wine_unix_call") && !relay_enabled()) return nb + NT_BODY_UNIXCALL_OFF;
            if (!strcmp(lookup, "wine_nt_to_unix_file_name") && !relay_enabled()) return nb + NT_BODY_NT2UNIX_OFF;
            if (!strcmp(lookup, "wine_server_call") && !relay_enabled()) return nb + NT_BODY_SRVCALL_OFF;
            if (!strcmp(lookup, "KiUserCallbackDispatcher") && !relay_enabled()) return nb + NT_BODY_KUCB_OFF;
#else
            if (!strcmp(lookup, "KiFastSystemCallRet")) return nb + NT_BODY_KFSCRET_OFF;
#endif
            if (!strcmp(lookup, "wine_get_version") && !relay_enabled()) return nb + NT_BODY_WINE_VER_OFF;
            if (!strcmp(lookup, "wine_get_build_id") && !relay_enabled()) return nb + NT_BODY_WINE_BID_OFF;
            if (!strcmp(lookup, "DbgUserBreakPoint")) return nb + NT_BODY_USERBP_OFF;
            if (!strcmp(lookup, "DbgBreakPoint")) return nb + NT_BODY_DBGBP_OFF;
        }
#ifndef __x86_64__
        /* On i386, seh32.cpp treats faults inside [tt_fpconv_begin, tt_fpconv_end) as program FP exceptions
         * and tests/crtext.c verifies ExceptionAddress lies inside [msvcrt!_ftol, msvcrt!_ftol2_sse_excpt+64]:
         * return the direct fpconv entry points from msvcrt (bypassing the .text thunk) while keeping them
         * callable in msvcrt's PE EAT for manual walkers. */
        if (lookup && !strcmp(mlname, "msvcrt") && is_i386_fpconv_name(lookup))
            return tt_builtin_lookup(m->name, lookup);
#endif
        if (lookup && ld) {
            const bool want_relay = relay_enabled();
            if (!want_relay && __atomic_load_n(&ld->state, __ATOMIC_ACQUIRE) != 2 &&
                (!dir_race[0] || strcmp(dir_race, ld->lname))) {
                if (const base_eat_dll *pre = base_eat_find(ld->lname)) {
                    const int sidx =
#ifdef __x86_64__
                        (ld->layout.stubs && is_stub_base(ld->base + ld->layout.stubs_rva)) ? 1 : 0;
#else
                        0;
#endif
                    if (ld->layout.dir_rva == pre->dir_rva[sidx] &&
                        ld->layout.data_rva == pre->data_rva[sidx] &&
                        ld->layout.table_rva == pre->table_rva[sidx]) {
                        const base_eat_named *en = (const base_eat_named *)(const void *)(tt_base_eat_blob + pre->named_off);
                        int lo = 0, hi = (int)pre->n_names - 1;
                        while (lo <= hi) {
                            int mid = (lo + hi) / 2;
                            int c = strcmp(lookup, base_eat_str(en[mid].name_off));
                            if (!c) {
                                if (en[mid].fwd_off)
                                    return resolve_forwarder(m, base_eat_str(en[mid].fwd_off), depth);
                                if (en[mid].flags & BASE_EAT_F_TABLE_DATA) {
                                    return en[mid].fn_off == BASE_EAT_DYN_DATA
                                        ? tt_builtin_lookup(mlname, lookup)
                                        : base_eat_fn(en[mid].fn_off);
                                }
                                return ld->base + en[mid].rva[sidx];
                            }
                            if (c < 0) hi = mid - 1; else lo = mid + 1;
                        }
                        goto after_eat_name_lookup;
                    }
                }
            }
            lazy_dir_ensure(*ld, want_relay);
            const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)(ld->base + ld->layout.dir_rva);
            if (ed->NumberOfNames) {
                const DWORD *funcs = (const DWORD *)(const void *)(ld->base + ed->AddressOfFunctions);
                const DWORD *names = (const DWORD *)(const void *)(ld->base + ed->AddressOfNames);
                const WORD *ords = (const WORD *)(const void *)(ld->base + ed->AddressOfNameOrdinals);
                int lo = 0, hi = (int)ed->NumberOfNames - 1;
                while (lo <= hi) {
                    int mid = (lo + hi) / 2;
                    int c = strcmp(lookup, (const char *)(ld->base + names[mid]));
                    if (!c) {
                        DWORD f = funcs[ords[mid]];
                        if (f >= ld->layout.dir_rva && f < ld->layout.dir_end)
                            return resolve_forwarder(m, (const char *)(ld->base + f), depth);
                        if (f >= ld->layout.table_rva && f < ld->layout.table_rva + ld->layout.table_span) {
                            if (!strcmp(mlname, "crtdll")) {
                                if (void *d = tt_crtdll_data_lookup(lookup)) return d;
                            }
                            void *data_ptr = nullptr;
                            memcpy(&data_ptr, ld->base + f, sizeof data_ptr);
                            return data_ptr;
                        }
                        return ld->base + f;
                    }
                    if (c < 0) hi = mid - 1; else lo = mid + 1;
                }
            }
        }
after_eat_name_lookup:
        /* Builtin PE EAT ordinal lookup: resolve any populated slot in funcs[ordinal - ed->Base]
         * (matching Windows LdrGetProcedureAddressForCaller on the module's EAT; unpinned holes have RVA 0). */
        if (!name && ld && ordinal > 0) {
            lazy_dir_ensure(*ld, relay_enabled());
            const IMAGE_EXPORT_DIRECTORY *ed = (const IMAGE_EXPORT_DIRECTORY *)(const void *)(ld->base + ld->layout.dir_rva);
            if (ordinal >= ed->Base && (DWORD)(ordinal - ed->Base) < ed->NumberOfFunctions) {
                const DWORD *funcs = (const DWORD *)(const void *)(ld->base + ed->AddressOfFunctions);
                DWORD f = funcs[ordinal - ed->Base];
                if (f) {
                    if (f >= ld->layout.dir_rva && f < ld->layout.dir_end)
                        return resolve_forwarder(m, (const char *)(ld->base + f), depth);
                    if (f >= ld->layout.table_rva && f < ld->layout.table_rva + ld->layout.table_span) {
                        void *data_ptr = nullptr;
                        memcpy(&data_ptr, ld->base + f, sizeof data_ptr);
                        return data_ptr;
                    }
                    return ld->base + f;
                }
            }
        }
        if (program && (ld || !__atomic_load_n(&lazy_dir_oom, __ATOMIC_ACQUIRE)) &&
            !(name && (!strncmp(name, "Titania", 7) || wine_internal_name(name)))) {
            if (name) {
                extern void *tt_d3d_native_resolve_sym(const char *lname, const char *sym);
                if (void *nfn = tt_d3d_native_resolve_sym(mlname, name))
                    return relay_wrap(nfn, m->name, name, 0);
            }
            return NULL;
        }
        if (lookup && !strcmp(mlname, "shlwapi")) {
            if (!strcmp(lookup, "DelayLoadFailureHook"))
                return resolve_forwarder(m, "kernel32.DelayLoadFailureHook", depth);
            char wbuf[96];
            if (shlwapi_wrap_target(lookup, wbuf, sizeof wbuf)) {
                static const char *const wrap_groups[] = { "user32", "kernel32", "gdi32", "comdlg32", "version", "winmm", "mpr" };
                const char *owner = nullptr;
                for (const char *g : wrap_groups)
                    if ((owner = find_export_owner(g, "shlwapi", wbuf))) break;
                if (owner) {
                    if (!strcmp(owner, "kernel32") && is_kernelbase_only(wbuf)) owner = "kernelbase";
                    else if (!strcmp(owner, "kernel32") && is_ntdll_only(wbuf)) owner = "ntdll";
                    if (void *r = resolve_forwarder_target(m, owner, wbuf, 0, depth)) return r;
                }
            }
        }
        if (lookup && own_export_blocked(eat_dll_stem(mlname), lookup)) return NULL;
        /* MinGW import libraries (libcomctl32.a) bind v6-only names (DSA_Clone, GetWindowSubclass, etc.)
         * statically to COMCTL32.dll even in binaries without a v6 manifest: tt_get_proc_address rejects
         * them on v5 before calling find_export, while PE import resolution calls find_export directly. */
        if (!strcmp(mlname, "comctl32") && lookup && comctl32_v6_only_name(lookup)) {
            if (void *fn = tt_builtin_lookup("comctl32", lookup))
                return name ? relay_wrap(fn, m->name, name, 0) : relay_wrap(fn, m->name, NULL, ordinal);
        }
        if (depth < 8 && lookup && !strncmp(lookup, "_o_", 3) && lookup[3] && !strcmp(mlname, "ucrtbase")) {
            if (own_export_blocked(mlname, lookup + 3)) return NULL;
            if (void *r = find_export(m, lookup + 3, 0, depth + 1)) { void *o = tt_crt_o_fn(lookup + 3, r); return o ? o : r; }
        }
        /* Non-base builtins whose group fallback resolves an export owned by another builtin (e.g. shcore -> shlwapi,
         * sechost -> advapi32): route through the owning DLL's in-image thunk for pointer-identity parity.
         * Never redirect across "msvcrt" group siblings (crtdll/msvcrtd/msvcr70/msvcr71/msvcrt40/msvcrt20/ucrtbase inherit only from msvcrt). */
        if (lookup && m->builtin_group && strcmp(m->builtin_group, "msvcrt") && !is_base_dll(mlname) && !is_apiset_name(mlname)) {
            const char *mstem = eat_dll_stem(mlname);
            const char *owner = find_export_owner(m->builtin_group, mstem, lookup);
            if (owner) {
                if (!strcmp(owner, "kernel32") && is_kernelbase_only(lookup)) owner = "kernelbase";
                else if (!strcmp(owner, "kernel32") && is_ntdll_only(lookup)) owner = "ntdll";
                if (strcmp(owner, mstem) != 0)
                    if (void *r = resolve_forwarder_target(m, owner, lookup, 0, depth)) return r;
            }
        }
        /* MinGW import libraries bind some kernelbase-only / ntdll-only / advapi32-lacks symbols to
         * kernel32.dll or advapi32.dll (tt_get_proc_address rejects these before calling find_export,
         * while PE import resolution calls find_export directly): route to the real owning DLL's
         * in-image thunk rather than failing or leaking raw host ELF pointers. */
        if (lookup && !strcmp(mlname, "kernel32")) {
            if (is_kernelbase_only(lookup))
                if (void *r = resolve_forwarder_target(m, "kernelbase", lookup, 0, depth)) return r;
            if (is_ntdll_only(lookup))
                if (void *r = resolve_forwarder_target(m, "ntdll", lookup, 0, depth)) return r;
        }
        if (lookup && !strcmp(mlname, "advapi32") && advapi32_lacks(lookup)) {
            if (void *r = resolve_forwarder_target(m, "kernelbase", lookup, 0, depth)) return r;
        }
        void *fn = name ? tt_builtin_lookup(m->name, name) : tt_builtin_lookup(m->name, ord);
        if (!fn) return NULL;
        /* A builtin with a PE EAT serves every real code export via its in-image thunks/stubs/forwarders
         * above; never leak raw host ELF code pointers to guest GetProcAddress/imports (only non-code data
         * exports like msvcrt!_iob, gated Wine internal plumbing, or TITANIA_TEST_HOOKS=1 Titania* hooks pass). */
        if (ld && is_code(fn)) {
            bool allow_host = (lookup && (!strncmp(lookup, "Titania", 7) || wine_internal_name(lookup))) ||
                              tt_d3d_native_is_code(fn);
            if (!allow_host) return NULL;
        }
        return name ? relay_wrap(fn, m->name, name, 0) : relay_wrap(fn, m->name, NULL, ordinal);
    }
    uint32_t f;
    bool forwarder;
    if ((name ? native_export(m, name, hint, &f, &forwarder) : native_export_ord(m, ordinal, &f, &forwarder)) <= 0) return NULL;
    if (forwarder) {
        std::string to;   /* a copy: its page may be closed at any moment */
        for (uint8_t c; ; to.push_back((char)c)) {
            if (f + to.size() >= m->size || !tt_peek_u8(m->base + f + to.size(), &c)) return NULL;
            if (!c) break;
        }
        return resolve_forwarder(m, to.c_str(), depth);
    }
    return rva(m, f);
}

/* Names Windows exports from kernelbase and the API sets only. kernel32 shares Titania's table, but
 * GetProcAddress(kernel32, ...) must fail for them: programs probe kernel32 to choose a code path
 * (VLC's DllMain only initialises its fallback when kernel32!WaitOnAddress is missing). Imports keep
 * resolving: mingw's import libraries bind some of these to kernel32. */
static constexpr const char *kernelbase_only[] = {
#include "kernelbase_only.inc"
};
/* where the names begin that start with a letter: every start of a program asks for some 16000 names */
static constexpr auto kernelbase_only_at = [] {
    struct { uint16_t at[129]; } r = {};
    for (size_t c = 0, i = 0; c <= 128; r.at[c++] = (uint16_t)i)
        while (i < sizeof kernelbase_only / sizeof *kernelbase_only && (size_t)kernelbase_only[i][0] < c) i++;
    return r;
}();
static bool is_kernelbase_only(const char *name)
{
    const unsigned char first = (unsigned char)*name;
    if (first > 127) return false;
    size_t lo = kernelbase_only_at.at[first], hi = kernelbase_only_at.at[first + 1];
    while (lo < hi) {
        size_t mid = (lo + hi) / 2;
        int c = strcmp(name, kernelbase_only[mid]);
        if (!c) return true;
        if (c < 0) hi = mid; else lo = mid + 1;
    }
    return false;
}
/* kernelbase-only names that advapi32 lacks too, though its builtin resolves the kernel32 group's names (Wine's
 * advapi32.spec misses many of Windows' advapi32 exports, so this is a list of checked names, not the spec's
 * difference). Bug: GetProcAddress(advapi32, "CheckTokenMembershipEx") succeeded; Windows has it in kernelbase
 * and api-ms-win-security-base-l1-2-0 only. */
static bool advapi32_lacks(const char *name) { return !strcmp(name, "CheckTokenMembershipEx"); }
/* ntdll's names (Rtl, Nt, Zw, Ldr, Dbg, Etw, Tp, Csr) that kernel32 shares Titania's table with: Windows' kernel32
 * exports only these Rtl forwarders (bug: GetProcAddress(kernel32, "RtlVerifyVersionInfo") succeeded) */
static bool is_ntdll_only(const char *name)
{
    static const char *const prefixes[] = { "Rtl", "Nt", "Zw", "Ldr", "Dbg", "Etw", "Tp", "Csr" };
    bool hit = false;
    for (const char *p : prefixes) { size_t n; if (*name == *p && !strncmp(name, p, n = strlen(p)) && name[n] >= 'A' && name[n] <= 'Z') { hit = true; break; } }
    if (!hit) return false;
    static const char *const kernel32_rtl[] = { "NtVdm64CreateProcessInternalW", "RtlAddFunctionTable", "RtlCaptureContext", "RtlCaptureStackBackTrace",
        "RtlDeleteFunctionTable", "RtlFillMemory", "RtlInstallFunctionTableCallback", "RtlLookupFunctionEntry",
        "RtlMoveMemory", "RtlPcToFileHeader", "RtlUnwind", "RtlUnwindEx", "RtlVirtualUnwind", "RtlZeroMemory",
#ifdef __x86_64__
        "RtlCompareMemory", "RtlCopyMemory", "RtlIsEcCode", "RtlRaiseException", "RtlRestoreContext", "RtlVirtualUnwind2",
#endif
    };
    for (const char *k : kernel32_rtl) if (tt_str_is(name, k)) return false;
    return true;
}
void *tt_get_proc_address(tt_module *m, const char *name, WORD ordinal)
{
    tt_fwd_loop_err = false;
    if (name && m->builtin && !strcmp(m->name, "kernel32.dll") && (is_kernelbase_only(name) || is_ntdll_only(name))) return NULL;
    if (name && m->builtin && !strcmp(m->name, "advapi32.dll") && advapi32_lacks(name)) return NULL;
    if (m->builtin && !strcmp(m->name, "comctl32.dll") && !(tt_module_ldr_flags(m) & LDRP_REDIRECTED)) {
        if (name && comctl32_v6_only_name(name)) return NULL;
        if (!name && comctl32_v6_only_ord(ordinal)) return NULL;
    }
    tt::LoaderUnwindGuard ldr_guard;
    ldr_guard.enter_ru();
    FwdAttachGuard fwd_guard;
    void *p = find_export(m, name, ordinal, 0, true);
    if (!fwd_guard.attach()) return NULL;   /* a forwarder loaded its target: DllMain failed */
    return p;
}

/* ------------------------------------------------------------------ imports */

/* the DLL an import descriptor names, as resolve_imports loads it */
static bool steam_redirected(tt_module *m) { return m->steam_redirected && (!strcmp(m->name, "steamclient64.dll") || !strcmp(m->name, "gameoverlayrenderer64.dll")); }
const char *tt_loader::import_dll_name(tt_module *m, const char *dll)
{
    bool steam64 = steam_redirected(m);
    if (steam64 && (!strcasecmp(dll, "tier0_s64.dll") || !strcasecmp(dll, "vstdlib_s64.dll"))) return "ntdll.dll";
    return dll;
}
/* The import descriptors (up to the first without a name or IAT, as Windows), their DLL names, lookup
 * tables, IATs and hint/name entries inside the image (review R1), in one pass before anything is loaded.
 * Also rejects any FirstThunk IAT write span that overlaps PE headers, the import descriptor table, the
 * TLS directory, DLL/hint-name strings, or another ILT (while allowing OriginalFirstThunk == 0 or == FirstThunk). */
static bool import_dir_ok(const tt_module *m, const IMAGE_DATA_DIRECTORY *id)
{
    const uint8_t *b = m->base;
    size_t size = m->size;
    const int ord_bit = (int)sizeof(PE_ULONG_PTR) * 8 - 1;
    struct Span { uint64_t lo, hi; };
    struct DescSpans { Span iat, ilt, name; };
    std::vector<DescSpans> descs;
    uint64_t desc_end = id->VirtualAddress;
    for (uint64_t r = id->VirtualAddress;; r += sizeof(IMAGE_IMPORT_DESCRIPTOR)) {
        if (!rva_in(size, r, sizeof(IMAGE_IMPORT_DESCRIPTOR))) return false;
        desc_end = r + sizeof(IMAGE_IMPORT_DESCRIPTOR);
        const IMAGE_IMPORT_DESCRIPTOR *d = (const IMAGE_IMPORT_DESCRIPTOR *)(b + r);
        if (!d->Name || !d->FirstThunk) break;
        if (d->Name >= size) return false;
        const uint8_t *nz = (const uint8_t *)memchr(b + d->Name, 0, size - d->Name);
        if (!nz) return false;
        uint64_t t = d->OriginalFirstThunk ? d->OriginalFirstThunk : d->FirstThunk, k = 0;
        for (;; k++) {
            uint64_t at = t + k * sizeof(PE_ULONG_PTR);
            if (!rva_in(size, at, sizeof(PE_ULONG_PTR))) return false;
            PE_ULONG_PTR v = *(const PE_ULONG_PTR *)(b + at);
            if (!v) break;
            if (!(v >> ord_bit)) {
                uint64_t hn = (uint64_t)(DWORD)v;
                if (!rva_in(size, hn, 3) || !memchr(b + hn + 2, 0, size - (size_t)(hn + 2))) return false;
            }
        }
        uint64_t iat_len = k * sizeof(PE_ULONG_PTR);
        if (!rva_in(size, d->FirstThunk, iat_len)) return false;
        descs.push_back({
            { d->FirstThunk, d->FirstThunk + iat_len },
            { t, t + (k + 1) * sizeof(PE_ULONG_PTR) },
            { d->Name, (uint64_t)(nz - b) + 1 },
        });
    }
    auto ov = [](Span a, Span b) { return a.lo < a.hi && b.lo < b.hi && a.lo < b.hi && b.lo < a.hi; };
    const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)b;
    uint64_t lfanew = (uint32_t)dos->e_lfanew;
    const IMAGE_NT_HEADERS_N *nt = (const IMAGE_NT_HEADERS_N *)(b + lfanew);
    uint64_t sec_end = lfanew + 24 + nt->FileHeader.SizeOfOptionalHeader + 40ull * nt->FileHeader.NumberOfSections;
    Span hdr0 = { 0, std::max<uint64_t>(0x40, nt->OptionalHeader.SizeOfHeaders) };
    Span hdr1 = { lfanew, sec_end };
    Span dtab = { id->VirtualAddress, desc_end };
    const IMAGE_DATA_DIRECTORY *td = pe_dir(m->base, DIR_TLS);
    Span tls_s = td->Size && rva_in(size, td->VirtualAddress, sizeof(IMAGE_TLS_DIRECTORY_N))
                 ? Span{ td->VirtualAddress, (uint64_t)td->VirtualAddress + sizeof(IMAGE_TLS_DIRECTORY_N) }
                 : Span{ 0, 0 };
    struct IatEntry { uint64_t lo, hi; size_t idx; };
    std::vector<IatEntry> iats;
    iats.reserve(descs.size());
    for (size_t i = 0; i < descs.size(); i++) {
        Span iat = descs[i].iat;
        if (iat.lo == iat.hi) continue;
        if (ov(iat, hdr0) || ov(iat, hdr1) || ov(iat, dtab) || ov(iat, tls_s)) return false;
        if (iat.lo != descs[i].ilt.lo && ov(iat, descs[i].ilt)) return false;
        iats.push_back({ iat.lo, iat.hi, i });
    }
    if (iats.empty()) return true;
    std::sort(iats.begin(), iats.end(), [](const IatEntry &a, const IatEntry &b) {
        return a.lo != b.lo ? a.lo < b.lo : a.hi < b.hi;
    });
    std::vector<uint8_t> iat_dup(descs.size(), 0);
    std::vector<Span> merged;
    merged.reserve(iats.size());
    size_t prev_idx = 0;
    uint64_t max_hi = 0;
    for (size_t k = 0; k < iats.size(); k++) {
        const IatEntry &e = iats[k];
        if (k && e.lo < max_hi) { iat_dup[e.idx] = 1; iat_dup[prev_idx] = 1; }
        if (!k || e.hi > max_hi) { max_hi = e.hi; prev_idx = e.idx; }
        if (!merged.empty() && e.lo <= merged.back().hi) merged.back().hi = std::max(merged.back().hi, e.hi);
        else merged.push_back({ e.lo, e.hi });
    }
    auto hits_iat = [&](Span s) {
        auto it = std::upper_bound(merged.begin(), merged.end(), s.lo, [](uint64_t x, Span sp) { return x < sp.hi; });
        return it != merged.end() && it->lo < s.hi;
    };
    std::vector<uint64_t> ilt_rvas;
    ilt_rvas.reserve(descs.size());
    for (size_t i = 0; i < descs.size(); i++) {
        if (hits_iat(descs[i].name)) return false;
        Span iat = descs[i].iat, ilt = descs[i].ilt;
        if (iat.lo == iat.hi || iat.lo != ilt.lo) {
            if (hits_iat(ilt)) return false;
        } else {
            if (iat_dup[i] || hits_iat({ iat.hi, ilt.hi })) return false;
        }
        if (iat.lo < iat.hi) ilt_rvas.push_back(ilt.lo);
    }
    std::sort(ilt_rvas.begin(), ilt_rvas.end());
    ilt_rvas.erase(std::unique(ilt_rvas.begin(), ilt_rvas.end()), ilt_rvas.end());
    for (uint64_t t : ilt_rvas) {
        for (uint64_t k = 0;; k++) {
            PE_ULONG_PTR v = *(const PE_ULONG_PTR *)(b + t + k * sizeof(PE_ULONG_PTR));
            if (!v) break;
            if (!(v >> ord_bit)) {
                uint64_t hn = (uint64_t)(DWORD)v;
                const uint8_t *hz = (const uint8_t *)memchr(b + hn + 2, 0, size - (size_t)(hn + 2));
                if (!hz || hits_iat({ hn, (uint64_t)(hz - b) + 1 })) return false;
            }
        }
    }
    return true;
}
/* whether dll!name is unresolved for the first time in this process: each pair is logged once (review 231 L3: a
 * plugin loaded in a loop, or one api-set name imported by many native DLLs, repeated the line). A 64-bit hash of the
 * lower-cased DLL and the name in a fixed open-addressing table; when it is full, everything counts as new. */
static bool unresolved_first(const char *dll, const char *name)
{
    static pthread_mutex_t lk = PTHREAD_MUTEX_INITIALIZER;
    static uint64_t seen[2048];   /* 0: free */
    uint64_t h = TT_FNV1A_64_OFFSET;
    for (const char *p = dll; *p; p++) { h ^= (unsigned char)(*p >= 'A' && *p <= 'Z' ? *p + 32 : *p); h *= TT_FNV1A_64_PRIME; }
    h = (h ^ (uint8_t)'!') * TT_FNV1A_64_PRIME;
    h = tt_fnv1a_64_update(h, name, strlen(name));
    if (!h) h = 1;
    const size_t n = sizeof seen / sizeof *seen;
    tt::SysvScopedLock l(lk);
    for (size_t i = 0, k = (size_t)(h ^ (h >> 32)) & (n - 1); i < n; i++, k = (k + 1) & (n - 1)) {
        if (seen[k] == h) return false;
        if (!seen[k]) { seen[k] = h; return true; }
    }
    return true;
}
namespace {
struct deferred_iat_slot { PE_ULONG_PTR *iat; PE_ULONG_PTR orig; PE_ULONG_PTR fn; };
pthread_mutex_t deferred_iat_lock = PTHREAD_MUTEX_INITIALIZER;
std::vector<deferred_iat_slot> deferred_exe_iat;
void *deferred_exe_base = nullptr;
bool deferred_iat_committed = false;
std::vector<deferred_iat_slot> *defer_exe_iat_out = nullptr;   /* tt_loader_lock held */

/* Query one 4 KiB page's live protection via tt_virtual_query (TEB-less safe, lock-free on MEM_IMAGE).
 * Returns false if the page is no longer a committed, accessible page of the original EXE image. */
bool deferred_iat_page_prot(uintptr_t page, void *exe_base, int *restore_prot, bool *already_rw, uintptr_t *region_end = nullptr)
{
    struct MBI_ { void *Base, *AllocBase; DWORD AllocProt; SIZE_T Size; DWORD State, Protect, Type; };
    static_assert(sizeof(MBI_) == (TT_64 ? 48 : 28), "MEMORY_BASIC_INFORMATION ABI");
    MBI_ mbi{};
    DWORD err = 0;
    if (!tt_virtual_query((const void *)page, &mbi, sizeof mbi, &err)) return false;
    if (mbi.State != 0x1000u /* MEM_COMMIT */ || mbi.Type != 0x1000000u /* MEM_IMAGE */ || mbi.AllocBase != exe_base)
        return false;
    DWORD p = mbi.Protect;
    if ((p & 0x100u /* PAGE_GUARD */) || (p & 0xFFu) == 0x01u /* PAGE_NOACCESS */) return false;
    DWORD base_p = p & 0xFFu;
    bool rw = (base_p == 0x04u /* PAGE_READWRITE */ || base_p == 0x40u /* PAGE_EXECUTE_READWRITE */);
    int lp = PROT_READ;
    if (rw) lp |= PROT_WRITE;
    if (base_p & 0xF0u) lp |= PROT_EXEC;
    *restore_prot = lp;
    *already_rw = rw;
    if (region_end) {
        uintptr_t b = (uintptr_t)mbi.Base;
        *region_end = (mbi.Size <= UINTPTR_MAX - b) ? (b + mbi.Size) : UINTPTR_MAX;
    }
    return true;
}

/* Commit a single deferred IAT slot using 1-page mprotect pair(s) (handles page-straddling and partial-mprotect fallback). */
void commit_deferred_iat_slot_single(const deferred_iat_slot &slot, void *exe_base)
{
    uintptr_t lo = (uintptr_t)slot.iat & ~(uintptr_t)0xFFFu;
    uintptr_t hi = ((uintptr_t)slot.iat + sizeof(PE_ULONG_PTR) - 1) & ~(uintptr_t)0xFFFu;
    int prot_lo = 0, prot_hi = 0;
    bool rw_lo = false, rw_hi = false;
    if (!deferred_iat_page_prot(lo, exe_base, &prot_lo, &rw_lo)) return;
    if (hi != lo && !deferred_iat_page_prot(hi, exe_base, &prot_hi, &rw_hi)) return;
    bool chg_lo = !rw_lo, chg_hi = (hi != lo && !rw_hi);
    if (chg_lo && mprotect((void *)lo, 0x1000u, PROT_READ | PROT_WRITE) != 0) return;
    if (chg_hi && mprotect((void *)hi, 0x1000u, PROT_READ | PROT_WRITE) != 0) {
        if (chg_lo) mprotect((void *)lo, 0x1000u, prot_lo);
        return;
    }
    PE_ULONG_PTR cur = 0;
    memcpy(&cur, slot.iat, sizeof cur);
    if (cur == slot.orig)
        memcpy(slot.iat, &slot.fn, sizeof slot.fn);
    if (chg_hi) mprotect((void *)hi, 0x1000u, prot_hi);
    if (chg_lo) mprotect((void *)lo, 0x1000u, prot_lo);
}

void commit_deferred_iat_slots(const std::vector<deferred_iat_slot> &slots, void *exe_base)
{
    if (slots.empty() || !exe_base) return;
    size_t n = slots.size();
    for (size_t i = 0; i < n; ) {
        uintptr_t lo = (uintptr_t)slots[i].iat & ~(uintptr_t)0xFFFu;
        uintptr_t hi = ((uintptr_t)slots[i].iat + sizeof(PE_ULONG_PTR) - 1) & ~(uintptr_t)0xFFFu;
        int prot = 0;
        bool rw = false;
        uintptr_t reg_end = 0;
        if (!deferred_iat_page_prot(lo, exe_base, &prot, &rw, &reg_end)) { i++; continue; }
        /* Rare page-straddling slot crossing a protection/region boundary: handle its two pages directly. */
        if (hi != lo && hi >= reg_end) {
            commit_deferred_iat_slot_single(slots[i], exe_base);
            i++;
            continue;
        }
        /* Coalesce contiguous same-protection IAT pages into one mprotect pair instead of 2 per 4 KiB page. */
        if (hi > UINTPTR_MAX - 0x1000u) { i++; continue; }
        uintptr_t run_lo = lo;
        uintptr_t run_end = hi + 0x1000u;
        size_t j = i + 1;
        while (j < n) {
            uintptr_t jlo = (uintptr_t)slots[j].iat & ~(uintptr_t)0xFFFu;
            uintptr_t jhi = ((uintptr_t)slots[j].iat + sizeof(PE_ULONG_PTR) - 1) & ~(uintptr_t)0xFFFu;
            if (jlo < run_lo || jlo > run_end || jhi > UINTPTR_MAX - 0x1000u) break;
            if (jhi >= reg_end) {
                /* Extend across adjacent VM regions only when the next page(s) have identical protection. */
                uintptr_t check_page = (jlo >= reg_end) ? jlo : jhi;
                int nprot = 0;
                bool nrw = false;
                uintptr_t nreg_end = 0;
                if (!deferred_iat_page_prot(check_page, exe_base, &nprot, &nrw, &nreg_end) || nprot != prot || nrw != rw || jhi >= nreg_end)
                    break;
                reg_end = nreg_end;
            }
            if (jhi + 0x1000u > run_end) run_end = jhi + 0x1000u;
            j++;
        }
        size_t run_len = (size_t)(run_end - run_lo);
        if (!rw && mprotect((void *)run_lo, run_len, PROT_READ | PROT_WRITE) != 0) {
            if (run_len > 0x1000u) {
                /* Restore any prefix pages Linux modified before failing, then commit per-page safely. */
                mprotect((void *)run_lo, run_len, prot);
                for (size_t k = i; k < j; k++)
                    commit_deferred_iat_slot_single(slots[k], exe_base);
            }
            i = j;
            continue;
        }
        for (size_t k = i; k < j; k++) {
            PE_ULONG_PTR cur = 0;
            memcpy(&cur, slots[k].iat, sizeof cur);
            if (cur == slots[k].orig)
                memcpy(slots[k].iat, &slots[k].fn, sizeof slots[k].fn);
        }
        if (!rw) mprotect((void *)run_lo, run_len, prot);
        i = j;
    }
}
}

void tt_loader_commit_deferred_iat(void)
{
    std::vector<deferred_iat_slot> slots;
    void *exe_base = nullptr;
    pthread_mutex_lock(&deferred_iat_lock);
    deferred_iat_committed = true;
    slots.swap(deferred_exe_iat);
    exe_base = deferred_exe_base;
    pthread_mutex_unlock(&deferred_iat_lock);
    commit_deferred_iat_slots(slots, exe_base);
}

/* The error with which an import that find_export did not find fails the load of its DLL, as on Windows (STATUS_ENTRYPOINT_NOT_FOUND, by
 * ordinal STATUS_ORDINAL_NOT_FOUND); 0: it gets a stub. Only when dep is a DLL of the program's and its export directory has no such entry:
 * a DLL that stands for one of Windows' (a builtin, DXVK, NVIDIA's, Wine's) may lack what Windows' has: it gets a stub.
 * So does an entry that is there but leads nowhere: a forwarder to such a DLL, or to a function that another DLL of the
 * program's lacks (Windows fails there, LDR2-2). */
static __attribute__((noinline, cold)) DWORD import_must_exist(tt_module *dep, const char *name, WORD ordinal)
{
    export_dir d;
    if (dep->builtin) return 0;
    if (!native_export_dir(dep, &d)) return ERROR_NOACCESS;
    if (dep->steam_redirected || dep->wine_names > 0) return 0;
    char lname[64];
    base_name_lower(tt::module_full_name(dep), lname, sizeof lname, true);
    if (builtin_group(lname, false) || is_direct3d_name(lname) || tt_str_starts(lname, "nvapi") || tt_str_starts(lname, "nvofapi") ||
        tt_str_starts(lname, "amdxcffx") || (dep->unix_path && tt_wine_builtin_file(dep->unix_path))) return 0;
    if (!d.at) return 193;   /* ERROR_BAD_EXE_FORMAT: no export directory (recorded, RUN23 FW 1; a wiped header: run 24) */
    uint32_t f, r;
    if (!name) {
        if (ordinal < d.base || ordinal - d.base >= d.nfuncs) return 182;   /* ERROR_INVALID_ORDINAL */
        if (!tt_peek_u32(dep->base + d.funcs + (size_t)(ordinal - d.base) * 4, &f)) { export_unreadable(false); return ERROR_NOACCESS; }
        return f ? 0 : 182;
    }
    for (DWORD i = 0; i < d.nnames; i++) {   /* each one: a table that is not sorted may have it */
        int c = tt_peek_u32(dep->base + d.names + (size_t)i * 4, &r) ? native_export_cmp(dep, name, r) : EXPORT_UNREADABLE;
        if (c == EXPORT_UNREADABLE) { export_unreadable(false); return ERROR_NOACCESS; }
        if (!c) return 0;
    }
    return ERROR_PROC_NOT_FOUND;
}

bool tt_loader::resolve_imports(tt_module *m, DWORD *err)
{
    DWORD *const err_out = err;   /* (the loop shadows err) */
    const IMAGE_DATA_DIRECTORY *id = pe_dir(m->base, DIR_IMPORT);
    if (!id->Size) return true;
    if (!import_dir_ok(m, id)) {
        LOAD_LOG("%s: import directory outside the image\n", m->name);
        if (err) *err = 193;   /* ERROR_BAD_EXE_FORMAT (STATUS_INVALID_IMAGE_FORMAT) */
        return false;
    }
    unsigned repeated = 0;     /* unresolved imports already logged for another module or an earlier load */
    std::vector<tt_module *> loaded_deps;
    auto rollback_deps = [&]() {
        for (tt_module *dep : loaded_deps) release_and_collect(dep);
    };
    for (IMAGE_IMPORT_DESCRIPTOR *d = ((IMAGE_IMPORT_DESCRIPTOR*)rva(m, id->VirtualAddress)); d->Name && d->FirstThunk; d++) {
        /* Proton: the Windows Steam client's tier0/vstdlib imports are served by ntdll (lsteamclient replaces them);
         * API-set imports resolve to their Windows host DLL while keeping orig_dll for stub/log diagnostics. */
        const char *orig_dll = (const char *)rva(m, d->Name);
        const char *dll = import_dll_name(m, orig_dll);
        DWORD err = 0;
        tt_module *prev_importer = sxs_importer;
        sxs_importer = m;   /* its manifest's assemblies come first for its imports */
        tt_module *dep = tt_load_library_impl(dll, &err, nullptr, true);
        sxs_importer = prev_importer;
        if (dep && dep != m) loaded_deps.push_back(dep);
        PE_ULONG_PTR *iat = ((PE_ULONG_PTR*)rva(m, d->FirstThunk));
        PE_ULONG_PTR *ilt = d->OriginalFirstThunk ? (PE_ULONG_PTR *)rva(m, d->OriginalFirstThunk) : iat;
        const int ord_bit = (int)sizeof(PE_ULONG_PTR) * 8 - 1;   /* IMAGE_ORDINAL_FLAG32/64 */
        if (!dep && tt_list_imports) {            /* report the whole DLL as missing, keep scanning */
            for (; *ilt; ilt++) {
                if (*ilt >> ord_bit) printf("%s!#%u\t%s\tmissing-dll\n", dll, (unsigned)(*ilt & 0xFFFF), m->name);
                else printf("%s!%s\t%s\tmissing-dll\n", dll, (const char *)rva(m, (DWORD)*ilt) + 2, m->name);
            }
            continue;
        }
        /* the redirected Windows Steam client's own code does not run (its exports jump into lsteamclient, no DllMain):
         * a DLL it imports that Titania lacks (imagehlp.dll) gets stubs instead of failing the load, as tier0 does
         * (bug: steamclient64.dll did not load, so steam_api64's SteamAPI_Init failed) */
        bool stub_all = !dep && m->steam_redirected;   /* only a client that was redirected (re-check N3) */
        if (!dep && !stub_all) {
            LOAD_LOG("%s: cannot load dependency %s (error %u)\n", m->name, dll, err);
            if (err_out && (err == ERROR_PROC_NOT_FOUND || err == 182 /* ERROR_INVALID_ORDINAL */ || err == ERROR_NOACCESS)) *err_out = err;   /* what dll's own load failed with */
            rollback_deps();
            return false;
        }
        for (; *ilt; ilt++, iat++) {
            void *fn; char fname[96];
            const char *n = NULL;
            WORD ord = 0;
            export_fault.at = 0;
            if (*ilt >> ord_bit) {
                ord = (WORD)(*ilt & 0xFFFF);
                snprintf(fname, sizeof fname, "#%u", ord);
                fn = stub_all ? NULL : find_export(dep, NULL, ord, 0);
            } else {
                n = (const char *)rva(m, (DWORD)*ilt) + 2;
                snprintf(fname, sizeof fname, "%s", n);
                WORD hint;
                memcpy(&hint, n - 2, sizeof hint);
                fn = stub_all ? NULL : find_export(dep, n, 0, 0, false, hint);
            }
            if (!fn) {
                if (DWORD e = !stub_all && !m->steam_redirected && !tt_list_imports ? export_fault.at ? ERROR_NOACCESS : import_must_exist(dep, n, ord) : 0) {
                    LOAD_LOG("%s: %s has no function %s (error %u)\n", m->name, dep->name, fname, e);
                    if (err_out) *err_out = e;
                    rollback_deps();
                    return false;
                }
                /* at the default log level (topic 231): a program that quits before it calls the stub (AION 2) still
                 * leaves the missing names in its log; the redirected Steam client's expected stubs stay at debug */
                if (stub_all || m->steam_redirected) TT_TRACE("%s: import %s!%s unresolved, stubbing\n", m->name, orig_dll, fname);
                else if (unresolved_first(orig_dll, fname)) tt_log("%s: import %s!%s unresolved, stubbing\n", m->name, orig_dll, fname);
                else { repeated++; TT_TRACE("%s: import %s!%s unresolved, stubbing\n", m->name, orig_dll, fname); }
                if (tt_list_imports) printf("%s!%s\t%s\tunresolved\n", orig_dll, fname, m->name);
                fn = make_stub(orig_dll, fname);
                if (!fn) { if (err_out) *err_out = 8 /* ERROR_NOT_ENOUGH_MEMORY */; rollback_deps(); return false; }   /* (no memory for the stub: the load fails, never a 0 in the IAT; review 141 L5) */
            }
            if (defer_exe_iat_out && m == tt_main_module) {
                PE_ULONG_PTR orig = 0;
                memcpy(&orig, iat, sizeof orig);
                defer_exe_iat_out->push_back({ iat, orig, (PE_ULONG_PTR)(uintptr_t)fn });
            } else
                *iat = (PE_ULONG_PTR)(uintptr_t)fn;
        }
    }
    if (repeated) tt_log("%s: %u more unresolved imports, already logged\n", m->name, repeated);   /* the count stays */
    /* kept: init order, unload and the cycle collector walk these exact modules, never a by-name lookup (cheap on big
     * graphs; an SxS-redirected import may share its base name with another loaded DLL) */
    if (!loaded_deps.empty()) {
        /* a cycle closes at the import of its member that is loaded first: the others, loaded for it, hold it already */
        if (m != tt_main_module && m->refcount > 1) __atomic_store_n(&import_cycles, true, __ATOMIC_SEQ_CST);
        m->import_deps = (tt_module **)malloc(loaded_deps.size() * sizeof *m->import_deps);
        if (!m->import_deps) { if (err_out) *err_out = 8 /* ERROR_NOT_ENOUGH_MEMORY */; rollback_deps(); return false; }
        memcpy(m->import_deps, loaded_deps.data(), loaded_deps.size() * sizeof *m->import_deps);
        m->nimport_deps = (int)loaded_deps.size();
        /* Populate Win11 LDR_DDAG_NODE Dependencies / IncomingDependencies circular single-lists
         * (skipping permanently-pinned kernel32/kernelbase/ntdll, matching Windows LdrpSnapModule). */
        if (m->ldr && m->ldr->DdagNode) {
            auto csl_append = [](PVOID *tail_slot, ldr_dep_sle *node) {
                ldr_dep_sle *tail = (ldr_dep_sle *)*tail_slot;
                if (!tail) { node->Next = node; }
                else { node->Next = tail->Next; tail->Next = node; }
                *tail_slot = node;
            };
            LDR_DDAG_NODE *from_dag = m->ldr->DdagNode;
            for (tt_module *dep : loaded_deps) {
                if (!dep || !dep->ldr || !dep->ldr->DdagNode) continue;
                if (dep->pinned ||
                    !strcasecmp(dep->name, "ntdll.dll") || !strcasecmp(dep->name, "ntdll") ||
                    !strcasecmp(dep->name, "kernel32.dll") || !strcasecmp(dep->name, "kernel32") ||
                    !strcasecmp(dep->name, "kernelbase.dll") || !strcasecmp(dep->name, "kernelbase"))
                    continue;
                LDR_DDAG_NODE *to_dag = dep->ldr->DdagNode;
                bool dup = false;
                if (ldr_dep_sle *t = (ldr_dep_sle *)from_dag->DependenciesTail) {
                    ldr_dep_sle *cur = t;
                    do {
                        cur = cur->Next;
                        ldr_dep_edge *ld = (ldr_dep_edge *)cur;
                        if (ld->to == to_dag) { dup = true; break; }
                    } while (cur != t);
                }
                if (dup) continue;
                ldr_dep_edge *ld = (ldr_dep_edge *)tt_heap_alloc(sizeof *ld, true);
                if (!ld) break;
                ld->to = to_dag;
                ld->from = from_dag;
                csl_append(&from_dag->DependenciesTail, &ld->to_entry);
                csl_append(&to_dag->IncomingDependenciesTail, &ld->from_entry);
                ldr_sync_refs(dep);
            }
        }
    }
    return true;
}

void tt_loader::ddag_unlink_and_free(LDR_DDAG_NODE *dag)
{
    if (!dag) return;
    auto csl_remove = [](PVOID *tail_slot, ldr_dep_sle *target) {
        ldr_dep_sle *tail = (ldr_dep_sle *)*tail_slot;
        if (!tail) return;
        ldr_dep_sle *prev = tail, *cur = tail->Next;
        for (;;) {
            if (cur == target) {
                if (cur == prev) *tail_slot = NULL;
                else {
                    prev->Next = cur->Next;
                    if (cur == tail) *tail_slot = prev;
                }
                return;
            }
            if (cur == tail) return;
            prev = cur;
            cur = cur->Next;
        }
    };
    while (ldr_dep_sle *tail = (ldr_dep_sle *)dag->DependenciesTail) {
        ldr_dep_sle *cur = tail->Next;
        csl_remove(&dag->DependenciesTail, cur);
        ldr_dep_edge *ld = (ldr_dep_edge *)cur;
        if (ld->to) csl_remove(&ld->to->IncomingDependenciesTail, &ld->from_entry);
        tt_heap_free(ld);
    }
    while (ldr_dep_sle *tail = (ldr_dep_sle *)dag->IncomingDependenciesTail) {
        ldr_dep_sle *cur = tail->Next;
        csl_remove(&dag->IncomingDependenciesTail, cur);
        ldr_dep_edge *ld = (ldr_dep_edge *)((uint8_t *)cur - offsetof(ldr_dep_edge, from_entry));
        if (ld->from) csl_remove(&ld->from->DependenciesTail, &ld->to_entry);
        tt_heap_free(ld);
    }
    tt_heap_free(dag);
}

/* ------------------------------------------------------------------ static TLS */

/* IMAGE_TLS_DIRECTORY.Characteristics bits 20 to 23, values as IMAGE_SCN_ALIGN_*: alignas(64) thread_local data wants 0x700000.
 * Windows 11 takes 0xF00000 (16384), too, which has no name there (recorded: RUN23 FW 2) */
static size_t tls_align(DWORD characteristics)
{
    unsigned v = (characteristics >> 20) & 15;
    return v > 5 ? (size_t)1 << (v - 1) : 16;
}
/* The start of the heap block and a mark stand in front of the aligned one. The slots are the program's memory: one may
 * hold a block that a manual mapper or a protector has put there. Without the mark it is freed as it is. */
static uintptr_t tls_mark(const void *b, const void *raw) { return (uintptr_t)b ^ (uintptr_t)raw ^ (uintptr_t)0x544C53426C6F636Bull; }
static void tls_free_block(void *b)
{
    void *raw = NULL, *mark = NULL;
    if (!b) return;
    if (tt_peek_ptr((void **)b - 1, &raw) && tt_peek_ptr((void **)b - 2, &mark) && (uintptr_t)mark == tls_mark(b, raw)) {
        ((void **)b)[-2] = NULL;   /* (the memory's next owner may leave it as it is) */
        b = raw;
    }
    tt_heap_free(b);
}
/* The main executable always gets TLS index 0, as on Windows: linkers resolve an EXE's
 * __declspec(thread) accesses with a hardcoded slot 0 (no _tls_index load), and its imports are
 * set up before it. DLLs take indexes from 1. */
static uint8_t *tls_alloc_block(tt_module *m)
{
    IMAGE_TLS_DIRECTORY_N *tls = ((IMAGE_TLS_DIRECTORY_N*)m->tls_dir);
    uintptr_t lo = (uintptr_t)m->base, hi = lo + m->size;
    uintptr_t start = m->tls_raw_start, end = m->tls_raw_end;
    DWORD zero_fill = m->tls_zero_fill;
    size_t align = dyn_tls_align[m->tls_index];
    /* Re-validate live IMAGE_TLS_DIRECTORY bounds in case an in-place unpacker overwrote the packed
     * directory; fall back to the load-time snapshot if the live fields are unreadable or out of bounds. */
    IMAGE_TLS_DIRECTORY_N tdir = {};
    if (tls && tt_peek_copy(&tdir, tls, sizeof tdir)) {
        uintptr_t ls = (uintptr_t)tdir.StartAddressOfRawData, le = (uintptr_t)tdir.EndAddressOfRawData;
        if (le >= ls && ((!ls && !le) || (ls >= lo && le <= hi))) {
            start = ls;
            end = le;
            zero_fill = tdir.SizeOfZeroFill;
            align = tls_align(tdir.Characteristics);
        }
    }
    size_t data = (end >= start && start >= lo && end <= hi) ? (size_t)(end - start) : 0;
    uint64_t want = (uint64_t)data + zero_fill + 16 + align;
    /* review 116 F4: SizeOfZeroFill comes from the image: the sum wrapped in 32 bits, and a failed calloc was copied to */
    uint8_t *raw = want <= SIZE_MAX ? (uint8_t *)tt_heap_alloc((size_t)want, true) : NULL;
    if (!raw) { tt_log("%s: no memory for its TLS block (%llu bytes)\n", m->name, (unsigned long long)want); return NULL; }
    uint8_t *b = (uint8_t *)(((uintptr_t)raw + align) & ~(uintptr_t)(align - 1));   /* (a heap block is aligned to 16, on i386 to 8 at least: two words are in front) */
    ((void **)b)[-1] = raw;
    ((void **)b)[-2] = (void *)tls_mark(b, raw);
    if (data) tt_peek_copy(b, (const void *)start, data);
    return b;
}
static bool tls_grow_modules_locked(int need)
{
    if (need <= dyn_tls_cap) return true;
    int ncap = dyn_tls_cap ? dyn_tls_cap : 64;
    while (ncap < need && ncap < 0xFFFE) ncap = ncap < 0x7FFF ? ncap * 2 : 0xFFFE;
    if (ncap < need) return false;
    tt_module **nm = (tt_module **)realloc(dyn_tls_modules, (size_t)ncap * sizeof(tt_module *));
    if (!nm) return false;
    memset(nm + dyn_tls_cap, 0, (size_t)(ncap - dyn_tls_cap) * sizeof(tt_module *));
    dyn_tls_modules = nm;
    dyn_tls_cap = ncap;
    return true;
}
bool tt_loader::tls_register(tt_module *m)
{
    const IMAGE_DATA_DIRECTORY *td = pe_dir(m->base, DIR_TLS);
    if (!td || !td->Size) return true;
    if (td->VirtualAddress > m->size || m->size - td->VirtualAddress < sizeof(IMAGE_TLS_DIRECTORY_N)) return false;
    IMAGE_TLS_DIRECTORY_N *tls = ((IMAGE_TLS_DIRECTORY_N*)rva(m, td->VirtualAddress));
    IMAGE_TLS_DIRECTORY_N tdir = {};
    if (!tt_peek_copy(&tdir, tls, sizeof tdir)) return false;
    m->tls_dir = tls;
    m->tls_raw_start = (uintptr_t)tdir.StartAddressOfRawData;
    m->tls_raw_end = (uintptr_t)tdir.EndAddressOfRawData;
    m->tls_zero_fill = tdir.SizeOfZeroFill;
    bool exe = !(nt_headers(m->base)->FileHeader.Characteristics & 0x2000 /* IMAGE_FILE_DLL */);
    tt::SysvScopedWrLock tlk(tls_lock);
    if (!tls_module_count) tls_module_count = 1;   /* slot 0 is the executable's */
    int slot = -1;
    if (exe && m == tt_main_module && (!dyn_tls_cap || !dyn_tls_modules[0])) slot = 0;   /* slot 0 only for the program itself (review 76 F2) */
    else {
        for (int i = 1; i < tls_module_count && slot < 0; i++)
            if (i >= dyn_tls_cap || !dyn_tls_modules[i]) slot = i;
        if (slot < 0) slot = tls_module_count;
    }
    if (slot >= 0xFFFE || !tls_grow_modules_locked(slot + 1)) {
        tlk.unlock();
        tt_log("%s: too many TLS modules\n", m->name);
        return false;
    }
    if (slot >= tls_module_count) tls_module_count = slot + 1;
    m->tls_index = slot;
    dyn_tls_align[slot] = (uint16_t)tls_align(tdir.Characteristics);
    dyn_tls_modules[m->tls_index] = m;
    if (m->ldr) { USHORT ti = 0xFFFFu; tt_poke_copy(&m->ldr->TlsIndex, &ti, sizeof ti); }
    if (tdir.AddressOfIndex) tt_poke((DWORD *)(uintptr_t)tdir.AddressOfIndex, (DWORD)m->tls_index);
    /* Existing threads need a block for this module too. Never call tt_heap_alloc/tt_heap_free/STL alloc
     * while holding tt_threads_lock: LFH slab rehash can call munmap(), whose debug guard touches tt_threads_lock. */
    int nmods = tls_module_count;
    int want_cap = dyn_tls_cap;
    bool backfill_oom = false;
    for (;;) {
        size_t need_arr = 0;
        std::vector<size_t> need_slot;
        if (!tt::try_vec_grow(need_slot, (size_t)nmods)) { backfill_oom = true; break; }
        need_slot.assign((size_t)nmods, 0);
        size_t total_need = 0;
        {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) {
                if (!t->tls_blocks || t->tls_count < want_cap) {
                    need_arr++;
                    total_need++;
                }
                for (int i = 0; i < nmods; i++) {
                    if (dyn_tls_modules[i] && (!t->tls_blocks || i >= t->tls_count || !t->tls_blocks[i])) {
                        need_slot[i]++;
                        total_need++;
                    }
                }
            }
        }
        if (!total_need) break;
        std::vector<void **> spare_arrs;
        std::vector<std::vector<void *>> spare_blks;
        if (!tt::try_vec_grow(spare_blks, (size_t)nmods)) { backfill_oom = true; break; }
        spare_blks.resize((size_t)nmods);
        bool oom = false;
        if (!tt::try_vec_grow(spare_arrs, need_arr)) oom = true;
        for (size_t k = 0; k < need_arr && !oom; k++) {
            void **a = (void **)tt_heap_alloc((size_t)want_cap * sizeof(void *), true);
            if (!a) { oom = true; break; }
            spare_arrs.push_back(a);
        }
        for (int i = 0; i < nmods && !oom; i++) {
            if (!need_slot[i] || !dyn_tls_modules[i]) continue;
            if (!tt::try_vec_grow(spare_blks[i], need_slot[i])) { oom = true; break; }
            for (size_t k = 0; k < need_slot[i]; k++) {
                uint8_t *b = tls_alloc_block(dyn_tls_modules[i]);
                if (!b) { oom = true; break; }
                spare_blks[i].push_back(b);
            }
        }
        std::vector<std::pair<tt_thread *, void **>> retired_batch;
        if (!oom && !tt::try_vec_grow(retired_batch, spare_arrs.size())) oom = true;
        bool more = false;
        if (!oom) {
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t; t = t->next) {
                if (!t->tls_blocks || t->tls_count < want_cap) {
                    if (spare_arrs.empty()) { more = true; continue; }
                    void **new_arr = spare_arrs.back();
                    spare_arrs.pop_back();
                    void **old_arr = t->tls_blocks;
                    int old_cnt = t->tls_count;
                    if (old_arr && old_cnt > 0) memcpy(new_arr, old_arr, (size_t)old_cnt * sizeof(void *));
                    for (int i = 0; i < nmods; i++) {
                        if (!dyn_tls_modules[i] || new_arr[i]) continue;
                        if (spare_blks[i].empty()) { more = true; continue; }
                        new_arr[i] = spare_blks[i].back();
                        spare_blks[i].pop_back();
                    }
                    t->tls_blocks = new_arr;
                    t->tls_count = want_cap;
                    uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
                    if (teb) __atomic_store_n((void ***)(teb + TEB_ThreadLocalStoragePointer), new_arr, __ATOMIC_RELEASE);
                    if (old_arr) retired_batch.push_back({ t, old_arr });
                } else {
                    for (int i = 0; i < nmods; i++) {
                        if (!dyn_tls_modules[i] || t->tls_blocks[i]) continue;
                        if (spare_blks[i].empty()) { more = true; continue; }
                        __atomic_store_n(&t->tls_blocks[i], spare_blks[i].back(), __ATOMIC_RELEASE);
                        spare_blks[i].pop_back();
                    }
                    uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
                    if (teb) __atomic_store_n((void ***)(teb + TEB_ThreadLocalStoragePointer), t->tls_blocks, __ATOMIC_RELEASE);
                }
            }
        }
        for (const auto &rp : retired_batch) tls_retire_push(rp.first, rp.second);
        for (void **a : spare_arrs) tt_heap_free(a);
        for (int i = 0; i < nmods; i++) for (void *b : spare_blks[i]) tls_free_block(b);
        if (oom) { backfill_oom = true; break; }
        if (!more) {
            static const char *const oom_dll = getenv("TITANIA_TEST_HOOKS") ? getenv("TITANIA_TEST_TLS_BACKFILL_OOM") : nullptr;
            if (__builtin_expect(oom_dll != nullptr, 0) && strstr(m->name, oom_dll)) backfill_oom = true;
            break;
        }
    }
    if (backfill_oom) {
        dyn_tls_modules[slot] = NULL;
        m->tls_index = -1;
        m->tls_dir = NULL;
        if (m->ldr) __atomic_store_n(&m->ldr->TlsIndex, (USHORT)0, __ATOMIC_RELEASE);
        for (;;) {
            void *batch[64];
            size_t nb = 0;
            {
                tt::SysvScopedRdLock rlk(tt_threads_lock);
                for (tt_thread *t = tt_threads; t && nb < 64; t = t->next) {
                    if (t->tls_blocks && slot < t->tls_count && t->tls_blocks[slot]) {
                        batch[nb++] = t->tls_blocks[slot];
                        __atomic_store_n(&t->tls_blocks[slot], (void *)NULL, __ATOMIC_RELEASE);
                    }
                }
            }
            if (!nb) break;
            for (size_t i = 0; i < nb; i++) tls_free_block(batch[i]);
            if (nb < 64) break;
        }
        return false;
    }
    return true;
}

/* every registered module's block (slot 0 may be filled after later ones); tls_lock rdlock held, tt_threads_lock NOT held */
static void tls_alloc_for_thread_locked(tt_thread *t)
{
    int want_cap = dyn_tls_cap > 0 ? dyn_tls_cap : 64;
    void **blocks = t->tls_blocks;
    void **old_arr = NULL;
    int old_cnt = t->tls_count;
    if (!blocks || old_cnt < want_cap) {
        void **new_arr = (void **)tt_heap_alloc((size_t)want_cap * sizeof(void *), true);
        if (!new_arr) return;
        if (blocks && old_cnt > 0) memcpy(new_arr, blocks, (size_t)old_cnt * sizeof(void *));
        old_arr = blocks;
        blocks = new_arr;
    }
    for (int i = 0; i < tls_module_count; i++) {
        if (blocks[i] || !dyn_tls_modules || !dyn_tls_modules[i]) continue;
        uint8_t *b = tls_alloc_block(dyn_tls_modules[i]);
        if (!b) continue;
        __atomic_store_n(&blocks[i], (void *)b, __ATOMIC_RELEASE);
    }
    t->tls_blocks = blocks;
    if (old_arr || old_cnt < want_cap) t->tls_count = want_cap;
    uint8_t *teb = __atomic_load_n(&t->teb, __ATOMIC_ACQUIRE);
    if (teb) __atomic_store_n((void ***)(teb + TEB_ThreadLocalStoragePointer), blocks, __ATOMIC_RELEASE);
    if (old_arr) tls_retire_push(t, old_arr);
}

void tt_tls_alloc_for_thread(tt_thread *t)
{
    tt::SysvScopedRdLock tlk(tls_lock);
    tls_alloc_for_thread_locked(t);
}

/* Free a module's static TLS slot across all live threads before unmapping its .tls section. */
extern "C" {
void tt_tls_unregister_module(tt_module *m)
{
    if (!m || m->tls_index <= 0) return;
    int idx = m->tls_index;
    bool unregistered = false;
    for (;;) {
        void *batch[64];
        size_t nb = 0;
        {
            tt::SysvScopedWrLock tlk(tls_lock);
            if (!unregistered) {
                if (idx >= tls_module_count || !dyn_tls_modules || dyn_tls_modules[idx] != m) return;
                dyn_tls_modules[idx] = NULL;
                unregistered = true;
            }
            tt::SysvScopedRdLock rlk(tt_threads_lock);
            for (tt_thread *t = tt_threads; t && nb < 64; t = t->next) {
                if (t->tls_blocks && idx < t->tls_count && t->tls_blocks[idx]) {
                    batch[nb++] = t->tls_blocks[idx];
                    t->tls_blocks[idx] = NULL;
                }
            }
        }
        for (size_t i = 0; i < nb; i++) tls_free_block(batch[i]);
        if (nb < 64) break;
    }
}

/* Reclaim a dead thread's static TLS blocks plus any pointer arrays retired while it ran. */
void tt_tls_free_thread(tt_thread *t)
{
    if (!t) return;
    void **blocks = NULL;
    int count = 0;
    tls_retired_node *retired = NULL;
    {
        tt::SysvScopedRdLock tlk(tls_lock);
        blocks = t->tls_blocks;
        count = t->tls_count;
        t->tls_blocks = NULL;
        t->tls_count = 0;
    }
    if (__builtin_expect(__atomic_load_n(&tls_retired_count, __ATOMIC_ACQUIRE) != 0, 0)) {
        size_t dropped = 0;
        pthread_mutex_lock(&tls_retired_lock);
        for (tls_retired_node **pp = &tls_retired_head; *pp; ) {
            tls_retired_node *n = *pp;
            if (n->t == t) {
                *pp = n->next;
                n->next = retired;
                retired = n;
                dropped++;
            } else {
                pp = &n->next;
            }
        }
        if (dropped) __atomic_sub_fetch(&tls_retired_count, dropped, __ATOMIC_RELEASE);
        pthread_mutex_unlock(&tls_retired_lock);
    }
    if (blocks) {
        for (int i = 0; i < count; i++) if (blocks[i]) tls_free_block(blocks[i]);
        tt_heap_free(blocks);
    }
    while (retired) {
        tls_retired_node *n = retired;
        retired = n->next;
        tt_heap_free(n->arr);
        free(n);
    }
}
}

/* DllMain, under the loader lock: the program's code, where the thread can be stopped (lock held, as on Windows).
 * x86: DllMain and a DLL's TLS callbacks entered with esp = 0 mod 16, the program's TLS callbacks with 4, as Proton 11
 * enters them (bug: 12). DllMain through LoadLibrary is caller-relative on Proton (8 8 0 0 for a caller at 0/4/8/12);
 * it is pinned to 0 here, the value of the load at process start */
namespace { struct dllmain_call { void *ep; tt_module *m; DWORD reason; void *reserved; BOOL ret; }; }
static void dllmain_run(void *p)
{
    dllmain_call *c = (dllmain_call *)p;
#ifdef __i386__
    const uintptr_t a[3] = { (uintptr_t)c->m->base, c->reason, (uintptr_t)c->reserved };
    c->ret = (BOOL)tt_call_entry_n((const void *)c->ep, TT_ENTRY_DLLMAIN, 3, a);
#else
    if (void *w = ntdll_tls_thunk()) {
        typedef BOOL (WINAPI *dllmain_wrap_t)(dllmain_t, void *, DWORD, void *);
        c->ret = ((dllmain_wrap_t)w)((dllmain_t)c->ep, c->m->base, c->reason, c->reserved);
    } else {
        c->ret = ((dllmain_t)c->ep)(c->m->base, c->reason, c->reserved);
    }
#endif
}
static const char *reason_name(DWORD reason)
{
    static const char *const names[] = { "PROCESS_DETACH", "PROCESS_ATTACH", "THREAD_ATTACH", "THREAD_DETACH" };
    return reason < 4 ? names[reason] : "?";
}
/* Windows calls a DLL's entry point (every reason) and its TLS callbacks inside an exception handler: an
 * exception nothing in the DLL handles ends the call. A process attach fails with it (LdrLoadDll returns the
 * exception's code), the other calls are just over, the thread goes on. (Bug: a DLL whose entry point faults, such
 * as one that points into data, took the process down.) tt::AppCall is taken outside the guard: the guard then
 * notes the lock state of the program's code, sees a lock a Titania function below it holds, and the destructor
 * runs after a caught exception too. */
void *tt_actctx_of_dll(HMODULE dll);   /* src/actctx.cpp */
ULONG_PTR tt_actctx_enter_own(void *h);
void tt_actctx_leave_own(ULONG_PTR cookie);
void tt_actctx_thread_ends(void);
/* A DLL with a manifest resource 2 runs its TLS callbacks and its DllMain in the context of that manifest, over whatever is active (Windows:
 * LDR_DATA_TABLE_ENTRY.EntryPointActivationContext; sweep422 inside). An exception ends in tt_seh_guard, so the context goes away then too. */
namespace {
struct OwnContext {
    ULONG_PTR cookie = 0;
    explicit OwnContext(const tt_module *m)
    {
        void *h = m->ldr ? m->ldr->EntryPointActivationContext : nullptr;
        if (__builtin_expect(h != nullptr, 0)) cookie = tt_actctx_enter_own(h);
    }
    ~OwnContext() { if (__builtin_expect(cookie != 0, 0)) tt_actctx_leave_own(cookie); }
    OwnContext(const OwnContext &) = delete;
};
}
BOOL tt_loader::call_dllmain(tt_module *m, DWORD reason, void *reserved)
{
    dllmain_call c = { tt_module_entry(m), m, reason, reserved, TRUE };
    if (!c.ep) return TRUE;
    OwnContext own(m);
    bool callout_bumped = tl_loader_callout_depth.inc();
    uintptr_t saved_ru = tt_loader_active_ru_id;
    DWORD code = 0;
    bool ok;
    {
        tt::AppCall app;   /* the program's code under the loader lock: the thread can be stopped here, as on Windows */
        ok = tt_seh_guard(dllmain_run, &c, nullptr, nullptr, &code);
    }
    tt_loader_active_ru_id = saved_ru;
    if (callout_bumped) tl_loader_callout_depth.dec();
    if (!ok) {
        tt_log("%s: exception %08x in DllMain(%s)\n", m->name, (unsigned)code, reason_name(reason));
        if (reason == DLL_PROCESS_ATTACH) m->init_status = code;
        return FALSE;
    }
    return c.ret;
}
namespace { struct tls_call { tt_module *m; DWORD reason; void *cbs; }; }
static void tls_callbacks_run(void *p);
/* m's list of TLS callbacks, NULL when it has none to call (the list often is there and empty: MinGW, MSVC's /MT) */
static void *tls_callbacks(tt_module *m)
{
    IMAGE_TLS_DIRECTORY_N *tls = ((IMAGE_TLS_DIRECTORY_N*)m->tls_dir);
    void *cbs = NULL, *first = NULL;
    return tls && tt_peek_ptr(&tls->AddressOfCallBacks, &cbs) && cbs && tt_peek_ptr(cbs, &first) && first ? cbs : NULL;
}
void tt_loader::call_tls_callbacks(tt_module *m, DWORD reason)
{
    void *cbs = tls_callbacks(m);
    if (!cbs) return;
    OwnContext own(m);
    bool callout_bumped = tl_loader_callout_depth.inc();
    uintptr_t saved_ru = tt_loader_active_ru_id;
    tls_call c = { m, reason, cbs };
    DWORD code = 0;
    bool ok;
    {
        tt::AppCall app;   /* the program's code under the loader lock: the thread can be stopped here, as on Windows */
        ok = tt_seh_guard(tls_callbacks_run, &c, nullptr, nullptr, &code);
    }
    tt_loader_active_ru_id = saved_ru;
    if (callout_bumped) tl_loader_callout_depth.dec();
    if (!ok)   /* as Windows: the module's remaining callbacks are skipped */
        tt_log("%s: exception %08x in a TLS callback (%s)\n", m->name, (unsigned)code, reason_name(reason));
}
static void tls_callbacks_run(void *p)
{
    tt_module *m = ((tls_call *)p)->m;
    DWORD reason = ((tls_call *)p)->reason;
    void *cbs = ((tls_call *)p)->cbs;
    /* review 116 F4: every slot read lies inside the image, not only the first (tls_dir_ok) */
    uintptr_t lo = (uintptr_t)m->base, hi = lo + m->size;
    for (uintptr_t p = (uintptr_t)cbs; p >= lo && p <= hi && hi - p >= sizeof(tls_cb_t); p += sizeof(tls_cb_t)) {
        void *fn_raw = NULL;
        if (!tt_peek_ptr((const void *)p, &fn_raw) || !fn_raw) break;
        tls_cb_t fn = (tls_cb_t)fn_raw;
#ifdef __i386__
        const uintptr_t a[3] = { (uintptr_t)m->base, reason, 0 };
        tt_call_entry_n((const void *)fn, m == tt_main_module ? TT_ENTRY_EXE_TLS : TT_ENTRY_DLLMAIN, 3, a);
#else
        if (void *w = ntdll_tls_thunk()) {
            typedef void (WINAPI *tls_wrap_t)(tls_cb_t, void *, DWORD, void *);
            ((tls_wrap_t)w)(fn, m->base, reason, NULL);
        } else {
            fn(m->base, reason, NULL);
        }
#endif
    }
}

/* ------------------------------------------------------------------ init order */

/* false: its DllMain (or a dependency's) failed. A DllMain that returns FALSE from DLL_PROCESS_ATTACH is marked
 * ProcessAttachFailed and gets DLL_PROCESS_DETACH when the failed load unloads it, in the unload's order: after the
 * dependencies of the same load that attached before it (Windows 11: fail_dep.dm0, then fail_init.dm0; bug: at once,
 * before them). It counts as not attached (no thread calls) and LoadLibrary fails with ERROR_DLL_INIT_FAILED. */
struct tls_attaching_frame { tt_module *m; void *base; tls_attaching_frame *prev; uintptr_t seq; };
struct alignas(alignof(void *)) tls_notif_snap { tls_notif_snap *prev; uintptr_t seq; };
static_assert(alignof(tls_notif_snap) >= alignof(void *) && sizeof(tls_notif_snap) % alignof(void *) == 0, "tls_notif_snap alignment");
struct tls_snap_frame { std::vector<tt_module *> snap; unsigned rel0 = 0; bool released = false; tls_snap_frame *prev = NULL; uint32_t owners = 2u; };
static __thread tls_attaching_frame *tl_attaching_top = NULL;
static __thread tls_notif_snap *tl_notif_snap_top = NULL;
static __thread uintptr_t tl_loader_seq = 0;
static __thread tls_snap_frame *tl_snap_top = NULL;
__thread uintptr_t tt_loader_active_ru_id = 0;
static inline void put_snap_frame(tls_snap_frame *f)
{
    if (f && __atomic_sub_fetch(&f->owners, 1u, __ATOMIC_ACQ_REL) == 0) delete f;
}
static bool unlink_attaching_frame(tls_attaching_frame *target)
{
    if (!target) return false;
    for (tls_attaching_frame **pp = &tl_attaching_top; *pp; pp = &(*pp)->prev) {
        if (*pp == target) {
            *pp = target->prev;
            return true;
        }
    }
    return false;
}
extern "C" void *tt_loader_callout_save(void) { return (void *)(uintptr_t)tt_loader::tl_loader_callout_depth.get(); }
extern "C" void tt_loader_callout_undo(void *p) { tt_loader::tl_loader_callout_depth.set((int)(uintptr_t)p); }
extern "C" void *tt_loader_frames_save(void) { return (void *)tl_loader_seq; }
extern "C" void tt_loader_frames_undo(void *p)
{
    const uintptr_t stop_seq = (uintptr_t)p;
    while (tl_notif_snap_top && (intptr_t)(tl_notif_snap_top->seq - stop_seq) > 0) {
        tls_notif_snap *ns = tl_notif_snap_top;
        tl_notif_snap_top = ns->prev;
        free(ns);
    }
    if (tl_attaching_top && (intptr_t)(tl_attaching_top->seq - stop_seq) > 0) {
        tt::LoaderScopedLock lk;
        while (tl_attaching_top && (intptr_t)(tl_attaching_top->seq - stop_seq) > 0) {
            tls_attaching_frame *af = tl_attaching_top;
            tl_attaching_top = af->prev;
            if (af->m && tt::find_module_by_addr_locked(af->base) == af->m)
                af->m->attaching = false;
            delete af;
        }
    }
}
extern "C" void *tt_loader_fwd_visited_save(void) { return const_cast<fwd_visit *>(fwd_visited.get()); }
extern "C" void tt_loader_fwd_visited_undo(void *p) { fwd_visited.set(static_cast<const fwd_visit *>(p)); }
extern "C" void *tt_loader_fwd_owner_save(void) { return fwd_owner.get(); }
extern "C" void tt_loader_fwd_owner_undo(void *p) { fwd_owner.set(static_cast<tt_module *>(p)); }
extern "C" void tt_loader_guard_restore(void *callout, void *frames, void *fwd_v, void *fwd_o)
{
    auto *want_o = static_cast<tt_module *>(fwd_o);
    if (__builtin_expect(fwd_owner.get() != want_o, 0)) fwd_owner.set(want_o);
    auto *want_v = static_cast<const fwd_visit *>(fwd_v);
    if (__builtin_expect(fwd_visited.get() != want_v, 0)) fwd_visited.set(want_v);
    if (__builtin_expect(tl_notif_snap_top != nullptr || tl_attaching_top != nullptr, 0))
        tt_loader_frames_undo(frames);
    int want_c = (int)(uintptr_t)callout;
    if (__builtin_expect(tt_loader::tl_loader_callout_depth.get() != want_c, 0))
        tt_loader::tl_loader_callout_depth.set(want_c);
}
extern "C" void tt_loader_refs_unsettled_undo(void *p)
{
    if (uintptr_t n = (uintptr_t)p)
        __atomic_sub_fetch(&tt_loader::refs_unsettled, (int)n, __ATOMIC_SEQ_CST);
}
extern "C" uintptr_t tt_loader_refs_unsettled_inc(void)
{
    tt::NoStop ns;
    __atomic_add_fetch(&tt_loader::refs_unsettled, 1, __ATOMIC_SEQ_CST);
    uintptr_t id = tt_loader_active_ru_id;
    if (id) {
        for (auto *t = tt_undos.top; t-- != tt_undos.e; ) {
            if (t->self == id && t->undo == tt_loader_refs_unsettled_undo) {
                t->obj = (void *)((uintptr_t)t->obj + 1u);
                return id;
            }
        }
    }
    for (auto *t = tt_undos.top; t-- != tt_undos.e; ) {
        if (t->undo == tt_loader_refs_unsettled_undo) {
            t->obj = (void *)((uintptr_t)t->obj + 1u);
            return t->self;
        }
    }
    return 0;
}
extern "C" void tt_loader_refs_unsettled_dec(uintptr_t id)
{
    tt::NoStop ns;
    if (id) {
        for (auto *t = tt_undos.top; t-- != tt_undos.e; ) {
            if (t->self == id && t->undo == tt_loader_refs_unsettled_undo) {
                uintptr_t n = (uintptr_t)t->obj;
                if (n) t->obj = (void *)(n - 1u);
                break;
            }
        }
    }
    __atomic_sub_fetch(&tt_loader::refs_unsettled, 1, __ATOMIC_SEQ_CST);
}
extern "C" void *tt_loader_notif_snap_alloc(size_t payload_bytes)
{
    size_t total = 0;
    if (!tt::checked_add(sizeof(tls_notif_snap), payload_bytes, &total)) return nullptr;
    auto *node = (tls_notif_snap *)malloc(total);
    if (!node) return nullptr;
    node->prev = tl_notif_snap_top;
    node->seq = ++tl_loader_seq;
    tl_notif_snap_top = node;
    return (void *)(node + 1);
}
extern "C" void tt_loader_notif_snap_free(void *payload)
{
    if (!payload) return;
    tls_notif_snap *node = (tls_notif_snap *)payload - 1;
    for (tls_notif_snap **pp = &tl_notif_snap_top; *pp; pp = &(*pp)->prev) {
        if (*pp == node) {
            *pp = node->prev;
            break;
        }
    }
    free(node);
}
static bool unlink_snap_frame(tls_snap_frame *target)
{
    if (!target) return false;
    for (tls_snap_frame **pp = &tl_snap_top; *pp; pp = &(*pp)->prev) {
        if (*pp == target) {
            *pp = target->prev;
            return true;
        }
    }
    return false;
}
static void release_snap_frame_once(tls_snap_frame *f)
{
    if (!f || __atomic_exchange_n(&f->released, true, __ATOMIC_ACQ_REL)) return;
    std::vector<tt_module *> tmp;
    tmp.swap(f->snap);
    unsigned rel0 = f->rel0;
    tt::LoaderUnwindLock lk;
    release_snapshot(tmp, rel0);
}
static void undo_snap_frame(void *p)
{
    tls_snap_frame *target = (tls_snap_frame *)p;
    if (!target) return;
    release_snap_frame_once(target);
    if (unlink_snap_frame(target)) put_snap_frame(target);
    put_snap_frame(target);
}

static bool init_module_rec(tt_module *m, std::vector<tt_module *> &visiting, void *attach_reserved)
{
    if (m->init_failed) return false;
    if (m->builtin || m->initialized || m->attaching) {
        /* Builtins have no DllMain of their own (and builtin_module sets m->initialized = true),
         * and an already-initialized native module can gain new forwarder targets in m->fwd_deps
         * when a later LoadLibrary resolves a previously-unused forwarder. Traverse m->fwd_deps
         * with a per-call visiting cycle guard so newly added native targets still attach. */
        if (!m->nfwd_deps) return true;
        for (tt_module *v : visiting) if (v == m) return true;
        visiting.push_back(m);
        bool deps_ok = true;
        for (int i = 0; i < m->nfwd_deps; i++)
            if (!init_module_rec(m->fwd_deps[i], visiting, attach_reserved)) deps_ok = false;
        visiting.pop_back();
        return deps_ok;
    }
    m->attaching = true;
    tls_attaching_frame *af = new (std::nothrow) tls_attaching_frame{ m, m->base, tl_attaching_top, ++tl_loader_seq };
    if (af) tl_attaching_top = af;
    auto pop_af = [&]() {
        if (af) {
            unlink_attaching_frame(af);
            delete af;
            af = nullptr;
        }
    };
    visiting.push_back(m);
    /* dependencies first: forwarder targets, imported DLLs */
    bool deps_ok = true;
    DWORD dep_status = 0;   /* Windows reports the failed dependency's status for the DLL that needs it */
    for (int i = 0; i < m->nfwd_deps; i++) if (!init_module_rec(m->fwd_deps[i], visiting, attach_reserved)) { deps_ok = false; dep_status = m->fwd_deps[i]->init_status; }
    for (int i = 0; i < m->nimport_deps; i++)   /* the modules its imports bound to (none for a program loaded as a library) */
        if (!init_module_rec(m->import_deps[i], visiting, attach_reserved)) { deps_ok = false; dep_status = m->import_deps[i]->init_status; }
    visiting.pop_back();
    if (!deps_ok && m != tt_main_module) {
        LOAD_LOG("%s: a dependency failed to initialise\n", m->name);
        m->init_status = dep_status;
        if (m->ldr && m->ldr->DdagNode) __atomic_store_n(&m->ldr->DdagNode->State, LdrModulesInitError, __ATOMIC_RELEASE);
        pop_af();
        m->attaching = false; m->initialized = false; m->init_failed = true;
        return false;
    }
    /* Windows keeps the main executable out of InInitializationOrderModuleList (only DLLs join it),
     * and transitions DdagNode->State -> LdrModulesInitializing + sets EntryProcessed/ProcessAttachCalled
     * BEFORE invoking TLS callbacks / DllMain(DLL_PROCESS_ATTACH). */
    if (m->ldr) {
        if (m != tt_main_module && !m->ldr->InInitializationOrderLinks.Flink)
            list_append(&ldr_data->InInitializationOrderModuleList, &m->ldr->InInitializationOrderLinks);
        if (m->ldr->DdagNode) __atomic_store_n(&m->ldr->DdagNode->State, LdrModulesInitializing, __ATOMIC_RELEASE);
        if (m != tt_main_module && !m->exe_as_library)
            __atomic_fetch_or(&m->ldr->Flags, LDRP_PROCESS_ATTACH_CALLED, __ATOMIC_RELEASE);
        if (m != tt_main_module && !m->builtin &&
            !__atomic_load_n(&m->ldr->EntryPointActivationContext, __ATOMIC_ACQUIRE) && pe_dir(m->base, 2)->Size) {
            if (void *fresh = tt_actctx_of_dll((HMODULE)m->base)) {
                void *expected = nullptr;
                if (!__atomic_compare_exchange_n(&m->ldr->EntryPointActivationContext, &expected, fresh, false, __ATOMIC_ACQ_REL, __ATOMIC_ACQUIRE)) {
                    extern void tt_actctx_release(void *h);   /* src/actctx.cpp */
                    tt_actctx_release(fresh);
                }
            }
        }
    }
    call_tls_callbacks(m, DLL_PROCESS_ATTACH);
    if (m != tt_main_module && tt_module_entry(m)) {
        TT_TRACE("DllMain(%s, PROCESS_ATTACH)\n", m->name);
        if (!call_dllmain(m, DLL_PROCESS_ATTACH, attach_reserved)) {
            if (!m->init_status) LOAD_LOG("DllMain of %s returned FALSE\n", m->name);   /* an exception was logged there */
            if (m->ldr) {
                list_unlink(&m->ldr->InInitializationOrderLinks);
                m->ldr->InInitializationOrderLinks = {};   /* (the next attach appends it) */
                __atomic_fetch_or(&m->ldr->Flags, LDRP_PROCESS_ATTACH_FAILED, __ATOMIC_RELEASE);   /* detach_module */
                if (m->ldr->DdagNode) __atomic_store_n(&m->ldr->DdagNode->State, LdrModulesInitError, __ATOMIC_RELEASE);
            }
            pop_af();
            m->attaching = false; m->initialized = false; m->init_failed = true;
            return false;
        }
    }
    pop_af();
    m->attaching = false;
    m->initialized = true;
    if (m->ldr && m->ldr->DdagNode) __atomic_store_n(&m->ldr->DdagNode->State, LdrModulesReadyToRun, __ATOMIC_RELEASE);
    return true;
}
static bool init_module(tt_module *m, void *attach_reserved)
{
    std::vector<tt_module *> visiting;
    return init_module_rec(m, visiting, attach_reserved);
}

/* After NtTerminateProcess(NULL, code) / ExitProcess terminates a thread that was holding LdrLockLoaderLock,
 * reset both the underlying recursive mutex and its PEB.LoaderLock mirror so the surviving thread never deadlocks. */
alignas(std::vector<ULONG_PTR>) static unsigned char g_ldr_lock_cookies_buf[sizeof(std::vector<ULONG_PTR>)];
static std::vector<ULONG_PTR> *g_ldr_lock_cookies;
static WINAPI __attribute__((noinline, cold)) std::vector<ULONG_PTR> *ldr_lock_cookies_init(void)
{
    static auto *v = new (g_ldr_lock_cookies_buf) std::vector<ULONG_PTR>();
    __atomic_store_n(&g_ldr_lock_cookies, v, __ATOMIC_RELEASE);
    return v;
}
static inline std::vector<ULONG_PTR> &ldr_lock_cookies(void)
{
    auto *p = __atomic_load_n(&g_ldr_lock_cookies, __ATOMIC_ACQUIRE);
    return __builtin_expect(p != nullptr, 1) ? *p : *ldr_lock_cookies_init();
}
static ULONG_PTR ldr_cookie_seq;
static WINAPI __attribute__((noinline)) void loader_mirror_inc(void)
{
    HANDLE me = *(HANDLE *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR));   /* ClientId.UniqueThread */
    rtl_cs &cs = loader_lock_mirror();
    if (!cs.RecursionCount++) {
        __atomic_store_n(&cs.OwningThread, me, __ATOMIC_RELEASE);
        __atomic_store_n(&cs.LockCount, (LONG)-2, __ATOMIC_RELEASE);
    }
}
static WINAPI __attribute__((noinline)) void loader_mirror_dec(void)
{
    rtl_cs &cs = loader_lock_mirror();
    if (!--cs.RecursionCount) {
        __atomic_store_n(&cs.OwningThread, (HANDLE)NULL, __ATOMIC_RELEASE);
        __atomic_store_n(&cs.LockCount, (LONG)-1, __ATOMIC_RELEASE);
    }
}
void tt_loader::loader_mirror_enter(void)
{
    loader_mirror_inc();
    ldr_lock_cookies().push_back(0);   /* sentinel masks outer LdrLockLoaderLock cookies during DllMain */
}
void tt_loader::loader_mirror_leave(void)
{
    auto &ck = ldr_lock_cookies();
    for (size_t i = ck.size(); i-- > 0; ) {
        if (ck[i] == 0) { ck.erase(ck.begin() + (ptrdiff_t)i); break; }
    }
    loader_mirror_dec();
}
void tt_loader_reset_abandoned_lock(void)
{
    tt_loader_cm.depth = 0;
    tt_loader_cm.owner.store(0, std::memory_order_relaxed);
    tt_loader_cm.late.store(0, std::memory_order_relaxed);
    tt_loader_cm.unlock_waited();
    __atomic_store_n(&tt_loader_owner_tid, (pid_t)0, __ATOMIC_RELEASE);
    rtl_cs &cs = loader_lock_mirror();
    cs.RecursionCount = 0;
    __atomic_store_n(&cs.OwningThread, (HANDLE)NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&cs.LockCount, (LONG)-1, __ATOMIC_RELEASE);
    ldr_lock_cookies().clear();
}
/* Release tt_loader_cm (and unwind active attaching modules, snapshot refs, and PEB.LoaderLock mirror)
 * if the exiting fiber/thread still owns it (e.g. ExitThread siglongjmp'd out of DllMain/TLS callback). */
void tt_loader_unlock_for_thread_exit(void)
{
    tl_loader_callout_depth.set(0);
    tt_loader_active_ru_id = 0;
    while (tls_notif_snap *ns = tl_notif_snap_top) {
        tl_notif_snap_top = ns->prev;
        free(ns);
    }
    bool owns_lock = tt_loader_cm.owned_by_self();
    if (!owns_lock && !tl_attaching_top && !tl_snap_top) return;
    if (!owns_lock) tt::loader_lock();
    tt_actctx_thread_ends();
    while (tls_attaching_frame *af = tl_attaching_top) {
        tl_attaching_top = af->prev;
        if (af->m && tt::find_module_by_addr_locked(af->base) == af->m)
            af->m->attaching = false;
        delete af;
    }
    while (tls_snap_frame *sf = tl_snap_top) {
        tl_snap_top = sf->prev;
        release_snap_frame_once(sf);
        put_snap_frame(sf);
    }
    if (!owns_lock) {
        tt::loader_unlock();
        return;
    }
    rtl_cs &cs = loader_lock_mirror();
    cs.RecursionCount = 0;
    __atomic_store_n(&cs.OwningThread, (HANDLE)NULL, __ATOMIC_RELEASE);
    __atomic_store_n(&cs.LockCount, (LONG)-1, __ATOMIC_RELEASE);
    ldr_lock_cookies().clear();
    while (tt_loader_cm.owned_by_self())
        tt::loader_unlock_plain();
}
static WINAPI __attribute__((noinline, cold)) NTSTATUS ldr_lock_fail(ULONG flags, NTSTATUS st)
{
    if (flags & 1u /* LDR_LOCK_LOADER_LOCK_FLAG_RAISE_ON_ERRORS */) {
        typedef void (WINAPI *raise_st_t)(NTSTATUS);
        static void *s_rs;
        auto fn = (raise_st_t)tt_ntdll_hooked(&s_rs, "RtlRaiseStatus");   /* a program's hook on it raises */
        if (!fn) fn = (raise_st_t)tt_builtin_lookup("ntdll", "RtlRaiseStatus");
        if (fn) fn(st);
    }
    return st;
}
/* LdrLockLoaderLock / LdrUnlockLoaderLock: unique per-acquisition cookies prevent unlocking outer DllMain
 * locks; flags 1 (RAISE_ON_ERRORS) raises via RtlRaiseStatus, 2 (TRY_ONLY) reports 1 entered / 2 busy. */
static WINAPI NTSTATUS tt_LdrLockLoaderLock(ULONG flags, ULONG *disp, ULONG_PTR *cookie)
{
    NTSTATUS pst = 0;
    if (disp) {
        if (!tt_probe_write_range(disp, sizeof *disp, &pst)) return ldr_lock_fail(flags, pst);
        if (!tt_poke(disp, (ULONG)0))
            return ldr_lock_fail(flags, tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : (NTSTATUS)0xC0000005);
    }
    if (cookie) {
        if (!tt_probe_write_range(cookie, sizeof *cookie, &pst)) return ldr_lock_fail(flags, pst);
        if (!tt_poke(cookie, (ULONG_PTR)0))
            return ldr_lock_fail(flags, tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : (NTSTATUS)0xC0000005);
    }
    if (flags & ~3u) return ldr_lock_fail(flags, (NTSTATUS)0xC00000EF);              /* STATUS_INVALID_PARAMETER_1 */
    if (!disp && (flags & 2)) return ldr_lock_fail(flags, (NTSTATUS)0xC00000F0);     /* _2 */
    if (!cookie) return ldr_lock_fail(flags, (NTSTATUS)0xC00000F1);                  /* _3 */
    if (flags & 2) {
        if (!tt::loader_trylock_plain()) {
            if (!tt_mem_writable(disp, sizeof *disp) || !tt_poke(disp, (ULONG)2))
                return ldr_lock_fail(flags, tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : (NTSTATUS)0xC0000005);
            return 0;
        }   /* plain: the program holds it from here, no no-suspend region */
    } else {
        tt::loader_lock_plain();
    }
    loader_mirror_inc();
    ULONG_PTR k = __atomic_add_fetch(&ldr_cookie_seq, 1, __ATOMIC_RELAXED);
    if (!k) k = __atomic_add_fetch(&ldr_cookie_seq, 1, __ATOMIC_RELAXED);
    auto &ck = ldr_lock_cookies();
    if (!tt::try_vec_grow(ck, ck.size() + 1)) {
        loader_mirror_dec();
        tt::loader_unlock_plain();
        return ldr_lock_fail(flags, (NTSTATUS)0xC0000017);
    }
    ck.push_back(k);
    bool ok = (!disp || tt_mem_writable(disp, sizeof *disp)) && tt_mem_writable(cookie, sizeof *cookie);
    bool wrote_disp = false;
    if (ok && disp) {
        ok = tt_poke(disp, (ULONG)1);
        wrote_disp = ok;
    }
    if (ok) ok = tt_poke(cookie, k);
    if (!ok) {
        NTSTATUS fault_st = tt_peek_fault_vm == 1 ? (NTSTATUS)0x80000001 : (NTSTATUS)0xC0000005;
        if (wrote_disp) (void)tt_poke(disp, (ULONG)0);
        ck.pop_back();
        loader_mirror_dec();
        tt::loader_unlock_plain();
        return ldr_lock_fail(flags, fault_st);
    }
    return 0;
}
#ifndef TT_NOSP
#define TT_NOSP __attribute__((no_stack_protector))
#endif
static WINAPI TT_NOSP __attribute__((noinline)) void ldr_unlock_plain_ms(void)
{
    tt::loader_unlock_plain();
    refs_left_check();
}
static WINAPI TT_NOSP NTSTATUS tt_LdrUnlockLoaderLock(ULONG flags, ULONG_PTR cookie)
{
    if (flags & ~1u) return ldr_lock_fail(flags, (NTSTATUS)0xC00000EF);
    if (!cookie) return 0;
    HANDLE me = *(HANDLE *)(tt_teb() + TEB_ClientId + sizeof(ULONG_PTR));
    if (__atomic_load_n(&loader_lock_mirror().OwningThread, __ATOMIC_ACQUIRE) != me)
        return ldr_lock_fail(flags, (NTSTATUS)0xC00000F0);   /* not this thread's (or not held) */
    auto &ck = ldr_lock_cookies();
    if (ck.empty() || ck.back() != cookie)
        return ldr_lock_fail(flags, (NTSTATUS)0xC00000F0);   /* forged/out-of-order/outer DllMain lock */
    ck.pop_back();
    loader_mirror_dec();
    ldr_unlock_plain_ms();
    return 0;
}
void tt_loader_publish_lock(void) { *(rtl_cs **)(tt_peb + PEB_LoaderLock) = &loader_lock_mirror(); }

[[gnu::noinline]] void tt_process_attach_module(tt_module *m)
{
    if (!m) return;
    if (tt_nosuspend == 0) tt_undo_left();
    tt::LoaderUnwindLock lk;
    loader_mirror_enter();
    {
        tt_unwind_entry mirror_guard((void *)1, [](void *) { loader_mirror_leave(); });
        init_module(m);
    }
    loader_mirror_leave();
}

static constexpr size_t kPebPostProcessInitRoutine = TT_64 ? 0x230u : 0x14Cu;
static_assert(kPebPostProcessInitRoutine == PEB_TlsExpansionBitmap - sizeof(void *),
              "PEB.PostProcessInitRoutine sits directly before PEB.TlsExpansionBitmap");

static void post_process_init_run(void *fn)
{
#ifdef __i386__
    tt_call_entry_n(fn, TT_ENTRY_DLLMAIN, 0, nullptr);
#else
    if (void *w = ntdll_tls_thunk()) {
        typedef void (WINAPI *post_init_wrap_t)(void *, uintptr_t, uintptr_t, uintptr_t);
        ((post_init_wrap_t)w)(fn, 0, 0, 0);
    } else {
        ((void (WINAPI *)(void))fn)();
    }
#endif
}

static void process_attach_hooked_qip_run(void *)
{
    /* Real Windows LdrpInitializeProcess queries NtQueryInformationProcess from inside ntdll.dll. */
    const HANDLE self = (HANDLE)(LONG_PTR)-1;
    ULONG cookie = 0;
    ULONG_PTR dbg_port = 0;
    uint8_t pbi[TT_64 ? 48 : 24] = {};
    NTSTATUS st = 0;
    (void)tt_ntdll_hooked_qip(self, 36 /* ProcessCookie */, &cookie, sizeof cookie, nullptr, &st);
    (void)tt_ntdll_hooked_qip(self, 7 /* ProcessDebugPort */, &dbg_port, sizeof dbg_port, nullptr, &st);
    (void)tt_ntdll_hooked_qip(self, 0 /* ProcessBasicInformation */, pbi, sizeof pbi, nullptr, &st);
}

[[gnu::noinline]] void tt_process_attach_all(void)
{
    if (tt_thread *cur = tt_current(); cur && cur->teb) {
        __atomic_fetch_or((uint16_t *)(cur->teb + TEB_SameTebFlags), (uint16_t)TEB_STF_RAN_PROCESS_INIT, __ATOMIC_RELEASE);
#if !TT_64
        __atomic_fetch_or((uint16_t *)(tt_teb64_of(cur->teb) + TEB64_SameTebFlags), (uint16_t)TEB_STF_RAN_PROCESS_INIT, __ATOMIC_RELEASE);
#endif
    }
    tt_actctx_thread_init();   /* the first thread */
    tt_undo_left();
    {
        tt::UnwindUndo sf_undo((void *)nullptr, undo_snap_frame);
        tt::LoaderUnwindLock lk;
        /* Snapshot & pin module refs before invoking DllMain/TLS callbacks: tt_loader_lock is recursive,
         * so a DllMain calling LoadLibrary+FreeLibrary could otherwise unlink and free m or m->next mid-walk. */
        tls_snap_frame *sf = new (std::nothrow) tls_snap_frame;
        std::vector<tt_module *> fallback_snap;
        std::vector<tt_module *> &snap = sf ? sf->snap : fallback_snap;
        __atomic_add_fetch(&refs_unsettled, 1, __ATOMIC_SEQ_CST);   /* release_snapshot: over */
        for (tt_module *m = tt_modules; m; m = m->next) {
            if (module_dying(m) || (m->builtin && m->refcount <= 0)) continue;   /* (freed: the pin would load it again) */
            if (!tt::try_vec_grow(snap, snap.size() + 1u)) break;
            module_ref(m);
            snap.push_back(m);
        }
        unsigned rel0 = module_releases;
        if (sf) {
            sf->rel0 = rel0;
            sf->prev = tl_snap_top;
            tl_snap_top = sf;
            sf_undo.held(sf);
        }
        alignas(16) CONTEXT static_ctx{};
        static_ctx.ContextFlags = CONTEXT_FULL;
        loader_mirror_enter();
        {
            tt_unwind_entry mirror_guard((void *)1, [](void *) { loader_mirror_leave(); });
            for (tt_module *m : snap)
                if (!init_module(m, &static_ctx) && m->init_failed) {
                    /* Windows does not start a process when a DLL it imports fails to initialise (bug: it ran on without) */
                    tt_log("%s failed to initialise (%s): the program cannot start (STATUS_DLL_INIT_FAILED)\n", m->name,
                           m->init_status ? "an exception in its DllMain or in one of its imports'" : "its DllMain or one of its imports' returned FALSE");
                    tt_exit_process((int)0xC0000142);
                }
        }
        loader_mirror_leave();
        sf_undo.end();
        if (sf) {
            release_snap_frame_once(sf);
            if (unlink_snap_frame(sf)) put_snap_frame(sf);
            put_snap_frame(sf);
        } else {
            release_snapshot(snap, rel0);
        }
        __atomic_store_n(&processes_attached, true, __ATOMIC_SEQ_CST);
    }
    /* GFX-22: if dcomp.dll was imported at load time, install the DXGI composition swapchain hook now (off loader lock) */
    if (__builtin_expect(__atomic_exchange_n(&dcomp_attach_pending, false, __ATOMIC_SEQ_CST), 0)) {
        extern void tt_dcomp_attach(void);
        tt_dcomp_attach();
    }
    /* Windows LdrpInitializeProcess invokes PEB->PostProcessInitRoutine outside the loader lock,
     * without clearing the pointer, while ProcessInitializing is still set, then clears the flag. */
    if (tt_peb) {
        void *post_init = nullptr;
        if (tt_peek_ptr(tt_peb + kPebPostProcessInitRoutine, &post_init) && post_init) {
            TT_TRACE("PostProcessInitRoutine %p\n", post_init);
            tt::AppCall app;
            DWORD code = 0;
            if (!tt_seh_guard(post_process_init_run, post_init, nullptr, nullptr, &code))
                tt_log("PostProcessInitRoutine %p raised exception %08x\n", post_init, (unsigned)code);
        }
    }
    if (__builtin_expect(__atomic_load_n(&tt_ntdll_patched, __ATOMIC_RELAXED), 0)) {
        static void *s_qip;
        if (tt_ntdll_hooked(&s_qip, "NtQueryInformationProcess")) {
            tt::AppCall app;
            int prev_in = tl_in_ntdll_qip.get();
            DWORD code = 0;
            if (!tt_seh_guard(process_attach_hooked_qip_run, nullptr, nullptr, nullptr, &code)) {
                tl_in_ntdll_qip.set(prev_in);
                tt_log("process attach hooked NtQueryInformationProcess raised exception %08x\n", (unsigned)code);
            }
        }
    }
    if (tt_peb) {
        __atomic_fetch_and((uint32_t *)(tt_peb + PEB_CrossProcessFlags), ~PEB_CPF_INITIALIZING, __ATOMIC_ACQ_REL);
#if !TT_64
        tt_peb64_and_u32(PEB64_CrossProcessFlags, ~PEB_CPF_INITIALIZING);
#endif
    }
}

/* DisableThreadLibraryCalls (no_thread_calls) has no effect on a DLL with a TLS directory, though it says TRUE (recorded,
 * RUN23 FW 3); the flag that the program sets itself has */
static bool wants_thread_calls(const tt_module *m)
{
    return (m->no_thread_calls ? m->tls_dir != 0 : !(tt_module_ldr_flags(m) & LDRP_DONT_CALL_FOR_THREADS)) && tt_module_entry(m);
}
static size_t ldr_walk_cap_locked()
{
    size_t n = 0;
    if (tt_modtab *t = tt_modtab_cur) n = t->n;
    else TT_FOR_EACH_MODULE(x) { (void)x; n++; }
    return n * 2u + 64u;
}
[[gnu::noinline]] void tt_thread_attach_all(tt_thread *t, DWORD reason)
{
    if (t && t->teb) {
        const uint16_t *sf = (const uint16_t *)(t->teb + TEB_SameTebFlags);
        if (__atomic_load_n(sf, __ATOMIC_ACQUIRE) & (TEB_STF_SKIP_THREAD_ATTACH | TEB_STF_SKIP_LOADER_INIT))
            return;
    }
    if (reason == DLL_THREAD_ATTACH) tt_actctx_thread_init();
    else tt_actctx_thread_ends();
    tt_undo_left();
    {
        tt::UnwindUndo sf_undo((void *)nullptr, undo_snap_frame);
        tt::LoaderUnwindLock lk;
        /* Snapshot & pin module refs before invoking DllMain/TLS callbacks: tt_loader_lock is recursive,
         * so a callback calling FreeLibrary could otherwise unlink and free m or m->next mid-walk.
         * Walk PEB->Ldr->InInitializationOrderModuleList forward for DLL_THREAD_ATTACH and reverse for
         * DLL_THREAD_DETACH (matching Windows LdrpInitializeThread / LdrShutdownThread), with fault-safe
         * probing and cycle bounds in case guest code modified the list. */
        tls_snap_frame *sf = new (std::nothrow) tls_snap_frame;
        std::vector<tt_module *> fallback_snap;
        std::vector<tt_module *> &snap = sf ? sf->snap : fallback_snap;
        __atomic_add_fetch(&refs_unsettled, 1, __ATOMIC_SEQ_CST);   /* release_snapshot: over */
        bool reverse = (reason == DLL_THREAD_DETACH);
        if (ldr_data) {
            LIST_ENTRY *head = &ldr_data->InInitializationOrderModuleList;
            void *cur_raw = NULL, *prev = head;
            bool changed = false;
            const size_t max_steps = ldr_walk_cap_locked();
            bool ok = tt_peek_ptr(reverse ? (const void *)&head->Blink : (const void *)&head->Flink, &cur_raw);
            for (size_t steps = 0; ok && cur_raw && cur_raw != head && steps < max_steps; steps++) {
                LIST_ENTRY *e = (LIST_ENTRY *)cur_raw;
                LDR_DATA_TABLE_ENTRY *le = (LDR_DATA_TABLE_ENTRY *)((uint8_t *)e - offsetof(LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks));
                void *dll_base = NULL;
                if (!tt_peek_ptr(&le->DllBase, &dll_base)) break;
                void *next_raw = NULL, *back = NULL;
                ok = tt_peek_ptr(reverse ? (const void *)&e->Blink : (const void *)&e->Flink, &next_raw);
                tt_module *m = dll_base ? tt::find_module_by_addr_locked(dll_base) : NULL;
                /* No entry comes twice as long as each points back at the one before it and is its module's own. Only behind a
                 * place that the program has changed is every module looked for among those before it. */
                changed = changed || !tt_peek_ptr(reverse ? (const void *)&e->Flink : (const void *)&e->Blink, &back) || back != prev || (m && m->ldr != le);
                prev = cur_raw;
                if (m && !m->builtin && !module_dying(m) && m->initialized && m != tt_main_module && m->base == (uint8_t *)dll_base &&
                    (wants_thread_calls(m) || tls_callbacks(m))) {
                    if (!changed || std::find(snap.begin(), snap.end(), m) == snap.end()) {
                        module_ref(m);
                        snap.push_back(m);
                    }
                }
                cur_raw = next_raw;
            }
        }
        /* the program's TLS callbacks after every DLL's, for an attach and a detach alike (Windows: an MSVC program's
         * thread_local destructors run after a DLL's DllMain(DLL_THREAD_DETACH); bug: before the DLLs on a detach) */
        if (tt_main_module && tt_main_module->initialized) {
            module_ref(tt_main_module);
            snap.push_back(tt_main_module);
        }
        unsigned rel0 = module_releases;
        if (sf) {
            sf->rel0 = rel0;
            sf->prev = tl_snap_top;
            tl_snap_top = sf;
            sf_undo.held(sf);
        }
        loader_mirror_enter();
        {
            tt_unwind_entry mirror_guard((void *)1, [](void *) { loader_mirror_leave(); });
            for (tt_module *m : snap) {
                if (!m->initialized) continue;
                call_tls_callbacks(m, reason);
                if (m != tt_main_module && wants_thread_calls(m)) call_dllmain(m, reason, NULL);
            }
        }
        loader_mirror_leave();
        sf_undo.end();
        if (sf) {
            release_snap_frame_once(sf);
            if (unlink_snap_frame(sf)) put_snap_frame(sf);
            put_snap_frame(sf);
        } else {
            release_snapshot(snap, rel0);
        }
    }
    refs_left_check();
    if (reason == DLL_THREAD_DETACH) tt_actctx_thread_exit();
}

/* ExitProcess (LdrShutdownProcess): every attached module, in reverse initialisation order, gets its TLS
 * callbacks and then DllMain with DLL_PROCESS_DETACH and lpReserved != NULL (the process is ending).
 * The caller holds the loader lock and has stopped the other threads. The scan restarts after each
 * call, as DllMain may load or unload libraries (Wine's process_detach). */
void tt_loader_mark_shutdown(void)
{
    if (!ldr_data) return;
    DWORD tid = tt_thread_has_teb() && tt_current() ? tt_current()->tid : (DWORD)syscall(SYS_gettid);
    __atomic_store_n(&ldr_data->ShutdownThreadId, (HANDLE)(uintptr_t)tt_win_id(tid), __ATOMIC_RELEASE);
    __atomic_store_n(&ldr_data->ShutdownInProgress, (BOOLEAN)1, __ATOMIC_RELEASE);
#if !TT_64
    if (ldr_global_mem *g = __atomic_load_n(&g_ldr_globals, __ATOMIC_ACQUIRE)) {
        __atomic_store_n(&g->ldr64.ShutdownThreadId, (uint64_t)tt_win_id(tid), __ATOMIC_RELEASE);
        __atomic_store_n(&g->ldr64.ShutdownInProgress, (BOOLEAN)1, __ATOMIC_RELEASE);
    }
#endif
}

extern "C" { void tt_shutdown_set_detach_dll(const char *name); }   /* process_thread.cpp */
void tt_loader_process_detach(void)
{
    if (!ldr_data) return;
    tt_loader_mark_shutdown();
    loader_mirror_enter();
    /* Main EXE is not on InInitializationOrderModuleList (matching Windows); detach its TLS callbacks
     * only if its DLL_PROCESS_ATTACH completed (prevents re-entering TLS callbacks when ExitProcess is
     * called from inside DLL_PROCESS_ATTACH). */
    if (tt_main_module && tt_main_module->initialized) {
        tt_main_module->initialized = false;
        tt_shutdown_set_detach_dll(tt_main_module->name);
        TT_TRACE("DllMain(%s, PROCESS_DETACH, process exit)\n", tt_main_module->name);
        call_tls_callbacks(tt_main_module, DLL_PROCESS_DETACH);
        tt_shutdown_set_detach_dll(nullptr);
    }
    LIST_ENTRY *head = &ldr_data->InInitializationOrderModuleList;
    void *cur_raw = NULL;
    bool ok = tt_peek_ptr(&head->Blink, &cur_raw);
    size_t steps = 0, max_steps = ldr_walk_cap_locked();
    while (ok && cur_raw && cur_raw != head && steps < max_steps) {
        LIST_ENTRY *e = (LIST_ENTRY *)cur_raw;
        LDR_DATA_TABLE_ENTRY *le = (LDR_DATA_TABLE_ENTRY *)((uint8_t *)e - offsetof(LDR_DATA_TABLE_ENTRY, InInitializationOrderLinks));
        void *dll_base = NULL;
        if (!tt_peek_ptr(&le->DllBase, &dll_base)) break;
        void *next_raw = NULL;
        ok = tt_peek_ptr(&e->Blink, &next_raw);
        steps++;
        tt_module *m = dll_base ? tt::find_module_by_addr_locked(dll_base) : NULL;
        if (m && m->initialized && !m->unloading && !m->builtin && m != tt_main_module && m->base == (uint8_t *)dll_base) {
            unsigned gen = __atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE);
            m->initialized = false;   /* detached once */
            tt_shutdown_set_detach_dll(m->name);
            TT_TRACE("DllMain(%s, PROCESS_DETACH, process exit)\n", m->name);
            call_tls_callbacks(m, DLL_PROCESS_DETACH);
            if (tt_module_entry(m)) call_dllmain(m, DLL_PROCESS_DETACH, (void *)1);
            tt_shutdown_set_detach_dll(nullptr);
            void *blink_after = NULL;
            if (__atomic_load_n(&tt_modtab_seq, __ATOMIC_ACQUIRE) != gen ||
                !tt_peek_ptr(&e->Blink, &blink_after) || blink_after != next_raw) {
                cur_raw = NULL;
                ok = tt_peek_ptr(&head->Blink, &cur_raw);
                steps = 0;
                max_steps = ldr_walk_cap_locked();
                continue;
            }
        }
        cur_raw = next_raw;
    }
    loader_mirror_leave();
}

/* The start of a .NET program (src/process.cpp): its mscoree.dll is what a static import is for a native
 * program (it cannot start without it), so a missing framework may be installed now, bounded (review 73b M2) */
tt_module *tt_load_library_at_start(const char *name, DWORD *err)
{
    tt::LoaderUnwindGuard ldr_guard;
    tt::LoaderScopedLock l;   /* recursive; the flag is read under it */
    ldr_guard.enter_ru();
    loading_exe_imports = true;
    tt_module *m = tt_load_library(name, err);
    loading_exe_imports = false;
    return m;
}

extern "C" void tt_crt_clock_start(void);   /* msvcrt_time.cpp */
/* why tt_load_exe failed, as the process's exit status: 1 (not a program it could map), else an NTSTATUS */
DWORD tt_exe_load_status = 1;
tt_module *tt_load_exe(const char *unix_path)
{
    DWORD err = 0;
    tt::loader_lock();
    tt_module *m = map_pe(unix_path, &err);
    if (!m) {
        tt::loader_unlock();
        tt_redist_start(nullptr, 0, 1);   /* the prefix hook's held-back installs go to the background (review 120 L1) */
        return NULL;
    }
    tt_main_module = m;
    *(void **)(tt_peb + PEB_ImageBaseAddress) = m->base;
#if !TT_64
    tt_peb64_store_ptr(PEB64_ImageBaseAddress, m->base);
#endif
    if (m->relocated) {
        __atomic_fetch_or((uint8_t *)(tt_peb + PEB_BitField), PEB_BF_DYNAMICALLY_RELOCATED, __ATOMIC_RELEASE);
#if !TT_64
        tt_peb64_or_u8(PEB64_BitField, PEB_BF_DYNAMICALLY_RELOCATED);
#endif
    }
    const auto &oh = nt_headers(m->base)->OptionalHeader;
    const ULONG subsystem[3] = { oh.Subsystem, oh.MajorSubsystemVersion, oh.MinorSubsystemVersion };
    memcpy(tt_peb + PEB_OSMajorVersion + 0x10, subsystem, sizeof subsystem);   /* ImageSubsystem, its major and minor version */
#if !TT_64
    tt_peb64_store_u32(PEB64_ImageSubsystem, subsystem[0]);
    tt_peb64_store_u32(PEB64_ImageSubsystemMajorVersion, subsystem[1]);
    tt_peb64_store_u32(PEB64_ImageSubsystemMinorVersion, subsystem[2]);
#endif
    { extern void tt_main_stack_start(void); tt_main_stack_start(); }   /* (process.cpp) */
    { extern void tt_spawn_publish_peb(void); tt_spawn_publish_peb(); }   /* the parent may read our PEB now (spawn.cpp) */
    module_link(m);
    tt_crt_clock_start();   /* clock() counts from here */
    /* kernel32, kernelbase & ntdll are always "loaded", as on Windows */
    if (tt_module *c = tt_load_library("ntdll.dll", NULL))      c->pinned = true;
    if (tt_module *c = tt_load_library("kernel32.dll", NULL))   c->pinned = true;
    if (tt_module *c = tt_load_library("kernelbase.dll", NULL)) c->pinned = true;   /* in every process since Windows 7 (and where RaiseException raises from) */
    redist_start_scan(m);
    extern bool tt_spawn_main_is_suspended(void);
    std::vector<deferred_iat_slot> local_deferred;
    loading_exe_imports = true;
    defer_exe_iat_out = tt_spawn_main_is_suspended() ? &local_deferred : nullptr;
    DWORD ierr = ERROR_MOD_NOT_FOUND;
    if (lacks_load_config(m)) ierr = 193;
    bool ok = ierr != 193 && tls_dir_ok(m->base, m->size, pe_dir(m->base, DIR_TLS)) && resolve_imports(m, &ierr);
    defer_exe_iat_out = nullptr;
    loading_exe_imports = false;
    scan_clear();
    if (!ok) {
        /* the exit status Windows gives a program its loader refused (review 120 L2) */
        tt_exe_load_status = ierr == 127 ? 0xC0000139 /* STATUS_ENTRYPOINT_NOT_FOUND */ : ierr == 182 ? 0xC0000138 /* STATUS_ORDINAL_NOT_FOUND */
                           : ierr == 193 ? 0xC000007B /* STATUS_INVALID_IMAGE_FORMAT */
                           : 0xC0000135 /* STATUS_DLL_NOT_FOUND */;
        tt::loader_unlock();
        return NULL;
    }
    tls_register(m);   /* before protect_sections: AddressOfIndex may lie in a read-only section */
    protect_sections(m);
    if (!local_deferred.empty()) {
        bool commit_now = false;
        pthread_mutex_lock(&deferred_iat_lock);
        deferred_exe_base = m->base;
        if (deferred_iat_committed) commit_now = true;
        else deferred_exe_iat = std::move(local_deferred);
        pthread_mutex_unlock(&deferred_iat_lock);
        if (commit_now) commit_deferred_iat_slots(local_deferred, m->base);
    }
    if (m->ldr && m->ldr->DdagNode) __atomic_store_n(&m->ldr->DdagNode->State, LdrModulesReadyToInit, __ATOMIC_RELEASE);
    tt::loader_unlock();
    extern bool tt_anticheat_eos_game(void);
    if (tt_anticheat_eos_game()) {
        deferred_exe_os_args[0] = oh.MajorOperatingSystemVersion;
        deferred_exe_os_args[1] = oh.MinorOperatingSystemVersion;
        deferred_exe_os_args[2] = oh.MajorSubsystemVersion;
        deferred_exe_os_args[3] = oh.MinorSubsystemVersion;
        __atomic_store_n(&deferred_exe_os_ver, true, __ATOMIC_RELEASE);
    } else {
        extern void tt_actctx_apply_exe_os_version(WORD os_major, WORD os_minor, WORD sub_major, WORD sub_minor);
        tt_actctx_apply_exe_os_version(oh.MajorOperatingSystemVersion, oh.MinorOperatingSystemVersion, oh.MajorSubsystemVersion, oh.MinorSubsystemVersion);
    }
    { extern void tt_console_init_peb(void); tt_console_init_peb(); }
    return m;
}

TT_EXPORTS("ntdll", loader_ntdll_loader, TT_X(LdrLockLoaderLock), TT_X(LdrUnlockLoaderLock))
